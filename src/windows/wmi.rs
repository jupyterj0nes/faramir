//! WMI event subscriptions, read from the repository itself.
//!
//! A subscription is three objects of the WMI repository
//! (`Windows\System32\wbem\Repository\OBJECTS.DATA`): a filter (a query that
//! says when), a consumer (what to do) and a binding of one to the other.
//! With a `CommandLineEventConsumer` or an `ActiveScriptEventConsumer` it runs
//! a command or a script as SYSTEM whenever the query matches, and nothing of
//! it is in the registry or in a file of its own.
//!
//! The repository is a file of 8 KiB pages. A page starts with a table of its
//! records (id, offset, size, checksum; a row of zeroes ends it). A record is
//! a class definition or an instance. An instance starts with the hash of the
//! name of its class (SHA-256 of the name in capitals, as text), then two
//! times, then the values of its properties in the order and sizes the class
//! definition gives, then the strings those values point to. So the class
//! definitions are read first, and with them the instances of the filters,
//! the bindings and the consumers. The index of the repository is not needed
//! for that and is not read.
//!
//! The repository never writes a page in place: a page that changes is
//! written somewhere else and the mapping files (`MAPPING1.MAP` to
//! `MAPPING3.MAP`, the one with the highest sequence number counts) say which
//! pages are the current ones. An instance in a page the mapping no longer
//! names, or outside the records of its page, is one that was deleted or
//! replaced: it is given as `deleted`, with low confidence, because nothing
//! says how long ago that was.
//!
//! The time an object carries is not the time it was written: every object
//! written in one run of the WMI service has the time that run started (and a
//! count after it, so the order in which they were written is kept). A row has
//! that time, and says so ([`TIME_NOTE`]): the object was written at some
//! moment between it and the next start of the service.
//!
//! Repositories of Windows XP (MD5 names, another layout) are not read.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use super::deleted::SOURCE_DELETED;
use super::diag;
use super::techniques::{Persistence, TechniqueId};
use crate::csv_out::CONFIDENCE_LOW;
use crate::errors::FaramirError;

/// Size of a page of the repository.
pub const PAGE: usize = 0x2000;
/// The file the objects are in.
pub const OBJECTS_FILE: &str = "OBJECTS.DATA";
/// The mapping files beside it.
pub const MAPPING_FILES: &[&str] = &["MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP"];
/// Where the repository of a volume of a disk image is staged, under the folder of the volume.
pub const STAGED_REPOSITORY: &[&str] = &["wbem", "Repository"];
/// No repository is this large; a larger file is not read.
pub const MAX_OBJECTS_BYTES: u64 = 2 << 30;
/// What `recovered_from` starts with for an instance that is no longer current; the page follows.
pub const RECOVERED_PREFIX: &str = "wmi_page:";

/// How every row ends: what its time is.
pub const TIME_NOTE: &str = " [time: the start of the WMI service run that wrote it]";

pub const FILTER: &str = "__EventFilter";
pub const BINDING: &str = "__FilterToConsumerBinding";
/// The consumers that run something.
pub const CODE_CONSUMERS: &[&str] = &["CommandLineEventConsumer", "ActiveScriptEventConsumer"];
/// The consumers of Windows that run nothing (they write to a log or a file, or send a mail):
/// a subscription to one of them is not a row.
pub const QUIET_CONSUMERS: &[&str] = &["NTEventLogEventConsumer", "LogFileEventConsumer", "SMTPEventConsumer"];

/// Length of the name hash an instance starts with: 64 characters in UTF-16.
const HASH_BYTES: usize = 128;
/// `1601-01-01` to `1970-01-01` in 100 ns ticks.
const FILETIME_EPOCH: u64 = 116_444_736_000_000_000;
/// A string of the repository longer than this is not one.
const MAX_STRING: usize = 4 << 20;

/// The hash an instance of this class starts with, as the repository writes it.
pub fn class_hash(name: &str) -> String {
    let utf16: Vec<u8> = name.to_uppercase().encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    Sha256::digest(&utf16).iter().map(|b| format!("{b:02X}")).collect()
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn filetime_text(ft: u64) -> String {
    if ft < FILETIME_EPOCH {
        return String::new();
    }
    let ticks = ft - FILETIME_EPOCH;
    chrono::DateTime::<chrono::Utc>::from_timestamp((ticks / 10_000_000) as i64, ((ticks % 10_000_000) * 100) as u32).map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f").to_string()).unwrap_or_default()
}

/// A string of a heap: one byte that says how it is written (0: one byte per
/// character, else UTF-16), the text, and a terminator.
fn heap_string(heap: &[u8], at: usize) -> Option<String> {
    let flag = *heap.get(at)?;
    let rest = heap.get(at + 1..)?;
    if flag == 0 {
        let end = rest.iter().position(|&c| c == 0)?;
        (end <= MAX_STRING).then(|| rest[..end].iter().map(|&c| c as char).collect())
    } else {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).take(MAX_STRING).collect();
        (units.len() * 2 < rest.len()).then(|| String::from_utf16_lossy(&units))
    }
}

/// A heap: its length (with the top bit set) and that many bytes.
fn heap_at(b: &[u8], at: usize) -> Option<&[u8]> {
    let len = u32_at(b, at)?;
    if len & 0x8000_0000 == 0 {
        return None;
    }
    b.get(at + 4..(at + 4).checked_add((len & 0x7fff_ffff) as usize)?)
}

/// One property of a class: where its value is among the values of an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    pub name: String,
    /// CIM type; `0x2000` is set for an array.
    pub kind: u32,
    pub offset: usize,
}

impl Property {
    /// Bytes its value takes among the values of an instance.
    fn size(&self) -> usize {
        if self.kind & 0x2000 != 0 {
            return 4;
        }
        match self.kind & 0xff {
            16 | 17 => 1,
            2 | 11 | 18 | 103 => 2,
            5 | 20 | 21 => 8,
            _ => 4,
        }
    }

    /// A value that is the offset of a string of the heap.
    fn is_text(&self) -> bool {
        self.kind & 0x2000 == 0 && matches!(self.kind & 0xff, 8 | 101 | 102)
    }

    fn is_number(&self) -> bool {
        self.kind & 0x2000 == 0 && matches!(self.kind & 0xff, 3 | 19)
    }
}

/// A class as its definition record gives it: its own properties and the class it derives from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassDef {
    pub name: String,
    pub parent: String,
    pub properties: Vec<Property>,
}

/// A record read as a class definition; `None` when it is not one.
pub fn parse_class(b: &[u8]) -> Option<ClassDef> {
    let chars = u32_at(b, 0)? as usize;
    if chars > 260 {
        return None;
    }
    let parent_bytes = b.get(4..4 + 2 * chars)?;
    let parent = String::from_utf16(&parent_bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).ok()?;
    // the time, the length of what follows, one byte
    let mut p = 4 + 2 * chars + 8 + 4 + 1;
    let name_at = u32_at(b, p)? as usize;
    let defaults = u32_at(b, p + 4)? as usize;
    p += 8;
    // the classes it derives from, then its qualifiers: each says its own length
    for _ in 0..2 {
        let len = u32_at(b, p)? as usize;
        if len < 4 {
            return None;
        }
        p = p.checked_add(len)?;
    }
    let count = u32_at(b, p)? as usize;
    if count > 1024 {
        return None;
    }
    let refs = p + 4;
    let heap = heap_at(b, refs.checked_add(8 * count)?.checked_add(defaults)?)?;
    let name = heap_string(heap, name_at)?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let mut properties = Vec::with_capacity(count);
    for i in 0..count {
        let name_at = u32_at(b, refs + 8 * i)? as usize;
        let at = u32_at(b, refs + 8 * i + 4)? as usize;
        // type, index, offset among the values, level in the hierarchy
        properties.push(Property { name: heap_string(heap, name_at)?, kind: u32_at(heap, at)?, offset: u32_at(heap, at + 6)? as usize });
        u16_at(heap, at + 4)?;
    }
    Some(ClassDef { name, parent, properties })
}

/// The records of a page, as `(offset, size)`; nothing when its table is not one.
pub fn records(page: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let (Some(id), Some(offset), Some(size)) = (u32_at(page, at), u32_at(page, at + 4), u32_at(page, at + 8)) else { return Vec::new() };
        if (id, offset, size) == (0, 0, 0) {
            return out;
        }
        let (offset, size) = (offset as usize, size as usize);
        // a record is after the table and inside the page (a larger one goes on in the next pages: not read here)
        if offset < at + 16 || offset >= PAGE || size == 0 {
            return Vec::new();
        }
        out.push((offset, size.min(PAGE - offset)));
        at += 16;
    }
}

/// The pages of the objects file a mapping file names, with its sequence number.
/// Two layouts are known: Windows 10 (24 bytes for each page) and Windows 7 (4 bytes).
pub fn mapped_pages(map: &[u8]) -> Option<(u32, HashSet<u32>)> {
    if u32_at(map, 0)? != 0xABCD {
        return None;
    }
    let sequence = u32_at(map, 4)?;
    for (header, entry, count_at) in [(24usize, 24usize, 20usize), (16, 4, 12)] {
        let count = u32_at(map, count_at)? as usize;
        let Some(end) = count.checked_mul(entry).and_then(|n| n.checked_add(header)) else { continue };
        let Some(free) = u32_at(map, end) else { continue };
        // what closes the list of the objects file
        if u32_at(map, end + 4 + 4 * free as usize) != Some(0xDCBA) {
            continue;
        }
        return Some((sequence, (0..count).filter_map(|i| u32_at(map, header + i * entry)).collect()));
    }
    None
}

/// One instance of a filter, a binding or a consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub class: String,
    /// When the run of the WMI service that wrote it started, `YYYY-MM-DD HH:MM:SS.mmm`.
    pub time: String,
    /// Page of the objects file it is in.
    pub page: u32,
    /// `true` when it is a record of a page the repository uses now.
    pub current: bool,
    /// Its text and number properties that have a value.
    pub values: Vec<(String, String)>,
}

impl Instance {
    pub fn get(&self, name: &str) -> &str {
        self.values.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).unwrap_or("")
    }
}

/// The class definitions of a repository, by name in capitals.
#[derive(Debug, Default)]
pub struct Classes(HashMap<String, ClassDef>);

impl Classes {
    pub fn add(&mut self, class: ClassDef) {
        self.0.entry(class.name.to_uppercase()).or_insert(class);
    }

    /// Every property an instance of `class` has: the ones of the classes it derives from, then its own.
    pub fn layout(&self, class: &str) -> Option<Vec<Property>> {
        let mut chain = Vec::new();
        let mut name = class.to_uppercase();
        while let Some(c) = self.0.get(&name) {
            chain.push(c);
            if c.parent.is_empty() || chain.len() > 32 {
                break;
            }
            name = c.parent.to_uppercase();
        }
        if chain.is_empty() {
            return None;
        }
        let mut out: Vec<Property> = Vec::new();
        for c in chain.iter().rev() {
            for p in &c.properties {
                match out.iter_mut().find(|q| q.name.eq_ignore_ascii_case(&p.name)) {
                    Some(q) => *q = p.clone(),
                    None => out.push(p.clone()),
                }
            }
        }
        Some(out)
    }
}

/// Bytes that start with the hash of `class`, read as an instance of it with
/// this layout. `None` when they are not one: the name the instance itself
/// carries must be the name of the class.
pub fn decode_instance(b: &[u8], class: &str, layout: &[Property]) -> Option<(String, Vec<(String, String)>)> {
    let time = filetime_text(u64_at(b, HASH_BYTES)?);
    // two times, the length of what follows, where the name of the class is, one byte
    let mut p = HASH_BYTES + 16 + 4;
    let name_at = u32_at(b, p)? as usize;
    p += 5;
    // two bits for each property, then the values
    p += (2 * layout.len()).div_ceil(8);
    let size = layout.iter().map(|q| q.offset + q.size()).max().unwrap_or(0);
    let values = b.get(p..p.checked_add(size)?)?;
    p += size;
    let qualifiers = u32_at(b, p)? as usize;
    if qualifiers < 4 {
        return None;
    }
    // the qualifiers, one byte, the heap
    let heap = heap_at(b, p.checked_add(qualifiers)?.checked_add(1)?)?;
    if !heap_string(heap, name_at)?.eq_ignore_ascii_case(class) {
        return None;
    }
    let mut out = Vec::new();
    for q in layout {
        if q.is_text() {
            // the name of the class is at 0: a property that points there has no value
            match u32_at(values, q.offset)? as usize {
                0 => {}
                at => out.extend(heap_string(heap, at).filter(|s| !s.is_empty()).map(|s| (q.name.clone(), s))),
            }
        } else if q.is_number() {
            out.push((q.name.clone(), u32_at(values, q.offset)?.to_string()));
        }
    }
    Some((time, out))
}

/// What a repository holds of subscriptions.
#[derive(Debug, Default)]
pub struct Repository {
    pub instances: Vec<Instance>,
    /// Pages of the objects file.
    pub pages: usize,
    /// Class definitions read.
    pub classes: usize,
    /// `false` when no mapping file could be read: every page is then taken as current.
    pub mapped: bool,
    /// Places with the hash of a wanted class that could not be read as an instance of it.
    pub unread: usize,
}

/// Read the objects file and, when they are there, its mapping files.
pub fn read_repository(objects: &[u8], mappings: &[Vec<u8>]) -> Repository {
    let current = mappings.iter().filter_map(|m| mapped_pages(m)).max_by_key(|(sequence, _)| *sequence).map(|(_, pages)| pages);
    let pages = objects.len() / PAGE;
    let mut repo = Repository { pages, mapped: current.is_some(), ..Default::default() };
    let is_current = |page: usize| current.as_ref().is_none_or(|c| c.contains(&(page as u32)));
    let wanted: Vec<(&str, Vec<u8>)> = [FILTER, BINDING].iter().chain(CODE_CONSUMERS).chain(QUIET_CONSUMERS).map(|c| (*c, class_hash(c).encode_utf16().flat_map(|u| u.to_le_bytes()).collect())).collect();
    let class_of = |b: &[u8]| wanted.iter().find(|(_, hash)| b.starts_with(hash)).map(|(c, _)| *c);

    // the class definitions, the ones of the current pages first; and where the instances are
    let mut classes = Classes::default();
    let mut found: Vec<(&str, usize, usize, bool)> = Vec::new();
    let mut starts: HashSet<usize> = HashSet::new();
    for pass_current in [true, false] {
        for page in (0..pages).filter(|p| is_current(*p) == pass_current) {
            let bytes = &objects[page * PAGE..(page + 1) * PAGE];
            for (offset, size) in records(bytes) {
                let record = &bytes[offset..offset + size];
                match class_of(record) {
                    Some(class) => {
                        starts.insert(page * PAGE + offset);
                        found.push((class, page * PAGE + offset, size, pass_current));
                    }
                    None => classes.extend_with(parse_class(record)),
                }
            }
        }
    }
    repo.classes = classes.0.len();
    // what is left of an instance outside the records of its page (a hash is 128 bytes of
    // hexadecimal digits in UTF-16: few places of a file can start one)
    let mut at = 0;
    while at + HASH_BYTES <= objects.len() {
        let b = &objects[at..];
        if b[1] == 0 && b[3] == 0 && b[0].is_ascii_hexdigit() && b[2].is_ascii_hexdigit() {
            if let Some(class) = class_of(b).filter(|_| !starts.contains(&at)) {
                let page_end = (at / PAGE + 1) * PAGE;
                found.push((class, at, page_end - at, false));
                at += HASH_BYTES;
                continue;
            }
        }
        at += 1;
    }

    let mut seen: HashSet<(String, Vec<(String, String)>)> = HashSet::new();
    // the current ones first: a copy of one of them in an old page says nothing new
    found.sort_by_key(|(_, _, _, current)| !*current);
    for (class, at, size, current) in found {
        let decoded = classes.layout(class).and_then(|layout| decode_instance(&objects[at..at + size], class, &layout));
        let Some((time, values)) = decoded else {
            repo.unread += 1;
            continue;
        };
        // the same object with the same values: once (who wrote it and when can differ)
        if seen.insert((class.to_string(), values.clone())) {
            repo.instances.push(Instance { class: class.to_string(), time, page: (at / PAGE) as u32, current, values });
        }
    }
    repo
}

impl Classes {
    fn extend_with(&mut self, class: Option<ClassDef>) {
        if let Some(c) = class {
            self.add(c);
        }
    }
}

/// `\\.\root\subscription:CommandLineEventConsumer.Name="x"` is the class
/// `CommandLineEventConsumer` and the name `x`.
pub fn parse_reference(reference: &str) -> (String, String) {
    let Some((head, tail)) = reference.split_once('=') else { return (String::new(), reference.to_string()) };
    let class = head.rsplit(':').next().unwrap_or(head).split('.').next().unwrap_or("").trim().to_string();
    let tail = tail.trim();
    let quoted = tail.strip_prefix('"').and_then(|t| t.strip_suffix('"')).unwrap_or(tail);
    let name = quoted.replace("\\\"", "\"").replace("\\\\", "\\");
    (class, name)
}

/// What a consumer runs: a command line, or a script.
fn runs(consumer: &Instance) -> String {
    ["CommandLineTemplate", "ExecutablePath", "ScriptText", "ScriptFilename"].iter().map(|p| consumer.get(p)).find(|v| !v.trim().is_empty()).unwrap_or("").to_string()
}

fn is_class(name: &str, list: &[&str]) -> bool {
    list.iter().any(|c| c.eq_ignore_ascii_case(name))
}

/// The findings of a repository read from the file `origin`. A subscription is
/// a row when its consumer runs something or is of a class that is not one of
/// Windows; a consumer that runs something is a row also when nothing binds it.
pub fn findings(repo: &Repository, origin: &Path) -> Vec<Persistence> {
    let technique = TechniqueId::WmiSubscriptions.label();
    let find = |class: &str, name: &str, current: bool| repo.instances.iter().find(|i| i.class.eq_ignore_ascii_case(class) && i.get("Name").eq_ignore_ascii_case(name) && i.current == current);
    let either = |class: &str, name: &str| find(class, name, true).or_else(|| find(class, name, false));
    let row = |i: &Instance, what: String, value: String| Persistence {
        timestamp: i.time.clone(),
        technique: technique.to_string(),
        path: if i.current { format!("{what}{TIME_NOTE}") } else { format!("{what} (no longer in the repository: page {} is not a current one){TIME_NOTE}", i.page) },
        value,
        access_gained: "System".to_string(),
        source: if i.current { String::new() } else { SOURCE_DELETED.to_string() },
        origin: origin.to_string_lossy().to_string(),
        confidence: if i.current { String::new() } else { CONFIDENCE_LOW.to_string() },
        recovered_from: if i.current { String::new() } else { format!("{RECOVERED_PREFIX}{}", i.page) },
    };
    let mut out = Vec::new();
    let mut bound: HashSet<(String, String)> = HashSet::new();
    let mut said: HashSet<(String, String)> = HashSet::new();
    // the bindings, the current ones first
    for binding in repo.instances.iter().filter(|i| i.class == BINDING) {
        let (class, name) = parse_reference(binding.get("Consumer"));
        let (_, filter_name) = parse_reference(binding.get("Filter"));
        if is_class(&class, QUIET_CONSUMERS) {
            continue;
        }
        let key = (binding.get("Consumer").to_lowercase(), binding.get("Filter").to_lowercase());
        if !said.insert(key) {
            continue;
        }
        bound.insert((class.to_lowercase(), name.to_lowercase()));
        let consumer = either(&class, &name);
        let filter = either(FILTER, &filter_name);
        let mut what = format!("WMI subscription: consumer {class}=\"{name}\" bound to filter \"{filter_name}\"");
        match filter {
            Some(f) => what.push_str(&format!(" ({}; in {})", f.get("Query"), if f.get("EventNamespace").is_empty() { "its own namespace" } else { f.get("EventNamespace") })),
            None => what.push_str(" (the filter is not in the repository)"),
        }
        let value = match consumer {
            Some(c) if !runs(c).is_empty() => {
                if !c.get("ScriptingEngine").is_empty() {
                    what.push_str(&format!(", script in {}", c.get("ScriptingEngine")));
                }
                if !c.current && binding.current {
                    what.push_str(", consumer no longer in the repository");
                }
                runs(c)
            }
            Some(_) => binding.get("Consumer").to_string(),
            None => {
                what.push_str(", the consumer is not in the repository");
                binding.get("Consumer").to_string()
            }
        };
        out.push(row(binding, what, value));
    }
    // the consumers that run something and that nothing binds
    for consumer in repo.instances.iter().filter(|i| is_class(&i.class, CODE_CONSUMERS)) {
        let is_bound = bound.contains(&(consumer.class.to_lowercase(), consumer.get("Name").to_lowercase()));
        // an earlier content of a consumer that is there is said as what it was
        let earlier = !consumer.current && find(&consumer.class, consumer.get("Name"), true).is_some();
        // a bound consumer is in the row of its binding, unless this is what it held before
        if runs(consumer).is_empty() || (is_bound && !earlier) {
            continue;
        }
        let what = format!("WMI consumer {}=\"{}\" {}", consumer.class, consumer.get("Name"), if earlier { "as it was before" } else { "not bound to any filter" });
        out.push(row(consumer, what, runs(consumer)));
    }
    out
}

/// The repositories under `root`: every `OBJECTS.DATA` in a folder that is not of a shadow copy.
pub fn find_repositories(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .into_iter()
        .filter_entry(super::logged::is_walked)
        .flatten()
        .filter(|e| e.file_type().is_file() && e.file_name().to_string_lossy().eq_ignore_ascii_case(OBJECTS_FILE))
        .map(|e| e.into_path())
        .filter(|p| !p.strip_prefix(root).unwrap_or(p).to_string_lossy().contains("_vss_"))
        .collect()
}

/// The technique: the subscriptions of every repository of the evidence.
pub fn get_wmi_subscriptions(source: Option<&Path>) -> Vec<Persistence> {
    out!("+ Reading the WMI repository.");
    let mut out = Vec::new();
    for objects_path in source.map(find_repositories).unwrap_or_default() {
        if std::fs::metadata(&objects_path).map(|m| m.len() > MAX_OBJECTS_BYTES).unwrap_or(true) {
            diag::record(FaramirError::WmiRepositoryUnreadable(format!("{}: too large to be a repository, not read", objects_path.display())));
            continue;
        }
        let objects = match std::fs::read(&objects_path) {
            Ok(b) => b,
            Err(e) => {
                diag::record(FaramirError::WmiRepositoryUnreadable(format!("{}: {e}", objects_path.display())));
                continue;
            }
        };
        let dir = objects_path.parent().unwrap_or(Path::new("."));
        let mappings: Vec<Vec<u8>> = std::fs::read_dir(dir)
            .map(|rd| rd.flatten().filter(|e| MAPPING_FILES.iter().any(|m| e.file_name().to_string_lossy().eq_ignore_ascii_case(m))).filter_map(|e| std::fs::read(e.path()).ok()).collect())
            .unwrap_or_default();
        let repo = read_repository(&objects, &mappings);
        if !repo.mapped {
            diag::record(FaramirError::WmiRepositoryUnreadable(format!(
                "{}: no mapping file could be read, so every page is taken as current: an object that was deleted is not told from one that is there",
                objects_path.display()
            )));
        }
        if repo.unread > 0 && repo.classes == 0 {
            diag::record(FaramirError::WmiRepositoryUnreadable(format!("{}: no class definition could be read; {} object(s) left unread", objects_path.display(), repo.unread)));
        }
        let rows = findings(&repo, &objects_path);
        out!(
            "\t{} page(s), {} class definition(s), {} filter(s), {} binding(s), {} consumer(s), {} row(s)",
            repo.pages,
            repo.classes,
            repo.instances.iter().filter(|i| i.class == FILTER).count(),
            repo.instances.iter().filter(|i| i.class == BINDING).count(),
            repo.instances.iter().filter(|i| i.class != FILTER && i.class != BINDING).count(),
            rows.len()
        );
        out.extend(rows);
    }
    out
}

/// Fixtures: a repository written record by record, for the tests here and in `tests/`.
pub mod testing {
    use super::*;

    fn text(s: &str) -> Vec<u8> {
        let mut b = vec![0u8];
        b.extend(s.bytes());
        b.push(0);
        b
    }

    /// A class definition record: `properties` are `(name, type, offset)`.
    pub fn class_record(name: &str, parent: &str, properties: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut heap = text(name);
        let mut refs = Vec::new();
        for (index, (prop, kind, offset)) in properties.iter().enumerate() {
            let name_at = heap.len() as u32;
            heap.extend(text(prop));
            let at = heap.len() as u32;
            heap.extend(kind.to_le_bytes());
            heap.extend((index as u16).to_le_bytes());
            heap.extend(offset.to_le_bytes());
            heap.extend(1u32.to_le_bytes());
            refs.extend(name_at.to_le_bytes());
            refs.extend(at.to_le_bytes());
        }
        let mut body = vec![0u8];
        body.extend(0u32.to_le_bytes()); // where the name is
        body.extend(0u32.to_le_bytes()); // no default values
        body.extend(4u32.to_le_bytes()); // derives from: nothing listed
        body.extend(4u32.to_le_bytes()); // no qualifiers
        body.extend((properties.len() as u32).to_le_bytes());
        body.extend(refs);
        body.extend((heap.len() as u32 | 0x8000_0000).to_le_bytes());
        body.extend(heap);
        let mut b = (parent.encode_utf16().count() as u32).to_le_bytes().to_vec();
        b.extend(parent.encode_utf16().flat_map(|u| u.to_le_bytes()));
        b.extend(0u64.to_le_bytes());
        b.extend((body.len() as u32).to_le_bytes());
        b.extend(body);
        b
    }

    /// An instance record of `class`, whose whole layout is `layout`
    /// (`(name, type, offset)`); `values` are its text properties, `filetime` when it was written.
    pub fn instance_record(class: &str, layout: &[(&str, u32, u32)], values: &[(&str, &str)], filetime: u64) -> Vec<u8> {
        let size = layout.iter().map(|(_, kind, offset)| *offset as usize + Property { name: String::new(), kind: *kind, offset: 0 }.size()).max().unwrap_or(0);
        let mut slots = vec![0u8; size];
        let mut heap = text(class);
        for (name, value) in values {
            let (_, _, offset) = layout.iter().find(|(n, _, _)| n == name).expect("a property of the layout");
            slots[*offset as usize..*offset as usize + 4].copy_from_slice(&(heap.len() as u32).to_le_bytes());
            // a text that is not ASCII is written in UTF-16
            if value.is_ascii() {
                heap.extend(text(value));
            } else {
                heap.push(1);
                heap.extend(value.encode_utf16().flat_map(|u| u.to_le_bytes()));
                heap.extend([0, 0]);
            }
        }
        let mut body = 0u32.to_le_bytes().to_vec(); // where the name of the class is
        body.push(0);
        body.extend(vec![0u8; (2 * layout.len()).div_ceil(8)]);
        body.extend(slots);
        body.extend(4u32.to_le_bytes()); // no qualifiers
        body.push(1);
        body.extend((heap.len() as u32 | 0x8000_0000).to_le_bytes());
        body.extend(heap);
        let mut b: Vec<u8> = class_hash(class).encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        b.extend(filetime.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend((body.len() as u32).to_le_bytes());
        b.extend(body);
        b
    }

    /// A page holding these records.
    pub fn page(records: &[Vec<u8>]) -> Vec<u8> {
        let mut p = vec![0u8; PAGE];
        let mut at = 16 * (records.len() + 1);
        for (i, r) in records.iter().enumerate() {
            assert!(at + r.len() <= PAGE, "the records do not fit in one page");
            p[16 * i..16 * i + 4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            p[16 * i + 4..16 * i + 8].copy_from_slice(&(at as u32).to_le_bytes());
            p[16 * i + 8..16 * i + 12].copy_from_slice(&(r.len() as u32).to_le_bytes());
            p[at..at + r.len()].copy_from_slice(r);
            at += r.len();
        }
        p
    }

    /// A mapping file (the layout of Windows 10) that names these pages of the objects file.
    pub fn mapping(sequence: u32, pages: &[u32]) -> Vec<u8> {
        let mut m = Vec::new();
        for v in [0xABCD, sequence, 0, 0, pages.iter().max().map(|p| p + 1).unwrap_or(0), pages.len() as u32] {
            m.extend(v.to_le_bytes());
        }
        for p in pages {
            for v in [*p, 0, 0, 0, 0, 0] {
                m.extend(v.to_le_bytes());
            }
        }
        m.extend(0u32.to_le_bytes()); // no free page listed
        m.extend(0xDCBAu32.to_le_bytes());
        m
    }

    pub const STRING: u32 = 8;
    pub const REFERENCE: u32 = 102;
    /// The properties of the classes of a subscription, as Windows 10 defines them
    /// (the ones the consumers take from `__EventConsumer` first).
    pub const EVENT_CONSUMER: &[(&str, u32, u32)] = &[("MachineName", STRING, 0), ("MaximumQueueSize", 19, 4), ("CreatorSID", 0x2011, 8)];
    pub const COMMAND_LINE: &[(&str, u32, u32)] = &[("Name", STRING, 12), ("ExecutablePath", STRING, 16), ("CommandLineTemplate", STRING, 20), ("UseDefaultErrorMode", 11, 24), ("WorkingDirectory", STRING, 38)];
    pub const ACTIVE_SCRIPT: &[(&str, u32, u32)] = &[("Name", STRING, 12), ("ScriptingEngine", STRING, 16), ("ScriptText", STRING, 20), ("ScriptFilename", STRING, 24), ("KillTimeout", 19, 28)];
    pub const EVENT_FILTER: &[(&str, u32, u32)] = &[("Name", STRING, 0), ("CreatorSID", 0x2011, 4), ("QueryLanguage", STRING, 8), ("Query", STRING, 12), ("EventNamespace", STRING, 16), ("EventAccess", STRING, 20)];
    pub const FILTER_BINDING: &[(&str, u32, u32)] = &[("Filter", REFERENCE, 0), ("Consumer", REFERENCE, 4), ("DeliveryQoS", 19, 8), ("DeliverSynchronously", 11, 12), ("CreatorSID", 0x2011, 18)];

    /// The class definitions of a subscription, as one page.
    pub fn classes_page() -> Vec<u8> {
        page(&[
            class_record("__EventConsumer", "", EVENT_CONSUMER),
            class_record("CommandLineEventConsumer", "__EventConsumer", COMMAND_LINE),
            class_record("ActiveScriptEventConsumer", "__EventConsumer", ACTIVE_SCRIPT),
            class_record(FILTER, "", EVENT_FILTER),
            class_record(BINDING, "", FILTER_BINDING),
        ])
    }

    fn with_parent(own: &[(&'static str, u32, u32)]) -> Vec<(&'static str, u32, u32)> {
        EVENT_CONSUMER.iter().chain(own).copied().collect()
    }

    pub fn command_consumer(name: &str, command: &str, filetime: u64) -> Vec<u8> {
        instance_record("CommandLineEventConsumer", &with_parent(COMMAND_LINE), &[("Name", name), ("CommandLineTemplate", command)], filetime)
    }

    pub fn script_consumer(name: &str, engine: &str, script: &str, filetime: u64) -> Vec<u8> {
        instance_record("ActiveScriptEventConsumer", &with_parent(ACTIVE_SCRIPT), &[("Name", name), ("ScriptingEngine", engine), ("ScriptText", script)], filetime)
    }

    pub fn filter(name: &str, query: &str, filetime: u64) -> Vec<u8> {
        instance_record(FILTER, EVENT_FILTER, &[("Name", name), ("QueryLanguage", "WQL"), ("Query", query), ("EventNamespace", r"root\cimv2")], filetime)
    }

    pub fn binding(consumer_class: &str, consumer: &str, filter: &str, filetime: u64) -> Vec<u8> {
        instance_record(BINDING, FILTER_BINDING, &[("Filter", &format!("__EventFilter.Name=\"{filter}\"")), ("Consumer", &format!("{consumer_class}.Name=\"{consumer}\""))], filetime)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    const T: u64 = 134_073_000_000_000_000; // a moment in 2025

    fn objects(pages: &[Vec<u8>]) -> Vec<u8> {
        pages.concat()
    }

    #[test]
    fn the_hash_of_a_class_is_the_one_the_repository_writes() {
        // read off a repository of Windows 10
        assert_eq!(class_hash("__EventFilter"), "47C79E62C2227EDD0FF29BF44D87F2FAF9FEDF60A18D9F82597602BD95E20BD3");
        assert_eq!(class_hash("__eventfilter"), class_hash("__EVENTFILTER"));
        assert!(class_hash("CommandLineEventConsumer").starts_with("BBFCCB444CF66AA0"));
    }

    #[test]
    fn a_class_definition_gives_its_parent_and_where_its_properties_are() {
        let c = parse_class(&class_record("CommandLineEventConsumer", "__EventConsumer", COMMAND_LINE)).expect("a class");
        assert_eq!((c.name.as_str(), c.parent.as_str(), c.properties.len()), ("CommandLineEventConsumer", "__EventConsumer", 5));
        assert_eq!(c.properties[2], Property { name: "CommandLineTemplate".into(), kind: 8, offset: 20 });
        // an instance, bytes of anything and a record cut short are not classes
        assert!(parse_class(&filter("F", "select 1", T)).is_none());
        assert!(parse_class(&[0x5a; 300]).is_none() && parse_class(&[]).is_none());
        let whole = class_record("X", "", EVENT_FILTER);
        assert!(parse_class(&whole[..whole.len() - 3]).is_none());
        // the properties of the parent come first, and the class can replace one
        let mut classes = Classes::default();
        classes.add(parse_class(&class_record("__EventConsumer", "", EVENT_CONSUMER)).unwrap());
        classes.add(c);
        let layout = classes.layout("commandlineeventconsumer").unwrap();
        assert_eq!(layout.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["MachineName", "MaximumQueueSize", "CreatorSID", "Name", "ExecutablePath", "CommandLineTemplate", "UseDefaultErrorMode", "WorkingDirectory"]);
        assert!(classes.layout("NoSuchClass").is_none());
    }

    #[test]
    fn a_subscription_that_runs_a_command_is_a_row_with_the_command() {
        let data = page(&[
            filter("Boot", "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'", T),
            command_consumer("Updater", r"powershell.exe -nop -w hidden -enc QQBCAA==", T + 10_000_000),
            binding("CommandLineEventConsumer", "Updater", "Boot", T + 20_000_000),
        ]);
        let repo = read_repository(&objects(&[classes_page(), data]), &[mapping(7, &[0, 1])]);
        assert!(repo.mapped && repo.classes == 5 && repo.unread == 0, "{repo:?}");
        let f = findings(&repo, Path::new("OBJECTS.DATA"));
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!((f[0].technique.as_str(), f[0].value.as_str(), f[0].source.as_str(), f[0].confidence.as_str()), ("WMI Event Subscription", "powershell.exe -nop -w hidden -enc QQBCAA==", "", ""));
        assert_eq!(f[0].timestamp, "2025-11-11 02:00:02.000", "the time of the binding");
        assert!(f[0].path.ends_with(TIME_NOTE));
        assert_eq!(f[0].path.trim_end_matches(TIME_NOTE), "WMI subscription: consumer CommandLineEventConsumer=\"Updater\" bound to filter \"Boot\" (SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'; in root\\cimv2)");
    }

    #[test]
    fn a_script_consumer_gives_its_script_and_a_text_that_is_not_ascii_is_read() {
        let script = "Set o = CreateObject(\"WScript.Shell\")\r\no.Run \"C:\\Usuarios\\Públicó\\x.exe\"";
        let data = page(&[filter("F", "select * from X", T), script_consumer("S", "VBScript", script, T), binding("ActiveScriptEventConsumer", "S", "F", T)]);
        let f = findings(&read_repository(&objects(&[classes_page(), data]), &[mapping(1, &[0, 1])]), Path::new("o"));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].value, script);
        assert!(f[0].path.trim_end_matches(TIME_NOTE).ends_with(", script in VBScript"), "{}", f[0].path);
    }

    #[test]
    fn the_subscription_of_windows_that_runs_nothing_is_not_a_row() {
        let quiet = instance_record("NTEventLogEventConsumer", EVENT_CONSUMER.iter().chain(&[("Name", STRING, 12)]).copied().collect::<Vec<_>>().as_slice(), &[("Name", "SCM Event Log Consumer")], T);
        let classes = page(&[class_record("__EventConsumer", "", EVENT_CONSUMER), class_record("NTEventLogEventConsumer", "__EventConsumer", &[("Name", STRING, 12)]), class_record(FILTER, "", EVENT_FILTER), class_record(BINDING, "", FILTER_BINDING)]);
        let data = page(&[quiet, filter("SCM Event Log Filter", "select * from MSFT_SCMEventLogEvent", T), binding("NTEventLogEventConsumer", "SCM Event Log Consumer", "SCM Event Log Filter", T)]);
        let repo = read_repository(&objects(&[classes, data]), &[mapping(1, &[0, 1])]);
        assert_eq!(repo.instances.len(), 3);
        assert!(findings(&repo, Path::new("o")).is_empty());
    }

    #[test]
    fn what_is_in_a_page_the_mapping_no_longer_names_is_given_as_deleted() {
        let gone = page(&[filter("Old", "select * from Y", T), command_consumer("Gone", r"C:\ProgramData\g.exe", T), binding("CommandLineEventConsumer", "Gone", "Old", T)]);
        let now = page(&[filter("F", "select * from X", T), command_consumer("Kept", r"C:\k.exe", T), binding("CommandLineEventConsumer", "Kept", "F", T)]);
        // page 1 is an earlier copy of page 2 with other objects, and page 3 a copy of page 2 as it is
        let o = objects(&[classes_page(), gone, now.clone(), now]);
        let repo = read_repository(&o, &[mapping(3, &[0, 2]), mapping(9, &[0, 2]), vec![1, 2, 3]]);
        let f = findings(&repo, Path::new("o"));
        assert_eq!(f.len(), 2, "{f:#?}");
        assert_eq!((f[0].value.as_str(), f[0].source.as_str()), (r"C:\k.exe", ""));
        assert_eq!((f[1].value.as_str(), f[1].source.as_str(), f[1].confidence.as_str(), f[1].recovered_from.as_str()), (r"C:\ProgramData\g.exe", "deleted", "low", "wmi_page:1"));
        assert!(f[1].path.trim_end_matches(TIME_NOTE).ends_with("(no longer in the repository: page 1 is not a current one)"), "{}", f[1].path);
        // with no mapping file every page counts as current
        let repo = read_repository(&o, &[]);
        assert!(!repo.mapped);
        assert!(findings(&repo, Path::new("o")).iter().all(|p| p.source.is_empty()));
    }

    #[test]
    fn what_is_left_of_an_object_outside_the_records_of_its_page_is_found() {
        // a current page whose table names one record; after it, what a record that was there left
        let mut data = page(&[filter("F", "select * from X", T)]);
        let left = command_consumer("Wiped", r"C:\Users\Public\w.exe -s", T);
        data[5000..5000 + left.len()].copy_from_slice(&left);
        // and the hash of a class with nothing readable after it
        let hash: Vec<u8> = class_hash(BINDING).encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        data[7000..7000 + hash.len()].copy_from_slice(&hash);
        let repo = read_repository(&objects(&[classes_page(), data]), &[mapping(1, &[0, 1])]);
        assert_eq!(repo.unread, 1);
        let f = findings(&repo, Path::new("o"));
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!((f[0].value.as_str(), f[0].source.as_str(), f[0].recovered_from.as_str()), (r"C:\Users\Public\w.exe -s", "deleted", "wmi_page:1"));
        assert!(f[0].path.starts_with("WMI consumer CommandLineEventConsumer=\"Wiped\" not bound to any filter"), "{}", f[0].path);
    }

    #[test]
    fn a_consumer_nothing_binds_and_a_binding_with_no_consumer_are_said() {
        let data = page(&[command_consumer("Alone", r"C:\a.exe", T), filter("F", "select * from X", T), binding("CommandLineEventConsumer", "Missing", "F", T), binding("EvilConsumer", "Own", "NoFilter", T)]);
        let f = findings(&read_repository(&objects(&[classes_page(), data]), &[mapping(1, &[0, 1])]), Path::new("o"));
        assert_eq!(f.len(), 3, "{f:#?}");
        assert!(f[0].path.trim_end_matches(TIME_NOTE).ends_with(", the consumer is not in the repository") && f[0].value == "CommandLineEventConsumer.Name=\"Missing\"", "{:?}", f[0]);
        // a consumer of a class that is not one of Windows: the binding is the row
        assert!(f[1].path.contains("consumer EvilConsumer=\"Own\" bound to filter \"NoFilter\" (the filter is not in the repository)"), "{}", f[1].path);
        assert_eq!((f[2].value.as_str(), f[2].source.as_str()), (r"C:\a.exe", ""));
        assert!(f[2].path.trim_end_matches(TIME_NOTE).ends_with("not bound to any filter"));
    }

    #[test]
    fn what_a_bound_consumer_ran_before_is_a_row_of_its_own() {
        let before = page(&[command_consumer("Updater", r"C:\Windows\Temp\first.exe", T)]);
        let now = page(&[filter("F", "select * from X", T), command_consumer("Updater", r"C:\legit\second.exe", T + 10_000_000), binding("CommandLineEventConsumer", "Updater", "F", T)]);
        let f = findings(&read_repository(&objects(&[classes_page(), before, now]), &[mapping(1, &[0, 2])]), Path::new("o"));
        assert_eq!(f.len(), 2, "{f:#?}");
        assert_eq!((f[0].value.as_str(), f[0].source.as_str()), (r"C:\legit\second.exe", ""));
        assert_eq!((f[1].value.as_str(), f[1].source.as_str()), (r"C:\Windows\Temp\first.exe", "deleted"));
        assert!(f[1].path.starts_with("WMI consumer CommandLineEventConsumer=\"Updater\" as it was before"), "{}", f[1].path);
    }

    #[test]
    fn a_reference_is_a_class_and_a_name() {
        assert_eq!(parse_reference("CommandLineEventConsumer.Name=\"x y\""), ("CommandLineEventConsumer".into(), "x y".into()));
        assert_eq!(parse_reference("\\\\.\\root\\subscription:__EventFilter.Name=\"a \\\"b\\\"\""), ("__EventFilter".into(), "a \"b\"".into()));
        assert_eq!(parse_reference("nothing"), (String::new(), "nothing".into()));
    }

    #[test]
    fn the_two_layouts_of_a_mapping_file_are_read() {
        assert_eq!(mapped_pages(&mapping(5, &[0, 3, 9])), Some((5, [0, 3, 9].into_iter().collect())));
        // Windows 7: four numbers, then one number for each page
        let mut seven = Vec::new();
        for v in [0xABCDu32, 8, 10, 2, 4, 6, 0, 0xDCBA] {
            seven.extend(v.to_le_bytes());
        }
        assert_eq!(mapped_pages(&seven), Some((8, [4, 6].into_iter().collect())));
        assert!(mapped_pages(&[0u8; 64]).is_none() && mapped_pages(&mapping(5, &[1])[..20]).is_none());
    }

    #[test]
    fn a_page_whose_table_is_not_one_gives_no_record() {
        assert!(records(&[0xffu8; PAGE]).is_empty());
        assert!(records(&vec![0u8; PAGE]).is_empty());
        let p = page(&[vec![1u8; 100], vec![2u8; 50]]);
        assert_eq!(records(&p), [(48, 100), (148, 50)]);
    }
}
