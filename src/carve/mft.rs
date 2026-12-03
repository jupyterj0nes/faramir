//! `$MFT` records found in raw bytes.
//!
//! Every file of an NTFS volume is a record of its `$MFT`: 1 KiB that starts
//! with `FILE`, holds the name of the file, the folder it is in, its times and,
//! when the file is small, its content. A volume that was formatted again, a
//! `$MFT` that was moved, a shadow copy that kept an older block of it: the
//! records of files that are gone stay there, outside the `$MFT` the volume
//! has now. Each one carries an update sequence in the last two bytes of every
//! sector, which is what tells a record from other bytes that start the same
//! way.
//!
//! The carving pass meets every record of the disk. Of the folders it keeps
//! the name and the folder above ([`Records::offer`]); of the files, where the
//! record is and which folder it names. When the pass is over the folders are
//! put in a tree, the ones where persistence files live are picked out
//! (`traces::surface`), and only the records of files in them are read again
//! ([`Records::finish`]). A file is a row unless the volume has it as it is
//! in the record, or already gave it as a deleted record of its own `$MFT`.
//!
//! A row says what the file ran when its content is in the record (a small
//! script, a small task) and the name alone otherwise.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use blockcarve::ntfs::{file_record_number, file_record_size, split_ref};
use blockcarve::source::BlockSource;
use serde::{Deserialize, Serialize};

use crate::csv_out::CONFIDENCE_MEDIUM;
use crate::windows::hives::filetime_to_string;
use crate::windows::techniques::{Persistence, TechniqueId};
use crate::windows::traces;

/// `source` of a row read from a carved record.
pub const SOURCE_RECORD: &str = "carved:mft";
/// Records of files remembered in one pass (16 bytes each).
pub const MAX_FILES: usize = 8_000_000;
/// Folders remembered in one pass.
pub const MAX_DIRS: usize = 2_000_000;
/// How the text of a row ends when the record has the name of the file and not its content.
pub const NAME_ONLY_NOTE: &str = "content not in the record";
/// What a staged volume says of the files of its persistence folders, in its traces folder.
pub const SURFACE_FILE: &str = "faramir_surface.json";
/// Text of a script kept in a row.
const MAX_TEXT: usize = 2000;
/// The root folder of a volume.
const ROOT: u64 = 5;

/// The files a volume has now in its persistence folders: `(record, path, last write)`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceFiles {
    pub files: Vec<(u64, String, String)>,
}

/// What is already known of the files of the evidence: what the volume has, and
/// the deleted records of its own `$MFT` that were given as such.
#[derive(Debug, Default)]
pub struct Known {
    /// `(record, path in lowercase, last write to the second)`.
    there: HashSet<(u64, String, String)>,
    /// Paths the volume has, in lowercase.
    paths: HashSet<String>,
    /// `(record, path in lowercase)` of the deleted records already given.
    given: HashSet<(u64, String)>,
}

fn to_the_second(time: &str) -> String {
    time.chars().take(19).collect()
}

impl Known {
    /// Read off the traces folders under the folder an image was unpacked to.
    pub fn under(extracted: &Path) -> Self {
        let mut known = Known::default();
        let Ok(rd) = std::fs::read_dir(extracted) else { return known };
        for dir in rd.flatten().map(|e| e.path()).filter(|p| p.is_dir() && p.to_string_lossy().ends_with(traces::TRACES_SUFFIX)) {
            if let Some(surface) = std::fs::read_to_string(dir.join(SURFACE_FILE)).ok().and_then(|t| serde_json::from_str::<SurfaceFiles>(&t).ok()) {
                for (record, path, modified) in surface.files {
                    known.paths.insert(path.to_lowercase());
                    known.there.insert((record, path.to_lowercase(), to_the_second(&modified)));
                }
            }
            if let Some(list) = std::fs::read_to_string(dir.join(traces::TRACES_FILE)).ok().and_then(|t| serde_json::from_str::<Vec<traces::Trace>>(&t).ok()) {
                known.given.extend(list.into_iter().filter(|t| t.kind == traces::KIND_MFT).map(|t| (t.record, t.path.to_lowercase())));
            }
        }
        known
    }
}

/// One record, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub number: u64,
    pub sequence: u16,
    pub in_use: bool,
    pub is_dir: bool,
    /// Record and sequence of the folder it is in.
    pub parent: (u64, u16),
    pub name: String,
    pub created: u64,
    pub modified: u64,
    pub size: u64,
    /// The content, when it is in the record itself.
    pub data: Option<Vec<u8>>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Read the record at the start of `buf`: its checks pass, and it has a name.
pub fn parse_record(buf: &[u8]) -> Option<Record> {
    let size = file_record_size(buf)?;
    let mut r = buf[..size].to_vec();
    // the last two bytes of every sector are kept in the header: put them back
    let (usa, count) = (u16_at(&r, 4)? as usize, u16_at(&r, 6)? as usize);
    for i in 1..count {
        let saved = [*r.get(usa + 2 * i)?, *r.get(usa + 2 * i + 1)?];
        r[i * 512 - 2..i * 512].copy_from_slice(&saved);
    }
    let flags = u16_at(&r, 0x16)?;
    let mut record = Record { number: file_record_number(&r), sequence: u16_at(&r, 0x10)?, in_use: flags & 1 != 0, is_dir: flags & 2 != 0, parent: (0, 0), name: String::new(), created: 0, modified: 0, size: 0, data: None };
    let mut name_space = u8::MAX;
    let mut at = u16_at(&r, 0x14)? as usize;
    let used = (u32_at(&r, 0x18)? as usize).min(size);
    while at + 16 <= used {
        let kind = u32_at(&r, at)?;
        let length = u32_at(&r, at + 4)? as usize;
        if kind == 0xffff_ffff || length < 16 || at + length > used {
            break;
        }
        let resident = r[at + 8] == 0;
        let named = r[at + 9] != 0;
        let content = if resident {
            let (len, off) = (u32_at(&r, at + 0x10)? as usize, u16_at(&r, at + 0x14)? as usize);
            r.get(at + off..(at + off).checked_add(len)?).filter(|_| off + len <= length)
        } else {
            None
        };
        match (kind, content) {
            // the times the file system keeps for the file
            (0x10, Some(c)) if c.len() >= 16 => {
                record.created = u64_at(c, 0)?;
                record.modified = u64_at(c, 8)?;
            }
            // a name: the long one is kept when there are two
            (0x30, Some(c)) if c.len() >= 0x42 => {
                let (chars, space) = (c[0x40] as usize, c[0x41]);
                let Some(units) = c.get(0x42..0x42 + 2 * chars) else { break };
                // 2 is the short name of DOS: any other is better
                let rank = if space == 2 { 1 } else { 0 };
                if rank < name_space {
                    name_space = rank;
                    record.name = String::from_utf16_lossy(&units.chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])).collect::<Vec<_>>());
                    record.parent = split_ref(u64_at(c, 0)?);
                    if record.modified == 0 {
                        record.created = u64_at(c, 8)?;
                        record.modified = u64_at(c, 0x10)?;
                    }
                    if record.size == 0 {
                        record.size = u64_at(c, 0x30)?;
                    }
                }
            }
            (0x80, Some(c)) if !named => {
                record.size = c.len() as u64;
                record.data = Some(c.to_vec());
            }
            (0x80, None) if !named && !resident => record.size = u64_at(&r, at + 0x30).unwrap_or(record.size),
            _ => {}
        }
        at += length;
    }
    (!record.name.is_empty()).then_some(record)
}

/// The text of a small file: UTF-16 when it starts with its mark, else as it is.
fn text_of(data: &[u8]) -> String {
    match data {
        [0xFF, 0xFE, rest @ ..] => String::from_utf16_lossy(&rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()),
        _ => String::from_utf8_lossy(data).into_owned(),
    }
}

/// What the content of a persistence file runs: the actions of a task, the text of a script.
fn runs(technique: TechniqueId, data: &[u8]) -> Vec<String> {
    let text = text_of(data);
    if technique == TechniqueId::ScheduledTasks {
        return crate::windows::eventlog::task_actions(&text);
    }
    // a shortcut and other binary files say nothing as text
    if data.contains(&0) && !data.starts_with(&[0xFF, 0xFE]) {
        return Vec::new();
    }
    let script: String = text.trim().chars().take(MAX_TEXT).collect();
    if script.is_empty() {
        Vec::new()
    } else {
        vec![script]
    }
}

/// What the carving pass needs to read the records it meets: where they are kept
/// while it runs, what the evidence already has, and where the result is left.
#[derive(Default)]
pub struct Job {
    pub records: Records,
    /// Name of the image, for the rows.
    pub source: String,
    pub known: Known,
    /// The technique `--action` asks for, if one.
    pub only: Option<String>,
    /// What came out, once the pass is over.
    pub report: Option<MftReport>,
}

/// The records one scan meets.
#[derive(Default)]
pub struct Records {
    /// Folder (record, sequence) → the folder above it and its name.
    dirs: HashMap<(u64, u16), ((u64, u16), String)>,
    /// Records of files: the folder each names and where the record is.
    files: Vec<((u64, u16), u64)>,
    /// Records that verified.
    pub valid: usize,
    /// Records not remembered because the limits were reached.
    pub over_limit: usize,
}

impl Records {
    pub fn new() -> Self {
        Self::default()
    }

    /// A window that starts with `FILE`, at `offset` of the source. Returns the
    /// size of the record when it is one: the scan goes on after it.
    pub fn offer(&mut self, offset: u64, window: &[u8]) -> Option<usize> {
        let size = file_record_size(window)?;
        self.valid += 1;
        if let Some(record) = parse_record(window) {
            if record.is_dir {
                if self.dirs.len() < MAX_DIRS {
                    self.dirs.insert((record.number, record.sequence), (record.parent, record.name));
                } else {
                    self.over_limit += 1;
                }
            } else if self.files.len() < MAX_FILES {
                self.files.push((record.parent, offset));
            } else {
                self.over_limit += 1;
            }
        }
        Some(size)
    }

    /// The path of a folder, `/`-separated, when every folder above it up to the root is known.
    fn path_of(&self, dir: (u64, u16), cache: &mut HashMap<(u64, u16), Option<String>>) -> Option<String> {
        if dir.0 == ROOT {
            return Some(String::new());
        }
        if let Some(known) = cache.get(&dir) {
            return known.clone();
        }
        // (a folder that names itself, or a ring of folders, has no path)
        cache.insert(dir, None);
        let path = self.dirs.get(&dir).and_then(|(parent, name)| self.path_of(*parent, cache).map(|above| format!("{above}/{name}")));
        cache.insert(dir, path.clone());
        path
    }

    /// Read again the records of the files that are in a persistence folder and give
    /// the ones the evidence does not already have. `source` names the image in the
    /// rows; `only` is the technique `--action` asks for, if one.
    pub fn finish(self, src: &mut dyn BlockSource, source: &str, known: &Known, only: Option<&str>) -> MftReport {
        let mut report = MftReport { valid: self.valid, dirs: self.dirs.len(), files: self.files.len(), over_limit: self.over_limit, ..Default::default() };
        let mut cache = HashMap::new();
        // the folders a persistence file can be in
        let mut homes: HashMap<(u64, u16), String> = HashMap::new();
        for dir in self.dirs.keys() {
            if let Some(path) = self.path_of(*dir, &mut cache) {
                if ["x", "x.job"].iter().any(|file| traces::surface(&format!("{path}/{file}")).is_some()) {
                    homes.insert(*dir, path);
                }
            }
        }
        report.homes = homes.len();
        let mut said: HashSet<(String, u64, u64)> = HashSet::new();
        for (parent, offset) in &self.files {
            let Some(home) = homes.get(parent) else { continue };
            let Some(record) = src.read_block(*offset, 4096).ok().and_then(|b| parse_record(&b)) else { continue };
            // (read again: it must still be the record that named this folder)
            if record.is_dir || record.parent != *parent {
                continue;
            }
            let path = format!("{home}/{}", record.name);
            let Some((technique, access)) = traces::surface(&path) else { continue };
            report.in_homes += 1;
            if only.is_some_and(|t| t != technique.label()) {
                continue;
            }
            let lower = path.to_lowercase();
            let modified = filetime_to_string(record.modified);
            if known.there.contains(&(record.number, lower.clone(), to_the_second(&modified))) {
                report.there += 1;
                continue;
            }
            if known.given.contains(&(record.number, lower.clone())) {
                report.given += 1;
                continue;
            }
            let content = record.data.as_deref().map(blockcarve::content_hash).unwrap_or(0);
            if !said.insert((lower.clone(), record.modified, content)) {
                report.repeated += 1;
                continue;
            }
            let what = if known.paths.contains(&lower) {
                "an earlier record of a file that is there"
            } else if record.in_use {
                "a file the volume no longer has"
            } else {
                "a deleted file"
            };
            let created = filetime_to_string(record.created);
            let label = match technique {
                TechniqueId::ScheduledTasks => "Scheduled Task (XML)",
                other => other.label(),
            };
            let windows_path = path.replace('/', "\\");
            let head = format!("{source}: $MFT record {} found at {offset:#x}: {windows_path}, {what}, created {}, {} bytes", record.number, if created.is_empty() { "?" } else { &created }, record.size);
            let commands = record.data.as_deref().map(|d| runs(technique, d)).unwrap_or_default();
            let rows: Vec<(String, String)> = if commands.is_empty() { vec![(format!("{head}, {NAME_ONLY_NOTE}"), windows_path.clone())] } else { commands.into_iter().map(|c| (head.clone(), c)).collect() };
            for (path, value) in rows {
                report.findings.push(Persistence {
                    timestamp: modified.clone(),
                    technique: label.to_string(),
                    path,
                    value,
                    access_gained: access.to_string(),
                    source: SOURCE_RECORD.to_string(),
                    origin: String::new(),
                    confidence: CONFIDENCE_MEDIUM.to_string(),
                    recovered_from: format!("carved:{offset:#x}"),
                });
            }
        }
        report
    }
}

/// What the `$MFT` records of a carving pass gave.
#[derive(Debug, Default)]
pub struct MftReport {
    pub valid: usize,
    /// Folders remembered.
    pub dirs: usize,
    /// Records of files remembered.
    pub files: usize,
    pub over_limit: usize,
    /// Folders where persistence files live.
    pub homes: usize,
    /// Records of files in them.
    pub in_homes: usize,
    /// Of them: the file the volume has, as it is.
    pub there: usize,
    /// Of them: a deleted record of the `$MFT` of the volume, already given.
    pub given: usize,
    /// Of them: the same record found again.
    pub repeated: usize,
    pub findings: Vec<Persistence>,
}

impl MftReport {
    /// One line for the console.
    pub fn summary_line(&self) -> String {
        let mut parts = vec![format!("{} $MFT record(s) verified", self.valid), format!("{} of folders", self.dirs), format!("{} folder(s) where persistence files live", self.homes), format!("{} record(s) of files in them", self.in_homes)];
        if self.over_limit > 0 {
            parts.push(format!("{} NOT remembered (limit reached)", self.over_limit));
        }
        if self.there > 0 {
            parts.push(format!("{} of files the volume has as they are", self.there));
        }
        if self.given > 0 {
            parts.push(format!("{} already given as deleted records of the volume", self.given));
        }
        if self.repeated > 0 {
            parts.push(format!("{} found twice", self.repeated));
        }
        parts.push(format!("{} row(s)", self.findings.len()));
        parts.join(", ")
    }
}

/// Fixtures: `$MFT` records written by hand, for the tests here and in `tests/`.
pub mod testing {
    /// One attribute whose content is in the record.
    fn resident(kind: u32, content: &[u8]) -> Vec<u8> {
        let length = (0x18 + content.len()).next_multiple_of(8);
        let mut a = vec![0u8; length];
        a[..4].copy_from_slice(&kind.to_le_bytes());
        a[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        a[0x10..0x14].copy_from_slice(&(content.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        a[0x18..0x18 + content.len()].copy_from_slice(content);
        a
    }

    /// A record of 1 KiB: number, sequence, whether it is in use and a folder, the folder
    /// it is in (record, sequence), its name, its last write, and its content when it is
    /// kept in the record (`None`: 5,000 bytes kept elsewhere).
    #[allow(clippy::too_many_arguments)]
    pub fn record(number: u32, sequence: u16, in_use: bool, is_dir: bool, parent: (u64, u16), name: &str, modified: u64, data: Option<&[u8]>) -> Vec<u8> {
        let mut r = vec![0u8; 1024];
        r[..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&((in_use as u16) | ((is_dir as u16) << 1)).to_le_bytes());
        r[0x1c..0x20].copy_from_slice(&1024u32.to_le_bytes());
        r[0x2c..0x30].copy_from_slice(&number.to_le_bytes());
        let mut times = vec![0u8; 0x30];
        times[..8].copy_from_slice(&(modified - 10_000_000).to_le_bytes());
        times[8..16].copy_from_slice(&modified.to_le_bytes());
        let mut file_name = vec![0u8; 0x42];
        file_name[..8].copy_from_slice(&(parent.0 | (parent.1 as u64) << 48).to_le_bytes());
        file_name[8..16].copy_from_slice(&(modified - 10_000_000).to_le_bytes());
        file_name[0x10..0x18].copy_from_slice(&modified.to_le_bytes());
        file_name[0x30..0x38].copy_from_slice(&(data.map(|d| d.len() as u64).unwrap_or(5000)).to_le_bytes());
        file_name[0x40] = name.encode_utf16().count() as u8;
        file_name[0x41] = 1;
        file_name.extend(name.encode_utf16().flat_map(|u| u.to_le_bytes()));
        let mut attributes = resident(0x10, &times);
        attributes.extend(resident(0x30, &file_name));
        match data {
            Some(d) if !is_dir => attributes.extend(resident(0x80, d)),
            None if !is_dir => {
                // kept elsewhere: a header that says so and how long it is
                let mut a = vec![0u8; 0x48];
                a[..4].copy_from_slice(&0x80u32.to_le_bytes());
                a[4..8].copy_from_slice(&0x48u32.to_le_bytes());
                a[8] = 1;
                a[0x30..0x38].copy_from_slice(&5000u64.to_le_bytes());
                attributes.extend(a);
            }
            _ => {}
        }
        attributes.extend(0xffff_ffffu32.to_le_bytes());
        attributes.extend([0u8; 4]);
        assert!(0x38 + attributes.len() <= 1024 - 2, "the record of the test does not fit");
        r[0x38..0x38 + attributes.len()].copy_from_slice(&attributes);
        r[0x18..0x1c].copy_from_slice(&((0x38 + attributes.len()) as u32).to_le_bytes());
        // the update sequence: the last two bytes of each sector go to the header
        r[0x30..0x32].copy_from_slice(&[0x07, 0x00]);
        for sector in 1..3 {
            let end = sector * 512;
            let saved = [r[end - 2], r[end - 1]];
            r[0x30 + 2 * sector..0x32 + 2 * sector].copy_from_slice(&saved);
            r[end - 2..end].copy_from_slice(&[0x07, 0x00]);
        }
        r
    }

    /// The folders from the root down to `\Windows\System32\Tasks`, as records 100 to 102.
    pub fn tasks_tree() -> Vec<Vec<u8>> {
        const T: u64 = 134_073_000_000_000_000;
        vec![record(100, 1, true, true, (5, 5), "Windows", T, None), record(101, 1, true, true, (100, 1), "System32", T, None), record(102, 3, true, true, (101, 1), "Tasks", T, None)]
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    const T: u64 = 134_073_000_000_000_000; // 2025-11-11 02:00:00

    struct Bytes(Vec<u8>);

    impl BlockSource for Bytes {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn label(&self) -> &str {
            "bytes"
        }
        fn read_block(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, blockcarve::source::BlockError> {
            let start = (offset as usize).min(self.0.len());
            Ok(self.0[start..(start + len).min(self.0.len())].to_vec())
        }
    }

    const TASK: &str = "<?xml version=\"1.0\"?><Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions><Exec><Command>C:\\Users\\Public\\run.exe</Command><Arguments>-q</Arguments></Exec></Actions></Task>";

    /// Lay the records one after the other, offer each, and finish.
    fn carve(records: &[Vec<u8>], known: &Known, only: Option<&str>) -> MftReport {
        let mut all = Records::new();
        let bytes: Vec<u8> = records.concat();
        for (i, r) in records.iter().enumerate() {
            assert_eq!(all.offer((i * 1024) as u64, r), Some(1024), "record {i}");
        }
        all.finish(&mut Bytes(bytes), "disk.raw", known, only)
    }

    #[test]
    fn a_record_gives_its_name_its_folder_its_times_and_its_content() {
        let r = parse_record(&record(300, 4, false, false, (102, 3), "Updater", T, Some(b"abc"))).expect("a record");
        assert_eq!((r.number, r.sequence, r.in_use, r.is_dir, r.parent), (300, 4, false, false, (102, 3)));
        assert_eq!((r.name.as_str(), r.modified, r.created, r.size, r.data.as_deref()), ("Updater", T, T - 10_000_000, 3, Some(&b"abc"[..])));
        let elsewhere = parse_record(&record(301, 1, true, false, (102, 3), "Big", T, None)).unwrap();
        assert_eq!((elsewhere.size, elsewhere.data), (5000, None));
        // a sector whose last bytes are not the ones the header says: not a record
        let mut torn = record(300, 4, false, false, (102, 3), "Updater", T, Some(b"abc"));
        torn[510] ^= 1;
        assert!(parse_record(&torn).is_none());
        assert!(parse_record(&[0x41u8; 1024]).is_none() && parse_record(b"FILE").is_none());
    }

    #[test]
    fn a_file_of_a_persistence_folder_is_a_row_with_what_it_ran() {
        let mut records = tasks_tree();
        let mut xml = vec![0xFF, 0xFE];
        xml.extend(TASK.encode_utf16().flat_map(|u| u.to_le_bytes()));
        records.push(record(300, 4, false, false, (102, 3), "Updater", T + 600_000_000, Some(&xml)));
        // one whose content is kept elsewhere, and a file of another folder
        records.push(record(301, 1, true, false, (102, 3), "Big", T, None));
        records.push(record(302, 1, false, false, (101, 1), "cmd.exe", T, Some(b"MZ")));
        let report = carve(&records, &Known::default(), None);
        assert_eq!((report.valid, report.dirs, report.homes, report.in_homes), (6, 3, 1, 2), "{report:?}");
        let f = &report.findings;
        assert_eq!(f.len(), 2, "{f:#?}");
        assert_eq!((f[0].technique.as_str(), f[0].value.as_str(), f[0].timestamp.as_str()), ("Scheduled Task (XML)", r"C:\Users\Public\run.exe -q", "2025-11-11 02:01:00.000"));
        assert_eq!((f[0].source.as_str(), f[0].confidence.as_str(), f[0].recovered_from.as_str()), ("carved:mft", "medium", "carved:0xc00"));
        assert_eq!(f[0].path, r"disk.raw: $MFT record 300 found at 0xc00: \Windows\System32\Tasks\Updater, a deleted file, created 2025-11-11 02:00:59.000, 392 bytes");
        assert_eq!(f[1].value, r"\Windows\System32\Tasks\Big");
        assert!(f[1].path.ends_with(", a file the volume no longer has, created 2025-11-11 01:59:59.000, 5000 bytes, content not in the record"), "{}", f[1].path);
    }

    #[test]
    fn what_the_volume_has_or_already_gave_is_not_said_again() {
        let mut records = tasks_tree();
        records.push(record(300, 4, true, false, (102, 3), "Kept", T, None));
        records.push(record(301, 2, false, false, (102, 3), "GivenAsDeleted", T, None));
        records.push(record(300, 3, false, false, (102, 3), "Kept", T - 864_000_000_000, None));
        records.push(record(300, 4, true, false, (102, 3), "Kept", T, None));
        let mut known = Known::default();
        known.there.insert((300, "/windows/system32/tasks/kept".into(), "2025-11-11 02:00:00".into()));
        known.paths.insert("/windows/system32/tasks/kept".into());
        known.given.insert((301, "/windows/system32/tasks/givenasdeleted".into()));
        let report = carve(&records, &known, None);
        assert_eq!((report.in_homes, report.there, report.given, report.findings.len()), (4, 2, 1, 1), "{report:?}");
        // the record the file had a day before is another thing
        assert!(report.findings[0].path.contains("an earlier record of a file that is there"), "{}", report.findings[0].path);
        assert_eq!(report.findings[0].timestamp, "2025-11-10 02:00:00.000");
    }

    #[test]
    fn a_folder_whose_record_was_used_again_is_not_the_folder_of_the_file() {
        let mut records = tasks_tree();
        // names record 102 as it was two uses ago: that folder is not known
        records.push(record(300, 1, false, false, (102, 1), "Old", T, None));
        // a folder that names itself
        records.push(record(400, 1, true, true, (400, 1), "Ring", T, None));
        records.push(record(401, 1, false, false, (400, 1), "x.job", T, None));
        let report = carve(&records, &Known::default(), None);
        assert_eq!((report.homes, report.in_homes, report.findings.len()), (1, 0, 0), "{report:?}");
    }

    #[test]
    fn a_script_gives_its_text_and_another_technique_asked_for_gives_nothing() {
        let mut records = vec![
            record(100, 1, true, true, (5, 5), "ProgramData", T, None),
            record(101, 1, true, true, (100, 1), "Microsoft", T, None),
            record(102, 1, true, true, (101, 1), "Windows", T, None),
            record(103, 1, true, true, (102, 1), "Start Menu", T, None),
            record(104, 1, true, true, (103, 1), "Programs", T, None),
            record(105, 1, true, true, (104, 1), "StartUp", T, None),
        ];
        records.push(record(300, 1, false, false, (105, 1), "go.bat", T, Some(b"start C:\\Users\\Public\\payload.exe --quiet\r\n")));
        records.push(record(301, 1, false, false, (105, 1), "link.lnk", T, Some(&[0x4c, 0, 0, 0, 1, 0x14, 2, 0])));
        let report = carve(&records, &Known::default(), None);
        let f = &report.findings;
        assert_eq!(f.len(), 2, "{f:#?}");
        assert_eq!((f[0].technique.as_str(), f[0].value.as_str()), ("Startup Folder", r"start C:\Users\Public\payload.exe --quiet"));
        assert!(f[1].path.ends_with(NAME_ONLY_NOTE) && f[1].value.ends_with(r"\StartUp\link.lnk"), "{:?}", f[1]);
        assert!(carve(&records, &Known::default(), Some("Scheduled Task")).findings.is_empty());
    }

    #[test]
    fn the_summary_says_what_was_left_out() {
        let r = MftReport { valid: 1000, dirs: 90, files: 900, over_limit: 2, homes: 3, in_homes: 12, there: 8, given: 2, repeated: 1, findings: Vec::new() };
        let s = r.summary_line();
        for part in ["1000 $MFT record(s) verified", "90 of folders", "3 folder(s) where persistence files live", "12 record(s) of files in them", "2 NOT remembered (limit reached)", "8 of files the volume has as they are", "2 already given as deleted records of the volume", "1 found twice", "0 row(s)"] {
            assert!(s.contains(part), "{part}: {s}");
        }
    }
}
