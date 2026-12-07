//! What an initramfs holds that runs before the system is there.
//!
//! `/boot/initrd.img-*` (Debian, Ubuntu) and `/boot/initramfs-*.img` (Red
//! Hat, SUSE, Arch) are what the kernel unpacks into memory and runs first:
//! one cpio archive after another, the later ones often compressed. Whatever
//! is written there runs as root at every boot, before the disk is mounted,
//! and no package manager checks it.
//!
//! The archives are read as the kernel reads them, in order, each one written
//! over what the ones before left. What is said:
//!
//! - each script the archive is told to run: the hooks of initramfs-tools
//!   (`scripts/<phase>/<name>`) and of dracut (`lib/dracut/hooks/<phase>/*.sh`);
//! - a library forced into every program of the archive (`etc/ld.so.preload`);
//! - a file given more than once with different contents: the last is the one
//!   that is used, and adding an archive at the end of the file is how a file
//!   of an initramfs is replaced without building it again.
//!
//! Nothing is unpacked to disk: the archives go through memory, and only the
//! scripts are kept.

use std::collections::{HashMap, HashSet};
use std::hash::Hasher;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;

use super::extra::{cut, doing_lines, row, QUOTED_LINES};
use crate::errors::FaramirError;
use crate::event::Event;
use crate::parsers::linux::error::LinuxPersistenceError;
use crate::windows::diag;

/// No initramfs is this large.
pub const MAX_INITRAMFS_BYTES: u64 = 2 << 30;
/// What a file of the archive that is kept can be: a script is not larger.
const MAX_KEPT: u64 = 512 << 10;
/// What the archives can hold once unpacked: more is not an initramfs.
const MAX_UNPACKED: u64 = 16 << 30;
/// How many entries are remembered.
const MAX_ENTRIES: usize = 400_000;
/// The header of an entry (`newc`): the magic and thirteen numbers of eight hex digits.
const HEADER: usize = 110;
/// The most a block of the LZ4 the kernel reads unpacks to.
const LZ4_BLOCK: usize = 8 << 20;

/// A file of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// Which archive of the file it is in, counted from 1.
    pub archive: usize,
    pub mode: u32,
    pub mtime: u64,
    pub size: u64,
    /// Of its contents: to tell two files of the same name apart.
    pub hash: u64,
    /// Its contents, when it is one of the files that are read.
    pub text: Option<Vec<u8>>,
}

impl Entry {
    fn is_file(&self) -> bool {
        self.mode & 0o170000 == 0o100000
    }

    fn is_link(&self) -> bool {
        self.mode & 0o170000 == 0o120000
    }
}

/// The name of an entry as a path inside the archive: no `./`, no leading `/`.
fn plain(name: &str) -> &str {
    name.trim_start_matches("./").trim_start_matches('/')
}

/// A script the archive runs on its own: a hook of initramfs-tools or of dracut.
pub fn is_hook(name: &str) -> bool {
    let n = plain(name);
    let parts: Vec<&str> = n.split('/').collect();
    (parts.len() == 3 && parts[0] == "scripts" && parts[2] != "ORDER") || (n.contains("lib/dracut/hooks/") && n.ends_with(".sh"))
}

fn is_preload(name: &str) -> bool {
    plain(name) == "etc/ld.so.preload"
}

enum State {
    /// Between entries, and between archives: zeros.
    Between,
    Header,
    Name { size: u64, mode: u32, mtime: u64, need: usize, name_len: usize },
    Data { left: u64 },
    Skip(usize),
}

/// The entries of the archives, as their bytes arrive.
pub struct Unpacker {
    state: State,
    pending: Vec<u8>,
    /// Bytes of this stream taken so far.
    pos: u64,
    /// Where the entry being read starts.
    mark: u64,
    archive: usize,
    open: bool,
    current: Option<(Entry, std::collections::hash_map::DefaultHasher)>,
    total: u64,
    pub entries: Vec<Entry>,
    /// Where in the stream something that is not an archive starts.
    pub stopped: Option<u64>,
    /// Why the stream could not be read to its end.
    pub bad: Option<String>,
}

impl Default for Unpacker {
    fn default() -> Self {
        Unpacker { state: State::Between, pending: Vec::new(), pos: 0, mark: 0, archive: 0, open: false, current: None, total: 0, entries: Vec::new(), stopped: None, bad: None }
    }
}

fn hex(b: &[u8]) -> Option<u64> {
    u64::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok()
}

impl Unpacker {
    /// A new stream starts: what follows is counted from zero.
    fn new_stream(&mut self) {
        self.state = State::Between;
        self.pending.clear();
        self.pos = 0;
        self.stopped = None;
        self.open = false;
        self.current = None;
    }

    /// Whether the stream ended inside an entry.
    fn cut(&self) -> bool {
        !matches!(self.state, State::Between) || self.open
    }

    fn fail(&mut self, why: String) {
        self.bad = Some(why);
        self.stopped = Some(self.mark);
    }

    fn finish_entry(&mut self) {
        if let Some((mut e, h)) = self.current.take() {
            e.hash = h.finish();
            if (e.is_file() || e.is_link()) && self.entries.len() < MAX_ENTRIES {
                self.entries.push(e);
            }
        }
    }

    pub fn feed(&mut self, mut d: &[u8]) {
        while !d.is_empty() && self.stopped.is_none() {
            match self.state {
                State::Between => {
                    let zeros = d.iter().take_while(|b| **b == 0).count();
                    self.pos += zeros as u64;
                    d = &d[zeros..];
                    if !d.is_empty() {
                        self.mark = self.pos;
                        self.pending.clear();
                        self.state = State::Header;
                    }
                }
                State::Header => {
                    let n = (HEADER - self.pending.len()).min(d.len());
                    self.pending.extend_from_slice(&d[..n]);
                    self.pos += n as u64;
                    d = &d[n..];
                    let seen = self.pending.len().min(6);
                    if self.pending[..seen] != b"070701"[..seen] && self.pending[..seen] != b"070702"[..seen] {
                        if self.open {
                            self.fail(format!("what is at offset {} of archive {} is not an entry", self.mark, self.archive));
                        } else {
                            // not an archive: whoever feeds the bytes looks at what it is
                            self.stopped = Some(self.mark);
                        }
                        continue;
                    }
                    if self.pending.len() < HEADER {
                        continue;
                    }
                    let field = |i: usize| hex(&self.pending[6 + 8 * i..14 + 8 * i]);
                    let (Some(mode), Some(mtime), Some(size), Some(name_len)) = (field(1), field(5), field(6), field(11)) else {
                        self.fail(format!("the entry at offset {} has a header that is not numbers", self.mark));
                        continue;
                    };
                    if name_len == 0 || name_len > 4096 {
                        self.fail(format!("the entry at offset {} has a name of {name_len} bytes", self.mark));
                        continue;
                    }
                    if !self.open {
                        self.open = true;
                        self.archive += 1;
                    }
                    let name_len = name_len as usize;
                    let need = name_len + (4 - (HEADER + name_len) % 4) % 4;
                    self.pending.clear();
                    self.state = State::Name { size, mode: mode as u32, mtime, need, name_len };
                }
                State::Name { size, mode, mtime, need, name_len } => {
                    let n = (need - self.pending.len()).min(d.len());
                    self.pending.extend_from_slice(&d[..n]);
                    self.pos += n as u64;
                    d = &d[n..];
                    if self.pending.len() < need {
                        continue;
                    }
                    let raw = &self.pending[..name_len];
                    let name = String::from_utf8_lossy(raw.split(|b| *b == 0).next().unwrap_or(raw)).to_string();
                    if name == "TRAILER!!!" {
                        // the archive ends: another may follow, after zeros
                        self.open = false;
                        self.state = State::Between;
                        continue;
                    }
                    let keep = mode & 0o170000 == 0o100000 && size <= MAX_KEPT && (is_hook(&name) || is_preload(&name));
                    let entry = Entry { name, archive: self.archive, mode, mtime, size, hash: 0, text: keep.then(Vec::new) };
                    self.current = Some((entry, std::collections::hash_map::DefaultHasher::new()));
                    if size == 0 {
                        self.finish_entry();
                        self.state = State::Between;
                    } else {
                        self.state = State::Data { left: size };
                    }
                }
                State::Data { left } => {
                    let n = left.min(d.len() as u64) as usize;
                    if let Some((e, h)) = &mut self.current {
                        h.write(&d[..n]);
                        if let Some(t) = &mut e.text {
                            t.extend_from_slice(&d[..n]);
                        }
                    }
                    self.pos += n as u64;
                    d = &d[n..];
                    let left = left - n as u64;
                    if left > 0 {
                        self.state = State::Data { left };
                        continue;
                    }
                    let size = self.current.as_ref().map(|(e, _)| e.size).unwrap_or(0);
                    self.finish_entry();
                    self.state = State::Skip(((4 - size % 4) % 4) as usize);
                }
                State::Skip(left) => {
                    let n = left.min(d.len());
                    self.pos += n as u64;
                    d = &d[n..];
                    self.state = if left == n { State::Between } else { State::Skip(left - n) };
                }
            }
        }
    }
}

impl Write for Unpacker {
    fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
        self.total += d.len() as u64;
        if self.total > MAX_UNPACKED {
            return Err(std::io::Error::other("more than an initramfs unpacks to"));
        }
        self.feed(d);
        Ok(d.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// How the bytes at the start of `b` are packed, when it is a way that is known.
fn packing(b: &[u8]) -> Option<&'static str> {
    let is = |magic: &[u8]| b.starts_with(magic);
    if is(b"07070") {
        Some("cpio")
    } else if is(&[0x1F, 0x8B]) {
        Some("gzip")
    } else if is(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some("zstd")
    } else if is(&[0xFD, b'7', b'z', b'X', b'Z', 0]) {
        Some("xz")
    } else if is(&[0x5D, 0, 0]) {
        Some("lzma")
    } else if is(&[0x02, 0x21, 0x4C, 0x18]) {
        Some("lz4")
    } else if is(b"BZh") {
        Some("bzip2")
    } else if is(&[0x89, b'L', b'Z', b'O']) {
        Some("lzo")
    } else {
        None
    }
}

/// The blocks of an LZ4 stream as the kernel reads it (the "legacy" format):
/// the magic, then each block with its packed size before it. Returns how
/// many bytes of `b` the stream takes.
fn unpack_lz4(b: &[u8], out: &mut Unpacker) -> Result<usize, String> {
    const MAGIC: u32 = 0x184C_2102;
    let word = |at: usize| b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let mut p = 4;
    while let Some(size) = word(p) {
        if size == MAGIC {
            p += 4;
            continue;
        }
        let size = size as usize;
        // (a size no block has: the stream ended before, and something else follows)
        if size == 0 || size > LZ4_BLOCK + LZ4_BLOCK / 255 + 16 || p + 4 + size > b.len() {
            break;
        }
        let block = lz4_flex::block::decompress(&b[p + 4..p + 4 + size], LZ4_BLOCK).map_err(|e| format!("an LZ4 block at offset {p} does not unpack: {e}"))?;
        out.write_all(&block).map_err(|e| e.to_string())?;
        p += 4 + size;
    }
    Ok(p)
}

/// The entries of every archive of an initramfs, and what could not be read of it.
pub fn unpack(data: &[u8]) -> (Vec<Entry>, Vec<String>) {
    let mut u = Unpacker::default();
    let mut problems = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let zeros = data[at..].iter().take_while(|b| **b == 0).count();
        at += zeros;
        if at >= data.len() {
            break;
        }
        let rest = &data[at..];
        u.new_stream();
        let took: Result<usize, String> = match packing(rest) {
            Some("cpio") => {
                u.feed(rest);
                Ok(u.stopped.map(|s| s as usize).unwrap_or(rest.len()))
            }
            Some("gzip") => {
                let mut dec = flate2::bufread::GzDecoder::new(rest);
                std::io::copy(&mut dec, &mut u).map(|_| rest.len() - dec.into_inner().len()).map_err(|e| format!("the gzip stream at offset {at} does not unpack to its end: {e}"))
            }
            Some("zstd") => match zstd::stream::read::Decoder::with_buffer(rest) {
                Ok(dec) => {
                    let mut dec = dec.single_frame();
                    std::io::copy(&mut dec, &mut u).map(|_| rest.len() - dec.finish().len()).map_err(|e| format!("the zstd stream at offset {at} does not unpack to its end: {e}"))
                }
                Err(e) => Err(format!("the zstd stream at offset {at}: {e}")),
            },
            Some(way @ ("xz" | "lzma")) => {
                let mut r = rest;
                let done = if way == "xz" { lzma_rs::xz_decompress(&mut r, &mut u) } else { lzma_rs::lzma_decompress(&mut r, &mut u) };
                done.map(|_| rest.len() - r.len()).map_err(|e| format!("the {way} stream at offset {at} does not unpack to its end: {e:?}"))
            }
            Some("lz4") => unpack_lz4(rest, &mut u),
            Some(way) => Err(format!("what is at offset {at} is packed with {way}, which is not read")),
            None => Err(format!("what is at offset {at} is neither an archive nor a way of packing one that is known")),
        };
        if let Some(why) = u.bad.take() {
            problems.push(why);
            break;
        }
        match took {
            Ok(n) if n > 0 => {
                if u.cut() && u.stopped.is_none() {
                    problems.push(format!("the archive that starts at offset {at} ends inside an entry"));
                    break;
                }
                at += n;
            }
            Ok(_) => {
                problems.push(format!("what is at offset {at} is not an archive"));
                break;
            }
            Err(why) => {
                problems.push(why);
                break;
            }
        }
    }
    (u.entries, problems)
}

fn time_text(secs: u64) -> Option<String> {
    (secs > 0).then(|| chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0).map(|t| t.format(crate::windows::techniques::FORMAT_DATE).to_string())).flatten()
}

/// The rows of the entries of an initramfs cited as `cited`.
pub fn findings(entries: &[Entry], path: &Path, computer: &str, cited: &str) -> Vec<Event> {
    let mut out = Vec::new();
    let mut push = |e: &Entry, artifact: &str, process: String, command: String| {
        let mut ev = row(path, computer, artifact, "root", process, command);
        if let Some(t) = time_text(e.mtime) {
            ev.timestamp = t;
        }
        out.push(ev);
    };
    // the last one of each name is the one that is there when the archives are unpacked
    let mut last: HashMap<&str, &Entry> = HashMap::new();
    let mut replaced: Vec<(&Entry, &Entry)> = Vec::new();
    for e in entries {
        if let Some(before) = last.insert(plain(&e.name), e) {
            if before.hash != e.hash || before.size != e.size || before.is_link() != e.is_link() {
                replaced.push((before, e));
            }
        }
    }
    let mut names: Vec<&&str> = last.keys().collect();
    names.sort();
    for name in names {
        let e = last[*name];
        let Some(text) = e.text.as_ref().map(|t| String::from_utf8_lossy(t).to_string()) else { continue };
        let lines = doing_lines(&text);
        let file = name.rsplit('/').next().unwrap_or(name).to_string();
        if is_preload(name) {
            for lib in lines {
                push(e, "linux:initramfs:preload", lib.clone(), format!("Initramfs Preload [{cited}!{name}]: {} is loaded into every program the initramfs runs", cut(&lib)));
            }
        } else if !lines.is_empty() {
            let what = if text.bytes().take(4096).any(|b| b == 0) {
                "a binary, not a script".to_string()
            } else if lines.len() <= QUOTED_LINES {
                lines.iter().map(|l| cut(l)).collect::<Vec<_>>().join("; ")
            } else {
                format!("{} lines", lines.len())
            };
            push(e, "linux:initramfs:script", file, format!("Initramfs Script [{cited}!{name}]: {what}"));
        }
    }
    for (before, after) in replaced {
        let name = plain(&after.name);
        let kind = |e: &Entry| if e.is_link() { "a link".to_string() } else { format!("{} bytes", e.size) };
        let where_ = if before.archive == after.archive { format!("twice in archive {}", after.archive) } else { format!("in archive {} and again in archive {}", before.archive, after.archive) };
        push(after, "linux:initramfs:file_replaced", name.to_string(), format!("Initramfs File Replaced [{cited}!{name}]: given {where_} ({} then {}); the last is the one the kernel leaves", kind(before), kind(after)));
    }
    out
}

/// The same archive under another name of the same folder (`initrd.img.old`,
/// a link that was copied as a file) is read once.
static READ: Mutex<Option<HashSet<(String, u64, u64)>>> = Mutex::new(None);

fn already_read(path: &Path, data: &[u8]) -> bool {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    h.write(&data[..data.len().min(1 << 20)]);
    h.write(&data[data.len().saturating_sub(1 << 20)..]);
    let key = (path.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(), data.len() as u64, h.finish());
    let mut seen = READ.lock().unwrap_or_else(|e| e.into_inner());
    !seen.get_or_insert_with(HashSet::new).insert(key)
}

/// Whether a file is an initramfs by where it is and what it is called.
pub fn is_initramfs(path: &str) -> bool {
    let p = path.replace('\\', "/");
    let name = p.rsplit('/').next().unwrap_or("");
    let in_boot = p.contains("/boot/") || p.starts_with("boot/");
    in_boot && (name.starts_with("initrd") || name.starts_with("initramfs")) && !name.ends_with(".sig")
}

pub fn parse(path: &Path, computer: &str) -> Result<Vec<Event>, LinuxPersistenceError> {
    let cited = super::evidence_path(path);
    let len = std::fs::metadata(path).map_err(|_| LinuxPersistenceError::FileNotFound(path.display().to_string()))?.len();
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_INITRAMFS_BYTES {
        diag::record(FaramirError::InitramfsUnreadable(format!("{cited}: {len} bytes, too large to be an initramfs, not read")));
        return Ok(Vec::new());
    }
    let mut data = Vec::new();
    std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut data)).map_err(|_| LinuxPersistenceError::FileNotFound(path.display().to_string()))?;
    if already_read(path, &data) {
        return Ok(Vec::new());
    }
    let (entries, problems) = unpack(&data);
    drop(data);
    for p in problems {
        diag::record(FaramirError::InitramfsUnreadable(format!("{cited}: {p}; {} file(s) were read before it", entries.len())));
    }
    Ok(findings(&entries, path, computer, &cited))
}

/// Fixtures: archives written entry by entry, for the tests here and in `tests/`.
pub mod testing {
    /// One entry of a `newc` archive.
    pub fn entry(name: &str, mode: u32, mtime: u64, data: &[u8]) -> Vec<u8> {
        let mut b = format!("070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}", 1, mode, 0, 0, 1, mtime, data.len(), 0, 0, 0, 0, name.len() + 1, 0).into_bytes();
        b.extend(name.bytes());
        b.push(0);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b.extend(data);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    /// An archive of regular files `(name, contents)`, with its trailer, padded to 512 bytes as cpio pads.
    pub fn archive(files: &[(&str, &str)]) -> Vec<u8> {
        let mut b: Vec<u8> = files.iter().flat_map(|(n, d)| entry(n, 0o100755, 1_762_826_400, d.as_bytes())).collect();
        b.extend(entry("TRAILER!!!", 0, 0, b""));
        while !b.len().is_multiple_of(512) {
            b.push(0);
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn the_scripts_an_archive_runs_on_its_own() {
        for (n, yes) in [
            ("scripts/local-top/cryptroot", true),
            ("./scripts/init-bottom/udev", true),
            ("scripts/init-bottom/ORDER", false),
            ("scripts/functions", false),
            ("scripts/local-top/sub/x", false),
            ("usr/lib/dracut/hooks/pre-pivot/99-x.sh", true),
            ("lib/dracut/hooks/cmdline/30-parse.sh", true),
            ("usr/lib/dracut/hooks/pre-pivot/readme", false),
            ("init", false),
            ("usr/bin/sh", false),
        ] {
            assert_eq!(is_hook(n), yes, "{n}");
        }
        assert!(is_initramfs("/boot/initrd.img-6.8.0-31-generic") && is_initramfs(r"C:\t\[root]\boot\initramfs-5.14.0.img") && is_initramfs("boot/initrd.img.old"));
        assert!(!is_initramfs("/boot/vmlinuz-6.8.0") && !is_initramfs("/home/a/initrd.img") && !is_initramfs("/boot/initrd.img.sig"));
    }

    #[test]
    fn the_entries_arrive_whole_however_the_bytes_are_cut() {
        let a = archive(&[("scripts/local-top/a", "#!/bin/sh\n/bin/true\n"), ("usr/bin/x", "0123456789"), ("empty", "")]);
        let (whole, problems) = unpack(&a);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(whole.iter().map(|e| (e.name.as_str(), e.size, e.archive)).collect::<Vec<_>>(), vec![("scripts/local-top/a", 20, 1), ("usr/bin/x", 10, 1), ("empty", 0, 1)]);
        assert_eq!(whole[0].text.as_deref(), Some(&b"#!/bin/sh\n/bin/true\n"[..]));
        assert_eq!(whole[1].text, None, "only the scripts are kept");
        for step in [1, 3, 7, 110, 113] {
            let mut u = Unpacker::default();
            for piece in a.chunks(step) {
                u.feed(piece);
            }
            assert_eq!(u.entries, whole, "fed {step} bytes at a time");
            assert!(!u.cut());
        }
    }

    #[test]
    fn what_is_not_an_archive_is_said_and_the_rest_is_kept() {
        let mut a = archive(&[("scripts/init-top/a", "x\n")]);
        a.extend(b"this is not an archive");
        let (entries, problems) = unpack(&a);
        assert_eq!((entries.len(), problems.len()), (1, 1), "{problems:?}");
        assert!(problems[0].contains("neither an archive"), "{problems:?}");
        // cut inside an entry
        let whole = archive(&[("scripts/init-top/a", "x\n"), ("scripts/init-top/b", "0123456789abcdef")]);
        let (entries, problems) = unpack(&whole[..200]);
        assert_eq!(entries.len(), 1);
        assert!(problems[0].contains("ends inside an entry"), "{problems:?}");
        // a header that is not numbers, a packing that is not read
        let mut bad = entry("a", 0o100644, 1, b"x");
        bad[20] = b'Z';
        assert!(unpack(&bad).1[0].contains("not numbers"));
        assert!(unpack(b"BZh91AY&SY").1[0].contains("bzip2"));
        assert_eq!(unpack(&[]), (vec![], vec![]));
        assert_eq!(unpack(&[0; 64]), (vec![], vec![]));
    }
}
