//! What the log of an NTFS volume (`$LogFile`) says of files that came and went.
//!
//! NTFS writes every change to its own structures in a log before it makes
//! it: a file record written anew, a name put in the index of a folder or
//! taken out of it, a record given back. The log is a ring (64 MB on most
//! volumes) and holds the last hours of a busy system, the last days of a
//! quiet one. It is not the change journal (`$UsnJrnl`): it is always there,
//! it cannot be turned off, and deleting the change journal does not touch
//! it.
//!
//! What it gives for a file: its name, the folder it is in, the times and the
//! size its folder's index had for it, and that its name was removed and its
//! record given back. What it does not give: when. A log record has no time
//! of its own. The file record of a new file has the moment it was created,
//! so every creation in the log is a clock, and a deletion happened between
//! the creation logged before it and the one logged after it. Nor does it
//! give content: NTFS logs what it does to its structures, not what a file
//! holds.
//!
//! The layout. Two restart pages (`RSTR`), then pages of records (`RCRD`,
//! 4096 bytes, the last two bytes of each sector kept in the header as in a
//! file record). A record has a 48-byte header that starts with its number
//! (the LSN), and the LSN says where the record is: its low bits are the
//! offset in the file divided by eight. That is what a record is known by
//! here, on any page, with no need to follow the log from its start. A
//! record that does not fit in its page goes on in the data of the next one.
//! The first pages after the restart pages (2 in log version 1.1, 32 in 2.0)
//! hold copies of pages whose place is elsewhere: their records say so
//! themselves and are read as they are.
//!
//! This module reads the bytes and says what happened to which name. Which
//! of it is persistence, and where a folder is, is `traces`'.

use std::collections::{HashMap, HashSet};

/// Largest log read (the default is 64 MB; `chkdsk /L` can make it bigger).
pub const MAX_LOG_BYTES: u64 = 256 << 20;
/// Largest record believed.
const MAX_RECORD: usize = 4 << 20;
const SECTOR: usize = 512;
const RECORD_HEADER: usize = 0x30;
/// The record of the root folder of a volume.
pub const ROOT_RECORD: u64 = 5;

const OP_INIT_FILE_RECORD: u16 = 2;
const OP_DEALLOCATE_FILE_RECORD: u16 = 3;
const OP_ADD_INDEX_ROOT: u16 = 12;
const OP_DELETE_INDEX_ROOT: u16 = 13;
const OP_ADD_INDEX_ALLOCATION: u16 = 14;
const OP_DELETE_INDEX_ALLOCATION: u16 = 15;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A file or a folder as a log record names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// `$MFT` record number and the sequence the record had.
    pub record: u64,
    pub sequence: u16,
    /// Record and sequence of the folder it is in.
    pub parent: (u64, u16),
    pub name: String,
    pub is_dir: bool,
    /// FILETIMEs and size, as the record or the index of the folder had them.
    pub created: u64,
    pub modified: u64,
    pub size: u64,
}

/// What a log record did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// A file record was written anew: a file or a folder was created.
    Born(Name),
    /// A name was put in the index of its folder.
    Added(Name),
    /// A name was taken out of the index of its folder.
    Removed(Name),
    /// A file record was given back.
    Freed(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub lsn: u64,
    pub what: What,
}

/// A log, read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LogRead {
    /// Major and minor version of the log (1.1, 2.0); 0.0 when no restart page says.
    pub version: (u16, u16),
    /// Pages of records, and those of them whose sector check fails.
    pub pages: usize,
    pub bad_pages: usize,
    /// Records read whole, and records whose end is on a page that is gone.
    pub records: u64,
    pub cut: u64,
    /// What they did to names, in the order of the log.
    pub events: Vec<Event>,
}

struct Layout {
    page: usize,
    /// Where the records of a page start.
    data: usize,
    /// Bits of an LSN that say where the record is.
    file_bits: u32,
    /// The first page that is in its own place: where the ring goes on after its end.
    first: usize,
    version: (u16, u16),
}

fn layout(log: &[u8]) -> Option<Layout> {
    let by_length = (u64::BITS - (log.len() as u64).leading_zeros()).saturating_sub(3).max(1);
    for at in [0usize, 0x1000, 0x2000] {
        let Some(p) = log.get(at..at + 0x200) else { continue };
        if &p[..4] != b"RSTR" {
            continue;
        }
        let page = u32_at(p, 0x14)? as usize;
        let area = u16_at(p, 0x18)? as usize;
        if !page.is_power_of_two() || !(SECTOR..=0x10000).contains(&page) || area + 0x28 > p.len() {
            continue;
        }
        let version = (u16_at(p, 0x1c)?, u16_at(p, 0x1a)?);
        let seq_bits = u32_at(p, area + 0x10)?;
        let file_bits = if (30..64).contains(&seq_bits) && (1u64 << (67 - seq_bits).min(63)) >= log.len() as u64 { 64 - seq_bits } else { by_length };
        let data = u16_at(p, area + 0x26)? as usize;
        let data = if (0x28..=0x100).contains(&data) && data.is_multiple_of(8) { data } else { 0x40 };
        // the pages after the two restart pages are copies of pages whose place is elsewhere
        let copies = if version.0 >= 2 { 32 } else { 2 };
        return Some(Layout { page, data, file_bits, first: 2 + copies, version });
    }
    // no restart page: a log is still read when its pages are there
    let any = (0..log.len() / 0x1000).any(|p| &log[p * 0x1000..p * 0x1000 + 4] == b"RCRD");
    any.then_some(Layout { page: 0x1000, data: 0x40, file_bits: by_length, first: 4, version: (0, 0) })
}

/// Puts back the last two bytes of every sector of a page, when all of them
/// carry the mark the header says. `false` when the page is no record page or
/// a sector of it is of another time.
fn fix_up(page: &mut [u8]) -> bool {
    if &page[..4] != b"RCRD" {
        return false;
    }
    let (Some(usa), Some(count)) = (u16_at(page, 4), u16_at(page, 6)) else { return false };
    let (usa, count) = (usa as usize, count as usize);
    if count != page.len() / SECTOR + 1 || usa + 2 * count > SECTOR - 2 {
        return false;
    }
    let mark = [page[usa], page[usa + 1]];
    if (1..count).any(|i| page[i * SECTOR - 2..i * SECTOR] != mark) {
        return false;
    }
    for i in 1..count {
        let saved = [page[usa + 2 * i], page[usa + 2 * i + 1]];
        page[i * SECTOR - 2..i * SECTOR].copy_from_slice(&saved);
    }
    true
}

/// A FILETIME a file can have: what is not one is the key of another kind of index.
fn plausible_time(ft: u64) -> bool {
    // 1980 to 2200
    (0x01A8_E79F_E1D5_8000..0x02A6_0000_0000_0000).contains(&ft)
}

/// The value of a `$FILE_NAME` attribute: the name, the folder, the times.
/// The short name of DOS is not a name here.
fn file_name(c: &[u8]) -> Option<Name> {
    let chars = *c.get(0x40)? as usize;
    let space = *c.get(0x41)?;
    let units = c.get(0x42..0x42 + 2 * chars)?;
    if chars == 0 || space > 3 || space == 2 {
        return None;
    }
    let (created, modified) = (u64_at(c, 8)?, u64_at(c, 0x10)?);
    if !plausible_time(created) || !plausible_time(modified) {
        return None;
    }
    let units: Vec<u16> = units.chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])).collect();
    if units.iter().any(|&u| u < 0x20 || u == b'/' as u16 || u == b'\\' as u16) {
        return None;
    }
    let parent = u64_at(c, 0)?;
    Some(Name {
        record: 0,
        sequence: 0,
        parent: (parent & 0xffff_ffff_ffff, (parent >> 48) as u16),
        name: String::from_utf16(&units).ok()?,
        is_dir: u32_at(c, 0x38)? & 0x1000_0000 != 0,
        created,
        modified,
        size: u64_at(c, 0x30)?,
    })
}

/// The entry of a folder's index a record adds or removes.
fn index_name(e: &[u8]) -> Option<Name> {
    let file = u64_at(e, 0)?;
    let key = u16_at(e, 10)? as usize;
    let mut name = file_name(e.get(0x10..0x10 + key)?)?;
    name.record = file & 0xffff_ffff_ffff;
    name.sequence = (file >> 48) as u16;
    (name.record != 0).then_some(name)
}

/// The file record a record writes anew (the log has the part of it that is
/// in use): its name, with the size of a record of the volume.
fn new_record(r: &[u8]) -> Option<(Name, u64)> {
    if r.get(..4)? != b"FILE" || u64_at(r, 0x20)? != 0 {
        return None;
    }
    let flags = u16_at(r, 0x16)?;
    let size = u32_at(r, 0x1c)? as u64;
    let mut at = u16_at(r, 0x14)? as usize;
    let mut found = None;
    while let (Some(kind), Some(length)) = (u32_at(r, at), u32_at(r, at + 4)) {
        let length = length as usize;
        if kind == 0xffff_ffff || length < 0x18 || at + length > r.len() {
            break;
        }
        if kind == 0x30 && r[at + 8] == 0 {
            let (len, off) = (u32_at(r, at + 0x10)? as usize, u16_at(r, at + 0x14)? as usize);
            if let Some(n) = r.get(at + off..at + off + len).filter(|_| off + len <= length).and_then(file_name) {
                found = Some(n);
                break;
            }
        }
        at += length;
    }
    let mut name = found?;
    name.record = u32_at(r, 0x2c)? as u64;
    name.sequence = u16_at(r, 0x10)?;
    name.is_dir = flags & 2 != 0;
    (flags & 1 != 0 && size.is_power_of_two() && (512..=0x10000).contains(&size)).then_some((name, size))
}

/// Reads a log. `None` when the bytes are no log (a volume that was mounted
/// by a driver that keeps none has it filled with `0xFF`).
pub fn read(mut log: Vec<u8>) -> Option<LogRead> {
    let lay = layout(&log)?;
    let (page, count) = (lay.page, log.len() / lay.page);
    let mut out = LogRead { version: lay.version, ..Default::default() };
    let mut good = vec![false; count];
    for p in 2..count {
        let bytes = &mut log[p * page..(p + 1) * page];
        if &bytes[..4] == b"RCRD" {
            out.pages += 1;
            good[p] = fix_up(bytes);
            out.bad_pages += usize::from(!good[p]);
        }
    }
    let log = log;
    let mask = (1u64 << lay.file_bits) - 1;
    let place = |lsn: u64| (lsn & mask) << 3;

    let mut seen: HashSet<u64> = HashSet::new();
    let mut cut: HashSet<u64> = HashSet::new();
    // records that give a file record back: (lsn, cluster of the $MFT, sector in it)
    let mut freed: Vec<(u64, u64, u64)> = Vec::new();
    // what a new file record says of the volume: (bytes of a record, bytes of a cluster)
    let mut shapes: HashMap<(u64, u64), usize> = HashMap::new();

    for p in (2..count).filter(|&p| good[p]) {
        let off = p * page;
        let pg = &log[off..off + page];
        let mut pos = lay.data;
        while pos + RECORD_HEADER <= page {
            let lsn = u64_at(pg, pos).unwrap_or(0);
            let length = u32_at(pg, pos + 24).unwrap_or(0) as usize;
            let kind = u32_at(pg, pos + 32).unwrap_or(0);
            let is_record = lsn != 0 && (place(lsn) as usize & (page - 1)) == pos && (kind == 1 || kind == 2) && length != 0 && length <= MAX_RECORD && u16_at(pg, pos + 30) == Some(0);
            if !is_record {
                pos += 8;
                continue;
            }
            let end = pos + RECORD_HEADER + length;
            let mut gathered: Vec<u8>;
            let data: Option<&[u8]> = if end <= page {
                Some(&pg[pos + RECORD_HEADER..end])
            } else if place(lsn) != (off + pos) as u64 {
                // a copy of a page whose place is elsewhere: what follows it is not here
                None
            } else {
                gathered = Vec::with_capacity(length);
                gathered.extend_from_slice(&pg[pos + RECORD_HEADER..]);
                let mut cur = p;
                let mut whole = true;
                while gathered.len() < length {
                    cur = if cur + 1 >= count { lay.first } else { cur + 1 };
                    // the page it goes on in was written with it or after it, in the same round of the ring
                    let next = (cur != p && cur < count && good[cur]).then(|| &log[cur * page..(cur + 1) * page]);
                    let Some(next) = next.filter(|n| u64_at(n, 8).is_some_and(|last| last >= lsn && (last >> lay.file_bits) <= (lsn >> lay.file_bits) + 1)) else {
                        whole = false;
                        break;
                    };
                    let take = (length - gathered.len()).min(page - lay.data);
                    gathered.extend_from_slice(&next[lay.data..lay.data + take]);
                }
                whole.then_some(gathered.as_slice())
            };
            match data {
                None => {
                    cut.insert(lsn);
                }
                Some(d) if seen.insert(lsn) && kind == 1 => {
                    if let (Some(redo), Some(redo_at), Some(redo_len), Some(undo_at), Some(undo_len)) = (u16_at(d, 0), u16_at(d, 4), u16_at(d, 6), u16_at(d, 8), u16_at(d, 10)) {
                        let part = |at: u16, len: u16| d.get(at as usize..at as usize + len as usize).unwrap_or(&[]);
                        let (sector, cluster) = (u16_at(d, 0x14).unwrap_or(0) as u64, u64_at(d, 0x18).unwrap_or(0));
                        match redo {
                            OP_INIT_FILE_RECORD => {
                                if let Some((name, size)) = new_record(part(redo_at, redo_len)) {
                                    // record = (cluster × bytes of a cluster + sector × 512) / bytes of a record
                                    if let Some(bytes) = (name.record * size).checked_sub(sector * SECTOR as u64).filter(|b| cluster != 0 && b % cluster == 0).map(|b| b / cluster) {
                                        if bytes.is_power_of_two() && (512..=0x20_0000).contains(&bytes) {
                                            *shapes.entry((size, bytes)).or_default() += 1;
                                        }
                                    }
                                    out.events.push(Event { lsn, what: What::Born(name) });
                                }
                            }
                            OP_DEALLOCATE_FILE_RECORD => freed.push((lsn, cluster, sector)),
                            OP_ADD_INDEX_ROOT | OP_ADD_INDEX_ALLOCATION => {
                                if let Some(name) = index_name(part(redo_at, redo_len)) {
                                    out.events.push(Event { lsn, what: What::Added(name) });
                                }
                            }
                            OP_DELETE_INDEX_ROOT | OP_DELETE_INDEX_ALLOCATION => {
                                if let Some(name) = index_name(part(undo_at, undo_len)) {
                                    out.events.push(Event { lsn, what: What::Removed(name) });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Some(_) => {}
            }
            if end >= page {
                break;
            }
            pos = (end + 7) & !7;
        }
    }
    // which record a "give back" is of: the volume's sizes are in the records written anew
    // (1024-byte records in 4096-byte clusters when the log has none, as nearly every volume)
    let (record_bytes, cluster_bytes) = shapes.into_iter().max_by_key(|&(shape, n)| (n, shape)).map(|(shape, _)| shape).unwrap_or((1024, 4096));
    for (lsn, cluster, sector) in freed {
        out.events.push(Event { lsn, what: What::Freed((cluster * cluster_bytes + sector * SECTOR as u64) / record_bytes) });
    }
    out.events.sort_by_key(|e| e.lsn);
    out.records = seen.len() as u64;
    out.cut = cut.difference(&seen).count() as u64;
    Some(out)
}

/// How a name went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// Its name was removed and its record given back.
    Deleted,
    /// Its name was removed and the file has another: renamed, or moved to another folder.
    Renamed,
}

/// One name of one file, from the first the log says of it to the last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Life {
    /// The name, with the times and the size the log last had for it.
    pub name: Name,
    /// The record that created the file, when the log has it.
    pub born: Option<u64>,
    /// The record that took the name away, and how.
    pub gone: Option<(u64, How)>,
    /// The file went after this moment and before that one (FILETIMEs): the
    /// creations the log has before and after.
    pub after: Option<u64>,
    pub before: Option<u64>,
}

/// Every name the log saw, and the folders it names.
#[derive(Debug, Default, Clone)]
pub struct Lives {
    pub lives: Vec<Life>,
    /// A folder (record, sequence): the folder it is in, and its name.
    pub dirs: HashMap<(u64, u16), ((u64, u16), String)>,
    /// Names taken out of an index with nothing that says why (an index that
    /// was put in order, a second name of a file): not said to be gone.
    pub unsettled: usize,
}

struct Being {
    present: bool,
    removed: Option<u64>,
}

/// Follows the events of a log: which names are gone, and how.
pub fn lives(read: &LogRead) -> Lives {
    let mut out = Lives::default();
    let mut state: Vec<Being> = Vec::new();
    let mut by_name: HashMap<(u64, u16, (u64, u16), String), usize> = HashMap::new();
    let mut by_file: HashMap<(u64, u16), Vec<usize>> = HashMap::new();
    // the sequence each record has now
    let mut current: HashMap<u64, u16> = HashMap::new();
    // the creations: a record of the log, and the moment
    let mut clock: Vec<(u64, u64)> = Vec::new();

    for e in &read.events {
        match &e.what {
            What::Born(n) | What::Added(n) | What::Removed(n) => {
                let file = (n.record, n.sequence);
                if n.is_dir {
                    out.dirs.insert(file, (n.parent, n.name.clone()));
                }
                current.insert(n.record, n.sequence);
                let key = (n.record, n.sequence, n.parent, n.name.to_lowercase());
                let i = *by_name.entry(key).or_insert_with(|| {
                    out.lives.push(Life { name: n.clone(), born: None, gone: None, after: None, before: None });
                    state.push(Being { present: false, removed: None });
                    by_file.entry(file).or_default().push(out.lives.len() - 1);
                    out.lives.len() - 1
                });
                let others: Vec<usize> = by_file[&file].iter().copied().filter(|&o| o != i).collect();
                if let What::Removed(_) = e.what {
                    out.lives[i].name = n.clone();
                    state[i] = Being { present: false, removed: Some(e.lsn) };
                    // the file has another name: this one was changed for it
                    out.lives[i].gone = others.iter().any(|&o| state[o].present).then_some((e.lsn, How::Renamed));
                } else {
                    if let What::Born(_) = e.what {
                        out.lives[i].born = Some(e.lsn);
                        clock.push((e.lsn, n.created));
                    } else {
                        // the index has the times and the size, the record of a new file its name only
                        out.lives[i].name = n.clone();
                    }
                    state[i] = Being { present: true, removed: None };
                    out.lives[i].gone = None;
                    for o in others {
                        if let (false, Some(lsn), None) = (state[o].present, state[o].removed, out.lives[o].gone) {
                            out.lives[o].gone = Some((lsn, How::Renamed));
                        }
                    }
                }
            }
            What::Freed(record) => {
                let Some(sequence) = current.remove(record) else { continue };
                let open: Vec<usize> = by_file.get(&(*record, sequence)).map(|v| v.iter().copied().filter(|&i| !state[i].present && state[i].removed.is_some() && out.lives[i].gone.is_none()).collect()).unwrap_or_default();
                // the name removed last is the one the file had when it went
                let last = open.iter().copied().max_by_key(|&i| state[i].removed);
                for i in open {
                    let lsn = state[i].removed.unwrap_or(e.lsn);
                    out.lives[i].gone = Some((lsn, if Some(i) == last { How::Deleted } else { How::Renamed }));
                }
            }
        }
    }
    for (i, life) in out.lives.iter_mut().enumerate() {
        let Some((lsn, _)) = life.gone else {
            out.unsettled += usize::from(!state[i].present && state[i].removed.is_some());
            continue;
        };
        let at = clock.partition_point(|&(l, _)| l < lsn);
        let after = at.checked_sub(1).map(|i| clock[i].1);
        let before = clock.get(at).map(|&(_, t)| t);
        // two clocks that do not agree say nothing
        if !matches!((after, before), (Some(a), Some(b)) if a > b) {
            (life.after, life.before) = (after, before);
        }
    }
    out
}

impl Lives {
    /// The path of a folder, `/`-separated, with no `/` at its end (the root
    /// is the empty path). The folders the log names are followed up to the
    /// root; `live` gives the path of a folder the volume has, by its record.
    pub fn path_of(&self, dir: (u64, u16), live: &dyn Fn(u64) -> Option<String>) -> Option<String> {
        self.path_at(dir, live, 0)
    }

    fn path_at(&self, dir: (u64, u16), live: &dyn Fn(u64) -> Option<String>, depth: usize) -> Option<String> {
        if dir.0 == ROOT_RECORD {
            return Some(String::new());
        }
        if depth < 64 {
            if let Some((parent, name)) = self.dirs.get(&dir) {
                if let Some(base) = self.path_at(*parent, live, depth + 1) {
                    return Some(format!("{base}/{name}"));
                }
            }
        }
        live(dir.0)
    }
}

/// Fixtures: a log written record by record, for the tests here and in `traces`.
pub mod testing {
    const PAGE: usize = 0x1000;
    const DATA: usize = 0x40;
    const SIZE: usize = 2 << 20;
    const FILE_BITS: u32 = 19;

    /// The value of a `$FILE_NAME` attribute.
    pub fn file_name(parent: (u64, u16), name: &str, is_dir: bool, created: u64, modified: u64, size: u64) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut c = vec![0u8; 0x42];
        c[..8].copy_from_slice(&(parent.0 | (parent.1 as u64) << 48).to_le_bytes());
        c[8..0x10].copy_from_slice(&created.to_le_bytes());
        for at in [0x10, 0x18, 0x20] {
            c[at..at + 8].copy_from_slice(&modified.to_le_bytes());
        }
        c[0x28..0x30].copy_from_slice(&size.next_multiple_of(4096).to_le_bytes());
        c[0x30..0x38].copy_from_slice(&size.to_le_bytes());
        c[0x38..0x3c].copy_from_slice(&(if is_dir { 0x1000_0000u32 } else { 0x20 }).to_le_bytes());
        c[0x40] = units.len() as u8;
        c[0x41] = 1;
        c.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        c
    }

    /// The entry of a folder's index for a file.
    pub fn index_entry(file: (u64, u16), name: &[u8]) -> Vec<u8> {
        let length = (0x10 + name.len()).next_multiple_of(8);
        let mut e = vec![0u8; length];
        e[..8].copy_from_slice(&(file.0 | (file.1 as u64) << 48).to_le_bytes());
        e[8..10].copy_from_slice(&(length as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(name.len() as u16).to_le_bytes());
        e[0x10..0x10 + name.len()].copy_from_slice(name);
        e
    }

    /// The part of a new file record the log has: its header and its name.
    pub fn file_record(file: (u64, u16), is_dir: bool, name: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; 0x38];
        r[..4].copy_from_slice(b"FILE");
        r[0x10..0x12].copy_from_slice(&file.1.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&(if is_dir { 3u16 } else { 1 }).to_le_bytes());
        r[0x1c..0x20].copy_from_slice(&1024u32.to_le_bytes());
        r[0x2c..0x30].copy_from_slice(&(file.0 as u32).to_le_bytes());
        let length = (0x18 + name.len()).next_multiple_of(8);
        let mut a = vec![0u8; length];
        a[..4].copy_from_slice(&0x30u32.to_le_bytes());
        a[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        a[0x10..0x14].copy_from_slice(&(name.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        a[0x18..0x18 + name.len()].copy_from_slice(name);
        r.extend(a);
        r.extend(0xffff_ffffu32.to_le_bytes());
        r.extend([0u8; 4]);
        r
    }

    /// A log being written. Version 2 writes what version 2.0 of the log
    /// does (32 pages of copies, a record for what is done and none for how
    /// to undo it); any other, version 1.1.
    pub struct Log {
        major: u16,
        bytes: Vec<u8>,
        at: usize,
        last: Vec<u64>,
    }

    impl Log {
        pub fn new(major: u16) -> Self {
            let first = if major >= 2 { 34 } else { 4 };
            Log { major, bytes: vec![0u8; SIZE], at: first * PAGE + DATA, last: vec![0; SIZE / PAGE] }
        }

        /// Writes one record and gives its LSN.
        pub fn record(&mut self, redo: u16, undo: u16, redo_data: &[u8], undo_data: &[u8], cluster: u64, sector: u16) -> u64 {
            let redo_at = 0x28usize;
            let undo_at = redo_at + redo_data.len().next_multiple_of(8);
            let mut client = vec![0u8; undo_at + undo_data.len()];
            for (at, v) in [(0, redo), (2, undo), (4, redo_at as u16), (6, redo_data.len() as u16), (8, undo_at as u16), (10, undo_data.len() as u16), (0xe, 1), (0x14, sector)] {
                client[at..at + 2].copy_from_slice(&v.to_le_bytes());
            }
            client[0x18..0x20].copy_from_slice(&cluster.to_le_bytes());
            client[redo_at..redo_at + redo_data.len()].copy_from_slice(redo_data);
            client[undo_at..].copy_from_slice(undo_data);

            if self.at.is_multiple_of(PAGE) {
                self.at += DATA;
            } else if PAGE - self.at % PAGE < super::RECORD_HEADER {
                self.at = (self.at / PAGE + 1) * PAGE + DATA;
            }
            let lsn = 1u64 << FILE_BITS | (self.at as u64) >> 3;
            let mut header = vec![0u8; super::RECORD_HEADER];
            header[..8].copy_from_slice(&lsn.to_le_bytes());
            header[24..28].copy_from_slice(&(client.len() as u32).to_le_bytes());
            header[32..36].copy_from_slice(&1u32.to_le_bytes());
            header.extend(client);
            let mut rest = header.as_slice();
            while !rest.is_empty() {
                if self.at.is_multiple_of(PAGE) {
                    self.at += DATA;
                }
                let take = rest.len().min(PAGE - self.at % PAGE);
                self.bytes[self.at..self.at + take].copy_from_slice(&rest[..take]);
                self.last[self.at / PAGE] = lsn;
                self.at += take;
                rest = &rest[take..];
            }
            self.at = self.at.next_multiple_of(8);
            lsn
        }

        /// A file or a folder is created: its name goes in the index of its folder, its record is written.
        pub fn create(&mut self, file: (u64, u16), parent: (u64, u16), name: &str, is_dir: bool, when: u64) -> u64 {
            let n = file_name(parent, name, is_dir, when, when, 0);
            let (add, remove) = if self.major >= 2 { (super::OP_ADD_INDEX_ROOT, 0) } else { (super::OP_ADD_INDEX_ALLOCATION, super::OP_DELETE_INDEX_ALLOCATION) };
            self.record(add, remove, &index_entry(file, &n), &[], 0, 0);
            self.record(super::OP_INIT_FILE_RECORD, 0, &file_record(file, is_dir, &n), &[], file.0 / 4, (file.0 % 4 * 2) as u16)
        }

        /// A name goes in the index of a folder (the new name of a file that is renamed).
        pub fn add_name(&mut self, file: (u64, u16), parent: (u64, u16), name: &str, created: u64) -> u64 {
            self.record(super::OP_ADD_INDEX_ROOT, super::OP_DELETE_INDEX_ROOT, &index_entry(file, &file_name(parent, name, false, created, created, 0)), &[], 0, 0)
        }

        /// A name is taken out of the index of its folder, with the times and the size the index had.
        #[allow(clippy::too_many_arguments)]
        pub fn remove_name(&mut self, file: (u64, u16), parent: (u64, u16), name: &str, is_dir: bool, created: u64, modified: u64, size: u64) -> u64 {
            let e = index_entry(file, &file_name(parent, name, is_dir, created, modified, size));
            self.record(super::OP_DELETE_INDEX_ROOT, super::OP_ADD_INDEX_ROOT, &[], &e, 0, 0)
        }

        /// A file record is given back.
        pub fn free(&mut self, record: u64) -> u64 {
            self.record(super::OP_DEALLOCATE_FILE_RECORD, super::OP_INIT_FILE_RECORD, &[], b"FILE0\0\x03\0", record / 4, (record % 4 * 2) as u16)
        }

        /// The bytes of the log: restart pages, and every page with its sector marks.
        pub fn finish(mut self) -> Vec<u8> {
            for p in 2..SIZE / PAGE {
                if self.last[p] == 0 {
                    continue;
                }
                let page = &mut self.bytes[p * PAGE..(p + 1) * PAGE];
                page[..4].copy_from_slice(b"RCRD");
                page[4..6].copy_from_slice(&0x28u16.to_le_bytes());
                page[6..8].copy_from_slice(&9u16.to_le_bytes());
                page[8..16].copy_from_slice(&self.last[p].to_le_bytes());
                page[0x28..0x2a].copy_from_slice(&[7, 0]);
                for i in 1..9 {
                    let saved = [page[i * 512 - 2], page[i * 512 - 1]];
                    page[0x28 + 2 * i..0x2a + 2 * i].copy_from_slice(&saved);
                    page[i * 512 - 2..i * 512].copy_from_slice(&[7, 0]);
                }
            }
            for at in [0, PAGE] {
                let p = &mut self.bytes[at..at + PAGE];
                p[..4].copy_from_slice(b"RSTR");
                p[4..6].copy_from_slice(&0x1eu16.to_le_bytes());
                p[6..8].copy_from_slice(&9u16.to_le_bytes());
                p[0x10..0x14].copy_from_slice(&(PAGE as u32).to_le_bytes());
                p[0x14..0x18].copy_from_slice(&(PAGE as u32).to_le_bytes());
                p[0x18..0x1a].copy_from_slice(&0x30u16.to_le_bytes());
                p[0x1a..0x1c].copy_from_slice(&(if self.major >= 2 { 0u16 } else { 1 }).to_le_bytes());
                p[0x1c..0x1e].copy_from_slice(&(if self.major >= 2 { 2u16 } else { 1 }).to_le_bytes());
                p[0x40..0x44].copy_from_slice(&(64 - FILE_BITS).to_le_bytes());
                p[0x48..0x50].copy_from_slice(&(SIZE as u64).to_le_bytes());
                p[0x54..0x56].copy_from_slice(&(super::RECORD_HEADER as u16).to_le_bytes());
                p[0x56..0x58].copy_from_slice(&(DATA as u16).to_le_bytes());
            }
            self.bytes
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Log;
    use super::*;

    /// 2026-11-10 08:00:00 UTC, and seconds after it.
    fn t(seconds: u64) -> u64 {
        134_387_712_000_000_000 + seconds * 10_000_000
    }

    const TASKS: (u64, u16) = (900, 2);

    fn names(read: &LogRead) -> Vec<String> {
        read.events
            .iter()
            .map(|e| match &e.what {
                What::Born(n) => format!("born {}", n.name),
                What::Added(n) => format!("added {}", n.name),
                What::Removed(n) => format!("removed {}", n.name),
                What::Freed(r) => format!("freed {r}"),
            })
            .collect()
    }

    #[test]
    fn a_log_of_either_version_gives_what_was_done_to_each_name() {
        for major in [1u16, 2] {
            let mut log = Log::new(major);
            log.create((4001, 3), TASKS, "Updater", false, t(10));
            log.remove_name((4001, 3), TASKS, "Updater", false, t(10), t(12), 3400);
            log.free(4001);
            let read = read(log.finish()).expect("a log");
            assert_eq!(read.version.0, major);
            assert_eq!((read.pages, read.bad_pages, read.records, read.cut), (1, 0, 4, 0));
            assert_eq!(names(&read), ["added Updater", "born Updater", "removed Updater", "freed 4001"]);
            let What::Removed(n) = &read.events[2].what else { panic!() };
            assert_eq!(n, &Name { record: 4001, sequence: 3, parent: TASKS, name: "Updater".into(), is_dir: false, created: t(10), modified: t(12), size: 3400 });
        }
    }

    #[test]
    fn a_record_that_goes_on_in_the_next_page_is_read_whole_and_a_page_of_another_time_cuts_it() {
        let mut log = Log::new(2);
        // fill the first page to its end, so that the names that follow span two pages
        for i in 0..10 {
            log.create((5000 + i, 1), TASKS, &format!("filler-{i:02}-{}", "x".repeat(40)), false, t(i));
        }
        let bytes = log.finish();
        let whole = read(bytes.clone()).unwrap();
        assert_eq!((whole.pages, whole.records, whole.cut), (2, 20, 0), "{:?}", names(&whole));
        assert_eq!(whole.events.len(), 20);
        // the second page with a sector of another time: what is whole in the first is still read
        let mut torn = bytes.clone();
        torn[35 * 0x1000 + 510] ^= 0xff;
        let part = read(torn).unwrap();
        assert_eq!((part.pages, part.bad_pages, part.cut), (2, 1, 1));
        assert_eq!(part.records, 13, "the six files of the first page and the name of the seventh");
        // the second page written long before the first: it is not what the record goes on in
        let mut old = bytes;
        old[35 * 0x1000 + 8..35 * 0x1000 + 16].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(read(old).unwrap().cut, 1);
    }

    #[test]
    fn bytes_that_are_no_log_are_none_and_a_log_with_no_restart_page_is_still_read() {
        assert!(read(vec![0xff; 0x10000]).is_none());
        assert!(read(Vec::new()).is_none());
        let mut log = Log::new(1);
        log.create((4001, 3), TASKS, "Updater", false, t(10));
        let mut bytes = log.finish();
        bytes[..0x2000].fill(0xff);
        let read = read(bytes).unwrap();
        assert_eq!((read.version, read.events.len()), ((0, 0), 2));
    }

    #[test]
    fn the_key_of_another_index_and_a_short_name_are_no_names() {
        let mut log = Log::new(2);
        // an index of security descriptors: its key is too short, or its bytes are no times
        log.record(OP_ADD_INDEX_ALLOCATION, 0, &testing::index_entry((0, 0), &[0x41; 0x10]), &[], 0, 0);
        log.record(OP_ADD_INDEX_ALLOCATION, 0, &testing::index_entry((77, 1), &[0x41; 0x60]), &[], 0, 0);
        let mut short = testing::file_name(TASKS, "UPDATE~1", false, t(1), t(1), 0);
        short[0x41] = 2;
        log.record(OP_ADD_INDEX_ROOT, 0, &testing::index_entry((77, 1), &short), &[], 0, 0);
        // a record that goes on from another (its base is not zero) is not a new file
        let mut more = testing::file_record((78, 1), false, &testing::file_name(TASKS, "x", false, t(1), t(1), 0));
        more[0x20] = 9;
        log.record(OP_INIT_FILE_RECORD, 0, &more, &[], 19, 4);
        let read = read(log.finish()).unwrap();
        assert_eq!((read.records, read.events.len()), (4, 0));
    }

    fn gone(lives: &Lives) -> Vec<(String, How)> {
        lives.lives.iter().filter_map(|l| l.gone.map(|(_, how)| (l.name.name.clone(), how))).collect()
    }

    #[test]
    fn a_file_deleted_is_gone_between_the_creations_around_it() {
        let mut log = Log::new(2);
        log.create((4000, 1), TASKS, "Before", false, t(5));
        log.create((4001, 3), TASKS, "Updater", false, t(10));
        log.create((4002, 1), TASKS, "Still here", false, t(20));
        log.remove_name((4001, 3), TASKS, "Updater", false, t(10), t(12), 3400);
        log.free(4001);
        log.create((4003, 1), TASKS, "After", false, t(30));
        let lives = lives(&read(log.finish()).unwrap());
        assert_eq!(gone(&lives), [("Updater".to_string(), How::Deleted)]);
        let l = lives.lives.iter().find(|l| l.name.name == "Updater").unwrap();
        assert!(l.born.is_some());
        assert_eq!((l.after, l.before), (Some(t(20)), Some(t(30))));
        assert_eq!((l.name.modified, l.name.size), (t(12), 3400), "the times and the size of the name when it was removed");
        assert_eq!(lives.unsettled, 0);
    }

    #[test]
    fn a_file_created_before_the_log_starts_is_gone_all_the_same() {
        let mut log = Log::new(1);
        log.remove_name((4001, 3), TASKS, "Old task", false, t(0), t(1), 800);
        log.free(4001);
        let lives = lives(&read(log.finish()).unwrap());
        let l = &lives.lives[0];
        assert_eq!((l.gone.map(|g| g.1), l.born, l.after, l.before), (Some(How::Deleted), None, None, None));
        assert_eq!(l.name.created, t(0));
    }

    #[test]
    fn a_rename_is_no_deletion_whichever_name_is_written_first() {
        // the old name out, then the new one in
        let mut log = Log::new(2);
        log.remove_name((4001, 3), TASKS, "Old", false, t(0), t(1), 10);
        log.add_name((4001, 3), TASKS, "New", t(0));
        let l = lives(&read(log.finish()).unwrap());
        assert_eq!(gone(&l), [("Old".to_string(), How::Renamed)]);
        // the new one in, then the old one out; and then the file is deleted under its new name
        let mut log = Log::new(2);
        log.add_name((4001, 3), TASKS, "New", t(0));
        log.remove_name((4001, 3), TASKS, "Old", false, t(0), t(1), 10);
        log.remove_name((4001, 3), TASKS, "New", false, t(0), t(1), 10);
        log.free(4001);
        let l = lives(&read(log.finish()).unwrap());
        assert_eq!(gone(&l), [("New".to_string(), How::Deleted), ("Old".to_string(), How::Renamed)]);
        // both names out and the record given back: the last one is the name it was deleted under
        let mut log = Log::new(2);
        log.remove_name((4001, 3), TASKS, "Old", false, t(0), t(1), 10);
        log.remove_name((4001, 3), TASKS, "New", false, t(0), t(1), 10);
        log.free(4001);
        let l = lives(&read(log.finish()).unwrap());
        assert_eq!(gone(&l), [("Old".to_string(), How::Renamed), ("New".to_string(), How::Deleted)]);
    }

    #[test]
    fn a_name_moved_inside_its_index_or_removed_with_no_reason_is_not_gone() {
        let mut log = Log::new(2);
        // the index is put in order: out and in again
        log.remove_name((4001, 3), TASKS, "Moved", false, t(0), t(1), 10);
        log.add_name((4001, 3), TASKS, "Moved", t(0));
        // a name out and nothing else
        log.remove_name((4002, 1), TASKS, "Who knows", false, t(0), t(1), 10);
        // a record given back that is the record of another time of the file
        log.remove_name((4003, 1), TASKS, "Earlier", false, t(0), t(1), 10);
        log.create((4003, 2), TASKS, "Later", false, t(40));
        log.free(4003);
        let l = lives(&read(log.finish()).unwrap());
        assert_eq!(gone(&l), []);
        assert_eq!(l.unsettled, 2);
    }

    #[test]
    fn the_same_record_used_again_is_another_file() {
        let mut log = Log::new(2);
        log.create((4001, 3), TASKS, "Updater", false, t(10));
        log.remove_name((4001, 3), TASKS, "Updater", false, t(10), t(12), 3400);
        log.free(4001);
        log.create((4001, 4), TASKS, "Updater", false, t(50));
        let l = lives(&read(log.finish()).unwrap());
        assert_eq!(l.lives.len(), 2);
        assert_eq!((l.lives[0].gone.map(|g| g.1), l.lives[0].before), (Some(How::Deleted), Some(t(50))));
        assert_eq!(l.lives[1].gone, None);
    }

    #[test]
    fn a_folder_is_found_through_the_log_and_through_the_volume() {
        let mut log = Log::new(2);
        log.create((4100, 1), TASKS, "Vendor", true, t(1));
        log.create((4101, 1), (4100, 1), "Deep", true, t(2));
        log.create((4102, 1), (4101, 1), "Task", false, t(3));
        // a folder under the root, and one whose own folder the log does not name
        log.create((4200, 1), (ROOT_RECORD, 5), "Top", true, t(4));
        log.create((4300, 1), (7777, 1), "Lost", true, t(5));
        let l = lives(&read(log.finish()).unwrap());
        let live = |record: u64| (record == TASKS.0).then(|| "/Windows/System32/Tasks".to_string());
        assert_eq!(l.path_of((4101, 1), &live).as_deref(), Some("/Windows/System32/Tasks/Vendor/Deep"));
        assert_eq!(l.path_of(TASKS, &live).as_deref(), Some("/Windows/System32/Tasks"));
        assert_eq!(l.path_of((4200, 1), &live).as_deref(), Some("/Top"));
        assert_eq!(l.path_of((ROOT_RECORD, 5), &live).as_deref(), Some(""));
        assert_eq!(l.path_of((4300, 1), &live), None);
        // the folder of another time of the record is not the folder the log names
        assert_eq!(l.path_of((4100, 9), &live), None);
    }

    #[test]
    fn clocks_that_do_not_agree_say_nothing() {
        let mut log = Log::new(2);
        log.create((4000, 1), TASKS, "Late", false, t(500));
        log.remove_name((4001, 3), TASKS, "Updater", false, t(0), t(1), 10);
        log.free(4001);
        log.create((4002, 1), TASKS, "Early", false, t(100));
        let l = lives(&read(log.finish()).unwrap());
        let u = l.lives.iter().find(|l| l.name.name == "Updater").unwrap();
        assert_eq!((u.gone.map(|g| g.1), u.after, u.before), (Some(How::Deleted), None, None));
    }
}
