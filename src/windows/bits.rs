//! BITS jobs: what the Background Intelligent Transfer Service was asked to
//! fetch, and the program it runs when a job ends.
//!
//! The service keeps its queue in `ProgramData\Microsoft\Network\Downloader`:
//! `qmgr.db` (an ESE database, Windows 10 and later) or `qmgr0.dat` and
//! `qmgr1.dat` (before). In both, a job is the same run of bytes: its type,
//! priority and state, its identifier, its name, its description, the program
//! to run and its parameters, the SID of its owner. A file of a job is its
//! destination, the address it comes from and the temporary file.
//!
//! No reader of the database is used: the jobs are looked for in the bytes,
//! by the SID of their owner, and read backwards and forwards from there. So
//! a database that was not closed is read as well as one that was, the
//! transaction logs beside it are read too, and a job that is no longer in
//! the queue but still in a page is given with the rest. A record that the
//! database split between two pages is not read: how many owners were found
//! with no job around them is said (`ERR_WIN_BITS_JOB_CUT`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use super::diag;
use super::techniques::{Persistence, TechniqueId, FORMAT_DATE};
use crate::errors::FaramirError;

/// The files of the queue, in the order they are read.
pub const DATABASE_FILES: &[&str] = &["qmgr.db", "qmgr0.dat", "qmgr1.dat"];
/// Where the queue is on a volume, and where an image's is staged.
pub const DOWNLOADER_DIR: &[&str] = &["ProgramData", "Microsoft", "Network", "Downloader"];
/// No queue is this large.
pub const MAX_DATABASE_BYTES: u64 = 1 << 30;
/// Said in the path of a row whose time is not the job's.
pub const TIME_NOTE: &str = " [time: when the file of the queue was last written]";

/// Before the list of files of a job, and after it.
const XFER_HEADER: [u8; 16] = [0x36, 0xDA, 0x56, 0x77, 0x6F, 0x51, 0x5A, 0x43, 0xAC, 0xAC, 0x44, 0xA2, 0x48, 0xFF, 0xF3, 0x4D];
/// Before a file of the `Files` table of `qmgr.db`.
const FILE_HEADER_10: [u8; 16] = [0xE4, 0xCF, 0x9E, 0x51, 0x46, 0xD9, 0x97, 0x43, 0xB7, 0x3E, 0x26, 0x85, 0x13, 0x05, 0x1A, 0xB2];
/// `S-1-` in UTF-16: how the SID of an owner starts.
const SID_START: [u8; 8] = [b'S', 0, b'-', 0, b'1', 0, b'-', 0];
/// `:\` in UTF-16: the second and third characters of a destination.
const DRIVE_MARK: [u8; 4] = [b':', 0, b'\\', 0];

const FILETIME_EPOCH: u64 = 116_444_736_000_000_000;
/// 1990 and 2100: a time outside them is not a time.
const FILETIME_RANGE: std::ops::Range<u64> = 122_756_256_000_000_000..157_469_616_000_000_000;

// The longest each text of a job is taken to be, in characters.
const MAX_NAME: usize = 512;
const MAX_DESC: usize = 2048;
const MAX_COMMAND: usize = 4096;
const MAX_URL: usize = 4096;
const MAX_PATH: usize = 1024;
/// How far after the owner the list of files is looked for (the token of the owner is in between).
const TOKEN_REACH: usize = 16 << 10;
/// How far the files of a job of the old format can go.
const FILES_REACH: usize = 1 << 20;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])))
}

fn find(b: &[u8], from: usize, to: usize, what: &[u8]) -> Option<usize> {
    let to = to.min(b.len());
    if from >= to || to - from < what.len() {
        return None;
    }
    b[from..to].windows(what.len()).position(|w| w == what).map(|p| from + p)
}

fn filetime_text(ft: u64) -> String {
    let ticks = ft.saturating_sub(FILETIME_EPOCH);
    chrono::DateTime::<chrono::Utc>::from_timestamp((ticks / 10_000_000) as i64, ((ticks % 10_000_000) * 100) as u32).map(|t| t.format(FORMAT_DATE).to_string()).unwrap_or_default()
}

fn guid_text(g: &[u8]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

/// `units` UTF-16 characters at `at`, as a text: the zeros it ends with are
/// not part of it. `None` when they are not a text (a zero or a control
/// character inside it, half a pair).
fn text_at(b: &[u8], at: usize, units: usize) -> Option<String> {
    let raw = b.get(at..at.checked_add(units.checked_mul(2)?)?)?;
    let mut u: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    while u.last() == Some(&0) {
        u.pop();
    }
    if u.iter().any(|c| *c < 0x20 && *c != 9) {
        return None;
    }
    String::from_utf16(&u).ok()
}

/// A text with its length before it: four bytes that count its characters,
/// then the characters. `(text, where it ends)`.
fn counted(b: &[u8], at: usize, max: usize) -> Option<(String, usize)> {
    let units = u32_at(b, at)? as usize;
    if units > max {
        return None;
    }
    Some((text_at(b, at + 4, units)?, at + 4 + 2 * units))
}

/// Every counted text that ends at `end`: `(where it starts, text)`. More
/// than one can: the two zeros that end a text are also an empty one.
fn counted_ending(b: &[u8], end: usize, max: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for units in 0..=max {
        let Some(at) = end.checked_sub(4 + 2 * units) else { break };
        if u32_at(b, at) == Some(units as u32) {
            if let Some(t) = text_at(b, at + 4, units) {
                out.push((at, t));
            }
        }
    }
    out
}

/// A file of a job.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Transfer {
    /// Where in the file of the queue it was read.
    pub at: usize,
    /// Its row of the `Files` table (`qmgr.db`): what a job names it by.
    pub id: Option<[u8; 16]>,
    pub destination: String,
    pub source: String,
    pub temporary: String,
    /// The bytes it has, when the server said them.
    pub size: Option<u64>,
    pub transferred: Option<u64>,
}

/// A job.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Job {
    pub at: usize,
    /// Where the SID of its owner is.
    pub owner_at: usize,
    pub id: String,
    pub kind: u32,
    pub priority: u32,
    pub state: u32,
    pub name: String,
    pub description: String,
    /// The program run when the job ends, and its parameters.
    pub command: String,
    pub arguments: String,
    pub sid: String,
    /// When it is run: 1 the job was transferred, 2 it failed, 4 never.
    pub notify: Option<u32>,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    /// How many files the job says it has.
    pub file_count: Option<u32>,
    pub files: Vec<Transfer>,
}

impl Job {
    pub fn kind_text(&self) -> &'static str {
        match self.kind {
            0 => "download",
            1 => "upload",
            _ => "upload with reply",
        }
    }

    pub fn state_text(&self) -> &'static str {
        match self.state {
            0 => "queued",
            1 => "connecting",
            2 => "transferring",
            3 => "suspended",
            4 => "error",
            5 => "transient error",
            6 => "transferred",
            7 => "acknowledged",
            _ => "cancelled",
        }
    }

    /// What is run when the job ends, as one command line.
    pub fn runs(&self) -> String {
        let (c, a) = (self.command.trim(), self.arguments.trim());
        let program = c.rsplit(['\\', '/']).next().unwrap_or(c).to_lowercase();
        let lower = a.to_lowercase();
        let first = lower.trim_start_matches('"');
        if a.is_empty() {
            c.to_string()
        } else if c.is_empty() || first.starts_with(&c.to_lowercase()) {
            // (by convention the parameters start with the program itself)
            a.to_string()
        } else if first.starts_with(&program) {
            format!("{c} {}", a.split_once(char::is_whitespace).map(|(_, rest)| rest.trim()).unwrap_or("")).trim().to_string()
        } else {
            format!("{c} {a}")
        }
    }
}

/// What was found in the bytes of one file of the queue.
#[derive(Debug, Default)]
pub struct Queue {
    pub jobs: Vec<Job>,
    /// Files no job that was read names.
    pub loose: Vec<Transfer>,
    /// SIDs with no job that reads around them.
    pub cut: usize,
}

/// Whether a text is where a file can come from: an address (`scheme://…`),
/// a share (`\\server\…`) or a path with its drive. The program of a job and
/// its parameters follow one another as the texts of a file do: this is what
/// tells them apart.
fn is_address(s: &str) -> bool {
    let b = s.as_bytes();
    let scheme = s.find("://").is_some_and(|i| i > 0 && s[..i].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')));
    scheme || s.starts_with(r"\\") || (b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
}

/// The file whose destination starts at `at` (its count of characters).
fn transfer_at(b: &[u8], at: usize) -> Option<(Transfer, usize)> {
    let (destination, p) = counted(b, at, MAX_PATH)?;
    let (source, p) = counted(b, p, MAX_URL)?;
    let (temporary, p) = counted(b, p, MAX_PATH)?;
    // (the root of a drive is not where a file goes: it is how the drive of a file is written)
    if destination.chars().count() < 4 || !is_address(&source) {
        return None;
    }
    let size = u64_at(b, p).filter(|v| *v != u64::MAX);
    let transferred = u64_at(b, p + 8).filter(|v| *v != u64::MAX);
    // the row of the Files table ends 6 bytes before the header of the file
    let id = find(b, at.saturating_sub(64), at, &FILE_HEADER_10).filter(|d| *d >= 22).map(|d| b[d - 22..d - 6].try_into().unwrap_or([0; 16]));
    Some((Transfer { at, id, destination, source, temporary, size, transferred }, p))
}

/// The files written in `b[from..to]`.
pub fn transfers(b: &[u8], from: usize, to: usize) -> Vec<Transfer> {
    let mut out = Vec::new();
    let mut p = from;
    let mut free = from;
    while let Some(mark) = find(b, p, to, &DRIVE_MARK) {
        p = mark + 2;
        // the count, the letter of the drive, then the mark
        let Some(at) = mark.checked_sub(6) else { continue };
        if at < free || !b[mark - 2].is_ascii_alphabetic() || b[mark - 1] != 0 {
            continue;
        }
        if let Some((t, end)) = transfer_at(b, at) {
            // (what the file is made of is not looked at again: its source can be a path too)
            free = end;
            out.push(t);
        }
    }
    out
}

/// The job whose owner's SID starts at `sid_at`.
fn job_at(b: &[u8], sid_at: usize) -> Option<Job> {
    let count_at = sid_at.checked_sub(4)?;
    let units = u32_at(b, count_at)? as usize;
    if !(6..=200).contains(&units) {
        return None;
    }
    let sid = text_at(b, sid_at, units)?;
    if !sid.starts_with("S-1-") || !sid.chars().all(|c| c.is_ascii_digit() || c == '-' || c == 'S') {
        return None;
    }
    // backwards: the parameters, the program, the description, the name, and
    // before the name what the job is (its type, priority and state are small numbers)
    let mut found = None;
    'all: for (a_at, arguments) in counted_ending(b, count_at, MAX_COMMAND) {
        for (c_at, command) in counted_ending(b, a_at, MAX_COMMAND) {
            for (d_at, description) in counted_ending(b, c_at, MAX_DESC) {
                for (n_at, name) in counted_ending(b, d_at, MAX_NAME) {
                    let Some(head) = n_at.checked_sub(32) else { continue };
                    let (kind, priority, state) = (u32_at(b, head)?, u32_at(b, head + 4)?, u32_at(b, head + 8)?);
                    if kind <= 2 && priority <= 3 && state <= 8 {
                        found = Some((head, kind, priority, state, name, description, command, arguments.clone()));
                        break 'all;
                    }
                }
            }
        }
    }
    let (head, kind, priority, state, name, description, command, arguments) = found?;
    let mut job = Job { at: head, owner_at: sid_at, id: guid_text(&b[head + 16..head + 32]), kind, priority, state, name, description, command, arguments, sid, ..Default::default() };
    // forwards: when the program is run, the token of the owner, the files, the times
    let after = sid_at + 2 * units;
    job.notify = u32_at(b, after);
    let Some(list) = find(b, after, after + TOKEN_REACH, &XFER_HEADER) else { return Some(job) };
    let count = u32_at(b, list + 16).filter(|c| *c <= 100_000);
    job.file_count = count;
    let first = list + 20;
    let named = first + 16 * count.unwrap_or(0) as usize;
    let end = if b.get(named..named + 16) == Some(&XFER_HEADER[..]) {
        // qmgr.db: the job names the rows of its files
        for i in 0..count.unwrap_or(0) as usize {
            let id: [u8; 16] = b[first + 16 * i..first + 16 * i + 16].try_into().unwrap_or([0; 16]);
            job.files.push(Transfer { id: Some(id), ..Default::default() });
        }
        Some(named)
    } else {
        // qmgr0.dat: the files are written here
        let end = find(b, first, first + FILES_REACH, &XFER_HEADER);
        job.files = transfers(b, first, end.unwrap_or((first + FILES_REACH).min(b.len())));
        if let Some(count) = count {
            job.files.truncate(count as usize);
        }
        end
    };
    if let Some(end) = end {
        // how many errors, each of 25 bytes; three numbers; when it was created and changed
        if let Some(errors) = u32_at(b, end + 16).filter(|e| *e <= 64) {
            let times = end + 20 + 25 * errors as usize + 12;
            job.created = u64_at(b, times).filter(|t| FILETIME_RANGE.contains(t));
            job.modified = u64_at(b, times + 8).filter(|t| FILETIME_RANGE.contains(t));
        }
    }
    Some(job)
}

/// The jobs and files in the bytes of a file of the queue (or of one of its logs).
pub fn read_queue(b: &[u8]) -> Queue {
    let mut q = Queue::default();
    let mut p = 0;
    while let Some(at) = find(b, p, b.len(), &SID_START) {
        p = at + 2;
        match job_at(b, at) {
            Some(job) => q.jobs.push(job),
            None => q.cut += 1,
        }
    }
    // (what lies between the start of a job and its owner is the job, not a file of it)
    let heads: Vec<(usize, usize)> = q.jobs.iter().map(|j| (j.at, j.owner_at)).collect();
    let all: Vec<Transfer> = transfers(b, 0, b.len()).into_iter().filter(|t| !heads.iter().any(|(from, to)| (*from..*to).contains(&t.at))).collect();
    let mut used: HashSet<usize> = HashSet::new();
    for job in &mut q.jobs {
        for f in &mut job.files {
            if f.destination.is_empty() {
                // named by its row: the last one written with that name is the one that counts
                if let Some(t) = all.iter().rev().find(|t| t.id.is_some() && t.id == f.id) {
                    *f = t.clone();
                }
            }
            used.extend(all.iter().filter(|t| t.at == f.at || (t.id.is_some() && t.id == f.id)).map(|t| t.at));
        }
        job.files.retain(|f| !f.destination.is_empty());
    }
    q.loose = all.into_iter().filter(|t| !used.contains(&t.at)).collect();
    q
}

fn access_of(sid: &str) -> &'static str {
    if matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") {
        "System"
    } else {
        "User"
    }
}

fn transfer_text(t: &Transfer) -> String {
    format!("{} -> {}", t.source, t.destination)
}

/// The rows of a queue read from `origin`. `fallback` is the time given to a
/// job whose own could not be read.
pub fn findings(q: &Queue, origin: &Path, fallback: &str, said: &mut HashSet<String>) -> Vec<Persistence> {
    let technique = TechniqueId::BitsJobs.label();
    let make = |time: Option<u64>, what: String, value: String, access: &str| Persistence {
        timestamp: time.map(filetime_text).unwrap_or_else(|| fallback.to_string()),
        technique: technique.to_string(),
        path: if time.is_some() { what } else { format!("{what}{TIME_NOTE}") },
        value,
        access_gained: access.to_string(),
        source: String::new(),
        origin: origin.to_string_lossy().to_string(),
        confidence: String::new(),
        recovered_from: String::new(),
    };
    let file_key = |t: &Transfer| format!("file\u{1}{}", transfer_text(t)).to_lowercase();
    // a job is in more than one page, and in the logs, in each state it went
    // through: it is one row for each thing it ran or fetched, with the
    // states it was found in
    let mut groups: Vec<(String, &Job, Vec<&'static str>)> = Vec::new();
    for job in &q.jobs {
        let files = job.files.iter().map(transfer_text).collect::<Vec<_>>().join("; ");
        let key = format!("job\u{1}{}\u{1}{}\u{1}{}\u{1}{files}", job.id, job.name, job.runs()).to_lowercase();
        match groups.iter_mut().find(|g| g.0 == key) {
            Some(g) => {
                if !g.2.contains(&job.state_text()) {
                    g.2.push(job.state_text());
                }
            }
            None => groups.push((key, job, vec![job.state_text()])),
        }
    }
    let mut out = Vec::new();
    for (key, job, states) in groups {
        // (the files a job names are told with it: found again alone, in a log, they are not told twice)
        for f in &job.files {
            said.insert(file_key(f));
        }
        if !said.insert(key) {
            continue;
        }
        let runs = job.runs();
        let state = if states.len() == 1 { states[0].to_string() } else { format!("found {}", states.join(" and ")) };
        let mut what = format!("BITS job \"{}\" {} of {} ({}, {state})", job.name, job.id, job.sid, job.kind_text());
        if !job.description.is_empty() {
            what.push_str(&format!(", described as \"{}\"", job.description));
        }
        match job.files.len() {
            0 => what.push_str(match job.file_count {
                Some(0) | None => ", no file",
                Some(_) => ", its files were not found",
            }),
            n => what.push_str(&format!(", {n} file(s): {}", job.files.iter().take(4).map(transfer_text).collect::<Vec<_>>().join("; "))),
        }
        if !runs.is_empty() {
            let when = match job.notify.map(|n| n & 7) {
                Some(1) => "when it is transferred",
                Some(2) => "when it fails",
                Some(3) => "when it is transferred or fails",
                Some(n) if n & 4 != 0 => "never: notification is off",
                _ => "when it ends",
            };
            out.push(make(job.created, format!("{what}, runs a program {when}"), runs, access_of(&job.sid)));
        } else if let Some(first) = job.files.first() {
            out.push(make(job.created, what, first.source.clone(), access_of(&job.sid)));
        }
        // (a job with no program and no file fetches and runs nothing)
    }
    for t in &q.loose {
        if said.insert(file_key(t)) {
            out.push(make(None, format!("BITS file of a job that could not be read: {}", transfer_text(t)), t.source.clone(), "User"));
        }
    }
    out
}

/// The queues under `root`: each folder with a file of [`DATABASE_FILES`],
/// its files in that order and then the transaction logs beside them.
pub fn find_queues(root: &Path) -> Vec<Vec<PathBuf>> {
    let is_db = |name: &str| DATABASE_FILES.iter().any(|d| d.eq_ignore_ascii_case(name));
    // (the walk of the evidence leaves ProgramData out, for what it holds: of
    // it, only the way down to the folder of the queue is followed)
    let walked = |e: &walkdir::DirEntry| {
        if e.depth() == 0 || !e.file_type().is_dir() {
            return true;
        }
        let parts: Vec<String> = e.path().strip_prefix(root).unwrap_or(e.path()).components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
        match parts.iter().rposition(|c| c.eq_ignore_ascii_case(DOWNLOADER_DIR[0])) {
            Some(i) => parts[i..].len() <= DOWNLOADER_DIR.len() && parts[i..].iter().zip(DOWNLOADER_DIR).all(|(a, b)| a.eq_ignore_ascii_case(b)),
            None => super::logged::is_walked(e),
        }
    };
    let mut dirs: Vec<PathBuf> = WalkDir::new(root)
        .into_iter()
        .filter_entry(walked)
        .flatten()
        .filter(|e| e.file_type().is_file() && is_db(&e.file_name().to_string_lossy()))
        .filter_map(|e| e.path().parent().map(Path::to_path_buf))
        .filter(|p| !p.strip_prefix(root).unwrap_or(p).to_string_lossy().contains("_vss_"))
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs.into_iter()
        .map(|dir| {
            let mut names: Vec<String> = std::fs::read_dir(&dir).map(|rd| rd.flatten().filter(|e| e.path().is_file()).map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
            names.sort();
            let rank = |n: &str| DATABASE_FILES.iter().position(|d| d.eq_ignore_ascii_case(n));
            let mut files: Vec<&String> = names.iter().filter(|n| rank(n).is_some()).collect();
            files.sort_by_key(|n| rank(n));
            let logs = names.iter().filter(|n| {
                let l = n.to_lowercase();
                l.starts_with("edb") && l.ends_with(".log")
            });
            files.into_iter().chain(logs).map(|n| dir.join(n)).collect()
        })
        .collect()
}

/// The technique: the jobs of every queue of the evidence.
pub fn get_bits_jobs(source: Option<&Path>) -> Vec<Persistence> {
    out!("+ Reading the BITS queue.");
    let mut out = Vec::new();
    for files in source.map(find_queues).unwrap_or_default() {
        let mut said = HashSet::new();
        for path in files {
            let meta = std::fs::metadata(&path);
            if meta.as_ref().map(|m| m.len() > MAX_DATABASE_BYTES).unwrap_or(false) {
                diag::record(FaramirError::BitsQueueUnreadable(format!("{}: too large to be a BITS queue, not read", path.display())));
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    diag::record(FaramirError::BitsQueueUnreadable(format!("{}: {e}", path.display())));
                    continue;
                }
            };
            let written = meta.ok().and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).format(FORMAT_DATE).to_string()).unwrap_or_default();
            let q = read_queue(&bytes);
            if q.cut > 0 {
                diag::record(FaramirError::BitsJobCut(format!("{}: {} owner SID(s) with no job that reads around them (a record split between two pages, or overwritten in part)", path.display(), q.cut)));
            }
            let rows = findings(&q, &path, &written, &mut said);
            out!("\t{}: {} job(s), {} file(s) of no job, {} row(s)", path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), q.jobs.len(), q.loose.len(), rows.len());
            out.extend(rows);
        }
    }
    out
}

/// Fixtures: the bytes of a queue, for the tests here and in `tests/`.
pub mod testing {
    use super::*;

    /// A text as the queue writes it: the count of its characters, the zero that ends it included.
    pub fn counted_text(s: &str) -> Vec<u8> {
        let u: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        let mut b = (u.len() as u32).to_le_bytes().to_vec();
        b.extend(u.iter().flat_map(|c| c.to_le_bytes()));
        b
    }

    pub fn guid(n: u8) -> [u8; 16] {
        [n, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, n]
    }

    pub struct JobSpec<'a> {
        pub id: u8,
        pub state: u32,
        pub name: &'a str,
        pub description: &'a str,
        pub command: &'a str,
        pub arguments: &'a str,
        pub sid: &'a str,
        pub notify: u32,
        pub created: u64,
    }

    impl Default for JobSpec<'_> {
        fn default() -> Self {
            JobSpec { id: 1, state: 3, name: "job", description: "", command: "", arguments: "", sid: "S-1-5-21-1004336348-1177238915-682003330-1001", notify: 3, created: 134_073_000_000_000_000 }
        }
    }

    fn job_head(j: &JobSpec) -> Vec<u8> {
        let mut b = Vec::new();
        for n in [0u32, 2, j.state, 0] {
            b.extend(n.to_le_bytes());
        }
        b.extend(guid(j.id));
        for s in [j.name, j.description, j.command, j.arguments, j.sid] {
            b.extend(counted_text(s));
        }
        b.extend(j.notify.to_le_bytes());
        // (the token of the owner)
        b.extend([0xA5u8; 40]);
        b.extend(XFER_HEADER);
        b
    }

    fn job_tail(j: &JobSpec) -> Vec<u8> {
        let mut b = XFER_HEADER.to_vec();
        // no error; three numbers; created, changed
        b.extend([0u8; 16]);
        b.extend(j.created.to_le_bytes());
        b.extend((j.created + 600_000_000).to_le_bytes());
        b.extend([0u8; 38]);
        b
    }

    /// A file as it is written: destination, source, temporary file, sizes.
    pub fn file_bytes(destination: &str, source: &str) -> Vec<u8> {
        let mut b = counted_text(destination);
        b.extend(counted_text(source));
        b.extend(counted_text(&format!("{destination}.tmp")));
        b.extend(4096u64.to_le_bytes());
        b.extend(u64::MAX.to_le_bytes());
        b.push(0);
        b.extend(counted_text("C:\\"));
        b.extend(counted_text("\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\"));
        b
    }

    /// A job of `qmgr0.dat`: its files are written in it.
    pub fn old_job(j: &JobSpec, files: &[(&str, &str)]) -> Vec<u8> {
        let mut b = job_head(j);
        b.extend((files.len() as u32).to_le_bytes());
        for (d, s) in files {
            b.extend(file_bytes(d, s));
            b.extend(3u32.to_le_bytes());
        }
        b.extend(job_tail(j));
        b
    }

    /// A job of `qmgr.db`: it names the rows of its files.
    pub fn new_job(j: &JobSpec, files: &[u8]) -> Vec<u8> {
        let mut b = job_head(j);
        b.extend((files.len() as u32).to_le_bytes());
        for f in files {
            b.extend(guid(*f));
        }
        b.extend(job_tail(j));
        b
    }

    /// A row of the `Files` table of `qmgr.db`.
    pub fn file_row(id: u8, destination: &str, source: &str) -> Vec<u8> {
        let mut b = guid(id).to_vec();
        b.extend([0u8; 6]);
        b.extend(FILE_HEADER_10);
        b.extend(file_bytes(destination, source));
        b
    }

    /// Records as a database holds them: with other bytes around each.
    pub fn database(records: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 4];
        b.extend([0xEF, 0xCD, 0xAB, 0x89]);
        b.resize(4096, 0);
        for (i, r) in records.iter().enumerate() {
            b.extend(vec![0x7Fu8; 37 + 11 * i]);
            b.extend(r);
        }
        b.extend([0u8; 512]);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn a_text_with_its_count_is_read_from_either_end() {
        let b = [vec![9u8; 8], counted_text("hola")].concat();
        assert_eq!(counted(&b, 8, 16), Some(("hola".to_string(), b.len())));
        assert_eq!(counted(&b, 8, 3), None, "longer than what is allowed");
        let ends = counted_ending(&b, b.len(), 64);
        assert!(ends.contains(&(8, "hola".to_string())), "{ends:?}");
        // an empty text, written with the zero that ends it, is also an empty one of no characters
        let e = [vec![9u8; 8], counted_text("")].concat();
        assert_eq!(counted_ending(&e, e.len(), 64), vec![(10, String::new()), (8, String::new())]);
        assert_eq!(text_at(&b, 12, 5), Some("hola".to_string()));
        assert_eq!(text_at(&[b'a', 0, 1, 0, b'b', 0], 0, 3), None, "a control character inside");
        assert_eq!(text_at(&[0, 0xD8, b'b', 0], 0, 2), None, "half a pair");
        assert_eq!(text_at(&b, b.len() - 2, 2), None, "past the end");
    }

    #[test]
    fn what_a_job_runs_is_one_command_line() {
        let j = |c: &str, a: &str| Job { command: c.into(), arguments: a.into(), ..Default::default() }.runs();
        assert_eq!(j(r"C:\x\a.exe", ""), r"C:\x\a.exe");
        assert_eq!(j(r"C:\x\a.exe", "-k 1"), r"C:\x\a.exe -k 1");
        assert_eq!(j(r"C:\x\a.exe", r"C:\x\a.exe -k 1"), r"C:\x\a.exe -k 1");
        assert_eq!(j(r"C:\x\a.exe", "a.exe -k 1"), r"C:\x\a.exe -k 1");
        assert_eq!(j(r"C:\x\a.exe", r#""C:\x\a.exe" -k"#), r#""C:\x\a.exe" -k"#);
        assert_eq!(j("", ""), "");
    }

    #[test]
    fn a_guid_is_written_as_windows_writes_it() {
        assert_eq!(guid_text(&guid(1)), "{33221101-5544-7766-8899-AABBCCDDEE01}");
    }
}
