//! Where faramir keeps what it remembers, and how that one file is written.
//!
//! For a timeline `DIR/NAME.csv` there is one place, one of two:
//!
//! - OUTSIDE an agentc00pr case: `DIR/BASE.faramir` next to the timeline,
//!   BASE being NAME without a `.faramir` at its end (`WS01.faramir.csv` ->
//!   `WS01.faramir`, not `WS01.faramir.faramir`). It is the file `--case`
//!   has always written, made only when there is something to keep.
//! - INSIDE an agentc00pr case (a folder above the timeline holds a
//!   `case.json`; the nearest wins): the ONE file of that case,
//!   `<case folder>/case.agentc00pr`, and nothing next to the timeline:
//!
//!   ```json
//!   {"agentc00pr_file": 2,
//!    "timelines": {"processed/WS01/faramir/WS01.faramir.csv": {"faramir": { ... }}}}
//!   ```
//!
//!   The key of a timeline is its path from the case folder, with forward
//!   slashes. Every other key of the file, the other timelines and the other
//!   tools' objects are written back as the text they were. faramir never
//!   writes `case.json`.
//!
//! What is kept in the file of a case is what is REMEMBERED, and it is
//! small. The rows of the evidence of a case of faramir (`--case`) are
//! megabytes, and every tool of the case rewrites `case.agentc00pr`: inside
//! an agentc00pr case they are kept out of it, in
//! `<case folder>/cache/faramir/<the timeline's path, bars as _>.rows.json`,
//! and faramir's object says which writing of them is its own
//! (`evidence_rows`: the file, a mark, how many). `cache` is the part of an
//! agentc00pr case that may be deleted: when the rows are gone, or are of
//! another writing, the pieces of evidence that had rows are read again by
//! the next run. Outside a case the rows stay in `BASE.faramir`.
//!
//! The object is the same in both places: a case ([`crate::case::Case`]).
//! It carries the mark `faramir_case` and names its timeline (`timeline`).
//! A timeline written without a case (`-o`) has one only once there is
//! something to keep of it (a view, the notes, how the window was left, marks
//! of rows a later run no longer has): a case with no evidence in it.
//!
//! Two timelines `WS01.csv` and `WS01.faramir.csv` in one folder would both
//! be kept in `WS01.faramir`. The file names its timeline, so the second one
//! to come finds it taken and uses the doubled name, `WS01.faramir.faramir`.
//!
//! Writing ([`Store::update`]): the file itself is locked for the time a
//! writing takes (an advisory lock of the system, no lock file), read again,
//! the change made on faramir's object as it is there, everything the change
//! does not touch written back byte for byte, a temporary file with a name
//! of its own (`<file>.faramir-tmp-<pid>-<n>`) written in the same folder,
//! flushed and put in the file's place. Two programs that write at the same
//! time wait for each other and neither loses what the other wrote. Nothing
//! is written when the change leaves the object as it is. A file that does
//! not read is never written over.
//!
//! The values are not parsed to be written back: writing one small key
//! copies everything else as text.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use serde_json::value::RawValue;
use serde_json::Value;

use crate::errors::FaramirError;

/// faramir's key in a file of agentc00pr, and the extension of its own file.
pub const TOOL: &str = "faramir";
/// The extension of agentc00pr's files.
pub const AGENT_EXT: &str = "agentc00pr";
/// The one file of an agentc00pr case, in its folder.
pub const AGENT_FILE: &str = "case.agentc00pr";
/// The file that makes a folder an agentc00pr case. Never written by faramir.
pub const AGENT_CASE: &str = "case.json";
/// The format of the case file faramir writes when it makes it.
pub const AGENT_FORMAT: u64 = 2;
/// The key of the case file under which each timeline has its entry.
pub const KEY_TIMELINES: &str = "timelines";
/// The mark every file of agentc00pr carries.
pub const AGENT_MARK: &str = "agentc00pr_file";
/// The mark faramir's object carries, with the format as its value.
pub const CASE_MARK: &str = "faramir_case";
/// The key that names the timeline the object is of.
pub const KEY_TIMELINE: &str = "timeline";
/// How long a writing waits for the lock of the file before it gives up
/// (`ERR_CASE_STATE_BUSY`).
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// What faramir's own file holds for the moment between its making (to have
/// a file to lock) and its first writing: read as nothing kept.
const OWN_FIRST: &str = "{\"faramir_being_made\":true}";
/// The key of the file of a case that counts its writings: every writer adds
/// one, so a program that holds an older number knows the file has changed.
pub const KEY_REV: &str = "rev";
/// How long a reading is tried again when the file is locked by a writer
/// (Windows: a locked file cannot be read), is not whole, or is empty (it
/// is being made).
const READ_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// How many times a writing with no lock is made again when it is found
/// written over.
const TRIES: usize = 8;
/// The key of faramir's object that says where the rows of its evidence are
/// when they are not in it (inside an agentc00pr case).
pub const KEY_ROWS: &str = "evidence_rows";
/// The key of a case kept in the file of an agentc00pr case that says which
/// case file it was given as (`--case`), from the case folder.
pub const KEY_CASE_FILE: &str = "case_file";
/// The folder of an agentc00pr case that may be deleted and made again, and
/// faramir's part of it.
const CACHE_DIR: &str = "cache/faramir";

/// The name of a timeline's file without `.csv` (in any case).
pub fn name_of(timeline: &Path) -> String {
    let name = timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "timeline".to_string());
    match name.len().checked_sub(4) {
        Some(k) if k > 0 && name.is_char_boundary(k) && name[k..].eq_ignore_ascii_case(".csv") => name[..k].to_string(),
        _ => name,
    }
}

/// NAME without a `.faramir` at its end, in any case (`WS01.faramir` ->
/// `WS01`). A name that is `.faramir` and nothing else keeps it.
pub fn base_of(name: &str) -> &str {
    let tail = TOOL.len() + 1;
    match name.len().checked_sub(tail) {
        Some(k) if k > 0 && name.is_char_boundary(k) && name.as_bytes()[k] == b'.' && name[k + 1..].eq_ignore_ascii_case(TOOL) => &name[..k],
        _ => name,
    }
}

/// faramir's own file of a timeline: `web.csv` -> `web.faramir`,
/// `WS01.faramir.csv` -> `WS01.faramir`, next to it.
pub fn own_path(timeline: &Path) -> PathBuf {
    timeline.with_file_name(format!("{}.{TOOL}", base_of(&name_of(timeline))))
}

/// The doubled name (`WS01.faramir.csv` -> `WS01.faramir.faramir`): what
/// older versions wrote, and what a timeline uses when the right name is
/// taken by another one. None for a timeline whose name gives no doubled one.
pub fn doubled_path(timeline: &Path) -> Option<PathBuf> {
    let name = name_of(timeline);
    (base_of(&name).len() != name.len()).then(|| timeline.with_file_name(format!("{name}.{TOOL}")))
}

/// agentc00pr's file of a timeline: `WS01.faramir.csv` -> `WS01.faramir.agentc00pr`.
pub fn agent_path(timeline: &Path) -> PathBuf {
    timeline.with_file_name(format!("{}.{AGENT_EXT}", name_of(timeline)))
}

/// `<file>.faramir-tmp-<pid>-<n>`: a name no other writing has, of this
/// process or of another.
pub fn tmp_beside(file: &Path) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(format!(".{TOOL}-tmp-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    PathBuf::from(tmp)
}

/// The whole of `bytes` in `file`, or the file as it was: written beside it
/// under a name of its own and put in its place.
pub fn write_whole(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = tmp_beside(file);
    let written = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, file));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// A JSON object whose values are kept as the text they were read as: read,
/// changed by a key and written back without parsing what is not touched.
/// The order of the keys is the order of the file.
#[derive(Debug, Clone, Default)]
pub struct Object<'a> {
    pairs: Vec<(String, Cow<'a, RawValue>)>,
    changed: bool,
}

impl<'a> Object<'a> {
    /// Reads an object. What is not a JSON object is an error, said in words.
    pub fn parse(text: &'a str) -> Result<Object<'a>, String> {
        struct Pairs<'a>(std::marker::PhantomData<&'a ()>);
        impl<'de: 'a, 'a> serde::de::Visitor<'de> for Pairs<'a> {
            type Value = Vec<(String, Cow<'a, RawValue>)>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut pairs: Self::Value = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, &'de RawValue>()? {
                    // (a key given twice: the last one is the one a reader takes)
                    match pairs.iter_mut().find(|(k, _)| *k == key) {
                        Some(pair) => pair.1 = Cow::Borrowed(value),
                        None => pairs.push((key, Cow::Borrowed(value))),
                    }
                }
                Ok(pairs)
            }
        }
        use serde::Deserializer;
        let mut de = serde_json::Deserializer::from_str(text.trim_start_matches('\u{feff}'));
        let pairs = de.deserialize_map(Pairs(std::marker::PhantomData)).map_err(|e| format!("it is not a JSON object ({e})"))?;
        de.end().map_err(|e| format!("it is not a JSON object ({e})"))?;
        Ok(Object { pairs, changed: false })
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.pairs.iter().map(|(k, _)| k.as_str())
    }

    /// Whether a key is there with a value that is not null.
    pub fn has(&self, key: &str) -> bool {
        self.raw(key).is_some()
    }

    /// The text of a value; a null counts as not there.
    pub fn raw(&self, key: &str) -> Option<&str> {
        self.pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.get()).filter(|t| t.trim() != "null")
    }

    /// A value, parsed.
    pub fn value(&self, key: &str) -> Option<Value> {
        serde_json::from_str(self.raw(key)?).ok()
    }

    /// A value that is a text.
    pub fn text(&self, key: &str) -> Option<String> {
        match self.value(key)? {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// Whether a change was made since the object was read.
    pub fn changed(&self) -> bool {
        self.changed
    }

    /// Sets a key, or takes it out when the value is null. A value equal to
    /// the one there changes nothing.
    pub fn set(&mut self, key: &str, value: &Value) {
        if value.is_null() {
            self.remove(key);
            return;
        }
        // (equal as JSON, however it is spaced in the file: agentc00pr writes indented)
        if self.raw(key).is_some_and(|old| old.len() < 1 << 20 && serde_json::from_str::<Value>(old).is_ok_and(|old| &old == value)) {
            return;
        }
        if let Ok(text) = serde_json::to_string(value) {
            self.set_raw(key, text);
        }
    }

    /// Sets a key to a value given as its JSON text (the rows of a case are
    /// written once and not parsed again). Text that is not JSON is not taken.
    pub fn set_raw(&mut self, key: &str, json: String) {
        let Ok(raw) = RawValue::from_string(json) else { return };
        match self.pairs.iter_mut().find(|(k, _)| k == key) {
            Some(pair) if pair.1.get() == raw.get() => {}
            Some(pair) => {
                pair.1 = Cow::Owned(raw);
                self.changed = true;
            }
            None => {
                self.pairs.push((key.to_string(), Cow::Owned(raw)));
                self.changed = true;
            }
        }
    }

    pub fn remove(&mut self, key: &str) {
        let before = self.pairs.len();
        self.pairs.retain(|(k, _)| k != key);
        self.changed |= self.pairs.len() != before;
    }

    /// The object in one line, each value as it was read or set.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.pairs.iter().map(|(k, v)| k.len() + v.get().len() + 4).sum::<usize>() + 2);
        out.push('{');
        for (i, (k, v)) in self.pairs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
            out.push(':');
            out.push_str(v.get());
        }
        out.push('}');
        out
    }

    /// The object over several lines, a key a line, each value as it was
    /// read or set: how agentc00pr's file is laid out.
    fn to_json_lines(&self) -> String {
        let mut out = String::with_capacity(self.pairs.iter().map(|(k, v)| k.len() + v.get().len() + 8).sum::<usize>() + 4);
        out.push('{');
        for (i, (k, v)) in self.pairs.iter().enumerate() {
            out.push_str(if i > 0 { ",\n  " } else { "\n  " });
            out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
            out.push_str(": ");
            out.push_str(v.get());
        }
        out.push_str(if self.pairs.is_empty() { "}\n" } else { "\n}\n" });
        out
    }
}

/// Where faramir's object was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// faramir's own file next to the timeline
    Own,
    /// the one file of an agentc00pr case, under the timeline's entry
    Shared,
    /// a file an older version left (the doubled name, a file per timeline
    /// inside a case, the per-timeline file of agentc00pr): read where it
    /// is, taken into its place at the next writing
    Older,
}

/// faramir's object as it was read: its JSON text, and where it was.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub text: String,
    pub from: PathBuf,
    pub place: Place,
}

/// Where the object of a case, or of a timeline, is kept.
#[derive(Debug, Clone, PartialEq)]
pub struct Store {
    /// The file it is written to: faramir's own, or the `case.agentc00pr`
    /// of the agentc00pr case the timeline is in.
    pub home: PathBuf,
    /// `home` is the file of an agentc00pr case: the object is under
    /// `timelines` -> this key (the path of the timeline from the case
    /// folder, with forward slashes) -> `faramir`.
    pub shared: Option<String>,
    /// A file an older version left, to take into `home` at the next writing.
    pub older: Option<PathBuf>,
}

/// The text of a file; None when it is not there.
fn text_of(file: &Path) -> Result<Option<String>, FaramirError> {
    let since = std::time::Instant::now();
    loop {
        let again = since.elapsed() < READ_WAIT;
        match std::fs::read(file) {
            Ok(bytes) => match String::from_utf8(bytes) {
                // (a file with nothing in it is one being made: whoever makes it has it empty
                // for the moment between making it and writing what it starts with)
                Ok(text) if again && text.is_empty() => {}
                // (on Windows a file being put in place can be read cut short for a moment)
                Ok(text) if again && cfg!(windows) && !text.trim().is_empty() && serde_json::from_str::<serde::de::IgnoredAny>(&text).is_err() => {}
                Ok(text) => return Ok(Some(text)),
                Err(_) => return Err(unreadable(file, "it is not text (bytes that are not UTF-8)")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if again && held_by_a_writer(&e) => {}
            Err(e) => return Err(unreadable(file, &e.to_string())),
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
}

/// Whether a reading failed because a writer has the file for a moment. On
/// Windows the lock of a writer is mandatory: another handle's read fails
/// with ERROR_LOCK_VIOLATION (33), and around the replacing of the file with
/// ERROR_SHARING_VIOLATION (32) or access denied (5). Readers take no lock:
/// they try again.
fn held_by_a_writer(e: &std::io::Error) -> bool {
    cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33))
}

/// Whether a lock was refused because the file system has none to give (a
/// network share: ENOTSUP, ENOLCK, EOPNOTSUPP; on Windows
/// ERROR_INVALID_FUNCTION or ERROR_NOT_SUPPORTED), not because it is held.
fn no_locks_here(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    match e.raw_os_error() {
        Some(code) if cfg!(windows) => matches!(code, 1 | 50),
        // ENOLCK is 37 on Linux and 77 on macOS; ENOTSUP/EOPNOTSUPP 95 on Linux, 45 and 102 on macOS
        Some(code) => matches!(code, 37 | 45 | 77 | 95 | 102),
        None => false,
    }
}

/// Said once in a program (`ERR_CASE_STATE_NO_LOCK`, 8026): the folder of
/// this file gives no locks.
fn no_locks_said(file: &Path) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "{}",
            FaramirError::CaseStateNoLock(format!("{}: the file system of this folder gives no file locks (a network share). faramir writes all the same and reads back that its part is there, but two programs that save in the same instant could lose a change of one of them", file.display()))
        );
    }
}

#[cfg(test)]
thread_local! {
    /// A test says the file system has no locks.
    static NO_LOCKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn is_agent_file(file: &Path) -> bool {
    file.extension().is_some_and(|e| e.eq_ignore_ascii_case(AGENT_EXT))
}

/// A file that is there and is not what it should be: said with the code of
/// its kind (8001 for a case of faramir, 8018 for a file of agentc00pr).
fn unreadable(file: &Path, why: &str) -> FaramirError {
    if is_agent_file(file) {
        FaramirError::CaseStateUnreadable(format!(
            "{}: {why}. It is left as it is and nothing is written to it: what faramir would keep there (views, notes, how the window was left) stays in memory until the window closes. Repair the file or move it away",
            file.display()
        ))
    } else {
        FaramirError::CaseUnreadable(format!("{}: not a faramir case ({why})", file.display()))
    }
}

fn not_written(file: &Path, e: &dyn std::fmt::Display) -> FaramirError {
    FaramirError::CaseWriteFailed(format!("{}: {e}", file.display()))
}

/// A file of agentc00pr, read: an object with its mark.
fn agent_object<'a>(file: &Path, text: &'a str) -> Result<Object<'a>, FaramirError> {
    let whole = Object::parse(text).map_err(|why| unreadable(file, &why))?;
    if !whole.pairs.iter().any(|(k, _)| k == AGENT_MARK) {
        return Err(unreadable(file, &format!("it has no \"{AGENT_MARK}\" in it: not a file of agentc00pr")));
    }
    Ok(whole)
}

/// The object under `key` of an object of a file of agentc00pr, as text:
/// None when it has none (or a null), an error when it is not an object.
fn object_under(file: &Path, of: &Object, key: &str, said: &str) -> Result<Option<String>, FaramirError> {
    match of.raw(key) {
        None => Ok(None),
        Some(raw) if raw.trim() == "null" => Ok(None),
        Some(raw) if raw.trim_start().starts_with('{') => Ok(Some(raw.to_string())),
        Some(_) => Err(unreadable(file, &format!("its {said} is not an object"))),
    }
}

/// The key a timeline has in the file of the case, as that file spells it
/// (on Windows `Processed/WS01` and `processed/ws01` are one folder).
fn key_as_kept(timelines: &Object, key: &str) -> String {
    if timelines.has(key) || !cfg!(windows) {
        return key.to_string();
    }
    timelines.keys().find(|k| k.eq_ignore_ascii_case(key)).map(str::to_string).unwrap_or_else(|| key.to_string())
}

/// faramir's object of the timeline `key` in the text of a case file.
fn shared_get(file: &Path, text: &str, key: &str) -> Result<Option<String>, FaramirError> {
    let top = agent_object(file, text)?;
    let Some(timelines) = object_under(file, &top, KEY_TIMELINES, "\"timelines\"")? else { return Ok(None) };
    let timelines = Object::parse(&timelines).map_err(|why| unreadable(file, &why))?;
    let Some(entry) = object_under(file, &timelines, &key_as_kept(&timelines, key), &format!("entry of the timeline \"{key}\""))? else { return Ok(None) };
    let entry = Object::parse(&entry).map_err(|why| unreadable(file, &why))?;
    object_under(file, &entry, TOOL, &format!("\"{TOOL}\" object of the timeline \"{key}\""))
}

/// The file name of the timeline an object names, when it names one.
fn timeline_named(text: &str) -> Option<String> {
    let named = Object::parse(text).ok()?.text(KEY_TIMELINE)?;
    // (written by any system: the last part of the path, whichever way its bars lean)
    named.rsplit(['/', '\\']).next().map(str::to_string).filter(|n| !n.is_empty())
}

/// Whether the file at `file` is free to keep `csv` (the file name of a
/// timeline): it names that timeline, or names none, or does not read (then
/// the writing says so, and nothing is written over it).
fn keeps(file: &Path, csv: &str) -> bool {
    match std::fs::read_to_string(file) {
        Ok(text) => timeline_named(&text).is_none_or(|named| named.eq_ignore_ascii_case(csv)),
        Err(_) => true,
    }
}

/// The entry of the file of an agentc00pr case that says it is the case
/// given as `this` (the path of its case file from the case folder).
fn entry_of_case(home: &Path, this: &str) -> Option<String> {
    let text = std::fs::read_to_string(home).ok()?;
    let top = agent_object(home, &text).ok()?;
    let timelines = Object::parse(top.raw(KEY_TIMELINES)?).ok()?;
    let same = |said: &str| if cfg!(windows) { said.eq_ignore_ascii_case(this) } else { said == this };
    let found = timelines.keys().find(|key| {
        let mine = timelines.raw(key).and_then(|entry| Object::parse(entry).ok()).and_then(|entry| entry.raw(TOOL).and_then(|mine| Object::parse(mine).ok().and_then(|mine| mine.text(KEY_CASE_FILE))));
        mine.is_some_and(|said| same(&said))
    });
    found.map(str::to_string)
}

/// The per-timeline file of agentc00pr an earlier version wrote faramir's
/// part in, when it is there with a `faramir` key.
fn legacy_agent(timeline: &Path) -> Option<PathBuf> {
    let file = agent_path(timeline);
    let text = std::fs::read_to_string(&file).ok()?;
    let whole = agent_object(&file, &text).ok()?;
    whole.raw(TOOL).is_some_and(|raw| raw.trim_start().starts_with('{')).then_some(file)
}

/// The text of faramir's object in a file an older version left.
fn older_text(older: &Path) -> Result<Option<String>, FaramirError> {
    let Some(text) = text_of(older)? else { return Ok(None) };
    if !is_agent_file(older) {
        return Ok(Some(text));
    }
    let whole = agent_object(older, &text)?;
    object_under(older, &whole, TOOL, &format!("\"{TOOL}\" key"))
}

/// The file an older version kept the case `DIR/B.faramir` in when its
/// timeline is `B.faramir.csv`: the doubled name, `B.faramir.faramir`. Only
/// while the case has no file under the right name.
fn doubled_of_case(case_path: &Path) -> Option<PathBuf> {
    if case_path.exists() {
        return None;
    }
    let stem = case_path.file_stem()?.to_string_lossy().to_string();
    let doubled = case_path.with_file_name(format!("{stem}.{TOOL}.{TOOL}"));
    let named = timeline_named(&std::fs::read_to_string(&doubled).ok()?)?;
    named.eq_ignore_ascii_case(&format!("{stem}.{TOOL}.csv")).then_some(doubled)
}

/// The folder of the agentc00pr case a timeline is in: the nearest folder
/// above it that holds a `case.json` (agentc00pr's, never written by
/// faramir). None for a timeline outside any case.
pub fn case_folder_of(timeline: &Path) -> Option<PathBuf> {
    let whole = std::path::absolute(timeline).ok()?;
    whole.parent()?.ancestors().find(|dir| dir.join(AGENT_CASE).is_file()).map(Path::to_path_buf)
}

/// The key of a timeline in the file of its case: its path from the case
/// folder, with forward slashes (`processed/WS01/faramir/WS01.faramir.csv`).
pub fn key_in(case_folder: &Path, timeline: &Path) -> Option<String> {
    let whole = std::path::absolute(timeline).ok()?;
    let rel = whole.strip_prefix(case_folder).ok()?;
    let parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Whether the open file `handle` is still the file at `path`: a writer
/// that waited for the lock holds the file as it was, and the one that had
/// the lock has put a new file in its place.
#[cfg(unix)]
fn still_at(handle: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (handle.metadata(), std::fs::metadata(path)) {
        (Ok(held), Ok(there)) => held.dev() == there.dev() && held.ino() == there.ino(),
        _ => false,
    }
}

/// On Windows: the same volume serial number and file index
/// (`GetFileInformationByHandle`, declared here because the standard
/// library's accessors for the two numbers are not stable). The creation
/// time cannot stand in for them: NTFS gives a file renamed over another the
/// creation time of the one it replaced.
///
/// Written on a Mac and never compiled or run on Windows: to be checked
/// there (the test of many processes writing one file is the check).
#[cfg(windows)]
fn still_at(handle: &std::fs::File, path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        attributes: u32,
        creation: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(file: *mut std::ffi::c_void, info: *mut Info) -> i32;
    }
    let id = |f: &std::fs::File| {
        let mut info = Info::default();
        // SAFETY: a documented Win32 call that fills the struct it is given, for a
        // handle that is open for as long as `f` is borrowed.
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as *mut std::ffi::c_void, &mut info) };
        (ok != 0).then_some((info.volume, info.index_high, info.index_low))
    };
    match (id(handle), std::fs::File::open(path).ok().as_ref().and_then(id)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(not(any(unix, windows)))]
fn still_at(_handle: &std::fs::File, path: &Path) -> bool {
    path.is_file()
}

/// The rows of each piece of the evidence of a case taken out of it:
/// faramir's `evidence` (an array of pieces) without their rows, each piece
/// saying how many it had (`rows_kept`), and the text of the file that keeps
/// them. None when no piece has rows.
fn split_rows(evidence: &str, mark: &str, key: &str) -> Result<(String, Option<(String, usize)>), String> {
    let pieces: Vec<Box<RawValue>> = serde_json::from_str(evidence).map_err(|e| format!("its evidence is not a list ({e})"))?;
    let (mut without, mut kept, mut total) = (Vec::new(), Vec::new(), 0usize);
    for piece in &pieces {
        let mut piece = Object::parse(piece.get())?;
        let rows = piece.raw("rows").unwrap_or("[]").to_string();
        let n = serde_json::from_str::<Vec<serde::de::IgnoredAny>>(&rows).map(|r| r.len()).unwrap_or(0);
        total += n;
        let mut one = Object::default();
        one.set("path", &piece.value("path").unwrap_or(Value::Null));
        one.set_raw("rows", rows);
        kept.push(one.to_json());
        piece.set_raw("rows", "[]".to_string());
        piece.set("rows_kept", &Value::from(n));
        without.push(piece.to_json());
    }
    let without = format!("[{}]", without.join(","));
    if total == 0 {
        return Ok((without, None));
    }
    let mut cache = Object::default();
    cache.set("faramir_rows", &Value::from(1));
    cache.set("mark", &Value::from(mark));
    cache.set(KEY_TIMELINE, &Value::from(key));
    cache.set_raw("evidence", format!("[{}]", kept.join(",")));
    Ok((without, Some((cache.to_json(), total))))
}

/// The rows put back into the pieces of `evidence`, from the text of the
/// file that keeps them; None when that file is not the one the object
/// names (another mark), or does not say the same pieces.
fn join_rows(evidence: &str, cache: &str, mark: &str) -> Option<String> {
    let cache = Object::parse(cache).ok()?;
    if cache.text("mark").as_deref() != Some(mark) {
        return None;
    }
    let kept: Vec<Box<RawValue>> = serde_json::from_str(cache.raw("evidence")?).ok()?;
    let pieces: Vec<Box<RawValue>> = serde_json::from_str(evidence).ok()?;
    if kept.len() != pieces.len() {
        return None;
    }
    let mut out = Vec::new();
    for (piece, kept) in pieces.iter().zip(&kept) {
        let (mut piece, kept) = (Object::parse(piece.get()).ok()?, Object::parse(kept.get()).ok()?);
        if piece.value("path") != kept.value("path") {
            return None;
        }
        piece.set_raw("rows", kept.raw("rows")?.to_string());
        piece.remove("rows_kept");
        out.push(piece.to_json());
    }
    Some(format!("[{}]", out.join(",")))
}

/// The pieces of `evidence` whose rows are gone: each one that had rows is
/// to be read again (`pending`). How many pieces that is.
fn rows_gone(evidence: &str) -> Option<(String, usize)> {
    let pieces: Vec<Box<RawValue>> = serde_json::from_str(evidence).ok()?;
    let (mut out, mut lost) = (Vec::new(), 0);
    for piece in &pieces {
        let mut piece = Object::parse(piece.get()).ok()?;
        if piece.value("rows_kept").and_then(|n| n.as_u64()).unwrap_or(0) > 0 {
            piece.set("status", &Value::from("pending"));
            lost += 1;
        }
        piece.remove("rows_kept");
        out.push(piece.to_json());
    }
    Some((format!("[{}]", out.join(",")), lost))
}

impl Store {
    /// Where what faramir keeps of a timeline goes.
    ///
    /// - A timeline inside an agentc00pr case: the one file of that case.
    /// - Otherwise faramir's own file next to it, under the doubled name
    ///   when the right one keeps another timeline;
    ///   `ERR_CASE_STATE_OTHER_TIMELINE` when the only name the timeline can
    ///   have is taken by another one.
    pub fn of_timeline(timeline: &Path) -> Result<Store, FaramirError> {
        let csv = timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let (own, doubled) = (own_path(timeline), doubled_path(timeline));
        if let Some((folder, key)) = case_folder_of(timeline).and_then(|f| key_in(&f, timeline).map(|k| (f, k))) {
            let older = std::iter::once(own).chain(doubled).find(|p| p.is_file() && keeps(p, &csv)).or_else(|| legacy_agent(timeline));
            return Ok(Store { home: folder.join(AGENT_FILE), shared: Some(key), older });
        }
        if own.is_file() {
            if keeps(&own, &csv) {
                return Ok(Store { home: own, shared: None, older: None });
            }
            return match doubled {
                Some(d) => Ok(Store { home: d, shared: None, older: None }),
                None => {
                    let other = std::fs::read_to_string(&own).ok().and_then(|t| timeline_named(&t)).unwrap_or_default();
                    Err(FaramirError::CaseStateOtherTimeline(format!(
                        "{} keeps what is remembered of {other}, not of {csv}: nothing of {csv} is written to it. What the window keeps of this timeline (views, notes, how it was left) stays in memory until it closes. Give the timeline another name, or open the case with --case {}",
                        own.display(),
                        own.display()
                    )))
                }
            };
        }
        let older = doubled.filter(|d| d.is_file() && keeps(d, &csv)).or_else(|| legacy_agent(timeline));
        Ok(Store { home: own, shared: None, older })
    }

    /// Where the case given as `case_path` (`DIR/B.faramir`) is kept.
    /// Outside an agentc00pr case: that file. Inside one: the file of that
    /// case, under the entry of the timeline of the case (the entry that
    /// says it is this case, or the one of `DIR/B.csv`); a `B.faramir` an
    /// earlier version wrote there is read where it is and taken in.
    pub fn of_case(case_path: &Path) -> Store {
        let Some(folder) = case_folder_of(case_path) else {
            return Store { home: case_path.to_path_buf(), shared: None, older: doubled_of_case(case_path) };
        };
        let home = folder.join(AGENT_FILE);
        let dir = case_path.parent().unwrap_or(Path::new(""));
        let stem = case_path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let default = || key_in(&folder, &dir.join(format!("{stem}.csv"))).unwrap_or_else(|| format!("{stem}.csv"));
        if case_path.is_file() {
            let named = std::fs::read_to_string(case_path).ok().and_then(|t| Object::parse(&t).ok().and_then(|o| o.text(KEY_TIMELINE)));
            let key = named.and_then(|t| key_in(&folder, &if Path::new(&t).is_absolute() { PathBuf::from(t) } else { dir.join(t) })).unwrap_or_else(default);
            return Store { home, shared: Some(key), older: Some(case_path.to_path_buf()) };
        }
        let said = key_in(&folder, case_path).and_then(|this| entry_of_case(&home, &this));
        Store { home, shared: Some(said.unwrap_or_else(default)), older: doubled_of_case(case_path) }
    }

    /// Where the case given as `case_path` is written, its timeline known.
    pub fn for_case_write(case_path: &Path, timeline: &Path) -> Store {
        let found = Store::of_case(case_path);
        match (case_folder_of(case_path), found.shared.is_some()) {
            (Some(folder), true) => match key_in(&folder, timeline) {
                Some(key) => Store { shared: Some(key), ..found },
                // (a timeline written outside the case folder: the entry the case has)
                None => found,
            },
            _ => found,
        }
    }

    /// What a case kept in the file of an agentc00pr case says it is: the
    /// case file it was given as, from the case folder. None outside one.
    pub fn case_file_said(&self, case_path: &Path) -> Option<String> {
        self.shared.as_ref()?;
        key_in(self.home.parent()?, case_path)
    }

    /// faramir's object at `home`, as text.
    fn at_home(&self) -> Result<Option<String>, FaramirError> {
        let Some(text) = text_of(&self.home)? else { return Ok(None) };
        match &self.shared {
            Some(key) => shared_get(&self.home, &text, key),
            // (a file just made to be locked, with nothing in it yet)
            None if text == OWN_FIRST => Ok(None),
            None => Ok(Some(text)),
        }
    }

    /// The file that keeps the rows of the evidence of a case that is in
    /// the file of an agentc00pr case: in the `cache` folder of that case
    /// (the part of a case that may be deleted and made again), one file
    /// for each timeline, named after its path from the case folder.
    pub fn rows_file(&self) -> Option<PathBuf> {
        let key = self.shared.as_ref()?;
        let name: String = key.chars().map(|c| if c == '/' || c == '\\' || c == ':' { '_' } else { c }).collect();
        Some(self.home.parent()?.join(CACHE_DIR).join(format!("{name}.rows.json")))
    }

    /// faramir's object with the rows of its evidence in it, as a case is
    /// read to be run. Outside an agentc00pr case the rows are in the
    /// object; inside one they are read from [`Store::rows_file`]. When
    /// that file is gone, or is not the one the object names (the `cache`
    /// folder was deleted, or copied from another time), the pieces that
    /// had rows come back as not read yet, to be read again by the next
    /// run: the second value says how many, and why.
    pub fn read_with_rows(&self) -> Result<Option<(Loaded, Option<String>)>, FaramirError> {
        let Some(mut loaded) = self.read()? else { return Ok(None) };
        if loaded.place != Place::Shared {
            return Ok(Some((loaded, None)));
        }
        let mut object = Object::parse(&loaded.text).map_err(|why| unreadable(&loaded.from, &why))?;
        let Some(evidence) = object.raw("evidence").map(str::to_string) else { return Ok(Some((loaded, None))) };
        let said = object.value(KEY_ROWS);
        let mark = said.as_ref().and_then(|v| v.get("mark")).and_then(|m| m.as_str()).unwrap_or("").to_string();
        let file = self.rows_file();
        let joined = match (&file, said.is_some()) {
            (Some(file), true) => std::fs::read_to_string(file).ok().and_then(|cache| join_rows(&evidence, &cache, &mark)),
            _ => None,
        };
        let mut lost = None;
        match joined {
            Some(evidence) => object.set_raw("evidence", evidence),
            None => {
                if let Some((evidence, pieces)) = rows_gone(&evidence) {
                    object.set_raw("evidence", evidence);
                    if pieces > 0 {
                        lost = Some(format!(
                            "{}: the rows of {pieces} piece(s) of evidence are not there, or are of another writing of the case (the `cache` folder of the agentc00pr case was deleted or replaced). The timeline is as it was; those pieces are read again by the next run of the case",
                            file.map(|f| f.display().to_string()).unwrap_or_default()
                        ));
                    }
                }
            }
        }
        object.remove(KEY_ROWS);
        loaded.text = object.to_json();
        Ok(Some((loaded, lost)))
    }

    /// faramir's object, read. None when nothing is kept yet. Nothing is
    /// written: a file an older version left is read where it is.
    pub fn read(&self) -> Result<Option<Loaded>, FaramirError> {
        if let Some(text) = self.at_home()? {
            return Ok(Some(Loaded { text, from: self.home.clone(), place: if self.shared.is_some() { Place::Shared } else { Place::Own } }));
        }
        if let Some(older) = &self.older {
            if let Some(text) = older_text(older)? {
                return Ok(Some(Loaded { text, from: older.clone(), place: Place::Older }));
            }
        }
        Ok(None)
    }

    /// Changes faramir's object and writes it (see the module). `change` is
    /// given the object as it is on disk now, empty when nothing is kept
    /// yet; an error from it leaves everything as it was. True when the file
    /// was written, false when the change left the object as it was.
    pub fn update(&self, change: &mut dyn FnMut(&mut Object) -> Result<(), FaramirError>) -> Result<bool, FaramirError> {
        self.settle()?;
        self.write(change)
    }

    /// Takes faramir's object away: its entry of the case file, or its own
    /// file. (What was kept of a timeline has gone into the case made of it.)
    pub fn clear(&self) -> Result<(), FaramirError> {
        if self.shared.is_none() {
            return match std::fs::remove_file(&self.home) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(not_written(&self.home, &e)),
            };
        }
        if self.at_home()?.is_none() {
            return Ok(());
        }
        if let Some(rows) = self.rows_file() {
            let _ = std::fs::remove_file(rows);
        }
        self.write(&mut |mine| {
            if !mine.pairs.is_empty() {
                mine.pairs.clear();
                mine.changed = true;
            }
            Ok(())
        })
        .map(|_| ())
    }

    /// The text of the whole case file with faramir's object of this
    /// timeline changed; None when the change left it as it was. Everything
    /// else in the file (its other keys, the other timelines, the other
    /// tools' objects of this timeline) is copied as the text it was.
    fn shared_text(&self, key: &str, before: Option<&str>, change: &mut dyn FnMut(&mut Object) -> Result<(), FaramirError>) -> Result<Option<(String, Option<String>)>, FaramirError> {
        let file = &self.home;
        let mut top = match before {
            Some(text) => agent_object(file, text)?,
            // (the first thing kept in a case makes its file)
            None => {
                let mut top = Object::default();
                top.set(AGENT_MARK, &Value::from(AGENT_FORMAT));
                top.set(KEY_REV, &Value::from(0));
                top
            }
        };
        let timelines_text = object_under(file, &top, KEY_TIMELINES, "\"timelines\"")?.unwrap_or_else(|| "{}".to_string());
        let mut timelines = Object::parse(&timelines_text).map_err(|why| unreadable(file, &why))?;
        let key = key_as_kept(&timelines, key);
        let entry_text = object_under(file, &timelines, &key, &format!("entry of the timeline \"{key}\""))?.unwrap_or_else(|| "{}".to_string());
        let mut entry = Object::parse(&entry_text).map_err(|why| unreadable(file, &why))?;
        let mine_text = object_under(file, &entry, TOOL, &format!("\"{TOOL}\" object of the timeline \"{key}\""))?.unwrap_or_else(|| "{}".to_string());
        let mut mine = Object::parse(&mine_text).map_err(|why| unreadable(file, &why))?;
        let (evidence_was, rows_were) = (mine.raw("evidence").map(str::to_string), mine.raw(KEY_ROWS).map(str::to_string));
        change(&mut mine)?;
        if !mine.changed {
            return Ok(None);
        }
        // The rows of the evidence do not go in the file every tool of the case
        // rewrites: a run that wrote them into the object has them taken out, into
        // the `cache` folder of the case, and the object says which writing they are of.
        if mine.raw("evidence").map(str::to_string) != evidence_was && mine.raw(KEY_ROWS).map(str::to_string) == rows_were {
            if let (Some(evidence), Some(rows_file)) = (mine.raw("evidence").map(str::to_string), self.rows_file()) {
                let mark = format!("{:x}-{:x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0), std::process::id());
                let (without, kept) = split_rows(&evidence, &mark, &key).map_err(|why| unreadable(file, &why))?;
                mine.set_raw("evidence", without);
                match kept {
                    Some((cache, rows)) => {
                        if let Some(dir) = rows_file.parent() {
                            std::fs::create_dir_all(dir).map_err(|e| not_written(&rows_file, &e))?;
                        }
                        write_whole(&rows_file, cache.as_bytes()).map_err(|e| not_written(&rows_file, &e))?;
                        let from_case = self.home.parent().and_then(|folder| key_in(folder, &rows_file)).unwrap_or_default();
                        mine.set(KEY_ROWS, &serde_json::json!({ "file": from_case, "mark": mark, "rows": rows }));
                    }
                    None => {
                        let _ = std::fs::remove_file(&rows_file);
                        mine.remove(KEY_ROWS);
                    }
                }
            }
        }
        // (an object with nothing in it is not kept, nor a timeline with no tool)
        let mine = (!mine.is_empty()).then(|| mine.to_json());
        match &mine {
            None => entry.remove(TOOL),
            Some(json) => entry.set_raw(TOOL, json.clone()),
        }
        if entry.is_empty() {
            timelines.remove(&key);
        } else {
            timelines.set_raw(&key, entry.to_json());
        }
        top.set_raw(KEY_TIMELINES, timelines.to_json());
        let rev = top.value(KEY_REV).and_then(|n| n.as_u64()).unwrap_or(0);
        top.set(KEY_REV, &Value::from(rev + 1));
        Ok(Some((top.to_json_lines(), mine)))
    }

    fn write(&self, change: &mut dyn FnMut(&mut Object) -> Result<(), FaramirError>) -> Result<bool, FaramirError> {
        self.write_within(change, LOCK_WAIT)
    }

    /// The text the file is to have, from the text it has; None when the
    /// change leaves faramir's object as it is.
    fn text_after(&self, before: Option<&str>, change: &mut dyn FnMut(&mut Object) -> Result<(), FaramirError>) -> Result<Option<String>, FaramirError> {
        match &self.shared {
            Some(key) => Ok(self.shared_text(key, before, change)?.map(|(text, _)| text)),
            None => {
                let mut mine = match before {
                    Some(t) => Object::parse(t).map_err(|why| unreadable(&self.home, &why))?,
                    None => Object::default(),
                };
                change(&mut mine)?;
                Ok(mine.changed.then(|| mine.to_json()))
            }
        }
    }

    /// One writing, lossless between programs: "read again, compare, put
    /// in place" loses the writing of whoever reads between another's
    /// reading and its replacing, so the file itself is locked for the
    /// time a writing takes (an advisory lock of the system on the open
    /// file; no lock file is made).
    ///
    /// 1. The file is opened (made first when it is not there, by whoever
    ///    gets to make it) and locked, waiting up to `wait` for whoever has
    ///    it (`ERR_CASE_STATE_BUSY` after that).
    /// 2. With the lock held, the path is checked to still name the file
    ///    that was locked: the writer that had the lock put a new file in
    ///    its place, and a waiter holds the old one. It starts again.
    /// 3. The file is read through its path, faramir's object changed, the
    ///    whole written under a temporary name of its own, flushed to the
    ///    disk and put in place; the lock goes with the handle.
    ///
    /// Readers do not lock: a file put in place whole is read whole. On
    /// Windows the lock is mandatory and a reading can fail while a writer
    /// has the file: readers try again for up to two seconds.
    ///
    /// A file system that refuses locks (a network share) still gets the
    /// writing: see [`Store::write_unlocked`], and `ERR_CASE_STATE_NO_LOCK`.
    fn write_within(&self, change: &mut dyn FnMut(&mut Object) -> Result<(), FaramirError>, wait: std::time::Duration) -> Result<bool, FaramirError> {
        use std::io::Write;
        let since = std::time::Instant::now();
        let busy = || FaramirError::CaseStateBusy(format!("{} is being written by another program, and still was after {:.0} s: faramir's part was not written. It is kept in memory and written at the next change, or when the window closes", self.home.display(), wait.as_secs_f64()));
        loop {
            let (handle, made) = match std::fs::File::open(&self.home) {
                Ok(f) => (f, false),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // (nothing there, and nothing to keep: no file is made to find that out)
                    if self.text_after(None, change)?.is_none() {
                        return Ok(false);
                    }
                    if let Some(dir) = self.home.parent().filter(|d| !d.as_os_str().is_empty() && !d.is_dir()) {
                        std::fs::create_dir_all(dir).map_err(|e| not_written(&self.home, &e))?;
                    }
                    let first = if self.shared.is_some() { format!("{{\"{AGENT_MARK}\":{AGENT_FORMAT},\"{KEY_REV}\":0,\"{KEY_TIMELINES}\":{{}}}}") } else { OWN_FIRST.to_string() };
                    // It is made whole under a temporary name and given its name by a link,
                    // which the system refuses when the name is taken: whoever opens the file
                    // finds what it starts with in it. (Made by its name and then written, it
                    // was empty for a moment, and a writer that opened it then could not read it.)
                    let tmp = tmp_beside(&self.home);
                    let linked = std::fs::File::create(&tmp).and_then(|mut f| f.write_all(first.as_bytes()).and_then(|()| f.sync_all())).and_then(|()| std::fs::hard_link(&tmp, &self.home));
                    let _ = std::fs::remove_file(&tmp);
                    match linked {
                        Ok(()) => match std::fs::File::open(&self.home) {
                            Ok(f) => (f, true),
                            // (taken away already by a writer that had nothing to keep in it)
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(unreadable(&self.home, &e.to_string())),
                        },
                        // (another writer made it first: it is opened like any other)
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                        // A file system with no links (FAT, some network shares) has it made by
                        // its name: a reader that finds it empty waits for it (see `text_of`).
                        Err(_) => match std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&self.home) {
                            Ok(mut f) => match f.write_all(first.as_bytes()).and_then(|()| f.sync_all()) {
                                Ok(()) => (f, true),
                                Err(e) => {
                                    let _ = std::fs::remove_file(&self.home);
                                    return Err(not_written(&self.home, &e));
                                }
                            },
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                            Err(e) => return Err(not_written(&self.home, &e)),
                        },
                    }
                }
                Err(e) => return Err(unreadable(&self.home, &e.to_string())),
            };
            let mut locked = true;
            loop {
                #[cfg(test)]
                if NO_LOCKS.get() {
                    locked = false;
                    break;
                }
                match handle.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) if since.elapsed() >= wait => return Err(busy()),
                    Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(4)),
                    // A file system with no locks to give (a network share) does not stop the
                    // writing: it is made as before them (read again, put in place), read back
                    // to see faramir's part is there, made again when it is not, and said once.
                    Err(std::fs::TryLockError::Error(e)) if no_locks_here(&e) => {
                        no_locks_said(&self.home);
                        locked = false;
                        break;
                    }
                    Err(std::fs::TryLockError::Error(e)) => return Err(not_written(&self.home, &format!("it could not be locked: {e}"))),
                }
            }
            if !locked {
                drop(handle);
                return self.write_unlocked(change, made);
            }
            if !still_at(&handle, &self.home) {
                if since.elapsed() >= wait {
                    return Err(busy());
                }
                continue;
            }
            // (the file made just now is taken away again when nothing is written to it)
            let unmade = |made: bool| {
                if made {
                    let _ = std::fs::remove_file(&self.home);
                }
            };
            let before = text_of(&self.home).inspect_err(|_| unmade(made))?;
            let before = before.filter(|text| !(self.shared.is_none() && text == OWN_FIRST));
            let text = match self.text_after(before.as_deref(), change) {
                Ok(Some(text)) => text,
                Ok(None) => {
                    unmade(made);
                    return Ok(false);
                }
                Err(e) => {
                    unmade(made);
                    return Err(e);
                }
            };
            let tmp = tmp_beside(&self.home);
            let written = std::fs::File::create(&tmp).and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all())).and_then(|()| std::fs::rename(&tmp, &self.home));
            if let Err(e) = written {
                let _ = std::fs::remove_file(&tmp);
                unmade(made);
                return Err(not_written(&self.home, &e));
            }
            return Ok(true);
        }
    }

    /// A writing where the file system gives no locks: the file is read,
    /// changed and put in place, then read back; when faramir's part is not
    /// what was written (another program put its copy over it in the same
    /// instant), it is made again on what is there, up to eight times.
    fn write_unlocked(&self, change: &mut dyn FnMut(&mut Object) -> Result<(), FaramirError>, made: bool) -> Result<bool, FaramirError> {
        use std::io::Write;
        let mut written = false;
        for _ in 0..TRIES {
            let before = text_of(&self.home)?.filter(|text| !(self.shared.is_none() && text == OWN_FIRST));
            let Some(text) = self.text_after(before.as_deref(), change)? else {
                // (nothing to change on what is there: the part is in the file)
                if made && !written {
                    let _ = std::fs::remove_file(&self.home);
                }
                return Ok(written);
            };
            let tmp = tmp_beside(&self.home);
            let put = std::fs::File::create(&tmp).and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all())).and_then(|()| std::fs::rename(&tmp, &self.home));
            if let Err(e) = put {
                let _ = std::fs::remove_file(&tmp);
                return Err(not_written(&self.home, &e));
            }
            written = true;
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Err(FaramirError::CaseStateBusy(format!("{} kept being written over by another program, in a folder with no file locks: faramir's part could not be seen written. It is kept in memory and written at the next change, or when the window closes", self.home.display())))
    }

    /// What an older version left is put in its place, when the place has
    /// nothing of faramir's yet: its content is written there, read back to
    /// check it is the same, and only then removed from where it was.
    ///
    /// - Inside an agentc00pr case: a `BASE.faramir`, a doubled-name file or
    ///   faramir's key of a per-timeline `NAME.agentc00pr` next to the
    ///   timeline goes into the file of the case.
    /// - Outside: a doubled-name file, or faramir's key of a per-timeline
    ///   `NAME.agentc00pr`, goes into `BASE.faramir`.
    ///
    /// A failure (`ERR_CASE_STATE_ADOPT`, or the code of what stopped it)
    /// leaves both as they were. What does not read is left where it is.
    pub fn settle(&self) -> Result<(), FaramirError> {
        let Some(older) = self.older.as_deref().filter(|o| o.is_file()) else { return Ok(()) };
        let not_same = || FaramirError::CaseStateAdopt(format!("{} was copied into {} and did not read back the same: both are left as they are", older.display(), self.home.display()));
        let not_removed = |e: &dyn std::fmt::Display| FaramirError::CaseStateAdopt(format!("{} is now in {} and could not be removed: {e}. It is not read any more; remove it by hand", older.display(), self.home.display()));
        // the place is the one in use: a file that turns up later is left alone
        if self.at_home()?.is_some() {
            return Ok(());
        }
        // a file that does not read, or is not a case of faramir, stays where it is
        let Ok(Some(old_text)) = older_text(older) else { return Ok(()) };
        let Ok(old) = Object::parse(&old_text) else { return Ok(()) };
        if (self.shared.is_some() || is_agent_file(older)) && !old.has(CASE_MARK) {
            return Ok(());
        }
        if self.shared.is_some() {
            let taken = old.to_json();
            self.write(&mut |mine| {
                if mine.is_empty() {
                    mine.pairs = old.pairs.iter().map(|(k, v)| (k.clone(), Cow::Owned(v.clone().into_owned()))).collect();
                    mine.changed = true;
                }
                Ok(())
            })?;
            // (read back as it was taken: with the rows of its evidence, which went to the cache of the case)
            let back = self.read_with_rows()?.filter(|(loaded, lost)| loaded.place == Place::Shared && lost.is_none()).map(|(loaded, _)| loaded.text);
            let same = match back {
                Some(back) if back == taken => true,
                Some(back) => serde_json::from_str::<Value>(&back).ok().zip(serde_json::from_str::<Value>(&taken).ok()).is_some_and(|(a, b)| a == b),
                None => false,
            };
            if !same {
                return Err(not_same());
            }
        } else {
            let taken = old.to_json();
            self.write(&mut |mine| {
                if mine.is_empty() {
                    mine.pairs = old.pairs.iter().map(|(k, v)| (k.clone(), Cow::Owned(v.clone().into_owned()))).collect();
                    mine.changed = true;
                }
                Ok(())
            })?;
            if self.at_home()?.as_deref() != Some(taken.as_str()) {
                return Err(not_same());
            }
        }
        if !is_agent_file(older) {
            return std::fs::remove_file(older).map_err(|e| not_removed(&e));
        }
        // faramir's key leaves the per-timeline file of agentc00pr; the file itself
        // goes when nothing but its own marks is left in it
        let text = text_of(older).map_err(|e| not_removed(&e))?.unwrap_or_default();
        let mut whole = agent_object(older, &text).map_err(|e| not_removed(&e))?;
        whole.remove(TOOL);
        if whole.keys().all(|k| k == AGENT_MARK || k == KEY_TIMELINE) {
            std::fs::remove_file(older).map_err(|e| not_removed(&e))
        } else {
            write_whole(older, whole.to_json_lines().as_bytes()).map_err(|e| not_removed(&e))
        }
    }
}

/// What `--state` says: where the object is kept, why there, and what it
/// holds, a key a line.
pub fn describe(store: &Store) -> Vec<String> {
    let mut out = Vec::new();
    let home = || match &store.shared {
        Some(key) => {
            let folder = store.home.parent().unwrap_or(Path::new("")).display().to_string();
            let rows = match store.rows_file().filter(|f| f.is_file()) {
                Some(f) => format!("\n  the rows of the evidence: {} ({}): they are megabytes, and can be read again from the evidence, so they are kept out of the file every tool of the case rewrites", f.display(), bytes_said(std::fs::metadata(&f).map(|m| m.len() as usize).unwrap_or(0))),
                None => String::new(),
            };
            format!(
                "Kept in: {}\n  under \"timelines\" -> \"{key}\" -> \"{TOOL}\"\n  why: the timeline is inside the agentc00pr case {folder} (that folder holds a {AGENT_CASE}); a case has ONE file for all its timelines and tools, and faramir writes nothing next to the timeline{rows}",
                store.home.display()
            )
        }
        None => format!("Kept in: {}\n  why: no folder above the timeline holds a {AGENT_CASE}, so it is in no agentc00pr case: faramir's own file next to the timeline", store.home.display()),
    };
    let place = |from: &Path, place: Place| match place {
        Place::Older => format!("Kept in: {} (an older place: it moves the next time faramir writes it)\n  moves to: {}", from.display(), home().trim_start_matches("Kept in: ")),
        Place::Own | Place::Shared => home(),
    };
    let mut push = |text: String| out.extend(text.lines().map(str::to_string));
    match store.read() {
        Err(e) => {
            push(home());
            push(e.to_string());
        }
        Ok(None) => {
            push(home());
            push("Nothing is kept yet: it is written when there is something to keep (a case, a view, the notes, how the window was left)".to_string());
        }
        Ok(Some(loaded)) => {
            push(place(&loaded.from, loaded.place));
            match Object::parse(&loaded.text) {
                Err(why) => push(unreadable(&loaded.from, &why).to_string()),
                Ok(object) => {
                    for key in object.keys() {
                        push(format!("  {key:<14} {}", summary(key, &object)));
                    }
                }
            }
        }
    }
    out
}

fn bytes_said(n: usize) -> String {
    if n >= 1 << 20 {
        format!("{:.1} MB", n as f64 / (1u64 << 20) as f64)
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} bytes")
    }
}

/// What a key holds, in a few words. (The rows of the evidence are counted
/// by their size, not read.)
fn summary(key: &str, object: &Object) -> String {
    let raw = object.raw(key).unwrap_or("null");
    let small = || (raw.len() < 1 << 20).then(|| serde_json::from_str::<Value>(raw).ok()).flatten();
    let items = |v: Option<&Value>| v.and_then(|a| a.as_array()).map_or(0, |a| a.len());
    match key {
        CASE_MARK => format!("the format's version, {}", raw.trim()),
        "name" => format!("the name of the case: {}", object.text(key).unwrap_or_default()),
        "created" => format!("when it was made (UTC): {}", object.text(key).unwrap_or_default()),
        KEY_TIMELINE => format!("the timeline it is of: {}", object.text(key).unwrap_or_default()),
        "settings" => "how the timeline is hunted (--baseline, --alpha, --carve, --no-hunt, --known-good, --rule)".to_string(),
        "evidence" => format!("the evidence given and the rows each piece gave ({})", bytes_said(raw.len())),
        "last_run" => "the figures of the last run".to_string(),
        "views" => format!("{} view(s) kept (--views, --save-view)", items(small().as_ref().and_then(|v| v.get("saved")))),
        "notes" => format!("the notes of the case, {} character(s) (--notes)", object.text(key).map_or(0, |t| t.chars().count())),
        "window" => "how the window was left: its filter, its order, its view".to_string(),
        KEY_ROWS => format!("where the rows of the evidence are (not in this file): {}, {} row(s)", small().as_ref().and_then(|v| v.get("file")).and_then(|c| c.as_str()).unwrap_or("?"), small().as_ref().and_then(|v| v.get("rows")).and_then(|c| c.as_u64()).unwrap_or(0)),
        KEY_CASE_FILE => format!("the case file it was given as (--case): {}", object.text(key).unwrap_or_default()),
        "marks_left" => format!("{} mark(s) of rows a later run no longer has: put back when the row is back", items(small().as_ref())),
        "agentc00pr" => format!("the agentc00pr case it was taken to: {}", small().as_ref().and_then(|v| v.get("case")).and_then(|c| c.as_str()).unwrap_or("?")),
        _ => match small() {
            Some(Value::Array(a)) => format!("{} item(s) (not faramir's: kept as found)", a.len()),
            Some(Value::Object(o)) => format!("{} key(s) (not faramir's: kept as found)", o.len()),
            _ => format!("{} (not faramir's: kept as found)", bytes_said(raw.len())),
        },
    }
}

/// One part of what is kept, as JSON text: a key (`views`, `notes`,
/// `window`, `settings`, `evidence`, `last_run`, `marks_left`…) or `all`.
/// `ERR_CASE_STATE_PART` when nothing is kept, or not that part.
pub fn part(store: &Store, key: &str) -> Result<String, FaramirError> {
    let Some(loaded) = store.read()? else {
        return Err(FaramirError::CaseStatePart(format!("nothing is kept in {} yet: there is no part `{key}` to write", store.home.display())));
    };
    let object = Object::parse(&loaded.text).map_err(|why| unreadable(&loaded.from, &why))?;
    let raw = if key == "all" {
        loaded.text.as_str()
    } else {
        object.raw(key).ok_or_else(|| FaramirError::CaseStatePart(format!("`{key}` is not a part kept in {}. The parts it has: {}, or `all`", loaded.from.display(), object.keys().collect::<Vec<_>>().join(", "))))?
    };
    // (a part of megabytes is written as it is kept; a small one, indented to be read)
    if raw.len() < 1 << 20 {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            return Ok(serde_json::to_string_pretty(&v).unwrap_or_else(|_| raw.to_string()));
        }
    }
    Ok(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("faramir_statefile_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    fn json_of(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// Sets a key of the object of a timeline, as the window and the command line do.
    fn set(store: &Store, csv: &str, key: &str, value: Value) -> Result<bool, FaramirError> {
        store.update(&mut |o| {
            if o.is_empty() {
                o.set(CASE_MARK, &json!(1));
                o.set(KEY_TIMELINE, &json!(csv));
            }
            o.set(key, &value);
            Ok(())
        })
    }

    fn get(store: &Store, key: &str) -> Option<Value> {
        let loaded = store.read().ok()??;
        Object::parse(&loaded.text).ok()?.value(key)
    }

    #[test]
    fn the_names_of_the_files() {
        let f = |t: &str| own_path(Path::new(t)).file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(f("/ev/WS01.csv"), "WS01.faramir");
        assert_eq!(f("/ev/WS01.faramir.csv"), "WS01.faramir", "not WS01.faramir.faramir");
        assert_eq!(f("/ev/WS01.FARAMIR.csv"), "WS01.faramir");
        assert_eq!(f("/ev/WS01.faramir.CSV"), "WS01.faramir");
        assert_eq!(f("/ev/case.2026.csv"), "case.2026.faramir");
        assert_eq!(f("/ev/faramir.csv"), "faramir.faramir", "a timeline called faramir has no `.faramir` to take off");
        assert_eq!(f("/ev/.faramir.csv"), ".faramir.faramir");
        assert_eq!(f("/ev/xfaramir.csv"), "xfaramir.faramir");
        assert_eq!(f("/ev/ñ.faramir.csv"), "ñ.faramir");
        assert_eq!(f("/ev/timeline"), "timeline.faramir", "a name without .csv is taken whole");
        assert_eq!(own_path(Path::new("/ev/WS01.faramir.csv")).parent(), Some(Path::new("/ev")));
        let d = |t: &str| doubled_path(Path::new(t)).map(|p| p.file_name().unwrap().to_string_lossy().to_string());
        assert_eq!(d("/ev/WS01.faramir.csv").as_deref(), Some("WS01.faramir.faramir"));
        assert_eq!(d("/ev/WS01.csv"), None);
        assert_eq!(d("/ev/faramir.csv"), None);
        let a = |t: &str| agent_path(Path::new(t)).file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(a("/ev/WS01.faramir.csv"), "WS01.faramir.agentc00pr", "agentc00pr's file keeps the whole name");
        assert_eq!(a("/ev/WS01.csv"), "WS01.agentc00pr");
        let (one, two) = (tmp_beside(Path::new("/ev/WS01.faramir")), tmp_beside(Path::new("/ev/WS01.faramir")));
        assert_ne!(one, two, "two temporary names never match");
        assert!(one.to_string_lossy().contains(&format!("WS01.faramir.faramir-tmp-{}-", std::process::id())), "{}", one.display());
    }

    #[test]
    fn an_object_is_changed_by_a_key_and_the_rest_is_written_back_as_it_was() {
        let text = "\u{feff}{ \"a\" : [1,  2,3], \"big\": {\"x\": 1.50, \"y\": \"\\u00e9\"}, \"n\": null, \"a\": 7 }";
        let mut o = Object::parse(text).unwrap();
        assert_eq!(o.keys().collect::<Vec<_>>(), ["a", "big", "n"], "a key given twice is kept once, where it first was");
        assert_eq!(o.raw("a"), Some("7"));
        assert!(!o.has("n") && o.raw("n").is_none() && o.value("n").is_none(), "a null is not there");
        assert!(!o.changed());
        // equal as JSON: nothing changes
        o.set("big", &json!({"x": 1.5, "y": "é"}));
        o.set("a", &json!(7));
        o.remove("none");
        assert!(!o.changed());
        o.set("c", &json!("new"));
        assert!(o.changed());
        o.set("n", &Value::Null);
        assert_eq!(o.to_json(), "{\"a\":7,\"big\":{\"x\": 1.50, \"y\": \"\\u00e9\"},\"c\":\"new\"}", "what was not touched is byte for byte what it was");
        assert_eq!(Object::parse(&o.to_json()).unwrap().text("c").as_deref(), Some("new"));
        assert_eq!(serde_json::from_str::<Value>(&o.to_json_lines()).unwrap()["big"]["x"], 1.5);
        o.set_raw("r", "not json".to_string());
        assert!(!o.has("r"), "text that is not JSON is not taken");
        for bad in ["", "[1, 2]", "7", "{\"a\": ", "{\"a\": 1} trailing", "null"] {
            assert!(Object::parse(bad).is_err(), "{bad}");
        }
        assert!(Object::parse("{}").unwrap().is_empty());
        assert_eq!(Object::parse("{}").unwrap().to_json_lines(), "{}\n");
    }

    #[test]
    fn the_own_file_is_made_when_there_is_something_to_keep_and_a_key_leaves_the_others() {
        let dir = folder("own");
        let tl = dir.join("case.2026.csv");
        let store = Store::of_timeline(&tl).unwrap();
        assert_eq!(store, Store { home: dir.join("case.2026.faramir"), shared: None, older: None });
        assert!(store.read().unwrap().is_none() && names(&dir).is_empty());
        // a change that changes nothing makes no file
        assert!(!store.update(&mut |_| Ok(())).unwrap());
        assert!(names(&dir).is_empty());
        assert!(set(&store, "case.2026.csv", "notes", json!("start here")).unwrap());
        assert_eq!(names(&dir), ["case.2026.faramir"]);
        // what someone else keeps there, at any depth, stays byte for byte
        std::fs::write(&store.home, "{\"faramir_case\":1,\"timeline\":\"case.2026.csv\",\"notes\":\"start here\",\"theirs\":{\"deep\":[1, {\"k\":  2}]},\"later\":true}").unwrap();
        set(&store, "case.2026.csv", "views", json!({"saved": []})).unwrap();
        set(&store, "case.2026.csv", "notes", json!("and here")).unwrap();
        let text = std::fs::read_to_string(&store.home).unwrap();
        assert!(text.contains("\"theirs\":{\"deep\":[1, {\"k\":  2}]},\"later\":true"), "{text}");
        assert_eq!((get(&store, "notes"), get(&store, "views")), (Some(json!("and here")), Some(json!({"saved": []}))));
        assert_eq!(names(&dir), ["case.2026.faramir"], "one file, and no temporary one left");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An agentc00pr case in a folder of its own: `case.json` in it, and the
    /// timeline where agentc00pr puts it.
    fn agent_case(name: &str) -> (PathBuf, PathBuf) {
        let case = folder(name);
        std::fs::write(case.join(AGENT_CASE), "{\"name\": \"lab\"}").unwrap();
        let dir = case.join("processed").join("WS01").join("faramir");
        std::fs::create_dir_all(&dir).unwrap();
        let tl = dir.join("WS01.faramir.csv");
        std::fs::write(&tl, "x\n").unwrap();
        (case, tl)
    }

    const KEY: &str = "processed/WS01/faramir/WS01.faramir.csv";

    #[test]
    fn a_case_is_found_by_walking_up_and_a_timeline_outside_has_none() {
        let (case, tl) = agent_case("walk");
        assert_eq!(case_folder_of(&tl), Some(case.clone()));
        assert_eq!(key_in(&case, &tl).as_deref(), Some(KEY));
        assert_eq!(Store::of_timeline(&tl).unwrap(), Store { home: case.join(AGENT_FILE), shared: Some(KEY.to_string()), older: None });
        // the nearest case.json wins: a case inside a folder of another case
        let inner = case.join("processed").join("WS01");
        std::fs::write(inner.join(AGENT_CASE), "{}").unwrap();
        assert_eq!(case_folder_of(&tl), Some(inner.clone()));
        assert_eq!(Store::of_timeline(&tl).unwrap(), Store { home: inner.join(AGENT_FILE), shared: Some("faramir/WS01.faramir.csv".to_string()), older: None });
        std::fs::remove_file(inner.join(AGENT_CASE)).unwrap();
        // a timeline directly in the case folder
        assert_eq!(Store::of_timeline(&case.join("t.csv")).unwrap().shared.as_deref(), Some("t.csv"));
        // a folder named case.json is not a case
        let out = folder("walk_out");
        std::fs::create_dir_all(out.join(AGENT_CASE)).unwrap();
        assert_eq!(case_folder_of(&out.join("t.csv")), None);
        // outside any case: the own file, and a case file is never made
        let store = Store::of_timeline(&out.join("t.csv")).unwrap();
        assert_eq!(store, Store { home: out.join("t.faramir"), shared: None, older: None });
        set(&store, "t.csv", "notes", json!("x")).unwrap();
        assert_eq!(names(&out), ["case.json", "t.faramir"]);
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn inside_a_case_everything_goes_in_the_one_file_of_the_case() {
        let (case, tl) = agent_case("shared_case");
        let dir = tl.parent().unwrap().to_path_buf();
        let file = case.join(AGENT_FILE);
        let store = Store::of_timeline(&tl).unwrap();
        // nothing kept: no file, and a change that changes nothing makes none
        assert!(store.read().unwrap().is_none());
        assert!(!store.update(&mut |_| Ok(())).unwrap());
        assert_eq!(names(&case), ["case.json", "processed"]);
        // the first thing kept makes the file of the case, with its mark
        assert!(set(&store, "WS01.faramir.csv", "notes", json!("start here")).unwrap());
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"]);
        assert_eq!(names(&dir), ["WS01.faramir.csv"], "nothing next to the timeline");
        let whole = json_of(&file);
        assert_eq!(whole, json!({"agentc00pr_file": 2, "rev": 1, "timelines": {KEY: {"faramir": {"faramir_case": 1, "timeline": "WS01.faramir.csv", "notes": "start here"}}}}));
        let loaded = store.read().unwrap().unwrap();
        assert_eq!((loaded.place, loaded.from), (Place::Shared, file.clone()));
        // what the others keep there stays as the text it was: other top keys, other
        // timelines, another tool's object of this timeline
        let theirs = format!("{{\n  \"agentc00pr_file\": 2,\n  \"later\": {{\"deep\": [1,  2]}},\n  \"timelines\": {{\"processed/SRV01/masstin/SRV01.csv\": {{\"masstin\": {{\"views\": [1,  2]}}}}, \"{KEY}\": {{\"masstin\": {{\"x\":  1}}, \"faramir\": {{\"faramir_case\": 1, \"notes\": \"start here\"}}}}}}\n}}\n");
        std::fs::write(&file, &theirs).unwrap();
        set(&store, "WS01.faramir.csv", "views", json!({"saved": []})).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        for kept in ["\"later\": {\"deep\": [1,  2]}", "\"processed/SRV01/masstin/SRV01.csv\":{\"masstin\": {\"views\": [1,  2]}}", "\"masstin\":{\"x\":  1}"] {
            assert!(text.contains(kept), "{kept}: {text}");
        }
        assert_eq!((get(&store, "notes"), get(&store, "views")), (Some(json!("start here")), Some(json!({"saved": []}))));
        // the same again writes nothing
        let before = std::fs::read(&file).unwrap();
        assert!(!set(&store, "WS01.faramir.csv", "views", json!({"saved": []})).unwrap());
        assert_eq!(std::fs::read(&file).unwrap(), before);
        // an object with nothing left leaves the entry of the tool; a timeline with no tool, its entry
        store.clear().unwrap();
        let whole = json_of(&file);
        assert_eq!(whole["timelines"][KEY], json!({"masstin": {"x": 1}}));
        assert!(store.read().unwrap().is_none());
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"], "no temporary file left");
        assert_eq!(names(&dir), ["WS01.faramir.csv"]);
        // case.json is never touched
        assert_eq!(std::fs::read_to_string(case.join(AGENT_CASE)).unwrap(), "{\"name\": \"lab\"}");
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn what_older_versions_left_next_to_a_timeline_of_a_case_is_taken_into_its_file() {
        // faramir's own file, the doubled name, and the per-timeline file of agentc00pr
        for (left, body) in [
            ("WS01.faramir", "{\"faramir_case\": 1, \"timeline\": \"WS01.faramir.csv\", \"notes\": \"old\", \"theirs\": [1,  2]}".to_string()),
            ("WS01.faramir.faramir", "{\"faramir_case\": 1, \"timeline\": \"WS01.faramir.csv\", \"notes\": \"old\", \"theirs\": [1,  2]}".to_string()),
            ("WS01.faramir.agentc00pr", "{\"agentc00pr_file\": 1, \"timeline\": \"WS01.faramir.csv\", \"faramir\": {\"faramir_case\": 1, \"notes\": \"old\", \"theirs\": [1,  2]}}".to_string()),
        ] {
            let (case, tl) = agent_case("adopt");
            let dir = tl.parent().unwrap().to_path_buf();
            std::fs::write(dir.join(left), &body).unwrap();
            let store = Store::of_timeline(&tl).unwrap();
            assert_eq!(store, Store { home: case.join(AGENT_FILE), shared: Some(KEY.to_string()), older: Some(dir.join(left)) }, "{left}");
            // read where it is: reading moves nothing
            let loaded = store.read().unwrap().unwrap();
            assert_eq!((loaded.place, loaded.from.clone()), (Place::Older, dir.join(left)));
            assert_eq!(get(&store, "notes"), Some(json!("old")));
            assert!(describe(&store)[0].contains("an older place"), "{:?}", describe(&store));
            assert_eq!(names(&dir).len(), 2);
            assert!(!case.join(AGENT_FILE).exists());
            // the next thing kept: in the file of the case, with all it had, and gone from next to the timeline
            set(&store, "WS01.faramir.csv", "views", json!({"saved": []})).unwrap();
            assert_eq!(names(&dir), ["WS01.faramir.csv"], "{left} was left next to the timeline");
            let mine = &json_of(&case.join(AGENT_FILE))["timelines"][KEY]["faramir"];
            assert_eq!((mine["notes"].as_str(), mine["theirs"][1].as_u64(), mine["views"]["saved"].as_array().map(Vec::len)), (Some("old"), Some(2), Some(0)), "{left}");
            // one that turns up later is left alone: the file of the case is the one in use
            std::fs::write(dir.join(left), &body).unwrap();
            let store = Store::of_timeline(&tl).unwrap();
            set(&store, "WS01.faramir.csv", "notes", json!("new")).unwrap();
            assert!(dir.join(left).is_file());
            assert_eq!(get(&store, "notes"), Some(json!("new")));
            let _ = std::fs::remove_dir_all(&case);
        }
        // the per-timeline file of agentc00pr keeps what the other tools have in it; only faramir's key leaves
        let (case, tl) = agent_case("adopt_others");
        let legacy = tl.with_file_name("WS01.faramir.agentc00pr");
        std::fs::write(&legacy, "{\"agentc00pr_file\": 1, \"masstin\": {\"n\": 1}, \"faramir\": {\"faramir_case\": 1, \"notes\": \"old\"}}").unwrap();
        Store::of_timeline(&tl).unwrap().settle().unwrap();
        assert_eq!(json_of(&legacy), json!({"agentc00pr_file": 1, "masstin": {"n": 1}}));
        assert_eq!(json_of(&case.join(AGENT_FILE))["timelines"][KEY]["faramir"]["notes"], "old");
        // what does not read, or is not a case of faramir, stays where it is and nothing is made
        let (case2, tl) = agent_case("adopt_odd");
        let own = tl.with_file_name("WS01.faramir");
        for body in ["{\"notes\": ", "{\"something\": \"else\"}"] {
            std::fs::write(&own, body).unwrap();
            let store = Store::of_timeline(&tl).unwrap();
            store.settle().unwrap();
            assert_eq!(std::fs::read_to_string(&own).unwrap(), body);
            assert!(!case2.join(AGENT_FILE).exists());
        }
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&case2);
    }

    #[test]
    fn outside_a_case_the_per_timeline_file_of_agentc00pr_is_taken_into_the_own_file() {
        let dir = folder("legacy_out");
        let tl = dir.join("WS01.faramir.csv");
        let legacy = dir.join("WS01.faramir.agentc00pr");
        std::fs::write(&legacy, "{\"agentc00pr_file\": 1, \"timeline\": \"WS01.faramir.csv\", \"faramir\": {\"faramir_case\": 1, \"notes\": \"old\"}}").unwrap();
        let store = Store::of_timeline(&tl).unwrap();
        assert_eq!(store, Store { home: dir.join("WS01.faramir"), shared: None, older: Some(legacy.clone()) });
        assert_eq!(get(&store, "notes"), Some(json!("old")));
        assert_eq!(names(&dir), ["WS01.faramir.agentc00pr"], "reading moves nothing");
        set(&store, "WS01.faramir.csv", "views", json!({"saved": []})).unwrap();
        // (nothing but its own marks was left in it: the file goes too)
        assert_eq!(names(&dir), ["WS01.faramir"]);
        assert_eq!(get(&Store::of_timeline(&tl).unwrap(), "notes"), Some(json!("old")));
        // one with no key of faramir's, or without the mark, is none of faramir's business
        for body in ["{\"agentc00pr_file\": 1, \"masstin\": {}}", "{\"faramir\": {\"faramir_case\": 1}}", "not json"] {
            let dir = folder("legacy_none");
            std::fs::write(dir.join("SRV01.agentc00pr"), body).unwrap();
            let store = Store::of_timeline(&dir.join("SRV01.csv")).unwrap();
            assert_eq!(store, Store { home: dir.join("SRV01.faramir"), shared: None, older: None }, "{body}");
            set(&store, "SRV01.csv", "notes", json!("x")).unwrap();
            assert_eq!(std::fs::read_to_string(dir.join("SRV01.agentc00pr")).unwrap(), body);
            let _ = std::fs::remove_dir_all(&dir);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inside_a_case_the_rows_of_the_evidence_go_to_its_cache_and_the_object_stays_small() {
        let (case, tl) = agent_case("rows");
        let dir = tl.parent().unwrap().to_path_buf();
        let named = dir.join("WS01.faramir");
        // a case given as `--case WS01` whose timeline is WS01.faramir.csv... as a run writes it
        let store = Store::for_case_write(&named, &tl);
        assert_eq!(store, Store { home: case.join(AGENT_FILE), shared: Some(KEY.to_string()), older: None });
        let evidence = json!([
            {"path": "/e/a.E01", "status": "done", "rows": [["t", "WS01", "a", 0, 0, "u", "p", "c", null, "s", "", ""], ["t2", "WS01", "a", 0, 0, "u", "p", "c2", null, "s", "", ""]], "later": 1},
            {"path": "/e/b.zip", "status": "done", "rows": []},
            {"path": "/e/c.E01", "status": "failed", "rows": []},
        ]);
        let save = |evidence: &Value| {
            store
                .update(&mut |o| {
                    o.set(CASE_MARK, &json!(1));
                    o.set(KEY_TIMELINE, &json!("WS01.faramir.csv"));
                    o.set(KEY_CASE_FILE, &json!(store.case_file_said(&named)));
                    o.set_raw("evidence", evidence.to_string());
                    Ok(())
                })
                .unwrap()
        };
        assert!(save(&evidence));
        assert_eq!(names(&dir), ["WS01.faramir.csv"], "nothing next to the timeline");
        let rows_file = store.rows_file().unwrap();
        assert_eq!(rows_file, case.join("cache").join("faramir").join("processed_WS01_faramir_WS01.faramir.csv.rows.json"));
        // the object in the file of the case has no row in it
        let mine = json_of(&case.join(AGENT_FILE))["timelines"][KEY]["faramir"].clone();
        assert_eq!(mine["evidence"], json!([{"path": "/e/a.E01", "status": "done", "rows": [], "later": 1, "rows_kept": 2}, {"path": "/e/b.zip", "status": "done", "rows": [], "rows_kept": 0}, {"path": "/e/c.E01", "status": "failed", "rows": [], "rows_kept": 0}]));
        assert_eq!((mine[KEY_ROWS]["file"].as_str(), mine[KEY_ROWS]["rows"].as_u64()), (Some("cache/faramir/processed_WS01_faramir_WS01.faramir.csv.rows.json"), Some(2)));
        assert_eq!(mine[KEY_CASE_FILE], "processed/WS01/faramir/WS01.faramir");
        // read to be run: the rows are back in their pieces, and nothing else is added
        let (loaded, lost) = store.read_with_rows().unwrap().unwrap();
        assert_eq!(lost, None);
        let whole: Value = serde_json::from_str(&loaded.text).unwrap();
        assert_eq!(whole["evidence"], evidence);
        assert!(whole.get(KEY_ROWS).is_none());
        // the case is found again by the name it was given under
        assert_eq!(Store::of_case(&named), store);
        // a small key does not touch the rows: their file keeps its date
        let before = std::fs::metadata(&rows_file).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        store.update(&mut |o| { o.set("notes", &json!("n")); Ok(()) }).unwrap();
        assert_eq!(std::fs::metadata(&rows_file).unwrap().modified().unwrap(), before);
        assert_eq!(store.read_with_rows().unwrap().unwrap().1, None);
        // a run that writes the same rows again writes their file again, under another mark
        save(&evidence);
        assert_ne!(json_of(&case.join(AGENT_FILE))["timelines"][KEY]["faramir"][KEY_ROWS]["mark"], mine[KEY_ROWS]["mark"]);
        assert_eq!(store.read_with_rows().unwrap().unwrap().1, None);
        // the rows of another writing (a cache copied back from before): not taken for this one's
        let cache = std::fs::read_to_string(&rows_file).unwrap();
        std::fs::write(&rows_file, cache.replace(mine_mark(&case).as_str(), "another")).unwrap();
        let (loaded, lost) = store.read_with_rows().unwrap().unwrap();
        assert!(lost.as_deref().is_some_and(|l| l.contains("1 piece(s)") && l.contains("read again")), "{lost:?}");
        let whole: Value = serde_json::from_str(&loaded.text).unwrap();
        assert_eq!(whole["evidence"], json!([{"path": "/e/a.E01", "status": "pending", "rows": [], "later": 1}, {"path": "/e/b.zip", "status": "done", "rows": []}, {"path": "/e/c.E01", "status": "failed", "rows": []}]));
        // the cache deleted: the same, and the timeline and what is remembered are untouched
        std::fs::remove_dir_all(case.join("cache")).unwrap();
        assert!(store.read_with_rows().unwrap().unwrap().1.is_some());
        assert_eq!(get(&store, "notes"), Some(json!("n")));
        // a case with no row left has no file of rows, and says none
        save(&json!([{"path": "/e/b.zip", "status": "done", "rows": []}]));
        assert!(!rows_file.exists());
        assert!(json_of(&case.join(AGENT_FILE))["timelines"][KEY]["faramir"].get(KEY_ROWS).is_none());
        // a case file an earlier version wrote next to the timeline, rows and all: taken in, its rows to the cache
        std::fs::remove_file(case.join(AGENT_FILE)).unwrap();
        std::fs::write(&named, json!({"faramir_case": 1, "timeline": "WS01.faramir.csv", "evidence": evidence, "notes": "old"}).to_string()).unwrap();
        let store = Store::of_case(&named);
        assert_eq!(store, Store { home: case.join(AGENT_FILE), shared: Some(KEY.to_string()), older: Some(named.clone()) });
        store.settle().unwrap();
        assert_eq!(names(&dir), ["WS01.faramir.csv"]);
        let (loaded, lost) = store.read_with_rows().unwrap().unwrap();
        let whole: Value = serde_json::from_str(&loaded.text).unwrap();
        assert_eq!((lost, &whole["evidence"], whole["notes"].as_str()), (None, &evidence, Some("old")));
        assert!(std::fs::read_to_string(case.join(AGENT_FILE)).unwrap().len() < 1024, "the rows are in the file of the case");
        // outside an agentc00pr case the rows stay in the case file
        let out = folder("rows_out");
        let own = Store::of_case(&out.join("lab.faramir"));
        assert_eq!(own, Store { home: out.join("lab.faramir"), shared: None, older: None });
        assert_eq!(own.rows_file(), None);
        own.update(&mut |o| { o.set_raw("evidence", evidence.to_string()); Ok(()) }).unwrap();
        assert_eq!(json_of(&own.home)["evidence"], evidence);
        assert_eq!(names(&out), ["lab.faramir"]);
        std::fs::write(out.join("y.faramir.faramir"), "{\"faramir_case\": 1, \"timeline\": \"y.faramir.csv\"}").unwrap();
        assert_eq!(Store::of_case(&out.join("y.faramir")), Store { home: out.join("y.faramir"), shared: None, older: Some(out.join("y.faramir.faramir")) });
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&out);
    }

    /// The mark of the rows of the case of [`KEY`], as its object says it.
    fn mine_mark(case: &Path) -> String {
        json_of(&case.join(AGENT_FILE))["timelines"][KEY]["faramir"][KEY_ROWS]["mark"].as_str().unwrap().to_string()
    }

    #[test]
    fn the_doubled_name_is_read_and_put_right_on_the_next_writing() {
        let dir = folder("doubled");
        let tl = dir.join("WS01.faramir.csv");
        let doubled = dir.join("WS01.faramir.faramir");
        std::fs::write(&doubled, "{\"faramir_case\": 1, \"timeline\": \"WS01.faramir.csv\", \"notes\": \"old\", \"theirs\": [1]}").unwrap();
        let store = Store::of_timeline(&tl).unwrap();
        assert_eq!(store, Store { home: dir.join("WS01.faramir"), shared: None, older: Some(doubled.clone()) });
        // read where it is
        assert_eq!(get(&store, "notes"), Some(json!("old")));
        assert!(doubled.is_file());
        assert!(describe(&store)[0].contains("an older place"), "{:?}", describe(&store));
        // written: under the right name, with everything it had
        set(&store, "WS01.faramir.csv", "views", json!({"saved": []})).unwrap();
        assert_eq!(names(&dir), ["WS01.faramir"]);
        let now = json_of(&store.home);
        assert_eq!((now["notes"].as_str(), now["theirs"][0].as_u64(), now["views"]["saved"].as_array().map(Vec::len)), (Some("old"), Some(1), Some(0)));
        // with both there, the right name is the one in use and the doubled one is left
        std::fs::write(&doubled, "{\"faramir_case\": 1, \"notes\": \"stale\"}").unwrap();
        let store = Store::of_timeline(&tl).unwrap();
        assert_eq!(store.older, None);
        assert_eq!(get(&store, "notes"), Some(json!("old")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_timelines_that_would_share_a_name_get_a_file_each() {
        let dir = folder("shared");
        let (plain, tooled) = (dir.join("WS01.csv"), dir.join("WS01.faramir.csv"));
        // WS01.csv came first: WS01.faramir is its file
        let first = Store::of_timeline(&plain).unwrap();
        set(&first, "WS01.csv", "notes", json!("of WS01.csv")).unwrap();
        let second = Store::of_timeline(&tooled).unwrap();
        assert_eq!(second.home, dir.join("WS01.faramir.faramir"), "the right name keeps another timeline: the doubled one");
        set(&second, "WS01.faramir.csv", "notes", json!("of WS01.faramir.csv")).unwrap();
        assert_eq!(names(&dir), ["WS01.faramir", "WS01.faramir.faramir"]);
        assert_eq!(get(&Store::of_timeline(&plain).unwrap(), "notes"), Some(json!("of WS01.csv")));
        assert_eq!(get(&Store::of_timeline(&tooled).unwrap(), "notes"), Some(json!("of WS01.faramir.csv")));
        // (the doubled file is in use: it is not taken for one an older version left)
        assert_eq!(Store::of_timeline(&tooled).unwrap().older, None);
        // the other way round: WS01.faramir.csv came first and took WS01.faramir
        let dir2 = folder("shared_other");
        let (plain, tooled) = (dir2.join("WS01.csv"), dir2.join("WS01.faramir.csv"));
        set(&Store::of_timeline(&tooled).unwrap(), "WS01.faramir.csv", "notes", json!("x")).unwrap();
        assert_eq!(names(&dir2), ["WS01.faramir"]);
        let e = Store::of_timeline(&plain).unwrap_err();
        assert_eq!((e.code(), e.error_number()), ("ERR_CASE_STATE_OTHER_TIMELINE", 8022));
        assert!(e.to_string().contains("WS01.faramir.csv") && e.to_string().contains("not of WS01.csv"), "{e}");
        // a name in another case of letters is the same timeline
        assert!(Store::of_timeline(&dir2.join("ws01.FARAMIR.csv")).is_ok());
        // a path as another system writes it names its last part
        std::fs::write(dir2.join("SRV01.faramir"), "{\"faramir_case\": 1, \"timeline\": \"D:\\\\cases\\\\out\\\\SRV01.csv\"}").unwrap();
        assert!(Store::of_timeline(&dir2.join("SRV01.csv")).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn a_file_that_does_not_read_is_left_alone() {
        for body in ["{\"notes\": ", "[1, 2]"] {
            let dir = folder("corrupt");
            let file = dir.join("WS01.faramir");
            std::fs::write(&file, body).unwrap();
            let store = Store::of_timeline(&dir.join("WS01.csv")).unwrap();
            let e = set(&store, "WS01.csv", "notes", json!("x")).unwrap_err();
            assert_eq!(e.code(), "ERR_CASE_UNREADABLE", "{body}: {e}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), body, "not a byte changed");
            assert_eq!(names(&dir), ["WS01.faramir"], "nothing made beside it");
            assert!(describe(&store).iter().any(|l| l.contains("ERR_CASE_UNREADABLE")), "{:?}", describe(&store));
            assert_eq!(part(&store, "notes").unwrap_err().code(), "ERR_CASE_UNREADABLE");
            let _ = std::fs::remove_dir_all(&dir);
        }
        // the file of a case: not JSON, without the mark, or with a part of ours that is not an object
        for body in [
            "{\"agentc00pr_file\": 2, \"timelines\": {".to_string(),
            "".to_string(),
            "{\"timelines\": {}}".to_string(),
            "{\"agentc00pr_file\": 2, \"timelines\": [1]}".to_string(),
            format!("{{\"agentc00pr_file\": 2, \"timelines\": {{\"{KEY}\": 7}}}}"),
            format!("{{\"agentc00pr_file\": 2, \"timelines\": {{\"{KEY}\": {{\"faramir\": [1]}}}}}}"),
        ] {
            let (case, tl) = agent_case("corrupt_case");
            let file = case.join(AGENT_FILE);
            std::fs::write(&file, &body).unwrap();
            let store = Store::of_timeline(&tl).unwrap();
            let e = set(&store, "WS01.faramir.csv", "notes", json!("x")).unwrap_err();
            assert_eq!((e.code(), e.error_number()), ("ERR_CASE_STATE_UNREADABLE", 8018), "{body}: {e}");
            assert!(e.to_string().contains("case.agentc00pr"), "{e}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), body, "not a byte changed");
            assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"]);
            assert_eq!(names(tl.parent().unwrap()), ["WS01.faramir.csv"], "a file of faramir's was made next to the timeline instead");
            assert!(store.read().is_err());
            assert!(describe(&store).iter().any(|l| l.contains("ERR_CASE_STATE_UNREADABLE")), "{:?}", describe(&store));
            let _ = std::fs::remove_dir_all(&case);
        }
        // a file of a case with nothing of this timeline is read as nothing kept
        let (case, tl) = agent_case("corrupt_none");
        std::fs::write(case.join(AGENT_FILE), "{\"agentc00pr_file\": 2}").unwrap();
        assert!(Store::of_timeline(&tl).unwrap().read().unwrap().is_none());
        std::fs::write(case.join(AGENT_FILE), format!("{{\"agentc00pr_file\": 2, \"timelines\": {{\"{KEY}\": {{\"faramir\": null}}}}}}")).unwrap();
        assert!(Store::of_timeline(&tl).unwrap().read().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&case);
    }

    /// Another tool's writing of its own object in the case file, as the
    /// brief has it: the file read, its object set, the file written.
    fn other_tool_writes(file: &Path, key: &str, tool: &str, value: Value) {
        let mut whole: Value = std::fs::read_to_string(file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| json!({"agentc00pr_file": 2}));
        whole["timelines"][key][tool] = value;
        std::fs::write(file, serde_json::to_string_pretty(&whole).unwrap()).unwrap();
    }

    #[test]
    fn two_tools_and_two_timelines_one_after_the_other_keep_each_others_objects() {
        // outside a case: the command line, then the window, and so on, in the own file
        let dir = folder("two");
        let store = Store::of_timeline(&dir.join("WS01.csv")).unwrap();
        set(&store, "WS01.csv", "notes", json!("from the command line")).unwrap();
        set(&store, "WS01.csv", "views", json!({"saved": [{"name": "mine"}]})).unwrap();
        set(&store, "WS01.csv", "marks_left", json!([{"verdict": "confirmed"}])).unwrap();
        set(&store, "WS01.csv", "views", json!({"saved": []})).unwrap();
        assert_eq!((get(&store, "notes"), get(&store, "marks_left"), get(&store, "views")), (Some(json!("from the command line")), Some(json!([{"verdict": "confirmed"}])), Some(json!({"saved": []}))));
        assert_eq!(names(&dir), ["WS01.faramir"]);
        // inside a case: faramir on two timelines, and another tool on both, in turns
        let (case, one) = agent_case("two_case");
        let file = case.join(AGENT_FILE);
        let two = case.join("processed").join("SRV01").join("faramir").join("SRV01.faramir.csv");
        let key_two = "processed/SRV01/faramir/SRV01.faramir.csv";
        let (a, b) = (Store::of_timeline(&one).unwrap(), Store::of_timeline(&two).unwrap());
        set(&a, "WS01.faramir.csv", "notes", json!("of WS01")).unwrap();
        other_tool_writes(&file, KEY, "masstin", json!({"views": ["m1"]}));
        set(&b, "SRV01.faramir.csv", "notes", json!("of SRV01")).unwrap();
        other_tool_writes(&file, key_two, "caarea", json!({"procs": 3}));
        other_tool_writes(&file, "processed/SRV01/masstin/SRV01.csv", "masstin", json!({"views": []}));
        set(&a, "WS01.faramir.csv", "window", json!({"view": "timeline"})).unwrap();
        set(&b, "SRV01.faramir.csv", "views", json!({"saved": []})).unwrap();
        let whole = json_of(&file);
        assert_eq!(whole["agentc00pr_file"], 2);
        assert_eq!(whole["timelines"][KEY]["faramir"], json!({"faramir_case": 1, "timeline": "WS01.faramir.csv", "notes": "of WS01", "window": {"view": "timeline"}}));
        assert_eq!(whole["timelines"][KEY]["masstin"], json!({"views": ["m1"]}));
        assert_eq!(whole["timelines"][key_two]["faramir"], json!({"faramir_case": 1, "timeline": "SRV01.faramir.csv", "notes": "of SRV01", "views": {"saved": []}}));
        assert_eq!(whole["timelines"][key_two]["caarea"], json!({"procs": 3}));
        assert_eq!(whole["timelines"]["processed/SRV01/masstin/SRV01.csv"]["masstin"], json!({"views": []}));
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"]);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn a_writing_waits_for_the_lock_of_the_file_and_says_so_when_it_does_not_get_it() {
        let (case, tl) = agent_case("lock");
        let file = case.join(AGENT_FILE);
        let store = Store::of_timeline(&tl).unwrap();
        set(&store, "WS01.faramir.csv", "notes", json!("first")).unwrap();
        let before = std::fs::read_to_string(&file).unwrap();
        // another program has the file locked: the writing waits its time, then says so with its code
        let other = std::fs::File::open(&file).unwrap();
        other.lock().unwrap();
        let clock = std::time::Instant::now();
        let e = store.write_within(&mut |o| { o.set("notes", &json!("second")); Ok(()) }, std::time::Duration::from_millis(120)).unwrap_err();
        assert_eq!((e.code(), e.error_number()), ("ERR_CASE_STATE_BUSY", 8020));
        assert!(clock.elapsed() >= std::time::Duration::from_millis(120));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before, "written without the lock");
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"], "no lock file, no temporary file");
        // reading does not wait for anybody
        assert_eq!(get(&store, "notes"), Some(json!("first")));
        // the lock given back while it waits: the writing goes through
        let waiting = {
            let store = store.clone();
            std::thread::spawn(move || store.write_within(&mut |o| { o.set("notes", &json!("second")); Ok(()) }, std::time::Duration::from_secs(5)))
        };
        std::thread::sleep(std::time::Duration::from_millis(60));
        drop(other);
        assert!(waiting.join().unwrap().unwrap());
        assert_eq!(get(&store, "notes"), Some(json!("second")));
        // a writer that waited holds the old file: it starts again on the one put in its place
        let other = std::fs::File::open(&file).unwrap();
        other.lock().unwrap();
        let waiting = {
            let store = store.clone();
            std::thread::spawn(move || store.write_within(&mut |o| { o.set("window", &json!({"view": "timeline"})); Ok(()) }, std::time::Duration::from_secs(5)))
        };
        std::thread::sleep(std::time::Duration::from_millis(40));
        // (the holder of the lock writes its own object of the file and puts the new file in place)
        let mut whole = json_of(&file);
        whole["timelines"][KEY]["caarea"] = json!({"procs": 3});
        std::fs::write(case.join("new"), whole.to_string()).unwrap();
        std::fs::rename(case.join("new"), &file).unwrap();
        drop(other);
        assert!(waiting.join().unwrap().unwrap());
        let whole = json_of(&file);
        assert_eq!(whole["timelines"][KEY]["caarea"]["procs"], 3, "what the other program wrote while faramir waited was lost");
        assert_eq!((whole["timelines"][KEY]["faramir"]["window"]["view"].as_str(), whole["timelines"][KEY]["faramir"]["notes"].as_str()), (Some("timeline"), Some("second")));
        // the same routine keeps faramir's own file outside a case
        let dir = folder("lock_own");
        let own = Store::of_timeline(&dir.join("SRV01.csv")).unwrap();
        set(&own, "SRV01.csv", "notes", json!("first")).unwrap();
        let other = std::fs::File::open(&own.home).unwrap();
        other.lock().unwrap();
        assert_eq!(own.write_within(&mut |o| { o.set("notes", &json!("x")); Ok(()) }, std::time::Duration::from_millis(40)).unwrap_err().code(), "ERR_CASE_STATE_BUSY");
        drop(other);
        assert_eq!(names(&dir), ["SRV01.faramir"]);
        // every writing of the file of the case adds one to its `rev`; one that changes nothing does not
        let rev = || json_of(&file)["rev"].as_u64().unwrap();
        let was = rev();
        set(&store, "WS01.faramir.csv", "notes", json!("third")).unwrap();
        set(&store, "WS01.faramir.csv", "notes", json!("third")).unwrap();
        assert_eq!(rev(), was + 1);
        // a file system with no locks to give: written all the same, read back, and nothing left behind
        NO_LOCKS.set(true);
        assert!(set(&store, "WS01.faramir.csv", "notes", json!("with no lock")).unwrap());
        assert!(!set(&store, "WS01.faramir.csv", "notes", json!("with no lock")).unwrap());
        let fresh = Store::of_timeline(&dir.join("fresh.csv")).unwrap();
        assert!(set(&fresh, "fresh.csv", "notes", json!("made with no lock")).unwrap());
        assert!(!Store::of_timeline(&dir.join("nothing.csv")).unwrap().update(&mut |_| Ok(())).unwrap());
        NO_LOCKS.set(false);
        assert_eq!((get(&store, "notes"), get(&fresh, "notes"), rev()), (Some(json!("with no lock")), Some(json!("made with no lock")), was + 2));
        assert_eq!(names(&dir), ["SRV01.faramir", "fresh.faramir"]);
        std::fs::remove_file(&fresh.home).unwrap();
        assert!(no_locks_here(&std::io::Error::from(std::io::ErrorKind::Unsupported)) && !no_locks_here(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
        // a change that changes nothing where nothing is kept makes no file, not even for a moment's lock
        let none = Store::of_timeline(&dir.join("none.csv")).unwrap();
        assert!(!none.update(&mut |_| Ok(())).unwrap());
        assert_eq!(names(&dir), ["SRV01.faramir"]);
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The file is empty for the moment between its making and the writing
    /// of what it starts with: whoever reads it then waits for it, and does
    /// not take it for a file that cannot be read.
    #[test]
    fn a_file_read_while_it_is_being_made_is_waited_for() {
        let dir = folder("being_made");
        let file = dir.join("WS01.faramir");
        std::fs::write(&file, "").unwrap();
        let maker = {
            let file = file.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(120));
                std::fs::write(&file, "{\"notes\":\"made\"}").unwrap();
            })
        };
        assert_eq!(text_of(&file).unwrap().as_deref(), Some("{\"notes\":\"made\"}"));
        maker.join().unwrap();
        // one that stays empty is read as what it is, after the wait
        std::fs::write(&file, "").unwrap();
        let clock = std::time::Instant::now();
        assert_eq!(text_of(&file).unwrap().as_deref(), Some(""));
        assert!(clock.elapsed() >= READ_WAIT);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The file is made with what it starts with in it: whoever reads it
    /// while writers that found no file make it never finds it empty, and
    /// every one of those writers writes.
    #[test]
    fn a_file_is_never_seen_empty_while_it_is_made() {
        const WRITERS: usize = 4;
        let dir = folder("made_whole");
        for round in 0..80 {
            let timeline = dir.join(format!("WS{round}.csv"));
            let home = dir.join(format!("WS{round}.faramir"));
            let start = std::sync::Arc::new(std::sync::Barrier::new(WRITERS + 1));
            let watcher = {
                let (home, start) = (home.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    loop {
                        match std::fs::read(&home) {
                            Ok(bytes) => return bytes.len(),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::hint::spin_loop(),
                            // (Windows: a writer has it locked, so it is made)
                            Err(_) => return usize::MAX,
                        }
                    }
                })
            };
            let writers: Vec<_> = (0..WRITERS)
                .map(|i| {
                    let (timeline, start) = (timeline.clone(), start.clone());
                    std::thread::spawn(move || {
                        let store = Store::of_timeline(&timeline).unwrap();
                        start.wait();
                        store.update(&mut |o| {
                            o.set(&format!("w{i}"), &json!(true));
                            Ok(())
                        })
                    })
                })
                .collect();
            for w in writers {
                assert_eq!(w.join().unwrap().map_err(|e| e.to_string()), Ok(true), "round {round}");
            }
            assert_ne!(watcher.join().unwrap(), 0, "round {round}: the file was there with nothing in it");
            let whole = json_of(&home);
            for i in 0..WRITERS {
                assert_eq!(whole[format!("w{i}")], json!(true), "round {round}: writer {i}");
            }
        }
        assert!(names(&dir).iter().all(|n| n.ends_with(".faramir")), "{:?}", names(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A writer whose first writing finds the file another writer is making:
    /// it can open it, and lock it, before the one that made it has written
    /// what it starts with. It waits for that, and writes.
    ///
    /// (Where the locks are advisory: on Windows the one that made the file
    /// cannot write to it while another has it locked.)
    #[cfg(unix)]
    #[test]
    fn a_writer_that_finds_the_file_being_made_waits_and_writes() {
        use std::io::Write;
        let dir = folder("found_being_made");
        let timeline = dir.join("WS01.csv");
        // the file as its maker has it for a moment: made, with nothing in it yet
        let mut being_made = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(dir.join("WS01.faramir")).unwrap();
        let other = {
            let timeline = timeline.clone();
            std::thread::spawn(move || {
                Store::of_timeline(&timeline).unwrap().update(&mut |o| {
                    o.set("notes", &json!("of the other writer"));
                    Ok(())
                })
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(150));
        being_made.write_all(OWN_FIRST.as_bytes()).unwrap();
        being_made.sync_all().unwrap();
        assert_eq!(other.join().unwrap().map_err(|e| e.to_string()), Ok(true));
        assert_eq!(json_of(&dir.join("WS01.faramir"))["notes"], json!("of the other writer"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One of the processes of the test below: it adds one to a counter of
    /// its own and to one they all share, as many times as it is told.
    ///
    /// A writing that is refused because the file was busy for the whole of
    /// the wait wrote nothing and said so: it is made again, as the window
    /// does at its next change. How often that happens is a matter of how
    /// loaded the machine is, and none of the test's; what the test counts is
    /// that every writing that was answered with "written" is in the file.
    #[test]
    fn a_writer_process_of_the_lossless_test() {
        let (Ok(timeline), Ok(who), Ok(times)) = (std::env::var("FARAMIR_TEST_WRITER_TIMELINE"), std::env::var("FARAMIR_TEST_WRITER"), std::env::var("FARAMIR_TEST_WRITER_TIMES")) else { return };
        let store = Store::of_timeline(Path::new(&timeline)).unwrap();
        for _ in 0..times.parse::<usize>().unwrap() {
            loop {
                let done = store.update(&mut |o| {
                    for key in ["shared", who.as_str()] {
                        let n = o.value(key).and_then(|v| v.as_u64()).unwrap_or(0);
                        o.set(key, &json!(n + 1));
                    }
                    Ok(())
                });
                match done {
                    Ok(written) => {
                        assert!(written, "a counter that goes up is a change");
                        break;
                    }
                    Err(e) if e.code() == "ERR_CASE_STATE_BUSY" => continue,
                    Err(e) => panic!("{e}"),
                }
            }
        }
    }

    /// Several PROCESSES, hundreds of writings each, in the file of a case
    /// and in faramir's own file: not one is lost.
    #[test]
    fn several_processes_writing_hundreds_of_times_lose_nothing() {
        const WRITERS: usize = 5;
        const TIMES: usize = 200;
        let (case, inside) = agent_case("lossless");
        let out = folder("lossless_out");
        let outside = out.join("WS01.csv");
        // two timelines of the case, so that writers of different entries also meet
        let second = case.join("processed").join("SRV01").join("faramir").join("SRV01.faramir.csv");
        let exe = std::env::current_exe().unwrap();
        let spawn = |timeline: &Path, who: String| {
            std::process::Command::new(&exe)
                .args(["statefile::tests::a_writer_process_of_the_lossless_test", "--exact", "--test-threads=1"])
                .env("FARAMIR_TEST_WRITER_TIMELINE", timeline)
                .env("FARAMIR_TEST_WRITER", who)
                .env("FARAMIR_TEST_WRITER_TIMES", TIMES.to_string())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut children = Vec::new();
        for i in 0..WRITERS {
            children.push(spawn(&inside, format!("w{i}")));
            children.push(spawn(&second, format!("w{i}")));
            children.push(spawn(&outside, format!("w{i}")));
        }
        for child in children {
            let done = child.wait_with_output().unwrap();
            // (a test that fails says why on its standard output)
            assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
        }
        let whole = json_of(&case.join(AGENT_FILE));
        for (said, mine) in [("inside", &whole["timelines"][KEY]["faramir"]), ("second", &whole["timelines"]["processed/SRV01/faramir/SRV01.faramir.csv"]["faramir"]), ("outside", &json_of(&out.join("WS01.faramir")))] {
            assert_eq!(mine["shared"], json!(WRITERS * TIMES), "{said}: writings were lost");
            for i in 0..WRITERS {
                assert_eq!(mine[format!("w{i}")], json!(TIMES), "{said}: writer {i}");
            }
        }
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"], "a temporary file or a lock file was left");
        assert_eq!(names(&out), ["WS01.faramir"]);
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn two_tools_and_two_timelines_at_the_same_time_keep_each_others_objects() {
        let (case, one) = agent_case("threads");
        let file = case.join(AGENT_FILE);
        let two = case.join("processed").join("SRV01").join("faramir").join("SRV01.faramir.csv");
        let threads: Vec<_> = (0..6)
            .map(|i| {
                let (tl, csv) = if i % 2 == 0 { (one.clone(), "WS01.faramir.csv") } else { (two.clone(), "SRV01.faramir.csv") };
                std::thread::spawn(move || {
                    let store = Store::of_timeline(&tl).unwrap();
                    let mut written = 0;
                    for k in 0..15 {
                        // (a writing that gives up because the others never stop says so with its code)
                        match set(&store, csv, &format!("k{i}"), json!(k)) {
                            Ok(_) => written = k,
                            Err(e) => assert_eq!(e.code(), "ERR_CASE_STATE_BUSY", "{e}"),
                        }
                        assert!(store.read().is_ok(), "the file always reads");
                    }
                    written
                })
            })
            .collect();
        // another tool, the way faramir writes: its own object of both timelines, through the same merge
        let other = {
            let file = file.clone();
            std::thread::spawn(move || {
                for k in 0..15 {
                    for key in [KEY, "processed/SRV01/faramir/SRV01.faramir.csv"] {
                        let as_masstin = Store { home: file.clone(), shared: Some(format!("{key}#masstin")), older: None };
                        let _ = as_masstin.update(&mut |o| {
                            o.set("n", &json!(k));
                            Ok(())
                        });
                    }
                }
            })
        };
        let last: Vec<usize> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        other.join().unwrap();
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"], "no temporary file left by any of them");
        let whole = json_of(&file);
        assert_eq!(whole["agentc00pr_file"], 2);
        // every writer's last value that was written is there: none took another's away
        for (i, k) in last.iter().enumerate() {
            let key = if i % 2 == 0 { KEY } else { "processed/SRV01/faramir/SRV01.faramir.csv" };
            assert_eq!(whole["timelines"][key]["faramir"][format!("k{i}")], json!(k), "writer {i}");
        }
        assert!(whole["timelines"][format!("{KEY}#masstin")]["faramir"]["n"].is_number(), "the entries of the other writer are there");
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn nothing_is_written_when_nothing_changes() {
        let dir = folder("same");
        let store = Store::of_timeline(&dir.join("WS01.csv")).unwrap();
        assert!(set(&store, "WS01.csv", "window", json!({"view": "timeline", "by_score": false})).unwrap());
        // (as agentc00pr would lay it out: the same value, spaced another way)
        std::fs::write(&store.home, "{\n  \"faramir_case\": 1,\n  \"timeline\": \"WS01.csv\",\n  \"window\": {\n    \"by_score\": false,\n    \"view\": \"timeline\"\n  }\n}\n").unwrap();
        let before = std::fs::read(&store.home).unwrap();
        let stamp = std::fs::metadata(&store.home).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(!set(&store, "WS01.csv", "window", json!({"view": "timeline", "by_score": false})).unwrap());
        assert_eq!(std::fs::metadata(&store.home).unwrap().modified().unwrap(), stamp);
        assert_eq!(std::fs::read(&store.home).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_says_so_and_leaves_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder("readonly");
        let tl = dir.join("WS01.csv");
        std::fs::write(&tl, "x\n").unwrap();
        let store = Store::of_timeline(&tl).unwrap();
        set(&store, "WS01.csv", "notes", json!("kept")).unwrap();
        let before = std::fs::read_to_string(&store.home).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let changed = set(&store, "WS01.csv", "notes", json!("not kept"));
        let fresh = set(&Store::of_timeline(&dir.join("SRV01.csv")).unwrap(), "SRV01.csv", "notes", json!("x"));
        let listed = names(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // (a root user writes anywhere: nothing to check then)
        if let (Err(e), Err(f)) = (changed, fresh) {
            assert_eq!((e.code(), e.error_number(), f.code()), ("ERR_CASE_WRITE_FAILED", 8002, "ERR_CASE_WRITE_FAILED"));
            assert_eq!(std::fs::read_to_string(&store.home).unwrap(), before);
            assert_eq!(listed, ["WS01.csv", "WS01.faramir"]);
            // reading still works
            assert_eq!(get(&store, "notes"), Some(json!("kept")));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn where_it_is_kept_and_a_part_of_it() {
        let dir = folder("describe");
        let tl = dir.join("WS01.csv");
        let store = Store::of_timeline(&tl).unwrap();
        let said = describe(&store);
        assert!(said[0].starts_with("Kept in: ") && said[0].ends_with("WS01.faramir"), "{said:?}");
        assert!(said.last().unwrap().starts_with("Nothing is kept yet"), "{said:?}");
        let e = part(&store, "notes").unwrap_err();
        assert_eq!((e.code(), e.error_number()), ("ERR_CASE_STATE_PART", 8021));
        set(&store, "WS01.csv", "notes", json!("first seen on the 27th")).unwrap();
        set(&store, "WS01.csv", "views", json!({"saved": [{"name": "a"}, {"name": "b"}]})).unwrap();
        set(&store, "WS01.csv", "theirs", json!([1, 2, 3])).unwrap();
        let said = describe(&store).join("\n");
        for want in ["faramir_case", "the timeline it is of: WS01.csv", "2 view(s) kept", "22 character(s)", "3 item(s) (not faramir's: kept as found)"] {
            assert!(said.contains(want), "{want}: {said}");
        }
        assert_eq!(part(&store, "notes").unwrap(), "\"first seen on the 27th\"");
        assert_eq!(serde_json::from_str::<Value>(&part(&store, "views").unwrap()).unwrap()["saved"][1]["name"], "b");
        assert_eq!(serde_json::from_str::<Value>(&part(&store, "all").unwrap()).unwrap()["notes"], "first seen on the 27th");
        let e = part(&store, "story").unwrap_err();
        assert!(e.code() == "ERR_CASE_STATE_PART" && e.to_string().contains("notes") && e.to_string().contains("views"), "{e}");
        // why it is there
        assert!(describe(&store)[1].contains("no folder above the timeline holds a case.json"), "{:?}", describe(&store));
        let _ = std::fs::remove_dir_all(&dir);
        // inside a case it says the file of the case, the entry, and why
        let (case, tl) = agent_case("describe_case");
        let store = Store::of_timeline(&tl).unwrap();
        set(&store, "WS01.faramir.csv", "notes", json!("n")).unwrap();
        let said = describe(&store);
        assert!(said[0].starts_with("Kept in: ") && said[0].ends_with("case.agentc00pr"), "{said:?}");
        assert!(said[1].contains(&format!("\"timelines\" -> \"{KEY}\" -> \"faramir\"")), "{said:?}");
        assert!(said[2].contains("inside the agentc00pr case") && said[2].contains("case.json"), "{said:?}");
        assert_eq!(part(&store, "notes").unwrap(), "\"n\"");
        let _ = std::fs::remove_dir_all(&case);
    }
}
