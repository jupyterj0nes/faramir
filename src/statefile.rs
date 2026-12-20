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
//! One exception, for size: a case of faramir that was run (`--case`) holds
//! the rows of all its evidence, megabytes of them. It is always its own file
//! `B.faramir`, also inside an agentc00pr case: every tool of the case
//! rewrites `case.agentc00pr`, and would rewrite those rows each time.
//! (agentc00pr runs faramir with `-o`, never `--case`, so in a case made by
//! agentc00pr there is no such file.)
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
//! Writing ([`Store::update`]): the file is read again, the change is made on
//! faramir's object as it is there, everything the change does not touch is
//! written back byte for byte, a temporary file with a name of its own
//! (`<file>.faramir-tmp-<pid>-<n>`) is written in the same folder and put in
//! the file's place. When the file changed on disk between the reading and
//! the writing, the change is made again on what is there now. Nothing is
//! written when the change leaves the object as it is. A file that does not
//! read is never written over.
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
/// How many times a writing is made again when the file keeps changing under it.
const TRIES: usize = 8;
/// A turn that was not given back after this long was left by a faramir
/// that was killed: it is taken.
const TURN_STALE: std::time::Duration = std::time::Duration::from_secs(10);
/// How long a writing waits for its turn before it goes on without it (the
/// file is still compared before it is replaced).
const TURN_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
/// Up to this size a file is compared byte for byte to know whether it
/// changed; above it, by its time and its length.
const COMPARE_WHOLE: u64 = 4 * 1024 * 1024;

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
    match std::fs::read(file) {
        Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| unreadable(file, "it is not text (bytes that are not UTF-8)")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unreadable(file, &e.to_string())),
    }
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

/// Whether the file is a case of faramir that was run: it holds evidence, or
/// the figures of a run. (The rows are not parsed to know.)
fn is_run_case(file: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(file) else { return false };
    let Ok(object) = Object::parse(&text) else { return false };
    let holds = |key: &str, nothing: &str| object.raw(key).is_some_and(|raw| raw.trim() != nothing && raw.trim() != "null");
    object.has(CASE_MARK) && (holds("evidence", "[]") || holds("last_run", "null"))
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

/// The turn of one writing of a file. Between reading a file and putting the
/// new one in its place there is a moment in which another writer can do the
/// same, and the later of the two would put its copy over the other's. The
/// writings of faramir take turns: threads of one process by a lock in
/// memory, processes by a file `<file>.faramir-lock` made for the
/// milliseconds a writing takes and removed at its end (one left by a
/// faramir that was killed is taken after ten seconds). A folder where that
/// file cannot be made gives no turn, and the writing goes on: it still
/// compares the file with what it read before replacing it, which is all
/// that tells it of the writings of other tools.
struct Turn {
    lock: Option<PathBuf>,
    _memory: std::sync::MutexGuard<'static, ()>,
}

impl Turn {
    fn take(file: &Path) -> Turn {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let memory = ONE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut name = file.as_os_str().to_owned();
        name.push(format!(".{TOOL}-lock"));
        let lock = PathBuf::from(name);
        let since = std::time::Instant::now();
        loop {
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&lock) {
                Ok(_) => return Turn { lock: Some(lock), _memory: memory },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::metadata(&lock).and_then(|m| m.modified()).ok().and_then(|at| at.elapsed().ok()).is_some_and(|age| age > TURN_STALE);
                    if stale {
                        let _ = std::fs::remove_file(&lock);
                    } else if since.elapsed() > TURN_WAIT {
                        return Turn { lock: None, _memory: memory };
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(3));
                    }
                }
                // (a folder that cannot be written, or is not there yet: no turn to take)
                Err(_) => return Turn { lock: None, _memory: memory },
            }
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(lock) = &self.lock {
            let _ = std::fs::remove_file(lock);
        }
    }
}

/// A file as it is on disk: when it was written and how long it is.
type Stamp = Option<(Option<std::time::SystemTime>, u64)>;

fn stamp_of(file: &Path) -> Stamp {
    std::fs::metadata(file).ok().map(|m| (m.modified().ok(), m.len()))
}

impl Store {
    /// Where what faramir keeps of a timeline goes.
    ///
    /// - A case of faramir that was run (`--case`: it holds the rows of its
    ///   evidence) is its own file, `BASE.faramir`, wherever it is.
    /// - A timeline inside an agentc00pr case: the one file of that case.
    /// - Otherwise faramir's own file next to it, under the doubled name
    ///   when the right one keeps another timeline;
    ///   `ERR_CASE_STATE_OTHER_TIMELINE` when the only name the timeline can
    ///   have is taken by another one.
    pub fn of_timeline(timeline: &Path) -> Result<Store, FaramirError> {
        let csv = timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let (own, doubled) = (own_path(timeline), doubled_path(timeline));
        if own.is_file() && keeps(&own, &csv) && is_run_case(&own) {
            return Ok(Store { home: own, shared: None, older: None });
        }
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

    /// Where the case given as `case_path` (`DIR/B.faramir`) is kept: that
    /// file, wherever it is. A case holds the rows of its evidence
    /// (megabytes): it stays out of the file of an agentc00pr case, which
    /// every tool of the case rewrites.
    pub fn of_case(case_path: &Path) -> Store {
        Store { home: case_path.to_path_buf(), shared: None, older: doubled_of_case(case_path) }
    }

    /// Where the case given as `case_path` is written.
    pub fn for_case_write(case_path: &Path, _timeline: &Path) -> Store {
        Store::of_case(case_path)
    }

    /// faramir's object at `home`, as text.
    fn at_home(&self) -> Result<Option<String>, FaramirError> {
        let Some(text) = text_of(&self.home)? else { return Ok(None) };
        match &self.shared {
            Some(key) => shared_get(&self.home, &text, key),
            None => Ok(Some(text)),
        }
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
        change(&mut mine)?;
        if !mine.changed {
            return Ok(None);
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
        Ok(Some((top.to_json_lines(), mine)))
    }

    fn write(&self, change: &mut dyn FnMut(&mut Object) -> Result<(), FaramirError>) -> Result<bool, FaramirError> {
        // one faramir at a time, of this process or of another (see [`Turn`])
        let _turn = Turn::take(&self.home);
        for _ in 0..TRIES {
            let stamp = stamp_of(&self.home);
            let before = text_of(&self.home)?;
            let (text, _mine) = match &self.shared {
                Some(key) => match self.shared_text(key, before.as_deref(), change)? {
                    Some(both) => both,
                    None => return Ok(false),
                },
                None => {
                    let mut mine = match before.as_deref() {
                        Some(t) => Object::parse(t).map_err(|why| unreadable(&self.home, &why))?,
                        None => Object::default(),
                    };
                    change(&mut mine)?;
                    if !mine.changed {
                        return Ok(false);
                    }
                    (mine.to_json(), None::<String>)
                }
            };
            if let Some(dir) = self.home.parent().filter(|d| !d.as_os_str().is_empty() && !d.is_dir()) {
                std::fs::create_dir_all(dir).map_err(|e| not_written(&self.home, &e))?;
            }
            let tmp = tmp_beside(&self.home);
            if let Err(e) = std::fs::write(&tmp, &text) {
                let _ = std::fs::remove_file(&tmp);
                return Err(not_written(&self.home, &e));
            }
            // someone wrote the file since it was read: their keys are theirs, so
            // the change is made again on what is there now
            let moved = stamp_of(&self.home) != stamp || (stamp.is_some_and(|s| s.1 <= COMPARE_WHOLE) && text_of(&self.home).ok().flatten() != before);
            if moved {
                let _ = std::fs::remove_file(&tmp);
                continue;
            }
            if let Err(e) = std::fs::rename(&tmp, &self.home) {
                let _ = std::fs::remove_file(&tmp);
                return Err(not_written(&self.home, &e));
            }
            return Ok(true);
        }
        Err(FaramirError::CaseStateBusy(format!("{} kept being written by another program: faramir's part was not written. Try again when the other program is done", self.home.display())))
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
            if self.at_home()?.as_deref() != Some(taken.as_str()) {
                return Err(not_same());
            }
        } else {
            write_whole(&self.home, old_text.as_bytes()).map_err(|e| not_written(&self.home, &e))?;
            if text_of(&self.home)?.as_deref() != Some(old_text.as_str()) {
                let _ = std::fs::remove_file(&self.home);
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
            format!(
                "Kept in: {}\n  under \"timelines\" -> \"{key}\" -> \"{TOOL}\"\n  why: the timeline is inside the agentc00pr case {folder} (that folder holds a {AGENT_CASE}); a case has ONE file for all its timelines and tools, and faramir writes nothing next to the timeline",
                store.home.display()
            )
        }
        None if case_folder_of(&store.home).is_some() => format!(
            "Kept in: {}\n  why: it is a case of faramir that was run (--case): it holds the rows of its evidence, and stays its own file, out of the {AGENT_FILE} that every tool of the agentc00pr case rewrites",
            store.home.display()
        ),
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
        assert_eq!(whole, json!({"agentc00pr_file": 2, "timelines": {KEY: {"faramir": {"faramir_case": 1, "timeline": "WS01.faramir.csv", "notes": "start here"}}}}));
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
    fn a_case_of_faramir_that_was_run_is_its_own_file_also_inside_a_case() {
        let (case, tl) = agent_case("run_case");
        let own = tl.with_file_name("WS01.faramir");
        // with evidence, or with the figures of a run: its own file, and never moved
        for body in [
            "{\"faramir_case\": 1, \"timeline\": \"WS01.faramir.csv\", \"evidence\": [{\"path\": \"/e/a.E01\"}]}",
            "{\"faramir_case\": 1, \"timeline\": \"WS01.faramir.csv\", \"evidence\": [], \"last_run\": {\"rows\": 0}}",
        ] {
            std::fs::write(&own, body).unwrap();
            let store = Store::of_timeline(&tl).unwrap();
            assert_eq!(store, Store { home: own.clone(), shared: None, older: None });
            set(&store, "WS01.faramir.csv", "notes", json!("x")).unwrap();
            assert!(!case.join(AGENT_FILE).exists(), "the rows of a case went into the file every tool rewrites");
            assert!(describe(&store).join("\n").contains("a case of faramir that was run"), "{:?}", describe(&store));
        }
        assert_eq!(Store::of_case(&own), Store { home: own.clone(), shared: None, older: None });
        // with neither, it is what is kept of a timeline: it goes into the file of the case
        std::fs::write(&own, "{\"faramir_case\": 1, \"timeline\": \"WS01.faramir.csv\", \"evidence\": [], \"last_run\": null, \"notes\": \"n\"}").unwrap();
        assert_eq!(Store::of_timeline(&tl).unwrap().older, Some(own.clone()));
        // a case that is not there yet, and the doubled name an older version gave one
        let dir = folder("of_case");
        assert_eq!(Store::of_case(&dir.join("lab.faramir")), Store { home: dir.join("lab.faramir"), shared: None, older: None });
        std::fs::write(dir.join("y.faramir.faramir"), "{\"faramir_case\": 1, \"timeline\": \"y.faramir.csv\"}").unwrap();
        assert_eq!(Store::of_case(&dir.join("y.faramir")), Store { home: dir.join("y.faramir"), shared: None, older: Some(dir.join("y.faramir.faramir")) });
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&dir);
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
    fn a_file_written_by_someone_else_meanwhile_is_merged_again() {
        let (case, tl) = agent_case("race");
        let file = case.join(AGENT_FILE);
        let store = Store::of_timeline(&tl).unwrap();
        set(&store, "WS01.faramir.csv", "notes", json!("first")).unwrap();
        // another tool writes its object between faramir's reading and its writing
        let mut n = 0;
        store
            .update(&mut |o| {
                n += 1;
                if n == 1 {
                    other_tool_writes(&file, KEY, "caarea", json!({"procs": 3}));
                    other_tool_writes(&file, "other.csv", "masstin", json!({"x": 1}));
                }
                o.set("notes", &json!("mine"));
                Ok(())
            })
            .unwrap();
        assert_eq!(n, 2, "the change was made again on what was there");
        let whole = json_of(&file);
        assert_eq!(whole["timelines"][KEY]["caarea"]["procs"], 3, "the other tool's object, written meanwhile, is kept");
        assert_eq!(whole["timelines"]["other.csv"]["masstin"]["x"], 1);
        assert_eq!(whole["timelines"][KEY]["faramir"]["notes"], "mine");
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"]);
        // the same in faramir's own file: a key of faramir's object another writing set meanwhile
        let dir = folder("race_own");
        let own = Store::of_timeline(&dir.join("SRV01.csv")).unwrap();
        set(&own, "SRV01.csv", "notes", json!("first")).unwrap();
        let mut n = 0;
        own.update(&mut |o| {
            n += 1;
            if n == 1 {
                std::fs::write(&own.home, "{\"faramir_case\":1,\"timeline\":\"SRV01.csv\",\"notes\":\"first\",\"views\":{\"saved\":[1]}}").unwrap();
            }
            o.set("window", &json!({"view": "chronicle"}));
            Ok(())
        })
        .unwrap();
        assert_eq!((n, get(&own, "views"), get(&own, "window")), (2, Some(json!({"saved": [1]})), Some(json!({"view": "chronicle"}))));
        // a file that never stops changing: given up, with its code, and no temporary file left
        let mut k = 0;
        let e = store
            .update(&mut |o| {
                k += 1;
                std::fs::write(&file, format!("{{\"agentc00pr_file\": 2, \"n\": {k}}}")).unwrap();
                o.set("notes", &json!("again"));
                Ok(())
            })
            .unwrap_err();
        assert_eq!((e.code(), e.error_number(), k), ("ERR_CASE_STATE_BUSY", 8020, TRIES));
        assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"]);
        assert_eq!(names(&dir), ["SRV01.faramir"]);
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&dir);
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
