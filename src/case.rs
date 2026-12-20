//! A case: the evidence given so far, what each piece gave, and how the
//! timeline is hunted. One file, `<name>.faramir` (JSON), next to the timeline
//! it produces, `<name>.csv` (see [`crate::statefile`] for where what is kept
//! of a timeline that has no case goes).
//!
//! The case keeps the rows of every piece of evidence as they were read, before
//! any hunt. That is what lets evidence be added to a case already open: only
//! the new piece is read, then the hunt runs again over the rows of all of them
//! (it must: the hunt compares hosts with each other, so one more host changes
//! what is said of the rows of the others), and the timeline is written anew.
//! An image of tens of gigabytes is read once.
//!
//! The timeline is the product, the case is its source: the CSV can be opened,
//! marked and moved on its own, and the analyst's verdict and notes in it are
//! carried onto the next one written.
//!
//! One file, and each writer keeps to its own keys: whatever faramir finds in
//! a case and does not know (a key the window wrote, or another tool, or a
//! later faramir, at the top of the case or inside its settings, a piece of
//! evidence or the figures of a run) it writes back as it was. Every writing
//! reads the file again first: a run that ends writes the keys that are
//! faramir's own ([`OWN_KEYS`]) and leaves the others as they are on disk
//! then, so what the window or another command kept meanwhile is not lost.
//! [`keep`] writes the other keys, one or several in one writing.
//!
//! A timeline written without a case (`-o`) has such an object too, once
//! there is something to keep of it: a case with no evidence in it
//! ([`Case::is_state_only`]), found by the timeline ([`Kept::Timeline`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::errors::{FaramirError, Severity};
use crate::event::Event;
use crate::statefile::{Object, Store, CASE_MARK};

/// Keys of an object this faramir does not know, kept to be written back.
type Unknown = serde_json::Map<String, serde_json::Value>;

/// The format of the file. A case of a later format is not opened.
pub const CASE_FORMAT: u32 = 1;

/// The extension of a case file.
pub const CASE_EXTENSION: &str = "faramir";

/// How the timeline of the case is hunted, and how its evidence is read.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// The date the investigation starts from (`--baseline`), as it was typed.
    pub baseline: Option<String>,
    /// False-discovery rate of the statistical test (`--alpha`).
    pub alpha: f64,
    /// Also carve registry hives out of the raw bytes of images (`--carve`).
    pub carve: bool,
    /// Leave the hunt columns empty (`--no-hunt`).
    pub no_hunt: bool,
    /// faramir CSVs of clean hosts (`--known-good`).
    pub known_good: Vec<String>,
    /// What the hunt of this case is told about a rule (`--rule`): its id, and `off`, `low`, `medium` or `high`.
    pub rules: std::collections::BTreeMap<String, String>,
    /// Settings this faramir does not know (a later one wrote them): written back as they were.
    #[serde(flatten)]
    pub other: Unknown,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { baseline: None, alpha: crate::hunt::DEFAULT_ALPHA, carve: false, no_hunt: false, known_good: Vec::new(), rules: Default::default(), other: Unknown::new() }
    }
}

/// Where a piece of evidence stands.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Added, not read yet.
    #[default]
    Pending,
    /// Read: its rows are in the case.
    Done,
    /// Could not be read (see its diagnostics); it gave no row.
    Failed,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Done => "done",
            Status::Failed => "failed",
        }
    }
}

/// One line of what faramir said while reading a piece of evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Diagnostic {
    pub code: String,
    /// `error`, `warning` or `info`.
    pub severity: String,
    pub detail: String,
    #[serde(flatten)]
    pub other: Unknown,
}

impl Diagnostic {
    pub fn of(e: &FaramirError) -> Diagnostic {
        let severity = match e.severity() {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        Diagnostic { code: e.code().to_string(), severity: severity.to_string(), detail: e.detail().to_string(), other: Unknown::new() }
    }
}

/// A row as the case stores it: the fields of an [`Event`], in order, without
/// their names (a case holds every row of every piece of evidence).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Row(
    pub String,
    pub String,
    pub String,
    pub u64,
    pub u32,
    pub String,
    pub String,
    pub String,
    pub Option<String>,
    pub String,
    /// `confidence`: a case written before 0.7 has none, and reads as empty.
    #[serde(default)]
    pub String,
    /// `recovered_from`
    #[serde(default)]
    pub String,
);

impl From<&Event> for Row {
    fn from(e: &Event) -> Row {
        Row(
            e.timestamp.clone(),
            e.computer.clone(),
            e.artifact.clone(),
            e.event_id,
            e.pid,
            e.subject_username.clone(),
            e.target_username.clone(),
            e.processname.clone(),
            e.commandline.clone(),
            e.source_file.clone(),
            e.confidence.clone(),
            e.recovered_from.clone(),
        )
    }
}

impl From<&Row> for Event {
    fn from(r: &Row) -> Event {
        Event {
            timestamp: r.0.clone(),
            computer: r.1.clone(),
            artifact: r.2.clone(),
            event_id: r.3,
            pid: r.4,
            subject_username: r.5.clone(),
            target_username: r.6.clone(),
            processname: r.7.clone(),
            commandline: r.8.clone(),
            source_file: r.9.clone(),
            confidence: r.10.clone(),
            recovered_from: r.11.clone(),
        }
    }
}

/// A piece of evidence of the case: a disk image, a triage package, a folder,
/// a file.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Evidence {
    /// Where it is, absolute.
    pub path: String,
    /// Given as a folder (`-d`) rather than as a file (`-f`).
    pub is_dir: bool,
    /// When it was added to the case (UTC).
    pub added: String,
    pub status: Status,
    /// When it was last read (UTC), and how long that took.
    pub analysed: String,
    pub seconds: f64,
    /// Read with carving on.
    pub carved: bool,
    /// The hosts its rows are of.
    pub hosts: Vec<String>,
    /// What faramir said while reading it.
    pub diagnostics: Vec<Diagnostic>,
    /// Its rows, as read, before any hunt.
    pub rows: Vec<Row>,
    /// What this faramir does not know of a piece of evidence: written back as it was.
    #[serde(flatten)]
    pub other: Unknown,
}

impl Evidence {
    /// The last component of its path: what a list shows.
    pub fn name(&self) -> String {
        Path::new(&self.path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| self.path.clone())
    }

    pub fn errors(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.severity == "error").count()
    }

    pub fn warnings(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.severity == "warning").count()
    }

    /// It has to be read in a run with these settings: never read, failed, or
    /// read without the carving now asked for.
    pub fn needs_reading(&self, settings: &Settings) -> bool {
        self.status != Status::Done || (settings.carve && !self.carved)
    }

    /// What a reading gave is put in place of what was there.
    pub fn set_result(&mut self, events: &[Event], diagnostics: &[FaramirError], failed: bool, carved: bool, seconds: f64) {
        self.rows = events.iter().map(Row::from).collect();
        self.diagnostics = diagnostics.iter().map(Diagnostic::of).collect();
        let mut hosts: Vec<String> = events.iter().map(|e| e.computer.clone()).collect();
        hosts.sort();
        hosts.dedup();
        self.hosts = hosts;
        self.status = if failed { Status::Failed } else { Status::Done };
        self.carved = carved;
        self.seconds = (seconds * 10.0).round() / 10.0;
        self.analysed = now();
    }
}

/// What the last run of the case left: the numbers a window shows without
/// reading the timeline.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct RunSummary {
    pub when: String,
    pub faramir: String,
    pub seconds: f64,
    /// Pieces of evidence read in that run (the others were already in the case).
    pub read: usize,
    pub rows: usize,
    pub hosts: usize,
    pub significant: usize,
    pub candidate: usize,
    pub habitual: usize,
    pub baseline: usize,
    pub not_evaluated: usize,
    /// Diagnostics of the run itself (the hunt, the writing), not of a piece of evidence.
    pub diagnostics: Vec<Diagnostic>,
    #[serde(flatten)]
    pub other: Unknown,
}

/// The case.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Case {
    /// [`CASE_FORMAT`] of the faramir that wrote it.
    pub faramir_case: u32,
    pub name: String,
    pub created: String,
    /// The timeline, relative to the folder of the case file (or absolute).
    pub timeline: String,
    pub settings: Settings,
    pub evidence: Vec<Evidence>,
    pub last_run: Option<RunSummary>,
    /// Every other key of the file, kept as it was read: what the window keeps
    /// there (`views`, `notes`, `window`), what another tool does.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

impl Default for Case {
    fn default() -> Self {
        Case {
            faramir_case: CASE_FORMAT,
            name: String::new(),
            created: String::new(),
            timeline: String::new(),
            settings: Settings::default(),
            evidence: Vec::new(),
            last_run: None,
            other: serde_json::Map::new(),
        }
    }
}

/// The keys of a case that are faramir's own: a run writes them, [`keep`] does not.
pub const OWN_KEYS: [&str; 7] = ["faramir_case", "name", "created", "timeline", "settings", "evidence", "last_run"];

/// Whose object a key is kept in: the one of a case, or the one of a
/// timeline written without a case.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kept<'a> {
    /// The case given as this path (`x.faramir`). It must be there.
    Case(&'a Path),
    /// The timeline at this path. Its object is made at the first thing kept.
    Timeline(&'a Path),
}

impl Kept<'_> {
    /// Where its object is kept (see [`crate::statefile`]).
    pub fn store(&self) -> Result<Store, FaramirError> {
        match self {
            Kept::Case(path) => Ok(Store::of_case(path)),
            Kept::Timeline(timeline) => Store::of_timeline(timeline),
        }
    }
}

/// One thing to keep.
pub enum Change<'a> {
    /// A key, whole. A null takes it out.
    Set(&'a str, serde_json::Value),
    /// Fields of the object under a key: the fields named are set (a null
    /// takes one out) and every other field of it stays as it is, the ones
    /// this faramir does not know too.
    Fields(&'a str, Vec<(&'a str, serde_json::Value)>),
    /// A key worked out from what it holds at the writing: given what is
    /// there now (None when nothing is), it gives what to keep (a null takes
    /// the key out). A list is changed this way: what another writer added
    /// to it since it was read is still in it.
    Edit(&'a str, Box<dyn Fn(Option<serde_json::Value>) -> serde_json::Value + Send + 'a>),
}

impl Change<'_> {
    fn key(&self) -> &str {
        match self {
            Change::Set(k, _) | Change::Fields(k, _) | Change::Edit(k, _) => k,
        }
    }
}

/// The format an object says it is of must be one this faramir reads.
fn check_format(object: &Object, from: &Path) -> Result<(), FaramirError> {
    match object.value(CASE_MARK).map(|v| v.as_u64()) {
        Some(Some(n)) if n >= 1 && n <= CASE_FORMAT as u64 => Ok(()),
        None => Ok(()),
        Some(n) => Err(FaramirError::CaseUnreadable(format!(
            "{}: case format {} (this faramir reads up to {CASE_FORMAT}); open it with the faramir that wrote it, or a later one",
            from.display(),
            n.map(|n| n.to_string()).unwrap_or_else(|| "that is not a number".to_string())
        ))),
    }
}

/// Keeps keys that are not faramir's own, all of them in one writing: the
/// file is read again, these keys are changed and every other is written
/// back as it is (see [`Store::update`]). True when the file was written,
/// false when it already held what was asked. A case must be there; the
/// object of a timeline is made when there is something to keep.
pub fn keep(kept: Kept, changes: &[Change]) -> Result<bool, FaramirError> {
    let store = kept.store()?;
    if let Some(own) = changes.iter().map(Change::key).find(|k| OWN_KEYS.contains(k)) {
        return Err(FaramirError::CaseWriteFailed(format!("{}: '{own}' is a key faramir itself keeps", store.home.display())));
    }
    let nothing = changes.iter().all(|c| matches!(c, Change::Set(_, v) if v.is_null()));
    store.update(&mut |object| {
        if object.is_empty() {
            match kept {
                Kept::Case(path) => return Err(FaramirError::CaseUnreadable(format!("{}: there is no case there (`faramir --case` makes it)", path.display()))),
                // (nothing kept, and nothing to keep: no file is made to say so)
                Kept::Timeline(_) if nothing => return Ok(()),
                Kept::Timeline(timeline) => {
                    object.set(CASE_MARK, &serde_json::json!(CASE_FORMAT));
                    object.set("name", &serde_json::json!(crate::statefile::base_of(&crate::statefile::name_of(timeline))));
                    object.set("created", &serde_json::json!(now()));
                    object.set("timeline", &serde_json::json!(timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()));
                }
            }
        }
        check_format(object, &store.home)?;
        for change in changes {
            match change {
                Change::Set(key, value) => object.set(key, value),
                Change::Fields(key, fields) => {
                    let mut inner = match object.value(key) {
                        Some(serde_json::Value::Object(o)) => o,
                        _ => Unknown::new(),
                    };
                    for (field, value) in fields {
                        if value.is_null() {
                            inner.remove(*field);
                        } else {
                            inner.insert(field.to_string(), value.clone());
                        }
                    }
                    object.set(key, &if inner.is_empty() { serde_json::Value::Null } else { serde_json::Value::Object(inner) });
                }
                Change::Edit(key, edit) => object.set(key, &edit(object.value(key))),
            }
        }
        Ok(())
    })
}

/// One key of what is kept that is not faramir's own.
pub fn kept_value(kept: Kept, key: &str) -> Option<serde_json::Value> {
    let loaded = kept.store().ok()?.read().ok()??;
    Object::parse(&loaded.text).ok()?.value(key)
}

/// One key of the case at `path` that is not faramir's own.
pub fn get_key(path: &Path, key: &str) -> Option<serde_json::Value> {
    kept_value(Kept::Case(path), key)
}

/// Writes one key of the case at `path`, leaving every other key as it is. A
/// null takes the key out. The case must be there, and the key not one of
/// faramir's own.
pub fn set_key(path: &Path, key: &str, value: serde_json::Value) -> Result<(), FaramirError> {
    keep(Kept::Case(path), &[Change::Set(key, value)]).map(|_| ())
}

/// The rows of pieces of evidence that are gone from the cache of an
/// agentc00pr case (`ERR_CASE_ROWS_GONE`, 8025): said once on stderr. The
/// pieces come back as not read yet, and the next run reads them again.
fn rows_gone_said(lost: Option<String>) {
    if let Some(lost) = lost {
        eprintln!("{}", FaramirError::CaseRowsGone(lost));
    }
}

/// Now, UTC, as the case writes its dates.
pub fn now() -> String {
    chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// A path made absolute without touching the disk more than needed: a case
/// must find its evidence whatever folder faramir is started from.
pub fn absolute(p: &str) -> String {
    let path = Path::new(p);
    let abs = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().map(|d| d.join(path)).unwrap_or_else(|_| path.to_path_buf()) };
    // no `..` or `.` left in it, without resolving links (the evidence may be on a share)
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out.to_string_lossy().to_string()
}

/// Two paths name the same place (letter case does not count on Windows).
fn same_path(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        let s = s.replace('\\', "/");
        let s = s.trim_end_matches('/').to_string();
        if cfg!(windows) {
            s.to_lowercase()
        } else {
            s
        }
    };
    norm(a) == norm(b)
}

impl Case {
    /// A new case for the file `path` (`<name>.faramir`): named after it, its
    /// timeline `<name>.csv` beside it.
    pub fn new(path: &Path) -> Case {
        let name = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "case".to_string());
        Case { name: name.clone(), created: now(), timeline: format!("{name}.csv"), ..Default::default() }
    }

    /// The path a case is given by: `x` and `x.faramir` are the same case.
    pub fn file_for(given: &Path) -> PathBuf {
        if given.extension().map(|e| e.eq_ignore_ascii_case(CASE_EXTENSION)).unwrap_or(false) {
            given.to_path_buf()
        } else {
            let mut s = given.as_os_str().to_os_string();
            s.push(".");
            s.push(CASE_EXTENSION);
            PathBuf::from(s)
        }
    }

    /// The case given as `path`, read from its file.
    pub fn load(path: &Path) -> Result<Case, FaramirError> {
        match Store::of_case(path).read_with_rows()? {
            Some((loaded, lost)) => {
                rows_gone_said(lost);
                Case::from_text(&loaded.text, &loaded.from)
            }
            None => {
                let why = std::fs::metadata(path).err().map(|e| e.to_string()).unwrap_or_else(|| "it is not a file".to_string());
                Err(FaramirError::CaseUnreadable(format!("{}: {why}", path.display())))
            }
        }
    }

    /// A case from the text of its object, read from `from`.
    pub fn from_text(text: &str, from: &Path) -> Result<Case, FaramirError> {
        let case: Case = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| FaramirError::CaseUnreadable(format!("{}: not a faramir case ({e})", from.display())))?;
        if case.faramir_case == 0 || case.faramir_case > CASE_FORMAT {
            return Err(FaramirError::CaseUnreadable(format!(
                "{}: case format {} (this faramir reads up to {CASE_FORMAT}); open it with the faramir that wrote it, or a later one",
                from.display(),
                case.faramir_case
            )));
        }
        Ok(case)
    }

    /// Whether a case is kept under `path` (one that cannot be read counts:
    /// reading it says why).
    pub fn is_there(path: &Path) -> bool {
        Store::of_case(path).read().map(|l| l.is_some()).unwrap_or(true)
    }

    /// The case of `path`: read when it is there, new when it is not.
    pub fn open_or_new(path: &Path) -> Result<(Case, bool), FaramirError> {
        match Store::of_case(path).read_with_rows()? {
            Some((loaded, lost)) => {
                rows_gone_said(lost);
                Case::from_text(&loaded.text, &loaded.from).map(|c| (c, false))
            }
            None => Ok((Case::new(path), true)),
        }
    }

    /// A case with no evidence and no run: what is kept of a timeline that
    /// was written without a case (`-o`). Its timeline is not the product of
    /// its evidence, so a run must not write it from the case.
    pub fn is_state_only(&self) -> bool {
        self.evidence.is_empty() && self.last_run.is_none()
    }

    /// Written whole to a file beside it, then put in its place: a run that is
    /// killed never leaves half a case. The file is read again first: the
    /// keys that are faramir's own are written from this case, and every
    /// other key stays as it is on disk now (what the window or another
    /// command kept while the run went on).
    pub fn save(&self, path: &Path) -> Result<(), FaramirError> {
        let failed = |e: serde_json::Error| FaramirError::CaseWriteFailed(format!("{}: {e}", path.display()));
        let store = Store::for_case_write(path, &self.timeline_path(path));
        // (in the file of an agentc00pr case: the case says which case file it was given as,
        // and a timeline moved with -o leaves the entry it had)
        let case_file = store.case_file_said(path);
        let was = Store::of_case(path);
        let own = [
            (CASE_MARK, serde_json::json!(self.faramir_case)),
            ("name", serde_json::json!(self.name)),
            ("created", serde_json::json!(self.created)),
            ("timeline", serde_json::json!(self.timeline)),
            ("settings", serde_json::to_value(&self.settings).map_err(failed)?),
        ];
        // (the rows are written as text once: they are not parsed to be compared)
        let evidence = serde_json::to_string(&self.evidence).map_err(failed)?;
        let last_run = serde_json::to_value(&self.last_run).map_err(failed)?;
        store
            .update(&mut |object| {
                let new = object.is_empty();
                for (key, value) in &own {
                    object.set(key, value);
                }
                object.set_raw("evidence", evidence.clone());
                object.set("last_run", &last_run);
                if let Some(case_file) = &case_file {
                    object.set(crate::statefile::KEY_CASE_FILE, &serde_json::json!(case_file));
                }
                // what the case was read with goes into a file that is new; in one that
                // is there, those keys are whoever wrote them last
                if new {
                    for (key, value) in &self.other {
                        object.set(key, value);
                    }
                }
                Ok(())
            })
            .map(|_| ())?;
        if was.shared.is_some() && was.shared != store.shared {
            was.clear()?;
        }
        Ok(())
    }

    /// Where the timeline of the case at `case_path` is.
    pub fn timeline_path(&self, case_path: &Path) -> PathBuf {
        let t = Path::new(&self.timeline);
        if t.is_absolute() {
            t.to_path_buf()
        } else {
            case_path.parent().unwrap_or(Path::new("")).join(t)
        }
    }

    /// The piece of evidence at `path`, if the case has it.
    pub fn find(&self, path: &str) -> Option<usize> {
        let abs = absolute(path);
        self.evidence.iter().position(|e| same_path(&e.path, &abs))
    }

    /// Adds a piece of evidence. False when the case already has it.
    pub fn add(&mut self, path: &str, is_dir: bool) -> bool {
        if self.find(path).is_some() {
            return false;
        }
        self.evidence.push(Evidence { path: absolute(path), is_dir, added: now(), ..Default::default() });
        true
    }

    /// Takes a piece of evidence, and its rows, out of the case. It is named by
    /// its path or, when only one piece has it, by its file name.
    pub fn remove(&mut self, which: &str) -> Result<Evidence, FaramirError> {
        if let Some(i) = self.find(which) {
            return Ok(self.evidence.remove(i));
        }
        let named: Vec<usize> = self.evidence.iter().enumerate().filter(|(_, e)| e.name().eq_ignore_ascii_case(which)).map(|(i, _)| i).collect();
        match named.as_slice() {
            [i] => Ok(self.evidence.remove(*i)),
            [] => Err(FaramirError::CaseEvidenceUnknown(format!("{which}: the case has no evidence at that path or of that name"))),
            _ => Err(FaramirError::CaseEvidenceUnknown(format!("{which}: {} pieces of evidence have that name, give the path", named.len()))),
        }
    }

    /// Every row of the case, of every piece of evidence, not sorted.
    pub fn events(&self) -> Vec<Event> {
        self.evidence.iter().flat_map(|e| e.rows.iter().map(Event::from)).collect()
    }

    pub fn rows(&self) -> usize {
        self.evidence.iter().map(|e| e.rows.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(host: &str, cmd: &str) -> Event {
        Event {
            timestamp: "2026-10-28 12:00:00.000".into(),
            computer: host.into(),
            artifact: "windows:persistence:registry_run_key".into(),
            event_id: 0,
            pid: 0,
            subject_username: "bob".into(),
            target_username: String::new(),
            processname: "x.exe".into(),
            commandline: Some(cmd.into()),
            source_file: "SOFTWARE".into(),
            ..Default::default()
        }
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("faramir_case_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_case_is_named_after_its_file() {
        assert_eq!(Case::file_for(Path::new("lab")), PathBuf::from("lab.faramir"));
        assert_eq!(Case::file_for(Path::new("lab.faramir")), PathBuf::from("lab.faramir"));
        assert_eq!(Case::file_for(Path::new("lab.FARAMIR")), PathBuf::from("lab.FARAMIR"));
        assert_eq!(Case::file_for(Path::new("lab.v2")), PathBuf::from("lab.v2.faramir"));
        let c = Case::new(Path::new("/cases/lab.faramir"));
        assert_eq!((c.name.as_str(), c.timeline.as_str(), c.faramir_case), ("lab", "lab.csv", CASE_FORMAT));
        assert_eq!(c.timeline_path(Path::new("/cases/lab.faramir")), Path::new("/cases").join("lab.csv"));
        assert_eq!(c.settings, Settings::default());
        assert_eq!(c.settings.alpha, crate::hunt::DEFAULT_ALPHA);
    }

    #[test]
    fn evidence_is_added_once_and_removed_by_path_or_name() {
        let mut c = Case::new(Path::new("lab.faramir"));
        assert!(c.add("ev/a.E01", false));
        assert!(!c.add("ev/./a.E01", false), "the same place written another way");
        assert!(!c.add("ev/x/../a.E01", false));
        assert!(c.add("ev/b.zip", false));
        assert!(c.add("other/b.zip", false));
        assert_eq!(c.evidence.len(), 3);
        assert!(Path::new(&c.evidence[0].path).is_absolute());
        assert_eq!(c.evidence[0].status, Status::Pending);
        // two pieces are named b.zip: the name alone does not say which
        let e = c.remove("b.zip").unwrap_err();
        assert_eq!(e.code(), "ERR_CASE_EVIDENCE_UNKNOWN");
        assert!(e.detail().contains("2 pieces"), "{}", e.detail());
        assert_eq!(c.remove("A.E01").unwrap().name(), "a.E01");
        assert_eq!(c.remove("other/b.zip").unwrap().name(), "b.zip");
        assert_eq!(c.remove("b.zip").unwrap().name(), "b.zip");
        assert_eq!(c.remove("nothing").unwrap_err().code(), "ERR_CASE_EVIDENCE_UNKNOWN");
        assert!(c.evidence.is_empty());
    }

    #[test]
    fn what_a_reading_gave_is_kept_and_read_back() {
        let dir = temp("roundtrip");
        let path = dir.join("lab.faramir");
        let mut c = Case::new(&path);
        c.settings.baseline = Some("2026-10-20".into());
        c.settings.carve = true;
        c.add("ev/a.E01", false);
        let rows = vec![event("SRV01", "c:\\a.exe"), event("DC01", "c:\\b.exe"), event("SRV01", "c:\\c \"quoted\" ñ.exe")];
        let said = vec![FaramirError::ImageOpenFailed("one volume could not be read".into())];
        c.evidence[0].set_result(&rows, &said, false, true, 12.34);
        c.save(&path).unwrap();
        assert!(!dir.join("lab.faramir.tmp").exists());

        let back = Case::load(&path).unwrap();
        assert_eq!(back, c);
        let e = &back.evidence[0];
        assert_eq!((e.status, e.rows.len(), e.seconds, e.carved), (Status::Done, 3, 12.3, true));
        assert_eq!(e.hosts, vec!["DC01", "SRV01"]);
        assert_eq!(e.diagnostics.len(), 1);
        assert_eq!(e.diagnostics[0].code, said[0].code());
        assert_eq!((e.errors() + e.warnings()), 1);
        let events = back.events();
        assert_eq!(events.len(), 3);
        assert_eq!(events[2].commandline.as_deref(), Some("c:\\c \"quoted\" ñ.exe"));
        assert_eq!(back.rows(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_the_case_does_not_know_is_written_back() {
        let dir = temp("other_keys");
        let path = dir.join("lab.faramir");
        std::fs::write(
            &path,
            r#"{"faramir_case": 1, "name": "lab", "timeline": "lab.csv", "agentc00pr": {"case": "D:/cases/x"}, "views": [1, 2], "evidence": [{"path": "/e/a.zip"}]}"#,
        )
        .unwrap();
        // read, changed and saved as a run does
        let mut c = Case::load(&path).unwrap();
        assert_eq!(c.other.len(), 2);
        c.add("/e/b.zip", false);
        c.settings.baseline = Some("2026-10-20".into());
        c.save(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["agentc00pr"]["case"], "D:/cases/x");
        assert_eq!(v["views"], serde_json::json!([1, 2]));
        assert_eq!(v["evidence"].as_array().unwrap().len(), 2);

        // one key written, the others as they were
        set_key(&path, "notes", serde_json::json!("seen on the 26th")).unwrap();
        set_key(&path, "views", serde_json::json!({"saved": []})).unwrap();
        assert_eq!(get_key(&path, "notes"), Some(serde_json::json!("seen on the 26th")));
        assert_eq!(get_key(&path, "agentc00pr"), Some(serde_json::json!({"case": "D:/cases/x"})));
        let c = Case::load(&path).unwrap();
        assert_eq!((c.evidence.len(), c.settings.baseline.as_deref(), c.other.len()), (2, Some("2026-10-20"), 3));
        // a null takes it out; faramir's own keys are not written this way
        set_key(&path, "notes", serde_json::Value::Null).unwrap();
        assert_eq!(get_key(&path, "notes"), None);
        assert_eq!(set_key(&path, "evidence", serde_json::json!([])).unwrap_err().code(), "ERR_CASE_WRITE_FAILED");
        assert_eq!(Case::load(&path).unwrap().evidence.len(), 2);
        assert_eq!(set_key(&dir.join("none.faramir"), "notes", serde_json::json!("x")).unwrap_err().code(), "ERR_CASE_UNREADABLE");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_has_to_be_read() {
        let mut e = Evidence::default();
        let plain = Settings::default();
        let carving = Settings { carve: true, ..Settings::default() };
        assert!(e.needs_reading(&plain));
        e.set_result(&[], &[], false, false, 0.0);
        assert!(!e.needs_reading(&plain));
        assert!(e.needs_reading(&carving), "read without the carving now asked for");
        e.set_result(&[], &[], false, true, 0.0);
        assert!(!e.needs_reading(&carving) && !e.needs_reading(&plain));
        e.set_result(&[], &[], true, true, 0.0);
        assert_eq!(e.status, Status::Failed);
        assert!(e.needs_reading(&plain), "a failed piece is tried again");
    }

    #[test]
    fn a_file_that_is_not_a_case_is_refused() {
        let dir = temp("refused");
        let missing = dir.join("none.faramir");
        let (c, new) = Case::open_or_new(&missing).unwrap();
        assert!(new && c.name == "none");

        let bad = dir.join("bad.faramir");
        std::fs::write(&bad, "timestamp,computer\n").unwrap();
        assert_eq!(Case::load(&bad).unwrap_err().code(), "ERR_CASE_UNREADABLE");
        assert_eq!(Case::open_or_new(&bad).unwrap_err().code(), "ERR_CASE_UNREADABLE");

        let later = dir.join("later.faramir");
        std::fs::write(&later, format!("{{\"faramir_case\": {}, \"name\": \"x\"}}", CASE_FORMAT + 1)).unwrap();
        let e = Case::load(&later).unwrap_err();
        assert!(e.detail().contains("case format"), "{}", e.detail());

        // a case of this format with fields this faramir does not know, and without some it does
        let sparse = dir.join("sparse.faramir");
        std::fs::write(&sparse, "{\"faramir_case\": 1, \"name\": \"x\", \"evidence\": [{\"path\": \"/e/a.zip\", \"later_field\": 3}], \"something_new\": true}").unwrap();
        let c = Case::load(&sparse).unwrap();
        assert_eq!((c.evidence.len(), c.evidence[0].status, c.settings.alpha), (1, Status::Pending, crate::hunt::DEFAULT_ALPHA));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A run that ends writes the keys that are its own, and leaves what was
    /// kept in the file since it read the case (a view, the notes, how the
    /// window was left): the other keys are the ones on disk at the writing.
    #[test]
    fn a_run_that_ends_keeps_what_was_written_meanwhile() {
        let dir = temp("meanwhile");
        let path = dir.join("lab.faramir");
        let mut first = Case::new(&path);
        first.other.insert("notes".into(), serde_json::json!("as the run read it"));
        first.save(&path).unwrap();
        // the run reads the case...
        let mut of_the_run = Case::load(&path).unwrap();
        // ...and meanwhile the window keeps a view, the notes change, and another tool adds a key
        assert!(keep(Kept::Case(&path), &[Change::Fields("views", vec![("saved", serde_json::json!([{"name": "v"}]))]), Change::Set("notes", serde_json::json!("changed meanwhile")), Change::Set("of_another", serde_json::json!(1))]).unwrap());
        // the same again writes nothing
        assert!(!keep(Kept::Case(&path), &[Change::Set("notes", serde_json::json!("changed meanwhile"))]).unwrap());
        of_the_run.settings.alpha = 0.01;
        of_the_run.evidence.push(Evidence::default());
        of_the_run.last_run = Some(RunSummary::default());
        of_the_run.save(&path).unwrap();
        let now = Case::load(&path).unwrap();
        assert_eq!((now.settings.alpha, now.evidence.len(), now.last_run.is_some()), (0.01, 1, true));
        assert_eq!(now.other.get("notes"), Some(&serde_json::json!("changed meanwhile")));
        assert_eq!(now.other["views"]["saved"][0]["name"], "v");
        assert_eq!(now.other["of_another"], 1);
        // a run with no figures takes the key out, and a null takes a kept key out
        let mut again = now.clone();
        again.last_run = None;
        again.save(&path).unwrap();
        keep(Kept::Case(&path), &[Change::Set("of_another", serde_json::Value::Null), Change::Fields("views", vec![("saved", serde_json::Value::Null)])]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("last_run") && !text.contains("of_another") && !text.contains("views"), "{text}");
        // the keys that are faramir's own are not for `keep`, and a case that is not there is not made by it
        assert_eq!(keep(Kept::Case(&path), &[Change::Set("evidence", serde_json::json!([]))]).unwrap_err().code(), "ERR_CASE_WRITE_FAILED");
        assert_eq!(keep(Kept::Case(&dir.join("none.faramir")), &[Change::Set("notes", serde_json::json!("x"))]).unwrap_err().code(), "ERR_CASE_UNREADABLE");
        assert!(!dir.join("none.faramir").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "something was left beside the case");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What this faramir does not know inside the parts it reads (the
    /// settings, a piece of evidence, the figures of a run, a diagnostic) is
    /// written back as it was.
    #[test]
    fn what_is_not_known_inside_a_part_is_written_back() {
        let dir = temp("levels");
        let path = dir.join("lab.faramir");
        std::fs::write(
            &path,
            r#"{"faramir_case": 1, "name": "lab", "timeline": "lab.csv", "settings": {"alpha": 0.02, "of_later": [1]}, "evidence": [{"path": "/e/a.zip", "of_later": {"x": 1}, "diagnostics": [{"code": "C", "number": 1, "severity": "warning", "detail": "d", "of_later": true}]}], "last_run": {"rows": 3, "of_later": "r"}}"#,
        )
        .unwrap();
        let mut c = Case::load(&path).unwrap();
        c.settings.carve = true;
        c.save(&path).unwrap();
        let now: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!((now["settings"]["of_later"][0].as_u64(), now["settings"]["carve"].as_bool(), now["settings"]["alpha"].as_f64()), (Some(1), Some(true), Some(0.02)));
        assert_eq!(now["evidence"][0]["of_later"]["x"], 1);
        assert_eq!(now["evidence"][0]["diagnostics"][0]["of_later"], true);
        assert_eq!((now["last_run"]["of_later"].as_str(), now["last_run"]["rows"].as_u64()), (Some("r"), Some(3)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What is kept of a timeline that no case wrote: made at the first thing
    /// kept, with the mark of a case and the name of its timeline, and with
    /// no evidence in it; nothing is made when there is nothing to keep.
    #[test]
    fn what_is_kept_of_a_timeline_is_a_case_with_no_evidence() {
        let dir = temp("of_timeline");
        let csv = dir.join("WS01.faramir.csv");
        std::fs::write(&csv, "x").unwrap();
        let kept = Kept::Timeline(&csv);
        assert_eq!(kept_value(kept, "notes"), None);
        assert!(!keep(kept, &[Change::Set("notes", serde_json::Value::Null)]).unwrap());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "a file was made to keep nothing");
        assert!(keep(kept, &[Change::Set("notes", serde_json::json!("n"))]).unwrap());
        let file = dir.join("WS01.faramir");
        let c = Case::load(&file).unwrap();
        assert_eq!((c.faramir_case, c.name.as_str(), c.timeline.as_str(), c.is_state_only()), (CASE_FORMAT, "WS01", "WS01.faramir.csv", true));
        assert_eq!(kept_value(kept, "notes"), Some(serde_json::json!("n")));
        assert_eq!(get_key(&file, "notes"), Some(serde_json::json!("n")));
        // a case that was run is not that
        let mut run = Case::new(&dir.join("lab.faramir"));
        assert!(run.is_state_only());
        run.last_run = Some(RunSummary::default());
        assert!(!run.is_state_only());
        // a format of a later faramir is not written into
        std::fs::write(&file, r#"{"faramir_case": 99, "timeline": "WS01.faramir.csv"}"#).unwrap();
        assert_eq!(keep(kept, &[Change::Set("notes", serde_json::json!("x"))]).unwrap_err().code(), "ERR_CASE_UNREADABLE");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"faramir_case": 99, "timeline": "WS01.faramir.csv"}"#);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What one small key costs on a case that holds many rows, and what
    /// the rows would cost every tool if they were in the file of an
    /// agentc00pr case: `cargo test --release --features ui --lib --
    /// --ignored --nocapture measure_one_small_key`.
    #[test]
    #[ignore]
    fn measure_one_small_key_on_a_big_case() {
        let dir = temp("measure");
        std::fs::write(dir.join("lab.csv"), "x").unwrap();
        let path = dir.join("lab.faramir");
        let mut case = Case::new(&path);
        let row = |i: usize| Row("2026-10-28 12:00:00.000".into(), format!("WS{:02}", i % 40), "windows:persistence:registry_run_key".into(), 0, 0, "alice".into(), format!("app{i}.exe"), format!(r"C:\Program Files\Vendor\App{i}\app{i}.exe --service --config C:\ProgramData\Vendor\app{i}.json"), None, "SOFTWARE".into(), String::new(), String::new());
        for piece in 0..40 {
            case.evidence.push(Evidence { path: format!("/evidence/WS{piece:02}.E01"), rows: (0..10_000).map(|i| row(piece * 10_000 + i)).collect(), ..Default::default() });
        }
        case.last_run = Some(RunSummary::default());
        case.save(&path).unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        eprintln!("the case file: {:.1} MB, 400,000 rows of 40 pieces of evidence", size as f64 / 1048576.0);
        let ms = |clock: std::time::Instant| clock.elapsed().as_secs_f64() * 1000.0;
        // the way it was: the case read whole, the key set, the case written whole
        let clock = std::time::Instant::now();
        let mut whole = Case::load(&path).unwrap();
        whole.other.insert("notes".into(), serde_json::json!("old way"));
        let text = serde_json::to_string_pretty(&whole).unwrap();
        std::fs::write(dir.join("old-way.json"), &text).unwrap();
        eprintln!("before (every row parsed, the case written indented): {:.0} ms, {:.1} MB written", ms(clock), text.len() as f64 / 1048576.0);
        drop((whole, text));
        std::fs::remove_file(dir.join("old-way.json")).unwrap();
        for (said, value) in [("a key that changes", "now"), ("the same key again (nothing is written)", "now"), ("a key that changes", "then")] {
            let clock = std::time::Instant::now();
            let written = keep(Kept::Case(&path), &[Change::Set("notes", serde_json::json!(value))]).unwrap();
            eprintln!("after, in the case file, {said}: {:.0} ms, written: {written}", ms(clock));
        }
        let clock = std::time::Instant::now();
        let _ = get_key(&path, "notes");
        eprintln!("after, reading one key: {:.0} ms", ms(clock));

        // The same case inside an agentc00pr case, with 40 other timelines of which faramir
        // keeps views, notes and the window: what is in the one file of the case, and
        // what it costs faramir and the other tools to write in it.
        let agent = dir.join("agent");
        std::fs::create_dir_all(agent.join("processed")).unwrap();
        std::fs::write(agent.join("case.json"), "{}").unwrap();
        let timelines: Vec<PathBuf> = (0..40).map(|i| agent.join("processed").join(format!("WS{i:02}")).join("faramir").join(format!("WS{i:02}.faramir.csv"))).collect();
        for t in &timelines {
            keep(Kept::Timeline(t), &[Change::Set("notes", serde_json::json!("what is known of this host, a few lines of it")), Change::Fields("views", vec![("saved", serde_json::json!([{"name": "flagged", "filter": {"text": "powershell"}, "by_score": true}]))]), Change::Fields("window", vec![("view", serde_json::json!("timeline"))])]).unwrap();
        }
        let inside = agent.join("lab.faramir");
        let clock = std::time::Instant::now();
        case.save(&inside).unwrap();
        eprintln!("inside an agentc00pr case: the run writes the case in {:.0} ms", ms(clock));
        let file = agent.join("case.agentc00pr");
        let whole: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let object = whole["timelines"]["lab.csv"]["faramir"].to_string();
        let rows_file = Store::of_case(&inside).rows_file().unwrap();
        eprintln!("  case.agentc00pr, 41 timelines: {:.1} KB; faramir's object of the case of 400,000 rows in it: {:.1} KB", std::fs::metadata(&file).unwrap().len() as f64 / 1024.0, object.len() as f64 / 1024.0);
        eprintln!("  its rows, in cache/faramir of the case: {:.1} MB", std::fs::metadata(&rows_file).unwrap().len() as f64 / 1048576.0);
        let clock = std::time::Instant::now();
        keep(Kept::Case(&inside), &[Change::Set("notes", serde_json::json!("changed"))]).unwrap();
        eprintln!("  faramir keeps a note of the case: {:.1} ms", ms(clock));
        let clock = std::time::Instant::now();
        let read = Case::load(&inside).unwrap();
        eprintln!("  the case read to be run, rows and all ({} rows): {:.0} ms", read.evidence.iter().map(|e| e.rows.len()).sum::<usize>(), ms(clock));
        let other = |file: &Path| {
            let clock = std::time::Instant::now();
            let mut whole: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
            whole["timelines"]["x.csv"]["masstin"] = serde_json::json!({"views": []});
            std::fs::write(file, serde_json::to_string_pretty(&whole).unwrap()).unwrap();
            ms(clock)
        };
        eprintln!("  another tool writes its own object in it (parse, set, write): {:.1} ms", other(&file));
        // the same file if the rows of the case were in it
        let rows = std::fs::read_to_string(&path).unwrap();
        let with_rows = format!("{{\"agentc00pr_file\": 2, \"timelines\": {{\"lab.csv\": {{\"faramir\": {rows}}}}}}}");
        let heavy = dir.join("heavy.agentc00pr");
        std::fs::write(&heavy, with_rows).unwrap();
        eprintln!("the same file if the rows were in it: {:.1} MB", std::fs::metadata(&heavy).unwrap().len() as f64 / 1048576.0);
        eprintln!("  another tool writes its own object in it (parse, set, write): {:.0} ms", other(&heavy));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
