//! A case: the evidence given so far, what each piece gave, and how the
//! timeline is hunted. One file, `<name>.faramir` (JSON), next to the timeline
//! it produces, `<name>.csv`.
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
//! later faramir) it writes back as it was. [`set_key`] writes one key and
//! leaves every other as it is.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::errors::{FaramirError, Severity};
use crate::event::Event;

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
}

impl Default for Settings {
    fn default() -> Self {
        Settings { baseline: None, alpha: crate::hunt::DEFAULT_ALPHA, carve: false, no_hunt: false, known_good: Vec::new(), rules: Default::default() }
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
}

impl Diagnostic {
    pub fn of(e: &FaramirError) -> Diagnostic {
        let severity = match e.severity() {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        Diagnostic { code: e.code().to_string(), severity: severity.to_string(), detail: e.detail().to_string() }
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

/// The keys of a case that are faramir's own: [`set_key`] does not write them.
pub const OWN_KEYS: [&str; 7] = ["faramir_case", "name", "created", "timeline", "settings", "evidence", "last_run"];

/// One key of the case at `path` that is not faramir's own.
pub fn get_key(path: &Path, key: &str) -> Option<serde_json::Value> {
    Case::load(path).ok()?.other.remove(key).filter(|v| !v.is_null())
}

/// Writes one key of the case at `path`, leaving every other key as it is. A
/// null takes the key out. The case must be there, and the key not one of
/// faramir's own.
pub fn set_key(path: &Path, key: &str, value: serde_json::Value) -> Result<(), FaramirError> {
    if OWN_KEYS.contains(&key) {
        return Err(FaramirError::CaseWriteFailed(format!("{}: '{key}' is a key faramir itself keeps", path.display())));
    }
    let mut case = Case::load(path)?;
    if value.is_null() {
        case.other.remove(key);
    } else {
        case.other.insert(key.to_string(), value);
    }
    case.save(path)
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

    pub fn load(path: &Path) -> Result<Case, FaramirError> {
        let text = std::fs::read_to_string(path).map_err(|e| FaramirError::CaseUnreadable(format!("{}: {e}", path.display())))?;
        let case: Case = serde_json::from_str(&text).map_err(|e| FaramirError::CaseUnreadable(format!("{}: not a faramir case ({e})", path.display())))?;
        if case.faramir_case == 0 || case.faramir_case > CASE_FORMAT {
            return Err(FaramirError::CaseUnreadable(format!(
                "{}: case format {} (this faramir reads up to {CASE_FORMAT}); open it with the faramir that wrote it, or a later one",
                path.display(),
                case.faramir_case
            )));
        }
        Ok(case)
    }

    /// The case of `path`: read when the file is there, new when it is not.
    pub fn open_or_new(path: &Path) -> Result<(Case, bool), FaramirError> {
        if path.is_file() {
            Case::load(path).map(|c| (c, false))
        } else {
            Ok((Case::new(path), true))
        }
    }

    /// Written whole to a file beside it, then put in its place: a run that is
    /// killed never leaves half a case.
    pub fn save(&self, path: &Path) -> Result<(), FaramirError> {
        let fail = |e: std::io::Error| FaramirError::CaseWriteFailed(format!("{}: {e}", path.display()));
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(fail)?;
        }
        let text = serde_json::to_string(self).map_err(|e| FaramirError::CaseWriteFailed(format!("{}: {e}", path.display())))?;
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        std::fs::write(&tmp, text).map_err(fail)?;
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            fail(e)
        })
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
}
