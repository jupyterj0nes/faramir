//! What a run says of itself while it reads a piece of evidence: the image it
//! opened, the volumes and shadow copies it copies out of, the files that are
//! gone it looks for, and each technique as it ends with the rows it gave.
//!
//! `--case … --progress-json` prints these as JSON lines between the
//! `target_start` and the `target_done` of the piece, and the window draws
//! them. A run nobody listens to (no sink) says nothing and pays nothing.
//!
//! Three events:
//!
//! - `step`: `{"event":"step","evidence":…,"phase":…,"detail":…}`, with `n` and
//!   `of` when the step is one of a known number (the volumes and shadow
//!   copies of an image, the hives searched for deleted keys). The phases
//!   are the ones of [`Phase`].
//! - `technique`: `{"event":"technique","evidence":…,"os":…,"technique":…,
//!   "rows":…,"done":…,"of":…}`, and `"pass":"carved"` when the hives read
//!   were carved out of raw bytes. On Windows the techniques are read one by
//!   one and each is said as it ends, `done` of `of`; on Linux the files are
//!   read in one walk and the techniques that gave rows are said when it ends.
//! - `carve_progress`: `{"event":"carve_progress","source":…,"done":…,"of":…}`,
//!   between the `carve` and the `carve_done` of an image or a file: `done`
//!   of its `of` bytes have been gone over. Said when the carving starts
//!   (`done` is 0), about twice a second while it goes, and when the last
//!   byte is read (`done` is `of`).

use std::cell::RefCell;
use std::sync::{Arc, RwLock};

type Sink = Arc<dyn Fn(serde_json::Value) + Send + Sync>;

static SINK: RwLock<Option<Sink>> = RwLock::new(None);

thread_local! {
    /// The piece of evidence the thread is reading, as the case names it.
    static EVIDENCE: RefCell<Option<String>> = const { RefCell::new(None) };
    /// What is being read of it, when it is not what its files hold: `carved`.
    static PASS: RefCell<Option<&'static str>> = const { RefCell::new(None) };
}

/// What a step is about. The names are what `--progress-json` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// An image is being opened.
    Opening,
    /// The image is open: its format and size.
    Image,
    /// A Windows volume: its hives, tasks, startup folders and logs are copied out.
    Volume,
    /// A shadow copy of a volume: the same, as it was when the copy was taken.
    ShadowCopy,
    /// What a volume still says of files that are gone: `$MFT`, folder indexes, change journal, `$LogFile`.
    GoneFiles,
    /// A Linux volume: its persistence files are copied out.
    LinuxVolume,
    /// The journal of an ext4 volume: deleted files and earlier versions.
    Journal,
    /// An archive (a triage, a zip) is being unpacked.
    Unpacking,
    /// A host was found in what was unpacked: Windows with its hives, or Linux.
    Host,
    /// The files of a Linux host are walked.
    Linux,
    /// A hive is searched for keys and values that were deleted: its free cells, its transaction logs.
    DeletedRegistry,
    /// What only a shadow copy or a transaction log still has is folded in.
    Past,
    /// The event logs are read for what was installed and is there no more.
    EventLogs,
}

impl Phase {
    pub const ALL: [Phase; 13] = [
        Phase::Opening,
        Phase::Image,
        Phase::Volume,
        Phase::ShadowCopy,
        Phase::GoneFiles,
        Phase::LinuxVolume,
        Phase::Journal,
        Phase::Unpacking,
        Phase::Host,
        Phase::Linux,
        Phase::DeletedRegistry,
        Phase::Past,
        Phase::EventLogs,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Phase::Opening => "opening",
            Phase::Image => "image",
            Phase::Volume => "volume",
            Phase::ShadowCopy => "shadow_copy",
            Phase::GoneFiles => "gone_files",
            Phase::LinuxVolume => "linux_volume",
            Phase::Journal => "journal",
            Phase::Unpacking => "unpacking",
            Phase::Host => "host",
            Phase::Linux => "linux",
            Phase::DeletedRegistry => "deleted_registry",
            Phase::Past => "past",
            Phase::EventLogs => "event_logs",
        }
    }
}

/// Who hears what the run says. `None` makes it silent again.
pub fn set_sink(sink: Option<Sink>) {
    *SINK.write().unwrap_or_else(|e| e.into_inner()) = sink;
}

/// Is anybody listening? What costs something to say is asked first.
pub fn on() -> bool {
    SINK.read().unwrap_or_else(|e| e.into_inner()).is_some()
}

fn say(mut value: serde_json::Value) {
    let sink = SINK.read().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(sink) = sink else { return };
    if let Some(evidence) = EVIDENCE.with(|e| e.borrow().clone()) {
        value["evidence"] = serde_json::Value::String(evidence);
    }
    if let Some(pass) = PASS.with(|p| *p.borrow()) {
        value["pass"] = serde_json::Value::String(pass.to_string());
    }
    sink(value);
}

/// While it lives, what this thread says is said of `evidence`.
pub struct Scope(Option<String>);

/// Names the piece of evidence this thread is reading, until the value returned is dropped.
pub fn scope(evidence: &str) -> Scope {
    Scope(EVIDENCE.with(|e| e.borrow_mut().replace(evidence.to_string())))
}

impl Drop for Scope {
    fn drop(&mut self) {
        let before = self.0.take();
        EVIDENCE.with(|e| *e.borrow_mut() = before);
    }
}

/// While it lives, the techniques this thread says are of hives carved out of raw bytes.
pub struct Pass(Option<&'static str>);

pub fn carved() -> Pass {
    Pass(PASS.with(|p| p.borrow_mut().replace("carved")))
}

impl Drop for Pass {
    fn drop(&mut self) {
        let before = self.0.take();
        PASS.with(|p| *p.borrow_mut() = before);
    }
}

/// One thing the run is doing now, or has just done.
pub fn step(phase: Phase, detail: impl AsRef<str>) {
    if on() {
        say(serde_json::json!({"event": "step", "phase": phase.label(), "detail": detail.as_ref()}));
    }
}

/// A step that is the `n`th of `of` (from 1): a volume or a shadow copy of an image.
pub fn step_of(phase: Phase, n: usize, of: usize, detail: impl AsRef<str>) {
    if on() {
        say(serde_json::json!({"event": "step", "phase": phase.label(), "detail": detail.as_ref(), "n": n, "of": of}));
    }
}

/// A technique has been read: the rows it gave, and how many of the ones to read are done.
pub fn technique(os: &str, name: &str, rows: usize, done: usize, of: usize) {
    if on() {
        say(serde_json::json!({"event": "technique", "os": os, "technique": name, "rows": rows, "done": done, "of": of}));
    }
}

/// How far the carving of `source` is: `done` of its `of` bytes gone over.
pub fn carving(source: &str, done: u64, of: u64) {
    if on() {
        say(serde_json::json!({"event": "carve_progress", "source": source, "done": done, "of": of}));
    }
}

/// How often a carving says how far it is.
pub const CARVING_SAID_EVERY: std::time::Duration = std::time::Duration::from_millis(400);

/// The techniques of rows already read, said at once: each with its rows, in
/// the order of their names. `technique_of` gives the name a row is under.
pub fn techniques_of_rows<T>(os: &str, rows: &[T], technique_of: impl Fn(&T) -> &str) {
    if !on() {
        return;
    }
    let mut by_name: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for r in rows {
        *by_name.entry(technique_of(r)).or_default() += 1;
    }
    let of = by_name.len();
    for (i, (name, n)) in by_name.into_iter().enumerate() {
        technique(os, name, n, i + 1, of);
    }
}

/// For tests, here and in the modules that say things: what a closure said,
/// of the evidence it was given. The sink is one for the process, so the
/// tests that listen take turns, and each hears only its own evidence.
#[cfg(test)]
pub(crate) fn heard(evidence: &str, run: impl FnOnce()) -> Vec<serde_json::Value> {
    use std::sync::Mutex;
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let said: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let into = said.clone();
    set_sink(Some(Arc::new(move |v| into.lock().unwrap_or_else(|e| e.into_inner()).push(v))));
    {
        let _scope = scope(evidence);
        run();
    }
    set_sink(None);
    let all = std::mem::take(&mut *said.lock().unwrap_or_else(|e| e.into_inner()));
    all.into_iter().filter(|v| v["evidence"] == evidence).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_names_its_evidence_and_its_phase() {
        let said = heard("progress-a.E01", || {
            step(Phase::Opening, "a.E01");
            step_of(Phase::Volume, 2, 3, "partition 2");
        });
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[0], serde_json::json!({"event": "step", "phase": "opening", "detail": "a.E01", "evidence": "progress-a.E01"}));
        assert_eq!((said[1]["phase"].as_str(), said[1]["n"].as_u64(), said[1]["of"].as_u64()), (Some("volume"), Some(2), Some(3)));
        assert!(said[1].get("pass").is_none());
    }

    #[test]
    fn a_technique_says_its_rows_and_how_far_the_reading_is() {
        let said = heard("progress-b", || {
            technique("windows", "windows_service", 212, 4, 73);
            let _carved = carved();
            technique("windows", "registry_run_key", 1, 1, 60);
        });
        assert_eq!(said[0], serde_json::json!({"event": "technique", "os": "windows", "technique": "windows_service", "rows": 212, "done": 4, "of": 73, "evidence": "progress-b"}));
        assert_eq!(said[1]["pass"], "carved");
    }

    #[test]
    fn a_carving_says_how_far_it_is_of_its_source() {
        let said = heard("progress-d.E01", || carving("D:/in/progress-d.E01", 512, 4096));
        assert_eq!(said, [serde_json::json!({"event": "carve_progress", "source": "D:/in/progress-d.E01", "done": 512, "of": 4096, "evidence": "progress-d.E01"})]);
    }

    #[test]
    fn the_scope_and_the_pass_end_with_their_values() {
        let said = heard("progress-c", || {
            {
                let _inner = scope("progress-c-inner");
                let _carved = carved();
                step(Phase::Host, "inner");
            }
            step(Phase::Host, "outer");
        });
        // what was said of the inner evidence is not this test's; the outer one is back, and not carved
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0]["detail"], "outer");
        assert!(said[0].get("pass").is_none());
    }

    #[test]
    fn rows_already_read_are_said_by_technique() {
        let rows = ["systemd:service", "cron", "systemd:service", "ssh:authorized_keys", "cron", "cron"];
        let said = heard("progress-d", || techniques_of_rows("linux", &rows, |r| r));
        let got: Vec<(&str, u64, u64, u64)> = said.iter().map(|v| (v["technique"].as_str().unwrap(), v["rows"].as_u64().unwrap(), v["done"].as_u64().unwrap(), v["of"].as_u64().unwrap())).collect();
        assert_eq!(got, vec![("cron", 3, 1, 3), ("ssh:authorized_keys", 1, 2, 3), ("systemd:service", 2, 3, 3)]);
        assert!(said.iter().all(|v| v["os"] == "linux"));
    }

    #[test]
    fn nobody_listening_nothing_said() {
        // (no sink: the calls return at once, and the names of the phases are all different)
        step(Phase::Opening, "x");
        technique("windows", "t", 0, 1, 1);
        let mut names: Vec<&str> = Phase::ALL.iter().map(|p| p.label()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Phase::ALL.len());
        assert!(names.iter().all(|n| n.chars().all(|c| c.is_ascii_lowercase() || c == '_')));
    }
}
