//! What an NTFS volume still says of persistence files that are gone.
//!
//! A scheduled task, a Startup entry or a Group Policy script is a file, and
//! a file that is deleted leaves three things behind: its `$MFT` record until
//! it is used again (with its content, when that fitted in the record or its
//! clusters are still free), its name in the slack of its folder's index, and
//! the records of the change journal (`$UsnJrnl`), the one place that says
//! when it was deleted. Reading them is the evidencefs crate's
//! (`FileSystem::deleted`, `dir_slack`, `changes`). And the log of the file
//! system (`$LogFile`, read by `logfile`), which has the last hours of what
//! was done to names: what is left to say of a file when the change journal
//! is off, was deleted, or has gone past it. This module is faramir's
//! part: of everything the volume gives back, the files under the persistence
//! surface, staged beside the volume's folder with a manifest; and, when the
//! folder is analysed, the rows they become.
//!
//! A deleted file whose content came back is staged as a file and read by the
//! technique that reads such files, then marked as recovered. What came back
//! as a name only is a row of its own that says what is known: the path, the
//! times, where it was found. Every row has its `confidence` and its
//! `recovered_from`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use evidencefs::{EntryKind, FileSystem};
use serde::{Deserialize, Serialize};

use super::deleted::SOURCE_DELETED;
use super::logfile;
use super::techniques::{Persistence, TechniqueId, FORMAT_DATE};
use crate::csv_out::{CONFIDENCE_HIGH, CONFIDENCE_MEDIUM};

/// Suffix of the staging folder that holds what a volume says of files that are gone.
pub const TRACES_SUFFIX: &str = ".traces";
/// The manifest in that folder.
pub const TRACES_FILE: &str = "faramir_traces.json";
/// Largest content taken for one deleted file.
pub const MAX_TRACE_BYTES: u64 = 16 << 20;
/// Traces kept for one volume at most.
pub const MAX_TRACES: usize = 20_000;

/// Where a trace was found.
pub const KIND_MFT: &str = "mft_record";
pub const KIND_SLACK: &str = "i30_slack";
pub const KIND_USN: &str = "usn";
pub const KIND_LOGFILE: &str = "logfile";

/// One thing the volume still says of a persistence file that is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    /// [`KIND_MFT`], [`KIND_SLACK`], [`KIND_USN`] or [`KIND_LOGFILE`].
    pub kind: String,
    /// What it says: `deleted_file`, `name_in_index`, `created`, `deleted`, `renamed_away`.
    pub what: String,
    /// Path on the volume, `/`-separated (`/Windows/System32/Tasks/Updater`).
    pub path: String,
    /// `$MFT` record number of the file.
    pub record: u64,
    /// When: the change, for the journal; the last write, for a record or an index entry.
    pub time: String,
    /// When the file was created, where the trace says it.
    pub created: Option<String>,
    /// When the file was deleted, where the journal says it.
    pub deleted: Option<String>,
    pub size: u64,
    /// The content, relative to the traces folder, when it came back.
    pub staged: Option<String>,
    /// Offset of the record in the change journal; number (LSN) of the record in the log.
    pub offset: u64,
    /// The log does not date what it records: the file went after this
    /// moment and before that one, where the log says them.
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default)]
    pub before: Option<String>,
}

/// The technique a file of the volume belongs to and the access it gives,
/// when its path is under the persistence surface; `None` otherwise. `path`
/// is `/`-separated, as evidencefs gives it.
pub fn surface(path: &str) -> Option<(TechniqueId, &'static str)> {
    let p = path.to_lowercase();
    let under = |dir: &str| p.len() > dir.len() && p.starts_with(dir);
    if under("/windows/system32/tasks/") || under("/windows/syswow64/tasks/") || (under("/windows/tasks/") && p.ends_with(".job")) {
        return Some((TechniqueId::ScheduledTasks, "System"));
    }
    if under("/programdata/microsoft/windows/start menu/programs/startup/") {
        return Some((TechniqueId::StartupPrograms, "System"));
    }
    if under("/windows/system32/grouppolicy/machine/scripts/") || under("/windows/system32/grouppolicy/user/scripts/") {
        return Some((TechniqueId::GpoScripts, "System"));
    }
    if let Some(rest) = p.strip_prefix("/users/") {
        if let Some((_, in_profile)) = rest.split_once('/') {
            let startup = "appdata/roaming/microsoft/windows/start menu/programs/startup/";
            if in_profile.len() > startup.len() && in_profile.starts_with(startup) {
                return Some((TechniqueId::StartupPrograms, "User"));
            }
        }
    }
    None
}

/// The folders whose index is read for names that are gone: the roots of the
/// surface that are on the volume, and every folder under them.
fn surface_dirs(fs: &dyn FileSystem) -> Vec<String> {
    let mut roots: Vec<String> = ["/Windows/System32/Tasks", "/Windows/SysWOW64/Tasks", "/Windows/Tasks", "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp", "/Windows/System32/GroupPolicy/Machine/Scripts", "/Windows/System32/GroupPolicy/User/Scripts"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for user in fs.read_dir("/Users").unwrap_or_default().into_iter().filter(|e| e.kind == EntryKind::Dir && !e.deleted) {
        roots.push(format!("{}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", user.path));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<(String, usize)> = roots.into_iter().map(|r| (r, 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(children) = fs.read_dir(&dir) else { continue };
        if !seen.insert(dir.to_lowercase()) || out.len() >= 4096 {
            continue;
        }
        if depth < 16 {
            stack.extend(children.into_iter().filter(|e| e.kind == EntryKind::Dir && !e.deleted).map(|e| (e.path, depth + 1)));
        }
        out.push(dir);
    }
    out.sort();
    out
}

fn stamp(t: Option<evidencefs::Timestamp>) -> Option<String> {
    let t = t?;
    chrono::DateTime::<chrono::Utc>::from_timestamp(t.secs, t.nanos).map(|d| d.format(FORMAT_DATE).to_string())
}

/// What staging the traces of a volume came to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StageReport {
    /// Deleted files of the surface whose `$MFT` record is still there.
    pub records: usize,
    /// Of those, the ones whose content came back.
    pub with_content: usize,
    /// Names left in the index of a folder.
    pub slack_names: usize,
    /// Rows of the change journal kept.
    pub journal: usize,
    /// Records the change journal holds in all.
    pub journal_records: u64,
    /// Rows of the log of the file system kept, and the records it holds in all.
    pub log: usize,
    pub log_records: u64,
    /// Files the log says are gone that the change journal already said.
    pub log_in_journal: usize,
}

impl StageReport {
    pub fn total(&self) -> usize {
        self.records + self.slack_names + self.journal + self.log
    }
}

/// Collects what the volume `fs` says of persistence files that are gone and
/// stages it in `target` (the content that came back, and the manifest).
/// Nothing is written when nothing was found.
pub fn stage(fs: &dyn FileSystem, target: &Path) -> StageReport {
    let mut report = StageReport::default();
    let mut traces: Vec<Trace> = Vec::new();

    // 1. the records of the $MFT that are no longer in use
    let mut have_record: HashSet<(u64, String)> = HashSet::new();
    if fs.supports_deleted() {
        for e in fs.deleted(None).unwrap_or_default() {
            let Some((id, original)) = evidencefs::fs::parse_deleted(&e.path) else { continue };
            if e.kind != EntryKind::File || surface(&original).is_none() || traces.len() >= MAX_TRACES {
                continue;
            }
            let mut staged = None;
            if e.recoverable && e.size > 0 && e.size <= MAX_TRACE_BYTES {
                if let Some(rel) = crate::ingest::safe_relative(&original) {
                    let rel = Path::new(&id).join(rel);
                    let dest = target.join(&rel);
                    if let Some(parent) = dest.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if evidencefs::extract_file(fs, &e.path, None, &dest, true, None).is_ok() {
                        staged = Some(rel.to_string_lossy().replace('\\', "/"));
                        report.with_content += 1;
                    }
                }
            }
            report.records += 1;
            have_record.insert((e.id, original.to_lowercase()));
            traces.push(Trace {
                kind: KIND_MFT.into(),
                what: "deleted_file".into(),
                path: original,
                record: e.id,
                time: stamp(e.times.modified).unwrap_or_default(),
                created: stamp(e.times.created),
                deleted: None,
                size: e.size,
                staged,
                offset: 0,
                after: None,
                before: None,
            });
        }
    }

    // 2. the names the index of each folder still holds
    let dirs = surface_dirs(fs);
    for dir in &dirs {
        for e in fs.dir_slack(dir).unwrap_or_default() {
            if e.kind != EntryKind::File || surface(&e.path).is_none() || have_record.contains(&(e.id, e.path.to_lowercase())) || traces.len() >= MAX_TRACES {
                continue;
            }
            report.slack_names += 1;
            traces.push(Trace {
                kind: KIND_SLACK.into(),
                what: "name_in_index".into(),
                path: e.path,
                record: e.id,
                time: stamp(e.times.modified).unwrap_or_default(),
                created: stamp(e.times.created),
                deleted: None,
                size: e.size,
                staged: None,
                offset: 0,
                after: None,
                before: None,
            });
        }
    }

    // 3. the change journal: when each file of the surface came and went
    let mut journal_said: HashSet<(u64, String)> = HashSet::new();
    if fs.supports_changes() {
        struct Life {
            path: String,
            record: u64,
            born: Option<(String, u64)>,
            gone: Option<(String, u64, &'static str)>,
        }
        // one life per file: its record, the sequence it had and its name
        let mut lives: HashMap<(u64, u16, String), Life> = HashMap::new();
        let mut order: Vec<(u64, u16, String)> = Vec::new();
        let stats = fs.changes(
            &mut |c| {
                if c.is_dir || !c.path_complete || !(c.created() || c.deleted() || c.renamed_from()) || surface(&c.path).is_none() {
                    return;
                }
                let key = (c.id, c.sequence, c.path.to_lowercase());
                let Some(time) = stamp(c.time) else { return };
                let life = lives.entry(key.clone()).or_insert_with(|| {
                    order.push(key);
                    Life { path: c.path.clone(), record: c.id, born: None, gone: None }
                });
                if c.created() && life.born.is_none() {
                    life.born = Some((time.clone(), c.offset));
                }
                if c.deleted() {
                    life.gone = Some((time, c.offset, "deleted"));
                } else if c.renamed_from() {
                    life.gone = Some((time, c.offset, "renamed_away"));
                }
            },
            None,
        );
        report.journal_records = stats.map(|s| s.records).unwrap_or(0);
        for key in order {
            let life = &lives[&key];
            // a file that is still there under that name is what the live volume shows
            let Some((gone_at, gone_offset, how)) = life.gone.clone() else { continue };
            if how == "renamed_away" && fs.exists(&life.path) {
                continue;
            }
            if traces.len() + 2 > MAX_TRACES {
                break;
            }
            let born_at = life.born.as_ref().map(|(t, _)| t.clone());
            journal_said.insert((life.record, life.path.to_lowercase()));
            if let Some((time, offset)) = &life.born {
                report.journal += 1;
                traces.push(Trace { kind: KIND_USN.into(), what: "created".into(), path: life.path.clone(), record: life.record, time: time.clone(), created: born_at.clone(), deleted: Some(gone_at.clone()), size: 0, staged: None, offset: *offset, after: None, before: None });
            }
            report.journal += 1;
            traces.push(Trace { kind: KIND_USN.into(), what: how.into(), path: life.path.clone(), record: life.record, time: gone_at.clone(), created: born_at, deleted: Some(gone_at), size: 0, staged: None, offset: gone_offset, after: None, before: None });
        }
    }

    // 4. the log of the file system: the names it saw taken away, where the change
    // journal has not said it
    if let Some(read) = fs.read("/$LogFile", None, logfile::MAX_LOG_BYTES).ok().and_then(logfile::read) {
        report.log_records = read.records;
        let live: HashMap<u64, &String> = dirs.iter().filter_map(|d| fs.metadata(d).ok().filter(|m| m.id != 0).map(|m| (m.id, d))).collect();
        let lives = logfile::lives(&read);
        for life in &lives.lives {
            let (Some((lsn, how)), false) = (life.gone, life.name.is_dir) else { continue };
            let Some(folder) = lives.path_of(life.name.parent, &|record| live.get(&record).map(|d| d.to_string())) else { continue };
            let path = format!("{folder}/{}", life.name.name);
            if surface(&path).is_none() {
                continue;
            }
            if journal_said.contains(&(life.name.record, path.to_lowercase())) {
                report.log_in_journal += 1;
                continue;
            }
            if (how == logfile::How::Renamed && fs.exists(&path)) || traces.len() + 2 > MAX_TRACES {
                continue;
            }
            let moment = |t: u64| Some(super::hives::filetime_to_string(t)).filter(|s| !s.is_empty());
            let (after, before) = (life.after.and_then(moment), life.before.and_then(moment));
            let created = moment(life.name.created);
            let written = moment(life.name.modified).unwrap_or_default();
            if life.born.is_some() {
                report.log += 1;
                traces.push(Trace { kind: KIND_LOGFILE.into(), what: "created".into(), path: path.clone(), record: life.name.record, time: created.clone().unwrap_or_default(), created: created.clone(), deleted: None, size: life.name.size, staged: None, offset: lsn, after: after.clone(), before: before.clone() });
            }
            report.log += 1;
            // the row is put where the log last dates something before the file went
            let time = after.clone().or_else(|| before.clone()).unwrap_or_else(|| written.clone());
            let what = if how == logfile::How::Deleted { "deleted" } else { "renamed_away" };
            traces.push(Trace { kind: KIND_LOGFILE.into(), what: what.into(), path, record: life.name.record, time, created, deleted: Some(written), size: life.name.size, staged: None, offset: lsn, after, before });
        }
    }
    // the files the persistence folders have now: what a record found elsewhere on the
    // disk is compared with (`carve::mft`)
    let mut surface_files = crate::carve::mft::SurfaceFiles::default();
    for dir in &dirs {
        surface_files.files.extend(fs.read_dir(dir).unwrap_or_default().into_iter().filter(|e| e.kind == EntryKind::File && !e.deleted).map(|e| (e.id, e.path, stamp(e.times.modified).unwrap_or_default())));
    }
    if !surface_files.files.is_empty() {
        let _ = std::fs::create_dir_all(target);
        if let Ok(json) = serde_json::to_string(&surface_files) {
            let _ = std::fs::write(target.join(crate::carve::mft::SURFACE_FILE), json);
        }
    }
    let _ = evidencefs::diag::drain();

    if traces.is_empty() {
        return report;
    }
    let _ = std::fs::create_dir_all(target);
    match serde_json::to_string_pretty(&traces) {
        Ok(json) => {
            if let Err(e) = std::fs::write(target.join(TRACES_FILE), json) {
                super::diag::record(crate::errors::FaramirError::StagingDirFailed(format!("{}: {e}", target.display())));
            }
        }
        Err(e) => {
            super::diag::record(crate::errors::FaramirError::StagingDirFailed(format!("{}: {e}", target.display())));
        }
    }
    report
}

/// The traces folders directly under `source`, each with its manifest.
fn manifests(source: &Path) -> Vec<(PathBuf, Vec<Trace>)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(source) else { return out };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir() && p.file_name().is_some_and(|n| n.to_string_lossy().ends_with(TRACES_SUFFIX))).collect();
    dirs.sort();
    for dir in dirs {
        let Ok(text) = std::fs::read_to_string(dir.join(TRACES_FILE)) else { continue };
        if let Ok(traces) = serde_json::from_str::<Vec<Trace>>(&text) {
            out.push((dir, traces));
        }
    }
    out
}

/// Does `source` hold what a volume says of persistence files that are gone?
/// A volume can say it with no hive on it.
pub fn any(source: &Path) -> bool {
    manifests(source).iter().any(|(_, traces)| !traces.is_empty())
}

/// The traces folder a staged file is in, with the record number its path
/// starts with: `…/partition_0.traces/1234/Windows/System32/Tasks/X`.
fn staged_record(origin: &str) -> Option<(PathBuf, u64)> {
    let mut prefix = PathBuf::new();
    let mut comps = Path::new(origin).components();
    while let Some(c) = comps.next() {
        prefix.push(c.as_os_str());
        if c.as_os_str().to_string_lossy().ends_with(TRACES_SUFFIX) {
            let record = comps.next()?.as_os_str().to_string_lossy().parse().ok()?;
            return Some((prefix, record));
        }
    }
    None
}

/// When the log says a file went: between the creations it has before and after.
fn log_span(t: &Trace) -> String {
    match (t.after.as_deref(), t.before.as_deref()) {
        (Some(a), Some(b)) if a == b => format!("at {a}"),
        (Some(a), Some(b)) => format!("between {a} and {b}"),
        (Some(a), None) => format!("after {a}"),
        (None, Some(b)) => format!("before {b}"),
        (None, None) => "at a time the log does not say".to_string(),
    }
}

/// The path of the volume as Windows writes it.
fn windows_path(path: &str) -> String {
    path.replace('/', "\\")
}

/// Marks the findings read from a deleted file whose content came back: they
/// are no longer on the live system, and where they came from is the `$MFT`
/// record of the file.
pub fn tag_recovered(findings: &mut [Persistence]) {
    for p in findings.iter_mut() {
        let origin = if p.origin.is_empty() { p.path.clone() } else { p.origin.clone() };
        let Some((_, record)) = staged_record(&origin) else { continue };
        p.source = SOURCE_DELETED.to_string();
        // the record and the content are both there
        p.confidence = CONFIDENCE_HIGH.to_string();
        p.recovered_from = format!("{KIND_MFT}:{record}");
    }
}

/// The rows of what came back as a name only: a deleted file whose content is
/// gone, a name left in an index, what the change journal says of a file.
pub fn rows(source: &Path) -> Vec<Persistence> {
    let mut out = Vec::new();
    for (dir, traces) in manifests(source) {
        let origin = dir.join(TRACES_FILE).to_string_lossy().to_string();
        for t in &traces {
            let Some((id, access)) = surface(&t.path) else { continue };
            let technique = match id {
                TechniqueId::ScheduledTasks => "Scheduled Task (XML)",
                other => other.label(),
            };
            let (path, confidence, place) = match (t.kind.as_str(), t.what.as_str()) {
                // (a file whose content came back is read by its technique)
                (KIND_MFT, _) if t.staged.is_some() => continue,
                (KIND_MFT, _) => (format!("deleted file, $MFT record {}, {} bytes, content not recoverable", t.record, t.size), CONFIDENCE_MEDIUM, format!("{KIND_MFT}:{}", t.record)),
                (KIND_SLACK, _) => (format!("deleted file, name left in the index of its folder, {} bytes", t.size), CONFIDENCE_MEDIUM, format!("{KIND_SLACK}:{}", t.record)),
                (KIND_USN, "created") => (format!("file created, change journal; deleted {}", t.deleted.as_deref().unwrap_or("?")), CONFIDENCE_HIGH, format!("{KIND_USN}:{:#x}", t.offset)),
                (KIND_USN, "deleted") => (
                    match &t.created {
                        Some(c) => format!("file deleted, change journal; created {c}"),
                        None => "file deleted, change journal; created before the journal starts".to_string(),
                    },
                    CONFIDENCE_HIGH,
                    format!("{KIND_USN}:{:#x}", t.offset),
                ),
                (KIND_USN, _) => ("file renamed or moved away, change journal".to_string(), CONFIDENCE_HIGH, format!("{KIND_USN}:{:#x}", t.offset)),
                (KIND_LOGFILE, "created") => (format!("file created, $LogFile; deleted {}", log_span(t)), CONFIDENCE_HIGH, format!("{KIND_LOGFILE}:{:#x}", t.offset)),
                (KIND_LOGFILE, "deleted") => (
                    format!("file deleted, $LogFile, {}; created {}, last written {}, {} bytes", log_span(t), t.created.as_deref().unwrap_or("?"), t.deleted.as_deref().unwrap_or("?"), t.size),
                    CONFIDENCE_HIGH,
                    format!("{KIND_LOGFILE}:{:#x}", t.offset),
                ),
                (KIND_LOGFILE, _) => (format!("file renamed or moved away, $LogFile, {}", log_span(t)), CONFIDENCE_HIGH, format!("{KIND_LOGFILE}:{:#x}", t.offset)),
                _ => continue,
            };
            out!("\t[file trace] {} ({})", t.path, path);
            out.push(Persistence {
                timestamp: t.time.clone(),
                technique: technique.to_string(),
                path,
                value: windows_path(&t.path),
                access_gained: access.to_string(),
                source: SOURCE_DELETED.to_string(),
                origin: origin.clone(),
                confidence: confidence.to_string(),
                recovered_from: place,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_surface_is_the_folders_persistence_files_live_in() {
        let of = |p: &str| surface(p);
        assert_eq!(of("/Windows/System32/Tasks/Updater"), Some((TechniqueId::ScheduledTasks, "System")));
        assert_eq!(of("/WINDOWS/system32/tasks/Microsoft/Windows/X/Y"), Some((TechniqueId::ScheduledTasks, "System")));
        assert_eq!(of("/Windows/Tasks/at1.job"), Some((TechniqueId::ScheduledTasks, "System")));
        assert_eq!(of("/Windows/Tasks/SchedLgU.txt"), None, "only the jobs of the old scheduler");
        assert_eq!(of("/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/x.lnk"), Some((TechniqueId::StartupPrograms, "System")));
        assert_eq!(of("/Users/ana/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.bat"), Some((TechniqueId::StartupPrograms, "User")));
        assert_eq!(of("/Windows/System32/GroupPolicy/Machine/Scripts/Startup/a.ps1"), Some((TechniqueId::GpoScripts, "System")));
        // the folder itself is not a file of it, and what is elsewhere is not the surface
        assert_eq!(of("/Windows/System32/Tasks/"), None);
        assert_eq!(of("/Windows/System32/Tasks"), None);
        assert_eq!(of("/Users/ana/Documents/Startup/x.bat"), None);
        assert_eq!(of("/Users/Startup/x.bat"), None);
        assert_eq!(of("/Windows/System32/cmd.exe"), None);
        assert_eq!(of("/$OrphanFiles/Updater"), None, "a file of no known folder is of no technique");
    }

    #[test]
    fn a_staged_file_names_its_record() {
        let p = Path::new("out").join("img").join("partition_0.traces").join("1234").join("Windows").join("System32").join("Tasks").join("X");
        let (dir, record) = staged_record(&p.to_string_lossy()).unwrap();
        assert_eq!(record, 1234);
        assert!(dir.ends_with("partition_0.traces"));
        assert!(staged_record(&Path::new("out").join("partition_0").join("Tasks").join("X").to_string_lossy()).is_none());
        assert!(staged_record(&Path::new("partition_0.traces").join("faramir_traces.json").to_string_lossy()).is_none(), "the manifest is not a staged file");
    }

    fn trace(kind: &str, what: &str, path: &str) -> Trace {
        Trace { kind: kind.into(), what: what.into(), path: path.into(), record: 77, time: "2026-11-10 08:33:31.000".into(), created: Some("2026-11-10 08:33:16.000".into()), deleted: Some("2026-11-10 08:33:31.000".into()), size: 3400, staged: None, offset: 0x25ab3c0, after: None, before: None }
    }

    #[test]
    fn a_manifest_becomes_rows_that_say_what_is_known() {
        let root = std::env::temp_dir().join(format!("faramir-traces-{}", std::process::id()));
        let dir = root.join(format!("partition_0{TRACES_SUFFIX}"));
        std::fs::create_dir_all(&dir).unwrap();
        let task = "/Windows/System32/Tasks/Evil Task";
        let mut with_content = trace(KIND_MFT, "deleted_file", task);
        with_content.staged = Some("77/Windows/System32/Tasks/Evil Task".into());
        let mut no_birth = trace(KIND_USN, "deleted", "/Users/ana/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run.bat");
        no_birth.created = None;
        let traces = vec![
            trace(KIND_USN, "created", task),
            trace(KIND_USN, "deleted", task),
            trace(KIND_USN, "renamed_away", task),
            trace(KIND_MFT, "deleted_file", task),
            with_content,
            trace(KIND_SLACK, "name_in_index", task),
            no_birth,
            trace(KIND_USN, "deleted", "/Windows/System32/cmd.exe"),
            trace("other", "x", task),
        ];
        std::fs::write(dir.join(TRACES_FILE), serde_json::to_string(&traces).unwrap()).unwrap();
        let rows = rows(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(rows.len(), 6, "a file with its content is its technique's, and what is not the surface or not a kind is left out");
        assert!(rows.iter().all(|r| r.source == SOURCE_DELETED && r.origin.ends_with(TRACES_FILE) && !r.confidence.is_empty() && !r.recovered_from.is_empty()));
        assert!(rows[..5].iter().all(|r| r.value == "\\Windows\\System32\\Tasks\\Evil Task" && r.technique == "Scheduled Task (XML)" && r.access_gained == "System"));
        assert_eq!(rows[0].path, "file created, change journal; deleted 2026-11-10 08:33:31.000");
        assert_eq!(rows[1].path, "file deleted, change journal; created 2026-11-10 08:33:16.000");
        assert_eq!((rows[1].confidence.as_str(), rows[1].recovered_from.as_str()), ("high", "usn:0x25ab3c0"));
        assert_eq!(rows[2].path, "file renamed or moved away, change journal");
        assert_eq!((rows[3].path.as_str(), rows[3].confidence.as_str(), rows[3].recovered_from.as_str()), ("deleted file, $MFT record 77, 3400 bytes, content not recoverable", "medium", "mft_record:77"));
        assert_eq!((rows[4].confidence.as_str(), rows[4].recovered_from.as_str()), ("medium", "i30_slack:77"));
        assert!(rows[4].path.starts_with("deleted file, name left in the index"));
        assert_eq!((rows[5].technique.as_str(), rows[5].access_gained.as_str()), (TechniqueId::StartupPrograms.label(), "User"));
        assert_eq!(rows[5].path, "file deleted, change journal; created before the journal starts");
    }

    /// A volume that is its folders, its files, its log and its change journal.
    #[derive(Default)]
    struct Volume {
        dirs: Vec<(&'static str, u64)>,
        files: Vec<&'static str>,
        log: Vec<u8>,
        journal: Vec<evidencefs::Change>,
    }

    impl FileSystem for Volume {
        fn kind(&self) -> evidencefs::FsKind {
            evidencefs::FsKind::Ntfs
        }

        fn metadata(&self, path: &str) -> evidencefs::Result<evidencefs::Entry> {
            if let Some((dir, id)) = self.dirs.iter().find(|(d, _)| d.eq_ignore_ascii_case(path)) {
                let mut e = evidencefs::Entry::new(dir, EntryKind::Dir);
                e.id = *id;
                return Ok(e);
            }
            if path == "/$LogFile" || self.files.iter().any(|f| f.eq_ignore_ascii_case(path)) {
                let mut e = evidencefs::Entry::new(path, EntryKind::File);
                e.size = if path == "/$LogFile" { self.log.len() as u64 } else { 1 };
                return Ok(e);
            }
            Err(evidencefs::Error::new(evidencefs::fs::code::FS_NOT_FOUND, path))
        }

        fn read_dir(&self, path: &str) -> evidencefs::Result<Vec<evidencefs::Entry>> {
            self.metadata(path)?;
            let inside = |p: &str| p.rsplit_once('/').is_some_and(|(dir, _)| dir.eq_ignore_ascii_case(path));
            Ok(self.dirs.iter().map(|(d, _)| *d).chain(self.files.iter().copied()).filter(|p| inside(p)).filter_map(|p| self.metadata(p).ok()).collect())
        }

        fn copy_to(&self, path: &str, _stream: Option<&str>, sink: evidencefs::fs::Sink<'_>, _progress: Option<evidencefs::fs::Progress<'_>>) -> evidencefs::Result<u64> {
            let bytes: &[u8] = if path == "/$LogFile" { &self.log } else { b"x" };
            sink.write_all(bytes).map_err(|e| evidencefs::Error::new(evidencefs::fs::code::FS_NOT_FOUND, e.to_string()))?;
            Ok(bytes.len() as u64)
        }

        fn supports_changes(&self) -> bool {
            !self.journal.is_empty()
        }

        fn changes(&self, visit: &mut dyn FnMut(evidencefs::Change), _progress: Option<evidencefs::fs::Progress<'_>>) -> evidencefs::Result<evidencefs::ChangeStats> {
            self.journal.iter().cloned().for_each(visit);
            Ok(evidencefs::ChangeStats { records: self.journal.len() as u64, ..Default::default() })
        }
    }

    /// 2026-11-10 08:00:00 UTC, and seconds after it.
    fn t(seconds: u64) -> u64 {
        134_387_712_000_000_000 + seconds * 10_000_000
    }

    #[test]
    fn the_log_of_the_volume_gives_the_files_of_the_surface_that_are_gone() {
        const TASKS: (u64, u16) = (900, 2);
        const STARTUP: (u64, u16) = (910, 1);
        const OTHER: (u64, u16) = (920, 1);
        let mut log = logfile::testing::Log::new(2);
        // a task created and deleted, in a folder that was deleted with it
        log.create((4100, 1), TASKS, "Vendor", true, t(5));
        log.create((4001, 3), (4100, 1), "Updater", false, t(10));
        log.create((4002, 1), OTHER, "notes.txt", false, t(20));
        log.remove_name((4001, 3), (4100, 1), "Updater", false, t(10), t(12), 3400);
        log.free(4001);
        log.remove_name((4100, 1), TASKS, "Vendor", true, t(5), t(5), 0);
        log.free(4100);
        // a file that is no persistence, and one in a folder nothing places
        log.remove_name((4002, 1), OTHER, "notes.txt", false, t(20), t(20), 9);
        log.free(4002);
        log.remove_name((4003, 1), (7777, 1), "lost.bat", false, t(1), t(1), 9);
        log.free(4003);
        log.create((4004, 1), TASKS, "Kept", false, t(30));
        // Startup scripts from before the log starts: one renamed, one moved to another folder,
        // and one moved whose name the folder has again
        log.remove_name((4005, 1), STARTUP, "run.bat", false, t(0), t(1), 40);
        log.add_name((4005, 1), STARTUP, "run2.bat", t(0));
        log.remove_name((4006, 1), STARTUP, "was.bat", false, t(0), t(2), 41);
        log.add_name((4006, 1), OTHER, "was.bat", t(0));
        log.remove_name((4008, 1), STARTUP, "back.bat", false, t(0), t(2), 42);
        log.add_name((4008, 1), OTHER, "back.bat", t(0));
        // a task the volume has again under the same name: the one that was deleted is said all the same
        log.remove_name((4007, 1), TASKS, "Again", false, t(0), t(3), 500);
        log.free(4007);
        let volume = Volume {
            dirs: vec![
                ("/Windows", 100),
                ("/Windows/System32", 101),
                ("/Windows/System32/Tasks", TASKS.0),
                ("/ProgramData", 102),
                ("/ProgramData/Microsoft", 103),
                ("/ProgramData/Microsoft/Windows", 104),
                ("/ProgramData/Microsoft/Windows/Start Menu", 105),
                ("/ProgramData/Microsoft/Windows/Start Menu/Programs", 106),
                ("/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp", STARTUP.0),
                ("/other", OTHER.0),
            ],
            files: vec![
                "/Windows/System32/Tasks/Kept",
                "/Windows/System32/Tasks/Again",
                "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/run2.bat",
                "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/back.bat",
            ],
            log: log.finish(),
            journal: Vec::new(),
        };
        let root = std::env::temp_dir().join(format!("faramir-logtraces-{}", std::process::id()));
        let report = stage(&volume, &root.join(format!("partition_0{TRACES_SUFFIX}")));
        assert_eq!((report.log, report.log_records, report.log_in_journal, report.journal, report.records), (5, 24, 0, 0, 0));
        assert_eq!(report.total(), 5);
        let rows = rows(&root);
        let _ = std::fs::remove_dir_all(&root);
        let said: Vec<(&str, &str, &str)> = rows.iter().map(|r| (r.timestamp.as_str(), r.value.as_str(), r.path.as_str())).collect();
        assert_eq!(
            said,
            [
                ("2026-11-10 08:00:10.000", "\\Windows\\System32\\Tasks\\Vendor\\Updater", "file created, $LogFile; deleted between 2026-11-10 08:00:20.000 and 2026-11-10 08:00:30.000"),
                ("2026-11-10 08:00:20.000", "\\Windows\\System32\\Tasks\\Vendor\\Updater", "file deleted, $LogFile, between 2026-11-10 08:00:20.000 and 2026-11-10 08:00:30.000; created 2026-11-10 08:00:10.000, last written 2026-11-10 08:00:12.000, 3400 bytes"),
                ("2026-11-10 08:00:30.000", "\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\run.bat", "file renamed or moved away, $LogFile, after 2026-11-10 08:00:30.000"),
                ("2026-11-10 08:00:30.000", "\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\was.bat", "file renamed or moved away, $LogFile, after 2026-11-10 08:00:30.000"),
                ("2026-11-10 08:00:30.000", "\\Windows\\System32\\Tasks\\Again", "file deleted, $LogFile, after 2026-11-10 08:00:30.000; created 2026-11-10 08:00:00.000, last written 2026-11-10 08:00:03.000, 500 bytes"),
            ]
        );
        assert!(rows.iter().all(|r| r.source == SOURCE_DELETED && r.confidence == "high" && r.recovered_from.starts_with("logfile:0x") && r.origin.ends_with(TRACES_FILE)));
        assert_eq!((rows[0].technique.as_str(), rows[2].technique.as_str()), ("Scheduled Task (XML)", TechniqueId::StartupPrograms.label()));
    }

    #[test]
    fn a_volume_with_no_log_or_with_bytes_that_are_none_gives_nothing() {
        let root = std::env::temp_dir().join(format!("faramir-nolog-{}", std::process::id()));
        for log in [Vec::new(), vec![0xff; 0x8000]] {
            let volume = Volume { dirs: vec![("/Windows", 100), ("/Windows/System32", 101), ("/Windows/System32/Tasks", 900)], log, ..Default::default() };
            let report = stage(&volume, &root.join(format!("partition_0{TRACES_SUFFIX}")));
            assert_eq!((report.log, report.log_records, report.total()), (0, 0, 0));
        }
        assert!(!root.exists(), "nothing found, nothing written");
    }

    #[test]
    fn what_the_change_journal_says_is_not_said_again_from_the_log() {
        const TASKS: (u64, u16) = (900, 2);
        let mut log = logfile::testing::Log::new(2);
        for (record, name) in [(4001, "In both"), (4002, "Log only")] {
            log.create((record, 1), TASKS, name, false, t(10));
            log.remove_name((record, 1), TASKS, name, false, t(10), t(12), 3400);
            log.free(record);
        }
        let change = |reason: u32, seconds: i64, offset: u64| evidencefs::Change {
            time: Some(evidencefs::Timestamp { secs: 1_794_297_600 + seconds, nanos: 0 }),
            path: "/Windows/System32/Tasks/In both".into(),
            name: "In both".into(),
            path_complete: true,
            id: 4001,
            sequence: 1,
            parent: TASKS.0,
            is_dir: false,
            reason,
            offset,
        };
        let volume = Volume {
            dirs: vec![("/Windows", 100), ("/Windows/System32", 101), ("/Windows/System32/Tasks", TASKS.0)],
            log: log.finish(),
            journal: vec![change(evidencefs::fs::change_reason::FILE_CREATE, 10, 0x100), change(evidencefs::fs::change_reason::FILE_DELETE, 15, 0x200)],
            ..Default::default()
        };
        let root = std::env::temp_dir().join(format!("faramir-logjournal-{}", std::process::id()));
        let report = stage(&volume, &root.join(format!("partition_0{TRACES_SUFFIX}")));
        assert_eq!((report.journal, report.log, report.log_in_journal), (2, 2, 1));
        let rows = rows(&root);
        let _ = std::fs::remove_dir_all(&root);
        let said: Vec<(&str, &str)> = rows.iter().map(|r| (r.value.rsplit('\\').next().unwrap(), r.recovered_from.split(':').next().unwrap())).collect();
        assert_eq!(said, [("In both", "usn"), ("In both", "usn"), ("Log only", "logfile"), ("Log only", "logfile")]);
        // the journal has the moment, the log the two it was between
        assert_eq!(rows[1].timestamp, "2026-11-10 08:00:15.000");
        assert!(rows[3].path.starts_with("file deleted, $LogFile, after 2026-11-10 08:00:10.000;"), "{}", rows[3].path);
    }

    #[test]
    fn a_row_of_the_log_says_what_the_log_dates() {
        let span = |after: Option<&str>, before: Option<&str>| {
            let mut tr = trace(KIND_LOGFILE, "deleted", "/Windows/System32/Tasks/X");
            (tr.after, tr.before) = (after.map(String::from), before.map(String::from));
            log_span(&tr)
        };
        assert_eq!(span(Some("A"), Some("B")), "between A and B");
        assert_eq!(span(Some("A"), Some("A")), "at A");
        assert_eq!(span(Some("A"), None), "after A");
        assert_eq!(span(None, Some("B")), "before B");
        assert_eq!(span(None, None), "at a time the log does not say");
        // a manifest written before the log was read has no such fields
        let old = r#"[{"kind":"usn","what":"deleted","path":"/Windows/System32/Tasks/X","record":7,"time":"2026-11-10 08:33:31.000","created":null,"deleted":"2026-11-10 08:33:31.000","size":0,"staged":null,"offset":16}]"#;
        let read: Vec<Trace> = serde_json::from_str(old).unwrap();
        assert_eq!((read[0].after.as_deref(), read[0].before.as_deref()), (None, None));
    }

    #[test]
    fn a_finding_read_from_a_recovered_file_is_marked() {
        let staged = Path::new("out").join("partition_1.traces").join("4321").join("Windows").join("System32").join("Tasks").join("X");
        let mut findings = vec![
            Persistence { origin: staged.to_string_lossy().to_string(), value: "cmd.exe /c x".into(), ..Default::default() },
            Persistence { origin: Path::new("out").join("partition_1").join("System32_Tasks").join("Y").to_string_lossy().to_string(), ..Default::default() },
            Persistence { path: staged.to_string_lossy().to_string(), ..Default::default() },
        ];
        tag_recovered(&mut findings);
        assert_eq!((findings[0].source.as_str(), findings[0].confidence.as_str(), findings[0].recovered_from.as_str()), ("deleted", "high", "mft_record:4321"));
        assert!(findings[1].source.is_empty() && findings[1].confidence.is_empty() && findings[1].recovered_from.is_empty(), "a live file is left as it is");
        assert_eq!(findings[2].recovered_from, "mft_record:4321", "a finding stamped with no origin is known by its path");
    }

    #[test]
    fn nothing_staged_gives_no_rows() {
        let root = std::env::temp_dir().join(format!("faramir-notraces-{}", std::process::id()));
        std::fs::create_dir_all(root.join("partition_0")).unwrap();
        assert!(rows(&root).is_empty());
        // a manifest that is not one is passed over
        let dir = root.join(format!("partition_0{TRACES_SUFFIX}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(TRACES_FILE), b"not json").unwrap();
        assert!(rows(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
        assert!(rows(Path::new("no/such/folder")).is_empty());
    }
}
