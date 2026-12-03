//! What an NTFS volume still says of persistence files that are gone.
//!
//! A scheduled task, a Startup entry or a Group Policy script is a file, and
//! a file that is deleted leaves three things behind: its `$MFT` record until
//! it is used again (with its content, when that fitted in the record or its
//! clusters are still free), its name in the slack of its folder's index, and
//! the records of the change journal (`$UsnJrnl`), the one place that says
//! when it was deleted. Reading them is the evidencefs crate's
//! (`FileSystem::deleted`, `dir_slack`, `changes`). This module is faramir's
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

/// One thing the volume still says of a persistence file that is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    /// [`KIND_MFT`], [`KIND_SLACK`] or [`KIND_USN`].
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
    /// Offset of the record in the change journal.
    pub offset: u64,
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
}

impl StageReport {
    pub fn total(&self) -> usize {
        self.records + self.slack_names + self.journal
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
            });
        }
    }

    // 2. the names the index of each folder still holds
    for dir in surface_dirs(fs) {
        for e in fs.dir_slack(&dir).unwrap_or_default() {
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
            });
        }
    }

    // 3. the change journal: when each file of the surface came and went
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
            if let Some((time, offset)) = &life.born {
                report.journal += 1;
                traces.push(Trace { kind: KIND_USN.into(), what: "created".into(), path: life.path.clone(), record: life.record, time: time.clone(), created: born_at.clone(), deleted: Some(gone_at.clone()), size: 0, staged: None, offset: *offset });
            }
            report.journal += 1;
            traces.push(Trace { kind: KIND_USN.into(), what: how.into(), path: life.path.clone(), record: life.record, time: gone_at.clone(), created: born_at, deleted: Some(gone_at), size: 0, staged: None, offset: gone_offset });
        }
    }
    // the files the persistence folders have now: what a record found elsewhere on the
    // disk is compared with (`carve::mft`)
    let mut surface_files = crate::carve::mft::SurfaceFiles::default();
    for dir in surface_dirs(fs) {
        surface_files.files.extend(fs.read_dir(&dir).unwrap_or_default().into_iter().filter(|e| e.kind == EntryKind::File && !e.deleted).map(|e| (e.id, e.path, stamp(e.times.modified).unwrap_or_default())));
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
        Trace { kind: kind.into(), what: what.into(), path: path.into(), record: 77, time: "2026-11-10 08:33:31.000".into(), created: Some("2026-11-10 08:33:16.000".into()), deleted: Some("2026-11-10 08:33:31.000".into()), size: 3400, staged: None, offset: 0x25ab3c0 }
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
