//! What the event logs that are still there say was installed and is not
//! there any more.
//!
//! Windows writes an event when a service is installed, when a task is
//! created, updated or deleted and when a WMI consumer is bound to a filter
//! (`eventlog` has the table). The service or the task can be removed
//! afterwards: the event stays in its log until the log goes round or is
//! cleared. So the logs of the evidence are read for those events, and every
//! one that speaks of a service or a task the system no longer has becomes a
//! row at the time of the event, with what was installed. An event about a
//! service or a task that is there is not a row: the technique that reads the
//! registry or the task file already gives it.
//!
//! Only five logs can hold those events ([`LOG_FILES`]), and in them only the
//! chunks with one of the texts those events have are read at all. A disk
//! image has those chunks, and no other, copied out of its logs when it is
//! unpacked ([`ChunkFilter`]); a folder of evidence has the log files as they
//! were collected. Either way the chunks are read by the program started
//! again as a reader (`eventlog::read_isolated`): a log of a machine that was
//! switched off without warning is not always what it claims.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use walkdir::WalkDir;

use super::diag;
use super::eventlog::{self, LogEvent, CHUNK};
use super::techniques::{Persistence, TechniqueId};
use crate::csv_out::CONFIDENCE_HIGH;
use crate::errors::FaramirError;

/// `source` of a row read from a log that is still there.
pub const SOURCE_LOGGED: &str = "eventlog";
/// What `recovered_from` starts with for such a row; the id of the record follows.
pub const RECOVERED_PREFIX: &str = "eventlog:";
/// The logs the events are written to.
pub const LOG_FILES: &[&str] = &[
    "System.evtx",
    "Security.evtx",
    "Microsoft-Windows-TaskScheduler%4Operational.evtx",
    "Microsoft-Windows-WMI-Activity%4Operational.evtx",
    "Microsoft-Windows-Sysmon%4Operational.evtx",
];
/// Where the logs of a volume of a disk image are staged, under the folder of the volume.
pub const STAGED_LOGS: &[&str] = &["winevt", "Logs"];
/// Chunks read in one run (64 KiB each: 512 MiB).
pub const MAX_CHUNKS: usize = 8192;
/// Time the reader may take on one chunk.
pub const PER_CHUNK: Duration = Duration::from_secs(20);

/// The header of a log file, before its first chunk.
const FILE_HEADER: usize = 4096;
/// Folders of a Windows volume no log is under, and that hold most of its files:
/// they are not walked when the evidence is a whole volume.
const NOT_WALKED: &[&str] = &["WinSxS", "servicing", "assembly", "Installer", "DriverStore", "Program Files", "Program Files (x86)", "ProgramData", "Users", "$Recycle.Bin", "System Volume Information"];

/// Is this the file name of one of the logs?
pub fn is_wanted_log(name: &str) -> bool {
    LOG_FILES.iter().any(|w| w.eq_ignore_ascii_case(name))
}

/// A log file as it is streamed: its header goes through, and of its chunks only
/// the ones that can hold one of the events. What comes out is read as a log file
/// by [`read`], and is a small part of the log.
pub struct ChunkFilter<W: Write> {
    out: W,
    buf: Vec<u8>,
    header_left: usize,
    /// Chunks let through.
    pub kept: usize,
}

impl<W: Write> ChunkFilter<W> {
    pub fn new(out: W) -> Self {
        ChunkFilter { out, buf: Vec::with_capacity(CHUNK), header_left: FILE_HEADER, kept: 0 }
    }
}

impl<W: Write> Write for ChunkFilter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let head = self.header_left.min(data.len());
        self.out.write_all(&data[..head])?;
        self.header_left -= head;
        let mut rest = &data[head..];
        while !rest.is_empty() {
            let take = (CHUNK - self.buf.len()).min(rest.len());
            self.buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.buf.len() == CHUNK {
                if is_chunk(&self.buf) && eventlog::worth_reading(&self.buf) {
                    self.out.write_all(&self.buf)?;
                    self.kept += 1;
                }
                self.buf.clear();
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

fn is_chunk(bytes: &[u8]) -> bool {
    bytes.starts_with(blockcarve::evtx::CHUNK_MAGIC)
}

/// Is this entry looked at when the evidence is walked for logs (or for the WMI
/// repository)? Everything but the folders of [`NOT_WALKED`] under the evidence.
pub fn is_walked(e: &walkdir::DirEntry) -> bool {
    e.depth() == 0 || !e.file_type().is_dir() || !NOT_WALKED.iter().any(|n| e.file_name().to_string_lossy().eq_ignore_ascii_case(n))
}

/// The log files under `root`, the ones of the volume as it is now before the
/// ones of its shadow copies.
pub fn find_logs(root: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = WalkDir::new(root).into_iter().filter_entry(is_walked).flatten().filter(|e| e.file_type().is_file() && is_wanted_log(&e.file_name().to_string_lossy())).map(|e| e.into_path()).collect();
    // what the folder of the evidence is called says nothing: only what is under it
    let shadow = |p: &Path| p.strip_prefix(root).unwrap_or(p).to_string_lossy().contains("_vss_");
    found.sort_by_key(|p| (shadow(p), p.clone()));
    found
}

/// A command or a name as it is compared: no quotes around it, no case.
fn plain(s: &str) -> String {
    s.trim().trim_matches('"').trim().to_lowercase()
}

/// The services and tasks the system has now, as the findings of the techniques show them.
#[derive(Debug, Default)]
pub struct Present {
    /// Names of services: of their key and the one they show.
    services: HashSet<String>,
    /// Images of services.
    images: HashSet<String>,
    /// Paths of tasks (`\Microsoft\Windows\X\Y`).
    tasks: HashSet<String>,
    /// WMI consumers a subscription of the repository has, as `class="name"`.
    consumers: HashSet<String>,
}

impl Present {
    /// Only what the system shows now counts: a finding of a shadow copy, of a
    /// deleted key or of a deleted file is not there.
    pub fn of(findings: &[Persistence]) -> Self {
        let mut present = Present::default();
        let service = TechniqueId::WindowsServices.label();
        let task = TechniqueId::ScheduledTasks.label();
        for p in findings.iter().filter(|p| p.source.is_empty()) {
            let lower = p.path.replace('/', "\\").to_lowercase();
            // `…\Services\Name (Shown name)`, `…\Services\Name\Parameters`
            if let Some(i) = lower.find("services\\") {
                let rest = &lower[i + "services\\".len()..];
                let (name, shown) = match rest.split_once(" (") {
                    Some((name, shown)) if !name.contains('\\') => (name, shown.trim_end_matches(')')),
                    _ => (rest.split('\\').next().unwrap_or(rest), ""),
                };
                for n in [name, shown] {
                    if !n.trim().is_empty() {
                        present.services.insert(n.trim().to_string());
                    }
                }
            }
            if p.technique == eventlog::TECHNIQUE_WMI {
                // `WMI subscription: consumer Class="Name" bound to filter …`
                if let Some(rest) = lower.split_once("consumer ").map(|(_, rest)| rest) {
                    if let Some(end) = rest.find("\" bound to filter").or_else(|| rest.find("\" not bound")) {
                        present.consumers.insert(rest[..end + 1].to_string());
                    }
                }
            } else if p.technique == service {
                present.images.insert(plain(&p.value));
            } else if p.technique == task {
                // `…\TaskCache\Tree\Name (\Path\Of\Task)`
                if let Some(i) = lower.rfind(" (\\").filter(|_| lower.ends_with(')')) {
                    present.tasks.insert(lower[i + 2..lower.len() - 1].to_string());
                }
            } else if p.technique.starts_with(task) {
                // the XML of the task: its path is what follows the Tasks folder
                let at = ["\\system32\\tasks\\", "\\syswow64\\tasks\\", "\\system32_tasks\\"].iter().find_map(|m| lower.find(m).map(|i| i + m.len() - 1)).or_else(|| lower.find("\\tasks\\").map(|i| i + 6));
                if let Some(i) = at {
                    present.tasks.insert(lower[i..].to_string());
                }
            }
        }
        present
    }

    /// Does the system still have what this event speaks of?
    pub fn has(&self, e: &LogEvent) -> bool {
        match e.event_id {
            7045 | 4697 => {
                let image = plain(if e.event_id == 7045 { e.field("ImagePath") } else { e.field("ServiceFileName") });
                self.services.contains(&plain(e.field("ServiceName"))) || (!image.is_empty() && self.images.contains(&image))
            }
            4698 | 4699 | 4702 | 106 | 140 | 141 => self.tasks.contains(&plain(e.field("TaskName"))),
            // `CommandLineEventConsumer="Name"`, as the repository row names it
            5861 => self.consumers.contains(&e.field("CONSUMER").trim().to_lowercase()),
            // Sysmon names the consumer another way: always said
            _ => false,
        }
    }
}

/// The findings of one event read from the log file `log`.
pub fn findings(e: &LogEvent, log: &Path) -> Vec<Persistence> {
    eventlog::rows_of(e)
        .into_iter()
        .map(|(technique, what, value)| Persistence {
            timestamp: e.time.clone(),
            technique: technique.to_string(),
            path: format!("event {} of {} (record {}): {what}", e.event_id, if e.channel.is_empty() { &e.provider } else { &e.channel }, e.record_id),
            value,
            access_gained: "System".to_string(),
            source: SOURCE_LOGGED.to_string(),
            origin: log.to_string_lossy().to_string(),
            confidence: CONFIDENCE_HIGH.to_string(),
            recovered_from: format!("{RECOVERED_PREFIX}{}", e.record_id),
        })
        .collect()
}

/// What reading the logs of one piece of evidence gave.
#[derive(Debug, Default)]
pub struct LoggedReport {
    /// Log files found.
    pub logs: usize,
    /// Chunks read: the ones that can hold one of the events.
    pub chunks: usize,
    /// Chunks not read because [`MAX_CHUNKS`] were already.
    pub over_limit: usize,
    /// Chunks the reader did not survive, as `file: chunk n`.
    pub unreadable: Vec<String>,
    pub failed: Option<String>,
    /// Persistence events read.
    pub events: usize,
    /// Of them: the same record in another copy of the log (a shadow copy).
    pub repeated: usize,
    /// Of them: about a service or a task the system has.
    pub present: usize,
    /// Rows that said what another row already said (see `eventlog::fold_name_only`).
    pub folded: usize,
    pub findings: Vec<Persistence>,
}

impl LoggedReport {
    /// One line for the console.
    pub fn summary_line(&self) -> String {
        let mut parts = vec![format!("{} event log(s)", self.logs), format!("{} chunk(s) read", self.chunks)];
        if self.over_limit > 0 {
            parts.push(format!("{} NOT read (limit of {MAX_CHUNKS})", self.over_limit));
        }
        if !self.unreadable.is_empty() {
            parts.push(format!("{} could not be read", self.unreadable.len()));
        }
        parts.push(format!("{} persistence event(s)", self.events));
        if self.repeated > 0 {
            parts.push(format!("{} read twice", self.repeated));
        }
        if self.present > 0 {
            parts.push(format!("{} of services and tasks that are there", self.present));
        }
        if self.folded > 0 {
            parts.push(format!("{} saying what another says", self.folded));
        }
        parts.push(format!("{} row(s) of what is there no more", self.findings.len()));
        parts.join(", ")
    }
}

static RUN: AtomicUsize = AtomicUsize::new(0);

/// Read the logs under `root`. `only` is the technique `--action` asks for, if
/// one; `live` are the findings of the same evidence, which say what is there.
pub fn read(root: &Path, only: Option<&str>, live: &[Persistence]) -> LoggedReport {
    let mut report = LoggedReport::default();
    let logs = find_logs(root);
    report.logs = logs.len();
    if logs.is_empty() {
        return report;
    }
    // the chunks worth reading of every log, one after the other, for the reader
    let file = std::env::temp_dir().join(format!("faramir_logs_{}_{}.bin", std::process::id(), RUN.fetch_add(1, Ordering::Relaxed)));
    let mut from: Vec<(usize, u64)> = Vec::new();
    match std::fs::File::create(&file) {
        Ok(mut out) => {
            let mut chunk = vec![0u8; CHUNK];
            for (index, log) in logs.iter().enumerate() {
                let Ok(mut f) = std::fs::File::open(log) else { continue };
                if f.read_exact(&mut chunk[..FILE_HEADER]).is_err() {
                    continue;
                }
                let mut number = 0u64;
                while f.read_exact(&mut chunk).is_ok() {
                    number += 1;
                    if !is_chunk(&chunk) || !eventlog::worth_reading(&chunk) {
                        continue;
                    }
                    if from.len() >= MAX_CHUNKS {
                        report.over_limit += 1;
                    } else if out.write_all(&chunk).is_ok() {
                        from.push((index, number - 1));
                    }
                }
            }
        }
        Err(e) => {
            report.failed = Some(format!("{}: {e}", file.display()));
            return report;
        }
    }
    report.chunks = from.len();
    if from.is_empty() {
        let _ = std::fs::remove_file(&file);
        return report;
    }
    let reading = eventlog::read_isolated(&file, from.len(), PER_CHUNK);
    let _ = std::fs::remove_file(&file);
    report.failed = reading.failed;
    report.unreadable = reading.unreadable.iter().filter_map(|&i| from.get(i)).map(|(log, n)| format!("{}: chunk {n}", logs[*log].display())).collect();

    let present = Present::of(live);
    let mut said: HashSet<(String, u64, String, u32)> = HashSet::new();
    for e in reading.events {
        report.events += 1;
        if !said.insert((e.channel.to_lowercase(), e.record_id, e.time.clone(), e.event_id)) {
            report.repeated += 1;
            continue;
        }
        if present.has(&e) {
            report.present += 1;
            continue;
        }
        let Some((log, _)) = from.get(e.chunk) else { continue };
        report.findings.extend(findings(&e, &logs[*log]).into_iter().filter(|p| eventlog::technique_wanted(&p.technique, only)));
    }
    let before = report.findings.len();
    report.findings = eventlog::fold_name_only(std::mem::take(&mut report.findings));
    report.folded = before - report.findings.len();

    if let Some(why) = &report.failed {
        diag::record(FaramirError::EventLogUnreadable(format!("{}: the event logs could not be read: {why}", root.display())));
    }
    for chunk in &report.unreadable {
        diag::record(FaramirError::EventLogUnreadable(format!("{chunk} could not be read (left out)")));
    }
    if report.over_limit > 0 {
        diag::record(FaramirError::EventLogUnreadable(format!("{}: {} event log chunk(s) not read: more than {MAX_CHUNKS} hold persistence events", root.display(), report.over_limit)));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(technique: &str, path: &str, value: &str, source: &str) -> Persistence {
        Persistence { timestamp: String::new(), technique: technique.into(), path: path.into(), value: value.into(), access_gained: "System".into(), source: source.into(), origin: String::new(), confidence: String::new(), recovered_from: String::new() }
    }

    fn event(id: u32, data: &[(&str, &str)]) -> LogEvent {
        LogEvent { event_id: id, data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), ..Default::default() }
    }

    #[test]
    fn the_five_logs_are_known_by_their_file_name() {
        assert!(is_wanted_log("system.EVTX") && is_wanted_log("Microsoft-Windows-TaskScheduler%4Operational.evtx"));
        assert!(!is_wanted_log("Application.evtx") && !is_wanted_log("System.evtx.bak"));
    }

    #[test]
    fn a_service_that_is_there_is_known_by_its_name_the_name_it_shows_or_its_image() {
        let p = Present::of(&[
            finding("Windows Service", r"SYSTEM\ControlSet001\Services\gupdate (Google Update Service)", r#""C:\Program Files\G\update.exe" /svc"#, ""),
            finding("ServiceDll Hijacking", r"ControlSet001\Services\Themes\Parameters", r"C:\Windows\System32\themeservice.dll", ""),
            // a shadow copy has it: the system does not
            finding("Windows Service", r"Services\Gone", r"C:\gone.exe", "vss:0:2026"),
        ]);
        assert!(p.has(&event(7045, &[("ServiceName", "Google Update Service"), ("ImagePath", "x.exe")])));
        assert!(p.has(&event(4697, &[("ServiceName", "GUPDATE"), ("ServiceFileName", "x.exe")])));
        assert!(p.has(&event(7045, &[("ServiceName", "Other"), ("ImagePath", r#""C:\Program Files\G\UPDATE.exe" /svc"#)])));
        assert!(p.has(&event(7045, &[("ServiceName", "Themes"), ("ImagePath", r"C:\Windows\system32\svchost.exe -k netsvcs")])));
        assert!(!p.has(&event(7045, &[("ServiceName", "Gone"), ("ImagePath", r"C:\gone.exe")])));
        assert!(!p.has(&event(7045, &[("ServiceName", ""), ("ImagePath", "")])));
    }

    #[test]
    fn a_task_that_is_there_is_known_by_its_path() {
        let p = Present::of(&[
            finding("Scheduled Task", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Daily (\Vendor\Daily)", "x.exe", ""),
            finding("Scheduled Task (XML)", r"D:\case\partition_0\System32_Tasks\Microsoft\Windows\Defrag\ScheduledDefrag", "defrag.exe", ""),
            finding("Scheduled Task (XML)", r"/mnt/c/Windows/System32/Tasks/Backup", "b.exe", ""),
        ]);
        for name in [r"\Vendor\Daily", r"\Microsoft\Windows\Defrag\ScheduledDefrag", r"\backup"] {
            assert!(p.has(&event(140, &[("TaskName", name)])) && p.has(&event(4698, &[("TaskName", name)])), "{name}");
        }
        assert!(!p.has(&event(141, &[("TaskName", r"\Evil")])));
        // a binding of a consumer no subscription of the repository has is said
        assert!(!p.has(&event(5861, &[("CONSUMER", "x")])));
        let p = Present::of(&[finding("WMI Event Subscription", "WMI subscription: consumer CommandLineEventConsumer=\"Upd\" bound to filter \"F\" (q; in root\\cimv2)", "x.exe", "")]);
        assert!(p.has(&event(5861, &[("CONSUMER", "CommandLineEventConsumer=\"Upd\"")])));
        assert!(!p.has(&event(5861, &[("CONSUMER", "CommandLineEventConsumer=\"Other\"")])));
    }

    #[test]
    fn only_the_chunks_that_can_hold_an_event_go_through_the_filter() {
        let utf16 = |s: &str| s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
        let chunk_with = |text: &str| {
            let mut c = vec![0u8; CHUNK];
            c[..8].copy_from_slice(blockcarve::evtx::CHUNK_MAGIC);
            let t = utf16(text);
            c[600..600 + t.len()].copy_from_slice(&t);
            c
        };
        let (wanted, other) = (chunk_with("ImagePath"), chunk_with("Nothing"));
        let mut not_a_chunk = wanted.clone();
        not_a_chunk[0] = b'X';
        let mut file = vec![7u8; FILE_HEADER];
        for c in [&other, &wanted, &not_a_chunk, &wanted] {
            file.extend_from_slice(c);
        }
        file.extend_from_slice(&wanted[..1000]); // a piece of a chunk at the end
        let mut filter = ChunkFilter::new(Vec::new());
        for piece in file.chunks(7777) {
            filter.write_all(piece).unwrap();
        }
        assert_eq!(filter.kept, 2);
        let mut expected = vec![7u8; FILE_HEADER];
        expected.extend_from_slice(&wanted);
        expected.extend_from_slice(&wanted);
        assert!(filter.out == expected);
    }

    #[test]
    fn the_summary_says_what_was_left_out() {
        let r = LoggedReport { logs: 5, chunks: 9, over_limit: 1, unreadable: vec!["x".into()], events: 30, repeated: 2, present: 20, folded: 3, ..Default::default() };
        let s = r.summary_line();
        for part in ["5 event log(s)", "9 chunk(s) read", "1 NOT read (limit of 8192)", "1 could not be read", "30 persistence event(s)", "2 read twice", "20 of services and tasks that are there", "3 saying what another says", "0 row(s) of what is there no more"] {
            assert!(s.contains(part), "{part}: {s}");
        }
    }
}
