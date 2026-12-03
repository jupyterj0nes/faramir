//! Event log chunks found in raw bytes, and the persistence events in them.
//!
//! A log that is cleared, or a log file that is deleted, leaves its 64 KiB
//! chunks where they were until something else is written there. Each chunk
//! carries two checksums and everything needed to read its records, so a
//! chunk that verifies is read on its own (`blockcarve::evtx`).
//!
//! The same pass that looks for hives collects them ([`Harvest::offer`]):
//! only chunks that verify, that are not a chunk of a log still on the
//! volume ([`LiveLogs`]) and that can hold one of the events of
//! `windows::eventlog`. They are then read in a child process and every
//! event becomes a row tagged `carved`, with the offset of its chunk.
//!
//! A chunk of a log still on the volume is known two ways. Byte for byte, by
//! the hash of every chunk of every log file. And, for the copy of a chunk
//! the log has written again since (same records, a few more today), by the
//! oldest record the log of that channel still has: an event that is not
//! older than it is in the log, and is not said as recovered.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use blockcarve::evtx::{chunk_checksums_ok, CHUNK_MAGIC, CHUNK_SIZE, RECORD_MAGIC};

use crate::windows::eventlog::{self, LogEvent};
use crate::windows::techniques::Persistence;

/// Where Windows keeps its logs.
pub const LOGS_DIR: &str = "/Windows/System32/winevt/Logs";
/// Chunks kept for reading in one run (64 KiB each: 512 MiB).
pub const MAX_CHUNKS: usize = 8192;
/// Time the reader may take on one chunk.
pub const PER_CHUNK: Duration = Duration::from_secs(20);
/// File the kept chunks are written to, under the carving folder.
pub const CHUNKS_FILE: &str = "evtx_chunks.bin";

/// `1601-01-01` to `1970-01-01` in 100 ns ticks.
const FILETIME_EPOCH: u64 = 116_444_736_000_000_000;

/// A FILETIME as the timeline writes times.
fn filetime_text(ft: u64) -> String {
    let ticks = ft.saturating_sub(FILETIME_EPOCH);
    chrono::DateTime::<chrono::Utc>::from_timestamp((ticks / 10_000_000) as i64, ((ticks % 10_000_000) * 100) as u32)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
        .unwrap_or_default()
}

/// `Microsoft-Windows-TaskScheduler%4Operational.evtx` is the log of the channel
/// `Microsoft-Windows-TaskScheduler/Operational`.
pub fn channel_of_file(name: &str) -> String {
    let stem = if name.len() > 5 && name[name.len() - 5..].eq_ignore_ascii_case(".evtx") { &name[..name.len() - 5] } else { name };
    stem.replace("%4", "/").to_lowercase()
}

/// What is known of the logs still on the volume, without parsing a record.
#[derive(Debug, Default, Clone)]
pub struct LiveLogs {
    /// Hash of every chunk of every log file.
    pub hashes: HashSet<u64>,
    /// Channel (lowercase) → record id and time of the oldest record its log has.
    pub oldest: HashMap<String, (u64, String)>,
    pub files: usize,
}

impl LiveLogs {
    /// One chunk of the log file of `channel`.
    pub fn add_chunk(&mut self, channel: &str, chunk: &[u8]) {
        if chunk.len() < CHUNK_SIZE || !chunk.starts_with(CHUNK_MAGIC) {
            return;
        }
        self.hashes.insert(blockcarve::content_hash(&chunk[..CHUNK_SIZE]));
        // the first record of a chunk is right after its header
        let r = &chunk[512..536];
        if !r.starts_with(RECORD_MAGIC) {
            return;
        }
        let id = u64::from_le_bytes(r[8..16].try_into().unwrap());
        let time = filetime_text(u64::from_le_bytes(r[16..24].try_into().unwrap()));
        match self.oldest.get(channel) {
            Some((known, _)) if *known <= id => {}
            _ => drop(self.oldest.insert(channel.to_string(), (id, time))),
        }
    }

    /// Is this event in the log of its channel today?
    pub fn holds(&self, e: &LogEvent) -> bool {
        self.oldest.get(&e.channel.to_lowercase()).is_some_and(|(id, time)| e.record_id >= *id && e.time.as_str() >= time.as_str())
    }
}

/// A log file as it is streamed off the volume: its chunks go to [`LiveLogs`].
struct LogSink<'a> {
    live: &'a mut LiveLogs,
    channel: String,
    buf: Vec<u8>,
    header_left: usize,
}

impl Write for LogSink<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut rest = data;
        // the 4096 bytes of the file header come first
        let skip = self.header_left.min(rest.len());
        self.header_left -= skip;
        rest = &rest[skip..];
        while !rest.is_empty() {
            let take = (CHUNK_SIZE - self.buf.len()).min(rest.len());
            self.buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.buf.len() == CHUNK_SIZE {
                self.live.add_chunk(&self.channel, &self.buf);
                self.buf.clear();
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The logs of one volume.
pub fn live_logs_of_volume(fs: &dyn evidencefs::FileSystem, live: &mut LiveLogs) {
    for e in fs.read_dir(LOGS_DIR).unwrap_or_default() {
        if e.deleted || e.kind != evidencefs::EntryKind::File || !e.name.to_ascii_lowercase().ends_with(".evtx") {
            continue;
        }
        let mut sink = LogSink { live, channel: channel_of_file(&e.name), buf: Vec::with_capacity(CHUNK_SIZE), header_left: 4096 };
        if fs.copy_to(&e.path, None, &mut sink, None).is_ok() {
            live.files += 1;
        }
    }
}

/// The logs of every NTFS volume of a disk image; nothing when `path` is not one.
pub fn live_logs_of_image(path: &Path) -> LiveLogs {
    let mut live = LiveLogs::default();
    if crate::ingest::image::sniff_image_kind(path).is_none() && !crate::ingest::image::is_image_file(path) {
        return live;
    }
    evidencefs::diag::set_quiet(true);
    let options = evidencefs::OpenOptions { snapshots: false, lvm: false, nested_archives: 0, ..Default::default() };
    if let Ok(ev) = evidencefs::Evidence::open(path, &options) {
        for mount in &ev.mounts {
            if matches!(&mount.source, evidencefs::MountSource::Volume(v) if v.kind == evidencefs::VolumeKind::Ntfs) {
                live_logs_of_volume(mount.fs.as_ref(), &mut live);
            }
        }
    }
    let _ = evidencefs::diag::drain();
    live
}

/// The chunks one scan keeps, and what it passed over.
pub struct Harvest {
    pub live: LiveLogs,
    path: PathBuf,
    file: Option<std::fs::File>,
    seen: HashSet<u64>,
    /// Offset in the source of every chunk kept, in the order they are in the file.
    pub offsets: Vec<u64>,
    /// Chunks that verified.
    pub valid: usize,
    /// Of them: byte for byte a chunk of a log still on the volume.
    pub in_live_logs: usize,
    /// Of them: seen before in this scan.
    pub repeated: usize,
    /// Of them: with none of the texts a wanted event has.
    pub without_events: usize,
    /// Of them: not kept because [`MAX_CHUNKS`] were already.
    pub over_limit: usize,
}

impl Harvest {
    /// `out_dir` is where the kept chunks are written.
    pub fn new(out_dir: &Path, live: LiveLogs) -> Self {
        Harvest { live, path: out_dir.join(CHUNKS_FILE), file: None, seen: HashSet::new(), offsets: Vec::new(), valid: 0, in_live_logs: 0, repeated: 0, without_events: 0, over_limit: 0 }
    }

    /// A window that starts with the chunk signature, at `offset` of the source.
    /// `true` when it is a chunk (kept or not): the scan goes on after it.
    pub fn offer(&mut self, offset: u64, window: &[u8]) -> bool {
        if window.len() < CHUNK_SIZE || !chunk_checksums_ok(&window[..CHUNK_SIZE]) {
            return false;
        }
        let chunk = &window[..CHUNK_SIZE];
        self.valid += 1;
        let hash = blockcarve::content_hash(chunk);
        if self.live.hashes.contains(&hash) {
            self.in_live_logs += 1;
        } else if !self.seen.insert(hash) {
            self.repeated += 1;
        } else if !eventlog::worth_reading(chunk) {
            self.without_events += 1;
        } else if self.offsets.len() >= MAX_CHUNKS {
            self.over_limit += 1;
        } else {
            if self.file.is_none() {
                if let Some(parent) = self.path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                self.file = std::fs::File::create(&self.path).ok();
            }
            if self.file.as_mut().is_some_and(|f| f.write_all(chunk).is_ok()) {
                self.offsets.push(offset);
            }
        }
        true
    }

    /// Read the kept chunks (in a child process) and give the findings of
    /// their events, with what was left out. `source` names the image in the rows;
    /// `only` is the technique `--action` asks for, if one.
    pub fn read(mut self, source: &str, only: Option<&str>) -> EvtxReport {
        let mut report = EvtxReport {
            valid: self.valid,
            in_live_logs: self.in_live_logs,
            repeated: self.repeated,
            without_events: self.without_events,
            over_limit: self.over_limit,
            kept: self.offsets.len(),
            ..Default::default()
        };
        drop(self.file.take());
        if self.offsets.is_empty() {
            return report;
        }
        let reading = eventlog::read_isolated(&self.path, self.offsets.len(), PER_CHUNK);
        let _ = std::fs::remove_file(&self.path);
        report.unreadable = reading.unreadable.iter().filter_map(|&i| self.offsets.get(i).copied()).collect();
        report.failed = reading.failed;
        let mut said: HashSet<(String, u64, String, u32)> = HashSet::new();
        for e in reading.events {
            report.events += 1;
            if self.live.holds(&e) {
                report.still_logged += 1;
                continue;
            }
            if !said.insert((e.channel.to_lowercase(), e.record_id, e.time.clone(), e.event_id)) {
                report.repeated_events += 1;
                continue;
            }
            let offset = self.offsets.get(e.chunk).copied().unwrap_or(0);
            report.findings.extend(eventlog::findings(&e, source, offset).into_iter().filter(|p| eventlog::technique_wanted(&p.technique, only)));
        }
        let before = report.findings.len();
        report.findings = eventlog::fold_name_only(std::mem::take(&mut report.findings));
        report.folded = before - report.findings.len();
        report
    }
}

/// What the event log side of a carving pass gave.
#[derive(Debug, Default)]
pub struct EvtxReport {
    pub valid: usize,
    pub in_live_logs: usize,
    pub repeated: usize,
    pub without_events: usize,
    pub over_limit: usize,
    /// Chunks read.
    pub kept: usize,
    /// Offsets of the chunks the reader did not survive.
    pub unreadable: Vec<u64>,
    pub failed: Option<String>,
    /// Persistence events read.
    pub events: usize,
    /// Of them: still in the log of their channel.
    pub still_logged: usize,
    /// Of them: the same record read from another copy of its chunk.
    pub repeated_events: usize,
    /// Rows that said of a task what another row already said (see `eventlog::fold_name_only`).
    pub folded: usize,
    pub findings: Vec<Persistence>,
}

impl EvtxReport {
    /// One line for the console.
    pub fn summary_line(&self) -> String {
        let mut parts = vec![format!("{} event log chunk(s) verified", self.valid)];
        if self.in_live_logs > 0 {
            parts.push(format!("{} of logs still on the volume", self.in_live_logs));
        }
        if self.repeated > 0 {
            parts.push(format!("{} repeated", self.repeated));
        }
        if self.without_events > 0 {
            parts.push(format!("{} with no persistence event", self.without_events));
        }
        parts.push(format!("{} read", self.kept));
        if self.over_limit > 0 {
            parts.push(format!("{} NOT read (limit of {MAX_CHUNKS})", self.over_limit));
        }
        if !self.unreadable.is_empty() {
            parts.push(format!("{} could not be read", self.unreadable.len()));
        }
        parts.push(format!("{} persistence event(s)", self.events));
        if self.still_logged > 0 {
            parts.push(format!("{} still in their log", self.still_logged));
        }
        if self.repeated_events > 0 {
            parts.push(format!("{} read twice", self.repeated_events));
        }
        if self.folded > 0 {
            parts.push(format!("{} saying of a task what another says", self.folded));
        }
        parts.push(format!("{} row(s)", self.findings.len()));
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockcarve::evtx::synthetic_chunk;

    /// A chunk that verifies, with `text` in UTF-16 in its header area and one
    /// record header (`id`, `filetime`) where the first record is.
    fn chunk_with(text: &str, id: u64, filetime: u64) -> Vec<u8> {
        let mut c = synthetic_chunk();
        let utf16: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        // the text is under the header checksum and the record under the other one: both
        // are written again below
        c[200..200 + utf16.len()].copy_from_slice(&utf16);
        let mut record = vec![0u8; 32];
        record[..4].copy_from_slice(RECORD_MAGIC);
        record[4..8].copy_from_slice(&32u32.to_le_bytes());
        record[8..16].copy_from_slice(&id.to_le_bytes());
        record[16..24].copy_from_slice(&filetime.to_le_bytes());
        record[28..32].copy_from_slice(&32u32.to_le_bytes());
        c[512..544].copy_from_slice(&record);
        c[44..48].copy_from_slice(&512u32.to_le_bytes());
        c[48..52].copy_from_slice(&544u32.to_le_bytes());
        let records = blockcarve::evtx::crc32_ieee(&c[512..544]);
        c[52..56].copy_from_slice(&records.to_le_bytes());
        let mut covered = c[..120].to_vec();
        covered.extend_from_slice(&c[128..512]);
        c[124..128].copy_from_slice(&blockcarve::evtx::crc32_ieee(&covered).to_le_bytes());
        assert!(chunk_checksums_ok(&c));
        c
    }

    const T0: u64 = 134_073_000_000_000_000; // a moment in 2025

    #[test]
    fn a_log_file_name_is_its_channel() {
        assert_eq!(channel_of_file("System.evtx"), "system");
        assert_eq!(channel_of_file("Microsoft-Windows-TaskScheduler%4Operational.EVTX"), "microsoft-windows-taskscheduler/operational");
    }

    #[test]
    fn the_logs_of_the_volume_are_known_by_hash_and_by_their_oldest_record() {
        let mut live = LiveLogs::default();
        let (a, b) = (chunk_with("x", 900, T0 + 50), chunk_with("y", 700, T0));
        // streamed as a file: header, then the chunks, in pieces of any size
        let mut file = vec![0u8; 4096];
        file.extend_from_slice(&a);
        file.extend_from_slice(&b);
        let mut sink = LogSink { live: &mut live, channel: channel_of_file("System.evtx"), buf: Vec::new(), header_left: 4096 };
        for piece in file.chunks(10_000) {
            sink.write_all(piece).unwrap();
        }
        assert_eq!(live.hashes.len(), 2);
        assert_eq!(live.oldest["system"].0, 700);
        let at = |id: u64, time: &str| LogEvent { channel: "System".into(), record_id: id, time: time.into(), ..Default::default() };
        let t0 = live.oldest["system"].1.clone();
        assert!(live.holds(&at(700, &t0)) && live.holds(&at(950, "2099-01-01 00:00:00.000")));
        assert!(!live.holds(&at(699, &t0)), "older than what the log has: it was cleared or went round");
        assert!(!live.holds(&at(950, "2001-01-01 00:00:00.000")), "the same numbers of another life of the log");
        assert!(!live.holds(&LogEvent { channel: "Security".into(), record_id: 950, time: t0, ..Default::default() }));
    }

    #[test]
    fn only_chunks_that_verify_are_new_and_can_hold_an_event_are_kept() {
        let dir = std::env::temp_dir().join(format!("faramir_evtx_harvest_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut live = LiveLogs::default();
        let in_log = chunk_with("ImagePath", 10, T0);
        live.add_chunk("system", &in_log);
        let mut h = Harvest::new(&dir, live);
        let wanted = chunk_with("ImagePath", 5, T0);
        let other = chunk_with("Nothing", 6, T0);
        let mut broken = wanted.clone();
        broken[520] ^= 1;
        assert!(!h.offer(0, &broken), "a chunk whose checksum fails is not a chunk");
        assert!(!h.offer(0, &wanted[..1000]));
        assert!(h.offer(0x1000, &in_log) && h.offer(0x2000, &wanted) && h.offer(0x3000, &wanted) && h.offer(0x4000, &other));
        assert_eq!((h.valid, h.in_live_logs, h.repeated, h.without_events, h.over_limit), (4, 1, 1, 1, 0));
        assert_eq!(h.offsets, [0x2000]);
        drop(h.file.take());
        assert_eq!(std::fs::read(dir.join(CHUNKS_FILE)).unwrap(), wanted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_summary_says_what_was_left_out() {
        let r = EvtxReport { valid: 10, in_live_logs: 4, repeated: 1, without_events: 3, over_limit: 1, kept: 1, unreadable: vec![0x10], events: 5, still_logged: 2, repeated_events: 1, ..Default::default() };
        let s = r.summary_line();
        for part in ["10 event log chunk(s) verified", "4 of logs still on the volume", "1 repeated", "3 with no persistence event", "1 read", "1 NOT read (limit of 8192)", "1 could not be read", "5 persistence event(s)", "2 still in their log", "1 read twice", "0 row(s)"] {
            assert!(s.contains(part), "{part}: {s}");
        }
    }
}
