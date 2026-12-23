//! Hive discovery, classification and opening.
//!
//! The reading itself is the [`dirtyhive`] crate: the base block, the kind of
//! a hive by its file name and by the name embedded in its header (the header
//! wins when both are known), the search for its transaction logs wherever
//! the collector left them, their validation and replay, and the memory map
//! of a clean hive. This module is what faramir adds to it: which hives hold
//! persistence, the walk of an evidence tree with faramir's own filters, and
//! its diagnostics, said under faramir's codes.
//!
//! When neither the name nor the header says what a hive is, it is kept with
//! [`HiveKind::Unknown`] and every technique tries all of its roots against
//! it, so a renamed hive never loses detections.

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use super::diag;
use crate::errors::FaramirError;

pub use dirtyhive::header::{compute_checksum as compute_base_block_checksum, decode_embedded_name, REGF_MAGIC};
pub use dirtyhive::hive::SharedBytes;
pub use dirtyhive::kind::{companion_base_kind, is_companion_file as is_hive_companion_file};
pub use dirtyhive::{HiveHeader, HiveKind, BASE_BLOCK_SIZE};

/// A hive as the techniques read it: nt_hive2's view over the hive's bytes
/// (the file mapped when it is clean, the replayed copy when it was dirty).
pub type HiveFile = dirtyhive::hive::Parsed;

/// Which hives faramir analyses.
pub trait PersistenceRelevant {
    /// Hives that hold persistence-relevant data.
    fn is_persistence_relevant(&self) -> bool;
}

impl PersistenceRelevant for HiveKind {
    fn is_persistence_relevant(&self) -> bool {
        matches!(self, HiveKind::System | HiveKind::Software | HiveKind::Default | HiveKind::NtUser | HiveKind::UsrClass | HiveKind::Unknown)
    }
}

// ─── dirtyhive's diagnostics, under faramir's codes ─────────────────────────

/// What a dirtyhive diagnostic is for faramir. `None` for what faramir does
/// not report: progress notes (a hive opened, an index built, a candidate
/// weighed) and what it says itself in another place.
fn translate(code: u16, detail: String) -> Option<FaramirError> {
    use FaramirError as F;
    Some(match code {
        // the hive
        1 | 11 => F::HiveOpenFailed(detail),
        2 => F::HiveEmptyFile(detail),
        3 => F::HiveSignatureInvalid(detail),
        4 => F::HiveHeaderTruncated(detail),
        5 => F::HiveChecksumInvalid(detail),
        6 => F::HiveNotPrimaryFile(detail),
        7 | 8 => F::HiveCorrupt(detail),
        9 => F::HiveKindUnresolved(detail),
        10 => F::HiveNameHeaderMismatch(detail),
        12 => F::HiveParsePanic(detail),
        14 => F::IoError(detail),
        15 | 125 => F::TxLogSequenceMismatch(detail),
        16 => F::HiveDirtyNoLogs(detail),
        17 => F::HiveRecovered(detail),
        19 => F::HiveRootKeyFailed(detail),
        24 => F::HiveMapFailed(detail),
        // its transaction logs
        100 => F::TxLogNotFound(detail),
        101 => F::TxLogOpenFailed(detail),
        102 | 114 | 115 | 116 => F::TxLogSignatureInvalid(detail),
        103 => F::TxLogLegacyFormat(detail),
        104 => F::TxLogTruncated(detail),
        105 => F::TxLogEntryInvalid(detail),
        106 => F::TxLogNoEntries(detail),
        107 | 108 | 109 | 119 => F::TxLogSequenceMismatch(detail),
        110 => F::TxLogHiveMismatch(detail),
        111 => F::TxLogAmbiguous(detail),
        112 => F::TxLogRemoteMatch(detail),
        113 | 121 | 122 => F::TxLogPartiallyApplied(detail),
        117 => F::TxLogApplyFailed(detail),
        118 => F::TxLogReplayFailed(detail),
        129 => F::TxLogAhead(detail),
        400 | 405 => F::HiveDiscoveryIoError(detail),
        _ => return None,
    })
}

/// An error of dirtyhive as faramir's.
fn convert(e: dirtyhive::Error) -> FaramirError {
    let label = format!("{}: {}", e.code.name, e.detail);
    translate(e.code.id, e.detail).unwrap_or(FaramirError::HiveOpenFailed(label))
}

/// Takes what dirtyhive recorded on this thread and records it as faramir's,
/// leaving out the codes in `said` (what the caller says itself). A hive left
/// dirty is said once: when another line already tells why (no log found,
/// logs stale, a sequence too far, a replay that failed), that line is enough.
/// Logs that were there and were all refused do not tell it: the hive is then
/// said to be dirty with no usable log.
fn absorb(said: &[u16]) -> Vec<u16> {
    let batch = dirtyhive::diag::drain();
    let explained = batch.iter().any(|d| matches!(d.code.id, 15 | 100 | 108 | 109 | 118 | 125));
    let mut seen = Vec::new();
    for d in batch {
        let id = d.code.id;
        seen.push(id);
        if said.contains(&id) || (id == 16 && explained) {
            continue;
        }
        if let Some(err) = translate(id, d.detail) {
            diag::record(err);
        }
    }
    seen
}

/// A FILETIME of a hive (the last write of a key, of the base block) in the
/// timeline's date format. Empty when it is zero or no date at all.
pub fn filetime_to_string(filetime: u64) -> String {
    dirtyhive::filetime_to_utc(filetime).map(|t| t.format(super::techniques::FORMAT_DATE).to_string()).unwrap_or_default()
}

/// Reads the base block of a file (512 bytes are enough for a log, a primary
/// hive needs its 4096).
pub fn read_hive_header(path: &Path) -> Result<HiveHeader, FaramirError> {
    let r = dirtyhive::read_header(path).map_err(convert);
    dirtyhive::diag::clear();
    r
}

/// A hive that is queued for analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiveInfo {
    pub path: PathBuf,
    /// Final decision (header wins over name).
    pub kind: HiveKind,
    /// What the file name alone suggested.
    pub name_kind: HiveKind,
    pub header: HiveHeader,
    /// Root under which transaction logs may be searched.
    pub evidence_root: PathBuf,
}

impl HiveInfo {
    pub fn file_name(&self) -> String {
        self.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()
    }

    pub fn is_dirty(&self) -> bool {
        self.header.is_dirty()
    }

    pub fn label(&self) -> String {
        format!("{} [{}]", self.path.display(), self.kind)
    }
}

/// Decide what a file is. Errors are recorded in the diagnostics sink.
pub fn classify_hive(path: &Path, evidence_root: &Path) -> Result<HiveInfo, FaramirError> {
    let label = path.display().to_string();
    let found = dirtyhive::discover::classify_file(path);
    dirtyhive::diag::clear();
    let found = found.map_err(|e| diag::record(convert(e)))?;
    let header_kind = found.header.kind();
    match (header_kind, found.name_kind) {
        (HiveKind::Unknown, HiveKind::Unknown) => {
            diag::record(FaramirError::HiveKindUnresolved(label));
        }
        (h, n) if h != HiveKind::Unknown && n != HiveKind::Unknown && h != n => {
            diag::record(FaramirError::HiveNameHeaderMismatch(format!("{label} (name says {n}, header says {h} via '{}')", found.header.embedded_name)));
        }
        _ => {}
    }
    Ok(HiveInfo { path: path.to_path_buf(), kind: found.kind, name_kind: found.name_kind, header: found.header, evidence_root: evidence_root.to_path_buf() })
}

/// Walk `root` and return every primary hive found, classified.
///
/// Companion files (`.LOG1`, `.blf`, `.regtrans-ms`, …) are skipped, files
/// are only sniffed when their name or extension looks hive-like, and
/// everything that is not `regf` is ignored.
pub fn discover_hives(root: &Path) -> Vec<HiveInfo> {
    let mut hives: Vec<HiveInfo> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();

    if root.is_file() {
        if let Ok(info) = classify_hive(root, root.parent().unwrap_or(root)) {
            out!("\t{}", info.label());
            hives.push(info);
        }
        return hives;
    }

    for entry in WalkDir::new(root).into_iter() {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                diag::record(FaramirError::HiveDiscoveryIoError(e.to_string()));
                continue;
            }
        };
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();

        if is_hive_companion_file(&name) {
            if companion_base_kind(&name) != HiveKind::Unknown {
                diag::record(FaramirError::HiveCompanionSkipped(path.display().to_string()));
            }
            continue;
        }

        let name_kind = HiveKind::from_file_name(&name);
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let looks_like_hive = name_kind != HiveKind::Unknown || dirtyhive::kind::has_hive_like_extension(&name) || (!name.contains('.') && len >= 8192 && len % 4096 == 0);
        if !looks_like_hive {
            continue;
        }
        if !dirtyhive::header::starts_with_regf(path) {
            // (a Linux tree has files called `system` and `Default` under /etc, and no hive
            // is kept under a folder called etc)
            let under_etc = path.parent().is_some_and(|p| p.components().any(|c| c.as_os_str().eq_ignore_ascii_case("etc")));
            if name_kind != HiveKind::Unknown && len > 0 && !under_etc {
                diag::record(FaramirError::HiveSignatureInvalid(path.display().to_string()));
            }
            continue;
        }

        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if seen.contains(&canonical) {
            diag::record(FaramirError::HiveDuplicateSkipped(path.display().to_string()));
            continue;
        }

        if let Ok(info) = classify_hive(path, root) {
            if !info.kind.is_persistence_relevant() {
                continue;
            }
            let dirty = if info.is_dirty() { " (dirty)" } else { "" };
            out!("\t{}{}", info.label(), dirty);
            seen.push(canonical);
            hives.push(info);
        }
    }
    hives
}

/// What happened while opening a hive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub was_dirty: bool,
    pub log1: Option<PathBuf>,
    pub log2: Option<PathBuf>,
    pub logs_applied: bool,
    pub opened_without_base_block: bool,
}

/// An opened hive: the parser's view, the bytes it reads (the hive as it is
/// analysed, transaction logs applied; shared with the parser, not a copy)
/// and how the opening went.
pub struct OpenedHive {
    pub hive: HiveFile,
    pub bytes: SharedBytes,
    pub recovery: RecoveryReport,
}

impl OpenedHive {
    /// `true` when the hive is read through a memory map (a clean hive): the
    /// system brings in the pages a technique touches and drops them under
    /// memory pressure, so a 500 MB SOFTWARE costs no memory beyond the pages
    /// in use. A dirty hive is the copy its transaction logs were applied to;
    /// the evidence file is never written.
    pub fn is_mapped(&self) -> bool {
        self.bytes.is_mapped()
    }
}

/// Open a hive, replaying its transaction logs when it is dirty.
///
/// Never silently drops a hive: every degraded path records a diagnostic and
/// the hive is still returned (in its dirty on-disk state) so techniques can
/// run against whatever is there.
pub fn open_hive(info: &HiveInfo) -> Result<OpenedHive, FaramirError> {
    if info.header.is_dirty() {
        out!("\t  [!] Dirty hive detected, applying transaction logs...");
    }
    // The deleted cells are scanned by `deleted` when it is their turn, on these same bytes.
    let opts = dirtyhive::OpenOptions::new().search_root(info.evidence_root.clone()).recover_deleted(false);
    let opened = dirtyhive::Hive::open(&info.path, &opts);
    // (what the hive is was said when it was classified; a reader that stops on
    // the root key is said here, when the hive cannot be read around it)
    let seen = absorb(&[9, 10, 12]);
    let hive = match opened {
        Ok(h) => h,
        Err(e) => {
            let (id, err) = (e.code.id, convert(e));
            match (id == 12).then(|| open_around_the_root(info, &opts)).flatten() {
                Some(h) => h,
                None => return Err(if seen.contains(&id) && id != 12 { err } else { diag::record(err) }),
            }
        }
    };
    let (parsed, bytes, opened_info) = hive.into_parts();
    let search = opened_info.logs_found.as_ref();
    let recovery = RecoveryReport {
        was_dirty: opened_info.was_dirty,
        log1: search.and_then(|s| s.log1.as_ref()).map(|c| c.path.clone()),
        log2: search.and_then(|s| s.log2.as_ref()).map(|c| c.path.clone()),
        logs_applied: !opened_info.logs_applied.is_empty(),
        opened_without_base_block: opened_info.opened_without_base_block,
    };
    for log in &opened_info.logs_applied {
        out!("\t    -> Applied {}{}", log.path.display(), if log.old_format { " (old format)" } else { "" });
    }
    if recovery.was_dirty && !recovery.logs_applied {
        out!("\t    [!] No transaction log applied, proceeding with dirty state");
    }
    Ok(OpenedHive { hive: parsed, bytes, recovery })
}

/// The reader stopped on the root key of a hive: what the root points to and
/// is not in the file (a hive cut short has its lists past its end) is taken
/// out of a copy held in memory, as [`super::repair`] does for any key, and
/// the hive is opened from that copy. The keys below the root are read. The
/// transaction logs are not applied to such a hive: it is said.
fn open_around_the_root(info: &HiveInfo, opts: &dirtyhive::OpenOptions) -> Option<dirtyhive::Hive> {
    const LARGEST: u64 = 2 << 30;
    if info.path.metadata().ok()?.len() > LARGEST {
        return None;
    }
    let (bytes, done) = super::repair::repair(std::fs::read(&info.path).ok()?)?;
    if !done.anything() {
        return None;
    }
    let hive = dirtyhive::Hive::from_bytes(bytes, &info.file_name(), opts);
    let _ = dirtyhive::diag::drain();
    let hive = hive.ok()?;
    diag::record(FaramirError::HiveCellsLeftOut(format!("{}: {done}; the root key pointed to them, and the hive is read as the file has it, with no transaction log applied", info.path.display())));
    Some(hive)
}

/// Convenience: classify + open a single file.
pub fn open_hive_path(path: &Path) -> Result<OpenedHive, FaramirError> {
    let info = classify_hive(path, path.parent().unwrap_or(path))?;
    open_hive(&info)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code dirtyhive can record is either said under a faramir code or
    /// left out on purpose: a code added there is not lost without a decision here.
    #[test]
    fn every_dirtyhive_code_has_its_place() {
        // 25: the parser read a copy without key flag bits it does not list; nothing is lost
        const QUIET: &[u16] = &[13, 18, 20, 21, 22, 23, 25, 120, 123, 124, 126, 127, 128];
        for code in dirtyhive::diag::catalog() {
            // (the deleted-cell scan and dirtyhive's own discovery are not used here)
            // nor is its own reading of keys and values (300…): the techniques read through nt_hive2
            if (200..400).contains(&code.id) || (401..=404).contains(&code.id) || code.id == 406 || code.id == 407 {
                continue;
            }
            let said = translate(code.id, String::new()).is_some();
            assert!(said != QUIET.contains(&code.id), "DH{:03} {}: {}", code.id, code.name, if said { "translated and listed as quiet" } else { "neither translated nor listed as quiet" });
        }
        assert_eq!(translate(129, "x".into()).unwrap().code(), "ERR_WIN_TX_LOG_AHEAD");
        assert_eq!(translate(17, "x".into()).unwrap().error_number(), 3048);
    }

    #[test]
    fn the_hives_that_hold_persistence() {
        for k in [HiveKind::System, HiveKind::Software, HiveKind::Default, HiveKind::NtUser, HiveKind::UsrClass, HiveKind::Unknown] {
            assert!(k.is_persistence_relevant(), "{k}");
        }
        for k in [HiveKind::Sam, HiveKind::Security, HiveKind::Amcache, HiveKind::Bcd, HiveKind::Components, HiveKind::Drivers] {
            assert!(!k.is_persistence_relevant(), "{k}");
        }
    }
}
