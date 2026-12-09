//! Registry carving from raw bytes: disk images, pagefiles, memory dumps,
//! any blob. Opt-in (`--carve`), never part of the default run, and every
//! finding it produces is tagged `carved`. The same pass collects the event
//! log chunks that are in no log any more ([`evtx`]).
//!
//! The scan engine, the guarded block sources and the hive-bin chain reader
//! come from the `blockcarve` crate shared with masstin, allymacb and caarea;
//! the registry side ([`hive`]) keeps faramir's header type, error codes and
//! sidecars.

pub mod alloc;
pub mod bins;
pub mod evtx;
pub mod fold;
pub mod hive;
pub mod mft;
pub mod scan;
pub mod text;
pub use blockcarve::source;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};

pub use fold::{is_carved_source, tag_and_fold, FoldReport, SOURCE_CARVED, SOURCE_CARVED_DELETED};
pub use hive::{fingerprints_under, CarvedHive};
pub use scan::ScanStats;
pub use blockcarve::source::{is_device_path, BlockSource, DirectSource, GuardedSource, MemorySource};

use crate::errors::FaramirError;
use crate::windows::diag;

/// Time budget for one block read on an EWF image before the reader is abandoned.
pub const EWF_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// What one carving pass produced.
#[derive(Debug, Default, Clone)]
pub struct CarveReport {
    pub source: String,
    pub out_dir: PathBuf,
    pub hives: Vec<CarvedHive>,
    pub stats: ScanStats,
    /// `regf` signatures that failed base-block validation.
    pub rejected_headers: usize,
    /// Valid base blocks without usable bins / root cell.
    pub rejected_hives: usize,
    pub duplicates: usize,
    pub matches_extracted: usize,
    pub truncated: usize,
    /// Bytes not read because they belong to files (`--carve-unallocated`).
    pub passed_over: u64,
}

/// What a carving pass collects besides whole hives, and how it reads.
#[derive(Default)]
pub struct Extras<'a> {
    /// Event log chunks.
    pub logs: Option<&'a mut evtx::Harvest>,
    /// Hive bins that are on their own.
    pub loose: Option<&'a mut bins::Loose>,
    /// `$MFT` records.
    pub files: Option<&'a mut mft::Job>,
    /// Linux persistence files, as text in free space.
    pub text: Option<&'a mut text::Fragments>,
    /// Read only what this map says is free.
    pub free_only: Option<&'a alloc::FreeMap>,
}

impl CarveReport {
    pub fn hive_paths(&self) -> Vec<PathBuf> {
        self.hives.iter().map(|h| h.path.clone()).collect()
    }
}

/// Open a disk image or plain file as a block source, by content and name. A raw
/// device (`\\.\PhysicalDrive0`, `/dev/sdb`) is read unbuffered so every
/// request stays sector aligned.
pub fn open_source(path: &Path) -> Result<Box<dyn BlockSource>, FaramirError> {
    let label = path.display().to_string();
    let lower = label.to_lowercase();
    let fail = |e: String| FaramirError::CarveOpenFailed(format!("{label}: {e}"));
    // a device has no length to sniff: it is read as it is, sector by sector
    if lower.starts_with(r"\\.\") || lower.starts_with("/dev/") {
        return blockcarve::source::open_file(path).map_err(FaramirError::CarveOpenFailed);
    }
    // anything else opens by what it holds; a file that is no image (a pagefile, a
    // memory dump) is carved as the bytes it is
    use crate::ingest::image::ImageKind;
    let kind = crate::ingest::image::sniff_image_kind(path).or_else(|| crate::ingest::image::is_image_file(path).then(|| crate::ingest::image::image_kind(path)));
    if kind == Some(ImageKind::Ewf) {
        let reader = ewf::EwfReader::open(path).map_err(|e| fail(e.to_string()))?;
        let size = reader.total_size();
        let reopen_path = path.to_path_buf();
        let src = GuardedSource::new(reader, size, label.clone(), EWF_READ_TIMEOUT, move || {
            ewf::EwfReader::open(&reopen_path).map_err(|e| e.to_string())
        });
        return Ok(Box::new(src));
    }
    // a virtual disk, or a raw copy in several files: through its reader (evidencefs)
    if matches!(kind, Some(ImageKind::Vmdk | ImageKind::Vhd | ImageKind::Vhdx | ImageKind::Qcow2 | ImageKind::SplitRaw)) {
        let image = crate::ingest::image::open_image(path).map_err(|e| fail(e.detail().to_string()))?;
        return Ok(Box::new(DirectSource::new(image.reader, image.size, label)));
    }
    blockcarve::source::open_file(path).map_err(FaramirError::CarveOpenFailed)
}

fn progress_bar(size: u64) -> ProgressBar {
    if diag::is_quiet() {
        return ProgressBar::hidden();
    }
    let pb = ProgressBar::new(size);
    pb.set_style(
        ProgressStyle::with_template("  🔪 [{bar:30.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}")
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("=> "),
    );
    pb
}

/// Scan `src` for primary hives and write every distinct one under `out_dir`.
/// `known` holds fingerprints of hives already obtained by other means
/// (file system, shadow copies); identical copies are reported and skipped.
pub fn carve_hives(src: &mut dyn BlockSource, out_dir: &Path, known: &HashSet<String>) -> CarveReport {
    carve_all(src, out_dir, known, Extras::default())
}

/// [`carve_hives`], and in the same pass what `extras` asks for is collected.
pub fn carve_all(src: &mut dyn BlockSource, out_dir: &Path, known: &HashSet<String>, extras: Extras<'_>) -> CarveReport {
    let Extras { mut logs, mut loose, mut files, mut text, free_only: _ } = extras;
    let label = src.label().to_string();
    let mut report = CarveReport { source: label.clone(), out_dir: out_dir.to_path_buf(), ..Default::default() };
    let mut seen: HashSet<String> = HashSet::new();
    let size = src.size();
    let pb = progress_bar(size);
    // (who listens to the run is told how far the carving is: the window draws it)
    let listened = crate::progress::on();
    let mut said_at = std::time::Instant::now();
    crate::progress::carving(&label, 0, size);
    let cfg = scan::ScanConfig { window: hive::WINDOW.max(blockcarve::evtx::CHUNK_SIZE), ..Default::default() };
    // signatures that are not of a base block
    let mut other_hits = 0usize;

    let mut hives: Vec<CarvedHive> = Vec::new();
    let mut rejected_headers = 0usize;
    let mut rejected_hives = 0usize;
    let mut duplicates = 0usize;
    let mut matches_extracted = 0usize;
    let mut truncated = 0usize;

    let mut on_hit = |src: &mut dyn BlockSource, offset: u64, window: &[u8], which: usize| -> scan::HitAction {
        if which == 1 {
            other_hits += 1;
            // an event log chunk: nothing of a hive is inside one that verifies
            if logs.as_deref_mut().is_some_and(|h| h.offer(offset, window)) {
                return scan::HitAction::SkipTo(offset + blockcarve::evtx::CHUNK_SIZE as u64);
            }
            return scan::HitAction::Continue;
        }
        if which == 3 {
            other_hits += 1;
            // a record of an $MFT: remembered, and read when the pass is over
            return match files.as_deref_mut().and_then(|job| job.records.offer(offset, window)) {
                Some(size) => scan::HitAction::SkipTo(offset + size as u64),
                None => scan::HitAction::Continue,
            };
        }
        if which == 2 {
            other_hits += 1;
            // a hive bin no base block led to
            return match loose.as_deref_mut().and_then(|l| l.offer(src, offset, window)) {
                Some(size) => scan::HitAction::SkipTo(offset + size as u64),
                None => scan::HitAction::Continue,
            };
        }
        let header = match hive::validate_base_block(window, offset, &label) {
            Ok(h) => h,
            Err(e) => {
                rejected_headers += 1;
                diag::record(e);
                return scan::HitAction::Continue;
            }
        };
        let raw = match hive::read_hive(src, offset, &header) {
            Ok(r) => r,
            Err(e) => {
                rejected_hives += 1;
                diag::record(e);
                return scan::HitAction::Continue;
            }
        };
        let resume = offset + raw.recovered_len as u64;
        // another copy of one of its bins, found on its own, says nothing new
        if let Some(l) = loose.as_deref_mut() {
            l.know(&raw.bytes);
        }
        let fp = hive::fingerprint(&header, raw.content_hash);
        let what = format!("{} at {offset:#x} ({} bytes)", header.kind(), raw.recovered_len);
        if known.contains(&fp) {
            matches_extracted += 1;
            diag::record(FaramirError::CarveMatchesExtracted(format!("{label}: {what}")));
            return scan::HitAction::SkipTo(resume);
        }
        if !seen.insert(fp) {
            duplicates += 1;
            diag::record(FaramirError::CarveDuplicate(format!("{label}: {what}")));
            return scan::HitAction::SkipTo(resume);
        }
        match hive::write_carved(out_dir, &label, offset, &header, &raw) {
            Ok(h) => {
                if !h.complete {
                    truncated += 1;
                    diag::record(FaramirError::CarveHiveTruncated(format!(
                        "{label}: {} declared {} bytes, {} recovered ({} bin(s))",
                        what, raw.declared_len, raw.recovered_len, raw.bins
                    )));
                }
                diag::record(FaramirError::CarveHiveRecovered(format!("{label}: {}", h.describe())));
                out!("\t[carved] {}", h.describe());
                pb.set_message(format!("{} hive(s)", hives.len() + 1));
                hives.push(h);
            }
            Err(e) => {
                diag::record(e);
            }
        }
        scan::HitAction::SkipTo(resume)
    };
    let mut on_progress = |offset: u64, _size: u64| {
        pb.set_position(offset);
        if listened && said_at.elapsed() >= crate::progress::CARVING_SAID_EVERY {
            said_at = std::time::Instant::now();
            crate::progress::carving(&label, offset.min(size), size);
        }
    };

    let mut on_block = |offset: u64, bytes: &[u8]| {
        if let Some(t) = text.as_deref_mut() {
            t.block(offset, bytes);
        }
    };
    let mut stats = scan::scan_many(src, &cfg, &[hive::REGF_MAGIC, blockcarve::evtx::CHUNK_MAGIC, hive::HBIN_MAGIC, blockcarve::ntfs::FILE_MAGIC], &mut on_hit, &mut on_progress, Some(&mut on_block));
    pb.finish_and_clear();
    crate::progress::carving(&label, size, size);
    // the records of files that are in a persistence folder are read now that the folders are known
    if let Some(job) = files {
        let records = std::mem::take(&mut job.records);
        job.report = Some(records.finish(src, &job.source, &job.known, job.only.as_deref()));
    }
    // `signatures` is what the summary calls regf signatures
    stats.signatures = stats.signatures.saturating_sub(other_hits);

    report.hives = hives;
    report.stats = stats;
    report.rejected_headers = rejected_headers;
    report.rejected_hives = rejected_hives;
    report.duplicates = duplicates;
    report.matches_extracted = matches_extracted;
    report.truncated = truncated;
    report.stats.stalls = report.stats.stalls.max(src.stalls());
    report
}

/// Open `path` and carve it. Errors opening the source are recorded and yield an empty report.
pub fn carve_path(path: &Path, out_dir: &Path, known: &HashSet<String>) -> CarveReport {
    carve_path_with(path, out_dir, known, Extras::default())
}

/// [`carve_path`], collecting what `extras` asks for and, when it gives a map of the
/// free space, reading only that.
pub fn carve_path_with(path: &Path, out_dir: &Path, known: &HashSet<String>, extras: Extras<'_>) -> CarveReport {
    match open_source(path) {
        Ok(mut src) => match extras.free_only.filter(|map| !map.is_empty()) {
            Some(map) => {
                let mut free = alloc::FreeOnly::new(&mut *src, map);
                let mut report = carve_all(&mut free, out_dir, known, extras);
                report.passed_over = free.passed_over;
                report
            }
            None => carve_all(&mut *src, out_dir, known, extras),
        },
        Err(e) => {
            diag::record(e);
            CarveReport { source: path.display().to_string(), out_dir: out_dir.to_path_buf(), ..Default::default() }
        }
    }
}

/// Human summary line for the console.
pub fn summary_line(r: &CarveReport) -> String {
    let mut parts = vec![format!("{} hive(s) carved", r.hives.len())];
    if r.passed_over > 0 {
        parts.push(format!("{} MB that belong to files not read", r.passed_over >> 20));
    }
    if r.truncated > 0 {
        parts.push(format!("{} truncated", r.truncated));
    }
    if r.matches_extracted > 0 {
        parts.push(format!("{} identical to extracted hives", r.matches_extracted));
    }
    if r.duplicates > 0 {
        parts.push(format!("{} duplicate(s)", r.duplicates));
    }
    if r.rejected_headers > 0 || r.rejected_hives > 0 {
        parts.push(format!("{} signature(s) rejected", r.rejected_headers + r.rejected_hives));
    }
    if r.stats.read_errors > 0 || r.stats.stalls > 0 {
        parts.push(format!("{} read error(s), {} stall(s), {} MB skipped", r.stats.read_errors, r.stats.stalls, r.stats.bytes_skipped >> 20));
    }
    format!(
        "{} ({} MB scanned, {} regf signature(s))",
        parts.join(", "),
        r.stats.bytes_read >> 20,
        r.stats.signatures
    )
}
