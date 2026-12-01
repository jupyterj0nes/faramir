//! What an ext4 journal still holds of the persistence surface.
//!
//! A deleted crontab, unit or key is gone from the tree, and a rewritten one
//! shows only its new content; the jbd2 journal keeps, for a while, the
//! directory blocks and the inodes as they were. Reading the journal (its
//! descriptor tags, the copies of inode tables and directory blocks, the
//! extents whose blocks are still free) is the evidencefs crate's
//! (`fs::extjournal`). This module is faramir's part: of everything the
//! journal gives back, the files under the persistence surface, their content
//! taken when it is still there, written beside the volume's staging folder
//! with a manifest that says what each one is.

use std::path::Path;

use evidencefs::fs::extjournal;

use crate::errors::FaramirError;
use crate::windows::diag;

pub use evidencefs::fs::extjournal::{JournalInfo, RecoveredKind};

/// Largest content taken for one recovered file.
pub const MAX_RECOVER_BYTES: u64 = 16 << 20;

/// A file the journal gave back, with its content when its blocks are still free.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredFile {
    pub path: String,
    pub ino: u32,
    pub kind: RecoveredKind,
    /// Journal sequence the inode copy came from (0: directory slack, or the live slot).
    pub seq: u32,
    /// Where the name came from, in words.
    pub source: String,
    pub size: u64,
    pub mtime: u32,
    pub crtime: Option<u32>,
    /// Deletion time from the live inode, when it still carries it.
    pub dtime: Option<u32>,
    pub content: Option<Vec<u8>>,
    /// The old blocks are allocated again; the content was not taken.
    pub blocks_reused: bool,
}

#[derive(Debug, Default, Clone)]
pub struct RecoveryReport {
    pub journal: Option<JournalInfo>,
    pub inode_copies: usize,
    pub dir_copies: usize,
    pub files: Vec<RecoveredFile>,
    pub live_dirs: usize,
}

/// Does this path belong to the persistence surface the Linux techniques read?
pub fn is_persistence_path(path: &str) -> bool {
    use super::linux_image::{HOME_DIRS, HOME_FILES, LINUX_DIRS, LINUX_FILES};
    if LINUX_FILES.contains(&path) {
        return true;
    }
    if LINUX_DIRS.iter().any(|d| path.starts_with(&format!("{d}/"))) {
        return true;
    }
    let home_rel = if let Some(r) = path.strip_prefix("/root/") {
        Some(r)
    } else if let Some(r) = path.strip_prefix("/home/") {
        r.split_once('/').map(|(_, rest)| rest)
    } else {
        None
    };
    match home_rel {
        Some(rel) => HOME_FILES.contains(&rel) || HOME_DIRS.iter().any(|d| rel.starts_with(&format!("{d}/"))),
        None => false,
    }
}

/// Find deleted files and previous versions under the persistence surface of
/// the ext volume `reader` reads.
pub fn recover(reader: evidencefs::SharedReader, label: &str) -> Result<RecoveryReport, FaramirError> {
    let found = extjournal::recover(reader.clone(), None);
    let _ = evidencefs::diag::drain();
    let found = found.map_err(|e| FaramirError::ExtJournalParseError(format!("{label}: {e}")))?;
    let mut report = RecoveryReport { journal: found.journal.clone(), inode_copies: found.inode_copies, dir_copies: found.dir_copies, files: Vec::new(), live_dirs: found.live_dirs };
    for f in found.files.iter().filter(|f| is_persistence_path(&f.path)) {
        // its content, while its blocks are still free and it is of a size these files have
        let content = if f.recoverable && f.size <= MAX_RECOVER_BYTES {
            let mut bytes = Vec::new();
            extjournal::stream(reader.clone(), f, &mut bytes, None).ok().map(|_| bytes)
        } else {
            None
        };
        report.files.push(RecoveredFile {
            path: f.path.clone(),
            ino: f.ino,
            kind: f.kind,
            seq: f.seq,
            source: f.source.clone(),
            size: f.size,
            mtime: f.mtime,
            crtime: f.crtime,
            dtime: f.dtime,
            content,
            blocks_reused: f.blocks_reused,
        });
    }
    let _ = evidencefs::diag::drain();
    Ok(report)
}

/// Unix seconds to the timeline format.
pub fn unix_to_string(secs: u32) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0)
        .map(|d| d.format(crate::windows::techniques::FORMAT_DATE).to_string())
        .unwrap_or_default()
}

/// Manifest entry written next to the recovered files.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub staged: Option<String>,
    pub ino: u32,
    pub kind: String,
    pub source: String,
    pub size: u64,
    pub mtime: String,
    pub crtime: Option<String>,
    pub dtime: Option<String>,
    pub content_recovered: bool,
    pub blocks_reused: bool,
}

pub const MANIFEST_FILE: &str = "faramir_recovered.json";

/// Write recovered files under `out_dir` keeping the original tree (a
/// previous version gets a `.v<seq>` suffix) and a manifest describing them.
pub fn stage(report: &RecoveryReport, out_dir: &Path, label: &str) -> Result<Vec<ManifestEntry>, FaramirError> {
    std::fs::create_dir_all(out_dir).map_err(|e| FaramirError::StagingDirFailed(format!("{}: {e}", out_dir.display())))?;
    let mut entries = Vec::new();
    for f in &report.files {
        // (a recovered name is the image's word: nothing in it leaves `out_dir`)
        let Some(rel) = super::safe_linux_relative(&f.path).map(|p| p.to_string_lossy().to_string()) else { continue };
        // a previous version keeps its file name (the parsers key on it) inside
        // a folder of its own: `_v<seq>_ino<N>/etc/crontab`
        let staged_rel = match f.kind {
            RecoveredKind::Deleted => rel,
            RecoveredKind::PreviousVersion => format!(
                "{}{}{rel}",
                version_dir_name(&f.seq.to_string(), f.ino),
                std::path::MAIN_SEPARATOR_STR
            ),
        };
        let mut staged = None;
        if let Some(c) = &f.content {
            let dest = out_dir.join(&staged_rel);
            if let Some(p) = dest.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            match std::fs::write(&dest, c) {
                Ok(()) => {
                    if let Some(t) = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(f.mtime as u64)) {
                        let _ = std::fs::File::options().write(true).open(&dest).and_then(|fh| fh.set_modified(t));
                    }
                    staged = Some(staged_rel.clone());
                }
                Err(e) => {
                    diag::record(FaramirError::LinuxExtractError(format!("{label}: recovered {} -> {}: {e}", f.path, dest.display())));
                }
            }
        }
        entries.push(ManifestEntry {
            path: f.path.clone(),
            staged,
            ino: f.ino,
            kind: match f.kind {
                RecoveredKind::Deleted => "deleted".into(),
                RecoveredKind::PreviousVersion => "previous_version".into(),
            },
            source: f.source.clone(),
            size: f.size,
            mtime: unix_to_string(f.mtime),
            crtime: f.crtime.map(unix_to_string),
            dtime: f.dtime.map(unix_to_string),
            content_recovered: f.content.is_some(),
            blocks_reused: f.blocks_reused,
        });
    }
    let json = serde_json::to_string_pretty(&entries).map_err(|e| FaramirError::LinuxExtractError(format!("{label}: manifest: {e}")))?;
    std::fs::write(out_dir.join(MANIFEST_FILE), json).map_err(|e| FaramirError::LinuxExtractError(format!("{label}: manifest: {e}")))?;
    Ok(entries)
}

/// Folder a previous version is staged under.
pub fn version_dir_name(seq: &str, ino: u32) -> String {
    format!("_v{seq}_ino{ino}")
}

/// Root to resolve host paths against for a staged entry (the version folder
/// for a previous version, the recovery folder itself for a deleted file).
pub fn staged_root(recovered_dir: &Path, staged: &str) -> std::path::PathBuf {
    match staged.split(['/', '\\']).next() {
        Some(first) if first.starts_with("_v") && first.contains("_ino") => recovered_dir.join(first),
        _ => recovered_dir.to_path_buf(),
    }
}

/// Read a manifest written by [`stage`].
pub fn read_manifest(dir: &Path) -> Option<Vec<ManifestEntry>> {
    let text = std::fs::read_to_string(dir.join(MANIFEST_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}
