pub mod archive;
pub mod ext_journal;
pub mod image;
pub mod linux_image;
pub mod triage;
pub mod qcow2;
pub mod vhd;
pub mod vmdk;
pub mod xfs_image;

use chrono::Local;
use indicatif::{ProgressBar, ProgressStyle};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use crate::ingest::archive::{inspect_triage_archive, is_supported_archive, unpack_archive_recursive};
use crate::ingest::image::{is_supported_image, unpack_disk_image};

/// Prints a message with the time, unless the run is silent
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[FARAMIR {}] {}", timestamp, message);
    }
}

/// Holds the discovered evidence targets and managed temporary extraction folders
pub struct EvidenceWorkspace {
    pub directories: Vec<String>,
    pub files: Vec<String>,
    temp_dir: Option<PathBuf>,
}

impl EvidenceWorkspace {
    /// Cleans up any temporary staging directory created during extraction
    pub fn cleanup(&mut self) {
        if let Some(ref dir) = self.temp_dir {
            if dir.exists() {
                let _ = fs::remove_dir_all(dir);
            }
        }
        self.temp_dir = None;
    }
}

impl Drop for EvidenceWorkspace {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Discovers and classifies evidence targets into direct directories, files, archives, and disk images
pub fn discover_evidence_targets(
    raw_dirs: Option<&[String]>,
    raw_files: Option<&[String]>,
) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut direct_dirs = Vec::new();
    let mut direct_files = Vec::new();
    let mut archives = Vec::new();
    let mut images = Vec::new();

    if let Some(file_list) = raw_files {
        for f in file_list {
            let path = Path::new(f);
            if crate::carve::is_device_path(path) {
                // a raw device has no usable metadata; the carver sizes it when opening
                direct_files.push(path.to_path_buf());
            } else if path.exists() {
                if image::is_supported_image(path) {
                    images.push(path.to_path_buf());
                } else if image::is_secondary_image_segment(path) {
                    crate::windows::diag::record(crate::errors::FaramirError::ImageSegmentSkipped(path.display().to_string()));
                } else if archive::is_supported_archive(path) {
                    archives.push(path.to_path_buf());
                } else {
                    direct_files.push(path.to_path_buf());
                }
            }
        }
    }

    if let Some(dir_list) = raw_dirs {
        for d in dir_list {
            let path = Path::new(d);
            if path.exists() {
                let mut found_packages = false;
                // Loose evidence next to the packages (a mounted volume or a triage
                // folder with a stray zip or image in it) is still evidence.
                let mut found_loose = false;
                for entry in WalkDir::new(path).into_iter().flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        if !found_loose && !image::is_image_file(p) && !archive::is_supported_archive(p) && archive::is_relevant_artifact(&p.to_string_lossy()) {
                            found_loose = true;
                        }
                        if image::is_supported_image(p) {
                            if !images.contains(&p.to_path_buf()) {
                                images.push(p.to_path_buf());
                                found_packages = true;
                            }
                        } else if image::is_secondary_image_segment(p) {
                            crate::windows::diag::record(crate::errors::FaramirError::ImageSegmentSkipped(p.display().to_string()));
                            found_packages = true;
                        } else if archive::is_supported_archive(p) && !archives.contains(&p.to_path_buf()) {
                            archives.push(p.to_path_buf());
                            found_packages = true;
                        }
                    }
                }
                if !found_packages || found_loose {
                    direct_dirs.push(path.to_path_buf());
                }
            }
        }
    }

    (direct_dirs, direct_files, archives, images)
}

/// Prepares and expands evidence targets by unpacking forensic archives, triage collections, and disk images
pub fn prepare_evidence(
    raw_dirs: Option<&[String]>,
    raw_files: Option<&[String]>,
    silent: bool,
) -> Result<EvidenceWorkspace, Box<dyn std::error::Error>> {
    let mut directories = Vec::new();
    let mut files = Vec::new();
    let mut archives_to_extract = Vec::new();
    let mut images_to_extract = Vec::new();

    // 1. Inspect direct files
    if let Some(file_list) = raw_files {
        for f in file_list {
            let path = Path::new(f);
            if path.exists() {
                if is_supported_image(path) {
                    images_to_extract.push(path.to_path_buf());
                } else if is_supported_archive(path) {
                    archives_to_extract.push(path.to_path_buf());
                } else {
                    files.push(f.clone());
                }
            }
        }
    }

    // 2. Inspect directories
    if let Some(dir_list) = raw_dirs {
        for d in dir_list {
            let path = Path::new(d);
            if path.exists() {
                directories.push(d.clone());

                // Scan directory for archive packages and disk images
                for entry in WalkDir::new(path).into_iter().flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        if is_supported_image(p) {
                            if !images_to_extract.contains(&p.to_path_buf()) {
                                images_to_extract.push(p.to_path_buf());
                            }
                        } else if is_supported_archive(p) && !archives_to_extract.contains(&p.to_path_buf()) {
                            archives_to_extract.push(p.to_path_buf());
                        }
                    }
                }
            }
        }
    }

    // 3. Staging directory setup if archives or images need extraction
    let mut temp_staging_dir: Option<PathBuf> = None;

    if !archives_to_extract.is_empty() || !images_to_extract.is_empty() {
        let unique_id = format!("caarea_ingest_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
        let staging = env::temp_dir().join(unique_id);
        fs::create_dir_all(&staging)?;
        temp_staging_dir = Some(staging.clone());

        // Process forensic disk images
        if !images_to_extract.is_empty() {
            log_message(
                silent,
                &format!("💿 Discovered {} forensic disk image(s). Parsing NTFS & VSS...", images_to_extract.len()),
            );

            for img in images_to_extract {
                match unpack_disk_image(&img, &staging, silent) {
                    Ok(extracted_dir) => {
                        directories.push(extracted_dir.to_string_lossy().to_string());
                    }
                    Err(e) => {
                        log_message(
                            silent,
                            &format!("⚠️ Warning: Failed to extract artifacts from disk image {}: {}", img.display(), e),
                        );
                    }
                }
            }
        }

        // Process forensic archives and triages
        if !archives_to_extract.is_empty() {
            log_message(
                silent,
                &format!("📦 Discovered {} forensic archive(s) / triage packages. Staging artifacts...", archives_to_extract.len()),
            );

            let pb = if !silent && archives_to_extract.len() > 1 {
                let p = ProgressBar::new(archives_to_extract.len() as u64);
                p.set_style(
                    ProgressStyle::default_bar()
                        .template("[{elapsed_precise}] {bar:40.green/blue} {pos}/{len} Staging forensic archives: {msg}")
                        .unwrap(),
                );
                Some(p)
            } else {
                None
            };

            for archive in &archives_to_extract {
                let name = archive.file_name().unwrap_or_default().to_string_lossy();
                if let Some(ref p) = pb {
                    p.set_message(name.to_string());
                }

                if let Some(info) = inspect_triage_archive(archive) {
                    let host_str = info
                        .hostname
                        .as_deref()
                        .map(|h| format!(" [host: {}]", h))
                        .unwrap_or_default();

                    log_message(
                        silent,
                        &format!(
                            "  ├─ Triage detected: [{}] {}{}",
                            info.kind.label(),
                            name,
                            host_str
                        ),
                    );
                }

                match unpack_archive_recursive(archive, &staging, silent) {
                    Ok(extracted_paths) => {
                        for p in extracted_paths {
                            directories.push(p.to_string_lossy().to_string());
                        }
                    }
                    Err(e) => {
                        log_message(
                            silent,
                            &format!("⚠️ Warning: Failed to extract archive {}: {}", archive.display(), e),
                        );
                    }
                }

                if let Some(ref p) = pb {
                    p.inc(1);
                }
            }

            if let Some(p) = pb {
                p.finish_with_message("Staging complete");
            }
        }
    }

    Ok(EvidenceWorkspace {
        directories,
        files,
        temp_dir: temp_staging_dir,
    })
}

// ─── names that come from the evidence ───────────────────────────────────────

/// One file name as the evidence gives it (an NTFS index entry, an ext4 or XFS
/// directory entry), made harmless as one component of a path on this machine:
/// never empty, `.` or `..`, and with no character that separates components
/// here. An image or an archive is hostile input; a name such as
/// `..\..\Start Menu\Programs\Startup\x.bat` must not leave the staging folder.
pub(crate) fn safe_name(name: &str) -> Option<String> {
    let bad = |c: char| c == '/' || c == '\0' || c.is_control() || (cfg!(windows) && matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'));
    let clean: String = name.chars().map(|c| if bad(c) { '_' } else { c }).collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        return None;
    }
    Some(clean)
}

/// A path as an archive names it, or as the host had it, made relative and
/// harmless: both slashes separate, a root, a drive and every `..` are dropped,
/// each component goes through [`safe_name`]. `None` when nothing is left.
pub(crate) fn safe_relative(path: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.split(['/', '\\']) {
        if comp.is_empty() || comp == "." || comp == ".." {
            continue;
        }
        // `C:` and the like: the colon is gone, the letter stays as a folder
        let comp = comp.replace([':', '*', '?', '"', '<', '>', '|'], "_");
        if let Some(c) = safe_name(&comp) {
            out.push(c);
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// A path of a Linux file system made relative and harmless: only `/`
/// separates (a backslash is part of a name there, and is replaced where this
/// machine would take it for a separator).
pub(crate) fn safe_linux_relative(path: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.split('/') {
        if let Some(c) = safe_name(comp) {
            out.push(c);
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// A staging folder of this run in the temp directory: created new (a folder
/// that is already there is never taken: somebody else made it), private to
/// the user where the system has modes, and removed when dropped, also when the
/// work on its target panics.
pub struct Staging {
    path: PathBuf,
}

impl Staging {
    pub fn new(prefix: &str) -> std::io::Result<Staging> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = env::temp_dir();
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let mut last = None;
        for _ in 0..64 {
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = base.join(format!("{prefix}_{}_{nanos:08x}_{n}", std::process::id()));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Staging { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("no free staging folder name")))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn names_from_evidence_cannot_leave_the_staging_folder() {
        assert_eq!(safe_name(".."), None);
        assert_eq!(safe_name("."), None);
        assert_eq!(safe_name(""), None);
        assert_eq!(safe_name("a/b").as_deref(), Some("a_b"));
        assert_eq!(safe_name("NTUSER.DAT").as_deref(), Some("NTUSER.DAT"));
        if cfg!(windows) {
            assert_eq!(safe_name("..\\..\\x").as_deref(), Some(".._.._x"));
            assert_eq!(safe_name("C:evil").as_deref(), Some("C_evil"));
        }
        for hostile in ["/etc/cron.d/x", "\\Windows\\x", "C:\\Windows\\x", "\\\\server\\share\\x", "../../x", "a/../../x", "..\\..\\x", "./a/./b"] {
            let p = safe_relative(hostile).unwrap();
            assert!(p.is_relative(), "{hostile} -> {}", p.display());
            assert!(!p.has_root(), "{hostile}");
            assert!(p.components().all(|c| matches!(c, std::path::Component::Normal(_))), "{hostile} -> {}", p.display());
            let joined = Path::new("staging").join(&p);
            assert!(joined.starts_with("staging"), "{hostile} -> {}", joined.display());
        }
        assert_eq!(safe_relative("C:\\Windows\\System32\\config\\SOFTWARE").unwrap(), ["C_", "Windows", "System32", "config", "SOFTWARE"].iter().collect::<PathBuf>());
        assert_eq!(safe_relative("///"), None);
        assert_eq!(safe_relative(".."), None);
        let l = safe_linux_relative("/etc/systemd/system/../x").unwrap();
        assert!(l.components().all(|c| matches!(c, std::path::Component::Normal(_))));
        assert_eq!(l, ["etc", "systemd", "system", "x"].iter().collect::<PathBuf>());
    }

    #[test]
    fn a_staging_folder_is_new_and_goes_away() {
        let (a, b) = (Staging::new("faramir_test").unwrap(), Staging::new("faramir_test").unwrap());
        assert_ne!(a.path(), b.path());
        assert!(a.path().is_dir() && b.path().is_dir());
        std::fs::write(a.path().join("x"), b"x").unwrap();
        let gone = a.path().to_path_buf();
        drop(a);
        assert!(!gone.exists());
        // a folder somebody else left under a name is not taken
        let r = std::panic::catch_unwind(|| {
            let s = Staging::new("faramir_test").unwrap();
            let p = s.path().to_path_buf();
            assert!(p.is_dir());
            panic!("{}", p.display());
        });
        let msg = r.unwrap_err().downcast::<String>().unwrap();
        assert!(!Path::new(msg.as_str()).exists(), "removed when the work panics");
    }
}
