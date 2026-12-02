//! Evidence coming in: which of the inputs are disk images, archives or plain
//! folders, and what faramir takes from each.
//!
//! Reading the evidence itself, the formats of disk images, their partitions,
//! file systems, shadow copies and logical volumes, the ext4 journal, archives
//! and triage packages, is the evidencefs crate's. The modules here are
//! faramir's part: the lists of what holds persistence on a Windows or a Linux
//! machine, copied into a staging folder that the parsers read like any
//! mounted evidence.

pub mod archive;
pub mod ext_journal;
pub mod image;
pub mod linux_image;
pub mod triage;

use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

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
        // where this run keeps its temporary files, and only with room to spare there
        let base = crate::resources::temp_root();
        let _ = fs::create_dir_all(&base);
        if crate::resources::RUN_PREFIXES.iter().any(|p| p.trim_end_matches('_') == prefix) {
            crate::resources::wait_for_room(&base).map_err(std::io::Error::other)?;
        }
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
