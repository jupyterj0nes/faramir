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

/// What was left out of the evidence given, and why: a folder that could not be
/// read, an archive of a kind faramir does not open, a segment of an image
/// whose first segment is not there.
#[derive(Debug, Clone)]
pub struct Note {
    pub path: PathBuf,
    pub why: String,
}

/// What the folders and files given hold that faramir reads, each kind apart,
/// and what was looked at to find it.
#[derive(Debug, Default)]
pub struct Found {
    /// Folders read as they are: loose files, a mounted volume, an unpacked triage.
    pub dirs: Vec<PathBuf>,
    /// Files read as they are (a hive, a raw device).
    pub files: Vec<PathBuf>,
    pub archives: Vec<PathBuf>,
    /// Disk images, the first segment of each.
    pub images: Vec<PathBuf>,
    /// What was left out, and why.
    pub notes: Vec<Note>,
    pub files_seen: u64,
    pub folders_seen: u64,
    /// Why the search of a folder stopped before its end, when it did.
    pub truncated: Option<String>,
}

/// How deep below a folder given with `-d` evidence is looked for.
pub const WALK_DEPTH: usize = 16;
/// How many files and folders of one folder given with `-d` are looked at.
pub const WALK_ENTRIES: u64 = 2_000_000;

const WHY_ARCHIVE_KIND: &str = "an archive of a kind faramir does not open: extract it and give the folder";
const WHY_NO_FIRST_SEGMENT: &str = "a later segment of a disk image whose first segment is not here";
const WHY_UNREADABLE: &str = "a folder that could not be read";

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn name_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path.display().to_string())
}

impl Found {
    /// Nothing faramir reads was found.
    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty() && self.files.is_empty() && self.archives.is_empty() && self.images.is_empty()
    }

    /// One line: `Found: 5 disk images, 1 triage package, 1 folder of loose files (7 files in 2 folders looked at)`.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.images.is_empty() {
            parts.push(plural(self.images.len(), "disk image", "disk images"));
        }
        if !self.archives.is_empty() {
            parts.push(plural(self.archives.len(), "triage package", "triage packages"));
        }
        if !self.dirs.is_empty() {
            parts.push(plural(self.dirs.len(), "folder of loose files", "folders of loose files"));
        }
        if !self.files.is_empty() {
            parts.push(plural(self.files.len(), "file", "files"));
        }
        let mut line = if parts.is_empty() { "Found: nothing faramir reads".to_string() } else { format!("Found: {}", parts.join(", ")) };
        if self.folders_seen > 0 {
            line.push_str(&format!(
                " ({} in {} looked at)",
                plural(self.files_seen as usize, "file", "files"),
                plural(self.folders_seen as usize, "folder", "folders")
            ));
        }
        if !self.notes.is_empty() {
            line.push_str(&format!(" · {} left out", self.notes.len()));
        }
        if self.truncated.is_some() {
            line.push_str(" · the search was cut short");
        }
        line
    }

    /// The same for a program: names of what was found, what was left out and why.
    pub fn json(&self) -> serde_json::Value {
        let names = |v: &[PathBuf]| v.iter().map(|p| name_of(p)).collect::<Vec<_>>();
        serde_json::json!({
            "images": names(&self.images),
            "archives": names(&self.archives),
            "folders": self.dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "files": names(&self.files),
            "left_out": self.notes.iter().map(|n| serde_json::json!({"name": name_of(&n.path), "why": n.why})).collect::<Vec<_>>(),
            "truncated": self.truncated,
            "files_seen": self.files_seen,
            "folders_seen": self.folders_seen,
        })
    }

    fn leave_out(&mut self, path: &Path, why: &str) {
        self.notes.push(Note { path: path.to_path_buf(), why: why.to_string() });
    }
}

/// An archive by its name of a kind faramir does not open (`.7z` and `.rar`
/// are said when they are tried, as archives).
fn is_unopened_archive(path: &Path) -> bool {
    let name = name_of(path).to_lowercase();
    [".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tbz", ".tar.zst", ".tzst", ".cab"].iter().any(|e| name.ends_with(e))
}

/// What the segments of one image have in common: the folder, and the name
/// without what tells one segment from another (`disk.E02` and `disk.E01`,
/// `vm-flat.vmdk`, `vm-s003.vmdk`, `vm-000002.vmdk` and `vm.vmdk`, `raw.002` and `raw.001`).
fn image_set(path: &Path) -> (PathBuf, String) {
    let name = name_of(path).to_lowercase();
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), e.to_string()),
        None => (name.clone(), String::new()),
    };
    let mut key = stem;
    if ext == "vmdk" {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let cut = if key.ends_with("-flat") {
            Some(key.len() - 5)
        } else if key.ends_with("-ctk") {
            Some(key.len() - 4)
        } else {
            let extent = key.rfind("-s").filter(|&p| digits(&key[p + 2..]));
            let snapshot = key.rfind("-0").filter(|&p| key.len() >= p + 7 && digits(&key[p + 1..]));
            extent.or(snapshot)
        };
        if let Some(pos) = cut {
            key.truncate(pos);
        }
    }
    (path.parent().map(Path::to_path_buf).unwrap_or_default(), key)
}

/// Folders of a volume that hold no evidence to find and can be very large or closed.
fn is_system_folder(name: &str, depth: usize) -> bool {
    name.eq_ignore_ascii_case("System Volume Information") || name.eq_ignore_ascii_case("$RECYCLE.BIN") || (depth == 1 && name.starts_with('$'))
}

/// Discovers and classifies evidence targets into direct directories, files, archives, and disk images
pub fn discover_evidence_targets(
    raw_dirs: Option<&[String]>,
    raw_files: Option<&[String]>,
) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let found = find_evidence(raw_dirs, raw_files);
    (found.dirs, found.files, found.archives, found.images)
}

/// What the folders (`-d`) and the files (`-f`) given hold: disk images,
/// archives, and folders and files read as they are. A folder is looked into
/// down to [`WALK_DEPTH`] folders and [`WALK_ENTRIES`] entries, links are not
/// followed, and what is left out is said in `notes` and as a diagnostic.
pub fn find_evidence(raw_dirs: Option<&[String]>, raw_files: Option<&[String]>) -> Found {
    find_within(raw_dirs, raw_files, WALK_DEPTH, WALK_ENTRIES)
}

fn find_within(raw_dirs: Option<&[String]>, raw_files: Option<&[String]>, depth: usize, entries: u64) -> Found {
    let mut found = Found::default();
    // (later segments, to be told apart once every first segment is known)
    let mut later: Vec<PathBuf> = Vec::new();

    if let Some(file_list) = raw_files {
        for f in file_list {
            let path = Path::new(f);
            if crate::carve::is_device_path(path) {
                // a raw device has no usable metadata; the carver sizes it when opening
                found.files.push(path.to_path_buf());
            } else if path.exists() {
                found.files_seen += 1;
                if image::is_supported_image(path) {
                    found.images.push(path.to_path_buf());
                } else if image::is_secondary_image_segment(path) {
                    crate::windows::diag::record(crate::errors::FaramirError::ImageSegmentSkipped(path.display().to_string()));
                    later.push(path.to_path_buf());
                } else if archive::is_supported_archive(path) {
                    found.archives.push(path.to_path_buf());
                } else if is_unopened_archive(path) {
                    crate::windows::diag::record(crate::errors::FaramirError::ArchiveKindNotOpened(path.display().to_string()));
                    found.leave_out(path, WHY_ARCHIVE_KIND);
                } else {
                    found.files.push(path.to_path_buf());
                }
            }
        }
    }

    if let Some(dir_list) = raw_dirs {
        for d in dir_list {
            let path = Path::new(d);
            if path.exists() {
                look_into(path, &mut found, &mut later, depth, entries);
            }
        }
    }

    // a later segment is part of its image when the first one was found; alone, it is left out and said
    let sets: std::collections::HashSet<(PathBuf, String)> = found.images.iter().map(|p| image_set(p)).collect();
    for p in later {
        if !sets.contains(&image_set(&p)) {
            found.leave_out(&p, WHY_NO_FIRST_SEGMENT);
        }
    }
    found
}

/// One folder given with `-d`.
fn look_into(path: &Path, found: &mut Found, later: &mut Vec<PathBuf>, depth: usize, entries: u64) {
    let mut found_packages = false;
    // Loose evidence next to the packages (a mounted volume or a triage
    // folder with a stray zip or image in it) is still evidence.
    let mut loose_at_root = false;
    let mut loose_under: std::collections::HashSet<std::ffi::OsString> = std::collections::HashSet::new();
    // (the folders right under the one given that hold a Windows of their own)
    let mut windows_under: Vec<std::ffi::OsString> = Vec::new();
    let mut seen: u64 = 0;
    let first_of = |p: &Path| p.strip_prefix(path).ok().and_then(|r| r.components().next()).map(|c| c.as_os_str().to_os_string());

    let walk = WalkDir::new(path)
        .follow_links(false)
        .max_depth(depth)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !(e.file_type().is_dir() && is_system_folder(&e.file_name().to_string_lossy(), e.depth())));
    for entry in walk {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                // (a folder that is closed to this user, or gone while it was read: said, not dropped)
                let at = e.path().map(Path::to_path_buf).unwrap_or_else(|| path.to_path_buf());
                crate::windows::diag::record(crate::errors::FaramirError::EvidenceUnreadableFolder(format!("{}: {e}", at.display())));
                found.leave_out(&at, WHY_UNREADABLE);
                continue;
            }
        };
        seen += 1;
        if seen > entries {
            let why = format!("{}: more than {entries} files and folders; what comes after them was not looked at", path.display());
            crate::windows::diag::record(crate::errors::FaramirError::EvidenceWalkTruncated(why.clone()));
            found.truncated = Some(why);
            break;
        }
        let p = entry.path();
        let kind = entry.file_type();
        if kind.is_dir() {
            found.folders_seen += 1;
            if entry.depth() == depth && depth > 0 && found.truncated.is_none() && fs::read_dir(p).map(|mut d| d.next().is_some()).unwrap_or(false) {
                let why = format!("{}: folders more than {depth} levels down were not looked at", path.display());
                crate::windows::diag::record(crate::errors::FaramirError::EvidenceWalkTruncated(why.clone()));
                found.truncated = Some(why);
            }
            // `<host>\Windows\System32\config`, or with the drive between: `<host>\C\Windows\System32\config`
            if (entry.depth() == 4 || entry.depth() == 5) && entry.file_name().eq_ignore_ascii_case("config") {
                let up = |n: usize| p.ancestors().nth(n).and_then(|a| a.file_name()).map(|s| s.to_string_lossy().to_lowercase());
                if up(1).as_deref() == Some("system32") && up(2).as_deref() == Some("windows") {
                    if let Some(first) = first_of(p) {
                        if !windows_under.contains(&first) {
                            windows_under.push(first);
                        }
                    }
                }
            }
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        found.files_seen += 1;
        let is_package_file = image::is_image_file(p) || archive::is_supported_archive(p);
        if !is_package_file {
            let at_root = entry.depth() == 1;
            let first = if at_root { None } else { first_of(p) };
            let known = if at_root { loose_at_root } else { first.as_ref().is_some_and(|f| loose_under.contains(f)) };
            if !known && archive::is_relevant_artifact(&p.to_string_lossy()) {
                match first {
                    Some(f) => {
                        loose_under.insert(f);
                    }
                    None => loose_at_root = true,
                }
            }
        }
        if image::is_supported_image(p) {
            if !found.images.contains(&p.to_path_buf()) {
                found.images.push(p.to_path_buf());
                found_packages = true;
            }
        } else if image::is_secondary_image_segment(p) {
            crate::windows::diag::record(crate::errors::FaramirError::ImageSegmentSkipped(p.display().to_string()));
            later.push(p.to_path_buf());
            found_packages = true;
        } else if archive::is_supported_archive(p) {
            if !found.archives.contains(&p.to_path_buf()) {
                found.archives.push(p.to_path_buf());
                found_packages = true;
            }
        } else if is_unopened_archive(p) {
            crate::windows::diag::record(crate::errors::FaramirError::ArchiveKindNotOpened(p.display().to_string()));
            found.leave_out(p, WHY_ARCHIVE_KIND);
        }
    }

    let found_loose = loose_at_root || !loose_under.is_empty();
    if !found_packages || found_loose {
        // Several machines, a folder each: every one is read as itself, under its
        // own name. Only when nothing loose lies outside them, and never for the
        // volumes of one image (`partition_0`, `partition_1_vss_2`): those are one host.
        let staged = |n: &std::ffi::OsString| n.to_string_lossy().to_lowercase().starts_with("partition_");
        let apart = windows_under.len() >= 2 && !loose_at_root && loose_under.iter().all(|l| windows_under.contains(l)) && !windows_under.iter().any(staged);
        if apart {
            windows_under.sort();
            for name in windows_under {
                let dir = path.join(name);
                if !found.dirs.contains(&dir) {
                    found.dirs.push(dir);
                }
            }
        } else if !found.dirs.contains(&path.to_path_buf()) {
            found.dirs.push(path.to_path_buf());
        }
    }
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

#[cfg(test)]
mod find_tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(name: &str) -> Tmp {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("faramir_find_{name}_{}_{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
        fn file(&self, rel: &str) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"x").unwrap();
            p
        }
        fn arg(&self) -> Vec<String> {
            vec![self.0.to_string_lossy().to_string()]
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn names(v: &[PathBuf]) -> Vec<String> {
        let mut n: Vec<String> = v.iter().map(|p| name_of(p)).collect();
        n.sort();
        n
    }

    #[test]
    fn a_folder_gives_its_images_its_archives_and_itself_when_loose_files_lie_in_it() {
        let t = Tmp::new("kinds");
        t.file("a/disk.E01");
        t.file("a/disk.E02");
        t.file("b/triage.zip");
        t.file("c/etc/crontab");
        let f = find_evidence(Some(&t.arg()), None);
        assert_eq!(names(&f.images), ["disk.E01"]);
        assert_eq!(names(&f.archives), ["triage.zip"]);
        assert_eq!(f.dirs, std::slice::from_ref(&t.0));
        // the second segment is part of the image that was found: not a note
        assert!(f.notes.is_empty(), "{:?}", f.notes);
        assert_eq!((f.files_seen, f.truncated.is_none()), (4, true));
        assert!(f.folders_seen >= 5);
        assert!(!f.is_empty());
    }

    #[test]
    fn a_folder_of_packages_alone_is_not_read_as_loose_files() {
        let t = Tmp::new("packages");
        t.file("disk.E01");
        t.file("triage.tar.gz");
        let f = find_evidence(Some(&t.arg()), None);
        assert!(f.dirs.is_empty());
        assert_eq!((f.images.len(), f.archives.len()), (1, 1));
    }

    #[test]
    fn the_old_call_gives_the_same_four_lists() {
        let t = Tmp::new("tuple");
        t.file("disk.E01");
        t.file("triage.zip");
        t.file("etc/crontab");
        let hive = t.file("apart/SOFTWARE");
        let f = find_evidence(Some(&t.arg()), Some(&[hive.to_string_lossy().to_string()]));
        let (dirs, files, archives, images) = discover_evidence_targets(Some(&t.arg()), Some(&[hive.to_string_lossy().to_string()]));
        assert_eq!((dirs, files, archives, images), (f.dirs, f.files, f.archives, f.images));
    }

    #[test]
    fn a_later_segment_without_its_first_is_left_out_and_said() {
        let t = Tmp::new("segment");
        t.file("lost.E02");
        t.file("here.E01");
        t.file("here.E02");
        let f = find_evidence(Some(&t.arg()), None);
        assert_eq!(names(&f.images), ["here.E01"]);
        let mut left: Vec<String> = f.notes.iter().map(|n| name_of(&n.path)).collect();
        left.sort();
        assert_eq!(left, ["lost.E02"]);
        assert!(f.notes.iter().all(|n| n.why == WHY_NO_FIRST_SEGMENT));
        // given as files, the same
        let alone = find_evidence(None, Some(&[t.0.join("lost.E02").to_string_lossy().to_string()]));
        assert_eq!((alone.notes.len(), alone.is_empty()), (1, true));
    }

    #[test]
    fn the_segments_of_one_image_are_known_by_their_name() {
        let set = |n: &str| image_set(Path::new(n)).1;
        assert_eq!(set("Disk.E01"), set("disk.E02"));
        assert_eq!(set("disk.e01"), set("disk.EAB"));
        assert_eq!(set("vm.vmdk"), set("vm-flat.vmdk"));
        assert_eq!(set("vm.vmdk"), set("vm-s003.vmdk"));
        assert_eq!(set("vm.vmdk"), set("vm-000002.vmdk"));
        assert_eq!(set("raw.001"), set("raw.002"));
        assert_ne!(set("one.E01"), set("other.E02"));
        // a name that only looks like a part keeps its own
        assert_eq!(set("web-server.vmdk"), "web-server");
    }

    #[test]
    fn an_archive_of_a_kind_that_is_not_opened_is_left_out_and_said() {
        let t = Tmp::new("unopened");
        for n in ["a.tar.xz", "b.txz", "c.tar.bz2", "d.tbz2", "e.tar.zst", "f.CAB"] {
            t.file(n);
        }
        t.file("g.zip");
        t.file("h.7z");
        let f = find_evidence(Some(&t.arg()), None);
        assert_eq!(f.notes.len(), 6, "{:?}", f.notes);
        assert!(f.notes.iter().all(|n| n.why == WHY_ARCHIVE_KIND));
        // .zip is opened, and .7z is said when it is tried
        assert_eq!(names(&f.archives), ["g.zip", "h.7z"]);
        let given = find_evidence(None, Some(&[t.0.join("a.tar.xz").to_string_lossy().to_string()]));
        assert_eq!((given.notes.len(), given.files.len()), (1, 0));
    }

    #[test]
    fn the_folders_a_volume_keeps_for_itself_are_not_looked_into() {
        let t = Tmp::new("system");
        t.file("System Volume Information/disk.E01");
        t.file("$RECYCLE.BIN/S-1-5-21/triage.zip");
        t.file("$Extend/other.E01");
        t.file("deep/$RECYCLE.BIN/again.zip");
        // a `$` folder further down is somebody's folder
        t.file("data/$backup/kept.zip");
        let f = find_evidence(Some(&t.arg()), None);
        assert!(f.images.is_empty(), "{:?}", f.images);
        assert_eq!(names(&f.archives), ["kept.zip"]);
    }

    #[test]
    fn a_folder_deeper_than_the_limit_is_said_not_read() {
        let t = Tmp::new("depth");
        t.file("a/near.zip");
        t.file("a/b/c/far.zip");
        let f = find_within(Some(&t.arg()), None, 2, WALK_ENTRIES);
        assert_eq!(names(&f.archives), ["near.zip"]);
        let why = f.truncated.clone().expect("said");
        assert!(why.contains("2 levels"), "{why}");
        assert!(f.summary().ends_with("the search was cut short"), "{}", f.summary());
        // with room, nothing is cut
        let whole = find_within(Some(&t.arg()), None, 16, WALK_ENTRIES);
        assert_eq!((whole.archives.len(), whole.truncated), (2, None));
    }

    #[test]
    fn more_entries_than_the_limit_stop_the_search_and_it_is_said() {
        let t = Tmp::new("entries");
        for i in 0..20 {
            t.file(&format!("f{i:02}.zip"));
        }
        let f = find_within(Some(&t.arg()), None, 16, 5);
        assert!(f.archives.len() < 20);
        assert!(f.truncated.as_deref().is_some_and(|w| w.contains("more than 5")), "{:?}", f.truncated);
        assert_eq!(f.json()["truncated"].as_str(), f.truncated.as_deref());
    }

    #[test]
    fn several_machines_a_folder_each_are_read_each_as_itself() {
        let t = Tmp::new("hosts");
        t.file("HOSTA/Windows/System32/config/SOFTWARE");
        t.file("HOSTB/C/Windows/System32/config/SYSTEM");
        let f = find_evidence(Some(&t.arg()), None);
        assert_eq!(f.dirs, [t.0.join("HOSTA"), t.0.join("HOSTB")]);
        // one machine: the folder given, as before
        let one = Tmp::new("host");
        one.file("Windows/System32/config/SOFTWARE");
        assert_eq!(find_evidence(Some(&one.arg()), None).dirs, std::slice::from_ref(&one.0));
        // the volumes of one image are one host
        let staged = Tmp::new("staged");
        staged.file("partition_0/Windows/System32/config/SOFTWARE");
        staged.file("partition_1/Windows/System32/config/SOFTWARE");
        assert_eq!(find_evidence(Some(&staged.arg()), None).dirs, std::slice::from_ref(&staged.0));
        // loose evidence beside the machines keeps the folder whole
        let mixed = Tmp::new("mixed");
        mixed.file("HOSTA/Windows/System32/config/SOFTWARE");
        mixed.file("HOSTB/Windows/System32/config/SOFTWARE");
        mixed.file("linux/etc/crontab");
        assert_eq!(find_evidence(Some(&mixed.arg()), None).dirs, std::slice::from_ref(&mixed.0));
    }

    #[test]
    fn the_summary_counts_each_kind_in_words() {
        let mut f = Found::default();
        assert_eq!(f.summary(), "Found: nothing faramir reads");
        assert!(f.is_empty());
        f.images = vec![PathBuf::from("a.E01")];
        f.archives = vec![PathBuf::from("t.zip")];
        f.dirs = vec![PathBuf::from("loose")];
        f.files = vec![PathBuf::from("SOFTWARE")];
        f.files_seen = 1;
        f.folders_seen = 1;
        assert_eq!(f.summary(), "Found: 1 disk image, 1 triage package, 1 folder of loose files, 1 file (1 file in 1 folder looked at)");
        f.images.push(PathBuf::from("b.E01"));
        f.archives.push(PathBuf::from("u.zip"));
        f.dirs.push(PathBuf::from("more"));
        f.files.push(PathBuf::from("SYSTEM"));
        f.files_seen = 7;
        f.folders_seen = 2;
        f.leave_out(Path::new("x.cab"), WHY_ARCHIVE_KIND);
        assert_eq!(
            f.summary(),
            "Found: 2 disk images, 2 triage packages, 2 folders of loose files, 2 files (7 files in 2 folders looked at) · 1 left out"
        );
    }

    #[test]
    fn the_inventory_for_a_program_names_what_was_found_and_what_was_left_out() {
        let t = Tmp::new("json");
        t.file("img/disk.E01");
        t.file("pkg/triage.zip");
        t.file("pkg/old.cab");
        t.file("etc/crontab");
        let j = find_evidence(Some(&t.arg()), None).json();
        assert_eq!(j["images"], serde_json::json!(["disk.E01"]));
        assert_eq!(j["archives"], serde_json::json!(["triage.zip"]));
        assert_eq!(j["folders"], serde_json::json!([t.0.display().to_string()]));
        assert_eq!(j["files"], serde_json::json!([]));
        assert_eq!(j["left_out"], serde_json::json!([{"name": "old.cab", "why": WHY_ARCHIVE_KIND}]));
        assert!(j["truncated"].is_null());
        assert_eq!(j["files_seen"], 4);
        assert!(j["folders_seen"].as_u64().unwrap() >= 4);
    }
}
