//! Disk images: which files are images, and what faramir takes from one.

use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};

/// Prints a message with the time, unless the run is silent
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[FARAMIR {}] {}", timestamp, message);
    }
}

/// An EWF segment extension: `e01`..`e99` / `ex01`..
fn is_ewf_segment_ext(ext: &str) -> bool {
    let b = ext.as_bytes();
    (b.len() == 3 && b[0] == b'e' && b[1].is_ascii_digit() && b[2].is_ascii_alphanumeric())
        || (b.len() == 4 && b[0] == b'e' && b[1] == b'x' && b[2].is_ascii_alphanumeric() && b[3].is_ascii_alphanumeric())
}

/// Any file that belongs to a forensic image set, first segment or not.
pub fn is_image_file(path: &Path) -> bool {
    let filename = match path.file_name() {
        Some(n) => n.to_string_lossy().to_lowercase(),
        None => return false,
    };
    let Some((_, ext)) = filename.rsplit_once('.') else { return false };
    matches!(ext, "e01" | "ex01" | "vmdk" | "vhd" | "vhdx" | "qcow2" | "qcow" | "dd" | "raw" | "img")
        || is_ewf_segment_ext(ext)
        || (ext.len() == 3 && ext.bytes().all(|b| b.is_ascii_digit()))
}

/// Is this the FIRST segment of an image set, the one to feed the pipeline?
/// `.E01` / `.Ex01`, the VMDK descriptor, `.vhd(x)`, `.qcow2`, `.dd/.raw/.img`, `.001`.
/// Secondary EWF segments, VMDK `-flat` / `-ctk` / `-sNNN` extents, VMware
/// snapshots (`-000001.vmdk`) and split-raw continuations (`.002`…) are not.
pub fn is_primary_image_segment(path: &Path) -> bool {
    let filename = match path.file_name() {
        Some(n) => n.to_string_lossy().to_lowercase(),
        None => return false,
    };
    if filename.ends_with(".e01") || filename.ends_with(".ex01") {
        return true;
    }
    if let Some((_, ext)) = filename.rsplit_once('.') {
        if is_ewf_segment_ext(ext) {
            return false;
        }
    }
    if let Some(stem) = filename.strip_suffix(".vmdk") {
        if stem.ends_with("-ctk") {
            return false;
        }
        // a part of a disk is read through the disk it is a part of; when that disk
        // is not beside it, the part is all there is and is read for what it holds
        return match vmdk_part_of(stem) {
            Some((base, first)) => first && path.is_file() && !path.with_file_name(format!("{base}.vmdk")).exists() && !path.with_file_name(format!("{base}.VMDK")).exists(),
            None => true,
        };
    }
    if filename.ends_with(".vhd") || filename.ends_with(".vhdx") {
        return true;
    }
    // QEMU disks: one file each (an overlay reads its backing file by itself)
    if filename.ends_with(".qcow2") || filename.ends_with(".qcow") {
        return true;
    }
    if filename.ends_with(".dd") || filename.ends_with(".raw") || filename.ends_with(".img") || filename.ends_with(".001") {
        return true;
    }
    false
}

/// The disk a VMDK file is a part of, from its name alone (lower case, without
/// `.vmdk`), and whether the part is one a reader can start from when the disk
/// itself is not there: `web-flat` and `web-s001` are parts of `web` that hold its
/// start, `web-s002` one that does not, `web-000001` a snapshot of `web` (the
/// reader says it needs its parent). `None` for a name that is a disk of its own.
pub fn vmdk_part_of(stem: &str) -> Option<(&str, bool)> {
    if let Some(base) = stem.strip_suffix("-flat") {
        return Some((base, true));
    }
    if let Some(pos) = stem.rfind("-s") {
        let a = &stem[pos + 2..];
        if !a.is_empty() && a.chars().all(|c| c.is_ascii_digit()) {
            return Some((&stem[..pos], a.trim_start_matches('0') == "1"));
        }
    }
    if let Some(pos) = stem.rfind("-0") {
        let a = &stem[pos + 1..];
        if a.as_bytes().get(..6).is_some_and(|d| d.iter().all(u8::is_ascii_digit)) {
            return Some((&stem[..pos], true));
        }
    }
    None
}

/// Extensions of files that are never read as a disk image, whatever their first
/// bytes look like: disks of kinds no reader here opens (a differencing `.avhdx`,
/// `.iso`, `.vdi`), memory and its saved states, captures, logs, archives, media,
/// documents, programs. Their content is not looked at.
const NOT_IMAGES: [&str; 76] = [
    "avhdx", "avhd", "iso", "vdi", "hdd", "mem", "dmp", "mdmp", "hdmp", "vmem", "vmsn", "vmss", "vmsd", "vmx", "vmxf", "nvram", "lime", "pcap", "pcapng", "cap", "evtx", "evt", "etl", "log", "txt",
    "csv", "tsv", "json", "jsonl", "xml", "yaml", "yml", "zip", "7z", "rar", "gz", "tgz", "tar", "xz", "bz2", "zst", "cab", "jar", "apk", "msi", "exe", "dll", "sys", "mp4", "mkv", "avi", "mov", "wmv",
    "mp3", "wav", "flac", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "odt", "ods", "pst", "ost",
];

/// A file whose name says it is something else than a disk image: its content
/// is never sniffed (a 4 GB memory dump or a `.avhdx` would otherwise be opened,
/// and fail as an image).
pub fn never_an_image(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_lowercase()) else { return true };
    match name.rsplit_once('.') {
        Some((_, ext)) => NOT_IMAGES.contains(&ext),
        None => false,
    }
}

/// Checks if a file path is a supported forensic disk image (first segment
/// only): by its name, or, for a file whose name is not an image name (no
/// extension, as cloud snapshots come, or another one), by its content.
/// A name on the list of what is never an image is not looked into.
pub fn is_supported_image(path: &Path) -> bool {
    is_primary_image_segment(path) || (!is_image_file(path) && !never_an_image(path) && sniff_image_kind(path).is_some())
}

pub use evidencefs::source::ImageKind;

/// Smallest file the content check considers: no disk or volume is smaller.
pub const SNIFF_MIN_SIZE: u64 = evidencefs::source::RAW_SNIFF_MIN_SIZE;

/// What the content of a file says it is, whatever the file is called: a
/// container by its signature (EWF, VHD with its footer at the start or at the
/// end, VHDX, VMDK, QCOW2), a raw copy by what a disk or a volume starts with (a
/// GPT header, an MBR with a valid partition entry, an NTFS boot sector, an ext
/// or XFS superblock, an LVM label). `None` when nothing says disk image, and
/// for files under [`SNIFF_MIN_SIZE`]. The check is the evidencefs crate's.
pub fn sniff_image_kind(path: &Path) -> Option<ImageKind> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < SNIFF_MIN_SIZE {
        return None;
    }
    evidencefs::source::sniff_image(path).or_else(|| evidencefs::source::sniff_raw(path).then_some(ImageKind::Raw))
}

/// The reader an image is opened with: what its content says, else what its
/// name says, else a raw copy. A `.vhd` that is a plain raw disk opens as raw;
/// a fixed VHD named `.dd`, or with no extension at all, opens as a VHD.
pub fn image_kind(path: &Path) -> ImageKind {
    sniff_image_kind(path).or_else(|| evidencefs::source::kind_by_extension(path)).unwrap_or(ImageKind::Raw)
}

/// Opens a disk image with the readers of the evidencefs crate (EWF, raw and
/// split raw, VHD, VHDX, VMDK, QCOW2 with its backing files), and says what
/// went wrong under faramir's codes: an image that lacks a part of itself (an
/// extent, a parent or backing disk, a segment) is incomplete; any other
/// failure is of the format's reader.
pub fn open_image(path: &Path) -> Result<evidencefs::Image, crate::errors::FaramirError> {
    use crate::errors::FaramirError as F;
    evidencefs::diag::set_quiet(true);
    let opened = evidencefs::source::open_image(path);
    let notes = evidencefs::diag::drain();
    match opened {
        Ok(image) => {
            // opened, with a part that is not all there: said, and the reading goes on
            for d in notes.iter().filter(|d| d.severity != evidencefs::Severity::Info && lacks_a_part(d.code.name)) {
                crate::windows::diag::record(F::ImageIncomplete(format!("{}: {}", path.display(), d.message)));
            }
            Ok(image)
        }
        Err(e) => Err(image_error(path, e)),
    }
}

/// A code of the readers that says a part of the image is not there: an extent,
/// a parent or backing disk, a segment, the end of the file.
fn lacks_a_part(name: &str) -> bool {
    ["MISSING", "PARENT", "DIFFERENCING", "BACKING", "PARTIAL", "FILEPART", "PAST_END", "LOG_PENDING", "SEGMENT_GAP", "TRUNCATED"].iter().any(|w| name.contains(w))
}

/// An error of the readers under faramir's code for it.
fn image_error(path: &Path, e: evidencefs::Error) -> crate::errors::FaramirError {
    use crate::errors::FaramirError as F;
    let msg = format!("{}: {e}", path.display());
    let name = e.code.name;
    if lacks_a_part(name) {
        F::ImageIncomplete(msg)
    } else if name.starts_with("VMDK") {
        F::VmdkOpenFailed(msg)
    } else if name.starts_with("VHD") || name.starts_with("QCOW") {
        F::VhdOpenFailed(msg)
    } else if evidencefs::source::kind_by_extension(path) == Some(ImageKind::Ewf) || evidencefs::source::sniff_image(path) == Some(ImageKind::Ewf) {
        F::EwfInitFailed(msg)
    } else {
        F::ImageOpenFailed(msg)
    }
}

/// `true` when the file is part of an image set but not its first segment.
pub fn is_secondary_image_segment(path: &Path) -> bool {
    is_image_file(path) && !is_primary_image_segment(path)
}

// ─── what is taken from a volume ─────────────────────────────────────────────
//
// The image, its partitions, its shadow copies, its logical volumes and the
// file systems in them are read by the evidencefs crate: `Evidence::open`
// hands each one over as a mount, a file system read in place. What is here is
// faramir's part: which files of each volume hold persistence, copied into a
// staging folder the parsers then read like any mounted evidence.

use evidencefs::{Entry, EntryKind, FileSystem};

/// Name of the staging folder for a partition or one of its shadow copies.
pub fn partition_dir_name(part_idx: usize, vss_store: Option<usize>) -> String {
    match vss_store {
        Some(s) => format!("partition_{part_idx}_vss_{s}"),
        None => format!("partition_{part_idx}"),
    }
}

/// Folder of a staged volume that holds its scheduled tasks (`Windows\System32\Tasks`).
pub const STAGED_TASKS_DIR: &str = "System32_Tasks";

/// Sidecar written next to the artifacts of a shadow copy.
pub const VSS_INFO_FILE: &str = "VSS_INFO.txt";

/// No hive, task or script is this large; a sparse stream that declares
/// terabytes would otherwise fill the temp drive with zeros.
const MAX_WINDOWS_FILE_BYTES: u64 = 8 << 30;

/// How deep a folder taken whole is followed (the Tasks tree, a Startup
/// folder): a damaged or crafted index can name an ancestor as a child.
const MAX_DUMP_DEPTH: usize = 16;

/// The entries of a folder of the volume that are really there: nothing when
/// the folder is not, no deleted entry, no metafile (`$…`), and every name made
/// harmless as a component of a path on this machine.
fn listing(fs: &dyn FileSystem, dir: &str) -> Vec<(String, Entry)> {
    fs.read_dir(dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| !e.deleted && e.name != "." && e.name != ".." && !e.name.starts_with('$'))
        .filter_map(|e| super::safe_name(&e.name).map(|n| (n, e)))
        .collect()
}

/// What could not be copied out of the image being read on this thread: the files
/// the staging folder refused (no room, a path it does not take), the files the
/// volume would not give whole, and whether the first refusal was said already.
#[derive(Default)]
struct NotCopied {
    not_written: usize,
    not_read: usize,
    first_unread: Option<String>,
}

thread_local! {
    static NOT_COPIED: std::cell::RefCell<NotCopied> = std::cell::RefCell::new(NotCopied::default());
}

/// Whether an error of the copy is of the writing side: the folder or the file
/// could not be made, or the temporary disk has no room left for it.
fn is_write_failure(code_name: &str, dest: &Path, size: u64) -> bool {
    if matches!(code_name, "EXTRACT_DEST_CREATE" | "EXTRACT_WRITE") {
        return true;
    }
    // (a copy that stops half-way on a full disk is reported by the reader of the source)
    let near = dest.ancestors().find(|p| p.is_dir());
    near.and_then(crate::resources::free_and_total).is_some_and(|(free, _)| free < size.saturating_add(1 << 20))
}

/// A copy that failed is counted. The first one the staging folder refused is a
/// diagnostic at once (a run that then dies has said why); the rest are summed
/// up when the image is done.
fn note_not_copied(what: &str, dest: &Path, size: u64, code_name: &str, error: &str) {
    let write = is_write_failure(code_name, dest, size);
    let first = NOT_COPIED.with(|c| {
        let mut c = c.borrow_mut();
        if write {
            c.not_written += 1;
            c.not_written == 1
        } else {
            c.not_read += 1;
            if c.first_unread.is_none() {
                c.first_unread = Some(format!("{what}: {error}"));
            }
            false
        }
    });
    if first {
        let free = dest.ancestors().find(|p| p.is_dir()).and_then(crate::resources::free_and_total).map(|(f, _)| format!(", {} free there", crate::resources::human(f))).unwrap_or_default();
        crate::windows::diag::record(crate::errors::FaramirError::StagingWriteFailed(format!("{what} -> {}: {error}{free}", dest.display())));
    }
}

/// What was not copied since the last call, and the count starts again.
fn take_not_copied() -> NotCopied {
    NOT_COPIED.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// One file of the volume into the staging folder, with the times it had.
fn copy_out(fs: &dyn FileSystem, entry: &Entry, dest: &Path) -> bool {
    if entry.kind != EntryKind::File || entry.size > MAX_WINDOWS_FILE_BYTES {
        return false;
    }
    match evidencefs::extract_file(fs, &entry.path, None, dest, true, None) {
        Ok(_) => true,
        Err(e) => {
            note_not_copied(&entry.path, dest, entry.size, e.code.name, &e.to_string());
            false
        }
    }
}

/// The files of one folder whose name passes `wanted`.
/// The `web.config` files of a site of IIS, down to four folders under `inetpub`.
fn site_configs(fs: &dyn FileSystem, dir: &str, dest: &Path, depth: usize) -> usize {
    let mut n = copy_matching(fs, dir, dest, |name| name.eq_ignore_ascii_case(crate::windows::techniques::IIS_SITE_CONFIG_FILE));
    if depth < 4 {
        for (name, e) in listing(fs, dir).into_iter().filter(|(_, e)| e.kind == EntryKind::Dir) {
            n += site_configs(fs, &e.path, &dest.join(&name), depth + 1);
        }
    }
    n
}

fn copy_matching(fs: &dyn FileSystem, dir: &str, dest: &Path, wanted: impl Fn(&str) -> bool) -> usize {
    listing(fs, dir).iter().filter(|(name, e)| wanted(name) && copy_out(fs, e, &dest.join(name))).count()
}

/// A folder and everything under it.
fn copy_tree(fs: &dyn FileSystem, dir: &str, dest: &Path, depth: usize) -> usize {
    if depth > MAX_DUMP_DEPTH {
        return 0;
    }
    let mut count = 0;
    for (name, e) in listing(fs, dir) {
        match e.kind {
            EntryKind::Dir => count += copy_tree(fs, &e.path, &dest.join(&name), depth + 1),
            EntryKind::File => count += usize::from(copy_out(fs, &e, &dest.join(&name))),
            _ => {}
        }
    }
    count
}

/// A browser profile tree, keeping only extension files and skipping caches.
fn copy_profile(fs: &dyn FileSystem, dir: &str, dest: &Path, under_extensions: bool, depth: usize) -> usize {
    if depth > 8 {
        return 0;
    }
    let mut count = 0;
    for (name, e) in listing(fs, dir) {
        match e.kind {
            EntryKind::Dir if !crate::browser_ext::is_profile_dir_skipped(&name) => {
                let ext = under_extensions || name.eq_ignore_ascii_case("Extensions");
                count += copy_profile(fs, &e.path, &dest.join(&name), ext, depth + 1);
            }
            EntryKind::File if crate::browser_ext::is_profile_file_wanted(&name, under_extensions) => count += usize::from(copy_out(fs, &e, &dest.join(&name))),
            _ => {}
        }
    }
    count
}

/// The logs persistence events are written to, into `dest`: their header and,
/// of their chunks, the ones that can hold such an event (`windows::logged`).
fn stage_logs(fs: &dyn FileSystem, dest: &Path) -> usize {
    use std::io::Write;
    let mut count = 0;
    for (name, e) in listing(fs, crate::carve::evtx::LOGS_DIR) {
        if e.kind != EntryKind::File || e.size > MAX_WINDOWS_FILE_BYTES || !crate::windows::logged::is_wanted_log(&name) {
            continue;
        }
        let _ = fs::create_dir_all(dest);
        let Ok(file) = fs::File::create(dest.join(&name)) else { continue };
        let mut filter = crate::windows::logged::ChunkFilter::new(std::io::BufWriter::new(file));
        if fs.copy_to(&e.path, None, &mut filter, None).is_ok() && filter.flush().is_ok() {
            count += 1;
        }
    }
    count
}

/// What a Windows volume holds that faramir reads, into `part_dir`: the system
/// hives with their transaction logs, every user's `NTUSER.DAT` and
/// `UsrClass.dat` (named `<user>_…`, as a collector does), the scheduled tasks,
/// the Startup folders, the Group Policy scripts and the browsers' profiles and
/// policy files. Returns how many files were copied.
fn stage_windows(fs: &dyn FileSystem, part_dir: &Path, snapshot: bool) -> usize {
    let _ = fs::create_dir_all(part_dir);
    let mut total = 0;

    // the WMI repository: its objects and the files that say which of its pages count
    // (of the volume as it is now: the one of a shadow copy is not read)
    if !snapshot {
        use crate::windows::wmi;
        let dest = wmi::STAGED_REPOSITORY.iter().fold(part_dir.to_path_buf(), |p, c| p.join(c));
        total += copy_matching(fs, "/Windows/System32/wbem/Repository", &dest, |name| name.eq_ignore_ascii_case(wmi::OBJECTS_FILE) || wmi::MAPPING_FILES.iter().any(|m| m.eq_ignore_ascii_case(name)));
    }

    // the BITS queue and its logs
    if !snapshot {
        use crate::windows::bits;
        let dest = bits::DOWNLOADER_DIR.iter().fold(part_dir.to_path_buf(), |p, c| p.join(c));
        total += copy_matching(fs, &format!("/{}", bits::DOWNLOADER_DIR.join("/")), &dest, |name| {
            let lower = name.to_lowercase();
            bits::DATABASE_FILES.contains(&lower.as_str()) || (lower.starts_with("edb") && lower.ends_with(".log"))
        });
    }

    // the system hives and their logs (Windows\System32\config)
    let hive_or_log = |name: &str| {
        let upper = name.to_uppercase();
        ["SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"].iter().any(|stem| upper == *stem || [".LOG", ".LOG1", ".LOG2"].iter().any(|log| upper == format!("{stem}{log}")))
    };
    total += copy_matching(fs, "/Windows/System32/config", &part_dir.join("config"), hive_or_log);

    // every user: the hive of the profile, the classes hive, what the profile autostarts
    for (user, profile) in listing(fs, "/Users").into_iter().filter(|(_, e)| e.kind == EntryKind::Dir) {
        let users = part_dir.join("Users");
        let home = users.join(&user);
        for rel in crate::browser_ext::WINDOWS_BROWSER_USER_DIRS {
            let dest = rel.iter().fold(home.clone(), |p, c| p.join(c));
            total += copy_profile(fs, &format!("{}/{}", profile.path, rel.join("/")), &dest, false, 0);
        }
        let startup = ["AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"];
        total += copy_tree(fs, &format!("{}/{}", profile.path, startup.join("/")), &startup.iter().fold(home.clone(), |p, c| p.join(c)), 0);
        // the hive and its logs, not the .blf / .regtrans-ms beside them
        for (name, e) in listing(fs, &profile.path) {
            let upper = name.to_uppercase();
            if upper == "NTUSER.DAT" || upper.starts_with("NTUSER.DAT.LOG") {
                total += usize::from(copy_out(fs, &e, &users.join(format!("{user}_{name}"))));
            }
        }
        // per-user COM hijacks and file associations live in the classes hive
        for (name, e) in listing(fs, &format!("{}/AppData/Local/Microsoft/Windows", profile.path)) {
            let upper = name.to_uppercase();
            if upper == "USRCLASS.DAT" || upper.starts_with("USRCLASS.DAT.LOG") {
                total += usize::from(copy_out(fs, &e, &users.join(format!("{user}_{name}"))));
            }
        }
    }

    // the event logs that say what was installed (Windows\System32\winevt\Logs)
    total += stage_logs(fs, &crate::windows::logged::STAGED_LOGS.iter().fold(part_dir.to_path_buf(), |p, c| p.join(c)));

    // the scheduled tasks (Windows\System32\Tasks)
    total += copy_tree(fs, "/Windows/System32/Tasks", &part_dir.join(STAGED_TASKS_DIR), 0);

    // machine-wide Startup folder, Group Policy scripts, browser policy files
    let machine_trees: &[&[&str]] = &[
        &["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"],
        &["Windows", "System32", "GroupPolicy", "Machine", "Scripts"],
        &["Windows", "System32", "GroupPolicy", "User", "Scripts"],
        &["Program Files", "Mozilla Firefox", "distribution"],
        &["Program Files (x86)", "Mozilla Firefox", "distribution"],
    ];
    for rel in machine_trees {
        total += copy_tree(fs, &format!("/{}", rel.join("/")), &rel.iter().fold(part_dir.to_path_buf(), |p, c| p.join(c)), 0);
    }
    // the configuration of IIS, and the copies IIS keeps of it each time it changes
    // (inetpub\history\CFGHISTORY_<n>): the modules it loads, and since when
    let iis_config = |name: &str| name.eq_ignore_ascii_case(crate::windows::techniques::IIS_CONFIG_FILE);
    total += copy_matching(fs, "/Windows/System32/inetsrv/config", &["Windows", "System32", "inetsrv", "config"].iter().fold(part_dir.to_path_buf(), |p, c| p.join(c)), iis_config);
    for (name, kept) in listing(fs, "/inetpub/history").into_iter().filter(|(_, e)| e.kind == EntryKind::Dir) {
        total += copy_matching(fs, &kept.path, &part_dir.join("inetpub").join("history").join(&name), iis_config);
    }
    // the web.config of each site: the managed modules it adds (inetpub/<site>/..., four folders deep)
    for (name, site) in listing(fs, "/inetpub").into_iter().filter(|(n, e)| e.kind == EntryKind::Dir && !n.eq_ignore_ascii_case("history")) {
        total += site_configs(fs, &site.path, &part_dir.join("inetpub").join(&name), 1);
    }
    // on a server with IIS: the sites its configuration serves from another folder
    // (`D:\sites\shop`, looked for in this volume), and the configuration of the .NET
    // Framework every application of ASP.NET starts from
    if let Some(config) = crate::windows::techniques::iis_config_of_volume(part_dir) {
        let text = std::fs::read(&config).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default();
        for (_, parts) in crate::windows::techniques::iis_site_folders_of(&text) {
            if parts[0].eq_ignore_ascii_case("inetpub") {
                continue;
            }
            total += site_configs(fs, &format!("/{}", parts.join("/")), &parts.iter().fold(part_dir.to_path_buf(), |p, c| p.join(c)), 1);
        }
        for bits in ["Framework", "Framework64"] {
            for (version, kept) in listing(fs, &format!("/Windows/Microsoft.NET/{bits}")).into_iter().filter(|(n, e)| e.kind == EntryKind::Dir && n.to_lowercase().starts_with('v')) {
                let dest = ["Windows", "Microsoft.NET", bits, &version, "Config"].iter().fold(part_dir.to_path_buf(), |p, c| p.join(c));
                total += copy_matching(fs, &format!("{}/Config", kept.path), &dest, |name| name.eq_ignore_ascii_case("machine.config") || name.eq_ignore_ascii_case("web.config"));
            }
        }
    }
    for rel in [&["Program Files", "Google", "Chrome", "Application"][..], &["Program Files (x86)", "Google", "Chrome", "Application"][..], &["Program Files (x86)", "Microsoft", "Edge", "Application"][..]] {
        total += copy_matching(fs, &format!("/{}", rel.join("/")), &rel.iter().fold(part_dir.to_path_buf(), |p, c| p.join(c)), |name| name.to_lowercase().ends_with("external_extensions.json"));
    }
    total
}

/// What faramir reads of a Windows volume, out of a volume that is a folder
/// on this machine (the shadow copy of the system drive, for `--live`), into
/// `part_dir`: the same files it takes out of a disk image. Returns how many.
pub fn stage_live(volume: &Path, part_dir: &Path) -> Result<usize, crate::errors::FaramirError> {
    let fs = evidencefs::fs::folder::FolderFs::open(volume).map_err(|e| crate::errors::FaramirError::LiveSnapshotFailed(format!("{}: {e}", volume.display())))?;
    Ok(stage_windows(&fs, part_dir, false))
}

/// Extracts the persistence surface of a disk image into `dest_staging`: one
/// folder per NTFS volume (`partition_<n>`), one per shadow copy of it
/// (`partition_<n>_vss_<store>`, with a `VSS_INFO.txt` saying when it was
/// taken), one per Linux volume or logical volume (`partition_<n>…_linux`),
/// and beside each ext4 volume what its journal still holds of deleted and
/// rewritten files. Returns the folder they are in.
pub fn unpack_disk_image(image_path: &Path, dest_staging: &Path, silent: bool) -> Result<PathBuf, Box<dyn std::error::Error>> {
    use crate::errors::FaramirError as F;
    use crate::windows::diag;
    use evidencefs::{MountSource, VolumeKind};
    let stem = image_path.file_stem().and_then(|s| s.to_str()).unwrap_or("disk_image");
    let out_dir = dest_staging.join(stem);
    fs::create_dir_all(&out_dir)?;
    let _ = take_not_copied();

    use crate::progress::{self, Phase};
    let file_name = image_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    log_message(silent, &format!("💿 Opening forensic disk image: {}", image_path.display()));
    progress::step(Phase::Opening, format!("{file_name}: reading its format, partition table, volumes and shadow copies"));
    evidencefs::diag::set_quiet(true);
    let options = evidencefs::OpenOptions { snapshots: true, lvm: true, nested_archives: 0, ..Default::default() };
    let opened = evidencefs::Evidence::open(image_path, &options);
    let notes = evidencefs::diag::drain();
    let ev = opened.map_err(|e| image_error(image_path, e).to_string())?;
    let Some(image) = ev.image.as_ref() else {
        return Err(F::ImageOpenFailed(format!("{}: not a disk image", image_path.display())).to_string().into());
    };
    log_message(silent, &format!("  ├─ {} image, capacity: {:.2} GB", image.kind.label(), image.size as f64 / 1_073_741_824.0));
    progress::step(Phase::Image, format!("{} image of {:.2} GB, {} volume(s)", image.kind.label(), image.size as f64 / 1_073_741_824.0, ev.volumes.len()));
    // what the readers said that an analyst must hear: a part of the image that is
    // not all there, a volume or a shadow copy that could not be read
    for d in notes.iter().filter(|d| d.severity != evidencefs::Severity::Info || d.code.name == "PART_FS_UNSUPPORTED") {
        let text = format!("{}: {}", image_path.display(), d.message);
        match d.code.name {
            // a logical volume with no file system faramir reads (swap, a data volume)
            "PART_FS_UNSUPPORTED" if d.message.contains("_lvm_") => drop(diag::record(F::LinuxFsUnsupported(format!("{text}: no ext2/3/4 or XFS signature (swap or data volume?)")))),
            "PART_FS_UNSUPPORTED" => {}
            "EVIDENCE_SNAPSHOT_SKIPPED" => drop(diag::record(F::VssParseError(text))),
            "EVIDENCE_VOLUME_SKIPPED" => drop(diag::record(volume_error(&ev.volumes, &d.message, text))),
            name if lacks_a_part(name) => drop(diag::record(F::ImageIncomplete(text))),
            _ => {}
        }
    }

    // the volumes no reader takes: said, never silent
    let windows: Vec<usize> = ev.volumes.iter().filter(|v| matches!(v.kind, VolumeKind::Ntfs | VolumeKind::BitLocker)).map(|v| v.index).collect();
    let linux: Vec<usize> = ev.volumes.iter().filter(|v| matches!(v.kind, VolumeKind::Ext | VolumeKind::Xfs | VolumeKind::Lvm)).map(|v| v.index).collect();
    for v in &ev.volumes {
        let what = format!("{} partition at offset {:#x} ({:.2} GB, {})", v.kind.label(), v.offset, v.size as f64 / 1_073_741_824.0, v.table.label());
        match v.kind {
            VolumeKind::Luks => drop(diag::record(F::LuksEncrypted(what))),
            VolumeKind::Btrfs | VolumeKind::F2fs => drop(diag::record(F::LinuxFsUnsupported(what))),
            VolumeKind::BitLocker => {
                log_message(silent, &format!("  ⚠️ {what} is BitLocker encrypted (skipping)"));
                diag::record(F::BitLockerEncrypted(format!("{}: {what}: not read; unlock it and give the unlocked volume or an image of it", image_path.display())));
            }
            VolumeKind::Lvm => {
                let lvs = ev.mounts.iter().filter(|m| matches!(&m.source, MountSource::LogicalVolume { volume, .. } if volume.index == v.index)).count();
                log_message(silent, &format!("  ├─ {what}: LVM, {lvs} logical volume(s) read"));
            }
            _ => {}
        }
    }
    // a disk whose only volumes are locked gave nothing: said as that, not as a disk read
    if let Some(why) = only_locked(&ev.volumes.iter().map(|v| v.kind).collect::<Vec<_>>()) {
        return Err(F::BitLockerEncrypted(format!("{}: {why}", image_path.display())).to_string().into());
    }
    if windows.is_empty() && linux.is_empty() {
        let seen: Vec<String> = ev.volumes.iter().map(|v| format!("{} at {:#x}", v.kind.label(), v.offset)).collect();
        return Err(format!(
            "No NTFS or Linux (ext2/3/4, XFS, LVM) partitions found in disk image{}",
            if seen.is_empty() { " (no partition table, no known file system at offset 0)".to_string() } else { format!("; found: {}", seen.join(", ")) }
        )
        .into());
    }
    // Staging folders are numbered as faramir always did: the Windows volumes first,
    // in the order of the table, then the Linux ones.
    let windows_number = |index: usize| windows.iter().position(|&i| i == index).unwrap_or(index);
    let linux_number = |index: usize| windows.len() + linux.iter().position(|&i| i == index).unwrap_or(index);

    let mut total = 0usize;
    // what is read of the image, one after the other: said as "n of that many"
    let to_read = ev
        .mounts
        .iter()
        .filter(|m| match &m.source {
            MountSource::Volume(v) => matches!(v.kind, VolumeKind::Ntfs | VolumeKind::Ext | VolumeKind::Xfs),
            MountSource::Snapshot { .. } => true,
            MountSource::LogicalVolume { lv, .. } => matches!(lv.kind, VolumeKind::Ext | VolumeKind::Xfs),
            _ => false,
        })
        .count();
    let mut nth = 0usize;
    for mount in &ev.mounts {
        let fs_of = mount.fs.as_ref();
        match &mount.source {
            MountSource::Volume(v) if v.kind == VolumeKind::Ntfs => {
                let n = windows_number(v.index);
                nth += 1;
                progress::step_of(Phase::Volume, nth, to_read, format!("partition {} (NTFS, {:.2} GB): copying out hives, tasks, startup folders, event logs and browser profiles", n + 1, v.size as f64 / 1_073_741_824.0));
                let count = stage_windows(fs_of, &out_dir.join(partition_dir_name(n, None)), false);
                // what Windows writes for this partition in MountedDevices, to name it by
                crate::windows::drives::write_volume_data(&out_dir.join(partition_dir_name(n, None)), v.mounted_devices_data());
                total += count;
                progress::step(Phase::Volume, format!("partition {}: {count} file(s) copied out", n + 1));
                progress::step(Phase::GoneFiles, format!("partition {}: reading $MFT, folder indexes, change journal and $LogFile for persistence files that are gone", n + 1));
                log_message(silent, &format!("  ├─ Partition {}: extracted {} artifacts (hives, tasks, startup, browser profiles)", n + 1, count));
                // what the volume still says of persistence files that are gone
                let traces_dir = format!("{}{}", partition_dir_name(n, None), crate::windows::traces::TRACES_SUFFIX);
                let t = crate::windows::traces::stage(fs_of, &out_dir.join(traces_dir));
                total += t.with_content;
                progress::step(
                    Phase::GoneFiles,
                    format!("partition {}: {} deleted $MFT record(s), {} name(s) left in folder indexes, {} change-journal row(s), {} $LogFile row(s)", n + 1, t.records, t.slack_names, t.journal, t.log),
                );
                if t.total() > 0 {
                    log_message(
                        silent,
                        &format!(
                            "  │    files that are gone: {} deleted $MFT record(s) ({} with content), {} name(s) left in folder indexes, {} row(s) from {} change-journal record(s), {} row(s) from {} $LogFile record(s){}",
                            t.records,
                            t.with_content,
                            t.slack_names,
                            t.journal,
                            t.journal_records,
                            t.log,
                            t.log_records,
                            if t.log_in_journal > 0 { format!(" ({} more that the change journal already said)", t.log_in_journal) } else { String::new() }
                        ),
                    );
                }
            }
            MountSource::Snapshot { volume, snapshot } => {
                let n = windows_number(volume.index);
                let dir = partition_dir_name(n, Some(snapshot.index));
                let created = snapshot.created.map(|t| format!("{} UTC", t.to_human().trim_end_matches(" UTC"))).unwrap_or_else(|| "unknown".to_string());
                log_message(silent, &format!("  ├─ VSS store {} (created {created}): extracting artifacts...", snapshot.index));
                nth += 1;
                progress::step_of(Phase::ShadowCopy, nth, to_read, format!("shadow copy {} of partition {} (taken {created}): copying out what it had then", snapshot.index, n + 1));
                let count = stage_windows(fs_of, &out_dir.join(&dir), true);
                crate::windows::drives::write_volume_data(&out_dir.join(&dir), volume.mounted_devices_data());
                total += count;
                progress::step(Phase::ShadowCopy, format!("shadow copy {}: {count} file(s) copied out", snapshot.index));
                let _ = fs::write(out_dir.join(&dir).join(VSS_INFO_FILE), format!("store={}\npartition={n}\ncreated={created}\nsequence={}\n", snapshot.index, snapshot.sequence));
                log_message(silent, &format!("  │    {count} artifacts extracted from VSS store {}", snapshot.index));
            }
            MountSource::Volume(v) if matches!(v.kind, VolumeKind::Ext | VolumeKind::Xfs) => {
                let n = linux_number(v.index);
                let dir = super::linux_image::linux_dir_name(n, None);
                let label = format!("partition {} at offset {:#x}", n + 1, v.offset);
                nth += 1;
                progress::step_of(Phase::LinuxVolume, nth, to_read, format!("partition {} ({}, {:.2} GB): copying out its persistence files", n + 1, v.kind.label(), v.size as f64 / 1_073_741_824.0));
                let x = super::linux_image::stage_linux(fs_of, &out_dir.join(&dir), &label);
                total += x.files;
                progress::step(Phase::LinuxVolume, format!("partition {}: host '{}', {} file(s) copied out", n + 1, x.hostname.as_deref().unwrap_or("?"), x.files));
                log_message(silent, &format!("  ├─ Partition {}: {}, host '{}', {} file(s) staged", n + 1, v.kind.label(), x.hostname.as_deref().unwrap_or("?"), x.files));
                diag::record(F::LinuxVolumeExtracted(format!("{label}: {} file(s) into {dir}", x.files)));
                if v.kind == VolumeKind::Ext {
                    total += recover_from_volume(image.reader.view(v.offset, v.size), &out_dir, &dir, &label, silent);
                }
            }
            MountSource::LogicalVolume { volume, lv } if matches!(lv.kind, VolumeKind::Ext | VolumeKind::Xfs) => {
                let n = linux_number(volume.index);
                let dir = super::linux_image::linux_dir_name(n, Some((&lv.vg, &lv.name)));
                let label = format!("partition {} at offset {:#x}, LV {}/{}", n + 1, volume.offset, lv.vg, lv.name);
                nth += 1;
                progress::step_of(Phase::LinuxVolume, nth, to_read, format!("logical volume {}/{} ({}): copying out its persistence files", lv.vg, lv.name, lv.kind.label()));
                let x = super::linux_image::stage_linux(fs_of, &out_dir.join(&dir), &label);
                total += x.files;
                progress::step(Phase::LinuxVolume, format!("logical volume {}/{}: host '{}', {} file(s) copied out", lv.vg, lv.name, x.hostname.as_deref().unwrap_or("?"), x.files));
                log_message(silent, &format!("  │    LV {}/{}: {}, host '{}', {} file(s) staged", lv.vg, lv.name, lv.kind.label(), x.hostname.as_deref().unwrap_or("?"), x.files));
                diag::record(F::LinuxVolumeExtracted(format!("{label}: {} file(s) into {dir}", x.files)));
                if lv.kind == VolumeKind::Ext {
                    // the logical volume's own bytes, for the journal
                    let pv = image.reader.view(volume.offset, volume.size);
                    if let Ok(pv) = evidencefs::volume::lvm::PhysicalVolume::open(pv, &label) {
                        total += recover_from_volume(pv.reader(lv), &out_dir, &dir, &label, silent);
                    }
                    let _ = evidencefs::diag::drain();
                }
            }
            _ => {}
        }
    }
    // a logical volume with no file system faramir reads (swap, data): said
    let _ = evidencefs::diag::drain();
    // what could not be copied out, summed up: never a hive missing and nothing said
    let missed = take_not_copied();
    if let Some(text) = not_copied_summary(&image_path.display().to_string(), &missed) {
        log_message(silent, &format!("  ⚠️ {text}"));
        if missed.not_written > 0 {
            diag::record(F::StagingWriteFailed(text));
        }
    }
    log_message(silent, &format!("  └─ Disk image extraction completed. Total staged artifacts: {total}"));
    Ok(out_dir)
}

/// The line that sums up what an image did not give, or none when all was copied.
fn not_copied_summary(image: &str, missed: &NotCopied) -> Option<String> {
    let mut parts = Vec::new();
    if missed.not_written > 0 {
        parts.push(format!("{} file(s) could not be written to the temporary folder (no room, or a path it does not take): what they hold is missing from the timeline", missed.not_written));
    }
    if missed.not_read > 0 {
        parts.push(format!("{} file(s) could not be read whole out of the volume{}", missed.not_read, missed.first_unread.as_deref().map(|f| format!(" (first: {f})")).unwrap_or_default()));
    }
    (!parts.is_empty()).then(|| format!("{image}: {}", parts.join("; ")))
}

/// Why a disk gives nothing when every volume faramir could read on it is locked:
/// BitLocker volumes and no NTFS, ext, XFS or LVM volume beside them.
fn only_locked(kinds: &[evidencefs::VolumeKind]) -> Option<String> {
    use evidencefs::VolumeKind as K;
    let locked = kinds.iter().filter(|k| matches!(k, K::BitLocker)).count();
    let readable = kinds.iter().any(|k| matches!(k, K::Ntfs | K::Ext | K::Xfs | K::Lvm));
    (locked > 0 && !readable).then(|| format!("{locked} BitLocker volume(s) and no volume that can be read: nothing was read. Unlock the disk (manage-bde, dislocker) and give the unlocked volume or an image of it"))
}

/// What a BitLocker volume starts with: the boot sector's OEM name, at byte 3.
pub const BITLOCKER_SIGNATURE: &[u8; 8] = b"-FVE-FS-";

/// Whether the first sector of a volume is BitLocker's.
pub fn is_bitlocker_boot_sector(sector: &[u8]) -> bool {
    sector.get(3..11) == Some(&BITLOCKER_SIGNATURE[..])
}

/// A volume the readers could not open, under the code of what it is.
fn volume_error(volumes: &[evidencefs::Volume], message: &str, text: String) -> crate::errors::FaramirError {
    use crate::errors::FaramirError as F;
    use evidencefs::VolumeKind;
    // the message starts with the volume's own name: `partition_<index>…`
    let index = message.strip_prefix("partition_").and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next()).and_then(|n| n.parse::<usize>().ok());
    let lvm = message.split(':').next().is_some_and(|label| label.contains("_lvm_"));
    match index.and_then(|i| volumes.iter().find(|v| v.index == i)).map(|v| v.kind) {
        Some(VolumeKind::Lvm) if !lvm => F::LvmParseError(text),
        Some(VolumeKind::Xfs) => F::XfsParseError(text),
        Some(VolumeKind::Ext) => F::ExtParseError(text),
        Some(VolumeKind::Lvm) if message.to_ascii_lowercase().contains("xfs") => F::XfsParseError(text),
        Some(VolumeKind::Lvm) => F::ExtParseError(text),
        _ => F::ImageOpenFailed(text),
    }
}

/// Suffix of the staging folder that holds what an ext4 journal gave back for
/// the Linux volume staged beside it.
pub const RECOVERED_SUFFIX: &str = ".recovered";

/// Deleted files and previous versions from an ext volume's journal, staged
/// next to the volume as `<dir>.recovered`. Returns the number of files written.
fn recover_from_volume(reader: evidencefs::SharedReader, out_dir: &Path, dir: &str, label: &str, silent: bool) -> usize {
    use super::ext_journal as ej;
    crate::progress::step(crate::progress::Phase::Journal, format!("{label}: reading the ext4 journal for deleted files and earlier versions"));
    let report = match ej::recover(reader, label) {
        Ok(r) => r,
        Err(e) => {
            crate::windows::diag::record(e);
            return 0;
        }
    };
    let j = report.journal.as_ref();
    if report.files.is_empty() {
        crate::windows::diag::record(crate::errors::FaramirError::ExtJournalEmpty(format!(
            "{label}: {} block copies in {} descriptor(s), {} inode-table and {} directory copies, nothing under the persistence surface",
            j.map(|j| j.copies).unwrap_or(0),
            j.map(|j| j.descriptors).unwrap_or(0),
            report.inode_copies,
            report.dir_copies
        )));
        return 0;
    }
    let target = out_dir.join(format!("{dir}{RECOVERED_SUFFIX}"));
    let entries = match ej::stage(&report, &target, label) {
        Ok(e) => e,
        Err(e) => {
            crate::windows::diag::record(e);
            return 0;
        }
    };
    let mut written = 0usize;
    for e in &entries {
        if e.content_recovered {
            written += 1;
            crate::windows::diag::record(crate::errors::FaramirError::ExtDeletedRecovered(format!(
                "{label}: {} {} ({} bytes, {}, mtime {}{})",
                e.kind,
                e.path,
                e.size,
                e.source,
                e.mtime,
                e.dtime.as_deref().map(|d| format!(", deleted {d}")).unwrap_or_default()
            )));
        } else {
            crate::windows::diag::record(crate::errors::FaramirError::ExtDeletedContentReused(format!(
                "{label}: {} {} ({}{})",
                e.kind,
                e.path,
                e.source,
                e.dtime.as_deref().map(|d| format!(", deleted {d}")).unwrap_or_default()
            )));
        }
    }
    log_message(
        silent,
        &format!(
            "  │    journal: {} deleted file(s) and {} previous version(s) under the persistence surface, {} with content",
            entries.iter().filter(|e| e.kind == "deleted").count(),
            entries.iter().filter(|e| e.kind == "previous_version").count(),
            written
        ),
    );
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use evidencefs::VolumeKind as K;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("faramir_image_rs_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_disk_with_only_bitlocker_volumes_is_said_as_locked_and_not_as_read() {
        assert!(only_locked(&[K::BitLocker]).unwrap().contains("1 BitLocker volume(s)"));
        assert!(only_locked(&[K::BitLocker, K::BitLocker]).unwrap().contains("nothing was read"));
        // a volume that can be read beside it: the disk is read, the locked one is a diagnostic
        assert_eq!(only_locked(&[K::Ntfs, K::BitLocker]), None);
        assert_eq!(only_locked(&[K::BitLocker, K::Ext]), None);
        assert_eq!(only_locked(&[K::Ntfs]), None);
        assert_eq!(only_locked(&[]), None);
    }

    #[test]
    fn a_bitlocker_volume_is_known_by_what_its_boot_sector_starts_with() {
        let mut sector = [0u8; 512];
        sector[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        sector[3..11].copy_from_slice(b"-FVE-FS-");
        assert!(is_bitlocker_boot_sector(&sector));
        sector[3..11].copy_from_slice(b"NTFS    ");
        assert!(!is_bitlocker_boot_sector(&sector));
        assert!(!is_bitlocker_boot_sector(&sector[..8]));
    }

    #[test]
    fn a_name_that_says_something_else_is_never_sniffed_as_a_disk() {
        let d = scratch("never");
        // what a raw disk starts with (an NTFS boot sector), under names that are not disks
        let mut body = vec![0u8; SNIFF_MIN_SIZE as usize + 4096];
        body[..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        body[3..11].copy_from_slice(b"NTFS    ");
        body[510] = 0x55;
        body[511] = 0xAA;
        for name in ["memory.dmp", "host.vmem", "snap.avhdx", "cd.iso", "disk.vdi", "ram.mem", "net.pcapng", "Security.evtx", "triage.zip", "film.mp4", "report.docx"] {
            let p = d.join(name);
            fs::write(&p, &body).unwrap();
            assert!(never_an_image(&p), "{name}");
            assert!(!is_supported_image(&p), "{name}");
        }
        // a name that says nothing is still looked into, and a name of an image is one
        assert!(!never_an_image(&d.join("snapshot")));
        assert!(!never_an_image(&d.join("disk.bin")));
        assert!(is_supported_image(Path::new("disk.E01")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_part_of_a_vmdk_is_the_image_only_when_its_disk_is_not_beside_it() {
        assert_eq!(vmdk_part_of("web-flat"), Some(("web", true)));
        assert_eq!(vmdk_part_of("web-s001"), Some(("web", true)));
        assert_eq!(vmdk_part_of("web-s002"), Some(("web", false)));
        assert_eq!(vmdk_part_of("host-000001"), Some(("host", true)));
        assert_eq!(vmdk_part_of("web"), None);
        assert_eq!(vmdk_part_of("my-server"), None);

        let d = scratch("vmdk");
        for name in ["lone-flat.vmdk", "lone-s001.vmdk", "lone-s002.vmdk", "snap-000001.vmdk", "whole.vmdk", "whole-flat.vmdk", "whole-s001.vmdk", "x-ctk.vmdk"] {
            fs::write(d.join(name), b"x").unwrap();
        }
        // no `lone.vmdk`: the part that holds the start of the disk is what there is
        assert!(is_primary_image_segment(&d.join("lone-flat.vmdk")));
        assert!(is_primary_image_segment(&d.join("lone-s001.vmdk")));
        assert!(!is_primary_image_segment(&d.join("lone-s002.vmdk")));
        assert!(is_primary_image_segment(&d.join("snap-000001.vmdk")));
        // `whole.vmdk` is there: its parts are read through it
        assert!(is_primary_image_segment(&d.join("whole.vmdk")));
        assert!(!is_primary_image_segment(&d.join("whole-flat.vmdk")));
        assert!(!is_primary_image_segment(&d.join("whole-s001.vmdk")));
        assert!(!is_primary_image_segment(&d.join("x-ctk.vmdk")));
        // a name alone (an entry of an archive, a path that is not there) is a part
        assert!(!is_primary_image_segment(Path::new("nowhere-flat.vmdk")));
        assert!(!is_primary_image_segment(Path::new("nowhere-000001.vmdk")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_the_staging_folder_refuses_is_counted_and_said_once() {
        let d = scratch("notcopied");
        let _ = take_not_copied();
        note_not_copied("/Windows/System32/config/SOFTWARE", &d.join("SOFTWARE"), 10, "EXTRACT_WRITE", "no space left on device");
        note_not_copied("/Windows/System32/config/SYSTEM", &d.join("SYSTEM"), 10, "EXTRACT_DEST_CREATE", "no space left on device");
        note_not_copied("/Users/bob/NTUSER.DAT", &d.join("NTUSER.DAT"), 10, "NTFS_RECORD_DAMAGED", "bad fixup");
        let missed = take_not_copied();
        assert_eq!((missed.not_written, missed.not_read), (2, 1));
        let text = not_copied_summary("disk.E01", &missed).unwrap();
        assert!(text.starts_with("disk.E01: 2 file(s) could not be written"), "{text}");
        assert!(text.contains("1 file(s) could not be read whole") && text.contains("NTUSER.DAT: bad fixup"), "{text}");
        // the count starts again for the next image, and nothing missed says nothing
        let again = take_not_copied();
        assert_eq!((again.not_written, again.not_read), (0, 0));
        assert_eq!(not_copied_summary("disk.E01", &again), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_error_of_the_copy_is_of_the_writing_side_by_its_code() {
        let d = scratch("side");
        assert!(is_write_failure("EXTRACT_WRITE", &d.join("a"), 1));
        assert!(is_write_failure("EXTRACT_DEST_CREATE", &d.join("a"), 1));
        // a damaged record of the source, on a disk with room for the file
        assert!(!is_write_failure("NTFS_RECORD_DAMAGED", &d.join("a"), 1));
        // a file no disk has room for
        assert!(is_write_failure("EXTRACT_READ", &d.join("a"), u64::MAX));
        let _ = fs::remove_dir_all(&d);
    }
}
