//! Archives and triage packages: which files of one faramir takes.

use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ingest::triage::{detect_triage_type, extract_triage_hostname, TriageInfo, TriageType};

/// Prints a message with the time, unless the run is silent
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[FARAMIR {}] {}", timestamp, message);
    }
}

/// Checks if a file path is a supported compressed archive
pub fn is_supported_archive(path: &Path) -> bool {
    let filename = match path.file_name() {
        Some(n) => n.to_string_lossy().to_lowercase(),
        None => return false,
    };

    filename.ends_with(".zip")
        || filename.ends_with(".tar.gz")
        || filename.ends_with(".tgz")
        || filename.ends_with(".tar")
        || filename.ends_with(".7z")
        || filename.ends_with(".rar")
}

/// Checks if an archive entry is a relevant forensic artifact for execution timelining
pub fn is_relevant_artifact(entry_name: &str) -> bool {
    let lower = entry_name.replace('\\', "/").to_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    // Ignore VMware tools driver source modules and installer bundles
    if lower.contains("vmware-tools") || lower.contains("modules/source") {
        return false;
    }

    // EVTX logs
    if file_name.ends_with(".evtx") {
        return true;
    }

    // Windows Registry hives
    let standard_hives = ["system", "software", "sam", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve"];
    if standard_hives.iter().any(|&h| file_name == h || file_name.ends_with(&format!("_{}", h)) || file_name.ends_with(&format!("-{}", h))) {
        return true;
    }
    if file_name.ends_with(".hve") {
        return true;
    }

    // Registry transaction logs: REQUIRED to rebuild dirty hives. Every layout
    // (SYSTEM.LOG1, bob_NTUSER.DAT.LOG1, C_Windows_System32_config_SOFTWARE.LOG2,
    // legacy SYSTEM.LOG) is kept; validation happens later in windows::txlog.
    if file_name.ends_with(".log1") || file_name.ends_with(".log2") {
        return true;
    }
    if let Some(stem) = file_name.strip_suffix(".log") {
        if standard_hives.iter().any(|&h| stem == h || stem.ends_with(&format!("_{}", h)) || stem.ends_with(&format!("-{}", h))) {
            return true;
        }
    }

    // Registry companions that are never parsed: TxR containers, setup backups
    if file_name.ends_with(".blf") || file_name.ends_with(".regtrans-ms") || file_name.ends_with(".sav") {
        return false;
    }

    // Targeted Linux execution logs
    if file_name == "audit.log" || file_name.starts_with("audit.log.")
        || file_name == "cron" || file_name.starts_with("cron-") || file_name.starts_with("cron.")
        || file_name == "secure" || file_name.starts_with("secure-") || file_name.starts_with("secure.")
        || file_name == "auth.log" || file_name.starts_with("auth.log.")
        || file_name == "dpkg.log" || file_name.starts_with("dpkg.log.")
        || file_name == "yum.log" || file_name.starts_with("yum.log.")
        || file_name.ends_with("access_log") || file_name.ends_with("access.log")
        || file_name == "dmesg.txt" || file_name == "dmesg"
    {
        return true;
    }

    // Linux shell & editor histories (.bash_history, .zsh_history, .viminfo, .nano_history, etc.)
    if file_name.contains("history") || file_name == ".viminfo" || file_name == "main.shada" || file_name.contains("lesshst") {
        return true;
    }

    // Linux process execution triage (ps lstart, /proc/<pid>/*)
    if file_name.starts_with("ps_") || file_name.starts_with("proc_")
        || file_name.contains("cmdline") || file_name.contains("status") || file_name.contains("environ")
        || file_name.contains("running_processes") || file_name == "hostname.txt" || file_name == "hostname"
    {
        return true;
    }

    // Linux package management
    if file_name.contains("installtime") {
        return true;
    }

    // Linux scheduled jobs & persistence (cron, systemd, ssh, pam, sudoers, udev, etc.)
    if file_name.ends_with(".service")
        || file_name.ends_with(".timer")
        || file_name.ends_with(".socket")
        || file_name.ends_with(".path")
        || file_name.ends_with(".rules")
        || file_name.ends_with(".desktop")
        || file_name.ends_with(".bashrc")
        || file_name.ends_with(".profile")
        || file_name == ".bash_profile"
        || file_name == ".bash_login"
        || file_name == ".zprofile"
        || file_name.ends_with(".zshrc")
        || file_name == "bash.bashrc"
        || file_name == "profile"
        || file_name == "rc.local"
        || file_name == "environment"
        || file_name == "ld.so.preload"
        || file_name == "authorized_keys"
        || file_name == "authorized_keys2"
        || file_name == "sshd_config"
        || file_name == "sudoers"
        || file_name == "modules"
        || file_name == "crontab"
        || file_name == "anacrontab"
        || file_name.ends_with("profile.ps1")
        || file_name == "preferences"
        || file_name == "secure preferences"
        || file_name == "extensions.json"
        || file_name == "external_extensions.json"
        || file_name == "policies.json"
        || file_name == "scripts.ini"
        || file_name == "psscripts.ini"
        // (the configuration of IIS and the copies it keeps of it: inetsrv\config, inetpub\history)
        || file_name == "applicationhost.config"
        // (a package whose root is the volume has `inetpub/...` with nothing before it)
        || (file_name == "web.config" && (lower.contains("/inetpub/") || lower.starts_with("inetpub/")) && !lower.contains("inetpub/history/"))
        // (machine.config and the global web.config of the .NET Framework)
        || ((file_name == "web.config" || file_name == "machine.config") && lower.contains("microsoft.net/framework") && lower.contains("/config/"))
        || (file_name == "manifest.json" && lower.contains("/extensions/"))
        || lower.contains("/policies/managed/")
        || lower.contains("/start menu/programs/startup/")
        || lower.contains("/grouppolicy/")
        || lower.contains("system32/tasks")
        || lower.contains("/tasks/")
        || lower.starts_with("tasks/")
        || lower.contains("cron.d/")
        || lower.contains("spool/cron/")
        || lower.contains("cron.hourly/")
        || lower.contains("cron.daily/")
        || lower.contains("cron.weekly/")
        || lower.contains("cron.monthly/")
        || lower.contains("systemd/")
        || lower.contains("system-generators/")
        || lower.contains("init.d/")
        || lower.contains("profile.d/")
        || lower.contains("sudoers.d/")
        || lower.contains("pam.d/")
        || lower.contains("udev/rules.d/")
        || lower.contains("modprobe.d/")
        || lower.contains("modules-load.d/")
        || lower.contains("apt.conf.d/")
        || lower.contains("autostart/")
        || lower.contains("xdg/")
    {
        return true;
    }

    // Linux process accounting, GUI recently used, web access logs, and crash logs
    if file_name.contains("pacct") || file_name.contains("psacct")
        || file_name == "recently-used.xbel"
        || file_name.contains("segfault") || file_name.contains("coredump")
    {
        return true;
    }

    // Nested archives (excluding VMware drivers)
    if file_name.ends_with(".zip") || file_name.ends_with(".tar.gz") || file_name.ends_with(".tgz") || file_name.ends_with(".tar") {
        return true;
    }

    // Triage metadata markers (useful to preserve triage context)
    if file_name == "_kape.cli" || file_name == "client_info.json" || file_name == "manifest.json" {
        return true;
    }

    false
}

// ─── what is taken from an archive ───────────────────────────────────────────
//
// The archive itself (zip, tar, tar.gz; a zip locked with a password evidence
// usually travels with; an archive inside another; the zip of a Cortex XDR
// online triage, seen as the tree of the host) is read by the evidencefs
// crate, in place. What is here is faramir's part: which of its files hold
// persistence, copied into a staging folder the parsers then read.

/// Member names of a zip (`None` for anything else: its name alone tells what it is).
pub fn read_zip_top_entries(zip_path: &Path) -> Option<Vec<String>> {
    evidencefs::diag::set_quiet(true);
    let zip = evidencefs::fs::zipfs::ZipFs::open(zip_path);
    let _ = evidencefs::diag::drain();
    zip.ok().map(|z| z.names())
}

/// The host a Cortex XDR online triage was taken from: the `host_name` column
/// its tables all carry, read from the smallest table that has a row.
pub fn cortex_online_hostname(zip_path: &Path) -> Option<String> {
    use evidencefs::FileSystem;
    evidencefs::diag::set_quiet(true);
    let zip = evidencefs::fs::zipfs::ZipFs::open(zip_path).ok()?;
    let mut tables: Vec<(u64, String)> = Vec::new();
    for dir in zip.read_dir("/").unwrap_or_default().into_iter().filter(|e| e.is_dir()) {
        tables.extend(zip.read_dir(&dir.path).unwrap_or_default().into_iter().filter(|e| e.is_file() && e.size > 0 && e.size <= 16 << 20 && e.name.to_lowercase().ends_with(".csv")).map(|e| (e.size, e.path)));
    }
    tables.sort();
    let host = tables.into_iter().find_map(|(_, path)| {
        let text = zip.read(&path, None, 16 << 20).ok()?;
        let (mut column, mut host) = (None, None);
        let _ = evidencefs::fs::cortexfs::csv_records(&text[..], |record| match column {
            None => {
                column = record.iter().position(|c| c == "host_name");
                column.is_some()
            }
            Some(c) => {
                host = record.get(c).map(|h| h.trim().to_string()).filter(|h| !h.is_empty());
                false
            }
        });
        host
    });
    let _ = evidencefs::diag::drain();
    host
}

/// Inspects an archive to detect triage package type and hostname
pub fn inspect_triage_archive(path: &Path) -> Option<TriageInfo> {
    if !path.exists() {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    let entries = read_zip_top_entries(path).unwrap_or_default();
    let kind = detect_triage_type(&path_str, &entries).unwrap_or(TriageType::Generic);
    let hostname = if kind == TriageType::CortexXdrOnline {
        // the host as the agent reported it; the name of the download is the fallback
        cortex_online_hostname(path).or_else(|| path.file_stem().map(|s| s.to_string_lossy().to_string()))
    } else {
        extract_triage_hostname(&path_str, kind)
    };
    Some(TriageInfo { kind, source_path: path_str, hostname })
}

/// What copying the relevant files of one archive gave.
#[derive(Default)]
struct Copied {
    files: usize,
    /// Members that are encrypted with a password that is not known.
    locked: usize,
    /// Members that could not be read whole, with why.
    failed: Vec<String>,
    /// Files whose time on the host is not known, as the parsers cite them.
    undated: Vec<String>,
    /// Members that are disk images by their name: not copied with the rest,
    /// taken out and read as images (see [`take_images`]).
    images: Vec<ImageEntry>,
}

/// A member of an archive that is a disk image by its name.
#[derive(Clone, Debug, PartialEq)]
struct ImageEntry {
    /// Its path in the archive, as the reader of the archive takes it.
    path: String,
    /// The same, as it is cited (no leading slash).
    cited: String,
    size: u64,
}

/// A file of a disk image set by its name, as a member of an archive. What a
/// Linux collection brings from `/boot` under `.img` is not a disk.
fn image_name_in_archive(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.starts_with("initrd") || lower.starts_with("initramfs") || lower.starts_with("vmlinuz") {
        return false;
    }
    super::image::is_image_file(Path::new(name))
}

/// Smallest member taken out as a disk when only `.dd`, `.raw`, `.img` or `.001`
/// says it is one: packages carry small files under those names that are not disks.
const AMBIGUOUS_IMAGE_MIN: u64 = 16 << 20;

/// Whether only the extension of this name says disk image, and loosely: a raw
/// copy (`.dd`, `.raw`, `.img`) or a numbered part (`.001`, `.002`…).
fn loosely_named_image(name: &str) -> bool {
    let lower = name.to_lowercase();
    match lower.rsplit_once('.') {
        Some((_, ext)) => matches!(ext, "dd" | "raw" | "img") || (ext.len() == 3 && ext.bytes().all(|b| b.is_ascii_digit())),
        None => false,
    }
}

/// Of the members that are images by name, the ones to take out, and the ones
/// left in with the reason that is said for each. A name that is surely an image
/// (`.E01` and its segments, `.vmdk`, `.vhd`, `.vhdx`, `.qcow2`) is taken. A raw
/// copy is taken when it is large enough to be a disk and its name does not say
/// memory; a numbered part when the `.001` of its set is taken. Small files
/// under a loose name are left without a word: they are not disks.
fn images_to_take(images: &[ImageEntry]) -> (Vec<ImageEntry>, Vec<(String, String)>) {
    let name_of = |i: &ImageEntry| i.cited.rsplit('/').next().unwrap_or(&i.cited).to_lowercase();
    let numbered = |n: &str| n.rsplit_once('.').is_some_and(|(_, e)| e.len() == 3 && e.bytes().all(|b| b.is_ascii_digit()));
    let (mut take, mut said): (Vec<ImageEntry>, Vec<(String, String)>) = (Vec::new(), Vec::new());
    // first what stands by itself, then the numbered parts that follow a first part taken
    for i in images {
        let name = name_of(i);
        if !loosely_named_image(&name) {
            take.push(i.clone());
            continue;
        }
        if numbered(&name) && !name.ends_with(".001") {
            continue;
        }
        if i.size < AMBIGUOUS_IMAGE_MIN {
            continue;
        }
        if ["mem", "ram", "pagefile", "hiberfil", "swap"].iter().any(|w| name.contains(w)) {
            said.push((i.cited.clone(), format!("{}, by its name a copy of memory and not of a disk: not taken out", crate::resources::human(i.size))));
            continue;
        }
        take.push(i.clone());
    }
    let firsts: Vec<String> = take.iter().map(|i| i.cited.to_lowercase()).filter(|c| c.ends_with(".001")).map(|c| c[..c.len() - 3].to_string()).collect();
    for i in images {
        let name = name_of(i);
        let lower = i.cited.to_lowercase();
        if numbered(&name) && !name.ends_with(".001") && firsts.iter().any(|f| lower.len() == f.len() + 3 && lower.starts_with(f.as_str())) {
            take.push(i.clone());
        }
    }
    (take, said)
}

/// Why `need` bytes do not fit on the disk of the staging folder, or `None` when
/// they do (or when the room cannot be known, and the copy is tried). The same
/// reserve is kept free as for everything else that is staged.
fn no_room_for(need: u64, room: Option<(u64, u64)>) -> Option<String> {
    let (free, total) = room?;
    let reserve = crate::resources::reserve_of(total);
    (free < need.saturating_add(reserve)).then(|| {
        format!(
            "{} to take out, {} free on the temporary disk ({} of it is kept free)",
            crate::resources::human(need),
            crate::resources::human(free),
            crate::resources::human(reserve)
        )
    })
}

/// Suffix of the folder, beside the folder an archive is unpacked into, that
/// holds the disk images found inside the archive and what was read of them.
/// It is not under the archive's own folder: what an image gives is an evidence
/// root of its own, never read twice.
pub const IMAGES_INSIDE_SUFFIX: &str = "__images_inside";

/// Suffix of the folder, beside the folder an archive is unpacked into, that
/// the reader of the archive keeps its own temporary copies in while it is open.
const SCRATCH_SUFFIX: &str = "__scratch";

/// Takes the disk images found in one archive out into `hold` and reads each
/// like an image given by itself: returns the evidence roots they gave. An
/// image is never left in without a word: no room for it, a copy that failed
/// and an image that does not open are each a diagnostic. The copies of the
/// images are removed once read; what was staged from them stays.
fn take_images(fs_in: &dyn evidencefs::FileSystem, images: &[ImageEntry], hold: &Path, tag: usize, archive: &Path, silent: bool) -> Vec<PathBuf> {
    use crate::errors::FaramirError as F;
    use crate::windows::diag;
    let (take, said) = images_to_take(images);
    for (name, why) in said {
        diag::record(F::ImageInsideArchive(format!("{}: {name}: {why}", archive.display())));
    }
    let Some(first) = take.first() else { return Vec::new() };
    let need: u64 = take.iter().map(|i| i.size).sum();
    let listed = format!("{}{}", first.cited, if take.len() > 1 { format!(" and {} more file(s)", take.len() - 1) } else { String::new() });
    let files_dir = hold.join(format!("files_{tag}"));
    if let Err(e) = fs::create_dir_all(&files_dir) {
        diag::record(F::ImageInsideArchive(format!("{}: {listed}: no folder to take it out into ({}): {e}", archive.display(), files_dir.display())));
        return Vec::new();
    }
    if let Some(why) = no_room_for(need, crate::resources::free_and_total(&files_dir)) {
        diag::record(F::ImageInsideArchive(format!(
            "{}: {listed}: {why}. Not read: unpack the archive where there is room and give the image itself",
            archive.display()
        )));
        return Vec::new();
    }
    log_message(silent, &format!("💿 Disk image inside the archive: {listed} ({}), taking it out to read it", crate::resources::human(need)));
    crate::progress::step(crate::progress::Phase::Unpacking, format!("{}: taking out the disk image inside it ({listed}, {})", archive.file_name().unwrap_or_default().to_string_lossy(), crate::resources::human(need)));
    let mut out: Vec<(PathBuf, &ImageEntry)> = Vec::new();
    for i in &take {
        let Some(relative) = super::safe_relative(&i.cited) else { continue };
        let to = files_dir.join(relative);
        match evidencefs::extract_file(fs_in, &i.path, None, &to, true, None) {
            Ok(_) => out.push((to, i)),
            Err(e) => {
                let _ = fs::remove_file(&to);
                diag::record(F::ImageInsideArchive(format!("{}: {} ({}): could not be taken out: {e}", archive.display(), i.cited, crate::resources::human(i.size))));
            }
        }
    }
    let _ = evidencefs::diag::drain();
    let mut roots = Vec::new();
    for (n, (file, i)) in out.iter().enumerate() {
        // (a later segment, or a part of a disk that is beside it, is read through its first)
        if !super::image::is_primary_image_segment(file) {
            continue;
        }
        if loosely_named_image(&i.cited) && super::image::sniff_image_kind(file).is_none() {
            log_message(silent, &format!("  ├─ {}: nothing a disk starts with in it, not read as an image", i.cited));
            continue;
        }
        match super::image::unpack_disk_image(file, &hold.join(format!("read_{tag}_{n}")), silent) {
            Ok(dir) => roots.push(dir),
            Err(e) => drop(diag::record(F::ImageOpenFailed(format!("{}: {} inside it: {e}", archive.display(), i.cited)))),
        }
    }
    // the copies are as large as the disks: gone as soon as they are read
    for (file, _) in &out {
        let _ = fs::remove_file(file);
    }
    roots
}

/// Copies the files of `fs` that hold persistence into `dest`, keeping the tree.
/// An archive inside the archive is not copied: it is read as one of its own.
fn copy_relevant(fs: &dyn evidencefs::FileSystem, dest: &Path) -> Copied {
    let mut out = Copied::default();
    evidencefs::fs::walk(fs, "/", &evidencefs::WalkOptions::default(), &mut |e| {
        let cited = e.path.trim_start_matches('/');
        // a disk image inside the archive is not one of its files: it is read as an image
        if e.is_file() && !e.deleted && !is_relevant_artifact(cited) && image_name_in_archive(&e.name) {
            out.images.push(ImageEntry { path: e.path.clone(), cited: cited.to_string(), size: e.size });
            return evidencefs::WalkStep::Continue;
        }
        if !e.is_file() || e.deleted || !is_relevant_artifact(cited) || is_supported_archive(Path::new(&e.name)) {
            return evidencefs::WalkStep::Continue;
        }
        // (a name of the archive is the archive's word: nothing in it leaves `dest`)
        let Some(relative) = super::safe_relative(cited) else { return evidencefs::WalkStep::Continue };
        match evidencefs::extract_file(fs, &e.path, None, &dest.join(relative), true, None) {
            Ok(_) => {
                out.files += 1;
                if e.times.modified.is_none() {
                    out.undated.push(e.path.clone());
                }
            }
            Err(err) if err.code.name == "ZIP_ENCRYPTED" => out.locked += 1,
            Err(err) => out.failed.push(format!("{cited}: {err}")),
        }
        evidencefs::WalkStep::Continue
    });
    let _ = evidencefs::diag::drain();
    out
}

/// Unpacks the files of an archive that hold persistence (zip, tar, tar.gz) into
/// a staging folder, and returns the evidence roots it gives: the folder of the
/// archive, and the folder of every archive inside it that is a Linux
/// collection of its own.
pub fn unpack_archive_recursive(archive_path: &Path, dest_base: &Path, silent: bool) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    use evidencefs::MountSource;
    let stem = archive_path.file_stem().and_then(|s| s.to_str()).unwrap_or("extracted");
    let target_dir = dest_base.join(stem);
    fs::create_dir_all(&target_dir)?;

    let lower = archive_path.to_string_lossy().to_lowercase();
    if !(lower.ends_with(".zip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".tar")) {
        return Err(format!("unsupported archive format (only zip, tar, tar.gz/tgz can be unpacked): {}", archive_path.display()).into());
    }

    evidencefs::diag::set_quiet(true);
    // What the reader copies out to open it (an archive inside the archive, a
    // compressed tar decompressed once) goes to a folder of this unpacking alone,
    // in the staging folder of the target: on the disk the run was told to use,
    // and never a folder another target being read at the same time also writes.
    let scratch = dest_base.join(format!("{stem}{SCRATCH_SUFFIX}"));
    let options = evidencefs::OpenOptions { snapshots: false, lvm: false, nested_archives: MAX_NESTED_ARCHIVE_DEPTH, temp_dir: Some(scratch), ..Default::default() };
    let opened = evidencefs::Evidence::open(archive_path, &options);
    let _ = evidencefs::diag::drain();
    let ev = opened.map_err(|e| e.to_string())?;

    // A Cortex XDR online triage keeps each collector's files in a zip of its
    // own, under made-up names; its manifest says where each one was. It is read
    // as the tree of the host, one evidence root, and nothing else is unpacked.
    if ev.triage.as_ref().is_some_and(|t| t.kind == TriageType::CortexXdrOnline) {
        if let Some(host) = ev.mounts.iter().find(|m| m.label == "cortex_host") {
            let copied = copy_relevant(host.fs.as_ref(), &target_dir);
            let loose = walkdir::WalkDir::new(target_dir.join(evidencefs::fs::cortexfs::LOOSE_DIR)).into_iter().flatten().filter(|e| e.path().is_file()).count();
            // their time on disk would be the moment of this unpacking, which says
            // nothing about the host: their findings carry no time
            if !copied.undated.is_empty() {
                let _ = fs::write(target_dir.join(crate::parsers::linux::UNDATED_MARKER), copied.undated.join("\n"));
            }
            log_message(silent, &format!("📦 Cortex XDR online triage: {} file(s) put back at their path on the host{}", copied.files - loose, if loose > 0 { format!(", {loose} with no manifest entry kept under their collector") } else { String::new() }));
        }
        return Ok(vec![target_dir]);
    }

    // The archive, and every archive inside it next to where it was found
    // (`<name>_extracted/`), so the whole package stays one evidence root: one
    // host, one search space for hives and their transaction logs.
    let mut placed: std::collections::HashMap<String, PathBuf> = std::collections::HashMap::new();
    let mut roots = vec![target_dir.clone()];
    let mut image_roots: Vec<PathBuf> = Vec::new();
    let hold = dest_base.join(format!("{stem}{IMAGES_INSIDE_SUFFIX}"));
    let (mut files, mut locked, mut failed) = (0usize, 0usize, Vec::new());
    for (tag, mount) in ev.mounts.iter().enumerate() {
        let dest = match &mount.source {
            MountSource::Archive { .. } => target_dir.clone(),
            MountSource::Nested { parent, path, .. } => {
                let (Some(base), Some(relative)) = (placed.get(parent), super::safe_relative(path)) else { continue };
                let dest = nested_extraction_dir(&base.join(relative));
                log_message(silent, &format!("📦 Unpacking nested archive: {}{path} -> {}", parent, dest.display()));
                dest
            }
            _ => continue,
        };
        placed.insert(mount.label.clone(), dest.clone());
        let copied = copy_relevant(mount.fs.as_ref(), &dest);
        image_roots.extend(take_images(mount.fs.as_ref(), &copied.images, &hold, tag, archive_path, silent));
        files += copied.files;
        locked += copied.locked;
        failed.extend(copied.failed);
        if matches!(mount.source, MountSource::Nested { .. }) && dest.is_dir() && crate::parsers::linux::is_linux_target(&dest) {
            roots.push(dest);
        }
    }
    // what the disk images inside gave: evidence roots of their own, after the archive's
    let read_images = !image_roots.is_empty();
    roots.extend(image_roots);
    // No password opened it: said, rather than an empty timeline called done.
    if files == 0 && locked > 0 && !read_images {
        return Err(format!("{}: encrypted, and none of the known forensic passwords opens it", archive_path.display()).into());
    }
    if locked > 0 {
        failed.push(format!("{locked} member(s) encrypted with a password that is not known"));
    }
    if !failed.is_empty() {
        log_message(silent, &format!("⚠️ Warning: {} file(s) of {} could not be unpacked whole (first: {})", failed.len(), archive_path.display(), failed[0]));
        crate::windows::diag::record(crate::errors::FaramirError::ArchiveUnpackError(format!("{}: {} file(s) not unpacked whole, first {}", archive_path.display(), failed.len(), failed[0])));
    }
    Ok(roots)
}

/// Maximum depth of archive-inside-archive nesting that is unpacked.
pub const MAX_NESTED_ARCHIVE_DEPTH: usize = 4;

/// Folder a nested archive is unpacked into (next to the archive itself).
pub fn nested_extraction_dir(nested_archive: &Path) -> PathBuf {
    let stem = nested_archive
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "nested".to_string());
    let stem = stem
        .strip_suffix(".tar.gz")
        .or_else(|| stem.strip_suffix(".tgz"))
        .or_else(|| stem.strip_suffix(".zip"))
        .or_else(|| stem.strip_suffix(".tar"))
        .unwrap_or(&stem)
        .to_string();
    nested_archive
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("{stem}_extracted"))
}

#[cfg(test)]
mod hostile_name_tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    fn files_under(dir: &Path) -> Vec<PathBuf> {
        walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.path().is_file()).map(|e| e.path().to_path_buf()).collect()
    }

    /// An archive is hostile input: a rooted name, a drive or a `..` in an entry
    /// must not put a file outside the folder it is unpacked into.
    #[test]
    fn a_zip_entry_cannot_leave_the_staging_folder() {
        let base = crate::ingest::Staging::new("faramir_ziptest").unwrap();
        let (zip_path, staging) = (base.path().join("evil.zip"), base.path().join("inner").join("staging"));
        std::fs::create_dir_all(&staging).unwrap();
        let mut w = zip::ZipWriter::new(File::create(&zip_path).unwrap());
        let opts = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for name in ["/Windows/System32/config/SOFTWARE", "..\\..\\Windows\\System32\\config\\SAM", "../Windows/System32/config/SYSTEM", "C:\\Windows\\System32\\config\\SECURITY", "Windows/System32/config/DEFAULT"] {
            w.start_file(name, opts).unwrap();
            w.write_all(b"regf").unwrap();
        }
        w.finish().unwrap();
        let roots = unpack_archive_recursive(&zip_path, &staging, true).unwrap();
        assert_eq!(roots, vec![staging.join("evil")]);
        assert_eq!(files_under(&staging).len(), 5, "{:?}", files_under(&staging));
        // nothing next to the staging folder but the staging folder itself (and the zip)
        let stray: Vec<PathBuf> = files_under(base.path()).into_iter().filter(|p| !p.starts_with(&staging) && *p != zip_path).collect();
        assert!(stray.is_empty(), "{stray:?}");
    }

    /// The same for a tar, and its links are never created.
    #[test]
    fn a_tar_entry_cannot_leave_the_staging_folder() {
        let base = crate::ingest::Staging::new("faramir_tartest").unwrap();
        let (tar_path, staging) = (base.path().join("evil.tar"), base.path().join("inner").join("staging"));
        std::fs::create_dir_all(&staging).unwrap();
        let mut b = tar::Builder::new(File::create(&tar_path).unwrap());
        for name in ["etc/cron.d/ok", "etc/cron.d/../../../cron.d/up"] {
            let mut h = tar::Header::new_gnu();
            h.set_size(4);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            // (the builder refuses `..` in a path it is given: written into the header)
            let bytes = name.as_bytes();
            h.as_old_mut().name[..bytes.len()].copy_from_slice(bytes);
            h.set_cksum();
            b.append(&h, &b"x y\n"[..]).unwrap();
        }
        let mut link = tar::Header::new_gnu();
        link.set_size(0);
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_path("etc/cron.d/link").unwrap();
        link.set_link_name("/etc/passwd").unwrap();
        link.set_cksum();
        b.append(&link, std::io::empty()).unwrap();
        b.into_inner().unwrap();
        unpack_archive_recursive(&tar_path, &staging, true).unwrap();
        let stray: Vec<PathBuf> = files_under(base.path()).into_iter().filter(|p| !p.starts_with(&staging) && *p != tar_path).collect();
        assert!(stray.is_empty(), "{stray:?}");
        assert!(staging.join("evil").join("etc").join("cron.d").join("ok").is_file());
        assert!(!staging.join("evil").join("etc").join("cron.d").join("link").exists());
    }

    /// Targets are read several at a time, and packages of one collector have
    /// the same names inside and out: what the reader copies out of one to open
    /// it never meets what it copies out of another, and stays in the staging
    /// folder of its target.
    #[test]
    fn packages_of_the_same_name_unpacked_at_once_never_take_each_other_s_files() {
        const THREADS: usize = 8;
        const TIMES: usize = 40;
        let base = crate::ingest::Staging::new("faramir_sametest").unwrap();
        let zipped = |entries: &[(&str, &[u8])]| {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            for (name, data) in entries {
                w.start_file(*name, zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored)).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap().into_inner()
        };
        let start = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let workers: Vec<_> = (0..THREADS)
            .map(|n| {
                let (folder, start) = (base.path().join(format!("t{n}")), start.clone());
                let line = format!("* * * * * root /opt/host{n}/run.sh\n");
                let inner = zipped(&[("etc/cron.d/job", line.as_bytes())]);
                let outer = zipped(&[("output/collector/script_output.zip", &inner)]);
                std::thread::spawn(move || {
                    std::fs::create_dir_all(&folder).unwrap();
                    let zip_path = folder.join("offline_collector_output.zip");
                    std::fs::write(&zip_path, outer).unwrap();
                    start.wait();
                    for i in 0..TIMES {
                        let staging = folder.join(format!("staging{i}"));
                        let roots = unpack_archive_recursive(&zip_path, &staging, true).unwrap();
                        let job = roots[0].join("output").join("collector").join("script_output_extracted").join("etc").join("cron.d").join("job");
                        assert_eq!(std::fs::read_to_string(&job).ok().as_deref(), Some(line.as_str()), "target {n}, time {i}");
                        // its copies were in the staging folder, and are gone with the reader
                        let scratch = staging.join(format!("offline_collector_output{SCRATCH_SUFFIX}"));
                        assert!(scratch.is_dir() && files_under(&scratch).is_empty(), "{:?}", files_under(&scratch));
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        crate::windows::diag::clear();
    }

    #[test]
    fn the_shell_profiles_the_parser_reads_are_unpacked() {
        for name in ["home/bob/.bash_profile", "home/bob/.bash_login", "home/bob/.zprofile", "home/bob/.profile", "home/bob/.bashrc"] {
            assert!(is_relevant_artifact(name), "{name}");
        }
    }

    /// The `web.config` of a site of IIS is taken from a package, wherever the
    /// package starts, and the copies IIS keeps of its own configuration are not sites.
    #[test]
    fn the_web_config_of_a_site_is_taken_from_a_package() {
        for name in ["inetpub/wwwroot/web.config", "C/inetpub/wwwroot/app/Web.config", "host/C/inetpub/site/web.config", "C/Windows/Microsoft.NET/Framework64/v4.0.30319/Config/machine.config", "Windows/Microsoft.NET/Framework/v2.0.50727/CONFIG/web.config"] {
            assert!(is_relevant_artifact(name), "{name}");
        }
        for name in ["inetpub/history/CFGHISTORY_0000000001/web.config", "Users/bob/source/web.config"] {
            assert!(!is_relevant_artifact(name), "{name}");
        }
    }

    fn member(cited: &str, size: u64) -> ImageEntry {
        ImageEntry { path: format!("/{cited}"), cited: cited.to_string(), size }
    }

    /// A disk image in an archive is taken out by what its name says; a loose
    /// name needs the size of a disk, and a name that says memory is said and left.
    #[test]
    fn the_disk_images_of_an_archive_are_the_ones_taken_out() {
        let big = 40 << 30;
        let all = [
            member("case/dc01.E01", big),
            member("case/dc01.E02", big),
            member("vm/web.vmdk", 900),
            member("vm/web-flat.vmdk", big),
            member("disks/data.vhdx", big),
            member("raw/sda.dd", big),
            member("raw/split.001", big),
            member("raw/split.002", big),
            member("raw/split.003", big),
            member("other/orphan.002", big),
            member("uploads/small.img", 4 << 20),
            member("uploads/journal.001", 2048),
            member("memory/memdump.raw", big),
        ];
        let (take, said) = images_to_take(&all);
        let mut names: Vec<&str> = take.iter().map(|i| i.cited.as_str()).collect();
        names.sort();
        assert_eq!(names, ["case/dc01.E01", "case/dc01.E02", "disks/data.vhdx", "raw/sda.dd", "raw/split.001", "raw/split.002", "raw/split.003", "vm/web-flat.vmdk", "vm/web.vmdk"]);
        assert_eq!(said.len(), 1);
        assert!(said[0].0 == "memory/memdump.raw" && said[0].1.contains("copy of memory"), "{said:?}");
        assert_eq!(images_to_take(&[]), (Vec::new(), Vec::new()));
    }

    #[test]
    fn a_member_is_a_disk_image_by_its_name_and_what_boot_holds_is_not() {
        for name in ["dc01.E01", "dc01.E17", "web.vmdk", "data.VHDX", "sda.dd", "disk.raw", "x.qcow2", "split.001"] {
            assert!(image_name_in_archive(name), "{name}");
        }
        for name in ["initrd.img", "initramfs-5.14.img", "vmlinuz.img", "SOFTWARE", "Security.evtx", "notes.txt"] {
            assert!(!image_name_in_archive(name), "{name}");
        }
        assert!(loosely_named_image("sda.dd") && loosely_named_image("a.002") && !loosely_named_image("dc01.E01") && !loosely_named_image("web.vmdk"));
    }

    /// An image is taken out only when it fits with the reserve the temporary
    /// disk always keeps; when the room is not known the copy is tried.
    #[test]
    fn an_image_is_taken_out_of_an_archive_only_when_there_is_room_for_it() {
        let gb = 1u64 << 30;
        // 100 GB disk, 50 GB free, 2 GB kept free
        assert_eq!(no_room_for(40 * gb, Some((50 * gb, 100 * gb))), None);
        let why = no_room_for(49 * gb, Some((50 * gb, 100 * gb))).unwrap();
        assert!(why.contains("49.0 GB to take out") && why.contains("50.0 GB free"), "{why}");
        assert!(no_room_for(60 * gb, Some((50 * gb, 100 * gb))).is_some());
        assert_eq!(no_room_for(60 * gb, None), None);
    }

    /// A disk image in a zip is not one of the files copied with the rest, and
    /// it is not passed over: it is in the list of what is read as an image.
    #[test]
    fn a_disk_image_in_a_zip_is_kept_apart_from_the_files_copied() {
        let base = crate::ingest::Staging::new("faramir_zipimg").unwrap();
        let zip_path = base.path().join("pack.zip");
        {
            let mut zip = zip::ZipWriter::new(File::create(&zip_path).unwrap());
            let opts = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zip.start_file("host/C/Windows/System32/config/SOFTWARE", opts).unwrap();
            zip.write_all(b"regf").unwrap();
            zip.start_file("images/dc01.E01", opts).unwrap();
            zip.write_all(b"not really an image").unwrap();
            zip.start_file("images/dc01.E02", opts).unwrap();
            zip.write_all(b"second").unwrap();
            zip.finish().unwrap();
        }
        evidencefs::diag::set_quiet(true);
        let z = evidencefs::fs::zipfs::ZipFs::open(&zip_path).unwrap();
        let dest = base.path().join("out");
        let copied = copy_relevant(&z, &dest);
        let mut inside: Vec<&str> = copied.images.iter().map(|i| i.cited.as_str()).collect();
        inside.sort();
        assert_eq!(inside, ["images/dc01.E01", "images/dc01.E02"]);
        assert!(files_under(&dest).iter().all(|p| !p.to_string_lossy().to_lowercase().contains("dc01")), "{:?}", files_under(&dest));
        // taken out, the one that is not an image is said, and nothing is left behind
        crate::windows::diag::clear();
        let hold = base.path().join(format!("pack{IMAGES_INSIDE_SUFFIX}"));
        let roots = take_images(&z, &copied.images, &hold, 0, &zip_path, true);
        assert!(roots.is_empty());
        assert_eq!(crate::windows::diag::count("ERR_ING_IMAGE_OPEN"), 1);
        assert!(files_under(&hold).iter().all(|p| !p.to_string_lossy().to_lowercase().ends_with(".e01")), "{:?}", files_under(&hold));
    }
}
