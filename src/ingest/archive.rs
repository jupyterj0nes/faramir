use chrono::Local;
use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use tar::Archive as TarArchive;
use zip::read::ZipArchive;

use crate::ingest::triage::{detect_triage_type, extract_triage_hostname, TriageInfo, TriageType};

/// Known forensic passwords used across DFIR investigations, CTFs, and triage tools
const FORENSIC_PASSWORDS: &[&[u8]] = &[
    b"",
    b"infected",
    b"cyberdefenders.org",
    b"malware",
    b"password",
    b"velox",
    b"Velociraptor",
];

/// Logs a message with Caarea branding and a human-readable timestamp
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

/// Reads the top-level entries of a ZIP without deep extraction
pub fn read_zip_top_entries(zip_path: &Path) -> Option<Vec<String>> {
    let file = File::open(zip_path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let mut names = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i) {
            names.push(entry.name().to_string());
        }
    }
    Some(names)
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

    Some(TriageInfo {
        kind,
        source_path: path_str,
        hostname,
    })
}

/// Recursively unpacks relevant artifacts from an archive (ZIP, TAR, GZ) into a staging directory
pub fn unpack_archive_recursive(
    archive_path: &Path,
    dest_base: &Path,
    silent: bool,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let stem = archive_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("extracted");

    let target_dir = dest_base.join(stem);
    fs::create_dir_all(&target_dir)?;

    let path_str = archive_path.to_string_lossy().to_lowercase();

    if path_str.ends_with(".zip") {
        // A Cortex XDR online triage keeps each collector's files in a zip of
        // its own, under made-up names (`entry_1_0/crontab`); its manifest says
        // where each one was. The package is rebuilt as the tree of the host,
        // one evidence root, and nothing is left to unpack after that.
        let entries = read_zip_top_entries(archive_path).unwrap_or_default();
        if crate::ingest::triage::is_cortex_online_layout(&entries) {
            let (placed, loose) = unpack_cortex_online(archive_path, &target_dir, silent)?;
            log_message(silent, &format!("📦 Cortex XDR online triage: {placed} file(s) put back at their path on the host{}", if loose > 0 { format!(", {loose} with no manifest entry kept under their collector") } else { String::new() }));
            return Ok(vec![target_dir]);
        }
        unpack_zip(archive_path, &target_dir, silent)?;
    } else if path_str.ends_with(".tar.gz") || path_str.ends_with(".tgz") {
        unpack_tar_gz(archive_path, &target_dir, silent)?;
    } else if path_str.ends_with(".tar") {
        unpack_tar(archive_path, &target_dir, silent)?;
    } else {
        return Err(format!(
            "unsupported archive format (only zip, tar, tar.gz/tgz can be unpacked): {}",
            archive_path.display()
        )
        .into());
    }

    // Nested archives (Cortex XDR `<module>-collection/script_output.zip`, Velociraptor
    // `data.zip`, UAC tarballs inside a case zip, …) are unpacked IN PLACE, next to
    // where they were found, so the whole package stays one evidence root: one host,
    // one hive/transaction-log search space, no duplicate processing.
    let nested_linux_roots = scan_and_unpack_nested(&target_dir, silent, 0)?;
    let mut all_dirs = vec![target_dir];
    all_dirs.extend(nested_linux_roots);
    Ok(all_dirs)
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

/// Unpacks relevant files from a ZIP archive, attempting known forensic passwords if encrypted
fn unpack_zip(zip_path: &Path, target_dir: &Path, silent: bool) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;

    // Probe passwords on the first file entry
    let mut working_pwd: Option<&[u8]> = None;
    let entry_count = archive.len();

    let test_idx = (0..entry_count)
        .find(|&i| archive.by_index_raw(i).map(|e| !e.is_dir()).unwrap_or(false))
        .unwrap_or(0);

    for &pwd in FORENSIC_PASSWORDS {
        let f = match File::open(zip_path) {
            Ok(file) => file,
            Err(_) => break,
        };
        let mut probe_archive = match ZipArchive::new(f) {
            Ok(a) => a,
            Err(_) => break,
        };

        let success = if pwd.is_empty() {
            if let Ok(mut e) = probe_archive.by_index(test_idx) {
                let mut buf = [0u8; 4];
                e.read(&mut buf).is_ok()
            } else {
                false
            }
        } else if let Ok(Ok(mut e)) = probe_archive.by_index_decrypt(test_idx, pwd) {
            let mut buf = [0u8; 4];
            e.read(&mut buf).is_ok()
        } else {
            false
        };

        if success {
            working_pwd = Some(pwd);
            if !pwd.is_empty() {
                log_message(
                    silent,
                    &format!(
                        "🔓 Archive is password-protected. Unlocked with known forensic password for: {}",
                        zip_path.display()
                    ),
                );
            }
            break;
        }
    }

    // No password opened it: say so, rather than unpack nothing and call it done.
    if working_pwd.is_none() {
        if let Err(zip::result::ZipError::UnsupportedArchive(why)) = archive.by_index(test_idx).map(|_| ()) {
            if why.to_ascii_lowercase().contains("password") {
                return Err(format!("{}: encrypted, and none of the known forensic passwords opens it", zip_path.display()).into());
            }
        }
    }

    let mut failed: Vec<String> = Vec::new();
    for i in 0..entry_count {
        let mut entry = match working_pwd {
            Some(pwd) if !pwd.is_empty() => match archive.by_index_decrypt(i, pwd) {
                Ok(Ok(e)) => e,
                _ => continue,
            },
            _ => match archive.by_index(i) {
                Ok(e) => e,
                Err(_) => continue,
            },
        };

        if entry.is_dir() {
            continue;
        }

        let entry_name = entry.name().to_string();
        if !is_relevant_artifact(&entry_name) {
            continue;
        }

        // The name is the archive's word: relative and harmless before it is joined
        // (a rooted name, a drive or a `..` must not leave the staging folder).
        let Some(clean_relative) = super::safe_relative(&entry_name) else { continue };
        let out_path = target_dir.join(clean_relative);

        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        // The entry's own time, when it has one (1980-01-01 is "none"): the Linux
        // parsers date a finding by its file's time, and the moment of this
        // unpacking says nothing about the host. A zip keeps no zone: read as UTC.
        let stamp = {
            let t = entry.last_modified();
            chrono::NaiveDate::from_ymd_opt(t.year() as i32, t.month() as u32, t.day() as u32)
                .and_then(|d| d.and_hms_opt(t.hour() as u32, t.minute() as u32, t.second() as u32))
                .map(|dt| dt.and_utc().timestamp())
                .filter(|&s| s > 315_532_800)
        };
        match File::create(&out_path) {
            Ok(mut out_file) => match io::copy(&mut entry, &mut out_file) {
                Ok(_) => {
                    if let Some(t) = stamp.and_then(|s| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s as u64))) {
                        let _ = out_file.set_modified(t);
                    }
                }
                Err(e) => failed.push(format!("{entry_name}: {e}")),
            },
            Err(e) => failed.push(format!("{entry_name}: {e}")),
        }
    }
    if !failed.is_empty() {
        log_message(silent, &format!("⚠️ Warning: {} file(s) of {} could not be unpacked whole (first: {})", failed.len(), zip_path.display(), failed[0]));
        crate::windows::diag::record(crate::errors::FaramirError::ArchiveUnpackError(format!("{}: {} file(s) not unpacked whole, first {}", zip_path.display(), failed.len(), failed[0])));
    }

    Ok(())
}

/// The host a Cortex XDR online triage was taken from: the `host_name` column
/// its tables all carry, read from the first table that has a row.
pub fn cortex_online_hostname(zip_path: &Path) -> Option<String> {
    let file = File::open(zip_path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let mut tables: Vec<(u64, usize)> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(e) = archive.by_index_raw(i) {
            if e.name().to_lowercase().ends_with(".csv") && e.size() > 0 {
                tables.push((e.size(), i));
            }
        }
    }
    tables.sort(); // the small ones first: one row is all that is needed
    for (_, i) in tables {
        let Ok(entry) = archive.by_index(i) else { continue };
        let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(entry);
        let Some(col) = reader.headers().ok().and_then(|h| h.iter().position(|c| c == "host_name")) else { continue };
        if let Some(Ok(record)) = reader.records().next() {
            if let Some(host) = record.get(col).map(str::trim).filter(|h| !h.is_empty()) {
                return Some(host.to_string());
            }
        }
    }
    None
}

/// A path as it was on the host, made relative and harmless: no drive colon,
/// no `..`, no empty or `.` component. `None` when nothing is left.
fn host_path_to_relative(path: &str) -> Option<PathBuf> {
    super::safe_relative(path)
}

/// Modification times of the host's files as the triage's own listing gives
/// them (`bodyfile/bodyfile.csv`: `name`, `mtime` in milliseconds). The
/// collectors' zips carry no times, so without this every file would be dated
/// at the moment it was unpacked.
fn cortex_online_mtimes<R: Read + io::Seek>(archive: &mut ZipArchive<R>) -> std::collections::HashMap<String, u64> {
    let mut out = std::collections::HashMap::new();
    let idx = (0..archive.len()).find(|&i| archive.by_index_raw(i).map(|e| e.name().replace('\\', "/").eq_ignore_ascii_case("bodyfile/bodyfile.csv")).unwrap_or(false));
    let Some(idx) = idx else { return out };
    let Ok(entry) = archive.by_index(idx) else { return out };
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(entry);
    let Ok(headers) = reader.headers().cloned() else { return out };
    let (Some(name), Some(mtime)) = (headers.iter().position(|c| c == "name"), headers.iter().position(|c| c == "mtime")) else { return out };
    for record in reader.records().flatten() {
        if let (Some(n), Some(Ok(ms))) = (record.get(name), record.get(mtime).map(|m| m.trim().parse::<u64>())) {
            if ms > 0 {
                out.insert(n.to_string(), ms);
            }
        }
    }
    out
}

/// Unpacks a Cortex XDR online triage into `target_dir` as the tree of the
/// host. Every collector zip (`<collector>/<collector>_<id>_<id>.zip`) has a
/// `manifest.json` whose `entries[].files[]` give, for each file, its `path`
/// on the host and its `archivedPath` inside the zip; each relevant file is
/// written at `target_dir/<path>`. A file the manifest does not name stays
/// under `<collector>/`. The files whose time on the host is unknown are
/// listed in [`crate::parsers::linux::UNDATED_MARKER`] at the root, so their
/// findings carry no time instead of the moment of the unpacking. Returns (files put back at their path, files kept
/// under their collector).
pub fn unpack_cortex_online(zip_path: &Path, target_dir: &Path, silent: bool) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mtimes = cortex_online_mtimes(&mut archive);
    let (mut placed, mut loose) = (0usize, 0usize);
    // files whose time on the host is not known: the collectors' zips carry
    // none, and the listing does not name them
    let mut undated: Vec<String> = Vec::new();

    for i in 0..archive.len() {
        let (name, bytes) = {
            let Ok(mut entry) = archive.by_index(i) else { continue };
            let name = entry.name().replace('\\', "/");
            if !crate::ingest::triage::is_cortex_online_collector_zip(&name) {
                continue;
            }
            // (not sized by what the header declares: that is the archive's word)
            let mut bytes = Vec::new();
            if entry.read_to_end(&mut bytes).is_err() {
                log_message(silent, &format!("⚠️ Warning: cannot read collector archive {name}"));
                continue;
            }
            (name, bytes)
        };
        let collector = name.split('/').next().unwrap_or("collector").to_string();
        let mut inner = match ZipArchive::new(io::Cursor::new(bytes)) {
            Ok(a) => a,
            Err(e) => {
                log_message(silent, &format!("⚠️ Warning: collector archive {name} is not a readable zip: {e}"));
                continue;
            }
        };

        // archivedPath -> path on the host
        let mut where_it_was: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let manifest: Option<serde_json::Value> = inner.by_name("manifest.json").ok().and_then(|m| serde_json::from_reader(m).ok());
        match &manifest {
            Some(m) => {
                for entry in m.get("entries").and_then(|e| e.as_array()).into_iter().flatten() {
                    for f in entry.get("files").and_then(|f| f.as_array()).into_iter().flatten() {
                        if let (Some(p), Some(a)) = (f.get("path").and_then(|v| v.as_str()), f.get("archivedPath").and_then(|v| v.as_str())) {
                            where_it_was.insert(a.replace('\\', "/"), p.to_string());
                        }
                    }
                }
            }
            None => log_message(silent, &format!("⚠️ Warning: {name} has no readable manifest.json: its files keep their collector's folder, not their path on the host")),
        }

        for j in 0..inner.len() {
            let Ok(mut f) = inner.by_index(j) else { continue };
            if f.is_dir() {
                continue;
            }
            let archived = f.name().replace('\\', "/");
            // the collector's own report of the run, not files of the host
            if matches!(archived.as_str(), "manifest.json" | "stdout.txt" | "stderr.txt" | "script_output.txt") {
                continue;
            }
            let host_path = where_it_was.get(&archived).cloned();
            let (relative, judged_as) = match &host_path {
                Some(p) => (host_path_to_relative(p), p.clone()),
                None => (host_path_to_relative(&format!("{collector}/{archived}")), format!("{collector}/{archived}")),
            };
            let Some(relative) = relative else { continue };
            if !is_relevant_artifact(&judged_as) {
                continue;
            }
            let as_cited = format!("/{}", relative.to_string_lossy().replace('\\', "/"));
            let out_path = target_dir.join(relative);
            if let Some(parent) = out_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let Ok(mut out_file) = File::create(&out_path) else { continue };
            if io::copy(&mut f, &mut out_file).is_err() {
                continue;
            }
            // on a usr-merged system /lib, /bin and /sbin are /usr/lib, /usr/bin and
            // /usr/sbin: the listing names a file one way and the collector the other
            let listed = host_path.as_ref().and_then(|p| {
                mtimes.get(p).or_else(|| match p.strip_prefix("/usr") {
                    Some(short) if ["/lib/", "/lib64/", "/bin/", "/sbin/"].iter().any(|d| short.starts_with(d)) => mtimes.get(short),
                    Some(_) => None,
                    None if ["/lib/", "/lib64/", "/bin/", "/sbin/"].iter().any(|d| p.starts_with(d)) => mtimes.get(&format!("/usr{p}")),
                    None => None,
                })
            });
            match listed {
                Some(ms) => {
                    if let Some(t) = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_millis(*ms)) {
                        let _ = out_file.set_modified(t);
                    }
                }
                // its time on disk is the moment of this unpacking, which says
                // nothing about the host: its findings will carry no time
                None => undated.push(as_cited),
            }
            if host_path.is_some() { placed += 1 } else { loose += 1 }
        }
    }
    if !undated.is_empty() {
        let _ = fs::write(target_dir.join(crate::parsers::linux::UNDATED_MARKER), undated.join("\n"));
    }
    Ok((placed, loose))
}

/// Unpacks relevant files from a tar.gz / tgz archive
fn unpack_tar_gz(tar_path: &Path, target_dir: &Path, _silent: bool) -> Result<(), Box<dyn std::error::Error>> {
    unpack_tar_entries(TarArchive::new(GzDecoder::new(File::open(tar_path)?)), target_dir)
}

/// Unpacks relevant files from an uncompressed tar archive
fn unpack_tar(tar_path: &Path, target_dir: &Path, _silent: bool) -> Result<(), Box<dyn std::error::Error>> {
    unpack_tar_entries(TarArchive::new(File::open(tar_path)?), target_dir)
}

/// The relevant regular files of a tar stream, into `target_dir`. Links,
/// devices and pipes are not created (a link could point anywhere on this
/// machine), and a name is made relative and harmless before it is joined.
fn unpack_tar_entries<R: Read>(mut archive: TarArchive<R>, target_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    for entry_res in archive.entries()? {
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = match entry.path() {
            Ok(p) => p.to_string_lossy().to_string(),
            Err(_) => continue,
        };

        if !is_relevant_artifact(&path) {
            continue;
        }

        if !entry.header().entry_type().is_file() {
            continue;
        }

        let Some(clean_relative) = super::safe_relative(&path) else { continue };
        let out_path = target_dir.join(clean_relative);

        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let _ = entry.unpack(&out_path);
    }

    Ok(())
}

/// Unpacks every nested archive found under `extracted_dir` into a sibling
/// `<name>_extracted/` folder and recurses into the result. Returns the nested
/// roots that are Linux targets (they need their own pass, the Windows ones are
/// covered by walking the outer root).
fn scan_and_unpack_nested(extracted_dir: &Path, silent: bool, depth: usize) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    if depth >= MAX_NESTED_ARCHIVE_DEPTH {
        return Ok(Vec::new());
    }
    let mut nested_archives = Vec::new();
    for entry in walkdir::WalkDir::new(extracted_dir).into_iter().flatten() {
        let path = entry.path();
        if path.is_file() && is_supported_archive(path) {
            nested_archives.push(path.to_path_buf());
        }
    }

    let mut linux_roots = Vec::new();
    for nested in nested_archives {
        let out_dir = nested_extraction_dir(&nested);
        log_message(silent, &format!("📦 Unpacking nested archive: {} -> {}", nested.display(), out_dir.display()));
        if let Err(e) = fs::create_dir_all(&out_dir) {
            log_message(silent, &format!("⚠️ Warning: cannot create {}: {e}", out_dir.display()));
            continue;
        }
        let lower = nested.to_string_lossy().to_lowercase();
        let result = if lower.ends_with(".zip") {
            unpack_zip(&nested, &out_dir, silent)
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            unpack_tar_gz(&nested, &out_dir, silent)
        } else if lower.ends_with(".tar") {
            unpack_tar(&nested, &out_dir, silent)
        } else {
            Err(format!("unsupported nested archive format: {}", nested.display()).into())
        };
        if let Err(e) = result {
            log_message(silent, &format!("⚠️ Warning: failed to unpack nested archive {}: {e}", nested.display()));
            continue;
        }
        // The nested archive has been expanded; drop it so a later walk never re-unpacks it.
        let _ = fs::remove_file(&nested);
        linux_roots.extend(scan_and_unpack_nested(&out_dir, silent, depth + 1)?);
        if crate::parsers::linux::is_linux_target(&out_dir) {
            linux_roots.push(out_dir);
        }
    }
    Ok(linux_roots)
}

#[cfg(test)]
mod hostile_name_tests {
    use super::*;
    use std::io::Write;

    fn files_under(dir: &Path) -> Vec<PathBuf> {
        walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.path().is_file()).map(|e| e.path().to_path_buf()).collect()
    }

    /// An archive is hostile input: a rooted name, a drive or a `..` in an entry
    /// must not put a file outside the folder it is unpacked into.
    #[test]
    fn a_zip_entry_cannot_leave_the_staging_folder() {
        let base = crate::ingest::Staging::new("faramir_ziptest").unwrap();
        let (zip_path, target, outside) = (base.path().join("evil.zip"), base.path().join("inner").join("staging"), base.path().join("inner"));
        std::fs::create_dir_all(&target).unwrap();
        let mut w = zip::ZipWriter::new(File::create(&zip_path).unwrap());
        let opts = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for name in ["/Windows/System32/config/SOFTWARE", "..\\..\\Windows\\System32\\config\\SAM", "../Windows/System32/config/SYSTEM", "C:\\Windows\\System32\\config\\SECURITY", "Windows/System32/config/DEFAULT"] {
            w.start_file(name, opts).unwrap();
            w.write_all(b"regf").unwrap();
        }
        w.finish().unwrap();
        unpack_zip(&zip_path, &target, true).unwrap();
        let inside = files_under(&target);
        assert_eq!(inside.len(), 5, "{inside:?}");
        // nothing next to the staging folder but the staging folder itself
        let stray: Vec<PathBuf> = files_under(&outside).into_iter().filter(|p| !p.starts_with(&target)).collect();
        assert!(stray.is_empty(), "{stray:?}");
        assert!(target.join("C_").join("Windows").join("System32").join("config").join("SECURITY").is_file());
    }

    /// The same for a tar, and its links are never created.
    #[test]
    fn a_tar_entry_cannot_leave_the_staging_folder() {
        let base = crate::ingest::Staging::new("faramir_tartest").unwrap();
        let (tar_path, target, outside) = (base.path().join("evil.tar"), base.path().join("inner").join("staging"), base.path().join("inner"));
        std::fs::create_dir_all(&target).unwrap();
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
        unpack_tar(&tar_path, &target, true).unwrap();
        let stray: Vec<PathBuf> = files_under(&outside).into_iter().filter(|p| !p.starts_with(&target)).collect();
        assert!(stray.is_empty(), "{stray:?}");
        assert!(target.join("etc").join("cron.d").join("ok").is_file());
        assert!(!target.join("etc").join("cron.d").join("link").exists());
    }

    #[test]
    fn the_shell_profiles_the_parser_reads_are_unpacked() {
        for name in ["home/bob/.bash_profile", "home/bob/.bash_login", "home/bob/.zprofile", "home/bob/.profile", "home/bob/.bashrc"] {
            assert!(is_relevant_artifact(name), "{name}");
        }
    }
}
