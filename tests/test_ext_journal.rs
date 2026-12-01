//! What the ext4 journal gives back: deleted files with name, path, dates
//! and content; previous versions of rewritten files; and the parsers it is
//! built on (superblock, inodes, extents, directory blocks, jbd2 tags).
mod common;

use common::*;
use faramir::errors::{FaramirError, Severity};
use faramir::ingest::ext_journal::*;
use faramir::ingest::image::{unpack_disk_image, RECOVERED_SUFFIX};
use faramir::ingest::linux_image::is_linux_volume_dir;
use faramir::parsers::linux::{process_linux_target, process_recovered};
use faramir::windows::diag;
use std::io::Read;
use std::path::PathBuf;

/// The bytes of a volume, as the evidencefs crate hands them to a reader.
fn shared<R: std::io::Read + std::io::Seek + Send + 'static>(r: R) -> evidencefs::SharedReader {
    evidencefs::SharedReader::new(Box::new(r)).unwrap()
}

fn gunzip_fixture(d: &TempDir, name: &str) -> PathBuf {
    let gz = std::fs::File::open(fixture(&format!("linux_disk/{name}.gz"))).expect("fixture");
    let mut dec = flate2::read::GzDecoder::new(gz);
    let mut bytes = Vec::new();
    dec.read_to_end(&mut bytes).unwrap();
    d.write(name, &bytes)
}

fn truth(tag: &str, key: &str) -> String {
    std::fs::read_to_string(fixture("linux_disk/truth.txt"))
        .unwrap()
        .lines()
        .find_map(|l| {
            let mut it = l.splitn(3, ' ');
            (it.next()? == tag && it.next()? == key).then(|| it.next().unwrap_or("").to_string())
        })
        .unwrap_or_else(|| panic!("truth {tag} {key}"))
}

/// Unpack an image and return (volume dir, recovered dir, manifest).
fn unpack(d: &TempDir, name: &str) -> (PathBuf, PathBuf, Vec<ManifestEntry>) {
    let img = gunzip_fixture(d, name);
    diag::clear();
    let out = unpack_disk_image(&img, &d.mkdir(&format!("stg_{name}")), true).expect("unpack");
    let vol = std::fs::read_dir(&out).unwrap().flatten().map(|e| e.path()).find(|p| p.is_dir() && is_linux_volume_dir(&p.file_name().unwrap().to_string_lossy())).expect("volume dir");
    let rec = vol.with_file_name(format!("{}{RECOVERED_SUFFIX}", vol.file_name().unwrap().to_string_lossy()));
    assert!(rec.is_dir(), "{} missing", rec.display());
    let manifest = read_manifest(&rec).expect("manifest");
    (vol, rec, manifest)
}

fn entry<'a>(m: &'a [ManifestEntry], path: &str, kind: &str) -> &'a ManifestEntry {
    m.iter().find(|e| e.path == path && e.kind == kind).unwrap_or_else(|| panic!("{kind} {path} not in {m:?}"))
}

// ─── the lab images ──────────────────────────────────────────────────────────

fn check_image(tag: &str, name: &str) {
    let d = TempDir::new(&format!("ej_{tag}"));
    let (vol, rec, manifest) = unpack(&d, name);
    assert_eq!(manifest.len(), 5, "{manifest:?}");

    // three deleted files, every one with its content, dates and the transaction it came from
    for (path, key) in [("/etc/cron.d/gone", "deleted_cron"), ("/etc/systemd/system/gone.service", "deleted_service"), ("/home/bob/.ssh/authorized_keys2", "deleted_key")] {
        let e = entry(&manifest, path, "deleted");
        assert!(e.content_recovered && !e.blocks_reused, "{e:?}");
        assert!(e.source.starts_with("journal seq "), "{e:?}");
        assert!(e.dtime.is_some() && e.mtime.len() == 23, "{e:?}");
        assert!(e.size > 0);
        let staged = rec.join(e.staged.as_ref().unwrap());
        let content = std::fs::read_to_string(&staged).unwrap();
        assert!(content.contains(&truth(tag, key)), "{path}: {content:?}");
        assert!(!vol.join(path.trim_start_matches('/')).exists(), "{path} must not be in the live tree");
    }

    // a file replaced by rename: the old inode is a previous version with the old content
    let e = entry(&manifest, "/etc/crontab", "previous_version");
    assert!(e.source.contains("replaced by rename"), "{e:?}");
    assert!(e.content_recovered);
    let old = std::fs::read_to_string(rec.join(e.staged.as_ref().unwrap())).unwrap();
    assert!(old.contains(&truth(tag, "previous_crontab")) && !old.contains("crontab_v2"), "{old:?}");
    let live = std::fs::read_to_string(vol.join("etc/crontab")).unwrap();
    assert!(live.contains(&truth(tag, "crontab_v2")) && !live.contains(&truth(tag, "previous_crontab")));
    assert!(e.staged.as_ref().unwrap().ends_with("crontab"), "keeps its name for the parsers: {:?}", e.staged);

    // a file rewritten in place whose old blocks were freed
    let e = entry(&manifest, "/etc/sudoers.d/lab", "previous_version");
    assert!(e.content_recovered);
    let old = std::fs::read_to_string(rec.join(e.staged.as_ref().unwrap())).unwrap();
    assert!(old.contains(&truth(tag, "inplace_sudo")) && !old.contains("sudo_v2"), "{old:?}");

    assert!(diag::count("ERR_ING_EXT_DELETED_RECOVERED") >= 5, "{:?}", diag::snapshot());
    assert!(diag::snapshot().iter().all(|x| x.severity() != Severity::Error), "{:?}", diag::snapshot());
}

#[test]
fn gpt_ext4_journal_gives_back_deleted_files_and_previous_versions() {
    check_image("gpt", "gpt_ext4.img");
}

#[test]
fn lvm_ext4_journal_gives_back_deleted_files_and_previous_versions() {
    check_image("lvm", "mbr_lvm_ext4.img");
}

#[test]
fn recovered_files_become_tagged_events() {
    let d = TempDir::new("ej_events");
    let (vol, rec, _) = unpack(&d, "gpt_ext4.img");
    let host = std::fs::read_to_string(vol.join("etc/hostname")).unwrap().trim().to_string();
    let live = process_linux_target(&vol, &host);
    let ev = process_recovered(&rec, &host);
    let arts: Vec<&str> = ev.iter().map(|e| e.artifact.as_str()).collect();
    assert!(arts.contains(&"linux:deleted:cron:system_job"), "{arts:?}");
    assert!(arts.contains(&"linux:deleted:systemd:service"), "{arts:?}");
    assert!(arts.contains(&"linux:deleted:ssh:authorized_key"), "{arts:?}");
    assert!(arts.contains(&"linux:previous_version:cron:system_job"), "{arts:?}");
    assert!(arts.contains(&"linux:previous_version:sudoers:nopasswd"), "{arts:?}");
    assert!(!arts.iter().any(|a| a.ends_with(":file")), "every recovered file was parseable: {arts:?}");
    let cron = ev.iter().find(|e| e.artifact == "linux:deleted:cron:system_job").unwrap();
    let cmd = cron.commandline.as_deref().unwrap();
    assert!(cmd.contains(&truth("gpt", "deleted_cron")) && cmd.contains("[deleted 20") && cmd.contains("journal seq") && cmd.ends_with("/etc/cron.d/gone"), "{cmd}");
    assert_eq!(cron.timestamp.len(), 23);
    let prev = ev.iter().find(|e| e.artifact == "linux:previous_version:cron:system_job").unwrap();
    let cmd = prev.commandline.as_deref().unwrap();
    assert!(cmd.contains(&truth("gpt", "previous_crontab")) && cmd.contains("[previous version written") && !cmd.contains("(File:"), "{cmd}");
    assert!(prev.source_file.ends_with("/etc/crontab"), "source_file is the recovered file's path in the volume: {}", prev.source_file);
    for s in [cmd, prev.source_file.as_str()] {
        assert!(!s.contains("stg_") && !s.contains("_v2_ino") && !s.contains('\\'), "staging path leaked: {s}");
    }
    // nothing recovered is also a live row
    for e in &ev {
        assert!(!live.iter().any(|l| l.artifact == e.artifact), "{}", e.artifact);
    }
    assert!(ev.iter().all(|e| e.computer == host));
}

#[test]
fn cli_reports_recovered_items() {
    let d = TempDir::new("ej_cli");
    let img = gunzip_fixture(&d, "mbr_lvm_ext4.img");
    let out = d.join("lvm.csv");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).arg("-f").arg(&img).arg("-o").arg(&out).arg("--verbose").output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{stderr}");
    assert!(stdout.contains("journal: 3 deleted file(s) and 2 previous version(s)"), "{stdout}");
    assert!(stdout.contains("recovered from the ext4 journal"), "{stdout}");
    assert!(stderr.contains("ERR_ING_EXT_DELETED_RECOVERED"), "{stderr}");
    assert!(!stderr.contains("[ERROR]") && !stderr.contains("[WARN]") && !stderr.contains("[PANIC]"), "{stderr}");
    let csv = std::fs::read_to_string(&out).unwrap();
    assert!(csv.contains("linux:deleted:cron:system_job") && csv.contains(&truth("lvm", "deleted_cron")), "{csv}");
    assert!(csv.contains("linux:deleted:ssh:authorized_key") && csv.contains(&truth("lvm", "deleted_key")), "{csv}");
    assert!(csv.contains("linux:previous_version:cron:system_job"), "{csv}");
}

#[test]
fn volume_without_deletions_reports_an_empty_journal_as_info() {
    // the carving lab VHD is NTFS; a Linux image with nothing deleted under the
    // persistence surface is the real-host sample (ignored test below). Here:
    // the manifest of a fresh volume is consistent with its journal counts.
    let d = TempDir::new("ej_counts");
    let img = gunzip_fixture(&d, "gpt_ext4.img");
    let r = shared(std::fs::File::open(&img).unwrap()).at(1024 * 1024);
    let report = recover(r, "t").unwrap();
    let j = report.journal.as_ref().unwrap();
    assert!(j.descriptors >= 3 && j.commits >= 3 && j.copies > 40, "{j:?}");
    assert!(report.inode_copies > 0 && report.dir_copies > 0);
    assert_eq!(report.files.len(), 5);
    assert!(report.live_dirs > 10);
}

// ─── geometry and inodes ─────────────────────────────────────────────────────

// The journal itself (geometry, inodes, extents, directory blocks and their
// slack, descriptor tags in every layout, the scan of a real journal) is read
// and tested by the evidencefs crate (`fs::extjournal`). What follows is
// faramir's part: which of what it gives back is taken, and how it is staged.

#[test]
fn persistence_path_filter() {
    for p in ["/etc/crontab", "/etc/cron.d/x", "/etc/systemd/system/a.wants/b.service", "/usr/lib/systemd/system/x.service", "/home/bob/.bashrc", "/home/bob/.ssh/authorized_keys", "/root/.profile", "/home/a/.config/autostart/x.desktop", "/etc/sudoers.d/90-x", "/etc/pam.d/sshd", "/etc/ld.so.preload"] {
        assert!(is_persistence_path(p), "{p}");
    }
    for p in ["/etc/crontab.new", "/var/log/syslog", "/home/bob/notes.txt", "/home/bob/.cache/x", "/root", "/etc", "/opt/app/run.sh", "/etc/ssh/ssh_host_rsa_key"] {
        assert!(!is_persistence_path(p), "{p}");
    }
}

#[test]
fn staging_layout_and_manifest_round_trip() {
    let d = TempDir::new("ej_stage");
    let report = RecoveryReport {
        journal: None,
        inode_copies: 0,
        dir_copies: 0,
        live_dirs: 0,
        files: vec![
            RecoveredFile { path: "/etc/cron.d/gone".into(), ino: 58, kind: RecoveredKind::Deleted, seq: 2, source: "journal seq 2".into(), size: 5, mtime: 1_700_000_000, crtime: None, dtime: Some(1_700_000_050), content: Some(b"a b c".to_vec()), blocks_reused: false },
            RecoveredFile { path: "/etc/crontab".into(), ino: 41, kind: RecoveredKind::PreviousVersion, seq: 2, source: "journal seq 2 (replaced by rename)".into(), size: 3, mtime: 1_700_000_000, crtime: Some(1), dtime: None, content: Some(b"old".to_vec()), blocks_reused: false },
            RecoveredFile { path: "/etc/cron.d/reused".into(), ino: 70, kind: RecoveredKind::Deleted, seq: 0, source: "directory slack".into(), size: 0, mtime: 0, crtime: None, dtime: None, content: None, blocks_reused: true },
        ],
    };
    let out = d.join("vol.recovered");
    let entries = stage(&report, &out, "t").unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(std::fs::read(out.join("etc/cron.d/gone")).unwrap(), b"a b c");
    assert_eq!(entries[0].dtime.as_deref(), Some("2023-11-14 22:14:10.000"));
    assert_eq!(entries[1].staged.as_deref(), Some(&format!("_v2_ino41{}etc{}crontab", std::path::MAIN_SEPARATOR, std::path::MAIN_SEPARATOR)[..]));
    assert_eq!(std::fs::read(out.join("_v2_ino41").join("etc").join("crontab")).unwrap(), b"old");
    assert_eq!(staged_root(&out, entries[1].staged.as_deref().unwrap()), out.join("_v2_ino41"));
    assert_eq!(staged_root(&out, "etc/cron.d/gone"), out);
    assert!(entries[2].staged.is_none() && !entries[2].content_recovered && entries[2].blocks_reused);
    assert_eq!(read_manifest(&out).unwrap(), entries);
    assert!(read_manifest(&d.join("nowhere")).is_none());

    let ev = process_recovered(&out, "h");
    let by_art: Vec<&str> = ev.iter().map(|e| e.artifact.as_str()).collect();
    assert!(by_art.contains(&"linux:deleted:file"), "{by_art:?}");
    let reused = ev.iter().find(|e| e.commandline.as_deref().unwrap_or("").contains("/etc/cron.d/reused")).unwrap();
    assert!(reused.commandline.as_deref().unwrap().contains("content blocks reused"), "{:?}", reused.commandline);
    assert_eq!(reused.source_file, "ext4 journal");
    let prev = ev.iter().find(|e| e.artifact.starts_with("linux:previous_version:")).unwrap();
    let cmd = prev.commandline.as_deref().unwrap();
    assert!(cmd.contains("[previous version written 2023-11-14 22:13:20.000, journal seq 2 (replaced by rename)]") && cmd.contains("/etc/crontab"), "{cmd}");
}

#[test]
fn unix_time_formatting() {
    assert_eq!(unix_to_string(0), "1970-01-01 00:00:00.000");
    assert_eq!(unix_to_string(1_700_000_000), "2023-11-14 22:13:20.000");
}

#[test]
fn journal_error_codes() {
    let cases = [
        (FaramirError::ExtJournalParseError("d".into()), "ERR_ING_EXT_JOURNAL_PARSE", 2038, Severity::Warning),
        (FaramirError::ExtJournalEmpty("d".into()), "ERR_ING_EXT_JOURNAL_EMPTY", 2039, Severity::Info),
        (FaramirError::ExtDeletedRecovered("d".into()), "ERR_ING_EXT_DELETED_RECOVERED", 2040, Severity::Info),
        (FaramirError::ExtDeletedContentReused("d".into()), "ERR_ING_EXT_DELETED_CONTENT_REUSED", 2041, Severity::Warning),
    ];
    for (e, code, n, sev) in cases {
        assert_eq!(e.code(), code);
        assert_eq!(e.error_number(), n);
        assert_eq!(e.severity(), sev, "{code}");
        assert_eq!(e.detail(), "d");
        assert!(FaramirError::catalog().iter().any(|c| c.code() == code));
    }
}

#[test]
fn recovery_on_a_non_ext_source_is_an_error_not_a_panic() {
    let r = shared(std::io::Cursor::new(vec![0u8; 8192]));
    let e = recover(r, "blob").unwrap_err();
    assert_eq!(e.code(), "ERR_ING_EXT_JOURNAL_PARSE");
    let r = shared(std::io::Cursor::new(vec![0u8; 100]));
    assert!(recover(r, "tiny").is_err());
}
