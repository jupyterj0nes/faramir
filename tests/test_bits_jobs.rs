//! BITS jobs read from the files of a queue written here, in a folder of
//! evidence: through the library and through the real program. The job that
//! runs a program is a row with what it runs; the one that only fetches, with
//! where from; what cannot be read is said with its code and nothing panics.
mod common;

use std::path::{Path, PathBuf};

use faramir::errors::{FaramirError, Severity};
use faramir::windows::bits::testing::*;
use faramir::windows::bits::{self, read_queue};
use faramir::windows::diag;
use faramir::windows::techniques::{run_technique, HiveSet, Persistence, TechniqueId};

const T: u64 = 134_073_000_000_000_000; // 2025-11-11 02:00:00

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("faramir_bits_{name}_{}", common::unique_suffix()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The folder of the queue of a machine, with these files.
fn queue(root: &Path, files: &[(&str, Vec<u8>)]) -> PathBuf {
    let dir = bits::DOWNLOADER_DIR.iter().fold(root.to_path_buf(), |p, c| p.join(c));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    dir
}

fn jobs(root: &Path) -> Vec<Persistence> {
    diag::clear();
    let mut set = HiveSet::from_paths(&[], root);
    run_technique(TechniqueId::BitsJobs, &mut set, Some(root))
}

fn faramir(args: &[&str]) -> (String, String, bool) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string(), o.status.success())
}

fn rows(csv: &Path) -> Vec<csv::StringRecord> {
    csv::Reader::from_path(csv).unwrap().records().map(|r| r.unwrap()).collect()
}

fn planted<'a>() -> JobSpec<'a> {
    JobSpec { id: 7, name: "Windows Update Helper", description: "keeps things fresh", command: r"C:\ProgramData\upd\run.exe", arguments: r"run.exe -k netsvc", created: T, ..Default::default() }
}

#[test]
fn a_job_of_qmgr_db_that_runs_a_program_is_a_row() {
    let d = temp("db");
    let db = database(&[file_row(21, r"C:\ProgramData\upd\payload.bin", "http://203.0.113.9/p.bin"), new_job(&planted(), &[21])]);
    queue(&d, &[("qmgr.db", db)]);
    let p = jobs(&d);
    assert_eq!(p.len(), 1, "{p:?}");
    let j = &p[0];
    assert_eq!((j.technique.as_str(), j.value.as_str(), j.access_gained.as_str()), ("BITS Job", r"C:\ProgramData\upd\run.exe -k netsvc", "User"));
    assert_eq!(j.timestamp, "2025-11-11 02:00:00.000", "when the job was created");
    for part in [
        "BITS job \"Windows Update Helper\" {33221107-5544-7766-8899-AABBCCDDEE07}",
        "of S-1-5-21-1004336348-1177238915-682003330-1001 (download, suspended)",
        "described as \"keeps things fresh\"",
        r"1 file(s): http://203.0.113.9/p.bin -> C:\ProgramData\upd\payload.bin",
        "runs a program when it is transferred or fails",
    ] {
        assert!(j.path.contains(part), "{part}: {}", j.path);
    }
    assert!(j.origin.ends_with("qmgr.db") && j.source.is_empty() && !j.path.contains(bits::TIME_NOTE));
    assert!(!diag::has("ERR_WIN_BITS_JOB_CUT") && !diag::has("ERR_WIN_BITS_QUEUE_UNREADABLE"), "{:?}", diag::snapshot());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_job_that_only_fetches_is_a_row_with_where_from() {
    let d = temp("fetch");
    let system = JobSpec { id: 3, state: 6, name: "Font Download", sid: "S-1-5-18", notify: 0, created: T, ..Default::default() };
    let idle = JobSpec { id: 4, name: "nothing to do", created: T, ..Default::default() };
    let db = database(&[
        file_row(31, r"C:\Windows\Temp\a.cab", "https://download.example.org/a.cab"),
        file_row(32, r"C:\Windows\Temp\b.cab", "https://download.example.org/b.cab"),
        new_job(&system, &[31, 32]),
        new_job(&idle, &[]),
    ]);
    queue(&d, &[("qmgr.db", db)]);
    let p = jobs(&d);
    assert_eq!(p.len(), 1, "a job with no program and no file is not a row: {p:?}");
    assert_eq!((p[0].value.as_str(), p[0].access_gained.as_str()), ("https://download.example.org/a.cab", "System"));
    assert!(p[0].path.contains("(download, transferred), 2 file(s): https://download.example.org/a.cab -> C:\\Windows\\Temp\\a.cab; https://download.example.org/b.cab -> C:\\Windows\\Temp\\b.cab"), "{}", p[0].path);
    assert!(!p[0].path.contains("runs a program"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_jobs_of_the_old_files_of_the_queue_are_read_the_same() {
    let d = temp("old");
    let mut q0 = vec![0u8; 16];
    q0.extend([0x13, 0xF7, 0x2B, 0xC8, 0x40, 0x99, 0x12, 0x4A, 0x9F, 0x1A, 0x3A, 0xAE, 0xBD, 0x89, 0x4E, 0xEA]);
    q0.extend(old_job(&planted(), &[(r"C:\Users\ana\AppData\Local\Temp\x.dat", "http://203.0.113.9/x")]));
    let other = JobSpec { id: 9, name: "second", command: r"C:\Windows\System32\cmd.exe", arguments: r"cmd.exe /c C:\Users\Public\go.bat", notify: 1, created: T + 10_000_000, ..Default::default() };
    let q1 = old_job(&other, &[(r"D:\in\y.dat", r"\\fileserver\share\y.dat"), (r"D:\in\z.dat", "http://198.51.100.7/z")]);
    queue(&d, &[("qmgr0.dat", q0), ("qmgr1.dat", q1)]);
    let p = jobs(&d);
    assert_eq!(p.len(), 2, "{p:?}");
    assert_eq!(p[0].value, r"C:\ProgramData\upd\run.exe -k netsvc");
    assert!(p[0].path.contains(r"1 file(s): http://203.0.113.9/x -> C:\Users\ana\AppData\Local\Temp\x.dat") && p[0].origin.ends_with("qmgr0.dat"), "{:?}", p[0]);
    assert_eq!((p[1].value.as_str(), p[1].timestamp.as_str()), (r"C:\Windows\System32\cmd.exe /c C:\Users\Public\go.bat", "2025-11-11 02:00:01.000"));
    assert!(p[1].path.contains(r"2 file(s): \\fileserver\share\y.dat -> D:\in\y.dat; http://198.51.100.7/z -> D:\in\z.dat") && p[1].path.contains("runs a program when it is transferred"), "{}", p[1].path);
    assert!(p[1].origin.ends_with("qmgr1.dat"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_job_is_said_once_and_what_it_was_before_too() {
    let d = temp("twice");
    let now = planted();
    let before = JobSpec { command: r"C:\Users\Public\first.exe", arguments: "", ..planted() };
    // the same job in two pages of the database and in a log; and what it held before, in the log
    let db = database(&[file_row(21, r"C:\x\p.bin", "http://203.0.113.9/p.bin"), new_job(&now, &[21]), new_job(&now, &[21])]);
    // (and in another state, and its file alone in a second log)
    let queued = JobSpec { state: 0, ..planted() };
    let log = database(&[new_job(&now, &[21]), new_job(&queued, &[21]), new_job(&before, &[21]), file_row(21, r"C:\x\p.bin", "http://203.0.113.9/p.bin")]);
    let log2 = database(&[file_row(21, r"C:\x\p.bin", "http://203.0.113.9/p.bin")]);
    queue(&d, &[("qmgr.db", db), ("edb.log", log), ("edb00012.log", log2), ("edb.chk", b"S-1-".to_vec())]);
    let p = jobs(&d);
    assert_eq!(p.iter().map(|x| x.value.as_str()).collect::<Vec<_>>(), vec![r"C:\ProgramData\upd\run.exe -k netsvc", r"C:\Users\Public\first.exe"], "{p:?}");
    assert!(p[0].origin.ends_with("qmgr.db") && p[1].origin.ends_with("edb.log"));
    // the states a job is found in, in one file, are said in its one row
    let d2 = temp("states");
    queue(&d2, &[("qmgr.db", database(&[new_job(&queued, &[]), new_job(&now, &[]), new_job(&queued, &[])]))]);
    let p = jobs(&d2);
    assert!(p.len() == 1 && p[0].path.contains("(download, found queued and suspended)"), "{p:?}");
    let _ = std::fs::remove_dir_all(&d2);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_file_of_no_job_and_an_owner_with_no_job_are_said() {
    let d = temp("loose");
    let mut job = new_job(&planted(), &[]);
    // the record is cut before the name of the job: a page ended there
    let sid = job.windows(8).position(|w| w == [b'S', 0, b'-', 0, b'1', 0, b'-', 0]).unwrap();
    job.drain(..sid - 60);
    let db = database(&[file_row(40, r"C:\Users\Public\tool.exe", "http://203.0.113.9/tool.exe"), job]);
    let dir = queue(&d, &[("qmgr.db", db)]);
    let p = jobs(&d);
    assert_eq!(p.len(), 1, "{p:?}");
    assert_eq!(p[0].value, "http://203.0.113.9/tool.exe");
    assert!(p[0].path.starts_with(r"BITS file of a job that could not be read: http://203.0.113.9/tool.exe -> C:\Users\Public\tool.exe") && p[0].path.ends_with(bits::TIME_NOTE), "{}", p[0].path);
    assert!(!p[0].timestamp.is_empty(), "the time of the file of the queue");
    assert_eq!(diag::count("ERR_WIN_BITS_JOB_CUT"), 1, "{:?}", diag::snapshot());
    let said = diag::snapshot().iter().find(|e| e.code() == "ERR_WIN_BITS_JOB_CUT").map(|e| e.to_string()).unwrap();
    assert!(said.contains("qmgr.db: 1 owner SID(s) with no job that reads around them"), "{said}");
    // a job that names files that are in no row: said in its own row
    std::fs::write(dir.join("qmgr.db"), database(&[new_job(&planted(), &[77, 78])])).unwrap();
    let p = jobs(&d);
    assert!(p.len() == 1 && p[0].path.contains(", its files were not found, runs a program"), "{p:?}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_texts_of_a_job_can_be_empty_long_or_not_latin() {
    let long = "x".repeat(900);
    let j = JobSpec { id: 5, name: "", description: "тест 更新", command: r"C:\Program Files\A B\é.exe", arguments: &long, created: T, ..Default::default() };
    let q = read_queue(&database(&[new_job(&j, &[])]));
    assert_eq!((q.jobs.len(), q.cut), (1, 0));
    let job = &q.jobs[0];
    assert_eq!((job.name.as_str(), job.description.as_str(), job.command.as_str(), job.arguments.len()), ("", "тест 更新", r"C:\Program Files\A B\é.exe", 900));
    assert_eq!((job.kind, job.priority, job.state, job.notify, job.created, job.file_count), (0, 2, 3, Some(3), Some(T), Some(0)));
    assert_eq!(job.modified, Some(T + 600_000_000));
    assert_eq!((job.kind_text(), job.state_text()), ("download", "suspended"));
    // every text empty
    let none = JobSpec { id: 6, name: "", sid: "S-1-5-18", created: 0, ..Default::default() };
    let q = read_queue(&database(&[new_job(&none, &[])]));
    assert_eq!((q.jobs.len(), q.jobs[0].name.as_str(), q.jobs[0].command.as_str(), q.jobs[0].created), (1, "", "", None));
}

#[test]
fn bytes_that_are_not_a_queue_give_nothing_and_nothing_panics() {
    let d = temp("junk");
    let whole = database(&[file_row(21, r"C:\x\p.bin", "http://203.0.113.9/p.bin"), new_job(&planted(), &[21]), old_job(&planted(), &[(r"C:\a\b.c", "http://203.0.113.9/b")])]);
    // cut anywhere
    for cut in (0..whole.len()).step_by(7) {
        let _ = read_queue(&whole[..cut]);
    }
    // any byte wrong, around the jobs
    let mut seed = 0x2545_F491u32;
    for _ in 0..600 {
        let mut x = whole.clone();
        for _ in 0..3 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let at = 4096 + (seed as usize) % (x.len() - 4096);
            x[at] = (seed >> 24) as u8;
        }
        let _ = read_queue(&x);
    }
    // counts that say more than there is
    let mut x = whole.clone();
    let sid = x.windows(8).position(|w| w == [b'S', 0, b'-', 0, b'1', 0, b'-', 0]).unwrap();
    x[sid - 4..sid].copy_from_slice(&u32::MAX.to_le_bytes());
    let _ = read_queue(&x);
    assert!(read_queue(&[]).jobs.is_empty() && read_queue(b"S\0-\x001\0-\0").jobs.is_empty());
    queue(&d, &[("qmgr.db", vec![0xA5; 70_000]), ("qmgr0.dat", Vec::new())]);
    assert!(jobs(&d).is_empty());
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    // no queue at all, and no folder
    assert!(jobs(&temp("none")).is_empty());
    let mut set = HiveSet::from_paths(&[], &d);
    assert!(run_technique(TechniqueId::BitsJobs, &mut set, None).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_queue_of_a_shadow_copy_is_not_read_and_every_queue_of_the_evidence_is() {
    let d = temp("many");
    let db = |id: u8| database(&[new_job(&JobSpec { id, ..planted() }, &[])]);
    queue(&d.join("host1"), &[("qmgr.db", db(1))]);
    queue(&d.join("host2").join("C"), &[("QMGR.DB", db(2))]);
    queue(&d.join("partition_2_vss_1"), &[("qmgr.db", db(3))]);
    let p = jobs(&d);
    assert_eq!(p.len(), 2, "{p:?}");
    assert!(p.iter().all(|x| !x.origin.contains("_vss_")));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_program_gives_the_jobs_as_rows_of_the_timeline() {
    let d = temp("cli");
    queue(&d, &[("qmgr.db", database(&[file_row(21, r"C:\ProgramData\upd\payload.bin", "http://203.0.113.9/p.bin"), new_job(&planted(), &[21])]))]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let r = rows(&out);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!((&r[0][0], &r[0][2], &r[0][12]), ("2025-11-11 02:00:00.000", "windows:persistence:bits_job", r"C:\ProgramData\upd\run.exe -k netsvc"));
    assert!(r[0][13].replace('/', "\\").starts_with(r#"ProgramData\Microsoft\Network\Downloader\qmgr.db:BITS job "Windows Update Helper""#), "{}", &r[0][13]);
    assert!(stdout.contains("Reading the BITS queue") && stdout.contains("qmgr.db: 1 job(s), 0 file(s) of no job, 1 row(s)"), "{stdout}");
    // asked for alone, and not given when another technique is asked for
    let (_, _, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap(), "get-bits-jobs"]);
    assert!(ok && rows(&out).len() == 1);
    let (_, _, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap(), "get-run"]);
    assert!(ok && rows(&out).is_empty());
    // the hunt marks the job that runs a program from ProgramData
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let (help, _, _) = faramir(&["--help"]);
    assert!(help.contains("get-bits-jobs") && help.contains("qmgr.db"), "{help}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_codes_and_what_they_say() {
    let e = FaramirError::BitsQueueUnreadable("qmgr.db: denied".into());
    assert_eq!((e.code(), e.error_number(), e.severity()), ("ERR_WIN_BITS_QUEUE_UNREADABLE", 3054, Severity::Warning));
    assert!(e.to_string().contains("qmgr.db: denied"));
    let e = FaramirError::BitsJobCut("qmgr.db: 2 owner SID(s)".into());
    assert_eq!((e.code(), e.error_number(), e.severity()), ("ERR_WIN_BITS_JOB_CUT", 3055, Severity::Warning));
    assert!(e.to_string().contains("2 owner SID(s)"));
    for (code, number) in [("ERR_WIN_BITS_QUEUE_UNREADABLE", 3054), ("ERR_WIN_BITS_JOB_CUT", 3055), ("ERR_LNX_INITRAMFS_UNREADABLE", 4029)] {
        assert!(FaramirError::catalog().iter().any(|e| e.code() == code && e.error_number() == number), "{code}");
    }
    assert_eq!(TechniqueId::BitsJobs.label(), "BITS Job");
}
