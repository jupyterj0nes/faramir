//! What the event logs that are still there say was installed and is there no
//! more: log files written here (a header and chunks made record by record),
//! in a folder of evidence with the hives and tasks of the same machine, read
//! by the real program.
mod common;

use std::path::{Path, PathBuf};

use common::evtx_fixture::{chunk, service, Ev};
use common::*;
use faramir::windows::logged;

const TASKS: &str = "Microsoft-Windows-TaskScheduler";
const TASKS_CHANNEL: &str = "Microsoft-Windows-TaskScheduler/Operational";

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("faramir_logged_{name}_{}", common::unique_suffix()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A log file: a header, then these chunks.
fn log(dir: &Path, name: &str, chunks: &[&[u8]]) {
    std::fs::create_dir_all(dir).unwrap();
    let mut b = b"ElfFile\0".to_vec();
    b.resize(4096, 0);
    for c in chunks {
        b.extend_from_slice(c);
    }
    std::fs::write(dir.join(name), b).unwrap();
}

/// The folder of a machine: a SYSTEM hive with the service `Kept`, the task
/// `\Vendor\Daily`, and where its logs go.
fn machine(root: &Path) -> PathBuf {
    let config = root.join("Windows").join("System32").join("config");
    std::fs::create_dir_all(&config).unwrap();
    let mut sys = HiveBuilder::system();
    sys.dword("Select", "Current", 1);
    sys.sz(r"ControlSet001\Services\Kept", "ImagePath", r"C:\Program Files\Kept\kept.exe").sz(r"ControlSet001\Services\Kept", "DisplayName", "Kept Service");
    sys.write(&config.join("SYSTEM"));
    let tasks = root.join("Windows").join("System32").join("Tasks").join("Vendor");
    std::fs::create_dir_all(&tasks).unwrap();
    std::fs::write(
        tasks.join("Daily"),
        "<?xml version=\"1.0\"?><Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions><Exec><Command>C:\\Vendor\\daily.exe</Command></Exec></Actions></Task>",
    )
    .unwrap();
    root.join("Windows").join("System32").join("winevt").join("Logs")
}

fn faramir(args: &[&str]) -> (String, String, bool) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string(), o.status.success())
}

fn rows(csv: &Path) -> Vec<csv::StringRecord> {
    csv::Reader::from_path(csv).unwrap().records().map(|r| r.unwrap()).collect()
}

fn logged_rows(csv: &Path) -> Vec<csv::StringRecord> {
    rows(csv).into_iter().filter(|r| &r[4] == "logged").collect()
}

fn task_event(id: u32, record: u64, time: &'static str, name: &'static str) -> Ev<'static> {
    // the scheduler names who under another field in 106
    let data: &'static [(&'static str, &'static str)] = Box::leak(vec![("TaskName", name), (if id == 106 { "UserContext" } else { "UserName" }, r"SRV\ana")].into_boxed_slice());
    Ev { provider: TASKS, channel: TASKS_CHANNEL, id, record, time, data }
}

#[test]
fn what_was_installed_and_is_gone_is_a_row_and_what_is_there_is_not() {
    let d = temp("gone");
    let logs = machine(&d);
    // a service that is gone, the one the hive has (by its name, then by the name it shows)
    let gone = service(4242, "2026-11-10T08:33:16.175432Z", "Updater", r"C:\Windows\Temp\evil.exe -s");
    let kept = service(4300, "2026-11-01T10:00:00Z", "Kept", r"C:\Program Files\Kept\kept.exe");
    let kept_shown = service(4301, "2026-11-01T10:00:01Z", "Kept Service", r"C:\elsewhere\kept.exe");
    log(&logs, "System.evtx", &[&gone, &kept, &kept_shown]);
    // a task that is gone (registered, updated twice, deleted) and updates of the one that is there
    let tasks = chunk(&[
        task_event(106, 7, "2026-11-10T08:40:00Z", r"\Evil"),
        task_event(140, 8, "2026-11-10T08:41:00Z", r"\Evil"),
        task_event(140, 9, "2026-11-10T08:42:00Z", r"\Evil"),
        task_event(141, 10, "2026-11-10T08:43:00Z", r"\Evil"),
        task_event(140, 11, "2026-11-10T09:00:00Z", r"\Vendor\Daily"),
        task_event(140, 12, "2026-11-10T09:00:01Z", r"\Vendor\Daily"),
    ]);
    log(&logs, "Microsoft-Windows-TaskScheduler%4Operational.evtx", &[&tasks]);
    // a log that is not one of the five is not opened
    log(&logs, "Application.evtx", &[&service(1, "2026-11-10T08:00:00Z", "NotRead", r"C:\x.exe")]);

    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("2 event log(s), 4 chunk(s) read, 9 persistence event(s), 4 of services and tasks that are there, 1 saying what another says, 4 row(s) of what is there no more"),
        "{stdout}"
    );
    let r = logged_rows(&out);
    assert_eq!(r.len(), 4, "{r:?}");
    let svc = r.iter().find(|x| &x[12] == r"C:\Windows\Temp\evil.exe -s").expect("the service that is gone");
    assert_eq!((&svc[0], &svc[2], &svc[6], &svc[8]), ("2026-11-10 08:33:16.175", "windows:persistence:logged:windows_service", "high", "eventlog:4242"));
    assert!(svc[13].replace('/', "\\").ends_with(r"winevt\Logs\System.evtx:event 7045 of System (record 4242): service Updater installed, start auto start, type user mode service, account LocalSystem"), "{}", &svc[13]);
    assert!(!svc[13].contains(d.to_str().unwrap()), "the folder of this machine is not in the row: {}", &svc[13]);
    let said: Vec<&str> = r.iter().filter(|x| &x[2] == "windows:persistence:logged:scheduled_task").map(|x| &x[13]).map(|s| s.rsplit_once("): ").unwrap().1).collect();
    assert_eq!(said.len(), 3, "{said:?}");
    for part in [r"task \Evil registered by SRV\ana (name only)", r"task \Evil deleted by SRV\ana (name only)", r"task \Evil updated by SRV\ana (name only); 2 such events, the last one at 2026-11-10 08:42:00.000"] {
        assert!(said.contains(&part), "{part}: {said:?}");
    }
    // the service and the task that are there are the rows the techniques give, no other
    let all = rows(&out);
    assert!(all.iter().any(|x| &x[4] == "live" && &x[12] == r"C:\Program Files\Kept\kept.exe") && all.iter().any(|x| &x[4] == "live" && &x[12] == r"C:\Vendor\daily.exe"), "{all:?}");
    assert!(!all.iter().any(|x| x[13].contains("NotRead") || x[12].contains("elsewhere")), "{all:?}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn only_the_technique_asked_for_comes_out_of_the_logs() {
    let d = temp("action");
    let logs = machine(&d);
    log(&logs, "System.evtx", &[&service(1, "2026-11-10T08:00:00Z", "Gone", r"C:\gone.exe")]);
    log(&logs, "Microsoft-Windows-TaskScheduler%4Operational.evtx", &[&chunk(&[task_event(141, 2, "2026-11-10T08:43:00Z", r"\Evil")])]);
    let out = d.join("out.csv");
    let run = |action: &str| {
        let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap(), action]);
        assert!(ok, "{stdout}\n{stderr}");
        (stdout, logged_rows(&out).iter().map(|x| x[2].to_string()).collect::<Vec<_>>())
    };
    assert_eq!(run("get-windows-services").1, ["windows:persistence:logged:windows_service"]);
    assert_eq!(run("get-scheduled-tasks").1, ["windows:persistence:logged:scheduled_task"]);
    // an action no event speaks of does not open the logs
    let (stdout, r) = run("get-run");
    assert!(r.is_empty() && !stdout.contains("event log(s)"), "{stdout} {r:?}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_chunk_of_a_log_that_kills_the_reader_is_left_out_and_said() {
    let d = temp("abort");
    let logs = machine(&d);
    let bad = service(1, "2026-11-10T08:00:00Z", "KillsTheReader", r"C:\k.exe");
    let good = service(2, "2026-11-10T08:00:01Z", "Gone", r"C:\gone.exe");
    log(&logs, "System.evtx", &[&bad, &good]);
    let out = d.join("out.csv");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir"))
        .args(["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()])
        .env("FARAMIR_TEST_EVTX_ABORT_ON", "KillsTheReader")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(o.status.success(), "{stdout}");
    assert!(stdout.contains("2 chunk(s) read, 1 could not be read, 1 persistence event(s), 1 row(s)"), "{stdout}");
    assert!(stdout.contains("ERR_ING_EVENT_LOG_UNREADABLE") || String::from_utf8_lossy(&o.stderr).contains("ERR_ING_EVENT_LOG_UNREADABLE") || stdout.contains("System.evtx: chunk 0"), "{stdout}\n{}", String::from_utf8_lossy(&o.stderr));
    let r = logged_rows(&out);
    assert_eq!(r.iter().map(|x| x[12].to_string()).collect::<Vec<_>>(), [r"C:\gone.exe"]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_same_record_in_the_log_of_a_shadow_copy_is_said_once() {
    let d = temp("vss");
    // two folders, as a disk image is unpacked: the volume and a shadow copy of it
    let live = d.join("partition_0").join("winevt").join("Logs");
    let shadow = d.join("partition_0_vss_0").join("winevt").join("Logs");
    let now = service(9, "2026-11-10T08:00:00Z", "Gone", r"C:\gone.exe");
    let before = service(3, "2026-10-01T08:00:00Z", "Earlier", r"C:\earlier.exe");
    log(&live, "System.evtx", &[&now]);
    log(&shadow, "System.evtx", &[&before, &now]);
    // read from here, the reader is the program and not this test
    std::env::set_var(faramir::windows::eventlog::READER_EXE_ENV, env!("CARGO_BIN_EXE_faramir"));
    let report = logged::read(&d, None, &[]);
    assert_eq!((report.logs, report.chunks, report.events, report.repeated, report.findings.len()), (2, 3, 3, 1, 2), "{report:?}");
    // the folder of the evidence has `_vss_` in its own name: it is what is under it that counts
    let of = |value: &str| Path::new(&report.findings.iter().find(|p| p.value == value).unwrap().origin).strip_prefix(&d).unwrap().to_string_lossy().to_string();
    assert!(of(r"C:\gone.exe").starts_with("partition_0") && !of(r"C:\gone.exe").contains("_vss_"), "the volume as it is now comes first: {}", of(r"C:\gone.exe"));
    assert!(of(r"C:\earlier.exe").starts_with("partition_0_vss_0"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_logs_are_found_under_the_folder_and_not_looked_for_where_they_cannot_be() {
    let d = temp("find");
    let one = service(1, "2026-11-10T08:00:00Z", "A", r"C:\a.exe");
    log(&d.join("C").join("Windows").join("System32").join("winevt").join("logs"), "SECURITY.EVTX", &[&one]);
    log(&d.join("Users").join("ana").join("Desktop"), "System.evtx", &[&one]);
    log(&d.join("Windows").join("WinSxS").join("x"), "System.evtx", &[&one]);
    let found = logged::find_logs(&d);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].ends_with("SECURITY.EVTX"));
    // a folder with no log: nothing is read and nothing is said
    let empty = temp("none");
    let report = logged::read(&empty, None, &[]);
    assert_eq!((report.logs, report.chunks, report.findings.len()), (0, 0, 0));
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&empty);
}
