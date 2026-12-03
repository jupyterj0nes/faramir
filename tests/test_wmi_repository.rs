//! WMI subscriptions read from a repository written here page by page, in a
//! folder of evidence, through the real program; and what the event log says
//! of a subscription the repository has.
mod common;

use std::path::{Path, PathBuf};

use common::evtx_fixture::{chunk, Ev};
use faramir::windows::wmi::testing::*;
use faramir::windows::wmi::{self, PAGE};

const T: u64 = 134_073_000_000_000_000; // 2025-11-11 02:00:00

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("faramir_wmi_{name}_{}", common::unique_suffix()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The repository of a machine: these pages, and a mapping that names `current`.
fn repository(root: &Path, pages: &[Vec<u8>], current: &[u32]) -> PathBuf {
    let dir = root.join("Windows").join("System32").join("wbem").join("Repository");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("OBJECTS.DATA"), pages.concat()).unwrap();
    // the file with the highest sequence number is the one that counts
    std::fs::write(dir.join("MAPPING1.MAP"), mapping(4, &[0])).unwrap();
    std::fs::write(dir.join("MAPPING2.MAP"), mapping(9, current)).unwrap();
    std::fs::write(dir.join("MAPPING3.MAP"), b"not a mapping file").unwrap();
    dir
}

fn faramir(args: &[&str]) -> (String, String, bool) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string(), o.status.success())
}

fn rows(csv: &Path) -> Vec<csv::StringRecord> {
    csv::Reader::from_path(csv).unwrap().records().map(|r| r.unwrap()).collect()
}

#[test]
fn the_subscriptions_of_a_repository_are_rows_of_the_timeline() {
    let d = temp("rows");
    let gone = page(&[filter("Old", "select * from Y", T), command_consumer("Gone", r"C:\ProgramData\g.exe -hide", T), binding("CommandLineEventConsumer", "Gone", "Old", T)]);
    let now = page(&[
        filter("Boot", "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'", T),
        command_consumer("Updater", "powershell.exe -nop -w hidden -enc QQBCAA==", T + 10_000_000),
        binding("CommandLineEventConsumer", "Updater", "Boot", T + 20_000_000),
    ]);
    repository(&d, &[classes_page(), gone, now], &[0, 2]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let r = rows(&out);
    assert_eq!(r.len(), 2, "{r:?}");
    let live = r.iter().find(|x| &x[4] == "live").expect("the subscription that is there");
    assert_eq!((&live[0], &live[2], &live[12]), ("2025-11-11 02:00:02.000", "windows:persistence:wmi_event_subscription", "powershell.exe -nop -w hidden -enc QQBCAA=="));
    assert_eq!((&live[6], &live[8]), ("", ""));
    let source = live[13].replace('/', "\\");
    assert!(source.starts_with(r#"Windows\System32\wbem\Repository\OBJECTS.DATA:WMI subscription: consumer CommandLineEventConsumer="Updater" bound to filter "Boot" (SELECT * FROM __InstanceModificationEvent"#), "{source}");
    let deleted = r.iter().find(|x| &x[4] == "deleted").expect("the one an old page still has");
    assert_eq!((&deleted[2], &deleted[6], &deleted[8], &deleted[12]), ("windows:persistence:deleted:wmi_event_subscription", "low", "wmi_page:1", r"C:\ProgramData\g.exe -hide"));
    // asked for alone, and not given when another technique is asked for
    let (_, _, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap(), "get-wmi-subscriptions"]);
    assert!(ok && rows(&out).len() == 2);
    let (_, _, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap(), "get-run"]);
    assert!(ok && rows(&out).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_repository_with_no_mapping_file_is_read_and_said() {
    let d = temp("nomap");
    let dir = repository(&d, &[classes_page(), page(&[command_consumer("Alone", r"C:\a.exe", T)])], &[0, 1]);
    for m in wmi::MAPPING_FILES {
        std::fs::remove_file(dir.join(m)).unwrap();
    }
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap(), "--verbose"]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(format!("{stdout}{stderr}").contains("ERR_ING_WMI_REPOSITORY_UNREADABLE"), "{stdout}\n{stderr}");
    let r = rows(&out);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!((&r[0][4], &r[0][12]), ("live", r"C:\a.exe"));
    assert!(r[0][13].ends_with(&format!("not bound to any filter{}", wmi::TIME_NOTE)), "{}", &r[0][13]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_file_that_is_not_a_repository_gives_nothing_and_ends_nothing() {
    let d = temp("junk");
    let dir = d.join("Windows").join("System32").join("wbem").join("Repository");
    std::fs::create_dir_all(&dir).unwrap();
    // bytes of anything; a table that names records outside its page; a file shorter than a page
    let mut junk: Vec<u8> = (0..3 * PAGE).map(|i| (i * 31 % 251) as u8).collect();
    junk[..16].copy_from_slice(&[1, 0, 0, 0, 0xf0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0]);
    std::fs::write(dir.join("OBJECTS.DATA"), &junk).unwrap();
    std::fs::write(dir.join("MAPPING1.MAP"), &junk[..100]).unwrap();
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok && !stderr.contains("panicked"), "{stdout}\n{stderr}");
    assert!(rows(&out).is_empty());
    std::fs::write(dir.join("OBJECTS.DATA"), &junk[..1000]).unwrap();
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok && !stderr.contains("panicked"), "{stdout}\n{stderr}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_event_of_a_subscription_the_repository_has_is_not_a_second_row() {
    let d = temp("logged");
    let now = page(&[filter("F", "select * from X", T), command_consumer("Updater", r"C:\u.exe", T), binding("CommandLineEventConsumer", "Updater", "F", T)]);
    repository(&d, &[classes_page(), now], &[0, 1]);
    // WMI-Activity says the binding of the one that is there, of one that is gone, and of the one of Windows
    let bound = |record: u64, consumer: &'static str| -> Ev<'static> {
        let data: &'static [(&'static str, &'static str)] = Box::leak(vec![("Namespace", "//./root/subscription"), ("ESS", "F"), ("CONSUMER", consumer), ("PossibleCause", "Binding EventFilter")].into_boxed_slice());
        Ev { provider: "Microsoft-Windows-WMI-Activity", channel: "Microsoft-Windows-WMI-Activity/Operational", id: 5861, record, time: "2026-11-10T08:00:00Z", data }
    };
    let events = chunk(&[bound(1, "CommandLineEventConsumer=\"Updater\""), bound(2, "CommandLineEventConsumer=\"Removed\""), bound(3, "NTEventLogEventConsumer=\"SCM Event Log Consumer\"")]);
    let logs = d.join("Windows").join("System32").join("winevt").join("Logs");
    std::fs::create_dir_all(&logs).unwrap();
    let mut file = vec![0u8; 4096];
    file.extend_from_slice(&events);
    std::fs::write(logs.join("Microsoft-Windows-WMI-Activity%4Operational.evtx"), file).unwrap();
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let r = rows(&out);
    let said: Vec<(&str, &str)> = r.iter().map(|x| (&x[4], &x[12])).collect();
    assert_eq!(r.len(), 2, "{said:?}\n{stdout}");
    assert!(said.contains(&("live", r"C:\u.exe")) && said.contains(&("logged", "CommandLineEventConsumer=\"Removed\"")), "{said:?}");
    let _ = std::fs::remove_dir_all(&d);
}
