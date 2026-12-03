//! `--carve` and the `$MFT` records found in raw bytes: records written here by
//! hand (folders from the root down, files in them), laid in a blob among other
//! bytes and read by the real program.
mod common;

use std::path::{Path, PathBuf};

use faramir::carve::mft::testing::{record, tasks_tree};

const T: u64 = 134_073_000_000_000_000; // 2025-11-11 02:00:00
const TASK: &str = "<?xml version=\"1.0\"?><Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions><Exec><Command>C:\\Users\\Public\\run.exe</Command><Arguments>-q</Arguments></Exec></Actions></Task>";

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("faramir_mft_{name}_{}", common::unique_suffix()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The records at megabyte boundaries of a blob, each run one after the other.
fn blob(dir: &Path, runs: &[&[Vec<u8>]]) -> PathBuf {
    let mut b: Vec<u8> = (0..1usize << 20).map(|i| (i.wrapping_mul(7).wrapping_add(13)) as u8).collect();
    for run in runs {
        b.extend(run.concat());
        b.resize(b.len().next_multiple_of(1 << 20), 0x5a);
    }
    let p = dir.join("unallocated.bin");
    std::fs::write(&p, b).unwrap();
    p
}

fn faramir(args: &[&str]) -> (String, String, bool) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string(), o.status.success())
}

fn rows(csv: &Path) -> Vec<csv::StringRecord> {
    csv::Reader::from_path(csv).unwrap().records().map(|r| r.unwrap()).collect()
}

#[test]
fn records_of_persistence_files_found_in_raw_bytes_become_rows() {
    let d = temp("rows");
    let files = vec![
        record(300, 4, false, false, (102, 3), "Updater", T + 600_000_000, Some(TASK.as_bytes())),
        record(301, 1, true, false, (102, 3), "Big", T, None),
        // a file of a folder that is not one of persistence
        record(302, 1, false, false, (101, 1), "notepad.exe", T, Some(b"MZ")),
    ];
    // the files come before their folders on the disk, and one record is there twice
    let again = vec![files[0].clone()];
    let image = blob(&d, &[&files, &tasks_tree(), &again]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(stdout.contains("7 $MFT record(s) verified, 3 of folders, 1 folder(s) where persistence files live, 3 record(s) of files in them, 1 found twice, 2 row(s)"), "{stdout}");
    let r = rows(&out);
    assert_eq!(r.len(), 2, "{r:?}");
    let task = r.iter().find(|x| &x[12] == r"C:\Users\Public\run.exe -q").expect("the task whose content is in its record");
    assert_eq!((&task[0], &task[2], &task[4], &task[6], &task[8]), ("2025-11-11 02:01:00.000", "windows:persistence:carved:scheduled_task__xml_", "carved", "medium", "carved:0x100000"));
    assert!(task[13].starts_with(r"unallocated.bin: $MFT record 300 found at 0x100000: \Windows\System32\Tasks\Updater, a deleted file, created 2025-11-11 02:00:59.000"), "{}", &task[13]);
    let big = r.iter().find(|x| &x[12] == r"\Windows\System32\Tasks\Big").expect("the task whose content is elsewhere");
    assert!(big[13].ends_with("5000 bytes, content not in the record"), "{}", &big[13]);
    // asked for another technique, nothing; asked for tasks, both
    let (_, _, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap(), "get-run"]);
    assert!(ok && rows(&out).is_empty());
    let (_, _, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap(), "get-scheduled-tasks"]);
    assert!(ok && rows(&out).len() == 2);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_file_whose_folders_are_not_all_there_is_not_placed() {
    let d = temp("orphan");
    // `Tasks` and the file, but nothing above `Tasks`: where that folder was is not known
    let tree = tasks_tree();
    let records = vec![tree[2].clone(), record(300, 4, false, false, (102, 3), "Updater", T, Some(TASK.as_bytes()))];
    let image = blob(&d, &[&records]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(stdout.contains("2 $MFT record(s) verified, 1 of folders, 0 folder(s) where persistence files live"), "{stdout}");
    assert!(rows(&out).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_name_only_row_is_not_read_as_a_command_by_the_hunt() {
    let d = temp("hunt");
    let files = vec![record(301, 1, true, false, (102, 3), "Big", T, None)];
    let image = blob(&d, &[&tasks_tree(), &files]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let r = rows(&out);
    assert_eq!(r.len(), 1, "{r:?}");
    // the path of the task is not a program run from a folder: no rule about where it runs from
    assert!(!r[0][16].to_lowercase().contains("folder") && !r[0][16].contains("H10"), "{}", &r[0][16]);
    let _ = std::fs::remove_dir_all(&d);
}
