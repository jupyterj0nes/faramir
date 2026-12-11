//! What a run says it found before it reads anything, and what becomes of
//! evidence in which nothing is recognised: an error, not a timeline with no
//! rows that reads as a clean machine.
mod common;
use common::*;
use std::io::Write;
use std::path::{Path, PathBuf};

use faramir::case::{Case, Status};

const RUN: &str = r"Microsoft\Windows\CurrentVersion\Run";

fn run(args: &[&str]) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

/// A Windows host: a folder with a SOFTWARE hive and two Run values.
fn host(d: &TempDir, name: &str) -> PathBuf {
    let dir = d.mkdir(name);
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Updater", r"C:\Users\Public\agent.exe").sz(RUN, "Shared", r"C:\Program Files\Common Files\svc.exe");
    b.write(&dir.join("SOFTWARE"));
    dir
}

/// A folder that is no evidence: two files of text.
fn junk(d: &TempDir, name: &str) -> PathBuf {
    let dir = d.mkdir(name);
    std::fs::write(dir.join("notes.txt"), b"minutes of the meeting").unwrap();
    std::fs::write(dir.join("todo.md"), b"- buy milk").unwrap();
    dir
}

/// A zip that holds nothing faramir reads.
fn zip_of_text(path: &Path) {
    let mut z = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    z.start_file("docs/readme.txt", zip::write::FileOptions::default()).unwrap();
    z.write_all(b"nothing to see").unwrap();
    z.finish().unwrap();
}

fn lines(csv: &Path) -> usize {
    std::fs::read_to_string(csv).unwrap().lines().count()
}

#[test]
fn what_was_found_is_said_before_it_is_read_and_what_was_not_read_at_the_end() {
    let d = TempDir::new("inventory_said");
    let dir = host(&d, "WS01");
    zip_of_text(&dir.join("papers.zip"));
    let out = d.join("out.csv");
    let (code, stdout, stderr) = run(&["-d", &s(&dir), "-o", &s(&out)]);
    // the host was read: the timeline is there and the run is a success
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(lines(&out) > 1, "{stdout}");
    // what was found, before the first piece is read
    let found = stdout.find("🔎").unwrap_or_else(|| panic!("no line of what was found: {stdout}"));
    let first = stdout.find("Detected Windows target").unwrap_or_else(|| panic!("the host was not read: {stdout}"));
    assert!(found < first, "{stdout}");
    // and at the end, the package that gave nothing is named
    assert!(stdout.contains("1 piece(s) read, 1 left out or failed"), "{stdout}");
    assert!(stderr.contains("papers.zip"), "{stderr}");
    // (silent says none of it)
    let (code, stdout, _) = run(&["-d", &s(&dir), "-o", &s(&out), "--silent"]);
    assert_eq!(code, 0);
    assert!(!stdout.contains("🔎") && !stdout.contains("piece(s) read"), "{stdout}");
}

#[test]
fn a_folder_with_nothing_faramir_reads_is_an_error_and_not_an_empty_timeline() {
    let d = TempDir::new("inventory_nothing");
    let dir = junk(&d, "papers");
    let out = d.join("out.csv");
    let (code, stdout, stderr) = run(&["-d", &s(&dir), "-o", &s(&out)]);
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(stderr.contains("no registry hives"), "{stderr}");
    assert!(stderr.contains("nothing of what was given could be read"), "{stderr}");
    // the timeline is written, with its header alone
    assert_eq!(lines(&out), 1, "{stdout}");
    // a file that is no evidence, the same
    let file = dir.join("notes.txt");
    let (code, _, stderr) = run(&["-f", &s(&file), "-o", &s(&out), "--silent"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("notes.txt"), "{stderr}");
}

#[test]
fn a_host_with_no_persistence_is_still_read() {
    // (a hive with nothing under Run: evidence, and no rows of it)
    let d = TempDir::new("inventory_clean");
    let dir = d.mkdir("CLEAN01");
    HiveBuilder::software().write(&dir.join("SOFTWARE"));
    let out = d.join("out.csv");
    let (code, stdout, stderr) = run(&["-d", &s(&dir), "-o", &s(&out), "get-run"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(!stderr.contains("nothing of what was given"), "{stderr}");
}

#[test]
fn a_case_says_what_it_found_under_each_piece_as_an_inventory_line() {
    let d = TempDir::new("inventory_json");
    let a = host(&d, "WS01");
    let case = s(&d.join("lab.faramir"));
    let (code, out, err) = run(&["--case", &case, "-d", &s(&a), "--progress-json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let all: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}"))).collect();
    let at = |name: &str| all.iter().position(|e| e["event"] == name).unwrap_or_else(|| panic!("no {name}: {out}"));
    assert!(at("start") < at("inventory") && at("inventory") < at("target_start"), "{out}");
    let inv = &all[at("inventory")];
    assert!(inv["evidence"].as_str().is_some_and(|p| p.ends_with("WS01")), "{inv}");
    for key in ["images", "archives", "folders", "files", "left_out"] {
        assert!(inv[key].is_array(), "{key}: {inv}");
    }
    assert_eq!(inv["folders"].as_array().map(|a| a.len()), Some(1), "{inv}");
}

#[test]
fn a_piece_of_a_case_with_nothing_recognised_is_kept_as_failed() {
    let d = TempDir::new("inventory_case_nothing");
    let good = host(&d, "WS01");
    let bad = junk(&d, "papers");
    let case = s(&d.join("lab.faramir"));
    let (code, out, err) = run(&["--case", &case, "-d", &s(&good), "-d", &s(&bad)]);
    // (2: there is a timeline, of the rest)
    assert_eq!(code, 2, "{out}\n{err}");
    let c = Case::load(&d.join("lab.faramir")).unwrap();
    let piece = |name: &str| c.evidence.iter().find(|e| e.path.ends_with(name)).unwrap_or_else(|| panic!("no {name} in the case"));
    assert!(piece("WS01").status != Status::Failed);
    assert!(piece("papers").status == Status::Failed);
    assert!(piece("papers").diagnostics.iter().any(|g| g.detail.contains("no registry hives")), "{:?}", piece("papers").diagnostics.iter().map(|g| g.detail.clone()).collect::<Vec<_>>());
    assert!(lines(&d.join("lab.csv")) > 1);
}
