//! A clean hive is read through a memory map and a dirty one through the copy
//! its logs were applied to; either way the bytes are the hive's and the
//! techniques see the same. (The map itself is the dirtyhive crate's, feature
//! `mmap`, which tests it against a plain read.)
mod common;
use common::*;
use faramir::windows::diag;
use faramir::windows::hives::open_hive_path;
use faramir::windows::{run_all, HiveSet};

const RUN: &str = r"Microsoft\Windows\CurrentVersion\Run";

#[test]
fn clean_hive_opens_through_the_memory_map() {
    let d = TempDir::new("mmap_open");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Updater", r"C:\evil\updater.exe");
    let path = b.write(&d.join("SOFTWARE"));
    diag::clear();
    let opened = open_hive_path(&path).unwrap();
    assert!(opened.is_mapped(), "a readable clean hive is mapped, not copied");
    assert!(!opened.recovery.was_dirty && !opened.recovery.logs_applied);
    assert!(diag::snapshot().iter().all(|e| e.error_number() != 3050), "no map failure recorded: {:?}", diag::snapshot());
}

#[test]
fn the_mapped_bytes_are_the_file() {
    let d = TempDir::new("mmap_bytes");
    let mut b = HiveBuilder::software();
    for i in 0..40 {
        b.sz(RUN, &format!("Entry{i}"), &format!(r"C:\Program Files\App{i}\app{i}.exe --flag{i}"));
    }
    let path = b.write(&d.join("SOFTWARE"));
    let want = std::fs::read(&path).unwrap();
    assert!(want.len() > 8192, "fixture spans several pages: {} bytes", want.len());
    let opened = open_hive_path(&path).unwrap();
    assert!(opened.is_mapped());
    assert_eq!(opened.bytes.as_ref(), &want[..], "the whole file through the map");
}

#[test]
fn a_dirty_hive_is_a_copy_with_its_logs_applied() {
    let d = TempDir::new("mmap_dirty");
    let base = HiveBuilder::software();
    let mut step = HiveBuilder::software();
    step.sz(RUN, "Marker", r"C:\marker.exe");
    let fx = build_dirty(&base, &[&step], 5, false);
    let hive = d.write("SOFTWARE", &fx.primary);
    d.write("SOFTWARE.LOG1", &fx.log1);
    diag::clear();
    faramir::windows::txlog::clear_log_index();
    let opened = open_hive_path(&hive).unwrap();
    assert!(!opened.is_mapped(), "the logs are applied to a copy: the evidence file is never written");
    assert!(opened.recovery.was_dirty && opened.recovery.logs_applied);
    assert_ne!(opened.bytes.as_ref(), &fx.primary[..]);
    assert_eq!(std::fs::read(&hive).unwrap(), fx.primary, "the file on disk is untouched");
}

#[test]
fn techniques_find_the_same_through_the_map() {
    let d = TempDir::new("mmap_findings");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Updater", r"C:\evil\updater.exe").sz(RUN, "Tray", r"C:\Program Files\Vendor\tray.exe");
    let path = b.write(&d.join("SOFTWARE"));
    diag::clear();
    let mut set = HiveSet::from_paths(&[path], &d.path);
    let found = run_all(&mut set, &d.path);
    let values: Vec<&str> = found.iter().map(|p| p.value.as_str()).collect();
    assert!(values.contains(&r"C:\evil\updater.exe") && values.contains(&r"C:\Program Files\Vendor\tray.exe"), "{values:?}");
    assert!(diag::snapshot().iter().all(|e| e.error_number() != 3050), "{:?}", diag::snapshot());
}

#[test]
fn an_empty_file_and_a_missing_one_are_errors_of_the_hive_not_of_the_map() {
    let d = TempDir::new("mmap_empty");
    let path = d.write("EMPTY", &[]);
    diag::clear();
    assert!(open_hive_path(&path).is_err());
    assert!(open_hive_path(&d.join("missing")).is_err());
    assert!(diag::snapshot().iter().all(|e| e.error_number() != 3050), "{:?}", diag::snapshot());
}
