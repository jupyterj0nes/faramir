//! `--carve` and the hive bins that are on their own: hives built here, their
//! base block taken away (and their first bins, for the case with no root
//! key), laid in a blob among other bytes and read by the real program.
mod common;

use std::path::{Path, PathBuf};

use common::*;

const MB: usize = 1 << 20;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("faramir_loose_{name}_{}", common::unique_suffix()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Bytes that never spell `regf` or `hbin`.
fn filler(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i.wrapping_mul(7).wrapping_add(13)) as u8).collect()
}

/// The bins of a hive, one by one.
fn bins_of(hive: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 4096;
    while at + 32 <= hive.len() && &hive[at..at + 4] == b"hbin" {
        let size = u32::from_le_bytes(hive[at + 8..at + 12].try_into().unwrap()) as usize;
        out.push(hive[at..at + size].to_vec());
        at += size;
    }
    out
}

fn blob(dir: &Path, parts: &[(usize, &[u8])]) -> PathBuf {
    let mut b = filler(4 * MB);
    for (at, bytes) in parts {
        b[*at..*at + bytes.len()].copy_from_slice(bytes);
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

/// A SYSTEM hive with `services` services, each with what a service has.
fn system(services: usize) -> Vec<u8> {
    let mut b = HiveBuilder::system();
    b.dword("Select", "Current", 1);
    for i in 0..services {
        let key = format!(r"ControlSet001\Services\Svc{i:03}");
        b.sz(&key, "ImagePath", &format!(r"C:\Program Files\Vendor{i:03}\service{i:03}.exe -run")).dword(&key, "Start", 2).dword(&key, "Type", 16).sz(&key, "DisplayName", &format!("Vendor service {i}"));
    }
    b.build()
}

#[test]
fn a_hive_with_no_base_block_is_put_back_from_its_bins_and_read() {
    let d = temp("root");
    let hive = system(3);
    // the bins without the base block, where a file that was deleted left them
    let image = blob(&d, &[(MB, &hive[4096..])]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(stdout.contains("0 hive(s) carved") && stdout.contains("on their own, put back as 1 piece(s) of hive, 1 of them with its root key, read as a hive"), "{stdout}");
    let r = rows(&out);
    let services: Vec<&csv::StringRecord> = r.iter().filter(|x| &x[2] == "windows:persistence:carved:windows_service").collect();
    assert_eq!(services.len(), 3, "{r:?}");
    let one = services.iter().find(|x| &x[12] == r"C:\Program Files\Vendor001\service001.exe -run").expect("the service");
    assert_eq!((&one[4], &one[6]), ("carved", "low"));
    assert!(one[13].contains("SYSTEM hive") && one[13].contains("put back from bins found on their own") && one[13].contains(r"Services\Svc001"), "{}", &one[13]);
    assert!(one[8].starts_with("carved:0x100000"), "where its first bin was found: {}", &one[8]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_bins_of_a_hive_carved_whole_are_not_bins_on_their_own() {
    let d = temp("whole");
    let hive = system(2);
    // the hive whole, and a second copy of its bins elsewhere
    let image = blob(&d, &[(MB, &hive), (3 * MB, &hive[4096..])]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(stdout.contains("1 hive(s) carved") && stdout.contains("of hives already read, 0 on their own"), "{stdout}");
    assert_eq!(rows(&out).iter().filter(|x| x[2].ends_with("windows_service")).count(), 2);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn bins_without_the_root_key_give_the_keys_whose_place_can_be_told() {
    let d = temp("tail");
    let mut hive = system(40);
    // as if the bins with the top of the tree had not come back: the root key is no
    // longer marked as one, and the key above `Services` is not a key any more
    let root = 4096 + u32::from_le_bytes(hive[0x24..0x28].try_into().unwrap()) as usize + 4;
    assert_eq!(&hive[root..root + 2], b"nk");
    hive[root + 2] &= !0x04;
    let name = hive.windows(13).position(|w| w == b"ControlSet001").expect("the key of the control set");
    assert_eq!(&hive[name - 0x4c..name - 0x4a], b"nk");
    hive[name - 0x4c..name - 0x4a].copy_from_slice(b"xx");
    assert!(!bins_of(&hive).is_empty());
    let image = blob(&d, &[(MB, &hive[4096..])]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}
{stderr}");
    assert!(stdout.contains("put back as 1 piece(s) of hive") && !stdout.contains("with its root key"), "{stdout}");
    let r = rows(&out);
    assert_eq!(r.len(), 40, "{stdout}
{r:?}");
    for x in &r {
        assert_eq!((&x[2], &x[4], &x[6]), ("windows:persistence:carved:windows_service", "carved", "low"), "{x:?}");
        assert!(x[12].starts_with(r"C:\Program Files\Vendor") && x[12].ends_with(".exe -run"), "only what a service runs: {x:?}");
        assert!(x[13].contains(r"unallocated.bin: hive bin found at 0x100000: key ?\Services\Svc"), "{}", &x[13]);
        assert!(x[13].contains(r"\ImagePath (taken as ControlSet001\Services\Svc"), "{}", &x[13]);
        assert!(x[8].starts_with("carved:0x10"), "{}", &x[8]);
    }
    // asked for another technique, they are not given
    let (_, _, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap(), "get-run"]);
    assert!(ok && rows(&out).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn bytes_that_only_start_like_a_bin_are_not_one() {
    let d = temp("fake");
    let mut fake = vec![0x41u8; 4096];
    fake[..4].copy_from_slice(b"hbin");
    fake[4..8].copy_from_slice(&0u32.to_le_bytes());
    fake[8..12].copy_from_slice(&4096u32.to_le_bytes());
    let image = blob(&d, &[(MB, &fake), (2 * MB, b"hbin")]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok && !stderr.contains("panicked"), "{stdout}\n{stderr}");
    assert!(!stdout.contains("hive bin(s) verified"), "{stdout}");
    assert!(rows(&out).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_end_of_a_path_is_matched_to_the_end_of_a_location() {
    use faramir::windows::deleted::locate_tail;
    use faramir::windows::techniques::TechniqueId;
    let of = |tail: &str| locate_tail(tail).map(|(id, _, whole)| (id, whole));
    // (the machine's Run key and a user's end the same way: which of the two is not known)
    for tail in [r"?\CurrentVersion\Run", r"Windows\CurrentVersion\Run\Sub"] {
        let (id, whole) = of(tail).expect("the Run key");
        assert_eq!(id, TechniqueId::Run);
        assert!(whole.contains(r"Microsoft\Windows\CurrentVersion\Run"), "{whole}");
    }
    assert_eq!(of(r"?\Services\Updater"), Some((TechniqueId::WindowsServices, r"ControlSet001\Services\Updater".to_string())));
    assert_eq!(of(r"Session Manager\AppCertDlls"), Some((TechniqueId::AppCertDlls, r"ControlSet001\Control\Session Manager\AppCertDlls".to_string())));
    // one key of a location says too little, and so does a path that is of none
    assert_eq!(of("Run"), None);
    assert_eq!(of(r"Vendor\Product\Settings"), None);
}
