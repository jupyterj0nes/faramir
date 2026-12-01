//! Disk images recognised by their content: a cloud snapshot with no
//! extension (an Azure OS disk export starts with GRUB's boot code, `EB 63 90`),
//! a fixed VHD with no extension, a raw disk named `.vhd`, and the files that
//! must not be taken for an image (hives, later EWF segments, small files).
mod common;

use common::*;
use faramir::ingest::image::{image_kind, is_supported_image, unpack_disk_image, ImageKind, SNIFF_MIN_SIZE};
use faramir::ingest::linux_image::is_linux_volume_dir;
use std::io::Read;
use std::path::{Path, PathBuf};

fn fixture_bytes(name: &str) -> Vec<u8> {
    let gz = std::fs::File::open(fixture(&format!("linux_disk/{name}.gz"))).expect("fixture");
    let mut dec = flate2::read::GzDecoder::new(gz);
    let mut bytes = Vec::new();
    dec.read_to_end(&mut bytes).unwrap();
    bytes
}

/// A fixed VHD footer, as Azure and Hyper-V write it after the disk's bytes.
fn fixed_vhd_footer(size: u64) -> [u8; 512] {
    let mut f = [0u8; 512];
    f[..8].copy_from_slice(b"conectix");
    f[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    f[40..48].copy_from_slice(&size.to_be_bytes());
    f[48..56].copy_from_slice(&size.to_be_bytes());
    f[60..64].copy_from_slice(&2u32.to_be_bytes());
    f
}

/// The hostname of the one Linux volume an image stages.
fn staged_host(d: &TempDir, img: &Path) -> String {
    let staging = d.mkdir(&format!("staging_{}", img.file_name().unwrap().to_string_lossy()));
    let out = unpack_disk_image(img, &staging, true).expect("unpack");
    let vols: Vec<PathBuf> = std::fs::read_dir(&out)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && is_linux_volume_dir(&p.file_name().unwrap().to_string_lossy()))
        .collect();
    assert_eq!(vols.len(), 1, "one Linux volume staged: {vols:?}");
    std::fs::read_to_string(vols[0].join("etc/hostname")).unwrap().trim().to_string()
}

// What a disk or a volume starts with, magic by magic, is tested where the
// check lives (the evidencefs crate, `source::looks_like_raw` and `sniff_image`).
// Here: files on disk through faramir's own way in.

// ─── files on disk ──────────────────────────────────────────────────────────

#[test]
fn extensionless_snapshot_is_an_image_and_is_staged() {
    let d = TempDir::new("sniff_snapshot");
    let img = d.write("snap-lab_os_disk-20261116", &fixture_bytes("gpt_ext4.img"));
    assert!(is_supported_image(&img), "a GPT disk with no extension is an image");
    assert_eq!(image_kind(&img), ImageKind::Raw);
    assert!(staged_host(&d, &img).starts_with("lab-"));
}

#[test]
fn snapshot_with_an_unknown_extension_is_an_image() {
    let d = TempDir::new("sniff_unknown_ext");
    let img = d.write("disk.20261116", &fixture_bytes("mbr_lvm_ext4.img"));
    assert!(is_supported_image(&img));
    assert!(staged_host(&d, &img).starts_with("lab-"));
}

#[test]
fn extensionless_fixed_vhd_opens_as_vhd() {
    let d = TempDir::new("sniff_fixed_vhd");
    let mut bytes = fixture_bytes("gpt_xfs.img");
    let size = bytes.len() as u64;
    bytes.extend_from_slice(&fixed_vhd_footer(size));
    let img = d.write("snap-lab_os_disk", &bytes);
    assert!(is_supported_image(&img));
    assert_eq!(image_kind(&img), ImageKind::Vhd);
    assert!(staged_host(&d, &img).starts_with("lab-"));
    // named .dd, the footer still makes it a VHD
    let dd = d.write("snap-lab_os_disk.dd", &bytes);
    assert_eq!(image_kind(&dd), ImageKind::Vhd);
}

#[test]
fn raw_disk_named_vhd_opens_as_raw() {
    let d = TempDir::new("sniff_raw_named_vhd");
    let img = d.write("exported.vhd", &fixture_bytes("gpt_ext4.img"));
    assert_eq!(image_kind(&img), ImageKind::Raw, "no conectix footer: a plain copy");
    assert!(staged_host(&d, &img).starts_with("lab-"));
}

#[test]
fn hives_segments_and_small_files_are_not_sniffed_as_images() {
    let d = TempDir::new("sniff_negatives");
    let mut hive = vec![0u8; 256 * 1024];
    hive[..4].copy_from_slice(b"regf");
    assert!(!is_supported_image(&d.write("SYSTEM", &hive)), "a hive with no extension");
    let mut seg = vec![0u8; 256 * 1024];
    seg[..8].copy_from_slice(b"EVF\x09\x0d\x0a\xff\x00");
    assert!(!is_supported_image(&d.write("case.E02", &seg)), "a later EWF segment carries the same magic");
    let small = fixture_bytes("gpt_ext4.img")[..(SNIFF_MIN_SIZE as usize - 1)].to_vec();
    assert!(!is_supported_image(&d.write("tiny", &small)), "under the minimum size");
    assert!(!is_supported_image(&d.join("missing")), "a file that is not there");
}

#[test]
fn directory_with_an_extensionless_snapshot_finds_it() {
    let d = TempDir::new("sniff_dir");
    let dir = d.mkdir("Azure/HOST01");
    std::fs::write(dir.join("snap-HOST01_os_disk-20261116"), fixture_bytes("gpt_ext4.img")).unwrap();
    std::fs::write(dir.join("notes.txt"), b"snapshot taken 16 Nov\n").unwrap();
    let (_, _, archives, images) = faramir::ingest::discover_evidence_targets(Some(&[dir.to_string_lossy().to_string()]), None);
    assert!(archives.is_empty());
    assert_eq!(images, vec![dir.join("snap-HOST01_os_disk-20261116")], "the snapshot is found by its content");
    let staging = faramir::ingest::Staging::new("faramir_sniff_test").unwrap();
    let out = unpack_disk_image(&images[0], staging.path(), true).unwrap();
    let staged = walkdir::WalkDir::new(&out).into_iter().flatten().any(|e| e.path().ends_with("etc/hostname"));
    assert!(staged, "the snapshot was unpacked: {}", out.display());
}

// ─── the command line ───────────────────────────────────────────────────────

#[test]
fn cli_on_an_extensionless_snapshot_gives_rows_and_the_real_version() {
    let d = TempDir::new("sniff_cli");
    let img = d.write("snap-lab_os_disk-20261116", &fixture_bytes("gpt_ext4.img"));
    let out = d.join("out.csv");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir"))
        .args(["-f", &img.to_string_lossy(), "-o", &out.to_string_lossy()])
        .output()
        .expect("run faramir");
    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains(&format!("Faramir v{} ", env!("CARGO_PKG_VERSION"))), "banner carries the crate's version: {stdout}");
    assert!(!stdout.contains("ERR_WIN_HIVE_SIGNATURE") && !stderr.contains("ERR_WIN_HIVE_SIGNATURE"), "not read as a hive");
    let csv = std::fs::read_to_string(&out).unwrap();
    assert!(csv.lines().count() > 10, "persistence rows from the image: {} lines", csv.lines().count());
    assert!(csv.contains("/opt/lab/gpt/"), "the lab's canaries are in the timeline");
}
