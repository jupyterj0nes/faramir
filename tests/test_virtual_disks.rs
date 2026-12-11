//! VMDK / VHD / VHDX readers and image-set handling.
mod common;

use common::*;
use faramir::errors::{FaramirError, Severity};
use faramir::ingest::image::*;
use faramir::windows::diag;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| ((i as u32 * 31 + seed as u32) % 251) as u8).collect()
}

fn vhd_footer(size: u64, disk_type: u32, data_offset: u64) -> [u8; 512] {
    let mut f = [0u8; 512];
    f[..8].copy_from_slice(b"conectix");
    f[16..24].copy_from_slice(&data_offset.to_be_bytes());
    f[40..48].copy_from_slice(&size.to_be_bytes());
    f[48..56].copy_from_slice(&size.to_be_bytes());
    f[60..64].copy_from_slice(&disk_type.to_be_bytes());
    f
}

// ─── segment classification ──────────────────────────────────────────────────

#[test]
fn primary_segments() {
    for p in ["disk.E01", "disk.Ex01", "disk.e01", "vm.vmdk", "vm.vhd", "vm.vhdx", "vm-100-disk-0.qcow2", "old.qcow", "d.dd", "d.raw", "d.img", "d.001"] {
        assert!(is_primary_image_segment(Path::new(p)), "{p}");
        assert!(is_supported_image(Path::new(p)), "{p}");
        assert!(!is_secondary_image_segment(Path::new(p)), "{p}");
    }
}

#[test]
fn secondary_segments_are_recognised_but_not_fed() {
    for p in ["disk.E02", "disk.e17", "disk.Ex02", "vm-flat.vmdk", "vm-ctk.vmdk", "vm-s001.vmdk", "vm-s012.vmdk", "vm-000001.vmdk", "d.002", "d.137"] {
        assert!(!is_primary_image_segment(Path::new(p)), "{p}");
        assert!(is_image_file(Path::new(p)), "{p}");
        assert!(is_secondary_image_segment(Path::new(p)), "{p}");
    }
}

#[test]
fn non_images() {
    for p in ["notes.txt", "triage.zip", "SYSTEM", "a.e0", "a.exe", "vm-s.vmdk.bak"] {
        assert!(!is_image_file(Path::new(p)), "{p}");
        assert!(!is_supported_image(Path::new(p)), "{p}");
    }
}

#[test]
fn vmdk_descriptor_named_like_a_snapshot_base_is_primary() {
    assert!(is_primary_image_segment(Path::new("server-0001.vmdk")), "4 digits is not a snapshot suffix");
    assert!(is_primary_image_segment(Path::new("server-sales.vmdk")));
    assert!(is_primary_image_segment(Path::new("server-s.vmdk")));
}

#[test]
fn discovery_skips_secondary_segments_with_info() {
    diag::clear();
    let d = TempDir::new("vdisk_disc");
    d.write("case/disk.E01", b"x");
    d.write("case/disk.E02", b"x");
    d.write("case/disk.E03", b"x");
    d.write("case/vm.vmdk", b"x");
    d.write("case/vm-flat.vmdk", b"x");
    d.write("case/vm-s001.vmdk", b"x");
    let dirs = vec![d.path.to_string_lossy().to_string()];
    let (_, _, _, images) = faramir::ingest::discover_evidence_targets(Some(&dirs), None);
    let names: Vec<String> = images.iter().map(|p| p.file_name().unwrap().to_string_lossy().to_lowercase()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&"disk.e01".to_string()));
    assert!(names.contains(&"vm.vmdk".to_string()));
    assert_eq!(diag::count("ERR_ING_IMAGE_SEGMENT_SKIPPED"), 4);
}

#[test]
fn explicit_secondary_segment_file_is_reported_not_processed() {
    diag::clear();
    let d = TempDir::new("vdisk_file");
    let p = d.write("disk.E02", b"x");
    let files = vec![p.to_string_lossy().to_string()];
    let (_, direct, _, images) = faramir::ingest::discover_evidence_targets(None, Some(&files));
    assert!(images.is_empty());
    assert!(direct.is_empty());
    assert!(diag::has("ERR_ING_IMAGE_SEGMENT_SKIPPED"));
}

// ─── VHD ─────────────────────────────────────────────────────────────────────

// The formats themselves (fixed, dynamic and differencing VHD, VHDX, every kind
// of VMDK, QCOW2) are read by the evidencefs crate, which tests each of them
// byte by byte. What is tested here is faramir's way in, `open_image`: that an
// image opens whatever it is called, reads what it holds, and that what goes
// wrong is said under faramir's codes.

fn read_all(image: &evidencefs::Image) -> Vec<u8> {
    let mut r = image.reader.clone();
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn fixed_vhd_opens_and_reads() {
    let d = TempDir::new("vhd_fixed");
    let data = pattern(8192, 3);
    let mut img = data.clone();
    img.extend_from_slice(&vhd_footer(8192, 2, u64::MAX));
    let p = d.write("disk.vhd", &img);
    let image = open_image(&p).unwrap();
    assert_eq!((image.kind, image.size), (ImageKind::Vhd, 8192));
    assert_eq!(read_all(&image), data);
    let mut r = image.reader.clone();
    r.seek(SeekFrom::Start(4000)).unwrap();
    let mut b = [0u8; 16];
    r.read_exact(&mut b).unwrap();
    assert_eq!(&b[..], &data[4000..4016]);
}

#[test]
fn tiny_file_is_not_a_vhd() {
    let d = TempDir::new("vhd_tiny");
    let p = d.write("disk.vhd", b"short");
    let e = open_image(&p).unwrap_err();
    assert_eq!(e.code(), "ERR_ING_VHD_OPEN", "{e}");
}

// ─── VMDK ────────────────────────────────────────────────────────────────────

#[test]
fn vmdk_descriptor_with_split_flat_extents_and_zero_extent() {
    let d = TempDir::new("vmdk_split");
    let a = pattern(2048, 2);
    let b = pattern(1024, 7);
    d.write("vm-f001.vmdk", &a);
    d.write("vm-f002.vmdk", &b);
    let desc = "# Disk DescriptorFile\nversion=1\ncreateType=\"twoGbMaxExtentFlat\"\nRW 4 FLAT \"vm-f001.vmdk\" 0\nRW 2 FLAT \"vm-f002.vmdk\" 0\nRW 2 ZERO\n";
    let p = d.write("vm.vmdk", desc.as_bytes());
    let image = open_image(&p).unwrap();
    assert_eq!((image.kind, image.size), (ImageKind::Vmdk, 4096));
    let out = read_all(&image);
    assert_eq!(&out[..2048], &a[..]);
    assert_eq!(&out[2048..3072], &b[..]);
    assert!(out[3072..].iter().all(|x| *x == 0));
}

#[test]
fn vmdk_descriptor_without_data_file_is_incomplete() {
    let d = TempDir::new("vmdk_incomplete");
    let desc = "# Disk DescriptorFile\ncreateType=\"monolithicFlat\"\nRW 2048 FLAT \"vm-flat.vmdk\" 0\n";
    let p = d.write("vm.vmdk", desc.as_bytes());
    assert_eq!(open_image(&p).unwrap_err().code(), "ERR_ING_IMAGE_INCOMPLETE");
    let staging = d.mkdir("staging");
    let e = unpack_disk_image(&p, &staging, true).unwrap_err().to_string();
    assert!(e.contains("ERR_ING_IMAGE_INCOMPLETE"), "{e}");
}

#[test]
fn vmdk_snapshot_delta_is_incomplete() {
    let d = TempDir::new("vmdk_delta");
    d.write("vm-000001-delta.vmdk", &pattern(1024, 1));
    let desc = "# Disk DescriptorFile\nCID=11111111\nparentCID=22222222\ncreateType=\"vmfsSparse\"\nparentFileNameHint=\"vm.vmdk\"\nRW 2 VMFSSPARSE \"vm-000001-delta.vmdk\"\n";
    let p = d.write("snap.vmdk", desc.as_bytes());
    assert_eq!(open_image(&p).unwrap_err().code(), "ERR_ING_IMAGE_INCOMPLETE");
}

#[test]
fn vmdk_filepart_fallback_for_incomplete_uploads() {
    let d = TempDir::new("vmdk_filepart");
    let a = pattern(1024, 4);
    d.write("vm-flat.vmdk.filepart", &a);
    let desc = "# Disk DescriptorFile\ncreateType=\"monolithicFlat\"\nRW 2 FLAT \"vm-flat.vmdk\" 0\n";
    let p = d.write("vm.vmdk", desc.as_bytes());
    diag::clear();
    let image = open_image(&p).unwrap();
    assert_eq!(read_all(&image), a);
    assert!(diag::has("ERR_ING_IMAGE_INCOMPLETE"), "an upload that did not end is said: {:?}", diag::snapshot());
}

#[test]
fn raw_bytes_named_vmdk_are_read_flat() {
    let d = TempDir::new("vmdk_raw");
    let a = pattern(4096, 8);
    let p = d.write("vm.vmdk", &a);
    assert_eq!(read_all(&open_image(&p).unwrap()), a);
}

#[test]
fn garbage_vmdk_reports_open_error_code() {
    let d = TempDir::new("vmdk_garbage");
    let desc = "# Disk DescriptorFile\ncreateType=\"x\"\nRW 2 BOGUS \"vm-flat.vmdk\" 0\n";
    let p = d.write("vm.vmdk", desc.as_bytes());
    let staging = d.mkdir("staging");
    let e = unpack_disk_image(&p, &staging, true).unwrap_err().to_string();
    assert!(e.contains("ERR_ING_VMDK_OPEN"), "{e}");
}

// ─── pipeline on virtual disks ───────────────────────────────────────────────

#[test]
fn fixed_vhd_without_ntfs_is_reported_cleanly() {
    let d = TempDir::new("vhd_pipeline");
    let mut img = vec![0u8; 1 << 20];
    img.extend_from_slice(&vhd_footer(1 << 20, 2, u64::MAX));
    let p = d.write("empty.vhd", &img);
    let staging = d.mkdir("staging");
    let e = unpack_disk_image(&p, &staging, true).unwrap_err().to_string();
    assert!(e.contains("NTFS"), "{e}");
}

#[test]
fn differencing_vhd_is_incomplete_image() {
    let d = TempDir::new("vhd_diff");
    let p = d.write("child.vhd", &vhd_footer(4096, 4, 512));
    let staging = d.mkdir("staging");
    let e = unpack_disk_image(&p, &staging, true).unwrap_err().to_string();
    assert!(e.contains("ERR_ING_IMAGE_INCOMPLETE"), "{e}");
}

#[test]
fn fixed_vhd_with_ntfs_signature_reaches_the_ntfs_parser() {
    // The pipeline must find the volume (offset 0) and hand it to the NTFS
    // parser; a bare boot-sector signature then fails inside NTFS, not before.
    let d = TempDir::new("vhd_ntfs_sig");
    let mut img = vec![0u8; 1 << 20];
    img[3..11].copy_from_slice(b"NTFS    ");
    img[510] = 0x55;
    img[511] = 0xAA;
    img.extend_from_slice(&vhd_footer(1 << 20, 2, u64::MAX));
    let p = d.write("sig.vhd", &img);
    let staging = d.mkdir("staging");
    let out = unpack_disk_image(&p, &staging, true).expect("partition found, extraction warns but completes");
    assert!(out.exists());
}

// ─── error codes ─────────────────────────────────────────────────────────────

#[test]
fn ingest_image_error_codes() {
    let cases = [
        (FaramirError::VmdkOpenFailed("x".into()), "ERR_ING_VMDK_OPEN", 2015, Severity::Error),
        (FaramirError::VhdOpenFailed("x".into()), "ERR_ING_VHD_OPEN", 2016, Severity::Error),
        (FaramirError::ImageSegmentSkipped("x".into()), "ERR_ING_IMAGE_SEGMENT_SKIPPED", 2017, Severity::Info),
        (FaramirError::ImageIncomplete("x".into()), "ERR_ING_IMAGE_INCOMPLETE", 2018, Severity::Error),
    ];
    for (e, code, n, sev) in cases {
        assert_eq!(e.code(), code);
        assert_eq!(e.error_number(), n);
        assert_eq!(e.severity(), sev);
        assert_eq!(e.category(), "ING");
        assert!(e.to_string().contains(code));
    }
    let mut nums: Vec<u32> = FaramirError::catalog().iter().map(|e| e.error_number()).filter(|n| (2000..3000).contains(n)).collect();
    nums.sort_unstable();
    assert_eq!(nums.first(), Some(&2001));
    assert_eq!(nums.last(), Some(&2050));
    for w in nums.windows(2) {
        assert_eq!(w[1], w[0] + 1);
    }
}
