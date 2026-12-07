//! An initramfs written here, archive by archive and packed each way the
//! kernel unpacks: the scripts it runs are rows, a file given twice is said,
//! and what cannot be unpacked is said with its code and nothing panics.
mod common;

use std::io::Write;

use common::*;
use faramir::errors::{FaramirError, Severity};
use faramir::event::Event;
use faramir::parsers::linux::initramfs::testing::{archive, entry};
use faramir::parsers::linux::initramfs::{self, unpack};
use faramir::parsers::linux::process_linux_target;
use faramir::windows::diag;

fn root(d: &TempDir) -> std::path::PathBuf {
    d.mkdir("uac-host-linux-20261028000000/[root]")
}

fn put(d: &TempDir, rel: &str, bytes: &[u8]) {
    d.write(&format!("uac-host-linux-20261028000000/[root]/{rel}"), bytes);
}

fn scan(d: &TempDir) -> Vec<Event> {
    diag::clear();
    process_linux_target(&root(d), "host")
}

fn of<'a>(events: &'a [Event], artifact: &str) -> Vec<&'a Event> {
    events.iter().filter(|e| e.artifact == artifact).collect()
}

fn cmd(e: &Event) -> &str {
    e.commandline.as_deref().unwrap_or("")
}

/// What a distribution puts first: the microcode, not packed.
fn microcode() -> Vec<u8> {
    archive(&[("kernel/x86/microcode/GenuineIntel.bin", "\u{1}\u{2}\u{3}\u{4}microcode")])
}

/// The archive of the system: its init, two hooks, a program.
fn system() -> Vec<u8> {
    archive(&[
        ("init", "#!/bin/sh\nexec run-init /root /sbin/init\n"),
        ("scripts/local-top/cryptroot", "#!/bin/sh\n. /scripts/functions\ncryptsetup open\n"),
        ("scripts/init-bottom/udev", "#!/bin/sh\nudevadm control --exit\n"),
        ("scripts/init-bottom/ORDER", "/scripts/init-bottom/udev \"$@\"\n"),
        ("scripts/functions", "log() { :; }\n"),
        ("usr/bin/busybox", "\u{7f}ELF not really"),
    ])
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn zstd_packed(b: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(b, 3).unwrap()
}

fn xz(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzma_rs::xz_compress(&mut &b[..], &mut out).unwrap();
    out
}

fn lzma(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzma_rs::lzma_compress(&mut &b[..], &mut out).unwrap();
    out
}

/// LZ4 as the kernel reads it: the magic, then blocks with their size before them.
fn lz4(b: &[u8]) -> Vec<u8> {
    let mut out = vec![0x02, 0x21, 0x4C, 0x18];
    for block in b.chunks(300) {
        let packed = lz4_flex::block::compress(block);
        out.extend((packed.len() as u32).to_le_bytes());
        out.extend(packed);
    }
    out
}

fn scripts(ev: &[Event]) -> Vec<String> {
    let mut v: Vec<String> = of(ev, "linux:initramfs:script").iter().map(|e| cmd(e).to_string()).collect();
    v.sort();
    v
}

#[test]
fn the_hooks_of_an_initramfs_are_rows() {
    let d = TempDir::new("ird_rows");
    put(&d, "boot/initrd.img-6.8.0-31-generic", &[microcode(), gzip(&system())].concat());
    put(&d, "boot/vmlinuz-6.8.0-31-generic", b"not an archive, and not read as one");
    let ev = scan(&d);
    assert_eq!(
        scripts(&ev),
        vec![
            "Initramfs Script [/boot/initrd.img-6.8.0-31-generic!scripts/init-bottom/udev]: udevadm control --exit",
            "Initramfs Script [/boot/initrd.img-6.8.0-31-generic!scripts/local-top/cryptroot]: . /scripts/functions; cryptsetup open",
        ]
    );
    let udev = of(&ev, "linux:initramfs:script").into_iter().find(|e| e.processname == "udev").expect("the hook");
    assert_eq!((udev.subject_username.as_str(), udev.source_file.as_str(), udev.timestamp.as_str()), ("root", "/boot/initrd.img-6.8.0-31-generic", "2025-11-11 02:00:00.000"));
    assert!(of(&ev, "linux:initramfs:file_replaced").is_empty() && of(&ev, "linux:initramfs:preload").is_empty());
    assert!(!diag::has("ERR_LNX_INITRAMFS_UNREADABLE"), "{:?}", diag::snapshot());
}

#[test]
fn each_way_of_packing_gives_the_same_rows() {
    let plain = system();
    let ways: Vec<(&str, Vec<u8>)> = vec![("cpio", plain.clone()), ("gzip", gzip(&plain)), ("zstd", zstd_packed(&plain)), ("xz", xz(&plain)), ("lzma", lzma(&plain)), ("lz4", lz4(&plain))];
    let (expected, _) = unpack(&plain);
    assert_eq!(expected.len(), 6);
    for (way, packed) in &ways {
        for early in [true, false] {
            let file = if early { [microcode(), packed.clone()].concat() } else { packed.clone() };
            let (entries, problems) = unpack(&file);
            assert!(problems.is_empty(), "{way}: {problems:?}");
            let got: Vec<(&str, u64, u64, Option<&[u8]>)> = entries.iter().filter(|e| !e.name.starts_with("kernel/")).map(|e| (e.name.as_str(), e.size, e.hash, e.text.as_deref())).collect();
            let want: Vec<(&str, u64, u64, Option<&[u8]>)> = expected.iter().map(|e| (e.name.as_str(), e.size, e.hash, e.text.as_deref())).collect();
            assert_eq!(got, want, "{way}, microcode first: {early}");
            assert_eq!(entries.last().map(|e| e.archive), Some(if early { 2 } else { 1 }), "{way}");
        }
    }
}

#[test]
fn an_archive_added_at_the_end_that_replaces_a_file_is_said() {
    let d = TempDir::new("ird_added");
    let added = archive(&[("scripts/init-bottom/udev", "#!/bin/sh\nudevadm control --exit\n/dev/shm/.ird/implant &\n"), ("usr/bin/busybox", "\u{7f}ELF another one"), ("scripts/local-top/cryptroot", "#!/bin/sh\n. /scripts/functions\ncryptsetup open\n")]);
    // (not packed, and packed another way than the one before it)
    for (name, tail) in [("initrd.img-1", added.clone()), ("initrd.img-2", zstd_packed(&added))] {
        put(&d, &format!("boot/{name}"), &[microcode(), gzip(&system()), tail].concat());
    }
    let ev = scan(&d);
    assert!(!diag::has("ERR_LNX_INITRAMFS_UNREADABLE"), "{:?}", diag::snapshot());
    for name in ["initrd.img-1", "initrd.img-2"] {
        let mine = |e: &&Event| e.source_file == format!("/boot/{name}");
        let replaced: Vec<&str> = of(&ev, "linux:initramfs:file_replaced").into_iter().filter(mine).map(cmd).collect();
        assert_eq!(replaced.len(), 2, "the hook and the program; the file given again as it was is not said: {replaced:?}");
        assert!(replaced.contains(&format!("Initramfs File Replaced [/boot/{name}!scripts/init-bottom/udev]: given in archive 2 and again in archive 3 (33 bytes then 57 bytes); the last is the one the kernel leaves").as_str()), "{replaced:?}");
        assert!(replaced.iter().any(|r| r.contains("!usr/bin/busybox]") && r.contains("(15 bytes then 16 bytes)")), "{replaced:?}");
        // the script that is a row is the one that is left
        let hook = of(&ev, "linux:initramfs:script").into_iter().filter(mine).find(|e| e.processname == "udev").expect("the hook");
        assert_eq!(cmd(hook), format!("Initramfs Script [/boot/{name}!scripts/init-bottom/udev]: udevadm control --exit; /dev/shm/.ird/implant &"));
    }
}

#[test]
fn a_library_forced_into_every_program_and_the_hooks_of_dracut() {
    let d = TempDir::new("ird_dracut");
    let long: String = (0..40).map(|i| format!("step_{i}\n")).collect();
    let a = archive(&[
        ("etc/ld.so.preload", "# added\n/usr/lib/libhide.so\n"),
        ("usr/lib/dracut/hooks/pre-pivot/99-late.sh", "#!/bin/sh\n/usr/bin/late-thing\n"),
        ("usr/lib/dracut/hooks/cmdline/30-parse.sh", &long),
        ("usr/lib/dracut/hooks/cmdline/empty.sh", "#!/bin/sh\n# nothing\n"),
        ("usr/lib/dracut/modules.txt", "base\n"),
    ]);
    put(&d, "boot/initramfs-5.14.0-427.el9.x86_64.img", &xz(&a));
    let ev = scan(&d);
    let pre = of(&ev, "linux:initramfs:preload");
    assert_eq!(pre.len(), 1);
    assert_eq!((pre[0].processname.as_str(), cmd(pre[0])), ("/usr/lib/libhide.so", "Initramfs Preload [/boot/initramfs-5.14.0-427.el9.x86_64.img!etc/ld.so.preload]: /usr/lib/libhide.so is loaded into every program the initramfs runs"));
    assert_eq!(
        scripts(&ev),
        vec![
            "Initramfs Script [/boot/initramfs-5.14.0-427.el9.x86_64.img!usr/lib/dracut/hooks/cmdline/30-parse.sh]: 40 lines",
            "Initramfs Script [/boot/initramfs-5.14.0-427.el9.x86_64.img!usr/lib/dracut/hooks/pre-pivot/99-late.sh]: /usr/bin/late-thing",
        ],
        "a hook that does nothing is not a row"
    );
}

#[test]
fn the_same_archive_under_another_name_is_read_once() {
    let d = TempDir::new("ird_copy");
    let file = [microcode(), gzip(&system())].concat();
    put(&d, "boot/initrd.img-6.8.0-31-generic", &file);
    put(&d, "boot/initrd.img", &file);
    put(&d, "boot/initrd.img.old", &[microcode(), gzip(&archive(&[("scripts/init-top/older", "#!/bin/sh\n/bin/older\n")]))].concat());
    let ev = scan(&d);
    assert_eq!(scripts(&ev).len(), 3, "two of the one read once, one of the other: {:?}", scripts(&ev));
}

#[test]
fn what_cannot_be_unpacked_is_said_and_what_was_read_is_kept() {
    let d = TempDir::new("ird_bad");
    // packed in a way that is not read, after an archive that is
    put(&d, "boot/initrd.img-a", &[archive(&[("scripts/init-top/first", "#!/bin/sh\n/bin/first\n")]), b"BZh91AY&SY-not-read".to_vec()].concat());
    // a stream cut before its end
    let whole = gzip(&system());
    put(&d, "boot/initrd.img-b", &whole[..whole.len() / 2]);
    // nothing of an archive
    put(&d, "boot/initrd.img-c", &[0xA5u8; 3000]);
    put(&d, "boot/initrd.img-d", b"");
    let ev = scan(&d);
    assert!(scripts(&ev).iter().any(|s| s.contains("initrd.img-a!scripts/init-top/first]: /bin/first")), "{:?}", scripts(&ev));
    let said: Vec<String> = diag::snapshot().iter().filter(|e| e.code() == "ERR_LNX_INITRAMFS_UNREADABLE").map(|e| e.to_string()).collect();
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(said.iter().any(|s| s.contains("/boot/initrd.img-a: what is at offset 512 is packed with bzip2, which is not read; 1 file(s) were read before it")), "{said:?}");
    assert!(said.iter().any(|s| s.contains("/boot/initrd.img-b: ") && (s.contains("does not unpack to its end") || s.contains("ends inside an entry"))), "{said:?}");
    assert!(said.iter().any(|s| s.contains("/boot/initrd.img-c: what is at offset 0 is neither an archive nor a way of packing one that is known")), "{said:?}");
}

#[test]
fn any_byte_wrong_and_any_cut_end_without_a_panic() {
    let plain = [microcode(), system()].concat();
    let files = [plain.clone(), [microcode(), gzip(&system())].concat(), [microcode(), zstd_packed(&system())].concat(), xz(&system()), lzma(&system()), lz4(&system())];
    let mut seed = 0x9E37_79B9u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for f in &files {
        for cut in (0..f.len()).step_by(f.len() / 97 + 1) {
            let _ = unpack(&f[..cut]);
        }
        for _ in 0..150 {
            let mut x = f.clone();
            for _ in 0..1 + next() % 3 {
                let at = next() as usize % x.len();
                x[at] = (next() >> 8) as u8;
            }
            let (entries, _) = unpack(&x);
            let _ = initramfs::findings(&entries, std::path::Path::new("x"), "host", "/boot/x");
        }
    }
    // a size that says more than the file holds, a name with no end
    let mut big = entry("scripts/init-top/a", 0o100755, 1, b"x");
    big[54..62].copy_from_slice(b"FFFFFFFF");
    assert!(unpack(&big).1[0].contains("ends inside an entry"));
    let mut name = entry("a", 0o100755, 1, b"x");
    name[94..102].copy_from_slice(b"0000FFFF");
    assert!(unpack(&name).1[0].contains("a name of 65535 bytes"));
}

#[test]
fn the_code_and_what_it_says() {
    let e = FaramirError::InitramfsUnreadable("/boot/initrd.img: cut".into());
    assert_eq!((e.code(), e.error_number(), e.severity()), ("ERR_LNX_INITRAMFS_UNREADABLE", 4029, Severity::Warning));
    assert!(e.to_string().contains("/boot/initrd.img: cut"));
}
