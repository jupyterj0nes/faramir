//! The name Windows gave a volume of a disk image, as the evidence says it.
//!
//! `HKLM\SYSTEM\MountedDevices` holds, for each volume Windows mounted, the bytes that identify
//! it: on an MBR disk its signature and the first byte of the partition, on a GPT disk
//! `DMIO:ID:` and the unique GUID of the partition (see
//! `evidencefs::volume::Volume::mounted_devices_data`). A value named `\DosDevices\C:` with the
//! bytes of a partition says that partition was `C:`; one named `\??\Volume{...}` gives the
//! name of the volume. Nothing is guessed: a name is said only when a value has exactly the
//! bytes of the partition, and every SYSTEM hive looked at agrees on it. Otherwise none.
//!
//! When an image is staged, each Windows volume (and each of its shadow copies) gets the
//! bytes of its partition written next to what was copied out of it ([`VOLUME_DATA_FILE`]);
//! the SYSTEM hive copied out of a volume is in its `config` folder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use nt_hive2::{RegistryValue, SubPath};

/// File written in the staging folder of a volume with the bytes Windows writes for it in
/// `MountedDevices`, in hex.
pub const VOLUME_DATA_FILE: &str = "MOUNTED_DEVICES_DATA.txt";

/// Writes the bytes of a volume into its staging folder, when the folder is there and the
/// volume has them (a volume with no partition table has none).
pub fn write_volume_data(dir: &Path, data: Option<Vec<u8>>) {
    if let (true, Some(d)) = (dir.is_dir(), data) {
        let _ = std::fs::write(dir.join(VOLUME_DATA_FILE), hex(&d));
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn volume_data(dir: &Path) -> Option<Vec<u8>> {
    unhex(&std::fs::read_to_string(dir.join(VOLUME_DATA_FILE)).ok()?)
}

/// The values of `MountedDevices` in a SYSTEM hive: name and data. None when the hive does
/// not open or has no such key.
pub fn mounted_devices(system: &Path) -> Option<Vec<(String, Vec<u8>)>> {
    let opts = dirtyhive::OpenOptions::new().search_root(system.parent().unwrap_or(system).to_path_buf()).recover_deleted(false);
    let opened = dirtyhive::Hive::open(system, &opts);
    // (this hive was read, and what it had to say said, when its techniques ran)
    let _ = dirtyhive::diag::drain();
    let (mut parsed, _bytes, _) = opened.ok()?.into_parts();
    let root = parsed.root_key_node().ok()?;
    let key = root.subpath("MountedDevices", &mut parsed).ok()??;
    let key = key.borrow();
    Some(
        key.values()
            .iter()
            .filter_map(|v| match v.value() {
                RegistryValue::RegBinary(b) => Some((v.name().to_string(), b.clone())),
                _ => None,
            })
            .collect(),
    )
}

/// What one SYSTEM hive says of the volume with these bytes: the drive letters (`C:`) and the
/// volume names (`\??\Volume{...}`) whose value has exactly them.
fn names_in(values: &[(String, Vec<u8>)], data: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut letters = Vec::new();
    let mut volumes = Vec::new();
    for (name, _) in values.iter().filter(|(_, v)| v.as_slice() == data) {
        let lower = name.to_ascii_lowercase();
        if let Some(letter) = lower.strip_prefix("\\dosdevices\\") {
            let b = letter.as_bytes();
            if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                letters.push(name["\\DosDevices\\".len()..].to_string());
            }
        } else if lower.starts_with("\\??\\volume{") && lower.ends_with('}') {
            volumes.push(name.clone());
        }
    }
    (letters, volumes)
}

/// The name of the volume these SYSTEM hives agree on: its drive letter (`C:`), else its
/// volume name written as Windows takes it in a path (`\\?\Volume{...}`). A letter is said only
/// when the values with the bytes of the volume give one letter (two letters for one volume:
/// the evidence does not say which); the volume name, likewise, only when they give one.
/// None when no value has the bytes of the volume.
pub fn agreed_name(said: &[Vec<(String, Vec<u8>)>], data: &[u8]) -> Option<String> {
    let mut letters: Vec<String> = Vec::new();
    let mut volumes: Vec<String> = Vec::new();
    for values in said {
        let (l, v) = names_in(values, data);
        letters.extend(l);
        volumes.extend(v);
    }
    let one = |mut names: Vec<String>| -> Option<String> {
        names.sort_by_key(|n| n.to_ascii_lowercase());
        names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        (names.len() == 1).then(|| names.remove(0))
    };
    if let Some(letter) = one(letters) {
        return Some(letter);
    }
    // `\??\` is the NT name of the folder of devices; a Win32 path writes it `\\?\`
    one(volumes).map(|v| format!("\\\\?\\{}", &v[4..]))
}

/// The SYSTEM hives a volume staged under `root` as `dir` is named by: those of the volumes
/// of the image as they are now (no shadow copy), and for a shadow copy also its own.
fn system_hives(root: &Path, dir: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(root)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    n.starts_with("partition_") && !n.contains("_vss_") && !n.ends_with("_linux") && e.path().is_dir()
                })
                .map(|e| e.path().join("config").join("SYSTEM"))
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    if dir.contains("_vss_") {
        let own = root.join(dir).join("config").join("SYSTEM");
        if own.is_file() {
            out.push(own);
        }
    }
    out.sort();
    out
}

/// The name Windows gave the volume staged under `root` as `dir` (`partition_2`,
/// `partition_0_vss_1`), as the SYSTEM hives of the same image say it; None when they do not
/// say it. Read once for each volume of a run.
pub fn volume_name(root: &Path, dir: &str) -> Option<String> {
    static SEEN: OnceLock<Mutex<HashMap<PathBuf, Option<String>>>> = OnceLock::new();
    let place = root.join(dir);
    if let Some(known) = SEEN.get_or_init(Default::default).lock().ok()?.get(&place) {
        return known.clone();
    }
    let name = volume_data(&place).and_then(|data| {
        let said: Vec<Vec<(String, Vec<u8>)>> = system_hives(root, dir).iter().filter_map(|h| mounted_devices(h)).collect();
        agreed_name(&said, &data)
    });
    if let Ok(mut seen) = SEEN.get_or_init(Default::default).lock() {
        seen.insert(place, name.clone());
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    // the values of the public Szechuan Sauce images
    const DC01_C: [u8; 12] = [0xb3, 0x83, 0xd7, 0xb5, 0x00, 0x00, 0xf0, 0x15, 0x00, 0x00, 0x00, 0x00];
    const DC01_RESERVED: [u8; 12] = [0xb3, 0x83, 0xd7, 0xb5, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00];

    fn dc01() -> Vec<(String, Vec<u8>)> {
        vec![
            ("\\DosDevices\\C:".into(), DC01_C.to_vec()),
            ("\\??\\Volume{a7f6108b-f8fd-11ea-80b5-806e6f6e6963}".into(), DC01_RESERVED.to_vec()),
            ("\\??\\Volume{a7f6108c-f8fd-11ea-80b5-806e6f6e6963}".into(), DC01_C.to_vec()),
            // a CD-ROM and a USB stick: text, the bytes of no partition
            ("\\DosDevices\\D:".into(), "\\??\\SCSI#CdRom&Ven_NECVMWar".encode_utf16().flat_map(|u| u.to_le_bytes()).collect()),
            ("\\DosDevices\\E:".into(), "_??_USBSTOR#Disk&Ven_SanDisk".encode_utf16().flat_map(|u| u.to_le_bytes()).collect()),
        ]
    }

    #[test]
    fn a_volume_is_named_by_the_value_with_its_bytes_and_by_nothing_else() {
        assert_eq!(agreed_name(&[dc01()], &DC01_C).as_deref(), Some("C:"), "the letter, before the volume name");
        assert_eq!(agreed_name(&[dc01()], &DC01_RESERVED).as_deref(), Some(r"\\?\Volume{a7f6108b-f8fd-11ea-80b5-806e6f6e6963}"), "no letter: its volume name");
        // the same signature at another offset is another partition
        let mut other = DC01_C;
        other[6] = 0xf1;
        assert_eq!(agreed_name(&[dc01()], &other), None);
        assert_eq!(agreed_name(&[], &DC01_C), None, "no SYSTEM hive: nothing is said");

        // GPT, the desktop of the same case
        let guid = [0xb0, 0x0d, 0xf7, 0x26, 0x94, 0x68, 0x1d, 0x4b, 0x8f, 0x05, 0x4c, 0xb8, 0x9f, 0x10, 0x6a, 0xc5];
        let data: Vec<u8> = [&b"DMIO:ID:"[..], &guid[..]].concat();
        assert_eq!(agreed_name(&[vec![("\\DosDevices\\C:".into(), data.clone())]], &data).as_deref(), Some("C:"));
        assert_eq!(agreed_name(&[vec![("\\DosDevices\\C:".into(), data.clone())]], &data[..23]), None);
    }

    #[test]
    fn hives_that_name_a_volume_differently_say_nothing_of_it() {
        // two letters for the same bytes, in one hive or in two (two Windows on one disk)
        let two = vec![("\\DosDevices\\C:".into(), DC01_C.to_vec()), ("\\DosDevices\\F:".into(), DC01_C.to_vec())];
        assert_eq!(agreed_name(&[two.clone()], &DC01_C), None);
        // with them, one volume name: that name, which the evidence does say
        let mut named = two;
        named.push(("\\??\\Volume{a7f6108c-f8fd-11ea-80b5-806e6f6e6963}".into(), DC01_C.to_vec()));
        assert_eq!(agreed_name(&[named], &DC01_C).as_deref(), Some(r"\\?\Volume{a7f6108c-f8fd-11ea-80b5-806e6f6e6963}"));
        let a = vec![("\\DosDevices\\C:".into(), DC01_C.to_vec())];
        let b = vec![("\\DosDevices\\D:".into(), DC01_C.to_vec())];
        assert_eq!(agreed_name(&[a.clone(), b], &DC01_C), None);
        // the same letter twice is one
        assert_eq!(agreed_name(&[a.clone(), vec![("\\DosDevices\\c:".into(), DC01_C.to_vec())]], &DC01_C).as_deref(), Some("C:"));
        // a value that only looks like a letter is not one
        assert_eq!(agreed_name(&[vec![("\\DosDevices\\CC:".into(), DC01_C.to_vec())]], &DC01_C), None);
    }

    #[test]
    fn the_bytes_of_a_volume_go_with_it_through_its_staging_folder() {
        let d = std::env::temp_dir().join(format!("faramir_drives_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("partition_1")).unwrap();
        write_volume_data(&d.join("partition_1"), Some(DC01_C.to_vec()));
        write_volume_data(&d.join("partition_9"), Some(DC01_C.to_vec()));
        assert!(!d.join("partition_9").exists(), "no folder is made for it");
        assert_eq!(volume_data(&d.join("partition_1")), Some(DC01_C.to_vec()));
        // no SYSTEM hive staged: no name
        assert_eq!(volume_name(&d, "partition_1"), None);
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex("abc"), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
