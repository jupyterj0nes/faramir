//! Deleted keys and values recovered from free hive cells.
mod common;

use common::*;
use faramir::windows::deleted::*;
use faramir::windows::hives::{classify_hive, HiveKind};
use faramir::windows::{diag, persistence_to_event, run_all, run_technique, HiveSet, Persistence, TechniqueId};
use std::path::PathBuf;

const RUN: &str = r"Microsoft\Windows\CurrentVersion\Run";

fn scan_builder(d: &TempDir, name: &str, b: &HiveBuilder) -> (DeletedScan, PathBuf) {
    let p = b.write(&d.join(name));
    (scan_path(&p).unwrap(), p)
}

fn findings(d: &TempDir, name: &str, b: &HiveBuilder) -> Vec<Persistence> {
    let p = b.write(&d.join(name));
    let mut set = HiveSet::from_paths(&[p], &d.path);
    diag::clear();
    run_technique(TechniqueId::DeletedRegistry, &mut set, None)
}

// ─── raw scan ────────────────────────────────────────────────────────────────

#[test]
fn clean_hive_has_no_deleted_cells() {
    let d = TempDir::new("del_clean");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Live", r"C:\live.exe");
    let (scan, _) = scan_builder(&d, "SOFTWARE", &b);
    assert!(scan.deleted_keys.is_empty());
    assert!(scan.orphan_values.is_empty());
    assert!(scan.bins >= 1);
    assert!(scan.live_keys >= 5, "root + 4 path components, got {}", scan.live_keys);
    assert!(scan.cells > scan.live_keys);
}

#[test]
fn deleted_value_becomes_orphan_vk_with_its_data() {
    let d = TempDir::new("del_value");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Keep", r"C:\keep.exe").sz(RUN, "Gone", r"C:\gone.exe").delete_value(RUN, "Gone");
    let (scan, _) = scan_builder(&d, "SOFTWARE", &b);
    assert!(scan.deleted_keys.is_empty());
    assert_eq!(scan.orphan_values.len(), 1);
    let v = &scan.orphan_values[0];
    assert_eq!(v.name, "Gone");
    assert_eq!(v.data.as_deref(), Some(r"C:\gone.exe"));
    assert!(!v.allocated);
    assert_eq!(v.data_type, 1);
}

#[test]
fn deleted_key_is_recovered_with_path_and_values() {
    let d = TempDir::new("del_key");
    let mut b = HiveBuilder::system();
    b.dword("Select", "Current", 1)
        .sz(r"ControlSet001\Services\EvilSvc", "ImagePath", r"C:\Windows\Temp\evil.exe")
        .sz(r"ControlSet001\Services\EvilSvc", "DisplayName", "Evil")
        .dword(r"ControlSet001\Services\EvilSvc", "Start", 2)
        .sz(r"ControlSet001\Services\GoodSvc", "ImagePath", r"C:\good.exe")
        .delete_key(r"ControlSet001\Services\EvilSvc");
    let (scan, _) = scan_builder(&d, "SYSTEM", &b);
    assert_eq!(scan.deleted_keys.len(), 1);
    let dk = &scan.deleted_keys[0];
    assert_eq!(dk.path, r"ControlSet001\Services\EvilSvc");
    assert_eq!(dk.key.name, "EvilSvc");
    assert!(!dk.key.allocated);
    let names: Vec<&str> = dk.values.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, vec!["ImagePath", "DisplayName", "Start"]);
    assert_eq!(dk.values[0].data.as_deref(), Some(r"C:\Windows\Temp\evil.exe"));
    assert_eq!(dk.values[2].data, None, "DWORD has no string data");
    assert!(scan.orphan_values.is_empty(), "values of a deleted key are not orphans");
}

#[test]
fn deleted_subtree_resolves_every_level() {
    let d = TempDir::new("del_tree");
    let mut b = HiveBuilder::software();
    b.sz(r"Microsoft\Active Setup\Installed Components\{EVIL}", "StubPath", r"C:\stub.exe")
        .delete_key(r"Microsoft\Active Setup");
    let (scan, _) = scan_builder(&d, "SOFTWARE", &b);
    let paths: Vec<&str> = scan.deleted_keys.iter().map(|k| k.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![r"Microsoft\Active Setup", r"Microsoft\Active Setup\Installed Components", r"Microsoft\Active Setup\Installed Components\{EVIL}"]
    );
}

#[test]
fn garbage_free_cells_do_not_break_the_scan() {
    let d = TempDir::new("del_garbage");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Live", r"C:\live.exe").deleted_sz(RUN, "Gone", r"C:\gone.exe");
    let mut bytes = b.build();
    // corrupt a chunk of the free space at the end of the bin with "nk"/"vk" magics and huge counts
    let len = bytes.len();
    let tail = &mut bytes[len - 512..];
    for i in (0..tail.len()).step_by(16) {
        tail[i..i + 4].copy_from_slice(&0x7FFF_FFF8u32.to_le_bytes()); // absurd positive cell size
        tail[i + 4..i + 6].copy_from_slice(if i % 32 == 0 { b"nk" } else { b"vk" });
        tail[i + 6..i + 16].copy_from_slice(&[0xEE; 10]);
    }
    let p = d.write("SOFTWARE", &bytes);
    let scan = scan_path(&p).unwrap();
    assert_eq!(scan.orphan_values.len(), 1);
    assert_eq!(scan.orphan_values[0].data.as_deref(), Some(r"C:\gone.exe"));
}

#[test]
fn scan_rejects_non_hive_bytes() {
    assert_eq!(HiveImage::new(vec![0u8; 100]).err().map(|e| e.code()), Some("ERR_WIN_HIVE_TRUNCATED"));
    assert_eq!(HiveImage::new(vec![0u8; 8192]).err().map(|e| e.code()), Some("ERR_WIN_HIVE_SIGNATURE"));
}

#[test]
fn real_windows_hive_scans_without_errors() {
    diag::clear();
    let d = TempDir::new("del_real");
    for name in ["NewDirtyHive", "NewDirtyHive.LOG1", "NewDirtyHive.LOG2"] {
        std::fs::copy(fixture(&format!("dirty_hive/{name}")), d.join(name)).unwrap();
    }
    let scan = scan_path(&d.join("NewDirtyHive")).unwrap();
    assert!(scan.bins >= 1);
    assert!(scan.live_keys >= 1);
    assert!(!diag::has("ERR_WIN_TECH_PANIC"));
}

// ─── classification ──────────────────────────────────────────────────────────

#[test]
fn classify_software_paths() {
    assert_eq!(classify_deleted_path(RUN, HiveKind::Software).map(|x| x.0), Some(TechniqueId::Run));
    assert_eq!(classify_deleted_path(r"Microsoft\Windows\CurrentVersion\RunOnce", HiveKind::Software).map(|x| x.0), Some(TechniqueId::RunOnce));
    assert_eq!(
        classify_deleted_path(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", HiveKind::Software).map(|x| x.0),
        Some(TechniqueId::ImageFileExecutionOptions)
    );
    assert_eq!(classify_deleted_path(r"Wow6432Node\Microsoft\Active Setup\Installed Components\{X}", HiveKind::Software).map(|x| x.0), Some(TechniqueId::ActiveSetup));
    assert_eq!(classify_deleted_path(r"Microsoft\Office\16.0", HiveKind::Software), None);
}

#[test]
fn classify_user_paths_use_hkcu_roots() {
    assert_eq!(classify_deleted_path(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", HiveKind::NtUser), Some((TechniqueId::Run, "User")));
    assert_eq!(classify_deleted_path(r"Control Panel\Desktop", HiveKind::NtUser).map(|x| x.0), Some(TechniqueId::Screensaver));
    assert_eq!(classify_deleted_path(r"Software\Classes\CLSID\{X}\InprocServer32", HiveKind::NtUser).map(|x| x.0), Some(TechniqueId::ComHijacking));
    assert_eq!(classify_deleted_path(RUN, HiveKind::NtUser), None, "HKLM layout does not exist in NTUSER");
}

#[test]
fn classify_system_paths_strip_control_set() {
    assert_eq!(classify_deleted_path(r"ControlSet001\Services\EvilSvc", HiveKind::System), Some((TechniqueId::WindowsServices, "System")));
    assert_eq!(classify_deleted_path(r"ControlSet002\Services\W32Time\TimeProviders\Evil", HiveKind::System).map(|x| x.0), Some(TechniqueId::TimeProviders));
    assert_eq!(classify_deleted_path(r"ControlSet001\Control\Print\Monitors\Evil", HiveKind::System).map(|x| x.0), Some(TechniqueId::PrintMonitors));
    assert_eq!(classify_deleted_path(r"ControlSet001\Control\Lsa", HiveKind::System).map(|x| x.0), Some(TechniqueId::LsaPackages));
    assert_eq!(classify_deleted_path(r"ControlSet001\Control\Session Manager\AppCertDlls", HiveKind::System).map(|x| x.0), Some(TechniqueId::AppCertDlls));
    assert_eq!(classify_deleted_path(r"ControlSet001\Control\Session Manager", HiveKind::System).map(|x| x.0), Some(TechniqueId::BootExecute));
    assert_eq!(classify_deleted_path(r"ControlSet001\Enum\PCI", HiveKind::System), None);
    assert_eq!(classify_deleted_path(r"Setup", HiveKind::System), None);
}

#[test]
fn classify_broken_chain_prefix_is_tolerated() {
    assert_eq!(classify_deleted_path(&format!("?\\{RUN}"), HiveKind::Software).map(|x| x.0), Some(TechniqueId::Run));
}

#[test]
fn classify_most_specific_root_wins() {
    assert_eq!(classify_deleted_path(r"Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{X}", HiveKind::Software).map(|x| x.0), Some(TechniqueId::GpExtensionDlls));
}

// ─── findings ────────────────────────────────────────────────────────────────

#[test]
fn deleted_run_values_in_user_hive_are_reported_with_user_access() {
    let d = TempDir::new("del_user_run");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(&format!(r"SOFTWARE\{RUN}"), "A", r"C:\a.exe").sz(&format!(r"SOFTWARE\{RUN}"), "B", r"C:\b.exe").delete_key(&format!(r"SOFTWARE\{RUN}"));
    let f = findings(&d, "NTUSER.DAT", &nt);
    let mut v: Vec<&str> = f.iter().map(|p| p.value.as_str()).collect();
    v.sort();
    assert_eq!(v, vec![r"C:\a.exe", r"C:\b.exe"]);
    assert!(f.iter().all(|p| p.technique == "Registry Run Key" && p.access_gained == "User" && p.source == SOURCE_DELETED));
    assert!(f[0].path.starts_with("deleted key SOFTWARE\\Microsoft"));
    assert_eq!(f[0].timestamp, "2024-01-17 21:20:00.000");
    let e = persistence_to_event(&f[0], "H");
    assert_eq!(e.artifact, "windows:persistence:deleted:registry_run_key");
    // the two columns of a recovered row go with it into the timeline
    assert_eq!((e.confidence.as_str(), e.recovered_from.as_str()), ("high", f[0].recovered_from.as_str()));
    assert!(e.recovered_from.starts_with("hive_cell:0x"));
    assert_eq!(faramir::csv_out::base_fields(&e)[6], "high");
    assert_eq!(faramir::csv_out::base_fields(&e)[8], e.recovered_from);
}

#[test]
fn deleted_service_is_reported() {
    let d = TempDir::new("del_svc");
    let mut sys = HiveBuilder::system();
    sys.dword("Select", "Current", 1)
        .sz(r"ControlSet001\Services\EvilSvc", "ImagePath", r"C:\evil.exe")
        .delete_key(r"ControlSet001\Services\EvilSvc");
    let f = findings(&d, "SYSTEM", &sys);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].technique, "Windows Service");
    assert_eq!(f[0].value, r"C:\evil.exe");
    assert_eq!(f[0].path, r"deleted key ControlSet001\Services\EvilSvc\ImagePath");
}

#[test]
fn deleted_key_without_string_values_is_reported_by_name() {
    let d = TempDir::new("del_noval");
    let mut sw = HiveBuilder::software();
    sw.dword(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "GlobalFlag", 0x200)
        .delete_key(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe");
    let f = findings(&d, "SOFTWARE", &sw);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].value, "sethc.exe");
    assert_eq!(f[0].technique, "Image file execution options");
}

/// Every string of a deleted `REG_MULTI_SZ` is read, and the paths a deleted
/// `REG_BINARY` carries (the actions of a task in the TaskCache), said to be `low`.
#[test]
fn deleted_multi_string_and_binary_values_give_their_text() {
    let d = TempDir::new("del_types");
    let mut sys = HiveBuilder::system();
    sys.dword("Select", "Current", 1)
        .multi_sz(r"ControlSet001\Control\Session Manager", "BootExecute", &["autocheck autochk *", r"C:\boot\evil.exe"])
        .delete_key(r"ControlSet001\Control\Session Manager");
    let f = findings(&d, "SYSTEM", &sys);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].value, r"autocheck autochk * | C:\boot\evil.exe");
    assert_eq!((f[0].confidence.as_str(), f[0].source.as_str()), ("high", SOURCE_DELETED));
    assert!(f[0].recovered_from.starts_with("hive_cell:0x"), "{}", f[0].recovered_from);

    let d = TempDir::new("del_binary");
    let mut actions = vec![3u8, 0, 0x0c, 0, 0, 0];
    actions.extend("Author".encode_utf16().flat_map(|u| u.to_le_bytes()));
    actions.extend([0x66u8, 0x66, 0, 0, 0, 0, 0x2e, 0, 0, 0]);
    actions.extend(r"C:\Users\Public\run.exe".encode_utf16().flat_map(|u| u.to_le_bytes()));
    actions.extend([0u8, 0, 4, 0, 0, 0]);
    actions.extend("-q".encode_utf16().flat_map(|u| u.to_le_bytes()));
    let task = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{11111111-2222-3333-4444-555555555555}";
    let mut sw = HiveBuilder::software();
    sw.binary(task, "Actions", &actions).binary(task, "Hash", &[7u8; 32]).delete_key(task);
    let f = findings(&d, "SOFTWARE", &sw);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].value, r"C:\Users\Public\run.exe");
    assert_eq!(f[0].confidence, "low", "text read out of binary data");
    assert!(f[0].path.ends_with("\\Actions"));
    // a binary value of no key is not read for text
    let mut sw = HiveBuilder::software();
    sw.binary(RUN, "Blob", &actions).delete_value(RUN, "Blob");
    assert!(findings(&d, "SOFTWARE2", &sw).is_empty());
}

#[test]
fn text_inside_binary_data_is_found_at_either_alignment() {
    let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() };
    let mut even = vec![1u8, 0, 2, 0];
    even.extend(utf16(r"C:\a\tool.exe /x"));
    even.extend([0u8, 0, 9, 9]);
    even.extend(utf16("short"));
    even.extend([0u8, 0]);
    even.extend(utf16(r"%windir%\system32\x.dll"));
    assert_eq!(binary_paths(&even).as_deref(), Some(r"C:\a\tool.exe /x ; %windir%\system32\x.dll"));
    let mut odd = vec![1u8];
    odd.extend(utf16(r"C:\odd\place.ps1"));
    assert_eq!(binary_paths(&odd).as_deref(), Some(r"C:\odd\place.ps1"));
    assert_eq!(binary_paths(&[7u8; 64]), None);
    assert_eq!(binary_paths(&utf16("no path in this text at all")), None);
    assert_eq!(binary_paths(&[]), None);
    // the same text twice is said once
    let mut twice = utf16(r"C:\a\b.exe");
    twice.extend([0u8, 0]);
    twice.extend(utf16(r"C:\a\b.exe"));
    assert_eq!(binary_paths(&twice).as_deref(), Some(r"C:\a\b.exe"));
}

/// A key found inside a merged free cell is `medium`: it is a row by its name
/// when it is an entry of a persistence location, and what it ran comes back
/// as a value of no known key.
#[test]
fn a_key_inside_a_free_cell_is_less_certain() {
    let d = TempDir::new("del_interior");
    let mut sys = HiveBuilder::system();
    sys.dword("Select", "Current", 1)
        .sz(r"ControlSet001\Services\AaaFirst", "ImagePath", r"C:\first.exe")
        .sz(r"ControlSet001\Services\BbbSecond", "ImagePath", r"C:\second.exe")
        .dword(r"ControlSet001\Services\CccEmpty\Parameters", "Start", 2)
        .delete_key(r"ControlSet001\Services\AaaFirst")
        .delete_key(r"ControlSet001\Services\BbbSecond")
        .delete_key(r"ControlSet001\Services\CccEmpty");
    let path = sys.write(&d.join("SYSTEM"));
    let before = scan_path(&path).unwrap();
    assert_eq!(before.deleted_keys.len(), 4);
    assert!(before.deleted_keys.iter().all(|k| !k.key.interior));
    // one free cell from the first freed cell of the hive to the end of the last one:
    // everything deleted but its first record is now inside it
    let mut bytes = std::fs::read(&path).unwrap();
    let mut free: Vec<(usize, usize)> = Vec::new();
    let mut c = 4096 + 32;
    while c + 4 <= bytes.len() {
        let size = i32::from_le_bytes(bytes[c..c + 4].try_into().unwrap());
        if size == 0 {
            break;
        }
        if size > 0 {
            free.push((c, size as usize));
        }
        c += size.unsigned_abs() as usize;
    }
    // (the last free cell is the unused rest of the bin)
    free.pop();
    let (first, last) = (free[0], *free.last().unwrap());
    assert!(free.windows(2).all(|w| w[0].0 + w[0].1 == w[1].0), "the freed cells are side by side in the builder's layout");
    bytes[first.0..first.0 + 4].copy_from_slice(&((last.0 + last.1 - first.0) as i32).to_le_bytes());
    std::fs::write(&path, &bytes).unwrap();
    let after = scan_path(&path).unwrap();
    assert_eq!(after.deleted_keys.len(), 4, "nothing is lost by the merge");
    let inside: Vec<&DeletedKey> = after.deleted_keys.iter().filter(|k| k.key.interior).collect();
    assert!(inside.len() >= 3, "all but the record the free cell starts with");
    assert!(inside.iter().all(|k| k.values.is_empty()), "a key that old is not given values");
    let info = classify_hive(&path, &d.path).unwrap();
    let f = findings_for_hive(&info, &after);
    assert!(f.iter().all(|p| !p.confidence.is_empty() && !p.recovered_from.is_empty() && p.source == SOURCE_DELETED));
    // every service that is inside the free cell is a row by its name, less certain
    for k in inside.iter().filter(|k| k.path.matches('\\').count() == 2) {
        let row = f.iter().find(|p| p.value == k.key.name).unwrap_or_else(|| panic!("{} is a row by its name: {f:?}", k.path));
        assert_eq!((row.technique.as_str(), row.confidence.as_str()), ("Windows Service", "medium"));
        assert!(row.recovered_from.starts_with("hive_free_space:0x"));
        assert_eq!(row.path, format!("deleted key {}", k.path));
    }
    // what is inside an entry is not a row by its name
    let deep = after.deleted_keys.iter().find(|k| k.key.name == "Parameters").unwrap();
    assert_eq!(f.iter().any(|p| p.value == "Parameters"), !deep.key.interior);
    // what each service ran is there: with its key while the key is a cell of its
    // own, as a value of no known key otherwise
    for (name, image) in [("AaaFirst", r"C:\first.exe"), ("BbbSecond", r"C:\second.exe")] {
        let key = after.deleted_keys.iter().find(|k| k.key.name == name).unwrap();
        let row = f.iter().find(|p| p.value == image).unwrap_or_else(|| panic!("{image} is recovered: {f:?}"));
        if key.key.interior {
            assert_eq!((row.technique.as_str(), row.confidence.as_str()), ("Deleted Registry Persistence", "medium"));
            assert!(row.path.contains("key unknown"));
        } else {
            assert_eq!((row.technique.as_str(), row.confidence.as_str()), ("Windows Service", "high"));
        }
    }
}

/// What a transaction log still carries: a Run value that ran something else
/// before, a service that is gone, each tied to the entry it was read from.
#[test]
fn what_the_transaction_logs_carry_becomes_findings() {
    use blockcarve::hive_history::history;
    use blockcarve::hive_logs::synthetic_log;
    let d = TempDir::new("del_txlog");
    // the same cells then and now: the image of one service was another (of the same
    // length, so its data cell is the same one), and the other service has been deleted
    let build = |updater: &str, dropper_deleted: bool| {
        let mut sw = HiveBuilder::system();
        sw.dword("Select", "Current", 1)
            .sz(r"ControlSet001\Services\Updater", "ImagePath", updater)
            .dword(r"ControlSet001\Services\Updater", "Start", 2)
            .sz(r"ControlSet001\Services\Dropper", "ImagePath", r"C:\Users\Public\drop.exe");
        if dropper_deleted {
            sw.delete_key(r"ControlSet001\Services\Dropper");
        }
        sw.build()
    };
    let then = build(r"C:\Windows\Temp\evil.exe", false);
    let now = build(r"C:\Windows\Syst\good.exe", true);
    assert_eq!(then.len(), now.len());
    // the log has every page of the hive as it was then, in one entry
    let pages: Vec<(usize, Vec<u8>)> = then[4096..].chunks(4096).enumerate().map(|(i, c)| (i * 4096, c.to_vec())).collect();
    let log = synthetic_log(&[(41, pages)]);
    let path = d.write("SYSTEM", &now);
    d.write("SYSTEM.LOG1", &log);
    let info = classify_hive(&path, &d.path).unwrap();
    let h = history(&now, &[&log]).unwrap();
    assert_eq!((h.entries, h.from_seq), (1, 41));
    let f = past_findings(&info, &h);
    let evil = f.iter().find(|p| p.value == r"C:\Windows\Temp\evil.exe").unwrap_or_else(|| panic!("the earlier ImagePath: {f:?}"));
    assert_eq!((evil.technique.as_str(), evil.source.as_str(), evil.confidence.as_str(), evil.recovered_from.as_str()), ("Windows Service", SOURCE_PREVIOUS, "high", "txlog:41"));
    assert_eq!(evil.path, r"earlier value of ControlSet001\Services\Updater\ImagePath, transaction log entry 41");
    assert_eq!(evil.timestamp, "2024-01-17 21:20:00.000");
    assert_eq!(persistence_to_event(evil, "H").artifact, "windows:persistence:previous_version:windows_service");
    assert_eq!(faramir::csv_out::state_of(&persistence_to_event(evil, "H").artifact), "previous_version");
    let drop = f.iter().find(|p| p.value == r"C:\Users\Public\drop.exe").unwrap_or_else(|| panic!("the service that is gone: {f:?}"));
    assert_eq!((drop.source.as_str(), drop.recovered_from.as_str()), (SOURCE_DELETED, "txlog:41"));
    assert!(drop.path.starts_with(r"deleted value ControlSet001\Services\Dropper\ImagePath") || drop.path.contains("key unknown"), "{}", drop.path);
    assert!(!f.iter().any(|p| p.value == r"C:\Windows\Syst\good.exe"), "what the hive has today is not said again");
    // through the technique, with the log beside the hive
    let mut set = HiveSet::from_paths(&[path], &d.path);
    diag::clear();
    let all = run_technique(TechniqueId::DeletedRegistry, &mut set, None);
    assert!(all.iter().any(|p| p.value == r"C:\Windows\Temp\evil.exe" && p.recovered_from == "txlog:41"), "{all:?}");
}

/// A hive written again somewhere else (Windows does it to make a hive
/// smaller) leaves in the logs every key and value in the cell it had: they
/// are not deleted, they moved. What is in the hive today under the same key
/// and name is not said; with other data it is an earlier value.
#[test]
fn what_only_moved_to_another_cell_is_not_deleted() {
    use blockcarve::hive_history::{history, Fate};
    use blockcarve::hive_logs::synthetic_log;
    let d = TempDir::new("del_moved");
    // the same three services, written in another order: every cell is another one
    let services = [("Aaaaaa", r"C:\Program Files\aa\one.exe"), ("Bbbbbb", r"C:\Program Files\bb\two.exe"), ("Cccccc", r"C:\Program Files\cc\six.exe")];
    let build = |order: [usize; 3], third: &str| {
        let mut sw = HiveBuilder::system();
        sw.dword("Select", "Current", 1);
        for i in order {
            let (name, image) = services[i];
            sw.sz(&format!(r"ControlSet001\Services\{name}"), "ImagePath", if i == 2 { third } else { image });
        }
        sw.build()
    };
    let then = build([0, 1, 2], r"C:\Users\Public\cc\bad.exe");
    let now = build([2, 1, 0], services[2].1);
    assert_eq!(then.len(), now.len());
    let pages: Vec<(usize, Vec<u8>)> = then[4096..].chunks(4096).enumerate().map(|(i, c)| (i * 4096, c.to_vec())).collect();
    let log = synthetic_log(&[(77, pages)]);
    let path = d.write("SYSTEM", &now);
    d.write("SYSTEM.LOG1", &log);
    let info = classify_hive(&path, &d.path).unwrap();
    // read by cells alone, the logs say the services are gone
    let h = history(&now, &[&log]).unwrap();
    let before = past_findings(&info, &h);
    // (as gone, or as the earlier data of the value that is in that cell today)
    assert!(h.values.iter().any(|v| matches!(v.fate, Fate::Gone | Fate::Changed) && v.value.name == "ImagePath"), "{:?}", h.values);
    assert!(before.iter().any(|p| p.value == services[0].1 && p.recovered_from == "txlog:77"), "the case is the one meant: {before:?}");
    // looked for in the hive of today, they are there
    let mut set = HiveSet::from_paths(&[path], &d.path);
    let mut h2 = h.clone();
    let idx = (0..set.len()).find(|i| set.info(*i).is_some()).unwrap();
    let out = drop_what_the_hive_still_has(&mut set, idx, &mut h2);
    assert!(out >= 1, "{out}");
    let after = past_findings(&info, &h2);
    for (_, image) in services {
        assert!(!after.iter().any(|p| p.value == image), "{image} is in the hive today: {after:?}");
    }
    assert!(!after.iter().any(|p| p.path.starts_with("deleted key")), "{after:?}");
    // the one that held something else is an earlier value, not a deleted one
    let bad = after.iter().find(|p| p.value == r"C:\Users\Public\cc\bad.exe").unwrap_or_else(|| panic!("{after:?}"));
    assert_eq!(bad.source, SOURCE_PREVIOUS);
    assert!(bad.path.starts_with(r"earlier value of ControlSet001\Services\Cccccc\ImagePath"), "{}", bad.path);
    // and through the technique
    diag::clear();
    let all = run_technique(TechniqueId::DeletedRegistry, &mut set, None);
    assert!(!all.iter().any(|p| p.value == services[0].1 || p.value == services[1].1), "{all:?}");
    assert!(all.iter().any(|p| p.value == r"C:\Users\Public\cc\bad.exe" && p.source == SOURCE_PREVIOUS), "{all:?}");
}

/// A value the logs tie to no key is looked for in the whole hive by its
/// name and its data: in use somewhere today, it moved; nowhere, it is gone.
#[test]
fn a_value_of_no_known_key_that_is_in_use_today_is_not_deleted() {
    use blockcarve::hive_cells::RawValue;
    use blockcarve::hive_history::{Fate, History, PastValue};
    let d = TempDir::new("del_loose");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Somewhere\Deep", "DllPath", r"C:\Windows\System32\moved.dll")
        .sz(r"Microsoft\Somewhere\Deep", "", r"C:\Windows\System32\unnamed.exe")
        .sz(r"Microsoft\Somewhere\Else", "Xy", "ab");
    let bytes = sw.build();
    let path = d.write("SOFTWARE", &bytes);
    let info = classify_hive(&path, &d.path).unwrap();
    let utf16 = |s: &str| s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
    let past = |name: &str, data: &str, key: Option<&str>, at: u32| PastValue {
        sequence: 9,
        fate: Fate::Gone,
        value: RawValue { offset: at, allocated: true, name: name.into(), data_type: 1, data: Some(utf16(data)) },
        key_path: key.map(String::from),
        key_timestamp: None,
        now: None,
    };
    let mut h = History {
        values: vec![
            past("DllPath", r"C:\Windows\System32\moved.dll", None, 0x100),
            past("(Default)", r"C:\Windows\System32\unnamed.exe", None, 0x120),
            past("DllPath", r"C:\Windows\System32\gone.dll", None, 0x140),
            past("Other", r"C:\Windows\System32\moved.dll", None, 0x160),
            past("DLLPATH", r"C:\Windows\System32\moved.dll", Some(r"?\Lost\Key"), 0x180),
        ],
        ..Default::default()
    };
    // the names asked for, and only those, are read from the cells
    let names = ["dllpath", "(default)", "xy"].iter().map(|s| s.to_string()).collect();
    let live = values_in_use(&bytes, &names);
    assert!(live.contains(&("dllpath".to_string(), r"C:\Windows\System32\moved.dll".to_string())), "{live:?}");
    assert!(live.contains(&("(default)".to_string(), r"C:\Windows\System32\unnamed.exe".to_string())), "{live:?}");
    assert!(live.contains(&("xy".to_string(), "ab".to_string())), "data kept in the value cell itself: {live:?}");
    assert!(values_in_use(&bytes[..100], &names).is_empty() && values_in_use(&bytes, &Default::default()).is_empty());
    let mut set = HiveSet::from_paths(&[path], &d.path);
    assert_eq!(drop_what_the_hive_still_has(&mut set, 0, &mut h), 3);
    let f = past_findings(&info, &h);
    let said: Vec<(&str, &str)> = f.iter().map(|p| (p.path.as_str(), p.value.as_str())).collect();
    assert_eq!(f.len(), 2, "{said:?}");
    assert!(f.iter().any(|p| p.value.ends_with("gone.dll") && p.path.starts_with("deleted value DllPath (key unknown)")), "{said:?}");
    assert!(f.iter().any(|p| p.path.starts_with("deleted value Other (key unknown)")), "another name is another value: {said:?}");
}

/// The texts of a task's actions are counted, not ended: the length of the
/// arguments is not one more letter of the program.
#[test]
fn a_counted_text_of_binary_data_stops_at_its_length() {
    let counted = |s: &str| {
        let b: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        [(b.len() as u32).to_le_bytes().to_vec(), b].concat()
    };
    // (the layout of `Actions`: a version, a context, then for each action a
    // kind, an id, the program, the arguments and the folder, each counted)
    let mut actions = vec![3u8, 0];
    actions.extend(counted("LocalSystem"));
    actions.extend([0x66, 0x66, 0, 0, 0, 0]);
    actions.extend(counted(r"C:\ProgramData\Vendor\Platform\tool.exe"));
    // 0x44 bytes of arguments: `D` and a NUL, read as text
    let arguments = "Scan -ScheduleJob -RestrictPrivil.";
    assert_eq!(arguments.len() * 2, 0x44);
    actions.extend(counted(arguments));
    actions.extend(counted(""));
    assert_eq!(binary_paths(&actions).as_deref(), Some(r"C:\ProgramData\Vendor\Platform\tool.exe"));
    // a text with no length before it is taken whole, as before
    let bare: Vec<u8> = r"C:\Temp\loose.exe".encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect();
    assert_eq!(binary_paths(&[vec![9u8, 0, 0, 0, 9, 0], bare.clone()].concat()).as_deref(), Some(r"C:\Temp\loose.exe"));
    assert_eq!(binary_paths(&bare).as_deref(), Some(r"C:\Temp\loose.exe"));
    // a length that is not the text's own (longer than it, or odd) cuts nothing
    let long = [100u32.to_le_bytes().to_vec(), bare.clone()].concat();
    assert_eq!(binary_paths(&long).as_deref(), Some(r"C:\Temp\loose.exe"));
}

/// A finding of a log that the live system or a free cell already gives is not said twice.
#[test]
fn a_log_finding_already_known_is_folded() {
    let p = |technique: &str, value: &str, from: &str| Persistence { technique: technique.into(), value: value.into(), recovered_from: from.into(), ..Default::default() };
    let f = fold_past(vec![
        p("Windows Service", r"C:\a.exe", ""),
        p("Windows Service", r"c:\A.EXE", "txlog:7"),
        p("Windows Service", r"C:\b.exe", "txlog:7"),
        p("Windows Service", r"C:\b.exe", "txlog:9"),
        p("Registry Run Key", r"C:\a.exe", "txlog:7"),
        p("Windows Service", r"C:\c.exe", "hive_cell:0x20"),
        p("Windows Service", r"C:\c.exe", "txlog:8"),
    ]);
    let kept: Vec<(&str, &str)> = f.iter().map(|p| (p.value.as_str(), p.recovered_from.as_str())).collect();
    assert_eq!(kept, vec![(r"C:\a.exe", ""), (r"C:\b.exe", "txlog:7"), (r"C:\a.exe", "txlog:7"), (r"C:\c.exe", "hive_cell:0x20")]);
}

#[test]
fn a_deleted_key_is_placed_under_its_location() {
    let at = |p: &str, kind| locate_deleted_path(p, kind).map(|(id, _, below)| (id, below));
    assert_eq!(at(r"ControlSet001\Services", HiveKind::System), Some((TechniqueId::WindowsServices, 0)));
    assert_eq!(at(r"ControlSet001\Services\Evil", HiveKind::System), Some((TechniqueId::WindowsServices, 1)));
    assert_eq!(at(r"?\ControlSet002\Services\Evil\Parameters\x", HiveKind::System), Some((TechniqueId::WindowsServices, 3)));
    assert_eq!(at(r"ControlSet001\Control\Session Manager\Environment", HiveKind::System), Some((TechniqueId::CorProfiler, 0)));
    assert_eq!(at(&format!(r"{RUN}\Sub"), HiveKind::Software).map(|(_, below)| below), Some(1));
    assert_eq!(at(RUN, HiveKind::Software).map(|(_, below)| below), Some(0));
    assert_eq!(at(r"Microsoft\Nothing\Here", HiveKind::Software), None);
    // the managed debugger is a value of the key itself: what the framework keeps below it is not it
    assert_eq!(at(r"Microsoft\.NETFramework", HiveKind::Software).map(|(id, _)| id), Some(TechniqueId::DotNetDebugger));
    assert_eq!(at(r"Microsoft\.NETFramework\v4.0.30319", HiveKind::Software), None);
    assert_eq!(at(r"Wow6432Node\Microsoft\.NETFramework\AssemblyFolders\x", HiveKind::Software), None);
    // the public classifier says the same technique
    assert_eq!(classify_deleted_path(r"ControlSet001\Services\Evil", HiveKind::System).map(|(id, _)| id), Some(TechniqueId::WindowsServices));
}

#[test]
fn orphan_values_only_when_they_look_executable() {
    let d = TempDir::new("del_orphan");
    let mut sw = HiveBuilder::software();
    sw.sz(RUN, "Live", r"C:\live.exe")
        .deleted_sz(RUN, "Dropper", r"C:\Users\Public\d.exe -s")
        .deleted_sz(RUN, "Note", "hello world")
        .deleted_sz(r"Microsoft\Foo", "Script", r"wscript.exe C:\t\x.vbs");
    let f = findings(&d, "SOFTWARE", &sw);
    let mut v: Vec<&str> = f.iter().map(|p| p.value.as_str()).collect();
    v.sort();
    assert_eq!(v, vec![r"C:\Users\Public\d.exe -s", r"wscript.exe C:\t\x.vbs"]);
    assert!(f.iter().all(|p| p.technique == "Deleted Registry Persistence" && p.access_gained == "Unknown"));
    // a value of no key: what it ran is known, where from is not
    assert!(f.iter().all(|p| p.confidence == "medium" && p.recovered_from.starts_with("hive_cell:0x")));
    assert!(f[0].path.contains("key unknown"));
}

#[test]
fn unrelated_deleted_keys_are_ignored() {
    let d = TempDir::new("del_unrelated");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Office\16.0\Outlook", "Profile", r"C:\x.exe").delete_key(r"Microsoft\Office\16.0\Outlook");
    assert!(findings(&d, "SOFTWARE", &sw).is_empty());
}

#[test]
fn live_findings_are_not_duplicated_by_the_deleted_scan() {
    let d = TempDir::new("del_live");
    let mut sw = HiveBuilder::software();
    sw.sz(RUN, "Live", r"C:\live.exe");
    let f = findings(&d, "SOFTWARE", &sw);
    assert!(f.is_empty());
}

#[test]
fn run_all_includes_deleted_persistence() {
    let d = TempDir::new("del_run_all");
    let mut sw = HiveBuilder::software();
    sw.sz(RUN, "Live", r"C:\live.exe").sz(RUN, "Gone", r"C:\gone.exe").delete_value(RUN, "Gone");
    let p = sw.write(&d.join("SOFTWARE"));
    let info = classify_hive(&p, &d.path).unwrap();
    assert_eq!(info.kind, HiveKind::Software);
    let mut set = HiveSet::from_paths(&[p], &d.path);
    let all = run_all(&mut set, &d.path);
    assert!(all.iter().any(|x| x.value == r"C:\live.exe" && x.source.is_empty()));
    assert!(all.iter().any(|x| x.value == r"C:\gone.exe" && x.source == SOURCE_DELETED));
}

#[test]
fn technique_catalogue_includes_deleted_registry() {
    assert_eq!(TechniqueId::ALL.len(), 76);
    assert!(TechniqueId::DeletedRegistry.is_registry_based());
    assert!(TechniqueId::DeletedRegistry.roots().is_empty());
    assert_eq!(TechniqueId::DeletedRegistry.label(), "Deleted Registry Persistence");
}

#[test]
fn deleted_scan_survives_dirty_hive_with_logs() {
    let d = TempDir::new("del_dirty");
    let base = HiveBuilder::software();
    let mut step = HiveBuilder::software();
    step.sz(RUN, "Live", r"C:\live.exe").deleted_sz(RUN, "Gone", r"C:\gone.exe");
    let fx = build_dirty(&base, &[&step], 5, false);
    let hive = write_dirty(&d, "SOFTWARE", &fx);
    let scan = scan_path(&hive).unwrap();
    assert_eq!(scan.orphan_values.len(), 1, "scan runs on the replayed state");
}

/// Dev utility: `cargo test --test test_deleted_cells dump_fixture -- --ignored --nocapture`
#[test]
#[ignore]
fn dump_fixture() {
    let d = TempDir::new("del_dump");
    for name in ["NewDirtyHive", "NewDirtyHive.LOG1", "NewDirtyHive.LOG2"] {
        std::fs::copy(fixture(&format!("dirty_hive/{name}")), d.join(name)).unwrap();
    }
    let scan = scan_path(&d.join("NewDirtyHive")).unwrap();
    for k in &scan.deleted_keys {
        eprintln!("deleted key @{:#x} path={} parent={:#x} values={}", k.key.offset, k.path, k.key.parent, k.values.len());
    }
    for v in &scan.orphan_values {
        eprintln!("orphan value @{:#x} {} = {:?}", v.offset, v.name, v.data);
    }
}

// ─── a deleted value whose key still points to it ───────────────────────────

/// Takes the value `name` out of its key as Windows does when it is the last of
/// the list: the key counts one less, the cell of the value and the cell of
/// its data are freed, and the list is left as it was.
fn remove_last_value(b: &mut [u8], key: &str, name: &str, when: u64) {
    let find = |b: &[u8], n: &[u8]| {
        let hits: Vec<usize> = b.windows(n.len()).enumerate().filter(|(_, w)| *w == n).map(|(i, _)| i).collect();
        assert_eq!(hits.len(), 1, "{:?} is in the hive {} times", String::from_utf8_lossy(n), hits.len());
        hits[0]
    };
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let free = |b: &mut [u8], cell: usize| {
        let size = i32::from_le_bytes(b[cell..cell + 4].try_into().unwrap());
        assert!(size < 0, "the cell at {cell:#x} is in use");
        b[cell..cell + 4].copy_from_slice(&(-size).to_le_bytes());
    };
    // (the name of a key is 76 bytes into it, the name of a value 20)
    let nk = key_called(b, key);
    let vk = find(b, name.as_bytes()) - 20;
    assert_eq!(&b[vk..vk + 2], b"vk");
    let count = u32_at(b, nk + 36);
    let list = 4096 + u32_at(b, nk + 40) as usize;
    assert_eq!(4096 + u32_at(b, list + 4 + 4 * (count as usize - 1)) as usize, vk - 4, "{name} is the last value of {key}");
    b[nk + 36..nk + 40].copy_from_slice(&(count - 1).to_le_bytes());
    b[nk + 4..nk + 12].copy_from_slice(&when.to_le_bytes());
    let data = 4096 + u32_at(b, vk + 8) as usize;
    free(b, data);
    free(b, vk - 4);
}

/// Where the signature of the key called exactly `name` is.
fn key_called(b: &[u8], name: &str) -> usize {
    let hits: Vec<usize> = (0..b.len().saturating_sub(76 + name.len()))
        .filter(|&i| &b[i..i + 2] == b"nk" && u16::from_le_bytes([b[i + 72], b[i + 73]]) as usize == name.len() && &b[i + 76..i + 76 + name.len()] == name.as_bytes())
        .collect();
    assert_eq!(hits.len(), 1, "a key called {name} is in the hive {} times", hits.len());
    hits[0]
}

/// 2026-12-13 21:39:27 UTC as a FILETIME.
const REMOVED: u64 = 134_416_715_670_000_000;

fn findings_of_bytes(d: &TempDir, name: &str, bytes: &[u8]) -> Vec<Persistence> {
    let p = d.join(name);
    std::fs::write(&p, bytes).unwrap();
    let mut set = HiveSet::from_paths(&[p], &d.path);
    diag::clear();
    run_technique(TechniqueId::DeletedRegistry, &mut set, None)
}

#[test]
fn a_deleted_value_its_key_still_points_to_has_its_key_and_when_it_was_removed() {
    let d = TempDir::new("del_owner");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Stays", r"C:\Program Files\Vendor\stays.exe").sz(RUN, "PlantedEntry", r"C:\Windows\System32\cmd.exe /c echo planted");
    let mut bytes = b.build();
    remove_last_value(&mut bytes, "Run", "PlantedEntry", REMOVED);
    let p = d.join("SOFTWARE");
    std::fs::write(&p, &bytes).unwrap();
    let scan = scan_path(&p).unwrap();
    assert_eq!(scan.orphan_values.len(), 1);
    let owners = &scan.orphan_values[0].owners;
    assert_eq!(owners.len(), 1, "the list of Run still points to the cell: {owners:?}");
    assert_eq!((owners[0].path.as_str(), owners[0].timestamp_filetime), (RUN, REMOVED));

    let f = findings_of_bytes(&d, "SOFTWARE", &bytes);
    assert_eq!(f.len(), 1, "{f:?}");
    let row = &f[0];
    assert_eq!(row.technique, TechniqueId::Run.label(), "an entry of the Run key, not a value of no key");
    assert_eq!(row.value, r"C:\Windows\System32\cmd.exe /c echo planted");
    assert!(row.timestamp.starts_with("2026-12-13 21:39:27"), "{}", row.timestamp);
    assert_eq!(row.path, format!(r"deleted value {RUN}\PlantedEntry, removed by {} (the last write of its key)", row.timestamp));
    assert!(!row.path.contains("key unknown"));
    assert_eq!((row.source.as_str(), row.confidence.as_str()), ("deleted", "medium"));
    assert!(row.recovered_from.starts_with("hive_cell:0x"));
}

#[test]
fn a_value_of_a_key_that_is_no_location_is_named_with_its_key_when_it_runs_something() {
    let d = TempDir::new("del_owner_other");
    let mut b = HiveBuilder::software();
    b.sz(r"Vendor\Agent", "Keep", "1").sz(r"Vendor\Agent", "Launcher", r"C:\Users\Public\agent.exe -s").sz(r"Vendor\Notes", "Keep", "1").sz(r"Vendor\Notes", "Remark", "hello world");
    let mut bytes = b.build();
    remove_last_value(&mut bytes, "Agent", "Launcher", REMOVED);
    remove_last_value(&mut bytes, "Notes", "Remark", REMOVED);
    let f = findings_of_bytes(&d, "SOFTWARE", &bytes);
    assert_eq!(f.len(), 1, "what runs nothing is no row: {f:?}");
    assert_eq!(f[0].technique, "Deleted Registry Persistence");
    assert!(f[0].path.starts_with(r"deleted value Vendor\Agent\Launcher, removed by 2026-12-13 21:39:27"), "{}", f[0].path);
    assert!(f[0].timestamp.starts_with("2026-12-13 21:39:27"));
}

#[test]
fn a_deleted_value_no_list_points_to_stays_a_value_of_no_known_key() {
    let d = TempDir::new("del_owner_none");
    let mut b = HiveBuilder::software();
    // (the builder leaves no entry for a value it deletes, as Windows does when
    // the value was not the last of its list)
    b.sz(RUN, "Stays", r"C:\Program Files\Vendor\stays.exe").deleted_sz(RUN, "Dropper", r"C:\Users\Public\d.exe -s");
    let p = b.write(&d.join("SOFTWARE"));
    let scan = scan_path(&p).unwrap();
    assert_eq!(scan.orphan_values.len(), 1);
    assert!(scan.orphan_values[0].owners.is_empty());
    let mut set = HiveSet::from_paths(&[p], &d.path);
    let f = run_technique(TechniqueId::DeletedRegistry, &mut set, None);
    assert_eq!(f.len(), 1);
    assert!(f[0].path.contains("key unknown") && f[0].timestamp.is_empty(), "{:?}", f[0]);
}

/// A cell is used again. The value of `Vendor\Agent` that was in it is deleted,
/// the cell is given to a value of Run, and that one is deleted too: the lists
/// of both keys point to the cell, and nothing says which the value was in.
#[test]
fn a_value_the_lists_of_two_keys_point_to_names_both_and_is_low() {
    let d = TempDir::new("del_owner_two");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Stays", r"C:\Program Files\Vendor\stays.exe").sz(RUN, "PlantedEntry", r"C:\Users\Public\p.exe").sz(r"Vendor\Agent", "Keep", "1").sz(r"Vendor\Agent", "Other", "2");
    let mut bytes = b.build();
    remove_last_value(&mut bytes, "Run", "PlantedEntry", REMOVED);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let at = |b: &[u8], n: &[u8]| b.windows(n.len()).position(|w| w == n).unwrap();
    // the entry of Agent past the one it counts is made to point to the same cell
    let planted = (at(&bytes, b"PlantedEntry") - 24 - 4096) as u32;
    let agent = key_called(&bytes, "Agent");
    bytes[agent + 36..agent + 40].copy_from_slice(&1u32.to_le_bytes());
    let list = 4096 + u32_at(&bytes, agent + 40) as usize;
    bytes[list + 8..list + 12].copy_from_slice(&planted.to_le_bytes());
    // (Agent was written before Run was)
    bytes[agent + 4..agent + 12].copy_from_slice(&(REMOVED - 36_000_000_000).to_le_bytes());
    let owners = owners_of(&bytes, &std::collections::HashSet::from([planted]));
    let paths: Vec<&str> = owners[&planted].iter().map(|o| o.path.as_str()).collect();
    assert_eq!(paths, vec![RUN, r"Vendor\Agent"], "the one written last first");

    let f = findings_of_bytes(&d, "SOFTWARE", &bytes);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].technique.as_str(), f[0].confidence.as_str()), (TechniqueId::Run.label(), "low"));
    assert!(f[0].timestamp.starts_with("2026-12-13 21:39:27"), "the last write of Run: {}", f[0].timestamp);
    assert!(f[0].path.starts_with(&format!(r"deleted value {RUN}\PlantedEntry, removed by 2026-12-13 21:39:27")), "{}", f[0].path);
    assert!(f[0].path.ends_with(r"; or a value of Vendor\Agent (its list points to the same cell)"), "{}", f[0].path);
}

#[test]
fn a_cell_the_lists_of_many_keys_point_to_says_nothing() {
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Stays", r"C:\Program Files\Vendor\stays.exe").sz(RUN, "PlantedEntry", r"C:\Users\Public\p.exe");
    for k in ["KeyA", "KeyB", "KeyC"] {
        b.sz(&format!(r"Vendor\{k}"), "Keep", "1").sz(&format!(r"Vendor\{k}"), "Other", "2");
    }
    let mut bytes = b.build();
    remove_last_value(&mut bytes, "Run", "PlantedEntry", REMOVED);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let planted = (bytes.windows(12).position(|w| w == b"PlantedEntry").unwrap() - 24 - 4096) as u32;
    for k in ["KeyA", "KeyB", "KeyC"] {
        let key = key_called(&bytes, k);
        bytes[key + 36..key + 40].copy_from_slice(&1u32.to_le_bytes());
        let list = 4096 + u32_at(&bytes, key + 40) as usize;
        bytes[list + 8..list + 12].copy_from_slice(&planted.to_le_bytes());
    }
    assert!(owners_of(&bytes, &std::collections::HashSet::from([planted])).is_empty(), "four keys is more than {MAX_OWNERS}");
}

/// The row from the free cell is when the value was removed; the row from the
/// transaction log is the value as it was written. One does not stand for the other.
#[test]
fn the_row_of_the_removal_does_not_fold_the_row_of_the_log() {
    let row = |path: &str, place: &str, when: &str| Persistence {
        timestamp: when.into(),
        technique: TechniqueId::Run.label().into(),
        path: path.into(),
        value: r"C:\Users\Public\p.exe".into(),
        access_gained: "System".into(),
        source: "deleted".into(),
        origin: "SOFTWARE".into(),
        confidence: "medium".into(),
        recovered_from: place.into(),
    };
    let removed = row(&format!(r"deleted value {RUN}\Planted, removed by 2026-12-13 21:39:27.000 {REMOVED_BY_NOTE}"), "hive_cell:0x1000", "2026-12-13 21:39:27.000");
    let written = row(&format!(r"deleted value {RUN}\Planted, transaction log entry 7"), "txlog:7", "2026-12-13 21:38:50.000");
    let kept = fold_past(vec![removed.clone(), written.clone()]);
    assert_eq!(kept.len(), 2, "when it was set and when it was removed: {kept:?}");
    // (a deleted key recovered from a free cell says what the log says: the log's row goes)
    let key = row(&format!(r"deleted key {RUN}\Planted"), "hive_cell:0x2000", "2026-12-13 21:38:50.000");
    assert_eq!(fold_past(vec![key, written]).len(), 1);
}

/// Windows writes whole keys again (a task registered again, a service set
/// again): the value of before is a free cell the list may still point to, and
/// the key has a value of that name today. It was not removed.
#[test]
fn a_value_its_key_has_again_today_was_not_removed() {
    let d = TempDir::new("del_owner_again");
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Stays", r"C:\Program Files\Vendor\stays.exe").sz(RUN, "Updater", r"C:\Program Files\Vendor\updater.exe /old").sz(RUN, "Xupdater", r"C:\Program Files\Vendor\updater.exe /new");
    let mut bytes = b.build();
    // the last of the list is taken out, and the one before it is given its name:
    // the key has an `Updater` today and the list points to the `Updater` of before
    remove_last_value(&mut bytes, "Run", "Xupdater", REMOVED);
    let (old, new) = (bytes.windows(8).position(|w| w == b"Xupdater").unwrap(), b"Updater\0");
    bytes[old..old + 8].copy_from_slice(new);
    bytes[old - 18..old - 16].copy_from_slice(&7u16.to_le_bytes());
    let p = d.join("SOFTWARE");
    std::fs::write(&p, &bytes).unwrap();
    let scan = scan_path(&p).unwrap();
    assert_eq!(scan.orphan_values.len(), 1);
    assert_eq!(scan.orphan_values[0].owners.len(), 1);
    assert!(scan.orphan_values[0].owners[0].has_today.contains(&"updater".to_string()), "{:?}", scan.orphan_values[0].owners);
    // written again, not removed: no row says it was removed from Run, and what
    // it held before is read as it was until now, as a value of no known key
    let f = findings_of_bytes(&d, "SOFTWARE", &bytes);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].path.contains("key unknown") && !f[0].path.contains("removed by") && f[0].timestamp.is_empty(), "{:?}", f[0]);
    assert_eq!(f[0].value, r"C:\Program Files\Vendor\updater.exe /new", "what the cell holds");
}

/// Under a location, only what runs something is said: a task keeps its
/// security descriptor beside what it runs.
#[test]
fn a_removed_value_of_a_location_that_runs_nothing_is_no_row() {
    let d = TempDir::new("del_owner_sddl");
    let task = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{BC1748A3-8F8B-4112-A364-4E12DADD9813}";
    let mut b = HiveBuilder::software();
    b.sz(task, "Path", r"\Vendor\Task").sz(task, "SecurityDescriptor", "D:(A;;FA;;;SY)(A;;FRFX;;;LS)(A;;FA;;;BA)");
    let mut bytes = b.build();
    remove_last_value(&mut bytes, "{BC1748A3-8F8B-4112-A364-4E12DADD9813}", "SecurityDescriptor", REMOVED);
    assert!(findings_of_bytes(&d, "SOFTWARE", &bytes).is_empty());
}
