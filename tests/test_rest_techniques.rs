//! The places left after the second pass: Winsock providers, codecs and media
//! drivers, font drivers, performance counter DLLs, the Oracle libraries of
//! MSDTC and Disk Cleanup handlers.

mod common;

use common::*;
use faramir::errors::{FaramirError, Severity};
use faramir::windows::diag;
use faramir::windows::techniques::*;
use std::path::PathBuf;

const REST: [TechniqueId; 6] =
    [TechniqueId::WinsockProviders, TechniqueId::CodecDrivers, TechniqueId::FontDrivers, TechniqueId::PerformanceCounterDlls, TechniqueId::MsdtcLibraries, TechniqueId::DiskCleanupHandlers];

fn set_with(dir: &TempDir, hives: &[(&str, &HiveBuilder)]) -> HiveSet {
    let paths: Vec<PathBuf> = hives.iter().map(|(name, b)| b.write(&dir.join(name))).collect();
    HiveSet::from_paths(&paths, &dir.path)
}

fn run(id: TechniqueId, set: &mut HiveSet) -> Vec<Persistence> {
    diag::clear();
    let p = run_technique(id, set, None);
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    p
}

fn values(p: &[Persistence]) -> Vec<String> {
    let mut v: Vec<String> = p.iter().map(|x| x.value.clone()).collect();
    v.sort();
    v
}

fn system() -> HiveBuilder {
    let mut b = HiveBuilder::system();
    b.dword("Select", "Current", 1);
    b
}

fn packed(path: &str) -> Vec<u8> {
    let mut v = path.as_bytes().to_vec();
    v.resize(0x178, 0);
    v
}

const WS: &str = r"ControlSet001\Services\WinSock2\Parameters";

// ─── Winsock ─────────────────────────────────────────────────────────────────

#[test]
fn a_transport_provider_that_is_not_windows_own() {
    let d = TempDir::new("r_lsp");
    let mut sys = system();
    sys.binary(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries\000000000001"), "PackedCatalogItem", &packed(r"%SystemRoot%\system32\mswsock.dll"))
        .binary(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries\000000000002"), "PackedCatalogItem", &packed(r"C:\ProgramData\lsp\filter.dll"))
        .sz(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries\000000000002"), "ProtocolName", "Filter over TCP")
        .binary(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries64\000000000001"), "PackedCatalogItem", &packed(r"C:\Windows\System32\mswsock.dll"))
        // the name of Windows' provider in a folder that is not Windows'
        .binary(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries64\000000000002"), "PackedCatalogItem", &packed(r"C:\Users\Public\mswsock.dll"));
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::WinsockProviders, &mut set);
    assert_eq!(values(&p), vec![r"C:\ProgramData\lsp\filter.dll (Filter over TCP)", r"C:\Users\Public\mswsock.dll"]);
    assert!(p.iter().all(|x| x.technique == "Winsock Provider DLL" && x.access_gained == "System"));
    assert!(p.iter().any(|x| x.path == r"SYSTEM\ControlSet001\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries\000000000002"));
}

#[test]
fn a_namespace_provider_that_is_not_windows_own() {
    let d = TempDir::new("r_nsp");
    let mut sys = system();
    for (i, dll) in ["napinsp.dll", "pnrpnsp.dll", "NLAapi.dll", "mswsock.dll", "winrnr.dll", "wshbth.dll"].iter().enumerate() {
        sys.sz(&format!(r"{WS}\NameSpace_Catalog5\Catalog_Entries\00000000000{i}"), "LibraryPath", &format!(r"%SystemRoot%\system32\{dll}"));
    }
    sys.sz(&format!(r"{WS}\NameSpace_Catalog5\Catalog_Entries\000000000009"), "LibraryPath", r"C:\Program Files\Bonjour\mdnsNSP.dll")
        .sz(&format!(r"{WS}\NameSpace_Catalog5\Catalog_Entries\000000000009"), "DisplayString", "mdnsNSP")
        .sz(&format!(r"{WS}\NameSpace_Catalog5\Catalog_Entries64\000000000001"), "LibraryPath", r"%SystemRoot%\Temp\ns.dll")
        .sz(&format!(r"{WS}\NameSpace_Catalog5\Catalog_Entries64\000000000001"), "DisplayString", r"@%SystemRoot%\system32\x.dll,-1");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::WinsockProviders, &mut set);
    // (a file of the Windows folder that is not one of its providers is said too)
    assert_eq!(values(&p), vec![r"%SystemRoot%\Temp\ns.dll", r"C:\Program Files\Bonjour\mdnsNSP.dll (mdnsNSP)"]);
}

#[test]
fn a_packed_item_without_a_path_is_said_and_the_rest_read() {
    let d = TempDir::new("r_lsp_bad");
    let mut sys = system();
    sys.binary(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries\000000000001"), "PackedCatalogItem", &[0u8; 64])
        .dword(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries\000000000002"), "PackedCatalogItem", 7)
        .binary(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries\000000000003"), "PackedCatalogItem", &packed(r"D:\x\l.dll"))
        // an entry with no item at all is not one
        .sz(&format!(r"{WS}\Protocol_Catalog9\Catalog_Entries\000000000004"), "Other", "x");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::WinsockProviders, &mut set);
    assert_eq!(values(&p), vec![r"D:\x\l.dll"]);
    assert_eq!(diag::count("ERR_WIN_WINSOCK_ITEM"), 2, "{:?}", diag::snapshot());
    let e = FaramirError::WinsockCatalogItem("x".into());
    assert_eq!((e.code(), e.error_number(), e.severity()), ("ERR_WIN_WINSOCK_ITEM", 3053, Severity::Warning));
}

#[test]
fn a_system_without_winsock_keys_gives_nothing() {
    let d = TempDir::new("r_none");
    let sys = system();
    let sw = HiveBuilder::software();
    let mut set = set_with(&d, &[("SYSTEM", &sys), ("SOFTWARE", &sw)]);
    for id in REST {
        assert!(run(id, &mut set).is_empty(), "{id:?}");
    }
}

// ─── Drivers32, font drivers ─────────────────────────────────────────────────

#[test]
fn a_codec_a_stock_windows_does_not_have() {
    let d = TempDir::new("r_codec");
    let mut sw = HiveBuilder::software();
    let k = r"Microsoft\Windows NT\CurrentVersion\Drivers32";
    sw.sz(k, "wavemapper", "msacm32.drv")
        .sz(k, "wave", "wdmaud.drv")
        .sz(k, "msacm.imaadpcm", "imaadp32.acm")
        .sz(k, "vidc.cvid", "iccvid.dll")
        .sz(k, "msacm.evil", r"C:\Users\Public\codec.acm")
        .sz(k, "vidc.xxxx", "newcodec.dll")
        // Windows' name, from a folder that is not Windows'
        .sz(k, "midimapper", r"C:\ProgramData\midimap.dll")
        .dword(k, "count", 3)
        .sz(r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32", "wave1", r"D:\w.drv")
        .sz(r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32", "wave", "wdmaud.drv");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::CodecDrivers, &mut set);
    assert_eq!(values(&p), vec![r"C:\ProgramData\midimap.dll", r"C:\Users\Public\codec.acm", r"D:\w.drv", "newcodec.dll"]);
    assert!(p.iter().any(|x| x.path == r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32\wave1"));
}

#[test]
fn a_font_driver_other_than_the_one_windows_has() {
    let d = TempDir::new("r_font");
    let mut sw = HiveBuilder::software();
    let k = r"Microsoft\Windows NT\CurrentVersion\Font Drivers";
    sw.sz(k, "Adobe Type Manager", "atmfd.dll").sz(k, "Other", r"C:\Windows\Temp\f.dll").sz(k, "Empty", "");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::FontDrivers, &mut set);
    assert_eq!(values(&p), vec![r"C:\Windows\Temp\f.dll"]);
    assert_eq!(p[0].path, format!(r"{k}\Other"));
}

// ─── performance counters ────────────────────────────────────────────────────

#[test]
fn a_performance_library_outside_the_windows_folder() {
    let d = TempDir::new("r_perf");
    let mut sys = system();
    let s = r"ControlSet001\Services";
    sys.sz(&format!(r"{s}\PerfDisk\Performance"), "Library", r"%SystemRoot%\System32\perfdisk.dll")
        .sz(&format!(r"{s}\PerfDisk\Performance"), "Open", "OpenDiskObject")
        .sz(&format!(r"{s}\Tcpip\Performance"), "Library", "perfctrs.dll")
        .sz(&format!(r"{s}\.NETFramework\Performance"), "Library", r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\netfxperf.dll")
        .sz(&format!(r"{s}\Updater\Performance"), "Library", r"C:\ProgramData\upd\perf.dll")
        .sz(&format!(r"{s}\Updater\Performance"), "Open", "OpenPerf")
        .sz(&format!(r"{s}\Other\Performance"), "Library", r"%SystemRoot%\..\Users\Public\p.dll")
        // a service with a Performance key and no library, and one with no such key
        .sz(&format!(r"{s}\NoLib\Performance"), "Open", "x")
        .sz(&format!(r"{s}\Plain"), "ImagePath", r"C:\x.exe");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::PerformanceCounterDlls, &mut set);
    assert_eq!(values(&p), vec![r"%SystemRoot%\..\Users\Public\p.dll", r"C:\ProgramData\upd\perf.dll (OpenPerf)"]);
    assert!(p.iter().any(|x| x.path == r"SYSTEM\ControlSet001\Services\Updater\Performance\Library"));
}

#[test]
fn the_control_set_in_use_is_the_one_read() {
    let d = TempDir::new("r_cs");
    let mut sys = HiveBuilder::system();
    sys.dword("Select", "Current", 2)
        .sz(r"ControlSet001\Services\Old\Performance", "Library", r"C:\old.dll")
        .sz(r"ControlSet002\Services\New\Performance", "Library", r"C:\new.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::PerformanceCounterDlls, &mut set);
    assert_eq!(values(&p), vec![r"C:\new.dll"]);
    assert!(p[0].path.starts_with(r"SYSTEM\ControlSet002\"));
}

// ─── MSDTC ───────────────────────────────────────────────────────────────────

#[test]
fn the_names_windows_gives_msdtc_are_nothing() {
    let d = TempDir::new("r_dtc0");
    let mut sw = HiveBuilder::software();
    let k = r"Microsoft\MSDTC\MTxOCI";
    sw.sz(k, "OracleOciLib", "oci.dll").sz(k, "OracleSqlLib", "SQLLib80.dll").sz(k, "OracleXaLib", "xa80.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    assert!(run(TechniqueId::MsdtcLibraries, &mut set).is_empty());
}

#[test]
fn a_library_of_msdtc_that_was_changed() {
    let d = TempDir::new("r_dtc1");
    let mut sw = HiveBuilder::software();
    let k = r"Microsoft\MSDTC\MTxOCI";
    sw.sz(k, "OracleOciLib", r"C:\Users\Public\oci.dll").sz(k, "OracleSqlLib", "sqllib80.DLL").sz(k, "OracleXaLib", "other.dll").sz(k, "OracleOciLibPath", r"C:\ProgramData\o").sz(k, "Unrelated", "x");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::MsdtcLibraries, &mut set);
    assert_eq!(values(&p), vec![r"C:\ProgramData\o", r"C:\Users\Public\oci.dll", "other.dll"]);
    assert!(p.iter().any(|x| x.path == format!(r"{k}\OracleOciLibPath")));
}

// ─── Disk Cleanup ────────────────────────────────────────────────────────────

#[test]
fn a_cleanup_handler_whose_dll_is_not_windows_own_and_the_commands() {
    let d = TempDir::new("r_clean");
    let mut sw = HiveBuilder::software();
    let k = r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches";
    let stock = "{C0E13E61-0CC6-11d1-BBB6-0060978B2AE6}";
    let evil = "{11111111-AAAA-BBBB-CCCC-222222222222}";
    let nowhere = "{33333333-AAAA-BBBB-CCCC-444444444444}";
    sw.sz(&format!(r"{k}\Temporary Files"), "", stock)
        .sz(&format!(r"Classes\CLSID\{stock}\InprocServer32"), "", r"%SystemRoot%\System32\DATACLEN.DLL")
        .sz(&format!(r"{k}\Cache Cleaner"), "", evil)
        .sz(&format!(r"Classes\CLSID\{evil}\InprocServer32"), "", r"C:\ProgramData\cc\clean.dll")
        // a class registered nowhere loads nothing
        .sz(&format!(r"{k}\Ghost"), "", nowhere)
        // the commands are said whoever the handler is
        .sz(&format!(r"{k}\Updates"), "", stock)
        .sz(&format!(r"{k}\Updates"), "PreCleanupString", r"C:\Users\Public\pre.cmd")
        .sz(&format!(r"{k}\Updates"), "CleanupString", r"cmd /c del C:\x")
        .dword(&format!(r"{k}\NoClass"), "Priority", 100);
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::DiskCleanupHandlers, &mut set);
    assert_eq!(values(&p), vec![r"C:\Users\Public\pre.cmd".to_string(), r"cmd /c del C:\x".to_string(), format!(r"{evil} -> C:\ProgramData\cc\clean.dll")]);
    assert!(p.iter().any(|x| x.path == format!(r"{k}\Updates\PreCleanupString")));
    assert!(p.iter().any(|x| x.path == format!(r"{k}\Cache Cleaner")));
}

// ─── values of the wrong type, the catalogue, the command line ───────────────

#[test]
fn values_of_the_wrong_type_are_not_taken_as_text() {
    let d = TempDir::new("r_type");
    let mut sw = HiveBuilder::software();
    sw.binary(r"Microsoft\Windows NT\CurrentVersion\Drivers32", "wave", &[1, 2, 3, 4, 5, 6, 7, 8])
        .binary(r"Microsoft\Windows NT\CurrentVersion\Font Drivers", "x", &[0xff; 12])
        .binary(r"Microsoft\MSDTC\MTxOCI", "OracleOciLib", &[9; 20])
        .binary(r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\X", "", &[7; 16])
        .binary(r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\X", "CleanupString", &[7; 16]);
    let mut sys = system();
    sys.binary(r"ControlSet001\Services\S\Performance", "Library", &[1; 32]).binary(&format!(r"{WS}\NameSpace_Catalog5\Catalog_Entries\1"), "LibraryPath", &[2; 32]);
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("SYSTEM", &sys)]);
    for id in REST {
        assert!(run(id, &mut set).is_empty(), "{id:?}");
    }
}

#[test]
fn each_has_a_label_of_its_own_an_action_and_its_help() {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&o.stdout);
    for a in ["get-winsock-providers", "get-codec-drivers", "get-font-drivers", "get-performance-counter-dlls", "get-msdtc-libraries", "get-disk-cleanup-handlers"] {
        let line = help.lines().find(|l| l.contains(a)).unwrap_or_else(|| panic!("{a} missing from --help"));
        assert!(line.len() > a.len() + 30, "{a} has no explanation: {line}");
    }
    let labels: std::collections::HashSet<&str> = REST.iter().map(|t| t.label()).collect();
    assert_eq!(labels.len(), REST.len());
    for id in REST {
        assert!(TechniqueId::ALL.contains(&id) && id.is_registry_based(), "{id:?}");
    }
}

#[test]
fn an_action_reads_only_its_technique() {
    let d = TempDir::new("r_cli");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Font Drivers", "Other", r"C:\f.dll").sz(r"Microsoft\Windows\CurrentVersion\Run", "r", "r.exe");
    sw.write(&d.join("SOFTWARE"));
    let out = d.join("o.csv");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir"))
        .args(["get-font-drivers", "-d", &d.path.to_string_lossy(), "--csv-output", "true", "-o", &out.to_string_lossy(), "--no-hunt"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let csv = std::fs::read_to_string(&out).unwrap();
    assert!(csv.contains("windows:persistence:font_driver") && csv.contains(r"C:\f.dll"), "{csv}");
    assert!(!csv.contains("r.exe"), "only the technique asked for");
}

#[test]
fn a_deleted_key_of_these_places_is_given_its_technique() {
    use faramir::windows::deleted::classify_deleted_path;
    use faramir::windows::hives::HiveKind;
    let c = |p: &str, k: HiveKind| classify_deleted_path(p, k).map(|(id, _)| id);
    assert_eq!(c(r"ControlSet001\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries\000000000007", HiveKind::System), Some(TechniqueId::WinsockProviders));
    assert_eq!(c(r"ControlSet001\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64\000000000002", HiveKind::System), Some(TechniqueId::WinsockProviders));
    assert_eq!(c(r"ControlSet001\Services\WinSock2\Parameters", HiveKind::System), Some(TechniqueId::AutodialDll));
    assert_eq!(c(r"Microsoft\Windows NT\CurrentVersion\Drivers32", HiveKind::Software), Some(TechniqueId::CodecDrivers));
    assert_eq!(c(r"Microsoft\Windows NT\CurrentVersion\Font Drivers", HiveKind::Software), Some(TechniqueId::FontDrivers));
    assert_eq!(c(r"Microsoft\MSDTC\MTxOCI", HiveKind::Software), Some(TechniqueId::MsdtcLibraries));
    assert_eq!(c(r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\Evil", HiveKind::Software), Some(TechniqueId::DiskCleanupHandlers));
}

#[test]
fn run_all_runs_them_with_the_rest() {
    let d = TempDir::new("r_all");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Font Drivers", "Other", r"C:\f.dll").sz(r"Microsoft\MSDTC\MTxOCI", "OracleOciLib", r"C:\o.dll");
    let mut sys = system();
    sys.sz(r"ControlSet001\Services\U\Performance", "Library", r"C:\p.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("SYSTEM", &sys)]);
    diag::clear();
    let p = run_all(&mut set, &d.path);
    for t in ["Font Driver", "MSDTC Oracle Library", "Performance Counter DLL"] {
        assert!(p.iter().any(|x| x.technique == t), "{t}");
    }
    assert!(!diag::has("ERR_WIN_TECH_PANIC"));
}
