//! The places left after the second pass over the catalogue: the providers of
//! Winsock, the codecs and media drivers of `Drivers32`, font drivers, the
//! DLLs that give performance counters, the Oracle libraries MSDTC loads and
//! the handlers of Disk Cleanup.
//!
//! Every one of them is full on a stock Windows, of files that are Windows'
//! own. What is said is what is not that: a library outside the Windows
//! folder, or a name Windows does not put there.

use nt_hive2::{KeyNode, RegistryValue, SubPath};

use super::diag;
use super::extra::{resolve_clsid, with_dll};
use super::techniques::{
    find_default_value, find_value, fmt_ts, persist, string_value, visit_control_set, visit_roots, HiveSet, Persistence, TechniqueId, CODEC_ROOTS, DISK_CLEANUP_ROOTS, FONT_DRIVER_ROOTS,
    MSDTC_ROOTS,
};
use crate::errors::FaramirError;

fn text(key: &KeyNode, name: &str) -> Option<String> {
    find_value(key, name).and_then(string_value).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// The file name a path ends in, lower case.
fn file_name(path: &str) -> String {
    path.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("").to_lowercase()
}

/// Whether `path` is a file of Windows' own folder: a bare name (looked for in
/// System32) or a path under `%SystemRoot%`. Says where the file is, not what
/// it is: a file put there by someone is told from Windows' by the hunt and
/// by the disk, not by this.
pub fn in_windows_folder(path: &str) -> bool {
    let p = path.trim().trim_matches('"').replace('/', "\\").to_lowercase();
    if p.is_empty() {
        return false;
    }
    if !p.contains('\\') {
        return !p.contains("..");
    }
    if p.contains("\\..\\") {
        return false;
    }
    ["%systemroot%\\", "%windir%\\", "\\systemroot\\", "c:\\windows\\", "system32\\", "@%systemroot%\\"].iter().any(|w| p.starts_with(w))
}

// ─── 1. Winsock providers ────────────────────────────────────────────────────

/// The library the transport providers of Windows are in.
const STANDARD_TRANSPORT_PROVIDER: &str = "mswsock.dll";
/// The libraries the namespace providers of Windows are in.
pub const STANDARD_NAMESPACE_PROVIDERS: &[&str] = &["mswsock.dll", "napinsp.dll", "pnrpnsp.dll", "nlaapi.dll", "winrnr.dll", "wshbth.dll", "nlansp_c.dll"];

/// The path a packed catalogue item starts with: bytes up to the first NUL.
pub fn packed_item_path(data: &[u8]) -> Option<String> {
    let end = data.iter().position(|b| *b == 0).unwrap_or(data.len()).min(260);
    let path = &data[..end];
    if path.len() < 3 || !path.iter().all(|b| (0x20..0x7f).contains(b)) {
        return None;
    }
    Some(String::from_utf8_lossy(path).trim().to_string())
}

fn stock_provider(path: &str, names: &[&str]) -> bool {
    in_windows_folder(path) && names.contains(&file_name(path).as_str())
}

/// A provider of Winsock is a DLL loaded into every process that opens a
/// socket. Transport providers (layered service providers) are in
/// `Protocol_Catalog9`, each with the path at the start of its packed item;
/// namespace providers in `NameSpace_Catalog5`, each with `LibraryPath`.
pub fn get_winsock_providers(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Winsock providers.");
    let technique = TechniqueId::WinsockProviders.label();
    visit_control_set(set, r"Services\WinSock2\Parameters", technique, |info, key, hive, cs| {
        let mut out = Vec::new();
        let base = format!(r"SYSTEM\ControlSet{cs:03}\Services\WinSock2\Parameters");
        for (catalog, namespace) in [("Protocol_Catalog9", false), ("NameSpace_Catalog5", true)] {
            for entries in ["Catalog_Entries", "Catalog_Entries64"] {
                let Ok(Some(e_rc)) = key.subpath(format!(r"{catalog}\{entries}").as_str(), hive) else { continue };
                let e = e_rc.borrow();
                let Ok(items) = e.subkeys(hive) else { continue };
                for i_rc in items.iter() {
                    let i = i_rc.borrow();
                    let where_ = format!(r"{base}\{catalog}\{entries}\{}", i.name());
                    let path = if namespace {
                        match text(&i, "LibraryPath") {
                            Some(p) => p,
                            None => continue,
                        }
                    } else {
                        let Some(v) = find_value(&i, "PackedCatalogItem") else { continue };
                        let packed = match v.value() {
                            RegistryValue::RegBinary(b) => packed_item_path(b),
                            _ => None,
                        };
                        match packed {
                            Some(p) => p,
                            None => {
                                diag::record(FaramirError::WinsockCatalogItem(format!("{} in {}", where_, info.path.display())));
                                continue;
                            }
                        }
                    };
                    let stock = if namespace { stock_provider(&path, STANDARD_NAMESPACE_PROVIDERS) } else { stock_provider(&path, &[STANDARD_TRANSPORT_PROVIDER]) };
                    if stock {
                        continue;
                    }
                    let name = text(&i, "DisplayString").or_else(|| text(&i, "ProtocolName")).unwrap_or_default();
                    out!("\t{} -> {path}", i.name());
                    let value = if name.is_empty() || name.starts_with('@') { path } else { format!("{path} ({name})") };
                    out.push(persist(fmt_ts(i.timestamp()), technique, where_, value, "System"));
                }
            }
        }
        out
    })
}

// ─── 2. Codecs and media drivers ────────────────────────────────────────────

/// What `Drivers32` holds on a stock Windows.
pub const STANDARD_MEDIA_DRIVERS: &[&str] = &[
    "msacm32.drv", "wdmaud.drv", "midimap.dll", "mmdrv.dll", "imaadp32.acm", "msadp32.acm", "msg711.acm", "msgsm32.acm", "l3codeca.acm", "l3codecp.acm", "msyuv.dll", "iyuv_32.dll", "msrle32.dll",
    "msvidc32.dll", "tsbyuv.dll", "iccvid.dll", "msacm32.dll", "sysaudio.sys", "msaud32.acm", "sl_anet.acm", "tssoft32.acm", "ir32_32.dll", "ir41_32.ax", "ir50_32.dll",
];

/// `Drivers32`: the codec or driver each name (`wave`, `msacm.xxx`, `vidc.xxxx`)
/// is given by, loaded into every program that plays or records.
pub fn get_codec_drivers(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting codecs and media drivers.");
    let technique = TechniqueId::CodecDrivers.label();
    visit_roots(set, CODEC_ROOTS, technique, |root, _info, key, _hive| {
        let ts = fmt_ts(key.timestamp());
        let mut out = Vec::new();
        for v in key.values() {
            let Some(dll) = string_value(v).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else { continue };
            if in_windows_folder(&dll) && STANDARD_MEDIA_DRIVERS.contains(&file_name(&dll).as_str()) {
                continue;
            }
            out!("\t{} = {dll}", v.name());
            out.push(persist(ts.clone(), technique, format!(r"{}\{}", root.path, v.name()), dll, root.access));
        }
        out
    })
}

// ─── 3. Font drivers ────────────────────────────────────────────────────────

/// `Font Drivers`: a driver loaded into the kernel's window system. Windows
/// has one, the Adobe Type Manager driver, and not in every version.
pub fn get_font_drivers(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting font drivers.");
    let technique = TechniqueId::FontDrivers.label();
    visit_roots(set, FONT_DRIVER_ROOTS, technique, |root, _info, key, _hive| {
        let ts = fmt_ts(key.timestamp());
        let mut out = Vec::new();
        for v in key.values() {
            let Some(dll) = string_value(v).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else { continue };
            if dll.eq_ignore_ascii_case("atmfd.dll") {
                continue;
            }
            out!("\t{} = {dll}", v.name());
            out.push(persist(ts.clone(), technique, format!(r"{}\{}", root.path, v.name()), dll, root.access));
        }
        out
    })
}

// ─── 4. Performance counter DLLs ────────────────────────────────────────────

/// `Services\<name>\Performance\Library`: a DLL loaded by whatever reads
/// performance counters (Performance Monitor, WMI, as SYSTEM). The ones of
/// Windows are files of its own folder.
pub fn get_performance_counter_dlls(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting performance counter DLLs.");
    let technique = TechniqueId::PerformanceCounterDlls.label();
    visit_control_set(set, "Services", technique, |_info, services, hive, cs| {
        let mut out = Vec::new();
        let Ok(subs) = services.subkeys(hive) else { return out };
        for s_rc in subs.iter() {
            let s = s_rc.borrow();
            if s.subkey_count() == 0 {
                continue;
            }
            let Ok(Some(p_rc)) = s.subpath("Performance", hive) else { continue };
            let p = p_rc.borrow();
            let Some(library) = text(&p, "Library") else { continue };
            if in_windows_folder(&library) {
                continue;
            }
            let open = text(&p, "Open").unwrap_or_default();
            out!("\t{} -> {library}", s.name());
            let value = if open.is_empty() { library } else { format!("{library} ({open})") };
            out.push(persist(fmt_ts(p.timestamp()), technique, format!(r"SYSTEM\ControlSet{cs:03}\Services\{}\Performance\Library", s.name()), value, "System"));
        }
        out
    })
}

// ─── 5. The Oracle libraries of MSDTC ───────────────────────────────────────

/// The names MSDTC is given by Windows: libraries that are not there unless
/// an Oracle client is, loaded from the search path when the service starts.
const MSDTC_DEFAULTS: &[(&str, &str)] = &[("OracleOciLib", "oci.dll"), ("OracleSqlLib", "SQLLib80.dll"), ("OracleXaLib", "xa80.dll")];

/// `MSDTC\MTxOCI`: the libraries the Distributed Transaction Coordinator
/// loads when it starts. A name other than the one Windows puts, or a folder
/// to take it from, is somebody's doing. (The other way in, a file called
/// `oci.dll` left on the search path, is on the disk and not here.)
pub fn get_msdtc_libraries(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Checking the libraries of MSDTC.");
    let technique = TechniqueId::MsdtcLibraries.label();
    visit_roots(set, MSDTC_ROOTS, technique, |root, _info, key, _hive| {
        let ts = fmt_ts(key.timestamp());
        let mut out = Vec::new();
        for v in key.values() {
            let name = v.name().to_string();
            let Some(value) = string_value(v).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else { continue };
            let default = MSDTC_DEFAULTS.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)).map(|(_, d)| *d);
            let said = match default {
                Some(d) => !value.eq_ignore_ascii_case(d),
                // `OracleOciLibPath` and its like: where to take the library from
                None => name.to_lowercase().ends_with("libpath"),
            };
            if !said {
                continue;
            }
            out!("\t{name} = {value}");
            out.push(persist(ts.clone(), technique, format!(r"{}\{name}", root.path), value, root.access));
        }
        out
    })
}

// ─── 6. Disk Cleanup handlers ───────────────────────────────────────────────

/// `Explorer\VolumeCaches\<name>`: a handler (a COM class) Disk Cleanup loads,
/// and the commands (`PreCleanupString`, `CleanupString`) it runs for it. A
/// handler whose DLL is not Windows' own is said, and every command.
pub fn get_disk_cleanup_handlers(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Disk Cleanup handlers.");
    let technique = TechniqueId::DiskCleanupHandlers.label();
    visit_roots(set, DISK_CLEANUP_ROOTS, technique, |root, info, key, hive| {
        let mut out = Vec::new();
        let Ok(subs) = key.subkeys(hive) else { return out };
        for s_rc in subs.iter() {
            let s = s_rc.borrow();
            let ts = fmt_ts(s.timestamp());
            for command in ["PreCleanupString", "CleanupString"] {
                if let Some(c) = text(&s, command) {
                    out!("\t{} {command} = {c}", s.name());
                    out.push(persist(ts.clone(), technique, format!(r"{}\{}\{command}", root.path, s.name()), c, root.access));
                }
            }
            let Some(clsid) = find_default_value(&s).and_then(string_value).map(|c| c.trim().to_string()).filter(|c| c.starts_with('{')) else { continue };
            // (a class that is nowhere loads nothing)
            let Some(dll) = resolve_clsid(info, hive, root.root, &clsid) else { continue };
            if in_windows_folder(&dll) {
                continue;
            }
            out!("\t{} -> {dll}", s.name());
            out.push(persist(ts, technique, format!(r"{}\{}", root.path, s.name()), with_dll(&clsid, Some(dll)), root.access));
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_of_the_windows_folder() {
        for p in ["mswsock.dll", r"%SystemRoot%\System32\mswsock.dll", r"C:\Windows\system32\perfdisk.dll", r"%windir%\Microsoft.NET\Framework64\v4.0.30319\netfxperf.dll", r#""C:\WINDOWS\System32\x.dll""#, r"system32\x.dll"] {
            assert!(in_windows_folder(p), "{p}");
        }
        for p in ["", r"C:\ProgramData\x.dll", r"C:\Windows.old\x.dll", r"%SystemRoot%\..\Users\Public\x.dll", r"..\x.dll", r"\\host\share\x.dll", r"D:\Windows\x.dll", r"%TEMP%\x.dll"] {
            assert!(!in_windows_folder(p), "{p}");
        }
    }

    #[test]
    fn the_path_a_packed_item_starts_with() {
        let mut item = br"%SystemRoot%\system32\mswsock.dll".to_vec();
        item.extend([0u8; 300]);
        assert_eq!(packed_item_path(&item).as_deref(), Some(r"%SystemRoot%\system32\mswsock.dll"));
        assert_eq!(packed_item_path(br"C:\x\lsp.dll").as_deref(), Some(r"C:\x\lsp.dll"), "no NUL: all of it");
        assert_eq!(packed_item_path(&[0u8; 64]), None);
        assert_eq!(packed_item_path(&[0xff, 0xfe, 0x41, 0x00]), None);
        assert_eq!(packed_item_path(b""), None);
        assert_eq!(packed_item_path(b"ab\0"), None, "too short to be a path");
    }
}
