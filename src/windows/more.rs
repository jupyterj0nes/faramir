//! Techniques added after going through the catalogue again against MITRE
//! ATT&CK's persistence tactic, Autoruns and PersistenceSniper: application
//! shim databases, print processors, the telemetry controller, the Winlogon
//! values other than Shell and Userinit, the DLLs a domain controller or a
//! DNS server loads as plugins, the Winsock autodial DLL, AMSI providers,
//! the Office test key, Outlook's home pages and start-up macro, the boot
//! verification program and the extension of the service control manager,
//! the .NET managed debugger and the accessibility tools.
//!
//! Each one reads what is there and filters only the value Windows itself
//! puts there when there is exactly one such value; what a stock system has
//! in several forms is left to the hunt (`hunt::known_good`).

use nt_hive2::{KeyNode, SubPath};

use super::extra::{resolve_clsid, with_dll};
use super::hives::HiveFile;
use super::techniques::{
    dword_value, find_default_value, find_value, fmt_ts, multi_string_value, persist, string_value, visit_control_set, visit_roots, HiveSet, Persistence, TechniqueId,
    ACCESSIBILITY_ROOTS, AMSI_ROOTS, APP_SHIM_ROOTS, DOTNET_DEBUGGER_ROOTS, OFFICE_ROOTS, OFFICE_TEST_ROOTS, TELEMETRY_ROOTS, WINLOGON_ROOTS,
};

/// A string value of a key, trimmed, when it says something.
fn text(key: &KeyNode, name: &str) -> Option<String> {
    find_value(key, name).and_then(string_value).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// The file name a path ends in, lower case: `%SystemRoot%\System32\x.dll` is `x.dll`.
fn file_name(path: &str) -> String {
    path.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("").to_lowercase()
}

// ─── 1. Application shim databases (T1546.011) ──────────────────────────────

/// `InstalledSDB\{guid}`: a shim database installed on the system, with the
/// file it is. `Custom\<program>`: the programs a database is applied to.
pub fn get_application_shims(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting application shim databases.");
    let technique = TechniqueId::ApplicationShims.label();
    visit_roots(set, APP_SHIM_ROOTS, technique, |root, _info, key, hive| {
        let mut out = Vec::new();
        let Ok(subs) = key.subkeys(hive) else { return out };
        let installed = root.path.to_ascii_lowercase().ends_with("installedsdb");
        for s_rc in subs.iter() {
            let s = s_rc.borrow();
            if installed {
                let file = text(&s, "DatabasePath").unwrap_or_default();
                let what = text(&s, "DatabaseDescription").unwrap_or_default();
                if file.is_empty() && what.is_empty() {
                    continue;
                }
                let value = match (what.is_empty(), file.is_empty()) {
                    (false, false) => format!("{what} -> {file}"),
                    (true, _) => file,
                    (_, true) => what,
                };
                out!("\t{} {value}", s.name());
                out.push(persist(fmt_ts(s.timestamp()), technique, format!(r"{}\{}", root.path, s.name()), value, root.access));
            } else {
                // Custom\<program>: one value per database applied to it, named `{guid}.sdb`
                for v in s.values().iter().filter(|v| v.name().to_ascii_lowercase().ends_with(".sdb")) {
                    out!("\t{} shimmed by {}", s.name(), v.name());
                    out.push(persist(fmt_ts(s.timestamp()), technique, format!(r"{}\{}\{}", root.path, s.name(), v.name()), format!("{} [shimmed by {}]", s.name(), v.name()), root.access));
                }
            }
        }
        out
    })
}

// ─── 2. Print processors (T1547.012) ────────────────────────────────────────

/// The print processor every Windows has.
pub const STANDARD_PRINT_PROCESSOR_DLLS: &[&str] = &["winprint.dll"];

pub fn get_print_processors(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting print processors.");
    let technique = TechniqueId::PrintProcessors.label();
    visit_control_set(set, r"Control\Print\Environments", technique, |_info, envs, hive, cs| {
        let mut out = Vec::new();
        let Ok(env_keys) = envs.subkeys(hive) else { return out };
        for env_rc in env_keys.iter() {
            let env = env_rc.borrow();
            let Ok(Some(pp_rc)) = env.subpath("Print Processors", hive) else { continue };
            let pp = pp_rc.borrow();
            let Ok(procs) = pp.subkeys(hive) else { continue };
            for p_rc in procs.iter() {
                let p = p_rc.borrow();
                let Some(driver) = text(&p, "Driver") else { continue };
                if STANDARD_PRINT_PROCESSOR_DLLS.iter().any(|d| driver.eq_ignore_ascii_case(d)) {
                    continue;
                }
                out!("\t{} / {} -> {driver}", env.name(), p.name());
                out.push(persist(fmt_ts(p.timestamp()), technique, format!(r"SYSTEM\ControlSet{cs:03}\Control\Print\Environments\{}\Print Processors\{}", env.name(), p.name()), driver, "System"));
            }
        }
        out
    })
}

// ─── 3. Telemetry controller ────────────────────────────────────────────────

/// What the Compatibility Appraiser task runs for each entry of
/// `AppCompatFlags\TelemetryController`: a command of anyone's choosing, as SYSTEM.
pub fn get_telemetry_controller(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting telemetry controller commands.");
    let technique = TechniqueId::TelemetryController.label();
    visit_roots(set, TELEMETRY_ROOTS, technique, |root, _info, key, hive| {
        let mut out = Vec::new();
        let Ok(subs) = key.subkeys(hive) else { return out };
        for s_rc in subs.iter() {
            let s = s_rc.borrow();
            let Some(cmd) = text(&s, "Command") else { continue };
            out!("\t{} -> {cmd}", s.name());
            out.push(persist(fmt_ts(s.timestamp()), technique, format!(r"{}\{}\Command", root.path, s.name()), cmd, root.access));
        }
        out
    })
}

// ─── 4. Winlogon: the values other than Shell, Userinit and MPNotify ────────

/// What `VMApplet` is on every Windows.
fn is_default_vmapplet(v: &str) -> bool {
    let l = v.trim().trim_matches('"').to_lowercase();
    l == "systempropertiesperformance.exe /pagefile" || l.ends_with(r"\system32\systempropertiesperformance.exe /pagefile")
}

const WINLOGON_EXTRA_VALUES: &[&str] = &["Taskman", "VMApplet", "AppSetup", "GinaDLL", "System", "UIHost"];

pub fn get_winlogon_extras(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Winlogon Taskman, VMApplet, AppSetup, GinaDLL, System and UIHost.");
    let technique = TechniqueId::WinlogonExtras.label();
    visit_roots(set, WINLOGON_ROOTS, technique, |root, _info, key, _hive| {
        let mut out = Vec::new();
        for name in WINLOGON_EXTRA_VALUES {
            let Some(v) = text(key, name) else { continue };
            if name.eq_ignore_ascii_case("VMApplet") && is_default_vmapplet(&v) {
                continue;
            }
            // `System` is empty on every Windows since XP; `UIHost` was logonui.exe
            if name.eq_ignore_ascii_case("UIHost") && file_name(&v) == "logonui.exe" {
                continue;
            }
            out!("\t{name} = {v}");
            out.push(persist(fmt_ts(key.timestamp()), technique, format!(r"{}\{name}", root.path), v, root.access));
        }
        out
    })
}

// ─── 5. DLLs loaded as plugins by a domain controller or a DNS server ───────

/// What `LsaExtensionConfig\LsaSrv\Extensions` lists on a stock Windows.
pub const STANDARD_LSA_EXTENSIONS: &[&str] = &["lsasrv.dll", "negoexts.dll", "efslsaext.dll", "dpapisrv.dll"];

/// `(key under the control set, value, whether it is a list, what it is)`.
const SERVER_PLUGIN_VALUES: &[(&str, &str, bool, &str)] = &[
    (r"Services\NTDS", "DirectoryServiceExtPt", false, "loaded by lsass on a domain controller"),
    (r"Services\NTDS", "LsaDbExtPt", false, "loaded by lsass on a domain controller"),
    (r"Services\DNS\Parameters", "ServerLevelPluginDll", false, "loaded by the DNS service"),
    (r"Control\LsaExtensionConfig\LsaSrv", "Extensions", true, "loaded by lsass"),
];

pub fn get_server_plugin_dlls(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting the plugin DLLs of NTDS, DNS and LSA.");
    let technique = TechniqueId::ServerPluginDlls.label();
    let mut out = Vec::new();
    for (sub, value, list, what) in SERVER_PLUGIN_VALUES {
        out.extend(visit_control_set(set, sub, technique, |_info, key, _hive, cs| {
            let Some(v) = find_value(key, value) else { return Vec::new() };
            let dlls: Vec<String> = if *list { multi_string_value(v) } else { string_value(v).into_iter().collect() };
            dlls.into_iter()
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
                .filter(|d| !(*list && STANDARD_LSA_EXTENSIONS.iter().any(|s| d.eq_ignore_ascii_case(s))))
                .map(|d| {
                    out!("\t{sub}\\{value} = {d}");
                    persist(fmt_ts(key.timestamp()), technique, format!(r"ControlSet{cs:03}\{sub}\{value} [{what}]"), d, "System")
                })
                .collect()
        }));
    }
    out
}

// ─── 6. Winsock autodial DLL ────────────────────────────────────────────────

pub fn get_autodial_dll(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Checking the Winsock autodial DLL.");
    let technique = TechniqueId::AutodialDll.label();
    visit_control_set(set, r"Services\WinSock2\Parameters", technique, |_info, key, _hive, cs| {
        let Some(v) = text(key, "AutodialDLL") else { return Vec::new() };
        // the one Windows has, where Windows has it
        let l = v.to_lowercase().replace('/', "\\");
        if l == "rasadhlp.dll" || l.ends_with(r"\system32\rasadhlp.dll") {
            return Vec::new();
        }
        out!("\tAutodialDLL = {v}");
        vec![persist(fmt_ts(key.timestamp()), technique, format!(r"ControlSet{cs:03}\Services\WinSock2\Parameters\AutodialDLL"), v, "System")]
    })
}

// ─── 7. AMSI providers ──────────────────────────────────────────────────────

/// Windows Defender's provider.
pub const DEFENDER_AMSI_PROVIDER: &str = "{2781761E-28E0-4109-99FE-B9D127C57AFE}";

pub fn get_amsi_providers(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting AMSI providers.");
    let technique = TechniqueId::AmsiProviders.label();
    visit_roots(set, AMSI_ROOTS, technique, |root, info, key, hive| {
        let mut out = Vec::new();
        let Ok(subs) = key.subkeys(hive) else { return out };
        for s_rc in subs.iter() {
            let s = s_rc.borrow();
            let clsid = s.name().trim().to_string();
            if clsid.eq_ignore_ascii_case(DEFENDER_AMSI_PROVIDER) {
                continue;
            }
            let dll = resolve_clsid(info, hive, root.root, &clsid);
            out!("\t{}", with_dll(&clsid, dll.clone()));
            out.push(persist(fmt_ts(s.timestamp()), technique, format!(r"{}\{clsid}", root.path), with_dll(&clsid, dll), root.access));
        }
        out
    })
}

// ─── 8. Office test (T1137.002) ─────────────────────────────────────────────

/// `Office test\Special\Perf`: a DLL every Office program loads when it
/// starts. The key does not exist on a system nobody put it on.
pub fn get_office_test(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Checking the Office test key.");
    let technique = TechniqueId::OfficeTest.label();
    visit_roots(set, OFFICE_TEST_ROOTS, technique, |root, _info, key, _hive| {
        let Some(dll) = find_default_value(key).and_then(string_value).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else { return Vec::new() };
        out!("\t{} = {dll}", root.path);
        vec![persist(fmt_ts(key.timestamp()), technique, format!(r"{}\(Default)", root.path), dll, root.access)]
    })
}

// ─── 9. Outlook: home pages and the start-up macro (T1137.004, T1137) ───────

fn outlook_findings(outlook: &KeyNode, hive: &mut HiveFile, path: &str, access: &str, technique: &str) -> Vec<Persistence> {
    let mut out = Vec::new();
    // WebView\<folder>\URL: the page Outlook shows, and runs, for a folder
    if let Ok(Some(wv_rc)) = outlook.subpath("WebView", hive) {
        let wv = wv_rc.borrow();
        let folders = wv.subkeys(hive);
        if let Ok(folders) = folders {
            for f_rc in folders.iter() {
                let f = f_rc.borrow();
                let Some(url) = text(&f, "URL") else { continue };
                out!("\tOutlook home page of {} = {url}", f.name());
                out.push(persist(fmt_ts(f.timestamp()), technique, format!(r"{path}\WebView\{}\URL", f.name()), url, access));
            }
        }
    }
    if let Ok(Some(t_rc)) = outlook.subpath("Today", hive) {
        let t = t_rc.borrow();
        if let Some(url) = text(&t, "UserDefinedUrl") {
            out!("\tOutlook Today page = {url}");
            out.push(persist(fmt_ts(t.timestamp()), technique, format!(r"{path}\Today\UserDefinedUrl"), url, access));
        }
    }
    // Security\LoadMacroProviderOnBoot = 1: VbaProject.OTM runs when Outlook starts
    if let Ok(Some(s_rc)) = outlook.subpath("Security", hive) {
        let s = s_rc.borrow();
        if find_value(&s, "LoadMacroProviderOnBoot").and_then(dword_value) == Some(1) {
            out!("\tOutlook loads its macros when it starts");
            out.push(persist(fmt_ts(s.timestamp()), technique, format!(r"{path}\Security\LoadMacroProviderOnBoot"), "1 [VbaProject.OTM runs when Outlook starts]".to_string(), access));
        }
    }
    out
}

pub fn get_outlook_persistence(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Outlook home pages and the start-up macro setting.");
    let technique = TechniqueId::OutlookPersistence.label();
    visit_roots(set, OFFICE_ROOTS, technique, |root, _info, office, hive| {
        let mut out = Vec::new();
        let Ok(versions) = office.subkeys(hive) else { return out };
        for v_rc in versions.iter() {
            let v = v_rc.borrow();
            let Ok(Some(o_rc)) = v.subpath("Outlook", hive) else { continue };
            let o = o_rc.borrow();
            out.extend(outlook_findings(&o, hive, &format!(r"{}\{}\Outlook", root.path, v.name()), root.access, technique));
        }
        out
    })
}

// ─── 10. Boot verification program, service control manager extension ───────

pub fn get_boot_verification_program(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Checking the boot verification program and the service control manager extension.");
    let technique = TechniqueId::BootVerificationProgram.label();
    let mut out = visit_control_set(set, r"Control\BootVerificationProgram", technique, |_info, key, _hive, cs| {
        let Some(v) = text(key, "ImagePath") else { return Vec::new() };
        out!("\tBootVerificationProgram = {v}");
        vec![persist(fmt_ts(key.timestamp()), technique, format!(r"ControlSet{cs:03}\Control\BootVerificationProgram\ImagePath"), v, "System")]
    });
    out.extend(visit_control_set(set, "Control", technique, |_info, key, _hive, cs| {
        let Some(v) = text(key, "ServiceControlManagerExtension") else { return Vec::new() };
        // the one Windows has
        if v.to_lowercase().replace('/', "\\").ends_with(r"\system32\scext.dll") {
            return Vec::new();
        }
        out!("\tServiceControlManagerExtension = {v}");
        vec![persist(fmt_ts(key.timestamp()), technique, format!(r"ControlSet{cs:03}\Control\ServiceControlManagerExtension"), v, "System")]
    }));
    out
}

// ─── 11. The .NET managed debugger ──────────────────────────────────────────

pub fn get_dotnet_debugger(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Checking the .NET managed debugger.");
    let technique = TechniqueId::DotNetDebugger.label();
    visit_roots(set, DOTNET_DEBUGGER_ROOTS, technique, |root, _info, key, _hive| {
        let Some(v) = text(key, "DbgManagedDebugger") else { return Vec::new() };
        out!("\tDbgManagedDebugger = {v}");
        vec![persist(fmt_ts(key.timestamp()), technique, format!(r"{}\DbgManagedDebugger", root.path), v, root.access)]
    })
}

// ─── 12. Accessibility tools (T1546.008) ────────────────────────────────────

/// `Accessibility\ATs\<tool>\StartExe`: what the Ease of Access button of the
/// logon screen starts for a tool, as SYSTEM, before anyone has logged on.
pub fn get_accessibility_tools(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting accessibility tools.");
    let technique = TechniqueId::AccessibilityTools.label();
    visit_roots(set, ACCESSIBILITY_ROOTS, technique, |root, _info, key, hive| {
        let mut out = Vec::new();
        let Ok(subs) = key.subkeys(hive) else { return out };
        for s_rc in subs.iter() {
            let s = s_rc.borrow();
            let Some(exe) = text(&s, "StartExe") else { continue };
            // (the entries that are settings and not tools, `animations`, `colorfiltering`,
            // carry a number there)
            if exe.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let params = text(&s, "StartParams").unwrap_or_default();
            let value = if params.is_empty() { exe } else { format!("{exe} {params}") };
            out!("\t{} -> {value}", s.name());
            out.push(persist(fmt_ts(s.timestamp()), technique, format!(r"{}\{}\StartExe", root.path, s.name()), value, root.access));
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_values_windows_puts_there_are_known() {
        assert!(is_default_vmapplet("SystemPropertiesPerformance.exe /pagefile"));
        assert!(is_default_vmapplet(r"C:\Windows\System32\SystemPropertiesPerformance.exe /pagefile"));
        assert!(!is_default_vmapplet(r"C:\Users\Public\SystemPropertiesPerformance.exe /pagefile"));
        assert!(!is_default_vmapplet("SystemPropertiesPerformance.exe /pagefile & calc"));
        assert_eq!(file_name(r#""%SystemRoot%\System32\LogonUI.exe""#), "logonui.exe");
        assert_eq!(file_name("x.dll"), "x.dll");
        assert_eq!(file_name(""), "");
    }
}
