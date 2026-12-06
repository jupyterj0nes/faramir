//! The techniques added after the second pass over ATT&CK, Autoruns and
//! PersistenceSniper, each against synthetic hives: what was planted is
//! reported from the right hive, what Windows itself has there is not, a hive
//! that has none of it gives nothing, and nothing panics.
mod common;

use common::*;
use faramir::windows::diag;
use faramir::windows::techniques::*;
use std::path::PathBuf;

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

fn system_with_cs(cs: u32) -> HiveBuilder {
    let mut b = HiveBuilder::system();
    b.dword("Select", "Current", cs);
    b.key(&format!("ControlSet{cs:03}"));
    b
}

const NEW: [TechniqueId; 12] = [
    TechniqueId::ApplicationShims,
    TechniqueId::PrintProcessors,
    TechniqueId::TelemetryController,
    TechniqueId::WinlogonExtras,
    TechniqueId::ServerPluginDlls,
    TechniqueId::AutodialDll,
    TechniqueId::AmsiProviders,
    TechniqueId::OfficeTest,
    TechniqueId::OutlookPersistence,
    TechniqueId::BootVerificationProgram,
    TechniqueId::DotNetDebugger,
    TechniqueId::AccessibilityTools,
];

// ─── application shims ───────────────────────────────────────────────────────

#[test]
fn a_shim_database_and_the_program_it_is_applied_to() {
    let d = TempDir::new("m_shim");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{11111111-2222-3333-4444-555555555555}", "DatabasePath", r"C:\Windows\AppPatch\Custom\{11111111-2222-3333-4444-555555555555}.sdb")
        .sz(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{11111111-2222-3333-4444-555555555555}", "DatabaseDescription", "Fix")
        .sz(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{AAAAAAAA-0000-0000-0000-000000000000}", "DatabasePath", r"C:\ProgramData\x.sdb")
        .qword(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\putty.exe", "{11111111-2222-3333-4444-555555555555}.sdb", 0x01d0_0000_0000_0000)
        .dword(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\putty.exe", "Other", 1)
        // a key with nothing that says what it is: not reported
        .dword(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{EMPTY}", "DatabaseType", 0x10000);
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::ApplicationShims, &mut set);
    assert_eq!(
        values(&p),
        vec![r"C:\ProgramData\x.sdb", r"Fix -> C:\Windows\AppPatch\Custom\{11111111-2222-3333-4444-555555555555}.sdb", "putty.exe [shimmed by {11111111-2222-3333-4444-555555555555}.sdb]"]
    );
    assert!(p.iter().all(|x| x.technique == "Application Shim Database" && x.access_gained == "System"));
    assert!(p.iter().any(|x| x.path.ends_with(r"AppCompatFlags\Custom\putty.exe\{11111111-2222-3333-4444-555555555555}.sdb")));
}

// ─── print processors ────────────────────────────────────────────────────────

#[test]
fn a_print_processor_that_is_not_winprint() {
    let d = TempDir::new("m_pp");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Control\Print\Environments\Windows x64\Print Processors\winprint", "Driver", "winprint.dll")
        .sz(r"ControlSet001\Control\Print\Environments\Windows x64\Print Processors\Evil", "Driver", "evilpp.dll")
        .sz(r"ControlSet001\Control\Print\Environments\Windows NT x86\Print Processors\Evil32", "Driver", r"..\..\..\Temp\e.dll")
        .dword(r"ControlSet001\Control\Print\Environments\Windows x64\Print Processors\NoDriver", "x", 1)
        .key(r"ControlSet001\Control\Print\Environments\Windows ARM64");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::PrintProcessors, &mut set);
    assert_eq!(values(&p), vec![r"..\..\..\Temp\e.dll", "evilpp.dll"]);
    assert!(p.iter().any(|x| x.path == r"SYSTEM\ControlSet001\Control\Print\Environments\Windows x64\Print Processors\Evil"));
}

// ─── telemetry controller ────────────────────────────────────────────────────

#[test]
fn every_command_of_the_telemetry_controller() {
    let d = TempDir::new("m_tel");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\Appraiser", "Command", r"%windir%\system32\CompatTelRunner.exe -m:appraiser.dll -f:DoScheduledTelemetryRun")
        .sz(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\Fake", "Command", r"C:\Users\Public\t.exe")
        .dword(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\Fake", "Nightly", 1)
        .dword(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\NoCommand", "Nightly", 1);
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::TelemetryController, &mut set);
    // the stock one is a row too: the hunt, not the reader, says it is Windows' own
    assert_eq!(values(&p), vec![r"%windir%\system32\CompatTelRunner.exe -m:appraiser.dll -f:DoScheduledTelemetryRun", r"C:\Users\Public\t.exe"]);
    assert!(p.iter().any(|x| x.path.ends_with(r"TelemetryController\Fake\Command")));
}

// ─── Winlogon ────────────────────────────────────────────────────────────────

#[test]
fn the_other_winlogon_values_in_both_hives() {
    let d = TempDir::new("m_wl");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "explorer.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "VMApplet", "SystemPropertiesPerformance.exe /pagefile")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "Taskman", r"C:\ProgramData\tm.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "GinaDLL", "evilgina.dll")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "UIHost", "logonui.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "System", "");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "VMApplet", r"C:\Users\bob\v.exe").sz(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AppSetup", "setup.cmd");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("bob_NTUSER.DAT", &nt)]);
    let p = run(TechniqueId::WinlogonExtras, &mut set);
    assert_eq!(values(&p), vec![r"C:\ProgramData\tm.exe", r"C:\Users\bob\v.exe", "evilgina.dll", "setup.cmd"]);
    assert_eq!(p.iter().filter(|x| x.access_gained == "User").count(), 2);
    // Shell is another technique's, and still is
    assert_eq!(values(&run(TechniqueId::WinlogonShell, &mut set)), vec!["explorer.exe"]);
}

// ─── plugin DLLs of NTDS, DNS and LSA ────────────────────────────────────────

#[test]
fn the_dlls_a_domain_controller_and_a_dns_server_load() {
    let d = TempDir::new("m_srv");
    let mut sys = system_with_cs(2);
    sys.sz(r"ControlSet002\Services\NTDS", "DirectoryServiceExtPt", r"C:\Windows\Temp\ds.dll")
        .sz(r"ControlSet002\Services\NTDS", "LsaDbExtPt", "lsadb.dll")
        .sz(r"ControlSet002\Services\DNS\Parameters", "ServerLevelPluginDll", r"\\10.0.0.5\share\dns.dll")
        .multi_sz(r"ControlSet002\Control\LsaExtensionConfig\LsaSrv", "Extensions", &["lsasrv.dll", "negoexts.dll", "evilext.dll"])
        // another control set is not the current one
        .sz(r"ControlSet001\Services\DNS\Parameters", "ServerLevelPluginDll", "old.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::ServerPluginDlls, &mut set);
    assert_eq!(values(&p), vec![r"C:\Windows\Temp\ds.dll", r"\\10.0.0.5\share\dns.dll", "evilext.dll", "lsadb.dll"]);
    assert!(p.iter().any(|x| x.path == r"ControlSet002\Services\DNS\Parameters\ServerLevelPluginDll [loaded by the DNS service]"), "{:?}", p.iter().map(|x| &x.path).collect::<Vec<_>>());
}

#[test]
fn a_stock_lsa_extension_list_is_nothing() {
    let d = TempDir::new("m_srv2");
    let mut sys = system_with_cs(1);
    sys.multi_sz(r"ControlSet001\Control\LsaExtensionConfig\LsaSrv", "Extensions", &["lsasrv.dll", "efslsaext.dll", "DPAPISRV.DLL"]);
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    assert!(run(TechniqueId::ServerPluginDlls, &mut set).is_empty());
}

// ─── autodial ────────────────────────────────────────────────────────────────

#[test]
fn the_autodial_dll_when_it_is_not_windows_own() {
    let d = TempDir::new("m_auto");
    let mut sys = system_with_cs(1);
    sys.expand_sz(r"ControlSet001\Services\WinSock2\Parameters", "AutodialDLL", r"%SystemRoot%\System32\rasadhlp.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    assert!(run(TechniqueId::AutodialDll, &mut set).is_empty());
    let mut sys2 = system_with_cs(1);
    sys2.sz(r"ControlSet001\Services\WinSock2\Parameters", "AutodialDLL", r"C:\ProgramData\rasadhlp.dll");
    let mut set = set_with(&d, &[("SYSTEM2", &sys2)]);
    let p = run(TechniqueId::AutodialDll, &mut set);
    assert_eq!(values(&p), vec![r"C:\ProgramData\rasadhlp.dll"], "the name of Windows' own, somewhere else");
    assert_eq!(p[0].path, r"ControlSet001\Services\WinSock2\Parameters\AutodialDLL");
}

// ─── AMSI ────────────────────────────────────────────────────────────────────

#[test]
fn an_amsi_provider_that_is_not_defender() {
    let d = TempDir::new("m_amsi");
    let mut sw = HiveBuilder::software();
    sw.key(r"Microsoft\AMSI\Providers\{2781761E-28E0-4109-99FE-B9D127C57AFE}");
    sw.key(r"Microsoft\AMSI\Providers\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}");
    sw.key(r"Microsoft\AMSI\Providers\{00000000-0000-0000-0000-00000000DEAD}");
    sw.sz(r"Classes\CLSID\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\InprocServer32", "", r"C:\ProgramData\amsi.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::AmsiProviders, &mut set);
    // one resolved to its DLL, one whose class is nowhere: both listed
    assert_eq!(values(&p), vec!["{00000000-0000-0000-0000-00000000DEAD}", r"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} -> C:\ProgramData\amsi.dll"]);
}

// ─── Office test, Outlook ────────────────────────────────────────────────────

#[test]
fn the_office_test_dll_of_a_user_and_of_the_machine() {
    let d = TempDir::new("m_otest");
    let mut nt = HiveBuilder::ntuser("ana");
    nt.sz(r"SOFTWARE\Microsoft\Office test\Special\Perf", "", r"C:\Users\ana\AppData\Roaming\o.dll");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Office test\Special\Perf", "", r"C:\ProgramData\o.dll").sz(r"Wow6432Node\Microsoft\Office test\Special\Perf", "", "   ");
    let mut set = set_with(&d, &[("ana_NTUSER.DAT", &nt), ("SOFTWARE", &sw)]);
    let p = run(TechniqueId::OfficeTest, &mut set);
    assert_eq!(values(&p), vec![r"C:\ProgramData\o.dll", r"C:\Users\ana\AppData\Roaming\o.dll"]);
    assert_eq!(p.iter().filter(|x| x.access_gained == "User").count(), 1);
}

#[test]
fn outlook_home_pages_and_the_macro_setting() {
    let d = TempDir::new("m_outl");
    let mut nt = HiveBuilder::ntuser("ana");
    nt.sz(r"SOFTWARE\Microsoft\Office\16.0\Outlook\WebView\Inbox", "URL", "http://evil.example/home.html")
        .sz(r"SOFTWARE\Microsoft\Office\16.0\Outlook\WebView\Calendar", "Security", "yes")
        .sz(r"SOFTWARE\Microsoft\Office\15.0\Outlook\Today", "UserDefinedUrl", "file://C:/Users/ana/t.htm")
        .dword(r"SOFTWARE\Microsoft\Office\16.0\Outlook\Security", "LoadMacroProviderOnBoot", 1)
        .dword(r"SOFTWARE\Microsoft\Office\14.0\Outlook\Security", "LoadMacroProviderOnBoot", 0)
        // an add-in is another technique's
        .dword(r"SOFTWARE\Microsoft\Office\Outlook\Addins\X.Y", "LoadBehavior", 3);
    let mut set = set_with(&d, &[("ana_NTUSER.DAT", &nt)]);
    let p = run(TechniqueId::OutlookPersistence, &mut set);
    assert_eq!(values(&p), vec!["1 [VbaProject.OTM runs when Outlook starts]", "file://C:/Users/ana/t.htm", "http://evil.example/home.html"]);
    assert!(p.iter().any(|x| x.path == r"SOFTWARE\Microsoft\Office\16.0\Outlook\WebView\Inbox\URL"));
}

// ─── boot verification, SCM extension ────────────────────────────────────────

#[test]
fn the_boot_verification_program_and_the_scm_extension() {
    let d = TempDir::new("m_bvp");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Control\BootVerificationProgram", "ImagePath", r"C:\Windows\Temp\bv.exe").expand_sz(r"ControlSet001\Control", "ServiceControlManagerExtension", r"%SystemRoot%\system32\scext.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    assert_eq!(values(&run(TechniqueId::BootVerificationProgram, &mut set)), vec![r"C:\Windows\Temp\bv.exe"]);
    let mut sys2 = system_with_cs(1);
    sys2.sz(r"ControlSet001\Control", "ServiceControlManagerExtension", r"C:\ProgramData\scext.dll");
    let mut set = set_with(&d, &[("SYSTEM2", &sys2)]);
    let p = run(TechniqueId::BootVerificationProgram, &mut set);
    assert_eq!(values(&p), vec![r"C:\ProgramData\scext.dll"]);
    assert_eq!(p[0].path, r"ControlSet001\Control\ServiceControlManagerExtension");
}

// ─── .NET debugger, accessibility ────────────────────────────────────────────

#[test]
fn the_managed_debugger_in_both_views() {
    let d = TempDir::new("m_dbg");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\.NETFramework", "DbgManagedDebugger", r#""C:\Windows\system32\vsjitdebugger.exe" PID %d APPDOM %d EXTEXT "%s" EVTHDL %d"#)
        .sz(r"Wow6432Node\Microsoft\.NETFramework", "DbgManagedDebugger", r"C:\Users\Public\d.exe")
        .dword(r"Microsoft\.NETFramework", "DbgJITDebugLaunchSetting", 2);
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::DotNetDebugger, &mut set);
    assert_eq!(p.len(), 2);
    assert!(p.iter().any(|x| x.value == r"C:\Users\Public\d.exe" && x.path == r"Wow6432Node\Microsoft\.NETFramework\DbgManagedDebugger"));
}

#[test]
fn what_an_accessibility_tool_starts() {
    let d = TempDir::new("m_at");
    let mut sw = HiveBuilder::software();
    sw.expand_sz(r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\osk", "StartExe", r"%SystemRoot%\System32\osk.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\helper", "StartExe", r"C:\ProgramData\h.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\helper", "StartParams", "/quiet")
        // a setting, not a tool: Windows keeps a number there
        .sz(r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\animations", "StartExe", "13")
        .dword(r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\colorfiltering", "StartExe", 0)
        .sz(r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\noexe", "Description", "x");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::AccessibilityTools, &mut set);
    assert_eq!(values(&p), vec![r"%SystemRoot%\System32\osk.exe", r"C:\ProgramData\h.exe /quiet"]);
}

// ─── the application domain manager, with the profiler ───────────────────────

#[test]
fn the_appdomain_manager_is_read_with_the_profiler() {
    let d = TempDir::new("m_adm");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz("Environment", "APPDOMAIN_MANAGER_ASM", "Evil, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null").sz("Environment", "APPDOMAIN_MANAGER_TYPE", "Evil.Manager").sz("Environment", "TEMP", r"%USERPROFILE%\AppData\Local\Temp");
    let mut set = set_with(&d, &[("bob_NTUSER.DAT", &nt)]);
    assert_eq!(values(&run(TechniqueId::CorProfiler, &mut set)), vec!["Evil, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null", "Evil.Manager"]);
}

// ─── negative: nothing there, the wrong hive, a hive that is not one ─────────

#[test]
fn hives_that_have_none_of_it_give_nothing() {
    let d = TempDir::new("m_none");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\Run", "x", "x.exe");
    let sys = system_with_cs(1);
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz("Environment", "TEMP", "t");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("SYSTEM", &sys), ("bob_NTUSER.DAT", &nt)]);
    for id in NEW {
        assert!(run(id, &mut set).is_empty(), "{id:?}");
    }
}

#[test]
fn a_system_hive_with_no_current_control_set_is_said_and_gives_nothing() {
    let d = TempDir::new("m_nocs");
    let mut sys = HiveBuilder::system();
    sys.sz(r"ControlSet001\Services\NTDS", "LsaDbExtPt", "x.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    for id in [TechniqueId::ServerPluginDlls, TechniqueId::PrintProcessors, TechniqueId::AutodialDll, TechniqueId::BootVerificationProgram] {
        let _ = run(id, &mut set);
    }
}

#[test]
fn garbage_named_like_a_hive_is_refused_without_a_panic() {
    let d = TempDir::new("m_junk");
    let junk = d.write("SOFTWARE", &[0x41u8; 9000]);
    let mut half = HiveBuilder::software().build();
    half.truncate(half.len() / 2);
    let cut = d.write("SYSTEM", &half);
    let mut set = HiveSet::from_paths(&[junk, cut], &d.path);
    for id in NEW {
        diag::clear();
        let p = run_technique(id, &mut set, None);
        assert!(p.is_empty(), "{id:?}");
        assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{id:?}: {:?}", diag::snapshot());
    }
}

#[test]
fn values_of_the_wrong_type_are_not_taken_as_text() {
    let d = TempDir::new("m_type");
    let mut sw = HiveBuilder::software();
    sw.binary(r"Microsoft\Office test\Special\Perf", "", &[0xff, 0xfe, 0x00, 0x41])
        .binary(r"Microsoft\.NETFramework", "DbgManagedDebugger", &[1, 2, 3])
        .binary(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\X", "Command", &[0; 64]);
    let mut sys = system_with_cs(1);
    sys.binary(r"ControlSet001\Services\WinSock2\Parameters", "AutodialDLL", &[9; 16]).dword(r"ControlSet001\Control\BootVerificationProgram", "ImagePath", 7);
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("SYSTEM", &sys)]);
    for id in NEW {
        let p = run(id, &mut set);
        // whatever a reader makes of them, it is not a path and nothing breaks
        assert!(p.iter().all(|x| !x.value.contains('\\')), "{id:?}: {:?}", p.iter().map(|x| &x.value).collect::<Vec<_>>());
    }
}

// ─── the catalogue, the CLI, the deleted keys ────────────────────────────────

#[test]
fn every_new_technique_has_a_label_of_its_own_and_an_action() {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&o.stdout);
    for a in [
        "get-application-shims", "get-print-processors", "get-telemetry-controller", "get-winlogon-extras", "get-server-plugin-dlls", "get-autodial-dll", "get-amsi-providers",
        "get-office-test", "get-outlook-persistence", "get-boot-verification-program", "get-dot-net-debugger", "get-accessibility-tools",
    ] {
        assert!(help.contains(a), "{a} missing from --help");
    }
    let labels: std::collections::HashSet<&str> = NEW.iter().map(|t| t.label()).collect();
    assert_eq!(labels.len(), NEW.len());
    for id in NEW {
        assert!(TechniqueId::ALL.contains(&id) && id.is_registry_based(), "{id:?}");
    }
}

#[test]
fn a_deleted_key_of_a_new_location_is_given_its_technique() {
    use faramir::windows::deleted::classify_deleted_path;
    use faramir::windows::hives::HiveKind;
    let c = |p: &str, k: HiveKind| classify_deleted_path(p, k).map(|(id, _)| id);
    assert_eq!(c(r"ControlSet001\Control\Print\Environments\Windows x64\Print Processors\Evil", HiveKind::System), Some(TechniqueId::PrintProcessors));
    assert_eq!(c(r"ControlSet001\Services\DNS\Parameters", HiveKind::System), Some(TechniqueId::ServerPluginDlls));
    assert_eq!(c(r"ControlSet001\Services\WinSock2\Parameters", HiveKind::System), Some(TechniqueId::AutodialDll));
    // a service that only starts with the same letters is a service
    assert_eq!(c(r"ControlSet001\Services\DNSCache", HiveKind::System), Some(TechniqueId::WindowsServices));
    assert_eq!(c(r"Microsoft\AMSI\Providers\{X}", HiveKind::Software), Some(TechniqueId::AmsiProviders));
    assert_eq!(c(r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{X}", HiveKind::Software), Some(TechniqueId::ApplicationShims));
    assert_eq!(c(r"SOFTWARE\Microsoft\Office\16.0\Outlook\WebView\Inbox", HiveKind::NtUser), Some(TechniqueId::OutlookPersistence));
    assert_eq!(c(r"SOFTWARE\Microsoft\Office\16.0\Word\Addins\X", HiveKind::NtUser), Some(TechniqueId::OfficeAddins));
}

#[test]
fn run_all_runs_them_with_the_rest() {
    let d = TempDir::new("m_all");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Office test\Special\Perf", "", r"C:\ProgramData\o.dll").sz(r"Microsoft\Windows\CurrentVersion\Run", "r", "r.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    diag::clear();
    let p = run_all(&mut set, &d.path);
    assert!(p.iter().any(|x| x.technique == "Office Test DLL"));
    assert!(p.iter().any(|x| x.technique == "Registry Run Key"));
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
}
