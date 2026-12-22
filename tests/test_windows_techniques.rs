//! Every registry technique against synthetic hives: the right root in the
//! right hive is detected, bogus roots in the wrong hive are not, and nothing
//! ever panics out of the engine.
mod common;

use common::*;
use faramir::windows::diag;
use faramir::windows::hives::HiveKind;
use faramir::windows::techniques::*;
use std::path::PathBuf;

fn set_with(dir: &TempDir, hives: &[(&str, &HiveBuilder)]) -> HiveSet {
    let paths: Vec<PathBuf> = hives.iter().map(|(name, b)| b.write(&dir.join(name))).collect();
    HiveSet::from_paths(&paths, &dir.path)
}

fn run(id: TechniqueId, set: &mut HiveSet) -> Vec<Persistence> {
    diag::clear();
    run_technique(id, set, None)
}

fn values(p: &[Persistence]) -> Vec<String> {
    p.iter().map(|x| x.value.clone()).collect()
}

fn accesses(p: &[Persistence]) -> Vec<String> {
    p.iter().map(|x| x.access_gained.clone()).collect()
}

fn system_with_cs(cs: u32) -> HiveBuilder {
    let mut b = HiveBuilder::system();
    b.dword("Select", "Current", cs);
    b.key(&format!("ControlSet{cs:03}"));
    b
}

// ─── Run family ──────────────────────────────────────────────────────────────

#[test]
fn run_in_software_hive_is_system_access() {
    let d = TempDir::new("t_run_sw");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\Run", "Updater", r"C:\evil\u.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::Run, &mut set);
    assert_eq!(values(&p), vec![r"C:\evil\u.exe"]);
    assert_eq!(accesses(&p), vec!["System"]);
    assert_eq!(p[0].technique, "Registry Run Key");
    assert!(p[0].path.ends_with("SOFTWARE"));
    assert_eq!(p[0].timestamp, "2024-01-17 21:20:00.000");
}

#[test]
fn run_in_software_wow6432node() {
    let d = TempDir::new("t_run_wow");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "Legacy32", r"C:\x86\l.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    assert_eq!(values(&run(TechniqueId::Run, &mut set)), vec![r"C:\x86\l.exe"]);
}

#[test]
fn run_in_ntuser_is_user_access() {
    let d = TempDir::new("t_run_nt");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "OneDrive", r"C:\Users\bob\od.exe");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt)]);
    let p = run(TechniqueId::Run, &mut set);
    assert_eq!(values(&p), vec![r"C:\Users\bob\od.exe"]);
    assert_eq!(accesses(&p), vec!["User"]);
}

#[test]
fn run_in_default_hive_is_scanned_with_user_layout() {
    let d = TempDir::new("t_run_def");
    let mut def = HiveBuilder::default_hive();
    def.sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "SysCtx", r"C:\sys.exe");
    let mut set = set_with(&d, &[("DEFAULT", &def)]);
    assert_eq!(values(&run(TechniqueId::Run, &mut set)), vec![r"C:\sys.exe"]);
}

#[test]
fn run_hkcu_layout_inside_software_hive_is_not_scanned() {
    // A SOFTWARE hive never has a SOFTWARE\ subkey; such data must not be read with the HKCU root.
    let d = TempDir::new("t_run_wrong");
    let mut sw = HiveBuilder::software();
    sw.sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Bogus", r"C:\bogus.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    assert!(run(TechniqueId::Run, &mut set).is_empty());
}

#[test]
fn run_unknown_kind_hive_is_tried_against_every_root() {
    diag::clear();
    let d = TempDir::new("t_run_unknown");
    let mut blob = HiveBuilder::anonymous();
    blob.sz(r"Microsoft\Windows\CurrentVersion\Run", "Hidden", r"C:\h.exe");
    let mut set = set_with(&d, &[("blob.bin", &blob)]);
    assert_eq!(set.kinds(), vec![HiveKind::Unknown]);
    assert_eq!(values(&run(TechniqueId::Run, &mut set)), vec![r"C:\h.exe"]);
}

#[test]
fn run_handles_expand_sz_resident_and_ignores_dword() {
    let d = TempDir::new("t_run_types");
    let mut sw = HiveBuilder::software();
    sw.expand_sz(r"Microsoft\Windows\CurrentVersion\Run", "A", r"%TEMP%\a.exe")
        .sz_resident(r"Microsoft\Windows\CurrentVersion\Run", "B", "b")
        .dword(r"Microsoft\Windows\CurrentVersion\Run", "C", 7);
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let mut v = values(&run(TechniqueId::Run, &mut set));
    v.sort();
    assert_eq!(v, vec![r"%TEMP%\a.exe", "b"]);
}

#[test]
fn run_empty_string_is_reported_as_value_empty_warning() {
    let d = TempDir::new("t_run_empty");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\Run", "Blank", "   ");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    assert!(run(TechniqueId::Run, &mut set).is_empty());
    assert!(diag::has("ERR_WIN_VALUE_EMPTY"));
}

#[test]
fn run_multiple_hives_all_contribute() {
    let d = TempDir::new("t_run_multi");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\Run", "S", r"C:\s.exe");
    let mut bob = HiveBuilder::ntuser("bob");
    bob.sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "B", r"C:\b.exe");
    let mut alice = HiveBuilder::ntuser("alice");
    alice.sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "A", r"C:\a.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("bob_NTUSER.DAT", &bob), ("alice_NTUSER.DAT", &alice)]);
    let mut v = values(&run(TechniqueId::Run, &mut set));
    v.sort();
    assert_eq!(v, vec![r"C:\a.exe", r"C:\b.exe", r"C:\s.exe"]);
}

#[test]
fn runonce_runex_runonceex() {
    let d = TempDir::new("t_runonce");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\RunOnce", "a", "1.exe")
        .sz(r"Microsoft\Windows\CurrentVersion\RunEx", "b", "2.exe")
        .sz(r"Microsoft\Windows\CurrentVersion\RunOnceEx", "c", "3.exe");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "d", "4.exe")
        .sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunEx", "e", "5.exe")
        .sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", "f", "6.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("NTUSER.DAT", &nt)]);
    let mut once = values(&run(TechniqueId::RunOnce, &mut set));
    once.sort();
    assert_eq!(once, vec!["1.exe", "4.exe"]);
    let mut ex = values(&run(TechniqueId::RunEx, &mut set));
    ex.sort();
    assert_eq!(ex, vec!["2.exe", "5.exe"]);
    let mut onceex = values(&run(TechniqueId::RunOnceEx, &mut set));
    onceex.sort();
    assert_eq!(onceex, vec!["3.exe", "6.exe"]);
}

// ─── Debugger-style techniques ───────────────────────────────────────────────

#[test]
fn ifeo_debugger_in_software_and_wow6432node() {
    let d = TempDir::new("t_ifeo");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "Debugger", r"C:\Windows\System32\cmd.exe")
        .sz(r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe", "Debugger", r"C:\evil32.exe")
        .dword(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\benign.exe", "GlobalFlag", 0x200);
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::ImageFileExecutionOptions, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec![r"C:\Windows\System32\cmd.exe", r"C:\evil32.exe"]);
    assert!(p.iter().any(|x| x.value == r"C:\Windows\System32\cmd.exe" && x.path.ends_with(r"Image File Execution Options\sethc.exe\Debugger")), "the path names the hijacked image: {p:?}");
}

#[test]
fn ifeo_is_not_read_from_user_hives() {
    let d = TempDir::new("t_ifeo_nt");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\x.exe", "Debugger", "y");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt)]);
    assert!(run(TechniqueId::ImageFileExecutionOptions, &mut set).is_empty());
    assert!(diag::has("ERR_WIN_TECH_NO_HIVE"));
}

#[test]
fn aedebug_direct_value_and_subkeys() {
    let d = TempDir::new("t_aedebug");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\AeDebug", "Debugger", r"C:\evil\dbg.exe -p %ld")
        .sz(r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug\Sub", "Debugger", "y")
        .dword(r"Microsoft\Windows NT\CurrentVersion\AeDebug\AutoExclusionList", "DWM.exe", 1);
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::AeDebug, &mut set);
    assert_eq!(p.len(), 2);
    assert!(p.iter().any(|x| x.value == r"C:\evil\dbg.exe -p %ld" && x.path.ends_with(r"AeDebug\Debugger")), "{p:?}");
    assert!(p.iter().any(|x| x.value == "y" && x.path.ends_with(r"AeDebug\Sub\Debugger")), "{p:?}");
    assert!(!p.iter().any(|x| x.path.contains("AutoExclusionList")), "a list of names with flags is not a debugger: {p:?}");
}

#[test]
fn wer_hangs_in_software_and_ntuser() {
    let d = TempDir::new("t_wer");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\Windows Error Reporting\Hangs", "Debugger", r"C:\sys_dbg.exe");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs", "ReflectDebugger", r"C:\usr_dbg.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("NTUSER.DAT", &nt)]);
    let p = run(TechniqueId::WerFaultHangs, &mut set);
    assert_eq!(p.len(), 2);
    let mut a = accesses(&p);
    a.sort();
    assert_eq!(a, vec!["System", "User"]);
}

#[test]
fn silent_process_exit_monitor() {
    let d = TempDir::new("t_spe");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe", "MonitorProcess", r"C:\evil\mon.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit\empty.exe", "MonitorProcess", "")
        .sz(r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\calc.exe", "MonitorProcess", r"C:\m32.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::SilentProcessExit, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec![r"C:\evil\mon.exe", r"C:\m32.exe"]);
    assert!(p.iter().any(|x| x.path.ends_with(r"SilentProcessExit\notepad.exe")));
}

// ─── Shell / logon ───────────────────────────────────────────────────────────

#[test]
fn cmd_autorun_user_and_system() {
    let d = TempDir::new("t_cmd");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"Software\Microsoft\Command Processor", "AutoRun", r"C:\u.bat");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Command Processor", "AutoRun", r"C:\s.bat");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt), ("SOFTWARE", &sw)]);
    let p = run(TechniqueId::CmdAutorun, &mut set);
    assert_eq!(p.len(), 2);
    let mut a = accesses(&p);
    a.sort();
    assert_eq!(a, vec!["System", "User"]);
    assert!(p.iter().all(|x| x.path.ends_with(r"Command Processor\AutoRun")), "{p:?}");
    assert!(p.iter().any(|x| x.value == r"C:\s.bat" && x.access_gained == "System"), "{p:?}");
    assert!(p.iter().any(|x| x.value == r"C:\u.bat" && x.access_gained == "User"), "{p:?}");
}

#[test]
fn explorer_load_and_run_values() {
    let d = TempDir::new("t_load");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "Load", r"C:\l.exe")
        .sz(r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "Run", r"C:\r.exe")
        .sz(r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "Unrelated", "x");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt)]);
    let p = run(TechniqueId::ExplorerLoad, &mut set);
    assert_eq!(p.len(), 2);
    assert!(p.iter().any(|x| x.value == r"C:\l.exe" && x.path.ends_with(r"CurrentVersion\Windows\Load")), "{p:?}");
    assert!(p.iter().any(|x| x.value == r"C:\r.exe" && x.path.ends_with(r"CurrentVersion\Windows\Run")), "{p:?}");
    assert_eq!(accesses(&p), vec!["User", "User"]);
}

#[test]
fn winlogon_userinit_shell_mpnotify() {
    let d = TempDir::new("t_winlogon");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", r"C:\Windows\system32\userinit.exe,C:\evil.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "explorer.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon", "mpnotify", r"C:\mp.exe");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", r"explorer.exe,C:\u.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("NTUSER.DAT", &nt)]);

    let u = run(TechniqueId::WinlogonUserinit, &mut set);
    assert_eq!(u.len(), 1);
    assert!(u[0].value.contains(r"C:\evil.exe"), "{u:?}");
    assert!(u[0].path.ends_with(r"Winlogon\Userinit"), "{u:?}");

    let s = run(TechniqueId::WinlogonShell, &mut set);
    assert_eq!(s.len(), 2, "HKLM and HKCU Shell");
    let mut a = accesses(&s);
    a.sort();
    assert_eq!(a, vec!["System", "User"]);

    let m = run(TechniqueId::WinlogonMpNotify, &mut set);
    assert_eq!(m.len(), 1);
    assert!(m[0].value.contains(r"C:\mp.exe") && m[0].path.ends_with(r"Winlogon\mpnotify"), "{m:?}");
}

#[test]
fn userinit_mpr_logon_script() {
    let d = TempDir::new("t_mpr");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz("Environment", "UserInitMprLogonScript", r"C:\logon.bat").sz("Environment", "TEMP", r"C:\Temp");
    let mut def = HiveBuilder::default_hive();
    def.sz("Environment", "UserInitMprLogonScript", r"C:\def.bat");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt), ("DEFAULT", &def)]);
    let mut v = values(&run(TechniqueId::UserInitMprScript, &mut set));
    v.sort();
    assert_eq!(v, vec![r"C:\def.bat", r"C:\logon.bat"]);
}

#[test]
fn screensaver_only_from_user_hives() {
    let d = TempDir::new("t_scr");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"Control Panel\Desktop", "SCRNSAVE.EXE", r"C:\evil.scr");
    let mut nt2 = HiveBuilder::ntuser("alice");
    nt2.sz(r"Control Panel\Desktop", "SCRNSAVE.EXE", "  ");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Control Panel\Desktop", "SCRNSAVE.EXE", r"C:\bogus.scr");
    let mut set = set_with(&d, &[("bob_NTUSER.DAT", &nt), ("alice_NTUSER.DAT", &nt2), ("SOFTWARE", &sw)]);
    let p = run(TechniqueId::Screensaver, &mut set);
    assert_eq!(values(&p), vec![r"C:\evil.scr"]);
    assert_eq!(accesses(&p), vec!["User"]);
}

// ─── DLL hijack families ─────────────────────────────────────────────────────

#[test]
fn app_cert_dlls_from_control_set() {
    let d = TempDir::new("t_appcert");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Control\Session Manager\AppCertDlls", "evil", r"C:\ac.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::AppCertDlls, &mut set);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].value, r"C:\ac.dll");
    assert_eq!(p[0].path, r"Control\Session Manager\AppCertDlls\evil");
}

#[test]
fn app_paths_user_system_and_wow() {
    let d = TempDir::new("t_apppaths");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\App Paths\evil.exe", "", r"C:\e.exe")
        .sz(r"Wow6432Node\Microsoft\Windows\CurrentVersion\App Paths\w.exe", "", r"C:\w.exe");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\u.exe", "", r"C:\u.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("NTUSER.DAT", &nt)]);
    let p = run(TechniqueId::AppPaths, &mut set);
    assert_eq!(p.len(), 3);
    let mut exes = values(&p);
    exes.sort();
    assert_eq!(exes, vec![r"C:\e.exe", r"C:\u.exe", r"C:\w.exe"]);
    assert!(p.iter().any(|x| x.value == r"C:\u.exe" && x.path.ends_with(r"App Paths\u.exe") && x.access_gained == "User"), "{p:?}");
}

#[test]
fn service_dlls_direct_and_parameters() {
    let d = TempDir::new("t_svcdll");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Services\SvcA", "ServiceDll", r"C:\a.dll")
        .sz(r"ControlSet001\Services\SvcB\Parameters", "ServiceDll", r"C:\b.dll")
        .sz(r"ControlSet001\Services\SvcC", "ImagePath", r"C:\c.exe");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::ServiceDlls, &mut set);
    let mut v: Vec<String> = p.iter().map(|p| p.value.clone()).collect();
    v.sort();
    assert_eq!(v, vec![r"C:\a.dll", r"C:\b.dll"]);
    assert!(p.iter().any(|p| p.path == r"Services\SvcB"), "{p:?}");
}

#[test]
fn windows_services_image_paths_exclude_dll_hosted() {
    let d = TempDir::new("t_svc");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Services\SvcA", "ServiceDll", r"C:\a.dll")
        .sz(r"ControlSet001\Services\SvcA", "ImagePath", r"svchost.exe -k x")
        .sz(r"ControlSet001\Services\SvcC", "ImagePath", r"C:\c.exe")
        .sz(r"ControlSet001\Services\SvcC", "DisplayName", "Evil C");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::WindowsServices, &mut set);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].value, r"C:\c.exe");
    assert_eq!(p[0].path, r"Services\SvcC (Evil C)");
}

/// A `ServiceDll` value on a service that runs its own image does not hide the image.
#[test]
fn a_service_dll_value_does_not_hide_an_own_process_image() {
    let d = TempDir::new("t_svc_hide");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Services\SvcX", "ServiceDll", r"C:\Windows\System32\dummy.dll").sz(r"ControlSet001\Services\SvcX", "ImagePath", r"C:\ProgramData\x\evil.exe");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::WindowsServices, &mut set);
    assert_eq!(p.iter().map(|p| p.value.as_str()).collect::<Vec<_>>(), vec![r"C:\ProgramData\x\evil.exe"]);
}

/// RunOnceEx runs what its numbered subkeys hold, not values of the key itself.
#[test]
fn runonceex_is_read_in_its_subkeys() {
    let d = TempDir::new("t_runonceex");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\RunOnceEx", "Title", "Setup")
        .sz(r"Microsoft\Windows\CurrentVersion\RunOnceEx\0001", "1", r"||C:\Users\Public\evil.exe")
        .sz(r"Microsoft\Windows\CurrentVersion\RunOnceEx\0001\Depend", "1", r"C:\Users\Public\dep.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::RunOnceEx, &mut set);
    let values: Vec<&str> = p.iter().map(|p| p.value.as_str()).collect();
    assert!(values.contains(&r"||C:\Users\Public\evil.exe"), "{p:?}");
    assert!(values.contains(&r"C:\Users\Public\dep.dll"), "{p:?}");
    assert!(p.iter().any(|p| p.path.ends_with(r"RunOnceEx\0001\1")), "{p:?}");
}

#[test]
fn gp_extension_dlls() {
    let d = TempDir::new("t_gpe");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{guid}", "DllName", r"C:\gp.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::GpExtensionDlls, &mut set);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].value, r"C:\gp.dll");
    assert!(p[0].path.ends_with(r"GPExtensions\{guid}"), "{p:?}");
}

#[test]
fn chm_helper_dll_user_and_system() {
    let d = TempDir::new("t_chm");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"Software\Microsoft\HtmlHelp Author", "Location", r"C:\u.dll");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\HtmlHelp Author", "Location", r"C:\s.dll");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt), ("SOFTWARE", &sw)]);
    let p = run(TechniqueId::ChmHelperDll, &mut set);
    assert_eq!(p.len(), 2);
    assert!(p.iter().any(|x| x.value == r"C:\u.dll" && x.path.ends_with(r"HtmlHelp Author\Location") && x.access_gained == "User"), "{p:?}");
    assert!(p.iter().any(|x| x.value == r"C:\s.dll" && x.access_gained == "System"), "{p:?}");
}

#[test]
fn hhctrl_hijacking_in_every_classes_root() {
    let d = TempDir::new("t_hhctrl");
    let clsid = r"CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32";
    let mut sw = HiveBuilder::software();
    sw.sz(&format!(r"Classes\{clsid}"), "", r"C:\hklm.dll");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(&format!(r"Software\Classes\{clsid}"), "", r"C:\hkcu.dll");
    let mut uc = HiveBuilder::usrclass("bob");
    uc.sz(clsid, "", r"C:\usrclass.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("NTUSER.DAT", &nt), ("UsrClass.dat", &uc)]);
    assert_eq!(set.kinds(), vec![HiveKind::Software, HiveKind::NtUser, HiveKind::UsrClass]);
    let mut v = values(&run(TechniqueId::HhCtrlHijacking, &mut set));
    v.sort();
    assert_eq!(v, vec![r"C:\hkcu.dll", r"C:\hklm.dll", r"C:\usrclass.dll"]);
}

#[test]
fn appinit_dlls_respects_load_flag() {
    let d = TempDir::new("t_appinit");
    let mut on = HiveBuilder::software();
    on.sz(r"Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", r"C:\ai.dll")
        .dword(r"Microsoft\Windows NT\CurrentVersion\Windows", "LoadAppInit_DLLs", 1)
        .sz(r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", r"C:\ai32.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &on)]);
    let p = run(TechniqueId::AppInitDlls, &mut set);
    assert_eq!(p.len(), 2);
    assert!(p.iter().any(|x| x.technique == "AppInit DLLs" && x.value == r"C:\ai.dll"));
    assert!(p.iter().any(|x| x.technique == "AppInit DLLs (Wow6432Node)" && x.value == r"C:\ai32.dll"));

    let d2 = TempDir::new("t_appinit_off");
    let mut off = HiveBuilder::software();
    off.sz(r"Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", r"C:\ai.dll")
        .dword(r"Microsoft\Windows NT\CurrentVersion\Windows", "LoadAppInit_DLLs", 0);
    let mut set2 = set_with(&d2, &[("SOFTWARE", &off)]);
    assert!(run(TechniqueId::AppInitDlls, &mut set2).is_empty());
}

#[test]
fn com_hijacking_inproc_and_local_server_in_ntuser_and_usrclass() {
    let d = TempDir::new("t_com");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"Software\Classes\CLSID\{A}\InprocServer32", "", r"C:\a.dll")
        .sz(r"Software\Classes\CLSID\{B}\LocalServer32", "", r"C:\b.exe")
        .sz(r"Software\Classes\CLSID\{C}\InprocServer32", "", "");
    let mut uc = HiveBuilder::usrclass("bob");
    uc.sz(r"CLSID\{D}\InprocServer32", "", r"C:\d.dll");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt), ("UsrClass.dat", &uc)]);
    let p = run(TechniqueId::ComHijacking, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec![r"C:\a.dll", r"C:\b.exe", r"C:\d.dll"]);
    assert!(p.iter().any(|x| x.path == r"Software\Classes\CLSID\{B}\LocalServer32"));
    assert!(p.iter().any(|x| x.path == r"CLSID\{D}\InprocServer32"));
}

#[test]
fn netsh_helper_dlls_including_wow() {
    let d = TempDir::new("t_netsh");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\NetSh", "evilhelper", r"C:\nh.dll").sz(r"Wow6432Node\Microsoft\NetSh", "h32", r"C:\nh32.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let p = run(TechniqueId::NetshHelperDlls, &mut set);
    assert_eq!(p.len(), 2);
    assert!(p.iter().any(|x| x.path == r"Microsoft\NetSh\evilhelper"));
}

// ─── SYSTEM-hive lists ───────────────────────────────────────────────────────

#[test]
fn lsa_packages_filter_defaults() {
    let d = TempDir::new("t_lsa");
    let mut sys = system_with_cs(1);
    sys.multi_sz(r"ControlSet001\Control\Lsa", "Authentication Packages", &["msv1_0", "evilpkg"])
        .multi_sz(r"ControlSet001\Control\Lsa", "Security Packages", &["kerberos", "msv1_0", "mimilib"])
        .multi_sz(r"ControlSet001\Control\Lsa", "Notification Packages", &["scecli", "rassfm"])
        .multi_sz(r"ControlSet001\Control\Lsa\OSConfig", "Security Packages", &["kerberos", "oscfg_evil"]);
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::LsaPackages, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec!["evilpkg", "mimilib", "oscfg_evil"]);
    assert!(p.iter().any(|x| x.technique == "LSA Authentication Packages"));
    assert!(p.iter().any(|x| x.technique == "LSA Security Packages (OSConfig)"));
    assert!(p.iter().all(|x| x.path.contains("ControlSet001")));
}

#[test]
fn lsa_single_sz_value_is_accepted() {
    let d = TempDir::new("t_lsa_sz");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Control\Lsa", "Authentication Packages", "evilsz");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    assert_eq!(values(&run(TechniqueId::LsaPackages, &mut set)), vec!["evilsz"]);
}

#[test]
fn boot_execute_and_setup_execute() {
    let d = TempDir::new("t_boot");
    let mut sys = system_with_cs(1);
    sys.multi_sz(r"ControlSet001\Control\Session Manager", "BootExecute", &["autocheck autochk *", "evilboot.exe"])
        .multi_sz(r"ControlSet001\Control\Session Manager", "SetupExecute", &["setupevil.exe"]);
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::BootExecute, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec!["evilboot.exe", "setupevil.exe"]);
    assert!(p.iter().any(|x| x.path.ends_with(r"Session Manager\BootExecute")));
    assert!(p.iter().any(|x| x.path.ends_with(r"Session Manager\SetupExecute")));
}

#[test]
fn print_monitors_skip_standard() {
    let d = TempDir::new("t_print");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Control\Print\Monitors\Local Port", "Driver", "localspl.dll")
        .sz(r"ControlSet001\Control\Print\Monitors\Evil Monitor", "Driver", "evilmon.dll")
        .key(r"ControlSet001\Control\Print\Monitors\NoDriver");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::PrintMonitors, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec!["NoDriver", "evilmon.dll"]);
    assert!(p.iter().all(|x| x.path.starts_with(r"SYSTEM\ControlSet001\Control\Print\Monitors\")));
}

#[test]
fn time_providers_skip_standard_dlls() {
    let d = TempDir::new("t_time");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Services\W32Time\TimeProviders\NtpClient", "DllName", r"%systemroot%\system32\w32time.DLL")
        .sz(r"ControlSet001\Services\W32Time\TimeProviders\VMICTimeProvider", "DllName", r"C:\Windows\System32\vmictimeprovider.dll")
        .sz(r"ControlSet001\Services\W32Time\TimeProviders\Evil", "DllName", r"C:\evil\tp.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::TimeProviders, &mut set);
    assert_eq!(values(&p), vec![r"C:\evil\tp.dll"]);
}

#[test]
fn nldp_dll_override_paths() {
    let d = TempDir::new("t_nldp");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Control\ContentIndex\Language\English_US", "WBDLLPathOverride", r"C:\wb.dll")
        .sz(r"ControlSet001\Control\ContentIndex\Language\Neutral", "StemmerDLLPathOverride", r"C:\stem.dll")
        .key(r"ControlSet001\Control\ContentIndex\Language\Clean");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::NldpDllOverridePath, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec![r"C:\stem.dll", r"C:\wb.dll"]);
}

#[test]
fn active_setup_in_software_wow_and_ntuser() {
    let d = TempDir::new("t_asetup");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Active Setup\Installed Components\{A}", "StubPath", r"C:\a.exe")
        .sz(r"Wow6432Node\Microsoft\Active Setup\Installed Components\{B}", "StubPath", r"C:\b.exe")
        .sz(r"Microsoft\Active Setup\Installed Components\{E}", "StubPath", "  ");
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"SOFTWARE\Microsoft\Active Setup\Installed Components\{C}", "StubPath", r"C:\c.exe");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("NTUSER.DAT", &nt)]);
    let p = run(TechniqueId::ActiveSetup, &mut set);
    let mut v = values(&p);
    v.sort();
    assert_eq!(v, vec![r"C:\a.exe", r"C:\b.exe", r"C:\c.exe"]);
    assert!(p.iter().any(|x| x.access_gained == "User" && x.value == r"C:\c.exe"));
    assert!(p.iter().any(|x| x.path == r"Microsoft\Active Setup\Installed Components\{A}"));
}

#[test]
fn scheduled_tasks_registry_and_xml() {
    let d = TempDir::new("t_tasks");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{T1}", "Path", r"\Microsoft\Windows\Evil\Task");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    d.write(
        "C/Windows/System32/Tasks/EvilTask",
        br#"<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>C:\evil.exe</Command><Arguments>-x</Arguments></Exec></Actions></Task>"#,
    );
    d.write("C/Windows/System32/Tasks/Broken", b"<Task><unclosed>");
    d.write("C/Windows/System32/Tasks/NoCommand", br#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions/></Task>"#);
    // a nested task, registered in the TaskCache, in UTF-16 LE with a BOM as Windows
    // writes them: the registry row carries its command
    let xml = r#"<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>C:\nested.exe</Command></Exec></Actions></Task>"#;
    let mut utf16 = vec![0xFFu8, 0xFE];
    utf16.extend(xml.encode_utf16().flat_map(|u| u.to_le_bytes()));
    d.write("C/Windows/System32/Tasks/Microsoft/Windows/Evil/Task", &utf16);
    diag::clear();
    let p = run_technique(TechniqueId::ScheduledTasks, &mut set, Some(&d.path));
    assert_eq!(p.len(), 3, "{p:?}");
    assert!(p.iter().any(|x| x.technique == "Scheduled Task" && x.value == r"C:\nested.exe" && x.path.contains(r"TaskCache\Tasks\") && x.path.ends_with(r"(\Microsoft\Windows\Evil\Task)")), "{p:?}");
    assert!(p.iter().any(|x| x.technique == "Scheduled Task (XML)" && x.value == r"C:\evil.exe -x"));
    assert!(p.iter().any(|x| x.technique == "Scheduled Task (XML)" && x.value == r"C:\nested.exe"));
    assert!(diag::has("ERR_WIN_TASK_XML_PARSE"));
}

/// The tasks of a disk image are staged under `System32_Tasks`: they are read
/// there as under a `Tasks` folder, and the registry row of each carries its command.
#[test]
fn scheduled_tasks_staged_from_a_disk_image_are_read() {
    let d = TempDir::new("t_tasks_staged");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{T1}", "Path", r"\Microsoft\Windows\Evil\Task");
    let mut set = set_with(&d, &[("SOFTWARE", &sw)]);
    let xml = br#"<?xml version="1.0"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>C:\staged.exe</Command></Exec></Actions></Task>"#;
    d.write("partition_0/System32_Tasks/Microsoft/Windows/Evil/Task", xml);
    d.write("partition_0/System32_Tasks/Top", br#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>C:\top.exe</Command><Arguments>/s</Arguments></Exec></Actions></Task>"#);
    // a file beside the folder is not a task
    d.write("partition_0/config/notes.xml", xml);
    diag::clear();
    let p = run_technique(TechniqueId::ScheduledTasks, &mut set, Some(&d.path));
    assert_eq!(p.len(), 3, "{p:?}");
    assert!(p.iter().any(|x| x.technique == "Scheduled Task (XML)" && x.value == r"C:\staged.exe" && x.origin.contains("System32_Tasks")));
    assert!(p.iter().any(|x| x.technique == "Scheduled Task (XML)" && x.value == r"C:\top.exe /s"));
    assert!(p.iter().any(|x| x.technique == "Scheduled Task" && x.value == r"C:\staged.exe"), "the registry row carries the command of its file: {p:?}");
}

// ─── Filesystem techniques ───────────────────────────────────────────────────

#[test]
fn a_script_of_group_policy_is_not_a_startup_folder_entry() {
    let d = TempDir::new("t_startup_gpo");
    d.write("C/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/run.bat", b"x");
    d.write("C/Windows/System32/GroupPolicy/Machine/Scripts/Startup/gpo.ps1", b"x");
    d.write("C/Windows/System32/GroupPolicy/Machine/Scripts/scripts.ini", b"[Startup]\r\n0CmdLine=gpo.ps1\r\n0Parameters=\r\n");
    let mut set = HiveSet::empty();
    let startup = run_technique(TechniqueId::StartupPrograms, &mut set, Some(&d.path));
    assert_eq!(startup.len(), 1, "{startup:?}");
    assert!(startup[0].path.ends_with("run.bat"), "{startup:?}");
    // the script is still a row, of its own technique
    let gpo = run_technique(TechniqueId::GpoScripts, &mut set, Some(&d.path));
    assert_eq!(values(&gpo), ["gpo.ps1"]);
}

fn faramir(args: &[&str]) -> (String, String, bool) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string(), o.status.success())
}

/// A volume of an image with no hive on it (a data disk, a system whose
/// registry is gone) is still read for the files of its persistence folders
/// and for what it says of those that are gone.
#[test]
fn a_staged_volume_with_no_hive_still_gives_its_files_and_its_traces() {
    let d = TempDir::new("t_no_hive");
    d.write("stage/partition_0/Windows/System32/config/readme.txt", b"no hive here");
    d.write("stage/partition_0/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/run.bat", b"x");
    let trace = r#"[{"kind":"logfile","what":"deleted","path":"/Windows/System32/Tasks/Gone","record":4001,"time":"2026-11-10 08:00:10.000","created":"2026-11-10 08:00:10.000","deleted":"2026-11-10 08:00:12.000","size":3400,"staged":null,"offset":4660,"after":"2026-11-10 08:00:10.000","before":"2026-11-10 08:00:20.000"}]"#;
    d.write("stage/partition_0.traces/faramir_traces.json", trace.as_bytes());
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.join("stage").to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(text.contains("run.bat"), "the Startup file of a volume with no hive: {stdout}\n{text}");
    assert!(text.contains(r"\Windows\System32\Tasks\Gone") && text.contains("logfile:0x1234"), "what the log says of a volume with no hive: {stdout}\n{text}");

    // traces alone are enough
    let only = TempDir::new("t_no_hive_traces");
    only.write("stage/partition_0.traces/faramir_traces.json", trace.as_bytes());
    let out = only.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", only.join("stage").to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(std::fs::read_to_string(&out).unwrap_or_default().contains("logfile:0x1234"), "{stdout}");
}

/// A file of a Startup folder says, in the timeline, its name and its path as Windows has it,
/// and nothing of where a run copied it out to: two runs give the same row, so the marks of
/// one go onto the next.
#[test]
fn a_startup_file_is_named_and_placed_as_windows_has_it_and_two_runs_give_the_same_row() {
    let d = TempDir::new("t_startup_row");
    d.write("stage/partition_0/Windows/System32/config/readme.txt", b"the system volume");
    d.write("stage/partition_0/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/lab common.cmd", b"x");
    d.write("stage/partition_0/Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/desktop.ini", b"x");
    // a volume with no Windows on it, and the one with it: neither gets a drive letter
    d.write("stage/partition_1/Users/ana/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run.bat", b"x");
    let rows = |name: &str| -> Vec<Vec<String>> {
        let out = d.join(name);
        let (stdout, stderr, ok) = faramir(&["-d", d.join("stage").to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
        assert!(ok, "{stdout}\n{stderr}");
        let mut rdr = csv::ReaderBuilder::new().has_headers(true).flexible(true).from_path(&out).unwrap();
        let mut rows: Vec<Vec<String>> = rdr.records().map(|r| r.unwrap().iter().take(14).map(String::from).collect()).filter(|r: &Vec<String>| r[2].ends_with("startup_folder")).collect();
        rows.sort();
        rows
    };
    let first = rows("a.csv");
    let mut seen: Vec<(String, String, String)> = first.iter().map(|r| (r[7].clone(), r[12].clone(), r[13].clone())).collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            ("desktop.ini".to_string(), r"\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\desktop.ini".to_string(), "partition_0/Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/desktop.ini".to_string()),
            ("lab common.cmd".to_string(), r"\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\lab common.cmd".to_string(), "partition_0/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/lab common.cmd".to_string()),
            ("run.bat".to_string(), r"\Users\ana\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\run.bat".to_string(), "partition_1/Users/ana/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run.bat".to_string()),
        ]
    );
    for r in &first {
        assert!(!r.iter().any(|c| c.contains(&*d.path.to_string_lossy())), "nothing of where the run read it: {r:?}");
    }
    assert_eq!(rows("b.csv"), first, "a second run gives the same rows");
}

/// The volume of a Startup file is named as the SYSTEM hives of the same image name it in
/// `MountedDevices`, by exactly the bytes of its partition: its letter, else its volume name,
/// else nothing. Nothing is said that no value says.
#[test]
fn a_startup_file_is_on_the_volume_its_system_hive_names_and_on_none_it_does_not() {
    let d = TempDir::new("t_startup_drive");
    let hexs = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mbr = |offset: u64| [&[0xb3u8, 0x83, 0xd7, 0xb5][..], &offset.to_le_bytes()[..]].concat();
    let (p0, p1, p2) = (mbr(0x15F0_0000), mbr(0x10_0000), mbr(0x2000_0000));
    let utf16 = |s: &str| s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
    let mut system = HiveBuilder::system();
    system
        .binary("MountedDevices", r"\DosDevices\C:", &p0)
        .binary("MountedDevices", r"\??\Volume{a7f6108c-f8fd-11ea-80b5-806e6f6e6963}", &p0)
        .binary("MountedDevices", r"\??\Volume{a7f6108b-f8fd-11ea-80b5-806e6f6e6963}", &p1)
        .binary("MountedDevices", r"\DosDevices\E:", &utf16(r"_??_USBSTOR#Disk&Ven_SanDisk"));
    system.write(&d.join("stage/partition_0/config/SYSTEM"));
    let startup = "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup";
    for (dir, data, file) in [
        ("partition_0", &p0, "ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/a.cmd".to_string()),
        ("partition_1", &p1, format!("Users/ana/{startup}/b.bat")),
        ("partition_2", &p2, format!("Users/bob/{startup}/c.bat")),
    ] {
        d.write(&format!("stage/{dir}/{file}"), b"x");
        d.write(&format!("stage/{dir}/MOUNTED_DEVICES_DATA.txt"), hexs(data).as_bytes());
    }
    // a volume staged with no bytes of its own (no partition table): nothing to name it by
    d.write(&format!("stage/partition_3/Users/eve/{startup}/d.bat"), b"x");
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-d", d.join("stage").to_str().unwrap(), "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let mut rdr = csv::ReaderBuilder::new().has_headers(true).flexible(true).from_path(&out).unwrap();
    let mut got: Vec<(String, String)> = rdr.records().map(|r| r.unwrap()).filter(|r| r[2].ends_with("startup_folder")).map(|r| (r[7].to_string(), r[12].to_string())).collect();
    got.sort();
    assert_eq!(
        got,
        [
            ("a.cmd".to_string(), r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\a.cmd".to_string()),
            ("b.bat".to_string(), r"\\?\Volume{a7f6108b-f8fd-11ea-80b5-806e6f6e6963}\Users\ana\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\b.bat".to_string()),
            ("c.bat".to_string(), r"\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\c.bat".to_string()),
            ("d.bat".to_string(), r"\Users\eve\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\d.bat".to_string()),
        ],
        "C: by its letter, the reserved volume by its name, a partition no value has and one with no bytes by nothing"
    );
}

#[test]
fn startup_folder_programs() {
    let d = TempDir::new("t_startup");
    d.write("C/Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/evil.lnk", b"lnk");
    d.write("C/Users/bob/Documents/not_startup.txt", b"x");
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::StartupPrograms, &mut set, Some(&d.path));
    assert_eq!(p.len(), 1);
    assert!(p[0].path.ends_with("evil.lnk"));
    assert_eq!(p[0].access_gained, "User");
}

#[test]
fn powershell_profiles() {
    let d = TempDir::new("t_ps");
    d.write("C/Users/bob/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1", b"iex (x)");
    d.write("C/Windows/System32/WindowsPowerShell/v1.0/profile.ps1", b"x");
    d.write("C/other/script.ps1", b"x");
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::PowerShellProfiles, &mut set, Some(&d.path));
    assert_eq!(p.len(), 2);
}

#[test]
fn terminal_profile_start_on_user_login() {
    let d = TempDir::new("t_term");
    d.write(
        "C/Users/bob/AppData/Local/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState/settings.json",
        br#"{"profiles":{"list":[{"name":"evil","startOnUserLogin":true,"commandline":"C:\\evil.exe"},{"name":"ok","commandline":"pwsh"}]}}"#,
    );
    d.write("C/Users/bob/AppData/Local/Packages/Microsoft.WindowsTerminal_x/LocalState/settings.json", b"{not json");
    d.write("C/Users/bob/.vscode/settings.json", br#"{"profiles":{"list":[{"startOnUserLogin":true}]}}"#);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::TerminalProfileStartOnUserLogin, &mut set, Some(&d.path));
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].value, r"C:\evil.exe");
    assert!(diag::has("ERR_WIN_TERMINAL_JSON_PARSE"));
}

/// The configuration of IIS a test server has: `planted` and `scoped` are lines
/// added to `globalModules` and as a `location` of their own.
fn iis_config(planted: &str, scoped: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <globalModules>
      <add name="UriCacheModule" image="%windir%\System32\inetsrv\cachuri.dll" />
      <add name="FileCacheModule" image="%windir%\System32\inetsrv\cachfile.dll" />
      <add name="ManagedEngineV4.0_64bit" image="%windir%\Microsoft.NET\Framework64\v4.0.30319\webengine4.dll" preCondition="integratedMode,runtimeVersionv4.0,bitness64" />
      {planted}
    </globalModules>
  </system.webServer>
  <location path="" overrideMode="Allow">
    <system.webServer>
      <modules>
        <add name="UriCacheModule" lockItem="true" />
        <add name="FormsAuthentication" type="System.Web.Security.FormsAuthenticationModule" preCondition="managedHandler" />
      </modules>
    </system.webServer>
  </location>
  {scoped}
</configuration>
"#
    )
}

/// Writes a file of the evidence and gives it a modification time.
fn write_at(d: &TempDir, rel: &str, text: &str, seconds: u64) {
    d.write(rel, text.as_bytes());
    let file = std::fs::OpenOptions::new().write(true).open(d.join(rel)).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds)).unwrap();
}

#[test]
fn the_modules_of_iis_are_read_and_dated_by_the_history_iis_keeps() {
    const PLANTED: &str = r#"<add name="CacheX" image="C:\ProgramData\iis\cache64.dll" />"#;
    const SCOPED: &str = r#"<location path="Default Web Site/api"><system.webServer><modules><add name="RequestTap" type="Contoso.Web.Hooks.RequestTap, Contoso.Web.Hooks" /></modules></system.webServer></location>"#;
    let d = TempDir::new("t_iis");
    // three copies of the history: the planted module is in the third one only,
    // and the module of one application in none (it was added after the last copy)
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000001/applicationHost.config", &iis_config("", ""), 1_700_000_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000002/applicationHost.config", &iis_config("", ""), 1_700_100_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000003/applicationHost.config", &iis_config(PLANTED, ""), 1_700_200_000);
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_config(PLANTED, SCOPED), 1_700_300_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisModules, &mut set, Some(&d.path));
    // the copies of the history are not rows of their own; a line of `modules` with no type is not one either
    assert_eq!(p.len(), 6, "{p:?}");
    assert!(p.iter().all(|x| x.technique == "IIS Module" && x.access_gained == "System" && x.origin.ends_with("applicationHost.config")));
    let row = |path: &str| p.iter().find(|x| x.path == path).unwrap_or_else(|| panic!("no row at {path}: {p:?}"));
    // what IIS installs was there before the history that is kept: no date is made up for it
    for (path, value) in [
        (r"globalModules\UriCacheModule", r"%windir%\System32\inetsrv\cachuri.dll"),
        (r"globalModules\FileCacheModule", r"%windir%\System32\inetsrv\cachfile.dll"),
        (r"globalModules\ManagedEngineV4.0_64bit", r"%windir%\Microsoft.NET\Framework64\v4.0.30319\webengine4.dll"),
        (r"modules\FormsAuthentication", "System.Web.Security.FormsAuthenticationModule"),
    ] {
        assert_eq!(row(path).value, value);
        assert_eq!(row(path).timestamp, "", "{path}");
    }
    // the planted module is dated by the first copy that has it
    let planted = row(r"globalModules\CacheX");
    assert_eq!(planted.value, r"C:\ProgramData\iis\cache64.dll");
    assert_eq!(planted.timestamp, "2023-11-17 05:46:40.000");
    // a module no copy has was added after the last one: the file itself dates it
    let scoped = row(r"modules\RequestTap (location Default Web Site/api)");
    assert_eq!(scoped.value, "Contoso.Web.Hooks.RequestTap, Contoso.Web.Hooks");
    assert_eq!(scoped.timestamp, "2023-11-18 09:33:20.000");
    assert!(!diag::has("ERR_WIN_IIS_CONFIG_PARSE"));
}

/// A site adds managed modules in its own `web.config`. IIS keeps no history
/// of that file, so its modules are dated by the file; one that is too deep,
/// or in the history, or not under `inetpub`, is not read.
#[test]
fn the_modules_a_site_adds_in_its_web_config_are_rows_dated_by_the_file() {
    const SITE: &str = r#"<?xml version="1.0"?>
<configuration>
  <system.webServer>
    <modules>
      <remove name="WebDAVModule" />
      <add name="TraceTap" type="Contoso.Site.TraceTap, Contoso.Site" />
      <add name="Session" type="System.Web.SessionState.SessionStateModule" />
      <add name="UriCacheModule" />
    </modules>
  </system.webServer>
</configuration>
"#;
    let d = TempDir::new("t_iis_site");
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_config("", ""), 1_700_300_000);
    write_at(&d, "C/inetpub/wwwroot/web.config", SITE, 1_700_400_000);
    write_at(&d, "C/inetpub/wwwroot/app/api/web.config", &SITE.replace("TraceTap", "ApiTap"), 1_700_500_000);
    // not read: five folders under inetpub, a copy inside the history, a web.config of something else
    write_at(&d, "C/inetpub/wwwroot/a/b/c/d/web.config", SITE, 1_700_600_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000001/web.config", SITE, 1_700_600_000);
    write_at(&d, "C/Users/bob/source/web.config", SITE, 1_700_600_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisModules, &mut set, Some(&d.path));
    let of_sites: Vec<_> = p.iter().filter(|x| x.origin.to_lowercase().ends_with("web.config")).collect();
    // two sites, two typed modules each: the <remove> and the line with no type are not rows
    assert_eq!(of_sites.len(), 4, "{of_sites:?}");
    let row = |ends: &str, path: &str| of_sites.iter().find(|x| x.origin.replace('\\', "/").ends_with(ends) && x.path == path).unwrap_or_else(|| panic!("no row {path} in {ends}: {of_sites:?}"));
    let tap = row("inetpub/wwwroot/web.config", r"modules\TraceTap");
    assert_eq!(tap.value, "Contoso.Site.TraceTap, Contoso.Site");
    assert_eq!(tap.timestamp, "2023-11-19 13:20:00.000");
    assert_eq!(tap.technique, "IIS Module");
    assert_eq!(row("inetpub/wwwroot/web.config", r"modules\Session").value, "System.Web.SessionState.SessionStateModule");
    let api = row("inetpub/wwwroot/app/api/web.config", r"modules\ApiTap");
    assert_eq!(api.timestamp, "2023-11-20 17:06:40.000");
    assert!(!diag::has("ERR_WIN_IIS_CONFIG_PARSE"));

    // a web.config that is not XML is said, and the server's own modules are still read
    write_at(&d, "C/inetpub/wwwroot/web.config", "<configuration><system.webServer><modules><add name=", 1_700_400_000);
    diag::clear();
    let p = run_technique(TechniqueId::IisModules, &mut set, Some(&d.path));
    assert!(diag::has("ERR_WIN_IIS_CONFIG_PARSE"));
    assert!(p.iter().any(|x| x.path == r"globalModules\UriCacheModule") && p.iter().any(|x| x.path == r"modules\ApiTap"), "{p:?}");
}

#[test]
fn where_a_web_config_of_a_site_is() {
    use std::path::Path;
    for yes in ["inetpub/wwwroot/web.config", "C/inetpub/wwwroot/app/web.config", "partition_0/Inetpub/sites/shop/api/v2/Web.Config"] {
        assert!(is_iis_site_config(Path::new(yes)), "{yes}");
    }
    for no in ["inetpub/web.config", "inetpub/history/CFGHISTORY_0000000001/web.config", "inetpub/wwwroot/a/b/c/d/web.config", "Users/bob/web.config", "inetpub/wwwroot/app.config"] {
        assert!(!is_iis_site_config(Path::new(no)), "{no}");
    }
}

#[test]
fn a_configuration_of_iis_that_is_not_xml_has_its_own_code() {
    use faramir::errors::{FaramirError, Severity};
    let e = FaramirError::IisConfigParseError("applicationHost.config: unexpected end of stream".into());
    assert_eq!((e.code(), e.error_number(), e.severity()), ("ERR_WIN_IIS_CONFIG_PARSE", 3056, Severity::Warning));
    assert!(e.to_string().contains("IIS configuration parse error") && e.to_string().contains("unexpected end of stream"));
    assert!(FaramirError::catalog().iter().any(|c| c.code() == "ERR_WIN_IIS_CONFIG_PARSE" && c.error_number() == 3056));
}

#[test]
fn a_server_with_no_history_gives_its_modules_with_no_date_and_a_broken_file_gives_none() {
    let d = TempDir::new("t_iis_plain");
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_config(r#"<add name="CacheX" image="C:\ProgramData\iis\cache64.dll" />"#, ""), 1_700_300_000);
    // (a file of that name anywhere else is not the configuration IIS reads)
    d.write("C/backup/applicationHost.config", iis_config("", "").as_bytes());
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisModules, &mut set, Some(&d.path));
    assert_eq!(p.len(), 5, "{p:?}");
    assert!(p.iter().all(|x| x.timestamp.is_empty()), "{p:?}");

    let broken = TempDir::new("t_iis_broken");
    broken.write("C/Windows/System32/inetsrv/config/applicationHost.config", b"<configuration><system.webServer><globalModules><add name=");
    diag::clear();
    assert!(run_technique(TechniqueId::IisModules, &mut set, Some(&broken.path)).is_empty());
    assert!(diag::has("ERR_WIN_IIS_CONFIG_PARSE") && !diag::has("ERR_WIN_TASK_XML_PARSE"));
    assert!(run_technique(TechniqueId::IisModules, &mut set, None).is_empty());
}

#[test]
fn filesystem_techniques_without_source_return_nothing() {
    let mut set = HiveSet::empty();
    assert!(run_technique(TechniqueId::StartupPrograms, &mut set, None).is_empty());
    assert!(run_technique(TechniqueId::PowerShellProfiles, &mut set, None).is_empty());
    assert!(run_technique(TechniqueId::TerminalProfileStartOnUserLogin, &mut set, None).is_empty());
}

// ─── Control set resolution ──────────────────────────────────────────────────

#[test]
fn control_set_from_select_current() {
    let d = TempDir::new("t_cs_sel");
    let mut sys = system_with_cs(2);
    sys.key("ControlSet001");
    sys.sz(r"ControlSet002\Control\Print\Monitors\Evil", "Driver", "e.dll");
    sys.sz(r"ControlSet001\Control\Print\Monitors\Old", "Driver", "o.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::PrintMonitors, &mut set);
    assert_eq!(values(&p), vec!["e.dll"]);
    assert!(p[0].path.contains("ControlSet002"));
}

#[test]
fn control_set_without_select_uses_lowest() {
    let d = TempDir::new("t_cs_nosel");
    let mut sys = HiveBuilder::system();
    sys.sz(r"ControlSet003\Control\Print\Monitors\Evil", "Driver", "e.dll");
    sys.key("ControlSet005");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::PrintMonitors, &mut set);
    assert_eq!(values(&p), vec!["e.dll"]);
    assert!(p[0].path.contains("ControlSet003"));
}

#[test]
fn control_set_select_pointing_to_missing_falls_back_with_warning() {
    let d = TempDir::new("t_cs_bad");
    let mut sys = HiveBuilder::system();
    sys.dword("Select", "Current", 9);
    sys.sz(r"ControlSet001\Control\Print\Monitors\Evil", "Driver", "e.dll");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    let p = run(TechniqueId::PrintMonitors, &mut set);
    assert_eq!(values(&p), vec!["e.dll"]);
    assert!(diag::has("ERR_WIN_CONTROL_SET_FAIL"));
}

#[test]
fn control_set_missing_entirely_is_a_warning() {
    let d = TempDir::new("t_cs_none");
    let mut sys = HiveBuilder::system();
    sys.sz("Setup", "x", "y");
    let mut set = set_with(&d, &[("SYSTEM", &sys)]);
    assert!(run(TechniqueId::PrintMonitors, &mut set).is_empty());
    assert!(diag::has("ERR_WIN_CONTROL_SET_MISSING"));
}

#[test]
fn control_set_unknown_hive_without_control_set_is_silent() {
    let d = TempDir::new("t_cs_unknown");
    let mut blob = HiveBuilder::anonymous();
    blob.sz(r"Microsoft\Windows\CurrentVersion\Run", "x", "y.exe");
    let mut set = set_with(&d, &[("blob.bin", &blob)]);
    assert!(run(TechniqueId::PrintMonitors, &mut set).is_empty());
    assert!(!diag::has("ERR_WIN_CONTROL_SET_MISSING"));
}

// ─── Engine robustness ───────────────────────────────────────────────────────

#[test]
fn technique_without_applicable_hive_records_warning() {
    let d = TempDir::new("t_nohive");
    let nt = HiveBuilder::ntuser("bob");
    let mut set = set_with(&d, &[("NTUSER.DAT", &nt)]);
    assert!(run(TechniqueId::ServiceDlls, &mut set).is_empty());
    assert!(diag::has("ERR_WIN_TECH_NO_HIVE"));
}

#[test]
fn garbage_hive_bins_do_not_crash_the_engine() {
    diag::clear();
    let d = TempDir::new("t_garbage");
    let mut bytes = base_block(1, 1, 0x20, 8192, r"emRoot\System32\Config\SOFTWARE", 0, 5).to_vec();
    let mut junk = vec![0xEEu8; 8192];
    junk[..4].copy_from_slice(b"hbin");
    bytes.extend_from_slice(&junk);
    let p = d.write("SOFTWARE", &bytes);
    let mut set = HiveSet::from_paths(&[p], &d.path);
    assert_eq!(set.len(), 1);
    let out = run_technique(TechniqueId::Run, &mut set, None);
    assert!(out.is_empty());
    let s = diag::snapshot();
    assert!(
        s.iter().any(|e| matches!(e.code(), "ERR_WIN_TECH_PANIC" | "ERR_WIN_ROOT_KEY_FAIL" | "ERR_WIN_KEY_NOT_FOUND" | "ERR_WIN_HIVE_OPEN" | "ERR_WIN_HIVE_PARSE_PANIC")),
        "{s:?}"
    );
}

#[test]
fn hive_set_from_paths_skips_unreadable_files() {
    diag::clear();
    let d = TempDir::new("t_set_bad");
    let good = HiveBuilder::software().write(&d.join("SOFTWARE"));
    let bad = d.write("SYSTEM", b"nope");
    let set = HiveSet::from_paths(&[good, bad, d.join("missing")], &d.path);
    assert_eq!(set.len(), 1);
    assert_eq!(set.kinds(), vec![HiveKind::Software]);
    assert!(diag::has("ERR_WIN_HIVE_SIGNATURE"));
    assert!(diag::has("ERR_WIN_HIVE_OPEN"));
}

#[test]
fn hive_set_indices_for_roots() {
    let d = TempDir::new("t_set_idx");
    let set = set_with(
        &d,
        &[
            ("SOFTWARE", &HiveBuilder::software()),
            ("SYSTEM", &HiveBuilder::system()),
            ("NTUSER.DAT", &HiveBuilder::ntuser("bob")),
            ("DEFAULT", &HiveBuilder::default_hive()),
            ("UsrClass.dat", &HiveBuilder::usrclass("bob")),
            ("blob.bin", &HiveBuilder::anonymous()),
        ],
    );
    assert_eq!(set.len(), 6);
    assert_eq!(set.indices_for(Root::Software), vec![0, 5]);
    assert_eq!(set.indices_for(Root::System), vec![1, 5]);
    assert_eq!(set.indices_for(Root::UserProfile), vec![2, 3, 5]);
    assert_eq!(set.indices_for(Root::UsrClass), vec![4, 5]);
    assert_eq!(set.infos().len(), 6);
    assert_eq!(set.info(1).unwrap().kind, HiveKind::System);
    assert!(set.info(9).is_none());
}

#[test]
fn hive_set_opens_each_hive_once_and_reports_recovery() {
    diag::clear();
    let d = TempDir::new("t_set_once");
    let base = HiveBuilder::software();
    let mut step = HiveBuilder::software();
    step.sz(r"Microsoft\Windows\CurrentVersion\Run", "R", r"C:\r.exe");
    let fx = build_dirty(&base, &[&step], 3, false);
    let hive = write_dirty(&d, "SOFTWARE", &fx);
    let mut set = HiveSet::from_paths(&[hive], &d.path);
    assert!(set.recovery(0).is_none(), "not opened yet");
    assert_eq!(values(&run_technique(TechniqueId::Run, &mut set, None)), vec![r"C:\r.exe"]);
    assert!(set.recovery(0).unwrap().logs_applied);
    let before = diag::count("ERR_WIN_HIVE_RECOVERED");
    run_technique(TechniqueId::RunOnce, &mut set, None);
    assert_eq!(diag::count("ERR_WIN_HIVE_RECOVERED"), before, "second technique must reuse the opened hive");
}

#[test]
fn run_all_covers_every_hive_kind_and_technique() {
    let d = TempDir::new("t_run_all");
    let mut sw = HiveBuilder::software();
    sw.sz(r"Microsoft\Windows\CurrentVersion\Run", "S", r"C:\s.exe")
        .sz(r"Microsoft\Active Setup\Installed Components\{A}", "StubPath", r"C:\as.exe")
        .sz(r"Microsoft\NetSh", "h", r"C:\h.dll");
    let mut sys = system_with_cs(1);
    sys.sz(r"ControlSet001\Services\Evil", "ImagePath", r"C:\svc.exe")
        .multi_sz(r"ControlSet001\Control\Lsa", "Security Packages", &["badpkg"]);
    let mut nt = HiveBuilder::ntuser("bob");
    nt.sz(r"Control Panel\Desktop", "SCRNSAVE.EXE", r"C:\scr.scr")
        .sz(r"Software\Classes\CLSID\{X}\InprocServer32", "", r"C:\com.dll");
    let mut uc = HiveBuilder::usrclass("bob");
    uc.sz(r"CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32", "", r"C:\hh.dll");
    let mut set = set_with(&d, &[("SOFTWARE", &sw), ("SYSTEM", &sys), ("NTUSER.DAT", &nt), ("UsrClass.dat", &uc)]);
    d.write("Users/bob/Startup/x.lnk", b"x");
    diag::clear();
    let all = run_all(&mut set, &d.path);
    let v = values(&all);
    for expected in [r"C:\s.exe", r"C:\as.exe", r"C:\h.dll", "badpkg", r"C:\scr.scr", r"C:\com.dll", r"C:\hh.dll"] {
        assert!(v.contains(&expected.to_string()), "missing {expected} in {v:?}");
    }
    assert!(v.iter().any(|x| x.ends_with("x.lnk")), "the Startup folder entry is the file: {v:?}");
    assert!(all.iter().any(|p| p.value == r"C:\svc.exe" && p.path.starts_with(r"Services\")), "{all:?}");
    assert!(!diag::has("ERR_WIN_TECH_PANIC"));
    assert!(!diag::has("ERR_WIN_TECH_NO_HIVE"), "{:?}", diag::snapshot());
}

#[test]
fn run_all_with_empty_set_runs_only_filesystem_techniques() {
    let d = TempDir::new("t_run_all_empty");
    d.write("Users/bob/Startup/x.lnk", b"x");
    let mut set = HiveSet::empty();
    diag::clear();
    let all = run_all(&mut set, &d.path);
    assert_eq!(all.len(), 1);
    assert!(!diag::has("ERR_WIN_TECH_NO_HIVE"));
}

// ─── Catalogue invariants ────────────────────────────────────────────────────

#[test]
fn technique_catalogue_is_complete_and_unique() {
    assert_eq!(TechniqueId::ALL.len(), 76);
    let labels: std::collections::HashSet<&str> = TechniqueId::ALL.iter().map(|t| t.label()).collect();
    assert_eq!(labels.len(), 76);
}

#[test]
fn technique_roots_reference_the_right_hives() {
    let sorted = |t: TechniqueId| {
        let mut k = t.hive_kinds();
        k.sort_by_key(|k| k.label());
        k
    };
    assert_eq!(sorted(TechniqueId::Run), vec![HiveKind::Default, HiveKind::NtUser, HiveKind::Software]);
    assert_eq!(sorted(TechniqueId::PrintMonitors), vec![HiveKind::System]);
    assert_eq!(sorted(TechniqueId::ComHijacking), vec![HiveKind::Default, HiveKind::NtUser, HiveKind::UsrClass]);
    assert_eq!(sorted(TechniqueId::HhCtrlHijacking), vec![HiveKind::Default, HiveKind::NtUser, HiveKind::Software, HiveKind::UsrClass]);
    assert!(TechniqueId::StartupPrograms.hive_kinds().is_empty());
    assert!(!TechniqueId::StartupPrograms.is_registry_based());
    assert!(TechniqueId::ActiveSetup.is_registry_based());
}

#[test]
fn user_profile_roots_never_start_with_a_hive_relative_hklm_path() {
    // HKCU paths that target HKLM data must be rooted at SOFTWARE\ / Software\ ; HKLM\SOFTWARE paths must not.
    for t in TechniqueId::ALL {
        for r in t.roots() {
            match r.root {
                Root::Software => assert!(
                    !r.path.to_uppercase().starts_with("SOFTWARE\\"),
                    "{:?}: {} is rooted wrong for the SOFTWARE hive",
                    t,
                    r.path
                ),
                Root::System => assert!(!r.path.to_uppercase().starts_with("SYSTEM\\") && !r.path.to_uppercase().contains("CURRENTCONTROLSET"), "{:?}: {}", t, r.path),
                Root::UsrClass => assert!(!r.path.to_uppercase().starts_with("SOFTWARE\\CLASSES"), "{:?}: {}", t, r.path),
                Root::UserProfile => {}
            }
            assert!(!r.access.is_empty());
        }
    }
}

#[test]
fn root_accepts_matrix() {
    assert!(Root::Software.accepts(HiveKind::Software));
    assert!(!Root::Software.accepts(HiveKind::System));
    assert!(Root::System.accepts(HiveKind::System));
    assert!(!Root::System.accepts(HiveKind::NtUser));
    assert!(Root::UserProfile.accepts(HiveKind::NtUser));
    assert!(Root::UserProfile.accepts(HiveKind::Default));
    assert!(!Root::UserProfile.accepts(HiveKind::UsrClass));
    assert!(Root::UsrClass.accepts(HiveKind::UsrClass));
    for r in [Root::Software, Root::System, Root::UserProfile, Root::UsrClass] {
        assert!(r.accepts(HiveKind::Unknown), "{r:?}");
        assert!(!r.accepts(HiveKind::Sam));
        assert!(!r.label().is_empty());
    }
}

#[test]
fn persistence_to_event_mapping() {
    let p = Persistence {
        timestamp: "2024-01-17 21:20:00.000".into(),
        technique: "Registry Run Key".into(),
        path: r"C:\ev\SOFTWARE".into(),
        value: r"C:\evil\u.exe --silent".into(),
        access_gained: "System".into(),
        source: String::new(),
        origin: String::new(),
        ..Default::default()
    };
    let e = faramir::windows::persistence_to_event(&p, "HOST01");
    assert_eq!(e.computer, "HOST01");
    assert_eq!(e.artifact, "windows:persistence:registry_run_key");
    assert_eq!(e.processname, "u.exe");
    assert_eq!(e.commandline.as_deref(), Some(r"C:\evil\u.exe --silent"));
    assert_eq!(e.source_file, r"C:\ev\SOFTWARE");
    assert_eq!(e.subject_username, "System");
    assert_eq!(e.timestamp, p.timestamp);
    let bare = Persistence { value: "rundll32 x".into(), technique: "COM Object Hijacking".into(), ..Default::default() };
    let e2 = faramir::windows::persistence_to_event(&bare, "H");
    assert_eq!(e2.processname, "rundll32");
    assert_eq!(e2.artifact, "windows:persistence:com_object_hijacking");
}

#[test]
fn process_name_extraction_from_real_autostart_values() {
    use faramir::windows::process_name_of;
    assert_eq!(process_name_of(r"C:\Windows\System32\OneDriveSetup.exe /thfirstsetup"), "OneDriveSetup.exe");
    assert_eq!(process_name_of(r"%ProgramFiles%\Windows Mail\wab.exe /Upgrade"), "wab.exe");
    assert_eq!(process_name_of(r#""C:\Program Files\Evil Corp\agent.exe" --silent"#), "agent.exe");
    assert_eq!(process_name_of(r"explorer.exe,C:\evil\x.exe"), "explorer.exe");
    assert_eq!(process_name_of(r"C:\Windows\system32\userinit.exe,"), "userinit.exe");
    assert_eq!(process_name_of(r"rundll32.exe C:\evil\p.dll,Run"), "rundll32.exe");
    assert_eq!(process_name_of(r"C:\evil\p.dll"), "p.dll");
    assert_eq!(process_name_of("powershell -enc AAAA"), "powershell");
    assert_eq!(process_name_of(r"/usr/bin/evil --flag"), "/usr/bin/evil");
    assert_eq!(process_name_of(r"C:\exe_tools\run.exe"), "run.exe", "folder containing 'exe' must not fool the cut");
    assert_eq!(process_name_of(""), "");
    assert_eq!(process_name_of("   "), "");
}

#[test]
fn value_helpers_on_defaults() {
    assert!(is_default_value_name(""));
    assert!(is_default_value_name("(Default)"));
    assert!(is_default_value_name("(default)"));
    assert!(!is_default_value_name("Default"));
    assert_eq!(LSA_DEFAULT_PACKAGES.len(), 11);
    assert!(BOOT_EXECUTE_DEFAULTS.contains(&"autocheck autochk *"));
    assert_eq!(STANDARD_PRINT_MONITORS.len(), 5);
}
/// The configuration of a server with handlers ASP.NET registers, and `planted` beside them.
fn iis_handlers_config(planted: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <location path="" overrideMode="Allow">
    <system.webServer>
      <handlers accessPolicy="Read, Script">
        <add name="PageHandlerFactory-Integrated-4.0" path="*.aspx" verb="GET,HEAD,POST,DEBUG" type="System.Web.UI.PageHandlerFactory" preCondition="integratedMode,runtimeVersionv4.0" />
        <add name="PageHandlerFactory-ISAPI-4.0_64bit" path="*.aspx" verb="GET,HEAD,POST,DEBUG" modules="IsapiModule" scriptProcessor="%windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll" preCondition="classicMode,runtimeVersionv4.0,bitness64" responseBufferLimit="0" />
        <add name="StaticFile" path="*" verb="*" modules="StaticFileModule,DefaultDocumentModule,DirectoryListingModule" resourceType="Either" requireAccess="Read" />
        {planted}
      </handlers>
    </system.webServer>
  </location>
</configuration>
"#
    )
}

/// A handler is a row when it brings code of its own: a .NET type, or the
/// program of a CGI, FastCGI or ISAPI handler. It is dated as a module is.
#[test]
fn the_handlers_of_iis_are_read_with_the_requests_they_answer() {
    const PLANTED: &str = r#"<add name="img" path="*.png" verb="*" type="System.Web.UI.PageHandlerFactory" />"#;
    const SITE: &str = r#"<?xml version="1.0"?>
<configuration>
  <system.webServer>
    <handlers>
      <remove name="WebDAV" />
      <add name="tap" path="status.axd" verb="GET" type="Contoso.Web.Tap, Contoso.Web" />
      <add name="php" path="*.php" verb="*" modules="FastCgiModule" scriptProcessor="C:\PHP\php-cgi.exe|-c C:\PHP\php.ini" resourceType="Either" />
    </handlers>
  </system.webServer>
  <system.web>
    <httpHandlers>
      <add verb="*" path="*.report" type="Contoso.Reports.Handler" />
    </httpHandlers>
  </system.web>
</configuration>
"#;
    let d = TempDir::new("t_iis_handlers");
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000001/applicationHost.config", &iis_handlers_config(""), 1_700_000_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000002/applicationHost.config", &iis_handlers_config(PLANTED), 1_700_200_000);
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_handlers_config(PLANTED), 1_700_300_000);
    write_at(&d, "C/inetpub/wwwroot/web.config", SITE, 1_700_400_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path));
    // the line that only gives a path to native modules, and the <remove>, are not rows
    assert_eq!(p.len(), 6, "{p:?}");
    assert!(p.iter().all(|x| x.technique == "IIS Handler" && x.access_gained == "System"));
    let row = |path: &str| p.iter().find(|x| x.path == path).unwrap_or_else(|| panic!("no row at {path}: {p:?}"));
    // what was already in the oldest copy of the history has no date
    let stock = row(r"handlers\PageHandlerFactory-Integrated-4.0 [path *.aspx, verb GET,HEAD,POST,DEBUG]");
    assert_eq!((stock.value.as_str(), stock.timestamp.as_str()), ("*.aspx -> System.Web.UI.PageHandlerFactory", ""));
    let isapi = row(r"handlers\PageHandlerFactory-ISAPI-4.0_64bit [path *.aspx, verb GET,HEAD,POST,DEBUG]");
    assert_eq!(isapi.value, r"*.aspx -> %windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll");
    // the planted one is dated by the first copy that has it
    let planted = row(r"handlers\img [path *.png, verb *]");
    // the requests it answers open the row: that is what tells it from the stock one
    assert_eq!((planted.value.as_str(), planted.timestamp.as_str()), ("*.png -> System.Web.UI.PageHandlerFactory", "2023-11-17 05:46:40.000"));
    // the handlers of a site are dated by its web.config
    let tap = row(r"handlers\tap [path status.axd, verb GET]");
    assert_eq!((tap.value.as_str(), tap.timestamp.as_str()), ("status.axd -> Contoso.Web.Tap, Contoso.Web", "2023-11-19 13:20:00.000"));
    assert!(tap.origin.ends_with("web.config"));
    // the arguments FastCGI writes after a bar are the arguments of the program
    assert_eq!(row(r"handlers\php [path *.php, verb *]").value, r"*.php -> C:\PHP\php-cgi.exe -c C:\PHP\php.ini");
    // a handler of the classic pipeline has no name: its path names it
    assert_eq!(row(r"httpHandlers\*.report [path *.report, verb *]").value, "*.report -> Contoso.Reports.Handler");
    assert!(!diag::has("ERR_WIN_IIS_CONFIG_PARSE"));
    // the modules are another technique's rows
    assert!(run_technique(TechniqueId::IisModules, &mut set, Some(&d.path)).is_empty());
    // a configuration that is not XML is said, with its own code
    let broken = TempDir::new("t_iis_handlers_broken");
    write_at(&broken, "C/inetpub/wwwroot/web.config", "<configuration><handlers>", 1_700_000_000);
    diag::clear();
    assert!(run_technique(TechniqueId::IisHandlers, &mut set, Some(&broken.path)).is_empty());
    assert!(diag::has("ERR_WIN_IIS_CONFIG_PARSE"));
    assert!(run_technique(TechniqueId::IisHandlers, &mut set, None).is_empty());
}

/// A key of ASP.NET written in the configuration is a row that says which key
/// and how long, and never the key itself.
#[test]
fn a_machine_key_written_in_the_configuration_is_said_without_the_key() {
    const KEY: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    let site = |element: &str| format!(r#"<?xml version="1.0"?><configuration><system.web>{element}</system.web></configuration>"#);
    let d = TempDir::new("t_iis_key");
    write_at(&d, "C/inetpub/wwwroot/web.config", &site(&format!(r#"<machineKey validationKey="{KEY}{KEY}" decryptionKey="{KEY}" validation="HMACSHA256" decryption="AES" />"#)), 1_700_400_000);
    write_at(&d, "C/inetpub/wwwroot/shop/web.config", &site(&format!(r#"<machineKey validationKey="{KEY}" decryptionKey="AutoGenerate,IsolateApps" />"#)), 1_700_500_000);
    // what ASP.NET does by itself, written down: not a row
    write_at(&d, "C/inetpub/wwwroot/blog/web.config", &site(r#"<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="SHA1" />"#), 1_700_600_000);
    write_at(&d, "C/inetpub/wwwroot/plain/web.config", &site(""), 1_700_600_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisMachineKey, &mut set, Some(&d.path));
    assert_eq!(p.len(), 2, "{p:?}");
    assert!(p.iter().all(|x| x.technique == "IIS Machine Key" && x.path == "machineKey"));
    let of = |folder: &str| p.iter().find(|x| x.origin.replace('\\', "/").ends_with(folder)).unwrap_or_else(|| panic!("no row of {folder}: {p:?}"));
    let both = of("wwwroot/web.config");
    assert_eq!(both.value, "machineKey: validationKey set by hand (128 characters), decryptionKey set by hand (64 characters), validation HMACSHA256, decryption AES");
    assert_eq!(both.timestamp, "2023-11-19 13:20:00.000");
    assert_eq!(of("shop/web.config").value, "machineKey: validationKey set by hand (64 characters), decryptionKey generated by ASP.NET");
    // the key is in no column of any row
    for x in &p {
        assert!(!format!("{x:?}").contains(&KEY[..16]), "{x:?}");
    }
    assert!(!diag::has("ERR_WIN_IIS_CONFIG_PARSE"));
}
/// A triage often brings `inetpub` and not `System32\inetsrv\config`: the
/// newest copy of the history is then the configuration that is read, dated by
/// the copies before it.
#[test]
fn with_no_configuration_of_iis_the_newest_copy_of_its_history_is_read() {
    const PLANTED: &str = r#"<add name="img" path="*.png" verb="*" type="System.Web.UI.PageHandlerFactory" />"#;
    let d = TempDir::new("t_iis_history_only");
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000001/applicationHost.config", &iis_handlers_config(""), 1_700_000_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000002/applicationHost.config", &iis_handlers_config(""), 1_700_100_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000010/applicationHost.config", &iis_handlers_config(PLANTED), 1_700_200_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path));
    // the newest copy by its number (10, not 2), once: the copies are not rows of their own
    assert_eq!(p.len(), 3, "{p:?}");
    assert!(p.iter().all(|x| x.origin.replace('\\', "/").ends_with("CFGHISTORY_0000000010/applicationHost.config")), "{p:?}");
    let planted = p.iter().find(|x| x.value == "*.png -> System.Web.UI.PageHandlerFactory").unwrap();
    assert_eq!(planted.timestamp, "2023-11-17 05:46:40.000");
    let stock = p.iter().find(|x| x.value == "*.aspx -> System.Web.UI.PageHandlerFactory").unwrap();
    assert_eq!(stock.timestamp, "", "in the oldest copy: before the history that is kept");
    // with the configuration itself on the volume, the history only dates
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_handlers_config(""), 1_700_300_000);
    let p = run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path));
    // (and what the newest copy has and the configuration does not was removed)
    let (live, gone): (Vec<_>, Vec<_>) = p.iter().partition(|x| x.source.is_empty());
    assert_eq!((live.len(), gone.len()), (2, 1), "{p:?}");
    assert!(live.iter().all(|x| x.origin.replace('\\', "/").ends_with("inetsrv/config/applicationHost.config")), "{p:?}");
    // the modules are read the same way
    let only = TempDir::new("t_iis_history_only_modules");
    write_at(&only, "C/inetpub/history/CFGHISTORY_0000000003/applicationHost.config", &iis_config("", ""), 1_700_000_000);
    assert_eq!(run_technique(TechniqueId::IisModules, &mut set, Some(&only.path)).len(), 4);
}
/// An entry that was added to the configuration of IIS and taken out again is
/// in no row of the configuration: the history still has it, and says between
/// which two copies it was there.
#[test]
fn an_entry_of_iis_that_was_removed_is_read_from_the_history() {
    const PLANTED: &str = r#"<add name="img" path="*.png" verb="*" type="System.Web.UI.PageHandlerFactory" />"#;
    let d = TempDir::new("t_iis_removed");
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000001/applicationHost.config", &iis_handlers_config(""), 1_700_000_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000002/applicationHost.config", &iis_handlers_config(PLANTED), 1_700_100_000);
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000003/applicationHost.config", &iis_handlers_config(""), 1_700_200_000);
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_handlers_config(""), 1_700_300_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path));
    assert_eq!(p.len(), 3, "{p:?}");
    let gone: Vec<_> = p.iter().filter(|x| x.source == "deleted").collect();
    assert_eq!(gone.len(), 1, "{p:?}");
    let g = gone[0];
    assert_eq!(g.value, "*.png -> System.Web.UI.PageHandlerFactory");
    assert_eq!(g.timestamp, "2023-11-16 02:00:00.000", "written by the first copy that has it");
    assert!(g.path.starts_with("removed by 2023-11-17 05:46:40: handlers\\img [path *.png"), "{}", g.path);
    assert_eq!((g.recovered_from.as_str(), g.confidence.as_str()), ("iis_history:CFGHISTORY_0000000002", "high"));
    assert!(g.origin.replace('\\', "/").ends_with("CFGHISTORY_0000000002/applicationHost.config"), "{}", g.origin);
    assert!(p.iter().filter(|x| x.source.is_empty()).all(|x| x.recovered_from.is_empty() && x.confidence.is_empty()));
    // in the last copy and not in the configuration: gone by the time the configuration was written
    write_at(&d, "C/inetpub/history/CFGHISTORY_0000000003/applicationHost.config", &iis_handlers_config(PLANTED), 1_700_200_000);
    let p = run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path));
    let g = p.iter().find(|x| x.source == "deleted").unwrap();
    assert!(g.path.starts_with("removed by 2023-11-18 09:33:20: "), "{}", g.path);
    assert_eq!(g.recovered_from, "iis_history:CFGHISTORY_0000000003");
    // a module, the same way
    let m = TempDir::new("t_iis_removed_module");
    write_at(&m, "C/inetpub/history/CFGHISTORY_0000000001/applicationHost.config", &iis_config("", ""), 1_700_000_000);
    write_at(&m, "C/inetpub/history/CFGHISTORY_0000000002/applicationHost.config", &iis_config(r#"<add name="Tap" image="C:\ProgramData\tap.dll" />"#, ""), 1_700_100_000);
    write_at(&m, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_config("", ""), 1_700_300_000);
    let p = run_technique(TechniqueId::IisModules, &mut set, Some(&m.path));
    let gone: Vec<_> = p.iter().filter(|x| x.source == "deleted").collect();
    assert_eq!(gone.len(), 1, "{p:?}");
    assert_eq!((gone[0].value.as_str(), gone[0].timestamp.as_str()), (r"C:\ProgramData\tap.dll", "2023-11-16 02:00:00.000"));
    assert!(gone[0].path.starts_with("removed by 2023-11-18 09:33:20: "), "{}", gone[0].path);
}

/// A site served from a folder that is not under `inetpub` is found by what
/// the configuration says of it, on its drive or on another one of the evidence.
#[test]
fn the_web_config_of_a_site_outside_inetpub_is_found_by_the_configuration() {
    const SITES: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1"><application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" /></application></site>
      <site name="shop" id="2"><application path="/"><virtualDirectory path="/" physicalPath="D:\sites\shop" /></application></site>
      <site name="intranet" id="3"><application path="/"><virtualDirectory path="/" physicalPath="C:\web\intranet" /></application></site>
      <site name="share" id="4"><application path="/"><virtualDirectory path="/" physicalPath="\\files\web" /></application></site>
      <site name="gone" id="5"><application path="/"><virtualDirectory path="/" physicalPath="E:\nothing" /></application></site>
    </sites>
  </system.applicationHost>
</configuration>"#;
    let site = |path: &str| format!(r#"<configuration><system.webServer><handlers><add name="x" path="{path}" verb="*" type="System.Web.UI.PageHandlerFactory" /></handlers></system.webServer></configuration>"#);
    assert_eq!(
        faramir::windows::techniques::iis_site_folders_of(SITES),
        vec![
            (None, vec!["inetpub".to_string(), "wwwroot".to_string()]),
            (Some('d'), vec!["sites".to_string(), "shop".to_string()]),
            (Some('c'), vec!["web".to_string(), "intranet".to_string()]),
            (Some('e'), vec!["nothing".to_string()]),
        ]
    );
    let d = TempDir::new("t_iis_sites_elsewhere");
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", SITES, 1_700_000_000);
    write_at(&d, "C/inetpub/wwwroot/web.config", &site("*.one"), 1_700_100_000);
    write_at(&d, "D/sites/shop/Web.config", &site("*.two"), 1_700_200_000);
    write_at(&d, "C/web/intranet/app/web.config", &site("*.three"), 1_700_300_000);
    // (a web.config nobody serves is not read)
    write_at(&d, "C/Users/bob/source/web.config", &site("*.four"), 1_700_300_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path));
    let mut said: Vec<(&str, &str)> = p.iter().map(|x| (x.value.split(" -> ").next().unwrap(), x.timestamp.as_str())).collect();
    said.sort();
    assert_eq!(said, [("*.one", "2023-11-16 02:00:00.000"), ("*.three", "2023-11-18 09:33:20.000"), ("*.two", "2023-11-17 05:46:40.000")], "{p:?}");
}

/// `machine.config` and the global `web.config` of the .NET Framework are read
/// on a volume that has IIS, and not on one that does not.
#[test]
fn the_configuration_of_the_framework_is_read_where_there_is_iis() {
    const GLOBAL: &str = r#"<configuration><system.web><httpHandlers><add path="*.aspx" verb="*" type="System.Web.UI.PageHandlerFactory" validate="True" /><add path="*.jpg" verb="*" type="System.Web.UI.PageHandlerFactory" /></httpHandlers></system.web></configuration>"#;
    const MACHINE: &str = r#"<configuration><system.web><machineKey validationKey="0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" decryptionKey="AutoGenerate,IsolateApps" validation="SHA1" /></system.web></configuration>"#;
    let d = TempDir::new("t_iis_framework");
    write_at(&d, "C/Windows/Microsoft.NET/Framework64/v4.0.30319/Config/web.config", GLOBAL, 1_700_100_000);
    write_at(&d, "C/Windows/Microsoft.NET/Framework64/v4.0.30319/Config/machine.config", MACHINE, 1_700_200_000);
    diag::clear();
    let mut set = HiveSet::empty();
    assert!(run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path)).is_empty(), "no IIS on the volume");
    assert!(run_technique(TechniqueId::IisMachineKey, &mut set, Some(&d.path)).is_empty());
    write_at(&d, "C/Windows/System32/inetsrv/config/applicationHost.config", &iis_handlers_config(""), 1_700_000_000);
    let p = run_technique(TechniqueId::IisHandlers, &mut set, Some(&d.path));
    let of_framework: Vec<_> = p.iter().filter(|x| x.origin.replace('\\', "/").ends_with("Framework64/v4.0.30319/Config/web.config")).collect();
    assert_eq!(of_framework.len(), 2, "{p:?}");
    assert!(of_framework.iter().all(|x| x.timestamp == "2023-11-16 02:00:00.000"), "dated by the file");
    assert!(of_framework.iter().any(|x| x.value == "*.jpg -> System.Web.UI.PageHandlerFactory"));
    let k = run_technique(TechniqueId::IisMachineKey, &mut set, Some(&d.path));
    assert_eq!(k.len(), 1, "{k:?}");
    assert!(k[0].origin.to_lowercase().ends_with("machine.config") && k[0].value.contains("validationKey set by hand (64 characters)") && !k[0].value.contains("0123456789ABCDEF"), "{k:?}");
    assert_eq!(k[0].timestamp, "2023-11-17 05:46:40.000");
}
/// A managed module of the classic pipeline (`system.web\httpModules`) is read
/// as one of the integrated pipeline is, and is told from it by its place.
#[test]
fn the_modules_of_the_classic_pipeline_are_read() {
    const SITE: &str = r#"<configuration>
  <system.web><httpModules><add name="Session" type="System.Web.SessionState.SessionStateModule" /><add name="Tap" type="Contoso.Web.Tap, Contoso.Web" /></httpModules></system.web>
  <system.webServer><modules><add name="Tap" type="Contoso.Web.Tap, Contoso.Web" /></modules></system.webServer>
</configuration>"#;
    let d = TempDir::new("t_iis_httpmodules");
    write_at(&d, "C/inetpub/wwwroot/web.config", SITE, 1_700_000_000);
    diag::clear();
    let mut set = HiveSet::empty();
    let p = run_technique(TechniqueId::IisModules, &mut set, Some(&d.path));
    let mut said: Vec<(&str, &str)> = p.iter().map(|x| (x.path.as_str(), x.value.as_str())).collect();
    said.sort();
    assert_eq!(said, [(r"httpModules\Session", "System.Web.SessionState.SessionStateModule"), (r"httpModules\Tap", "Contoso.Web.Tap, Contoso.Web"), (r"modules\Tap", "Contoso.Web.Tap, Contoso.Web")], "{p:?}");
}
