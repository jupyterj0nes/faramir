//! Every Windows persistence technique, with its registry roots declared explicitly.
//!
//! A registry path only makes sense relative to the hive it lives in:
//! `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` exists under the root of
//! `NTUSER.DAT` (HKCU), while the same autostart in the `SOFTWARE` hive is
//! `Microsoft\Windows\CurrentVersion\Run` (the hive *is* HKLM\SOFTWARE).
//! Each [`KeyRoot`] therefore names the [`Root`] it applies to and the engine
//! only tries it against hives of that kind (or of unknown kind, so renamed
//! hives never lose detections).

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use chrono::Utc;
use nt_hive2::{KeyNode, KeyValue, RegistryValue, SubPath};
use walkdir::WalkDir;

use super::diag;
use super::hives::{classify_hive, discover_hives, open_hive, HiveFile, HiveInfo, HiveKind, OpenedHive, RecoveryReport};
use crate::errors::FaramirError;

pub const FORMAT_DATE: &str = "%Y-%m-%d %H:%M:%S%.3f";

// ─── Data model ─────────────────────────────────────────────────────────────

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Persistence {
    pub timestamp: String,
    pub technique: String,
    pub path: String,
    pub value: String,
    pub access_gained: String,
    /// Empty for the live volume; `vss:<store>:<created>` when the finding
    /// comes from a Volume Shadow Copy and is no longer present live.
    pub source: String,
    /// File the finding was read from (hive, task XML, profile…), stamped by the engine.
    pub origin: String,
    /// How sure a finding that is no longer on the live system is (`high`,
    /// `medium`, `low`); empty for a live one.
    pub confidence: String,
    /// Where a finding that is no longer on the live system was found
    /// (`hive_cell:0x9bc0b8`, `mft_record:1234`); empty for a live one.
    pub recovered_from: String,
}

/// Logical registry root a key path is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Root {
    /// HKLM\SOFTWARE  (hive file `SOFTWARE`)
    Software,
    /// HKLM\SYSTEM    (hive file `SYSTEM`)
    System,
    /// HKCU / HKU\.DEFAULT (hive files `NTUSER.DAT`, `DEFAULT`)
    UserProfile,
    /// HKCU\Software\Classes (hive file `UsrClass.dat`)
    UsrClass,
}

impl Root {
    pub fn label(&self) -> &'static str {
        match self {
            Root::Software => "HKLM\\SOFTWARE",
            Root::System => "HKLM\\SYSTEM",
            Root::UserProfile => "HKCU",
            Root::UsrClass => "HKCU\\Software\\Classes",
        }
    }

    /// Can a hive of `kind` be scanned with paths relative to this root?
    pub fn accepts(&self, kind: HiveKind) -> bool {
        if kind == HiveKind::Unknown {
            return true;
        }
        match self {
            Root::Software => kind == HiveKind::Software,
            Root::System => kind == HiveKind::System,
            Root::UserProfile => kind.is_user_profile(),
            Root::UsrClass => kind == HiveKind::UsrClass,
        }
    }
}

/// A registry key path relative to a [`Root`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRoot {
    pub root: Root,
    pub path: &'static str,
    pub access: &'static str,
}

const fn kr(root: Root, path: &'static str, access: &'static str) -> KeyRoot {
    KeyRoot { root, path, access }
}

// ─── Key tables ─────────────────────────────────────────────────────────────

pub const RUN_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "User"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Run", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "System"),
];
pub const RUNONCE_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "User"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\RunOnce", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "System"),
];
pub const RUNEX_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunEx", "User"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\RunEx", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunEx", "System"),
];
pub const RUNONCEEX_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", "User"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\RunOnceEx", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx", "System"),
];
pub const IFEO_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "System"),
];
pub const AEDEBUG_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\AeDebug", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug", "System"),
];
pub const WER_HANGS_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows\Windows Error Reporting\Hangs", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs", "User"),
];
pub const CMD_AUTORUN_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"Software\Microsoft\Command Processor", "User"),
    kr(Root::Software, r"Microsoft\Command Processor", "System"),
];
pub const EXPLORER_WINDOWS_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "User"),
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Windows", "System"),
];
pub const WINLOGON_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "User"),
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Winlogon", "System"),
];
pub const APP_PATHS_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", "User"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\App Paths", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\App Paths", "System"),
];
pub const GP_EXTENSIONS_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions", "User"),
];
pub const CHM_HELPER_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"Software\Microsoft\HtmlHelp Author", "User"),
    kr(Root::Software, r"Microsoft\HtmlHelp Author", "System"),
];
pub const TASKCACHE_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks", "System"),
];
pub const ENVIRONMENT_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"Environment", "User"),
];
pub const HHCTRL_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Classes\CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32", "System"),
    kr(Root::Software, r"Classes\Wow6432Node\CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32", "System"),
    kr(Root::UserProfile, r"Software\Classes\CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32", "User"),
    kr(Root::UsrClass, r"CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32", "User"),
];
pub const APPINIT_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Windows", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "System"),
];
pub const ACTIVE_SETUP_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Active Setup\Installed Components", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Active Setup\Installed Components", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Active Setup\Installed Components", "User"),
];
pub const SCREENSAVER_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"Control Panel\Desktop", "User"),
];
pub const SILENT_PROCESS_EXIT_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "System"),
];
pub const COM_CLSID_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"Software\Classes\CLSID", "User"),
    kr(Root::UsrClass, r"CLSID", "User"),
];
pub const NETSH_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\NetSh", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\NetSh", "System"),
];
/// SYSTEM-hive techniques resolve `ControlSetNNN` first; these are the sub paths.
pub const SYSTEM_ONLY: &[KeyRoot] = &[kr(Root::System, "", "System")];

// ─── Key tables added after the IRFlow / Autoruns comparison ────────────────

pub const POLICIES_RUN_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "User"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "System"),
];
pub const SHELL_FOLDERS_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", "User"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", "System"),
];
pub const SSODL_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad", "System"),
];
pub const WINLOGON_NOTIFY_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Winlogon\Notify", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify", "System"),
];
pub const CREDENTIAL_PROVIDER_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Authentication\Credential Providers", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers", "System"),
];
pub const COM_TREATAS_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"Software\Classes\CLSID", "User"),
    kr(Root::UsrClass, r"CLSID", "User"),
    kr(Root::Software, r"Classes\CLSID", "System"),
    kr(Root::Software, r"Classes\Wow6432Node\CLSID", "System"),
];
pub const GPO_SCRIPT_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Startup", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Shutdown", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Scripts\Startup", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Scripts\Shutdown", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Logon", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Logoff", "User"),
];
/// Classes roots for file-association and shell-extension hijacks (ProgIDs are joined at run time).
pub const CLASSES_ROOTS: &[KeyRoot] = &[
    kr(Root::UsrClass, "", "User"),
    kr(Root::UserProfile, r"Software\Classes", "User"),
    kr(Root::Software, r"Classes", "System"),
    kr(Root::Software, r"Classes\Wow6432Node", "System"),
];
pub const OFFICE_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Office", "User"),
    kr(Root::Software, r"Microsoft\Office", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Office", "System"),
];
pub const EXPLORER_HOOK_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", "System"),
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", "User"),
];
pub const BROWSER_POLICY_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Policies\Google\Chrome\ExtensionInstallForcelist", "System"),
    kr(Root::Software, r"Policies\Microsoft\Edge\ExtensionInstallForcelist", "System"),
    kr(Root::Software, r"Policies\BraveSoftware\Brave\ExtensionInstallForcelist", "System"),
    kr(Root::Software, r"Policies\Chromium\ExtensionInstallForcelist", "System"),
    kr(Root::Software, r"Policies\Mozilla\Firefox\Extensions\Install", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\Chromium\ExtensionInstallForcelist", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install", "User"),
];
pub const BROWSER_POLICY_SETTINGS_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Policies\Google\Chrome\ExtensionSettings", "System"),
    kr(Root::Software, r"Policies\Microsoft\Edge\ExtensionSettings", "System"),
    kr(Root::Software, r"Policies\Mozilla\Firefox\ExtensionSettings", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\Google\Chrome\ExtensionSettings", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\Microsoft\Edge\ExtensionSettings", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Policies\Mozilla\Firefox\ExtensionSettings", "User"),
];
pub const BROWSER_EXTERNAL_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Google\Chrome\Extensions", "System"),
    kr(Root::Software, r"Wow6432Node\Google\Chrome\Extensions", "System"),
    kr(Root::Software, r"Microsoft\Edge\Extensions", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Edge\Extensions", "System"),
    kr(Root::UserProfile, r"SOFTWARE\Google\Chrome\Extensions", "User"),
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Edge\Extensions", "User"),
];

// ─── Key tables added after the second pass over ATT&CK, Autoruns and PersistenceSniper ────

pub const APP_SHIM_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB", "System"),
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom", "System"),
];
pub const TELEMETRY_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController", "System"),
];
pub const AMSI_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\AMSI\Providers", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\AMSI\Providers", "System"),
];
pub const OFFICE_TEST_ROOTS: &[KeyRoot] = &[
    kr(Root::UserProfile, r"SOFTWARE\Microsoft\Office test\Special\Perf", "User"),
    kr(Root::Software, r"Microsoft\Office test\Special\Perf", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Office test\Special\Perf", "System"),
];
pub const DOTNET_DEBUGGER_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\.NETFramework", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\.NETFramework", "System"),
];
pub const CODEC_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Drivers32", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32", "System"),
];
pub const FONT_DRIVER_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Font Drivers", "System"),
];
pub const MSDTC_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\MSDTC\MTxOCI", "System"),
];
pub const DISK_CLEANUP_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches", "System"),
    kr(Root::Software, r"Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches", "System"),
];
pub const ACCESSIBILITY_ROOTS: &[KeyRoot] = &[
    kr(Root::Software, r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs", "System"),
];

// ─── Technique catalogue ────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TechniqueId {
    Run,
    RunOnce,
    RunEx,
    RunOnceEx,
    ImageFileExecutionOptions,
    NldpDllOverridePath,
    AeDebug,
    WerFaultHangs,
    CmdAutorun,
    ExplorerLoad,
    WinlogonUserinit,
    WinlogonShell,
    TerminalProfileStartOnUserLogin,
    AppCertDlls,
    AppPaths,
    ServiceDlls,
    GpExtensionDlls,
    WinlogonMpNotify,
    ChmHelperDll,
    StartupPrograms,
    ScheduledTasks,
    /// Not in the registry: the WMI repository (`wmi`).
    WmiSubscriptions,
    WindowsServices,
    UserInitMprScript,
    HhCtrlHijacking,
    AppInitDlls,
    LsaPackages,
    BootExecute,
    ActiveSetup,
    Screensaver,
    SilentProcessExit,
    ComHijacking,
    PrintMonitors,
    TimeProviders,
    NetshHelperDlls,
    PowerShellProfiles,
    // ── added after the IRFlow / Autoruns comparison ──
    PoliciesRun,
    StartupFolderRedirect,
    ShellServiceObjectDelayLoad,
    SecurityProviders,
    WinlogonNotify,
    NetworkProviders,
    CredentialProviders,
    TerminalServerPrograms,
    CorProfiler,
    ComTreatAs,
    GpoScripts,
    FileAssociations,
    OfficeAddins,
    ShellExtensions,
    ServiceFailureCommand,
    SafeBootAlternateShell,
    BrowserExtensions,
    // ── added after the second pass over ATT&CK, Autoruns and PersistenceSniper ──
    ApplicationShims,
    PrintProcessors,
    TelemetryController,
    WinlogonExtras,
    ServerPluginDlls,
    AutodialDll,
    AmsiProviders,
    OfficeTest,
    OutlookPersistence,
    BootVerificationProgram,
    DotNetDebugger,
    AccessibilityTools,
    WinsockProviders,
    CodecDrivers,
    FontDrivers,
    PerformanceCounterDlls,
    MsdtcLibraries,
    DiskCleanupHandlers,
    /// The modules IIS loads into its worker processes, read from `applicationHost.config`.
    IisModules,
    /// The handlers of IIS that bring code of their own, read from `applicationHost.config` and each `web.config`.
    IisHandlers,
    /// The keys of ASP.NET written in the configuration of IIS (`machineKey`).
    IisMachineKey,
    /// The jobs of the BITS queue, read from its files (see `windows::bits`).
    BitsJobs,
    /// Deleted keys/values recovered from free hive cells (see `windows::deleted`).
    DeletedRegistry,
}

impl TechniqueId {
    pub const ALL: [TechniqueId; 76] = [
        TechniqueId::Run,
        TechniqueId::RunOnce,
        TechniqueId::RunEx,
        TechniqueId::RunOnceEx,
        TechniqueId::ImageFileExecutionOptions,
        TechniqueId::NldpDllOverridePath,
        TechniqueId::AeDebug,
        TechniqueId::WerFaultHangs,
        TechniqueId::CmdAutorun,
        TechniqueId::ExplorerLoad,
        TechniqueId::WinlogonUserinit,
        TechniqueId::WinlogonShell,
        TechniqueId::TerminalProfileStartOnUserLogin,
        TechniqueId::AppCertDlls,
        TechniqueId::AppPaths,
        TechniqueId::ServiceDlls,
        TechniqueId::GpExtensionDlls,
        TechniqueId::WinlogonMpNotify,
        TechniqueId::ChmHelperDll,
        TechniqueId::StartupPrograms,
        TechniqueId::ScheduledTasks,
        TechniqueId::WmiSubscriptions,
        TechniqueId::WindowsServices,
        TechniqueId::UserInitMprScript,
        TechniqueId::HhCtrlHijacking,
        TechniqueId::AppInitDlls,
        TechniqueId::LsaPackages,
        TechniqueId::BootExecute,
        TechniqueId::ActiveSetup,
        TechniqueId::Screensaver,
        TechniqueId::SilentProcessExit,
        TechniqueId::ComHijacking,
        TechniqueId::PrintMonitors,
        TechniqueId::TimeProviders,
        TechniqueId::NetshHelperDlls,
        TechniqueId::PowerShellProfiles,
        TechniqueId::PoliciesRun,
        TechniqueId::StartupFolderRedirect,
        TechniqueId::ShellServiceObjectDelayLoad,
        TechniqueId::SecurityProviders,
        TechniqueId::WinlogonNotify,
        TechniqueId::NetworkProviders,
        TechniqueId::CredentialProviders,
        TechniqueId::TerminalServerPrograms,
        TechniqueId::CorProfiler,
        TechniqueId::ComTreatAs,
        TechniqueId::GpoScripts,
        TechniqueId::FileAssociations,
        TechniqueId::OfficeAddins,
        TechniqueId::ShellExtensions,
        TechniqueId::ServiceFailureCommand,
        TechniqueId::SafeBootAlternateShell,
        TechniqueId::BrowserExtensions,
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
        TechniqueId::WinsockProviders,
        TechniqueId::CodecDrivers,
        TechniqueId::FontDrivers,
        TechniqueId::PerformanceCounterDlls,
        TechniqueId::MsdtcLibraries,
        TechniqueId::DiskCleanupHandlers,
        TechniqueId::IisModules,
        TechniqueId::IisHandlers,
        TechniqueId::IisMachineKey,
        TechniqueId::BitsJobs,
        TechniqueId::DeletedRegistry,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            TechniqueId::Run => "Registry Run Key",
            TechniqueId::RunOnce => "Registry RunOnce Key",
            TechniqueId::RunEx => "Registry RunEx Key",
            TechniqueId::RunOnceEx => "Registry RunOnceEx Key",
            TechniqueId::ImageFileExecutionOptions => "Image file execution options",
            TechniqueId::NldpDllOverridePath => "Natural Language Development Platform 6 DLL Override Path",
            TechniqueId::AeDebug => "AEDebug Custom Debugger",
            TechniqueId::WerFaultHangs => "Windows Error Reporting Debugger",
            TechniqueId::CmdAutorun => "Command Processor AutoRun key",
            TechniqueId::ExplorerLoad => "Explorer Load Property",
            TechniqueId::WinlogonUserinit => "Winlogon Userinit Property",
            TechniqueId::WinlogonShell => "Winlogon shell Property",
            TechniqueId::TerminalProfileStartOnUserLogin => "Windows Terminal startOnUserLogin",
            TechniqueId::AppCertDlls => "AppCertDlls properties.",
            TechniqueId::AppPaths => "App Paths",
            TechniqueId::ServiceDlls => "ServiceDll Hijacking",
            TechniqueId::GpExtensionDlls => "Group Policy Extension DLL",
            TechniqueId::WinlogonMpNotify => "MPNotify",
            TechniqueId::ChmHelperDll => "CHMHelperDll",
            TechniqueId::StartupPrograms => "Startup Folder",
            TechniqueId::ScheduledTasks => "Scheduled Task",
            TechniqueId::WmiSubscriptions => "WMI Event Subscription",
            TechniqueId::WindowsServices => "Windows Service",
            TechniqueId::UserInitMprScript => "User Init Mpr Logon Script",
            TechniqueId::HhCtrlHijacking => "Hijacking of hhctrl.ocx",
            TechniqueId::AppInitDlls => "AppInit DLLs",
            TechniqueId::LsaPackages => "LSA Packages",
            TechniqueId::BootExecute => "Boot Execute",
            TechniqueId::ActiveSetup => "Active Setup StubPath",
            TechniqueId::Screensaver => "Screensaver",
            TechniqueId::SilentProcessExit => "Silent Process Exit Monitor",
            TechniqueId::ComHijacking => "COM Object Hijacking",
            TechniqueId::PrintMonitors => "Print Monitor DLL",
            TechniqueId::TimeProviders => "Time Provider DLL",
            TechniqueId::NetshHelperDlls => "Netsh Helper DLL",
            TechniqueId::PowerShellProfiles => "PowerShell Profile Script",
            TechniqueId::PoliciesRun => "Policies Explorer Run Key",
            TechniqueId::StartupFolderRedirect => "Startup Folder Redirect",
            TechniqueId::ShellServiceObjectDelayLoad => "ShellServiceObjectDelayLoad",
            TechniqueId::SecurityProviders => "Security Support Provider",
            TechniqueId::WinlogonNotify => "Winlogon Notify DLL",
            TechniqueId::NetworkProviders => "Network Provider DLL",
            TechniqueId::CredentialProviders => "Credential Provider",
            TechniqueId::TerminalServerPrograms => "Terminal Server Startup Program",
            TechniqueId::CorProfiler => ".NET COR_PROFILER",
            TechniqueId::ComTreatAs => "COM TreatAs Redirect",
            TechniqueId::GpoScripts => "Group Policy Script",
            TechniqueId::FileAssociations => "File Association Hijack",
            TechniqueId::OfficeAddins => "Office Add-in",
            TechniqueId::ShellExtensions => "Shell Extension / BHO",
            TechniqueId::ServiceFailureCommand => "Service Failure Command",
            TechniqueId::SafeBootAlternateShell => "SafeBoot AlternateShell",
            TechniqueId::BrowserExtensions => "Browser Extension",
            TechniqueId::ApplicationShims => "Application Shim Database",
            TechniqueId::PrintProcessors => "Print Processor DLL",
            TechniqueId::TelemetryController => "Telemetry Controller Command",
            TechniqueId::WinlogonExtras => "Winlogon Helper Program",
            TechniqueId::ServerPluginDlls => "Server Plugin DLL",
            TechniqueId::AutodialDll => "Winsock Autodial DLL",
            TechniqueId::AmsiProviders => "AMSI Provider",
            TechniqueId::OfficeTest => "Office Test DLL",
            TechniqueId::OutlookPersistence => "Outlook Home Page or Macro",
            TechniqueId::BootVerificationProgram => "Boot Verification Program",
            TechniqueId::DotNetDebugger => "DotNet Managed Debugger",
            TechniqueId::AccessibilityTools => "Accessibility Tool",
            TechniqueId::WinsockProviders => "Winsock Provider DLL",
            TechniqueId::CodecDrivers => "Codec or Media Driver",
            TechniqueId::FontDrivers => "Font Driver",
            TechniqueId::PerformanceCounterDlls => "Performance Counter DLL",
            TechniqueId::MsdtcLibraries => "MSDTC Oracle Library",
            TechniqueId::DiskCleanupHandlers => "Disk Cleanup Handler",
            TechniqueId::IisModules => "IIS Module",
            TechniqueId::IisHandlers => "IIS Handler",
            TechniqueId::IisMachineKey => "IIS Machine Key",
            TechniqueId::BitsJobs => "BITS Job",
            TechniqueId::DeletedRegistry => "Deleted Registry Persistence",
        }
    }

    /// Registry roots the technique reads (empty for filesystem-only techniques).
    pub fn roots(&self) -> &'static [KeyRoot] {
        match self {
            TechniqueId::Run => RUN_ROOTS,
            TechniqueId::RunOnce => RUNONCE_ROOTS,
            TechniqueId::RunEx => RUNEX_ROOTS,
            TechniqueId::RunOnceEx => RUNONCEEX_ROOTS,
            TechniqueId::ImageFileExecutionOptions => IFEO_ROOTS,
            TechniqueId::NldpDllOverridePath => SYSTEM_ONLY,
            TechniqueId::AeDebug => AEDEBUG_ROOTS,
            TechniqueId::WerFaultHangs => WER_HANGS_ROOTS,
            TechniqueId::CmdAutorun => CMD_AUTORUN_ROOTS,
            TechniqueId::ExplorerLoad => EXPLORER_WINDOWS_ROOTS,
            TechniqueId::WinlogonUserinit => WINLOGON_ROOTS,
            TechniqueId::WinlogonShell => WINLOGON_ROOTS,
            TechniqueId::TerminalProfileStartOnUserLogin => &[],
            TechniqueId::AppCertDlls => SYSTEM_ONLY,
            TechniqueId::AppPaths => APP_PATHS_ROOTS,
            TechniqueId::ServiceDlls => SYSTEM_ONLY,
            TechniqueId::GpExtensionDlls => GP_EXTENSIONS_ROOTS,
            TechniqueId::WinlogonMpNotify => WINLOGON_ROOTS,
            TechniqueId::ChmHelperDll => CHM_HELPER_ROOTS,
            TechniqueId::StartupPrograms => &[],
            TechniqueId::ScheduledTasks => TASKCACHE_ROOTS,
            TechniqueId::WmiSubscriptions => &[],
            TechniqueId::WindowsServices => SYSTEM_ONLY,
            TechniqueId::UserInitMprScript => ENVIRONMENT_ROOTS,
            TechniqueId::HhCtrlHijacking => HHCTRL_ROOTS,
            TechniqueId::AppInitDlls => APPINIT_ROOTS,
            TechniqueId::LsaPackages => SYSTEM_ONLY,
            TechniqueId::BootExecute => SYSTEM_ONLY,
            TechniqueId::ActiveSetup => ACTIVE_SETUP_ROOTS,
            TechniqueId::Screensaver => SCREENSAVER_ROOTS,
            TechniqueId::SilentProcessExit => SILENT_PROCESS_EXIT_ROOTS,
            TechniqueId::ComHijacking => COM_CLSID_ROOTS,
            TechniqueId::PrintMonitors => SYSTEM_ONLY,
            TechniqueId::TimeProviders => SYSTEM_ONLY,
            TechniqueId::NetshHelperDlls => NETSH_ROOTS,
            TechniqueId::PowerShellProfiles => &[],
            TechniqueId::PoliciesRun => POLICIES_RUN_ROOTS,
            TechniqueId::StartupFolderRedirect => SHELL_FOLDERS_ROOTS,
            TechniqueId::ShellServiceObjectDelayLoad => SSODL_ROOTS,
            TechniqueId::SecurityProviders => SYSTEM_ONLY,
            TechniqueId::WinlogonNotify => WINLOGON_NOTIFY_ROOTS,
            TechniqueId::NetworkProviders => SYSTEM_ONLY,
            TechniqueId::CredentialProviders => CREDENTIAL_PROVIDER_ROOTS,
            TechniqueId::TerminalServerPrograms => SYSTEM_ONLY,
            TechniqueId::CorProfiler => ENVIRONMENT_ROOTS,
            TechniqueId::ComTreatAs => COM_TREATAS_ROOTS,
            TechniqueId::GpoScripts => GPO_SCRIPT_ROOTS,
            TechniqueId::FileAssociations => CLASSES_ROOTS,
            TechniqueId::OfficeAddins => OFFICE_ROOTS,
            TechniqueId::ShellExtensions => EXPLORER_HOOK_ROOTS,
            TechniqueId::ServiceFailureCommand => SYSTEM_ONLY,
            TechniqueId::SafeBootAlternateShell => SYSTEM_ONLY,
            TechniqueId::BrowserExtensions => BROWSER_POLICY_ROOTS,
            TechniqueId::ApplicationShims => APP_SHIM_ROOTS,
            TechniqueId::PrintProcessors => SYSTEM_ONLY,
            TechniqueId::TelemetryController => TELEMETRY_ROOTS,
            TechniqueId::WinlogonExtras => WINLOGON_ROOTS,
            TechniqueId::ServerPluginDlls => SYSTEM_ONLY,
            TechniqueId::AutodialDll => SYSTEM_ONLY,
            TechniqueId::AmsiProviders => AMSI_ROOTS,
            TechniqueId::OfficeTest => OFFICE_TEST_ROOTS,
            TechniqueId::OutlookPersistence => OFFICE_ROOTS,
            TechniqueId::BootVerificationProgram => SYSTEM_ONLY,
            TechniqueId::DotNetDebugger => DOTNET_DEBUGGER_ROOTS,
            TechniqueId::AccessibilityTools => ACCESSIBILITY_ROOTS,
            TechniqueId::WinsockProviders => SYSTEM_ONLY,
            TechniqueId::CodecDrivers => CODEC_ROOTS,
            TechniqueId::FontDrivers => FONT_DRIVER_ROOTS,
            TechniqueId::PerformanceCounterDlls => SYSTEM_ONLY,
            TechniqueId::MsdtcLibraries => MSDTC_ROOTS,
            TechniqueId::DiskCleanupHandlers => DISK_CLEANUP_ROOTS,
            TechniqueId::IisModules => &[],
            TechniqueId::IisHandlers => &[],
            TechniqueId::IisMachineKey => &[],
            TechniqueId::BitsJobs => &[],
            TechniqueId::DeletedRegistry => &[],
        }
    }

    pub fn is_registry_based(&self) -> bool {
        !self.roots().is_empty() || *self == TechniqueId::DeletedRegistry
    }

    /// Hive kinds this technique can read something from.
    pub fn hive_kinds(&self) -> Vec<HiveKind> {
        let mut kinds = Vec::new();
        for r in self.roots() {
            for k in HiveKind::ALL {
                if k != HiveKind::Unknown && r.root.accepts(k) && !kinds.contains(&k) {
                    kinds.push(k);
                }
            }
        }
        kinds
    }
}

// ─── Hive set (opened lazily, each hive once) ───────────────────────────────

enum HiveState {
    Unopened,
    Open(Box<OpenedHive>),
    Failed,
}

struct HiveEntry {
    info: HiveInfo,
    state: HiveState,
    /// The damaged cells of this hive were already looked for.
    repair_tried: bool,
}

/// The hives of one evidence target. Hives are opened (and their logs
/// replayed) once, on first use, and shared by every technique.
pub struct HiveSet {
    entries: Vec<HiveEntry>,
}

impl HiveSet {
    pub fn new(infos: Vec<HiveInfo>) -> Self {
        HiveSet {
            entries: infos
                .into_iter()
                .map(|info| HiveEntry {
                    info,
                    state: HiveState::Unopened,
                    repair_tried: false,
                })
                .collect(),
        }
    }

    pub fn empty() -> Self {
        HiveSet { entries: Vec::new() }
    }

    /// Walk a directory (or take a single file) and queue every hive found.
    pub fn discover(root: &Path) -> Self {
        Self::new(discover_hives(root))
    }

    /// Queue explicit files; classification failures are recorded and skipped.
    pub fn from_paths(paths: &[PathBuf], evidence_root: &Path) -> Self {
        let mut infos = Vec::new();
        for p in paths {
            if let Ok(info) = classify_hive(p, evidence_root) {
                infos.push(info);
            }
        }
        Self::new(infos)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn infos(&self) -> Vec<&HiveInfo> {
        self.entries.iter().map(|e| &e.info).collect()
    }

    pub fn kinds(&self) -> Vec<HiveKind> {
        self.entries.iter().map(|e| e.info.kind).collect()
    }

    pub fn indices_for(&self, root: Root) -> Vec<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| root.accepts(e.info.kind))
            .map(|(i, _)| i)
            .collect()
    }

    /// Open (once) and return the hive at `idx`.
    pub fn open(&mut self, idx: usize) -> Option<(&HiveInfo, &mut HiveFile)> {
        let entry = self.entries.get_mut(idx)?;
        if matches!(entry.state, HiveState::Unopened) {
            entry.state = match open_hive(&entry.info) {
                Ok(o) => HiveState::Open(Box::new(o)),
                Err(_) => HiveState::Failed,
            };
        }
        match &mut entry.state {
            HiveState::Open(o) => Some((&entry.info, &mut o.hive)),
            _ => None,
        }
    }

    /// A technique stopped on the hive at `idx`: what the reader cannot read is
    /// taken out of a copy of the hive held in memory (see [`super::repair`]),
    /// and the hive is read from that copy from here on. Done once for a hive.
    /// `true` when something was taken out, and the technique is worth running again.
    pub fn repair(&mut self, idx: usize) -> bool {
        let Some(entry) = self.entries.get_mut(idx) else { return false };
        if std::mem::replace(&mut entry.repair_tried, true) {
            return false;
        }
        let HiveState::Open(o) = &mut entry.state else { return false };
        let Some((bytes, done)) = super::repair::repair(o.bytes.as_ref().to_vec()) else {
            // not even the root reads: said once, and the hive is not opened again
            diag::record(FaramirError::HiveRootKeyFailed(format!("{}: the root key cannot be read", entry.info.path.display())));
            entry.state = HiveState::Failed;
            return true;
        };
        if !done.anything() {
            return false;
        }
        let opts = dirtyhive::OpenOptions::new().recover_deleted(false);
        let opened = dirtyhive::Hive::from_bytes(bytes, &entry.info.file_name(), &opts);
        // (what there is to say of this hive was said when it was first opened)
        let _ = dirtyhive::diag::drain();
        let Ok(hive) = opened else { return false };
        let (parsed, bytes, _) = hive.into_parts();
        o.hive = parsed;
        o.bytes = bytes;
        diag::record(FaramirError::HiveCellsLeftOut(format!("{}: {done}", entry.info.path.display())));
        true
    }

    pub fn recovery(&self, idx: usize) -> Option<&RecoveryReport> {
        match &self.entries.get(idx)?.state {
            HiveState::Open(o) => Some(&o.recovery),
            _ => None,
        }
    }

    pub fn info(&self, idx: usize) -> Option<&HiveInfo> {
        self.entries.get(idx).map(|e| &e.info)
    }

    /// Full bytes of the hive as analysed (transaction logs applied), from the
    /// already-open instance. Falls back to the on-disk file when the hive was
    /// opened without its base block.
    pub fn hive_bytes(&mut self, idx: usize) -> Option<Vec<u8>> {
        self.open(idx)?;
        match &self.entries.get(idx)?.state {
            HiveState::Open(o) => Some(o.bytes.as_ref().to_vec()),
            _ => None,
        }
    }
}

// ─── Value helpers ──────────────────────────────────────────────────────────

pub(crate) fn fmt_ts(dt: &chrono::DateTime<Utc>) -> String {
    dt.format(FORMAT_DATE).to_string()
}

pub(crate) fn file_mtime_string(path: &Path, created: bool) -> String {
    path.metadata()
        .ok()
        .and_then(|m| if created { m.created().ok() } else { m.modified().ok() })
        .and_then(|t| {
            let secs = t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
            chrono::DateTime::from_timestamp(secs, 0)
        })
        .map(|dt: chrono::DateTime<Utc>| dt.format(FORMAT_DATE).to_string())
        .unwrap_or_default()
}

fn data_type_name(v: &KeyValue) -> String {
    v.data_type().map(|t| t.to_string()).unwrap_or_default()
}

/// String content of a value, including the short resident strings nt_hive2
/// reports as `RegDWord` (1..=2 UTF-16 chars stored inline in the offset field).
pub fn string_value(v: &KeyValue) -> Option<String> {
    match v.value() {
        RegistryValue::RegSZ(s) | RegistryValue::RegExpandSZ(s) | RegistryValue::RegLink(s) => {
            Some(s.trim_end_matches(char::from(0)).to_string())
        }
        RegistryValue::RegDWord(n) if v.is_resident() => {
            let ty = data_type_name(v);
            if ty == "RegSZ" || ty == "RegExpandSZ" {
                let bytes = n.to_le_bytes();
                let len = (v.data_size() as usize).min(4);
                let units: Vec<u16> = bytes[..len]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&u| u != 0)
                    .collect();
                Some(String::from_utf16_lossy(&units))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn dword_value(v: &KeyValue) -> Option<u32> {
    match v.value() {
        RegistryValue::RegDWord(n) | RegistryValue::RegDWordBigEndian(n) => Some(*n),
        _ => None,
    }
}

pub fn multi_string_value(v: &KeyValue) -> Vec<String> {
    match v.value() {
        RegistryValue::RegMultiSZ(list) => list.clone(),
        _ => string_value(v).into_iter().collect(),
    }
}

pub fn is_default_value_name(name: &str) -> bool {
    name.is_empty() || name.eq_ignore_ascii_case("(default)")
}

pub(crate) fn find_value<'a>(key: &'a KeyNode, name: &str) -> Option<&'a KeyValue> {
    key.values().iter().find(|v| v.name().eq_ignore_ascii_case(name))
}

pub(crate) fn find_default_value(key: &KeyNode) -> Option<&KeyValue> {
    key.values().iter().find(|v| is_default_value_name(v.name()))
}

pub(crate) fn display_value(v: &KeyValue) -> String {
    if let Some(s) = string_value(v) {
        return s;
    }
    match v.value() {
        // (nt_hive2 has no text for this type: asking for it panics)
        RegistryValue::RegFileTime => "(FILETIME value)".to_string(),
        other => other.to_string(),
    }
}

// ─── Visiting helpers ───────────────────────────────────────────────────────

type KeyRef = Rc<RefCell<KeyNode>>;

pub(crate) fn root_key(info: &HiveInfo, hive: &mut HiveFile) -> Result<KeyNode, FaramirError> {
    hive.root_key_node()
        .map_err(|e| FaramirError::HiveRootKeyFailed(format!("{}: {e}", info.path.display())))
}

fn subpath(root: &KeyNode, path: &str, hive: &mut HiveFile, info: &HiveInfo) -> Result<Option<KeyRef>, FaramirError> {
    root.subpath(path, hive)
        .map_err(|e| FaramirError::KeyNotFound(format!("{}\\{path} in {}: {e}", "", info.path.display())))
}

/// Run `f` for every hive accepted by each root where the key path exists.
/// Panics inside nt_hive2 are caught per hive and reported as `TechniquePanicked`.
pub(crate) fn visit_roots<F>(set: &mut HiveSet, roots: &[KeyRoot], technique: &str, mut f: F) -> Vec<Persistence>
where
    F: FnMut(&KeyRoot, &HiveInfo, &KeyNode, &mut HiveFile) -> Vec<Persistence>,
{
    let mut out = Vec::new();
    let mut any_hive = false;
    for root in roots {
        for idx in set.indices_for(root.root) {
            any_hive = true;
            let mut again = true;
            while let Some((info, hive)) = set.open(idx) {
            let label = info.path.display().to_string();
            let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<Persistence>, FaramirError> {
                let rk = root_key(info, hive)?;
                if root.path.is_empty() {
                    // the root itself (UsrClass.dat is HKCU\Software\Classes)
                    return Ok(stamp_origin(f(root, info, &rk, hive), &info.path));
                }
                match subpath(&rk, root.path, hive, info)? {
                    Some(key_rc) => {
                        let key = key_rc.borrow();
                        Ok(stamp_origin(f(root, info, &key, hive), &info.path))
                    }
                    None => Ok(Vec::new()),
                }
            }));
            match result {
                Ok(Ok(v)) => out.extend(v),
                // (a key that is not there is `Ok(None)`: an error here is the
                // reader not being able to walk to it, a list or a key that is
                // not in the file. The same is done as when it stops: a hive cut
                // short has most of its keys whole below a list that is gone)
                Ok(Err(e)) => {
                    if std::mem::take(&mut again) && set.repair(idx) {
                        continue;
                    }
                    diag::record(e);
                }
                // (the reader stopped on a cell: once for a hive, what it cannot
                // read is left out and the technique is run again)
                Err(_) if std::mem::take(&mut again) && set.repair(idx) => continue,
                Err(p) => {
                    diag::record(FaramirError::TechniquePanicked(format!(
                        "{technique} on {label}: {}",
                        diag::panic_message(&*p)
                    )));
                }
            }
            break;
            }
        }
    }
    if !any_hive {
        diag::record(FaramirError::TechniqueNoApplicableHive(technique.to_string()));
    }
    out
}

/// Resolve the active `ControlSetNNN` number of a SYSTEM hive.
pub fn resolve_control_set(root: &KeyNode, hive: &mut HiveFile, label: &str) -> Result<u32, FaramirError> {
    let selected: Option<u32> = root
        .subpath("Select", hive)
        .ok()
        .flatten()
        .and_then(|sel| find_value(&sel.borrow(), "Current").and_then(dword_value));
    if let Some(n) = selected {
        let name = format!("ControlSet{n:03}");
        if let Ok(Some(_)) = root.subpath(name.as_str(), hive) {
            return Ok(n);
        }
    }
    let mut found: Vec<u32> = Vec::new();
    if let Ok(subkeys) = root.subkeys(hive) {
        for sk in subkeys.iter() {
            let name = sk.borrow().name().to_uppercase();
            if let Some(num) = name.strip_prefix("CONTROLSET") {
                if let Ok(n) = num.parse::<u32>() {
                    found.push(n);
                }
            }
        }
    }
    found.sort_unstable();
    match found.first() {
        Some(n) => {
            if selected.is_some() {
                diag::record(FaramirError::CurrentControlSetFailed(format!(
                    "{label}: Select\\Current points to a missing ControlSet, using ControlSet{n:03}"
                )));
            }
            Ok(*n)
        }
        None => Err(FaramirError::ControlSetNotFound(label.to_string())),
    }
}

/// Run `f` on `ControlSetNNN\<sub>` of every SYSTEM hive.
pub(crate) fn visit_control_set<F>(set: &mut HiveSet, sub: &str, technique: &str, mut f: F) -> Vec<Persistence>
where
    F: FnMut(&HiveInfo, &KeyNode, &mut HiveFile, u32) -> Vec<Persistence>,
{
    let mut out = Vec::new();
    let mut any_hive = false;
    for idx in set.indices_for(Root::System) {
        any_hive = true;
        let mut again = true;
        while let Some((info, hive)) = set.open(idx) {
        let label = info.path.display().to_string();
        let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<Persistence>, FaramirError> {
            let rk = root_key(info, hive)?;
            let cs = match resolve_control_set(&rk, hive, &label) {
                Ok(n) => n,
                Err(e) => {
                    // An Unknown-kind hive that is not SYSTEM simply has no control set.
                    if info.kind == HiveKind::Unknown {
                        return Ok(Vec::new());
                    }
                    return Err(e);
                }
            };
            let path = if sub.is_empty() {
                format!("ControlSet{cs:03}")
            } else {
                format!("ControlSet{cs:03}\\{sub}")
            };
            match subpath(&rk, &path, hive, info)? {
                Some(key_rc) => {
                    let key = key_rc.borrow();
                    Ok(stamp_origin(f(info, &key, hive, cs), &info.path))
                }
                None => Ok(Vec::new()),
            }
        }));
        match result {
            Ok(Ok(v)) => out.extend(v),
            Ok(Err(e)) => {
                if std::mem::take(&mut again) && set.repair(idx) {
                    continue;
                }
                diag::record(e);
            }
            Err(_) if std::mem::take(&mut again) && set.repair(idx) => continue,
            Err(p) => {
                diag::record(FaramirError::TechniquePanicked(format!(
                    "{technique} on {label}: {}",
                    diag::panic_message(&*p)
                )));
            }
        }
        break;
        }
    }
    if !any_hive {
        diag::record(FaramirError::TechniqueNoApplicableHive(technique.to_string()));
    }
    out
}

/// One finding. `value` is what runs (the command, image, DLL or data the
/// slot holds): it becomes the event's `commandline`, the `detail` column,
/// and what the hunt reads. `path` is where it was found (the registry key
/// or file): the `source_file` / `log_filename` column.
pub(crate) fn persist(ts: String, technique: &str, path: String, value: String, access: &str) -> Persistence {
    Persistence {
        timestamp: ts,
        technique: technique.to_string(),
        path,
        value,
        access_gained: access.to_string(),
        source: String::new(),
        origin: String::new(),
        confidence: String::new(),
        recovered_from: String::new(),
    }
}

/// Stamp the file every finding was read from (only when not already set).
fn stamp_origin(mut findings: Vec<Persistence>, origin: &Path) -> Vec<Persistence> {
    let o = origin.to_string_lossy().to_string();
    for p in &mut findings {
        if p.origin.is_empty() {
            p.origin = o.clone();
        }
    }
    findings
}

/// Every string value of the key → one finding each (Run keys & co.).
pub(crate) fn string_values_of_key(set: &mut HiveSet, roots: &[KeyRoot], technique: &str) -> Vec<Persistence> {
    visit_roots(set, roots, technique, |root, info, key, _hive| {
        let ts = fmt_ts(key.timestamp());
        key.values()
            .iter()
            .filter_map(|v| {
                let s = string_value(v)?;
                if s.trim().is_empty() {
                    diag::record(FaramirError::ValueEmpty(format!(
                        "{}\\{} '{}' in {}",
                        root.root.label(),
                        root.path,
                        v.name(),
                        info.path.display()
                    )));
                    return None;
                }
                out!("\t{s}");
                Some(persist(
                    ts.clone(),
                    technique,
                    info.path.to_string_lossy().to_string(),
                    s,
                    root.access,
                ))
            })
            .collect()
    })
}

/// A single named value of the key.
pub(crate) fn single_value_key(set: &mut HiveSet, roots: &[KeyRoot], value_names: &[&str], technique: &str) -> Vec<Persistence> {
    visit_roots(set, roots, technique, |root, _info, key, _hive| {
        key.values()
            .iter()
            .filter(|v| value_names.iter().any(|n| v.name().eq_ignore_ascii_case(n)))
            .map(|v| {
                let data = display_value(v);
                out!("\t{} {data}", v.name());
                persist(fmt_ts(key.timestamp()), technique, format!(r"{}\{}", root.path, v.name()), data, root.access)
            })
            .collect()
    })
}

/// Every value of the key.
fn all_values_key(set: &mut HiveSet, roots: &[KeyRoot], technique: &str) -> Vec<Persistence> {
    visit_roots(set, roots, technique, |root, _info, key, _hive| {
        key.values()
            .iter()
            .map(|v| {
                let data = display_value(v);
                out!("\t{} {data}", v.name());
                persist(fmt_ts(key.timestamp()), technique, format!(r"{}\{}", root.path, v.name()), data, root.access)
            })
            .collect()
    })
}

// ─── Techniques ─────────────────────────────────────────────────────────────

pub fn get_run(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Run Persistence");
    string_values_of_key(set, RUN_ROOTS, TechniqueId::Run.label())
}

pub fn get_runonce(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting RunOnce Persistence");
    string_values_of_key(set, RUNONCE_ROOTS, TechniqueId::RunOnce.label())
}

pub fn get_runex(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting RunEx Persistence");
    string_values_of_key(set, RUNEX_ROOTS, TechniqueId::RunEx.label())
}

pub fn get_runonceex(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting RunOnceEx Persistence");
    let technique = TechniqueId::RunOnceEx.label();
    let mut out = string_values_of_key(set, RUNONCEEX_ROOTS, technique);
    // What RunOnceEx runs is in its subkeys: `RunOnceEx\0001\<name> = "dll|function"`
    // or `"||command"` (and `RunOnceEx\0001\Depend\<n> = dll`).
    out.extend(visit_roots(set, RUNONCEEX_ROOTS, technique, |root, _info, key, hive| {
        let mut rows = Vec::new();
        let Ok(sections) = key.subkeys(hive) else { return rows };
        for section_rc in sections.iter() {
            let section = section_rc.borrow();
            let mut keys = vec![(section.name().to_string(), fmt_ts(section.timestamp()), section.values().iter().filter_map(|v| string_value(v).map(|s| (v.name().to_string(), s))).collect::<Vec<_>>())];
            if let Ok(inner) = section.subkeys(hive) {
                for dep_rc in inner.iter() {
                    let dep = dep_rc.borrow();
                    keys.push((format!(r"{}\{}", section.name(), dep.name()), fmt_ts(dep.timestamp()), dep.values().iter().filter_map(|v| string_value(v).map(|s| (v.name().to_string(), s))).collect()));
                }
            }
            for (name, ts, values) in keys {
                for (value_name, data) in values {
                    if data.trim().is_empty() {
                        continue;
                    }
                    out!("\t{data}");
                    rows.push(persist(ts.clone(), technique, format!(r"{}\{}\{}", root.path, name, value_name), data, root.access));
                }
            }
        }
        rows
    }));
    out
}

pub fn get_image_file_execution_options(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Image File Execution Options");
    let technique = TechniqueId::ImageFileExecutionOptions.label();
    visit_roots(set, IFEO_ROOTS, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        if let Ok(subkeys) = key.subkeys(hive) {
            for image_rc in subkeys.iter() {
                let image = image_rc.borrow();
                let ts = fmt_ts(image.timestamp());
                if let Some(s) = find_value(&image, "Debugger").and_then(string_value) {
                    if s.trim().is_empty() {
                        continue;
                    }
                    out!("\t{} -> {s}", image.name());
                    // the path names the hijacked image; the value is the debugger that runs instead
                    entries.push(persist(ts.clone(), technique, format!(r"{}\{}\Debugger", root.path, image.name()), s, "System/User"));
                }
            }
        }
        entries
    })
}

pub fn get_nldp_dll_override_path(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Natural Language Development Platform DLL path override properties.");
    let technique = TechniqueId::NldpDllOverridePath.label();
    visit_control_set(set, r"Control\ContentIndex\Language", technique, |_info, langs, hive, _cs| {
        let mut out = Vec::new();
        if let Ok(subkeys) = langs.subkeys(hive) {
            for lang_rc in subkeys.iter() {
                let lang = lang_rc.borrow();
                let ts = fmt_ts(lang.timestamp());
                // one row per override that is set: where it is, and the DLL it names
                for name in ["StemmerDLLPathOverride", "WBDLLPathOverride"] {
                    if let Some(val) = find_value(&lang, name).and_then(string_value).filter(|v| !v.trim().is_empty()) {
                        out!("\t{val}");
                        out.push(persist(ts.clone(), technique, format!(r"Control\ContentIndex\Language\{}\{name}", lang.name()), val, "System"));
                    }
                }
            }
        }
        out
    })
}

fn debugger_entries(set: &mut HiveSet, roots: &[KeyRoot], technique: &str) -> Vec<Persistence> {
    visit_roots(set, roots, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        let ts = fmt_ts(key.timestamp());
        for v in key.values() {
            if v.name().eq_ignore_ascii_case("Debugger") || v.name().eq_ignore_ascii_case("ReflectDebugger") {
                let data = display_value(v);
                out!("\t{} {data}", v.name());
                entries.push(persist(ts.clone(), technique, format!(r"{}\{}", root.path, v.name()), data, root.access));
            }
        }
        // subkeys hold per-process debuggers (WerFault Hangs); AeDebug's
        // AutoExclusionList is a list of names with DWORD flags, not debuggers
        if let Ok(subkeys) = key.subkeys(hive) {
            for sub_rc in subkeys.iter() {
                let sub = sub_rc.borrow();
                let ts = fmt_ts(sub.timestamp());
                for v in sub.values() {
                    if !(v.name().eq_ignore_ascii_case("Debugger") || v.name().eq_ignore_ascii_case("ReflectDebugger")) {
                        continue;
                    }
                    let data = display_value(v);
                    out!("\t{}\\{} {data}", sub.name(), v.name());
                    entries.push(persist(ts.clone(), technique, format!(r"{}\{}\{}", root.path, sub.name(), v.name()), data, root.access));
                }
            }
        }
        entries
    })
}

pub fn get_aedebug(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting AeDebug properties.");
    debugger_entries(set, AEDEBUG_ROOTS, TechniqueId::AeDebug.label())
}

pub fn get_wer_fault_hangs(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting WerFault Hangs registry key Debug property.");
    debugger_entries(set, WER_HANGS_ROOTS, TechniqueId::WerFaultHangs.label())
}

pub fn get_cmd_autorun(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Command Processor's AutoRun property.");
    let technique = TechniqueId::CmdAutorun.label();
    visit_roots(set, CMD_AUTORUN_ROOTS, technique, |root, _info, key, _hive| {
        key.values()
            .iter()
            .filter(|v| v.name().eq_ignore_ascii_case("AutoRun"))
            .filter_map(|v| {
                let s = string_value(v)?;
                out!("\tAutoRun {s}");
                Some(persist(fmt_ts(key.timestamp()), technique, format!(r"{}\AutoRun", root.path), s, root.access))
            })
            .collect()
    })
}

pub fn get_explorer_load(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Explorer's Load property.");
    single_value_key(set, EXPLORER_WINDOWS_ROOTS, &["Load", "Run"], TechniqueId::ExplorerLoad.label())
}

pub fn get_winlogon_userinit(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Winlogon's Userinit property.");
    single_value_key(set, WINLOGON_ROOTS, &["Userinit"], TechniqueId::WinlogonUserinit.label())
}

pub fn get_winlogon_shell(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Winlogon's Shell property.");
    single_value_key(set, WINLOGON_ROOTS, &["Shell"], TechniqueId::WinlogonShell.label())
}

pub fn get_winlogon_mpnotify(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Winlogon MPNotify property.");
    single_value_key(set, WINLOGON_ROOTS, &["mpnotify"], TechniqueId::WinlogonMpNotify.label())
}

pub fn get_app_cert_dlls(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting AppCertDlls properties.");
    let technique = TechniqueId::AppCertDlls.label();
    visit_control_set(set, r"Control\Session Manager\AppCertDlls", technique, |_info, key, _hive, _cs| {
        key.values()
            .iter()
            .map(|v| {
                let data = display_value(v);
                out!("\t{} {data}", v.name());
                persist(fmt_ts(key.timestamp()), technique, format!(r"Control\Session Manager\AppCertDlls\{}", v.name()), data, "System")
            })
            .collect()
    })
}

pub fn get_app_paths(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting App Paths inside the registry.");
    let technique = TechniqueId::AppPaths.label();
    visit_roots(set, APP_PATHS_ROOTS, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        if let Ok(apps) = key.subkeys(hive) {
            for app_rc in apps.iter() {
                let app = app_rc.borrow();
                if let Some(exe) = find_default_value(&app).and_then(string_value) {
                    out!("\t{exe}");
                    entries.push(persist(fmt_ts(app.timestamp()), technique, format!(r"{}\{}", root.path, app.name()), exe, root.access));
                }
            }
        }
        entries
    })
}

fn service_dll_of(svc: &KeyNode, hive: &mut HiveFile) -> Option<String> {
    let direct = find_value(svc, "ServiceDll").and_then(string_value);
    let params = svc.subkeys(hive).ok().and_then(|subs| {
        subs.iter()
            .find(|k| k.borrow().name().eq_ignore_ascii_case("Parameters"))
            .and_then(|p| find_value(&p.borrow(), "ServiceDll").and_then(string_value))
    });
    params.or(direct)
}

pub fn get_service_dlls(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Service DLLs inside the registry.");
    let technique = TechniqueId::ServiceDlls.label();
    visit_control_set(set, "Services", technique, |_info, services, hive, _cs| {
        let mut out = Vec::new();
        if let Ok(keys) = services.subkeys(hive) {
            for svc_rc in keys.iter() {
                let svc = svc_rc.borrow();
                let ts = fmt_ts(svc.timestamp());
                if let Some(dll) = service_dll_of(&svc, hive) {
                    out!("\t{dll}");
                    out.push(persist(ts, technique, format!(r"Services\{}", svc.name()), dll, "System"));
                }
            }
        }
        out
    })
}

pub fn get_gp_extension_dlls(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Group Policy Extension DLLs inside the registry.");
    let technique = TechniqueId::GpExtensionDlls.label();
    visit_roots(set, GP_EXTENSIONS_ROOTS, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        if let Ok(subkeys) = key.subkeys(hive) {
            for ext_rc in subkeys.iter() {
                let ext = ext_rc.borrow();
                if let Some(dll) = find_value(&ext, "DllName").and_then(string_value) {
                    out!("\t{dll}");
                    entries.push(persist(fmt_ts(ext.timestamp()), technique, format!(r"{}\{}", root.path, ext.name()), dll, root.access));
                }
            }
        }
        entries
    })
}

pub fn get_chm_helper_dll(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting CHM Helper DLL inside the registry.");
    all_values_key(set, CHM_HELPER_ROOTS, TechniqueId::ChmHelperDll.label())
}

pub fn get_startup_programs(startup_files: &[PathBuf]) -> Vec<Persistence> {
    out!("+ Checking if users' Startup folder contains interesting artifacts.");
    let technique = TechniqueId::StartupPrograms.label();
    startup_files
        .iter()
        .map(|program| {
            out!("\t{}", program.display());
            let mut p = persist(
                file_mtime_string(program, true),
                technique,
                program.to_string_lossy().to_string(),
                program.to_string_lossy().to_string(),
                "User",
            );
            p.origin = program.to_string_lossy().to_string();
            p
        })
        .collect()
}

/// The text of a task XML file: Windows writes them in UTF-16 LE with a BOM;
/// a hand-made one may be UTF-8.
pub(crate) fn task_xml_text(bytes: &[u8]) -> String {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => {
            let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        [0xFE, 0xFF, rest @ ..] => {
            let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Who a task runs as, from the `<Principal>` of its XML: `System` for the
/// accounts of the system and for Administrators, `User` for an account or a
/// group of users (a SID of the machine or the domain, `Users`, `INTERACTIVE`).
/// A task that names nobody is the system's. The `<UserId>` of a logon trigger
/// is whose logon starts the task, not who it runs as: only `<Principals>` is read.
pub(crate) fn task_runs_as(doc: &roxmltree::Document) -> &'static str {
    let id = doc
        .descendants()
        .find(|n| matches!(n.tag_name().name(), "UserId" | "GroupId") && n.ancestors().any(|a| a.tag_name().name() == "Principals"))
        .and_then(|n| n.text())
        .map(|t| t.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let name = id.rsplit('\\').next().unwrap_or("");
    let system = id.is_empty()
        || matches!(id.as_str(), "s-1-5-18" | "s-1-5-19" | "s-1-5-20" | "s-1-5-32-544")
        || matches!(name, "system" | "localsystem" | "local service" | "localservice" | "network service" | "networkservice" | "administrators");
    if system {
        "System"
    } else {
        "User"
    }
}

pub fn get_scheduled_tasks(set: &mut HiveSet, source_evidence: Option<&Path>) -> Vec<Persistence> {
    out!("+ Getting scheduled tasks.");
    let technique = TechniqueId::ScheduledTasks.label();
    // the task XML files first: their command is what a TaskCache row runs
    let mut xml_rows: Vec<Persistence> = Vec::new();
    let mut commands: std::collections::HashMap<String, (String, &'static str)> = std::collections::HashMap::new();
    if let Some(source) = source_evidence {
        for entry in WalkDir::new(source).into_iter().flatten() {
            let path = entry.path();
            // `Tasks\X`, `Tasks\Microsoft\Windows\X\Y`: any folder of the tree under a `Tasks`
            // folder inside the evidence (most Microsoft tasks are nested), or under the
            // `System32_Tasks` a disk image's tasks are staged in
            let in_tasks = path.ancestors().skip(1).take_while(|p| *p != source).any(|p| {
                p.file_name().map(|n| n.to_string_lossy()).is_some_and(|n| n.eq_ignore_ascii_case("Tasks") || n.eq_ignore_ascii_case(crate::ingest::image::STAGED_TASKS_DIR))
            });
            if !path.is_file() || !in_tasks {
                continue;
            }
            // a task is a few KiB of XML: what is far larger is not one
            if entry.metadata().map(|m| m.len() > 16 << 20).unwrap_or(false) {
                continue;
            }
            let Ok(bytes) = std::fs::read(path) else { continue };
            let content = task_xml_text(&bytes);
            let doc = match roxmltree::Document::parse(&content) {
                Ok(d) => d,
                Err(e) => {
                    if content.trim_start().starts_with('<') {
                        diag::record(FaramirError::TaskXmlParseError(format!("{}: {e}", path.display())));
                    }
                    continue;
                }
            };
            let ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
            // Every action the task runs, each with its own arguments: a second
            // action added to a task that was already there is the one that matters.
            let child_text = |node: roxmltree::Node, tag: &str| node.children().find(|n| n.has_tag_name((ns, tag))).and_then(|n| n.text()).map(|s| s.trim().to_string()).unwrap_or_default();
            let actions: Vec<String> = doc
                .descendants()
                .filter(|n| n.has_tag_name((ns, "Exec")))
                .filter_map(|n| {
                    let (command, args) = (child_text(n, "Command"), child_text(n, "Arguments"));
                    (!command.is_empty()).then(|| if args.is_empty() { command } else { format!("{command} {args}") })
                })
                .collect();
            if actions.is_empty() {
                continue;
            }
            let all_actions = actions.join(" ; ");
            let runs_as = task_runs_as(&doc);
            for full_cmd in actions {
            out!("\t{full_cmd}");
            // `...\Tasks\Microsoft\Windows\X\Y` is the task `\Microsoft\Windows\X\Y`
            let shown = path.to_string_lossy().replace('/', "\\");
            let lower = shown.to_ascii_lowercase();
            // the task's path is what follows the Tasks folder (the system one when it is there)
            let at = ["\\system32\\tasks\\", "\\syswow64\\tasks\\", "\\system32_tasks\\"].iter().find_map(|m| lower.find(m).map(|i| i + m.len() - 1)).or_else(|| lower.find("\\tasks\\").map(|i| i + 6));
            if let Some(i) = at {
                commands.insert(lower[i..].to_string(), (all_actions.clone(), runs_as));
            }
            let mut p = persist(
                file_mtime_string(path, false),
                "Scheduled Task (XML)",
                path.to_string_lossy().to_string(),
                full_cmd,
                runs_as,
            );
            p.origin = path.to_string_lossy().to_string();
            xml_rows.push(p);
            }
        }
    }
    let mut result = visit_roots(set, TASKCACHE_ROOTS, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        if let Ok(tasks) = key.subkeys(hive) {
            for task_rc in tasks.iter() {
                let task = task_rc.borrow();
                if let Some(path_val) = find_value(&task, "Path").and_then(string_value) {
                    // the command of its XML when the Tasks folder is in the evidence, else the task's path
                    // (and who its XML says it runs as; without the XML, the key is the system's)
                    let (what, runs_as) = commands.get(&path_val.to_ascii_lowercase()).cloned().unwrap_or_else(|| (path_val.clone(), root.access));
                    out!("\t{path_val} -> {what}");
                    entries.push(persist(fmt_ts(task.timestamp()), technique, format!(r"{}\{} ({})", root.path, task.name(), path_val), what, runs_as));
                }
            }
        }
        entries
    });
    result.extend(xml_rows);
    result
}

pub fn get_windows_services(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Checking Windows Services.");
    let technique = TechniqueId::WindowsServices.label();
    visit_control_set(set, "Services", technique, |_info, services, hive, _cs| {
        let mut out = Vec::new();
        if let Ok(keys) = services.subkeys(hive) {
            for svc_rc in keys.iter() {
                let svc = svc_rc.borrow();
                let ts = fmt_ts(svc.timestamp());
                let has_service_dll = find_value(&svc, "ServiceDll").is_some();
                let display_name = find_value(&svc, "DisplayName").and_then(string_value).unwrap_or_default();
                {
                    // A service hosted by svchost is reported by its DLL (ServiceDll
                    // Hijacking). Only then: a `ServiceDll` value put on a service that
                    // runs its own image must not hide that image.
                    let image = find_value(&svc, "ImagePath").and_then(string_value).filter(|img| !(has_service_dll && img.to_ascii_lowercase().contains("svchost")));
                    if let Some(img) = image {
                        out!("\t{img}");
                        let key = if display_name.is_empty() {
                            format!(r"Services\{}", svc.name())
                        } else {
                            format!(r"Services\{} ({display_name})", svc.name())
                        };
                        out.push(persist(ts, technique, key, img, "System"));
                    }
                }
            }
        }
        out
    })
}

pub fn get_user_init_mpr_script(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting users' UserInitMprLogonScript property.");
    let technique = TechniqueId::UserInitMprScript.label();
    visit_roots(set, ENVIRONMENT_ROOTS, technique, |root, _info, key, _hive| {
        key.values()
            .iter()
            .filter(|v| v.name().eq_ignore_ascii_case("UserInitMprLogonScript"))
            .filter_map(|v| {
                let s = string_value(v)?;
                let path_str = format!("{} {s}", v.name());
                out!("\t{path_str}");
                Some(persist(fmt_ts(key.timestamp()), technique, path_str, s, root.access))
            })
            .collect()
    })
}

pub fn get_hhctrl_hijacking(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting the hhctrl.ocx library inside the registry.");
    let technique = TechniqueId::HhCtrlHijacking.label();
    visit_roots(set, HHCTRL_ROOTS, technique, |root, _info, key, _hive| {
        find_default_value(key)
            .and_then(|v| string_value(v).map(|s| (v.name().to_string(), s)))
            .map(|(name, s)| {
                let path_str = format!("{name} {s}");
                out!("\t{path_str}");
                persist(fmt_ts(key.timestamp()), technique, path_str, s, root.access)
            })
            .into_iter()
            .collect()
    })
}

pub fn get_app_init_dlls(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting AppInit_DLLs property.");
    let technique = TechniqueId::AppInitDlls.label();
    visit_roots(set, APPINIT_ROOTS, technique, |root, _info, key, _hive| {
        let load_flag = find_value(key, "LoadAppInit_DLLs").and_then(dword_value).unwrap_or(1);
        if load_flag == 0 {
            return Vec::new();
        }
        let tech_name = if root.path.to_uppercase().contains("WOW6432NODE") {
            "AppInit DLLs (Wow6432Node)"
        } else {
            technique
        };
        key.values()
            .iter()
            .filter(|v| v.name().eq_ignore_ascii_case("AppInit_DLLs"))
            .filter_map(|v| {
                let s = string_value(v)?;
                if s.trim().is_empty() {
                    return None;
                }
                out!("\t{s}");
                Some(persist(fmt_ts(key.timestamp()), tech_name, root.path.to_string(), s, root.access))
            })
            .collect()
    })
}

/// Packages Windows ships with; anything else is reported.
pub const LSA_DEFAULT_PACKAGES: &[&str] = &[
    "", "msv1_0", "scecli", "rassfm", "kerberos", "negoexts", "pku2u", "tspkg", "wdigest", "schannel", "cloudap",
];

pub fn get_lsa_packages(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting LSA Authentication, Security and Notification Packages.");
    let technique = TechniqueId::LsaPackages.label();
    let value_names = ["Authentication Packages", "Security Packages", "Notification Packages"];
    let _ = technique;
    let mut out = visit_control_set(set, r"Control\Lsa", "LSA Packages", |_info, key, _hive, cs| {
        let ts = fmt_ts(key.timestamp());
        let mut entries = Vec::new();
        for value_name in value_names {
            if let Some(v) = find_value(key, value_name) {
                for pkg in multi_string_value(v) {
                    let pkg = pkg.trim();
                    if LSA_DEFAULT_PACKAGES.iter().any(|d| d.eq_ignore_ascii_case(pkg)) {
                        continue;
                    }
                    out!("\t{pkg}");
                    entries.push(persist(
                        ts.clone(),
                        &format!("LSA {value_name}"),
                        format!(r"SYSTEM\ControlSet{cs:03}\Control\Lsa"),
                        pkg.to_string(),
                        "System",
                    ));
                }
            }
        }
        entries
    });
    out.extend(visit_control_set(set, r"Control\Lsa\OSConfig", "LSA Packages", |_info, key, _hive, cs| {
        let ts = fmt_ts(key.timestamp());
        let mut entries = Vec::new();
        if let Some(v) = find_value(key, "Security Packages") {
            for pkg in multi_string_value(v) {
                let pkg = pkg.trim();
                if LSA_DEFAULT_PACKAGES.iter().any(|d| d.eq_ignore_ascii_case(pkg)) {
                    continue;
                }
                out!("\t{pkg}");
                entries.push(persist(
                    ts.clone(),
                    "LSA Security Packages (OSConfig)",
                    format!(r"SYSTEM\ControlSet{cs:03}\Control\Lsa\OSConfig"),
                    pkg.to_string(),
                    "System",
                ));
            }
        }
        entries
    }));
    out
}

pub const BOOT_EXECUTE_DEFAULTS: &[&str] = &["autocheck autochk *", "autocheck autochk*", ""];

pub fn get_boot_execute(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting BootExecute property.");
    let technique = TechniqueId::BootExecute.label();
    visit_control_set(set, r"Control\Session Manager", technique, |_info, key, _hive, cs| {
        let ts = fmt_ts(key.timestamp());
        let mut entries = Vec::new();
        for value_name in ["BootExecute", "SetupExecute", "BootExecuteNoPnpSync"] {
            if let Some(v) = find_value(key, value_name) {
                for item in multi_string_value(v) {
                    let item = item.trim();
                    if BOOT_EXECUTE_DEFAULTS.iter().any(|d| d.eq_ignore_ascii_case(item)) {
                        continue;
                    }
                    out!("\t{item}");
                    entries.push(persist(
                        ts.clone(),
                        technique,
                        format!(r"SYSTEM\ControlSet{cs:03}\Control\Session Manager\{value_name}"),
                        item.to_string(),
                        "System",
                    ));
                }
            }
        }
        entries
    })
}

pub fn get_active_setup(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Active Setup Installed Components.");
    let technique = TechniqueId::ActiveSetup.label();
    visit_roots(set, ACTIVE_SETUP_ROOTS, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        if let Ok(subkeys) = key.subkeys(hive) {
            for comp_rc in subkeys.iter() {
                let comp = comp_rc.borrow();
                if let Some(stub) = find_value(&comp, "StubPath").and_then(string_value) {
                    let stub = stub.trim().to_string();
                    if stub.is_empty() {
                        continue;
                    }
                    out!("\t{stub}");
                    entries.push(persist(
                        fmt_ts(comp.timestamp()),
                        technique,
                        format!(r"{}\{}", root.path, comp.name()),
                        stub,
                        root.access,
                    ));
                }
            }
        }
        entries
    })
}

pub fn get_screensaver(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Screensaver persistence.");
    let technique = TechniqueId::Screensaver.label();
    visit_roots(set, SCREENSAVER_ROOTS, technique, |root, info, key, _hive| {
        find_value(key, "SCRNSAVE.EXE")
            .and_then(string_value)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| {
                out!("\t{s}");
                persist(fmt_ts(key.timestamp()), technique, info.path.to_string_lossy().to_string(), s, root.access)
            })
            .into_iter()
            .collect()
    })
}

pub fn get_silent_process_exit(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting SilentProcessExit persistence.");
    let technique = TechniqueId::SilentProcessExit.label();
    visit_roots(set, SILENT_PROCESS_EXIT_ROOTS, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        if let Ok(monitored) = key.subkeys(hive) {
            for mon_rc in monitored.iter() {
                let mon = mon_rc.borrow();
                if let Some(proc_) = find_value(&mon, "MonitorProcess").and_then(string_value) {
                    let proc_ = proc_.trim().to_string();
                    if proc_.is_empty() {
                        continue;
                    }
                    out!("\t{} -> {proc_}", mon.name());
                    entries.push(persist(
                        fmt_ts(mon.timestamp()),
                        technique,
                        format!(r"{}\{}", root.path, mon.name()),
                        proc_,
                        root.access,
                    ));
                }
            }
        }
        entries
    })
}

pub fn get_com_hijacking(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting COM Object hijacking (HKCU Classes).");
    let technique = TechniqueId::ComHijacking.label();
    visit_roots(set, COM_CLSID_ROOTS, technique, |root, _info, key, hive| {
        let mut entries = Vec::new();
        if let Ok(clsids) = key.subkeys(hive) {
            for clsid_rc in clsids.iter() {
                let clsid = clsid_rc.borrow();
                let Ok(subs) = clsid.subkeys(hive) else { continue };
                for server_name in ["InprocServer32", "LocalServer32"] {
                    let server = subs.iter().find(|k| k.borrow().name().eq_ignore_ascii_case(server_name)).cloned();
                    if let Some(server_rc) = server {
                        let server = server_rc.borrow();
                        if let Some(dll) = find_default_value(&server).and_then(string_value) {
                            let dll = dll.trim().to_string();
                            if dll.is_empty() {
                                continue;
                            }
                            out!("\t{} -> {dll}", clsid.name());
                            entries.push(persist(
                                fmt_ts(server.timestamp()),
                                technique,
                                format!(r"{}\{}\{server_name}", root.path, clsid.name()),
                                dll,
                                root.access,
                            ));
                        }
                    }
                }
            }
        }
        entries
    })
}

pub const STANDARD_PRINT_MONITORS: &[&str] = &[
    "Local Port",
    "Standard TCP/IP Port",
    "USB Monitor",
    "WSD Port",
    "Microsoft Shared Fax Monitor",
];

pub fn get_print_monitors(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Print Monitors.");
    let technique = TechniqueId::PrintMonitors.label();
    visit_control_set(set, r"Control\Print\Monitors", technique, |_info, mon_key, hive, cs| {
        let mut out = Vec::new();
        if let Ok(subkeys) = mon_key.subkeys(hive) {
            for sub_rc in subkeys.iter() {
                let sub = sub_rc.borrow();
                let name = sub.name();
                if STANDARD_PRINT_MONITORS.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                    continue;
                }
                let driver = find_value(&sub, "Driver").and_then(string_value).unwrap_or_else(|| name.to_string());
                out!("\t{name} -> {driver}");
                out.push(persist(
                    fmt_ts(sub.timestamp()),
                    technique,
                    format!(r"SYSTEM\ControlSet{cs:03}\Control\Print\Monitors\{name}"),
                    driver,
                    "System",
                ));
            }
        }
        out
    })
}

pub const STANDARD_TIME_PROVIDER_DLLS: &[&str] = &["w32time.dll", "vmictimeprovider.dll"];

pub fn get_time_providers(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting W32Time Time Providers.");
    let technique = TechniqueId::TimeProviders.label();
    visit_control_set(set, r"Services\W32Time\TimeProviders", technique, |_info, tp_key, hive, cs| {
        let mut out = Vec::new();
        if let Ok(subkeys) = tp_key.subkeys(hive) {
            for sub_rc in subkeys.iter() {
                let sub = sub_rc.borrow();
                let name = sub.name();
                if let Some(dll) = find_value(&sub, "DllName").and_then(string_value) {
                    let lower = dll.to_lowercase();
                    if STANDARD_TIME_PROVIDER_DLLS.iter().any(|s| lower.ends_with(s)) {
                        continue;
                    }
                    out!("\t{name} -> {dll}");
                    out.push(persist(
                        fmt_ts(sub.timestamp()),
                        technique,
                        format!(r"SYSTEM\ControlSet{cs:03}\Services\W32Time\TimeProviders\{name}"),
                        dll,
                        "System",
                    ));
                }
            }
        }
        out
    })
}

pub fn get_netsh_helper_dlls(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Getting Netsh Helper DLLs.");
    let technique = TechniqueId::NetshHelperDlls.label();
    visit_roots(set, NETSH_ROOTS, technique, |root, _info, key, _hive| {
        key.values()
            .iter()
            .filter_map(|v| {
                let s = string_value(v)?;
                out!("\t{} -> {s}", v.name());
                Some(persist(
                    fmt_ts(key.timestamp()),
                    technique,
                    format!(r"{}\{}", root.path, v.name()),
                    s,
                    root.access,
                ))
            })
            .collect()
    })
}

pub fn get_powershell_profiles(source: &Path) -> Vec<Persistence> {
    out!("+ Checking for PowerShell Profile scripts...");
    let technique = TechniqueId::PowerShellProfiles.label();
    let mut result = Vec::new();
    for entry in WalkDir::new(source).into_iter().flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        if fname.ends_with("profile.ps1") {
            out!("\tFound PowerShell profile: {}", path.display());
            let mut p = persist(
                file_mtime_string(path, false),
                technique,
                path.to_string_lossy().to_string(),
                path.to_string_lossy().to_string(),
                "User",
            );
            p.origin = path.to_string_lossy().to_string();
            result.push(p);
        }
    }
    result
}

pub fn get_terminal_profile_start_on_user_login(settings_files: &[PathBuf]) -> Vec<Persistence> {
    out!("+ Checking if users' Windows Terminal Profile's settings.json contains a startOnUserLogin value.");
    let technique = TechniqueId::TerminalProfileStartOnUserLogin.label();
    let mut result = Vec::new();
    for file in settings_files {
        let Ok(content) = std::fs::read_to_string(file) else { continue };
        let data: serde_json::Value = match serde_json::from_str(&content) {
            Ok(d) => d,
            Err(e) => {
                diag::record(FaramirError::TerminalJsonParseError(format!("{}: {e}", file.display())));
                continue;
            }
        };
        let profiles = &data["profiles"];
        let list = if profiles.is_object() {
            profiles["list"].as_array().cloned().unwrap_or_default()
        } else if profiles.is_array() {
            profiles.as_array().cloned().unwrap_or_default()
        } else {
            continue;
        };
        for profile in &list {
            if profile.get("startOnUserLogin") != Some(&serde_json::Value::Bool(true)) {
                continue;
            }
            let commandline = profile
                .get("commandline")
                .and_then(|v| v.as_str())
                .unwrap_or("N/A")
                .to_string();
            out!("\t{commandline}");
            let mut p = persist(
                file_mtime_string(file, false),
                technique,
                file.to_string_lossy().to_string(),
                commandline,
                "User",
            );
            p.origin = file.to_string_lossy().to_string();
            result.push(p);
        }
    }
    result
}

// ─── IIS modules ────────────────────────────────────────────────────────────

/// The file IIS reads its configuration from, in `Windows\System32\inetsrv\config`.
pub const IIS_CONFIG_FILE: &str = "applicationHost.config";

/// The file a site or an application of IIS adds its own configuration with,
/// in its folder (`inetpub\wwwroot\web.config`): it can add managed modules.
pub const IIS_SITE_CONFIG_FILE: &str = "web.config";

/// How far under `inetpub` a `web.config` is looked for: the folder of a site
/// and three levels of applications inside it.
const IIS_SITE_DEPTH: usize = 4;

/// A module of IIS, as `applicationHost.config` declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IisModule {
    /// A native module is a DLL (`globalModules`); a managed one is a .NET class (`modules`).
    pub native: bool,
    pub name: String,
    /// The image of a native module, the type of a managed one, as written.
    pub runs: String,
    /// The `location path` a managed module is declared for; empty for the whole server.
    pub location: String,
    /// Declared for the classic pipeline (`system.web\httpModules`), which runs it
    /// in the application pools that are not in integrated mode.
    pub classic: bool,
}

impl IisModule {
    /// Where the module is declared inside the file.
    pub fn place(&self) -> String {
        let section = if self.classic { "httpModules" } else { "modules" };
        match (self.native, self.location.is_empty()) {
            (true, _) => format!("globalModules\\{}", self.name),
            (false, true) => format!("{section}\\{}", self.name),
            (false, false) => format!("{section}\\{} (location {})", self.name, self.location),
        }
    }

    /// The same module: its kind, its name, what it loads and where it is declared.
    fn same(&self, other: &IisModule) -> bool {
        self.native == other.native && self.classic == other.classic && self.name.eq_ignore_ascii_case(&other.name) && self.runs.eq_ignore_ascii_case(&other.runs) && self.location.eq_ignore_ascii_case(&other.location)
    }
}

/// The modules a configuration of IIS declares: every `<add name image>` of
/// `globalModules` (a native module, a DLL), and every `<add name type>` of a
/// `modules` section (a managed module, a .NET class). An `<add name>` of
/// `modules` with no `type` only turns a native module on: it is not a row.
pub fn iis_modules_of(text: &str) -> Result<Vec<IisModule>, String> {
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "add") {
        let Some(parent) = node.parent().filter(|p| p.is_element()) else { continue };
        let name = node.attribute("name").unwrap_or("").trim().to_string();
        let written = |attribute: &str| node.attribute(attribute).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
        match parent.tag_name().name() {
            "globalModules" => {
                if let Some(image) = written("image") {
                    found.push(IisModule { native: true, name, runs: image, location: String::new(), classic: false });
                }
            }
            // (`modules` is the integrated pipeline; `httpModules`, of `system.web`, the classic one)
            section @ ("modules" | "httpModules") => {
                if let Some(class) = written("type") {
                    let location = node.ancestors().find(|a| a.is_element() && a.tag_name().name() == "location").and_then(|a| a.attribute("path")).unwrap_or("").trim().to_string();
                    found.push(IisModule { native: false, name, runs: class, location, classic: section == "httpModules" });
                }
            }
            _ => {}
        }
    }
    Ok(found)
}

/// The entry of `dir` with this name, whatever its case.
fn child_named(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name)).map(|e| e.path())
}

/// The number of a copy of the history, by the name of its folder (`CFGHISTORY_0000000042`).
fn iis_copy_number(folder: &Path) -> Option<u64> {
    folder.file_name()?.to_string_lossy().to_uppercase().strip_prefix("CFGHISTORY_")?.parse().ok()
}

/// The folder of the history of a configuration: `<volume>\inetpub\history`
/// for the file IIS reads (`<volume>\Windows\System32\inetsrv\config`), and
/// the folder the copy is in when the configuration is itself a copy of the history.
fn iis_history_folder(config: &Path) -> Option<PathBuf> {
    let copy = config.parent()?;
    if iis_copy_number(copy).is_some() {
        return copy.parent().map(Path::to_path_buf);
    }
    config.ancestors().nth(5).and_then(|volume| child_named(volume, "inetpub")).and_then(|p| child_named(&p, "history"))
}

/// The kind of place a row of IIS that is no longer in the configuration was
/// found in (`recovered_from`): `iis_history:CFGHISTORY_0000000003`, the last
/// copy of the history that has it.
pub const KIND_IIS_HISTORY: &str = "iis_history";

/// What the history of IIS has and the configuration no longer does: an entry
/// that was added and taken out again. Each with when it was written (the first
/// copy that has it; nothing when the oldest copy already does), the last copy
/// that has it, and by when it was gone (the copy after that one, or the
/// configuration itself).
fn iis_removed<'a, T>(history: &'a [(PathBuf, Vec<T>)], now: &[T], config: &Path, same: impl Fn(&T, &T) -> bool) -> Vec<(&'a T, String, PathBuf, String)> {
    let mut gone: Vec<(&T, String, PathBuf, String)> = Vec::new();
    for (i, (copy, had)) in history.iter().enumerate() {
        for entry in had {
            if now.iter().any(|n| same(n, entry)) || gone.iter().any(|(known, ..)| same(known, entry)) {
                continue;
            }
            let last = (i..history.len()).rev().find(|&j| history[j].1.iter().any(|h| same(h, entry))).unwrap_or(i);
            let when = if i == 0 { String::new() } else { file_mtime_string(copy, false) };
            let by = history.get(last + 1).map(|next| file_mtime_string(&next.0, false)).unwrap_or_else(|| file_mtime_string(config, false));
            gone.push((entry, when, history[last].0.clone(), by));
        }
    }
    gone
}

/// The row of an entry of IIS that only the history has: `deleted`, found in
/// the last copy that has it, its place starting with by when it was gone.
fn iis_removed_row(technique: &str, when: String, place: String, value: String, copy: &Path, by: &str) -> Persistence {
    let by = by.split('.').next().unwrap_or(by);
    let mut p = persist(when, technique, if by.is_empty() { place } else { format!("removed by {by}: {place}") }, value, "System");
    p.origin = copy.to_string_lossy().to_string();
    p.source = super::deleted::SOURCE_DELETED.to_string();
    p.confidence = "high".to_string();
    p.recovered_from = format!("{KIND_IIS_HISTORY}:{}", copy.parent().and_then(|f| f.file_name()).map(|f| f.to_string_lossy().to_string()).unwrap_or_default());
    p
}

/// The configuration of IIS a volume has: the file IIS reads, or with none
/// the newest copy of its history.
pub fn iis_config_of_volume(volume: &Path) -> Option<PathBuf> {
    let live = ["Windows", "System32", "inetsrv", "config", IIS_CONFIG_FILE].iter().try_fold(volume.to_path_buf(), |at, part| child_named(&at, part));
    if live.as_ref().is_some_and(|f| f.is_file()) {
        return live;
    }
    let history = child_named(volume, "inetpub").and_then(|p| child_named(&p, "history"))?;
    std::fs::read_dir(history)
        .ok()?
        .flatten()
        .filter_map(|e| Some((iis_copy_number(&e.path())?, child_named(&e.path(), IIS_CONFIG_FILE)?)))
        .max_by_key(|c| c.0)
        .map(|c| c.1)
}

/// The folders the sites of a configuration are served from (`physicalPath` of
/// each `virtualDirectory`), as the folders under the root of their drive:
/// `D:\sites\shop` is `(Some('d'), ["sites", "shop"])`, and
/// `%SystemDrive%\inetpub\wwwroot` is `(None, ["inetpub", "wwwroot"])`. A share
/// (`\\server\web`) or a path with another variable is not a folder of the evidence.
pub fn iis_site_folders_of(text: &str) -> Vec<(Option<char>, Vec<String>)> {
    let Ok(doc) = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')) else { return Vec::new() };
    let mut found: Vec<(Option<char>, Vec<String>)> = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "virtualDirectory") {
        let Some(path) = node.attribute("physicalPath").map(|p| p.trim().replace('/', "\\")) else { continue };
        let lower = path.to_lowercase();
        let (drive, rest) = if lower.starts_with("%systemdrive%") {
            (None, &path["%systemdrive%".len()..])
        } else if path.len() > 2 && path.as_bytes()[1] == b':' && path.as_bytes()[0].is_ascii_alphabetic() {
            (Some(lower.as_bytes()[0] as char), &path[2..])
        } else {
            continue;
        };
        let parts: Vec<String> = rest.split('\\').filter(|p| !p.is_empty()).map(str::to_string).collect();
        if parts.is_empty() || parts.iter().any(|p| p.contains('%') || p == "..") || found.iter().any(|f| f.0 == drive && f.1 == parts) {
            continue;
        }
        found.push((drive, parts));
    }
    found
}

/// The folder of the evidence a site is served from. A folder on the drive of
/// the configuration is under its volume; one on another drive is looked for
/// beside it, in a folder named by its letter (`C\`, `D\`: how a triage keeps
/// several drives). In a volume that is not named by a letter (a mounted image)
/// every folder is looked for in that volume.
fn iis_site_folder(volume: &Path, drive: Option<char>, parts: &[String]) -> Option<PathBuf> {
    let named = volume.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let letter = (named.len() == 1).then(|| named.chars().next()).flatten();
    let base = match (drive, letter) {
        (Some(d), Some(l)) if d != l => child_named(volume.parent()?, &d.to_string())?,
        _ => volume.to_path_buf(),
    };
    parts.iter().try_fold(base, |at, part| child_named(&at, part)).filter(|p| p.is_dir())
}

/// Is this a configuration of the .NET Framework every application of ASP.NET
/// on the machine starts from: `machine.config` or the global `web.config`, in
/// `Windows\Microsoft.NET\Framework[64]\v<version>\Config`?
pub fn is_framework_config(path: &Path) -> bool {
    let parts: Vec<String> = path.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    let n = parts.len();
    n >= 5
        && (parts[n - 1] == "machine.config" || parts[n - 1] == IIS_SITE_CONFIG_FILE)
        && parts[n - 2] == "config"
        && parts[n - 3].starts_with('v')
        && (parts[n - 4] == "framework" || parts[n - 4] == "framework64")
        && parts[n - 5] == "microsoft.net"
}

/// The copies IIS keeps of its configuration (`inetpub\history\CFGHISTORY_<n>`,
/// one each time the configuration changed, ten by default), oldest first, each
/// with the entries `read` finds in it (its modules, its handlers). They are
/// looked for on the volume the configuration is on:
/// `<volume>\Windows\System32\inetsrv\config`.
fn iis_history_of<T>(config: &Path, read: fn(&str) -> Result<Vec<T>, String>) -> Vec<(PathBuf, Vec<T>)> {
    let Some(history) = iis_history_folder(config) else { return Vec::new() };
    let mut copies: Vec<(u64, PathBuf, Vec<T>)> = Vec::new();
    for entry in std::fs::read_dir(&history).into_iter().flatten().flatten() {
        let folder = entry.file_name().to_string_lossy().to_uppercase();
        let Some(number) = folder.strip_prefix("CFGHISTORY_").and_then(|n| n.parse::<u64>().ok()) else { continue };
        let Some(file) = child_named(&entry.path(), IIS_CONFIG_FILE) else { continue };
        // (a copy that cannot be read says nothing: the others still do)
        let Ok(bytes) = std::fs::read(&file) else { continue };
        if let Ok(modules) = read(&task_xml_text(&bytes)) {
            copies.push((number, file, modules));
        }
    }
    copies.sort_by_key(|c| c.0);
    copies.into_iter().map(|(_, file, modules)| (file, modules)).collect()
}

/// The modules of IIS. The file has no date for each module, so the date of a
/// row is taken from the copies IIS keeps of its configuration: the time of
/// the first copy that has the module. A module that is already in the oldest
/// copy was there before the history that is kept, and one of a server with no
/// history has nothing to be dated by: both are rows with no date. A module no
/// copy has was added after the last one: it is dated by the file itself.
///
/// A `web.config` of a site adds managed modules of its own. IIS keeps no
/// history of it, and the file is written when the site is configured: its
/// modules are dated by the file.
pub fn get_iis_modules(config_files: &[PathBuf]) -> Vec<Persistence> {
    out!("+ Checking the modules IIS loads into its worker processes (applicationHost.config, web.config).");
    let technique = TechniqueId::IisModules.label();
    let mut result = Vec::new();
    for file in config_files {
        // the configuration of a server is tens of KiB of XML: what is far larger is not one
        if file.metadata().map(|m| m.len() > 64 << 20).unwrap_or(true) {
            continue;
        }
        let Ok(bytes) = std::fs::read(file) else { continue };
        let modules = match iis_modules_of(&task_xml_text(&bytes)) {
            Ok(m) => m,
            Err(e) => {
                diag::record(FaramirError::IisConfigParseError(format!("{}: {e}", file.display())));
                continue;
            }
        };
        if !file.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(IIS_CONFIG_FILE)) {
            // (a native module is declared for the whole server, never by a site)
            let when = file_mtime_string(file, false);
            for module in modules.into_iter().filter(|m| !m.native) {
                out!("\t{}: {}", module.name, module.runs);
                let mut p = persist(when.clone(), technique, module.place(), module.runs.clone(), "System");
                p.origin = file.to_string_lossy().to_string();
                result.push(p);
            }
            continue;
        }
        let history = iis_history_of(file, iis_modules_of);
        for module in &modules {
            let first = history.iter().position(|(_, had)| had.iter().any(|h| h.same(module)));
            let when = match first {
                _ if history.is_empty() => String::new(),
                Some(0) => String::new(),
                Some(i) => file_mtime_string(&history[i].0, false),
                None => file_mtime_string(file, false),
            };
            out!("\t{}: {}", module.name, module.runs);
            let mut p = persist(when, technique, module.place(), module.runs.clone(), "System");
            p.origin = file.to_string_lossy().to_string();
            result.push(p);
        }
        // a module that was added and taken out again: only the history has it
        for (module, when, copy, by) in iis_removed(&history, &modules, file, IisModule::same) {
            out!("\t{}: {} (removed by {by})", module.name, module.runs);
            result.push(iis_removed_row(technique, when, module.place(), module.runs.clone(), &copy, &by));
        }
    }
    result
}

// ─── IIS handlers and the machine key ───────────────────────────────────────

/// A handler of IIS: what answers the requests to a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IisHandler {
    /// `handlers` (the integrated pipeline) or `httpHandlers` (the classic one).
    pub section: String,
    pub name: String,
    /// The requests it answers: `*.aspx`, `trace.axd`, `*`.
    pub path: String,
    pub verb: String,
    /// What runs: the .NET type of a managed handler, or the program or the
    /// library (`scriptProcessor`) of a CGI, FastCGI or ISAPI one.
    pub runs: String,
    /// The `location path` it is declared for; empty for the whole server or site.
    pub location: String,
}

impl IisHandler {
    /// Where the handler is declared inside the file, with the requests it answers.
    pub fn place(&self) -> String {
        let scope = if self.location.is_empty() { String::new() } else { format!(", location {}", self.location) };
        format!("{}\\{} [path {}, verb {}{}]", self.section, self.name, self.path, self.verb, scope)
    }

    /// What the row says: the requests it answers, then what runs for them.
    pub fn said(&self) -> String {
        if self.path.is_empty() { self.runs.clone() } else { format!("{} -> {}", self.path, self.runs) }
    }

    fn same(&self, other: &IisHandler) -> bool {
        let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        eq(&self.section, &other.section) && eq(&self.name, &other.name) && eq(&self.path, &other.path) && eq(&self.runs, &other.runs) && eq(&self.location, &other.location)
    }
}

/// The `location path` an element of the configuration is declared for.
fn iis_location_of(node: roxmltree::Node) -> String {
    node.ancestors().find(|a| a.is_element() && a.tag_name().name() == "location").and_then(|a| a.attribute("path")).unwrap_or("").trim().to_string()
}

/// The handlers a configuration of IIS declares that bring code of their own:
/// every `<add>` of `handlers` or `httpHandlers` with a `type` (a managed
/// handler, a .NET class) or a `scriptProcessor` (the program of a CGI or
/// FastCGI handler, the library of an ISAPI one). An `<add>` with neither only
/// gives a path to a native module: it is not a row.
pub fn iis_handlers_of(text: &str) -> Result<Vec<IisHandler>, String> {
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "add") {
        let Some(parent) = node.parent().filter(|p| p.is_element()) else { continue };
        let section = parent.tag_name().name();
        if section != "handlers" && section != "httpHandlers" {
            continue;
        }
        let written = |attribute: &str| node.attribute(attribute).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
        // (FastCGI writes the arguments of the program after a bar: `php-cgi.exe|-c php.ini`)
        let Some(runs) = written("type").or_else(|| written("scriptProcessor").map(|p| p.replacen('|', " ", 1))) else { continue };
        let path = written("path").unwrap_or_default();
        found.push(IisHandler {
            section: section.to_string(),
            name: written("name").unwrap_or_else(|| path.clone()),
            path,
            verb: written("verb").unwrap_or_default(),
            runs,
            location: iis_location_of(node),
        });
    }
    Ok(found)
}

/// The keys of ASP.NET a configuration writes down (`machineKey`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IisMachineKey {
    /// How many characters the validation key written in the file has; 0 when ASP.NET generates it.
    pub validation: usize,
    /// The same, for the decryption key.
    pub decryption: usize,
    /// The `validation` and `decryption` algorithms, as written.
    pub algorithms: String,
    pub location: String,
}

impl IisMachineKey {
    pub fn place(&self) -> String {
        if self.location.is_empty() { "machineKey".to_string() } else { format!("machineKey (location {})", self.location) }
    }

    /// What the row says: which keys are in the file and how long they are, never the keys.
    pub fn said(&self) -> String {
        let key = |name: &str, length: usize| if length == 0 { format!("{name} generated by ASP.NET") } else { format!("{name} set by hand ({length} characters)") };
        let algorithms = if self.algorithms.is_empty() { String::new() } else { format!(", {}", self.algorithms) };
        format!("machineKey: {}, {}{}", key("validationKey", self.validation), key("decryptionKey", self.decryption), algorithms)
    }

    fn same(&self, other: &IisMachineKey) -> bool {
        self == other
    }
}

/// The `machineKey` elements of a configuration that write a key down. One
/// whose two keys are `AutoGenerate` (what ASP.NET does with no element at
/// all) is not a row.
pub fn iis_machine_keys_of(text: &str) -> Result<Vec<IisMachineKey>, String> {
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "machineKey") {
        let by_hand = |attribute: &str| node.attribute(attribute).map(str::trim).filter(|v| !v.is_empty() && !v.to_ascii_lowercase().starts_with("autogenerate")).map(|v| v.chars().count()).unwrap_or(0);
        let (validation, decryption) = (by_hand("validationKey"), by_hand("decryptionKey"));
        if validation == 0 && decryption == 0 {
            continue;
        }
        let algorithms: Vec<String> = ["validation", "decryption"].iter().filter_map(|a| node.attribute(*a).map(str::trim).filter(|v| !v.is_empty()).map(|v| format!("{a} {v}"))).collect();
        found.push(IisMachineKey { validation, decryption, algorithms: algorithms.join(", "), location: iis_location_of(node) });
    }
    Ok(found)
}

/// The rows of one kind of entry of the configuration of IIS, dated as the
/// modules are: an entry of `applicationHost.config` by the first copy of the
/// history that has it, one of a `web.config` by the file.
fn iis_rows<T>(config_files: &[PathBuf], technique: &str, read: fn(&str) -> Result<Vec<T>, String>, same: fn(&T, &T) -> bool, row: fn(&T) -> (String, String)) -> Vec<Persistence> {
    let mut result = Vec::new();
    for file in config_files {
        if file.metadata().map(|m| m.len() > 64 << 20).unwrap_or(true) {
            continue;
        }
        let Ok(bytes) = std::fs::read(file) else { continue };
        let entries = match read(&task_xml_text(&bytes)) {
            Ok(e) => e,
            Err(e) => {
                diag::record(FaramirError::IisConfigParseError(format!("{}: {e}", file.display())));
                continue;
            }
        };
        if entries.is_empty() {
            continue;
        }
        // (a web.config, or a configuration of the Framework: IIS keeps no history of them)
        let of_a_site = !file.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(IIS_CONFIG_FILE));
        let history = if of_a_site { Vec::new() } else { iis_history_of(file, read) };
        for entry in &entries {
            let when = if of_a_site {
                file_mtime_string(file, false)
            } else {
                match history.iter().position(|(_, had)| had.iter().any(|h| same(h, entry))) {
                    _ if history.is_empty() => String::new(),
                    Some(0) => String::new(),
                    Some(i) => file_mtime_string(&history[i].0, false),
                    None => file_mtime_string(file, false),
                }
            };
            let (place, value) = row(entry);
            out!("\t{place}: {value}");
            let mut p = persist(when, technique, place, value, "System");
            p.origin = file.to_string_lossy().to_string();
            result.push(p);
        }
        // an entry that was added and taken out again: only the history has it
        for (entry, when, copy, by) in iis_removed(&history, &entries, file, same) {
            let (place, value) = row(entry);
            out!("\t{place}: {value} (removed by {by})");
            result.push(iis_removed_row(technique, when, place, value, &copy, &by));
        }
    }
    result
}

/// The handlers of IIS that bring code of their own, of the server
/// (`applicationHost.config`) and of each site (`web.config`). The command of
/// a row starts with the requests the handler answers, which is what tells a
/// planted one from the others: `*.png -> System.Web.UI.PageHandlerFactory`.
pub fn get_iis_handlers(config_files: &[PathBuf]) -> Vec<Persistence> {
    out!("+ Checking the handlers IIS answers requests with (applicationHost.config, web.config).");
    iis_rows(config_files, TechniqueId::IisHandlers.label(), iis_handlers_of, IisHandler::same, |h| (h.place(), h.said()))
}

/// The keys of ASP.NET written in the configuration. The row says which keys
/// are in the file and how long they are: the keys themselves are never copied.
pub fn get_iis_machine_keys(config_files: &[PathBuf]) -> Vec<Persistence> {
    out!("+ Checking for keys of ASP.NET written in the configuration (machineKey).");
    iis_rows(config_files, TechniqueId::IisMachineKey.label(), iis_machine_keys_of, IisMachineKey::same, |k| (k.place(), k.said()))
}

/// Is this the `web.config` of a site: under a folder `inetpub`, at most
/// [`IIS_SITE_DEPTH`] folders below it, and not in the history IIS keeps there?
pub fn is_iis_site_config(path: &Path) -> bool {
    let parts: Vec<String> = path.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    let Some((file, folders)) = parts.split_last() else { return false };
    if file != &IIS_SITE_CONFIG_FILE.to_lowercase() {
        return false;
    }
    let Some(at) = folders.iter().rposition(|p| p == "inetpub") else { return false };
    let below = &folders[at + 1..];
    !below.is_empty() && below.len() <= IIS_SITE_DEPTH && below[0] != "history"
}

/// The configuration of IIS under `source`: the `applicationHost.config` in a
/// folder `inetsrv\config`, and the `web.config` of the sites under `inetpub`.
/// The copies of the history are not rows of their own. A triage often brings
/// `inetpub` and not `System32\inetsrv\config`: on a volume with a history
/// and no configuration, the newest copy of the history is read in its place
/// (it is the configuration as it was when it last changed).
pub fn get_iis_config_files(source: &Path) -> Vec<PathBuf> {
    out!("+ Searching for the configuration of IIS...");
    let named = |dir: Option<&Path>, name: &str| dir.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().eq_ignore_ascii_case(name)).unwrap_or(false);
    let mut files = Vec::new();
    // the volumes a configuration was found on, and the newest copy of each history
    let mut with_config: Vec<PathBuf> = Vec::new();
    let mut newest: Vec<(PathBuf, u64, PathBuf)> = Vec::new();
    // the configuration of the .NET Framework, kept only for a volume that has IIS
    let mut framework: Vec<PathBuf> = Vec::new();
    for entry in WalkDir::new(source).into_iter().flatten() {
        let name = entry.file_name().to_string_lossy();
        if name.eq_ignore_ascii_case(IIS_SITE_CONFIG_FILE) || name.eq_ignore_ascii_case("machine.config") {
            // (judged by its place under the evidence, not by where the evidence is)
            let under = entry.path().strip_prefix(source).unwrap_or(entry.path());
            if is_iis_site_config(under) && entry.path().is_file() {
                out!("\tFound {}", entry.path().display());
                files.push(entry.path().to_path_buf());
            } else if is_framework_config(entry.path()) && entry.path().is_file() {
                framework.push(entry.path().to_path_buf());
            }
            continue;
        }
        if !entry.file_name().to_string_lossy().eq_ignore_ascii_case(IIS_CONFIG_FILE) {
            continue;
        }
        let path = entry.path();
        let folder = path.parent();
        if path.is_file() && named(folder, "config") && named(folder.and_then(|p| p.parent()), "inetsrv") {
            out!("\tFound {}", path.display());
            files.push(path.to_path_buf());
            if let Some(volume) = path.ancestors().nth(5) {
                with_config.push(volume.to_path_buf());
            }
            continue;
        }
        // a copy of the history: `<volume>\inetpub\history\CFGHISTORY_<n>\applicationHost.config`
        let Some(number) = folder.and_then(iis_copy_number) else { continue };
        let history = folder.and_then(|p| p.parent());
        if !path.is_file() || !named(history, "history") || !named(history.and_then(|p| p.parent()), "inetpub") {
            continue;
        }
        let Some(volume) = path.ancestors().nth(4).map(Path::to_path_buf) else { continue };
        match newest.iter_mut().find(|(v, _, _)| *v == volume) {
            Some(known) if known.1 < number => *known = (volume, number, path.to_path_buf()),
            Some(_) => {}
            None => newest.push((volume, number, path.to_path_buf())),
        }
    }
    let mut volumes = with_config.clone();
    for (volume, _, copy) in newest {
        if !with_config.contains(&volume) {
            out!("\tNo applicationHost.config in inetsrv\\config: the newest copy of the history is read, {}", copy.display());
            files.push(copy);
            volumes.push(volume);
        }
    }
    // the sites served from a folder that is not under inetpub (`D:\sites\shop`): the
    // configuration says where each site is, and its web.config is read there
    for volume in &volumes {
        let Some(text) = iis_config_of_volume(volume).and_then(|f| std::fs::read(f).ok()).map(|b| task_xml_text(&b)) else { continue };
        for (drive, parts) in iis_site_folders_of(&text) {
            let Some(folder) = iis_site_folder(volume, drive, &parts) else { continue };
            for entry in WalkDir::new(&folder).max_depth(IIS_SITE_DEPTH).into_iter().flatten() {
                let path = entry.path();
                if entry.file_name().to_string_lossy().eq_ignore_ascii_case(IIS_SITE_CONFIG_FILE) && path.is_file() && !files.iter().any(|f| f == path) {
                    out!("\tFound {} (a site outside inetpub)", path.display());
                    files.push(path.to_path_buf());
                }
            }
        }
    }
    // machine.config and the global web.config of the Framework: every application of
    // ASP.NET starts from them. Only where there is an IIS to serve one.
    for file in framework {
        if file.ancestors().nth(6).is_some_and(|volume| volumes.iter().any(|v| v == volume)) {
            out!("\tFound {}", file.display());
            files.push(file);
        }
    }
    files
}

// ─── File discovery ─────────────────────────────────────────────────────────

pub fn get_settings_json_files(source: &Path) -> Vec<PathBuf> {
    out!("+ Searching for settings.json files...");
    let mut files = Vec::new();
    for entry in WalkDir::new(source).into_iter().flatten() {
        let path = entry.path();
        if entry.file_name() != "settings.json" || !path.is_file() {
            continue;
        }
        let is_terminal = path.ancestors().any(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().contains("Microsoft.WindowsTerminal"))
                .unwrap_or(false)
        });
        if is_terminal {
            out!("\tFound settings.json: {}", path.display());
            files.push(path.to_path_buf());
        }
    }
    if files.is_empty() {
        out!("No settings.json files found.");
    }
    files
}

/// The files of the Startup folders under `source`: those whose folder is
/// named `Startup`. The `Scripts\Startup` folder of Group Policy is not one of
/// them: its scripts are run by Group Policy and are rows of that technique.
pub fn get_startup_files(source: &Path) -> Vec<PathBuf> {
    out!("+ Searching for startup files...");
    let mut files = Vec::new();
    for entry in WalkDir::new(source).into_iter().flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let named = |dir: Option<&Path>, name: &str| dir.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().eq_ignore_ascii_case(name)).unwrap_or(false);
        let folder = path.parent();
        let in_startup = named(folder, "Startup") && !named(folder.and_then(|p| p.parent()), "Scripts");
        if in_startup {
            out!("\tFound startup file: {}", path.display());
            files.push(path.to_path_buf());
        }
    }
    if files.is_empty() {
        out!("No startup files found.");
    }
    files
}

// ─── Dispatch ───────────────────────────────────────────────────────────────

/// Run one technique. `source` is the evidence directory for filesystem techniques.
pub fn run_technique(id: TechniqueId, set: &mut HiveSet, source: Option<&Path>) -> Vec<Persistence> {
    match id {
        TechniqueId::Run => get_run(set),
        TechniqueId::RunOnce => get_runonce(set),
        TechniqueId::RunEx => get_runex(set),
        TechniqueId::RunOnceEx => get_runonceex(set),
        TechniqueId::ImageFileExecutionOptions => get_image_file_execution_options(set),
        TechniqueId::NldpDllOverridePath => get_nldp_dll_override_path(set),
        TechniqueId::AeDebug => get_aedebug(set),
        TechniqueId::WerFaultHangs => get_wer_fault_hangs(set),
        TechniqueId::CmdAutorun => get_cmd_autorun(set),
        TechniqueId::ExplorerLoad => get_explorer_load(set),
        TechniqueId::WinlogonUserinit => get_winlogon_userinit(set),
        TechniqueId::WinlogonShell => get_winlogon_shell(set),
        TechniqueId::TerminalProfileStartOnUserLogin => {
            let files = source.map(get_settings_json_files).unwrap_or_default();
            get_terminal_profile_start_on_user_login(&files)
        }
        TechniqueId::AppCertDlls => get_app_cert_dlls(set),
        TechniqueId::AppPaths => get_app_paths(set),
        TechniqueId::ServiceDlls => get_service_dlls(set),
        TechniqueId::GpExtensionDlls => get_gp_extension_dlls(set),
        TechniqueId::WinlogonMpNotify => get_winlogon_mpnotify(set),
        TechniqueId::ChmHelperDll => get_chm_helper_dll(set),
        TechniqueId::StartupPrograms => {
            let files = source.map(get_startup_files).unwrap_or_default();
            get_startup_programs(&files)
        }
        TechniqueId::ScheduledTasks => get_scheduled_tasks(set, source),
        TechniqueId::WmiSubscriptions => super::wmi::get_wmi_subscriptions(source),
        TechniqueId::WindowsServices => get_windows_services(set),
        TechniqueId::UserInitMprScript => get_user_init_mpr_script(set),
        TechniqueId::HhCtrlHijacking => get_hhctrl_hijacking(set),
        TechniqueId::AppInitDlls => get_app_init_dlls(set),
        TechniqueId::LsaPackages => get_lsa_packages(set),
        TechniqueId::BootExecute => get_boot_execute(set),
        TechniqueId::ActiveSetup => get_active_setup(set),
        TechniqueId::Screensaver => get_screensaver(set),
        TechniqueId::SilentProcessExit => get_silent_process_exit(set),
        TechniqueId::ComHijacking => get_com_hijacking(set),
        TechniqueId::PrintMonitors => get_print_monitors(set),
        TechniqueId::TimeProviders => get_time_providers(set),
        TechniqueId::NetshHelperDlls => get_netsh_helper_dlls(set),
        TechniqueId::PowerShellProfiles => source.map(get_powershell_profiles).unwrap_or_default(),
        TechniqueId::PoliciesRun => super::extra::get_policies_run(set),
        TechniqueId::StartupFolderRedirect => super::extra::get_startup_folder_redirect(set),
        TechniqueId::ShellServiceObjectDelayLoad => super::extra::get_ssodl(set),
        TechniqueId::SecurityProviders => super::extra::get_security_providers(set),
        TechniqueId::WinlogonNotify => super::extra::get_winlogon_notify(set),
        TechniqueId::NetworkProviders => super::extra::get_network_providers(set),
        TechniqueId::CredentialProviders => super::extra::get_credential_providers(set),
        TechniqueId::TerminalServerPrograms => super::extra::get_terminal_server_programs(set),
        TechniqueId::CorProfiler => super::extra::get_cor_profiler(set),
        TechniqueId::ComTreatAs => super::extra::get_com_treatas(set),
        TechniqueId::GpoScripts => super::extra::get_gpo_scripts(set, source),
        TechniqueId::FileAssociations => super::extra::get_file_associations(set),
        TechniqueId::OfficeAddins => super::extra::get_office_addins(set),
        TechniqueId::ShellExtensions => super::extra::get_shell_extensions(set),
        TechniqueId::ServiceFailureCommand => super::extra::get_service_failure_commands(set),
        TechniqueId::SafeBootAlternateShell => super::extra::get_safeboot_alternate_shell(set),
        TechniqueId::BrowserExtensions => super::extra::get_browser_extensions(set, source),
        TechniqueId::ApplicationShims => super::more::get_application_shims(set),
        TechniqueId::PrintProcessors => super::more::get_print_processors(set),
        TechniqueId::TelemetryController => super::more::get_telemetry_controller(set),
        TechniqueId::WinlogonExtras => super::more::get_winlogon_extras(set),
        TechniqueId::ServerPluginDlls => super::more::get_server_plugin_dlls(set),
        TechniqueId::AutodialDll => super::more::get_autodial_dll(set),
        TechniqueId::AmsiProviders => super::more::get_amsi_providers(set),
        TechniqueId::OfficeTest => super::more::get_office_test(set),
        TechniqueId::OutlookPersistence => super::more::get_outlook_persistence(set),
        TechniqueId::BootVerificationProgram => super::more::get_boot_verification_program(set),
        TechniqueId::DotNetDebugger => super::more::get_dotnet_debugger(set),
        TechniqueId::AccessibilityTools => super::more::get_accessibility_tools(set),
        TechniqueId::WinsockProviders => super::rest::get_winsock_providers(set),
        TechniqueId::CodecDrivers => super::rest::get_codec_drivers(set),
        TechniqueId::FontDrivers => super::rest::get_font_drivers(set),
        TechniqueId::PerformanceCounterDlls => super::rest::get_performance_counter_dlls(set),
        TechniqueId::MsdtcLibraries => super::rest::get_msdtc_libraries(set),
        TechniqueId::DiskCleanupHandlers => super::rest::get_disk_cleanup_handlers(set),
        TechniqueId::IisModules => {
            let files = source.map(get_iis_config_files).unwrap_or_default();
            get_iis_modules(&files)
        }
        TechniqueId::IisHandlers => {
            let files = source.map(get_iis_config_files).unwrap_or_default();
            get_iis_handlers(&files)
        }
        TechniqueId::IisMachineKey => {
            let files = source.map(get_iis_config_files).unwrap_or_default();
            get_iis_machine_keys(&files)
        }
        TechniqueId::BitsJobs => super::bits::get_bits_jobs(source),
        TechniqueId::DeletedRegistry => super::deleted::scan_set(set),
    }
}

/// Run every technique against the set and the evidence directory.
pub fn run_all(set: &mut HiveSet, source: &Path) -> Vec<Persistence> {
    let mut all = Vec::new();
    let to_read: Vec<TechniqueId> = TechniqueId::ALL.into_iter().filter(|id| !(id.is_registry_based() && set.is_empty())).collect();
    for (i, id) in to_read.iter().enumerate() {
        let found = run_technique(*id, set, Some(source));
        // (said as each ends: it is what a window shows of a run that takes long)
        crate::progress::technique("windows", &super::technique_slug(id.label()), found.len(), i + 1, to_read.len());
        all.extend(found);
    }
    all
}

#[cfg(test)]
mod principal_tests {
    use super::task_runs_as;

    fn runs_as(principal: &str) -> &'static str {
        let xml = format!(
            r#"<?xml version="1.0"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><LogonTrigger><UserId>S-1-5-21-1-2-3-1001</UserId></LogonTrigger></Triggers><Principals><Principal id="Author">{principal}</Principal></Principals><Actions><Exec><Command>x.exe</Command></Exec></Actions></Task>"#
        );
        task_runs_as(&roxmltree::Document::parse(&xml).unwrap())
    }

    #[test]
    fn a_task_runs_as_what_its_principal_says() {
        for system in ["<UserId>S-1-5-18</UserId>", "<UserId>S-1-5-19</UserId>", "<UserId>S-1-5-20</UserId>", "<UserId>NT AUTHORITY\\SYSTEM</UserId>", "<UserId>SYSTEM</UserId>", "<GroupId>S-1-5-32-544</GroupId>", "<GroupId>BUILTIN\\Administrators</GroupId>", "<RunLevel>HighestAvailable</RunLevel>"] {
            assert_eq!(runs_as(system), "System", "{system}");
        }
        for user in ["<UserId>S-1-5-21-1-2-3-1001</UserId>", "<UserId>WS01\\bob</UserId>", "<GroupId>S-1-5-32-545</GroupId>", "<GroupId>S-1-5-4</GroupId>", "<GroupId>S-1-5-11</GroupId>"] {
            assert_eq!(runs_as(user), "User", "{user}");
        }
    }
}
