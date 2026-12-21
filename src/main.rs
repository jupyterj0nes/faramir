use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum};

use faramir::windows::{self, diag, HiveSet, TechniqueId};
use faramir::{carve, csv_out, event, ingest, parsers};

// ─── CLI ─────────────────────────────────────────────────────────────────────

#[derive(Clone, ValueEnum, Debug, PartialEq)]
enum Action {
    All,
    GetRun,
    GetRunOnce,
    GetRunEx,
    GetRunOnceEx,
    GetImageFileExecutionOptions,
    GetNldpDllOverridePath,
    GetAedebug,
    GetWerFaultHangs,
    GetCmdAutorun,
    GetExplorerLoad,
    GetWinlogonUserinit,
    GetWinlogonShell,
    GetTerminalProfileStartOnUserLogin,
    GetAppCertDlls,
    GetAppPaths,
    GetServiceDlls,
    GetGpExtensionDlls,
    GetWinlogonMpNotify,
    GetChmHelperDll,
    GetStartupPrograms,
    GetScheduledTasks,
    /// WMI event subscriptions, read from the WMI repository (OBJECTS.DATA): what a CommandLineEventConsumer or an ActiveScriptEventConsumer runs, with the query that starts it; also the ones that were deleted and are still in an old page of the repository
    GetWmiSubscriptions,
    GetWindowsServices,
    GetUserInitMprScript,
    GetHhCtrlHijacking,
    GetAppInitDlls,
    GetLsaPackages,
    GetBootExecute,
    GetActiveSetup,
    GetScreensaver,
    GetSilentProcessExit,
    GetComHijacking,
    GetPrintMonitors,
    GetTimeProviders,
    GetNetshHelperDlls,
    GetPowerShellProfiles,
    GetPoliciesRun,
    GetStartupFolderRedirect,
    GetShellServiceObjectDelayLoad,
    GetSecurityProviders,
    GetWinlogonNotify,
    GetNetworkProviders,
    GetCredentialProviders,
    GetTerminalServerPrograms,
    GetCorProfiler,
    GetComTreatAs,
    GetGpoScripts,
    GetFileAssociations,
    GetOfficeAddins,
    GetShellExtensions,
    GetServiceFailureCommand,
    GetSafeBootAlternateShell,
    GetBrowserExtensions,
    /// Application shim databases installed on the system (AppCompatFlags InstalledSDB) and the programs each is applied to (AppCompatFlags Custom)
    GetApplicationShims,
    /// Print processor DLLs of every print environment, other than winprint.dll
    GetPrintProcessors,
    /// The command each entry of AppCompatFlags TelemetryController makes the Compatibility Appraiser run
    GetTelemetryController,
    /// The Winlogon values Taskman, VMApplet, AppSetup, GinaDLL, System and UIHost, in HKLM and HKCU
    GetWinlogonExtras,
    /// DLLs a domain controller, a DNS server or lsass loads as plugins: NTDS DirectoryServiceExtPt and LsaDbExtPt, DNS ServerLevelPluginDll, LsaExtensionConfig Extensions
    GetServerPluginDlls,
    /// The Winsock autodial DLL (WinSock2 Parameters AutodialDLL) when it is not rasadhlp.dll
    GetAutodialDll,
    /// AMSI providers other than Windows Defender, each resolved to its DLL
    GetAmsiProviders,
    /// The DLL of the Office test key (Office test Special Perf), loaded by every Office program
    GetOfficeTest,
    /// Outlook home pages (WebView URL, Today UserDefinedUrl) and LoadMacroProviderOnBoot
    GetOutlookPersistence,
    /// The boot verification program and the extension of the service control manager
    GetBootVerificationProgram,
    /// The .NET managed debugger (DbgManagedDebugger), Wow6432Node too
    GetDotNetDebugger,
    /// What each accessibility tool of the logon screen starts (Accessibility ATs StartExe)
    GetAccessibilityTools,
    /// Winsock providers that are not Windows' own: transport providers (Protocol_Catalog9) and namespace providers (NameSpace_Catalog5)
    GetWinsockProviders,
    /// Codecs and media drivers of Drivers32 that a stock Windows does not have, Wow6432Node too
    GetCodecDrivers,
    /// Font drivers other than the Adobe Type Manager driver
    GetFontDrivers,
    /// Performance counter DLLs (Services Performance Library) outside the Windows folder
    GetPerformanceCounterDlls,
    /// The Oracle libraries MSDTC loads (MTxOCI), when their names or folders are not the ones Windows puts
    GetMsdtcLibraries,
    /// Disk Cleanup handlers (VolumeCaches) whose DLL is outside the Windows folder, and the commands they run
    GetDiskCleanupHandlers,
    /// The modules IIS loads into every worker process (w3wp.exe), read from Windows\System32\inetsrv\config\applicationHost.config: the native ones (globalModules, a DLL each) and the managed ones (modules, a .NET class each). A row is dated by the copies IIS keeps of its configuration (inetpub\history): the time of the first copy that has the module; a module already in the oldest copy, or on a server with no history, has no date
    GetIisModules,
    /// The handlers of IIS that bring code of their own, read from applicationHost.config and from the web.config of each site under inetpub (sections handlers and httpHandlers): a managed handler (a .NET class) or the program or library of a CGI, FastCGI or ISAPI one, with the requests it answers (path and verb). Unlike a module, a handler runs only for the requests its path matches. Dated as the modules are; a handler of a web.config is dated by that file
    GetIisHandlers,
    /// The keys of ASP.NET written in the configuration of IIS (the machineKey element of a web.config or of applicationHost.config). The row says which of the two keys is written in the file and how long it is, never the key. It runs nothing: whoever knows the keys can sign a ViewState the server accepts, which is a way back in after patching
    GetIisMachineKey,
    /// BITS jobs, read from the files of the queue (qmgr.db, or qmgr0.dat and qmgr1.dat) and the logs beside them: the program a job runs when it ends, or what it fetches and where to; also the jobs that are no longer in the queue and are still in a page
    GetBitsJobs,
    GetDeletedPersistence,
    GetLinuxPersistence,
}

impl Action {
    fn technique(&self) -> Option<TechniqueId> {
        Some(match self {
            Action::GetRun => TechniqueId::Run,
            Action::GetRunOnce => TechniqueId::RunOnce,
            Action::GetRunEx => TechniqueId::RunEx,
            Action::GetRunOnceEx => TechniqueId::RunOnceEx,
            Action::GetImageFileExecutionOptions => TechniqueId::ImageFileExecutionOptions,
            Action::GetNldpDllOverridePath => TechniqueId::NldpDllOverridePath,
            Action::GetAedebug => TechniqueId::AeDebug,
            Action::GetWerFaultHangs => TechniqueId::WerFaultHangs,
            Action::GetCmdAutorun => TechniqueId::CmdAutorun,
            Action::GetExplorerLoad => TechniqueId::ExplorerLoad,
            Action::GetWinlogonUserinit => TechniqueId::WinlogonUserinit,
            Action::GetWinlogonShell => TechniqueId::WinlogonShell,
            Action::GetTerminalProfileStartOnUserLogin => TechniqueId::TerminalProfileStartOnUserLogin,
            Action::GetAppCertDlls => TechniqueId::AppCertDlls,
            Action::GetAppPaths => TechniqueId::AppPaths,
            Action::GetServiceDlls => TechniqueId::ServiceDlls,
            Action::GetGpExtensionDlls => TechniqueId::GpExtensionDlls,
            Action::GetWinlogonMpNotify => TechniqueId::WinlogonMpNotify,
            Action::GetChmHelperDll => TechniqueId::ChmHelperDll,
            Action::GetStartupPrograms => TechniqueId::StartupPrograms,
            Action::GetScheduledTasks => TechniqueId::ScheduledTasks,
            Action::GetWmiSubscriptions => TechniqueId::WmiSubscriptions,
            Action::GetWindowsServices => TechniqueId::WindowsServices,
            Action::GetUserInitMprScript => TechniqueId::UserInitMprScript,
            Action::GetHhCtrlHijacking => TechniqueId::HhCtrlHijacking,
            Action::GetAppInitDlls => TechniqueId::AppInitDlls,
            Action::GetLsaPackages => TechniqueId::LsaPackages,
            Action::GetBootExecute => TechniqueId::BootExecute,
            Action::GetActiveSetup => TechniqueId::ActiveSetup,
            Action::GetScreensaver => TechniqueId::Screensaver,
            Action::GetSilentProcessExit => TechniqueId::SilentProcessExit,
            Action::GetComHijacking => TechniqueId::ComHijacking,
            Action::GetPrintMonitors => TechniqueId::PrintMonitors,
            Action::GetTimeProviders => TechniqueId::TimeProviders,
            Action::GetNetshHelperDlls => TechniqueId::NetshHelperDlls,
            Action::GetPowerShellProfiles => TechniqueId::PowerShellProfiles,
            Action::GetPoliciesRun => TechniqueId::PoliciesRun,
            Action::GetStartupFolderRedirect => TechniqueId::StartupFolderRedirect,
            Action::GetShellServiceObjectDelayLoad => TechniqueId::ShellServiceObjectDelayLoad,
            Action::GetSecurityProviders => TechniqueId::SecurityProviders,
            Action::GetWinlogonNotify => TechniqueId::WinlogonNotify,
            Action::GetNetworkProviders => TechniqueId::NetworkProviders,
            Action::GetCredentialProviders => TechniqueId::CredentialProviders,
            Action::GetTerminalServerPrograms => TechniqueId::TerminalServerPrograms,
            Action::GetCorProfiler => TechniqueId::CorProfiler,
            Action::GetComTreatAs => TechniqueId::ComTreatAs,
            Action::GetGpoScripts => TechniqueId::GpoScripts,
            Action::GetFileAssociations => TechniqueId::FileAssociations,
            Action::GetOfficeAddins => TechniqueId::OfficeAddins,
            Action::GetShellExtensions => TechniqueId::ShellExtensions,
            Action::GetServiceFailureCommand => TechniqueId::ServiceFailureCommand,
            Action::GetSafeBootAlternateShell => TechniqueId::SafeBootAlternateShell,
            Action::GetBrowserExtensions => TechniqueId::BrowserExtensions,
            Action::GetApplicationShims => TechniqueId::ApplicationShims,
            Action::GetPrintProcessors => TechniqueId::PrintProcessors,
            Action::GetTelemetryController => TechniqueId::TelemetryController,
            Action::GetWinlogonExtras => TechniqueId::WinlogonExtras,
            Action::GetServerPluginDlls => TechniqueId::ServerPluginDlls,
            Action::GetAutodialDll => TechniqueId::AutodialDll,
            Action::GetAmsiProviders => TechniqueId::AmsiProviders,
            Action::GetOfficeTest => TechniqueId::OfficeTest,
            Action::GetOutlookPersistence => TechniqueId::OutlookPersistence,
            Action::GetBootVerificationProgram => TechniqueId::BootVerificationProgram,
            Action::GetDotNetDebugger => TechniqueId::DotNetDebugger,
            Action::GetAccessibilityTools => TechniqueId::AccessibilityTools,
            Action::GetWinsockProviders => TechniqueId::WinsockProviders,
            Action::GetCodecDrivers => TechniqueId::CodecDrivers,
            Action::GetFontDrivers => TechniqueId::FontDrivers,
            Action::GetPerformanceCounterDlls => TechniqueId::PerformanceCounterDlls,
            Action::GetMsdtcLibraries => TechniqueId::MsdtcLibraries,
            Action::GetDiskCleanupHandlers => TechniqueId::DiskCleanupHandlers,
            Action::GetIisModules => TechniqueId::IisModules,
            Action::GetIisHandlers => TechniqueId::IisHandlers,
            Action::GetIisMachineKey => TechniqueId::IisMachineKey,
            Action::GetBitsJobs => TechniqueId::BitsJobs,
            Action::GetDeletedPersistence => TechniqueId::DeletedRegistry,
            Action::All | Action::GetLinuxPersistence => return None,
        })
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "faramir",
    version,
    about = "Forensic persistence hunting tool for Windows and Linux triage, images (E01/RAW/ZIP) and offline filesystems"
)]
struct Args {
    /// Directory or drive to process (mounted volume, folder, etc.)
    #[arg(short = 'd', long = "directory", value_name = "DIR")]
    directory: Vec<String>,

    /// Individual files to process (disk images: .E01, .raw, .dd, .vmdk, .vhd(x), .qcow2, or any file whose content is a disk image, such as a cloud snapshot with no extension; archives: .zip, .tar.gz; hives)
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    file: Vec<String>,

    /// The CSV file the timeline is written to. Default: `faramir.output.csv` in the current folder (with --case: `<CASE>.csv` beside the case, and the case remembers what -o says). A folder that exists is taken as the folder to write that file in. A file already there is REPLACED; when it is a faramir timeline with verdicts or notes of an analyst, they are carried onto the rows of the new one that are the same (as --carry-marks does, and the run says so), and when some of them are of rows the new timeline does not have, they are kept in the one file of the timeline (the `marks_left` part: see --state) and go back onto their rows when a later run has them again; no `.bak` is written. The folder is checked to be writable before the evidence is read
    #[arg(short = 'o', long = "output", value_name = "OUTPUT")]
    output: Option<PathBuf>,

    /// Legacy flag: Directory where the Windows/Linux machine was mounted
    #[arg(long = "source-evidence", value_name = "DIR")]
    source_evidence: Option<PathBuf>,

    /// Legacy flag: the CSV file to write (the same as --output, which wins when both are given)
    #[arg(long = "csv-output", value_name = "FILE")]
    csv_output: Option<PathBuf>,

    /// Suppress verbose logging
    #[arg(long = "silent")]
    silent: bool,

    /// Also print informational diagnostics (companion files skipped, logs matched remotely, ...)
    #[arg(long = "verbose")]
    verbose: bool,

    /// Also carve registry hives out of the raw bytes of every disk image, and
    /// of plain files given with -f that are not hives (pagefile, memory dump,
    /// unallocated-space dump). Reads the whole image; off by default. Every
    /// finding it produces is tagged "carved". The same pass reads the event
    /// log chunks that are in no log any more (a log that was cleared, a log
    /// file that was deleted) and adds the persistence events in them: a
    /// service installed (7045, 4697), a task created, updated or deleted
    /// (4698, 4702, 4699; 106, 140, 141 of the scheduler, which name the task
    /// only) and a WMI consumer bound to a filter (5861; Sysmon 19, 20, 21).
    /// Their recovered_from is evtx:<offset of the chunk>:<record id>. With an
    /// action other than all, get-windows-services or get-scheduled-tasks the
    /// chunks are not read. Also in the same pass: the hive bins that are on
    /// their own are put back as hives when their root key is among them (rows
    /// "put back from bins found on their own", confidence low); the $MFT
    /// records found anywhere on the disk give the tasks, Startup entries and
    /// Group Policy scripts the volume no longer has (recovered_from
    /// carved:<offset>); and the free space is looked at for the text of Linux
    /// systemd units, crontabs and SSH key files that were deleted (artifacts
    /// linux:carved:..., no date). See --carve-unallocated to read only the
    /// free space. (The logs that are still there need no option: they
    /// are read in every run, and what they say was installed and is there no
    /// more is tagged "logged".)
    #[arg(long = "carve")]
    carve: bool,

    /// Carve as --carve does, but read only the bytes of each disk image that belong to no file: the clusters its NTFS volumes mark free in $Bitmap, the blocks its ext2/3/4 volumes mark free in their block bitmaps, and what lies outside every volume. Quicker (what is in use is not read) and nothing a file still holds comes out twice; what is left out is what lies INSIDE files: a hive in the pagefile or the hibernation file, the old blocks a shadow copy keeps, and the $MFT of the volume itself, so a record found in free space is placed only when the records of its folders are in free space too. A volume whose map is not read (another file system, BitLocker, LVM) is read whole. Implies --carve; in a case it is not remembered (it is how this run reads, not what the case is)
    #[arg(long = "carve-unallocated")]
    carve_unallocated: bool,

    /// Baseline date: rows written before it are what the machine looked like
    /// when it was trusted (`baseline`); rows after it are tested against them
    /// and are `candidate` when nothing else is said about them.
    /// YYYY-MM-DD[ HH:MM[:SS]]. `--investigation-from` is masstin's name for it.
    /// `--baseline none`: no baseline date (with --case, the one the case
    /// remembers is forgotten).
    #[arg(long = "baseline", visible_alias = "investigation-from", value_name = "DATE")]
    baseline: Option<String>,

    /// False-discovery rate of the statistical test (the share of "significant"
    /// rows allowed to be false alarms). A number above 0 and below 1 (0 and 1
    /// are refused, ERR_HUNT_ALPHA_INVALID); default 0.05. A smaller number
    /// calls fewer rows significant. With --case it is remembered.
    #[arg(long = "alpha", value_name = "ALPHA", default_value_t = faramir::hunt::DEFAULT_ALPHA)]
    alpha: f64,

    /// faramir CSV of a clean host: its entries are known good on every host
    /// (user names, SIDs and drive letters are neutralised). Repeatable.
    /// `--known-good none`: no such file (with --case, the ones the case
    /// remembers are forgotten).
    #[arg(long = "known-good", value_name = "CSV")]
    known_good: Vec<PathBuf>,

    /// Do not hunt: leave hunt, hunt_score and hunt_why empty.
    #[arg(long = "no-hunt")]
    no_hunt: bool,

    /// Tell the hunt about one rule of its catalogue, as ID=SETTING. `H1002=off`: the rule is not run (no clause in hunt_why, no points, no state). `H1027=high`, `=medium`, `=low`: the rule gives the state of that level (high: significant; medium: candidate; low: none by itself). `H1027=default`: back to the level of the catalogue. `none`: every setting forgotten. The points of a rule cannot be set: they are measured on clean machines, which is what makes hunt_score mean "one clean row in so many". Repeatable. With --case the settings are kept with the case and the hunt runs again over its rows; --rules lists the rules, --why ROW shows what each one added to a row
    #[arg(long = "rule", value_name = "ID=SETTING")]
    rule: Vec<String>,

    /// List the rules of the hunt and exit: id, level (and what --rule set it to; with --case, what the case keeps), the points it is worth on Windows and on Linux (0: it fires on more than one clean row in ten there, and does not count), its ATT&CK technique and its title
    #[arg(long = "rules", conflicts_with_all = ASK_APART)]
    rules: bool,

    /// Why a row has its hunt_score, and exit: ROW is the number of the row in the timeline of the case (1 is the first row under the header). First the row: its time, host, artifact and command, and under `decoded:` what the command carries encoded when it does (the script of PowerShell's -EncodedCommand, the text given to FromBase64String, what a shell pipes into `base64 -d`), as the window shows it in the details of the row. Then each rule that fired with the points it added, the rules that count once because they read the same fact, what the statistical test gave, and how the score comes out of the two (the larger, never the sum). Nothing is read or hunted again: it is worked out from the hunt columns of the row
    #[arg(long = "why", value_name = "ROW", requires = "subject", conflicts_with_all = ASK_APART.iter().copied().chain(["rule", "rules"]))]
    why: Option<usize>,

    /// The rows of the timeline of the case, as a table, and exit: ROW (the number --why, --mark and --live-remove take), time, host, what the hunt said, score, technique, how it was found, user, verdict and the whole command. Narrowed by --filter, --search and --view, ordered by --by-score: what the table of the window shows with the same filter. Given --filter, --search, --view or --by-score and nothing else to do, the rows are printed too. Nothing is read or hunted again
    #[arg(long = "rows", requires = "subject", conflicts_with_all = WORK_APART)]
    rows: bool,

    /// Write the rows of the timeline of the case that --filter, --search and --view let through (every row without them) to this CSV, and exit: a timeline as faramir writes one, the same 19 columns, in the order asked (--by-score). It opens with --ui-timeline and is taken by --carry-marks
    #[arg(long = "export", value_name = "CSV", requires = "subject", conflicts_with_all = WORK_APART)]
    export: Option<PathBuf>,

    /// The figures of the case, and exit: rows by what the hunt said, rows marked, and rows, flagged rows and significant rows by host, by technique, by how the entry was found, by user, by score and by day (the 15 days with most flagged rows). What Overview, Chronicle and Explorer draw in the window. Narrowed by --filter, --search and --view
    #[arg(long = "summary", requires = "subject", conflicts_with_all = WORK_APART)]
    summary: bool,

    /// Narrow the rows --rows, --export, --summary, --mark shown, --save-view and --to-agentc00pr work on. Repeatable; the parts add up. `host=NAME`, `technique=NAME` (as --rows writes it: `scheduled task`), `found=STATE` (live, deleted, carved…), `user=NAME`, `system=windows|linux`, `hunt=significant|candidate|habitual|baseline|not-evaluated` (several add), `score=N` (N or more) or `score=N-M`, `hosts=N`, `hosts=N-M` or `hosts=N+` (the entry is on that many hosts of the case: `hosts=1` is what only one machine has), `hour=DAY,HOUR` (`hour=sat,03`, UTC), `contains=COLUMN:TEXT` and `not-contains=COLUMN:TEXT` (COLUMN: command, host, technique, user, process, source, state, why, verdict, notes, time; any case), `from=DATE`, `to=DATE` (`2026-10-26` or `"2026-10-26 14:00:00"`, UTC), `not-host=NAME`, `not-technique=NAME`, `marked` (the rows you marked), `gone` (no longer on the live system). The same parts --ui-filter takes. What is not a part is ERR_CASE_FILTER_INVALID
    #[arg(long = "filter", value_name = "PART", requires = "subject", conflicts_with_all = WORK_APART)]
    filter: Vec<String>,

    /// Narrow the rows to the ones that hold every one of these words, in any case, in the host, artifact, users, process, command, source, hunt_why, verdict or notes: the search box of the window
    #[arg(long = "search", value_name = "WORDS", requires = "subject", conflicts_with_all = WORK_APART)]
    search: Option<String>,

    /// Narrow the rows by a view: one kept in the case (--save-view) or one every case has ("Everything", "What the hunt flagged", "Significant only", "No longer on the live system", "What I marked"). --views lists them. Any --filter adds to it. A name that is not a view is ERR_CASE_VIEW_NOT_FOUND
    #[arg(long = "view", value_name = "NAME", requires = "subject", conflicts_with_all = WORK_APART)]
    view: Option<String>,

    /// Order the rows by what the hunt said and their score, highest first, not by time
    #[arg(long = "by-score", requires = "subject", conflicts_with_all = WORK_APART)]
    by_score: bool,

    /// Mark rows of the timeline of the case with your verdict or a note, and exit: ROWS are their numbers as --rows writes them (`12`, `3,7,10-12`), or `shown` for every row --filter, --search or --view let through. Say what with --verdict, --note or both; what is not given stays as the row has it. Written to the timeline of the case, in its `verdict` and `notes` columns, as a mark made in the window. A row the timeline does not have is ERR_CASE_MARK_INVALID and nothing is written
    #[arg(long = "mark", value_name = "ROWS", requires = "subject", conflicts_with_all = WORK_APART)]
    mark: Option<String>,

    /// With --mark: the verdict. `suspicious`, `confirmed`, `benign`, or `none` to take it off
    #[arg(long = "verdict", value_name = "VERDICT", requires = "mark")]
    verdict: Option<String>,

    /// With --mark: the note of the rows. An empty text (`--note ""`) takes it off
    #[arg(long = "note", value_name = "TEXT", requires = "mark")]
    note: Option<String>,

    /// Print the notes of the case (the ones the Notes button of the window keeps), and exit
    #[arg(long = "notes", requires = "subject", conflicts_with_all = WORK_APART)]
    notes: bool,

    /// Write the notes of the case, and exit: the whole text, in place of the one it had. An empty text (`--set-notes ""`) takes them off
    #[arg(long = "set-notes", value_name = "TEXT", requires = "subject", conflicts_with_all = WORK_APART)]
    set_notes: Option<String>,

    /// List the views, and exit: the ones every case has and the ones kept in this case, each with the options that ask the same
    #[arg(long = "views", requires = "subject", conflicts_with_all = WORK_APART)]
    views: bool,

    /// Keep what --filter, --search, --view and --by-score ask for in the case, under this name, and exit: the Views menu of the window offers it, and --view takes it. A view of that name is replaced
    #[arg(long = "save-view", value_name = "NAME", requires = "subject", conflicts_with_all = WORK_APART)]
    save_view: Option<String>,

    /// Forget a view kept in the case, and exit. The views every case has cannot be forgotten
    #[arg(long = "delete-view", value_name = "NAME", requires = "subject", conflicts_with_all = WORK_APART)]
    delete_view: Option<String>,

    /// Take the timeline of the case to agentc00pr and open its window on it, as "agentc00pr" in the window does: FOLDER is the folder of a case of agentc00pr (the timeline is added to it) or a folder that is not one yet (the case is made there, see --agentc00pr-name). With --filter, --search or --view, agentc00pr opens on those rows only (2000 at most). agentc00pr is the one next to faramir, or on the PATH. The case of faramir remembers the case it was taken to. ERR_CASE_AGENTC00PR when agentc00pr is not found or does not take it
    #[arg(long = "to-agentc00pr", value_name = "FOLDER", requires = "subject", conflicts_with_all = WORK_APART)]
    to_agentc00pr: Option<String>,

    /// With --to-agentc00pr and a folder that is not a case yet: the name of the new case of agentc00pr (the name of the folder when not given)
    #[arg(long = "agentc00pr-name", value_name = "NAME", requires = "to_agentc00pr")]
    agentc00pr_name: Option<String>,

    /// Earlier faramir CSV of the same evidence: its verdict and notes are
    /// copied onto every row with the same 14 event columns. Repeatable.
    #[arg(long = "carry-marks", value_name = "CSV")]
    carry_marks: Vec<PathBuf>,

    /// Targets (disk images, triage archives, directories, files) analysed at
    /// the same time, each on its own thread. Default, and 0: every thread
    /// the system gives the process (the logical cores, less any affinity or
    /// container limit), never more than there are targets. 1 is the
    /// sequential run. Each job needs about the memory of the largest dirty
    /// hive of its host, so lower it on a machine with little RAM; the CSV is
    /// the same whatever the number.
    #[arg(long = "jobs", value_name = "N")]
    jobs: Option<usize>,

    /// Folder for the temporary files of the run (what is copied out of the evidence to be read: hives, task and unit files, carved hives). Default: the system's temporary folder, or a `faramir-temp` folder beside the timeline when the system's disk has less than 20 GB free and the timeline's has twice as much. The same as the FARAMIR_TEMP variable. Whatever the folder, its disk always keeps a reserve free (2 GB, or an eighth of a small disk; FARAMIR_TEMP_RESERVE_MB): a target that would not leave it waits, and after 10 minutes (FARAMIR_SPACE_WAIT_MIN) is left out and said so. Memory is looked after the same way: while targets are running, another one starts only with 1 GB free (FARAMIR_MEMORY_FLOOR_MB), else it waits for them
    #[arg(long = "temp", value_name = "DIR")]
    temp: Option<PathBuf>,

    /// Work on a case: a file `<CASE>.faramir` that remembers the evidence given so far, the rows each piece gave and how the timeline is hunted, and writes the timeline `<CASE>.csv` beside it (or where -o says). The file is created the first time. Evidence given with -f / -d is ADDED to the case: only the pieces not read yet are read, then the hunt runs again over the rows of every piece (one more host changes what is said of the others) and the timeline is written anew, keeping the verdict and notes already in it. With no -f / -d the case is hunted and written again, which is how a new --baseline, --alpha or --known-good is applied without reading any evidence. --baseline, --alpha, --known-good, --carve and --no-hunt are remembered in the case: give them once
    #[arg(long = "case", value_name = "CASE", group = "subject", help_heading = "Cases")]
    case: Option<PathBuf>,

    /// Work on a timeline that was written without a case (with -o, or by agentc00pr): CSV is the timeline. It takes the place of --case for the options that read no evidence: --rows, --summary, --export, --filter, --search, --view, --by-score, --mark, --why, --notes, --set-notes, --views, --save-view, --delete-view, --to-agentc00pr, --state and --state-part. Given alone, it prints the rows. Views, notes and the like are kept in ONE file. Outside an agentc00pr case: `BASE.faramir` next to the timeline, where BASE is the timeline's name without `.csv` and without a `.faramir` at its end (`host.faramir.csv` and `host.csv` are both kept in `host.faramir`). Inside an agentc00pr case (a folder above the timeline holds a `case.json`): the one file of that case, `<case folder>/case.agentc00pr`, under `timelines` -> the path of the timeline from the case folder -> `faramir`, and nothing is written next to the timeline. The file is made the first time there is something to keep, and never for reading. Example: `faramir --timeline out.csv --filter hunt=significant --save-view "the lead"` keeps the view in `out.faramir`. Not with --case, nor with evidence or the options of a run
    #[arg(long = "timeline", value_name = "CSV", group = "subject", conflicts_with_all = WORK_APART, help_heading = "Cases")]
    timeline: Option<PathBuf>,

    /// Where faramir keeps what it remembers of the case (--case) or of the timeline (--timeline), and what is in it, and exit. First the file and why that one: `BASE.faramir` next to the timeline when no folder above it holds a `case.json`; the `case.agentc00pr` of the agentc00pr case when one does (with the entry of the timeline in it); for a case of faramir inside an agentc00pr case, also the file of the rows of its evidence in the `cache/faramir` folder of that case (the rows are megabytes: they are kept out of the file every tool rewrites, and read again from the evidence when that folder is deleted). Then one line for each part kept, with what it is: `settings`, `evidence` (with its size), `last_run`, `views`, `notes`, `window` (how the window was left), `marks_left` (verdicts and notes of rows a later run no longer has), `agentc00pr`, and any part another version wrote. Nothing is written. Example: `faramir --case lab --state`
    #[arg(long = "state", requires = "subject", conflicts_with_all = WORK_APART, help_heading = "Cases")]
    state: bool,

    /// Write one part of what faramir keeps (see --state for the parts) to the file --state-to names, as JSON, and exit. PART is the name --state prints (`notes`, `views`, `window`, `marks_left`, `settings`, `last_run`, `evidence`, …) or `all` for everything faramir keeps. Nothing of the case changes. A part that is not kept is refused and the parts that are kept are listed (ERR_CASE_STATE_PART, 8021). Example: `faramir --case lab --state-part marks_left --state-to left.json`
    #[arg(long = "state-part", value_name = "PART", requires_all = ["subject", "state_to"], conflicts_with_all = WORK_APART, help_heading = "Cases")]
    state_part: Option<String>,

    /// The file --state-part writes to. A file already there is replaced; it cannot be the case, its timeline, or the file the state is kept in
    #[arg(long = "state-to", value_name = "FILE", requires = "state_part", help_heading = "Cases")]
    state_to: Option<PathBuf>,

    /// With --case: take a piece of evidence, and its rows, out of the case. Named by its path, or by its file name when only one piece has it. Repeatable. The evidence itself is not touched
    #[arg(long = "remove", value_name = "EVIDENCE", help_heading = "Cases")]
    remove: Vec<String>,

    /// With --case: read every piece of evidence of the case again, not only the new ones (after a faramir update that reads more, or when the evidence changed)
    #[arg(long = "reanalyse", help_heading = "Cases")]
    reanalyse: bool,

    /// With --case: stop carving (undoes a --carve the case remembers). The rows already carved stay until the evidence is read again with --reanalyse
    #[arg(long = "no-carve", conflicts_with_all = ["carve", "carve_unallocated"], help_heading = "Cases")]
    no_carve: bool,

    /// With --case: hunt again (undoes a --no-hunt the case remembers)
    #[arg(long = "hunt", conflicts_with = "no_hunt", help_heading = "Cases")]
    hunt: bool,

    /// With --case: print what the run is doing as one JSON object per line on standard output (`start`, `target_start`, `target_done`, `evidence_done`, `hunting`, `hunt`, `written`, `end`; `carve` and `carve_done` around the carving of an image or a file, and between them `carve_progress` about twice a second, with the `done` of the `of` bytes of the `source` gone over; `waiting` when the run is held back for room or memory), and nothing else. Between the `target_start` and the `target_done` of a piece, its reading is said too: `step` for what is being done (`phase` is one of `opening`, `image`, `volume`, `shadow_copy`, `gone_files`, `linux_volume`, `journal`, `unpacking`, `host`, `linux`, `deleted_registry`, `past`, `event_logs`; `detail` says it in words; `n` and `of` when it is one of a known number: the volumes and shadow copies of an image, the hives searched for deleted keys) and `technique` when a technique has been read (`technique`, `os`, the `rows` it gave, `done` of `of`; `pass` is `carved` for hives carved out of raw bytes). On Windows the techniques are read one by one; on Linux the files are read in one walk and the techniques that gave rows are said when it ends. Every one of them names its `evidence`. It is what the window (--ui) reads; a script can read it too
    #[arg(long = "progress-json", help_heading = "Cases")]
    progress_json: bool,

    /// Open the window: evidence is dropped on it, a case is made of it and its timeline is read as charts and as a table. Everything the window does to a case it does by running faramir with --case, so each of its buttons has its command line. With --case the window opens on that case, and evidence given with -f / -d is put on its list, waiting for Analyse. On Windows, starting faramir with a double click opens the window too. Needs a faramir built with the window (`--features ui`; the released binaries are)
    #[arg(long = "ui", help_heading = "Window")]
    ui: bool,

    /// With --ui: the view the window opens on. `overview` (the charts; the default), `chronicle` (the rows over time, one lane a host, what the hunt flagged as marks to click), `explorer` (the hosts of the case as a map; a host clicked shows everything that persists on it written out, a tile a technique) or `timeline` (the table). In the window: the tabs at the top, or the keys 1 to 4
    #[arg(long = "ui-view", requires = "ui",value_name = "VIEW", value_parser = ["overview", "chronicle", "explorer", "timeline"], help_heading = "Window")]
    ui_view: Option<String>,

    /// With --ui: open the explorer on this host (its name as the timeline has it), as a click on it in the map does. In the window, the arrows go to the next host and Esc back to the map
    #[arg(long = "ui-host", requires = "ui",value_name = "HOST", help_heading = "Window")]
    ui_host: Option<String>,

    /// With --ui-host: open that host with this technique as a list of everything it has (its name as the explorer writes it, `registry run key`, `systemd · service`), as a click on the name of its tile does
    #[arg(long = "ui-technique", value_name = "TECHNIQUE", requires = "ui_host", help_heading = "Window")]
    ui_technique: Option<String>,

    /// With --ui: open the window on a timeline written before (a faramir CSV), without a case. Repeatable: several timelines are read as one, which is how agentc00pr opens this window on the timelines of its case, one a host. Nothing is read from any evidence; a verdict or a note is written to the file its row came from. One timeline that is the timeline of a case (`x.csv` beside `x.faramir`) opens that case
    #[arg(long = "ui-timeline", value_name = "CSV", requires = "ui", conflicts_with_all = ["case", "file", "directory"], help_heading = "Window")]
    ui_timeline: Vec<PathBuf>,

    /// With --ui: open showing only the rows named this way, in the table; one row found opens its detail. Repeatable. A row is named as agentc00pr and masstin name rows to each other, `TIME,USER,ORIGIN,HOST`, with two more fields for a row of persistence: `TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND`. An empty field is not asked about; the time is UTC to the second (`2026-10-28 14:40:23`, what follows the second is not looked at); the host in any case, short or fully qualified; the command is everything after the fifth comma, whole. ORIGIN is not looked at (a persistence entry has none). `--ui-event ",,,DC01,windows:persistence:windows_service"` shows the services of DC01. It is how agentc00pr shows here the rows picked in its table; in the window, the chip "named" over the table brings the other rows back
    #[arg(long = "ui-event", value_name = "TIME,USER,ORIGIN,HOST[,ARTIFACT[,COMMAND]]", requires = "ui", help_heading = "Window")]
    ui_event: Vec<String>,

    /// With --ui: a file with one --ui-event a line (empty lines and lines starting with # are skipped), for a selection too long for a command line
    #[arg(long = "ui-events-file", value_name = "FILE", requires = "ui", help_heading = "Window")]
    ui_events_file: Option<PathBuf>,

    /// With --ui: show what the window shows while faramir works, with no run going on: `read` (evidence being read: the steps the run says, the techniques lighting up one by one with their rows, the bar of how many are read), `carve` (a disk being carved), `hunt` (the rows being hunted) or `found` (what the hunt found, as it is said when a run ends). For a presentation, and for checking the window
    #[arg(long = "ui-demo", requires = "ui",value_name = "WHAT", value_parser = ["read", "carve", "hunt", "found"], help_heading = "Window")]
    ui_demo: Option<String>,

    /// With --ui and --case: the window shows itself and closes. Every few seconds it goes to the next thing: the overview, the chronicle, the map of the explorer, the host with the most flagged, a technique of it as a list, and what it draws while a disk is carved, while the rows are hunted and when the hunt ends. For a recording or a presentation: nothing is read, written or run
    #[arg(long = "ui-tour", requires_all = ["case", "ui"],help_heading = "Window")]
    ui_tour: bool,

    /// With --ui: what draws the window. `glow` (OpenGL), `software` (the CPU, with a rasteriser made for this kind of window that redraws only what changed), `wgpu` (Direct3D, Vulkan or Metal), `wgpu-cpu` (wgpu on the system's software rasteriser) or `picture` (no window at all: the same frames drawn by the CPU into memory until the PNG of --ui-shot is written, for a machine with no display; it needs --ui-shot, and writes nothing to the case). Default: OpenGL; `software` in a remote desktop session or on a machine with no GPU driver. When OpenGL cannot open the window (nothing was asked for, and no window was made yet), faramir says so in one line on stderr and starts itself again with the same arguments and `FARAMIR_UI_RENDERER=software` in its environment, and ends with the exit code of that one; a faramir started that way never starts a third (`ERR_CASE_UI_RESTART`, 8023, when it cannot be started again). `--ui-renderer glow` asks for OpenGL alone: its failure ends the command. The environment variable FARAMIR_UI_RENDERER takes the same values and counts when this option is not given. The bottom right of the window says which one is drawing
    #[arg(long = "ui-renderer", requires = "ui",value_name = "RENDERER", help_heading = "Window")]
    ui_renderer: Option<String>,

    /// With --ui: nothing moves (no animated backdrop, no pulsing halos). The window then draws only when something changes, which a slow remote desktop is grateful for. It can also be switched in the window, bottom right
    #[arg(long = "ui-still", requires = "ui",help_heading = "Window")]
    ui_still: bool,

    /// With --ui: everything that moves is on even when the window is drawn by the CPU (a remote desktop, no GPU driver), where it starts off to keep the window quick. The switch at the bottom right of the window does the same
    #[arg(long = "ui-motion", requires = "ui",conflicts_with = "ui_still", help_heading = "Window")]
    ui_motion: bool,

    /// Explain a persistence technique and exit: first in short, the mechanism in two sentences, and with an example (a legitimate use and a planted one); then what it is and what the system has it for, where it is configured, what is written there to make it run something, when it runs and as whom, and what tells a planted entry from a legitimate one. TECHNIQUE is the technique as the `artifact` column of a timeline names it (`windows:persistence:windows_service`, `linux:cron:user_spool`; the words that say how the entry was found, `deleted:` or `carved:`, are not looked at) or in words (`"windows service"`, `"registry run key"`). `--explain list` lists every technique that has a lesson. Nothing is read from any evidence. The window shows the same lesson next to a row (`explain`) and in its presentation (`--ui-present`)
    #[arg(long = "explain", value_name = "TECHNIQUE", conflicts_with_all = ASK_APART.iter().copied().chain(["case", "why", "rule", "rules"]), help_heading = "Output")]
    explain: Option<String>,

    /// With --ui: open with this text in the search box
    #[arg(long = "ui-search", requires = "ui",value_name = "TEXT", help_heading = "Window")]
    ui_search: Option<String>,

    /// With --ui: open showing only the rows a hunt flagged (significant and candidate)
    #[arg(long = "ui-flagged", requires = "ui",help_heading = "Window")]
    ui_flagged: bool,

    /// With --ui: open with the rows narrowed by this, as the Filter menu, the headers of the table and the charts of the overview do. Repeatable; the parts add up. `host=NAME`, `technique=NAME` (as the window writes it: `windows service`, `cron · user spool`), `found=STATE` (the state column: `live`, `deleted`, `carved`…), `user=NAME`, `system=windows|linux`, `hunt=significant|candidate|habitual|baseline|not-evaluated` (given again, one more state), `score=N` (N or more) or `score=N-M`, `hosts=N`, `hosts=N-M` or `hosts=N+` (the entry is on that many hosts of the case: `hosts=1` is what only one machine has), `hour=DAY,HOUR` (the day of the week and the hour, UTC, a row was written: `hour=sat,03`), `contains=COLUMN:TEXT` and `not-contains=COLUMN:TEXT` (the rows whose COLUMN holds TEXT, or does not, in any case; COLUMN is `command`, `host`, `technique`, `user`, `process`, `source`, `state`, `why`, `verdict`, `notes` or `time`; given again, one more: `--ui-filter contains=command:powershell --ui-filter not-contains=command:system32`), `from=DATE` and `to=DATE` (`2026-10-26`, or `"2026-10-26 14:00:00"`, UTC), `not-host=NAME` and `not-technique=NAME` (left out; given again, one more), `marked` (only what has a verdict or a note) and `gone` (only what is no longer on the live system). `--ui-filter host=DC01 --ui-filter found=deleted --ui-filter score=30` shows what was deleted on DC01 and scores 30 or more. With it the window does not go back to the filter the case was left with
    #[arg(long = "ui-filter", value_name = "PART", requires = "ui", help_heading = "Window")]
    ui_filter: Vec<String>,

    /// With --ui: open with the Nth row shown selected (0 is the first), its detail open
    #[arg(long = "ui-select", requires = "ui",value_name = "N", help_heading = "Window")]
    ui_select: Option<usize>,

    /// With --ui and --ui-select: open asking about the removal of the selected row from this machine, as its right-click entry "Remove from this computer" does. The plan is shown (or why there is none); nothing is removed until the button is pressed
    #[arg(long = "ui-removal", requires = "ui_select", help_heading = "Window")]
    ui_removal: bool,

    /// With --ui and --ui-select: open on why the selected row has its score, as a click on the score of a row does (what --why ROW prints)
    #[arg(long = "ui-score", requires = "ui_select", help_heading = "Window")]
    ui_score: bool,

    /// With --ui: open on the rules of the hunt, as "Edit the rules…" in the options of the case does (what --rules prints, and --rule sets)
    #[arg(long = "ui-rules", requires = "ui", help_heading = "Window")]
    ui_rules: bool,

    /// With --ui: open with the options of the case shown
    #[arg(long = "ui-options", requires = "ui",help_heading = "Window")]
    ui_options: bool,

    /// With --ui: open with the notes of the case shown
    #[arg(long = "ui-notes", requires = "ui",help_heading = "Window")]
    ui_notes: bool,

    /// With --ui: open with the dialog "On to agentc00pr" shown: the timeline open in the window, the case of agentc00pr it goes into (a new one, or one agentc00pr has), and the command lines that do it. In the window: the button agentc00pr, top right
    #[arg(long = "ui-agentc00pr", requires = "ui", help_heading = "Window")]
    ui_agentc00pr: bool,

    /// With --ui: open presenting. The rows are told one by one, each a slide, for somebody who has not seen them: when the entry runs, where it is set and what it runs, what the technique is and how it is configured (the lesson `--explain` prints), why the hunt flagged it and your note. It tells the rows shown when they are a choice of up to 200 (so `--ui-filter`, `--ui-flagged` and `--ui-search` choose them), and what the hunt flagged, highest score first, otherwise; with `--ui-select N` it starts on that row. In the window: the Present button or F5, the arrows and Space go through it, Home and End to its ends, Esc leaves; `explain` in the detail of a row opens it on that row
    #[arg(long = "ui-present", requires = "ui", help_heading = "Window")]
    ui_present: bool,

    /// With --ui: open with the About box shown (what draws the window, what the last things took, the keys)
    #[arg(long = "ui-about", requires = "ui",help_heading = "Window")]
    ui_about: bool,

    /// With --ui: measure the window. For SECONDS it draws frame after frame without waiting (in the timeline, with the table moving), then prints what a frame cost (in all, and the part that is building the interface), what opening the timeline and narrowing its rows took, and closes. With --ui-renderer and --ui-motion / --ui-still it says what a machine without a GPU, or with everything moving, gets
    #[arg(long = "ui-bench", requires = "ui",value_name = "SECONDS", help_heading = "Window")]
    ui_bench: Option<f64>,

    /// With --ui and evidence (-f / -d): start reading it as the window opens, without waiting for the Analyse button. A new case is then hunted with what the command line says (--baseline, --alpha, --carve, --known-good, --no-hunt), without asking
    #[arg(long = "ui-analyse", requires = "ui",help_heading = "Window")]
    ui_analyse: bool,

    /// With --ui: write a picture of the window to this PNG once it has opened (and the run it started, if any, has ended), and close. For documentation and for checking the window on a machine nobody sits at
    #[arg(long = "ui-shot", requires = "ui",value_name = "PNG", help_heading = "Window")]
    ui_shot: Option<PathBuf>,

    /// With --ui-renderer picture: the size of the picture, as WIDTHxHEIGHT in pixels, with @SCALE after it to draw everything that many times larger (as a screen of high density does). `1280x720`; `3840x2160@2` is a 4K screen at 200 %: the window laid out as in 1920x1080 and drawn with twice the pixels. Width 320 to 16384, height 240 to 16384, scale 0.5 to 4. Default: 1500x940
    #[arg(long = "ui-size", requires = "ui", value_name = "WIDTHxHEIGHT[@SCALE]", help_heading = "Window")]
    ui_size: Option<String>,

    /// With --ui-shot: take the picture this many seconds after the window opened, whatever it is showing then (a run going on, for instance)
    #[arg(long = "ui-shot-after", requires = "ui",value_name = "SECONDS", help_heading = "Window")]
    ui_shot_after: Option<f64>,

    /// Read the machine faramir is running on (Windows), as Autoruns does, and not a piece of evidence. A running Windows keeps its registry open, so faramir asks Windows for a Volume Shadow Copy of the system drive (a frozen view of the volume, what a backup uses), copies out of it what it reads of a Windows volume (the registry, the scheduled tasks, the Startup folders, the event logs, the WMI repository, the BITS queue, the browser profiles: what it takes out of a disk image), removes the shadow copy at once, reads its copy and removes it too: nothing faramir reads is changed (the shadow copy and the copy use free room of the system drive while the reading lasts). Needs administrator rights: from a console started with "Run as administrator", or with --ui, which asks Windows for them (the prompt of Windows is shown). With -o it writes the timeline; with --case it adds this machine to the case (and reads it again each time --live is given); with --ui and no --case the case of this machine is kept under %LOCALAPPDATA%\faramir\live. The rows carry the name of the machine. What needs the raw disk is not in a live reading: deleted files of the volume and carving (--carve); the registry entries that were deleted are, since they are in the hives. Errors: ERR_LIVE_NOT_ELEVATED (9002), ERR_LIVE_SNAPSHOT (9003), ERR_LIVE_UNSUPPORTED (9001, not a Windows: on Linux run `sudo faramir -d /`)
    #[arg(long = "live", conflicts_with_all = ["ui_timeline", "carve", "carve_unallocated"], help_heading = "This machine")]
    live: bool,

    /// Remove one persistence entry from this machine, as a right click in Autoruns does: ROW is the number of its row in the timeline of the case (1 is the first row under the header), a row --live read on this machine. Without --yes nothing is done: faramir finds the entry on the running system and prints the plan, step by step, each step the command an administrator would type (first a copy of what is about to go: a .reg export of the key, the XML of the task, the file itself; then the removal) and how to put it back. With --yes it does it, stopping at the first step that fails. The copies and the plan are kept under %LOCALAPPDATA%\faramir\live\removed. faramir removes values of the Run keys, files of the Startup folders, scheduled tasks, services, the modules, handlers and machineKey of the configuration of IIS (the file is copied whole and the entry is taken out with appcmd, the tool of IIS) and the registry entries of the techniques listed in docs/usage.md, each only if what is on the system now still runs what the row said. A driver, a service that starts with the boot, a service of Windows itself (svchost, or an image under System32) and anything under the keys Windows needs to start and to log on are refused, with where they are. An entry that is not found exactly once on the system as it is now is refused too (ERR_LIVE_REMOVE_REFUSED, 9004); a step that fails is ERR_LIVE_REMOVE_FAILED (9005). Entries under HKLM, services, most tasks and the Startup folder of all users need administrator rights
    #[arg(long = "live-remove", value_name = "ROW", requires = "case", conflicts_with_all = ["ui", "live"], help_heading = "This machine")]
    live_remove: Option<usize>,

    /// With --live-remove: do it. Without, the plan is printed and nothing is changed
    #[arg(long = "yes", requires = "live_remove", help_heading = "This machine")]
    yes: bool,

    /// What is looked for. `all` (the default): every technique faramir knows, of Windows and of Linux, whichever the evidence holds. A `get-…` name: that technique alone (`get-run`, `get-windows-services`, `get-scheduled-tasks`, `get-iis-modules`, …; `get-linux-persistence` is everything of Linux; `get-deleted-persistence` is what the registry no longer has). `faramir --explain list` names the techniques and `--explain TECHNIQUE` explains one. With --case the action counts for the evidence read in that run: the case does not remember it
    #[arg(default_value = "all")]
    action: Action,
}

/// The `--rule` values of a command line over the settings kept so far: `none`
/// forgets them all, `ID=default` one, anything else sets one.
fn rule_args(given: &[String], kept: &mut std::collections::BTreeMap<String, String>) -> Result<(), faramir::errors::FaramirError> {
    for one in given {
        if one.trim().eq_ignore_ascii_case("none") {
            kept.clear();
            continue;
        }
        match faramir::hunt::parse_rule_setting(one)? {
            (id, Some(setting)) => {
                kept.insert(id, setting.label().to_string());
            }
            (id, None) => {
                kept.remove(&id);
            }
        }
    }
    Ok(())
}

/// `--rules`: the catalogue, with what is set.
fn list_rules(set: &std::collections::BTreeMap<String, String>) -> String {
    use faramir::hunt::normalize::Os;
    let mut out = format!("{:<6} {:<8} {:<10} {:>3} {:>5}  {:<10} {}\n", "ID", "LEVEL", "SET TO", "WIN", "LINUX", "ATT&CK", "TITLE");
    for r in faramir::hunt::rules::all() {
        let (win, linux) = (faramir::hunt::measured::points(r.id, Os::Windows), faramir::hunt::measured::points(r.id, Os::Linux));
        let shown = |id_prefix: &str, points: u32, os: Os| if r.id.starts_with(id_prefix) { "-".to_string() } else if faramir::hunt::measured::counts(r.id, os) { points.to_string() } else { "0".to_string() };
        out.push_str(&format!("{:<6} {:<8} {:<10} {:>3} {:>5}  {:<10} {}\n", r.id, r.level.label(), set.get(r.id).map(String::as_str).unwrap_or(""), shown("H2", win, Os::Windows), shown("H1", linux, Os::Linux), r.attack, r.title));
    }
    out.push_str("\nLEVEL gives the state: high, significant; medium, candidate; low, none by itself. WIN and LINUX are the points a rule adds to hunt_score there: how rare its pattern is on clean machines (33: it never fired on the 2,148 clean Windows rows; 29: never on the 781 Linux ones). Rules that read the same fact of a row count once. Change a rule with --rule ID=off|low|medium|high|default.\n");
    out
}

/// What the options that work on a case already read cannot be given with:
/// they read nothing, and exit.
const WORK_APART: [&str; 23] = [
    "ui", "live", "live_remove", "directory", "file", "source_evidence", "reanalyse", "remove", "baseline", "alpha", "known_good", "rule", "no_hunt", "hunt", "carve", "carve_unallocated", "no_carve", "output", "csv_output",
    "carry_marks", "progress_json", "jobs", "temp",
];

/// What `--why`, `--rules` and `--explain` cannot be given with: each prints
/// one thing and exits, so the evidence, the options of a run and the work on
/// a case would be taken and not done. (`--rules` reads `--rule`, to show
/// what it would set: that one stays.)
const ASK_APART: [&str; 36] = [
    "ui", "live", "live_remove", "directory", "file", "source_evidence", "reanalyse", "remove", "baseline", "alpha", "known_good", "no_hunt", "hunt", "carve", "carve_unallocated", "no_carve", "output", "csv_output", "carry_marks",
    "progress_json", "jobs", "temp", "rows", "export", "summary", "filter", "search", "view", "by_score", "mark", "notes", "set_notes", "views", "save_view", "delete_view", "to_agentc00pr",
];

/// The work of an analyst on a case already read (`--rows`, `--export`,
/// `--summary`, `--mark`, `--notes`, `--set-notes`, `--views`, `--save-view`,
/// `--delete-view`, `--to-agentc00pr`): what the window does with a case,
/// from the command line. None when none of it was asked for. What changes
/// the case is done first, then what is printed; each says what it did as it
/// is done.
fn case_work(args: &Args) -> Option<Result<(), faramir::errors::FaramirError>> {
    use faramir::casework as work;
    let asked = work::Asked { filters: args.filter.clone(), search: args.search.clone(), view: args.view.clone(), by_score: args.by_score };
    let other = args.export.is_some() || args.summary || args.mark.is_some() || args.notes || args.set_notes.is_some() || args.views || args.save_view.is_some() || args.delete_view.is_some() || args.to_agentc00pr.is_some();
    if !(args.rows || other || asked.narrows() || asked.by_score || args.timeline.is_some()) {
        return None;
    }
    let rows_wanted = args.rows || !other;
    let run = || -> Result<(), faramir::errors::FaramirError> {
        let mut subject = match (&args.timeline, &args.case) {
            (Some(csv), _) => match work::Subject::of_timeline_rows(csv)? {
                (subject, None) => subject,
                // what is kept of the timeline cannot be read: work that needs it is refused,
                // work on the rows alone goes on, and the reason is said
                (_, Some(e)) if args.notes || args.set_notes.is_some() || args.views || args.save_view.is_some() || args.delete_view.is_some() || args.view.is_some() || args.to_agentc00pr.is_some() => return Err(e),
                (subject, Some(e)) => {
                    eprintln!("{e}");
                    subject
                }
            },
            (None, Some(case)) => work::Subject::of_case(case)?,
            (None, None) => unreachable!("these options require --case or --timeline"),
        };
        let mut case = subject.case.clone();
        // (what the file is kept in, never to be written over by --export)
        let case_path = subject.kept().store().map(|s| s.home).unwrap_or_else(|_| subject.timeline_path.clone());
        // ── everything asked for is checked first: when any of it cannot be, nothing is written ──
        let (filter, by_score) = work::narrowing(&asked, &case)?;
        if let Some(name) = &args.save_view {
            work::view_name(name)?;
        }
        if let Some(name) = &args.delete_view {
            work::view_kept(&case, name)?;
        }
        if args.mark.is_some() {
            work::verdict_asked(args.verdict.as_deref(), args.note.as_deref())?;
        }
        let narrowed = asked.narrows();
        let mut read = if args.mark.is_some() || args.summary || rows_wanted || args.export.is_some() || args.to_agentc00pr.is_some() { Some((subject.timeline_path.clone(), subject.timeline()?)) } else { None };
        let mut which: Option<Vec<usize>> = None;
        if let (Some(spec), Some((_, timeline))) = (&args.mark, &read) {
            let shown = narrowed.then(|| work::shown(timeline, &filter, by_score));
            which = Some(work::rows_named(spec, timeline.rows.len(), shown.as_deref())?);
        }
        if let (Some(to), Some((timeline_path, _))) = (&args.export, &read) {
            // the rows go to a file of their own: never over the case or its timeline
            let same = |a: &Path, b: &Path| faramir::case::absolute(&a.to_string_lossy()).eq_ignore_ascii_case(&faramir::case::absolute(&b.to_string_lossy()));
            if same(to, &case_path) || same(to, timeline_path) {
                return Err(faramir::errors::FaramirError::CaseWriteFailed(format!("{}: this is the case itself; --export writes the rows to another file", to.display())));
            }
        }
        // ── what changes the case, then what is printed ──
        if let Some(text) = &args.set_notes {
            print!("{}", work::set_notes(subject.kept(), text)?);
            subject = subject.again()?;
            case = subject.case.clone();
        }
        if let Some(name) = &args.save_view {
            print!("{}", work::save_view(subject.kept(), &case, name, filter.clone(), by_score)?);
            subject = subject.again()?;
            case = subject.case.clone();
        }
        if let Some(name) = &args.delete_view {
            print!("{}", work::delete_view(subject.kept(), &case, name)?);
            subject = subject.again()?;
            case = subject.case.clone();
        }
        if args.notes {
            print!("{}", work::notes(&case));
        }
        if args.views {
            print!("{}", work::views_text(&case));
        }
        if let Some((timeline_path, timeline)) = read.as_mut() {
            if let Some(which) = &which {
                print!("{}", work::mark(timeline, timeline_path.as_path(), which, args.verdict.as_deref(), args.note.as_deref())?);
            }
            let (timeline_path, timeline): (&Path, &faramir::rows::Timeline) = (timeline_path.as_path(), &*timeline);
            let shown = work::shown(timeline, &filter, by_score);
            if args.summary {
                let said = narrowed.then(|| work::asked_said(&filter, by_score));
                print!("{}", work::summary(&case.name, timeline, &shown, said.as_deref()));
            }
            if rows_wanted {
                print!("{}", work::rows_table(timeline, &shown));
            }
            if let Some(to) = &args.export {
                print!("{}", work::export(timeline, &shown, to)?);
            }
            if let Some(folder) = &args.to_agentc00pr {
                print!("{}", work::to_agent(subject.kept(), timeline_path, timeline, narrowed.then_some(&shown[..]), folder, args.agentc00pr_name.as_deref())?);
            }
        }
        Ok(())
    };
    Some(run())
}

/// `--why ROW`: the score of a row of the case, laid out.
/// `--state`, `--state-part`: where what is remembered is kept and what is in
/// it; or one part of it written to a file. None when neither was asked.
fn state_work(args: &Args) -> Option<Result<(), faramir::errors::FaramirError>> {
    use faramir::errors::FaramirError;
    if !args.state && args.state_part.is_none() {
        return None;
    }
    let run = || -> Result<(), FaramirError> {
        let (store, timeline) = match (&args.timeline, &args.case) {
            (Some(csv), _) => (faramir::statefile::Store::of_timeline(csv)?, Some(csv.clone())),
            (None, Some(case)) => {
                let path = faramir::case::Case::file_for(case);
                let timeline = faramir::case::Case::load(&path).ok().map(|c| c.timeline_path(&path));
                (faramir::statefile::Store::of_case(&path), timeline)
            }
            (None, None) => unreachable!("--state requires --case or --timeline"),
        };
        if args.state {
            for line in faramir::statefile::describe(&store) {
                println!("{line}");
            }
        }
        if let (Some(part), Some(to)) = (&args.state_part, &args.state_to) {
            let same = |a: &Path, b: &Path| faramir::case::absolute(&a.to_string_lossy()).eq_ignore_ascii_case(&faramir::case::absolute(&b.to_string_lossy()));
            let from = store.read()?.map(|l| l.from);
            if same(to, &store.home) || from.as_deref().is_some_and(|f| same(to, f)) || timeline.as_deref().is_some_and(|t| same(to, t)) {
                return Err(FaramirError::CaseStatePart(format!("{}: this is the case, its timeline or the file its state is kept in; --state-to writes the part to another file", to.display())));
            }
            let text = faramir::statefile::part(&store, part)?;
            faramir::statefile::write_whole(to, format!("{text}\n").as_bytes()).map_err(|e| FaramirError::CaseStatePart(format!("{}: the part `{part}` could not be written ({e})", to.display())))?;
            println!("`{part}` ({} bytes) written to {}", text.len() + 1, to.display());
        }
        Ok(())
    };
    Some(run())
}

fn why_row(subject: Result<faramir::casework::Subject, faramir::errors::FaramirError>, number: usize) -> Result<String, faramir::errors::FaramirError> {
    use faramir::casework as work;
    use faramir::errors::FaramirError;
    use faramir::rows::col;
    // (the timeline is read as --rows reads it: the same header checked, the same numbers)
    let subject = subject?;
    let (timeline_path, timeline) = (subject.timeline_path.clone(), subject.timeline()?);
    let row = work::row_numbered(&timeline, number)
        .ok_or_else(|| FaramirError::HuntRowNotFound(format!("the timeline has no row {number} ({}, {} row(s)); 1 is the first row under the header, the number --rows writes", timeline_path.display(), timeline.rows.len())))?;
    let field = |c: usize| row.cols[c].as_str();
    let breakdown = faramir::hunt::explain::breakdown(field(col::ARTIFACT), field(col::HUNT), field(col::SCORE), field(col::WHY));
    // (the command is what the evidence says: it is printed without its control characters)
    let command: String = field(col::COMMAND).chars().filter(|c| !c.is_control()).collect();
    // (what the command carries encoded, as the window shows it under the command of the row)
    let decoded = match faramir::rows::decoded(field(col::COMMAND)) {
        Some(text) => format!("\ndecoded:\n{}", text.lines().map(|l| format!("  {}", l.chars().filter(|c| !c.is_control()).collect::<String>())).collect::<Vec<_>>().join("\n")),
        None => String::new(),
    };
    Ok(format!("Row {number} · {} · {} · {}\n{}{decoded}\n\n{}", field(col::TIME), field(col::HOST), field(col::ARTIFACT), command, breakdown.text(field(col::ARTIFACT))))
}

/// `--live-remove ROW`: the plan of the removal, and with `--yes` the removal.
fn live_remove(case: &Path, number: usize, yes: bool) -> Result<(), faramir::errors::FaramirError> {
    use faramir::casework as work;
    use faramir::errors::FaramirError;
    use faramir::rows::col;
    // (the timeline is read as --rows reads it: the same header checked, the same numbers)
    let (case_path, case) = work::case_of(case)?;
    let (_, timeline) = work::timeline_of(&case_path, &case)?;
    let row = work::row_numbered(&timeline, number).ok_or_else(|| FaramirError::LiveRemoveRefused(format!("the timeline has no row {number} (1 is the first row under the header, the number --rows writes)")))?;
    let field = |c: usize| row.cols[c].as_str();
    let here = faramir::live::machine_name();
    if !field(col::HOST).eq_ignore_ascii_case(&here) {
        return Err(FaramirError::LiveRemoveRefused(format!("row {number} is of {}, and this machine is {here}: only what --live read on this machine is removed from it", field(col::HOST))));
    }
    let plan = faramir::remove::plan_here(faramir::remove::Row { artifact: field(col::ARTIFACT), source: field(col::SOURCE), command: field(col::COMMAND) })?;
    print!("{}", plan.text());
    if !yes {
        println!("\nNothing was done. Add --yes to do it.");
        return Ok(());
    }
    let done = faramir::remove::carry_out(&plan)?;
    println!("\nDone, {} step(s). Read this machine again (--live) to see it as it is now.", done.len());
    Ok(())
}

/// `--live` from the command line: what faramir reads of this machine is
/// copied out of a shadow copy of its system drive. Returns the folder to
/// read as evidence; ends the run when it cannot be done.
fn stage_this_machine(json: bool) -> PathBuf {
    let say = |step: &str| {
        if json {
            progress(true, serde_json::json!({"event": "live", "detail": step}));
        } else if !diag::is_quiet() {
            println!("This machine: {step}");
        }
    };
    match faramir::live::stage(&say) {
        Ok(folder) => folder,
        Err(e) => {
            eprintln!("{e}");
            progress(json, serde_json::json!({"event": "end", "ok": false, "code": e.code(), "error": e.to_string()}));
            std::process::exit(1);
        }
    }
}

fn run_windows(set: &mut HiveSet, action: &Action, source: &Path) -> Vec<windows::Persistence> {
    match action.technique() {
        None => windows::run_all(set, source),
        Some(id) => windows::run_technique(id, set, Some(source)),
    }
}

/// Can rows come out of event logs for this action, and of which technique alone
/// (`Some(None)`: of every one)?
fn log_technique(action: &Action) -> Option<Option<&'static str>> {
    match action {
        Action::All => Some(None),
        Action::GetWindowsServices => Some(Some(windows::techniques::TechniqueId::WindowsServices.label())),
        Action::GetScheduledTasks => Some(Some(windows::techniques::TechniqueId::ScheduledTasks.label())),
        Action::GetWmiSubscriptions => Some(Some(windows::techniques::TechniqueId::WmiSubscriptions.label())),
        _ => None,
    }
}

/// The Windows findings of an evidence folder: what the techniques read, with
/// what only a shadow copy has folded in, the findings read from deleted files
/// marked as such, what the volume says of persistence files that are gone, and
/// what its event logs say was installed and is there no more.
fn windows_findings(set: &mut HiveSet, action: &Action, path: &Path) -> Vec<windows::Persistence> {
    use faramir::progress::{self, Phase};
    let read = run_windows(set, action, path);
    progress::step(Phase::Past, format!("{} row(s) read; folding in what only a shadow copy or a transaction log still has", read.len()));
    let mut found = windows::deleted::fold_past(windows::fold_vss_findings(read));
    windows::traces::tag_recovered(&mut found);
    if action.technique().is_none() {
        found.extend(windows::traces::rows(path));
    }
    if let Some(only) = log_technique(action) {
        progress::step(Phase::EventLogs, "reading the event logs for services, tasks and WMI subscriptions installed and no longer there");
        let logged = windows::logged::read(path, only, &found);
        if logged.logs > 0 {
            progress::step(Phase::EventLogs, logged.summary_line());
        }
        if logged.logs > 0 && !windows::diag::is_quiet() {
            println!("📜 {}", logged.summary_line());
        }
        found.extend(logged.findings);
    }
    found
}

/// The rows of a Linux host, said as they are read: the walk as a step, and
/// when it ends the techniques that gave rows, each with how many.
fn read_linux(path: &Path, host: &str) -> Vec<event::Event> {
    use faramir::progress::{self, Phase};
    progress::step(Phase::Linux, format!("Linux host {host}: walking its files for cron, systemd, shell profiles, SSH keys, PAM and the rest"));
    let rows = parsers::linux::process_linux_target(path, host);
    progress::techniques_of_rows("linux", &rows, |e| e.artifact.strip_prefix("linux:persistence:").unwrap_or(&e.artifact));
    rows
}

/// Is there something of Windows to read in an evidence folder that has no
/// hive? A `Windows` folder, in it or in a volume staged out of an image, or
/// what a volume says of persistence files that are gone: the files of the
/// Tasks and Startup folders are read with no registry.
fn windows_without_hives(path: &Path) -> bool {
    // (or the folder of the BITS queue, which is not under `Windows`)
    let has_windows = |dir: &Path| dir.join("Windows").exists() || dir.join("windows").exists() || windows::bits::DOWNLOADER_DIR.iter().fold(dir.to_path_buf(), |p, c| p.join(c)).is_dir();
    if has_windows(path) || windows::traces::any(path) {
        return true;
    }
    std::fs::read_dir(path)
        .map(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with("partition_") && e.path().is_dir() && has_windows(&e.path())))
        .unwrap_or(false)
}

/// Analyse one evidence directory. Returns the Windows findings so a carving
/// pass over the same image can fold what the live registry already shows.
/// The name a Linux collection says its machine has, in what the machine wrote: the
/// `hostname.txt` of a UAC package (the answer of `hostname`), else its `etc/hostname`
/// (`[root]/etc/hostname` in UAC). Looked for in the folder and one folder down, so a package
/// unpacked into a folder of its own is found too. None when there is no such file or it does
/// not hold one name.
fn linux_own_hostname(path: &Path) -> Option<String> {
    let mut places = vec![path.to_path_buf()];
    let mut below: Vec<PathBuf> = std::fs::read_dir(path).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default();
    below.sort();
    places.extend(below);
    let read = |f: PathBuf| -> Option<String> {
        if !f.is_file() || f.metadata().ok()?.len() > 4096 {
            return None;
        }
        let text = std::fs::read_to_string(&f).ok()?;
        let name = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'))?;
        let good = name.len() <= 253 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_');
        good.then(|| name.to_string())
    };
    for rel in ["hostname.txt", "[root]/etc/hostname", "etc/hostname"] {
        if let Some(name) = places.iter().find_map(|d| read(d.join(rel))) {
            return Some(name);
        }
    }
    None
}

fn process_target_directory(
    path: &Path,
    action: &Action,
    silent: bool,
    all_events: &mut Vec<event::Event>,
    hostname_override: Option<&str>,
) -> Vec<windows::Persistence> {
    let raw_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "Unknown".to_string());

    let hostname = if let Some(h) = hostname_override {
        h.to_string()
    } else if raw_name.starts_with("uac-") || raw_name.starts_with("uac_results_") {
        let stripped = raw_name
            .trim_start_matches("uac-")
            .trim_start_matches("uac_results_");
        if let Some(pos) = stripped.find("-linux") {
            stripped[..pos].to_string()
        } else if let Some(pos) = stripped.find(".tar") {
            stripped[..pos].to_string()
        } else {
            stripped.to_string()
        }
    } else {
        raw_name
    };

    // 0. Linux volumes staged out of a disk image: each one is its own host
    let linux_volumes: Vec<PathBuf> = std::fs::read_dir(path)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && p.file_name().map(|n| ingest::linux_image::is_linux_volume_dir(&n.to_string_lossy())).unwrap_or(false))
                .collect()
        })
        .unwrap_or_default();
    if !linux_volumes.is_empty() {
        if *action == Action::All || *action == Action::GetLinuxPersistence {
            for vol in &linux_volumes {
                let host = std::fs::read_to_string(vol.join("etc").join("hostname"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| hostname.clone());
                if !silent {
                    println!("🐧 Detected Linux volume [{}]: {}", host, vol.display());
                }
                all_events.extend(read_linux(vol, &host));
                let recovered = vol.with_file_name(format!("{}{}", vol.file_name().unwrap_or_default().to_string_lossy(), ingest::image::RECOVERED_SUFFIX));
                if recovered.is_dir() {
                    let ev = parsers::linux::process_recovered(&recovered, &host);
                    if !silent && !ev.is_empty() {
                        println!("🕰️  {} persistence item(s) recovered from the ext4 journal (deleted files, previous versions)", ev.len());
                    }
                    all_events.extend(ev);
                }
            }
        }
        if *action == Action::GetLinuxPersistence {
            return Vec::new();
        }
        // Windows volumes of the same image, if any, are handled below;
        // the generic Linux detection must not re-read the volumes just done.
        let mut set = HiveSet::discover(path);
        if set.is_empty() && !windows_without_hives(path) {
            return Vec::new();
        }
        if !silent {
            println!("🪟 Detected Windows target [{}]: {} ({} hive(s))", hostname, path.display(), set.len());
        }
        faramir::progress::step(faramir::progress::Phase::Host, format!("Windows host {hostname}: {} hive(s) to read", set.len()));
        let persistences = windows_findings(&mut set, action, path);
        for p in &persistences {
            all_events.push(windows::persistence_to_event_in(p, &hostname, Some(path)));
        }
        return persistences;
    }

    // 1. Linux system / triage
    if parsers::linux::is_linux_target(path) {
        // the name the machine gave itself goes before the name of the package or folder
        let hostname = linux_own_hostname(path).unwrap_or(hostname.clone());
        if *action == Action::All || *action == Action::GetLinuxPersistence {
            if !silent {
                println!("🐧 Detected Linux target [{}]: {}", hostname, path.display());
            }
            let linux_events = read_linux(path, &hostname);
            all_events.extend(linux_events);
        }
        // What looks like Linux can be a Windows volume (a cygwin tree in it, a
        // folder named after a tool): when it holds hives, they are read too.
        if *action == Action::GetLinuxPersistence || (HiveSet::discover(path).is_empty() && !windows::traces::any(path)) {
            return Vec::new();
        }
    }

    // 2. Windows artifacts
    if *action != Action::GetLinuxPersistence {
        let mut set = HiveSet::discover(path);
        if set.is_empty() && !windows_without_hives(path) {
            return Vec::new();
        }
        if !silent {
            println!("🪟 Detected Windows target [{}]: {} ({} hive(s))", hostname, path.display(), set.len());
        }
        faramir::progress::step(faramir::progress::Phase::Host, format!("Windows host {hostname}: {} hive(s) to read", set.len()));
        let persistences = windows_findings(&mut set, action, path);
        let removed = persistences.iter().filter(|p| p.source.starts_with("vss:")).count();
        if removed > 0 && !silent {
            println!("🕰️  {} persistence item(s) exist only in Volume Shadow Copies (removed from the live volume)", removed);
        }
        for p in &persistences {
            all_events.push(windows::persistence_to_event_in(p, &hostname, Some(path)));
        }
        return persistences;
    }
    Vec::new()
}

#[allow(clippy::too_many_arguments)]
/// `--carve`: scan the raw bytes of `source` (image or plain file) for hives,
/// run the techniques on what comes out and add the findings tagged `carved`.
/// `extracted` is the staging folder of the same image, so copies identical
/// to the hives already analysed are skipped; `live` are that run's findings.
fn carve_and_process(
    source: &Path,
    staging: &Path,
    extracted: Option<&Path>,
    live: &[windows::Persistence],
    hostname: &str,
    action: &Action,
    free_only: bool,
    silent: bool,
    all_events: &mut Vec<event::Event>,
) {
    // what is asked for says what can come out: Windows persistence, Linux persistence, or both
    let windows_wanted = *action != Action::GetLinuxPersistence;
    let linux_wanted = matches!(action, Action::All | Action::GetLinuxPersistence);
    if !silent {
        println!("🔪 Carving registry hives from raw bytes of {}", source.display());
    }
    let known = extracted.map(carve::fingerprints_under).unwrap_or_default();
    let carved_dir = staging.join("carved");
    // which bytes of the image belong to no file
    let free = carve::alloc::FreeMap::of_image(source);
    if !silent && !free.is_empty() {
        let size = std::fs::metadata(source).map(|m| m.len()).unwrap_or(0);
        println!("  ├─ {}{}", free.summary_line(carve::open_source(source).map(|s| s.size()).unwrap_or(size)), if free_only { ": only what is free is read" } else { "" });
    }
    // the event log chunks that are in no log any more are collected in the same pass,
    // when what is asked for can come out of them
    let log_technique = log_technique(action).filter(|_| windows_wanted);
    let mut logs = log_technique.map(|_| carve::evtx::Harvest::new(&carved_dir, carve::evtx::live_logs_of_image(source)));
    // so are the hive bins no base block leads to (the ones of the hives already read are known)
    let mut loose = windows_wanted.then(|| carve::bins::Loose::new(&carved_dir, extracted.map(carve::bins::bins_of_hives_under).unwrap_or_default()));
    // and the $MFT records: the ones of persistence files the evidence does not already have
    let mut files = windows_wanted.then(|| carve::mft::Job {
        source: source.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
        known: extracted.map(carve::mft::Known::under).unwrap_or_default(),
        only: action.technique().map(|t| t.label().to_string()),
        ..Default::default()
    });
    // and the text of Linux persistence files, where the image is free (all of a file that is no image)
    let mut text = linux_wanted.then(|| carve::text::Fragments::new(free.clone(), extracted));
    let extras = carve::Extras { logs: logs.as_mut(), loose: loose.as_mut(), files: files.as_mut(), text: text.as_mut(), free_only: free_only.then_some(&free) };
    let mut report = carve::carve_path_with(source, &carved_dir, &known, extras);
    if !silent {
        println!("  └─ {}", carve::summary_line(&report));
    }
    if let Some(text) = text {
        let image_name = source.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        // (a Linux image says its own name: what is carved from it is of that machine)
        let linux_host = event::machine_of(all_events.iter().filter(|e| e.artifact.starts_with("linux:")), hostname);
        let found = text.finish(&carved_dir, &image_name, &linux_host);
        if !silent && found.kept + found.already > 0 {
            println!("  └─ {}", found.summary_line());
        }
        if found.over_limit > 0 {
            diag::record(faramir::errors::FaramirError::CarveReadError(format!("{}: {} text fragment(s) not kept: more than {}", source.display(), found.over_limit, carve::text::MAX_FRAGMENTS)));
        }
        all_events.extend(found.events);
    }
    let Some(mut files) = files else { return };
    if let Some(found) = files.report.take() {
        if !silent && found.valid > 0 {
            println!("  └─ {}", found.summary_line());
        }
        if found.over_limit > 0 {
            diag::record(faramir::errors::FaramirError::CarveReadError(format!("{}: {} $MFT record(s) not remembered: more than the pass keeps", source.display(), found.over_limit)));
        }
        for p in &found.findings {
            all_events.push(windows::persistence_to_event_in(p, hostname, Some(&carved_dir)));
        }
    }
    if let Some(loose) = loose {
        let image_name = source.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let found = loose.read(&carved_dir, &image_name, live, action.technique().map(|t| t.label()));
        if !silent && found.valid > 0 {
            println!("  └─ {}", found.summary_line());
        }
        if found.over_limit > 0 {
            diag::record(faramir::errors::FaramirError::CarveReadError(format!(
                "{}: {} hive bin(s) not kept: more than {} MB of them are of no hive already read",
                source.display(),
                found.over_limit,
                carve::bins::MAX_KEPT_BYTES >> 20
            )));
        }
        for p in &found.findings {
            all_events.push(windows::persistence_to_event_in(p, hostname, Some(&carved_dir)));
        }
        // the ones written as hives are read with the hives carved whole
        report.hives.extend(found.rebuilt);
    }
    if let (Some(harvest), Some(only)) = (logs, log_technique) {
        let logged = harvest.read(&source.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), only);
        if !silent {
            println!("  └─ {}", logged.summary_line());
        }
        if let Some(why) = &logged.failed {
            diag::record(faramir::errors::FaramirError::CarveReadError(format!("{}: the event log chunks could not be read: {why}", source.display())));
        }
        for offset in &logged.unreadable {
            diag::record(faramir::errors::FaramirError::CarveReadError(format!("{}: event log chunk at {offset:#x} could not be read (left out)", source.display())));
        }
        if logged.over_limit > 0 {
            diag::record(faramir::errors::FaramirError::CarveReadError(format!(
                "{}: {} event log chunk(s) not read: more than {} hold persistence events",
                source.display(),
                logged.over_limit,
                carve::evtx::MAX_CHUNKS
            )));
        }
        for p in &logged.findings {
            all_events.push(windows::persistence_to_event_in(p, hostname, Some(&carved_dir)));
        }
    }
    if report.hives.is_empty() {
        return;
    }
    let mut set = HiveSet::from_paths(&report.hive_paths(), &carved_dir);
    if set.is_empty() {
        return;
    }
    let findings = {
        let _carved = faramir::progress::carved();
        run_windows(&mut set, action, &carved_dir)
    };
    let (mut tagged, fold) = carve::tag_and_fold(live, findings, &report.hives);
    // a hive put back from bins found on their own can lack any part and mix two moments
    let rebuilt: Vec<String> = report.hives.iter().filter(|h| h.rebuilt).map(|h| h.path.to_string_lossy().to_string()).collect();
    for p in tagged.iter_mut().filter(|p| rebuilt.contains(&p.origin)) {
        p.confidence = faramir::csv_out::CONFIDENCE_LOW.to_string();
    }
    if !silent {
        println!(
            "🔪 {} carved persistence item(s) kept ({} already present live, {} repeated across carved hives)",
            fold.kept, fold.folded_into_live, fold.folded_into_carved
        );
    }
    for p in &tagged {
        all_events.push(windows::persistence_to_event_in(p, hostname, Some(&carved_dir)));
    }
}

/// Whether a folder holds anything faramir reads: a Linux tree or volume, registry
/// hives, or the other traces of a Windows volume. Asked only of a folder that gave
/// no rows, to tell "nothing persists here" from "this is not evidence".
fn recognises(path: &Path) -> bool {
    let linux_volume = std::fs::read_dir(path)
        .map(|rd| rd.flatten().any(|e| e.path().is_dir() && ingest::linux_image::is_linux_volume_dir(&e.file_name().to_string_lossy())))
        .unwrap_or(false);
    linux_volume || parsers::linux::is_linux_target(path) || !HiveSet::discover(path).is_empty() || windows_without_hives(path) || windows::traces::any(path)
}

/// What was found under what was given, said before anything is read: the line of
/// `Found::summary`, and with `--verbose` each piece and each thing left out with its why.
fn say_found(found: &ingest::Found, of: Option<&str>, silent: bool, verbose: bool) {
    if silent {
        return;
    }
    match of {
        Some(name) => println!("🔎 {name}: {}", found.summary()),
        None => println!("🔎 {}", found.summary()),
    }
    if verbose {
        for p in &found.images {
            println!("     disk image     {}", p.display());
        }
        for p in &found.archives {
            println!("     package        {}", p.display());
        }
        for p in &found.dirs {
            println!("     folder         {}", p.display());
        }
        for p in &found.files {
            println!("     file           {}", p.display());
        }
    }
    // (what is left out is said always: it is evidence the analyst believes was read)
    for n in &found.notes {
        if verbose || found.notes.len() <= 8 {
            println!("     left out       {}: {}", n.path.display(), n.why);
        }
    }
    if !verbose && found.notes.len() > 8 {
        println!("     {} left out (--verbose names each, with why)", found.notes.len());
    }
    if let Some(why) = &found.truncated {
        println!("     the folder was not walked whole: {why}");
    }
}

/// The `inventory` line of `--progress-json`: what `Found::json` gives, and the piece it is of.
fn inventory_event(found: &ingest::Found, evidence: Option<&str>) -> serde_json::Value {
    let mut v = found.json();
    if !v.is_object() {
        v = serde_json::json!({});
    }
    v["event"] = serde_json::json!("inventory");
    if let Some(e) = evidence {
        v["evidence"] = serde_json::json!(e);
    }
    v
}

/// `-d E:\`: the root of a volume that is not the one Windows runs from. It is read as
/// a folder; its shadow copies are on the volume itself, which is read as a device.
fn mounted_volume_note(dirs: &[String], silent: bool) {
    if silent || !cfg!(windows) {
        return;
    }
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()).to_ascii_uppercase();
    for d in dirs {
        let t = d.trim_end_matches(['\\', '/']);
        let b = t.as_bytes();
        if b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic() && t.to_ascii_uppercase() != system {
            println!("💡 {d} is read as a folder: what is on the volume now. Its shadow copies are read by giving the volume as a device (-f \\\\.\\{t}, from an elevated prompt)");
        }
    }
}

/// Whether a target that gave no rows was not read: an error says why, or nothing in it was recognised.
fn not_read(events: usize, diagnostics: &[faramir::errors::FaramirError]) -> bool {
    events == 0 && diagnostics.iter().any(|d| d.severity() == faramir::errors::Severity::Error || matches!(d, faramir::errors::FaramirError::EvidenceNothingRecognised(_)))
}

/// One unit of work for the workers: a piece of evidence analysed on its
/// own. The index is the one the sequential run used for the staging folder
/// and the "[i/N]" line.
#[derive(Debug, Clone)]
enum Target {
    Image(usize, PathBuf),
    Archive(usize, PathBuf),
    Dir(PathBuf),
    File(usize, PathBuf),
}

impl Target {
    fn label(&self) -> String {
        match self {
            Target::Image(_, p) | Target::Archive(_, p) | Target::Dir(p) | Target::File(_, p) => p.display().to_string(),
        }
    }
}

/// How many of each kind there are, for the "[i/N]" lines.
#[derive(Debug, Clone, Copy)]
struct Counts {
    images: usize,
    archives: usize,
}

/// What a worker hands back for one target: its rows, the diagnostics it
/// recorded while on it, and whether it carved a plain file.
struct TargetResult {
    events: Vec<event::Event>,
    diagnostics: Vec<faramir::errors::FaramirError>,
    carved_file: bool,
}

/// Analyse one target exactly as the sequential run did, on whatever thread
/// the pool gave it. The rows go to a vector of this target's own; the
/// diagnostics are drained from the worker's sink and returned, so the main
/// thread can absorb them in target order.
fn process_target(target: &Target, args: &Args, counts: Counts) -> TargetResult {
    let mut events: Vec<event::Event> = Vec::new();
    let mut carved_file = false;
    match target {
        Target::Image(idx, img) => {
            let idx = *idx;
            // (new, private, and removed when this target ends, however it ends)
            let staging_dir = match ingest::Staging::new("faramir_img") {
                Ok(s) => s,
                Err(e) => {
                    diag::record(faramir::errors::FaramirError::StagingDirFailed(format!("{}: {e}", img.display())));
                    return TargetResult { events, diagnostics: diag::drain(), carved_file };
                }
            };
            let staging = staging_dir.path().to_path_buf();
            if !args.silent {
                println!("  [{}/{}] Extracting image: {}", idx + 1, counts.images, img.file_name().unwrap_or_default().to_string_lossy());
            }
            let (extracted, live) = match ingest::image::unpack_disk_image(img, &staging, args.silent) {
                Ok(extracted) => {
                    let live = process_target_directory(&extracted, &args.action, args.silent, &mut events, None);
                    (Some(extracted), live)
                }
                Err(e) => {
                    // (an error that already has its code keeps it)
                    match e.downcast::<faramir::errors::FaramirError>() {
                        Ok(own) => diag::record(*own),
                        Err(e) => diag::record(faramir::errors::FaramirError::ImageOpenFailed(format!("{}: {e}", img.display()))),
                    };
                    (None, Vec::new())
                }
            };
            if args.carve {
                let hostname = img.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "Unknown".to_string());
                progress(args.progress_json, serde_json::json!({"event": "carve", "source": img.to_string_lossy()}));
                carve_and_process(img, &staging, extracted.as_deref(), &live, &hostname, &args.action, args.carve_unallocated, args.silent, &mut events);
                progress(args.progress_json, serde_json::json!({"event": "carve_done", "source": img.to_string_lossy()}));
            }
            let _ = std::fs::remove_dir_all(&staging);
        }
        Target::Archive(idx, archive) => {
            let idx = *idx;
            let staging_dir = match ingest::Staging::new("faramir_arc") {
                Ok(s) => s,
                Err(e) => {
                    diag::record(faramir::errors::FaramirError::StagingDirFailed(format!("{}: {e}", archive.display())));
                    return TargetResult { events, diagnostics: diag::drain(), carved_file };
                }
            };
            let staging = staging_dir.path().to_path_buf();
            let triage = ingest::archive::inspect_triage_archive(archive);
            let triage_host = triage.as_ref().and_then(|t| t.hostname.clone());
            if !args.silent {
                let label = triage
                    .as_ref()
                    .map(|t| format!(" [{}{}]", t.kind.label(), triage_host.as_deref().map(|h| format!(", host {h}")).unwrap_or_default()))
                    .unwrap_or_default();
                println!("  [{}/{}] Unpacking triage: {}{}", idx + 1, counts.archives, archive.file_name().unwrap_or_default().to_string_lossy(), label);
            }
            faramir::progress::step(
                faramir::progress::Phase::Unpacking,
                format!("{}: unpacking{}", archive.file_name().unwrap_or_default().to_string_lossy(), triage.as_ref().map(|t| format!(" ({})", t.kind.label())).unwrap_or_default()),
            );
            match ingest::archive::unpack_archive_recursive(archive, &staging, args.silent) {
                Ok(extracted_dirs) => {
                    for dir in &extracted_dirs {
                        process_target_directory(dir, &args.action, args.silent, &mut events, triage_host.as_deref());
                    }
                    if events.is_empty() && !extracted_dirs.iter().any(|d| recognises(d)) {
                        diag::record(faramir::errors::FaramirError::EvidenceNothingRecognised(format!(
                            "{}: the package holds nothing faramir reads (no registry hives, no Windows or Linux tree)",
                            archive.display()
                        )));
                    }
                }
                Err(e) => {
                    diag::record(faramir::errors::FaramirError::ArchiveUnpackError(format!("{}: {e}", archive.display())));
                }
            }
            let _ = std::fs::remove_dir_all(&staging);
        }
        Target::Dir(dir) => {
            process_target_directory(dir, &args.action, args.silent, &mut events, None);
            // (a folder with images or packages in it is also given as a folder, for the
            // loose files beside them: it is not an error that those are no evidence)
            if events.is_empty() && counts.images + counts.archives == 0 && !recognises(dir) {
                diag::record(faramir::errors::FaramirError::EvidenceNothingRecognised(format!(
                    "{}: no disk image, no package, no registry hives and no Windows or Linux tree under it",
                    dir.display()
                )));
            }
        }
        Target::File(idx, file) => {
            let idx = *idx;
            let path = file.as_path();
            let hostname = "SingleFile";
            let fname = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
            if fname.ends_with(".service") || fname.contains("cron") || fname.contains("profile") {
                events.extend(parsers::linux::process_linux_target(path, hostname));
            } else if args.carve && !faramir::carve::hive::starts_with_regf(path) {
                // not a hive: treat it as a blob to carve (pagefile, memory dump, slack dump)
                carved_file = true;
                let _ = idx;
                let staging_dir = match ingest::Staging::new("faramir_carve") {
                    Ok(s) => s,
                    Err(e) => {
                        diag::record(faramir::errors::FaramirError::StagingDirFailed(format!("{}: {e}", path.display())));
                        return TargetResult { events, diagnostics: diag::drain(), carved_file };
                    }
                };
                let staging = staging_dir.path().to_path_buf();
                let host = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| hostname.to_string());
                progress(args.progress_json, serde_json::json!({"event": "carve", "source": path.to_string_lossy()}));
                carve_and_process(path, &staging, None, &[], &host, &args.action, args.carve_unallocated, args.silent, &mut events);
                progress(args.progress_json, serde_json::json!({"event": "carve_done", "source": path.to_string_lossy()}));
                let _ = std::fs::remove_dir_all(&staging);
            } else {
                let parent = path.parent().unwrap_or(path).to_path_buf();
                let mut set = HiveSet::from_paths(&[path.to_path_buf()], &parent);
                if !set.is_empty() {
                    let persistences = run_windows(&mut set, &args.action, &parent);
                    for p in &persistences {
                        events.push(windows::persistence_to_event_in(p, hostname, Some(&parent)));
                    }
                } else {
                    diag::record(faramir::errors::FaramirError::EvidenceNothingRecognised(format!(
                        "{}: not a disk image, a package or a registry hive (--carve reads any file for what is in its bytes)",
                        path.display()
                    )));
                }
            }
        }
    }
    TargetResult { events, diagnostics: diag::drain(), carved_file }
}

/// Before a run reads anything: where its temporary files go, and the folders
/// that runs no longer there left behind are deleted.
fn prepare_machine(args: &Args, output: Option<&Path>) {
    let (root, why) = faramir::resources::choose(args.temp.as_deref(), output);
    if !args.silent && why != "the system's" {
        println!("🧰 Temporary files in {} ({why})", root.display());
    }
    let freed = faramir::resources::clean_stale();
    if freed > 0 {
        diag::record(faramir::errors::FaramirError::StaleRunsCleaned(format!("{} freed in {}", faramir::resources::human(freed), root.display())));
    }
}

/// By time, and rows of the same instant always in the same order (the order
/// the evidence was walked in depends on the file system it sits on).
fn sort_events(events: &mut [event::Event]) {
    events.sort_by(|a, b| {
        (&a.timestamp, &a.computer, &a.artifact, &a.source_file, &a.commandline, &a.processname).cmp(&(&b.timestamp, &b.computer, &b.artifact, &b.source_file, &b.commandline, &b.processname))
    });
}

/// The hunt reads every row: one it cannot take must not cost the timeline.
fn hunt_rows(events: &[event::Event], settings: &faramir::hunt::HuntSettings) -> (Vec<faramir::hunt::Verdict>, faramir::hunt::HuntReport) {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| faramir::hunt::evaluate(events, settings))) {
        Ok(r) => r,
        Err(payload) => {
            diag::record(faramir::errors::FaramirError::WorkerPanicked(format!("the hunt: {}; the timeline is written without hunt columns", diag::panic_message(&payload))));
            (Vec::new(), Default::default())
        }
    }
}

/// One line of `--progress-json`.
fn progress(on: bool, value: serde_json::Value) {
    if on {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{value}");
        let _ = out.flush();
    }
}

/// A fatal mistake in how the case was asked for: said, and the run ends.
fn case_fatal(json: bool, e: faramir::errors::FaramirError) -> ! {
    eprintln!("{e}");
    progress(json, serde_json::json!({"event": "end", "ok": false, "code": e.code(), "error": e.to_string()}));
    std::process::exit(exit_code(&e));
}

/// The exit code of a run that ends on `e`. 2: the command line asks for what
/// cannot be done as it is said (a value that is not one, a row, a view, a
/// piece of evidence or a path that is not there, an option that needs
/// another); nothing was read or written, and the same command gives the
/// same answer until it is changed. 1: it was understood and it failed (a
/// case that cannot be opened, a file that cannot be written, no window, no
/// administrator rights, a removal refused). The options clap itself refuses
/// end with 2 as well.
fn exit_code(e: &faramir::errors::FaramirError) -> i32 {
    use faramir::errors::FaramirError as E;
    match e {
        E::CliNoTarget(_)
        | E::CliInvalidAction(_)
        | E::CliPathNotFound(_)
        | E::CliExplainUnknown(_)
        | E::HuntBaselineInvalid(_)
        | E::HuntAlphaInvalid(_)
        | E::HuntRuleInvalid(_)
        | E::HuntRowNotFound(_)
        | E::CaseFlagNeedsCase(_)
        | E::CaseEvidenceUnknown(_)
        | E::CaseFilterInvalid(_)
        | E::CaseMarkInvalid(_)
        | E::CaseViewNotFound(_) => 2,
        _ => 1,
    }
}

/// Ends the run on `e`: said on standard error, with the exit code of its kind.
fn refuse(e: faramir::errors::FaramirError) -> ! {
    eprintln!("{e}");
    std::process::exit(exit_code(&e));
}

/// Whether a timeline can be written to `out`, found out before the evidence
/// is read: a file is made beside it and taken away. The folder must be
/// there, and `out` must not be a file that cannot be written over.
fn can_be_written(out: &Path) -> std::io::Result<()> {
    let dir = out.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !dir.is_dir() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("the folder {} is not there", dir.display())));
    }
    if std::fs::metadata(out).map(|m| m.is_file() && m.permissions().readonly()).unwrap_or(false) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "the file is there and is read-only"));
    }
    // (a name no other run has, taken away at once: nothing stays beside the timeline)
    let probe = faramir::statefile::tmp_beside(out);
    std::fs::OpenOptions::new().write(true).create_new(true).open(&probe)?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// The marks kept of rows an earlier run no longer had (the `marks_left` key
/// of what is kept of the timeline): a row that is back gets its mark back.
fn marks_left_before(kept: faramir::case::Kept) -> Vec<faramir::hunt::Left> {
    faramir::case::kept_value(kept, "marks_left").and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default()
}

/// The marks that are of no row of the new timeline (`left`, found out
/// before the timeline was replaced) are counted and said
/// (ERR_HUNT_MARKS_LOADED, 7013): they are kept in the one file of the
/// timeline, under its `marks_left` key, each with the 14 event columns of
/// its row, so that what the analyst wrote on rows that are gone is not lost
/// with them. A later run that has the row again puts the mark back on it.
/// Returns how many are left.
fn marks_left_said(kept: faramir::case::Kept, left: &[faramir::hunt::Left], silent: bool) -> usize {
    if left.is_empty() {
        return 0;
    }
    let home = kept.store().map(|s| s.home.display().to_string()).unwrap_or_default();
    let said = format!(
        "{} marked row(s) are of rows the new timeline does not have (the evidence was read differently, or taken out): their verdict and notes are not in it; they are kept in {home} (`marks_left`: --state-part marks_left writes them out) and go back onto their rows when a run has them again",
        left.len()
    );
    // (the code is an informational one, said only with --verbose: this is said always)
    let e = diag::record(faramir::errors::FaramirError::HuntMarksLoaded(said));
    if !silent && !diag::is_verbose() {
        eprintln!("\x1b[33m[WARN]  {e}\x1b[0m");
    }
    left.len()
}

/// Writes the marks left behind where [`marks_left_said`] says they are kept:
/// the `marks_left` key, in one writing that leaves every other key as it is.
/// Marks kept before whose row is back are taken out of it. No other file is
/// written next to the timeline. A writing that fails is said: the marks are
/// then only in the timeline that was replaced.
fn marks_left_kept(kept: faramir::case::Kept, before: &[faramir::hunt::Left], left: &[faramir::hunt::Left]) {
    if left.is_empty() && before.is_empty() {
        return;
    }
    let value = if left.is_empty() { serde_json::Value::Null } else { serde_json::to_value(left).unwrap_or(serde_json::Value::Null) };
    if let Err(e) = faramir::case::keep(kept, &[faramir::case::Change::Set("marks_left", value)]) {
        eprintln!("{e}");
        if !left.is_empty() {
            eprintln!("the {} mark(s) of rows that are gone could NOT be kept: they were only in the timeline that was replaced", left.len());
        }
    }
}

/// `--case`: the evidence given is added to the case, what has not been read
/// is read, the rows of the whole case are hunted and the timeline written.
fn run_case(mut args: Args, alpha_given: bool, carve_given: bool) -> Result<()> {
    use faramir::case::{absolute, Case, RunSummary, Status};
    use faramir::errors::FaramirError;

    let json = args.progress_json;
    if json {
        args.silent = true;
        diag::set_quiet(true);
    }
    let silent = args.silent;
    let started = std::time::Instant::now();
    let case_path = Case::file_for(args.case.as_ref().expect("run_case is called with --case"));
    prepare_machine(&args, Some(&case_path));
    if json {
        faramir::resources::on_wait(|what, detail| progress(true, serde_json::json!({"event": "waiting", "for": what, "detail": detail})));
        // what the reading of each piece says of itself: its steps, and each technique as it ends
        faramir::progress::set_sink(Some(std::sync::Arc::new(|value| progress(true, value))));
    }
    // (a file that is there and does not say it is a case is not written over as one)
    if let Err(e) = faramir::casework::says_it_is_a_case(&case_path) {
        case_fatal(json, e);
    }
    let (mut case, new) = match Case::open_or_new(&case_path) {
        Ok(c) => c,
        Err(e) => case_fatal(json, e),
    };
    // What is kept of a timeline that no case wrote (views, notes: `-o` and the
    // window made it) has no evidence in it: hunting it "again" would write an
    // empty timeline over the one it is of.
    if !new && case.is_state_only() && args.file.is_empty() && args.directory.is_empty() && args.source_evidence.is_none() && !args.live && case.timeline_path(&case_path).is_file() {
        case_fatal(
            json,
            FaramirError::CaseStateOtherTimeline(format!(
                "{}: this keeps the views and notes of the timeline {}, which was written without a case (-o): there is no evidence in it to hunt again, and nothing is written. Work on that timeline with --timeline, or give evidence (-d / -f) to make it a case",
                case_path.display(),
                case.timeline_path(&case_path).display()
            )),
        );
    }

    // ── what the command line changes in the case ──
    if let Some(b) = args.baseline.as_deref() {
        if b.trim().eq_ignore_ascii_case("none") {
            case.settings.baseline = None;
        } else if let Err(e) = faramir::hunt::parse_baseline(b) {
            case_fatal(json, e);
        } else {
            case.settings.baseline = Some(b.trim().to_string());
        }
    }
    if alpha_given {
        match faramir::hunt::validate_alpha(args.alpha) {
            Ok(a) => case.settings.alpha = a,
            Err(e) => case_fatal(json, e),
        }
    }
    // (--carve-unallocated is of this run alone: the case goes on as it was)
    if carve_given {
        case.settings.carve = true;
    }
    if args.no_carve {
        case.settings.carve = false;
    }
    if args.no_hunt {
        case.settings.no_hunt = true;
    }
    if args.hunt {
        case.settings.no_hunt = false;
    }
    if let Err(e) = rule_args(&args.rule, &mut case.settings.rules) {
        case_fatal(json, e);
    }
    if !args.known_good.is_empty() {
        let none = args.known_good.len() == 1 && args.known_good[0].to_string_lossy().eq_ignore_ascii_case("none");
        case.settings.known_good = if none { Vec::new() } else { args.known_good.iter().map(|p| absolute(&p.to_string_lossy())).collect() };
    }
    // (the timeline as it is before -o moves it: its verdicts and notes go with it)
    let timeline_before = case.timeline_path(&case_path);
    if let Some(o) = args.output.as_ref().or(args.csv_output.as_ref()) {
        let o = if o.is_dir() { o.join(format!("{}.csv", case.name)) } else { o.clone() };
        case.timeline = absolute(&o.to_string_lossy());
    }
    for r in &args.remove {
        if let Err(e) = case.remove(r) {
            case_fatal(json, e);
        }
    }
    let mut added = 0usize;
    let mut dirs = args.directory.clone();
    if let Some(se) = &args.source_evidence {
        dirs.push(se.to_string_lossy().to_string());
    }
    for d in &dirs {
        added += case.add(d, true) as usize;
    }
    for f in &args.file {
        added += case.add(f, false) as usize;
    }
    if new && case.evidence.is_empty() {
        case_fatal(json, FaramirError::CliNoTarget(format!("{}: a new case needs evidence (-f / -d)", case_path.display())));
    }

    // ── what has to be read ──
    let live_folder = absolute(&faramir::live::staged_path().to_string_lossy());
    let mut todo: Vec<usize> = Vec::new();
    let mut run_diagnostics: Vec<FaramirError> = Vec::new();
    for (i, e) in case.evidence.iter_mut().enumerate() {
        // (this machine is read again each time it is asked for: it is not what it was)
        // (and what was not carved is read again when this run asks for the free space)
        if !(args.reanalyse || e.needs_reading(&case.settings) || (args.live && e.path == live_folder) || (args.carve_unallocated && !e.carved)) {
            continue;
        }
        if Path::new(&e.path).exists() {
            todo.push(i);
        } else if e.status == Status::Done {
            // read once and no longer there: its rows are what the case has
            run_diagnostics.push(diag::record(FaramirError::CaseEvidenceMissing(format!("{}: not read again, the rows it gave on {} are kept", e.path, e.analysed))));
        } else {
            let missing = FaramirError::CliPathNotFound(e.path.clone());
            if !silent {
                eprintln!("{missing}");
            }
            e.set_result(&[], &[missing], true, false, 0.0);
        }
    }

    // every target of every piece to read, numbered across the whole run (the
    // number names the staging folder of the target)
    let mut targets: Vec<Target> = Vec::new();
    let mut owner: Vec<usize> = Vec::new();
    let (mut n_images, mut n_archives, mut n_files) = (0usize, 0usize, 0usize);
    // what was found under each piece: said once the run has said it starts
    let mut inventories: Vec<(usize, ingest::Found)> = Vec::new();
    let mut nothing_in: Vec<usize> = Vec::new();
    for &i in &todo {
        let e = &case.evidence[i];
        let one = [e.path.clone()];
        let found = if e.is_dir { ingest::find_evidence(Some(&one), None) } else { ingest::find_evidence(None, Some(&one)) };
        if found.is_empty() {
            nothing_in.push(i);
        }
        let (d_dirs, d_files, archives, images) = (found.dirs.clone(), found.files.clone(), found.archives.clone(), found.images.clone());
        inventories.push((i, found));
        let before = targets.len();
        for p in images {
            targets.push(Target::Image(n_images, p));
            n_images += 1;
        }
        for p in archives {
            targets.push(Target::Archive(n_archives, p));
            n_archives += 1;
        }
        targets.extend(d_dirs.into_iter().map(Target::Dir));
        for p in d_files {
            targets.push(Target::File(n_files, p));
            n_files += 1;
        }
        owner.extend(std::iter::repeat_n(i, targets.len() - before));
    }
    let jobs = match args.jobs {
        Some(0) | None => faramir::jobs::default_jobs(),
        Some(n) => n,
    };
    if !silent {
        println!("⚔️  Faramir v{} - case {}", env!("CARGO_PKG_VERSION"), case_path.display());
        println!("==================================================");
        println!(
            "🗂️  {} piece(s) of evidence in the case ({} added now), {} to read ({} target(s), {} worker(s))",
            case.evidence.len(),
            added,
            todo.len(),
            targets.len(),
            jobs.min(targets.len().max(1))
        );
    }
    progress(
        json,
        serde_json::json!({"event": "start", "case": case_path.to_string_lossy(), "evidence": case.evidence.len(), "added": added,
            "to_read": todo.iter().map(|&i| case.evidence[i].path.clone()).collect::<Vec<_>>(), "targets": targets.len()}),
    );
    for (i, found) in &inventories {
        let e = &case.evidence[*i];
        say_found(found, Some(&e.name()), silent, args.verbose);
        progress(json, inventory_event(found, Some(&e.path)));
    }
    mounted_volume_note(&todo.iter().filter(|&&i| case.evidence[i].is_dir).map(|&i| case.evidence[i].path.clone()).collect::<Vec<_>>(), silent);

    args.carve = case.settings.carve || args.carve_unallocated;
    let counts = Counts { images: n_images, archives: n_archives };
    let outcomes = faramir::jobs::run_all(&targets, jobs, |n, t| {
        let _admitted = faramir::resources::admit();
        let evidence = &case.evidence[owner[n]].path;
        progress(json, serde_json::json!({"event": "target_start", "evidence": evidence, "target": t.label()}));
        // (what the reading says of itself from here on is said of this piece)
        let _said_of = faramir::progress::scope(evidence);
        let clock = std::time::Instant::now();
        let r = process_target(t, &args, counts);
        let seconds = clock.elapsed().as_secs_f64();
        progress(json, serde_json::json!({"event": "target_done", "evidence": evidence, "target": t.label(), "rows": r.events.len(), "seconds": (seconds * 10.0).round() / 10.0}));
        (r, seconds)
    });

    // what each piece gave, put in place of what the case had of it
    struct Read {
        events: Vec<event::Event>,
        diagnostics: Vec<FaramirError>,
        panicked: bool,
        seconds: f64,
    }
    let mut read: std::collections::BTreeMap<usize, Read> = todo.iter().map(|&i| (i, Read { events: Vec::new(), diagnostics: Vec::new(), panicked: false, seconds: 0.0 })).collect();
    for ((target, outcome), &i) in targets.iter().zip(outcomes).zip(&owner) {
        let r = read.get_mut(&i).expect("every owner is a piece to read");
        match outcome {
            faramir::jobs::Outcome::Done((t, seconds)) => {
                r.events.extend(t.events);
                r.diagnostics.extend(t.diagnostics);
                r.seconds += seconds;
            }
            faramir::jobs::Outcome::Panicked(msg, diagnostics) => {
                r.diagnostics.extend(diagnostics);
                r.diagnostics.push(FaramirError::WorkerPanicked(format!("{}: {msg}", target.label())));
                r.panicked = true;
            }
        }
    }
    // a piece under which nothing was found has no target to say so
    for i in nothing_in {
        if let Some(r) = read.get_mut(&i) {
            r.diagnostics.push(FaramirError::EvidenceNothingRecognised(format!(
                "{}: no disk image, no package, no registry hives and no Windows or Linux tree in it",
                case.evidence[i].path
            )));
        }
    }
    // pieces that could not be read in this run (the ones not found count too)
    let mut failed = case.evidence.iter().enumerate().filter(|(i, e)| e.status == Status::Failed && !todo.contains(i)).count();
    for (i, r) in read {
        // nothing came out and an error says why, or nothing in it was recognised: the piece was not read
        let is_failed = r.panicked || not_read(r.events.len(), &r.diagnostics);
        if is_failed && !silent {
            for d in r.diagnostics.iter().filter(|d| matches!(d, FaramirError::EvidenceNothingRecognised(_))) {
                eprintln!("{d}");
            }
        }
        failed += is_failed as usize;
        let e = &mut case.evidence[i];
        e.set_result(&r.events, &r.diagnostics, is_failed, args.carve, r.seconds);
        if !silent {
            println!("  {} {}: {} row(s), {} error(s), {} warning(s), {:.1} s", if is_failed { "✖" } else { "✔" }, e.name(), e.rows.len(), e.errors(), e.warnings(), e.seconds);
        }
        progress(
            json,
            serde_json::json!({"event": "evidence_done", "evidence": e.path, "status": e.status.label(), "rows": e.rows.len(), "hosts": e.hosts,
                "errors": e.errors(), "warnings": e.warnings(), "seconds": e.seconds}),
        );
    }

    // ── the hunt over the rows of the whole case, and the timeline ──
    let mut all_events = case.events();
    sort_events(&mut all_events);
    let baseline = case.settings.baseline.as_deref().and_then(|b| faramir::hunt::parse_baseline(b).ok());
    let hunt_settings = faramir::hunt::HuntSettings {
        enabled: !case.settings.no_hunt,
        baseline,
        alpha: case.settings.alpha,
        known_good: case.settings.known_good.iter().map(PathBuf::from).collect(),
        rules: faramir::hunt::rule_settings(&case.settings.rules),
    };
    progress(json, serde_json::json!({"event": "hunting", "rows": all_events.len(), "enabled": hunt_settings.enabled}));
    let (verdicts, report) = hunt_rows(&all_events, &hunt_settings);
    progress(
        json,
        serde_json::json!({"event": "hunt", "rows": all_events.len(), "hosts": report.hosts, "significant": report.significant, "candidate": report.candidate,
            "habitual": report.habitual, "baseline": report.baseline, "not_evaluated": report.not_evaluated}),
    );
    if !silent && hunt_settings.enabled {
        println!(
            "🎯 Hunt over the case: {} significant, {} candidate, {} habitual, {} not evaluated ({} host(s), alpha {}{}{})",
            report.significant,
            report.candidate,
            report.habitual,
            report.not_evaluated,
            report.hosts,
            hunt_settings.alpha,
            hunt_settings.baseline.map(|b| format!(", baseline {}", b.format("%Y-%m-%d %H:%M:%S"))).unwrap_or_default(),
            if case.settings.rules.is_empty() { String::new() } else { format!(", rules set: {}", case.settings.rules.iter().map(|(id, to)| format!("{id}={to}")).collect::<Vec<_>>().join(" ")) }
        );
    }
    let verdicts: &[faramir::hunt::Verdict] = if hunt_settings.enabled { &verdicts } else { &[] };

    // the verdict and notes of the timeline being replaced go onto the new one
    let timeline = case.timeline_path(&case_path);
    let mut carry = args.carry_marks.clone();
    if timeline.is_file() {
        carry.push(timeline.clone());
    } else if timeline_before.is_file() {
        carry.push(timeline_before.clone());
    }
    let (mut marks, marks_errors) = faramir::hunt::Marks::load(&carry);
    for e in marks_errors {
        diag::record(e);
    }
    // marks kept of rows an earlier run no longer had: a row that is back gets its mark back
    let left_before = if new { Vec::new() } else { marks_left_before(faramir::case::Kept::Case(&case_path)) };
    marks.add_left(&left_before);
    // (found out before the timeline is replaced: the marks of rows that are gone are in it)
    let left = faramir::hunt::Marks::left_behind(&left_before, &carry, all_events.iter().map(csv_out::base_fields), &faramir::case::now());
    let marks_unmatched = marks_left_said(faramir::case::Kept::Case(&case_path), &left, silent);
    if let Some(dir) = timeline.parent().filter(|d| !d.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(dir);
    }
    let written = csv_out::export_timeline(&all_events, verdicts, &marks, &timeline, silent);
    if let Err(e) = &written {
        diag::record(FaramirError::OutCsvWriteError(format!("{}: {e}", timeline.display())));
    }

    run_diagnostics.extend(diag::drain());
    let mut hosts: Vec<&str> = all_events.iter().map(|e| e.computer.as_str()).collect();
    hosts.sort();
    hosts.dedup();
    case.last_run = Some(RunSummary {
        when: faramir::case::now(),
        faramir: env!("CARGO_PKG_VERSION").to_string(),
        seconds: (started.elapsed().as_secs_f64() * 10.0).round() / 10.0,
        read: todo.len(),
        rows: all_events.len(),
        hosts: hosts.len(),
        significant: report.significant,
        candidate: report.candidate,
        habitual: report.habitual,
        baseline: report.baseline,
        not_evaluated: report.not_evaluated,
        diagnostics: run_diagnostics.iter().map(faramir::case::Diagnostic::of).collect(),
        ..Default::default()
    });
    if let Err(e) = case.save(&case_path) {
        case_fatal(json, e);
    }
    // marks of rows the case no longer has: said, and kept in the case until a run has the row again
    marks_left_kept(faramir::case::Kept::Case(&case_path), &left_before, &left);
    progress(json, serde_json::json!({"event": "written", "timeline": timeline.to_string_lossy(), "rows": all_events.len(), "marks": marks.len(), "marks_unmatched": marks_unmatched}));
    if !silent {
        println!("📊 {} row(s) of {} piece(s) of evidence, {} host(s)", all_events.len(), case.evidence.len(), hosts.len());
        println!("🗂️  Case: {}", case_path.display());
    }
    let ok = failed == 0 && written.is_ok();
    progress(json, serde_json::json!({"event": "end", "ok": ok, "failed": failed, "seconds": (started.elapsed().as_secs_f64() * 10.0).round() / 10.0}));
    if !ok {
        if failed > 0 {
            eprintln!("{failed} piece(s) of evidence could not be read; the case keeps them as failed and the next run tries them again");
        }
        // (2: there is a timeline, of the rest; 1: there is none, it could not be written)
        std::process::exit(if written.is_err() { 1 } else { 2 });
    }
    Ok(())
}

/// The console is this process's alone: faramir was started from the file manager,
/// not from a shell. The console is then let go of, since the window is what is wanted.
#[cfg(all(feature = "ui", windows))]
fn own_console() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
        fn FreeConsole() -> i32;
    }
    let mut list = [0u32; 4];
    // SAFETY: the buffer is ours and its length is the one given.
    let n = unsafe { GetConsoleProcessList(list.as_mut_ptr(), list.len() as u32) };
    if n == 1 {
        // SAFETY: no argument; a failure leaves the console where it was.
        unsafe { FreeConsole() };
        return true;
    }
    false
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // (one for each cell of a damaged hive the reader is asked about: said
        // once, with their count, by ERR_WIN_HIVE_CELLS_LEFT_OUT)
        if faramir::windows::repair::probing() {
            return;
        }
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown".to_string());
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        // (the reader of the output went away, as `| head` does: nothing is wrong)
        if msg.contains("failed printing to stdout") {
            std::process::exit(0);
        }
        eprintln!("\x1b[35m[PANIC] {msg} ({loc}) -- caught, continuing\x1b[0m");
    }));
}

/// What the window ended with, as a line with its code: a failure that
/// already says its own code is said as it is.
#[cfg(feature = "ui")]
fn ui_failed(e: String) -> String {
    if e.starts_with("[ERR_") { e } else { faramir::errors::FaramirError::UiUnavailable(e).to_string() }
}

fn main() -> Result<()> {
    // started by faramir itself to read event log chunks found in raw bytes: a chunk
    // that is not what it claims can end the process, and this one may end
    if let Some(path) = std::env::var_os(windows::eventlog::CHILD_ENV) {
        let from = std::env::var(windows::eventlog::CHILD_FROM_ENV).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        std::process::exit(windows::eventlog::child_main(Path::new(&path), from));
    }
    // started with a double click (a console of its own and nothing asked for): the window
    #[cfg(all(feature = "ui", windows))]
    if std::env::args_os().len() == 1 && own_console() {
        match faramir::ui::run(Default::default()) {
            Ok(0) => {}
            Ok(code) => std::process::exit(code),
            Err(e) => {
                eprintln!("{}", ui_failed(e));
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    let matches = Args::command().get_matches();
    let mut args = Args::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    // reading only the free space is a way of carving (of this run: a case remembers --carve alone)
    let carve_given = args.carve;
    args.carve |= args.carve_unallocated;
    install_panic_hook();
    diag::set_quiet(args.silent);
    diag::set_verbose(args.verbose);

    // a technique explained: nothing is read
    if let Some(name) = &args.explain {
        if name.eq_ignore_ascii_case("list") {
            for (name, title) in faramir::teach::all() {
                println!("{name:<44} {title}");
            }
            return Ok(());
        }
        match faramir::teach::find(name) {
            Some(lesson) => print!("{}", faramir::teach::text(&lesson)),
            None => {
                eprintln!("{}", faramir::errors::FaramirError::CliExplainUnknown(format!("{name}. `faramir --explain list` lists the names: the technique as the `artifact` column of a timeline has it (`windows:persistence:windows_service`, `linux:cron:user_spool`) or in words (`windows service`)")));
                std::process::exit(2);
            }
        }
        return Ok(());
    }

    if args.rules {
        // (a case that is not there yet keeps nothing; one that is there and cannot be read is said)
        let mut set = match args.case.as_ref().map(|c| faramir::case::Case::file_for(c)).filter(|p| faramir::case::Case::is_there(p)) {
            Some(p) => match faramir::casework::case_of(&p) {
                Ok((_, c)) => c.settings.rules,
                Err(e) => refuse(e),
            },
            None => Default::default(),
        };
        if let Err(e) = rule_args(&args.rule, &mut set) {
            refuse(e);
        }
        print!("{}", list_rules(&set));
        return Ok(());
    }

    if let Some(number) = args.why {
        let subject = match (&args.timeline, &args.case) {
            (Some(csv), _) => faramir::casework::Subject::of_timeline_rows(csv).map(|(subject, _)| subject),
            (None, Some(case)) => faramir::casework::Subject::of_case(case),
            (None, None) => unreachable!("--why requires --case or --timeline"),
        };
        match why_row(subject, number) {
            Ok(text) => print!("{text}"),
            Err(e) => refuse(e),
        }
        return Ok(());
    }

    if let Some(done) = state_work(&args) {
        if let Err(e) = done {
            refuse(e);
        }
        return Ok(());
    }

    if let Some(done) = case_work(&args) {
        if let Err(e) = done {
            refuse(e);
        }
        return Ok(());
    }

    if let Some(number) = args.live_remove {
        if let Err(e) = live_remove(args.case.as_ref().expect("--live-remove requires --case"), number, args.yes) {
            refuse(e);
        }
        return Ok(());
    }

    // a folder given with -f is read as a folder, and a file given with -d as a file: which
    // option carried the path does not change what the path is (a folder given with -f was
    // opened as one file and the run ended on "Access is denied")
    {
        let is_device = |p: &str| carve::is_device_path(Path::new(p));
        let (folders, files): (Vec<String>, Vec<String>) = std::mem::take(&mut args.file).into_iter().partition(|p| !is_device(p) && Path::new(p).is_dir());
        let (plain, dirs): (Vec<String>, Vec<String>) = std::mem::take(&mut args.directory).into_iter().partition(|p| !is_device(p) && Path::new(p).is_file());
        args.file = files.into_iter().chain(plain).collect();
        args.directory = dirs.into_iter().chain(folders).collect();
    }

    // this machine: the window asks Windows for administrator rights and opens again with them;
    // from the command line what is read of it is copied here, and read as evidence
    if args.live {
        if !cfg!(windows) {
            eprintln!("{}", faramir::live::unsupported());
            std::process::exit(1);
        }
        if !args.ui {
            let folder = stage_this_machine(args.progress_json);
            args.directory.push(folder.to_string_lossy().to_string());
        }
        if !faramir::live::is_elevated() && args.ui_shot.is_none() {
            match faramir::live::relaunch_elevated(&faramir::live::given_arguments()) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        if args.case.is_none() {
            args.case = Some(faramir::live::default_case());
        }
    }

    if args.ui {
        #[cfg(feature = "ui")]
        {
            // started with a console of its own (by Windows, with administrator rights): it is let go
            #[cfg(windows)]
            own_console();
            let events = match faramir::ui::agent::named_rows(&args.ui_event, args.ui_events_file.as_deref()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("{}", faramir::errors::FaramirError::UiEventInvalid(e));
                    std::process::exit(2);
                }
            };
            // a timeline that is not there, or is not one of faramir's, is said here: whoever
            // started the window (a terminal, agentc00pr) is told, and no empty window opens
            for timeline in &args.ui_timeline {
                if let Err(e) = faramir::ui::data::Timeline::check_header(timeline) {
                    eprintln!("{}", faramir::errors::FaramirError::UiTimelineUnreadable(format!("--ui-timeline {e}")));
                    std::process::exit(1);
                }
            }
            let mut filter = None;
            for part in &args.ui_filter {
                if let Err(e) = filter.get_or_insert_with(faramir::ui::data::Filter::default).set(part) {
                    eprintln!("{}", faramir::errors::FaramirError::UiFilterInvalid(e));
                    std::process::exit(2);
                }
            }
            let start = faramir::ui::StartOptions {
                filter,
                case: args.case.clone(),
                timelines: args.ui_timeline.clone(),
                events,
                view: args.ui_view.clone(),
                host: args.ui_host.clone(),
                technique: args.ui_technique.clone(),
                demo: args.ui_demo.clone(),
                tour: args.ui_tour,
                shot: args.ui_shot.clone(),
                still: args.ui_still,
                renderer: args.ui_renderer.clone(),
                search: args.ui_search.clone(),
                flagged: args.ui_flagged,
                select: args.ui_select,
                removal: args.ui_removal,
                score: args.ui_score,
                rules: args.ui_rules,
                options: args.ui_options,
                notes: args.ui_notes,
                about: args.ui_about,
                present: args.ui_present,
                agent: args.ui_agentc00pr,
                bench: args.ui_bench,
                add: args.directory.iter().map(|d| (d.clone(), true)).chain(args.file.iter().map(|f| (f.clone(), false))).collect(),
                analyse: args.ui_analyse,
                this_machine: args.live,
                settings: Some(faramir::case::Settings {
                    baseline: args.baseline.clone().filter(|b| !b.eq_ignore_ascii_case("none")),
                    alpha: args.alpha,
                    carve: args.carve,
                    no_hunt: args.no_hunt,
                    known_good: args.known_good.iter().map(|p| faramir::case::absolute(&p.to_string_lossy())).collect(),
                    rules: {
                        let mut kept = Default::default();
                        if let Err(e) = rule_args(&args.rule, &mut kept) {
                            eprintln!("{e}");
                            std::process::exit(2);
                        }
                        kept
                    },
                    ..Default::default()
                }),
                shot_after: args.ui_shot_after,
                size: match args.ui_size.as_deref().map(faramir::ui::picture_size) {
                    Some(Ok(size)) => Some(size),
                    Some(Err(e)) => {
                        eprintln!("{}", faramir::errors::FaramirError::UiUnavailable(e));
                        std::process::exit(2);
                    }
                    None => None,
                },
                on_cpu: false,
                motion: args.ui_motion,
            };
            match faramir::ui::run(start) {
                Ok(0) => {}
                // (OpenGL could not open the window and faramir was started again on the CPU: its code)
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("{}", ui_failed(e));
                    std::process::exit(1);
                }
            }
            return Ok(());
        }
        #[cfg(not(feature = "ui"))]
        {
            eprintln!("{}", faramir::errors::FaramirError::UiUnavailable("this faramir was built without the window; build it with `cargo build --release --features ui`, or use --case from the command line".into()));
            std::process::exit(1);
        }
    }
    if args.case.is_some() {
        let alpha_given = matches.value_source("alpha") == Some(clap::parser::ValueSource::CommandLine);
        let live = args.live;
        let done = run_case(args, alpha_given, carve_given);
        if live {
            faramir::live::remove_staged();
        }
        return done;
    }
    for (given, flag) in [(!args.remove.is_empty(), "--remove"), (args.reanalyse, "--reanalyse"), (args.no_carve, "--no-carve"), (args.hunt, "--hunt"), (args.progress_json, "--progress-json")] {
        if given {
            refuse(faramir::errors::FaramirError::CaseFlagNeedsCase(format!("{flag} works on a case; give the case with --case <CASE>")));
        }
    }

    let mut raw_dirs = args.directory.clone();
    if let Some(ref se) = args.source_evidence {
        raw_dirs.push(se.to_string_lossy().to_string());
    }
    let raw_files = args.file.clone();

    // (`none` is what a case is told to forget them with: here it is the same as not giving them)
    let baseline = match args.baseline.as_deref().filter(|s| !s.trim().eq_ignore_ascii_case("none")) {
        Some(s) => match faramir::hunt::parse_baseline(s) {
            Ok(b) => Some(b),
            Err(e) => refuse(e),
        },
        None => None,
    };
    let alpha = match faramir::hunt::validate_alpha(args.alpha) {
        Ok(a) => a,
        Err(e) => refuse(e),
    };
    let mut rules_set = Default::default();
    if let Err(e) = rule_args(&args.rule, &mut rules_set) {
        refuse(e);
    }
    let known_good: Vec<PathBuf> = args.known_good.iter().filter(|p| !p.to_string_lossy().eq_ignore_ascii_case("none")).cloned().collect();
    let hunt_settings = faramir::hunt::HuntSettings { enabled: !args.no_hunt, baseline, alpha, known_good, rules: faramir::hunt::rule_settings(&rules_set) };

    if raw_dirs.is_empty() && raw_files.is_empty() {
        eprintln!("{}", faramir::errors::FaramirError::CliNoTarget("at least one directory or file must be provided".into()));
        eprintln!("Usage examples:");
        eprintln!("  faramir -d /path/to/evidence -o timeline.csv");
        eprintln!("  faramir -f evidence.E01 -o timeline.csv");
        eprintln!("  faramir --source-evidence C:\\mount --csv-output C:\\out\\timeline.csv all");
        std::process::exit(2);
    }

    // every piece of evidence named must be there: one that is not ends the run before any is read
    // (a raw device is not asked whether it exists: it is sized when it is opened)
    let missing: Vec<&String> = raw_dirs.iter().chain(raw_files.iter()).filter(|p| !carve::is_device_path(Path::new(p.as_str())) && !Path::new(p.as_str()).exists()).collect();
    if !missing.is_empty() {
        for p in &missing {
            eprintln!("{}", faramir::errors::FaramirError::CliPathNotFound(format!("{p} (given with -d / -f; nothing was read)")));
        }
        std::process::exit(2);
    }

    let out_file: PathBuf = if let Some(ref o) = args.output {
        if o.is_dir() { o.join("faramir.output.csv") } else { o.clone() }
    } else if let Some(ref pfx) = args.csv_output {
        if pfx.is_dir() { pfx.join("faramir.output.csv") } else { pfx.clone() }
    } else {
        PathBuf::from("faramir.output.csv")
    };
    // and the timeline must have where to be written, found out now and not after hours of reading
    if let Err(e) = can_be_written(&out_file) {
        if args.live {
            faramir::live::remove_staged();
        }
        refuse(faramir::errors::FaramirError::OutCsvWriteError(format!("{}: {e} (nothing was read)", out_file.display())));
    }

    if !args.silent {
        println!("⚔️  Faramir v{} - DFIR Persistence Hunting Tool", env!("CARGO_PKG_VERSION"));
        println!("==================================================");
    }

    prepare_machine(&args, Some(&out_file));
    let found = ingest::find_evidence(
        if raw_dirs.is_empty() { None } else { Some(&raw_dirs) },
        if raw_files.is_empty() { None } else { Some(&raw_files) },
    );
    // what was found is said before anything is read, and what was left out with it
    say_found(&found, None, args.silent, args.verbose);
    progress(args.progress_json, inventory_event(&found, None));
    mounted_volume_note(&raw_dirs, args.silent);
    let nothing_found = found.is_empty();
    if nothing_found {
        let given = raw_dirs.iter().chain(raw_files.iter()).cloned().collect::<Vec<_>>().join(", ");
        let e = faramir::errors::FaramirError::EvidenceNothingRecognised(format!("{given}: no disk image, no package, no registry hives and no Windows or Linux tree in it"));
        eprintln!("{e}");
        diag::record(e);
    }
    let (direct_dirs, direct_files, archives, images) = (found.dirs, found.files, found.archives, found.images);

    let jobs = match args.jobs {
        Some(0) | None => faramir::jobs::default_jobs(),
        Some(n) => n,
    };

    // Every target in the order the sequential run took them: images, then
    // archives, then directories, then files. The workers finish them in
    // any order; the results go back into this one.
    let mut targets: Vec<Target> = Vec::new();
    targets.extend(images.iter().cloned().enumerate().map(|(i, p)| Target::Image(i, p)));
    targets.extend(archives.iter().cloned().enumerate().map(|(i, p)| Target::Archive(i, p)));
    targets.extend(direct_dirs.iter().cloned().map(Target::Dir));
    targets.extend(direct_files.iter().cloned().enumerate().map(|(i, p)| Target::File(i, p)));

    if !args.silent {
        if !images.is_empty() {
            println!("💿 Discovered {} forensic disk image(s). Parsing NTFS & VSS...", images.len());
        }
        if !archives.is_empty() {
            println!("📦 Discovered {} forensic archive(s) / triage packages...", archives.len());
        }
        if targets.len() > 1 && jobs > 1 {
            println!(
                "🧵 {} target(s) on {} worker(s); the console lines of targets running at the same time interleave, the CSV does not depend on it",
                targets.len(),
                jobs.min(targets.len())
            );
        }
    }

    let counts = Counts { images: images.len(), archives: archives.len() };
    let outcomes = faramir::jobs::run_all(&targets, jobs, |_, t| {
        let _admitted = faramir::resources::admit();
        process_target(t, &args, counts)
    });

    let mut all_events: Vec<event::Event> = Vec::new();
    let mut carved_any_file = false;
    let mut panicked = 0usize;
    // the pieces that were not read, each with what says why
    let mut left_out: Vec<(String, Vec<String>)> = Vec::new();
    for (target, outcome) in targets.iter().zip(outcomes) {
        match outcome {
            faramir::jobs::Outcome::Done(r) => {
                if not_read(r.events.len(), &r.diagnostics) {
                    let whys = r
                        .diagnostics
                        .iter()
                        .filter(|d| d.severity() == faramir::errors::Severity::Error || matches!(d, faramir::errors::FaramirError::EvidenceNothingRecognised(_)))
                        .map(|d| d.to_string())
                        .collect();
                    left_out.push((target.label(), whys));
                }
                all_events.extend(r.events);
                diag::absorb(r.diagnostics);
                carved_any_file |= r.carved_file;
            }
            faramir::jobs::Outcome::Panicked(msg, diagnostics) => {
                diag::absorb(diagnostics);
                let e = faramir::errors::FaramirError::WorkerPanicked(format!("{}: {msg}", target.label()));
                left_out.push((target.label(), vec![e.to_string()]));
                diag::record(e);
                panicked += 1;
            }
        }
    }
    if args.carve && images.is_empty() && !carved_any_file {
        diag::record(faramir::errors::FaramirError::CarveNoTarget(
            "carving reads disk images (-f image.E01/.vmdk/.vhdx/.qcow2/.raw) or plain files given with -f; directories and triage archives are not carved".into(),
        ));
    }

    // By time, and rows of the same instant always in the same order (the order
    // the evidence was walked in depends on the file system it sits on).
    sort_events(&mut all_events);

    // The hunt reads every row: one it cannot take must not cost the timeline.
    let (verdicts, hunt_report) = hunt_rows(&all_events, &hunt_settings);
    if !args.silent && hunt_settings.enabled {
        println!(
            "🎯 Hunt: {} significant ({} by a high rule), {} candidate ({} by a medium rule), {} habitual, {} not evaluated ({} host(s), {} row(s) tested, alpha {}{})",
            hunt_report.significant,
            hunt_report.rule_high,
            hunt_report.candidate,
            hunt_report.rule_medium,
            hunt_report.habitual,
            hunt_report.not_evaluated,
            hunt_report.hosts,
            hunt_report.tested,
            hunt_settings.alpha,
            hunt_settings.baseline.map(|b| format!(", baseline {}", b.format("%Y-%m-%d %H:%M:%S"))).unwrap_or_default()
        );
    }

    // what was copied of this machine holds its registry: it is not kept
    if args.live {
        faramir::live::remove_staged();
    }
    let summary = diag::summary();
    if !args.silent {
        println!("📊 Total persistence events collected: {}", all_events.len());
        println!(
            "🩺 Diagnostics: {} error(s), {} warning(s), {} info(s)",
            summary.errors, summary.warnings, summary.infos
        );
    }

    // hunting off: the three columns stay empty rather than reading as "nothing found, score 0"
    let verdicts: &[faramir::hunt::Verdict] = if hunt_settings.enabled { &verdicts } else { &[] };
    // the file about to be replaced, when it is a timeline an analyst marked: its verdicts and
    // notes go onto the new one, as a case does with its own (--carry-marks need not name it)
    let mut carry = args.carry_marks.clone();
    let same = |a: &Path, b: &Path| faramir::case::absolute(&a.to_string_lossy()).eq_ignore_ascii_case(&faramir::case::absolute(&b.to_string_lossy()));
    let own = if out_file.is_file() && !carry.iter().any(|p| same(p, &out_file)) { faramir::hunt::Marks::load(std::slice::from_ref(&out_file)).0.len() } else { 0 };
    if own > 0 {
        carry.push(out_file.clone());
    }
    let (mut marks, marks_errors) = faramir::hunt::Marks::load(&carry);
    for e in marks_errors {
        diag::record(e);
    }
    let left_before = marks_left_before(faramir::case::Kept::Timeline(&out_file));
    marks.add_left(&left_before);
    if !args.silent && own > 0 {
        println!("📝 {} is replaced: the verdicts and notes it has ({own} row(s)) are carried onto the same rows of the new timeline", out_file.display());
    }
    if !args.silent && !carry.is_empty() {
        println!("📝 Marks carried from {} file(s): {} row(s) with a verdict or notes", marks.files, marks.len());
    }
    // (found out before the timeline is replaced: the marks of rows that are gone are in it)
    let left = faramir::hunt::Marks::left_behind(&left_before, &carry, all_events.iter().map(csv_out::base_fields), &faramir::case::now());
    if let Err(e) = csv_out::export_timeline(&all_events, verdicts, &marks, &out_file, args.silent) {
        refuse(faramir::errors::FaramirError::OutCsvWriteError(format!("{}: {e}", out_file.display())));
    }
    marks_left_said(faramir::case::Kept::Timeline(&out_file), &left, args.silent);
    marks_left_kept(faramir::case::Kept::Timeline(&out_file), &left_before, &left);
    // what was read and what was not, piece by piece
    if !args.silent && (!left_out.is_empty() || targets.len() > 1) {
        println!("🧾 {} piece(s) read, {} left out or failed", targets.len() - left_out.len(), left_out.len());
    }
    for (label, whys) in &left_out {
        eprintln!("  ✖ {label}");
        for w in whys {
            eprintln!("      {w}");
        }
    }
    if panicked > 0 {
        eprintln!("{panicked} target(s) could not be analysed (ERR_CLI_WORKER_PANIC above); their rows are missing from {}", out_file.display());
        std::process::exit(2);
    }
    // nothing of what was given was read: the timeline is there, with its header alone,
    // and the run says it failed (1: understood, and not done)
    if nothing_found || (!targets.is_empty() && left_out.len() == targets.len()) {
        eprintln!("nothing of what was given could be read: {} has no rows", out_file.display());
        std::process::exit(1);
    }
    Ok(())
}
