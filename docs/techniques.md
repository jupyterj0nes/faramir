[← faramir](../README.md)

# Detected techniques

## Windows

| Area | Action | What is read | MITRE |
|---|---|---|---|
| **Autostart keys** | `get-run` `get-run-once` `get-run-ex` `get-run-once-ex` | HKLM + Wow6432Node + every HKCU / DEFAULT profile | T1547.001 |
| | `get-startup-programs` | Files in Startup folders | T1547.001 |
| | `get-active-setup` | Active Setup `StubPath` (HKLM, Wow6432Node, HKCU) | T1547.014 |
| | `get-screensaver` | `SCRNSAVE.EXE` per user | T1546.002 |
| | `get-explorer-load` | `Windows\Load` and `Windows\Run` | T1547 |
| | `get-cmd-autorun` | Command Processor `AutoRun` | T1546 |
| | `get-terminal-profile-start-on-user-login` | Windows Terminal `startOnUserLogin` | T1547 |
| | `get-power-shell-profiles` | Every `*profile.ps1` | T1546.013 |
| **Logon** | `get-winlogon-userinit` `get-winlogon-shell` `get-winlogon-mp-notify` | Winlogon in HKLM and HKCU | T1547.004 |
| | `get-user-init-mpr-script` | `UserInitMprLogonScript` | T1037.001 |
| | `get-lsa-packages` | Authentication / Security / Notification packages, OSConfig; defaults filtered | T1547.002, T1556.002 |
| **Services & tasks** | `get-windows-services` | `ImagePath` of every service in the active ControlSet | T1543.003 |
| | `get-service-dlls` | `ServiceDll` on the service and its `Parameters` | T1543.003 |
| | `get-scheduled-tasks` | TaskCache registry + task XML on disk | T1053.005 |
| | `get-bits-jobs` | The BITS queue (`qmgr.db`, or `qmgr0.dat` and `qmgr1.dat`, and the transaction logs beside them): the program a job runs when it ends, with its owner and its files; a job that only fetches, with where from and where to; jobs no longer in the queue and still in a page | T1197 |
| | `get-wmi-subscriptions` | WMI repository (`OBJECTS.DATA`): what a `CommandLineEventConsumer` or an `ActiveScriptEventConsumer` runs and the query that starts it; consumers nothing binds; subscriptions deleted and still in an old page | T1546.003 |
| | `get-boot-execute` | `BootExecute`, `SetupExecute` (defaults filtered) | T1542.003 |
| **DLL hijacks** | `get-app-init-dlls` | `AppInit_DLLs` honouring `LoadAppInit_DLLs`, Wow6432Node | T1546.010 |
| | `get-app-cert-dlls` | `AppCertDlls` | T1546.009 |
| | `get-app-paths` | App Paths default values (HKLM, Wow6432Node, HKCU) | T1546 |
| | `get-gp-extension-dlls` | Group Policy extension `DllName` | T1547 |
| | `get-chm-helper-dll` | HtmlHelp Author `Location` | T1546 |
| | `get-hh-ctrl-hijacking` | hhctrl.ocx CLSID in SOFTWARE, Wow6432Node, NTUSER, UsrClass | T1546.015 |
| | `get-com-hijacking` | `InprocServer32` / `LocalServer32` under HKCU Classes and UsrClass | T1546.015 |
| | `get-nldp-dll-override-path` | NLDP stemmer / word-breaker override | T1546 |
| | `get-print-monitors` | Print monitor DLLs (standard ones filtered) | T1547.010 |
| | `get-time-providers` | W32Time providers (standard ones filtered) | T1547.003 |
| | `get-netsh-helper-dlls` | Netsh helpers, Wow6432Node | T1546.007 |
| **Debugger hooks** | `get-image-file-execution-options` | IFEO `Debugger`, Wow6432Node | T1546.012 |
| | `get-aedebug` | AeDebug `Debugger` / `ReflectDebugger` | T1546 |
| | `get-wer-fault-hangs` | WER Hangs debugger (HKLM and HKCU) | T1546 |
| | `get-silent-process-exit` | `MonitorProcess` | T1546.012 |
| **Policy and shell** | `get-policies-run` | `Policies\Explorer\Run` (HKLM, Wow6432Node, HKCU) | T1547.001 |
| | `get-startup-folder-redirect` | `Shell Folders` / `User Shell Folders` pointing the Startup folder somewhere else | T1547.001 |
| | `get-shell-service-object-delay-load` | `ShellServiceObjectDelayLoad` CLSIDs, resolved to their DLL | T1547 |
| | `get-shell-extensions` | Browser Helper Objects, ShellExecuteHooks, icon overlays, `shellex` context-menu / property-sheet / copy-hook / drag-drop / column handlers, CLSIDs resolved | T1546.015 |
| | `get-com-treat-as` | `CLSID\…\TreatAs` redirects | T1546.015 |
| | `get-file-associations` | `exefile`, `batfile`, `txtfile`, `regfile`, `mscfile`, `ms-settings`, `Folder`… `shell\open\command` that is not the Windows default | T1546.001 |
| | `get-gpo-scripts` | Group Policy startup / shutdown / logon / logoff scripts in the registry and in `scripts.ini` / `psscripts.ini` | T1037.001 |
| | `get-office-addins` | Office add-ins with `LoadBehavior`, Outlook add-ins, Excel `OPEN` XLL/XLA entries; ProgID resolved to its DLL | T1137.006 |
| | `get-browser-extensions` | Force-installed and external extensions from the registry (Chrome, Edge, Brave, Chromium, Firefox), and every extension in Chromium `Preferences` / `Secure Preferences` / manifests and Firefox `extensions.json`, with origin (store, policy, unpacked, sideloaded), install time and risky permissions | T1176 |
| **Logon and credentials** | `get-security-providers` | `SecurityProviders` SSP DLLs beyond the defaults | T1547.005 |
| | `get-winlogon-notify` | `Winlogon\Notify` packages | T1547.004 |
| | `get-network-providers` | `NetworkProvider\Order` and each provider's DLL (credential interception) | T1556.008 |
| | `get-credential-providers` | Credential providers, filters and PLAP providers whose DLL is not a Microsoft one | T1556 |
| | `get-terminal-server-programs` | RDP `InitialProgram`, `StartupPrograms` | T1547 |
| | `get-cor-profiler` | `COR_PROFILER` / `CORECLR_PROFILER` and `APPDOMAIN_MANAGER_ASM` / `APPDOMAIN_MANAGER_TYPE` in the user and machine environment | T1574.012, T1574.014 |
| | `get-service-failure-command` | `FailureCommand` of every service | T1543.003 |
| | `get-safe-boot-alternate-shell` | SafeBoot `AlternateShell` | T1547 |
| **Compatibility and telemetry** | `get-application-shims` | Shim databases installed on the system (`AppCompatFlags\InstalledSDB`) and the programs each is applied to (`AppCompatFlags\Custom`), Wow6432Node | T1546.011 |
| | `get-telemetry-controller` | The command each entry of `AppCompatFlags\TelemetryController` makes the Compatibility Appraiser run, as SYSTEM | T1053.005 |
| | `get-accessibility-tools` | What each accessibility tool of the logon screen starts (`Accessibility\ATs\*\StartExe`) | T1546.008 |
| **Logon and the system's own DLLs** | `get-winlogon-extras` | Winlogon `Taskman`, `VMApplet`, `AppSetup`, `GinaDLL`, `System`, `UIHost` in HKLM and HKCU (the stock `VMApplet` and `UIHost` filtered) | T1547.004 |
| | `get-server-plugin-dlls` | DLLs loaded as plugins by a domain controller, a DNS server or lsass: NTDS `DirectoryServiceExtPt` and `LsaDbExtPt`, DNS `ServerLevelPluginDll`, `LsaExtensionConfig\LsaSrv\Extensions` (stock ones filtered) | T1547.008, T1574 |
| | `get-autodial-dll` | `WinSock2\Parameters\AutodialDLL` when it is not the system's `rasadhlp.dll` | T1574 |
| | `get-print-processors` | Print processor DLLs of every print environment, other than `winprint.dll` | T1547.012 |
| | `get-boot-verification-program` | `BootVerificationProgram\ImagePath`, and `ServiceControlManagerExtension` when it is not the system's `scext.dll` | T1547 |
| | `get-amsi-providers` | AMSI providers other than Windows Defender, each resolved to its DLL | T1546 |
| | `get-dot-net-debugger` | `.NETFramework\DbgManagedDebugger`, Wow6432Node | T1546 |
| **Office** | `get-office-test` | The DLL of `Office test\Special\Perf`, loaded by every Office program (HKCU and HKLM) | T1137.002 |
| | `get-outlook-persistence` | Outlook home pages (`WebView\<folder>\URL`, `Today\UserDefinedUrl`) and `LoadMacroProviderOnBoot` | T1137.004, T1137 |
| **Libraries Windows loads for others** | `get-winsock-providers` | Winsock providers that are not Windows' own: transport providers (`Protocol_Catalog9`, the path at the start of each `PackedCatalogItem`) and namespace providers (`NameSpace_Catalog5`, `LibraryPath`), 32 and 64 bit | T1546 |
| | `get-codec-drivers` | Codecs and media drivers of `Drivers32` a stock Windows does not have, or has in another folder; Wow6432Node | T1546 |
| | `get-font-drivers` | `Font Drivers` other than the Adobe Type Manager driver | T1547 |
| | `get-performance-counter-dlls` | `Services\<name>\Performance\Library` outside the Windows folder, with its `Open` function | T1546 |
| | `get-msdtc-libraries` | The Oracle libraries MSDTC loads (`MSDTC\MTxOCI`), when a name is not the one Windows puts or a folder is given | T1574.001 |
| | `get-disk-cleanup-handlers` | Disk Cleanup handlers (`Explorer\VolumeCaches`) whose DLL is outside the Windows folder, and their `PreCleanupString` and `CleanupString` commands; Wow6432Node | T1546 |
| **Server software** | `get-iis-modules` | The modules IIS loads into every worker process, from `inetsrv\config\applicationHost.config`: native (`globalModules`, a DLL) and managed (`modules`, a .NET class); and the managed modules a site adds in its `web.config` (under `inetpub`, up to four folders deep). A module of the server is dated by the copies IIS keeps of its configuration (`inetpub\history\CFGHISTORY_<n>`): the time of the first copy that has it; none when it is already in the oldest copy or there is no history. A module of a `web.config` is dated by that file. When the evidence has the history and no `inetsrv\config\applicationHost.config` (many triage collections bring only `inetpub`), the newest copy of the history is read as the configuration; the same holds for the handlers and the machine key. Three more things are read on a server with IIS, for modules, handlers and the machine key alike. **What was removed**: an entry the history has and the configuration no longer does is a `deleted` row, dated by the first copy that has it, with `recovered_from` `iis_history:CFGHISTORY_<n>` (the last copy that has it) and a place that starts with by when it was gone (`removed by 2026-12-12 23:50:00: handlers\img [path *.png, verb *]`). **Sites outside `inetpub`**: the `physicalPath` of each site in the configuration says where it is served from (`D:\sites\shop`), and its `web.config` is read there, three folders deep; a folder on another drive is looked for beside the volume, in a folder named by its letter, and in a disk image on the same volume; a triage package only gives what it collected. **The .NET Framework**: `machine.config` and the global `web.config` in `Windows\Microsoft.NET\Framework[64]\v<version>\Config`, which every application of ASP.NET starts from, dated by the file. A file that is not XML is `ERR_WIN_IIS_CONFIG_PARSE` (3056) | T1505.004 |
| | `get-iis-handlers` | The handlers of IIS that bring code of their own, from `applicationHost.config` and the `web.config` of each site (sections `handlers` and, for the classic pipeline, `httpHandlers`): a managed handler (`type`, a .NET class) or the program or library of a CGI, FastCGI or ISAPI one (`scriptProcessor`). The command of the row starts with the requests it answers: `*.png -> System.Web.UI.PageHandlerFactory`. A line that only gives a path to a native module is not a row. Dated as the modules are | T1505.004, T1505.003 |
| | `get-iis-machine-key` | The keys of ASP.NET written in the configuration (`machineKey` with a `validationKey` or a `decryptionKey` that is not `AutoGenerate`), in a `web.config` or in `applicationHost.config`. The row says which key is in the file and how long it is, never the key. It runs nothing: whoever knows the keys signs a ViewState the server accepts | T1606 |
| **Removed** | `get-deleted-persistence` | Keys and values recovered from freed hive cells, placed back on their path and matched against the locations above | |
| | `get-deleted-persistence` | What the transaction logs still carry and the hive no longer has: the earlier data of a value of a persistence location, values and keys that are gone and whose cells were used again | |
| | *(automatic on images)* | Scheduled tasks, Startup entries and Group Policy scripts deleted from an NTFS volume: read from the `$MFT` record when its content is still there, named from the slack of the folder's index, and dated from the change journal (created, deleted, renamed away); from the log of the file system (`$LogFile`) when the journal does not have them | |
| | *(automatic on images)* | Items present in a Volume Shadow Copy but gone from the live volume | |
| | *(`--carve`)* | Every technique above, run on hives carved from the raw bytes of the image and absent from the live registry | |
| | *(event logs)* | Services installed (events 7045, 4697) and tasks created, updated or deleted (4698, 4702, 4699; 106, 140, 141) that the system no longer has, and WMI consumers bound to a filter (5861; Sysmon 19, 20, 21), read from the logs of the evidence | T1543.003, T1053.005, T1546.003 |
| | *(`--carve`)* | Services installed (events 7045, 4697), tasks created, updated or deleted (4698, 4702, 4699; 106, 140, 141) and WMI consumers bound to a filter (5861; Sysmon 19, 20, 21), read from event log chunks that are in no log any more | T1543.003, T1053.005, T1546.003 |
| | *(automatic on ext4 images)* | Linux files deleted or rewritten under the persistence surface, recovered through the jbd2 journal and run through the Linux techniques | |

## Linux

`get-linux-persistence` runs on a disk image with ext4 volumes, a mounted root, a UAC package or any folder with the usual `etc/`, `var/`, `home/` layout.

| Area | Artifacts |
|---|---|
| Scheduled | `/etc/crontab`, `cron.d`, user spools, `cron.{hourly,daily,weekly,monthly}`, anacron |
| systemd | services, timers, sockets, paths, generators |
| Shell and session | `/etc/profile`, `profile.d`, `bashrc` / `zshrc` / `.profile`, `rc.local`, XDG autostart |
| Credentials and access | `authorized_keys`, `AuthorizedKeysCommand`, `ForceCommand`, sudoers `NOPASSWD` and `Defaults` overrides, PAM `pam_exec` backdoors, `pam_permit` placed first in a stack or with a stack-ending control (Debian's stock closers are not reported), custom module paths |
| Kernel and libraries | `ld.so.preload`, `modules-load.d`, `modprobe.d` `install` commands, udev `RUN` actions |
| Package manager | APT hooks |
| `at` | Jobs in the spool of `at` (`/var/spool/at`, `/var/spool/cron/atjobs`), each with what it runs, for whom and when |
| Boot, login and network scripts | SysV init scripts (`/etc/init.d`, `/etc/rc.d/init.d`), `update-motd.d`, NetworkManager dispatcher, ifupdown and dhclient hooks, `/etc/ssh/sshrc` and `~/.ssh/rc`, X session scripts (`Xsession.d`, `.xprofile`, `.xsession`, `.xinitrc`). A short script is quoted in its row |
| Accounts | Accounts of `/etc/passwd` with UID 0 that are not root |
| Linker and kernel helpers | Folders added to the dynamic linker (`ld.so.conf`, `ld.so.conf.d`) that are not the system's; `kernel.core_pattern` piped to a program, `kernel.modprobe` and `kernel.hotplug` set in a sysctl file |
| logrotate | Each script (`postrotate`, `prerotate`, `firstaction`, `lastaction`, `preremove`) of `/etc/logrotate.conf` and `/etc/logrotate.d` |
| polkit | Rules that answer yes: a `.rules` file that returns `polkit.Result.YES`, a `.pkla` section with a `Result…=yes` |
| Package manager plugins | The Python plugins of dnf (`dnf-plugins`) and yum (`yum-plugins`) |
| git | Hooks of a repository that are not git's samples; the keys of `.gitconfig`, `/etc/gitconfig` and `.git/config` that make git run a program (`core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, an alias that starts with `!`, filters, a credential helper that is a command) |
| Python | The lines of a `.pth` file of `site-packages` or `dist-packages` that start with `import` (Python runs them in every interpreter); the ones setuptools and namespace packages leave are not said |
| Boot loader | `init=` and `rdinit=` on the kernel command lines of `/etc/default/grub` and `grub.cfg`, when they name something other than the system's init |
| initramfs | What `/boot/initrd.img-*` and `/boot/initramfs-*.img` hold, unpacked in memory (cpio, alone or packed with gzip, zstd, xz, lzma or LZ4): each script it runs on its own (the hooks of initramfs-tools and of dracut), a library its `ld.so.preload` forces into every program, and a file given more than once with different contents (an archive added at the end replaces a file without the initramfs being built again) |
| Live state | processes running a deleted binary, execution from `/tmp` |
| Browsers | Chromium and Firefox extensions per profile (origin, install time, risky permissions), policy force-installs |
