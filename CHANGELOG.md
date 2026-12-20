# Changelog

## Not released yet

- Hive repair: **the work on one damaged hive is bounded** (a hive written so that many keys share one long list of unreadable values could keep a run busy for days); a list of subkeys that two keys name keeps its keys under the first (it was emptied for both); the flag that silences the reader's panics while probing is put back however the repair ends. The module has its first tests.
### Fixed

- **A folder given with `-f` is read as a folder.** `-f` is for files and `-d` for folders, and a folder given with `-f` was opened as one file: with `--carve` the run ended on `ERR_ING_CARVE_OPEN` (2019), "Access is denied", with no row and no word about `-d`. Which option carries a path no longer changes what the path is: a folder given with `-f` is read as `-d` reads it, and a file given with `-d` as `-f` reads it. In a case, the evidence is kept as what it is.

## 1.0.4 (2026-12-14)

### Fixed

- **The Windows binary starts on a Windows without the Visual C++ redistributable.** `faramir.exe` imported `VCRUNTIME140.dll` and the `api-ms-win-crt-*` libraries, and on a machine that never had the redistributable installed (a freshly built server, a domain controller) it did not start at all: exit code `0xC0000135`, no message on a console. The C runtime is now linked into the binary (`.cargo/config.toml`, `+crt-static` for the MSVC target only); it imports only libraries Windows itself ships. Linux and macOS builds are unchanged.

## 1.0.3 (2026-12-14)

### Removing an entry from this machine

- **`--live-remove` takes out a module, a handler and the keys of ASP.NET of IIS.** From the configuration of the server (`applicationHost.config`) or the `web.config` of a site, under `inetpub` or not. The file is read again and the entry removed only if it still runs what the row said; the file is copied whole to the backup folder; the entry is taken out with `appcmd`, the tool of IIS, by the path IIS gives the folder (worked out from its sites, applications and virtual directories). A native module leaves every list of modules that names it first. Clearing the keys of ASP.NET says what it does to sessions and to a farm. Refused: an entry only the history of IIS has, the configuration of the .NET Framework, keys written for the whole server, a `web.config` no site is served from. In the window, **Remove from this computer…** on those rows. See [usage](docs/usage.md#removing-an-entry-from-this-machine).

### A hive that was cut short

- **A hive whose root key points past its end is read.** The reader stopped on the root itself (its list of values was in the part that is gone) and the hive was left out whole (`ERR_WIN_HIVE_PARSE_PANIC`, 3024). What the root points to and is not there is now left out, as for any other key, and the keys below it are read (`ERR_WIN_HIVE_CELLS_LEFT_OUT`, 3052, says what was left out and that no transaction log was applied to that hive).

### Deleted persistence

- **A deleted value says which key it was in and when it was removed.** A value deleted from the registry comes back from its free cell with its name and what it ran, and until now as a value of no known key, with no date. When the list of values of a key still points to that cell (it does when the value was the last one added to the key, which is what an entry planted and later removed is), the row now names the key, is a row of that key's technique (`registry_run_key`, not `deleted_registry_persistence`), and is dated by the last write of the key, which is the removal: `deleted value Microsoft\Windows\CurrentVersion\Run\Updater, removed by 2026-12-14 08:24:56.316 (the last write of its key)`. With the row the transaction logs give (the value as it was written, with its date), an entry that was set and removed is two rows: when it was set and when it was removed. Measured on a Windows Server: a Run value set at 08:21:39.981 and removed at 08:24:56.390 comes back as 08:21:39.905 and 08:24:56.316. When the lists of two keys point to the same cell (a cell is used again), the row names both and is `low`; a key that has a value of that name today is not named. See [how it works](docs/how-it-works.md).

### Fixed

- **A hive that was cut short is read almost whole.** A registry hive carved out of a disk (`--carve`, `--carve-unallocated`), or one a collection truncated, has keys that point past its end. Two things went wrong on such a hive: the repair that leaves out what cannot be read did not see those cells as unreadable, so the techniques still stopped on them (`ERR_WIN_TECH_PANIC`, 3043, one for each technique and hive); and where the reader gave an error on the way to a key, and did not stop, the repair was not tried at all and the key was said not to be there (`ERR_WIN_KEY_NOT_FOUND`). Both are repaired now: what is past the end is left out and the keys below it are put back under their parent. Measured on a real SYSTEM hive cut at half its size: 8 rows before, 727 now, of the 777 the whole hive gives; on a real SOFTWARE cut at 95 %: 0 rows before, 343 now, of 346. A hive that is whole reads as it did.

## 1.0.2 (2026-12-13)

### The window

- **What is under a folder is said before anything is read.** Evidence dropped on the window or chosen with the buttons is looked into at once: every disk image, triage package and folder of a host under it is listed with its kind before Analyse is pressed, in the options of a new case, in the middle of the window and on the card of the evidence. The buttons count the pieces found (`Analyse 6 new`). Before, the list came only when the run had started.

### On how many hosts an entry is

- **`--filter hosts=N`** (`hosts=1`, `hosts=2-5`, `hosts=3+`), and **Filter, On how many hosts** in the window: only the entries that many hosts of the case have. The same entry is the same technique running the same thing, as the hunt compares hosts. The detail of a row says it (`this entry is on 1 of the 12 hosts of the case`). It is counted when the timeline is read: the file keeps its 19 columns.

### IIS

- **A triage without `inetsrv\config` is read from the history.** Triage collections often bring `inetpub` and leave `Windows\System32\inetsrv\config` behind. With copies of the history (`inetpub\history\CFGHISTORY_<n>`) and no `applicationHost.config`, faramir now reads the newest copy as the configuration, for modules, handlers and the machine key, and dates each entry by the copies before it. It is the configuration as it was at its last change. Before, such a triage gave no IIS row at all. Found on two real triage packages of IIS servers.
- **The web enrolment of the certificate services is stock.** Its application (`CertSrv`) gives `*.crl` and `*.p7b` to classic ASP as the role is installed; `H1033` flagged both. They are habitual there, and only there. The title of `H1033` now names classic ASP too.

- **What was removed from the configuration is a row.** An entry (module, handler, machine key) that the history of IIS has and the configuration no longer does is read as `deleted`, dated by the first copy that has it, with by when it was gone at the start of its place and `recovered_from` `iis_history:CFGHISTORY_<n>`. A handler added, used and taken out again was in no row before.
- **Sites outside `inetpub`.** The configuration says which folder each site is served from; its `web.config` is read there (`D:\sites\shop`), in a folder, a mounted volume or a disk image.
- **`machine.config` and the global `web.config` of the .NET Framework** are read on a machine that has IIS: a handler or a machine key written there holds for every site.
- **The modules of the classic pipeline.** A managed module declared in `system.web\httpModules` (what an application pool in classic mode runs) is read as one of `modules` is, with the same rules.
- **A guide for a case of IIS servers**, `docs/iis.md`: what to collect, how each entry gets its date, the baseline, the rules and how to read the rows as a timeline.

## 1.0.1 (2026-12-13)

### IIS: handlers and the machine key

- **A new technique, `get-iis-handlers`** (`windows:persistence:iis_handler`, T1505.004): the handlers of IIS that bring code of their own, read from `applicationHost.config` and from the `web.config` of each site, in the sections `handlers` and `httpHandlers`. A managed handler gives its .NET type; a CGI, FastCGI or ISAPI one its program or library (`scriptProcessor`). The command of the row starts with the requests it answers (`*.png -> System.Web.UI.PageHandlerFactory`), so the timeline shows what tells a planted handler from the stock one. A handler runs only for the requests its path matches, where a module runs for all of them. Dated as the modules are: by the history IIS keeps for the server, by the file for a site.
- **A new technique, `get-iis-machine-key`** (`windows:persistence:iis_machine_key`, T1606): a `machineKey` that writes a `validationKey` or a `decryptionKey` down. The row says which key is in the file and how long it is; the key is never copied to the timeline. It runs nothing by itself: whoever knows the keys can sign a ViewState the server accepts, after the server is patched too. A key that was read and not changed leaves nothing to find.
- **Four rules.** `H1030`, medium: a handler that is not of IIS or the .NET Framework. `H1031`, high: a static file type (`*.png`, `*.css`, `*.txt`...) given to the page engine of ASP.NET or of classic ASP, which makes any uploaded file run as a page. `H1033`, medium: the page engine given to any other file type that is not a page's (`*.html`, `*.bak`, every request). `H1032`, low: a key of ASP.NET written in the configuration. The handlers IIS and ASP.NET register on their own requests (`System.*` and `Microsoft.*` types, `aspnet_isapi.dll` and `asp.dll` in their folders) are habitual; measured on a server with IIS, ASP.NET and classic ASP: 62 handlers, none flagged.
- `--explain "IIS handler"` and `--explain "IIS machine key"` teach both. Neither is removed by `--live-remove` yet. 76 Windows techniques.

## 1.0.0 (2026-12-11)

### Removal

- **Scheduled tasks, services and registry entries are removed only after they are compared with the system.** Every kind is read again before anything is planned, and removed only if it still runs what the row said: a registry value by its data, a key by the values it has and those under it, an entry that names a class by the library the class loads now, a service by its `ImagePath`, a task by the actions of the XML `schtasks /query /xml` gives. An entry that is gone or runs something else is refused, and the refusal says what is there now. The plan shows what the entry runs now.
- **A service of Windows is refused by what the registry says, not by the row.** A driver by its `Type`, a service that starts with the boot by its `Start`, and a service hosted by `svchost.exe` or whose `ImagePath` or `ServiceDll` is under `System32` or `SysWOW64` are refused. Before, only the text of the row was looked at (`.sys`, `\drivers\`).
- **The display name after a service's name never reaches another service.** A row names a service as `Name (Display name)`. The name is the key's exact name; the note is taken off only when no service has the whole text for a name and the service of the shorter name has that very display name.
- **A registry row is followed only below the keys its technique is read from.** Each technique has the list of keys it reads and the shape of its rows below them; a row that points anywhere else, or to one of those keys itself, is refused. No step deletes under `Winlogon`, `Session Manager` or `Control\Lsa`, a whole `Services\<name>` key, a whole `Run` key, or a key next to the root of a hive, whatever the row says. Group Policy extensions, which are under `Winlogon`, are no longer removed.
- **Only the value goes when the value is the entry.** Active Setup loses its `StubPath` and a Silent Process Exit monitor its `MonitorProcess`, not the whole key. The unnamed value of a key is deleted with `reg delete /ve`. A user's `UserInitMprLogonScript` is found in their `Environment` key.
- **A task is always copied before it is deleted.** Its copy is the XML `schtasks /query /tn <name> /xml` gives, written to `task.xml`; a task Windows gives no XML of is refused. Before, a task whose file under `System32\Tasks` could not be seen was deleted with no copy. A task under `\Microsoft\Windows\` is planned with a warning.
- **No step that deletes is done without its copy before it.** The plan is checked when it is made and again before it is carried out.
- **The copies of one removal are never written over by another.** The backup folder is made for one removal alone (two in the same second get different folders), and `what-was-removed.txt` now records each step as it is done, or the one that failed.
- The plan says that importing a `.reg` writes the whole key back as it was when it was copied.

### Evidence: what was found is said, and what was left out

- **What was found under a folder is said before anything is read**: how many disk images, packages, folders and files, and what was left out with why. `--verbose` names each piece; `--progress-json` gives it as an `inventory` line for each piece of evidence, and the window shows it on the card of the piece while it is read, with what was left out on hover.
- **Nothing recognised is an error, not an empty timeline.** A folder, a package or a file with no disk image, no registry hive and no Windows or Linux tree in it is `ERR_ING_NOTHING_RECOGNISED`: in a case the piece is kept as failed, and a run without a case in which nothing could be read ends with exit code 1. A folder that is evidence and holds no persistence is still a success with 0 rows.
- **A run without a case ends by saying what it read**: `N piece(s) read, M left out or failed`, and under it each piece that was not read with the code of its own error.
- `-d E:\` on the root of a mounted volume says that its shadow copies are read by giving the volume as a device (`-f \\.\E:`).

### The hunt rules, read again against ordinary command lines

- **A command is read for what it runs, not for what it is given.** After `cmd /c`, a command of cmd itself (`del`, `echo`, `copy`, `move`, `type`, `set`, `net`, `findstr`...) is not taken for the program: the next command after `&` or `|` is read. A switch (`/NC`, `-e`) is no longer taken for a tool's name, so `robocopy ... /NC` is not netcat.
- **Programs that start what they are given are followed to it.** `forfiles /c`, `pcalua -a`, `odbcconf /a {REGSVR ...}`, `cmstp /s`, `msxsl`, `installutil`, `regasm`, `regsvcs`, `msbuild` and `ftp -s:` give the file they are handed as the image, so its folder speaks (`H3001`) where before the row was only a candidate.
- **A pipe into an interpreter is a download only when something is downloaded.** `H3004` asks for `curl`, `wget`, an address or `/dev/tcp` beside the pipe: `... | sha256sum` and `... | python3 report.py` of a local file no longer raise it. `-O -` and `-o -` are output to the screen, not a file kept.
- **A network path is one at the start of a word.** `H1001` asks for `\\host\share` where a word starts or after a switch, and not for `\\?\` or `\\.\`.
- **Short names are read as the folder they are.** `C:\PROGRA~1\...` is Program Files before the folder is judged.
- **Fewer names taken for tools.** `level`, `tor`, `beacon`, `empire`, `bore`, `venom` and `certify` count as the program run, or as a word with a path or `.exe`, not as any word of the line. `\x3` alone no longer counts as hidden text; a hex escape counts on Linux, and elsewhere after `printf`, `echo -e` or `$'`. `name.log.dll` is not a double extension.
- **Two rules for IIS modules**, both medium: `H1028`, a native module with a name IIS does not install, in a system folder or with no path; `H1029`, a managed module whose type is not of the .NET Framework. A native module outside the system folders is still `H1008`, high.
- **The installer OneDrive deletes after it updates itself** (`cmd /q /c del /q "...\OneDrive\Update\OneDriveSetup.exe"` in RunOnce) is known as what it is, exactly that line and nothing appended to it.
- The corpus of the tests: 183 of 184 attacks flagged as before, 131 of them `significant` (127 before); ordinary entries said to be `significant` go from 12 to 11 of 130.

### The command line, stricter

- **An option that does nothing where it is put is refused, not ignored.** The window's options ask for `--ui`; `--why`, `--rules` and `--explain` do not take evidence or the options of a run; `--carve-unallocated` and `--no-carve` do not go together.
- **What cannot be done is said before anything is read.** Every `-d`, `-f` or `--source-evidence` that is not there is named, and the place of the output is tried, before the evidence is opened. The work on a case checks the filter, the view, the verdict, the rows and the file to export to before it writes anything.
- **Exit codes mean one thing each:** 2 for what cannot be done as asked (an option, a file that is not there), 1 for what was understood and failed. `docs/usage.md` has the table. A bad `--baseline` or `--alpha` is now 2.
- **Marks are never lost in silence.** A timeline that is written over has its marks carried to the new one; the ones whose row is no longer there are counted, said in a `[WARN]` line, and the timeline replaced is kept as `<timeline>.bak`.
- **Only `--carve` is remembered by a case.** `--carve-unallocated` reads the evidence again for that run alone.
- `--why` and `--live-remove` read the timeline the way `--rows` numbers it. A file that only says `{}` is not taken for a case. `--export` with no rows says so. Every option of `--help` is in `docs/usage.md`, and a test keeps it so.

### The window

- **Hunt, as a button.** Top right in an open case: it hunts the rows of the whole case again with the options and rules the case has, and writes the timeline. Nothing is read again. It is `faramir --case CASE --hunt`.
- **What was found under what you gave is listed first.** A folder with several things in it (disk images, triage packages, folders of a host) is shown as a list when the run starts, each piece on its line with its kind, before the techniques light up. The reading goes on meanwhile: the list delays nothing.
- **The picture of the hunt stays at least four and a half seconds.** The hunt of a few thousand rows takes about a second, and what it found used to appear out of nowhere. The run is not slower: it has ended, and the window shows what it found when the picture has had its time. With motion off nothing waits.
- **Cancel and Esc in the options undo what was typed**, also on a new case; "Read all the evidence again" runs with what was saved. Saving while a run is busy keeps the dialog open and says why.
- **A mark on a timeline that changed on disk** reads it again first, finds the row again and marks that one; if the row is gone, nothing is written and it says so.
- **A saved view that cannot be read does not take the others with it:** it is kept as it is and written back untouched.
- The name of the active view is cut to the room the chips leave, with the whole name on hover. The columns that sort carry a triangle and the ones that filter a diamond, lit when in use. `host=` and `technique=` in a filter take any case. Keys do nothing under an open dialog, and a click on a full-window picture does not reach what is under it. A live read that was stopped leaves no staged copy behind. Counts are said in full ("1 row", "3 rows").

### IIS modules, in the sites too

- **The modules a site adds in its `web.config`** are rows too: one per managed module of `modules`, in a `web.config` up to four folders under `inetpub`, dated by the file. They are copied out of an image and of the running machine, and accepted from a triage package.
- **A configuration of IIS that is not XML has its own code**, `ERR_WIN_IIS_CONFIG_PARSE` (3056), instead of the one of a task.

### IIS modules

- **A new technique, `get-iis-modules`** (`windows:persistence:iis_module`, T1505.004): the modules IIS loads into every worker process, read from `Windows\System32\inetsrv\config\applicationHost.config`. Native modules (`globalModules`, a DLL each) and managed ones (`modules`, a .NET class each). The file is taken out of disk images, triage packages and the machine read with `--live`.
- **Dated by the history IIS keeps.** The file has no date for each module; IIS keeps a copy of its configuration each time it changes (`inetpub\history\CFGHISTORY_<n>`). The date of a row is the time of the first copy that has the module. A module already in the oldest copy, or on a server with no history, has no date, and one that no copy has is dated by the file itself.
- **In the hunt:** the modules IIS installs (in `System32\inetsrv`, the ASP.NET engine in the .NET Framework folders, the `System.Web.*` types) are habitual; a native module anywhere else is flagged by `H1008` (a DLL slot pointing outside the system folders).

### A review before the release

- **Every part of the window explains itself under the pointer**: the columns and cells of the table, the charts and each of their marks, the map of hosts, the dialogs, the buttons.
- **A timeline is written whole or not at all.** It is written beside the old one and put in its place when complete: a run that is stopped, or a disk that fills, leaves the timeline that was there, with its verdicts and notes.
- **A case keeps `confidence` and `recovered_from`.** They were dropped from the rows of a case, so a timeline written with `--case` had them empty for what was recovered.
- **`--export` refuses the case and its own timeline** as the file to write.
- **A note typed on a row is kept** when another row is picked; the notes of the case being typed survive the end of a run.
- **Esc in a dialog closes the dialog only.** It also cleared the filter or the selection under "Why this score?" and the removal dialog.
- **This computer works on a case that carves.** The carving options were passed to `--live`, which refuses them.
- **A file of a Startup folder is said from the root of the evidence** in `commandline`, as in `source_file`, and not from the temporary folder of the run: the row is the same on every run, so its verdict follows it.
- Chronicle no longer stops on a mouse wheel over a timeline that spans less than two minutes. `--rows | head` ends quietly. `--why` prints the command without control characters. The last line a failed run said is no longer lost.

### The work on a case, from the command line

What the window does with a case that was read, the command line now does too, on the same case and timeline.

- **`--rows`**, with **`--filter PART`**, **`--search WORDS`**, **`--view NAME`** and **`--by-score`**: the rows as a table, each with its number, narrowed as the window narrows them.
- **`--mark ROWS --verdict … --note …`**: a verdict or a note on rows, by number, by span, or on every row the filter lets through (`shown`).
- **`--notes`**, **`--set-notes TEXT`**: the notes of the case.
- **`--views`**, **`--save-view NAME`**, **`--delete-view NAME`**: the views of the case; each is listed as the options that ask the same.
- **`--summary`**: the figures of Overview, Chronicle and Explorer: by what the hunt said, host, technique, state, user, score and day.
- **`--export CSV`**: the rows shown, as a timeline.
- **`--to-agentc00pr FOLDER`**: the timeline into a case of agentc00pr, and its window on it.
- New errors: `ERR_CASE_FILTER_INVALID` (8008), `ERR_CASE_MARK_INVALID` (8009), `ERR_CASE_VIEW_NOT_FOUND` (8010), `ERR_CASE_AGENTC00PR` (8011).
- A build without the window (`cargo build --release`, no `--features ui`) has all of it.

### The score of a row, laid out, and the rules in your hands

- **`--why ROW`** (with `--case`) and **why this score** in the window: each rule that fired with the points it added, the rules that count once because they read the same fact, what the statistical test gave, and how the score comes out of the two. Worked out from the hunt columns of the row: a timeline written earlier explains itself too.
- **`--rules`** lists the catalogue: id, level, points on Windows and on Linux, ATT&CK technique, title.
- **`--rule ID=off|low|medium|high|default`** (repeatable; `none` forgets them all) turns a rule off or gives it another level, for a run or kept with a case; in the window, **Edit the rules…** in the options of the case. The points of a rule stay measured.
- **A right click on a cell** of the timeline asks for a text in that column (contains, does not contain), filled with what the row has there; its first entry is **Why this score**.
- New errors: `ERR_HUNT_RULE_INVALID` (7015), `ERR_HUNT_ROW_NOT_FOUND` (7016).

### The hunt rules, read again on a workstation

- **Fewer false alarms.** `rsync -e ssh` is no longer a reverse shell (`H3005` reads netcat and telnet as words); the startup task of a packaged program is no longer an encoded payload, nor `consul agent -retry-join` (`H3006`); PowerShell with `-NoProfile` alone is neither hidden nor a bypass (`H1002`); Office's `OSPPSVC.EXE` is not a disguise of `sppsvc.exe` (`H1021`); a program installed for one user that serves its own COM class is not a hijacked DLL slot (`H1008`); the icons under `Windows\Installer` and Office's controls in `System32` are not unknown names (`H1026`); the file a BITS job downloads is not judged by its name (`H3013`).
- **A script is graded by its folder.** `H1009` stays high in a folder users write to; in any other folder nothing is installed in (`D:\jobs\backup.ps1`) the new `H1027` is medium, so the row is a `candidate` and not `significant`.
- **Who a task runs as** is read from the `<Principal>` of its XML: the access column says `User` for a task of an account, and `H1015` ("runs as SYSTEM from a user-writable folder") fires only when it does.
- **Deleted values of no known key**: an icon, a message file and a type library are no longer rows, and a value that names a file of an installed program is `not_evaluated` instead of `candidate` unless a rule speaks of what it runs. On a workstation with Office these were some 1,500 candidates.
- **The hunt in short**: how the score is made, in tables, at the top of [docs/hunting.md](docs/hunting.md) and in the README.

### The machine faramir runs on

- **`--live`** reads the Windows faramir is running on. It asks Windows for a Volume Shadow Copy of the system drive, copies out of it what it takes out of a disk image (registry, tasks, Startup folders, logs, WMI, BITS, browser profiles), removes the shadow copy and reads its copy: nothing faramir reads is changed. With `-o`, with `--case` (read again each time) and with `--ui`.
- **This computer**, in the window: the same. Without administrator rights the window starts again asking Windows for them.
- **Remove from this computer…**, a right click on a row read live, and `--live-remove ROW [--yes]`: the entry is found on the running system, the plan is shown step by step as commands (a copy first: a `.reg` export of the key, or the file moved), and only then done. In this version: values of the Run, RunOnce and policy Run keys, found by what they run, and files of the Startup folders. Every other kind is refused, with where it is, for a person to remove by hand.
- New errors: `ERR_LIVE_UNSUPPORTED` (9001), `ERR_LIVE_NOT_ELEVATED` (9002), `ERR_LIVE_SNAPSHOT` (9003), `ERR_LIVE_REMOVE_REFUSED` (9004), `ERR_LIVE_REMOVE_FAILED` (9005).

### Every technique explained, and a presentation that tells the case

A timeline says that a host has a `com_treatas_redirect` or a `systemd:generator`; it did not say what that is. Now faramir does, for whoever reads the case and for whoever it is shown to.

- **A lesson for each technique** (`src/teach.rs`): first in short and with an example, a legitimate use and a planted one (`src/teach_plain.rs`); then what it is and what the system has it for, where it is configured, what is written there to make it run something, when it runs and as whom, and what tells a planted entry from a legitimate one, with its place in ATT&CK. One for each of the 74 Windows techniques (a technique added without its lesson does not compile) and 46 for the Linux artifacts; the states of a row (`deleted`, `carved`, `removed_since_vss`…) are each said in a sentence.
- **`--explain TECHNIQUE`** prints a lesson and exits, by the name the `artifact` column has or in words; `--explain list` names them all. A name no technique has: `ERR_CLI_EXPLAIN_UNKNOWN` (6005).
- **Present** (the button, `F5`, `--ui-present`): the rows told one by one, each a slide. Three steps drawn in turn (when it runs, where it is set, what it runs on this host), the technique told, and what this host has: why it was flagged, how it was found, your note. It tells the rows shown when they are a choice, and what the hunt flagged otherwise.
- **explain**, in the detail of a row, opens the presentation on that row.
- Tests: every technique has a lesson and is found by its names (`teach`), the rows a presentation tells (`ui::present`), `--explain` on the command line (`a_technique_is_explained_from_the_command_line`).

### More ways to narrow the rows, and an overview where everything is clicked

- **Filter**, a menu next to the search box, with every part the rows can be narrowed by: a host, a technique, what the hunt says, a score, how the entry was found (`live`, `deleted`, `carved`…), a user, a system, what is no longer on the live system, what was marked.
- **A text one column holds, or does not.** The search box looks in every column; now a text can be asked of one: the rows whose command holds `powershell` and does not hold `system32`. From the Filter menu, from the header of the column (`COMMAND` too), and as `--ui-filter contains=COLUMN:TEXT` / `not-contains=COLUMN:TEXT`. In any case, as many as wanted, each a chip.
- **The headers of the table narrow.** A click on `HOST`, `HUNT`, `TECHNIQUE`, `STATE` or `USER` lists what the column has, each with its rows. A right click on a row also narrows to its user, to how it was found and to its score and above, and leaves its host or its technique out.
- **Everything in the overview is clicked.** The scores and the hours of the week are filters now, as the other charts were, and the figures at the top are ways in: `significant` and `candidate` keep those rows, `rows` opens the table, `hosts` the map, `evidence` the options.
- What the rows are narrowed by is written as chips on a line of its own under the bar, as many as it takes; before, two or three of them were drawn over the buttons at the right.
- **`--ui-filter PART`**, repeatable, opens the window narrowed the same way (`host=`, `technique=`, `found=`, `user=`, `system=`, `hunt=`, `score=`, `hour=`, `from=`, `to=`, `not-host=`, `not-technique=`, `marked`, `gone`). A part that is none is refused before the window opens: `ERR_CASE_UI_FILTER` (8007), with what a filter takes. A view kept before these parts existed opens as it was.
- The About box says what the README says of the tool, and names both authors.
- Tests: what each part lets through and what `--ui-filter` builds and refuses (`ui::data`), the refusal on the command line (`a_filter_of_the_window_that_is_none_is_refused`).

### A carving says how far it is

- While a disk is carved the window shows a bar, the percentage, the bytes read of the bytes to read and, once it can tell, about how long is left; with several images, the share of each next to its name. Before, the picture moved and said nothing of how much was left.
- `--progress-json` has a `carve_progress` line between `carve` and `carve_done`, about twice a second: `done` of the `of` bytes of its `source`.
- The window no longer shows the tiles of the reading for an instant between the carving, the hunt and what the hunt found.

### A run says what it is doing while it reads

Between the start and the end of a piece of evidence a run said nothing, and reading is what takes longest: the window showed a ring turning.

- **`--progress-json` says the reading.** Two new lines between `target_start` and `target_done`, each naming its `evidence`. `step`: what is being done, with a `phase` (`opening`, `image`, `volume`, `shadow_copy`, `gone_files`, `linux_volume`, `journal`, `unpacking`, `host`, `linux`, `deleted_registry`, `past`, `event_logs`), a `detail` in words, and `n` of `of` where the number is known (the volumes and shadow copies of an image, the hives searched for deleted keys). `technique`: a technique has been read, named as the `artifact` column names it, with the `rows` it gave and `done` of `of`; `pass` is `carved` for hives carved out of raw bytes. On Windows the 74 techniques are read one by one and each is said as it ends; on Linux the files are read in one walk, and the techniques that gave rows are said when it ends. A run with no `--progress-json` says none of it and pays nothing for it.
- **The window draws it.** While evidence is read: the techniques as tiles that light up as each is read, with its rows, and the one being read now marked; a bar of the techniques read (before any, of the volumes and shadow copies copied out), and a light going along it when the run has said no total, never a percentage made up; the rows so far, the time taken, and the last things the run said with the time of each. Under a case that already has rows it is a band at the bottom. `--ui-demo read` shows it with no run going on.
- Tests: the lines a run says and their order (`the_reading_of_a_piece_is_said_step_by_step`), what says them (`progress`), and what the window makes of them (`ui::reading`).

## 0.6.2 (2026-12-08)

### The hunt, measured on public evidence

The criteria of the hunt were read again against what is published on grading persistence (Sigma's levels and its rules for services, tasks and Run keys, Autoruns, stacking, risk-based alerting, the 2026 systematization of Windows persistence) and run over six public images and triages of compromised machines. `docs/hunting.md` has the sources, the table and the limits; this is what changed.

- **The folder of the system is not the system.** A service in `System32` was `habitual` for its folder alone, and the service of the attacker of The Stolen Szechuan Sauce (`C:\Windows\System32\coreupdater.exe`) was. The folder vouches now only for a file Windows ships under that name: 12,115 names from the listings of clean installs of Windows 8 to 11 and Server 2012 R2 to 2025 (VanillaWindowsReference, MIT). Under another name the entry is a `candidate`: `H1026`, "In a system folder under a name Windows does not ship".
- **`H1025`, the service of getsystem** (high, T1134.001): `cmd /c echo x > \\.\pipe\x` and `rundll32 x.dll,a /p:x`, what Meterpreter and Cobalt Strike install to become SYSTEM and delete at once. Found in the hive, in a deleted key and in the event log. A named pipe is no longer read as a network share (`H1013`).
- **`H2031`, a service unit made on the machine that runs a script** (medium, T1543.002): a unit in `/etc/systemd/system` that gives a script to an interpreter, as the web shell of the HDFS case was kept running.
- **One fact counts once.** The rules that read the folder of what runs (`H1009`, `H1015`, `H1020`, `H3001`, `H3002`, `H3003` and five more) added their points on one row; they are one piece of evidence, and a row takes the heaviest of them. A score made of the folder alone goes from 66 to 33.
- **The points were measured again** on the clean references with today's catalogue: 2,148 Windows rows and 781 Linux rows. `H1004`, `H1006` and `H3006` fire on none of them now and weigh what a rule that never fired weighs; `H3014` is 18 points (32 rows), `H3013` 20.
- **Less that is not persistence.** A deleted value that only names a file (a firewall rule, a text taken from a library, the way to uninstall a product, a sentence, a folder) is not a row, and neither is a record Windows Installer keeps of a file of a product (45 of them were rows on an image where a product had been removed, five `significant`); `PendingFileRenameOperations` and the settings of a Terminal Server cluster are not read as what the system runs. The copies of per-user services (`CDPUserSvc_8620f6`), a program of Windows in its own folder that is gone, the files `dpkg` and `rpm` leave while they work and OneDrive's entries in every profile are said and not flagged. On the hives of the desktop of the Szechuan case the candidates went from 63 to 1.
- **Linux**: `sh -ec` is not PowerShell's encoded command (`H3006`); a name of two letters in a folder of the system says nothing (`H3013`); `//bin/x` is `/bin/x`; the files of `insserv` are not hidden files (`H2023`); what the journal says of a file that is gone names a file and runs nothing.
- The clean reference has 15 more entries, those the two reference hosts carry that an earlier fix had changed the text of.
- The corpus of the tests has the entries of these cases: 184 attacks (183 flagged) and 130 ordinary entries.

### BITS jobs, the initramfs, and what a damaged hive took with it

- **BITS jobs** (`get-bits-jobs`, T1197): the program a job runs when it ends, and what a job fetches and where to, read from `qmgr.db` (or `qmgr0.dat` and `qmgr1.dat`) and the transaction logs beside it. The database is not opened: the jobs are found in its bytes, so one that was not closed is read too, and so is a job no longer in the queue and still in a page. A disk image has the queue copied out. `ERR_WIN_BITS_QUEUE_UNREADABLE` (3054) and `ERR_WIN_BITS_JOB_CUT` (3055) say what could not be read.
- **initramfs**: `/boot/initrd.img-*` and `/boot/initramfs-*.img` are unpacked in memory (cpio, alone or packed with gzip, zstd, xz, lzma or LZ4, one archive after another as the kernel takes them). The hooks of initramfs-tools and of dracut are rows, and so are a library in its `ld.so.preload` and a file given more than once with different contents. `ERR_LNX_INITRAMFS_UNREADABLE` (4029) says what could not be unpacked; bzip2 and LZO are not read. A disk image has them copied out. Checked on the initramfs of an Ubuntu server (microcode first, then a zstd stream of 80 MB): its nine hooks are rows and nothing else is said.
- **The keys below a damaged one.** When a hive is read around its damage (below), a key that could not be read no longer takes with it the keys below it: they are found among the cells by the parent each names and put back, under that parent or under a key written in its place with the name the damaged cell still shows. A key whose cell only lost its signature comes back with its values.

### Fixed

- **A value that only moved is not a deleted one.** What the transaction logs carry was compared with the hive cell by cell, so a key or a value Windows had written again in another cell (it does that with a whole hive, to make it smaller) read as deleted, or as the earlier data of the value that took its cell. It is now looked for in the hive by its key and its name before anything is said, and a value the logs tie to no key by its name and its data among every value in use. On a server whose `SOFTWARE` had been written again that took out the stock values of `MSDTC\MTxOCI`, of `Image File Execution Options` and of Group Policy that were being given as deleted, and all but three of the 141 values of no known key.

- **The program of a deleted task had one letter too many.** The texts in the `Actions` of a task are counted and not ended, so the length of the arguments read as one more letter of the program (`tool.exeD`). A text that has its length before it is cut to that length. The same task found in several entries of a log is now one row, since its program reads the same in all of them.

- **Windows Defender's own folders are not a user's.** `ProgramData\Microsoft\Windows Defender\Platform\<version>` and `...\Definition Updates\<set>` are under `ProgramData` and only the system and administrators write to them, so what runs from them no longer fires "Runs as SYSTEM from a user-writable folder" (`H1015`) nor "Executes from AppData, ProgramData…" (`H3002`). A deleted task of Defender, which the clean reference does not vouch for because it comes back without its arguments, is no longer a candidate of 70 points for the folder it ran from. Those two rules fired on the clean Windows reference only for Defender's services: they fire on none of its rows now, and weigh what a rule that never fired there weighs (33 points, from 25). What a program planted in those folders shows by its name or its command line is read as before.

### A damaged hive is read around its damage

- The registry reader stops on the first cell that is not what it says, and a technique that met one lost everything it would have read from that hive (`ERR_WIN_TECH_PANIC`). Now the first technique to stop on a hive has faramir walk its tree, take what the reader cannot read out of the list that points to it (a key out of its parent's list, a value out of its key's, a list that is not one out of its key) in a copy held in memory, and run again; every technique after it reads the same copy. `ERR_WIN_HIVE_CELLS_LEFT_OUT` (3052) says how many keys, values and lists were left out. The evidence file is not written. In the bench, 240 rounds of hives damaged at random lost 5,562 runs of a technique before and lose none now.
- **Six more Windows techniques**, the ones the last entry left for later: Winsock providers (`get-winsock-providers`), codecs and media drivers (`get-codec-drivers`), font drivers (`get-font-drivers`), performance counter DLLs (`get-performance-counter-dlls`), the Oracle libraries of MSDTC (`get-msdtc-libraries`) and Disk Cleanup handlers (`get-disk-cleanup-handlers`). Each says what is not Windows' own; a Winsock entry whose packed item has no path is said with `ERR_WIN_WINSOCK_ITEM` (3053).
- **Linux**: the scripts of logrotate, polkit rules that answer yes, dnf and yum plugins, git hooks and the keys of a git configuration that run a program, the lines of a Python `.pth` file that are run, and `init=` on a kernel command line. `ERR_LNX_LOGROTATE_SYNTAX` (4027) and `ERR_LNX_GITCONFIG_SYNTAX` (4028) say what could not be read.

### More places persistence hides

- **Twelve Windows techniques**, after going through the catalogue again against ATT&CK, Autoruns and PersistenceSniper: application shim databases (`get-application-shims`), print processors (`get-print-processors`), the telemetry controller (`get-telemetry-controller`), the Winlogon values other than Shell and Userinit (`get-winlogon-extras`), the DLLs a domain controller, a DNS server or lsass loads as plugins (`get-server-plugin-dlls`), the Winsock autodial DLL (`get-autodial-dll`), AMSI providers (`get-amsi-providers`), the Office test key (`get-office-test`), Outlook's home pages and start-up macro (`get-outlook-persistence`), the boot verification program and the extension of the service control manager (`get-boot-verification-program`), the .NET managed debugger (`get-dot-net-debugger`) and the accessibility tools (`get-accessibility-tools`). `get-cor-profiler` also reads the application domain manager. Deleted keys of the new locations are given their technique.
- **Linux**: jobs of `at`, SysV init scripts, `update-motd.d`, NetworkManager dispatcher, ifupdown and dhclient hooks, `sshrc` and `~/.ssh/rc`, X session scripts, accounts with UID 0 that are not root, folders added to the dynamic linker, and `kernel.core_pattern` piped to a program. A disk image gives their files too. Four codes say what could not be read: `ERR_LNX_AT_SYNTAX` (4023), `ERR_LNX_PASSWD_SYNTAX` (4024), `ERR_LNX_LDCONF_SYNTAX` (4025), `ERR_LNX_SYSCTL_SYNTAX` (4026); the rest of the file is still read.
- The rule for a daemon's name outside the system tree (H2007) no longer fires on the script that starts the daemon (`/etc/init.d/cron`).
- A file of a Linux tree called like a hive (`/etc/apparmor.d/tunables/system`, `/etc/gdm3/Init/Default`) is no longer said to be a hive without its signature.
- **A bench** (`tests/test_bench.rs`): an entry of every kind planted and read by the binary, inputs that are not evidence, hives and Linux files damaged at random, and sizes far beyond a host's. It prints its figures.

### A timeline a spreadsheet does not run

- **Formulas are written as text.** Most of what a timeline holds was written by whoever was on the host: a Run value, the name of a service, the command of a task. A value that starts like a formula (`=`, `+`, `-`, `@`, a tab, a carriage return) was written as it was, and Excel, LibreOffice or Google Sheets would evaluate it when the timeline was opened. It now has a `'` in front, which makes the cell text. faramir takes it off when it reads a timeline of its own (`--carry-marks`, `--known-good`, the window), so marks, clean hosts and the rows named to agentc00pr are as before; another tool reading the CSV sees the `'` on those cells. By Alejandro Gamboa (@Alexgpsec), #1.
- With timelines open without a case, the window keeps its left panel: the timelines, each with its rows, and under them the box where evidence is dropped, which starts a case as it does in an empty window.

### Both ways with agentc00pr

- **On to agentc00pr.** The window takes the timeline of the case into a case of agentc00pr, a new one or one it has (the button `agentc00pr`, top right), and opens agentc00pr's window there. `in agentc00pr`, in the detail of a row and over the table for the rows shown, opens it on those rows alone. The case of faramir remembers the case of agentc00pr it was taken to (its `agentc00pr` key): the next row goes straight there. Everything is done with agentc00pr's own command line, which the dialog writes out.
- **Back from agentc00pr.** `--ui-timeline CSV` (repeatable) opens the window on timelines written before, without a case: several are read as one, and a verdict or a note is written to the file its row came from. One that is the timeline of a case opens that case. It is how agentc00pr opens this window on the timelines of its own case.
- **Rows named from outside.** `--ui-event TIME,USER,ORIGIN,HOST[,ARTIFACT[,COMMAND]]` and `--ui-events-file FILE` open the window showing only the rows named, in the table; one row found opens its detail. The first four fields are the ones agentc00pr and masstin name a connection with; a persistence entry adds its artifact and its command. The chip "named" over the table brings the other rows back.

## 0.6.1 (2026-12-04)

### The explorer writes out what a host has

- **A host is tiles, not points.** 0.6.0 drew a host as a ring of points, a branch a technique: to know what a technique held, each point had to be pointed at, and they were small and moved. A host is now a tile a technique, each with its name, its count, a bar of its states and its entries written out (score and command, every flagged one first, the techniques with something flagged first). Nothing has to be clicked to read a host.
- The name of a tile opens the technique as a list of everything it has: score, state, date, user, command (`--ui-technique`). A path too long for its line shows its end, where the name of the file is.
- The hosts of the map no longer drift: what is to be clicked stays where it is.

### What was carved has a colour of its own

- A row carved out of the raw bytes of a disk is written in frost, a pale blue no state of the hunt has: the table (its state, a line down the right edge of the row), the tiles and lists of the explorer (the entry, a `carved` tag, a count on each technique), the chronicle (a ring around its mark) and the map (a broken ring around the host). What is not live for another reason stays violet.

### The window shows itself

- `--ui-tour`: with a case, the window goes by itself through the overview, the chronicle, the map, the host with the most flagged, one of its techniques, and what it draws while it carves, hunts and ends a hunt, and closes. Nothing is read, written or run. The recording in the README is this, on a made-up case.
- The README says what the released files are called, has the macOS binaries, and builds the window from source.

## 0.6.0 (2026-12-04)

### The hunt, reviewed against what attacks leave

The rules were read against a corpus written for it: 179 persistence rows in the shape attacks leave them (after the public descriptions of the techniques: ATT&CK, Atomic Red Team, LOLBAS, reports on malware families) and 124 rows of stock or common software that look a little odd. Each is hunted alone, with no baseline and no known-good list, so only the rules and the stock lists speak. Before: 121 of the 179 flagged (96 significant), and 26 of the 124 ordinary rows significant. Now: 176 flagged (126 significant), and 13 ordinary rows significant. The corpus and what the hunt says of every row are in `tests/fixtures/hunt_corpus/`; a rule that moves a row fails the test until the ledger is written again, so its diff is the effect of the change.

- **PowerShell is read however its parameters are spelled** (H1002, H3006): `-` or `/`, any prefix PowerShell takes (`-w`, `-wi`, `-ex`, `-e`, `-en`), `-w 1`, the value quoted. `-e` with any base64, not six known beginnings.
- **What hides a word does not hide it from the rules**: carets (`c^ertutil`), doubled quotes (`power""shell`), the `.exe` of a tool, the space after a comma, runs of spaces. A caret inside a word is itself said (H3006). `net1`, `schtasks /change` and a script built from the registry (`[scriptblock]::Create`) are read.
- **New, H1020 (high): a signed proxy binary running a file of a user-writable folder** (`regsvr32 -s <dll in AppData>`, `rundll32 <dll in ProgramData>,Entry`). It had only the low rule of its folder.
- **Slots the system loads into its own processes** are a medium rule when they hold something not known by name (H1012): WMI event subscriptions, LSA packages, security support providers, print monitors. `mimilib`, `mimidrv` and `memssp` are tools (H3007).
- **H1001 (tool fetching remote content) is about tools that fetch.** A browser, an Office program or `explorer` given an address is not one; a switch is not a tool (`/update` was read as Squirrel's `update`); a path on a share is "remote" only for the tools that load from one.
- **H1011 (alternate data stream) reads a stream and nothing else.** An address and the text of a script taken as the image were read as one: it fired, high, on a stock Windows task. Its four hits on the clean reference were those, so it now has the points of a rule that never fired there (33, was 27).
- **Linux downloads** (H3004): a pipe into an interpreter is read with a path, with `sudo`, with any spacing; `curl` and `wget` with a bare address; `urlopen` with `exec`. A job that asks an address and throws the answer away (`-o /dev/null`, `--spider`) is a health check and no longer high; one that only asks is the new medium rule H3016. Octal `printf` is obfuscation.
- **Fewer high rules on stock content**: sudoers `env_keep` only when it keeps a variable that loads code (H2010; `!lecture` and the mail options are out of it); the command an SSH key forces is read as a command, so `rsync` no longer has `nc` in it and a script of the account is not a backdoor (H2022); a log appended under `/home` is not persistence (H3011), a line appended to a shell profile or to `authorized_keys` is.
- **A stock folder vouches for the place, not for what the entry does.** A service, a task or a ServiceDll in System32 is taken as the system's own with no list that names it, and whoever is administrator can put one there. The medium rules that read the command line (a tool of System32 made to add a Run key, a user, a hidden PowerShell) now speak for such an entry. An entry a clean host or a list knows by name is as before. What a stock folder still vouches for is when an entry was written: on the lab hosts, taking every entry of System32 written after the baseline as one to look at made 268 stock rows candidates, so that was not kept, and the statistical test over a fleet leaves these entries out as it did.
- **`{CLSID} -> dll` is read by its DLL**: shell extensions, credential providers, COM redirects and ShellServiceObjectDelayLoad were read by their CLSID, so no rule saw where the DLL was. With it, the COM servers and shell extensions common software registers for one user in that user's own folders (OneDrive, Teams, Dropbox) are no longer a high rule.
- **What runs behind a wrapper or an interpreter** (Linux): the value of an option is not the command (`nice -n 19 x` was read as `19`, `sudo -u www-data x` as `www-data`), nor is the file `flock` locks or the time given to `timeout`; `python3 /dev/shm/a.py`, `perl`, `php`, `ruby` and `node` are read by their script; `@reboot` in a crontab of the system is when, not what. New, H2023 (medium): a hidden name, or a hidden folder under the system tree, in the path of what runs.
- **Rules that could not fire now can.** A cron job of every minute says its schedule in its row (`User Cron * * * * *: cmd`), which H2006 was written to read. A shell profile now gives rows for a library preloaded (`LD_PRELOAD`, `LD_AUDIT`), the history turned off, a tool shadowed by an alias (not `alias ls='ls --color'`) and a function named `sudo`, `su`, `ssh` or `passwd`, which H2015 and H2016 were written to read.
- **A file of a scratch folder named in a command line** is the new medium rule H3017: what a trusted binary is given to run (`forfiles /c`, `pcalua -a`, `odbcconf /a {REGSVR x.dll}`, `cmstp /s x.inf`, `java -jar /tmp/x.jar`). Not what a command deletes, writes to, locks or logs. `%COMSPEC%` is read as the command interpreter it is.
- **Names that say what an entry is.** New, high: a name one letter away from a system binary (`svchosts.exe`, `scvhost.exe`; H1021), a COM object served by `scrobj.dll` (H1023), a reverse SSH tunnel (`ssh -R port:host:port`; H3018), the name of a known Linux malware family, as a binary, a script or a kernel module (H2024), a systemd generator no package ships (H2025), an SSH key with the comment of a known botnet (H2027). New, medium: a driver known for being brought along to be abused (H1022), a `netsh` helper that is not one of the system's (H1024), a second `sshd` or one given its own port or keys (H2026), a key in the home of a service account (H2028), a profile that puts a scratch folder first in `PATH` (H2029) or sources a hidden file (H2030). `comsvcs.dll, MiniDump` is read with its space.
- **A name alone is not an identity**: `Update.exe` under AppData is the updater of a Squirrel application when it is asked to start one (`--processStart`), and `OneNote.lnk` in a Startup folder says nothing of what it points to. The accounts a cloud image gives `sudo` to are stock in the files that image writes, not in a file of somebody's own; the helpers a udev rule calls are the system's when the rule is, not in a rule under `/etc/udev`.
- **Run over the lab's evidence** (seven collections: five Windows hosts, two Linux; 6,304 rows; baseline 2026-10-21), the rules before the review and after it, row by row. What changed: 72 deleted firewall-rule strings are no longer `significant` (H1011 read their colons as streams), 18 credential providers and shell extensions in System32 are `habitual` (they were read by their CLSID), and nothing else moved. Everything planted on the two hosts is flagged as it was: the Run value and the task from `Users\Public`, the Startup script, the service from `/dev/shm`, the cron job from `/tmp`, the sudoers line and the key. The same run found two mistakes of this review before they were kept: taking every entry of System32 written after the baseline as one to look at (268 stock rows), and a real Windows library one letter away from a system binary (`iertutil.dll`). And one older false alarm: `desktop.ini`, which every Startup folder has, was a high rule.
- **Still missed** (3 rows of the corpus, by their nature): a new binary with a plain name and a plain command line in a system folder. Only a baseline date, a fleet or a known-good list can say it is new.

### The window: a chronicle, an explorer, and what faramir is doing

- **Chronicle** (`--ui-view chronicle`, key `2`): the rows over time, one lane a host; a faint band for what the hunt let pass, a mark for each row it flagged (point: what it is; click: its row). Wheel to go closer, drag to move along, double click for the whole case.
- **Explorer** (`--ui-view explorer`, key `3`; `--ui-host HOST` opens it on a host): the hosts as a map, the flagged at its heart, a thread between hosts with the same flagged entry. A host clicked shows everything that persists on it, a branch a technique, with what was flagged listed at the side. A technique clicked opens wide (`--ui-technique`): its entries large, and all of them listed at the side to go down with the wheel; the nearest entry within reach of the pointer is the one taken, so a point of a few pixels does not have to be hit. Left and right arrows: the next host. Made to be shown.
- **Carving and hunting are seen.** While a run carves, the window shows the disk and the blade going over it; while it hunts, the rows and the sight going from one to the next; when it ends, what the hunt found. `--ui-demo carve|hunt|found` shows each without a run.
- `--progress-json` says more: `carve` and `carve_done` around the carving of an image or a file, and `hunting` (with the rows) before the hunt, whose result is still `hunt`.
- The views are now `1` Overview, `2` Chronicle, `3` Explorer, `4` Timeline (the table was `2`).

### Fixed

- **A script of Group Policy was also a Startup Folder row.** Every file whose folder is named `Startup` was taken as an entry of a Startup folder, and `GroupPolicy\Machine\Scripts\Startup` is named so. Its scripts are run by Group Policy and are rows of `Group Policy Script`; they are no longer rows of `Startup Folder` as well.
- **A volume with no hive gave no Windows row.** A volume of an image with no registry on it (a data disk, a system whose hives are gone) was left unread: not its tasks, not its Startup files, not what its `$MFT`, its change journal and its `$LogFile` say of the files that are gone. It is read now for all that needs no registry.

### `$LogFile` is read for the persistence files that are gone

- **Read on every NTFS volume of an image**, with no option, in both layouts (1.1, and the 2.0 of Windows 10 and later).
- **A file of the Tasks, Startup or Group Policy script folders that was deleted, renamed or moved away is a row**: `state` `deleted`, `recovered_from` `logfile:<record number>`, confidence `high`, with its path (through folders deleted with it), when it was created, when it was last written and its size. A file created inside the log has a second row at its creation.
- **The log has no times.** A deletion is placed between the two file creations logged around it, and the row says both.
- **No content**: the log records what NTFS does to its structures. A file the change journal gives is left to the journal, which has the exact moment; the summary line of the volume says how many (`N row(s) from M $LogFile record(s)`).
- Tested with logs written by hand in both layouts, on a disk made on a Windows machine (five of five files back; a sixth, deleted with the journal on, left to the journal) and on a 51 GB system image (153,604 records, 861 deletions, none in a persistence folder: no row).
- **Not done:** the content version 1.1 logs for small files; a `$LogFile` brought as a file by a triage collection.

### `--carve` finds deleted Linux units, crontabs and SSH keys as text; `--carve-unallocated` reads only the free space

- **Linux persistence files as text in free space.** Every free sector that starts with text is read to the end of the text, and kept when all of it is a systemd unit (sections and settings, with a `[Service]`, `[Timer]`, `[Socket]` or `[Path]` section), a crontab (variables and job lines whose time fields can be), or SSH key lines (each key's base64 says the type the line says; `known_hosts` lines are told apart). A fragment is read by the same parsers as a file: `linux:carved:systemd:service`, `linux:carved:cron:…`, `linux:carved:ssh:authorized_key`, state `carved`, no date, confidence `low`, `recovered_from` `carved:<offset>`. With `get-linux-persistence` it is all the pass looks for.
- **Not what the evidence has**: a text identical to a file of the volume, or to a file the ext4 journal gave back, is not a row.
- **The free space of an image is known**: the `$Bitmap` of each NTFS volume and the block bitmaps of each ext2/3/4 volume are read; the pass says how much is in use, how much is free and which volumes it has no map for.
- **`--carve-unallocated`** (also in the window, under the carving option): the carving pass reads only what is free. A block that is all in use is not read. It implies `--carve`; a case does not remember it.
- Tested with two ext4 disks made on a Linux machine and kept as fixtures. Deleted files with the journal intact: the journal gives the five files back with their dates and the text, which finds the same five, adds no row. The same disk formatted again: the eight units, crontabs and key files it had come back as ten rows, and the notes file that names `[Service]` and `ssh-ed25519` in prose does not. On a 51 GB Windows image (27 GB in use): the whole pass 524 s, 68 hives, 44 rows; the free space alone 134 s, 2 hives, no row. What carving finds on that image lies inside files.
- **Not done:** carving with several threads. The pass depends on its order (a hive carved whole takes its bins out of what follows), and reading only the free space already divides the time by four where it applies.

### `--carve` reads the `$MFT` records that are outside the `$MFT`

- **The records of persistence files found anywhere in the bytes are rows**: tasks (`Windows\System32\Tasks`, the old `Windows\Tasks\*.job`), the Startup folders of the machine and of each user, the Group Policy scripts. The path comes from the records of the folders, found in the same pass; a row is tagged `carved`, confidence `medium`, `recovered_from` `carved:<offset of the record>`, at the last write of the file.
- **With what the file ran when the record has it**: the actions of a task or the text of a script that is small enough to be kept in its record. A larger file is a row by its name, which the hunt does not read as a command.
- **Not what the volume has**: a record that is the one of a file the volume has now (same record, same last write), or a deleted record of its own `$MFT` already given, is left out. An earlier record of a file that is still there is said as that.
- Tested with records written by hand. On a disk made on a lab server and formatted again (tasks and startup scripts written, one deleted first, then a quick format): the five files come back with their whole paths, four with what they ran. This needs a disk that keeps what is freed: with delete notifications on (the default, and what an SSD or a thin disk obeys) the same format left none of the old records. On the image of that server: 534,072 records, 142 of files in persistence folders, all of them files the volume has, no row; the pass takes 489 s (474 before).

### `--carve` puts back hives whose base block is gone

- **Hive bins found on their own are kept.** A bin starts with `hbin`, says how long it is and where it was in its hive, and its cells fill it exactly. The carving pass keeps the ones that are of no hive already read and groups them by the distance between where each was found and where it says it is, which is the same for all the bins of a file in one piece.
- **A group with the root key of its hive is written as a hive and read by every technique**, as a carved hive is: the rows are tagged `carved`, say `put back from bins found on their own`, and have confidence `low`.
- **A group without its root key is read key by key.** A key is a row when the end of its path is the end of a persistence location (`?\Services\x (taken as ControlSet001\Services\x)`) or when it holds an `ImagePath` with a `Start` or a `Type`. Only values that run something are rows, and not the ones the evidence already has where they should be.
- Tested with hives built by the suite and stripped of their base block. On a disk made on a lab server (saved copies of SYSTEM and SOFTWARE, 15 and 82 MB, deleted): with both base blocks wiped and 15 bins written over in each, the 20,843 bins left are put back as the two hives and give the same 1,139 rows the hives give when carved whole, among them the test service and the test Run value. On the image of that server (51 GB): 4,261 bins, 2,453 of hives already read, 1,808 on their own in 31 groups, none with a root key, no row; the pass takes what it took before (474 s).
- **Measured: a cleared event log.** On the same server a Task Scheduler log of 909 events was cleared with `wevtutil cl`: the pass reads the 6 chunks that are left and gives back the events of 256 of the 303 test tasks. The first chunks are written over by the log that starts again in the same file. A log of a single chunk leaves nothing.

### WMI event subscriptions are read from the repository

- **New technique, `get-wmi-subscriptions` (T1546.003), part of `all`.** `Windows\System32\wbem\Repository\OBJECTS.DATA` is read page by page: the class definitions, and with them the instances of `__EventFilter`, `__FilterToConsumerBinding` and the consumers. A subscription whose consumer runs something is a row with the command line or the script, the query of its filter and the namespace it watches, at the time the binding was written. A consumer that runs something and that nothing binds is a row too, and so is the binding of a consumer of a class that is not one of Windows.
- **The subscription every Windows has is not a row**: a consumer that writes to the event log or to a file, or sends a mail, runs nothing.
- **Deleted subscriptions.** The mapping files say which pages of the repository are the current ones. An object in a page they no longer name, or left outside the records of its page, is a row tagged `deleted`, confidence `low`, `recovered_from` `wmi_page:<page>`. What a consumer that is still there ran before is said the same way.
- **The event log and the repository are read together**: a 5861 event of a subscription the repository has is no longer a row of its own, and the binding of a consumer of Windows that runs nothing is not a row, from a log or from carved chunks.
- A disk image has `OBJECTS.DATA` and the mapping files of each volume copied out (not the ones of its shadow copies).
- A file that is not a repository gives nothing; no mapping file that can be read is said (`ERR_ING_WMI_REPOSITORY_UNREADABLE`, 2044) and every page then counts as current.
- **The time of a row is the start of the WMI service run that wrote the object**, and the row says so: the repository keeps no other time for an object.
- Tested with repositories written record by record, and on the repository of a lab server (3,867 pages, 9,297 class definitions) where subscriptions were created, changed and deleted: a command line consumer, a script consumer with text that is not ASCII, a consumer nothing binds, the deleted subscription (from an old page) and what a changed consumer ran before all come out as they were made; the subscription of Windows is left out. Not tried on a real mapping file of Windows 7; Windows XP repositories are not read.

### The event logs are read for what was installed and is there no more

- **A service or a task that was removed is still in the log that recorded it.** The System, Security, Task Scheduler, WMI-Activity and Sysmon logs of the evidence are now read in every run for the same events `--carve` looks for in raw bytes: a service installed (7045, 4697), a task created, updated or deleted (4698, 4702, 4699; 106, 140, 141) and a WMI consumer bound to a filter (5861; Sysmon 19, 20, 21). An event about a service or a task the system no longer has becomes a row at the time of the event, with what it ran when the event says it: state `logged`, artifact `windows:persistence:logged:…`, `recovered_from` `eventlog:<record id>`, and the log file in `source_file`.
- **What is there is not said twice.** An event about a service the registry has (by its name, the name it shows, or its image) or about a task that has its file or its registry entry is not a row. The same record in the log of a shadow copy is one row. What the scheduler says of one task many times is one row, and so is a WMI subscription the log repeats at every start of the WMI service.
- **Little of a log is read.** Only the chunks with one of the texts those events have are parsed. A disk image has those chunks, and no other, copied out of its five logs when it is unpacked (the volume and each shadow copy).
- **A damaged log cannot end the run.** The chunks are read by faramir started again as a reader; a chunk that kills it is left out and said (`ERR_ING_EVENT_LOG_UNREADABLE`, 2043).
- The hunt knows the new state: such a row is no longer on the system (`H3014`) and is at least looked at.
- With `--action`, the logs are read for `get-windows-services` and `get-scheduled-tasks` (rows of that technique alone) and not for the others.
- Tested with log files written by hand, in a folder with the hives and tasks of the same machine, through the binary. On a lab image: 344 such events in 160 chunks of 8 logs (the volume and a shadow copy), 172 of them the same record twice, 149 about services and tasks that are there, 15 rows; among them a task created and deleted 15 seconds later, with its command, which the hunt marks `significant`. The run takes a second more (41 to 42 seconds).
- **Fixed:** a WMI binding carved from raw bytes was a row for every time the log had repeated it.

### `--carve` reads the event log chunks that are in no log any more

- **A log that is cleared leaves its chunks where they were.** Each 64 KiB chunk carries two checksums and all it takes to read its records, so the pass that looks for hives now also keeps every chunk that verifies, that is not a chunk of a log still on the volume and that can hold one of the events Windows writes when a persistence is put in place. They become rows tagged `carved`, at the time of the event, with `recovered_from` `evtx:<offset of the chunk>:<record id>`:
  - a service installed: 7045 of the Service Control Manager and 4697 of the audit trail, with its image, start type and account;
  - a scheduled task created, updated or deleted: 4698, 4702 and 4699 of the audit trail, one row for each action of the XML they carry; 106, 140 and 141 of the scheduler's own log, which name the task and nothing else (the rows of one task and one verb are one row, saying how many events there were and when the last one was);
  - a WMI consumer bound to a filter: 5861 of WMI-Activity, with what the consumer runs when the text has it, and 19, 20 and 21 of Sysmon.
- **What a log still has is not said as recovered.** A chunk that is byte for byte one of a log on the volume is passed over; so is every event that is not older than the oldest record the log of its channel has today, which is what an earlier copy of a chunk the log has written again since holds.
- **A chunk cannot end the run.** A chunk that is not what it claims can make the parser ask for gigabytes, which ends a process and cannot be caught. The chunks are read by faramir started again as a reader; a chunk that kills it, or that it does not finish in 20 seconds, is left out and said, and the reading goes on after it.
- Only chunks with one of the texts those events have are read at all (27 of the 627 chunks of the logs of a lab server, none of the 17 that hold such an event left out). At most 8,192 chunks are read in one run; more than that is said.
- Tested with chunks written by hand, record by record, laid in a blob and read through the binary. On a lab image the 1,606 chunks of the logs on the volume are told apart from the 5 that are in no log; none of those 5 holds a persistence event, so the recovery itself is not yet measured on a real cleared log.

### What a hive held before: its transaction logs are read as history

- **Every entry of a transaction log that verifies is read, not only the ones a dirty hive still needs.** Windows writes a log from its start again and again, and the entries of earlier rounds stay where the latest round has not reached. Each is authenticated by its two hashes, so it is a set of pages of the hive exactly as they were written once. On the SYSTEM hive of a lab server the two logs hold 24 such entries; replaying the hive needs 5 of them.
- **A value of a persistence location that held other data is a row of its own**, state `previous_version` (`windows:persistence:previous_version:…`): `earlier value of ControlSet001\Services\X\ImagePath, transaction log entry 476`. A value or a service that is gone and whose cell has been used again, which no free cell has any more, is a `deleted` row. `recovered_from` is `txlog:<sequence>`; the time is the last write of the key as the log has it.
- Nothing is tied together across a page the logs do not have as it was at that moment: the data of a value is given only when it is in the value cell or in a page carried by an entry of the same unbroken run of sequence numbers, and the key a value belonged to is named only when the list that ties them is in such a page or the hive of today still gives that value to that key. A finding the live system or a free cell already gives is not said twice.
- Reading the entries and comparing them with the hive is blockcarve 0.1.4 (`hive_logs::log_entries`, `hive_history`).

### What is gone: more of it comes back, and each row says how sure it is

- **A free cell of the registry is read whole.** When neighbouring cells are freed Windows merges them into one, and a free cell that is used again in part leaves the rest behind: the keys and values that were there keep their bytes inside it. They are recovered too, under stricter checks than a cell of its own needs (a time in range, a parent inside the hive, a type Windows defines), and so is the rest of a bin whose chain of cells breaks. On the SYSTEM hive of a lab server this is 817 deleted keys where there were 21. A key found that way comes back by its path and its time alone, and is a row when it is itself an entry of a persistence location (a deleted service, a debugger target); its values, when they are still there, are rows as values of no known key, because the list that tied them to it may have been another key's since. A deleted key that is still a cell of its own keeps its values only when its list cell is free and has room for them and each value is free: a value in use is never given to a deleted key.
- **Every type of value that holds text is read**: each string of a deleted `REG_MULTI_SZ` (`BootExecute`, the LSA packages), and the paths a deleted `REG_BINARY` carries under a persistence location (the actions of a scheduled task in `TaskCache`).
- **The change journal of NTFS (`$UsnJrnl`) is read.** It is the one place that says when a file was deleted, and it outlives the file. A scheduled task, a Startup entry or a Group Policy script that was created and removed is now two rows, each at its own time: `file created, change journal; deleted …` and `file deleted, change journal; created …`. The part of the journal that is no longer on the disk is skipped, not read (313,228 records of a lab server in 3 seconds).
- **Deleted files of the persistence surface are read from the `$MFT`.** A record that is no longer in use still has the name, the times and, while its clusters are free or when it fitted in the record, the content: that content is read by the technique that reads such files, and its rows are `deleted`. A record whose content is gone is a row by its name.
- **The names left in the slack of a folder's index (`$I30`)** under the Tasks, Startup and Group Policy script folders are rows too, with the times the index had for them, when the directory no longer lists them.
- **Two columns say what a recovered row is worth.** `confidence` is `high` (a structure that proves itself, with all it needs around it), `medium` (part of what is around it is lost: a key found inside a free cell, a path that no longer reaches the root, a value of no key, a name with no content, a carved hive) or `low` (text read out of binary data); `recovered_from` says where it was found: `hive_cell:0x9bc0b8`, `hive_free_space:0x…`, `usn:0x22a7d6f0`, `mft_record:1234`, `i30_slack:1234`, `vss:0`, `carved:0x1f400000`. Both are empty for what the live system shows. They take the place of `reserved_1` and `reserved_2`, which were always empty: the timeline keeps its 19 columns, and a timeline or a case written before is still read (by `--carry-marks` and by the window).
- **The scheduled tasks of a disk image are read from their XML files.** They were staged under `System32_Tasks`, a folder the reader of task files did not look in: an image gave the tasks of the registry (`TaskCache`) without their commands, and no `Scheduled Task (XML)` row. Both are there now.
- Text read out of the binary data of a value of no key is not a row. The hunt does not read the name of a deleted file as a command: a row of the change journal is flagged for being gone, not for the folder task files are kept in.
- Reading the bytes is the libraries': blockcarve 0.1.3 (the inside of free cells, records of the change journal, index entries as plain values), evidencefs 0.2.2 (`FileSystem::changes`, `FileSystem::dir_slack`), dirtyhive 0.2.1. What faramir adds is which of it is persistence.
- Not in this version: `$LogFile`. The version 2.0 of the log that Windows 10 and later write lays its records out in a way that needs its own study; nothing is read from it yet.

### Licence and authors

- **Faramir is under the GNU Affero General Public License v3.0**, as the crates it is built on; the `LICENSE` file is in the repository and `Cargo.toml` says so. The README said GPL-3.0 and there was no licence file.
- The About box of the window names its authors, Alejandro Gamboa and jupyterj0nes, and Boromir, the tool it succeeds. The credits link the first Rust port.
- The titles of the window are set in Cinzel (Natanael Gama, SIL Open Font License 1.1, `resources/fonts/`).

### The window: the land it is named after

- **The backdrop is a wooded land under the moon.** A night sky with stars, a crescent with its halo, ridge behind ridge with firs on the nearer ones and mist between them, a far watchtower with its lamp, fireflies. With motion on, the stars twinkle, the mist drifts, the firs sway, a light crosses the sky now and then, and what is near leans away from the pointer more than what is far. Worn gold marks the names of the cards and the rule under the bar; a compass turns around the mark on the first screen and while evidence is read; an arrow of light runs along the bar when a timeline has been read.
- **With a GPU the window is drawn at the rate of the screen** (60 frames a second measured, 300,000 rows, everything moving), not 30. Drawn by the CPU nothing changes: 30 a second still, motion off to begin with.
- **A search keeps nothing per row.** The lower-case copy of each row is gone: the text is read as it stands, by every core. With 300,000 rows the window takes 372 MB where it took 432, a search answers in 22 ms where it took 31, and the timeline opens in 1.4 s.

### A run looks after the machine it runs on

- **The temporary disk keeps a reserve.** What faramir copies out of the evidence goes to the system's temporary folder, to `--temp <DIR>` / `FARAMIR_TEMP`, or, when the system's disk has less than 20 GB free and the timeline's has twice as much, to a `faramir-temp` folder beside the timeline. Whatever the folder, its disk keeps 2 GB free (an eighth of a small disk; `FARAMIR_TEMP_RESERVE_MB`): a target that would not leave them waits, and after 10 minutes (`FARAMIR_SPACE_WAIT_MIN`) is left out and said so. In a case it is kept as failed and read by the next run.
- **Memory.** While targets are running, another one starts only with 1 GB of memory free (an eighth of a small machine; `FARAMIR_MEMORY_FLOOR_MB`); otherwise it waits for them. One target always runs, and the timeline is the same whatever waited.
- **What a killed run leaves.** Every run starts by deleting the temporary folders of runs that are no longer there (an hour old at least, of a process that does not exist). The window deletes those of a run it stops.
- The window says when a run is waiting for room or for memory, and when it has been slow to draw for a few seconds it stops what moves by itself and says so.
- New codes `ERR_SYS_RESOURCE_WAIT` (1005), `ERR_SYS_STALE_RUNS_CLEANED` (1006).

### A window: `faramir --ui`

- Evidence is dropped on the window, a case is made of it, and its timeline is read as an overview of charts and as a table. On Windows a double click on faramir opens it. Everything the window does to a case it does by running faramir with `--case` in a process of its own, so evidence that breaks the reader ends that process and not the window, and every button has its command line.
- The overview: what the hunt found in figures, persistence over time (click a bar or drag to keep a span), the states as a ring, techniques and hosts as bars, host by technique for what was flagged, the hours and days persistence is written, the scores, and the rows to read first. Every chart is a filter.
- The timeline: the rows with their state and score, a search over every column, the detail of a row with why it was flagged, and the analyst's verdict and notes, written into the CSV and carried onto the next timeline.
- A new case is asked how it is hunted, each option said in full: the date the investigation starts from, carving, clean hosts, alpha.
- Views: the usual questions (what the hunt flagged, significant only, no longer on the live system, what I marked) and the analyst's own, kept in the case. Notes of the case, kept there too. The case remembers how the window was left: its filter, its order, its view.
- The case file keeps what it does not know: a key written by the window, by another tool or by a later faramir is written back as it was by every run. `case::set_key` writes one key and leaves the others.
- The mark of the tool: a crescent moon crossed by an arrow inside the ring of a sight, drawn from its geometry by `src/ui/logo.rs` at any size. It is in the window (its bar, the welcome, the About box), in its title bar and the task bar, and in the icon of the executable on Windows (`resources/faramir.ico`).
- Keys: Ctrl+F searches, Ctrl+O opens a case, 1 and 2 change view, the arrows (or K and J) and PgUp / PgDn move through the rows, N goes to the next row the hunt flagged, Esc closes the row and then clears the filter, F1 opens the About box, which lists them. A right click on a row copies its command, the row or its source, narrows to its host, its technique or the hour around it, and marks it.
- The heads TIME and SCORE of the table put it in order; the reasons of a flagged row are one to a line, the rules that fired first; a pill in the bar says how many rows are flagged and shows them.
- `--ui-bench SECONDS` measures the window: what a frame costs, what opening the timeline and narrowing its rows took. The charts count by number, not by name: narrowing 300,000 rows and working out every chart is what a keystroke in the search costs.
- Built with the `ui` feature (`cargo build --release --features ui`); the released binaries have it. Drawn by OpenGL, and by the CPU outright (the [softwin](https://github.com/jupyterj0nes/softwin) crate: a rasteriser that redraws only what changed) in a remote desktop session, on a machine with no GPU driver, or where OpenGL cannot open a window. Drawn by the CPU, what moves starts off; `--ui-motion` or the switch at the bottom right turns it on, `--ui-still` off.
- `--ui-view`, `--ui-search`, `--ui-flagged`, `--ui-select`, `--ui-options`, `--ui-analyse`, `--ui-renderer`, `--ui-shot` and `--ui-shot-after` open the window in a given state; the last two write a picture of it, which is how it is checked on a machine nobody sits at.

### Cases: evidence added to a timeline already made

- `--case <CASE>` works on a case, a file `<CASE>.faramir` that remembers the evidence given so far, the rows each piece gave and how the timeline is hunted, and writes `<CASE>.csv` beside it. Evidence given with `-f` / `-d` is added: only the pieces not read yet are read, the hunt runs again over the rows of the whole case (one more host changes what is said of the others) and the timeline is written anew with the verdict and notes it already had. The timeline of a case built piece by piece is, byte for byte, the one a single run over all the evidence gives.
- With no evidence on the command line the case is hunted and written again: a new `--baseline`, `--alpha` or `--known-good` without reading an image twice. `--baseline none`, `--known-good none`, `--no-carve` and `--hunt` undo what the case remembers.
- `--remove <EVIDENCE>` takes a piece and its rows out; `--reanalyse` reads every piece again; `--progress-json` prints the run as one JSON object per line.
- New codes `ERR_CASE_*` (8001 to 8005).

### The scale of the hunt is the huntscale crate's

- The statistics of the hunt (tail probabilities, Benjamini-Hochberg), the scale of `hunt_score`, the words of the `hunt` column, and the families of folders and shapes of file names rarity is measured over now come from the [huntscale](https://github.com/jupyterj0nes/huntscale) crate, the same code the other tools use. The measured tables of the rules, the rules themselves and the reading of a command line stay in faramir. No row of the output changes.

### Carving: the checks of a base block and the identity of a hive are blockcarve's

- `src/carve/hive.rs` repeated two things the [blockcarve](https://github.com/jupyterj0nes/blockcarve) crate already gives: the six checks that say whether the bytes at a `regf` signature are a primary hive worth carving, and the fingerprint that tells two copies of a hive apart. It now calls the crate for both and keeps what is faramir's: its error codes and the sidecar written next to a carved hive.
- One conversion of a FILETIME to the timeline's date, where there were three (one of them went through a text and back, another wrapped on a value above 2^63): `windows::hives::filetime_to_string`, over dirtyhive's.
- `src/utils.rs` is gone: helpers inherited from another tool (SID names, CSV escaping, a time filter) that nothing in faramir called.

### Archives and triage packages are read by the evidencefs crate

- Zip and tar archives, an archive inside another, a zip locked with one of the passwords evidence travels with, the recognition of a triage package (KAPE, Velociraptor, CyLR, UAC, Cortex XDR) and the zip of a Cortex XDR online triage rebuilt as the tree of the host: all of it was faramir's own code and is now the [evidencefs](https://github.com/jupyterj0nes/evidencefs) crate's, read in place. `src/ingest/archive.rs` keeps what is faramir's, which files of an archive hold persistence, copied into the same staging layout as before (an archive inside another next to where it was found, in `<name>_extracted/`). `src/ingest/triage.rs` is a page of names. The `zip`, `tar` and `flate2` crates are only used by the tests now.
- **The host of a package named `<host>-triage.zip` is `<host>`**, not `<host>-triage`: the crate's reading of a package's name knows the suffixes collectors and analysts add. The `computer` column changes for those packages.
- A file of a Cortex XDR online triage that no manifest names is kept under `_collectors/<collector>/` (it was `<collector>/`, which could be a folder of the host: `etc`, `config`).
- `tar.bz2` and `tar.xz` are not unpacked yet by faramir (the crate reads them); 7z and RAR are refused as before.
- With this, everything under `src/ingest` is what faramir takes from the evidence, not how the evidence is read: 1,850 lines where there were 6,700.

On three triage packages of the lab (two Windows, one Linux) the timelines have the same rows as before, artifact by artifact; what changes is the time of the rows that come from a file (its own, not the moment it was unpacked) and the host name.

### The ext4 journal is read by the evidencefs crate

- The reading of the jbd2 journal (descriptor tags, the copies of inode tables and directory blocks, the extents whose blocks are still free) was 900 lines of faramir. It is the evidencefs crate's `fs::extjournal`, which had been ported from faramir and has since streamed content and kept several versions of a file. `src/ingest/ext_journal.rs` keeps what is faramir's: which of what the journal gives back lies under the persistence surface, and how it is staged with its manifest. The corrections made to faramir's copy in this review (the tag size with checksums v2, the geometries that divided by zero) went to the crate (0.2.1), with the ones for LVM, VHDX and QCOW2.
- `ext4-view` is no longer a dependency of faramir.

### The volumes of an image are read by the evidencefs crate

- Partition tables, the file systems (NTFS, ext2/3/4, XFS), LVM and the shadow copies of an image were read by faramir's own code, about 2,000 lines of it. They are now the [evidencefs](https://github.com/jupyterj0nes/evidencefs) crate's: `Evidence::open` hands each volume, shadow copy and logical volume over as a file system read in place, and faramir keeps what is its own, which files of each hold persistence (`ingest::image::stage_windows`, `ingest::linux_image::stage_linux`), copied into the same staging folders as before. `src/ingest/xfs_image.rs` is gone, `linux_image.rs` is a third of what it was, and faramir no longer depends on `ntfs`, `mbrman`, `vshadow`, `lvm2` or the XFS crates.
- Gained with the crate's readers: **logical partitions inside an extended one are read** (a Debian "guided LVM" disk, `sda1` /boot and `sda5` the LVM volume, gave only /boot), a GPT whose primary header is gone is read from its backup, and **disks with 4 KiB sectors** have their table found.
- **The files staged from a Windows volume keep their own times.** They were written with the moment of the extraction, so a scheduled task read from its XML and a file of a Startup folder were dated at the time of the run. They now carry the time they had on the volume.
- The event logs and `Amcache.hve` are no longer copied out of an image: faramir never read them, and on a real disk they were most of what was extracted.
- One function follows links on every file system (a link to an absolute or relative place, in any component of the path, sixteen at most): XFS and ext4 no longer have each its own.

### Disk images are opened by the evidencefs crate

- Faramir carried its own readers of VMDK, VHD / VHDX and QCOW2 and its own check of what a file is by its content. The same readers, in a later and more complete state, are the [evidencefs](https://github.com/jupyterj0nes/evidencefs) crate's (0.2.0, which gained what only faramir had: a raw image known by its content). Faramir now opens every image through it, in the image pipeline and in `--carve`: `src/ingest/vmdk.rs`, `vhd.rs` and `qcow2.rs` are gone, about 1,900 lines. What goes wrong is still said under faramir's codes (an image that lacks a part of itself, an extent, a parent or backing disk, is `ERR_ING_IMAGE_INCOMPLETE`).
- Gained with the crate's readers: a raw image in several files (`.001`, `.002`…) is read whole, here and in `--carve` (only its first file was); a fixed VHD cut short reads zeros past its end and says so; a dynamic VHD whose table points past the end of the file reads those blocks as holes, with a warning; a VHDX with a log that was not applied is said; an upload that did not end (`.filepart`) is read and reported as incomplete.
- The tests of the formats themselves live with the readers, in evidencefs; faramir keeps the ones that go through its own way in (`ingest::image::open_image`) and its codes.

### The registry hives are read through the dirtyhive crate

- Faramir carried its own reader of registry hives: the base block, the kind of a hive by its name and by its header, the search for `.LOG1` / `.LOG2` wherever a collector left them, their validation and replay, and the memory map of a clean hive. That code was the origin of the [dirtyhive](https://github.com/jupyterj0nes/dirtyhive) crate, which the other tools of the family already use; faramir kept its own copy. It now reads its hives through the crate (0.2.0, which gained what only faramir had: clean hives memory-mapped, behind its `mmap` feature). `src/windows/hives.rs` is what faramir adds: which hives hold persistence, the walk of an evidence tree, and the diagnostics said under faramir's own codes, with a table that gives every code of the crate its place (a test fails when the crate gains a code this table does not know). `src/windows/txlog.rs` is gone. About 2,700 lines leave the repository, tests included: the tests of the search and of the validation live in dirtyhive, and faramir keeps the ones that go through its own `open_hive` and its codes, the comparison with `rla.exe` among them.
- Nothing changes in what is found or in the codes of the diagnostics. Two differences in what is printed: a log that was applied is listed after the replay (`-> Applied …`), not before it; and a hive left dirty says so in one line when another line already tells why.
- The synthetic hives of the tests are built by the crate's own `testing` module: faramir is tested on the hives the crate that reads them is tested on.
- The deleted-cell scan reads the bytes the hive was opened with (transaction logs applied) instead of writing the hive out again to read it back.

A review of the whole code. What follows was wrong and is corrected; each point has its test.

### Evidence that is hostile

- **A name inside the evidence could write outside the staging folder.** An entry of a zip or a tar named `/ProgramData/…/Startup/x.bat`, `C:\…` or `..\..\x`, a file name with a separator in an NTFS index, and a Linux file name with a backslash (on Windows) were joined to the staging folder as they came, and a rooted path replaces the folder it is joined to. Every name that comes from an image or an archive is now made one harmless component first (`ingest::safe_name`, `safe_relative`, `safe_linux_relative`). A tar's links, devices and pipes are never created.
- **Staging folders are new, private and always removed.** They had predictable names in the shared temp directory, an existing folder was taken as it was, and a target that panicked left its extracted hives behind. `ingest::Staging` creates the folder (never takes one that is there), with mode 0700 where the system has modes, and removes it when the target ends, however it ends.
- **Sizes the evidence declares are no longer believed**: a GPT entry size (up to 4 GiB read per entry), the VHDX block count (sized by the virtual size, not by the table on disk), a zip entry's declared size, a QCOW2 backing-file name whose offset overflows, an NTFS stream larger than 8 GiB, a task file over 16 MiB, a transaction log entry that declares more bins data than a hive can have (the replay would have allocated it), ext geometries whose inode or descriptor size does not divide a block (a division by zero and a slice past the block).
- **A damaged LVM label no longer loses the image**: the label and the metadata size are checked before the LVM parser reads them (it indexed past the label sector and read as much as the header said), and a panic of that parser is an error of that volume, not of the image.
- A folder taken whole from an image (`Tasks`, a Startup folder) is followed sixteen levels at most: an index that names an ancestor as a child no longer ends the process.

### Findings that were missing

- **`UsrClass.dat` was never extracted from a disk image** (E01, VMDK, VHD/VHDX, QCOW2): per-user COM hijacks and file associations could only be found in a triage. It is taken from `AppData\Local\Microsoft\Windows` with its logs.
- **RunOnceEx** is read where it runs from: the values of its numbered subkeys (and their `Depend` key), not only values of the key itself.
- **Scheduled tasks**: every `Exec` action of a task is a row, each with its own arguments (only the first was read, and its arguments could be another action's).
- **A service that runs its own image is not hidden by a `ServiceDll` value** put on its key: only a service hosted by svchost is left to the ServiceDll technique.
- **NLDP DLL override**: one row per override that is set, with the key it is in (the two values were mixed into one row with an empty or wrong path).
- **A value of type FILETIME** under a key that is read whole (Winlogon, AppCertDlls, IFEO…) made the registry library panic, and the whole technique gave nothing for that hive.
- **A folder given with `-d` was dropped whole when anything in it looked like a package** (a stray zip, a `.001`, an `.img`): its loose hives and Linux files were never read. It is now analysed too. The content check for a raw image no longer fires on the two bytes of the ext magic alone, nor on an MBR whose entries have no valid boot flags.
- **A Windows volume that looked like Linux was not analysed for Windows** (a path with `uac` or `linux` in it, a cygwin tree): the Linux pass no longer ends the target when it holds hives, and the name test reads the folder's own name.
- **Linux files hidden by one line**: a user crontab with any variable but the four usual ones (`CRON_TZ=`, `MAILFROM=`…), an `authorized_keys` with a key type not in the list (security keys, certificates) or a junk line, an `ld.so.preload` with a bare library name, a colon or a comment, and any file with one byte that is not UTF-8 gave no rows at all. A bad line is now said (a diagnostic) and passed over; a bare name in `ld.so.preload` is a finding; lines are read whatever their bytes. An error of a parser is no longer discarded: it is recorded under its code.
- `.bash_profile`, `.bash_login`, `.bash_logout`, `.zshenv`, `.zlogin` and `/etc/bashrc` are read (and unpacked from archives).
- **The JBD2 tag size with checksums v2** was 8 or 12 bytes where the kernel writes 10 or 14: every tag after the first of a descriptor block was read from the wrong place.
- A zip with a password that is none of the known ones said nothing and gave an empty timeline: it is an error now. Files of a zip keep their own time (the Linux parsers date a finding by it), and a file that could not be unpacked whole is reported.
- A VMDK that is a snapshot delta is refused with the reason (read alone it is mostly zeros); a compressed grain is read whole or is an error (one short read gave silent zeros).
- A deleted key under `Session Manager\Environment` is a CorProfiler finding, not Boot Execute: the longest location names it.

### The hunt and the output

- **Two panics on ordinary names ended the run before the CSV was written**: a profile or file name whose lowercase has another length in bytes (`İbrahim`, the Kelvin sign) in a command line, and a bare image name with a multi-byte character at its second byte (H1011). Both are fixed, a file name of an image set that is not ASCII no longer panics during discovery, and the hunt as a whole can no longer cost the timeline: if it fails, the CSV is written without hunt columns and the failure is a diagnostic.
- **The LSA rows never met their rules or their stock list**: they are `lsa_authentication_packages`, `lsa_security_packages`, `lsa_notification_packages`, and the hunt looked for `lsa_packages`. The 32-bit AppInit_DLLs row is now a DLL technique as well.
- **A path that climbs is in no family**: `C:\Windows\System32\..\..\ProgramData\x.exe` was System32, `/usr/bin/../../tmp/x` was `/usr/bin`, and both passed as stock.
- A stock sudoers or cron line is matched where a line starts, not inside a longer word: `sysadmin ALL=(ALL) NOPASSWD:ALL` is not `admin ALL=(ALL) NOPASSWD:ALL`.
- H1011 (alternate data stream) no longer fires on a URL.
- The CSV is flushed before it is called written (a full disk left a truncated file and exit code 0), and rows of the same instant are always in the same order.
- `--csv-output` is described as what it is: the file to write.

## 0.5.5 (2026-11-25)

- **QCOW2 disk images are read.** The disks of KVM / libvirt, Proxmox, OpenStack and Nutanix AHV were not known as images. They are now read in place like any other virtual disk, by their content (a cloud image with no extension too): versions 2 and 3, any cluster size, clusters compressed with deflate or zstd, zero clusters, extended L2 entries. An overlay, as a snapshot leaves, holds only the changes: it is read together with its backing file, the whole chain, when the backing file is in the same folder (the path it had on the hypervisor does not matter); without it the image is reported as incomplete. Encrypted images (AES, LUKS), images with an external data file and QCOW version 1 are reported with the reason. Internal snapshots are not read: the disk is its current state.

## 0.5.4 (2026-11-20)

- **A disk image is recognised by its content, not only by its name.** A cloud snapshot with no extension (an Azure OS disk export, `snap-<host>_os_disk-<date>`) was taken for a hive and gave `ERR_WIN_HIVE_SIGNATURE` and an empty timeline. A file whose name is not an image's is now opened as one when its first 4 KiB or its last 512 bytes say so: EWF, VHD (footer at the start or, fixed, at the end), VHDX and VMDK sparse by their magic; a raw disk or volume by its GPT header, an MBR with a valid partition entry, an NTFS boot sector, an ext or XFS superblock or an LVM label. Files under 64 KiB, hives, event logs and later EWF segments (`.E02`…, which start with the same magic) are never taken for one. The content also chooses the reader, in the image pipeline and in `--carve`: a fixed VHD named `.dd` is read as a VHD, a raw disk named `.vhd` as raw, a VHDX by its magic whatever its name.
- **Cortex XDR online triage packages are recognised and rebuilt as the tree of the host.** The zip the console offers after a triage (one folder per collector, raw files under made-up names, `manifest.json` saying where each was) was read as a generic archive: every collector zip became a host of its own and whatever is known by its path (cron, sudoers, spool) was not found. Each file is now put back at its real path, with the modification time the triage's own listing (`bodyfile.csv`) has for it, and the package is one host, named by the `host_name` column of its tables. A file the listing does not name carries no time: its findings come out with an empty timestamp, not the moment it was unpacked. Tested on Linux packages.
- The banner said `Faramir v0.5.0` whatever the version: it was written by hand in `src/main.rs`. It now prints the crate's version.
- **`hunt_score` is one quantity in the four tools: the share of normal rows that show at least this.** The statistical test contributed `−10·log10(q)`, and the q-value is not that quantity: it is corrected for every row put to the test, so a tested row read an order of magnitude lower than a rule that said the same thing, and in a timeline that mixes the tools the tests' findings sat under the rules' noise. The test now contributes its p-value, the share of the technique's reference rows at least as unusual, which is what a rule's points are on its clean reference. `significant` is still decided on q. The test and the rules of a row no longer add (they often read the same fact, a rare folder or name): the row takes the stronger of the two; rules still add among themselves. On a lab triage with `--baseline`, one row moves from 10 to 19 and no state changes. masstin `docs/csv-format.md` has the convention.

## 0.5.3 (2026-11-12)

- `--version` prints the crate's version: it was written by hand in `src/main.rs` and the 0.5.2 binaries still said 0.5.1.

## 0.5.2 (2026-11-12)

- **Transaction logs are applied by the regf specification's rule** (new format, note 7): recovery starts at the log entry whose sequence equals the log's own base block primary sequence, when that is not less than the hive's secondary sequence, with no upper bound. A hive copied while it was being written (a live system, a shadow copy) had its logs refused as a gap, so every change of the last hour was missing. On the 2026-11-10 RangeForge lab the planted Run value `Updater` in SOFTWARE (hive 1126/1125, logs from 1133 and 1144) is now found.
- New **3051 `ERR_WIN_TX_LOG_AHEAD`** (warning) names the writes no log holds; a gap now means a log whose entries miss its own start.
- Tests: a log starting later is applied, one missing its own start is not, a base block older than the hive is stale.

## 0.5.1 (2026-11-09)

- **`--jobs` defaults to every thread the system gives the process**, not four: `std::thread::available_parallelism`, which honours affinity masks and container quotas, and never more workers than targets. The cap of four was a guess at a memory budget that cannot be known before a host is opened (a worker costs the replayed dirty hives of its host while it is on it), so it was holding a 16-core machine with 32 GB to four workers; the knob for a machine short of RAM, or reading several images from one mechanical disk, is `--jobs N`. The CSV does not depend on the number. Tests: `src/jobs.rs` (the default is the parallelism reported), `tests/test_jobs_cli.rs` (the workers line names it).

## 0.5.0 (2026-11-09)

### `--jobs`: targets analysed side by side, the CSV unchanged

- **Disk images, triage archives, directories and files are analysed on worker threads**, `--jobs N` of them (default, and 0: the cores available, at most 4; 1 is the sequential run). Each target is analysed by exactly the code that analysed it before, on whatever thread is free; its rows are kept in the slot of the target and the slots are concatenated in the order the targets were found, so the CSV is byte for byte the one the sequential run writes and the hunt sees the same rows in the same order. `src/jobs.rs`.
- **Diagnostics keep their count and their order.** The sink is per thread: a worker drains its own when a target is done and hands the list back with the rows; the main thread absorbs the lists in target order, so the summary line is the same with one worker or eight. Quiet and verbose are process-wide now (a worker used to start with both off).
- **A panic on one target does not take the others down and is never silent.** The worker catches it, hands back the message and the diagnostics the target had recorded, picks up the next target; the main thread records **6004 `ERR_CLI_WORKER_PANIC`** naming the target, writes the CSV with every other target's rows and exits with code 2.
- Memory is per worker: the live analysis of a target needs the replayed dirty hives of its host, the carving of an image its carved hives too, and N workers need N times that. Measured on a folder of five targets (three copies of the carving-lab VHD, the Ubuntu ext4 image, the UAC triage; 545 MB): live analysis 5.7 s to 3.5 s with 4 workers, peak working set 24 MB to 25 MB; with `--carve` 7.5 s to 4.5 s, peak 51 MB to 132 MB. The gain is bounded by the longest target; a folder of many similar hosts gets close to the worker count. The console lines of targets running at the same time interleave (each line whole); `--jobs 1` gives the sequential console.
- Tests: `src/jobs.rs` (results in target order whatever finishes first, every target exactly once, zero and too many workers, a panicking target reported in its slot with the diagnostics recorded before it while the rest complete, a worker's thread-local state is its own); `tests/test_jobs_cli.rs` (three Windows hosts and a Linux triage through the binary with `--jobs 1`, 2, 4, 0 and 16: the CSV byte for byte, the events, hunt and diagnostics lines the same; the default says how many workers only when there is more than one target; `--silent` prints nothing and changes nothing; a non-evidence directory in the middle changes nothing; 6004 in the catalogue).

### Clean hives are memory-mapped: the Windows techniques run ten times faster on the same memory

- **A clean hive is read through a memory map** (`memmap2`) instead of a buffered file. The 55 techniques seek through a hive thousands of times; through `BufReader` every seek threw the buffer away and became a system call, through the map it is a memory read. Nothing is loaded up front: the operating system brings each 4 KiB page in the first time a technique touches it and drops pages again under memory pressure, so a machine with little RAM is no worse off than before and a 500 MB SOFTWARE costs no resident memory beyond the pages in use. Measured against the 0.4.0 binary on the carving-lab VHD: live analysis 5.6 s of CPU to 0.5 s, with `--carve` 15.7 s to 1.3 s, peak working set 48 MB to 49 MB; the Linux samples do not change (no hives). The CSVs are identical byte for byte, except the rows whose `timestamp` and temporary path already changed from run to run before (startup folder, GPO script, forced extension: see the pending note in the 0.4.0 entry).
- **A dirty hive costs its size once, not twice.** The replayed copy is all the techniques read; the on-disk bytes and the transaction logs are released before the hive is parsed, where they used to live for the whole analysis of the host.
- When a hive cannot be mapped, **3050 `ERR_WIN_HIVE_MAP`** (warning) is recorded and the hive is read through the buffered file as before: same bytes, same result, slower. A missing or unreadable hive is still 3001.
- Tests: `tests/test_hive_mmap.rs` (a readable hive is mapped; the map and the buffered file return the same bytes at every offset the techniques land on; the techniques find the same values through the map; an empty file maps to nothing and a missing one is an open error), 3050 in the catalogue and the dense-range check.

## 0.4.0 (2026-11-05)

### Faramir's own header: 19 columns in masstin's verticals, nothing dropped

- **The header is faramir's.** `timestamp,computer,artifact,event_id,state,target_username,reserved_1,processname,reserved_2,subject_username,reserved_3,pid,commandline,source_file` and the shared tail. Same width as masstin's timeline and the same verticals (`timestamp` under `time_created`, `artifact` under `event_type`, `commandline` under `detail`, `source_file` under `log_filename`, `target_username`/`subject_username` under the user columns), but each column named for what faramir puts in it, so the file is readable on its own and a case tool can tell the two tools apart by the header. The three verticals persistence has nothing for (`target_domain_name`, `src_ip`, `subject_domain_name`) are `reserved_1..3`, always empty. The earlier build of this tail copied masstin's header name for name; that is gone.
- **Nothing the event carries is dropped any more.** `state` (`live`, `deleted`, `removed_since_vss`, `carved`, `carved_deleted`, `previous_version`), `processname` (the image name) and `pid` (the process id of a running-process row) now have their own columns; the previous layout left them out.
- **`source_file` is the file the entry was read from, relative to the evidence, and the key inside it**, the equivalent of masstin's `log_filename`: `/etc/cron.d/e2scrub_all`, `/home/bob/.ssh/authorized_keys`, `/lib/systemd/system/nginx.service`, `partition_0\Users\bob_NTUSER.DAT:deleted key Software\Microsoft\Windows\CurrentVersion\Run`, `VSS snapshot created …, gone from live volume: partition_0_vss_0\Users\mallory_NTUSER.DAT`. On Windows the engine already stamped every finding with its origin file and never wrote it; on Linux the column used to hold the daemon's name (`crond`, `systemd`, `sshd`…), which `artifact` already says. The extraction folder of a disk image (`…\Temp\faramir_img_<pid>_0\…`) no longer appears in the column: paths are relative to the evidence root, as the Linux parsers always wrote them.
- **The file name leaves `commandline`.** `System Cron: … (File: /etc/cron.d/x)` is `System Cron: …`, `Sudoers [90-cloud-init-users line 4]: …` is `Sudoers [line 4]: …` (same for PAM, APT, udev, modprobe and the modules file); the file, now with its full path where the old text had the base name only, is in `source_file`. Line numbers stay. The hunt's identity reads the command alone, so the clean reference and `--known-good` CSVs match as before; the hunt's location check for packaged systemd units now sees the unit's path (a unit under `/etc/systemd/system` is no longer called packaged; it stays `habitual` when the clean reference carries it).
- Measured on the samples against the previous build: Ubuntu triage, 767 rows, every event column other than `commandline` identical, `hunt` and `hunt_score` identical on every row, `commandline` changed only by the file-name removal (462 rows); carving-lab image, 10 rows, same states and scores, and no temporary path left in `source_file`.
- `src/hunt/clean/windows.csv` and `linux.csv` are compiled into the binary and were ignored by `.gitignore` (`*.csv`): a fresh clone did not build. They are tracked now.

### A clean host vouches by identity; four emitters fixed; measured on clean and planted hosts

- **The clean reference is built in** (`src/hunt/clean/windows.csv`, `linux.csv`, written by `scripts/measure_clean.py` from the two clean lab hosts of the reference: 861 Windows and 764 Linux entries, the lab's beacon and the collection's activity left out). An entry a clean host carries, like one in a `--known-good` CSV, is `habitual` whatever its rules say: the rules keep their clause, add no points, give no state, and a deleted or carved state no longer forces `candidate` on it. Matching is by the same identity as before, now also with version folders neutralised (`\Platform\4.18.26100.4-0\` is `\Platform\<ver>\`). The stock pattern lists keep their weaker meaning (a high rule overrides them). `hunt_why` says `on the clean reference hosts`; the summary line counts them apart from `known-good`.
- **Four emitters wrote a label where the hunt reads what runs.** Office add-ins (`detail` was `ProgID (FriendlyName) -> dll`, read as an alternate data stream; now the dll or manifest, the label in `log_filename`), AeDebug (`AutoExclusionList\DWM.exe = 1` was reported as a debugger; subkeys now yield `Debugger` values only), IFEO (`log_filename` repeated the debugger instead of naming the hijacked image; now `…\Image File Execution Options\sethc.exe\Debugger`), scheduled tasks (TaskCache rows carried the task's path, read as an image in the drive root or as an obfuscated payload; they now carry the command of the task's XML when the Tasks folder is in the evidence, and XML files in folders under `Tasks`, where most Microsoft tasks live, are now read; a TaskCache row whose XML is absent keeps the path and runs nothing for the rules).
- **Measured.** Two clean Windows Server 2016 hosts: from 6 `significant` and 19 `candidate` each to none but the lab's own beacon task on the member server. Clean Ubuntu 22.04: one `candidate`, the lab's own sudoers line. Out of sample (reference from one host, the other judged): one `candidate`, a DC-only deleted policy script. Planted domain controller (`scripts/lab/plant.ps1`): Eight of the nine came out flagged, seven `significant` and the service `candidate`, nine rows in all and not one of them unplanted; the miss is the WMI event consumer, a technique faramir does not read yet (caarea sees what it launches).

### Fixed

- **The hunt reads what runs.** Services, service DLLs, TaskCache tasks, App Paths, the Startup folder, Group Policy extension DLLs, AeDebug, WER, Winlogon Shell and Userinit, Explorer Load, the CHM helper, AppCertDlls and the cmd AutoRun put a label in `detail` (`ServiceDlls`, `Startup Folder`, `Scheduled Task`, the service's display name) and the command in `log_filename`, so the hunt, which reads `detail`, judged the label. `detail` now carries the command, image, DLL or value and `log_filename` the key or file it was found in (`Services\Spooler (Print Spooler)`, `Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`), as the column table always said. On a clean Server 2016 the old layout made the alternate-data-stream rule fire on 272 of 502 services, the `,-1000` of a MUI display name taken for a stream; it fires on none now, and 1,502 of the 2,004 rows of two clean hosts match the stock lists instead of 43.

### Hunting: every row gets masstin's analysis tail

- **One CSV, 19 columns, as wide as masstin's timeline** (the header is faramir's own, see above): 14 event columns in masstin's verticals and the analysis tail `hunt`, `hunt_score`, `hunt_why`, `verdict`, `notes`. Quoting is masstin's: an empty event field is `""`, a value is quoted only when it holds a comma, a quote or a line break, the tail is bare when empty.
- **The tail follows the convention shared by masstin, caarea, faramir and allymacb** (masstin `docs/csv-format.md`, "The same tail in caarea, faramir and allymacb"). `hunt` takes six words only: `significant`, `candidate`, `habitual`, `not_evaluated`, `baseline` or empty. The state comes from the strongest evidence: a high rule writes `significant`, a medium rule `candidate`, a low rule leaves the statistical state as it is; when a test and a rule both speak, the stronger state wins. `suspicious` is the analyst's word, in `verdict`.
- **`hunt_why` names the source.** A rule's clause starts with its id and level, `rule H1001 (high): LOLBin fetching remote content [T1218]`; the test's clause and the rest are in words. Rules first, strongest first, clauses separated by `; `. A reader filters `hunt_why` on `rule ` for the catalogue, on its absence for the statistics.
- **`hunt_score` is masstin's rarity, 0 to 100.** The test contributes −10·log10(q); every rule that fired adds its points in the same unit, measured per rule and per system on clean reference hosts, never chosen by level (`src/hunt/measured.rs`: two Windows Server 2016 lab hosts, 2,003 rows; an Ubuntu lab host, 761 rows); a pattern that never fired gets the bound the reference gives, 33 on Windows and 29 on Linux; a rule measured below 10 points is noise on that system and gives neither state nor points; contributions add, capped at 100; `habitual` and `baseline` rows are 0.
- **Two engines.** A rule catalogue (`src/hunt/rules.rs`, `H1xxx` Windows, `H2xxx` Linux, `H3xxx` both) of what known-bad persistence looks like, calibrated against real stock Ubuntu and Windows rows (no high rule fires on a stock host), and the stock lists of what Windows, Debian, Ubuntu and RHEL ship with; and masstin's statistical test applied to persistence rows: conformal p-value against the run's own reference rows, Benjamini-Hochberg across the run at `--alpha` (default 0.05).
- **Switches.** `--baseline <date>` (alias `--investigation-from`): rows before it are the reference, rows after it are put to the test. `--alpha <q>`. `--no-hunt` leaves the three hunt columns empty. `--known-good <CSV>` (repeatable) counts a clean host's entries as known good. `--carry-marks <CSV>` (repeatable) copies the analyst's `verdict` and `notes` from an earlier CSV onto every row with the same 14 event columns (masstin's row hash).
- **Error codes 7001–7014, category HUNT**, in the catalogue and the diagnostics summary: invalid baseline or alpha, known-good and carry-marks files that cannot be read or are not a timeline, unparseable timestamps, single host without baseline, techniques without reference rows, rows after the baseline, hunt disabled, hunt summary.
- Tests: `tests/test_hunt.rs` (CLI, header byte for byte, 19 columns, every rule has a row that fires it, stock rows never flagged, classic attacks always flagged, the words and the shape of `hunt_why`) plus unit tests in every hunt module.
