[← faramir](../README.md)

# Using faramir from the command line

<p align="center"><img src="demo.svg" alt="Faramir processing a Cortex XDR offline collector package" width="100%"></p>

A Cortex XDR offline-collector package with four dirty hives. The transaction logs sit in other `entry_` folders; Faramir locates them, matches each one to its hive, replays them, and then recovers a deleted Run value the attacker had cleaned up.

## Options

```
faramir [OPTIONS] [ACTION]
```

| Option | Description |
|---|---|
| `-d, --directory <DIR>` | Directory to process: mounted volume, extracted collection, folder of images or packages. Repeatable. |
| `-f, --file <FILE>` | File to process: disk image, archive, single hive or Linux artifact. Repeatable. |
| `-o, --output <FILE>` | The CSV the timeline is written to. Default `faramir.output.csv` in the current folder (with `--case`: `<CASE>.csv` beside the case). A folder that exists is the folder to write that file in. A file already there is **replaced**: when it is a faramir timeline with verdicts or notes, they are carried onto the same rows of the new one as `--carry-marks` does, and the run says so; when some are of rows the new timeline does not have, how many is said (`ERR_HUNT_MARKS_LOADED`, 7013) and they are kept in the one file of the timeline (its `marks_left` part, see [One file, and where it is](cases.md#one-file-and-where-it-is)) until a run has the row again; no `.bak` is written. Whether the file can be written is checked before the evidence is read (`ERR_OUT_CSV_WRITE`, 5002). |
| `--verbose` | Also print informational diagnostics (companion files skipped, logs matched outside the hive folder, hives rebuilt). |
| `--silent` | No console output. |
| `--carve` | Also scan the raw bytes of every disk image, and of any `-f` file that is not a hive, for registry hives, and for event log chunks that are in no log any more (their persistence events: services, tasks, WMI subscriptions), for hive bins and `$MFT` records that are on their own, and in the free space for the text of Linux units, crontabs and SSH keys. Reads the whole image, so it is opt-in. Findings are tagged `carved`. |
| `--carve-unallocated` | Carve as `--carve` does, reading only the bytes that belong to no file (NTFS `$Bitmap`, ext block bitmaps, what is outside every volume). Quicker; leaves out what lies inside files (the pagefile, what a shadow copy keeps). Implies `--carve`. |
| `--baseline <DATE>` | Rows written before the date are what the machine looked like when it was trusted (`baseline`); rows after it are tested against them and are `candidate` when nothing else is said about them. `YYYY-MM-DD`, optionally with `HH:MM[:SS]`. `--investigation-from`, masstin's name for it, is an alias. `--baseline none`: no baseline date; with `--case`, the one the case remembers is forgotten. |
| `--known-good <CSV>` | A faramir CSV from a clean host (this layout, the ten-column one of 0.3, or just `artifact,commandline`; masstin's `event_type,detail` are read as the same columns): its entries are vouched for on every host, `habitual` whatever their rules say (user names, SIDs, GUIDs, drive letters and version folders are neutralised). The two clean lab hosts of the reference are built in the same way (`src/hunt/clean/`). Repeatable. `--known-good none`: no such file; with `--case`, the ones the case remembers are forgotten. |
| `--alpha <ALPHA>` | False-discovery rate of the statistical test, the share of `significant` rows allowed to be false alarms. A number above 0 and below 1 (0, 1 and anything outside are refused: `ERR_HUNT_ALPHA_INVALID`, 7002). Default `0.05`; a smaller number calls fewer rows `significant`. With `--case` it is remembered. |
| `--carry-marks <CSV>` | An earlier faramir CSV of the same evidence: its `verdict` and `notes` are copied onto every row with the same 14 event columns (the row hash masstin's `--carry-marks` uses, computed over faramir's columns), so marking is not lost when the evidence is parsed again. Repeatable. |
| `--no-hunt` | Leave `hunt`, `hunt_score` and `hunt_why` empty. |
| `--rule <ID=SETTING>` | Tell the hunt about one rule: `H1002=off` (not run: no clause, no points, no state), `H1027=high`, `=medium`, `=low` (the state that level gives), `=default` (back to the catalogue), `none` (every setting forgotten). Repeatable. With `--case` the settings are kept with the case and the hunt runs again over its rows. The points of a rule cannot be set: they are measured. See [Why a row has its score](#why-a-row-has-its-score). |
| `--rules` | List the rules and exit: id, level, what it is set to (with `--case`, what the case keeps), its points on Windows and on Linux, ATT&CK technique, title. |
| `--why <ROW>` | With `--case`: why that row of the timeline has its `hunt_score`, and exit. Each rule that fired with the points it added, the rules that count once, what the statistical test gave, how the score comes out. Before them the row itself, and under `decoded:` what its command carries encoded when it does (PowerShell's `-EncodedCommand`, `FromBase64String`, `base64 -d`). |
| `--rows` | With `--case`: the rows of its timeline as a table, and exit. `ROW` is the number `--why`, `--mark` and `--live-remove` take. Narrowed by `--filter`, `--search`, `--view`; `--by-score` orders them. See [Working a case from the command line](#working-a-case-from-the-command-line). |
| `--export <CSV>` | With `--case`: the rows shown, written as a timeline (the same 19 columns), and exit. |
| `--summary` | With `--case`: the figures of the case and exit: by what the hunt said, by host, technique, state, user, score and day. |
| `--filter <PART>` | Narrow the rows the options above and below work on. Repeatable. `host=`, `technique=`, `found=`, `user=`, `system=`, `hunt=`, `score=N` or `N-M`, `hosts=N`, `N-M` or `N+` (the entry is on that many hosts of the case), `hour=sat,03`, `contains=COLUMN:TEXT`, `not-contains=COLUMN:TEXT`, `from=`, `to=`, `not-host=`, `not-technique=`, `marked`, `gone`. The parts `--ui-filter` takes. `host=` and `technique=` take the name exactly as the timeline has it, capitals included (`host=WS01` is not `host=ws01`); `contains=` and `--search` do not mind the case. |
| `--search <WORDS>` | Narrow the rows to the ones that hold every word, in any case. |
| `--view <NAME>` | Narrow the rows by a view of the case or one every case has (`--views`). |
| `--by-score` | The rows by what the hunt said and their score, highest first. |
| `--mark <ROWS>` | With `--case`: mark rows (`12`, `3,7,10-12`, or `shown` for the rows the filter lets through) with `--verdict` and `--note`, and exit. |
| `--verdict <VERDICT>` | With `--mark`: `suspicious`, `confirmed`, `benign`, or `none` to take it off. |
| `--note <TEXT>` | With `--mark`: the note of the rows; an empty text takes it off. |
| `--notes` | With `--case`: print the notes of the case, and exit. |
| `--set-notes <TEXT>` | With `--case`: write the notes of the case (an empty text takes them off), and exit. |
| `--views` | With `--case`: list the views, each with the options that ask the same, and exit. |
| `--save-view <NAME>` | With `--case`: keep what `--filter`, `--search`, `--view` and `--by-score` ask for under a name, and exit. |
| `--delete-view <NAME>` | With `--case`: forget a view kept in the case, and exit. |
| `--to-agentc00pr <FOLDER>` | With `--case`: take its timeline into the case of agentc00pr in that folder (made when it is not one yet; `--agentc00pr-name` names it) and open agentc00pr's window on it, on the rows shown when a filter is given. |
| `--jobs <N>` | Targets (disk images, triage archives, directories, files) analysed at the same time, each on its own thread. Default, and 0: every thread the system gives the process (the logical cores, less any affinity or container limit), never more than there are targets. `1` is the sequential run. The rows come back in the order the targets were found, so the CSV is byte for byte the same whatever `N`; the console lines of targets running at the same time interleave. Each job needs about the memory of the largest dirty hive of its host while it is on it, and N images read at once from one mechanical disk get in each other's way: on a machine short of RAM, or with the images on one spinning disk, give a lower `N`. |
| `--agentc00pr-name <NAME>` | With `--to-agentc00pr` and a folder that is not a case of agentc00pr yet: the name of the new case (the name of the folder when not given). |
| `--temp <DIR>` | Folder for the temporary files of the run (what is copied out of the evidence to be read). Default: the system's temporary folder, or `faramir-temp` beside the timeline when the system's disk is short of room. The same as `FARAMIR_TEMP`. See [What a run takes from the machine](#what-a-run-takes-from-the-machine). |
| `--explain <TECHNIQUE>` | Explain a persistence technique and exit: the mechanism in short with an example, then where it is configured, what is written there, when it runs and as whom. `--explain list` names them all. The name is the `artifact` of a timeline (`windows:persistence:windows_service`) or words (`windows service`). Nothing is read. |
| `--case <CASE>` | Work on a case: the file `<CASE>.faramir` remembers the evidence given so far, the rows of each piece and how the timeline is hunted, and the timeline is `<CASE>.csv` beside it (or where `-o` says). Evidence given with `-d` / `-f` is added; only what was not read yet is read. See [Cases](cases.md). |
| `--timeline <CSV>` | Work on a timeline that was written without a case (`-o`, or by agentc00pr). It takes the place of `--case` for the options that read no evidence: `--rows`, `--summary`, `--export`, `--filter`, `--search`, `--view`, `--by-score`, `--mark`, `--why`, `--notes`, `--set-notes`, `--views`, `--save-view`, `--delete-view`, `--to-agentc00pr`, `--state`, `--state-part`. Given alone, it prints the rows. What is kept goes in one file: `BASE.faramir` next to the timeline, or the `case.agentc00pr` of the agentc00pr case the timeline is in (then nothing is written next to the timeline). Not with `--case`, evidence or the options of a run. See [One file, and where it is](cases.md#one-file-and-where-it-is). |
| `--state` | With `--case` or `--timeline`: which file faramir keeps what it remembers in, why that one (inside an agentc00pr case or not), and one line for each part kept (`settings`, `evidence` with its size, `last_run`, `views`, `notes`, `window`, `marks_left`, `agentc00pr`, and parts another version wrote), and exit. Nothing is written. |
| `--state-part <PART>` | With `--case` or `--timeline`, and `--state-to`: write one part of what is kept, as JSON, to the file `--state-to` names, and exit. `PART` is a name `--state` prints, or `all`. A part that is not kept is refused and the ones that are kept are listed (`ERR_CASE_STATE_PART`, 8021). |
| `--state-to <FILE>` | The file `--state-part` writes to. A file already there is replaced; it cannot be the case, its timeline or the file the state is kept in. |
| `--remove <EVIDENCE>` | With `--case`: take a piece of evidence, and its rows, out of the case. Named by its path, or by its file name when one piece alone has it. Repeatable. The evidence itself is not touched. |
| `--reanalyse` | With `--case`: read every piece of evidence of the case again, not only the new ones. |
| `--no-carve` | With `--case`: stop carving (undoes a `--carve` the case remembers). Not with `--carve` or `--carve-unallocated`. A case remembers `--carve`; `--carve-unallocated` counts for the run it is given to, which reads again what was not carved, and is not remembered. |
| `--hunt` | With `--case`: hunt again (undoes a `--no-hunt` the case remembers). |
| `--progress-json` | With `--case`: what the run is doing, one JSON object a line on standard output (`start`, `inventory`, `target_start`, `target_done`, `evidence_done`, `hunting`, `hunt`, `written`, `end`, and the steps of the reading and of the carving); nothing else is printed there. `inventory` comes once for each piece of evidence, before it is read: `evidence` (its path), `images`, `archives`, `folders` and `files` (what was found under it, by name), `left_out` (what was not taken, each with `name` and `why`), `truncated` (why the folder was not walked whole, or null), `files_seen` and `folders_seen`. `written` has `marks` (rows of earlier timelines with a verdict or notes) and `marks_unmatched` (the ones among them that are of no row of the new timeline). See [Cases](cases.md). |
| `--live` | Read this machine (Windows, as administrator): what faramir reads is copied out of a shadow copy of the system drive and read as evidence. See [This machine](#this-machine---live). |
| `--live-remove <ROW>` | With `--case`: the plan to remove from this machine the entry of that row, read with `--live` on this machine. Nothing is changed without `--yes`. See [Removing an entry from this machine](#removing-an-entry-from-this-machine). |
| `--yes` | With `--live-remove`: do it. |
| `--ui` | Open the window; its own options (`--ui-…`) are only taken with it. See [The window](window.md). |
| `--source-evidence <DIR>`, `--csv-output <FILE>` | Legacy Boromir flags, still accepted: a directory to process (as `-d`) and the CSV to write (as `-o`, which wins when both are given). |
| `[ACTION]` | What is looked for. `all` (default): every technique, of Windows and of Linux. Any `get-*` technique from the tables below looks for that one alone; `get-deleted-persistence` is what the registry no longer has, `get-linux-persistence` everything of Linux. With `--case` the action counts for the evidence read in that run; the case does not remember it. |

Options that would be taken and not done are refused, with the two of them named: the options that print one thing and exit (`--explain`, `--rules`, `--why`) with evidence, with the options of a run or with each other; the work on a case that was read (`--rows`, `--export`, `--summary`, `--mark`, `--notes`, `--set-notes`, `--views`, `--save-view`, `--delete-view`, `--to-agentc00pr`, and `--filter`, `--search`, `--view`, `--by-score`) with evidence or with the options of a run (`-d`, `-f`, `-o`, `--baseline`, `--alpha`, `--known-good`, `--rule`, `--carve`, `--no-hunt`, `--carry-marks`, `--jobs`, `--temp`, `--progress-json`, `--remove`, `--reanalyse`, …); an option of the window without `--ui`. `--rules` still takes `--rule`, to show what it would set.

Every piece of evidence given with `-d` or `-f` must be there: one that is not ends a run without a case before anything is read (`ERR_CLI_PATH_NOT_FOUND`, 6003). In a case it is kept as failed, and the next run tries it again.

## What is found, and what is left out

Before anything is read, faramir says what it found under what it was given: how many disk images, packages, folders and files, and what it left out with why (an archive of a kind it does not open, a folder it could not list, a folder too large to walk whole). `--verbose` names each piece. A folder, a package or a file in which nothing is recognised (no disk image, no registry hive, no Windows or Linux tree) is an error, `ERR_ING_NOTHING_RECOGNISED`, and not a timeline with no rows that looks like a clean machine; a folder that is evidence and holds no persistence is still a success with 0 rows. At the end a run without a case says how many pieces were read and names the ones that were not, each with the code of its own error.

`-d E:\` on the root of a volume that is not the one Windows runs from is read as a folder: what is on the volume now. Its shadow copies are on the volume itself, which is read as a device: `-f \\.\E:` from an elevated prompt.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Done. The diagnostics of the run (stderr, and the summary line) say what was read in a degraded way. Without a case, a run in which some pieces were read and others were not also ends with 0: the timeline has the rows of the ones read, and the line `N piece(s) read, M left out or failed` and the lines under it name the others, each with the code of its error. |
| `1` | Also, without a case: nothing of what was given could be read. Nothing faramir reads was found under it (`ERR_ING_NOTHING_RECOGNISED`), or every piece failed (an image that cannot be opened, a package that cannot be unpacked). The timeline is written with its header alone. |
| `1` | It was understood and it failed: a case that cannot be opened (`ERR_CASE_UNREADABLE`) or written, a timeline that cannot be written (`ERR_OUT_CSV_WRITE`), no window in this build, `--live` without administrator rights or on a system that is not Windows, a removal refused (`ERR_LIVE_REMOVE_REFUSED`), agentc00pr not found. |
| `2` | The command line asks for what cannot be done as it is said, and nothing was read or written: an option that does not exist or two that do not go together, a value that is not one (`ERR_HUNT_BASELINE_INVALID`, `ERR_HUNT_ALPHA_INVALID`, `ERR_HUNT_RULE_INVALID`, `ERR_CASE_FILTER_INVALID`, `ERR_CASE_MARK_INVALID`, `ERR_CLI_EXPLAIN_UNKNOWN`), something named that is not there (a path, `ERR_CLI_PATH_NOT_FOUND`; a row, `ERR_HUNT_ROW_NOT_FOUND`; a view, `ERR_CASE_VIEW_NOT_FOUND`; a piece of evidence of the case, `ERR_CASE_EVIDENCE_UNKNOWN`), no evidence at all (`ERR_CLI_NO_TARGET`), an option of a case without `--case` (`ERR_CASE_FLAG_NEEDS_CASE`). |
| `2` | Also: the run ended and part of the evidence gave nothing. In a case, a piece that could not be read (it is kept as failed, the timeline is written with the rest, and the next run tries it again); without a case, a target whose analysis broke (`ERR_CLI_WORKER_PANIC`). The timeline is there: stderr and, with `--progress-json`, the `end` line (`ok`, `failed`) tell the two meanings of 2 apart. |

A script that only needs to know whether there is a timeline to read: 0, there is; 1, there is not; 2, read stderr.

## Examples

**A forensic image.** Partitions are found (MBR and GPT). On NTFS the registry, user hives and tasks are pulled out and every Volume Shadow Copy is processed too; on ext4 (plain or inside LVM) the cron, systemd, shell, SSH, sudo, PAM, udev and module configuration comes out with the host name from `/etc/hostname`. A disk that holds both gives two hosts:

```bash
faramir -f /cases/HRSERVER.E01 -o /cases/hrserver_persistence.csv
```

**A virtual disk** from a hypervisor export:

```bash
faramir -f /cases/DC01-flat.vmdk -o dc01.csv        # VMDK descriptor or extent
faramir -f /cases/FS02.vhdx -o fs02.csv             # dynamic VHDX
```

**A triage package.** The type and host name are detected from the package itself (for UAC, the `hostname.txt` it wrote, then its `/etc/hostname`, then the name of the package); nested zips are expanded:

```bash
faramir -f /cases/triage/WS01_20261028_120000.zip -o ws01.csv                                       # KAPE
faramir -f /cases/triage/Collection-SRV-DC01-2026-10-28T12_00_00Z.zip -o dc01.csv                   # Velociraptor
faramir -f /cases/triage/offline_collector_output_WS01_2026-10-28_12-00-00.zip -o ws01.csv          # Cortex XDR offline collector
faramir -d /cases/cortex-online/ -o hosts.csv                                                      # Cortex XDR online triages, one zip per host
faramir -f /cases/triage/uac-web01-linux-20261028120000.tar.gz -o web01.csv                         # UAC (Linux)
```

**A whole folder of evidence.** Every image and package under the folder is processed, each with its own host name:

```bash
faramir -d /cases/incident-4711/triages -o incident-4711.csv
```

**A mounted volume**, Windows or Linux:

```bash
faramir -d E:\ -o persistence.csv
faramir -d /mnt/suspect_root -o persistence.csv
```

**A single hive**, with its transaction logs next to it:

```bash
faramir -f /cases/SOFTWARE -o software.csv
faramir -f "/cases/bob_NTUSER.DAT" -o bob.csv
```

**One technique only:**

```bash
faramir -d /mnt/evidence/C get-run
faramir -d /mnt/evidence/C get-scheduled-tasks
faramir -f /cases/HRSERVER.E01 get-deleted-persistence
```

**Several hosts in one run**, then merge with a masstin timeline:

```bash
faramir -f ws01.zip -f ws02.zip -f srv-dc01.E01 -o persistence.csv
masstin -a parse-windows -d /cases/logs -o lateral.csv
tail -n +2 persistence.csv >> lateral.csv
```

**See what could and could not be read:**

```bash
faramir -f /cases/WS01.zip -o ws01.csv --verbose
```

**Carve what the file system no longer has.** The image is processed as usual, then its raw bytes are scanned for hives: old `RegBack` copies, deleted user profiles, pages of snapshots that were purged, hives sitting in a pagefile or a memory dump. Every technique runs on what comes out, and only what the live registry does not already show is added, tagged `carved`:

```bash
faramir -f /cases/HRSERVER.E01 -o hrserver.csv --carve
faramir -f /cases/pagefile.sys -o pagefile.csv --carve
faramir -f /cases/WS01.mem -o ws01_memory.csv --carve
```

## This machine (`--live`)

faramir also reads the Windows it is running on, as Autoruns does:

```
faramir --live -o this-machine.csv        (from a console started with "Run as administrator")
faramir --live --case office              (this machine as one more piece of a case)
faramir --live --ui                       (the window; it asks Windows for administrator rights)
```

A running Windows keeps its registry open, and nobody else may read it. So faramir asks Windows for a Volume Shadow Copy of the system drive (a frozen view of the volume, what a backup uses), copies out of it what it reads of a Windows volume (the registry with its logs, the scheduled tasks, the Startup folders, the event logs, the WMI repository, the BITS queue, the configuration of IIS with the copies IIS keeps of it, the browser profiles: what it takes out of a disk image), removes the shadow copy at once, reads its copy and removes that too. Nothing faramir reads is changed. The shadow copy and the copy use free room of the system drive while the reading lasts (on a drive that is full, Windows makes that room by dropping its oldest shadow copies: on a machine you mean to image, image first); the copy is kept under `%LOCALAPPDATA%\faramir\live` only while it is read. A run that was killed leaves it there, and the next `--live` removes it.

It needs administrator rights, because a shadow copy does. From the command line without them: `ERR_LIVE_NOT_ELEVATED` (9002). The window asks for them: Windows shows its prompt, and the window opens again reading. Windows refusing the copy (the service disabled, no room on the drive) is `ERR_LIVE_SNAPSHOT` (9003). On another system, `ERR_LIVE_UNSUPPORTED` (9001): on Linux, run faramir as root on the file system itself, `sudo faramir -d / -o timeline.csv`.

### Removing an entry from this machine

A row that `--live` read on this machine can be removed from it, as a right click in Autoruns does. In the window: right click on the row, **Remove from this computer…**. From the command line, by the number of the row in the timeline of the case (1 is the first row under the header):

```
faramir --case office --live-remove 212          (prints the plan; nothing is changed)
faramir --case office --live-remove 212 --yes    (does it)
```

faramir first finds the entry on the system as it is **now**, and says what it would do, step by step, each step the command an administrator would type:

```
Remove: the value Updater, which runs C:\Users\Public\u.exe
Found at: HKU\S-1-5-21-…-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater

Steps:
  1. reg export "HKU\S-1-5-21-…-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "…\removed\20261210-104000-registry_run_key\key.reg" /y /reg:64      (a copy, before anything is removed)
  2. reg delete "HKU\S-1-5-21-…-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "Updater" /f /reg:64

To put it back: reg import "…\key.reg"
```

What can be removed: a value of the Run, RunOnce and policy Run keys; a file of a Startup folder; a scheduled task; a service; a module, a handler and the keys of ASP.NET (`machineKey`) of the configuration of IIS (see below); and the registry entry of these techniques, under the keys each is read from and nowhere else: App Paths, Active Setup StubPath, COM Object Hijacking, COM TreatAs Redirect, Netsh Helper DLL, Shell Extension / BHO, ShellServiceObjectDelayLoad, Service Failure Command, Telemetry Controller Command, Disk Cleanup Handler, Application Shim Database, Image file execution options, Silent Process Exit Monitor, Command Processor AutoRun key, User Init Mpr Logon Script, Office Test DLL. What is deleted is the smallest thing that stops the entry: the value when the row is about a value (`StubPath`, `Debugger`, `MonitorProcess`, `FailureCommand`…), the key when the key is the entry (an App Paths program, a handler, a `TreatAs` or `InprocServer32` key of a user's class).

Four rules keep it safe:

- **Compared with the system as it is now.** The row says what the entry ran when the machine was read; faramir reads the entry again and removes it only if it still runs that. A Run value is looked for by what it runs, among the values the key has now. A registry value is read with `reg query` and its data compared; a key, by the values it has and those under it; an entry that names a class (`{CLSID}`), by the library that class loads now. A service, by its `ImagePath` in `HKLM\SYSTEM\CurrentControlSet\Services\<name>`. A task, by the actions of the XML that `schtasks /query /tn <name> /xml` gives: the command of the row must be one of them, or all of them. A Startup file, by its path. If the entry is not there, if what it runs has changed, or if two Run values match, nothing is planned (`ERR_LIVE_REMOVE_REFUSED`, 9004), and the refusal says what is there now. The plan shows what the entry runs now.
- **What Windows needs is refused, by what the system says and not by the row.** A service is refused when its `Type` in the registry is a driver's (1, 2, 8), when its `Start` is 0 or 1 (it starts with the boot), when its image is `svchost.exe`, or when its `ImagePath` or `ServiceDll` is under `System32` or `SysWOW64`: a service of Windows itself, to remove by hand if you are sure. A service is found by the exact name of its key; the display name a row adds after it is taken off only when no service has the whole text for a name and the service of the shorter name has that very display name. In the registry, a row is followed only below the keys its technique is read from, never to one of those keys itself, and no step deletes under `Winlogon`, `Session Manager` or `Control\Lsa`, a whole `Services\<name>` key, a whole `Run` key, or a key next to the root of a hive. A task under `\Microsoft\Windows\` is not refused: the plan warns that the tasks Windows came with are there.
- **Copied first.** A registry key is exported to a `.reg` file; a service, its whole key; a task, its XML as `schtasks /query /xml` gives it, to `task.xml` (a task Windows gives no XML of is refused, since it could not be put back); a Startup file is moved, not deleted. The copies go to `%LOCALAPPDATA%\faramir\live\removed\<date>-<technique>`, a folder made for that removal alone, with the plan beside them in `what-was-removed.txt` and, under it, each step as it was done or the one that failed. The plan says how to put it back: importing a `.reg` writes the whole key back as it was when it was copied (and a service needs a restart after it); `schtasks /create /tn <name> /xml task.xml` makes the task again. No step that deletes is done without its copy before it, and a step that fails stops the rest (`ERR_LIVE_REMOVE_FAILED`, 9005).
- **What can stop Windows is not removed at all.** Winlogon values, LSA packages, AppInit DLLs, boot execute, credential and network providers, Group Policy extensions and the like are refused with where they are, for a person to remove by hand.

**An entry of IIS** (`IIS Module`, `IIS Handler`, `IIS Machine Key`) is in a file: the configuration of the server (`applicationHost.config`) or the `web.config` of a site, whether its folder is under `inetpub` or not. faramir reads the file again, finds the entry by where it is declared and removes it only if it still runs what the row said. The file is copied whole to the backup folder, and the entry is taken out by `appcmd`, the tool of IIS, which writes the file as IIS reads it:

```
Remove: the IIS handler Thumb, which runs *.png -> System.Web.UI.PageHandlerFactory
Found at: C:\Sites\Shop\web.config: handlers\Thumb [path *.png, verb *]

Steps:
  1. copy "C:\Sites\Shop\web.config" "C:\Users\ana\AppData\Local\faramir\live\removed\20261214-095127-iis-handler\web.config"      (a copy, before anything is removed)
  2. %windir%\system32\inetsrv\appcmd.exe set config Portal/shop -section:system.webServer/handlers "/-[name='Thumb']"
```

`Portal/shop` is what IIS calls the folder of that `web.config`: faramir works it out from the sites, applications and virtual directories of the configuration of the server, and a `web.config` in a folder no site is served from is refused (it configures nothing). A native module is taken out of every list of modules that names it before it is taken out of the server, since IIS does not start a site whose list names a module that is not installed. The keys of ASP.NET are cleared (`appcmd clear config <site> -section:system.web/machineKey`): ASP.NET goes back to keys it generates by itself, so whoever holds the old keys can no longer sign what the site trusts; sessions and sign-ins made with the old keys stop being valid, and on a farm of several servers a new shared key is to be set instead (the plan says so). IIS takes the change at once and starts the application again by itself. To put an entry back, copy the file in the backup folder over the configuration: the whole file goes back as it was when it was copied. Refused, with where it is: an entry that is only in a copy of the history of IIS (it was removed already), an entry of the configuration of the .NET Framework (`machine.config` and the `web.config` beside it, which every site of the machine reads), keys written for the whole server, and a name with a character that would say something else to `appcmd` (a quote, a bracket, a comma).

Entries under HKLM, services, most tasks, the configuration of IIS and the Startup folder of all users need administrator rights; without them an entry may not be seen at all, and the refusal says so. The registry of a user who is not logged on is not loaded, and is not touched. The row stays in the timeline, with a note saying when it was removed and where the copies are, until the machine is read again.

In a case, this machine is read again each time `--live` is given: it is not what it was. What needs the raw disk is not in a live reading (the deleted files of the volume, `--carve`); the registry entries that were deleted are, since the hives hold them.

## Working a case from the command line

Everything the window does with a case that was read, the command line does too, on the same case file and the same timeline (`--case`), or on a timeline that has no case (`--timeline`): a mark made here is the one the window shows, and a view kept there is one `--view` takes. None of these options reads evidence or hunts again; each does its work and exits.

| In the window | On the command line |
|---|---|
| The table of the timeline, the search box, the Filter menu, the headers and the right click on a cell | `--rows` with `--filter`, `--search`, `--by-score` |
| A view picked in Views | `--view NAME` |
| Views: keep this one, forget it | `--save-view NAME`, `--delete-view NAME`, `--views` |
| A verdict or a note on a row | `--mark ROWS --verdict … --note …` |
| Notes | `--notes`, `--set-notes TEXT` |
| Overview, Chronicle, Explorer | `--summary` |
| Why this score? | `--why ROW` |
| The `decoded` field of the details of a row | `--why ROW` (under `decoded:`) |
| explain | `--explain TECHNIQUE` |
| Options of the case, Edit the rules… | `--baseline`, `--alpha`, `--known-good`, `--carve`, `--no-hunt`, `--rule`, `--rules` |
| Add files, Add a folder, read again, take a piece out | `-f`, `-d`, `--reanalyse`, `--remove` |
| This computer | `--live` |
| Remove from this computer… | `--live-remove ROW --yes` |
| in agentc00pr, agentc00pr | `--to-agentc00pr FOLDER` |
| Show timeline file, copy the row | `--export CSV` (or the timeline itself, beside the case) |
| Timelines opened without a case (`--ui-timeline`): their views, notes and how the window was left | `--timeline CSV` with the same options |
| Where it is all kept | `--state`, `--state-part PART --state-to FILE` |

Present (the slides) and About are for the eyes and have nothing to print; what a slide says of a technique is `--explain`.

```
faramir --case incident-4711 --summary
faramir --case incident-4711 --filter hunt=significant --by-score
faramir --case incident-4711 --filter technique="scheduled task" --filter not-contains=command:\windows\ --search powershell
faramir --case incident-4711 --why 2922
faramir --case incident-4711 --mark 2922 --verdict suspicious --note "task of no known product, ask the owner"
faramir --case incident-4711 --filter contains=command:sync.ps1 --mark shown --verdict confirmed
faramir --case incident-4711 --view "What I marked" --export marked.csv
faramir --case incident-4711 --filter hunt=significant --by-score --save-view "to review"
faramir --case incident-4711 --set-notes "Entry point: the task of 2026-06-06. Owner asked."
```

`--rows` prints one row a line: its number, time, host, what the hunt said, score, technique, state, user, verdict and the whole command.

```
 ROW  TIME (UTC)           HOST  HUNT         SCORE  TECHNIQUE       STATE  USER    VERDICT     COMMAND
2922  2026-06-06 02:59:02  WS01  significant     66  scheduled task  live   System  suspicious  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "D:\jobs\sync.ps1"
1 of 4,071 row(s)
```

The number of a row is its place in the timeline of the case, 1 for the first row under the header. It holds until the case is run again (`-f`, `-d`, `--reanalyse`, `--rule`): a run writes the timeline anew, so ask `--rows` again before marking. The marks themselves stay on their rows through a run.

`--filter` takes one part each time, and the parts add up; they are the ones the window writes on its chips and `--ui-filter` takes. `--views` writes every view as the options that ask the same, so a view kept in the window can be read, and repeated, here.

| Wrong | Error |
|---|---|
| A `--filter` that is no part of a filter | `ERR_CASE_FILTER_INVALID` (8008) |
| A `--mark` that names no row, a `--verdict` that is not one, a mark with neither verdict nor note | `ERR_CASE_MARK_INVALID` (8009) |
| A `--view` or `--delete-view` the case does not have | `ERR_CASE_VIEW_NOT_FOUND` (8010) |
| `--to-agentc00pr` without agentc00pr, or a timeline agentc00pr did not take | `ERR_CASE_AGENTC00PR` (8011) |
| A case with no timeline yet | `ERR_CASE_UNREADABLE` (8001) |
| Lines of the timeline without its 19 columns (cut short, a quote left open, edited by hand): a warning on stderr, the rows are read all the same with what is missing left empty, and the command goes on | `ERR_CASE_TIMELINE_ROWS` (8017) |
| The file of the agentc00pr case the timeline is in (`case.agentc00pr`) is not a JSON object, has no `agentc00pr_file` in it, or holds a `timelines`, an entry or a `faramir` object that is not an object. It is never written over, and no file is made next to the timeline instead; `--rows`, `--mark`, `--summary`, `--export` and `--why` say it on stderr and go on, what needs the file (`--notes`, `--views`, `--view`, `--save-view`…) is refused | `ERR_CASE_STATE_UNREADABLE` (8018) |
| What an older faramir left (`X.faramir.faramir`, a file next to a timeline of an agentc00pr case, faramir's key of a `NAME.agentc00pr`) did not read back the same once copied to its place, or could not be removed. Both are left as they are | `ERR_CASE_STATE_ADOPT` (8019) |
| Another program had the file locked for more than 5 seconds: nothing was written. Ask again | `ERR_CASE_STATE_BUSY` (8020) |
| `--state-part` names a part that is not kept (the parts kept are listed), nothing is kept yet, or `--state-to` cannot be written or names the case, its timeline or the state file | `ERR_CASE_STATE_PART` (8021) |
| The file that would keep this timeline keeps another one and there is no second name for it; or `--case` alone on a file that keeps a timeline no case wrote | `ERR_CASE_STATE_OTHER_TIMELINE` (8022) |
| The file cannot be written (a read-only folder, a full disk): reading still works, and nothing is left beside it | `ERR_CASE_WRITE_FAILED` (8002) |
| The rows of the evidence of a case kept in an agentc00pr case are not in its `cache` folder, or are of another writing of the case (the folder was deleted or replaced). A warning: the timeline and what is remembered are untouched, and the next run reads those pieces of evidence again | `ERR_CASE_ROWS_GONE` (8025) |
| The folder gives no file locks (a network share). A warning, said once: the writing is made and read back, but two programs saving in the same instant could lose a change | `ERR_CASE_STATE_NO_LOCK` (8026) |

Nothing is written when one of these is said: everything a command asks for is checked first (the filter, the view, the rows and the verdict of a mark, the name of a view to keep or to forget, that the case has a timeline when one is needed), and only then are the notes, the views and the marks written. `--set-notes "x" --mark 99999 --verdict benign` on a timeline of 50 rows writes no notes. These end with exit code 2, except the last two of the table (1): see [Exit codes](#exit-codes).

## Why a row has its score

The score of a row is not a black box: `--why ROW` lays it out, from the hunt columns of the row and nothing else (nothing is read or hunted again). ROW is the number of the row in the timeline of the case; 1 is the first row under the header.

```
faramir --case incident-4711 --why 12
```

```
Row 12 · 2026-06-07 02:59:50.731 · WS01 · windows:persistence:scheduled_task
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "D:\jobs\sync.ps1"

candidate, 66 point(s)

Rules that fired (points: how rare each is on clean Windows machines)
   +33  H1027 (medium)  Script run from a folder no program is installed in  [T1059]
   +33  H1002 (medium)  PowerShell with hidden window or policy bypass  [T1059.001]
  rules: 33 + 33 = 66

Statistical test: did not judge this row (it needs --baseline or several hosts, and a row put to it)

66 points, all from the rules: the statistical test did not judge this row.
```

A rule that reads the same fact as a heavier one (three rules that all say "it runs from AppData") is shown with `+0` and the reason; so is a rule that is noise on that system, and every rule of a row that is `habitual` or `baseline`, which is 0 whatever fired. When the statistical test spoke, its points are shown beside those of the rules, and the score is the larger of the two, never their sum. In the window: **Why this score?**, beside the score of the selected row.

`--rules` lists the catalogue with what each rule is worth, and `--rule` changes what the hunt does with one:

```
faramir --rules
faramir --case incident-4711 --rule H1002=off --rule H1027=high
faramir --case incident-4711 --rule H1027=default
faramir --case incident-4711 --rule none
faramir -d /cases/triage -o out.csv --rule H3013=off
```

| Setting | What it does |
|---|---|
| `off` | The rule is not run: it leaves no clause in `hunt_why`, adds no points and gives no state. |
| `high` | A row it fires on is `significant`. |
| `medium` | A row it fires on is `candidate`, unless the entry is stock or known good. |
| `low` | It adds its points and by itself changes no state a test or another rule gave. |
| `default` | The level the catalogue gives it. |

The level is yours to set because it is a claim about your network: a remote-management tool is a `candidate` in general and may be nothing where it is the one the helpdesk uses. The points are not: they are how rare the pattern is on clean machines, and a number typed in would stop meaning "one clean row in so many". A case keeps its settings in its `.faramir` file and says them at every hunt (`rules set: H1002=off H1027=high`); a row whose rule was given another level says both (`H1027 (high, medium by default)`). A rule that is not in the catalogue, or a level that is not one, is `ERR_HUNT_RULE_INVALID` (7015) and nothing is changed; a row the timeline does not have is `ERR_HUNT_ROW_NOT_FOUND` (7016).

## What a run takes from the machine

A run over many images should never be why a machine stops answering, so faramir is fast when there is plenty and patient when there is not.

| | What it does | To change it |
|---|---|---|
| Temporary disk | What is copied out of the evidence to be read goes to the system's temporary folder; beside the timeline (`faramir-temp`) when the system's disk has less than 20 GB free and the timeline's has twice as much. | `--temp <DIR>`, `FARAMIR_TEMP` |
| Its reserve | The disk keeps 2 GB free, or an eighth of a small disk. A target that would not leave them waits; after 10 minutes it is left out, said so, and in a case read by the next run. | `FARAMIR_TEMP_RESERVE_MB`, `FARAMIR_SPACE_WAIT_MIN` |
| Memory | While targets are running, another starts only with 1 GB free (an eighth of a small machine); otherwise it waits for them. One target always runs. | `FARAMIR_MEMORY_FLOOR_MB`, `FARAMIR_MEMORY_WAIT_MIN`, `--jobs` |
| Killed runs | Each run deletes the temporary folders of runs that are no longer there. | |

The timeline is the same whatever waited.
