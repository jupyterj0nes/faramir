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
| `-o, --output <FILE>` | Output CSV. Default `faramir.output.csv`. |
| `--verbose` | Also print informational diagnostics (companion files skipped, logs matched outside the hive folder, hives rebuilt). |
| `--silent` | No console output. |
| `--carve` | Also scan the raw bytes of every disk image, and of any `-f` file that is not a hive, for registry hives, and for event log chunks that are in no log any more (their persistence events: services, tasks, WMI subscriptions), for hive bins and `$MFT` records that are on their own, and in the free space for the text of Linux units, crontabs and SSH keys. Reads the whole image, so it is opt-in. Findings are tagged `carved`. |
| `--carve-unallocated` | Carve as `--carve` does, reading only the bytes that belong to no file (NTFS `$Bitmap`, ext block bitmaps, what is outside every volume). Quicker; leaves out what lies inside files (the pagefile, what a shadow copy keeps). Implies `--carve`. |
| `--baseline <DATE>` | Rows written before the date are what the machine looked like when it was trusted (`baseline`); rows after it are tested against them and are `candidate` when nothing else is said about them. `YYYY-MM-DD`, optionally with `HH:MM[:SS]`. `--investigation-from`, masstin's name for it, is an alias. |
| `--known-good <CSV>` | A faramir CSV from a clean host (this layout, the ten-column one of 0.3, or just `artifact,commandline`; masstin's `event_type,detail` are read as the same columns): its entries are vouched for on every host, `habitual` whatever their rules say (user names, SIDs, GUIDs, drive letters and version folders are neutralised). The two clean lab hosts of the reference are built in the same way (`src/hunt/clean/`). Repeatable. |
| `--alpha <ALPHA>` | False-discovery rate of the statistical test, the share of `significant` rows allowed to be false alarms. Default `0.05`. |
| `--carry-marks <CSV>` | An earlier faramir CSV of the same evidence: its `verdict` and `notes` are copied onto every row with the same 14 event columns (the row hash masstin's `--carry-marks` uses, computed over faramir's columns), so marking is not lost when the evidence is parsed again. Repeatable. |
| `--no-hunt` | Leave `hunt`, `hunt_score` and `hunt_why` empty. |
| `--rule <ID=SETTING>` | Tell the hunt about one rule: `H1002=off` (not run: no clause, no points, no state), `H1027=high`, `=medium`, `=low` (the state that level gives), `=default` (back to the catalogue), `none` (every setting forgotten). Repeatable. With `--case` the settings are kept with the case and the hunt runs again over its rows. The points of a rule cannot be set: they are measured. See [Why a row has its score](#why-a-row-has-its-score). |
| `--rules` | List the rules and exit: id, level, what it is set to (with `--case`, what the case keeps), its points on Windows and on Linux, ATT&CK technique, title. |
| `--why <ROW>` | With `--case`: why that row of the timeline has its `hunt_score`, and exit. Each rule that fired with the points it added, the rules that count once, what the statistical test gave, how the score comes out. |
| `--rows` | With `--case`: the rows of its timeline as a table, and exit. `ROW` is the number `--why`, `--mark` and `--live-remove` take. Narrowed by `--filter`, `--search`, `--view`; `--by-score` orders them. See [Working a case from the command line](#working-a-case-from-the-command-line). |
| `--export <CSV>` | With `--case`: the rows shown, written as a timeline (the same 19 columns), and exit. |
| `--summary` | With `--case`: the figures of the case and exit: by what the hunt said, by host, technique, state, user, score and day. |
| `--filter <PART>` | Narrow the rows the options above and below work on. Repeatable. `host=`, `technique=`, `found=`, `user=`, `system=`, `hunt=`, `score=N` or `N-M`, `hour=sat,03`, `contains=COLUMN:TEXT`, `not-contains=COLUMN:TEXT`, `from=`, `to=`, `not-host=`, `not-technique=`, `marked`, `gone`. The parts `--ui-filter` takes. |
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
| `--source-evidence <DIR>`, `--csv-output <DIR>` | Legacy Boromir flags, still accepted. |
| `[ACTION]` | `all` (default), any `get-*` technique from the tables below, `get-deleted-persistence`, `get-linux-persistence`. |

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

**A triage package.** The type and host name are detected from the package itself; nested zips are expanded:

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

A running Windows keeps its registry open, and nobody else may read it. So faramir asks Windows for a Volume Shadow Copy of the system drive (a frozen view of the volume, what a backup uses), copies out of it what it reads of a Windows volume (the registry with its logs, the scheduled tasks, the Startup folders, the event logs, the WMI repository, the BITS queue, the browser profiles: what it takes out of a disk image), removes the shadow copy at once, reads its copy and removes that too. Nothing on the drive is changed; the copy is kept under `%LOCALAPPDATA%\faramir\live` only while it is read. A run that was killed leaves it there, and the next `--live` removes it.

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

Three rules keep it safe:

- **Found exactly once, now.** A Run value is looked for by what it runs; a key, a task, a service or a file by its name. If it is not there any more, or two entries match, nothing is planned (`ERR_LIVE_REMOVE_REFUSED`, 9004).
- **Copied first.** The key is exported to a `.reg` file, the XML of the task is copied, the Startup file is moved (not deleted) into `%LOCALAPPDATA%\faramir\live\removed\<date>-<technique>`, with the plan beside it. The plan says how to put it back. A step that fails stops the rest (`ERR_LIVE_REMOVE_FAILED`, 9005).
- **Only what cannot break Windows.** faramir removes values of the Run, RunOnce and policy Run keys; files of the Startup folders; scheduled tasks; services that are not drivers; and the key or value of App Paths, Active Setup, COM hijacks and TreatAs, netsh helpers, Office Test, shell extensions, ShellServiceObjectDelayLoad, service failure commands, telemetry commands, Disk Cleanup handlers, shim databases, Group Policy extensions, Image File Execution Options, silent process exit, Command Processor AutoRun and the logon script. What can leave Windows unable to start or to log on when removed wrong (Winlogon Userinit and Shell, BootExecute, LSA, AppInit, drivers, providers) is refused, with where it is, and left to a person. So are, for now, the kinds that are not one key, task or file: browser extensions, BITS jobs, WMI subscriptions.

Entries under HKLM, tasks and services need administrator rights. The registry of a user who is not logged on is not loaded, and is not touched. The row stays in the timeline, with a note saying when it was removed and where the copies are, until the machine is read again.

In a case, this machine is read again each time `--live` is given: it is not what it was. What needs the raw disk is not in a live reading (the deleted files of the volume, `--carve`); the registry entries that were deleted are, since the hives hold them.

## Working a case from the command line

Everything the window does with a case that was read, the command line does too, on the same case file and the same timeline: a mark made here is the one the window shows, and a view kept there is one `--view` takes. None of these options reads evidence or hunts again; each does its work and exits.

| In the window | On the command line |
|---|---|
| The table of the timeline, the search box, the Filter menu, the headers and the right click on a cell | `--rows` with `--filter`, `--search`, `--by-score` |
| A view picked in Views | `--view NAME` |
| Views: keep this one, forget it | `--save-view NAME`, `--delete-view NAME`, `--views` |
| A verdict or a note on a row | `--mark ROWS --verdict … --note …` |
| Notes | `--notes`, `--set-notes TEXT` |
| Overview, Chronicle, Explorer | `--summary` |
| Why this score? | `--why ROW` |
| explain | `--explain TECHNIQUE` |
| Options of the case, Edit the rules… | `--baseline`, `--alpha`, `--known-good`, `--carve`, `--no-hunt`, `--rule`, `--rules` |
| Add files, Add a folder, read again, take a piece out | `-f`, `-d`, `--reanalyse`, `--remove` |
| This computer | `--live` |
| Remove from this computer… | `--live-remove ROW --yes` |
| in agentc00pr, agentc00pr | `--to-agentc00pr FOLDER` |
| Show timeline file, copy the row | `--export CSV` (or the timeline itself, beside the case) |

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

Nothing is written when one of these is said.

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

A rule that reads the same fact as a heavier one (three rules that all say "it runs from AppData") is shown with `+0` and the reason; so is a rule that is noise on that system, and every rule of a row that is `habitual` or `baseline`, which is 0 whatever fired. When the statistical test spoke, its points are shown beside those of the rules, and the score is the larger of the two, never their sum. In the window: **why this score**, beside the score of the selected row.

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
