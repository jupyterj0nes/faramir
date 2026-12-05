<p align="center"><img src="docs/faramir.svg" alt="Faramir" width="720"></p>

<p align="center">
<img src="https://img.shields.io/badge/Rust-stable-orange?logo=rust" alt="Rust">
<img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue" alt="Platform">
<img src="https://img.shields.io/badge/tests-1276%20passing-brightgreen" alt="Tests">
<img src="https://img.shields.io/badge/license-AGPL--3.0-lightgrey" alt="License">
</p>

**Faramir** is a persistence hunting tool for DFIR. It takes a forensic image, a triage package or a mounted volume, extracts the Windows registry hives and Linux configuration it needs, rebuilds dirty hives from their transaction logs, and writes a timeline of every autostart, hijack and backdoor it finds, each one flagged by how much it deserves a look. Windows and Linux evidence, one binary, no dependencies, and a window to read the case in when you want one.

<p align="center"><img src="docs/faramir-tour.gif" alt="The window of Faramir going through a case: the overview, the chronicle, the map of hosts, a host, a technique, carving, hunting" width="100%"></p>

It is the Rust successor of [Boromir](https://github.com/Alexgpsec/Persistence_Boromir), Alejandro Gamboa's Python persistence hunter. *The younger brother, wiser and swifter... and alive!*

## Table of contents

- [Features](#features)
- [Demo](#demo)
- [Installation](#installation)
- [Usage](#usage)
- [Examples](#examples)
- [Cases](#cases)
- [The window](#the-window)
- [What a run takes from the machine](#what-a-run-takes-from-the-machine)
- [Supported evidence](#supported-evidence)
- [Detected techniques](#detected-techniques)
- [Hunting](#hunting)
- [Output](#output)
- [Diagnostics](#diagnostics)
- [How it works](#how-it-works)
- [Testing](#testing)
- [Roadmap](#roadmap)
- [Credits](#credits)
- [License](#license)

## Features

- **Reads the evidence itself.** E01, raw, VMDK, VHD/VHDX, QCOW2 images with NTFS, ext4 or XFS volumes (plain or LVM), KAPE, Velociraptor, Cortex XDR (the offline collector's package and the online triage downloaded from the console), CyLR and UAC packages, nested archives, mounted volumes or a single hive. No mounting, no manual extraction.
- **Rebuilds dirty hives.** Finds `.LOG1`/`.LOG2` wherever the collector left them, checks they belong to the hive, validates every entry and replays them, Windows 7 / 8 logs (old `DIRT` format) included. Verified byte for byte against `rla.exe`, and against the hive Windows 7 recovered itself. The hive reader is the [dirtyhive](https://github.com/jupyterj0nes/dirtyhive) crate, shared with the other tools of the family.
- **52 Windows techniques**, each read from the hive it lives in: HKLM `SOFTWARE`/`SYSTEM`, every `NTUSER.DAT`, `DEFAULT` and `UsrClass.dat`, including `Wow6432Node` variants.
- **Linux persistence**: cron, systemd, shell profiles, SSH, sudoers, PAM, udev, kernel modules, package hooks, `ld.so.preload` and live-process anomalies.
- **Deleted persistence**: keys and values recovered from freed hive cells, also the ones merged into a larger free cell, plus anything that existed in a Volume Shadow Copy but is gone from the live volume. On NTFS, the scheduled tasks, Startup entries and Group Policy scripts that were deleted: from the `$MFT` record while it lasts, from the slack of the folder's index, and from the change journal (`$UsnJrnl`), which says when each one was created and when it was deleted; where the journal does not say it (it is off, it was deleted, it has gone past the file), from the log of the file system (`$LogFile`). Every recovered row says how sure it is (`confidence`) and where it was found (`recovered_from`). On ext4, the jbd2 journal gives back deleted crontabs, units and keys with their name, dates and content, and the previous content of files that were rewritten.
- **WMI event subscriptions, from the repository itself.** `OBJECTS.DATA` is read without Windows: the command or the script a subscription runs, the query that starts it, and the subscriptions that were deleted and are still in an old page of the repository.
- **What the event logs say was installed.** A service or a task that was removed is still in the log that recorded its installation. The System, Security, Task Scheduler, WMI-Activity and Sysmon logs of the evidence are read for those events, and every one about a service or a task the system no longer has is a row at the time of the event, tagged `logged`, with what it ran when the event says it.
- **Carving, when you ask for it.** `--carve` scans the raw bytes of an image, a pagefile or a memory dump for whole registry hives that no file system points to any more, and runs every technique on them. The same pass reads the event log chunks that are in no log any more and adds the services, tasks and WMI subscriptions they say were installed, and puts back the hives whose base block is gone from the bins that are left of them. Off by default; every finding it adds is tagged `carved`. The scanner and the hive-bin chain reader are the [blockcarve](https://github.com/jupyterj0nes/blockcarve) crate shared with masstin, allymacb and caarea.
- **Every row flagged.** Two engines look at each finding: a catalogue of what known-bad persistence looks like (LOLBins fetching URLs, encoded PowerShell, `ld.so.preload`, reverse shells, system names outside their folders, scratch folders…) against what a stock Windows or Linux ships with, and a statistical test, the one masstin's graph-hunt uses, that asks how unusual the entry is compared with the rest of the run: on how many hosts it appears, how common its folder and its name are among its peers, whether it was written in a burst with other techniques. `--baseline <date>` makes everything before the date the reference and puts what came after to the test. Result: `significant`, `candidate`, `habitual`, `baseline` or `not_evaluated`, the same words masstin, caarea and allymacb write, with a 0 to 100 score and the reasons, each one saying whether a rule or the test spoke.
- **One CSV timeline, 19 columns in [masstin](https://github.com/jupyterj0nes/masstin)'s verticals.** As wide as masstin's timeline, every faramir field in the same column as the masstin field that means the same thing (`timestamp` under `time_created`, `artifact` under `event_type`, `commandline` under `detail`, `source_file` under `log_filename`…), three `reserved_` columns where persistence has nothing to say, and the analysis tail the four tools share (`hunt`, `hunt_score`, `hunt_why` from the hunt, `verdict`, `notes` from the analyst). Persistence and lateral movement from the same case line up column by column, and each tool keeps a header that says what it is.
- **Rules checked against what attacks leave.** The rules are kept honest by a corpus in the repository: 179 persistence rows in the shape attacks leave them and 124 rows of ordinary software that look a little odd, with a ledger of what the hunt says of each. 176 of the 179 are flagged, 13 of the 124 are said to be significant, and a change to a rule that moves a row fails the tests until the ledger says so.
- **A window, when you want one.** `faramir --ui`: drop the evidence on it and read the case as charts, as a chronicle of every host over time, as a map of the hosts where each one opens into everything that persists on it, and as the table. It shows a disk being carved and the rows being hunted while it works, what was carved has a colour of its own, and it does nothing the command line cannot.
- **Nothing silent**: 140+ numbered diagnostic codes with a severity; a corrupt log, a renamed hive or a parser panic is reported and the run goes on.

## Demo

The recording at the top is the window showing itself (`faramir --ui --case <case> --ui-tour`) on a made-up case: a small company, twenty hosts, one intrusion that starts on a workstation and reaches the domain controllers. It goes through the overview, the chronicle, the map of the explorer, the host with the most flagged, one of its techniques as a list, and what the window draws while a disk is carved, while the rows are hunted and when the hunt ends. The same as a video: [docs/faramir-tour.mp4](docs/faramir-tour.mp4).

And the command line, which is where the work is done:

<p align="center"><img src="docs/demo.svg" alt="Faramir processing a Cortex XDR offline collector package" width="100%"></p>

A Cortex XDR offline-collector package with four dirty hives. The transaction logs sit in other `entry_` folders; Faramir locates them, matches each one to its hive, replays them, and then recovers a deleted Run value the attacker had cleaned up.

## Installation

### Binaries

Download the latest build from the [Releases page](../../releases/latest):

| File | Platform |
|---|---|
| `faramir-<version>-windows.exe` | Windows 10/11, Server 2016+ |
| `faramir-<version>-linux` | Linux x86_64 (glibc) |
| `faramir-<version>-macos-arm64` | macOS on Apple Silicon |
| `faramir-<version>-macos-x86_64` | macOS on Intel |

Download and run (`chmod +x` first on Linux and macOS). There is no installer and no runtime to install. The released binaries have the window; a double click on the Windows one opens it.

### From source

Requires stable Rust (pinned by `rust-toolchain.toml`).

```bash
git clone https://github.com/jupyterj0nes/faramir.git
cd faramir
cargo build --release                  # the command line
cargo build --release --features ui    # with the window (faramir --ui)
# binary at target/release/faramir  (faramir.exe on Windows)
```

## Usage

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

## Cases

A case is for evidence that arrives over days. `--case` keeps what each piece gave, so adding one reads only that one:

```bash
faramir --case acme -f SRV01.E01 --baseline 2026-10-20     # creates acme.faramir and acme.csv
faramir --case acme -f DC01-triage.zip -d mounted/WS07     # reads the two new pieces, hunts all three again
faramir --case acme --baseline 2026-10-12                  # another date: nothing is read, the hunt runs again
faramir --case acme --remove SRV01.E01                     # its rows leave the timeline
```

The hunt always runs over the rows of the whole case, because it compares hosts with each other: an entry seen on one host of three is not what it was when there was one host. The timeline of a case built piece by piece is the one a single run over all the evidence gives, byte for byte, and the verdict and notes already written in it are kept. `--baseline`, `--alpha`, `--known-good`, `--carve` and `--no-hunt` are remembered in the case; `--baseline none`, `--known-good none`, `--no-carve` and `--hunt` undo them. `--reanalyse` reads every piece again, `--progress-json` prints the run as JSON lines for a script.

## The window

```bash
faramir --ui                                   # or a double click on Windows
faramir --ui --case acme                       # open a case
faramir --ui --case acme -f DC01-triage.zip    # open it with one more piece of evidence waiting
faramir --ui --case acme --ui-view explorer    # open on a view: overview, chronicle, explorer, timeline
faramir --ui --case acme --ui-host DC01        # the explorer, on that host
faramir --ui --case acme --ui-host DC01 --ui-technique "windows service"   # with that technique as a list
faramir --ui --case acme --ui-tour             # the window shows itself and closes (a recording, a presentation)
faramir --ui --ui-timeline DC01.csv --ui-timeline WEB01.csv    # timelines written before, without a case
faramir --ui --case acme --ui-event ",,,DC01,windows:persistence:windows_service"   # only the rows named
```

Drop disk images, triage packages or folders on the window: a case is made of them, and a new one asks once how it is hunted, with every option explained (the date the investigation starts from, carving, clean hosts, alpha). Evidence dropped on an open case is added to it; only the new pieces are read.

- **Overview.** What the hunt found, in figures; persistence over time, with the baseline date marked; the states as a ring; techniques and hosts; host by technique for what was flagged; the days and hours persistence is written; the scores; and the rows to read first. Every chart is a filter: click a bar, a host, a cell, or drag over a span of time.
- **Chronicle.** The rows over time, one lane a host. What the hunt let pass is a faint band, taller where there is more of it; what it flagged is a mark of its own: point at it to read it, click it to open its row. The wheel goes closer or farther around the pointer, a drag moves along, a double click shows the whole case again; the date the case is investigated from is a line down the lanes.
- **Explorer.** The hosts of the case as a map: each a ring of its rows by state, those with something flagged at the heart and glowing, and a thread between two hosts that have the same flagged entry. Click a host and everything that persists on it is written out, a tile a technique: its name, how many entries it has and of what state, and the entries themselves with their score and their command, every flagged one first. The techniques with something flagged come first, so the host is read at a glance, with nothing to point at. Click the name of a tile and the technique opens as a list of everything it has (score, state, date, user, command). The left and right arrows go to the next host, `Esc` closes the technique and then goes back to the map, a click on an entry opens its row. It has nothing the timeline does not have: it is the case as a picture, made to be shown.
- **Timeline.** The rows with their state and score, a search over every column, the highest scores first if you ask, and the detail of a row: its command, where it was read from, why it was flagged. Your verdict (`suspicious`, `confirmed`, `benign`) and notes are written into the CSV and carried onto the next timeline.

**What was carved has a colour of its own.** A row that came back from the raw bytes of a disk (`carved`) is written in frost, a pale blue no state of the hunt has: in the table (its state, and a line down the right edge of the row), in the tiles and the lists of the explorer (the entry, a `carved` tag, and how many each technique has), in the chronicle (a ring around its mark) and on the map, where a host with something carved wears a broken ring of it. What is not on the live system for another reason (deleted, an older copy, a log) stays violet.

While a run goes on the window shows what faramir is doing: a disk being carved, block by block, with the pieces it turns up going to the hive they are put back in (a band at the bottom when the case already has rows, so they can still be read), the rows being hunted, and, as the run ends, what the hunt found. `--ui-demo carve|hunt|found` shows each with no run going on. All of it stops with the motion switch, bottom right.

Keys: `Ctrl+F` searches, `1` to `4` change view, the arrows and `PgUp` / `PgDn` move through the rows, `N` goes to the next row the hunt flagged, `Esc` closes the row and then clears the filter, `F1` lists them all. A right click on a row copies its command, narrows to its host, its technique or the hour around it, and marks it.

A filter can be kept as a view under a name, next to the usual questions (what the hunt flagged, significant only, no longer on the live system, what you marked), and the case has its notes. Views, notes and how the window was left live in the case file; a run leaves them, and any key it does not know, as they were.

**Both ways with agentc00pr.** agentc00pr is the case workbench of the family: the same evidence through every tool, one timeline of them all. From this window, **agentc00pr** (top right; `--ui-agentc00pr` opens the window on it) takes the timeline into a case of it, a new one or one it has, and opens its window there; **in agentc00pr**, in the detail of a row and over the table for the rows shown, opens it on those rows alone, next to what the other tools say of the same host. A case of faramir remembers the case of agentc00pr it was taken to (its `agentc00pr` key), so the next row goes straight there. From agentc00pr, a right click on a row of persistence opens this window on the timelines of its case, on exactly the rows picked or with the explorer on the row's host. All of it is command lines, and can be typed:

```bash
# what the window runs to take a timeline to agentc00pr and show rows there
agentc00pr --case D:\cases\acme --new-case acme --add acme.csv --scan
agentc00pr --case D:\cases\acme --panel investigate --load-all --events-file rows.txt
# what agentc00pr runs to show rows here
faramir --ui --ui-timeline DC01.faramir.csv --ui-timeline WEB01.faramir.csv --ui-events-file rows.txt
faramir --ui --ui-timeline DC01.faramir.csv --ui-view explorer --ui-host DC01
```

A row is named the same way in both directions, one a line of the file or one an `--ui-event` (`--event` in agentc00pr): `TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND`. An empty field is not asked about, the host is taken short or fully qualified, the command is everything after the fifth comma. The first four fields are how agentc00pr and masstin name a connection to each other; a persistence entry has no origin, and has its artifact and its command instead. `--ui-timeline` opens timelines without a case (several are read as one; a verdict or a note goes back to the file its row came from), and one that is the timeline of a case opens that case. agentc00pr is looked for where it said it is when it opened the window, then next to faramir, then on the `PATH`.

The window does nothing the command line cannot: each run is `faramir --case …` in a process of its own, so evidence that exhausts the memory ends that run and not the window, and Stop ends it. The case's CSV is the same 19 columns the other tools open.

It is drawn by OpenGL, and by the CPU outright in a remote desktop session, on a machine with no GPU driver, or where OpenGL cannot open a window (`--ui-renderer glow|software|wgpu|wgpu-cpu`; the bottom right of the window says which). Drawn by the CPU, what moves starts off, and the switch at the bottom right, or `--ui-motion`, turns it on; `--ui-still` stops it anywhere. A window that becomes slow to draw stops what moves by itself and says so. From source the window needs the `ui` feature: `cargo build --release --features ui`.

## What a run takes from the machine

A run over many images should never be why a machine stops answering, so faramir is fast when there is plenty and patient when there is not.

| | What it does | To change it |
|---|---|---|
| Temporary disk | What is copied out of the evidence to be read goes to the system's temporary folder; beside the timeline (`faramir-temp`) when the system's disk has less than 20 GB free and the timeline's has twice as much. | `--temp <DIR>`, `FARAMIR_TEMP` |
| Its reserve | The disk keeps 2 GB free, or an eighth of a small disk. A target that would not leave them waits; after 10 minutes it is left out, said so, and in a case read by the next run. | `FARAMIR_TEMP_RESERVE_MB`, `FARAMIR_SPACE_WAIT_MIN` |
| Memory | While targets are running, another starts only with 1 GB free (an eighth of a small machine); otherwise it waits for them. One target always runs. | `FARAMIR_MEMORY_FLOOR_MB`, `FARAMIR_MEMORY_WAIT_MIN`, `--jobs` |
| Killed runs | Each run deletes the temporary folders of runs that are no longer there. | |

The timeline is the same whatever waited.

## Supported evidence

| Input | Handling |
|---|---|
| `.E01` / `.Ex01` | EWF reader, file systems parsed in place. MBR and GPT partitions; every partition is identified by its signature, not its type code. |
| `.dd` `.raw` `.img` `.001` | Raw and split-raw images, whole disks or single volumes. |
| Any other name | A disk image with no extension, or with one that is not an image's (a cloud snapshot such as an Azure OS disk export, `snap-<host>_os_disk-<date>`), is recognised by its content: EWF, VHD, VHDX, QCOW2 and VMDK by their magic, a raw copy by its GPT, its MBR or the file system it starts with. The content also decides the reader: a fixed VHD named `.dd` is read as a VHD, a raw disk named `.vhd` as raw. |
| NTFS volumes | Registry, user hives, tasks and event logs extracted; BitLocker volumes reported and skipped; every Volume Shadow Copy extracted and diffed against the live volume. |
| Linux volumes | ext2/ext3/ext4 and XFS (v4 and v5), as a partition or as a linear LVM logical volume (any VG, any number of LVs, one PV). The persistence surface is copied out as a root tree; usr-merged `/lib` is read once. ext4 volumes also give back deleted and rewritten files through the journal. btrfs, F2FS and LUKS volumes are recognised and reported, not read. |
| `.vmdk` | Monolithic or split, sparse or flat, streamOptimized (compressed). Snapshots, `-flat` and `-sNNN` extents are read through their descriptor. |
| `.vhd` `.vhdx` | Fixed and dynamic. Differencing disks are reported as incomplete. |
| `.qcow2` | The disks of KVM / libvirt, Proxmox, OpenStack and Nutanix AHV: versions 2 and 3, any cluster size, compressed with deflate or zstd. An overlay (what a snapshot leaves) is read together with its backing files when they are in the same folder; without them it is reported as incomplete. Encrypted images and those with an external data file are reported and not read. |
| `.zip` `.tar` `.tar.gz` `.tgz` | Only forensic artifacts are extracted. Nested archives are expanded in place. Encrypted zips are tried with the usual forensic passwords. |
| KAPE, Velociraptor, Cortex XDR, CyLR, UAC | Detected from their markers; the host name comes from the package. |
| Cortex XDR online triage | The zip the console offers for download after a triage: one folder per collector, a table (`.csv`) or the collector's raw files in a zip named after it (`cron_files/cron_files_<id>_<id>.zip`). Recognised by that layout, whatever the download is called. Each raw file is put back at the path its collector's `manifest.json` gives (`entry_1_0/crontab` becomes `/etc/crontab`), so the package is read as the tree of the host: one host per package, named by the `host_name` column of its tables, each finding cited by its real path. A file takes the modification time the triage's own listing (`bodyfile/bodyfile.csv`) has for it; the findings of a file the listing does not name carry no time (the package has none for it, and the moment it was unpacked says nothing about the host). The tables themselves are not read. Tested on Linux packages. |
| Directory | Mounted volume or already-extracted collection, Windows or Linux. |
| Browser profiles | From images and packages: Chromium-family `Preferences`, `Secure Preferences` and extension manifests, Firefox `extensions.json`, enterprise policy files; caches are never copied. Linux: `~/.config/<browser>`, `~/.mozilla/firefox`, snap and flatpak paths, `/etc/*/policies/managed`. |
| Single file | A hive (with its logs beside it), a systemd unit, a crontab, a shell profile. With `--carve`, any other file is scanned for hives (pagefile, hiberfil, memory dump, unallocated-space dump). |

Hives are recognised by name **and** by header, so `bob_NTUSER.DAT`, `HOST-SOFTWARE`, `C_Windows_System32_config_SYSTEM`, `SOFTWARE.hve` or `artifact_0017.bin` all work.

## Detected techniques

### Windows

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
| | `get-cor-profiler` | `COR_PROFILER` / `CORECLR_PROFILER` in the user and machine environment | T1574.012 |
| | `get-service-failure-command` | `FailureCommand` of every service | T1543.003 |
| | `get-safe-boot-alternate-shell` | SafeBoot `AlternateShell` | T1547 |
| **Removed** | `get-deleted-persistence` | Keys and values recovered from freed hive cells, placed back on their path and matched against the locations above | |
| | `get-deleted-persistence` | What the transaction logs still carry and the hive no longer has: the earlier data of a value of a persistence location, values and keys that are gone and whose cells were used again | |
| | *(automatic on images)* | Scheduled tasks, Startup entries and Group Policy scripts deleted from an NTFS volume: read from the `$MFT` record when its content is still there, named from the slack of the folder's index, and dated from the change journal (created, deleted, renamed away); from the log of the file system (`$LogFile`) when the journal does not have them | |
| | *(automatic on images)* | Items present in a Volume Shadow Copy but gone from the live volume | |
| | *(`--carve`)* | Every technique above, run on hives carved from the raw bytes of the image and absent from the live registry | |
| | *(event logs)* | Services installed (events 7045, 4697) and tasks created, updated or deleted (4698, 4702, 4699; 106, 140, 141) that the system no longer has, and WMI consumers bound to a filter (5861; Sysmon 19, 20, 21), read from the logs of the evidence | T1543.003, T1053.005, T1546.003 |
| | *(`--carve`)* | Services installed (events 7045, 4697), tasks created, updated or deleted (4698, 4702, 4699; 106, 140, 141) and WMI consumers bound to a filter (5861; Sysmon 19, 20, 21), read from event log chunks that are in no log any more | T1543.003, T1053.005, T1546.003 |
| | *(automatic on ext4 images)* | Linux files deleted or rewritten under the persistence surface, recovered through the jbd2 journal and run through the Linux techniques | |

### Linux

`get-linux-persistence` runs on a disk image with ext4 volumes, a mounted root, a UAC package or any folder with the usual `etc/`, `var/`, `home/` layout.

| Area | Artifacts |
|---|---|
| Scheduled | `/etc/crontab`, `cron.d`, user spools, `cron.{hourly,daily,weekly,monthly}`, anacron |
| systemd | services, timers, sockets, paths, generators |
| Shell and session | `/etc/profile`, `profile.d`, `bashrc` / `zshrc` / `.profile`, `rc.local`, XDG autostart |
| Credentials and access | `authorized_keys`, `AuthorizedKeysCommand`, `ForceCommand`, sudoers `NOPASSWD` and `Defaults` overrides, PAM `pam_exec` backdoors, `pam_permit` placed first in a stack or with a stack-ending control (Debian's stock closers are not reported), custom module paths |
| Kernel and libraries | `ld.so.preload`, `modules-load.d`, `modprobe.d` `install` commands, udev `RUN` actions |
| Package manager | APT hooks |
| Live state | processes running a deleted binary, execution from `/tmp` |
| Browsers | Chromium and Firefox extensions per profile (origin, install time, risky permissions), policy force-installs |

## Hunting

Every row gets a state in `hunt`: the same column, in the same place, with the same six words masstin, caarea and allymacb write (masstin's `docs/csv-format.md`, "The same tail in caarea, faramir and allymacb"), so a case tool maps the tail once. masstin only tests; faramir also runs static rules, and the state comes from the strongest evidence: a high rule gives `significant`, a medium rule `candidate`, a low rule leaves the statistical state as it is, and when a test and a rule both speak the stronger state wins. No other word goes into the column: `suspicious` is the analyst's, in `verdict`. Highest first:

| `hunt` | Meaning |
|---|---|
| `significant` | A high rule fired (`mshta http://…`, `powershell -enc`, a system binary name outside its folder, a DLL slot pointing at AppData, `ld.so.preload`, a reverse shell, a cron job from `/tmp`, an SSH key forcing a command from a hidden folder…), or nothing known about it but tested and statistically rare among the rows of its technique in this run: q ≤ `--alpha`. |
| `candidate` | A medium rule (a remote-management tool, PowerShell with a hidden window, an every-minute cron, a slot that is empty on a stock system) on an entry that is not stock or known good; or tested with q above alpha (written after `--baseline`, or present on one host of the fleet); or no longer on the live system (deleted, only in a shadow copy, carved, previous version). Nothing passes the bar, but worth a look. |
| `habitual` | On the clean reference hosts built in, in a `--known-good` CSV, a stock entry, or present on several hosts of the fleet: p = 1, reference, not a test. The first two vouch by identity, whatever the rules say; a stock entry only against a medium or low rule. |
| `baseline` | Written before `--baseline`: reference, not judged. |
| `not_evaluated` | No test could be made (one host and no baseline, or no other row of the technique to compare with) and no rule fired. |
| empty | `--no-hunt`. |

`hunt_score` is masstin's number, with the same meaning: how rare the row is, as −10·log10 of a probability, rounded and capped at 100, so ten points are one order of magnitude. Every contribution is the same quantity, the share of normal rows that show at least this. The statistical test measures it on the run: its p-value, the share of the technique's reference rows at least as unusual (not its q-value, which is corrected for every row put to the test and decides `significant`: a score made of it sat an order of magnitude below a rule saying the same thing). Every rule that fired adds its own points in the same unit, since independent evidence adds in log space; the test and the rules of a row do not add, because a test that finds an entry's folder or name rare and a rule that fires on that folder or name read one fact twice: the row takes the stronger of the two. The rules' points are **measured, not chosen**: the share of clean reference rows of the row's system the rule's pattern fires on (`src/hunt/measured.rs` holds the tables and the two references: the full registry, task and Startup folders of two clean Windows Server 2016 lab hosts, a member server and a domain controller, 2,003 rows; the UAC collection of an Ubuntu lab host, 761 rows). A pattern that never fired on the reference is not "never": it gets the bound the corpus gives, one in `rows + 1`: 33 points on Windows, 29 on Linux. A rule measured below 10 points fires on more than one clean row in ten: noise on that system, it gives neither state nor points, only its clause (no rule is, on either reference today; the most common pattern, `H3014` on the deleted tasks a Defender update leaves behind, is 19 of 2,003 and worth 20). The level of a rule stays the author's claim and decides the state; the measurement decides the points. A reference row (`habitual`, `baseline`) is 0.

| Points | Read as | Where it comes from |
|---|---|---|
| 0 | like any other | habitual, baseline, a tested row no reference row is less unusual than, a rule measured common |
| 13 | one in twenty | one reference row in twenty is at least as unusual |
| 20 | one in a hundred | one reference row in a hundred |
| 20 to 30 | one in a hundred to one in a thousand | the rules that fired on a few reference rows. Windows, of 2,003: `H3014` 19, `H3013` 17, `H1012` 10, `H1015` and `H3002` 6, `H1006` and `H3015` 4, `H1004` and `H3006` 2. Linux, of 761: `H3013` 4, `H2008` 3, `H2012` and `H3002` 1 |
| 29, 33 | one in seven hundred and fifty, one in two thousand | a rule that never fired on the reference: the bound its rows give, 761 on Linux, 2,003 on Windows |
| 30 | one in a thousand | q = 0.001 |
| 58, 66 | | two rules that never fired, on one row |
| 60 | one in a million | q = 10⁻⁶ |
| 100 | the cap | four such rules, or q ≤ 10⁻¹⁰ |

`hunt_score >= 30` keeps what is rarer than one in a thousand, in masstin's timeline and in this one alike. A row made `significant` or `candidate` by a rule carries that rule's measured points, 33 on Windows and 29 on Linux when the pattern never fired on the reference; a larger clean corpus would raise that bound; a `significant` row from the test alone starts at 13 (the default alpha) and grows with its rarity; a low rule adds 10 and leaves the state alone.

`hunt_why` says which spoke. A rule's clause starts with its id and level, then the title and the ATT&CK technique: `rule H1001 (high): LOLBin fetching remote content [T1218]`. The test's clause is in words, with the exact p and q: `rare among 1200 windows_service row(s) (p=0.001, q=0.025): on 1 of 40 hosts, folder: ProgramData (1 of 1200), name: hex-like name (1 of 1200)`. So are the rest: `stock Windows entry`, `in known-good CSV`, `before the baseline`, `on 40 of 40 hosts`, `written after the baseline`, `deleted`. Rules first, strongest first, then the words, `; ` between. A reader that wants only the rules filters `hunt_why` on `rule `; one that wants only the statistics, on its absence. `verdict` (`suspicious`, `confirmed`, `benign`) and `notes` are the analyst's: faramir leaves them empty and `--carry-marks` brings them back from an earlier CSV of the same evidence.

**Knowledge.** The rule catalogue (`src/hunt/rules.rs`, ids `H1xxx` Windows, `H2xxx` Linux, `H3xxx` both) is what Autoruns, Trawler and PersistenceSniper look for, offline and for both systems: LOLBins with URLs, encoded or hidden PowerShell, `rundll32` script hosts, system binary names outside `System32`, Winlogon Shell/Userinit changes, IFEO debuggers, DLL slots outside the system folders, scripts and executables in Temp, Public, ProgramData, AppData, the Recycle Bin or a hidden folder, double extensions, alternate data streams, network shares, offensive and tunnelling tools, remote-management and cloud-sync tools, download-and-run, reverse shells, base64 and other obfuscation, defence tampering, commands that install further persistence or change accounts, SUID and capability changes; on Linux also `ld.so.preload`, PAM bypasses, SSH forced commands, every-minute crons, daemon names outside the package tree, modprobe install hooks, APT hooks, deleted binaries still running, shell profiles that hook `sudo`, set `LD_PRELOAD` or hide history, forced browser extensions. Against it, two kinds of vouching. The **clean reference** (`src/hunt/clean/windows.csv`, `linux.csv`, written by `scripts/measure_clean.py`): every entry the two clean lab hosts of `measured.rs` carried (a Windows Server 2016 member server and a domain controller from the same image, an Ubuntu 22.04 host; 861 Windows and 764 Linux entries, the lab's own beacon and the collection's activity left out), matched by the same identity the `--known-good` CSV uses, with user names, SIDs, GUIDs, drive letters and version folders (`\Platform\4.18.26100.4-0\`) neutralised. An entry a clean machine carries is `habitual` whatever its rules say: the rules keep their clause, add no points and give no state; that is the convention of the four tools for an entry something vouches for, and it is what makes the Defender platform under `ProgramData`, the empty-on-stock slots that are not empty on Server 2016 (`hhctrl.ocx`, the `FailureCommand` placeholders) and the Defender tasks the updates delete come out `habitual` instead of `significant` and `candidate` by the dozen on a freshly installed machine. The **stock pattern lists** (`src/hunt/known_good.rs`) are weaker, opinion rather than measurement: the Run entries, services, LSA packages, SSPs, print monitors, netsh helpers and network providers Windows ships with, and the crontab lines, `cron.daily` scripts, APT hooks, udev helpers, `profile.d` scripts, autostart entries, kernel modules and cloud-image sudoers of Debian, Ubuntu and RHEL; a stock match never cancels a high rule, it stops a medium or low rule from making the row `candidate` on weak evidence.

**Measured.** With the clean reference in, the clean domain controller gives nothing (every row `habitual`), the clean member server shows only the lab's own every-minute beacon task (two rows `significant`: a hidden PowerShell script run from `Users\Public`, left out of the reference on purpose), and the clean Linux host gives one `candidate`: the lab's own `%Leadership ALL=(ALL) NOPASSWD:ALL` sudoers line, left out of the reference on purpose because it is the lab's configuration, not Ubuntu's. Measured out of sample first, with the reference taken from the member server alone, the domain controller gave one `candidate`, a deleted `Shutdown` group-policy script the DC had and the server never did. Then the domain controller was planted (`scripts/lab/plant.ps1`, undone by `cleanup.ps1`): a Run value and a RunOnce double extension from `Users\Public`, an encoded PowerShell Run value in the administrator's hive, a service under `ProgramData`, a task under `\Microsoft\Windows\RfMaint`, an IFEO debugger on `sethc.exe`, a second program in `Userinit`, a hidden-window batch in the all-users Startup folder and a WMI event consumer. Eight of the nine came out flagged, seven `significant` and the service `candidate`, nine rows in all and not one of them unplanted; the miss is the WMI event consumer, a technique faramir does not read yet (caarea sees what it launches). On the way, four emitters were found writing a label where the hunt reads the command and were fixed: Office add-ins carried `ProgID (FriendlyName) -> dll`, AeDebug's `AutoExclusionList` flags were reported as debuggers, IFEO rows lost the name of the hijacked image, and TaskCache rows carried the task's path (now the command of its XML when the Tasks folder is in the evidence; task XML files in folders under `Tasks`, where most Microsoft tasks live, were not read at all).

**Statistics.** The same design as masstin's graph-hunt, applied to persistence rows (see `docs/graph-hunt-statistics.md` in masstin). For each row, every coordinate is a tail share measured in the run itself: the share of rows of the same technique whose folder family is at least as rare, whose name shape (plain, with digits, mostly digits, hex-like, tiny) is at least as rare, whose minute saw at least as many different techniques written on the same host; with several hosts and a baseline, the share of hosts carrying the same entry. The statistic is the sum of −ln(share); its p-value is conformal, (1 + reference rows with a statistic at least as large) / (1 + reference rows); Benjamini-Hochberg across every tested row of the run controls the false-discovery rate at `--alpha`. A conformal p-value can never go below 1/(N+1), so the rows put to the test have to be few compared with the reference, exactly as masstin tests the window days against the baseline days. Three modes, chosen per operating system: with `--baseline`, reference = rows written before the date, tested = rows after it or undated; without a baseline and with several hosts (`-d triages/`), reference = every row of the technique, tested = entries present on exactly one host (Kansa's least-frequency-of-occurrence, with the selection kept out of the statistic); one host and no baseline, the test is skipped and the run says so (`ERR_HUNT_SINGLE_HOST`), rules and stock lists still apply. Stock and known-good rows are reference, never tested.

```
faramir -d /cases/incident-4711/triages -o incident-4711.csv --baseline 2026-10-01
faramir -f /cases/WS01.E01 -o ws01.csv --baseline "2026-10-01 08:00" --known-good /baselines/ws-gold.csv
faramir -d /cases/triages -o persistence.csv --alpha 0.01
faramir -f /cases/WS01-reimaged.E01 -o ws01-v2.csv --baseline 2026-10-01 --carry-marks ws01.csv
```

## Output

One CSV, 19 columns: as wide as masstin's timeline, every faramir field in the same vertical as the masstin field that means the same thing, under faramir's own names, so a persistence timeline and a lateral-movement timeline line up column by column and a case tool maps each header once. The 14 event columns, with the masstin column each one lines up with:

| # | Column | masstin | faramir writes |
|---|---|---|---|
| 1 | `timestamp` | `time_created` | `2024-01-17 21:20:00.000` (key last-write time, unit mtime; empty when unknown) |
| 2 | `computer` | `dst_computer` | `WS01` |
| 3 | `artifact` | `event_type` | The technique: `windows:persistence:registry_run_key`, `windows:persistence:deleted:windows_service`, `windows:persistence:removed_since_vss:registry_run_key`, `windows:persistence:carved:registry_run_key`, `linux:ssh:authorized_key`, `linux:deleted:cron:system_job`, `linux:previous_version:sudoers:nopasswd` |
| 4 | `event_id` | `event_id` | `0` |
| 5 | `state` | `logon_type` | How the entry was obtained: `live`, `deleted`, `removed_since_vss`, `carved`, `carved_deleted`, `previous_version`, `logged` (an event log says it was installed; the system does not have it) |
| 6 | `target_username` | `target_user_name` | `System`, `User`, `root`, the account of the crontab or the SSH key |
| 7 | `confidence` | `target_domain_name` | How sure an entry that is not `live` is: `high`, `medium`, `low`; empty for `live` |
| 8 | `processname` | `src_computer` | The image name: `updater.exe`, `run.sh`, `/usr/bin/snap` |
| 9 | `recovered_from` | `src_ip` | Where an entry that is not `live` was found: `hive_cell:0x9bc0b8`, `hive_free_space:0x3d3328`, `txlog:476`, `usn:0x22a7d6f0`, `logfile:0x107f60` (the number of the record in `$LogFile`), `mft_record:1234`, `i30_slack:1234`, `vss:0`, `carved:0x1f400000`, `evtx:0x3fe10000:4242`, `eventlog:4242` (the id of the record in its log), `wmi_page:812` (the page of the WMI repository); empty for `live` |
| 10 | `subject_username` | `subject_user_name` | the same account |
| 11 | `reserved_3` | `subject_domain_name` | empty |
| 12 | `pid` | `logon_id` | The process id when the row is a running process (`linux:process:…`), `0` otherwise |
| 13 | `commandline` | `detail` | What runs: `C:\ProgramData\updater.exe --silent`, `Systemd Unit: x.service (Desc: …, Exec: /usr/sbin/x)`, `Sudoers [line 55]: %Leadership ALL=(ALL) NOPASSWD:ALL` |
| 14 | `source_file` | `log_filename` | The file the entry was read from, relative to the evidence, and the key inside it: `/etc/cron.d/e2scrub_all`, `/home/bob/.ssh/authorized_keys`, `/lib/systemd/system/nginx.service`, `C\Windows\System32\config\SOFTWARE:Services\Spooler (Print Spooler)`, `partition_0\Users\bob_NTUSER.DAT:deleted key Software\Microsoft\Windows\CurrentVersion\Run`, `VSS snapshot created 2026-10-29 01:57:43 UTC, gone from live volume: partition_0_vss_0\Users\mallory_NTUSER.DAT`, the carved hive with its write time and image offset |

The three `reserved_` columns exist so the columns line up with masstin's (its domains and source address have no persistence equivalent); they are always empty. The `hunt` engine reads `source_file` as the row's location (a unit outside `/etc/systemd` or `~/.config` is a packaged one). Then the analysis tail, the one shared by masstin, caarea, faramir and allymacb:

| Column | Written by | Values |
|---|---|---|
| `hunt` | faramir | `significant`, `candidate`, `habitual`, `baseline`, `not_evaluated` or empty: the six words of the shared tail (see Hunting) |
| `hunt_score` | faramir | `0`–`100`, masstin's rarity scale (see Hunting) |
| `hunt_why` | faramir | `rule H1001 (high): LOLBin fetching remote content [T1218]; rule H3001 (high): Persistence from a scratch folder [T1547]; written after the baseline` |
| `verdict` | the analyst | `suspicious`, `confirmed`, `benign` or empty |
| `notes` | the analyst | free text, `#tags` welcome |

Quoting is masstin's: an empty event field is `""`, a value with a comma, a quote or a line break is quoted, the rest is bare, and the tail is bare when empty (`,,,,,`). Rows from a real Ubuntu triage and from the carving lab image:

```
timestamp,computer,artifact,event_id,state,target_username,confidence,processname,recovered_from,subject_username,reserved_3,pid,commandline,source_file,hunt,hunt_score,hunt_why,verdict,notes
2026-10-28 16:04:46.000,leo-lnx01,linux:sudoers:nopasswd,0,live,root,"",sudo,"",%Leadership,"",0,Sudoers [line 55]: %Leadership   ALL=(ALL) NOPASSWD:ALL,/etc/sudoers,candidate,29,rule H2009 (medium): sudo without password for a user [T1548.003]; written after the baseline,,
2022-01-08 20:02:36.000,leo-lnx01,linux:cron:system_job,0,live,root,"",test,"",root,"",0,System Cron: test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron,/etc/cron.d/e2scrub_all,habitual,0,stock Linux entry; on the clean reference hosts,,
2026-10-28 14:40:23.000,leo-lnx01,linux:ssh:authorized_key,0,live,analyst,"",sshd,"",analyst,"",0,SSH Key (ssh-rsa) Comment: analyst@workstation01,/home/analyst/.ssh/authorized_keys,candidate,0,written after the baseline,,
2026-11-05 09:07:31.000,carvelab,windows:persistence:group_policy_script,0,live,System,"",gpo_startup.ps1,"",System,"",0,C:\carvetest\gpo_startup.ps1 -lab,partition_0\Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini [Startup],significant,33,rule H1009 (high): Script run from a user-writable folder [T1059],,
2026-10-28 21:06:50.258,carvelab,windows:persistence:deleted:registry_run_key,0,deleted,User,high,Run,hive_cell:0x2a5e0,User,"",0,Run,partition_0\Users\bob_NTUSER.DAT:deleted key Software\Microsoft\Windows\CurrentVersion\Run,candidate,20,rule H3014 (low): No longer present on the live system [T1070]; deleted,,
2026-10-29 01:57:39.387,carvelab,windows:persistence:removed_since_vss:registry_run_key,0,removed_since_vss,User,high,faramir_canary_20261029015739.exe,vss:0,User,"",0,C:\carvetest\faramir_canary_20261029015739.exe,"VSS snapshot created 2026-10-29 01:57:43 UTC, gone from live volume: partition_0_vss_0\Users\mallory_NTUSER.DAT",candidate,41,rule H3013 (low): Random-looking or tiny file name [T1036]; rule H3014 (low): No longer present on the live system [T1070]; removed since VSS,,
```

## Diagnostics

Anything that degrades a run is printed to stderr with a code, a number and a severity, and summarised at the end:

```
[WARN]  [ERR_WIN_TX_LOG_NOT_FOUND - 3028] Dirty hive but no .LOG1/.LOG2 could be located for: …\SYSTEM
[INFO]  [ERR_WIN_HIVE_RECOVERED - 3048] Dirty hive rebuilt from transaction logs: …\SOFTWARE using …\SOFTWARE.LOG1, …\SOFTWARE.LOG2
🩺 Diagnostics: 0 error(s), 1 warning(s), 6 info(s)
```

| Severity | Meaning |
|---|---|
| `ERROR` | An artifact could not be processed at all |
| `WARN` | Processed in degraded mode (dirty hive without logs, control set missing, parser panic caught) |
| `INFO` | Nothing lost (companion file skipped, log matched outside the hive folder, hive rebuilt). Shown with `--verbose` |

The catalogue is in `src/errors.rs`: `1xxx` system, `2xxx` ingestion, `3xxx` Windows registry, `4xxx` Linux, `5xxx` output, `6xxx` CLI, `7xxx` hunting.

## How it works

**Transaction logs.** A hive copied from a running system is almost always dirty: the last writes only exist in `.LOG1` / `.LOG2`. Faramir looks for the logs next to the hive, then anywhere under the evidence root, ranks the candidates by name and path, and keeps only the ones whose embedded hive name matches (so another user's `NTUSER.DAT.LOG1` is rejected). Every `HvLE` entry is checked before the parser sees it; a damaged tail is cut off and the valid prefix replayed. The replay runs in memory with [blockcarve](https://github.com/jupyterj0nes/blockcarve)'s `hive_logs` (the one caarea and masstin use): entries in consecutive sequence order, a gap stops it; an old-format (`DIRT`) log of Windows 7 / 8 is applied when its timestamp matches the hive. If nothing usable exists, the hive is scanned as it is on disk and the reason is logged. A clean hive is memory-mapped rather than loaded: the operating system pages it in as the techniques read it and lets the pages go when memory is short, so a 500 MB `SOFTWARE` costs no more RAM than the pages in use.

**Right hive, right root.** Each technique declares the registry root its paths belong to. A Run key is read from `NTUSER.DAT` as `SOFTWARE\Microsoft\...` and from the `SOFTWARE` hive as `Microsoft\...`, never the other way round. A hive of unknown kind is tried against every root.

**Deleted cells.** When a key or value is deleted, Windows only flips the sign of its cell size. Faramir walks every hive bin with its own bounds-checked parser, puts deleted keys back on their path through the parent chain, and reports the ones under a persistence location, plus orphan values whose data looks like a command line. A free cell is read whole: neighbours that are freed are merged into one, and what was a key or a value keeps its bytes inside it. What is found there passes stricter checks and is `medium`: such a key comes back by its path and its time alone, because the list that tied its values to it may have been another key's since, and its values come back as values of no known key. Text is read from every type that holds it: the strings of a `REG_MULTI_SZ`, and the paths inside the binary actions of a deleted task (`low`).

**What a hive held before.** A transaction log is written from its start again and again, and the entries of earlier rounds stay where the latest round has not reached. Every entry that verifies by its hashes is read, not only the ones a dirty hive still needs, and laid over the hive oldest first: a value of a persistence location that held other data then is a `previous_version` row, a value or a key that is gone and whose cell has been used again is a `deleted` one, each with the entry it was read from (`txlog:476`). Nothing is tied together across a page the logs do not have as it was at that moment.

**Files that are gone (NTFS).** A scheduled task, a Startup entry or a Group Policy script is a file, and deleting it leaves three traces. Its `$MFT` record, until it is used again: the name, the times and, while the clusters are free or when the file fitted in the record, the content, which is then read by the technique that reads such files. Its name in the slack of the folder's index (`$I30`), with the times the index had. And the records of the change journal (`$UsnJrnl`), the one place that says when it was deleted: a file created and removed is two rows, each at its own time. The part of the journal that is no longer on the disk is skipped, not read as zeros.

**What the log of the file system says (`$LogFile`).** NTFS logs what it is about to do to its own structures: a file record written, a name put into a folder or taken out of it, a record given back. The log is a ring (64 MB on most volumes: hours on a busy system, days on a quiet one), it cannot be turned off, and deleting the change journal does not touch it. faramir reads it on every NTFS volume of an image, in both layouts (1.1, and the 2.0 of Windows 10 and later), and gives a row for each file of the persistence folders that was deleted, renamed or moved away: its path, when it was created, when it was last written, its size.

Two limits. The log has no times of its own, so a deletion is placed between the two file creations logged around it, and the row says both. And it has no content: it records what NTFS does to its structures, not what files hold. A file the change journal already gives is left to the journal, which has the exact moment; the log is for when the journal is off, was deleted, or does not reach back far enough.

Tested on a disk made for it (five files created, then deleted or renamed with the journal off: all five come back with path, size and creation time, each deletion inside the four-second window its row gives) and on a 51 GB system image (153,604 records covering eight hours, 861 deletions, none in a persistence folder: no row).

**How sure a recovered row is.** `confidence` is `high` when the structure proves itself and all it needs is around it (a deleted key that is still a cell of its own under a path that reaches the root, a record of the change journal or of the log of the file system under a directory that is still that directory, a deleted file with its record and its content, a shadow copy), `medium` when part of what is around it is lost (a key inside a free cell, a path that no longer reaches the root, a value of no key, a file name with no content, a carved hive) and `low` for text read out of bytes with no structure of their own. `recovered_from` is where it was found, as `<kind>:<place>`, so the bytes can be looked at again. A date on a recovered row is the date the copy carries, not the date it was deleted, unless the row says so.

**Shadow copies.** Every snapshot of an NTFS partition goes through the same extraction as the live volume. A finding that exists only in a snapshot is reported once, with the snapshot's creation time.

**ext4 journal.** When ext4 deletes a file it zeroes the inode's extent tree, so the live inode table leads nowhere. The jbd2 journal, though, is a write-ahead log of metadata blocks: for every transaction it keeps the inode table blocks (size, times, extents) and directory blocks (name, inode number) as they were committed. Faramir walks the whole journal area, old transactions included, maps every copy to the inode table or the directory it belongs to, and compares against the live tree. A name that is gone, or that points at another inode now, is a deleted or replaced file: its last inode copy before the deletion (same generation, so a recycled inode number is not confused with a new file) gives size, mtime and extents; if those blocks are still free, the content is read back and the file goes through the same parsers as a live one, tagged `linux:deleted:…` with its deletion time, or `linux:previous_version:…`. A live file whose journal copies point at freed blocks yields its previous content the same way. Directory slack (what an older kernel leaves after `rm`) is read too. The journal is small and circular, so this covers the last hours or days, like a shadow copy does.

**Linux volumes.** Each partition is sniffed for what it holds (NTFS, ext, LVM, XFS, btrfs, LUKS, swap, FAT). An ext volume is opened with `ext4-view` and the files the Linux techniques read are copied out keeping their tree, following symlinked units but not symlinked directories, and skipping `/lib`, `/bin` and `/sbin` when they are the usr-merge links. An XFS volume is mounted read-only with the `rust-fs-xfs` driver (short-form, block, leaf and node directories, extent and B+tree forks, v5 checksums) and walked the same way. An LVM physical volume is parsed with the `lvm2` crate and every linear logical volume with an ext or XFS signature is read in place through its extent map, no temporary dump. One image reader is shared by the NTFS, VSS, ext and XFS code paths. The same layout masstin uses for its Linux logs.

**Carving.** With `--carve`, the image is read in 4 MB blocks and every sector-aligned `regf` signature is checked: primary hive, supported version, sane sizes, a hive bin right behind it. Each bin carries its own offset, so a hive is pulled out by following the chain and stops exactly where the chain breaks; the root key is verified before anything is kept. A truncated hive keeps its valid prefix and says so. Copies identical to a hive extracted from the live file system are skipped; a copy that only matches a shadow-copy hive is still carved, because a deleted hive seen in a snapshot and in the raw bytes is two pieces of evidence. Carved hives are written to the staging folder and go through the normal pipeline, transaction-log search included. A carved finding identical to a live one (same technique, location, value and access) is dropped and counted. On E01 images every read runs with a time budget, so a damaged segment costs a skipped window instead of a hung run. The block scanner and the guarded reader are the EVTX carver design from masstin.

**WMI subscriptions.** A subscription is three objects of the WMI repository: a filter (a query that says when), a consumer (what to do) and a binding of one to the other. Nothing of it is in the registry or in a file of its own. `OBJECTS.DATA` is a file of 8 KiB pages, each starting with a table of its records; a record is a class definition or an instance, and an instance starts with the SHA-256 of the name of its class. faramir reads the class definitions first (they say where each property of an instance is), then the instances of the filters, the bindings and the consumers. The index of the repository is not needed for that. A subscription is a row when its consumer runs something (`CommandLineEventConsumer`, `ActiveScriptEventConsumer`) or is of a class that is not one of Windows; the consumers of Windows that write to a log or a file or send a mail are left out, so the subscription every Windows has is not a row. A consumer that runs something is a row also when nothing binds it. The repository never writes a page in place: the mapping files say which pages are the current ones, and an object in a page they no longer name, or outside the records of its page, was deleted or replaced. It is a row tagged `deleted`, with low confidence, since nothing says how long ago that was; what a consumer that is still there ran before is said the same way. An object carries no time of its own: every object written in one run of the WMI service has the time that run started, so that is the time of the row, and the row says so. The reading was checked on the repository of a Windows server of the Windows 10 generation, with subscriptions created, changed and deleted on it: the deleted one and what the changed one ran before both came back from old pages (once the service had written its changes to the file, which took under two minutes). The mapping file of Windows 7 is read by the layout others have described and has not been tried on a real one (when no mapping file can be read every page counts as current, and that is said), and repositories of Windows XP are not read.

**What the event logs still say.** Windows writes an event when a service is installed (7045 in System, 4697 in Security), when a task is created, updated or deleted (4698, 4702, 4699 in Security, with the XML of the task; 106, 140, 141 in the scheduler's own log, with its name alone) and when a WMI consumer is bound to a filter (5861 of WMI-Activity; 19, 20, 21 of Sysmon). Removing the service or the task does not remove the event. Those five logs are read in every run, from the volume and from its shadow copies; only the chunks with one of the texts such an event has are parsed, which is a small part of a log, and a disk image has only those chunks copied out. An event about a service or a task the system has (the same name, or the same image) is not a row, since the technique that reads the registry or the task file gives it; what is left is what was installed and is there no more, at the time it was installed. A WMI binding is a row when the repository has no subscription with that consumer, one row however many times the log repeats it; the binding of a consumer of Windows that runs nothing is never one. The chunks are read by faramir started again as a reader, as below, so a damaged log ends that reader and not the run.

**Free space, and reading only that.** An NTFS volume keeps one bit for each of its clusters in `$Bitmap`, an ext2/3/4 volume one for each block in the bitmaps of its block groups: set when a file or the file system uses it. faramir reads them for every such volume of an image; what is outside every volume is free, and a volume whose map it does not read (another file system, BitLocker, LVM) is not known and is read whole. `--carve-unallocated` then reads only what is free: a block that is all in use is not read at all. On a 51 GB image with 27 GB in use the pass took 134 s where reading everything took 524 s. What it leaves out is what lies inside files, and that can be most of what carving finds: on that image the whole pass gave 68 hives (from the pagefile and what shadow copies keep) and 44 rows, the free space 2 hives and none. It also leaves out the `$MFT` of the volume, so a record found in free space is placed only when the records of its folders are in free space too. It is the mode for a second, quick look and for disks where what matters was deleted; `--carve` stays the whole pass.

**Linux persistence files as text.** A systemd unit, a crontab, an `authorized_keys` file: small text files, and on ext4 the content of a file starts where a block starts. When one is deleted the text stays in its blocks until they are used again. The carving pass looks at every sector of the free space (of all of it, when what it reads is no image): when it starts with text, the text is read to its end and kept when the whole of it is one of three things. A unit: only section headers, `Key=value` lines and comments, with a `[Service]`, `[Timer]`, `[Socket]` or `[Path]` section. A crontab: only comments, `NAME=value` lines and job lines whose five time fields can be, or an `@reboot` and the like. SSH keys: only lines with a key whose base64 holds the name of its own type, which is the first thing an encoded key says, alone or after the options of an `authorized_keys` line; a line that starts with a host is a `known_hosts` file and is not kept. Each fragment is written where the parsers of a live system expect such a file and read by them, so it gives the rows the file would have given: tagged `carved`, with no date (free space keeps none), confidence `low`, and where the text was. A unit is named after where it was found, since its file name is not in its text, and a public key file reads as an `authorized_keys` file with one key: the row says it may be either. A text identical to a file the evidence has, also one the ext4 journal gave back, is not a fragment: when the journal still has the deleted files it gives them with their dates and the text adds nothing; the text is what is left when the journal is gone (a disk formatted again, a journal that went round).

**`$MFT` records outside the `$MFT`.** A volume that was formatted again, a `$MFT` that moved, an older block of it kept elsewhere: the records of the files that were there stay in the bytes, 1 KiB each, with the name of the file, the folder it is in, its times and, for a small file, its content. A record carries an update sequence in the last two bytes of each of its sectors, which is what tells it from other bytes that start with `FILE`. The carving pass meets every record of the disk; it keeps the name and the parent of each folder and, of each file, where its record is and which folder it names. When the pass is over the folders are put in a tree (a folder whose record was used again for another does not count: the sequence number must be the one the file names), the folders where persistence files live are picked out, and only the records of the files in them are read again. A file is a row unless the volume has it with the same record and the same last write, or already gave it as a deleted record of its own `$MFT`. The row has what the file ran when the content is in the record (a small task, a script of a Startup folder) and the name alone when it is not, and says whether the record was of a deleted file, of a file the volume no longer has, or an earlier record of a file that is there. A file whose folders are not all found up to the root is not placed, and not given.

**Hives with no base block.** A hive whose file was deleted and whose first cluster was used again, or that was never in one piece on the disk, is not found by its `regf` signature. Its bins are: each starts with `hbin`, says how long it is and where it was in its hive, and its cells fill it exactly, which is what tells a bin from other bytes that start the same way. The carving pass keeps every such bin that is not a bin of a hive already read (extracted, or carved whole in the same pass). A file in one piece has all its bins at the same distance from where each says it is in the hive, so bins are grouped by that distance; bins that would lie on top of one another go to different groups. A group that holds the root key of its hive is written as a hive, with a base block made by faramir and an empty bin wherever one is missing, and read as any carved hive is; the hive it looks like (SYSTEM, SOFTWARE, a user's) is told by the keys under the root. A group without its root key is read key by key: a key is a row when the end of its path is the end of a persistence location (`CurrentVersion\Run`, `Services\x`), or when it holds an `ImagePath` with a `Start` or a `Type`, which is a service wherever it was. Everything that comes from loose bins has confidence `low`: a bin can be missing anywhere, and bins of two moments of the same hive can end up together.

**Event logs that were cleared.** The same pass keeps every 64 KiB event log chunk whose two checksums verify. A chunk that is byte for byte one of a log still on the volume is passed over, and so is one with none of the texts a persistence event has. The rest are read by faramir started again as a reader, because a chunk that is not what it claims can end the process that parses it: a chunk that kills the reader is left out and said. An event becomes a row at its own time when it says a service was installed, a task created, updated or deleted, or a WMI consumer bound to a filter, and when the log of its channel no longer has it (it is older than the oldest record that log holds today). The scheduler's own events name the task and nothing else: what they say of one task is one row. Clearing a log does not free all of it: Windows starts the log again at the beginning of the same file, so the first chunks are written over and what comes back is what was after them (on a lab server, a Task Scheduler log of 909 events was cleared: the events of 256 of the 303 tasks that had been created and deleted came back, the first 47 did not).

## Testing

```bash
cargo test
```

1,260+ tests. The suite builds its own hives and transaction logs (a small regf/HvLE writer with real Marvin32 hashes), replays a real Windows 10 dirty hive and compares the result with `rla.exe` byte for byte, replays a real Windows 7 dirty hive and compares it with the copy Windows 7 recovered, cross-checks deleted-cell recovery with `RECmd --recover`, runs a synthetic Cortex XDR package through the binary end to end, reads synthetic VHD, VHDX and VMDK images through the NTFS extractor, and carves hives out of synthetic disks with bad sectors, stalled reads, overwritten bins and copies cut by the end of the image, and checks the 17 techniques added after the IRFlow and Autoruns comparison (browser profiles and policy files included) against synthetic hives and trees. The hunt is tested rule by rule (every rule has a row that fires it and stock rows that do not), on a synthetic 40-host fleet where the one odd service comes out `significant` and forty ordinary vendor agents come out `habitual`, on a single host with and without a baseline, on the stock Ubuntu rows a real collection produced, through the binary with a UAC tree, `--baseline`, `--known-good`, `--carry-marks` and `--no-hunt`, and on the lab (see *Measured* under Hunting): three clean hosts that give nothing and a planted domain controller. `scripts/carve_lab.ps1` builds a real NTFS volume on a Windows host (saved hives, a shadow copy, deletions with TRIM off) and `cargo test --test test_carve_lab -- --ignored` with `FARAMIR_CARVELAB` pointing at its output checks every carved hive against the clusters NTFS had given the file. `scripts/linux_collect.sh` makes a read-only UAC-style collection of a Linux host; the one taken from an Ubuntu 22.04 domain member is what the usr-merge deduplication, host-relative paths and timestamp format were corrected against. `scripts/linux_disk_lab.sh` builds, on a Linux host, a GPT+ext4 image and an MBR+LVM+ext4 image with one canary per technique (both ship as fixtures under `tests/fixtures/linux_disk/`) plus a 256 MB ext4 image of that host's real configuration for `cargo test --test test_linux_disk -- --ignored` with `FARAMIR_LINUXDISK`.

## Roadmap

What is known to be missing or imperfect, and what it means for the rows you get today, is in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Credits

- [Boromir](https://github.com/Alexgpsec/Persistence_Boromir), the idea of Faramir and its first Rust port ([Alexgpsec/faramir](https://github.com/Alexgpsec/faramir)): [@Alexgpsec](https://github.com/Alexgpsec) (Alejandro Gamboa)
- Boromir co-author, evidence ingestion, Linux suite, timeline format, hive recovery and the readers ported from masstin: [@jupyterj0nes](https://github.com/jupyterj0nes)
- Dirty-hive test vector from [nt_hive2](https://codeberg.org/janstarke/nt_hive2), the registry parser Faramir is built on
- Windows 7 dirty-hive test vector from [yarp](https://github.com/msuhanov/yarp)
- The titles of the window are set in [Cinzel](https://github.com/NDISCOVER/Cinzel) by Natanael Gama, under the SIL Open Font License 1.1 ([`resources/fonts/OFL.txt`](resources/fonts/OFL.txt))

## License

GNU Affero General Public License v3.0 ([`LICENSE`](LICENSE)). Copyright Alejandro Gamboa and jupyterj0nes.
