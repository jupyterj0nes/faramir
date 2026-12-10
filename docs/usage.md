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

In a case, this machine is read again each time `--live` is given: it is not what it was. What needs the raw disk is not in a live reading (the deleted files of the volume, `--carve`); the registry entries that were deleted are, since the hives hold them.

## What a run takes from the machine

A run over many images should never be why a machine stops answering, so faramir is fast when there is plenty and patient when there is not.

| | What it does | To change it |
|---|---|---|
| Temporary disk | What is copied out of the evidence to be read goes to the system's temporary folder; beside the timeline (`faramir-temp`) when the system's disk has less than 20 GB free and the timeline's has twice as much. | `--temp <DIR>`, `FARAMIR_TEMP` |
| Its reserve | The disk keeps 2 GB free, or an eighth of a small disk. A target that would not leave them waits; after 10 minutes it is left out, said so, and in a case read by the next run. | `FARAMIR_TEMP_RESERVE_MB`, `FARAMIR_SPACE_WAIT_MIN` |
| Memory | While targets are running, another starts only with 1 GB free (an eighth of a small machine); otherwise it waits for them. One target always runs. | `FARAMIR_MEMORY_FLOOR_MB`, `FARAMIR_MEMORY_WAIT_MIN`, `--jobs` |
| Killed runs | Each run deletes the temporary folders of runs that are no longer there. | |

The timeline is the same whatever waited.
