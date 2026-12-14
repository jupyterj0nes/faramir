<p align="center"><img src="docs/faramir.svg" alt="Faramir" width="720"></p>

<p align="center">
<strong>What will still be there when the machine reboots.</strong><br>
Every autostart, hijack and backdoor of a Windows or Linux host, live or deleted, in one timeline, each row flagged by how much it deserves a look. One binary: nothing to mount, nothing to install.
</p>

<p align="center">
<a href="https://github.com/jupyterj0nes/faramir/releases/latest"><img src="https://img.shields.io/github/v/release/jupyterj0nes/faramir?label=release" alt="Release"></a>
<img src="https://img.shields.io/badge/Rust-stable-orange?logo=rust" alt="Rust">
<img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue" alt="Platform">
<img src="https://img.shields.io/badge/tests-1432%20passing-brightgreen" alt="Tests">
<img src="https://img.shields.io/badge/license-AGPL--3.0-lightgrey" alt="License">
</p>

<p align="center"><img src="docs/media/faramir-hook.gif" alt="Evidence dropped on the window of Faramir: every technique lights up as it is read, the disks are carved for what was deleted, the hunt says what it found, and a host opens with what the attacker left written first" width="100%"></p>

<p align="center"><em>Six public images of compromised machines dropped on the window: every technique lit as it is read, the disks carved for what was deleted, the hunt, and a host with what the attacker left first. The whole walkthrough as a five-minute video: <a href="https://weinvestigateanything.com/en/tools/faramir-window/">the window, step by step</a>.</em></p>

Faramir is the Rust successor of [Boromir](https://github.com/Alexgpsec/Persistence_Boromir), Alejandro Gamboa's Python persistence hunter. *The younger brother, wiser and swifter... and alive!*

## From the evidence to the persistence

1. **The evidence, as it comes.** A disk image (E01, raw, VMDK, VHD/VHDX, QCOW2), a triage package (KAPE, Velociraptor, Cortex XDR, CyLR, UAC), a mounted volume or a single hive. Faramir finds the volumes, takes out the registry hives and the Linux configuration it needs, and rebuilds dirty hives from their transaction logs. [Supported evidence →](docs/evidence.md)
2. **Every place persistence hides.** 76 Windows techniques, each read from the hive it lives in, and the Linux ones: cron and `at`, systemd and SysV init, shell profiles, the scripts run at login and when a network comes up, SSH, sudoers, PAM, polkit, udev, kernel modules, git hooks, what an initramfs runs. WMI subscriptions and BITS jobs are read from their own files. [Detected techniques →](docs/techniques.md)
3. **What was deleted, too.** Keys and values recovered from freed hive cells, what a Volume Shadow Copy still has, tasks and Startup entries from the `$MFT` and the change journal, the services and tasks the event logs saw installed, and with `--carve` the hives and log chunks no file system points to any more. [How it works →](docs/how-it-works.md)
4. **It says what to look at.** Every row gets a state: a catalogue of what known-bad persistence looks like, and a statistical test that asks how unusual the entry is among the hosts of the case. No rules to write; the only date it asks for is when the investigation starts. [Hunting →](docs/hunting.md)
5. **A window to read the case in.** Charts, a chronicle of every host over time, a map of the hosts where each one opens into everything that persists on it, and the table. Your verdicts and notes go into the timeline, and a row opens in agentc00pr (the case workbench of the same family, not public yet) and back. [The window →](docs/window.md)

The long version, with walkthroughs, is at [weinvestigateanything.com](https://weinvestigateanything.com/en/tools/faramir-persistence/) ([en español](https://weinvestigateanything.com/es/tools/faramir-persistence/)).

## The window, step by step

Start it with `faramir --ui`, or a double click on Windows. The recordings are real: six public images and triages of compromised machines (The Stolen Szechuan Sauce, a WannaCry triage, two Linux servers and the SysInternals case), read in 66 seconds. Every step has its command line, because the window only runs `faramir --case` underneath.

**1. Drop the evidence.** Drag a folder of disk images and triages onto the window, or the files one by one. A new case asks once how it is hunted, with every option explained. While it reads, each technique lights up with the rows it gave and the window says what it is doing.

<p align="center"><img src="docs/media/step1-evidence.gif" alt="A folder of evidence dragged from File Explorer onto the window, the options of a new case, the techniques lighting up as they are read, and what the hunt found" width="100%"></p>

```bash
faramir --case six-hosts -d /evidence/public
```

**2. Read the case at a glance.** The overview: what the hunt flagged, persistence over time, techniques, hosts. Every chart is a filter: click a host, a bar or a state, and `Esc` to clear it.

<p align="center"><img src="docs/media/step2-overview.gif" alt="The overview of a case, filtered by clicking a host and then by the significant rows" width="100%"></p>

**3. See when it was written.** The chronicle: one lane per host, a mark for each row the hunt flagged. Point at a mark to read it, use the wheel to go closer, click it to open its row.

<p align="center"><img src="docs/media/step3-chronicle.gif" alt="The chronicle: lanes of hosts over time, a mark pointed at, zoomed in, and clicked to open its row" width="100%"></p>

**4. Open a host.** The explorer: the hosts as a map, a thread between two that share a flagged entry. Click one and everything that persists on it is written out, one tile per technique, the flagged entries first.

<p align="center"><img src="docs/media/step4-explorer.gif" alt="The map of hosts, a host opened into one tile per technique with the flagged entries first, and a technique as a list" width="100%"></p>

```bash
faramir --ui --case six-hosts --ui-host DC01
```

**5. Decide, and write it down.** The timeline: the flagged rows with the highest score first, a search over every column, and for each row why it was flagged and where it was read from. Your verdict and your note are written into the CSV.

<p align="center"><img src="docs/media/step5-verdict.gif" alt="The flagged rows by score, a search, the detail of a row with why it was flagged, and a verdict with a note saved" width="100%"></p>

The same walkthrough with the full video and more detail: [in English](https://weinvestigateanything.com/en/tools/faramir-window/) · [en español](https://weinvestigateanything.com/es/tools/faramir-window/). Everything the window does: [docs/window.md](docs/window.md).

## Quick start

One file, no installer, no runtime to install. Get the one for your system from the [Releases page](https://github.com/jupyterj0nes/faramir/releases/latest):

| File | Platform |
|---|---|
| `faramir-<version>-windows.exe` | Windows 10/11, Server 2016+ |
| `faramir-<version>-linux` | Linux x86_64, built on Ubuntu 24.04 (glibc 2.39); on an older distribution, build from source |
| `faramir-<version>-macos-arm64` | macOS on Apple Silicon |
| `faramir-<version>-macos-x86_64` | macOS on Intel |

**Windows** (PowerShell, in the folder you downloaded to):

```powershell
Rename-Item faramir-v1.0.3-windows.exe faramir.exe
.\faramir.exe                                          # the window: drop the evidence on it
.\faramir.exe -f D:\cases\HRSERVER.E01 -o hrserver.csv   # or straight to a timeline
.\faramir.exe --live --ui                                # this computer, as it is now (asks for administrator rights)
```

A double click on the file opens the window too. The binary is not code-signed: SmartScreen may ask once (**More info**, then **Run anyway**).

**Linux and macOS**:

```bash
mv faramir-v1.0.3-linux faramir && chmod +x faramir     # macOS: also  xattr -d com.apple.quarantine faramir
./faramir -f /cases/HRSERVER.E01 -o hrserver.csv
sudo ./faramir -d / -o this-host.csv                    # the machine you are on
```

A case, for evidence that arrives over days: each piece is read once, and the hunt runs over all of it. Everything the window does is on the command line too.

```bash
faramir --case acme -f SRV01.E01 --baseline 2026-10-20
faramir --case acme -f DC01-triage.zip -d mounted/WS07
faramir --ui --case acme        # the window, on that case
```

From source, on stable Rust: `cargo build --release` (the command line), `cargo build --release --features ui` (with the window).

## What it reads

| Evidence | What faramir takes from it |
|---|---|
| **Disk images** | E01, raw and split raw, VMDK, VHD / VHDX, QCOW2, cloud snapshots with no extension (known by their content). NTFS, ext4 and XFS, LVM included; BitLocker reported. Every Volume Shadow Copy is read and compared with the live volume. |
| **Triage packages** | KAPE, Velociraptor, Cortex XDR (the offline collector and the online triage), CyLR, UAC, plain zips and tarballs nested in each other. |
| **Windows** | `SOFTWARE`, `SYSTEM`, every `NTUSER.DAT`, `DEFAULT` and `UsrClass.dat`, with their transaction logs replayed; scheduled tasks, Startup folders, Group Policy scripts, the WMI repository, the BITS queue, the IIS configuration with the history IIS keeps of it, the event logs, browser extensions and policies. |
| **Linux** | cron, systemd, shell profiles, SSH, sudoers, PAM, udev, kernel modules, package hooks, `ld.so.preload`; on ext4, deleted and rewritten files through the journal. |
| **Raw bytes** (`--carve`) | Registry hives, hive bins, `$MFT` records and event log chunks in an image, a pagefile or a memory dump; the text of Linux units, crontabs and SSH keys in the free space. |

Everything lands in one CSV of 19 columns, the same verticals as [masstin](https://github.com/jupyterj0nes/masstin)'s timeline, so a persistence timeline and a lateral-movement one line up column by column. [The columns →](docs/output.md)

## What it touches

- **The evidence is never written.** Images, packages and hives are opened for reading; what has to be parsed is copied to a temporary folder (`--temp`) and deleted when the run ends. The files faramir writes are its timeline (`.csv`) and its case file (`.faramir`).
- **No network, no telemetry.** faramir opens no connection and checks for no update. It runs on an analysis machine with no network.
- **`--live` reads the Windows it runs on** through a Volume Shadow Copy that it creates and removes; its working copy goes under `%LOCALAPPDATA%\faramir\live` and is deleted after the reading. Both use free room of the system drive while the reading lasts: on a machine you mean to image, image first.
- **`--live-remove` is the only thing that changes a system**, and only with `--yes` (or the **Remove** button): one entry, and only if what is on the system now still runs what the row said, copied first, with the command that puts it back. Drivers, the services of Windows itself and the keys Windows needs to start are refused.
- Found a bug, or a technique it misses? [Open an issue](https://github.com/jupyterj0nes/faramir/issues).

## Does it find it?

Run with nothing but the evidence on public images of compromised machines, whose answers are published:

| Public evidence | Rows | Flagged | Of the intrusion |
|---|---|---|---|
| [The Stolen Szechuan Sauce](https://dfirmadness.com/the-stolen-szechuan-sauce/), domain controller (Server 2012 R2) | 797 | 6 | 5: the Run value with the PowerShell payload, three getsystem services, the attacker's service in `System32` |
| The same case, the desktop (Windows 10) | 1,506 | 7 | 3 |
| [KAPE triage of a host with WannaCry](https://github.com/cado-security/kape-wannacry) | 1,182 | 6 | 1: the Run value of `tasksche.exe`, first by score |
| [Compromised HDFS cluster](https://github.com/ashemery/LinuxForensics), the master (Ubuntu 16.04) | 1,346 | 10 | 2: the unit that runs the web shell, and the editor's deleted swap file of it |
| [Compromised web server](https://github.com/ashemery/LinuxForensics) (Ubuntu 14.04) | 340 | 14 | 0: the intruder persisted with accounts, which faramir does not list |
| [SysInternals case](https://archive.org/details/sysinternals-case) (Ali Hadi) (Windows 10) | 1,434 | 21 | 1: the service the fake tool installs in `C:\Windows`; the rest is what removing a product left behind |

On the two clean Windows hosts the rules were measured on, the same build flags one row. What each run found, what it missed and what it changed in the rules: [Hunting →](docs/hunting.md#measured-on-public-evidence)

## How the hunt decides

Every row gets three things: a state (`hunt`), a number from 0 to 100 (`hunt_score`) and the reason in words (`hunt_why`).

**The number says how rare the row is, not how malicious.** Ten points are ten times rarer: 10 is one clean row in ten, 20 one in a hundred, 30 one in a thousand.

```
hunt_score = the larger of    A) the rules that fired, added up
                              B) the statistical test
                              (never both added; 100 at most)
```

**A) The rules.** Each one reads one fact of the entry: its command, its folder, its name. What a rule is worth is measured, not chosen: how seldom its pattern shows on clean machines.

| Rule | Examples | Points | State it gives |
|---|---|---|---|
| high | encoded PowerShell, `mshta http://…`, a system name outside its folder, a reverse shell, `ld.so.preload` | 33 on Windows, 29 on Linux when it never fired on a clean machine | `significant` |
| medium | PowerShell with a hidden window, a remote-management tool, a cron job every minute, a script in a folder nothing is installed in | the same when it never fired; 23 to 30 when a few clean rows show it | `candidate` |
| low | no longer on the system, a random-looking name, runs from AppData | measured the same way: 18 to 33 | none by itself on a tested row; `candidate` on a row nothing else judged |

Two rules that read different facts add: a hidden PowerShell (33) that runs a script from a folder nothing is installed in (33) is 66. Rules that read the same fact count once: three rules that all say "it is in AppData" are worth the heaviest of the three.

**B) The statistical test.** It needs something to compare with: a date (`--baseline`) or several hosts. Without either it is off, and everything comes from the rules. It asks four questions of a row, each against the other rows of the same technique:

| Question | Weighs a lot when |
|---|---|
| How many entries live in this kind of folder? | it is the only service in `ProgramData` among 1,200 |
| How many have a name of this shape? | it is the only one with a random-looking name |
| On how many hosts is this same entry? | it is on 1 host of 40; nothing if it is on all of them |
| Were several techniques written on this host in the same minute? | a Run value, a task and a service appear together |

The four become one figure, compared with the reference rows: 13 points if one reference row in twenty is as unusual, 20 if one in a hundred, 30 if one in a thousand. With N reference rows it can never say more than "one in N + 1".

**What takes a row out.** One thing gives 0 points whatever fired: the entry is on the clean reference hosts built in, or in your `--known-good` CSV. The other three give 0 points only while no medium or high rule fires; a rule that fires gives its state and its points:

| The entry | No medium or high rule | A medium rule | A high rule |
|---|---|---|---|
| is on the clean reference hosts built in, or in your `--known-good` CSV | `habitual`, 0 | `habitual`, 0 | `habitual`, 0 |
| is a stock entry of the system | `habitual`, 0 | `habitual`, 0. `candidate` when only its folder makes it stock and the rule reads its command line | `significant` |
| is on several hosts of the case | `habitual`, 0 | `candidate` | `significant` |
| was written before `--baseline` | `baseline`, 0 | `candidate` | `significant` |

**Reading the number.** 0 to 21: like any other. 22 to 47: one strong rule. 48 to 73: two rules that read different facts. 74 and up: three or more. The decision stays yours, in `verdict`.

**No black box.** `faramir --case X --why ROW`, or **Why this score?** beside any row in the window, lays out the number of that row: each rule with the points it added, the ones that count once, the test, the total. `--rules` lists every rule with what it is worth, and `--rule H1002=off` or `--rule H1027=high` turns one off or gives it another level for your case. [Usage →](docs/usage.md#why-a-row-has-its-score)

**The window and the command line do the same.** What you do with a case in the window (narrow the rows, mark them, keep notes and views, read the figures) has its option: `--rows --filter hunt=significant`, `--mark 12 --verdict suspicious`, `--notes`, `--view`, `--summary`, `--export`. [Usage →](docs/usage.md#working-a-case-from-the-command-line)

Every rule, where each criterion comes from and what was measured: [Hunting →](docs/hunting.md)

The rules are kept honest by a corpus in the repository: 184 persistence rows in the shape attacks leave them and 130 rows of ordinary software that look a little odd. 183 of the 184 are flagged; 11 of the 130 ordinary rows still come out `significant`, which is the false-alarm rate, in the open; and a change to a rule that moves a row fails the tests.

## Documentation

| Topic | Where |
|---|---|
| Every option, examples for each kind of evidence, what a run takes from the machine | [docs/usage.md](docs/usage.md) |
| Cases: evidence that arrives over days | [docs/cases.md](docs/cases.md) |
| A case of IIS servers: what to collect, the baseline, reading the timeline | [docs/iis.md](docs/iis.md) |
| The window: views, verdicts and notes, agentc00pr | [docs/window.md](docs/window.md) |
| Supported evidence, format by format | [docs/evidence.md](docs/evidence.md) |
| Detected techniques, Windows and Linux, with their MITRE ATT&CK ids | [docs/techniques.md](docs/techniques.md) |
| Hunting: states, rules, the statistical test, clean hosts | [docs/hunting.md](docs/hunting.md) |
| The timeline's columns · diagnostic codes | [docs/output.md](docs/output.md) |
| How it works: transaction logs, deleted persistence, carving · testing | [docs/how-it-works.md](docs/how-it-works.md) |
| Articles, in English and Spanish | [faramir at a glance](https://weinvestigateanything.com/en/tools/faramir-persistence/) · [the window, step by step](https://weinvestigateanything.com/en/tools/faramir-window/) · [every place it looks](https://weinvestigateanything.com/en/tools/faramir-techniques/) · [on public evidence](https://weinvestigateanything.com/en/tools/faramir-public-evidence/) |

`faramir --help` lists every action and flag. [CHANGELOG.md](CHANGELOG.md) says what changed in each release.

## Roadmap

What is known to be missing or imperfect, and what it means for the rows you get today, is in [docs/ROADMAP.md](docs/ROADMAP.md).

## Credits

- [Boromir](https://github.com/Alexgpsec/Persistence_Boromir), the idea of Faramir and its first Rust port ([Alexgpsec/faramir](https://github.com/Alexgpsec/faramir)): [@Alexgpsec](https://github.com/Alexgpsec) (Alejandro Gamboa)
- Boromir co-author, evidence ingestion, Linux suite, timeline format, hive recovery and the readers ported from masstin: [@jupyterj0nes](https://github.com/jupyterj0nes) (Toño Díaz)
- Dirty-hive test vector from [nt_hive2](https://crates.io/crates/nt_hive2), the registry parser Faramir is built on
- Windows 7 dirty-hive test vector from [yarp](https://github.com/msuhanov/yarp)
- The titles of the window are set in [Cinzel](https://github.com/NDISCOVER/Cinzel) by Natanael Gama, under the SIL Open Font License 1.1 ([`resources/fonts/OFL.txt`](resources/fonts/OFL.txt))

Licensed under the GNU Affero General Public License v3.0 ([`LICENSE`](LICENSE)). Copyright Alejandro Gamboa and Toño Díaz (jupyterj0nes).
