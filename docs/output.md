[← faramir](../README.md)

# Output and diagnostics

## The columns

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
| 9 | `recovered_from` | `src_ip` | Where an entry that is not `live` was found: `hive_cell:0x9bc0b8`, `hive_free_space:0x3d3328`, `txlog:476`, `usn:0x22a7d6f0`, `logfile:0x107f60` (the number of the record in `$LogFile`), `mft_record:1234`, `i30_slack:1234`, `iis_history:CFGHISTORY_0000000003` (the last copy IIS kept of its configuration that has the entry), `vss:0`, `carved:0x1f400000`, `evtx:0x3fe10000:4242`, `eventlog:4242` (the id of the record in its log), `wmi_page:812` (the page of the WMI repository); empty for `live` |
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
2026-10-28 16:04:46.000,web01,linux:sudoers:nopasswd,0,live,root,"",sudo,"",%Leadership,"",0,Sudoers [line 55]: %Leadership   ALL=(ALL) NOPASSWD:ALL,/etc/sudoers,candidate,29,rule H2009 (medium): sudo without password for a user [T1548.003]; written after the baseline,,
2022-01-08 20:02:36.000,web01,linux:cron:system_job,0,live,root,"",test,"",root,"",0,System Cron: test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron,/etc/cron.d/e2scrub_all,habitual,0,stock Linux entry; on the clean reference hosts,,
2026-10-28 14:40:23.000,web01,linux:ssh:authorized_key,0,live,analyst,"",sshd,"",analyst,"",0,SSH Key (ssh-rsa) Comment: analyst@workstation01,/home/analyst/.ssh/authorized_keys,candidate,0,written after the baseline,,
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

The catalogue is in `src/errors.rs`: `1xxx` system, `2xxx` ingestion, `3xxx` Windows registry, `4xxx` Linux, `5xxx` output, `6xxx` CLI, `7xxx` hunting, `8xxx` cases and the work on them (the window too), `9xxx` this machine (`--live`, `--live-remove`). How a run ends on them is in [Exit codes](usage.md#exit-codes).
