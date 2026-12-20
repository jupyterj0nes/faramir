[← faramir](../README.md)

# Cases

A case is for evidence that arrives over days. `--case` keeps what each piece gave, so adding one reads only that one:

```bash
faramir --case acme -f SRV01.E01 --baseline 2026-10-20     # creates acme.faramir and acme.csv
faramir --case acme -f DC01-triage.zip -d mounted/WS07     # reads the two new pieces, hunts all three again
faramir --case acme --baseline 2026-10-12                  # another date: nothing is read, the hunt runs again
faramir --case acme --remove SRV01.E01                     # its rows leave the timeline
```

A piece of evidence in which nothing is recognised (a folder with no disk image, no package, no hives and no Windows or Linux tree; a file that is none of those) is kept as failed with `ERR_ING_NOTHING_RECOGNISED`, not as read with 0 rows. Before a piece is read the run says what it found under it and what it left out, and `--progress-json` gives it as an `inventory` line.

The hunt always runs over the rows of the whole case, because it compares hosts with each other: an entry seen on one host of three is not what it was when there was one host. The timeline of a case built piece by piece is the one a single run over all the evidence gives, byte for byte, and the verdict and notes already written in it are kept on every row the new timeline still has. A mark of a row that is gone (its evidence was taken out with `--remove`, or reads differently now) has no row to go onto: the run says how many there are (`ERR_HUNT_MARKS_LOADED`, 7013; `marks_unmatched` on the `written` line of `--progress-json`) and keeps each of them in the case, under its `marks_left` part, with the 14 event columns of its row, its verdict, its notes and when it was found gone. A later run that has the row again (the evidence is added back) puts the mark back on it and takes it out of `marks_left`. `--state-part marks_left --state-to left.json` writes them to a file. No `.bak` is written. `--baseline`, `--alpha`, `--known-good`, `--carve` and `--no-hunt` are remembered in the case; `--baseline none`, `--known-good none`, `--no-carve` and `--hunt` undo them. `--carve-unallocated` is not remembered: it counts for the run it is given to, which reads again the pieces that were not carved. `--reanalyse` reads every piece again, `--progress-json` prints the run as JSON lines for a script: the run as a whole (`start`, `target_start`, `target_done`, `evidence_done`, `hunting`, `hunt`, `written`, `end`) and, between the start and the end of each piece, its reading: a `step` line for what is being done (the image opened, each volume and shadow copy copied out as `n` of `of`, the files that are gone, each hive searched for deleted keys, the event logs) and a `technique` line as each technique ends, with the `rows` it gave and `done` of `of`. With `--carve`, a `carve` and a `carve_done` line go around the carving of each image, and between them a `carve_progress` line about twice a second says how far it is: `done` of the `of` bytes of its `source`. It is all the window draws while it reads, and where its bar of the carving and its time left come from.

## One file, and where it is

faramir keeps everything it remembers of a timeline in **one file**: the case (its evidence, its settings, the figures of the last run), the views, the notes, how the window was left, the marks of rows that are gone, the agentc00pr case the timeline was taken to. A run leaves the timeline and at most that file, and nothing else: no `.bak`, no `.tmp`, no file per feature.

Which file it is depends on where the timeline is:

| The timeline is | faramir keeps its part in | Next to the timeline |
|---|---|---|
| **outside** any agentc00pr case | `BASE.faramir` next to it. `BASE` is the name of the timeline without `.csv` and without a `.faramir` at its end: `WS01.csv` and `WS01.faramir.csv` are both kept in `WS01.faramir` (never `WS01.faramir.faramir`). Made the first time there is something to keep | the CSV and `BASE.faramir` |
| **inside** an agentc00pr case: a folder above it holds a `case.json` (faramir walks up from the folder of the timeline; the nearest one is the case) | the ONE file of that case, `<case folder>/case.agentc00pr`, shared by every timeline and every tool of the case | the CSV, and nothing else |

The file of a case has one entry for each timeline, named by its path from the case folder with forward slashes, and in it one object for each tool:

```json
{
  "agentc00pr_file": 2,
  "timelines": {
    "processed/WS01/faramir/WS01.faramir.csv": {
      "faramir": { "faramir_case": 1, "timeline": "WS01.faramir.csv", "views": {"saved": []}, "notes": "…" },
      "masstin": { }
    }
  }
}
```

faramir's object there is exactly what `BASE.faramir` would hold. faramir changes only its own object: the other keys of the file, the other timelines and the other tools' objects are written back as the text they were. It never writes `case.json`. The `AGENTC00PR_CASE` variable does not make a timeline part of a case: only a `case.json` above it does.

**A case of faramir (`--case`) is always its own file.** It holds the rows of all its evidence, megabytes of them, and every tool of an agentc00pr case rewrites `case.agentc00pr`: with the rows in it, each of those writings would copy them. So `faramir --case NAME` writes `NAME.faramir` wherever it is, also inside an agentc00pr case (agentc00pr itself runs faramir with `-o`, never `--case`, so a case made by agentc00pr has no such file). Measured on a case of 400,000 rows (90 MB), release build, on an Apple M-series laptop: another tool that parses the shared file to change its own small object takes 0.2 ms on the file of a case with 40 timelines and no rows (12.5 KB), and 285 ms with those rows in it. What was kept of a timeline in `case.agentc00pr` before it became a case goes into the case file with it.

How the file is written, in both places:

- **Each writer changes its own keys.** Every writing reads the file again first and changes only what it was asked to: a run writes `faramir_case`, `name`, `created`, `timeline`, `settings`, `evidence` and `last_run`; the window and the options of the command line write `views`, `notes`, `window`, `marks_left` and `agentc00pr`. A view kept in the window while a run goes on is still there when the run ends, and two commands that keep a view at the same time both find theirs in the list. A key this faramir does not know (a later version wrote it) is written back as it was, at the top of the object and inside the parts faramir reads (the settings, a piece of evidence, the figures of a run, a view, a filter).
- **Whole, or not at all.** The file is written under a temporary name of its own in the same folder (`<file>.faramir-tmp-<pid>-<n>`) and put in place when complete; the temporary file is removed when the writing fails. When another program wrote the file between the reading and the writing, the change is made again on what is there now, up to eight times (`ERR_CASE_STATE_BUSY`, 8020, after that). The writings of faramir itself take turns: for the milliseconds one takes there is a `<file>.faramir-lock` beside the file, removed at its end.
- **Only when something changed.** A key that already holds what is asked is not written: the file keeps its date. The window writes how it was left once, when it closes, with the notes typed and not saved; not at each click. Writing one small key does not parse the rest: it passes through as text. On the 90 MB case above, keeping a note in the case file takes 77 ms and writes 90 MB, where parsing every row and writing the whole case indented took 198 ms and wrote 147 MB; asking for a key that already holds the value takes 62 ms and writes nothing (`measure_one_small_key_on_a_big_case` in `src/case.rs` gives the figures).
- **A file that does not read is left alone.** A case file that is not JSON, or is of a later format, is never written over (`ERR_CASE_UNREADABLE`, 8001); the same for `case.agentc00pr` when it is not a JSON object, does not carry agentc00pr's mark (`agentc00pr_file`), or holds a `timelines`, an entry or a `faramir` object that is not an object (`ERR_CASE_STATE_UNREADABLE`, 8018). faramir does not start a file of its own next to the timeline instead. The rows of the timeline are still read and marked: the timeline does not depend on that file.
- **Files of older versions are taken in.** Read where they are, and moved by the next thing kept: the content is written to its place, read back to check it is the same, and only then removed from where it was (`ERR_CASE_STATE_ADOPT`, 8019, when it is not the same or cannot be removed: both are left). Inside an agentc00pr case: a `BASE.faramir` that is not a case that was run, a doubled `X.faramir.faramir`, and faramir's key of a per-timeline `NAME.agentc00pr` go into `case.agentc00pr`. Outside: a doubled `X.faramir.faramir` and faramir's key of a per-timeline `NAME.agentc00pr` go into `BASE.faramir`. The other tools' keys of a `NAME.agentc00pr` stay in it for them to move. Reading alone moves nothing.
- **Two timelines, one name.** `WS01.csv` and `WS01.faramir.csv` in one folder outside a case would both be kept in `WS01.faramir`. The file says which timeline it is of (its `timeline` key): the second one to come uses `WS01.faramir.faramir`, and a timeline that has no second name is refused with `ERR_CASE_STATE_OTHER_TIMELINE` (8022). Inside a case each timeline has its own entry.

A timeline written **without a case** (`-o`, or by agentc00pr) is worked on with `--timeline CSV`, as `--case` works on a case:

```bash
faramir --timeline out.csv --filter hunt=significant --save-view "the lead"   # kept in out.faramir, or in the case file
faramir --timeline out.csv --set-notes "first seen on the 27th"
faramir --timeline out.csv --mark 12 --verdict confirmed                      # written in out.csv itself
faramir --timeline out.csv --state                                            # which place is used, why, and each part
faramir --case acme --state-part marks_left --state-to left.json              # one part, to a file you name
```

`--state` says which of the two places is used and why, then one line for each part kept:

```text
Kept in: /cases/lab/case.agentc00pr
  under "timelines" -> "processed/WS01/faramir/WS01.faramir.csv" -> "faramir"
  why: the timeline is inside the agentc00pr case /cases/lab (that folder holds a case.json); a case has ONE file for all its timelines and tools, and faramir writes nothing next to the timeline
  faramir_case   the format's version, 1
  name           the name of the case: WS01
  timeline       the timeline it is of: WS01.faramir.csv
  views          2 view(s) kept (--views, --save-view)
  notes          the notes of the case, 23 character(s) (--notes)
  window         how the window was left: its filter, its order, its view
```

`--case X` given alone on a file that keeps a timeline no case wrote is refused (`ERR_CASE_STATE_OTHER_TIMELINE`, 8022): there is no evidence in it to hunt again, and running it would write an empty timeline over the one it is of. Give evidence (`-d`, `-f`) to make it a case, or work on the timeline with `--timeline`.

What else can be in the folder of a timeline, and when: a `faramir-temp` folder, only while a run is going on and only when the system's disk is short of room (see [What a run takes from the machine](usage.md#what-a-run-takes-from-the-machine)); it is removed when the run ends. A `<timeline>.prev.csv` next to a timeline is not faramir's: agentc00pr renames the timeline to that before it runs faramir again, to carry its marks over (`--carry-marks`).
