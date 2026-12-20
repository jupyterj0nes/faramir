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

**What is in the file of a case is what is remembered, and it is small.** A case of faramir (`--case`) made inside an agentc00pr case is kept in `case.agentc00pr` too, with nothing next to its timeline; its entry says which case file it was given as (`case_file`), so `--case NAME` finds it. But the rows of its evidence are megabytes, and every tool of the case rewrites that file: they are kept out of it, in the `cache` folder of the case (the part of an agentc00pr case that may be deleted and made again), one file for each timeline named after its path from the case folder: `cache/faramir/processed_WS01_faramir_WS01.faramir.csv.rows.json`. faramir's object says which writing of the rows is its own (`evidence_rows`: the file, a mark, how many rows). When that file is gone, or carries another mark (the `cache` folder was deleted, or copied back from another day), the timeline and everything remembered are untouched, the pieces of evidence that had rows come back as not read yet, the next run of the case reads them again from the evidence, and it is said (`ERR_CASE_ROWS_GONE`, 8025). Outside an agentc00pr case the rows stay inside `NAME.faramir`.

Measured on a case of 400,000 rows of 40 pieces of evidence (release build, an 18-core laptop): outside a case, `NAME.faramir` is 90.0 MB. Inside an agentc00pr case with 40 other timelines, `case.agentc00pr` is 19.9 KB, of which faramir's object for that case is 7.3 KB, and the rows are 90.0 MB in `cache/faramir`. Keeping a note of that case takes 3.6 ms; another tool that parses `case.agentc00pr` to change its own object takes 0.3 ms, where it would take 288 ms if the rows were in it (`measure_one_small_key_on_a_big_case` in `src/case.rs` gives the figures).

How the file is written, in both places:

- **Each writer changes its own keys.** Every writing reads the file again first and changes only what it was asked to: a run writes `faramir_case`, `name`, `created`, `timeline`, `settings`, `evidence` and `last_run`; the window and the options of the command line write `views`, `notes`, `window`, `marks_left` and `agentc00pr`. A view kept in the window while a run goes on is still there when the run ends, and two commands that keep a view at the same time both find theirs in the list. A key this faramir does not know (a later version wrote it) is written back as it was, at the top of the object and inside the parts faramir reads (the settings, a piece of evidence, the figures of a run, a view, a filter).
- **Whole, or not at all, and nobody's writing is lost.** "Read the file again, change it, put it in place" loses a change when two programs do it in the same instant: the second puts its copy over the first's. So a writer locks the file itself for the time its writing takes (an advisory lock of the system on the open file: no lock file is made), checks that the path still names the file it locked (the writer before it has put a new file in its place; then it starts again on that one), reads the file, changes its own object, writes the whole under a temporary name of its own in the same folder (`<file>.faramir-tmp-<pid>-<n>`), flushes it to the disk and puts it in place. A writer waits up to 5 seconds for the lock, then says `ERR_CASE_STATE_BUSY` (8020) and keeps the change in memory for the next writing. Readers take no lock; on Windows, where a locked file cannot be read, a reading that fails for that is tried again for up to 2 seconds. Tested with 15 processes writing 200 times each into the same files: no writing lost.
- **A folder with no file locks** (some network shares refuse them) still gets the writing: the file is read, changed and put in place as before, read back to see faramir's part is there, made again when it is not, and it is said once (`ERR_CASE_STATE_NO_LOCK`, 8026): there, two programs that save in the same instant could lose a change of one.
- **A count of writings.** Every writing of `case.agentc00pr` adds one to its top-level `rev`. faramir reads the file again under the lock before every change, so it never changes a copy older than the file.
- **Only when something changed, and not at each click.** A key that already holds what is asked is not written: the file keeps its date and its `rev`. In the window one thread does all the writing: the thread that draws hands a change over and never waits for the disk, changes that come within a third of a second are written together in one writing, and closing the window writes at once (how it was left, and the notes typed and not saved). Writing one small key does not parse the rest of the file: it passes through as text. On the 90 MB case above, outside an agentc00pr case, a note takes 99 ms and writes 90 MB, where parsing every row and writing the whole case indented took 207 ms and wrote 147 MB; a key that already holds the value takes 62 ms and writes nothing.
- **A file that does not read is left alone.** A case file that is not JSON, or is of a later format, is never written over (`ERR_CASE_UNREADABLE`, 8001); the same for `case.agentc00pr` when it is not a JSON object, does not carry agentc00pr's mark (`agentc00pr_file`), or holds a `timelines`, an entry or a `faramir` object that is not an object (`ERR_CASE_STATE_UNREADABLE`, 8018). faramir does not start a file of its own next to the timeline instead. The rows of the timeline are still read and marked: the timeline does not depend on that file.
- **Files of older versions are taken in.** Read where they are, and moved by the next thing kept: the content is written to its place, read back to check it is the same, and only then removed from where it was (`ERR_CASE_STATE_ADOPT`, 8019, when it is not the same or cannot be removed: both are left). Inside an agentc00pr case: a `BASE.faramir` (a case with its rows too: the rows go to the cache of the case), a doubled `X.faramir.faramir`, and faramir's key of a per-timeline `NAME.agentc00pr` go into `case.agentc00pr`. Outside: a doubled `X.faramir.faramir` and faramir's key of a per-timeline `NAME.agentc00pr` go into `BASE.faramir`. The other tools' keys of a `NAME.agentc00pr` stay in it for them to move. Reading alone moves nothing.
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

For a case of faramir inside an agentc00pr case it also names the file of its rows, with its size.

`--case X` given alone on a file that keeps a timeline no case wrote is refused (`ERR_CASE_STATE_OTHER_TIMELINE`, 8022): there is no evidence in it to hunt again, and running it would write an empty timeline over the one it is of. Give evidence (`-d`, `-f`) to make it a case, or work on the timeline with `--timeline`.

What else can be in the folder of a timeline, and when: a `faramir-temp` folder, only while a run is going on and only when the system's disk is short of room (see [What a run takes from the machine](usage.md#what-a-run-takes-from-the-machine)); it is removed when the run ends. A `<timeline>.prev.csv` next to a timeline is not faramir's: agentc00pr renames the timeline to that before it runs faramir again, to carry its marks over (`--carry-marks`).
