[← faramir](../README.md)

# The window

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

## Step by step

Recorded on six public images and triages of compromised machines. The same walkthrough, with the full video, is [on the blog](https://weinvestigateanything.com/en/tools/faramir-window/).

1. **Drop the evidence.** A folder, or files one by one. A new case asks once how it is hunted; then each technique lights up as it is read.

   ![Evidence dragged onto the window, read and hunted](media/step1-evidence.gif)

2. **Overview.** The case in figures and charts; a click on a host, a bar or a state filters everything, `Esc` clears it.

   ![The overview, filtered by a host and by the significant rows](media/step2-overview.gif)

3. **Chronicle.** A lane per host; point at a mark, go closer with the wheel, click it to open its row.

   ![The chronicle of the case](media/step3-chronicle.gif)

4. **Explorer.** The hosts as a map; a host opens into one tile per technique, a tile into a list.

   ![The explorer: the map, a host, a technique](media/step4-explorer.gif)

5. **Timeline.** The flagged rows by score, the search, the detail of a row, your verdict and your note.

   ![The timeline: flagged rows, a row and a verdict](media/step5-verdict.gif)

## What each part does

Drop disk images, triage packages or folders on the window: a case is made of them, and a new one asks once how it is hunted, with every option explained (the date the investigation starts from, carving, clean hosts, alpha). Evidence dropped on an open case is added to it; only the new pieces are read.

**This computer** (on the first screen and under the evidence; `--live --ui`) reads the persistence of the Windows the window runs on, as Autoruns does: faramir asks Windows for a shadow copy of the system drive, copies what it reads out of it and removes it. It needs administrator rights: without them the window starts again asking Windows for them. With no case open, the case of this machine is kept under `%LOCALAPPDATA%\faramir\live`. See [usage](usage.md#this-machine---live).

**Remove from this computer…** (right click on a row that was read live on this computer; `--ui-select N --ui-removal` opens asking about it) removes that entry from the running system. faramir finds it on the system as it is now and asks, and explains: what this kind of persistence is (the lesson of the technique, in short), what the entry runs and where it is set on this computer, what removing it does, and the folder the backup goes to with how to put it back. Nothing is done until **Remove** is pressed, and the backup is saved first. **Show commands** shows the commands it runs (the backup, the removal) and the one that restores it. faramir removes values of the Run keys, files of the Startup folders, scheduled tasks, services, and the registry entries of the techniques listed in the usage page. Before it asks, it reads the entry again and compares what it runs now with what the row said: an entry that is gone or runs something else is refused, and so is a driver, a service that starts with the boot, a service of Windows itself (svchost, or an image under System32) and anything under the keys Windows needs to start and log on. A task under `\Microsoft\Windows\` is asked about with a warning. What is removed is copied first (the key as a `.reg`, the task as `task.xml`, the Startup file moved). For a kind faramir does not remove, it says so and where the entry is, for a person to remove by hand. The row gets a note saying it was removed. See [usage](usage.md#removing-an-entry-from-this-machine).

**Why this score?** (the button beside the score of the selected row, and the first entry of a right click on any row; `--ui-select N --ui-score` opens on it) lays the number out: each rule that fired with the points it added, the rules that count once because they read the same fact, what the statistical test gave, and how the score comes out of the two. It is what `--why ROW` prints. **Change the rules…** there, or **Edit the rules…** in the options of the case (`--ui-rules`), lists every rule of the hunt with what it is worth, to turn one off or give it another level (`--rule`); the settings are kept with the case when its options are saved, and the hunt runs again over the rows already read.

Everything on this page that works on a case has its option on the command line: the table is `--rows` with `--filter`, a mark is `--mark`, the notes are `--notes`, a view is `--view`, the figures are `--summary`. [The whole list →](usage.md#working-a-case-from-the-command-line)

**A right click on a cell** asks for a text in the column it fell on: the box comes filled with what the row has there, and **Contains** or **Does not contain** narrows the rows by it (as the header of the column does, and `--ui-filter contains=COLUMN:TEXT`, `not-contains=COLUMN:TEXT`). On the state or the score of the hunt, it asks of why the hunt said it.

- **Overview.** What the hunt found, in figures; persistence over time, with the baseline date marked; the states as a ring; techniques and hosts; host by technique for what was flagged; the days and hours persistence is written; the scores; and the rows to read first. Everything in it is clicked. Every chart is a filter: click a bar, a host, a cell, a score, an hour of the week, or drag over a span of time; a click on what is kept lets it go. The figures at the top are ways in: `significant` and `candidate` keep those rows, `rows` opens them in the table, `hosts` opens the map, `evidence` the options of the case.
- **Chronicle.** The rows over time, one lane a host. What the hunt let pass is a faint band, taller where there is more of it; what it flagged is a mark of its own: point at it to read it, click it to open its row. The wheel goes closer or farther around the pointer, a drag moves along, a double click shows the whole case again; the date the case is investigated from is a line down the lanes.
- **Explorer.** The hosts of the case as a map: each a ring of its rows by state, those with something flagged at the heart and glowing, and a thread between two hosts that have the same flagged entry. Click a host and everything that persists on it is written out, a tile a technique: its name, how many entries it has and of what state, and the entries themselves with their score and their command, every flagged one first. The techniques with something flagged come first, so the host is read at a glance, with nothing to point at. Click the name of a tile and the technique opens as a list of everything it has (score, state, date, user, command). The left and right arrows go to the next host, `Esc` closes the technique and then goes back to the map, a click on an entry opens its row. It has nothing the timeline does not have: it is the case as a picture, made to be shown.
- **Timeline.** The rows with their state and score, a search over every column, the highest scores first if you ask, and the detail of a row: its command, where it was read from, why it was flagged. The headers of the table narrow: a click on `HOST`, `HUNT`, `TECHNIQUE`, `STATE` or `USER` opens a box to type a text the column must hold, or must not (`COMMAND` has it too), and lists what the column has, each with its rows, where a click on one keeps it; `TIME` and `SCORE` put the rows in order. Your verdict (`suspicious`, `confirmed`, `benign`) and notes are written into the CSV and carried onto the next timeline.

**What was carved has a colour of its own.** A row that came back from the raw bytes of a disk (`carved`) is written in frost, a pale blue no state of the hunt has: in the table (its state, and a line down the right edge of the row), in the tiles and the lists of the explorer (the entry, a `carved` tag, and how many each technique has), in the chronicle (a ring around its mark) and on the map, where a host with something carved wears a broken ring of it. What is not on the live system for another reason (deleted, an older copy, a log) stays violet.

While a run goes on the window shows what faramir is doing. When what was given holds more than one thing (a folder with three disk images and two triage packages in it), the run starts by listing what it found, each piece on its line with its kind (`disk image`, `package`, `folder`, `file`); the reading goes on behind the list, which delays nothing. The card of each piece of evidence says what was found under it before it is read (`5 disk images · 1 package`), with what was left out and why on hover; a piece in which nothing is recognised ends as failed, with `ERR_ING_NOTHING_RECOGNISED` on its card, and not as read with no rows. First the reading of the evidence, as the run itself says it: the techniques as tiles, dark while they wait, lit as each is read with the rows it gave and the one being read now marked; a bar filled as far as there is a total to fill (the techniques read of the ones to read; before any is read, the volumes and shadow copies of an image copied out of how many) and a light going along it when the run has said no total, never a percentage made up; the rows so far and the time the run has taken; and under them the last things it said it was doing, each with its time (the image opened, each volume and shadow copy, the files that are gone, each hive searched for deleted keys, the event logs). When the case already has rows this is a band at the bottom, so they can still be read. Then a disk being carved, block by block, with the pieces it turns up going to the hive they are put back in, and under its title how far it is: a bar, the percentage, the bytes read of the bytes to read and, once it can tell, about how long is left (with several images, the share of each next to its name) (a band at the bottom when the case already has rows, so they can still be read), the rows being hunted, and, as the run ends, what the hunt found. `--ui-demo read|carve|hunt|found` shows each with no run going on. All of it stops with the motion switch, bottom right.

Keys: `Ctrl+F` searches, `1` to `4` change view, the arrows and `PgUp` / `PgDn` move through the rows, `N` goes to the next row the hunt flagged, `Esc` closes the row and then clears the filter, `F1` lists them all. A right click on a row copies its command, narrows to its host, its technique, the hour around it, its user, how it was found or its score and above, leaves its host or its technique out, and marks it.

**Hunt** (top right, in an open case with rows) hunts the rows of the whole case again, with the options and the rules the case has, and writes the timeline: every row gets its state, its score and why. Nothing is read again. It is what `faramir --case CASE --hunt` does, and what saving the options does. The picture of the hunt stays on screen four and a half seconds at the least, also when the hunt took one: the run has ended by then, and what it found is shown when the picture has had its time (with motion off, at once).

**Present** (top right, or `F5`; `--ui-present`) tells the rows one by one to somebody who has not seen them, each a slide that takes the whole window. Three steps across the top, drawn one after the other: *when it runs* (at every logon, at boot as SYSTEM, when a program crashes), *where it is set* (the key or the file this row was read from, and where the technique lives in general) and *what it runs on this host* (the command of the row). Under them, the technique told: first in short (the mechanism in two sentences, written for a junior analyst), then an example (a legitimate use and a planted one), then more precisely (what it is and what the system has it for, how it is set, with the command that does it) and what this host has: why the hunt flagged the row, how the entry was found (still live, deleted, carved out of the disk) in a sentence, your note, and what tells a planted entry from a legitimate one. It tells the rows shown when they are a choice of up to 200, in their order, so a filter or a view chooses the story (what you marked `confirmed`, a host, a span of time); with no choice made, what the hunt flagged, the highest scores first. The arrows, `Space` and the buttons go through it, a click on the line at the bottom goes anywhere in it, `Home` and `End` to its ends, `Esc` leaves on the row it was at. **explain**, in the detail of a row, opens it on that row. The lessons are faramir's own, one for each of the 74 Windows techniques and the Linux ones, and `faramir --explain <technique>` prints them (`--explain list` names them all).

**Filter**, next to the search box, has every part the rows can be narrowed by in one menu: a host, a technique, what the hunt says, a score, how the entry was found (`live`, `deleted`, `carved`…), a user, a system, a text one column holds or does not hold (the command, the host, the technique, the user, the process, the source, the state, why it was flagged, the verdict, the notes, the time), what is no longer on the live system and what you marked. Each thing the rows are narrowed by is a chip under the bar, and a click on it lets it go. The same from the command line: `--ui-filter`, once a part (`faramir --ui --case c --ui-filter host=DC01 --ui-filter found=deleted --ui-filter score=30`, or `--ui-filter contains=command:powershell --ui-filter not-contains=command:system32`; `faramir --help` lists the parts).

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

It is drawn by OpenGL, and by the CPU outright in a remote desktop session, on a machine with no GPU driver, or where OpenGL cannot open a window (`--ui-renderer glow|software|wgpu|wgpu-cpu`; the bottom right of the window says which). Drawn by the CPU, what moves starts off, and the switch at the bottom right, or `--ui-motion`, turns it on; `--ui-still` stops it anywhere. A window that becomes slow to draw stops what moves by itself and says so. If the window ever comes up blank (seen on one machine, with OpenGL, after the window had been started and killed many times; a reboot cured it), start it with `--ui-renderer wgpu` or `--ui-renderer software`. From source the window needs the `ui` feature: `cargo build --release --features ui`.
