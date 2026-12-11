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

The hunt always runs over the rows of the whole case, because it compares hosts with each other: an entry seen on one host of three is not what it was when there was one host. The timeline of a case built piece by piece is the one a single run over all the evidence gives, byte for byte, and the verdict and notes already written in it are kept on every row the new timeline still has. A mark of a row that is gone (its evidence was taken out with `--remove`, or reads differently now) has no row to go onto: the run says how many there are (`ERR_HUNT_MARKS_LOADED`, 7013; `marks_unmatched` on the `written` line of `--progress-json`) and keeps the timeline as it was as `<timeline>.bak`, so that what was written on them is not lost. `--baseline`, `--alpha`, `--known-good`, `--carve` and `--no-hunt` are remembered in the case; `--baseline none`, `--known-good none`, `--no-carve` and `--hunt` undo them. `--carve-unallocated` is not remembered: it counts for the run it is given to, which reads again the pieces that were not carved. `--reanalyse` reads every piece again, `--progress-json` prints the run as JSON lines for a script: the run as a whole (`start`, `target_start`, `target_done`, `evidence_done`, `hunting`, `hunt`, `written`, `end`) and, between the start and the end of each piece, its reading: a `step` line for what is being done (the image opened, each volume and shadow copy copied out as `n` of `of`, the files that are gone, each hive searched for deleted keys, the event logs) and a `technique` line as each technique ends, with the `rows` it gave and `done` of `of`. With `--carve`, a `carve` and a `carve_done` line go around the carving of each image, and between them a `carve_progress` line about twice a second says how far it is: `done` of the `of` bytes of its `source`. It is all the window draws while it reads, and where its bar of the carving and its time left come from.
