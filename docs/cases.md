[← faramir](../README.md)

# Cases

A case is for evidence that arrives over days. `--case` keeps what each piece gave, so adding one reads only that one:

```bash
faramir --case acme -f SRV01.E01 --baseline 2026-10-20     # creates acme.faramir and acme.csv
faramir --case acme -f DC01-triage.zip -d mounted/WS07     # reads the two new pieces, hunts all three again
faramir --case acme --baseline 2026-10-12                  # another date: nothing is read, the hunt runs again
faramir --case acme --remove SRV01.E01                     # its rows leave the timeline
```

The hunt always runs over the rows of the whole case, because it compares hosts with each other: an entry seen on one host of three is not what it was when there was one host. The timeline of a case built piece by piece is the one a single run over all the evidence gives, byte for byte, and the verdict and notes already written in it are kept. `--baseline`, `--alpha`, `--known-good`, `--carve` and `--no-hunt` are remembered in the case; `--baseline none`, `--known-good none`, `--no-carve` and `--hunt` undo them. `--reanalyse` reads every piece again, `--progress-json` prints the run as JSON lines for a script.
