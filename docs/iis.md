# A case of IIS servers

How to take the persistence of one or many IIS servers into a timeline: what to collect, how to run faramir on it, and how to read what comes out.

## What faramir reads of IIS

IIS decides what code runs for a request from its configuration. Whoever can write that configuration can make the server run their code on every request, with no service, no task and no Run key. faramir reads three things in it:

| What | Option | Row | What it means |
|---|---|---|---|
| Modules | `get-iis-modules` | `windows:persistence:iis_module` | A DLL or a .NET class IIS loads into every worker process. It sees every request of every site. Native ones (`globalModules`), managed ones of the integrated pipeline (`modules`) and of the classic one (`httpModules`). |
| Handlers | `get-iis-handlers` | `windows:persistence:iis_handler` | The code that answers the requests for one path or file type (`*.aspx`, `trace.axd`). The row says both: `*.png -> System.Web.UI.PageHandlerFactory` is "requests for `.png` files are run by the page engine". |
| Machine key | `get-iis-machine-key` | `windows:persistence:iis_machine_key` | The keys ASP.NET signs and encrypts ViewState and cookies with, when they are written by hand in the configuration. Whoever knows them can forge a ViewState the server will run. faramir says that the key is set, how long it is and with which algorithms. It never copies the key. |

They are read from four places:

- `Windows\System32\inetsrv\config\applicationHost.config`: the configuration of the whole server.
- Every `web.config` under `inetpub`, up to four folders deep: what a site or an application adds.
- The `web.config` of a site served from another folder (`D:\sites\shop`): the configuration of the server says where each site is (`physicalPath`), and faramir looks there.
- `machine.config` and the global `web.config` of the .NET Framework (`Windows\Microsoft.NET\Framework64\v4.0.30319\Config`): every application of ASP.NET on the machine starts from them, so a handler or a machine key written there holds for all the sites.

## What to collect

From each server, keeping the folders as they are on the disk:

```
C:\Windows\System32\inetsrv\config\        the configuration of the server
C:\inetpub\history\                        the copies IIS keeps of it (this is what dates the entries)
C:\inetpub\...\web.config                  the configuration of each site
D:\sites\...\web.config                    the same, for the sites served from another folder
C:\Windows\Microsoft.NET\Framework*\v*\Config\   machine.config and web.config of the .NET Framework
C:\Windows\System32\config\SOFTWARE        the registry hives: they give the host name and the rest of the persistence
C:\Windows\System32\config\SYSTEM
```

A disk image or a triage package (KAPE, Velociraptor, CyLR, Cortex XDR) already has them, and faramir reads those whole: nothing has to be taken out by hand. A folder with only IIS configuration and no registry hive is not recognised as a host.

Many triage collections bring `inetpub` and leave `System32\inetsrv\config` behind. faramir then reads the newest copy of the history as the configuration, and says so in the run (`No applicationHost.config in inetsrv\config: the newest copy of the history is read`). That copy is the configuration as it was at its last change.

**Keep the dates of the files.** A `web.config` entry is dated by the time its file was last written. A copy made with a tool that resets that time (a plain copy on Linux without `-p`, some archive tools) dates every row at the moment of the copy.

## How an entry gets its date

A configuration file has no date per entry. faramir takes it from what IIS keeps:

- **An entry of `applicationHost.config`**: IIS saves a copy of the file to `inetpub\history\CFGHISTORY_<n>` when it changes. The date of the entry is the date of the first copy that has it. An entry that is already in the oldest copy has no date: it was there before the history that is kept. An entry that is in no copy takes the date of the file.
- **An entry of a `web.config`**: the date the file was last written.
- **An entry that was removed**: the history still has it. If a handler is in copies 2 and 3 and not in the configuration, faramir gives a row in state `deleted`, dated by copy 2 (when it was written), whose place starts with by when it was gone: `removed by 2026-12-14 08:02:11: handlers\img [path *.png, verb *]`. Somebody who adds a handler, uses it and takes it out again leaves that row. IIS keeps ten copies by default; what is older than the oldest copy is not recoverable this way.
- **An entry of the .NET Framework's files**: the date the file was last written.

Example: the history has copies 1 to 4. A handler for `*.png` is absent from copies 1 to 3 and present in copy 4, written on 12 December at 23:39. The row of that handler is dated 12 December 23:39, between whatever else was installed on the server that night.

## Running it

One server, to a CSV:

```
faramir -d D:\evidence\web01 -o web01.csv --baseline 2026-12-01
```

Many servers, as a case, read once and opened in the window:

```
faramir --case D:\cases\iis -d D:\evidence\servers --baseline 2026-12-01
faramir --case D:\cases\iis --ui
```

`-d` takes a folder with everything under it: every disk image, triage package and host folder it holds is found and read. In the window, drop the folder on it: what was found under it is listed before anything is read.

**The baseline date** is the last day you trust the servers: before the vulnerability was public, before the first alert. What was written before it is what the servers looked like when they were trusted and becomes the reference. What was written after it is tested against that reference, and is `candidate` when nothing else is said of it. The rules below apply on both sides of the date.

One reader alone, with no hunt, when only that is wanted (the action goes last; one per run):

```
faramir -d D:\evidence\web01 -o web01-handlers.csv get-iis-handlers
```

## What the hunt says

| Rule | Level | What it flags | Example |
|---|---|---|---|
| `H1028` | medium | A native module that is not one IIS installs | `C:\Windows\System32\inetsrv\cachext.dll` beside the real `cachuri.dll` |
| `H1029` | medium | A managed module that is not of the .NET Framework | `Contoso.Web.Tap, Contoso.Web` |
| `H1030` | medium | A handler that is not of IIS or the .NET Framework | `status.axd -> Contoso.Web.Status` |
| `H1031` | high | A file type a server only sends (`.png`, `.css`, `.txt`…) given to the page engine | `*.png -> System.Web.UI.PageHandlerFactory`: a `.png` with code in it now runs |
| `H1033` | medium | The page engine given to another file type that is not a page's | `*.html -> System.Web.UI.PageHandlerFactory`. Some applications do this for `.html`; check it is one of them |
| `H1032` | low | A machine key written in the configuration | Normal on a farm, where every server needs the same key. On a single server, ask who set it and when |

What IIS, ASP.NET, classic ASP and the web enrolment of the certificate services install is habitual: a clean server with IIS, ASP.NET and classic ASP gives more than a hundred IIS rows and none flagged.

A rule can be turned off or have its level changed for a case (`--rules`, or **Edit the rules…** in the options of the window), for example `H1032` on a farm.

## Reading it as a timeline

The rows of IIS are in the same timeline as every other persistence of the host, in the order they were written. That is how a changed handler is read: not alone, but next to what was written around it.

```
faramir --case D:\cases\iis --rows --view "What the hunt flagged"
faramir --case D:\cases\iis --rows --filter technique="iis handler"
faramir --case D:\cases\iis --rows --filter host=WEB01 --search inetpub
```

In the window: **Timeline** has every row by time, with the flagged ones marked; **Chronicle** has one lane per server over time, so the same change made on five servers the same night is five marks in a column; **Explorer** opens a server into one tile per technique; **Overview** lists the rows to read first.

For each flagged row, `hunt_why` says which rule matched and whether the row was written before or after the baseline. For a row the test looked at it also says on how many hosts of the case the same entry is (`fleet: on 1 of 12 hosts`). With servers built from the same image, an entry that is on one of them and on none of the others is the one to open first. `--filter hosts=1` (in the window: **Filter**, *On how many hosts*) keeps only those, whatever the hunt said of them, and the detail of any row says on how many hosts of the case its entry is:

```
faramir --case D:\cases\iis --rows --filter hosts=1 --filter technique="iis handler"
```

## What it does not read yet

- A site outside `inetpub` in a triage package that did not collect its folder, or on a drive the evidence does not have.
- A site on a network share (`\\server\web`).
- An entry removed from a `web.config`: IIS keeps no history of those files.
- The web shell itself: a `.aspx` file dropped in a site is a file, not a configuration entry. faramir reads what makes the server run code, not the content of the sites.
