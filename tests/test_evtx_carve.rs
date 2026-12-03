//! `--carve` and the event log chunks that are in no log any more: chunks
//! written here record by record (no template: every element and value is in
//! the record itself), laid in a blob among other bytes, and read by the real
//! program, which starts itself again as the reader of the chunks.
mod common;

use std::path::{Path, PathBuf};

use blockcarve::evtx::{chunk_checksums_ok, crc32_ieee, CHUNK_MAGIC, CHUNK_SIZE};
use faramir::carve::evtx::{Harvest, LiveLogs};
use faramir::windows::eventlog;

// ─── a chunk, written by hand ────────────────────────────────────────────────

/// Binary XML of one event, for a record that starts at `base` of its chunk.
struct BinXml {
    out: Vec<u8>,
    base: usize,
}

impl BinXml {
    fn new(base: usize) -> Self {
        // fragment header
        BinXml { out: vec![0x0f, 0x01, 0x01, 0x00], base }
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    /// A name, written where it is used: its offset is the one of the next byte.
    fn name(&mut self, name: &str) {
        let here = (self.base + self.out.len() + 4) as u32;
        self.out.extend_from_slice(&here.to_le_bytes());
        self.out.extend_from_slice(&0u32.to_le_bytes()); // next name
        self.out.extend_from_slice(&0u16.to_le_bytes()); // hash
        self.out.extend_from_slice(&(name.encode_utf16().count() as u16).to_le_bytes());
        self.out.extend_from_slice(&Self::utf16(name));
        self.out.extend_from_slice(&0u16.to_le_bytes());
    }

    fn text(&mut self, text: &str) {
        self.out.extend_from_slice(&[0x05, 0x01]);
        self.out.extend_from_slice(&(text.encode_utf16().count() as u16).to_le_bytes());
        self.out.extend_from_slice(&Self::utf16(text));
    }

    /// `<name attr="value"…>`, left open.
    fn open(&mut self, name: &str, attrs: &[(&str, &str)]) {
        self.out.push(if attrs.is_empty() { 0x01 } else { 0x41 });
        self.out.extend_from_slice(&0u32.to_le_bytes()); // size of the element: not read
        self.name(name);
        if !attrs.is_empty() {
            self.out.extend_from_slice(&0u32.to_le_bytes()); // size of the attributes: not read
        }
        for (i, (k, v)) in attrs.iter().enumerate() {
            self.out.push(if i + 1 < attrs.len() { 0x46 } else { 0x06 });
            self.name(k);
            self.text(v);
        }
        self.out.push(0x02);
    }

    fn close(&mut self) {
        self.out.push(0x04);
    }

    /// `<name attr="value">text</name>`.
    fn leaf(&mut self, name: &str, attrs: &[(&str, &str)], text: &str) {
        self.open(name, attrs);
        if !text.is_empty() {
            self.text(text);
        }
        self.close();
    }
}

/// One event to write.
struct Ev<'a> {
    provider: &'a str,
    channel: &'a str,
    id: u32,
    record: u64,
    time: &'a str,
    data: &'a [(&'a str, &'a str)],
}

const FILETIME_2026: u64 = 134_073_000_000_000_000;

/// A chunk that verifies and holds these events.
fn chunk(events: &[Ev]) -> Vec<u8> {
    let mut c = vec![0u8; CHUNK_SIZE];
    c[..8].copy_from_slice(CHUNK_MAGIC);
    let mut pos = 512usize;
    let mut last = 512usize;
    for e in events {
        let mut x = BinXml::new(pos + 24);
        x.open("Event", &[("xmlns", "http://schemas.microsoft.com/win/2004/08/events/event")]);
        x.open("System", &[]);
        x.leaf("Provider", &[("Name", e.provider)], "");
        x.leaf("EventID", &[], &e.id.to_string());
        x.leaf("TimeCreated", &[("SystemTime", e.time)], "");
        x.leaf("EventRecordID", &[], &e.record.to_string());
        x.leaf("Channel", &[], e.channel);
        x.leaf("Computer", &[], "SRV");
        x.close();
        x.open("EventData", &[]);
        for (k, v) in e.data {
            x.leaf("Data", &[("Name", k)], v);
        }
        x.close();
        x.close();
        x.out.push(0x00);
        while x.out.len() % 8 != 4 {
            x.out.push(0);
        }
        let size = (24 + x.out.len() + 4) as u32;
        let mut r = Vec::with_capacity(size as usize);
        r.extend_from_slice(&[0x2a, 0x2a, 0, 0]);
        r.extend_from_slice(&size.to_le_bytes());
        r.extend_from_slice(&e.record.to_le_bytes());
        r.extend_from_slice(&(FILETIME_2026 + e.record).to_le_bytes());
        r.extend_from_slice(&x.out);
        r.extend_from_slice(&size.to_le_bytes());
        c[pos..pos + r.len()].copy_from_slice(&r);
        last = pos;
        pos += r.len();
    }
    let first = events.first().map(|e| e.record).unwrap_or(1);
    let final_ = events.last().map(|e| e.record).unwrap_or(1);
    for (at, v) in [(8, first), (16, final_), (24, first), (32, final_)] {
        c[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    c[40..44].copy_from_slice(&128u32.to_le_bytes());
    c[44..48].copy_from_slice(&(last as u32).to_le_bytes());
    c[48..52].copy_from_slice(&(pos as u32).to_le_bytes());
    let records = crc32_ieee(&c[512..pos]);
    c[52..56].copy_from_slice(&records.to_le_bytes());
    let mut covered = c[..120].to_vec();
    covered.extend_from_slice(&c[128..512]);
    c[124..128].copy_from_slice(&crc32_ieee(&covered).to_le_bytes());
    assert!(chunk_checksums_ok(&c), "the chunk written by the test does not verify");
    c
}

fn service(record: u64, time: &'static str, name: &'static str, image: &'static str) -> Vec<u8> {
    chunk(&[Ev {
        provider: "Service Control Manager",
        channel: "System",
        id: 7045,
        record,
        time,
        data: &[("ServiceName", name), ("ImagePath", image), ("ServiceType", "user mode service"), ("StartType", "auto start"), ("AccountName", "LocalSystem")],
    }])
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("faramir_evtx_{name}_{}", common::unique_suffix()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The chunks at megabyte boundaries of a blob, with other bytes around.
fn blob(dir: &Path, chunks: &[&[u8]]) -> PathBuf {
    let mut b = vec![0x5au8; 1 << 20];
    for c in chunks {
        b.extend_from_slice(c);
        b.resize(b.len().next_multiple_of(1 << 20), 0x5a);
    }
    let p = dir.join("unallocated.bin");
    std::fs::write(&p, b).unwrap();
    p
}

fn faramir(args: &[&str]) -> (String, String, bool) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string(), o.status.success())
}

fn rows(csv: &Path) -> Vec<csv::StringRecord> {
    csv::Reader::from_path(csv).unwrap().records().map(|r| r.unwrap()).collect()
}

// ─── the chunk itself ────────────────────────────────────────────────────────

#[test]
fn a_chunk_written_by_hand_is_read_as_the_event_it_holds() {
    let c = service(4242, "2026-11-10T08:33:16.175432Z", "Updater", r"C:\Windows\Temp\evil.exe -s");
    assert!(eventlog::worth_reading(&c));
    let events = eventlog::read_chunk(&c);
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    assert_eq!((e.provider.as_str(), e.channel.as_str(), e.event_id, e.record_id, e.time.as_str()), ("Service Control Manager", "System", 7045, 4242, "2026-11-10 08:33:16.175"));
    assert_eq!((e.field("ServiceName"), e.field("ImagePath")), ("Updater", r"C:\Windows\Temp\evil.exe -s"));
    // an event that is not about persistence, in a chunk of its own: read, and nothing comes out
    let other = chunk(&[Ev { provider: "Service Control Manager", channel: "System", id: 7036, record: 1, time: "2026-11-10T08:00:00Z", data: &[("param1", "x")] }]);
    assert!(eventlog::read_chunk(&other).is_empty());
    // bytes that are no chunk give nothing, and no panic
    assert!(eventlog::read_chunk(&vec![0u8; CHUNK_SIZE]).is_empty());
    assert!(eventlog::read_chunk(b"ElfChnk\0").is_empty());
}

// ─── read by the real program ────────────────────────────────────────────────

#[test]
fn events_of_chunks_in_raw_bytes_become_rows_of_the_timeline() {
    let d = temp("rows");
    let installed = service(4242, "2026-11-10T08:33:16.175432Z", "Updater", r"C:\Windows\Temp\evil.exe -s");
    let tasks = chunk(&[
        Ev { provider: "Microsoft-Windows-TaskScheduler", channel: "Microsoft-Windows-TaskScheduler/Operational", id: 106, record: 7, time: "2026-11-10T08:40:00.5Z", data: &[("TaskName", r"\Evil"), ("UserContext", r"SRV\ana")] },
        Ev { provider: "Microsoft-Windows-TaskScheduler", channel: "Microsoft-Windows-TaskScheduler/Operational", id: 140, record: 8, time: "2026-11-10T08:41:00Z", data: &[("TaskName", r"\Evil"), ("UserName", r"SRV\ana")] },
        Ev { provider: "Microsoft-Windows-TaskScheduler", channel: "Microsoft-Windows-TaskScheduler/Operational", id: 140, record: 9, time: "2026-11-10T08:42:00Z", data: &[("TaskName", r"\Evil"), ("UserName", r"SRV\ana")] },
        Ev { provider: "Microsoft-Windows-TaskScheduler", channel: "Microsoft-Windows-TaskScheduler/Operational", id: 129, record: 10, time: "2026-11-10T08:43:00Z", data: &[("TaskName", r"\Evil")] },
    ]);
    let xml = "<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions><Exec><Command>C:\\Users\\Public\\run.exe</Command><Arguments>-q</Arguments></Exec></Actions></Task>";
    let audited = chunk(&[Ev { provider: "Microsoft-Windows-Security-Auditing", channel: "Security", id: 4698, record: 99, time: "2026-11-10T08:39:59Z", data: &[("SubjectUserName", "ana"), ("TaskName", r"\Evil"), ("TaskContent", xml)] }]);
    // the same chunk twice is said once
    let image = blob(&d, &[&installed, &tasks, &installed, &audited]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(stdout.contains("4 event log chunk(s) verified, 1 repeated, 3 read, 5 persistence event(s), 1 saying of a task what another says, 4 row(s)"), "{stdout}");
    let r = rows(&out);
    assert_eq!(r.len(), 4, "{r:?}");
    let by_time = |t: &str| r.iter().find(|x| &x[0] == t).unwrap_or_else(|| panic!("no row at {t}: {r:?}"));
    let svc = by_time("2026-11-10 08:33:16.175");
    assert_eq!((&svc[2], &svc[4], &svc[6], &svc[8], &svc[12]), ("windows:persistence:carved:windows_service", "carved", "high", "evtx:0x100000:4242", r"C:\Windows\Temp\evil.exe -s"));
    assert!(svc[13].contains("unallocated.bin: event log chunk at 0x100000: event 7045 of System (record 4242): service Updater installed, start auto start"), "{}", &svc[13]);
    let registered = by_time("2026-11-10 08:40:00.500");
    assert_eq!((&registered[2], &registered[12]), ("windows:persistence:carved:scheduled_task", r"\Evil"));
    assert!(registered[13].ends_with(r"task \Evil registered by SRV\ana (name only)"));
    let updated = by_time("2026-11-10 08:41:00.000");
    assert!(updated[13].ends_with("(name only); 2 such events, the last one at 2026-11-10 08:42:00.000"), "{}", &updated[13]);
    let created = by_time("2026-11-10 08:39:59.000");
    assert_eq!((&created[8], &created[12]), ("evtx:0x400000:99", r"C:\Users\Public\run.exe -q"));
    assert!(created[13].contains(r"event 4698 of Security (record 99): task \Evil created by ana"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn only_the_technique_asked_for_comes_out_of_the_chunks() {
    let d = temp("action");
    let installed = service(1, "2026-11-10T08:33:16Z", "Updater", "evil.exe");
    let task = chunk(&[Ev { provider: "Microsoft-Windows-TaskScheduler", channel: "Microsoft-Windows-TaskScheduler/Operational", id: 106, record: 7, time: "2026-11-10T08:40:00Z", data: &[("TaskName", r"\Evil"), ("UserContext", "ana")] }]);
    let image = blob(&d, &[&installed, &task]);
    let out = d.join("out.csv");
    let (stdout, stderr, ok) = faramir(&["get-windows-services", "-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok, "{stdout}\n{stderr}");
    let r = rows(&out);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(&r[0][12], "evil.exe");
    // a technique no event speaks of: the chunks are not even collected
    let (stdout, _, ok) = faramir(&["get-run", "-f", image.to_str().unwrap(), "--carve", "--no-hunt", "-o", out.to_str().unwrap()]);
    assert!(ok);
    assert!(!stdout.contains("event log chunk"), "{stdout}");
    let _ = std::fs::remove_dir_all(&d);
}

// ─── the reader in its own process ───────────────────────────────────────────

/// Three chunks; the reader dies on the second one. The other two are read.
#[test]
fn a_chunk_that_kills_the_reader_is_left_out_and_the_rest_is_read() {
    let d = temp("abort");
    let a = service(1, "2026-11-10T08:00:01Z", "First", "first.exe");
    let poison = service(2, "2026-11-10T08:00:02Z", "Second", "KILLS-THE-READER.exe");
    let c = service(3, "2026-11-10T08:00:03Z", "Third", "third.exe");
    let file = d.join("chunks.bin");
    std::fs::write(&file, [a, poison, c].concat()).unwrap();
    let reading = {
        let _guard = ENV.lock().unwrap();
        std::env::set_var(eventlog::READER_EXE_ENV, env!("CARGO_BIN_EXE_faramir"));
        std::env::set_var("FARAMIR_TEST_EVTX_ABORT_ON", "KILLS-THE-READER");
        let r = eventlog::read_isolated(&file, 3, std::time::Duration::from_secs(30));
        std::env::remove_var("FARAMIR_TEST_EVTX_ABORT_ON");
        r
    };
    assert!(reading.failed.is_none(), "{:?}", reading.failed);
    assert_eq!(reading.unreadable, [1]);
    assert_eq!(reading.events.iter().map(|e| (e.chunk, e.field("ServiceName").to_string())).collect::<Vec<_>>(), [(0, "First".to_string()), (2, "Third".to_string())]);
    assert!(!eventlog::lines_file(&file).exists(), "what the reader wrote is removed");
    let _ = std::fs::remove_dir_all(&d);
}

/// The variables of the reader belong to the process: one test at a time.
static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn a_reader_that_cannot_be_started_is_said_and_gives_nothing() {
    let d = temp("noreader");
    let file = d.join("chunks.bin");
    std::fs::write(&file, service(1, "2026-11-10T08:00:01Z", "First", "first.exe")).unwrap();
    let reading = {
        let _guard = ENV.lock().unwrap();
        std::env::set_var(eventlog::READER_EXE_ENV, d.join("no-such-program.exe"));
        let r = eventlog::read_isolated(&file, 1, std::time::Duration::from_secs(5));
        std::env::set_var(eventlog::READER_EXE_ENV, env!("CARGO_BIN_EXE_faramir"));
        r
    };
    assert!(reading.failed.is_some() && reading.events.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

// ─── what is still in a log is not said as recovered ─────────────────────────

#[test]
fn an_event_the_log_of_its_channel_still_has_is_not_a_row() {
    let d = temp("live");
    // the log of today starts at record 100
    let mut live = LiveLogs::default();
    let today = service(100, "2026-11-10T09:00:00Z", "Today", "today.exe");
    live.add_chunk("system", &today);
    // found in the raw bytes: the chunk of today byte for byte, an older copy of it (same
    // record, another checksum because the chunk had less in it), and one from before the
    // log was cleared
    let stale = chunk(&[
        Ev { provider: "Service Control Manager", channel: "System", id: 7045, record: 100, time: "2026-11-10T09:00:00Z", data: &[("ServiceName", "Today"), ("ImagePath", "today.exe")] },
        Ev { provider: "Service Control Manager", channel: "System", id: 7036, record: 101, time: "2026-11-10T09:00:01Z", data: &[("param1", "x")] },
    ]);
    // the time of the first record is what the log is known by: the same as in the test chunk
    let cleared = service(40, "2026-11-01T10:00:00Z", "Gone", "gone.exe");
    let report = {
        let _guard = ENV.lock().unwrap();
        std::env::set_var(eventlog::READER_EXE_ENV, env!("CARGO_BIN_EXE_faramir"));
        let mut h = Harvest::new(&d, live);
        assert!(h.offer(0x10000, &today) && h.offer(0x20000, &stale) && h.offer(0x30000, &cleared));
        h.read("disk.raw", None)
    };
    assert_eq!((report.valid, report.in_live_logs, report.kept, report.events, report.still_logged), (3, 1, 2, 2, 1), "{}", report.summary_line());
    assert_eq!(report.findings.len(), 1);
    assert_eq!((report.findings[0].value.as_str(), report.findings[0].recovered_from.as_str()), ("gone.exe", "evtx:0x30000:40"));
    assert!(!d.join(faramir::carve::evtx::CHUNKS_FILE).exists(), "the chunks kept for reading are removed");
    let _ = std::fs::remove_dir_all(&d);
}

// ─── against real logs ───────────────────────────────────────────────────────

/// Point `FARAMIR_EVTX_LOGS` at a folder of real `.evtx` files and run with
/// `--ignored`: every chunk that holds one of the events must pass the search that
/// decides which chunks are read at all.
#[test]
#[ignore]
fn no_chunk_of_a_real_log_with_a_persistence_event_is_passed_over() {
    let Some(dir) = std::env::var_os("FARAMIR_EVTX_LOGS").map(PathBuf::from).filter(|p| p.is_dir()) else {
        eprintln!("FARAMIR_EVTX_LOGS not set; skipping");
        return;
    };
    let (mut chunks, mut with_events, mut read, mut events) = (0usize, 0usize, 0usize, 0usize);
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let path = entry.path();
        if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("evtx")) {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        for c in bytes.get(4096..).unwrap_or_default().chunks_exact(CHUNK_SIZE).filter(|c| chunk_checksums_ok(c)) {
            chunks += 1;
            let found = eventlog::read_chunk(c).len();
            read += usize::from(eventlog::worth_reading(c));
            if found > 0 {
                with_events += 1;
                events += found;
                assert!(eventlog::worth_reading(c), "{}: a chunk with {found} event(s) would not be read", path.display());
            }
        }
    }
    eprintln!("{chunks} chunk(s), {read} would be read, {with_events} hold {events} persistence event(s)");
    assert!(chunks > 0, "no chunk under {}", dir.display());
}
