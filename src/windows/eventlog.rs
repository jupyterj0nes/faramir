//! The events Windows writes when a persistence is put in place: a service
//! installed, a scheduled task registered, a WMI consumer bound to a filter.
//! They say what was installed and when, also after the service or the task
//! is gone.
//!
//! This module knows which events those are, how to read them out of event
//! log chunks and what row each one becomes. Where the chunks come from is
//! not its business: from the logs that are still there (`logged`), and from
//! the raw bytes of an image (`--carve`, see `carve::evtx`), which is where
//! the chunks of a log that was cleared are.
//!
//! | Provider | Event | What it says |
//! |---|---|---|
//! | Service Control Manager | 7045 | a service was installed: name, image, start type, account |
//! | Microsoft-Windows-Security-Auditing | 4697 | the same, as the audit trail has it |
//! | Microsoft-Windows-Security-Auditing | 4698, 4702, 4699 | a task was created, updated, deleted: name and its XML |
//! | Microsoft-Windows-TaskScheduler | 106, 140, 141 | a task was registered, updated, deleted: name only |
//! | Microsoft-Windows-WMI-Activity | 5861 | a consumer was bound to a filter: both, in full |
//! | Microsoft-Windows-Sysmon | 19, 20, 21 | a WMI filter, consumer or binding was created |
//!
//! Reading a chunk that is not what it claims can make the parser ask for
//! gigabytes, which ends the process and cannot be caught. So chunks found in
//! raw bytes are read in a child process ([`read_isolated`]): the same program
//! started with [`CHILD_ENV`], which writes what it reads chunk by chunk. A
//! chunk that kills it, or that it does not finish in time, is left out and
//! the reading goes on after it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::techniques::{Persistence, TechniqueId};
use crate::csv_out::CONFIDENCE_HIGH;

/// Size of an event log chunk.
pub const CHUNK: usize = blockcarve::evtx::CHUNK_SIZE;
/// Environment variable that turns the program into the reader of one file of chunks.
pub const CHILD_ENV: &str = "FARAMIR_READ_EVTX_CHUNKS";
/// With [`CHILD_ENV`]: the chunk to start at.
pub const CHILD_FROM_ENV: &str = "FARAMIR_READ_EVTX_FROM";
/// The program to start as the reader, when it is not this one (the tests).
pub const READER_EXE_ENV: &str = "FARAMIR_EVTX_READER";
/// Technique of the rows of WMI subscriptions.
pub const TECHNIQUE_WMI: &str = "WMI Event Subscription";
/// What `recovered_from` starts with for a row read from an event log chunk.
pub const RECOVERED_PREFIX: &str = "evtx:";
/// How the text of a row ends when the event names a task and says nothing of what it runs.
pub const NAME_ONLY: &str = "(name only)";

const SCM: &str = "Service Control Manager";
const SECURITY: &str = "Microsoft-Windows-Security-Auditing";
const TASKS: &str = "Microsoft-Windows-TaskScheduler";
const WMI: &str = "Microsoft-Windows-WMI-Activity";
const SYSMON: &str = "Microsoft-Windows-Sysmon";

/// Is this one of the events of the table above?
pub fn wanted(provider: &str, event_id: u32) -> bool {
    matches!(
        (provider, event_id),
        (SCM, 7045) | (SECURITY, 4697 | 4698 | 4699 | 4702) | (TASKS, 106 | 140 | 141) | (WMI, 5861) | (SYSMON, 19..=21)
    )
}

/// Texts one of which a chunk holding a wanted event has, in UTF-16: the name
/// of a field only those events have, or the name of a provider whose log is
/// small. A chunk with none of them is not read at all, which is most of them.
const MARKERS: &[&str] = &["ImagePath", "ServiceFileName", "TaskContent", TASKS, "PossibleCause", "WmiFilterEvent", "WmiConsumerEvent", "WmiBindingEvent"];

/// Can this chunk hold one of the events? (No parsing: a search for the markers.)
pub fn worth_reading(chunk: &[u8]) -> bool {
    MARKERS.iter().any(|m| {
        let needle: Vec<u8> = m.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        chunk.windows(needle.len()).any(|w| w == needle.as_slice())
    })
}

/// One wanted event, as read from its record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEvent {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub record_id: u64,
    /// `YYYY-MM-DD HH:MM:SS.mmm`, UTC.
    pub time: String,
    /// The fields of `EventData` (or of the element under `UserData`), in order.
    pub data: Vec<(String, String)>,
    /// Which chunk of the file it was read from.
    #[serde(default)]
    pub chunk: usize,
}

impl LogEvent {
    pub fn field(&self, name: &str) -> &str {
        self.data.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).unwrap_or("")
    }
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        // an element with attributes: its text
        Value::Object(o) => o.get("#text").map(text_of).unwrap_or_default(),
        Value::Array(a) => a.iter().map(text_of).collect::<Vec<_>>().join(" "),
        Value::Null => String::new(),
    }
}

/// `2026-11-10T08:33:16.175432Z` as the timeline writes times.
fn timeline_time(system_time: &str) -> String {
    let t = system_time.trim().trim_end_matches('Z').replace('T', " ");
    match t.split_once('.') {
        Some((secs, frac)) => format!("{secs}.{:0<3.3}", frac),
        None if t.is_empty() => t,
        None => format!("{t}.000"),
    }
}

/// The event of a record rendered as JSON by the `evtx` crate, when it is a wanted one.
pub fn from_json(v: &Value) -> Option<LogEvent> {
    let event = v.get("Event")?;
    let system = event.get("System")?;
    let provider = system.get("Provider")?.get("#attributes")?.get("Name").map(text_of)?;
    let event_id = text_of(system.get("EventID")?).parse::<u32>().ok()?;
    if !wanted(&provider, event_id) {
        return None;
    }
    let fields = |o: &serde_json::Map<String, Value>| -> Vec<(String, String)> { o.iter().filter(|(k, _)| !k.starts_with('#')).map(|(k, v)| (k.clone(), text_of(v))).collect() };
    let data = match (event.get("EventData"), event.get("UserData")) {
        (Some(Value::Object(o)), _) => fields(o),
        // `UserData` holds one element named after the operation, and the fields under it
        (_, Some(Value::Object(o))) => o.values().find_map(|inner| inner.as_object().map(fields)).unwrap_or_default(),
        _ => Vec::new(),
    };
    Some(LogEvent {
        channel: system.get("Channel").map(text_of).unwrap_or_default(),
        provider,
        event_id,
        record_id: system.get("EventRecordID").map(text_of).and_then(|s| s.parse().ok()).unwrap_or(0),
        time: system.get("TimeCreated").and_then(|t| t.get("#attributes")).and_then(|a| a.get("SystemTime")).map(text_of).map(|s| timeline_time(&s)).unwrap_or_default(),
        data,
        chunk: 0,
    })
}

/// The wanted events of one chunk. Only for bytes that can be trusted, or in the child.
pub fn read_chunk(chunk: &[u8]) -> Vec<LogEvent> {
    let mut out = Vec::new();
    let Ok(mut data) = evtx::EvtxChunkData::new(chunk.to_vec(), false) else { return out };
    let settings = std::sync::Arc::new(evtx::ParserSettings::default().num_threads(1));
    let Ok(mut parsed) = data.parse(settings) else { return out };
    for record in parsed.iter().flatten() {
        if let Ok(r) = record.into_json_value() {
            out.extend(from_json(&r.data));
        }
    }
    out
}

/// Where the child writes: one JSON line per event, and `{"done":n}` after each chunk.
pub fn lines_file(chunks: &Path) -> PathBuf {
    let mut name = chunks.as_os_str().to_os_string();
    name.push(".jsonl");
    PathBuf::from(name)
}

/// The child: read the chunks of `path` from chunk `from` on, appending to [`lines_file`].
/// Returns the exit code.
pub fn child_main(path: &Path, from: usize) -> i32 {
    let Ok(bytes) = std::fs::read(path) else { return 2 };
    let Ok(mut out) = std::fs::OpenOptions::new().create(true).append(true).open(lines_file(path)) else { return 2 };
    for (i, chunk) in bytes.chunks_exact(CHUNK).enumerate().skip(from) {
        // for the tests of the reading itself: a chunk holding this text ends the child,
        // as a chunk the parser cannot survive would
        if let Ok(mark) = std::env::var("FARAMIR_TEST_EVTX_ABORT_ON") {
            let utf16: Vec<u8> = mark.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            if !mark.is_empty() && chunk.windows(utf16.len()).any(|w| w == utf16.as_slice()) {
                std::process::abort();
            }
        }
        let events = std::panic::catch_unwind(|| read_chunk(chunk)).unwrap_or_default();
        for mut e in events {
            e.chunk = i;
            if let Ok(line) = serde_json::to_string(&e) {
                let _ = writeln!(out, "{line}");
            }
        }
        let _ = writeln!(out, "{{\"done\":{i}}}");
        let _ = out.flush();
    }
    0
}

/// What [`read_isolated`] read.
#[derive(Debug, Default)]
pub struct Reading {
    pub events: Vec<LogEvent>,
    /// Chunks the reader did not survive or did not finish in time.
    pub unreadable: Vec<usize>,
    /// The reader could not be started at all.
    pub failed: Option<String>,
}

fn reader_exe() -> std::io::Result<PathBuf> {
    match std::env::var_os(READER_EXE_ENV) {
        Some(p) if !p.is_empty() => Ok(PathBuf::from(p)),
        _ => std::env::current_exe(),
    }
}

/// Events and the last chunk finished, from what the child has written so far.
fn read_lines(path: &Path) -> (Vec<LogEvent>, Option<usize>) {
    let mut events = Vec::new();
    let mut done = None;
    for line in std::fs::read_to_string(path).unwrap_or_default().lines() {
        if let Ok(e) = serde_json::from_str::<LogEvent>(line) {
            events.push(e);
        } else if let Some(n) = serde_json::from_str::<Value>(line).ok().and_then(|v| v.get("done").and_then(Value::as_u64)) {
            done = Some(n as usize);
        }
    }
    (events, done)
}

/// Read a file of `chunks` chunks (64 KiB each, one after the other, no file
/// header) in a child process. `per_chunk` is the time one chunk may take.
pub fn read_isolated(path: &Path, chunks: usize, per_chunk: Duration) -> Reading {
    let mut reading = Reading::default();
    let lines = lines_file(path);
    let _ = std::fs::remove_file(&lines);
    let exe = match reader_exe() {
        Ok(e) => e,
        Err(e) => {
            reading.failed = Some(e.to_string());
            return reading;
        }
    };
    let mut from = 0usize;
    while from < chunks {
        let mut cmd = std::process::Command::new(&exe);
        cmd.env(CHILD_ENV, path).env(CHILD_FROM_ENV, from.to_string()).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // no console window of its own
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                reading.failed = Some(format!("{}: {e}", exe.display()));
                break;
            }
        };
        // the child is watched by what it writes: every chunk it finishes is a line
        let mut last = (from, Instant::now());
        let finished = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) => {}
                Err(_) => break false,
            }
            std::thread::sleep(Duration::from_millis(20));
            let reached = read_lines(&lines).1.map(|d| d + 1).unwrap_or(0).max(from);
            if reached > last.0 {
                last = (reached, Instant::now());
            } else if last.1.elapsed() > per_chunk {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        };
        let next = read_lines(&lines).1.map(|d| d + 1).unwrap_or(0).max(from);
        if finished && next >= chunks {
            break;
        }
        if next >= chunks {
            break;
        }
        // chunk `next` is the one it died on (or never came to): past it
        reading.unreadable.push(next);
        from = next + 1;
    }
    let (events, _) = read_lines(&lines);
    // what a chunk had written before it killed the reader is not kept
    reading.events = events.into_iter().filter(|e| !reading.unreadable.contains(&e.chunk)).collect();
    let _ = std::fs::remove_file(&lines);
    reading
}

/// `CommandLineTemplate = "…"` or `ScriptText = "…"` out of the text of a consumer.
fn consumer_command(text: &str) -> Option<String> {
    for key in ["CommandLineTemplate", "ScriptText", "ExecutablePath"] {
        let Some(at) = text.find(key) else { continue };
        let rest = text[at + key.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else { continue };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('"') else { continue };
        // up to the quote that closes it: a `\"` inside is part of the text
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.extend(chars.next()),
                '"' => break,
                c => out.push(c),
            }
        }
        if !out.trim().is_empty() {
            return Some(out);
        }
    }
    None
}

/// Every action of the task XML an audit event carries.
pub(crate) fn task_actions(xml: &str) -> Vec<String> {
    let Ok(doc) = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')) else { return Vec::new() };
    let text = |node: roxmltree::Node, tag: &str| node.children().find(|n| n.tag_name().name() == tag).and_then(|n| n.text()).map(|s| s.trim().to_string()).unwrap_or_default();
    doc.descendants()
        .filter(|n| n.tag_name().name() == "Exec")
        .filter_map(|n| {
            let (command, args) = (text(n, "Command"), text(n, "Arguments"));
            (!command.is_empty()).then(|| if args.is_empty() { command } else { format!("{command} {args}") })
        })
        .collect()
}

/// The rows of one event: `(technique, what it says, value)`. A task with several
/// actions gives one row for each; an event with nothing to show gives none.
pub fn rows_of(e: &LogEvent) -> Vec<(&'static str, String, String)> {
    let service = TechniqueId::WindowsServices.label();
    let task = TechniqueId::ScheduledTasks.label();
    let one = |technique, what: String, value: &str| if value.trim().is_empty() { Vec::new() } else { vec![(technique, what, value.trim().to_string())] };
    match (e.provider.as_str(), e.event_id) {
        (SCM, 7045) => {
            let mut what = format!("service {} installed", e.field("ServiceName"));
            for (label, name) in [("start", "StartType"), ("type", "ServiceType"), ("account", "AccountName")] {
                if !e.field(name).is_empty() {
                    what.push_str(&format!(", {label} {}", e.field(name)));
                }
            }
            one(service, what, e.field("ImagePath"))
        }
        (SECURITY, 4697) => {
            let mut what = format!("service {} installed", e.field("ServiceName"));
            for (label, name) in [("account", "ServiceAccount"), ("by", "SubjectUserName")] {
                if !e.field(name).is_empty() {
                    what.push_str(&format!(", {label} {}", e.field(name)));
                }
            }
            one(service, what, e.field("ServiceFileName"))
        }
        (SECURITY, 4698 | 4699 | 4702) => {
            let verb = match e.event_id {
                4698 => "created",
                4699 => "deleted",
                _ => "updated",
            };
            let name = e.field("TaskName");
            let mut what = format!("task {name} {verb}");
            if !e.field("SubjectUserName").is_empty() {
                what.push_str(&format!(" by {}", e.field("SubjectUserName")));
            }
            let actions = task_actions(e.field("TaskContent"));
            if actions.is_empty() {
                one(task, format!("{what} {NAME_ONLY}"), name)
            } else {
                actions.into_iter().map(|a| (task, what.clone(), a)).collect()
            }
        }
        (TASKS, 106 | 140 | 141) => {
            let verb = match e.event_id {
                106 => "registered",
                140 => "updated",
                _ => "deleted",
            };
            let name = e.field("TaskName");
            let who = [e.field("UserContext"), e.field("UserName")].into_iter().find(|s| !s.is_empty()).unwrap_or("");
            let by = if who.is_empty() { String::new() } else { format!(" by {who}") };
            one(task, format!("task {name} {verb}{by} {NAME_ONLY}"), name)
        }
        (WMI, 5861) => {
            let consumer = e.field("CONSUMER");
            // a consumer of Windows that runs nothing (the subscription every Windows has
            // writes to the event log) is not a row, here as in the repository
            if super::wmi::QUIET_CONSUMERS.iter().any(|c| consumer.trim().to_lowercase().starts_with(&format!("{}=", c.to_lowercase()))) {
                return Vec::new();
            }
            let cause = e.field("PossibleCause");
            let value = consumer_command(cause).unwrap_or_else(|| consumer.to_string());
            one(TECHNIQUE_WMI, format!("WMI consumer {consumer} bound to filter {} in {}", e.field("ESS"), e.field("Namespace")), &value)
        }
        (SYSMON, 19) => one(TECHNIQUE_WMI, format!("WMI filter {} created in {} by {}", e.field("Name"), e.field("EventNamespace"), e.field("User")), e.field("Query")),
        (SYSMON, 20) => one(TECHNIQUE_WMI, format!("WMI consumer {} ({}) created by {}", e.field("Name"), e.field("Type"), e.field("User")), e.field("Destination")),
        (SYSMON, 21) => one(TECHNIQUE_WMI, format!("WMI consumer bound to filter {} by {}", e.field("Filter"), e.field("User")), e.field("Consumer")),
        _ => Vec::new(),
    }
}

/// Does `--action` ask for rows of this technique?
pub fn technique_wanted(technique: &str, only: Option<&str>) -> bool {
    only.is_none_or(|t| t == technique)
}

/// The scheduler says a task was updated every time Windows touches it, and names
/// nothing but the task: the rows of one task and one verb are one row, at the time
/// of the first, saying how many there were and when the last one was. So are the
/// rows of one WMI subscription, which is said again every time the WMI service starts.
pub fn fold_name_only(findings: Vec<Persistence>) -> Vec<Persistence> {
    // what a row says once its own event (id of the record, offset of the chunk) is taken out
    let said = |p: &Persistence| p.path.rsplit_once("): ").map(|(_, what)| what.to_string());
    let mut out: Vec<Persistence> = Vec::new();
    let mut at: std::collections::HashMap<(String, String), (usize, usize, String)> = std::collections::HashMap::new();
    for p in findings {
        let key = match said(&p) {
            Some(what) if what.ends_with(NAME_ONLY) => (p.technique.clone(), what),
            Some(what) if p.technique == TECHNIQUE_WMI => (p.technique.clone(), format!("{what}\u{0}{}", p.value)),
            _ => {
                out.push(p);
                continue;
            }
        };
        match at.get_mut(&key) {
            None => {
                at.insert(key, (out.len(), 1, p.timestamp.clone()));
                out.push(p);
            }
            Some((index, count, last)) => {
                *count += 1;
                if p.timestamp > *last {
                    *last = p.timestamp.clone();
                }
                // the row is the earliest of them
                if p.timestamp < out[*index].timestamp {
                    out[*index] = p;
                }
            }
        }
    }
    for (index, count, last) in at.into_values() {
        if count > 1 {
            out[index].path.push_str(&format!("; {count} such events, the last one at {last}"));
        }
    }
    out
}

/// The findings of one event read from the chunk at `offset` of `source`.
pub fn findings(e: &LogEvent, source: &str, offset: u64) -> Vec<Persistence> {
    rows_of(e)
        .into_iter()
        .map(|(technique, what, value)| Persistence {
            timestamp: e.time.clone(),
            technique: technique.to_string(),
            path: format!("{source}: event log chunk at {offset:#x}: event {} of {} (record {}): {what}", e.event_id, if e.channel.is_empty() { &e.provider } else { &e.channel }, e.record_id),
            value,
            access_gained: "System".to_string(),
            source: format!("{}:evtx", crate::carve::SOURCE_CARVED),
            origin: String::new(),
            confidence: CONFIDENCE_HIGH.to_string(),
            recovered_from: format!("{RECOVERED_PREFIX}{offset:#x}:{}", e.record_id),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(provider: &str, id: u32, data: Value) -> Value {
        json!({"Event": {"#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
            "System": {"Provider": {"#attributes": {"Name": provider, "Guid": "{0}"}},
                "EventID": {"#attributes": {"Qualifiers": 16384}, "#text": id},
                "Channel": "System", "Computer": "SRV", "EventRecordID": 4242,
                "TimeCreated": {"#attributes": {"SystemTime": "2026-11-10T08:33:16.175432Z"}}},
            "EventData": data}})
    }

    #[test]
    fn a_service_installed_is_a_row_with_its_image_and_what_the_event_says() {
        let v = event(SCM, 7045, json!({"ServiceName": "Updater", "ImagePath": r"C:\Windows\Temp\evil.exe -s", "ServiceType": "user mode service", "StartType": "auto start", "AccountName": "LocalSystem"}));
        let e = from_json(&v).expect("wanted");
        assert_eq!((e.channel.as_str(), e.event_id, e.record_id, e.time.as_str()), ("System", 7045, 4242, "2026-11-10 08:33:16.175"));
        let f = findings(&e, "disk.vmdk", 0x1a2b_0000);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].technique.as_str(), f[0].value.as_str(), f[0].timestamp.as_str()), ("Windows Service", r"C:\Windows\Temp\evil.exe -s", "2026-11-10 08:33:16.175"));
        assert_eq!((f[0].confidence.as_str(), f[0].recovered_from.as_str()), ("high", "evtx:0x1a2b0000:4242"));
        assert!(f[0].path.contains("event 7045 of System (record 4242): service Updater installed, start auto start, type user mode service, account LocalSystem"), "{}", f[0].path);
        assert!(crate::carve::is_carved_source(&f[0].source));
    }

    #[test]
    fn an_event_that_is_not_about_persistence_is_passed_over() {
        assert!(from_json(&event(SCM, 7036, json!({"param1": "x"}))).is_none());
        assert!(from_json(&event("Microsoft-Windows-Kernel-General", 7045, json!({}))).is_none());
        assert!(from_json(&json!({"Event": {}})).is_none());
        // a wanted event with nothing to show gives no row
        let e = from_json(&event(SCM, 7045, json!({"ServiceName": "X", "ImagePath": " "}))).unwrap();
        assert!(findings(&e, "d", 0).is_empty());
    }

    #[test]
    fn a_task_of_the_audit_trail_gives_a_row_for_each_action() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command><Arguments>/c a.bat</Arguments></Exec><Exec><Command>C:\\b.exe</Command></Exec></Actions></Task>";
        let e = from_json(&event(SECURITY, 4698, json!({"SubjectUserName": "ana", "TaskName": "\\Evil", "TaskContent": xml}))).unwrap();
        let f = findings(&e, "d", 0);
        assert_eq!(f.iter().map(|p| p.value.as_str()).collect::<Vec<_>>(), ["cmd.exe /c a.bat", r"C:\b.exe"]);
        assert!(f.iter().all(|p| p.technique == "Scheduled Task" && p.path.contains("task \\Evil created by ana")));
        // deleted, and its XML is not there: the name is what is left
        let e = from_json(&event(SECURITY, 4699, json!({"TaskName": "\\Evil", "TaskContent": ""}))).unwrap();
        let f = findings(&e, "d", 0);
        assert_eq!((f.len(), f[0].value.as_str()), (1, "\\Evil"));
        assert!(f[0].path.ends_with("task \\Evil deleted (name only)"));
    }

    #[test]
    fn the_scheduler_log_gives_the_name_and_who() {
        for (id, verb) in [(106, "registered"), (140, "updated"), (141, "deleted")] {
            let field = if id == 106 { "UserContext" } else { "UserName" };
            let mut v = event(TASKS, id, json!({"TaskName": "\\Evil", field: "SRV\\ana"}));
            v["Event"]["System"]["Channel"] = json!("Microsoft-Windows-TaskScheduler/Operational");
            let e = from_json(&v).unwrap();
            let f = findings(&e, "d", 0);
            assert_eq!(f[0].value, "\\Evil");
            assert!(f[0].path.ends_with(&format!("task \\Evil {verb} by SRV\\ana (name only)")), "{}", f[0].path);
        }
    }

    #[test]
    fn the_same_thing_said_of_a_task_many_times_is_one_row() {
        let at = |id: u32, record: u64, time: &str, name: &str| {
            let mut v = event(TASKS, id, json!({"TaskName": name, "UserName": "System"}));
            v["Event"]["System"]["EventRecordID"] = json!(record);
            v["Event"]["System"]["TimeCreated"]["#attributes"]["SystemTime"] = json!(time);
            findings(&from_json(&v).unwrap(), "d", record * 0x10000)
        };
        let mut all = Vec::new();
        all.extend(at(140, 7, "2026-11-10T08:00:02Z", "\\A"));
        all.extend(at(140, 5, "2026-11-10T08:00:01Z", "\\A"));
        all.extend(at(140, 9, "2026-11-10T08:00:03Z", "\\A"));
        all.extend(at(141, 10, "2026-11-10T08:00:04Z", "\\A"));
        all.extend(at(140, 11, "2026-11-10T08:00:05Z", "\\B"));
        // a row that says what was run is never folded
        let service = event(SCM, 7045, json!({"ServiceName": "S", "ImagePath": "s.exe"}));
        all.extend(findings(&from_json(&service).unwrap(), "d", 0));
        all.extend(findings(&from_json(&service).unwrap(), "d", 0));
        let f = fold_name_only(all);
        assert_eq!(f.len(), 5, "{f:#?}");
        assert_eq!((f[0].timestamp.as_str(), f[0].recovered_from.as_str()), ("2026-11-10 08:00:01.000", "evtx:0x50000:5"));
        assert!(f[0].path.ends_with("(name only); 3 such events, the last one at 2026-11-10 08:00:03.000"), "{}", f[0].path);
        assert!(f[1].path.ends_with("deleted by System (name only)") && f[2].path.ends_with("(name only)"));
        assert_eq!(f.iter().filter(|p| p.technique == "Windows Service").count(), 2);
    }

    #[test]
    fn a_wmi_subscription_said_at_every_start_is_one_row() {
        let binding = |record: u64, time: &str, consumer: &str| {
            let mut v = event(WMI, 5861, json!(null));
            v["Event"].as_object_mut().unwrap().remove("EventData");
            v["Event"]["System"]["EventRecordID"] = json!(record);
            v["Event"]["System"]["TimeCreated"]["#attributes"]["SystemTime"] = json!(time);
            v["Event"]["UserData"] = json!({"Operation_ESStoConsumerBinding": {"Namespace": "//./root/subscription", "ESS": "F", "CONSUMER": consumer, "PossibleCause": ""}});
            findings(&from_json(&v).unwrap(), "d", record * 0x10000)
        };
        let mut all = binding(3, "2026-11-10T08:00:00Z", "A");
        all.extend(binding(8, "2026-11-11T08:00:00Z", "A"));
        all.extend(binding(9, "2026-11-11T08:00:01Z", "B"));
        let f = fold_name_only(all);
        assert_eq!(f.len(), 2, "{f:#?}");
        assert!(f[0].path.ends_with("; 2 such events, the last one at 2026-11-11 08:00:00.000") && f[0].recovered_from == "evtx:0x30000:3", "{}", f[0].path);
        assert_eq!(f[1].value, "B");
    }

    #[test]
    fn a_wmi_binding_gives_what_the_consumer_runs() {
        let cause = r#"Binding EventFilter: instance of __EventFilter { Name = "F"; Query = "SELECT * FROM X"; }; Perm. Consumer: instance of CommandLineEventConsumer { CommandLineTemplate = "powershell -enc \"QQ==\""; Name = "C"; };"#;
        let mut v = event(WMI, 5861, json!(null));
        v["Event"].as_object_mut().unwrap().remove("EventData");
        v["Event"]["UserData"] = json!({"Operation_ESStoConsumerBinding": {"#attributes": {"xmlns": "x"}, "Namespace": "//./root/subscription", "ESS": "F", "CONSUMER": "CommandLineEventConsumer=\"C\"", "PossibleCause": cause}});
        let e = from_json(&v).unwrap();
        assert_eq!(e.field("ess"), "F");
        let f = findings(&e, "d", 0);
        assert_eq!((f[0].technique.as_str(), f[0].value.as_str()), (TECHNIQUE_WMI, "powershell -enc \"QQ==\""));
        // nothing to run in the text: the consumer by its name
        v["Event"]["UserData"]["Operation_ESStoConsumerBinding"]["PossibleCause"] = json!("");
        assert_eq!(findings(&from_json(&v).unwrap(), "d", 0)[0].value, "CommandLineEventConsumer=\"C\"");
        // Sysmon: the consumer and where it goes
        let e = from_json(&event(SYSMON, 20, json!({"EventType": "WmiConsumerEvent", "Name": "C", "Type": "Command Line", "Destination": "cmd /c x", "User": "SRV\\ana"}))).unwrap();
        assert_eq!(findings(&e, "d", 0)[0].value, "cmd /c x");
    }

    #[test]
    fn the_markers_tell_a_chunk_worth_reading() {
        let utf16 = |s: &str| s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
        let mut chunk = vec![0u8; 4096];
        assert!(!worth_reading(&chunk));
        chunk.splice(100..100, utf16("ImagePath"));
        assert!(worth_reading(&chunk));
        // the same text in one byte per letter is not how a chunk has it
        assert!(!worth_reading(b"...ImagePath...TaskContent..."));
    }

    #[test]
    fn times_are_written_as_the_timeline_writes_them() {
        assert_eq!(timeline_time("2026-11-10T08:33:16.175432Z"), "2026-11-10 08:33:16.175");
        assert_eq!(timeline_time("2026-11-10T08:33:16Z"), "2026-11-10 08:33:16.000");
        assert_eq!(timeline_time("2026-11-10T08:33:16.1Z"), "2026-11-10 08:33:16.100");
        assert_eq!(timeline_time(""), "");
    }
}
