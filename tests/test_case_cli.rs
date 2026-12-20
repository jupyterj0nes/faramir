//! `--case`: evidence added to a case is read once, the hunt runs over the
//! rows of the whole case, and the timeline is the one a single run over all
//! the evidence gives.
mod common;
use common::*;
use std::path::{Path, PathBuf};

use faramir::case::{Case, Status};

const RUN: &str = r"Microsoft\Windows\CurrentVersion\Run";

fn run(args: &[&str]) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(args).output().expect("run faramir");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

/// A Windows host: a folder with a SOFTWARE hive and two Run values.
fn host(d: &TempDir, name: &str, exe: &str) -> PathBuf {
    let dir = d.mkdir(name);
    let mut b = HiveBuilder::software();
    b.sz(RUN, "Updater", exe).sz(RUN, "Shared", r"C:\Program Files\Common Files\svc.exe");
    b.write(&dir.join("SOFTWARE"));
    dir
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn rows(csv: &Path) -> Vec<Vec<String>> {
    let mut r = csv::ReaderBuilder::new().has_headers(true).from_path(csv).unwrap();
    r.records().map(|x| x.unwrap().iter().map(|f| f.to_string()).collect()).collect()
}

/// Everything a run said, line by line.
fn said(out: &str) -> Vec<serde_json::Value> {
    out.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}"))).collect()
}

/// What a run said of itself as a whole: without what the reading of each piece says (`step`, `technique`).
fn events(out: &str) -> Vec<serde_json::Value> {
    said(out).into_iter().filter(|e| e["event"] != "step" && e["event"] != "technique").collect()
}

#[test]
fn the_reading_of_a_piece_is_said_step_by_step() {
    let d = TempDir::new("case_steps");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let case = s(&d.join("lab.faramir"));
    let (code, out, _) = run(&["--case", &case, "-d", &s(&a), "--progress-json"]);
    assert_eq!(code, 0, "{out}");
    let all = said(&out);
    let at = |name: &str| all.iter().position(|e| e["event"] == name).unwrap_or_else(|| panic!("no {name}: {out}"));
    let last = |name: &str| all.iter().rposition(|e| e["event"] == name).unwrap();
    // between the start and the end of the piece, and of that piece
    assert!(at("target_start") < at("step") && last("step") < at("target_done"), "{out}");
    assert!(at("target_start") < at("technique") && last("technique") < at("target_done"), "{out}");
    let reading: Vec<&serde_json::Value> = all.iter().filter(|e| e["event"] == "step" || e["event"] == "technique").collect();
    assert!(reading.iter().all(|e| e["evidence"].as_str().is_some_and(|p| p.ends_with("WS01"))), "{out}");
    // the host found, with its hives
    let host_step = all.iter().find(|e| e["phase"] == "host").unwrap_or_else(|| panic!("no host step: {out}"));
    assert!(host_step["detail"].as_str().unwrap().contains("WS01") && host_step["detail"].as_str().unwrap().contains("1 hive"), "{host_step}");
    // the hive searched for what was deleted, one of one
    let hive = all.iter().find(|e| e["phase"] == "deleted_registry").unwrap_or_else(|| panic!("no hive step: {out}"));
    assert_eq!((hive["n"].as_u64(), hive["of"].as_u64()), (Some(1), Some(1)), "{hive}");
    assert!(hive["detail"].as_str().unwrap().starts_with("SOFTWARE ("), "{hive}");
    // every technique of the catalogue, one by one, counted
    let techniques: Vec<&serde_json::Value> = all.iter().filter(|e| e["event"] == "technique").collect();
    let of = techniques[0]["of"].as_u64().unwrap();
    assert_eq!(techniques.len() as u64, of, "{out}");
    assert!(of > 60, "{of}");
    for (i, t) in techniques.iter().enumerate() {
        assert_eq!((t["done"].as_u64(), t["of"].as_u64(), t["os"].as_str()), (Some(i as u64 + 1), Some(of), Some("windows")), "{t}");
        assert!(t.get("pass").is_none(), "{t}");
    }
    // the rows they say are the rows the timeline has
    let said_rows: u64 = techniques.iter().map(|t| t["rows"].as_u64().unwrap()).sum();
    assert_eq!(said_rows, 2, "{out}");
    let run_key = techniques.iter().find(|t| t["technique"] == "registry_run_key").unwrap_or_else(|| panic!("no run key: {out}"));
    assert_eq!(run_key["rows"].as_u64(), Some(2), "named as the artifact column names it");
    // the phases are the ones the help names
    for e in all.iter().filter(|e| e["event"] == "step") {
        assert!(["opening", "image", "volume", "shadow_copy", "gone_files", "linux_volume", "journal", "unpacking", "host", "linux", "deleted_registry", "past", "event_logs"].contains(&e["phase"].as_str().unwrap()), "{e}");
        assert!(!e["detail"].as_str().unwrap().is_empty());
    }
    // a run with no --progress-json says none of it
    let (code, out, _) = run(&["--case", &s(&d.join("quiet.faramir")), "-d", &s(&a)]);
    assert_eq!(code, 0);
    assert!(!out.contains(r#""event""#), "{out}");
}

#[test]
fn evidence_added_later_gives_the_timeline_of_one_run_over_all_of_it() {
    let d = TempDir::new("case_add");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let b = host(&d, "WS02", r"C:\Program Files\Vendor\tray.exe");
    let c = host(&d, "WS03", r"C:\Windows\Temp\x.exe");
    let case = d.join("lab");

    // the case is made with one host, then the two others are added one at a time
    let (code, out, err) = run(&["--case", &s(&case), "-d", &s(&a), "--silent"]);
    assert_eq!(code, 0, "{out}{err}");
    let file = d.join("lab.faramir");
    let timeline = d.join("lab.csv");
    assert!(file.is_file() && timeline.is_file());
    let one = rows(&timeline);
    assert_eq!(one.len(), 2);
    assert!(one.iter().all(|r| r[1] == "WS01"));

    for more in [&b, &c] {
        let (code, out, err) = run(&["--case", &s(&file), "-d", &s(more), "--silent"]);
        assert_eq!(code, 0, "{out}{err}");
    }
    let saved = Case::load(&file).unwrap();
    assert_eq!(saved.evidence.len(), 3);
    assert!(saved.evidence.iter().all(|e| e.status == Status::Done && e.rows.len() == 2 && e.is_dir));
    assert_eq!(saved.evidence[2].hosts, vec!["WS03"]);
    let last = saved.last_run.as_ref().unwrap();
    assert_eq!((last.rows, last.hosts, last.read), (6, 3, 1), "the last run read only the piece added");

    // the same three hosts in one ordinary run
    let whole = d.join("whole.csv");
    let (code, _, _) = run(&["-d", &s(&a), "-d", &s(&b), "-d", &s(&c), "-o", &s(&whole), "--silent"]);
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(&timeline).unwrap(), std::fs::read(&whole).unwrap(), "the case's timeline is the single run's, byte for byte");

    // what is on the three hosts is habitual; with one host nothing could say so
    let shared: Vec<&Vec<String>> = rows(&timeline).leak().iter().filter(|r| r[12].contains("svc.exe")).collect();
    assert_eq!(shared.len(), 3);
    assert!(shared.iter().all(|r| r[14] == "habitual"), "{shared:?}");
    assert!(one.iter().all(|r| r[14] != "habitual"), "{one:?}");
}

#[test]
fn a_piece_already_in_the_case_is_not_read_again() {
    let d = TempDir::new("case_once");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let b = host(&d, "WS02", r"C:\Users\Public\b.exe");
    let case = s(&d.join("lab.faramir"));
    assert_eq!(run(&["--case", &case, "-d", &s(&a), "--progress-json"]).0, 0);

    // given again with a new one: one piece to read
    let (code, out, _) = run(&["--case", &case, "-d", &s(&a), "-d", &s(&b), "--progress-json"]);
    assert_eq!(code, 0, "{out}");
    let ev = events(&out);
    let names: Vec<&str> = ev.iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["start", "inventory", "target_start", "target_done", "evidence_done", "hunting", "hunt", "written", "end"], "{out}");
    assert_eq!((ev[0]["evidence"].as_u64(), ev[0]["added"].as_u64(), ev[0]["to_read"].as_array().map(|a| a.len())), (Some(2), Some(1), Some(1)));
    assert!(ev[0]["to_read"][0].as_str().unwrap().ends_with("WS02"));
    assert_eq!((ev[4]["rows"].as_u64(), ev[4]["status"].as_str()), (Some(2), Some("done")));
    assert_eq!((ev[5]["rows"].as_u64(), ev[6]["rows"].as_u64(), ev[6]["hosts"].as_u64()), (Some(4), Some(4), Some(2)));
    assert_eq!(ev[8]["ok"].as_bool(), Some(true));

    // nothing new: nothing is read, the timeline is hunted and written again
    let (code, out, _) = run(&["--case", &case, "--progress-json"]);
    assert_eq!(code, 0);
    let names: Vec<String> = events(&out).iter().map(|e| e["event"].as_str().unwrap().to_string()).collect();
    assert_eq!(names, vec!["start", "hunting", "hunt", "written", "end"], "{out}");
    // the hunt says it starts, with the rows it has, before it says what it found
    let ev = events(&out);
    assert_eq!((ev[1]["enabled"].as_bool(), ev[1]["rows"].as_u64()), (Some(true), ev[2]["rows"].as_u64()));

    // --reanalyse reads them all
    let (_, out, _) = run(&["--case", &case, "--reanalyse", "--progress-json"]);
    assert_eq!(events(&out)[0]["to_read"].as_array().unwrap().len(), 2);
}

#[test]
fn the_case_remembers_how_it_is_hunted() {
    let d = TempDir::new("case_settings");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let case = s(&d.join("lab.faramir"));
    let file = d.join("lab.faramir");
    assert_eq!(run(&["--case", &case, "-d", &s(&a), "--baseline", "2026-10-20", "--alpha", "0.01", "--silent"]).0, 0);
    let c = Case::load(&file).unwrap();
    assert_eq!((c.settings.baseline.as_deref(), c.settings.alpha, c.settings.no_hunt, c.settings.carve), (Some("2026-10-20"), 0.01, false, false));

    // a run that says nothing of them keeps them
    assert_eq!(run(&["--case", &case, "--silent"]).0, 0);
    let c = Case::load(&file).unwrap();
    assert_eq!((c.settings.baseline.as_deref(), c.settings.alpha), (Some("2026-10-20"), 0.01));

    // --no-hunt empties the three columns, --hunt fills them again
    assert_eq!(run(&["--case", &case, "--no-hunt", "--silent"]).0, 0);
    assert!(Case::load(&file).unwrap().settings.no_hunt);
    assert!(rows(&d.join("lab.csv")).iter().all(|r| r[14].is_empty() && r[15].is_empty()));
    assert_eq!(run(&["--case", &case, "--hunt", "--baseline", "none", "--carve", "--silent"]).0, 0);
    let c = Case::load(&file).unwrap();
    assert_eq!((c.settings.no_hunt, c.settings.baseline.as_deref(), c.settings.carve), (false, None, true));
    assert!(rows(&d.join("lab.csv")).iter().all(|r| !r[14].is_empty()));
    assert!(c.evidence[0].carved, "read again with the carving asked for");
    assert_eq!(run(&["--case", &case, "--no-carve", "--silent"]).0, 0);
    assert!(!Case::load(&file).unwrap().settings.carve);

    // a date or an alpha that cannot be: said, and the case is left as it was
    let before = std::fs::read(&file).unwrap();
    let (code, _, err) = run(&["--case", &case, "--baseline", "yesterday"]);
    assert_eq!(code, 2);
    assert!(err.contains("ERR_HUNT_BASELINE_INVALID") || err.contains("Baseline date not understood"), "{err}");
    let (code, _, _) = run(&["--case", &case, "--alpha", "3"]);
    assert_eq!(code, 2);
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[test]
fn the_verdict_and_notes_of_the_timeline_survive_a_new_piece() {
    let d = TempDir::new("case_marks");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let b = host(&d, "WS02", r"C:\Users\Public\b.exe");
    let case = s(&d.join("lab.faramir"));
    let timeline = d.join("lab.csv");
    assert_eq!(run(&["--case", &case, "-d", &s(&a), "--silent"]).0, 0);

    // the analyst marks a row in the timeline (as the window or agentc00pr does)
    let text = std::fs::read_to_string(&timeline).unwrap();
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let i = lines.iter().position(|l| l.contains("a.exe")).unwrap();
    let cut = lines[i].rfind(",,").unwrap();
    lines[i] = format!("{},malicious,\"seen in the alert, see ticket\"", &lines[i][..cut]);
    std::fs::write(&timeline, lines.join("\n") + "\n").unwrap();

    assert_eq!(run(&["--case", &case, "-d", &s(&b), "--silent"]).0, 0);
    let after = rows(&timeline);
    assert_eq!(after.len(), 4);
    let marked: Vec<&Vec<String>> = after.iter().filter(|r| !r[17].is_empty()).collect();
    assert_eq!(marked.len(), 1);
    assert!(marked[0][12].contains("a.exe"));
    assert_eq!((marked[0][17].as_str(), marked[0][18].as_str()), ("malicious", "seen in the alert, see ticket"));
}

#[test]
fn evidence_is_taken_out_and_what_cannot_be_read_is_said() {
    let d = TempDir::new("case_remove");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let b = host(&d, "WS02", r"C:\Users\Public\b.exe");
    let case = s(&d.join("lab.faramir"));
    let file = d.join("lab.faramir");
    assert_eq!(run(&["--case", &case, "-d", &s(&a), "-d", &s(&b), "--silent"]).0, 0);

    // out by name: its rows leave the timeline, the folder stays where it is
    assert_eq!(run(&["--case", &case, "--remove", "WS01", "--silent"]).0, 0);
    let c = Case::load(&file).unwrap();
    assert_eq!(c.evidence.len(), 1);
    assert!(rows(&d.join("lab.csv")).iter().all(|r| r[1] == "WS02"));
    assert!(a.join("SOFTWARE").is_file());
    let (code, _, err) = run(&["--case", &case, "--remove", "WS01"]);
    assert_eq!(code, 2);
    assert!(err.contains("No such evidence"), "{err}");

    // a piece that is not there: the run says so, keeps it as failed and ends with 2
    let (code, out, _) = run(&["--case", &case, "-f", &s(&d.join("gone.E01")), "--progress-json"]);
    assert_eq!(code, 2, "{out}");
    let c = Case::load(&file).unwrap();
    assert_eq!((c.evidence.len(), c.evidence[1].status), (2, Status::Failed));
    assert_eq!(c.evidence[1].diagnostics[0].code, "ERR_CLI_PATH_NOT_FOUND");
    assert_eq!(events(&out).last().unwrap()["failed"].as_u64(), Some(1));
    assert_eq!(rows(&d.join("lab.csv")).len(), 2, "the timeline of what could be read is written all the same");

    // evidence read once and moved away since: its rows are kept
    std::fs::rename(&b, d.join("moved")).unwrap();
    assert_eq!(run(&["--case", &case, "--remove", "gone.E01", "--reanalyse", "--silent"]).0, 0);
    let c = Case::load(&file).unwrap();
    assert_eq!((c.evidence.len(), c.evidence[0].status, c.evidence[0].rows.len()), (1, Status::Done, 2));
    assert!(c.last_run.unwrap().diagnostics.iter().any(|x| x.code == "ERR_CASE_EVIDENCE_MISSING"));
}

#[test]
fn what_only_a_case_understands_asks_for_one() {
    let d = TempDir::new("case_flags");
    for flag in [vec!["--remove", "x"], vec!["--reanalyse"], vec!["--no-carve"], vec!["--hunt"], vec!["--progress-json"]] {
        let mut args = vec!["-d", "."];
        args.extend(flag.iter().copied());
        let (code, _, err) = run(&args);
        assert_eq!(code, 2, "{flag:?}");
        assert!(err.contains("ERR_CASE_FLAG_NEEDS_CASE") || err.contains("Only with --case"), "{flag:?}: {err}");
    }
    // a new case with nothing in it, and a file that is not a case
    let (code, _, err) = run(&["--case", &s(&d.join("empty"))]);
    assert_eq!(code, 2);
    assert!(err.contains("needs evidence"), "{err}");
    assert!(!d.join("empty.faramir").exists());
    d.write("notes.faramir", b"not a case");
    let (code, out, err) = run(&["--case", &s(&d.join("notes.faramir")), "-d", ".", "--progress-json"]);
    assert_eq!(code, 1);
    assert!(err.contains("Case could not be opened"), "{err}");
    let last = events(&out).pop().unwrap();
    assert_eq!((last["event"].as_str(), last["ok"].as_bool(), last["code"].as_str()), (Some("end"), Some(false), Some("ERR_CASE_UNREADABLE")));
    // -o says where the timeline goes, and the case remembers it
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let out = d.join("elsewhere.csv");
    assert_eq!(run(&["--case", &s(&d.join("o")), "-d", &s(&a), "-o", &s(&out), "--silent"]).0, 0);
    assert!(out.is_file() && !d.join("o.csv").exists());
    assert_eq!(run(&["--case", &s(&d.join("o")), "--silent"]).0, 0);
    assert!(!d.join("o.csv").exists());
}

/// A faramir built without the window says so when asked for it, and how to get one.
#[cfg(not(feature = "ui"))]
#[test]
fn the_window_is_asked_of_a_build_that_has_none() {
    let (code, _, err) = run(&["--ui"]);
    assert_eq!(code, 1);
    assert!(err.contains("ERR_CASE_UI_UNAVAILABLE") && err.contains("--features ui"), "{err}");
}

/// What agentc00pr opens the window with is checked before any window opens:
/// a timeline is for the window and not for a case, and a row badly named is said.
#[test]
fn the_options_agentc00pr_opens_the_window_with_are_checked() {
    let (code, _, err) = run(&["--ui-timeline", "x.csv"]);
    assert_eq!(code, 2);
    assert!(err.contains("--ui"), "{err}");
    let (code, _, err) = run(&["--ui", "--case", "c", "--ui-timeline", "x.csv"]);
    assert_eq!(code, 2);
    assert!(err.contains("cannot be used with"), "{err}");
    let (code, _, err) = run(&["--ui-event", ",,,DC01"]);
    assert_eq!(code, 2, "{err}");
    let (_, help, _) = run(&["--help"]);
    for said in ["--ui-timeline <CSV>", "--ui-event <TIME,USER,ORIGIN,HOST[,ARTIFACT[,COMMAND]]>", "--ui-events-file <FILE>", "--ui-agentc00pr"] {
        assert!(help.contains(said), "--help does not say {said}");
    }
}

/// A row named in a way that names nothing is refused, with what a name is.
#[cfg(feature = "ui")]
#[test]
fn a_row_badly_named_to_the_window_is_refused() {
    let (code, _, err) = run(&["--ui", "--ui-event", "nope"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("[ERR_CASE_UI_EVENT - 8015] ") && err.contains("TIME,USER,ORIGIN,HOST"), "{err}");
    let (code, _, err) = run(&["--ui", "--ui-events-file", "no/such/rows.txt"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("[ERR_CASE_UI_EVENT - 8015] ") && err.contains("--ui-events-file"), "{err}");
}

/// A timeline the window is asked to open that is not there, or is not one of
/// faramir's, is said to whoever started it (a terminal, agentc00pr), with its
/// code, and no window opens on nothing.
#[cfg(feature = "ui")]
#[test]
fn a_timeline_the_window_cannot_open_is_said_before_any_window() {
    let d = TempDir::new("ui_timeline_bad");
    let (code, _, err) = run(&["--ui", "--ui-timeline", &s(&d.join("none.csv"))]);
    assert_eq!(code, 1, "{err}");
    assert!(err.starts_with("[ERR_CASE_UI_TIMELINE - 8012] ") && err.contains("--ui-timeline") && err.contains("none.csv"), "{err}");
    let other = d.join("other.csv");
    std::fs::write(&other, "a,b,c\n1,2,3\n").unwrap();
    let (code, _, err) = run(&["--ui", "--ui-timeline", &s(&other)]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("ERR_CASE_UI_TIMELINE") && err.contains("not a faramir timeline"), "{err}");
    let empty = d.join("empty.csv");
    std::fs::write(&empty, "").unwrap();
    let (code, _, err) = run(&["--ui", "--ui-timeline", &s(&empty)]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("ERR_CASE_UI_TIMELINE") && err.contains("the file is empty"), "{err}");
}

/// `--why` says what a command carries encoded, as the details of the row do in the window.
#[test]
fn why_says_what_a_command_carries_encoded() {
    let d = TempDir::new("case_why_decoded");
    // "Start-Process calc.exe", as PowerShell encodes it
    let enc = "UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=";
    let a = host(&d, "WS01", &format!("powershell.exe -NoP -W Hidden -enc {enc}"));
    let case = s(&d.join("lab.faramir"));
    let (code, out, err) = run(&["--case", &case, "-d", &s(&a)]);
    assert_eq!(code, 0, "{out}{err}");
    let table = rows(&d.join("lab.csv"));
    let at = table.iter().position(|r| r[12].contains(enc)).unwrap_or_else(|| panic!("no row with the command: {table:?}")) + 1;
    let (code, why, err) = run(&["--case", &case, "--why", &at.to_string()]);
    assert_eq!(code, 0, "{err}");
    assert!(why.contains(&format!("-enc {enc}\ndecoded:\n  Start-Process calc.exe\n")), "{why}");
    // a row whose command carries nothing encoded has no such line
    let plain = table.iter().position(|r| r[12].contains("svc.exe")).unwrap() + 1;
    let (_, why, _) = run(&["--case", &case, "--why", &plain.to_string()]);
    assert!(!why.contains("decoded:"), "{why}");
    let (_, help, _) = run(&["--help"]);
    assert!(help.contains("under `decoded:` what the command carries encoded"), "--help does not say what --why decodes");
}

/// A timeline with lines that are not whole is read from the command line all
/// the same, and said on stderr with its code; the table is not touched by it.
#[test]
fn lines_of_the_timeline_that_are_not_whole_are_said_from_the_command_line() {
    let d = TempDir::new("case_odd_rows");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let case = s(&d.join("lab.faramir"));
    let (code, out, err) = run(&["--case", &case, "-d", &s(&a)]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, whole, err) = run(&["--case", &case, "--rows"]);
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("ERR_CASE_TIMELINE_ROWS"), "{err}");
    let csv = d.join("lab.csv");
    let mut text = std::fs::read_to_string(&csv).unwrap_or_else(|e| panic!("{}: {e}", csv.display()));
    text.push_str("2026-02-02 00:00:00.000,WS09,windows:persistence:windows_service\n");
    std::fs::write(&csv, text).unwrap();
    let (code, table, err) = run(&["--case", &case, "--rows"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("[ERR_CASE_TIMELINE_ROWS - 8017] ") && err.contains("1 line of the timeline does not have its 19 columns"), "{err}");
    assert!(table.lines().count() == whole.lines().count() + 1 && table.contains("WS09"), "{table}");
}

/// A technique is explained from the command line, by the name a timeline
/// gives it or in words, with nothing read; a name no technique has is
/// refused under its own code, with where the names are.
#[test]
fn an_entry_is_removed_from_this_machine_only_when_it_is_of_it_and_can_be() {
    let d = TempDir::new("liveremove");
    let case = d.join("c.faramir");
    let here = faramir::live::machine_name();
    let header = "timestamp,computer,artifact,event_id,state,target_username,confidence,processname,recovered_from,subject_username,reserved_3,pid,commandline,source_file,hunt,hunt_score,hunt_why,verdict,notes";
    let line = |host: &str, artifact: &str, source: &str| format!("2026-01-01 00:00:00,{host},{artifact},0,live,System,,x.exe,,System,,0,x.exe,{source},,,,,");
    let rows = [
        line("another-host", "windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE"),
        line(&here, "windows:persistence:winlogon_userinit_property", "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Userinit"),
        line(&here, "windows:persistence:deleted:windows_service", "partition_0\\config\\SYSTEM:deleted key x"),
        line(&here, "windows:persistence:scheduled_task__xml_", "partition_0\\System32_Tasks\\faramir-test-no-such-task"),
    ];
    d.write("c.csv", format!("{header}\n{}\n", rows.join("\n")).as_bytes());
    d.write("c.faramir", br#"{"faramir_case":1,"name":"c","timeline":"c.csv"}"#);
    let ask = |row: &str, yes: bool| {
        let mut a = vec!["--case", case.to_str().unwrap(), "--live-remove", row];
        if yes {
            a.push("--yes");
        }
        run(&a)
    };
    let unsupported = !cfg!(windows);
    for (row, says) in [("1", "only what --live read on this machine"), ("2", "will not remove"), ("3", "nothing to remove"), ("4", "not there now"), ("9", "has no row 9"), ("0", "has no row 0")] {
        for yes in [false, true] {
            let (code, out, err) = ask(row, yes);
            assert_eq!(code, 1, "row {row}: {out} {err}");
            let other_system = unsupported && !["1", "9", "0"].contains(&row);
            assert!(err.contains(if other_system { "ERR_LIVE_UNSUPPORTED" } else { "ERR_LIVE_REMOVE_REFUSED" }), "row {row}: {err}");
            assert!(other_system || err.contains(says), "row {row}: {err}");
        }
    }
    // --yes is of --live-remove, and --live-remove of a case
    assert_eq!(run(&["--yes"]).0, 2);
    assert_eq!(run(&["--live-remove", "1"]).0, 2);
}

#[test]
fn this_machine_is_not_read_without_administrator_rights() {
    if faramir::live::is_elevated() {
        return; // (elevated, it would read the machine: not what a test does)
    }
    let d = TempDir::new("live");
    let out_csv = d.join("t.csv");
    let (code, _, err) = run(&["--live", "-o", out_csv.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    let wanted = if cfg!(windows) { "ERR_LIVE_NOT_ELEVATED" } else { "ERR_LIVE_UNSUPPORTED" };
    assert!(err.contains(wanted), "{err}");
    assert!(!out_csv.exists(), "nothing is written");
    // carving reads a raw disk: a live reading has none
    let (code, _, err) = run(&["--live", "--carve", "-o", out_csv.to_str().unwrap()]);
    assert_eq!(code, 2, "{err}");
}

/// A technique is explained from the command line, by the name the timeline
/// gives it or in words (see the test below).
#[test]
fn a_technique_is_explained_from_the_command_line() {
    let (code, out, err) = run(&["--explain", "windows:persistence:deleted:windows_service"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("Windows service  (T1543.003)"), "{out}");
    for part in ["In short", "An example", "What it is", "Where", "How it is set", "When it runs", "What to look at", "ImagePath", "sc create"] {
        assert!(out.contains(part), "the lesson does not say {part}: {out}");
    }
    let (_, words, _) = run(&["--explain", "windows service"]);
    assert_eq!(words, out, "in words, the same lesson");
    let (code, out, _) = run(&["--explain", "linux:cron:user_spool"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("Cron job of a user  (T1053.003)") && out.contains("crontab -e"), "{out}");
    let (code, list, _) = run(&["--explain", "list"]);
    assert_eq!(code, 0);
    assert!(list.lines().count() > 110, "{} lessons listed", list.lines().count());
    assert!(list.contains("registry_run_key") && list.contains("linux:systemd:service"), "{list}");
    let (code, out, err) = run(&["--explain", "flux capacitor"]);
    assert_eq!(code, 2);
    assert!(out.is_empty() && err.contains("ERR_CLI_EXPLAIN_UNKNOWN") && err.contains("--explain list"), "{err}");
    let (_, help, _) = run(&["--help"]);
    for said in ["--explain <TECHNIQUE>", "--ui-present"] {
        assert!(help.contains(said), "--help does not say {said}");
    }
}

/// A filter of the window that is no filter is refused before any window
/// opens, under its own code and with what a filter takes.
#[cfg(feature = "ui")]
#[test]
fn a_filter_of_the_window_that_is_none_is_refused() {
    let (code, _, err) = run(&["--ui", "--ui-filter", "colour=red"]);
    assert_eq!(code, 2);
    assert!(err.contains("ERR_CASE_UI_FILTER") && err.contains("--ui-filter colour=red") && err.contains("host=NAME"), "{err}");
    // the first part is good, the second is not: nothing opens
    let (code, _, err) = run(&["--ui", "--ui-filter", "host=DC01", "--ui-filter", "score=high"]);
    assert_eq!(code, 2);
    assert!(err.contains("ERR_CASE_UI_FILTER") && err.contains("a score is a number"), "{err}");
    // it is a way of opening the window: without --ui it is asked of nothing
    let (code, _, err) = run(&["--ui-filter", "host=DC01"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--ui"), "{err}");
    let (_, help, _) = run(&["--help"]);
    for said in ["--ui-filter <PART>", "hour=sat,03", "score=N-M", "marked"] {
        assert!(help.contains(said), "--help does not say {said}");
    }
}

/// A file that is carved says so as it starts and as it ends: it is what the
/// window shows a disk being carved from.
#[test]
fn carving_is_said_as_it_starts_and_as_it_ends() {
    let d = TempDir::new("case_carve_events");
    let blob = d.join("slack.bin");
    std::fs::write(&blob, vec![0u8; 256 * 1024]).unwrap();
    let case = s(&d.join("c"));
    let (code, out, err) = run(&["--case", &case, "-f", &s(&blob), "--carve", "--progress-json"]);
    assert!(code == 0 || code == 2, "{out}\n{err}");
    let ev = events(&out);
    let names: Vec<&str> = ev.iter().map(|e| e["event"].as_str().unwrap()).collect();
    let at = |name: &str| names.iter().position(|n| *n == name).unwrap_or_else(|| panic!("no {name} in {names:?}"));
    assert!(at("target_start") < at("carve") && at("carve") < at("carve_done") && at("carve_done") < at("target_done"), "{names:?}");
    assert!(ev[at("carve")]["source"].as_str().unwrap().ends_with("slack.bin"));
    assert_eq!(ev[at("carve")]["source"], ev[at("carve_done")]["source"]);
    // and in between how far it is: from nothing to the whole of the file, never backwards
    let far: Vec<(usize, u64, u64)> = ev
        .iter()
        .enumerate()
        .filter(|(_, e)| e["event"] == "carve_progress")
        .map(|(i, e)| {
            assert!(e["source"].as_str().unwrap().ends_with("slack.bin"), "{e}");
            (i, e["done"].as_u64().unwrap(), e["of"].as_u64().unwrap())
        })
        .collect();
    assert!(far.len() >= 2, "{names:?}");
    assert!(far.iter().all(|(i, _, of)| at("carve") < *i && *i < at("carve_done") && *of == 256 * 1024), "{far:?}");
    assert_eq!((far[0].1, far.last().unwrap().1), (0, 256 * 1024));
    assert!(far.windows(2).all(|w| w[0].1 <= w[1].1), "{far:?}");
    // without --carve nothing is carved, and nothing says it is
    let (_, out, _) = run(&["--case", &s(&d.join("c2")), "-f", &s(&blob), "--no-carve", "--progress-json"]);
    assert!(!out.contains("\"carve\"") && !out.contains("carve_progress"), "{out}");
}

#[test]
fn a_row_says_why_it_has_its_score_and_a_rule_is_set_for_the_case() {
    let d = TempDir::new("case_why");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let case = s(&d.join("lab.faramir"));
    let (code, out, _) = run(&["--case", &case, "-d", &s(&a)]);
    assert_eq!(code, 0, "{out}");
    let timeline = d.join("lab.csv");
    let all = rows(&timeline);
    let at = all.iter().position(|r| r[12].contains(r"Public\agent.exe")).expect("the row of the scratch folder") + 1;
    assert_eq!((all[at - 1][14].as_str(), all[at - 1][15].as_str()), ("significant", "33"), "{:?}", all[at - 1]);

    // why: the rule, its points, the sum, and that the test did not speak
    let (code, why, err) = run(&["--case", &case, "--why", &at.to_string()]);
    assert_eq!(code, 0, "{err}");
    assert!(why.starts_with(&format!("Row {at} · ")) && why.contains(r"C:\Users\Public\agent.exe"), "{why}");
    assert!(why.contains("significant, 33 point(s)") && why.contains("+33  H3001 (high)  Persistence from a scratch folder  [T1547]") && why.contains("rules: 33"), "{why}");
    assert!(why.contains("Statistical test: did not judge this row") && why.contains("33 points, all from the rules") && why.contains("Ten points are ten times rarer"), "{why}");
    assert!(!why.contains("do not add up"), "{why}");

    // a row the timeline does not have
    for bad in ["0", "9999"] {
        let (code, _, err) = run(&["--case", &case, "--why", bad]);
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("No such row") && err.contains("1 is the first row under the header"), "{err}");
    }

    // the catalogue, as it is
    let (code, list, _) = run(&["--rules"]);
    assert_eq!(code, 0);
    let line = |list: &str, id: &str| list.lines().find(|l| l.starts_with(id)).unwrap_or_else(|| panic!("no {id}: {list}")).split_whitespace().map(str::to_string).collect::<Vec<_>>();
    assert_eq!(line(&list, "H3001")[..2], ["H3001".to_string(), "high".to_string()]);
    assert!(line(&list, "H3001").contains(&"33".to_string()) && line(&list, "H3001").contains(&"29".to_string()), "{list}");
    assert!(list.lines().filter(|l| l.starts_with('H')).count() >= 76 && list.contains("Change a rule with --rule"), "{list}");

    // the rule made medium for the case: kept with it, the hunt runs again, the row follows
    let (code, out, _) = run(&["--case", &case, "--rule", "h3001=medium"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("rules set: H3001=medium"), "{out}");
    assert_eq!(Case::load(&PathBuf::from(&case)).unwrap().settings.rules.get("H3001").map(String::as_str), Some("medium"));
    let all = rows(&timeline);
    assert_eq!((all[at - 1][14].as_str(), all[at - 1][15].as_str()), ("candidate", "33"), "{:?}", all[at - 1]);
    assert!(all[at - 1][16].contains("rule H3001 (medium)"), "{:?}", all[at - 1]);
    let (_, why, _) = run(&["--case", &case, "--why", &at.to_string()]);
    assert!(why.contains("H3001 (medium, high by default)"), "{why}");
    let (_, list, _) = run(&["--rules", "--case", &case]);
    assert_eq!(line(&list, "H3001")[..3], ["H3001".to_string(), "high".to_string(), "medium".to_string()], "{list}");

    // off: nothing speaks of the row any more (the low rules of the folder aside)
    let (code, out, _) = run(&["--case", &case, "--rule", "H3001=off"]);
    assert_eq!(code, 0, "{out}");
    let all = rows(&timeline);
    assert!(!all[at - 1][16].contains("H3001") && all[at - 1][14] != "significant", "{:?}", all[at - 1]);

    // forgotten: as at the start
    let (code, out, _) = run(&["--case", &case, "--rule", "none"]);
    assert_eq!(code, 0, "{out}");
    assert!(Case::load(&PathBuf::from(&case)).unwrap().settings.rules.is_empty());
    let all = rows(&timeline);
    assert_eq!((all[at - 1][14].as_str(), all[at - 1][15].as_str()), ("significant", "33"));

    // what is not a rule or not a level is refused, and nothing is changed
    for bad in ["H9999=off", "H3001=loud", "H3001"] {
        let (code, out, err) = run(&["--case", &case, "--rule", bad]);
        assert_ne!(code, 0, "{bad}: {out}");
        assert!(format!("{out}{err}").contains("Not a rule setting"), "{bad}: {out}{err}");
    }
    assert!(Case::load(&PathBuf::from(&case)).unwrap().settings.rules.is_empty());

    // and without a case, on a single run
    let csv = d.join("one.csv");
    let (code, out, _) = run(&["-d", &s(&a), "-o", &s(&csv), "--rule", "H3001=off"]);
    assert_eq!(code, 0, "{out}");
    assert!(rows(&csv).iter().all(|r| !r[16].contains("H3001")), "{:?}", rows(&csv));
}

/// What the window does with a case that was read, from the command line:
/// the rows a filter lets through, marks, notes, views, figures, an export.
#[test]
fn the_work_on_a_case_is_done_from_the_command_line() {
    let d = TempDir::new("case_work");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let case = s(&d.join("lab.faramir"));
    let (code, out, _) = run(&["--case", &case, "-d", &s(&a)]);
    assert_eq!(code, 0, "{out}");
    let timeline = d.join("lab.csv");
    let all = rows(&timeline);
    let at = all.iter().position(|r| r[12].contains(r"Public\agent.exe")).expect("the row of the scratch folder") + 1;
    let before = std::fs::read(&timeline).unwrap();

    // the rows: a table with the number of each, narrowed as the window narrows
    let (code, table, err) = run(&["--case", &case, "--rows"]);
    assert_eq!(code, 0, "{err}");
    assert!(table.lines().next().unwrap().trim_start().starts_with("ROW  TIME (UTC)"), "{table}");
    assert!(table.trim_end().ends_with(&format!("{0} of {0} row(s)", all.len())), "{table}");
    let (code, table, err) = run(&["--case", &case, "--filter", "hunt=significant", "--filter", "contains=command:public"]);
    assert_eq!(code, 0, "{err}");
    let line = table.lines().nth(1).unwrap();
    assert!(line.trim_start().starts_with(&format!("{at}  ")) && line.contains("significant") && line.ends_with(r"C:\Users\Public\agent.exe"), "{table}");
    assert!(table.trim_end().ends_with(&format!("1 of {} row(s)", all.len())), "{table}");
    let (_, table, _) = run(&["--case", &case, "--search", "PUBLIC agent", "--by-score"]);
    assert!(table.contains(r"Public\agent.exe") && table.contains("1 of "), "{table}");
    // reading changes nothing
    assert_eq!(std::fs::read(&timeline).unwrap(), before);

    // what is not a filter, a view or a row says so with its code and changes nothing
    for (args, said) in [
        (vec!["--filter", "colour=red"], "Not a filter of rows: --filter colour=red"),
        (vec!["--view", "nothing"], "Not a view of the case: nothing"),
        (vec!["--mark", "99999", "--verdict", "benign"], "Not a mark: --mark 99999"),
        (vec!["--mark", "1", "--verdict", "bad"], "Not a mark: --verdict bad"),
        (vec!["--mark", "1"], "Not a mark: --mark says which rows"),
        (vec!["--mark", "shown", "--verdict", "benign"], "`shown` needs something that narrows"),
        (vec!["--delete-view", "nothing"], "Not a view of the case: nothing"),
    ] {
        let mut full = vec!["--case", case.as_str()];
        full.extend(args.iter().copied());
        let (code, _, err) = run(&full);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains(said), "{args:?}: {err}");
    }
    assert_eq!(std::fs::read(&timeline).unwrap(), before);

    // a mark: by number, and on every row a filter lets through
    let (code, out, err) = run(&["--case", &case, "--mark", &at.to_string(), "--verdict", "suspicious", "--note", "runs from Public, ask the owner"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("1 row(s): marked suspicious, note written."), "{out}");
    let now = rows(&timeline);
    assert_eq!((now[at - 1][17].as_str(), now[at - 1][18].as_str()), ("suspicious", "runs from Public, ask the owner"));
    assert_eq!(now.len(), all.len());
    for (i, r) in now.iter().enumerate().filter(|(i, _)| *i != at - 1) {
        assert_eq!(r, &all[i], "row {} changed", i + 1);
    }
    let (_, table, _) = run(&["--case", &case, "--view", "What I marked"]);
    assert!(table.contains("suspicious") && table.trim_end().ends_with(&format!("1 of {} row(s)", all.len())), "{table}");
    let (code, out, err) = run(&["--case", &case, "--filter", "marked", "--mark", "shown", "--verdict", "confirmed"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("1 row(s): marked confirmed"), "{out}");
    let now = rows(&timeline);
    assert_eq!((now[at - 1][17].as_str(), now[at - 1][18].as_str()), ("confirmed", "runs from Public, ask the owner"));

    // the figures say it
    let (code, sum, err) = run(&["--case", &case, "--summary"]);
    assert_eq!(code, 0, "{err}");
    assert!(sum.starts_with(&format!("Case lab: {} row(s), 1 host(s)", all.len())), "{sum}");
    assert!(sum.contains("Marked by the analyst: 1 (suspicious 0, confirmed 1, benign 0, a note only 0)") && sum.contains("HOST") && sum.contains("TECHNIQUE") && sum.contains("WS01"), "{sum}");
    let (_, sum, _) = run(&["--case", &case, "--summary", "--filter", "hunt=significant"]);
    assert!(sum.contains("Narrowed by --filter hunt=significant: ") && !sum.contains("ROW  TIME"), "{sum}");

    // an export: a timeline of the rows shown, which carries its marks
    let out_csv = d.join("marked.csv");
    let (code, out, err) = run(&["--case", &case, "--filter", "marked", "--export", &s(&out_csv)]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("1 of "), "{out}");
    let exported = rows(&out_csv);
    assert_eq!(exported, vec![now[at - 1].clone()]);
    assert_eq!(std::fs::read_to_string(&out_csv).unwrap().lines().next(), std::fs::read_to_string(&timeline).unwrap().lines().next());

    // the notes of the case
    let (_, out, _) = run(&["--case", &case, "--notes"]);
    assert!(out.starts_with("The case has no notes"), "{out}");
    let (code, out, err) = run(&["--case", &case, "--set-notes", "Public\\agent.exe is the lead", "--notes"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("Notes kept in the case") && out.trim_end().ends_with("Public\\agent.exe is the lead"), "{out}");
    assert_eq!(faramir::case::get_key(&PathBuf::from(&case), "notes"), Some(serde_json::json!("Public\\agent.exe is the lead")));

    // a view: kept, listed, asked for, forgotten
    let (code, out, err) = run(&["--case", &case, "--filter", "hunt=significant", "--by-score", "--save-view", "the lead"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim_end(), "View \"the lead\" kept in the case: --filter hunt=significant --by-score");
    let (_, list, _) = run(&["--case", &case, "--views"]);
    assert!(list.contains("\"What the hunt flagged\"") && list.contains("\"the lead\"") && list.contains("--filter hunt=significant --by-score"), "{list}");
    let (code, table, err) = run(&["--case", &case, "--view", "the lead", "--filter", "contains=command:public"]);
    assert_eq!(code, 0, "{err}");
    assert!(table.contains(r"Public\agent.exe") && table.trim_end().ends_with(&format!("1 of {} row(s)", all.len())), "{table}");
    let (code, out, _) = run(&["--case", &case, "--delete-view", "The Lead"]);
    assert_eq!((code, out.trim_end()), (0, "View \"the lead\" forgotten."));
    // the notes and the settings of the case outlive it all
    let kept = Case::load(&PathBuf::from(&case)).unwrap();
    assert_eq!(kept.evidence.len(), 1);
    assert_eq!(faramir::case::get_key(&PathBuf::from(&case), "notes"), Some(serde_json::json!("Public\\agent.exe is the lead")));

    // the marks outlive a run of the case: the hunt runs again and the row keeps them
    let (code, out, _) = run(&["--case", &case, "--rule", "H3013=off"]);
    assert_eq!(code, 0, "{out}");
    let again = rows(&timeline);
    let row = again.iter().find(|r| r[12].contains(r"Public\agent.exe")).expect("the row, after the run");
    assert_eq!((row[17].as_str(), row[18].as_str()), ("confirmed", "runs from Public, ask the owner"));

    // these options work on a case, and not while evidence is read
    let (code, _, err) = run(&["--rows"]);
    assert_ne!(code, 0);
    assert!(err.contains("--case"), "{err}");
    let (code, _, err) = run(&["--case", &case, "-d", &s(&a), "--rows"]);
    assert_ne!(code, 0);
    assert!(err.contains("cannot be used with"), "{err}");

    // on to agentc00pr, when there is none: said with its code, the case untouched
    let empty = d.join("nothing-here");
    std::fs::create_dir_all(&empty).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(["--case", &case, "--to-agentc00pr", &s(&d.join("agent-case"))]).env("PATH", &empty).env_remove("AGENTC00PR_EXE").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    if !std::path::Path::new(env!("CARGO_BIN_EXE_faramir")).with_file_name(if cfg!(windows) { "agentc00pr.exe" } else { "agentc00pr" }).is_file() {
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("On to agentc00pr: agentc00pr was not found"), "{err}");
        assert_eq!(faramir::case::get_key(&PathBuf::from(&case), "agentc00pr"), None);
    }
}
