//! One file next to a timeline, from the command line: where faramir keeps
//! what it remembers (`--state`), a part of it written out (`--state-part`),
//! the work on a timeline that has no case (`--timeline`), the file of
//! agentc00pr when it is there, the files older versions left, and what is
//! refused. After each of them the folder holds the timeline and one file.
mod common;
use common::*;
use std::path::{Path, PathBuf};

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

/// The files of a folder (not its folders), sorted.
fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.path().is_file()).map(|e| e.file_name().to_string_lossy().to_string()).collect();
    names.sort();
    names
}

fn json_of(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A folder `out` with a timeline of one host in it, written without a case.
fn timeline_of_one_host(d: &TempDir, name: &str) -> (PathBuf, PathBuf) {
    let a = host(d, "WS01", r"C:\Users\Public\agent.exe");
    let dir = d.mkdir("out");
    let csv = dir.join(name);
    let (code, out, err) = run(&["-d", &s(&a), "-o", &s(&csv), "--silent"]);
    assert_eq!(code, 0, "{out} {err}");
    (dir, csv)
}

/// A run with `-o` leaves the timeline alone in its folder; the work of an
/// analyst on it (`--timeline`) reads without making anything, and what is
/// kept goes in `BASE.faramir`, one file.
#[test]
fn a_timeline_without_a_case_keeps_everything_in_one_file() {
    let d = TempDir::new("state_own");
    let (dir, csv) = timeline_of_one_host(&d, "WS01.faramir.csv");
    let t = s(&csv);
    assert_eq!(files(&dir), ["WS01.faramir.csv"], "a run left something beside the timeline");

    // reading makes nothing
    let (code, out, _) = run(&["--timeline", &t]);
    assert_eq!(code, 0);
    assert!(out.lines().next().is_some_and(|l| l.contains("ROW")) && out.contains("agent.exe"), "{out}");
    let (code, out, _) = run(&["--timeline", &t, "--state"]);
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("Kept in: {}\n", dir.join("WS01.faramir").display())) && out.contains("Nothing is kept yet"), "{out}");
    for asked in [vec!["--summary"], vec!["--notes"], vec!["--views"], vec!["--why", "1"], vec!["--filter", "hunt=significant"]] {
        let mut args = vec!["--timeline", t.as_str()];
        args.extend(asked.iter());
        let (code, _, err) = run(&args);
        assert_eq!(code, 0, "{asked:?}: {err}");
    }
    assert_eq!(files(&dir), ["WS01.faramir.csv"], "reading made a file");

    // a mark is written in the timeline itself; notes and a view, in the one file (not WS01.faramir.faramir)
    let (code, out, err) = run(&["--timeline", &t, "--mark", "1", "--verdict", "confirmed", "--note", "the lead"]);
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(files(&dir), ["WS01.faramir.csv"]);
    let (code, out, err) = run(&["--timeline", &t, "--set-notes", "first seen on the 27th", "--filter", "marked", "--save-view", "the lead"]);
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(files(&dir), ["WS01.faramir", "WS01.faramir.csv"]);
    let kept = json_of(&dir.join("WS01.faramir"));
    assert_eq!((kept["faramir_case"].as_u64(), kept["timeline"].as_str(), kept["notes"].as_str()), (Some(1), Some("WS01.faramir.csv"), Some("first seen on the 27th")));
    assert_eq!(kept["views"]["saved"][0]["name"], "the lead");
    // and read back by the same options
    let (_, out, _) = run(&["--timeline", &t, "--notes"]);
    assert_eq!(out, "first seen on the 27th\n");
    let (_, out, _) = run(&["--timeline", &t, "--view", "the lead"]);
    assert!(out.contains("confirmed") && out.lines().count() == 3, "{out}");
    let (_, out, _) = run(&["--timeline", &t, "--state"]);
    for said in ["faramir_case", "timeline", "notes", "views", "1 view(s) kept"] {
        assert!(out.contains(said), "--state does not say {said}: {out}");
    }

    // a part, written to a file that is named; never over the timeline or the state
    let to = d.join("views.json");
    let (code, out, err) = run(&["--timeline", &t, "--state-part", "views", "--state-to", &s(&to)]);
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(json_of(&to)["saved"][0]["name"], "the lead");
    let (code, _, _) = run(&["--timeline", &t, "--state-part", "all", "--state-to", &s(&to)]);
    assert_eq!(code, 0);
    assert_eq!(json_of(&to), json_of(&dir.join("WS01.faramir")));
    for (part, to) in [("nothing", s(&to)), ("views", t.clone()), ("views", s(&dir.join("WS01.faramir")))] {
        let (code, _, err) = run(&["--timeline", &t, "--state-part", part, "--state-to", &to]);
        assert_eq!(code, 1, "{part} to {to}");
        assert!(err.contains("ERR_CASE_STATE_PART") && err.contains("8021"), "{err}");
    }
    assert!(run(&["--timeline", &t, "--state-part", "nothing", "--state-to", &s(&to)]).2.contains("The parts it has: faramir_case, name, created, timeline, notes, views, or `all`"));
    // --state-part without --state-to, --timeline with --case or with evidence: refused by the command line
    assert_eq!(run(&["--timeline", &t, "--state-part", "views"]).0, 2);
    assert_eq!(run(&["--timeline", &t, "--case", &s(&d.join("lab"))]).0, 2);
    assert_eq!(run(&["--timeline", &t, "-d", &s(&d.join("WS01"))]).0, 2);
    assert_eq!(run(&["--state"]).0, 2);

    // the view forgotten and the notes emptied: the file stays, one file
    assert_eq!(run(&["--timeline", &t, "--delete-view", "the lead"]).0, 0);
    assert_eq!(run(&["--timeline", &t, "--set-notes", ""]).0, 0);
    assert_eq!(files(&dir), ["WS01.faramir", "WS01.faramir.csv"]);
    let kept = json_of(&dir.join("WS01.faramir"));
    assert!(kept.get("notes").is_none() && kept["views"]["saved"].as_array().is_some_and(|v| v.is_empty()), "{kept}");

    // what is kept of a timeline is not a case to hunt again: --case on it writes nothing
    let before = std::fs::read(&csv).unwrap();
    let (code, _, err) = run(&["--case", &s(&dir.join("WS01"))]);
    assert_eq!(code, 1);
    assert!(err.contains("ERR_CASE_STATE_OTHER_TIMELINE") && err.contains("8022") && err.contains("--timeline"), "{err}");
    assert_eq!(std::fs::read(&csv).unwrap(), before, "the timeline was written over");
}

/// A file that is not a timeline is refused by `--timeline`, and nothing is made.
#[test]
fn what_is_not_a_timeline_is_refused() {
    let d = TempDir::new("state_not");
    let odd = d.join("notes.csv");
    std::fs::write(&odd, "a,b,c\n1,2,3\n").unwrap();
    for asked in [vec!["--rows"], vec!["--set-notes", "x"], vec!["--why", "1"]] {
        let mut args = vec!["--timeline".to_string(), s(&odd)];
        args.extend(asked.iter().map(|a| a.to_string()));
        let (code, _, err) = run(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(code, 1, "{asked:?}");
        assert!(err.contains("ERR_CASE_UNREADABLE") && err.contains("--timeline"), "{err}");
    }
    let (code, _, err) = run(&["--timeline", &s(&d.join("nowhere.csv")), "--rows"]);
    assert_eq!(code, 1);
    assert!(err.contains("ERR_CASE_UNREADABLE"), "{err}");
    assert_eq!(files(&d.path), ["notes.csv"]);
}

/// An agentc00pr case: a folder with a `case.json`, and a timeline of one
/// host where agentc00pr writes it (`processed/<host>/faramir/`), by `-o`.
fn agent_case(d: &TempDir) -> (PathBuf, PathBuf, PathBuf) {
    let a = host(d, "WS01", r"C:\Users\Public\agent.exe");
    let case = d.mkdir("thecase");
    std::fs::write(case.join("case.json"), r#"{"name": "lab"}"#).unwrap();
    let dir = case.join("processed").join("WS01").join("faramir");
    std::fs::create_dir_all(&dir).unwrap();
    let csv = dir.join("WS01.faramir.csv");
    let (code, out, err) = run(&["-d", &s(&a), "-o", &s(&csv), "--silent"]);
    assert_eq!(code, 0, "{out} {err}");
    (case, dir, csv)
}

const KEY: &str = "processed/WS01/faramir/WS01.faramir.csv";

/// Inside an agentc00pr case there is ONE file for the whole case,
/// `case.agentc00pr` in its folder, found by walking up from the timeline to
/// the folder that holds `case.json`; next to the timeline there is the CSV
/// and nothing else, whatever is done to it.
#[test]
fn inside_an_agentc00pr_case_one_file_keeps_everything_and_nothing_is_next_to_the_timeline() {
    let d = TempDir::new("state_agent");
    let (case, dir, csv) = agent_case(&d);
    let t = s(&csv);
    let file = case.join("case.agentc00pr");
    assert_eq!(files(&dir), ["WS01.faramir.csv"]);
    assert_eq!(files(&case), ["case.json"], "a run with -o made a file in the case");

    // reading makes nothing; --state says which place is used and why
    for asked in [vec!["--rows"], vec!["--summary"], vec!["--notes"], vec!["--views"], vec!["--why", "1"]] {
        let mut args = vec!["--timeline", t.as_str()];
        args.extend(asked.iter());
        assert_eq!(run(&args).0, 0, "{asked:?}");
    }
    let (code, out, _) = run(&["--timeline", &t, "--state"]);
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("Kept in: {}\n", file.display())), "{out}");
    assert!(out.contains(&format!("under \"timelines\" -> \"{KEY}\" -> \"faramir\"")) && out.contains("why: the timeline is inside the agentc00pr case") && out.contains("Nothing is kept yet"), "{out}");
    assert_eq!(files(&case), ["case.json"]);

    // agentc00pr and other tools keep things there; faramir adds its object and touches nothing else
    std::fs::write(&file, format!(r#"{{"agentc00pr_file": 2, "of_a_later_version": 7, "timelines": {{"{KEY}": {{"masstin": {{"filters": ["x"]}}}}, "processed/SRV01/masstin/SRV01.csv": {{"masstin": {{"n": 1}}}}}}}}"#)).unwrap();
    assert_eq!(run(&["--timeline", &t, "--set-notes", "the notes"]).0, 0);
    assert_eq!(run(&["--timeline", &t, "--filter", "hunt=significant", "--save-view", "flagged"]).0, 0);
    assert_eq!(run(&["--timeline", &t, "--mark", "1", "--verdict", "confirmed"]).0, 0);
    assert_eq!(files(&dir), ["WS01.faramir.csv"], "something was made next to the timeline");
    assert_eq!(files(&case), ["case.agentc00pr", "case.json"]);
    let whole = json_of(&file);
    assert_eq!((whole["agentc00pr_file"].as_u64(), whole["of_a_later_version"].as_u64()), (Some(2), Some(7)));
    assert_eq!(whole["timelines"][KEY]["masstin"], serde_json::json!({"filters": ["x"]}));
    assert_eq!(whole["timelines"]["processed/SRV01/masstin/SRV01.csv"], serde_json::json!({"masstin": {"n": 1}}));
    let mine = &whole["timelines"][KEY]["faramir"];
    assert_eq!((mine["notes"].as_str(), mine["views"]["saved"][0]["name"].as_str(), mine["faramir_case"].as_u64()), (Some("the notes"), Some("flagged"), Some(1)));
    assert_eq!(run(&["--timeline", &t, "--notes"]).1, "the notes\n");
    let (_, out, _) = run(&["--timeline", &t, "--state"]);
    assert!(out.contains("1 view(s) kept") && out.contains("the notes of the case"), "{out}");
    let to = d.join("part.json");
    assert_eq!(run(&["--timeline", &t, "--state-part", "views", "--state-to", &s(&to)]).0, 0);
    assert_eq!(json_of(&to)["saved"][0]["name"], "flagged");

    // marks of rows that are gone go there too: a run with -o leaves the CSV alone in its folder
    let b = host(&d, "WS02", r"C:\Users\Public\b.exe");
    let (code, _, err) = run(&["-d", &s(&b), "-o", &t]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("case.agentc00pr (`marks_left`"), "{err}");
    assert_eq!(files(&dir), ["WS01.faramir.csv"]);
    let whole = json_of(&file);
    assert_eq!(whole["timelines"][KEY]["faramir"]["marks_left"].as_array().map(|a| a.len()), Some(1));
    assert_eq!(whole["timelines"][KEY]["masstin"], serde_json::json!({"filters": ["x"]}));
    assert_eq!(std::fs::read_to_string(case.join("case.json")).unwrap(), r#"{"name": "lab"}"#, "case.json is agentc00pr's: never written");

    // a second timeline of the case, and both written at the same time: each keeps its own
    let csv2 = case.join("processed").join("WS01").join("faramir").join("again.csv");
    std::fs::copy(&csv, &csv2).unwrap();
    let t2 = s(&csv2);
    let children: Vec<_> = (0..6).map(|i| std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(["--timeline", if i % 2 == 0 { &t } else { &t2 }, "--save-view", &format!("v{i}")]).spawn().unwrap()).collect();
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    let whole = json_of(&file);
    let views = |key: &str| whole["timelines"][key]["faramir"]["views"]["saved"].as_array().map(|v| v.iter().map(|x| x["name"].as_str().unwrap().to_string()).collect::<Vec<_>>()).unwrap_or_default();
    // every view of every writer is there: none wrote its list over another's
    let mut first = views(KEY);
    first.sort();
    assert_eq!(first, ["flagged", "v0", "v2", "v4"], "{whole}");
    let mut second = views("processed/WS01/faramir/again.csv");
    second.sort();
    assert_eq!(second, ["v1", "v3", "v5"], "{whole}");
    assert_eq!(whole["timelines"][KEY]["masstin"], serde_json::json!({"filters": ["x"]}));
    assert_eq!(files(&dir), ["WS01.faramir.csv", "again.csv"]);
    assert_eq!(files(&case), ["case.agentc00pr", "case.json"], "a temporary file was left in the case");

    // a timeline outside any case never makes a case.agentc00pr, whatever AGENTC00PR_CASE says
    let outside = TempDir::new("state_agent_out");
    let (out_dir, out_csv) = timeline_of_one_host(&outside, "WS01.csv");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(["--timeline", &s(&out_csv), "--set-notes", "x"]).env("AGENTC00PR_CASE", &case).output().unwrap();
    assert!(o.status.success());
    assert_eq!(files(&out_dir), ["WS01.csv", "WS01.faramir"]);
}

/// What an earlier version left next to a timeline of a case (faramir's own
/// file, the per-timeline file of agentc00pr) is read where it is, and taken
/// into the file of the case by the next thing kept.
#[test]
fn what_was_next_to_a_timeline_of_a_case_is_taken_into_the_file_of_the_case() {
    let d = TempDir::new("state_agent_adopt");
    let (case, dir, csv) = agent_case(&d);
    let t = s(&csv);
    std::fs::write(dir.join("WS01.faramir"), r#"{"faramir_case": 1, "timeline": "WS01.faramir.csv", "notes": "kept before", "later": [1]}"#).unwrap();
    assert_eq!(run(&["--timeline", &t, "--notes"]).1, "kept before\n");
    let (_, out, _) = run(&["--timeline", &t, "--state"]);
    assert!(out.contains("an older place") && out.contains("case.agentc00pr"), "{out}");
    assert_eq!(files(&dir), ["WS01.faramir", "WS01.faramir.csv"], "reading moved something");
    assert_eq!(run(&["--timeline", &t, "--save-view", "all"]).0, 0);
    assert_eq!(files(&dir), ["WS01.faramir.csv"]);
    let mine = json_of(&case.join("case.agentc00pr"))["timelines"][KEY]["faramir"].clone();
    assert_eq!((mine["notes"].as_str(), mine["later"][0].as_u64(), mine["views"]["saved"][0]["name"].as_str()), (Some("kept before"), Some(1), Some("all")));

    // the per-timeline file of agentc00pr of an earlier version, with another tool's key in it
    let d = TempDir::new("state_agent_adopt2");
    let (case, dir, csv) = agent_case(&d);
    let legacy = dir.join("WS01.faramir.agentc00pr");
    std::fs::write(&legacy, r#"{"agentc00pr_file": 1, "timeline": "WS01.faramir.csv", "masstin": {"n": 1}, "faramir": {"faramir_case": 1, "notes": "from the old file"}}"#).unwrap();
    assert_eq!(run(&["--timeline", &s(&csv), "--notes"]).1, "from the old file\n");
    assert_eq!(run(&["--timeline", &s(&csv), "--set-notes", "and now"]).0, 0);
    assert_eq!(json_of(&case.join("case.agentc00pr"))["timelines"][KEY]["faramir"]["notes"], "and now");
    // (faramir's key left it; what masstin has in it is masstin's to move)
    assert_eq!(json_of(&legacy), serde_json::json!({"agentc00pr_file": 1, "timeline": "WS01.faramir.csv", "masstin": {"n": 1}}));
}

/// A case of faramir (`--case`) made inside an agentc00pr case is kept in
/// the file of that case too, and next to its timeline there is the CSV
/// alone. The rows of its evidence do not go in that file: they are in the
/// `cache` folder of the case, and when that folder is deleted the pieces
/// are read again by the next run.
#[test]
fn a_case_of_faramir_inside_an_agentc00pr_case_keeps_its_rows_in_the_cache_of_the_case() {
    let d = TempDir::new("state_case_agent");
    let (case, dir, csv) = agent_case(&d);
    let t = s(&csv);
    let file = case.join("case.agentc00pr");
    assert_eq!(run(&["--timeline", &t, "--set-notes", "kept of the timeline"]).0, 0);
    // the analyst makes a case of faramir of it, by name: what was kept of the timeline is the case's
    let b = host(&d, "WS02", r"C:\Users\Public\b.exe");
    let named = s(&dir.join("WS01"));
    let (code, out, err) = run(&["--case", &named, "-o", &t, "-d", &s(&b), "--silent"]);
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(files(&dir), ["WS01.faramir.csv"], "a case file was made next to the timeline of an agentc00pr case");
    assert_eq!(files(&case), ["case.agentc00pr", "case.json"]);
    let rows_file = case.join("cache").join("faramir").join("processed_WS01_faramir_WS01.faramir.csv.rows.json");
    assert!(rows_file.is_file());
    let mine = json_of(&file)["timelines"][KEY]["faramir"].clone();
    assert_eq!((mine["notes"].as_str(), mine["case_file"].as_str()), (Some("kept of the timeline"), Some("processed/WS01/faramir/WS01.faramir")));
    assert_eq!(mine["evidence"].as_array().map(|e| e.len()), Some(1));
    assert_eq!(mine["evidence"][0]["rows"], serde_json::json!([]), "the rows of the evidence are in the file every tool rewrites");
    let rows = mine["evidence_rows"]["rows"].as_u64().unwrap();
    assert!(rows > 0 && mine["evidence"][0]["rows_kept"].as_u64() == Some(rows), "{mine}");
    // the case works as any other, by its name, and nothing is made next to the timeline
    let (code, out, _) = run(&["--case", &named, "--summary"]);
    assert_eq!(code, 0);
    assert!(out.contains("WS02"), "{out}");
    assert_eq!(run(&["--case", &named, "--notes"]).1, "kept of the timeline\n");
    assert_eq!(run(&["--case", &named, "--mark", "1", "--verdict", "benign"]).0, 0);
    assert_eq!(run(&["--case", &named, "--save-view", "all"]).0, 0);
    let (_, out, _) = run(&["--case", &named, "--state"]);
    assert!(out.contains("inside the agentc00pr case") && out.contains("the rows of the evidence:") && out.contains("where the rows of the evidence are (not in this file)"), "{out}");
    // hunted again with nothing read: the same timeline, from the rows of the cache
    let before = std::fs::read_to_string(&csv).unwrap();
    let (code, out, err) = run(&["--case", &named, "--progress-json"]);
    assert_eq!(code, 0, "{out} {err}");
    assert!(!out.contains("\"target_start\""), "a piece was read again: {out}");
    assert_eq!(std::fs::read_to_string(&csv).unwrap(), before);
    assert_eq!(files(&dir), ["WS01.faramir.csv"]);

    // the cache of the case deleted: said, the timeline untouched, and the next run reads the piece again
    std::fs::remove_dir_all(case.join("cache")).unwrap();
    let (code, _, err) = run(&["--case", &named, "--notes"]);
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = run(&["--case", &named, "--progress-json"]);
    assert_eq!(code, 0, "{out} {err}");
    assert!(err.contains("ERR_CASE_ROWS_GONE") && err.contains("8025"), "{err}");
    assert!(out.contains("\"target_start\""), "the piece was not read again: {out}");
    assert_eq!(std::fs::read_to_string(&csv).unwrap(), before, "the timeline changed");
    assert!(rows_file.is_file(), "the rows were not kept again");
    assert_eq!(json_of(&file)["timelines"][KEY]["faramir"]["notes"], "kept of the timeline");

    // the size of what faramir keeps in the file of the case: no row in it
    let object = json_of(&file)["timelines"][KEY]["faramir"].to_string();
    assert!(object.len() < 8 * 1024, "{} bytes", object.len());
    assert_eq!(std::fs::read_to_string(case.join("case.json")).unwrap(), r#"{"name": "lab"}"#);
}

/// The doubled name an older version gave the file of `X.faramir.csv`
/// (`X.faramir.faramir`) is read, and put under the right name by the next
/// thing kept.
#[test]
fn the_doubled_name_of_an_older_version_is_read_and_put_right() {
    let d = TempDir::new("state_doubled");
    let (dir, csv) = timeline_of_one_host(&d, "WS01.faramir.csv");
    let t = s(&csv);
    std::fs::write(dir.join("WS01.faramir.faramir"), r#"{"faramir_case": 1, "name": "WS01.faramir", "created": "2026-12-01 10:00:00", "timeline": "WS01.faramir.csv", "notes": "from before", "later": {"kept": true}}"#).unwrap();
    assert_eq!(run(&["--timeline", &t, "--notes"]).1, "from before\n");
    assert_eq!(files(&dir), ["WS01.faramir.csv", "WS01.faramir.faramir"]);
    assert_eq!(run(&["--timeline", &t, "--save-view", "all"]).0, 0);
    assert_eq!(files(&dir), ["WS01.faramir", "WS01.faramir.csv"]);
    let kept = json_of(&dir.join("WS01.faramir"));
    assert_eq!((kept["notes"].as_str(), kept["later"]["kept"].as_bool(), kept["views"]["saved"][0]["name"].as_str()), (Some("from before"), Some(true), Some("all")));
}

/// A file that does not read is never written over: what was asked is
/// refused with its code, and the file is byte for byte what it was.
#[test]
fn a_file_that_does_not_read_is_left_as_it_is() {
    let d = TempDir::new("state_corrupt");
    let (dir, csv) = timeline_of_one_host(&d, "WS01.csv");
    let t = s(&csv);
    let own = dir.join("WS01.faramir");
    for body in ["{\"faramir_case\": 1, \"notes\": \"cut sho", "[1, 2, 3]", ""] {
        std::fs::write(&own, body).unwrap();
        let (code, _, err) = run(&["--timeline", &t, "--set-notes", "x"]);
        assert_eq!(code, 1, "{body:?}");
        assert!(err.contains("ERR_CASE_UNREADABLE") && err.contains("8001"), "{body:?}: {err}");
        assert_eq!(std::fs::read_to_string(&own).unwrap(), body);
        assert_eq!(files(&dir), ["WS01.csv", "WS01.faramir"]);
    }
    std::fs::remove_file(&own).unwrap();

    // the same for the file of an agentc00pr case: its own code, nothing written in it,
    // and no file of faramir's made next to the timeline instead
    let d = TempDir::new("state_corrupt_case");
    let (case, dir, csv) = agent_case(&d);
    let t = s(&csv);
    let file = case.join("case.agentc00pr");
    for body in ["{\"agentc00pr_file\": 2, \"timelines\": {", "{\"timelines\": {}}", "{\"agentc00pr_file\": 2, \"timelines\": [1]}"] {
        std::fs::write(&file, body).unwrap();
        let (code, _, err) = run(&["--timeline", &t, "--set-notes", "x"]);
        assert_eq!(code, 1, "{body:?}");
        assert!(err.contains("ERR_CASE_STATE_UNREADABLE") && err.contains("8018"), "{body:?}: {err}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), body);
        assert_eq!(files(&dir), ["WS01.faramir.csv"]);
        assert_eq!(files(&case), ["case.agentc00pr", "case.json"]);
        let (_, out, _) = run(&["--timeline", &t, "--state"]);
        assert!(out.contains("ERR_CASE_STATE_UNREADABLE"), "{out}");
        // the rows are still read and marked: the timeline does not depend on that file
        let (code, _, err) = run(&["--timeline", &t, "--mark", "1", "--verdict", "benign"]);
        assert_eq!(code, 0);
        assert!(err.contains("ERR_CASE_STATE_UNREADABLE"), "{err}");
    }
}

/// Two writers one after the other, each with its own key, and a key this
/// faramir does not know: each leaves what the other wrote.
#[test]
fn writers_one_after_the_other_keep_each_others_keys() {
    let d = TempDir::new("state_writers");
    let (dir, csv) = timeline_of_one_host(&d, "WS01.csv");
    let t = s(&csv);
    assert_eq!(run(&["--timeline", &t, "--set-notes", "the notes"]).0, 0);
    // another program (a later faramir, the window) adds a key of its own, at the top and inside `window`
    let own = dir.join("WS01.faramir");
    let mut kept = json_of(&own);
    kept["of_a_later_version"] = serde_json::json!({"a": [1, 2]});
    kept["window"] = serde_json::json!({"view": "chronicle", "zoom": 3});
    kept["views"] = serde_json::json!({"saved": [{"name": "odd", "filter": {"of_later": 1}, "shape": "x"}], "order": ["odd"]});
    std::fs::write(&own, serde_json::to_string(&kept).unwrap()).unwrap();
    assert_eq!(run(&["--timeline", &t, "--filter", "hunt=significant", "--save-view", "flagged"]).0, 0);
    assert_eq!(run(&["--timeline", &t, "--set-notes", "the notes, again"]).0, 0);
    let now = json_of(&own);
    assert_eq!(now["of_a_later_version"], serde_json::json!({"a": [1, 2]}));
    assert_eq!(now["window"], serde_json::json!({"view": "chronicle", "zoom": 3}));
    assert_eq!(now["notes"], "the notes, again");
    // inside the views: the list is written, what else the key holds stays, and so does what a view has that is not known
    assert_eq!(now["views"]["order"], serde_json::json!(["odd"]));
    let saved = now["views"]["saved"].as_array().unwrap();
    assert_eq!(saved.iter().map(|v| v["name"].as_str().unwrap()).collect::<Vec<_>>(), ["odd", "flagged"]);
    assert_eq!((saved[0]["shape"].as_str(), saved[0]["filter"]["of_later"].as_u64()), (Some("x"), Some(1)));
    assert_eq!(files(&dir), ["WS01.csv", "WS01.faramir"]);

    // many at once: every key written is there at the end, and no temporary file is left
    let children: Vec<_> = (0..6).map(|i| std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(["--timeline", &t, "--filter", "hunt=significant", "--save-view", &format!("v{i}")]).output()).collect();
    assert!(children.iter().all(|c| c.as_ref().is_ok_and(|o| o.status.success())));
    assert_eq!(files(&dir), ["WS01.csv", "WS01.faramir"]);
    // six at the same time, on one list: every view is in it
    let children: Vec<_> = (0..6).map(|i| std::process::Command::new(env!("CARGO_BIN_EXE_faramir")).args(["--timeline", &t, "--save-view", &format!("w{i}")]).spawn().unwrap()).collect();
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    let saved = json_of(&own)["views"]["saved"].as_array().unwrap().iter().map(|v| v["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    for i in 0..6 {
        assert!(saved.contains(&format!("w{i}")) && saved.contains(&format!("v{i}")), "{saved:?}");
    }
    assert_eq!(files(&dir), ["WS01.csv", "WS01.faramir"], "a temporary file or a lock was left");
    assert!(json_of(&own)["of_a_later_version"]["a"].is_array());
}

/// A case: a run writes its own keys and leaves what the window and the
/// others keep, at every level it reads (the case, its settings, a piece of
/// evidence, the figures of the run).
#[test]
fn a_run_writes_its_keys_and_leaves_what_it_does_not_know_at_every_level() {
    let d = TempDir::new("state_levels");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let dir = d.mkdir("lab");
    let case = s(&dir.join("lab"));
    assert_eq!(run(&["--case", &case, "-d", &s(&a), "--silent"]).0, 0);
    let file = dir.join("lab.faramir");
    let mut kept = json_of(&file);
    kept["of_a_later_version"] = serde_json::json!([1]);
    kept["settings"]["of_later"] = serde_json::json!("s");
    kept["evidence"][0]["of_later"] = serde_json::json!("e");
    kept["last_run"]["of_later"] = serde_json::json!("r");
    kept["window"] = serde_json::json!({"view": "explorer", "of_later": 1});
    std::fs::write(&file, serde_json::to_string(&kept).unwrap()).unwrap();
    let (code, _, err) = run(&["--case", &case, "--alpha", "0.01", "--silent"]);
    assert_eq!(code, 0, "{err}");
    let now = json_of(&file);
    assert_eq!(now["of_a_later_version"], serde_json::json!([1]));
    assert_eq!((now["settings"]["of_later"].as_str(), now["settings"]["alpha"].as_f64()), (Some("s"), Some(0.01)));
    assert_eq!(now["evidence"][0]["of_later"], "e");
    assert_eq!(now["window"], serde_json::json!({"view": "explorer", "of_later": 1}));
    assert_eq!(files(&dir), ["lab.csv", "lab.faramir"]);
}

/// A folder that cannot be written: reading still works, keeping says why
/// with its code, and nothing is left behind.
#[cfg(unix)]
#[test]
fn a_folder_that_cannot_be_written_reads_and_says_so_when_keeping() {
    use std::os::unix::fs::PermissionsExt;
    let d = TempDir::new("state_readonly");
    let (dir, csv) = timeline_of_one_host(&d, "WS01.csv");
    let t = s(&csv);
    assert_eq!(run(&["--timeline", &t, "--set-notes", "kept while it could be"]).0, 0);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    // (as root every folder can be written: the test says nothing then)
    let writable = std::fs::write(dir.join("probe"), "x").is_ok();
    if !writable {
        assert_eq!(run(&["--timeline", &t, "--notes"]).1, "kept while it could be\n");
        assert_eq!(run(&["--timeline", &t, "--rows"]).0, 0);
        assert_eq!(run(&["--timeline", &t, "--state"]).0, 0);
        let (code, _, err) = run(&["--timeline", &t, "--set-notes", "x"]);
        assert_eq!(code, 1);
        assert!(err.contains("ERR_CASE_WRITE_FAILED") && err.contains("8002"), "{err}");
        assert_eq!(files(&dir), ["WS01.csv", "WS01.faramir"]);
        assert_eq!(run(&["--timeline", &t, "--notes"]).1, "kept while it could be\n");
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
}
