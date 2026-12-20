//! What the command line refuses, and how a run ends: options that would be
//! taken and not done, evidence that is not there, a timeline that cannot be
//! written, work on a case that cannot be done whole, and the exit codes.
mod common;
use common::*;
use std::path::{Path, PathBuf};

use faramir::case::Case;

const RUN: &str = r"Microsoft\Windows\CurrentVersion\Run";
const HEADER: &str = "timestamp,computer,artifact,event_id,state,target_username,confidence,processname,recovered_from,subject_username,reserved_3,pid,commandline,source_file,hunt,hunt_score,hunt_why,verdict,notes";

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

/// A case of one host, read: the case file and its timeline.
fn case_of_one_host(d: &TempDir) -> (String, PathBuf) {
    let a = host(d, "WS01", r"C:\Users\Public\agent.exe");
    let case = s(&d.join("lab.faramir"));
    let (code, out, err) = run(&["--case", &case, "-d", &s(&a), "--silent"]);
    assert_eq!(code, 0, "{out} {err}");
    (case, d.join("lab.csv"))
}

/// An option of the window given without `--ui` is refused: before, the case
/// was read and hunted again as if nothing had been said.
#[test]
fn an_option_of_the_window_without_the_window_is_refused() {
    let d = TempDir::new("refuse_ui");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let case = s(&d.join("lab"));
    for option in [
        vec!["--ui-still"],
        vec!["--ui-motion"],
        vec!["--ui-flagged"],
        vec!["--ui-options"],
        vec!["--ui-notes"],
        vec!["--ui-about"],
        vec!["--ui-analyse"],
        vec!["--ui-tour"],
        vec!["--ui-view", "overview"],
        vec!["--ui-host", "WS01"],
        vec!["--ui-demo", "read"],
        vec!["--ui-renderer", "software"],
        vec!["--ui-search", "agent"],
        vec!["--ui-select", "1"],
        vec!["--ui-bench", "1"],
        vec!["--ui-shot", "shot.png"],
        vec!["--ui-shot-after", "1"],
    ] {
        let dir = s(&a);
        let mut args = vec!["--case", case.as_str(), "-d", dir.as_str()];
        args.extend(option.iter().copied());
        let (code, _, err) = run(&args);
        assert_eq!(code, 2, "{option:?}: {err}");
        assert!(err.contains("--ui"), "{option:?}: {err}");
        assert!(!d.join("lab.faramir").exists(), "{option:?}: the case was made");
    }
}

/// `--why`, `--rules` and `--explain` print one thing and exit, and the work
/// on a case reads nothing: what they would take and not do is refused, with
/// the two options named.
#[test]
fn an_option_that_would_be_taken_and_not_done_is_refused() {
    let d = TempDir::new("refuse_ignored");
    let (case, timeline) = case_of_one_host(&d);
    let before = (std::fs::read(&case).unwrap(), std::fs::read(&timeline).unwrap());
    let here = s(&d.join("WS01"));
    let other = s(&d.join("other.csv"));

    // the options of a run, with the work on a case
    for option in [
        vec!["--carve"],
        vec!["--carve-unallocated"],
        vec!["--no-carve"],
        vec!["--no-hunt"],
        vec!["--hunt"],
        vec!["--reanalyse"],
        vec!["--progress-json"],
        vec!["--baseline", "2026-01-01"],
        vec!["--alpha", "0.1"],
        vec!["--known-good", other.as_str()],
        vec!["--rule", "H3013=off"],
        vec!["--remove", "WS01"],
        vec!["-o", other.as_str()],
        vec!["--csv-output", other.as_str()],
        vec!["--carry-marks", other.as_str()],
        vec!["--jobs", "2"],
        vec!["--temp", here.as_str()],
        vec!["--source-evidence", here.as_str()],
        vec!["-d", here.as_str()],
        vec!["-f", here.as_str()],
    ] {
        for work in [vec!["--rows"], vec!["--summary"], vec!["--notes"], vec!["--views"], vec!["--mark", "1", "--verdict", "benign"], vec!["--export", other.as_str()]] {
            let mut args = vec!["--case", case.as_str()];
            args.extend(work.iter().copied());
            args.extend(option.iter().copied());
            let (code, _, err) = run(&args);
            assert_eq!(code, 2, "{work:?} {option:?}: {err}");
            assert!(err.contains("cannot be used with") && err.contains(option[0]), "{work:?} {option:?}: {err}");
        }
    }

    // what prints one thing and exits, with evidence, with a run and with the work on a case
    for args in [
        vec!["--explain", "list", "-d", here.as_str()],
        vec!["--explain", "list", "-f", here.as_str()],
        vec!["--explain", "list", "--case", case.as_str()],
        vec!["--explain", "list", "--rules"],
        vec!["--rules", "-d", here.as_str()],
        vec!["--rules", "-f", here.as_str()],
        vec!["--rules", "--case", case.as_str(), "--rows"],
        vec!["--rules", "--case", case.as_str(), "--progress-json"],
        vec!["--case", case.as_str(), "--why", "1", "-d", here.as_str()],
        vec!["--case", case.as_str(), "--why", "1", "--rows"],
        vec!["--case", case.as_str(), "--why", "1", "--summary"],
        vec!["--case", case.as_str(), "--why", "1", "--rule", "H3013=off"],
        vec!["--case", case.as_str(), "--why", "1", "--progress-json"],
        vec!["--case", case.as_str(), "--why", "1", "--rules"],
    ] {
        let (code, _, err) = run(&args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains("cannot be used with"), "{args:?}: {err}");
    }
    // --rules still reads --rule, with a case and without: it shows what it would set
    let (code, list, err) = run(&["--rules", "--case", &case, "--rule", "H3013=off"]);
    assert_eq!(code, 0, "{err}");
    assert!(list.lines().any(|l| l.starts_with("H3013") && l.contains("off")), "{list}");

    // none of it touched the case
    assert_eq!((std::fs::read(&case).unwrap(), std::fs::read(&timeline).unwrap()), before);
    assert!(!d.join("other.csv").exists());
}

/// A piece of evidence that is not there ends a run without a case before
/// any is read, with its code: before, it was left out and the timeline was
/// that of the rest.
#[test]
fn evidence_that_is_not_there_ends_the_run_before_any_is_read() {
    let d = TempDir::new("refuse_missing");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let out = d.join("out.csv");
    for missing in [vec!["-f", "gone.E01"], vec!["-d", "gone-folder"], vec!["--source-evidence", "gone-mount"]] {
        let (dir, gone) = (s(&a), s(&d.join(missing[1])));
        let (code, said, err) = run(&["-d", &dir, missing[0], &gone, "-o", &s(&out)]);
        assert_eq!(code, 2, "{missing:?}: {err}");
        assert!(err.contains("ERR_CLI_PATH_NOT_FOUND") && err.contains("6003") && err.contains(missing[1]), "{missing:?}: {err}");
        assert!(!out.exists(), "{missing:?}: a timeline was written");
        assert!(!said.contains("Faramir v"), "{missing:?}: the run started: {said}");
    }
    // each one that is missing is named
    let (code, _, err) = run(&["-f", &s(&d.join("one.E01")), "-f", &s(&d.join("two.E01")), "-o", &s(&out)]);
    assert_eq!(code, 2);
    assert!(err.contains("one.E01") && err.contains("two.E01"), "{err}");
    // and with all of it there the run is the one it was
    assert_eq!(run(&["-d", &s(&a), "-o", &s(&out), "--silent"]).0, 0);
    assert!(out.is_file());
}

/// Which option carries a path does not change what the path is: a folder
/// given with `-f` is read as the folder it is (it was opened as one file and
/// the run ended on "Access is denied"), and a file given with `-d` as a file.
#[test]
fn a_folder_given_as_a_file_and_a_file_given_as_a_folder_are_read_as_what_they_are() {
    let d = TempDir::new("refuse_swapped");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let (as_d, as_f) = (d.join("d.csv"), d.join("f.csv"));
    assert_eq!(run(&["-d", &s(&a), "-o", &s(&as_d), "--silent", "--no-hunt"]).0, 0);
    let (code, out, err) = run(&["-f", &s(&a), "-o", &s(&as_f), "--silent", "--no-hunt"]);
    assert_eq!(code, 0, "{out} {err}");
    assert!(!err.contains("Access is denied") && !err.contains("ERR_"), "{err}");
    assert_eq!(rows(&as_d).len(), 2, "the two Run values");
    assert_eq!(rows(&as_f), rows(&as_d), "the same rows by either option");

    // the hive alone, by either option
    let hive = a.join("SOFTWARE");
    let (hive_f, hive_d) = (d.join("hf.csv"), d.join("hd.csv"));
    assert_eq!(run(&["-f", &s(&hive), "-o", &s(&hive_f), "--silent", "--no-hunt"]).0, 0);
    let (code, out, err) = run(&["-d", &s(&hive), "-o", &s(&hive_d), "--silent", "--no-hunt"]);
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(rows(&hive_f).len(), 2, "the two Run values of the hive");
    assert_eq!(rows(&hive_d), rows(&hive_f), "the same rows by either option");

    // and in a case: the folder given with -f is kept as a folder
    let case = s(&d.join("swapped.faramir"));
    let (code, out, err) = run(&["--case", &case, "-f", &s(&a), "--silent", "--no-hunt"]);
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(rows(&d.join("swapped.csv")).len(), 2);
    assert!(Case::load(Path::new(&case)).unwrap().evidence.iter().all(|e| e.is_dir), "the case holds it as a folder");
}

/// A timeline that has nowhere to be written is said, with its code, before
/// the evidence is read, and not when the reading is over.
#[test]
fn a_timeline_that_cannot_be_written_is_said_before_the_evidence_is_read() {
    let d = TempDir::new("refuse_output");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let out = d.join("no-such-folder").join("out.csv");
    let (code, said, err) = run(&["-d", &s(&a), "-o", &s(&out)]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("ERR_OUT_CSV_WRITE") && err.contains("nothing was read") && err.contains("no-such-folder"), "{err}");
    assert!(!said.contains("Faramir v"), "the run started: {said}");
    assert!(!d.join("no-such-folder").exists());
    // the check leaves nothing beside the timeline
    let out = d.join("out.csv");
    assert_eq!(run(&["-d", &s(&a), "-o", &s(&out), "--silent"]).0, 0);
    let left: Vec<String> = std::fs::read_dir(out.parent().unwrap()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.contains(".probe") || n.contains(".writing")).collect();
    assert!(left.is_empty(), "{left:?}");
}

/// `-o` over a timeline an analyst marked: its verdicts and notes go onto the
/// new one without `--carry-marks` naming it, and the run says so.
#[test]
fn a_timeline_written_over_keeps_what_the_analyst_marked() {
    let d = TempDir::new("output_marks");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let out = d.join("out.csv");
    assert_eq!(run(&["-d", &s(&a), "-o", &s(&out), "--silent"]).0, 0);
    let at = rows(&out).iter().position(|r| r[12].contains(r"Public\agent.exe")).expect("the row of the scratch folder");
    let mut timeline = faramir::rows::Timeline::load(&out).unwrap();
    timeline.mark(at, "confirmed", "seen on the wire");
    timeline.save(&out).unwrap();

    let (code, said, err) = run(&["-d", &s(&a), "-o", &s(&out)]);
    assert_eq!(code, 0, "{err}");
    assert!(said.contains("is replaced: the verdicts and notes it has (1 row(s)) are carried"), "{said}");
    let now = rows(&out);
    assert_eq!((now[at][17].as_str(), now[at][18].as_str()), ("confirmed", "seen on the wire"));
    assert_eq!(now.iter().filter(|r| !r[17].is_empty()).count(), 1);
    // every mark found its row: nothing is kept aside, and no file is made to say so
    assert_eq!(names_in(&d.path).iter().filter(|n| n.starts_with("out")).collect::<Vec<_>>(), ["out.csv"]);
    assert!(!err.contains("does not have"), "{err}");

    // a timeline nobody marked is replaced without a word of it
    let plain = d.join("plain.csv");
    assert_eq!(run(&["-d", &s(&a), "-o", &s(&plain), "--silent"]).0, 0);
    let (_, said, _) = run(&["-d", &s(&a), "-o", &s(&plain)]);
    assert!(!said.contains("is replaced"), "{said}");
}

/// The names of what is in a folder, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    names.sort();
    names
}

/// Marks of rows the case no longer has cannot go onto the new timeline: how
/// many is said, and they are kept in the case (its `marks_left` part), not
/// in a file of their own; a run that has the row again puts the mark back.
#[test]
fn marks_of_rows_that_are_gone_are_said_and_kept_in_the_case_until_the_row_is_back() {
    let d = TempDir::new("marks_gone");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let b = host(&d, "WS02", r"C:\Users\Public\b.exe");
    let case = s(&d.join("lab"));
    let timeline = d.join("lab.csv");
    let bak = d.join("lab.csv.bak");
    let left = || faramir::case::get_key(&d.join("lab.faramir"), "marks_left");
    assert_eq!(run(&["--case", &case, "-d", &s(&a), "-d", &s(&b), "--silent"]).0, 0);
    let of = |host: &str, exe: &str| (rows(&timeline).iter().position(|r| r[1] == host && r[12].contains(exe)).expect("the row") + 1).to_string();
    assert_eq!(run(&["--case", &case, "--mark", &of("WS01", "a.exe"), "--verdict", "confirmed", "--note", "the lead"]).0, 0);
    assert_eq!(run(&["--case", &case, "--mark", &of("WS02", "b.exe"), "--verdict", "benign"]).0, 0);

    // a run that loses no row keeps every mark, and keeps nothing aside
    let (code, _, err) = run(&["--case", &case]);
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("does not have") && !bak.exists() && left().is_none(), "{err}");

    // the host of one of the marks is taken out: its mark is of no row any more
    let (code, _, err) = run(&["--case", &case, "--remove", "WS01"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("ERR_HUNT_MARKS_LOADED") && err.contains("7013") && err.contains("1 marked row(s) are of rows the new timeline does not have"), "{err}");
    assert!(err.contains("lab.faramir (`marks_left`") && !err.contains(".bak"), "{err}");
    // kept in the case with the 14 event columns of its row: no file beside the timeline
    let kept = left().expect("the marks left");
    assert_eq!(kept.as_array().map(|a| a.len()), Some(1));
    assert_eq!((kept[0]["verdict"].as_str(), kept[0]["notes"].as_str(), kept[0]["row"][1].as_str(), kept[0]["row"].as_array().map(|r| r.len())), (Some("confirmed"), Some("the lead"), Some("WS01"), Some(14)));
    assert!(kept[0]["left"].as_str().is_some_and(|w| w.len() == 19), "when it was found gone");
    assert_eq!(names_in(&d.path).iter().filter(|n| n.starts_with("lab.")).collect::<Vec<_>>(), ["lab.csv", "lab.faramir"], "the timeline and the case, nothing else");
    // --state names the part, and --state-part writes it out
    let (_, state, _) = run(&["--case", &case, "--state"]);
    assert!(state.contains("marks_left") && state.contains("1 mark(s) of rows a later run no longer has"), "{state}");
    let now = rows(&timeline);
    assert!(now.iter().all(|r| r[1] == "WS02"));
    assert_eq!(now.iter().filter(|r| !r[17].is_empty()).map(|r| r[17].as_str()).collect::<Vec<_>>(), vec!["benign"]);
    // the case keeps it among what the run said
    assert!(Case::load(&d.join("lab.faramir")).unwrap().last_run.unwrap().diagnostics.iter().any(|x| x.code == "ERR_HUNT_MARKS_LOADED"));

    // --progress-json says how many, on the line of the timeline written
    let (code, _, _) = run(&["--case", &case, "--mark", &of("WS02", "b.exe"), "--verdict", "suspicious"]);
    assert_eq!(code, 0);
    let (code, out, _) = run(&["--case", &case, "--remove", "WS02", "-d", &s(&a), "--progress-json"]);
    assert_eq!(code, 0, "{out}");
    let written: serde_json::Value = out.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).find(|v| v["event"] == "written").expect("the written line");
    assert_eq!(written["marks_unmatched"].as_u64(), Some(1), "{written}");
    // WS01 is back: the mark that was kept of it is on its row again, and is kept no more;
    // the one of WS02, gone now, is kept in its place
    let now = rows(&timeline);
    assert!(now.iter().any(|r| r[1] == "WS01" && r[12].contains("a.exe") && r[17] == "confirmed" && r[18] == "the lead"), "the mark did not go back onto its row");
    let kept = left().expect("the mark of WS02");
    assert_eq!(kept.as_array().map(|a| a.len()), Some(1));
    assert_eq!((kept[0]["row"][1].as_str(), kept[0]["verdict"].as_str()), (Some("WS02"), Some("suspicious")));
    // and when it is back too, nothing is left and the part is gone
    let (code, _, err) = run(&["--case", &case, "-d", &s(&b)]);
    assert_eq!(code, 0, "{err}");
    assert!(left().is_none() && !err.contains("does not have"), "{err}");
    assert_eq!(rows(&timeline).iter().filter(|r| !r[17].is_empty()).count(), 2);
    assert_eq!(names_in(&d.path).iter().filter(|n| n.starts_with("lab.")).collect::<Vec<_>>(), ["lab.csv", "lab.faramir"]);
}

/// The same for a timeline written without a case (`-o`): the marks of rows
/// that are gone are kept in the one file next to it, made for that; the
/// timeline and that file are all there is.
#[test]
fn marks_of_rows_that_are_gone_from_a_timeline_without_a_case_are_kept_next_to_it() {
    let d = TempDir::new("marks_gone_output");
    let a = host(&d, "WS01", r"C:\Users\Public\a.exe");
    let b = host(&d, "WS02", r"C:\Users\Public\b.exe");
    let out = d.join("out.faramir.csv");
    assert_eq!(run(&["-d", &s(&a), "-o", &s(&out), "--silent"]).0, 0);
    let at = rows(&out).iter().position(|r| r[12].contains("a.exe")).expect("the row");
    let mut timeline = faramir::rows::Timeline::load(&out).unwrap();
    timeline.mark(at, "confirmed", "the lead");
    timeline.save(&out).unwrap();
    let ours = || names_in(&d.path).into_iter().filter(|n| n.starts_with("out")).collect::<Vec<_>>();
    assert_eq!(ours(), ["out.faramir.csv"]);

    // another host is written over it: the mark has no row
    let (code, _, err) = run(&["-d", &s(&b), "-o", &s(&out)]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("1 marked row(s) are of rows the new timeline does not have") && err.contains("out.faramir (`marks_left`"), "{err}");
    // one file, named without the doubled `.faramir.faramir`
    assert_eq!(ours(), ["out.faramir", "out.faramir.csv"]);
    let (code, state, _) = run(&["--timeline", &s(&out), "--state"]);
    assert_eq!(code, 0);
    assert!(state.starts_with(&format!("Kept in: {}", d.join("out.faramir").display())) && state.contains("marks_left"), "{state}");
    let to = d.join("left.json");
    let (code, said, err) = run(&["--timeline", &s(&out), "--state-part", "marks_left", "--state-to", &s(&to)]);
    assert_eq!(code, 0, "{err}");
    assert!(said.contains("`marks_left`") && said.contains("written to"), "{said}");
    let left: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&to).unwrap()).unwrap();
    assert_eq!((left[0]["verdict"].as_str(), left[0]["notes"].as_str()), (Some("confirmed"), Some("the lead")));
    std::fs::remove_file(&to).unwrap();

    // the first host again: the mark is back on its row, and the file with nothing to keep says nothing of it
    let (code, _, err) = run(&["-d", &s(&a), "-o", &s(&out)]);
    assert_eq!(code, 0, "{err}");
    let now = rows(&out);
    assert!(now.iter().any(|r| r[12].contains("a.exe") && r[17] == "confirmed" && r[18] == "the lead"));
    assert!(faramir::case::kept_value(faramir::case::Kept::Timeline(&out), "marks_left").is_none());
    assert_eq!(ours(), ["out.faramir", "out.faramir.csv"]);
}

/// `--carve-unallocated` is of the run it is given to: the evidence is read
/// again with it, and the case does not go on carving after it.
#[test]
fn the_free_space_asked_for_once_is_not_remembered_by_the_case() {
    let d = TempDir::new("carve_once");
    let (case, _) = case_of_one_host(&d);
    let file = d.join("lab.faramir");
    let c = Case::load(&file).unwrap();
    assert_eq!((c.settings.carve, c.evidence[0].carved), (false, false));
    let (code, out, err) = run(&["--case", &case, "--carve-unallocated", "--silent"]);
    assert_eq!(code, 0, "{out} {err}");
    let c = Case::load(&file).unwrap();
    assert!(!c.settings.carve, "the case took --carve-unallocated for --carve");
    assert!(c.evidence[0].carved, "the evidence was not read again");
    // --carve is what a case remembers
    assert_eq!(run(&["--case", &case, "--carve", "--silent"]).0, 0);
    assert!(Case::load(&file).unwrap().settings.carve);
    // asking for the free space and for no carving is not something to do
    let (code, _, err) = run(&["--case", &case, "--carve-unallocated", "--no-carve"]);
    assert_eq!(code, 2);
    assert!(err.contains("cannot be used with"), "{err}");
    assert!(Case::load(&file).unwrap().settings.carve);
}

/// Work on a case that cannot be done whole is not done in part: the filter,
/// the view, the rows and the verdict are checked before anything is written.
#[test]
fn nothing_is_written_when_part_of_the_work_on_a_case_cannot_be_done() {
    let d = TempDir::new("work_whole");
    let (case, timeline) = case_of_one_host(&d);
    let before = (std::fs::read(&case).unwrap(), std::fs::read(&timeline).unwrap());
    for (args, said) in [
        (vec!["--set-notes", "the lead", "--mark", "99999", "--verdict", "benign"], "Not a mark: --mark 99999"),
        (vec!["--set-notes", "the lead", "--mark", "1", "--verdict", "bad"], "Not a mark: --verdict bad"),
        (vec!["--set-notes", "the lead", "--mark", "1"], "Not a mark: --mark says which rows"),
        (vec!["--set-notes", "the lead", "--filter", "colour=red"], "Not a filter of rows"),
        (vec!["--set-notes", "the lead", "--view", "nothing"], "Not a view of the case: nothing"),
        (vec!["--set-notes", "the lead", "--delete-view", "nothing"], "Not a view of the case: nothing"),
        (vec!["--save-view", "mine", "--filter", "hunt=significant", "--mark", "1", "--verdict", "bad"], "Not a mark: --verdict bad"),
        (vec!["--save-view", "mine", "--filter", "hunt=significant", "--delete-view", "nothing"], "Not a view of the case: nothing"),
        (vec!["--mark", "1", "--verdict", "benign", "--save-view", ""], "--save-view was given an empty name"),
        (vec!["--set-notes", "the lead", "--save-view", "  "], "--save-view was given an empty name"),
        (vec!["--set-notes", "the lead", "--export", case.as_str()], "this is the case itself"),
    ] {
        let mut full = vec!["--case", case.as_str()];
        full.extend(args.iter().copied());
        let (code, out, err) = run(&full);
        assert_ne!(code, 0, "{args:?}: {out}");
        assert!(err.contains(said), "{args:?}: {err}");
        assert!(out.is_empty(), "{args:?}: something was done: {out}");
        assert_eq!((std::fs::read(&case).unwrap(), std::fs::read(&timeline).unwrap()), before, "{args:?}: something was written");
    }
    // a case with no timeline yet: the notes are not written either
    d.write("bare.faramir", br#"{"faramir_case":1,"name":"bare","timeline":"bare.csv"}"#);
    let bare = s(&d.join("bare.faramir"));
    let (code, _, err) = run(&["--case", &bare, "--set-notes", "x", "--summary"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("ERR_CASE_UNREADABLE") && err.contains("no timeline yet"), "{err}");
    assert_eq!(faramir::case::get_key(&d.join("bare.faramir"), "notes"), None);
    // and all of it at once, when all of it can be done
    let (code, out, err) = run(&["--case", &case, "--set-notes", "the lead", "--filter", "hunt=significant", "--save-view", "mine", "--mark", "1", "--verdict", "benign"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Notes kept in the case") && out.contains("View \"mine\" kept") && out.contains("1 row(s): marked benign"), "{out}");
}

/// `--why` and `--live-remove` read the timeline as `--rows` does: the header
/// is checked, and a row has the number the table gives it.
#[test]
fn a_row_is_named_by_the_number_the_table_of_rows_gives_it() {
    let d = TempDir::new("row_numbers");
    let (case, timeline) = case_of_one_host(&d);
    let all = rows(&timeline);
    let (_, table, _) = run(&["--case", &case, "--rows"]);
    assert!(all.len() >= 2);
    for n in 1..=all.len() {
        let line = table.lines().nth(n).unwrap();
        assert!(line.trim_start().starts_with(&format!("{n}  ")) && line.ends_with(&all[n - 1][12]), "row {n}: {line}");
        let (code, why, err) = run(&["--case", &case, "--why", &n.to_string()]);
        assert_eq!(code, 0, "row {n}: {err}");
        assert!(why.starts_with(&format!("Row {n} · ")), "row {n}: {why}");
        assert_eq!(why.lines().nth(1), Some(all[n - 1][12].as_str()), "row {n}: {why}");
    }
    // a file that is not a timeline of faramir is not read as one
    d.write("odd.csv", b"name,value\nx,1\ny,2\n");
    d.write("odd.faramir", br#"{"faramir_case":1,"name":"odd","timeline":"odd.csv"}"#);
    let odd = s(&d.join("odd.faramir"));
    for asked in [vec!["--why", "1"], vec!["--live-remove", "1"], vec!["--rows"]] {
        let mut args = vec!["--case", odd.as_str()];
        args.extend(asked.iter().copied());
        let (code, out, err) = run(&args);
        assert_eq!(code, 1, "{asked:?}: {out} {err}");
        assert!(err.contains("ERR_CASE_UNREADABLE") && err.contains("not a faramir timeline"), "{asked:?}: {err}");
    }
    // a row with fewer fields than the header is still the row of its number
    d.write("short.csv", format!("{HEADER}\n2026-01-01 00:00:00,another-host,windows:persistence:registry_run_key,0,,System,,first.exe,,System,,0,first.exe,SOFTWARE,,,,,\n2026-01-02 00:00:00,another-host,windows:persistence:registry_run_key,0,,System,,second.exe,,System,,0,second.exe,SOFTWARE\n").as_bytes());
    d.write("short.faramir", br#"{"faramir_case":1,"name":"short","timeline":"short.csv"}"#);
    let short = s(&d.join("short.faramir"));
    let (code, why, err) = run(&["--case", &short, "--why", "2"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(why.lines().nth(1), Some("second.exe"), "{why}");
    let (code, _, err) = run(&["--case", &short, "--live-remove", "2"]);
    assert_eq!(code, 1);
    assert!(err.contains("ERR_LIVE_REMOVE_REFUSED") && err.contains("row 2 is of another-host"), "{err}");
}

/// 2 when the command line asks for what cannot be done as it is said, 1 when
/// what was asked for failed: the same in a run, in a case and in `--rules`.
#[test]
fn a_run_ends_with_two_on_what_cannot_be_asked_and_one_on_what_failed() {
    let d = TempDir::new("exit_codes");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let (dir, out, case) = (s(&a), s(&d.join("out.csv")), s(&d.join("lab")));
    // a rule setting that is none: the same everywhere
    for args in [vec!["--rules", "--rule", "H0000=off"], vec!["-d", dir.as_str(), "-o", out.as_str(), "--rule", "H0000=off"], vec!["--case", case.as_str(), "-d", dir.as_str(), "--rule", "H0000=off"]] {
        let (code, _, err) = run(&args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains("ERR_HUNT_RULE_INVALID") && err.contains("7015"), "{args:?}: {err}");
    }
    assert!(!d.join("out.csv").exists() && !d.join("lab.faramir").exists());
    // a date, an alpha, no evidence, an option of a case without one, a technique nobody knows
    for (args, code_said) in [
        (vec!["-d", dir.as_str(), "-o", out.as_str(), "--baseline", "yesterday"], "ERR_HUNT_BASELINE_INVALID"),
        (vec!["-d", dir.as_str(), "-o", out.as_str(), "--alpha", "1"], "ERR_HUNT_ALPHA_INVALID"),
        (vec!["--case", case.as_str(), "-d", dir.as_str(), "--alpha", "0"], "ERR_HUNT_ALPHA_INVALID"),
        (vec!["-o", out.as_str()], "ERR_CLI_NO_TARGET"),
        (vec!["--case", case.as_str()], "ERR_CLI_NO_TARGET"),
        (vec!["-d", dir.as_str(), "--reanalyse"], "ERR_CASE_FLAG_NEEDS_CASE"),
        (vec!["--explain", "flux capacitor"], "ERR_CLI_EXPLAIN_UNKNOWN"),
    ] {
        let (code, _, err) = run(&args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains(code_said), "{args:?}: {err}");
    }
    assert!(!d.join("out.csv").exists() && !d.join("lab.faramir").exists());
    // what clap itself refuses
    assert_eq!(run(&["--no-such-option"]).0, 2);

    // a case that cannot be read is a failure, and --rules says it too
    d.write("broken.faramir", b"not a case");
    let broken = s(&d.join("broken.faramir"));
    for args in [vec!["--rules", "--case", broken.as_str()], vec!["--case", broken.as_str(), "--rows"], vec!["--case", broken.as_str(), "--why", "1"], vec!["--case", broken.as_str(), "-d", dir.as_str()]] {
        let (code, out, err) = run(&args);
        assert_eq!(code, 1, "{args:?}: {out} {err}");
        assert!(err.contains("ERR_CASE_UNREADABLE"), "{args:?}: {err}");
        assert!(!out.contains("TITLE"), "{args:?}: the rules were listed as if the case kept none");
    }
    // --rules with a case that is not there yet: the catalogue as it comes
    let (code, list, _) = run(&["--rules", "--case", &s(&d.join("not-yet"))]);
    assert_eq!(code, 0);
    assert!(list.contains("TITLE"), "{list}");
}

/// `none` forgets a baseline date and the known-good files of a case; in a
/// run without a case it is the same as not giving them.
#[test]
fn none_is_no_baseline_and_no_known_good_in_a_run_without_a_case() {
    let d = TempDir::new("none_values");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    let (plain, with_none) = (d.join("plain.csv"), d.join("none.csv"));
    assert_eq!(run(&["-d", &s(&a), "-o", &s(&plain), "--silent"]).0, 0);
    let (code, _, err) = run(&["-d", &s(&a), "-o", &s(&with_none), "--baseline", "none", "--known-good", "NONE"]);
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("ERR_HUNT_KNOWN_GOOD_OPEN") && !err.contains("ERR_HUNT_BASELINE_INVALID"), "{err}");
    assert_eq!(std::fs::read(&plain).unwrap(), std::fs::read(&with_none).unwrap());
}

/// A file that does not say it is a case is not one, whatever its name: `{}`
/// read as a case had every default and was written over.
#[test]
fn a_file_that_does_not_say_it_is_a_case_is_refused() {
    let d = TempDir::new("not_a_case");
    let a = host(&d, "WS01", r"C:\Users\Public\agent.exe");
    for content in [&b"{}"[..], &br#"{"name":"lab","timeline":"lab.csv","evidence":[]}"#[..], &br#"{"tool":"another","settings":{}}"#[..]] {
        d.write("x.faramir", content);
        let x = s(&d.join("x.faramir"));
        for asked in [vec!["--rows"], vec!["--notes"], vec!["--set-notes", "mine"], vec!["--why", "1"], vec!["--live-remove", "1"], vec!["-d", a.to_str().unwrap()], vec!["--rules"]] {
            let mut args = vec!["--case", x.as_str()];
            args.extend(asked.iter().copied());
            let (code, out, err) = run(&args);
            assert_eq!(code, 1, "{asked:?}: {out} {err}");
            assert!(err.contains("ERR_CASE_UNREADABLE") && err.contains("not a faramir case"), "{asked:?}: {err}");
            assert_eq!(std::fs::read(d.join("x.faramir")).unwrap(), content, "{asked:?}: the file was written over");
        }
    }
    assert!(!d.join("x.csv").exists());
}

/// An export no row goes into says so, and is a timeline with no rows.
#[test]
fn an_export_of_no_row_says_that_no_row_matches() {
    let d = TempDir::new("export_none");
    let (case, timeline) = case_of_one_host(&d);
    let to = d.join("none.csv");
    let (code, out, err) = run(&["--case", &case, "--filter", "contains=command:no-such-thing-anywhere", "--export", &s(&to)]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("No row matches what is asked") && out.contains("none.csv") && out.contains(&format!("0 of {} row(s)", rows(&timeline).len())), "{out}");
    assert_eq!(std::fs::read_to_string(&to).unwrap().trim_end(), HEADER);
    // with rows, it says how many as it did
    let (_, out, _) = run(&["--case", &case, "--export", &s(&to)]);
    assert!(out.starts_with(&format!("{0} of {0} row(s) written to", rows(&timeline).len())), "{out}");
}

/// `--help` says what each of these is: the action, the default of `-o` and
/// that it writes over, `none`, the range of `--alpha`, the value of
/// `--csv-output`.
#[test]
fn the_help_says_the_action_the_defaults_and_the_values() {
    let (code, help, _) = run(&["--help"]);
    assert_eq!(code, 0);
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for said in [
        "[ACTION] What is looked for. `all` (the default)",
        "get-linux-persistence",
        "Default: `faramir.output.csv` in the current folder",
        "A file already there is REPLACED",
        "no `.bak` is written",
        "--timeline <CSV>",
        "--state Where faramir keeps what it remembers",
        "--state-part <PART>",
        "--state-to <FILE>",
        "`host.faramir.csv` and `host.csv` are both kept in `host.faramir`",
        "--csv-output <FILE>",
        "--source-evidence <DIR>",
        "`--baseline none`: no baseline date",
        "`--known-good none`: no such file",
        "A number above 0 and below 1",
    ] {
        assert!(help.contains(said), "--help does not say: {said}");
    }
}

/// Every option of the command line has its row in docs/usage.md (the ones of
/// the window, `--ui-…`, are in docs/window.md).
#[test]
fn every_option_is_in_the_usage_document() {
    let (_, help, _) = run(&["--help"]);
    let usage = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs").join("usage.md")).unwrap();
    // the name as a whole: `--carve` is not found in `--carve-unallocated`
    let named = |name: &str| usage.match_indices(name).any(|(at, _)| !usage[at + name.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-'));
    let (mut seen, mut missing) = (0, Vec::new());
    for whole in help.lines() {
        let line = whole.trim_start();
        // an option starts its line, little indented (`  -d, --directory <DIR>`, `      --carve`); what explains it is further in
        if whole.len() - line.len() > 6 || !line.starts_with('-') {
            continue;
        }
        let Some(at) = line.find("--").filter(|&at| at <= 4) else { continue };
        let name: String = line[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        if name.len() <= 2 || name.starts_with("--ui-") || ["--help", "--version"].contains(&name.as_str()) {
            continue;
        }
        seen += 1;
        if !named(&name) {
            missing.push(name);
        }
    }
    assert!(seen > 40, "the options of --help were not found ({seen})");
    assert!(missing.is_empty(), "docs/usage.md has no row for: {missing:?}");
    for said in ["## Exit codes", "`[ACTION]`"] {
        assert!(usage.contains(said), "docs/usage.md does not say {said}");
    }
}
