//! What a run takes from the machine: where its temporary files go, the
//! reserve it leaves on that disk, and the memory it waits for.
mod common;
use common::*;
use std::io::Write;
use std::path::{Path, PathBuf};

use zip::write::FileOptions;
use zip::ZipWriter;

fn run_env(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_faramir"));
    cmd.args(args);
    // a run of the tests is not steered by what the analyst has set for their own
    for var in ["FARAMIR_TEMP", "FARAMIR_TEMP_RESERVE_MB", "FARAMIR_SPACE_WAIT_MIN", "FARAMIR_MEMORY_FLOOR_MB", "FARAMIR_MEMORY_WAIT_MIN"] {
        cmd.env_remove(var);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let o = cmd.output().expect("run faramir");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

/// A triage package of a Linux host: a zip with a cron entry in it.
fn package(d: &TempDir, host: &str) -> PathBuf {
    let path = d.join(&format!("{host}-triage.zip"));
    let mut w = ZipWriter::new(std::fs::File::create(&path).unwrap());
    let opts = FileOptions::default();
    for (name, body) in [
        ("etc/hostname", format!("{host}\n")),
        ("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n".to_string()),
        ("etc/cron.d/job", format!("* * * * * root /opt/{host}/run.sh\n")),
    ] {
        w.start_file(name, opts).unwrap();
        w.write_all(body.as_bytes()).unwrap();
    }
    w.finish().unwrap();
    path
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn data_rows(csv: &Path) -> usize {
    std::fs::read_to_string(csv).unwrap().lines().count().saturating_sub(1)
}

#[test]
fn the_temporary_files_go_where_they_are_told_and_nothing_is_left() {
    let d = TempDir::new("res_temp");
    let zip = package(&d, "web01");
    let temp = d.mkdir("my temp");
    let out = d.join("t.csv");
    let (code, stdout, err) = run_env(&["-f", &s(&zip), "-o", &s(&out), "--temp", &s(&temp)], &[]);
    assert_eq!(code, 0, "{stdout}{err}");
    assert!(stdout.contains("Temporary files in") && stdout.contains("asked for"), "{stdout}");
    assert!(data_rows(&out) >= 1);
    assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0, "the staging folder of the run is deleted when it ends");

    // the same through the variable; the flag wins over it
    let other = d.mkdir("other temp");
    let (code, stdout, _) = run_env(&["-f", &s(&zip), "-o", &s(&out), "--temp", &s(&temp)], &[("FARAMIR_TEMP", &s(&other))]);
    assert_eq!(code, 0);
    assert!(stdout.contains("my temp"), "{stdout}");
    let (code, stdout, _) = run_env(&["-f", &s(&zip), "-o", &s(&out)], &[("FARAMIR_TEMP", &s(&other))]);
    assert_eq!(code, 0);
    assert!(stdout.contains("other temp"), "{stdout}");
    // a folder that is not there yet is made
    let fresh = d.join("made").join("for this");
    assert_eq!(run_env(&["-f", &s(&zip), "-o", &s(&out), "--temp", &s(&fresh), "--silent"], &[]).0, 0);
    assert!(fresh.is_dir());
}

#[test]
fn a_disk_with_no_room_leaves_the_target_out_and_says_so() {
    let d = TempDir::new("res_full");
    let zip = package(&d, "web01");
    let folder = d.mkdir("live");
    d.write("live/etc/hostname", b"live01\n");
    d.write("live/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n");
    d.write("live/etc/cron.d/job", b"* * * * * root /opt/live/run.sh\n");
    let out = d.join("t.csv");
    // a reserve no disk can keep, and no patience: the package finds no room
    let full = [("FARAMIR_TEMP_RESERVE_MB", "999999999"), ("FARAMIR_SPACE_WAIT_MIN", "0")];
    let (code, stdout, err) = run_env(&["-f", &s(&zip), "-d", &s(&folder), "-o", &s(&out)], &full);
    assert_eq!(code, 0, "what could be read is written: {stdout}{err}");
    assert!(err.contains("no room on the temporary disk") && err.contains("--temp"), "{err}");
    assert!(err.contains("ERR_ING_STAGING_DIR") || err.contains("staging"), "{err}");
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.contains("/opt/live/run.sh") && !text.contains("web01"), "the folder needs no temporary copy, the package does: {text}");

    // in a case the piece is kept as failed, and read when there is room again
    let case = s(&d.join("lab"));
    let (code, _, _) = run_env(&["--case", &case, "-f", &s(&zip), "--silent"], &full);
    assert_eq!(code, 2);
    let c = faramir::case::Case::load(&d.join("lab.faramir")).unwrap();
    assert_eq!(c.evidence[0].status, faramir::case::Status::Failed);
    assert!(c.evidence[0].diagnostics.iter().any(|x| x.detail.contains("no room on the temporary disk")), "{:?}", c.evidence[0].diagnostics);
    let (code, _, _) = run_env(&["--case", &case, "--silent"], &[]);
    assert_eq!(code, 0);
    let c = faramir::case::Case::load(&d.join("lab.faramir")).unwrap();
    assert_eq!((c.evidence[0].status, c.evidence[0].hosts.clone()), (faramir::case::Status::Done, vec!["web01".to_string()]));
}

#[test]
fn a_machine_short_of_memory_reads_one_target_at_a_time_and_gives_the_same() {
    let d = TempDir::new("res_memory");
    let zips: Vec<PathBuf> = ["web01", "web02", "web03"].iter().map(|h| package(&d, h)).collect();
    let mut args: Vec<String> = Vec::new();
    for z in &zips {
        args.push("-f".into());
        args.push(s(z));
    }
    let plain = d.join("plain.csv");
    let short = d.join("short.csv");
    let with = |out: &Path| {
        let mut a: Vec<String> = args.clone();
        a.extend(["-o".to_string(), s(out), "--jobs".to_string(), "3".to_string()]);
        a
    };
    let a = with(&plain);
    let (code, _, _) = run_env(&a.iter().map(|x| x.as_str()).collect::<Vec<_>>(), &[]);
    assert_eq!(code, 0);
    // a floor no machine has: every target waits for the one running, none is lost
    let a = with(&short);
    let (code, _, err) = run_env(&a.iter().map(|x| x.as_str()).collect::<Vec<_>>(), &[("FARAMIR_MEMORY_FLOOR_MB", "99999999")]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("ERR_SYS_RESOURCE_WAIT") && err.contains("memory is short"), "{err}");
    assert_eq!(std::fs::read(&plain).unwrap(), std::fs::read(&short).unwrap());
    assert_eq!(data_rows(&short), 3);

    // the window is told through the progress of a case
    let (code, out, _) = run_env(&["--case", &s(&d.join("lab")), "-f", &s(&zips[0]), "-f", &s(&zips[1]), "--jobs", "2", "--progress-json"], &[("FARAMIR_MEMORY_FLOOR_MB", "99999999")]);
    assert_eq!(code, 0, "{out}");
    let waiting: Vec<serde_json::Value> = out.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).filter(|v| v["event"] == "waiting").collect();
    assert!(!waiting.is_empty(), "{out}");
    assert_eq!(waiting[0]["for"], "memory");
}
