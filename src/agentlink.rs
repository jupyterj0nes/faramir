//! Both ways between faramir and agentc00pr, the case workbench of the
//! family, without the drawing: what ties a timeline to a case of
//! agentc00pr, how a row is named to it, and the runs of agentc00pr that
//! put a timeline into a case and open its window. The window
//! (`ui::agent`) and the command line (`--to-agentc00pr`) both go through it.

use std::path::{Path, PathBuf};

use crate::rows::{self as data, col, Row};

/// The key of the case file the case of agentc00pr is kept under.
pub(crate) const LINK_KEY: &str = "agentc00pr";
/// What agentc00pr says of itself to the window it opens: where it is, and
/// the case it opened the window from.
pub(crate) const ENV_EXE: &str = "AGENTC00PR_EXE";
pub(crate) const ENV_CASE: &str = "AGENTC00PR_CASE";

/// The most rows the window offers to show in agentc00pr at once.
pub(crate) const MOST_ROWS: usize = 2000;

pub(crate) const BACKSLASH: char = 92 as char;

/// The case of agentc00pr a timeline is tied to, and how that is known.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Link {
    /// agentc00pr opened this window, on this case
    OpenedFrom(String),
    /// the case of faramir says its timeline was taken to this case, and the case is there
    TakenTo(String),
    /// it says so, and the case is not there any more
    Gone(String),
}

pub(crate) fn is_case_folder(folder: &str) -> bool {
    Path::new(folder).join("case.json").is_file()
}

/// What ties a timeline to a case of agentc00pr: the case agentc00pr said it
/// opened this window from, else the one the case of faramir names (`said`:
/// its `agentc00pr` key).
pub(crate) fn link_of(said: Option<&serde_json::Value>, opened_from: Option<String>) -> Option<Link> {
    if let Some(c) = opened_from.filter(|c| is_case_folder(c)) {
        return Some(Link::OpenedFrom(c));
    }
    let folder = said?.get("case")?.as_str()?.to_string();
    Some(if is_case_folder(&folder) { Link::TakenTo(folder) } else { Link::Gone(folder) })
}

pub(crate) fn norm(path: &str) -> String {
    crate::case::absolute(path).replace(BACKSLASH, "/").trim_end_matches('/').to_lowercase()
}

pub(crate) fn same_folder(a: &str, b: &str) -> bool {
    norm(a) == norm(b)
}

/// Whether the case of agentc00pr in this folder has this timeline: it lies
/// under the folder of the case (what agentc00pr's own runs of faramir
/// wrote), or the case names it among its evidence (as it was added, or as
/// the copy a hunt made of it). None when the case cannot be read that way:
/// then nothing is concluded.
pub(crate) fn in_case(folder: &str, timeline: &str) -> Option<bool> {
    let want = norm(timeline);
    if want.starts_with(&format!("{}/", norm(folder))) {
        return Some(true);
    }
    let text = std::fs::read_to_string(Path::new(folder).join("case.json")).ok()?;
    let case: serde_json::Value = serde_json::from_str(&text).ok()?;
    let evidence = case.get("evidence")?.as_array()?;
    let mut any_path = false;
    for e in evidence {
        for key in ["original_path", "hunted_copy"] {
            if let Some(p) = e.get(key).and_then(|p| p.as_str()).filter(|p| !p.is_empty()) {
                any_path = true;
                if norm(p) == want {
                    return Some(true);
                }
            }
        }
    }
    // a case with evidence and no path under those names is written another way
    if !evidence.is_empty() && !any_path {
        return None;
    }
    Some(false)
}

/// A host by its short name: `srv01.corp.test` is `SRV01`. An address stays whole.
pub(crate) fn short_host(s: &str) -> &str {
    if s.parse::<std::net::IpAddr>().is_ok() {
        s
    } else {
        s.split('.').next().unwrap_or(s)
    }
}

pub(crate) fn host_is(cell: &str, asked: &str) -> bool {
    let cell = cell.trim();
    !cell.is_empty() && (cell.eq_ignore_ascii_case(asked) || short_host(cell).eq_ignore_ascii_case(short_host(asked)))
}

/// A row named from outside (`--ui-event`), in the words agentc00pr and
/// masstin name rows to each other: `TIME,USER,ORIGIN,HOST`, and for a row of
/// persistence two more, `,ARTIFACT,COMMAND` (the command is everything after
/// the fifth comma, commas and all). An empty field is not asked about. The
/// origin says nothing of a persistence entry and is not looked at.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Named {
    /// seconds since 1970; None: any time
    pub time: Option<i64>,
    pub user: String,
    pub host: String,
    pub artifact: String,
    pub command: String,
}

impl Named {
    pub fn parse(text: &str) -> Result<Named, String> {
        let p: Vec<&str> = text.splitn(6, ',').map(str::trim).collect();
        if p.len() < 4 {
            return Err(format!("--ui-event '{text}': at least four fields, TIME,USER,ORIGIN,HOST[,ARTIFACT[,COMMAND]] (an empty one is not asked about)"));
        }
        let time = if p[0].is_empty() {
            None
        } else {
            let t = data::parse_instant(p[0]).ok_or_else(|| format!("--ui-event '{text}': '{}' is not a time (YYYY-MM-DD HH:MM:SS, UTC)", p[0]))?;
            // the epoch is how a row without a date is written: not asked about
            (t > 0).then_some(t)
        };
        let field = |i: usize| p.get(i).map(|s| s.to_string()).unwrap_or_default();
        let n = Named { time, user: field(1), host: field(3), artifact: field(4), command: field(5) };
        if n.time.is_none() && n.user.is_empty() && n.host.is_empty() && n.artifact.is_empty() && n.command.is_empty() {
            return Err(format!("--ui-event '{text}': every field is empty"));
        }
        Ok(n)
    }

    /// Whether this row answers: every field asked about says the same.
    pub fn answers(&self, r: &Row) -> bool {
        if self.time.is_some() && r.time != self.time {
            return false;
        }
        (self.user.is_empty() || r.cols[col::TARGET_USER].trim().eq_ignore_ascii_case(&self.user))
            && (self.host.is_empty() || host_is(&r.cols[col::HOST], &self.host))
            && (self.artifact.is_empty() || r.cols[col::ARTIFACT].trim().eq_ignore_ascii_case(&self.artifact))
            && (self.command.is_empty() || r.cols[col::COMMAND].trim() == self.command)
    }
}

/// The rows named on the command line: each `--ui-event`, and each line of
/// `--ui-events-file` (empty lines and lines starting with `#` are skipped).
pub fn named_rows(events: &[String], file: Option<&Path>) -> Result<Vec<Named>, String> {
    let mut lines: Vec<String> = events.to_vec();
    if let Some(f) = file {
        let text = std::fs::read_to_string(f).map_err(|e| format!("--ui-events-file {}: {e}", f.display()))?;
        lines.extend(text.lines().map(|l| l.trim_end_matches(BACKSLASH_R)).filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).map(str::to_string));
    }
    lines.iter().map(|l| Named::parse(l)).collect()
}

pub(crate) const BACKSLASH_R: char = 13 as char;

/// What names a row of this timeline to agentc00pr's `--event`:
/// `TIME,USER,,HOST,ARTIFACT,COMMAND`, from the row as the file has it (so
/// agentc00pr, which reads the same file, finds it). The time only when the
/// row has a date; a field with a comma in it (other than the command, which
/// is the last) or a command of several lines is left empty, not asked about.
/// None for a row with no host.
pub(crate) fn event_of_row(r: &Row) -> Option<String> {
    let clean = |i: usize| -> String {
        let t = r.cols[i].trim();
        if t == "-" || t.contains(',') { String::new() } else { t.to_string() }
    };
    let host = clean(col::HOST);
    if host.is_empty() {
        return None;
    }
    let time = if r.time.is_some() { clean(col::TIME) } else { String::new() };
    let command = r.cols[col::COMMAND].trim();
    let command = if command.contains('\n') || command.contains(BACKSLASH_R) { "" } else { command };
    Some(format!("{time},{},,{host},{},{command}", clean(col::TARGET_USER), clean(col::ARTIFACT)))
}

/// The arguments that open agentc00pr's window on a case, on these rows when
/// some are named: a file of them, one a line.
pub(crate) fn window_arguments(folder: &str, events: &[String]) -> Result<Vec<String>, String> {
    let mut a: Vec<String> = ["--case", folder, "--panel", "investigate", "--load-all"].iter().map(|s| s.to_string()).collect();
    if !events.is_empty() {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        forget_old_event_files(&std::env::temp_dir(), std::time::Duration::from_secs(24 * 3600));
        let path = std::env::temp_dir().join(format!("faramir-events-{}-{}.txt", std::process::id(), stamp));
        std::fs::write(&path, events.join("\n")).map_err(|e| format!("cannot write the rows for agentc00pr ({}): {e}", path.display()))?;
        a.push("--events-file".into());
        a.push(path.to_string_lossy().to_string());
    }
    Ok(a)
}

/// The arguments that put these timelines into the case.
pub(crate) fn add_arguments(folder: &str, new_name: Option<&str>, timelines: &[String]) -> Vec<String> {
    let mut a = vec!["--case".to_string(), folder.to_string()];
    if let Some(n) = new_name {
        a.push("--new-case".into());
        a.push(n.to_string());
    }
    for t in timelines {
        a.push("--add".into());
        a.push(t.clone());
    }
    a.push("--scan".into());
    a
}

/// The agentc00pr that opened this window (it says so: `AGENTC00PR_EXE`),
/// else the one next to faramir, else on the PATH.
pub(crate) fn find_agentc00pr() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_EXE).map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    let name = if cfg!(windows) { "agentc00pr.exe" } else { "agentc00pr" };
    if let Some(p) = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(name))).filter(|p| p.is_file()) {
        return Some(p);
    }
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths).map(|d| d.join(name)).find(|p| p.is_file())
}

/// One line of `agentc00pr --cases`: `name   folder  ·  2 evidence, …`.
pub(crate) fn parse_case_line(line: &str) -> Option<(String, String)> {
    let head = line.split("  ·  ").next()?.trim_end();
    // the folder starts where a path does: a drive, a share or a root
    let b = head.as_bytes();
    let at = (0..b.len()).find(|&i| {
        let start_of_token = i == 0 || b[i - 1] == b' ';
        start_of_token && ((i + 2 < b.len() && b[i].is_ascii_alphabetic() && b[i + 1] == b':' && (b[i + 2] == b'\\' || b[i + 2] == b'/')) || b[i..].starts_with(b"\\\\") || (b[i] == b'/' && i > 0))
    })?;
    let (name, folder) = (head[..at].trim(), head[at..].trim());
    if name.is_empty() || name == "?" || folder.is_empty() {
        return None;
    }
    Some((name.to_string(), folder.to_string()))
}

/// A program run for what it says, with no console of its own flashing by.
pub(crate) fn quiet(cmd: &mut std::process::Command) {
    cmd.stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
}

pub(crate) fn known_cases(exe: &Path) -> Vec<(String, String)> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--cases");
    quiet(&mut cmd);
    match cmd.output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).lines().filter_map(parse_case_line).collect(),
        Err(_) => Vec::new(),
    }
}

/// Starts agentc00pr's window. An agentc00pr that ends at once (a case it
/// cannot open, an option it does not have: one from before these) is said
/// with what it said, not taken for a window that opened.
pub(crate) fn start_window(exe: &Path, args: &[String]) -> Result<(), String> {
    let mut win = std::process::Command::new(exe);
    win.args(args);
    win.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null());
    // what it says as it fails goes to a file: a pipe would close under the window when
    // faramir ends (the command line ends at once), and a window must outlive who started it
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let said_in = std::env::temp_dir().join(format!("faramir-agentc00pr-{}-{}.txt", std::process::id(), stamp));
    match std::fs::File::create(&said_in) {
        Ok(f) => win.stderr(f),
        Err(_) => win.stderr(std::process::Stdio::null()),
    };
    let mut child = match win.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&said_in);
            return Err(format!("agentc00pr's window did not start: {e}"));
        }
    };
    std::thread::sleep(std::time::Duration::from_millis(350));
    match child.try_wait() {
        Ok(Some(status)) => {
            let said = std::fs::read(&said_in).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let _ = std::fs::remove_file(&said_in);
            if status.success() {
                return Ok(());
            }
            let why = said.lines().find(|l| !l.trim().is_empty()).unwrap_or("it ended without saying why").trim().to_string();
            Err(format!("agentc00pr's window did not open ({}): {why}", exe.display()))
        }
        // the window is open and holds the file: it is deleted with the old ones, another day
        _ => Ok(()),
    }
}

/// The files written for agentc00pr's window in the temporary folder (the
/// rows it opens on, `faramir-events-…txt`; what it said as it started,
/// `faramir-agentc00pr-…txt`) that are older than this are deleted:
/// agentc00pr reads its rows as it starts, and nobody else does.
pub(crate) fn forget_old_event_files(dir: &Path, older_than: std::time::Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    let mut gone = 0;
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !((name.starts_with("faramir-events-") || name.starts_with("faramir-agentc00pr-")) && name.ends_with(".txt")) {
            continue;
        }
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age >= older_than);
        if old && e.file_type().is_ok_and(|t| t.is_file()) && std::fs::remove_file(e.path()).is_ok() {
            gone += 1;
        }
    }
    gone
}

pub(crate) fn default_parent() -> String {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(|h| PathBuf::from(h).join("cases").to_string_lossy().to_string()).unwrap_or_default()
}

pub(crate) fn file_name(path: &str) -> String {
    Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path.to_string())
}

/// What the work under way answered: the case the timelines are in now, and
/// what to say of it.
pub(crate) type Outcome = Result<(String, String), String>;

/// Puts the timelines into the case and opens agentc00pr's window on it.
pub(crate) fn take(exe: &Path, folder: &str, new_name: Option<&str>, files: &[String], events: &[String]) -> Outcome {
    let mut cmd = std::process::Command::new(exe);
    cmd.args(add_arguments(folder, new_name, files));
    quiet(&mut cmd);
    let o = cmd.output().map_err(|e| format!("agentc00pr did not start: {e}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let last = || text.lines().rev().find(|l| !l.trim().is_empty()).map(|l| l.trim().to_string());
    // a timeline already in the case is refused and the rest goes on: only a
    // case that could not be made or opened stops it
    if !o.status.success() && !is_case_folder(folder) {
        return Err(last().unwrap_or_else(|| "agentc00pr refused the case".to_string()));
    }
    // every timeline must be in the case now: one that is not is said, not opened on as if it were
    let left: Vec<String> = files.iter().filter(|f| in_case(folder, f) == Some(false)).map(|f| file_name(f)).collect();
    if !left.is_empty() {
        let why = if text.contains("being processed by the window") {
            "the case is open in a window of agentc00pr, which is the one that saves it: add the timeline there (drop it on Ingest), or close that window and try again".to_string()
        } else {
            last().unwrap_or_else(|| "agentc00pr did not say why".to_string())
        };
        return Err(format!("{} did not get into the case {folder}: {why}", left.join(", ")));
    }
    let args = window_arguments(folder, events)?;
    start_window(exe, &args).map_err(|e| format!("the case is ready in {folder}, but {e}"))?;
    Ok((folder.to_string(), if events.is_empty() { format!("agentc00pr opened on {folder}") } else { format!("agentc00pr opened on {folder}, on the {} row(s) picked", events.len()) }))
}

