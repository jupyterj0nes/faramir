//! Both ways between this window and agentc00pr, the case workbench of the
//! family.
//!
//! On to agentc00pr: the timeline open here goes into a case of agentc00pr, a
//! new one or one it already has, with the options agentc00pr's own command
//! line gives (`--new-case`, `--add`, `--scan`), and its window opens on that
//! case, on the rows picked here when some were. A case of faramir remembers
//! the case of agentc00pr it was taken to, under its `agentc00pr` key.
//!
//! Back from agentc00pr: it opens this window on the timelines of its case
//! (`--ui-timeline`) and names the rows it is looking at (`--ui-event`), in
//! the words it is named rows in itself.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;

use egui::{Color32, RichText, Stroke};

use super::data::{self, col, Row};
use super::theme::{self, tint};
use super::{Action, App};

/// The key of the case file the case of agentc00pr is kept under.
pub(crate) const LINK_KEY: &str = "agentc00pr";
/// What agentc00pr says of itself to the window it opens: where it is, and
/// the case it opened the window from.
pub(crate) const ENV_EXE: &str = "AGENTC00PR_EXE";
pub(crate) const ENV_CASE: &str = "AGENTC00PR_CASE";

/// The most rows the window offers to show in agentc00pr at once.
pub(crate) const MOST_ROWS: usize = 2000;

const BACKSLASH: char = 92 as char;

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

fn is_case_folder(folder: &str) -> bool {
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

fn norm(path: &str) -> String {
    crate::case::absolute(path).replace(BACKSLASH, "/").trim_end_matches('/').to_lowercase()
}

fn same_folder(a: &str, b: &str) -> bool {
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
fn short_host(s: &str) -> &str {
    if s.parse::<std::net::IpAddr>().is_ok() {
        s
    } else {
        s.split('.').next().unwrap_or(s)
    }
}

fn host_is(cell: &str, asked: &str) -> bool {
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

const BACKSLASH_R: char = 13 as char;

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
fn quiet(cmd: &mut std::process::Command) {
    cmd.stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
}

fn known_cases(exe: &Path) -> Vec<(String, String)> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--cases");
    quiet(&mut cmd);
    match cmd.output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).lines().filter_map(parse_case_line).collect(),
        Err(_) => Vec::new(),
    }
}

fn start_window(exe: &Path, args: &[String]) -> Result<(), String> {
    let mut win = std::process::Command::new(exe);
    win.args(args);
    win.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    win.spawn().map(|_| ()).map_err(|e| format!("agentc00pr's window did not start: {e}"))
}

fn default_parent() -> String {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(|h| PathBuf::from(h).join("cases").to_string_lossy().to_string()).unwrap_or_default()
}

fn file_name(path: &str) -> String {
    Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path.to_string())
}

/// What the work under way answered: the case the timelines are in now, and
/// what to say of it.
type Outcome = Result<(String, String), String>;

/// The dialog "On to agentc00pr".
pub(crate) struct Dialog {
    /// the rows agentc00pr's window opens on once the case is settled; empty: the whole timeline
    pub events: Vec<String>,
    pub link: Option<Link>,
    pub exe: Option<PathBuf>,
    /// the cases agentc00pr knows: (name, folder)
    pub cases: Vec<(String, String)>,
    pub new_case: bool,
    pub name: String,
    /// the folder the new case's folder is made in
    pub parent: String,
    pub pick: usize,
    pub msg: String,
    rx: Option<Receiver<Outcome>>,
}

/// Puts the timelines into the case and opens agentc00pr's window on it.
fn take(exe: &Path, folder: &str, new_name: Option<&str>, files: &[String], events: &[String]) -> Outcome {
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

impl App {
    /// The timelines open here: the one of the case, or the ones opened without a case.
    pub(crate) fn timelines(&self) -> Vec<String> {
        if !self.loose.is_empty() {
            return self.loose.iter().map(|p| crate::case::absolute(&p.to_string_lossy())).collect();
        }
        self.timeline_path().filter(|p| p.is_file()).map(|p| vec![crate::case::absolute(&p.to_string_lossy())]).unwrap_or_default()
    }

    fn agent_link(&self) -> Option<Link> {
        link_of(self.case.as_ref().and_then(|c| c.other.get(LINK_KEY)), std::env::var(ENV_CASE).ok())
    }

    /// The dialog: agentc00pr found or not, its cases, a name for a new one.
    pub(crate) fn open_agent(&mut self, events: Vec<String>) {
        let exe = find_agentc00pr();
        let mut cases = exe.as_deref().map(known_cases).unwrap_or_default();
        let files = self.timelines();
        let name = match &self.case_path {
            Some(p) => p.file_stem().map(|s| s.to_string_lossy().to_string()),
            None => files.first().and_then(|f| Path::new(f).file_stem().map(|s| s.to_string_lossy().to_string())),
        }
        .unwrap_or_else(|| "case".to_string());
        // already tied to a case: that case is the one offered
        let link = self.agent_link();
        let (mut new_case, mut pick) = (true, 0);
        if let Some(Link::OpenedFrom(folder)) | Some(Link::TakenTo(folder)) = &link {
            pick = match cases.iter().position(|(_, f)| same_folder(f, folder)) {
                Some(i) => i,
                None => {
                    cases.insert(0, (file_name(folder), folder.clone()));
                    0
                }
            };
            new_case = false;
        }
        self.agent = Some(Dialog { events, link, exe, cases, new_case, name, parent: default_parent(), pick, msg: String::new(), rx: None });
    }

    /// These rows in agentc00pr's viewer: its window on the case the timeline
    /// is in, showing only them. A timeline tied to a case that has it goes
    /// straight there; otherwise the dialog settles the case first (a new
    /// one, another one) and the window opens on the rows after it.
    pub(crate) fn rows_to_agent(&mut self, rows: &[u32]) {
        let mut events: Vec<String> = Vec::new();
        let mut unnamed = 0usize;
        for &r in rows {
            match self.timeline.rows.get(r as usize).and_then(event_of_row) {
                Some(e) => {
                    if !events.contains(&e) {
                        events.push(e);
                    }
                }
                None => unnamed += 1,
            }
        }
        if events.is_empty() {
            self.say("no row with a host to show in agentc00pr", theme::AMBER);
            return;
        }
        let files = self.timelines();
        let folder = match self.agent_link() {
            Some(Link::OpenedFrom(f)) | Some(Link::TakenTo(f)) if !files.is_empty() && files.iter().all(|t| in_case(&f, t) != Some(false)) => Some(f),
            _ => None,
        };
        match (find_agentc00pr(), folder) {
            (Some(exe), Some(folder)) => match window_arguments(&folder, &events).and_then(|args| start_window(&exe, &args)) {
                Ok(()) => {
                    let left = if unnamed > 0 { format!(" ({unnamed} without a host left out)") } else { String::new() };
                    self.say(format!("agentc00pr opened on {folder}, on {} row(s){left}", events.len()), theme::ACCENT)
                }
                Err(e) => self.say(e, theme::EMBER),
            },
            // not tied to a case that has the timeline (or no agentc00pr): the dialog first, the rows after it
            _ => self.open_agent(events),
        }
    }

    /// Put the open timelines into the case and open agentc00pr on it.
    pub(crate) fn agent_go(&mut self) {
        let files = self.timelines();
        let busy = self.busy();
        let Some(d) = self.agent.as_mut() else { return };
        let Some(exe) = d.exe.clone() else { return };
        if files.is_empty() {
            d.msg = "No timeline is open: there is nothing to take to agentc00pr".into();
            return;
        }
        if busy {
            d.msg = "A run is writing the timeline: take it to agentc00pr when it ends".into();
            return;
        }
        let (folder, new_name) = if d.new_case {
            let name = d.name.trim().to_string();
            if name.is_empty() || d.parent.trim().is_empty() {
                d.msg = "A new case needs a name and a folder to be made in".into();
                return;
            }
            (PathBuf::from(d.parent.trim()).join(&name).to_string_lossy().to_string(), Some(name))
        } else {
            match d.cases.get(d.pick) {
                Some((_, folder)) => (folder.clone(), None),
                None => {
                    d.msg = "agentc00pr has no case yet: make a new one".into();
                    return;
                }
            }
        };
        let events = d.events.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        d.rx = Some(rx);
        d.msg = format!("Putting {} timeline(s) into {folder}…", files.len());
        std::thread::spawn(move || {
            let _ = tx.send(take(&exe, &folder, new_name.as_deref(), &files, &events));
        });
    }

    /// The dialog, and the answer of the work under way.
    pub(crate) fn agent_window(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let answer = self.agent.as_ref().and_then(|d| d.rx.as_ref()).and_then(|rx| match rx.try_recv() {
            Ok(a) => Some(a),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err("the work ended without an answer".to_string())),
        });
        match answer {
            Some(Ok((folder, said))) => {
                self.agent = None;
                // the case of faramir says from now on which case its timeline is in
                if self.case.is_some() {
                    self.write_key(LINK_KEY, serde_json::json!({ "case": folder }));
                }
                self.say(said, theme::ACCENT);
                return;
            }
            Some(Err(e)) => {
                if let Some(d) = self.agent.as_mut() {
                    d.msg = e;
                    d.rx = None;
                }
            }
            None => {}
        }
        let files = self.timelines();
        let (time, effects) = (self.time, self.effects);
        let Some(d) = self.agent.as_mut() else { return };
        let busy = d.rx.is_some();
        if busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
        let (mut go, mut close) = (false, false);
        let frame = egui::Frame::new().fill(theme::CARD).corner_radius(16).inner_margin(egui::Margin::symmetric(26, 22)).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.45)));
        egui::Modal::new(egui::Id::unique("on_to_agentc00pr")).backdrop_color(Color32::from_black_alpha(150)).frame(frame).show(ctx, |ui| {
            ui.set_width(640.0);
            let head = |ui: &mut egui::Ui, s: &str| {
                ui.add_space(10.0);
                ui.label(RichText::new(s).font(theme::font(10.5)).color(theme::FAINT));
            };
            ui.label(RichText::new("On to agentc00pr").font(theme::font(20.0)).color(theme::TEXT).strong());
            ui.label(RichText::new("agentc00pr is the case workbench of the family: the same evidence through caarea, faramir, allymacb and masstin, one timeline of them all, the hunts side by side.").font(theme::font(12.0)).color(theme::DIM));
            if d.exe.is_none() {
                ui.add_space(10.0);
                ui.label(RichText::new("agentc00pr was not found next to faramir nor on the PATH.").font(theme::font(13.5)).color(theme::AMBER));
                ui.label(RichText::new("With it in place, this takes the timeline open here into a case of it and opens its window there, on the rows picked here when some are.").font(theme::font(12.0)).color(theme::DIM));
                ui.add_space(12.0);
                if super::views::ghost(ui, "Close").clicked() {
                    close = true;
                }
                return;
            }
            head(ui, "WHAT GOES");
            for f in files.iter().take(4) {
                ui.label(RichText::new(file_name(f)).font(theme::mono(12.0)).color(theme::TEXT)).on_hover_text(f);
            }
            if files.len() > 4 {
                ui.label(RichText::new(format!("and {} more", files.len() - 4)).font(theme::font(12.0)).color(theme::DIM));
            }
            if files.is_empty() {
                ui.label(RichText::new("No timeline is open.").font(theme::font(12.0)).color(theme::DIM));
            }
            if !d.events.is_empty() {
                ui.label(RichText::new(format!("Once the timeline is in a case, agentc00pr opens on the {} row(s) picked here, and only them.", d.events.len())).font(theme::font(12.0)).color(theme::ACCENT));
            }
            match &d.link {
                Some(Link::OpenedFrom(folder)) => {
                    ui.label(RichText::new(format!("agentc00pr opened this window from its case {folder}: that is the one offered.")).font(theme::font(12.0)).color(theme::ACCENT));
                }
                Some(Link::TakenTo(folder)) => {
                    ui.label(RichText::new(format!("This timeline is already in the case {folder}: that is the one offered.")).font(theme::font(12.0)).color(theme::ACCENT));
                }
                Some(Link::Gone(folder)) => {
                    ui.label(RichText::new(format!("This timeline was taken to the case {folder}, which is not there any more (moved, renamed or deleted). Pick the case where it is now, or make a new one.")).font(theme::font(12.0)).color(theme::AMBER));
                }
                None => {}
            }
            head(ui, "INTO WHICH CASE");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut d.new_case, true, "A new case");
                ui.add_enabled_ui(!d.cases.is_empty(), |ui| ui.selectable_value(&mut d.new_case, false, format!("One it has ({})", d.cases.len()))).inner.on_disabled_hover_text("agentc00pr has no case yet");
            });
            ui.add_space(4.0);
            if d.new_case {
                egui::Grid::new("agent_new").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                    ui.label(RichText::new("name").color(theme::DIM));
                    ui.add(egui::TextEdit::singleline(&mut d.name).desired_width(300.0));
                    ui.end_row();
                    ui.label(RichText::new("made in").color(theme::DIM));
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut d.parent).desired_width(400.0).hint_text("the folder that holds your cases"));
                        if super::views::ghost(ui, "Browse…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_title("The folder the case is made in").pick_folder() {
                                d.parent = p.to_string_lossy().to_string();
                            }
                        }
                    });
                    ui.end_row();
                });
                if !d.name.trim().is_empty() && !d.parent.trim().is_empty() {
                    ui.label(RichText::new(format!("the case's folder: {}", PathBuf::from(d.parent.trim()).join(d.name.trim()).display())).font(theme::font(11.5)).color(theme::FAINT));
                }
            } else {
                egui::ComboBox::from_id_salt("agent_case").width(560.0).selected_text(d.cases.get(d.pick).map(|(n, f)| format!("{n}   {f}")).unwrap_or_default()).show_ui(ui, |ui| {
                    for (i, (n, f)) in d.cases.iter().enumerate() {
                        ui.selectable_value(&mut d.pick, i, format!("{n}   {f}"));
                    }
                });
                ui.label(RichText::new("A timeline that is already in that case stays as it is there.").font(theme::font(11.5)).color(theme::FAINT));
            }
            head(ui, "THE SAME FROM THE COMMAND LINE");
            ui.label(RichText::new("agentc00pr --case <folder> [--new-case <name>] --add <timeline> --scan\nagentc00pr --case <folder> --panel investigate --load-all [--events-file <rows>]").font(theme::mono(11.0)).color(theme::DIM));
            ui.add_space(10.0);
            if !d.msg.is_empty() {
                ui.label(RichText::new(&d.msg).font(theme::font(12.0)).color(if busy { theme::DIM } else { theme::AMBER }));
                ui.add_space(4.0);
            }
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!busy && !files.is_empty(), |ui| {
                    if super::views::primary(ui, "Open in agentc00pr", time, effects && !busy) {
                        go = true;
                    }
                });
                if ui.add_enabled_ui(!busy, |ui| super::views::ghost(ui, "Cancel").clicked()).inner {
                    close = true;
                }
            });
        });
        if go {
            actions.push(Action::AgentGo);
        }
        if close || (!busy && ctx.input(|i| i.key_pressed(egui::Key::Escape))) {
            self.agent = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(time: &str, host: &str, artifact: &str, user: &str, command: &str) -> Row {
        let mut r = Row::from_fields(time, host, artifact, command, "candidate", "40");
        r.cols[col::TARGET_USER] = user.to_string();
        r
    }

    #[test]
    fn a_line_of_the_case_list_gives_its_name_and_folder() {
        assert_eq!(parse_case_line("ing                          D:\\demo\\ag-test\\case-ing  ·  2 evidence, 1 done, 0 failed, 0 notables, 0 IOCs  ·  updated 2026-11-16T23:49:57Z"), Some(("ing".to_string(), "D:\\demo\\ag-test\\case-ing".to_string())));
        assert_eq!(parse_case_line("a case with a very long name that goes past the column D:/cases/long  ·  0 evidence"), Some(("a case with a very long name that goes past the column".to_string(), "D:/cases/long".to_string())));
        assert_eq!(parse_case_line("lab                          /home/me/cases/lab  ·  1 evidence"), Some(("lab".to_string(), "/home/me/cases/lab".to_string())));
        assert_eq!(parse_case_line("share                        \\\\nas\\cases\\x  ·  1 evidence"), Some(("share".to_string(), "\\\\nas\\cases\\x".to_string())));
        assert_eq!(parse_case_line("?                            D:\\gone  ·  unreadable: no case.json"), None);
        assert_eq!(parse_case_line(""), None);
    }

    /// A row is named to agentc00pr by what the file says of it.
    #[test]
    fn a_row_is_named_to_agentc00pr_as_the_file_has_it() {
        let r = row("2026-11-03 11:12:56.000", "SRV01.corp.test", "windows:persistence:registry_run_key", "alice", "C:\\Users\\Public\\a.exe -x 1,2");
        assert_eq!(event_of_row(&r).as_deref(), Some("2026-11-03 11:12:56.000,alice,,SRV01.corp.test,windows:persistence:registry_run_key,C:\\Users\\Public\\a.exe -x 1,2"));
        // no date: the time is not asked about
        let undated = row("", "SRV01", "linux:cron:system_job", "root", "* * * * * /tmp/x");
        assert_eq!(event_of_row(&undated).as_deref(), Some(",root,,SRV01,linux:cron:system_job,* * * * * /tmp/x"));
        let epoch = row("1970-01-01 00:00:00.000", "SRV01", "linux:cron:system_job", "root", "x");
        assert_eq!(event_of_row(&epoch).as_deref(), Some(",root,,SRV01,linux:cron:system_job,x"));
        // a command of several lines cannot be a line of the file: left out
        let lines = row("", "SRV01", "linux:shell:profile", "-", "a\nb");
        assert_eq!(event_of_row(&lines).as_deref(), Some(",,,SRV01,linux:shell:profile,"));
        assert_eq!(event_of_row(&row("2026-11-03 11:12:56", "", "a:b", "u", "c")), None);
    }

    /// A row named from outside is found, and only it.
    #[test]
    fn a_named_row_is_found() {
        let r = row("2026-11-03 11:12:56.000", "SRV01.corp.test", "windows:persistence:registry_run_key", "alice", "C:\\Users\\Public\\a.exe -x 1,2");
        // what this window writes for agentc00pr names the row back
        assert!(Named::parse(&event_of_row(&r).unwrap()).unwrap().answers(&r));
        // as agentc00pr writes a time, to the microsecond; the host short or whole, any case
        let n = Named::parse("2026-11-03 11:12:56.000000,Alice,,srv01,windows:persistence:registry_run_key,C:\\Users\\Public\\a.exe -x 1,2").unwrap();
        assert_eq!(n.command, "C:\\Users\\Public\\a.exe -x 1,2");
        assert!(n.answers(&r));
        assert!(Named::parse("2026-11-03T11:12:56Z,,,SRV01").unwrap().answers(&r), "four fields are enough");
        assert!(!Named::parse("2026-11-03 11:12:57,,,SRV01").unwrap().answers(&r), "another second");
        assert!(!Named::parse(",bob,,SRV01").unwrap().answers(&r));
        assert!(!Named::parse(",,,SRV02").unwrap().answers(&r));
        assert!(!Named::parse(",,,SRV01,windows:persistence:windows_service").unwrap().answers(&r));
        assert!(!Named::parse(",,,SRV01,,C:\\Users\\Public\\a.exe").unwrap().answers(&r), "the command whole, not a part of it");
        // a row without a date answers when no time is asked, or the epoch is
        let undated = row("", "SRV01", "linux:cron:system_job", "root", "x");
        assert!(Named::parse(",root,,SRV01,linux:cron:system_job,x").unwrap().answers(&undated));
        assert!(Named::parse("1970-01-01 00:00:00.000000,root,,SRV01").unwrap().answers(&undated));
        assert!(!Named::parse("2026-11-03 11:12:56,root,,SRV01").unwrap().answers(&undated));
        for bad in ["", ",,,", "a,b", "soon,a,b,c", ",,,,,"] {
            assert!(Named::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rows_are_named_on_the_command_line_and_in_a_file() {
        let f = std::env::temp_dir().join(format!("faramir_named_{}.txt", std::process::id()));
        std::fs::write(&f, "# picked in agentc00pr\r\n,,,SRV01\r\n\r\n,,,SRV02,a:b,x, y\n").unwrap();
        let n = named_rows(&[",alice,,".to_string()], Some(&f)).unwrap();
        assert_eq!(n.len(), 3);
        assert_eq!((n[0].user.as_str(), n[1].host.as_str(), n[2].command.as_str()), ("alice", "SRV01", "x, y"));
        assert!(named_rows(&["nope".to_string()], None).is_err());
        assert!(named_rows(&[], Some(Path::new("no/such/file.txt"))).is_err());
        let _ = std::fs::remove_file(&f);
    }

    /// A timeline knows the case of agentc00pr it is in: the one agentc00pr
    /// opened the window from, else the one the case of faramir names.
    #[test]
    fn a_timeline_is_tied_to_its_case() {
        let dir = std::env::temp_dir().join(format!("faramir_agent_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for c in ["case-a", "case-b"] {
            std::fs::create_dir_all(dir.join(c)).unwrap();
            std::fs::write(dir.join(c).join("case.json"), r#"{"evidence":[]}"#).unwrap();
        }
        let s = |p: &Path| p.to_string_lossy().to_string();
        let (a, b) = (s(&dir.join("case-a")), s(&dir.join("case-b")));
        let said = serde_json::json!({ "case": a });
        assert_eq!(link_of(None, None), None);
        assert_eq!(link_of(Some(&said), None), Some(Link::TakenTo(a.clone())));
        assert_eq!(link_of(Some(&said), Some(b.clone())), Some(Link::OpenedFrom(b.clone())));
        assert_eq!(link_of(Some(&said), Some(s(&dir.join("nowhere")))), Some(Link::TakenTo(a.clone())));
        std::fs::remove_dir_all(dir.join("case-a")).unwrap();
        assert_eq!(link_of(Some(&said), None), Some(Link::Gone(a.clone())));
        assert!(same_folder("D:\\Cases\\X\\", "d:/cases/x") && !same_folder("D:/cases/x", "D:/cases/y"));

        // what agentc00pr's own runs wrote lies under the case: it has it
        let tl = s(&dir.join("t.csv"));
        assert_eq!(in_case(&b, &s(&dir.join("case-b").join("processed").join("H1").join("faramir").join("x.faramir.csv"))), Some(true));
        assert_eq!(in_case(&b, &s(&dir.join("case-bb").join("x.csv"))), Some(false), "a folder whose name starts the same is another folder");
        // or the case names it among its evidence, however the path is written
        std::fs::write(dir.join("case-b").join("case.json"), serde_json::json!({"evidence": [{"original_path": tl.replace(BACKSLASH, "/").to_uppercase(), "hunted_copy": ""}, {"original_path": "D:/other/x.zip"}]}).to_string()).unwrap();
        assert_eq!(in_case(&b, &tl), Some(true));
        assert_eq!(in_case(&b, &s(&dir.join("other.csv"))), Some(false));
        // a case that cannot be read that way concludes nothing
        assert_eq!(in_case(&s(&dir.join("nowhere")), &tl), None);
        std::fs::write(dir.join("case-b").join("case.json"), serde_json::json!({"evidence": [{"where": "x"}]}).to_string()).unwrap();
        assert_eq!(in_case(&b, &tl), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agentc00pr_is_run_with_its_own_options() {
        let t = ["D:\\c\\a.csv".to_string(), "D:\\c\\b.csv".to_string()];
        assert_eq!(add_arguments("D:\\cases\\x", Some("x"), &t), vec!["--case", "D:\\cases\\x", "--new-case", "x", "--add", "D:\\c\\a.csv", "--add", "D:\\c\\b.csv", "--scan"]);
        assert_eq!(add_arguments("D:\\cases\\y", None, &t[..1]), vec!["--case", "D:\\cases\\y", "--add", "D:\\c\\a.csv", "--scan"]);
        // the window: the case, and a file of the rows when some are named
        assert_eq!(window_arguments("D:/c/x", &[]).unwrap(), vec!["--case", "D:/c/x", "--panel", "investigate", "--load-all"]);
        let a = window_arguments("D:/c/x", &[",,,H1,a:b,x".to_string(), ",,,H2,a:b,y".to_string()]).unwrap();
        assert_eq!((a.len(), a[5].as_str()), (7, "--events-file"));
        assert_eq!(std::fs::read_to_string(&a[6]).unwrap(), ",,,H1,a:b,x\n,,,H2,a:b,y");
        let _ = std::fs::remove_file(&a[6]);
    }
}
