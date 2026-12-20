//! The window (`faramir --ui`): evidence is dropped on it, a case is made of
//! it, and its timeline is read as charts and as a table. Everything it does
//! to a case it does by running faramir on it (`--case`), so the command line
//! does the same.

pub mod agent;
pub mod charts;
pub mod chronicle;
pub use crate::rows as data;
pub mod explorer;
pub mod fx;
pub mod logo;
pub mod present;
pub mod reading;
pub mod rites;
pub mod runner;
pub mod theme;
mod views;
mod writer;
#[cfg(test)]
mod window_tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use egui::Color32;

use crate::case::{Case, Change, Settings};
use data::{Filter, SavedView, Timeline};

/// The keys of the case file the window keeps: the analyst's views, the notes
/// of the case, and how the window was left.
use crate::casework::{KEY_NOTES, KEY_VIEWS};
const KEY_WINDOW: &str = "window";

/// How the window is started.
#[derive(Debug, Clone, Default)]
pub struct StartOptions {
    /// The case to open.
    pub case: Option<PathBuf>,
    /// Timelines written before, opened without a case (`--ui-timeline`).
    pub timelines: Vec<PathBuf>,
    /// Only the rows named this way are shown (`--ui-event`, `--ui-events-file`).
    pub events: Vec<agent::Named>,
    /// `overview`, `chronicle`, `explorer` or `timeline`.
    pub view: Option<String>,
    /// The host the explorer opens on, and the technique of it opened wide.
    pub host: Option<String>,
    pub technique: Option<String>,
    /// Show what the window shows while faramir carves (`carve`), hunts (`hunt`)
    /// or has hunted (`found`), with no run going on.
    pub demo: Option<String>,
    /// The window shows itself: each view of the case in turn, a host, a
    /// technique, what it draws while it carves and hunts, and closes.
    pub tour: bool,
    /// Write a picture of the window to this PNG and close (documentation, tests).
    pub shot: Option<PathBuf>,
    /// The size of the picture of `--ui-renderer picture`: width and height
    /// in pixels, and how many pixels a point is (`--ui-size`).
    pub size: Option<(u32, u32, f32)>,
    /// Draw without anything moving.
    pub still: bool,
    /// `glow`, `software`, `wgpu` or `wgpu-cpu`; none: chosen by what the machine has.
    pub renderer: Option<String>,
    /// Text put in the search box.
    pub search: Option<String>,
    /// Only the rows a hunt flagged.
    pub flagged: bool,
    /// What the rows are narrowed by as the window opens (`--ui-filter`).
    pub filter: Option<Filter>,
    /// The row selected (its place among the rows shown).
    pub select: Option<usize>,
    /// Ask about the removal of the selected row as the window opens.
    pub removal: bool,
    /// Open on why the selected row has its score.
    pub score: bool,
    /// Open on the rules of the hunt.
    pub rules: bool,
    /// Open the options of the case.
    pub options: bool,
    /// Open the notes of the case.
    pub notes: bool,
    /// Open the About box.
    pub about: bool,
    /// Open presenting: the rows told one by one, each with its technique explained.
    pub present: bool,
    /// Open the dialog "On to agentc00pr".
    pub agent: bool,
    /// Measure the window for this many seconds, print what a frame costs, and close.
    pub bench: Option<f64>,
    /// Evidence put on the list as the window opens (path, given as a folder).
    pub add: Vec<(String, bool)>,
    /// Start the analysis as the window opens, with the options it was given.
    pub analyse: bool,
    /// Read the machine the window runs on as it opens (`--live`).
    pub this_machine: bool,
    /// The settings a new case starts with.
    pub settings: Option<Settings>,
    /// Take the picture this many seconds after the window opened, whatever it shows.
    pub shot_after: Option<f64>,
    /// The window is drawn by the CPU: what moves starts off (each moving thing is
    /// a piece of screen to draw and, over a remote desktop, to send). The switch
    /// at the bottom right turns it on all the same.
    pub on_cpu: bool,
    /// Asked on the command line: what moves is on even when drawn by the CPU.
    pub motion: bool,
}

/// The options of the case as their dialog found them when it opened.
struct OptionsDraft {
    opt: Settings,
    carve_free: bool,
    baseline: String,
    alpha: String,
    known_good: String,
}

/// An entry of this machine being removed: the plan found for it (or why
/// there is none), and once it was done, how it went.
pub(crate) struct Removal {
    pub row: u32,
    pub title: String,
    pub plan: Result<crate::remove::Plan, String>,
    /// What this kind of persistence is, in short (the lesson of the technique).
    pub about: String,
    /// The commands are shown (they are there for who wants to see them).
    pub commands: bool,
    pub done: Option<Result<Vec<String>, String>>,
    /// Whether the window has administrator rights.
    pub elevated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum View {
    Overview,
    Chronicle,
    Explorer,
    Timeline,
}

impl View {
    pub(crate) const ALL: [View; 4] = [View::Overview, View::Chronicle, View::Explorer, View::Timeline];

    /// Its name on the command line and in the case file.
    pub(crate) fn name(self) -> &'static str {
        match self {
            View::Overview => "overview",
            View::Chronicle => "chronicle",
            View::Explorer => "explorer",
            View::Timeline => "timeline",
        }
    }

    pub(crate) fn named(name: &str) -> View {
        View::ALL.into_iter().find(|v| v.name() == name).unwrap_or(View::Overview)
    }
}

/// Evidence waiting to be read: dropped on the window, not in the case yet.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Queued {
    pub path: String,
    pub is_dir: bool,
}

/// The pieces found under the evidence that waits, each with its kind, and how
/// many things were left out.
pub(crate) fn found_under(queued: &[Queued], inventory: &HashMap<String, Inventory>) -> (Vec<(&'static str, String)>, usize) {
    let mut pieces = Vec::new();
    let mut left_out = 0;
    for q in queued {
        if let Some(i) = inventory.get(&q.path) {
            pieces.extend(i.pieces.iter().cloned());
            left_out += i.left_out.len();
        }
    }
    (pieces, left_out)
}

/// How many pieces wait: the ones found under each thing given; a thing nothing
/// is known of yet, or under which nothing was found, counts as one.
pub(crate) fn waiting_pieces(queued: &[Queued], inventory: &HashMap<String, Inventory>) -> usize {
    queued.iter().map(|q| inventory.get(&q.path).map(|i| i.pieces.len()).unwrap_or(0).max(1)).sum()
}

/// What a run said it found under a piece of evidence before reading it (the
/// `inventory` line of `--progress-json`): how many of each kind, and what it left out.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Inventory {
    /// `5 disk images · 1 package`, or `nothing faramir reads`.
    pub(crate) line: String,
    /// What was left out, each with why.
    pub(crate) left_out: Vec<(String, String)>,
    /// Each piece found, with its kind: `("disk image", "dc01.E01")`.
    pub(crate) pieces: Vec<(&'static str, String)>,
    /// Why the folder was not walked whole, when it was not.
    pub(crate) truncated: Option<String>,
}

impl Inventory {
    pub(crate) fn of(v: &serde_json::Value) -> Inventory {
        let count = |k: &str| v.get(k).and_then(|x| x.as_array()).map(|a| a.len() as u64).unwrap_or(0);
        let mut parts: Vec<String> = Vec::new();
        for (key, one) in [("images", "disk image"), ("archives", "package"), ("folders", "folder"), ("files", "file")] {
            if count(key) > 0 {
                parts.push(views::plural(count(key), one));
            }
        }
        let mut pieces: Vec<(&'static str, String)> = Vec::new();
        for (key, one) in [("images", "disk image"), ("archives", "package"), ("folders", "folder"), ("files", "file")] {
            for name in v.get(key).and_then(|x| x.as_array()).into_iter().flatten().filter_map(|x| x.as_str()) {
                // (a folder is said by its path: its last part is its name, whichever system wrote the path)
                let short = name.rsplit(['/', '\\']).find(|part| !part.is_empty()).unwrap_or(name).to_string();
                pieces.push((one, short));
            }
        }
        let left_out: Vec<(String, String)> = v
            .get("left_out")
            .and_then(|x| x.as_array())
            .into_iter()
            .flatten()
            .map(|o| {
                let s = |k: &str| o.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                (s("name"), s("why"))
            })
            .collect();
        if !left_out.is_empty() {
            parts.push(format!("{} left out", left_out.len()));
        }
        Inventory {
            line: if parts.is_empty() { "nothing faramir reads".to_string() } else { parts.join(" · ") },
            left_out,
            pieces,
            truncated: v.get("truncated").and_then(|x| x.as_str()).map(str::to_string),
        }
    }

    /// The lines of the hover: what was found, and each thing left out with its why.
    pub(crate) fn tip(&self) -> String {
        let mut t = format!("found: {}", self.line);
        for (name, why) in self.left_out.iter().take(8) {
            t.push_str(&format!("\nleft out: {name} ({why})"));
        }
        if self.left_out.len() > 8 {
            t.push_str(&format!("\n… and {} more left out", self.left_out.len() - 8));
        }
        if let Some(why) = &self.truncated {
            t.push_str(&format!("\nnot walked whole: {why}"));
        }
        t
    }
}

/// Where a piece of evidence is in the run going on.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Live {
    Waiting,
    Reading(String),
    Done(u64),
    Failed,
}

/// The figures the charts draw, worked out when the rows shown change.
#[derive(Debug, Default, Clone)]
pub(crate) struct Figures {
    pub histogram: data::Histogram,
    pub states: [u32; 5],
    pub hosts: Vec<data::Named>,
    pub techniques: Vec<data::Named>,
    pub matrix: data::Matrix,
    pub scores: [u32; 10],
    pub week: [[u32; 24]; 7],
    pub top: Vec<u32>,
}

/// A mark made while a run was writing the timeline. The run writes the file
/// again, so the mark waits, and is put on its row (found by what the row is,
/// its first 14 columns) once the run has ended. Rows that are the same in
/// those columns (one entry read twice) are told apart by their order: `nth`
/// is which of them this one is, counted from 0.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Owed {
    pub what: Vec<String>,
    pub nth: usize,
    pub verdict: String,
    pub notes: String,
}

/// Where the rows of the table are on the screen: what keeps the row being read
/// in sight, and what a test clicks by.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct TableSeen {
    pub left: f32,
    /// The top of the part of the table that is seen, and its height.
    pub top: f32,
    pub height: f32,
    /// From the top of a row to the top of the next.
    pub pitch: f32,
    /// How far the rows are scrolled.
    pub offset: f32,
}

/// What a click asks for; done once the frame is drawn.
#[derive(Debug, Clone)]
pub(crate) enum Action {
    OpenCaseDialog,
    AddFilesDialog,
    /// Read the machine the window runs on.
    ThisMachine,
    AddFolderDialog,
    Queue(Vec<PathBuf>),
    Unqueue(String),
    Remove(String),
    Analyse,
    Reanalyse,
    Stop,
    OpenOptions,
    ApplyOptions,
    Pick(charts::Pick),
    ClearFilter,
    Select(Option<u32>),
    Mark(u32, String, String),
    /// Find the entry of this row on this machine and show what removing it takes.
    AskRemoval(u32),
    /// Do the removal that is shown.
    DoRemoval,
    CloseRemoval,
    /// Why this row has its score: each rule, its points, the test, the total.
    Score(u32),
    CloseScore,
    /// The rules of the hunt, to turn one off or give it another level.
    OpenRules,
    CloseRules,
    /// Show a folder in the file manager.
    OpenFolder(PathBuf),
    Show(View),
    Reveal,
    ToggleEffects,
    ToggleOrder,
    ApplyView(Box<SavedView>),
    OpenAbout,
    Copy(String, &'static str),
    FocusSearch,
    /// The caret into the notes of the row being read.
    FocusNotes,
    /// The selection moves this many rows; `i32::MIN` and `i32::MAX` go to the first and the last.
    Step(i32),
    NextFlagged,
    /// The row a hunt flagged before the one selected (Shift+N).
    PrevFlagged,
    SaveView(String),
    DeleteView(String),
    OpenNotes,
    SaveNotes,
    /// The explorer opens a host; none: its map.
    OpenHost(Option<String>),
    /// The explorer goes to the next host, or the one before.
    HostStep(i32),
    /// The dialog that takes the timeline to a case of agentc00pr.
    OpenAgent,
    /// These rows in agentc00pr's window.
    ToAgent(Vec<u32>),
    /// The dialog said go.
    AgentGo,
    /// The rows named from outside are no longer the only ones shown.
    ClearNamed,
    /// The presentation starts, or ends when it is going on.
    Present,
    /// Hunt the rows of the whole case again, with the options and rules it has.
    Hunt,
    /// The presentation starts on this row: the row, explained.
    Explain(u32),
    /// The presentation goes this many rows on, or back.
    PresentStep(i32),
    PresentLeave,
}

pub struct App {
    pub(crate) renderer: String,
    pub(crate) case_path: Option<PathBuf>,
    pub(crate) case: Option<Case>,
    /// Timelines opened without a case: what agentc00pr opens this window on.
    pub(crate) loose: Vec<PathBuf>,
    /// How many rows each of them gave, in the same order.
    pub(crate) loose_rows: Vec<usize>,
    /// The rows named from outside: only they are shown, until cleared.
    pub(crate) named: Vec<agent::Named>,
    /// The dialog "On to agentc00pr", when open.
    pub(crate) agent: Option<agent::Dialog>,
    /// The rows. Shared with the thread that narrows them behind the window; changed
    /// only through [`App::rows_mut`].
    pub(crate) timeline: Arc<Timeline>,
    /// Wakes the window from a thread that worked behind it.
    wake: egui::Context,
    /// Timelines being read behind the window.
    pub(crate) reading_job: Option<ReadJob>,
    /// The rows being narrowed and counted behind the window, and which asking it answers.
    narrowing: Option<Narrowing>,
    narrow_asked: u64,
    /// The timeline being written again behind the window, after a mark.
    saving: Option<SaveJob>,
    /// What the window was started to do with the rows, once the first ones are read.
    start_agent: bool,
    start_named: bool,
    pub(crate) filter: Filter,
    pub(crate) shown: Vec<u32>,
    /// Counts the times the rows shown changed: what a view worked out of them is good until it moves.
    pub(crate) generation: u64,
    pub(crate) chronicle: chronicle::State,
    pub(crate) explorer: explorer::State,
    /// What the run going on is carving, and whether it is hunting.
    pub(crate) stage: rites::Stage,
    /// What the hunt of the run just ended found: when, significant, candidate, rows.
    pub(crate) found: Option<(f64, u64, u64, u64)>,
    /// The run has ended with this code, and the picture of its hunt is still owed some seconds.
    ended_held: Option<Option<i32>>,
    /// What the run going on found under the evidence it was given, each piece with its kind, and when it said so first.
    pub(crate) found_pieces: Vec<(&'static str, String)>,
    pub(crate) found_left_out: usize,
    pub(crate) found_at: Option<f64>,
    pub(crate) demo: Option<String>,
    /// The step of the tour the window is at, when it shows itself.
    tour: Option<usize>,
    pub(crate) figures: Figures,
    pub(crate) view: View,
    pub(crate) selected: Option<u32>,
    /// Where the row selected is among the rows shown; none when a filter hides it
    /// (its detail stays open all the same). Kept by `locate_selected`.
    pub(crate) selected_at: Option<usize>,
    pub(crate) notes: String,
    /// Marks made while a run was writing the timeline: put on their rows when it ends.
    pub(crate) owed: Vec<Owed>,
    /// A text was being typed when the last frame ended. egui takes the keyboard
    /// from a box on Esc before the frame starts: the Esc that leaves a box is
    /// told from the Esc of the window by this.
    was_typing: bool,
    /// The caret goes to the box of notes of the open row at the next frame (Enter).
    pub(crate) focus_notes: bool,
    /// Counts the times the timeline was read again under the window: a row
    /// number taken before is of the rows that were.
    pub(crate) reloads: u64,
    /// Esc was pressed in this frame and is a dialog's to take: no list or menu was open
    /// inside it (Esc closes the list first, and the dialog at the next Esc).
    pub(crate) esc: bool,
    /// What the command of the row being read carries encoded, worked out once for the row: (row, timeline read, text).
    pub(crate) decoded_of: Option<(u32, u64, String)>,
    pub(crate) queued: Vec<Queued>,
    pub(crate) run: Option<runner::Run>,
    pub(crate) live: HashMap<String, Live>,
    /// What the last run said it found under each piece, by its path.
    pub(crate) inventory: HashMap<String, Inventory>,
    /// The pieces that wait and are being looked into: what is under each is
    /// said before anything is read, by a search off the thread that draws.
    pub(crate) scans: HashMap<String, std::sync::mpsc::Receiver<serde_json::Value>>,
    pub(crate) run_said: Vec<String>,
    pub(crate) run_phase: String,
    /// What the run going on has said of the reading of each piece: its steps, its techniques.
    pub(crate) reading: reading::Reading,
    /// The run is held back by the machine (no room, no memory): why.
    pub(crate) run_waiting: Option<String>,
    /// The frames lately, to notice a window that has become slow to draw.
    slow_since: Option<f64>,
    /// When a key, a click or a move of the pointer last came.
    last_touch: f64,
    last_frame: Option<std::time::Instant>,
    /// The window stopped what moves on its own, because drawing was slow.
    pub(crate) calmed: bool,
    pub(crate) options_open: bool,
    pub(crate) opt: Settings,
    /// Carve only the free space of each image (`--carve-unallocated`): how the runs
    /// started from this window read, not a setting of the case.
    pub(crate) opt_carve_free: bool,
    pub(crate) opt_baseline: String,
    pub(crate) opt_alpha: String,
    pub(crate) opt_known_good: String,
    pub(crate) opt_error: String,
    /// The options as they were when their dialog opened: put back when it is
    /// closed without saving.
    opt_before: Option<Box<OptionsDraft>>,
    pub(crate) confirm_remove: Option<String>,
    /// The removal of an entry from this machine that is being asked about.
    pub(crate) removal: Option<Removal>,
    /// The row whose score is being explained.
    pub(crate) score_row: Option<u32>,
    /// The rules of the hunt are open, over the options of the case.
    pub(crate) rules_open: bool,
    /// What the list of rules is narrowed by.
    pub(crate) rules_find: String,
    pub(crate) effects: bool,
    pub(crate) time: f64,
    /// When the rows shown last changed: the charts open from there.
    pub(crate) grown_from: f64,
    pub(crate) toast: Option<(String, f64, Color32)>,
    pub(crate) scroll_to: Option<usize>,
    /// Where the table of the timeline was drawn in the last frame.
    pub(crate) table: TableSeen,
    /// Where the box of the notes of the row was drawn in the last frame, when its detail is open.
    pub(crate) notes_box: Option<egui::Rect>,
    /// Where the panel of the details of the row was drawn in the last frame.
    pub(crate) detail_box: Option<egui::Rect>,
    /// The rows of the table by score, highest first, not by time.
    pub(crate) by_score: bool,
    /// The mark of the tool, as a texture.
    pub(crate) logo: egui::TextureHandle,
    pub(crate) about_open: bool,
    /// The presentation, while it goes on: it takes the whole window.
    pub(crate) present: Option<present::Present>,
    start_present: bool,
    /// The search box takes the keyboard at the next frame.
    pub(crate) focus_search: bool,
    /// What opening the case and narrowing its rows last took, for the About box.
    pub(crate) took_load_ms: f64,
    pub(crate) took_filter_ms: f64,
    /// The time the interface takes to build a frame, lately (ms).
    pub(crate) frame_ms: f32,
    bench: Option<Bench>,
    /// The analyst's views of this case.
    pub(crate) views: Vec<SavedView>,
    /// Views of the case this faramir could not read (written by another version):
    /// kept as they are, and written back with the others.
    views_unread: Vec<serde_json::Value>,
    /// Each file of the timeline as it was on disk when it was read, or last
    /// written by this window: its time and its length.
    stamps: std::collections::HashMap<PathBuf, Stamp>,
    /// The run going on reads this machine (`--live`).
    run_live: bool,
    pub(crate) view_name: String,
    /// The text being asked of a column, as it is typed in a menu.
    pub(crate) hold_text: String,
    /// The notes of the case, as kept and as being written.
    pub(crate) case_notes: String,
    pub(crate) case_notes_edit: String,
    pub(crate) notes_open: bool,
    /// How the window was when the case was opened: written back only when it changed.
    left_as: Option<serde_json::Value>,
    /// The one thread that writes what the window keeps.
    writer: writer::Writer,
    /// The agentc00pr case timelines opened without a case were taken to, as the file next to the first of them says.
    pub(crate) loose_link: Option<serde_json::Value>,
    /// The command line asked for a view: the one the case was left in is not put back.
    asked_view: bool,
    shot: Option<PathBuf>,
    shot_after: Option<f64>,
    start_analyse: bool,
    start_this_machine: bool,
    shot_asked: bool,
    shot_done: Arc<AtomicBool>,
    start_select: Option<usize>,
    start_removal: bool,
    start_score: bool,
}

/// Timelines being read by a thread behind the window.
pub(crate) struct ReadJob {
    rx: std::sync::mpsc::Receiver<Result<Timeline, String>>,
    /// How far it is, and the switch that stops it.
    pub(crate) reading: Arc<data::Reading>,
    pub(crate) paths: Vec<PathBuf>,
    loose: bool,
    pub(crate) since: std::time::Instant,
}

/// The timeline being written again by a thread behind the window, and what
/// is said when it has been.
struct SaveJob {
    rx: std::sync::mpsc::Receiver<std::io::Result<()>>,
    said: (String, Color32),
}

/// The rows being narrowed and counted by a thread behind the window.
struct Narrowing {
    rx: std::sync::mpsc::Receiver<(u64, Vec<u32>, Figures, f64)>,
    cancel: Arc<AtomicBool>,
}

/// From this size on a timeline is read behind the window (bytes of its files).
const READ_BEHIND_FROM: u64 = 24 * 1024 * 1024;
/// From this many rows on they are narrowed and counted behind the window.
const NARROW_BEHIND_FROM: usize = 150_000;

#[cfg(test)]
thread_local! {
    /// A test has a small timeline read and narrowed behind the window.
    pub(crate) static BEHIND_FROM: std::cell::Cell<Option<(u64, usize)>> = const { std::cell::Cell::new(None) };
}

fn read_behind_from() -> u64 {
    #[cfg(test)]
    if let Some((bytes, _)) = BEHIND_FROM.get() {
        return bytes;
    }
    READ_BEHIND_FROM
}

fn narrow_behind_from() -> usize {
    #[cfg(test)]
    if let Some((_, rows)) = BEHIND_FROM.get() {
        return rows;
    }
    NARROW_BEHIND_FROM
}

/// The memory a timeline takes once read, for each byte of its file:
/// measured on a timeline of two million rows (583 MB), which takes 2.1 GB
/// at its highest while it is read (3.6 times its file), rounded up.
pub(crate) const MEMORY_A_BYTE: f64 = 4.0;

/// Whether a timeline of `bytes` fits in the memory that is free
/// (`available`, None when the system does not say: then it is tried).
/// What is said when it does not: how much it needs, how much there is, and
/// what to do. Opening it all the same would have the system stop faramir,
/// or the machine swap until it cannot be used.
pub(crate) fn timeline_fits(bytes: u64, available: Option<u64>) -> Result<(), String> {
    let Some(available) = available else { return Ok(()) };
    let needs = (bytes as f64 * MEMORY_A_BYTE) as u64;
    if needs <= available {
        return Ok(());
    }
    Err(format!(
        "the timeline is {} and takes about {} of memory once read; {} are free. It was not opened. Close other programs, or open fewer rows of it: `faramir --timeline <CSV> --filter hunt=significant --export <FILE>` writes the rows of a filter to a smaller file",
        crate::resources::human(bytes),
        crate::resources::human(needs),
        crate::resources::human(available)
    ))
}

/// The measure of the safeguard. `took`: the seconds between the last frame
/// and this one; `time`: the clock of the window; `slow_since`: since when
/// the frames have been late. True when they have been late for more than
/// four seconds: what moves is to be turned off.
///
/// With motion on a frame is asked for every 33 ms: one that comes more than
/// 120 ms after the last is late. One that comes within 60 ms ends the
/// count. A gap of two seconds or more is not a slow frame: the window was
/// asleep (hidden, not looked at, the machine suspended).
pub(crate) fn slow_for_long(took: Option<f64>, time: f64, slow_since: &mut Option<f64>) -> bool {
    match took {
        Some(t) if t > 0.12 && t < 2.0 => {
            let since = *slow_since.get_or_insert(time);
            if time - since > 4.0 {
                *slow_since = None;
                return true;
            }
        }
        Some(t) if t < 0.06 => *slow_since = None,
        _ => {}
    }
    false
}

/// After this long with no key, no click and no move of the pointer, what
/// moves on its own stops until the next one: a window left open on a
/// second screen does not keep a core and the GPU busy for nobody.
pub(crate) const IDLE_AFTER: f64 = 60.0;

/// How many threads the work behind the window is given: the cores of the
/// machine but one, which is left to the thread that draws; never fewer
/// than one.
pub(crate) fn threads_for(cores: usize) -> usize {
    cores.saturating_sub(1).max(1)
}

/// The pool of threads of the work behind the window is sized to the
/// machine ([`threads_for`]), once, before anything uses it.
fn size_threads() {
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    // (already made, by a run in this process: it stays as it is)
    let _ = rayon::ThreadPoolBuilder::new().num_threads(threads_for(cores)).thread_name(|i| format!("faramir-work-{i}")).build_global();
}

/// The rows a filter leaves, in the order asked for, and the figures of the
/// charts over them. None when `cancel` was set meanwhile: it is looked at
/// between one count and the next.
fn narrow(t: &Timeline, filter: &Filter, named: &[agent::Named], by_score: bool, cancel: &AtomicBool) -> Option<(Vec<u32>, Figures)> {
    use rayon::prelude::*;
    let stopped = || cancel.load(Ordering::Relaxed);
    let mut shown = filter.apply(t);
    if !named.is_empty() {
        let rows = &t.rows;
        shown.retain(|&i| named.iter().any(|n| n.answers(&rows[i as usize])));
    }
    if stopped() {
        return None;
    }
    if by_score {
        let rows = &t.rows;
        shown.par_sort_by(|&a, &b| {
            let (ra, rb) = (&rows[a as usize], &rows[b as usize]);
            (rb.hunt, rb.score).cmp(&(ra.hunt, ra.score)).then(a.cmp(&b))
        });
    }
    let s = &shown;
    let mut figures = Figures::default();
    macro_rules! count {
        ($field:ident, $value:expr) => {
            if stopped() {
                return None;
            }
            figures.$field = $value;
        };
    }
    count!(histogram, data::histogram(t, s, 72));
    count!(states, data::by_state(t, s));
    count!(hosts, data::by_host(t, s));
    count!(techniques, data::by_technique(t, s));
    count!(matrix, data::matrix(t, s, 12, 14));
    count!(scores, data::scores(t, s));
    count!(week, data::week_hours(t, s));
    count!(top, data::top(t, s, 40));
    Some((shown, figures))
}

impl App {
    pub fn new(ctx: &egui::Context, renderer: String, start: StartOptions) -> App {
        theme::apply(ctx);
        let named = !start.events.is_empty();
        let mut app = App {
            renderer,
            case_path: None,
            case: None,
            loose: Vec::new(),
            loose_rows: Vec::new(),
            named: start.events,
            agent: None,
            timeline: Arc::new(Timeline::default()),
            wake: ctx.clone(),
            reading_job: None,
            narrowing: None,
            narrow_asked: 0,
            saving: None,
            start_agent: start.agent,
            start_named: named,
            filter: {
                let mut f = start.filter.clone().unwrap_or_default();
                if start.flagged {
                    (f.states[3], f.states[4]) = (true, true);
                }
                f
            },
            shown: Vec::new(),
            generation: 0,
            chronicle: chronicle::State::default(),
            explorer: explorer::State::on(start.host.clone(), start.technique.clone()),
            stage: Default::default(),
            found: None,
            ended_held: None,
            found_pieces: Vec::new(),
            found_left_out: 0,
            found_at: None,
            demo: start.demo.clone(),
            tour: start.tour.then_some(0),
            figures: Figures::default(),
            view: match (&start.view, &start.host) {
                (Some(v), _) => View::named(v),
                (None, Some(_)) => View::Explorer,
                // rows were named: the table, on them
                _ if named => View::Timeline,
                _ => View::Overview,
            },
            selected: None,
            selected_at: None,
            notes: String::new(),
            owed: Vec::new(),
            was_typing: false,
            focus_notes: false,
            reloads: 0,
            esc: false,
            decoded_of: None,
            queued: Vec::new(),
            run: None,
            live: HashMap::new(),
            inventory: HashMap::new(),
            scans: HashMap::new(),
            run_said: Vec::new(),
            run_phase: String::new(),
            run_waiting: None,
            reading: Default::default(),
            slow_since: None,
            last_touch: 0.0,
            last_frame: None,
            calmed: false,
            options_open: start.options || start.rules,
            opt: Settings::default(),
            opt_carve_free: false,
            opt_baseline: String::new(),
            opt_alpha: String::new(),
            opt_known_good: String::new(),
            opt_error: String::new(),
            opt_before: None,
            confirm_remove: None,
            removal: None,
            score_row: None,
            rules_open: start.rules,
            rules_find: String::new(),
            effects: !start.still && (!start.on_cpu || start.motion),
            time: 0.0,
            grown_from: 0.0,
            toast: None,
            scroll_to: None,
            table: TableSeen::default(),
            notes_box: None,
            detail_box: None,
            by_score: start.flagged,
            logo: logo::texture(ctx),
            about_open: start.about,
            present: None,
            start_present: start.present,
            focus_search: false,
            hold_text: String::new(),
            took_load_ms: 0.0,
            took_filter_ms: 0.0,
            frame_ms: 0.0,
            bench: start.bench.map(|seconds| Bench { seconds, started: None, ui_ms: Vec::new(), gaps_ms: Vec::new(), last: None }),
            views: Vec::new(),
            views_unread: Vec::new(),
            stamps: std::collections::HashMap::new(),
            run_live: false,
            view_name: String::new(),
            case_notes: String::new(),
            case_notes_edit: String::new(),
            notes_open: start.notes,
            left_as: None,
            writer: {
                let wake = ctx.clone();
                writer::Writer::start(move || wake.request_repaint())
            },
            loose_link: None,
            asked_view: start.view.is_some() || start.host.is_some() || start.flagged || start.filter.is_some() || start.search.is_some() || start.select.is_some() || named,
            shot: start.shot,
            shot_after: start.shot_after,
            start_analyse: start.analyse,
            start_this_machine: start.this_machine,
            shot_asked: false,
            shot_done: Arc::new(AtomicBool::new(false)),
            start_select: start.select,
            start_removal: start.removal,
            start_score: start.score,
        };
        if let Some(s) = start.search {
            app.filter.text = s;
        }
        if let Some(c) = start.case {
            app.open_case(&Case::file_for(&c));
        } else if !start.timelines.is_empty() {
            app.open_timelines(start.timelines);
        }
        // (what was asked of the rows is done when they are read: now, or when a large
        // timeline that is read behind the window has come)
        if app.reading_job.is_none() {
            app.after_first_rows();
        }
        if app.case.is_none() {
            if let Some(s) = start.settings {
                app.opt = s;
                app.opt_baseline = app.opt.baseline.clone().unwrap_or_default();
                app.opt_alpha = format!("{}", app.opt.alpha);
                app.opt_known_good = app.opt.known_good.join("\n");
            }
        }
        if app.case_path.is_some() {
            for (path, is_dir) in start.add {
                let path = crate::case::absolute(&path);
                if app.case.as_ref().is_none_or(|c| c.find(&path).is_none()) {
                    app.queued.push(Queued { path, is_dir });
                }
            }
            // a new case asks how it is hunted, unless the run was asked for outright
            if app.case.is_none() && !app.queued.is_empty() && !app.start_analyse {
                app.options_open = true;
            }
        }
        // Timelines opened without a case, of which nothing is kept yet: how the
        // window opens (the view and the filter it was asked for) is not a change
        // to keep. A file is made next to them only when the analyst changes it.
        if app.case_path.is_none() && app.left_as.is_none() {
            app.left_as = Some(app.window_state());
        }
        app
    }

    /// What is under each piece of evidence that waits is looked for as soon as
    /// it is given: the disk images, the packages and the folders of a host a
    /// folder holds are said before Analyse is pressed. The search is the one a
    /// run makes (`ingest::find_evidence`), on a thread of its own.
    fn look_inside_what_waits(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        for q in &self.queued {
            if self.inventory.contains_key(&q.path) || self.scans.contains_key(&q.path) {
                continue;
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let (path, is_dir, wake) = (q.path.clone(), q.is_dir, ctx.clone());
            std::thread::spawn(move || {
                let given = [path];
                let found = if is_dir { crate::ingest::find_evidence(Some(&given), None) } else { crate::ingest::find_evidence(None, Some(&given)) };
                let _ = tx.send(found.json());
                wake.request_repaint();
            });
            self.scans.insert(q.path.clone(), rx);
        }
        let mut answered: Vec<(String, Option<serde_json::Value>)> = Vec::new();
        for (path, rx) in &self.scans {
            match rx.try_recv() {
                Ok(v) => answered.push((path.clone(), Some(v))),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => answered.push((path.clone(), None)),
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        for (path, v) in answered {
            self.scans.remove(&path);
            // (a search that ended with nothing to say is not started again)
            let found = v.map(|v| Inventory::of(&v)).unwrap_or_default();
            if self.queued.iter().any(|q| q.path == path) {
                self.inventory.insert(path, found);
            }
        }
        if !self.scans.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
    }

    /// What was found under the evidence that waits: each piece with its kind,
    /// how many things were left out, and whether a search is still going on.
    pub(crate) fn found_waiting(&self) -> (Vec<(&'static str, String)>, usize, bool) {
        let (pieces, left_out) = found_under(&self.queued, &self.inventory);
        (pieces, left_out, self.queued.iter().any(|q| self.scans.contains_key(&q.path)))
    }

    /// How many pieces of evidence wait to be read: what was found under each
    /// thing given, or the thing itself while nothing is known of it yet.
    pub(crate) fn waiting(&self) -> usize {
        waiting_pieces(&self.queued, &self.inventory)
    }

    /// The window closes: the note being typed goes to its row, the marks made
    /// while a run went on are written, and the case remembers how it was left.
    /// A run under way ends with the window (it always did); it is ended here
    /// first when marks wait for it, so that nothing writes the timeline while
    /// they are put on the one of the run before.
    pub(crate) fn closing(&mut self) {
        self.keep_note();
        // (a mark being written behind the window is on the disk before the window goes)
        self.mark_saved(true);
        // (notes of the case typed and not saved are kept with how the window was left, in one writing)
        let notes = self.case_notes_unsaved().then(|| self.case_notes_edit.trim_end().to_string());
        if !self.owed.is_empty() {
            let ended = match self.run.as_mut() {
                Some(run) => run.end(std::time::Duration::from_secs(5)),
                None => true,
            };
            if ended {
                self.run = None;
                if let Some(path) = self.case_path.clone() {
                    self.read_case_again(&path);
                }
                self.pay_owed();
            }
        }
        self.remember_with(notes);
        self.kept_now();
    }

    /// Whether the box of the notes of the case holds a text that is not the one saved.
    pub(crate) fn case_notes_unsaved(&self) -> bool {
        !self.case_notes_edit.trim_end().is_empty() && self.case_notes_edit.trim_end() != self.case_notes.trim_end()
    }

    /// Whether rows are being read, narrowed or counted behind the window.
    pub(crate) fn working(&self) -> bool {
        self.reading_job.is_some() || self.narrowing.is_some() || self.saving.is_some()
    }

    pub(crate) fn busy(&self) -> bool {
        self.run.is_some()
    }

    pub(crate) fn say(&mut self, text: impl Into<String>, color: Color32) {
        self.toast = Some((text.into(), self.time, color));
    }

    /// How the window is now, as the case keeps it.
    fn window_state(&self) -> serde_json::Value {
        serde_json::json!({ "filter": self.filter, "by_score": self.by_score, "view": self.view.name() })
    }

    /// Whether there is somewhere to keep views, notes and how the window was
    /// left: a case that is written, or timelines opened without one (the
    /// first of them keeps it, in the one file next to it).
    pub(crate) fn keeps(&self) -> bool {
        match &self.case_path {
            Some(_) => self.case.is_some(),
            None => !self.loose.is_empty(),
        }
    }

    /// What the window says of where things are kept: "the case", the file
    /// next to the timeline, or the file of the agentc00pr case it is in.
    pub(crate) fn kept_where(&self) -> String {
        match (&self.case_path, self.loose.first()) {
            (None, Some(t)) => match crate::statefile::Store::of_timeline(t) {
                Ok(store) if store.shared.is_some() => format!("the file of the agentc00pr case ({})", store.home.display()),
                Ok(store) => store.home.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "the file next to the timeline".to_string()),
                Err(_) => "the file next to the timeline".to_string(),
            },
            _ => "the case".to_string(),
        }
    }

    /// The case remembers how the window was left: its filter, its order, its
    /// view. Written when it changed: once when the window closes or another
    /// case is opened, never at each click (the file can hold the rows of all
    /// the evidence). A run that is going on does not stop it: every writing
    /// reads the file again and changes its own keys only.
    pub(crate) fn remember(&mut self) {
        self.remember_with(None);
    }

    /// [`App::remember`], and the notes of the case with it when given: all
    /// in one writing of the file.
    fn remember_with(&mut self, notes: Option<String>) {
        if !self.keeps() {
            return;
        }
        let now = self.window_state();
        let mut changes: Vec<Change> = Vec::new();
        if self.left_as.as_ref() != Some(&now) {
            // (the fields are set one by one: what another version keeps beside them stays)
            changes.push(Change::Fields(KEY_WINDOW, vec![("filter", now["filter"].clone()), ("by_score", now["by_score"].clone()), ("view", now["view"].clone())]));
        }
        if let Some(text) = &notes {
            changes.push(Change::Set(KEY_NOTES, serde_json::Value::String(text.clone())));
        }
        if changes.is_empty() {
            return;
        }
        if self.keep(changes) {
            self.left_as = Some(now);
            if let Some(text) = notes {
                self.case_notes = text;
            }
        }
    }

    /// What the window keeps in the case, read from it.
    fn window_from_case(&mut self) {
        let Some(c) = self.case.as_ref() else { return };
        let other = c.other.clone();
        self.window_from(&other);
    }

    /// What the window keeps (views, notes, how it was left), read from the
    /// keys of a case or of what is kept of a timeline.
    fn window_from(&mut self, other: &serde_json::Map<String, serde_json::Value>) {
        (self.views, self.views_unread) = read_views(other.get(KEY_VIEWS).and_then(|v| v.get("saved")));
        self.case_notes = other.get(KEY_NOTES).and_then(|v| v.as_str()).unwrap_or("").to_string();
        self.case_notes_edit = self.case_notes.clone();
        let left = other.get(KEY_WINDOW).cloned();
        if let (Some(w), false) = (&left, self.asked_view) {
            if let Some(f) = w.get("filter").and_then(|f| serde_json::from_value::<Filter>(f.clone()).ok()) {
                self.filter = f;
            }
            self.by_score = w.get("by_score").and_then(|b| b.as_bool()).unwrap_or(false);
            self.view = View::named(w.get("view").and_then(|v| v.as_str()).unwrap_or(""));
        }
        // (compared with how the window is now by its three fields: what else the key holds is not the window's)
        self.left_as = left.map(|w| serde_json::json!({ "filter": w.get("filter").and_then(|f| serde_json::from_value::<Filter>(f.clone()).ok()).unwrap_or_default(), "by_score": w.get("by_score").and_then(|b| b.as_bool()).unwrap_or(false), "view": View::named(w.get("view").and_then(|v| v.as_str()).unwrap_or("")).name() }));
    }

    /// Keeps keys in the case, or in the file of the first timeline opened
    /// without one. The window does not wait for the disk: what it shows is
    /// changed at once, and the writing is handed to the one thread that
    /// writes ([`writer::Writer`]), which makes one writing of all that is
    /// asked within a third of a second. Each writing reads the file again
    /// and leaves every other key as it is, so it is safe while a run goes
    /// on. What cannot be written is said in the window when it is known.
    fn keep(&mut self, changes: Vec<Change<'static>>) -> bool {
        if !self.keeps() {
            return false;
        }
        let whose = match (&self.case_path, self.loose.first()) {
            (Some(p), _) => writer::Whose::Case(p.clone()),
            (None, Some(t)) => writer::Whose::Timeline(t.clone()),
            _ => return false,
        };
        if let Some(c) = self.case.as_mut() {
            for change in &changes {
                match change {
                    Change::Set(key, value) if value.is_null() => {
                        c.other.remove(*key);
                    }
                    Change::Set(key, value) => {
                        c.other.insert(key.to_string(), value.clone());
                    }
                    Change::Fields(key, fields) => {
                        let mut inner = c.other.get(*key).and_then(|v| v.as_object()).cloned().unwrap_or_default();
                        for (field, value) in fields {
                            inner.insert(field.to_string(), value.clone());
                        }
                        c.other.insert(key.to_string(), serde_json::Value::Object(inner));
                    }
                    Change::Edit(key, edit) => {
                        let now = edit(c.other.get(*key).cloned());
                        c.other.insert(key.to_string(), now);
                    }
                }
            }
        }
        self.writer.keep(whose, changes);
        // (a test looks at the file right after: there the writing is waited for)
        if cfg!(test) {
            self.writer.flush();
            if let Some(e) = self.writer.said() {
                self.say(e, theme::EMBER);
                return false;
            }
        }
        true
    }

    /// Everything the window has asked to keep is on the disk when this
    /// comes back: the window closes, or another case is opened.
    pub(crate) fn kept_now(&mut self) {
        self.writer.flush();
        if let Some(e) = self.writer.said() {
            self.say(e, theme::EMBER);
        }
    }

    /// Is a dialog over the window? The keys of the window are its keys then.
    pub(crate) fn modal_open(&self) -> bool {
        self.options_open || self.rules_open || self.notes_open || self.about_open || self.agent.is_some() || self.score_row.is_some() || self.removal.is_some()
    }

    /// Opens the case at `path`, or takes the path for a case to be made.
    pub(crate) fn open_case(&mut self, path: &Path) {
        if self.case_path.as_deref() != Some(path) {
            // (the span the Chronicle was zoomed on is of the case that was open)
            self.chronicle.span = None;
            self.views_unread.clear();
            // (marks kept for the end of a run were of the rows of the other case)
            self.owed.clear();
        }
        self.case_path = Some(path.to_path_buf());
        self.loose.clear();
        self.views.clear();
        self.case_notes.clear();
        self.case_notes_edit.clear();
        self.left_as = None;
        self.queued.clear();
        self.live.clear();
        self.selected = None;
        self.selected_at = None;
        self.notes.clear();
        self.reloads += 1;
        // the rows are others now: what was asked of one of them is over
        self.score_row = None;
        self.removal = None;
        self.present = None;
        if Case::is_there(path) {
            match Case::load(path) {
                Ok(c) => {
                    self.case = Some(c);
                    self.options_from_case();
                    self.window_from_case();
                    self.load_timeline();
                }
                Err(e) => {
                    self.case = None;
                    self.case_path = None;
                    self.set_timeline(Timeline::default());
                    self.refilter();
                    self.say(e.to_string(), theme::EMBER);
                }
            }
        } else {
            self.case = None;
            self.set_timeline(Timeline::default());
            self.options_from_case();
            self.refilter();
        }
    }

    /// Opens timelines written before, without a case: what agentc00pr does
    /// with the ones of its own case. One timeline that is the timeline of a
    /// case of faramir (`x.csv` beside `x.faramir`) opens that case.
    pub(crate) fn open_timelines(&mut self, paths: Vec<PathBuf>) {
        if let [one] = paths.as_slice() {
            // (the case of `x.csv` and of `x.faramir.csv` is `x.faramir`, wherever it is kept)
            if let Some(dir) = one.parent() {
                let beside = dir.join(format!("{}.{}", crate::statefile::base_of(&crate::statefile::name_of(one)), crate::case::CASE_EXTENSION));
                let is_its = |c: &Case| !c.is_state_only() && crate::case::absolute(&c.timeline_path(&beside).to_string_lossy()).eq_ignore_ascii_case(&crate::case::absolute(&one.to_string_lossy()));
                if Case::is_there(&beside) && Case::load(&beside).is_ok_and(|c| is_its(&c)) {
                    self.open_case(&beside);
                    return;
                }
            }
        }
        self.case_path = None;
        self.loose_link = None;
        self.views.clear();
        self.case_notes.clear();
        self.case_notes_edit.clear();
        self.left_as = None;
        self.case = None;
        self.chronicle.span = None;
        self.views_unread.clear();
        self.queued.clear();
        self.live.clear();
        self.selected = None;
        self.selected_at = None;
        self.notes.clear();
        self.owed.clear();
        self.reloads += 1;
        // the rows are others now: what was asked of one of them is over
        self.score_row = None;
        self.removal = None;
        self.present = None;
        self.set_timeline(Timeline::default());
        self.read_timelines(paths, true);
    }

    /// Starts the reading of the files of the timeline: `loose` when they
    /// were opened without a case. A small file is read here and now. A
    /// large one (24 MB and up: tens of thousands of rows) is read by a
    /// thread behind the window, which goes on drawing, says how far the
    /// reading is and can stop it; before that, the memory that is free is
    /// looked at, and a timeline that would not fit is not opened
    /// (`ERR_CASE_UI_TIMELINE_MEMORY`).
    fn read_timelines(&mut self, paths: Vec<PathBuf>, loose: bool) {
        // (a reading that was going on is of a timeline nobody waits for any more)
        if let Some(old) = self.reading_job.take() {
            old.reading.cancel.store(true, Ordering::Relaxed);
        }
        let clock = std::time::Instant::now();
        let bytes: u64 = paths.iter().map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)).sum();
        if bytes < read_behind_from() {
            let read = Timeline::load_many(&paths);
            self.timeline_read(read, paths, loose, clock.elapsed().as_secs_f64() * 1000.0);
            return;
        }
        if let Err(why) = timeline_fits(bytes, crate::resources::available_memory()) {
            self.timeline_read(Err(crate::errors::FaramirError::UiTimelineMemory(why).to_string()), paths, loose, 0.0);
            return;
        }
        let reading = Arc::new(data::Reading::default());
        reading.total.store(bytes, Ordering::Relaxed);
        let (tx, rx) = std::sync::mpsc::channel();
        let (wake, of, files) = (self.wake.clone(), reading.clone(), paths.clone());
        let spawned = std::thread::Builder::new().name("faramir-reads".into()).spawn(move || {
            let read = Timeline::load_many_with(&files, &of);
            let _ = tx.send(read);
            wake.request_repaint();
        });
        match spawned {
            Ok(_) => self.reading_job = Some(ReadJob { rx, reading, paths, loose, since: clock }),
            // (no thread to be had: read here, as a small one is)
            Err(_) => {
                let read = Timeline::load_many(&paths);
                self.timeline_read(read, paths, loose, clock.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }

    /// The reading of the files of the timeline ended: with the rows, or with why not.
    fn timeline_read(&mut self, read: Result<Timeline, String>, paths: Vec<PathBuf>, loose: bool, took_ms: f64) {
        match read {
            Ok(t) => {
                if loose {
                    self.loose_rows = (0..paths.len()).map(|n| t.rows.iter().filter(|r| r.file as usize == n).count()).collect();
                }
                if let Some(said) = data::odd_rows_said(t.odd_rows) {
                    self.say(crate::errors::FaramirError::CaseTimelineRowsOdd(said).to_string(), theme::AMBER);
                }
                self.set_timeline(t);
                if loose {
                    self.loose = paths;
                    self.remember_stamps();
                    // what is kept of the first of them: its views, its notes, how the window was left
                    match self.loose.first().map(|t| crate::casework::Subject::of_timeline(t)) {
                        Some(Ok(kept)) => {
                            // (a timeline inside an agentc00pr case is of that case, said or not)
                            let inside = crate::statefile::case_folder_of(&kept.timeline_path).map(|folder| serde_json::json!({ "case": folder.to_string_lossy() }));
                            self.loose_link = kept.case.other.get(agent::LINK_KEY).cloned().or(inside);
                            self.window_from(&kept.case.other);
                        }
                        Some(Err(e)) => self.say(e.to_string(), theme::AMBER),
                        None => {}
                    }
                }
            }
            Err(e) => {
                self.set_timeline(Timeline::default());
                if loose {
                    self.loose.clear();
                }
                if e == data::CANCELLED {
                    self.say("the reading of the timeline was stopped: nothing of it is open", theme::AMBER);
                } else if e.starts_with("[ERR_") {
                    self.say(e, theme::EMBER);
                } else {
                    self.say(crate::errors::FaramirError::UiTimelineUnreadable(e).to_string(), theme::EMBER);
                }
            }
        }
        if !loose {
            self.remember_stamps();
        }
        self.took_load_ms = took_ms;
        self.refilter();
    }

    /// What the window was started to do with the rows (`--ui-agent`, rows
    /// named with `--ui-event`), done once the first rows are read.
    fn after_first_rows(&mut self) {
        if std::mem::take(&mut self.start_agent) && !self.timeline.rows.is_empty() {
            self.open_agent(Vec::new());
        }
        let named = std::mem::take(&mut self.start_named);
        // rows named from outside that are in none of the timelines: said, not an empty table left to be guessed
        if named && !self.timeline.rows.is_empty() {
            if let Some(said) = named_not_found(&self.named, &self.timeline) {
                // (after what was said of the reading of the timeline, not in its place)
                let before = self.toast.take().map(|(text, _, _)| format!("{text}\n")).unwrap_or_default();
                self.say(format!("{before}{}", crate::errors::FaramirError::UiEventNotFound(said)), theme::AMBER);
            }
        }
        // one row named and found: its detail open
        if named && self.narrowing.is_none() && self.shown.len() == 1 && self.start_select.is_none() && self.view == View::Timeline {
            self.start_select = Some(0);
        }
    }

    /// The rows of the window are these from now on. The rows shown were
    /// places in the ones before: they are emptied until they are worked
    /// out again ([`App::refilter`]).
    fn set_timeline(&mut self, t: Timeline) {
        self.stop_narrowing();
        self.timeline = Arc::new(t);
        self.shown.clear();
        self.figures = Figures::default();
    }

    /// The rows, to change them (a mark, a note). The thread that narrows
    /// them behind the window reads the same rows: it is told to stop and
    /// waited for (it looks at the switch between one count and the next),
    /// so that the rows are changed where they are and not in a copy.
    fn rows_mut(&mut self) -> &mut Timeline {
        self.stop_narrowing();
        self.mark_saved(true);
        let since = std::time::Instant::now();
        while Arc::strong_count(&self.timeline) > 1 && since.elapsed() < std::time::Duration::from_secs(2) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // (still read by a thread after two seconds: the rows are copied, which is slow and right)
        Arc::make_mut(&mut self.timeline)
    }

    /// What became of the writing of a mark: said, and the file is known as written now.
    fn mark_written(&mut self, written: std::io::Result<()>, said: (String, Color32)) {
        match written {
            Ok(()) => {
                self.remember_stamps();
                self.say(said.0, said.1);
            }
            Err(e) => self.say(crate::errors::FaramirError::UiMarkNotWritten(format!("{e}. The mark is shown in the window but is not in the file: free the file (another program has it open, or the folder is read-only) and mark the row again")).to_string(), theme::EMBER),
        }
    }

    /// The writing of a mark behind the window, when it has ended (`wait`:
    /// waited for until it has).
    fn mark_saved(&mut self, wait: bool) {
        let Some(job) = &self.saving else { return };
        let written = if wait { job.rx.recv().map_err(|_| std::sync::mpsc::TryRecvError::Disconnected) } else { job.rx.try_recv() };
        match written {
            Ok(written) => {
                if let Some(job) = self.saving.take() {
                    self.mark_written(written, job.said);
                }
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                if let Some(job) = self.saving.take() {
                    self.mark_written(Err(std::io::Error::other("the thread that wrote the timeline ended without an answer")), job.said);
                }
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    /// What is being narrowed behind the window is not waited for any more.
    fn stop_narrowing(&mut self) {
        if let Some(job) = self.narrowing.take() {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// What the threads behind the window have ended is taken: the rows of
    /// a timeline read, the rows narrowed and counted.
    fn take_work(&mut self, ctx: &egui::Context) {
        let read = self.reading_job.as_ref().map(|job| job.rx.try_recv());
        match read {
            Some(Ok(read)) => {
                if let Some(job) = self.reading_job.take() {
                    self.timeline_read(read, job.paths, job.loose, job.since.elapsed().as_secs_f64() * 1000.0);
                    if self.narrowing.is_none() {
                        self.after_first_rows();
                    }
                }
            }
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
                if let Some(job) = self.reading_job.take() {
                    self.timeline_read(Err("the thread that read the timeline ended without an answer".to_string()), job.paths, job.loose, 0.0);
                }
            }
            // (how far it is, ten times a second)
            Some(Err(std::sync::mpsc::TryRecvError::Empty)) => ctx.request_repaint_after(std::time::Duration::from_millis(100)),
            None => {}
        }
        self.mark_saved(false);
        if self.saving.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
        let narrowed = self.narrowing.as_ref().map(|job| job.rx.try_recv());
        match narrowed {
            Some(Ok((asked, shown, figures, ms))) => {
                self.narrowing = None;
                if asked == self.narrow_asked {
                    self.narrowed(shown, figures, ms);
                    self.after_first_rows();
                }
            }
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => self.narrowing = None,
            Some(Err(std::sync::mpsc::TryRecvError::Empty)) => ctx.request_repaint_after(std::time::Duration::from_millis(50)),
            None => {}
        }
    }

    /// The reading of a large timeline is stopped (Cancel, Esc).
    pub(crate) fn stop_reading(&mut self) {
        if let Some(job) = &self.reading_job {
            job.reading.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn options_from_case(&mut self) {
        let opt = self.case.as_ref().map(|c| c.settings.clone()).unwrap_or_default();
        if let (true, Some(before)) = (self.options_open, self.opt_before.as_mut()) {
            // the dialog is open and being typed in (a run ended under it): what is
            // typed stays, and what Cancel goes back to is what the case has now
            before.baseline = opt.baseline.clone().unwrap_or_default();
            before.alpha = format!("{}", opt.alpha);
            before.known_good = opt.known_good.join("\n");
            before.opt = opt;
            return;
        }
        self.opt_before = None;
        self.opt = opt;
        self.opt_baseline = self.opt.baseline.clone().unwrap_or_default();
        self.opt_alpha = format!("{}", self.opt.alpha);
        self.opt_known_good = self.opt.known_good.join("\n");
        self.opt_error.clear();
    }

    pub(crate) fn timeline_path(&self) -> Option<PathBuf> {
        match (&self.case, &self.case_path) {
            (Some(c), Some(p)) => Some(c.timeline_path(p)),
            _ => None,
        }
    }

    /// Notes how each file of the timeline is on disk now: read just now, or
    /// written just now by this window.
    fn remember_stamps(&mut self) {
        self.stamps.clear();
        let files: Vec<PathBuf> = if self.loose.is_empty() { self.timeline_path().into_iter().collect() } else { self.loose.clone() };
        for f in files {
            if let Some(s) = stamp_of(&f) {
                self.stamps.insert(f, s);
            }
        }
    }

    /// Has another program written this file of the timeline since the window
    /// read it (a run in a terminal, `--mark`, agentc00pr)?
    fn changed_on_disk(&self, file: &Path) -> bool {
        match (self.stamps.get(file), stamp_of(file)) {
            (Some(then), Some(now)) => *then != now,
            _ => false,
        }
    }

    /// The timeline was changed by another program: it is read again, and the
    /// place of `row` in it is found by what the row is (its first 14 columns).
    /// `Ok(None)`: read again, and the row is not in it any more.
    fn read_again_for(&mut self, row: u32, file: &Path) -> Result<Option<u32>, String> {
        let what = self.timeline.rows.get(row as usize).map(|r| r.cols[..data::BASE_COLUMNS].to_vec());
        let fresh = if self.loose.is_empty() { Timeline::load(file)? } else { Timeline::load_many(&self.loose)? };
        let at = what.and_then(|what| place_of(&fresh, &what));
        if !self.loose.is_empty() {
            self.loose_rows = (0..self.loose.len()).map(|n| fresh.rows.iter().filter(|r| r.file as usize == n).count()).collect();
        }
        // the row that was open is still the one open, wherever it is now
        let open = self.selected.and_then(|s| self.timeline.rows.get(s as usize)).map(|r| r.cols[..data::BASE_COLUMNS].to_vec());
        self.set_timeline(fresh);
        self.reloads += 1;
        self.remember_stamps();
        // the rows are others now: what was asked of one of them is over
        self.score_row = None;
        self.present = None;
        self.selected = open.and_then(|what| place_of(&self.timeline, &what));
        // (the rows shown are of the timeline that was: worked out again by whoever asked)
        self.selected_at = None;
        if self.selected.is_none() {
            self.notes.clear();
        }
        Ok(at)
    }

    fn load_timeline(&mut self) {
        self.set_timeline(Timeline::default());
        match self.timeline_path().filter(|p| p.is_file()) {
            Some(path) => self.read_timelines(vec![path], false),
            None => {
                self.remember_stamps();
                self.took_load_ms = 0.0;
                self.refilter();
            }
        }
    }

    /// The rows shown and the figures of the charts, after the filter or the timeline changed.
    ///
    /// Up to 150,000 rows it is done here: a few milliseconds. Above that
    /// it is done by a thread behind the window, which goes on drawing the
    /// rows it had until the new ones come ([`App::take_work`]); asking
    /// again before they have come (a letter more in the search box) stops
    /// the thread that was at it.
    pub(crate) fn refilter(&mut self) {
        self.stop_narrowing();
        self.narrow_asked += 1;
        let never = AtomicBool::new(false);
        if self.timeline.rows.len() < narrow_behind_from() {
            let clock = std::time::Instant::now();
            if let Some((shown, figures)) = narrow(&self.timeline, &self.filter, &self.named, self.by_score, &never) {
                self.narrowed(shown, figures, clock.elapsed().as_secs_f64() * 1000.0);
            }
            self.grown_from = self.time;
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let (t, filter, named, by_score, asked, stop, wake) = (self.timeline.clone(), self.filter.clone(), self.named.clone(), self.by_score, self.narrow_asked, cancel.clone(), self.wake.clone());
        let spawned = std::thread::Builder::new().name("faramir-narrows".into()).spawn(move || {
            let clock = std::time::Instant::now();
            let done = narrow(&t, &filter, &named, by_score, &stop);
            // (the rows are let go of before the answer: whoever takes it may change them)
            drop(t);
            if let Some((shown, figures)) = done {
                let _ = tx.send((asked, shown, figures, clock.elapsed().as_secs_f64() * 1000.0));
            }
            wake.request_repaint();
        });
        match spawned {
            Ok(_) => self.narrowing = Some(Narrowing { rx, cancel }),
            Err(_) => {
                if let Some((shown, figures)) = narrow(&self.timeline, &self.filter, &self.named, self.by_score, &never) {
                    self.narrowed(shown, figures, 0.0);
                }
            }
        }
        self.grown_from = self.time;
    }

    /// The rows narrowed and counted are the ones shown from now on.
    fn narrowed(&mut self, shown: Vec<u32>, figures: Figures, took_ms: f64) {
        self.shown = shown;
        self.figures = figures;
        self.took_filter_ms = took_ms;
        self.generation += 1;
        // the row being read stays open when a filter hides it: only Esc, Close, another
        // row or another timeline end its reading
        if self.selected.is_some_and(|s| s as usize >= self.timeline.rows.len()) {
            self.selected = None;
            self.notes.clear();
        }
        self.locate_selected();
    }

    /// Finds the row selected among the rows shown.
    fn locate_selected(&mut self) {
        self.selected_at = self.selected.and_then(|s| self.shown.iter().position(|x| *x == s));
    }

    /// The note typed in the detail and not saved goes to its row: nothing typed
    /// is lost by moving to another row, closing the detail or closing the window.
    pub(crate) fn keep_note(&mut self) {
        let Some(row) = self.selected else { return };
        let unsaved = self.timeline.rows.get(row as usize).filter(|r| r.cols[data::col::NOTES] != self.notes).map(|r| r.cols[data::col::VERDICT].clone());
        if let Some(verdict) = unsaved {
            let notes = self.notes.clone();
            self.mark_row(row, verdict, notes);
        }
    }

    /// The row read in the detail is `row` from now on, or none. The note typed
    /// for the row before is kept first.
    pub(crate) fn select(&mut self, row: Option<u32>) {
        let mut row = row.filter(|r| (*r as usize) < self.timeline.rows.len());
        if self.selected != row {
            let what = row.map(|r| self.timeline.rows[r as usize].cols[..data::BASE_COLUMNS].to_vec());
            let before = self.reloads;
            self.keep_note();
            if self.reloads != before {
                // (keeping the note read the timeline again: the row is where it is now)
                row = what.and_then(|w| place_of(&self.timeline, &w));
            }
        }
        self.selected = row;
        self.notes = row.and_then(|r| self.timeline.rows.get(r as usize)).map(|r| r.cols[data::col::NOTES].clone()).unwrap_or_default();
        self.locate_selected();
        if row.is_some() {
            self.view = View::Timeline;
            // (the table moves only when the row is not in sight: see `views::offset_to_see`)
            self.scroll_to = self.selected_at;
        }
    }

    /// The selection moves `by` rows among the ones shown; `i32::MIN` and
    /// `i32::MAX` go to the first and the last of them.
    fn step(&mut self, by: i32) {
        if self.shown.is_empty() {
            return;
        }
        let last = self.shown.len() as i64 - 1;
        let next = match (self.selected_at, self.selected) {
            (Some(i), _) => (i as i64 + by as i64).clamp(0, last) as usize,
            // the row being read is hidden by a filter: in the order of time, the rows
            // shown go on from where it would be
            (None, Some(sel)) if !self.by_score => {
                let after = self.shown.partition_point(|x| *x < sel) as i64;
                (if by > 0 { after + by as i64 - 1 } else { after + by as i64 }).clamp(0, last) as usize
            }
            _ if by == i32::MAX => last as usize,
            _ => 0,
        };
        self.select_shown(next);
    }

    fn select_shown(&mut self, n: usize) {
        let Some(&row) = self.shown.get(n) else { return };
        self.select(Some(row));
    }

    /// The next row a hunt flagged after the one selected (`by` 1), or the one
    /// before it (`by` -1); round to the other end.
    fn next_flagged(&mut self, by: i32) {
        let n = self.shown.len();
        if n == 0 {
            self.say("nothing flagged in the rows shown", theme::DIM);
            return;
        }
        // where the search starts: the row after the one selected, or the one before
        let from = match (self.selected_at, self.selected) {
            (Some(i), _) => (i as i64 + by as i64).rem_euclid(n as i64) as usize,
            (None, Some(sel)) if !self.by_score => {
                let after = self.shown.partition_point(|x| *x < sel) as i64;
                (if by > 0 { after } else { after - 1 }).rem_euclid(n as i64) as usize
            }
            _ if by < 0 => n - 1,
            _ => 0,
        };
        let found = (0..n).map(|k| (from as i64 + by as i64 * k as i64).rem_euclid(n as i64) as usize).find(|&i| self.timeline.rows[self.shown[i] as usize].hunt.is_flagged());
        match found {
            Some(i) => self.select_shown(i),
            None => self.say("nothing flagged in the rows shown", theme::DIM),
        }
    }

    /// The keys of the window. None of them while a text is being typed.
    fn keys(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let (ctrl_f, ctrl_o, f1) = ctx.input(|i| (i.modifiers.command && i.key_pressed(egui::Key::F), i.modifiers.command && i.key_pressed(egui::Key::O), i.key_pressed(egui::Key::F1)));
        // (a dialog has the keys while it is open: nothing under it answers them)
        let modal = self.modal_open();
        if ctrl_f && !modal && !self.timeline.rows.is_empty() {
            actions.push(Action::FocusSearch);
        }
        if ctrl_o && !modal {
            actions.push(Action::OpenCaseDialog);
        }
        if f1 && !modal {
            actions.push(Action::OpenAbout);
        }
        if self.present.is_some() {
            if !ctx.text_edit_focused() {
                present::keys(ctx, actions);
            }
            return;
        }
        // (a menu that is open has the keys: Esc closes it, and nothing under it answers)
        // (so has a box being typed in: the Esc that leaves it is not the Esc of the window)
        if ctx.text_edit_focused() || self.was_typing || self.modal_open() || self.timeline.rows.is_empty() || egui::Popup::is_any_open(ctx) {
            return;
        }
        // a page of the table, less a row to keep one in common
        let page = if self.table.pitch > 0.0 { ((self.table.height / self.table.pitch) as i32 - 1).max(1) } else { 15 };
        let in_host = self.view == View::Explorer && self.explorer.host.is_some();
        let rows = matches!(self.view, View::Overview | View::Timeline);
        ctx.input(|i| {
            // (a letter or a digit with Ctrl or Alt is a shortcut of something else: Ctrl+N, Alt+1)
            if i.modifiers.command || i.modifiers.ctrl || i.modifiers.alt {
                return;
            }
            if rows && (i.key_pressed(egui::Key::ArrowDown) || i.key_pressed(egui::Key::J)) {
                actions.push(Action::Step(1));
            }
            if rows && (i.key_pressed(egui::Key::ArrowUp) || i.key_pressed(egui::Key::K)) {
                actions.push(Action::Step(-1));
            }
            if rows && i.key_pressed(egui::Key::PageDown) {
                actions.push(Action::Step(page));
            }
            if rows && i.key_pressed(egui::Key::PageUp) {
                actions.push(Action::Step(-page));
            }
            if rows && i.key_pressed(egui::Key::Home) {
                actions.push(Action::Step(i32::MIN));
            }
            if rows && i.key_pressed(egui::Key::End) {
                actions.push(Action::Step(i32::MAX));
            }
            if in_host && i.key_pressed(egui::Key::ArrowRight) {
                actions.push(Action::HostStep(1));
            }
            if in_host && i.key_pressed(egui::Key::ArrowLeft) {
                actions.push(Action::HostStep(-1));
            }
            if i.key_pressed(egui::Key::N) {
                actions.push(if i.modifiers.shift { Action::PrevFlagged } else { Action::NextFlagged });
            }
            // the verdict of the row being read, by its first letter; the same letter again takes it off
            if let Some(row) = self.selected.filter(|_| rows) {
                let current = self.timeline.rows.get(row as usize).map(|r| r.cols[data::col::VERDICT].clone()).unwrap_or_default();
                for (key, verdict) in [(egui::Key::S, "suspicious"), (egui::Key::C, "confirmed"), (egui::Key::B, "benign")] {
                    if i.key_pressed(key) && !i.modifiers.shift {
                        actions.push(Action::Mark(row, if current == verdict { String::new() } else { verdict.to_string() }, self.notes.clone()));
                    }
                }
            }
            // Enter: into the notes of the row being read; with no row open, the first row in sight is opened
            if rows && i.key_pressed(egui::Key::Enter) {
                actions.push(if self.selected.is_some() && self.view == View::Timeline {
                    Action::FocusNotes
                } else if self.selected.is_some() {
                    Action::Select(self.selected)
                } else {
                    let top = if self.table.pitch > 0.0 && self.view == View::Timeline { (self.table.offset / self.table.pitch).ceil() as usize } else { 0 };
                    Action::Select(self.shown.get(top.min(self.shown.len().saturating_sub(1))).copied())
                });
            }
            if i.key_pressed(egui::Key::F5) {
                actions.push(Action::Present);
            }
            if i.key_pressed(egui::Key::Num1) {
                actions.push(Action::Show(View::Overview));
            }
            if i.key_pressed(egui::Key::Num2) {
                actions.push(Action::Show(View::Chronicle));
            }
            if i.key_pressed(egui::Key::Num3) {
                actions.push(Action::Show(View::Explorer));
            }
            if i.key_pressed(egui::Key::Num4) {
                actions.push(Action::Show(View::Timeline));
            }
            if i.key_pressed(egui::Key::Escape) {
                actions.push(if in_host {
                    Action::OpenHost(None)
                } else if self.selected.is_some() {
                    Action::Select(None)
                } else {
                    Action::ClearFilter
                });
            }
        });
    }

    /// The date the case is investigated from, as an instant.
    pub(crate) fn baseline_instant(&self) -> Option<i64> {
        let b = self.case.as_ref()?.settings.baseline.clone()?;
        crate::hunt::parse_baseline(&b).ok().map(|d| d.and_utc().timestamp())
    }

    fn queue(&mut self, paths: Vec<PathBuf>) {
        // a case dropped on the window is opened, not read as evidence
        if let [one] = paths.as_slice() {
            if one.extension().is_some_and(|e| e.eq_ignore_ascii_case(crate::case::CASE_EXTENSION)) {
                if self.busy() {
                    self.say("a run is going on: stop it before opening another case", theme::AMBER);
                } else {
                    self.open_case(one);
                }
                return;
            }
        }
        if self.case_path.is_none() {
            let first = paths.first().and_then(|p| p.file_stem()).map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "case".to_string());
            let asked = rfd::FileDialog::new().set_title("Where the case is kept").add_filter("faramir case", &[crate::case::CASE_EXTENSION]).set_file_name(format!("{first}.faramir")).save_file();
            match asked {
                Some(p) => self.open_case(&Case::file_for(&p)),
                None => return,
            }
        }
        let mut added = 0;
        for p in paths {
            let path = crate::case::absolute(&p.to_string_lossy());
            let known = self.case.as_ref().is_some_and(|c| c.find(&path).is_some()) || self.queued.iter().any(|q| q.path == path);
            if !known {
                self.queued.push(Queued { is_dir: p.is_dir(), path });
                added += 1;
            }
        }
        if added == 0 {
            self.say("already in the case", theme::DIM);
        } else if self.case.is_none() && !self.options_open {
            // a new case: how it is hunted is asked once, before the first reading
            self.options_open = true;
        }
    }

    /// The settings of the window as the flags of a run.
    fn settings_flags(&self) -> Vec<String> {
        let mut a: Vec<String> = Vec::new();
        a.push("--baseline".into());
        a.push(self.opt.baseline.clone().unwrap_or_else(|| "none".into()));
        a.push("--alpha".into());
        a.push(format!("{}", self.opt.alpha));
        a.push(if self.opt.carve { "--carve" } else { "--no-carve" }.into());
        if self.opt.carve && self.opt_carve_free {
            a.push("--carve-unallocated".into());
        }
        a.push(if self.opt.no_hunt { "--no-hunt" } else { "--hunt" }.into());
        // (what the case kept is forgotten first, so a rule put back to its own level goes back)
        a.push("--rule".into());
        a.push("none".into());
        for (id, to) in &self.opt.rules {
            a.push("--rule".into());
            a.push(format!("{id}={to}"));
        }
        if self.opt.known_good.is_empty() {
            a.push("--known-good".into());
            a.push("none".into());
        } else {
            for k in &self.opt.known_good {
                a.push("--known-good".into());
                a.push(k.clone());
            }
        }
        a
    }

    /// Reads the machine the window runs on. With administrator rights, a run
    /// with `--live` does it (into the open case, or the case of this machine).
    /// Without them, faramir is started again asking Windows for them: the
    /// prompt of Windows is shown, and the new window opens reading.
    fn this_machine(&mut self, ctx: &egui::Context) {
        if self.busy() {
            self.say("a run is going on: stop it before reading this machine", theme::AMBER);
            return;
        }
        if !cfg!(windows) {
            self.say("this machine is read while it runs on Windows only; on Linux, add the folder / as evidence, as root", theme::AMBER);
            return;
        }
        let case = self.case_path.clone().unwrap_or_else(crate::live::default_case);
        if !crate::live::is_elevated() {
            let args = vec!["--ui".to_string(), crate::live::FLAG.to_string(), "--case".to_string(), case.to_string_lossy().to_string()];
            match crate::live::relaunch_elevated(&args) {
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => self.say(e.to_string(), theme::AMBER),
            }
            return;
        }
        if self.case_path.is_none() {
            if let Some(parent) = case.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            self.open_case(&case);
        }
        self.start(vec![crate::live::FLAG.to_string()], ctx);
    }

    fn start(&mut self, mut extra: Vec<String>, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let Some(case) = self.case_path.clone() else { return };
        let mut args = self.settings_flags();
        args.append(&mut extra);
        self.run_live = args.iter().any(|a| a == crate::live::FLAG);
        if self.run_live {
            // a live reading has no raw disk to carve, and --live refuses the carving options
            args.retain(|a| a != "--carve" && a != "--carve-unallocated" && a != "--no-carve");
        }
        self.live.clear();
        self.inventory.clear();
        self.found_pieces.clear();
        self.found_left_out = 0;
        self.found_at = None;
        self.ended_held = None;
        self.run_said.clear();
        self.reading = Default::default();
        self.run_phase = "starting".into();
        let ctx = ctx.clone();
        match runner::Run::start(&case, &args, move || ctx.request_repaint()) {
            Ok(r) => self.run = Some(r),
            Err(e) => self.say(format!("faramir could not be started: {e}"), theme::EMBER),
        }
    }

    fn poll_run(&mut self) {
        let Some(run) = self.run.as_mut() else { return };
        let mut ended: Option<Option<i32>> = None;
        for msg in run.poll() {
            match msg {
                runner::Msg::Said(line) => {
                    self.run_said.push(line);
                    if self.run_said.len() > 200 {
                        self.run_said.remove(0);
                    }
                }
                runner::Msg::Ended(code) => ended = Some(code),
                runner::Msg::Event(v) => {
                    self.reading.apply(&v, self.time);
                    self.stage.apply(v.get("event").and_then(|x| x.as_str()).unwrap_or(""), &v, self.time);
                    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
                    match s("event").as_str() {
                        "start" => {
                            for p in v.get("to_read").and_then(|x| x.as_array()).into_iter().flatten().filter_map(|x| x.as_str()) {
                                self.live.insert(p.to_string(), Live::Waiting);
                            }
                            self.run_phase = if self.live.is_empty() { "hunting".into() } else { format!("reading {} of evidence", views::plural(self.live.len() as u64, "piece")) };
                        }
                        "inventory" => {
                            let found = Inventory::of(&v);
                            self.found_pieces.extend(found.pieces.iter().cloned());
                            self.found_left_out += found.left_out.len();
                            self.found_at.get_or_insert(self.time);
                            self.inventory.insert(s("evidence"), found);
                        }
                        "target_start" => {
                            self.live.insert(s("evidence"), Live::Reading(s("target")));
                        }
                        "evidence_done" => {
                            let state = if s("status") == "failed" { Live::Failed } else { Live::Done(n("rows")) };
                            self.live.insert(s("evidence"), state);
                        }
                        "waiting" => {
                            self.run_waiting = Some(format!("waiting for {}: {}", if s("for") == "disk" { "room on the temporary disk" } else { "memory" }, s("detail")));
                        }
                        "live" => self.run_phase = s("detail"),
                        "target_done" => self.run_waiting = None,
                        "hunting" => self.run_phase = format!("hunting {}", views::plural(n("rows"), "row")),
                        "hunt" => self.run_phase = format!("hunted {}", views::plural(n("rows"), "row")),
                        "written" => self.run_phase = "writing the timeline".into(),
                        "end" if v.get("ok").and_then(|x| x.as_bool()) == Some(false) => {
                            let why = s("error");
                            if !why.is_empty() {
                                self.run_said.push(why);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        // (a hunt that took an instant is shown all the same: the run has ended, and what it
        // found waits for the seconds its picture still owes; a run stopped or ended badly waits for nothing)
        if let Some(code) = ended.take().or(self.ended_held.take()) {
            let stopped = self.run.as_ref().is_some_and(|r| r.stopped);
            if code == Some(0) && !stopped && self.effects && self.stage.hunt_owes(self.time) > 0.0 {
                self.ended_held = Some(code);
            } else {
                ended = Some(code);
            }
        }
        if let Some(code) = ended {
            // (Stop pressed when the run had just ended well stopped nothing)
            let stopped = self.run.as_ref().is_some_and(|r| r.stopped) && code != Some(0);
            self.run_waiting = None;
            // (what the hunt found is shown now that the timeline is written: until here the hunt was on screen)
            self.found = self.stage.end(!stopped && code == Some(0)).map(|(significant, candidate, rows)| (self.time, significant, candidate, rows));
            if let Some(r) = self.run.as_ref().filter(|r| r.stopped || code != Some(0)) {
                // killed, or ended badly: it could not delete what it had copied out
                let pid = r.pid;
                // (a reading of this machine that was killed left its copy of the registry behind)
                let live = self.run_live;
                std::thread::spawn(move || {
                    crate::resources::clean_run(pid);
                    if live {
                        crate::live::remove_staged();
                    }
                });
            }
            let seconds = self.run.as_ref().map(|r| r.started.elapsed().as_secs_f64()).unwrap_or(0.0);
            self.run = None;
            self.reading = Default::default();
            self.run_phase.clear();
            let path = self.case_path.clone();
            if let Some(p) = path.filter(|p| Case::is_there(p)) {
                // what was read is in the case now: nothing is waiting any more
                if !stopped && code != Some(1) {
                    self.queued.clear();
                }
                // a run that was stopped or failed read nothing new: what waited still waits
                let waiting = (stopped || code == Some(1)).then(|| std::mem::take(&mut self.queued));
                self.read_case_again(&p);
                if let Some(q) = waiting {
                    self.queued = q;
                }
            }
            let (paid, gone) = self.pay_owed();
            self.live.clear();
            if stopped {
                self.say("stopped: the case is as it was before this run", theme::AMBER);
            } else {
                match code {
                    Some(0) => {
                        let flagged = self.timeline.count(crate::hunt::Hunt::Significant) + self.timeline.count(crate::hunt::Hunt::Candidate);
                        self.say(format!("done in {seconds:.0} s: {}, {flagged} flagged", views::plural(self.timeline.rows.len() as u64, "row")), theme::ACCENT);
                    }
                    Some(2) => self.say("done, but some evidence could not be read: see it in the list", theme::AMBER),
                    _ => {
                        let why = self.run_said.last().cloned().unwrap_or_else(|| "faramir ended without saying why".into());
                        self.say(why, theme::EMBER);
                    }
                }
            }
            // what was marked while the run went on, said after what the run itself says
            if let (Some(said), Some((text, _, color))) = (owed_said(paid, &gone), self.toast.as_mut()) {
                text.push_str(" · ");
                text.push_str(&said);
                if !gone.is_empty() {
                    *color = theme::AMBER;
                }
            }
        }
    }

    /// The case is read again from its file (a run wrote it), and the window
    /// stays as it was: its filter, its view, its order, the notes of the case
    /// being typed, and the row being read with the note being typed for it.
    /// The row is found again by what it is; a run that no longer has it closes
    /// its detail.
    pub(crate) fn read_case_again(&mut self, path: &Path) {
        let keep = (self.filter.clone(), self.view, self.by_score);
        // notes being typed while the run went on are still being typed
        let draft = self.notes_open.then(|| self.case_notes_edit.clone());
        let open = self.selected.and_then(|s| self.timeline.rows.get(s as usize)).map(|r| (r.cols[..data::BASE_COLUMNS].to_vec(), r.cols[data::col::NOTES] != self.notes, self.notes.clone()));
        let owed = std::mem::take(&mut self.owed);
        self.open_case(path);
        self.owed = owed;
        if let Some(d) = draft {
            self.case_notes_edit = d;
        }
        (self.filter, self.view, self.by_score) = keep;
        self.refilter();
        if let Some((what, typing, typed)) = open {
            if let Some(at) = place_of(&self.timeline, &what) {
                self.selected = Some(at);
                self.notes = if typing { typed } else { self.timeline.rows[at as usize].cols[data::col::NOTES].clone() };
                self.locate_selected();
                self.scroll_to = self.selected_at;
            }
        }
    }

    /// The marks made while a run was writing the timeline are put on their
    /// rows, now that it has ended, and the timeline is written once. Says how
    /// many were written, and the rows that are not in the timeline any more
    /// (`ERR_CASE_UI_MARK_ROW_GONE`): their host and their command.
    pub(crate) fn pay_owed(&mut self) -> (usize, Vec<String>) {
        if self.owed.is_empty() || self.busy() {
            return (0, Vec::new());
        }
        let Some(path) = self.timeline_path() else { return (0, Vec::new()) };
        let owed = std::mem::take(&mut self.owed);
        let typing = self.selected.and_then(|s| self.timeline.rows.get(s as usize)).is_some_and(|r| r.cols[data::col::NOTES] != self.notes);
        let (mut paid, mut gone) = (0, Vec::new());
        // (one pass over the rows for all the marks: a run can leave many behind)
        let wanted: std::collections::HashSet<&[String]> = owed.iter().map(|o| o.what.as_slice()).collect();
        let mut places: HashMap<&[String], Vec<u32>> = HashMap::new();
        for (i, r) in self.timeline.rows.iter().enumerate() {
            let what = &r.cols[..data::BASE_COLUMNS];
            if wanted.contains(what) {
                places.entry(what).or_default().push(i as u32);
            }
        }
        // (the same row of the ones that are alike; when the run left fewer of them, the last there is)
        let found: Vec<Option<u32>> = owed.iter().map(|o| places.get(o.what.as_slice()).and_then(|all| all.get(o.nth).or(all.last())).copied()).collect();
        drop(wanted);
        drop(places);
        for (o, at) in owed.iter().zip(found) {
            match at {
                Some(at) => {
                    self.rows_mut().mark(at as usize, &o.verdict, &o.notes);
                    paid += 1;
                }
                None => gone.push(format!("{} · {}", o.what[data::col::HOST], o.what[data::col::COMMAND].chars().take(60).collect::<String>())),
            }
        }
        if paid > 0 {
            match self.timeline.save(&path) {
                Ok(()) => self.remember_stamps(),
                Err(e) => {
                    // not written: they wait for the next time, and the window says why
                    self.owed = owed;
                    self.say(crate::errors::FaramirError::UiMarkNotWritten(format!("{}: {e}. The marks made while the run went on are still kept by the window: mark any row again to write them", path.display())).to_string(), theme::EMBER);
                    return (0, Vec::new());
                }
            }
            // (the row that is open shows the note just put on it, unless another is being typed)
            if let (false, Some(r)) = (typing, self.selected.and_then(|s| self.timeline.rows.get(s as usize))) {
                self.notes = r.cols[data::col::NOTES].clone();
            }
            let grown = self.grown_from;
            self.refilter();
            self.grown_from = grown;
        }
        (paid, gone)
    }

    /// The dialog of the options edits them where they are. What they were when
    /// it opened is kept here, and comes back when the dialog is closed without
    /// saving (Cancel, Esc): a run started later does not take what was cancelled.
    fn keep_or_restore_options(&mut self) {
        if self.options_open {
            if self.opt_before.is_none() {
                self.opt_before = Some(Box::new(OptionsDraft { opt: self.opt.clone(), carve_free: self.opt_carve_free, baseline: self.opt_baseline.clone(), alpha: self.opt_alpha.clone(), known_good: self.opt_known_good.clone() }));
            }
        } else if let Some(b) = self.opt_before.take() {
            let b = *b;
            (self.opt, self.opt_carve_free, self.opt_baseline, self.opt_alpha, self.opt_known_good) = (b.opt, b.carve_free, b.baseline, b.alpha, b.known_good);
            self.opt_error.clear();
        }
    }

    fn apply_options(&mut self, ctx: &egui::Context) {
        if self.busy() {
            // (the run going on is writing the case: the options are saved by the next one)
            self.opt_error = "A run is going on: save the options when it ends. Nothing typed here is lost meanwhile.".into();
            self.say("a run is going on: save the options when it ends", theme::AMBER);
            return;
        }
        let b = self.opt_baseline.trim().to_string();
        if !b.is_empty() && crate::hunt::parse_baseline(&b).is_err() {
            self.opt_error = "The date is not understood: write it as 2026-10-20 or 2026-10-20 14:30:00.".into();
            return;
        }
        let alpha = match self.opt_alpha.trim().parse::<f64>().ok().and_then(|a| crate::hunt::validate_alpha(a).ok()) {
            Some(a) => a,
            None => {
                self.opt_error = "Alpha is a number between 0 and 1, for example 0.05.".into();
                return;
            }
        };
        self.opt.baseline = (!b.is_empty()).then_some(b);
        self.opt.alpha = alpha;
        self.opt.known_good = self.opt_known_good.lines().map(|l| l.trim().trim_matches('"').to_string()).filter(|l| !l.is_empty()).collect();
        if let Some(missing) = self.opt.known_good.iter().find(|k| !Path::new(k).is_file()) {
            self.opt_error = format!("No such file: {missing}");
            return;
        }
        self.opt_error.clear();
        // saved: what the options were before is not coming back
        self.opt_before = None;
        self.options_open = false;
        self.rules_open = false;
        self.do_action(Action::Analyse, ctx);
    }

    pub(crate) fn do_action(&mut self, action: Action, ctx: &egui::Context) {
        match action {
            Action::OpenCaseDialog => {
                if self.busy() {
                    return;
                }
                if let Some(p) = rfd::FileDialog::new().set_title("Open a case").add_filter("faramir case", &[crate::case::CASE_EXTENSION]).pick_file() {
                    self.remember();
                    self.kept_now();
                    self.asked_view = false;
                    self.open_case(&p);
                }
            }
            Action::ThisMachine => self.this_machine(ctx),
            Action::AddFilesDialog => {
                if let Some(files) = rfd::FileDialog::new().set_title("Evidence: disk images, triage packages, files").pick_files() {
                    self.queue(files);
                }
            }
            Action::AddFolderDialog => {
                if let Some(dir) = rfd::FileDialog::new().set_title("Evidence: a mounted volume, a triage folder, a folder of evidence").pick_folder() {
                    self.queue(vec![dir]);
                }
            }
            Action::Queue(paths) => self.queue(paths),
            Action::Unqueue(path) => {
                self.queued.retain(|q| q.path != path);
                self.inventory.remove(&path);
            }
            Action::Remove(path) => {
                self.confirm_remove = None;
                self.start(vec!["--remove".into(), path], ctx);
            }
            Action::Analyse => {
                let mut extra = Vec::new();
                for q in &self.queued {
                    extra.push(if q.is_dir { "-d" } else { "-f" }.to_string());
                    extra.push(q.path.clone());
                }
                if self.case.is_none() && extra.is_empty() {
                    self.say("drop evidence first", theme::DIM);
                    return;
                }
                self.start(extra, ctx);
            }
            Action::Reanalyse => self.start(vec!["--reanalyse".into()], ctx),
            Action::Hunt => {
                if self.busy() || self.case.is_none() {
                    return;
                }
                // (asked for by name: a case kept with the hunt off is hunted now)
                self.opt.no_hunt = false;
                self.start(Vec::new(), ctx);
            }
            Action::Stop => {
                if let Some(r) = self.run.as_mut() {
                    r.stop();
                }
            }
            Action::OpenOptions => {
                if !self.options_open {
                    self.options_from_case_keep_edits();
                }
                self.options_open = true;
            }
            Action::ApplyOptions => self.apply_options(ctx),
            Action::Pick(pick) => {
                match pick {
                    charts::Pick::State(slot) => self.filter.states[slot] = !self.filter.states[slot],
                    charts::Pick::Host(h) => self.filter.host = if self.filter.host.as_ref() == Some(&h) { None } else { Some(h) },
                    charts::Pick::Technique(t) => self.filter.technique = if self.filter.technique.as_ref() == Some(&t) { None } else { Some(t) },
                    charts::Pick::Cell(h, t) => {
                        self.filter.host = Some(h);
                        self.filter.technique = Some(t);
                        self.filter.states = Filter::flagged().states;
                        self.view = View::Timeline;
                    }
                    charts::Pick::Span(from, to) => {
                        self.filter.from = Some(from);
                        self.filter.to = Some(to);
                    }
                    charts::Pick::Score(lo, hi) => self.filter.score = if self.filter.score == Some((lo, hi)) { None } else { Some((lo, hi)) },
                    charts::Pick::Hour(d, h) => self.filter.hour = if self.filter.hour == Some((d, h)) { None } else { Some((d, h)) },
                    charts::Pick::Hosts(lo, hi) => self.filter.hosts = if self.filter.hosts == Some((lo, hi)) { None } else { Some((lo, hi)) },
                    charts::Pick::Found(s) => self.filter.found = if self.filter.found.as_ref() == Some(&s) { None } else { Some(s) },
                    charts::Pick::User(u) => self.filter.user = if self.filter.user.as_ref() == Some(&u) { None } else { Some(u) },
                    charts::Pick::System(s) => self.filter.system = if self.filter.system.as_ref() == Some(&s) { None } else { Some(s) },
                    charts::Pick::WithoutHost(h) => {
                        if self.filter.host.as_ref() == Some(&h) {
                            self.filter.host = None;
                        }
                        data::toggle(&mut self.filter.without_hosts, h);
                    }
                    charts::Pick::WithoutTechnique(t) => {
                        if self.filter.technique.as_ref() == Some(&t) {
                            self.filter.technique = None;
                        }
                        data::toggle(&mut self.filter.without_techniques, t);
                    }
                    charts::Pick::Holds(h) => match self.filter.holds.iter().position(|x| x == &h) {
                        Some(i) => {
                            self.filter.holds.remove(i);
                        }
                        None if !h.text.is_empty() => self.filter.holds.push(h),
                        None => {}
                    },
                    charts::Pick::Marked => self.filter.marked = !self.filter.marked,
                    charts::Pick::Gone => self.filter.gone = !self.filter.gone,
                }
                self.refilter();
            }
            Action::ClearFilter => {
                self.filter = Filter::default();
                self.named.clear();
                self.refilter();
            }
            Action::ClearNamed => {
                self.named.clear();
                self.refilter();
            }
            Action::Present if self.present.is_some() => self.present = None,
            Action::Present => self.present_start(None),
            Action::Explain(row) => self.present_start(Some(row)),
            Action::PresentStep(by) => self.present_step(by),
            Action::PresentLeave => {
                // the row it was at stays selected: the table is where it was left
                if let Some(p) = self.present.take() {
                    if let Some(&row) = p.rows.get(p.at) {
                        if let Some(at) = self.shown.iter().position(|x| *x == row) {
                            if self.selected != Some(row) {
                                self.keep_note();
                                self.selected = Some(row);
                                self.notes = self.timeline.rows[row as usize].cols[data::col::NOTES].clone();
                            }
                            self.selected_at = Some(at);
                            self.scroll_to = Some(at);
                        }
                    }
                }
            }
            Action::OpenAgent => self.open_agent(Vec::new()),
            Action::ToAgent(rows) => self.rows_to_agent(&rows),
            Action::AgentGo => self.agent_go(),
            Action::Select(row) => self.select(row),
            Action::AskRemoval(row) => {
                use data::col;
                if let Some(r) = self.timeline.rows.get(row as usize) {
                    // however the question came (the menu, --ui-removal): only what is on this computer now
                    let here = r.cols[col::STATE] == "live" && r.cols[col::HOST].eq_ignore_ascii_case(&crate::live::machine_name());
                    let plan = if here {
                        crate::remove::plan_here(crate::remove::Row { artifact: &r.cols[col::ARTIFACT], source: &r.cols[col::SOURCE], command: &r.cols[col::COMMAND] }).map_err(|e| e.detail().to_string())
                    } else {
                        Err(format!("this row is of {}, and this computer is {}: only what was read live on this computer is removed from it", r.cols[col::HOST], crate::live::machine_name()))
                    };
                    self.removal = Some(Removal { row, title: r.technique.clone(), plan, about: crate::teach::find(&r.cols[col::ARTIFACT]).map(|l| crate::teach::plain(&l).0.to_string()).unwrap_or_default(), commands: false, done: None, elevated: crate::live::is_elevated() });
                }
            }
            Action::CloseRemoval => self.removal = None,
            Action::Score(row) => self.score_row = Some(row),
            Action::CloseScore => self.score_row = None,
            Action::OpenRules => {
                self.score_row = None;
                if !self.options_open {
                    self.options_from_case_keep_edits();
                }
                self.options_open = true;
                self.rules_open = true;
            }
            Action::CloseRules => self.rules_open = false,
            Action::OpenFolder(folder) => {
                #[cfg(windows)]
                if folder.is_dir() {
                    let explorer = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join("explorer.exe");
                    let _ = std::process::Command::new(explorer).arg(&folder).spawn();
                }
                #[cfg(not(windows))]
                let _ = folder;
            }
            Action::DoRemoval => {
                if self.busy() {
                    // (the row could not say it was removed: the run is writing the timeline)
                    self.say("a run is writing the timeline: remove the entry when it ends, so that its row can say it", theme::AMBER);
                    return;
                }
                let Some(rem) = self.removal.as_mut().filter(|r| r.done.is_none()) else { return };
                use data::col;
                let Ok(plan) = rem.plan.clone() else { return };
                let done = crate::remove::carry_out(&plan).map_err(|e| e.detail().to_string());
                let (row, ok) = (rem.row, done.is_ok());
                rem.done = Some(done);
                if ok {
                    // the row says it: it stays in the timeline until the machine is read again
                    if let Some(r) = self.timeline.rows.get(row as usize) {
                        let said = format!("Removed from this machine on {} (copies in {})", chrono::Local::now().format("%Y-%m-%d %H:%M"), plan.backup.display());
                        let notes = if r.cols[col::NOTES].is_empty() { said } else { format!("{} | {said}", r.cols[col::NOTES]) };
                        let verdict = r.cols[col::VERDICT].clone();
                        self.mark_row(row, verdict, notes);
                    }
                }
            }
            Action::Mark(row, verdict, notes) => self.mark_row(row, verdict, notes),
            Action::Show(v) => self.view = v,
            Action::Reveal => {
                if let Some(p) = self.timeline_path() {
                    reveal(&p);
                }
            }
            Action::ToggleEffects => self.effects = !self.effects,
            Action::ApplyView(v) => {
                self.filter = v.filter;
                self.by_score = v.by_score;
                self.refilter();
                self.scroll_to = Some(0);
            }
            Action::SaveView(_) if !self.keeps() => self.say("a view is kept with a case or a timeline: open one first", theme::AMBER),
            Action::SaveView(name) => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    self.say("give the view a name", theme::AMBER);
                    return;
                }
                let mut views = self.views.clone();
                views.retain(|v| v.name != name);
                let view = SavedView { name: name.clone(), filter: self.filter.clone(), by_score: self.by_score, ..Default::default() };
                views.push(view.clone());
                // (on the list as the file has it now: a view kept meanwhile by a command or another window stays)
                let kept = self.keep(vec![crate::casework::views_edit(move |all| {
                    all.retain(|v| v.name != view.name);
                    all.push(view.clone());
                })]);
                if kept {
                    self.views = views;
                    self.view_name.clear();
                    self.say(format!("view \"{name}\" kept in {}", self.kept_where()), theme::ACCENT);
                }
            }
            Action::DeleteView(name) => {
                let mut views = self.views.clone();
                views.retain(|v| v.name != name);
                let gone = name.clone();
                if self.keep(vec![crate::casework::views_edit(move |all| all.retain(|v| v.name != gone))]) {
                    self.views = views;
                }
            }
            Action::OpenNotes => {
                // (what was typed and not saved the last time is still there: Esc closes the box, it does not throw it away)
                if !self.case_notes_unsaved() {
                    self.case_notes_edit = self.case_notes.clone();
                }
                self.notes_open = true;
            }
            Action::SaveNotes => {
                let text = self.case_notes_edit.trim_end().to_string();
                let value = if text.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(text.clone()) };
                if self.keep(vec![Change::Set(KEY_NOTES, value)]) {
                    self.case_notes = text;
                    self.notes_open = false;
                    self.say(format!("notes kept in {}", self.kept_where()), theme::ACCENT);
                }
            }
            Action::OpenAbout => self.about_open = !self.about_open,
            // (Esc, with a technique opened, closes the technique first)
            Action::OpenHost(None) if self.explorer.branch.is_some() => {
                self.explorer.branch = None;
                self.explorer.since = self.time;
            }
            Action::OpenHost(host) => {
                self.explorer.branch = None;
                self.explorer.host = host;
                self.explorer.since = self.time;
                self.view = View::Explorer;
            }
            Action::HostStep(by) => {
                if let Some(next) = self.explorer.step(by) {
                    self.explorer.branch = None;
                    self.explorer.host = Some(next);
                    self.explorer.since = self.time;
                }
            }
            Action::Copy(text, what) => {
                ctx.copy_text(text);
                self.say(format!("{what} copied"), theme::ACCENT);
            }
            Action::FocusSearch => self.focus_search = true,
            Action::FocusNotes => self.focus_notes = true,
            Action::Step(by) => self.step(by),
            Action::NextFlagged => self.next_flagged(1),
            Action::PrevFlagged => self.next_flagged(-1),
            Action::ToggleOrder => {
                self.by_score = !self.by_score;
                let grown = self.grown_from;
                self.refilter();
                self.grown_from = grown;
                self.scroll_to = self.selected_at.or(Some(0));
            }
        }
    }

    /// Sets the verdict and the notes of a row and writes its timeline. While a
    /// run is writing the timeline the mark is shown at once and kept, and put
    /// on its row when the run ends (`pay_owed`).
    pub(crate) fn mark_row(&mut self, row: u32, verdict: String, notes: String) {
        // (one writing of the timeline at a time: the one before ends first)
        self.mark_saved(true);
        {
            if self.busy() {
                let Some(what) = self.timeline.rows.get(row as usize).map(|r| r.cols[..data::BASE_COLUMNS].to_vec()) else { return };
                let nth = self.timeline.rows[..row as usize].iter().filter(|r| r.cols[..data::BASE_COLUMNS] == what[..]).count();
                self.owed.retain(|o| !(o.what == what && o.nth == nth));
                self.owed.push(Owed { what, nth, verdict: verdict.clone(), notes: notes.clone() });
                self.rows_mut().mark(row as usize, &verdict, &notes);
                self.say("a run is writing the timeline: the mark is kept, and written when the run ends", theme::AMBER);
                let grown = self.grown_from;
                self.refilter();
                self.grown_from = grown;
                return;
            }
                // without a case, the row goes back to the file it was read from
                let file = self.timeline.rows.get(row as usize).map(|r| r.file).unwrap_or(0);
                let target = self.loose.get(file as usize).cloned().or_else(|| self.timeline_path());
                // another program wrote the timeline since it was read (a run in a terminal,
                // --mark, agentc00pr): its rows are not written over, it is read again first
                let mut row = row;
                let mut read_again = false;
                if let Some(p) = target.as_ref().filter(|p| self.changed_on_disk(p)) {
                    match self.read_again_for(row, p) {
                        Ok(Some(at)) => {
                            row = at;
                            read_again = true;
                        }
                        Ok(None) => {
                            self.refilter();
                            self.say(crate::errors::FaramirError::UiMarkRowGone("another program changed the timeline: it was read again, and this row is not in it any more. Nothing was marked".into()).to_string(), theme::AMBER);
                            return;
                        }
                        Err(e) => {
                            self.say(crate::errors::FaramirError::UiTimelineUnreadable(format!("another program changed the timeline, and it could not be read again: {e}. Nothing was marked")).to_string(), theme::EMBER);
                            return;
                        }
                    }
                }
                self.rows_mut().mark(row as usize, &verdict, &notes);
                let file = self.timeline.rows.get(row as usize).map(|r| r.file).unwrap_or(0);
                let (path, only) = match self.loose.get(file as usize) {
                    Some(p) => (Some(p.clone()), Some(file)),
                    None => (self.timeline_path(), None),
                };
                let said = match (read_again, verdict.is_empty() && notes.is_empty()) {
                    (true, _) => ("another program had changed the timeline: it was read again, and the mark put on its row".to_string(), theme::AMBER),
                    (false, true) => ("mark cleared".to_string(), theme::ACCENT),
                    (false, false) => (format!("marked {verdict}").trim().to_string(), theme::ACCENT),
                };
                if let Some(path) = path {
                    if self.timeline.rows.len() < narrow_behind_from() {
                        let written = self.timeline.save_file(&path, only);
                        self.mark_written(written, said);
                    } else {
                        // A large timeline is written again by a thread behind the window (its
                        // file is hundreds of megabytes): the mark shows at once, and what
                        // became of the writing is said when it ends.
                        let (tx, rx) = std::sync::mpsc::channel();
                        let (t, wake) = (self.timeline.clone(), self.wake.clone());
                        let spawned = std::thread::Builder::new().name("faramir-saves".into()).spawn(move || {
                            let written = t.save_file(&path, only);
                            drop(t);
                            let _ = tx.send(written);
                            wake.request_repaint();
                        });
                        match spawned {
                            Ok(_) => self.saving = Some(SaveJob { rx, said }),
                            Err(e) => self.mark_written(Err(e), said),
                        }
                    }
                }
                let grown = self.grown_from;
                self.refilter();
                self.grown_from = grown;
        }
    }

    fn options_from_case_keep_edits(&mut self) {
        // a new case keeps what was typed; an open one starts from what it has
        if self.case.is_some() {
            self.options_from_case();
        }
    }

    /// `--ui-tour`: every few seconds the window goes to the next thing it has to
    /// show, and closes after the last.
    fn tour_step(&mut self, ctx: &egui::Context) {
        const STEP: f64 = 3.6;
        let Some(at) = self.tour else { return };
        ctx.request_repaint();
        // (the first thing shown has a little longer: the window is still opening)
        let now = ((self.time - 2.5).max(0.0) / STEP) as usize;
        if now < at || self.timeline.rows.is_empty() {
            return;
        }
        self.tour = Some(now + 1);
        // the host with the most flagged, and the technique of it with the most
        let host = data::by_host(&self.timeline, &self.shown).first().map(|h| h.0.clone());
        let technique = host.as_ref().and_then(|h| explorer::branches(&self.timeline, &self.shown, h, 1).first().map(|b| b.technique.clone()));
        self.demo = None;
        self.grown_from = self.time;
        self.explorer.since = self.time;
        match now {
            0 => self.view = View::Overview,
            1 => self.view = View::Chronicle,
            2 => {
                self.view = View::Explorer;
                self.explorer.host = None;
                self.explorer.branch = None;
            }
            3 => {
                self.view = View::Explorer;
                self.explorer.host = host;
            }
            4 => self.explorer.branch = technique,
            5 => {
                self.explorer.branch = None;
                self.explorer.host = None;
                self.view = View::Overview;
                self.demo = Some("carve".into());
            }
            6 => self.demo = Some("hunt".into()),
            7 => self.found = Some((self.time, self.timeline.states[4] as u64, self.timeline.states[3] as u64, self.timeline.rows.len() as u64)),
            _ => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
        }
    }

    /// The safeguard: when the window takes long to draw for long enough (a
    /// remote desktop, a machine busy reading images), what moves goes off on
    /// its own and the window says so; the switch at the bottom brings it back.
    fn safeguard(&mut self) {
        let now = std::time::Instant::now();
        let took = self.last_frame.replace(now).map(|t| now.duration_since(t).as_secs_f64());
        if !self.effects || self.shot.is_some() || self.bench.is_some() {
            self.slow_since = None;
            return;
        }
        if slow_for_long(took, self.time, &mut self.slow_since) {
            self.effects = false;
            self.calmed = true;
            self.say("the window was slow to draw: what moves is off. \"motion off\", bottom right, brings it back", theme::AMBER);
        }
    }

    /// `--ui-bench`: frames are drawn one after the other for a while, what each
    /// cost is kept, and the window says it and closes. True once it has.
    fn measure(&mut self, ctx: &egui::Context, ui_ms: f32) -> bool {
        let Some(b) = self.bench.as_mut() else { return false };
        // not before what opens has opened, nor while a run is going on
        if self.time < 2.5 || self.run.is_some() || self.reading_job.is_some() || self.narrowing.is_some() {
            ctx.request_repaint();
            return false;
        }
        let now = std::time::Instant::now();
        let started = *b.started.get_or_insert(now);
        if let Some(last) = b.last.replace(now) {
            b.gaps_ms.push(now.duration_since(last).as_secs_f32() * 1000.0);
            b.ui_ms.push(ui_ms);
        }
        if now.duration_since(started).as_secs_f64() < b.seconds {
            // the table moves under the measure, as a hand on the wheel would
            if self.view == View::Timeline && !self.shown.is_empty() {
                let n = (now.duration_since(started).as_secs_f64() * 220.0) as usize % self.shown.len();
                self.scroll_to = Some(n);
            }
            ctx.request_repaint();
            return false;
        }
        let stat = |v: &mut Vec<f32>| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let n = v.len().max(1);
            (v.iter().sum::<f32>() / n as f32, v.get(n / 2).copied().unwrap_or(0.0), v.get(n * 95 / 100).copied().unwrap_or(0.0), v.last().copied().unwrap_or(0.0))
        };
        let (gm, gh, g95, gw) = stat(&mut b.gaps_ms);
        let (um, uh, u95, uw) = stat(&mut b.ui_ms);
        println!(
            "[bench] {} · {} · motion {} · {} rows, {} shown · {} frames in {:.1} s",
            self.renderer,
            self.view.name(),
            if self.effects { "on" } else { "off" },
            self.timeline.rows.len(),
            self.shown.len(),
            b.gaps_ms.len(),
            b.seconds
        );
        println!("[bench] a frame, one after the other: {gm:.1} ms mean ({:.0} a second), half under {gh:.1}, 95 % under {g95:.1}, worst {gw:.1}", 1000.0 / gm.max(0.001));
        println!("[bench] of which building the interface: {um:.2} ms mean, half under {uh:.2}, 95 % under {u95:.2}, worst {uw:.2}");
        println!("[bench] opening the timeline {:.0} ms · narrowing its rows and working out the charts {:.1} ms", self.took_load_ms, self.took_filter_ms);
        self.bench = None;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        true
    }

    /// One frame.
    pub fn frame(&mut self, ui: &mut egui::Ui) {
        // what the thread that writes could not write is said here
        if let Some(e) = self.writer.said() {
            self.say(e, theme::EMBER);
        }
        let ctx = ui.ctx().clone();
        self.time = ctx.input(|i| i.time);
        self.poll_run();
        self.take_work(&ctx);
        self.look_inside_what_waits(&ctx);
        self.tour_step(&ctx);
        self.safeguard();
        let building = std::time::Instant::now();
        let mut actions: Vec<Action> = Vec::new();
        self.esc = ctx.input(|i| i.key_pressed(egui::Key::Escape)) && !egui::Popup::is_any_open(&ctx);
        // Esc stops the reading of a large timeline before it closes anything else
        if self.esc && self.reading_job.is_some() && !self.modal_open() {
            self.stop_reading();
            self.esc = false;
        }
        self.keys(&ctx, &mut actions);

        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        if !dropped.is_empty() {
            actions.push(Action::Queue(dropped));
        }
        if std::mem::take(&mut self.start_analyse) {
            actions.push(Action::Analyse);
        }
        if std::mem::take(&mut self.start_this_machine) {
            actions.push(Action::ThisMachine);
        }
        // (the rows it names are not there before a large timeline is read and narrowed)
        if let Some(n) = self.start_select.take_if(|_| !self.reading_job.is_some() && self.narrowing.is_none()) {
            if let Some(&row) = self.shown.get(n) {
                actions.push(Action::Select(Some(row)));
                if std::mem::take(&mut self.start_removal) {
                    actions.push(Action::AskRemoval(row));
                }
                if std::mem::take(&mut self.start_score) {
                    actions.push(Action::Score(row));
                }
                self.scroll_to = Some(n);
            }
        }
        if std::mem::take(&mut self.start_present) && !self.timeline.rows.is_empty() {
            actions.push(Action::Present);
        }

        fx::backdrop(ui.painter(), ui.max_rect(), self.time, self.effects, ctx.pointer_hover_pos());
        if self.present.is_some() && !self.timeline.rows.is_empty() {
            // the presentation has the window to itself
            present::show(self, ui, &mut actions);
        } else {
        views::header(self, ui, &mut actions);
        views::status(self, ui, &mut actions);
        if self.case_path.is_some() {
            views::evidence(self, ui, &mut actions);
        } else if !self.loose.is_empty() {
            views::timelines(self, ui, &mut actions);
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(Color32::TRANSPARENT).inner_margin(egui::Margin { left: 10, right: 16, top: 10, bottom: 8 })).show(ui, |ui| {
            let area = ui.max_rect();
            if self.case_path.is_none() && self.timeline.rows.is_empty() {
                views::welcome(self, ui, &mut actions);
            } else if self.timeline.rows.is_empty() {
                views::waiting(self, ui, &mut actions);
            } else {
                match self.view {
                    View::Overview => views::overview(self, ui, &mut actions),
                    View::Chronicle => chronicle::show(self, ui, &mut actions),
                    View::Explorer => explorer::show(self, ui, &mut actions),
                    View::Timeline => views::timeline(self, ui, &mut actions),
                }
            }
            // what faramir is doing, over what the case had
            views::rites(self, ui, area);
        });
        self.keep_or_restore_options();
        // (the rules are edited over the options: one dialog at a time)
        if self.options_open && !self.rules_open {
            views::options(self, &ctx, &mut actions);
        }
        if self.options_open && self.rules_open {
            views::rules(self, &ctx, &mut actions);
        }
        // (closed without saving in this frame: put back before any action of the frame runs)
        self.keep_or_restore_options();
        if self.removal.is_some() {
            views::removal(self, &ctx, &mut actions);
        }
        if self.score_row.is_some() {
            views::score(self, &ctx, &mut actions);
        }
        if self.notes_open {
            views::notes(self, &ctx, &mut actions);
        }
        if self.about_open {
            views::about(self, &ctx, &mut actions);
        }
        if self.agent.is_some() {
            self.agent_window(&ctx, &mut actions);
        }
        }
        let took = building.elapsed().as_secs_f32() * 1000.0;
        // (the first frames lay everything out for the first time: they say nothing of the others)
        if self.time > 1.0 {
            self.frame_ms = if self.frame_ms == 0.0 { took } else { self.frame_ms * 0.9 + took * 0.1 };
        }
        if self.measure(&ctx, took) {
            return;
        }
        // closing the window: the case remembers how it was left
        if ctx.input(|i| i.viewport().close_requested()) {
            self.closing();
        }
        views::overlays(self, &ctx);

        // what was asked for is done after the frame was drawn: one more frame shows it,
        // also when nothing moves (motion off draws only when something changes)
        if !actions.is_empty() {
            ctx.request_repaint();
        }
        for a in actions {
            self.do_action(a, &ctx);
        }
        self.was_typing = ctx.text_edit_focused();

        // a picture of the window, once what opens has opened
        if let Some(path) = self.shot.clone() {
            let ready = match self.shot_after {
                Some(after) => self.time > after,
                None => !self.busy() && !self.working() && self.time - self.grown_from > 1.6 && self.time > 1.8,
            };
            if !self.shot_asked && ready {
                self.shot_asked = true;
                let done = self.shot_done.clone();
                let ctx2 = ctx.clone();
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |image: Arc<egui::ColorImage>| {
                    let [w, h] = image.size;
                    if let Err(e) = image::save_buffer(&path, image.as_raw(), w as u32, h as u32, image::ExtendedColorType::Rgba8) {
                        eprintln!("{}: {e}", path.display());
                    }
                    done.store(true, Ordering::SeqCst);
                    ctx2.request_repaint();
                })));
            }
            if self.shot_done.load(Ordering::SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint();
        }

        // Things move thirty times a second; nothing moving, the window sleeps. What
        // moves on its own moves for somebody: not in a window that is not the one
        // in front, nor in one nobody has touched for a minute. (A window that shows
        // itself, is being measured or has its picture taken is watched by definition.)
        let watched = self.shot.is_some() || self.bench.is_some() || self.tour.is_some() || self.present.is_some() || self.demo.is_some();
        let (focused, touched) = ctx.input(|i| (i.focused, !i.events.is_empty() || i.pointer.is_moving()));
        if touched || self.last_touch > self.time {
            self.last_touch = self.time;
        }
        let for_somebody = watched || self.busy() || (focused && self.time - self.last_touch < IDLE_AFTER);
        if (self.effects || self.time - self.grown_from < 1.5) && for_somebody {
            // a GPU draws every frame the screen shows; the CPU, thirty a second
            if matches!(self.renderer.as_str(), "OpenGL" | "wgpu") {
                ctx.request_repaint();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(33));
            }
        } else if self.busy() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }
}

/// A measure of the window (`--ui-bench`).
struct Bench {
    seconds: f64,
    started: Option<std::time::Instant>,
    ui_ms: Vec<f32>,
    gaps_ms: Vec<f32>,
    last: Option<std::time::Instant>,
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.frame(ui);
    }
}

impl softwin::SoftApp for App {
    fn frame(&mut self, ui: &mut egui::Ui) {
        App::frame(self, ui);
    }
}

/// Shows a file in the file manager.
fn reveal(path: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(format!("/select,{}", path.display())).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg("-R").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(dir) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
        }
    }
}

/// The rows named from outside (`--ui-event`, `--ui-events-file`) that no row
/// of the timeline answers, said: how many of how many, and the first of them
/// as they were named. None when every one of them was found.
pub(crate) fn named_not_found(named: &[agent::Named], timeline: &Timeline) -> Option<String> {
    let missing: Vec<&agent::Named> = named.iter().filter(|n| !timeline.rows.iter().any(|r| n.answers(r))).collect();
    if missing.is_empty() {
        return None;
    }
    let said = |n: &agent::Named| {
        let time = n.time.map(|t| data::format_time(t, true)).unwrap_or_default();
        [time.as_str(), n.host.as_str(), n.artifact.as_str(), n.command.chars().take(50).collect::<String>().as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · ")
    };
    let first: Vec<String> = missing.iter().take(2).map(|n| said(n)).collect();
    let more = if missing.len() > first.len() { format!(" and {} more", missing.len() - first.len()) } else { String::new() };
    let what = if missing.len() == named.len() { "none of them is shown. The timeline was written again since they were picked, or they are rows of another timeline. \"named\", over the table, or Esc, brings every row back" } else { "the others are shown" };
    Some(format!("{} of the {} named {} not found ({}{more}): {what}", missing.len(), views::plural(named.len() as u64, "row"), if missing.len() == 1 { "was" } else { "were" }, first.join("; ")))
}

/// What became of the marks made while a run went on, for the line that says
/// the run has ended; nothing when there were none.
fn owed_said(paid: usize, gone: &[String]) -> Option<String> {
    let written = (paid > 0).then(|| format!("{} made meanwhile written", views::plural(paid as u64, "mark")));
    let lost = (!gone.is_empty()).then(|| crate::errors::FaramirError::UiMarkRowGone(format!("{} made meanwhile not written, the run no longer has {}: {}", views::plural(gone.len() as u64, "mark"), if gone.len() == 1 { "its row" } else { "their rows" }, gone.join("; "))).to_string());
    match (written, lost) {
        (Some(w), Some(l)) => Some(format!("{w} · {l}")),
        (w, l) => w.or(l),
    }
}

/// A file as it is on disk: when it was last written, and its length.
type Stamp = (Option<std::time::SystemTime>, u64);

fn stamp_of(file: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(file).ok()?;
    Some((m.modified().ok(), m.len()))
}

/// Where a row is in a timeline read again: the first row with the same
/// first 14 columns (what the row is; the hunt and the marks come after them).
fn place_of(timeline: &Timeline, what: &[String]) -> Option<u32> {
    timeline.rows.iter().position(|r| r.cols[..data::BASE_COLUMNS] == *what).map(|n| n as u32)
}

use crate::casework::read_views;
#[cfg(test)]
use crate::casework::views_to_write;

fn window_options(renderer: eframe::Renderer, cpu: bool, shot: bool) -> eframe::NativeOptions {
    let mut wgpu_options = eframe::egui_wgpu::WgpuConfiguration::default();
    if cpu {
        if let eframe::egui_wgpu::WgpuSetup::CreateNew(setup) = &mut wgpu_options.wgpu_setup {
            setup.native_adapter_selector = Some(Arc::new(|adapters: &[eframe::wgpu::Adapter], _surface: Option<&eframe::wgpu::Surface<'_>>| {
                adapters.iter().find(|a| a.get_info().device_type == eframe::wgpu::DeviceType::Cpu).or_else(|| adapters.first()).cloned().ok_or_else(|| "no wgpu adapter at all".to_string())
            }));
        }
    }
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("Faramir {}", env!("CARGO_PKG_VERSION")))
            .with_inner_size(if shot { [1500.0, 940.0] } else { [1480.0, 920.0] })
            .with_min_inner_size([1040.0, 660.0])
            .with_drag_and_drop(true)
            .with_icon(logo::window_icon())
            .with_app_id("faramir"),
        centered: true,
        renderer,
        wgpu_options,
        ..Default::default()
    }
}

/// Opens the window and stays in it until it is closed.
///
/// What draws it when nothing is asked for: OpenGL, unless this is a remote
/// desktop session or the only display adapter is the basic one (a server, a VM
/// without a GPU driver). There OpenGL and Direct3D are the CPU emulating a GPU,
/// and the window is drawn by the CPU outright (`softwin`), which is several
/// times quicker over a remote desktop. The same when OpenGL cannot open it.
/// Read by a faramir started again by [`on_cpu_again`]: the renderer to
/// use when `--ui-renderer` is not given. Anyone can set it too.
pub const RENDERER_ENV: &str = "FARAMIR_UI_RENDERER";
/// Set for the process [`on_cpu_again`] starts: it says why the CPU draws,
/// and that this process must not start itself again.
pub const FELL_BACK_ENV: &str = "FARAMIR_UI_FELL_BACK";

/// OpenGL did not open the window: what happens next.
///
/// - `asked_for_opengl`: `--ui-renderer glow` was given, so nothing else is
///   tried.
/// - `window_made`: the window was already there when it failed (the failure
///   is not that OpenGL is missing; starting again would open a second
///   window after the analyst saw the first).
/// - `fell_back`: this process is itself the one started again on the CPU.
///
/// Ok: the one line said before faramir starts again drawn by the CPU.
/// Err: what the command ends with.
pub(crate) fn after_opengl_failed(error: &str, asked_for_opengl: bool, window_made: bool, fell_back: bool) -> Result<String, String> {
    if asked_for_opengl {
        return Err(format!("OpenGL could not open the window ({error}), and `--ui-renderer glow` asks for OpenGL alone. Leave the option out, or give `--ui-renderer software`, and the CPU draws it"));
    }
    if window_made {
        return Err(format!("the window drawn by OpenGL ended with an error: {error}. `--ui-renderer software` draws it with the CPU"));
    }
    if fell_back {
        return Err(format!("OpenGL could not open the window ({error}) in a faramir that was already started again to draw with the CPU: it is not started a third time. `--ui-renderer software` asks for the CPU by name"));
    }
    Ok(format!("OpenGL could not open the window ({error}): faramir starts again drawn by the CPU (its own rasteriser; `--ui-renderer software` asks for it from the start)"))
}

/// The same command once more, drawn by the CPU. A process has one window
/// system loop for its whole life (winit refuses a second one), and
/// OpenGL's attempt made it: the CPU's window cannot open in this process
/// after that, so it opens in a new one of the same command, with the
/// renderer said through the environment. That one cannot fall back again.
pub(crate) fn on_cpu_again(exe: &std::path::Path, args: &[std::ffi::OsString]) -> std::process::Command {
    let mut c = std::process::Command::new(exe);
    c.args(args).env(RENDERER_ENV, "software").env(FELL_BACK_ENV, "1");
    c
}

/// The renderer asked for: `--ui-renderer`, or else what the environment
/// says ([`RENDERER_ENV`]), lower case; empty when nothing is asked.
pub(crate) fn renderer_asked(option: Option<&str>, env: Option<&str>) -> String {
    option.or(env).unwrap_or("").trim().to_ascii_lowercase()
}

/// Opens the window and stays until it closes. Ok: the code the command
/// ends with (0, or the code of the faramir started again on the CPU when
/// OpenGL could not open the window).
pub fn run(start: StartOptions) -> Result<i32, String> {
    let shot = start.shot.is_some();
    size_threads();
    let fell_back = std::env::var_os(FELL_BACK_ENV).is_some();
    let software = |why: &str, mut start: StartOptions| {
        start.on_cpu = true;
        let ctx = egui::Context::default();
        let name = format!("the CPU ({}, {why})", softwin::simd_name());
        let app = App::new(&ctx, name, start);
        softwin::run(window_options(eframe::Renderer::Glow, false, shot).viewport, ctx, app).map(|()| 0)
    };
    // (whether the window was made before a failure: the app is built when it is)
    let made = std::rc::Rc::new(std::cell::Cell::new(false));
    let gpu = |renderer: eframe::Renderer, cpu: bool, name: String, start: StartOptions| {
        let made = made.clone();
        eframe::run_native(
            "Faramir",
            window_options(renderer, cpu, shot),
            Box::new(move |cc| {
                made.set(true);
                Ok(Box::new(App::new(&cc.egui_ctx, name, start)))
            }),
        )
        .map(|()| 0)
        .map_err(|e| e.to_string())
    };
    let asked = renderer_asked(start.renderer.as_deref(), std::env::var(RENDERER_ENV).ok().as_deref());
    // OpenGL failed: the same command again on the CPU, and its exit code is this one's
    let again = |error: String, asked_for_opengl: bool| -> Result<i32, String> {
        let line = after_opengl_failed(&error, asked_for_opengl, made.get(), fell_back)?;
        eprintln!("{line}");
        let restart = |why: String| crate::errors::FaramirError::UiRestartFailed(why).to_string();
        let exe = std::env::current_exe().map_err(|e| restart(format!("faramir could not find its own program to start again on the CPU ({e}). `--ui-renderer software` draws the window with the CPU from the start")))?;
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        let ended = on_cpu_again(&exe, &args).status().map_err(|e| restart(format!("{} could not be started again on the CPU ({e}). `--ui-renderer software` draws the window with the CPU from the start", exe.display())))?;
        // (ended by a signal: no code to pass on)
        Ok(ended.code().unwrap_or(1))
    };
    match asked.as_str() {
        "glow" | "opengl" => gpu(eframe::Renderer::Glow, false, "OpenGL".to_string(), start).or_else(|e| again(e, true)),
        "wgpu" => gpu(eframe::Renderer::Wgpu, false, "wgpu".to_string(), start),
        "wgpu-cpu" => gpu(eframe::Renderer::Wgpu, true, "wgpu on the CPU".to_string(), start),
        "software" | "soft" | "cpu" => software(if fell_back { "OpenGL could not open the window" } else { "asked for" }, start),
        "picture" => picture(start).map(|()| 0),
        "" => {
            let (on_cpu, why) = softwin::should_draw_on_cpu();
            if on_cpu {
                return software(&why, start);
            }
            gpu(eframe::Renderer::Glow, false, "OpenGL".to_string(), start).or_else(|e| again(e, false))
        }
        other => Err(format!("--ui-renderer '{other}': glow, software, wgpu, wgpu-cpu or picture")),
    }
}

#[cfg(test)]
mod renderer_tests {
    use super::*;

    #[test]
    fn when_opengl_cannot_open_the_window_faramir_starts_again_on_the_cpu() {
        // nothing asked, no window yet: one line, and the CPU
        let line = after_opengl_failed("no suitable GL config", false, false, false).unwrap();
        assert!(line.starts_with("OpenGL could not open the window (no suitable GL config): faramir starts again drawn by the CPU"), "{line}");
        assert!(!line.contains('\n'), "one line");
        // OpenGL asked for by name: nothing else is tried
        let e = after_opengl_failed("no suitable GL config", true, false, false).unwrap_err();
        assert!(e.contains("asks for OpenGL alone") && e.contains("--ui-renderer software"), "{e}");
        // the window was there when it failed: not a missing OpenGL, no second window
        let e = after_opengl_failed("context lost", false, true, false).unwrap_err();
        assert!(e.starts_with("the window drawn by OpenGL ended with an error: context lost"), "{e}");
        // a faramir that was itself started again does not start a third
        let e = after_opengl_failed("no suitable GL config", false, false, true).unwrap_err();
        assert!(e.contains("not started a third time"), "{e}");
    }

    #[test]
    fn the_command_started_again_is_the_same_with_the_cpu_asked_for_and_cannot_loop() {
        let args: Vec<std::ffi::OsString> = ["--ui", "--case", "lab one.faramir", "--ui-view", "timeline"].iter().map(Into::into).collect();
        let c = on_cpu_again(std::path::Path::new("/opt/faramir"), &args);
        assert_eq!(c.get_program(), "/opt/faramir");
        assert_eq!(c.get_args().collect::<Vec<_>>(), args.iter().map(|a| a.as_os_str()).collect::<Vec<_>>(), "the same arguments, each one whole");
        let envs: Vec<(String, Option<String>)> = c.get_envs().map(|(k, v)| (k.to_string_lossy().to_string(), v.map(|v| v.to_string_lossy().to_string()))).collect();
        assert_eq!(envs, [("FARAMIR_UI_FELL_BACK".to_string(), Some("1".to_string())), ("FARAMIR_UI_RENDERER".to_string(), Some("software".to_string()))]);
        // what the new process reads: the CPU, so OpenGL is not tried again in it
        assert_eq!(renderer_asked(None, Some("software")), "software");
        // the option, when given, is what counts; nothing asked is nothing
        assert_eq!(renderer_asked(Some(" Glow "), Some("software")), "glow");
        assert_eq!(renderer_asked(None, None), "");
    }

    #[test]
    fn the_size_of_a_picture_is_pixels_and_a_scale() {
        assert_eq!(picture_size("1280x720"), Ok((1280, 720, 1.0)));
        assert_eq!(picture_size(" 3840X2160@2 "), Ok((3840, 2160, 2.0)));
        assert_eq!(picture_size("1500x940@1.5"), Ok((1500, 940, 1.5)));
        for wrong in ["", "1280", "1280x", "x720", "1280x720@", "1280x720@0", "1280x720@9", "100x100", "99999x720", "wide x tall", "1280x720x2"] {
            let e = picture_size(wrong).unwrap_err();
            assert!(e.contains("--ui-size") && e.contains("3840x2160@2"), "{wrong}: {e}");
        }
    }
}

/// What `--ui-size` asks for: `WIDTHxHEIGHT` in pixels, and `@SCALE` after
/// it for how many pixels a point is (1 when not given). `1280x720`,
/// `3840x2160@2`.
pub fn picture_size(asked: &str) -> Result<(u32, u32, f32), String> {
    let wrong = || format!("--ui-size '{asked}': WIDTHxHEIGHT in pixels, with @SCALE after it if wanted: `1280x720`, `3840x2160@2`. Width 320 to 16384, height 240 to 16384, scale 0.5 to 4");
    let (size, scale) = match asked.trim().split_once('@') {
        Some((size, scale)) => (size, scale.trim().parse::<f32>().map_err(|_| wrong())?),
        None => (asked.trim(), 1.0),
    };
    let (w, h) = size.split_once(['x', 'X']).ok_or_else(wrong)?;
    let (w, h) = (w.trim().parse::<u32>().map_err(|_| wrong())?, h.trim().parse::<u32>().map_err(|_| wrong())?);
    if !(320..=16384).contains(&w) || !(240..=16384).contains(&h) || !(0.5..=4.0).contains(&scale) {
        return Err(wrong());
    }
    Ok((w, h, scale))
}

/// The window with no screen at all (`--ui-renderer picture`): the same frames,
/// drawn by the CPU into memory, until the picture `--ui-shot` asks for is
/// written. For a server with no display, a build machine, a sandbox: wherever
/// a window cannot open and a picture of it is still wanted. Nothing is
/// written to the case (a window that closes keeps how it was left; this one
/// was never a window).
pub(crate) fn picture(mut start: StartOptions) -> Result<(), String> {
    use softwin::soft::{BufferMutRef, ColorFieldOrder, EguiSoftwareRender};
    if start.shot.is_none() {
        return Err("--ui-renderer picture opens no window: it needs --ui-shot <PNG> to have something to do".to_string());
    }
    start.on_cpu = true;
    size_threads();
    let (w, h, scale) = start.size.unwrap_or((1500, 940, 1.0));
    let (w, h) = (w as usize, h as usize);
    // (the window is laid out in points: the pixels divided by the scale)
    let size = egui::vec2(w as f32 / scale, h as f32 / scale);
    let ctx = egui::Context::default();
    let mut app = App::new(&ctx, format!("the CPU, no screen ({})", softwin::simd_name()), start);
    let mut render = EguiSoftwareRender::new(ColorFieldOrder::Rgba);
    let fill = theme::BG_DEEP;
    let mut pixels = vec![[fill.r(), fill.g(), fill.b(), 255]; w * h];
    let began = std::time::Instant::now();
    loop {
        let area = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), size);
        let mut raw = egui::RawInput { screen_rect: Some(area), time: Some(began.elapsed().as_secs_f64()), focused: true, ..Default::default() };
        let info = raw.viewports.entry(egui::ViewportId::ROOT).or_default();
        info.native_pixels_per_point = Some(scale);
        info.inner_rect = Some(area);
        info.focused = Some(true);
        let mut out = ctx.run_ui(raw, |ui| app.frame(ui));
        let mut textures = std::mem::take(&mut out.textures_delta);
        let prims = ctx.tessellate(std::mem::take(&mut out.shapes), out.pixels_per_point);
        {
            let mut target = BufferMutRef::new(&mut pixels, w, h);
            render.render(&mut target, &prims, &textures, out.pixels_per_point);
        }
        // the rasteriser read the texture changes without taking them: they are done with
        textures.clear();
        let mut close = false;
        if let Some(vo) = out.viewport_output.remove(&egui::ViewportId::ROOT) {
            for command in vo.commands {
                match command {
                    egui::ViewportCommand::Screenshot(callback) => {
                        let rgba: Vec<u8> = pixels.iter().flat_map(|p| [p[0], p[1], p[2], 255]).collect();
                        callback.complete(Arc::new(egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba)));
                    }
                    egui::ViewportCommand::Close => close = true,
                    _ => {}
                }
            }
        }
        if close {
            return Ok(());
        }
        if began.elapsed() > std::time::Duration::from_secs(900) {
            return Err("the picture was not taken in fifteen minutes: what was opening did not end".to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(16));
    }
}

#[cfg(test)]
mod kept_tests {
    use super::*;

    #[test]
    fn what_a_run_found_under_a_piece_is_said_in_a_line_and_what_it_left_out_with_why() {
        let v = serde_json::json!({"event": "inventory", "evidence": "D:\\intake", "images": ["a.E01", "b.vmdk"], "archives": ["t.zip"], "folders": [], "files": [],
            "left_out": [{"name": "old.7z", "why": "7z is not opened"}], "truncated": null});
        let i = Inventory::of(&v);
        assert_eq!(i.line, "2 disk images · 1 package · 1 left out");
        assert_eq!(i.left_out, vec![("old.7z".to_string(), "7z is not opened".to_string())]);
        assert_eq!(i.pieces, vec![("disk image", "a.E01".to_string()), ("disk image", "b.vmdk".to_string()), ("package", "t.zip".to_string())]);
        let folder = Inventory::of(&serde_json::json!({"folders": ["D:\\intake\\host7"], "files": ["NTUSER.DAT"]}));
        assert_eq!(folder.pieces, vec![("folder", "host7".to_string()), ("file", "NTUSER.DAT".to_string())]);
        assert!(i.tip().contains("left out: old.7z (7z is not opened)"), "{}", i.tip());
        assert_eq!(Inventory::of(&serde_json::json!({"event": "inventory"})).line, "nothing faramir reads");
        // what waits is counted by what was found under it, before anything is read
        let queued = vec![Queued { path: "D:\\intake".into(), is_dir: true }, Queued { path: "D:\\one.E01".into(), is_dir: false }, Queued { path: "D:\\empty".into(), is_dir: true }];
        let mut known: HashMap<String, Inventory> = HashMap::new();
        assert_eq!((found_under(&queued, &known), waiting_pieces(&queued, &known)), ((Vec::new(), 0), 3), "nothing looked into yet: each thing given is one");
        known.insert("D:\\intake".into(), i.clone());
        known.insert("D:\\empty".into(), Inventory::of(&serde_json::json!({"event": "inventory", "left_out": [{"name": "x.7z", "why": "not opened"}]})));
        let (pieces, left_out) = found_under(&queued, &known);
        assert_eq!(pieces, i.pieces);
        assert_eq!(left_out, i.left_out.len() + 1);
        assert_eq!(waiting_pieces(&queued, &known), i.pieces.len() + 2);
        let cut = Inventory::of(&serde_json::json!({"folders": ["x"], "truncated": "more than 200,000 files"}));
        assert!(cut.tip().contains("not walked whole: more than 200,000 files"), "{}", cut.tip());
    }

    /// One view this faramir cannot read does not empty the list, and is written
    /// back as it was with the others.
    #[test]
    fn a_view_that_cannot_be_read_does_not_take_the_others_with_it() {
        let good = SavedView { name: "mine".into(), filter: Filter::flagged(), by_score: true, ..Default::default() };
        let odd = serde_json::json!({ "name": 7, "filter": "of another version" });
        let saved = serde_json::json!([serde_json::to_value(&good).unwrap(), odd.clone()]);
        let (views, unread) = read_views(Some(&saved));
        assert_eq!(views, vec![good.clone()]);
        assert_eq!(unread, vec![odd.clone()]);
        // written back: the view of the window, then the one it could not read
        let written = views_to_write(&views, &unread);
        assert_eq!(read_views(Some(&written)), (vec![good], vec![odd]));
        // nothing saved, and something that is not a list
        assert_eq!(read_views(None), (Vec::new(), Vec::new()));
        let (views, unread) = read_views(Some(&serde_json::json!("broken")));
        assert!(views.is_empty() && unread.len() == 1);
    }

    /// A row is found again in a timeline another program rewrote by what it
    /// is, wherever it is now and whatever was marked on it meanwhile.
    #[test]
    fn a_row_is_found_again_in_a_timeline_read_again() {
        let row = |host: &str, cmd: &str| data::Row::from_fields("2026-01-01 00:00:00", host, "windows:persistence:registry_run_key", cmd, "candidate", "30");
        let before = Timeline::from_rows(vec![row("A", "a.exe"), row("B", "b.exe")]);
        let what = before.rows.iter().find(|r| r.cols[data::col::COMMAND] == "b.exe").unwrap().cols[..data::BASE_COLUMNS].to_vec();
        let mut after = Timeline::from_rows(vec![row("0", "new.exe"), row("B", "b.exe"), row("A", "a.exe")]);
        let at = place_of(&after, &what).expect("the row is still there");
        assert_eq!(after.rows[at as usize].cols[data::col::COMMAND], "b.exe");
        // a mark made meanwhile by the other program does not hide the row
        after.mark(at as usize, "confirmed", "seen");
        assert_eq!(place_of(&after, &what), Some(at));
        assert_eq!(place_of(&Timeline::from_rows(vec![row("A", "a.exe")]), &what), None);
    }

    #[test]
    fn a_file_that_was_written_again_has_another_stamp() {
        let dir = std::env::temp_dir().join(format!("faramir-stamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("t.csv");
        std::fs::write(&f, "one").unwrap();
        let then = stamp_of(&f).unwrap();
        assert_eq!(stamp_of(&f).unwrap(), then);
        std::fs::write(&f, "one and more").unwrap();
        assert_ne!(stamp_of(&f).unwrap(), then);
        assert_eq!(stamp_of(&dir.join("none.csv")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
