//! What the window shows while faramir reads evidence: the techniques as
//! tiles that light up as each is read, with the rows it gave; a bar where
//! there is a total to fill (the techniques of a host, the volumes of an
//! image); and the last things the run said it was doing.
//!
//! The state is made of the `step` and `technique` lines of
//! `--progress-json` and of nothing else: what is drawn is what was said.

use std::collections::{BTreeMap, VecDeque};

use egui::{pos2, vec2, Align2, Color32, Painter, Rect, Stroke};

use super::fx;
use super::theme::{self, tint};

/// How many of the last things said are kept.
const KEPT: usize = 60;

/// A technique of the evidence being read.
#[derive(Debug, Clone, PartialEq)]
pub struct Tile {
    /// As the timeline names it: `windows_service`, `systemd:service`.
    pub technique: String,
    pub os: String,
    pub rows: u64,
    pub state: TileState,
    /// When it was read, on the window's clock.
    pub lit_at: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileState {
    /// Not read yet.
    Pending,
    Read,
    /// The evidence has nothing it could be read from (no registry hive).
    NotThere,
}

impl Tile {
    /// The name as the explorer writes it: `windows service`, `systemd · service`.
    pub fn name(&self) -> String {
        self.technique.replace(':', " · ").replace('_', " ")
    }
}

/// One thing the run said it was doing.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub at: f64,
    /// The file name of the piece it was said of.
    pub piece: String,
    pub phase: String,
    pub text: String,
}

/// What is known of the reading of one piece of evidence.
#[derive(Debug, Clone, Default, PartialEq)]
struct Piece {
    tiles: Vec<Tile>,
    /// Techniques read, of the ones to read.
    done: u64,
    of: u64,
    /// The volume or shadow copy being copied out, of how many.
    volume: Option<(u64, u64)>,
    finished: bool,
}

/// The reading of a run, piece by piece.
#[derive(Debug, Clone, Default)]
pub struct Reading {
    pieces: BTreeMap<String, Piece>,
    pub said: VecDeque<Line>,
}

fn file_name(path: &str) -> String {
    std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path.to_string())
}

impl Reading {
    /// Takes one line of `--progress-json`. Lines that say nothing of a reading are left alone.
    pub fn apply(&mut self, v: &serde_json::Value, now: f64) {
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("");
        let n = |k: &str| v.get(k).and_then(|x| x.as_u64());
        let evidence = s("evidence").to_string();
        match s("event") {
            "target_start" => {
                self.pieces.entry(evidence).or_default();
            }
            "step" => {
                let piece = self.pieces.entry(evidence.clone()).or_default();
                // (the hives searched for deleted keys are counted too, but inside a technique: they are a line, not the measure)
                if let (Some(nth), Some(of), true) = (n("n"), n("of"), s("phase") != "deleted_registry") {
                    piece.volume = Some((nth, of));
                }
                self.say(now, &evidence, s("phase"), s("detail"));
            }
            "technique" => {
                let (name, os, rows) = (s("technique"), s("os"), n("rows").unwrap_or(0));
                let carved = s("pass") == "carved";
                let piece = self.pieces.entry(evidence.clone()).or_default();
                // the catalogue of Windows is known before any of it is read: its tiles wait, dark
                if os == "windows" && !piece.tiles.iter().any(|t| t.os == "windows") {
                    piece.tiles.extend(crate::windows::techniques::TechniqueId::ALL.iter().map(|id| Tile { technique: crate::windows::technique_slug(id.label()), os: "windows".into(), rows: 0, state: TileState::Pending, lit_at: 0.0 }));
                }
                match piece.tiles.iter_mut().find(|t| t.technique == name && t.os == os) {
                    Some(t) => {
                        t.rows += rows;
                        if t.state != TileState::Read || rows > 0 {
                            t.lit_at = now;
                        }
                        t.state = TileState::Read;
                    }
                    None => piece.tiles.push(Tile { technique: name.to_string(), os: os.to_string(), rows, state: TileState::Read, lit_at: now }),
                }
                if !carved {
                    piece.done = n("done").unwrap_or(piece.done);
                    piece.of = n("of").unwrap_or(piece.of);
                    // the last of them read: what is still dark had nothing to be read from
                    if os == "windows" && piece.of > 0 && piece.done >= piece.of {
                        for t in piece.tiles.iter_mut().filter(|t| t.os == "windows" && t.state == TileState::Pending) {
                            t.state = TileState::NotThere;
                        }
                    }
                }
                if rows > 0 {
                    let text = format!("{}: {}{}", name.replace(':', " · ").replace('_', " "), super::views::plural(rows, "row"), if carved { " from carved hives" } else { "" });
                    self.say(now, &evidence, "technique", &text);
                }
            }
            "target_done" | "evidence_done" => {
                if let Some(p) = self.pieces.get_mut(&evidence) {
                    p.finished = true;
                    p.volume = None;
                }
            }
            _ => {}
        }
    }

    fn say(&mut self, at: f64, evidence: &str, phase: &str, text: &str) {
        self.said.push_back(Line { at, piece: file_name(evidence), phase: phase.to_string(), text: text.to_string() });
        while self.said.len() > KEPT {
            self.said.pop_front();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty() && self.said.is_empty()
    }

    /// The tiles of every piece as one set: a technique read on two hosts is
    /// one tile with the rows of both, read when any of them has read it.
    pub fn tiles(&self) -> Vec<Tile> {
        let mut all: Vec<Tile> = Vec::new();
        for piece in self.pieces.values() {
            for t in &piece.tiles {
                match all.iter_mut().find(|a| a.technique == t.technique && a.os == t.os) {
                    Some(a) => {
                        a.rows += t.rows;
                        a.lit_at = a.lit_at.max(t.lit_at);
                        a.state = match (a.state, t.state) {
                            (TileState::Read, _) | (_, TileState::Read) => TileState::Read,
                            (TileState::Pending, _) | (_, TileState::Pending) => TileState::Pending,
                            _ => TileState::NotThere,
                        };
                    }
                    None => all.push(t.clone()),
                }
            }
        }
        all
    }

    /// The rows the techniques read so far gave.
    pub fn rows(&self) -> u64 {
        self.pieces.values().flat_map(|p| p.tiles.iter()).map(|t| t.rows).sum()
    }

    /// What there is a total of, and how much of it is done: the techniques
    /// of the pieces being read, or before any is read the volumes of the
    /// images being copied out. `None` when the run has said no total.
    pub fn measure(&self) -> Option<(u64, u64, &'static str)> {
        let open: Vec<&Piece> = self.pieces.values().filter(|p| !p.finished).collect();
        let (done, of) = open.iter().filter(|p| p.of > 0).fold((0, 0), |a, p| (a.0 + p.done.min(p.of), a.1 + p.of));
        if of > 0 {
            return Some((done, of, "techniques read"));
        }
        // (a volume being copied is not copied yet: the one before it is)
        let (nth, of) = open.iter().filter_map(|p| p.volume).fold((0, 0), |a, v| (a.0 + v.0.saturating_sub(1), a.1 + v.1));
        (of > 0).then_some((nth, of, "volumes and shadow copies copied out"))
    }

    /// A reading that goes on by the clock alone, for `--ui-demo read`: an
    /// image opened, its volumes copied out, then the techniques one by one.
    pub fn demo(time: f64) -> Reading {
        let mut r = Reading::default();
        let all = crate::windows::techniques::TechniqueId::ALL;
        let round = 6.0 + all.len() as f64 * 0.16 + 3.0;
        let t = time % round;
        let ev = "disk.E01";
        let step = |phase: &str, detail: &str| serde_json::json!({"event": "step", "evidence": ev, "phase": phase, "detail": detail});
        let script: [(f64, serde_json::Value); 9] = [
            (0.0, serde_json::json!({"event": "target_start", "evidence": ev})),
            (0.2, step("opening", "disk.E01: reading its format, partition table, volumes and shadow copies")),
            (1.0, step("image", "EWF image of 60.00 GB, 2 volumes")),
            (1.4, serde_json::json!({"event": "step", "evidence": ev, "phase": "volume", "n": 1, "of": 3, "detail": "partition 2 (NTFS, 59.40 GB): copying out hives, tasks, startup folders, event logs and browser profiles"})),
            (2.6, step("gone_files", "partition 2: reading $MFT, folder indexes, change journal and $LogFile for persistence files that are gone")),
            (3.6, serde_json::json!({"event": "step", "evidence": ev, "phase": "shadow_copy", "n": 2, "of": 3, "detail": "shadow copy 1 of partition 2 (taken 2026-10-28 03:00:12 UTC): copying out what it had then"})),
            (4.6, serde_json::json!({"event": "step", "evidence": ev, "phase": "shadow_copy", "n": 3, "of": 3, "detail": "shadow copy 2 of partition 2 (taken 2026-11-02 03:00:09 UTC): copying out what it had then"})),
            (5.6, step("host", "Windows host WS01: 9 hives to read")),
            (round - 2.6, step("event_logs", "reading the event logs for services, tasks and WMI subscriptions installed and no longer there")),
        ];
        let mut lines: Vec<(f64, serde_json::Value)> = script.into_iter().collect();
        for (i, id) in all.iter().enumerate() {
            let rows = match (fx::noise(i as u32, 71) * 9.0) as u32 {
                0 => (fx::noise(i as u32, 72) * 40.0) as u64 + 6,
                1 | 2 => (fx::noise(i as u32, 73) * 9.0) as u64 + 1,
                _ => 0,
            };
            lines.push((6.0 + i as f64 * 0.16, serde_json::json!({"event": "technique", "evidence": ev, "os": "windows", "technique": crate::windows::technique_slug(id.label()), "rows": rows, "done": i + 1, "of": all.len()})));
        }
        lines.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (at, line) in lines.iter().filter(|(at, _)| *at <= t) {
            r.apply(line, time - (t - at));
        }
        r
    }
}

/// What the picture is drawn of.
pub struct Shown<'a> {
    pub reading: &'a Reading,
    /// The pieces being read, and the count of the ones done and of all.
    pub names: String,
    pub pieces: (usize, usize),
    /// Seconds since the run started.
    pub elapsed: f64,
    /// Why the run is held back, when it is.
    pub waiting: Option<&'a str>,
    /// What the run found under the evidence it was given, shown first.
    pub found: Option<Found<'a>>,
}

/// What a run found under the evidence it was given: each piece with its
/// kind, how many things it left out, and when it said so.
pub struct Found<'a> {
    pub pieces: &'a [(&'static str, String)],
    pub left_out: usize,
    pub since: f64,
}

impl Found<'_> {
    /// The seconds the list stays: longer for a longer list, never long.
    pub fn stays(&self) -> f64 {
        (2.4 + 0.3 * self.pieces.len() as f64).clamp(3.6, 6.5)
    }

    /// `5 disk images · 1 package`, in the order the kinds are read.
    pub fn line(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        for kind in ["disk image", "package", "folder", "file"] {
            let n = self.pieces.iter().filter(|(k, _)| *k == kind).count() as u64;
            if n > 0 {
                parts.push(super::views::plural(n, kind));
            }
        }
        if self.left_out > 0 {
            parts.push(format!("{} left out", self.left_out));
        }
        parts.join("  ·  ")
    }
}

pub(super) fn kind_color(kind: &str) -> egui::Color32 {
    match kind {
        "disk image" => theme::ACCENT,
        "package" => theme::GOLD,
        "folder" => theme::STEEL,
        _ => theme::SILVER,
    }
}

/// What was found under the evidence, as a list: each piece on its line with
/// its kind, one after the other.
fn found_picture(p: &Painter, field: Rect, found: &Found, time: f64, fade: f32) {
    let t = (time - found.since).max(0.0);
    // (it leaves in its last instants, for the techniques)
    let fade = fade * ((found.stays() - t) / 0.45).clamp(0.0, 1.0) as f32;
    let top = field.top() + 6.0;
    p.text(pos2(field.center().x, top + 8.0), Align2::CENTER_CENTER, "F O U N D   I N   W H A T   Y O U   G A V E", theme::display(12.5), tint(theme::GOLD, fade));
    p.text(pos2(field.center().x, top + 32.0), Align2::CENTER_CENTER, found.line(), theme::font(15.0), tint(theme::TEXT, fade));
    let list = Rect::from_min_max(pos2(field.left(), top + 56.0), field.right_bottom());
    let line = 27.0;
    let fit = ((list.height() / line).floor() as usize).max(1);
    let n = found.pieces.len();
    let cols = n.div_ceil(fit).clamp(1, 3);
    let per = n.div_ceil(cols).min(fit);
    let w = (list.width() / cols as f32).min(430.0);
    let left = list.center().x - w * cols as f32 * 0.5;
    let shown = (per * cols).min(n);
    for (i, (kind, name)) in found.pieces.iter().take(shown).enumerate() {
        let (col, row) = (i / per, i % per);
        // one after the other
        let a = (((t - 0.25 - i as f64 * 0.16) / 0.3).clamp(0.0, 1.0) as f32) * fade;
        if a <= 0.0 {
            continue;
        }
        let y = list.top() + row as f32 * line + line * 0.5;
        let x = left + col as f32 * w + 10.0 + (1.0 - a) * 8.0;
        let color = kind_color(kind);
        let chip = Rect::from_min_size(pos2(x, y - 9.5), vec2(86.0, 19.0));
        p.rect_filled(chip, 9, tint(color, 0.16 * a));
        p.rect_stroke(chip, 9, Stroke::new(1.0, tint(color, 0.7 * a)), egui::StrokeKind::Inside);
        p.text(chip.center(), Align2::CENTER_CENTER, *kind, theme::font(11.0), tint(color, a));
        let room = ((w - 116.0) / 7.4).max(8.0) as usize;
        let text: String = if name.chars().count() > room { name.chars().take(room.saturating_sub(1)).chain(['…']).collect() } else { name.clone() };
        p.text(pos2(chip.right() + 10.0, y), Align2::LEFT_CENTER, text, theme::mono(12.5), tint(theme::TEXT, a));
    }
    if shown < n {
        p.text(pos2(list.center().x, list.bottom() - 4.0), Align2::CENTER_BOTTOM, format!("and {} more", n - shown), theme::font(11.5), tint(theme::DIM, fade));
    }
}

fn clock(seconds: f64) -> String {
    let s = seconds.max(0.0) as u64;
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
    } else {
        format!("{:02}:{:02}", s / 60, s % 60)
    }
}

fn phase_color(phase: &str) -> Color32 {
    match phase {
        "technique" => theme::ACCENT,
        "gone_files" | "journal" | "deleted_registry" | "past" | "event_logs" => theme::FROST,
        "shadow_copy" => theme::STEEL,
        "host" | "linux" => theme::GOLD,
        _ => theme::SILVER,
    }
}

/// The bar: filled as far as the run has said, or a light going along it
/// when it has said no total (nothing is made up).
fn bar(p: &Painter, rect: Rect, measure: Option<(u64, u64, &'static str)>, time: f64, alive: bool, fade: f32) {
    p.rect_filled(rect, 4, tint(theme::BORDER, 0.55 * fade));
    match measure {
        Some((done, of, _)) => {
            let filled = Rect::from_min_max(rect.min, pos2(rect.left() + rect.width() * (done as f32 / of.max(1) as f32).clamp(0.0, 1.0), rect.bottom()));
            if filled.width() > 1.0 {
                fx::horizontal_gradient(p, filled, tint(theme::MOSS, fade), tint(theme::ACCENT, fade));
                fx::glow_disc(p, filled.right_center(), 12.0, tint(theme::ACCENT, 0.35 * fade));
            }
            if alive {
                fx::sweep(p, filled, time, 1.8, tint(theme::MOON, 0.35 * fade));
            }
        }
        None if alive => fx::sweep(p, rect, time, 1.6, tint(theme::ACCENT, 0.75 * fade)),
        None => {}
    }
    p.rect_stroke(rect, 4, Stroke::new(1.0, tint(theme::BORDER, fade)), egui::StrokeKind::Outside);
}

fn tile(p: &Painter, rect: Rect, t: &Tile, next: bool, time: f64, alive: bool, fade: f32) {
    let since = (time - t.lit_at) as f32;
    let flash = if t.state == TileState::Read && alive { (1.0 - since / 0.7).clamp(0.0, 1.0) } else { 0.0 };
    let (fill, edge, text) = match t.state {
        TileState::Pending if next => (tint(theme::ACCENT, 0.10 * fade), tint(theme::ACCENT, (0.55 + 0.35 * if alive { fx::pulse(time, 0.9) } else { 0.5 }) * fade), tint(theme::TEXT, fade)),
        TileState::Pending => (tint(theme::CARD, 0.55 * fade), tint(theme::BORDER_SOFT, fade), tint(theme::FAINT, 0.8 * fade)),
        TileState::NotThere => (tint(theme::CARD, 0.3 * fade), tint(theme::BORDER_SOFT, 0.6 * fade), tint(theme::FAINT, 0.5 * fade)),
        TileState::Read if t.rows == 0 => (tint(theme::MOSS, 0.13 * fade), tint(theme::MOSS, 0.45 * fade), tint(theme::DIM, fade)),
        TileState::Read => (theme::mix(tint(theme::CARD_HI, fade), tint(theme::ACCENT, fade), 0.20), tint(theme::ACCENT, 0.75 * fade), tint(theme::TEXT, fade)),
    };
    if flash > 0.0 {
        fx::glow_disc(p, rect.center(), rect.width() * 0.55, tint(if t.rows > 0 { theme::ACCENT } else { theme::MOSS }, 0.30 * flash * fade));
    }
    p.rect_filled(rect, 4, theme::mix(fill, tint(theme::MOON, fade), flash * 0.25));
    p.rect_stroke(rect, 4, Stroke::new(1.0, edge), egui::StrokeKind::Inside);
    if next && alive {
        fx::sweep(p, rect, time, 0.9, tint(theme::ACCENT, 0.30 * fade));
    }
    if rect.height() < 15.0 {
        return;
    }
    let size = (rect.height() * 0.46).clamp(9.0, 11.5);
    let count = match t.state {
        TileState::Read if t.rows > 0 => super::charts::thousands(t.rows),
        TileState::Read => "·".to_string(),
        _ => String::new(),
    };
    let right = if count.is_empty() { rect.right() - 6.0 } else { p.text(pos2(rect.right() - 7.0, rect.center().y), Align2::RIGHT_CENTER, &count, theme::mono(size), if t.rows > 0 { tint(theme::GOLD, fade) } else { tint(theme::FAINT, fade) }).left() - 5.0 };
    let clip = Rect::from_min_max(rect.min, pos2(right, rect.bottom()));
    p.with_clip_rect(clip).text(pos2(rect.left() + 8.0, rect.center().y), Align2::LEFT_CENTER, t.name(), theme::font(size), text);
}

/// The last things said, the newest at the bottom and the brightest.
fn said(p: &Painter, rect: Rect, shown: &Shown, time: f64, lines: usize, fade: f32) {
    let all = &shown.reading.said;
    let p = p.with_clip_rect(rect);
    let step = 17.0;
    for (k, line) in all.iter().rev().take(lines).enumerate() {
        let y = rect.bottom() - 9.0 - k as f32 * step;
        let age = 1.0 - (k as f32 / lines.max(1) as f32) * 0.72;
        let fresh = ((time - line.at) as f32 / 0.3).clamp(0.0, 1.0);
        let a = age * fresh * fade;
        // when it was said, on the clock of the run
        let at = shown.elapsed - (time - line.at);
        p.text(pos2(rect.left() + 4.0, y), Align2::LEFT_CENTER, clock(at), theme::mono(10.5), tint(theme::FAINT, a));
        p.circle_filled(pos2(rect.left() + 52.0, y), 2.6, tint(phase_color(&line.phase), a));
        let text = if shown.pieces.1 > 1 { format!("{}  ·  {}", line.piece, line.text) } else { line.text.clone() };
        p.text(pos2(rect.left() + 62.0, y), Align2::LEFT_CENTER, text, theme::font(12.0), tint(if k == 0 { theme::TEXT } else { theme::DIM }, a));
    }
}

fn caption(shown: &Shown) -> (String, String, String) {
    let measure = shown.reading.measure();
    let left = match measure {
        Some((done, of, what)) => format!("{done} / {of} {what}"),
        None => "reading".to_string(),
    };
    let rows = shown.reading.rows();
    let middle = if rows > 0 { format!("{} so far", super::views::plural(rows, "row")) } else { String::new() };
    (left, middle, clock(shown.elapsed))
}

/// Reading, as a picture: the title, the bar, the tiles and what is being
/// said. In a low `rect` (a band under a case that is still being read) only
/// the bar and the last thing said.
pub fn draw(p: &Painter, rect: Rect, time: f64, shown: &Shown, alive: bool, fade: f32) {
    let p = &p.with_clip_rect(rect);
    let measure = shown.reading.measure();
    let (left, middle, right) = caption(shown);
    let pieces = format!("{} / {} piece{} read", shown.pieces.0, shown.pieces.1, super::views::ending(shown.pieces.1 as u64));
    if rect.height() < 230.0 {
        p.text(pos2(rect.left() + 18.0, rect.top() + 17.0), Align2::LEFT_CENTER, format!("READING  ·  {}  ·  {pieces}", shown.names), theme::display(11.5), tint(theme::ACCENT, fade));
        p.text(pos2(rect.right() - 18.0, rect.top() + 17.0), Align2::RIGHT_CENTER, &right, theme::mono(11.5), tint(theme::DIM, fade));
        let b = Rect::from_min_max(pos2(rect.left() + 18.0, rect.top() + 34.0), pos2(rect.right() - 18.0, rect.top() + 42.0));
        bar(p, b, measure, time, alive, fade);
        p.text(pos2(b.left(), b.bottom() + 14.0), Align2::LEFT_CENTER, &left, theme::font(11.5), tint(theme::DIM, fade));
        p.text(pos2(b.right(), b.bottom() + 14.0), Align2::RIGHT_CENTER, &middle, theme::font(11.5), tint(theme::GOLD, fade));
        let lines = ((rect.bottom() - b.bottom() - 30.0) / 17.0).floor().max(1.0) as usize;
        said(p, Rect::from_min_max(pos2(b.left(), b.bottom() + 24.0), pos2(b.right(), rect.bottom() - 4.0)), shown, time, lines, fade);
        return;
    }
    // the title, as the other pictures of what faramir is doing have it
    let spaced: String = "READING".chars().flat_map(|c| [c, ' ']).collect();
    let y = rect.top() + 26.0;
    p.text(pos2(rect.center().x, y), Align2::CENTER_CENTER, spaced.trim_end(), theme::display(19.0), tint(theme::ACCENT, fade));
    fx::flourish(p, pos2(rect.center().x, y + 19.0), 130.0, tint(theme::GOLD, fade));
    let about = match shown.waiting {
        Some(why) => why.to_string(),
        None => format!("{}  ·  {pieces}", shown.names),
    };
    p.text(pos2(rect.center().x, y + 37.0), Align2::CENTER_CENTER, about, theme::font(12.5), tint(if shown.waiting.is_some() { theme::AMBER } else { theme::DIM }, fade));
    // the bar and what it measures
    let half = ((rect.width() - 80.0) * 0.5).clamp(120.0, 430.0);
    let b = Rect::from_center_size(pos2(rect.center().x, y + 66.0), vec2(half * 2.0, 8.0));
    bar(p, b, measure, time, alive, fade);
    p.text(pos2(b.left(), b.bottom() + 14.0), Align2::LEFT_CENTER, &left, theme::font(12.0), tint(theme::TEXT, fade));
    p.text(pos2(b.center().x, b.bottom() + 14.0), Align2::CENTER_CENTER, &middle, theme::font(12.0), tint(theme::GOLD, fade));
    p.text(pos2(b.right(), b.bottom() + 14.0), Align2::RIGHT_CENTER, &right, theme::mono(12.0), tint(theme::DIM, fade));
    // what is being said, at the bottom
    let lines = if rect.height() > 520.0 { 5 } else { 3 };
    let log = Rect::from_min_max(pos2(rect.left() + 28.0, rect.bottom() - 14.0 - lines as f32 * 17.0), pos2(rect.right() - 28.0, rect.bottom() - 8.0));
    p.line_segment([pos2(log.left(), log.top() - 6.0), pos2(log.right(), log.top() - 6.0)], Stroke::new(1.0, tint(theme::BORDER_SOFT, fade)));
    said(p, log, shown, time, lines, fade);
    // the techniques, between the two
    let field = Rect::from_min_max(pos2(rect.left() + 28.0, b.bottom() + 34.0), pos2(rect.right() - 28.0, log.top() - 16.0));
    // what was found under the evidence comes first, when it is more than one thing: the reading goes on meanwhile
    if let Some(found) = shown.found.as_ref().filter(|f| f.pieces.len() > 1 && time - f.since < f.stays() && field.height() > 120.0) {
        found_picture(p, field, found, time, fade);
        return;
    }
    let tiles = shown.reading.tiles();
    if tiles.is_empty() || field.height() < 40.0 || field.width() < 160.0 {
        // nothing read yet: the image is being opened, its volumes copied out
        let c = field.center();
        if field.height() > 150.0 {
            let r = (field.height() * 0.5 - 22.0).min(96.0);
            fx::glow_disc(p, c, r * 1.9, tint(theme::ACCENT, (0.08 + 0.05 * if alive { fx::pulse(time, 2.0) } else { 0.5 }) * fade));
            fx::compass(p, c, r, time * 4.0, alive, tint(theme::GOLD, fade));
            fx::spinner(p, c, r * 0.86, if alive { time } else { 0.4 }, tint(theme::ACCENT, 0.7 * fade));
        }
        return;
    }
    let gap = 5.0;
    let cols = ((field.width() / 168.0).floor() as usize).clamp(2, 9);
    let rows = tiles.len().div_ceil(cols);
    let h = ((field.height() + gap) / rows as f32 - gap).clamp(7.0, 30.0);
    let w = (field.width() + gap) / cols as f32 - gap;
    let top = field.top() + ((field.height() - (rows as f32 * (h + gap) - gap)) * 0.5).max(0.0);
    // the one being read now: the first that waits (Windows reads them in this order)
    let next = tiles.iter().position(|t| t.state == TileState::Pending);
    for (i, t) in tiles.iter().enumerate() {
        // (down the columns: the order they are read in is the order of the eye)
        let (col, row) = (i / rows, i % rows);
        let at = pos2(field.left() + col as f32 * (w + gap), top + row as f32 * (h + gap));
        tile(p, Rect::from_min_size(at, vec2(w, h)), t, next == Some(i), time, alive, fade);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_was_found_is_said_by_kind_and_stays_longer_when_it_is_more() {
        let pieces = vec![("disk image", "a.E01".to_string()), ("package", "t.zip".to_string()), ("disk image", "b.vmdk".to_string()), ("folder", "host7".to_string())];
        let f = Found { pieces: &pieces, left_out: 2, since: 0.0 };
        assert_eq!(f.line(), "2 disk images  ·  1 package  ·  1 folder  ·  2 left out");
        assert_eq!(f.stays(), 3.6);
        let many: Vec<(&'static str, String)> = (0..40).map(|i| ("package", format!("t{i}.zip"))).collect();
        assert_eq!(Found { pieces: &many, left_out: 0, since: 0.0 }.stays(), 6.5);
    }

    fn technique(ev: &str, name: &str, rows: u64, done: u64, of: u64) -> serde_json::Value {
        json!({"event": "technique", "evidence": ev, "os": "windows", "technique": name, "rows": rows, "done": done, "of": of})
    }

    #[test]
    fn the_tiles_of_windows_wait_dark_and_light_up_one_by_one() {
        let mut r = Reading::default();
        assert!(r.is_empty() && r.measure().is_none());
        r.apply(&json!({"event": "target_start", "evidence": "D:/ev/WS01"}), 1.0);
        assert!(r.tiles().is_empty());
        r.apply(&technique("D:/ev/WS01", "registry_run_key", 3, 1, 73), 2.0);
        let tiles = r.tiles();
        assert_eq!(tiles.len(), crate::windows::techniques::TechniqueId::ALL.len());
        let run = tiles.iter().find(|t| t.technique == "registry_run_key").unwrap();
        assert_eq!((run.rows, run.state, run.lit_at, run.name().as_str()), (3, TileState::Read, 2.0, "registry run key"));
        assert_eq!(tiles.iter().filter(|t| t.state == TileState::Pending).count(), tiles.len() - 1);
        assert_eq!(r.measure(), Some((1, 73, "techniques read")));
        assert_eq!(r.rows(), 3);
        // what gave rows is said; what gave none is not a line
        r.apply(&technique("D:/ev/WS01", "windows_service", 0, 2, 73), 3.0);
        assert_eq!(r.said.len(), 1);
        assert_eq!((r.said[0].piece.as_str(), r.said[0].text.as_str(), r.said[0].phase.as_str()), ("WS01", "registry run key: 3 rows", "technique"));
        assert_eq!(r.tiles().iter().find(|t| t.technique == "windows_service").unwrap().state, TileState::Read);
    }

    #[test]
    fn what_had_nothing_to_be_read_from_is_not_left_waiting() {
        // an evidence with no hive: only the techniques read from files are read
        let mut r = Reading::default();
        r.apply(&technique("e", "scheduled_task", 0, 1, 2), 1.0);
        assert!(r.tiles().iter().any(|t| t.state == TileState::Pending));
        r.apply(&technique("e", "startup_folder", 1, 2, 2), 2.0);
        let tiles = r.tiles();
        assert!(tiles.iter().all(|t| t.state != TileState::Pending), "{tiles:?}");
        assert_eq!(tiles.iter().filter(|t| t.state == TileState::Read).count(), 2);
    }

    #[test]
    fn carved_hives_add_their_rows_and_do_not_move_the_count() {
        let mut r = Reading::default();
        r.apply(&technique("e", "registry_run_key", 2, 73, 73), 1.0);
        let mut carved = technique("e", "registry_run_key", 5, 1, 60);
        carved["pass"] = json!("carved");
        r.apply(&carved, 9.0);
        let t = r.tiles().into_iter().find(|t| t.technique == "registry_run_key").unwrap();
        assert_eq!((t.rows, t.lit_at), (7, 9.0));
        assert_eq!(r.measure(), Some((73, 73, "techniques read")));
        assert!(r.said.back().unwrap().text.ends_with("from carved hives"));
    }

    #[test]
    fn two_pieces_are_one_set_of_tiles_and_one_measure() {
        let mut r = Reading::default();
        r.apply(&technique("a", "registry_run_key", 2, 1, 73), 1.0);
        r.apply(&technique("b", "registry_run_key", 4, 1, 73), 2.0);
        r.apply(&json!({"event": "technique", "evidence": "c", "os": "linux", "technique": "systemd:service", "rows": 9, "done": 1, "of": 1}), 3.0);
        let tiles = r.tiles();
        assert_eq!(tiles.len(), crate::windows::techniques::TechniqueId::ALL.len() + 1);
        assert_eq!(tiles.iter().find(|t| t.technique == "registry_run_key").unwrap().rows, 6);
        assert_eq!(tiles.last().unwrap().name(), "systemd · service");
        assert_eq!(r.measure(), Some((3, 147, "techniques read")));
        // a piece that is done no longer counts in what is left to do
        r.apply(&json!({"event": "target_done", "evidence": "c"}), 4.0);
        assert_eq!(r.measure(), Some((2, 146, "techniques read")));
        assert_eq!(r.rows(), 15);
    }

    #[test]
    fn before_any_technique_the_volumes_are_the_measure() {
        let mut r = Reading::default();
        r.apply(&json!({"event": "step", "evidence": "d.E01", "phase": "opening", "detail": "d.E01: reading"}), 1.0);
        assert_eq!(r.measure(), None, "no total said: none shown");
        r.apply(&json!({"event": "step", "evidence": "d.E01", "phase": "volume", "detail": "partition 1", "n": 1, "of": 3}), 2.0);
        assert_eq!(r.measure(), Some((0, 3, "volumes and shadow copies copied out")));
        r.apply(&json!({"event": "step", "evidence": "d.E01", "phase": "shadow_copy", "detail": "shadow copy 1", "n": 3, "of": 3}), 3.0);
        assert_eq!(r.measure(), Some((2, 3, "volumes and shadow copies copied out")));
        assert_eq!(r.said.iter().map(|l| l.phase.as_str()).collect::<Vec<_>>(), vec!["opening", "volume", "shadow_copy"]);
        // a hive searched for deleted keys is a line, and not what the bar measures
        r.apply(&json!({"event": "step", "evidence": "d.E01", "phase": "deleted_registry", "detail": "SYSTEM (12.0 MB)", "n": 1, "of": 6}), 3.5);
        assert_eq!(r.measure(), Some((2, 3, "volumes and shadow copies copied out")));
        assert_eq!(r.said.back().unwrap().phase, "deleted_registry");
        r.said.pop_back();
        // lines that are not of a reading change nothing
        let before = r.said.len();
        r.apply(&json!({"event": "hunting", "rows": 12}), 4.0);
        assert_eq!(r.said.len(), before);
    }

    #[test]
    fn only_the_last_things_said_are_kept() {
        let mut r = Reading::default();
        for i in 0..(KEPT + 25) {
            r.apply(&json!({"event": "step", "evidence": "e", "phase": "host", "detail": format!("line {i}")}), i as f64);
        }
        assert_eq!(r.said.len(), KEPT);
        assert_eq!(r.said.back().unwrap().text, format!("line {}", KEPT + 24));
    }

    #[test]
    fn the_demo_goes_from_an_image_opened_to_every_technique_read() {
        let early = Reading::demo(1.2);
        assert!(early.tiles().is_empty() && early.said.len() == 2);
        let copying = Reading::demo(4.0);
        assert_eq!(copying.measure().map(|m| m.2), Some("volumes and shadow copies copied out"));
        let late = Reading::demo(6.0 + 73.0 * 0.16 + 1.0);
        assert!(late.tiles().iter().all(|t| t.state == TileState::Read));
        assert!(late.rows() > 0);
        assert_eq!(clock(75.0), "01:15");
        assert_eq!(clock(3675.0), "1:01:15");
    }
}
