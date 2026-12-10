//! What the window shows: the bar at the top, the evidence on the left, the
//! overview, the timeline, the options of the case.

use std::path::Path;

use egui::{pos2, vec2, Align, Align2, Color32, Layout, Rect, RichText, Sense, Stroke, Ui};

use super::charts::{self, thousands, Pace, Pick};
use super::data::{self, col};
use super::theme::{self, tint};
use super::{fx, Action, App, Live, View};
use crate::case::Status;
use crate::hunt::Hunt;

/// The mark of the tool, with the light it carries and, when things move, a slow breath.
fn mark(app: &App, painter: &egui::Painter, center: egui::Pos2, size: f32, strength: f32) {
    let breath = if app.effects { fx::pulse(app.time, 5.0) } else { 0.5 };
    fx::glow_disc(painter, center, size * (0.78 + 0.08 * breath), tint(theme::ACCENT, (0.10 + 0.07 * breath) * strength));
    let rect = Rect::from_center_size(center, vec2(size, size));
    painter.image(app.logo.id(), rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), tint(Color32::WHITE, strength));
}

fn pace(app: &App) -> Pace {
    Pace { time: app.time, grow: ((app.time - app.grown_from) / 0.9).clamp(0.0, 1.0) as f32, alive: app.effects }
}

fn label(ui: &Ui, pos: egui::Pos2, align: Align2, s: impl ToString, size: f32, color: Color32) -> Rect {
    ui.painter().text(pos, align, s, theme::font(size), color)
}

fn clipped(ui: &Ui, clip: Rect, pos: egui::Pos2, align: Align2, s: &str, font: egui::FontId, color: Color32) {
    ui.painter().with_clip_rect(clip).text(pos, align, s, font, color);
}

/// A name and its value on a line: the name in a column of its own, the value
/// in what is left of the width, wrapping there.
fn fact(ui: &mut Ui, name: &str, name_width: f32, value: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        let (spot, _) = ui.allocate_exact_size(vec2(name_width, 17.0), Sense::hover());
        ui.painter().text(spot.left_center(), Align2::LEFT_CENTER, name, theme::font(11.0), theme::FAINT);
        ui.vertical(|ui| {
            ui.set_max_width(ui.available_width().max(60.0));
            value(ui);
        });
    });
}

/// The button of what the window is waiting for the analyst to do.
pub(super) fn primary(ui: &mut Ui, text: &str, time: f64, alive: bool) -> bool {
    let galley = ui.painter().layout_no_wrap(text.to_string(), theme::font(13.5), theme::BG_DEEP);
    let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 34.0, 32.0), Sense::click());
    let p = ui.painter();
    let lit = resp.hovered();
    fx::halo(p, rect, 9, theme::ACCENT, if lit { 1.0 } else { 0.45 + if alive { 0.4 * fx::pulse(time, 2.2) } else { 0.0 } });
    p.rect_filled(rect, 9, theme::mix(theme::ACCENT, theme::MOSS, if lit { 0.0 } else { 0.22 }));
    // lit from above
    p.rect_filled(Rect::from_min_max(rect.left_top() + vec2(5.0, 1.5), pos2(rect.right() - 5.0, rect.top() + rect.height() * 0.45)), 7, tint(Color32::WHITE, if lit { 0.20 } else { 0.11 }));
    p.rect_stroke(rect, 9, Stroke::new(1.0, tint(Color32::WHITE, 0.35)), egui::StrokeKind::Inside);
    if alive {
        fx::sweep(p, rect.shrink2(vec2(7.0, 2.0)), time, 3.4, tint(Color32::WHITE, 0.20));
    }
    p.galley(rect.center() - galley.size() / 2.0, galley, theme::BG_DEEP);
    resp.clicked()
}

pub(super) fn ghost(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(egui::Button::new(RichText::new(text).color(theme::SILVER)).fill(tint(theme::CARD_HI, 0.85)).stroke(Stroke::new(1.0, theme::BORDER)).corner_radius(8))
}

/// A chip that is on or off.
fn chip(ui: &mut Ui, text: &str, on: bool, color: Color32) -> bool {
    let galley = ui.painter().layout_no_wrap(text.to_string(), theme::font(12.0), theme::TEXT);
    let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 28.0, 26.0), Sense::click());
    let p = ui.painter();
    p.rect_filled(rect, 13, if on { tint(color, 0.22) } else { tint(theme::CARD_HI, if resp.hovered() { 1.0 } else { 0.7 }) });
    p.rect_stroke(rect, 13, Stroke::new(1.0, if on { color } else { theme::BORDER }), egui::StrokeKind::Inside);
    p.circle_filled(pos2(rect.left() + 11.0, rect.center().y), 3.5, if on { color } else { tint(color, 0.55) });
    p.galley_with_override_text_color(pos2(rect.left() + 19.0, rect.center().y - galley.size().y / 2.0), galley, if on { theme::TEXT } else { theme::DIM });
    resp.clicked()
}

// ───────────────────────────── the bar at the top ─────────────────────────────

const THIS_MACHINE_HINT: &str = "Reads the persistence of this computer as it is now, as Autoruns does. Windows keeps its registry open while it runs, so faramir asks it for a shadow copy of the system drive, reads that and removes it: nothing on the drive changes. It needs administrator rights: if the window does not have them, Windows asks, and the window opens again reading.";
const REMOVE_HINT: &str = "Removes this entry from this computer. You are asked first, and a backup is saved so it can be put back.";
const PRESENT_HINT: &str = "The rows told one by one, for somebody who has not seen them: when each entry runs, where it is set and what it runs, what the technique is and how it is configured, and what this host has. It tells the rows shown when they are a choice (up to 200), and what the hunt flagged otherwise. F5 starts it, the arrows go through it, Esc leaves.";

const AGENT_HINT: &str = "On to agentc00pr, the case workbench of the family: this timeline into a case of it, next to what the other tools say of the same evidence. A row is taken there from its detail, the rows shown from the bar over the table.";

pub(super) fn header(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    egui::Panel::top("header").exact_size(62.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(tint(theme::BG_DEEP, 0.62)).inner_margin(egui::Margin::symmetric(16, 10))).show(ui, |ui| {
        let bar = ui.max_rect().expand2(vec2(16.0, 10.0));
        // a line of light under the bar
        let line = Rect::from_min_max(pos2(bar.left(), bar.bottom() - 1.0), bar.right_bottom());
        ui.painter().rect_filled(line, 0, tint(theme::BORDER, 0.9));
        fx::flourish(&ui.painter().with_clip_rect(bar.expand(8.0)), line.center(), 150.0, theme::GOLD);
        if app.effects || app.busy() {
            fx::sweep(ui.painter(), line.expand2(vec2(0.0, 0.5)), app.time, if app.busy() { 1.6 } else { 7.0 }, if app.busy() { theme::ACCENT } else { tint(theme::ACCENT, 0.7) });
        }
        ui.horizontal_centered(|ui| {
            let (spot, mark_resp) = ui.allocate_exact_size(vec2(44.0, 44.0), Sense::click());
            mark(app, ui.painter(), spot.center(), if mark_resp.hovered() { 50.0 } else { 46.0 }, 1.0);
            if mark_resp.on_hover_text("About Faramir, and the keys of the window (F1)").clicked() {
                actions.push(Action::OpenAbout);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.add_space(2.0);
                ui.label(RichText::new("F A R A M I R").font(theme::display(17.0)).color(theme::MOON));
                let sub = match (&app.case_path, app.loose.as_slice()) {
                    (Some(p), _) => p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                    (None, [one]) => one.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                    (None, [_, ..]) => format!("{} timelines, no case", app.loose.len()),
                    _ => "persistence hunting".to_string(),
                };
                ui.label(RichText::new(sub).font(theme::font(11.5)).color(if app.case_path.is_some() || !app.loose.is_empty() { theme::ACCENT } else { theme::DIM }));
            });
            ui.add_space(26.0);
            if !app.timeline.rows.is_empty() {
                let flagged = app.timeline.states[3] + app.timeline.states[4];
                for (view, name) in [(View::Overview, "Overview".to_string()), (View::Chronicle, "Chronicle".to_string()), (View::Explorer, "Explorer".to_string()), (View::Timeline, format!("Timeline  {}", thousands(app.shown.len() as u64)))] {
                    let on = app.view == view;
                    let galley = ui.painter().layout_no_wrap(name.clone(), theme::font(14.0), theme::TEXT);
                    let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 26.0, 36.0), Sense::click());
                    let how = ui.ctx().animate_bool_with_time(ui.scope_id().with(("tab", view.name())), on, 0.18);
                    if how > 0.0 {
                        ui.painter().rect_filled(rect, 9, tint(theme::ACCENT, 0.13 * how));
                        let under = Rect::from_min_max(pos2(rect.center().x - rect.width() * 0.3 * how, rect.bottom() - 2.5), pos2(rect.center().x + rect.width() * 0.3 * how, rect.bottom() - 0.5));
                        ui.painter().rect_filled(under, 1, theme::ACCENT);
                        fx::glow_disc(ui.painter(), under.center(), 22.0, tint(theme::ACCENT, 0.16 * how));
                    } else if resp.hovered() {
                        ui.painter().rect_filled(rect, 9, tint(theme::SILVER, 0.06));
                    }
                    ui.painter().galley_with_override_text_color(rect.center() - galley.size() / 2.0, galley, if on { theme::TEXT } else { theme::DIM });
                    let clicked = resp.clicked();
                    resp.on_hover_text(match view {
                        View::Overview => "The case in charts (key 1)",
                        View::Chronicle => "The rows over time, a lane a host (key 2)",
                        View::Explorer => "The hosts as a map, and what persists on each (key 3)",
                        View::Timeline => "The rows, one by one (key 4)",
                    });
                    if clicked {
                        actions.push(Action::Show(view));
                    }
                }
                // what a hunt flagged, always in sight
                if flagged > 0 {
                    ui.add_space(8.0);
                    let text = format!("{flagged} flagged");
                    let galley = ui.painter().layout_no_wrap(text, theme::font(12.0), theme::EMBER);
                    let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 30.0, 24.0), Sense::click());
                    let p = ui.painter();
                    let beat = if app.effects { fx::pulse(app.time, 2.4) } else { 0.5 };
                    p.rect_filled(rect, 12, tint(theme::EMBER, 0.10 + 0.06 * beat));
                    p.rect_stroke(rect, 12, Stroke::new(1.0, tint(theme::EMBER, 0.55)), egui::StrokeKind::Inside);
                    p.circle_filled(pos2(rect.left() + 12.0, rect.center().y), 3.5, theme::EMBER);
                    fx::glow_disc(p, pos2(rect.left() + 12.0, rect.center().y), 9.0, tint(theme::EMBER, 0.25 * beat));
                    p.galley(pos2(rect.left() + 21.0, rect.center().y - galley.size().y / 2.0), galley, theme::EMBER);
                    if resp.on_hover_text("Show only what the hunt flagged, highest score first. N goes to the next one.").clicked() {
                        actions.push(Action::ApplyView(Box::new(data::builtin_views().remove(1))));
                        actions.push(Action::Show(View::Timeline));
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if app.busy() {
                    if ghost(ui, "Stop").on_hover_text("End the run. The case stays as it was before it.").clicked() {
                        actions.push(Action::Stop);
                    }
                    let (r, _) = ui.allocate_exact_size(vec2(24.0, 24.0), Sense::hover());
                    fx::spinner(ui.painter(), r.center(), 9.0, app.time, theme::ACCENT);
                    match &app.run_waiting {
                        Some(why) => ui.label(RichText::new(why).color(theme::AMBER)).on_hover_text("The run goes on by itself when the machine has room again. Nothing is lost by waiting."),
                        None => ui.label(RichText::new(&app.run_phase).color(theme::DIM)),
                    };
                } else if app.case_path.is_some() {
                    if !app.queued.is_empty() && primary(ui, &format!("Analyse {} new", app.queued.len()), app.time, app.effects) {
                        actions.push(if app.case.is_none() { Action::OpenOptions } else { Action::Analyse });
                    }
                    if !app.timeline.rows.is_empty() && ghost(ui, "Present").on_hover_text(PRESENT_HINT).clicked() {
                        actions.push(Action::Present);
                    }
                    if ghost(ui, "Options").on_hover_text("The date the investigation starts from, carving, clean hosts, the rate of false alarms.").clicked() {
                        actions.push(Action::OpenOptions);
                    }
                    if app.case.is_some() {
                        let has = !app.case_notes.is_empty();
                        let b = ui.add(egui::Button::new(RichText::new("Notes").color(if has { theme::ACCENT } else { theme::SILVER })).fill(tint(theme::CARD_HI, 0.85)).stroke(Stroke::new(1.0, if has { tint(theme::ACCENT, 0.6) } else { theme::BORDER })).corner_radius(8));
                        if b.on_hover_text("What you know of the case, kept in its file.").clicked() {
                            actions.push(Action::OpenNotes);
                        }
                    }
                    if app.case.is_some() && ghost(ui, "Show timeline file").on_hover_text("The CSV of the case, in its folder. It is the file agentc00pr and the other tools open.").clicked() {
                        actions.push(Action::Reveal);
                    }
                    if app.case.is_some() && !app.timeline.rows.is_empty() && ghost(ui, "agentc00pr").on_hover_text(AGENT_HINT).clicked() {
                        actions.push(Action::OpenAgent);
                    }
                    if ghost(ui, "Open case").clicked() {
                        actions.push(Action::OpenCaseDialog);
                    }
                } else if !app.loose.is_empty() {
                    if !app.timeline.rows.is_empty() && ghost(ui, "Present").on_hover_text(PRESENT_HINT).clicked() {
                        actions.push(Action::Present);
                    }
                    if ghost(ui, "agentc00pr").on_hover_text(AGENT_HINT).clicked() {
                        actions.push(Action::OpenAgent);
                    }
                    if ghost(ui, "Open case").clicked() {
                        actions.push(Action::OpenCaseDialog);
                    }
                }
            });
        });
    });
}

pub(super) fn status(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    egui::Panel::bottom("status").exact_size(28.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(tint(theme::BG_DEEP, 0.78)).inner_margin(egui::Margin::symmetric(14, 5))).show(ui, |ui| {
        ui.horizontal_centered(|ui| {
            let text = match (&app.case, app.busy()) {
                (_, true) => format!("{} · {:.0} s", app.run_phase, app.run.as_ref().map(|r| r.started.elapsed().as_secs_f64()).unwrap_or(0.0)),
                (Some(c), false) => {
                    let last = c.last_run.as_ref();
                    format!(
                        "{} piece(s) of evidence · {} host(s) · {} row(s) · last run {} ({} s, faramir {})",
                        c.evidence.len(),
                        last.map(|l| l.hosts).unwrap_or(0),
                        thousands(app.timeline.rows.len() as u64),
                        last.map(|l| l.when.as_str()).unwrap_or("never"),
                        last.map(|l| l.seconds).unwrap_or(0.0),
                        last.map(|l| l.faramir.as_str()).unwrap_or("?")
                    )
                }
                _ if !app.loose.is_empty() => format!("{} timeline(s) opened without a case · {} row(s) · a mark is written to the file its row came from", app.loose.len(), thousands(app.timeline.rows.len() as u64)),
                _ if app.case_path.is_some() => "a new case: not analysed yet".to_string(),
                _ => "no case open".to_string(),
            };
            ui.label(RichText::new(text).font(theme::font(11.5)).color(theme::DIM));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("faramir {} · drawn by {}", env!("CARGO_PKG_VERSION"), app.renderer)).font(theme::font(11.0)).color(theme::FAINT));
                let effects = ui.add(egui::Label::new(RichText::new(if app.effects { "motion on" } else { "motion off" }).font(theme::font(11.0)).color(if app.effects { theme::ACCENT } else { theme::FAINT })).sense(Sense::click()));
                let dot = effects.rect.left_center() - vec2(8.0, 0.0);
                if app.effects {
                    fx::glow_disc(ui.painter(), dot, 8.0, tint(theme::ACCENT, 0.3 * fx::pulse(app.time, 1.8)));
                    ui.painter().circle_filled(dot, 3.0, theme::ACCENT);
                } else {
                    ui.painter().circle_stroke(dot, 3.0, Stroke::new(1.0, theme::FAINT));
                }
                ui.add_space(12.0);
                if effects.on_hover_text("What moves in the window: the backdrop, the halos, the sweeps. Off, the window draws only when something changes (a slow remote desktop).").clicked() {
                    actions.push(Action::ToggleEffects);
                }
            });
        });
    });
}

// ───────────────────────────── the evidence ─────────────────────────────

/// What a piece of evidence looks like: a disk, a package, a folder, a file.
fn kind_glyph(ui: &Ui, c: egui::Pos2, path: &str, is_dir: bool, color: Color32) {
    let p = ui.painter();
    let lower = path.to_lowercase();
    let ext = Path::new(&lower).extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
    let stroke = Stroke::new(1.5, color);
    if is_dir {
        let r = Rect::from_center_size(c + vec2(0.0, 1.5), vec2(20.0, 13.0));
        p.rect_stroke(r, 2, stroke, egui::StrokeKind::Inside);
        p.line_segment([r.left_top() + vec2(1.0, 0.0), r.left_top() + vec2(3.0, -4.0)], stroke);
        p.line_segment([r.left_top() + vec2(3.0, -4.0), r.left_top() + vec2(9.0, -4.0)], stroke);
        p.line_segment([r.left_top() + vec2(9.0, -4.0), r.left_top() + vec2(11.0, 0.0)], stroke);
    } else if ["zip", "tgz", "gz", "tar", "7z"].contains(&ext.as_str()) {
        let r = Rect::from_center_size(c, vec2(18.0, 17.0));
        p.rect_stroke(r, 2, stroke, egui::StrokeKind::Inside);
        p.line_segment([pos2(r.left(), r.top() + 5.5), pos2(r.right(), r.top() + 5.5)], stroke);
        p.line_segment([pos2(c.x, r.top() + 5.5), pos2(c.x, r.top() + 10.5)], stroke);
    } else {
        // a disk: a platter and its spindle
        p.circle_stroke(c, 9.5, stroke);
        p.circle_stroke(c, 4.0, Stroke::new(1.0, tint(color, 0.6)));
        p.circle_filled(c, 1.4, color);
    }
}

pub(super) fn evidence(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    egui::Panel::left("evidence").exact_size(312.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(tint(theme::PANEL, 0.74)).inner_margin(egui::Margin { left: 14, right: 12, top: 14, bottom: 10 })).show(ui, |ui| {
        let count = app.case.as_ref().map(|c| c.evidence.len()).unwrap_or(0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("EVIDENCE").font(theme::font(11.0)).color(theme::DIM));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("{} in the case{}", count, if app.queued.is_empty() { String::new() } else { format!(" · {} new", app.queued.len()) })).font(theme::font(11.0)).color(theme::FAINT));
            });
        });
        ui.add_space(4.0);
        let list_h = (ui.available_height() - DROP_H - 14.0).max(60.0);
        egui::ScrollArea::vertical().id_salt("evidence_list").auto_shrink([false, false]).max_height(list_h).show(ui, |ui| {
            let w = ui.available_width();
            // the pieces of the case, then what was dropped and is not read yet
            let mut cards: Vec<(String, bool, Option<usize>)> = Vec::new();
            if let Some(c) = &app.case {
                cards.extend(c.evidence.iter().enumerate().map(|(i, e)| (e.path.clone(), e.is_dir, Some(i))));
            }
            cards.extend(app.queued.iter().map(|q| (q.path.clone(), q.is_dir, None)));
            for (n, (path, is_dir, index)) in cards.into_iter().enumerate() {
                let ev = index.and_then(|i| app.case.as_ref().map(|c| &c.evidence[i]));
                let live = app.live.get(&path);
                let name = Path::new(&path).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| path.clone());
                let (rect, resp) = ui.allocate_exact_size(vec2(w, 60.0), Sense::hover());
                let (color, line) = match (live, ev) {
                    (Some(Live::Reading(_)), _) => (theme::ACCENT, "reading…".to_string()),
                    (Some(Live::Waiting), _) => (theme::STEEL, "waiting for a worker".to_string()),
                    (Some(Live::Done(rows)), _) => (theme::ACCENT, format!("{} row(s) read", thousands(*rows))),
                    (Some(Live::Failed), _) => (theme::EMBER, "could not be read".to_string()),
                    (None, Some(e)) if e.status == Status::Failed => (theme::EMBER, format!("failed · {}", e.diagnostics.iter().find(|d| d.severity == "error").map(|d| d.code.as_str()).unwrap_or("see the diagnostics"))),
                    (None, Some(e)) if e.status == Status::Pending => (theme::AMBER, "in the case, not read yet".to_string()),
                    (None, Some(e)) => (
                        if e.errors() > 0 { theme::AMBER } else { theme::MOSS },
                        format!("{} row(s) · {}{}", thousands(e.rows.len() as u64), if e.hosts.is_empty() { "no host".to_string() } else { e.hosts.join(", ") }, if e.carved { " · carved" } else { "" }),
                    ),
                    (None, None) => (theme::AMBER, "new · not read yet".to_string()),
                };
                let reading = matches!(live, Some(Live::Reading(_)));
                let p = ui.painter();
                let body = rect.shrink2(vec2(0.0, 3.0));
                if reading {
                    fx::halo(p, body, 10, theme::ACCENT, 0.5 + 0.4 * fx::pulse(app.time, 1.6));
                }
                p.rect_filled(body, 10, tint(if resp.hovered() { theme::CARD_HI } else { theme::CARD }, 0.92));
                p.rect_stroke(body, 10, Stroke::new(1.0, if reading { theme::ACCENT } else if index.is_none() { tint(theme::AMBER, 0.5) } else { theme::BORDER_SOFT }), egui::StrokeKind::Inside);
                // the state, as a line down its left edge
                p.rect_filled(Rect::from_min_max(body.left_top() + vec2(0.0, 10.0), body.left_bottom() + vec2(3.0, -10.0)), 2, color);
                let icon = pos2(body.left() + 26.0, body.center().y);
                if reading {
                    fx::spinner(p, icon, 11.0, app.time, theme::ACCENT);
                } else {
                    kind_glyph(ui, icon, &path, is_dir, tint(color, 0.9));
                }
                let text_clip = Rect::from_min_max(pos2(body.left() + 48.0, body.top()), pos2(body.right() - 26.0, body.bottom()));
                clipped(ui, text_clip, pos2(text_clip.left(), body.top() + 17.0), Align2::LEFT_CENTER, &name, theme::font(13.0), theme::TEXT);
                clipped(ui, text_clip, pos2(text_clip.left(), body.top() + 36.0), Align2::LEFT_CENTER, &line, theme::font(11.0), tint(color, 0.95));
                if reading && app.effects {
                    fx::sweep(ui.painter(), Rect::from_min_max(body.left_bottom() + vec2(10.0, -3.0), body.right_bottom() - vec2(10.0, 1.5)), app.time + n as f64 * 0.4, 1.4, theme::ACCENT);
                }
                // what it is and what was said of it, on hover
                let mut tip = path.clone();
                if let Some(e) = ev {
                    if !e.analysed.is_empty() {
                        tip.push_str(&format!("\nread {} in {} s", e.analysed, e.seconds));
                    }
                    for d in e.diagnostics.iter().filter(|d| d.severity != "info").take(8) {
                        tip.push_str(&format!("\n{} {}: {}", d.severity, d.code, d.detail.chars().take(150).collect::<String>()));
                    }
                    let more = e.diagnostics.iter().filter(|d| d.severity != "info").count().saturating_sub(8);
                    if more > 0 {
                        tip.push_str(&format!("\n… and {more} more"));
                    }
                }
                // out of the case: asked twice
                if !app.busy() {
                    let x = Rect::from_center_size(pos2(body.right() - 15.0, body.top() + 15.0), vec2(20.0, 20.0));
                    let xr = ui.interact(x, ui.scope_id().with(("remove", n)), Sense::click());
                    let asking = app.confirm_remove.as_deref() == Some(path.as_str());
                    let c = if asking { theme::EMBER } else if xr.hovered() { theme::TEXT } else { theme::FAINT };
                    let p = ui.painter();
                    if asking {
                        p.circle_filled(x.center(), 9.0, tint(theme::EMBER, 0.2));
                    }
                    p.line_segment([x.center() - vec2(4.0, 4.0), x.center() + vec2(4.0, 4.0)], Stroke::new(1.5, c));
                    p.line_segment([x.center() - vec2(4.0, -4.0), x.center() + vec2(4.0, -4.0)], Stroke::new(1.5, c));
                    let clicked = xr.clicked();
                    xr.on_hover_text(if index.is_none() {
                        "Not read yet: take it off the list."
                    } else if asking {
                        "Click again: its rows leave the timeline. The evidence itself is not touched."
                    } else {
                        "Take this piece, and its rows, out of the case."
                    });
                    if clicked {
                        if index.is_none() {
                            actions.push(Action::Unqueue(path.clone()));
                        } else if asking {
                            actions.push(Action::Remove(path.clone()));
                        } else {
                            app.confirm_remove = Some(path.clone());
                        }
                    }
                }
                resp.on_hover_text(tip);
            }
        });
        drop_box(app, ui, actions, DROP_H, "images, triage packages, folders");
    });
}

/// The height the box where evidence is dropped takes at the foot of the left panel.
const DROP_H: f32 = 108.0;

/// Where evidence is dropped: a box with a border that marches, lit while a file is held over
/// the window, and the two buttons that ask for the same with a dialog.
fn drop_box(app: &App, ui: &mut Ui, actions: &mut Vec<Action>, height: f32, what: &str) {
    ui.add_space(8.0);
    let (zone, _) = ui.allocate_exact_size(vec2(ui.available_width(), height - 8.0), Sense::hover());
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    let p = ui.painter();
    p.rect_filled(zone, 12, tint(theme::ACCENT, if hovering { 0.14 } else { 0.035 }));
    fx::marching_border(p, zone.shrink(1.5), if app.effects || hovering { app.time } else { 0.0 }, tint(theme::ACCENT, if hovering { 1.0 } else { 0.45 }), 1.4);
    label(ui, zone.center_top() + vec2(0.0, 22.0), Align2::CENTER_CENTER, "Drop evidence here", 13.5, theme::TEXT);
    label(ui, zone.center_top() + vec2(0.0, 41.0), Align2::CENTER_CENTER, what, 11.0, theme::DIM);
    let buttons = Rect::from_center_size(zone.center_bottom() - vec2(0.0, 24.0), vec2(zone.width() - 24.0, 28.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(buttons).layout(Layout::left_to_right(Align::Center)), |ui| {
        let third = (buttons.width() - 16.0) / 3.0;
        if ui.add_sized([third, 26.0], egui::Button::new(RichText::new("Add files…").color(theme::SILVER)).corner_radius(8)).clicked() {
            actions.push(Action::AddFilesDialog);
        }
        if ui.add_sized([third, 26.0], egui::Button::new(RichText::new("Add a folder…").color(theme::SILVER)).corner_radius(8)).clicked() {
            actions.push(Action::AddFolderDialog);
        }
        if ui.add_sized([third, 26.0], egui::Button::new(RichText::new("This computer").color(theme::SILVER)).corner_radius(8)).on_hover_text(THIS_MACHINE_HINT).clicked() {
            actions.push(Action::ThisMachine);
        }
    });
}

/// Timelines opened without a case: the files, each with its rows, and the box where evidence
/// is dropped to start a case, as the panel of a case has it.
pub(super) fn timelines(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    egui::Panel::left("timelines").exact_size(312.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(tint(theme::PANEL, 0.74)).inner_margin(egui::Margin { left: 14, right: 12, top: 14, bottom: 10 })).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("TIMELINES").font(theme::font(11.0)).color(theme::DIM));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new("no case").font(theme::font(11.0)).color(theme::FAINT));
            });
        });
        ui.add_space(4.0);
        let list_h = (ui.available_height() - DROP_H - 14.0).max(60.0);
        egui::ScrollArea::vertical().id_salt("timeline_list").auto_shrink([false, false]).max_height(list_h).show(ui, |ui| {
            let w = ui.available_width();
            for (n, path) in app.loose.iter().enumerate() {
                let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| path.display().to_string());
                let rows = app.loose_rows.get(n).copied().unwrap_or(0);
                let (rect, resp) = ui.allocate_exact_size(vec2(w, 60.0), Sense::hover());
                let p = ui.painter();
                let body = rect.shrink2(vec2(0.0, 3.0));
                p.rect_filled(body, 10, tint(if resp.hovered() { theme::CARD_HI } else { theme::CARD }, 0.92));
                p.rect_stroke(body, 10, Stroke::new(1.0, theme::BORDER_SOFT), egui::StrokeKind::Inside);
                p.rect_filled(Rect::from_min_max(body.left_top() + vec2(0.0, 10.0), body.left_bottom() + vec2(3.0, -10.0)), 2, theme::MOSS);
                let path_text = path.display().to_string();
                kind_glyph(ui, pos2(body.left() + 26.0, body.center().y), &path_text, false, tint(theme::MOSS, 0.9));
                let text_clip = Rect::from_min_max(pos2(body.left() + 48.0, body.top()), pos2(body.right() - 10.0, body.bottom()));
                clipped(ui, text_clip, pos2(text_clip.left(), body.top() + 17.0), Align2::LEFT_CENTER, &name, theme::font(13.0), theme::TEXT);
                clipped(ui, text_clip, pos2(text_clip.left(), body.top() + 36.0), Align2::LEFT_CENTER, &format!("{} row(s) · marks are written to it", thousands(rows as u64)), theme::font(11.0), tint(theme::MOSS, 0.95));
                resp.on_hover_text(path_text);
            }
        });
        drop_box(app, ui, actions, DROP_H, "starts a case: these timelines stay as they are");
    });
}

// ───────────────────────────── no case yet ─────────────────────────────

pub(super) fn welcome(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    let area = ui.available_rect_before_wrap();
    let zone = Rect::from_center_size(area.center(), vec2(area.width().min(760.0), area.height().min(480.0)));
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    let p = ui.painter();
    fx::halo(p, zone, 18, theme::ACCENT, 0.25 + 0.35 * fx::pulse(app.time, 4.0) + if hovering { 0.5 } else { 0.0 });
    p.rect_filled(zone, 18, tint(theme::CARD, 0.82));
    fx::marching_border(p, zone.shrink(10.0), app.time, tint(theme::ACCENT, if hovering { 1.0 } else { 0.5 }), 1.6);
    let emblem = zone.center_top() + vec2(0.0, 104.0);
    fx::compass(p, emblem, 72.0, app.time, app.effects, theme::GOLD);
    mark(app, p, emblem, 138.0, 1.0);
    p.text(zone.center_top() + vec2(0.0, 216.0), Align2::CENTER_CENTER, "R A N G E R   O F   T H E   M O O N L I T   L A N D", theme::display(11.0), tint(theme::GOLD, 0.9));
    fx::flourish(p, zone.center_top() + vec2(0.0, 234.0), 170.0, theme::GOLD);
    p.text(zone.center_top() + vec2(0.0, 262.0), Align2::CENTER_CENTER, "Drop evidence to start a case", theme::display(25.0), theme::MOON);
    label(ui, zone.center_top() + vec2(0.0, 294.0), Align2::CENTER_CENTER, "Disk images (E01, VMDK, VHDX, QCOW2, raw), triage packages (zip, tar), mounted volumes and folders.", 13.0, theme::DIM);
    label(ui, zone.center_top() + vec2(0.0, 314.0), Align2::CENTER_CENTER, "Faramir reads what persists on each host and tells you which entries are worth your time.", 13.0, theme::DIM);
    let row = Rect::from_center_size(zone.center_bottom() - vec2(0.0, 70.0), vec2(620.0, 36.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(row).layout(Layout::left_to_right(Align::Center)), |ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        if primary(ui, "Add files…", app.time, app.effects) {
            actions.push(Action::AddFilesDialog);
        }
        if ghost(ui, "Add a folder…").clicked() {
            actions.push(Action::AddFolderDialog);
        }
        if ghost(ui, "This computer").on_hover_text(THIS_MACHINE_HINT).clicked() {
            actions.push(Action::ThisMachine);
        }
        if ghost(ui, "Open a case…").clicked() {
            actions.push(Action::OpenCaseDialog);
        }
    });
    label(ui, zone.center_bottom() - vec2(0.0, 30.0), Align2::CENTER_CENTER, "The same from a terminal:  faramir --case <name> -f <evidence>", 11.5, theme::FAINT);
}

/// The reading of the run going on, drawn in `rect`: everything when the case
/// has nothing to show yet, a band of it under a case that is being added to.
fn reading_picture(app: &App, p: &egui::Painter, rect: Rect) {
    let done = app.live.values().filter(|l| matches!(l, Live::Done(_) | Live::Failed)).count();
    let mut names: Vec<String> = app.live.iter().filter(|(_, v)| matches!(v, Live::Reading(_))).map(|(k, _)| Path::new(k).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()).collect();
    names.sort();
    let names = if names.is_empty() { app.run_phase.clone() } else { names.join("  ·  ") };
    let shown = super::reading::Shown {
        reading: &app.reading,
        names,
        pieces: (done, app.live.len()),
        elapsed: app.run.as_ref().map(|r| r.started.elapsed().as_secs_f64()).unwrap_or(0.0),
        waiting: app.run_waiting.as_deref(),
    };
    super::reading::draw(p, rect, app.time, &shown, app.effects, 1.0);
}

/// A case with evidence and no timeline yet: what is waiting, what is being read.
pub(super) fn waiting(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    let area = ui.available_rect_before_wrap();
    let c = area.center();
    // (carving and hunting have a picture of their own: see `rites`)
    if app.busy() && (app.stage.hunting || !app.stage.carving().is_empty()) {
        return;
    }
    if app.busy() {
        // what is being read, as the run says it: its steps, each technique as it ends
        reading_picture(app, ui.painter(), area.shrink(8.0));
        if app.effects {
            ui.ctx().request_repaint();
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
        }
        return;
    }
    mark(app, ui.painter(), c - vec2(0.0, 84.0), 120.0, 0.9);
    let (title, sub) = if !app.queued.is_empty() {
        (format!("{} piece(s) of evidence ready", app.queued.len()), "Analyse reads them, hunts the rows of the whole case and writes the timeline.")
    } else if app.case.is_some() {
        ("The case has no rows".to_string(), "Its evidence gave nothing that persists, or could not be read: see each piece on the left.")
    } else {
        ("A new case".to_string(), "Drop its evidence on the window, or add it with the buttons on the left.")
    };
    label(ui, c + vec2(0.0, 6.0), Align2::CENTER_CENTER, title, 22.0, theme::TEXT);
    label(ui, c + vec2(0.0, 36.0), Align2::CENTER_CENTER, sub, 13.0, theme::DIM);
    if !app.queued.is_empty() {
        let row = Rect::from_center_size(c + vec2(0.0, 84.0), vec2(170.0, 36.0));
        ui.scope_builder(egui::UiBuilder::new().max_rect(row).layout(Layout::left_to_right(Align::Center)), |ui| {
            if primary(ui, &format!("Analyse {} new", app.queued.len()), app.time, app.effects) {
                actions.push(if app.case.is_none() { Action::OpenOptions } else { Action::Analyse });
            }
        });
    }
}

// ───────────────────────────── what narrows the rows ─────────────────────────────

pub(super) fn filter_bar(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 7.0;
        let before = app.filter.text.clone();
        let search = ui.add(egui::TextEdit::singleline(&mut app.filter.text).hint_text("Search all…  (Ctrl+F)").desired_width(200.0));
        if std::mem::take(&mut app.focus_search) {
            search.request_focus();
        }
        if app.filter.text != before {
            let grown = app.grown_from;
            app.refilter();
            // typing does not make the charts open again at every letter
            if app.time - grown > 0.9 {
                app.grown_from = app.time - 0.6;
            }
        }
        let _ = search;
        let mut typed = std::mem::take(&mut app.hold_text);
        filter_menu(app, &mut typed, ui, actions);
        app.hold_text = typed;
        for slot in [4usize, 3, 0, 1, 2] {
            let n = app.timeline.states[slot];
            if n == 0 {
                continue;
            }
            if chip(ui, &format!("{} {}", theme::state_label(slot), thousands(n as u64)), app.filter.states[slot], theme::STATE[slot]) {
                actions.push(Action::Pick(Pick::State(slot)));
            }
        }
        let marked = app.timeline.marked;
        if marked > 0 && chip(ui, &format!("marked {marked}"), app.filter.marked, theme::VIOLET) {
            actions.push(Action::Pick(Pick::Marked));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if (!app.filter.is_empty() || !app.named.is_empty()) && ghost(ui, "Clear").clicked() {
                actions.push(Action::ClearFilter);
            }
            // the rows shown, when they are a choice and not the whole timeline
            let some = !app.shown.is_empty() && app.shown.len() < app.timeline.rows.len() && app.shown.len() <= super::agent::MOST_ROWS;
            if some && ghost(ui, "in agentc00pr").on_hover_text(format!("The {} row(s) shown, in agentc00pr's window: the case this timeline is in, on them alone, next to what the other tools say of the same hosts. Offered for up to {} rows.", app.shown.len(), super::agent::MOST_ROWS)).clicked() {
                actions.push(Action::ToAgent(app.shown.clone()));
            }
            if app.view == View::Timeline && chip(ui, "highest score first", app.by_score, theme::EMBER) {
                actions.push(Action::ToggleOrder);
            }
            views_menu(app, ui, actions);
            // how many rows are shown, in what room the chips leave: never written over them
            let room = ui.available_width() - 8.0;
            let font = theme::font(12.0);
            let width_of = |text: &str| ui.painter().layout_no_wrap(text.to_string(), font.clone(), theme::DIM).size().x;
            if let Some(text) = rows_shown(app.shown.len() as u64, app.timeline.rows.len() as u64, room, width_of) {
                ui.label(RichText::new(text).font(font.clone()).color(theme::DIM));
            }
        });
    });
    if narrowed(app) {
        // what the rows are narrowed by, on a line of its own: as many as it takes, never over the bar
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(7.0, 5.0);
            narrowing_chips(app, ui, actions);
        });
    }
    ui.add_space(6.0);
}

/// Whether the rows are narrowed by something the bar has no chip of its own for.
fn narrowed(app: &App) -> bool {
    let f = &app.filter;
    !app.named.is_empty()
        || f.host.is_some()
        || f.technique.is_some()
        || (f.from.is_some() && f.to.is_some())
        || !f.without_hosts.is_empty()
        || !f.without_techniques.is_empty()
        || f.found.is_some()
        || f.gone
        || f.user.is_some()
        || f.system.is_some()
        || f.score.is_some()
        || f.hour.is_some()
        || !f.holds.is_empty()
}

/// A chip for each thing the rows are narrowed by; a click on it lets it go.
fn narrowing_chips(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    for h in app.filter.holds.clone() {
        if chip(ui, &format!("{}  ×", h.said()), true, if h.without { theme::STEEL } else { theme::ACCENT }) {
            actions.push(Action::Pick(Pick::Holds(h)));
        }
    }
    if let Some(h) = app.filter.host.clone() {
        if chip(ui, &format!("host: {h}  ×"), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::Host(h)));
        }
    }
    if let Some(t) = app.filter.technique.clone() {
        if chip(ui, &format!("{t}  ×"), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::Technique(t)));
        }
    }
    for h in app.filter.without_hosts.clone() {
        if chip(ui, &format!("not host: {h}  ×"), true, theme::STEEL) {
            actions.push(Action::Pick(Pick::WithoutHost(h)));
        }
    }
    for t in app.filter.without_techniques.clone() {
        if chip(ui, &format!("not: {t}  ×"), true, theme::STEEL) {
            actions.push(Action::Pick(Pick::WithoutTechnique(t)));
        }
    }
    if let Some(s) = app.filter.found.clone() {
        if chip(ui, &format!("found: {s}  ×"), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::Found(s)));
        }
    }
    if app.filter.gone && chip(ui, "gone from the live system  ×", true, theme::SILVER) {
        actions.push(Action::Pick(Pick::Gone));
    }
    if let Some(u) = app.filter.user.clone() {
        if chip(ui, &format!("user: {}  ×", or_none(&u)), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::User(u)));
        }
    }
    if let Some(s) = app.filter.system.clone() {
        if chip(ui, &format!("{s}  ×"), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::System(s)));
        }
    }
    if let (Some(said), Some((lo, hi))) = (app.filter.score_said(), app.filter.score) {
        if chip(ui, &format!("{said}  ×"), true, theme::EMBER) {
            actions.push(Action::Pick(Pick::Score(lo, hi)));
        }
    }
    if let (Some(said), Some((d, h))) = (app.filter.hour_said(), app.filter.hour) {
        if chip(ui, &format!("{said}  ×"), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::Hour(d, h)));
        }
    }
    if let (Some(a), Some(b)) = (app.filter.from, app.filter.to) {
        if chip(ui, &format!("{} → {}  ×", data::format_time(a, true), data::format_time(b, true)), true, theme::SILVER) {
            app.filter.from = None;
            app.filter.to = None;
            app.refilter();
        }
    }
    if !app.named.is_empty() && chip(ui, &format!("{} named  ×", app.named.len()), true, theme::GOLD) {
        actions.push(Action::ClearNamed);
    }
}

/// How a value that is empty is written in a menu or on a chip.
fn or_none(name: &str) -> &str {
    if name.is_empty() {
        "(none)"
    } else {
        name
    }
}

/// The values a menu offers to narrow by, each with its rows, the one kept
/// now marked: a click keeps it, a click on the one kept lets it go.
fn values_menu(ui: &mut Ui, items: &[(String, usize)], kept: Option<&str>, pick: impl Fn(String) -> Pick, actions: &mut Vec<Action>) {
    ui.set_min_width(240.0);
    egui::ScrollArea::vertical().max_height(340.0).show(ui, |ui| {
        for (name, n) in items {
            if ui.selectable_label(kept == Some(name.as_str()), format!("{}   ·   {}", or_none(name), thousands(*n as u64))).clicked() {
                actions.push(Action::Pick(pick(name.clone())));
                ui.close();
            }
        }
    });
}

/// The column of the table that is `x` to the right of where the first one
/// starts, as a text filter names it, and what the row has there: what a right
/// click on a cell offers to ask for. `widths` are those of the columns before
/// the command, which takes what is left. The state and the score of the hunt
/// are not texts: a click on them asks of why the hunt said it.
pub(super) fn cell_at(x: f32, widths: &[f32; 7], r: &data::Row) -> (&'static str, String) {
    let mut right = 0.0;
    for (i, w) in widths.iter().enumerate() {
        right += w;
        if x < right {
            return match i {
                0 => ("time", r.cols[col::TIME].clone()),
                1 => ("host", r.cols[col::HOST].clone()),
                2 | 3 => ("why", String::new()),
                4 => ("technique", r.technique.clone()),
                5 => ("state", r.cols[col::STATE].clone()),
                _ => ("user", r.user().to_string()),
            };
        }
    }
    ("command", r.cols[col::COMMAND].clone())
}

/// A text asked of one column: a box to type it in, and the two things to
/// ask (Enter asks for the rows that hold it).
fn text_in_column(ui: &mut Ui, column: &str, typed: &mut String, actions: &mut Vec<Action>) {
    ui.set_min_width(240.0);
    let edit = ui.add(egui::TextEdit::singleline(typed).hint_text(format!("a text in {column}")).desired_width(224.0));
    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    let mut ask = None;
    ui.horizontal(|ui| {
        if ui.button("Contains").clicked() || enter {
            ask = Some(false);
        }
        if ui.button("Does not contain").clicked() {
            ask = Some(true);
        }
    });
    if let (Some(without), false) = (ask, typed.is_empty()) {
        actions.push(Action::Pick(Pick::Holds(data::Holds { column: column.to_string(), text: std::mem::take(typed), without })));
        ui.close();
    }
}

/// What a hunt says of a row, as a menu: each state with its rows.
fn hunt_menu(app: &App, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.set_min_width(200.0);
    for slot in [4usize, 3, 0, 1, 2] {
        let n = app.timeline.states[slot];
        if n > 0 && ui.selectable_label(app.filter.states[slot], format!("{}   ·   {}", theme::state_label(slot), thousands(n as u64))).clicked() {
            actions.push(Action::Pick(Pick::State(slot)));
            ui.close();
        }
    }
}

/// The scores a menu offers: this much or more.
fn score_menu(app: &App, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.set_min_width(160.0);
    for lo in [10u8, 20, 30, 40, 50, 60] {
        if ui.selectable_label(app.filter.score == Some((lo, 100)), format!("{lo} or more")).clicked() {
            actions.push(Action::Pick(Pick::Score(lo, 100)));
            ui.close();
        }
    }
}

/// Every part the rows can be narrowed by, in one menu: what the charts and
/// the headers of the table do with a click, where it is looked for first.
fn filter_menu(app: &App, typed: &mut String, ui: &mut Ui, actions: &mut Vec<Action>) {
    let (f, t) = (&app.filter, &app.timeline);
    ui.menu_button(RichText::new("Filter").color(theme::SILVER), |ui| {
        ui.set_min_width(230.0);
        ui.label(RichText::new("ONLY THE ROWS OF").font(theme::font(10.5)).color(theme::FAINT));
        ui.menu_button(format!("A host  ({})", t.hosts.len()), |ui| values_menu(ui, &t.hosts, f.host.as_deref(), Pick::Host, actions));
        ui.menu_button(format!("A technique  ({})", t.techniques.len()), |ui| values_menu(ui, &t.techniques, f.technique.as_deref(), Pick::Technique, actions));
        ui.menu_button("What the hunt says", |ui| hunt_menu(app, ui, actions));
        ui.menu_button("A score", |ui| score_menu(app, ui, actions));
        ui.menu_button("How it was found  (live, deleted…)", |ui| values_menu(ui, &t.found, f.found.as_deref(), Pick::Found, actions));
        ui.menu_button(format!("A user  ({})", t.users.len()), |ui| values_menu(ui, &t.users, f.user.as_deref(), Pick::User, actions));
        if t.systems.len() > 1 {
            ui.menu_button("A system", |ui| values_menu(ui, &t.systems, f.system.as_deref(), Pick::System, actions));
        }
        ui.separator();
        ui.label(RichText::new("A TEXT A COLUMN HOLDS, OR DOES NOT").font(theme::font(10.5)).color(theme::FAINT));
        for (column, _) in data::TEXT_COLUMNS {
            ui.menu_button(format!("In {column}…"), |ui| text_in_column(ui, column, typed, actions));
        }
        ui.separator();
        if ui.selectable_label(f.gone, "No longer on the live system").clicked() {
            actions.push(Action::Pick(Pick::Gone));
            ui.close();
        }
        if ui.selectable_label(f.marked, format!("What I marked   ·   {}", t.marked)).clicked() {
            actions.push(Action::Pick(Pick::Marked));
            ui.close();
        }
        ui.separator();
        ui.label(RichText::new("A click on a chart of the overview or on a header of the table does the same; a right click on a row narrows to what it has, or leaves it out.").font(theme::font(11.0)).color(theme::FAINT));
    });
}

/// `300 of 6,565 row(s)` in the filter bar, `300 / 6,565` where that does not
/// fit, and nothing where neither does: the count is the first thing to go in
/// a narrow window, the Timeline tab carries it too.
fn rows_shown(shown: u64, all: u64, room: f32, width_of: impl Fn(&str) -> f32) -> Option<String> {
    [format!("{} of {} row(s)", thousands(shown), thousands(all)), format!("{} / {}", thousands(shown), thousands(all))].into_iter().find(|text| width_of(text) <= room)
}

/// The views: the usual questions, the analyst's own, and keeping the one shown.
fn views_menu(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    let current = data::builtin_views().into_iter().chain(app.views.iter().cloned()).find(|v| v.filter == app.filter && v.by_score == app.by_score);
    let title = current.as_ref().map(|v| format!("View: {}", v.name)).unwrap_or_else(|| "Views".to_string());
    ui.menu_button(RichText::new(title).color(theme::SILVER), |ui| {
        ui.set_min_width(280.0);
        ui.label(RichText::new("THE USUAL QUESTIONS").font(theme::font(10.5)).color(theme::FAINT));
        for v in data::builtin_views() {
            let on = current.as_ref() == Some(&v);
            if ui.selectable_label(on, &v.name).clicked() {
                actions.push(Action::ApplyView(Box::new(v)));
                ui.close();
            }
        }
        ui.separator();
        ui.label(RichText::new("YOURS, KEPT IN THE CASE").font(theme::font(10.5)).color(theme::FAINT));
        if app.views.is_empty() {
            ui.label(RichText::new("none yet").font(theme::font(12.0)).color(theme::FAINT));
        }
        for v in app.views.clone() {
            ui.horizontal(|ui| {
                let on = current.as_ref() == Some(&v);
                if ui.selectable_label(on, &v.name).clicked() {
                    actions.push(Action::ApplyView(Box::new(v.clone())));
                    ui.close();
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Label::new(RichText::new("delete").font(theme::font(11.0)).color(theme::FAINT)).sense(Sense::click())).clicked() {
                        actions.push(Action::DeleteView(v.name.clone()));
                    }
                });
            });
        }
        ui.separator();
        ui.label(RichText::new("KEEP WHAT IS SHOWN NOW").font(theme::font(10.5)).color(theme::FAINT));
        ui.horizontal(|ui| {
            let edit = ui.add(egui::TextEdit::singleline(&mut app.view_name).hint_text("a name for this view").desired_width(180.0));
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Save").clicked() || enter) && app.case.is_some() {
                actions.push(Action::SaveView(app.view_name.clone()));
                ui.close();
            }
        });
    });
}

// ───────────────────────────── the overview ─────────────────────────────

/// One figure of the case, counted up as the view opens.
#[allow(clippy::too_many_arguments)]
fn figure(ui: &Ui, rect: Rect, name: &str, value: u64, note: &str, color: Color32, pace: Pace, lit: bool) {
    let p = ui.painter();
    if lit && value > 0 {
        fx::halo(p, rect, 12, color, 0.35 + if pace.alive { 0.35 * fx::pulse(pace.time, 2.6) } else { 0.0 });
    }
    fx::card(p, rect, tint(theme::CARD, 0.93), if lit && value > 0 { tint(color, 0.6) } else { theme::BORDER_SOFT });
    p.rect_filled(Rect::from_min_max(rect.left_top() + vec2(0.0, 18.0), rect.left_bottom() + vec2(3.0, -18.0)), 2, color);
    label(ui, rect.left_top() + vec2(18.0, 14.0), Align2::LEFT_TOP, name.to_uppercase(), 10.5, theme::DIM);
    let shown = (value as f64 * fx::ease(pace.grow) as f64).round() as u64;
    label(ui, rect.left_top() + vec2(18.0, 31.0), Align2::LEFT_TOP, thousands(shown), 28.0, if lit && value > 0 { color } else { theme::TEXT });
    clipped(ui, rect.shrink(6.0), rect.left_bottom() + vec2(18.0, -11.0), Align2::LEFT_BOTTOM, note, theme::font(11.0), theme::FAINT);
}

pub(super) fn overview(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    filter_bar(app, ui, actions);
    let pace = pace(app);
    egui::ScrollArea::vertical().id_salt("overview").auto_shrink([false, false]).show(ui, |ui| {
        let w = ui.available_width() - 6.0;
        let gap = 12.0f32;
        let (kpi_h, time_h, mid_h, low_h, list_h) = (96.0f32, 214.0f32, 236.0f32, 300.0f32, 30.0 + 30.0 * app.figures.top.len().min(12) as f32 + 34.0);
        let (area, _) = ui.allocate_exact_size(vec2(w, kpi_h + time_h + mid_h + low_h + list_h + gap * 4.0 + 8.0), Sense::hover());
        let mut y = area.top();
        let split = |y: f32, h: f32, parts: &[f32]| -> Vec<Rect> {
            let total: f32 = parts.iter().sum();
            let free = w - gap * (parts.len() as f32 - 1.0);
            let mut x = area.left();
            parts
                .iter()
                .map(|p| {
                    let cw = free * p / total;
                    let r = Rect::from_min_size(pos2(x, y), vec2(cw, h));
                    x += cw + gap;
                    r
                })
                .collect()
        };

        // the figures of the case
        let f = &app.figures;
        let hosts = f.hosts.len() as u64;
        let flagged_hosts = f.hosts.iter().filter(|h| h.1[3] + h.1[4] > 0).count();
        let evidence = app.case.as_ref().map(|c| c.evidence.len()).unwrap_or(0) as u64;
        let cards = split(y, kpi_h, &[1.0, 1.0, 1.0, 1.0, 1.0]);
        figure(ui, cards[0], "significant", f.states[4] as u64, "pass the bar of the hunt", theme::EMBER, pace, true);
        figure(ui, cards[1], "candidate", f.states[3] as u64, "worth a look", theme::AMBER, pace, true);
        figure(ui, cards[2], "rows", app.shown.len() as u64, &format!("{} habitual", thousands(f.states[0] as u64)), theme::ACCENT, pace, false);
        figure(ui, cards[3], "hosts", hosts, &format!("{flagged_hosts} with something flagged"), theme::STEEL, pace, false);
        figure(ui, cards[4], "evidence", evidence, &app.case.as_ref().and_then(|c| c.settings.baseline.clone()).map(|b| format!("investigated from {b}")).unwrap_or_else(|| "no baseline date".to_string()), theme::SILVER, pace, false);
        // each figure is a way in: a click narrows to it, or opens where it is read
        let on_figure: [(Action, bool, &str); 5] = [
            (Action::Pick(Pick::State(4)), app.filter.states[4], "Click: only the significant rows (again: every row)"),
            (Action::Pick(Pick::State(3)), app.filter.states[3], "Click: only the candidate rows (again: every row)"),
            (Action::Show(View::Timeline), false, "Click: these rows, in the table"),
            (Action::Show(View::Explorer), false, "Click: the hosts as a map, each opening into what persists on it"),
            (Action::OpenOptions, false, "Click: the options of the case, the date it is investigated from among them"),
        ];
        for (i, (action, on, hint)) in on_figure.into_iter().enumerate() {
            let resp = ui.interact(cards[i], ui.scope_id().with(("figure", i)), Sense::click());
            if resp.hovered() || on {
                ui.painter().rect_stroke(cards[i], 12, Stroke::new(1.0, tint(theme::TEXT, if on { 0.85 } else { 0.45 })), egui::StrokeKind::Inside);
            }
            if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(hint).clicked() {
                actions.push(action);
            }
        }
        y += kpi_h + gap;

        // rows over time
        let r = Rect::from_min_size(pos2(area.left(), y), vec2(w, time_h));
        let note = if f.histogram.undated > 0 { format!("{} row(s) with no date are not drawn · click a bar or drag to keep a span", f.histogram.undated) } else { "click a bar or drag to keep a span".to_string() };
        let inner = charts::card(ui, r, "Persistence over time", &note);
        let kept = app.filter.from.zip(app.filter.to);
        if let Some(pick) = charts::over_time(ui, inner, &f.histogram, app.baseline_instant(), kept, pace) {
            actions.push(Action::Pick(pick));
        }
        y += time_h + gap;

        let mid = split(y, mid_h, &[0.9, 1.15, 1.0]);
        let inner = charts::card(ui, mid[0], "What the hunt says", "");
        if let Some(pick) = charts::states(ui, inner, f.states, app.filter.states, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card(ui, mid[1], "Techniques", &format!("{} in the rows shown", f.techniques.len()));
        if let Some(pick) = charts::named_bars(ui, inner, &f.techniques, app.filter.technique.as_deref(), false, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card(ui, mid[2], "Hosts", &format!("{}", f.hosts.len()));
        if let Some(pick) = charts::named_bars(ui, inner, &f.hosts, app.filter.host.as_deref(), true, pace) {
            actions.push(Action::Pick(pick));
        }
        y += mid_h + gap;

        let low = split(y, low_h, &[1.25, 1.0, 0.8]);
        let inner = charts::card(ui, low[0], "Where it was flagged", "host by technique · the colour is the highest score");
        if let Some(pick) = charts::heatmap(ui, inner, &f.matrix, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card(ui, low[1], "When it is written", "UTC · amber: nights and weekends");
        if let Some(pick) = charts::week(ui, inner, &f.week, app.filter.hour, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card(ui, low[2], "Scores", "of what was flagged");
        if let Some(pick) = charts::score_bars(ui, inner, f.scores, app.filter.score, pace) {
            actions.push(Action::Pick(pick));
        }
        y += low_h + gap;

        // the rows to read first
        let r = Rect::from_min_size(pos2(area.left(), y), vec2(w, list_h));
        let inner = charts::card(ui, r, "Read these first", "the highest scores of what was flagged · click to open the row");
        if f.top.is_empty() {
            charts::empty(ui, inner, "nothing flagged in the rows shown");
        }
        for (i, &row) in f.top.iter().take(12).enumerate() {
            let line = Rect::from_min_size(inner.left_top() + vec2(0.0, 30.0 * i as f32), vec2(inner.width(), 28.0));
            let resp = ui.interact(line, ui.scope_id().with(("top", i)), Sense::click());
            let r = &app.timeline.rows[row as usize];
            let c = theme::state_color(r.hunt);
            let p = ui.painter();
            let appear = fx::ease((pace.grow * 2.0 - i as f32 * 0.08).clamp(0.0, 1.0));
            p.rect_filled(line, 6, tint(if resp.hovered() { theme::CARD_HI } else { theme::BG_DEEP }, 0.75 * appear));
            p.rect_filled(Rect::from_min_max(line.left_top() + vec2(0.0, 5.0), line.left_bottom() + vec2(3.0, -5.0)), 2, tint(c, appear));
            let score_r = Rect::from_min_size(line.left_top() + vec2(12.0, 5.0), vec2(40.0, 18.0));
            p.rect_filled(score_r, 9, tint(theme::heat(r.score as f32), 0.9 * appear));
            label(ui, score_r.center(), Align2::CENTER_CENTER, r.score, 11.5, theme::BG_DEEP);
            let mid_y = line.center().y;
            let mut x = line.left() + 62.0;
            for (text, width, color, mono) in [
                (r.cols[col::HOST].as_str(), 120.0f32, theme::TEXT, false),
                (r.technique.as_str(), 190.0, theme::SILVER, false),
                (r.when(16), 126.0, theme::DIM, true),
            ] {
                clipped(ui, Rect::from_min_max(pos2(x, line.top()), pos2(x + width - 8.0, line.bottom())), pos2(x, mid_y), Align2::LEFT_CENTER, text, if mono { theme::mono(11.5) } else { theme::font(12.5) }, tint(color, appear));
                x += width;
            }
            clipped(ui, Rect::from_min_max(pos2(x, line.top()), line.right_bottom() - vec2(8.0, 0.0)), pos2(x, mid_y), Align2::LEFT_CENTER, &r.cols[col::COMMAND], theme::mono(11.5), tint(theme::TEXT, appear));
            let clicked = resp.clicked();
            resp.on_hover_text(format!("{}\n\n{}", r.cols[col::COMMAND], r.cols[col::WHY]));
            if clicked {
                actions.push(Action::Select(Some(row)));
            }
        }
    });
}

// ───────────────────────────── the timeline ─────────────────────────────

const ROW_H: f32 = 27.0;

pub(super) fn timeline(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    filter_bar(app, ui, actions);
    if let Some(row) = app.selected {
        detail(app, ui, row, actions);
    }
    let pace = pace(app);
    let w = ui.available_width();
    // the columns: what is fixed, and the command line takes the rest
    let fixed = [("TIME (UTC)", 150.0f32), ("HOST", 118.0), ("HUNT", 112.0), ("SCORE", 64.0), ("TECHNIQUE", 190.0), ("STATE", 96.0), ("USER", 110.0)];
    let fixed_w: f32 = fixed.iter().map(|c| c.1).sum();
    let (head, _) = ui.allocate_exact_size(vec2(w, 26.0), Sense::hover());
    ui.painter().rect_filled(head, 7, tint(theme::CARD, 0.9));
    let mut x = head.left() + 14.0;
    let mut typed = std::mem::take(&mut app.hold_text);
    for (name, cw) in fixed {
        // the time and the score put the rows in order
        let sorts = match name {
            "TIME (UTC)" => Some(false),
            "SCORE" => Some(true),
            _ => None,
        };
        let on = sorts == Some(app.by_score);
        // the other headers narrow: a click lists what the column has
        let narrows = matches!(name, "HOST" | "HUNT" | "TECHNIQUE" | "STATE" | "USER");
        let narrowed = match name {
            "HOST" => app.filter.host.is_some() || !app.filter.without_hosts.is_empty(),
            "HUNT" => app.filter.states.iter().any(|s| *s),
            "TECHNIQUE" => app.filter.technique.is_some() || !app.filter.without_techniques.is_empty(),
            "STATE" => app.filter.found.is_some() || app.filter.gone,
            "USER" => app.filter.user.is_some(),
            _ => false,
        } || app.filter.holds.iter().any(|h| h.column == name.to_lowercase());
        if narrows {
            let r = ui.interact(Rect::from_min_size(pos2(x - 6.0, head.top()), vec2(cw - 4.0, head.height())), ui.scope_id().with(("head", name)), Sense::click());
            if r.hovered() {
                ui.painter().rect_filled(r.rect, 6, tint(theme::ACCENT, 0.10));
            }
            let (f, t) = (&app.filter, &app.timeline);
            egui::Popup::menu(&r).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
                if name != "HUNT" {
                    text_in_column(ui, &name.to_lowercase(), &mut typed, actions);
                    ui.separator();
                }
                match name {
                    "HOST" => values_menu(ui, &t.hosts, f.host.as_deref(), Pick::Host, actions),
                    "HUNT" => hunt_menu(app, ui, actions),
                    "TECHNIQUE" => values_menu(ui, &t.techniques, f.technique.as_deref(), Pick::Technique, actions),
                    "STATE" => values_menu(ui, &t.found, f.found.as_deref(), Pick::Found, actions),
                    _ => values_menu(ui, &t.users, f.user.as_deref(), Pick::User, actions),
                }
            });
            r.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Click: the rows that hold a text here, or do not, or only those of one of these");
        }
        let on = on || narrowed;
        if let Some(by_score) = sorts {
            let r = ui.interact(Rect::from_min_size(pos2(x - 6.0, head.top()), vec2(cw - 4.0, head.height())), ui.scope_id().with(("head", name)), Sense::click());
            if r.hovered() {
                ui.painter().rect_filled(r.rect, 6, tint(theme::ACCENT, 0.10));
            }
            if r.on_hover_text(if by_score { "Highest score first" } else { "In order of time" }).clicked() && app.by_score != by_score {
                actions.push(Action::ToggleOrder);
            }
        }
        let drawn = label(ui, pos2(x, head.center().y), Align2::LEFT_CENTER, name, 10.5, if on { theme::ACCENT } else { theme::DIM });
        if narrows && !narrowed {
            // a header that narrows says so: a small mark to open it by
            let c = pos2(drawn.right() + 8.0, head.center().y + 0.5);
            ui.painter().add(egui::Shape::convex_polygon(vec![c + vec2(-3.0, -1.5), c + vec2(3.0, -1.5), c + vec2(0.0, 2.5)], theme::FAINT, Stroke::NONE));
        }
        if on {
            let c = pos2(drawn.right() + 9.0, head.center().y + 0.5);
            ui.painter().add(egui::Shape::convex_polygon(vec![c + vec2(-4.0, -2.5), c + vec2(4.0, -2.5), c + vec2(0.0, 3.0)], theme::ACCENT, Stroke::NONE));
        }
        x += cw;
    }
    // the command is asked for a text it holds, or does not
    let asked = app.filter.holds.iter().any(|h| h.column == "command");
    let r = ui.interact(Rect::from_min_max(pos2(x - 6.0, head.top()), pos2(x + 110.0, head.bottom())), ui.scope_id().with(("head", "COMMAND")), Sense::click());
    if r.hovered() {
        ui.painter().rect_filled(r.rect, 6, tint(theme::ACCENT, 0.10));
    }
    egui::Popup::menu(&r).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| text_in_column(ui, "command", &mut typed, actions));
    r.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Click: the rows whose command holds a text, or does not");
    let drawn = label(ui, pos2(x, head.center().y), Align2::LEFT_CENTER, "COMMAND", 10.5, if asked { theme::ACCENT } else { theme::DIM });
    let c = pos2(drawn.right() + 8.0, head.center().y + 0.5);
    ui.painter().add(egui::Shape::convex_polygon(vec![c + vec2(-3.0, -1.5), c + vec2(3.0, -1.5), c + vec2(0.0, 2.5)], if asked { theme::ACCENT } else { theme::FAINT }, Stroke::NONE));
    app.hold_text = typed;

    let mut area = egui::ScrollArea::vertical().id_salt("timeline_rows").auto_shrink([false, false]);
    if let Some(n) = app.scroll_to.take() {
        area = area.vertical_scroll_offset((n as f32 * (ROW_H + ui.spacing().item_spacing.y) - 120.0).max(0.0));
    }
    if app.shown.is_empty() {
        let area = ui.available_rect_before_wrap();
        label(ui, area.center() - vec2(0.0, 14.0), Align2::CENTER_CENTER, "No row matches what is asked", 18.0, theme::TEXT);
        label(ui, area.center() + vec2(0.0, 12.0), Align2::CENTER_CENTER, "Esc, or Clear at the top right, shows every row again.", 12.5, theme::DIM);
        return;
    }
    let shown = &app.shown;
    let timeline = &app.timeline;
    let selected = app.selected;
    ui.spacing_mut().item_spacing.y = 2.0;
    area.show_rows(ui, ROW_H, shown.len(), |ui, range| {
        for n in range {
            let index = shown[n];
            let r = &timeline.rows[index as usize];
            let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width() - 4.0, ROW_H), Sense::click());
            let p = ui.painter();
            let c = theme::state_color(r.hunt);
            let is_selected = selected == Some(index);
            let flagged = r.hunt.is_flagged();
            if is_selected {
                fx::halo(p, rect, 7, theme::ACCENT, 0.55);
                p.rect_filled(rect, 7, tint(theme::ACCENT, 0.16));
                p.rect_stroke(rect, 7, Stroke::new(1.0, tint(theme::ACCENT, 0.8)), egui::StrokeKind::Inside);
            } else if resp.hovered() {
                p.rect_filled(rect, 7, tint(theme::CARD_HI, 0.95));
            } else if flagged {
                p.rect_filled(rect, 7, tint(c, if r.hunt == Hunt::Significant { 0.10 } else { 0.055 }));
            } else if n % 2 == 0 {
                p.rect_filled(rect, 7, tint(theme::CARD, 0.45));
            }
            if flagged {
                let beat = if r.hunt == Hunt::Significant && pace.alive { 0.55 + 0.45 * fx::pulse(pace.time + n as f64 * 0.13, 2.0) } else { 1.0 };
                p.rect_filled(Rect::from_min_max(rect.left_top() + vec2(0.0, 4.0), rect.left_bottom() + vec2(3.0, -4.0)), 2, tint(c, beat));
            }
            let y = rect.center().y;
            let mut x = rect.left() + 14.0;
            let quiet = !flagged && r.hunt != Hunt::None && r.hunt != Hunt::NotEvaluated;
            let ink = if quiet { theme::DIM } else { theme::TEXT };
            let cell = |x: f32, cw: f32| Rect::from_min_max(pos2(x, rect.top()), pos2(x + cw - 10.0, rect.bottom()));
            clipped(ui, cell(x, fixed[0].1), pos2(x, y), Align2::LEFT_CENTER, r.when(19), theme::mono(11.5), if r.time.is_some() { ink } else { theme::FAINT });
            x += fixed[0].1;
            clipped(ui, cell(x, fixed[1].1), pos2(x, y), Align2::LEFT_CENTER, &r.cols[col::HOST], theme::font(12.5), ink);
            x += fixed[1].1;
            if r.hunt != Hunt::None {
                let pill = Rect::from_min_size(pos2(x, y - 9.0), vec2(fixed[2].1 - 14.0, 18.0));
                p.rect_filled(pill, 9, tint(c, if flagged { 0.26 } else { 0.14 }));
                p.rect_stroke(pill, 9, Stroke::new(1.0, tint(c, if flagged { 0.9 } else { 0.4 })), egui::StrokeKind::Inside);
                clipped(ui, pill, pill.center(), Align2::CENTER_CENTER, &theme::state_label(data::state_slot(r.hunt)).replace("not evaluated", "not eval."), theme::font(11.0), if flagged { theme::TEXT } else { theme::DIM });
            }
            x += fixed[2].1;
            if r.score > 0 {
                let track = Rect::from_min_size(pos2(x, y + 6.0), vec2(fixed[3].1 - 18.0, 3.0));
                p.rect_filled(track, 1, tint(theme::BORDER, 0.8));
                p.rect_filled(Rect::from_min_size(track.min, vec2(track.width() * (r.score as f32 / 60.0).min(1.0), 3.0)), 1, theme::heat(r.score as f32));
                label(ui, pos2(x, y - 3.0), Align2::LEFT_CENTER, r.score, 12.0, theme::heat(r.score as f32));
            }
            x += fixed[3].1;
            clipped(ui, cell(x, fixed[4].1), pos2(x, y), Align2::LEFT_CENTER, &r.technique, theme::font(12.5), if quiet { theme::DIM } else { theme::SILVER });
            x += fixed[4].1;
            let state = r.cols[col::STATE].as_str();
            clipped(ui, cell(x, fixed[5].1), pos2(x, y), Align2::LEFT_CENTER, state, theme::font(11.5), theme::recovered_color(state).unwrap_or(theme::FAINT));
            if theme::is_carved(state) {
                // what was carved is known at once: a line of frost down its right edge
                p.rect_filled(Rect::from_min_max(rect.right_top() + vec2(-3.0, 4.0), rect.right_bottom() + vec2(0.0, -4.0)), 2, theme::FROST);
                fx::diamond(p, pos2(x - 12.0, y), 3.0, theme::FROST);
            }
            x += fixed[5].1;
            clipped(ui, cell(x, fixed[6].1), pos2(x, y), Align2::LEFT_CENTER, r.user(), theme::font(12.0), theme::DIM);
            x += fixed[6].1;
            let mut right = rect.right() - 8.0;
            if r.is_marked() {
                let v = r.cols[col::VERDICT].as_str();
                let mark = Rect::from_min_max(pos2(right - 84.0, y - 9.0), pos2(right, y + 9.0));
                p.rect_filled(mark, 9, tint(theme::verdict_color(v), 0.22));
                clipped(ui, mark, mark.center(), Align2::CENTER_CENTER, if v.is_empty() { "note" } else { v }, theme::font(11.0), theme::verdict_color(v));
                right -= 92.0;
            }
            clipped(ui, Rect::from_min_max(pos2(x, rect.top()), pos2(right, rect.bottom())), pos2(x, y), Align2::LEFT_CENTER, &r.cols[col::COMMAND], theme::mono(11.5), ink);
            let _ = fixed_w;
            if resp.clicked() {
                actions.push(Action::Select(if is_selected { None } else { Some(index) }));
            }
            // the column the right click fell on, with what the row has there: the menu asks for a text in it
            let asked_id = egui::Id::unique("cell_asked");
            if resp.secondary_clicked() {
                let at = resp.interact_pointer_pos().map_or(f32::MAX, |p| p.x);
                let (column, text) = cell_at(at - (rect.left() + 14.0), &fixed.map(|c| c.1), r);
                ui.data_mut(|d| d.insert_temp(asked_id, (column.to_string(), text)));
            }
            egui::Popup::context_menu(&resp).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
                ui.set_min_width(250.0);
                ui.label(RichText::new(format!("{} · {}", r.cols[col::HOST], r.technique)).font(theme::font(11.5)).color(theme::DIM));
                ui.separator();
                if r.hunt != Hunt::None && ui.button(RichText::new(format!("Why this score: {}…", r.score)).color(theme::GOLD)).on_hover_text("Each rule that fired with the points it added, what the statistical test gave, and how the score comes out of the two.").clicked() {
                    actions.push(Action::Score(index));
                    ui.close();
                }
                // a text in the column that was clicked: the rows that hold it, or that do not
                let (column, mut typed): (String, String) = ui.data(|d| d.get_temp(asked_id)).unwrap_or_else(|| ("command".to_string(), r.cols[col::COMMAND].clone()));
                ui.label(RichText::new(format!("Rows whose {column}:")).font(theme::font(11.5)).color(theme::DIM));
                text_in_column(ui, &column, &mut typed, actions);
                ui.data_mut(|d| d.insert_temp(asked_id, (column, typed)));
                ui.separator();
                if ui.button("Copy the command").clicked() {
                    actions.push(Action::Copy(r.cols[col::COMMAND].clone(), "command"));
                    ui.close();
                }
                if ui.button("Copy the row (as in the CSV)").clicked() {
                    actions.push(Action::Copy(timeline.line(index as usize), "row"));
                    ui.close();
                }
                if !r.cols[col::SOURCE].is_empty() && ui.button("Copy where it was read from").clicked() {
                    actions.push(Action::Copy(r.cols[col::SOURCE].clone(), "source"));
                    ui.close();
                }
                ui.separator();
                if ui.button(format!("Only this host: {}", r.cols[col::HOST])).clicked() {
                    actions.push(Action::Pick(Pick::Host(r.cols[col::HOST].clone())));
                    ui.close();
                }
                if ui.button(format!("Only this technique: {}", r.technique)).clicked() {
                    actions.push(Action::Pick(Pick::Technique(r.technique.clone())));
                    ui.close();
                }
                if let Some(t) = r.time {
                    if ui.button("An hour around this moment").clicked() {
                        actions.push(Action::Pick(Pick::Span(t - 1800, t + 1800)));
                        ui.close();
                    }
                }
                if !r.user().is_empty() && ui.button(format!("Only this user: {}", r.user())).clicked() {
                    actions.push(Action::Pick(Pick::User(r.user().to_string())));
                    ui.close();
                }
                if ui.button(format!("Only what was found {}", r.cols[col::STATE])).clicked() {
                    actions.push(Action::Pick(Pick::Found(r.cols[col::STATE].clone())));
                    ui.close();
                }
                if r.score > 0 && ui.button(format!("Only a score of {} or more", r.score)).clicked() {
                    actions.push(Action::Pick(Pick::Score(r.score, 100)));
                    ui.close();
                }
                ui.separator();
                if ui.button(format!("Leave this host out: {}", r.cols[col::HOST])).clicked() {
                    actions.push(Action::Pick(Pick::WithoutHost(r.cols[col::HOST].clone())));
                    ui.close();
                }
                if ui.button(format!("Leave this technique out: {}", r.technique)).clicked() {
                    actions.push(Action::Pick(Pick::WithoutTechnique(r.technique.clone())));
                    ui.close();
                }
                // an entry that is on this machine now can be removed from it
                if cfg!(windows) && r.cols[col::STATE] == "live" && r.cols[col::ARTIFACT].starts_with("windows:") && r.cols[col::HOST].eq_ignore_ascii_case(&crate::live::machine_name()) {
                    ui.separator();
                    if ui.button(RichText::new("Remove from this computer…").color(theme::EMBER)).on_hover_text(REMOVE_HINT).clicked() {
                        actions.push(Action::AskRemoval(index));
                        ui.close();
                    }
                }
                ui.separator();
                for v in data::VERDICTS {
                    let on = r.cols[col::VERDICT] == v;
                    if ui.selectable_label(on, format!("Mark {v}")).clicked() {
                        actions.push(Action::Mark(index, if on { String::new() } else { v.to_string() }, r.cols[col::NOTES].clone()));
                        ui.close();
                    }
                }
            });
        }
    });
}

/// The row selected: everything it has, why it was flagged, and the analyst's mark.
fn detail(app: &mut App, ui: &mut Ui, row: u32, actions: &mut Vec<Action>) {
    let Some(r) = app.timeline.rows.get(row as usize).cloned() else { return };
    let c = theme::state_color(r.hunt);
    egui::Panel::bottom("detail").exact_size(252.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(Color32::TRANSPARENT).inner_margin(egui::Margin { left: 0, right: 4, top: 10, bottom: 0 })).show(ui, |ui| {
        let rect = ui.max_rect();
        fx::halo(ui.painter(), rect, 12, c, if r.hunt.is_flagged() { 0.4 } else { 0.0 });
        fx::card(ui.painter(), rect, tint(theme::CARD, 0.96), tint(c, 0.55));
        let inner = rect.shrink2(vec2(16.0, 12.0));
        let right_w = 330.0f32;
        let left = Rect::from_min_max(inner.min, pos2(inner.right() - right_w - 18.0, inner.max.y));
        let right = Rect::from_min_max(pos2(inner.right() - right_w, inner.top()), inner.max);

        ui.scope_builder(egui::UiBuilder::new().max_rect(left), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&r.technique).font(theme::font(16.0)).color(theme::TEXT).strong());
                if ui.add(egui::Label::new(RichText::new("explain").font(theme::font(11.0)).color(theme::GOLD)).sense(Sense::click())).on_hover_text("What this technique is, where it is set, how and when it runs, and what this row has: the row as a slide. Esc comes back.").clicked() {
                    actions.push(Action::Explain(row));
                }
                if ui.add(egui::Label::new(RichText::new("copy command").font(theme::font(11.0)).color(theme::ACCENT)).sense(Sense::click())).on_hover_text("The command line of this row, to the clipboard.").clicked() {
                    actions.push(Action::Copy(r.cols[col::COMMAND].clone(), "command"));
                }
                if ui.add(egui::Label::new(RichText::new("in agentc00pr").font(theme::font(11.0)).color(theme::ACCENT)).sense(Sense::click())).on_hover_text("This row in agentc00pr's window: the case this timeline is in, on this row alone, next to what the other tools say of the host. A timeline that is in no case yet is taken to one first.").clicked() {
                    actions.push(Action::ToAgent(vec![row]));
                }
                ui.label(RichText::new(format!("· {} · {}", r.cols[col::HOST], r.cols[col::STATE])).color(theme::DIM));
                if r.hunt != Hunt::None {
                    ui.label(RichText::new(format!("{}  {}", theme::state_label(data::state_slot(r.hunt)), r.score)).color(c).strong());
                    if ui.add(egui::Button::new(RichText::new("Why this score?").font(theme::font(12.0)).color(theme::BG_DEEP).strong()).fill(theme::GOLD).corner_radius(8).small()).on_hover_text("Each rule that fired with the points it added, what the statistical test gave, and how the score comes out of the two.").on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                        actions.push(Action::Score(row));
                    }
                }
            });
            egui::ScrollArea::vertical().id_salt("detail_fields").auto_shrink([false, false]).show(ui, |ui| {
                ui.style_mut().interaction.selectable_labels = true;
                ui.spacing_mut().item_spacing.y = 5.0;
                for (name, value, mono) in [
                    ("command", r.cols[col::COMMAND].as_str(), true),
                    ("why", r.cols[col::WHY].as_str(), false),
                    ("source", r.cols[col::SOURCE].as_str(), true),
                    ("process", r.cols[col::PROCESS].as_str(), true),
                    ("time", r.when(usize::MAX), true),
                    ("user", r.user(), false),
                    ("artifact", r.cols[col::ARTIFACT].as_str(), true),
                ] {
                    if value.is_empty() {
                        continue;
                    }
                    fact(ui, name, 70.0, |ui| {
                        if name == "why" {
                            // each reason on its own line; a rule that fired is what to read first
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for clause in value.split("; ").filter(|c| !c.trim().is_empty()) {
                                let rule = clause.trim_start().starts_with("rule ");
                                ui.add(egui::Label::new(RichText::new(format!("•  {}", clause.trim())).font(theme::font(12.5)).color(if rule { theme::AMBER } else { theme::SILVER })).wrap());
                            }
                        } else {
                            ui.add(egui::Label::new(RichText::new(value).font(if mono { theme::mono(12.0) } else { theme::font(12.5) }).color(theme::TEXT)).wrap());
                        }
                    });
                }
            });
        });

        ui.scope_builder(egui::UiBuilder::new().max_rect(right), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("YOUR VERDICT").font(theme::font(10.5)).color(theme::DIM));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Label::new(RichText::new("close ×").font(theme::font(11.5)).color(theme::FAINT)).sense(Sense::click())).clicked() {
                        actions.push(Action::Select(None));
                    }
                });
            });
            let current = r.cols[col::VERDICT].clone();
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for v in data::VERDICTS {
                    if chip(ui, v, current == v, theme::verdict_color(v)) {
                        let next = if current == v { String::new() } else { v.to_string() };
                        actions.push(Action::Mark(row, next, app.notes.clone()));
                    }
                }
            });
            ui.add_space(2.0);
            ui.label(RichText::new("NOTES").font(theme::font(10.5)).color(theme::DIM));
            ui.add(egui::TextEdit::multiline(&mut app.notes).desired_rows(5).desired_width(f32::INFINITY).hint_text("What you found. Kept in the timeline, and carried onto the next one written."));
            ui.horizontal(|ui| {
                let changed = app.notes != r.cols[col::NOTES];
                if ui.add_enabled(changed, egui::Button::new(RichText::new("Save notes").color(if changed { theme::BG_DEEP } else { theme::FAINT })).fill(if changed { theme::ACCENT } else { theme::CARD_HI }).corner_radius(8)).clicked() {
                    actions.push(Action::Mark(row, current.clone(), app.notes.clone()));
                }
                if r.is_marked() && ghost(ui, "Clear mark").clicked() {
                    app.notes.clear();
                    actions.push(Action::Mark(row, String::new(), String::new()));
                }
            });
        });
    });
}

// ───────────────────────────── the options of the case ─────────────────────────────

/// One option, said in full: what it is, and what turning it on does.
fn option_title(ui: &mut Ui, n: u32, title: &str, about: &str) {
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 11.0, tint(theme::ACCENT, 0.18));
        ui.painter().circle_stroke(r.center(), 11.0, Stroke::new(1.0, theme::ACCENT));
        label(ui, r.center(), Align2::CENTER_CENTER, n, 12.0, theme::ACCENT);
        ui.label(RichText::new(title).font(theme::font(14.5)).color(theme::TEXT).strong());
    });
    ui.add(egui::Label::new(RichText::new(about).font(theme::font(12.0)).color(theme::DIM)).wrap());
    ui.add_space(3.0);
}

pub(super) fn options(app: &mut App, ctx: &egui::Context, actions: &mut Vec<Action>) {
    let new_case = app.case.is_none();
    let mut close = false;
    let frame = egui::Frame::new().fill(theme::CARD).corner_radius(16).inner_margin(egui::Margin::symmetric(26, 22)).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.45))).shadow(egui::epaint::Shadow {
        offset: [0, 12],
        blur: 40,
        spread: 0,
        color: Color32::from_black_alpha(190),
    });
    egui::Modal::new(egui::Id::unique("case_options")).backdrop_color(Color32::from_black_alpha(150)).frame(frame).show(ctx, |ui| {
        ui.set_width(660.0);
        ui.label(RichText::new(if new_case { "A new case: how it is hunted" } else { "How the case is hunted" }).font(theme::font(20.0)).color(theme::TEXT).strong());
        ui.label(RichText::new("Each of these can be changed later; the hunt then runs again over the rows already read, without reading any evidence twice.").font(theme::font(12.0)).color(theme::DIM));

        option_title(
            ui,
            1,
            "The date the investigation starts from",
            "What was written before this date is what the machines looked like when they were trusted: it becomes the reference (baseline) and is not judged. What was written after it is tested against that reference. Without a date, entries are compared between hosts instead, and with one host only the rules and the stock lists apply.",
        );
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut app.opt_baseline).hint_text("2026-10-20  or  2026-10-20 14:30:00").desired_width(260.0));
            ui.label(RichText::new("UTC · empty: no baseline").font(theme::font(11.5)).color(theme::FAINT));
        });

        option_title(
            ui,
            2,
            "Carve registry hives out of the raw bytes",
            "Also scans every disk image, sector by sector, for registry hives no file points to any more: deleted, in unallocated space, in the pagefile. It finds persistence an attacker removed. The same pass reads the pieces of event logs that are in no log any more (a log that was cleared) and adds the services, tasks and WMI subscriptions they say were installed. The same pass puts back hives whose start is gone from the pieces left of them, reads the records of files that are in no folder any more, and looks in the free space for Linux units, crontabs and SSH keys that were deleted. It reads the whole image, so it takes as long as the image is big. Rows it finds have the state \"carved\".",
        );
        ui.checkbox(&mut app.opt.carve, "Carve hives from disk images");
        ui.add_enabled_ui(app.opt.carve, |ui| {
            ui.checkbox(&mut app.opt_carve_free, "Read only the free space of each image")
                .on_hover_text("Skips every byte that belongs to a file (NTFS and ext volumes say which). Quicker, and nothing a file still holds comes out twice. What is left out is what lies inside files: a hive in the pagefile, the old blocks a shadow copy keeps. It is how the runs started from this window read; the case does not remember it.");
        });

        option_title(
            ui,
            3,
            "Clean hosts to compare with",
            "Timelines faramir wrote of machines you know are clean (a fresh install of the same build, a golden image). What they have is known good on every host of the case and is never flagged. One file per line.",
        );
        ui.add(egui::TextEdit::multiline(&mut app.opt_known_good).desired_rows(2).desired_width(f32::INFINITY).hint_text("none: one path per line").font(theme::mono(12.0)));
        if ghost(ui, "Add a timeline…").clicked() {
            if let Some(files) = rfd::FileDialog::new().add_filter("faramir timeline", &["csv"]).pick_files() {
                for f in files {
                    if !app.opt_known_good.is_empty() && !app.opt_known_good.ends_with('\n') {
                        app.opt_known_good.push('\n');
                    }
                    app.opt_known_good.push_str(&f.to_string_lossy());
                }
            }
        }

        option_title(
            ui,
            4,
            "The hunt",
            "Alpha is the share of \"significant\" rows you accept to be false alarms: 0.05 is one in twenty. Lower it and fewer rows pass the bar. With the hunt off, the three hunt columns are left empty and the timeline is only what persists.",
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new("alpha").color(theme::DIM));
            ui.add(egui::TextEdit::singleline(&mut app.opt_alpha).desired_width(70.0));
            ui.add_space(18.0);
            let mut hunt = !app.opt.no_hunt;
            ui.checkbox(&mut hunt, "Hunt the timeline");
            app.opt.no_hunt = !hunt;
        });
        ui.horizontal(|ui| {
            let changed = app.opt.rules.len();
            let off = app.opt.rules.values().filter(|v| v.as_str() == "off").count();
            let said = match changed {
                0 => "rules: all as the catalogue has them".to_string(),
                _ => format!("rules: {off} off, {} at another level", changed - off),
            };
            ui.label(RichText::new(said).color(if changed == 0 { theme::DIM } else { theme::AMBER }));
            if ghost(ui, "Edit the rules…").on_hover_text("Every rule of the hunt with what it is worth: turn one off, or give it another level.").clicked() {
                app.rules_open = true;
            }
        });

        if !app.opt_error.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new(&app.opt_error).color(theme::EMBER));
        }
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            let what = match (new_case, app.queued.len()) {
                (true, n) => format!("Create the case and analyse {n} piece(s)"),
                (false, 0) => "Save and hunt again".to_string(),
                (false, n) => format!("Save and analyse {n} new"),
            };
            if primary(ui, &what, app.time, app.effects) {
                actions.push(Action::ApplyOptions);
            }
            if ghost(ui, "Cancel").clicked() {
                close = true;
            }
            if !new_case && !app.busy() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost(ui, "Read all the evidence again").on_hover_text("Every piece of the case is read again, not only the new ones: after a faramir update, or when the evidence changed.").clicked() {
                        close = true;
                        actions.push(Action::Reanalyse);
                    }
                });
            }
        });
    });
    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.options_open = false;
    }
}

/// The notes of the case: what the analyst knows of it, kept in its file.
pub(super) fn notes(app: &mut App, ctx: &egui::Context, actions: &mut Vec<Action>) {
    let mut close = false;
    let frame = egui::Frame::new().fill(theme::CARD).corner_radius(16).inner_margin(egui::Margin::symmetric(26, 22)).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.45)));
    egui::Modal::new(egui::Id::unique("case_notes")).backdrop_color(Color32::from_black_alpha(150)).frame(frame).show(ctx, |ui| {
        ui.set_width(680.0);
        ui.label(RichText::new("Notes of the case").font(theme::font(20.0)).color(theme::TEXT).strong());
        ui.label(RichText::new("What you know so far: the alert that started it, what each host turned out to be, what is left to check. Kept in the case file, next to its evidence and its views.").font(theme::font(12.0)).color(theme::DIM));
        ui.add_space(10.0);
        egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
            ui.add(egui::TextEdit::multiline(&mut app.case_notes_edit).desired_rows(16).desired_width(f32::INFINITY).hint_text("2026-10-26 10:43 UTC: first entries written on DC01 …"));
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if primary(ui, "Save the notes", app.time, app.effects) {
                actions.push(Action::SaveNotes);
            }
            if ghost(ui, "Cancel").clicked() {
                close = true;
            }
        });
    });
    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.notes_open = false;
    }
}

/// Why a row has its score: each rule that fired with the points it added,
/// the ones that count once, what the statistical test gave, and how the
/// score comes out of the two. What `--why ROW` prints.
pub(super) fn score(app: &mut App, ctx: &egui::Context, actions: &mut Vec<Action>) {
    use crate::hunt::explain::{breakdown, Breakdown, Counted};
    let Some(r) = app.score_row.and_then(|row| app.timeline.rows.get(row as usize)).cloned() else {
        actions.push(Action::CloseScore);
        return;
    };
    let artifact = r.cols[col::ARTIFACT].clone();
    let b = breakdown(&artifact, &r.cols[col::HUNT], &r.cols[col::SCORE], &r.cols[col::WHY]);
    let c = theme::state_color(r.hunt);
    let mut close = false;
    let frame = egui::Frame::new().fill(theme::CARD).corner_radius(16).inner_margin(egui::Margin::symmetric(30, 26)).stroke(Stroke::new(1.0, tint(c, 0.5)));
    egui::Modal::new(egui::Id::unique("score")).backdrop_color(Color32::from_black_alpha(170)).frame(frame).show(ctx, |ui| {
        ui.set_width(680.0);
        ui.spacing_mut().item_spacing.y = 5.0;
        let text = |ui: &mut Ui, t: &str, size: f32, color: Color32| {
            ui.add(egui::Label::new(RichText::new(t).font(theme::font(size)).color(color)).wrap());
        };
        let section = |ui: &mut Ui, t: &str| {
            ui.add_space(12.0);
            ui.label(RichText::new(t).font(theme::font(10.5)).color(theme::ACCENT));
        };
        // the points on the left, in a column of their own, and what gave them beside
        let line = |ui: &mut Ui, points: &str, color: Color32, what: &str, ink: Color32| {
            ui.horizontal_top(|ui| {
                ui.add_sized([44.0, 18.0], egui::Label::new(RichText::new(points).font(theme::mono(13.5)).color(color).strong()));
                ui.add(egui::Label::new(RichText::new(what).font(theme::font(13.0)).color(ink)).wrap());
            });
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Why {} points", b.score)).font(theme::font(20.0)).color(theme::TEXT).strong());
            if !b.state.is_empty() {
                ui.label(RichText::new(theme::state_label(data::state_slot(r.hunt))).font(theme::font(13.0)).color(c).strong());
            }
        });
        ui.add(egui::Label::new(RichText::new(format!("{} · {}", r.technique, r.cols[col::COMMAND])).font(theme::mono(11.5)).color(theme::DIM)).truncate());

        section(ui, "RULES THAT FIRED");
        if b.parts.is_empty() {
            text(ui, "None.", 13.0, theme::SILVER);
        }
        for p in &b.parts {
            let counted = p.counted == Counted::Yes;
            let level = match p.level_by_default {
                Some(d) => format!("{}, {d} by default", p.level),
                None => p.level.clone(),
            };
            line(ui, &if counted { format!("+{}", p.points) } else { "+0".to_string() }, if counted { theme::AMBER } else { theme::FAINT }, &format!("{}  ·  {} ({level})", p.title, p.id), if counted { theme::TEXT } else { theme::DIM });
            let note = Breakdown::note(p);
            if !note.is_empty() {
                line(ui, "", theme::FAINT, &format!("{note}; alone it is worth {}", p.points), theme::DIM);
            }
        }
        if b.parts.iter().filter(|p| p.counted == Counted::Yes).count() > 1 {
            line(ui, &format!("{}", b.rules_total), theme::TEXT, &format!("the rules, added: {}", b.sum()), theme::SILVER);
        }
        if !b.parts.is_empty() {
            text(ui, &format!("The points of a rule are how rare its pattern is on clean {} machines; they are measured, not chosen.", if artifact.starts_with("linux:") { "Linux" } else { "Windows" }), 12.0, theme::DIM);
        }

        section(ui, "STATISTICAL TEST");
        match &b.test {
            Some(t) => {
                line(ui, &format!("{}", t.points), theme::AMBER, &t.clause, theme::TEXT);
                text(ui, &format!("p = {}: the share of reference rows at least as unusual as this one.", t.p), 12.0, theme::DIM);
            }
            None => text(ui, "It did not judge this row. It needs something to compare with: a date the investigation starts from, or several hosts.", 13.0, theme::SILVER),
        }

        if !b.words.is_empty() {
            section(ui, "ALSO SAID");
            text(ui, &b.words.join("  ·  "), 13.0, theme::SILVER);
        }

        section(ui, "THE SCORE");
        text(ui, &b.conclusion(), 13.5, theme::TEXT);
        if !b.adds_up {
            text(ui, "The parts do not add up to the score of the timeline: it was written by another version of faramir or with other settings. Hunt the case again to bring them together.", 12.5, theme::AMBER);
        }
        text(ui, "Ten points are ten times rarer: 10 is one clean row in ten, 20 one in a hundred, 30 one in a thousand. The number says how rare the entry is, not that it is malicious.", 12.0, theme::DIM);

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            if ghost(ui, "Close").clicked() {
                close = true;
            }
            if app.case.is_some() && ghost(ui, "Change the rules…").on_hover_text("Turn a rule off or give it another level, for this case.").clicked() {
                actions.push(Action::OpenRules);
            }
        });
    });
    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        actions.push(Action::CloseScore);
    }
}

/// The rules of the hunt, over the options of the case: every rule with what
/// it is worth, turned off or given another level. What `--rules` prints and
/// `--rule` sets; kept with the case when its options are saved.
pub(super) fn rules(app: &mut App, ctx: &egui::Context, actions: &mut Vec<Action>) {
    use crate::hunt::normalize::Os;
    let mut close = false;
    let frame = egui::Frame::new().fill(theme::CARD).corner_radius(16).inner_margin(egui::Margin::symmetric(26, 22)).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.45)));
    egui::Modal::new(egui::Id::unique("hunt_rules")).backdrop_color(Color32::from_black_alpha(150)).frame(frame).show(ctx, |ui| {
        ui.set_width(820.0);
        ui.label(RichText::new("The rules of the hunt").font(theme::font(20.0)).color(theme::TEXT).strong());
        ui.add(
            egui::Label::new(
                RichText::new("The level of a rule decides the state it gives: high, significant; medium, candidate; low, none by itself. Off, the rule is not run. Its points are not yours to set: they are how rare its pattern is on clean machines (33 on Windows and 29 on Linux when it never fired there), and that is what lets a score be read as \"one clean row in so many\".")
                    .font(theme::font(12.0))
                    .color(theme::DIM),
            )
            .wrap(),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut app.rules_find).hint_text("find: an id, a word of the title, changed").desired_width(300.0));
            let changed = app.opt.rules.len();
            ui.label(RichText::new(if changed == 0 { "none changed".to_string() } else { format!("{changed} changed") }).color(if changed == 0 { theme::FAINT } else { theme::AMBER }));
            if changed > 0 && ghost(ui, "All as the catalogue").clicked() {
                app.opt.rules.clear();
            }
        });
        ui.add_space(4.0);
        let find = app.rules_find.trim().to_lowercase();
        egui::ScrollArea::vertical().id_salt("hunt_rules_list").max_height(430.0).auto_shrink([false, false]).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            for rule in crate::hunt::rules::all() {
                let set = app.opt.rules.get(rule.id).cloned();
                let shown = find.is_empty() || rule.id.to_lowercase().contains(&find) || rule.title.to_lowercase().contains(&find) || (find == "changed" && set.is_some()) || set.as_deref() == Some(find.as_str());
                if !shown {
                    continue;
                }
                let now = set.clone().unwrap_or_else(|| rule.level.label().to_string());
                let points = |os: Os| if crate::hunt::measured::counts(rule.id, os) { crate::hunt::measured::points(rule.id, os) } else { 0 };
                let worth = match &rule.id[..2] {
                    "H1" => format!("{} pt", points(Os::Windows)),
                    "H2" => format!("{} pt", points(Os::Linux)),
                    _ => format!("{} / {} pt", points(Os::Windows), points(Os::Linux)),
                };
                ui.horizontal(|ui| {
                    ui.add_sized([46.0, 20.0], egui::Label::new(RichText::new(rule.id).font(theme::mono(12.0)).color(if set.is_some() { theme::AMBER } else { theme::SILVER })));
                    for choice in ["off", "low", "medium", "high"] {
                        let color = match choice {
                            "off" => theme::FAINT,
                            "low" => theme::SILVER,
                            "medium" => theme::AMBER,
                            _ => theme::EMBER,
                        };
                        if chip(ui, choice, now == choice, color) && now != choice {
                            if choice == rule.level.label() {
                                app.opt.rules.remove(rule.id);
                            } else {
                                app.opt.rules.insert(rule.id.to_string(), choice.to_string());
                            }
                        }
                    }
                    ui.add_sized([64.0, 20.0], egui::Label::new(RichText::new(worth).font(theme::mono(11.5)).color(theme::DIM))).on_hover_text("What the rule adds to the score: on Windows, on Linux. 0: it fires on more than one clean row in ten there, and does not count.");
                    let title = if set.is_some() { format!("{}  ({} by default)", rule.title, rule.level.label()) } else { rule.title.to_string() };
                    ui.add(egui::Label::new(RichText::new(title).font(theme::font(12.5)).color(if now == "off" { theme::FAINT } else { theme::TEXT })).truncate()).on_hover_text(format!("{} · ATT&CK {}", rule.title, rule.attack));
                });
            }
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if primary(ui, "Done", app.time, app.effects) {
                close = true;
            }
            ui.label(RichText::new("Kept with the case when its options are saved; the hunt then runs again over the rows already read.").font(theme::font(11.5)).color(theme::FAINT));
        });
    });
    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        actions.push(Action::CloseRules);
    }
}

/// The removal of one entry from this machine, asked as a question and
/// explained: what this kind of persistence is, what it is on this computer,
/// what removing it does, and where the backup goes and how it is put back.
/// The commands are behind a link, for who wants to see them.
pub(super) fn removal(app: &mut App, ctx: &egui::Context, actions: &mut Vec<Action>) {
    let Some(rem) = app.removal.as_mut() else { return };
    let mut close = false;
    let frame = egui::Frame::new().fill(theme::CARD).corner_radius(16).inner_margin(egui::Margin::symmetric(30, 26)).stroke(Stroke::new(1.0, tint(theme::EMBER, 0.45)));
    egui::Modal::new(egui::Id::unique("removal")).backdrop_color(Color32::from_black_alpha(170)).frame(frame).show(ctx, |ui| {
        ui.set_width(640.0);
        ui.spacing_mut().item_spacing.y = 5.0;
        let text = |ui: &mut Ui, t: &str, size: f32, color: Color32| {
            ui.add(egui::Label::new(RichText::new(t).font(theme::font(size)).color(color)).wrap());
        };
        let section = |ui: &mut Ui, t: &str, color: Color32| {
            ui.add_space(12.0);
            ui.label(RichText::new(t).font(theme::font(10.5)).color(color));
        };
        // a label and, beside it, a value in the fixed-width face
        let field = |ui: &mut Ui, name: &str, value: &str, color: Color32| {
            ui.horizontal_top(|ui| {
                ui.add_sized([52.0, 16.0], egui::Label::new(RichText::new(name).font(theme::font(11.5)).color(theme::DIM)));
                ui.add(egui::Label::new(RichText::new(value).font(theme::mono(12.0)).color(color)).wrap());
            });
        };
        match &rem.plan {
            Err(why) => {
                text(ui, "This entry is not removed", 20.0, theme::TEXT);
                ui.add_space(8.0);
                text(ui, why, 13.5, theme::SILVER);
                if !rem.about.is_empty() {
                    section(ui, "WHAT IT IS", theme::ACCENT);
                    text(ui, &rem.about, 13.0, theme::SILVER);
                }
                ui.add_space(14.0);
                if ghost(ui, "Close").clicked() {
                    close = true;
                }
            }
            Ok(plan) => {
                let done = matches!(rem.done, Some(Ok(_)));
                text(ui, if done { "Removed" } else { "Remove this entry?" }, 20.0, theme::TEXT);
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&plan.name).font(theme::font(16.0)).color(theme::TEXT).strong());
                    ui.label(RichText::new(&rem.title).font(theme::font(12.0)).color(theme::DIM));
                });

                if !rem.about.is_empty() {
                    section(ui, "WHAT IT IS", theme::ACCENT);
                    text(ui, &rem.about, 13.0, theme::SILVER);
                }

                section(ui, "ON THIS COMPUTER", theme::ACCENT);
                field(ui, "runs", plan.runs.trim(), theme::TEXT);
                field(ui, "set at", &plan.place, theme::SILVER);

                section(ui, if done { "WHAT WAS DONE" } else { "IF YOU REMOVE IT" }, theme::EMBER);
                text(ui, &plan.effect, 13.0, theme::TEXT);

                section(ui, "THE BACKUP", theme::GOLD);
                text(ui, if done { "Saved before anything was removed, in:" } else { "Saved first, before anything is removed, in:" }, 13.0, theme::SILVER);
                ui.add(egui::Label::new(RichText::new(plan.backup.display().to_string()).font(theme::mono(11.5)).color(theme::SILVER)).wrap());
                text(ui, &format!("To put it back: {}", plan.restore), 13.0, theme::SILVER);

                match &rem.done {
                    None if !rem.elevated => {
                        ui.add_space(8.0);
                        text(ui, "This window is not running as administrator, so Windows may refuse. Open the computer with \"This computer\" to get the rights.", 12.5, theme::AMBER);
                    }
                    Some(Ok(_)) => {
                        ui.add_space(8.0);
                        text(ui, "The row stays in the timeline, with a note, until you read this computer again.", 12.5, theme::DIM);
                    }
                    Some(Err(why)) => {
                        ui.add_space(8.0);
                        text(ui, why, 13.0, theme::EMBER);
                    }
                    None => {}
                }
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if rem.done.is_none() {
                        if ui.add(egui::Button::new(RichText::new("Remove").color(Color32::WHITE).strong()).fill(tint(theme::EMBER, 0.75)).corner_radius(8).min_size(vec2(96.0, 30.0))).clicked() {
                            actions.push(Action::DoRemoval);
                        }
                        if ghost(ui, "Cancel").clicked() {
                            close = true;
                        }
                    } else {
                        if ghost(ui, "Close").clicked() {
                            close = true;
                        }
                        if done && ghost(ui, "Open the backup folder").clicked() {
                            actions.push(Action::OpenFolder(plan.backup.clone()));
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let link = egui::Label::new(RichText::new(if rem.commands { "Hide commands" } else { "Show commands" }).font(theme::font(12.0)).color(theme::DIM).underline()).sense(egui::Sense::click());
                        if ui.add(link).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("The exact commands faramir runs: the backup, the removal, and the one that restores it.").clicked() {
                            rem.commands = !rem.commands;
                        }
                    });
                });
                if rem.commands {
                    ui.add_space(10.0);
                    egui::Frame::new().fill(tint(Color32::BLACK, 0.35)).corner_radius(8).inner_margin(egui::Margin::symmetric(12, 10)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for step in &plan.steps {
                            let (what, color) = if step.changes() { ("remove", theme::EMBER) } else { ("backup", theme::DIM) };
                            ui.label(RichText::new(what).font(theme::font(10.5)).color(color));
                            ui.add(egui::Label::new(RichText::new(step.command_line()).font(theme::mono(11.0)).color(theme::SILVER)).wrap());
                            ui.add_space(4.0);
                        }
                        ui.label(RichText::new("restore").font(theme::font(10.5)).color(theme::DIM));
                        ui.add(egui::Label::new(RichText::new(&plan.undo).font(theme::mono(11.0)).color(theme::SILVER)).wrap());
                    });
                }
            }
        }
    });
    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        actions.push(Action::CloseRemoval);
    }
}

/// About the tool: what it is, what draws it, what the last things took, and the keys.
pub(super) fn about(app: &mut App, ctx: &egui::Context, actions: &mut Vec<Action>) {
    let mut close = false;
    let frame = egui::Frame::new().fill(theme::CARD).corner_radius(18).inner_margin(egui::Margin::symmetric(30, 26)).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.45)));
    egui::Modal::new(egui::Id::unique("about")).backdrop_color(Color32::from_black_alpha(160)).frame(frame).show(ctx, |ui| {
        ui.set_width(620.0);
        ui.horizontal(|ui| {
            let (spot, _) = ui.allocate_exact_size(vec2(118.0, 118.0), Sense::hover());
            mark(app, ui.painter(), spot.center(), 112.0, 1.0);
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.add_space(14.0);
                ui.label(RichText::new("F A R A M I R").font(theme::display(28.0)).color(theme::MOON));
                ui.label(RichText::new(format!("version {} · persistence hunting for Windows and Linux evidence", env!("CARGO_PKG_VERSION"))).font(theme::font(12.5)).color(theme::DIM));
                ui.add_space(4.0);
                ui.label(RichText::new("What will still be there when the machine reboots: every autostart, hijack and backdoor of a Windows or Linux host, live or deleted, each row flagged by how much it deserves a look.").font(theme::font(12.0)).color(theme::FAINT));
                ui.add_space(4.0);
                ui.label(RichText::new("By Alejandro Gamboa (@Alexgpsec) and Toño Díaz (@jupyterj0nes). Successor of Boromir, Alejandro Gamboa's persistence hunter. AGPL-3.0.").font(theme::font(12.0)).color(theme::mix(theme::DIM, theme::GOLD, 0.6)));
            });
        });
        ui.add_space(12.0);
        let line = |ui: &mut Ui, name: &str, value: String| {
            fact(ui, name, 112.0, |ui| {
                ui.add(egui::Label::new(RichText::new(value).font(theme::font(12.5)).color(theme::TEXT)).wrap());
            });
        };
        line(ui, "drawn by", format!("{}, motion {}{}", app.renderer, if app.effects { "on" } else { "off" }, if app.calmed { " (turned off by itself: the window was slow to draw)" } else { "" }));
        line(ui, "a frame", format!("{:.1} ms to build the interface", app.frame_ms));
        if let Some(p) = &app.case_path {
            line(ui, "case", p.display().to_string());
        }
        if let Some(t) = app.timeline_path() {
            line(ui, "timeline", t.display().to_string());
            line(ui, "", format!("{} row(s), opened in {:.0} ms, narrowed and charted in {:.1} ms", thousands(app.timeline.rows.len() as u64), app.took_load_ms, app.took_filter_ms));
        }
        line(ui, "temporary files", crate::resources::temp_root().display().to_string());
        ui.add_space(12.0);
        ui.label(RichText::new("KEYS").font(theme::display(11.0)).color(theme::mix(theme::DIM, theme::GOLD, 0.6)));
        egui::Grid::new("about_keys").num_columns(4).spacing([14.0, 5.0]).show(ui, |ui| {
            let keys = [
                ("Ctrl+F", "search every column"),
                ("Ctrl+O", "open a case"),
                ("1  2  3  4", "overview · chronicle · explorer · timeline"),
                ("↑ ↓  or  K J", "the row before · after"),
                ("PgUp  PgDn", "fifteen rows at a time"),
                ("N", "the next row the hunt flagged"),
                ("Esc", "close the row, then clear the filter"),
                ("right click", "copy, narrow or mark a row"),
                ("F1", "this box"),
                ("drop a file", "add evidence, or open a case"),
            ];
            for pair in keys.chunks(2) {
                for (key, what) in pair {
                    let galley = ui.painter().layout_no_wrap(key.to_string(), theme::mono(11.5), theme::TEXT);
                    let (rect, _) = ui.allocate_exact_size(vec2(galley.size().x + 16.0, 22.0), Sense::hover());
                    ui.painter().rect_filled(rect, 6, theme::BG_DEEP);
                    ui.painter().rect_stroke(rect, 6, Stroke::new(1.0, theme::BORDER), egui::StrokeKind::Inside);
                    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, theme::TEXT);
                    ui.label(RichText::new(*what).font(theme::font(12.0)).color(theme::DIM));
                }
                ui.end_row();
            }
        });
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            if primary(ui, "Close", app.time, false) {
                close = true;
            }
            ui.label(RichText::new("Every button of this window is a faramir --case command line: faramir --help").font(theme::font(11.5)).color(theme::FAINT));
        });
    });
    let _ = actions;
    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.about_open = false;
    }
}

// ───────────────────────────── over everything ─────────────────────────────

/// What faramir is doing, as a picture over the middle of the window: the
/// disk it carves, the rows it hunts, what the hunt found. Nothing of it takes
/// a click: what is under it can still be used.
pub(super) fn rites(app: &mut App, ui: &mut Ui, area: Rect) {
    let demo = app.demo.clone();
    let p = ui.painter().with_clip_rect(area);
    let mut moving = false;
    let carving = app.stage.carving().to_vec();
    if app.stage.hunting || demo.as_deref() == Some("hunt") {
        let rows = if app.stage.hunting { app.stage.hunting_rows } else { app.timeline.rows.len() as u64 };
        p.rect_filled(area, 10, tint(theme::BG_DEEP, 0.88));
        super::rites::hunting(&p, area.shrink(8.0), app.time, &format!("{} row(s) of the whole case, each weighed against the others", thousands(rows)), app.effects, 1.0);
        moving = true;
    } else if !carving.is_empty() || demo.as_deref() == Some("carve") {
        // (each image with how far it is, when there are several: the bar is all of them as one)
        let named = |name: &String| match app.stage.percent_of(name).filter(|_| carving.len() > 1) {
            Some(percent) => format!("{name} ({percent} %)"),
            None => name.clone(),
        };
        let names = if carving.is_empty() { "disk.E01".to_string() } else { carving.iter().map(named).collect::<Vec<_>>().join(", ") };
        // (shown by the clock alone, a disk of 60 GB is carved in 40 seconds)
        let shown = (app.time % 40.0) / 40.0;
        let far = app.stage.carved(app.time).or_else(|| {
            (demo.as_deref() == Some("carve")).then_some(super::rites::Carved { done: (shown * 60.0 * (1u64 << 30) as f64) as u64, of: 60 << 30, left: Some((1.0 - shown) * 40.0 * 26.0) })
        });
        let what = format!("the raw bytes of {names}, block by block, for hives and records no file holds any more");
        if app.timeline.rows.is_empty() || (carving.is_empty() && app.view == View::Overview) {
            if !app.timeline.rows.is_empty() {
                p.rect_filled(area, 10, tint(theme::BG_DEEP, 0.9));
            }
            super::rites::carving(&p, area.shrink(8.0), app.time, &what, far.as_ref(), app.effects, 1.0);
        } else {
            // the case can still be read while a disk is carved: a band at the bottom
            let band = Rect::from_min_max(pos2(area.left() + 4.0, area.bottom() - 132.0), area.right_bottom() - vec2(10.0, 4.0));
            fx::halo(&p, band, 12, theme::GOLD, 0.35);
            p.rect_filled(band, 12, tint(theme::BG_DEEP, 0.95));
            p.rect_stroke(band, 12, Stroke::new(1.0, tint(theme::GOLD, 0.45)), egui::StrokeKind::Inside);
            super::rites::carving(&p.with_clip_rect(band), band, app.time, &format!("the raw bytes of {names}"), far.as_ref(), app.effects, 1.0);
        }
        moving = true;
    } else if demo.as_deref() == Some("read") {
        // (the reading by the clock alone, to show it and to check it)
        let reading = super::reading::Reading::demo(app.time);
        let shown = super::reading::Shown { reading: &reading, names: "disk.E01".to_string(), pieces: (0, 1), elapsed: app.time % (6.0 + 73.0 * 0.16 + 3.0), waiting: None };
        p.rect_filled(area, 10, tint(theme::BG_DEEP, 0.92));
        super::reading::draw(&p, area.shrink(8.0), app.time, &shown, app.effects, 1.0);
        moving = true;
    } else if app.busy() && !app.timeline.rows.is_empty() && app.live.values().any(|l| matches!(l, Live::Reading(_))) {
        // evidence added to a case that has rows: the case can still be read, the reading is a band at the bottom
        let band = Rect::from_min_max(pos2(area.left() + 4.0, area.bottom() - 132.0), area.right_bottom() - vec2(10.0, 4.0));
        fx::halo(&p, band, 12, theme::ACCENT, 0.35);
        p.rect_filled(band, 12, tint(theme::BG_DEEP, 0.95));
        p.rect_stroke(band, 12, Stroke::new(1.0, tint(theme::ACCENT, 0.45)), egui::StrokeKind::Inside);
        reading_picture(app, &p.with_clip_rect(band), band);
        moving = true;
    }
    let found = match (&app.found, demo.as_deref()) {
        (Some(f), _) => Some(((app.time - f.0) as f32, f.1, f.2, f.3)),
        (None, Some("found")) => Some(((app.time % (super::rites::FOUND_SECONDS as f64 + 1.0)) as f32, app.timeline.states[4] as u64, app.timeline.states[3] as u64, app.timeline.rows.len() as u64)),
        _ => None,
    };
    if let Some((since, significant, candidate, rows)) = found {
        if since > super::rites::FOUND_SECONDS {
            app.found = None;
        } else if !app.busy() || demo.is_some() {
            super::rites::found(&p, area, since, significant, candidate, rows, app.effects);
        }
        moving = true;
    }
    if moving {
        if app.effects {
            ui.ctx().request_repaint();
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
        }
    }
}

pub(super) fn overlays(app: &mut App, ctx: &egui::Context) {
    let screen = ctx.content_rect();
    let since = (app.time - app.grown_from) as f32;
    if app.effects && !app.timeline.rows.is_empty() && (0.0..1.0).contains(&since) {
        let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("loosed")));
        let u = fx::ease(since);
        let head = pos2(screen.left() + (screen.width() + 320.0) * u, screen.top() + 61.5);
        let fade = ((1.0 - since) * 3.0).min(1.0);
        fx::glow_disc(&p, head, 26.0, tint(theme::ACCENT, 0.35 * fade));
        fx::streak(&p, head - vec2(320.0, 0.0), head, 3.0, tint(theme::MOON, 0.95 * fade));
    }
    // evidence held over the window
    let hovering = ctx.input(|i| i.raw.hovered_files.len());
    if hovering > 0 {
        let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("drop_overlay")));
        p.rect_filled(screen, 0, Color32::from_black_alpha(170));
        let zone = screen.shrink(34.0);
        fx::halo(&p, zone, 22, theme::ACCENT, 0.6 + 0.4 * fx::pulse(app.time, 1.2));
        p.rect_filled(zone, 22, tint(theme::ACCENT, 0.07));
        fx::marching_border(&p, zone, app.time, theme::ACCENT, 2.4);
        mark(app, &p, zone.center() - vec2(0.0, 84.0), 150.0, 1.0);
        p.text(zone.center() + vec2(0.0, 26.0), Align2::CENTER_CENTER, if app.case_path.is_some() { format!("Add {hovering} piece(s) of evidence to the case") } else { format!("Start a case with {hovering} piece(s) of evidence") }, theme::font(26.0), theme::TEXT);
        p.text(zone.center() + vec2(0.0, 60.0), Align2::CENTER_CENTER, "only what is new is read; the hunt runs again over the whole case", theme::font(13.5), theme::DIM);
        ctx.request_repaint();
    }
    // what the window has just done, said for a few seconds
    if let Some((text, since, color)) = app.toast.clone() {
        let age = (app.time - since) as f32;
        if age > 6.0 {
            app.toast = None;
        } else {
            let fade = (age / 0.25).min(1.0) * ((6.0 - age) / 0.6).min(1.0);
            let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Tooltip, egui::Id::unique("toast")));
            let galley = p.layout(text, theme::font(13.0), tint(theme::TEXT, fade), (screen.width() - 240.0).max(200.0));
            let size = galley.size() + vec2(40.0, 22.0);
            let rect = Rect::from_center_size(pos2(screen.center().x, screen.bottom() - 62.0 - size.y / 2.0 + (1.0 - fx::ease(fade)) * 14.0), size);
            fx::halo(&p, rect, 12, color, 0.6 * fade);
            p.rect_filled(rect, 12, tint(theme::BG_DEEP, 0.96 * fade));
            p.rect_stroke(rect, 12, Stroke::new(1.0, tint(color, 0.9 * fade)), egui::StrokeKind::Inside);
            p.circle_filled(rect.left_center() + vec2(15.0, 0.0), 4.0, tint(color, fade));
            p.galley(rect.left_top() + vec2(28.0, 11.0), galley, theme::TEXT);
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_right_click_asks_of_the_column_it_fell_on() {
        let widths = [150.0f32, 118.0, 112.0, 64.0, 190.0, 96.0, 110.0];
        let r = data::Row::from_fields("2026-10-28 12:00:00.000", "WS01", "windows:persistence:registry_run_key", r"C:\Users\Public\a.exe /run", "significant", "33");
        let at = |x: f32| cell_at(x, &widths, &r);
        assert_eq!(at(10.0), ("time", "2026-10-28 12:00:00.000".to_string()));
        assert_eq!(at(151.0), ("host", "WS01".to_string()));
        // the state and the score of the hunt are not texts: why the hunt said it is
        assert_eq!(at(270.0), ("why", String::new()));
        assert_eq!(at(400.0), ("why", String::new()));
        assert_eq!(at(450.0), ("technique", r.technique.clone()));
        assert_eq!(at(640.0), ("state", "live".to_string()));
        assert_eq!(at(735.0).0, "user");
        // past the last of them, and wherever the pointer was not known: the command
        assert_eq!(at(840.0), ("command", r"C:\Users\Public\a.exe /run".to_string()));
        assert_eq!(at(f32::MAX).0, "command");
        // every name is one a text filter takes
        for x in [10.0, 151.0, 270.0, 450.0, 640.0, 735.0, 2000.0] {
            assert!(data::TEXT_COLUMNS.iter().any(|c| c.0 == at(x).0), "{}", at(x).0);
        }
    }

    #[test]
    fn the_count_of_rows_shown_is_never_written_over_the_chips() {
        // seven pixels a character
        let width_of = |text: &str| text.chars().count() as f32 * 7.0;
        assert_eq!(rows_shown(300, 6565, 400.0, width_of).as_deref(), Some("300 of 6,565 row(s)"));
        assert_eq!(rows_shown(300, 6565, 19.0 * 7.0, width_of).as_deref(), Some("300 of 6,565 row(s)"));
        assert_eq!(rows_shown(300, 6565, 100.0, width_of).as_deref(), Some("300 / 6,565"));
        assert_eq!(rows_shown(300, 6565, 60.0, width_of), None);
        assert_eq!(rows_shown(300, 6565, -20.0, width_of), None, "the chips already take more than the bar");
    }
}
