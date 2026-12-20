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
/// `hint` is what the name says when the pointer rests on it (nothing when empty).
fn fact(ui: &mut Ui, name: &str, hint: &str, name_width: f32, value: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        let (spot, resp) = ui.allocate_exact_size(vec2(name_width, 17.0), Sense::hover());
        ui.painter().text(spot.left_center(), Align2::LEFT_CENTER, name, theme::font(11.0), theme::DIM);
        if !hint.is_empty() {
            resp.on_hover_text(hint);
        }
        ui.vertical(|ui| {
            ui.set_max_width(ui.available_width().max(60.0));
            value(ui);
        });
    });
}

/// A count and its noun, the noun in the plural when the count is not one: `1 row`, `6,565 rows`.
pub(super) fn plural(n: u64, noun: &str) -> String {
    format!("{} {}{}", thousands(n), noun, if n == 1 { "" } else { "s" })
}

/// The `s` of a plural, for a noun that is not at the end of what is counted: `2 pieces of evidence`.
pub(super) fn ending(n: u64) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// A text as it is drawn on one line: the control characters a command line can
/// carry (a tab, a line feed, an escape) as spaces, so none of them breaks the line.
fn printable(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(char::is_control) {
        std::borrow::Cow::Owned(text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect())
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// The start of a text, as many characters as a line of the window can show:
/// a command of a hundred thousand characters is not laid out whole for a
/// cell that shows the first two hundred.
pub(crate) fn start_of(text: &str, most: usize) -> &str {
    match text.char_indices().nth(most) {
        Some((at, _)) => &text[..at],
        None => text,
    }
}

/// The most characters of a cell of the table that are laid out.
const CELL_MOST: usize = 1000;
/// The most characters of a field of the details that are drawn; the rest is said, and copied whole.
pub(crate) const FIELD_MOST: usize = 20_000;

/// What the hunt says of a row, explained: the text of the hover of a state, by its name.
fn state_tip(state: &str) -> &'static str {
    match state {
        "significant" => "Significant: the strongest flag of the hunt. A high-level rule fired, or the statistical test passed its bar. Read these rows first.",
        "candidate" => "Candidate: flagged by the hunt, but below the bar for significant. Read after the significant rows.",
        "habitual" => "Habitual: the hunt compared this entry and found it usual. Not flagged.",
        "baseline" => "Baseline: written before the baseline date. It is part of the reference and is not judged.",
        "not evaluated" => "Not evaluated: the hunt had nothing to compare this row with, so it gave no state.",
        _ => "No hunt state: this timeline was written with the hunt off.",
    }
}

/// The button of what the window is waiting for the analyst to do.
pub(super) fn primary(ui: &mut Ui, text: &str, time: f64, alive: bool) -> bool {
    primary_r(ui, text, time, alive).clicked()
}

/// The same button, as its response: for a text on hover.
pub(super) fn primary_r(ui: &mut Ui, text: &str, time: f64, alive: bool) -> egui::Response {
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
    resp
}

/// How wide a button with this text is: its text and the padding of a button on both sides.
pub(super) fn button_width(ui: &Ui, text: &str) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    ui.painter().layout_no_wrap(text.to_string(), font, theme::SILVER).size().x + ui.spacing().button_padding.x * 2.0
}

/// How many of the things of these widths, in their order, fit in `room`.
/// When not all do, the ones that fit leave room for one more thing `more`
/// wide (the count of those left out, or the button that opens them).
pub(super) fn chips_that_fit(widths: &[f32], room: f32, more: f32) -> usize {
    let all: f32 = widths.iter().sum();
    if all <= room {
        return widths.len();
    }
    let (mut used, mut fit) = (more, 0);
    for w in widths {
        if used + w > room {
            break;
        }
        used += w;
        fit += 1;
    }
    fit
}

pub(super) fn ghost(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(egui::Button::new(RichText::new(text).color(theme::SILVER)).fill(tint(theme::CARD_HI, 0.85)).stroke(Stroke::new(1.0, theme::BORDER)).corner_radius(8))
}

/// A chip that is on or off.
#[allow(dead_code)] // every chip of this file says what it does on hover now, through `chip_r`
fn chip(ui: &mut Ui, text: &str, on: bool, color: Color32) -> bool {
    chip_r(ui, text, on, color).clicked()
}

/// The same chip, as its response: for a text on hover.
pub(super) fn chip_r(ui: &mut Ui, text: &str, on: bool, color: Color32) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), theme::font(12.0), theme::TEXT);
    let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 28.0, 26.0), Sense::click());
    let p = ui.painter();
    p.rect_filled(rect, 13, if on { tint(color, 0.22) } else { tint(theme::CARD_HI, if resp.hovered() { 1.0 } else { 0.7 }) });
    p.rect_stroke(rect, 13, Stroke::new(1.0, if on { color } else { theme::BORDER }), egui::StrokeKind::Inside);
    p.circle_filled(pos2(rect.left() + 11.0, rect.center().y), 3.5, if on { color } else { tint(color, 0.55) });
    p.galley_with_override_text_color(pos2(rect.left() + 19.0, rect.center().y - galley.size().y / 2.0), galley, if on { theme::TEXT } else { theme::DIM });
    resp
}

// ───────────────────────────── the bar at the top ─────────────────────────────

const THIS_MACHINE_HINT: &str = "Reads the persistence of this computer as it is now, as Autoruns does. Windows keeps its registry open while it runs, so faramir asks it for a shadow copy of the system drive, reads that and removes it: nothing on the drive changes. It needs administrator rights: if the window does not have them, Windows asks, and the window opens again reading.";
const REMOVE_HINT: &str = "Removes this entry from this computer. You are asked first, and a backup is saved so it can be put back.";
const PRESENT_HINT: &str = "The rows told one by one, for somebody who has not seen them: when each entry runs, where it is set and what it runs, what the technique is and how it is configured, and what this host has. It tells the rows shown when they are a choice (up to 200), and what the hunt flagged otherwise. F5 starts it, the arrows go through it, Esc leaves.";

const HUNT_HINT: &str = "Hunts the rows of the whole case again, with the options and the rules the case has, and writes the timeline: every row gets its state, its score and why. Nothing is read again. From the command line: faramir --case CASE --hunt.";
const ANALYSE_HINT: &str = "Reads the pieces of evidence that are new, then hunts the rows of the whole case again and writes the timeline. A new case asks for its options first.";
const ADD_FILES_HINT: &str = "Choose evidence files to add: disk images (E01, VMDK, VHDX, QCOW2, raw) or triage packages (zip, tar).";
const ADD_FOLDER_HINT: &str = "Choose a folder to add as evidence: a mounted volume, or a triage that was extracted.";
const OPEN_CASE_HINT: &str = "Open another case (Ctrl+O).";
const ROW_KEYS: &str = "Click: open the details of the row; they stay open until Esc or Close. With a row open: S, C, B set its verdict, Enter goes to its notes. Right click: copy, filter or mark.";

const AGENT_HINT: &str = "On to agentc00pr, the case workbench of the family: this timeline into a case of it, next to what the other tools say of the same evidence. A row is taken there from its detail, the rows shown from the bar over the table.";

pub(super) fn header(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    egui::Panel::top("header").exact_size(62.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(tint(theme::BG_DEEP, 0.88)).inner_margin(egui::Margin::symmetric(16, 10))).show(ui, |ui| {
        let bar = ui.max_rect().expand2(vec2(16.0, 10.0));
        // a line of light under the bar
        let line = Rect::from_min_max(pos2(bar.left(), bar.bottom() - 1.0), bar.right_bottom());
        ui.painter().rect_filled(line, 0, tint(theme::BORDER, 0.9));
        fx::flourish(&ui.painter().with_clip_rect(bar.expand(8.0)), line.center() - vec2(0.0, 5.0), 150.0, theme::GOLD);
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
                ui.label(RichText::new("F A R A M I R").font(theme::display(17.0)).color(theme::MOON)).on_hover_text("Faramir finds what persists on Windows and Linux hosts and flags the entries worth reading. Click the emblem for the version and the keys (F1).");
                let (sub, sub_tip) = match (&app.case_path, app.loose.as_slice()) {
                    (Some(p), _) => (p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), format!("The case that is open: {}", p.display())),
                    (None, [one]) => (one.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), format!("A timeline opened without a case: {}", one.display())),
                    (None, [_, ..]) => (format!("{} timelines, no case", app.loose.len()), "Several timelines opened together, without a case. Their files are listed on the left.".to_string()),
                    _ => ("persistence hunting".to_string(), "No case is open yet. Drop evidence on the window to start one.".to_string()),
                };
                ui.label(RichText::new(sub).font(theme::font(11.5)).color(if app.case_path.is_some() || !app.loose.is_empty() { theme::ACCENT } else { theme::DIM })).on_hover_text(sub_tip);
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
                        View::Overview => "Overview: the case in figures and charts. A click on a chart filters the rows. Key 1.",
                        View::Chronicle => "Chronicle: the rows over time, one lane per host. Key 2.",
                        View::Explorer => "Explorer: the hosts as a map, each opening into what persists on it. Key 3.",
                        View::Timeline => "Timeline: the rows in a table, one entry per line. The number is how many rows the current filters show. Key 4.",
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
                    if resp.on_hover_text("Rows the hunt flagged: significant plus candidate. Click: show only these in the Timeline, highest score first. The N key goes to the next flagged row.").clicked() {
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
                    let (r, spin) = ui.allocate_exact_size(vec2(24.0, 24.0), Sense::hover());
                    fx::spinner(ui.painter(), r.center(), 9.0, app.time, theme::ACCENT);
                    spin.on_hover_text("A run is in progress.");
                    match &app.run_waiting {
                        Some(why) => ui.label(RichText::new(why).color(theme::AMBER)).on_hover_text("The run goes on by itself when the machine has room again. Nothing is lost by waiting."),
                        None => ui.label(RichText::new(&app.run_phase).color(theme::DIM)).on_hover_text("What the run is doing now."),
                    };
                } else if app.case_path.is_some() || !app.loose.is_empty() {
                    // What can be asked of the case, the most used first. The ones the bar has no
                    // room for (a window 1280 wide, a long name of a view) go into "More", in the
                    // same order: nothing is drawn over the tabs or over what was flagged.
                    let case = app.case_path.is_some();
                    let rows = !app.timeline.rows.is_empty();
                    let mut items: Vec<(String, Action, &str)> = Vec::new();
                    if case && !app.queued.is_empty() {
                        items.push((format!("Analyse {} new", app.waiting()), if app.case.is_none() { Action::OpenOptions } else { Action::Analyse }, ANALYSE_HINT));
                    }
                    if case && app.queued.is_empty() && app.case.is_some() && rows {
                        items.push(("Hunt".to_string(), Action::Hunt, HUNT_HINT));
                    }
                    let primary = items.len();
                    if rows {
                        items.push(("Present".to_string(), Action::Present, PRESENT_HINT));
                    }
                    if case {
                        items.push(("Options".to_string(), Action::OpenOptions, "How the case is hunted: the baseline date, carving, clean hosts to compare with, the rate of false alarms and the rules."));
                    }
                    if case && app.keeps() {
                        items.push(("Notes".to_string(), Action::OpenNotes, "What you know of the case, or of these timelines: kept in the file of the case, or in the one file next to the first timeline."));
                    }
                    if !case || (app.case.is_some() && rows) {
                        items.push(("agentc00pr".to_string(), Action::OpenAgent, AGENT_HINT));
                    }
                    items.push(("Open a case…".to_string(), Action::OpenCaseDialog, OPEN_CASE_HINT));
                    if case && app.case.is_some() {
                        items.push(("Show timeline file".to_string(), Action::Reveal, "The CSV of the case, in its folder. It is the file agentc00pr and the other tools open."));
                    }
                    let gap = ui.spacing().item_spacing.x;
                    let widths: Vec<f32> = items.iter().enumerate().map(|(i, item)| if i < primary { ui.painter().layout_no_wrap(item.0.clone(), theme::font(13.5), theme::BG_DEEP).size().x + 34.0 + gap } else { button_width(ui, &item.0) + gap }).collect();
                    let fit = chips_that_fit(&widths, ui.available_width() - 6.0, button_width(ui, "More") + gap);
                    let folded = items.split_off(fit);
                    for (i, (text, action, hint)) in items.into_iter().enumerate() {
                        let clicked = if i < primary {
                            primary_r(ui, &text, app.time, app.effects).on_hover_text(hint).clicked()
                        } else if text == "Notes" {
                            let has = !app.case_notes.is_empty();
                            ui.add(egui::Button::new(RichText::new("Notes").color(if has { theme::ACCENT } else { theme::SILVER })).fill(tint(theme::CARD_HI, 0.85)).stroke(Stroke::new(1.0, if has { tint(theme::ACCENT, 0.6) } else { theme::BORDER })).corner_radius(8)).on_hover_text(hint).clicked()
                        } else {
                            ghost(ui, &text).on_hover_text(hint).clicked()
                        };
                        if clicked {
                            actions.push(action);
                        }
                    }
                    if !folded.is_empty() {
                        ui.menu_button(RichText::new("More").color(theme::SILVER), |ui| {
                            ui.set_min_width(190.0);
                            for (text, action, hint) in folded {
                                if ui.button(text).on_hover_text(hint).clicked() {
                                    actions.push(action);
                                    ui.close();
                                }
                            }
                        })
                        .response
                        .on_hover_text("What the bar has no room for at this width of the window.");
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
                        "{} piece{} of evidence · {} · {} · last run {} ({} s, faramir {})",
                        c.evidence.len(),
                        ending(c.evidence.len() as u64),
                        plural(last.map(|l| l.hosts).unwrap_or(0) as u64, "host"),
                        plural(app.timeline.rows.len() as u64, "row"),
                        last.map(|l| l.when.as_str()).unwrap_or("never"),
                        last.map(|l| l.seconds).unwrap_or(0.0),
                        last.map(|l| l.faramir.as_str()).unwrap_or("?")
                    )
                }
                _ if !app.loose.is_empty() => format!("{} opened without a case · {} · a mark is written to the file its row came from", plural(app.loose.len() as u64, "timeline"), plural(app.timeline.rows.len() as u64, "row")),
                _ if app.case_path.is_some() => "a new case: not analysed yet".to_string(),
                _ => "no case open".to_string(),
            };
            ui.label(RichText::new(text).font(theme::font(11.5)).color(theme::DIM)).on_hover_text(if app.busy() {
                "What the run is doing now, and the seconds since it started."
            } else {
                "What is open: the evidence, hosts and rows of the case, and when it was last analysed, in how long and by which version of faramir."
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("faramir {} · drawn by {}", env!("CARGO_PKG_VERSION"), app.renderer)).font(theme::font(11.0)).color(theme::FAINT)).on_hover_text("The version of faramir, and the graphics backend that draws this window.");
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
            ui.label(RichText::new("EVIDENCE").font(theme::font(11.0)).color(theme::DIM)).on_hover_text("The pieces of evidence of the case: disk images, triage packages, folders. Rest the pointer on one for its path and what the run said of it.");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("{} in the case{}", count, if app.queued.is_empty() { String::new() } else { format!(" · {} new", app.queued.len()) })).font(theme::font(11.0)).color(theme::FAINT)).on_hover_text("Pieces already in the case, and pieces added that have not been read yet (new). Analyse reads the new ones.");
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
                    (Some(Live::Reading(_)), _) => (theme::ACCENT, app.inventory.get(&path).map(|i| format!("reading · {}", i.line)).unwrap_or_else(|| "reading…".to_string())),
                    (Some(Live::Waiting), _) => (theme::STEEL, app.inventory.get(&path).map(|i| format!("waiting · {}", i.line)).unwrap_or_else(|| "waiting for a worker".to_string())),
                    (Some(Live::Done(rows)), _) => (theme::ACCENT, format!("{} read", plural(*rows, "row"))),
                    (Some(Live::Failed), _) => (theme::EMBER, "could not be read".to_string()),
                    (None, Some(e)) if e.status == Status::Failed => (theme::EMBER, format!("failed · {}", e.diagnostics.iter().find(|d| d.severity == "error").map(|d| d.code.as_str()).unwrap_or("see the diagnostics"))),
                    (None, Some(e)) if e.status == Status::Pending => (theme::AMBER, "in the case, not read yet".to_string()),
                    (None, Some(e)) => (
                        if e.errors() > 0 { theme::AMBER } else { theme::MOSS },
                        format!("{} · {}{}", plural(e.rows.len() as u64, "row"), if e.hosts.is_empty() { "no host".to_string() } else { e.hosts.join(", ") }, if e.carved { " · carved" } else { "" }),
                    ),
                    // (what is under it is looked for as soon as it is given)
                    (None, None) => (
                        theme::AMBER,
                        match app.inventory.get(&path) {
                            Some(i) => format!("new · {}", i.line),
                            None if app.scans.contains_key(&path) => "new · looking inside…".to_string(),
                            None => "new · not read yet".to_string(),
                        },
                    ),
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
                if let Some(i) = app.inventory.get(&path) {
                    tip.push('\n');
                    tip.push_str(&i.tip());
                }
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
const DROP_H: f32 = 140.0;

/// Where evidence is dropped: a box with a border that marches, lit while a file is held over
/// the window, and the two buttons that ask for the same with a dialog.
fn drop_box(app: &App, ui: &mut Ui, actions: &mut Vec<Action>, height: f32, what: &str) {
    ui.add_space(8.0);
    let (zone, zone_resp) = ui.allocate_exact_size(vec2(ui.available_width(), height - 8.0), Sense::hover());
    zone_resp.on_hover_text("Drop disk images, triage packages or folders here, or anywhere on the window. They are added to the list as new and read when you press Analyse.");
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    let p = ui.painter();
    p.rect_filled(zone, 12, tint(theme::ACCENT, if hovering { 0.14 } else { 0.035 }));
    fx::marching_border(p, zone.shrink(1.5), if app.effects || hovering { app.time } else { 0.0 }, tint(theme::ACCENT, if hovering { 1.0 } else { 0.45 }), 1.4);
    label(ui, zone.center_top() + vec2(0.0, 22.0), Align2::CENTER_CENTER, "Drop evidence here", 13.5, theme::TEXT);
    label(ui, zone.center_top() + vec2(0.0, 41.0), Align2::CENTER_CENTER, what, 11.0, theme::DIM);
    // two lines of buttons, so that none of their names is cut in a panel this narrow
    let first = Rect::from_center_size(zone.center_bottom() - vec2(0.0, 56.0), vec2(zone.width() - 24.0, 28.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(first).layout(Layout::left_to_right(Align::Center)), |ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let half = (first.width() - 8.0) / 2.0;
        if ui.add_sized([half, 26.0], egui::Button::new(RichText::new("Add files…").color(theme::SILVER)).corner_radius(8)).on_hover_text(ADD_FILES_HINT).clicked() {
            actions.push(Action::AddFilesDialog);
        }
        if ui.add_sized([half, 26.0], egui::Button::new(RichText::new("Add a folder…").color(theme::SILVER)).corner_radius(8)).on_hover_text(ADD_FOLDER_HINT).clicked() {
            actions.push(Action::AddFolderDialog);
        }
    });
    let second = Rect::from_center_size(zone.center_bottom() - vec2(0.0, 24.0), vec2(zone.width() - 24.0, 28.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(second).layout(Layout::left_to_right(Align::Center)), |ui| {
        if ui.add_sized([second.width(), 26.0], egui::Button::new(RichText::new("This computer").color(theme::SILVER)).corner_radius(8)).on_hover_text(THIS_MACHINE_HINT).clicked() {
            actions.push(Action::ThisMachine);
        }
    });
}

/// Timelines opened without a case: the files, each with its rows, and the box where evidence
/// is dropped to start a case, as the panel of a case has it.
pub(super) fn timelines(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    egui::Panel::left("timelines").exact_size(312.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(tint(theme::PANEL, 0.74)).inner_margin(egui::Margin { left: 14, right: 12, top: 14, bottom: 10 })).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("TIMELINES").font(theme::font(11.0)).color(theme::DIM)).on_hover_text("The timeline files that are open: CSV files faramir wrote. Rest the pointer on one for its path.");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new("no case").font(theme::font(11.0)).color(theme::FAINT)).on_hover_text("These timelines were opened without a case: a verdict or a note is written to the file its row came from. Views are kept only in a case.");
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
                clipped(ui, text_clip, pos2(text_clip.left(), body.top() + 36.0), Align2::LEFT_CENTER, &format!("{} · marks are written to it", plural(rows as u64, "row")), theme::font(11.0), tint(theme::MOSS, 0.95));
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
    label(ui, zone.center_top() + vec2(0.0, 352.0), Align2::CENTER_CENTER, "1  Add evidence   ·   2  Choose how it is hunted (the defaults are fine)   ·   3  Read what was flagged", 12.0, theme::GOLD);
    // (the width of the four buttons with their gaps, so that the row sits in the middle)
    let row = Rect::from_center_size(zone.center_bottom() - vec2(0.0, 74.0), vec2(470.0, 36.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(row).layout(Layout::left_to_right(Align::Center)), |ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        if primary_r(ui, "Add files…", app.time, app.effects).on_hover_text(ADD_FILES_HINT).clicked() {
            actions.push(Action::AddFilesDialog);
        }
        if ghost(ui, "Add a folder…").on_hover_text(ADD_FOLDER_HINT).clicked() {
            actions.push(Action::AddFolderDialog);
        }
        if ghost(ui, "This computer").on_hover_text(THIS_MACHINE_HINT).clicked() {
            actions.push(Action::ThisMachine);
        }
        if ghost(ui, "Open a case…").on_hover_text("Open a case saved before (Ctrl+O).").clicked() {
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
        found: app.found_at.map(|since| super::reading::Found { pieces: &app.found_pieces, left_out: app.found_left_out, since }),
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
        (format!("{} piece{} of evidence ready", app.waiting(), ending(app.waiting() as u64)), "Analyse reads them, hunts the rows of the whole case and writes the timeline.")
    } else if app.case.is_some() {
        ("The case has no rows".to_string(), "Its evidence gave nothing that persists, or could not be read: see each piece on the left.")
    } else {
        ("A new case".to_string(), "Drop its evidence on the window, or add it with the buttons on the left.")
    };
    label(ui, c + vec2(0.0, 6.0), Align2::CENTER_CENTER, title, 22.0, theme::TEXT);
    label(ui, c + vec2(0.0, 36.0), Align2::CENTER_CENTER, sub, 13.0, theme::DIM);
    // what is under what was given, said before Analyse is pressed
    let (pieces, left_out, looking) = app.found_waiting();
    let listed = !pieces.is_empty() || left_out > 0 || looking;
    let below = if listed { FOUND_ROWS.min(pieces.len().div_ceil(2)).max(1) as f32 * 24.0 + 78.0 } else { 0.0 };
    if listed {
        let list = Rect::from_min_size(pos2(c.x - 330.0, c.y + 62.0), vec2(660.0, below));
        ui.scope_builder(egui::UiBuilder::new().max_rect(list).layout(Layout::top_down(Align::Center)), |ui| found_waiting(app, ui));
    }
    if !app.queued.is_empty() {
        let row = Rect::from_center_size(c + vec2(0.0, 84.0 + below), vec2(170.0, 36.0));
        ui.scope_builder(egui::UiBuilder::new().max_rect(row).layout(Layout::left_to_right(Align::Center)), |ui| {
            if primary_r(ui, &format!("Analyse {} new", app.waiting()), app.time, app.effects).on_hover_text(ANALYSE_HINT).clicked() {
                actions.push(if app.case.is_none() { Action::OpenOptions } else { Action::Analyse });
            }
        });
    }
}

/// How many lines of pieces the list of what was found shows, two pieces a line.
const FOUND_ROWS: usize = 5;

/// What was found under the evidence that waits, before anything is read: how
/// many of each kind, then each piece with its kind. While a folder is still
/// being looked into it says so; with nothing to say it draws nothing.
pub(super) fn found_waiting(app: &App, ui: &mut Ui) {
    let (pieces, left_out, looking) = app.found_waiting();
    if pieces.is_empty() && left_out == 0 && !looking {
        return;
    }
    ui.label(RichText::new("FOUND IN WHAT YOU GAVE").font(theme::font(10.5)).color(theme::GOLD));
    if pieces.is_empty() && left_out == 0 {
        ui.label(RichText::new("looking inside…").font(theme::font(13.0)).color(theme::DIM));
        return;
    }
    let found = super::reading::Found { pieces: &pieces, left_out, since: 0.0 };
    let line = if pieces.is_empty() { format!("nothing faramir reads  ·  {left_out} left out") } else { found.line() };
    ui.label(RichText::new(if looking { format!("{line}  ·  still looking…") } else { line }).font(theme::font(14.0)).color(theme::TEXT))
        .on_hover_text("What Analyse will read: every disk image, triage package and folder of a host under what was given. What was left out is said on each piece of evidence, on the left.");
    let shown = pieces.len().min(FOUND_ROWS * 2);
    ui.add_space(2.0);
    egui::Grid::new("found_waiting").num_columns(4).spacing(vec2(10.0, 5.0)).show(ui, |ui| {
        for (i, (kind, name)) in pieces.iter().take(shown).enumerate() {
            let color = super::reading::kind_color(kind);
            let text: String = if name.chars().count() > 30 { name.chars().take(29).chain(['…']).collect() } else { name.clone() };
            ui.label(RichText::new(*kind).font(theme::font(11.0)).color(color));
            ui.label(RichText::new(text).font(theme::mono(12.5)).color(theme::TEXT)).on_hover_text(name);
            if i % 2 == 1 {
                ui.end_row();
            }
        }
    });
    if shown < pieces.len() {
        ui.label(RichText::new(format!("and {} more", pieces.len() - shown)).font(theme::font(11.5)).color(theme::DIM));
    }
}

// ───────────────────────────── what narrows the rows ─────────────────────────────

pub(super) fn filter_bar(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 7.0;
        let before = app.filter.text.clone();
        // What is at the right of the bar (Clear, in agentc00pr, the order, the views) is
        // drawn after the chips and must not be drawn over them, nor over the search box:
        // its room is kept. In a window too narrow for all of it the search box narrows,
        // then "in agentc00pr" goes (the menu of a row has it), then the order (the heads
        // of the table have it).
        let some = !app.shown.is_empty() && app.shown.len() < app.timeline.rows.len() && app.shown.len() <= super::agent::MOST_ROWS;
        let clear = !app.filter.is_empty() || !app.named.is_empty();
        let least = 110.0 + button_width(ui, "Filter") + 30.0 + button_width(ui, "Views") + 7.0 + if clear { button_width(ui, "Clear") + 7.0 } else { 0.0 };
        let order_w = button_width(ui, "Order: score") + 7.0;
        let agent_w = button_width(ui, "in agentc00pr") + 7.0;
        let show_order = app.view == View::Timeline && ui.available_width() >= least + order_w;
        let show_agent = some && ui.available_width() >= least + if show_order { order_w } else { 0.0 } + agent_w;
        let mut kept = button_width(ui, "Views") + 7.0 + if clear { button_width(ui, "Clear") + 7.0 } else { 0.0 } + if show_order { order_w } else { 0.0 } + if show_agent { agent_w } else { 0.0 };
        let search_w = (ui.available_width() - kept - button_width(ui, "Filter") - 30.0).clamp(110.0, 230.0);
        let search = ui
            .add(egui::TextEdit::singleline(&mut app.filter.text).hint_text(RichText::new("Search host, user, command…  (Ctrl+F)").color(theme::FAINT)).desired_width(search_w))
            .on_hover_text("Keeps only the rows that hold the words typed. Looks in host, artifact (the technique), user, process, command, source, why, verdict and notes. Time and state are not searched: use their column headers. Ctrl+F puts the cursor here.");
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
        // the chips that fit in what is left are drawn, and the others are counted in a last one
        kept += 4.0;
        let chip_width = |ui: &Ui, text: &str| ui.painter().layout_no_wrap(text.to_string(), theme::font(12.0), theme::TEXT).size().x + 28.0 + 7.0;
        let marked = app.timeline.marked;
        let mut chips: Vec<(String, Option<usize>)> = [4usize, 3, 0, 1, 2].into_iter().filter(|slot| app.timeline.states[*slot] > 0).map(|slot| (format!("{} {}", theme::state_label(slot), thousands(app.timeline.states[slot] as u64)), Some(slot))).collect();
        if marked > 0 {
            chips.push((format!("marked {marked}"), None));
        }
        let fit = chips_that_fit(&chips.iter().map(|c| chip_width(ui, &c.0)).collect::<Vec<_>>(), ui.available_width() - kept, chip_width(ui, "+9"));
        let folded: Vec<String> = chips.drain(fit..).map(|c| c.0).collect();
        for slot in chips.iter().filter_map(|c| c.1) {
            let n = app.timeline.states[slot];
            let name = theme::state_label(slot);
            let tip = format!("{}\n\n{} in the timeline. Click: show only these. Click again to undo.", state_tip(name), plural(n as u64, "row"));
            if chip_r(ui, &format!("{} {}", name, thousands(n as u64)), app.filter.states[slot], theme::STATE[slot]).on_hover_text(tip).clicked() {
                actions.push(Action::Pick(Pick::State(slot)));
            }
        }
        let marked_fits = chips.iter().any(|c| c.1.is_none());
        if !folded.is_empty() {
            ui.label(RichText::new(format!("+{}", folded.len())).font(theme::font(12.0)).color(theme::DIM)).on_hover_text(format!("No room in the bar for: {}.\nThey are in the Filter menu, and in the HUNT header of the table. A wider window shows them here.", folded.join(", ")));
        }
        if marked_fits && chip_r(ui, &format!("marked {marked}"), app.filter.marked, theme::VIOLET).on_hover_text(format!("Rows you gave a verdict or notes: {marked}. Click: show only these. Click again to undo.")).clicked() {
            actions.push(Action::Pick(Pick::Marked));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if clear && ghost(ui, "Clear").on_hover_text("Remove every filter and the search text, and show all the rows. Same as Esc with no row open.").clicked() {
                actions.push(Action::ClearFilter);
            }
            // the rows shown, when they are a choice and not the whole timeline
            if show_agent && ghost(ui, "in agentc00pr").on_hover_text(format!("The {} shown, in agentc00pr's window: the case this timeline is in, on them alone, next to what the other tools say of the same hosts. Offered for up to {} rows.", plural(app.shown.len() as u64, "row"), super::agent::MOST_ROWS)).clicked() {
                actions.push(Action::ToAgent(app.shown.clone()));
            }
            // (the order is not a filter: it is a plain button that says the order the rows are in)
            if show_order && ghost(ui, if app.by_score { "Order: score" } else { "Order: time" }).on_hover_text("The order of the rows: by score, the highest first, or by time. Click to switch. A click on the TIME or the SCORE header does the same.").clicked() {
                actions.push(Action::ToggleOrder);
            }
            // (the name of the view takes the room the chips leave, and no more)
            let room = ui.available_width() - 8.0;
            views_menu(app, ui, actions, room);
            // how many rows are shown, in what room the chips leave: never written over them
            let room = ui.available_width() - 8.0;
            let font = theme::font(12.0);
            let width_of = |text: &str| ui.painter().layout_no_wrap(text.to_string(), font.clone(), theme::DIM).size().x;
            if let Some(text) = rows_shown(app.shown.len() as u64, app.timeline.rows.len() as u64, room, width_of) {
                ui.label(RichText::new(text).font(font.clone()).color(theme::DIM)).on_hover_text("Rows shown with the current filters, out of all the rows of the timeline.");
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
        || f.hosts.is_some()
        || f.hour.is_some()
        || !f.holds.is_empty()
}

/// A chip for each thing the rows are narrowed by; a click on it lets it go.
fn narrowing_chips(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    // every chip of this line is a filter that is on, and says so on hover
    let chip = |ui: &mut Ui, text: &str, on: bool, color: Color32| -> bool {
        let said = text.trim_end_matches('×').trim_end();
        chip_r(ui, text, on, color).on_hover_text(format!("Active filter: {said}. Click to remove it.")).clicked()
    };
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
    if let (Some(said), Some((lo, hi))) = (app.filter.hosts_said(), app.filter.hosts) {
        if chip(ui, &format!("{said}  ×"), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::Hosts(lo, hi)));
        }
    }
    if let (Some(said), Some((d, h))) = (app.filter.hour_said(), app.filter.hour) {
        if chip(ui, &format!("{said}  ×"), true, theme::SILVER) {
            actions.push(Action::Pick(Pick::Hour(d, h)));
        }
    }
    if let (Some(a), Some(b)) = (app.filter.from, app.filter.to) {
        if chip(ui, &format!("{}  to  {}  ×", data::format_time(a, true), data::format_time(b, true)), true, theme::SILVER) {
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
            let on = kept == Some(name.as_str());
            let tip = if on { format!("The rows are filtered to this value ({}). Click to remove the filter.", plural(*n as u64, "row")) } else { format!("{} with this value. Click: show only these.", plural(*n as u64, "row")) };
            if ui.selectable_label(on, format!("{}   ·   {}", or_none(name), thousands(*n as u64))).on_hover_text(tip).clicked() {
                actions.push(Action::Pick(pick(name.clone())));
                ui.close();
            }
        }
    });
}

/// The widths of the seven columns before the command line (time, host,
/// hunt, score, technique, state, user) in a table `table` wide.
///
/// The command line is what an entry runs: it is what is read. It keeps at
/// least 340 points, or 36 % of the table when that is more. The other
/// columns have their full width when there is room (150, 118, 112, 64,
/// 190, 96, 110), and narrow together towards the least each can be read at
/// (142, 76, 96, 56, 128, 58, 64) when there is not. When even that leaves
/// the command line short, the user goes (width 0: not drawn), then the
/// state; an entry that is not live keeps a dot of its colour. A window
/// 1280 wide with the list of evidence open gives the table 940: the
/// command line has 340 of them, where it had 70.
pub(super) fn column_widths(table: f32) -> [f32; 7] {
    const FULL: [f32; 7] = [150.0, 118.0, 112.0, 64.0, 190.0, 96.0, 110.0];
    const LEAST: [f32; 7] = [142.0, 76.0, 96.0, 56.0, 128.0, 58.0, 64.0];
    // (what the row has on both sides of its columns)
    let room = table - 22.0 - (table * 0.36).max(340.0);
    // the columns that stay: all, without the user, without the user and the state
    for gone in [&[][..], &[6][..], &[6, 5][..]] {
        let stays = |i: usize| !gone.contains(&i);
        let least: f32 = (0..7).filter(|i| stays(*i)).map(|i| LEAST[i]).sum();
        let full: f32 = (0..7).filter(|i| stays(*i)).map(|i| FULL[i]).sum();
        if room >= least || gone.len() == 2 {
            // (once a column is gone the others stay at their least: its room is the command line's)
            let t = if gone.is_empty() { ((room - least) / (full - least)).clamp(0.0, 1.0) } else { 0.0 };
            let mut out = [0.0; 7];
            for i in (0..7).filter(|i| stays(*i)) {
                out[i] = (LEAST[i] + (FULL[i] - LEAST[i]) * t).round();
            }
            return out;
        }
    }
    FULL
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

/// What the cell of a row under the pointer is, said in full on hover: the
/// column `x` falls in (as `cell_at` counts them), or the analyst's mark at the
/// right end of the row when the pointer is on it.
fn row_tip(x: f32, on_mark: bool, widths: &[f32; 7], r: &data::Row) -> String {
    let mut right = 0.0;
    let mut column = widths.len();
    for (i, w) in widths.iter().enumerate() {
        right += w;
        if x < right {
            column = i;
            break;
        }
    }
    let state = r.cols[col::STATE].as_str();
    let what = if on_mark {
        match r.cols[col::VERDICT].as_str() {
            "" => "This row has your notes but no verdict.".to_string(),
            v => format!("Your verdict on this row: {v}. Change it in the detail panel or by right click."),
        }
    } else {
        match column {
            0 if r.time.is_some() => format!("{} UTC. The time the evidence gives for this entry.", r.when(usize::MAX)),
            0 => "This row has no date: the evidence gives no time for this entry.".to_string(),
            1 => format!("Host: {}. The machine this entry was found on.", r.cols[col::HOST]),
            2 => state_tip(if r.hunt == Hunt::None { "" } else { theme::state_label(data::state_slot(r.hunt)) }).to_string(),
            3 if r.score > 0 => format!("Score {}: how rare this entry is on clean machines. Every 10 points is ten times rarer (10 = one clean row in ten, 20 = one in a hundred). The bar is full at 60. It measures rarity, not malice.", r.score),
            3 => "No score: no rule added points and the statistical test gave none.".to_string(),
            4 => format!("Technique: {}. The persistence mechanism this entry uses. Open the row and click \"explain\" for what it is.", r.technique),
            5 if theme::is_carved(state) => format!("State: {state}. Carved: this entry was recovered from the raw bytes of the disk image. No file on the system holds it any more."),
            5 => format!("State: {}. How the entry was found. \"live\" means it is on the system now; other values mean it was recovered after being deleted or carved.", or_none(state)),
            6 => format!("User: {}. The account the entry runs as, or the account that owns it.", or_none(r.user())),
            _ => format!("{}\n\nThe command line this entry runs.", printable(r.cols[col::COMMAND].chars().take(1200).collect::<String>().as_str())),
        }
    };
    format!("{what}\n\n{ROW_KEYS}")
}

/// A text asked of one column: a box to type it in, and the two things to
/// ask (Enter asks for the rows that hold it).
fn text_in_column(ui: &mut Ui, column: &str, typed: &mut String, actions: &mut Vec<Action>) {
    ui.set_min_width(240.0);
    let edit = ui.add(egui::TextEdit::singleline(typed).hint_text(RichText::new(format!("a text in {column}")).color(theme::FAINT)).desired_width(224.0)).on_hover_text(format!("Type the text to look for in the {column} column. Enter keeps the rows that contain it."));
    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    let mut ask = None;
    ui.horizontal(|ui| {
        if ui.button("Contains").on_hover_text(format!("Keep only the rows whose {column} contains this text.")).clicked() || enter {
            ask = Some(false);
        }
        if ui.button("Does not contain").on_hover_text(format!("Hide the rows whose {column} contains this text.")).clicked() {
            ask = Some(true);
        }
    });
    if let (Some(without), false) = (ask, typed.is_empty()) {
        actions.push(Action::Pick(Pick::Holds(data::Holds { column: column.to_string(), text: std::mem::take(typed), without, ..Default::default() })));
        ui.close();
    }
}

/// What a hunt says of a row, as a menu: each state with its rows.
fn hunt_menu(app: &App, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.set_min_width(200.0);
    for slot in [4usize, 3, 0, 1, 2] {
        let n = app.timeline.states[slot];
        if n > 0 && ui.selectable_label(app.filter.states[slot], format!("{}   ·   {}", theme::state_label(slot), thousands(n as u64))).on_hover_text(format!("{}\n\nClick: show only these rows. Click again to undo.", state_tip(theme::state_label(slot)))).clicked() {
            actions.push(Action::Pick(Pick::State(slot)));
            ui.close();
        }
    }
}

/// The scores a menu offers: this much or more.
fn score_menu(app: &App, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.set_min_width(160.0);
    for lo in [10u8, 20, 30, 40, 50, 60] {
        if ui.selectable_label(app.filter.score == Some((lo, 100)), format!("{lo} or more")).on_hover_text(format!("Show only the rows with a score of {lo} or more. A higher score is a rarer entry. Click again to undo.")).clicked() {
            actions.push(Action::Pick(Pick::Score(lo, 100)));
            ui.close();
        }
    }
}

/// How many rows are of entries that are on 0, 1, 2… hosts: one pass over the rows.
pub(crate) fn rows_by_hosts(rows: &[data::Row]) -> Vec<usize> {
    let mut counts: Vec<usize> = Vec::new();
    for r in rows {
        let on = r.on_hosts as usize;
        if on >= counts.len() {
            counts.resize(on + 1, 0);
        }
        counts[on] += 1;
    }
    counts
}

/// On how many hosts of the case an entry is: what one machine alone has, what a few have, what most have.
fn hosts_menu(app: &App, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.set_min_width(190.0);
    let all = app.timeline.hosts.len().min(u16::MAX as usize) as u16;
    let mut offered: Vec<(u16, u16, String)> = vec![(1, 1, "On 1 host only".to_string())];
    if all > 3 {
        offered.push((2, 3, "On 2 or 3 hosts".to_string()));
        offered.push((4, u16::MAX, "On 4 hosts or more".to_string()));
    } else {
        offered.push((2, u16::MAX, "On 2 hosts or more".to_string()));
    }
    offered.push((all, all, format!("On all {all} hosts")));
    // the rows are counted once for the menu, not at every frame it is open: kept until the rows change
    let kept = egui::Id::new("hosts_menu_counts");
    let key = (app.generation, app.timeline.rows.len());
    let counts: std::sync::Arc<Vec<usize>> = match ui.data(|d| d.get_temp::<((u64, usize), std::sync::Arc<Vec<usize>>)>(kept)).filter(|(k, _)| *k == key) {
        Some((_, counts)) => counts,
        None => {
            let counts = std::sync::Arc::new(rows_by_hosts(&app.timeline.rows));
            ui.data_mut(|d| d.insert_temp(kept, (key, counts.clone())));
            counts
        }
    };
    for (lo, hi, said) in offered {
        let n: usize = counts.iter().enumerate().filter(|(on, _)| *on >= lo as usize && *on <= hi as usize).map(|(_, n)| n).sum();
        if ui.selectable_label(app.filter.hosts == Some((lo, hi)), format!("{said}  ({n})")).on_hover_text("Show only the rows of the entries that are on that many hosts of the case. The same entry is the same technique running the same thing, as the hunt compares hosts. With servers built alike, what only one of them has is what to read first. Click again to undo.").clicked() {
            actions.push(Action::Pick(Pick::Hosts(lo, hi)));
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
        ui.label(RichText::new("ONLY THE ROWS OF").font(theme::font(10.5)).color(theme::FAINT)).on_hover_text("Each of these keeps only the rows with one value. Pick the value kept again to remove the filter.");
        ui.menu_button(format!("A host  ({})", t.hosts.len()), |ui| values_menu(ui, &t.hosts, f.host.as_deref(), Pick::Host, actions)).response.on_hover_text("Show only the rows of one host. The list has every host with its rows.");
        ui.menu_button(format!("A technique  ({})", t.techniques.len()), |ui| values_menu(ui, &t.techniques, f.technique.as_deref(), Pick::Technique, actions)).response.on_hover_text("Show only the rows of one persistence technique.");
        ui.menu_button("What the hunt says", |ui| hunt_menu(app, ui, actions)).response.on_hover_text("Show only the rows of one hunt state: significant, candidate, habitual, baseline or not evaluated.");
        ui.menu_button("A score", |ui| score_menu(app, ui, actions)).response.on_hover_text("Show only the rows with at least a given score.");
        if t.hosts.len() > 1 {
            ui.menu_button("On how many hosts", |ui| hosts_menu(app, ui, actions)).response.on_hover_text("Show only the entries one host alone has, or the ones several hosts share.");
        }
        ui.menu_button("How it was found  (live, deleted…)", |ui| values_menu(ui, &t.found, f.found.as_deref(), Pick::Found, actions)).response.on_hover_text("Show only the rows of one value of the state column: live, deleted, carved.");
        ui.menu_button(format!("A user  ({})", t.users.len()), |ui| values_menu(ui, &t.users, f.user.as_deref(), Pick::User, actions)).response.on_hover_text("Show only the rows of one account.");
        if t.systems.len() > 1 {
            ui.menu_button("A system", |ui| values_menu(ui, &t.systems, f.system.as_deref(), Pick::System, actions)).response.on_hover_text("Show only the rows of Windows hosts, or only those of Linux hosts.");
        }
        ui.separator();
        ui.label(RichText::new("A TEXT A COLUMN HOLDS, OR DOES NOT").font(theme::font(10.5)).color(theme::FAINT)).on_hover_text("Filter by a text in one column: keep the rows that contain it, or hide them.");
        for (column, _) in data::TEXT_COLUMNS {
            ui.menu_button(format!("In {column}…"), |ui| text_in_column(ui, column, typed, actions)).response.on_hover_text(format!("Keep, or hide, the rows whose {column} contains a text you type."));
        }
        ui.separator();
        if ui.selectable_label(f.gone, "No longer on the live system").on_hover_text("Hide the rows whose state is \"live\": what is left was deleted, carved or recovered some other way. Click again to undo.").clicked() {
            actions.push(Action::Pick(Pick::Gone));
            ui.close();
        }
        if ui.selectable_label(f.marked, format!("What I marked   ·   {}", t.marked)).on_hover_text("Show only the rows you gave a verdict or notes. Click again to undo.").clicked() {
            actions.push(Action::Pick(Pick::Marked));
            ui.close();
        }
        ui.separator();
        ui.label(RichText::new("A click on a chart of the overview or on a header of the table does the same; a right click on a row filters by what it has, or leaves it out.").font(theme::font(11.0)).color(theme::FAINT));
    })
    .response
    .on_hover_text("Every way to filter the rows: by host, technique, hunt state, score, state, user, or a text in one column.");
}

/// `300 of 6,565 rows` in the filter bar, `300 / 6,565` where that does not
/// fit, and nothing where neither does: the count is the first thing to go in
/// a narrow window, the Timeline tab carries it too.
fn rows_shown(shown: u64, all: u64, room: f32, width_of: impl Fn(&str) -> f32) -> Option<String> {
    [format!("{} of {}", thousands(shown), plural(all, "row")), format!("{} / {}", thousands(shown), thousands(all))].into_iter().find(|text| width_of(text) <= room)
}

/// The views: the usual questions, the analyst's own, and keeping the one shown.
fn views_menu(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>, room: f32) {
    let current = data::builtin_views().into_iter().chain(app.views.iter().cloned()).find(|v| v.filter == app.filter && v.by_score == app.by_score);
    let full = current.as_ref().map(|v| format!("View: {}", v.name));
    let font = theme::font(13.5);
    let width_of = |text: &str| ui.painter().layout_no_wrap(text.to_string(), font.clone(), theme::SILVER).size().x;
    // (the button is its text and the padding of a button on both sides)
    let title = full.as_deref().map(|f| view_title(f, room - 20.0, width_of)).unwrap_or_else(|| "Views".to_string());
    let cut = full.as_deref().filter(|f| *f != title).map(|f| format!("{f}\n\n")).unwrap_or_default();
    ui.menu_button(RichText::new(title).color(theme::SILVER), |ui| {
        ui.set_min_width(280.0);
        ui.label(RichText::new("THE USUAL QUESTIONS").font(theme::font(10.5)).color(theme::FAINT)).on_hover_text("Views that come with faramir. Each replaces the current filters and the order of the rows.");
        for v in data::builtin_views() {
            let on = current.as_ref() == Some(&v);
            if ui.selectable_label(on, &v.name).on_hover_text(format!("Apply this view: its filters replace the current ones, and the rows are sorted by {}.", if v.by_score { "score, highest first" } else { "time" })).clicked() {
                actions.push(Action::ApplyView(Box::new(v)));
                ui.close();
            }
        }
        ui.separator();
        ui.label(RichText::new("YOURS, KEPT IN THE CASE").font(theme::font(10.5)).color(theme::FAINT)).on_hover_text("Views you saved. They are written to the case file, so they are there the next time the case is opened.");
        if app.views.is_empty() {
            ui.label(RichText::new("none yet").font(theme::font(12.0)).color(theme::FAINT));
        }
        for v in app.views.clone() {
            ui.horizontal(|ui| {
                let on = current.as_ref() == Some(&v);
                if ui.selectable_label(on, &v.name).on_hover_text("Apply this view: its filters and its order replace the current ones.").clicked() {
                    actions.push(Action::ApplyView(Box::new(v.clone())));
                    ui.close();
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Label::new(RichText::new("delete").font(theme::font(11.0)).color(theme::FAINT)).sense(Sense::click())).on_hover_text("Delete this saved view from the case. It is not asked twice.").clicked() {
                        actions.push(Action::DeleteView(v.name.clone()));
                    }
                });
            });
        }
        ui.separator();
        ui.label(RichText::new("KEEP WHAT IS SHOWN NOW").font(theme::font(10.5)).color(theme::FAINT)).on_hover_text("Save the filters and the order shown now under a name, to apply them again later.");
        ui.horizontal(|ui| {
            let edit = ui.add(egui::TextEdit::singleline(&mut app.view_name).hint_text(RichText::new("a name for this view").color(theme::FAINT)).desired_width(180.0)).on_hover_text("The name the view is saved under. Enter saves it.");
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            // (with no case open the window says why nothing was kept: a view lives in a case)
            if ui.button("Save").on_hover_text("Save the filters and the order shown now under this name, in the case.").clicked() || enter {
                actions.push(Action::SaveView(app.view_name.clone()));
                ui.close();
            }
        });
    })
    .response
    .on_hover_text(format!("{cut}Saved sets of filters. Pick one to apply it, or save the filters shown now under a name."));
}

/// The text of the Views button in `room`: the whole `View: name` when it
/// fits, the name cut with an ellipsis when it does not, and `Views` when not
/// even four letters of it do. It is never drawn over the chips on its left.
fn view_title(full: &str, room: f32, width_of: impl Fn(&str) -> f32) -> String {
    if width_of(full) <= room {
        return full.to_string();
    }
    let letters: Vec<char> = full.chars().collect();
    for keep in (10..letters.len()).rev() {
        let text: String = letters[..keep].iter().collect::<String>().trim_end().to_string() + "…";
        if width_of(&text) <= room {
            return text;
        }
    }
    "Views".to_string()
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
        let (kpi_h, time_h, mid_h, low_h, list_h) = (96.0f32, 214.0f32, 236.0f32, 300.0f32, 30.0 + 30.0 * app.figures.top.len().clamp(1, 5) as f32 + 34.0);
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
        figure(ui, cards[0], "significant", f.states[4] as u64, "the strongest flags of the hunt", theme::EMBER, pace, true);
        figure(ui, cards[1], "candidate", f.states[3] as u64, "worth a look", theme::AMBER, pace, true);
        figure(ui, cards[2], "rows", app.shown.len() as u64, &format!("{} habitual", thousands(f.states[0] as u64)), theme::ACCENT, pace, false);
        figure(ui, cards[3], "hosts", hosts, &format!("{flagged_hosts} with something flagged"), theme::STEEL, pace, false);
        figure(ui, cards[4], "evidence", evidence, &app.case.as_ref().and_then(|c| c.settings.baseline.clone()).map(|b| format!("baseline date {b}")).unwrap_or_else(|| "no baseline date".to_string()), theme::SILVER, pace, false);
        // each figure is a way in: a click narrows to it, or opens where it is read
        let on_figure: [(Action, bool, &str); 5] = [
            (Action::Pick(Pick::State(4)), app.filter.states[4], "Rows the hunt marked significant: a high-level rule fired, or the statistical test passed its bar. Click: show only these. Click again to remove this filter."),
            (Action::Pick(Pick::State(3)), app.filter.states[3], "Rows the hunt marked candidate: flagged, but below the bar for significant. Click: show only these. Click again to remove this filter."),
            (Action::Show(View::Timeline), false, "Rows shown with the current filters, and how many of them the hunt found habitual. Click: open these rows in the Timeline."),
            (Action::Show(View::Explorer), false, "Hosts in the rows shown, and how many of them have a flagged row. Click: open the Explorer, the hosts as a map."),
            (Action::OpenOptions, false, "Pieces of evidence in the case, and the baseline date: rows before it are the reference, rows after it are tested against it. Click: open the options of the case."),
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

        // the rows to read first: right under the figures, where they are seen without scrolling
        let r = Rect::from_min_size(pos2(area.left(), y), vec2(w, list_h));
        let inner = charts::card_tip(ui, r, "Read these first", "the highest scores of what was flagged · click to open the row", "The five flagged rows with the highest score among the rows shown. A click opens the row with all its fields.");
        if f.top.is_empty() {
            charts::empty(ui, inner, "nothing flagged in the rows shown");
        }
        for (i, &row) in f.top.iter().take(5).enumerate() {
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
            let command = printable(start_of(&r.cols[col::COMMAND], CELL_MOST));
            clipped(ui, Rect::from_min_max(pos2(x, line.top()), line.right_bottom() - vec2(8.0, 0.0)), pos2(x, mid_y), Align2::LEFT_CENTER, &command, theme::mono(11.5), tint(theme::TEXT, appear));
            let clicked = resp.clicked();
            resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(format!("Score {} · {} · {}. Click: open this row.\n\n{}\n\n{}", r.score, r.cols[col::HOST], r.technique, command, r.cols[col::WHY]));
            if clicked {
                actions.push(Action::Select(Some(row)));
            }
        }
        y += list_h + gap;

        // rows over time
        let r = Rect::from_min_size(pos2(area.left(), y), vec2(w, time_h));
        let note = if f.histogram.undated > 0 { format!("{} with no date {} not drawn · click a bar or drag to keep a span", plural(f.histogram.undated as u64, "row"), if f.histogram.undated == 1 { "is" } else { "are" }) } else { "click a bar or drag to keep a span".to_string() };
        let inner = charts::card_tip(ui, r, "Persistence over time", &note, "Rows per span of time, stacked by what the hunt says of them. Click a bar, or drag over several, to keep only that span.");
        let kept = app.filter.from.zip(app.filter.to);
        if let Some(pick) = charts::over_time(ui, inner, &f.histogram, app.baseline_instant(), kept, pace) {
            actions.push(Action::Pick(pick));
        }
        y += time_h + gap;

        let mid = split(y, mid_h, &[0.9, 1.15, 1.0]);
        let inner = charts::card_tip(ui, mid[0], "What the hunt says", "", "The rows shown, split by the result of the hunt. Click a piece or a name to keep only that result.");
        if let Some(pick) = charts::states(ui, inner, f.states, app.filter.states, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card_tip(ui, mid[1], "Techniques", &format!("{} in the rows shown", f.techniques.len()), "The persistence techniques in the rows shown, those with flagged rows first. Click one to keep only its rows.");
        if let Some(pick) = charts::named_bars(ui, inner, &f.techniques, app.filter.technique.as_deref(), false, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card_tip(ui, mid[2], "Hosts", &format!("{}", f.hosts.len()), "The hosts in the rows shown, those with flagged rows first. Click one to keep only its rows.");
        if let Some(pick) = charts::named_bars(ui, inner, &f.hosts, app.filter.host.as_deref(), true, pace) {
            actions.push(Action::Pick(pick));
        }
        y += mid_h + gap;

        let low = split(y, low_h, &[1.25, 1.0, 0.8]);
        let inner = charts::card_tip(ui, low[0], "Where it was flagged", "host by technique · the colour is the highest score", "Flagged rows by host (lines) and technique (columns). The number counts flagged rows; a redder cell has a higher top score. Click a cell to open its rows in the Timeline.");
        if let Some(pick) = charts::heatmap(ui, inner, &f.matrix, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card_tip(ui, low[1], "When it is written", "UTC · amber: nights and weekends", "Rows by day of the week and hour of their date, in UTC, not the host's local time. A bigger dot is more rows; amber is a weekend, or before 07:00 or from 20:00.");
        if let Some(pick) = charts::week(ui, inner, &f.week, app.filter.hour, pace) {
            actions.push(Action::Pick(pick));
        }
        let inner = charts::card_tip(ui, low[2], "Scores", "of what was flagged", "Flagged rows by score, ten points a bar. A higher score is rarer among normal rows: 30 is one row in 1,000. Click a bar to keep only those scores.");
        if let Some(pick) = charts::score_bars(ui, inner, f.scores, app.filter.score, pace) {
            actions.push(Action::Pick(pick));
        }
        let _ = y;
    });
}

// ───────────────────────────── the timeline ─────────────────────────────

const ROW_H: f32 = 27.0;
/// The detail of a row: how tall it opens, the least it can be made, and what
/// it always leaves for the table over it.
const DETAIL_HEIGHT: f32 = 252.0;
const DETAIL_LEAST: f32 = 190.0;
const DETAIL_LEAVES: f32 = 150.0;
/// The room under the box of notes: its margin, and the row of Save notes and Clear mark.
const NOTES_BUTTONS: f32 = 50.0;

pub(super) fn timeline(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    filter_bar(app, ui, actions);
    app.notes_box = None;
    if let Some(row) = app.selected {
        detail(app, ui, row, actions);
    }
    let pace = pace(app);
    let w = ui.available_width();
    // the columns: as wide as the table lets them be, and the command line takes the rest
    let widths = column_widths(w);
    let fixed = [("TIME (UTC)", widths[0]), ("HOST", widths[1]), ("HUNT", widths[2]), ("SCORE", widths[3]), ("TECHNIQUE", widths[4]), ("STATE", widths[5]), ("USER", widths[6])];
    let fixed_w: f32 = fixed.iter().map(|c| c.1).sum();
    let (head, _) = ui.allocate_exact_size(vec2(w, 26.0), Sense::hover());
    ui.painter().rect_filled(head, 7, theme::CARD);
    let mut x = head.left() + 14.0;
    let mut typed = std::mem::take(&mut app.hold_text);
    for (name, cw) in fixed {
        // (a column the table has no room for is not drawn: the command line comes first)
        if cw < 1.0 {
            continue;
        }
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
            r.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(match name {
                "HOST" => "The machine the entry was found on. Click: show only one host, or the rows whose host contains (or does not contain) a text.",
                "HUNT" => "What the hunt says of the row: significant, candidate, habitual, baseline or not evaluated. Click: show only the rows of one state.",
                "TECHNIQUE" => "The persistence mechanism of the entry. Click: show only one technique, or filter by a text in it.",
                "STATE" => "How the entry was found: live, deleted, carved. Click: show only one state, or filter by a text in it.",
                _ => "The account the entry runs as or belongs to. Click: show only one user, or filter by a text in it.",
            });
        }
        let sorted = on;
        let on = on || narrowed;
        if let Some(by_score) = sorts {
            let r = ui.interact(Rect::from_min_size(pos2(x - 6.0, head.top()), vec2(cw - 4.0, head.height())), ui.scope_id().with(("head", name)), Sense::click());
            if r.hovered() {
                ui.painter().rect_filled(r.rect, 6, tint(theme::ACCENT, 0.10));
            }
            if r.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(if by_score { "The score the hunt gave the row: higher is rarer. Click: put the highest scores first." } else { "Time of the entry, in UTC. Click: sort the rows by time." }).clicked() && app.by_score != by_score {
                actions.push(Action::ToggleOrder);
            }
        }
        let drawn = label(ui, pos2(x, head.center().y), Align2::LEFT_CENTER, name, 10.5, if on { theme::ACCENT } else { theme::DIM });
        // two marks, two meanings. A triangle is the order: filled on the column the
        // rows are sorted by, faint on the other one that can sort them. A diamond is
        // a filter: lit on a column the rows are narrowed by, faint on one that can.
        let c = pos2(drawn.right() + 9.0, head.center().y + 0.5);
        if sorts.is_some() {
            if sorted {
                ui.painter().add(egui::Shape::convex_polygon(vec![c + vec2(-4.0, -2.5), c + vec2(4.0, -2.5), c + vec2(0.0, 3.0)], theme::ACCENT, Stroke::NONE));
            } else {
                ui.painter().add(egui::Shape::convex_polygon(vec![c + vec2(-3.0, -1.5), c + vec2(3.0, -1.5), c + vec2(0.0, 2.5)], theme::FAINT, Stroke::NONE));
            }
        } else if narrows {
            fx::diamond(ui.painter(), c, if narrowed { 3.6 } else { 2.6 }, if narrowed { theme::ACCENT } else { theme::FAINT });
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
    r.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("The command line the entry runs. Click: show only the rows whose command contains a text, or does not contain it.");
    let drawn = label(ui, pos2(x, head.center().y), Align2::LEFT_CENTER, "COMMAND", 10.5, if asked { theme::ACCENT } else { theme::DIM });
    let c = pos2(drawn.right() + 9.0, head.center().y + 0.5);
    fx::diamond(ui.painter(), c, if asked { 3.6 } else { 2.6 }, if asked { theme::ACCENT } else { theme::FAINT });
    app.hold_text = typed;

    let mut area = egui::ScrollArea::vertical().id_salt("timeline_rows").auto_shrink([false, false]);
    if let Some(n) = app.scroll_to.take() {
        // (the table moves only as far as it takes to have the row in sight)
        if let Some(to) = offset_to_see(n, ROW_H + 2.0, app.table.offset, ui.available_height()) {
            area = area.vertical_scroll_offset(to);
        }
    }
    if app.shown.is_empty() {
        let area = ui.available_rect_before_wrap();
        label(ui, area.center() - vec2(0.0, 14.0), Align2::CENTER_CENTER, "No row passes the current filters", 18.0, theme::TEXT);
        label(ui, area.center() + vec2(0.0, 12.0), Align2::CENTER_CENTER, "Esc, or Clear at the top right, shows every row again.", 12.5, theme::DIM);
        return;
    }
    let shown = &app.shown;
    let timeline = &app.timeline;
    let selected = app.selected;
    ui.spacing_mut().item_spacing.y = 2.0;
    let pitch = ROW_H + ui.spacing().item_spacing.y;
    let out = area.show_rows(ui, ROW_H, shown.len(), |ui, range| {
        for n in range {
            let index = shown[n];
            let r = &timeline.rows[index as usize];
            let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width() - 4.0, ROW_H), Sense::click());
            let p = ui.painter();
            let c = theme::state_color(r.hunt);
            let is_selected = selected == Some(index);
            let flagged = r.hunt.is_flagged();
            // a ground of its own under every row: the backdrop never shows through the text
            p.rect_filled(rect, 7, tint(theme::BG_DEEP, 0.62));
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
            // (the row that is open is read in full ink, whatever the hunt said of it)
            let quiet = !flagged && !is_selected && r.hunt != Hunt::None && r.hunt != Hunt::NotEvaluated;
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
            if fixed[5].1 >= 1.0 {
                clipped(ui, cell(x, fixed[5].1), pos2(x, y), Align2::LEFT_CENTER, state, theme::font(11.5), theme::recovered_color(state).unwrap_or(if is_selected { theme::SILVER } else { theme::FAINT }));
            } else if let Some(ink) = theme::recovered_color(state) {
                // (no room for the column: an entry that is not live any more keeps a mark of its colour before the technique)
                p.circle_filled(pos2(x - fixed[4].1 - 7.0, y), 2.5, ink);
            }
            if theme::is_carved(state) {
                // what was carved is known at once: a line of frost down its right edge
                p.rect_filled(Rect::from_min_max(rect.right_top() + vec2(-3.0, 4.0), rect.right_bottom() + vec2(0.0, -4.0)), 2, theme::FROST);
                fx::diamond(p, pos2(x - 12.0, y), 3.0, theme::FROST);
            }
            x += fixed[5].1;
            if fixed[6].1 >= 1.0 {
                clipped(ui, cell(x, fixed[6].1), pos2(x, y), Align2::LEFT_CENTER, r.user(), theme::font(12.0), if is_selected { theme::SILVER } else { theme::DIM });
            }
            x += fixed[6].1;
            let mut right = rect.right() - 8.0;
            if r.is_marked() {
                let v = r.cols[col::VERDICT].as_str();
                let mark = Rect::from_min_max(pos2(right - 84.0, y - 9.0), pos2(right, y + 9.0));
                p.rect_filled(mark, 9, tint(theme::verdict_color(v), 0.22));
                clipped(ui, mark, mark.center(), Align2::CENTER_CENTER, if v.is_empty() { "note" } else { v }, theme::font(11.0), theme::verdict_color(v));
                right -= 92.0;
            }
            clipped(ui, Rect::from_min_max(pos2(x, rect.top()), pos2(right, rect.bottom())), pos2(x, y), Align2::LEFT_CENTER, &printable(start_of(&r.cols[col::COMMAND], CELL_MOST)), theme::mono(11.5), ink);
            let _ = fixed_w;
            // what the cell under the pointer is, said on hover: one text a row, by where the pointer is
            let resp = match resp.hover_pos() {
                Some(at) if resp.hovered() => {
                    let tip = row_tip(at.x - (rect.left() + 14.0), at.x > right && r.is_marked(), &fixed.map(|c| c.1), r);
                    resp.on_hover_text(tip)
                }
                _ => resp,
            };
            // (a click on the row that is open leaves it open: the second click of a double
            // click, or a click to come back to it, does not close what is being read)
            if resp.clicked() {
                actions.push(Action::Select(Some(index)));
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
                ui.label(RichText::new(format!("{} · {}", r.cols[col::HOST], r.technique)).font(theme::font(11.5)).color(theme::DIM)).on_hover_text("The row this menu acts on.");
                ui.separator();
                if r.hunt != Hunt::None && ui.button(RichText::new(format!("Why this score: {}…", r.score)).color(theme::GOLD)).on_hover_text("Each rule that fired with the points it added, what the statistical test gave, and how the score comes out of the two.").clicked() {
                    actions.push(Action::Score(index));
                    ui.close();
                }
                // a text in the column that was clicked: the rows that hold it, or that do not
                let (column, mut typed): (String, String) = ui.data(|d| d.get_temp(asked_id)).unwrap_or_else(|| ("command".to_string(), r.cols[col::COMMAND].clone()));
                ui.label(RichText::new(format!("Rows whose {column}:")).font(theme::font(11.5)).color(theme::DIM)).on_hover_text("Filter by a text in the column you right-clicked. The box starts with the value of this row.");
                text_in_column(ui, &column, &mut typed, actions);
                ui.data_mut(|d| d.insert_temp(asked_id, (column, typed)));
                ui.separator();
                if ui.button("Copy the command").on_hover_text("Copy the command line of this row to the clipboard.").clicked() {
                    actions.push(Action::Copy(r.cols[col::COMMAND].clone(), "command"));
                    ui.close();
                }
                if ui.button("Copy the row (as in the CSV)").on_hover_text("Copy the whole row to the clipboard, as the line the timeline file has for it.").clicked() {
                    actions.push(Action::Copy(timeline.line(index as usize), "row"));
                    ui.close();
                }
                if !r.cols[col::SOURCE].is_empty() && ui.button("Copy where it was read from").on_hover_text("Copy the source of this row to the clipboard: the file, key or record the entry was read from.").clicked() {
                    actions.push(Action::Copy(r.cols[col::SOURCE].clone(), "source"));
                    ui.close();
                }
                ui.separator();
                if ui.button(format!("Only this host: {}", r.cols[col::HOST])).on_hover_text("Show only the rows of this host. Click again to undo.").clicked() {
                    actions.push(Action::Pick(Pick::Host(r.cols[col::HOST].clone())));
                    ui.close();
                }
                if ui.button(format!("Only this technique: {}", r.technique)).on_hover_text("Show only the rows of this technique. Click again to undo.").clicked() {
                    actions.push(Action::Pick(Pick::Technique(r.technique.clone())));
                    ui.close();
                }
                if let Some(t) = r.time {
                    if ui.button("An hour around this moment").on_hover_text("Show only the rows dated from 30 minutes before to 30 minutes after this row.").clicked() {
                        actions.push(Action::Pick(Pick::Span(t - 1800, t + 1800)));
                        ui.close();
                    }
                }
                if !r.user().is_empty() && ui.button(format!("Only this user: {}", r.user())).on_hover_text("Show only the rows of this account. Click again to undo.").clicked() {
                    actions.push(Action::Pick(Pick::User(r.user().to_string())));
                    ui.close();
                }
                if !r.cols[col::STATE].is_empty() && ui.button(format!("Only what was found {}", r.cols[col::STATE])).on_hover_text("Show only the rows with this value in the state column. Click again to undo.").clicked() {
                    actions.push(Action::Pick(Pick::Found(r.cols[col::STATE].clone())));
                    ui.close();
                }
                if r.score > 0 && ui.button(format!("Only a score of {} or more", r.score)).on_hover_text("Show only the rows whose score is at least the score of this row.").clicked() {
                    actions.push(Action::Pick(Pick::Score(r.score, 100)));
                    ui.close();
                }
                ui.separator();
                if ui.button(format!("Leave this host out: {}", r.cols[col::HOST])).on_hover_text("Hide every row of this host. The filter shows as a chip under the bar; click the chip to remove it.").clicked() {
                    actions.push(Action::Pick(Pick::WithoutHost(r.cols[col::HOST].clone())));
                    ui.close();
                }
                if ui.button(format!("Leave this technique out: {}", r.technique)).on_hover_text("Hide every row of this technique. The filter shows as a chip under the bar; click the chip to remove it.").clicked() {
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
                    if ui.selectable_label(on, format!("Mark {v}")).on_hover_text(format!("Set your verdict on this row to \"{v}\". It is saved in the timeline. Click the one already set to remove it.")).clicked() {
                        actions.push(Action::Mark(index, if on { String::new() } else { v.to_string() }, r.cols[col::NOTES].clone()));
                        ui.close();
                    }
                }
            });
        }
    });
    app.table = super::TableSeen { left: out.inner_rect.left(), top: out.inner_rect.top(), height: out.inner_rect.height(), pitch, offset: out.state.clamped_offset().y };
}

/// How far the table must be scrolled for the row at place `n` to be in sight,
/// when it is not: `pitch` is from the top of a row to the top of the next,
/// `offset` how far the table is scrolled now and `height` what is seen of it.
/// None when the row is already whole in sight: the table does not move under
/// the pointer. A row above comes to the second line, a row below to the line
/// before the last, so the row next to it is seen too.
pub(super) fn offset_to_see(n: usize, pitch: f32, offset: f32, height: f32) -> Option<f32> {
    let top = n as f32 * pitch;
    if height < pitch * 3.0 {
        // (a table not drawn yet, or too low to say: the row near its top)
        return Some((top - pitch).max(0.0));
    }
    if top < offset {
        Some((top - pitch).max(0.0))
    } else if top + pitch > offset + height {
        Some(top + pitch * 2.0 - height)
    } else {
        None
    }
}

/// The row selected: everything it has, why it was flagged, and the analyst's mark.
fn detail(app: &mut App, ui: &mut Ui, row: u32, actions: &mut Vec<Action>) {
    let Some(r) = app.timeline.rows.get(row as usize).cloned() else { return };
    let c = theme::state_color(r.hunt);
    // as tall as it was left: its top edge is dragged, and the table keeps at least a few rows
    let most = (ui.available_height() - DETAIL_LEAVES).max(DETAIL_LEAST);
    egui::Panel::bottom("detail").default_size(DETAIL_HEIGHT.min(most)).size_range(DETAIL_LEAST..=most).resizable(true).show_separator_line(false).frame(egui::Frame::new().fill(Color32::TRANSPARENT).inner_margin(egui::Margin { left: 0, right: 4, top: 10, bottom: 0 })).show(ui, |ui| {
        // (the panel is as tall as it was set, not as its fields happen to be: a panel shrinks to what is in it)
        ui.set_min_height(ui.available_height());
        let rect = ui.max_rect();
        app.detail_box = Some(rect);
        fx::halo(ui.painter(), rect, 12, c, if r.hunt.is_flagged() { 0.4 } else { 0.0 });
        fx::card(ui.painter(), rect, tint(theme::CARD, 0.96), tint(c, 0.55));
        // the grip: the panel is made taller or lower by its top edge
        let grip = Rect::from_center_size(pos2(rect.center().x, rect.top() + 4.0), vec2(44.0, 3.0));
        ui.painter().rect_filled(grip, 2, tint(theme::SILVER, 0.28));
        let inner = rect.shrink2(vec2(16.0, 12.0));
        let right_w = 330.0f32;
        let left = Rect::from_min_max(inner.min, pos2(inner.right() - right_w - 18.0, inner.max.y));
        let right = Rect::from_min_max(pos2(inner.right() - right_w, inner.top()), inner.max);

        ui.scope_builder(egui::UiBuilder::new().max_rect(left), |ui| {
            // what the row is first, then what can be done with it; on a narrow window the line wraps
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&r.technique).font(theme::font(16.0)).color(theme::TEXT).strong()).on_hover_text("The persistence technique of this row. \"explain\" says what it is and how it runs.");
                ui.label(RichText::new(format!("· {} · {}", r.cols[col::HOST], r.cols[col::STATE])).color(theme::DIM)).on_hover_text("The host the entry was found on, and its state: how it was found (live, deleted, carved).");
                // where the row is among the rows shown, or that a filter hides it now
                match app.selected_at {
                    Some(at) => ui.label(RichText::new(format!("row {} of {}", thousands(at as u64 + 1), thousands(app.shown.len() as u64))).font(theme::font(11.0)).color(theme::FAINT)).on_hover_text("The place of this row among the rows shown. The arrows, or J and K, go to the row after and before; N and Shift+N to the next and the previous row the hunt flagged."),
                    None => ui.label(RichText::new("hidden by the filters").font(theme::font(11.0)).color(theme::AMBER)).on_hover_text("The filters set now leave this row out of the table. Its details stay open until you close them (Esc) or open another row; the arrows go on from where it would be."),
                };
                if r.hunt != Hunt::None {
                    ui.label(RichText::new(format!("{}  {}", theme::state_label(data::state_slot(r.hunt)), r.score)).color(c).strong()).on_hover_text(format!("{}\n\nThe number is the score: how rare the entry is on clean machines. Every 10 points is ten times rarer.", state_tip(theme::state_label(data::state_slot(r.hunt)))));
                    if ui.add(egui::Button::new(RichText::new("Why this score?").font(theme::font(12.0)).color(theme::BG_DEEP).strong()).fill(theme::GOLD).corner_radius(8).small()).on_hover_text("Each rule that fired with the points it added, what the statistical test gave, and how the score comes out of the two.").on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                        actions.push(Action::Score(row));
                    }
                }
                if ui.add(egui::Label::new(RichText::new("explain").font(theme::font(11.0)).color(theme::GOLD)).sense(Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("What this technique is, where it is set, how and when it runs, and what this row has: the row as a slide. Esc comes back.").clicked() {
                    actions.push(Action::Explain(row));
                }
                if ui.add(egui::Label::new(RichText::new("copy command").font(theme::font(11.0)).color(theme::ACCENT)).sense(Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Copy the command line of this row to the clipboard.").clicked() {
                    actions.push(Action::Copy(r.cols[col::COMMAND].clone(), "command"));
                }
                if ui.add(egui::Label::new(RichText::new("in agentc00pr").font(theme::font(11.0)).color(theme::ACCENT)).sense(Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("This row in agentc00pr's window: the case this timeline is in, on this row alone, next to what the other tools say of the host. A timeline that is in no case yet is taken to one first.").clicked() {
                    actions.push(Action::ToAgent(vec![row]));
                }
            });
            egui::ScrollArea::vertical().id_salt("detail_fields").auto_shrink([false, false]).show(ui, |ui| {
                ui.style_mut().interaction.selectable_labels = true;
                ui.spacing_mut().item_spacing.y = 5.0;
                let on_hosts = if app.timeline.hosts.len() > 1 { format!("this entry is on {} of the {} hosts of the case", r.on_hosts, app.timeline.hosts.len()) } else { String::new() };
                // (the script the command carries encoded, read out of it: one row a frame, and a command line is short)
                if !app.decoded_of.as_ref().is_some_and(|(of, read, _)| (*of, *read) == (row, app.reloads)) {
                    app.decoded_of = Some((row, app.reloads, data::decoded(&r.cols[col::COMMAND]).unwrap_or_default()));
                }
                let decoded = app.decoded_of.as_ref().map(|d| d.2.clone()).unwrap_or_default();
                for (name, value, mono) in [
                    ("command", r.cols[col::COMMAND].as_str(), true),
                    ("decoded", decoded.as_str(), true),
                    ("why", r.cols[col::WHY].as_str(), false),
                    ("hosts", on_hosts.as_str(), false),
                    ("source", r.cols[col::SOURCE].as_str(), true),
                    ("process", r.cols[col::PROCESS].as_str(), true),
                    ("time", r.when(usize::MAX), true),
                    ("user", r.user(), false),
                    ("artifact", r.cols[col::ARTIFACT].as_str(), true),
                ] {
                    if value.is_empty() {
                        continue;
                    }
                    let hint = match name {
                        "command" => "The command line this entry runs.",
                        "decoded" => "What the command carries encoded, decoded here: the script of PowerShell's -EncodedCommand, the text given to FromBase64String, or what a shell pipes into base64 -d. Worked out when the row is shown; the timeline keeps the command as the evidence has it. From the command line: --why ROW.",
                        "why" => "What the hunt said of this row: each rule that fired and what the statistical test gave. A rule that fired is in amber. \"Why this score?\" shows the points of each.",
                        "source" => "Where the entry was read from: the file, registry key or record that holds it.",
                        "process" => "What the timeline has in its process column for this entry.",
                        "hosts" => "On how many hosts of the case the same entry is: the same technique running the same thing. Counted over the rows of the case as they are now; Filter, On how many hosts, narrows by it.",
                        "time" => "The time the evidence gives for this entry, in UTC.",
                        "user" => "The account the entry runs as, or the account that owns it.",
                        _ => "The kind of entry as the timeline names it: system, category and technique.",
                    };
                    fact(ui, name, hint, 70.0, |ui| {
                        if name == "why" {
                            // each reason on its own line; a rule that fired is what to read first
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for clause in value.split("; ").filter(|c| !c.trim().is_empty()) {
                                let rule = clause.trim_start().starts_with("rule ");
                                ui.add(egui::Label::new(RichText::new(format!("•  {}", clause.trim())).font(theme::font(12.5)).color(if rule { theme::AMBER } else { theme::SILVER })).wrap());
                            }
                        } else {
                            // (a decoded script keeps its lines; nothing else of it that is not text is drawn)
                            let whole = value;
                            let value = start_of(whole, FIELD_MOST);
                            let shown = if name == "decoded" { std::borrow::Cow::Owned(value.chars().map(|c| if c.is_control() && c != '\n' { ' ' } else { c }).collect::<String>()) } else { printable(value) };
                            ui.add(egui::Label::new(RichText::new(shown).font(if mono { theme::mono(12.0) } else { theme::font(12.5) }).color(if name == "decoded" { theme::AMBER } else { theme::TEXT })).wrap());
                            if value.len() < whole.len() {
                                ui.label(RichText::new(format!("… the first {} characters of {}. \"copy command\" copies it whole, and so does --export from the command line.", thousands(FIELD_MOST as u64), thousands(whole.chars().count() as u64))).font(theme::font(11.5)).color(theme::AMBER)).on_hover_text("A field this long is not drawn whole: the window would crawl. The timeline has all of it.");
                            }
                        }
                    });
                }
            });
        });

        ui.scope_builder(egui::UiBuilder::new().max_rect(right), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("YOUR VERDICT").font(theme::font(10.5)).color(theme::DIM)).on_hover_text("What you decided about this row. It is saved in the timeline with your notes, and does not change what the hunt said.");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost(ui, "Close").on_hover_text("Close the details of this row (Esc).").clicked() {
                        actions.push(Action::Select(None));
                    }
                });
            });
            let current = r.cols[col::VERDICT].clone();
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for v in data::VERDICTS {
                    let tip = match v {
                        "suspicious" => "Suspicious: this entry needs more looking into. Click to set it; click again to remove it. Key: S.",
                        "confirmed" => "Confirmed: this entry is part of the intrusion. Click to set it; click again to remove it. Key: C.",
                        "benign" => "Benign: this entry is legitimate. Click to set it; click again to remove it. Key: B.",
                        _ => "Click to set this verdict; click again to remove it.",
                    };
                    if chip_r(ui, v, current == v, theme::verdict_color(v)).on_hover_text(tip).clicked() {
                        let next = if current == v { String::new() } else { v.to_string() };
                        actions.push(Action::Mark(row, next, app.notes.clone()));
                    }
                }
            });
            ui.add_space(2.0);
            ui.label(RichText::new("NOTES").font(theme::font(10.5)).color(theme::DIM)).on_hover_text("Your notes on this row. They are saved in the timeline when you press Save notes, or Ctrl+Enter while typing (Cmd+Enter on a Mac). Enter, with the row open, puts the caret here.");
            // the box of notes takes the height the panel has, and leaves room for the buttons under it
            let line = ui.text_style_height(&egui::TextStyle::Body).max(1.0);
            let note_rows = (((ui.available_height() - NOTES_BUTTONS) / line).floor() as usize).clamp(2, 14);
            let edit = ui.add(egui::TextEdit::multiline(&mut app.notes).desired_rows(note_rows).desired_width(f32::INFINITY).hint_text(RichText::new("What you found. Kept in the timeline, and carried onto the next one written.").color(theme::FAINT)));
            app.notes_box = Some(edit.rect);
            if std::mem::take(&mut app.focus_notes) {
                edit.request_focus();
            }
            // Ctrl+Enter (Cmd on a Mac) while typing: the notes are written, and the keys are the table's again
            let write_now = edit.has_focus() && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter));
            if write_now {
                edit.surrender_focus();
                actions.push(Action::Mark(row, current.clone(), app.notes.clone()));
            }
            ui.horizontal(|ui| {
                let changed = app.notes != r.cols[col::NOTES];
                if ui
                    .add_enabled(changed, egui::Button::new(RichText::new("Save notes").color(if changed { theme::BG_DEEP } else { theme::FAINT })).fill(if changed { theme::ACCENT } else { theme::CARD_HI }).corner_radius(8))
                    .on_hover_text("Write these notes to the timeline, with the verdict of the row. Ctrl+Enter while typing does the same (Cmd+Enter on a Mac).")
                    .on_disabled_hover_text("Nothing to save: the notes have not changed.")
                    .clicked()
                {
                    actions.push(Action::Mark(row, current.clone(), app.notes.clone()));
                }
                if r.is_marked() && ghost(ui, "Clear mark").on_hover_text("Remove the verdict and delete the notes of this row. It is not asked twice.").clicked() {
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
        // (in a window lower than the options are tall, they scroll between their title and their buttons, which stay in sight)
        let most = (ctx.content_rect().height() - 230.0).max(140.0);
        egui::ScrollArea::vertical().id_salt("case_options_scroll").max_height(most).auto_shrink([false, true]).show(ui, |ui| {
        // what is under the evidence given, said before the case is created
        if !app.queued.is_empty() {
            ui.add_space(8.0);
            found_waiting(app, ui);
        }

        option_title(
            ui,
            1,
            "The baseline date",
            "What was written before this date is what the machines looked like when they were trusted: it becomes the reference (baseline) and is not judged. What was written after it is tested against that reference. Without a date, entries are compared between hosts instead, and with one host only the rules and the stock lists apply.",
        );
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut app.opt_baseline).hint_text(RichText::new("2026-10-20  or  2026-10-20 14:30:00").color(theme::FAINT)).desired_width(260.0)).on_hover_text("The baseline date. Rows before it are the reference; rows after it are tested against it. A day, or a day and a time, in UTC.");
            ui.label(RichText::new("UTC · empty: no baseline").font(theme::font(11.5)).color(theme::FAINT)).on_hover_text("The date is read as UTC. Left empty, the case has no baseline date and the entries are compared between hosts.");
        });

        option_title(
            ui,
            2,
            "Carve registry hives out of the raw bytes",
            "Also scans every disk image, sector by sector, for registry hives no file points to any more: deleted, in unallocated space, in the pagefile. It finds persistence an attacker removed. The same pass reads the pieces of event logs that are in no log any more (a log that was cleared) and adds the services, tasks and WMI subscriptions they say were installed. The same pass puts back hives whose start is gone from the pieces left of them, reads the records of files that are in no folder any more, and looks in the free space for Linux units, crontabs and SSH keys that were deleted. It reads the whole image, so it takes as long as the image is big. Rows it finds have the state \"carved\".",
        );
        ui.checkbox(&mut app.opt.carve, "Carve hives from disk images").on_hover_text("On: every disk image is also scanned block by block for what no file holds any more. It finds deleted persistence and takes as long as the image is big. Off: only the files of the image are read.");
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
        ui.add(egui::TextEdit::multiline(&mut app.opt_known_good).desired_rows(2).desired_width(f32::INFINITY).hint_text(RichText::new("none: one path per line").color(theme::FAINT)).font(theme::mono(12.0))).on_hover_text("Paths of timelines faramir wrote of clean machines, one per line. What they have is treated as known good and is never flagged.");
        if ghost(ui, "Add a timeline…").on_hover_text("Choose the CSV timelines of clean machines with a file dialog. Their paths are added to the list.").clicked() {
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
            const ALPHA: &str = "Alpha: the share of significant rows you accept to be false alarms. 0.05 is one in twenty. A lower value lets fewer rows pass the bar.";
            ui.label(RichText::new("alpha").color(theme::DIM)).on_hover_text(ALPHA);
            ui.add(egui::TextEdit::singleline(&mut app.opt_alpha).desired_width(70.0)).on_hover_text(ALPHA);
            ui.add_space(18.0);
            let mut hunt = !app.opt.no_hunt;
            ui.checkbox(&mut hunt, "Hunt the timeline").on_hover_text("On: every row gets a hunt state, a score and the reasons for them. Off: the three hunt columns are left empty and the timeline only lists what persists.");
            app.opt.no_hunt = !hunt;
        });
        ui.horizontal(|ui| {
            let changed = app.opt.rules.len();
            let off = app.opt.rules.values().filter(|v| v.as_str() == "off").count();
            let said = match changed {
                0 => "rules: all as the catalogue has them".to_string(),
                _ => format!("rules: {off} off, {} at another level", changed - off),
            };
            ui.label(RichText::new(said).color(if changed == 0 { theme::DIM } else { theme::AMBER })).on_hover_text("How many rules of the hunt this case runs at another level than the catalogue gives them, and how many it has turned off.");
            if ghost(ui, "Edit the rules…").on_hover_text("Every rule of the hunt with what it is worth: turn one off, or give it another level.").clicked() {
                app.rules_open = true;
            }
        });

        });
        if !app.opt_error.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new(&app.opt_error).color(theme::EMBER));
        }
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            let (what, tip) = match (new_case, if app.queued.is_empty() { 0 } else { app.waiting() }) {
                (true, n) => (format!("Create the case and analyse {n} piece{}", ending(n as u64)), "Create the case with these options, read its evidence, hunt the rows and write the timeline."),
                (false, 0) => ("Save and hunt again".to_string(), "Save these options in the case and run the hunt again over the rows already read. No evidence is read again."),
                (false, n) => (format!("Save and analyse {n} new"), "Save these options, read the new pieces of evidence and hunt the rows of the whole case again."),
            };
            if primary_r(ui, &what, app.time, app.effects).on_hover_text(tip).clicked() {
                actions.push(Action::ApplyOptions);
            }
            if ghost(ui, "Cancel").on_hover_text("Close without saving (Esc).").clicked() {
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
    if close || app.esc {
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
            ui.add(egui::TextEdit::multiline(&mut app.case_notes_edit).desired_rows(16).desired_width(f32::INFINITY).hint_text(RichText::new("2026-10-26 10:43 UTC: first entries written on DC01 …").color(theme::FAINT)));
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if primary_r(ui, "Save notes", app.time, app.effects).on_hover_text("Write these notes to the case file and close this box.").clicked() {
                actions.push(Action::SaveNotes);
            }
            if ghost(ui, "Close").on_hover_text("Close without saving (Esc). What was typed is not thrown away: it is here again when Notes is opened, until it is saved, taken back to what is saved, or the window closes.").clicked() {
                close = true;
            }
            if app.case_notes_unsaved() {
                ui.label(RichText::new("not saved yet").font(theme::font(11.5)).color(theme::AMBER)).on_hover_text("The text in the box is not the one in the case file. Save notes writes it.");
                if ghost(ui, "Back to what is saved").on_hover_text("Throw away what was typed and show the notes as the case file has them.").clicked() {
                    app.case_notes_edit = app.case_notes.clone();
                }
            }
        });
    });
    if close || app.esc {
        app.notes_open = false;
        if app.case_notes_unsaved() {
            app.say("the notes typed are not saved: they are kept until the window closes. Notes opens them again", theme::AMBER);
        }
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
        let section = |ui: &mut Ui, t: &str, tip: &str| {
            ui.add_space(12.0);
            ui.label(RichText::new(t).font(theme::font(10.5)).color(theme::ACCENT)).on_hover_text(tip);
        };
        // the points on the left, in a column of their own, and what gave them beside
        let line = |ui: &mut Ui, points: &str, color: Color32, what: &str, ink: Color32| {
            ui.horizontal_top(|ui| {
                ui.add_sized([44.0, 18.0], egui::Label::new(RichText::new(points).font(theme::mono(13.5)).color(color).strong()));
                ui.add(egui::Label::new(RichText::new(what).font(theme::font(13.0)).color(ink)).wrap());
            });
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Why {} points", b.score)).font(theme::font(20.0)).color(theme::TEXT).strong()).on_hover_text("The score of this row, taken apart: what each rule added, what the statistical test gave, and how the two make the score.");
            if !b.state.is_empty() {
                ui.label(RichText::new(theme::state_label(data::state_slot(r.hunt))).font(theme::font(13.0)).color(c).strong()).on_hover_text(state_tip(theme::state_label(data::state_slot(r.hunt))));
            }
        });
        ui.add(egui::Label::new(RichText::new(format!("{} · {}", r.technique, printable(start_of(&r.cols[col::COMMAND], CELL_MOST)))).font(theme::mono(11.5)).color(theme::DIM)).truncate()).on_hover_text("The row this is about: its technique and its command line.");

        section(ui, "RULES THAT FIRED", "The rules of the hunt whose pattern this row matches. The points on the left are what each added to the score; +0 is a rule that fired and did not count.");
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

        section(ui, "STATISTICAL TEST", "The comparison of this row with the reference rows: how unusual it is among them, as points.");
        match &b.test {
            Some(t) => {
                line(ui, &format!("{}", t.points), theme::AMBER, &t.clause, theme::TEXT);
                text(ui, &format!("p = {}: the share of reference rows at least as unusual as this one.", t.p), 12.0, theme::DIM);
            }
            None => text(ui, "It did not judge this row. It needs something to compare with: a baseline date, or several hosts.", 13.0, theme::SILVER),
        }

        if !b.words.is_empty() {
            section(ui, "ALSO SAID", "What else the hunt wrote in the why column of this row, with no points of its own.");
            text(ui, &b.words.join("  ·  "), 13.0, theme::SILVER);
        }

        section(ui, "THE SCORE", "How the points of the rules and of the statistical test make the score of the row.");
        text(ui, &b.conclusion(), 13.5, theme::TEXT);
        if !b.adds_up {
            text(ui, "The parts do not add up to the score of the timeline: it was written by another version of faramir or with other settings. Hunt the case again to bring them together.", 12.5, theme::AMBER);
        }
        text(ui, "Ten points are ten times rarer: 10 is one clean row in ten, 20 one in a hundred, 30 one in a thousand. The number says how rare the entry is, not that it is malicious.", 12.0, theme::DIM);

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            if ghost(ui, "Close").on_hover_text("Close this box (Esc).").clicked() {
                close = true;
            }
            if app.case.is_some() && ghost(ui, "Edit the rules…").on_hover_text("Turn a rule off or give it another level, for this case.").clicked() {
                actions.push(Action::OpenRules);
            }
        });
    });
    if close || app.esc {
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
            ui.add(egui::TextEdit::singleline(&mut app.rules_find).hint_text(RichText::new("find: an id, a word of the title, changed").color(theme::FAINT)).desired_width(300.0)).on_hover_text("Shows only the rules whose id or title contains what is typed. \"changed\" lists the rules you changed; a level (off, low, medium, high) lists the rules you set to it.");
            let changed = app.opt.rules.len();
            ui.label(RichText::new(if changed == 0 { "none changed".to_string() } else { format!("{changed} changed") }).color(if changed == 0 { theme::FAINT } else { theme::AMBER })).on_hover_text("Rules of this case that are at another level than the catalogue gives them, or off.");
            if changed > 0 && ghost(ui, "All as the catalogue").on_hover_text("Put every rule back to the level the catalogue gives it. Your changes are dropped.").clicked() {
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
                let two_figures = worth.contains('/');
                ui.horizontal(|ui| {
                    ui.add_sized([46.0, 20.0], egui::Label::new(RichText::new(rule.id).font(theme::mono(12.0)).color(if set.is_some() { theme::AMBER } else { theme::SILVER }))).on_hover_text("The id of the rule, as the why column of a row and --rule name it. In amber: you changed its level.");
                    for choice in ["off", "low", "medium", "high"] {
                        let (color, tip) = match choice {
                            "off" => (theme::FAINT, "Off: the rule is not run."),
                            "low" => (theme::SILVER, "Low: the rule adds its points, and gives no state by itself."),
                            "medium" => (theme::AMBER, "Medium: a row the rule fires on is a candidate."),
                            _ => (theme::EMBER, "High: a row the rule fires on is significant."),
                        };
                        if chip_r(ui, choice, now == choice, color).on_hover_text(tip).clicked() && now != choice {
                            if choice == rule.level.label() {
                                app.opt.rules.remove(rule.id);
                            } else {
                                app.opt.rules.insert(rule.id.to_string(), choice.to_string());
                            }
                        }
                    }
                    ui.add_sized([64.0, 20.0], egui::Label::new(RichText::new(worth).font(theme::mono(11.5)).color(theme::DIM))).on_hover_text(if two_figures {
                        "What the rule adds to the score: the first figure on Windows, the second on Linux. 0: it fires on more than one clean row in ten there, and does not count."
                    } else {
                        "What the rule adds to the score. 0: it fires on more than one clean row in ten, and does not count."
                    });
                    let title = if set.is_some() { format!("{}  ({} by default)", rule.title, rule.level.label()) } else { rule.title.to_string() };
                    ui.add(egui::Label::new(RichText::new(title).font(theme::font(12.5)).color(if now == "off" { theme::FAINT } else { theme::TEXT })).truncate()).on_hover_text(format!("{} · ATT&CK {}", rule.title, rule.attack));
                });
            }
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if primary_r(ui, "Done", app.time, app.effects).on_hover_text("Close the rules (Esc). The changes are kept with the case when its options are saved.").clicked() {
                close = true;
            }
            ui.label(RichText::new("Kept with the case when its options are saved; the hunt then runs again over the rows already read.").font(theme::font(11.5)).color(theme::FAINT));
        });
    });
    if close || app.esc {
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
                if ghost(ui, "Close").on_hover_text("Close this box (Esc). Nothing was changed on this computer.").clicked() {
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
                        if ui.add(egui::Button::new(RichText::new("Remove").color(Color32::WHITE).strong()).fill(tint(theme::EMBER, 0.75)).corner_radius(8).min_size(vec2(96.0, 30.0))).on_hover_text("Save the backup first, then remove this entry from this computer. The commands are under \"Show commands\".").clicked() {
                            actions.push(Action::DoRemoval);
                        }
                        if ghost(ui, "Cancel").on_hover_text("Close without removing anything (Esc).").clicked() {
                            close = true;
                        }
                    } else {
                        if ghost(ui, "Close").on_hover_text("Close this box (Esc).").clicked() {
                            close = true;
                        }
                        if done && ghost(ui, "Open the backup folder").on_hover_text("Open the folder the backup of this entry was saved in.").clicked() {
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
    if close || app.esc {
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
                ui.hyperlink_to(RichText::new("github.com/jupyterj0nes/faramir").font(theme::font(12.0)).color(theme::ACCENT), "https://github.com/jupyterj0nes/faramir").on_hover_text("The project page: source code, documentation and releases. Opens in the browser.");
            });
        });
        ui.add_space(12.0);
        let line = |ui: &mut Ui, name: &str, value: String| {
            let hint = match name {
                "drawn by" => "The graphics backend that draws this window, and whether its motion is on.",
                "a frame" => "The time faramir takes to build one frame of this window.",
                "case" => "The file of the case that is open.",
                "timeline" => "The CSV file the rows of this window are read from.",
                "temporary files" => "The folder faramir writes its temporary files in while it reads evidence.",
                _ => "",
            };
            fact(ui, name, hint, 112.0, |ui| {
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
            line(ui, "", format!("{}, opened in {:.0} ms, filtered and charted in {:.1} ms", plural(app.timeline.rows.len() as u64, "row"), app.took_load_ms, app.took_filter_ms));
        }
        line(ui, "temporary files", crate::resources::temp_root().display().to_string());
        ui.add_space(12.0);
        ui.label(RichText::new("KEYS").font(theme::display(11.0)).color(theme::mix(theme::DIM, theme::GOLD, 0.6)));
        egui::Grid::new("about_keys").num_columns(4).spacing([14.0, 5.0]).show(ui, |ui| {
            let keys = [
                ("Ctrl+F", "search the text of the rows"),
                ("Ctrl+O", "open a case"),
                ("1  2  3  4", "overview · chronicle · explorer · timeline"),
                ("↑ ↓  or  K J", "the row before · after"),
                ("PgUp  PgDn", "a page of rows at a time"),
                ("Home  End", "the first row · the last"),
                ("N  ·  Shift+N", "the next · the previous flagged row"),
                ("S  C  B", "suspicious · confirmed · benign, on the open row"),
                ("Enter", "open the row, then write its notes"),
                ("Ctrl+Enter", "in the notes: save them"),
                ("Esc", "close the row, then clear the filter"),
                ("right click", "copy, filter or mark a row"),
                ("F5", "present the rows, one by one"),
                ("← →", "the host, or the slide, before · after"),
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
            if ghost(ui, "Close").on_hover_text("Close this box (Esc).").clicked() {
                close = true;
            }
            ui.label(RichText::new("Every button of this window is a faramir --case command line: faramir --help").font(theme::font(11.5)).color(theme::FAINT));
        });
    });
    let _ = actions;
    if close || app.esc {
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
    // (the picture covers the whole area, not a band at its bottom)
    let mut covers = false;
    let carving = app.stage.carving().to_vec();
    if app.stage.hunting || demo.as_deref() == Some("hunt") {
        let rows = if app.stage.hunting { app.stage.hunting_rows } else { app.timeline.rows.len() as u64 };
        p.rect_filled(area, 10, tint(theme::BG_DEEP, 0.88));
        covers = true;
        super::rites::hunting(&p, area.shrink(8.0), app.time, &format!("{} of the whole case, each weighed against the others", plural(rows, "row")), app.effects, 1.0);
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
            covers = true;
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
        let elapsed = app.time % (6.0 + 73.0 * 0.16 + 3.0);
        // (what a folder of a case may hold, to show the list of what was found)
        let pieces: Vec<(&'static str, String)> = [("disk image", "dc01.E01"), ("disk image", "ws02.vmdk"), ("disk image", "srv03.raw"), ("package", "triage-ws04.zip"), ("package", "triage-ws05.zip"), ("package", "web01-uac.tar.gz"), ("folder", "host7")]
            .iter()
            .map(|(k, n)| (*k, n.to_string()))
            .collect();
        let shown = super::reading::Shown { reading: &reading, names: "intake".to_string(), pieces: (0, 7), elapsed, waiting: None, found: Some(super::reading::Found { pieces: &pieces, left_out: 1, since: app.time - elapsed }) };
        p.rect_filled(area, 10, tint(theme::BG_DEEP, 0.92));
        covers = true;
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
            covers = true;
        }
        moving = true;
    }
    if covers {
        // what is drawn over the whole area hides the charts: a click on it must not
        // reach them (it would filter by something that cannot be seen). The bands at
        // the bottom do not come here: under them the case is still read and clicked.
        ui.interact(area, ui.scope_id().with("rites_cover"), Sense::click_and_drag());
    }
    if moving {
        if app.effects {
            ui.ctx().request_repaint();
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
        }
    }
}

/// How long a message stays at the bottom of the window: six seconds, and
/// longer for an error or a long text, which take longer to read.
pub(super) fn toast_seconds(text: &str, color: Color32) -> f32 {
    let reading = 6.0 + (text.chars().count() as f32 - 80.0).max(0.0) * 0.045;
    if color == theme::EMBER {
        reading.max(14.0).min(30.0)
    } else {
        reading.min(20.0)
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
        p.text(zone.center() + vec2(0.0, 26.0), Align2::CENTER_CENTER, if app.case_path.is_some() { format!("Add {hovering} piece{} of evidence to the case", ending(hovering as u64)) } else { format!("Start a case with {hovering} piece{} of evidence", ending(hovering as u64)) }, theme::font(26.0), theme::TEXT);
        p.text(zone.center() + vec2(0.0, 60.0), Align2::CENTER_CENTER, "only what is new is read; the hunt runs again over the whole case", theme::font(13.5), theme::DIM);
        ctx.request_repaint();
    }
    // what the window has just done, said for a few seconds
    if let Some((text, since, color)) = app.toast.clone() {
        let age = (app.time - since) as f32;
        // (an error is read, not glanced at: it has its code and what to do about it)
        let life = toast_seconds(&text, color);
        if age > life {
            app.toast = None;
        } else {
            let fade = (age / 0.25).min(1.0) * ((life - age) / 0.6).min(1.0);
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
    reading_said(app, ctx);
}

/// What is said of a reading as it goes: `41 %  ·  239 MB of 583 MB`.
pub(super) fn reading_line(done: u64, total: u64) -> String {
    let part = if total == 0 { 0.0 } else { (done as f64 / total as f64).clamp(0.0, 1.0) };
    // (the last block read, the rows are put together: not 100 % until they are there)
    format!("{:.0} %  ·  {} of {}", (part * 100.0).min(99.0), crate::resources::human(done.min(total)), crate::resources::human(total))
}

/// A large timeline is being read behind the window: which, how far, and a
/// button that stops it (Esc does the same). The window goes on drawing.
fn reading_said(app: &mut App, ctx: &egui::Context) {
    let Some(job) = &app.reading_job else { return };
    let (done, total) = (job.reading.done.load(std::sync::atomic::Ordering::Relaxed), job.reading.total.load(std::sync::atomic::Ordering::Relaxed));
    let name = match job.paths.as_slice() {
        [one] => one.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
        many => format!("{} timelines", many.len()),
    };
    let stopping = job.reading.cancel.load(std::sync::atomic::Ordering::Relaxed);
    let part = if total == 0 { 0.0 } else { (done as f32 / total as f32).clamp(0.0, 1.0) };
    let mut stop = false;
    egui::Area::new(egui::Id::unique("reading_timeline")).order(egui::Order::Foreground).anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0)).show(ctx, |ui| {
        egui::Frame::new().fill(theme::BG_DEEP).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.7))).corner_radius(12).inner_margin(egui::Margin::symmetric(22, 18)).show(ui, |ui| {
            ui.set_width(420.0);
            ui.label(egui::RichText::new("Reading the timeline").font(theme::font(16.0)).color(theme::TEXT));
            ui.add(egui::Label::new(egui::RichText::new(name).font(theme::font(12.5)).color(theme::DIM)).truncate());
            ui.add_space(10.0);
            let (bar, _) = ui.allocate_exact_size(vec2(ui.available_width(), 8.0), egui::Sense::hover());
            ui.painter().rect_filled(bar, 4, tint(theme::ACCENT, 0.16));
            ui.painter().rect_filled(Rect::from_min_size(bar.min, vec2(bar.width() * part, bar.height())), 4, theme::ACCENT);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(if stopping { "stopping…".to_string() } else { reading_line(done, total) }).font(theme::font(12.5)).color(theme::SILVER));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add_enabled(!stopping, egui::Button::new(egui::RichText::new("Stop").font(theme::font(12.5)))).on_hover_text("Stops the reading (Esc). Nothing of the timeline is opened; no file is changed").clicked() {
                        stop = true;
                    }
                });
            });
        });
    });
    if stop {
        app.stop_reading();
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
    fn the_command_line_keeps_its_room_and_the_other_columns_narrow_for_it() {
        let command = |table: f32| table - 22.0 - column_widths(table).iter().sum::<f32>();
        // a wide table: every column at its full width
        assert_eq!(column_widths(1600.0), [150.0, 118.0, 112.0, 64.0, 190.0, 96.0, 110.0]);
        assert!(command(1600.0) > 700.0);
        // the window 1500 wide (the table has 1160): the columns narrow a little, none is gone
        let w = column_widths(1160.0);
        assert!(w.iter().all(|c| *c >= 56.0), "{w:?}");
        assert!(command(1160.0) >= 0.36 * 1160.0 - 4.0, "{}", command(1160.0));
        // the window 1280 wide with the evidence open (the table has 940): the user goes, the
        // state stays, and the command line has 340 points where it had 70
        let w = column_widths(940.0);
        assert_eq!(w[6], 0.0, "{w:?}");
        assert!(w[5] >= 58.0 && w[0] >= 142.0 && w[4] >= 128.0, "{w:?}");
        assert!(command(940.0) >= 336.0, "{}", command(940.0));
        assert!(940.0 - 22.0 - [150.0f32, 118.0, 112.0, 64.0, 190.0, 96.0, 110.0].iter().sum::<f32>() < 80.0);
        // narrower still: the state goes too, and the time is never cut
        let w = column_widths(800.0);
        assert_eq!((w[5], w[6]), (0.0, 0.0));
        assert!(w[0] >= 142.0 && command(800.0) >= 250.0, "{w:?} {}", command(800.0));
        // the widths never grow as the table narrows, and never jump past their full width
        let mut before = column_widths(2000.0);
        for table in (300..2000).rev().step_by(7) {
            let now = column_widths(table as f32);
            assert!(now.iter().zip(&before).all(|(n, b)| n <= b), "at {table}: {now:?} after {before:?}");
            before = now;
        }
        // a column that is gone is no column to a click: the click is on the next one
        let r = data::Row::from_fields("2026-10-28 12:00:00.000", "WS01", "windows:persistence:registry_run_key", r"C:\Users\Public\a.exe /run", "significant", "33");
        let w = column_widths(940.0);
        let before_command: f32 = w.iter().sum();
        assert_eq!(cell_at(before_command - 1.0, &w, &r).0, "state");
        assert_eq!(cell_at(before_command + 1.0, &w, &r).0, "command");
    }

    #[test]
    fn what_does_not_fit_in_a_bar_is_counted_and_never_drawn_over_what_follows() {
        // all fit: all are drawn, and no room is kept for a count
        assert_eq!(chips_that_fit(&[100.0, 100.0, 100.0], 300.0, 40.0), 3);
        // not all: the ones that fit beside the count of the others
        assert_eq!(chips_that_fit(&[100.0, 100.0, 100.0], 299.0, 40.0), 2);
        assert_eq!(chips_that_fit(&[100.0, 100.0, 100.0], 239.0, 40.0), 1);
        assert_eq!(chips_that_fit(&[100.0, 100.0, 100.0], 100.0, 40.0), 0);
        // (the order is kept: a small one after a large one that does not fit is not drawn before it)
        assert_eq!(chips_that_fit(&[100.0, 300.0, 20.0], 200.0, 40.0), 1);
        // no room at all, or less: nothing, and nothing breaks
        assert_eq!(chips_that_fit(&[100.0], -50.0, 40.0), 0);
        assert_eq!(chips_that_fit(&[], 10.0, 40.0), 0);
    }

    #[test]
    fn the_count_of_rows_shown_is_never_written_over_the_chips() {
        // seven pixels a character
        let width_of = |text: &str| text.chars().count() as f32 * 7.0;
        assert_eq!(rows_shown(300, 6565, 400.0, width_of).as_deref(), Some("300 of 6,565 rows"));
        assert_eq!(rows_shown(300, 6565, 17.0 * 7.0, width_of).as_deref(), Some("300 of 6,565 rows"));
        assert_eq!(rows_shown(1, 1, 400.0, width_of).as_deref(), Some("1 of 1 row"));
        assert_eq!(rows_shown(300, 6565, 100.0, width_of).as_deref(), Some("300 / 6,565"));
        assert_eq!(rows_shown(300, 6565, 60.0, width_of), None);
        assert_eq!(rows_shown(300, 6565, -20.0, width_of), None, "the chips already take more than the bar");
    }

    #[test]
    fn the_name_of_the_view_is_cut_to_the_room_the_chips_leave() {
        let width_of = |text: &str| text.chars().count() as f32 * 7.0;
        let full = "View: What the hunt flagged";
        assert_eq!(view_title(full, 400.0, width_of), full);
        let cut = view_title(full, 18.0 * 7.0, width_of);
        assert!(cut.ends_with('…') && cut.starts_with("View: What") && cut.chars().count() <= 18, "{cut}");
        assert_eq!(view_title(full, 40.0, width_of), "Views");
        assert_eq!(view_title(full, -30.0, width_of), "Views", "the chips already take more than the bar");
    }
}
