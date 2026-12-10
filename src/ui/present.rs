//! The presentation: the rows of the case told one by one to somebody who
//! does not know what a Run key or a systemd unit is. Each row is a slide:
//! when the entry runs, where it is set and what it runs, drawn as three
//! steps; what the technique is and how it is configured ([`crate::teach`]);
//! and what this host has: why the hunt flagged it and the analyst's note.

use egui::{pos2, text::LayoutJob, vec2, Align2, Color32, Rect, RichText, Sense, Stroke, TextFormat, Ui};

use super::data::{self, col, Row, Timeline};
use super::theme::{self, tint};
use super::{fx, Action, App};
use crate::hunt::Hunt;
use crate::teach::{self, Lesson};

/// The most rows a presentation tells.
pub const MOST: usize = 200;

/// A presentation going on.
pub(crate) struct Present {
    /// The rows told, in their order.
    pub rows: Vec<u32>,
    /// The one on the screen.
    pub at: usize,
    /// When it came on: its parts appear one after the other from there.
    pub since: f64,
}

/// The rows a presentation tells: the rows shown when they were narrowed to
/// a number that can be told; otherwise what the hunt flagged among them,
/// the highest scores first; and the first rows shown when nothing was flagged.
pub fn rows_to_tell(t: &Timeline, shown: &[u32]) -> Vec<u32> {
    if shown.len() <= MOST && shown.len() < t.rows.len() {
        return shown.to_vec();
    }
    let flagged = data::top(t, shown, MOST);
    if !flagged.is_empty() {
        return flagged;
    }
    shown.iter().copied().take(MOST).collect()
}

impl App {
    /// The presentation starts: on `row` when one is given (put first when
    /// it is not among the rows told), else on the row selected, else on the first.
    pub(crate) fn present_start(&mut self, row: Option<u32>) {
        let mut rows = rows_to_tell(&self.timeline, &self.shown);
        let at = match row.or(self.selected).map(|r| (r, rows.iter().position(|x| *x == r))) {
            Some((_, Some(i))) => i,
            Some((r, None)) if row.is_some() && (r as usize) < self.timeline.rows.len() => {
                rows.insert(0, r);
                0
            }
            _ => 0,
        };
        if rows.is_empty() {
            self.say("no rows to present", theme::DIM);
            return;
        }
        self.present = Some(Present { rows, at, since: self.time });
    }

    /// The presentation goes `by` rows on, or back; `i32::MIN` and `i32::MAX` go to its ends.
    pub(crate) fn present_step(&mut self, by: i32) {
        let now = self.time;
        if let Some(p) = self.present.as_mut() {
            let last = p.rows.len().saturating_sub(1) as i64;
            let to = (p.at as i64 + by as i64).clamp(0, last) as usize;
            if to != p.at {
                p.at = to;
                p.since = now;
            }
        }
    }
}

/// The keys of the presentation.
pub(crate) fn keys(ctx: &egui::Context, actions: &mut Vec<Action>) {
    use egui::Key;
    ctx.input(|i| {
        if i.key_pressed(Key::ArrowRight) || i.key_pressed(Key::ArrowDown) || i.key_pressed(Key::Space) || i.key_pressed(Key::PageDown) || i.key_pressed(Key::Enter) {
            actions.push(Action::PresentStep(1));
        }
        if i.key_pressed(Key::ArrowLeft) || i.key_pressed(Key::ArrowUp) || i.key_pressed(Key::PageUp) || i.key_pressed(Key::Backspace) {
            actions.push(Action::PresentStep(-1));
        }
        if i.key_pressed(Key::Home) {
            actions.push(Action::PresentStep(i32::MIN));
        }
        if i.key_pressed(Key::End) {
            actions.push(Action::PresentStep(i32::MAX));
        }
        if i.key_pressed(Key::Escape) || i.key_pressed(Key::F5) {
            actions.push(Action::PresentLeave);
        }
    });
}

/// A text with its `code` set apart: what is between backticks is written
/// in the fixed-width face and in gold, the backticks themselves are not written.
fn rich(text: &str, size: f32, color: Color32) -> LayoutJob {
    let mut job = LayoutJob::default();
    for (i, part) in text.split('`').enumerate() {
        if part.is_empty() {
            continue;
        }
        let format = if i % 2 == 1 { TextFormat { font_id: theme::mono(size - 0.5), color: theme::mix(color, theme::GOLD, 0.75), ..Default::default() } } else { TextFormat { font_id: theme::font(size), color, ..Default::default() } };
        job.append(part, 0.0, format);
    }
    job
}

fn caption(ui: &mut Ui, text: &str, color: Color32) {
    ui.label(RichText::new(text).font(theme::font(11.5)).color(color));
}

fn said(ui: &mut Ui, text: &str, size: f32, color: Color32) {
    ui.add(egui::Label::new(rich(text, size, color)).wrap());
}

fn written(ui: &mut Ui, text: &str, size: f32, color: Color32) {
    ui.add(egui::Label::new(RichText::new(text).font(theme::mono(size)).color(color)).wrap());
}

/// A card with a caption and what `body` writes in it, at `opacity`.
fn card(ui: &mut Ui, rect: Rect, salt: &str, edge: Color32, opacity: f32, body: impl FnOnce(&mut Ui)) {
    if opacity <= 0.01 {
        return;
    }
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
        ui.set_opacity(opacity);
        fx::card(ui.painter(), rect, tint(theme::CARD, 0.96), tint(edge, 0.6));
        ui.scope_builder(egui::UiBuilder::new().max_rect(rect.shrink2(vec2(18.0, 14.0))), |ui| {
            egui::ScrollArea::vertical().id_salt(salt).auto_shrink([false, false]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                body(ui);
            });
        });
    });
}

/// What the sub-title of a slide says of its row: where, when, how it was found, as whom.
pub fn about_row(r: &Row) -> String {
    let mut parts = vec![r.cols[col::HOST].clone()];
    if r.time.is_some() {
        parts.push(format!("{} UTC", r.when(19)));
    }
    parts.push(format!("found {}", r.cols[col::STATE].replace('_', " ")));
    if !r.user().is_empty() {
        parts.push(format!("user {}", r.user()));
    }
    parts.join("   ·   ")
}

/// The slide of the row the presentation is at.
pub(crate) fn show(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    let Some(p) = app.present.as_ref() else { return };
    let (at, n, since) = (p.at, p.rows.len(), p.since);
    let Some(r) = p.rows.get(at).and_then(|&i| app.timeline.rows.get(i as usize)).cloned() else {
        actions.push(Action::PresentLeave);
        return;
    };
    let lesson: Lesson = teach::of(&r.cols[col::ARTIFACT]);
    let known = teach::find(&r.cols[col::ARTIFACT]).is_some();
    let t = if app.effects { (app.time - since) as f32 } else { 9.0 };
    let appear = |step: f32| fx::ease(((t - 0.22 * step) / 0.5).clamp(0.0, 1.0));
    let state = theme::state_color(r.hunt);
    let case = app.case_path.as_ref().and_then(|c| c.file_stem()).map(|s| s.to_string_lossy().to_string()).unwrap_or_default();

    egui::CentralPanel::default().frame(egui::Frame::new().fill(tint(theme::BG_DEEP, 0.5)).inner_margin(egui::Margin::symmetric(44, 24))).show(ui, |ui| {
        let area = ui.max_rect();
        let p = ui.painter().clone();
        let text = |pos: egui::Pos2, align: Align2, s: &str, font: egui::FontId, color: Color32| p.text(pos, align, s, font, color);

        // the top line: whose case, and where the telling is
        text(area.left_top(), Align2::LEFT_TOP, &format!("F A R A M I R   ·   {case}"), theme::display(13.0), tint(theme::GOLD, 0.9));
        text(area.right_top(), Align2::RIGHT_TOP, &format!("{} of {}", at + 1, n), theme::font(13.0), theme::DIM);

        // the technique, as a title
        let mut y = area.top() + 34.0;
        let title = text(pos2(area.left(), y), Align2::LEFT_TOP, lesson.title, theme::display(30.0), theme::MOON);
        let mut x = title.right() + 16.0;
        let mid = title.center().y + 2.0;
        let mut pill = |s: &str, color: Color32, filled: bool| {
            let galley = p.layout_no_wrap(s.to_string(), theme::font(12.0), if filled { theme::TEXT } else { color });
            let rect = Rect::from_min_size(pos2(x, mid - 12.0), vec2(galley.size().x + 22.0, 24.0));
            if rect.right() > area.right() {
                return;
            }
            p.rect_filled(rect, 12, tint(color, if filled { 0.26 } else { 0.10 }));
            p.rect_stroke(rect, 12, Stroke::new(1.0, tint(color, 0.8)), egui::StrokeKind::Inside);
            p.galley(pos2(rect.left() + 11.0, rect.center().y - galley.size().y / 2.0), galley, color);
            x = rect.right() + 8.0;
        };
        if !lesson.mitre.is_empty() {
            pill(&format!("ATT&CK {}", lesson.mitre), theme::GOLD, false);
        }
        if r.hunt != Hunt::None {
            pill(&if r.score > 0 { format!("{}  ·  score {}", theme::state_label(data::state_slot(r.hunt)), r.score) } else { theme::state_label(data::state_slot(r.hunt)).to_string() }, state, r.hunt.is_flagged());
        }
        if r.is_marked() && !r.cols[col::VERDICT].is_empty() {
            pill(&r.cols[col::VERDICT], theme::verdict_color(&r.cols[col::VERDICT]), true);
        }
        y = title.bottom() + 8.0;
        text(pos2(area.left(), y), Align2::LEFT_TOP, &about_row(&r), theme::font(14.0), theme::SILVER);
        y += 34.0;

        // the three steps: when it runs, where it is set, what it runs
        let gap = 46.0f32;
        let steps_h = (area.height() * 0.28).clamp(160.0, 260.0);
        let w = (area.width() - gap * 2.0) / 3.0;
        let step = |i: usize| Rect::from_min_size(pos2(area.left() + (w + gap) * i as f32, y), vec2(w, steps_h));
        card(ui, step(0), "when", theme::ACCENT, appear(0.0), |ui| {
            caption(ui, "1   WHEN IT RUNS", theme::ACCENT);
            said(ui, lesson.runs, 16.5, theme::TEXT);
        });
        card(ui, step(1), "where", theme::GOLD, appear(1.0), |ui| {
            caption(ui, "2   WHERE IT IS SET", theme::GOLD);
            if !r.cols[col::SOURCE].is_empty() {
                written(ui, &r.cols[col::SOURCE], 14.0, theme::TEXT);
                ui.add_space(2.0);
            }
            said(ui, lesson.place, 14.0, theme::SILVER);
        });
        card(ui, step(2), "what", state, appear(2.0), |ui| {
            caption(ui, "3   WHAT IT RUNS ON THIS HOST", if r.hunt.is_flagged() { state } else { theme::SILVER });
            written(ui, &r.cols[col::COMMAND], 15.0, theme::TEXT);
            if !r.cols[col::PROCESS].is_empty() && !r.cols[col::COMMAND].contains(r.cols[col::PROCESS].as_str()) {
                written(ui, &r.cols[col::PROCESS], 12.0, theme::DIM);
            }
        });
        for i in 0..2 {
            // an arrow from each step to the next, drawn as the next appears
            let a = appear(i as f32 + 0.6);
            if a > 0.01 {
                let from = pos2(step(i).right() + 8.0, step(i).center().y);
                let to = pos2(from.x + (gap - 16.0) * a, from.y);
                p.line_segment([from, to], Stroke::new(2.0, tint(theme::GOLD, 0.8 * a)));
                p.add(egui::Shape::convex_polygon(vec![to + vec2(0.0, -6.0), to + vec2(9.0, 0.0), to + vec2(0.0, 6.0)], tint(theme::GOLD, 0.9 * a), Stroke::NONE));
            }
        }
        y += steps_h + 18.0;

        // under them: the technique told, and what this host has
        let low = Rect::from_min_max(pos2(area.left(), y), pos2(area.right(), area.bottom() - 44.0));
        let split = low.left() + low.width() * 0.54;
        card(ui, Rect::from_min_max(low.min, pos2(split - 9.0, low.bottom())), "lesson", theme::BORDER, appear(3.0), |ui| {
            let (simple, example) = teach::plain(&lesson);
            caption(ui, "IN PLAIN WORDS", theme::ACCENT);
            said(ui, simple, 18.0, theme::TEXT);
            ui.add_space(6.0);
            caption(ui, "AN EXAMPLE", theme::GOLD);
            said(ui, example, 16.0, theme::TEXT);
            ui.add_space(6.0);
            caption(ui, "MORE PRECISELY", theme::DIM);
            said(ui, lesson.what, 14.5, theme::SILVER);
            said(ui, lesson.set, 14.5, theme::SILVER);
            if !known {
                ui.add_space(6.0);
                written(ui, &r.cols[col::ARTIFACT], 12.0, theme::FAINT);
            }
        });
        card(ui, Rect::from_min_max(pos2(split + 9.0, low.top()), low.max), "here", state, appear(4.0), |ui| {
            caption(ui, "ON THIS HOST", if r.hunt.is_flagged() { state } else { theme::DIM });
            let why: Vec<&str> = r.cols[col::WHY].split("; ").map(str::trim).filter(|c| !c.is_empty()).collect();
            for clause in &why {
                let rule = clause.starts_with("rule ");
                ui.add(egui::Label::new(RichText::new(format!("•  {clause}")).font(theme::font(15.5)).color(if rule { theme::AMBER } else { theme::TEXT })).wrap());
            }
            said(ui, teach::found(&r.cols[col::STATE]), 15.0, theme::recovered_color(&r.cols[col::STATE]).unwrap_or(theme::SILVER));
            if !r.cols[col::NOTES].is_empty() {
                ui.add_space(4.0);
                caption(ui, "THE ANALYST'S NOTE", theme::VIOLET);
                ui.add(egui::Label::new(RichText::new(&r.cols[col::NOTES]).font(theme::font(16.0)).color(theme::TEXT)).wrap());
            }
            ui.add_space(6.0);
            caption(ui, "WHAT TO LOOK AT", theme::DIM);
            said(ui, lesson.look, 15.5, theme::SILVER);
        });

        // the foot: where the telling is, and the way through it
        let foot = Rect::from_min_max(pos2(area.left(), area.bottom() - 30.0), area.max);
        let track = Rect::from_min_max(pos2(foot.left(), foot.center().y - 1.5), pos2(foot.right() - 330.0, foot.center().y + 1.5));
        p.rect_filled(track, 2, tint(theme::BORDER, 0.9));
        if n > 1 {
            let head = track.left() + track.width() * at as f32 / (n - 1) as f32;
            p.rect_filled(Rect::from_min_max(track.min, pos2(head, track.bottom())), 2, tint(theme::GOLD, 0.8));
            fx::diamond(&p, pos2(head, track.center().y), 5.0, theme::GOLD);
            // a click on the line goes there
            let resp = ui.interact(track.expand2(vec2(0.0, 10.0)), ui.scope_id().with("present_track"), Sense::click());
            if let (true, Some(at_x)) = (resp.clicked(), resp.interact_pointer_pos()) {
                let to = (((at_x.x - track.left()) / track.width()).clamp(0.0, 1.0) * (n - 1) as f32).round() as i64;
                actions.push(Action::PresentStep((to - at as i64) as i32));
            }
            resp.on_hover_cursor(egui::CursorIcon::PointingHand);
        }
        ui.scope_builder(egui::UiBuilder::new().max_rect(Rect::from_min_max(pos2(foot.right() - 316.0, foot.top()), foot.max)).layout(egui::Layout::right_to_left(egui::Align::Center)), |ui| {
            if super::views::ghost(ui, "Leave  Esc").clicked() {
                actions.push(Action::PresentLeave);
            }
            if ui.add_enabled(at + 1 < n, egui::Button::new(RichText::new("Next").color(theme::TEXT)).fill(tint(theme::ACCENT, 0.28)).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.7))).corner_radius(8)).clicked() {
                actions.push(Action::PresentStep(1));
            }
            if ui.add_enabled(at > 0, egui::Button::new(RichText::new("Back").color(theme::SILVER)).fill(tint(theme::CARD_HI, 0.85)).stroke(Stroke::new(1.0, theme::BORDER)).corner_radius(8)).clicked() {
                actions.push(Action::PresentStep(-1));
            }
        });
    });
    if t < 2.5 {
        ui.ctx().request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(time: &str, host: &str, artifact: &str, hunt: &str, score: &str) -> Row {
        Row::from_fields(time, host, artifact, "x.exe", hunt, score)
    }

    /// What is told: the rows shown when they are a choice that can be told,
    /// what the hunt flagged (highest score first) when they are the whole
    /// case or too many, and the first rows when nothing was flagged.
    #[test]
    fn a_presentation_tells_the_rows_chosen_or_what_was_flagged() {
        let t = Timeline::from_rows(vec![
            row("2026-10-01 08:00:00.000", "A", "windows:persistence:registry_run_key", "habitual", "0"),
            row("2026-10-02 08:00:00.000", "A", "windows:persistence:windows_service", "candidate", "27"),
            row("2026-10-03 08:00:00.000", "B", "linux:cron:user_spool", "significant", "60"),
            row("2026-10-04 08:00:00.000", "B", "linux:systemd:service", "significant", "41"),
        ]);
        // the whole case: what was flagged, the significant first, by score
        assert_eq!(rows_to_tell(&t, &[0, 1, 2, 3]), vec![2, 3, 1]);
        // a choice: as it is shown, the habitual row too
        assert_eq!(rows_to_tell(&t, &[3, 0]), vec![3, 0]);
        assert_eq!(rows_to_tell(&t, &[]), Vec::<u32>::new());
        // nothing flagged in the whole of a case: its rows all the same
        let quiet = Timeline::from_rows(vec![row("", "A", "linux:boot:rc_local", "habitual", "0"), row("", "A", "linux:at:job", "", "")]);
        assert_eq!(rows_to_tell(&quiet, &[0, 1]), vec![0, 1]);
        // more rows than can be told, none flagged: the first of them
        let many = Timeline::from_rows((0..MOST + 50).map(|_| row("", "A", "linux:at:job", "habitual", "0")).collect());
        let all: Vec<u32> = (0..(MOST + 50) as u32).collect();
        assert_eq!(rows_to_tell(&many, &all[..MOST + 10]).len(), MOST);
    }

    /// The line under the title, and the code of a text set apart.
    #[test]
    fn a_slide_says_where_and_when_and_sets_code_apart() {
        let mut r = row("2026-10-03 08:00:00.000", "DC01", "windows:persistence:deleted:windows_service", "significant", "60");
        r.cols[col::STATE] = "removed_since_vss".into();
        r.cols[col::USER] = "SYSTEM".into();
        assert_eq!(about_row(&r), "DC01   ·   2026-10-03 08:00:00 UTC   ·   found removed since vss   ·   user SYSTEM");
        let undated = row("", "web", "linux:cron:user_spool", "", "");
        assert_eq!(about_row(&undated), "web   ·   found live");
        let job = rich("the value `Debugger` under `HKLM`.", 14.0, Color32::WHITE);
        assert_eq!((job.text.as_str(), job.sections.len()), ("the value Debugger under HKLM.", 5), "the backticks are not written");
        assert_eq!(job.sections[1].format.font_id, theme::mono(13.5));
        assert_eq!(job.sections[0].format.font_id, theme::font(14.0));
    }
}
