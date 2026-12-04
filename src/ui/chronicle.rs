//! The chronicle: the rows of the case over time, one lane a host. What the
//! hunt let pass is a faint band whose height is how much there is; what it
//! flagged is a mark of its own, to be pointed at and opened.

use egui::{pos2, vec2, Align2, Rect, Sense, Stroke, Ui};

use super::charts::{self, Pick};
use super::data::{self, col, Timeline};
use super::theme::{self, tint};
use super::{fx, Action, App};
use crate::hunt::Hunt;

/// A row the hunt flagged, where it falls in its lane.
#[derive(Debug, Clone, PartialEq)]
pub struct Mark {
    /// 0 at the left of the span drawn, 1 at its right.
    pub at: f32,
    pub row: u32,
    pub hunt: Hunt,
    pub score: u8,
    /// The row was carved out of the raw bytes of a disk.
    pub carved: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Lane {
    pub host: String,
    /// Rows the hunt did not flag, by column of the lane.
    pub quiet: Vec<u32>,
    pub marks: Vec<Mark>,
    /// Rows of the host in the span, and those of them flagged.
    pub rows: u32,
    pub flagged: u32,
}

/// The lanes of the rows shown: the hosts with something flagged first, then
/// the busiest, `max_lanes` of them; `columns` columns between `from` and `to`.
/// The second number is the hosts left out.
pub fn lanes(t: &Timeline, shown: &[u32], from: i64, to: i64, columns: usize, max_lanes: usize) -> (Vec<Lane>, usize) {
    let hosts = data::by_host(t, shown);
    let left_out = hosts.len().saturating_sub(max_lanes);
    let mut lanes: Vec<Lane> = hosts.iter().take(max_lanes).map(|h| Lane { host: h.0.clone(), quiet: vec![0; columns.max(1)], marks: Vec::new(), rows: 0, flagged: 0 }).collect();
    let place: std::collections::HashMap<&str, usize> = lanes.iter().enumerate().map(|(i, l)| (l.host.as_str(), i)).collect();
    let place: Vec<Option<usize>> = t.hosts.iter().map(|h| place.get(h.0.as_str()).copied()).collect();
    let width = (to - from).max(1) as f64;
    for &i in shown {
        let r = &t.rows[i as usize];
        let (Some(time), Some(Some(lane))) = (r.time, place.get(r.host_id() as usize)) else { continue };
        if time < from || time > to {
            continue;
        }
        let at = ((time - from) as f64 / width) as f32;
        let lane = &mut lanes[*lane];
        lane.rows += 1;
        if r.hunt.is_flagged() {
            lane.flagged += 1;
            lane.marks.push(Mark { at, row: i, hunt: r.hunt, score: r.score, carved: theme::is_carved(&r.cols[col::STATE]) });
        } else {
            let n = lane.quiet.len();
            lane.quiet[((at * n as f32) as usize).min(n - 1)] += 1;
        }
    }
    for lane in lanes.iter_mut() {
        // the highest scores are drawn last, over the others
        lane.marks.sort_by_key(|m| (m.hunt == Hunt::Significant, m.score));
    }
    (lanes, left_out)
}

/// A step between the dates written under the lanes: at most `most` of them fit.
pub fn tick_step(span: i64, most: usize) -> i64 {
    const STEPS: [i64; 13] = [60, 600, 3600, 6 * 3600, 86_400, 2 * 86_400, 7 * 86_400, 14 * 86_400, 30 * 86_400, 91 * 86_400, 182 * 86_400, 365 * 86_400, 5 * 365 * 86_400];
    STEPS.into_iter().find(|s| span / s <= most.max(1) as i64).unwrap_or(10 * 365 * 86_400)
}

/// What the view remembers: the span it shows, and the lanes worked out for it.
#[derive(Debug, Default)]
pub struct State {
    pub span: Option<(i64, i64)>,
    key: Option<(u64, i64, i64, usize, usize)>,
    lanes: Vec<Lane>,
    left_out: usize,
}

const GUTTER: f32 = 168.0;

pub(super) fn show(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    super::views::filter_bar(app, ui, actions);
    let area = ui.available_rect_before_wrap();
    let (rect, resp) = ui.allocate_exact_size(area.size() - vec2(6.0, 0.0), Sense::click_and_drag());
    let Some(whole) = app.timeline.span else {
        charts::card(ui, rect, "Chronicle", "");
        charts::empty(ui, rect, "no row of the case has a date");
        return;
    };
    let whole = (whole.0 - 1, whole.1 + 1);
    let (mut from, mut to) = app.chronicle.span.unwrap_or(whole);
    let note = if app.chronicle.span.is_some() { "wheel: closer or farther · drag: along · double click: the whole case" } else { "a lane a host · wheel: closer · click a mark to open its row" };
    let inner = charts::card(ui, rect, "Chronicle", note);
    let plot = Rect::from_min_max(pos2(inner.left() + GUTTER, inner.top() + 4.0), pos2(inner.right() - 6.0, inner.bottom() - 30.0));
    if plot.width() < 120.0 || plot.height() < 40.0 {
        return;
    }
    // closer, farther, along
    let pointer = resp.hover_pos();
    if let Some(at) = pointer.filter(|p| plot.expand(4.0).contains(*p)) {
        let wheel = ui.input(|i| i.smooth_scroll_delta.y);
        if wheel.abs() > 0.0 {
            let u = ((at.x - plot.left()) / plot.width()).clamp(0.0, 1.0) as f64;
            let pivot = from as f64 + (to - from) as f64 * u;
            let factor = (-wheel as f64 * 0.0025).exp();
            let width = ((to - from) as f64 * factor).clamp(120.0, (whole.1 - whole.0) as f64);
            from = (pivot - width * u) as i64;
            to = from + width as i64;
        }
    }
    if resp.dragged() {
        let by = (-resp.drag_delta().x as f64 / plot.width() as f64 * (to - from) as f64) as i64;
        from += by;
        to += by;
    }
    if from < whole.0 {
        (from, to) = (whole.0, whole.0 + (to - from));
    }
    if to > whole.1 {
        (from, to) = (whole.1 - (to - from), whole.1);
    }
    let from = from.max(whole.0);
    app.chronicle.span = if (from, to) == whole || resp.double_clicked() { None } else { Some((from, to)) };
    let (from, to) = app.chronicle.span.unwrap_or(whole);

    let lane_h = 36.0f32;
    let fit = ((plot.height() / 17.0) as usize).max(1);
    let columns = (plot.width() / 4.0) as usize;
    let key = (app.generation, from, to, columns, fit);
    if app.chronicle.key != Some(key) {
        let (lanes, left_out) = lanes(&app.timeline, &app.shown, from, to, columns, fit);
        app.chronicle.lanes = lanes;
        app.chronicle.left_out = left_out;
        app.chronicle.key = Some(key);
    }
    let lanes = &app.chronicle.lanes;
    let lane_h = lane_h.min(plot.height() / lanes.len().max(1) as f32);
    let grow = fx::ease(((app.time - app.grown_from) / 0.9).clamp(0.0, 1.0) as f32);
    let p = ui.painter().with_clip_rect(rect);
    let x_of = |at: f32| plot.left() + plot.width() * at;

    // the dates, and a line down the lanes at each
    let step = tick_step(to - from, (plot.width() / 110.0) as usize);
    let mut tick = from.div_euclid(step) * step;
    while tick <= to {
        if tick >= from {
            let x = x_of((tick - from) as f32 / (to - from).max(1) as f32);
            p.line_segment([pos2(x, plot.top()), pos2(x, plot.bottom() + 5.0)], Stroke::new(1.0, tint(theme::BORDER, 0.45)));
            p.text(pos2(x, plot.bottom() + 16.0), Align2::CENTER_CENTER, data::format_time(tick, step < 86_400), theme::mono(10.5), theme::FAINT);
        }
        tick += step;
    }
    // the date the case is investigated from
    if let Some(b) = app.baseline_instant().filter(|b| (from..=to).contains(b)) {
        let x = x_of((b - from) as f32 / (to - from).max(1) as f32);
        p.line_segment([pos2(x, plot.top() - 2.0), pos2(x, plot.bottom() + 5.0)], Stroke::new(1.2, tint(theme::GOLD, 0.8)));
        fx::diamond(&p, pos2(x, plot.top() - 2.0), 3.5, theme::GOLD);
        p.text(pos2(x + 7.0, plot.top() + 2.0), Align2::LEFT_CENTER, "investigated from here", theme::font(10.5), tint(theme::GOLD, 0.85));
    }

    let most = lanes.iter().flat_map(|l| l.quiet.iter()).copied().max().unwrap_or(0).max(1) as f32;
    let mut nearest: Option<(f32, egui::Pos2, &Mark, &Lane)> = None;
    let mut host_clicked: Option<String> = None;
    for (n, lane) in lanes.iter().enumerate() {
        let y = plot.top() + lane_h * (n as f32 + 0.5);
        let band = Rect::from_min_max(pos2(inner.left(), y - lane_h * 0.5), pos2(plot.right(), y + lane_h * 0.5));
        let over = pointer.is_some_and(|q| band.contains(q));
        if over {
            p.rect_filled(band, 6, tint(theme::CARD_HI, 0.55));
        }
        // the host, and what it has
        let name_color = if lane.flagged > 0 { theme::TEXT } else { theme::DIM };
        p.with_clip_rect(Rect::from_min_max(band.left_top(), pos2(plot.left() - 44.0, band.bottom()))).text(pos2(inner.left() + 6.0, y), Align2::LEFT_CENTER, &lane.host, theme::font(12.0), if app.filter.host.as_deref() == Some(lane.host.as_str()) { theme::ACCENT } else { name_color });
        if lane.flagged > 0 {
            p.text(pos2(plot.left() - 12.0, y), Align2::RIGHT_CENTER, lane.flagged, theme::font(11.0), theme::EMBER);
        }
        if over && pointer.is_some_and(|q| q.x < plot.left() - 4.0) && resp.clicked() {
            host_clicked = Some(lane.host.clone());
        }
        p.line_segment([pos2(plot.left(), y), pos2(x_of(grow), y)], Stroke::new(1.0, tint(theme::BORDER, 0.7)));
        // what the hunt let pass
        let cw = plot.width() / lane.quiet.len() as f32;
        for (c, &q) in lane.quiet.iter().enumerate() {
            if q == 0 || (c as f32 + 0.5) / lane.quiet.len() as f32 > grow {
                continue;
            }
            let h = (2.0 + (lane_h - 12.0) * ((1.0 + q as f32).ln() / (1.0 + most).ln())).min(lane_h - 6.0);
            let x = plot.left() + cw * c as f32;
            p.rect_filled(Rect::from_min_max(pos2(x + 0.5, y - h * 0.5), pos2(x + cw - 0.5, y + h * 0.5)), 1, tint(theme::MOSS, 0.30 + 0.35 * (q as f32 / most).sqrt()));
        }
        // what it flagged
        for m in &lane.marks {
            if m.at > grow {
                continue;
            }
            let c = pos2(x_of(m.at), y);
            let significant = m.hunt == Hunt::Significant;
            let color = if significant { theme::EMBER } else { theme::AMBER };
            let size = if significant { 5.2 } else { 3.8 };
            if significant {
                let beat = if app.effects { fx::pulse(app.time + m.row as f64 * 0.21, 2.2) } else { 0.5 };
                fx::glow_disc(&p, c, 13.0, tint(color, 0.14 + 0.16 * beat));
            }
            fx::diamond(&p, c, size, color);
            if m.carved {
                // what was carved wears a ring of frost
                p.circle_stroke(c, size + 4.0, Stroke::new(1.4, theme::FROST));
            }
            if let Some(q) = pointer {
                let d = (q - c).length();
                if d < 11.0 && nearest.as_ref().is_none_or(|(best, ..)| d <= *best) {
                    nearest = Some((d, c, m, lane));
                }
            }
        }
    }
    if app.chronicle.left_out > 0 {
        p.text(pos2(inner.left() + 6.0, plot.bottom() + 16.0), Align2::LEFT_CENTER, format!("+ {} host(s) not drawn", app.chronicle.left_out), theme::font(10.5), theme::FAINT);
    }
    // the moment under the pointer
    if let Some(q) = pointer.filter(|q| plot.contains(*q)) {
        p.line_segment([pos2(q.x, plot.top()), pos2(q.x, plot.bottom())], Stroke::new(1.0, tint(theme::MOON, 0.22)));
        let at = from + ((to - from) as f64 * ((q.x - plot.left()) / plot.width()) as f64) as i64;
        p.text(pos2(q.x, plot.top() - 9.0), Align2::CENTER_CENTER, data::format_time(at, true), theme::mono(10.5), theme::SILVER);
    }
    if let Some((_, c, m, lane)) = nearest {
        let r = &app.timeline.rows[m.row as usize];
        let color = theme::state_color(r.hunt);
        p.circle_stroke(c, 10.0, Stroke::new(1.6, color));
        fx::glow_disc(&p, c, 24.0, tint(color, 0.25));
        let text = format!("{}  ·  {}  ·  score {}\n{}\n{}", lane.host, r.technique, r.score, r.cols[col::TIME].get(..19).unwrap_or(&r.cols[col::TIME]), r.cols[col::COMMAND].chars().take(220).collect::<String>());
        let clicked = resp.clicked();
        resp.on_hover_text_at_pointer(text);
        if clicked {
            actions.push(Action::Select(Some(m.row)));
        }
    } else if let Some(h) = host_clicked {
        actions.push(Action::Pick(Pick::Host(h)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timeline() -> Timeline {
        let line = |time: &str, host: &str, hunt: &str, score: &str| data::Row::from_fields(time, host, "windows:persistence:registry_run_key", "cmd", hunt, score);
        Timeline::from_rows(vec![
            line("2026-01-01 00:00:00.000", "A", "habitual", "0"),
            line("2026-01-01 00:00:00.000", "A", "habitual", "0"),
            line("2026-01-06 00:00:00.000", "A", "habitual", "0"),
            line("2026-01-11 00:00:00.000", "B", "significant", "44"),
            line("2026-01-11 00:00:00.000", "B", "candidate", "21"),
            line("", "B", "candidate", "20"),
            line("2026-01-03 00:00:00.000", "C", "habitual", "0"),
        ])
    }

    #[test]
    fn the_lanes_are_the_hosts_with_the_flagged_first_and_each_row_in_its_place() {
        let t = timeline();
        let shown: Vec<u32> = (0..t.rows.len() as u32).collect();
        let (from, to) = t.span.unwrap();
        let (lanes, left_out) = lanes(&t, &shown, from, to, 10, 2);
        assert_eq!(left_out, 1);
        assert_eq!(lanes.iter().map(|l| l.host.as_str()).collect::<Vec<_>>(), ["B", "A"]);
        // the flagged are marks, the highest last; the row with no date is nowhere
        assert_eq!((lanes[0].rows, lanes[0].flagged), (2, 2));
        assert_eq!(lanes[0].marks.iter().map(|m| (m.score, m.at)).collect::<Vec<_>>(), [(21, 1.0), (44, 1.0)]);
        assert_eq!(lanes[0].quiet.iter().sum::<u32>(), 0);
        // the others are counted where they fall
        assert_eq!((lanes[1].quiet[0], lanes[1].quiet[5], lanes[1].quiet.iter().sum::<u32>()), (2, 1, 3));
        assert!(lanes[1].marks.is_empty());
    }

    #[test]
    fn a_span_leaves_out_what_is_outside_it() {
        let t = timeline();
        let shown: Vec<u32> = (0..t.rows.len() as u32).collect();
        let from = t.span.unwrap().0;
        let (lanes, _) = lanes(&t, &shown, from, from + 3 * 86_400, 4, 8);
        let of = |h: &str| lanes.iter().find(|l| l.host == h).map(|l| l.rows);
        assert_eq!((of("A"), of("B"), of("C")), (Some(2), Some(0), Some(1)));
    }

    #[test]
    fn the_dates_under_the_lanes_are_never_too_many() {
        assert_eq!(tick_step(3600, 8), 600);
        assert_eq!(tick_step(10 * 86_400, 8), 2 * 86_400);
        assert_eq!(tick_step(400 * 86_400, 8), 91 * 86_400);
        assert_eq!(tick_step(40 * 365 * 86_400, 4), 10 * 365 * 86_400);
        assert_eq!(tick_step(0, 0), 60);
    }
}
