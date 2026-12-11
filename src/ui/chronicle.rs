//! The chronicle: the rows of the case over time, one lane a host. What the
//! hunt let pass is a faint band whose height is how much there is; what it
//! flagged is a mark of its own, to be pointed at and opened.

use egui::{pos2, vec2, Align2, Painter, Rect, Sense, Stroke, Ui};

use super::charts::Pick;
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

const YEAR: i64 = 365 * 86_400;

/// A step between the dates written under the lanes: at most `most` of them fit.
pub fn tick_step(span: i64, most: usize) -> i64 {
    const STEPS: [i64; 14] = [60, 600, 3600, 6 * 3600, 86_400, 2 * 86_400, 7 * 86_400, 14 * 86_400, 30 * 86_400, 91 * 86_400, 182 * 86_400, YEAR, 2 * YEAR, 5 * YEAR];
    STEPS.into_iter().find(|s| span / s <= most.max(1) as i64).unwrap_or(10 * YEAR)
}

fn year_of(secs: i64) -> i32 {
    use chrono::Datelike;
    chrono::DateTime::from_timestamp(secs, 0).map_or(1970, |d| d.year())
}

fn year_start(year: i32) -> Option<i64> {
    chrono::NaiveDate::from_ymd_opt(year, 1, 1).and_then(|d| d.and_hms_opt(0, 0, 0)).map(|d| d.and_utc().timestamp())
}

/// The dates written under the lanes between `from` and `to`, at most about
/// `most` of them: each instant and what is written at it. Steps of a year or
/// more fall on the first of January and are written as the year alone.
pub fn ticks(from: i64, to: i64, most: usize) -> Vec<(i64, String)> {
    let step = tick_step(to - from, most);
    let mut out = Vec::new();
    if step >= YEAR {
        let every = ((step / YEAR) as i32).max(1);
        let mut year = year_of(from).div_euclid(every) * every;
        while out.len() < 64 {
            let Some(at) = year_start(year) else { break };
            if at > to {
                break;
            }
            if at >= from {
                out.push((at, year.to_string()));
            }
            year += every;
        }
        return out;
    }
    let mut tick = from.div_euclid(step) * step;
    while tick <= to && out.len() < 64 {
        if tick >= from {
            out.push((tick, data::format_time(tick, step < 86_400)));
        }
        tick += step;
    }
    out
}

/// What the view remembers: the span it shows, and the lanes worked out for it.
#[derive(Debug, Default)]
pub struct State {
    pub span: Option<(i64, i64)>,
    key: Option<(u64, i64, i64, usize, usize)>,
    lanes: Vec<Lane>,
    left_out: usize,
    /// Flagged rows of those shown that have no date: they have no place here.
    undated: usize,
}

const GUTTER: f32 = 226.0;
/// The first and last moment of the span are drawn this far inside the lanes,
/// so that a mark at either end is whole.
const INSET: f32 = 8.0;

const TIP_TITLE: &str = "Chronicle: when each persistence entry was set, one lane per host.\nA diamond is a row the hunt flagged: ember for significant, amber for candidate. The higher it sits in its lane, the higher its score.\nThe green band is the rows the hunt did not flag: taller and brighter where there are more.\nA ring of frost around a diamond: the row was carved from the raw bytes of a disk.";
const TIP_MOVE: &str = "Mouse wheel over the lanes: zoom in or out around the pointer.\nDrag: move along in time.\nDouble click: back to the whole case.\nClick a diamond: open that row in the Timeline.\nClick a host name: show only that host; click it again for all hosts.";
const TIP_DATES: &str = "Dates and times are UTC.\nEach vertical line stands at the date written under it. The time under the pointer is written above the lanes.";
const TIP_LEGEND: &str = "Ember diamond: a row the hunt flagged as significant.\nAmber diamond: a row flagged as candidate.\nGreen band: rows the hunt did not flag (habitual, baseline or not evaluated); taller and brighter = more rows at that moment.\nRing of frost: the row was carved from the raw bytes of a disk.";
const TIP_BASELINE: &str = "The baseline date of the case.\nWhat was set before it is the reference of what is usual on these hosts and is not judged. What was set after it is tested against that reference.\nIt is set in the options of the case.";

/// The card of the view and its title; what is left inside is returned.
fn frame(p: &Painter, rect: Rect, note: &str) -> Rect {
    fx::card(p, rect, tint(theme::BG_DEEP, 0.55), theme::BORDER_SOFT);
    fx::diamond(p, rect.left_top() + vec2(19.0, 19.0), 3.0, tint(theme::GOLD, 0.85));
    p.text(rect.left_top() + vec2(29.0, 11.0), Align2::LEFT_TOP, "CHRONICLE", theme::display(11.5), theme::mix(theme::DIM, theme::GOLD, 0.6));
    if !note.is_empty() && rect.width() > 720.0 {
        p.text(rect.right_top() + vec2(-16.0, 12.0), Align2::RIGHT_TOP, note, theme::font(11.0), theme::FAINT);
    }
    Rect::from_min_max(rect.left_top() + vec2(16.0, 36.0), rect.right_bottom() - vec2(16.0, 14.0))
}

/// Nothing to draw: what is missing, and what to do about it.
fn nothing(p: &Painter, rect: Rect, what: &str, how: &str) {
    let c = rect.center();
    fx::flourish(p, c - vec2(0.0, 28.0), 70.0, tint(theme::GOLD, 0.55));
    p.text(c, Align2::CENTER_CENTER, what, theme::font(14.0), theme::DIM);
    p.text(c + vec2(0.0, 22.0), Align2::CENTER_CENTER, how, theme::font(11.5), theme::FAINT);
}

pub(super) fn show(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    super::views::filter_bar(app, ui, actions);
    let area = ui.available_rect_before_wrap();
    let (rect, resp) = ui.allocate_exact_size(area.size() - vec2(6.0, 0.0), Sense::click_and_drag());
    let p = ui.painter().with_clip_rect(rect);
    let Some(whole) = app.timeline.span else {
        frame(&p, rect, "");
        nothing(&p, rect, "No row of the case has a date", "The Chronicle places rows by the date they were set. The Timeline lists every row, dated or not.");
        resp.on_hover_text_at_pointer(TIP_TITLE);
        return;
    };
    let whole = (whole.0 - 1, whole.1 + 1);
    // a span kept from other rows, that the case no longer covers, is forgotten
    if app.chronicle.span.is_some_and(|(f, t)| t <= f || t <= whole.0 || f >= whole.1) {
        app.chronicle.span = None;
    }
    let (mut from, mut to) = app.chronicle.span.unwrap_or(whole);
    let note = if app.chronicle.span.is_some() { "wheel: zoom in or out · drag: move along · double click: the whole case" } else { "one lane per host · higher = higher score · wheel: zoom in · click a mark: its row" };
    let inner = frame(&p, rect, note);
    let plot = Rect::from_min_max(pos2(inner.left() + GUTTER, inner.top() + 10.0), pos2(inner.right() - 6.0, inner.bottom() - 46.0));
    if plot.width() < 120.0 || plot.height() < 40.0 {
        return;
    }
    // where the first moment of the span is drawn, and how wide the span is
    let (x0, xw) = (plot.left() + INSET, plot.width() - 2.0 * INSET);
    // closer, farther, along
    let pointer = resp.hover_pos();
    let double = resp.double_clicked();
    let clicked = resp.clicked() && !double;
    if let Some(at) = pointer.filter(|p| plot.expand(4.0).contains(*p)) {
        let wheel = ui.input(|i| i.smooth_scroll_delta.y);
        let max = (whole.1 - whole.0) as f64;
        if wheel.abs() > 0.0 && max > 0.0 {
            let u = ((at.x - x0) / xw).clamp(0.0, 1.0) as f64;
            let pivot = from as f64 + (to - from) as f64 * u;
            let factor = (-wheel as f64 * 0.0025).exp();
            // never closer than two minutes, unless the whole case is shorter
            let width = ((to - from) as f64 * factor).clamp(max.min(120.0), max);
            from = (pivot - width * u) as i64;
            to = from + width as i64;
        }
    }
    if resp.dragged() {
        let by = (-resp.drag_delta().x as f64 / xw as f64 * (to - from) as f64) as i64;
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
    app.chronicle.span = if (from, to) == whole || to <= from || double { None } else { Some((from, to)) };
    let (from, to) = app.chronicle.span.unwrap_or(whole);

    let fit = ((plot.height() / 17.0) as usize).max(1);
    let columns = (xw / 4.0) as usize;
    let key = (app.generation, from, to, columns, fit);
    if app.chronicle.key != Some(key) {
        let (lanes, left_out) = lanes(&app.timeline, &app.shown, from, to, columns, fit);
        app.chronicle.lanes = lanes;
        app.chronicle.left_out = left_out;
        app.chronicle.undated = app.shown.iter().filter(|&&i| app.timeline.rows.get(i as usize).is_some_and(|r| r.time.is_none() && r.hunt.is_flagged())).count();
        app.chronicle.key = Some(key);
    }
    let lanes = &app.chronicle.lanes;
    if lanes.is_empty() {
        nothing(&p, rect, "No row matches what is asked", "Take a filter away in the bar above, or empty the search box, to see rows again.");
        resp.on_hover_text_at_pointer(TIP_TITLE);
        return;
    }
    // the lanes share the height there is
    let lane_h = (plot.height() / lanes.len() as f32).clamp(17.0, 96.0);
    let grow = fx::ease(((app.time - app.grown_from) / 0.9).clamp(0.0, 1.0) as f32);
    let x_of = |at: f32| x0 + xw * at;
    let lane_y = |n: usize| plot.top() + lane_h * (n as f32 + 0.5);
    // a mark sits above the line of its lane by its score
    let lift = |score: u8| (score.min(100) as f32 / 100.0) * (lane_h * 0.5 - 9.0).max(0.0);
    let lanes_bottom = (plot.top() + lane_h * lanes.len() as f32).min(plot.bottom());
    let mut tip: Option<String> = None;
    let mut hand = false;

    // the dates, and a line down the lanes at each
    for (tick, label) in ticks(from, to, (plot.width() / 110.0) as usize) {
        let x = x_of((tick - from) as f32 / (to - from).max(1) as f32);
        p.line_segment([pos2(x, plot.top()), pos2(x, plot.bottom() + 5.0)], Stroke::new(1.0, tint(theme::BORDER, 0.45)));
        p.text(pos2(x, plot.bottom() + 16.0), Align2::CENTER_CENTER, label, theme::mono(10.5), theme::FAINT);
    }
    // the date the case is investigated from
    let baseline_x = app.baseline_instant().filter(|b| (from..=to).contains(b)).map(|b| x_of((b - from) as f32 / (to - from).max(1) as f32));
    if let Some(x) = baseline_x {
        p.line_segment([pos2(x, plot.top() - 2.0), pos2(x, plot.bottom() + 5.0)], Stroke::new(1.2, tint(theme::GOLD, 0.8)));
        fx::diamond(&p, pos2(x, plot.top() - 2.0), 3.5, theme::GOLD);
        p.text(pos2(x + 7.0, plot.top() + 2.0), Align2::LEFT_CENTER, "investigated from here", theme::font(10.5), tint(theme::GOLD, 0.85));
    }

    let most = lanes.iter().flat_map(|l| l.quiet.iter()).copied().max().unwrap_or(0).max(1) as f32;
    let band_most = (lane_h * 0.45).clamp(8.0, lane_h - 6.0);
    let mut nearest: Option<(f32, egui::Pos2, &Mark, &Lane)> = None;
    let mut host_clicked: Option<String> = None;
    for (n, lane) in lanes.iter().enumerate() {
        let y = lane_y(n);
        let band = Rect::from_min_max(pos2(inner.left(), y - lane_h * 0.5), pos2(plot.right(), y + lane_h * 0.5));
        let over = pointer.filter(|q| band.contains(*q));
        if over.is_some() {
            p.rect_filled(band, 6, tint(theme::CARD_HI, 0.55));
        }
        // the host, and what it has
        let only = app.filter.host.as_deref() == Some(lane.host.as_str());
        let name_color = if lane.flagged > 0 { theme::TEXT } else { theme::DIM };
        p.with_clip_rect(Rect::from_min_max(band.left_top(), pos2(plot.left() - 44.0, band.bottom()))).text(pos2(inner.left() + 6.0, y), Align2::LEFT_CENTER, &lane.host, theme::font(12.0), if only { theme::ACCENT } else { name_color });
        if lane.flagged > 0 {
            // ember only where something significant is; candidates alone are amber
            let color = if lane.marks.iter().any(|m| m.hunt == Hunt::Significant) { theme::EMBER } else { theme::AMBER };
            p.text(pos2(plot.left() - 12.0, y), Align2::RIGHT_CENTER, lane.flagged, theme::font(11.0), color);
        }
        if let Some(q) = over {
            if q.x < plot.left() - 4.0 {
                hand = true;
                let what = if only { "Click: all hosts again." } else { "Click: show only this host. Click it again for all hosts." };
                tip = Some(if q.x >= plot.left() - 44.0 && lane.flagged > 0 {
                    format!("{} of {} flagged by the hunt (significant or candidate) in the span drawn.\nEmber: at least one is significant. Amber: candidates only.\n{what}", super::views::plural(lane.flagged as u64, "row"), lane.host)
                } else {
                    format!("{}\n{} with a date in the span drawn, {} of them flagged by the hunt.\n{what}", lane.host, super::views::plural(lane.rows as u64, "row"), lane.flagged)
                });
                if clicked {
                    host_clicked = Some(lane.host.clone());
                }
            } else {
                // the rows the hunt let pass under the pointer
                let cols = lane.quiet.len();
                let c = ((((q.x - x0) / xw).clamp(0.0, 1.0) * cols as f32) as usize).min(cols - 1);
                if lane.quiet[c] > 0 {
                    let moment = |k: usize| data::format_time(from + ((to - from) as f64 * k as f64 / cols as f64) as i64, true);
                    tip = Some(format!("{}: {} the hunt did not flag\nbetween {} and {} UTC.\nTaller and brighter = more rows. To read them, click the host name and open the Timeline.", lane.host, super::views::plural(lane.quiet[c] as u64, "row"), moment(c), moment(c + 1)));
                }
            }
        }
        p.line_segment([pos2(plot.left(), y), pos2(plot.left() + plot.width() * grow, y)], Stroke::new(1.0, tint(theme::BORDER, 0.7)));
        // what the hunt let pass
        let cw = xw / lane.quiet.len() as f32;
        for (c, &q) in lane.quiet.iter().enumerate() {
            if q == 0 || (c as f32 + 0.5) / lane.quiet.len() as f32 > grow {
                continue;
            }
            let h = 2.0 + (band_most - 2.0) * ((1.0 + q as f32).ln() / (1.0 + most).ln());
            let x = x0 + cw * c as f32;
            p.rect_filled(Rect::from_min_max(pos2(x + 0.5, y - h * 0.5), pos2(x + cw - 0.5, y + h * 0.5)), 1, tint(theme::MOSS, 0.30 + 0.35 * (q as f32 / most).sqrt()));
        }
        // what it flagged
        for m in &lane.marks {
            if m.at > grow {
                continue;
            }
            let c = pos2(x_of(m.at), y - lift(m.score));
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
    if lanes.iter().all(|l| l.rows == 0) {
        p.text(pos2(plot.center().x, (lanes_bottom + plot.bottom()) * 0.5), Align2::CENTER_CENTER, "none of the rows shown has a date in this span", theme::font(12.5), theme::FAINT);
    }

    // under the lanes: what is not drawn, at the right, and what the marks are
    let ly = inner.bottom() - 6.0;
    let mut missing: Vec<String> = Vec::new();
    if app.chronicle.left_out > 0 {
        missing.push(format!("+ {} not drawn", super::views::plural(app.chronicle.left_out as u64, "host")));
    }
    if app.chronicle.undated > 0 {
        missing.push(format!("{} with no date {} not drawn here", super::views::plural(app.chronicle.undated as u64, "flagged row"), if app.chronicle.undated == 1 { "is" } else { "are" }));
    }
    let missing_rect = (!missing.is_empty()).then(|| p.text(pos2(inner.right() - 6.0, ly), Align2::RIGHT_CENTER, missing.join("  ·  "), theme::font(10.5), theme::FAINT));
    let room = missing_rect.map_or(inner.right(), |r| r.left() - 14.0);
    let mut lx = inner.left() + 6.0;
    for (n, label) in ["significant", "candidate", "not flagged: taller = more rows", "carved from raw bytes"].into_iter().enumerate() {
        // a label that would run into what is written at the right is left out
        if lx + 30.0 + label.len() as f32 * 6.0 > room {
            break;
        }
        match n {
            0 => fx::diamond(&p, pos2(lx + 5.0, ly), 4.4, theme::EMBER),
            1 => fx::diamond(&p, pos2(lx + 5.0, ly), 3.6, theme::AMBER),
            2 => {
                p.rect_filled(Rect::from_min_max(pos2(lx, ly - 4.0), pos2(lx + 10.0, ly + 4.0)), 1, tint(theme::MOSS, 0.6));
            }
            _ => {
                p.circle_stroke(pos2(lx + 5.0, ly), 4.6, Stroke::new(1.4, theme::FROST));
            }
        }
        lx = p.text(pos2(lx + 15.0, ly), Align2::LEFT_CENTER, label, theme::font(10.5), theme::FAINT).right() + 16.0;
    }

    // the moment under the pointer
    if let Some(q) = pointer.filter(|q| plot.contains(*q)) {
        p.line_segment([pos2(q.x, plot.top()), pos2(q.x, plot.bottom())], Stroke::new(1.0, tint(theme::MOON, 0.22)));
        let at = from + ((to - from) as f64 * ((q.x - x0) / xw).clamp(0.0, 1.0) as f64) as i64;
        p.text(pos2(q.x, plot.top() - 9.0), Align2::CENTER_CENTER, format!("{} UTC", data::format_time(at, true)), theme::mono(10.5), theme::SILVER);
    }
    // what is under the pointer, outside the lanes
    if let Some(q) = pointer {
        if q.y < rect.top() + 34.0 {
            tip = Some(if q.x < rect.left() + 170.0 { TIP_TITLE } else { TIP_MOVE }.to_string());
        } else if q.y > ly - 10.0 {
            if missing_rect.is_some_and(|r| q.x >= r.left() - 4.0) {
                let mut lines: Vec<String> = Vec::new();
                if app.chronicle.left_out > 0 {
                    lines.push(format!("{} {} no lane: the window is not tall enough for every host. The hosts with something flagged are drawn first, then those with the most rows. Make the window taller, or filter by host.", super::views::plural(app.chronicle.left_out as u64, "host"), if app.chronicle.left_out == 1 { "has" } else { "have" }));
                }
                if app.chronicle.undated > 0 {
                    lines.push(format!("{} the hunt flagged {} no date, and so no place on these lanes. The Timeline lists every row, dated or not.", super::views::plural(app.chronicle.undated as u64, "row"), if app.chronicle.undated == 1 { "has" } else { "have" }));
                }
                tip = Some(lines.join("\n"));
            } else if q.x < lx {
                tip = Some(TIP_LEGEND.to_string());
            }
        } else if q.y > plot.bottom() + 5.0 && q.x >= plot.left() {
            tip = Some(TIP_DATES.to_string());
        } else if baseline_x.is_some_and(|x| (q.x - x).abs() < 5.0 || (q.y < plot.top() + 9.0 && q.x >= x && q.x < x + 130.0)) && q.x >= plot.left() - 4.0 {
            tip = Some(TIP_BASELINE.to_string());
        }
    }
    if let Some((_, c, m, lane)) = nearest {
        let r = &app.timeline.rows[m.row as usize];
        let color = theme::state_color(r.hunt);
        p.circle_stroke(c, 10.0, Stroke::new(1.6, color));
        fx::glow_disc(&p, c, 24.0, tint(color, 0.25));
        // what was set at the same moment on the other hosts
        for (n, other) in lanes.iter().enumerate() {
            if other.host == lane.host {
                continue;
            }
            for o in other.marks.iter().filter(|o| o.at <= grow && (x_of(o.at) - c.x).abs() < 2.0) {
                p.circle_stroke(pos2(x_of(o.at), lane_y(n) - lift(o.score)), 8.0, Stroke::new(1.2, tint(theme::MOON, 0.7)));
            }
        }
        hand = true;
        tip = Some(format!(
            "{}  ·  {}\n{}  ·  score {}{}\n{} UTC\n{}\nClick: open this row in the Timeline.",
            lane.host,
            r.technique,
            theme::state_label(data::state_slot(r.hunt)),
            r.score,
            if m.carved { "  ·  carved from the raw bytes of a disk" } else { "" },
            r.when(19),
            r.cols[col::COMMAND].chars().take(220).collect::<String>()
        ));
        if clicked {
            actions.push(Action::Select(Some(m.row)));
        }
    } else if let Some(h) = host_clicked {
        actions.push(Action::Pick(Pick::Host(h)));
    }
    let resp = if hand { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp };
    if let Some(tip) = tip {
        resp.on_hover_text_at_pointer(tip);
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
        assert_eq!(tick_step(15 * 365 * 86_400, 8), 2 * 365 * 86_400);
        assert_eq!(tick_step(40 * 365 * 86_400, 4), 10 * 365 * 86_400);
        assert_eq!(tick_step(0, 0), 60);
    }

    #[test]
    fn days_are_written_as_dates_and_years_fall_on_the_first_of_january() {
        // three days: a date at each midnight, with no time
        let days = ticks(0, 3 * 86_400, 8);
        assert_eq!(days.iter().map(|t| t.1.as_str()).collect::<Vec<_>>(), ["1970-01-01", "1970-01-02", "1970-01-03", "1970-01-04"]);
        assert_eq!(days[1].0, 86_400);
        // seven years: the year alone, at the first instant of each
        let from = year_start(2019).unwrap() + 150 * 86_400;
        let to = year_start(2026).unwrap() + 150 * 86_400;
        let years = ticks(from, to, 8);
        assert_eq!(years.iter().map(|t| t.1.as_str()).collect::<Vec<_>>(), ["2020", "2021", "2022", "2023", "2024", "2025", "2026"]);
        assert_eq!(years[0].0, year_start(2020).unwrap());
        assert_eq!(year_of(years[6].0), 2026);
        // forty years in four dates: every ten years
        let decades = ticks(year_start(1985).unwrap(), year_start(2025).unwrap(), 4);
        assert_eq!(decades.iter().map(|t| t.1.as_str()).collect::<Vec<_>>(), ["1990", "2000", "2010", "2020"]);
        // a span with no width has its one date
        assert_eq!(ticks(120, 120, 0).len(), 1);
    }
}
