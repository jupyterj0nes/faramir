//! The charts of the overview. Each is drawn in the rectangle it is given and
//! says what was clicked in it, so a chart is also a filter.

use egui::{pos2, vec2, Align2, Color32, Painter, Pos2, Rect, Sense, Shape, Stroke, Ui};

use super::data::{self, Histogram, Matrix, Named};
use super::fx;
use super::theme::{self, tint};

/// What a click on a chart asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    State(usize),
    Host(String),
    Technique(String),
    Cell(String, String),
    Span(i64, i64),
    /// The rows of these scores, lowest and highest.
    Score(u8, u8),
    /// The rows written on this day of the week (Monday 0) at this hour.
    Hour(u8, u8),
    /// How the entry was found: the `state` column.
    Found(String),
    User(String),
    System(String),
    /// This host, this technique, left out.
    WithoutHost(String),
    WithoutTechnique(String),
    /// A text a column holds, or does not.
    Holds(super::data::Holds),
    /// Only what the analyst marked; only what is gone from the live system.
    Marked,
    Gone,
}

/// What every chart is drawn with: the clock, how far the opening animation
/// is (0 to 1), and whether things move.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    pub time: f64,
    pub grow: f32,
    pub alive: bool,
}

fn text(p: &Painter, pos: Pos2, align: Align2, s: impl ToString, size: f32, color: Color32) -> Rect {
    p.text(pos, align, s, theme::font(size), color)
}

/// Text that stops at the edge of `clip`.
fn clipped(p: &Painter, clip: Rect, pos: Pos2, align: Align2, s: &str, size: f32, color: Color32) {
    p.with_clip_rect(clip).text(pos, align, s, theme::font(size), color);
}

pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A card with its title; what is left inside is returned for the chart.
pub fn card(ui: &Ui, rect: Rect, title: &str, note: &str) -> Rect {
    let p = ui.painter();
    fx::card(p, rect, tint(theme::CARD, 0.93), theme::BORDER_SOFT);
    fx::diamond(p, rect.left_top() + vec2(19.0, 19.0), 3.0, tint(theme::GOLD, 0.85));
    p.text(rect.left_top() + vec2(29.0, 11.0), Align2::LEFT_TOP, title.to_uppercase(), theme::display(11.5), theme::mix(theme::DIM, theme::GOLD, 0.6));
    if !note.is_empty() {
        clipped(p, rect.shrink(8.0), rect.right_top() + vec2(-16.0, 12.0), Align2::RIGHT_TOP, note, 11.0, theme::FAINT);
    }
    Rect::from_min_max(rect.left_top() + vec2(16.0, 36.0), rect.right_bottom() - vec2(16.0, 14.0))
}

/// "Nothing to draw", said in the middle of a card.
pub fn empty(ui: &Ui, rect: Rect, what: &str) {
    text(ui.painter(), rect.center(), Align2::CENTER_CENTER, what, 12.5, theme::FAINT);
}

// ───────────────────────────── rows over time ─────────────────────────────

/// Rows over time, stacked by state. A click on a bar keeps that span; a drag keeps what it covers.
pub fn over_time(ui: &mut Ui, rect: Rect, h: &Histogram, baseline: Option<i64>, kept: Option<(i64, i64)>, pace: Pace) -> Option<Pick> {
    let max = h.max();
    if max == 0 {
        empty(ui, rect, if h.undated > 0 { "the rows shown have no date" } else { "no rows" });
        return None;
    }
    let plot = Rect::from_min_max(rect.left_top() + vec2(34.0, 4.0), rect.right_bottom() - vec2(4.0, 20.0));
    let p = ui.painter().clone();
    let n = h.buckets.len();
    let bw = plot.width() / n as f32;
    let scale = |v: f32| (v / max as f32).sqrt();

    // the grid: quarter lines, the top one named
    for k in 0..=3 {
        let y = plot.bottom() - plot.height() * k as f32 / 3.0;
        p.line_segment([pos2(plot.left(), y), pos2(plot.right(), y)], Stroke::new(1.0, tint(theme::BORDER, if k == 0 { 0.9 } else { 0.35 })));
    }
    text(&p, pos2(plot.left() - 6.0, plot.top()), Align2::RIGHT_TOP, thousands(max as u64), 10.5, theme::FAINT);
    text(&p, pos2(plot.left() - 6.0, plot.bottom()), Align2::RIGHT_BOTTOM, "0", 10.5, theme::FAINT);

    let x_of = |t: i64| plot.left() + ((t - h.start) as f32 / (h.step as f32 * n as f32)).clamp(0.0, 1.0) * plot.width();
    // the span kept, behind the bars
    if let Some((from, to)) = kept {
        let r = Rect::from_min_max(pos2(x_of(from), plot.top()), pos2(x_of(to + 1).max(x_of(from) + 2.0), plot.bottom()));
        p.rect_filled(r, 3, tint(theme::ACCENT, 0.10));
        p.rect_stroke(r, 3, Stroke::new(1.0, tint(theme::ACCENT, 0.55)), egui::StrokeKind::Inside);
    }

    let resp = ui.interact(plot, ui.scope_id().with("over_time"), Sense::click_and_drag());
    let hover = resp.hover_pos().filter(|pos| plot.contains(*pos)).map(|pos| (((pos.x - plot.left()) / bw) as usize).min(n - 1));
    for (i, b) in h.buckets.iter().enumerate() {
        let total: u32 = b.iter().sum();
        if total == 0 {
            continue;
        }
        // each bar rises a little after the one on its left
        let g = fx::ease((pace.grow * 1.6 - i as f32 / n as f32 * 0.6).clamp(0.0, 1.0));
        let x0 = plot.left() + bw * i as f32 + (bw * 0.12).min(2.0);
        let x1 = plot.left() + bw * (i + 1) as f32 - (bw * 0.12).min(2.0);
        let full = scale(total as f32) * plot.height() * g;
        let mut y = plot.bottom();
        let lit = hover == Some(i);
        for (slot, &v) in b.iter().enumerate() {
            if v == 0 {
                continue;
            }
            let part = full * v as f32 / total as f32;
            let r = Rect::from_min_max(pos2(x0, y - part), pos2(x1.max(x0 + 1.0), y));
            let c = theme::STATE[slot];
            if slot == 4 && pace.grow >= 1.0 {
                fx::glow_disc(&p, r.center_top(), 10.0 + 4.0 * fx::pulse(pace.time + i as f64 * 0.3, 2.6), tint(c, if pace.alive { 0.22 } else { 0.14 }));
            }
            p.rect_filled(r, 1, if lit { theme::mix(c, Color32::WHITE, 0.25) } else { c });
            y -= part;
        }
    }
    // the date the investigation starts from
    if let Some(b) = baseline.filter(|b| *b >= h.start && *b <= h.start + h.step * n as i64) {
        let x = x_of(b);
        let mut y = plot.top();
        while y < plot.bottom() {
            p.line_segment([pos2(x, y), pos2(x, (y + 5.0).min(plot.bottom()))], Stroke::new(1.3, theme::SILVER));
            y += 9.0;
        }
        // on the side of the line that has room for it
        if x > plot.right() - 60.0 {
            text(&p, pos2(x - 5.0, plot.top() + 1.0), Align2::RIGHT_TOP, "baseline", 10.5, theme::SILVER);
        } else {
            text(&p, pos2(x + 5.0, plot.top() + 1.0), Align2::LEFT_TOP, "baseline", 10.5, theme::SILVER);
        }
    }
    // the axis: first, middle and last date
    let last = h.start + h.step * n as i64 - 1;
    let with_time = last - h.start < 3 * 86_400;
    text(&p, pos2(plot.left(), plot.bottom() + 5.0), Align2::LEFT_TOP, data::format_time(h.start, with_time), 10.5, theme::FAINT);
    text(&p, pos2(plot.center().x, plot.bottom() + 5.0), Align2::CENTER_TOP, data::format_time((h.start + last) / 2, with_time), 10.5, theme::FAINT);
    text(&p, pos2(plot.right(), plot.bottom() + 5.0), Align2::RIGHT_TOP, data::format_time(last, with_time), 10.5, theme::FAINT);

    // a drag draws the span it will keep
    let drag_id = ui.scope_id().with("over_time_drag");
    if resp.drag_started() {
        if let Some(pos) = resp.interact_pointer_pos() {
            ui.data_mut(|d| d.insert_temp(drag_id, pos.x));
        }
    }
    let from_x: Option<f32> = ui.data(|d| d.get_temp(drag_id));
    let bucket_at = |x: f32| (((x - plot.left()) / bw).floor().max(0.0) as usize).min(n - 1);
    if let (Some(x0), Some(now)) = (from_x, resp.interact_pointer_pos()) {
        if resp.dragged() {
            let (a, b) = (x0.min(now.x).max(plot.left()), x0.max(now.x).min(plot.right()));
            p.rect_filled(Rect::from_min_max(pos2(a, plot.top()), pos2(b, plot.bottom())), 2, tint(theme::ACCENT, 0.16));
        }
    }
    if resp.drag_stopped() {
        ui.data_mut(|d| d.remove::<f32>(drag_id));
        if let (Some(x0), Some(x1)) = (from_x, resp.interact_pointer_pos().or(resp.hover_pos())) {
            if (x1.x - x0).abs() > 4.0 {
                let (a, b) = (bucket_at(x0.min(x1.x)), bucket_at(x0.max(x1.x)));
                return Some(Pick::Span(h.range(a).0, h.range(b).1));
            }
        }
    }
    if let Some(i) = hover {
        let b = &h.buckets[i];
        let (from, to) = h.range(i);
        let total: u32 = b.iter().sum();
        let mut tip = format!("{} to {}\n{} row(s)", data::format_time(from, true), data::format_time(to, true), thousands(total as u64));
        for slot in (0..5).rev() {
            if b[slot] > 0 {
                tip.push_str(&format!("\n{} {}", b[slot], theme::state_label(slot)));
            }
        }
        let clicked = resp.clicked();
        resp.on_hover_text(tip);
        if clicked && total > 0 {
            return Some(Pick::Span(from, to));
        }
    }
    None
}

// ───────────────────────────── the states, as a ring ─────────────────────────────

fn ring_piece(p: &Painter, c: Pos2, r0: f32, r1: f32, from: f32, to: f32, color: Color32) {
    // many small quads: each is convex, whatever the angle of the piece
    let n = (((to - from) / 0.07).ceil() as usize).max(1);
    let at = |a: f32, r: f32| {
        let a = a - std::f32::consts::FRAC_PI_2;
        c + vec2(a.cos(), a.sin()) * r
    };
    for i in 0..n {
        let a0 = from + (to - from) * i as f32 / n as f32;
        let a1 = from + (to - from) * (i + 1) as f32 / n as f32 + 0.004;
        p.add(Shape::convex_polygon(vec![at(a0, r0), at(a0, r1), at(a1, r1), at(a1, r0)], color, Stroke::NONE));
    }
}

/// The rows by state, as a ring with its legend. A click on a piece or on its name keeps that state.
pub fn states(ui: &mut Ui, rect: Rect, counts: [u32; 5], on: [bool; 5], pace: Pace) -> Option<Pick> {
    let total: u32 = counts.iter().sum();
    if total == 0 {
        empty(ui, rect, "no rows");
        return None;
    }
    let p = ui.painter().clone();
    let side = rect.height().min(rect.width() * 0.48);
    let c = pos2(rect.left() + side * 0.5, rect.center().y);
    let r1 = side * 0.46;
    let r0 = r1 * 0.66;
    let any_on = on.iter().any(|x| *x);
    let mut picked = None;
    let hover = ui.input(|i| i.pointer.hover_pos());
    let sweep = fx::ease(pace.grow) * std::f32::consts::TAU;

    p.circle_stroke(c, (r0 + r1) / 2.0, Stroke::new(r1 - r0, tint(theme::BORDER_SOFT, 0.6)));
    let mut a = 0.0f32;
    for slot in (0..5).rev() {
        if counts[slot] == 0 {
            continue;
        }
        // a sliver stays visible however small its share
        let share = (counts[slot] as f32 / total as f32 * std::f32::consts::TAU).max(0.035);
        let (from, to) = (a, (a + share).min(std::f32::consts::TAU));
        a = to;
        if from >= sweep {
            continue;
        }
        let to = to.min(sweep);
        let over = hover.is_some_and(|h| {
            let d = h - c;
            let ang = (d.x.atan2(-d.y) + std::f32::consts::TAU) % std::f32::consts::TAU;
            d.length() >= r0 - 2.0 && d.length() <= r1 + 6.0 && ang >= from && ang < to
        });
        let dim = any_on && !on[slot];
        let color = if dim { tint(theme::STATE[slot], 0.28) } else { theme::STATE[slot] };
        let lift = if over { 5.0 } else { 0.0 };
        if slot == 4 && !dim {
            let mid = (from + to) / 2.0 - std::f32::consts::FRAC_PI_2;
            fx::glow_disc(&p, c + vec2(mid.cos(), mid.sin()) * (r0 + r1) / 2.0, r1 * 0.55, tint(theme::EMBER, 0.14 + if pace.alive { 0.08 * fx::pulse(pace.time, 2.8) } else { 0.0 }));
        }
        ring_piece(&p, c, r0, r1 + lift, from, to, color);
        if over && ui.input(|i| i.pointer.primary_clicked()) {
            picked = Some(Pick::State(slot));
        }
    }
    // the middle: what a hunt flagged
    let flagged = counts[3] + counts[4];
    text(&p, c - vec2(0.0, 7.0), Align2::CENTER_CENTER, thousands((flagged as f32 * fx::ease(pace.grow)).round() as u64), (r0 * 0.52).clamp(15.0, 30.0), theme::TEXT);
    text(&p, c + vec2(0.0, r0 * 0.36), Align2::CENTER_CENTER, "flagged", 10.5, theme::DIM);

    // the legend
    let x = rect.left() + side + 14.0;
    let line = ((rect.height() - 4.0) / 5.0).min(24.0);
    let mut y = rect.center().y - line * 2.5;
    for slot in (0..5).rev() {
        let row = Rect::from_min_max(pos2(x, y), pos2(rect.right(), y + line));
        let resp = ui.interact(row, ui.scope_id().with(("state_legend", slot)), Sense::click());
        let dim = any_on && !on[slot];
        if resp.hovered() {
            p.rect_filled(row.expand2(vec2(4.0, 0.0)), 5, tint(theme::STATE[slot], 0.12));
        }
        p.circle_filled(pos2(x + 5.0, row.center().y), 4.5, if dim { tint(theme::STATE[slot], 0.3) } else { theme::STATE[slot] });
        clipped(&p, row, pos2(x + 16.0, row.center().y), Align2::LEFT_CENTER, theme::state_label(slot), 12.0, if dim { theme::FAINT } else { theme::TEXT });
        text(&p, pos2(rect.right(), row.center().y), Align2::RIGHT_CENTER, thousands(counts[slot] as u64), 12.0, if dim { theme::FAINT } else { theme::DIM });
        if resp.clicked() {
            picked = Some(Pick::State(slot));
        }
        y += line;
    }
    picked
}

// ───────────────────────────── named bars ─────────────────────────────

/// Hosts or techniques: a bar each, stacked by state, what a hunt flagged first.
pub fn named_bars(ui: &mut Ui, rect: Rect, items: &[Named], selected: Option<&str>, host: bool, pace: Pace) -> Option<Pick> {
    if items.is_empty() {
        empty(ui, rect, "no rows");
        return None;
    }
    let p = ui.painter().clone();
    let line = 24.0f32;
    let fit = ((rect.height() / line).floor() as usize).max(1);
    let shown = &items[..items.len().min(fit)];
    let max = shown.iter().map(|x| x.1.iter().sum::<u32>()).max().unwrap_or(1).max(1) as f32;
    let name_w = (rect.width() * 0.42).min(210.0);
    let mut picked = None;
    for (i, (name, b)) in shown.iter().enumerate() {
        let row = Rect::from_min_max(pos2(rect.left(), rect.top() + line * i as f32), pos2(rect.right(), rect.top() + line * (i + 1) as f32));
        let resp = ui.interact(row, ui.scope_id().with(("bar", host, i)), Sense::click());
        let total: u32 = b.iter().sum();
        let is_selected = selected == Some(name.as_str());
        if resp.hovered() || is_selected {
            p.rect_filled(row.expand2(vec2(5.0, -1.0)), 5, tint(theme::ACCENT, if is_selected { 0.14 } else { 0.07 }));
        }
        let flagged = b[3] + b[4];
        clipped(&p, Rect::from_min_max(row.min, pos2(row.left() + name_w - 8.0, row.max.y)), pos2(row.left(), row.center().y), Align2::LEFT_CENTER, name, 12.0, if flagged > 0 { theme::TEXT } else { theme::DIM });
        let track = Rect::from_min_max(pos2(row.left() + name_w, row.center().y - 4.0), pos2(row.right() - 46.0, row.center().y + 4.0));
        p.rect_filled(track, 4, tint(theme::BORDER_SOFT, 0.7));
        let g = fx::ease((pace.grow * 1.5 - i as f32 * 0.05).clamp(0.0, 1.0));
        let full = track.width() * (total as f32 / max).sqrt() * g;
        let mut x = track.left();
        for slot in (0..5).rev() {
            if b[slot] == 0 {
                continue;
            }
            // what was flagged is never thinner than it can be seen
            let w = (full * b[slot] as f32 / total as f32).max(if slot >= 3 { 3.0 * g } else { 0.0 });
            p.rect_filled(Rect::from_min_max(pos2(x, track.top()), pos2((x + w).min(track.right()), track.bottom())), 4, theme::STATE[slot]);
            x += w;
        }
        text(&p, pos2(row.right(), row.center().y), Align2::RIGHT_CENTER, thousands(total as u64), 11.5, theme::DIM);
        let clicked = resp.clicked();
        resp.on_hover_text(format!("{name}\n{} row(s): {} significant, {} candidate, {} habitual", total, b[4], b[3], b[0]));
        if clicked {
            picked = Some(if host { Pick::Host(name.clone()) } else { Pick::Technique(name.clone()) });
        }
    }
    if items.len() > shown.len() {
        text(&p, rect.right_bottom(), Align2::RIGHT_BOTTOM, format!("+{} more", items.len() - shown.len()), 10.5, theme::FAINT);
    }
    picked
}

// ───────────────────────────── hosts by techniques ─────────────────────────────

/// What a hunt flagged, host by technique: the darker the cell, the higher its score.
pub fn heatmap(ui: &mut Ui, rect: Rect, m: &Matrix, pace: Pace) -> Option<Pick> {
    if m.hosts.is_empty() || m.techniques.is_empty() {
        empty(ui, rect, "nothing flagged in the rows shown");
        return None;
    }
    let p = ui.painter().clone();
    let name_w = (rect.width() * 0.2).clamp(70.0, 150.0);
    // the names of the columns lean up and to the right: room is kept for them
    let head_h = 86.0f32;
    let grid = Rect::from_min_max(rect.left_top() + vec2(name_w, head_h), rect.right_bottom() - vec2(84.0, 0.0));
    let cw = (grid.width() / m.techniques.len() as f32).min(74.0);
    let ch = (grid.height() / m.hosts.len() as f32).min(30.0);
    let mut picked = None;
    for (k, t) in m.techniques.iter().enumerate() {
        let at = pos2(grid.left() + cw * (k as f32 + 0.5) - 4.0, grid.top() - 8.0);
        let galley = p.layout_no_wrap(shorten(t, 19), theme::font(10.5), theme::DIM);
        let shape = egui::epaint::TextShape::new(at, galley, theme::DIM).with_angle(-0.7);
        p.with_clip_rect(rect.expand(6.0)).add(shape);
    }
    for (h, host) in m.hosts.iter().enumerate() {
        let y = grid.top() + ch * h as f32;
        clipped(&p, Rect::from_min_max(pos2(rect.left(), y), pos2(grid.left() - 6.0, y + ch)), pos2(rect.left(), y + ch / 2.0), Align2::LEFT_CENTER, host, 11.5, theme::TEXT);
        for (k, technique) in m.techniques.iter().enumerate() {
            let cell = Rect::from_min_size(pos2(grid.left() + cw * k as f32, y), vec2(cw, ch)).shrink(2.0);
            let (n, score) = m.cells[h][k];
            let g = fx::ease((pace.grow * 1.8 - (h + k) as f32 * 0.06).clamp(0.0, 1.0));
            if n == 0 {
                p.rect_filled(cell, 4, tint(theme::BORDER_SOFT, 0.45));
                continue;
            }
            let c = theme::heat(score as f32);
            let resp = ui.interact(cell, ui.scope_id().with(("cell", h, k)), Sense::click());
            if score >= 30 && pace.alive {
                fx::glow_disc(&p, cell.center(), cw.max(ch) * 0.8, tint(c, 0.10 + 0.08 * fx::pulse(pace.time + (h * 3 + k) as f64 * 0.4, 3.0)));
            }
            p.rect_filled(cell.shrink(cell.width().min(cell.height()) * 0.5 * (1.0 - g)), 4, tint(c, 0.30 + 0.70 * (score as f32 / 60.0).min(1.0)));
            if resp.hovered() {
                p.rect_stroke(cell, 4, Stroke::new(1.5, Color32::WHITE), egui::StrokeKind::Outside);
            }
            if g > 0.9 {
                text(&p, cell.center(), Align2::CENTER_CENTER, n, 11.0, if score >= 20 { theme::BG_DEEP } else { theme::TEXT });
            }
            let clicked = resp.clicked();
            resp.on_hover_text(format!("{host} · {technique}\n{n} flagged row(s), highest score {score}"));
            if clicked {
                picked = Some(Pick::Cell(host.clone(), technique.clone()));
            }
        }
    }
    picked
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max - 1).collect::<String>())
    }
}

// ───────────────────────────── scores ─────────────────────────────

/// What a hunt flagged, by score: ten bars, each the colour of its score. A
/// click on one keeps the rows of its scores (`kept`: the scores kept now).
pub fn score_bars(ui: &mut Ui, rect: Rect, bins: [u32; 10], kept: Option<(u8, u8)>, pace: Pace) -> Option<Pick> {
    let max = bins.iter().copied().max().unwrap_or(0);
    if max == 0 {
        empty(ui, rect, "nothing flagged in the rows shown");
        return None;
    }
    let mut picked = None;
    let p = ui.painter().clone();
    let plot = Rect::from_min_max(rect.left_top() + vec2(0.0, 12.0), rect.right_bottom() - vec2(0.0, 18.0));
    let bw = plot.width() / 10.0;
    p.line_segment([plot.left_bottom(), plot.right_bottom()], Stroke::new(1.0, theme::BORDER));
    for (i, &n) in bins.iter().enumerate() {
        let x = plot.left() + bw * i as f32;
        text(&p, pos2(x + bw / 2.0, plot.bottom() + 4.0), Align2::CENTER_TOP, i * 10, 10.0, theme::FAINT);
        if n == 0 {
            continue;
        }
        let g = fx::ease((pace.grow * 1.5 - i as f32 * 0.05).clamp(0.0, 1.0));
        let hgt = ((n as f32 / max as f32).sqrt() * plot.height() * g).max(3.0 * g);
        let bar = Rect::from_min_max(pos2(x + 3.0, plot.bottom() - hgt), pos2(x + bw - 3.0, plot.bottom()));
        let c = theme::heat(i as f32 * 10.0 + 5.0);
        fx::vertical_gradient(&p, bar, c, tint(c, 0.35));
        if g > 0.9 {
            text(&p, pos2(bar.center().x, bar.top() - 2.0), Align2::CENTER_BOTTOM, n, 10.5, theme::DIM);
        }
        let (lo, hi) = ((i * 10) as u8, if i == 9 { 100u8 } else { (i * 10 + 9) as u8 });
        let column = Rect::from_min_max(pos2(x, plot.top()), pos2(x + bw, plot.bottom()));
        let resp = ui.interact(column, ui.scope_id().with(("score", i)), Sense::click());
        if resp.hovered() || kept == Some((lo, hi)) {
            p.rect_stroke(bar.expand(2.0), 3, Stroke::new(1.0, tint(theme::TEXT, if kept == Some((lo, hi)) { 0.9 } else { 0.5 })), egui::StrokeKind::Outside);
        }
        if resp.clicked() {
            picked = Some(Pick::Score(lo, hi));
        }
        resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(format!(
            "score {lo} to {hi}: {n} row(s) flagged\none normal row in {} shows this much\nclick: only the rows of these scores",
            thousands(huntscale::score::one_in(i as u32 * 10))
        ));
    }
    picked
}

// ───────────────────────────── the week ─────────────────────────────

/// When persistence is written: a dot per hour of each day of the week (UTC).
/// A click on one keeps the rows written then (`kept`: the hour kept now).
pub fn week(ui: &mut Ui, rect: Rect, w: &[[u32; 24]; 7], kept: Option<(u8, u8)>, pace: Pace) -> Option<Pick> {
    let max = w.iter().flatten().copied().max().unwrap_or(0);
    if max == 0 {
        empty(ui, rect, "the rows shown have no date");
        return None;
    }
    let mut picked = None;
    let p = ui.painter().clone();
    let grid = Rect::from_min_max(rect.left_top() + vec2(30.0, 0.0), rect.right_bottom() - vec2(0.0, 16.0));
    let (cw, ch) = (grid.width() / 24.0, grid.height() / 7.0);
    let r_max = (cw.min(ch) * 0.46).min(11.0);
    for (d, name) in ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].iter().enumerate() {
        text(&p, pos2(rect.left(), grid.top() + ch * (d as f32 + 0.5)), Align2::LEFT_CENTER, name, 10.5, if d >= 5 { theme::AMBER } else { theme::FAINT });
    }
    for hour in (0..24).step_by(3) {
        text(&p, pos2(grid.left() + cw * (hour as f32 + 0.5), grid.bottom() + 3.0), Align2::CENTER_TOP, format!("{hour:02}"), 10.0, theme::FAINT);
    }
    for (d, day) in w.iter().enumerate() {
        for (hour, &n) in day.iter().enumerate() {
            let c = pos2(grid.left() + cw * (hour as f32 + 0.5), grid.top() + ch * (d as f32 + 0.5));
            if n == 0 {
                p.circle_filled(c, 1.2, tint(theme::BORDER, 0.8));
                continue;
            }
            let share = (n as f32 / max as f32).sqrt();
            let g = fx::ease((pace.grow * 1.6 - (d * 24 + hour) as f32 / 168.0 * 0.6).clamp(0.0, 1.0));
            // nights and weekends are where a write is worth a second look
            let odd = d >= 5 || !(7..20).contains(&hour);
            let color = if odd { theme::AMBER } else { theme::ACCENT };
            let r = (2.0 + (r_max - 2.0) * share) * g;
            fx::glow_disc(&p, c, r * 2.1, tint(color, 0.16));
            p.circle_filled(c, r, tint(color, 0.45 + 0.55 * share));
            let resp = ui.interact(Rect::from_center_size(c, vec2(cw, ch)), ui.scope_id().with(("week", d, hour)), Sense::click());
            let is_kept = kept == Some((d as u8, hour as u8));
            if resp.hovered() || is_kept {
                p.circle_stroke(c, r + 3.0, Stroke::new(1.0, tint(theme::TEXT, if is_kept { 0.9 } else { 0.5 })));
            }
            if resp.clicked() {
                picked = Some(Pick::Hour(d as u8, hour as u8));
            }
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(format!("{} {hour:02}:00 UTC: {n} row(s)\nclick: only the rows written then", ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"][d]));
        }
    }
    picked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_names_as_the_charts_write_them() {
        assert_eq!((thousands(0), thousands(999), thousands(1000), thousands(1234567)), ("0".to_string(), "999".to_string(), "1,000".to_string(), "1,234,567".to_string()));
        assert_eq!(shorten("registry run key", 22), "registry run key");
        assert_eq!(shorten("scheduled task with a very long name", 10), "scheduled…");
        assert_eq!(shorten("ñandú ñandú ñandú", 6).chars().count(), 6);
    }
}
