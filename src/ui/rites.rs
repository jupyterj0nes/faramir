//! What the window shows while faramir works: the raw bytes of a disk being
//! carved, the rows of the case being hunted, and what the hunt found. Like
//! everything that moves here, each is a function of the clock alone.

use egui::{pos2, vec2, Align2, Color32, Painter, Pos2, Rect, Shape, Stroke};

use super::fx;
use super::theme::{self, tint};

/// The title of a rite and the line under it, at the top of `rect`.
fn title(p: &Painter, rect: Rect, name: &str, about: &str, color: Color32, fade: f32) -> f32 {
    let spaced: String = name.chars().flat_map(|c| [c, ' ']).collect();
    let y = rect.top() + 26.0;
    p.text(pos2(rect.center().x, y), Align2::CENTER_CENTER, spaced.trim_end(), theme::display(19.0), tint(color, fade));
    fx::flourish(p, pos2(rect.center().x, y + 19.0), 130.0, tint(theme::GOLD, fade));
    p.with_clip_rect(rect).text(pos2(rect.center().x, y + 37.0), Align2::CENTER_CENTER, about, theme::font(12.5), tint(theme::DIM, fade));
    y + 54.0
}

/// A cell of a honeycomb: a hive is made of them.
fn hexagon(p: &Painter, c: Pos2, r: f32, fill: Color32, edge: Color32) {
    let points: Vec<Pos2> = (0..6).map(|k| c + vec2((k as f32 * std::f32::consts::FRAC_PI_3).cos(), (k as f32 * std::f32::consts::FRAC_PI_3).sin()) * r).collect();
    p.add(Shape::convex_polygon(points, fill, Stroke::new(1.0, edge)));
}

/// Carving: the disk as its blocks, a blade of light going over them, and the
/// pieces of a hive it turns up rising to the honeycomb they are put back in.
pub fn carving(p: &Painter, rect: Rect, time: f64, what: &str, alive: bool, fade: f32) {
    let time = if alive { time } else { 2.3 };
    let compact = rect.height() < 230.0;
    let top = if compact { rect.top() + 8.0 } else { title(p, rect, "CARVING", what, theme::GOLD, fade) };
    if compact {
        p.with_clip_rect(rect).text(pos2(rect.left() + 18.0, rect.top() + 17.0), Align2::LEFT_CENTER, format!("CARVING  ·  {what}"), theme::display(11.5), tint(theme::GOLD, fade));
    }
    // the honeycomb the pieces go to, over the middle of the disk
    let comb_h = if compact { 0.0 } else { 78.0 };
    let comb = pos2(rect.center().x, top + comb_h * 0.5 + 4.0);
    let cell = 13.0f32;
    let grid = Rect::from_min_max(pos2(rect.left() + 26.0, top + comb_h + if compact { 20.0 } else { 18.0 }), pos2(rect.right() - 26.0, rect.bottom() - 16.0));
    if grid.width() < 80.0 || grid.height() < 26.0 {
        return;
    }
    let cols = ((grid.width() / cell) as u32).clamp(8, 96);
    let rows = ((grid.height() / cell) as u32).clamp(2, 14);
    let step = vec2(grid.width() / cols as f32, (grid.height() / rows as f32).min(cell * 1.15));
    let grid = Rect::from_min_size(grid.min, vec2(grid.width(), step.y * rows as f32));
    let period = 5.2f64;
    let pass = (time / period) as u32;
    let u = ((time / period) % 1.0) as f32;
    let blade = u * (cols as f32 + 10.0) - 2.0;
    let mut arriving = 0.0f32;
    for c in 0..cols {
        for r in 0..rows {
            let i = c * 31 + r;
            let at = pos2(grid.left() + (c as f32 + 0.5) * step.x, grid.top() + (r as f32 + 0.5) * step.y);
            let body = Rect::from_center_size(at, vec2(step.x - 2.5, step.y - 2.5));
            // what was on the disk: blocks in use and blocks nobody owns
            let used = fx::noise(i, 7) > 0.34;
            let behind = blade - c as f32;
            let mut color = tint(if used { theme::MOSS } else { theme::BORDER }, (0.16 + 0.22 * fx::noise(i, 11)) * fade);
            if (0.0..9.0).contains(&behind) {
                color = theme::mix(color, tint(theme::ACCENT, fade), (1.0 - behind / 9.0) * 0.8);
            }
            let found = fx::noise(i, 100 + pass) < 0.03 && behind > 0.0;
            if found {
                let since = behind / (cols as f32 + 10.0) * period as f32;
                let glow = (1.0 - (since / 2.6)).clamp(0.25, 1.0);
                color = tint(theme::GOLD, glow * fade);
                fx::glow_disc(p, at, 13.0, tint(theme::GOLD, 0.22 * glow * fade));
                // the piece leaves its block for the honeycomb
                if !compact && since < 1.1 {
                    let k = fx::ease(since / 1.1);
                    let head = at + (comb - at) * k;
                    fx::streak(p, at + (comb - at) * (k - 0.22).max(0.0), head, 2.4, tint(theme::GOLD, 0.9 * (1.0 - k * 0.5) * fade));
                    arriving = arriving.max(k * (1.0 - (since - 0.9).max(0.0) * 5.0));
                }
            }
            p.rect_filled(body, 2, color);
        }
    }
    // the blade
    let x = grid.left() + blade * step.x;
    if x > grid.left() - 4.0 && x < grid.right() + 4.0 {
        let line = Rect::from_min_max(pos2(x - 1.0, grid.top() - 7.0), pos2(x + 1.0, grid.bottom() + 7.0));
        fx::glow_ellipse(p, line.center(), 20.0, grid.height() * 0.62, tint(theme::ACCENT, 0.16 * fade));
        p.rect_filled(line, 1, tint(theme::MOON, 0.95 * fade));
    }
    if !compact {
        let lit = 0.35 + 0.65 * arriving.clamp(0.0, 1.0);
        fx::glow_disc(p, comb, 52.0, tint(theme::GOLD, 0.10 * lit * fade));
        let r = 12.0f32;
        for (k, at) in [(0.0, 0.0), (1.5, 0.87), (1.5, -0.87), (-1.5, 0.87), (-1.5, -0.87), (0.0, 1.74), (0.0, -1.74)].into_iter().enumerate() {
            let beat = if alive { fx::pulse(time + k as f64 * 0.37, 2.4) } else { 0.5 };
            hexagon(p, comb + vec2(at.0, at.1) * r, r - 1.5, tint(theme::GOLD, (0.08 + 0.16 * beat * lit) * fade), tint(theme::GOLD, (0.45 + 0.4 * lit) * fade));
        }
    }
}

/// Where a mark of the hunt is, in a field `rect`.
fn spot(rect: Rect, i: u32, salt: u32) -> Pos2 {
    pos2(rect.left() + rect.width() * (0.06 + 0.88 * fx::noise(i, salt)), rect.top() + rect.height() * (0.08 + 0.84 * fx::noise(i, salt + 1)))
}

/// The ring of a sight: a circle, four ticks and a point.
fn sight(p: &Painter, c: Pos2, r: f32, color: Color32, turn: f32) {
    p.circle_stroke(c, r, Stroke::new(1.6, color));
    p.circle_stroke(c, r * 0.55, Stroke::new(1.0, tint(color, 0.45)));
    for k in 0..4 {
        let a = turn + k as f32 * std::f32::consts::FRAC_PI_2;
        let d = vec2(a.cos(), a.sin());
        p.line_segment([c + d * r * 0.78, c + d * r * 1.32], Stroke::new(1.6, color));
    }
    p.circle_filled(c, 1.8, color);
}

/// Hunting: the rows of the case as lights in the dark, a sight going from one
/// to the next, and an arrow loosed at each one it settles on.
pub fn hunting(p: &Painter, rect: Rect, time: f64, about: &str, alive: bool, fade: f32) {
    let time = if alive { time } else { 3.1 };
    let top = title(p, rect, "HUNTING", about, theme::ACCENT, fade);
    let field = Rect::from_min_max(pos2(rect.left() + 30.0, top + 8.0), pos2(rect.right() - 30.0, rect.bottom() - 22.0));
    if field.width() < 120.0 || field.height() < 60.0 {
        return;
    }
    const PREY: u32 = 7;
    let leg = 0.95f64;
    let round = (time / (leg * PREY as f64)) as u32;
    let within = time % (leg * PREY as f64);
    let at_leg = (within / leg) as u32;
    let k = ((within % leg) / leg) as f32;
    let salt = 40 + round * 13;
    // the rows nobody looks at twice
    let many = ((field.width() * field.height() / 2400.0) as u32).clamp(60, 520);
    for i in 0..many {
        let c = spot(field, i, 3);
        let twinkle = if alive { 0.55 + 0.45 * fx::pulse(time + fx::noise(i, 5) as f64 * 6.0, 2.0 + fx::noise(i, 6) as f64 * 3.0) } else { 0.8 };
        p.circle_filled(c, 1.3 + 1.6 * fx::noise(i, 9), tint(theme::mix(theme::MOSS, theme::ACCENT, fx::noise(i, 4) * 0.6), (0.35 + 0.45 * twinkle) * fade));
    }
    let prey = |n: u32| spot(field, n, salt);
    let bow = pos2(field.left() - 6.0, field.bottom() - field.height() * 0.18);
    // the ones already struck in this round, and the path from each to the next
    for n in 1..at_leg {
        p.line_segment([prey(n - 1), prey(n)], Stroke::new(1.0, tint(theme::GOLD, 0.30 * fade)));
    }
    for n in 0..at_leg {
        let c = prey(n);
        let ember = if n % 3 == 0 { theme::AMBER } else { theme::EMBER };
        fx::glow_disc(p, c, 20.0, tint(ember, 0.22 * fade));
        p.circle_filled(c, 4.2, tint(ember, fade));
        p.circle_stroke(c, 8.5, Stroke::new(1.0, tint(ember, 0.5 * fade)));
    }
    // the sight goes to the next one, settles, and the arrow is loosed
    let from = if at_leg == 0 { field.center() } else { prey(at_leg - 1) };
    let to = prey(at_leg);
    let moving = fx::ease((k / 0.58).min(1.0));
    let c = from + (to - from) * moving;
    let settled = ((k - 0.58) / 0.42).clamp(0.0, 1.0);
    let r = 30.0 - 9.0 * fx::ease((settled * 2.5).min(1.0));
    sight(p, c, r, tint(theme::mix(theme::MOON, theme::EMBER, settled), fade), (time * 0.9) as f32 * (1.0 - settled));
    fx::glow_disc(p, c, r * 2.1, tint(theme::ACCENT, 0.07 * fade));
    if settled > 0.12 {
        let flight = fx::ease(((settled - 0.12) / 0.5).min(1.0));
        let head = bow + (to - bow) * flight;
        if flight < 1.0 {
            fx::streak(p, bow + (to - bow) * (flight - 0.3).max(0.0), head, 3.0, tint(theme::MOON, 0.95 * fade));
        } else {
            let after = ((settled - 0.62) / 0.38).clamp(0.0, 1.0);
            p.circle_stroke(to, 6.0 + 30.0 * after, Stroke::new(2.0, tint(theme::EMBER, (1.0 - after) * fade)));
            p.circle_filled(to, 4.6, tint(theme::EMBER, fade));
            fx::glow_disc(p, to, 30.0, tint(theme::EMBER, 0.3 * (1.0 - after * 0.6) * fade));
        }
    }
}

/// What the hunt found, said large for a moment: `since` seconds ago.
pub fn found(p: &Painter, rect: Rect, since: f32, significant: u64, candidate: u64, rows: u64, alive: bool) {
    let fade = (since / 0.25).min(1.0) * ((FOUND_SECONDS - since) / 0.7).clamp(0.0, 1.0);
    let c = rect.center();
    let color = if significant > 0 { theme::EMBER } else if candidate > 0 { theme::AMBER } else { theme::ACCENT };
    p.rect_filled(rect, 0, tint(theme::BG_DEEP, 0.80 * fade));
    if alive {
        for k in 0..3 {
            let u = ((since * 0.55 + k as f32 / 3.0) % 1.0).clamp(0.0, 1.0);
            p.circle_stroke(c, 60.0 + 260.0 * u, Stroke::new(2.0, tint(color, (1.0 - u) * 0.5 * fade)));
        }
    }
    fx::glow_disc(p, c, 230.0, tint(color, 0.12 * fade));
    let grown = fx::ease((since / 0.9).min(1.0)) as f64;
    let flagged = significant + candidate;
    let (big, line) = if flagged == 0 {
        ("nothing flagged".to_string(), "the hunt found no row that stands out".to_string())
    } else if significant > 0 {
        (super::charts::thousands((significant as f64 * grown).round() as u64), format!("significant{}", if candidate > 0 { format!("  ·  {} candidate", super::charts::thousands(candidate)) } else { String::new() }))
    } else {
        (super::charts::thousands((candidate as f64 * grown).round() as u64), "candidate, none significant".to_string())
    };
    p.text(c - vec2(0.0, 26.0), Align2::CENTER_CENTER, big, theme::display(if flagged == 0 { 34.0 } else { 76.0 }), tint(color, fade));
    p.text(c + vec2(0.0, 34.0), Align2::CENTER_CENTER, line, theme::display(15.0), tint(theme::MOON, fade));
    fx::flourish(p, c + vec2(0.0, 58.0), 150.0, tint(theme::GOLD, fade));
    p.text(c + vec2(0.0, 80.0), Align2::CENTER_CENTER, format!("{} row(s) hunted", super::charts::thousands(rows)), theme::font(12.5), tint(theme::DIM, fade));
}

/// How long what the hunt found stays on the window.
pub const FOUND_SECONDS: f32 = 3.6;
