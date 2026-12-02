//! What moves and glows: the backdrop, the halo of a card, the ring of a
//! running job, the sweep of a line. All of it is a function of the clock,
//! nothing is remembered between frames.

use egui::{pos2, vec2, Color32, CornerRadius, Mesh, Painter, Pos2, Rect, Shape, Stroke};

use super::theme::{self, tint};

/// 0 to 1 and back, `period` seconds.
pub fn pulse(time: f64, period: f64) -> f32 {
    (0.5 - 0.5 * (time * std::f64::consts::TAU / period).cos()) as f32
}

/// A slow start and a slow end, 0 to 1.
pub fn ease(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// A number that is always the same for the same `i`, 0 to 1.
fn noise(i: u32, salt: u32) -> f32 {
    let mut x = i.wrapping_mul(0x9E37_79B1) ^ salt.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 15;
    x = x.wrapping_mul(0x2C1B_3C6D);
    x ^= x >> 12;
    x = x.wrapping_mul(0x297A_2D39);
    x ^= x >> 15;
    (x & 0xFFFF) as f32 / 65535.0
}

/// A rectangle filled with one colour at the top and another at the bottom.
pub fn vertical_gradient(painter: &Painter, rect: Rect, top: Color32, bottom: Color32) {
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), top);
    mesh.colored_vertex(rect.right_top(), top);
    mesh.colored_vertex(rect.right_bottom(), bottom);
    mesh.colored_vertex(rect.left_bottom(), bottom);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(Shape::mesh(mesh));
}

/// The same, left to right.
pub fn horizontal_gradient(painter: &Painter, rect: Rect, left: Color32, right: Color32) {
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), left);
    mesh.colored_vertex(rect.right_top(), right);
    mesh.colored_vertex(rect.right_bottom(), right);
    mesh.colored_vertex(rect.left_bottom(), left);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(Shape::mesh(mesh));
}

/// A soft disc of light: bright at the centre, nothing at the rim.
pub fn glow_disc(painter: &Painter, center: Pos2, radius: f32, color: Color32) {
    const N: u32 = 28;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, color);
    for i in 0..=N {
        let a = i as f32 / N as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(center + vec2(a.cos(), a.sin()) * radius, Color32::TRANSPARENT);
    }
    for i in 1..=N {
        mesh.add_triangle(0, i, i + 1);
    }
    painter.add(Shape::mesh(mesh));
}

/// The backdrop of the window: dusk between trees. A deep gradient, two slow
/// lights, a far line of hills, and fireflies drifting up when `alive`.
pub fn backdrop(painter: &Painter, rect: Rect, time: f64, alive: bool) {
    vertical_gradient(painter, rect, theme::BG, theme::BG_DEEP);
    let t = if alive { time as f32 } else { 0.0 };
    // two lights that breathe, far behind everything
    let a = pos2(rect.left() + rect.width() * (0.22 + 0.03 * (t * 0.07).sin()), rect.top() + rect.height() * 0.18);
    let b = pos2(rect.right() - rect.width() * (0.16 + 0.03 * (t * 0.05).cos()), rect.bottom() - rect.height() * 0.22);
    glow_disc(painter, a, rect.width() * 0.42, tint(theme::ACCENT, 0.055 + 0.02 * (t * 0.31).sin()));
    glow_disc(painter, b, rect.width() * 0.36, tint(theme::STEEL, 0.05 + 0.02 * (t * 0.23).cos()));

    // hills: three ridges, the nearest darkest
    for (k, (base, amp, alpha)) in [(0.80f32, 0.035f32, 0.20f32), (0.87, 0.045, 0.32), (0.94, 0.03, 0.5)].into_iter().enumerate() {
        let mut mesh = Mesh::default();
        let steps = 48u32;
        let color = tint(theme::mix(theme::BG_DEEP, theme::MOSS, 0.22 - 0.06 * k as f32), alpha);
        for i in 0..=steps {
            let x = rect.left() + rect.width() * i as f32 / steps as f32;
            let u = i as f32 / steps as f32;
            let y = rect.top() + rect.height() * (base - amp * ((u * (5.0 + k as f32 * 2.3) + k as f32 * 1.7).sin() * 0.6 + (u * (11.0 + k as f32 * 3.1)).sin() * 0.4));
            mesh.colored_vertex(pos2(x, y), color);
            mesh.colored_vertex(pos2(x, rect.bottom()), color);
        }
        for i in 0..steps {
            let v = i * 2;
            mesh.add_triangle(v, v + 2, v + 1);
            mesh.add_triangle(v + 1, v + 2, v + 3);
        }
        painter.add(Shape::mesh(mesh));
    }

    if !alive {
        return;
    }
    // fireflies: each rises on its own column, sways, and blinks
    for i in 0..46u32 {
        let speed = 0.006 + 0.016 * noise(i, 1);
        let phase = noise(i, 2);
        let y01 = 1.0 - ((t * speed + phase) % 1.0);
        let sway = (t * (0.2 + 0.5 * noise(i, 3)) + phase * 9.0).sin() * 0.012;
        let p = pos2(rect.left() + rect.width() * (noise(i, 4) + sway), rect.top() + rect.height() * y01);
        let blink = 0.35 + 0.65 * pulse(time + (phase * 7.0) as f64, 2.4 + 3.0 * noise(i, 5) as f64);
        let fade = (y01 * 4.0).min(1.0) * ((1.0 - y01) * 6.0).min(1.0);
        let c = if noise(i, 6) > 0.8 { theme::AMBER } else { theme::ACCENT };
        let size = 0.9 + 1.5 * noise(i, 7);
        glow_disc(painter, p, size * 7.0, tint(c, 0.10 * blink * fade));
        painter.circle_filled(p, size, tint(c, 0.75 * blink * fade));
    }
}

/// A halo behind a rectangle: what makes a card or a row stand out.
pub fn halo(painter: &Painter, rect: Rect, radius: u8, color: Color32, strength: f32) {
    let shadow = egui::epaint::Shadow { offset: [0, 0], blur: 22, spread: 1, color: tint(color, 0.45 * strength) };
    painter.add(shadow.as_shape(rect, CornerRadius::same(radius)));
}

/// A card: a filled, rounded rectangle with a hairline, lit along its top edge.
pub fn card(painter: &Painter, rect: Rect, fill: Color32, edge: Color32) {
    let shadow = egui::epaint::Shadow { offset: [0, 6], blur: 18, spread: 0, color: Color32::from_black_alpha(110) };
    painter.add(shadow.as_shape(rect, CornerRadius::same(12)));
    painter.rect_filled(rect, 12, fill);
    painter.rect_stroke(rect, 12, Stroke::new(1.0, edge), egui::StrokeKind::Inside);
    let top = Rect::from_min_max(pos2(rect.left() + 14.0, rect.top()), pos2(rect.right() - 14.0, rect.top() + 1.0));
    let mid = top.center().x;
    horizontal_gradient(painter, Rect::from_min_max(top.min, pos2(mid, top.max.y)), Color32::TRANSPARENT, tint(theme::SILVER, 0.22));
    horizontal_gradient(painter, Rect::from_min_max(pos2(mid, top.min.y), top.max), tint(theme::SILVER, 0.22), Color32::TRANSPARENT);
}

/// An arc of a ring, from `from` to `to` (radians, 0 at the top, clockwise).
pub fn arc(painter: &Painter, center: Pos2, radius: f32, from: f32, to: f32, stroke: Stroke) {
    let n = (((to - from).abs() / 0.12).ceil() as usize).max(2);
    let points: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = from + (to - from) * i as f32 / n as f32 - std::f32::consts::FRAC_PI_2;
            center + vec2(a.cos(), a.sin()) * radius
        })
        .collect();
    painter.add(Shape::line(points, stroke));
}

/// A ring that turns: something is being read.
pub fn spinner(painter: &Painter, center: Pos2, radius: f32, time: f64, color: Color32) {
    painter.circle_stroke(center, radius, Stroke::new(2.0, tint(color, 0.18)));
    let a = (time * 4.2) as f32;
    let len = 1.2 + 0.9 * pulse(time, 1.3);
    arc(painter, center, radius, a, a + len, Stroke::new(2.4, color));
}

/// A light that runs along a line, left to right, every `period` seconds.
pub fn sweep(painter: &Painter, rect: Rect, time: f64, period: f64, color: Color32) {
    let u = ((time / period) % 1.0) as f32;
    let w = rect.width() * 0.28;
    let x = rect.left() - w + (rect.width() + w * 2.0) * u;
    let p = painter.with_clip_rect(rect);
    horizontal_gradient(&p, Rect::from_min_max(pos2(x - w, rect.top()), pos2(x, rect.bottom())), Color32::TRANSPARENT, color);
    horizontal_gradient(&p, Rect::from_min_max(pos2(x, rect.top()), pos2(x + w, rect.bottom())), color, Color32::TRANSPARENT);
}

/// The mark of the tool: an arrow in flight, drawn, not a picture.
pub fn arrow_mark(painter: &Painter, center: Pos2, size: f32, color: Color32, time: f64, alive: bool) {
    let lift = if alive { (time * 1.1).sin() as f32 * size * 0.03 } else { 0.0 };
    let dir = vec2(0.94, -0.34);
    let side = vec2(0.34, 0.94);
    let c = center + vec2(0.0, lift);
    let tip = c + dir * size * 0.5;
    let tail = c - dir * size * 0.5;
    glow_disc(painter, tip, size * 0.55, tint(color, 0.16));
    painter.line_segment([tail, tip], Stroke::new(size * 0.07, color));
    // the head
    painter.add(Shape::convex_polygon(vec![tip + dir * size * 0.08, tip - dir * size * 0.2 + side * size * 0.11, tip - dir * size * 0.2 - side * size * 0.11], color, Stroke::NONE));
    // the fletching
    for k in 0..3 {
        let at = tail + dir * size * (0.04 + 0.075 * k as f32);
        painter.line_segment([at, at - dir * size * 0.11 + side * size * 0.12], Stroke::new(size * 0.045, tint(color, 0.85)));
        painter.line_segment([at, at - dir * size * 0.11 - side * size * 0.12], Stroke::new(size * 0.045, tint(color, 0.85)));
    }
}

/// A dashed, rounded outline whose dashes walk: where evidence is dropped.
pub fn marching_border(painter: &Painter, rect: Rect, time: f64, color: Color32, width: f32) {
    let dash = 14.0f32;
    let gap = 9.0f32;
    let period = dash + gap;
    let shift = ((time * 26.0) % period as f64) as f32;
    let corners = [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom(), rect.left_top()];
    let mut walked = -shift;
    for pair in corners.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let len = (b - a).length();
        let d = (b - a) / len;
        let mut s = -((walked % period) + period) % period;
        while s < len {
            let from = s.max(0.0);
            let to = (s + dash).min(len);
            if to > from {
                painter.line_segment([a + d * from, a + d * to], Stroke::new(width, color));
            }
            s += period;
        }
        walked += len;
    }
}
