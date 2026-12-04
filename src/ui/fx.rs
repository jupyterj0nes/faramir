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
pub(crate) fn noise(i: u32, salt: u32) -> f32 {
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

/// The same, an ellipse: mist, lying along the ground.
pub fn glow_ellipse(painter: &Painter, center: Pos2, rx: f32, ry: f32, color: Color32) {
    const N: u32 = 28;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, color);
    for i in 0..=N {
        let a = i as f32 / N as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(center + vec2(a.cos() * rx, a.sin() * ry), Color32::TRANSPARENT);
    }
    for i in 1..=N {
        mesh.add_triangle(0, i, i + 1);
    }
    painter.add(Shape::mesh(mesh));
}

/// A line of light that is nothing at its tail and `color` at its head.
pub fn streak(painter: &Painter, tail: Pos2, head: Pos2, width: f32, color: Color32) {
    let d = head - tail;
    let len = d.length();
    if len < 0.5 {
        return;
    }
    let n = vec2(-d.y, d.x) / len * width * 0.5;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(tail + n * 0.2, Color32::TRANSPARENT);
    mesh.colored_vertex(tail - n * 0.2, Color32::TRANSPARENT);
    mesh.colored_vertex(head - n, color);
    mesh.colored_vertex(head + n, color);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(Shape::mesh(mesh));
    painter.circle_filled(head, width * 0.75, color);
}

/// A small diamond: the stop of an ornament.
pub fn diamond(painter: &Painter, c: Pos2, r: f32, color: Color32) {
    painter.add(Shape::convex_polygon(vec![c + vec2(0.0, -r), c + vec2(r, 0.0), c + vec2(0.0, r), c + vec2(-r, 0.0)], color, Stroke::NONE));
}

/// A rule with a diamond at its middle and two smaller beside it, fading to
/// nothing at both ends.
pub fn flourish(painter: &Painter, center: Pos2, half_width: f32, color: Color32) {
    let line = |from: f32, to: f32, a: Color32, b: Color32| {
        horizontal_gradient(painter, Rect::from_min_max(pos2(center.x + from, center.y - 0.5), pos2(center.x + to, center.y + 0.5)), a, b);
    };
    line(-half_width, -22.0, Color32::TRANSPARENT, tint(color, 0.7));
    line(22.0, half_width, tint(color, 0.7), Color32::TRANSPARENT);
    diamond(painter, center, 4.0, color);
    diamond(painter, center - vec2(13.0, 0.0), 2.0, tint(color, 0.7));
    diamond(painter, center + vec2(13.0, 0.0), 2.0, tint(color, 0.7));
}

/// A ring of marks around the mark of the tool, as on a compass: it turns
/// slowly one way, and a second ring of arcs the other.
pub fn compass(painter: &Painter, c: Pos2, r: f32, time: f64, alive: bool, color: Color32) {
    let turn = if alive { (time * 0.05) as f32 } else { 0.0 };
    const N: u32 = 72;
    for i in 0..N {
        let a = turn + i as f32 / N as f32 * std::f32::consts::TAU;
        let long = i % 6 == 0;
        let d = vec2(a.cos(), a.sin());
        painter.line_segment([c + d * r, c + d * (r + if long { 9.0 } else { 4.0 })], Stroke::new(1.0, tint(color, if long { 0.55 } else { 0.22 })));
    }
    for i in 0..4 {
        let a = turn + i as f32 * std::f32::consts::FRAC_PI_2;
        diamond(painter, c + vec2(a.cos(), a.sin()) * (r + 15.0), 2.6, tint(color, 0.75));
    }
    let back = if alive { -(time * 0.11) as f32 } else { 0.4 };
    for i in 0..3 {
        let from = back + i as f32 * std::f32::consts::TAU / 3.0;
        arc(painter, c, r + 24.0, from, from + 1.25, Stroke::new(1.0, tint(color, 0.28)));
    }
}

/// The moon as it is lit: the limb is a circle, the edge of the shadow an
/// ellipse (`phase` 0 is a half moon, towards 1 a thinner crescent).
fn crescent(painter: &Painter, c: Pos2, r: f32, tilt: f32, phase: f32, color: Color32) {
    const N: u32 = 44;
    let (sin, cos) = tilt.sin_cos();
    let at = |x: f32, y: f32| c + vec2(x * cos - y * sin, x * sin + y * cos) * r;
    let soft = 1.3 / r;
    let dim = theme::mix(color, theme::NIGHT, 0.42);
    let mut mesh = Mesh::default();
    for i in 0..=N {
        let phi = -std::f32::consts::FRAC_PI_2 + std::f32::consts::PI * i as f32 / N as f32;
        let (y, x) = phi.sin_cos();
        let edge = soft * x.max(0.0).sqrt();
        mesh.colored_vertex(at(x * (1.0 + soft), y * (1.0 + soft)), Color32::TRANSPARENT);
        mesh.colored_vertex(at(x, y), color);
        mesh.colored_vertex(at(x * phase, y), dim);
        mesh.colored_vertex(at(x * phase - edge, y), Color32::TRANSPARENT);
    }
    for i in 0..N {
        for j in 0..3 {
            let a = i * 4 + j;
            mesh.add_triangle(a, a + 4, a + 1);
            mesh.add_triangle(a + 1, a + 4, a + 5);
        }
    }
    painter.add(Shape::mesh(mesh));
}

/// The backdrop of the window: a wooded land under the moon. The night sky and
/// its stars, a crescent with its halo, ridge behind ridge with firs on the
/// nearer ones and mist lying between them, a far watchtower with its lamp,
/// and fireflies. When `alive` the stars twinkle, the mist drifts, the firs
/// sway, a light crosses the sky now and then, and what is near leans away
/// from the pointer more than what is far.
pub fn backdrop(painter: &Painter, rect: Rect, time: f64, alive: bool, pointer: Option<Pos2>) {
    let t = if alive { time as f32 } else { 0.0 };
    let lean = match pointer {
        Some(p) if alive => vec2(((p.x - rect.center().x) / rect.width() * 2.0).clamp(-1.0, 1.0), ((p.y - rect.center().y) / rect.height() * 2.0).clamp(-1.0, 1.0)),
        _ => egui::Vec2::ZERO,
    };
    let scale = (rect.height() / 940.0).clamp(0.6, 1.8);

    // the sky
    let mid = rect.top() + rect.height() * 0.58;
    vertical_gradient(painter, Rect::from_min_max(rect.min, pos2(rect.right(), mid)), theme::NIGHT, theme::BG);
    vertical_gradient(painter, Rect::from_min_max(pos2(rect.left(), mid), rect.max), theme::BG, theme::BG_DEEP);
    glow_disc(painter, pos2(rect.right() - rect.width() * 0.18, rect.bottom() - rect.height() * 0.2), rect.width() * 0.38, tint(theme::ACCENT, 0.04 + if alive { 0.012 * (t * 0.23).cos() } else { 0.0 }));

    // the stars
    for i in 0..150u32 {
        let p = pos2(rect.left() + rect.width() * noise(i, 11) - lean.x * 3.0, rect.top() + rect.height() * 0.74 * noise(i, 12).powf(1.5) - lean.y * 2.0);
        let bright = noise(i, 13) * noise(i, 13);
        let twinkle = if alive { 0.6 + 0.4 * (t * (0.5 + 2.4 * noise(i, 14)) + noise(i, 15) * std::f32::consts::TAU).sin() } else { 0.8 };
        let a = (0.14 + 0.6 * bright) * twinkle;
        let r = 0.55 + 1.0 * bright;
        painter.circle_filled(p, r, tint(theme::MOON, a));
        if bright > 0.84 {
            let arm = r * 3.6 * twinkle;
            let s = Stroke::new(0.7, tint(theme::MOON, a * 0.55));
            painter.line_segment([p - vec2(arm, 0.0), p + vec2(arm, 0.0)], s);
            painter.line_segment([p - vec2(0.0, arm), p + vec2(0.0, arm)], s);
            glow_disc(painter, p, 9.0, tint(theme::MOON, 0.07 * twinkle));
        }
    }

    // the moon
    let moon = pos2(rect.left() + rect.width() * 0.105 - lean.x * 7.0, rect.top() + rect.height() * 0.27 - lean.y * 4.0);
    let r = (rect.width().min(rect.height()) * 0.058).clamp(24.0, 66.0);
    let breath = if alive { pulse(time, 9.0) } else { 0.5 };
    glow_disc(painter, moon, r * 7.0, tint(theme::MOON, 0.035 + 0.014 * breath));
    glow_disc(painter, moon, r * 2.7, tint(theme::MOON, 0.07 + 0.03 * breath));
    painter.circle_filled(moon, r, theme::mix(theme::NIGHT, theme::MOON, 0.035));
    crescent(painter, moon, r, 0.62, 0.16, theme::MOON);

    // a light that crosses the sky, now and then
    if alive {
        const EVERY: f64 = 14.0;
        const LASTS: f32 = 1.1;
        let turn = (time / EVERY).floor();
        let into = (time - turn * EVERY) as f32;
        if into < LASTS {
            let i = turn as u32;
            let from = pos2(rect.left() + rect.width() * (0.25 + 0.55 * noise(i, 61)), rect.top() + rect.height() * (0.06 + 0.22 * noise(i, 62)));
            let dir = vec2(if noise(i, 63) > 0.5 { 0.93 } else { -0.93 }, 0.37);
            let len = rect.width() * 0.24;
            let u = ease(into / LASTS);
            let fade = (into / 0.15).min(1.0) * ((LASTS - into) / 0.45).min(1.0);
            streak(painter, from + dir * len * (u - 0.3).max(0.0), from + dir * len * u, 1.8, tint(theme::MOON, 0.85 * fade));
        }
    }

    // ridge behind ridge, the nearest darkest; firs on the nearer ones, mist between
    let wide = rect.expand2(vec2(48.0, 0.0));
    for (k, (base, amp, alpha, fir)) in [(0.745f32, 0.050f32, 0.30f32, 0.0f32), (0.82, 0.045, 0.50, 15.0), (0.89, 0.040, 0.78, 27.0), (0.955, 0.030, 0.96, 44.0)].into_iter().enumerate() {
        let kf = k as f32;
        let shift = vec2(-lean.x * (4.0 + 8.0 * kf), -lean.y * (1.0 + 2.0 * kf));
        let color = tint(theme::mix(theme::BG_DEEP, theme::MOSS, 0.30 - 0.085 * kf), alpha);
        let y_at = |x: f32| {
            let u = (x - wide.left()) / wide.width();
            rect.top() + rect.height() * (base - amp * ((u * (5.0 + kf * 2.3) + kf * 1.7).sin() * 0.6 + (u * (11.0 + kf * 3.1)).sin() * 0.4)) + shift.y
        };
        let mut mesh = Mesh::default();
        let steps = 56u32;
        for i in 0..=steps {
            let x = wide.left() + wide.width() * i as f32 / steps as f32;
            mesh.colored_vertex(pos2(x + shift.x, y_at(x)), color);
            mesh.colored_vertex(pos2(x + shift.x, rect.bottom()), color);
        }
        for i in 0..steps {
            let v = i * 2;
            mesh.add_triangle(v, v + 2, v + 1);
            mesh.add_triangle(v + 1, v + 2, v + 3);
        }
        if k == 0 {
            // the watchtower, far off, and its lamp
            let x = wide.left() + wide.width() * 0.865;
            let foot = pos2(x + shift.x, y_at(x) + 2.0);
            let (w, h) = (3.4 * scale, 36.0 * scale);
            let stone = theme::mix(theme::BG, theme::SILVER, 0.34);
            painter.rect_filled(Rect::from_min_max(foot + vec2(-w, -h), foot + vec2(w, 0.0)), 0, stone);
            painter.add(Shape::convex_polygon(vec![foot + vec2(-w * 1.5, -h), foot + vec2(w * 1.5, -h), foot + vec2(0.0, -h - 9.0 * scale)], stone, Stroke::NONE));
            let lamp = foot + vec2(0.0, -h * 0.78);
            let flicker = if alive { 0.7 + 0.3 * ((t * 3.1).sin() * (t * 1.3).cos()) } else { 0.8 };
            glow_disc(painter, lamp, 16.0 * scale, tint(theme::AMBER, 0.22 * flicker));
            painter.circle_filled(lamp, 1.3 * scale, tint(theme::AMBER, 0.95 * flicker));
        }
        if fir > 0.0 {
            let fir = fir * scale;
            let count = (wide.width() / (fir * 0.5)) as u32;
            let salt = 30 + k as u32 * 7;
            for j in 0..count {
                if noise(j, salt) < 0.22 {
                    continue;
                }
                let x = wide.left() + wide.width() * (j as f32 + 0.8 * noise(j, salt + 1)) / count as f32;
                let h = fir * (0.5 + 0.95 * noise(j, salt + 2));
                let w = h * 0.24;
                let foot = pos2(x + shift.x, y_at(x) + 3.0);
                let sway = if alive { (t * 0.7 + j as f32 * 1.9).sin() * h * 0.018 } else { 0.0 };
                // three tiers of boughs, the top one the narrowest
                for (top, bottom, half) in [(1.0f32, 0.52f32, 0.52f32), (0.74, 0.26, 0.78), (0.48, 0.0, 1.0)] {
                    let v = mesh.vertices.len() as u32;
                    mesh.colored_vertex(foot + vec2(sway * top, -h * top), color);
                    mesh.colored_vertex(foot + vec2(-w * half, -h * bottom), color);
                    mesh.colored_vertex(foot + vec2(w * half, -h * bottom), color);
                    mesh.add_triangle(v, v + 1, v + 2);
                }
            }
        }
        painter.add(Shape::mesh(mesh));
        // mist lying in front of this ridge
        for i in 0..2u32 {
            let i = k as u32 * 2 + i;
            let drift = if alive { t * (0.003 + 0.005 * noise(i, 21)) } else { 0.0 };
            let u = (noise(i, 22) + drift) % 1.4 - 0.2;
            let c = pos2(rect.left() + rect.width() * u + shift.x, rect.top() + rect.height() * (base + 0.035 + 0.03 * noise(i, 23)));
            glow_ellipse(painter, c, rect.width() * (0.26 + 0.2 * noise(i, 24)), rect.height() * 0.05, tint(theme::SILVER, 0.05));
        }
    }

    if !alive {
        return;
    }
    // fireflies among the trees: each rises on its own column, sways, and blinks
    for i in 0..40u32 {
        let speed = 0.006 + 0.016 * noise(i, 1);
        let phase = noise(i, 2);
        let y01 = 1.0 - ((t * speed + phase) % 1.0);
        let sway = (t * (0.2 + 0.5 * noise(i, 3)) + phase * 9.0).sin() * 0.012;
        let p = pos2(rect.left() + rect.width() * (noise(i, 4) + sway) - lean.x * 14.0, rect.top() + rect.height() * (0.42 + 0.58 * y01));
        let blink = 0.35 + 0.65 * pulse(time + (phase * 7.0) as f64, 2.4 + 3.0 * noise(i, 5) as f64);
        let fade = (y01 * 4.0).min(1.0) * ((1.0 - y01) * 6.0).min(1.0);
        let c = if noise(i, 6) > 0.75 { theme::AMBER } else { theme::ACCENT };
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
    diamond(painter, pos2(mid, rect.top() + 0.5), 3.0, tint(theme::GOLD, 0.8));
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
