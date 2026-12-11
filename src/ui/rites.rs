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
///
/// `far` is how far the carving really is, when the run has said it: the bar
/// and the line under the title are that, and nothing else here is.
pub fn carving(p: &Painter, rect: Rect, time: f64, what: &str, far: Option<&Carved>, alive: bool, fade: f32) {
    let time = if alive { time } else { 2.3 };
    let compact = rect.height() < 230.0;
    let mut top = if compact { rect.top() + 8.0 } else { title(p, rect, "CARVING", what, theme::GOLD, fade) };
    if compact {
        let said = match far {
            Some(far) => format!("CARVING  ·  {}  ·  {what}", carve_line(far)),
            None => format!("CARVING  ·  {what}"),
        };
        p.with_clip_rect(rect).text(pos2(rect.left() + 18.0, rect.top() + 17.0), Align2::LEFT_CENTER, said, theme::display(11.5), tint(theme::GOLD, fade));
    } else if let Some(far) = far {
        // how far it is: a bar, and in words under it
        let w = (rect.width() - 120.0).clamp(120.0, 520.0);
        let track = Rect::from_center_size(pos2(rect.center().x, top + 4.0), vec2(w, 6.0));
        p.rect_filled(track, 3, tint(theme::BORDER, fade));
        let done = Rect::from_min_size(track.min, vec2(w * far.share(), 6.0));
        if done.width() >= 1.0 {
            p.rect_filled(done, 3, tint(theme::GOLD, fade));
            fx::glow_disc(p, done.right_center(), 9.0, tint(theme::GOLD, 0.28 * fade));
        }
        p.with_clip_rect(rect).text(pos2(rect.center().x, top + 22.0), Align2::CENTER_CENTER, carve_line(far), theme::font(13.0), tint(theme::TEXT, fade));
        top += 40.0;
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
    p.text(c + vec2(0.0, 80.0), Align2::CENTER_CENTER, format!("{} hunted", super::views::plural(rows, "row")), theme::font(12.5), tint(theme::DIM, fade));
}

/// How long what the hunt found stays on the window.
pub const FOUND_SECONDS: f32 = 3.6;

// ───────────────────────────── the steps of a run ─────────────────────────────

/// The seconds the picture of the hunt stays on screen at the least.
pub(crate) const HUNT_SHOWN: f64 = 4.5;

/// Where a run is, from what it says as it goes: which picture the window owes.
/// One step hands over to the next with nothing in between: the last image
/// carved stays on screen until the hunt starts, and the hunt until the run
/// has ended and what it found can be shown.
#[derive(Default)]
pub(crate) struct Stage {
    carving: Vec<String>,
    /// The image whose carving ended last, while nothing else is being carved.
    held: Vec<String>,
    pub(crate) hunting: bool,
    pub(crate) hunting_rows: u64,
    /// When the run said it was hunting.
    hunting_since: Option<f64>,
    /// What the hunt found (significant, candidate, rows), kept until the run ends.
    pending: Option<(u64, u64, u64)>,
    /// How far each image is, as the run says it: its name, the bytes gone over, its size.
    far: Vec<(String, u64, u64)>,
    /// When the run first said how far a carving was.
    far_since: Option<f64>,
}

/// How far the carving of the images of a run is, all of them as one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Carved {
    /// Bytes gone over, of all the images.
    pub done: u64,
    /// The bytes of all the images.
    pub of: u64,
    /// Seconds left, by how long what is done took. `None` while that says nothing yet.
    pub left: Option<f64>,
}

impl Carved {
    /// From 0 to 1.
    pub fn share(&self) -> f32 {
        if self.of == 0 { 0.0 } else { (self.done as f64 / self.of as f64).clamp(0.0, 1.0) as f32 }
    }
}

/// A time left, in words: nobody needs its seconds.
fn left_text(seconds: f64) -> String {
    let minutes = (seconds / 60.0).round() as u64;
    if seconds < 45.0 {
        "under a minute left".to_string()
    } else if minutes < 90 {
        format!("about {} min left", minutes.max(1))
    } else {
        format!("about {} h {:02} min left", minutes / 60, minutes % 60)
    }
}

/// How far a carving is, in a line: `41 %  ·  52.3 GB of 127.0 GB  ·  about 6 min left`.
pub fn carve_line(far: &Carved) -> String {
    let human = crate::resources::human;
    if far.done >= far.of {
        return format!("100 %  ·  {} read  ·  putting together what was found", human(far.of));
    }
    let mut line = format!("{} %  ·  {} of {}", (far.share() * 100.0).floor() as u32, human(far.done), human(far.of));
    if let Some(left) = far.left {
        line.push_str("  ·  ");
        line.push_str(&left_text(left));
    }
    line
}

impl Stage {
    /// The names of the images whose carving is to be drawn.
    pub(crate) fn carving(&self) -> &[String] {
        if self.carving.is_empty() { &self.held } else { &self.carving }
    }

    /// How far the carving is, all the images as one, at `now`. `None` when the run has not said.
    pub(crate) fn carved(&self, now: f64) -> Option<Carved> {
        let (done, of) = self.far.iter().fold((0u64, 0u64), |(d, o), &(_, done, of)| (d + done.min(of), o + of));
        if of == 0 {
            return None;
        }
        // (the first seconds say nothing of the pace: no guess is better than a wild one)
        let took = now - self.far_since.unwrap_or(now);
        let left = (took >= 8.0 && done > 0 && done < of).then(|| took * (of - done) as f64 / done as f64);
        Some(Carved { done, of, left })
    }

    /// How far the carving of the image `name` is, in hundredths. `None` when the run has not said.
    pub(crate) fn percent_of(&self, name: &str) -> Option<u32> {
        self.far.iter().find(|(n, _, of)| n == name && *of > 0).map(|(_, done, of)| ((*done.min(of) as f64 / *of as f64) * 100.0).floor() as u32)
    }

    /// A line of the progress of the run, heard at `now`: `event` is its name, `v` the whole line.
    pub(crate) fn apply(&mut self, event: &str, v: &serde_json::Value, now: f64) {
        let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        let name = || {
            let source = v.get("source").and_then(|x| x.as_str()).unwrap_or("");
            std::path::Path::new(source).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| source.to_string())
        };
        match event {
            "carve" => {
                self.held.clear();
                self.carving.push(name());
            }
            "carve_progress" => {
                let (name, done, of) = (name(), n("done"), n("of"));
                self.far_since.get_or_insert(now);
                match self.far.iter_mut().find(|(n, _, _)| *n == name) {
                    Some(image) => (image.1, image.2) = (done, of),
                    None => self.far.push((name, done, of)),
                }
            }
            "carve_done" => {
                let name = name();
                // (an image that is done stays in the count of the run, whole)
                if let Some(image) = self.far.iter_mut().find(|(n, _, _)| *n == name) {
                    image.1 = image.2;
                }
                if let Some(at) = self.carving.iter().position(|c| *c == name) {
                    self.carving.remove(at);
                    if self.carving.is_empty() {
                        self.held = vec![name];
                    }
                }
            }
            "hunting" => {
                self.carving.clear();
                self.held.clear();
                self.far.clear();
                self.far_since = None;
                self.pending = None;
                self.hunting = v.get("enabled").and_then(|x| x.as_bool()) != Some(false);
                self.hunting_rows = n("rows");
                if self.hunting {
                    self.hunting_since.get_or_insert(now);
                } else {
                    self.hunting_since = None;
                }
            }
            "hunt" if self.hunting => self.pending = Some((n("significant"), n("candidate"), n("rows"))),
            _ => {}
        }
    }

    /// Seconds the picture of the hunt still owes at `now`: a hunt that took an
    /// instant is shown [`HUNT_SHOWN`] seconds all the same, so that what it
    /// found does not come out of nowhere. Zero when no hunt is on screen.
    pub(crate) fn hunt_owes(&self, now: f64) -> f64 {
        match self.hunting_since {
            Some(since) if self.hunting => (HUNT_SHOWN - (now - since)).max(0.0),
            _ => 0.0,
        }
    }

    /// The run is over. What the hunt found, to be shown now, if it ended well.
    pub(crate) fn end(&mut self, ok: bool) -> Option<(u64, u64, u64)> {
        let found = self.pending.filter(|_| ok);
        *self = Stage::default();
        found
    }
}

#[cfg(test)]
mod tests {
    use super::{carve_line, left_text, Carved, Stage};
    use serde_json::json;

    fn said(stage: &mut Stage, v: serde_json::Value) {
        said_at(stage, v, 0.0);
    }

    fn said_at(stage: &mut Stage, v: serde_json::Value, now: f64) {
        let event = v["event"].as_str().unwrap().to_string();
        stage.apply(&event, &v, now);
    }

    const GB: u64 = 1 << 30;

    #[test]
    fn a_hunt_that_took_an_instant_still_owes_its_picture() {
        let mut s = Stage::default();
        assert_eq!(s.hunt_owes(3.0), 0.0, "no hunt: nothing owed");
        said_at(&mut s, json!({"event": "hunting", "rows": 12}), 10.0);
        assert!((s.hunt_owes(11.0) - (super::HUNT_SHOWN - 1.0)).abs() < 1e-9);
        // (said again: the clock of the picture does not start over)
        said_at(&mut s, json!({"event": "hunting", "rows": 12}), 12.0);
        assert!((s.hunt_owes(12.0) - (super::HUNT_SHOWN - 2.0)).abs() < 1e-9);
        assert_eq!(s.hunt_owes(10.0 + super::HUNT_SHOWN + 0.1), 0.0);
        // a run that does not hunt owes nothing
        let mut off = Stage::default();
        said_at(&mut off, json!({"event": "hunting", "rows": 5, "enabled": false}), 1.0);
        assert_eq!(off.hunt_owes(1.5), 0.0);
        s.end(true);
        assert_eq!(s.hunt_owes(11.0), 0.0, "over: nothing owed");
    }

    #[test]
    fn how_far_a_carving_is_is_what_the_run_said_last() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve", "source": "D:/in/a.E01"}));
        assert_eq!(s.carved(1.0), None, "nothing said yet: nothing drawn");
        assert_eq!(s.percent_of("a.E01"), None);
        said_at(&mut s, json!({"event": "carve_progress", "source": "D:/in/a.E01", "done": 0, "of": 40 * GB}), 10.0);
        assert_eq!(s.carved(11.0), Some(Carved { done: 0, of: 40 * GB, left: None }));
        said_at(&mut s, json!({"event": "carve_progress", "source": "D:/in/a.E01", "done": 10 * GB, "of": 40 * GB}), 70.0);
        // a quarter in a minute: three more
        let far = s.carved(70.0).unwrap();
        assert_eq!((far.done, far.of), (10 * GB, 40 * GB));
        assert!((far.left.unwrap() - 180.0).abs() < 1e-6, "{far:?}");
        assert_eq!(far.share(), 0.25);
        assert_eq!(s.percent_of("a.E01"), Some(25));
        assert_eq!(carve_line(&far), "25 %  ·  10.0 GB of 40.0 GB  ·  about 3 min left");
    }

    #[test]
    fn the_first_seconds_give_no_time_left() {
        let mut s = Stage::default();
        said_at(&mut s, json!({"event": "carve_progress", "source": "a.E01", "done": 0, "of": 40 * GB}), 0.0);
        said_at(&mut s, json!({"event": "carve_progress", "source": "a.E01", "done": GB, "of": 40 * GB}), 2.0);
        let far = s.carved(2.0).unwrap();
        assert_eq!(far.left, None);
        assert_eq!(carve_line(&far), "2 %  ·  1.0 GB of 40.0 GB");
    }

    #[test]
    fn several_images_are_one_count_and_one_that_is_done_stays_in_it() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve", "source": "a.E01"}));
        said(&mut s, json!({"event": "carve", "source": "b.E01"}));
        said_at(&mut s, json!({"event": "carve_progress", "source": "a.E01", "done": 5 * GB, "of": 10 * GB}), 0.0);
        said_at(&mut s, json!({"event": "carve_progress", "source": "b.E01", "done": 3 * GB, "of": 30 * GB}), 0.0);
        let far = s.carved(1.0).unwrap();
        assert_eq!((far.done, far.of), (8 * GB, 40 * GB));
        assert_eq!((s.percent_of("a.E01"), s.percent_of("b.E01")), (Some(50), Some(10)));
        // a.E01 ends before it said its last byte: it counts whole
        said(&mut s, json!({"event": "carve_done", "source": "a.E01"}));
        let far = s.carved(1.0).unwrap();
        assert_eq!((far.done, far.of), (13 * GB, 40 * GB));
        assert_eq!(s.percent_of("a.E01"), Some(100));
    }

    #[test]
    fn a_carving_whose_bytes_are_all_read_says_what_it_is_doing_now() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve", "source": "a.E01"}));
        said_at(&mut s, json!({"event": "carve_progress", "source": "a.E01", "done": 2 * GB, "of": 2 * GB}), 30.0);
        let far = s.carved(60.0).unwrap();
        assert_eq!(far.left, None);
        assert_eq!(carve_line(&far), "100 %  ·  2.0 GB read  ·  putting together what was found");
        // (a size that grew smaller than what was read is still the whole of it)
        said_at(&mut s, json!({"event": "carve_progress", "source": "a.E01", "done": 3 * GB, "of": 2 * GB}), 31.0);
        assert_eq!(s.carved(60.0).unwrap().done, 2 * GB);
    }

    #[test]
    fn the_count_of_the_carving_ends_with_it() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve_progress", "source": "a.E01", "done": 1, "of": 2}));
        said(&mut s, json!({"event": "hunting", "rows": 3}));
        assert_eq!(s.carved(1.0), None);
        said(&mut s, json!({"event": "carve_progress", "source": "a.E01", "done": 1, "of": 2}));
        s.end(true);
        assert_eq!(s.carved(1.0), None);
    }

    #[test]
    fn a_time_left_is_said_in_words() {
        assert_eq!(left_text(10.0), "under a minute left");
        assert_eq!(left_text(50.0), "about 1 min left");
        assert_eq!(left_text(60.0 * 17.4), "about 17 min left");
        assert_eq!(left_text(60.0 * 89.0), "about 89 min left");
        assert_eq!(left_text(60.0 * 125.0), "about 2 h 05 min left");
    }

    #[test]
    fn the_last_image_carved_stays_until_the_hunt_starts() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve", "source": "D:/in/a.E01"}));
        said(&mut s, json!({"event": "carve", "source": "D:/in/b.E01"}));
        assert_eq!(s.carving(), ["a.E01", "b.E01"]);
        said(&mut s, json!({"event": "carve_done", "source": "D:/in/a.E01"}));
        assert_eq!(s.carving(), ["b.E01"]);
        said(&mut s, json!({"event": "carve_done", "source": "D:/in/b.E01"}));
        // nothing is being carved, and the hunt has not started: the picture stays
        assert_eq!(s.carving(), ["b.E01"]);
        assert!(!s.hunting);
        said(&mut s, json!({"event": "hunting", "rows": 12}));
        assert!(s.carving().is_empty());
        assert!(s.hunting);
        assert_eq!(s.hunting_rows, 12);
    }

    #[test]
    fn an_image_carved_after_another_takes_its_place() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve", "source": "a.E01"}));
        said(&mut s, json!({"event": "carve_done", "source": "a.E01"}));
        said(&mut s, json!({"event": "carve", "source": "b.E01"}));
        assert_eq!(s.carving(), ["b.E01"]);
    }

    #[test]
    fn the_hunt_stays_until_the_run_ends_and_then_says_what_it_found() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "hunting", "rows": 100}));
        said(&mut s, json!({"event": "hunt", "rows": 100, "significant": 3, "candidate": 7}));
        // the timeline is still being written: the hunt is what is on screen
        assert!(s.hunting);
        said(&mut s, json!({"event": "written"}));
        assert!(s.hunting);
        assert_eq!(s.end(true), Some((3, 7, 100)));
        assert!(!s.hunting);
        assert!(s.carving().is_empty());
        // (said once)
        assert_eq!(s.end(true), None);
    }

    #[test]
    fn a_run_that_ends_badly_found_nothing_to_show() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve", "source": "a.E01"}));
        said(&mut s, json!({"event": "hunting", "rows": 5}));
        said(&mut s, json!({"event": "hunt", "rows": 5, "significant": 1, "candidate": 1}));
        assert_eq!(s.end(false), None);
        assert!(!s.hunting);
    }

    #[test]
    fn a_hunt_turned_off_draws_nothing_and_finds_nothing() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "carve", "source": "a.E01"}));
        said(&mut s, json!({"event": "carve_done", "source": "a.E01"}));
        said(&mut s, json!({"event": "hunting", "rows": 5, "enabled": false}));
        assert!(!s.hunting);
        assert!(s.carving().is_empty());
        said(&mut s, json!({"event": "hunt", "rows": 5, "significant": 0, "candidate": 0}));
        assert_eq!(s.end(true), None);
    }

    #[test]
    fn the_hunt_of_a_run_before_is_not_said_by_the_next() {
        let mut s = Stage::default();
        said(&mut s, json!({"event": "hunting", "rows": 5}));
        said(&mut s, json!({"event": "hunt", "rows": 5, "significant": 2, "candidate": 0}));
        said(&mut s, json!({"event": "hunting", "rows": 9}));
        assert_eq!(s.end(true), None);
    }
}
