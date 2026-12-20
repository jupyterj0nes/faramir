//! The explorer: the hosts of the case as lights on a map of the night, and,
//! one opened, everything that persists on it, a tile a technique, written out.
//! Made to be shown: nothing here that the timeline does not have, but said
//! as a picture.

use egui::{pos2, vec2, Align2, Color32, Painter, Pos2, Rect, Sense, Stroke, Ui};

use super::charts::thousands;
use super::data::{self, col, Timeline};
use super::theme::{self, tint};
use super::{fx, Action, App};

/// A host on the map.
#[derive(Debug, Clone, PartialEq)]
pub struct HostCard {
    pub name: String,
    pub os: &'static str,
    /// Its rows by state ([`data::state_slot`]).
    pub counts: [u32; 5],
    pub top_score: u8,
    /// Rows of it that were carved out of the raw bytes of a disk.
    pub carved: u32,
}

impl HostCard {
    pub fn total(&self) -> u32 {
        self.counts.iter().sum()
    }
    pub fn flagged(&self) -> u32 {
        self.counts[3] + self.counts[4]
    }
}

/// The hosts of the rows shown: those with something flagged first.
pub fn hosts(t: &Timeline, shown: &[u32]) -> Vec<HostCard> {
    let mut cards: Vec<HostCard> = data::by_host(t, shown).into_iter().map(|(name, counts)| HostCard { name, os: "", counts, top_score: 0, carved: 0 }).collect();
    let place: std::collections::HashMap<String, usize> = cards.iter().enumerate().map(|(i, c)| (c.name.clone(), i)).collect();
    for &i in shown {
        let r = &t.rows[i as usize];
        if let Some(&at) = place.get(r.cols[col::HOST].as_str()) {
            let c = &mut cards[at];
            if c.os.is_empty() {
                c.os = r.os;
            }
            if r.hunt.is_flagged() {
                c.top_score = c.top_score.max(r.score);
            }
            if theme::is_carved(&r.cols[col::STATE]) {
                c.carved += 1;
            }
        }
    }
    cards
}

/// Two hosts that have the same flagged entry (its technique and its command),
/// with how many such entries they share; the strongest `most` of them.
pub fn links(t: &Timeline, shown: &[u32], cards: &[HostCard], most: usize) -> Vec<(usize, usize, u32)> {
    let place: std::collections::HashMap<&str, usize> = cards.iter().enumerate().map(|(i, c)| (c.name.as_str(), i)).collect();
    let mut on: std::collections::HashMap<(&str, &str), Vec<usize>> = std::collections::HashMap::new();
    for &i in shown {
        let r = &t.rows[i as usize];
        if !r.hunt.is_flagged() || r.cols[col::COMMAND].trim().is_empty() {
            continue;
        }
        if let Some(&h) = place.get(r.cols[col::HOST].as_str()) {
            let hosts = on.entry((r.technique.as_str(), r.cols[col::COMMAND].as_str())).or_default();
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
    }
    let mut pairs: std::collections::HashMap<(usize, usize), u32> = std::collections::HashMap::new();
    // (an entry every host has would tie them all: it says nothing of any two)
    for hosts in on.values().filter(|h| h.len() > 1 && h.len() <= 12) {
        for (n, &a) in hosts.iter().enumerate() {
            for &b in &hosts[n + 1..] {
                *pairs.entry((a.min(b), a.max(b))).or_default() += 1;
            }
        }
    }
    let mut out: Vec<(usize, usize, u32)> = pairs.into_iter().map(|((a, b), n)| (a, b, n)).collect();
    out.sort_by(|x, y| y.2.cmp(&x.2).then(x.0.cmp(&y.0)).then(x.1.cmp(&y.1)));
    out.truncate(most);
    out
}

/// A technique of a host with its rows: what the hunt flagged first, highest
/// score first, and no more than `most` of them (`more` are not drawn).
#[derive(Debug, Clone, PartialEq)]
pub struct Branch {
    pub technique: String,
    pub counts: [u32; 5],
    pub rows: Vec<u32>,
    pub more: u32,
}

pub fn branches(t: &Timeline, shown: &[u32], host: &str, most: usize) -> Vec<Branch> {
    let mut by: Vec<Branch> = Vec::new();
    let mut place: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for &i in shown {
        let r = &t.rows[i as usize];
        if r.cols[col::HOST] != host {
            continue;
        }
        let at = *place.entry(r.technique.as_str()).or_insert_with(|| {
            by.push(Branch { technique: r.technique.clone(), counts: [0; 5], rows: Vec::new(), more: 0 });
            by.len() - 1
        });
        by[at].counts[data::state_slot(r.hunt)] += 1;
        by[at].rows.push(i);
    }
    for b in by.iter_mut() {
        b.rows.sort_by(|&x, &y| {
            let (rx, ry) = (&t.rows[x as usize], &t.rows[y as usize]);
            (ry.hunt.is_flagged(), ry.score).cmp(&(rx.hunt.is_flagged(), rx.score)).then(x.cmp(&y))
        });
        b.more = b.rows.len().saturating_sub(most) as u32;
        b.rows.truncate(most);
    }
    by.sort_by(|a, b| (b.counts[4], b.counts[3], b.counts.iter().sum::<u32>()).cmp(&(a.counts[4], a.counts[3], a.counts.iter().sum::<u32>())).then_with(|| a.technique.cmp(&b.technique)));
    by
}

/// Where the hosts are on the map: a spiral out of the middle, as the seeds
/// of a sunflower, so the first (what was flagged) are at its heart. Each is a
/// point in a square of side 2 around 0.
pub fn spiral(n: usize) -> Vec<(f32, f32)> {
    (0..n)
        .map(|i| {
            if n == 1 {
                return (0.0, 0.0);
            }
            let r = ((i as f32 + 0.35) / (n as f32 - 0.3)).sqrt().min(1.0);
            let a = i as f32 * 2.399_963;
            (r * a.cos(), r * a.sin())
        })
        .collect()
}

/// Up to this many hosts are moved apart on the map (past that they have no
/// names under them, and the spiral alone keeps them apart).
const SETTLE_MOST: usize = 90;

/// The room a host takes on the map: its circle, and under it its name and
/// what was flagged on it (`half_wide` to each side of its middle,
/// `under` below the circle).
fn room_of(c: Pos2, r: f32, half_wide: f32, under: f32) -> Rect {
    Rect::from_min_max(pos2(c.x - r.max(half_wide), c.y - r), pos2(c.x + r.max(half_wide), c.y + r + under))
}

/// Moves the hosts of the map apart until the room of none ([`room_of`])
/// is over the room of another, and all are inside `field`. True when it
/// could be done.
///
/// Two that are over each other are pushed apart by half of what they share
/// each, along the side they share least of (along the other when the edge
/// of the map does not let them); the pass is made again until nothing
/// moves, at most 120 times. When that does not part them all (many hosts
/// in a low map), they are put in rows and columns, the first at the
/// middle. When the map has no room for that either, false: the window
/// then writes the names of the first hosts only. The same places give the
/// same result: a host is where it was the last time the map was drawn.
pub(super) fn settle(places: &mut [(Pos2, f32)], field: Rect, half_wide: f32, under: f32) -> bool {
    const GAP: f32 = 6.0;
    let inside = |c: Pos2, r: f32| {
        let hw = r.max(half_wide);
        // (a field narrower than a host: its middle)
        let x = if field.width() > 2.0 * hw { c.x.clamp(field.left() + hw, field.right() - hw) } else { field.center().x };
        let y = if field.height() > 2.0 * r + under { c.y.clamp(field.top() + r, field.bottom() - r - under) } else { field.center().y - under / 2.0 };
        pos2(x, y)
    };
    let shared = |a: (Pos2, f32), b: (Pos2, f32)| {
        let (ra, rb) = (room_of(a.0, a.1, half_wide, under).expand(GAP / 2.0), room_of(b.0, b.1, half_wide, under).expand(GAP / 2.0));
        (ra.right().min(rb.right()) - ra.left().max(rb.left()), ra.bottom().min(rb.bottom()) - ra.top().max(rb.top()))
    };
    for place in places.iter_mut() {
        place.0 = inside(place.0, place.1);
    }
    let mut apart = false;
    for _ in 0..120 {
        let mut moved = false;
        for a in 0..places.len() {
            for b in a + 1..places.len() {
                let (over_x, over_y) = shared(places[a], places[b]);
                if over_x <= 0.0 || over_y <= 0.0 {
                    continue;
                }
                moved = true;
                let before = (places[a].0, places[b].0);
                // (two in the same place: the later one goes right, or down)
                for along_x in [over_x < over_y, over_x >= over_y] {
                    (places[a].0, places[b].0) = before;
                    if along_x {
                        let way = if before.0.x <= before.1.x { 1.0 } else { -1.0 };
                        places[a].0.x -= way * over_x / 2.0;
                        places[b].0.x += way * over_x / 2.0;
                    } else {
                        let way = if before.0.y <= before.1.y { 1.0 } else { -1.0 };
                        places[a].0.y -= way * over_y / 2.0;
                        places[b].0.y += way * over_y / 2.0;
                    }
                    places[a].0 = inside(places[a].0, places[a].1);
                    places[b].0 = inside(places[b].0, places[b].1);
                    // (one of them at the edge of the map takes its half from the other)
                    let (left_x, left_y) = shared(places[a], places[b]);
                    if left_x > 0.0 && left_y > 0.0 {
                        if along_x {
                            let way = if before.0.x <= before.1.x { 1.0 } else { -1.0 };
                            places[a].0.x -= way * left_x;
                            places[a].0 = inside(places[a].0, places[a].1);
                            let (left_x, _) = shared(places[a], places[b]);
                            places[b].0.x += way * left_x.max(0.0);
                        } else {
                            let way = if before.0.y <= before.1.y { 1.0 } else { -1.0 };
                            places[a].0.y -= way * left_y;
                            places[a].0 = inside(places[a].0, places[a].1);
                            let (_, left_y) = shared(places[a], places[b]);
                            places[b].0.y += way * left_y.max(0.0);
                        }
                        places[b].0 = inside(places[b].0, places[b].1);
                    }
                    let (left_x, left_y) = shared(places[a], places[b]);
                    if left_x <= 0.0 || left_y <= 0.0 {
                        break;
                    }
                }
            }
        }
        if !moved {
            apart = true;
            break;
        }
    }
    if apart {
        return true;
    }
    // rows and columns: every host a cell of the size of the largest, the first hosts in the cells nearest the middle
    let largest = places.iter().map(|p| p.1).fold(0.0f32, f32::max);
    let (cell_w, cell_h) = (2.0 * largest.max(half_wide) + GAP, 2.0 * largest + under + GAP);
    let (cols, rows) = ((field.width() / cell_w).floor() as usize, (field.height() / cell_h).floor() as usize);
    if cols * rows < places.len() || places.is_empty() {
        return false;
    }
    // (as few rows as hold them all, so that the map is filled across before it is filled down)
    let rows = rows.min(places.len().div_ceil(cols)).max(1);
    let cols = cols.min(places.len().div_ceil(rows)).max(1);
    let (left, top) = (field.center().x - cols as f32 * cell_w / 2.0, field.center().y - rows as f32 * cell_h / 2.0);
    let mut cells: Vec<Pos2> = (0..rows).flat_map(|row| (0..cols).map(move |col| pos2(left + (col as f32 + 0.5) * cell_w, top + row as f32 * cell_h + GAP / 2.0 + largest))).collect();
    let middle = pos2(field.center().x, field.center().y - under / 2.0);
    cells.sort_by(|a, b| (*a - middle).length().total_cmp(&(*b - middle).length()).then(a.x.total_cmp(&b.x)).then(a.y.total_cmp(&b.y)));
    for (place, cell) in places.iter_mut().zip(cells) {
        place.0 = cell;
    }
    true
}

/// What the view remembers.
#[derive(Debug, Default)]
pub struct State {
    /// The host opened; none: the map.
    pub host: Option<String>,
    /// The technique of the host opened as a list of everything it has; none:
    /// every technique is a tile with its first entries.
    pub branch: Option<String>,
    /// When the map or the host was opened: what it shows opens from there.
    pub since: f64,
    key: Option<u64>,
    cards: Vec<HostCard>,
    links: Vec<(usize, usize, u32)>,
    branch_key: Option<(u64, String)>,
    branches: Vec<Branch>,
}

impl State {
    /// The view, opened on a host or on the map.
    pub fn on(host: Option<String>, branch: Option<String>) -> State {
        State { host, branch, ..Default::default() }
    }

    /// The host `by` places after the one opened, round the map.
    pub fn step(&self, by: i32) -> Option<String> {
        let n = self.cards.len() as i32;
        let at = self.cards.iter().position(|c| Some(&c.name) == self.host.as_ref())? as i32;
        self.cards.get((at + by).rem_euclid(n.max(1)) as usize).map(|c| c.name.clone())
    }
}

fn state_ring(p: &Painter, c: Pos2, r: f32, counts: &[u32; 5], width: f32, alpha: f32) {
    let total: u32 = counts.iter().sum();
    if total == 0 {
        return;
    }
    let spans = ring_spans(counts, total);
    let mut from = 0.0f32;
    // what was flagged starts at the top
    for slot in [4usize, 3, 0, 1, 2] {
        if counts[slot] == 0 {
            continue;
        }
        let span = spans[slot];
        let gap = if span > 0.2 { 0.03 } else { 0.0 };
        fx::arc(p, c, r, from + gap, from + span - gap, Stroke::new(width, tint(theme::STATE[slot], alpha)));
        from += span;
    }
}

/// The arc of each state on the ring of a host. A flagged share too thin to
/// be seen (three rows in two thousand) has an arc of a least size, and the
/// others give way to it: a ring never hides that something was flagged.
fn ring_spans(counts: &[u32; 5], total: u32) -> [f32; 5] {
    const LEAST: f32 = 0.26;
    let tau = std::f32::consts::TAU;
    let mut spans = [0.0f32; 5];
    for (slot, span) in spans.iter_mut().enumerate() {
        *span = tau * counts[slot] as f32 / total.max(1) as f32;
        if slot >= 3 && counts[slot] > 0 && *span < LEAST {
            *span = LEAST;
        }
    }
    let taken = spans[3] + spans[4];
    let rest: f32 = spans[..3].iter().sum();
    if rest > 0.0 {
        let scale = (tau - taken).max(0.0) / rest;
        for span in spans[..3].iter_mut() {
            *span *= scale;
        }
    }
    let all: f32 = spans.iter().sum();
    if all > 0.0 {
        for span in spans.iter_mut() {
            *span *= tau / all;
        }
    }
    spans
}

/// How far a point is from the line between two others.
fn near_segment(q: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len = ab.length_sq();
    let u = if len > 0.0 { ((q - a).dot(ab) / len).clamp(0.0, 1.0) } else { 0.0 };
    (q - (a + ab * u)).length()
}

/// Facts written one after the other with a point between them, each in its
/// colour; where the last one ends.
fn facts(p: &Painter, mut at: Pos2, parts: &[(String, Color32)], size: f32) -> f32 {
    for (n, (text, ink)) in parts.iter().enumerate() {
        if n > 0 {
            at.x = p.text(at + vec2(7.0, 0.0), Align2::LEFT_CENTER, "·", theme::font(size), theme::FAINT).right() + 7.0;
        }
        at.x = p.text(at, Align2::LEFT_CENTER, text, theme::font(size), *ink).right();
    }
    at.x
}

fn os_name(os: &str) -> &'static str {
    match os {
        "windows" => "Windows host",
        "linux" => "Linux host",
        _ => "host of an unknown system",
    }
}

/// What each hunt result says of a row.
fn hunt_meaning(slot: usize) -> &'static str {
    match slot {
        4 => "significant: flagged by the hunt at its highest level. Read these first.",
        3 => "candidate: flagged by the hunt at a lower level. Read these after the significant ones.",
        0 => "habitual: evaluated by the hunt and not flagged.",
        1 => "baseline: written before the baseline date. Used as reference, not tested.",
        _ => "not evaluated: the hunt had nothing to compare the row with.",
    }
}

const LAND_TIP: &str = "The hosts of the rows shown, one circle each. Hosts with flagged rows are nearest the centre.";

/// What a host is, drawn small: the panes of a window, the prompt of a shell,
/// or a bare ring for a system that is neither.
fn os_glyph(p: &Painter, c: Pos2, size: f32, os: &str, color: Color32) {
    if os == "linux" {
        let s = Stroke::new(1.6, color);
        p.line_segment([c + vec2(-size * 0.55, -size * 0.4), c + vec2(-size * 0.05, 0.0)], s);
        p.line_segment([c + vec2(-size * 0.05, 0.0), c + vec2(-size * 0.55, size * 0.4)], s);
        p.line_segment([c + vec2(size * 0.1, size * 0.42), c + vec2(size * 0.6, size * 0.42)], s);
    } else if os != "windows" && !os.is_empty() {
        p.circle_stroke(c, size * 0.4, Stroke::new(1.6, color));
    } else {
        let h = size * 0.46;
        for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
            p.rect_filled(Rect::from_center_size(c + vec2(dx, dy) * (h * 0.56), vec2(h, h)), 1, color);
        }
    }
}

fn open_grow(app: &App, seconds: f64) -> f32 {
    fx::ease(((app.time - app.explorer.since.max(app.grown_from)) / seconds).clamp(0.0, 1.0) as f32)
}

pub(super) fn show(app: &mut App, ui: &mut Ui, actions: &mut Vec<Action>) {
    super::views::filter_bar(app, ui, actions);
    if app.explorer.key != Some(app.generation) {
        app.explorer.cards = hosts(&app.timeline, &app.shown);
        app.explorer.links = links(&app.timeline, &app.shown, &app.explorer.cards, 80);
        app.explorer.key = Some(app.generation);
    }
    // a host the rows shown no longer have is not kept open
    if app.explorer.host.as_ref().is_some_and(|h| !app.explorer.cards.iter().any(|c| &c.name == h)) {
        app.explorer.host = None;
    }
    let area = ui.available_rect_before_wrap();
    let (rect, resp) = ui.allocate_exact_size(area.size() - vec2(6.0, 0.0), Sense::click());
    let p = ui.painter().with_clip_rect(rect);
    fx::card(&p, rect, tint(theme::BG_DEEP, 0.55), theme::BORDER_SOFT);
    match app.explorer.host.clone() {
        None => map(app, &p, rect, &resp, actions),
        Some(host) => one(app, ui, &p, rect, &host, actions),
    }
}

/// The map: every host of the rows shown.
fn map(app: &mut App, p: &Painter, rect: Rect, resp: &egui::Response, actions: &mut Vec<Action>) {
    let cards = &app.explorer.cards;
    let n = cards.len();
    let pointer = resp.hover_pos();
    let title = p.text(rect.left_top() + vec2(22.0, 20.0), Align2::LEFT_CENTER, "T H E   L A N D", theme::display(13.0), theme::mix(theme::DIM, theme::GOLD, 0.7));
    let sub = p.text(rect.left_top() + vec2(22.0, 40.0), Align2::LEFT_CENTER, format!("{n} {} · hosts with flagged rows are nearest the centre · click a host to see what persists on it", if n == 1 { "host" } else { "hosts" }), theme::font(11.5), theme::FAINT);
    let on_title = pointer.is_some_and(|q| title.union(sub).expand(4.0).contains(q));
    if n == 0 {
        p.text(rect.center(), Align2::CENTER_CENTER, "No row passes the filter. Esc or the filter bar clears it.", theme::font(14.0), theme::DIM);
        if on_title {
            resp.clone().on_hover_text_at_pointer(LAND_TIP);
        }
        return;
    }
    let grow = open_grow(app, 1.1);
    let field = Rect::from_min_max(rect.left_top() + vec2(70.0, 78.0), rect.right_bottom() - vec2(70.0, 58.0));
    let most = cards.iter().map(|c| c.total()).max().unwrap_or(1).max(1) as f32;
    let room = (field.width() * field.height() / n as f32).sqrt();
    let big = (room * 0.23).clamp(6.0, 64.0);
    // every host has its name while there is room for it; past that, the first ones
    let named = room > 96.0;
    // two or three hosts stand in a row across the middle; more go round the spiral
    let spots: Vec<(f32, f32)> = if (2..=3).contains(&n) { (0..n).map(|i| ((i as f32 - (n as f32 - 1.0) / 2.0) * 0.6, 0.0)).collect() } else { spiral(n) };
    let mut places: Vec<(Pos2, f32)> = spots
        .into_iter()
        .enumerate()
        .map(|(i, (x, y))| {
            // (a host stays where it is: what is to be clicked does not move)
            let c = field.center() + vec2(x * field.width() * 0.5, y * field.height() * 0.5);
            (c, big * (0.45 + 0.55 * (cards[i].total() as f32 / most).sqrt()))
        })
        .collect();
    // every host has its name and what was flagged on it written under it: no host is
    // drawn over the name of another, nor over the legend at the bottom
    let named = named && n <= SETTLE_MOST && settle(&mut places, field, 74.0, 40.0);
    for place in places.iter_mut() {
        place.0 = field.center() + (place.0 - field.center()) * grow;
    }
    let places = places;
    let first = if named || room <= 44.0 { 0 } else { 10 };
    // a host is pointed at on its circle and, where its name is written, on its name
    let over = pointer.and_then(|q| {
        places
            .iter()
            .enumerate()
            .filter(|(i, (c, r))| {
                let d = q - *c;
                d.length() < r + 8.0 || ((named || *i < first) && d.x.abs() < (r + 8.0).max(64.0) && d.y > 0.0 && d.y < r + 36.0)
            })
            .min_by(|a, b| (q - a.1 .0).length().total_cmp(&(q - b.1 .0).length()))
            .map(|(i, _)| i)
    });
    let links = &app.explorer.links;
    let on_link = match (over, pointer) {
        (None, Some(q)) => links.iter().position(|&(a, b, _)| near_segment(q, places[a].0, places[b].0) < 5.0),
        _ => None,
    };

    // the same flagged entry on two hosts: a thread between them, with a light going along it
    for (k, &(a, b, shared)) in links.iter().enumerate() {
        let (from, to) = (places[a].0, places[b].0);
        let lit = over == Some(a) || over == Some(b) || on_link == Some(k);
        p.line_segment([from, to], Stroke::new(if lit { 2.4 } else { 1.4 }, tint(theme::EMBER, (if lit { 0.9 } else { 0.42 }) * grow)));
        if app.effects {
            let u = ((app.time * 0.35 + k as f64 * 0.37) % 1.0) as f32;
            let head = from + (to - from) * u;
            fx::streak(p, from + (to - from) * (u - 0.12).max(0.0), head, 2.0, tint(theme::AMBER, 0.8 * grow));
        }
        // how many they share is written on the thread while the threads are few
        if lit || links.len() <= 8 {
            let mid = from + (to - from) * 0.5 + vec2(0.0, -9.0);
            let g = p.layout_no_wrap(format!("{shared} shared"), theme::font(10.5), theme::AMBER);
            p.rect_filled(Rect::from_center_size(mid, g.size() + vec2(10.0, 4.0)), 6, tint(theme::BG_DEEP, 0.8 * grow));
            p.text(mid, Align2::CENTER_CENTER, format!("{shared} shared"), theme::font(10.5), tint(theme::AMBER, (if lit { 1.0 } else { 0.75 }) * grow));
        }
    }
    for (i, card) in cards.iter().enumerate() {
        let (c, r) = places[i];
        let hot = over == Some(i);
        let r = if hot { r * 1.18 } else { r };
        let flagged = card.flagged();
        let color = if card.counts[4] > 0 { theme::EMBER } else if flagged > 0 { theme::AMBER } else { theme::MOSS };
        let beat = if app.effects { fx::pulse(app.time + i as f64 * 0.43, if flagged > 0 { 2.2 } else { 5.0 }) } else { 0.5 };
        if flagged > 0 {
            fx::glow_disc(p, c, r * (2.3 + 0.5 * beat), tint(color, (0.13 + 0.12 * beat) * grow));
            if app.effects && card.counts[4] > 0 {
                let u = ((app.time * 0.5 + i as f64 * 0.29) % 1.0) as f32;
                p.circle_stroke(c, r * (1.2 + 1.6 * u), Stroke::new(1.2, tint(color, (1.0 - u) * 0.5 * grow)));
            }
        } else {
            fx::glow_disc(p, c, r * 1.8, tint(theme::ACCENT, (0.04 + 0.03 * beat) * grow));
        }
        p.circle_filled(c, r, tint(if hot { theme::CARD_HI } else { theme::CARD }, 0.96 * grow));
        state_ring(p, c, r, &card.counts, (r * 0.22).clamp(2.0, 8.0), grow);
        if card.counts[4] > 0 {
            // a host with something significant has a ring of ember that does not go out
            p.circle_stroke(c, r + 3.5, Stroke::new(1.4, tint(theme::EMBER, 0.85 * grow)));
        }
        if card.carved > 0 {
            // something of it came back from the raw bytes of its disk
            let turn = if app.effects { (app.time * 0.5 + i as f64) as f32 } else { 0.6 };
            for k in 0..3 {
                let a = turn + k as f32 * std::f32::consts::TAU / 3.0;
                fx::arc(p, c, r + 8.0, a, a + 1.2, Stroke::new(1.6, tint(theme::FROST, 0.85 * grow)));
            }
        }
        if r > 12.0 {
            os_glyph(p, c, r * 0.78, card.os, tint(if flagged > 0 { theme::MOON } else { theme::DIM }, grow));
        }
        if card.counts[4] > 0 && r > 9.0 {
            // how many significant rows it has, on its shoulder
            let g = p.layout_no_wrap(thousands(card.counts[4] as u64), theme::font(9.5), theme::BG_DEEP);
            let pill = Rect::from_center_size(c + vec2(r * 0.74, -r * 0.74), vec2((g.size().x + 9.0).max(15.0), 15.0));
            p.rect_filled(pill, 7, tint(theme::EMBER, grow));
            p.galley(pos2(pill.center().x - g.size().x / 2.0, pill.center().y - g.size().y / 2.0), g, theme::BG_DEEP);
        }
        if named || hot || i < first {
            // what was flagged on it, each count in the colour of its hunt result
            let mut parts: Vec<(String, Color32)> = Vec::new();
            if named || hot {
                if card.counts[4] > 0 {
                    parts.push((format!("{} significant", thousands(card.counts[4] as u64)), tint(theme::EMBER, grow)));
                }
                if card.counts[3] > 0 {
                    parts.push((format!("{} candidate", thousands(card.counts[3] as u64)), tint(theme::AMBER, grow)));
                }
            }
            let wide: f32 = parts.iter().map(|(text, ink)| p.layout_no_wrap(text.clone(), theme::font(10.5), *ink).size().x).sum::<f32>() + 14.0 * parts.len().saturating_sub(1) as f32 + 4.0;
            if hot && !named {
                // over its neighbours, on a ground of its own
                let g = p.layout_no_wrap(card.name.clone(), theme::font(13.0), theme::TEXT);
                p.rect_filled(Rect::from_center_size(c + vec2(0.0, r + 21.0), vec2(g.size().x.max(wide) + 22.0, g.size().y + 38.0)), 8, tint(theme::BG_DEEP, 0.92));
            }
            p.text(c + vec2(0.0, r + 13.0), Align2::CENTER_CENTER, &card.name, theme::font(if hot { 13.0 } else { 11.5 }), tint(if flagged > 0 || hot { theme::TEXT } else { theme::DIM }, grow));
            if !parts.is_empty() {
                facts(p, c + vec2(-wide / 2.0, r + 28.0), &parts, 10.5);
            }
        }
    }
    // what the colours are
    let mut x = rect.left() + 22.0;
    let y = rect.bottom() - 22.0;
    // (each entry of the legend with the room it takes: what is pointed at is explained)
    let mut legend: Vec<(Rect, String)> = Vec::new();
    for slot in [4usize, 3, 0, 1, 2] {
        p.circle_filled(pos2(x + 4.0, y), 4.0, theme::STATE[slot]);
        let drawn = p.text(pos2(x + 13.0, y), Align2::LEFT_CENTER, theme::state_label(slot), theme::font(10.5), theme::DIM);
        legend.push((Rect::from_min_max(pos2(x - 4.0, y - 10.0), pos2(drawn.right() + 6.0, y + 10.0)), format!("{}\nOn the map: the share of a host's ring in this colour.", hunt_meaning(slot))));
        x = drawn.right() + 16.0;
    }
    if !links.is_empty() {
        p.line_segment([pos2(x, y), pos2(x + 22.0, y)], Stroke::new(1.4, tint(theme::EMBER, 0.8)));
        let drawn = p.text(pos2(x + 28.0, y), Align2::LEFT_CENTER, "the same flagged entry on both hosts", theme::font(10.5), theme::DIM);
        legend.push((Rect::from_min_max(pos2(x - 4.0, y - 10.0), pos2(drawn.right() + 6.0, y + 10.0)), "A line joins two hosts that have the same flagged entry: the same technique and the same command.\nThe number on the line is how many such entries they share.".to_string()));
        x = drawn.right() + 16.0;
    }
    if cards.iter().any(|c| c.carved > 0) {
        fx::arc(p, pos2(x + 6.0, y), 6.0, 0.4, 2.6, Stroke::new(1.6, theme::FROST));
        let drawn = p.text(pos2(x + 18.0, y), Align2::LEFT_CENTER, "has entries carved from raw bytes", theme::font(10.5), theme::DIM);
        legend.push((Rect::from_min_max(pos2(x - 4.0, y - 10.0), pos2(drawn.right() + 6.0, y + 10.0)), "Turning arcs round a host: some of its entries are not in its file system any more. They were carved from the raw bytes of its disk.".to_string()));
    }
    let tip: Option<String> = if let Some(i) = over {
        let card = &cards[i];
        let shares: Vec<&str> = links.iter().filter_map(|&(a, b, _)| if a == i { Some(b) } else if b == i { Some(a) } else { None }).map(|other| cards[other].name.as_str()).collect();
        let mut text = format!("{}\n{}\n{} · {} significant · {} candidate", card.name, os_name(card.os), super::views::plural(card.total() as u64, "row"), thousands(card.counts[4] as u64), thousands(card.counts[3] as u64));
        if card.top_score > 0 {
            text.push_str(&format!(" · highest score {}", card.top_score));
        }
        if card.carved > 0 {
            text.push_str(&format!("\n{} carved from the raw bytes of its disk", thousands(card.carved as u64)));
        }
        if !shares.is_empty() {
            let more = shares.len().saturating_sub(6);
            text.push_str(&format!("\nShares flagged entries with: {}{}", shares[..shares.len().min(6)].join(", "), if more > 0 { format!(" and {more} more") } else { String::new() }));
        }
        text.push_str("\nRing: its rows by hunt result. A bigger circle has more rows.\nClick: open this host.");
        if resp.clicked() {
            actions.push(Action::OpenHost(Some(card.name.clone())));
        }
        Some(text)
    } else if let Some(k) = on_link {
        let (a, b, shared) = links[k];
        Some(format!("{} and {} have {} flagged entr{} in common: the same technique and the same command on both.\nClick either host to read them.", cards[a].name, cards[b].name, shared, if shared == 1 { "y" } else { "ies" }))
    } else if let Some(q) = pointer {
        legend.iter().find(|(room, _)| room.contains(q)).map(|(_, text)| text.clone()).or(on_title.then(|| LAND_TIP.to_string()))
    } else {
        None
    };
    if let Some(text) = tip {
        resp.clone().on_hover_text_at_pointer(text);
    }
}

/// A button drawn as the others of the view are; what it does is said to
/// whoever points at it.
fn back_button(ui: &Ui, p: &Painter, rect: Rect, id: &str, text: &str, tip: &str) -> bool {
    let r = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    p.rect_filled(rect, 8, tint(theme::CARD_HI, if r.hovered() { 1.0 } else { 0.95 }));
    p.rect_stroke(rect, 8, Stroke::new(1.0, if r.hovered() { tint(theme::ACCENT, 0.7) } else { theme::BORDER }), egui::StrokeKind::Inside);
    p.text(rect.center(), Align2::CENTER_CENTER, text, theme::font(12.0), if r.hovered() { theme::TEXT } else { theme::SILVER });
    let clicked = r.clicked();
    r.on_hover_text(tip);
    clicked
}

/// The score of a row as a pill, or the point of its state when it has none.
fn score_mark(p: &Painter, at: Pos2, r: &data::Row, alpha: f32) {
    if r.score > 0 {
        let pill = Rect::from_min_size(at + vec2(0.0, -8.0), vec2(30.0, 16.0));
        p.rect_filled(pill, 8, tint(theme::heat(r.score as f32), 0.92 * alpha));
        p.text(pill.center(), Align2::CENTER_CENTER, r.score, theme::font(11.0), theme::BG_DEEP);
    } else {
        p.circle_filled(at + vec2(15.0, 0.0), 3.5, tint(theme::state_color(r.hunt), 0.8 * alpha));
    }
}

/// A command written in what room there is. A path with no room for all of it
/// shows its end, where the name of the file is; anything else shows its start.
fn command_text(p: &Painter, room: Rect, text: &str, size: f32, color: Color32) {
    let galley = p.layout_no_wrap(text.to_string(), theme::mono(size), color);
    let clip = p.with_clip_rect(room);
    if galley.size().x > room.width() && !text.contains(' ') && text.contains(['\\', '/']) {
        clip.text(room.left_center(), Align2::LEFT_CENTER, "…", theme::mono(size), color);
        let tail = p.with_clip_rect(Rect::from_min_max(room.left_top() + vec2(12.0, 0.0), room.right_bottom()));
        tail.galley(pos2(room.right() - galley.size().x, room.center().y - galley.size().y / 2.0), galley, color);
    } else {
        clip.galley(pos2(room.left(), room.center().y - galley.size().y / 2.0), galley, color);
    }
}

/// What pointing at an entry says of it: its command, what the hunt said, how
/// it was found, when, whose it is, why, and what a click does.
fn row_tip(r: &data::Row) -> String {
    let mut text = String::new();
    let command = r.cols[col::COMMAND].trim();
    if !command.is_empty() {
        text.push_str(command);
        text.push_str("\n\n");
    }
    text.push_str(&format!("hunt: {}", theme::state_label(data::state_slot(r.hunt))));
    if r.score > 0 {
        text.push_str(&format!(" · score {}", r.score));
    }
    let state = r.cols[col::STATE].trim();
    if !state.is_empty() {
        text.push_str(&format!("  ·  found: {}", state.replace('_', " ")));
    }
    text.push_str(&format!("  ·  {}{}", r.when(19), if r.time.is_some() { " UTC" } else { "" }));
    if !r.user().trim().is_empty() {
        text.push_str(&format!("  ·  user {}", r.user().trim()));
    }
    let why = r.cols[col::WHY].trim();
    if !why.is_empty() {
        text.push('\n');
        text.push_str(why);
    }
    text.push_str("\nClick: open this row in the Timeline.");
    text
}

/// One host: a tile a technique, and on each tile what persists there, written
/// out. Nothing has to be pointed at to be read: the techniques with something
/// flagged come first, each with its flagged entries and their commands.
fn one(app: &mut App, ui: &mut Ui, p: &Painter, rect: Rect, host: &str, actions: &mut Vec<Action>) {
    let key = (app.generation, host.to_string());
    if app.explorer.branch_key.as_ref() != Some(&key) {
        app.explorer.branches = branches(&app.timeline, &app.shown, host, 2000);
        app.explorer.branch_key = Some(key);
    }
    // a technique the host does not have is not kept open
    if app.explorer.branch.as_ref().is_some_and(|b| !app.explorer.branches.iter().any(|x| &x.technique == b)) {
        app.explorer.branch = None;
    }
    let Some(card) = app.explorer.cards.iter().find(|c| c.name == host).cloned() else { return };
    let branches = app.explorer.branches.clone();
    let focus: Option<usize> = app.explorer.branch.as_ref().and_then(|b| branches.iter().position(|x| &x.technique == b));
    let grow = open_grow(app, 0.9);

    // the host: its ring, its name, what it has
    let head = Rect::from_min_max(rect.left_top(), pos2(rect.right(), rect.top() + 66.0));
    let c = head.left_center() + vec2(44.0, 2.0);
    let color = if card.counts[4] > 0 { theme::EMBER } else if card.flagged() > 0 { theme::AMBER } else { theme::ACCENT };
    let beat = if app.effects { fx::pulse(app.time, 3.0) } else { 0.5 };
    fx::glow_disc(p, c, 42.0 + 5.0 * beat, tint(color, 0.13 + 0.08 * beat));
    p.circle_filled(c, 22.0, tint(theme::CARD, 0.97));
    state_ring(p, c, 22.0, &card.counts, 4.0, 1.0);
    if app.effects {
        fx::arc(p, c, 27.0, (app.time * 0.8) as f32, (app.time * 0.8) as f32 + 1.1, Stroke::new(1.2, tint(theme::MOON, 0.55)));
    }
    os_glyph(p, c, 15.0, card.os, theme::MOON);
    ui.interact(Rect::from_center_size(c, vec2(58.0, 58.0)), ui.scope_id().with("explorer_head_ring"), Sense::hover()).on_hover_text(format!(
        "{}\nThe ring: its {} by hunt result.\n{} significant · {} candidate · {} habitual · {} baseline · {} not evaluated",
        os_name(card.os),
        super::views::plural(card.total() as u64, "row"),
        thousands(card.counts[4] as u64),
        thousands(card.counts[3] as u64),
        thousands(card.counts[0] as u64),
        thousands(card.counts[1] as u64),
        thousands(card.counts[2] as u64)
    ));

    // the ways out, on the right: the map, the hosts on either side, the techniques
    let several = app.explorer.cards.len() > 1;
    let hosts = Rect::from_min_size(pos2(head.right() - 118.0, head.top() + 20.0), vec2(100.0, 26.0));
    let mut left = hosts.left();
    if back_button(ui, p, hosts, "explorer_back", "‹  All hosts", "Back to the map of every host.") {
        app.explorer.branch = None;
        actions.push(Action::OpenHost(None));
    }
    if several {
        let next = Rect::from_min_size(pos2(left - 38.0, hosts.top()), vec2(28.0, 26.0));
        let prev = Rect::from_min_size(pos2(next.left() - 32.0, hosts.top()), vec2(28.0, 26.0));
        if back_button(ui, p, prev, "explorer_prev", "‹", "The previous host (left arrow).") {
            actions.push(Action::HostStep(-1));
        }
        if back_button(ui, p, next, "explorer_next", "›", "The next host (right arrow).") {
            actions.push(Action::HostStep(1));
        }
        left = prev.left();
    }
    if focus.is_some() {
        let techniques = Rect::from_min_size(pos2(left - 148.0, hosts.top()), vec2(138.0, 26.0));
        if back_button(ui, p, techniques, "explorer_techniques", "‹  All techniques", "Back to every technique of this host (Esc).") {
            app.explorer.branch = None;
            app.explorer.since = app.time;
        }
        left = techniques.left();
    }

    // its name as it is written, and what it has; never under the buttons
    let room = Rect::from_min_max(pos2(head.left() + 84.0, head.top()), pos2((left - 14.0).max(head.left() + 84.0), head.bottom()));
    let tp = p.with_clip_rect(room);
    tp.text(head.left_top() + vec2(84.0, 11.0), Align2::LEFT_CENTER, "H O S T", theme::display(8.5), theme::mix(theme::DIM, theme::GOLD, 0.7));
    let name = tp.text(head.left_top() + vec2(84.0, 29.0), Align2::LEFT_CENTER, &card.name, theme::font(20.0), if focus.is_some() { theme::SILVER } else { theme::MOON });
    let parts: Vec<(String, Color32)> = match focus {
        Some(f) => {
            // where one is: the host, then the technique opened
            let arrow = tp.text(pos2(name.right() + 10.0, name.center().y), Align2::LEFT_CENTER, "›", theme::font(18.0), theme::FAINT);
            tp.text(pos2(arrow.right() + 10.0, name.center().y), Align2::LEFT_CENTER, &branches[f].technique, theme::font(18.0), theme::TEXT);
            let entries = branches[f].counts.iter().sum::<u32>();
            vec![
                (format!("{} entr{}", thousands(entries as u64), if entries == 1 { "y" } else { "ies" }), theme::DIM),
                ("flagged entries first, highest score first".to_string(), theme::FAINT),
                ("click a line to open its row in the Timeline".to_string(), theme::FAINT),
                ("Esc: every technique".to_string(), theme::FAINT),
            ]
        }
        None => {
            let mut parts = vec![
                (format!("{} entries in {} {}", thousands(card.total() as u64), branches.len(), if branches.len() == 1 { "technique" } else { "techniques" }), theme::DIM),
                (format!("{} significant", thousands(card.counts[4] as u64)), if card.counts[4] > 0 { theme::EMBER } else { theme::FAINT }),
                (format!("{} candidate", thousands(card.counts[3] as u64)), if card.counts[3] > 0 { theme::AMBER } else { theme::FAINT }),
            ];
            if card.carved > 0 {
                parts.push((format!("{} carved", thousands(card.carved as u64)), theme::FROST));
            }
            if several {
                parts.push(("left and right arrows: the next host".to_string(), theme::FAINT));
            }
            parts.push(("Esc: the map".to_string(), theme::FAINT));
            parts
        }
    };
    facts(&tp, head.left_top() + vec2(84.0, 51.0), &parts, 11.5);
    ui.interact(room, ui.scope_id().with("explorer_head_text"), Sense::hover()).on_hover_text(match focus {
        Some(f) => format!("{} › {}\nEvery entry of this technique on this host. The order is fixed: flagged entries first, highest score first.", card.name, branches[f].technique),
        None => format!("{}\n{}\nA tile for each technique that persists on it. Tiles with flagged entries come first.", card.name, os_name(card.os)),
    });

    let body = Rect::from_min_max(pos2(rect.left() + 14.0, head.bottom() + 2.0), rect.right_bottom() - vec2(8.0, 10.0));
    let mut open: Option<String> = None;
    let app_ref: &App = app;
    ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| match focus {
        Some(f) => list(app_ref, ui, &branches[f], actions),
        None => tiles(app_ref, ui, &branches, grow, actions, &mut open),
    });
    if let Some(technique) = open {
        app.explorer.branch = Some(technique);
        app.explorer.since = app.time;
    }
}

/// The techniques of a host as tiles, each with its first entries written out.
fn tiles(app: &App, ui: &mut Ui, branches: &[Branch], grow: f32, actions: &mut Vec<Action>, open: &mut Option<String>) {
    const LINE: f32 = 23.0;
    egui::ScrollArea::vertical().id_salt("explorer_tiles").auto_shrink([false, false]).show(ui, |ui| {
        let w = ui.available_width() - 10.0;
        let gap = 12.0f32;
        let columns = (((w + gap) / 372.0).floor() as usize).clamp(1, 6);
        let tile_w = (w - gap * (columns as f32 - 1.0)) / columns as f32;
        let total = |b: &Branch| b.counts.iter().sum::<u32>() as usize;
        // every flagged entry of a technique is written, up to nine; with none, its first four
        let lines: Vec<usize> = branches.iter().map(|b| ((b.counts[3] + b.counts[4]) as usize).clamp(4, 9).min(b.rows.len())).collect();
        let height = |i: usize| 52.0 + LINE * lines[i] as f32 + if total(&branches[i]) > lines[i] { 26.0 } else { 8.0 };
        // each tile goes under the shortest column so far
        let mut tops = vec![0.0f32; columns];
        let places: Vec<(usize, f32)> = (0..branches.len())
            .map(|i| {
                let column = (0..columns).min_by(|a, b| tops[*a].total_cmp(&tops[*b])).unwrap_or(0);
                let at = (column, tops[column]);
                tops[column] += height(i) + gap;
                at
            })
            .collect();
        let (area, _) = ui.allocate_exact_size(vec2(w, tops.iter().copied().fold(0.0, f32::max)), Sense::hover());
        let p = ui.painter();
        for (i, b) in branches.iter().enumerate() {
            let tile = Rect::from_min_size(area.left_top() + vec2(places[i].0 as f32 * (tile_w + gap), places[i].1), vec2(tile_w, height(i)));
            if !ui.is_rect_visible(tile) {
                continue;
            }
            let appear = fx::ease((grow * 2.4 - i as f32 * 0.07).clamp(0.0, 1.0));
            let flagged = b.counts[3] + b.counts[4];
            let color = if b.counts[4] > 0 { theme::EMBER } else if flagged > 0 { theme::AMBER } else { theme::MOSS };
            if b.counts[4] > 0 {
                let beat = if app.effects { fx::pulse(app.time + i as f64 * 0.4, 2.6) } else { 0.5 };
                fx::halo(p, tile, 12, color, (0.42 + 0.3 * beat) * appear);
            }
            fx::card(p, tile, tint(theme::CARD, 0.94 * appear), if flagged > 0 { tint(color, 0.55 * appear) } else { theme::BORDER_SOFT });
            // its name, how many it has, and of what state
            let head = Rect::from_min_size(tile.min, vec2(tile_w, 44.0));
            let head_r = ui.interact(head, ui.scope_id().with(("tile", i)), Sense::click());
            if head_r.hovered() {
                p.rect_filled(head.shrink(3.0), 9, tint(theme::ACCENT, 0.09));
            }
            fx::diamond(p, tile.left_top() + vec2(17.0, 19.0), 3.0, tint(if flagged > 0 { color } else { theme::GOLD }, 0.9 * appear));
            // (the mark of a thing that opens, as on "+ N more")
            let go = p.text(tile.right_top() + vec2(-12.0, 18.0), Align2::RIGHT_CENTER, "›", theme::font(15.0), if head_r.hovered() { theme::ACCENT } else { tint(theme::DIM, appear) });
            let count = p.text(pos2(go.left() - 7.0, tile.top() + 19.0), Align2::RIGHT_CENTER, thousands(total(b) as u64), theme::font(12.0), tint(theme::DIM, appear));
            let mut name_right = count.left() - 10.0;
            let carved = b.rows.iter().filter(|&&row| theme::is_carved(&app.timeline.rows[row as usize].cols[col::STATE])).count();
            if carved > 0 {
                name_right = p.text(pos2(name_right, tile.top() + 19.0), Align2::RIGHT_CENTER, format!("{carved} carved"), theme::font(11.0), tint(theme::FROST, appear)).left() - 10.0;
            }
            if flagged > 0 {
                name_right = p.text(pos2(name_right, tile.top() + 19.0), Align2::RIGHT_CENTER, format!("{flagged} flagged"), theme::font(11.0), tint(color, appear)).left() - 10.0;
            }
            // (a name with a figure in it is written in the plain letter: the figures of the other one read badly)
            let letter = if b.technique.chars().any(|ch| ch.is_ascii_digit()) { theme::font(11.5) } else { theme::display(11.5) };
            p.with_clip_rect(Rect::from_min_max(tile.left_top(), pos2(name_right, tile.bottom()))).text(tile.left_top() + vec2(28.0, 19.0), Align2::LEFT_CENTER, b.technique.to_uppercase(), letter, tint(if flagged > 0 { theme::TEXT } else { theme::mix(theme::DIM, theme::GOLD, 0.6) }, appear));
            let bar = Rect::from_min_max(tile.left_top() + vec2(14.0, 37.0), tile.right_top() + vec2(-14.0, 40.0));
            let all: u32 = b.counts.iter().sum::<u32>().max(1);
            let mut x = bar.left();
            for slot in [4usize, 3, 0, 1, 2] {
                let part = bar.width() * b.counts[slot] as f32 / all as f32;
                if part > 0.0 {
                    p.rect_filled(Rect::from_min_max(pos2(x, bar.top()), pos2(x + part, bar.bottom())), 1, tint(theme::STATE[slot], 0.85 * appear));
                    x += part;
                }
            }
            let mut opens = head_r.clicked();
            head_r.on_hover_text(format!(
                "{}\n{} entr{}: {} significant · {} candidate · {} habitual · {} baseline · {} not evaluated{}\nThe thin bar shows those shares.\nClick: list every entry.",
                b.technique,
                thousands(total(b) as u64),
                if total(b) == 1 { "y" } else { "ies" },
                thousands(b.counts[4] as u64),
                thousands(b.counts[3] as u64),
                thousands(b.counts[0] as u64),
                thousands(b.counts[1] as u64),
                thousands(b.counts[2] as u64),
                if carved > 0 { format!("\n{carved} carved from the raw bytes of the disk") } else { String::new() }
            ));
            // what persists there, written out
            for (k, &row) in b.rows.iter().take(lines[i]).enumerate() {
                let line = Rect::from_min_size(tile.left_top() + vec2(8.0, 48.0 + LINE * k as f32), vec2(tile_w - 16.0, LINE - 2.0));
                let line_r = ui.interact(line, ui.scope_id().with(("tile_line", i, k)), Sense::click());
                let r = &app.timeline.rows[row as usize];
                if line_r.hovered() {
                    p.rect_filled(line, 5, theme::CARD_HI);
                } else if r.hunt.is_flagged() {
                    p.rect_filled(line, 5, tint(theme::state_color(r.hunt), 0.07 * appear));
                }
                score_mark(p, line.left_center() + vec2(4.0, 0.0), r, appear);
                // how an entry that is not on the live system came back: carved in frost, the others in violet
                let came_back = theme::recovered_color(&r.cols[col::STATE]);
                let mut right = line.right() - 4.0;
                if let Some(c) = came_back {
                    right = p.text(pos2(right - 2.0, line.center().y), Align2::RIGHT_CENTER, r.cols[col::STATE].replace('_', " "), theme::font(10.0), tint(c, appear)).left() - 8.0;
                    p.rect_filled(Rect::from_min_max(line.left_top() + vec2(0.0, 3.0), line.left_bottom() + vec2(2.5, -3.0)), 1, tint(c, appear));
                }
                let ink = match came_back {
                    Some(c) if theme::is_carved(&r.cols[col::STATE]) => theme::mix(theme::TEXT, c, 0.6),
                    _ if r.hunt.is_flagged() || line_r.hovered() => theme::TEXT,
                    _ => theme::DIM,
                };
                command_text(p, Rect::from_min_max(line.left_top() + vec2(42.0, 0.0), pos2(right, line.bottom())), &r.cols[col::COMMAND], 11.0, tint(ink, appear));
                if line_r.clicked() {
                    actions.push(Action::Select(Some(row)));
                }
                line_r.on_hover_text(row_tip(r));
            }
            if total(b) > lines[i] {
                let more = Rect::from_min_max(pos2(tile.left() + 8.0, tile.bottom() - 26.0), tile.right_bottom() - vec2(8.0, 5.0));
                let more_r = ui.interact(more, ui.scope_id().with(("tile_more", i)), Sense::click());
                p.text(more.left_center() + vec2(8.0, 0.0), Align2::LEFT_CENTER, format!("+ {} more  ›", thousands((total(b) - lines[i]) as u64)), theme::font(11.0), if more_r.hovered() { theme::ACCENT } else { tint(theme::FAINT, appear) });
                opens |= more_r.clicked();
                more_r.on_hover_text(format!("The tile shows the first {} of {}.\nClick: list all {} entries of {}.", lines[i], thousands(total(b) as u64), thousands(total(b) as u64), b.technique));
            }
            if opens {
                *open = Some(b.technique.clone());
            }
        }
    });
}

/// Everything a technique has on the host, a line an entry: what the hunt
/// flagged first, highest score first.
fn list(app: &App, ui: &mut Ui, b: &Branch, actions: &mut Vec<Action>) {
    const ROW: f32 = 30.0;
    let columns = [("SCORE", 54.0f32), ("HUNT", 104.0), ("STATE", 96.0), ("TIME (UTC)", 152.0), ("USER", 112.0)];
    let (head, _) = ui.allocate_exact_size(vec2(ui.available_width() - 8.0, 26.0), Sense::hover());
    ui.painter().rect_filled(head, 7, tint(theme::CARD, 0.9));
    // what each column is, said to whoever points at its name
    const ORDER: &str = "The order is fixed: flagged entries first, highest score first.";
    let tips = [
        "The score the hunt gave the entry, up to 100. A dot in place of a number: the entry has no score.",
        "The hunt result: significant, candidate, habitual, baseline or not evaluated.",
        "How the entry was found: live, deleted, carved, logged or in a previous version.",
        "The date of the entry, in UTC.",
        "The user the entry runs as, or the one who owns it.",
    ];
    let mut x = head.left() + 14.0;
    for (n, (name, width)) in columns.into_iter().enumerate() {
        ui.painter().text(pos2(x, head.center().y), Align2::LEFT_CENTER, name, theme::font(10.5), theme::DIM);
        ui.interact(Rect::from_min_max(pos2(x - 4.0, head.top()), pos2(x + width - 6.0, head.bottom())), ui.scope_id().with(("explorer_column", n)), Sense::hover()).on_hover_text(format!("{}\n{ORDER}", tips[n]));
        x += width;
    }
    let command = ui.painter().text(pos2(x, head.center().y), Align2::LEFT_CENTER, "COMMAND", theme::font(10.5), theme::DIM);
    ui.interact(Rect::from_min_max(pos2(x - 4.0, head.top()), pos2(command.right() + 10.0, head.bottom())), ui.scope_id().with("explorer_column_command"), Sense::hover()).on_hover_text(format!("What the entry runs. A path too long for its room shows its end, where the name of the file is.\n{ORDER}"));
    if b.more > 0 {
        let limit = ui.painter().text(head.right_center() - vec2(12.0, 0.0), Align2::RIGHT_CENTER, format!("showing the first {} · {} more in the Timeline", thousands(b.rows.len() as u64), thousands(b.more as u64)), theme::font(10.5), theme::DIM);
        ui.interact(limit.expand(4.0), ui.scope_id().with("explorer_limit"), Sense::hover()).on_hover_text(format!("This list stops at {} entries. The Timeline has every one of them: filter it by this host and this technique.", thousands(b.rows.len() as u64)));
    }
    ui.spacing_mut().item_spacing.y = 2.0;
    egui::ScrollArea::vertical().id_salt("explorer_list").auto_shrink([false, false]).show_rows(ui, ROW, b.rows.len(), |ui, range| {
        for n in range {
            let row = b.rows[n];
            let r = &app.timeline.rows[row as usize];
            let (line, resp) = ui.allocate_exact_size(vec2(ui.available_width() - 8.0, ROW), Sense::click());
            let p = ui.painter();
            let color = theme::state_color(r.hunt);
            let flagged = r.hunt.is_flagged();
            if app.selected == Some(row) {
                p.rect_filled(line, 7, tint(theme::ACCENT, 0.16));
                p.rect_stroke(line, 7, Stroke::new(1.0, tint(theme::ACCENT, 0.8)), egui::StrokeKind::Inside);
            } else if resp.hovered() {
                p.rect_filled(line, 7, theme::CARD_HI);
            } else if flagged {
                p.rect_filled(line, 7, tint(color, 0.09));
            } else if n % 2 == 0 {
                p.rect_filled(line, 7, tint(theme::CARD, 0.5));
            }
            if flagged {
                p.rect_filled(Rect::from_min_max(line.left_top() + vec2(0.0, 5.0), line.left_bottom() + vec2(3.0, -5.0)), 2, color);
            }
            let y = line.center().y;
            let mut x = line.left() + 14.0;
            score_mark(p, pos2(x, y), r, 1.0);
            x += columns[0].1;
            p.text(pos2(x, y), Align2::LEFT_CENTER, theme::state_label(data::state_slot(r.hunt)), theme::font(11.5), if flagged { color } else { theme::DIM });
            x += columns[1].1;
            let state = r.cols[col::STATE].as_str();
            let came_back = theme::recovered_color(state);
            p.text(pos2(x, y), Align2::LEFT_CENTER, state.replace('_', " "), theme::font(11.5), came_back.unwrap_or(theme::FAINT));
            if theme::is_carved(state) {
                p.rect_filled(Rect::from_min_max(line.right_top() + vec2(-3.0, 5.0), line.right_bottom() + vec2(0.0, -5.0)), 2, theme::FROST);
            }
            x += columns[2].1;
            p.text(pos2(x, y), Align2::LEFT_CENTER, r.when(19), theme::mono(11.5), if r.time.is_some() { theme::SILVER } else { theme::FAINT });
            x += columns[3].1;
            p.with_clip_rect(Rect::from_min_max(pos2(x, line.top()), pos2(x + columns[4].1 - 10.0, line.bottom()))).text(pos2(x, y), Align2::LEFT_CENTER, r.user(), theme::font(12.0), theme::DIM);
            x += columns[4].1;
            let ink = if theme::is_carved(state) {
                theme::mix(theme::TEXT, theme::FROST, 0.6)
            } else if flagged || resp.hovered() {
                theme::TEXT
            } else {
                theme::SILVER
            };
            command_text(p, Rect::from_min_max(pos2(x, line.top()), line.right_bottom() - vec2(8.0, 0.0)), &r.cols[col::COMMAND], 11.5, ink);
            if resp.clicked() {
                actions.push(Action::Select(Some(row)));
            }
            resp.on_hover_text(row_tip(r));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::data::Row;

    fn timeline() -> Timeline {
        let t = "2026-01-01 00:00:00.000";
        Timeline::from_rows(vec![
            Row::from_fields(t, "A", "windows:persistence:registry_run_key", "evil.exe", "significant", "50"),
            Row::from_fields(t, "A", "windows:persistence:registry_run_key", "calm.exe", "habitual", "0"),
            Row::from_fields(t, "A", "windows:persistence:windows_service", "svc.exe", "candidate", "20"),
            Row::from_fields(t, "B", "windows:persistence:registry_run_key", "evil.exe", "significant", "48"),
            Row::from_fields(t, "B", "linux:persistence:cron", "job", "habitual", "0"),
            Row::from_fields(t, "C", "linux:persistence:cron", "job", "habitual", "0"),
            Row::from_fields(t, "C", "windows:persistence:windows_service", "svc.exe", "habitual", "0"),
        ])
    }

    fn all(t: &Timeline) -> Vec<u32> {
        (0..t.rows.len() as u32).collect()
    }

    #[test]
    fn the_hosts_of_the_map_have_what_was_flagged_first() {
        let t = timeline();
        let cards = hosts(&t, &all(&t));
        assert_eq!(cards.iter().map(|c| (c.name.as_str(), c.total(), c.flagged(), c.top_score)).collect::<Vec<_>>(), [("A", 3, 2, 50), ("B", 2, 1, 48), ("C", 2, 0, 0)]);
        assert_eq!(cards[0].os, "windows");
        assert_eq!(cards[2].os, "linux");
    }

    #[test]
    fn a_thread_ties_two_hosts_with_the_same_flagged_entry_and_only_those() {
        let t = timeline();
        let cards = hosts(&t, &all(&t));
        // evil.exe is flagged on A and on B; svc.exe is flagged on A alone; the cron job on nobody
        assert_eq!(links(&t, &all(&t), &cards, 10), [(0, 1, 1)]);
        assert!(links(&t, &all(&t), &cards, 0).is_empty());
    }

    #[test]
    fn the_branches_of_a_host_are_its_techniques_with_the_flagged_rows_first() {
        let t = timeline();
        let b = branches(&t, &all(&t), "A", 1);
        assert_eq!(b.len(), 2);
        assert_eq!((b[0].technique.as_str(), b[0].counts[4], b[0].rows.as_slice(), b[0].more), (t.rows[0].technique.as_str(), 1, &[0u32][..], 1));
        assert_eq!((b[1].counts[3], b[1].rows.as_slice(), b[1].more), (1, &[2u32][..], 0));
        assert!(branches(&t, &all(&t), "nobody", 9).is_empty());
    }

    /// The hosts of the map as the window places them, in a field of this size.
    fn placed(n: usize, field: Rect) -> (Vec<(Pos2, f32)>, bool) {
        let room = (field.width() * field.height() / n as f32).sqrt();
        let big = (room * 0.23).clamp(6.0, 64.0);
        let mut places: Vec<(Pos2, f32)> = spiral(n).into_iter().enumerate().map(|(i, (x, y))| (field.center() + vec2(x * field.width() * 0.5, y * field.height() * 0.5), big * (0.45 + 0.55 * (1.0 - i as f32 / n as f32).sqrt()))).collect();
        let apart = settle(&mut places, field, 74.0, 40.0);
        (places, apart)
    }

    #[test]
    fn no_host_of_the_map_is_drawn_over_the_name_of_another() {
        // the map of a window 1280x720, of one 1500x940 and of a 4K screen, with the hosts a case has
        for (w, h) in [(796.0f32, 436.0f32), (1016.0, 656.0), (3300.0, 1800.0)] {
            let field = Rect::from_min_size(pos2(392.0, 190.0), vec2(w, h));
            for n in [2usize, 4, 7, 8, 12, 20] {
                // (as many as have room for their names: the window writes them only then)
                if (w * h / n as f32).sqrt() <= 96.0 {
                    continue;
                }
                let (places, apart) = placed(n, field);
                // (up to twelve hosts have room for their names in the map of the smallest window, and all of these in the others)
                assert!(apart || (n > 12 && w < 800.0), "{n} hosts in {w}x{h} were not parted");
                if !apart {
                    continue;
                }
                for (a, (ca, ra)) in places.iter().enumerate() {
                    let room_a = room_of(*ca, *ra, 74.0, 40.0);
                    assert!(field.expand(0.5).contains_rect(room_a), "{n} hosts in {w}x{h}: host {a} is outside the map ({room_a:?})");
                    for (b, (cb, rb)) in places.iter().enumerate().skip(a + 1) {
                        let room_b = room_of(*cb, *rb, 74.0, 40.0);
                        assert!(!room_a.intersects(room_b), "{n} hosts in {w}x{h}: hosts {a} and {b} are over each other ({room_a:?}, {room_b:?})");
                    }
                }
                // the same hosts are in the same places the next time
                assert_eq!(placed(n, field).0, places);
            }
        }
        // what was unsettled before: seven hosts in the map of a window 1280x720 were over each other
        let field = Rect::from_min_size(pos2(392.0, 190.0), vec2(796.0, 436.0));
        let raw: Vec<Rect> = spiral(7).into_iter().map(|(x, y)| room_of(field.center() + vec2(x * field.width() * 0.5, y * field.height() * 0.5), 51.0, 74.0, 40.0)).collect();
        assert!((0..7).any(|a| (a + 1..7).any(|b| raw[a].intersects(raw[b]))), "the spiral alone already keeps seven hosts apart: the test proves nothing");
        // two hosts in the very same place are parted; a field too small for one keeps it in its middle
        let mut same = vec![(pos2(500.0, 400.0), 30.0), (pos2(500.0, 400.0), 30.0)];
        assert!(settle(&mut same, field, 74.0, 40.0));
        assert!(!room_of(same[0].0, 30.0, 74.0, 40.0).intersects(room_of(same[1].0, 30.0, 74.0, 40.0)), "{same:?}");
        let mut one = vec![(pos2(0.0, 0.0), 30.0)];
        let small = Rect::from_min_size(pos2(100.0, 100.0), vec2(60.0, 50.0));
        assert!(settle(&mut one, small, 74.0, 40.0));
        assert_eq!(one[0].0.x, small.center().x);
        // no room for the names of forty hosts in the smallest map: said, so that the window writes only the first
        let mut many: Vec<(Pos2, f32)> = spiral(40).into_iter().map(|(x, y)| (field.center() + vec2(x * 300.0, y * 200.0), 20.0)).collect();
        assert!(!settle(&mut many, field, 74.0, 40.0));
    }

    #[test]
    fn the_map_keeps_every_host_inside_and_the_first_at_its_heart() {
        assert_eq!(spiral(0), []);
        assert_eq!(spiral(1), [(0.0, 0.0)]);
        let s = spiral(200);
        assert!(s.iter().all(|(x, y)| x.hypot(*y) <= 1.0001));
        let far = |i: usize| s[i].0.hypot(s[i].1);
        assert!(far(0) < far(50) && far(50) < far(199));
        // no two on top of each other
        let closest = (0..200).flat_map(|a| (a + 1..200).map(move |b| (a, b))).map(|(a, b)| (s[a].0 - s[b].0).hypot(s[a].1 - s[b].1)).fold(f32::MAX, f32::min);
        assert!(closest > 0.05, "{closest}");
    }
}
