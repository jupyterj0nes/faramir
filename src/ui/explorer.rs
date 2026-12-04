//! The explorer: the hosts of the case as lights on a map of the night, and,
//! one opened, everything that persists on it around it, a branch a technique.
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
    let mut cards: Vec<HostCard> = data::by_host(t, shown).into_iter().map(|(name, counts)| HostCard { name, os: "", counts, top_score: 0 }).collect();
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

/// What the view remembers.
#[derive(Debug, Default)]
pub struct State {
    /// The host opened; none: the map.
    pub host: Option<String>,
    /// The technique of the host opened wide, its entries large enough to point
    /// at and listed at the side; none: every technique has its share of the ring.
    pub branch: Option<String>,
    /// When the map or the host was opened: what it shows opens from there.
    pub since: f64,
    key: Option<u64>,
    cards: Vec<HostCard>,
    links: Vec<(usize, usize, u32)>,
    branch_key: Option<(u64, String)>,
    branches: Vec<Branch>,
    /// The first line of the list at the side that is shown.
    list_at: f32,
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
    let mut from = 0.0f32;
    // what was flagged starts at the top
    for slot in [4usize, 3, 0, 1, 2] {
        if counts[slot] == 0 {
            continue;
        }
        let span = std::f32::consts::TAU * counts[slot] as f32 / total as f32;
        let gap = if span > 0.2 { 0.03 } else { 0.0 };
        fx::arc(p, c, r, from + gap, from + span - gap, Stroke::new(width, tint(theme::STATE[slot], alpha)));
        from += span;
    }
}

/// What a host is, drawn small: the panes of a window, or the prompt of a shell.
fn os_glyph(p: &Painter, c: Pos2, size: f32, os: &str, color: Color32) {
    if os == "linux" {
        let s = Stroke::new(1.6, color);
        p.line_segment([c + vec2(-size * 0.55, -size * 0.4), c + vec2(-size * 0.05, 0.0)], s);
        p.line_segment([c + vec2(-size * 0.05, 0.0), c + vec2(-size * 0.55, size * 0.4)], s);
        p.line_segment([c + vec2(size * 0.1, size * 0.42), c + vec2(size * 0.6, size * 0.42)], s);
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
        Some(host) => one(app, ui, &p, rect, &resp, &host, actions),
    }
}

/// The map: every host of the rows shown.
fn map(app: &mut App, p: &Painter, rect: Rect, resp: &egui::Response, actions: &mut Vec<Action>) {
    let cards = &app.explorer.cards;
    let n = cards.len();
    p.text(rect.left_top() + vec2(22.0, 20.0), Align2::LEFT_CENTER, "T H E   L A N D", theme::display(13.0), theme::mix(theme::DIM, theme::GOLD, 0.7));
    p.text(rect.left_top() + vec2(22.0, 40.0), Align2::LEFT_CENTER, format!("{n} host(s) · what the hunt flagged is at the heart · click one to see what persists on it"), theme::font(11.5), theme::FAINT);
    if n == 0 {
        p.text(rect.center(), Align2::CENTER_CENTER, "no host in the rows shown", theme::font(14.0), theme::DIM);
        return;
    }
    let grow = open_grow(app, 1.1);
    let field = Rect::from_min_max(rect.left_top() + vec2(70.0, 78.0), rect.right_bottom() - vec2(70.0, 58.0));
    let most = cards.iter().map(|c| c.total()).max().unwrap_or(1).max(1) as f32;
    let room = (field.width() * field.height() / n as f32).sqrt();
    let big = (room * 0.23).clamp(6.0, 40.0);
    // every host has its name while there is room for it; past that, the first ones
    let named = room > 96.0;
    let first = if room > 44.0 { 10 } else { 0 };
    let pointer = resp.hover_pos();
    let places: Vec<(Pos2, f32)> = spiral(n)
        .into_iter()
        .enumerate()
        .map(|(i, (x, y))| {
            let drift = if app.effects { vec2((app.time * 0.31 + i as f64 * 1.7).sin() as f32, (app.time * 0.27 + i as f64 * 2.3).cos() as f32) * 2.2 } else { vec2(0.0, 0.0) };
            let c = field.center() + vec2(x * field.width() * 0.5, y * field.height() * 0.5) * grow + drift;
            (c, big * (0.45 + 0.55 * (cards[i].total() as f32 / most).sqrt()))
        })
        .collect();
    let over = pointer.and_then(|q| places.iter().enumerate().filter(|(_, (c, r))| (q - *c).length() < r + 8.0).min_by(|a, b| (q - a.1 .0).length().total_cmp(&(q - b.1 .0).length())).map(|(i, _)| i));

    // the same flagged entry on two hosts: a thread between them, with a light going along it
    for (k, &(a, b, shared)) in app.explorer.links.iter().enumerate() {
        let (from, to) = (places[a].0, places[b].0);
        let lit = over == Some(a) || over == Some(b);
        p.line_segment([from, to], Stroke::new(if lit { 1.8 } else { 1.0 }, tint(theme::EMBER, (if lit { 0.75 } else { 0.22 }) * grow)));
        if app.effects {
            let u = ((app.time * 0.35 + k as f64 * 0.37) % 1.0) as f32;
            let head = from + (to - from) * u;
            fx::streak(p, from + (to - from) * (u - 0.12).max(0.0), head, 2.0, tint(theme::AMBER, 0.8 * grow));
        }
        if lit {
            p.text(from + (to - from) * 0.5 + vec2(0.0, -9.0), Align2::CENTER_CENTER, format!("{shared} shared"), theme::font(10.5), theme::AMBER);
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
        state_ring(p, c, r, &card.counts, (r * 0.22).clamp(2.0, 6.0), grow);
        if r > 12.0 {
            os_glyph(p, c, r * 0.62, card.os, tint(if flagged > 0 { theme::MOON } else { theme::DIM }, grow));
        }
        if named || hot || i < first {
            if hot && !named {
                // over its neighbours, on a ground of its own
                let g = p.layout_no_wrap(card.name.clone(), theme::font(13.0), theme::TEXT);
                p.rect_filled(Rect::from_center_size(c + vec2(0.0, r + 21.0), g.size() + vec2(22.0, 38.0)), 8, tint(theme::BG_DEEP, 0.92));
            }
            p.text(c + vec2(0.0, r + 13.0), Align2::CENTER_CENTER, &card.name, theme::font(if hot { 13.0 } else { 11.5 }), tint(if flagged > 0 || hot { theme::TEXT } else { theme::DIM }, grow));
            if flagged > 0 && (named || hot) {
                p.text(c + vec2(0.0, r + 28.0), Align2::CENTER_CENTER, format!("{flagged} flagged"), theme::font(10.5), tint(color, grow));
            }
        }
    }
    // what the colours are
    let mut x = rect.left() + 22.0;
    let y = rect.bottom() - 22.0;
    for slot in [4usize, 3, 0, 1, 2] {
        p.circle_filled(pos2(x + 4.0, y), 4.0, theme::STATE[slot]);
        let drawn = p.text(pos2(x + 13.0, y), Align2::LEFT_CENTER, theme::state_label(slot), theme::font(10.5), theme::FAINT);
        x = drawn.right() + 16.0;
    }
    if !app.explorer.links.is_empty() {
        p.line_segment([pos2(x, y), pos2(x + 22.0, y)], Stroke::new(1.2, tint(theme::EMBER, 0.6)));
        p.text(pos2(x + 28.0, y), Align2::LEFT_CENTER, "the same flagged entry on both hosts", theme::font(10.5), theme::FAINT);
    }
    if let Some(i) = over {
        let card = &cards[i];
        let text = format!("{}\n{} row(s) · {} significant · {} candidate{}", card.name, thousands(card.total() as u64), card.counts[4], card.counts[3], if card.top_score > 0 { format!(" · highest score {}", card.top_score) } else { String::new() });
        if resp.clicked() {
            actions.push(Action::OpenHost(Some(card.name.clone())));
        }
        resp.clone().on_hover_text_at_pointer(text);
    }
}

/// One host: its techniques around it, and on each branch what persists there.
fn one(app: &mut App, ui: &mut Ui, p: &Painter, rect: Rect, resp: &egui::Response, host: &str, actions: &mut Vec<Action>) {
    let key = (app.generation, host.to_string());
    if app.explorer.branch_key.as_ref() != Some(&key) {
        app.explorer.branches = branches(&app.timeline, &app.shown, host, 400);
        app.explorer.branch_key = Some(key);
    }
    // a technique the host does not have is not kept open
    if app.explorer.branch.as_ref().is_some_and(|b| !app.explorer.branches.iter().any(|x| &x.technique == b)) {
        app.explorer.branch = None;
    }
    let focus: Option<usize> = app.explorer.branch.as_ref().and_then(|b| app.explorer.branches.iter().position(|x| &x.technique == b));
    let mut open_branch: Option<Option<String>> = None;
    let Some(card) = app.explorer.cards.iter().find(|c| c.name == host).cloned() else { return };
    let branches = &app.explorer.branches.clone();
    let grow = open_grow(app, 1.0);
    let panel_w = if rect.width() > 1000.0 { 340.0 } else { 0.0 };
    let stage = Rect::from_min_max(rect.left_top() + vec2(10.0, 54.0), rect.right_bottom() - vec2(panel_w + 10.0, 14.0));
    let c = stage.center();
    let reach = (stage.width().min(stage.height()) * 0.5 - 30.0).max(120.0);
    let (hub_r, inner, outer) = (reach * 0.30, reach * 0.60, reach);
    let pointer = resp.hover_pos();

    // rings of the night around the host
    for (k, r) in [hub_r, inner, outer].into_iter().enumerate() {
        p.circle_stroke(c, r * grow, Stroke::new(1.0, tint(theme::BORDER, 0.35 - 0.08 * k as f32)));
    }
    // every technique has a share of the ring; the one opened takes most of it
    let mut weights: Vec<f32> = branches.iter().map(|b| (b.rows.len().min(90) as f32).sqrt() + 1.6).collect();
    if let Some(f) = focus {
        let others: f32 = weights.iter().enumerate().filter(|(i, _)| *i != f).map(|x| *x.1).sum();
        weights[f] = (others * 2.6).max(4.0);
    }
    let whole: f32 = weights.iter().sum::<f32>().max(1.0);
    let turn = -0.5 * (1.0 - grow) + if app.effects { (app.time * 0.012) as f32 } else { 0.0 };
    let mut from = turn;
    let mut nodes: Vec<(Pos2, f32, u32)> = Vec::new();
    let mut hub_over: Option<usize> = None;
    for (n, b) in branches.iter().enumerate() {
        let span = std::f32::consts::TAU * weights[n] / whole;
        let mid = from + span * 0.5 - std::f32::consts::FRAC_PI_2;
        let dir = vec2(mid.cos(), mid.sin());
        let hub = c + dir * hub_r * grow;
        let flagged = b.counts[3] + b.counts[4];
        let color = if b.counts[4] > 0 { theme::EMBER } else if flagged > 0 { theme::AMBER } else { theme::MOSS };
        // from the host to the technique, with a light going out along it
        p.line_segment([c + dir * 46.0, hub], Stroke::new(if flagged > 0 { 1.6 } else { 1.0 }, tint(color, if flagged > 0 { 0.6 } else { 0.32 })));
        if app.effects {
            let u = ((app.time * if flagged > 0 { 0.6 } else { 0.25 } + n as f64 * 0.31) % 1.0) as f32;
            let a = c + dir * 46.0;
            fx::streak(p, a + (hub - a) * (u - 0.25).max(0.0), a + (hub - a) * u, 2.2, tint(color, 0.85 * grow));
        }
        // what persists there: the flagged on the outer rings, the rest inside
        let pad = (0.05f32).min(span * 0.12);
        let opened = focus == Some(n);
        // closed, a technique shows its first entries small; opened, all it has, large
        let mut left = if opened { b.rows.as_slice() } else { &b.rows[..b.rows.len().min(if focus.is_some() { 24 } else { 90 })] };
        let mut ring = outer;
        let gap = if opened { 21.0f32 } else { 13.0f32 };
        while !left.is_empty() && ring > inner - 1.0 {
            let fits = ((((span - 2.0 * pad) * ring) / gap) as usize).max(1);
            let take = fits.min(left.len());
            for (k, &row) in left[..take].iter().enumerate() {
                let a = from + pad + (span - 2.0 * pad) * (k as f32 + 0.5) / take as f32 - std::f32::consts::FRAC_PI_2;
                let at = c + vec2(a.cos(), a.sin()) * ring * grow;
                let r = &app.timeline.rows[row as usize];
                let size = if r.hunt.is_flagged() { 4.2 + (r.score as f32 / 60.0).min(1.0) * 3.4 } else if opened { 5.0 } else { 2.3 } + if opened && r.hunt.is_flagged() { 2.0 } else { 0.0 };
                if r.hunt.is_flagged() {
                    let c2 = theme::heat(r.score as f32);
                    let beat = if app.effects { fx::pulse(app.time + row as f64 * 0.17, 2.0) } else { 0.5 };
                    p.line_segment([hub, at], Stroke::new(1.0, tint(c2, 0.28 * grow)));
                    fx::glow_disc(p, at, size * (2.6 + beat), tint(c2, (0.16 + 0.14 * beat) * grow));
                    p.circle_filled(at, size, tint(c2, grow));
                    if app.selected == Some(row) {
                        p.circle_stroke(at, size + 4.0, Stroke::new(1.6, theme::MOON));
                    }
                } else {
                    p.circle_filled(at, size, tint(theme::state_color(r.hunt), (if opened { 0.85 } else if focus.is_some() { 0.3 } else { 0.55 }) * grow));
                }
                // (with a technique opened, the entries of the others are not what is pointed at)
                if opened || focus.is_none() {
                    nodes.push((at, size, row));
                }
            }
            left = &left[take..];
            ring -= gap;
        }
        // the technique
        let hot = pointer.is_some_and(|q| (q - hub).length() < 22.0);
        if hot {
            hub_over = Some(n);
        }
        if opened {
            p.circle_stroke(hub, 13.0, Stroke::new(1.6, tint(theme::MOON, 0.9 * grow)));
        }
        fx::glow_disc(p, hub, if hot { 24.0 } else { 17.0 }, tint(color, 0.22 * grow));
        p.circle_filled(hub, if hot { 8.5 } else { 7.0 }, tint(theme::CARD, grow));
        state_ring(p, hub, if hot { 8.5 } else { 7.0 }, &b.counts, 2.6, grow);
        // (with a technique opened the others are close together: each says its name when pointed at)
        if (span > 0.16 || hot || flagged > 0) && (focus.is_none() || opened || hot) {
            // its name, outward of it, on a ground of its own so what is behind does not cross it
            let align = if dir.x > 0.35 {
                Align2::LEFT_CENTER
            } else if dir.x < -0.35 {
                Align2::RIGHT_CENTER
            } else {
                Align2::CENTER_CENTER
            };
            let at = hub + dir * if align == Align2::CENTER_CENTER { 30.0 } else { 16.0 };
            let name = if b.technique.chars().count() > 26 { format!("{}…", b.technique.chars().take(25).collect::<String>()) } else { b.technique.clone() };
            let total: u32 = b.counts.iter().sum();
            let count = if flagged > 0 { format!("{total} · {flagged} flagged") } else { format!("{total}") };
            let g = p.layout_no_wrap(name.clone(), theme::font(if hot { 12.5 } else { 11.0 }), theme::TEXT);
            let wide = g.size().x.max(count.len() as f32 * 5.4) + 12.0;
            let ground = Rect::from_center_size(at + vec2(align.x().to_factor() * -wide + wide * 0.5, 0.0), vec2(wide, 30.0));
            p.rect_filled(ground, 6, tint(if opened { theme::CARD_HI } else { theme::BG_DEEP }, 0.82 * grow));
            // the name is as good a place to click as the point it names
            if pointer.is_some_and(|q| ground.expand(3.0).contains(q)) {
                hub_over = Some(n);
                p.rect_stroke(ground, 6, Stroke::new(1.0, tint(theme::ACCENT, 0.7)), egui::StrokeKind::Outside);
            }
            p.text(at + vec2(0.0, -7.0), align, name, theme::font(if hot { 12.5 } else { 11.0 }), tint(if flagged > 0 || hot { theme::TEXT } else { theme::DIM }, grow));
            p.text(at + vec2(0.0, 7.0), align, count, theme::font(10.0), tint(if flagged > 0 { color } else { theme::FAINT }, grow));
        }
        from += span;
    }
    // the host itself
    let color = if card.counts[4] > 0 { theme::EMBER } else if card.flagged() > 0 { theme::AMBER } else { theme::ACCENT };
    let beat = if app.effects { fx::pulse(app.time, 3.0) } else { 0.5 };
    fx::glow_disc(p, c, 92.0 + 10.0 * beat, tint(color, 0.13 + 0.07 * beat));
    p.circle_filled(c, 44.0, tint(theme::CARD, 0.97));
    state_ring(p, c, 44.0, &card.counts, 5.0, 1.0);
    if app.effects {
        fx::arc(p, c, 51.0, (app.time * 0.8) as f32, (app.time * 0.8) as f32 + 1.1, Stroke::new(1.4, tint(theme::MOON, 0.6)));
    }
    os_glyph(p, c - vec2(0.0, 9.0), 17.0, card.os, theme::MOON);
    p.text(c + vec2(0.0, 13.0), Align2::CENTER_CENTER, thousands(card.total() as u64), theme::font(13.0), theme::TEXT);
    p.text(c + vec2(0.0, 27.0), Align2::CENTER_CENTER, "entries", theme::font(9.5), theme::FAINT);

    // its name, and the way back
    p.text(rect.left_top() + vec2(22.0, 20.0), Align2::LEFT_CENTER, card.name.chars().flat_map(|ch| [ch.to_ascii_uppercase(), ' ']).collect::<String>().trim_end(), theme::display(15.0), theme::MOON);
    let help = if focus.is_some() { "click an entry or a line of the list to open its row · click the technique again, or Esc, to close it" } else { "click a technique to open it · left and right arrows: the next host · Esc: the map" };
    p.text(rect.left_top() + vec2(22.0, 40.0), Align2::LEFT_CENTER, format!("{} technique(s) · {} significant · {} candidate · {help}", branches.len(), card.counts[4], card.counts[3]), theme::font(11.5), theme::FAINT);
    let back = Rect::from_min_size(pos2(stage.left() + 12.0, stage.bottom() - 34.0), vec2(96.0, 26.0));
    let back_r = ui.interact(back, ui.scope_id().with("explorer_back"), Sense::click());
    p.rect_filled(back, 8, tint(theme::CARD_HI, if back_r.hovered() { 1.0 } else { 0.8 }));
    p.rect_stroke(back, 8, Stroke::new(1.0, theme::BORDER), egui::StrokeKind::Inside);
    p.text(back.center(), Align2::CENTER_CENTER, "‹  All hosts", theme::font(12.0), theme::SILVER);
    if back_r.clicked() {
        app.explorer.branch = None;
        actions.push(Action::OpenHost(None));
    }

    // what was flagged on it, to read
    let mut list_over: Option<u32> = None;
    if panel_w > 0.0 {
        let panel = Rect::from_min_max(pos2(rect.right() - panel_w, rect.top() + 14.0), rect.right_bottom() - vec2(12.0, 14.0));
        fx::card(p, panel, tint(theme::CARD, 0.9), theme::BORDER_SOFT);
        fx::diamond(p, panel.left_top() + vec2(18.0, 19.0), 3.0, tint(theme::GOLD, 0.85));
        let title = match focus {
            Some(f) => format!("{} · {}", branches[f].technique.to_uppercase(), branches[f].counts.iter().sum::<u32>()),
            None => "FLAGGED ON THIS HOST".to_string(),
        };
        p.with_clip_rect(panel.shrink(8.0)).text(panel.left_top() + vec2(28.0, 19.0), Align2::LEFT_CENTER, title, theme::display(11.0), theme::mix(theme::DIM, theme::GOLD, 0.6));
        let mut flagged: Vec<u32> = match focus {
            // everything the technique has, what was flagged first (the order of its branch)
            Some(f) => branches[f].rows.clone(),
            None => branches.iter().flat_map(|b| b.rows.iter().copied()).filter(|&r| app.timeline.rows[r as usize].hunt.is_flagged()).collect(),
        };
        if focus.is_none() {
            flagged.sort_by_key(|&r| std::cmp::Reverse(app.timeline.rows[r as usize].score));
        }
        if flagged.is_empty() {
            p.text(panel.center(), Align2::CENTER_CENTER, "nothing flagged here: click a technique to see what it has", theme::font(12.0), theme::FAINT);
        }
        let line_h = 46.0f32;
        let fit = ((panel.height() - 46.0) / line_h) as usize;
        // the wheel, over the list, goes down it
        let pages = flagged.len().saturating_sub(fit);
        if pointer.is_some_and(|q| panel.contains(q)) {
            let wheel = ui.input(|i| i.smooth_scroll_delta.y);
            app.explorer.list_at = (app.explorer.list_at - wheel / line_h).clamp(0.0, pages as f32);
        }
        let first = (app.explorer.list_at.round() as usize).min(pages);
        if pages > 0 {
            let track = Rect::from_min_max(pos2(panel.right() - 6.0, panel.top() + 40.0), pos2(panel.right() - 3.0, panel.bottom() - 26.0));
            p.rect_filled(track, 1, tint(theme::BORDER, 0.6));
            let h = (track.height() * fit as f32 / flagged.len() as f32).max(18.0);
            p.rect_filled(Rect::from_min_size(pos2(track.left(), track.top() + (track.height() - h) * first as f32 / pages as f32), vec2(3.0, h)), 1, theme::ACCENT);
        }
        for (i, &row) in flagged.iter().skip(first).take(fit).enumerate() {
            let line = Rect::from_min_size(panel.left_top() + vec2(10.0, 38.0 + line_h * i as f32), vec2(panel.width() - 22.0, line_h - 4.0));
            let lr = ui.interact(line, ui.scope_id().with(("explorer_flagged", i)), Sense::click());
            let r = &app.timeline.rows[row as usize];
            let appear = fx::ease((grow * 2.0 - i as f32 * 0.1).clamp(0.0, 1.0));
            if lr.hovered() {
                list_over = Some(row);
            }
            p.rect_filled(line, 7, tint(if lr.hovered() { theme::CARD_HI } else { theme::BG_DEEP }, 0.8 * appear));
            let pill = Rect::from_min_size(line.left_top() + vec2(8.0, 6.0), vec2(34.0, 16.0));
            p.rect_filled(pill, 8, tint(theme::heat(r.score as f32), 0.92 * appear));
            p.text(pill.center(), Align2::CENTER_CENTER, r.score, theme::font(11.0), theme::BG_DEEP);
            let clip = p.with_clip_rect(line.shrink2(vec2(6.0, 0.0)));
            let what = if focus.is_some() { format!("{}  ·  {}", theme::state_label(data::state_slot(r.hunt)), r.cols[col::TIME].get(..16).unwrap_or(&r.cols[col::TIME])) } else { r.technique.clone() };
            clip.text(line.left_top() + vec2(50.0, 14.0), Align2::LEFT_CENTER, what, theme::font(11.5), tint(if focus.is_some() { theme::state_color(r.hunt) } else { theme::SILVER }, appear));
            clip.text(line.left_top() + vec2(8.0, 32.0), Align2::LEFT_CENTER, &r.cols[col::COMMAND], theme::mono(10.5), tint(theme::TEXT, appear));
            if lr.clicked() {
                actions.push(Action::Select(Some(row)));
            }
            lr.on_hover_text(format!("{}\n\n{}", r.cols[col::COMMAND], r.cols[col::WHY]));
        }
        if flagged.len() > fit {
            p.text(panel.center_bottom() - vec2(0.0, 12.0), Align2::CENTER_CENTER, format!("{} to {} of {} · the wheel shows the rest", first + 1, (first + fit).min(flagged.len()), flagged.len()), theme::font(10.5), theme::FAINT);
        }
        if let Some(f) = focus.filter(|f| branches[*f].more > 0) {
            p.text(panel.center_bottom() - vec2(0.0, 26.0), Align2::CENTER_CENTER, format!("+ {} more are in the timeline", branches[f].more), theme::font(10.5), theme::FAINT);
        }
    }
    // the entry under the pointer, or the one pointed at in the list
    // (a point of a few pixels is not asked to be hit: the nearest within reach is taken)
    let near = pointer.filter(|q| stage.contains(*q) && hub_over.is_none()).and_then(|q| nodes.iter().filter(|(at, size, _)| (q - *at).length() < (size + 6.0).max(16.0)).min_by(|a, b| (q - a.0).length().total_cmp(&(q - b.0).length()))).map(|n| n.2);
    if let Some(row) = near.or(list_over) {
        if let Some((at, size, _)) = nodes.iter().find(|n| n.2 == row) {
            p.circle_stroke(*at, size + 5.0, Stroke::new(1.8, theme::MOON));
            fx::glow_disc(p, *at, 26.0, tint(theme::MOON, 0.22));
            if list_over.is_some() {
                p.line_segment([c, *at], Stroke::new(1.0, tint(theme::MOON, 0.35)));
            }
        }
    }
    if let Some(row) = near {
        let r = &app.timeline.rows[row as usize];
        let text = format!("{}  ·  {}{}\n{}\n{}", r.technique, theme::state_label(data::state_slot(r.hunt)), if r.score > 0 { format!("  ·  score {}", r.score) } else { String::new() }, r.cols[col::TIME].get(..19).unwrap_or(&r.cols[col::TIME]), r.cols[col::COMMAND].chars().take(240).collect::<String>());
        if resp.clicked() {
            actions.push(Action::Select(Some(row)));
        }
        resp.clone().on_hover_text_at_pointer(text);
    } else if let Some(n) = hub_over {
        let b = &branches[n];
        let total: u32 = b.counts.iter().sum();
        let text = format!("{}\n{} entr{} · click to {}", b.technique, total, if total == 1 { "y" } else { "ies" }, if focus == Some(n) { "close it" } else { "open it: its entries large, and listed at the side" });
        if resp.clicked() {
            open_branch = Some(if focus == Some(n) { None } else { Some(b.technique.clone()) });
        }
        resp.clone().on_hover_text_at_pointer(text);
    }
    if let Some(branch) = open_branch {
        app.explorer.branch = branch;
        app.explorer.since = app.time;
        app.explorer.list_at = 0.0;
    }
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
