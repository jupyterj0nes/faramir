//! The look of the window: a forest at dusk. Deep greens for what is quiet,
//! silver for what is read, ember for what a hunt found.

use egui::{Color32, CornerRadius, FontFamily, FontId, Margin, Stroke, TextStyle, Visuals};

use crate::hunt::Hunt;

pub const BG: Color32 = Color32::from_rgb(7, 12, 10);
/// The top of the sky: night, a little blue.
pub const NIGHT: Color32 = Color32::from_rgb(9, 16, 25);
/// The moon, and what it lights.
pub const MOON: Color32 = Color32::from_rgb(232, 240, 234);
/// Worn gold: the ornaments, the names of things.
pub const GOLD: Color32 = Color32::from_rgb(212, 182, 118);
pub const BG_DEEP: Color32 = Color32::from_rgb(4, 8, 7);
pub const PANEL: Color32 = Color32::from_rgb(12, 20, 17);
pub const CARD: Color32 = Color32::from_rgb(17, 28, 23);
pub const CARD_HI: Color32 = Color32::from_rgb(23, 38, 31);
pub const BORDER: Color32 = Color32::from_rgb(38, 60, 49);
pub const BORDER_SOFT: Color32 = Color32::from_rgb(26, 42, 34);
pub const TEXT: Color32 = Color32::from_rgb(226, 235, 228);
pub const DIM: Color32 = Color32::from_rgb(134, 158, 144);
pub const FAINT: Color32 = Color32::from_rgb(84, 106, 94);

/// The ranger's green: what the window answers with.
pub const ACCENT: Color32 = Color32::from_rgb(86, 214, 148);
pub const SILVER: Color32 = Color32::from_rgb(201, 214, 207);
pub const EMBER: Color32 = Color32::from_rgb(255, 104, 72);
pub const AMBER: Color32 = Color32::from_rgb(244, 186, 72);
pub const MOSS: Color32 = Color32::from_rgb(64, 132, 96);
pub const STEEL: Color32 = Color32::from_rgb(104, 146, 186);
pub const ASH: Color32 = Color32::from_rgb(110, 124, 116);
pub const VIOLET: Color32 = Color32::from_rgb(168, 140, 255);
/// What came back from the raw bytes of a disk: the light of frost, unlike any state of the hunt.
pub const FROST: Color32 = Color32::from_rgb(104, 214, 240);

/// The colour of a row that is not on the live system, by how it came back:
/// carved out of raw bytes, or read from what was deleted, an older copy or a log.
pub fn recovered_color(state: &str) -> Option<Color32> {
    match state {
        "" | "live" => None,
        s if s.starts_with("carved") => Some(FROST),
        _ => Some(VIOLET),
    }
}

/// Whether a row was carved (`carved`, `carved_deleted`).
pub fn is_carved(state: &str) -> bool {
    state.starts_with("carved")
}

/// The colour of a hunt state, by its slot in `data::STATES`.
pub const STATE: [Color32; 5] = [MOSS, STEEL, ASH, AMBER, EMBER];

pub fn state_color(h: Hunt) -> Color32 {
    STATE[super::data::state_slot(h)]
}

pub fn state_label(slot: usize) -> &'static str {
    ["habitual", "baseline", "not evaluated", "candidate", "significant"][slot.min(4)]
}

pub fn verdict_color(v: &str) -> Color32 {
    match v {
        "confirmed" => EMBER,
        "suspicious" => AMBER,
        "benign" => MOSS,
        _ => DIM,
    }
}

/// `c` at `a` of its strength (0 to 1).
pub fn tint(c: Color32, a: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), (a.clamp(0.0, 1.0) * 255.0) as u8)
}

/// Between two colours.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

/// The colour of a score, 0 to 100: moss, amber, ember.
pub fn heat(score: f32) -> Color32 {
    let s = (score / 100.0).clamp(0.0, 1.0);
    if s < 0.3 {
        mix(MOSS, AMBER, s / 0.3)
    } else {
        mix(AMBER, EMBER, ((s - 0.3) / 0.4).min(1.0))
    }
}

pub fn font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

/// The letter of titles: Cinzel, capitals cut as in stone.
pub fn display(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("display".into()))
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

pub fn apply(ctx: &egui::Context) {
    // titles in Cinzel (SIL Open Font License, resources/fonts/OFL.txt); what it
    // has no glyph for comes from the letter of everything else
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("cinzel".to_owned(), std::sync::Arc::new(egui::FontData::from_static(include_bytes!("../../resources/fonts/Cinzel-Regular.ttf"))));
    let mut family = vec!["cinzel".to_owned()];
    family.extend(fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default());
    fonts.families.insert(FontFamily::Name("display".into()), family);
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::Theme::Dark);
    let mut v = Visuals::dark();
    v.override_text_color = None;
    v.panel_fill = PANEL;
    v.window_fill = CARD;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(10);
    v.extreme_bg_color = BG_DEEP;
    v.faint_bg_color = Color32::from_rgb(10, 17, 14);
    v.code_bg_color = BG_DEEP;
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = tint(ACCENT, 0.28);
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.text_edit_bg_color = Some(BG_DEEP);
    v.window_shadow = egui::epaint::Shadow { offset: [0, 10], blur: 32, spread: 0, color: Color32::from_black_alpha(170) };
    v.popup_shadow = egui::epaint::Shadow { offset: [0, 6], blur: 20, spread: 0, color: Color32::from_black_alpha(150) };

    let w = &mut v.widgets;
    let r = CornerRadius::same(8);
    w.noninteractive.bg_fill = PANEL;
    w.noninteractive.weak_bg_fill = PANEL;
    w.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SOFT);
    w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    w.noninteractive.corner_radius = r;
    w.inactive.bg_fill = CARD_HI;
    w.inactive.weak_bg_fill = CARD_HI;
    w.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    w.inactive.fg_stroke = Stroke::new(1.0, SILVER);
    w.inactive.corner_radius = r;
    w.hovered.bg_fill = mix(CARD_HI, ACCENT, 0.18);
    w.hovered.weak_bg_fill = mix(CARD_HI, ACCENT, 0.18);
    w.hovered.bg_stroke = Stroke::new(1.0, tint(ACCENT, 0.8));
    w.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    w.hovered.corner_radius = r;
    w.active.bg_fill = mix(CARD_HI, ACCENT, 0.32);
    w.active.weak_bg_fill = mix(CARD_HI, ACCENT, 0.32);
    w.active.bg_stroke = Stroke::new(1.0, ACCENT);
    w.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    w.active.corner_radius = r;
    w.open.bg_fill = CARD_HI;
    w.open.weak_bg_fill = CARD_HI;
    w.open.bg_stroke = Stroke::new(1.0, ACCENT);
    w.open.corner_radius = r;
    ctx.set_visuals(v);
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Small, FontId::new(11.5, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(13.5, FontFamily::Proportional)),
            (TextStyle::Heading, FontId::new(21.0, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace)),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.window_margin = Margin::same(18);
        style.spacing.interact_size = egui::vec2(40.0, 26.0);
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating = false;
        style.interaction.selectable_labels = false;
        style.interaction.tooltip_delay = 0.25;
        style.animation_time = 0.14;
    });
}
