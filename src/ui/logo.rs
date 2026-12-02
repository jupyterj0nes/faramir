//! The mark of the tool: a crescent moon crossed by an arrow, inside the ring
//! of a sight. Faramir is the ranger of the land of the moon, and what he does
//! here is hunt.
//!
//! The mark is drawn by this code, from its geometry, at whatever size is
//! asked: the same drawing in the window, in its title bar, in the task bar
//! and in the icon of the executable (`resources/faramir.ico`, written by
//! `FARAMIR_WRITE_ICON=1 cargo test --features ui --lib logo`).

/// Samples a side of each pixel: 5 by 5.
const SAMPLES: u32 = 5;

type P = (f32, f32);

fn sub(a: P, b: P) -> P {
    (a.0 - b.0, a.1 - b.1)
}
fn add(a: P, b: P) -> P {
    (a.0 + b.0, a.1 + b.1)
}
fn mul(a: P, k: f32) -> P {
    (a.0 * k, a.1 * k)
}
fn dot(a: P, b: P) -> f32 {
    a.0 * b.0 + a.1 * b.1
}
fn len(a: P) -> f32 {
    dot(a, a).sqrt()
}

/// How far `p` is from the segment `a`-`b`, and how far along it (0 to 1).
fn to_segment(p: P, a: P, b: P) -> (f32, f32) {
    let ab = sub(b, a);
    let t = (dot(sub(p, a), ab) / dot(ab, ab)).clamp(0.0, 1.0);
    (len(sub(p, add(a, mul(ab, t)))), t)
}

fn in_triangle(p: P, a: P, b: P, c: P) -> bool {
    let side = |u: P, v: P| (p.0 - v.0) * (u.1 - v.1) - (u.0 - v.0) * (p.1 - v.1);
    let (d1, d2, d3) = (side(a, b), side(b, c), side(c, a));
    !((d1 < 0.0 || d2 < 0.0 || d3 < 0.0) && (d1 > 0.0 || d2 > 0.0 || d3 > 0.0))
}

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

const fn rgb(r: u8, g: u8, b: u8) -> [f32; 3] {
    [r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0]
}

const SILVER_HI: [f32; 3] = rgb(248, 252, 249);
const SILVER_LO: [f32; 3] = rgb(150, 178, 164);
const GREEN_TAIL: [f32; 3] = rgb(40, 150, 100);
const GREEN: [f32; 3] = rgb(86, 214, 148);
const GREEN_TIP: [f32; 3] = rgb(222, 255, 236);
const BADGE_TOP: [f32; 3] = rgb(22, 40, 32);
const BADGE_BOTTOM: [f32; 3] = rgb(5, 10, 8);

// the arrow: from the lower left to the upper right
const TAIL: P = (-0.74, 0.62);
const HEAD: P = (0.60, -0.50);

/// What the mark is at one point of the square -1..1 (y down): a colour and
/// how much of it. `fine` adds what only shows at a size: the ring of the
/// sight, its ticks, the stars.
fn at(p: P, fine: bool) -> ([f32; 3], f32) {
    let d = {
        let v = sub(HEAD, TAIL);
        mul(v, 1.0 / len(v))
    };
    let n = (-d.1, d.0);
    let (shaft, along) = to_segment(p, TAIL, HEAD);
    let tip = add(HEAD, mul(d, 0.24));
    let head = in_triangle(p, tip, add(sub(HEAD, mul(d, 0.06)), mul(n, 0.15)), sub(sub(HEAD, mul(d, 0.06)), mul(n, 0.15)));
    // two pairs of feathers, swept back from the shaft
    let mut feather = f32::MAX;
    for k in [0.02f32, 0.17] {
        let root = add(TAIL, mul(d, k + 0.13));
        for side in [1.0f32, -1.0] {
            let end = add(add(TAIL, mul(d, k)), mul(n, 0.15 * side));
            feather = feather.min(to_segment(p, root, end).0);
        }
    }
    let arrow_colour = if along < 0.5 { mix(GREEN_TAIL, GREEN, along * 2.0) } else { mix(GREEN, GREEN_TIP, (along - 0.5) * 2.0) };
    if head {
        return (mix(GREEN, GREEN_TIP, 0.75 + dot(sub(p, HEAD), d) * 1.0), 1.0);
    }
    if shaft < 0.034 || feather < 0.030 {
        return (arrow_colour, 1.0);
    }
    // the arrow passes in front of the moon: a gap around it says so
    // (thinner at the small sizes of an icon, where it would eat the moon)
    let gap = if fine { 1.0 } else { 0.62 };
    let clear = shaft < 0.085 * gap || feather < 0.07 * gap || in_triangle(p, add(tip, mul(d, 0.07)), add(sub(HEAD, mul(d, 0.12)), mul(n, 0.22)), sub(sub(HEAD, mul(d, 0.12)), mul(n, 0.22)));

    // the crescent: a disc less a disc, lit from the upper left
    let moon = len(sub(p, (-0.07, 0.03))) < 0.56 && len(sub(p, (0.15, -0.13))) > 0.47;
    if moon && !clear {
        let light = ((p.0 + p.1) * 0.55 + 0.5).clamp(0.0, 1.0);
        return (mix(SILVER_HI, SILVER_LO, light), 1.0);
    }
    if fine && !clear {
        // three stars in the hollow of the moon
        for (c, r) in [((0.23f32, 0.15f32), 0.046f32), ((0.43, 0.01), 0.030), ((0.07, -0.37), 0.028)] {
            if len(sub(p, c)) < r {
                return (SILVER_HI, 0.95);
            }
        }
        // the ring of the sight and its four ticks
        let r = len(p);
        if (r - 0.86).abs() < 0.013 {
            return (GREEN, 0.55);
        }
        if (0.76..0.96).contains(&r) && (p.0.abs() < 0.020 || p.1.abs() < 0.020) {
            return (GREEN, 0.9);
        }
    }
    ([0.0; 3], 0.0)
}

/// The badge an icon sits on, at one point: a rounded square, darker at the
/// bottom, with a hairline of the green. None outside it.
fn badge_at(p: P) -> Option<[f32; 3]> {
    let q = (p.0.abs() - 0.74, p.1.abs() - 0.74);
    let outside = len((q.0.max(0.0), q.1.max(0.0))) + q.0.max(q.1).min(0.0) - 0.22;
    if outside >= 0.0 {
        None
    } else if outside > -0.035 {
        Some(mix(GREEN_TAIL, GREEN, 0.5 - p.1 * 0.5))
    } else {
        Some(mix(BADGE_TOP, BADGE_BOTTOM, p.1 * 0.5 + 0.5))
    }
}

/// The mark as `size` by `size` pixels, RGBA, not premultiplied. `badge` puts
/// it on a dark rounded square: an icon must read on any task bar.
pub fn rgba(size: u32, badge: bool) -> Vec<u8> {
    let size = size.max(1);
    // on a badge the mark is a little smaller, to leave it a margin
    let scale = if badge { 1.0 / 0.78 } else { 1.0 / 0.98 };
    let fine = size >= 40;
    let n = SAMPLES * SAMPLES;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (mut acc, mut alpha) = ([0.0f32; 3], 0.0f32);
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let u = (x as f32 + (sx as f32 + 0.5) / SAMPLES as f32) / size as f32 * 2.0 - 1.0;
                    let v = (y as f32 + (sy as f32 + 0.5) / SAMPLES as f32) / size as f32 * 2.0 - 1.0;
                    let (mark, how) = at((u * scale, v * scale), fine);
                    let (c, a) = if badge {
                        match badge_at((u, v)) {
                            Some(under) => (mix(under, mark, how), 1.0),
                            None => ([0.0; 3], 0.0),
                        }
                    } else {
                        (mark, how)
                    };
                    acc[0] += c[0] * a;
                    acc[1] += c[1] * a;
                    acc[2] += c[2] * a;
                    alpha += a;
                }
            }
            if alpha > 0.0 {
                for k in acc {
                    out.push((k / alpha * 255.0).round().clamp(0.0, 255.0) as u8);
                }
            } else {
                out.extend([0, 0, 0]);
            }
            out.push((alpha / n as f32 * 255.0).round().clamp(0.0, 255.0) as u8);
        }
    }
    out
}

/// The icon of the window: the mark on its badge.
pub fn window_icon() -> egui::IconData {
    egui::IconData { rgba: rgba(128, true), width: 128, height: 128 }
}

/// The mark as a texture of the window, to be drawn at any size.
pub fn texture(ctx: &egui::Context) -> egui::TextureHandle {
    const SIDE: u32 = 384;
    let image = egui::ColorImage::from_rgba_unmultiplied([SIDE as usize, SIDE as usize], &rgba(SIDE, false));
    ctx.load_texture("faramir_mark", image, egui::TextureOptions::LINEAR)
}

/// The sizes of the icon of the executable.
pub const ICON_SIZES: [u32; 6] = [16, 24, 32, 48, 64, 256];

fn png(side: u32, pixels: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut out);
    image::ImageEncoder::write_image(encoder, pixels, side, side, image::ExtendedColorType::Rgba8).expect("a PNG written to memory");
    out
}

/// The mark as a PNG of `side` pixels.
pub fn png_of(side: u32, badge: bool) -> Vec<u8> {
    png(side, &rgba(side, badge))
}

/// The icon of the executable: an .ico of the mark on its badge, a PNG per size.
pub fn ico() -> Vec<u8> {
    let images: Vec<(u32, Vec<u8>)> = ICON_SIZES.iter().map(|&s| (s, png_of(s, true))).collect();
    let mut out = Vec::new();
    out.extend(0u16.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend((images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len() as u32;
    for (side, data) in &images {
        // a side of 256 is written 0
        out.push(if *side >= 256 { 0 } else { *side as u8 });
        out.push(if *side >= 256 { 0 } else { *side as u8 });
        out.extend([0u8, 0]);
        out.extend(1u16.to_le_bytes());
        out.extend(32u16.to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in images {
        out.extend(data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(img: &[u8], side: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * side + x) * 4) as usize;
        [img[i], img[i + 1], img[i + 2], img[i + 3]]
    }

    #[test]
    fn the_mark_is_what_it_says() {
        let side = 200;
        let img = rgba(side, false);
        assert_eq!(img.len(), (side * side * 4) as usize);
        // the corners are empty, the middle of the crescent's back is silver
        assert_eq!(pixel(&img, side, 2, 2)[3], 0);
        assert_eq!(pixel(&img, side, side - 3, side - 3)[3], 0);
        let moon = pixel(&img, side, 54, 118);
        assert!(moon[3] == 255 && moon[0] > 140 && moon[1] > 160 && moon[2] > 150, "{moon:?}");
        // the arrow is green along its shaft and nearly white at its tip
        let shaft = pixel(&img, side, 97, 104);
        assert!(shaft[3] == 255 && shaft[1] > shaft[0] + 40 && shaft[1] > shaft[2] + 20, "{shaft:?}");
        let tip = pixel(&img, side, 172, 40);
        assert!(tip[3] > 200 && tip[0] > 150 && tip[1] > 220, "{tip:?}");
        // drawn twice it is the same
        assert_eq!(img, rgba(side, false));
        // on its badge nothing shows through, and the badge has round corners
        let icon = rgba(64, true);
        assert_eq!(pixel(&icon, 64, 32, 6)[3], 255);
        assert_eq!(pixel(&icon, 64, 0, 0)[3], 0);
        assert!(icon.chunks(4).filter(|p| p[3] == 255).count() > 64 * 64 * 6 / 10);
        // the smallest still shows the moon and the arrow: bright and green pixels
        let tiny = rgba(16, true);
        assert!(tiny.chunks(4).any(|p| p[0] > 180 && p[1] > 190 && p[2] > 180));
        assert!(tiny.chunks(4).any(|p| p[1] > 150 && p[1] > p[0] + 50));
        assert_eq!(window_icon().rgba.len(), 128 * 128 * 4);
    }

    #[test]
    fn the_icon_of_the_executable_is_the_mark() {
        let bytes = ico();
        assert_eq!(&bytes[..6], &[0, 0, 1, 0, ICON_SIZES.len() as u8, 0]);
        // every entry points at a PNG inside the file
        for i in 0..ICON_SIZES.len() {
            let e = &bytes[6 + 16 * i..6 + 16 * (i + 1)];
            let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
            let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
            assert_eq!(&bytes[offset..offset + 8], b"\x89PNG\r\n\x1a\n", "entry {i}");
            assert!(offset + size <= bytes.len());
            assert_eq!(e[0] as u32, if ICON_SIZES[i] >= 256 { 0 } else { ICON_SIZES[i] });
        }
        // the file the executable is built with is this one (FARAMIR_WRITE_ICON=1 writes it)
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("resources");
        if std::env::var_os("FARAMIR_WRITE_ICON").is_some() {
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("faramir.ico"), &bytes).unwrap();
            std::fs::write(root.join("faramir.png"), png_of(512, true)).unwrap();
            std::fs::write(root.join("faramir-mark.png"), png_of(512, false)).unwrap();
        }
        let kept = std::fs::read(root.join("faramir.ico")).expect("resources/faramir.ico: write it with FARAMIR_WRITE_ICON=1 cargo test --features ui --lib logo");
        assert!(kept == bytes, "resources/faramir.ico is not the mark this code draws: write it again with FARAMIR_WRITE_ICON=1");
    }
}
