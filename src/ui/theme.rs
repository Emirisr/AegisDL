use egui::{Color32, CornerRadius, FontId, Stroke, TextStyle, Visuals};

/// Matte Obsidian Dark Mode palette (zero neon glow, zero navy-blue slop)
pub const BG_CANVAS: Color32 = Color32::from_rgb(0x0B, 0x0C, 0x0E); // #0B0C0E
pub const BG_SURFACE: Color32 = Color32::from_rgb(0x14, 0x15, 0x18); // #141518
pub const BG_ELEVATED: Color32 = Color32::from_rgb(0x1C, 0x1E, 0x22); // #1C1E22
pub const BG_HOVER: Color32 = Color32::from_rgb(0x23, 0x26, 0x2C); // #23262C
pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(0x26, 0x28, 0x2E); // #26282E

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xEC, 0xEE, 0xF2); // #ECEEF2
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x84, 0x89, 0x94); // #848994
pub const TEXT_DIM: Color32 = Color32::from_rgb(0x5E, 0x63, 0x6E); // #5E636E

pub const ACCENT_SLATE: Color32 = Color32::from_rgb(0x4E, 0x79, 0xA7); // #4E79A7
pub const ACCENT_FILL: Color32 = Color32::from_rgb(0x25, 0x3B, 0x54); // #253B54
pub const ACCENT_BORDER: Color32 = Color32::from_rgb(0x5B, 0x82, 0xAD); // #5B82AD

pub const SAFE_BG: Color32 = Color32::from_rgb(0x16, 0x29, 0x20);
pub const SAFE_BORDER: Color32 = Color32::from_rgb(0x2D, 0x6A, 0x4F);
pub const SAFE_TEXT: Color32 = Color32::from_rgb(0x6C, 0xC4, 0x98);

pub const WARN_BG: Color32 = Color32::from_rgb(0x2B, 0x24, 0x15);
pub const WARN_BORDER: Color32 = Color32::from_rgb(0x8C, 0x6F, 0x32);
pub const WARN_TEXT: Color32 = Color32::from_rgb(0xD8, 0xB8, 0x6E);

pub const DANGER_BG: Color32 = Color32::from_rgb(0x2C, 0x16, 0x18);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(0x7F, 0x29, 0x29);
pub const DANGER_TEXT: Color32 = Color32::from_rgb(0xE0, 0x7A, 0x82);

pub fn apply_matte_obsidian_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    let mut visuals = Visuals::dark();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_SURFACE;
    visuals.extreme_bg_color = BG_ELEVATED;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.code_bg_color = BG_ELEVATED;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = ACCENT_FILL;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BORDER);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
    visuals.window_corner_radius = CornerRadius::same(8);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_BORDER);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = ACCENT_FILL;
    visuals.widgets.active.weak_bg_fill = ACCENT_FILL;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_BORDER);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.widgets.open.bg_fill = BG_ELEVATED;
    visuals.widgets.open.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, ACCENT_BORDER);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = CornerRadius::same(6);

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.window_margin = egui::Margin::same(16);

    style.text_styles.insert(TextStyle::Heading, FontId::proportional(20.0));
    style.text_styles.insert(TextStyle::Body, FontId::proportional(14.0));
    style.text_styles.insert(TextStyle::Button, FontId::proportional(13.5));
    style.text_styles.insert(TextStyle::Small, FontId::proportional(12.0));
    style.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.5));

    ctx.set_style(style);
}

/// Generates a clean, minimal matte dark 32x32 geometric shield icon for the Windows taskbar/titlebar.
pub fn build_app_icon() -> egui::IconData {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            let fx = (x as f32 + 0.5) / size as f32;
            let fy = (y as f32 + 0.5) / size as f32;

            // Rounded matte charcoal tile background
            let dx = (fx - 0.5).abs();
            let dy = (fy - 0.5).abs();
            let in_tile = dx <= 0.45 && dy <= 0.45 && (dx < 0.36 || dy < 0.36 || ((dx - 0.36).hypot(dy - 0.36) <= 0.09));
            if !in_tile {
                continue;
            }

            // Shield silhouette in center
            let sx = (fx - 0.5).abs();
            let in_shield = if (0.20..=0.52).contains(&fy) {
                sx <= 0.25
            } else if (0.52..=0.80).contains(&fy) {
                let t = (fy - 0.52) / 0.28;
                sx <= 0.25 * (1.0 - t * t * 0.95)
            } else {
                false
            };

            // Inner vertical hairline slit (minimal shield crest)
            let is_slit = in_shield && (0.34..=0.64).contains(&fy) && sx <= 0.04;

            let color = if is_slit {
                [0xEC, 0xEE, 0xF2, 0xFF]
            } else if in_shield {
                [0x4E, 0x79, 0xA7, 0xFF]
            } else if dx > 0.41 || dy > 0.41 {
                [0x26, 0x28, 0x2E, 0xFF]
            } else {
                [0x14, 0x15, 0x18, 0xFF]
            };
            rgba[idx..idx + 4].copy_from_slice(&color);
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}
