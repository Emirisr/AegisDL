use egui::{Color32, ColorImage, CornerRadius, FontId, Stroke, TextStyle, Visuals};

/// Pure Neutral Carbon / Zinc Dark Palette (Linear / Vercel / Cursor / Cobalt lineage — zero blue tint)
pub const BG_CANVAS: Color32 = Color32::from_rgb(0x09, 0x09, 0x0B); // #09090B
pub const BG_SURFACE: Color32 = Color32::from_rgb(0x11, 0x11, 0x14); // #111114
pub const BG_ELEVATED: Color32 = Color32::from_rgb(0x18, 0x18, 0x1C); // #18181C
pub const BG_HOVER: Color32 = Color32::from_rgb(0x22, 0x22, 0x27); // #222227
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(0x1E, 0x1E, 0x23); // #1E1E23
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x2D, 0x2D, 0x34); // #2D2D34

/// Strictly 2-tone text hierarchy: 1 primary tone for key items + 1 unified secondary tone for all metadata
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF4, 0xF4, 0xF5); // #F4F4F5
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x86, 0x86, 0x90); // #868690
pub const TEXT_MUTED: Color32 = TEXT_SECONDARY; // Unified secondary tone (never a 3rd gray shade)

/// Unified calm button palette (identical resting surface to sibling buttons — never tense/lit-up)
pub const CTA_BG: Color32 = BG_ELEVATED; // #18181C
pub const CTA_BG_HOVER: Color32 = BG_HOVER; // #222227
pub const CTA_BG_PRESSED: Color32 = Color32::from_rgb(0x14, 0x14, 0x18);
pub const CTA_BORDER: Color32 = BORDER_SUBTLE; // #1E1E23
pub const CTA_BORDER_HOVER: Color32 = BORDER_STRONG; // #2D2D34
pub const CTA_TEXT: Color32 = TEXT_PRIMARY; // #F4F4F5
pub const CTA_DISABLED_BG: Color32 = Color32::from_rgb(0x13, 0x13, 0x16);
pub const CTA_DISABLED_BORDER: Color32 = Color32::from_rgb(0x1B, 0x1B, 0x20);
pub const CTA_DISABLED_TEXT: Color32 = TEXT_MUTED; // #5A5A64

pub const PROGRESS_FILL: Color32 = Color32::from_rgb(0xE4, 0xE4, 0xE7);

pub const SAFE_TEXT: Color32 = Color32::from_rgb(0x5E, 0xC2, 0x8B);
pub const SAFE_BG: Color32 = Color32::from_rgb(0x13, 0x22, 0x1B);
pub const SAFE_BORDER: Color32 = Color32::from_rgb(0x22, 0x47, 0x34);

pub const WARN_TEXT: Color32 = Color32::from_rgb(0xE0, 0xB8, 0x66);
pub const WARN_BG: Color32 = Color32::from_rgb(0x23, 0x1D, 0x12);
pub const WARN_BORDER: Color32 = Color32::from_rgb(0x4D, 0x3D, 0x1F);

pub const DANGER_TEXT: Color32 = Color32::from_rgb(0xF0, 0x71, 0x78);
pub const DANGER_BG: Color32 = Color32::from_rgb(0x24, 0x13, 0x15);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(0x57, 0x23, 0x27);

const ICON_PNG_BYTES: &[u8] = include_bytes!("../../assets/icon.png");

pub fn apply_neutral_carbon_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    let mut visuals = Visuals::dark();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_SURFACE;
    visuals.extreme_bg_color = BG_ELEVATED;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.code_bg_color = BG_ELEVATED;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = Color32::from_rgb(0x2C, 0x2C, 0x33);
    visuals.selection.stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.window_corner_radius = CornerRadius::same(10);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = Color32::from_rgb(0x2A, 0x2A, 0x30);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(0x2A, 0x2A, 0x30);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    visuals.widgets.open.bg_fill = BG_HOVER;
    visuals.widgets.open.weak_bg_fill = BG_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = CornerRadius::same(7);

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.combo_height = 240.0;
    style.spacing.interact_size = egui::vec2(40.0, 30.0);
    style.spacing.window_margin = egui::Margin::same(16);

    style.text_styles.insert(TextStyle::Heading, FontId::proportional(18.0));
    style.text_styles.insert(TextStyle::Body, FontId::proportional(13.5));
    style.text_styles.insert(TextStyle::Button, FontId::proportional(13.0));
    style.text_styles.insert(TextStyle::Small, FontId::proportional(11.5));
    style.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.0));

    ctx.set_style(style);
}

pub fn load_window_icon() -> egui::IconData {
    let img = image::load_from_memory(ICON_PNG_BYTES)
        .expect("embedded icon.png must decode")
        .resize_exact(64, 64, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let (width, height) = img.dimensions();
    egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }
}

pub fn load_header_icon_texture(ctx: &egui::Context) -> egui::TextureHandle {
    let img = image::load_from_memory(ICON_PNG_BYTES)
        .expect("embedded icon.png must decode")
        .resize_exact(64, 64, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    ctx.load_texture("aegisdl_logo", color_image, egui::TextureOptions::LINEAR)
}
