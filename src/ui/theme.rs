use egui::{Color32, ColorImage, CornerRadius, FontId, Stroke, TextStyle, Visuals};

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

const ICON_PNG_BYTES: &[u8] = include_bytes!("../../assets/icon.png");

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
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.combo_height = 240.0;
    style.spacing.interact_size = egui::vec2(40.0, 30.0);
    style.spacing.window_margin = egui::Margin::same(16);

    style.text_styles.insert(TextStyle::Heading, FontId::proportional(19.0));
    style.text_styles.insert(TextStyle::Body, FontId::proportional(13.5));
    style.text_styles.insert(TextStyle::Button, FontId::proportional(13.0));
    style.text_styles.insert(TextStyle::Small, FontId::proportional(11.5));
    style.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.0));

    ctx.set_style(style);
}

/// Loads the real designed squircle PNG icon for the Windows titlebar & taskbar.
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

/// Loads the real designed icon as an egui TextureHandle for crisp rendering inside the header bar.
pub fn load_header_icon_texture(ctx: &egui::Context) -> egui::TextureHandle {
    let img = image::load_from_memory(ICON_PNG_BYTES)
        .expect("embedded icon.png must decode")
        .resize_exact(64, 64, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    ctx.load_texture("aegisdl_logo", color_image, egui::TextureOptions::LINEAR)
}
