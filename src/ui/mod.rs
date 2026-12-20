pub mod theme;

use crate::config::{AppConfig, DownloadMode, PlaylistScope, VideoQuality};
use crate::engine::{
    analyze_url, execute_download_job, new_slot_cancel_map, url_has_specific_video_id,
    url_looks_like_playlist, ActiveSlotView, DownloadJobView, EngineEvent, GateState, GateStrip,
    JobRequest, JobStatus, ProbedMedia, SlotCancelMap,
};
use crate::security::defender::locate_mpcmdrun;
use crate::security::integrity::ToolSuite;
use crate::security::SecurityAudit;
use crate::ui::theme::{
    BG_CANVAS, BG_ELEVATED, BG_HOVER, BG_SURFACE, BORDER_STRONG, BORDER_SUBTLE, CTA_BG,
    CTA_BG_HOVER, CTA_BG_PRESSED, CTA_BORDER, CTA_BORDER_HOVER, CTA_DISABLED_BG,
    CTA_DISABLED_BORDER, CTA_DISABLED_TEXT, CTA_TEXT, DANGER_BG, DANGER_BORDER, DANGER_TEXT,
    PROGRESS_FILL, SAFE_BG, SAFE_BORDER, SAFE_TEXT, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
    WARN_BG, WARN_BORDER, WARN_TEXT,
};
use chrono::Local;
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, TextureHandle, Vec2};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Downloads,
    Settings,
}

const MAX_COLUMN_WIDTH: f32 = 760.0;
const PLAYLIST_COLUMN_WIDTH: f32 = 880.0;
const NAV_TAB_SIZE: Vec2 = Vec2::new(96.0, 28.0);
const ACTION_BTN_SIZE: Vec2 = Vec2::new(112.0, 38.0);
const PICKER_BTN_SIZE: Vec2 = Vec2::new(112.0, 28.0);
const CONTROL_COMBO_WIDTH: f32 = 168.0;
const SMALL_BTN_SIZE: Vec2 = Vec2::new(76.0, 26.0);
const TOAST_DURATION_SECS: f32 = 3.5;

pub struct AegisApp {
    rt: Arc<Runtime>,
    cfg: AppConfig,
    tools: Result<ToolSuite, String>,
    defender_path: Option<String>,
    logo_tex: TextureHandle,
    tab: ActiveTab,
    tab_changed_at: Instant,

    url_input: String,
    mode: DownloadMode,
    quality: VideoQuality,
    playlist_scope: PlaylistScope,

    inspecting: bool,
    inspect_error: Option<String>,
    probed: Option<ProbedMedia>,
    picker_search: String,

    next_job_id: u64,
    jobs: Vec<DownloadJobView>,
    cancel_flags: HashMap<u64, Arc<AtomicBool>>,
    slot_cancel_maps: HashMap<u64, SlotCancelMap>,

    tx: UnboundedSender<EngineEvent>,
    rx: UnboundedReceiver<EngineEvent>,
    status_banner: Option<(String, bool, Instant)>,
}

impl AegisApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: Arc<Runtime>) -> Self {
        theme::apply_neutral_carbon_theme(&cc.egui_ctx);
        let logo_tex = theme::load_header_icon_texture(&cc.egui_ctx);
        let cfg = AppConfig::load();
        // Clean up any orphaned quarantine temp files from previous force-closed runs (non-blocking)
        let q_clean_dir = cfg.output_dir.clone();
        rt.spawn_blocking(move || {
            crate::security::quarantine::cleanup_stale_quarantine(&q_clean_dir);
        });
        let tools = ToolSuite::discover_and_verify(cfg.verify_tool_hashes)
            .map_err(|e| e.to_string());
        let defender_path = locate_mpcmdrun().map(|p| p.display().to_string());
        let (tx, rx) = unbounded_channel();

        let mode = cfg.default_mode;
        let quality = cfg.default_quality;
        let playlist_scope = cfg.default_playlist_scope;

        Self {
            rt,
            cfg,
            tools,
            defender_path,
            logo_tex,
            tab: ActiveTab::Downloads,
            tab_changed_at: Instant::now() - std::time::Duration::from_secs(1),
            url_input: String::new(),
            mode,
            quality,
            playlist_scope,
            inspecting: false,
            inspect_error: None,
            probed: None,
            picker_search: String::new(),
            next_job_id: 1,
            jobs: Vec::new(),
            cancel_flags: HashMap::new(),
            slot_cancel_maps: HashMap::new(),
            tx,
            rx,
            status_banner: None,
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                EngineEvent::AnalyzeFinished(res) => {
                    self.inspecting = false;
                    match res {
                        Ok(media) => {
                            self.inspect_error = None;
                            // Show picker when:
                            // - User explicitly chose "Select Items" on a playlist, OR
                            // - Generic webpage returned multiple mixed assets.
                            let wants_picker = (url_looks_like_playlist(&self.url_input)
                                && self.playlist_scope == PlaylistScope::SelectItems
                                && media.items.len() > 1)
                                || (media.extractor.contains("Web Sniffer")
                                    && media.items.len() > 1);
                            if wants_picker {
                                self.picker_search.clear();
                                self.probed = Some(media);
                            } else {
                                self.probed = None;
                                self.launch_download_job(ctx, None, None);
                            }
                        }
                        Err(e) => {
                            self.probed = None;
                            self.inspect_error = Some(e);
                        }
                    }
                }
                EngineEvent::BatchStarted { id, total_count } => {
                    if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
                        job.total_items = total_count;
                        job.completed_items = 0;
                    }
                }
                EngineEvent::JobUpdated {
                    id,
                    status,
                    progress,
                    detail,
                    gates,
                } => {
                    if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
                        job.status = status;
                        job.progress = progress;
                        job.detail = detail;
                        job.gates = gates;
                    }
                }
                EngineEvent::SlotUpdated {
                    id,
                    slot_num,
                    title,
                    detail,
                    progress,
                    indeterminate,
                } => {
                    if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
                        if let Some(slot) =
                            job.active_slots.iter_mut().find(|s| s.slot_num == slot_num)
                        {
                            slot.title = title;
                            slot.detail = detail;
                            slot.progress = progress;
                            slot.indeterminate = indeterminate;
                        } else {
                            job.active_slots.push(ActiveSlotView {
                                slot_num,
                                title,
                                detail,
                                progress,
                                indeterminate,
                            });
                            job.active_slots.sort_by_key(|s| s.slot_num);
                        }
                    }
                }
                EngineEvent::SlotFinished {
                    id,
                    slot_num,
                    done_count,
                    total_count,
                } => {
                    if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
                        job.active_slots.retain(|s| s.slot_num != slot_num);
                        job.completed_items = done_count;
                        job.total_items = total_count;
                        if total_count > 0 {
                            job.progress = (done_count as f32 / total_count as f32).clamp(0.0, 0.99);
                        }
                    }
                }
                EngineEvent::JobFinished {
                    id,
                    status,
                    detail,
                    gates,
                    audit,
                    released_files,
                    output_folder,
                } => {
                    self.cancel_flags.remove(&id);
                    self.slot_cancel_maps.remove(&id);
                    if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
                        job.status = status;
                        job.progress = if status == JobStatus::Completed {
                            1.0
                        } else {
                            job.progress
                        };
                        job.detail = detail;
                        job.gates = gates;
                        job.audit = audit;
                        job.released_files = released_files;
                        job.output_folder = output_folder;
                        job.active_slots.clear();
                        if matches!(status, JobStatus::Blocked) {
                            job.expanded = true;
                        }
                    }
                }
            }
        }
    }

    /// Unified single-button Download entry point:
    /// Automatically analyzes unknown/generic websites (showing a picker only when a webpage has
    /// multiple distinct assets), while known media platforms, playlists, and direct media links
    /// begin downloading immediately with zero extra clicks!
    fn on_download_clicked(&mut self, ctx: &egui::Context) {
        let url = self.url_input.trim().to_string();
        if url.is_empty() || self.inspecting || self.tools.is_err() {
            return;
        }
        self.inspect_error = None;
        self.probed = None;

        let wants_playlist_picker =
            url_looks_like_playlist(&url) && self.playlist_scope == PlaylistScope::SelectItems;

        if !wants_playlist_picker && is_direct_download_candidate(&url) {
            self.launch_download_job(ctx, None, None);
            return;
        }

        // Generic webpage OR "Select Items" playlist mode: inspect automatically behind Download
        self.inspecting = true;
        let tx = self.tx.clone();
        let tools = self.tools.as_ref().ok().cloned();
        let verify_hashes = self.cfg.verify_tool_hashes;
        let egui_ctx = ctx.clone();

        self.rt.spawn(async move {
            let res = analyze_url(tools, url, verify_hashes).await;
            let _ = tx.send(EngineEvent::AnalyzeFinished(res));
            egui_ctx.request_repaint();
        });
    }

    fn launch_download_job(
        &mut self,
        ctx: &egui::Context,
        selected_items: Option<Vec<crate::engine::ProbedItem>>,
        playlist_title: Option<String>,
    ) {
        let url = self.url_input.trim().to_string();
        if url.is_empty() {
            return;
        }

        let id = self.next_job_id;
        self.next_job_id += 1;

        let cancel = Arc::new(AtomicBool::new(false));
        let slot_cancels = new_slot_cancel_map();
        self.cancel_flags.insert(id, cancel.clone());
        self.slot_cancel_maps.insert(id, slot_cancels.clone());

        self.jobs.insert(
            0,
            DownloadJobView {
                id,
                url: url.clone(),
                mode: self.mode,
                quality: self.quality,
                status: JobStatus::Queued,
                progress: 0.0,
                completed_items: 0,
                total_items: 0,
                detail: "Preparing...".into(),
                gates: GateStrip::default(),
                audit: SecurityAudit::default(),
                released_files: Vec::new(),
                output_folder: None,
                active_slots: Vec::new(),
                created_at: Local::now(),
                expanded: false,
            },
        );

        let scope = if url_looks_like_playlist(&url) {
            self.playlist_scope
        } else {
            PlaylistScope::ThisVideo
        };

        let req = JobRequest {
            id,
            url,
            mode: self.mode,
            quality: self.quality,
            playlist_scope: scope,
            selected_items,
            playlist_title,
        };
        let cfg = self.cfg.clone();
        let tools = self.tools.as_ref().ok().cloned();
        let tx = self.tx.clone();
        let egui_ctx = ctx.clone();

        self.rt.spawn(async move {
            execute_download_job(req, cfg, tools, cancel, slot_cancels, tx, move || {
                egui_ctx.request_repaint();
            })
            .await;
        });
    }

    fn reverify_tools(&mut self) {
        self.tools = ToolSuite::discover_and_verify(self.cfg.verify_tool_hashes)
            .map_err(|e| e.to_string());
        self.defender_path = locate_mpcmdrun().map(|p| p.display().to_string());
        match &self.tools {
            Ok(_) => {
                self.status_banner = Some(("All binaries verified.".into(), true, Instant::now()));
            }
            Err(e) => {
                self.status_banner = Some((e.clone(), false, Instant::now()));
            }
        }
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);

        // Auto-dismiss transient success toast smoothly (60/144fps while countdown bar drains)
        if let Some((_, ok, created_at)) = &self.status_banner
            && *ok
        {
            if created_at.elapsed().as_secs_f32() >= TOAST_DURATION_SECS {
                self.status_banner = None;
            } else {
                ctx.request_repaint();
            }
        }

        // Minimal Frameless Header Bar (pure neutral carbon, zero VPN/status bloat)
        egui::TopBottomPanel::top("aegis_header")
            .frame(
                Frame::NONE
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 14))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Image::new(&self.logo_tex)
                            .fit_to_exact_size(Vec2::splat(22.0)),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("AegisDL")
                            .size(16.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );

                    // Smooth sliding segmented pill navigation (Apple / Linear / Vercel micro-interaction)
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let prev_tab = self.tab;
                        sliding_segmented_tabs(ctx, ui, &mut self.tab);
                        if self.tab != prev_tab {
                            self.tab_changed_at = Instant::now();
                        }
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 0)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let target_col_w = if self.tab == ActiveTab::Downloads
                            && url_looks_like_playlist(&self.url_input)
                        {
                            PLAYLIST_COLUMN_WIDTH
                        } else {
                            MAX_COLUMN_WIDTH
                        };
                        let anim_col_w = ctx.animate_value_with_time(
                            egui::Id::new("aegis_col_width_slide"),
                            target_col_w,
                            0.18,
                        );
                        let col_w = ui.available_width().min(anim_col_w);
                        let side_pad = ((ui.available_width() - col_w) * 0.5).max(0.0);

                        // Generous calm centering when idle (like Cobalt / Claude / Raycast)
                        let top_space = if self.tab == ActiveTab::Downloads
                            && self.jobs.is_empty()
                            && self.probed.is_none()
                            && self.inspect_error.is_none()
                            && self.tools.is_ok()
                        {
                            ((ui.available_height() - 180.0) * 0.34).clamp(32.0, 140.0)
                        } else {
                            28.0
                        };
                        // Subtle smooth slide-in & fade transition on tab switch (~160ms)
                        let switch_elapsed = self.tab_changed_at.elapsed().as_secs_f32();
                        let switch_t = (switch_elapsed / 0.16).clamp(0.0, 1.0);
                        let eased_t = 1.0 - (1.0 - switch_t).powi(3);
                        if switch_t < 1.0 {
                            ctx.request_repaint();
                        }
                        let slide_y = (1.0 - eased_t) * 6.0;
                        ui.add_space(top_space + slide_y);

                        ui.horizontal(|ui| {
                            if side_pad > 0.0 {
                                ui.add_space(side_pad);
                            }
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    if switch_t < 1.0 {
                                        ui.multiply_opacity(0.35 + 0.65 * eased_t);
                                    }
                                    match self.tab {
                                        ActiveTab::Downloads => self.render_downloads_view(ctx, ui),
                                        ActiveTab::Settings => self.render_settings_view(ui),
                                    }
                                },
                            );
                        });
                        ui.add_space(28.0);
                    });
            });
    }
}

impl AegisApp {
    fn render_downloads_view(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        // Only surface tool error if something is actually broken
        let mut trigger_reverify = false;
        if let Err(ref err) = self.tools {
            full_width_card(ui, DANGER_BG, DANGER_BORDER, 10, 14, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(err).color(DANGER_TEXT).size(12.5));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_sized(SMALL_BTN_SIZE, egui::Button::new("Retry"))
                            .clicked()
                        {
                            trigger_reverify = true;
                        }
                    });
                });
            });
            ui.add_space(12.0);
        }
        if trigger_reverify {
            self.reverify_tools();
        }

        // UNIFIED COMMAND BAR (Paste + Download equal 104x38; ZERO Analyze button!)
        full_width_card(ui, BG_SURFACE, BORDER_SUBTLE, 12, 14, |ui| {
            let mut enter_pressed = false;
            ui.horizontal(|ui| {
                // 2 equal 112x38 buttons + 2x8px gaps = 240px
                let input_w = (ui.available_width() - 240.0).max(200.0);
                let resp = ui.add_sized(
                    Vec2::new(input_w, ACTION_BTN_SIZE.y),
                    egui::TextEdit::singleline(&mut self.url_input)
                        .hint_text(RichText::new("Paste any link...").color(TEXT_SECONDARY))
                        .margin(Margin::symmetric(12, 9)),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    enter_pressed = true;
                }

                if ui
                    .add_sized(ACTION_BTN_SIZE, egui::Button::new("Paste"))
                    .clicked()
                {
                    if let Ok(clip) = read_windows_clipboard_text()
                        && !clip.trim().is_empty()
                    {
                        self.url_input = clip.trim().to_string();
                    }
                }

                let can_dl =
                    !self.url_input.trim().is_empty() && !self.inspecting && self.tools.is_ok();
                let dl_label = if self.inspecting {
                    "Checking..."
                } else {
                    "Download"
                };

                // Refined anodized graphite primary CTA with smooth hover/press transitions
                if primary_action_button(ctx, ui, "main_download_cta", dl_label, ACTION_BTN_SIZE, can_dl) {
                    self.on_download_clicked(ctx);
                }
            });

            if enter_pressed {
                self.on_download_clicked(ctx);
            }

            ui.add_space(10.0);

            // Clean contextual options row (progressive disclosure: Quality only for video, Playlist ONLY when a playlist URL is pasted!)
            let show_quality = matches!(
                self.mode,
                DownloadMode::AutoBest | DownloadMode::VideoMp4 | DownloadMode::Gif
            );
            let show_playlist = url_looks_like_playlist(&self.url_input);

            let row_h = 30.0_f32;
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), row_h),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    aligned_field_label(ui, "Format", row_h);
                    egui::ComboBox::from_id_salt("mode_combo")
                        .selected_text(self.mode.label())
                        .width(CONTROL_COMBO_WIDTH)
                        .show_ui(ui, |ui| {
                            for m in DownloadMode::ALL {
                                if ui.selectable_value(&mut self.mode, m, m.label()).changed() {
                                    self.cfg.default_mode = m;
                                    self.cfg.save();
                                }
                            }
                        });

                    if show_quality {
                        ui.add_space(12.0);
                        aligned_field_label(ui, "Quality", row_h);
                        egui::ComboBox::from_id_salt("quality_combo")
                            .selected_text(self.quality.label())
                            .width(CONTROL_COMBO_WIDTH)
                            .show_ui(ui, |ui| {
                                for q in VideoQuality::ALL {
                                    if ui
                                        .selectable_value(&mut self.quality, q, q.label())
                                        .changed()
                                    {
                                        self.cfg.default_quality = q;
                                        self.cfg.save();
                                    }
                                }
                            });
                    }

                    // Contextual Playlist selector — appears ONLY when pasted URL is actually a playlist!
                    if show_playlist {
                        let has_vid = url_has_specific_video_id(&self.url_input);
                        if !has_vid && self.playlist_scope == PlaylistScope::ThisVideo {
                            self.playlist_scope = PlaylistScope::FullPlaylist;
                        }
                        let scopes: &[PlaylistScope] = if has_vid {
                            &[
                                PlaylistScope::FullPlaylist,
                                PlaylistScope::SelectItems,
                                PlaylistScope::ThisVideo,
                            ]
                        } else {
                            &[PlaylistScope::FullPlaylist, PlaylistScope::SelectItems]
                        };

                        ui.add_space(12.0);
                        aligned_field_label(ui, "Playlist", row_h);
                        egui::ComboBox::from_id_salt("playlist_combo")
                            .selected_text(self.playlist_scope.label())
                            .width(126.0)
                            .show_ui(ui, |ui| {
                                for &p in scopes {
                                    if ui
                                        .selectable_value(&mut self.playlist_scope, p, p.label())
                                        .changed()
                                    {
                                        self.cfg.default_playlist_scope = p;
                                        self.cfg.save();
                                    }
                                }
                            });
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_sized(Vec2::new(ACTION_BTN_SIZE.x, row_h), egui::Button::new("Folder"))
                            .on_hover_text(self.cfg.output_dir.display().to_string())
                            .clicked()
                        {
                            let _ = std::fs::create_dir_all(&self.cfg.output_dir);
                            let _ = open::that(&self.cfg.output_dir);
                        }
                    });
                },
            );
        });

        // Live activity indicator while fetching playlist / webpage entries
        if self.inspecting {
            ui.add_space(12.0);
            full_width_card(ui, BG_SURFACE, BORDER_SUBTLE, 10, 12, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Loading media entries...")
                            .size(12.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        draw_bouncing_dots(ctx, ui);
                    });
                });
            });
        }

        // Inline error from automatic webpage inspection
        if let Some(ref err) = self.inspect_error {
            ui.add_space(12.0);
            full_width_card(ui, DANGER_BG, DANGER_BORDER, 10, 12, |ui| {
                ui.label(RichText::new(err).color(DANGER_TEXT).size(12.5));
            });
        }

        // Inline multi-item picker (Select Items on playlists OR multi-asset generic webpages)
        let mut launch_selected: Option<(Vec<crate::engine::ProbedItem>, String)> = None;
        let mut clear_probed = false;
        if let Some(ref mut probed) = self.probed {
            ui.add_space(12.0);
            full_width_card(ui, BG_SURFACE, BORDER_STRONG, 12, 14, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{} ({} items)", probed.title, probed.items.len()))
                            .strong()
                            .size(13.5)
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_sized(PICKER_BTN_SIZE, egui::Button::new("Close"))
                            .clicked()
                        {
                            clear_probed = true;
                        }
                    });
                });

                ui.add_space(8.0);
                // Live search filter for huge playlists (e.g. find episode 42 out of 238!)
                ui.add_sized(
                    Vec2::new(ui.available_width(), 30.0),
                    egui::TextEdit::singleline(&mut self.picker_search)
                        .hint_text(
                            RichText::new("Filter by title or episode number...")
                                .color(TEXT_SECONDARY),
                        )
                        .margin(Margin::symmetric(10, 5)),
                );

                ui.add_space(8.0);
                let selected_count = probed.items.iter().filter(|i| i.selected).count();
                let query = self.picker_search.trim().to_ascii_lowercase();
                ui.horizontal(|ui| {
                    // Strictly identical 112x28 buttons across the entire picker row (All | None | Download (N))
                    if ui
                        .add_sized(PICKER_BTN_SIZE, egui::Button::new("All"))
                        .clicked()
                    {
                        for (idx, item) in probed.items.iter_mut().enumerate() {
                            if query.is_empty()
                                || item.title.to_ascii_lowercase().contains(&query)
                                || format!("{:03}", idx + 1).contains(&query)
                            {
                                item.selected = true;
                            }
                        }
                    }
                    if ui
                        .add_sized(PICKER_BTN_SIZE, egui::Button::new("None"))
                        .clicked()
                    {
                        for item in &mut probed.items {
                            item.selected = false;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let dl_lbl = format!("Download ({selected_count})");
                        if primary_action_button(
                            ctx,
                            ui,
                            "picker_download_cta",
                            &dl_lbl,
                            PICKER_BTN_SIZE,
                            selected_count > 0,
                        ) {
                            launch_selected = Some((probed.items.clone(), probed.title.clone()));
                        }
                    });
                });

                ui.add_space(10.0);
                let matching_count = probed
                    .items
                    .iter()
                    .enumerate()
                    .filter(|(idx, item)| {
                        query.is_empty()
                            || item.title.to_ascii_lowercase().contains(&query)
                            || format!("{:03}", idx + 1).contains(&query)
                    })
                    .count();
                let list_h = ((matching_count.clamp(4, 12) as f32) * 28.0).clamp(130.0, 340.0);
                let row_w = (ui.available_width() - 18.0).max(200.0);

                let scroll_out = egui::ScrollArea::vertical()
                    .id_salt("probed_scroll")
                    .min_scrolled_height(list_h)
                    .max_height(list_h)
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .show(ui, |ui| {
                        ui.set_width(row_w);
                        for (idx, item) in probed.items.iter_mut().enumerate() {
                            let num_str = format!("{:03}", idx + 1);
                            if !query.is_empty()
                                && !item.title.to_ascii_lowercase().contains(&query)
                                && !num_str.contains(&query)
                            {
                                continue;
                            }
                            ui.horizontal(|ui| {
                                ui.set_height(24.0);
                                rounded_checkbox(ui, &mut item.selected);
                                ui.label(
                                    RichText::new(num_str)
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                                quiet_tag(ui, item.kind.badge());
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&item.title)
                                            .color(TEXT_PRIMARY)
                                            .size(12.5),
                                    )
                                    .truncate(),
                                );
                            });
                        }
                    });

                // Subtle bottom fade-out gradient when more items lie below (Apple / Linear cue)
                let remaining_below = scroll_out.content_size.y
                    - (scroll_out.state.offset.y + scroll_out.inner_rect.height());
                if remaining_below > 2.0 {
                    let strength = (remaining_below / 24.0).clamp(0.0, 1.0);
                    let fade_h = 56.0_f32.min(scroll_out.inner_rect.height() * 0.45);
                    let fade_rect = egui::Rect::from_min_max(
                        egui::pos2(
                            scroll_out.inner_rect.min.x,
                            scroll_out.inner_rect.max.y - fade_h,
                        ),
                        egui::pos2(
                            (scroll_out.inner_rect.max.x - 14.0).max(scroll_out.inner_rect.min.x),
                            scroll_out.inner_rect.max.y,
                        ),
                    );
                    let top_col = egui::Color32::from_rgba_unmultiplied(
                        BG_SURFACE.r(),
                        BG_SURFACE.g(),
                        BG_SURFACE.b(),
                        0,
                    );
                    let bot_col = egui::Color32::from_rgba_unmultiplied(
                        BG_SURFACE.r(),
                        BG_SURFACE.g(),
                        BG_SURFACE.b(),
                        (250.0 * strength).round() as u8,
                    );
                    let mut mesh = egui::epaint::Mesh::default();
                    mesh.colored_vertex(fade_rect.left_top(), top_col);
                    mesh.colored_vertex(fade_rect.right_top(), top_col);
                    mesh.colored_vertex(fade_rect.right_bottom(), bot_col);
                    mesh.colored_vertex(fade_rect.left_bottom(), bot_col);
                    mesh.add_triangle(0, 1, 2);
                    mesh.add_triangle(0, 2, 3);
                    ui.painter().add(egui::Shape::mesh(mesh));
                }
            });
        }
        if let Some((items, title)) = launch_selected {
            self.probed = None;
            self.launch_download_job(ctx, Some(items), Some(title));
        }
        if clear_probed {
            self.probed = None;
        }

        // ACTIVE & FINISHED DOWNLOADS (zero giant empty bordered box when idle!)
        if self.jobs.is_empty() {
            return;
        }

        ui.add_space(20.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Downloads ({})", self.jobs.len()))
                    .size(13.0)
                    .color(TEXT_SECONDARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let has_finished = self.jobs.iter().any(|j| {
                    matches!(
                        j.status,
                        JobStatus::Completed
                            | JobStatus::Blocked
                            | JobStatus::Failed
                            | JobStatus::Cancelled
                    )
                });
                if has_finished
                    && ui
                        .add_sized(SMALL_BTN_SIZE, egui::Button::new("Clear"))
                        .clicked()
                {
                    self.jobs.retain(|j| {
                        !matches!(
                            j.status,
                            JobStatus::Completed
                                | JobStatus::Blocked
                                | JobStatus::Failed
                                | JobStatus::Cancelled
                        )
                    });
                }
            });
        });
        ui.add_space(8.0);

        let mut cancel_job_id: Option<u64> = None;
        let mut cancel_slot_req: Option<(u64, usize)> = None;
        for job in &mut self.jobs {
            let border = match job.status {
                JobStatus::Blocked => DANGER_BORDER,
                _ => BORDER_SUBTLE,
            };

            full_width_card(ui, BG_SURFACE, border, 10, 12, |ui| {
                let card_inner_w = ui.available_width();
                // Align header, summary row, and master progress bar to the EXACT same 10px horizontal
                // inset as the inner slot rows so every text edge and bar shares one disciplined grid!
                Frame::NONE
                    .inner_margin(Margin::symmetric(10, 0))
                    .show(ui, |ui| {
                        ui.set_width((card_inner_w - 20.0).max(120.0));

                        // Header row: exact uniform vertical centering (26px) + matching 13px font + fluid layout truncation
                        ui.allocate_ui_with_layout(
                            Vec2::new(ui.available_width(), SMALL_BTN_SIZE.y),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                let is_running = matches!(
                                    job.status,
                                    JobStatus::Queued
                                        | JobStatus::Downloading
                                        | JobStatus::Verifying
                                        | JobStatus::Sanitizing
                                        | JobStatus::Scanning
                                );
                                let target_folder = job.output_folder.clone().or_else(|| {
                                    job.released_files
                                        .first()
                                        .and_then(|f| f.path.parent().map(|p| p.to_path_buf()))
                                });

                                // Compute exact width needed by right-side controls + 16px breathing margin
                                let time_w = 40.0_f32;
                                let right_controls_w = if is_running {
                                    SMALL_BTN_SIZE.x + time_w + 24.0
                                } else if target_folder.is_some() {
                                    SMALL_BTN_SIZE.x * 2.0 + time_w + 32.0
                                } else {
                                    SMALL_BTN_SIZE.x + time_w + 24.0
                                };

                                let left_w = (ui.available_width() - right_controls_w).max(140.0);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(left_w, SMALL_BTN_SIZE.y),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let (st_text, st_col) = status_label(job.status);
                                        ui.label(
                                            RichText::new(st_text)
                                                .size(13.0)
                                                .strong()
                                                .color(st_col),
                                        );
                                        ui.add_space(4.0);
                                        // Unified secondary color, equal-size 13px URL filling all width before eliding
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&job.url)
                                                    .size(13.0)
                                                    .color(TEXT_SECONDARY),
                                            )
                                            .truncate(),
                                        );
                                    },
                                );

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        // Exact mathematical vertical center & proportional 13px font matching Cancel button
                                        let time_str = job.created_at.format("%H:%M").to_string();
                                        let (t_rect, _) = ui.allocate_exact_size(
                                            Vec2::new(time_w, SMALL_BTN_SIZE.y),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().text(
                                            egui::pos2(t_rect.max.x, t_rect.center().y),
                                            egui::Align2::RIGHT_CENTER,
                                            time_str,
                                            egui::FontId::proportional(13.0),
                                            TEXT_SECONDARY,
                                        );
                                        ui.add_space(4.0);

                                        if is_running {
                                            if primary_action_button(
                                                ctx,
                                                ui,
                                                &format!("job_cancel_{}", job.id),
                                                "Cancel",
                                                SMALL_BTN_SIZE,
                                                true,
                                            ) {
                                                cancel_job_id = Some(job.id);
                                            }
                                        } else {
                                            let lbl = if job.expanded { "Hide" } else { "Details" };
                                            if primary_action_button(
                                                ctx,
                                                ui,
                                                &format!("job_details_{}", job.id),
                                                lbl,
                                                SMALL_BTN_SIZE,
                                                true,
                                            ) {
                                                job.expanded = !job.expanded;
                                            }
                                            if let Some(folder) = target_folder
                                                && primary_action_button(
                                                    ctx,
                                                    ui,
                                                    &format!("job_folder_{}", job.id),
                                                    "Folder",
                                                    SMALL_BTN_SIZE,
                                                    true,
                                                )
                                            {
                                                let _ = open::that(folder);
                                            }
                                        }
                                    },
                                );
                            },
                        );

                        ui.add_space(6.0);
                        let is_active = !matches!(
                            job.status,
                            JobStatus::Completed
                                | JobStatus::Blocked
                                | JobStatus::Failed
                                | JobStatus::Cancelled
                        );
                        let is_indeterminate = matches!(
                            job.status,
                            JobStatus::Queued
                                | JobStatus::Verifying
                                | JobStatus::Sanitizing
                                | JobStatus::Scanning
                        );

                        // Live averaged aggregate progress across completed + currently running parallel slots
                        let live_progress = if job.total_items > 0 && is_active {
                            let active_sum: f32 = job
                                .active_slots
                                .iter()
                                .map(|s| s.progress.clamp(0.0, 1.0))
                                .sum();
                            ((job.completed_items as f32 + active_sum) / job.total_items as f32)
                                .clamp(0.0, 1.0)
                        } else {
                            job.progress.clamp(0.0, 1.0)
                        };

                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&job.detail)
                                    .size(12.0)
                                    .color(match job.status {
                                        JobStatus::Blocked => DANGER_TEXT,
                                        JobStatus::Failed => WARN_TEXT,
                                        _ => TEXT_SECONDARY,
                                    }),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if is_indeterminate {
                                        draw_bouncing_dots(ctx, ui);
                                    } else if is_active {
                                        ui.label(
                                            RichText::new(format!(
                                                "{:.0}%",
                                                live_progress * 100.0
                                            ))
                                            .size(12.0)
                                            .color(TEXT_SECONDARY),
                                        );
                                    }
                                },
                            );
                        });

                        if is_active {
                            ui.add_space(6.0);
                            ui.add(
                                egui::ProgressBar::new(live_progress)
                                    .desired_height(3.0)
                                    .fill(PROGRESS_FILL),
                            );
                        }
                    });

                // Dynamic animated multi-bar parallel slots (exact non-clipping height + smooth expand/collapse!)
                let slot_stride = 58.0_f32;
                let target_slots_h = if job.active_slots.is_empty() {
                    0.0_f32
                } else {
                    8.0 + (job.active_slots.len() as f32) * slot_stride
                };
                let anim_slots_h = ctx.animate_value_with_time(
                    egui::Id::new(("job_slots_expand", job.id)),
                    target_slots_h,
                    0.22,
                );
                let is_animating_slots = (anim_slots_h - target_slots_h).abs() > 1.0;

                if !job.active_slots.is_empty() || anim_slots_h > 0.5 {
                    let avail_w = ui.available_width();
                    if is_animating_slots {
                        let (clip_rect, _) = ui.allocate_exact_size(
                            Vec2::new(avail_w, anim_slots_h),
                            egui::Sense::hover(),
                        );
                        let mut child_ui = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(clip_rect)
                                .layout(egui::Layout::top_down(egui::Align::Min)),
                        );
                        child_ui.set_clip_rect(clip_rect);
                        if let Some(slot_num) = render_active_slot_rows(
                            ctx,
                            &mut child_ui,
                            job.id,
                            avail_w,
                            &job.active_slots,
                        ) {
                            cancel_slot_req = Some((job.id, slot_num));
                        }
                    } else if !job.active_slots.is_empty() {
                        // Settled state: natural full layout guarantees ZERO bottom clipping!
                        if let Some(slot_num) =
                            render_active_slot_rows(ctx, ui, job.id, avail_w, &job.active_slots)
                        {
                            cancel_slot_req = Some((job.id, slot_num));
                        }
                    }
                }

                if job.expanded {
                    ui.add_space(8.0);
                    full_width_card(ui, BG_ELEVATED, BORDER_SUBTLE, 6, 10, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            gate_dot(ui, "URL", job.gates.url_ssrf);
                            gate_dot(ui, "Tools", job.gates.integrity);
                            gate_dot(ui, "Sandbox", job.gates.quarantine);
                            gate_dot(ui, "Magic", job.gates.magic_bytes);
                            gate_dot(ui, "Sanitize", job.gates.sanitize);
                            gate_dot(ui, "Defender", job.gates.defender);
                            gate_dot(ui, "Saved", job.gates.released);
                        });
                        if !job.audit.checks.is_empty() {
                            ui.add_space(6.0);
                            for check in &job.audit.checks {
                                ui.horizontal_wrapped(|ui| {
                                    let (sym, col) = if check.passed {
                                        ("OK", SAFE_TEXT)
                                    } else {
                                        ("BLOCK", DANGER_TEXT)
                                    };
                                    ui.label(
                                        RichText::new(sym)
                                            .monospace()
                                            .strong()
                                            .size(11.0)
                                            .color(col),
                                    );
                                    ui.label(
                                        RichText::new(check.gate)
                                            .size(11.5)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(&check.detail)
                                            .size(11.5)
                                            .color(TEXT_SECONDARY),
                                    );
                                });
                            }
                        }
                        if !job.released_files.is_empty() {
                            ui.add_space(6.0);
                            for rf in job.released_files.iter().take(12) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(&rf.filename)
                                            .size(11.5)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "sha256:{}",
                                            truncate_str(&rf.sha256, 16)
                                        ))
                                        .monospace()
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                    );
                                });
                            }
                        }
                    });
                }
            });
            ui.add_space(8.0);
        }

        if let Some(id) = cancel_job_id {
            if let Some(flag) = self.cancel_flags.get(&id) {
                flag.store(true, Ordering::Relaxed);
            }
            if let Some(map) = self.slot_cancel_maps.get(&id)
                && let Ok(guard) = map.lock()
            {
                for flag in guard.values() {
                    flag.store(true, Ordering::Relaxed);
                }
            }
        }
        if let Some((job_id, slot_num)) = cancel_slot_req
            && let Some(map) = self.slot_cancel_maps.get(&job_id)
            && let Ok(guard) = map.lock()
            && let Some(flag) = guard.get(&slot_num)
        {
            flag.store(true, Ordering::Relaxed);
        }
    }

    fn render_settings_view(&mut self, ui: &mut egui::Ui) {
        if let Some((ref msg, ok, created_at)) = self.status_banner {
            let (bg, brd, fg) = if ok {
                (SAFE_BG, SAFE_BORDER, SAFE_TEXT)
            } else {
                (DANGER_BG, DANGER_BORDER, DANGER_TEXT)
            };
            let target_inner = (ui.available_width() - 24.0).max(120.0);
            let resp = Frame::NONE
                .fill(bg)
                .stroke(Stroke::new(1.0_f32, brd))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_width(target_inner);
                    ui.label(RichText::new(msg).color(fg).size(12.5));
                });

            // Smooth right-to-left draining countdown bar along bottom of timed toast
            if ok {
                let remaining =
                    (1.0 - (created_at.elapsed().as_secs_f32() / TOAST_DURATION_SECS)).clamp(0.0, 1.0);
                let rect = resp.response.rect;
                let bar_h = 2.5_f32;
                let inset = 4.0_f32;
                let full_w = (rect.width() - inset * 2.0).max(0.0);
                let bar_w = full_w * remaining;
                if bar_w > 0.5 {
                    let bar_rect = egui::Rect::from_min_size(
                        egui::pos2(rect.min.x + inset, rect.max.y - bar_h - 1.0),
                        Vec2::new(bar_w, bar_h),
                    );
                    ui.painter().rect_filled(bar_rect, CornerRadius::same(2), fg);
                }
            }
            ui.add_space(12.0);
        }

        full_width_card(ui, BG_SURFACE, BORDER_SUBTLE, 10, 16, |ui| {
            ui.label(RichText::new("Storage").strong().size(14.0));
            ui.add_space(8.0);

            let setting_h = 30.0_f32;
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), setting_h),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    aligned_field_label(ui, "Output Folder", setting_h);
                    ui.label(
                        RichText::new(self.cfg.output_dir.display().to_string())
                            .monospace()
                            .size(12.5)
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_sized(Vec2::new(96.0, setting_h), egui::Button::new("Change"))
                            .clicked()
                            && let Some(folder) = rfd::FileDialog::new()
                                .set_directory(&self.cfg.output_dir)
                                .pick_folder()
                        {
                            self.cfg.output_dir = folder;
                            self.cfg.save();
                        }
                    });
                },
            );

            ui.add_space(6.0);
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), setting_h),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    aligned_field_label(ui, "Max File Size (MB)", setting_h);
                    if ui
                        .add(
                            egui::DragValue::new(&mut self.cfg.max_file_size_mb)
                                .range(0..=1_048_576)
                                .speed(128),
                        )
                        .changed()
                    {
                        self.cfg.save();
                    }
                    let size_hint = if self.cfg.max_file_size_mb == 0 {
                        "Unlimited".to_string()
                    } else {
                        format!("{:.1} GB", self.cfg.max_file_size_mb as f64 / 1024.0)
                    };
                    aligned_field_label(ui, &size_hint, setting_h);
                },
            );

            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), setting_h),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    aligned_field_label(ui, "Max Playlist Items", setting_h);
                    if ui
                        .add(egui::DragValue::new(&mut self.cfg.max_gallery_items).range(0..=5000))
                        .changed()
                    {
                        self.cfg.save();
                    }
                    let hint = if self.cfg.max_gallery_items == 0 {
                        "Unlimited".to_string()
                    } else {
                        format!("{} items", self.cfg.max_gallery_items)
                    };
                    aligned_field_label(ui, &hint, setting_h);
                },
            );

            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), setting_h),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    aligned_field_label(ui, "Parallel Downloads", setting_h);
                    if ui
                        .add(
                            egui::DragValue::new(&mut self.cfg.max_parallel_downloads).range(1..=8),
                        )
                        .changed()
                    {
                        self.cfg.save();
                    }
                    aligned_field_label(
                        ui,
                        &format!("{} concurrent", self.cfg.max_parallel_downloads),
                        setting_h,
                    );
                },
            );
        });

        ui.add_space(12.0);

        full_width_card(ui, BG_SURFACE, BORDER_SUBTLE, 10, 16, |ui| {
            ui.label(RichText::new("Security").strong().size(14.0));
            ui.add_space(8.0);

            let mut changed = false;
            changed |= rounded_checkbox_row(
                ui,
                &mut self.cfg.enable_defender_scan,
                "Scan files with Windows Defender before saving",
            );
            changed |= rounded_checkbox_row(
                ui,
                &mut self.cfg.enable_ffmpeg_sanitize,
                "Remux video & audio to strip metadata and attachments",
            );
            changed |= rounded_checkbox_row(
                ui,
                &mut self.cfg.enable_image_reencode,
                "Re-encode static images from raw pixels",
            );
            changed |= rounded_checkbox_row(
                ui,
                &mut self.cfg.verify_tool_hashes,
                "Verify SHA-256 hashes of local binaries",
            );

            if changed {
                self.cfg.save();
            }

            if !self.cfg.enable_defender_scan
                || !self.cfg.enable_ffmpeg_sanitize
                || !self.cfg.enable_image_reencode
                || !self.cfg.verify_tool_hashes
            {
                ui.add_space(6.0);
                full_width_card(ui, WARN_BG, WARN_BORDER, 6, 8, |ui| {
                    ui.label(
                        RichText::new("Some security checks are turned off.")
                            .size(12.0)
                            .color(WARN_TEXT),
                    );
                });
            }
        });

        ui.add_space(12.0);

        full_width_card(ui, BG_SURFACE, BORDER_SUBTLE, 10, 16, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Binaries").strong().size(14.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_sized(Vec2::new(96.0, 28.0), egui::Button::new("Verify"))
                        .clicked()
                    {
                        self.reverify_tools();
                    }
                });
            });
            ui.add_space(8.0);

            match &self.tools {
                Ok(suite) => {
                    for (name, hash) in &suite.lock.sha256 {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(name).monospace().size(12.0).color(TEXT_PRIMARY));
                            ui.label(
                                RichText::new(truncate_str(hash, 40))
                                    .monospace()
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        });
                    }
                }
                Err(e) => {
                    ui.label(RichText::new(e).color(DANGER_TEXT).size(12.0));
                }
            }

            ui.add_space(6.0);
            if let Some(ref p) = self.defender_path {
                ui.label(
                    RichText::new(format!("Defender: {p}"))
                        .monospace()
                        .size(11.0)
                        .color(TEXT_MUTED),
                );
            } else {
                ui.label(
                    RichText::new("Windows Defender CLI (MpCmdRun.exe) not found")
                        .size(12.0)
                        .color(DANGER_TEXT),
                );
            }
        });
    }
}

fn is_direct_download_candidate(url: &str) -> bool {
    if crate::engine::direct_dl::url_looks_like_direct_media(url)
        || url_looks_like_playlist(url)
    {
        return true;
    }
    let lower = url.to_ascii_lowercase();
    [
        "youtube.com",
        "youtu.be",
        "music.youtube.com",
        "reddit.com",
        "redd.it",
        "x.com",
        "twitter.com",
        "instagram.com",
        "tiktok.com",
        "vimeo.com",
        "twitch.tv",
        "soundcloud.com",
        "dailymotion.com",
        "facebook.com",
        "fb.watch",
        "pinterest.com",
        "imgur.com",
        "bilibili.com",
    ]
    .iter()
    .any(|host| lower.contains(host))
}

fn render_active_slot_rows(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    job_id: u64,
    avail_w: f32,
    slots: &[ActiveSlotView],
) -> Option<usize> {
    ui.add_space(8.0);
    let inner_w = (avail_w - 20.0).max(120.0);
    let mut cancelled_slot: Option<usize> = None;

    for slot in slots {
        let hover_id = egui::Id::new(("slot_hover_state", job_id, slot.slot_num));
        let prev_hovered = ctx.data(|d| d.get_temp::<bool>(hover_id).unwrap_or(false));
        let hover_t = ctx.animate_bool_with_time(
            egui::Id::new(("slot_cancel_fade", job_id, slot.slot_num)),
            prev_hovered,
            0.14,
        );

        let frame_resp = Frame::NONE
            .fill(egui::Color32::from_rgb(0x16, 0x16, 0x1B))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_width(inner_w);
                ui.allocate_ui_with_layout(
                    Vec2::new(inner_w, 18.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        // Reserve exact width for full speed/ETA + smoothly fading per-slot cancel icon
                        let detail_galley = ui.painter().layout_no_wrap(
                            slot.detail.clone(),
                            egui::FontId::monospace(11.5),
                            TEXT_SECONDARY,
                        );
                        let dots_w = if slot.indeterminate { 32.0 } else { 0.0 };
                        let cancel_w = if hover_t > 0.01 { 24.0 * hover_t } else { 0.0 };
                        let right_w =
                            (detail_galley.size().x + dots_w + cancel_w + 18.0).min(inner_w * 0.56);
                        let left_w = (inner_w - right_w).max(120.0);

                        ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(format!("#{:03}", slot.slot_num))
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_SECONDARY),
                                );
                                // Fluid truncation: fills all space up to clean margin before speed readout
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&slot.title)
                                            .size(12.0)
                                            .color(TEXT_PRIMARY),
                                    )
                                    .truncate(),
                                );
                            },
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            // Hover-revealed smooth fade-in individual cancel button
                            if hover_t > 0.02 {
                                let btn_w = (18.0 * hover_t).max(1.0);
                                let (btn_rect, btn_resp) = ui.allocate_exact_size(
                                    Vec2::new(btn_w, 18.0),
                                    egui::Sense::click(),
                                );
                                let btn_resp = btn_resp
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("Cancel this item");
                                let alpha = (hover_t * 255.0).round() as u8;
                                let bg = if btn_resp.hovered() {
                                    egui::Color32::from_rgba_unmultiplied(0x28, 0x28, 0x30, alpha)
                                } else {
                                    egui::Color32::from_rgba_unmultiplied(0x1C, 0x1C, 0x22, alpha)
                                };
                                let brd = if btn_resp.hovered() {
                                    egui::Color32::from_rgba_unmultiplied(0x3C, 0x3C, 0x46, alpha)
                                } else {
                                    egui::Color32::from_rgba_unmultiplied(0x28, 0x28, 0x30, alpha)
                                };
                                let icon_col = if btn_resp.hovered() {
                                    egui::Color32::from_rgba_unmultiplied(
                                        TEXT_PRIMARY.r(),
                                        TEXT_PRIMARY.g(),
                                        TEXT_PRIMARY.b(),
                                        alpha,
                                    )
                                } else {
                                    egui::Color32::from_rgba_unmultiplied(
                                        TEXT_SECONDARY.r(),
                                        TEXT_SECONDARY.g(),
                                        TEXT_SECONDARY.b(),
                                        alpha,
                                    )
                                };
                                ui.painter().rect(
                                    btn_rect,
                                    CornerRadius::same(4),
                                    bg,
                                    Stroke::new(1.0_f32, brd),
                                    egui::StrokeKind::Inside,
                                );
                                if btn_rect.width() >= 10.0 {
                                    let c = btn_rect.center();
                                    let r = 3.2 * hover_t;
                                    let stroke = Stroke::new(1.3_f32, icon_col);
                                    ui.painter().line_segment(
                                        [egui::pos2(c.x - r, c.y - r), egui::pos2(c.x + r, c.y + r)],
                                        stroke,
                                    );
                                    ui.painter().line_segment(
                                        [egui::pos2(c.x + r, c.y - r), egui::pos2(c.x - r, c.y + r)],
                                        stroke,
                                    );
                                }
                                if btn_resp.clicked() {
                                    cancelled_slot = Some(slot.slot_num);
                                }
                                ui.add_space(4.0 * hover_t);
                            }

                            if slot.indeterminate {
                                draw_bouncing_dots(ctx, ui);
                                ui.add_space(4.0);
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&slot.detail)
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_SECONDARY),
                                )
                                .truncate(),
                            );
                        });
                    },
                );
                ui.add_space(5.0);
                ui.add(
                    egui::ProgressBar::new(slot.progress.clamp(0.0, 1.0))
                        .desired_height(2.5)
                        .fill(PROGRESS_FILL),
                );
            });

        let slot_rect = frame_resp.response.rect;
        let now_hovered = ctx
            .pointer_hover_pos()
            .is_some_and(|p| slot_rect.contains(p));
        ctx.data_mut(|d| d.insert_temp(hover_id, now_hovered));
        if now_hovered != prev_hovered {
            ctx.request_repaint();
        }

        ui.add_space(5.0);
    }

    cancelled_slot
}

/// Calm theme-matched rounded-square checkbox using the exact matte button surface (#18181C / #1E1E23)
fn rounded_checkbox(ui: &mut egui::Ui, checked: &mut bool) -> bool {
    let size = Vec2::splat(16.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let mut changed = false;
    if resp.clicked() {
        *checked = !*checked;
        changed = true;
    }

    let (fill, border) = if *checked {
        (
            if resp.hovered() { BG_HOVER } else { BG_ELEVATED },
            if resp.hovered() { BORDER_STRONG } else { BORDER_SUBTLE },
        )
    } else {
        (
            if resp.hovered() {
                BG_ELEVATED
            } else {
                egui::Color32::from_rgb(0x13, 0x13, 0x17)
            },
            if resp.hovered() { BORDER_STRONG } else { BORDER_SUBTLE },
        )
    };

    ui.painter().rect(
        rect,
        CornerRadius::same(4),
        fill,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );

    if *checked {
        let p1 = egui::pos2(rect.min.x + 4.1, rect.center().y + 0.3);
        let p2 = egui::pos2(rect.min.x + 6.9, rect.max.y - 4.4);
        let p3 = egui::pos2(rect.max.x - 3.9, rect.min.y + 4.6);
        let check_stroke = Stroke::new(1.35_f32, PROGRESS_FILL);
        ui.painter().line_segment([p1, p2], check_stroke);
        ui.painter().line_segment([p2, p3], check_stroke);
    }

    changed
}

fn rounded_checkbox_row(ui: &mut egui::Ui, checked: &mut bool, label: &str) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.set_height(22.0);
        if rounded_checkbox(ui, checked) {
            changed = true;
        }
        let lbl_resp = ui
            .add(
                egui::Label::new(RichText::new(label).size(13.0).color(TEXT_PRIMARY))
                    .sense(egui::Sense::click()),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if lbl_resp.clicked() {
            *checked = !*checked;
            changed = true;
        }
    });
    changed
}

fn draw_bouncing_dots(ctx: &egui::Context, ui: &mut egui::Ui) {
    let time = ctx.input(|i| i.time);
    ctx.request_repaint();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(26.0, 14.0), egui::Sense::hover());
    let base_y = rect.center().y + 1.0;
    for idx in 0..3 {
        let phase = time * 5.4 - (idx as f64) * 0.85;
        let lift = (phase.sin().max(0.0) as f32) * 3.0;
        let alpha_t = (phase.sin() * 0.5 + 0.5) as f32;
        let col = lerp_color(
            egui::Color32::from_rgb(0x3C, 0x3C, 0x45),
            egui::Color32::from_rgb(0x76, 0x76, 0x82),
            alpha_t,
        );
        let cx = rect.min.x + 4.0 + (idx as f32) * 8.5;
        ui.painter()
            .circle_filled(egui::pos2(cx, base_y - lift), 2.0, col);
    }
}

fn primary_action_button(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    id_salt: &str,
    label: &str,
    size: Vec2,
    enabled: bool,
) -> bool {
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let resp = if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    };

    let hover_t = ctx.animate_bool_with_time(
        ui.id().with(id_salt).with("hover"),
        enabled && resp.hovered(),
        0.12,
    );

    let (fill, border, text_col) = if !enabled {
        (CTA_DISABLED_BG, CTA_DISABLED_BORDER, CTA_DISABLED_TEXT)
    } else if resp.is_pointer_button_down_on() {
        (CTA_BG_PRESSED, CTA_BORDER, CTA_TEXT)
    } else {
        (
            lerp_color(CTA_BG, CTA_BG_HOVER, hover_t),
            lerp_color(CTA_BORDER, CTA_BORDER_HOVER, hover_t),
            lerp_color(CTA_TEXT, egui::Color32::WHITE, hover_t),
        )
    };

    ui.painter().rect(
        rect,
        CornerRadius::same(7),
        fill,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(13.0),
        text_col,
    );

    enabled && resp.clicked()
}

fn full_width_card(
    ui: &mut egui::Ui,
    fill: egui::Color32,
    border: egui::Color32,
    radius: u8,
    margin: i8,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let target_inner = (ui.available_width() - (margin as f32 * 2.0)).max(120.0);
    Frame::NONE
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(radius))
        .inner_margin(Margin::same(margin))
        .show(ui, |ui| {
            ui.set_width(target_inner);
            add_contents(ui);
        });
}

fn sliding_segmented_tabs(ctx: &egui::Context, ui: &mut egui::Ui, active: &mut ActiveTab) {
    let gap = 2.0_f32;
    let total_size = Vec2::new(NAV_TAB_SIZE.x * 2.0 + gap, NAV_TAB_SIZE.y);

    Frame::NONE
        .fill(BG_SURFACE)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .show(ui, |ui| {
            let (outer_rect, _) = ui.allocate_exact_size(total_size, egui::Sense::hover());

            let left_rect = egui::Rect::from_min_size(outer_rect.min, NAV_TAB_SIZE);
            let right_rect = egui::Rect::from_min_size(
                egui::pos2(outer_rect.min.x + NAV_TAB_SIZE.x + gap, outer_rect.min.y),
                NAV_TAB_SIZE,
            );

            let left_resp = ui
                .interact(left_rect, ui.id().with("nav_downloads"), egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let right_resp = ui
                .interact(right_rect, ui.id().with("nav_settings"), egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);

            if left_resp.clicked() {
                *active = ActiveTab::Downloads;
            }
            if right_resp.clicked() {
                *active = ActiveTab::Settings;
            }

            let target = match *active {
                ActiveTab::Downloads => 0.0_f32,
                ActiveTab::Settings => 1.0_f32,
            };
            let t = ctx.animate_value_with_time(egui::Id::new("aegis_nav_pill_slide"), target, 0.18);

            // Smoothly gliding active indicator pill
            let pill_x = left_rect.min.x + (right_rect.min.x - left_rect.min.x) * t;
            let pill_rect = egui::Rect::from_min_size(egui::pos2(pill_x, left_rect.min.y), NAV_TAB_SIZE);
            ui.painter().rect(
                pill_rect,
                CornerRadius::same(6),
                BG_HOVER,
                Stroke::new(1.0_f32, egui::Color32::from_rgb(0x2C, 0x2C, 0x33)),
                egui::StrokeKind::Inside,
            );

            let left_col = if left_resp.hovered() && t > 0.5 {
                TEXT_PRIMARY
            } else {
                lerp_color(TEXT_PRIMARY, TEXT_SECONDARY, t)
            };
            let right_col = if right_resp.hovered() && t < 0.5 {
                TEXT_PRIMARY
            } else {
                lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, t)
            };

            let font = egui::FontId::proportional(12.5);
            ui.painter().text(
                left_rect.center(),
                egui::Align2::CENTER_CENTER,
                "Downloads",
                font.clone(),
                left_col,
            );
            ui.painter().text(
                right_rect.center(),
                egui::Align2::CENTER_CENTER,
                "Settings",
                font,
                right_col,
            );
        });
}

/// Paints a secondary field label using the exact proportional 13px font and mathematical vertical
/// center of adjacent buttons/dropdowns/inputs so baseline alignment is pixel-perfect!
fn aligned_field_label(ui: &mut egui::Ui, text: &str, row_height: f32) {
    let font = egui::FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), TEXT_SECONDARY);
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(galley.size().x, row_height), egui::Sense::hover());
    ui.painter().text(
        egui::pos2(rect.min.x, rect.center().y),
        egui::Align2::LEFT_CENTER,
        text,
        font,
        TEXT_SECONDARY,
    );
}

fn lerp_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    egui::Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

fn quiet_tag(ui: &mut egui::Ui, text: &str) {
    Frame::NONE
        .fill(BG_ELEVATED)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.0).color(TEXT_SECONDARY));
        });
}

fn gate_dot(ui: &mut egui::Ui, label: &str, state: GateState) {
    let col = match state {
        GateState::Pending => TEXT_MUTED,
        GateState::Active => TEXT_PRIMARY,
        GateState::Passed => SAFE_TEXT,
        GateState::Failed => DANGER_TEXT,
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(6.0), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 3.0, col);
        ui.label(RichText::new(label).size(11.0).color(TEXT_SECONDARY));
    });
}

fn status_label(status: JobStatus) -> (&'static str, egui::Color32) {
    match status {
        JobStatus::Queued => ("Queued", TEXT_MUTED),
        JobStatus::Downloading => ("Downloading", TEXT_PRIMARY),
        JobStatus::Verifying => ("Verifying", TEXT_PRIMARY),
        JobStatus::Sanitizing => ("Sanitizing", TEXT_PRIMARY),
        JobStatus::Scanning => ("Scanning", TEXT_PRIMARY),
        JobStatus::Completed => ("Saved", SAFE_TEXT),
        JobStatus::Blocked => ("Blocked", DANGER_TEXT),
        JobStatus::Failed => ("Failed", WARN_TEXT),
        JobStatus::Cancelled => ("Cancelled", TEXT_MUTED),
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

fn read_windows_clipboard_text() -> Result<String, ()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", "Get-Clipboard -Raw"])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|_| ())?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }
    Err(())
}
