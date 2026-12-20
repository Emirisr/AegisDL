pub mod theme;

use crate::config::{AppConfig, DownloadMode, PlaylistScope, VideoQuality};
use crate::engine::{
    analyze_url, execute_download_job, DownloadJobView, EngineEvent, GateState, GateStrip,
    JobRequest, JobStatus, ProbedKind, ProbedMedia,
};
use crate::security::defender::locate_mpcmdrun;
use crate::security::integrity::ToolSuite;
use crate::security::SecurityAudit;
use crate::ui::theme::{
    ACCENT_BORDER, ACCENT_FILL, ACCENT_SLATE, BG_CANVAS, BG_ELEVATED, BG_SURFACE, BORDER_HAIRLINE,
    DANGER_BG, DANGER_BORDER, DANGER_TEXT, SAFE_BG, SAFE_BORDER, SAFE_TEXT, TEXT_DIM, TEXT_MUTED,
    TEXT_PRIMARY, WARN_BG, WARN_BORDER, WARN_TEXT,
};
use chrono::Local;
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, TextureHandle, Vec2};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Download,
    Settings,
}

const TAB_SIZE: Vec2 = Vec2::new(108.0, 32.0);
const ACTION_BTN_SIZE: Vec2 = Vec2::new(98.0, 36.0);
const CONTROL_COMBO_WIDTH: f32 = 176.0;
const FILTER_BTN_SIZE: Vec2 = Vec2::new(76.0, 26.0);
const CARD_BTN_SIZE: Vec2 = Vec2::new(76.0, 26.0);

pub struct AegisApp {
    rt: Arc<Runtime>,
    cfg: AppConfig,
    tools: Result<ToolSuite, String>,
    defender_path: Option<String>,
    logo_tex: TextureHandle,
    tab: ActiveTab,

    url_input: String,
    mode: DownloadMode,
    quality: VideoQuality,
    playlist_scope: PlaylistScope,

    analyzing: bool,
    analyze_error: Option<String>,
    probed: Option<ProbedMedia>,

    next_job_id: u64,
    jobs: Vec<DownloadJobView>,
    cancel_flags: HashMap<u64, Arc<AtomicBool>>,

    tx: UnboundedSender<EngineEvent>,
    rx: UnboundedReceiver<EngineEvent>,
    status_banner: Option<(String, bool)>,
}

impl AegisApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: Arc<Runtime>) -> Self {
        theme::apply_matte_obsidian_theme(&cc.egui_ctx);
        let logo_tex = theme::load_header_icon_texture(&cc.egui_ctx);
        let cfg = AppConfig::load();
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
            tab: ActiveTab::Download,
            url_input: String::new(),
            mode,
            quality,
            playlist_scope,
            analyzing: false,
            analyze_error: None,
            probed: None,
            next_job_id: 1,
            jobs: Vec::new(),
            cancel_flags: HashMap::new(),
            tx,
            rx,
            status_banner: None,
        }
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                EngineEvent::AnalyzeFinished(res) => {
                    self.analyzing = false;
                    match res {
                        Ok(media) => {
                            self.analyze_error = None;
                            self.probed = Some(media);
                        }
                        Err(e) => {
                            self.probed = None;
                            self.analyze_error = Some(e);
                        }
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
                        if matches!(status, JobStatus::Blocked) {
                            job.expanded = true;
                        }
                    }
                }
            }
        }
    }

    fn start_analyze(&mut self, ctx: &egui::Context) {
        let url = self.url_input.trim().to_string();
        if url.is_empty() || self.analyzing {
            return;
        }
        self.analyzing = true;
        self.analyze_error = None;
        self.probed = None;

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

    fn start_download(&mut self, ctx: &egui::Context, selected_only: bool) {
        let url = self.url_input.trim().to_string();
        if url.is_empty() {
            return;
        }

        let (selected_items, playlist_title) = if selected_only {
            (
                self.probed.as_ref().map(|p| p.items.clone()),
                self.probed.as_ref().map(|p| p.title.clone()),
            )
        } else {
            (None, None)
        };

        let id = self.next_job_id;
        self.next_job_id += 1;

        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flags.insert(id, cancel.clone());

        self.jobs.insert(
            0,
            DownloadJobView {
                id,
                url: url.clone(),
                mode: self.mode,
                quality: self.quality,
                status: JobStatus::Queued,
                progress: 0.0,
                detail: "Starting...".into(),
                gates: GateStrip::default(),
                audit: SecurityAudit::default(),
                released_files: Vec::new(),
                output_folder: None,
                created_at: Local::now(),
                expanded: false,
            },
        );

        let req = JobRequest {
            id,
            url,
            mode: self.mode,
            quality: self.quality,
            playlist_scope: self.playlist_scope,
            selected_items,
            playlist_title,
        };
        let cfg = self.cfg.clone();
        let tools = self.tools.as_ref().ok().cloned();
        let tx = self.tx.clone();
        let egui_ctx = ctx.clone();

        self.rt.spawn(async move {
            execute_download_job(req, cfg, tools, cancel, tx, move || {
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
                self.status_banner = Some(("All 4 binaries verified (SHA-256).".into(), true));
            }
            Err(e) => {
                self.status_banner = Some((e.clone(), false));
            }
        }
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();

        // Clean, Symmetric Top Header Bar (zero redundant badges/slogans)
        egui::TopBottomPanel::top("aegis_top_bar")
            .frame(
                Frame::NONE
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(24, 12))
                    .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Image::new(&self.logo_tex)
                            .fit_to_exact_size(Vec2::splat(24.0)),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("AegisDL")
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );

                    ui.add_space(20.0);
                    // Strictly symmetric equal-width tab pair (108x32 each)
                    tab_button(ui, "Download", self.tab == ActiveTab::Download, || {
                        self.tab = ActiveTab::Download;
                    });
                    tab_button(ui, "Settings", self.tab == ActiveTab::Settings, || {
                        self.tab = ActiveTab::Settings;
                    });

                    // Quiet minimal right-side health indicator (tooltip carries details)
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let ok = self.tools.is_ok()
                            && (!self.cfg.enable_defender_scan || self.defender_path.is_some());
                        let (label, color, tip) = if ok {
                            (
                                "Protected",
                                SAFE_TEXT,
                                "All security gates & tool SHA-256 hashes verified",
                            )
                        } else {
                            (
                                "Check Tools",
                                DANGER_TEXT,
                                "Open Settings to verify media tools or Windows Defender",
                            )
                        };
                        let resp = ui.horizontal(|ui| {
                            ui.label(RichText::new(label).size(12.5).color(TEXT_MUTED));
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                            ui.painter().circle_filled(rect.center(), 4.0, color);
                        });
                        resp.response.on_hover_text(tip);
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 20)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.tab {
                        ActiveTab::Download => self.render_download_tab(ctx, ui),
                        ActiveTab::Settings => self.render_settings_tab(ui),
                    });
            });
    }
}

impl AegisApp {
    fn render_download_tab(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let mut trigger_reverify = false;
        if let Err(ref err) = self.tools {
            card_frame(DANGER_BG, DANGER_BORDER).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(err).color(DANGER_TEXT));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_sized(CARD_BTN_SIZE, egui::Button::new("Retry")).clicked() {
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

        // 1) URL INPUT & SYMMETRIC CONTROLS CARD
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            let mut enter_pressed = false;
            ui.horizontal(|ui| {
                // 3 identical 98x36 buttons + 3x10px spacing = 324px reserved
                let input_w = (ui.available_width() - 324.0).max(240.0);
                let resp = ui.add_sized(
                    Vec2::new(input_w, ACTION_BTN_SIZE.y),
                    egui::TextEdit::singleline(&mut self.url_input)
                        .hint_text("Paste URL or playlist...")
                        .margin(Margin::symmetric(12, 8)),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    enter_pressed = true;
                }

                // Exact equal-size 98x36 button group: Paste | Analyze | Download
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

                let analyze_lbl = if self.analyzing { "Scanning" } else { "Analyze" };
                let can_analyze = !self.analyzing && !self.url_input.trim().is_empty();
                if ui
                    .add_enabled(
                        can_analyze,
                        egui::Button::new(analyze_lbl).min_size(ACTION_BTN_SIZE),
                    )
                    .clicked()
                {
                    self.start_analyze(ctx);
                }

                let dl_btn = egui::Button::new(
                    RichText::new("Download").strong().color(TEXT_PRIMARY),
                )
                .fill(ACCENT_FILL)
                .stroke(Stroke::new(1.0_f32, ACCENT_BORDER))
                .min_size(ACTION_BTN_SIZE);

                if ui
                    .add_enabled(!self.url_input.trim().is_empty() && self.tools.is_ok(), dl_btn)
                    .clicked()
                {
                    self.start_download(ctx, false);
                }
            });

            if enter_pressed && !self.url_input.trim().is_empty() && self.tools.is_ok() {
                self.start_download(ctx, false);
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            // Strictly Symmetric Controls Row: Format (176px) | Quality (176px) | Playlist (132px) | Open (76px)
            ui.horizontal(|ui| {
                ui.label(RichText::new("Format").color(TEXT_MUTED).size(12.5));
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

                ui.add_space(10.0);
                let quality_active = matches!(
                    self.mode,
                    DownloadMode::AutoBest | DownloadMode::VideoMp4 | DownloadMode::Gif
                );
                ui.label(RichText::new("Quality").color(TEXT_MUTED).size(12.5));
                ui.add_enabled_ui(quality_active, |ui| {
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
                });

                ui.add_space(10.0);
                ui.label(RichText::new("Playlist").color(TEXT_MUTED).size(12.5));
                egui::ComboBox::from_id_salt("playlist_combo")
                    .selected_text(self.playlist_scope.label())
                    .width(126.0)
                    .show_ui(ui, |ui| {
                        for p in PlaylistScope::ALL {
                            if ui
                                .selectable_value(&mut self.playlist_scope, p, p.label())
                                .changed()
                            {
                                self.cfg.default_playlist_scope = p;
                                self.cfg.save();
                            }
                        }
                    });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_sized(Vec2::new(76.0, 30.0), egui::Button::new("Folder"))
                        .on_hover_text(self.cfg.output_dir.display().to_string())
                        .clicked()
                    {
                        let _ = std::fs::create_dir_all(&self.cfg.output_dir);
                        let _ = open::that(&self.cfg.output_dir);
                    }
                });
            });
        });

        // 2) ANALYZE ERROR OR DETECTED MEDIA / PLAYLIST PICKER
        if let Some(ref err) = self.analyze_error {
            ui.add_space(12.0);
            card_frame(DANGER_BG, DANGER_BORDER).show(ui, |ui| {
                ui.label(RichText::new(err).color(DANGER_TEXT));
            });
        }

        let mut trigger_selected_download = false;
        let mut clear_probed = false;
        if let Some(ref mut probed) = self.probed {
            ui.add_space(12.0);
            card_frame(BG_SURFACE, ACCENT_BORDER).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{} ({} items)", probed.title, probed.items.len()))
                            .strong()
                            .size(14.0)
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_sized(FILTER_BTN_SIZE, egui::Button::new("Close"))
                            .clicked()
                        {
                            clear_probed = true;
                        }
                    });
                });

                ui.add_space(6.0);
                let selected_count = probed.items.iter().filter(|i| i.selected).count();
                ui.horizontal(|ui| {
                    // Symmetric 76x26 filter group
                    if ui.add_sized(FILTER_BTN_SIZE, egui::Button::new("All")).clicked() {
                        for item in &mut probed.items {
                            item.selected = true;
                        }
                    }
                    if ui.add_sized(FILTER_BTN_SIZE, egui::Button::new("Video")).clicked() {
                        for item in &mut probed.items {
                            item.selected =
                                matches!(item.kind, ProbedKind::Video | ProbedKind::Stream);
                        }
                    }
                    if ui.add_sized(FILTER_BTN_SIZE, egui::Button::new("Images")).clicked() {
                        for item in &mut probed.items {
                            item.selected =
                                matches!(item.kind, ProbedKind::Image | ProbedKind::AnimatedImage);
                        }
                    }
                    if ui.add_sized(FILTER_BTN_SIZE, egui::Button::new("None")).clicked() {
                        for item in &mut probed.items {
                            item.selected = false;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let btn = egui::Button::new(
                            RichText::new(format!("Download ({selected_count})"))
                                .strong()
                                .color(TEXT_PRIMARY),
                        )
                        .fill(ACCENT_FILL)
                        .stroke(Stroke::new(1.0_f32, ACCENT_BORDER))
                        .min_size(Vec2::new(132.0, 26.0));
                        if ui.add_enabled(selected_count > 0, btn).clicked() {
                            trigger_selected_download = true;
                        }
                    });
                });

                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("probed_items_scroll")
                    .max_height(210.0)
                    .show(ui, |ui| {
                        for (idx, item) in probed.items.iter_mut().enumerate() {
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut item.selected, "");
                                ui.label(
                                    RichText::new(format!("{:03}", idx + 1))
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_DIM),
                                );
                                let (bg, brd, txt) = match item.kind {
                                    ProbedKind::Stream | ProbedKind::Video => {
                                        (ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY)
                                    }
                                    ProbedKind::Audio => (SAFE_BG, SAFE_BORDER, SAFE_TEXT),
                                    ProbedKind::AnimatedImage => (WARN_BG, WARN_BORDER, WARN_TEXT),
                                    ProbedKind::Image => (BG_ELEVATED, BORDER_HAIRLINE, TEXT_MUTED),
                                };
                                pill_badge(ui, item.kind.badge(), bg, brd, txt);
                                ui.label(
                                    RichText::new(truncate_str(&item.title, 76))
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        }
                    });
            });
        }
        if trigger_selected_download {
            self.start_download(ctx, true);
        }
        if clear_probed {
            self.probed = None;
        }

        // 3) QUEUE SECTION
        ui.add_space(18.0);
        ui.horizontal(|ui| {
            let heading = if self.jobs.is_empty() {
                "Downloads".to_string()
            } else {
                format!("Downloads ({})", self.jobs.len())
            };
            ui.label(RichText::new(heading).size(14.0).strong().color(TEXT_PRIMARY));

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
                        .add_sized(CARD_BTN_SIZE, egui::Button::new("Clear"))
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

        if self.jobs.is_empty() {
            card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(36.0);
                    ui.label(RichText::new("No downloads yet.").size(13.5).color(TEXT_DIM));
                    ui.add_space(36.0);
                });
            });
            return;
        }

        let mut cancel_job_id: Option<u64> = None;
        for job in &mut self.jobs {
            let border = match job.status {
                JobStatus::Completed => SAFE_BORDER,
                JobStatus::Blocked => DANGER_BORDER,
                JobStatus::Failed => WARN_BORDER,
                _ => BORDER_HAIRLINE,
            };

            card_frame(BG_SURFACE, border).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (badge_txt, bg, brd, fg) = status_badge(job.status);
                    pill_badge(ui, badge_txt, bg, brd, fg);

                    ui.label(
                        RichText::new(truncate_str(&job.url, 64))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(job.created_at.format("%H:%M").to_string())
                                .monospace()
                                .size(11.5)
                                .color(TEXT_DIM),
                        );

                        if matches!(
                            job.status,
                            JobStatus::Queued
                                | JobStatus::Downloading
                                | JobStatus::Verifying
                                | JobStatus::Sanitizing
                                | JobStatus::Scanning
                        ) {
                            if ui
                                .add_sized(CARD_BTN_SIZE, egui::Button::new("Cancel"))
                                .clicked()
                            {
                                cancel_job_id = Some(job.id);
                            }
                        } else {
                            let toggle_lbl = if job.expanded { "Hide" } else { "Details" };
                            if ui
                                .add_sized(CARD_BTN_SIZE, egui::Button::new(toggle_lbl))
                                .clicked()
                            {
                                job.expanded = !job.expanded;
                            }
                            let target_folder = job
                                .output_folder
                                .clone()
                                .or_else(|| {
                                    job.released_files
                                        .first()
                                        .and_then(|f| f.path.parent().map(|p| p.to_path_buf()))
                                });
                            if let Some(folder) = target_folder
                                && ui
                                    .add_sized(CARD_BTN_SIZE, egui::Button::new("Folder"))
                                    .clicked()
                            {
                                let _ = open::that(folder);
                            }
                        }
                    });
                });

                ui.add_space(6.0);
                ui.label(
                    RichText::new(&job.detail)
                        .size(12.5)
                        .color(match job.status {
                            JobStatus::Blocked => DANGER_TEXT,
                            JobStatus::Completed => SAFE_TEXT,
                            JobStatus::Failed => WARN_TEXT,
                            _ => TEXT_MUTED,
                        }),
                );

                if !matches!(
                    job.status,
                    JobStatus::Completed
                        | JobStatus::Blocked
                        | JobStatus::Failed
                        | JobStatus::Cancelled
                ) {
                    ui.add_space(6.0);
                    ui.add(
                        egui::ProgressBar::new(job.progress.clamp(0.0, 1.0))
                            .desired_height(5.0)
                            .fill(ACCENT_SLATE),
                    );
                }

                // Detailed security gates & SHA-256 log stay tucked inside `Details`
                if job.expanded {
                    ui.add_space(8.0);
                    Frame::NONE
                        .fill(BG_ELEVATED)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(10))
                        .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                gate_chip(ui, "URL/SSRF", job.gates.url_ssrf);
                                gate_chip(ui, "Tool SHA", job.gates.integrity);
                                gate_chip(ui, "Sandbox", job.gates.quarantine);
                                gate_chip(ui, "Magic", job.gates.magic_bytes);
                                gate_chip(ui, "Sanitize", job.gates.sanitize);
                                gate_chip(ui, "Defender", job.gates.defender);
                                gate_chip(ui, "Released", job.gates.released);
                            });

                            if !job.audit.checks.is_empty() {
                                ui.add_space(6.0);
                                for check in &job.audit.checks {
                                    ui.horizontal_wrapped(|ui| {
                                        let (sym, col) = if check.passed {
                                            ("PASS", SAFE_TEXT)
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
                                                .strong()
                                                .size(11.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                        ui.label(
                                            RichText::new(&check.detail)
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    });
                                }
                            }

                            if !job.released_files.is_empty() {
                                ui.add_space(6.0);
                                ui.separator();
                                ui.add_space(4.0);
                                for rf in job.released_files.iter().take(15) {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(&rf.filename)
                                                .strong()
                                                .size(11.5)
                                                .color(SAFE_TEXT),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "SHA-256: {}",
                                                truncate_str(&rf.sha256, 20)
                                            ))
                                            .monospace()
                                            .size(11.0)
                                            .color(TEXT_DIM),
                                        );
                                    });
                                }
                                if job.released_files.len() > 15 {
                                    ui.label(
                                        RichText::new(format!(
                                            "+ {} more verified files",
                                            job.released_files.len() - 15
                                        ))
                                        .size(11.5)
                                        .color(TEXT_DIM),
                                    );
                                }
                            }
                        });
                }
            });
            ui.add_space(10.0);
        }

        if let Some(id) = cancel_job_id
            && let Some(flag) = self.cancel_flags.get(&id)
        {
            flag.store(true, Ordering::Relaxed);
        }
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        if let Some((ref msg, ok)) = self.status_banner {
            let (bg, brd, fg) = if ok {
                (SAFE_BG, SAFE_BORDER, SAFE_TEXT)
            } else {
                (DANGER_BG, DANGER_BORDER, DANGER_TEXT)
            };
            card_frame(bg, brd).show(ui, |ui| {
                ui.label(RichText::new(msg).color(fg));
            });
            ui.add_space(12.0);
        }

        // Storage & Playlist Limits
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            ui.label(RichText::new("Storage & Limits").strong().size(14.5));
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Output Folder").color(TEXT_MUTED));
                ui.label(
                    RichText::new(self.cfg.output_dir.display().to_string())
                        .monospace()
                        .size(12.0)
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_sized(Vec2::new(112.0, 28.0), egui::Button::new("Browse..."))
                        .clicked()
                        && let Some(folder) = rfd::FileDialog::new()
                            .set_directory(&self.cfg.output_dir)
                            .pick_folder()
                    {
                        self.cfg.output_dir = folder;
                        self.cfg.save();
                    }
                });
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Max Single File Size (MB)").color(TEXT_MUTED));
                if ui
                    .add(
                        egui::DragValue::new(&mut self.cfg.max_file_size_mb)
                            .range(50..=32768)
                            .speed(64),
                    )
                    .changed()
                {
                    self.cfg.save();
                }
                ui.label(
                    RichText::new(format!(
                        "{:.1} GB",
                        self.cfg.max_file_size_mb as f64 / 1024.0
                    ))
                    .size(12.0)
                    .color(TEXT_DIM),
                );
            });

            ui.horizontal(|ui| {
                ui.label(RichText::new("Max Playlist / Gallery Items").color(TEXT_MUTED));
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
                ui.label(RichText::new(hint).size(12.0).color(TEXT_DIM));
            });
        });

        ui.add_space(12.0);

        // Security Policy
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            ui.label(RichText::new("Security Policy").strong().size(14.5));
            ui.add_space(8.0);

            let mut changed = false;
            changed |= ui
                .checkbox(
                    &mut self.cfg.enable_defender_scan,
                    "Windows Defender live scan before file release",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.cfg.enable_ffmpeg_sanitize,
                    "FFmpeg clean remux (strips metadata, attachments & data streams)",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.cfg.enable_image_reencode,
                    "Raw pixel image re-encode (destroys EXIF & polyglot payloads)",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.cfg.verify_tool_hashes,
                    "Verify SHA-256 hashes of local binaries before execution",
                )
                .changed();

            if changed {
                self.cfg.save();
            }

            if !self.cfg.enable_defender_scan
                || !self.cfg.enable_ffmpeg_sanitize
                || !self.cfg.enable_image_reencode
                || !self.cfg.verify_tool_hashes
            {
                ui.add_space(6.0);
                card_frame(WARN_BG, WARN_BORDER).show(ui, |ui| {
                    ui.label(
                        RichText::new("One or more security checks are disabled.")
                            .size(12.0)
                            .color(WARN_TEXT),
                    );
                });
            }
        });

        ui.add_space(12.0);

        // Local Engine Integrity
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Engine Integrity").strong().size(14.5));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_sized(Vec2::new(112.0, 28.0), egui::Button::new("Verify All"))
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
                            pill_badge(ui, "OK", SAFE_BG, SAFE_BORDER, SAFE_TEXT);
                            ui.label(RichText::new(name).strong().monospace().size(12.0));
                            ui.label(RichText::new(hash).monospace().size(11.0).color(TEXT_MUTED));
                        });
                    }
                }
                Err(e) => {
                    ui.label(RichText::new(e).color(DANGER_TEXT));
                }
            }

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if let Some(ref p) = self.defender_path {
                    pill_badge(ui, "DEFENDER", SAFE_BG, SAFE_BORDER, SAFE_TEXT);
                    ui.label(RichText::new(p).monospace().size(11.0).color(TEXT_MUTED));
                } else {
                    pill_badge(ui, "MISSING", DANGER_BG, DANGER_BORDER, DANGER_TEXT);
                    ui.label(RichText::new("MpCmdRun.exe not found").color(DANGER_TEXT));
                }
            });
        });
    }
}

fn card_frame(fill: egui::Color32, border: egui::Color32) -> Frame {
    Frame::NONE
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(16))
}

fn pill_badge(
    ui: &mut egui::Ui,
    text: &str,
    fill: egui::Color32,
    border: egui::Color32,
    fg: egui::Color32,
) {
    Frame::NONE
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).strong().color(fg));
        });
}

fn tab_button(ui: &mut egui::Ui, label: &str, active: bool, on_click: impl FnOnce()) {
    let btn = if active {
        egui::Button::new(RichText::new(label).strong().color(TEXT_PRIMARY))
            .fill(ACCENT_FILL)
            .stroke(Stroke::new(1.0_f32, ACCENT_BORDER))
            .min_size(TAB_SIZE)
    } else {
        egui::Button::new(RichText::new(label).color(TEXT_MUTED))
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
            .min_size(TAB_SIZE)
    };
    if ui.add(btn).clicked() {
        on_click();
    }
}

fn gate_chip(ui: &mut egui::Ui, label: &str, state: GateState) {
    let (bg, brd, fg) = match state {
        GateState::Pending => (BG_ELEVATED, BORDER_HAIRLINE, TEXT_DIM),
        GateState::Active => (ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY),
        GateState::Passed => (SAFE_BG, SAFE_BORDER, SAFE_TEXT),
        GateState::Failed => (DANGER_BG, DANGER_BORDER, DANGER_TEXT),
    };
    pill_badge(ui, label, bg, brd, fg);
}

fn status_badge(status: JobStatus) -> (&'static str, egui::Color32, egui::Color32, egui::Color32) {
    match status {
        JobStatus::Queued => ("QUEUED", BG_ELEVATED, BORDER_HAIRLINE, TEXT_MUTED),
        JobStatus::Downloading => ("DOWNLOADING", ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY),
        JobStatus::Verifying => ("VERIFYING", ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY),
        JobStatus::Sanitizing => ("SANITIZING", ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY),
        JobStatus::Scanning => ("SCANNING", ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY),
        JobStatus::Completed => ("SAFE", SAFE_BG, SAFE_BORDER, SAFE_TEXT),
        JobStatus::Blocked => ("BLOCKED", DANGER_BG, DANGER_BORDER, DANGER_TEXT),
        JobStatus::Failed => ("FAILED", WARN_BG, WARN_BORDER, WARN_TEXT),
        JobStatus::Cancelled => ("CANCELLED", BG_ELEVATED, BORDER_HAIRLINE, TEXT_MUTED),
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
