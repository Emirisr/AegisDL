pub mod theme;

use crate::config::{AppConfig, DownloadMode, VideoQuality};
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
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Vec2};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Download,
    Security,
}

pub struct AegisApp {
    rt: Arc<Runtime>,
    cfg: AppConfig,
    tools: Result<ToolSuite, String>,
    defender_path: Option<String>,
    tab: ActiveTab,

    url_input: String,
    mode: DownloadMode,
    quality: VideoQuality,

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
        let cfg = AppConfig::load();
        let tools = ToolSuite::discover_and_verify(cfg.verify_tool_hashes)
            .map_err(|e| e.to_string());
        let defender_path = locate_mpcmdrun().map(|p| p.display().to_string());
        let (tx, rx) = unbounded_channel();

        let mode = cfg.default_mode;
        let quality = cfg.default_quality;

        Self {
            rt,
            cfg,
            tools,
            defender_path,
            tab: ActiveTab::Download,
            url_input: String::new(),
            mode,
            quality,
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
                } => {
                    self.cancel_flags.remove(&id);
                    if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
                        job.status = status;
                        job.progress = if status == JobStatus::Completed { 1.0 } else { job.progress };
                        job.detail = detail;
                        job.gates = gates;
                        job.audit = audit;
                        job.released_files = released_files;
                        if matches!(status, JobStatus::Blocked | JobStatus::Failed) {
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

        let selected_items = if selected_only {
            self.probed.as_ref().map(|p| p.items.clone())
        } else {
            None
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
                detail: "Queued for 7-Gate Zero-Trust Pipeline...".into(),
                gates: GateStrip::default(),
                audit: SecurityAudit::default(),
                released_files: Vec::new(),
                created_at: Local::now(),
                expanded: false,
            },
        );

        let req = JobRequest {
            id,
            url,
            mode: self.mode,
            quality: self.quality,
            selected_items,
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
                self.status_banner = Some((
                    "All 4 tool binaries passed SHA-256 integrity verification.".into(),
                    true,
                ));
            }
            Err(e) => {
                self.status_banner = Some((format!("Integrity failure: {e}"), false));
            }
        }
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();

        // Top Header Bar
        egui::TopBottomPanel::top("aegis_top_bar")
            .frame(
                Frame::NONE
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(20, 12))
                    .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // Brand Title
                    ui.label(
                        RichText::new("AegisDL")
                            .size(19.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(4.0);
                    pill_badge(ui, "7-GATE ZERO-TRUST", ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY);

                    ui.add_space(16.0);
                    tab_button(ui, "Download", self.tab == ActiveTab::Download, || {
                        self.tab = ActiveTab::Download;
                    });
                    tab_button(ui, "Security & Settings", self.tab == ActiveTab::Security, || {
                        self.tab = ActiveTab::Security;
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Live integrity + Defender status pill
                        if self.tools.is_ok() && (!self.cfg.enable_defender_scan || self.defender_path.is_some()) {
                            pill_badge(ui, "SHIELD ACTIVE · SHA-256 OK", SAFE_BG, SAFE_BORDER, SAFE_TEXT);
                        } else {
                            pill_badge(ui, "ACTION REQUIRED", DANGER_BG, DANGER_BORDER, DANGER_TEXT);
                        }
                    });
                });
            });

        // Main Content Canvas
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
                        ActiveTab::Security => self.render_security_tab(ui),
                    });
            });
    }
}

impl AegisApp {
    fn render_download_tab(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        // Show tool error banner if binaries are missing/tampered
        let mut trigger_reverify = false;
        if let Err(ref err) = self.tools {
            card_frame(DANGER_BG, DANGER_BORDER).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Tool Integrity Alert: {err}"))
                            .color(DANGER_TEXT)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Re-check").clicked() {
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

        // 1) HERO URL INPUT & OPTIONS CARD
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            ui.label(
                RichText::new("Universal Media URL")
                    .size(13.0)
                    .color(TEXT_MUTED),
            );
            ui.add_space(2.0);

            let mut enter_pressed = false;
            ui.horizontal(|ui| {
                let avail = (ui.available_width() - 320.0).max(220.0);
                let resp = ui.add_sized(
                    Vec2::new(avail, 36.0),
                    egui::TextEdit::singleline(&mut self.url_input)
                        .hint_text("Paste any link (YouTube, Reddit, X, news, municipal sites, direct video/image)...")
                        .margin(Margin::symmetric(12, 8)),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    enter_pressed = true;
                }

                if ui.add_sized(Vec2::new(66.0, 36.0), egui::Button::new("Paste")).clicked() {
                    if let Ok(clip) = read_windows_clipboard_text()
                        && !clip.trim().is_empty()
                    {
                        self.url_input = clip.trim().to_string();
                    }
                }

                let analyze_label = if self.analyzing { "Scanning..." } else { "Analyze" };
                let analyze_btn = egui::Button::new(analyze_label);
                if ui
                    .add_sized(
                        Vec2::new(82.0, 36.0),
                        analyze_btn,
                    )
                    .on_hover_text("Safely inspect media items on any webpage without executing JavaScript")
                    .clicked()
                    && !self.analyzing
                    && !self.url_input.trim().is_empty()
                {
                    self.start_analyze(ctx);
                }

                let dl_btn = egui::Button::new(
                    RichText::new("Safe Download").strong().color(TEXT_PRIMARY),
                )
                .fill(ACCENT_FILL)
                .stroke(Stroke::new(1.0_f32, ACCENT_BORDER));

                if ui
                    .add_enabled(
                        !self.url_input.trim().is_empty() && self.tools.is_ok(),
                        dl_btn.min_size(Vec2::new(136.0, 36.0)),
                    )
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
            ui.add_space(6.0);

            // Compact Format, Quality & Output Row
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Format").color(TEXT_MUTED).size(13.0));
                egui::ComboBox::from_id_salt("mode_combo")
                    .selected_text(self.mode.label())
                    .width(175.0)
                    .show_ui(ui, |ui| {
                        for m in DownloadMode::ALL {
                            if ui.selectable_value(&mut self.mode, m, m.label()).changed() {
                                self.cfg.default_mode = m;
                                self.cfg.save();
                            }
                        }
                    });

                ui.add_space(14.0);
                let show_quality = matches!(
                    self.mode,
                    DownloadMode::AutoBest | DownloadMode::VideoMp4 | DownloadMode::Gif
                );
                if show_quality {
                    ui.label(RichText::new("Quality").color(TEXT_MUTED).size(13.0));
                    egui::ComboBox::from_id_salt("quality_combo")
                        .selected_text(self.quality.label())
                        .width(165.0)
                        .show_ui(ui, |ui| {
                            for q in VideoQuality::ALL {
                                if ui.selectable_value(&mut self.quality, q, q.label()).changed() {
                                    self.cfg.default_quality = q;
                                    self.cfg.save();
                                }
                            }
                        });
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Open Folder").clicked() {
                        let _ = std::fs::create_dir_all(&self.cfg.output_dir);
                        let _ = open::that(&self.cfg.output_dir);
                    }
                    let dir_display = truncate_path(&self.cfg.output_dir.display().to_string(), 38);
                    ui.label(
                        RichText::new(dir_display)
                            .monospace()
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                });
            });
        });

        // 2) ANALYZE ERROR OR DETECTED MEDIA PICKER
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
                        RichText::new(format!("Detected Media · {}", probed.title))
                            .strong()
                            .size(14.5)
                            .color(TEXT_PRIMARY),
                    );
                    pill_badge(ui, &probed.extractor, BG_ELEVATED, BORDER_HAIRLINE, TEXT_MUTED);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Close").clicked() {
                            clear_probed = true;
                        }
                    });
                });

                ui.add_space(6.0);
                let selected_count = probed.items.iter().filter(|i| i.selected).count();
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Select All").clicked() {
                        for item in &mut probed.items {
                            item.selected = true;
                        }
                    }
                    if ui.small_button("Videos/Streams").clicked() {
                        for item in &mut probed.items {
                            item.selected = matches!(item.kind, ProbedKind::Video | ProbedKind::Stream);
                        }
                    }
                    if ui.small_button("Images/GIFs").clicked() {
                        for item in &mut probed.items {
                            item.selected = matches!(item.kind, ProbedKind::Image | ProbedKind::AnimatedImage);
                        }
                    }
                    if ui.small_button("None").clicked() {
                        for item in &mut probed.items {
                            item.selected = false;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let btn = egui::Button::new(
                            RichText::new(format!("Download Selected ({selected_count})"))
                                .strong()
                                .color(TEXT_PRIMARY),
                        )
                        .fill(ACCENT_FILL)
                        .stroke(Stroke::new(1.0_f32, ACCENT_BORDER));
                        if ui.add_enabled(selected_count > 0, btn).clicked() {
                            trigger_selected_download = true;
                        }
                    });
                });

                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("probed_items_scroll")
                    .max_height(200.0)
                    .show(ui, |ui| {
                        for item in &mut probed.items {
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut item.selected, "");
                                let (bg, brd, txt) = match item.kind {
                                    ProbedKind::Stream | ProbedKind::Video => {
                                        (ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY)
                                    }
                                    ProbedKind::Audio => (SAFE_BG, SAFE_BORDER, SAFE_TEXT),
                                    ProbedKind::AnimatedImage => (WARN_BG, WARN_BORDER, WARN_TEXT),
                                    ProbedKind::Image => (BG_ELEVATED, BORDER_HAIRLINE, TEXT_MUTED),
                                };
                                pill_badge(ui, item.kind.badge(), bg, brd, txt);
                                ui.label(RichText::new(&item.title).color(TEXT_PRIMARY));
                                ui.label(
                                    RichText::new(truncate_str(&item.url, 56))
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_DIM),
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

        // 3) QUEUE & 7-GATE AUDIT FEED
        ui.add_space(18.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Downloads & Security Audit ({})", self.jobs.len()))
                    .size(14.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let has_finished = self.jobs.iter().any(|j| {
                    matches!(
                        j.status,
                        JobStatus::Completed | JobStatus::Blocked | JobStatus::Failed | JobStatus::Cancelled
                    )
                });
                if has_finished && ui.small_button("Clear Finished").clicked() {
                    self.jobs.retain(|j| {
                        !matches!(
                            j.status,
                            JobStatus::Completed | JobStatus::Blocked | JobStatus::Failed | JobStatus::Cancelled
                        )
                    });
                }
            });
        });
        ui.add_space(8.0);

        if self.jobs.is_empty() {
            card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(20.0);
                    ui.label(
                        RichText::new("Zero-Trust Media Pipeline Ready")
                            .size(16.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Every file passes 7 automated security gates before touching your Downloads folder:\n1. URL & DNS SSRF Guard  ·  2. SHA-256 Tool Lock  ·  3. UUID Quarantine  ·  4. Magic-Byte Check\n5. FFmpeg / Pixel Sanitizer  ·  6. Windows Defender Live Scan  ·  7. Atomic Safe Release",
                            )
                            .size(13.0)
                            .color(TEXT_MUTED),
                        )
                        .wrap(),
                    );
                    ui.add_space(20.0);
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
                        RichText::new(truncate_str(&job.url, 68))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(job.created_at.format("%H:%M:%S").to_string())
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
                            if ui.small_button("Cancel").clicked() {
                                cancel_job_id = Some(job.id);
                            }
                        } else {
                            let toggle_lbl = if job.expanded { "Hide Audit" } else { "Audit Log" };
                            if ui.small_button(toggle_lbl).clicked() {
                                job.expanded = !job.expanded;
                            }
                            if let Some(first) = job.released_files.first()
                                && ui.small_button("Open Folder").clicked()
                            {
                                if let Some(parent) = first.path.parent() {
                                    let _ = open::that(parent);
                                }
                            }
                        }
                    });
                });

                ui.add_space(6.0);
                ui.label(
                    RichText::new(&job.detail)
                        .size(13.0)
                        .color(match job.status {
                            JobStatus::Blocked => DANGER_TEXT,
                            JobStatus::Completed => SAFE_TEXT,
                            JobStatus::Failed => WARN_TEXT,
                            _ => TEXT_MUTED,
                        }),
                );

                // Progress bar during active work
                if !matches!(
                    job.status,
                    JobStatus::Completed | JobStatus::Blocked | JobStatus::Failed | JobStatus::Cancelled
                ) {
                    ui.add_space(6.0);
                    ui.add(
                        egui::ProgressBar::new(job.progress.clamp(0.0, 1.0))
                            .desired_height(6.0)
                            .fill(ACCENT_SLATE),
                    );
                }

                // 7-Gate Live Security Strip
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    gate_chip(ui, "1.URL/SSRF", job.gates.url_ssrf);
                    gate_chip(ui, "2.Tool SHA", job.gates.integrity);
                    gate_chip(ui, "3.Sandbox", job.gates.quarantine);
                    gate_chip(ui, "4.Magic", job.gates.magic_bytes);
                    gate_chip(ui, "5.Sanitize", job.gates.sanitize);
                    gate_chip(ui, "6.Defender", job.gates.defender);
                    gate_chip(ui, "7.Released", job.gates.released);
                });

                // Expandable full audit trail + SHA-256 hashes
                if job.expanded {
                    ui.add_space(8.0);
                    Frame::NONE
                        .fill(BG_ELEVATED)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(10))
                        .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                        .show(ui, |ui| {
                            for check in &job.audit.checks {
                                ui.horizontal_wrapped(|ui| {
                                    let (sym, col) = if check.passed {
                                        ("PASS", SAFE_TEXT)
                                    } else {
                                        ("BLOCK", DANGER_TEXT)
                                    };
                                    ui.label(RichText::new(sym).monospace().strong().size(11.5).color(col));
                                    ui.label(RichText::new(check.gate).strong().size(12.0).color(TEXT_PRIMARY));
                                    ui.label(RichText::new(&check.detail).size(12.0).color(TEXT_MUTED));
                                });
                            }
                            if !job.released_files.is_empty() {
                                ui.add_space(6.0);
                                ui.separator();
                                ui.add_space(4.0);
                                for rf in &job.released_files {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(&rf.filename)
                                                .strong()
                                                .size(12.0)
                                                .color(SAFE_TEXT),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "SHA-256: {}",
                                                truncate_str(&rf.sha256, 24)
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(TEXT_DIM),
                                        );
                                    });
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

    fn render_security_tab(&mut self, ui: &mut egui::Ui) {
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

        // Storage & Limits Card
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            ui.label(RichText::new("Output & Resource Limits").strong().size(15.0));
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Output Folder:").color(TEXT_MUTED));
                ui.label(
                    RichText::new(self.cfg.output_dir.display().to_string())
                        .monospace()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Choose Folder...").clicked()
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
                ui.label(RichText::new("Max Single File Size (MB):").color(TEXT_MUTED));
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
                        "({:.1} GB safety cap)",
                        self.cfg.max_file_size_mb as f64 / 1024.0
                    ))
                    .size(12.0)
                    .color(TEXT_DIM),
                );
            });

            ui.horizontal(|ui| {
                ui.label(RichText::new("Max Items per Gallery / Playlist:").color(TEXT_MUTED));
                if ui
                    .add(egui::DragValue::new(&mut self.cfg.max_gallery_items).range(1..=500))
                    .changed()
                {
                    self.cfg.save();
                }
            });
        });

        ui.add_space(14.0);

        // Zero-Trust Security Policy Switches
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            ui.label(RichText::new("Zero-Trust Security Gates (All Recommended ON)").strong().size(15.0));
            ui.add_space(8.0);

            let mut changed = false;
            changed |= ui
                .checkbox(
                    &mut self.cfg.enable_defender_scan,
                    "Gate 7 · Live Windows Defender scan (MpCmdRun.exe) before releasing any file",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.cfg.enable_ffmpeg_sanitize,
                    "Gate 6A · FFmpeg clean container remux (strips metadata, attachments, data & script streams)",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.cfg.enable_image_reencode,
                    "Gate 6B · Pure-Rust raw pixel image re-encode (destroys EXIF/ICC/polyglot payloads)",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.cfg.verify_tool_hashes,
                    "Gate 4 · Verify SHA-256 hashes of yt-dlp, gallery-dl, ffmpeg & ffprobe before every run",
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
                        RichText::new(
                            "Warning: One or more zero-trust security gates are disabled. Keep all gates enabled for maximum protection.",
                        )
                        .size(12.5)
                        .color(WARN_TEXT),
                    );
                });
            }
        });

        ui.add_space(14.0);

        // Verified Binaries & Defender Engine Status
        card_frame(BG_SURFACE, BORDER_HAIRLINE).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Verified Local Engine Fingerprints (tools.lock.json)").strong().size(15.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Re-verify All SHA-256").clicked() {
                        self.reverify_tools();
                    }
                });
            });
            ui.add_space(8.0);

            match &self.tools {
                Ok(suite) => {
                    for (name, hash) in &suite.lock.sha256 {
                        ui.horizontal(|ui| {
                            pill_badge(ui, "LOCKED", SAFE_BG, SAFE_BORDER, SAFE_TEXT);
                            ui.label(RichText::new(name).strong().monospace().size(12.5));
                            ui.label(RichText::new(hash).monospace().size(11.5).color(TEXT_MUTED));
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
                    pill_badge(ui, "DEFENDER OK", SAFE_BG, SAFE_BORDER, SAFE_TEXT);
                    ui.label(RichText::new(p).monospace().size(11.5).color(TEXT_MUTED));
                } else {
                    pill_badge(ui, "NOT FOUND", DANGER_BG, DANGER_BORDER, DANGER_TEXT);
                    ui.label(
                        RichText::new("MpCmdRun.exe not detected on this Windows system")
                            .color(DANGER_TEXT),
                    );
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
            ui.label(RichText::new(text).size(11.0).strong().color(fg));
        });
}

fn tab_button(ui: &mut egui::Ui, label: &str, active: bool, on_click: impl FnOnce()) {
    let btn = if active {
        egui::Button::new(RichText::new(label).strong().color(TEXT_PRIMARY))
            .fill(ACCENT_FILL)
            .stroke(Stroke::new(1.0_f32, ACCENT_BORDER))
    } else {
        egui::Button::new(RichText::new(label).color(TEXT_MUTED))
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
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
        JobStatus::Scanning => ("DEFENDER SCAN", ACCENT_FILL, ACCENT_BORDER, TEXT_PRIMARY),
        JobStatus::Completed => ("VERIFIED SAFE", SAFE_BG, SAFE_BORDER, SAFE_TEXT),
        JobStatus::Blocked => ("THREAT BLOCKED", DANGER_BG, DANGER_BORDER, DANGER_TEXT),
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

fn truncate_path(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let tail: String = s
            .chars()
            .rev()
            .take(max_chars.saturating_sub(1))
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        format!("…{tail}")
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
