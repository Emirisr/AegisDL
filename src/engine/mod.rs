pub mod direct_dl;
pub mod gallerydl;
pub mod web_sniffer;
pub mod ytdlp;

use crate::config::{AppConfig, DownloadMode, VideoQuality};
use crate::engine::direct_dl::{download_direct_media, url_looks_like_direct_media};
use crate::engine::gallerydl::{download_gallery, GalleryOutcome};
use crate::engine::web_sniffer::sniff_webpage_media;
use crate::engine::ytdlp::{download_ytdlp, probe_ytdlp, YtdlpOutcome};
use crate::security::defender::scan_file_with_defender;
use crate::security::filename_guard::sanitize_filename;
use crate::security::integrity::{compute_sha256, ToolSuite};
use crate::security::magic_guard::verify_magic_bytes;
use crate::security::quarantine::QuarantineJob;
use crate::security::sanitizer::sanitize_media_file;
use crate::security::url_guard::validate_url_with_dns;
use crate::security::{SecurityAudit, SecurityError};
use chrono::{DateTime, Local};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbedKind {
    Stream,
    Video,
    Audio,
    AnimatedImage,
    Image,
}

impl ProbedKind {
    pub fn badge(self) -> &'static str {
        match self {
            ProbedKind::Stream => "STREAM",
            ProbedKind::Video => "VIDEO",
            ProbedKind::Audio => "AUDIO",
            ProbedKind::AnimatedImage => "GIF",
            ProbedKind::Image => "IMAGE",
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ProbedItem {
    pub title: String,
    pub url: String,
    pub kind: ProbedKind,
    pub ext_hint: Option<String>,
    pub selected: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ProbedMedia {
    pub source_url: String,
    pub title: String,
    pub extractor: String,
    pub items: Vec<ProbedItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Downloading,
    Verifying,
    Sanitizing,
    Scanning,
    Completed,
    Blocked,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateState {
    Pending,
    Active,
    Passed,
    Failed,
}

#[derive(Debug, Clone)]
pub struct GateStrip {
    pub url_ssrf: GateState,
    pub integrity: GateState,
    pub quarantine: GateState,
    pub magic_bytes: GateState,
    pub sanitize: GateState,
    pub defender: GateState,
    pub released: GateState,
}

impl Default for GateStrip {
    fn default() -> Self {
        Self {
            url_ssrf: GateState::Pending,
            integrity: GateState::Pending,
            quarantine: GateState::Pending,
            magic_bytes: GateState::Pending,
            sanitize: GateState::Pending,
            defender: GateState::Pending,
            released: GateState::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReleasedFile {
    pub path: PathBuf,
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DownloadJobView {
    pub id: u64,
    pub url: String,
    pub mode: DownloadMode,
    pub quality: VideoQuality,
    pub status: JobStatus,
    pub progress: f32,
    pub detail: String,
    pub gates: GateStrip,
    pub audit: SecurityAudit,
    pub released_files: Vec<ReleasedFile>,
    pub created_at: DateTime<Local>,
    pub expanded: bool,
}

#[derive(Debug, Clone)]
pub struct JobRequest {
    pub id: u64,
    pub url: String,
    pub mode: DownloadMode,
    pub quality: VideoQuality,
    pub selected_items: Option<Vec<ProbedItem>>,
}

#[derive(Debug)]
pub enum EngineEvent {
    AnalyzeFinished(Result<ProbedMedia, String>),
    JobUpdated {
        id: u64,
        status: JobStatus,
        progress: f32,
        detail: String,
        gates: GateStrip,
    },
    JobFinished {
        id: u64,
        status: JobStatus,
        detail: String,
        gates: GateStrip,
        audit: SecurityAudit,
        released_files: Vec<ReleasedFile>,
    },
}

/// Analyzes ANY public URL safely (Gate 1 URL+DNS SSRF -> yt-dlp probe -> Zero-JS Web Sniffer fallback).
pub async fn analyze_url(
    tools: Option<ToolSuite>,
    raw_url: String,
    verify_hashes: bool,
) -> Result<ProbedMedia, String> {
    let validated = validate_url_with_dns(&raw_url)
        .await
        .map_err(|e| e.to_string())?;
    let clean_url = validated.to_string();

    // Direct media file -> return right away via fast sniff
    if url_looks_like_direct_media(&clean_url) {
        return sniff_webpage_media(&clean_url)
            .await
            .map_err(|e| e.to_string());
    }

    // Try Tier-1 yt-dlp probe first for supported video/social platforms
    if let Some(ref suite) = tools {
        match probe_ytdlp(suite, &clean_url, verify_hashes).await {
            Ok(Some(probed)) if !probed.items.is_empty() => return Ok(probed),
            Err(e) => return Err(e.to_string()),
            _ => {}
        }
    }

    // Fallback to Tier-3 Zero-JS Web Sniffer for ANY generic website (blogs, municipal sites, embeds, etc.)
    let sniffed = sniff_webpage_media(&clean_url)
        .await
        .map_err(|e| e.to_string())?;
    if sniffed.items.is_empty() {
        return Err(
            "No downloadable video, audio, or image media was found on this page.".into(),
        );
    }
    Ok(sniffed)
}

/// Executes the full 7-Gate Zero-Trust Download & Sanitization Pipeline!
pub async fn execute_download_job(
    req: JobRequest,
    cfg: AppConfig,
    tools: Option<ToolSuite>,
    cancel: Arc<AtomicBool>,
    tx: UnboundedSender<EngineEvent>,
    repaint: impl Fn() + Send + Sync + 'static,
) {
    let mut gates = GateStrip::default();
    let mut audit = SecurityAudit::default();

    let emit_progress = |status: JobStatus, progress: f32, detail: String, gates: &GateStrip| {
        let _ = tx.send(EngineEvent::JobUpdated {
            id: req.id,
            status,
            progress,
            detail,
            gates: gates.clone(),
        });
        repaint();
    };

    let finish_err = |status: JobStatus,
                      detail: String,
                      gates: GateStrip,
                      audit: SecurityAudit| {
        let _ = tx.send(EngineEvent::JobFinished {
            id: req.id,
            status,
            detail,
            gates,
            audit,
            released_files: Vec::new(),
        });
        repaint();
    };

    // ── GATE 1: STRICT URL SYNTAX + LIVE DNS SSRF GUARD ──
    gates.url_ssrf = GateState::Active;
    emit_progress(
        JobStatus::Verifying,
        0.05,
        "Gate 1: Validating URL syntax & live DNS SSRF guard...".into(),
        &gates,
    );

    let validated_url = match validate_url_with_dns(&req.url).await {
        Ok(u) => {
            gates.url_ssrf = GateState::Passed;
            audit.record("Gate 1 · URL & DNS SSRF", true, format!("Verified public host '{}'", u.host_str().unwrap_or("")));
            u
        }
        Err(e) => {
            gates.url_ssrf = GateState::Failed;
            audit.record("Gate 1 · URL & DNS SSRF", false, e.to_string());
            finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
            return;
        }
    };

    // ── GATE 4: TOOL BINARY SHA-256 INTEGRITY CHECK ──
    gates.integrity = GateState::Active;
    emit_progress(
        JobStatus::Verifying,
        0.10,
        "Gate 4: Verifying SHA-256 hashes of local media tools...".into(),
        &gates,
    );

    let suite = match tools {
        Some(s) => {
            if cfg.verify_tool_hashes {
                if let Err(e) = s.verify_all_hashes() {
                    gates.integrity = GateState::Failed;
                    audit.record("Gate 4 · Tool SHA-256", false, e.to_string());
                    finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                    return;
                }
                audit.record(
                    "Gate 4 · Tool SHA-256",
                    true,
                    "All 4 binaries match tools.lock.json",
                );
            } else {
                audit.record(
                    "Gate 4 · Tool SHA-256",
                    true,
                    "Hash check bypassed by user setting",
                );
            }
            gates.integrity = GateState::Passed;
            s
        }
        None => {
            gates.integrity = GateState::Failed;
            let msg = "Required media tools (yt-dlp/gallery-dl/ffmpeg/ffprobe) missing from tools/ directory".to_string();
            audit.record("Gate 4 · Tool SHA-256", false, &msg);
            finish_err(JobStatus::Failed, msg, gates, audit);
            return;
        }
    };

    // ── GATE 5: CREATE ISOLATED PER-JOB UUID QUARANTINE SANDBOX ──
    gates.quarantine = GateState::Active;
    let quarantine = match QuarantineJob::create(&cfg.output_dir) {
        Ok(q) => {
            gates.quarantine = GateState::Passed;
            audit.record(
                "Gate 5 · Quarantine Sandbox",
                true,
                "Isolated UUID workspace created (symlink/reparse protected)",
            );
            q
        }
        Err(e) => {
            gates.quarantine = GateState::Failed;
            audit.record("Gate 5 · Quarantine Sandbox", false, e.to_string());
            finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
            return;
        }
    };

    // ── FETCH MEDIA INTO QUARANTINE (3-TIER UNIVERSAL ROUTING) ──
    let max_bytes = cfg.max_file_size_mb.saturating_mul(1024 * 1024);
    emit_progress(
        JobStatus::Downloading,
        0.15,
        "Downloading into isolated quarantine sandbox...".into(),
        &gates,
    );

    let fetch_res = fetch_into_quarantine(
        &req,
        validated_url.as_str(),
        &cfg,
        &suite,
        quarantine.raw_dir(),
        max_bytes,
        &cancel,
        |pct, msg| {
            let scaled = 0.15 + (pct.clamp(0.0, 1.0) * 0.50);
            emit_progress(JobStatus::Downloading, scaled, msg, &gates);
        },
    )
    .await;

    if let Err(err) = fetch_res {
        let status = if cancel.load(Ordering::Relaxed) {
            JobStatus::Cancelled
        } else if matches!(
            err,
            SecurityError::BlockedUrl(_)
                | SecurityError::BlockedContent(_)
                | SecurityError::BlockedFilename(_)
                | SecurityError::QuarantineViolation(_)
        ) {
            JobStatus::Blocked
        } else {
            JobStatus::Failed
        };
        audit.record("Download Stage", false, err.to_string());
        finish_err(status, err.to_string(), gates, audit);
        return;
    }

    // Collect every single downloaded file inside quarantine (strictly refusing symlinks & >max_bytes)
    let raw_files = match quarantine.collect_raw_files(max_bytes) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => {
            let msg = "No downloadable media files were produced for this URL.".to_string();
            audit.record("Gate 5 · Quarantine Collect", false, &msg);
            finish_err(JobStatus::Failed, msg, gates, audit);
            return;
        }
        Err(e) => {
            gates.quarantine = GateState::Failed;
            audit.record("Gate 5 · Quarantine Collect", false, e.to_string());
            finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
            return;
        }
    };

    // ── VERIFY, SANITIZE, DEFENDER-SCAN & RELEASE EVERY SINGLE FILE! ──
    let total_items = raw_files.len();
    let mut released_files = Vec::with_capacity(total_items);
    let mut blocked_count = 0usize;

    for (idx, raw_path) in raw_files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            finish_err(JobStatus::Cancelled, "Cancelled by user".into(), gates, audit);
            return;
        }

        let item_label = format!("[{}/{}]", idx + 1, total_items);
        let raw_name = raw_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("media_{idx}"));

        // GATE 2: Filename & Strict Media Extension Allowlist
        let (safe_name, kind) = match sanitize_filename(&raw_name, None) {
            Ok(v) => v,
            Err(e) => {
                blocked_count += 1;
                audit.record("Gate 2 · Filename Allowlist", false, format!("{item_label} {raw_name}: {e}"));
                let _ = std::fs::remove_file(raw_path);
                if total_items == 1 {
                    gates.magic_bytes = GateState::Failed;
                    finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                    return;
                }
                continue;
            }
        };

        let (safe_stem, safe_ext) = safe_name
            .rsplit_once('.')
            .unwrap_or((safe_name.as_str(), "mp4"));

        // GATE 3: Binary Magic-Byte & Polyglot Tail Inspection
        gates.magic_bytes = GateState::Active;
        emit_progress(
            JobStatus::Verifying,
            0.68 + (0.08 * (idx as f32 / total_items as f32)),
            format!("Gate 3 {item_label}: Inspecting binary magic bytes & polyglot tails..."),
            &gates,
        );

        match verify_magic_bytes(raw_path, safe_ext) {
            Ok(_) => {
                gates.magic_bytes = GateState::Passed;
                audit.record(
                    "Gate 3 · Magic-Byte Check",
                    true,
                    format!("{item_label} Verified genuine .{safe_ext} header (no PE/script/polyglot)"),
                );
            }
            Err(e) => {
                blocked_count += 1;
                gates.magic_bytes = GateState::Failed;
                audit.record("Gate 3 · Magic-Byte Check", false, format!("{item_label} {e}"));
                let _ = std::fs::remove_file(raw_path);
                if total_items == 1 {
                    finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                    return;
                }
                continue;
            }
        }

        // GATE 6: ffprobe Stream Check + FFmpeg Clean Remux / Pure-Rust Pixel Re-encode
        gates.sanitize = GateState::Active;
        emit_progress(
            JobStatus::Sanitizing,
            0.76 + (0.10 * (idx as f32 / total_items as f32)),
            format!("Gate 6 {item_label}: Sanitizing media (stripping metadata/attachments/polyglots)..."),
            &gates,
        );

        let (clean_path, final_ext, sanitize_note) = match sanitize_media_file(
            &suite,
            raw_path,
            quarantine.clean_dir(),
            &format!("{safe_stem}_{idx}"),
            safe_ext,
            kind,
            req.mode,
            cfg.enable_ffmpeg_sanitize,
            cfg.enable_image_reencode,
            cfg.verify_tool_hashes,
        )
        .await
        {
            Ok(v) => {
                gates.sanitize = GateState::Passed;
                audit.record("Gate 6 · Active Sanitizer", true, format!("{item_label} {}", v.2));
                v
            }
            Err(e) => {
                blocked_count += 1;
                gates.sanitize = GateState::Failed;
                audit.record("Gate 6 · Active Sanitizer", false, format!("{item_label} {e}"));
                if total_items == 1 {
                    finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                    return;
                }
                continue;
            }
        };
        let _ = sanitize_note;

        // Post-sanitization magic-byte double-check
        if let Err(e) = verify_magic_bytes(&clean_path, &final_ext) {
            gates.sanitize = GateState::Failed;
            audit.record("Gate 6 · Post-Sanitize Verify", false, format!("{item_label} {e}"));
            let _ = std::fs::remove_file(&clean_path);
            if total_items == 1 {
                finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                return;
            }
            continue;
        }

        // GATE 7: Native Windows Defender Real-Time Scan BEFORE release!
        gates.defender = GateState::Active;
        if cfg.enable_defender_scan {
            emit_progress(
                JobStatus::Scanning,
                0.88 + (0.09 * (idx as f32 / total_items as f32)),
                format!("Gate 7 {item_label}: Scanning with Windows Defender (MpCmdRun)..."),
                &gates,
            );
            match scan_file_with_defender(&clean_path).await {
                Ok(def) => {
                    gates.defender = GateState::Passed;
                    audit.record("Gate 7 · Windows Defender", true, format!("{item_label} {}", def.detail));
                }
                Err(e) => {
                    gates.defender = GateState::Failed;
                    audit.record("Gate 7 · Windows Defender", false, format!("{item_label} {e}"));
                    finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                    return;
                }
            }
        } else {
            gates.defender = GateState::Passed;
            audit.record(
                "Gate 7 · Windows Defender",
                true,
                format!("{item_label} Defender scan disabled by user setting"),
            );
        }

        let sha256 = compute_sha256(&clean_path).unwrap_or_default();
        if audit.sha256.is_none() && !sha256.is_empty() {
            audit.sha256 = Some(sha256.clone());
        }
        let size_bytes = std::fs::metadata(&clean_path).map(|m| m.len()).unwrap_or(0);

        // Final sanitized filename with final extension
        let (final_safe_name, _) = match sanitize_filename(&format!("{safe_stem}.{final_ext}"), Some(&final_ext)) {
            Ok(v) => v,
            Err(e) => {
                audit.record("Gate 2 · Final Filename", false, e.to_string());
                finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                return;
            }
        };

        // ATOMIC RELEASE OUT OF QUARANTINE INTO OUTPUT FOLDER
        match quarantine.release_clean_file(&clean_path, &cfg.output_dir, &final_safe_name) {
            Ok(released_path) => {
                let actual_name = released_path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or(final_safe_name);
                released_files.push(ReleasedFile {
                    path: released_path,
                    filename: actual_name,
                    size_bytes,
                    sha256,
                });
            }
            Err(e) => {
                gates.released = GateState::Failed;
                audit.record("Gate 5 · Atomic Release", false, e.to_string());
                finish_err(JobStatus::Blocked, e.to_string(), gates, audit);
                return;
            }
        }
    }

    if released_files.is_empty() {
        gates.released = GateState::Failed;
        finish_err(
            JobStatus::Blocked,
            format!("All downloaded items ({blocked_count}) were blocked by security gates!"),
            gates,
            audit,
        );
        return;
    }

    gates.released = GateState::Passed;
    let summary = if released_files.len() == 1 {
        let f = &released_files[0];
        format!(
            "Verified Safe · {} ({:.2} MB)",
            f.filename,
            f.size_bytes as f64 / (1024.0 * 1024.0)
        )
    } else {
        let total_mb: f64 = released_files
            .iter()
            .map(|f| f.size_bytes as f64 / (1024.0 * 1024.0))
            .sum();
        if blocked_count > 0 {
            format!(
                "Verified Safe · {} files ({total_mb:.2} MB) · {blocked_count} suspicious blocked",
                released_files.len()
            )
        } else {
            format!(
                "Verified Safe · {} files ({total_mb:.2} MB)",
                released_files.len()
            )
        }
    };

    let _ = tx.send(EngineEvent::JobFinished {
        id: req.id,
        status: JobStatus::Completed,
        detail: summary,
        gates,
        audit,
        released_files,
    });
    repaint();
}

#[allow(clippy::too_many_arguments)]
async fn fetch_into_quarantine<F>(
    req: &JobRequest,
    validated_url: &str,
    cfg: &AppConfig,
    tools: &ToolSuite,
    raw_dir: &std::path::Path,
    max_bytes: u64,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<(), SecurityError>
where
    F: FnMut(f32, String),
{
    // Case A: User selected explicit items from Analyze panel
    if let Some(items) = &req.selected_items {
        let chosen: Vec<&ProbedItem> = items.iter().filter(|i| i.selected).collect();
        if chosen.is_empty() {
            return Err(SecurityError::BlockedUrl(
                "No media items selected for download".into(),
            ));
        }
        let total = chosen.len();
        for (i, item) in chosen.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(SecurityError::QuarantineViolation("Cancelled".into()));
            }
            let base_pct = i as f32 / total as f32;
            let span = 1.0 / total as f32;

            if matches!(item.kind, ProbedKind::Stream)
                || (!url_looks_like_direct_media(&item.url) && matches!(item.kind, ProbedKind::Video))
            {
                let res = download_ytdlp(
                    tools,
                    &item.url,
                    raw_dir,
                    req.mode,
                    req.quality,
                    cfg.max_file_size_mb,
                    cfg.max_gallery_items,
                    cfg.verify_tool_hashes,
                    cancel,
                    |p| {
                        on_progress(
                            base_pct + p.percent * span,
                            format!("[{}/{}] {}", i + 1, total, p.status_line),
                        );
                    },
                )
                .await?;
                match res {
                    YtdlpOutcome::Success => continue,
                    YtdlpOutcome::BlockedChallengeOrDrm(msg) => {
                        return Err(SecurityError::BlockedUrl(msg));
                    }
                    _ => {
                        // Fallback to direct HTTP stream download
                        let _ = download_direct_media(
                            &item.url,
                            Some(validated_url),
                            raw_dir,
                            max_bytes,
                            cancel,
                            |dp| {
                                let frac = dp
                                    .total_bytes
                                    .filter(|&t| t > 0)
                                    .map(|t| dp.downloaded_bytes as f32 / t as f32)
                                    .unwrap_or(0.5);
                                on_progress(
                                    base_pct + frac * span,
                                    format!(
                                        "[{}/{}] Direct HTTP {:.1} MB ({:.1} MB/s)",
                                        i + 1,
                                        total,
                                        dp.downloaded_bytes as f64 / (1024.0 * 1024.0),
                                        dp.speed_bps / (1024.0 * 1024.0)
                                    ),
                                );
                            },
                        )
                        .await?;
                    }
                }
            } else {
                download_direct_media(
                    &item.url,
                    Some(validated_url),
                    raw_dir,
                    max_bytes,
                    cancel,
                    |dp| {
                        let frac = dp
                            .total_bytes
                            .filter(|&t| t > 0)
                            .map(|t| dp.downloaded_bytes as f32 / t as f32)
                            .unwrap_or(0.5);
                        on_progress(
                            base_pct + frac * span,
                            format!(
                                "[{}/{}] Direct HTTP {:.1} MB ({:.1} MB/s)",
                                i + 1,
                                total,
                                dp.downloaded_bytes as f64 / (1024.0 * 1024.0),
                                dp.speed_bps / (1024.0 * 1024.0)
                            ),
                        );
                    },
                )
                .await?;
            }
        }
        return Ok(());
    }

    // Case B: Direct media file URL (e.g. https://site.com/clip.mp4 or photo.png)
    if url_looks_like_direct_media(validated_url) {
        download_direct_media(validated_url, None, raw_dir, max_bytes, cancel, |dp| {
            let frac = dp
                .total_bytes
                .filter(|&t| t > 0)
                .map(|t| dp.downloaded_bytes as f32 / t as f32)
                .unwrap_or(0.5);
            on_progress(
                frac,
                format!(
                    "Direct HTTP · {:.2} MB ({:.1} MB/s)",
                    dp.downloaded_bytes as f64 / (1024.0 * 1024.0),
                    dp.speed_bps / (1024.0 * 1024.0)
                ),
            );
        })
        .await?;
        return Ok(());
    }

    // Case C: Image/Gallery mode -> Tier 2 (gallery-dl) first, then Tier 3 (Zero-JS Web Sniffer)
    if req.mode == DownloadMode::ImageOriginal {
        on_progress(0.1, "Tier 2: Extracting images/gallery via gallery-dl...".into());
        match download_gallery(
            tools,
            validated_url,
            raw_dir,
            cfg.max_gallery_items,
            cfg.verify_tool_hashes,
            cancel,
            |count, _| {
                on_progress(0.5, format!("Tier 2 · Downloaded {count} gallery item(s)..."));
            },
        )
        .await?
        {
            GalleryOutcome::Success(_) => return Ok(()),
            GalleryOutcome::UnsupportedSite(_) | GalleryOutcome::Failed(_) => {
                return fallback_web_sniffer_download(
                    validated_url,
                    req,
                    cfg,
                    tools,
                    raw_dir,
                    max_bytes,
                    cancel,
                    on_progress,
                )
                .await;
            }
        }
    }

    // Case D: Auto/Video/Audio/GIF -> Tier 1 (yt-dlp) -> Tier 2 (gallery-dl) -> Tier 3 (Web Sniffer)
    on_progress(0.05, "Tier 1: Fetching media via hardened yt-dlp...".into());
    match download_ytdlp(
        tools,
        validated_url,
        raw_dir,
        req.mode,
        req.quality,
        cfg.max_file_size_mb,
        cfg.max_gallery_items,
        cfg.verify_tool_hashes,
        cancel,
        |p| on_progress(p.percent, p.status_line),
    )
    .await?
    {
        YtdlpOutcome::Success => return Ok(()),
        YtdlpOutcome::BlockedChallengeOrDrm(msg) => {
            return Err(SecurityError::BlockedUrl(msg));
        }
        YtdlpOutcome::UnsupportedSite(_) | YtdlpOutcome::Failed(_) => {}
    }

    on_progress(
        0.15,
        "Tier 2: Trying hardened gallery-dl for multi-item posts/images...".into(),
    );
    if let GalleryOutcome::Success(_) = download_gallery(
        tools,
        validated_url,
        raw_dir,
        cfg.max_gallery_items,
        cfg.verify_tool_hashes,
        cancel,
        |count, _| {
            on_progress(0.55, format!("Tier 2 · Downloaded {count} item(s)..."));
        },
    )
    .await?
    {
        return Ok(());
    }

    fallback_web_sniffer_download(
        validated_url,
        req,
        cfg,
        tools,
        raw_dir,
        max_bytes,
        cancel,
        on_progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fallback_web_sniffer_download<F>(
    validated_url: &str,
    req: &JobRequest,
    cfg: &AppConfig,
    tools: &ToolSuite,
    raw_dir: &std::path::Path,
    max_bytes: u64,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<(), SecurityError>
where
    F: FnMut(f32, String),
{
    on_progress(
        0.2,
        "Tier 3: Scanning page safely via Zero-JS Web Sniffer...".into(),
    );
    let probed = sniff_webpage_media(validated_url).await?;
    let targets: Vec<&ProbedItem> = probed
        .items
        .iter()
        .filter(|i| {
            if req.mode == DownloadMode::ImageOriginal {
                matches!(i.kind, ProbedKind::Image | ProbedKind::AnimatedImage)
            } else {
                i.selected
            }
        })
        .take(cfg.max_gallery_items.min(30))
        .collect();

    if targets.is_empty() {
        return Err(SecurityError::BlockedUrl(
            "No downloadable media found on this page (Tip: click Analyze first to inspect page assets)."
                .into(),
        ));
    }

    let total = targets.len();
    let mut downloaded_any = false;
    for (idx, item) in targets.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(SecurityError::QuarantineViolation("Cancelled".into()));
        }
        let base_pct = 0.25 + (0.70 * (idx as f32 / total as f32));
        if item.kind == ProbedKind::Stream {
            if let Ok(YtdlpOutcome::Success) = download_ytdlp(
                tools,
                &item.url,
                raw_dir,
                req.mode,
                req.quality,
                cfg.max_file_size_mb,
                1,
                cfg.verify_tool_hashes,
                cancel,
                |p| on_progress(base_pct, format!("[{}/{}] {}", idx + 1, total, p.status_line)),
            )
            .await
            {
                downloaded_any = true;
            }
        } else if download_direct_media(
            &item.url,
            Some(validated_url),
            raw_dir,
            max_bytes,
            cancel,
            |dp| {
                on_progress(
                    base_pct,
                    format!(
                        "Tier 3 [{}/{}] · {:.2} MB",
                        idx + 1,
                        total,
                        dp.downloaded_bytes as f64 / (1024.0 * 1024.0)
                    ),
                );
            },
        )
        .await
        .is_ok()
        {
            downloaded_any = true;
        }
    }

    if !downloaded_any {
        return Err(SecurityError::BlockedContent(
            "All candidate media URLs on the page were rejected or failed download.".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::unbounded_channel;

    #[tokio::test]
    async fn pipeline_blocks_ssrf_and_dangerous_schemes_at_gate_1() {
        let cfg = AppConfig::default();
        let (tx, mut rx) = unbounded_channel();
        let cancel = Arc::new(AtomicBool::new(false));

        let req = JobRequest {
            id: 1,
            url: "http://127.0.0.1:8080/secret_admin.mp4".into(),
            mode: DownloadMode::AutoBest,
            quality: VideoQuality::Best,
            selected_items: None,
        };

        execute_download_job(req, cfg, None, cancel, tx, || {}).await;

        let mut final_status = None;
        let mut gate1 = None;
        while let Ok(ev) = rx.try_recv() {
            if let EngineEvent::JobFinished { status, gates, .. } = ev {
                final_status = Some(status);
                gate1 = Some(gates.url_ssrf);
            }
        }
        assert_eq!(final_status, Some(JobStatus::Blocked));
        assert_eq!(gate1, Some(GateState::Failed));
    }

    #[tokio::test]
    async fn pipeline_blocks_cli_injection_url_at_gate_1() {
        let cfg = AppConfig::default();
        let (tx, mut rx) = unbounded_channel();
        let cancel = Arc::new(AtomicBool::new(false));

        let req = JobRequest {
            id: 2,
            url: "--exec=calc.exe".into(),
            mode: DownloadMode::AutoBest,
            quality: VideoQuality::Best,
            selected_items: None,
        };

        execute_download_job(req, cfg, None, cancel, tx, || {}).await;

        let mut final_status = None;
        while let Ok(ev) = rx.try_recv() {
            if let EngineEvent::JobFinished { status, .. } = ev {
                final_status = Some(status);
            }
        }
        assert_eq!(final_status, Some(JobStatus::Blocked));
    }

    #[tokio::test]
    async fn live_end_to_end_seven_gate_pipeline_on_public_media() {
        let suite = ToolSuite::discover_and_verify(true)
            .expect("All 4 binaries must be discovered and SHA-256 verified");
        let tmp_out = std::env::temp_dir().join(format!("aegisdl_e2e_{}", uuid::Uuid::new_v4()));
        let mut cfg = AppConfig::default();
        cfg.output_dir = tmp_out.clone();

        let (tx, mut rx) = unbounded_channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let req = JobRequest {
            id: 99,
            url: "https://httpbin.org/image/png".into(),
            mode: DownloadMode::ImageOriginal,
            quality: VideoQuality::Best,
            selected_items: None,
        };

        execute_download_job(req, cfg, Some(suite), cancel, tx, || {}).await;

        let mut finished = None;
        while let Ok(ev) = rx.try_recv() {
            if let EngineEvent::JobFinished {
                status,
                detail,
                gates,
                audit,
                released_files,
                ..
            } = ev
            {
                finished = Some((status, detail, gates, audit, released_files));
            }
        }

        let (status, detail, gates, audit, released) =
            finished.expect("JobFinished event must arrive");
        assert_eq!(status, JobStatus::Completed, "Expected Completed, got: {detail}");
        assert_eq!(gates.url_ssrf, GateState::Passed);
        assert_eq!(gates.integrity, GateState::Passed);
        assert_eq!(gates.quarantine, GateState::Passed);
        assert_eq!(gates.magic_bytes, GateState::Passed);
        assert_eq!(gates.sanitize, GateState::Passed);
        assert_eq!(gates.defender, GateState::Passed);
        assert_eq!(gates.released, GateState::Passed);
        assert!(audit.all_passed(), "All 7 gates must pass in audit log");
        assert_eq!(released.len(), 1);
        assert!(released[0].path.is_file());
        assert!(
            !tmp_out.join(".aegisdl_quarantine").exists(),
            "Quarantine directory must be completely cleaned up after release"
        );

        let _ = std::fs::remove_dir_all(&tmp_out);
    }
}

