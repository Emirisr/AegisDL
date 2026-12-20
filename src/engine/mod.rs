pub mod direct_dl;
pub mod gallerydl;
pub mod web_sniffer;
pub mod ytdlp;

use crate::config::{AppConfig, DownloadMode, PlaylistScope, VideoQuality};
use crate::engine::direct_dl::{download_direct_media, url_looks_like_direct_media};
use crate::engine::gallerydl::{download_gallery, GalleryOutcome};
use crate::engine::web_sniffer::sniff_webpage_media;
use crate::engine::ytdlp::{download_ytdlp, probe_ytdlp, YtdlpOutcome};
use crate::security::defender::scan_file_with_defender;
use crate::security::filename_guard::sanitize_filename;
use crate::security::integrity::{compute_sha256, ToolSuite};
use crate::security::magic_guard::verify_magic_bytes;
use crate::security::quarantine::{assert_not_symlink_or_reparse, QuarantineJob};
use crate::security::sanitizer::sanitize_media_file;
use crate::security::url_guard::validate_url_with_dns;
use crate::security::{SecurityAudit, SecurityError};
use chrono::{DateTime, Local};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

pub type SlotCancelMap = Arc<std::sync::Mutex<HashMap<usize, Arc<AtomicBool>>>>;

pub fn new_slot_cancel_map() -> SlotCancelMap {
    Arc::new(std::sync::Mutex::new(HashMap::new()))
}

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

#[derive(Debug, Clone)]
pub struct ActiveSlotView {
    pub slot_num: usize,
    pub title: String,
    pub detail: String,
    pub progress: f32,
    pub indeterminate: bool,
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
    pub completed_items: usize,
    pub total_items: usize,
    pub detail: String,
    pub gates: GateStrip,
    pub audit: SecurityAudit,
    pub released_files: Vec<ReleasedFile>,
    pub output_folder: Option<PathBuf>,
    pub active_slots: Vec<ActiveSlotView>,
    pub created_at: DateTime<Local>,
    pub expanded: bool,
}

#[derive(Debug, Clone)]
pub struct JobRequest {
    pub id: u64,
    pub url: String,
    pub mode: DownloadMode,
    pub quality: VideoQuality,
    pub playlist_scope: PlaylistScope,
    pub selected_items: Option<Vec<ProbedItem>>,
    pub playlist_title: Option<String>,
}

#[derive(Debug)]
pub enum EngineEvent {
    AnalyzeFinished(Result<ProbedMedia, String>),
    BatchStarted {
        id: u64,
        total_count: usize,
    },
    JobUpdated {
        id: u64,
        status: JobStatus,
        progress: f32,
        detail: String,
        gates: GateStrip,
    },
    SlotUpdated {
        id: u64,
        slot_num: usize,
        title: String,
        detail: String,
        progress: f32,
        indeterminate: bool,
    },
    SlotFinished {
        id: u64,
        slot_num: usize,
        done_count: usize,
        total_count: usize,
    },
    JobFinished {
        id: u64,
        status: JobStatus,
        detail: String,
        gates: GateStrip,
        audit: SecurityAudit,
        released_files: Vec<ReleasedFile>,
        output_folder: Option<PathBuf>,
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

    if url_looks_like_direct_media(&clean_url) {
        return sniff_webpage_media(&clean_url)
            .await
            .map_err(|e| e.to_string());
    }

    if let Some(ref suite) = tools {
        match probe_ytdlp(suite, &clean_url, verify_hashes).await {
            Ok(Some(probed)) if !probed.items.is_empty() => return Ok(probed),
            Err(e) => return Err(e.to_string()),
            _ => {}
        }
    }

    let sniffed = sniff_webpage_media(&clean_url)
        .await
        .map_err(|e| e.to_string())?;
    if sniffed.items.is_empty() {
        return Err("No downloadable media found on this page.".into());
    }
    Ok(sniffed)
}

/// Executes the full 7-Gate Zero-Trust Download & Sanitization Pipeline.
/// For large playlists (e.g. 238-episode series, full seasons, or music playlists), streams
/// ONE item at a time through quarantine -> verify -> sanitize -> Defender -> immediate release
/// into a numbered playlist subfolder, with automatic resume & per-item fault tolerance!
pub async fn execute_download_job(
    req: JobRequest,
    cfg: AppConfig,
    tools: Option<ToolSuite>,
    cancel: Arc<AtomicBool>,
    slot_cancels: SlotCancelMap,
    tx: UnboundedSender<EngineEvent>,
    repaint: impl Fn() + Send + Sync + 'static,
) {
    let mut gates = GateStrip::default();
    let mut audit = SecurityAudit::default();

    let repaint_arc: Arc<dyn Fn() + Send + Sync> = Arc::new(repaint);
    let emit_progress = |status: JobStatus, progress: f32, detail: String, gates: &GateStrip| {
        let _ = tx.send(EngineEvent::JobUpdated {
            id: req.id,
            status,
            progress,
            detail,
            gates: gates.clone(),
        });
        repaint_arc();
    };

    let finish_err = |status: JobStatus,
                      detail: String,
                      gates: GateStrip,
                      audit: SecurityAudit,
                      released: Vec<ReleasedFile>,
                      folder: Option<PathBuf>| {
        let _ = tx.send(EngineEvent::JobFinished {
            id: req.id,
            status,
            detail,
            gates,
            audit,
            released_files: released,
            output_folder: folder,
        });
        repaint_arc();
    };

    // ── GATE 1: STRICT URL SYNTAX + LIVE DNS SSRF GUARD ──
    gates.url_ssrf = GateState::Active;
    emit_progress(JobStatus::Verifying, 0.03, "Validating URL & DNS...".into(), &gates);

    let validated_url = match validate_url_with_dns(&req.url).await {
        Ok(u) => {
            gates.url_ssrf = GateState::Passed;
            audit.record(
                "Gate 1 · URL & DNS SSRF",
                true,
                format!("Verified public host '{}'", u.host_str().unwrap_or("")),
            );
            u
        }
        Err(e) => {
            gates.url_ssrf = GateState::Failed;
            audit.record("Gate 1 · URL & DNS SSRF", false, e.to_string());
            finish_err(JobStatus::Blocked, e.to_string(), gates, audit, Vec::new(), None);
            return;
        }
    };

    // ── GATE 4: TOOL BINARY SHA-256 INTEGRITY CHECK ──
    gates.integrity = GateState::Active;
    emit_progress(JobStatus::Verifying, 0.06, "Verifying tool SHA-256 hashes...".into(), &gates);

    let suite = match tools {
        Some(s) => {
            if cfg.verify_tool_hashes {
                if let Err(e) = s.verify_all_hashes() {
                    gates.integrity = GateState::Failed;
                    audit.record("Gate 4 · Tool SHA-256", false, e.to_string());
                    finish_err(JobStatus::Blocked, e.to_string(), gates, audit, Vec::new(), None);
                    return;
                }
                audit.record("Gate 4 · Tool SHA-256", true, "All 4 binaries match tools.lock.json");
            } else {
                audit.record("Gate 4 · Tool SHA-256", true, "Hash verification disabled in settings");
            }
            gates.integrity = GateState::Passed;
            s
        }
        None => {
            gates.integrity = GateState::Failed;
            let msg = "Required media tools missing from tools/ directory".to_string();
            audit.record("Gate 4 · Tool SHA-256", false, &msg);
            finish_err(JobStatus::Failed, msg, gates, audit, Vec::new(), None);
            return;
        }
    };

    // ── CHECK FOR MULTI-ITEM PLAYLIST STREAMING MODE ──
    // Triggered either when user selected multiple items in Analyze OR when FullPlaylist mode
    // encounters a playlist URL (e.g., YouTube music playlist, 238-episode series, full season).
    let streaming_batch: Option<(String, Vec<ProbedItem>)> =
        if let Some(ref items) = req.selected_items {
            let chosen: Vec<ProbedItem> = items.iter().filter(|i| i.selected).cloned().collect();
            if chosen.len() > 1 {
                let title = req
                    .playlist_title
                    .clone()
                    .unwrap_or_else(|| "Batch_Download".into());
                Some((title, chosen))
            } else {
                None
            }
        } else if req.playlist_scope == PlaylistScope::FullPlaylist
            && req.mode != DownloadMode::ImageOriginal
            && url_looks_like_playlist(validated_url.as_str())
        {
            emit_progress(
                JobStatus::Verifying,
                0.09,
                "Resolving playlist entries...".into(),
                &gates,
            );
            match probe_ytdlp(&suite, validated_url.as_str(), cfg.verify_tool_hashes).await {
                Ok(Some(probed)) if probed.items.len() > 1 => {
                    let mut items = probed.items;
                    if cfg.max_gallery_items > 0 {
                        items.truncate(cfg.max_gallery_items);
                    }
                    Some((probed.title, items))
                }
                Err(e) => {
                    audit.record("Playlist Probe", false, e.to_string());
                    finish_err(JobStatus::Blocked, e.to_string(), gates, audit, Vec::new(), None);
                    return;
                }
                _ => None,
            }
        } else {
            None
        };

    // ── PATH A: STREAMING PARALLEL PLAYLIST PIPELINE (238+ EPISODES / MUSIC PLAYLISTS) ──
    if let Some((playlist_title, items)) = streaming_batch {
        run_streaming_playlist_job(
            &req,
            validated_url.as_str(),
            &playlist_title,
            &items,
            &cfg,
            &suite,
            &cancel,
            &slot_cancels,
            &mut gates,
            &mut audit,
            &tx,
            repaint_arc.clone(),
        )
        .await;
        return;
    }

    // ── PATH B: SINGLE ITEM / GALLERY PIPELINE ──
    gates.quarantine = GateState::Active;
    let quarantine = match QuarantineJob::create(&cfg.output_dir) {
        Ok(q) => {
            gates.quarantine = GateState::Passed;
            audit.record("Gate 5 · Quarantine Sandbox", true, "Isolated UUID workspace created");
            q
        }
        Err(e) => {
            gates.quarantine = GateState::Failed;
            audit.record("Gate 5 · Quarantine Sandbox", false, e.to_string());
            finish_err(JobStatus::Blocked, e.to_string(), gates, audit, Vec::new(), None);
            return;
        }
    };

    let max_bytes = max_file_size_bytes(cfg.max_file_size_mb);
    emit_progress(JobStatus::Downloading, 0.12, "Downloading...".into(), &gates);

    // Skip redundant per-tool re-hashing during single-item pipeline since all 5 tools were verified at Gate 4!
    let mut verified_cfg = cfg.clone();
    verified_cfg.verify_tool_hashes = false;

    let fetch_res = fetch_single_into_quarantine(
        &req,
        validated_url.as_str(),
        &verified_cfg,
        &suite,
        quarantine.raw_dir(),
        max_bytes,
        &cancel,
        |pct, msg| {
            let scaled = 0.12 + (pct.clamp(0.0, 1.0) * 0.56);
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
        finish_err(status, err.to_string(), gates, audit, Vec::new(), None);
        return;
    }

    let raw_files = match quarantine.collect_raw_files(max_bytes) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => {
            let msg = "No downloadable media files were produced.".to_string();
            audit.record("Gate 5 · Quarantine Collect", false, &msg);
            finish_err(JobStatus::Failed, msg, gates, audit, Vec::new(), None);
            return;
        }
        Err(e) => {
            gates.quarantine = GateState::Failed;
            audit.record("Gate 5 · Quarantine Collect", false, e.to_string());
            finish_err(JobStatus::Blocked, e.to_string(), gates, audit, Vec::new(), None);
            return;
        }
    };

    match verify_sanitize_scan_release_batch(
        &quarantine,
        &raw_files,
        &cfg.output_dir,
        None,
        req.mode,
        &verified_cfg,
        &suite,
        &cancel,
        &mut gates,
        &mut audit,
        |st, pct, msg, g| emit_progress(st, pct, msg, g),
    )
    .await
    {
        Ok((released, blocked_count)) => {
            gates.released = GateState::Passed;
            let summary = format_release_summary(&released, blocked_count, 0);
            let _ = tx.send(EngineEvent::JobFinished {
                id: req.id,
                status: JobStatus::Completed,
                detail: summary,
                gates,
                audit,
                released_files: released,
                output_folder: Some(cfg.output_dir.clone()),
            });
            repaint_arc();
        }
        Err((status, msg)) => {
            finish_err(status, msg, gates, audit, Vec::new(), None);
        }
    }
}

/// Streams a multi-item playlist (10 songs, 20-episode season, or 238-episode complete series)
/// with up to 3 CONCURRENT workers (each using 16-connection aria2c + isolated UUID quarantine)
/// into `output_dir/<Sanitized_Playlist_Name>/` with zero-padded track numbering,
/// automatic resume (skips already-saved numbered tracks), and per-item fault tolerance!
#[allow(clippy::too_many_arguments)]
async fn run_streaming_playlist_job(
    req: &JobRequest,
    parent_url: &str,
    playlist_title: &str,
    items: &[ProbedItem],
    cfg: &AppConfig,
    suite: &ToolSuite,
    cancel: &Arc<AtomicBool>,
    slot_cancels: &SlotCancelMap,
    gates: &mut GateStrip,
    audit: &mut SecurityAudit,
    tx: &UnboundedSender<EngineEvent>,
    repaint: Arc<dyn Fn() + Send + Sync>,
) {
    struct SlotCancelGuard {
        map: SlotCancelMap,
        num: usize,
    }
    impl Drop for SlotCancelGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.map.lock() {
                guard.remove(&self.num);
            }
        }
    }

    let total = items.len();
    let pad_width = if total >= 1000 { 4 } else if total >= 100 { 3 } else { 2 };

    let folder_name = sanitize_folder_name(playlist_title);
    let playlist_dir = cfg.output_dir.join(&folder_name);
    if let Err(e) = std::fs::create_dir_all(&playlist_dir)
        .map_err(SecurityError::from)
        .and_then(|_| assert_not_symlink_or_reparse(&playlist_dir))
    {
        gates.quarantine = GateState::Failed;
        audit.record("Playlist Folder", false, e.to_string());
        let _ = tx.send(EngineEvent::JobFinished {
            id: req.id,
            status: JobStatus::Blocked,
            detail: e.to_string(),
            gates: gates.clone(),
            audit: audit.clone(),
            released_files: Vec::new(),
            output_folder: None,
        });
        repaint();
        return;
    }

    let concurrency = cfg.max_parallel_downloads.clamp(1, 8).min(total.max(1));
    let aria2_conns = (16usize / concurrency).clamp(4, 12);
    audit.record(
        "Playlist Mode",
        true,
        format!("Streaming {total} items ({concurrency}x parallel) into '{folder_name}'"),
    );

    let _ = tx.send(EngineEvent::BatchStarted {
        id: req.id,
        total_count: total,
    });
    let _ = tx.send(EngineEvent::JobUpdated {
        id: req.id,
        status: JobStatus::Downloading,
        progress: 0.0,
        detail: format!("0 / {total} completed · {folder_name}"),
        gates: gates.clone(),
    });
    repaint();

    let sem = Arc::new(Semaphore::new(concurrency));
    let done_count = Arc::new(AtomicUsize::new(0));
    let skipped_existing = Arc::new(AtomicUsize::new(0));
    let cancelled_items = Arc::new(AtomicUsize::new(0));
    let failed_items = Arc::new(AtomicUsize::new(0));
    let released_all = Arc::new(Mutex::new(Vec::<ReleasedFile>::new()));
    let shared_audit = Arc::new(Mutex::new(audit.clone()));
    let shared_gates = Arc::new(Mutex::new(gates.clone()));

    let mut join_set = JoinSet::new();
    let max_bytes = max_file_size_bytes(cfg.max_file_size_mb);

    for (idx, item) in items.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        if cancel.load(Ordering::Relaxed) {
            drop(permit);
            break;
        }

        let num = idx + 1;
        let prefix = format!("{num:0pad_width$}_");
        let item = item.clone();
        let req_id = req.id;
        let req_mode = req.mode;
        let req_quality = req.quality;
        let parent_url = parent_url.to_string();
        let playlist_dir = playlist_dir.clone();
        let folder_name_cloned = folder_name.clone();
        let cfg = cfg.clone();
        let suite = suite.clone();
        let cancel = cancel.clone();
        let slot_cancels = slot_cancels.clone();
        let tx = tx.clone();
        let repaint = repaint.clone();
        let done_count = done_count.clone();
        let skipped_existing = skipped_existing.clone();
        let cancelled_items = cancelled_items.clone();
        let failed_items = failed_items.clone();
        let released_all = released_all.clone();
        let shared_audit = shared_audit.clone();
        let shared_gates = shared_gates.clone();

        join_set.spawn(async move {
            let _permit = permit;
            let slot_cancel = Arc::new(AtomicBool::new(cancel.load(Ordering::Relaxed)));
            if let Ok(mut map) = slot_cancels.lock() {
                map.insert(num, slot_cancel.clone());
            }
            let _slot_guard = SlotCancelGuard {
                map: slot_cancels,
                num,
            };
            if slot_cancel.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) {
                return;
            }

            // Resume support: skip already-downloaded numbered tracks immediately!
            if playlist_track_already_exists(&playlist_dir, &prefix) {
                skipped_existing.fetch_add(1, Ordering::Relaxed);
                let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                let _ = tx.send(EngineEvent::SlotFinished {
                    id: req_id,
                    slot_num: num,
                    done_count: finished,
                    total_count: total,
                });
                let g = shared_gates.lock().await.clone();
                let _ = tx.send(EngineEvent::JobUpdated {
                    id: req_id,
                    status: JobStatus::Downloading,
                    progress: (finished as f32 / total as f32).clamp(0.0, 1.0),
                    detail: format!("{finished} / {total} completed · {folder_name_cloned}"),
                    gates: g,
                });
                repaint();
                return;
            }

            let _ = tx.send(EngineEvent::SlotUpdated {
                id: req_id,
                slot_num: num,
                title: item.title.clone(),
                detail: "Preparing...".into(),
                progress: 0.0,
                indeterminate: true,
            });
            repaint();

            let valid_item_url = match validate_url_with_dns(&item.url).await {
                Ok(u) => u,
                Err(e) => {
                    failed_items.fetch_add(1, Ordering::Relaxed);
                    let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                    shared_audit.lock().await.record(
                        "Gate 1 · Item Blocked",
                        false,
                        format!("[{num}/{total}] {}: {e}", item.title),
                    );
                    let _ = tx.send(EngineEvent::SlotFinished {
                        id: req_id,
                        slot_num: num,
                        done_count: finished,
                        total_count: total,
                    });
                    repaint();
                    return;
                }
            };

            let quarantine = match QuarantineJob::create(&cfg.output_dir) {
                Ok(q) => {
                    shared_gates.lock().await.quarantine = GateState::Passed;
                    q
                }
                Err(e) => {
                    failed_items.fetch_add(1, Ordering::Relaxed);
                    let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                    shared_audit
                        .lock()
                        .await
                        .record("Gate 5 · Sandbox", false, format!("[{num}/{total}] {e}"));
                    let _ = tx.send(EngineEvent::SlotFinished {
                        id: req_id,
                        slot_num: num,
                        done_count: finished,
                        total_count: total,
                    });
                    repaint();
                    return;
                }
            };

            let item_fetch = if matches!(item.kind, ProbedKind::Video | ProbedKind::Stream)
                && !url_looks_like_direct_media(valid_item_url.as_str())
            {
                match download_ytdlp(
                    &suite,
                    valid_item_url.as_str(),
                    quarantine.raw_dir(),
                    req_mode,
                    req_quality,
                    cfg.max_file_size_mb,
                    1,
                    true,
                    aria2_conns,
                    false, // tools already SHA-256 verified at job start!
                    &slot_cancel,
                    |p| {
                        let _ = tx.send(EngineEvent::SlotUpdated {
                            id: req_id,
                            slot_num: num,
                            title: item.title.clone(),
                            detail: p.status_line,
                            progress: (p.percent * 0.90).clamp(0.0, 0.88),
                            indeterminate: false,
                        });
                        repaint();
                    },
                )
                .await
                {
                    Ok(YtdlpOutcome::Success) => Ok(()),
                    Ok(YtdlpOutcome::BlockedChallengeOrDrm(m)) => Err(SecurityError::BlockedUrl(m)),
                    Ok(YtdlpOutcome::UnsupportedSite(m)) | Ok(YtdlpOutcome::Failed(m)) => {
                        Err(SecurityError::BlockedUrl(m))
                    }
                    Err(e) => Err(e),
                }
            } else {
                download_direct_media(
                    valid_item_url.as_str(),
                    Some(&parent_url),
                    quarantine.raw_dir(),
                    max_bytes,
                    &slot_cancel,
                    |dp| {
                        let frac = dp
                            .total_bytes
                            .filter(|&t| t > 0)
                            .map(|t| dp.downloaded_bytes as f32 / t as f32)
                            .unwrap_or(0.5);
                        let _ = tx.send(EngineEvent::SlotUpdated {
                            id: req_id,
                            slot_num: num,
                            title: item.title.clone(),
                            detail: format!(
                                "{:.1} MB ({:.1} MB/s)",
                                dp.downloaded_bytes as f64 / (1024.0 * 1024.0),
                                dp.speed_bps / (1024.0 * 1024.0)
                            ),
                            progress: (frac * 0.88).clamp(0.0, 0.88),
                            indeterminate: false,
                        });
                        repaint();
                    },
                )
                .await
                .map(|_| ())
            };

            if let Err(e) = item_fetch {
                if !cancel.load(Ordering::Relaxed) {
                    let was_slot_cancel = slot_cancel.load(Ordering::Relaxed);
                    if was_slot_cancel {
                        cancelled_items.fetch_add(1, Ordering::Relaxed);
                    } else {
                        failed_items.fetch_add(1, Ordering::Relaxed);
                    }
                    let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                    shared_audit.lock().await.record(
                        if was_slot_cancel {
                            "Playlist Item Cancelled"
                        } else {
                            "Playlist Item Skipped"
                        },
                        was_slot_cancel,
                        format!("[{num}/{total}] {}: {e}", item.title),
                    );
                    let _ = tx.send(EngineEvent::SlotFinished {
                        id: req_id,
                        slot_num: num,
                        done_count: finished,
                        total_count: total,
                    });
                    let g = shared_gates.lock().await.clone();
                    let _ = tx.send(EngineEvent::JobUpdated {
                        id: req_id,
                        status: JobStatus::Downloading,
                        progress: (finished as f32 / total as f32).clamp(0.0, 0.99),
                        detail: format!("{finished} / {total} completed · {folder_name_cloned}"),
                        gates: g,
                    });
                    repaint();
                }
                return;
            }

            let Ok(raw_files) = quarantine.collect_raw_files(max_bytes) else {
                failed_items.fetch_add(1, Ordering::Relaxed);
                let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                let _ = tx.send(EngineEvent::SlotFinished {
                    id: req_id,
                    slot_num: num,
                    done_count: finished,
                    total_count: total,
                });
                repaint();
                return;
            };
            if raw_files.is_empty() {
                failed_items.fetch_add(1, Ordering::Relaxed);
                let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                let _ = tx.send(EngineEvent::SlotFinished {
                    id: req_id,
                    slot_num: num,
                    done_count: finished,
                    total_count: total,
                });
                repaint();
                return;
            }

            let mut ep_cfg = cfg.clone();
            ep_cfg.verify_tool_hashes = false;
            let mut local_gates = GateStrip {
                url_ssrf: GateState::Passed,
                integrity: GateState::Passed,
                quarantine: GateState::Passed,
                ..Default::default()
            };
            let mut item_audit = SecurityAudit::default();

            match verify_sanitize_scan_release_batch(
                &quarantine,
                &raw_files,
                &playlist_dir,
                Some(&prefix),
                req_mode,
                &ep_cfg,
                &suite,
                &slot_cancel,
                &mut local_gates,
                &mut item_audit,
                |_st, sub_pct, msg, _g| {
                    let _ = tx.send(EngineEvent::SlotUpdated {
                        id: req_id,
                        slot_num: num,
                        title: item.title.clone(),
                        detail: msg,
                        progress: (0.88 + sub_pct * 0.11).clamp(0.88, 0.99),
                        indeterminate: true,
                    });
                    repaint();
                },
            )
            .await
            {
                Ok((mut rel, _)) => {
                    released_all.lock().await.append(&mut rel);
                    *shared_gates.lock().await = local_gates;
                    let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = tx.send(EngineEvent::SlotFinished {
                        id: req_id,
                        slot_num: num,
                        done_count: finished,
                        total_count: total,
                    });
                    let g = shared_gates.lock().await.clone();
                    let _ = tx.send(EngineEvent::JobUpdated {
                        id: req_id,
                        status: JobStatus::Downloading,
                        progress: (finished as f32 / total as f32).clamp(0.0, 0.99),
                        detail: format!("{finished} / {total} completed · {folder_name_cloned}"),
                        gates: g,
                    });
                    repaint();
                }
                Err((st, msg)) => {
                    if !cancel.load(Ordering::Relaxed) {
                        let was_slot_cancel =
                            st == JobStatus::Cancelled || slot_cancel.load(Ordering::Relaxed);
                        if was_slot_cancel {
                            cancelled_items.fetch_add(1, Ordering::Relaxed);
                        } else {
                            failed_items.fetch_add(1, Ordering::Relaxed);
                        }
                        let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                        shared_audit.lock().await.record(
                            if was_slot_cancel {
                                "Playlist Item Cancelled"
                            } else {
                                "Playlist Item Blocked"
                            },
                            was_slot_cancel,
                            format!("[{num}/{total}] {}: {msg}", item.title),
                        );
                        let _ = tx.send(EngineEvent::SlotFinished {
                            id: req_id,
                            slot_num: num,
                            done_count: finished,
                            total_count: total,
                        });
                        let g = shared_gates.lock().await.clone();
                        let _ = tx.send(EngineEvent::JobUpdated {
                            id: req_id,
                            status: JobStatus::Downloading,
                            progress: (finished as f32 / total as f32).clamp(0.0, 0.99),
                            detail: format!("{finished} / {total} completed · {folder_name_cloned}"),
                            gates: g,
                        });
                        repaint();
                    }
                }
            }
        });
    }

    while join_set.join_next().await.is_some() {}

    let mut final_released = released_all.lock().await.clone();
    final_released.sort_by(|a, b| a.filename.cmp(&b.filename));
    *audit = shared_audit.lock().await.clone();
    *gates = shared_gates.lock().await.clone();
    let skipped = skipped_existing.load(Ordering::Relaxed);
    let cancelled_cnt = cancelled_items.load(Ordering::Relaxed);
    let failed = failed_items.load(Ordering::Relaxed);

    if cancel.load(Ordering::Relaxed) {
        let summary = format!(
            "Cancelled · {} saved in {}",
            final_released.len() + skipped,
            folder_name
        );
        let _ = tx.send(EngineEvent::JobFinished {
            id: req.id,
            status: JobStatus::Cancelled,
            detail: summary,
            gates: gates.clone(),
            audit: audit.clone(),
            released_files: final_released,
            output_folder: Some(playlist_dir),
        });
        repaint();
        return;
    }

    if final_released.is_empty() && skipped == 0 {
        let (st, msg) = if cancelled_cnt > 0 && failed == 0 {
            (JobStatus::Cancelled, format!("Cancelled · 0/{total} saved"))
        } else {
            gates.released = GateState::Failed;
            (
                JobStatus::Failed,
                format!("0/{total} items downloaded ({failed} unavailable or blocked)"),
            )
        };
        let _ = tx.send(EngineEvent::JobFinished {
            id: req.id,
            status: st,
            detail: msg,
            gates: gates.clone(),
            audit: audit.clone(),
            released_files: Vec::new(),
            output_folder: Some(playlist_dir),
        });
        repaint();
        return;
    }

    gates.released = GateState::Passed;
    audit.record(
        "Playlist Complete",
        true,
        format!(
            "Saved {} new, {} already existed, {} cancelled, {} skipped/failed in '{}'",
            final_released.len(),
            skipped,
            cancelled_cnt,
            failed,
            folder_name
        ),
    );
    let mut extras = Vec::new();
    if cancelled_cnt > 0 {
        extras.push(format!("{cancelled_cnt} cancelled"));
    }
    if failed > 0 {
        extras.push(format!("{failed} unavailable"));
    }
    let extra_str = if extras.is_empty() {
        String::new()
    } else {
        format!(" ({})", extras.join(", "))
    };
    let summary = format!(
        "Completed · {} saved{extra_str} in {}",
        final_released.len() + skipped,
        folder_name
    );

    let _ = tx.send(EngineEvent::JobFinished {
        id: req.id,
        status: JobStatus::Completed,
        detail: summary,
        gates: gates.clone(),
        audit: audit.clone(),
        released_files: final_released,
        output_folder: Some(playlist_dir),
    });
    repaint();
}

#[allow(clippy::too_many_arguments)]
async fn verify_sanitize_scan_release_batch<F>(
    quarantine: &QuarantineJob,
    raw_files: &[PathBuf],
    dest_dir: &Path,
    filename_prefix: Option<&str>,
    mode: DownloadMode,
    cfg: &AppConfig,
    suite: &ToolSuite,
    cancel: &Arc<AtomicBool>,
    gates: &mut GateStrip,
    audit: &mut SecurityAudit,
    mut on_step: F,
) -> Result<(Vec<ReleasedFile>, usize), (JobStatus, String)>
where
    F: FnMut(JobStatus, f32, String, &GateStrip),
{
    let total_items = raw_files.len();
    let mut released_files = Vec::with_capacity(total_items);
    let mut blocked_count = 0usize;

    for (idx, raw_path) in raw_files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err((JobStatus::Cancelled, "Cancelled by user".into()));
        }

        let raw_name = raw_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("media_{idx}"));

        // GATE 2: Filename & Strict Media Extension Allowlist
        let (safe_name, kind) = match sanitize_filename(&raw_name, None) {
            Ok(v) => v,
            Err(e) => {
                blocked_count += 1;
                audit.record("Gate 2 · Filename Allowlist", false, format!("{raw_name}: {e}"));
                let _ = std::fs::remove_file(raw_path);
                if total_items == 1 {
                    gates.magic_bytes = GateState::Failed;
                    return Err((JobStatus::Blocked, e.to_string()));
                }
                continue;
            }
        };

        let (safe_stem, safe_ext) = safe_name
            .rsplit_once('.')
            .unwrap_or((safe_name.as_str(), "mp4"));

        // GATE 3: Binary Magic-Byte & Polyglot Tail Inspection
        gates.magic_bytes = GateState::Active;
        on_step(
            JobStatus::Verifying,
            0.70 + (0.08 * (idx as f32 / total_items as f32)),
            "Verifying magic bytes...".into(),
            gates,
        );

        match verify_magic_bytes(raw_path, safe_ext) {
            Ok(_) => {
                gates.magic_bytes = GateState::Passed;
                audit.record(
                    "Gate 3 · Magic-Byte Check",
                    true,
                    format!("Verified genuine .{safe_ext} binary header"),
                );
            }
            Err(e) => {
                blocked_count += 1;
                gates.magic_bytes = GateState::Failed;
                audit.record("Gate 3 · Magic-Byte Check", false, e.to_string());
                let _ = std::fs::remove_file(raw_path);
                if total_items == 1 {
                    return Err((JobStatus::Blocked, e.to_string()));
                }
                continue;
            }
        }

        // GATE 6: ffprobe Stream Check + FFmpeg Clean Remux / Pure-Rust Pixel Re-encode
        gates.sanitize = GateState::Active;
        on_step(
            JobStatus::Sanitizing,
            0.78 + (0.10 * (idx as f32 / total_items as f32)),
            "Sanitizing media...".into(),
            gates,
        );

        let (clean_path, final_ext, sanitize_note) = match sanitize_media_file(
            suite,
            raw_path,
            quarantine.clean_dir(),
            &format!("{safe_stem}_{idx}"),
            safe_ext,
            kind,
            mode,
            cfg.enable_ffmpeg_sanitize,
            cfg.enable_image_reencode,
            cfg.verify_tool_hashes,
        )
        .await
        {
            Ok(v) => {
                gates.sanitize = GateState::Passed;
                audit.record("Gate 6 · Active Sanitizer", true, v.2.clone());
                v
            }
            Err(e) => {
                blocked_count += 1;
                gates.sanitize = GateState::Failed;
                audit.record("Gate 6 · Active Sanitizer", false, e.to_string());
                if total_items == 1 {
                    return Err((JobStatus::Blocked, e.to_string()));
                }
                continue;
            }
        };
        let _ = sanitize_note;

        if let Err(e) = verify_magic_bytes(&clean_path, &final_ext) {
            gates.sanitize = GateState::Failed;
            audit.record("Gate 6 · Post-Sanitize Verify", false, e.to_string());
            let _ = std::fs::remove_file(&clean_path);
            if total_items == 1 {
                return Err((JobStatus::Blocked, e.to_string()));
            }
            continue;
        }

        // GATE 7: Native Windows Defender Real-Time Scan BEFORE release
        gates.defender = GateState::Active;
        if cfg.enable_defender_scan {
            on_step(
                JobStatus::Scanning,
                0.90 + (0.08 * (idx as f32 / total_items as f32)),
                "Scanning with Windows Defender...".into(),
                gates,
            );
            match scan_file_with_defender(&clean_path).await {
                Ok(def) => {
                    gates.defender = GateState::Passed;
                    audit.record("Gate 7 · Windows Defender", true, def.detail);
                }
                Err(e) => {
                    gates.defender = GateState::Failed;
                    audit.record("Gate 7 · Windows Defender", false, e.to_string());
                    return Err((JobStatus::Blocked, e.to_string()));
                }
            }
        } else {
            gates.defender = GateState::Passed;
            audit.record("Gate 7 · Windows Defender", true, "Disabled in settings");
        }

        let sha256 = compute_sha256(&clean_path).unwrap_or_default();
        if audit.sha256.is_none() && !sha256.is_empty() {
            audit.sha256 = Some(sha256.clone());
        }
        let size_bytes = std::fs::metadata(&clean_path).map(|m| m.len()).unwrap_or(0);

        let prefixed_stem = match filename_prefix {
            Some(p) => format!("{p}{safe_stem}"),
            None => safe_stem.to_string(),
        };
        let (final_safe_name, _) =
            match sanitize_filename(&format!("{prefixed_stem}.{final_ext}"), Some(&final_ext)) {
                Ok(v) => v,
                Err(e) => {
                    audit.record("Gate 2 · Final Filename", false, e.to_string());
                    return Err((JobStatus::Blocked, e.to_string()));
                }
            };

        match quarantine.release_clean_file(&clean_path, dest_dir, &final_safe_name) {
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
                return Err((JobStatus::Blocked, e.to_string()));
            }
        }
    }

    if released_files.is_empty() {
        gates.released = GateState::Failed;
        return Err((
            JobStatus::Blocked,
            format!("All items ({blocked_count}) were blocked by security checks"),
        ));
    }

    Ok((released_files, blocked_count))
}

#[allow(clippy::too_many_arguments)]
async fn fetch_single_into_quarantine<F>(
    req: &JobRequest,
    validated_url: &str,
    cfg: &AppConfig,
    tools: &ToolSuite,
    raw_dir: &Path,
    max_bytes: u64,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<(), SecurityError>
where
    F: FnMut(f32, String),
{
    let single_only = req.playlist_scope == PlaylistScope::ThisVideo;

    if let Some(items) = &req.selected_items {
        let chosen: Vec<&ProbedItem> = items.iter().filter(|i| i.selected).collect();
        if let Some(item) = chosen.first() {
            if matches!(item.kind, ProbedKind::Stream)
                || (!url_looks_like_direct_media(&item.url)
                    && matches!(item.kind, ProbedKind::Video))
            {
                let res = download_ytdlp(
                    tools,
                    &item.url,
                    raw_dir,
                    req.mode,
                    req.quality,
                    cfg.max_file_size_mb,
                    1,
                    true,
                    12,
                    cfg.verify_tool_hashes,
                    cancel,
                    |p| on_progress(p.percent, p.status_line),
                )
                .await?;
                match res {
                    YtdlpOutcome::Success => return Ok(()),
                    YtdlpOutcome::BlockedChallengeOrDrm(msg) => {
                        return Err(SecurityError::BlockedUrl(msg));
                    }
                    _ => {}
                }
            }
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
                        frac,
                        format!(
                            "{:.1} MB ({:.1} MB/s)",
                            dp.downloaded_bytes as f64 / (1024.0 * 1024.0),
                            dp.speed_bps / (1024.0 * 1024.0)
                        ),
                    );
                },
            )
            .await?;
            return Ok(());
        }
    }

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
                    "{:.2} MB ({:.1} MB/s)",
                    dp.downloaded_bytes as f64 / (1024.0 * 1024.0),
                    dp.speed_bps / (1024.0 * 1024.0)
                ),
            );
        })
        .await?;
        return Ok(());
    }

    if req.mode == DownloadMode::ImageOriginal {
        match download_gallery(
            tools,
            validated_url,
            raw_dir,
            cfg.max_gallery_items,
            cfg.verify_tool_hashes,
            cancel,
            |count, _| on_progress(0.5, format!("Downloaded {count} item(s)...")),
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

    let mut primary_err: Option<String> = None;
    match download_ytdlp(
        tools,
        validated_url,
        raw_dir,
        req.mode,
        req.quality,
        cfg.max_file_size_mb,
        cfg.max_gallery_items,
        single_only,
        12,
        cfg.verify_tool_hashes,
        cancel,
        |p| on_progress(p.percent, p.status_line),
    )
    .await?
    {
        YtdlpOutcome::Success => return Ok(()),
        YtdlpOutcome::BlockedChallengeOrDrm(msg) => return Err(SecurityError::BlockedUrl(msg)),
        YtdlpOutcome::Failed(msg) => {
            primary_err = Some(msg);
        }
        YtdlpOutcome::UnsupportedSite(_) => {}
    }

    if let GalleryOutcome::Success(_) = download_gallery(
        tools,
        validated_url,
        raw_dir,
        cfg.max_gallery_items,
        cfg.verify_tool_hashes,
        cancel,
        |count, _| on_progress(0.55, format!("Downloaded {count} item(s)...")),
    )
    .await?
    {
        return Ok(());
    }

    match fallback_web_sniffer_download(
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
    {
        Ok(()) => Ok(()),
        Err(fallback_err) => {
            if let Some(yt_msg) = primary_err {
                Err(SecurityError::BlockedUrl(yt_msg))
            } else {
                Err(fallback_err)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn fallback_web_sniffer_download<F>(
    validated_url: &str,
    req: &JobRequest,
    cfg: &AppConfig,
    tools: &ToolSuite,
    raw_dir: &Path,
    max_bytes: u64,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<(), SecurityError>
where
    F: FnMut(f32, String),
{
    let probed = sniff_webpage_media(validated_url).await?;
    let cap = if cfg.max_gallery_items == 0 {
        50
    } else {
        cfg.max_gallery_items.min(50)
    };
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
        .take(cap)
        .collect();

    if targets.is_empty() {
        return Err(SecurityError::BlockedUrl(
            "No downloadable media found on this page.".into(),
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
                true,
                12,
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
                        "[{}/{}] {:.2} MB",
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
            "All candidate media URLs were rejected or failed download.".into(),
        ));
    }
    Ok(())
}

pub fn url_has_specific_video_id(url_str: &str) -> bool {
    let lower = url_str.to_ascii_lowercase();
    lower.contains("watch?v=") || lower.contains("&v=") || lower.contains("youtu.be/")
}

fn max_file_size_bytes(max_mb: u64) -> u64 {
    if max_mb == 0 {
        u64::MAX
    } else {
        max_mb.saturating_mul(1024 * 1024)
    }
}

pub fn url_looks_like_playlist(url_str: &str) -> bool {
    let lower = url_str.to_ascii_lowercase();
    lower.contains("list=")
        || lower.contains("/playlist")
        || lower.contains("/sets/")
        || lower.contains("/album/")
}

fn sanitize_folder_name(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .filter(|&c| !c.is_control())
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '.' => '_',
            _ => c,
        })
        .collect();
    out = out.trim().trim_matches(['_', ' ', '.']).to_string();
    if out.is_empty() {
        out = "Playlist".to_string();
    }
    if out.chars().count() > 64 {
        out = out.chars().take(64).collect();
        out = out.trim_end_matches(['_', ' ', '.']).to_string();
    }
    out
}

fn playlist_track_already_exists(dir: &Path, prefix: &str) -> bool {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata()
                && meta.is_file()
                && meta.len() > 1024
                && let Some(name) = entry.file_name().to_str()
                && name.starts_with(prefix)
            {
                return true;
            }
        }
    }
    false
}

fn format_release_summary(
    released: &[ReleasedFile],
    blocked_count: usize,
    skipped_count: usize,
) -> String {
    if released.len() == 1 {
        let f = &released[0];
        format!(
            "{} ({:.2} MB)",
            f.filename,
            f.size_bytes as f64 / (1024.0 * 1024.0)
        )
    } else {
        let total_mb: f64 = released
            .iter()
            .map(|f| f.size_bytes as f64 / (1024.0 * 1024.0))
            .sum();
        let mut s = format!("{} files ({total_mb:.2} MB)", released.len());
        if skipped_count > 0 {
            s.push_str(&format!(" · {skipped_count} existing"));
        }
        if blocked_count > 0 {
            s.push_str(&format!(" · {blocked_count} blocked"));
        }
        s
    }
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
            playlist_scope: PlaylistScope::FullPlaylist,
            selected_items: None,
            playlist_title: None,
        };

        execute_download_job(req, cfg, None, cancel, new_slot_cancel_map(), tx, || {}).await;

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
            playlist_scope: PlaylistScope::FullPlaylist,
            selected_items: None,
            playlist_title: None,
        };

        execute_download_job(req, cfg, None, cancel, new_slot_cancel_map(), tx, || {}).await;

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
            playlist_scope: PlaylistScope::ThisVideo,
            selected_items: None,
            playlist_title: None,
        };

        execute_download_job(req, cfg, Some(suite), cancel, new_slot_cancel_map(), tx, || {}).await;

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

    #[test]
    fn detects_youtube_and_music_playlist_urls() {
        assert!(url_looks_like_playlist("https://www.youtube.com/playlist?list=PL123456"));
        assert!(url_looks_like_playlist("https://music.youtube.com/playlist?list=OLAK5uy_abc"));
        assert!(url_looks_like_playlist("https://www.youtube.com/watch?v=abc&list=PLxyz"));
        assert!(!url_looks_like_playlist("https://www.youtube.com/watch?v=dQw4w9WgXcQ"));
    }

    #[tokio::test]
    #[ignore]
    async fn live_youtube_seven_gate_download_verification() {
        let suite = ToolSuite::discover_and_verify(true).expect("tools verified");
        let tmp_out = std::env::temp_dir().join(format!("aegisdl_yt_e2e_{}", uuid::Uuid::new_v4()));
        let mut cfg = AppConfig::default();
        cfg.output_dir = tmp_out.clone();
        cfg.max_file_size_mb = 0;

        let (tx, mut rx) = unbounded_channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let req = JobRequest {
            id: 777,
            url: "https://youtu.be/HmVfr_Yji-A?si=9Z4AoYq2rSSSw60a".into(),
            mode: DownloadMode::AutoBest,
            quality: VideoQuality::Sd480,
            playlist_scope: PlaylistScope::ThisVideo,
            selected_items: None,
            playlist_title: None,
        };

        execute_download_job(req, cfg, Some(suite), cancel, new_slot_cancel_map(), tx, || {}).await;

        let mut finished = None;
        while let Ok(ev) = rx.try_recv() {
            if let EngineEvent::JobFinished { status, detail, released_files, .. } = ev {
                finished = Some((status, detail, released_files));
            }
        }
        let (status, detail, released) = finished.expect("JobFinished must arrive");
        println!("LIVE YOUTUBE RESULT: status={status:?} detail={detail}");
        assert_eq!(status, JobStatus::Completed, "YouTube download failed: {detail}");
        assert_eq!(released.len(), 1);
        assert!(released[0].size_bytes > 10_000_000);
        let _ = std::fs::remove_dir_all(&tmp_out);
    }
}
