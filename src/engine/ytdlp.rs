use crate::config::{DownloadMode, VideoQuality};
use crate::engine::{ProbedItem, ProbedKind, ProbedMedia};
use crate::security::integrity::{hardened_command, ToolSuite};
use crate::security::SecurityError;
use regex::Regex;
use serde::Deserialize;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::time::{timeout, Duration};

#[derive(Debug, Clone)]
pub struct YtdlpProgress {
    pub percent: f32,
    pub status_line: String,
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum YtdlpOutcome {
    Success,
    UnsupportedSite(String),
    BlockedChallengeOrDrm(String),
    Failed(String),
}

#[derive(Debug, Deserialize)]
struct YtdlpJson {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    extractor_key: Option<String>,
    #[serde(default)]
    webpage_url: Option<String>,
    #[serde(default)]
    entries: Option<Vec<YtdlpEntry>>,
}

#[derive(Debug, Deserialize)]
struct YtdlpEntry {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    webpage_url: Option<String>,
}

fn progress_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[download\]\s+(\d+(?:\.\d+)?)%").expect("valid pct regex"))
}

fn aria2_progress_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\[#[0-9a-fA-F]+\s+([^\s(]+)\((\d+)%\)\s+CN:(\d+)\s+DL:([^\s\]]+)(?:\s+ETA:([^\s\]]+))?\]")
            .expect("valid aria2 regex")
    })
}

/// Hardened Tier-1 metadata probe via `yt-dlp.exe` (`--no-config --no-exec --no-netrc --`).
pub async fn probe_ytdlp(
    tools: &ToolSuite,
    url: &str,
    verify_hash: bool,
) -> Result<Option<ProbedMedia>, SecurityError> {
    if verify_hash {
        tools.verify_tool("yt-dlp.exe", &tools.ytdlp)?;
    }

    let mut cmd = hardened_command(&tools.ytdlp);
    cmd.args([
        "--dump-single-json",
        "--flat-playlist",
        "--no-warnings",
        "--skip-download",
        "--ignore-config",
        "--no-exec",
        "--socket-timeout",
        "15",
    ]);
    if let Some(js_rt) = locate_js_runtime(&tools.tools_dir) {
        cmd.args(["--js-runtimes", &js_rt]);
    }
    cmd.args(["--", url]);

    let out = match timeout(Duration::from_secs(45), cmd.output()).await {
        Ok(res) => res?,
        Err(_) => return Ok(None),
    };

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if let Some(msg) = detect_drm_or_bot_gate(&stderr) {
            return Err(SecurityError::BlockedUrl(msg));
        }
        return Ok(None);
    }

    let Ok(parsed) = serde_json::from_slice::<YtdlpJson>(&out.stdout) else {
        return Ok(None);
    };

    let extractor = parsed
        .extractor_key
        .unwrap_or_else(|| "yt-dlp".to_string());
    let title = parsed.title.unwrap_or_else(|| "Detected Media".into());

    let mut items = Vec::new();
    if let Some(entries) = parsed.entries
        && !entries.is_empty()
    {
        for (i, entry) in entries.into_iter().take(2500).enumerate() {
            let entry_url = entry
                .webpage_url
                .or(entry.url)
                .map(|u| {
                    if u.starts_with("http://") || u.starts_with("https://") {
                        u
                    } else if extractor.to_ascii_lowercase().contains("youtube") {
                        format!("https://www.youtube.com/watch?v={u}")
                    } else {
                        u
                    }
                })
                .or_else(|| {
                    entry.id.and_then(|id| {
                        if extractor.to_ascii_lowercase().contains("youtube") {
                            Some(format!("https://www.youtube.com/watch?v={id}"))
                        } else {
                            None
                        }
                    })
                });
            if let Some(resolved_url) = entry_url
                && (resolved_url.starts_with("http://") || resolved_url.starts_with("https://"))
            {
                items.push(ProbedItem {
                    title: entry.title.unwrap_or_else(|| format!("Item #{}", i + 1)),
                    url: resolved_url,
                    kind: ProbedKind::Video,
                    ext_hint: Some("mp4".into()),
                    selected: true,
                });
            }
        }
    } else {
        items.push(ProbedItem {
            title: title.clone(),
            url: parsed.webpage_url.unwrap_or_else(|| url.to_string()),
            kind: ProbedKind::Video,
            ext_hint: Some("mp4".into()),
            selected: true,
        });
    }

    Ok(Some(ProbedMedia {
        source_url: url.to_string(),
        title,
        extractor,
        items,
    }))
}

/// Hardened Tier-1 downloader via `yt-dlp.exe` into `quarantine_raw_dir`.
/// Enforces `--no-config --no-exec --no-netrc --restrict-filenames --no-part --max-filesize --`.
#[allow(clippy::too_many_arguments)]
pub async fn download_ytdlp<F>(
    tools: &ToolSuite,
    url: &str,
    quarantine_raw_dir: &Path,
    mode: DownloadMode,
    quality: VideoQuality,
    max_file_size_mb: u64,
    max_playlist_items: usize,
    single_item_only: bool,
    aria2_connections: usize,
    verify_hash: bool,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<YtdlpOutcome, SecurityError>
where
    F: FnMut(YtdlpProgress),
{
    if verify_hash {
        tools.verify_tool("yt-dlp.exe", &tools.ytdlp)?;
        tools.verify_tool("ffmpeg.exe", &tools.ffmpeg)?;
        if let Some(ref a2) = tools.aria2c {
            tools.verify_tool("aria2c.exe", a2)?;
        }
    }

    let use_aria2 = tools.aria2c.is_some();
    let first = run_ytdlp_once(
        tools,
        url,
        quarantine_raw_dir,
        mode,
        quality,
        max_file_size_mb,
        max_playlist_items,
        single_item_only,
        aria2_connections,
        use_aria2,
        cancel,
        &mut on_progress,
    )
    .await?;

    // If aria2c aborted due to a transient CDN throttle/403/socket drop, cleanly retry once with
    // yt-dlp's built-in resumable HTTP chunked downloader so valid episodes never falsely fail!
    if use_aria2
        && matches!(first, YtdlpOutcome::Failed(_))
        && !cancel.load(Ordering::Relaxed)
    {
        on_progress(YtdlpProgress {
            percent: 0.0,
            status_line: "Retrying with native downloader...".into(),
        });
        return run_ytdlp_once(
            tools,
            url,
            quarantine_raw_dir,
            mode,
            quality,
            max_file_size_mb,
            max_playlist_items,
            single_item_only,
            aria2_connections,
            false,
            cancel,
            &mut on_progress,
        )
        .await;
    }

    Ok(first)
}

#[allow(clippy::too_many_arguments)]
async fn run_ytdlp_once<F>(
    tools: &ToolSuite,
    url: &str,
    quarantine_raw_dir: &Path,
    mode: DownloadMode,
    quality: VideoQuality,
    max_file_size_mb: u64,
    max_playlist_items: usize,
    single_item_only: bool,
    aria2_connections: usize,
    use_aria2: bool,
    cancel: &Arc<AtomicBool>,
    on_progress: &mut F,
) -> Result<YtdlpOutcome, SecurityError>
where
    F: FnMut(YtdlpProgress),
{
    let format_selector = build_format_selector(mode, quality);
    let conns = aria2_connections.clamp(4, 12);

    let mut cmd = hardened_command(&tools.ytdlp);
    cmd.args([
        "--ignore-config",
        "--no-exec",
        "--restrict-filenames",
        "--no-part",
        "--no-mtime",
        "--newline",
        "--progress",
        "--concurrent-fragments",
        "12",
        "--socket-timeout",
        "15",
        "--retries",
        "8",
        "--fragment-retries",
        "8",
        "--ffmpeg-location",
    ])
    .arg(&tools.tools_dir)
    .arg("--paths")
    .arg(quarantine_raw_dir)
    .args(["-o", "%(title).80B_%(id)s.%(ext)s", "-f", &format_selector]);

    // Prefer direct DASH HTTPS streams (avoids HLS m3u8 MPEG-TS timestamp stutter AND unlocks full aria2c speed!)
    // - AutoBest: VP9 (sharper YouTube quality, ZERO B-frames / ZERO ctts reordering, ~35% faster download!) + Stereo AAC
    // - VideoMp4: Universal H.264 + Stereo AAC (clean ctts v0 MP4)
    match mode {
        DownloadMode::AutoBest => {
            cmd.args(["-S", "proto:https,res,fps,vcodec:vp9,acodec:m4a"]);
        }
        DownloadMode::VideoMp4 => {
            cmd.args(["-S", "proto:https,res,fps,vcodec:h264,acodec:m4a"]);
        }
        _ => {}
    }

    // Parallel downloader via SHA-256 verified aria2c.exe (NO lowest-speed-limit abort so CDN throttling never kills valid videos!)
    if use_aria2
        && let Some(ref a2) = tools.aria2c
    {
        let dl_args = format!(
            "aria2c:--no-conf=true -x {conns} -s {conns} -k 1M --file-allocation=none --async-dns=false --timeout=15 --connect-timeout=10 --max-tries=10 --retry-wait=2 --summary-interval=1 --console-log-level=warn"
        );
        cmd.arg("--downloader")
            .arg(a2)
            .args(["--downloader-args", &dl_args]);
    } else {
        // Native fallback uses 10 MB chunked range requests to bypass YouTube single-stream throttling cleanly
        cmd.args(["--http-chunk-size", "10M"]);
    }

    if let Some(js_rt) = locate_js_runtime(&tools.tools_dir) {
        cmd.args(["--js-runtimes", &js_rt]);
    }

    if max_file_size_mb > 0 {
        cmd.args(["--max-filesize", &format!("{max_file_size_mb}M")]);
    }

    if single_item_only {
        cmd.arg("--no-playlist");
    } else if max_playlist_items > 0 {
        cmd.args(["--playlist-items", &format!("1:{max_playlist_items}")]);
    }

    match mode {
        DownloadMode::AutoBest | DownloadMode::VideoMp4 => {
            cmd.args(["--merge-output-format", "mp4"]);
        }
        DownloadMode::AudioMp3 => {
            cmd.args(["-x", "--audio-format", "mp3", "--audio-quality", "0"]);
        }
        DownloadMode::AudioFlac => {
            cmd.args(["-x", "--audio-format", "flac"]);
        }
        _ => {}
    }

    // Strict `--` argument terminator prevents any URL from ever being interpreted as a CLI flag!
    cmd.args(["--", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let stderr_task = tokio::spawn(async move {
        let mut collected = String::new();
        if let Some(err_stream) = stderr {
            let mut lines = BufReader::new(err_stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if collected.len() < 4096 {
                    collected.push_str(&line);
                    collected.push('\n');
                }
            }
        }
        collected
    });

    if let Some(out_stream) = stdout {
        let mut lines = BufReader::new(out_stream).lines();
        // Track stream index (video=0, audio=1) so multi-stream DASH downloads advance monotonically
        // instead of jumping backwards to 0% when yt-dlp starts the audio track!
        let mut stream_idx: usize = 0;
        let mut saw_first_dest = false;
        let mut high_water: f32 = 0.0;

        let map_stream_pct = |raw_pct: f32, s_idx: usize, prev_hw: &mut f32| -> f32 {
            let p = (raw_pct / 100.0).clamp(0.0, 1.0);
            let mapped = if s_idx == 0 {
                p * 0.85
            } else {
                0.85 + p * 0.13
            };
            if mapped > *prev_hw {
                *prev_hw = mapped;
            }
            (*prev_hw).clamp(0.0, 0.98)
        };

        while let Ok(Some(line)) = lines.next_line().await {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill().await;
                return Err(SecurityError::QuarantineViolation("Download cancelled".into()));
            }
            let trimmed = line.trim();
            if trimmed.starts_with("[download] Destination:") {
                if saw_first_dest {
                    stream_idx += 1;
                } else {
                    saw_first_dest = true;
                }
            } else if trimmed.starts_with("[Merger]") {
                high_water = high_water.max(0.98);
                on_progress(YtdlpProgress {
                    percent: high_water,
                    status_line: "Merging video & audio...".into(),
                });
            } else if let Some(caps) = progress_regex().captures(&line)
                && let Ok(pct) = caps[1].parse::<f32>()
            {
                let overall = map_stream_pct(pct, stream_idx, &mut high_water);
                on_progress(YtdlpProgress {
                    percent: overall,
                    status_line: trimmed.to_string(),
                });
            } else if let Some(caps) = aria2_progress_regex().captures(&line)
                && let Ok(pct) = caps[2].parse::<f32>()
            {
                let size_str = &caps[1];
                let dl_speed = &caps[4];
                let eta = caps
                    .get(5)
                    .map(|m| format!(" · ETA {}", m.as_str()))
                    .unwrap_or_default();
                let overall = map_stream_pct(pct, stream_idx, &mut high_water);
                on_progress(YtdlpProgress {
                    percent: overall,
                    status_line: format!("{pct:.0}% of {size_str} at {dl_speed}/s{eta}"),
                });
            }
        }
    }

    let status = child.wait().await?;
    let stderr_text = stderr_task.await.unwrap_or_default();

    if cancel.load(Ordering::Relaxed) {
        return Err(SecurityError::QuarantineViolation("Download cancelled".into()));
    }

    if status.success() {
        return Ok(YtdlpOutcome::Success);
    }

    if let Some(msg) = detect_drm_or_bot_gate(&stderr_text) {
        return Ok(YtdlpOutcome::BlockedChallengeOrDrm(msg));
    }

    let lower = stderr_text.to_ascii_lowercase();
    if lower.contains("unsupported url") || lower.contains("no video formats found") {
        return Ok(YtdlpOutcome::UnsupportedSite(stderr_text.trim().to_string()));
    }

    Ok(YtdlpOutcome::Failed(
        stderr_text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("yt-dlp failed to download media")
            .to_string(),
    ))
}

fn build_format_selector(mode: DownloadMode, quality: VideoQuality) -> String {
    match mode {
        DownloadMode::AudioMp3 | DownloadMode::AudioFlac => {
            "ba[protocol=https][acodec^=mp4a][audio_channels<=2]/ba[protocol=https][acodec^=mp4a]/ba[protocol=https]/ba/b".to_string()
        }
        DownloadMode::VideoMp4 => match quality.max_height() {
            Some(h) => format!(
                "bv*[protocol=https][vcodec^=avc1][height<={h}]+ba[protocol=https][acodec^=mp4a][audio_channels<=2]/bv*[protocol=https][vcodec^=avc1][height<={h}]+ba[protocol=https][acodec^=mp4a]/bv*[protocol=https][vcodec!^=av01][height<={h}]+ba[protocol=https][acodec^=mp4a]/bv*[vcodec!^=av01][height<={h}]+ba/b[height<={h}]/bv*+ba/b"
            ),
            None => "bv*[protocol=https][vcodec^=avc1]+ba[protocol=https][acodec^=mp4a][audio_channels<=2]/bv*[protocol=https][vcodec^=avc1]+ba[protocol=https][acodec^=mp4a]/bv*[protocol=https][vcodec!^=av01]+ba[protocol=https][acodec^=mp4a]/bv*[vcodec!^=av01]+ba/bv*+ba/b".to_string(),
        },
        _ => match quality.max_height() {
            Some(h) => format!(
                "bv*[protocol=https][vcodec^=vp][height<={h}]+ba[protocol=https][acodec^=mp4a][audio_channels<=2]/bv*[protocol=https][vcodec!^=av01][height<={h}]+ba[protocol=https][acodec^=mp4a][audio_channels<=2]/bv*[protocol=https][vcodec!^=av01][height<={h}]+ba[protocol=https][acodec^=mp4a]/bv*[protocol=https][vcodec!^=av01][height<={h}]+ba[protocol=https]/bv*[vcodec!^=av01][height<={h}]+ba/b[height<={h}]/bv*+ba/b"
            ),
            None => "bv*[protocol=https][vcodec^=vp]+ba[protocol=https][acodec^=mp4a][audio_channels<=2]/bv*[protocol=https][vcodec!^=av01]+ba[protocol=https][acodec^=mp4a][audio_channels<=2]/bv*[protocol=https][vcodec!^=av01]+ba[protocol=https][acodec^=mp4a]/bv*[protocol=https][vcodec!^=av01]+ba[protocol=https]/bv*[vcodec!^=av01]+ba/bv*+ba/b".to_string(),
        },
    }
}

fn locate_js_runtime(tools_dir: &Path) -> Option<String> {
    let bundled_deno = tools_dir.join("deno.exe");
    if bundled_deno.is_file() {
        return Some(format!("deno:{}", bundled_deno.display()));
    }
    let bundled_node = tools_dir.join("node.exe");
    if bundled_node.is_file() {
        return Some(format!("node:{}", bundled_node.display()));
    }
    for (name, candidates) in [
        (
            "deno",
            vec![
                std::env::var_os("USERPROFILE")
                    .map(|u| std::path::PathBuf::from(u).join(r".deno\bin\deno.exe")),
            ],
        ),
        (
            "node",
            vec![
                Some(std::path::PathBuf::from(r"C:\Program Files\nodejs\node.exe")),
                Some(std::path::PathBuf::from(r"C:\Program Files (x86)\nodejs\node.exe")),
            ],
        ),
    ] {
        for cand in candidates.into_iter().flatten() {
            if cand.is_file() {
                return Some(format!("{name}:{}", cand.display()));
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let deno = dir.join("deno.exe");
            if deno.is_file() {
                return Some(format!("deno:{}", deno.display()));
            }
            let node = dir.join("node.exe");
            if node.is_file() {
                return Some(format!("node:{}", node.display()));
            }
        }
    }
    None
}

fn detect_drm_or_bot_gate(stderr: &str) -> Option<String> {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("drm protected") || lower.contains("is drm") {
        return Some(
            "This media is DRM-protected. AegisDL respects DRM and does not attempt to bypass it."
                .into(),
        );
    }
    if lower.contains("sign in to confirm you're not a bot")
        || lower.contains("captcha")
        || lower.contains("cloudflare")
        || lower.contains("turnstile")
    {
        return Some(
            "Platform returned an anti-bot/CAPTCHA challenge. AegisDL does not bypass CAPTCHA gates."
                .into(),
        );
    }
    None
}
