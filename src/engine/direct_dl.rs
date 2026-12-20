use crate::security::filename_guard::{classify_allowed_extension, sanitize_filename};
use crate::security::url_guard::validate_url_with_dns;
use crate::security::SecurityError;
use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE, LOCATION};
use reqwest::redirect::Policy;
use reqwest::{Client, Response};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, BufWriter};
use url::Url;

const MAX_REDIRECTS: usize = 6;
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";

/// Returns a shared, connection-pooled hardened HTTP client (avoids rebuilding TLS stores per job).
pub fn build_hardened_http_client() -> Result<Client, SecurityError> {
    static SHARED_CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    let res = SHARED_CLIENT.get_or_init(|| {
        Client::builder()
            .redirect(Policy::none()) // Manual redirect loop validates EVERY hop against DNS SSRF!
            .connect_timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(8)
            .tcp_nodelay(true)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|e| format!("Failed to initialize HTTP client: {e}"))
    });
    match res {
        Ok(c) => Ok(c.clone()),
        Err(msg) => Err(SecurityError::BlockedUrl(msg.clone())),
    }
}

/// Performs a GET request while manually following up to `MAX_REDIRECTS` hops and
/// validating EVERY single redirect target with live DNS SSRF protection!
pub async fn get_with_ssrf_redirects(
    client: &Client,
    initial_url: &str,
    referer: Option<&str>,
) -> Result<(Response, Url), SecurityError> {
    let mut current = validate_url_with_dns(initial_url).await?;

    for _hop in 0..=MAX_REDIRECTS {
        let mut req = client.get(current.clone());
        if let Some(ref_url) = referer {
            req = req.header("Referer", ref_url);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| SecurityError::BlockedUrl(format!("HTTP request failed: {e}")))?;

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    SecurityError::BlockedUrl("Redirect response missing Location header".into())
                })?;
            let next_url = current.join(loc).map_err(|e| {
                SecurityError::BlockedUrl(format!("Malformed redirect URL '{loc}': {e}"))
            })?;
            // Re-validate every redirect target against live DNS SSRF rules!
            current = validate_url_with_dns(next_url.as_str()).await?;
            continue;
        }

        if !resp.status().is_success() {
            return Err(SecurityError::BlockedUrl(format!(
                "Server returned HTTP {}",
                resp.status()
            )));
        }

        return Ok((resp, current));
    }

    Err(SecurityError::BlockedUrl(format!(
        "Too many redirects (exceeded {MAX_REDIRECTS} hops)"
    )))
}

#[derive(Debug, Clone)]
pub struct DirectDownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub speed_bps: f64,
}

/// Streams a direct media URL safely into `quarantine_raw_dir`:
/// - Validates initial URL and EVERY redirect hop against live DNS SSRF!
/// - Refuses dangerous/non-media HTTP `Content-Type` headers before downloading body!
/// - Enforces `max_file_bytes` mid-stream (zero unbounded RAM/disk growth!).
pub async fn download_direct_media<F>(
    raw_url: &str,
    referer: Option<&str>,
    quarantine_raw_dir: &Path,
    max_file_bytes: u64,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<PathBuf, SecurityError>
where
    F: FnMut(DirectDownloadProgress),
{
    let client = build_hardened_http_client()?;
    let (mut resp, final_url) = get_with_ssrf_redirects(&client, raw_url, referer).await?;

    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // Immediately reject executables, HTML pages, scripts, archives, SVGs, PDFs!
    if is_dangerous_content_type(&content_type) {
        return Err(SecurityError::BlockedContent(format!(
            "Blocked dangerous/non-media Content-Type '{content_type}' from server"
        )));
    }

    if let Some(len) = resp.content_length()
        && len > max_file_bytes
    {
        return Err(SecurityError::QuarantineViolation(format!(
            "Remote file size ({:.1} MB) exceeds safety limit ({:.1} MB)",
            len as f64 / (1024.0 * 1024.0),
            max_file_bytes as f64 / (1024.0 * 1024.0)
        )));
    }

    // Determine safe extension strictly from authoritative Content-Type or URL path
    let ext_from_ct = extension_from_media_content_type(&content_type);
    let raw_name = extract_filename_hint(&resp, &final_url);
    let forced_ext = ext_from_ct.or_else(|| {
        raw_name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .filter(|e| classify_allowed_extension(e).is_ok())
    });

    let Some(ext) = forced_ext else {
        return Err(SecurityError::BlockedContent(format!(
            "Could not verify safe media type (Content-Type='{content_type}', name='{raw_name}')"
        )));
    };

    let (safe_name, _kind) = sanitize_filename(&raw_name, Some(&ext))?;
    let dest = crate::security::filename_guard::resolve_unique_safe_path(
        quarantine_raw_dir,
        &safe_name,
    )?;

    let raw_file = tokio::fs::File::create(&dest).await?;
    let mut file = BufWriter::with_capacity(256 * 1024, raw_file);
    let total_bytes = resp.content_length();
    let mut downloaded: u64 = 0;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SecurityError::BlockedUrl(format!("Stream read error: {e}")))?
    {
        if cancel.load(Ordering::Relaxed) {
            drop(file);
            let _ = std::fs::remove_file(&dest);
            return Err(SecurityError::QuarantineViolation("Download cancelled".into()));
        }

        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > max_file_bytes {
            drop(file);
            let _ = std::fs::remove_file(&dest);
            return Err(SecurityError::QuarantineViolation(format!(
                "Download aborted mid-stream: exceeded safety size cap ({:.1} MB)",
                max_file_bytes as f64 / (1024.0 * 1024.0)
            )));
        }

        file.write_all(&chunk).await?;

        if last_emit.elapsed() >= Duration::from_millis(120) {
            let secs = started.elapsed().as_secs_f64().max(0.05);
            on_progress(DirectDownloadProgress {
                downloaded_bytes: downloaded,
                total_bytes,
                speed_bps: downloaded as f64 / secs,
            });
            last_emit = Instant::now();
        }
    }

    file.flush().await?;
    let secs = started.elapsed().as_secs_f64().max(0.05);
    on_progress(DirectDownloadProgress {
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        speed_bps: downloaded as f64 / secs,
    });

    Ok(dest)
}

pub fn is_dangerous_content_type(ct: &str) -> bool {
    if ct.is_empty() {
        return false;
    }
    matches!(
        ct,
        "text/html"
            | "application/xhtml+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "application/x-msdownload"
            | "application/x-dosexec"
            | "application/vnd.microsoft.portable-executable"
            | "application/x-executable"
            | "application/x-sh"
            | "application/x-bat"
            | "application/zip"
            | "application/x-zip-compressed"
            | "application/x-rar-compressed"
            | "application/vnd.rar"
            | "application/x-7z-compressed"
            | "application/gzip"
            | "application/pdf"
            | "image/svg+xml"
            | "text/xml"
            | "application/xml"
            | "application/java-archive"
            | "application/x-msi"
    ) || ct.starts_with("text/")
}

pub fn extension_from_media_content_type(ct: &str) -> Option<String> {
    let ext = match ct {
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        "video/quicktime" => "mov",
        "video/x-matroska" => "mkv",
        "video/x-m4v" => "m4v",
        "audio/mpeg" | "audio/mp3" => "mp3",
        "audio/mp4" | "audio/x-m4a" => "m4a",
        "audio/flac" | "audio/x-flac" => "flac",
        "audio/wav" | "audio/x-wav" | "audio/wave" => "wav",
        "audio/ogg" => "ogg",
        "audio/opus" => "opus",
        "audio/aac" => "aac",
        "image/jpeg" | "image/jpg" => "jpg",
        "image/png" => "png",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/avif" => "avif",
        "image/bmp" | "image/x-ms-bmp" => "bmp",
        _ => return None,
    };
    Some(ext.to_string())
}

fn extract_filename_hint(resp: &Response, url: &Url) -> String {
    if let Some(cd) = resp
        .headers()
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
    {
        for part in cd.split(';') {
            let trimmed = part.trim();
            if let Some(rest) = trimmed.strip_prefix("filename=") {
                let clean = rest.trim_matches(['"', '\'', ' ']);
                if !clean.is_empty() {
                    return clean.to_string();
                }
            }
        }
    }

    url.path_segments()
        .and_then(|mut s| s.next_back())
        .filter(|seg| !seg.is_empty())
        .unwrap_or("media_file")
        .to_string()
}

pub fn url_looks_like_direct_media(url_str: &str) -> bool {
    if let Ok(u) = Url::parse(url_str)
        && let Some(last) = u.path_segments().and_then(|mut s| s.next_back())
        && let Some((_, ext)) = last.rsplit_once('.')
    {
        return classify_allowed_extension(ext).is_ok();
    }
    false
}
