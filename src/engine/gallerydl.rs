use crate::security::integrity::{hardened_command, ToolSuite};
use crate::security::SecurityError;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};

#[allow(dead_code)]
#[derive(Debug)]
pub enum GalleryOutcome {
    Success(usize),
    UnsupportedSite(String),
    Failed(String),
}

/// Hardened Tier-2 downloader via `gallery-dl.exe` for multi-photo galleries, carousels,
/// Reddit/X/Instagram posts, comics, and GIF albums.
/// Enforces `--ignore-config --no-part --dest <quarantine> --range 1-<max> --`.
pub async fn download_gallery<F>(
    tools: &ToolSuite,
    url: &str,
    quarantine_raw_dir: &Path,
    max_items: usize,
    verify_hash: bool,
    cancel: &Arc<AtomicBool>,
    mut on_item: F,
) -> Result<GalleryOutcome, SecurityError>
where
    F: FnMut(usize, String),
{
    if verify_hash {
        tools.verify_tool("gallery-dl.exe", &tools.gallery_dl)?;
    }

    let mut cmd = hardened_command(&tools.gallery_dl);
    cmd.args([
        "--ignore-config",
        "--no-part",
        "--no-mtime",
        "--directory",
        "",
        "--dest",
    ])
    .arg(quarantine_raw_dir);

    if max_items > 0 {
        cmd.args(["--range", &format!("1-{max_items}")]);
    }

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

    let mut count = 0usize;
    if let Some(out_stream) = stdout {
        let mut lines = BufReader::new(out_stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill().await;
                return Err(SecurityError::QuarantineViolation("Download cancelled".into()));
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                count += 1;
                on_item(count, trimmed.to_string());
            }
        }
    }

    let status = child.wait().await?;
    let stderr_text = stderr_task.await.unwrap_or_default();

    if cancel.load(Ordering::Relaxed) {
        return Err(SecurityError::QuarantineViolation("Download cancelled".into()));
    }

    if status.success() && count > 0 {
        return Ok(GalleryOutcome::Success(count));
    }

    let lower = stderr_text.to_ascii_lowercase();
    if lower.contains("unsupported url") || lower.contains("no suitable extractor") {
        return Ok(GalleryOutcome::UnsupportedSite(stderr_text.trim().to_string()));
    }

    if status.success() && count == 0 {
        return Ok(GalleryOutcome::UnsupportedSite(
            "gallery-dl found 0 downloadable items".into(),
        ));
    }

    Ok(GalleryOutcome::Failed(
        stderr_text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("gallery-dl failed")
            .to_string(),
    ))
}
