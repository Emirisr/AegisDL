use crate::config::DownloadMode;
use crate::security::filename_guard::MediaKind;
use crate::security::integrity::{hardened_command, ToolSuite};
use crate::security::SecurityError;
use serde::Deserialize;
use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
struct FfprobeOutput {
    #[serde(default)]
    streams: Vec<FfprobeStream>,
    #[serde(default)]
    format: Option<FfprobeFormat>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct FfprobeStream {
    #[serde(default)]
    codec_type: Option<String>,
    #[serde(default)]
    codec_name: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct FfprobeFormat {
    #[serde(default)]
    format_name: Option<String>,
    #[serde(default)]
    duration: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ProbeSummary {
    pub video_streams: usize,
    pub audio_streams: usize,
    pub format_name: String,
    pub resolution: Option<(u32, u32)>,
    pub duration_secs: Option<f64>,
}

/// Gate 6A: Validates media structure using verified `ffprobe.exe`.
/// Rejects files with zero valid audio/video streams or dangerous/corrupt container structures.
pub async fn probe_media_streams(
    tools: &ToolSuite,
    input: &Path,
    verify_hash: bool,
) -> Result<ProbeSummary, SecurityError> {
    if verify_hash {
        tools.verify_tool("ffprobe.exe", &tools.ffprobe)?;
    }

    let output = hardened_command(&tools.ffprobe)
        .args([
            "-v",
            "error",
            "-protocol_whitelist",
            "file",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            "--",
        ])
        .arg(input)
        .output()
        .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SecurityError::BlockedContent(format!(
            "ffprobe rejected file as invalid/corrupted media: {}",
            stderr.trim()
        )));
    }

    let parsed: FfprobeOutput = serde_json::from_slice(&output.stdout).map_err(|e| {
        SecurityError::BlockedContent(format!("ffprobe returned non-JSON output: {e}"))
    })?;

    let mut video_streams = 0usize;
    let mut audio_streams = 0usize;
    let mut resolution = None;

    for s in &parsed.streams {
        match s.codec_type.as_deref() {
            Some("video") => {
                video_streams += 1;
                if resolution.is_none()
                    && let (Some(w), Some(h)) = (s.width, s.height)
                    && w > 0
                    && h > 0
                {
                    resolution = Some((w, h));
                }
            }
            Some("audio") => {
                audio_streams += 1;
            }
            Some("subtitle") | Some("data") | Some("attachment") => {
                // Allowed in raw input ONLY because FFmpeg sanitizer strips them (-dn -sn -map_metadata -1)
            }
            Some(other) => {
                return Err(SecurityError::BlockedContent(format!(
                    "Unexpected stream codec_type '{other}' rejected by zero-trust probe"
                )));
            }
            None => {}
        }
    }

    if video_streams == 0 && audio_streams == 0 {
        return Err(SecurityError::BlockedContent(
            "File contains ZERO valid video or audio streams".into(),
        ));
    }

    let format_name = parsed
        .format
        .as_ref()
        .and_then(|f| f.format_name.clone())
        .unwrap_or_else(|| "unknown".into());
    let duration_secs = parsed
        .format
        .as_ref()
        .and_then(|f| f.duration.as_deref())
        .and_then(|d| d.parse::<f64>().ok());

    Ok(ProbeSummary {
        video_streams,
        audio_streams,
        format_name,
        resolution,
        duration_secs,
    })
}

/// Gate 6B: Active sanitization of quarantined media into `clean_dir`.
/// - Static images (`jpg`, `png`, `webp`, `bmp`): decoded into raw RGBA/RGB pixels in pure Rust
///   and re-encoded from scratch — mathematically destroys ANY EXIF/XMP/ICC/polyglot exploit!
/// - Animated WebP / GIF / AVIF / Video / Audio: remuxed or transcoded via verified `ffmpeg.exe`
///   with `-map_metadata -1 -dn -sn` to strip all metadata, scripts, attachments, and data streams!
pub async fn sanitize_media_file(
    tools: &ToolSuite,
    input: &Path,
    clean_dir: &Path,
    stem: &str,
    input_ext: &str,
    kind: MediaKind,
    mode: DownloadMode,
    enable_ffmpeg_sanitize: bool,
    enable_image_reencode: bool,
    verify_hash: bool,
) -> Result<(PathBuf, String, String), SecurityError> {
    let ext_lower = input_ext.to_ascii_lowercase();

    match kind {
        MediaKind::Image => {
            // Check if a WebP file is actually animated (contains ANIM chunk)
            let is_animated_webp = ext_lower == "webp" && is_webp_animated(input);

            if is_animated_webp {
                return sanitize_via_ffmpeg_gif_or_copy(
                    tools,
                    input,
                    clean_dir,
                    stem,
                    &ext_lower,
                    mode,
                    enable_ffmpeg_sanitize,
                    verify_hash,
                )
                .await;
            }

            if !enable_image_reencode {
                let out_path = clean_dir.join(format!("{stem}.{ext_lower}"));
                std::fs::copy(input, &out_path)?;
                return Ok((
                    out_path,
                    ext_lower,
                    "Image pixel re-encode disabled by user (copied after magic-byte check)".into(),
                ));
            }

            // AVIF isn't decoded by default image crate features -> decode via FFmpeg to pristine PNG
            if ext_lower == "avif" {
                if verify_hash {
                    tools.verify_tool("ffmpeg.exe", &tools.ffmpeg)?;
                }
                let out_path = clean_dir.join(format!("{stem}.png"));
                run_ffmpeg(
                    &tools.ffmpeg,
                    &[
                        "-nostdin",
                        "-hide_banner",
                        "-loglevel",
                        "error",
                        "-y",
                        "-i",
                    ],
                    input,
                    &["-frames:v", "1", "-map_metadata", "-1"],
                    &out_path,
                )
                .await?;
                return Ok((
                    out_path,
                    "png".into(),
                    "AVIF decoded and re-encoded to pristine metadata-free PNG".into(),
                ));
            }

            // Pure-Rust raw-pixel re-encode in a blocking thread so UI/Tokio stays responsive
            let in_owned = input.to_path_buf();
            let clean_owned = clean_dir.to_path_buf();
            let stem_owned = stem.to_string();
            let ext_owned = ext_lower.clone();

            tokio::task::spawn_blocking(move || {
                reencode_static_image_pixels(&in_owned, &clean_owned, &stem_owned, &ext_owned)
            })
            .await
            .map_err(|e| SecurityError::SanitizeFailed(format!("Image task join error: {e}")))?
        }

        MediaKind::AnimatedImage => {
            sanitize_via_ffmpeg_gif_or_copy(
                tools,
                input,
                clean_dir,
                stem,
                &ext_lower,
                mode,
                enable_ffmpeg_sanitize,
                verify_hash,
            )
            .await
        }

        MediaKind::Video | MediaKind::Audio => {
            // Always run ffprobe stream structure validation first!
            let probe = probe_media_streams(tools, input, verify_hash).await?;

            if !enable_ffmpeg_sanitize
                && !matches!(
                    mode,
                    DownloadMode::AudioMp3 | DownloadMode::AudioFlac | DownloadMode::Gif
                )
            {
                let out_path = clean_dir.join(format!("{stem}.{ext_lower}"));
                std::fs::copy(input, &out_path)?;
                return Ok((
                    out_path,
                    ext_lower,
                    format!(
                        "ffprobe verified ({}v/{}a streams); remux disabled by user",
                        probe.video_streams, probe.audio_streams
                    ),
                ));
            }

            if verify_hash {
                tools.verify_tool("ffmpeg.exe", &tools.ffmpeg)?;
            }

            match mode {
                DownloadMode::AudioMp3 => {
                    let out_path = clean_dir.join(format!("{stem}.mp3"));
                    run_ffmpeg(
                        &tools.ffmpeg,
                        &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
                        input,
                        &[
                            "-vn",
                            "-dn",
                            "-sn",
                            "-map_metadata",
                            "-1",
                            "-c:a",
                            "libmp3lame",
                            "-b:a",
                            "320k",
                        ],
                        &out_path,
                    )
                    .await?;
                    Ok((
                        out_path,
                        "mp3".into(),
                        "Sanitized & transcoded to clean 320 kbps MP3 (metadata/attachments stripped)"
                            .into(),
                    ))
                }
                DownloadMode::AudioFlac => {
                    let out_path = clean_dir.join(format!("{stem}.flac"));
                    run_ffmpeg(
                        &tools.ffmpeg,
                        &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
                        input,
                        &[
                            "-vn",
                            "-dn",
                            "-sn",
                            "-map_metadata",
                            "-1",
                            "-c:a",
                            "flac",
                        ],
                        &out_path,
                    )
                    .await?;
                    Ok((
                        out_path,
                        "flac".into(),
                        "Sanitized & transcoded to lossless FLAC (metadata/attachments stripped)"
                            .into(),
                    ))
                }
                DownloadMode::Gif => {
                    let out_path = clean_dir.join(format!("{stem}.gif"));
                    run_ffmpeg(
                        &tools.ffmpeg,
                        &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
                        input,
                        &[
                            "-an",
                            "-dn",
                            "-sn",
                            "-map_metadata",
                            "-1",
                            "-vf",
                            "fps=15,scale='min(720,iw)':-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse",
                        ],
                        &out_path,
                    )
                    .await?;
                    Ok((
                        out_path,
                        "gif".into(),
                        "Sanitized & converted to high-quality clean GIF".into(),
                    ))
                }
                DownloadMode::VideoMp4 if kind == MediaKind::Video => {
                    let out_path = clean_dir.join(format!("{stem}.mp4"));
                    // Try zero-loss stream copy remux first; if codecs aren't MP4-compatible (e.g. VP9/Opus), transcode to H.264/AAC
                    let remux_res = run_ffmpeg(
                        &tools.ffmpeg,
                        &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
                        input,
                        &[
                            "-map",
                            "0:v:0?",
                            "-map",
                            "0:a:0?",
                            "-dn",
                            "-sn",
                            "-map_metadata",
                            "-1",
                            "-c",
                            "copy",
                            "-avoid_negative_ts",
                            "make_zero",
                            "-movflags",
                            "+faststart",
                        ],
                        &out_path,
                    )
                    .await;

                    if remux_res.is_ok() {
                        Ok((
                            out_path,
                            "mp4".into(),
                            format!(
                                "Clean lossless MP4 remux ({}v/{}a streams, all metadata/attachments stripped)",
                                probe.video_streams, probe.audio_streams
                            ),
                        ))
                    } else {
                        run_ffmpeg(
                            &tools.ffmpeg,
                            &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
                            input,
                            &[
                                "-map",
                                "0:v:0?",
                                "-map",
                                "0:a:0?",
                                "-dn",
                                "-sn",
                                "-map_metadata",
                                "-1",
                                "-c:v",
                                "libx264",
                                "-preset",
                                "fast",
                                "-crf",
                                "18",
                                "-c:a",
                                "aac",
                                "-b:a",
                                "192k",
                                "-movflags",
                                "+faststart",
                            ],
                            &out_path,
                        )
                        .await?;
                        Ok((
                            out_path,
                            "mp4".into(),
                            "Sanitized & re-encoded to clean H.264/AAC MP4 (all metadata stripped)"
                                .into(),
                        ))
                    }
                }
                _ => {
                    // Clean zero-loss container remux keeping original format, stripping all metadata/data/attachments
                    let target_ext = match ext_lower.as_str() {
                        "mp4" | "m4v" | "mov" | "mkv" | "webm" | "mp3" | "m4a" | "flac" | "wav"
                        | "ogg" | "opus" | "aac" => ext_lower.as_str(),
                        _ if kind == MediaKind::Audio => "m4a",
                        _ => "mkv",
                    };
                    let out_path = clean_dir.join(format!("{stem}.{target_ext}"));
                    let mut extra: Vec<&str> = vec![
                        "-map",
                        "0:v:0?",
                        "-map",
                        "0:a:0?",
                        "-dn",
                        "-sn",
                        "-map_metadata",
                        "-1",
                        "-c",
                        "copy",
                        "-avoid_negative_ts",
                        "make_zero",
                    ];
                    if matches!(target_ext, "mp4" | "m4v" | "mov" | "m4a") {
                        extra.extend_from_slice(&["-movflags", "+faststart"]);
                    }
                    run_ffmpeg(
                        &tools.ffmpeg,
                        &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
                        input,
                        &extra,
                        &out_path,
                    )
                    .await?;
                    Ok((
                        out_path,
                        target_ext.to_string(),
                        format!(
                            "Clean lossless container remux ({}v/{}a streams, all metadata/attachments stripped)",
                            probe.video_streams, probe.audio_streams
                        ),
                    ))
                }
            }
        }
    }
}

fn reencode_static_image_pixels(
    input: &Path,
    clean_dir: &Path,
    stem: &str,
    ext_lower: &str,
) -> Result<(PathBuf, String, String), SecurityError> {
    let img = image::open(input).map_err(|e| {
        SecurityError::BlockedContent(format!("Image pixel decoder rejected malformed image: {e}"))
    })?;

    let w = img.width();
    let h = img.height();
    if w == 0 || h == 0 || w > 32768 || h > 32768 {
        return Err(SecurityError::BlockedContent(format!(
            "Rejected extreme/invalid image dimensions ({w}x{h})"
        )));
    }

    match ext_lower {
        "jpg" | "jpeg" => {
            let out_path = clean_dir.join(format!("{stem}.jpg"));
            let rgb = img.to_rgb8();
            let file = File::create(&out_path)?;
            let mut writer = BufWriter::new(file);
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut writer, 95);
            enc.encode_image(&rgb).map_err(|e| {
                SecurityError::SanitizeFailed(format!("Clean JPEG pixel re-encode failed: {e}"))
            })?;
            Ok((
                out_path,
                "jpg".into(),
                format!("Raw pixel re-encode ({w}x{h} JPEG Q95) — EXIF/ICC/polyglots destroyed"),
            ))
        }
        "png" => {
            let out_path = clean_dir.join(format!("{stem}.png"));
            let rgba = img.to_rgba8();
            rgba.save_with_format(&out_path, image::ImageFormat::Png)
                .map_err(|e| {
                    SecurityError::SanitizeFailed(format!("Clean PNG pixel re-encode failed: {e}"))
                })?;
            Ok((
                out_path,
                "png".into(),
                format!("Raw pixel re-encode ({w}x{h} PNG) — metadata/polyglots destroyed"),
            ))
        }
        "bmp" => {
            let out_path = clean_dir.join(format!("{stem}.bmp"));
            let rgb = img.to_rgb8();
            rgb.save_with_format(&out_path, image::ImageFormat::Bmp)
                .map_err(|e| {
                    SecurityError::SanitizeFailed(format!("Clean BMP pixel re-encode failed: {e}"))
                })?;
            Ok((
                out_path,
                "bmp".into(),
                format!("Raw pixel re-encode ({w}x{h} BMP) — headers rebuilt cleanly"),
            ))
        }
        // WebP or any other decoded static image -> clean lossless WebP (or PNG fallback)
        _ => {
            let out_path = clean_dir.join(format!("{stem}.png"));
            let rgba = img.to_rgba8();
            rgba.save_with_format(&out_path, image::ImageFormat::Png)
                .map_err(|e| {
                    SecurityError::SanitizeFailed(format!("Clean PNG pixel re-encode failed: {e}"))
                })?;
            Ok((
                out_path,
                "png".into(),
                format!("Raw pixel re-encode ({w}x{h} lossless PNG) — metadata/polyglots destroyed"),
            ))
        }
    }
}

async fn sanitize_via_ffmpeg_gif_or_copy(
    tools: &ToolSuite,
    input: &Path,
    clean_dir: &Path,
    stem: &str,
    ext_lower: &str,
    mode: DownloadMode,
    enable_ffmpeg_sanitize: bool,
    verify_hash: bool,
) -> Result<(PathBuf, String, String), SecurityError> {
    if !enable_ffmpeg_sanitize {
        let out_path = clean_dir.join(format!("{stem}.{ext_lower}"));
        std::fs::copy(input, &out_path)?;
        return Ok((
            out_path,
            ext_lower.to_string(),
            "Animated image copied (sanitization disabled by user)".into(),
        ));
    }

    if verify_hash {
        tools.verify_tool("ffmpeg.exe", &tools.ffmpeg)?;
    }

    let target_ext = if mode == DownloadMode::VideoMp4 {
        "mp4"
    } else {
        "gif"
    };
    let out_path = clean_dir.join(format!("{stem}.{target_ext}"));

    if target_ext == "mp4" {
        run_ffmpeg(
            &tools.ffmpeg,
            &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
            input,
            &[
                "-an",
                "-dn",
                "-sn",
                "-map_metadata",
                "-1",
                "-movflags",
                "+faststart",
                "-pix_fmt",
                "yuv420p",
                "-vf",
                "scale=trunc(iw/2)*2:trunc(ih/2)*2",
            ],
            &out_path,
        )
        .await?;
    } else {
        run_ffmpeg(
            &tools.ffmpeg,
            &["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"],
            input,
            &["-an", "-dn", "-sn", "-map_metadata", "-1"],
            &out_path,
        )
        .await?;
    }

    Ok((
        out_path,
        target_ext.to_string(),
        format!("Animated media re-encoded cleanly to metadata-free .{target_ext}"),
    ))
}

async fn run_ffmpeg(
    ffmpeg_exe: &Path,
    pre_input_args: &[&str],
    input: &Path,
    post_input_args: &[&str],
    output: &Path,
) -> Result<(), SecurityError> {
    // `-protocol_whitelist file` blocks malicious crafted media files from triggering FFmpeg SSRF/network CVEs (0ms cost!)
    let out = hardened_command(ffmpeg_exe)
        .args(["-protocol_whitelist", "file"])
        .args(pre_input_args)
        .arg(input)
        .args(post_input_args)
        .arg(output)
        .output()
        .await?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(SecurityError::SanitizeFailed(format!(
            "FFmpeg sanitization failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

fn is_webp_animated(path: &Path) -> bool {
    use std::io::Read;
    if let Ok(mut f) = File::open(path) {
        let mut buf = [0u8; 64];
        if let Ok(n) = f.read(&mut buf) {
            return buf[..n].windows(4).any(|w| w == b"ANIM");
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgba, RgbaImage};
    use uuid::Uuid;

    #[test]
    fn pixel_reencode_destroys_appended_trailing_bytes() {
        let dir = std::env::temp_dir().join(format!("aegisdl_imgtest_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("dirty.png");
        let clean = dir.join("clean");
        std::fs::create_dir_all(&clean).unwrap();

        // Create a valid 8x8 PNG, then append junk metadata bytes after IEND
        let mut img = RgbaImage::new(8, 8);
        for p in img.pixels_mut() {
            *p = Rgba([30, 80, 120, 255]);
        }
        img.save(&src).unwrap();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&src).unwrap();
            f.write_all(b"SECRET_TRAILING_MARKER_PAYLOAD").unwrap();
        }

        let (out_path, ext, _) =
            reencode_static_image_pixels(&src, &clean, "sanitized", "png").unwrap();
        assert_eq!(ext, "png");
        let cleaned_bytes = std::fs::read(&out_path).unwrap();
        assert!(
            !cleaned_bytes
                .windows(b"SECRET_TRAILING_MARKER_PAYLOAD".len())
                .any(|w| w == b"SECRET_TRAILING_MARKER_PAYLOAD"),
            "Trailing payload MUST NOT survive pixel-level re-encoding!"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
