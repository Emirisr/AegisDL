use crate::security::SecurityError;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Video,
    Audio,
    Image,
    AnimatedImage,
}

const ALLOWED_VIDEO: &[&str] = &["mp4", "mkv", "webm", "mov", "m4v"];
const ALLOWED_AUDIO: &[&str] = &["mp3", "m4a", "flac", "wav", "opus", "ogg", "aac"];
const ALLOWED_IMAGE: &[&str] = &["jpg", "jpeg", "png", "webp", "avif", "bmp"];
const ALLOWED_ANIMATED: &[&str] = &["gif"];

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub fn classify_allowed_extension(ext: &str) -> Result<MediaKind, SecurityError> {
    let lower = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    if ALLOWED_VIDEO.contains(&lower.as_str()) {
        return Ok(MediaKind::Video);
    }
    if ALLOWED_AUDIO.contains(&lower.as_str()) {
        return Ok(MediaKind::Audio);
    }
    if ALLOWED_IMAGE.contains(&lower.as_str()) {
        return Ok(MediaKind::Image);
    }
    if ALLOWED_ANIMATED.contains(&lower.as_str()) {
        return Ok(MediaKind::AnimatedImage);
    }
    Err(SecurityError::BlockedFilename(format!(
        "Extension '.{lower}' is NOT in the strict media allowlist"
    )))
}

/// Sanitizes an untrusted filename into a safe Windows filename guaranteed to have:
/// - ZERO path traversal (`..`, `/`, `\`)
/// - ZERO Unicode BiDi/RLO spoofing (`U+202E` etc.)
/// - ZERO NTFS ADS colons (`:`)
/// - ZERO Windows reserved device names (`CON`, `NUL`, etc.)
/// - ONLY strictly allowlisted media extensions (never `.exe`, `.bat`, `.ps1`, `.svg`, `.html`, `.lnk`!)
pub fn sanitize_filename(raw_name: &str, forced_ext: Option<&str>) -> Result<(String, MediaKind), SecurityError> {
    // Strip path components first (keep only basename)
    let base = raw_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("media");

    // Strip all BiDi / RLO / control characters
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{061C}'
                        | '\u{FEFF}'
                )
        })
        .collect();

    let (raw_stem, raw_ext) = match cleaned.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, e),
        _ => (cleaned.as_str(), ""),
    };

    let ext = forced_ext.unwrap_or(raw_ext).trim().trim_start_matches('.').to_ascii_lowercase();
    let kind = classify_allowed_extension(&ext)?;

    // Sanitize stem: replace illegal Windows chars + dots (eliminates double-extension confusion like `a.exe.mp4`!)
    let mut safe_stem: String = raw_stem
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '.' => '_',
            _ => c,
        })
        .collect();

    safe_stem = safe_stem.trim().trim_matches(['.', ' ', '_']).to_string();
    if safe_stem.is_empty() {
        safe_stem = "media".to_string();
    }

    // Truncate stem safely on char boundaries to max 100 chars
    if safe_stem.chars().count() > 100 {
        safe_stem = safe_stem.chars().take(100).collect();
        safe_stem = safe_stem.trim_end_matches(['.', ' ', '_']).to_string();
    }

    // Prevent Windows reserved device filenames
    let upper = safe_stem.to_ascii_uppercase();
    if WINDOWS_RESERVED.contains(&upper.as_str()) {
        safe_stem = format!("safe_{safe_stem}");
    }

    Ok((format!("{safe_stem}.{ext}"), kind))
}

/// Generates a collision-free output path guaranteed to stay strictly inside `dest_dir`.
pub fn resolve_unique_safe_path(dest_dir: &Path, safe_filename: &str) -> Result<PathBuf, SecurityError> {
    if safe_filename.contains(['/', '\\', ':']) || safe_filename.contains("..") {
        return Err(SecurityError::BlockedFilename(
            "Path traversal detected in final filename".into(),
        ));
    }

    let candidate = dest_dir.join(safe_filename);
    if !candidate.exists() {
        return Ok(candidate);
    }

    let (stem, ext) = safe_filename
        .rsplit_once('.')
        .ok_or_else(|| SecurityError::BlockedFilename("Missing extension".into()))?;

    for idx in 1..=9999u32 {
        let numbered = dest_dir.join(format!("{stem}_{idx}.{ext}"));
        if !numbered.exists() {
            return Ok(numbered);
        }
    }
    Err(SecurityError::QuarantineViolation(
        "Too many filename collisions in target directory".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_executables_scripts_and_svg() {
        assert!(sanitize_filename("movie.exe", None).is_err());
        assert!(sanitize_filename("movie.mp4.exe", None).is_err());
        assert!(sanitize_filename("payload.ps1", None).is_err());
        assert!(sanitize_filename("payload.bat", None).is_err());
        assert!(sanitize_filename("vector.svg", None).is_err());
        assert!(sanitize_filename("page.html", None).is_err());
        assert!(sanitize_filename("shortcut.lnk", None).is_err());
        assert!(sanitize_filename("archive.zip", None).is_err());
    }

    #[test]
    fn neutralizes_rlo_traversal_and_reserved_names() {
        // Classic RLO spoofing: `video\u{202E}4pm.exe` -> blocked because actual ext is exe!
        assert!(sanitize_filename("video\u{202E}4pm.exe", None).is_err());
        // Path traversal + NTFS ADS + double extension neutralized
        let (name, kind) = sanitize_filename("../../evil:stream.exe.mp4", None).unwrap();
        assert_eq!(kind, MediaKind::Video);
        assert_eq!(name, "evil_stream_exe.mp4");
        // Windows reserved device name neutralized
        let (con_name, _) = sanitize_filename("CON.mp4", None).unwrap();
        assert_eq!(con_name, "safe_CON.mp4");
    }
}
