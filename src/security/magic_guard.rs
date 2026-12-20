use crate::security::filename_guard::MediaKind;
use crate::security::SecurityError;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const HEADER_SCAN_BYTES: usize = 4096;
const TAIL_SCAN_BYTES: usize = 4096;

/// Verifies a quarantined file's actual binary header (Magic Bytes) matches its claimed extension,
/// AND actively rejects executables (PE/ELF/Mach-O), scripts, HTML/SVG/XML, archives, LNK, OLE/MSI,
/// and appended polyglot payloads!
pub fn verify_magic_bytes(path: &Path, claimed_ext: &str) -> Result<MediaKind, SecurityError> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    let file_len = meta.len();
    if file_len < 12 {
        return Err(SecurityError::BlockedContent(
            "File is empty or too small to be valid media (<12 bytes)".into(),
        ));
    }

    let mut header = vec![0u8; HEADER_SCAN_BYTES.min(file_len as usize)];
    file.read_exact(&mut header)?;

    // 1. ABSOLUTE DENYLIST: Reject any executable, script, archive, shortcut, document, or HTML/XML header
    if let Some(threat) = detect_dangerous_header(&header) {
        return Err(SecurityError::BlockedContent(format!(
            "CRITICAL THREAT BLOCKED — file header is {threat}, NOT media!"
        )));
    }

    // 2. STRICT POSITIVE SIGNATURE CHECK matching the claimed extension
    let ext = claimed_ext.trim().trim_start_matches('.').to_ascii_lowercase();
    let kind = match ext.as_str() {
        "mp4" | "m4v" => {
            if is_isobmff(&header) {
                MediaKind::Video
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid MP4/ISOBMFF signature".into()));
            }
        }
        "mov" => {
            if is_isobmff(&header) || is_quicktime_mov(&header) {
                MediaKind::Video
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid MOV signature".into()));
            }
        }
        "mkv" | "webm" => {
            if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
                MediaKind::Video
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid EBML (MKV/WebM) signature".into()));
            }
        }
        "m4a" => {
            if is_isobmff(&header) {
                MediaKind::Audio
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid M4A signature".into()));
            }
        }
        "mp3" => {
            if header.starts_with(b"ID3") || is_mpeg_audio_sync(&header) {
                MediaKind::Audio
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid MP3/ID3 signature".into()));
            }
        }
        "flac" => {
            if header.starts_with(b"fLaC") {
                MediaKind::Audio
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid FLAC signature".into()));
            }
        }
        "wav" => {
            if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WAVE" {
                MediaKind::Audio
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid WAV signature".into()));
            }
        }
        "ogg" | "opus" => {
            if header.starts_with(b"OggS") {
                MediaKind::Audio
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid Ogg/Opus signature".into()));
            }
        }
        "aac" => {
            if is_adts_aac(&header) || is_isobmff(&header) {
                MediaKind::Audio
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid AAC signature".into()));
            }
        }
        "jpg" | "jpeg" => {
            if header.starts_with(&[0xFF, 0xD8, 0xFF]) {
                MediaKind::Image
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid JPEG signature".into()));
            }
        }
        "png" => {
            if header.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
                MediaKind::Image
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid PNG signature".into()));
            }
        }
        "webp" => {
            if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WEBP" {
                MediaKind::Image
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid WebP signature".into()));
            }
        }
        "gif" => {
            if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
                MediaKind::AnimatedImage
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid GIF signature".into()));
            }
        }
        "avif" => {
            if is_isobmff(&header) {
                MediaKind::Image
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid AVIF signature".into()));
            }
        }
        "bmp" => {
            // Note: BMP starts with 'BM', never 'MZ'
            if header.starts_with(b"BM") {
                MediaKind::Image
            } else {
                return Err(SecurityError::BlockedContent("Header does not match valid BMP signature".into()));
            }
        }
        other => {
            return Err(SecurityError::BlockedFilename(format!(
                "Unsupported extension '.{other}' in magic verification"
            )));
        }
    };

    // 3. POLYGLOT TAIL CHECK for images (detects ZIP/PE/script payloads appended after PNG IEND / JPEG EOI!)
    if matches!(kind, MediaKind::Image | MediaKind::AnimatedImage) && file_len > 64 {
        let tail_len = TAIL_SCAN_BYTES.min(file_len as usize);
        file.seek(SeekFrom::End(-(tail_len as i64)))?;
        let mut tail = vec![0u8; tail_len];
        file.read_exact(&mut tail)?;
        if let Some(poly) = detect_image_polyglot_payload(&tail) {
            return Err(SecurityError::BlockedContent(format!(
                "POLYGLOT PAYLOAD BLOCKED inside image tail: {poly}"
            )));
        }
    }

    Ok(kind)
}

fn detect_dangerous_header(buf: &[u8]) -> Option<&'static str> {
    if buf.starts_with(b"MZ") {
        return Some("Windows PE Executable (EXE/DLL)");
    }
    if buf.starts_with(&[0x7F, b'E', b'L', b'F']) {
        return Some("Linux ELF Executable");
    }
    if buf.len() >= 4
        && matches!(
            &buf[0..4],
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
        )
    {
        return Some("Mach-O / Java Class Executable");
    }
    if buf.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || buf.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || buf.starts_with(&[0x50, 0x4B, 0x07, 0x08])
    {
        return Some("ZIP / JAR / APK / Office Archive");
    }
    if buf.starts_with(b"Rar!") {
        return Some("RAR Archive");
    }
    if buf.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some("7-Zip Archive");
    }
    if buf.starts_with(&[0x1F, 0x8B]) {
        return Some("GZIP Archive");
    }
    if buf.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return Some("Windows Shortcut (.LNK)");
    }
    if buf.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Some("MSI / OLE Macro Document");
    }
    if buf.starts_with(b"%PDF-") {
        return Some("PDF Document");
    }
    if buf.starts_with(b"#!") {
        return Some("Shell/Script Shebang");
    }

    // Trim leading UTF-8 BOM & ASCII whitespace to catch HTML/SVG/JS/PHP error/malware pages
    let trimmed = trim_leading_ws_and_bom(buf);
    let prefix_lower: Vec<u8> = trimmed.iter().take(64).map(|b| b.to_ascii_lowercase()).collect();
    if prefix_lower.starts_with(b"<!doctype")
        || prefix_lower.starts_with(b"<html")
        || prefix_lower.starts_with(b"<script")
        || prefix_lower.starts_with(b"<svg")
        || prefix_lower.starts_with(b"<?xml")
        || prefix_lower.starts_with(b"<?php")
        || prefix_lower.starts_with(b"@echo")
        || prefix_lower.starts_with(b"powershell")
    {
        return Some("HTML / SVG / Script Payload");
    }
    None
}

fn trim_leading_ws_and_bom(mut buf: &[u8]) -> &[u8] {
    if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
        buf = &buf[3..];
    }
    while let Some((&first, rest)) = buf.split_first() {
        if first.is_ascii_whitespace() {
            buf = rest;
        } else {
            break;
        }
    }
    buf
}

fn detect_image_polyglot_payload(tail: &[u8]) -> Option<&'static str> {
    // Check for ZIP EOCD + local header or embedded script tags or DOS stub appended to images
    if contains_subslice(tail, b"PK\x03\x04") && contains_subslice(tail, b"PK\x05\x06") {
        return Some("Embedded ZIP polyglot archive");
    }
    if contains_subslice(tail, b"This program cannot be run in DOS mode") {
        return Some("Embedded Windows PE executable stub");
    }
    let lower: Vec<u8> = tail.iter().map(|b| b.to_ascii_lowercase()).collect();
    if contains_subslice(&lower, b"<script") || contains_subslice(&lower, b"<?php") {
        return Some("Embedded script/PHP polyglot payload");
    }
    None
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_isobmff(buf: &[u8]) -> bool {
    buf.len() >= 12 && &buf[4..8] == b"ftyp"
}

fn is_quicktime_mov(buf: &[u8]) -> bool {
    buf.len() >= 8 && matches!(&buf[4..8], b"moov" | b"mdat" | b"wide" | b"free" | b"pnot")
}

fn is_mpeg_audio_sync(buf: &[u8]) -> bool {
    buf.len() >= 2 && buf[0] == 0xFF && (buf[1] & 0xE0) == 0xE0
}

fn is_adts_aac(buf: &[u8]) -> bool {
    buf.len() >= 2 && buf[0] == 0xFF && (buf[1] == 0xF1 || buf[1] == 0xF9)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn blocks_exe_masquerading_as_mp4() {
        let p = std::env::temp_dir().join("aegisdl_test_fake.mp4");
        let mut f = File::create(&p).unwrap();
        f.write_all(b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode").unwrap();
        assert!(verify_magic_bytes(&p, "mp4").is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn blocks_html_page_masquerading_as_mp4() {
        let p = std::env::temp_dir().join("aegisdl_test_html.mp4");
        let mut f = File::create(&p).unwrap();
        f.write_all(b"  <!DOCTYPE html><html><script>evil()</script></html>").unwrap();
        assert!(verify_magic_bytes(&p, "mp4").is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn blocks_png_with_appended_zip_polyglot() {
        let p = std::env::temp_dir().join("aegisdl_test_poly.png");
        let mut f = File::create(&p).unwrap();
        let mut data = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        data.extend_from_slice(&[0u8; 64]);
        data.extend_from_slice(b"PK\x03\x04fakezippayloadPK\x05\x06\x00\x00");
        f.write_all(&data).unwrap();
        assert!(verify_magic_bytes(&p, "png").is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn accepts_valid_mp4_header() {
        let p = std::env::temp_dir().join("aegisdl_test_ok.mp4");
        let mut f = File::create(&p).unwrap();
        f.write_all(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41").unwrap();
        assert_eq!(verify_magic_bytes(&p, "mp4").unwrap(), MediaKind::Video);
        let _ = std::fs::remove_file(&p);
    }
}
