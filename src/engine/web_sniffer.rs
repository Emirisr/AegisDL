use crate::engine::direct_dl::{build_hardened_http_client, get_with_ssrf_redirects};
use crate::engine::{ProbedItem, ProbedKind, ProbedMedia};
use crate::security::url_guard::validate_url_syntax;
use crate::security::SecurityError;
use regex::Regex;
use scraper::{Html, Selector};
use std::collections::HashSet;
use std::sync::OnceLock;
use url::Url;

const MAX_HTML_BYTES: usize = 4 * 1024 * 1024; // 4 MB HTML safety cap

fn media_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)https?://[^\s"'<>\\)\]]+\.(?:m3u8|mpd|mp4|webm|mov|m4v|mp3|m4a|flac|wav|ogg|gif|jpg|jpeg|png|webp)(?:\?[^\s"'<>\\)\]]*)?"#,
        )
        .expect("valid media regex")
    })
}

/// Tier 3: Zero-JS, read-only generic webpage media sniffer.
/// Safely inspects ANY public website (municipal portals like erzurum.bel.tr, news, blogs, embedded players)
/// without executing JavaScript, popups, or ad scripts!
/// Detects CAPTCHA/anti-bot gates cleanly and refuses to bypass them.
pub async fn sniff_webpage_media(raw_url: &str) -> Result<ProbedMedia, SecurityError> {
    let client = build_hardened_http_client()?;
    let (mut resp, final_url) = get_with_ssrf_redirects(&client, raw_url, None).await?;

    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    // If the URL itself points directly to a media file, return it as a single probed item!
    if let Some(ext) =
        crate::engine::direct_dl::extension_from_media_content_type(content_type.split(';').next().unwrap_or("").trim())
    {
        let kind = match ext.as_str() {
            "mp4" | "webm" | "mov" | "mkv" | "m4v" => ProbedKind::Video,
            "mp3" | "m4a" | "flac" | "wav" | "ogg" | "opus" | "aac" => ProbedKind::Audio,
            "gif" => ProbedKind::AnimatedImage,
            _ => ProbedKind::Image,
        };
        let label = final_url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|s| !s.is_empty())
            .unwrap_or("Direct Media")
            .to_string();
        return Ok(ProbedMedia {
            source_url: final_url.to_string(),
            title: label.clone(),
            extractor: "Direct HTTP Media".into(),
            items: vec![ProbedItem {
                title: label,
                url: final_url.to_string(),
                kind,
                ext_hint: Some(ext),
                selected: true,
            }],
        });
    }

    // Stream HTML up to MAX_HTML_BYTES
    let mut bytes = Vec::with_capacity(64 * 1024);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SecurityError::BlockedUrl(format!("Failed reading webpage: {e}")))?
    {
        if bytes.len() + chunk.len() > MAX_HTML_BYTES {
            bytes.extend_from_slice(&chunk[..MAX_HTML_BYTES.saturating_sub(bytes.len())]);
            break;
        }
        bytes.extend_from_slice(&chunk);
    }

    let html_str = String::from_utf8_lossy(&bytes);

    // Detect anti-bot / CAPTCHA gates cleanly and STOP without bypassing!
    if looks_like_captcha_or_bot_gate(&html_str) {
        return Err(SecurityError::BlockedUrl(
            "Target website is gated by a CAPTCHA or anti-bot verification page. AegisDL does not bypass anti-bot protections."
                .into(),
        ));
    }

    let doc = Html::parse_document(&html_str);
    let title = Selector::parse("title")
        .ok()
        .and_then(|sel| doc.select(&sel).next())
        .map(|el| el.text().collect::<String>().trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| final_url.host_str().unwrap_or("Webpage").to_string());

    let mut seen: HashSet<String> = HashSet::new();
    let mut items: Vec<ProbedItem> = Vec::new();

    let mut push_candidate = |raw_candidate: &str, preferred_kind: Option<ProbedKind>, label_hint: Option<&str>| {
        let cleaned = raw_candidate.trim().replace("&amp;", "&");
        if cleaned.is_empty()
            || cleaned.starts_with("data:")
            || cleaned.starts_with("blob:")
            || cleaned.starts_with("javascript:")
        {
            return;
        }
        let Ok(resolved) = final_url.join(&cleaned) else {
            return;
        };
        let url_str = resolved.to_string();
        if validate_url_syntax(&url_str).is_err() {
            return;
        }
        let lower = url_str.to_ascii_lowercase();
        // Skip SVG (XSS vector!), favicons, tiny tracking pixels, css/js
        if lower.contains(".svg")
            || lower.contains("favicon")
            || lower.contains("spacer.")
            || lower.contains("1x1")
            || lower.contains("/ads/")
            || lower.ends_with(".js")
            || lower.ends_with(".css")
        {
            return;
        }
        if !seen.insert(url_str.clone()) {
            return;
        }

        let (kind, ext_hint) = infer_kind_and_ext(&resolved, preferred_kind);
        let fallback_name = resolved
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|s| !s.is_empty())
            .unwrap_or("media")
            .to_string();
        let item_title = label_hint
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(72).collect::<String>())
            .unwrap_or(fallback_name);

        items.push(ProbedItem {
            title: item_title,
            url: url_str,
            kind,
            ext_hint,
            selected: true,
        });
    };

    // 1) OpenGraph / Twitter video & image metadata
    if let Ok(sel) = Selector::parse("meta[property], meta[name]") {
        for el in doc.select(&sel) {
            let prop = el
                .value()
                .attr("property")
                .or_else(|| el.value().attr("name"))
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some(content) = el.value().attr("content") {
                if prop.starts_with("og:video") || prop == "twitter:player:stream" {
                    push_candidate(content, Some(ProbedKind::Video), Some("Featured Video"));
                } else if prop == "og:audio" {
                    push_candidate(content, Some(ProbedKind::Audio), Some("Featured Audio"));
                } else if prop == "og:image" || prop == "twitter:image" {
                    push_candidate(content, Some(ProbedKind::Image), Some("Featured Image"));
                }
            }
        }
    }

    // 2) <video>, <audio>, <source> tags
    if let Ok(sel) = Selector::parse("video, video source") {
        for el in doc.select(&sel) {
            for attr in ["src", "data-src"] {
                if let Some(src) = el.value().attr(attr) {
                    push_candidate(src, Some(ProbedKind::Video), None);
                }
            }
        }
    }
    if let Ok(sel) = Selector::parse("audio, audio source") {
        for el in doc.select(&sel) {
            for attr in ["src", "data-src"] {
                if let Some(src) = el.value().attr(attr) {
                    push_candidate(src, Some(ProbedKind::Audio), None);
                }
            }
        }
    }

    // 3) Direct media links in <a href>
    if let Ok(sel) = Selector::parse("a[href]") {
        for el in doc.select(&sel) {
            if let Some(href) = el.value().attr("href")
                && looks_like_media_href(href)
            {
                let text = el.text().collect::<String>();
                push_candidate(href, None, Some(&text));
            }
        }
    }

    // 4) Inline stream/video/media URLs in raw HTML/JSON-LD (catches .m3u8, .mpd, .mp4 inside players!)
    for m in media_url_regex().find_iter(&html_str) {
        let candidate = m.as_str().replace("\\/", "/");
        push_candidate(&candidate, None, None);
    }

    // 5) <img> tags (including lazy-loaded data-src and highest-res srcset!)
    if let Ok(sel) = Selector::parse("img") {
        for el in doc.select(&sel) {
            let alt = el.value().attr("alt");
            if let Some(srcset) = el.value().attr("srcset")
                && let Some(best) = pick_largest_srcset(srcset)
            {
                push_candidate(&best, Some(ProbedKind::Image), alt);
                continue;
            }
            for attr in ["data-original", "data-src", "src"] {
                if let Some(src) = el.value().attr(attr) {
                    push_candidate(src, Some(ProbedKind::Image), alt);
                    break;
                }
            }
        }
    }

    // Sort: Streams & Videos first, then Audio, then Animated GIFs, then Images
    items.sort_by_key(|item| match item.kind {
        ProbedKind::Stream => 0,
        ProbedKind::Video => 1,
        ProbedKind::Audio => 2,
        ProbedKind::AnimatedImage => 3,
        ProbedKind::Image => 4,
    });

    // Cap list to keep UI snappy
    items.truncate(120);

    // Smart default selection: if videos/streams were found, pre-select videos/streams so user doesn't accidentally grab 40 page thumbnails
    let has_av = items
        .iter()
        .any(|i| matches!(i.kind, ProbedKind::Stream | ProbedKind::Video | ProbedKind::Audio));
    if has_av {
        for item in &mut items {
            item.selected = matches!(
                item.kind,
                ProbedKind::Stream | ProbedKind::Video | ProbedKind::Audio
            );
        }
    }

    Ok(ProbedMedia {
        source_url: final_url.to_string(),
        title,
        extractor: "Web Sniffer (Zero-JS)".into(),
        items,
    })
}

fn looks_like_captcha_or_bot_gate(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let has_cf_challenge = lower.contains("cf-turnstile")
        || lower.contains("challenges.cloudflare.com")
        || (lower.contains("just a moment...") && lower.contains("_cf_chl_opt"));
    let has_captcha = lower.contains("g-recaptcha") && lower.contains("verify you are human");
    let has_hcaptcha = lower.contains("hcaptcha.com/1/api.js") && lower.contains("verify you are human");
    has_cf_challenge || has_captcha || has_hcaptcha
}

fn looks_like_media_href(href: &str) -> bool {
    let base = href.split(['?', '#']).next().unwrap_or(href).to_ascii_lowercase();
    [
        ".mp4", ".webm", ".mov", ".mkv", ".m4v", ".m3u8", ".mpd", ".mp3", ".m4a", ".flac", ".wav",
        ".ogg", ".gif", ".jpg", ".jpeg", ".png", ".webp",
    ]
    .iter()
    .any(|ext| base.ends_with(ext))
}

fn infer_kind_and_ext(url: &Url, preferred: Option<ProbedKind>) -> (ProbedKind, Option<String>) {
    let path_lower = url.path().to_ascii_lowercase();
    if path_lower.ends_with(".m3u8") {
        return (ProbedKind::Stream, Some("m3u8".into()));
    }
    if path_lower.ends_with(".mpd") {
        return (ProbedKind::Stream, Some("mpd".into()));
    }
    if let Some(ext) = path_lower.rsplit_once('.').map(|(_, e)| e) {
        match ext {
            "mp4" | "webm" | "mov" | "mkv" | "m4v" => {
                return (ProbedKind::Video, Some(ext.to_string()));
            }
            "mp3" | "m4a" | "flac" | "wav" | "ogg" | "opus" | "aac" => {
                return (ProbedKind::Audio, Some(ext.to_string()));
            }
            "gif" => return (ProbedKind::AnimatedImage, Some("gif".into())),
            "jpg" | "jpeg" | "png" | "webp" | "avif" | "bmp" => {
                return (ProbedKind::Image, Some(ext.to_string()));
            }
            _ => {}
        }
    }
    (preferred.unwrap_or(ProbedKind::Image), None)
}

fn pick_largest_srcset(srcset: &str) -> Option<String> {
    let mut best_url: Option<String> = None;
    let mut best_score: f32 = -1.0;

    for candidate in srcset.split(',') {
        let mut parts = candidate.split_whitespace();
        let Some(url) = parts.next() else {
            continue;
        };
        let score = match parts.next() {
            Some(desc) if desc.ends_with('w') => desc
                .trim_end_matches('w')
                .parse::<f32>()
                .unwrap_or(1.0),
            Some(desc) if desc.ends_with('x') => desc
                .trim_end_matches('x')
                .parse::<f32>()
                .map(|x| x * 1000.0)
                .unwrap_or(1.0),
            _ => 1.0,
        };
        if score >= best_score {
            best_score = score;
            best_url = Some(url.to_string());
        }
    }
    best_url
}
