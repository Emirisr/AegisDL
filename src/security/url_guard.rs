use crate::security::SecurityError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::net::lookup_host;
use url::{Host, Url};

const MAX_URL_LEN: usize = 4096;

/// Synchronous Layer-1 validation: enforces strictly http/https, bans control chars, credentials,
/// shell injection characters in host/scheme, and raw local/private IP literals.
pub fn validate_url_syntax(raw: &str) -> Result<Url, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SecurityError::BlockedUrl("Empty URL".into()));
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(SecurityError::BlockedUrl(format!(
            "URL exceeds maximum safe length ({MAX_URL_LEN} chars)"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '\0' || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(SecurityError::BlockedUrl(
            "URL contains forbidden control or BiDi spoofing characters".into(),
        ));
    }

    // Reject obvious CLI argument injection payloads that start with '-'
    if trimmed.starts_with('-') {
        return Err(SecurityError::BlockedUrl(
            "URL cannot start with '-' (argument injection blocked)".into(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| SecurityError::BlockedUrl(format!("Invalid URL syntax: {e}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SecurityError::BlockedUrl(format!(
                "Forbidden URL scheme '{other}://' (only http/https allowed)"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::BlockedUrl(
            "Embedded credentials in URL are forbidden".into(),
        ));
    }

    let host = parsed
        .host()
        .ok_or_else(|| SecurityError::BlockedUrl("URL is missing a host".into()))?;

    match host {
        Host::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower.ends_with(".lan")
                || lower.ends_with(".home.arpa")
            {
                return Err(SecurityError::BlockedUrl(format!(
                    "Local/internal hostname '{domain}' blocked (SSRF protection)"
                )));
            }
        }
        Host::Ipv4(v4) => {
            if !is_global_ipv4(v4) {
                return Err(SecurityError::BlockedUrl(format!(
                    "Non-public IPv4 address '{v4}' blocked (SSRF protection)"
                )));
            }
        }
        Host::Ipv6(v6) => {
            if !is_global_ipv6(v6) {
                return Err(SecurityError::BlockedUrl(format!(
                    "Non-public IPv6 address '{v6}' blocked (SSRF protection)"
                )));
            }
        }
    }

    Ok(parsed)
}

/// Full Layer-1 validation including live DNS resolution: rejects any hostname resolving to
/// loopback, private LAN, link-local (169.254.169.254 cloud metadata), CGNAT, or IPv4-mapped local IPs.
pub async fn validate_url_with_dns(raw: &str) -> Result<Url, SecurityError> {
    let parsed = validate_url_syntax(raw)?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| SecurityError::BlockedUrl("Missing host".into()))?;
    let port = parsed.port_or_known_default().unwrap_or(443);

    let addrs = lookup_host((host_str, port))
        .await
        .map_err(|e| SecurityError::BlockedUrl(format!("DNS lookup failed for '{host_str}': {e}")))?;

    let mut count = 0usize;
    for sock in addrs {
        count += 1;
        if !is_global_ip(sock.ip()) {
            return Err(SecurityError::BlockedUrl(format!(
                "Host '{host_str}' resolved to non-public IP {} (SSRF blocked)",
                sock.ip()
            )));
        }
    }
    if count == 0 {
        return Err(SecurityError::BlockedUrl(format!(
            "Host '{host_str}' did not resolve to any IP address"
        )));
    }
    Ok(parsed)
}

pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_ipv4(v4),
        IpAddr::V6(v6) => is_global_ipv6(v6),
    }
}

pub fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (this network)
    if o[0] == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC1918 private)
    if o[0] == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC6598 CGNAT)
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local / cloud metadata)
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC1918 private)
    if o[0] == 172 && (o[1] & 0xF0) == 16 {
        return false;
    }
    // 192.0.0.0/24, 192.0.2.0/24 (IETF/TEST-NET)
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return false;
    }
    // 192.168.0.0/16 (RFC1918 private)
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking), 198.51.100.0/24 (TEST-NET-2)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19 || (o[1] == 51 && o[2] == 100)) {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
    if o[0] >= 224 {
        return false;
    }
    true
}

pub fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    // Check IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) against IPv4 SSRF rules!
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    // fc00::/7 (Unique Local Address)
    if (seg0 & 0xFE00) == 0xFC00 {
        return false;
    }
    // fe80::/10 (Link-local)
    if (seg0 & 0xFFC0) == 0xFE80 {
        return false;
    }
    // 2001:db8::/32 (Documentation)
    if seg0 == 0x2001 && ip.segments()[1] == 0x0DB8 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_schemes_and_ssrf_ips() {
        assert!(validate_url_syntax("file:///C:/Windows/System32/cmd.exe").is_err());
        assert!(validate_url_syntax("javascript:alert(1)").is_err());
        assert!(validate_url_syntax("data:text/html,<script>alert(1)</script>").is_err());
        assert!(validate_url_syntax("--exec=calc.exe").is_err());
        assert!(validate_url_syntax("http://127.0.0.1/video.mp4").is_err());
        assert!(validate_url_syntax("http://localhost:8080/a.mp4").is_err());
        assert!(validate_url_syntax("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_url_syntax("http://192.168.1.1/cam.mp4").is_err());
        assert!(validate_url_syntax("http://10.0.0.5/internal.mp4").is_err());
        assert!(validate_url_syntax("http://[::1]/test.mp4").is_err());
        assert!(validate_url_syntax("http://[::ffff:127.0.0.1]/test.mp4").is_err());
        assert!(validate_url_syntax("https://user:pass@example.com/a.mp4").is_err());
        assert!(validate_url_syntax("https://example.com/a\n--exec").is_err());
    }

    #[test]
    fn allows_valid_public_media_urls() {
        assert!(validate_url_syntax("https://www.youtube.com/watch?v=dQw4w9WgXcQ").is_ok());
        assert!(validate_url_syntax("https://erzurum.bel.tr/haber/video.mp4").is_ok());
        assert!(validate_url_syntax("https://x.com/user/status/123456789").is_ok());
    }
}
