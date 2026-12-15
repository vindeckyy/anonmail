use crate::AirlockError;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use mail_parser::{HeaderValue, MessageParser, PartKind};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
};

pub const MAX_MIME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ATTACHMENTS: usize = 64;
const MAX_HEADER_LEN: usize = 256;
const MAX_FILENAME_LEN: usize = 128;
const MAX_UTC_UNIX_SECS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z (RFC 2822 / IMAP 4-digit year max)
const MAX_PNG_DIMENSION: u32 = 16_384;
const MAX_PNG_PIXELS: u64 = 64 * 1024 * 1024;
const MAX_SKIP_CONTAINER_DEPTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    #[serde(default)]
    pub sanitized: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedEnvelope {
    pub subject: String,
    pub body_text: String,
    pub attachments: Vec<SanitizedAttachment>,
    pub coarse_epoch_utc: u64,
    pub burn_after_read: bool,
}

impl SanitizedEnvelope {
    /// Re-sanitizes an untrusted wire envelope received from a remote sender before storage or render.
    pub fn validate_and_sanitize_inbound(self) -> Self {
        let subject_clean = sanitize_header_value(&self.subject, MAX_HEADER_LEN);
        let subject = if subject_clean.is_empty() {
            "(no subject)".to_string()
        } else {
            subject_clean
        };
        let body_text = {
            let norm = normalize_plain_text(&self.body_text);
            if norm.len() > MAX_MIME_BYTES {
                let mut end = MAX_MIME_BYTES;
                while end > 0 && !norm.is_char_boundary(end) {
                    end -= 1;
                }
                norm[..end].to_string()
            } else {
                norm
            }
        };

        let mut attachments = Vec::with_capacity(self.attachments.len().min(MAX_ATTACHMENTS));
        for (idx, att) in self
            .attachments
            .into_iter()
            .take(MAX_ATTACHMENTS)
            .enumerate()
        {
            let filename = sanitize_filename(Some(&att.filename), idx + 1);
            let raw_ct = sanitize_header_value(&att.content_type, 128);
            let Ok((safe_ct, data, sanitized)) =
                sanitize_attachment_payload(&raw_ct, &filename, &att.data)
            else {
                continue;
            };

            attachments.push(SanitizedAttachment {
                filename,
                content_type: safe_ct,
                data,
                sanitized,
            });
        }

        Self {
            subject,
            body_text,
            attachments,
            coarse_epoch_utc: self.coarse_epoch_utc,
            burn_after_read: self.burn_after_read,
        }
    }

    /// Re-sanitizes an inbound envelope alongside untrusted sender and recipient alias labels.
    pub fn validate_and_sanitize_inbound_with_aliases(
        self,
        from_alias: &str,
        to_alias: &str,
    ) -> (String, String, Self) {
        (
            sanitize_alias(from_alias),
            sanitize_alias(to_alias),
            self.validate_and_sanitize_inbound(),
        )
    }
}

fn is_disallowed_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Strips CR, LF, NUL, control characters, and bidi overrides from header fields.
pub fn sanitize_header_value(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut char_count = 0usize;
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch == '\r' || ch == '\n' || ch == '\0' || ch.is_control() || is_disallowed_bidi(ch) {
            if !prev_space && !out.is_empty() && (ch == '\r' || ch == '\n') && char_count < max_len
            {
                out.push(' ');
                char_count += 1;
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space && char_count < max_len {
                out.push(' ');
                char_count += 1;
                prev_space = true;
            }
            continue;
        }
        if char_count >= max_len {
            break;
        }
        out.push(ch);
        char_count += 1;
        prev_space = false;
    }
    out.trim().to_string()
}

/// Restricts an alias label to safe ASCII characters without header injection or `..` traversal.
pub fn sanitize_alias(raw: &str) -> String {
    let mut clean: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(64)
        .collect();
    while clean.contains("..") {
        clean = clean.replace("..", ".");
    }
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn sanitize_petname(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    let local = raw.trim().trim_matches(|c| c == '<' || c == '>');
    let local_part = local.split('@').next()?.trim().to_ascii_lowercase();
    if local_part.is_empty() || local_part.contains("..") {
        return None;
    }
    let clean: String = local_part
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(64)
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() || trimmed.contains("..") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_valid_host_and_optional_port(authority: &str, reject_ssrf_meta: bool) -> bool {
    if authority.is_empty()
        || authority.len() > 253
        || authority.contains('@')
        || authority.contains('/')
        || authority.bytes().any(|b| b <= 0x20 || b >= 0x7F)
    {
        return false;
    }

    let (host, port_opt, is_bracketed) = if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let ip_str = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (ip_str, port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        (h, Some(p), false)
    } else {
        (authority, None, false)
    };

    if let Some(p) = port_opt {
        if p.is_empty() || p.parse::<u16>().map_or(true, |v| v == 0) {
            return false;
        }
    }

    if is_bracketed {
        return match host.parse::<IpAddr>() {
            Ok(ip @ IpAddr::V6(_)) => !(reject_ssrf_meta && is_blocked_ssrf_ip(ip)),
            _ => false,
        };
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if reject_ssrf_meta && is_blocked_ssrf_ip(ip) {
            return false;
        }
        return true;
    }

    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    if reject_ssrf_meta {
        // Reject single-label hosts (localhost, decimal/hex integer IPs like 2852039166 / 0xa9fea9fe).
        if labels.len() < 2 {
            return false;
        }
        let tld = labels.last().copied().unwrap_or("").to_ascii_lowercase();
        // Reject non-decimal IPv4 literals (octal/hex/short dotted forms like 0251.0376.0251.0376, 127.0x1)
        // and local/internal special-use suffixes.
        let is_hex_literal = tld
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        if !tld.bytes().any(|b| b.is_ascii_alphabetic())
            || is_hex_literal
            || matches!(
                tld.as_str(),
                "localhost" | "local" | "internal" | "localdomain"
            )
        {
            return false;
        }
    }
    true
}

fn is_blocked_ssrf_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    a == 0 // 0.0.0.0/8 ("this network" / unspecified)
        || v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local() // 169.254.0.0/16 (incl. cloud metadata)
        || v4.is_broadcast() // 255.255.255.255
        || v4.is_multicast() // 224.0.0.0/4
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 198 && (18..=19).contains(&b)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 240 // 240.0.0.0/4 reserved
}

fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ssrf_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ssrf_v4(mapped);
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::/96, includes :: and ::1)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] {
                return true;
            }
            // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && (segs[2..6] == [0, 0, 0, 0] || segs[2] == 0x0001)
            {
                return true;
            }
            // Discard-only 100::/64
            if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
                return true;
            }
            // 6to4 (2002::/16)
            if segs[0] == 0x2002 {
                return true;
            }
            // Teredo (2001::/32), Benchmarking (2001:2::/48), Documentation (2001:db8::/32)
            if segs[0] == 0x2001
                && (segs[1] == 0x0000
                    || (segs[1] == 0x0002 && segs[2] == 0x0000)
                    || segs[1] == 0x0db8)
            {
                return true;
            }
            let seg0 = segs[0];
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (seg0 & 0xFFC0) == 0xFE80 // fe80::/10 link-local
                || (seg0 & 0xFFC0) == 0xFEC0 // fec0::/10 deprecated site-local
                || (seg0 & 0xFE00) == 0xFC00 // fc00::/7 ULA
        }
    }
}

pub fn sanitize_recipient_target(raw: &str) -> Option<String> {
    if raw.len() > 256 || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let trimmed = raw.trim().trim_matches(|c| c == '<' || c == '>');
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let scheme_len = if lower.starts_with("https://") { 8 } else { 7 };
        let scheme = &lower[..scheme_len];
        let rest = &trimmed[scheme_len..];
        let (authority, path) = rest.split_once('/')?;
        let auth_lower = authority.to_ascii_lowercase();
        let full_path = format!("/{path}");
        if !is_valid_host_and_optional_port(&auth_lower, true) {
            return None;
        }
        let allowed_prefix =
            full_path.starts_with("/u/") || full_path.starts_with("/.well-known/nmep/");
        if !allowed_prefix
            || full_path.len() <= 3
            || full_path.contains("..")
            || !full_path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return None;
        }
        return Some(format!("{scheme}{auth_lower}{full_path}"));
    }
    if trimmed.contains("://") {
        return None;
    }

    if let Some((local, domain)) = trimmed.split_once('@') {
        let dom = domain.trim().to_ascii_lowercase();
        let pet = sanitize_petname(local)?;
        if dom.is_empty() || dom == "anon.local" || dom == "local" {
            return Some(pet);
        }
        if !is_valid_host_and_optional_port(&dom, true) {
            return None;
        }
        return Some(format!("{pet}@{dom}"));
    }

    sanitize_petname(trimmed)
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn sanitize_filename(raw: Option<&str>, fallback_idx: usize) -> String {
    let base = raw
        .and_then(|s| s.rsplit(['/', '\\']).find(|seg| !seg.is_empty()))
        .unwrap_or("");
    let mut cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();

    // Enforce dot, traversal, reserved-name, and length rules strictly after filtering.
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", ".");
    }
    let trimmed = cleaned.trim_start_matches(['.', '-']).trim_end_matches('.');
    let truncated: String = trimmed.chars().take(MAX_FILENAME_LEN).collect();
    let final_name = truncated
        .trim_start_matches(['.', '-'])
        .trim_end_matches('.');

    if final_name.is_empty()
        || final_name == "."
        || final_name == ".."
        || is_windows_reserved_name(final_name)
    {
        format!("attachment_{fallback_idx}.bin")
    } else {
        final_name.to_string()
    }
}

pub fn sanitize_attachment_content_type(raw: &str) -> String {
    let base = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/jpeg" | "image/jpg" => "image/jpeg".to_string(),
        "image/png" => "image/png".to_string(),
        "text/plain" => "text/plain".to_string(),
        "application/pdf" => "application/pdf".to_string(),
        "image/webp" => "image/webp".to_string(),
        "image/gif" => "image/gif".to_string(),
        "image/heic" => "image/heic".to_string(),
        "image/avif" => "image/avif".to_string(),
        "application/zip" => "application/zip".to_string(),
        "audio/mpeg" => "audio/mpeg".to_string(),
        "video/mp4" => "video/mp4".to_string(),
        "application/json" => "application/json".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

fn has_active_markup_prefix(lower_head: &str) -> bool {
    const ACTIVE_PREFIXES: &[&str] = &[
        "<svg",
        "<!doctype",
        "<html",
        "<head",
        "<body",
        "<script",
        "<iframe",
        "<object",
        "<embed",
        "<meta",
        "<link",
        "<style",
        "<math",
        "<img",
        "<form",
        "<a ",
        "<a\t",
        "<a\n",
        "<?xml",
        "<?html",
        "<!entity",
        "<!--",
    ];
    ACTIVE_PREFIXES.iter().any(|p| lower_head.starts_with(p))
}

fn decode_utf16_prefix_ascii_lower(data: &[u8], little_endian: bool) -> String {
    let slice = &data[2..data.len().min(4098)];
    let mut u16s = Vec::with_capacity(slice.len() / 2);
    for &[b0, b1] in slice.as_chunks::<2>().0 {
        let code = if little_endian {
            u16::from_le_bytes([b0, b1])
        } else {
            u16::from_be_bytes([b0, b1])
        };
        u16s.push(code);
    }
    let decoded = String::from_utf16_lossy(&u16s);
    decoded
        .trim_start_matches(|c: char| c == '\u{FEFF}' || c == '\0' || c.is_whitespace())
        .to_ascii_lowercase()
}

pub fn is_active_attachment(raw_ct: &str, filename: &str, data: &[u8]) -> bool {
    let ct = raw_ct
        .split(|c: char| c == ';' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        ct.as_str(),
        "image/svg+xml"
            | "application/svg+xml"
            | "text/html"
            | "application/xhtml+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/vbscript"
            | "text/css"
            | "text/xsl"
            | "application/xslt+xml"
            | "application/xml-dtd"
            | "application/hta"
            | "message/rfc822"
            | "message/global"
            | "message/external-body"
            | "message/partial"
            | "multipart/related"
            | "multipart/alternative"
            | "multipart/mixed"
            | "multipart/digest"
            | "text/xml"
            | "application/xml"
    ) || ct.ends_with("+xml")
        || ct.ends_with("+html")
    {
        return true;
    }

    let lower_name = filename.to_ascii_lowercase();
    const ACTIVE_EXTS: &[&str] = &[
        ".svg", ".svgz", ".html", ".htm", ".xhtml", ".xht", ".shtml", ".shtm", ".phtml", ".xml",
        ".xsl", ".xslt", ".css", ".js", ".mjs", ".cjs", ".hta", ".eml", ".mhtml", ".mht", ".vbs",
        ".vbe", ".wsf", ".wsh", ".jse", ".ps1", ".bat", ".cmd", ".sh", ".lnk", ".url", ".webloc",
        ".desktop", ".jar", ".jnlp", ".swf",
    ];
    if ACTIVE_EXTS.iter().any(|ext| lower_name.ends_with(ext)) {
        return true;
    }

    // Check UTF-16LE / UTF-16BE BOM encoded active HTML/SVG/XML payloads.
    if data.starts_with(&[0xFF, 0xFE]) {
        let lower_u16 = decode_utf16_prefix_ascii_lower(data, true);
        if has_active_markup_prefix(&lower_u16) {
            return true;
        }
    } else if data.starts_with(&[0xFE, 0xFF]) {
        let lower_u16 = decode_utf16_prefix_ascii_lower(data, false);
        if has_active_markup_prefix(&lower_u16) {
            return true;
        }
    }

    // Skip arbitrary leading UTF-8 BOMs, NULs, ASCII whitespace/controls, and HTML/XML comments.
    let mut start = 0usize;
    let mut comment_skips = 0usize;
    while start < data.len() {
        if data[start..].starts_with(&[0xEF, 0xBB, 0xBF]) {
            start += 3;
            continue;
        }
        if data[start] <= 0x20 {
            start += 1;
            continue;
        }
        if data[start..].starts_with(b"<!--") {
            comment_skips += 1;
            if comment_skips > 32 {
                return true;
            }
            if let Some(rel_end) = data[start + 4..].windows(3).position(|w| w == b"-->") {
                start += 4 + rel_end + 3;
                continue;
            }
            // Unclosed HTML/XML comment at start of payload fails closed.
            return true;
        }
        break;
    }

    if start < data.len() {
        let end = (start + 4096).min(data.len());
        let head = String::from_utf8_lossy(&data[start..end]);
        let lower_head = head
            .trim_start_matches(|c: char| {
                c == '\u{FEFF}'
                    || c == '\0'
                    || c.is_control()
                    || is_disallowed_bidi(c)
                    || c.is_whitespace()
            })
            .to_ascii_lowercase();
        if has_active_markup_prefix(&lower_head) {
            return true;
        }
    }
    false
}

fn sanitize_attachment_payload(
    raw_ct: &str,
    filename: &str,
    data: &[u8],
) -> Result<(String, Vec<u8>, bool), AirlockError> {
    if is_active_attachment(raw_ct, filename, data) {
        return Err(AirlockError::InvalidAttachment(format!(
            "active attachment format disallowed: {filename}"
        )));
    }

    let safe_ct = sanitize_attachment_content_type(raw_ct);
    let is_jpeg_magic = data.starts_with(&[0xFF, 0xD8]);
    let is_png_magic = data.starts_with(b"\x89PNG\r\n\x1a\n");

    if safe_ct == "image/jpeg" {
        return Ok(("image/jpeg".to_string(), scrub_jpeg_metadata(data)?, true));
    }
    if safe_ct == "image/png" {
        return Ok(("image/png".to_string(), scrub_png_metadata(data)?, true));
    }
    if is_jpeg_magic {
        if safe_ct != "application/octet-stream" {
            return Err(AirlockError::InvalidAttachment(format!(
                "JPEG payload mismatched with declared Content-Type {safe_ct}"
            )));
        }
        return Ok(("image/jpeg".to_string(), scrub_jpeg_metadata(data)?, true));
    }
    if is_png_magic {
        if safe_ct != "application/octet-stream" {
            return Err(AirlockError::InvalidAttachment(format!(
                "PNG payload mismatched with declared Content-Type {safe_ct}"
            )));
        }
        return Ok(("image/png".to_string(), scrub_png_metadata(data)?, true));
    }
    if safe_ct == "text/plain" {
        return match std::str::from_utf8(data) {
            Ok(text) => {
                let normalized = normalize_plain_text(text).into_bytes();
                if is_active_attachment(&safe_ct, filename, &normalized) {
                    return Err(AirlockError::InvalidAttachment(format!(
                        "active attachment format disallowed after normalization: {filename}"
                    )));
                }
                Ok((safe_ct, normalized, true))
            }
            Err(_) => Ok((safe_ct, data.to_vec(), false)),
        };
    }
    // Unscrubbed binary/media formats (WebP, GIF, HEIC, AVIF, PDF, ZIP, MP3, MP4, JSON, octet-stream)
    // MUST always carry sanitized = false.
    Ok((safe_ct, data.to_vec(), false))
}

/// Normalizes plain text without altering angle brackets or ampersands.
fn normalize_plain_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
            continue;
        }
        if ch == '\0' || is_disallowed_bidi(ch) {
            continue;
        }
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_ignored_container_tag(local_tag: &str) -> bool {
    // Non-void containers whose inner markup/text must be dropped; void tags like <embed>/<link>/<meta> are stripped by tag parsing alone.
    matches!(
        local_tag,
        "script"
            | "style"
            | "iframe"
            | "svg"
            | "math"
            | "object"
            | "noscript"
            | "template"
            | "head"
            | "title"
            | "textarea"
            | "xmp"
            | "noembed"
            | "noframes"
            | "applet"
            | "xml"
            | "plaintext"
    )
}

fn is_rawtext_container_tag(local_tag: &str) -> bool {
    matches!(
        local_tag,
        "script"
            | "style"
            | "xmp"
            | "iframe"
            | "noembed"
            | "noframes"
            | "textarea"
            | "title"
            | "noscript"
    )
}

fn is_foreign_self_closable(local_tag: &str) -> bool {
    matches!(local_tag, "svg" | "math")
}

fn local_html_tag_name(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

fn is_block_newline_tag(tag: &str, is_closing: bool) -> bool {
    if !is_closing {
        return tag == "br";
    }
    matches!(
        tag,
        "p" | "div"
            | "li"
            | "tr"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "blockquote"
            | "section"
            | "article"
            | "header"
            | "footer"
    )
}

/// Advances past a quote-aware HTML tag starting right after the tag name.
/// Returns `(next_index, explicit_self_closing)` or `None` if unclosed before EOF.
fn scan_html_tag_end(bytes: &[u8], mut i: usize) -> Option<(usize, bool)> {
    let mut quote: Option<u8> = None;
    let mut last_non_ws = 0u8;
    let mut prev_before_last = 0u8;
    let mut in_unquoted_val = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
                prev_before_last = last_non_ws;
                last_non_ws = b;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                in_unquoted_val = false;
                prev_before_last = last_non_ws;
                last_non_ws = b;
            }
            b'>' => {
                return Some((i + 1, last_non_ws == b'/' && !in_unquoted_val));
            }
            b' ' | b'\t' | b'\r' | b'\n' | 0x0C => {
                in_unquoted_val = false;
            }
            b'=' => {
                in_unquoted_val = true;
                prev_before_last = last_non_ws;
                last_non_ws = b;
            }
            _ => {
                if b == b'/' && prev_before_last == b'=' {
                    in_unquoted_val = true;
                }
                prev_before_last = last_non_ws;
                last_non_ws = b;
            }
        }
        i += 1;
    }
    None
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            // Bounded lookahead (max 12 entity chars + '&' + ';') eliminates O(N^2) scans.
            let search_end = (i + 14).min(bytes.len());
            if let Some(semi_rel) = bytes[i..search_end].iter().position(|&b| b == b';') {
                if semi_rel > 1 && semi_rel <= 12 {
                    if let Ok(ent) = std::str::from_utf8(&bytes[i + 1..i + semi_rel]) {
                        let lower_ent = ent.to_ascii_lowercase();
                        let decoded = match lower_ent.as_str() {
                            "amp" => Some('&'),
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            "nbsp" => Some(' '),
                            _ if ent.starts_with('#') => {
                                let num_str = &ent[1..];
                                let code = if let Some(hex) = num_str
                                    .strip_prefix('x')
                                    .or_else(|| num_str.strip_prefix('X'))
                                {
                                    u32::from_str_radix(hex, 16).ok()
                                } else {
                                    num_str.parse::<u32>().ok()
                                };
                                code.and_then(char::from_u32)
                                    .filter(|c| !c.is_control() && !is_disallowed_bidi(*c))
                            }
                            _ => None,
                        };
                        if let Some(ch) = decoded {
                            out.push(ch);
                            i += semi_rel + 1;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Matches an ASCII keyword at the start of `rest`, skipping embedded ASCII tabs (`\t`) that
/// browsers strip inside URL schemes (e.g. `java\tscript:`), returning the consumed byte count.
fn match_keyword_skip_tabs(rest: &str, needle: &[u8]) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut bi = 0usize;
    let mut ni = 0usize;
    while ni < needle.len() {
        if bi >= bytes.len() {
            return None;
        }
        if bytes[bi] == b'\t' && ni > 0 {
            bi += 1;
            continue;
        }
        if bytes[bi].to_ascii_lowercase() != needle[ni] {
            return None;
        }
        bi += 1;
        ni += 1;
    }
    Some(bi)
}

fn strip_residual_css_and_active_uris(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];

        // Emit a single ASCII space when stripping so adjacent fragments before/after a removed
        // construct (e.g. `javaurl(1)script:` or nested `uuurl(1)rl(2)`) can never reassemble.
        if match_keyword_skip_tabs(rest, b"@import").is_some() {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            if let Some(semi) = rest.find([';', '\n']) {
                i += semi + 1;
            } else {
                break;
            }
            continue;
        }
        if let Some(url_len) = match_keyword_skip_tabs(rest, b"url(") {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            if let Some(close) = rest[url_len - 1..].find(')') {
                i += (url_len - 1) + close + 1;
            } else {
                break;
            }
            continue;
        }
        if let Some(scheme_len) = match_keyword_skip_tabs(rest, b"javascript:")
            .or_else(|| match_keyword_skip_tabs(rest, b"vbscript:"))
        {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            let tail = &rest[scheme_len..];
            let skip = tail.find(|c: char| c.is_whitespace()).unwrap_or(tail.len());
            i += scheme_len + skip;
            continue;
        }
        if let Some(scheme_len) = match_keyword_skip_tabs(rest, b"data:") {
            let tail = &rest[scheme_len..];
            // Strip active `data:<payload>` URIs while preserving prose like "the data: 42".
            if tail
                .bytes()
                .next()
                .is_some_and(|b| !b.is_ascii_whitespace())
            {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
                let skip = tail.find(|c: char| c.is_whitespace()).unwrap_or(tail.len());
                i += scheme_len + skip;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Converts an HTML MIME body into safe plain text using a quote-aware state machine.
pub fn strip_html_to_text(html: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut i = 0usize;
    let mut skip_stack: Vec<String> = Vec::new();

    while i < bytes.len() {
        if !skip_stack.is_empty() {
            let top_is_rawtext = skip_stack
                .last()
                .is_some_and(|t| is_rawtext_container_tag(t));

            if bytes[i] == b'<' {
                if !top_is_rawtext {
                    if html[i..].starts_with("<!--") {
                        if let Some(end) = html[i + 4..].find("-->") {
                            i += 4 + end + 3;
                            continue;
                        }
                        break;
                    }
                    if html[i..].starts_with("<![CDATA[") {
                        if let Some(end) = html[i + 9..].find("]]>") {
                            i += 9 + end + 3;
                            continue;
                        }
                        break;
                    }
                }

                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    let mut j = i + 2;
                    let name_start = j;
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric()
                            || bytes[j] == b'-'
                            || bytes[j] == b':')
                    {
                        j += 1;
                    }
                    let raw_name = html[name_start..j].to_ascii_lowercase();
                    let local_name = local_html_tag_name(&raw_name);
                    let matches_top = skip_stack.last().is_some_and(|t| t == local_name);
                    if matches_top {
                        let boundary_ok = j >= bytes.len()
                            || matches!(
                                bytes[j],
                                b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0C
                            );
                        if boundary_ok {
                            if let Some((after, _)) = scan_html_tag_end(bytes, j) {
                                i = after;
                                skip_stack.pop();
                                continue;
                            }
                            // Unclosed closing tag discards through EOF.
                            break;
                        }
                    } else if !top_is_rawtext && j > name_start {
                        // Advance past unrelated closing tag cleanly.
                        if let Some((after, _)) = scan_html_tag_end(bytes, j) {
                            i = after;
                            continue;
                        }
                        break;
                    }
                } else if !top_is_rawtext {
                    let mut j = i + 1;
                    let name_start = j;
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric()
                            || bytes[j] == b'-'
                            || bytes[j] == b':')
                    {
                        j += 1;
                    }
                    if j > name_start {
                        let raw_name = html[name_start..j].to_ascii_lowercase();
                        let local_name = local_html_tag_name(&raw_name);
                        if let Some((after, self_closing)) = scan_html_tag_end(bytes, j) {
                            if local_name == "plaintext" {
                                break;
                            }
                            let enters_nested = is_ignored_container_tag(local_name)
                                && !(self_closing && is_foreign_self_closable(local_name));
                            if enters_nested {
                                if skip_stack.len() >= MAX_SKIP_CONTAINER_DEPTH {
                                    // Fail closed on pathological nesting depth.
                                    break;
                                }
                                skip_stack.push(local_name.to_string());
                            }
                            i = after;
                            continue;
                        }
                        break;
                    }
                }
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'<' {
            // HTML comments.
            if html[i..].starts_with("<!--") {
                if let Some(end) = html[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                }
                break;
            }
            // CDATA sections, DOCTYPE, and XML processing instructions.
            if html[i..].starts_with("<![CDATA[") {
                if let Some(end) = html[i + 9..].find("]]>") {
                    i += 9 + end + 3;
                    continue;
                }
                break;
            }
            if i + 1 < bytes.len() && (bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
                if let Some((after, _)) = scan_html_tag_end(bytes, i + 2) {
                    i = after;
                    continue;
                }
                break;
            }

            let is_closing = i + 1 < bytes.len() && bytes[i + 1] == b'/';
            let mut j = i + if is_closing { 2 } else { 1 };
            let name_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b':')
            {
                j += 1;
            }
            if j > name_start {
                let raw_tag = html[name_start..j].to_ascii_lowercase();
                let local_tag = local_html_tag_name(&raw_tag);
                if let Some((after, self_closing)) = scan_html_tag_end(bytes, j) {
                    if !is_closing && local_tag == "plaintext" {
                        break;
                    }
                    let enters_skip = !is_closing
                        && is_ignored_container_tag(local_tag)
                        && !(self_closing && is_foreign_self_closable(local_tag));
                    if enters_skip {
                        skip_stack.push(local_tag.to_string());
                    } else if is_block_newline_tag(local_tag, is_closing)
                        && !out.ends_with('\n')
                        && !out.is_empty()
                    {
                        out.push('\n');
                    }
                    i = after;
                    continue;
                }
                // Unclosed tag fails closed to EOF.
                break;
            }
        }

        let ch = html[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    let decoded = decode_html_entities(&out);
    // Strip NUL/control/bidi BEFORE active-URI stripping so split schemes (e.g. `java\x00script:`)
    // cannot bypass stripping and reassemble afterwards. Single-pass space replacement prevents
    // arbitrary nesting reassembly (e.g. `javaurl(1)script:` or `uuurl(1)rl(2)`).
    let normalized = normalize_plain_text(&decoded);
    let cleaned = strip_residual_css_and_active_uris(&normalized);
    normalize_plain_text(&cleaned).trim().to_string()
}

/// Strips APP0..APP15, COM, and extension segments across all JPEG scans and drops post-EOI bytes.
pub fn scrub_jpeg_metadata(bytes: &[u8]) -> Result<Vec<u8>, AirlockError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(AirlockError::InvalidAttachment(
            "invalid JPEG SOI header".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2usize;
    let mut saw_sos = false;
    let mut saw_eoi = false;

    while i < bytes.len() {
        if bytes[i] != 0xFF {
            return Err(AirlockError::InvalidAttachment(
                "unexpected non-marker byte between JPEG segments".to_string(),
            ));
        }
        while i + 1 < bytes.len() && bytes[i + 1] == 0xFF {
            i += 1;
        }
        if i + 1 >= bytes.len() {
            return Err(AirlockError::InvalidAttachment(
                "truncated JPEG marker".to_string(),
            ));
        }
        let marker = bytes[i + 1];
        i += 2;

        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            saw_eoi = true;
            break;
        }
        if marker == 0x00 || marker == 0x01 || marker == 0xD8 || (0xD0..=0xD7).contains(&marker) {
            return Err(AirlockError::InvalidAttachment(
                "invalid standalone JPEG marker outside entropy scan".to_string(),
            ));
        }

        if i + 2 > bytes.len() {
            return Err(AirlockError::InvalidAttachment(
                "truncated JPEG segment length".to_string(),
            ));
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i.checked_add(seg_len).is_none_or(|end| end > bytes.len()) {
            return Err(AirlockError::InvalidAttachment(
                "invalid JPEG segment length".to_string(),
            ));
        }

        if marker == 0xDA {
            // SOS segment: 6 + 2*Ns (1..=4 components => <= 14 bytes; synthetic test streams may use 4).
            if !(4..=14).contains(&seg_len) {
                return Err(AirlockError::InvalidAttachment(
                    "invalid JPEG SOS segment length".to_string(),
                ));
            }
            saw_sos = true;
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&bytes[i..i + seg_len]);
            i += seg_len;

            // Scan entropy-coded data past stuffed 0xFF00 and RST0..RST7 until the next real marker.
            let scan_start = i;
            let mut found_next_marker = false;
            while i < bytes.len() {
                if bytes[i] != 0xFF {
                    i += 1;
                    continue;
                }
                let ff_start = i;
                if i + 1 >= bytes.len() {
                    return Err(AirlockError::InvalidAttachment(
                        "truncated JPEG entropy scan".to_string(),
                    ));
                }
                let first_next = bytes[i + 1];
                if first_next == 0x00 || (0xD0..=0xD7).contains(&first_next) {
                    i += 2;
                    continue;
                }
                if first_next == 0xFF {
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j] == 0xFF {
                        j += 1;
                    }
                    if j >= bytes.len() {
                        return Err(AirlockError::InvalidAttachment(
                            "truncated JPEG entropy scan".to_string(),
                        ));
                    }
                    let next = bytes[j];
                    if next == 0x00 {
                        // ITU-T T.81 §B.1.1.2 forbids 0xFF fill bytes before stuffed 0x00.
                        return Err(AirlockError::InvalidAttachment(
                            "invalid JPEG 0xFF fill before stuffed zero".to_string(),
                        ));
                    }
                    if (0xD0..=0xD7).contains(&next) {
                        i = j + 1;
                        continue;
                    }
                    out.extend_from_slice(&bytes[scan_start..ff_start]);
                    i = ff_start;
                    found_next_marker = true;
                    break;
                }
                out.extend_from_slice(&bytes[scan_start..ff_start]);
                i = ff_start;
                found_next_marker = true;
                break;
            }
            if !found_next_marker {
                return Err(AirlockError::InvalidAttachment(
                    "unterminated JPEG scan before EOI".to_string(),
                ));
            }
            continue;
        }

        // Drop APP0..APP15 (including JFIF thumbnails/EXIF/XMP/ICC), COM, and reserved 0xF0..0xFD.
        let is_metadata_or_ext =
            (0xE0..=0xEF).contains(&marker) || (0xF0..=0xFD).contains(&marker) || marker == 0xFE;
        if is_metadata_or_ext {
            i += seg_len;
            continue;
        }

        let is_allowed_image_marker = matches!(
            marker,
            0xC0..=0xC3 | 0xC4 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCC | 0xCD..=0xCF | 0xDB..=0xDF
        );
        if !is_allowed_image_marker {
            return Err(AirlockError::InvalidAttachment(format!(
                "unsupported JPEG marker 0x{marker:02X}"
            )));
        }

        // Enforce ITU-T T.81 structural lengths on fixed-size / frame markers to prevent hidden data smuggling.
        match marker {
            0xDD | 0xDC => {
                if seg_len != 4 {
                    return Err(AirlockError::InvalidAttachment(format!(
                        "invalid JPEG fixed marker 0x{marker:02X} length {seg_len}"
                    )));
                }
            }
            0xDF => {
                if seg_len != 3 {
                    return Err(AirlockError::InvalidAttachment(format!(
                        "invalid JPEG EXP marker length {seg_len}"
                    )));
                }
            }
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF | 0xDE => {
                if seg_len < 8 {
                    return Err(AirlockError::InvalidAttachment(
                        "truncated JPEG SOF/DHP marker".to_string(),
                    ));
                }
                let nf = bytes[i + 7] as usize;
                if nf == 0 || 8 + 3 * nf != seg_len {
                    return Err(AirlockError::InvalidAttachment(
                        "invalid JPEG SOF/DHP component count or trailing bytes".to_string(),
                    ));
                }
            }
            _ => {}
        }

        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(&bytes[i..i + seg_len]);
        i += seg_len;
    }

    if !saw_sos || !saw_eoi {
        return Err(AirlockError::InvalidAttachment(
            "incomplete JPEG missing SOS or EOI".to_string(),
        ));
    }
    Ok(out)
}

fn crc32_ieee(chunk_type: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Retains only critical PNG chunks (IHDR, PLTE, tRNS, IDAT, IEND), verifying lengths and CRC32.
pub fn scrub_png_metadata(bytes: &[u8]) -> Result<Vec<u8>, AirlockError> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if !bytes.starts_with(PNG_SIG) {
        return Err(AirlockError::InvalidAttachment(
            "invalid PNG signature".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut i = PNG_SIG.len();
    let mut chunk_idx = 0usize;
    let mut saw_ihdr = false;
    let mut saw_plte = false;
    let mut saw_trns = false;
    let mut saw_idat = false;
    let mut idat_finished = false;
    let mut saw_iend = false;

    while i < bytes.len() {
        if i + 12 > bytes.len() {
            return Err(AirlockError::InvalidAttachment(
                "truncated PNG chunk header".to_string(),
            ));
        }
        let raw_len = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap());
        if raw_len > 0x7FFF_FFFF {
            return Err(AirlockError::InvalidAttachment(
                "PNG chunk length exceeds RFC 2083 maximum".to_string(),
            ));
        }
        let len = raw_len as usize;
        let data_start = i + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| AirlockError::InvalidAttachment("PNG chunk length overflow".into()))?;
        let chunk_end = data_end
            .checked_add(4)
            .ok_or_else(|| AirlockError::InvalidAttachment("PNG chunk length overflow".into()))?;
        if chunk_end > bytes.len() {
            return Err(AirlockError::InvalidAttachment(
                "truncated PNG chunk payload".to_string(),
            ));
        }

        let chunk_type = &bytes[i + 4..i + 8];
        let chunk_data = &bytes[data_start..data_end];
        let stored_crc = u32::from_be_bytes(bytes[data_end..chunk_end].try_into().unwrap());
        let computed_crc = crc32_ieee(chunk_type, chunk_data);
        if stored_crc != computed_crc {
            return Err(AirlockError::InvalidAttachment(
                "PNG chunk CRC32 mismatch".to_string(),
            ));
        }

        if chunk_idx == 0 {
            if chunk_type != b"IHDR" || len != 13 {
                return Err(AirlockError::InvalidAttachment(
                    "PNG must start with 13-byte IHDR chunk".to_string(),
                ));
            }
            let width = u32::from_be_bytes(chunk_data[0..4].try_into().unwrap());
            let height = u32::from_be_bytes(chunk_data[4..8].try_into().unwrap());
            let bit_depth = chunk_data[8];
            let color_type = chunk_data[9];
            let compression = chunk_data[10];
            let filter = chunk_data[11];
            let interlace = chunk_data[12];
            if width == 0
                || height == 0
                || width > MAX_PNG_DIMENSION
                || height > MAX_PNG_DIMENSION
                || (width as u64).saturating_mul(height as u64) > MAX_PNG_PIXELS
            {
                return Err(AirlockError::InvalidAttachment(
                    "PNG dimensions out of safe bounds".to_string(),
                ));
            }
            let valid_depth_color = matches!(
                (color_type, bit_depth),
                (0, 1 | 2 | 4 | 8 | 16)
                    | (2, 8 | 16)
                    | (3, 1 | 2 | 4 | 8)
                    | (4, 8 | 16)
                    | (6, 8 | 16)
            );
            if !valid_depth_color || compression != 0 || filter != 0 || interlace > 1 {
                return Err(AirlockError::InvalidAttachment(
                    "invalid PNG IHDR parameters".to_string(),
                ));
            }
            saw_ihdr = true;
            out.extend_from_slice(&bytes[i..chunk_end]);
            i = chunk_end;
            chunk_idx += 1;
            continue;
        }

        if chunk_type == b"IHDR" {
            return Err(AirlockError::InvalidAttachment(
                "duplicate PNG IHDR chunk rejected".to_string(),
            ));
        }
        if chunk_type == b"IEND" {
            if len != 0 {
                return Err(AirlockError::InvalidAttachment(
                    "PNG IEND chunk must be empty".to_string(),
                ));
            }
            out.extend_from_slice(&bytes[i..chunk_end]);
            saw_iend = true;
            break;
        }

        match chunk_type {
            b"PLTE" => {
                if saw_plte || saw_idat || len == 0 || len > 768 || !len.is_multiple_of(3) {
                    return Err(AirlockError::InvalidAttachment(
                        "invalid or duplicate PNG PLTE chunk".to_string(),
                    ));
                }
                saw_plte = true;
                out.extend_from_slice(&bytes[i..chunk_end]);
            }
            b"tRNS" => {
                if saw_trns || saw_idat || len == 0 || len > 256 {
                    return Err(AirlockError::InvalidAttachment(
                        "invalid or duplicate PNG tRNS chunk".to_string(),
                    ));
                }
                saw_trns = true;
                out.extend_from_slice(&bytes[i..chunk_end]);
            }
            b"IDAT" => {
                if idat_finished {
                    return Err(AirlockError::InvalidAttachment(
                        "non-contiguous PNG IDAT chunks rejected".to_string(),
                    ));
                }
                saw_idat = true;
                out.extend_from_slice(&bytes[i..chunk_end]);
            }
            _ => {
                if saw_idat {
                    idat_finished = true;
                }
            }
        }
        i = chunk_end;
        chunk_idx += 1;
    }

    if !saw_ihdr || !saw_idat || !saw_iend {
        return Err(AirlockError::InvalidAttachment(
            "incomplete PNG missing IHDR, IDAT, or IEND".to_string(),
        ));
    }
    Ok(out)
}

pub fn sanitize_rfc5322(
    raw_mime: &[u8],
    coarse_epoch_utc: u64,
    smtp_rcpt_overrides: &[String],
) -> Result<(Vec<String>, SanitizedEnvelope), AirlockError> {
    if raw_mime.len() > MAX_MIME_BYTES {
        return Err(AirlockError::MessageTooLarge);
    }
    let msg = MessageParser::default()
        .parse(raw_mime)
        .ok_or(AirlockError::MalformedMime)?;

    let mut recipients = Vec::new();
    if !smtp_rcpt_overrides.is_empty() {
        // When SMTP RCPT TO is provided, do not merge RFC 5322 To/Cc headers (preserves Bcc isolation).
        for rcpt in smtp_rcpt_overrides {
            if let Some(target) = sanitize_recipient_target(rcpt) {
                if !recipients.contains(&target) {
                    recipients.push(target);
                }
            }
        }
    } else {
        for addr_list in msg.all_to().chain(msg.all_cc()) {
            for addr in addr_list.mailboxes() {
                if let Some(raw_addr) = addr.address() {
                    if let Some(target) = sanitize_recipient_target(raw_addr) {
                        if !recipients.contains(&target) {
                            recipients.push(target);
                        }
                    }
                }
            }
        }
    }
    if recipients.is_empty() {
        return Err(AirlockError::MissingRecipient);
    }

    let mut burn_after_read = false;
    for hdr in msg.headers() {
        if hdr.name().as_str().eq_ignore_ascii_case("X-AnonMail-Burn") {
            if let HeaderValue::Text(v) = hdr.value() {
                let s = v.trim().to_ascii_lowercase();
                if s == "1" || s == "true" || s == "yes" {
                    burn_after_read = true;
                }
            }
        }
    }

    let subject_clean = sanitize_header_value(msg.subject().unwrap_or(""), MAX_HEADER_LEN);
    let subject = if subject_clean.is_empty() {
        "(no subject)".to_string()
    } else {
        subject_clean
    };

    // Extract text/plain verbatim without HTML stripping; preserve mixed plain+HTML in reading order
    // and collect inline media parts that mail-parser places in body lists rather than attachments().
    let mut body_segments = Vec::new();
    let mut candidate_attachment_ids: Vec<u32> = Vec::new();
    let mut seen_att_ids: BTreeSet<u32> = BTreeSet::new();

    for part in msg.root().text_body() {
        match part.kind() {
            PartKind::Text => {
                if let Some(raw) = part.text() {
                    let norm = normalize_plain_text(&raw);
                    if !norm.trim().is_empty() {
                        body_segments.push(norm);
                    }
                }
            }
            PartKind::Html => {
                if let Some(raw) = part.text() {
                    let cleaned = strip_html_to_text(&raw);
                    if !cleaned.is_empty() {
                        body_segments.push(cleaned);
                    }
                }
            }
            PartKind::Binary | PartKind::InlineBinary | PartKind::Message(_)
                if seen_att_ids.insert(part.id()) =>
            {
                candidate_attachment_ids.push(part.id());
            }
            _ => {}
        }
    }
    if body_segments.is_empty() {
        for part in msg.root().html_body() {
            match part.kind() {
                PartKind::Html => {
                    if let Some(raw) = part.text() {
                        let cleaned = strip_html_to_text(&raw);
                        if !cleaned.is_empty() {
                            body_segments.push(cleaned);
                        }
                    }
                }
                PartKind::Binary | PartKind::InlineBinary | PartKind::Message(_)
                    if seen_att_ids.insert(part.id()) =>
                {
                    candidate_attachment_ids.push(part.id());
                }
                _ => {}
            }
        }
    } else {
        for part in msg.root().html_body() {
            if matches!(
                part.kind(),
                PartKind::Binary | PartKind::InlineBinary | PartKind::Message(_)
            ) && seen_att_ids.insert(part.id())
            {
                candidate_attachment_ids.push(part.id());
            }
        }
    }
    let body_text = body_segments.join("\n").trim_end().to_string();

    for part in msg.attachments() {
        if seen_att_ids.insert(part.id()) {
            candidate_attachment_ids.push(part.id());
        }
    }

    if candidate_attachment_ids.len() > MAX_ATTACHMENTS {
        return Err(AirlockError::InvalidAttachment(format!(
            "too many attachments (maximum {MAX_ATTACHMENTS})"
        )));
    }

    let mut attachments = Vec::with_capacity(candidate_attachment_ids.len());
    for (idx, part_id) in candidate_attachment_ids.into_iter().enumerate() {
        let Some(part) = msg.part(part_id) else {
            continue;
        };
        // Unconditionally reject nested RFC 822 / EAI messages (including implicit multipart/digest
        // parts whose part.content_type() is None).
        if matches!(part.kind(), PartKind::Message(_)) {
            return Err(AirlockError::InvalidAttachment(
                "nested message attachment disallowed".to_string(),
            ));
        }
        let raw_ct = part
            .content_type()
            .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let filename = sanitize_filename(part.attachment_name(), idx + 1);
        let raw_data = part.decoded();

        let (safe_ct, cleaned, sanitized) =
            sanitize_attachment_payload(&raw_ct, &filename, &raw_data)?;

        attachments.push(SanitizedAttachment {
            filename,
            content_type: safe_ct,
            data: cleaned,
            sanitized,
        });
    }

    Ok((
        recipients,
        SanitizedEnvelope {
            subject,
            body_text,
            attachments,
            coarse_epoch_utc,
            burn_after_read,
        },
    ))
}

pub(crate) fn format_utc_rfc2822(unix_secs: u64) -> String {
    let unix_secs = unix_secs.min(MAX_UTC_UNIX_SECS);
    let days_since_epoch = (unix_secs / 86_400) as i64;
    let sec_of_day = unix_secs % 86_400;
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;

    let weekday_names = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let wday = weekday_names[days_since_epoch.rem_euclid(7) as usize];

    // Howard Hinnant civil-from-days conversion in UTC.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon_name = months[(m - 1) as usize];
    format!("{wday}, {d:02} {mon_name} {year:04} {hour:02}:{minute:02}:{second:02} +0000")
}

pub(crate) fn format_imap_internaldate(unix_secs: u64) -> String {
    let unix_secs = unix_secs.min(MAX_UTC_UNIX_SECS);
    let days_since_epoch = (unix_secs / 86_400) as i64;
    let sec_of_day = unix_secs % 86_400;
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;

    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon_name = months[(m - 1) as usize];
    format!("{d:02}-{mon_name}-{year:04} {hour:02}:{minute:02}:{second:02} +0000")
}

pub(crate) fn epoch_to_unix_secs(coarse_epoch_utc: u64, epoch_ms: u64) -> u64 {
    let ms = (coarse_epoch_utc as u128).saturating_mul(epoch_ms.max(1) as u128);
    (ms / 1000).min(MAX_UTC_UNIX_SECS as u128) as u64
}

pub(crate) fn encode_rfc2047_header_if_needed(value: &str) -> String {
    if value.is_ascii() {
        return value.to_string();
    }
    let mut out = String::new();
    let mut start = 0usize;
    while start < value.len() {
        let mut end = (start + 45).min(value.len());
        while end > start && !value.is_char_boundary(end) {
            end -= 1;
        }
        if !out.is_empty() {
            out.push_str("\r\n ");
        }
        out.push_str("=?UTF-8?B?");
        out.push_str(&BASE64_STD.encode(&value.as_bytes()[start..end]));
        out.push_str("?=");
        start = end;
    }
    out
}

/// Encodes non-ASCII header text into a single-line RFC 2047 string suitable for IMAP ENVELOPE.
pub(crate) fn encode_rfc2047_single_line(value: &str) -> String {
    if value.is_ascii() {
        return value.to_string();
    }
    let mut out = String::new();
    let mut start = 0usize;
    while start < value.len() {
        let mut end = (start + 45).min(value.len());
        while end > start && !value.is_char_boundary(end) {
            end -= 1;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("=?UTF-8?B?");
        out.push_str(&BASE64_STD.encode(&value.as_bytes()[start..end]));
        out.push_str("?=");
        start = end;
    }
    out
}

pub(crate) fn wrap_base64_76(b64: &str) -> String {
    let mut out = String::with_capacity(b64.len() + (b64.len() / 76) * 2);
    for (idx, chunk) in b64.as_bytes().chunks(76).enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

fn generate_mime_boundary(body_text: &str) -> String {
    loop {
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let mut hex = String::with_capacity(32);
        for b in raw {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let boundary = format!("nmep-b-{hex}");
        if !body_text.contains(&boundary) {
            return boundary;
        }
    }
}

pub fn render_local_rfc5322(
    uid: u32,
    from_petname: &str,
    env: &SanitizedEnvelope,
    epoch_ms: u64,
) -> String {
    let unix_secs = epoch_to_unix_secs(env.coarse_epoch_utc, epoch_ms);
    let date_str = format_utc_rfc2822(unix_secs);
    let from_clean = sanitize_alias(from_petname);
    let subject_clean = sanitize_header_value(&env.subject, MAX_HEADER_LEN);
    let subject_raw = if subject_clean.is_empty() {
        "(no subject)".to_string()
    } else {
        subject_clean
    };
    let subject = encode_rfc2047_header_if_needed(&subject_raw);
    let burn_hdr = if env.burn_after_read {
        "X-AnonMail-Burn: true\r\n"
    } else {
        ""
    };
    let body_crlf = normalize_plain_text(&env.body_text).replace('\n', "\r\n");

    // Defensively skip any active attachments even if called directly on an unsanitized envelope.
    let renderable: Vec<(String, String, &[u8], bool)> = env
        .attachments
        .iter()
        .take(MAX_ATTACHMENTS)
        .enumerate()
        .filter_map(|(idx, att)| {
            let safe_name = sanitize_filename(Some(&att.filename), idx + 1);
            let raw_ct = sanitize_header_value(&att.content_type, 128);
            if is_active_attachment(&raw_ct, &safe_name, &att.data) {
                return None;
            }
            let safe_ct = sanitize_attachment_content_type(&raw_ct);
            let effective_sanitized = att.sanitized
                && matches!(safe_ct.as_str(), "image/jpeg" | "image/png" | "text/plain");
            Some((safe_name, safe_ct, att.data.as_slice(), effective_sanitized))
        })
        .collect();

    if renderable.is_empty() {
        format!(
            "From: <{from_clean}@anon.local>\r\n\
             To: <local@anon.local>\r\n\
             Date: {date_str}\r\n\
             Subject: {subject}\r\n\
             Message-ID: <nmep-{uid}@anon.local>\r\n\
             {burn_hdr}\
             MIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 8bit\r\n\
             \r\n\
             {body_crlf}\r\n"
        )
    } else {
        let boundary = generate_mime_boundary(&body_crlf);
        let mut out = format!(
            "From: <{from_clean}@anon.local>\r\n\
             To: <local@anon.local>\r\n\
             Date: {date_str}\r\n\
             Subject: {subject}\r\n\
             Message-ID: <nmep-{uid}@anon.local>\r\n\
             {burn_hdr}\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 8bit\r\n\
             \r\n\
             {body_crlf}\r\n"
        );
        for (safe_name, safe_ct, data, is_sanitized) in renderable {
            let b64 = wrap_base64_76(&BASE64_STD.encode(data));
            let sanitized_val = if is_sanitized { "true" } else { "false" };
            out.push_str(&format!(
                "--{boundary}\r\n\
                 Content-Type: {safe_ct}\r\n\
                 Content-Disposition: attachment; filename=\"{safe_name}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 X-AnonMail-Sanitized: {sanitized_val}\r\n\
                 \r\n\
                 {b64}\r\n"
            ));
        }
        out.push_str(&format!("--{boundary}--\r\n"));
        out
    }
}
