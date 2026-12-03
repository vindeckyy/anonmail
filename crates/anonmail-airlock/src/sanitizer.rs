use crate::AirlockError;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use mail_parser::{HeaderValue, MessageParser, PartKind};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const MAX_MIME_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_LEN: usize = 256;
const MAX_FILENAME_LEN: usize = 128;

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
        let body_text = normalize_plain_text(&self.body_text);

        let mut attachments = Vec::with_capacity(self.attachments.len());
        for (idx, att) in self.attachments.into_iter().enumerate() {
            let filename = sanitize_filename(Some(&att.filename), idx + 1);
            let raw_ct = sanitize_header_value(&att.content_type, 128);
            if is_active_attachment(&raw_ct, &filename, &att.data) {
                continue;
            }
            let safe_ct = sanitize_attachment_content_type(&raw_ct);

            let (data, sanitized) =
                if safe_ct == "image/jpeg" || att.data.starts_with(&[0xFF, 0xD8]) {
                    match scrub_jpeg_metadata(&att.data) {
                        Ok(cleaned) => (cleaned, true),
                        Err(_) => continue,
                    }
                } else if safe_ct == "image/png" || att.data.starts_with(b"\x89PNG\r\n\x1a\n") {
                    match scrub_png_metadata(&att.data) {
                        Ok(cleaned) => (cleaned, true),
                        Err(_) => continue,
                    }
                } else if safe_ct == "text/plain" {
                    match std::str::from_utf8(&att.data) {
                        Ok(text) => (normalize_plain_text(text).into_bytes(), true),
                        Err(_) => (att.data, false),
                    }
                } else {
                    (att.data, false)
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
        '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Strips CR, LF, NUL, control characters, and bidi overrides from header fields.
pub fn sanitize_header_value(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch == '\r' || ch == '\n' || ch == '\0' || ch.is_control() || is_disallowed_bidi(ch) {
            if !prev_space
                && !out.is_empty()
                && (ch == '\r' || ch == '\n')
                && out.chars().count() < max_len
            {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space && out.chars().count() < max_len {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if out.chars().count() >= max_len {
            break;
        }
        out.push(ch);
        prev_space = false;
    }
    out.trim().to_string()
}

/// Restricts an alias label to safe ASCII characters without header injection vectors.
pub fn sanitize_alias(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(64)
        .collect();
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
    if local_part.is_empty() {
        return None;
    }
    let clean: String = local_part
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(64)
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() {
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

    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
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
        (ip_str, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    if let Some(p) = port_opt {
        if p.is_empty() || p.parse::<u16>().map_or(true, |v| v == 0) {
            return false;
        }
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
    for label in host.split('.') {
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
    true
}

fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xFFC0) == 0xFE80
                || (seg0 & 0xFE00) == 0xFC00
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

    if let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        let (authority, path) = rest.split_once('/')?;
        let full_path = format!("/{path}");
        if !is_valid_host_and_optional_port(authority, true) {
            return None;
        }
        let allowed_prefix =
            full_path.starts_with("/u/") || full_path.starts_with("/.well-known/nmep/");
        if !allowed_prefix
            || full_path.contains("..")
            || !full_path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return None;
        }
        return Some(trimmed.to_string());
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

fn is_active_attachment(raw_ct: &str, filename: &str, data: &[u8]) -> bool {
    let ct = raw_ct
        .split(|c: char| c == ';' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        ct.as_str(),
        "image/svg+xml"
            | "text/html"
            | "application/xhtml+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "message/rfc822"
            | "text/xml"
            | "application/xml"
    ) {
        return true;
    }

    let lower_name = filename.to_ascii_lowercase();
    const ACTIVE_EXTS: &[&str] = &[
        ".svg", ".svgz", ".html", ".htm", ".xhtml", ".js", ".mjs", ".cjs", ".hta", ".eml",
        ".mhtml", ".mht",
    ];
    if ACTIVE_EXTS.iter().any(|ext| lower_name.ends_with(ext)) {
        return true;
    }

    let prefix_len = data.len().min(512);
    if let Ok(head) = std::str::from_utf8(&data[..prefix_len]) {
        let lower_head = head.trim_start().to_ascii_lowercase();
        if lower_head.starts_with("<svg")
            || lower_head.starts_with("<!doctype html")
            || lower_head.starts_with("<html")
            || lower_head.starts_with("<script")
            || (lower_head.starts_with("<?xml")
                && (lower_head.contains("<svg")
                    || lower_head.contains("<html")
                    || lower_head.contains("<script")))
        {
            return true;
        }
    }
    false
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

fn is_ignored_container_tag(tag: &str) -> bool {
    // Non-void containers whose inner markup/text must be dropped; void tags like <embed>/<link>/<meta> are stripped by tag parsing alone.
    matches!(
        tag,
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
    )
}

fn is_nestable_container_tag(tag: &str) -> bool {
    matches!(tag, "svg" | "math" | "iframe" | "object" | "template")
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
/// Returns `(next_index, self_closing)` or `None` if unclosed before EOF.
fn scan_html_tag_end(bytes: &[u8], mut i: usize) -> Option<(usize, bool)> {
    let mut quote: Option<u8> = None;
    let mut last_non_ws = 0u8;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                last_non_ws = b;
            }
            b'>' => {
                return Some((i + 1, last_non_ws == b'/'));
            }
            b' ' | b'\t' | b'\r' | b'\n' | 0x0C => {}
            _ => {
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
            if let Some(semi_rel) = input[i..].find(';') {
                if semi_rel > 1 && semi_rel <= 12 {
                    let ent = &input[i + 1..i + semi_rel];
                    let decoded = match ent {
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
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_residual_css_and_active_uris(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        let lower_prefix_len = rest.len().min(16);
        let prefix = rest
            .get(..lower_prefix_len)
            .unwrap_or_else(|| {
                let mut end = lower_prefix_len;
                while !rest.is_char_boundary(end) {
                    end -= 1;
                }
                &rest[..end]
            })
            .to_ascii_lowercase();

        if prefix.starts_with("@import") {
            if let Some(semi) = rest.find([';', '\n']) {
                i += semi + 1;
            } else {
                break;
            }
            continue;
        }
        if prefix.starts_with("url(") {
            if let Some(close) = rest.find(')') {
                i += close + 1;
            } else {
                break;
            }
            continue;
        }
        if prefix.starts_with("javascript:")
            || prefix.starts_with("vbscript:")
            || prefix.starts_with("data:")
        {
            let skip = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
            i += skip;
            continue;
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
    let mut skip_container: Option<(String, usize)> = None;

    while i < bytes.len() {
        if let Some((ref target_tag, depth)) = skip_container.clone() {
            if bytes[i] == b'<' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    let mut j = i + 2;
                    let name_start = j;
                    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-')
                    {
                        j += 1;
                    }
                    let name = html[name_start..j].to_ascii_lowercase();
                    if name == *target_tag {
                        let boundary_ok = j >= bytes.len()
                            || matches!(
                                bytes[j],
                                b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0C
                            );
                        if boundary_ok {
                            if let Some((after, _)) = scan_html_tag_end(bytes, j) {
                                i = after;
                                if depth <= 1 {
                                    skip_container = None;
                                } else {
                                    skip_container = Some((target_tag.clone(), depth - 1));
                                }
                                continue;
                            }
                            // Unclosed closing tag discards through EOF.
                            break;
                        }
                    }
                } else if is_nestable_container_tag(target_tag) {
                    let mut j = i + 1;
                    let name_start = j;
                    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-')
                    {
                        j += 1;
                    }
                    let name = html[name_start..j].to_ascii_lowercase();
                    if name == *target_tag {
                        let boundary_ok = j >= bytes.len()
                            || matches!(
                                bytes[j],
                                b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0C
                            );
                        if boundary_ok {
                            if let Some((after, self_closing)) = scan_html_tag_end(bytes, j) {
                                i = after;
                                if !self_closing {
                                    skip_container = Some((target_tag.clone(), depth + 1));
                                }
                                continue;
                            }
                            break;
                        }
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
                let tag_name = html[name_start..j].to_ascii_lowercase();
                if let Some((after, self_closing)) = scan_html_tag_end(bytes, j) {
                    if !is_closing && !self_closing && is_ignored_container_tag(&tag_name) {
                        skip_container = Some((tag_name, 1));
                    } else if is_block_newline_tag(&tag_name, is_closing)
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
    let cleaned = strip_residual_css_and_active_uris(&decoded);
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
        if marker == 0x00 || marker == 0xD8 {
            return Err(AirlockError::InvalidAttachment(
                "invalid standalone JPEG marker".to_string(),
            ));
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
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
                if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                    i = j + 1;
                    continue;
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
    let mut saw_idat = false;
    let mut saw_iend = false;

    while i < bytes.len() {
        if i + 12 > bytes.len() {
            return Err(AirlockError::InvalidAttachment(
                "truncated PNG chunk header".to_string(),
            ));
        }
        let len = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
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
            saw_ihdr = true;
        }
        if chunk_type == b"IDAT" {
            saw_idat = true;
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

        let allowed = matches!(chunk_type, b"IHDR" | b"PLTE" | b"tRNS" | b"IDAT");
        if allowed {
            out.extend_from_slice(&bytes[i..chunk_end]);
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
        for addr_list in [msg.to(), msg.cc()].into_iter().flatten() {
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

    // Extract text/plain verbatim without HTML stripping; fall back to HTML via strict tokenizer.
    let mut plain_parts = Vec::new();
    let mut html_parts = Vec::new();
    for part in msg.root().text_body() {
        match part.kind() {
            PartKind::Text => {
                if let Some(raw) = part.text() {
                    let norm = normalize_plain_text(&raw);
                    if !norm.trim().is_empty() {
                        plain_parts.push(norm);
                    }
                }
            }
            PartKind::Html => {
                if let Some(raw) = part.text() {
                    let cleaned = strip_html_to_text(&raw);
                    if !cleaned.is_empty() {
                        html_parts.push(cleaned);
                    }
                }
            }
            _ => {}
        }
    }
    if plain_parts.is_empty() && html_parts.is_empty() {
        for part in msg.root().html_body() {
            if matches!(part.kind(), PartKind::Html) {
                if let Some(raw) = part.text() {
                    let cleaned = strip_html_to_text(&raw);
                    if !cleaned.is_empty() {
                        html_parts.push(cleaned);
                    }
                }
            }
        }
    }
    let body_text = if !plain_parts.is_empty() {
        plain_parts.join("\n").trim_end().to_string()
    } else {
        html_parts.join("\n")
    };

    let mut attachments = Vec::new();
    for (idx, part) in msg.attachments().enumerate() {
        let raw_ct = part
            .content_type()
            .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let filename = sanitize_filename(part.attachment_name(), idx + 1);
        let raw_data = part.decoded();

        if is_active_attachment(&raw_ct, &filename, &raw_data) {
            return Err(AirlockError::InvalidAttachment(format!(
                "active attachment format disallowed: {filename}"
            )));
        }

        let safe_ct = sanitize_attachment_content_type(&raw_ct);
        let (cleaned, sanitized) = if safe_ct == "image/jpeg" || raw_data.starts_with(&[0xFF, 0xD8])
        {
            (scrub_jpeg_metadata(&raw_data)?, true)
        } else if safe_ct == "image/png" || raw_data.starts_with(b"\x89PNG\r\n\x1a\n") {
            (scrub_png_metadata(&raw_data)?, true)
        } else if safe_ct == "text/plain" {
            match std::str::from_utf8(&raw_data) {
                Ok(text) => (normalize_plain_text(text).into_bytes(), true),
                Err(_) => (raw_data.into_owned(), false),
            }
        } else {
            (raw_data.into_owned(), false)
        };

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
    (ms / 1000).min(u64::MAX as u128) as u64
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
    let subject = if subject_clean.is_empty() {
        "(no subject)".to_string()
    } else {
        subject_clean
    };
    let burn_hdr = if env.burn_after_read {
        "X-AnonMail-Burn: true\r\n"
    } else {
        ""
    };
    let body_crlf = normalize_plain_text(&env.body_text).replace('\n', "\r\n");

    if env.attachments.is_empty() {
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
        for (idx, att) in env.attachments.iter().enumerate() {
            let safe_name = sanitize_filename(Some(&att.filename), idx + 1);
            let safe_ct = sanitize_attachment_content_type(&att.content_type);
            let b64 = BASE64_STD.encode(&att.data);
            out.push_str(&format!(
                "--{boundary}\r\n\
                 Content-Type: {safe_ct}\r\n\
                 Content-Disposition: attachment; filename=\"{safe_name}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 \r\n\
                 {b64}\r\n"
            ));
        }
        out.push_str(&format!("--{boundary}--\r\n"));
        out
    }
}
