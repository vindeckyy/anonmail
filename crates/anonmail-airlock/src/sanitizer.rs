use crate::AirlockError;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use mail_parser::{HeaderValue, MessageParser};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedEnvelope {
    pub subject: String,
    pub body_text: String,
    pub attachments: Vec<SanitizedAttachment>,
    pub coarse_epoch_utc: u64,
    pub burn_after_read: bool,
}

pub fn sanitize_petname(raw: &str) -> Option<String> {
    let local = raw.trim().trim_matches(|c| c == '<' || c == '>');
    let local_part = local.split('@').next()?.trim().to_ascii_lowercase();
    if local_part.is_empty() {
        return None;
    }
    let clean: String = local_part
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

pub fn sanitize_recipient_target(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '<' || c == '>');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let dom = domain.trim().to_ascii_lowercase();
        let pet = sanitize_petname(local)?;
        if dom.is_empty() || dom == "anon.local" || dom == "local" {
            return Some(pet);
        }
        return Some(format!("{pet}@{dom}"));
    }
    sanitize_petname(trimmed)
}

pub fn sanitize_filename(raw: Option<&str>, fallback_idx: usize) -> String {
    let base = raw
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() {
        format!("attachment_{fallback_idx}.bin")
    } else {
        cleaned
    }
}

// Removes residual script/style blocks, image beacons, and HTML tags if plain text contains markup.
fn strip_html_artifacts(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if lower[i..].starts_with("<script") {
            if let Some(end) = lower[i..].find("</script>") {
                i += end + "</script>".len();
                continue;
            }
        }
        if lower[i..].starts_with("<style") {
            if let Some(end) = lower[i..].find("</style>") {
                i += end + "</style>".len();
                continue;
            }
        }
        if bytes[i] == b'<' {
            if let Some(close) = input[i..].find('>') {
                i += close + 1;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            if ch != '\r' {
                out.push(ch);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out.trim().to_string()
}

// Strips APP1..APP15 (EXIF, GPS, XMP, ICC) and COM segments while keeping JFIF/image scan data.
pub fn scrub_jpeg_metadata(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2usize;

    while i < bytes.len() {
        if bytes[i] != 0xFF {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        while i + 1 < bytes.len() && bytes[i + 1] == 0xFF {
            i += 1;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let marker = bytes[i + 1];
        i += 2;

        // Standalone markers with no payload length field.
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD9).contains(&marker) {
            out.push(0xFF);
            out.push(marker);
            if marker == 0xD9 {
                break;
            }
            continue;
        }

        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }

        // Start of Scan: preserve header and entropy-coded bitstream verbatim until end.
        if marker == 0xDA {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&bytes[i..]);
            break;
        }

        let is_metadata_marker = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
        if !is_metadata_marker {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&bytes[i..i + seg_len]);
        }
        i += seg_len;
    }

    out
}

// Strips text, EXIF, timestamp, and physical dimension chunks from PNG payloads.
pub fn scrub_png_metadata(bytes: &[u8]) -> Vec<u8> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if !bytes.starts_with(PNG_SIG) {
        return bytes.to_vec();
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut i = PNG_SIG.len();

    while i + 12 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        let chunk_end = i.saturating_add(12).saturating_add(len);
        if chunk_end > bytes.len() {
            return bytes.to_vec();
        }
        let chunk_type = &bytes[i + 4..i + 8];
        let drop_chunk = matches!(
            chunk_type,
            b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf" | b"tIME" | b"pHYs"
        );
        if !drop_chunk {
            out.extend_from_slice(&bytes[i..chunk_end]);
        }
        i = chunk_end;
        if chunk_type == b"IEND" {
            break;
        }
    }

    out
}

pub fn sanitize_rfc5322(
    raw_mime: &[u8],
    coarse_epoch_utc: u64,
    smtp_rcpt_overrides: &[String],
) -> Result<(Vec<String>, SanitizedEnvelope), AirlockError> {
    let msg = MessageParser::default()
        .parse(raw_mime)
        .ok_or(AirlockError::MalformedMime)?;

    let mut recipients = Vec::new();
    for rcpt in smtp_rcpt_overrides {
        if let Some(target) = sanitize_recipient_target(rcpt) {
            if !recipients.contains(&target) {
                recipients.push(target);
            }
        }
    }
    if let Some(to_list) = msg.to() {
        for addr in to_list.mailboxes() {
            if let Some(raw_addr) = addr.address() {
                if let Some(target) = sanitize_recipient_target(raw_addr) {
                    if !recipients.contains(&target) {
                        recipients.push(target);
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

    let subject = msg
        .subject()
        .unwrap_or("(no subject)")
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string();

    let raw_body = msg
        .body_text(0)
        .map(|c| c.into_owned())
        .or_else(|| msg.body_html(0).map(|c| c.into_owned()))
        .unwrap_or_default();
    let body_text = strip_html_artifacts(&raw_body);

    let mut attachments = Vec::new();
    for (idx, part) in msg.attachments().enumerate() {
        let content_type = part
            .content_type()
            .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let filename = sanitize_filename(part.attachment_name(), idx + 1);
        let raw_data = part.decoded();
        let cleaned = if content_type.eq_ignore_ascii_case("image/jpeg")
            || raw_data.starts_with(&[0xFF, 0xD8])
        {
            scrub_jpeg_metadata(&raw_data)
        } else if content_type.eq_ignore_ascii_case("image/png")
            || raw_data.starts_with(b"\x89PNG\r\n\x1a\n")
        {
            scrub_png_metadata(&raw_data)
        } else {
            raw_data.into_owned()
        };
        attachments.push(SanitizedAttachment {
            filename,
            content_type,
            data: cleaned,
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

fn format_utc_rfc2822(unix_secs: u64) -> String {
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

pub fn render_local_rfc5322(
    uid: u32,
    from_petname: &str,
    env: &SanitizedEnvelope,
    epoch_duration_secs: u64,
) -> String {
    let unix_secs = env
        .coarse_epoch_utc
        .saturating_mul(epoch_duration_secs.max(1));
    let date_str = format_utc_rfc2822(unix_secs);
    let burn_hdr = if env.burn_after_read {
        "X-AnonMail-Burn: true\r\n"
    } else {
        ""
    };

    if env.attachments.is_empty() {
        let body_crlf = env.body_text.replace('\n', "\r\n");
        format!(
            "From: <{from_petname}@anon.local>\r\n\
             To: <local@anon.local>\r\n\
             Date: {date_str}\r\n\
             Subject: {}\r\n\
             Message-ID: <nmep-{uid}@anon.local>\r\n\
             {burn_hdr}\
             MIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 8bit\r\n\
             \r\n\
             {body_crlf}\r\n",
            env.subject
        )
    } else {
        let boundary = "nmep-sanitized-boundary-v1";
        let mut out = format!(
            "From: <{from_petname}@anon.local>\r\n\
             To: <local@anon.local>\r\n\
             Date: {date_str}\r\n\
             Subject: {}\r\n\
             Message-ID: <nmep-{uid}@anon.local>\r\n\
             {burn_hdr}\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 8bit\r\n\
             \r\n\
             {}\r\n",
            env.subject,
            env.body_text.replace('\n', "\r\n")
        );
        for att in &env.attachments {
            let b64 = BASE64_STD.encode(&att.data);
            out.push_str(&format!(
                "--{boundary}\r\n\
                 Content-Type: {}\r\n\
                 Content-Disposition: attachment; filename=\"{}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 \r\n\
                 {b64}\r\n",
                att.content_type, att.filename
            ));
        }
        out.push_str(&format!("--{boundary}--\r\n"));
        out
    }
}
