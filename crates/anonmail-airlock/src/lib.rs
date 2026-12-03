pub mod imap_local;
pub mod sanitizer;
pub mod smtp_local;

use rand_core::{OsRng, RngCore};
use std::{net::SocketAddr, time::Duration};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum AirlockError {
    #[error("refusing non-loopback bind address {0}: airlock bridges are strictly local")]
    NonLoopbackBind(SocketAddr),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed RFC 5322 / MIME message")]
    MalformedMime,
    #[error("no recipient petname found in message")]
    MissingRecipient,
    #[error("attachment rejected by airlock sanitizer: {0}")]
    InvalidAttachment(String),
    #[error("airlock session auth token must not be empty")]
    EmptyAuthToken,
    #[error("message exceeds maximum allowed size")]
    MessageTooLarge,
    #[error("protocol line exceeds maximum allowed length")]
    LineTooLong,
}

pub fn ensure_loopback(addr: SocketAddr) -> Result<(), AirlockError> {
    if !addr.ip().is_loopback() {
        return Err(AirlockError::NonLoopbackBind(addr));
    }
    Ok(())
}

/// Generates a 256-bit random hex bearer token for loopback SMTP/IMAP authentication.
pub fn generate_session_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *raw);
    let mut hex = String::with_capacity(64);
    for b in raw.iter() {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Zeroizing::new(hex)
}

pub(crate) fn ct_eq_secret(candidate: &[u8], expected: &[u8]) -> bool {
    if expected.is_empty() {
        return false;
    }
    let len_eq = (candidate.len() as u64).ct_eq(&(expected.len() as u64));
    let mut diff = 0u8;
    for (i, &exp_byte) in expected.iter().enumerate() {
        let cand_byte = candidate.get(i).copied().unwrap_or(0);
        diff |= cand_byte ^ exp_byte;
    }
    bool::from(len_eq & diff.ct_eq(&0u8))
}

/// Detects HTTP request or header prefixes to block cross-origin browser protocol smuggling.
pub(crate) fn is_http_smuggling_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let upper = trimmed.to_ascii_uppercase();
    const HTTP_PREFIXES: &[&str] = &[
        "GET ",
        "POST ",
        "PUT ",
        "DELETE ",
        "HEAD ",
        "OPTIONS ",
        "PATCH ",
        "CONNECT ",
        "TRACE ",
        "HTTP/",
        "HOST:",
        "CONTENT-TYPE:",
        "CONTENT-LENGTH:",
        "USER-AGENT:",
        "ORIGIN:",
        "REFERER:",
        "COOKIE:",
        "ACCEPT:",
        "SEC-FETCH-",
    ];
    HTTP_PREFIXES.iter().any(|p| upper.starts_with(p))
}

pub(crate) enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
    TimedOut,
}

pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
    timeout: Duration,
) -> Result<BoundedLine, std::io::Error> {
    let fut = async {
        let mut out = Vec::new();
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if out.is_empty() {
                    return Ok(BoundedLine::Eof);
                }
                return Ok(BoundedLine::Line(out));
            }
            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                let take = nl_pos + 1;
                if out.len() + take > max_len {
                    reader.consume(take);
                    return Ok(BoundedLine::TooLong);
                }
                out.extend_from_slice(&available[..take]);
                reader.consume(take);
                return Ok(BoundedLine::Line(out));
            }
            let avail_len = available.len();
            if out.len() + avail_len > max_len {
                reader.consume(avail_len);
                return Ok(BoundedLine::TooLong);
            }
            out.extend_from_slice(available);
            reader.consume(avail_len);
        }
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Ok(BoundedLine::TimedOut),
    }
}

pub(crate) async fn write_all_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), std::io::Error> {
    match tokio::time::timeout(timeout, writer.write_all(bytes)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "airlock socket write timed out",
        )),
    }
}
