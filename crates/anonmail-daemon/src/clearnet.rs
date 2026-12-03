use crate::{
    quorum_server::{current_unix_ms, epoch_from_unix_ms, QuorumPeerHandle, QuorumWireMessage},
    wire::{
        connect_raw_or_socks5_isolated, parse_pinned_endpoint, validate_static_pubkey, NoiseStream,
        Socks5Isolation, WireDirection, WireTapObserver, CLIENT_WRITE_REQ_FRAME,
    },
    DaemonError,
};
use anonmail_airlock::sanitizer::SanitizedEnvelope;
use anonmail_crypto::{
    checked_x25519,
    pq_ratchet::{
        derive_intro_slot_material, BilateralRatchet, PendingContactInvite, INTRO_BUCKET_SIZE,
    },
    purb::{plan_purb_chunks, seal_purb_chunk, FLAG_BURN_AFTER_READ},
    vdpf::VdpfKey,
    PURB_LEN,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{atomic::AtomicU64, Arc, Mutex as StdMutex, Once, OnceLock},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Mutex, RwLock, Semaphore},
};
use tokio_rustls::TlsConnector;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

pub const MAX_HTTP_RESP_BYTES: usize = 1024 * 1024;
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_WEB_DROP_BODY: usize = 16 * 1024;
pub const MAX_HTTP_QUORUM_BODY: usize = 64 * 1024;
pub const MAX_WEB_DROP_CHUNKS: usize = 4;
pub const MAX_DROP_QUEUE_ITEMS: usize = 32;
pub const MAX_HTTP_CONNS: usize = 64;
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

const HTTP_SERVER_IO_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_QUORUM_HDR_LEN: usize = 32 + 8 + 16 + 4;
const HTTP_REPLAY_WINDOW_SECS: u64 = 120;
const HTTP_REPLAY_CACHE_CAP: usize = 4096;
const CSRF_TOKEN_TTL_SECS: u64 = 3600;
const DROP_RATE_WINDOW_SECS: u64 = 60;
const DROP_RATE_PER_BUCKET: usize = 8;
const DROP_RATE_GLOBAL: usize = 32;

static RUSTLS_INIT: Once = Once::new();
static TLS13_CLIENT_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

fn ensure_rustls_provider() {
    RUSTLS_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn tls13_client_config() -> Arc<ClientConfig> {
    TLS13_CLIENT_CONFIG
        .get_or_init(|| {
            ensure_rustls_provider();
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(root_store)
                .with_no_client_auth();
            Arc::new(cfg)
        })
        .clone()
}

// Splits a 4096-byte PURB into N uniform additive XOR shares so N-1 colluding pairs learn zero bits.
pub fn split_purb_xor_shares(
    purb: &[u8; PURB_LEN],
    num_pairs: usize,
) -> Vec<Zeroizing<[u8; PURB_LEN]>> {
    let n = num_pairs.max(1);
    let mut shares = Vec::with_capacity(n);
    if n == 1 {
        shares.push(Zeroizing::new(*purb));
        return shares;
    }
    let mut last = Zeroizing::new(*purb);
    for _ in 0..(n - 1) {
        let mut s = Zeroizing::new([0u8; PURB_LEN]);
        OsRng.fill_bytes(&mut *s);
        for (l, &b) in last.iter_mut().zip(s.iter()) {
            *l ^= b;
        }
        shares.push(s);
    }
    shares.push(last);
    shares
}

pub fn derive_pair_slot(
    slot_primary: usize,
    slot_secondary: usize,
    pair_idx: usize,
    epoch: u64,
    num_slots: usize,
) -> usize {
    match pair_idx {
        0 => slot_primary,
        1 => slot_secondary,
        _ => {
            let mut h = blake3::Hasher::new_derive_key("nmep-v1-extra-pair-slot-v2");
            h.update(&(pair_idx as u64).to_le_bytes());
            h.update(&(slot_primary as u64).to_le_bytes());
            h.update(&(slot_secondary as u64).to_le_bytes());
            h.update(&epoch.to_le_bytes());
            let digest = h.finalize();
            let val = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap()) as usize;
            val & (num_slots - 1)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedQuorumPair {
    pub peer0_addr: String,
    pub peer0_pubkey: [u8; 32],
    pub peer1_addr: String,
    pub peer1_pubkey: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedClearnetTarget {
    pub handle: String,
    pub public_url: String,
    pub beacon_url: String,
    pub email_alias: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClearnetBeacon {
    pub version: u8,
    pub handle: String,
    pub public_url: String,
    pub email_alias: String,
    pub invite_uri: String,
    pub pq_fingerprint: String,
    pub quorum_urls: Vec<String>,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    #[serde(default)]
    pub expires_epoch: u64,
}

fn has_control_or_whitespace(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b >= 0x7F)
}

fn clean_handle(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 64 || has_control_or_whitespace(raw) {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if !lower
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    if lower == "."
        || lower == ".."
        || lower.contains("..")
        || lower.starts_with('.')
        || lower.ends_with('.')
    {
        return None;
    }
    Some(lower)
}

fn parse_valid_authority(authority: &str) -> Option<(String, Option<u16>)> {
    if authority.is_empty()
        || authority.len() > 253
        || has_control_or_whitespace(authority)
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
    {
        return None;
    }

    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let ip_part = &rest[..end];
        let _: Ipv6Addr = ip_part.parse().ok()?;
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (ip_part.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return None;
        }
        (h.to_string(), Some(p))
    } else {
        (authority.to_string(), None)
    };

    let port = match port_str {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let val = p.parse::<u16>().ok()?;
            if val == 0 {
                return None;
            }
            Some(val)
        }
        None => None,
    };

    if host.parse::<IpAddr>().is_ok() {
        return Some((host, port));
    }

    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return None;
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
            return None;
        }
    }
    Some((host, port))
}

pub fn is_loopback_authority(authority: &str) -> bool {
    let Some((host, _)) = parse_valid_authority(authority) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn is_blocked_outbound_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(mapped, allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let seg0 = v6.segments()[0];
            let seg1 = v6.segments()[1];
            v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xFFC0) == 0xFE80
                || (seg0 & 0xFE00) == 0xFC00
                || (seg0 == 0x2001 && seg1 == 0x0DB8)
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    if v4.is_loopback() {
        return !allow_loopback;
    }
    let [a, b, c, _] = v4.octets();
    v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240
}

pub fn parse_clearnet_recipient(raw: &str) -> Option<ParsedClearnetTarget> {
    if raw.len() > 384 || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let trimmed = raw.trim().trim_matches(|c| c == '<' || c == '>');
    if trimmed.is_empty() || has_control_or_whitespace(trimmed) {
        return None;
    }

    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let (authority, path_raw) = rest.split_once('/')?;
        let _ = parse_valid_authority(authority)?;
        let path = path_raw.trim_end_matches('/');
        if path.contains('?') || path.contains('#') {
            return None;
        }
        let handle = if let Some(h) = path.strip_prefix("u/") {
            if h.contains('/') {
                return None;
            }
            clean_handle(h)?
        } else {
            let h = path.strip_prefix(".well-known/nmep/")?;
            if h.contains('/') {
                return None;
            }
            clean_handle(h)?
        };
        return Some(ParsedClearnetTarget {
            public_url: format!("{scheme}://{authority}/u/{handle}"),
            beacon_url: format!("{scheme}://{authority}/.well-known/nmep/{handle}"),
            email_alias: format!("{handle}@{authority}"),
            handle,
        });
    }

    if let Some((local, authority)) = trimmed.split_once('@') {
        if authority.eq_ignore_ascii_case("anon.local") || authority.eq_ignore_ascii_case("local") {
            return None;
        }
        let _ = parse_valid_authority(authority)?;
        let handle = clean_handle(local)?;
        let scheme = if is_loopback_authority(authority) {
            "http"
        } else {
            "https"
        };
        return Some(ParsedClearnetTarget {
            public_url: format!("{scheme}://{authority}/u/{handle}"),
            beacon_url: format!("{scheme}://{authority}/.well-known/nmep/{handle}"),
            email_alias: format!("{handle}@{authority}"),
            handle,
        });
    }

    None
}

pub fn derive_beacon_pq_fingerprint(invite_uri: &str) -> String {
    let digest = blake3::hash(invite_uri.as_bytes());
    let b = digest.as_bytes();
    format!(
        "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

pub fn build_clearnet_beacon(
    handle: &str,
    public_url: &str,
    invite_uri: &str,
    quorum_urls: Vec<String>,
    epoch_ms: u64,
    domain_bits: u8,
) -> Result<ClearnetBeacon, DaemonError> {
    build_clearnet_beacon_with_expiry(
        handle,
        public_url,
        invite_uri,
        quorum_urls,
        epoch_ms,
        domain_bits,
        0,
    )
}

pub fn build_clearnet_beacon_with_expiry(
    handle: &str,
    public_url: &str,
    invite_uri: &str,
    quorum_urls: Vec<String>,
    epoch_ms: u64,
    domain_bits: u8,
    expires_epoch: u64,
) -> Result<ClearnetBeacon, DaemonError> {
    let handle_clean = clean_handle(handle)
        .ok_or_else(|| DaemonError::Config("invalid clearnet handle".into()))?;
    let trimmed_pub = public_url.trim().trim_end_matches('/');
    let parsed_pub = parse_http_url(trimmed_pub)?;
    let canonical_public = if parsed_pub
        .path_and_query
        .trim_end_matches('/')
        .ends_with(&format!("/u/{handle_clean}"))
    {
        trimmed_pub.to_string()
    } else {
        format!(
            "{}://{}/u/{handle_clean}",
            if parsed_pub.is_https { "https" } else { "http" },
            parsed_pub.host_header
        )
    };

    Ok(ClearnetBeacon {
        version: 1,
        handle: handle_clean.clone(),
        public_url: canonical_public,
        email_alias: format!("{handle_clean}@{}", parsed_pub.host_header),
        invite_uri: invite_uri.to_string(),
        pq_fingerprint: derive_beacon_pq_fingerprint(invite_uri),
        quorum_urls,
        epoch_ms,
        domain_bits,
        expires_epoch,
    })
}

struct ParsedHttpUrl {
    is_https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, DaemonError> {
    if raw.is_empty() || raw.len() > 2048 || has_control_or_whitespace(raw) {
        return Err(DaemonError::Config("invalid characters in HTTP URL".into()));
    }
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DaemonError::Config("invalid HTTP URL scheme".into()));
    };

    let (authority, path_and_query) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };

    if path_and_query.contains('#') || has_control_or_whitespace(&path_and_query) {
        return Err(DaemonError::Config("invalid HTTP URL path".into()));
    }

    let (host, opt_port) = parse_valid_authority(authority)
        .ok_or_else(|| DaemonError::Config("invalid authority in HTTP URL".into()))?;
    let port = opt_port.unwrap_or(if is_https { 443 } else { 80 });

    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        host_header: authority.to_string(),
        path_and_query,
    })
}

pub fn decode_chunked_http(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, DaemonError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| DaemonError::Config("truncated chunked size line".into()))?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| DaemonError::Config("non-UTF8 chunked size line".into()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || hex_part.len() > 16 {
            return Err(DaemonError::Config("invalid chunked length hex".into()));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| DaemonError::Config("malformed chunked length".into()))?;
        pos = pos
            .checked_add(rel_crlf)
            .and_then(|p| p.checked_add(2))
            .ok_or_else(|| DaemonError::Config("chunked offset overflow".into()))?;

        if chunk_len == 0 {
            return Ok(out);
        }
        let new_out_len = out
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| DaemonError::Config("chunked total length overflow".into()))?;
        if new_out_len > max_bytes {
            return Err(DaemonError::Config("chunked body exceeds size cap".into()));
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| DaemonError::Config("chunked end offset overflow".into()))?;
        let after_crlf = end
            .checked_add(2)
            .ok_or_else(|| DaemonError::Config("chunked trailer offset overflow".into()))?;
        if after_crlf > raw.len() || &raw[end..after_crlf] != b"\r\n" {
            return Err(DaemonError::Config(
                "truncated or unterminated HTTP chunk".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = after_crlf;
    }
    Err(DaemonError::Config(
        "chunked stream ended without terminal zero chunk".into(),
    ))
}

async fn connect_http_stream(
    parsed: &ParsedHttpUrl,
    socks5: Option<SocketAddr>,
    allow_loopback: bool,
    isolation: Option<&Socks5Isolation>,
) -> Result<TcpStream, DaemonError> {
    if let Some(proxy) = socks5 {
        if let Ok(ip) = parsed.host.parse::<IpAddr>() {
            if is_blocked_outbound_ip(ip, allow_loopback) {
                return Err(DaemonError::Config(format!(
                    "blocked outbound SSRF target IP {ip}"
                )));
            }
        } else {
            let lower = parsed.host.to_ascii_lowercase();
            if !allow_loopback && (lower == "localhost" || lower.ends_with(".localhost")) {
                return Err(DaemonError::Config(
                    "blocked loopback hostname on outbound clearnet request".into(),
                ));
            }
        }
        let target = if parsed.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", parsed.host, parsed.port)
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        return Ok(connect_raw_or_socks5_isolated(&target, Some(proxy), isolation).await?);
    }

    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        if is_blocked_outbound_ip(ip, allow_loopback) {
            return Err(DaemonError::Config(format!(
                "blocked outbound SSRF target IP {ip}"
            )));
        }
        let sock = SocketAddr::new(ip, parsed.port);
        let stream = tokio::time::timeout(DEFAULT_HTTP_TIMEOUT, TcpStream::connect(sock))
            .await
            .map_err(|_| DaemonError::Config("HTTP connect timed out".into()))??;
        stream.set_nodelay(true)?;
        return Ok(stream);
    }

    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        DEFAULT_HTTP_TIMEOUT,
        tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
    )
    .await
    .map_err(|_| DaemonError::Config("HTTP DNS lookup timed out".into()))??
    .collect();
    if addrs.is_empty() {
        return Err(DaemonError::Config("DNS returned no addresses".into()));
    }
    for addr in &addrs {
        if is_blocked_outbound_ip(addr.ip(), allow_loopback) {
            return Err(DaemonError::Config(format!(
                "blocked outbound SSRF resolved IP {}",
                addr.ip()
            )));
        }
    }
    let stream = tokio::time::timeout(DEFAULT_HTTP_TIMEOUT, TcpStream::connect(addrs[0]))
        .await
        .map_err(|_| DaemonError::Config("HTTP connect timed out".into()))??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub async fn http_exchange(
    url: &str,
    method: &str,
    content_type: Option<&str>,
    body: &[u8],
    socks5: Option<SocketAddr>,
) -> Result<(u16, String, Vec<u8>), DaemonError> {
    http_exchange_with_options(url, method, content_type, body, socks5, &[], false).await
}

pub async fn http_exchange_with_options(
    url: &str,
    method: &str,
    content_type: Option<&str>,
    body: &[u8],
    socks5: Option<SocketAddr>,
    extra_headers: &[(&str, &str)],
    allow_loopback: bool,
) -> Result<(u16, String, Vec<u8>), DaemonError> {
    http_exchange_internal(
        url,
        method,
        content_type,
        body,
        socks5,
        None,
        extra_headers,
        allow_loopback,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn http_exchange_internal(
    url: &str,
    method: &str,
    content_type: Option<&str>,
    body: &[u8],
    socks5: Option<SocketAddr>,
    isolation: Option<&Socks5Isolation>,
    extra_headers: &[(&str, &str)],
    allow_loopback: bool,
) -> Result<(u16, String, Vec<u8>), DaemonError> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(DaemonError::Config("invalid HTTP method".into()));
    }
    if let Some(ct) = content_type {
        if ct.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(DaemonError::Config("invalid Content-Type header".into()));
        }
    }
    for (k, v) in extra_headers {
        if k.is_empty()
            || k.bytes()
                .any(|b| b <= 0x20 || b >= 0x7F || b == b':' || b == b'\r' || b == b'\n')
            || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(DaemonError::Config("invalid custom HTTP header".into()));
        }
    }

    let parsed = parse_http_url(url)?;
    let tcp = connect_http_stream(&parsed, socks5, allow_loopback, isolation).await?;

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        parsed.path_and_query, parsed.host_header
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    let mut raw_resp = Vec::new();
    let max_total = MAX_HTTP_RESP_BYTES + MAX_HTTP_HEADER_BYTES;
    if parsed.is_https {
        let connector = TlsConnector::from(tls13_client_config());
        let sni = ServerName::try_from(parsed.host.clone()).map_err(|_| {
            DaemonError::Config(format!("invalid TLS server name: {}", parsed.host))
        })?;
        let mut tls = tokio::time::timeout(DEFAULT_HTTP_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| DaemonError::Config("TLS handshake timed out".into()))?
            .map_err(|e| DaemonError::Config(format!("TLS handshake failed: {e}")))?;
        tokio::time::timeout(DEFAULT_HTTP_TIMEOUT, async {
            tls.write_all(req.as_bytes()).await?;
            if !body.is_empty() {
                if let Err(e) = tls.write_all(body).await {
                    if !matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) {
                        return Err(e);
                    }
                }
            }
            let _ = tls.flush().await;
            if let Err(e) = tls
                .take((max_total + 1) as u64)
                .read_to_end(&mut raw_resp)
                .await
            {
                if !(e.kind() == std::io::ErrorKind::ConnectionReset
                    && raw_resp.windows(4).any(|w| w == b"\r\n\r\n"))
                {
                    return Err(e);
                }
            }
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| DaemonError::Config("HTTPS exchange timed out".into()))??;
    } else {
        let mut stream = tcp;
        tokio::time::timeout(DEFAULT_HTTP_TIMEOUT, async {
            stream.write_all(req.as_bytes()).await?;
            if !body.is_empty() {
                if let Err(e) = stream.write_all(body).await {
                    if !matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) {
                        return Err(e);
                    }
                }
            }
            let _ = stream.flush().await;
            if let Err(e) = stream
                .take((max_total + 1) as u64)
                .read_to_end(&mut raw_resp)
                .await
            {
                if !(e.kind() == std::io::ErrorKind::ConnectionReset
                    && raw_resp.windows(4).any(|w| w == b"\r\n\r\n"))
                {
                    return Err(e);
                }
            }
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| DaemonError::Config("HTTP exchange timed out".into()))??;
    }

    if raw_resp.len() > max_total {
        return Err(DaemonError::Config(
            "HTTP response exceeded maximum allowed size".into(),
        ));
    }

    let hdr_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| DaemonError::Config("malformed HTTP response".into()))?;
    let hdr_str = String::from_utf8_lossy(&raw_resp[..hdr_end]).to_string();
    let mut body_bytes = raw_resp[hdr_end + 4..].to_vec();

    let status_line = hdr_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);

    let is_chunked = hdr_str.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    if is_chunked {
        body_bytes = decode_chunked_http(&body_bytes, MAX_HTTP_RESP_BYTES)?;
    } else if body_bytes.len() > MAX_HTTP_RESP_BYTES {
        return Err(DaemonError::Config(
            "HTTP response body exceeded size cap".into(),
        ));
    }

    Ok((status_code, hdr_str, body_bytes))
}

pub async fn fetch_clearnet_beacon(
    beacon_url: &str,
    socks5: Option<SocketAddr>,
) -> Result<ClearnetBeacon, DaemonError> {
    fetch_clearnet_beacon_with_options(beacon_url, socks5, false).await
}

pub async fn fetch_clearnet_beacon_with_options(
    beacon_url: &str,
    socks5: Option<SocketAddr>,
    allow_loopback: bool,
) -> Result<ClearnetBeacon, DaemonError> {
    let (status, _, body) =
        http_exchange_with_options(beacon_url, "GET", None, &[], socks5, &[], allow_loopback)
            .await?;
    if status != 200 {
        return Err(DaemonError::Config(format!(
            "beacon endpoint {beacon_url} returned HTTP {status}"
        )));
    }
    let beacon: ClearnetBeacon = serde_json::from_slice(&body)
        .map_err(|e| DaemonError::Config(format!("invalid beacon JSON: {e}")))?;
    PendingContactInvite::parse_invite_uri(&beacon.invite_uri)?;
    Ok(beacon)
}

fn derive_http_shot_keys(
    shared: &[u8; 32],
    c_pub: &[u8; 32],
    server_pub: &[u8; 32],
    endpoint_path: &str,
    timestamp_secs: u64,
    nonce: &[u8; 16],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let feed = |h: &mut blake3::Hasher| {
        h.update(shared);
        h.update(c_pub);
        h.update(server_pub);
        h.update(endpoint_path.as_bytes());
        h.update(&timestamp_secs.to_le_bytes());
        h.update(nonce);
    };
    let mut h_req = blake3::Hasher::new_derive_key("nmep-v1-http-req-v2");
    feed(&mut h_req);
    let mut h_resp = blake3::Hasher::new_derive_key("nmep-v1-http-resp-v2");
    feed(&mut h_resp);
    (
        Zeroizing::new(*h_req.finalize().as_bytes()),
        Zeroizing::new(*h_resp.finalize().as_bytes()),
    )
}

fn make_http_nonce(nonce16: &[u8; 16], dir_tag: u8) -> XNonce {
    let mut bytes = [0u8; 24];
    bytes[0..16].copy_from_slice(nonce16);
    bytes[16] = dir_tag;
    *XNonce::from_slice(&bytes)
}

fn make_http_aad(
    domain: &[u8],
    c_pub: &[u8; 32],
    server_pub: &[u8; 32],
    endpoint_path: &str,
    timestamp_secs: u64,
    nonce: &[u8; 16],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-http-aead-aad");
    h.update(domain);
    h.update(c_pub);
    h.update(server_pub);
    h.update(endpoint_path.as_bytes());
    h.update(&timestamp_secs.to_le_bytes());
    h.update(nonce);
    *h.finalize().as_bytes()
}

pub async fn quorum_rpc_exchange(
    endpoint: &str,
    expected_server_pub: &[u8; 32],
    msg: &QuorumWireMessage,
    padded_req_len: usize,
    socks5: Option<SocketAddr>,
    isolation: Option<&Socks5Isolation>,
    tap: Option<WireTapObserver>,
) -> Result<QuorumWireMessage, DaemonError> {
    validate_static_pubkey(expected_server_pub)?;
    let (clean_endpoint, embedded_pk) = parse_pinned_endpoint(endpoint)?;
    if let Some(pk) = embedded_pk {
        if !bool::from(pk.ct_eq(expected_server_pub)) {
            return Err(DaemonError::Wire(
                crate::wire::WireError::AuthenticationFailed,
            ));
        }
    }

    if clean_endpoint.starts_with("http://") || clean_endpoint.starts_with("https://") {
        let parsed = parse_http_url(&clean_endpoint)?;
        let mut c_sec_bytes = Zeroizing::new([0u8; 32]);
        let (c_sec, c_pub, shared) = loop {
            OsRng.fill_bytes(&mut *c_sec_bytes);
            let sec = X25519Secret::from(*c_sec_bytes);
            let pub_b = X25519Public::from(&sec).to_bytes();
            if let Ok(ss) = checked_x25519(&sec, expected_server_pub) {
                break (sec, pub_b, ss);
            }
        };
        drop(c_sec);
        drop(c_sec_bytes);

        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let timestamp_secs = (current_unix_ms() / 1000) as u64;

        let (req_key, resp_key) = derive_http_shot_keys(
            &shared,
            &c_pub,
            expected_server_pub,
            &parsed.path_and_query,
            timestamp_secs,
            &nonce,
        );
        let serialized =
            Zeroizing::new(postcard::to_stdvec(msg).map_err(|_| DaemonError::Serialization)?);
        let needed = 4usize
            .checked_add(serialized.len())
            .ok_or(DaemonError::Serialization)?;
        let plain_len = if padded_req_len > 0 {
            if needed > padded_req_len {
                return Err(DaemonError::Serialization);
            }
            padded_req_len
        } else {
            needed
        };

        let mut plain = Zeroizing::new(vec![0u8; plain_len]);
        if plain_len > needed {
            OsRng.fill_bytes(&mut plain[needed..]);
        }
        let ser_len_u32 =
            u32::try_from(serialized.len()).map_err(|_| DaemonError::Serialization)?;
        plain[0..4].copy_from_slice(&ser_len_u32.to_le_bytes());
        plain[4..needed].copy_from_slice(&serialized);

        let req_aad = make_http_aad(
            b"req",
            &c_pub,
            expected_server_pub,
            &parsed.path_and_query,
            timestamp_secs,
            &nonce,
        );
        let ct = XChaCha20Poly1305::new((&*req_key).into())
            .encrypt(
                &make_http_nonce(&nonce, 1),
                Payload {
                    msg: plain.as_slice(),
                    aad: &req_aad,
                },
            )
            .map_err(|_| DaemonError::Serialization)?;

        let ct_len_u32 = u32::try_from(ct.len()).map_err(|_| DaemonError::Serialization)?;
        let mut req_body = Vec::with_capacity(HTTP_QUORUM_HDR_LEN + ct.len());
        req_body.extend_from_slice(&c_pub);
        req_body.extend_from_slice(&timestamp_secs.to_le_bytes());
        req_body.extend_from_slice(&nonce);
        req_body.extend_from_slice(&ct_len_u32.to_le_bytes());
        req_body.extend_from_slice(&ct);

        if let Some(t) = &tap {
            t(WireDirection::Send, req_body.len());
        }

        // Single authenticated POST: never retry on 401 or 403 and never fetch server keys over HTTP.
        let (status, _, resp_body) = http_exchange_internal(
            &clean_endpoint,
            "POST",
            Some("application/octet-stream"),
            &req_body,
            socks5,
            isolation,
            &[],
            true,
        )
        .await?;

        if status != 200 || resp_body.len() < 20 {
            return Err(DaemonError::Config(format!(
                "quorum HTTP RPC {clean_endpoint} returned status {status}"
            )));
        }
        if let Some(t) = &tap {
            t(WireDirection::Recv, resp_body.len());
        }

        let resp_ct_len = u32::from_le_bytes(resp_body[0..4].try_into().unwrap()) as usize;
        let resp_end = 4usize
            .checked_add(resp_ct_len)
            .ok_or(DaemonError::Serialization)?;
        if resp_end != resp_body.len() {
            return Err(DaemonError::Serialization);
        }
        let resp_aad = make_http_aad(
            b"resp",
            &c_pub,
            expected_server_pub,
            &parsed.path_and_query,
            timestamp_secs,
            &nonce,
        );
        let resp_plain = Zeroizing::new(
            XChaCha20Poly1305::new((&*resp_key).into())
                .decrypt(
                    &make_http_nonce(&nonce, 2),
                    Payload {
                        msg: &resp_body[4..resp_end],
                        aad: &resp_aad,
                    },
                )
                .map_err(|_| DaemonError::Wire(crate::wire::WireError::AeadFailed))?,
        );
        if resp_plain.len() < 4 {
            return Err(DaemonError::Serialization);
        }
        let inner_len = u32::from_le_bytes(resp_plain[0..4].try_into().unwrap()) as usize;
        let inner_end = 4usize
            .checked_add(inner_len)
            .ok_or(DaemonError::Serialization)?;
        if inner_end > resp_plain.len() {
            return Err(DaemonError::Serialization);
        }
        let decoded: QuorumWireMessage = postcard::from_bytes(&resp_plain[4..inner_end])
            .map_err(|_| DaemonError::Serialization)?;
        Ok(decoded)
    } else {
        let mut stream = NoiseStream::connect_authenticated(
            &clean_endpoint,
            expected_server_pub,
            socks5,
            isolation,
            tap,
        )
        .await?;
        if padded_req_len > 0 {
            stream.send_padded(msg, padded_req_len).await?;
        } else {
            stream.send_var(msg).await?;
        }
        let resp: QuorumWireMessage = stream.recv().await?;
        Ok(resp)
    }
}

struct HttpReplayCache {
    entries: HashMap<[u8; 32], u64>,
}

impl HttpReplayCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn prune(&mut self, now_secs: u64) {
        self.entries
            .retain(|_, &mut ts| now_secs.saturating_sub(ts) <= HTTP_REPLAY_WINDOW_SECS);
    }

    fn contains(&mut self, tag: &[u8; 32], now_secs: u64) -> bool {
        self.prune(now_secs);
        self.entries.contains_key(tag)
    }

    fn insert(&mut self, tag: [u8; 32], ts_secs: u64, now_secs: u64) {
        self.prune(now_secs);
        if self.entries.len() >= HTTP_REPLAY_CACHE_CAP {
            if let Some((&oldest_k, _)) = self.entries.iter().min_by_key(|(_, &t)| t) {
                self.entries.remove(&oldest_k);
            }
        }
        self.entries.insert(tag, ts_secs);
    }
}

struct DropRateLimiter {
    salt: [u8; 32],
    per_bucket: HashMap<[u8; 16], VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

impl DropRateLimiter {
    fn new() -> Self {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        Self {
            salt,
            per_bucket: HashMap::new(),
            global: VecDeque::new(),
        }
    }

    // Hashes the peer IP with an ephemeral per-boot salt so rate limits work without storing raw IPs.
    fn check_and_record(&mut self, peer_ip: IpAddr) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(DROP_RATE_WINDOW_SECS);
        while self
            .global
            .front()
            .is_some_and(|t| now.duration_since(*t) > window)
        {
            self.global.pop_front();
        }
        if self.global.len() >= DROP_RATE_GLOBAL {
            return false;
        }

        let mut h = blake3::Hasher::new_keyed(&self.salt);
        match peer_ip {
            IpAddr::V4(v4) => h.update(&v4.octets()),
            IpAddr::V6(v6) => h.update(&v6.octets()),
        };
        let mut bucket_key = [0u8; 16];
        bucket_key.copy_from_slice(&h.finalize().as_bytes()[..16]);

        let q = self.per_bucket.entry(bucket_key).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) > window) {
            q.pop_front();
        }
        if q.len() >= DROP_RATE_PER_BUCKET {
            return false;
        }
        q.push_back(now);
        self.global.push_back(now);
        if self.per_bucket.len() > 1024 {
            self.per_bucket.retain(|_, v| !v.is_empty());
        }
        true
    }
}

enum WebDropItem {
    PendingSubmission {
        sender_alias: String,
        envelope: SanitizedEnvelope,
    },
    Chunk {
        ratchet: Box<BilateralRatchet>,
        msg_id: [u8; 16],
        merkle_root: [u8; 32],
        flags: u8,
        next_dh: [u8; 32],
        chunk_idx: u16,
        total_chunks: u16,
        payload_slice: Zeroizing<Vec<u8>>,
        remaining_slices: Vec<(u16, Zeroizing<Vec<u8>>)>,
    },
}

struct WebDropQueue {
    items: VecDeque<WebDropItem>,
}

impl WebDropQueue {
    fn new() -> Self {
        Self {
            items: VecDeque::new(),
        }
    }

    fn total_pending_slots(&self) -> usize {
        self.items
            .iter()
            .map(|item| match item {
                WebDropItem::PendingSubmission { .. } => 2,
                WebDropItem::Chunk {
                    remaining_slices, ..
                } => 1 + remaining_slices.len(),
            })
            .sum()
    }
}

pub struct ClearnetGatewayConfig {
    pub handle: String,
    pub public_url: String,
    pub beacon: ClearnetBeacon,
    pub quorum_endpoints: Vec<PinnedQuorumPair>,
    pub hosted_quorum: Option<QuorumPeerHandle>,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub socks5_proxy: Option<SocketAddr>,
    pub epoch_override: Option<Arc<AtomicU64>>,
}

struct GatewayRuntime {
    handle: String,
    quorum_endpoints: Vec<PinnedQuorumPair>,
    hosted_quorum: Option<QuorumPeerHandle>,
    epoch_ms: u64,
    domain_bits: u8,
    socks5_proxy: Option<SocketAddr>,
    epoch_override: Option<Arc<AtomicU64>>,
    live_beacon: RwLock<ClearnetBeacon>,
    csrf_secret: Zeroizing<[u8; 32]>,
    spent_csrf: StdMutex<HashMap<[u8; 32], u64>>,
    replay_cache: StdMutex<HttpReplayCache>,
    rate_limiter: StdMutex<DropRateLimiter>,
    drop_queue: Mutex<WebDropQueue>,
}

impl GatewayRuntime {
    fn mint_csrf_token(&self) -> String {
        let ts_secs = (current_unix_ms() / 1000) as u64;
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let mac = self.compute_csrf_mac(ts_secs, &nonce);
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&ts_secs.to_le_bytes());
        raw[8..16].copy_from_slice(&nonce);
        raw[16..32].copy_from_slice(&mac[..16]);
        crate::engine::hex_encode(&raw)
    }

    fn compute_csrf_mac(&self, ts_secs: u64, nonce: &[u8; 8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.csrf_secret);
        h.update(b"nmep-v1-webdrop-csrf");
        h.update(self.handle.as_bytes());
        h.update(&ts_secs.to_le_bytes());
        h.update(nonce);
        *h.finalize().as_bytes()
    }

    fn verify_and_spend_csrf(&self, token_hex: &str, cookie_token: Option<&str>) -> bool {
        let trimmed = token_hex.trim();
        if let Some(cookie) = cookie_token {
            if !bool::from(trimmed.as_bytes().ct_eq(cookie.trim().as_bytes())) {
                return false;
            }
        }
        let Some(raw) = decode_hex_32(trimmed) else {
            return false;
        };
        let ts_secs = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let nonce: [u8; 8] = raw[8..16].try_into().unwrap();
        let now_secs = (current_unix_ms() / 1000) as u64;
        if now_secs.saturating_sub(ts_secs) > CSRF_TOKEN_TTL_SECS
            || ts_secs > now_secs.saturating_add(60)
        {
            return false;
        }
        let expected = self.compute_csrf_mac(ts_secs, &nonce);
        if !bool::from(raw[16..32].ct_eq(&expected[..16])) {
            return false;
        }

        let tag = *blake3::hash(&raw).as_bytes();
        let mut spent = self.spent_csrf.lock().unwrap_or_else(|e| e.into_inner());
        spent.retain(|_, &mut ts| now_secs.saturating_sub(ts) <= CSRF_TOKEN_TTL_SECS);
        if spent.contains_key(&tag) {
            return false;
        }
        if spent.len() >= 4096 {
            if let Some((&oldest, _)) = spent.iter().min_by_key(|(_, &t)| t) {
                spent.remove(&oldest);
            }
        }
        spent.insert(tag, ts_secs);
        true
    }
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[derive(Clone)]
pub struct ClearnetGatewayHandle {
    runtime: Arc<GatewayRuntime>,
}

impl ClearnetGatewayHandle {
    pub async fn update_beacon(&self, beacon: ClearnetBeacon) {
        *self.runtime.live_beacon.write().await = beacon;
    }

    pub async fn current_beacon(&self) -> ClearnetBeacon {
        self.runtime.live_beacon.read().await.clone()
    }

    pub async fn queued_drop_items(&self) -> usize {
        self.runtime.drop_queue.lock().await.items.len()
    }

    // Emits at most one queued web-drop Intro or message chunk at `epoch`, preventing future-epoch bursts.
    pub async fn flush_one_drop_tick(&self, epoch: u64) -> Result<bool, DaemonError> {
        flush_one_queued_drop(&self.runtime, epoch).await
    }
}

pub struct ClearnetGatewayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    runtime: Arc<GatewayRuntime>,
    conn_limit: Arc<Semaphore>,
}

impl ClearnetGatewayServer {
    pub async fn bind(
        bind_addr: SocketAddr,
        config: ClearnetGatewayConfig,
    ) -> Result<Self, DaemonError> {
        let listener = TcpListener::bind(bind_addr).await?;
        Self::from_listener(listener, config)
    }

    pub fn from_listener(
        listener: TcpListener,
        config: ClearnetGatewayConfig,
    ) -> Result<Self, DaemonError> {
        let local_addr = listener.local_addr()?;
        let mut csrf_secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *csrf_secret);
        let runtime = Arc::new(GatewayRuntime {
            handle: config.handle,
            quorum_endpoints: config.quorum_endpoints,
            hosted_quorum: config.hosted_quorum,
            epoch_ms: config.epoch_ms.max(50),
            domain_bits: config.domain_bits,
            socks5_proxy: config.socks5_proxy,
            epoch_override: config.epoch_override,
            live_beacon: RwLock::new(config.beacon),
            csrf_secret,
            spent_csrf: StdMutex::new(HashMap::new()),
            replay_cache: StdMutex::new(HttpReplayCache::new()),
            rate_limiter: StdMutex::new(DropRateLimiter::new()),
            drop_queue: Mutex::new(WebDropQueue::new()),
        });
        Ok(Self {
            listener,
            local_addr,
            runtime,
            conn_limit: Arc::new(Semaphore::new(MAX_HTTP_CONNS)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn handle(&self) -> ClearnetGatewayHandle {
        ClearnetGatewayHandle {
            runtime: self.runtime.clone(),
        }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), DaemonError> {
        if self.runtime.epoch_override.is_none() {
            let rt = self.runtime.clone();
            let mut shut_drop = shutdown.clone();
            tokio::spawn(async move {
                let mut last_ep =
                    epoch_from_unix_ms(current_unix_ms(), rt.epoch_ms).saturating_sub(1);
                loop {
                    tokio::select! {
                        _ = shut_drop.changed() => {
                            if *shut_drop.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis((rt.epoch_ms / 10).max(20))) => {
                            let now_ms = current_unix_ms();
                            let cur_ep = epoch_from_unix_ms(now_ms, rt.epoch_ms);
                            let in_ep = (now_ms % (rt.epoch_ms as u128)) as u64;
                            if cur_ep > last_ep && in_ep >= (rt.epoch_ms * 15 / 100) {
                                last_ep = cur_ep;
                                let _ = flush_one_queued_drop(&rt, cur_ep).await;
                            }
                        }
                    }
                }
            });
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (stream, peer) = accept_res?;
                    let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let rt = self.runtime.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_http_connection(stream, peer.ip(), rt).await;
                    });
                }
            }
        }
        Ok(())
    }
}

fn extract_cookie_value<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn origin_matches_host(origin: &str, host: &str) -> bool {
    let Ok(parsed) = parse_http_url(origin) else {
        return false;
    };
    parsed.host_header.eq_ignore_ascii_case(host.trim())
}

async fn handle_http_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    rt: Arc<GatewayRuntime>,
) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = match tokio::time::timeout(HTTP_SERVER_IO_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = write_http(&mut stream, 408, "text/plain", b"Request Timeout", None).await;
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            write_http(&mut stream, 431, "text/plain", b"Headers too large", None).await?;
            return Ok(());
        }
    }

    let Ok(hdr_text) = std::str::from_utf8(&buf[..header_end]) else {
        write_http(&mut stream, 400, "text/plain", b"Bad Request", None).await?;
        return Ok(());
    };
    let mut lines = hdr_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let Some(method) = req_parts.next() else {
        write_http(&mut stream, 400, "text/plain", b"Bad Request", None).await?;
        return Ok(());
    };
    let Some(raw_path) = req_parts.next() else {
        write_http(&mut stream, 400, "text/plain", b"Bad Request", None).await?;
        return Ok(());
    };
    let Some(version) = req_parts.next() else {
        write_http(&mut stream, 400, "text/plain", b"Bad Request", None).await?;
        return Ok(());
    };
    if req_parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        write_http(&mut stream, 400, "text/plain", b"Bad Request", None).await?;
        return Ok(());
    }
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_len: Option<usize> = None;
    let mut host_hdr: Option<String> = None;
    let mut origin_hdr: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut cookie_hdr: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            write_http(&mut stream, 400, "text/plain", b"Malformed header", None).await?;
            return Ok(());
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Transfer-Encoding") {
            write_http(
                &mut stream,
                400,
                "text/plain",
                b"Transfer-Encoding not accepted",
                None,
            )
            .await?;
            return Ok(());
        } else if key.eq_ignore_ascii_case("Content-Length") {
            if content_len.is_some() {
                write_http(
                    &mut stream,
                    400,
                    "text/plain",
                    b"Duplicate Content-Length",
                    None,
                )
                .await?;
                return Ok(());
            }
            let Ok(parsed_len) = val.parse::<usize>() else {
                write_http(
                    &mut stream,
                    400,
                    "text/plain",
                    b"Invalid Content-Length",
                    None,
                )
                .await?;
                return Ok(());
            };
            content_len = Some(parsed_len);
        } else if key.eq_ignore_ascii_case("Host") {
            if host_hdr.is_some() {
                write_http(&mut stream, 400, "text/plain", b"Duplicate Host", None).await?;
                return Ok(());
            }
            host_hdr = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("Origin") {
            origin_hdr = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("Sec-Fetch-Site") {
            sec_fetch_site = Some(val.to_ascii_lowercase());
        } else if key.eq_ignore_ascii_case("Cookie") {
            cookie_hdr = Some(val.to_string());
        }
    }

    let expected_u = format!("/u/{}", rt.handle);
    let expected_drop = format!("/u/{}/drop", rt.handle);
    let expected_beacon = format!("/.well-known/nmep/{}", rt.handle);

    let max_body = if method == "POST" && path == expected_drop {
        MAX_WEB_DROP_BODY
    } else if method == "POST" && path == "/nmep/v1/quorum" {
        MAX_HTTP_QUORUM_BODY
    } else {
        0
    };

    let body_len = content_len.unwrap_or(0);
    if body_len > max_body {
        write_http(&mut stream, 413, "text/plain", b"Payload too large", None).await?;
        return Ok(());
    }

    let mut body = buf[header_end + 4..].to_vec();
    if body.len() > body_len {
        body.truncate(body_len);
    }
    while body.len() < body_len {
        let to_read = (body_len - body.len()).min(tmp.len());
        let n = match tokio::time::timeout(HTTP_SERVER_IO_TIMEOUT, stream.read(&mut tmp[..to_read]))
            .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = write_http(&mut stream, 408, "text/plain", b"Body timeout", None).await;
                return Ok(());
            }
        };
        if n == 0 {
            write_http(&mut stream, 400, "text/plain", b"Truncated body", None).await?;
            return Ok(());
        }
        body.extend_from_slice(&tmp[..n]);
    }

    match (method, path) {
        ("GET", "/") => {
            let loc = format!(
                "HTTP/1.1 302 Found\r\nLocation: {expected_u}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = tokio::time::timeout(HTTP_SERVER_IO_TIMEOUT, stream.write_all(loc.as_bytes()))
                .await;
        }
        ("GET", "/assets/drop.css") => {
            write_http(
                &mut stream,
                200,
                "text/css; charset=utf-8",
                DROP_PAGE_CSS.as_bytes(),
                None,
            )
            .await?;
        }
        ("GET", "/assets/theme.js") => {
            write_http(
                &mut stream,
                200,
                "application/javascript; charset=utf-8",
                THEME_TOGGLE_JS.as_bytes(),
                None,
            )
            .await?;
        }
        ("GET", p) if p == expected_u => {
            let csrf = rt.mint_csrf_token();
            let beacon = rt.live_beacon.read().await.clone();
            let html = render_drop_page_html(&rt, &beacon, &csrf, None, None);
            let cookie = format!("nmep_csrf={csrf}; HttpOnly; SameSite=Strict; Path={expected_u}");
            write_http(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                html.as_bytes(),
                Some(&cookie),
            )
            .await?;
        }
        ("POST", p) if p == expected_drop => {
            if let Some(ref sfs) = sec_fetch_site {
                if sfs != "same-origin" && sfs != "none" {
                    write_http(
                        &mut stream,
                        403,
                        "text/plain",
                        b"Cross-site drop submission blocked",
                        None,
                    )
                    .await?;
                    return Ok(());
                }
            }
            if let Some(ref origin) = origin_hdr {
                let host_ok = host_hdr
                    .as_deref()
                    .is_some_and(|h| origin_matches_host(origin, h));
                if !host_ok {
                    write_http(
                        &mut stream,
                        403,
                        "text/plain",
                        b"Cross-origin drop submission blocked",
                        None,
                    )
                    .await?;
                    return Ok(());
                }
            }

            let params = parse_form_urlencoded(&body);
            let submitted_csrf = params.get("csrf_token").map(String::as_str).unwrap_or("");
            let cookie_csrf = cookie_hdr
                .as_deref()
                .and_then(|c| extract_cookie_value(c, "nmep_csrf"));

            if !rt.verify_and_spend_csrf(submitted_csrf, cookie_csrf) {
                write_http(
                    &mut stream,
                    403,
                    "text/plain",
                    b"Invalid or missing CSRF token",
                    None,
                )
                .await?;
                return Ok(());
            }

            let allowed_rate = rt
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_record(peer_ip);
            if !allowed_rate {
                write_http(
                    &mut stream,
                    429,
                    "text/plain",
                    b"Drop rate limit exceeded",
                    None,
                )
                .await?;
                return Ok(());
            }

            let sender_alias = params
                .get("sender_alias")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "web-drop".to_string());
            let subject = params
                .get("subject")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let msg_body = params
                .get("body")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let burn_after_read = params.contains_key("burn_after_read");

            let next_csrf = rt.mint_csrf_token();
            let cookie =
                format!("nmep_csrf={next_csrf}; HttpOnly; SameSite=Strict; Path={expected_u}");
            let beacon = rt.live_beacon.read().await.clone();

            if subject.is_empty() || msg_body.is_empty() {
                let err_html = render_drop_page_html(
                    &rt,
                    &beacon,
                    &next_csrf,
                    Some("Subject and message body are required before queueing."),
                    None,
                );
                write_http(
                    &mut stream,
                    400,
                    "text/html; charset=utf-8",
                    err_html.as_bytes(),
                    Some(&cookie),
                )
                .await?;
            } else {
                match enqueue_browser_drop(&rt, &sender_alias, &subject, &msg_body, burn_after_read)
                    .await
                {
                    Ok(()) => {
                        let ok_msg = "Accepted and queued for constant-rate VDPF transmission. This web form encrypts inside gateway RAM before blind submission.";
                        let ok_html =
                            render_drop_page_html(&rt, &beacon, &next_csrf, None, Some(ok_msg));
                        write_http(
                            &mut stream,
                            200,
                            "text/html; charset=utf-8",
                            ok_html.as_bytes(),
                            Some(&cookie),
                        )
                        .await?;
                    }
                    Err((status, msg)) => {
                        let err_html =
                            render_drop_page_html(&rt, &beacon, &next_csrf, Some(&msg), None);
                        write_http(
                            &mut stream,
                            status,
                            "text/html; charset=utf-8",
                            err_html.as_bytes(),
                            Some(&cookie),
                        )
                        .await?;
                    }
                }
            }
        }
        ("GET", p) if p == expected_beacon => {
            let beacon = rt.live_beacon.read().await.clone();
            let json = serde_json::to_vec_pretty(&beacon).unwrap_or_default();
            write_http(&mut stream, 200, "application/json", &json, None).await?;
        }
        ("POST", "/nmep/v1/quorum") => {
            if let Some(qh) = &rt.hosted_quorum {
                match handle_http_quorum_post(qh, &rt.replay_cache, "/nmep/v1/quorum", &body).await
                {
                    Ok(resp_bytes) => {
                        write_http(
                            &mut stream,
                            200,
                            "application/octet-stream",
                            &resp_bytes,
                            None,
                        )
                        .await?;
                    }
                    Err(HttpQuorumErr::Replay) => {
                        write_http(
                            &mut stream,
                            409,
                            "text/plain",
                            b"Replayed quorum request rejected",
                            None,
                        )
                        .await?;
                    }
                    Err(HttpQuorumErr::AuthOrMalformed) => {
                        write_http(
                            &mut stream,
                            403,
                            "text/plain",
                            b"Invalid quorum envelope",
                            None,
                        )
                        .await?;
                    }
                }
            } else {
                write_http(
                    &mut stream,
                    404,
                    "text/plain",
                    b"No local quorum on this gateway",
                    None,
                )
                .await?;
            }
        }
        _ => {
            write_http(&mut stream, 404, "text/plain", b"Not found", None).await?;
        }
    }
    Ok(())
}

enum HttpQuorumErr {
    Replay,
    AuthOrMalformed,
}

async fn handle_http_quorum_post(
    qh: &QuorumPeerHandle,
    replay_cache: &StdMutex<HttpReplayCache>,
    endpoint_path: &str,
    req_body: &[u8],
) -> Result<Vec<u8>, HttpQuorumErr> {
    if req_body.len() < HTTP_QUORUM_HDR_LEN {
        return Err(HttpQuorumErr::AuthOrMalformed);
    }
    let mut c_pub_bytes = [0u8; 32];
    let mut nonce = [0u8; 16];
    c_pub_bytes.copy_from_slice(&req_body[0..32]);
    let timestamp_secs = u64::from_le_bytes(req_body[32..40].try_into().unwrap());
    nonce.copy_from_slice(&req_body[40..56]);
    let ct_len = u32::from_le_bytes(req_body[56..60].try_into().unwrap()) as usize;
    let expected_end = HTTP_QUORUM_HDR_LEN
        .checked_add(ct_len)
        .ok_or(HttpQuorumErr::AuthOrMalformed)?;
    if expected_end != req_body.len() {
        return Err(HttpQuorumErr::AuthOrMalformed);
    }

    let now_secs = (current_unix_ms() / 1000) as u64;
    if now_secs.abs_diff(timestamp_secs) > HTTP_REPLAY_WINDOW_SECS {
        return Err(HttpQuorumErr::AuthOrMalformed);
    }

    let mut replay_h = blake3::Hasher::new_derive_key("nmep-v1-http-replay-tag");
    replay_h.update(&c_pub_bytes);
    replay_h.update(&timestamp_secs.to_le_bytes());
    replay_h.update(&nonce);
    let replay_tag = *replay_h.finalize().as_bytes();

    {
        let mut cache = replay_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.contains(&replay_tag, now_secs) {
            return Err(HttpQuorumErr::Replay);
        }
    }

    let (s_sec_bytes, s_pub) = qh.transport_sec_and_pub().await;
    let s_sec = X25519Secret::from(*s_sec_bytes);
    let shared =
        checked_x25519(&s_sec, &c_pub_bytes).map_err(|_| HttpQuorumErr::AuthOrMalformed)?;
    drop(s_sec);
    drop(s_sec_bytes);

    let (req_key, resp_key) = derive_http_shot_keys(
        &shared,
        &c_pub_bytes,
        &s_pub,
        endpoint_path,
        timestamp_secs,
        &nonce,
    );
    let req_aad = make_http_aad(
        b"req",
        &c_pub_bytes,
        &s_pub,
        endpoint_path,
        timestamp_secs,
        &nonce,
    );
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new((&*req_key).into())
            .decrypt(
                &make_http_nonce(&nonce, 1),
                Payload {
                    msg: &req_body[HTTP_QUORUM_HDR_LEN..expected_end],
                    aad: &req_aad,
                },
            )
            .map_err(|_| HttpQuorumErr::AuthOrMalformed)?,
    );

    // Record authenticated nonce in replay cache before dispatching to stop duplicate executions.
    {
        let mut cache = replay_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.contains(&replay_tag, now_secs) {
            return Err(HttpQuorumErr::Replay);
        }
        cache.insert(replay_tag, timestamp_secs, now_secs);
    }

    if plain.len() < 4 {
        return Err(HttpQuorumErr::AuthOrMalformed);
    }
    let inner_len = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
    let inner_end = 4usize
        .checked_add(inner_len)
        .ok_or(HttpQuorumErr::AuthOrMalformed)?;
    if inner_end > plain.len() {
        return Err(HttpQuorumErr::AuthOrMalformed);
    }
    let wire_msg: QuorumWireMessage =
        postcard::from_bytes(&plain[4..inner_end]).map_err(|_| HttpQuorumErr::AuthOrMalformed)?;

    let (resp_msg, padded_len) = qh
        .dispatch_wire(wire_msg)
        .await
        .ok_or(HttpQuorumErr::AuthOrMalformed)?;

    let resp_serialized =
        Zeroizing::new(postcard::to_stdvec(&resp_msg).map_err(|_| HttpQuorumErr::AuthOrMalformed)?);
    let resp_needed = 4usize
        .checked_add(resp_serialized.len())
        .ok_or(HttpQuorumErr::AuthOrMalformed)?;
    let resp_plain_len = if padded_len > 0 {
        padded_len.max(resp_needed)
    } else {
        resp_needed
    };
    let mut resp_plain = Zeroizing::new(vec![0u8; resp_plain_len]);
    if resp_plain_len > resp_needed {
        OsRng.fill_bytes(&mut resp_plain[resp_needed..]);
    }
    let ser_len_u32 =
        u32::try_from(resp_serialized.len()).map_err(|_| HttpQuorumErr::AuthOrMalformed)?;
    resp_plain[0..4].copy_from_slice(&ser_len_u32.to_le_bytes());
    resp_plain[4..resp_needed].copy_from_slice(&resp_serialized);

    let resp_aad = make_http_aad(
        b"resp",
        &c_pub_bytes,
        &s_pub,
        endpoint_path,
        timestamp_secs,
        &nonce,
    );
    let resp_ct = XChaCha20Poly1305::new((&*resp_key).into())
        .encrypt(
            &make_http_nonce(&nonce, 2),
            Payload {
                msg: resp_plain.as_slice(),
                aad: &resp_aad,
            },
        )
        .map_err(|_| HttpQuorumErr::AuthOrMalformed)?;
    let resp_ct_len_u32 =
        u32::try_from(resp_ct.len()).map_err(|_| HttpQuorumErr::AuthOrMalformed)?;
    let mut out = Vec::with_capacity(4 + resp_ct.len());
    out.extend_from_slice(&resp_ct_len_u32.to_le_bytes());
    out.extend_from_slice(&resp_ct);
    Ok(out)
}

async fn enqueue_browser_drop(
    rt: &GatewayRuntime,
    sender_alias: &str,
    subject: &str,
    body_text: &str,
    burn_after_read: bool,
) -> Result<(), (u16, String)> {
    if rt.quorum_endpoints.is_empty() {
        return Err((502, "No quorum endpoints configured on gateway.".into()));
    }

    let raw_env = SanitizedEnvelope {
        subject: subject.to_string(),
        body_text: body_text.to_string(),
        attachments: Vec::new(),
        coarse_epoch_utc: 0,
        burn_after_read,
    };
    let (clean_alias, _, clean_env) =
        raw_env.validate_and_sanitize_inbound_with_aliases(sender_alias, &rt.handle);
    let serialized = postcard::to_stdvec(&clean_env)
        .map_err(|_| (400, "Failed to encode message.".to_string()))?;
    let flags = if clean_env.burn_after_read {
        FLAG_BURN_AFTER_READ
    } else {
        0
    };
    let (_, _, slices) = plan_purb_chunks(&serialized, flags)
        .map_err(|_| (400, "Message too large.".to_string()))?;
    if slices.len() > MAX_WEB_DROP_CHUNKS {
        return Err((
            413,
            format!("Message exceeds maximum web-drop size ({MAX_WEB_DROP_CHUNKS} chunks)."),
        ));
    }

    let mut q = rt.drop_queue.lock().await;
    if q.total_pending_slots() + 1 + slices.len() > MAX_DROP_QUEUE_ITEMS {
        return Err((
            429,
            "Gateway outbound drop queue is temporarily full. Retry shortly.".into(),
        ));
    }
    q.items.push_back(WebDropItem::PendingSubmission {
        sender_alias: clean_alias,
        envelope: clean_env,
    });
    Ok(())
}

async fn flush_one_queued_drop(rt: &GatewayRuntime, epoch: u64) -> Result<bool, DaemonError> {
    let maybe_item = {
        let mut q = rt.drop_queue.lock().await;
        q.items.pop_front()
    };
    let Some(item) = maybe_item else {
        return Ok(false);
    };

    let num_slots = 1usize << rt.domain_bits;
    match item {
        WebDropItem::PendingSubmission {
            sender_alias,
            mut envelope,
        } => {
            let invite_uri = rt.live_beacon.read().await.invite_uri.clone();
            let bundle = PendingContactInvite::parse_invite_uri(&invite_uri)?;
            let intro_mat = derive_intro_slot_material(&bundle.intro_seed, epoch, num_slots)?;
            let mut accepted = BilateralRatchet::accept_invite_with_alias(
                &invite_uri,
                epoch,
                num_slots,
                &sender_alias,
            )?;
            let idx0 = intro_mat
                .slots
                .iter()
                .position(|&s| s == accepted.intro_slot_primary)
                .unwrap_or(0);
            let pair_slots: Vec<usize> = (0..rt.quorum_endpoints.len())
                .map(|p| intro_mat.slots[(idx0 + p) % INTRO_BUCKET_SIZE])
                .collect();

            if let Err(err) = submit_secret_shared_purb(
                &rt.quorum_endpoints,
                rt.domain_bits,
                epoch,
                &pair_slots,
                &accepted.intro_purb,
                rt.socks5_proxy,
            )
            .await
            {
                rt.drop_queue
                    .lock()
                    .await
                    .items
                    .push_front(WebDropItem::PendingSubmission {
                        sender_alias,
                        envelope,
                    });
                return Err(err);
            }

            envelope.coarse_epoch_utc = epoch.saturating_add(1);
            let serialized = Zeroizing::new(
                postcard::to_stdvec(&envelope).map_err(|_| DaemonError::Serialization)?,
            );
            let flags = if envelope.burn_after_read {
                FLAG_BURN_AFTER_READ
            } else {
                0
            };
            let (msg_id, merkle_root, slices) = plan_purb_chunks(&serialized, flags)?;
            let total_chunks = slices.len() as u16;
            let next_dh = accepted.ratchet.ensure_staged_dh_pub();

            let mut iter = slices.into_iter().enumerate();
            if let Some((idx0_chunk, first_slice)) = iter.next() {
                let remaining: Vec<(u16, Zeroizing<Vec<u8>>)> =
                    iter.map(|(i, s)| (i as u16, Zeroizing::new(s))).collect();
                rt.drop_queue
                    .lock()
                    .await
                    .items
                    .push_front(WebDropItem::Chunk {
                        ratchet: Box::new(accepted.ratchet),
                        msg_id,
                        merkle_root,
                        flags,
                        next_dh,
                        chunk_idx: idx0_chunk as u16,
                        total_chunks,
                        payload_slice: Zeroizing::new(first_slice),
                        remaining_slices: remaining,
                    });
            }
            Ok(true)
        }
        WebDropItem::Chunk {
            mut ratchet,
            msg_id,
            merkle_root,
            flags,
            next_dh,
            chunk_idx,
            total_chunks,
            payload_slice,
            mut remaining_slices,
        } => {
            let mut candidate_ratchet = (*ratchet).clone();
            let Ok(mat) = candidate_ratchet.derive_send_for_epoch(epoch, num_slots) else {
                rt.drop_queue
                    .lock()
                    .await
                    .items
                    .push_front(WebDropItem::Chunk {
                        ratchet,
                        msg_id,
                        merkle_root,
                        flags,
                        next_dh,
                        chunk_idx,
                        total_chunks,
                        payload_slice,
                        remaining_slices,
                    });
                return Ok(false);
            };
            let purb = seal_purb_chunk(
                &mat.purb_key,
                &mat.dv_mac_key,
                epoch,
                msg_id,
                chunk_idx,
                total_chunks,
                flags,
                next_dh,
                merkle_root,
                &payload_slice,
            )?;
            let pair_slots: Vec<usize> = (0..rt.quorum_endpoints.len())
                .map(|p| {
                    derive_pair_slot(mat.slot_primary, mat.slot_secondary, p, epoch, num_slots)
                })
                .collect();

            if let Err(err) = submit_secret_shared_purb(
                &rt.quorum_endpoints,
                rt.domain_bits,
                epoch,
                &pair_slots,
                &purb,
                rt.socks5_proxy,
            )
            .await
            {
                rt.drop_queue
                    .lock()
                    .await
                    .items
                    .push_front(WebDropItem::Chunk {
                        ratchet,
                        msg_id,
                        merkle_root,
                        flags,
                        next_dh,
                        chunk_idx,
                        total_chunks,
                        payload_slice,
                        remaining_slices,
                    });
                return Err(err);
            }

            *ratchet = candidate_ratchet;
            if !remaining_slices.is_empty() {
                let (next_idx, next_slice) = remaining_slices.remove(0);
                rt.drop_queue
                    .lock()
                    .await
                    .items
                    .push_front(WebDropItem::Chunk {
                        ratchet,
                        msg_id,
                        merkle_root,
                        flags,
                        next_dh,
                        chunk_idx: next_idx,
                        total_chunks,
                        payload_slice: next_slice,
                        remaining_slices,
                    });
            }
            Ok(true)
        }
    }
}

async fn submit_secret_shared_purb(
    pairs: &[PinnedQuorumPair],
    domain_bits: u8,
    epoch: u64,
    pair_slots: &[usize],
    purb: &[u8; PURB_LEN],
    socks5: Option<SocketAddr>,
) -> Result<(), DaemonError> {
    let shares = split_purb_xor_shares(purb, pairs.len());
    for (pair_idx, ((pair, &slot), share)) in pairs
        .iter()
        .zip(pair_slots.iter())
        .zip(shares.iter())
        .enumerate()
    {
        let (k0, k1) = VdpfKey::generate_write(slot, domain_bits, share)?;
        let mut write_id = [0u8; 16];
        OsRng.fill_bytes(&mut write_id);

        let iso0 = Socks5Isolation {
            purpose: "drop",
            pair_idx,
            peer_bit: 0,
        };
        let iso1 = Socks5Isolation {
            purpose: "drop",
            pair_idx,
            peer_bit: 1,
        };

        let msg0 = QuorumWireMessage::SubmitWrite {
            epoch,
            write_id,
            key: k0,
        };
        let msg1 = QuorumWireMessage::SubmitWrite {
            epoch,
            write_id,
            key: k1,
        };

        let (r0, r1) = tokio::join!(
            quorum_rpc_exchange(
                &pair.peer0_addr,
                &pair.peer0_pubkey,
                &msg0,
                CLIENT_WRITE_REQ_FRAME,
                socks5,
                socks5.map(|_| &iso0),
                None,
            ),
            quorum_rpc_exchange(
                &pair.peer1_addr,
                &pair.peer1_pubkey,
                &msg1,
                CLIENT_WRITE_REQ_FRAME,
                socks5,
                socks5.map(|_| &iso1),
                None,
            ),
        );

        match (r0?, r1?) {
            (
                QuorumWireMessage::WriteAck { accepted: true, .. },
                QuorumWireMessage::WriteAck { accepted: true, .. },
            ) => {}
            _ => {
                return Err(DaemonError::Config(
                    "quorum peer rejected web-drop VDPF share".into(),
                ));
            }
        }
    }
    Ok(())
}

async fn write_http(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
) -> Result<(), std::io::Error> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let cookie_line = match set_cookie {
        Some(c) => format!("Set-Cookie: {c}\r\n"),
        None => String::new(),
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         {cookie_line}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(HTTP_SERVER_IO_TIMEOUT, async {
        stream.write_all(hdr.as_bytes()).await?;
        stream.write_all(body).await?;
        let _ = stream.shutdown().await;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP write timed out"))?
}

fn parse_form_urlencoded(raw: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let s = String::from_utf8_lossy(raw);
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const THEME_TOGGLE_JS: &str = r#"(function() {
  var btn = document.getElementById('theme-toggle');
  var root = document.documentElement;
  if (!btn) { return; }
  btn.addEventListener('click', function() {
    var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    btn.textContent = next === 'dark' ? 'Switch to Light Theme' : 'Switch to Dark Theme';
  });
})();
"#;

const DROP_PAGE_CSS: &str = r#":root {
  --bg: #0F1215;
  --panel: #171C21;
  --fg: #ECEFF4;
  --muted: #9AA5B4;
  --accent: #D49B35;
  --alert: #F07167;
  --btn-fg: #0F1215;
}
html[data-theme="light"] {
  --bg: #F7F5F0;
  --panel: #EDE9E0;
  --fg: #181A1D;
  --muted: #525860;
  --accent: #8A5600;
  --alert: #B42318;
  --btn-fg: #F7F5F0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: clamp(0.9375rem, 0.9rem + 0.25vw, 1.05rem);
  line-height: 1.55;
}
a[href], button, summary, select, label[for], input[type="checkbox"] {
  cursor: pointer;
}
[disabled] {
  cursor: not-allowed;
  opacity: 0.6;
}
:focus-visible {
  outline: 3px solid var(--accent);
  outline-offset: 2px;
}
.wrap {
  max-width: 1080px;
  margin: 0 auto;
  padding: clamp(1rem, 2.5vw, 2rem);
}
header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  border-bottom: 2px solid var(--accent);
  padding-bottom: 1rem;
  margin-bottom: 1.5rem;
}
h1 {
  font-size: clamp(1.25rem, 1.1rem + 0.8vw, 1.75rem);
  margin: 0;
}
h2 {
  font-size: clamp(1.05rem, 1rem + 0.35vw, 1.25rem);
  margin: 0 0 0.75rem 0;
}
nav {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: center;
}
nav a {
  color: var(--fg);
  text-decoration: underline;
  padding: 0.65rem 0.85rem;
  min-height: 44px;
  min-width: 44px;
  display: inline-flex;
  align-items: center;
  border: 1px solid var(--muted);
}
nav a:hover, nav a:active {
  border-color: var(--accent);
  color: var(--accent);
}
button {
  min-height: 44px;
  min-width: 44px;
  padding: 0.65rem 1.1rem;
  font-family: inherit;
  font-size: inherit;
  font-weight: 700;
  border: 2px solid var(--accent);
  background: var(--accent);
  color: var(--btn-fg);
}
button:hover {
  outline: 2px solid var(--fg);
  text-decoration: underline;
}
button:active {
  transform: translateY(1px);
}
button.secondary {
  background: var(--panel);
  color: var(--fg);
  border: 2px solid var(--muted);
}
button.secondary:hover {
  border-color: var(--accent);
}
.grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 1.5rem;
}
@media (min-width: 640px) {
  .meta-pairs {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 1rem;
  }
}
@media (min-width: 960px) {
  .grid {
    grid-template-columns: 0.9fr 1.3fr;
    align-items: start;
  }
  .meta-pairs {
    grid-template-columns: 1fr;
  }
}
.panel {
  background: var(--panel);
  border: 1px solid var(--muted);
  padding: clamp(1rem, 2vw, 1.5rem);
}
.muted {
  color: var(--muted);
  overflow-wrap: anywhere;
}
.status {
  padding: 0.85rem 1rem;
  border: 2px solid var(--muted);
  margin-bottom: 1.25rem;
}
.status-err {
  border-color: var(--alert);
  color: var(--alert);
}
.status-ok {
  border-color: var(--accent);
}
.field {
  margin-bottom: 1rem;
}
label {
  display: block;
  margin-bottom: 0.35rem;
  font-weight: 700;
}
input[type="text"], textarea {
  width: 100%;
  min-height: 44px;
  padding: 0.65rem 0.75rem;
  background: var(--bg);
  color: var(--fg);
  border: 2px solid var(--muted);
  font-family: inherit;
  font-size: inherit;
}
textarea {
  min-height: 150px;
  resize: vertical;
}
.check-row {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  min-height: 44px;
  margin-bottom: 1.1rem;
}
.check-row input[type="checkbox"] {
  width: 24px;
  height: 24px;
  accent-color: var(--accent);
}
.check-row label {
  margin: 0;
  padding: 0.5rem 0;
}
code {
  word-break: break-all;
}
footer {
  margin-top: 2rem;
  padding-top: 1rem;
  border-top: 1px solid var(--muted);
  color: var(--muted);
}
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
"#;

fn render_drop_page_html(
    rt: &GatewayRuntime,
    beacon: &ClearnetBeacon,
    csrf_token: &str,
    error_banner: Option<&str>,
    success_banner: Option<&str>,
) -> String {
    let handle_esc = html_escape(&rt.handle);
    let url_esc = html_escape(&beacon.public_url);
    let email_esc = html_escape(&beacon.email_alias);
    let fp_esc = html_escape(&beacon.pq_fingerprint);
    let invite_esc = html_escape(&beacon.invite_uri);
    let csrf_esc = html_escape(csrf_token);
    let slots = 1usize << rt.domain_bits;
    let epoch_secs = (rt.epoch_ms as f64) / 1000.0;
    let quorum_count = rt.quorum_endpoints.len();

    let status_html = if let Some(err) = error_banner {
        format!(
            "<div class=\"status status-err\" role=\"alert\"><strong>[ERR]</strong> {}</div>",
            html_escape(err)
        )
    } else if let Some(ok) = success_banner {
        format!(
            "<div class=\"status status-ok\" role=\"status\"><strong>[QUEUED]</strong> {}</div>",
            html_escape(ok)
        )
    } else {
        "<div class=\"status status-idle\" role=\"status\"><strong>[READY]</strong> Web form submissions are encrypted in gateway RAM and queued for constant-rate VDPF transmission. Use a local AnonMail client for end-to-end encryption.</div>".to_string()
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{handle_esc} - AnonMail Clearnet Drop (NMEP/1)</title>
<link rel="stylesheet" href="/assets/drop.css">
</head>
<body>
<div class="wrap">
<header>
  <div>
    <h1>{handle_esc} (NMEP/1 Clearnet Drop)</h1>
    <div class="muted">{url_esc}</div>
  </div>
  <nav aria-label="Page sections">
    <a href="#beacon">Beacon</a>
    <a href="#compose">Send Drop</a>
    <a href="/.well-known/nmep/{handle_esc}">Beacon JSON</a>
    <button type="button" id="theme-toggle" class="secondary">Switch to Light Theme</button>
  </nav>
</header>
<main>
  {status_html}
  <div class="grid">
    <section id="beacon" class="panel" aria-labelledby="beacon-heading">
      <h2 id="beacon-heading">Node Identity and Parameters</h2>
      <div class="meta-pairs">
        <div>
          <p><strong>Email alias:</strong><br><span class="muted">{email_esc}</span></p>
          <p><strong>PQ key fingerprint:</strong><br><code>{fp_esc}</code></p>
        </div>
        <div>
          <p><strong>Active protocol parameters:</strong><br><span class="muted">{epoch_secs:.1}s epoch / {slots} slots / {quorum_count} quorum pair(s)</span></p>
          <p><strong>CLI / invite token:</strong><br><code class="muted">{invite_esc}</code></p>
        </div>
      </div>
    </section>
    <section id="compose" class="panel" aria-labelledby="compose-heading">
      <h2 id="compose-heading">Send Gateway Drop</h2>
      <form method="post" action="/u/{handle_esc}/drop">
        <input type="hidden" name="csrf_token" value="{csrf_esc}">
        <div class="field">
          <label for="sender_alias">Sender alias (optional, encrypted to recipient)</label>
          <input id="sender_alias" name="sender_alias" type="text" placeholder="Your alias or blank for web-drop">
        </div>
        <div class="field">
          <label for="subject">Subject</label>
          <input id="subject" name="subject" type="text" placeholder="Short subject line" required>
        </div>
        <div class="field">
          <label for="body">Message</label>
          <textarea id="body" name="body" placeholder="Write your message here..." required></textarea>
        </div>
        <div class="check-row">
          <input id="burn_after_read" name="burn_after_read" type="checkbox" value="1">
          <label for="burn_after_read">Flag message for burn-on-read erasure</label>
        </div>
        <button type="submit">Queue Drop</button>
      </form>
    </section>
  </div>
</main>
<footer>
  Self-hosted NMEP/1 clearnet gateway. Browser drops are encrypted in gateway RAM with X25519 + ML-KEM-768 and queued for constant-rate VDPF transmission into volatile RAM slabs.
</footer>
</div>
<script src="/assets/theme.js" defer></script>
</body>
</html>"##
    )
}
