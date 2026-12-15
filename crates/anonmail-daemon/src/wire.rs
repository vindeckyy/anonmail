use anonmail_crypto::{
    checked_x25519, pir::pir_req_frame_bytes, MAX_DOMAIN_BITS, MIN_DOMAIN_BITS, PURB_LEN,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

pub const CLIENT_WRITE_REQ_FRAME: usize = 4608;
pub const CLIENT_WRITE_RESP_FRAME: usize = 256;
pub const CLIENT_PIR_REQ_FRAME: usize = 1024;
pub const CLIENT_PIR_RESP_FRAME: usize = 16896;
pub const CLIENT_MAX_RECV_FRAME: usize = CLIENT_PIR_RESP_FRAME + 64;
pub const DEFAULT_WIRE_TIMEOUT: Duration = Duration::from_secs(15);

const NOISE_NK_PROLOGUE: &[u8] = b"nmep-v1-noise-nk-25519-xchachapoly-blake3";
const NOISE_KK_PROLOGUE: &[u8] = b"nmep-v1-noise-kk-25519-xchachapoly-blake3";
const HANDSHAKE_MSG_LEN: usize = 32 + 16 + 32;
const DIR_I2R: u8 = 0x01;
const DIR_R2I: u8 = 0x02;
const READ_CHUNK_CAP: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireDirection {
    Send,
    Recv,
}

pub type WireTapObserver = Arc<dyn Fn(WireDirection, usize) + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Isolation {
    pub purpose: &'static str,
    pub pair_idx: usize,
    pub peer_bit: u8,
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("SOCKS5 handshake failure: {0}")]
    Socks5(String),
    #[error("peer static key or handshake authentication failed")]
    AuthenticationFailed,
    #[error("invalid X25519 public key")]
    InvalidKey,
    #[error("wire operation timed out")]
    Timeout,
    #[error("frame sequence counter exhausted")]
    SequenceExhausted,
    #[error("frame exceeds target padded capacity ({0} > {1})")]
    FrameTooLarge(usize, usize),
    #[error("frame AEAD decryption failed")]
    AeadFailed,
    #[error("serialization failure")]
    Serialization,
}

pub fn client_pir_req_frame(domain_bits: u8) -> Result<usize, WireError> {
    pir_req_frame_bytes(domain_bits).map_err(|_| WireError::Serialization)
}

pub fn quorum_client_max_req_frame(domain_bits: u8) -> Result<usize, WireError> {
    let pir_cap = client_pir_req_frame(domain_bits)?;
    CLIENT_WRITE_REQ_FRAME
        .max(pir_cap)
        .checked_add(64)
        .ok_or(WireError::Serialization)
}

pub fn quorum_seal_max_frame(domain_bits: u8) -> Result<usize, WireError> {
    if !(MIN_DOMAIN_BITS..=MAX_DOMAIN_BITS).contains(&domain_bits) {
        return Err(WireError::Serialization);
    }
    let slab_bytes = (1usize << domain_bits)
        .checked_mul(PURB_LEN)
        .ok_or(WireError::Serialization)?;
    slab_bytes
        .checked_add(256 * 1024)
        .ok_or(WireError::Serialization)
}

// Scales inter-peer seal I/O timeouts so 32-64 MiB slabs (d=13..14) do not time out over Tor.
pub fn quorum_seal_io_timeout(domain_bits: u8) -> Duration {
    let clamped = domain_bits.clamp(MIN_DOMAIN_BITS, MAX_DOMAIN_BITS);
    let slab_bytes = (1u64 << clamped).saturating_mul(PURB_LEN as u64);
    // Allow 15s baseline + 1s per 256 KiB of slab data (~31s at d=10, ~143s at d=13, ~271s at d=14).
    let extra_secs = slab_bytes / (256 * 1024);
    DEFAULT_WIRE_TIMEOUT.saturating_add(Duration::from_secs(extra_secs))
}

pub fn is_onion_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("onion")
        || trimmed
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("onion"))
}

pub fn validate_static_pubkey(pk: &[u8; 32]) -> Result<(), WireError> {
    let probe_a = X25519Secret::from([0x09u8; 32]);
    if checked_x25519(&probe_a, pk).is_ok() {
        return Ok(());
    }
    // Retry with a second scalar only in case pk equals the first probe's public point.
    let probe_b = X25519Secret::from([0x17u8; 32]);
    checked_x25519(&probe_b, pk).map_err(|_| WireError::InvalidKey)?;
    Ok(())
}

pub fn encode_x25519_pubkey(pk: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(pk)
}

pub fn decode_x25519_pubkey(encoded: &str) -> Result<[u8; 32], WireError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.trim())
        .map_err(|_| WireError::InvalidKey)?;
    let pk: [u8; 32] = decoded.try_into().map_err(|_| WireError::InvalidKey)?;
    validate_static_pubkey(&pk)?;
    Ok(pk)
}

pub fn format_pinned_endpoint(endpoint: &str, pubkey: &[u8; 32]) -> String {
    let encoded = encode_x25519_pubkey(pubkey);
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        format!("{endpoint}{sep}pk={encoded}")
    } else {
        format!("{endpoint}#pk={encoded}")
    }
}

pub fn parse_pinned_endpoint(raw: &str) -> Result<(String, Option<[u8; 32]>), WireError> {
    let trimmed = raw.trim();
    if let Some((base, frag)) = trimmed.split_once("#pk=") {
        if base.contains('#') || frag.contains('#') {
            return Err(WireError::InvalidKey);
        }
        // Reject conflicting ?pk= alongside #pk= so callers cannot hide a second pin.
        if let Some((_, query)) = base.split_once('?') {
            if query.split('&').any(|part| part.starts_with("pk=")) {
                return Err(WireError::InvalidKey);
            }
        }
        let pk = decode_x25519_pubkey(frag)?;
        return Ok((base.to_string(), Some(pk)));
    }
    if let Some((base, query)) = trimmed.split_once('?') {
        if base.contains('#') || query.contains('#') {
            return Err(WireError::InvalidKey);
        }
        let mut kept = Vec::new();
        let mut found_pk = None;
        for part in query.split('&') {
            if let Some(val) = part.strip_prefix("pk=") {
                if found_pk.is_some() {
                    return Err(WireError::InvalidKey);
                }
                found_pk = Some(decode_x25519_pubkey(val)?);
            } else if !part.is_empty() {
                kept.push(part);
            }
        }
        let clean = if kept.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{}", kept.join("&"))
        };
        return Ok((clean, found_pk));
    }
    Ok((trimmed.to_string(), None))
}

pub fn frame_aead_aad(direction: u8, seq: u64, frame_len: u32) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[0] = direction;
    aad[1..9].copy_from_slice(&seq.to_le_bytes());
    aad[9..13].copy_from_slice(&frame_len.to_le_bytes());
    aad
}

fn make_seq_nonce(seq: u64) -> XNonce {
    let mut bytes = [0u8; 24];
    bytes[16..24].copy_from_slice(&seq.to_le_bytes());
    *XNonce::from_slice(&bytes)
}

fn generate_ephemeral_x25519(avoid_peer: &[u8; 32]) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    loop {
        let mut sec = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *sec);
        let static_sec = X25519Secret::from(*sec);
        let pub_bytes = X25519Public::from(&static_sec).to_bytes();
        if checked_x25519(&static_sec, avoid_peer).is_ok()
            && validate_static_pubkey(&pub_bytes).is_ok()
        {
            return (sec, pub_bytes);
        }
    }
}

fn derive_nk_client_tag(
    server_static_pub: &[u8; 32],
    client_eph_pub: &[u8; 32],
    client_salt: &[u8; 16],
    es: &[u8; 32],
) -> [u8; 32] {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-nk-client-tag"));
    h.update(NOISE_NK_PROLOGUE);
    h.update(server_static_pub);
    h.update(client_eph_pub);
    h.update(client_salt);
    h.update(es);
    let out = Zeroizing::new(h.finalize());
    *out.as_bytes()
}

#[allow(clippy::too_many_arguments)]
fn derive_nk_session(
    is_initiator: bool,
    server_static_pub: &[u8; 32],
    client_eph_pub: &[u8; 32],
    server_eph_pub: &[u8; 32],
    client_salt: &[u8; 16],
    server_salt: &[u8; 16],
    es: &[u8; 32],
    ee: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, [u8; 32]) {
    let feed = |h: &mut blake3::Hasher| {
        h.update(NOISE_NK_PROLOGUE);
        h.update(es);
        h.update(ee);
        h.update(server_static_pub);
        h.update(client_eph_pub);
        h.update(server_eph_pub);
        h.update(client_salt);
        h.update(server_salt);
    };

    let mut h_i2r = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-wire-i2r"));
    feed(&mut h_i2r);
    let out_i2r = Zeroizing::new(h_i2r.finalize());
    let k_i2r = Zeroizing::new(*out_i2r.as_bytes());

    let mut h_r2i = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-wire-r2i"));
    feed(&mut h_r2i);
    let out_r2i = Zeroizing::new(h_r2i.finalize());
    let k_r2i = Zeroizing::new(*out_r2i.as_bytes());

    let mut h_conf = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-nk-server-confirm"));
    feed(&mut h_conf);
    let out_conf = Zeroizing::new(h_conf.finalize());
    let server_confirm = *out_conf.as_bytes();

    if is_initiator {
        (k_i2r, k_r2i, server_confirm)
    } else {
        (k_r2i, k_i2r, server_confirm)
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_kk_init_tag(
    init_static_pub: &[u8; 32],
    resp_static_pub: &[u8; 32],
    init_eph_pub: &[u8; 32],
    init_salt: &[u8; 16],
    ss: &[u8; 32],
    es: &[u8; 32],
) -> [u8; 32] {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-kk-init-tag"));
    h.update(NOISE_KK_PROLOGUE);
    h.update(init_static_pub);
    h.update(resp_static_pub);
    h.update(init_eph_pub);
    h.update(init_salt);
    h.update(ss);
    h.update(es);
    let out = Zeroizing::new(h.finalize());
    *out.as_bytes()
}

#[allow(clippy::too_many_arguments)]
fn derive_kk_session(
    is_initiator: bool,
    init_static_pub: &[u8; 32],
    resp_static_pub: &[u8; 32],
    init_eph_pub: &[u8; 32],
    resp_eph_pub: &[u8; 32],
    init_salt: &[u8; 16],
    resp_salt: &[u8; 16],
    ss: &[u8; 32],
    es: &[u8; 32],
    se: &[u8; 32],
    ee: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, [u8; 32]) {
    let feed = |h: &mut blake3::Hasher| {
        h.update(NOISE_KK_PROLOGUE);
        h.update(ss);
        h.update(es);
        h.update(se);
        h.update(ee);
        h.update(init_static_pub);
        h.update(resp_static_pub);
        h.update(init_eph_pub);
        h.update(resp_eph_pub);
        h.update(init_salt);
        h.update(resp_salt);
    };

    let mut h_i2r = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-wire-i2r"));
    feed(&mut h_i2r);
    let out_i2r = Zeroizing::new(h_i2r.finalize());
    let k_i2r = Zeroizing::new(*out_i2r.as_bytes());

    let mut h_r2i = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-wire-r2i"));
    feed(&mut h_r2i);
    let out_r2i = Zeroizing::new(h_r2i.finalize());
    let k_r2i = Zeroizing::new(*out_r2i.as_bytes());

    let mut h_conf = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-kk-resp-confirm"));
    feed(&mut h_conf);
    let out_conf = Zeroizing::new(h_conf.finalize());
    let resp_confirm = *out_conf.as_bytes();

    if is_initiator {
        (k_i2r, k_r2i, resp_confirm)
    } else {
        (k_r2i, k_i2r, resp_confirm)
    }
}

pub fn parse_host_port(target: &str) -> Result<(String, u16), WireError> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(WireError::Socks5("invalid host:port target".into()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once("]:") else {
            return Err(WireError::Socks5("invalid bracketed IPv6 target".into()));
        };
        let port: u16 = after
            .parse()
            .map_err(|_| WireError::Socks5("invalid port".into()))?;
        if port == 0 {
            return Err(WireError::Socks5("port must be non-zero".into()));
        }
        let _: Ipv6Addr = ip_part
            .parse()
            .map_err(|_| WireError::Socks5("invalid IPv6 literal".into()))?;
        return Ok((ip_part.to_string(), port));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| WireError::Socks5("invalid host:port target".into()))?;
    if host.is_empty() || host.contains(':') {
        return Err(WireError::Socks5("invalid host in target".into()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| WireError::Socks5("invalid port".into()))?;
    if port == 0 {
        return Err(WireError::Socks5("port must be non-zero".into()));
    }
    Ok((host.to_string(), port))
}

pub async fn connect_raw_or_socks5(
    target: &str,
    socks5_proxy: Option<SocketAddr>,
) -> Result<TcpStream, WireError> {
    connect_raw_or_socks5_isolated(target, socks5_proxy, None).await
}

pub async fn connect_raw_or_socks5_isolated(
    target: &str,
    socks5_proxy: Option<SocketAddr>,
    isolation: Option<&Socks5Isolation>,
) -> Result<TcpStream, WireError> {
    let (host, port) = parse_host_port(target)?;
    let deadline = tokio::time::Instant::now() + DEFAULT_WIRE_TIMEOUT;

    if let Some(proxy_addr) = socks5_proxy {
        let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(proxy_addr))
            .await
            .map_err(|_| WireError::Timeout)??;
        stream.set_nodelay(true)?;

        // Request RFC 1929 username/password auth when isolation is requested so Tor separates circuits.
        if let Some(iso) = isolation {
            tokio::time::timeout_at(deadline, stream.write_all(&[0x05, 0x01, 0x02]))
                .await
                .map_err(|_| WireError::Timeout)??;
            let mut method_resp = [0u8; 2];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut method_resp))
                .await
                .map_err(|_| WireError::Timeout)??;
            if method_resp != [0x05, 0x02] {
                return Err(WireError::Socks5(
                    "proxy rejected RFC 1929 IsolateSOCKSAuth greeting".into(),
                ));
            }

            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let mut pass = String::with_capacity(32);
            for b in nonce {
                use std::fmt::Write;
                let _ = write!(&mut pass, "{b:02x}");
            }
            let user = format!("nmep-{}-{}-{}", iso.purpose, iso.pair_idx, iso.peer_bit);
            let ubytes = user.as_bytes();
            let pbytes = pass.as_bytes();
            if ubytes.len() > 255 || pbytes.len() > 255 {
                return Err(WireError::Socks5(
                    "SOCKS5 isolation credentials too long".into(),
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + ubytes.len() + pbytes.len());
            auth_req.push(0x01);
            auth_req.push(ubytes.len() as u8);
            auth_req.extend_from_slice(ubytes);
            auth_req.push(pbytes.len() as u8);
            auth_req.extend_from_slice(pbytes);
            tokio::time::timeout_at(deadline, stream.write_all(&auth_req))
                .await
                .map_err(|_| WireError::Timeout)??;
            let mut auth_resp = [0u8; 2];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut auth_resp))
                .await
                .map_err(|_| WireError::Timeout)??;
            if auth_resp != [0x01, 0x00] {
                return Err(WireError::Socks5(
                    "proxy rejected RFC 1929 isolation auth".into(),
                ));
            }
        } else {
            tokio::time::timeout_at(deadline, stream.write_all(&[0x05, 0x01, 0x00]))
                .await
                .map_err(|_| WireError::Timeout)??;
            let mut method_resp = [0u8; 2];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut method_resp))
                .await
                .map_err(|_| WireError::Timeout)??;
            if method_resp != [0x05, 0x00] {
                return Err(WireError::Socks5("proxy rejected no-auth greeting".into()));
            }
        }

        let mut req = Vec::with_capacity(7 + host.len());
        req.push(0x05);
        req.push(0x01);
        req.push(0x00);
        if let Ok(ip4) = host.parse::<Ipv4Addr>() {
            req.push(0x01);
            req.extend_from_slice(&ip4.octets());
        } else if let Ok(ip6) = host.parse::<Ipv6Addr>() {
            req.push(0x04);
            req.extend_from_slice(&ip6.octets());
        } else {
            let hbytes = host.as_bytes();
            if hbytes.len() > 255 {
                return Err(WireError::Socks5("hostname too long".into()));
            }
            req.push(0x03);
            req.push(hbytes.len() as u8);
            req.extend_from_slice(hbytes);
        }
        req.extend_from_slice(&port.to_be_bytes());
        tokio::time::timeout_at(deadline, stream.write_all(&req))
            .await
            .map_err(|_| WireError::Timeout)??;

        let mut hdr = [0u8; 4];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut hdr))
            .await
            .map_err(|_| WireError::Timeout)??;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(WireError::Socks5(format!("CONNECT failed code {}", hdr[1])));
        }
        match hdr[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                tokio::time::timeout_at(deadline, stream.read_exact(&mut rest))
                    .await
                    .map_err(|_| WireError::Timeout)??;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                tokio::time::timeout_at(deadline, stream.read_exact(&mut rest))
                    .await
                    .map_err(|_| WireError::Timeout)??;
            }
            0x03 => {
                let mut len = [0u8; 1];
                tokio::time::timeout_at(deadline, stream.read_exact(&mut len))
                    .await
                    .map_err(|_| WireError::Timeout)??;
                let mut rest = vec![0u8; len[0] as usize + 2];
                tokio::time::timeout_at(deadline, stream.read_exact(&mut rest))
                    .await
                    .map_err(|_| WireError::Timeout)??;
            }
            _ => return Err(WireError::Socks5("unknown ATYP in SOCKS5 reply".into())),
        }
        Ok(stream)
    } else {
        // RFC 7686: never leak .onion hostnames to clearnet system DNS.
        if is_onion_host(&host) {
            return Err(WireError::Socks5(
                "refusing direct connection to .onion address without SOCKS5 proxy".into(),
            ));
        }
        let addrs: Vec<SocketAddr> =
            tokio::time::timeout_at(deadline, tokio::net::lookup_host((host.as_str(), port)))
                .await
                .map_err(|_| WireError::Timeout)??
                .collect();
        if addrs.is_empty() {
            return Err(WireError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "DNS returned no addresses",
            )));
        }
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    stream.set_nodelay(true)?;
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = Some(WireError::Io(e)),
                Err(_) => return Err(WireError::Timeout),
            }
        }
        Err(last_err.unwrap_or(WireError::Timeout))
    }
}

pub struct NoiseStream {
    stream: TcpStream,
    is_initiator: bool,
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_seq: u64,
    recv_seq: u64,
    max_recv_frame_len: usize,
    io_timeout: Duration,
    tap: Option<WireTapObserver>,
}

impl Drop for NoiseStream {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

impl NoiseStream {
    pub fn set_io_timeout(&mut self, timeout: Duration) {
        self.io_timeout = timeout.max(Duration::from_millis(50));
    }

    pub fn set_max_recv_frame_len(&mut self, max_len: usize) {
        self.max_recv_frame_len = max_len.max(64);
    }

    // Authenticated Noise-NK-style client handshake binding server static key into es + ee and transcript.
    pub async fn connect_authenticated(
        target: &str,
        expected_server_pub: &[u8; 32],
        socks5_proxy: Option<SocketAddr>,
        isolation: Option<&Socks5Isolation>,
        tap: Option<WireTapObserver>,
    ) -> Result<Self, WireError> {
        validate_static_pubkey(expected_server_pub)?;
        let (clean_target, embedded_pk) = parse_pinned_endpoint(target)?;
        if let Some(pk) = embedded_pk {
            if !bool::from(pk.ct_eq(expected_server_pub)) {
                return Err(WireError::AuthenticationFailed);
            }
        }

        let mut stream =
            connect_raw_or_socks5_isolated(&clean_target, socks5_proxy, isolation).await?;

        let (ce_sec_bytes, ce_pub) = generate_ephemeral_x25519(expected_server_pub);
        let ce_sec = X25519Secret::from(*ce_sec_bytes);
        let mut client_salt = [0u8; 16];
        OsRng.fill_bytes(&mut client_salt);

        let es = checked_x25519(&ce_sec, expected_server_pub)
            .map_err(|_| WireError::AuthenticationFailed)?;
        let client_tag = derive_nk_client_tag(expected_server_pub, &ce_pub, &client_salt, &es);

        let deadline = tokio::time::Instant::now() + DEFAULT_WIRE_TIMEOUT;
        let mut hello = [0u8; HANDSHAKE_MSG_LEN];
        hello[0..32].copy_from_slice(&ce_pub);
        hello[32..48].copy_from_slice(&client_salt);
        hello[48..80].copy_from_slice(&client_tag);
        tokio::time::timeout_at(deadline, stream.write_all(&hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        let mut server_hello = [0u8; HANDSHAKE_MSG_LEN];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut server_hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        let mut se_pub = [0u8; 32];
        let mut server_salt = [0u8; 16];
        let mut server_confirm = [0u8; 32];
        se_pub.copy_from_slice(&server_hello[0..32]);
        server_salt.copy_from_slice(&server_hello[32..48]);
        server_confirm.copy_from_slice(&server_hello[48..80]);

        let ee = checked_x25519(&ce_sec, &se_pub).map_err(|_| WireError::InvalidKey)?;
        drop(ce_sec_bytes);

        let (send_key, recv_key, expected_confirm) = derive_nk_session(
            true,
            expected_server_pub,
            &ce_pub,
            &se_pub,
            &client_salt,
            &server_salt,
            &es,
            &ee,
        );
        if !bool::from(server_confirm.ct_eq(&expected_confirm)) {
            return Err(WireError::AuthenticationFailed);
        }

        Ok(Self {
            stream,
            is_initiator: true,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
            max_recv_frame_len: CLIENT_MAX_RECV_FRAME,
            io_timeout: DEFAULT_WIRE_TIMEOUT,
            tap,
        })
    }

    // Authenticated Noise-NK-style server handshake verifying client es commitment before responding.
    pub async fn accept_authenticated(
        mut stream: TcpStream,
        server_static_sec: &[u8; 32],
        max_recv_frame_len: usize,
    ) -> Result<Self, WireError> {
        stream.set_nodelay(true)?;
        let s_sec = X25519Secret::from(*server_static_sec);
        let s_pub = X25519Public::from(&s_sec).to_bytes();

        let deadline = tokio::time::Instant::now() + DEFAULT_WIRE_TIMEOUT;
        let mut client_hello = [0u8; HANDSHAKE_MSG_LEN];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut client_hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        let mut ce_pub = [0u8; 32];
        let mut client_salt = [0u8; 16];
        let mut client_tag = [0u8; 32];
        ce_pub.copy_from_slice(&client_hello[0..32]);
        client_salt.copy_from_slice(&client_hello[32..48]);
        client_tag.copy_from_slice(&client_hello[48..80]);

        let es = checked_x25519(&s_sec, &ce_pub).map_err(|_| WireError::InvalidKey)?;
        let expected_tag = derive_nk_client_tag(&s_pub, &ce_pub, &client_salt, &es);
        if !bool::from(client_tag.ct_eq(&expected_tag)) {
            return Err(WireError::AuthenticationFailed);
        }

        let (se_sec_bytes, se_pub) = generate_ephemeral_x25519(&ce_pub);
        let se_sec = X25519Secret::from(*se_sec_bytes);
        let mut server_salt = [0u8; 16];
        OsRng.fill_bytes(&mut server_salt);

        let ee = checked_x25519(&se_sec, &ce_pub).map_err(|_| WireError::InvalidKey)?;
        drop(se_sec_bytes);

        let (send_key, recv_key, server_confirm) = derive_nk_session(
            false,
            &s_pub,
            &ce_pub,
            &se_pub,
            &client_salt,
            &server_salt,
            &es,
            &ee,
        );

        let mut server_hello = [0u8; HANDSHAKE_MSG_LEN];
        server_hello[0..32].copy_from_slice(&se_pub);
        server_hello[32..48].copy_from_slice(&server_salt);
        server_hello[48..80].copy_from_slice(&server_confirm);
        tokio::time::timeout_at(deadline, stream.write_all(&server_hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        Ok(Self {
            stream,
            is_initiator: false,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
            max_recv_frame_len: max_recv_frame_len.max(64),
            io_timeout: DEFAULT_WIRE_TIMEOUT,
            tap: None,
        })
    }

    // Mutually authenticated Noise-KK-style initiator handshake for inter-peer sealing.
    pub async fn connect_mutual(
        target: &str,
        local_static_sec: &[u8; 32],
        expected_remote_pub: &[u8; 32],
        socks5_proxy: Option<SocketAddr>,
        isolation: Option<&Socks5Isolation>,
        max_recv_frame_len: usize,
    ) -> Result<Self, WireError> {
        validate_static_pubkey(expected_remote_pub)?;
        let (clean_target, embedded_pk) = parse_pinned_endpoint(target)?;
        if let Some(pk) = embedded_pk {
            if !bool::from(pk.ct_eq(expected_remote_pub)) {
                return Err(WireError::AuthenticationFailed);
            }
        }

        let local_sec = X25519Secret::from(*local_static_sec);
        let local_pub = X25519Public::from(&local_sec).to_bytes();
        let ss = checked_x25519(&local_sec, expected_remote_pub)
            .map_err(|_| WireError::AuthenticationFailed)?;

        let mut stream =
            connect_raw_or_socks5_isolated(&clean_target, socks5_proxy, isolation).await?;

        let (ie_sec_bytes, ie_pub) = generate_ephemeral_x25519(expected_remote_pub);
        let ie_sec = X25519Secret::from(*ie_sec_bytes);
        let mut init_salt = [0u8; 16];
        OsRng.fill_bytes(&mut init_salt);

        let es = checked_x25519(&ie_sec, expected_remote_pub)
            .map_err(|_| WireError::AuthenticationFailed)?;
        let init_tag = derive_kk_init_tag(
            &local_pub,
            expected_remote_pub,
            &ie_pub,
            &init_salt,
            &ss,
            &es,
        );

        let deadline = tokio::time::Instant::now() + DEFAULT_WIRE_TIMEOUT;
        let mut hello = [0u8; HANDSHAKE_MSG_LEN];
        hello[0..32].copy_from_slice(&ie_pub);
        hello[32..48].copy_from_slice(&init_salt);
        hello[48..80].copy_from_slice(&init_tag);
        tokio::time::timeout_at(deadline, stream.write_all(&hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        let mut resp_hello = [0u8; HANDSHAKE_MSG_LEN];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut resp_hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        let mut re_pub = [0u8; 32];
        let mut resp_salt = [0u8; 16];
        let mut resp_confirm = [0u8; 32];
        re_pub.copy_from_slice(&resp_hello[0..32]);
        resp_salt.copy_from_slice(&resp_hello[32..48]);
        resp_confirm.copy_from_slice(&resp_hello[48..80]);

        let se = checked_x25519(&local_sec, &re_pub).map_err(|_| WireError::InvalidKey)?;
        let ee = checked_x25519(&ie_sec, &re_pub).map_err(|_| WireError::InvalidKey)?;
        drop(ie_sec_bytes);

        let (send_key, recv_key, expected_confirm) = derive_kk_session(
            true,
            &local_pub,
            expected_remote_pub,
            &ie_pub,
            &re_pub,
            &init_salt,
            &resp_salt,
            &ss,
            &es,
            &se,
            &ee,
        );
        if !bool::from(resp_confirm.ct_eq(&expected_confirm)) {
            return Err(WireError::AuthenticationFailed);
        }

        Ok(Self {
            stream,
            is_initiator: true,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
            max_recv_frame_len: max_recv_frame_len.max(64),
            io_timeout: DEFAULT_WIRE_TIMEOUT,
            tap: None,
        })
    }

    // Mutually authenticated Noise-KK-style responder handshake rejecting unpinned callers before reply.
    pub async fn accept_mutual(
        mut stream: TcpStream,
        local_static_sec: &[u8; 32],
        expected_remote_pub: &[u8; 32],
        max_recv_frame_len: usize,
    ) -> Result<Self, WireError> {
        stream.set_nodelay(true)?;
        validate_static_pubkey(expected_remote_pub)?;

        let local_sec = X25519Secret::from(*local_static_sec);
        let local_pub = X25519Public::from(&local_sec).to_bytes();
        let ss = checked_x25519(&local_sec, expected_remote_pub)
            .map_err(|_| WireError::AuthenticationFailed)?;

        let deadline = tokio::time::Instant::now() + DEFAULT_WIRE_TIMEOUT;
        let mut init_hello = [0u8; HANDSHAKE_MSG_LEN];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut init_hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        let mut ie_pub = [0u8; 32];
        let mut init_salt = [0u8; 16];
        let mut init_tag = [0u8; 32];
        ie_pub.copy_from_slice(&init_hello[0..32]);
        init_salt.copy_from_slice(&init_hello[32..48]);
        init_tag.copy_from_slice(&init_hello[48..80]);

        let es = checked_x25519(&local_sec, &ie_pub).map_err(|_| WireError::InvalidKey)?;
        let expected_tag = derive_kk_init_tag(
            expected_remote_pub,
            &local_pub,
            &ie_pub,
            &init_salt,
            &ss,
            &es,
        );
        if !bool::from(init_tag.ct_eq(&expected_tag)) {
            return Err(WireError::AuthenticationFailed);
        }

        let (re_sec_bytes, re_pub) = generate_ephemeral_x25519(&ie_pub);
        let re_sec = X25519Secret::from(*re_sec_bytes);
        let mut resp_salt = [0u8; 16];
        OsRng.fill_bytes(&mut resp_salt);

        let se = checked_x25519(&re_sec, expected_remote_pub)
            .map_err(|_| WireError::AuthenticationFailed)?;
        let ee = checked_x25519(&re_sec, &ie_pub).map_err(|_| WireError::InvalidKey)?;
        drop(re_sec_bytes);

        let (send_key, recv_key, resp_confirm) = derive_kk_session(
            false,
            expected_remote_pub,
            &local_pub,
            &ie_pub,
            &re_pub,
            &init_salt,
            &resp_salt,
            &ss,
            &es,
            &se,
            &ee,
        );

        let mut resp_hello = [0u8; HANDSHAKE_MSG_LEN];
        resp_hello[0..32].copy_from_slice(&re_pub);
        resp_hello[32..48].copy_from_slice(&resp_salt);
        resp_hello[48..80].copy_from_slice(&resp_confirm);
        tokio::time::timeout_at(deadline, stream.write_all(&resp_hello))
            .await
            .map_err(|_| WireError::Timeout)??;

        Ok(Self {
            stream,
            is_initiator: false,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
            max_recv_frame_len: max_recv_frame_len.max(64),
            io_timeout: DEFAULT_WIRE_TIMEOUT,
            tap: None,
        })
    }

    pub async fn send_padded<T: Serialize>(
        &mut self,
        msg: &T,
        padded_inner_len: usize,
    ) -> Result<(), WireError> {
        let body = Zeroizing::new(postcard::to_stdvec(msg).map_err(|_| WireError::Serialization)?);
        let needed = 4usize
            .checked_add(body.len())
            .ok_or(WireError::Serialization)?;
        if needed > padded_inner_len {
            return Err(WireError::FrameTooLarge(needed, padded_inner_len));
        }
        let body_len_u32 = u32::try_from(body.len()).map_err(|_| WireError::Serialization)?;

        let mut plain = Zeroizing::new(vec![0u8; padded_inner_len]);
        OsRng.fill_bytes(&mut plain[needed..]);
        plain[0..4].copy_from_slice(&body_len_u32.to_le_bytes());
        plain[4..needed].copy_from_slice(&body);

        self.write_encrypted_frame(&plain).await
    }

    pub async fn send_var<T: Serialize>(&mut self, msg: &T) -> Result<(), WireError> {
        let body = Zeroizing::new(postcard::to_stdvec(msg).map_err(|_| WireError::Serialization)?);
        let total = 4usize
            .checked_add(body.len())
            .ok_or(WireError::Serialization)?;
        let body_len_u32 = u32::try_from(body.len()).map_err(|_| WireError::Serialization)?;

        let mut plain = Zeroizing::new(Vec::with_capacity(total));
        plain.extend_from_slice(&body_len_u32.to_le_bytes());
        plain.extend_from_slice(&body);
        self.write_encrypted_frame(&plain).await
    }

    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<T, WireError> {
        // Enforce a single wall-clock deadline across length prefix + all incremental reads to defeat Slowloris.
        let deadline = tokio::time::Instant::now() + self.io_timeout;
        let mut len_buf = [0u8; 4];
        tokio::time::timeout_at(deadline, self.stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| WireError::Timeout)??;
        let ct_len_u32 = u32::from_le_bytes(len_buf);
        let ct_len = ct_len_u32 as usize;
        if ct_len < 16 || ct_len > self.max_recv_frame_len {
            return Err(WireError::FrameTooLarge(ct_len, self.max_recv_frame_len));
        }

        // Grow incrementally so an untrusted length header cannot force upfront OOM allocation.
        let mut ct = Vec::with_capacity(ct_len.min(READ_CHUNK_CAP));
        let mut chunk = [0u8; READ_CHUNK_CAP];
        while ct.len() < ct_len {
            let to_read = (ct_len - ct.len()).min(chunk.len());
            let n = tokio::time::timeout_at(deadline, self.stream.read(&mut chunk[..to_read]))
                .await
                .map_err(|_| WireError::Timeout)??;
            if n == 0 {
                return Err(WireError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed stream mid-frame",
                )));
            }
            ct.extend_from_slice(&chunk[..n]);
        }

        if let Some(tap) = &self.tap {
            tap(WireDirection::Recv, 4 + ct.len());
        }

        let seq = self.recv_seq;
        let next_seq = seq.checked_add(1).ok_or(WireError::SequenceExhausted)?;
        let nonce = make_seq_nonce(seq);
        let recv_dir = if self.is_initiator { DIR_R2I } else { DIR_I2R };
        let aad = frame_aead_aad(recv_dir, seq, ct_len_u32);

        let cipher = XChaCha20Poly1305::new((&*self.recv_key).into());
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ct.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| WireError::AeadFailed)?,
        );
        self.recv_seq = next_seq;

        if plain.len() < 4 {
            return Err(WireError::Serialization);
        }
        let payload_len = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
        let end = 4usize
            .checked_add(payload_len)
            .ok_or(WireError::Serialization)?;
        if end > plain.len() {
            return Err(WireError::Serialization);
        }
        postcard::from_bytes(&plain[4..end]).map_err(|_| WireError::Serialization)
    }

    async fn write_encrypted_frame(&mut self, plain: &[u8]) -> Result<(), WireError> {
        let seq = self.send_seq;
        let next_seq = seq.checked_add(1).ok_or(WireError::SequenceExhausted)?;
        let ct_len = plain
            .len()
            .checked_add(16)
            .ok_or(WireError::Serialization)?;
        let frame_len_u32 = u32::try_from(ct_len).map_err(|_| WireError::Serialization)?;

        let nonce = make_seq_nonce(seq);
        let send_dir = if self.is_initiator { DIR_I2R } else { DIR_R2I };
        let aad = frame_aead_aad(send_dir, seq, frame_len_u32);

        let cipher = XChaCha20Poly1305::new((&*self.send_key).into());
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| WireError::AeadFailed)?;
        self.send_seq = next_seq;

        let mut framed = Vec::with_capacity(4 + ct.len());
        framed.extend_from_slice(&frame_len_u32.to_le_bytes());
        framed.extend_from_slice(&ct);

        let deadline = tokio::time::Instant::now() + self.io_timeout;
        tokio::time::timeout_at(deadline, self.stream.write_all(&framed))
            .await
            .map_err(|_| WireError::Timeout)??;
        if let Some(tap) = &self.tap {
            tap(WireDirection::Send, framed.len());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn wire_sequence_overflow_fails_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut s_sec = [0u8; 32];
        OsRng.fill_bytes(&mut s_sec);
        let s_pub = X25519Public::from(&X25519Secret::from(s_sec)).to_bytes();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            NoiseStream::accept_authenticated(sock, &s_sec, 4096)
                .await
                .unwrap()
        });

        let mut cli =
            NoiseStream::connect_authenticated(&addr.to_string(), &s_pub, None, None, None)
                .await
                .unwrap();
        let mut srv_stream = srv.await.unwrap();

        cli.send_seq = u64::MAX;
        let err = cli.send_padded(&42u32, 64).await.unwrap_err();
        assert!(matches!(err, WireError::SequenceExhausted));

        srv_stream.recv_seq = u64::MAX;
        cli.send_seq = 0;
        cli.send_padded(&7u32, 64).await.unwrap();
        let recv_err = srv_stream.recv::<u32>().await.unwrap_err();
        assert!(matches!(recv_err, WireError::SequenceExhausted));
    }

    #[test]
    fn pinned_endpoint_roundtrip_and_ipv6_parsing() {
        let mut sec = [0u8; 32];
        OsRng.fill_bytes(&mut sec);
        let pk = X25519Public::from(&X25519Secret::from(sec)).to_bytes();

        let tcp_pinned = format_pinned_endpoint("127.0.0.1:9000", &pk);
        let (addr, parsed_pk) = parse_pinned_endpoint(&tcp_pinned).unwrap();
        assert_eq!(addr, "127.0.0.1:9000");
        assert_eq!(parsed_pk, Some(pk));

        let http_pinned = format_pinned_endpoint("https://quorum.example/nmep/v1/quorum", &pk);
        let (url, parsed_http_pk) = parse_pinned_endpoint(&http_pinned).unwrap();
        assert_eq!(url, "https://quorum.example/nmep/v1/quorum");
        assert_eq!(parsed_http_pk, Some(pk));

        let (host, port) = parse_host_port("[::1]:9443").unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 9443);

        // Mixed ?pk= and #pk= must be rejected.
        let conflicting = format!(
            "https://quorum.example/nmep/v1/quorum?pk={}#pk={}",
            encode_x25519_pubkey(&pk),
            encode_x25519_pubkey(&pk)
        );
        assert!(matches!(
            parse_pinned_endpoint(&conflicting),
            Err(WireError::InvalidKey)
        ));
    }

    #[tokio::test]
    async fn onion_target_blocked_without_socks5() {
        let err = connect_raw_or_socks5("exampleonionaddr.onion:9000", None)
            .await
            .unwrap_err();
        assert!(matches!(err, WireError::Socks5(_)));
        assert!(is_onion_host("abcd.onion"));
        assert!(is_onion_host("ABCD.ONION."));
        assert!(!is_onion_host("onion.example.com"));
    }

    #[tokio::test]
    async fn slowloris_frame_drip_hits_wall_clock_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut s_sec = [0u8; 32];
        OsRng.fill_bytes(&mut s_sec);
        let s_pub = X25519Public::from(&X25519Secret::from(s_sec)).to_bytes();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ns = NoiseStream::accept_authenticated(sock, &s_sec, 4096)
                .await
                .unwrap();
            ns.set_io_timeout(Duration::from_millis(120));
            ns.recv::<u32>().await
        });

        let mut cli_ns =
            NoiseStream::connect_authenticated(&addr.to_string(), &s_pub, None, None, None)
                .await
                .unwrap();
        // Borrow underlying stream and drip 1 byte every 25ms claiming a 200-byte frame.
        let raw_stream = &mut cli_ns.stream;
        let _ = raw_stream.write_all(&200u32.to_le_bytes()).await;
        for _ in 0..20 {
            if raw_stream.write_all(&[0xAA]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let srv_res = srv.await.unwrap();
        assert!(matches!(srv_res, Err(WireError::Timeout)));
    }
}
