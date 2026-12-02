use crate::{
    quorum_server::{current_unix_ms, epoch_from_unix_ms, QuorumPeerHandle, QuorumWireMessage},
    wire::{
        connect_raw_or_socks5, NoiseStream, WireDirection, WireTapObserver, CLIENT_WRITE_REQ_FRAME,
    },
    DaemonError,
};
use anonmail_airlock::sanitizer::SanitizedEnvelope;
use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite},
    purb::{plan_purb_chunks, seal_purb_chunk, FLAG_BURN_AFTER_READ},
    vdpf::VdpfKey,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, Once, OnceLock,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_rustls::TlsConnector;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

static RUSTLS_INIT: Once = Once::new();
static QUORUM_PUB_CACHE: OnceLock<StdMutex<HashMap<String, [u8; 32]>>> = OnceLock::new();

fn ensure_rustls_provider() {
    RUSTLS_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn pub_cache() -> &'static StdMutex<HashMap<String, [u8; 32]>> {
    QUORUM_PUB_CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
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
}

fn clean_handle(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.contains("..") {
        None
    } else {
        Some(cleaned)
    }
}

fn is_loopback_authority(authority: &str) -> bool {
    let host_only = authority.split(':').next().unwrap_or(authority);
    host_only.eq_ignore_ascii_case("localhost")
        || host_only.starts_with("127.")
        || host_only == "[::1]"
}

pub fn parse_clearnet_recipient(raw: &str) -> Option<ParsedClearnetTarget> {
    let trimmed = raw.trim().trim_matches(|c| c == '<' || c == '>');
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, p.trim_end_matches('/')),
            None => return None,
        };
        if authority.is_empty() {
            return None;
        }
        let handle = if let Some(h) = path.strip_prefix("u/") {
            clean_handle(h.split('/').next()?)?
        } else {
            let h = path.strip_prefix(".well-known/nmep/")?;
            clean_handle(h.split('/').next()?)?
        };
        return Some(ParsedClearnetTarget {
            public_url: format!("{scheme}://{authority}/u/{handle}"),
            beacon_url: format!("{scheme}://{authority}/.well-known/nmep/{handle}"),
            email_alias: format!("{handle}@{authority}"),
            handle,
        });
    }

    if let Some((local, authority)) = trimmed.split_once('@') {
        let auth = authority.trim().trim_end_matches('/');
        if auth.is_empty()
            || auth.eq_ignore_ascii_case("anon.local")
            || auth.eq_ignore_ascii_case("local")
        {
            return None;
        }
        let handle = clean_handle(local)?;
        let scheme = if is_loopback_authority(auth) {
            "http"
        } else {
            "https"
        };
        return Some(ParsedClearnetTarget {
            public_url: format!("{scheme}://{auth}/u/{handle}"),
            beacon_url: format!("{scheme}://{auth}/.well-known/nmep/{handle}"),
            email_alias: format!("{handle}@{auth}"),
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
    let handle_clean = clean_handle(handle)
        .ok_or_else(|| DaemonError::Config("invalid clearnet handle".into()))?;
    let trimmed_pub = public_url.trim_end_matches('/');
    let authority = trimmed_pub
        .split_once("://")
        .map(|(_, r)| r.split('/').next().unwrap_or("127.0.0.1:8080"))
        .unwrap_or("127.0.0.1:8080");
    let canonical_public = if trimmed_pub.ends_with(&format!("/u/{handle_clean}")) {
        trimmed_pub.to_string()
    } else {
        format!("{trimmed_pub}/u/{handle_clean}")
    };

    Ok(ClearnetBeacon {
        version: 1,
        handle: handle_clean.clone(),
        public_url: canonical_public,
        email_alias: format!("{handle_clean}@{authority}"),
        invite_uri: invite_uri.to_string(),
        pq_fingerprint: derive_beacon_pq_fingerprint(invite_uri),
        quorum_urls,
        epoch_ms,
        domain_bits,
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
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DaemonError::Config(format!("invalid HTTP URL: {raw}")));
    };

    let (authority, path_and_query) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };

    let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| DaemonError::Config(format!("invalid port in URL: {raw}")))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if is_https { 443 } else { 80 })
    };

    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        host_header: authority.to_string(),
        path_and_query,
    })
}

fn decode_chunked_http(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = (end + 2).min(raw.len());
    }
    out
}

pub async fn http_exchange(
    url: &str,
    method: &str,
    content_type: Option<&str>,
    body: &[u8],
    socks5: Option<SocketAddr>,
) -> Result<(u16, String, Vec<u8>), DaemonError> {
    let parsed = parse_http_url(url)?;
    let target = format!("{}:{}", parsed.host, parsed.port);
    let tcp = connect_raw_or_socks5(&target, socks5).await?;

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: AnonMail-NMEP/1\r\nConnection: close\r\n",
        parsed.path_and_query, parsed.host_header
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    let mut raw_resp = Vec::new();
    if parsed.is_https {
        ensure_rustls_provider();
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let sni = ServerName::try_from(parsed.host.clone()).map_err(|_| {
            DaemonError::Config(format!("invalid TLS server name: {}", parsed.host))
        })?;
        let mut tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| DaemonError::Config(format!("TLS handshake failed: {e}")))?;
        tls.write_all(req.as_bytes()).await?;
        if !body.is_empty() {
            tls.write_all(body).await?;
        }
        tls.flush().await?;
        tls.read_to_end(&mut raw_resp).await?;
    } else {
        let mut stream = tcp;
        stream.write_all(req.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await?;
        stream.read_to_end(&mut raw_resp).await?;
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

    if hdr_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body_bytes = decode_chunked_http(&body_bytes);
    }

    Ok((status_code, hdr_str, body_bytes))
}

pub async fn fetch_clearnet_beacon(
    beacon_url: &str,
    socks5: Option<SocketAddr>,
) -> Result<ClearnetBeacon, DaemonError> {
    let (status, _, body) = http_exchange(beacon_url, "GET", None, &[], socks5).await?;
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

fn derive_http_shot_keys(shared: &[u8; 32], salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut h_req = blake3::Hasher::new_derive_key("nmep-v1-http-req");
    h_req.update(shared);
    h_req.update(salt);
    let mut h_resp = blake3::Hasher::new_derive_key("nmep-v1-http-resp");
    h_resp.update(shared);
    h_resp.update(salt);
    (*h_req.finalize().as_bytes(), *h_resp.finalize().as_bytes())
}

fn fixed_nonce_zero() -> XNonce {
    *XNonce::from_slice(&[0u8; 24])
}

async fn fetch_quorum_transport_pub(
    quorum_url: &str,
    socks5: Option<SocketAddr>,
    force_refresh: bool,
) -> Result<[u8; 32], DaemonError> {
    if !force_refresh {
        if let Ok(cache) = pub_cache().lock() {
            if let Some(&pk) = cache.get(quorum_url) {
                return Ok(pk);
            }
        }
    }
    let (status, _, body) = http_exchange(quorum_url, "GET", None, &[], socks5).await?;
    if status != 200 || body.len() != 32 {
        return Err(DaemonError::Config(format!(
            "quorum key endpoint {quorum_url} returned HTTP {status} len {}",
            body.len()
        )));
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&body);
    if let Ok(mut cache) = pub_cache().lock() {
        cache.insert(quorum_url.to_string(), pk);
    }
    Ok(pk)
}

pub async fn quorum_rpc_exchange(
    endpoint: &str,
    msg: &QuorumWireMessage,
    padded_req_len: usize,
    socks5: Option<SocketAddr>,
    tap: Option<WireTapObserver>,
) -> Result<QuorumWireMessage, DaemonError> {
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        for attempt in 0..2 {
            let server_pub = fetch_quorum_transport_pub(endpoint, socks5, attempt > 0).await?;
            let mut c_sec_bytes = [0u8; 32];
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut c_sec_bytes);
            OsRng.fill_bytes(&mut salt);
            let c_sec = X25519Secret::from(c_sec_bytes);
            let c_pub = X25519Public::from(&c_sec).to_bytes();
            let shared = c_sec.diffie_hellman(&X25519Public::from(server_pub));
            c_sec_bytes.zeroize();

            let (req_key, resp_key) = derive_http_shot_keys(shared.as_bytes(), &salt);
            let serialized = postcard::to_stdvec(msg).map_err(|_| DaemonError::Serialization)?;
            let plain_len = if padded_req_len > 0 {
                if 4 + serialized.len() > padded_req_len {
                    return Err(DaemonError::Serialization);
                }
                padded_req_len
            } else {
                4 + serialized.len()
            };
            let mut plain = vec![0u8; plain_len];
            if plain_len > 4 + serialized.len() {
                OsRng.fill_bytes(&mut plain[4 + serialized.len()..]);
            }
            plain[0..4].copy_from_slice(&(serialized.len() as u32).to_le_bytes());
            plain[4..4 + serialized.len()].copy_from_slice(&serialized);

            let ct = XChaCha20Poly1305::new((&req_key).into())
                .encrypt(&fixed_nonce_zero(), plain.as_slice())
                .map_err(|_| DaemonError::Serialization)?;

            let mut req_body = Vec::with_capacity(52 + ct.len());
            req_body.extend_from_slice(&c_pub);
            req_body.extend_from_slice(&salt);
            req_body.extend_from_slice(&(ct.len() as u32).to_le_bytes());
            req_body.extend_from_slice(&ct);

            if let Some(t) = &tap {
                t(WireDirection::Send, req_body.len());
            }

            let (status, _, resp_body) = http_exchange(
                endpoint,
                "POST",
                Some("application/octet-stream"),
                &req_body,
                socks5,
            )
            .await?;

            if status == 401 && attempt == 0 {
                continue;
            }
            if status != 200 || resp_body.len() < 20 {
                return Err(DaemonError::Config(format!(
                    "quorum HTTP RPC {endpoint} returned status {status}"
                )));
            }
            if let Some(t) = &tap {
                t(WireDirection::Recv, resp_body.len());
            }

            let resp_ct_len = u32::from_le_bytes(resp_body[0..4].try_into().unwrap()) as usize;
            if 4 + resp_ct_len > resp_body.len() {
                return Err(DaemonError::Serialization);
            }
            let resp_plain = XChaCha20Poly1305::new((&resp_key).into())
                .decrypt(&fixed_nonce_zero(), &resp_body[4..4 + resp_ct_len])
                .map_err(|_| DaemonError::Serialization)?;
            if resp_plain.len() < 4 {
                return Err(DaemonError::Serialization);
            }
            let inner_len = u32::from_le_bytes(resp_plain[0..4].try_into().unwrap()) as usize;
            if 4 + inner_len > resp_plain.len() {
                return Err(DaemonError::Serialization);
            }
            let decoded: QuorumWireMessage = postcard::from_bytes(&resp_plain[4..4 + inner_len])
                .map_err(|_| DaemonError::Serialization)?;
            return Ok(decoded);
        }
        Err(DaemonError::Config(
            "quorum HTTP key rotation mismatch".into(),
        ))
    } else {
        let mut stream = NoiseStream::connect(endpoint, socks5, tap).await?;
        if padded_req_len > 0 {
            stream.send_padded(msg, padded_req_len).await?;
        } else {
            stream.send_var(msg).await?;
        }
        let resp: QuorumWireMessage = stream.recv().await?;
        Ok(resp)
    }
}

pub struct ClearnetGatewayConfig {
    pub handle: String,
    pub public_url: String,
    pub beacon: ClearnetBeacon,
    pub quorum_endpoints: Vec<(String, String)>,
    pub hosted_quorum: Option<QuorumPeerHandle>,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub socks5_proxy: Option<SocketAddr>,
    pub epoch_override: Option<Arc<AtomicU64>>,
}

pub struct ClearnetGatewayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: Arc<ClearnetGatewayConfig>,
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
        Ok(Self {
            listener,
            local_addr,
            config: Arc::new(config),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), DaemonError> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (stream, _peer_ip_discarded) = accept_res?;
                    let cfg = self.config.clone();
                    tokio::spawn(async move {
                        let _ = handle_http_connection(stream, cfg).await;
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    cfg: Arc<ClearnetGatewayConfig>,
) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 65_536 {
            write_http(&mut stream, 431, "text/plain", b"Headers too large").await?;
            return Ok(());
        }
    }

    let hdr_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = hdr_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("GET");
    let raw_path = req_parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Content-Length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_len > 1024 * 1024 {
        write_http(&mut stream, 413, "text/plain", b"Payload too large").await?;
        return Ok(());
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    let expected_u = format!("/u/{}", cfg.handle);
    let expected_drop = format!("/u/{}/drop", cfg.handle);
    let expected_beacon = format!("/.well-known/nmep/{}", cfg.handle);

    match (method, path) {
        ("GET", "/") => {
            let loc = format!(
                "HTTP/1.1 302 Found\r\nLocation: {expected_u}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            );
            stream.write_all(loc.as_bytes()).await?;
        }
        ("GET", p) if p == expected_u => {
            let html = render_drop_page_html(&cfg, None, None);
            write_http(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                html.as_bytes(),
            )
            .await?;
        }
        ("POST", p) if p == expected_drop => {
            let params = parse_form_urlencoded(&body);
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

            if subject.is_empty() || msg_body.is_empty() {
                let err_html = render_drop_page_html(
                    &cfg,
                    Some("Subject and message body are required before generating VDPF shares."),
                    None,
                );
                write_http(
                    &mut stream,
                    400,
                    "text/html; charset=utf-8",
                    err_html.as_bytes(),
                )
                .await?;
            } else {
                match process_browser_drop(
                    &cfg,
                    &sender_alias,
                    &subject,
                    &msg_body,
                    burn_after_read,
                )
                .await
                {
                    Ok((target_ep, chunk_count)) => {
                        let ok_msg = format!(
                            "Encrypted into {chunk_count} chunk(s) and blind-written via VDPF for epoch #{target_ep} (next chunk(s) at epoch #{}+). No IP or plaintext was stored.",
                            target_ep + 1
                        );
                        let ok_html = render_drop_page_html(&cfg, None, Some(&ok_msg));
                        write_http(
                            &mut stream,
                            200,
                            "text/html; charset=utf-8",
                            ok_html.as_bytes(),
                        )
                        .await?;
                    }
                    Err(e) => {
                        let err_html = render_drop_page_html(&cfg, Some(&e), None);
                        write_http(
                            &mut stream,
                            502,
                            "text/html; charset=utf-8",
                            err_html.as_bytes(),
                        )
                        .await?;
                    }
                }
            }
        }
        ("GET", p) if p == expected_beacon => {
            let json = serde_json::to_vec_pretty(&cfg.beacon).unwrap_or_default();
            write_http(&mut stream, 200, "application/json", &json).await?;
        }
        ("GET", "/nmep/v1/quorum") => {
            if let Some(qh) = &cfg.hosted_quorum {
                let pub_key = qh.transport_pub().await;
                write_http(&mut stream, 200, "application/octet-stream", &pub_key).await?;
            } else {
                write_http(
                    &mut stream,
                    404,
                    "text/plain",
                    b"No local quorum on this gateway",
                )
                .await?;
            }
        }
        ("POST", "/nmep/v1/quorum") => {
            if let Some(qh) = &cfg.hosted_quorum {
                match handle_http_quorum_post(qh, &body).await {
                    Ok(resp_bytes) => {
                        write_http(&mut stream, 200, "application/octet-stream", &resp_bytes)
                            .await?;
                    }
                    Err(_) => {
                        write_http(&mut stream, 401, "text/plain", b"Invalid quorum envelope")
                            .await?;
                    }
                }
            } else {
                write_http(
                    &mut stream,
                    404,
                    "text/plain",
                    b"No local quorum on this gateway",
                )
                .await?;
            }
        }
        _ => {
            write_http(&mut stream, 404, "text/plain", b"Not found").await?;
        }
    }
    Ok(())
}

async fn handle_http_quorum_post(
    qh: &QuorumPeerHandle,
    req_body: &[u8],
) -> Result<Vec<u8>, DaemonError> {
    if req_body.len() < 52 {
        return Err(DaemonError::Serialization);
    }
    let mut c_pub_bytes = [0u8; 32];
    let mut salt = [0u8; 16];
    c_pub_bytes.copy_from_slice(&req_body[0..32]);
    salt.copy_from_slice(&req_body[32..48]);
    let ct_len = u32::from_le_bytes(req_body[48..52].try_into().unwrap()) as usize;
    if 52 + ct_len > req_body.len() {
        return Err(DaemonError::Serialization);
    }

    let (mut s_sec_bytes, _) = qh.transport_sec_and_pub().await;
    let s_sec = X25519Secret::from(s_sec_bytes);
    let shared = s_sec.diffie_hellman(&X25519Public::from(c_pub_bytes));
    s_sec_bytes.zeroize();

    let (req_key, resp_key) = derive_http_shot_keys(shared.as_bytes(), &salt);
    let plain = XChaCha20Poly1305::new((&req_key).into())
        .decrypt(&fixed_nonce_zero(), &req_body[52..52 + ct_len])
        .map_err(|_| DaemonError::Serialization)?;
    if plain.len() < 4 {
        return Err(DaemonError::Serialization);
    }
    let inner_len = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
    if 4 + inner_len > plain.len() {
        return Err(DaemonError::Serialization);
    }
    let wire_msg: QuorumWireMessage =
        postcard::from_bytes(&plain[4..4 + inner_len]).map_err(|_| DaemonError::Serialization)?;

    let (resp_msg, padded_len) = qh
        .dispatch_wire(wire_msg)
        .await
        .ok_or(DaemonError::Serialization)?;

    let resp_serialized = postcard::to_stdvec(&resp_msg).map_err(|_| DaemonError::Serialization)?;
    let resp_plain_len = if padded_len > 0 {
        padded_len.max(4 + resp_serialized.len())
    } else {
        4 + resp_serialized.len()
    };
    let mut resp_plain = vec![0u8; resp_plain_len];
    if resp_plain_len > 4 + resp_serialized.len() {
        OsRng.fill_bytes(&mut resp_plain[4 + resp_serialized.len()..]);
    }
    resp_plain[0..4].copy_from_slice(&(resp_serialized.len() as u32).to_le_bytes());
    resp_plain[4..4 + resp_serialized.len()].copy_from_slice(&resp_serialized);

    let resp_ct = XChaCha20Poly1305::new((&resp_key).into())
        .encrypt(&fixed_nonce_zero(), resp_plain.as_slice())
        .map_err(|_| DaemonError::Serialization)?;
    let mut out = Vec::with_capacity(4 + resp_ct.len());
    out.extend_from_slice(&(resp_ct.len() as u32).to_le_bytes());
    out.extend_from_slice(&resp_ct);
    Ok(out)
}

async fn process_browser_drop(
    cfg: &ClearnetGatewayConfig,
    sender_alias: &str,
    subject: &str,
    body_text: &str,
    burn_after_read: bool,
) -> Result<(u64, usize), String> {
    if cfg.quorum_endpoints.is_empty() {
        return Err("No quorum endpoints configured on gateway.".into());
    }
    let num_slots = 1usize << cfg.domain_bits;
    let intro_epoch = if let Some(ov) = &cfg.epoch_override {
        ov.load(Ordering::Relaxed)
    } else {
        let now_ms = current_unix_ms();
        let cur = epoch_from_unix_ms(now_ms, cfg.epoch_ms);
        let in_ep = (now_ms % (cfg.epoch_ms as u128)) as u64;
        if in_ep >= (cfg.epoch_ms * 5 / 10) {
            cur + 1
        } else {
            cur
        }
    };

    let mut accepted = BilateralRatchet::accept_invite_with_alias(
        &cfg.beacon.invite_uri,
        intro_epoch,
        num_slots,
        sender_alias,
    )
    .map_err(|e| format!("PQ encapsulation failed: {e}"))?;

    // Dispatch Intro PURB across every configured Quorum Pair.
    submit_purb_across_quorums(
        &cfg.quorum_endpoints,
        cfg.domain_bits,
        intro_epoch,
        accepted.intro_slot_primary,
        accepted.intro_slot_secondary,
        &accepted.intro_purb,
        cfg.socks5_proxy,
    )
    .await?;

    let env = SanitizedEnvelope {
        subject: subject.to_string(),
        body_text: body_text.to_string(),
        attachments: Vec::new(),
        coarse_epoch_utc: intro_epoch + 1,
        burn_after_read,
    };
    let serialized = postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?;
    let (msg_id, merkle_root, slices) = plan_purb_chunks(&serialized).map_err(|e| e.to_string())?;
    let total_chunks = slices.len() as u16;
    let flags = if burn_after_read {
        FLAG_BURN_AFTER_READ
    } else {
        0
    };
    let next_dh = accepted.ratchet.ensure_staged_dh_pub();

    for (idx, slice) in slices.into_iter().enumerate() {
        let send_ep = intro_epoch + 1 + idx as u64;
        let mat = accepted
            .ratchet
            .derive_send_for_epoch(send_ep, num_slots)
            .map_err(|e| e.to_string())?;
        let purb = seal_purb_chunk(
            &mat.purb_key,
            &mat.dv_mac_key,
            msg_id,
            idx as u16,
            total_chunks,
            flags,
            next_dh,
            merkle_root,
            &slice,
        )
        .map_err(|e| e.to_string())?;

        submit_purb_across_quorums(
            &cfg.quorum_endpoints,
            cfg.domain_bits,
            send_ep,
            mat.slot_primary,
            mat.slot_secondary,
            &purb,
            cfg.socks5_proxy,
        )
        .await?;
    }

    Ok((intro_epoch, total_chunks as usize))
}

async fn submit_purb_across_quorums(
    pairs: &[(String, String)],
    domain_bits: u8,
    epoch: u64,
    slot_primary: usize,
    slot_secondary: usize,
    purb: &[u8; 4096],
    socks5: Option<SocketAddr>,
) -> Result<(), String> {
    for (idx, (p0, p1)) in pairs.iter().enumerate() {
        let slot = if idx == 0 {
            slot_primary
        } else {
            slot_secondary
        };
        let (k0, k1) =
            VdpfKey::generate_write(slot, domain_bits, purb).map_err(|e| e.to_string())?;
        let mut write_id = [0u8; 16];
        OsRng.fill_bytes(&mut write_id);

        let r0 = quorum_rpc_exchange(
            p0,
            &QuorumWireMessage::SubmitWrite {
                epoch,
                write_id,
                key: k0,
            },
            CLIENT_WRITE_REQ_FRAME,
            socks5,
            None,
        )
        .await
        .map_err(|e| format!("peer 0 submit failed: {e}"))?;

        let r1 = quorum_rpc_exchange(
            p1,
            &QuorumWireMessage::SubmitWrite {
                epoch,
                write_id,
                key: k1,
            },
            CLIENT_WRITE_REQ_FRAME,
            socks5,
            None,
        )
        .await
        .map_err(|e| format!("peer 1 submit failed: {e}"))?;

        match (r0, r1) {
            (
                QuorumWireMessage::WriteAck { accepted: true, .. },
                QuorumWireMessage::WriteAck { accepted: true, .. },
            ) => {}
            _ => return Err("quorum peer rejected VDPF share for epoch".into()),
        }
    }
    Ok(())
}

async fn write_http(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), std::io::Error> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    Ok(())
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

fn render_drop_page_html(
    cfg: &ClearnetGatewayConfig,
    error_banner: Option<&str>,
    success_banner: Option<&str>,
) -> String {
    let handle_esc = html_escape(&cfg.handle);
    let url_esc = html_escape(&cfg.beacon.public_url);
    let email_esc = html_escape(&cfg.beacon.email_alias);
    let fp_esc = html_escape(&cfg.beacon.pq_fingerprint);
    let invite_esc = html_escape(&cfg.beacon.invite_uri);
    let slots = 1usize << cfg.domain_bits;
    let epoch_secs = (cfg.epoch_ms as f64) / 1000.0;
    let quorum_count = cfg.quorum_endpoints.len();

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
        "<div class=\"status status-idle\" role=\"status\"><strong>[READY]</strong> No plaintext or IP logs are recorded on this gateway.</div>".to_string()
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{handle_esc} - AnonMail Clearnet Drop (NMEP/1)</title>
<style>
:root {{
  --bg: #0F1215;
  --panel: #171C21;
  --fg: #ECEFF4;
  --muted: #9AA5B4;
  --accent: #D49B35;
  --alert: #F07167;
  --btn-fg: #0F1215;
}}
html[data-theme="light"] {{
  --bg: #F7F5F0;
  --panel: #EDE9E0;
  --fg: #181A1D;
  --muted: #525860;
  --accent: #8A5600;
  --alert: #B42318;
  --btn-fg: #F7F5F0;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: clamp(0.9375rem, 0.9rem + 0.25vw, 1.05rem);
  line-height: 1.55;
}}
a[href], button, summary, select, label[for], input[type="checkbox"] {{
  cursor: pointer;
}}
[disabled] {{
  cursor: not-allowed;
  opacity: 0.6;
}}
:focus-visible {{
  outline: 3px solid var(--accent);
  outline-offset: 2px;
}}
.wrap {{
  max-width: 1080px;
  margin: 0 auto;
  padding: clamp(1rem, 2.5vw, 2rem);
}}
header {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  border-bottom: 2px solid var(--accent);
  padding-bottom: 1rem;
  margin-bottom: 1.5rem;
}}
h1 {{
  font-size: clamp(1.25rem, 1.1rem + 0.8vw, 1.75rem);
  margin: 0;
}}
h2 {{
  font-size: clamp(1.05rem, 1rem + 0.35vw, 1.25rem);
  margin: 0 0 0.75rem 0;
}}
nav {{
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: center;
}}
nav a {{
  color: var(--fg);
  text-decoration: underline;
  padding: 0.65rem 0.85rem;
  min-height: 44px;
  min-width: 44px;
  display: inline-flex;
  align-items: center;
  border: 1px solid var(--muted);
}}
nav a:hover, nav a:active {{
  border-color: var(--accent);
  color: var(--accent);
}}
button {{
  min-height: 44px;
  min-width: 44px;
  padding: 0.65rem 1.1rem;
  font-family: inherit;
  font-size: inherit;
  font-weight: 700;
  border: 2px solid var(--accent);
  background: var(--accent);
  color: var(--btn-fg);
}}
button:hover {{
  outline: 2px solid var(--fg);
  text-decoration: underline;
}}
button:active {{
  transform: translateY(1px);
}}
button.secondary {{
  background: var(--panel);
  color: var(--fg);
  border: 2px solid var(--muted);
}}
button.secondary:hover {{
  border-color: var(--accent);
}}
.grid {{
  display: grid;
  grid-template-columns: 1fr;
  gap: 1.5rem;
}}
@media (min-width: 640px) {{
  .meta-pairs {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 1rem;
  }}
}}
@media (min-width: 960px) {{
  .grid {{
    grid-template-columns: 0.9fr 1.3fr;
    align-items: start;
  }}
  .meta-pairs {{
    grid-template-columns: 1fr;
  }}
}}
.panel {{
  background: var(--panel);
  border: 1px solid var(--muted);
  padding: clamp(1rem, 2vw, 1.5rem);
}}
.muted {{
  color: var(--muted);
  overflow-wrap: anywhere;
}}
.status {{
  padding: 0.85rem 1rem;
  border: 2px solid var(--muted);
  margin-bottom: 1.25rem;
}}
.status-err {{
  border-color: var(--alert);
  color: var(--alert);
}}
.status-ok {{
  border-color: var(--accent);
}}
.field {{
  margin-bottom: 1rem;
}}
label {{
  display: block;
  margin-bottom: 0.35rem;
  font-weight: 700;
}}
input[type="text"], textarea {{
  width: 100%;
  min-height: 44px;
  padding: 0.65rem 0.75rem;
  background: var(--bg);
  color: var(--fg);
  border: 2px solid var(--muted);
  font-family: inherit;
  font-size: inherit;
}}
textarea {{
  min-height: 150px;
  resize: vertical;
}}
.check-row {{
  display: flex;
  align-items: center;
  gap: 0.75rem;
  min-height: 44px;
  margin-bottom: 1.1rem;
}}
.check-row input[type="checkbox"] {{
  width: 24px;
  height: 24px;
  accent-color: var(--accent);
}}
.check-row label {{
  margin: 0;
  padding: 0.5rem 0;
}}
code {{
  word-break: break-all;
}}
footer {{
  margin-top: 2rem;
  padding-top: 1rem;
  border-top: 1px solid var(--muted);
  color: var(--muted);
}}
@media (prefers-reduced-motion: reduce) {{
  * {{ transition: none !important; animation: none !important; }}
}}
</style>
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
      <h2 id="compose-heading">Send Encrypted Drop</h2>
      <form method="post" action="/u/{handle_esc}/drop">
        <div class="field">
          <label for="sender_alias">Sender alias (optional, visible only to recipient)</label>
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
        <button type="submit">Queue Encrypted Drop</button>
      </form>
    </section>
  </div>
</main>
<footer>
  Zero-log self-hosted NMEP/1 clearnet gateway. Submissions are encrypted with X25519 + ML-KEM-768 and blind-written via VDPF into volatile RAM slabs.
</footer>
</div>
<script>
(function() {{
  var btn = document.getElementById('theme-toggle');
  var root = document.documentElement;
  btn.addEventListener('click', function() {{
    var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    btn.textContent = next === 'dark' ? 'Switch to Light Theme' : 'Switch to Dark Theme';
  }});
}})();
</script>
</body>
</html>"##
    )
}
