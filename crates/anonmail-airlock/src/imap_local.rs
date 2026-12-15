use crate::{
    ct_eq_secret, ensure_loopback, generate_session_token, is_http_smuggling_line,
    read_bounded_line, read_exact_bounded,
    sanitizer::{
        encode_rfc2047_single_line, epoch_to_unix_secs, format_imap_internaldate,
        format_utc_rfc2822, is_active_attachment, render_local_rfc5322, sanitize_alias,
        sanitize_attachment_content_type, sanitize_filename, sanitize_header_value, wrap_base64_76,
        SanitizedEnvelope, MAX_ATTACHMENTS,
    },
    validate_auth_token, wait_for_shutdown, write_all_timeout, AirlockError, BoundedBytes,
    BoundedLine,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use core::fmt;
use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
    task::JoinSet,
    time::Instant,
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_IMAP_LINE_LEN: usize = 8 * 1024;
pub const MAX_IMAP_COMMANDS: usize = 512;
pub const MAX_IMAP_RANGE_SEGMENTS: usize = 1024;
pub const MAX_IMAP_CONCURRENT_CONNS: usize = 16;
pub const MAX_IMAP_FETCH_ITEMS: usize = 32;
pub const MAX_IMAP_FETCH_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMAP_SEARCH_PREDICATES: usize = 32;
pub const MAX_IMAP_SEARCH_NOT_DEPTH: usize = 16;
pub const MAX_IMAP_LITERALS_PER_CMD: usize = 4;
pub const DEFAULT_IMAP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONSECUTIVE_ERRORS: usize = 3;

#[derive(Clone)]
pub struct ImapAirlockConfig {
    pub auth_token: Zeroizing<String>,
    pub max_connections: usize,
    pub idle_timeout: Duration,
}

impl ImapAirlockConfig {
    pub fn new(auth_token: impl Into<String>) -> Result<Self, AirlockError> {
        let token = Zeroizing::new(auth_token.into());
        validate_auth_token(&token)?;
        Ok(Self {
            auth_token: token,
            max_connections: MAX_IMAP_CONCURRENT_CONNS,
            idle_timeout: DEFAULT_IMAP_IDLE_TIMEOUT,
        })
    }

    pub fn generate_ephemeral() -> Self {
        Self {
            auth_token: generate_session_token(),
            max_connections: MAX_IMAP_CONCURRENT_CONNS,
            idle_timeout: DEFAULT_IMAP_IDLE_TIMEOUT,
        }
    }
}

impl fmt::Debug for ImapAirlockConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapAirlockConfig")
            .field("auth_token", &"[REDACTED]")
            .field("max_connections", &self.max_connections)
            .field("idle_timeout", &self.idle_timeout)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct ImapMessageSummary {
    pub uid: u32,
    pub petname: String,
    pub subject: String,
    pub coarse_epoch_utc: u64,
    pub burn_after_read: bool,
    pub seen: bool,
}

#[derive(Clone, Debug)]
pub struct ImapStoredMessage {
    pub uid: u32,
    pub petname: String,
    pub envelope: SanitizedEnvelope,
    pub seen: bool,
}

pub trait ImapMailboxBackend: Send + Sync {
    fn epoch_duration_ms(&self) -> u64;
    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String>;

    /// Lightweight read-only metadata listing avoiding full-body decryption when overridden.
    fn list_summaries(&self) -> Result<Vec<ImapMessageSummary>, String> {
        Ok(self
            .list_messages()?
            .into_iter()
            .map(|m| ImapMessageSummary {
                uid: m.uid,
                petname: m.petname,
                subject: m.envelope.subject,
                coarse_epoch_utc: m.envelope.coarse_epoch_utc,
                burn_after_read: m.envelope.burn_after_read,
                seen: m.seen,
            })
            .collect())
    }

    /// Read-only single-message fetch by UID without mutating seen state or burning.
    fn get_message(&self, uid: u32) -> Result<Option<ImapStoredMessage>, String> {
        Ok(self.list_messages()?.into_iter().find(|m| m.uid == uid))
    }

    fn mark_seen(&self, uids: &[u32]) -> Result<(), String>;

    fn mark_unseen(&self, _uids: &[u32]) -> Result<(), String> {
        Ok(())
    }

    fn burn_uids(&self, uids: &[u32]) -> Result<usize, String>;
}

pub struct ImapAirlockServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: Arc<ImapAirlockConfig>,
    backend: Arc<dyn ImapMailboxBackend>,
    conn_limit: Arc<Semaphore>,
}

impl ImapAirlockServer {
    pub async fn bind(
        addr: SocketAddr,
        config: ImapAirlockConfig,
        backend: Arc<dyn ImapMailboxBackend>,
    ) -> Result<Self, AirlockError> {
        ensure_loopback(addr)?;
        validate_auth_token(&config.auth_token)?;
        let max_conns = config.max_connections.clamp(1, MAX_IMAP_CONCURRENT_CONNS);
        let normalized = ImapAirlockConfig {
            auth_token: config.auth_token,
            max_connections: max_conns,
            idle_timeout: config.idle_timeout.max(Duration::from_millis(50)),
        };
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            config: Arc::new(normalized),
            backend,
            conn_limit: Arc::new(Semaphore::new(max_conns)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn auth_token(&self) -> &str {
        self.config.auth_token.as_str()
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), AirlockError> {
        let mut client_tasks: JoinSet<()> = JoinSet::new();
        loop {
            while client_tasks.try_join_next().is_some() {}

            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown) => {
                    break;
                }
                accept_res = self.listener.accept() => {
                    let (mut stream, peer) = match accept_res {
                        Ok(pair) => pair,
                        Err(_) => {
                            // Survive transient OS accept errors (EMFILE/ECONNABORTED/ENOBUFS).
                            tokio::select! {
                                biased;
                                _ = wait_for_shutdown(&mut shutdown) => break,
                                _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                            }
                        }
                    };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                        let mut rej_shut = shutdown.clone();
                        let _ = write_all_timeout(
                            &mut stream,
                            b"* BYE Too many concurrent connections\r\n",
                            Duration::from_secs(2),
                            &mut rej_shut,
                        )
                        .await;
                        continue;
                    };
                    let backend = self.backend.clone();
                    let cfg = self.config.clone();
                    let client_shut = shutdown.clone();
                    client_tasks.spawn(async move {
                        let _permit = permit;
                        let _ = handle_imap_client(stream, cfg, backend, client_shut).await;
                    });
                }
            }
        }

        // Wait briefly for active client tasks to observe shutdown, then abort and drain so
        // zero `Arc<dyn ImapMailboxBackend>` clones survive server shutdown (SYSX-01 / DESK-01).
        let drain_grace = async { while client_tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(Duration::from_millis(200), drain_grace)
            .await
            .is_err()
        {
            client_tasks.abort_all();
            while client_tasks.join_next().await.is_some() {}
        }

        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImapState {
    NotAuthenticated,
    Authenticated,
    Selected { read_only: bool },
}

fn is_valid_imap_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 64 {
        return false;
    }
    tag.bytes().all(|b| {
        (0x21..=0x7E).contains(&b)
            && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b'+')
    })
}

/// Tokenizes an IMAP argument string, preserving full UTF-8 inside quoted strings.
fn parse_imap_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut val = String::new();
            while let Some(c) = chars.next() {
                if c == '"' {
                    break;
                }
                if c == '\\' {
                    if let Some(escaped) = chars.next() {
                        val.push(escaped);
                    }
                    continue;
                }
                val.push(c);
            }
            tokens.push(val);
        } else {
            let mut val = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() {
                    break;
                }
                val.push(c);
                chars.next();
            }
            tokens.push(val);
        }
    }
    tokens
}

/// Detects a trailing IMAP literal specification `{N}` or `{N+}` at the end of a trimmed line.
/// Returns `Some((prefix_without_literal, byte_len, is_synchronizing))`.
fn parse_literal_suffix(trimmed: &str) -> Option<(&str, usize, bool)> {
    let without_close = trimmed.strip_suffix('}')?;
    let open_idx = without_close.rfind('{')?;
    let inside = &without_close[open_idx + 1..];
    if inside.is_empty() {
        return None;
    }
    let (digits, sync) = if let Some(d) = inside.strip_suffix('+') {
        (d, false)
    } else {
        (inside, true)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let len = digits.parse::<usize>().ok()?;
    Some((&trimmed[..open_idx], len, sync))
}

fn escape_imap_quoted_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn verify_sasl_plain(b64_payload: &str, expected_token: &str) -> bool {
    let Ok(decoded) = BASE64_STD.decode(b64_payload.trim()) else {
        return false;
    };
    let secret = Zeroizing::new(decoded);
    let parts: Vec<&[u8]> = secret.split(|&b| b == 0).collect();
    if parts.len() != 3 {
        return false;
    }
    ct_eq_secret(parts[2], expected_token.as_bytes())
}

/// Matches a mailbox name against RFC 3501 `LIST` reference + pattern (`*` and `%` wildcards).
fn imap_list_matches_inbox(reference: &str, pattern: &str) -> bool {
    let combined = format!("{reference}{pattern}");
    if combined.is_empty() {
        return false;
    }
    // Single-level flat mailbox ("INBOX"): `*` and `%` both match any substring without `/`.
    fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
        let mut p = 0usize;
        let mut t = 0usize;
        let mut star_p: Option<usize> = None;
        let mut star_t = 0usize;
        while t < text.len() {
            if p < pat.len() && (pat[p] == b'*' || pat[p] == b'%') {
                star_p = Some(p);
                p += 1;
                star_t = t;
            } else if p < pat.len() && pat[p].eq_ignore_ascii_case(&text[t]) {
                p += 1;
                t += 1;
            } else if let Some(sp) = star_p {
                p = sp + 1;
                star_t += 1;
                t = star_t;
            } else {
                return false;
            }
        }
        while p < pat.len() && (pat[p] == b'*' || pat[p] == b'%') {
            p += 1;
        }
        p == pat.len()
    }
    wildcard_match(combined.as_bytes(), b"INBOX")
}

/// Parses an IMAP sequence or UID set in O(N log S) with merged intervals.
/// Returns `Err(())` if segment count exceeds `MAX_IMAP_RANGE_SEGMENTS` (never silently truncates).
fn parse_seq_or_uid_range(
    spec: &str,
    available: &[u32],
    is_uid: bool,
) -> Result<BTreeSet<u32>, ()> {
    let mut selected = BTreeSet::new();
    let mut intervals: Vec<(u32, u32)> = Vec::new();
    let max_val = if available.is_empty() {
        0
    } else if is_uid {
        available.iter().copied().max().unwrap_or(1)
    } else {
        available.len() as u32
    };

    let mut seg_count = 0usize;
    for part in spec.split(',') {
        seg_count += 1;
        if seg_count > MAX_IMAP_RANGE_SEGMENTS {
            return Err(());
        }
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if available.is_empty() {
            continue;
        }
        let range = if let Some((a, b)) = part.split_once(':') {
            let s = if a == "*" {
                max_val
            } else if let Ok(v) = a.parse::<u32>() {
                v
            } else {
                continue;
            };
            let e = if b == "*" {
                max_val
            } else if let Ok(v) = b.parse::<u32>() {
                v
            } else {
                continue;
            };
            (s.min(e), s.max(e))
        } else if part == "*" {
            (max_val, max_val)
        } else if let Ok(n) = part.parse::<u32>() {
            (n, n)
        } else {
            continue;
        };
        intervals.push(range);
    }

    if intervals.is_empty() || available.is_empty() {
        return Ok(selected);
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }

    for (seq_idx, &uid) in available.iter().enumerate() {
        let key = if is_uid { uid } else { (seq_idx + 1) as u32 };
        let idx = merged.partition_point(|&(s, _)| s <= key);
        if idx > 0 && key <= merged[idx - 1].1 {
            selected.insert(uid);
        }
    }
    Ok(selected)
}

async fn read_imap_line(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<Zeroizing<String>>, std::io::Error> {
    if timeout.is_zero() {
        return Ok(None);
    }
    match read_bounded_line(reader, MAX_IMAP_LINE_LEN, timeout, shutdown).await? {
        BoundedLine::Eof | BoundedLine::TimedOut | BoundedLine::Shutdown => Ok(None),
        BoundedLine::TooLong => {
            let _ = write_all_timeout(writer, b"* BAD Line too long\r\n", timeout, shutdown).await;
            Ok(None)
        }
        BoundedLine::Line(bytes) => Ok(Some(Zeroizing::new(
            String::from_utf8_lossy(&bytes).into_owned(),
        ))),
    }
}

/// Reads an IMAP command line, resolving up to `MAX_IMAP_LITERALS_PER_CMD` bounded `{N}` / `{N+}`
/// literals while enforcing total `MAX_IMAP_LINE_LEN` and zeroizing all intermediate buffers.
async fn read_imap_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<Zeroizing<String>>, std::io::Error> {
    let Some(first_line) = read_imap_line(reader, writer, timeout, shutdown).await? else {
        return Ok(None);
    };
    let first_trimmed = first_line.trim_end_matches(['\r', '\n']);
    if first_trimmed.is_empty() || is_http_smuggling_line(first_trimmed) {
        return Ok(Some(first_line));
    }

    let mut assembled = Zeroizing::new(String::new());
    let mut current = Zeroizing::new(first_trimmed.to_string());
    let mut literals_used = 0usize;

    loop {
        let Some((prefix, lit_len, sync)) = parse_literal_suffix(&current) else {
            assembled.push_str(&current);
            return Ok(Some(assembled));
        };
        literals_used += 1;
        if literals_used > MAX_IMAP_LITERALS_PER_CMD
            || assembled
                .len()
                .saturating_add(prefix.len())
                .saturating_add(lit_len)
                .saturating_add(4)
                > MAX_IMAP_LINE_LEN
        {
            let _ =
                write_all_timeout(writer, b"* BAD Literal too large\r\n", timeout, shutdown).await;
            return Ok(None);
        }

        assembled.push_str(prefix);
        if sync {
            write_all_timeout(writer, b"+ Ready for literal data\r\n", timeout, shutdown).await?;
        }
        let lit_bytes = match read_exact_bounded(reader, lit_len, timeout, shutdown).await? {
            BoundedBytes::Data(b) => b,
            BoundedBytes::Eof | BoundedBytes::TimedOut | BoundedBytes::Shutdown => return Ok(None),
        };
        if lit_bytes
            .iter()
            .any(|&b| b == b'\r' || b == b'\n' || b == 0)
        {
            let _ = write_all_timeout(
                writer,
                b"* BAD Unsupported control bytes in literal\r\n",
                timeout,
                shutdown,
            )
            .await;
            return Ok(None);
        }
        let lit_str = Zeroizing::new(String::from_utf8_lossy(&lit_bytes).into_owned());
        let quoted = Zeroizing::new(escape_imap_quoted_literal(&lit_str));
        assembled.push_str(&quoted);

        let Some(cont_line) = read_imap_line(reader, writer, timeout, shutdown).await? else {
            return Ok(None);
        };
        let cont_trimmed = cont_line.trim_end_matches(['\r', '\n']);
        if assembled.len().saturating_add(cont_trimmed.len()) > MAX_IMAP_LINE_LEN {
            let _ = write_all_timeout(writer, b"* BAD Line too long\r\n", timeout, shutdown).await;
            return Ok(None);
        }
        current = Zeroizing::new(cont_trimmed.to_string());
    }
}

async fn backend_list_summaries(
    backend: &Arc<dyn ImapMailboxBackend>,
) -> Result<Vec<ImapMessageSummary>, String> {
    let b = backend.clone();
    tokio::task::spawn_blocking(move || b.list_summaries())
        .await
        .map_err(|_| "imap backend task join error".to_string())?
}

async fn backend_get_message(
    backend: &Arc<dyn ImapMailboxBackend>,
    uid: u32,
) -> Result<Option<ImapStoredMessage>, String> {
    let b = backend.clone();
    tokio::task::spawn_blocking(move || b.get_message(uid))
        .await
        .map_err(|_| "imap backend task join error".to_string())?
}

async fn backend_mark_seen(
    backend: &Arc<dyn ImapMailboxBackend>,
    uids: Vec<u32>,
) -> Result<(), String> {
    if uids.is_empty() {
        return Ok(());
    }
    let b = backend.clone();
    tokio::task::spawn_blocking(move || b.mark_seen(&uids))
        .await
        .map_err(|_| "imap backend task join error".to_string())?
}

async fn backend_mark_unseen(
    backend: &Arc<dyn ImapMailboxBackend>,
    uids: Vec<u32>,
) -> Result<(), String> {
    if uids.is_empty() {
        return Ok(());
    }
    let b = backend.clone();
    tokio::task::spawn_blocking(move || b.mark_unseen(&uids))
        .await
        .map_err(|_| "imap backend task join error".to_string())?
}

async fn backend_burn_uids(
    backend: &Arc<dyn ImapMailboxBackend>,
    uids: Vec<u32>,
) -> Result<usize, String> {
    if uids.is_empty() {
        return Ok(0);
    }
    let b = backend.clone();
    tokio::task::spawn_blocking(move || b.burn_uids(&uids))
        .await
        .map_err(|_| "imap backend task join error".to_string())?
}

/// Emits RFC 3501 `* <seq> EXPUNGE` notifications for each UID in `expunged`, updating `session_uids`.
async fn emit_expunges(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    session_uids: &mut Vec<u32>,
    expunged: &BTreeSet<u32>,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let mut pos = 0usize;
    while pos < session_uids.len() {
        if expunged.contains(&session_uids[pos]) {
            session_uids.remove(pos);
            write_all_timeout(
                writer,
                format!("* {} EXPUNGE\r\n", pos + 1).as_bytes(),
                timeout,
                shutdown,
            )
            .await?;
        } else {
            pos += 1;
        }
    }
    Ok(())
}

/// Synchronizes `session_uids` with backend summaries on `NOOP`/`EXPUNGE`, emitting `* <seq> EXPUNGE`
/// for externally removed messages and `* <N> EXISTS` for newly arrived messages.
async fn sync_session_mailbox(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    session_uids: &mut Vec<u32>,
    deleted_uids: &mut BTreeSet<u32>,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Result<(), String>, std::io::Error> {
    let summaries = match backend_list_summaries(backend).await {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    let live_set: BTreeSet<u32> = summaries.iter().map(|s| s.uid).collect();
    let vanished: BTreeSet<u32> = session_uids
        .iter()
        .copied()
        .filter(|u| !live_set.contains(u))
        .collect();
    if !vanished.is_empty() {
        emit_expunges(writer, session_uids, &vanished, timeout, shutdown).await?;
        for u in &vanished {
            deleted_uids.remove(u);
        }
    }
    let session_set: BTreeSet<u32> = session_uids.iter().copied().collect();
    let mut added = false;
    for s in &summaries {
        if !session_set.contains(&s.uid) {
            session_uids.push(s.uid);
            added = true;
        }
    }
    if added {
        write_all_timeout(
            writer,
            format!("* {} EXISTS\r\n", session_uids.len()).as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
    }
    Ok(Ok(()))
}

async fn handle_imap_client(
    stream: TcpStream,
    config: Arc<ImapAirlockConfig>,
    backend: Arc<dyn ImapMailboxBackend>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);
    let timeout = config.idle_timeout;

    write_all_timeout(
        &mut writer,
        b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] NMEP/1 Loopback IMAP Airlock\r\n",
        timeout,
        &mut shutdown,
    )
    .await?;

    let mut state = ImapState::NotAuthenticated;
    let mut session_uids: Vec<u32> = Vec::new();
    let mut deleted_uids: BTreeSet<u32> = BTreeSet::new();
    let mut cmd_count = 0usize;
    let mut consecutive_errors = 0usize;
    let mut auth_failures = 0usize;
    let preauth_deadline = Instant::now() + timeout;

    loop {
        let effective_timeout = if state == ImapState::NotAuthenticated {
            let rem = preauth_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            timeout.min(rem)
        } else {
            timeout
        };

        let Some(line) =
            read_imap_command(&mut lines, &mut writer, effective_timeout, &mut shutdown).await?
        else {
            break;
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if is_http_smuggling_line(trimmed) {
            break;
        }

        cmd_count += 1;
        if cmd_count > MAX_IMAP_COMMANDS {
            write_all_timeout(
                &mut writer,
                b"* BYE Command limit reached\r\n",
                timeout,
                &mut shutdown,
            )
            .await?;
            break;
        }

        if trimmed.is_empty() {
            if state == ImapState::NotAuthenticated {
                consecutive_errors += 1;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
            }
            continue;
        }

        let mut parts = trimmed.splitn(2, ' ');
        let tag = parts.next().unwrap_or("");
        if !is_valid_imap_tag(tag) {
            consecutive_errors += 1;
            write_all_timeout(
                &mut writer,
                b"* BAD Invalid command tag\r\n",
                timeout,
                &mut shutdown,
            )
            .await?;
            if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                break;
            }
            continue;
        }
        let rest = parts.next().unwrap_or("").trim();
        let mut cmd_parts = rest.splitn(2, ' ');
        let cmd = cmd_parts.next().unwrap_or("").to_ascii_uppercase();
        let args = cmd_parts.next().unwrap_or("").trim();

        match cmd.as_str() {
            "CAPABILITY" => {
                if state != ImapState::NotAuthenticated {
                    consecutive_errors = 0;
                }
                write_all_timeout(
                    &mut writer,
                    format!(
                        "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n{tag} OK CAPABILITY completed\r\n"
                    )
                    .as_bytes(),
                    timeout,
                    &mut shutdown,
                )
                .await?;
            }
            "NOOP" => {
                if state != ImapState::NotAuthenticated {
                    consecutive_errors = 0;
                }
                if matches!(state, ImapState::Selected { .. }) {
                    let _ = sync_session_mailbox(
                        &mut writer,
                        &backend,
                        &mut session_uids,
                        &mut deleted_uids,
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                }
                write_all_timeout(
                    &mut writer,
                    format!("{tag} OK NOOP completed\r\n").as_bytes(),
                    timeout,
                    &mut shutdown,
                )
                .await?;
            }
            "LOGOUT" => {
                write_all_timeout(
                    &mut writer,
                    format!("* BYE NMEP/1 IMAP airlock closing\r\n{tag} OK LOGOUT completed\r\n")
                        .as_bytes(),
                    timeout,
                    &mut shutdown,
                )
                .await?;
                break;
            }
            "LOGIN" => {
                let mut toks = parse_imap_tokens(args);
                let ok = toks.len() >= 2
                    && ct_eq_secret(toks[1].as_bytes(), config.auth_token.as_bytes());
                for tok in &mut toks {
                    tok.zeroize();
                }
                if ok {
                    state = ImapState::Authenticated;
                    session_uids.clear();
                    deleted_uids.clear();
                    consecutive_errors = 0;
                    auth_failures = 0;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} OK LOGIN completed\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                } else {
                    auth_failures += 1;
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO LOGIN failed\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if auth_failures >= MAX_CONSECUTIVE_ERRORS
                        || consecutive_errors >= MAX_CONSECUTIVE_ERRORS
                    {
                        break;
                    }
                }
            }
            "AUTHENTICATE" => {
                let mut auth_parts = args.splitn(2, ' ');
                let mech = auth_parts.next().unwrap_or("").to_ascii_uppercase();
                let initial = auth_parts.next().map(str::trim);
                let ok = if mech == "PLAIN" {
                    let payload: Option<Zeroizing<String>> = match initial {
                        Some(p) if !p.is_empty() => Some(Zeroizing::new(p.to_string())),
                        _ => {
                            write_all_timeout(&mut writer, b"+ \r\n", timeout, &mut shutdown)
                                .await?;
                            match read_imap_line(
                                &mut lines,
                                &mut writer,
                                effective_timeout,
                                &mut shutdown,
                            )
                            .await?
                            {
                                Some(next) => {
                                    let t = next.trim_end_matches(['\r', '\n']);
                                    if is_http_smuggling_line(t) {
                                        break;
                                    }
                                    Some(Zeroizing::new(t.to_string()))
                                }
                                None => break,
                            }
                        }
                    };
                    payload
                        .as_deref()
                        .map(|p| verify_sasl_plain(p, config.auth_token.as_str()))
                        .unwrap_or(false)
                } else {
                    false
                };
                if ok {
                    state = ImapState::Authenticated;
                    session_uids.clear();
                    deleted_uids.clear();
                    consecutive_errors = 0;
                    auth_failures = 0;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} OK AUTHENTICATE completed\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                } else {
                    auth_failures += 1;
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO AUTHENTICATE failed\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if auth_failures >= MAX_CONSECUTIVE_ERRORS
                        || consecutive_errors >= MAX_CONSECUTIVE_ERRORS
                    {
                        break;
                    }
                }
            }
            "LIST" | "LSUB" => {
                if state == ImapState::NotAuthenticated {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Authenticate first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                }
                consecutive_errors = 0;
                let toks = parse_imap_tokens(args);
                let reference = toks.first().map(String::as_str).unwrap_or("");
                let pattern = toks.get(1).map(String::as_str).unwrap_or("*");
                let resp = if toks.len() >= 2 && pattern.is_empty() {
                    // RFC 3501 §6.3.8 hierarchy delimiter discovery.
                    format!("* {cmd} (\\Noselect) \"/\" \"\"\r\n{tag} OK {cmd} completed\r\n")
                } else if imap_list_matches_inbox(reference, pattern) {
                    format!(
                        "* {cmd} (\\HasNoChildren) \"/\" \"INBOX\"\r\n{tag} OK {cmd} completed\r\n"
                    )
                } else {
                    format!("{tag} OK {cmd} completed\r\n")
                };
                write_all_timeout(&mut writer, resp.as_bytes(), timeout, &mut shutdown).await?;
            }
            "SELECT" | "EXAMINE" => {
                if state == ImapState::NotAuthenticated {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Authenticate first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                }
                let toks = parse_imap_tokens(args);
                let Some(mailbox) = toks.first() else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} BAD Missing mailbox name\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                // Strictly only INBOX exists; rejecting Trash/Sent/Drafts prevents MUA "Empty Trash"
                // from opening INBOX read-write and shredding user mail (AIR-07).
                if !mailbox.eq_ignore_ascii_case("INBOX") {
                    consecutive_errors = 0;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO [TRYCREATE] Mailbox does not exist\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    continue;
                }

                let msgs = match backend_list_summaries(&backend).await {
                    Ok(m) => m,
                    Err(_) => {
                        write_all_timeout(
                            &mut writer,
                            format!("{tag} NO Mailbox backend unavailable\r\n").as_bytes(),
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                        continue;
                    }
                };
                consecutive_errors = 0;
                let read_only = cmd == "EXAMINE";
                state = ImapState::Selected { read_only };
                session_uids = msgs.iter().map(|m| m.uid).collect();
                deleted_uids.clear();

                let exists = msgs.len();
                let first_unseen = msgs.iter().position(|m| !m.seen).map(|i| i + 1);
                let uidnext = msgs
                    .iter()
                    .map(|m| m.uid)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                let mode_tag = if read_only { "READ-ONLY" } else { "READ-WRITE" };
                let unseen_line = match first_unseen {
                    Some(seq) => format!("* OK [UNSEEN {seq}] First unseen\r\n"),
                    None => String::new(),
                };
                let resp = format!(
                    "* {exists} EXISTS\r\n\
                     * 0 RECENT\r\n\
                     {unseen_line}\
                     * OK [UIDVALIDITY 1] UIDs valid\r\n\
                     * OK [UIDNEXT {uidnext}] Predicted next UID\r\n\
                     * FLAGS (\\Seen \\Deleted)\r\n\
                     {tag} OK [{mode_tag}] {cmd} completed\r\n"
                );
                write_all_timeout(&mut writer, resp.as_bytes(), timeout, &mut shutdown).await?;
            }
            "STATUS" => {
                if state == ImapState::NotAuthenticated {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Authenticate first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                }
                let toks = parse_imap_tokens(args);
                let Some(mailbox) = toks.first() else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} BAD Missing mailbox name\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                if !mailbox.eq_ignore_ascii_case("INBOX") {
                    consecutive_errors = 0;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Mailbox does not exist\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    continue;
                }
                let msgs = match backend_list_summaries(&backend).await {
                    Ok(m) => m,
                    Err(_) => {
                        write_all_timeout(
                            &mut writer,
                            format!("{tag} NO Mailbox backend unavailable\r\n").as_bytes(),
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                        continue;
                    }
                };
                consecutive_errors = 0;
                let exists = msgs.len();
                let unseen = msgs.iter().filter(|m| !m.seen).count();
                let uidnext = msgs
                    .iter()
                    .map(|m| m.uid)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                let resp = format!(
                    "* STATUS \"INBOX\" (MESSAGES {exists} RECENT 0 UNSEEN {unseen} UIDNEXT {uidnext} UIDVALIDITY 1)\r\n\
                     {tag} OK STATUS completed\r\n"
                );
                write_all_timeout(&mut writer, resp.as_bytes(), timeout, &mut shutdown).await?;
            }
            "SEARCH" => {
                let ImapState::Selected { .. } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                consecutive_errors = 0;
                handle_search(
                    &mut writer,
                    &backend,
                    &session_uids,
                    &deleted_uids,
                    tag,
                    args,
                    false,
                    timeout,
                    &mut shutdown,
                )
                .await?;
            }
            "FETCH" => {
                let ImapState::Selected { read_only } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                consecutive_errors = 0;
                handle_fetch(
                    &mut writer,
                    &backend,
                    &mut session_uids,
                    &mut deleted_uids,
                    tag,
                    args,
                    false,
                    read_only,
                    timeout,
                    &mut shutdown,
                )
                .await?;
            }
            "STORE" => {
                let ImapState::Selected { read_only } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                if read_only {
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Mailbox is read-only\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    continue;
                }
                consecutive_errors = 0;
                handle_store(
                    &mut writer,
                    &backend,
                    &session_uids,
                    &mut deleted_uids,
                    tag,
                    args,
                    false,
                    timeout,
                    &mut shutdown,
                )
                .await?;
            }
            "UID" => {
                let ImapState::Selected { read_only } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                let mut sub_parts = args.splitn(2, ' ');
                let sub_cmd = sub_parts.next().unwrap_or("").to_ascii_uppercase();
                let sub_args = sub_parts.next().unwrap_or("").trim();
                match sub_cmd.as_str() {
                    "SEARCH" => {
                        consecutive_errors = 0;
                        handle_search(
                            &mut writer,
                            &backend,
                            &session_uids,
                            &deleted_uids,
                            tag,
                            sub_args,
                            true,
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                    }
                    "FETCH" => {
                        consecutive_errors = 0;
                        handle_fetch(
                            &mut writer,
                            &backend,
                            &mut session_uids,
                            &mut deleted_uids,
                            tag,
                            sub_args,
                            true,
                            read_only,
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                    }
                    "STORE" => {
                        if read_only {
                            write_all_timeout(
                                &mut writer,
                                format!("{tag} NO Mailbox is read-only\r\n").as_bytes(),
                                timeout,
                                &mut shutdown,
                            )
                            .await?;
                            continue;
                        }
                        consecutive_errors = 0;
                        handle_store(
                            &mut writer,
                            &backend,
                            &session_uids,
                            &mut deleted_uids,
                            tag,
                            sub_args,
                            true,
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                    }
                    _ => {
                        consecutive_errors += 1;
                        write_all_timeout(
                            &mut writer,
                            format!("{tag} BAD Unsupported UID subcommand\r\n").as_bytes(),
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                        if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                            break;
                        }
                    }
                }
            }
            "EXPUNGE" => {
                let ImapState::Selected { read_only } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                if read_only {
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Mailbox is read-only\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    continue;
                }
                consecutive_errors = 0;
                if !deleted_uids.is_empty() {
                    let to_burn: Vec<u32> = deleted_uids.iter().copied().collect();
                    if backend_burn_uids(&backend, to_burn).await.is_err() {
                        write_all_timeout(
                            &mut writer,
                            format!("{tag} NO EXPUNGE backend error\r\n").as_bytes(),
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                        continue;
                    }
                    let expunged = std::mem::take(&mut deleted_uids);
                    emit_expunges(
                        &mut writer,
                        &mut session_uids,
                        &expunged,
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                }
                let _ = sync_session_mailbox(
                    &mut writer,
                    &backend,
                    &mut session_uids,
                    &mut deleted_uids,
                    timeout,
                    &mut shutdown,
                )
                .await?;
                write_all_timeout(
                    &mut writer,
                    format!("{tag} OK EXPUNGE completed\r\n").as_bytes(),
                    timeout,
                    &mut shutdown,
                )
                .await?;
            }
            "CLOSE" => {
                let ImapState::Selected { read_only } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                consecutive_errors = 0;
                // RFC 3501: CLOSE on a read-only EXAMINE session must never expunge messages.
                if !read_only && !deleted_uids.is_empty() {
                    let to_burn: Vec<u32> = deleted_uids.iter().copied().collect();
                    if backend_burn_uids(&backend, to_burn).await.is_err() {
                        write_all_timeout(
                            &mut writer,
                            format!("{tag} NO CLOSE backend error\r\n").as_bytes(),
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                        continue;
                    }
                }
                deleted_uids.clear();
                session_uids.clear();
                state = ImapState::Authenticated;
                write_all_timeout(
                    &mut writer,
                    format!("{tag} OK CLOSE completed\r\n").as_bytes(),
                    timeout,
                    &mut shutdown,
                )
                .await?;
            }
            _ => {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    format!("{tag} BAD Unknown command\r\n").as_bytes(),
                    timeout,
                    &mut shutdown,
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
            }
        }
    }

    Ok(())
}

#[derive(Clone, Debug)]
enum SearchPredicate {
    All,
    Seen,
    Unseen,
    Deleted,
    Undeleted,
    Subject(String),
    From(String),
    Body(String),
    Text(String),
    UidSet(String),
    SeqSet(String),
    /// Pre-parsed set of matched UIDs to evaluate O(log M) per message instead of O(M log M).
    UidIn(BTreeSet<u32>),
    Never,
    Not(Box<SearchPredicate>),
}

fn parse_search_predicates(args: &str) -> Result<Vec<SearchPredicate>, ()> {
    let tokens = parse_imap_tokens(args);
    if tokens.is_empty() {
        return Ok(vec![SearchPredicate::All]);
    }
    let mut i = 0usize;
    if tokens
        .get(i)
        .map(|t| t.eq_ignore_ascii_case("CHARSET"))
        .unwrap_or(false)
    {
        if tokens.len() < 2 {
            return Err(());
        }
        i += 2;
    }

    fn parse_one(tokens: &[String], i: &mut usize, depth: usize) -> Result<SearchPredicate, ()> {
        if depth > MAX_IMAP_SEARCH_NOT_DEPTH {
            return Err(());
        }
        let tok = tokens.get(*i).ok_or(())?;
        *i += 1;
        let upper = tok.to_ascii_uppercase();
        match upper.as_str() {
            // RFC 3501 §6.4.4: server always reports 0 RECENT, and never sets \Answered/\Flagged,
            // so OLD (not \Recent), UNANSWERED, and UNFLAGGED match ALL messages.
            "ALL" | "OLD" | "UNANSWERED" | "UNFLAGGED" => Ok(SearchPredicate::All),
            "SEEN" => Ok(SearchPredicate::Seen),
            "UNSEEN" => Ok(SearchPredicate::Unseen),
            "DELETED" => Ok(SearchPredicate::Deleted),
            "UNDELETED" => Ok(SearchPredicate::Undeleted),
            "RECENT" | "NEW" | "ANSWERED" | "FLAGGED" => Ok(SearchPredicate::Never),
            "SUBJECT" => {
                let needle = tokens.get(*i).ok_or(())?.to_ascii_lowercase();
                *i += 1;
                Ok(SearchPredicate::Subject(needle))
            }
            "FROM" => {
                let needle = tokens.get(*i).ok_or(())?.to_ascii_lowercase();
                *i += 1;
                Ok(SearchPredicate::From(needle))
            }
            "BODY" => {
                let needle = tokens.get(*i).ok_or(())?.to_ascii_lowercase();
                *i += 1;
                Ok(SearchPredicate::Body(needle))
            }
            "TEXT" => {
                let needle = tokens.get(*i).ok_or(())?.to_ascii_lowercase();
                *i += 1;
                Ok(SearchPredicate::Text(needle))
            }
            "UID" => {
                let set = tokens.get(*i).ok_or(())?.clone();
                *i += 1;
                Ok(SearchPredicate::UidSet(set))
            }
            "NOT" => {
                let inner = parse_one(tokens, i, depth + 1)?;
                Ok(SearchPredicate::Not(Box::new(inner)))
            }
            _ => {
                if !tok.is_empty()
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b':' | b',' | b'*'))
                {
                    Ok(SearchPredicate::SeqSet(tok.clone()))
                } else {
                    Err(())
                }
            }
        }
    }

    let mut preds = Vec::new();
    while i < tokens.len() {
        if preds.len() >= MAX_IMAP_SEARCH_PREDICATES {
            return Err(());
        }
        preds.push(parse_one(&tokens, &mut i, 0)?);
    }
    if preds.is_empty() {
        preds.push(SearchPredicate::All);
    }
    Ok(preds)
}

/// Pre-resolves `UidSet` / `SeqSet` predicates once against `session_uids` (eliminating O(P*M^2)).
fn resolve_search_predicates(
    preds: Vec<SearchPredicate>,
    session_uids: &[u32],
) -> Result<Vec<SearchPredicate>, ()> {
    fn resolve_one(pred: SearchPredicate, session_uids: &[u32]) -> Result<SearchPredicate, ()> {
        match pred {
            SearchPredicate::UidSet(set) => {
                let matched = parse_seq_or_uid_range(&set, session_uids, true)?;
                Ok(SearchPredicate::UidIn(matched))
            }
            SearchPredicate::SeqSet(set) => {
                let matched = parse_seq_or_uid_range(&set, session_uids, false)?;
                Ok(SearchPredicate::UidIn(matched))
            }
            SearchPredicate::Not(inner) => {
                let resolved = resolve_one(*inner, session_uids)?;
                Ok(SearchPredicate::Not(Box::new(resolved)))
            }
            other => Ok(other),
        }
    }

    preds
        .into_iter()
        .map(|p| resolve_one(p, session_uids))
        .collect()
}

fn predicate_needs_body(pred: &SearchPredicate) -> bool {
    match pred {
        SearchPredicate::Body(_) | SearchPredicate::Text(_) => true,
        SearchPredicate::Not(inner) => predicate_needs_body(inner),
        _ => false,
    }
}

fn eval_predicate(
    pred: &SearchPredicate,
    summary: &ImapMessageSummary,
    deleted_uids: &BTreeSet<u32>,
    body_lower: Option<&str>,
) -> bool {
    match pred {
        SearchPredicate::All => true,
        SearchPredicate::Seen => summary.seen,
        SearchPredicate::Unseen => !summary.seen,
        SearchPredicate::Deleted => deleted_uids.contains(&summary.uid),
        SearchPredicate::Undeleted => !deleted_uids.contains(&summary.uid),
        SearchPredicate::Subject(needle) => summary.subject.to_ascii_lowercase().contains(needle),
        SearchPredicate::From(needle) => summary.petname.to_ascii_lowercase().contains(needle),
        SearchPredicate::Body(needle) => body_lower.is_some_and(|b| b.contains(needle)),
        SearchPredicate::Text(needle) => {
            summary.subject.to_ascii_lowercase().contains(needle)
                || summary.petname.to_ascii_lowercase().contains(needle)
                || body_lower.is_some_and(|b| b.contains(needle))
        }
        SearchPredicate::UidIn(matched) => matched.contains(&summary.uid),
        SearchPredicate::UidSet(_) | SearchPredicate::SeqSet(_) => false,
        SearchPredicate::Never => false,
        SearchPredicate::Not(inner) => !eval_predicate(inner, summary, deleted_uids, body_lower),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_search(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    session_uids: &[u32],
    deleted_uids: &BTreeSet<u32>,
    tag: &str,
    args: &str,
    is_uid: bool,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let Ok(raw_preds) = parse_search_predicates(args) else {
        write_all_timeout(
            writer,
            format!("{tag} BAD Unsupported SEARCH criteria\r\n").as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
        return Ok(());
    };
    let Ok(preds) = resolve_search_predicates(raw_preds, session_uids) else {
        write_all_timeout(
            writer,
            format!("{tag} BAD Sequence set too complex\r\n").as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
        return Ok(());
    };

    let summaries = match backend_list_summaries(backend).await {
        Ok(s) => s,
        Err(_) => {
            write_all_timeout(
                writer,
                format!("{tag} NO Mailbox backend unavailable\r\n").as_bytes(),
                timeout,
                shutdown,
            )
            .await?;
            return Ok(());
        }
    };
    let by_uid: HashMap<u32, ImapMessageSummary> =
        summaries.into_iter().map(|s| (s.uid, s)).collect();
    let needs_body = preds.iter().any(predicate_needs_body);

    let mut matched_nums = Vec::new();
    for (seq_idx, &uid) in session_uids.iter().enumerate() {
        let Some(summary) = by_uid.get(&uid) else {
            continue;
        };
        let meta_match = preds
            .iter()
            .filter(|p| !predicate_needs_body(p))
            .all(|p| eval_predicate(p, summary, deleted_uids, None));
        if !meta_match {
            continue;
        }
        let body_ok = if needs_body {
            let body_lower = match backend_get_message(backend, summary.uid).await {
                Ok(Some(msg)) => msg.envelope.body_text.to_ascii_lowercase(),
                Ok(None) => continue,
                Err(_) => {
                    write_all_timeout(
                        writer,
                        format!("{tag} NO Mailbox backend unavailable\r\n").as_bytes(),
                        timeout,
                        shutdown,
                    )
                    .await?;
                    return Ok(());
                }
            };
            preds
                .iter()
                .filter(|p| predicate_needs_body(p))
                .all(|p| eval_predicate(p, summary, deleted_uids, Some(&body_lower)))
        } else {
            true
        };
        if body_ok {
            if is_uid {
                matched_nums.push(summary.uid.to_string());
            } else {
                matched_nums.push((seq_idx + 1).to_string());
            }
        }
    }

    let search_line = if matched_nums.is_empty() {
        "* SEARCH\r\n".to_string()
    } else {
        format!("* SEARCH {}\r\n", matched_nums.join(" "))
    };
    let ok_line = if is_uid {
        format!("{tag} OK UID SEARCH completed\r\n")
    } else {
        format!("{tag} OK SEARCH completed\r\n")
    };
    write_all_timeout(writer, search_line.as_bytes(), timeout, shutdown).await?;
    write_all_timeout(writer, ok_line.as_bytes(), timeout, shutdown).await?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BodySectionKind {
    Full,
    Header,
    HeaderFields(Vec<String>),
    HeaderFieldsNot(Vec<String>),
    Text,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FetchItem {
    Uid,
    Flags,
    Rfc822Size,
    Rfc822Header,
    Rfc822,
    Rfc822Text,
    InternalDate,
    Envelope,
    Body,
    BodyStructure,
    BodySection {
        peek: bool,
        section: BodySectionKind,
        partial: Option<(usize, usize)>,
    },
}

fn split_fetch_tokens(spec: &str) -> Vec<String> {
    let mut s = spec.trim();
    if s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;

    for ch in s.chars() {
        match ch {
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            }
            c if c.is_ascii_whitespace() && bracket_depth == 0 && paren_depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn is_valid_header_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| {
            (0x21..=0x7E).contains(&b)
                && !matches!(
                    b,
                    b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'"' | b'\\' | b':'
                )
        })
}

fn parse_header_field_list(rest: &str) -> Result<Vec<String>, ()> {
    let trimmed = rest.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(())?;
    let mut fields = Vec::new();
    for f in inner.split_whitespace() {
        if !is_valid_header_field_name(f) || fields.len() >= 32 {
            return Err(());
        }
        fields.push(f.to_ascii_lowercase());
    }
    if fields.is_empty() {
        return Err(());
    }
    Ok(fields)
}

fn parse_body_section(inner: &str) -> Result<BodySectionKind, ()> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(BodySectionKind::Full);
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "HEADER" {
        return Ok(BodySectionKind::Header);
    }
    if upper == "TEXT" {
        return Ok(BodySectionKind::Text);
    }
    if let Some(rest) = upper.strip_prefix("HEADER.FIELDS.NOT") {
        if rest.is_empty()
            || !rest
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_whitespace() || b == b'(')
        {
            return Err(());
        }
        let fields = parse_header_field_list(rest)?;
        return Ok(BodySectionKind::HeaderFieldsNot(fields));
    }
    if let Some(rest) = upper.strip_prefix("HEADER.FIELDS") {
        if rest.is_empty()
            || !rest
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_whitespace() || b == b'(')
        {
            return Err(());
        }
        let fields = parse_header_field_list(rest)?;
        return Ok(BodySectionKind::HeaderFields(fields));
    }
    // Reject unknown/unsupported sections (e.g. `1.MIME`, `1.HEADER`, `2`) instead of falling
    // back to `Full` and accidentally triggering burn_after_read (AIR-14).
    Err(())
}

/// Parses optional RFC 3501 partial fetch specifier `<origin.octet_count>`.
fn parse_partial_spec(suffix: &str) -> Result<Option<(usize, usize)>, ()> {
    if suffix.is_empty() {
        return Ok(None);
    }
    let inner = suffix
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .ok_or(())?;
    let (orig_s, cnt_s) = inner.split_once('.').ok_or(())?;
    let origin = orig_s.parse::<usize>().map_err(|_| ())?;
    let count = cnt_s.parse::<usize>().map_err(|_| ())?;
    if count == 0 {
        return Err(());
    }
    Ok(Some((origin, count)))
}

fn push_unique_fetch_item(items: &mut Vec<FetchItem>, item: FetchItem) -> Result<(), ()> {
    if !items.contains(&item) {
        if items.len() >= MAX_IMAP_FETCH_ITEMS {
            return Err(());
        }
        items.push(item);
    }
    Ok(())
}

fn parse_fetch_items(spec: &str) -> Result<Vec<FetchItem>, ()> {
    let raw_tokens = split_fetch_tokens(spec);
    if raw_tokens.is_empty() || raw_tokens.len() > MAX_IMAP_FETCH_ITEMS {
        return Err(());
    }
    let mut items = Vec::new();
    for raw in raw_tokens {
        let upper = raw.to_ascii_uppercase();
        match upper.as_str() {
            "ALL" => {
                push_unique_fetch_item(&mut items, FetchItem::Flags)?;
                push_unique_fetch_item(&mut items, FetchItem::InternalDate)?;
                push_unique_fetch_item(&mut items, FetchItem::Rfc822Size)?;
                push_unique_fetch_item(&mut items, FetchItem::Envelope)?;
            }
            "FAST" => {
                push_unique_fetch_item(&mut items, FetchItem::Flags)?;
                push_unique_fetch_item(&mut items, FetchItem::InternalDate)?;
                push_unique_fetch_item(&mut items, FetchItem::Rfc822Size)?;
            }
            "FULL" => {
                push_unique_fetch_item(&mut items, FetchItem::Flags)?;
                push_unique_fetch_item(&mut items, FetchItem::InternalDate)?;
                push_unique_fetch_item(&mut items, FetchItem::Rfc822Size)?;
                push_unique_fetch_item(&mut items, FetchItem::Envelope)?;
                push_unique_fetch_item(&mut items, FetchItem::Body)?;
            }
            "UID" => push_unique_fetch_item(&mut items, FetchItem::Uid)?,
            "FLAGS" => push_unique_fetch_item(&mut items, FetchItem::Flags)?,
            "RFC822.SIZE" => push_unique_fetch_item(&mut items, FetchItem::Rfc822Size)?,
            "RFC822.HEADER" => push_unique_fetch_item(&mut items, FetchItem::Rfc822Header)?,
            "RFC822" => push_unique_fetch_item(&mut items, FetchItem::Rfc822)?,
            "RFC822.TEXT" => push_unique_fetch_item(&mut items, FetchItem::Rfc822Text)?,
            "INTERNALDATE" => push_unique_fetch_item(&mut items, FetchItem::InternalDate)?,
            "ENVELOPE" => push_unique_fetch_item(&mut items, FetchItem::Envelope)?,
            "BODY" => push_unique_fetch_item(&mut items, FetchItem::Body)?,
            "BODYSTRUCTURE" => push_unique_fetch_item(&mut items, FetchItem::BodyStructure)?,
            _ => {
                if let Some(rest) = upper.strip_prefix("BODY.PEEK[") {
                    let end = rest.find(']').ok_or(())?;
                    let section = parse_body_section(&rest[..end])?;
                    let partial = parse_partial_spec(&rest[end + 1..])?;
                    push_unique_fetch_item(
                        &mut items,
                        FetchItem::BodySection {
                            peek: true,
                            section,
                            partial,
                        },
                    )?;
                } else if let Some(rest) = upper.strip_prefix("BODY[") {
                    let end = rest.find(']').ok_or(())?;
                    let section = parse_body_section(&rest[..end])?;
                    let partial = parse_partial_spec(&rest[end + 1..])?;
                    push_unique_fetch_item(
                        &mut items,
                        FetchItem::BodySection {
                            peek: false,
                            section,
                            partial,
                        },
                    )?;
                } else {
                    return Err(());
                }
            }
        }
    }
    Ok(items)
}

fn filter_header_fields(headers: &str, wanted: &[String], exclude: bool) -> String {
    let mut out = String::new();
    let mut keep_current = false;
    for line in headers.split("\r\n") {
        if line.is_empty() {
            keep_current = false;
            continue;
        }
        // RFC 5322 §2.2.3: folded continuation lines inherit the preceding header's decision.
        if line.starts_with(' ') || line.starts_with('\t') {
            if keep_current {
                out.push_str(line);
                out.push_str("\r\n");
            }
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let matches_list = wanted.iter().any(|w| name.trim().eq_ignore_ascii_case(w));
            keep_current = matches_list != exclude;
            if keep_current {
                out.push_str(line);
                out.push_str("\r\n");
            }
        } else {
            keep_current = false;
        }
    }
    out.push_str("\r\n");
    out
}

fn imap_quoted(s: &str) -> String {
    let clean = encode_rfc2047_single_line(&sanitize_header_value(s, 256))
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("\"{clean}\"")
}

/// Slices exact RFC 3501 §6.4.5 octet ranges without altering UTF-8 byte boundaries.
fn slice_partial_bytes(data: &[u8], partial: Option<(usize, usize)>) -> (&[u8], String) {
    match partial {
        None => (data, String::new()),
        Some((origin, count)) => {
            let start = origin.min(data.len());
            let end = start.saturating_add(count).min(data.len());
            (&data[start..end], format!("<{origin}>"))
        }
    }
}

fn format_imap_literal_part(label: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!("{label} {{{}}}\r\n", payload.len());
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn format_body_structure(
    rendered: &str,
    env: Option<&SanitizedEnvelope>,
    extended: bool,
) -> String {
    let key = if extended { "BODYSTRUCTURE" } else { "BODY" };
    let body_only = rendered
        .find("\r\n\r\n")
        .map(|p| &rendered[p + 4..])
        .unwrap_or("");

    let renderable_atts: Vec<(String, String, &[u8])> = env
        .map(|e| {
            e.attachments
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
                    Some((safe_name, safe_ct, att.data.as_slice()))
                })
                .collect()
        })
        .unwrap_or_default();

    if renderable_atts.is_empty() {
        let size = body_only.len();
        let lines = body_only.matches('\n').count();
        return format!(
            "{key} (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {size} {lines})"
        );
    }

    let boundary = rendered
        .split("boundary=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap_or("nmep-b");
    let text_part_body = env.map_or(String::new(), |e| {
        format!(
            "{}\r\n",
            e.body_text.replace("\r\n", "\n").replace('\n', "\r\n")
        )
    });
    let text_size = text_part_body.len();
    let text_lines = text_part_body.matches('\n').count();

    let mut parts = format!(
        "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {text_size} {text_lines})"
    );
    for (safe_name, safe_ct, data) in renderable_atts {
        let (ctype, subtype) = safe_ct
            .split_once('/')
            .unwrap_or(("application", "octet-stream"));
        let ct_up = ctype.to_ascii_uppercase();
        let sub_up = subtype.to_ascii_uppercase();
        let b64 = wrap_base64_76(&BASE64_STD.encode(data));
        let b64_len = b64.len();
        let extra_lines = if ct_up == "TEXT" {
            format!(" {}", b64.matches('\n').count() + 1)
        } else {
            String::new()
        };
        if extended {
            parts.push_str(&format!(
                "(\"{ct_up}\" \"{sub_up}\" (\"NAME\" \"{safe_name}\") NIL NIL \"BASE64\" {b64_len}{extra_lines} NIL (\"ATTACHMENT\" (\"FILENAME\" \"{safe_name}\")) NIL NIL)"
            ));
        } else {
            parts.push_str(&format!(
                "(\"{ct_up}\" \"{sub_up}\" (\"NAME\" \"{safe_name}\") NIL NIL \"BASE64\" {b64_len}{extra_lines})"
            ));
        }
    }
    format!("{key} ({parts} \"MIXED\" (\"BOUNDARY\" \"{boundary}\"))")
}

#[allow(clippy::too_many_arguments)]
async fn handle_fetch(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    session_uids: &mut Vec<u32>,
    deleted_uids: &mut BTreeSet<u32>,
    tag: &str,
    args: &str,
    is_uid: bool,
    read_only: bool,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let mut split = args.splitn(2, ' ');
    let set_spec = split.next().unwrap_or("");
    let item_spec = split.next().unwrap_or("");

    let Ok(mut items) = parse_fetch_items(item_spec) else {
        write_all_timeout(
            writer,
            format!("{tag} BAD Unsupported FETCH data item\r\n").as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
        return Ok(());
    };
    if is_uid && !items.iter().any(|it| matches!(it, FetchItem::Uid)) {
        items.insert(0, FetchItem::Uid);
    }

    let Ok(matched) = parse_seq_or_uid_range(set_spec, session_uids, is_uid) else {
        write_all_timeout(
            writer,
            format!("{tag} BAD Sequence set too complex\r\n").as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
        return Ok(());
    };

    let needs_render = items.iter().any(|it| {
        matches!(
            it,
            FetchItem::Rfc822Size
                | FetchItem::Rfc822Header
                | FetchItem::Rfc822
                | FetchItem::Rfc822Text
                | FetchItem::Body
                | FetchItem::BodyStructure
                | FetchItem::BodySection { .. }
        )
    });
    let marks_seen = !read_only
        && items.iter().any(|it| {
            matches!(
                it,
                FetchItem::Rfc822
                    | FetchItem::Rfc822Text
                    | FetchItem::BodySection { peek: false, .. }
            )
        });

    let summaries = match backend_list_summaries(backend).await {
        Ok(s) => s,
        Err(_) => {
            write_all_timeout(
                writer,
                format!("{tag} NO Mailbox backend unavailable\r\n").as_bytes(),
                timeout,
                shutdown,
            )
            .await?;
            return Ok(());
        }
    };
    let by_uid: HashMap<u32, ImapMessageSummary> =
        summaries.into_iter().map(|s| (s.uid, s)).collect();

    let epoch_ms = backend.epoch_duration_ms();
    let mut burned_uids: BTreeSet<u32> = BTreeSet::new();
    let mut total_response_bytes = 0usize;

    for (seq_idx, &uid) in session_uids.iter().enumerate() {
        if !matched.contains(&uid) {
            continue;
        }
        let Some(summary) = by_uid.get(&uid) else {
            continue;
        };
        let seq_num = seq_idx + 1;
        let fetched_msg = if needs_render {
            match backend_get_message(backend, summary.uid).await {
                Ok(Some(msg)) => Some(msg),
                Ok(None) => continue,
                Err(_) => {
                    write_all_timeout(
                        writer,
                        format!("{tag} NO Mailbox backend unavailable\r\n").as_bytes(),
                        timeout,
                        shutdown,
                    )
                    .await?;
                    return Ok(());
                }
            }
        } else {
            None
        };
        let rendered = fetched_msg
            .as_ref()
            .map(|msg| render_local_rfc5322(msg.uid, &msg.petname, &msg.envelope, epoch_ms));

        let raw_ref = rendered.as_deref().unwrap_or("");
        let text_ref = raw_ref
            .find("\r\n\r\n")
            .map(|p| &raw_ref[p + 4..])
            .unwrap_or("");

        // Only burn on non-peek full-body or full-text delivery; never prematurely burn on an
        // incomplete partial fetch `<origin.count>` (AIR-14).
        let triggers_burn = !read_only
            && items.iter().any(|it| match it {
                FetchItem::Rfc822 | FetchItem::Rfc822Text => true,
                FetchItem::BodySection {
                    peek: false,
                    section: BodySectionKind::Full,
                    partial,
                } => match partial {
                    None => true,
                    Some((origin, count)) => *origin == 0 && *count >= raw_ref.len(),
                },
                FetchItem::BodySection {
                    peek: false,
                    section: BodySectionKind::Text,
                    partial,
                } => match partial {
                    None => true,
                    Some((origin, count)) => *origin == 0 && *count >= text_ref.len(),
                },
                _ => false,
            });

        let unix_secs = epoch_to_unix_secs(summary.coarse_epoch_utc, epoch_ms);
        let will_burn = triggers_burn && summary.burn_after_read;
        let effective_seen = summary.seen || (marks_seen && !will_burn);

        let mut flags = Vec::new();
        if effective_seen {
            flags.push("\\Seen");
        }
        if deleted_uids.contains(&summary.uid) {
            flags.push("\\Deleted");
        }
        let flags_str = flags.join(" ");

        let mut response_parts: Vec<Vec<u8>> = Vec::with_capacity(items.len());
        let mut msg_bytes = 0usize;
        let mut response_too_large = false;
        for item in &items {
            let part_bytes: Vec<u8> = match item {
                FetchItem::Uid => format!("UID {}", summary.uid).into_bytes(),
                FetchItem::Flags => format!("FLAGS ({flags_str})").into_bytes(),
                FetchItem::Rfc822Size => {
                    let size = rendered.as_ref().map_or(0, String::len);
                    format!("RFC822.SIZE {size}").into_bytes()
                }
                FetchItem::InternalDate => {
                    let dt = format_imap_internaldate(unix_secs);
                    format!("INTERNALDATE \"{dt}\"").into_bytes()
                }
                FetchItem::Envelope => {
                    let date = imap_quoted(&format_utc_rfc2822(unix_secs));
                    let subj = imap_quoted(&summary.subject);
                    let from_alias = sanitize_alias(&summary.petname);
                    let from_field = format!("((NIL NIL \"{from_alias}\" \"anon.local\"))");
                    let to_field = "((NIL NIL \"local\" \"anon.local\"))";
                    let msg_id = format!("\"<nmep-{}@anon.local>\"", summary.uid);
                    format!(
                        "ENVELOPE ({date} {subj} {from_field} {from_field} {from_field} {to_field} NIL NIL NIL {msg_id})"
                    )
                    .into_bytes()
                }
                FetchItem::Body => {
                    format_body_structure(raw_ref, fetched_msg.as_ref().map(|m| &m.envelope), false)
                        .into_bytes()
                }
                FetchItem::BodyStructure => {
                    format_body_structure(raw_ref, fetched_msg.as_ref().map(|m| &m.envelope), true)
                        .into_bytes()
                }
                FetchItem::Rfc822Header => {
                    let hdr_end = raw_ref
                        .find("\r\n\r\n")
                        .map(|p| p + 4)
                        .unwrap_or(raw_ref.len());
                    format_imap_literal_part("RFC822.HEADER", &raw_ref.as_bytes()[..hdr_end])
                }
                FetchItem::Rfc822 => format_imap_literal_part("RFC822", raw_ref.as_bytes()),
                FetchItem::Rfc822Text => {
                    format_imap_literal_part("RFC822.TEXT", text_ref.as_bytes())
                }
                FetchItem::BodySection {
                    section, partial, ..
                } => match section {
                    BodySectionKind::Full => {
                        let (slice, psuf) = slice_partial_bytes(raw_ref.as_bytes(), *partial);
                        format_imap_literal_part(&format!("BODY[]{psuf}"), slice)
                    }
                    BodySectionKind::Header => {
                        let hdr_end = raw_ref
                            .find("\r\n\r\n")
                            .map(|p| p + 4)
                            .unwrap_or(raw_ref.len());
                        let (slice, psuf) =
                            slice_partial_bytes(&raw_ref.as_bytes()[..hdr_end], *partial);
                        format_imap_literal_part(&format!("BODY[HEADER]{psuf}"), slice)
                    }
                    BodySectionKind::HeaderFields(fields) => {
                        let hdr_end = raw_ref
                            .find("\r\n\r\n")
                            .map(|p| p + 4)
                            .unwrap_or(raw_ref.len());
                        let filtered = filter_header_fields(&raw_ref[..hdr_end], fields, false);
                        let (slice, psuf) = slice_partial_bytes(filtered.as_bytes(), *partial);
                        let label = fields
                            .iter()
                            .map(|f| f.to_ascii_uppercase())
                            .collect::<Vec<_>>()
                            .join(" ");
                        format_imap_literal_part(
                            &format!("BODY[HEADER.FIELDS ({label})]{psuf}"),
                            slice,
                        )
                    }
                    BodySectionKind::HeaderFieldsNot(fields) => {
                        let hdr_end = raw_ref
                            .find("\r\n\r\n")
                            .map(|p| p + 4)
                            .unwrap_or(raw_ref.len());
                        let filtered = filter_header_fields(&raw_ref[..hdr_end], fields, true);
                        let (slice, psuf) = slice_partial_bytes(filtered.as_bytes(), *partial);
                        let label = fields
                            .iter()
                            .map(|f| f.to_ascii_uppercase())
                            .collect::<Vec<_>>()
                            .join(" ");
                        format_imap_literal_part(
                            &format!("BODY[HEADER.FIELDS.NOT ({label})]{psuf}"),
                            slice,
                        )
                    }
                    BodySectionKind::Text => {
                        let (slice, psuf) = slice_partial_bytes(text_ref.as_bytes(), *partial);
                        format_imap_literal_part(&format!("BODY[TEXT]{psuf}"), slice)
                    }
                },
            };
            msg_bytes = msg_bytes.saturating_add(part_bytes.len());
            if total_response_bytes.saturating_add(msg_bytes) > MAX_IMAP_FETCH_RESPONSE_BYTES {
                response_too_large = true;
                break;
            }
            response_parts.push(part_bytes);
        }

        if response_too_large {
            if !burned_uids.is_empty() {
                emit_expunges(writer, session_uids, &burned_uids, timeout, shutdown).await?;
                for u in &burned_uids {
                    deleted_uids.remove(u);
                }
            }
            write_all_timeout(
                writer,
                format!("{tag} NO FETCH response exceeds maximum size\r\n").as_bytes(),
                timeout,
                shutdown,
            )
            .await?;
            return Ok(());
        }

        total_response_bytes = total_response_bytes.saturating_add(msg_bytes);
        // Stream parts directly without triple-buffering `response_parts.join` + `format!`.
        write_all_timeout(
            writer,
            format!("* {seq_num} FETCH (").as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
        for (idx, part_bytes) in response_parts.iter().enumerate() {
            if idx > 0 {
                write_all_timeout(writer, b" ", timeout, shutdown).await?;
            }
            write_all_timeout(writer, part_bytes, timeout, shutdown).await?;
        }
        write_all_timeout(writer, b")\r\n", timeout, shutdown).await?;

        // Burn or mark seen immediately after this message's bytes are written to the socket
        // so a partial multi-message failure never leaves delivered burn mail unburned (AIR-08).
        if will_burn {
            if backend_burn_uids(backend, vec![summary.uid]).await.is_err() {
                if !burned_uids.is_empty() {
                    emit_expunges(writer, session_uids, &burned_uids, timeout, shutdown).await?;
                    for u in &burned_uids {
                        deleted_uids.remove(u);
                    }
                }
                write_all_timeout(
                    writer,
                    format!("{tag} NO Failed to burn message\r\n").as_bytes(),
                    timeout,
                    shutdown,
                )
                .await?;
                return Ok(());
            }
            burned_uids.insert(summary.uid);
        } else if marks_seen
            && !summary.seen
            && backend_mark_seen(backend, vec![summary.uid]).await.is_err()
        {
            if !burned_uids.is_empty() {
                emit_expunges(writer, session_uids, &burned_uids, timeout, shutdown).await?;
                for u in &burned_uids {
                    deleted_uids.remove(u);
                }
            }
            write_all_timeout(
                writer,
                format!("{tag} NO Failed to update seen flag\r\n").as_bytes(),
                timeout,
                shutdown,
            )
            .await?;
            return Ok(());
        }
    }

    if !burned_uids.is_empty() {
        emit_expunges(writer, session_uids, &burned_uids, timeout, shutdown).await?;
        for u in &burned_uids {
            deleted_uids.remove(u);
        }
    }

    let ok = if is_uid {
        format!("{tag} OK UID FETCH completed\r\n")
    } else {
        format!("{tag} OK FETCH completed\r\n")
    };
    write_all_timeout(writer, ok.as_bytes(), timeout, shutdown).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_store(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    session_uids: &[u32],
    deleted_uids: &mut BTreeSet<u32>,
    tag: &str,
    args: &str,
    is_uid: bool,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let mut split = args.splitn(3, ' ');
    let set_spec = split.next().unwrap_or("");
    let mode_raw = split.next().unwrap_or("").to_ascii_uppercase();
    let flags_raw = split.next().unwrap_or("").to_ascii_uppercase();

    let (op, silent) = match mode_raw.as_str() {
        "+FLAGS" => ('+', false),
        "+FLAGS.SILENT" => ('+', true),
        "-FLAGS" => ('-', false),
        "-FLAGS.SILENT" => ('-', true),
        "FLAGS" => ('=', false),
        "FLAGS.SILENT" => ('=', true),
        _ => {
            write_all_timeout(
                writer,
                format!("{tag} BAD Unsupported STORE mode\r\n").as_bytes(),
                timeout,
                shutdown,
            )
            .await?;
            return Ok(());
        }
    };

    let Ok(matched) = parse_seq_or_uid_range(set_spec, session_uids, is_uid) else {
        write_all_timeout(
            writer,
            format!("{tag} BAD Sequence set too complex\r\n").as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
        return Ok(());
    };

    let inner = flags_raw
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')');
    let flag_tokens: Vec<&str> = inner.split_whitespace().collect();
    let has_deleted = flag_tokens.contains(&"\\DELETED");
    let has_seen = flag_tokens.contains(&"\\SEEN");

    let summaries = match backend_list_summaries(backend).await {
        Ok(s) => s,
        Err(_) => {
            write_all_timeout(
                writer,
                format!("{tag} NO Mailbox backend unavailable\r\n").as_bytes(),
                timeout,
                shutdown,
            )
            .await?;
            return Ok(());
        }
    };
    let by_uid: HashMap<u32, ImapMessageSummary> =
        summaries.into_iter().map(|s| (s.uid, s)).collect();
    // Only operate on matched UIDs that still exist in the backend.
    let matched_vec: Vec<u32> = matched
        .iter()
        .copied()
        .filter(|u| by_uid.contains_key(u))
        .collect();

    // Persist \Seen mutations first so a backend error never leaves partial state or lies with OK.
    let seen_res = match op {
        '+' if has_seen => backend_mark_seen(backend, matched_vec.clone()).await,
        '-' if has_seen => backend_mark_unseen(backend, matched_vec.clone()).await,
        '=' if has_seen => backend_mark_seen(backend, matched_vec.clone()).await,
        '=' => backend_mark_unseen(backend, matched_vec.clone()).await,
        _ => Ok(()),
    };
    if seen_res.is_err() {
        write_all_timeout(
            writer,
            format!("{tag} NO STORE backend error\r\n").as_bytes(),
            timeout,
            shutdown,
        )
        .await?;
        return Ok(());
    }

    match op {
        '+' => {
            if has_deleted {
                for u in &matched_vec {
                    deleted_uids.insert(*u);
                }
            }
        }
        '-' => {
            if has_deleted {
                for u in &matched_vec {
                    deleted_uids.remove(u);
                }
            }
        }
        '=' => {
            // Replacement semantics: flags omitted from the list are cleared.
            if has_deleted {
                for u in &matched_vec {
                    deleted_uids.insert(*u);
                }
            } else {
                for u in &matched_vec {
                    deleted_uids.remove(u);
                }
            }
        }
        _ => {}
    }

    if !silent {
        for (seq_idx, &uid) in session_uids.iter().enumerate() {
            if !matched.contains(&uid) {
                continue;
            }
            let Some(summary) = by_uid.get(&uid) else {
                continue;
            };
            let seq_num = seq_idx + 1;
            let now_seen = match op {
                '+' => summary.seen || has_seen,
                '-' => summary.seen && !has_seen,
                '=' => has_seen,
                _ => summary.seen,
            };
            let mut flags = Vec::new();
            if now_seen {
                flags.push("\\Seen");
            }
            if deleted_uids.contains(&summary.uid) {
                flags.push("\\Deleted");
            }
            let resp = format!(
                "* {seq_num} FETCH (UID {} FLAGS ({}))\r\n",
                summary.uid,
                flags.join(" ")
            );
            write_all_timeout(writer, resp.as_bytes(), timeout, shutdown).await?;
        }
    }

    let ok = if is_uid {
        format!("{tag} OK UID STORE completed\r\n")
    } else {
        format!("{tag} OK STORE completed\r\n")
    };
    write_all_timeout(writer, ok.as_bytes(), timeout, shutdown).await?;
    Ok(())
}

pub(crate) fn fuzz_imap_parsers(input: &str) {
    let _ = is_valid_imap_tag(input);
    let _ = parse_imap_tokens(input);
    let _ = parse_literal_suffix(input);
    let _ = verify_sasl_plain(input, "0123456789abcdef");
    let _ = parse_seq_or_uid_range(input, &[1, 2, 10, 42, 100], false);
    let _ = parse_seq_or_uid_range(input, &[1, 2, 10, 42, 100], true);
    if let Ok(preds) = parse_search_predicates(input) {
        let _ = resolve_search_predicates(preds, &[1, 2, 10, 42, 100]);
    }
    let _ = parse_fetch_items(input);
    let _ = parse_body_section(input);
    let _ = imap_list_matches_inbox("", input);
}
