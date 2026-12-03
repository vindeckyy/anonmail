use crate::{
    ct_eq_secret, ensure_loopback, generate_session_token, is_http_smuggling_line,
    read_bounded_line,
    sanitizer::{
        epoch_to_unix_secs, format_imap_internaldate, format_utc_rfc2822, render_local_rfc5322,
        sanitize_alias, sanitize_header_value, SanitizedEnvelope,
    },
    write_all_timeout, AirlockError, BoundedLine,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use core::fmt;
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
};
use zeroize::Zeroizing;

pub const MAX_IMAP_LINE_LEN: usize = 8 * 1024;
pub const MAX_IMAP_COMMANDS: usize = 512;
pub const MAX_IMAP_RANGE_SEGMENTS: usize = 64;
pub const MAX_IMAP_CONCURRENT_CONNS: usize = 16;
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
        if token.is_empty() {
            return Err(AirlockError::EmptyAuthToken);
        }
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
        if config.auth_token.is_empty() {
            return Err(AirlockError::EmptyAuthToken);
        }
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
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (mut stream, peer) = accept_res?;
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                        let _ = write_all_timeout(
                            &mut stream,
                            b"* BYE Too many concurrent connections\r\n",
                            Duration::from_secs(2),
                        ).await;
                        continue;
                    };
                    let backend = self.backend.clone();
                    let cfg = self.config.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_imap_client(stream, cfg, backend).await;
                    });
                }
            }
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

fn parse_imap_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                val.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            tokens.push(val);
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(input[start..i].to_string());
        }
    }
    tokens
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

/// Parses an IMAP sequence or UID set in O(N log S) with merged intervals and capped segments.
fn parse_seq_or_uid_range(spec: &str, available: &[u32], is_uid: bool) -> BTreeSet<u32> {
    let mut selected = BTreeSet::new();
    if available.is_empty() {
        return selected;
    }
    let max_val = if is_uid {
        available.iter().copied().max().unwrap_or(1)
    } else {
        available.len() as u32
    };

    let mut intervals: Vec<(u32, u32)> = Vec::new();
    for part in spec.split(',').take(MAX_IMAP_RANGE_SEGMENTS) {
        let part = part.trim();
        if part.is_empty() {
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

    if intervals.is_empty() {
        return selected;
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
    selected
}

async fn read_imap_line(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    timeout: Duration,
) -> Result<Option<String>, std::io::Error> {
    match read_bounded_line(reader, MAX_IMAP_LINE_LEN, timeout).await? {
        BoundedLine::Eof | BoundedLine::TimedOut => Ok(None),
        BoundedLine::TooLong => {
            let _ = write_all_timeout(writer, b"* BAD Line too long\r\n", timeout).await;
            Ok(None)
        }
        BoundedLine::Line(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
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

async fn handle_imap_client(
    stream: TcpStream,
    config: Arc<ImapAirlockConfig>,
    backend: Arc<dyn ImapMailboxBackend>,
) -> Result<(), std::io::Error> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);
    let timeout = config.idle_timeout;

    write_all_timeout(
        &mut writer,
        b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] NMEP/1 Loopback IMAP Airlock\r\n",
        timeout,
    )
    .await?;

    let mut state = ImapState::NotAuthenticated;
    let mut deleted_uids: BTreeSet<u32> = BTreeSet::new();
    let mut cmd_count = 0usize;
    let mut consecutive_errors = 0usize;

    loop {
        let Some(line) = read_imap_line(&mut lines, &mut writer, timeout).await? else {
            break;
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        if is_http_smuggling_line(trimmed) {
            break;
        }

        cmd_count += 1;
        if cmd_count > MAX_IMAP_COMMANDS {
            write_all_timeout(&mut writer, b"* BYE Command limit reached\r\n", timeout).await?;
            break;
        }

        let mut parts = trimmed.splitn(2, ' ');
        let tag = parts.next().unwrap_or("");
        if !is_valid_imap_tag(tag) {
            consecutive_errors += 1;
            write_all_timeout(&mut writer, b"* BAD Invalid command tag\r\n", timeout).await?;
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
                consecutive_errors = 0;
                write_all_timeout(
                    &mut writer,
                    format!(
                        "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n{tag} OK CAPABILITY completed\r\n"
                    )
                    .as_bytes(),
                    timeout,
                )
                .await?;
            }
            "NOOP" => {
                consecutive_errors = 0;
                write_all_timeout(
                    &mut writer,
                    format!("{tag} OK NOOP completed\r\n").as_bytes(),
                    timeout,
                )
                .await?;
            }
            "LOGOUT" => {
                write_all_timeout(
                    &mut writer,
                    format!(
                        "* BYE NMEP/1 IMAP airlock closing\r\n{tag} OK LOGOUT completed\r\n"
                    )
                    .as_bytes(),
                    timeout,
                )
                .await?;
                break;
            }
            "LOGIN" => {
                let toks = parse_imap_tokens(args);
                let ok = toks.len() >= 2
                    && ct_eq_secret(toks[1].as_bytes(), config.auth_token.as_bytes());
                if ok {
                    state = ImapState::Authenticated;
                    consecutive_errors = 0;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} OK LOGIN completed\r\n").as_bytes(),
                        timeout,
                    )
                    .await?;
                } else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO LOGIN failed\r\n").as_bytes(),
                        timeout,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                }
            }
            "AUTHENTICATE" => {
                let mut auth_parts = args.splitn(2, ' ');
                let mech = auth_parts.next().unwrap_or("").to_ascii_uppercase();
                let initial = auth_parts.next().map(str::trim);
                let ok = if mech == "PLAIN" {
                    let payload = match initial {
                        Some(p) if !p.is_empty() => Some(p.to_string()),
                        _ => {
                            write_all_timeout(&mut writer, b"+ \r\n", timeout).await?;
                            match read_imap_line(&mut lines, &mut writer, timeout).await? {
                                Some(next) => {
                                    let t = next.trim_end_matches(['\r', '\n']);
                                    if is_http_smuggling_line(t) {
                                        break;
                                    }
                                    Some(t.to_string())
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
                    consecutive_errors = 0;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} OK AUTHENTICATE completed\r\n").as_bytes(),
                        timeout,
                    )
                    .await?;
                } else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO AUTHENTICATE failed\r\n").as_bytes(),
                        timeout,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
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
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                }
                consecutive_errors = 0;
                write_all_timeout(
                    &mut writer,
                    format!(
                        "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n{tag} OK {cmd} completed\r\n"
                    )
                    .as_bytes(),
                    timeout,
                )
                .await?;
            }
            "SELECT" | "EXAMINE" => {
                if state == ImapState::NotAuthenticated {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Authenticate first\r\n").as_bytes(),
                        timeout,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                }
                consecutive_errors = 0;
                let read_only = cmd == "EXAMINE";
                state = ImapState::Selected { read_only };
                deleted_uids.clear();

                let msgs = backend_list_summaries(&backend).await.unwrap_or_default();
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
                write_all_timeout(&mut writer, resp.as_bytes(), timeout).await?;
            }
            "STATUS" => {
                if state == ImapState::NotAuthenticated {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Authenticate first\r\n").as_bytes(),
                        timeout,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                }
                consecutive_errors = 0;
                let msgs = backend_list_summaries(&backend).await.unwrap_or_default();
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
                write_all_timeout(&mut writer, resp.as_bytes(), timeout).await?;
            }
            "SEARCH" => {
                let ImapState::Selected { .. } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                };
                consecutive_errors = 0;
                handle_search(&mut writer, &backend, &deleted_uids, tag, args, false, timeout)
                    .await?;
            }
            "FETCH" => {
                let ImapState::Selected { read_only } = state else {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        format!("{tag} NO Select a mailbox first\r\n").as_bytes(),
                        timeout,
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
                    &deleted_uids,
                    tag,
                    args,
                    false,
                    read_only,
                    timeout,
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
                    )
                    .await?;
                    continue;
                }
                consecutive_errors = 0;
                handle_store(
                    &mut writer,
                    &backend,
                    &mut deleted_uids,
                    tag,
                    args,
                    false,
                    timeout,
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
                            &deleted_uids,
                            tag,
                            sub_args,
                            true,
                            timeout,
                        )
                        .await?;
                    }
                    "FETCH" => {
                        consecutive_errors = 0;
                        handle_fetch(
                            &mut writer,
                            &backend,
                            &deleted_uids,
                            tag,
                            sub_args,
                            true,
                            read_only,
                            timeout,
                        )
                        .await?;
                    }
                    "STORE" => {
                        if read_only {
                            write_all_timeout(
                                &mut writer,
                                format!("{tag} NO Mailbox is read-only\r\n").as_bytes(),
                                timeout,
                            )
                            .await?;
                            continue;
                        }
                        consecutive_errors = 0;
                        handle_store(
                            &mut writer,
                            &backend,
                            &mut deleted_uids,
                            tag,
                            sub_args,
                            true,
                            timeout,
                        )
                        .await?;
                    }
                    _ => {
                        consecutive_errors += 1;
                        write_all_timeout(
                            &mut writer,
                            format!("{tag} BAD Unsupported UID subcommand\r\n").as_bytes(),
                            timeout,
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
                    )
                    .await?;
                    continue;
                }
                consecutive_errors = 0;
                if !deleted_uids.is_empty() {
                    let to_burn: Vec<u32> = deleted_uids.iter().copied().collect();
                    let _ = backend_burn_uids(&backend, to_burn).await;
                    deleted_uids.clear();
                }
                write_all_timeout(
                    &mut writer,
                    format!("{tag} OK EXPUNGE completed\r\n").as_bytes(),
                    timeout,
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
                    let _ = backend_burn_uids(&backend, to_burn).await;
                }
                deleted_uids.clear();
                state = ImapState::Authenticated;
                write_all_timeout(
                    &mut writer,
                    format!("{tag} OK CLOSE completed\r\n").as_bytes(),
                    timeout,
                )
                .await?;
            }
            _ => {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    format!("{tag} BAD Unknown command\r\n").as_bytes(),
                    timeout,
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

    fn parse_one(tokens: &[String], i: &mut usize) -> Result<SearchPredicate, ()> {
        let tok = tokens.get(*i).ok_or(())?;
        *i += 1;
        let upper = tok.to_ascii_uppercase();
        match upper.as_str() {
            "ALL" => Ok(SearchPredicate::All),
            "SEEN" => Ok(SearchPredicate::Seen),
            "UNSEEN" | "OLD" => Ok(SearchPredicate::Unseen),
            "DELETED" => Ok(SearchPredicate::Deleted),
            "UNDELETED" | "UNANSWERED" | "UNFLAGGED" => Ok(SearchPredicate::Undeleted),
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
                let inner = parse_one(tokens, i)?;
                Ok(SearchPredicate::Not(Box::new(inner)))
            }
            _ => {
                if tok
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
        preds.push(parse_one(&tokens, &mut i)?);
    }
    if preds.is_empty() {
        preds.push(SearchPredicate::All);
    }
    Ok(preds)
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
    all_uids: &[u32],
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
        SearchPredicate::UidSet(set) => parse_seq_or_uid_range(set, all_uids, true).contains(&summary.uid),
        SearchPredicate::SeqSet(set) => parse_seq_or_uid_range(set, all_uids, false).contains(&summary.uid),
        SearchPredicate::Never => false,
        SearchPredicate::Not(inner) => {
            !eval_predicate(inner, summary, deleted_uids, all_uids, body_lower)
        }
    }
}

async fn handle_search(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    deleted_uids: &BTreeSet<u32>,
    tag: &str,
    args: &str,
    is_uid: bool,
    timeout: Duration,
) -> Result<(), std::io::Error> {
    let Ok(preds) = parse_search_predicates(args) else {
        write_all_timeout(
            writer,
            format!("{tag} BAD Unsupported SEARCH criteria\r\n").as_bytes(),
            timeout,
        )
        .await?;
        return Ok(());
    };

    let summaries = backend_list_summaries(backend).await.unwrap_or_default();
    let all_uids: Vec<u32> = summaries.iter().map(|m| m.uid).collect();
    let needs_body = preds.iter().any(predicate_needs_body);

    let mut matched_nums = Vec::new();
    for (seq_idx, summary) in summaries.iter().enumerate() {
        let meta_match = preds
            .iter()
            .filter(|p| !predicate_needs_body(p))
            .all(|p| eval_predicate(p, summary, deleted_uids, &all_uids, None));
        if !meta_match {
            continue;
        }
        let body_ok = if needs_body {
            let body_lower = match backend_get_message(backend, summary.uid).await {
                Ok(Some(msg)) => msg.envelope.body_text.to_ascii_lowercase(),
                _ => String::new(),
            };
            preds
                .iter()
                .filter(|p| predicate_needs_body(p))
                .all(|p| eval_predicate(p, summary, deleted_uids, &all_uids, Some(&body_lower)))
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
    write_all_timeout(writer, search_line.as_bytes(), timeout).await?;
    write_all_timeout(writer, ok_line.as_bytes(), timeout).await?;
    Ok(())
}

#[derive(Clone, Debug)]
enum BodySectionKind {
    Full,
    Header,
    HeaderFields(Vec<String>),
    Text,
}

#[derive(Clone, Debug)]
enum FetchItem {
    Uid,
    Flags,
    Rfc822Size,
    Rfc822Header,
    Rfc822,
    Rfc822Text,
    InternalDate,
    Envelope,
    BodyStructure,
    BodySection {
        peek: bool,
        section: BodySectionKind,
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

fn parse_body_section(inner: &str) -> BodySectionKind {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return BodySectionKind::Full;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "HEADER" {
        return BodySectionKind::Header;
    }
    if upper == "TEXT" {
        return BodySectionKind::Text;
    }
    if let Some(rest) = upper.strip_prefix("HEADER.FIELDS") {
        let fields_str = rest.trim().trim_start_matches('(').trim_end_matches(')');
        let fields: Vec<String> = fields_str
            .split_whitespace()
            .map(|f| f.to_ascii_lowercase())
            .collect();
        return BodySectionKind::HeaderFields(fields);
    }
    BodySectionKind::Full
}

fn parse_fetch_items(spec: &str) -> Result<Vec<FetchItem>, ()> {
    let raw_tokens = split_fetch_tokens(spec);
    if raw_tokens.is_empty() {
        return Err(());
    }
    let mut items = Vec::new();
    for raw in raw_tokens {
        let upper = raw.to_ascii_uppercase();
        match upper.as_str() {
            "ALL" => {
                items.push(FetchItem::Flags);
                items.push(FetchItem::InternalDate);
                items.push(FetchItem::Rfc822Size);
                items.push(FetchItem::Envelope);
            }
            "FAST" => {
                items.push(FetchItem::Flags);
                items.push(FetchItem::InternalDate);
                items.push(FetchItem::Rfc822Size);
            }
            "FULL" => {
                items.push(FetchItem::Flags);
                items.push(FetchItem::InternalDate);
                items.push(FetchItem::Rfc822Size);
                items.push(FetchItem::Envelope);
                items.push(FetchItem::BodyStructure);
            }
            "UID" => items.push(FetchItem::Uid),
            "FLAGS" => items.push(FetchItem::Flags),
            "RFC822.SIZE" => items.push(FetchItem::Rfc822Size),
            "RFC822.HEADER" => items.push(FetchItem::Rfc822Header),
            "RFC822" => items.push(FetchItem::Rfc822),
            "RFC822.TEXT" => items.push(FetchItem::Rfc822Text),
            "INTERNALDATE" => items.push(FetchItem::InternalDate),
            "ENVELOPE" => items.push(FetchItem::Envelope),
            "BODY" | "BODYSTRUCTURE" => items.push(FetchItem::BodyStructure),
            _ => {
                if let Some(rest) = upper.strip_prefix("BODY.PEEK[") {
                    let end = rest.find(']').ok_or(())?;
                    items.push(FetchItem::BodySection {
                        peek: true,
                        section: parse_body_section(&rest[..end]),
                    });
                } else if let Some(rest) = upper.strip_prefix("BODY[") {
                    let end = rest.find(']').ok_or(())?;
                    items.push(FetchItem::BodySection {
                        peek: false,
                        section: parse_body_section(&rest[..end]),
                    });
                } else {
                    return Err(());
                }
            }
        }
    }
    Ok(items)
}

fn filter_header_fields(headers: &str, wanted: &[String]) -> String {
    let mut out = String::new();
    for line in headers.split("\r\n") {
        if let Some((name, _)) = line.split_once(':') {
            if wanted.iter().any(|w| name.trim().eq_ignore_ascii_case(w)) {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
    }
    out.push_str("\r\n");
    out
}

fn imap_quoted(s: &str) -> String {
    let clean = sanitize_header_value(s, 256)
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("\"{clean}\"")
}

#[allow(clippy::too_many_arguments)]
async fn handle_fetch(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    deleted_uids: &BTreeSet<u32>,
    tag: &str,
    args: &str,
    is_uid: bool,
    read_only: bool,
    timeout: Duration,
) -> Result<(), std::io::Error> {
    let mut split = args.splitn(2, ' ');
    let set_spec = split.next().unwrap_or("");
    let item_spec = split.next().unwrap_or("");

    let Ok(mut items) = parse_fetch_items(item_spec) else {
        write_all_timeout(
            writer,
            format!("{tag} BAD Unsupported FETCH data item\r\n").as_bytes(),
            timeout,
        )
        .await?;
        return Ok(());
    };
    if is_uid && !items.iter().any(|it| matches!(it, FetchItem::Uid)) {
        items.insert(0, FetchItem::Uid);
    }

    let needs_render = items.iter().any(|it| {
        matches!(
            it,
            FetchItem::Rfc822Size
                | FetchItem::Rfc822Header
                | FetchItem::Rfc822
                | FetchItem::Rfc822Text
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
    let triggers_burn = !read_only
        && items.iter().any(|it| {
            matches!(
                it,
                FetchItem::Rfc822
                    | FetchItem::Rfc822Text
                    | FetchItem::BodySection {
                        peek: false,
                        section: BodySectionKind::Full | BodySectionKind::Text,
                    }
            )
        });

    let summaries = backend_list_summaries(backend).await.unwrap_or_default();
    let uids: Vec<u32> = summaries.iter().map(|m| m.uid).collect();
    let matched = parse_seq_or_uid_range(set_spec, &uids, is_uid);

    let epoch_ms = backend.epoch_duration_ms();
    let mut seen_to_mark = Vec::new();
    let mut burn_to_shred = Vec::new();

    for (seq_idx, summary) in summaries.iter().enumerate() {
        if !matched.contains(&summary.uid) {
            continue;
        }
        let seq_num = seq_idx + 1;
        let rendered = if needs_render {
            let Some(msg) = backend_get_message(backend, summary.uid)
                .await
                .ok()
                .flatten()
            else {
                continue;
            };
            Some(render_local_rfc5322(
                msg.uid,
                &msg.petname,
                &msg.envelope,
                epoch_ms,
            ))
        } else {
            None
        };

        let unix_secs = epoch_to_unix_secs(summary.coarse_epoch_utc, epoch_ms);
        let will_burn = triggers_burn && summary.burn_after_read;
        let effective_seen = summary.seen || (marks_seen && !will_burn);
        if will_burn {
            burn_to_shred.push(summary.uid);
        } else if marks_seen && !summary.seen {
            seen_to_mark.push(summary.uid);
        }

        let mut flags = Vec::new();
        if effective_seen {
            flags.push("\\Seen");
        }
        if deleted_uids.contains(&summary.uid) {
            flags.push("\\Deleted");
        }
        let flags_str = flags.join(" ");

        let mut response_parts: Vec<String> = Vec::with_capacity(items.len());
        for item in &items {
            match item {
                FetchItem::Uid => response_parts.push(format!("UID {}", summary.uid)),
                FetchItem::Flags => response_parts.push(format!("FLAGS ({flags_str})")),
                FetchItem::Rfc822Size => {
                    let size = rendered.as_ref().map_or(0, String::len);
                    response_parts.push(format!("RFC822.SIZE {size}"));
                }
                FetchItem::InternalDate => {
                    let dt = format_imap_internaldate(unix_secs);
                    response_parts.push(format!("INTERNALDATE \"{dt}\""));
                }
                FetchItem::Envelope => {
                    let date = imap_quoted(&format_utc_rfc2822(unix_secs));
                    let subj = imap_quoted(&summary.subject);
                    let from_alias = sanitize_alias(&summary.petname);
                    let from_field = format!("((NIL NIL \"{from_alias}\" \"anon.local\"))");
                    let to_field = "((NIL NIL \"local\" \"anon.local\"))";
                    let msg_id = format!("\"<nmep-{}@anon.local>\"", summary.uid);
                    response_parts.push(format!(
                        "ENVELOPE ({date} {subj} {from_field} {from_field} {from_field} {to_field} NIL NIL NIL {msg_id})"
                    ));
                }
                FetchItem::BodyStructure => {
                    let size = rendered.as_ref().map_or(0, String::len);
                    let lines = rendered.as_ref().map_or(0, |r| r.matches('\n').count());
                    response_parts.push(format!(
                        "BODY (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {size} {lines})"
                    ));
                }
                FetchItem::Rfc822Header => {
                    let raw = rendered.as_deref().unwrap_or("");
                    let hdr_end = raw.find("\r\n\r\n").map(|p| p + 4).unwrap_or(raw.len());
                    let hdr = &raw[..hdr_end];
                    response_parts.push(format!("RFC822.HEADER {{{}}}\r\n{hdr}", hdr.len()));
                }
                FetchItem::Rfc822 => {
                    let raw = rendered.as_deref().unwrap_or("");
                    response_parts.push(format!("RFC822 {{{}}}\r\n{raw}", raw.len()));
                }
                FetchItem::Rfc822Text => {
                    let raw = rendered.as_deref().unwrap_or("");
                    let text = raw
                        .find("\r\n\r\n")
                        .map(|p| &raw[p + 4..])
                        .unwrap_or("");
                    response_parts.push(format!("RFC822.TEXT {{{}}}\r\n{text}", text.len()));
                }
                FetchItem::BodySection { section, .. } => {
                    let raw = rendered.as_deref().unwrap_or("");
                    match section {
                        BodySectionKind::Full => {
                            response_parts.push(format!("BODY[] {{{}}}\r\n{raw}", raw.len()));
                        }
                        BodySectionKind::Header => {
                            let hdr_end = raw.find("\r\n\r\n").map(|p| p + 4).unwrap_or(raw.len());
                            let hdr = &raw[..hdr_end];
                            response_parts
                                .push(format!("BODY[HEADER] {{{}}}\r\n{hdr}", hdr.len()));
                        }
                        BodySectionKind::HeaderFields(fields) => {
                            let hdr_end = raw.find("\r\n\r\n").map(|p| p + 4).unwrap_or(raw.len());
                            let filtered = filter_header_fields(&raw[..hdr_end], fields);
                            let label = fields
                                .iter()
                                .map(|f| f.to_ascii_uppercase())
                                .collect::<Vec<_>>()
                                .join(" ");
                            response_parts.push(format!(
                                "BODY[HEADER.FIELDS ({label})] {{{}}}\r\n{filtered}",
                                filtered.len()
                            ));
                        }
                        BodySectionKind::Text => {
                            let text = raw
                                .find("\r\n\r\n")
                                .map(|p| &raw[p + 4..])
                                .unwrap_or("");
                            response_parts.push(format!("BODY[TEXT] {{{}}}\r\n{text}", text.len()));
                        }
                    }
                }
            }
        }

        let line = format!("* {seq_num} FETCH ({})\r\n", response_parts.join(" "));
        write_all_timeout(writer, line.as_bytes(), timeout).await?;
    }

    if !seen_to_mark.is_empty() {
        let _ = backend_mark_seen(backend, seen_to_mark).await;
    }
    if !burn_to_shred.is_empty() {
        let _ = backend_burn_uids(backend, burn_to_shred).await;
    }

    let ok = if is_uid {
        format!("{tag} OK UID FETCH completed\r\n")
    } else {
        format!("{tag} OK FETCH completed\r\n")
    };
    write_all_timeout(writer, ok.as_bytes(), timeout).await?;
    Ok(())
}

async fn handle_store(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    deleted_uids: &mut BTreeSet<u32>,
    tag: &str,
    args: &str,
    is_uid: bool,
    timeout: Duration,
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
            )
            .await?;
            return Ok(());
        }
    };

    let inner = flags_raw.trim().trim_start_matches('(').trim_end_matches(')');
    let flag_tokens: Vec<&str> = inner.split_whitespace().collect();
    let has_deleted = flag_tokens.contains(&"\\DELETED");
    let has_seen = flag_tokens.contains(&"\\SEEN");

    let summaries = backend_list_summaries(backend).await.unwrap_or_default();
    let uids: Vec<u32> = summaries.iter().map(|m| m.uid).collect();
    let matched = parse_seq_or_uid_range(set_spec, &uids, is_uid);
    let matched_vec: Vec<u32> = matched.iter().copied().collect();

    match op {
        '+' => {
            if has_deleted {
                for u in &matched_vec {
                    deleted_uids.insert(*u);
                }
            }
            if has_seen {
                let _ = backend_mark_seen(backend, matched_vec.clone()).await;
            }
        }
        '-' => {
            if has_deleted {
                for u in &matched_vec {
                    deleted_uids.remove(u);
                }
            }
            if has_seen {
                let _ = backend_mark_unseen(backend, matched_vec.clone()).await;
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
            if has_seen {
                let _ = backend_mark_seen(backend, matched_vec.clone()).await;
            } else {
                let _ = backend_mark_unseen(backend, matched_vec.clone()).await;
            }
        }
        _ => {}
    }

    if !silent {
        for (seq_idx, summary) in summaries.iter().enumerate() {
            if !matched.contains(&summary.uid) {
                continue;
            }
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
            write_all_timeout(writer, resp.as_bytes(), timeout).await?;
        }
    }

    let ok = if is_uid {
        format!("{tag} OK UID STORE completed\r\n")
    } else {
        format!("{tag} OK STORE completed\r\n")
    };
    write_all_timeout(writer, ok.as_bytes(), timeout).await?;
    Ok(())
}
