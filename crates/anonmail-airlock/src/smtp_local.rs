use crate::{
    ct_eq_secret, ensure_loopback, generate_session_token, is_http_smuggling_line,
    read_bounded_line,
    sanitizer::{sanitize_recipient_target, sanitize_rfc5322, SanitizedEnvelope},
    validate_auth_token, wait_for_shutdown, write_all_timeout, AirlockError, BoundedLine,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use core::fmt;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Semaphore},
    task::JoinSet,
    time::Instant,
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_SMTP_LINE_LEN: usize = 8 * 1024;
pub const MAX_SMTP_DATA_LEN: usize = 4 * 1024 * 1024;
pub const MAX_SMTP_RCPTS: usize = 32;
pub const MAX_SMTP_COMMANDS: usize = 256;
pub const MAX_SMTP_CONCURRENT_CONNS: usize = 16;
pub const DEFAULT_SMTP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONSECUTIVE_ERRORS: usize = 3;
const RETAINED_DATA_BUF_CAP: usize = 64 * 1024;

#[derive(Clone)]
pub struct SmtpAirlockConfig {
    pub auth_token: Zeroizing<String>,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub max_message_bytes: usize,
}

impl SmtpAirlockConfig {
    pub fn new(auth_token: impl Into<String>) -> Result<Self, AirlockError> {
        let token = Zeroizing::new(auth_token.into());
        validate_auth_token(&token)?;
        Ok(Self {
            auth_token: token,
            max_connections: MAX_SMTP_CONCURRENT_CONNS,
            idle_timeout: DEFAULT_SMTP_IDLE_TIMEOUT,
            max_message_bytes: MAX_SMTP_DATA_LEN,
        })
    }

    pub fn generate_ephemeral() -> Self {
        Self {
            auth_token: generate_session_token(),
            max_connections: MAX_SMTP_CONCURRENT_CONNS,
            idle_timeout: DEFAULT_SMTP_IDLE_TIMEOUT,
            max_message_bytes: MAX_SMTP_DATA_LEN,
        }
    }
}

impl fmt::Debug for SmtpAirlockConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpAirlockConfig")
            .field("auth_token", &"[REDACTED]")
            .field("max_connections", &self.max_connections)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_message_bytes", &self.max_message_bytes)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct QueuedSmtpMail {
    pub recipients: Vec<String>,
    pub envelope: SanitizedEnvelope,
}

pub struct SmtpAirlockServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: Arc<SmtpAirlockConfig>,
    outbound_tx: mpsc::Sender<QueuedSmtpMail>,
    epoch_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
    conn_limit: Arc<Semaphore>,
}

impl SmtpAirlockServer {
    pub async fn bind(
        addr: SocketAddr,
        config: SmtpAirlockConfig,
        outbound_tx: mpsc::Sender<QueuedSmtpMail>,
        epoch_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self, AirlockError> {
        ensure_loopback(addr)?;
        validate_auth_token(&config.auth_token)?;
        let max_conns = config.max_connections.clamp(1, MAX_SMTP_CONCURRENT_CONNS);
        let normalized_cfg = SmtpAirlockConfig {
            auth_token: config.auth_token,
            max_connections: max_conns,
            idle_timeout: config.idle_timeout.max(Duration::from_millis(50)),
            max_message_bytes: config.max_message_bytes.clamp(1024, MAX_SMTP_DATA_LEN),
        };
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            config: Arc::new(normalized_cfg),
            outbound_tx,
            epoch_provider,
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
                            b"421 4.7.0 Too many concurrent connections\r\n",
                            Duration::from_secs(2),
                            &mut rej_shut,
                        )
                        .await;
                        continue;
                    };
                    let tx = self.outbound_tx.clone();
                    let ep = self.epoch_provider.clone();
                    let cfg = self.config.clone();
                    let client_shut = shutdown.clone();
                    client_tasks.spawn(async move {
                        let _permit = permit;
                        let _ = handle_smtp_client(stream, cfg, tx, ep, client_shut).await;
                    });
                }
            }
        }

        // Wait briefly for active client tasks to observe shutdown, then abort and drain so
        // no handler outlives server shutdown.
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

/// Parses optional RFC 1870 `SIZE=<octets>` parameter from `MAIL FROM:` arguments.
/// Returns `Ok(Some(n))` if present and valid, `Ok(None)` if absent, `Err(())` if malformed.
fn parse_mail_from_size(mail_from_args: &str) -> Result<Option<usize>, ()> {
    for tok in mail_from_args.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("SIZE") {
                let parsed = v.parse::<usize>().map_err(|_| ())?;
                return Ok(Some(parsed));
            }
        }
    }
    Ok(None)
}

#[derive(Debug, PartialEq, Eq)]
enum SmtpDataLineAction<'a> {
    EndOfData,
    RejectBareTerminator,
    Payload(&'a [u8]),
}

/// Classifies a raw SMTP `DATA` line enforcing strict RFC 5321 `<CRLF>.<CRLF>` termination
/// and RFC 5321 §4.5.2 dot-unstuffing without lossy UTF-8 conversion.
fn classify_smtp_data_line(raw_line: &[u8]) -> SmtpDataLineAction<'_> {
    if raw_line == b".\r\n" {
        return SmtpDataLineAction::EndOfData;
    }
    // Reject bare-LF / bare-CR / duplicate-CR dot terminators (`.\n`, `.\r\r\n`, `.\r`)
    // to prevent CVE-2023-51764 style SMTP command smuggling.
    let mut trimmed = raw_line;
    while let Some(&last) = trimmed.last() {
        if last == b'\r' || last == b'\n' {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    if trimmed == b"." {
        return SmtpDataLineAction::RejectBareTerminator;
    }
    // RFC 5321 §4.5.2 transparency: strip a single leading `.` when present.
    let payload = raw_line.strip_prefix(b".").unwrap_or(raw_line);
    SmtpDataLineAction::Payload(payload)
}

fn clear_and_zeroize_data_buf(buf: &mut Zeroizing<Vec<u8>>) {
    buf.zeroize();
    if buf.capacity() > RETAINED_DATA_BUF_CAP {
        **buf = Vec::new();
    }
}

async fn read_smtp_line_bytes(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<Zeroizing<Vec<u8>>>, std::io::Error> {
    if timeout.is_zero() {
        return Ok(None);
    }
    match read_bounded_line(reader, MAX_SMTP_LINE_LEN, timeout, shutdown).await? {
        BoundedLine::Eof | BoundedLine::TimedOut | BoundedLine::Shutdown => Ok(None),
        BoundedLine::TooLong => {
            let _ =
                write_all_timeout(writer, b"500 5.5.2 Line too long\r\n", timeout, shutdown).await;
            Ok(None)
        }
        BoundedLine::Line(bytes) => Ok(Some(bytes)),
    }
}

async fn handle_smtp_client(
    stream: TcpStream,
    config: Arc<SmtpAirlockConfig>,
    outbound_tx: mpsc::Sender<QueuedSmtpMail>,
    epoch_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);
    let timeout = config.idle_timeout;

    write_all_timeout(
        &mut writer,
        b"220 anon.local NMEP/1 Sanitizing SMTP Airlock\r\n",
        timeout,
        &mut shutdown,
    )
    .await?;

    let mut authenticated = false;
    let mut has_mail_from = false;
    let mut rcpt_list: Vec<String> = Vec::new();
    let mut in_data = false;
    let mut data_buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut cmd_count = 0usize;
    let mut consecutive_errors = 0usize;
    let mut auth_failures = 0usize;
    let preauth_deadline = Instant::now() + timeout;
    let mut data_deadline: Option<Instant> = None;

    loop {
        let effective_timeout = if in_data {
            let Some(deadline) = data_deadline else {
                break;
            };
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let _ = write_all_timeout(
                    &mut writer,
                    b"421 4.4.2 DATA transfer timeout exceeded\r\n",
                    Duration::from_secs(1),
                    &mut shutdown,
                )
                .await;
                break;
            }
            timeout.min(rem)
        } else if !authenticated {
            let rem = preauth_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            timeout.min(rem)
        } else {
            timeout
        };

        let Some(raw_line) =
            read_smtp_line_bytes(&mut lines, &mut writer, effective_timeout, &mut shutdown).await?
        else {
            break;
        };

        if in_data {
            match classify_smtp_data_line(&raw_line) {
                SmtpDataLineAction::EndOfData => {
                    in_data = false;
                    data_deadline = None;
                    let epoch = (epoch_provider)();
                    let raw_mime = std::mem::replace(&mut data_buf, Zeroizing::new(Vec::new()));
                    let rcpts_for_parse = rcpt_list.clone();
                    let sanitize_res = tokio::task::spawn_blocking(move || {
                        let res = sanitize_rfc5322(&raw_mime, epoch, &rcpts_for_parse);
                        drop(raw_mime);
                        res
                    })
                    .await;

                    match sanitize_res {
                        Ok(Ok((recipients, envelope))) => {
                            let mail = QueuedSmtpMail {
                                recipients,
                                envelope,
                            };
                            let send_res = tokio::select! {
                                biased;
                                _ = wait_for_shutdown(&mut shutdown) => break,
                                res = tokio::time::timeout(timeout, outbound_tx.send(mail)) => res,
                            };
                            match send_res {
                                Ok(Ok(())) => {
                                    write_all_timeout(
                                        &mut writer,
                                        b"250 2.0.0 OK sanitized and queued for epoch seal\r\n",
                                        timeout,
                                        &mut shutdown,
                                    )
                                    .await?;
                                }
                                Ok(Err(_)) => {
                                    write_all_timeout(
                                        &mut writer,
                                        b"451 Requested action aborted: daemon queue closed\r\n",
                                        timeout,
                                        &mut shutdown,
                                    )
                                    .await?;
                                }
                                Err(_) => {
                                    write_all_timeout(
                                        &mut writer,
                                        b"451 4.4.2 Requested action aborted: outbound queue timeout\r\n",
                                        timeout,
                                        &mut shutdown,
                                    )
                                    .await?;
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            let msg = format!("554 5.6.0 Rejected by sanitizing airlock: {e}\r\n");
                            write_all_timeout(&mut writer, msg.as_bytes(), timeout, &mut shutdown)
                                .await?;
                        }
                        Err(_) => {
                            write_all_timeout(
                                &mut writer,
                                b"451 4.3.0 Sanitizer task error\r\n",
                                timeout,
                                &mut shutdown,
                            )
                            .await?;
                        }
                    }
                    clear_and_zeroize_data_buf(&mut data_buf);
                    rcpt_list.clear();
                    has_mail_from = false;
                }
                SmtpDataLineAction::RejectBareTerminator => {
                    clear_and_zeroize_data_buf(&mut data_buf);
                    write_all_timeout(
                        &mut writer,
                        b"554 5.6.0 Bare LF/CR not permitted as DATA terminator\r\n",
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    break;
                }
                SmtpDataLineAction::Payload(payload) => {
                    if data_buf.len().saturating_add(payload.len()) > config.max_message_bytes {
                        clear_and_zeroize_data_buf(&mut data_buf);
                        write_all_timeout(
                            &mut writer,
                            b"552 5.3.4 Message size exceeds fixed maximum\r\n",
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                        break;
                    }
                    data_buf.extend_from_slice(payload);
                }
            }
            continue;
        }

        let line = Zeroizing::new(String::from_utf8_lossy(&raw_line).into_owned());
        let cmd_trimmed = line.trim_end_matches(['\r', '\n']);
        if is_http_smuggling_line(cmd_trimmed) {
            break;
        }

        cmd_count += 1;
        if cmd_count > MAX_SMTP_COMMANDS {
            write_all_timeout(
                &mut writer,
                b"421 4.7.0 Command limit reached\r\n",
                timeout,
                &mut shutdown,
            )
            .await?;
            break;
        }

        let upper = cmd_trimmed.to_ascii_uppercase();

        if upper == "EHLO" || upper.starts_with("EHLO ") {
            if authenticated {
                consecutive_errors = 0;
            }
            let banner = format!(
                "250-anon.local\r\n250-SIZE {}\r\n250-8BITMIME\r\n250 AUTH PLAIN LOGIN\r\n",
                config.max_message_bytes
            );
            write_all_timeout(&mut writer, banner.as_bytes(), timeout, &mut shutdown).await?;
        } else if upper == "HELO" || upper.starts_with("HELO ") {
            if authenticated {
                consecutive_errors = 0;
            }
            write_all_timeout(&mut writer, b"250 anon.local\r\n", timeout, &mut shutdown).await?;
        } else if upper.starts_with("AUTH ") {
            let auth_args = cmd_trimmed[5..].trim();
            let mut parts = auth_args.splitn(2, ' ');
            let mech = parts.next().unwrap_or("").to_ascii_uppercase();
            let initial = parts.next().map(str::trim);

            let ok = match mech.as_str() {
                "PLAIN" => {
                    let payload: Option<Zeroizing<String>> = match initial {
                        Some(p) if !p.is_empty() => Some(Zeroizing::new(p.to_string())),
                        _ => {
                            write_all_timeout(&mut writer, b"334 \r\n", timeout, &mut shutdown)
                                .await?;
                            match read_smtp_line_bytes(
                                &mut lines,
                                &mut writer,
                                effective_timeout,
                                &mut shutdown,
                            )
                            .await?
                            {
                                Some(next_raw) => {
                                    let next = Zeroizing::new(
                                        String::from_utf8_lossy(&next_raw).into_owned(),
                                    );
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
                }
                "LOGIN" => {
                    // RFC 4954 §4: if client supplied initial base64 username on the AUTH LOGIN
                    // line, skip the Username prompt and proceed directly to Password.
                    let has_initial_user = initial.is_some_and(|p| !p.is_empty());
                    if !has_initial_user {
                        write_all_timeout(
                            &mut writer,
                            b"334 VXNlcm5hbWU6\r\n",
                            timeout,
                            &mut shutdown,
                        )
                        .await?;
                        let Some(user_raw) = read_smtp_line_bytes(
                            &mut lines,
                            &mut writer,
                            effective_timeout,
                            &mut shutdown,
                        )
                        .await?
                        else {
                            break;
                        };
                        let user_line =
                            Zeroizing::new(String::from_utf8_lossy(&user_raw).into_owned());
                        if is_http_smuggling_line(user_line.trim_end_matches(['\r', '\n'])) {
                            break;
                        }
                    }
                    write_all_timeout(&mut writer, b"334 UGFzc3dvcmQ6\r\n", timeout, &mut shutdown)
                        .await?;
                    let Some(pass_raw) = read_smtp_line_bytes(
                        &mut lines,
                        &mut writer,
                        effective_timeout,
                        &mut shutdown,
                    )
                    .await?
                    else {
                        break;
                    };
                    let pass_line = Zeroizing::new(String::from_utf8_lossy(&pass_raw).into_owned());
                    let pass_b64 = pass_line.trim_end_matches(['\r', '\n']);
                    if is_http_smuggling_line(pass_b64) {
                        break;
                    }
                    BASE64_STD
                        .decode(pass_b64.trim())
                        .map(Zeroizing::new)
                        .map(|p| ct_eq_secret(&p, config.auth_token.as_bytes()))
                        .unwrap_or(false)
                }
                _ => false,
            };

            if ok {
                authenticated = true;
                consecutive_errors = 0;
                auth_failures = 0;
                write_all_timeout(
                    &mut writer,
                    b"235 2.7.0 Authentication successful\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
            } else {
                auth_failures += 1;
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"535 5.7.8 Authentication credentials invalid\r\n",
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
        } else if upper.starts_with("MAIL FROM:") {
            if !authenticated {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"530 5.7.0 Authentication required\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
                continue;
            }
            let mail_args = cmd_trimmed[10..].trim();
            match parse_mail_from_size(mail_args) {
                Err(()) => {
                    consecutive_errors += 1;
                    write_all_timeout(
                        &mut writer,
                        b"501 5.5.4 Invalid SIZE parameter\r\n",
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        break;
                    }
                    continue;
                }
                Ok(Some(declared_size)) if declared_size > config.max_message_bytes => {
                    write_all_timeout(
                        &mut writer,
                        b"552 5.3.4 Message size exceeds fixed maximum\r\n",
                        timeout,
                        &mut shutdown,
                    )
                    .await?;
                    continue;
                }
                Ok(_) => {}
            }
            consecutive_errors = 0;
            has_mail_from = true;
            rcpt_list.clear();
            clear_and_zeroize_data_buf(&mut data_buf);
            write_all_timeout(
                &mut writer,
                b"250 2.1.0 Sender stripped by airlock\r\n",
                timeout,
                &mut shutdown,
            )
            .await?;
        } else if upper.starts_with("RCPT TO:") {
            if !authenticated {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"530 5.7.0 Authentication required\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
                continue;
            }
            if !has_mail_from {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"503 5.5.1 Need MAIL command first\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
                continue;
            }
            if rcpt_list.len() >= MAX_SMTP_RCPTS {
                write_all_timeout(
                    &mut writer,
                    b"452 4.5.3 Too many recipients\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
                continue;
            }
            let arg = cmd_trimmed[8..].trim();
            let raw_addr = arg.split_whitespace().next().unwrap_or("");
            if let Some(target) = sanitize_recipient_target(raw_addr) {
                consecutive_errors = 0;
                rcpt_list.push(target);
                write_all_timeout(
                    &mut writer,
                    b"250 2.1.5 Recipient petname accepted\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
            } else {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"501 5.1.3 Syntax error in recipient\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
            }
        } else if upper == "DATA" {
            if !authenticated {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"530 5.7.0 Authentication required\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
                continue;
            }
            if !has_mail_from || rcpt_list.is_empty() {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"503 5.5.1 Need MAIL and RCPT commands first\r\n",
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
            in_data = true;
            data_deadline = Some(Instant::now() + timeout.saturating_mul(2));
            clear_and_zeroize_data_buf(&mut data_buf);
            write_all_timeout(
                &mut writer,
                b"354 End data with <CR><LF>.<CR><LF>\r\n",
                timeout,
                &mut shutdown,
            )
            .await?;
        } else if upper == "RSET" {
            if authenticated {
                consecutive_errors = 0;
            }
            has_mail_from = false;
            rcpt_list.clear();
            clear_and_zeroize_data_buf(&mut data_buf);
            write_all_timeout(&mut writer, b"250 2.0.0 Reset\r\n", timeout, &mut shutdown).await?;
        } else if upper == "NOOP" {
            if authenticated {
                consecutive_errors = 0;
            }
            write_all_timeout(&mut writer, b"250 2.0.0 OK\r\n", timeout, &mut shutdown).await?;
        } else if upper == "QUIT" {
            write_all_timeout(
                &mut writer,
                b"221 2.0.0 Closing loopback airlock\r\n",
                timeout,
                &mut shutdown,
            )
            .await?;
            break;
        } else {
            consecutive_errors += 1;
            write_all_timeout(
                &mut writer,
                b"502 Command not implemented\r\n",
                timeout,
                &mut shutdown,
            )
            .await?;
            if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                write_all_timeout(
                    &mut writer,
                    b"421 4.7.0 Too many syntax errors\r\n",
                    timeout,
                    &mut shutdown,
                )
                .await?;
                break;
            }
        }
    }

    clear_and_zeroize_data_buf(&mut data_buf);
    Ok(())
}

pub(crate) fn fuzz_smtp_parsers(input: &[u8]) {
    let _ = classify_smtp_data_line(input);
    if let Ok(s) = std::str::from_utf8(input) {
        let _ = verify_sasl_plain(s, "0123456789abcdef");
        let _ = parse_mail_from_size(s);
    }
}
