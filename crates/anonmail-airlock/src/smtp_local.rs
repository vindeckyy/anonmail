use crate::{
    ct_eq_secret, ensure_loopback, generate_session_token, is_http_smuggling_line,
    read_bounded_line,
    sanitizer::{sanitize_recipient_target, sanitize_rfc5322, SanitizedEnvelope},
    write_all_timeout, AirlockError, BoundedLine,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use core::fmt;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Semaphore},
};
use zeroize::Zeroizing;

pub const MAX_SMTP_LINE_LEN: usize = 8 * 1024;
pub const MAX_SMTP_DATA_LEN: usize = 4 * 1024 * 1024;
pub const MAX_SMTP_RCPTS: usize = 32;
pub const MAX_SMTP_COMMANDS: usize = 256;
pub const MAX_SMTP_CONCURRENT_CONNS: usize = 16;
pub const DEFAULT_SMTP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONSECUTIVE_ERRORS: usize = 3;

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
        if token.is_empty() {
            return Err(AirlockError::EmptyAuthToken);
        }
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
        if config.auth_token.is_empty() {
            return Err(AirlockError::EmptyAuthToken);
        }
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
                            b"421 4.7.0 Too many concurrent connections\r\n",
                            Duration::from_secs(2),
                        ).await;
                        continue;
                    };
                    let tx = self.outbound_tx.clone();
                    let ep = self.epoch_provider.clone();
                    let cfg = self.config.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_smtp_client(stream, cfg, tx, ep).await;
                    });
                }
            }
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

async fn read_smtp_line(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    timeout: Duration,
) -> Result<Option<String>, std::io::Error> {
    match read_bounded_line(reader, MAX_SMTP_LINE_LEN, timeout).await? {
        BoundedLine::Eof | BoundedLine::TimedOut => Ok(None),
        BoundedLine::TooLong => {
            let _ = write_all_timeout(writer, b"500 5.5.2 Line too long\r\n", timeout).await;
            Ok(None)
        }
        BoundedLine::Line(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
    }
}

async fn handle_smtp_client(
    stream: TcpStream,
    config: Arc<SmtpAirlockConfig>,
    outbound_tx: mpsc::Sender<QueuedSmtpMail>,
    epoch_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> Result<(), std::io::Error> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);
    let timeout = config.idle_timeout;

    write_all_timeout(
        &mut writer,
        b"220 anon.local NMEP/1 Sanitizing SMTP Airlock\r\n",
        timeout,
    )
    .await?;

    let mut authenticated = false;
    let mut has_mail_from = false;
    let mut rcpt_list: Vec<String> = Vec::new();
    let mut in_data = false;
    let mut data_buf: Vec<u8> = Vec::new();
    let mut cmd_count = 0usize;
    let mut consecutive_errors = 0usize;

    loop {
        let Some(line) = read_smtp_line(&mut lines, &mut writer, timeout).await? else {
            break;
        };

        if in_data {
            let trimmed_end = line.trim_end_matches(['\r', '\n']);
            if trimmed_end == "." {
                in_data = false;
                let epoch = (epoch_provider)();
                match sanitize_rfc5322(&data_buf, epoch, &rcpt_list) {
                    Ok((recipients, envelope)) => {
                        let mail = QueuedSmtpMail {
                            recipients,
                            envelope,
                        };
                        if outbound_tx.send(mail).await.is_ok() {
                            write_all_timeout(
                                &mut writer,
                                b"250 2.0.0 OK sanitized and queued for epoch seal\r\n",
                                timeout,
                            )
                            .await?;
                        } else {
                            write_all_timeout(
                                &mut writer,
                                b"451 Requested action aborted: daemon queue closed\r\n",
                                timeout,
                            )
                            .await?;
                        }
                    }
                    Err(e) => {
                        let msg = format!("554 5.6.0 Rejected by sanitizing airlock: {e}\r\n");
                        write_all_timeout(&mut writer, msg.as_bytes(), timeout).await?;
                    }
                }
                data_buf.clear();
                rcpt_list.clear();
                has_mail_from = false;
            } else {
                let extra = if let Some(unstuffed) = line.strip_prefix("..") {
                    1 + unstuffed.len()
                } else {
                    line.len()
                };
                if data_buf.len().saturating_add(extra) > config.max_message_bytes {
                    write_all_timeout(
                        &mut writer,
                        b"552 5.3.4 Message size exceeds fixed maximum\r\n",
                        timeout,
                    )
                    .await?;
                    break;
                }
                if let Some(unstuffed) = line.strip_prefix("..") {
                    data_buf.push(b'.');
                    data_buf.extend_from_slice(unstuffed.as_bytes());
                } else {
                    data_buf.extend_from_slice(line.as_bytes());
                }
            }
            continue;
        }

        let cmd_trimmed = line.trim_end_matches(['\r', '\n']);
        if is_http_smuggling_line(cmd_trimmed) {
            break;
        }

        cmd_count += 1;
        if cmd_count > MAX_SMTP_COMMANDS {
            write_all_timeout(&mut writer, b"421 4.7.0 Command limit reached\r\n", timeout).await?;
            break;
        }

        let upper = cmd_trimmed.to_ascii_uppercase();

        if upper == "EHLO" || upper.starts_with("EHLO ") {
            consecutive_errors = 0;
            let banner = format!(
                "250-anon.local\r\n250-SIZE {}\r\n250-8BITMIME\r\n250 AUTH PLAIN LOGIN\r\n",
                config.max_message_bytes
            );
            write_all_timeout(&mut writer, banner.as_bytes(), timeout).await?;
        } else if upper == "HELO" || upper.starts_with("HELO ") {
            consecutive_errors = 0;
            write_all_timeout(&mut writer, b"250 anon.local\r\n", timeout).await?;
        } else if upper.starts_with("AUTH ") {
            let auth_args = cmd_trimmed[5..].trim();
            let mut parts = auth_args.splitn(2, ' ');
            let mech = parts.next().unwrap_or("").to_ascii_uppercase();
            let initial = parts.next().map(str::trim);

            let ok = match mech.as_str() {
                "PLAIN" => {
                    let payload = match initial {
                        Some(p) if !p.is_empty() => Some(p.to_string()),
                        _ => {
                            write_all_timeout(&mut writer, b"334 \r\n", timeout).await?;
                            match read_smtp_line(&mut lines, &mut writer, timeout).await? {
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
                }
                "LOGIN" => {
                    write_all_timeout(&mut writer, b"334 VXNlcm5hbWU6\r\n", timeout).await?;
                    let Some(user_line) = read_smtp_line(&mut lines, &mut writer, timeout).await?
                    else {
                        break;
                    };
                    if is_http_smuggling_line(user_line.trim_end_matches(['\r', '\n'])) {
                        break;
                    }
                    write_all_timeout(&mut writer, b"334 UGFzc3dvcmQ6\r\n", timeout).await?;
                    let Some(pass_line) = read_smtp_line(&mut lines, &mut writer, timeout).await?
                    else {
                        break;
                    };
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
                write_all_timeout(
                    &mut writer,
                    b"235 2.7.0 Authentication successful\r\n",
                    timeout,
                )
                .await?;
            } else {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"535 5.7.8 Authentication credentials invalid\r\n",
                    timeout,
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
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
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
                continue;
            }
            consecutive_errors = 0;
            has_mail_from = true;
            rcpt_list.clear();
            data_buf.clear();
            write_all_timeout(
                &mut writer,
                b"250 2.1.0 Sender stripped by airlock\r\n",
                timeout,
            )
            .await?;
        } else if upper.starts_with("RCPT TO:") {
            if !authenticated {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"530 5.7.0 Authentication required\r\n",
                    timeout,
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
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
                continue;
            }
            if rcpt_list.len() >= MAX_SMTP_RCPTS {
                write_all_timeout(&mut writer, b"452 4.5.3 Too many recipients\r\n", timeout)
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
                )
                .await?;
            } else {
                consecutive_errors += 1;
                write_all_timeout(
                    &mut writer,
                    b"501 5.1.3 Syntax error in recipient\r\n",
                    timeout,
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
                )
                .await?;
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    break;
                }
                continue;
            }
            consecutive_errors = 0;
            in_data = true;
            data_buf.clear();
            write_all_timeout(
                &mut writer,
                b"354 End data with <CR><LF>.<CR><LF>\r\n",
                timeout,
            )
            .await?;
        } else if upper == "RSET" {
            consecutive_errors = 0;
            has_mail_from = false;
            rcpt_list.clear();
            data_buf.clear();
            write_all_timeout(&mut writer, b"250 2.0.0 Reset\r\n", timeout).await?;
        } else if upper == "NOOP" {
            consecutive_errors = 0;
            write_all_timeout(&mut writer, b"250 2.0.0 OK\r\n", timeout).await?;
        } else if upper == "QUIT" {
            write_all_timeout(
                &mut writer,
                b"221 2.0.0 Closing loopback airlock\r\n",
                timeout,
            )
            .await?;
            break;
        } else {
            consecutive_errors += 1;
            write_all_timeout(&mut writer, b"502 Command not implemented\r\n", timeout).await?;
            if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                write_all_timeout(
                    &mut writer,
                    b"421 4.7.0 Too many syntax errors\r\n",
                    timeout,
                )
                .await?;
                break;
            }
        }
    }

    Ok(())
}
