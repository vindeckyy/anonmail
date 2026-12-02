use crate::{
    ensure_loopback,
    sanitizer::{sanitize_rfc5322, SanitizedEnvelope},
    AirlockError,
};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};

#[derive(Clone, Debug)]
pub struct QueuedSmtpMail {
    pub recipients: Vec<String>,
    pub envelope: SanitizedEnvelope,
}

pub struct SmtpAirlockServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    outbound_tx: mpsc::Sender<QueuedSmtpMail>,
    epoch_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl SmtpAirlockServer {
    pub async fn bind(
        addr: SocketAddr,
        outbound_tx: mpsc::Sender<QueuedSmtpMail>,
        epoch_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self, AirlockError> {
        ensure_loopback(addr)?;
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            outbound_tx,
            epoch_provider,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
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
                    let (stream, peer) = accept_res?;
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let tx = self.outbound_tx.clone();
                    let ep = self.epoch_provider.clone();
                    tokio::spawn(async move {
                        let _ = handle_smtp_client(stream, tx, ep).await;
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_smtp_client(
    stream: TcpStream,
    outbound_tx: mpsc::Sender<QueuedSmtpMail>,
    epoch_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> Result<(), std::io::Error> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);

    writer
        .write_all(b"220 anon.local NMEP/1 Sanitizing SMTP Airlock\r\n")
        .await?;

    let mut rcpt_list: Vec<String> = Vec::new();
    let mut in_data = false;
    let mut data_buf = Vec::new();

    loop {
        let mut line = String::new();
        let read = lines.read_line(&mut line).await?;
        if read == 0 {
            break;
        }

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
                            writer
                                .write_all(b"250 2.0.0 OK sanitized and queued for epoch seal\r\n")
                                .await?;
                        } else {
                            writer
                                .write_all(b"451 Requested action aborted: daemon queue closed\r\n")
                                .await?;
                        }
                    }
                    Err(e) => {
                        let msg = format!("554 5.6.0 Rejected by sanitizing airlock: {e}\r\n");
                        writer.write_all(msg.as_bytes()).await?;
                    }
                }
                data_buf.clear();
                rcpt_list.clear();
            } else {
                // RFC 5321 dot-unstuffing.
                if let Some(unstuffed) = line.strip_prefix("..") {
                    data_buf.extend_from_slice(b".");
                    data_buf.extend_from_slice(unstuffed.as_bytes());
                } else {
                    data_buf.extend_from_slice(line.as_bytes());
                }
            }
            continue;
        }

        let cmd_trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = cmd_trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO") {
            writer
                .write_all(
                    b"250-anon.local\r\n250-SIZE 4194304\r\n250-8BITMIME\r\n250 AUTH PLAIN\r\n",
                )
                .await?;
        } else if upper.starts_with("HELO") {
            writer.write_all(b"250 anon.local\r\n").await?;
        } else if upper.starts_with("AUTH") {
            writer
                .write_all(b"235 2.7.0 Loopback airlock session ready\r\n")
                .await?;
        } else if upper.starts_with("MAIL FROM:") {
            rcpt_list.clear();
            data_buf.clear();
            writer
                .write_all(b"250 2.1.0 Sender stripped by airlock\r\n")
                .await?;
        } else if upper.starts_with("RCPT TO:") {
            let arg = cmd_trimmed[8..].trim();
            let addr = arg
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '<' || c == '>');
            if !addr.is_empty() {
                rcpt_list.push(addr.to_string());
                writer
                    .write_all(b"250 2.1.5 Recipient petname accepted\r\n")
                    .await?;
            } else {
                writer
                    .write_all(b"501 5.1.3 Syntax error in recipient\r\n")
                    .await?;
            }
        } else if upper == "DATA" {
            in_data = true;
            data_buf.clear();
            writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
        } else if upper == "RSET" {
            rcpt_list.clear();
            data_buf.clear();
            writer.write_all(b"250 2.0.0 Reset\r\n").await?;
        } else if upper == "NOOP" {
            writer.write_all(b"250 2.0.0 OK\r\n").await?;
        } else if upper == "QUIT" {
            writer
                .write_all(b"221 2.0.0 Closing loopback airlock\r\n")
                .await?;
            break;
        } else {
            writer.write_all(b"502 Command not implemented\r\n").await?;
        }
    }

    Ok(())
}
