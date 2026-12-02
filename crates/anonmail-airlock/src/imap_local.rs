use crate::{
    ensure_loopback,
    sanitizer::{render_local_rfc5322, SanitizedEnvelope},
    AirlockError,
};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

#[derive(Clone, Debug)]
pub struct ImapStoredMessage {
    pub uid: u32,
    pub petname: String,
    pub envelope: SanitizedEnvelope,
    pub seen: bool,
}

pub trait ImapMailboxBackend: Send + Sync {
    fn epoch_duration_secs(&self) -> u64;
    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String>;
    fn mark_seen(&self, uids: &[u32]) -> Result<(), String>;
    fn burn_uids(&self, uids: &[u32]) -> Result<usize, String>;
}

pub struct ImapAirlockServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    backend: Arc<dyn ImapMailboxBackend>,
}

impl ImapAirlockServer {
    pub async fn bind(
        addr: SocketAddr,
        backend: Arc<dyn ImapMailboxBackend>,
    ) -> Result<Self, AirlockError> {
        ensure_loopback(addr)?;
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            backend,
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
                    let backend = self.backend.clone();
                    tokio::spawn(async move {
                        let _ = handle_imap_client(stream, backend).await;
                    });
                }
            }
        }
        Ok(())
    }
}

fn parse_seq_or_uid_range(spec: &str, available: &[u32], is_uid: bool) -> Vec<u32> {
    let mut selected = Vec::new();
    let max_val = if is_uid {
        available.iter().copied().max().unwrap_or(1)
    } else {
        available.len() as u32
    };

    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (start, end) = if let Some((a, b)) = part.split_once(':') {
            let s = if a == "*" {
                max_val
            } else {
                a.parse::<u32>().unwrap_or(1)
            };
            let e = if b == "*" {
                max_val
            } else {
                b.parse::<u32>().unwrap_or(max_val)
            };
            (s.min(e), s.max(e))
        } else if part == "*" {
            (max_val, max_val)
        } else if let Ok(n) = part.parse::<u32>() {
            (n, n)
        } else {
            continue;
        };

        for (seq_idx, &uid) in available.iter().enumerate() {
            let key = if is_uid { uid } else { (seq_idx + 1) as u32 };
            if key >= start && key <= end && !selected.contains(&uid) {
                selected.push(uid);
            }
        }
    }
    selected
}

async fn handle_imap_client(
    stream: TcpStream,
    backend: Arc<dyn ImapMailboxBackend>,
) -> Result<(), std::io::Error> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);

    writer
        .write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] NMEP/1 Loopback IMAP Airlock\r\n")
        .await?;

    let mut deleted_uids: Vec<u32> = Vec::new();

    loop {
        let mut line = String::new();
        let n = lines.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }

        let mut parts = trimmed.splitn(2, ' ');
        let tag = parts.next().unwrap_or("*");
        let rest = parts.next().unwrap_or("").trim();
        let mut cmd_parts = rest.splitn(2, ' ');
        let cmd = cmd_parts.next().unwrap_or("").to_ascii_uppercase();
        let args = cmd_parts.next().unwrap_or("").trim();

        match cmd.as_str() {
            "CAPABILITY" => {
                writer
                    .write_all(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
                    .await?;
                writer
                    .write_all(format!("{tag} OK CAPABILITY completed\r\n").as_bytes())
                    .await?;
            }
            "NOOP" => {
                writer
                    .write_all(format!("{tag} OK NOOP completed\r\n").as_bytes())
                    .await?;
            }
            "LOGIN" => {
                writer
                    .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                    .await?;
            }
            "LIST" | "LSUB" => {
                writer
                    .write_all(b"* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n")
                    .await?;
                writer
                    .write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "SELECT" | "EXAMINE" => {
                let msgs = backend.list_messages().unwrap_or_default();
                let exists = msgs.len();
                let unseen = msgs.iter().filter(|m| !m.seen).count();
                let uidnext = msgs.iter().map(|m| m.uid).max().unwrap_or(0) + 1;
                let resp = format!(
                    "* {exists} EXISTS\r\n\
                     * 0 RECENT\r\n\
                     * OK [UNSEEN {unseen}] Message count\r\n\
                     * OK [UIDVALIDITY 1] UIDs valid\r\n\
                     * OK [UIDNEXT {uidnext}] Predicted next UID\r\n\
                     * FLAGS (\\Seen \\Deleted)\r\n\
                     {tag} OK [READ-WRITE] {cmd} completed\r\n"
                );
                writer.write_all(resp.as_bytes()).await?;
            }
            "STATUS" => {
                let msgs = backend.list_messages().unwrap_or_default();
                let exists = msgs.len();
                let unseen = msgs.iter().filter(|m| !m.seen).count();
                let uidnext = msgs.iter().map(|m| m.uid).max().unwrap_or(0) + 1;
                writer
                    .write_all(
                        format!(
                            "* STATUS \"INBOX\" (MESSAGES {exists} RECENT 0 UNSEEN {unseen} UIDNEXT {uidnext} UIDVALIDITY 1)\r\n\
                             {tag} OK STATUS completed\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
            }
            "SEARCH" => {
                let msgs = backend.list_messages().unwrap_or_default();
                let nums: Vec<String> = (1..=msgs.len()).map(|i| i.to_string()).collect();
                let line = if nums.is_empty() {
                    "* SEARCH\r\n".to_string()
                } else {
                    format!("* SEARCH {}\r\n", nums.join(" "))
                };
                writer.write_all(line.as_bytes()).await?;
                writer
                    .write_all(format!("{tag} OK SEARCH completed\r\n").as_bytes())
                    .await?;
            }
            "FETCH" => {
                handle_fetch(&mut writer, &backend, &deleted_uids, tag, args, false).await?;
            }
            "STORE" => {
                handle_store(&mut writer, &backend, &mut deleted_uids, tag, args, false).await?;
            }
            "UID" => {
                let mut sub_parts = args.splitn(2, ' ');
                let sub_cmd = sub_parts.next().unwrap_or("").to_ascii_uppercase();
                let sub_args = sub_parts.next().unwrap_or("").trim();
                match sub_cmd.as_str() {
                    "SEARCH" => {
                        let msgs = backend.list_messages().unwrap_or_default();
                        let uids: Vec<String> = msgs.iter().map(|m| m.uid.to_string()).collect();
                        let line = if uids.is_empty() {
                            "* SEARCH\r\n".to_string()
                        } else {
                            format!("* SEARCH {}\r\n", uids.join(" "))
                        };
                        writer.write_all(line.as_bytes()).await?;
                        writer
                            .write_all(format!("{tag} OK UID SEARCH completed\r\n").as_bytes())
                            .await?;
                    }
                    "FETCH" => {
                        handle_fetch(&mut writer, &backend, &deleted_uids, tag, sub_args, true)
                            .await?;
                    }
                    "STORE" => {
                        handle_store(
                            &mut writer,
                            &backend,
                            &mut deleted_uids,
                            tag,
                            sub_args,
                            true,
                        )
                        .await?;
                    }
                    _ => {
                        writer
                            .write_all(
                                format!("{tag} BAD Unsupported UID subcommand\r\n").as_bytes(),
                            )
                            .await?;
                    }
                }
            }
            "EXPUNGE" | "CLOSE" => {
                if !deleted_uids.is_empty() {
                    let _ = backend.burn_uids(&deleted_uids);
                    deleted_uids.clear();
                }
                writer
                    .write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "LOGOUT" => {
                writer
                    .write_all(b"* BYE NMEP/1 IMAP airlock closing\r\n")
                    .await?;
                writer
                    .write_all(format!("{tag} OK LOGOUT completed\r\n").as_bytes())
                    .await?;
                break;
            }
            _ => {
                writer
                    .write_all(format!("{tag} BAD Unknown command {cmd}\r\n").as_bytes())
                    .await?;
            }
        }
    }

    Ok(())
}

async fn handle_fetch(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    deleted_uids: &[u32],
    tag: &str,
    args: &str,
    is_uid: bool,
) -> Result<(), std::io::Error> {
    let mut split = args.splitn(2, ' ');
    let set_spec = split.next().unwrap_or("");
    let what = split.next().unwrap_or("").to_ascii_uppercase();

    let msgs = backend.list_messages().unwrap_or_default();
    let uids: Vec<u32> = msgs.iter().map(|m| m.uid).collect();
    let matched = parse_seq_or_uid_range(set_spec, &uids, is_uid);

    let wants_body = what.contains("RFC822")
        || what.contains("BODY[]")
        || what.contains("BODY.PEEK[]")
        || what.contains("ALL")
        || what.contains("FULL");
    let is_peek = what.contains("PEEK");
    let wants_header_only =
        (what.contains("BODY[HEADER]") || what.contains("BODY.PEEK[HEADER]")) && !wants_body;

    let mut seen_to_mark = Vec::new();
    let epoch_secs = backend.epoch_duration_secs();

    for (seq_idx, msg) in msgs.iter().enumerate() {
        if !matched.contains(&msg.uid) {
            continue;
        }
        let seq_num = seq_idx + 1;
        let raw = render_local_rfc5322(msg.uid, &msg.petname, &msg.envelope, epoch_secs);
        let mut flags = Vec::new();
        if msg.seen {
            flags.push("\\Seen");
        }
        if deleted_uids.contains(&msg.uid) {
            flags.push("\\Deleted");
        }
        let flags_str = flags.join(" ");

        if wants_body {
            if !is_peek && !msg.seen {
                seen_to_mark.push(msg.uid);
            }
            let literal = format!(
                "* {seq_num} FETCH (UID {} FLAGS ({flags_str}) RFC822.SIZE {} BODY[] {{{}}}\r\n{raw})\r\n",
                msg.uid,
                raw.len(),
                raw.len()
            );
            writer.write_all(literal.as_bytes()).await?;
        } else if wants_header_only {
            let hdr_end = raw.find("\r\n\r\n").map(|p| p + 4).unwrap_or(raw.len());
            let hdr = &raw[..hdr_end];
            let literal = format!(
                "* {seq_num} FETCH (UID {} FLAGS ({flags_str}) BODY[HEADER] {{{}}}\r\n{hdr})\r\n",
                msg.uid,
                hdr.len()
            );
            writer.write_all(literal.as_bytes()).await?;
        } else {
            let resp = format!(
                "* {seq_num} FETCH (UID {} FLAGS ({flags_str}) RFC822.SIZE {})\r\n",
                msg.uid,
                raw.len()
            );
            writer.write_all(resp.as_bytes()).await?;
        }
    }

    if !seen_to_mark.is_empty() {
        let _ = backend.mark_seen(&seen_to_mark);
    }

    let ok = if is_uid {
        format!("{tag} OK UID FETCH completed\r\n")
    } else {
        format!("{tag} OK FETCH completed\r\n")
    };
    writer.write_all(ok.as_bytes()).await?;
    Ok(())
}

async fn handle_store(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    backend: &Arc<dyn ImapMailboxBackend>,
    deleted_uids: &mut Vec<u32>,
    tag: &str,
    args: &str,
    is_uid: bool,
) -> Result<(), std::io::Error> {
    let mut split = args.splitn(2, ' ');
    let set_spec = split.next().unwrap_or("");
    let flags_expr = split.next().unwrap_or("").to_ascii_uppercase();

    let msgs = backend.list_messages().unwrap_or_default();
    let uids: Vec<u32> = msgs.iter().map(|m| m.uid).collect();
    let matched = parse_seq_or_uid_range(set_spec, &uids, is_uid);

    if flags_expr.contains("\\DELETED") {
        if flags_expr.contains("-FLAGS") {
            deleted_uids.retain(|u| !matched.contains(u));
        } else {
            for u in &matched {
                if !deleted_uids.contains(u) {
                    deleted_uids.push(*u);
                }
            }
        }
    }
    if flags_expr.contains("\\SEEN") && !flags_expr.contains("-FLAGS") {
        let _ = backend.mark_seen(&matched);
    }

    let ok = if is_uid {
        format!("{tag} OK UID STORE completed\r\n")
    } else {
        format!("{tag} OK STORE completed\r\n")
    };
    writer.write_all(ok.as_bytes()).await?;
    Ok(())
}
