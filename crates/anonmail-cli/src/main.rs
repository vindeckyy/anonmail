mod tui;

use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite},
    purb::{open_purb_chunk, plan_purb_chunks, seal_purb_chunk},
    DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS,
};
use anonmail_daemon::{
    clearnet::{
        fetch_clearnet_beacon, parse_clearnet_recipient, ClearnetGatewayConfig,
        ClearnetGatewayServer,
    },
    engine::{
        send_control_request, AttachmentDto, ClearnetConfig, ControlRequest, ControlResponse,
        DaemonConfig, DaemonEngine, QuorumPairConfig,
    },
    quorum_server::{QuorumPeerHandle, QuorumPeerServer},
};
use anonmail_vault::{DeniableVault, KdfPreset, DEFAULT_BLOCKS_PER_PARTITION};
use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "anonmail",
    version,
    about = "AnonMail NMEP/1 locally hosted metadata-private email daemon, clearnet gateway, quorum node, and TUI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a fixed-size headerless dual-passphrase deniable vault
    Init {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        outer_pass: String,
        #[arg(long)]
        inner_pass: String,
        #[arg(long, default_value_t = DEFAULT_BLOCKS_PER_PARTITION)]
        blocks_per_partition: usize,
        #[arg(long)]
        fast_kdf: bool,
    },
    /// Run a single-command self-hosted clearnet node (embedded quorum pair + clearnet HTTP drop + daemon)
    Host {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long)]
        handle: String,
        #[arg(long, default_value = "0.0.0.0:8080")]
        http_bind: SocketAddr,
        #[arg(long, default_value = "")]
        public_url: String,
        #[arg(long = "quorum-pair")]
        quorum_pairs: Vec<String>,
        #[arg(long, default_value_t = 30_000)]
        epoch_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DOMAIN_BITS)]
        domain_bits: u8,
        #[arg(long)]
        smtp: Option<SocketAddr>,
        #[arg(long)]
        imap: Option<SocketAddr>,
        #[arg(long)]
        socks5: Option<SocketAddr>,
        #[arg(long, default_value = "127.0.0.1:0")]
        control_bind: SocketAddr,
        #[arg(long)]
        control_file: Option<PathBuf>,
        #[arg(long)]
        fast_kdf: bool,
    },
    /// Run a volatile mlock()ed RAM-only Quorum Peer relay
    QuorumNode {
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        peer_bit: u8,
        #[arg(long)]
        pair_peer: String,
        #[arg(long, default_value_t = 30_000)]
        epoch_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DOMAIN_BITS)]
        domain_bits: u8,
        #[arg(long, default_value_t = 32)]
        retention: usize,
        #[arg(long)]
        http_bind: Option<SocketAddr>,
    },
    /// Run the local constant-rate epoch daemon and optional loopback SMTP/IMAP airlock
    Daemon {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long = "quorum-pair", required = true)]
        quorum_pairs: Vec<String>,
        #[arg(long, default_value_t = 30_000)]
        epoch_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DOMAIN_BITS)]
        domain_bits: u8,
        #[arg(long)]
        smtp: Option<SocketAddr>,
        #[arg(long)]
        imap: Option<SocketAddr>,
        #[arg(long)]
        socks5: Option<SocketAddr>,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        http_bind: Option<SocketAddr>,
        #[arg(long, default_value = "")]
        public_url: String,
        #[arg(long, default_value = "127.0.0.1:0")]
        control_bind: SocketAddr,
        #[arg(long)]
        control_file: Option<PathBuf>,
        #[arg(long)]
        fast_kdf: bool,
    },
    /// Generate a post-quantum contact invite URI (nmep1:...)
    Invite {
        #[arg(long)]
        petname: String,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Accept an nmep1 invite URI or clearnet Email URL (https://.../u/alice or alice@domain)
    Accept {
        #[arg(long)]
        petname: String,
        #[arg(long)]
        uri: String,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Queue an encrypted email to a contact petname or clearnet Email URL
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        body: String,
        #[arg(long = "attach")]
        attachments: Vec<PathBuf>,
        #[arg(long)]
        burn_after_read: bool,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// List decrypted messages stored in the unlocked vault partition
    Inbox {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Read a message by 32-char hex ID (triggers burn-on-read unless --no-burn is passed)
    Read {
        id_hex: String,
        #[arg(long)]
        no_burn: bool,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Permanently shred a message's 4096-byte vault blocks with CSPRNG noise
    Burn {
        id_hex: String,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Demonstrate mathematical designated-verifier authorship deniability locally
    VerifyDeniability,
    /// Query live daemon status and epoch counters
    Status {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Open the interactive Ratatui terminal mail client
    Tui {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
}

fn default_control_file() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".anonmail").join("daemon.ctl")
}

fn resolve_control_file(opt: Option<PathBuf>) -> PathBuf {
    opt.unwrap_or_else(default_control_file)
}

fn parse_quorum_pair(spec: &str) -> anyhow::Result<QuorumPairConfig> {
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.len() != 3 {
        bail!("invalid --quorum-pair '{spec}': expected <pair_id>,<peer0_addr>,<peer1_addr>");
    }
    Ok(QuorumPairConfig {
        pair_id: parts[0].trim().to_string(),
        peer0_addr: parts[1].trim().to_string(),
        peer1_addr: parts[2].trim().to_string(),
    })
}

async fn wait_for_ctrl_c(shut_tx: watch::Sender<bool>) {
    let _ = tokio::signal::ctrl_c().await;
    let _ = shut_tx.send(true);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.cmd {
        Commands::Init {
            vault,
            outer_pass,
            inner_pass,
            blocks_per_partition,
            fast_kdf,
        } => {
            let kdf = if fast_kdf {
                KdfPreset::FastTest
            } else {
                KdfPreset::Production
            };
            DeniableVault::init(&vault, &outer_pass, &inner_pass, blocks_per_partition, kdf)
                .context("failed initializing dual-passphrase vault")?;
            let byte_len = std::fs::metadata(&vault)?.len();
            println!(
                "Initialized headerless dual-passphrase vault at {} ({byte_len} bytes, {blocks_per_partition} blocks/partition).",
                vault.display()
            );
        }

        Commands::QuorumNode {
            listen,
            peer_bit,
            pair_peer,
            epoch_ms,
            domain_bits,
            retention,
            http_bind,
        } => {
            let srv = QuorumPeerServer::bind(
                listen,
                peer_bit,
                pair_peer,
                epoch_ms,
                domain_bits,
                retention,
            )
            .await?;
            let addr = srv.local_addr();
            let handle = srv.handle();
            let (shut_tx, shut_rx) = watch::channel(false);

            if let Some(hb) = http_bind {
                let (_, pub_placeholder) = PendingContactInvite::generate(vec![])?;
                let gw_cfg = ClearnetGatewayConfig {
                    handle: "quorum".to_string(),
                    public_url: format!("http://{hb}/u/quorum"),
                    beacon: anonmail_daemon::clearnet::build_clearnet_beacon(
                        "quorum",
                        &format!("http://{hb}/u/quorum"),
                        &pub_placeholder,
                        vec![format!("http://{hb}/nmep/v1/quorum")],
                        epoch_ms,
                        domain_bits,
                    )?,
                    quorum_endpoints: vec![],
                    hosted_quorum: Some(handle.clone()),
                    epoch_ms,
                    domain_bits,
                    socks5_proxy: None,
                    epoch_override: None,
                };
                let gw = ClearnetGatewayServer::bind(hb, gw_cfg).await?;
                println!(
                    "Quorum Peer {peer_bit} listening on {addr} (Noise TCP) and http://{}/nmep/v1/quorum (HTTP).",
                    gw.local_addr()
                );
                let gw_shut = shut_rx.clone();
                tokio::spawn(async move {
                    let _ = gw.run(gw_shut).await;
                });
            } else {
                println!("Quorum Peer {peer_bit} listening on {addr} (volatile RAM only).");
            }

            let srv_shut = shut_rx.clone();
            tokio::spawn(async move {
                let _ = srv.run(true, srv_shut).await;
            });
            wait_for_ctrl_c(shut_tx).await;
        }

        Commands::Host {
            vault,
            passphrase,
            handle,
            http_bind,
            public_url,
            quorum_pairs,
            epoch_ms,
            domain_bits,
            smtp,
            imap,
            socks5,
            control_bind,
            control_file,
            fast_kdf,
        } => {
            let kdf = if fast_kdf {
                KdfPreset::FastTest
            } else {
                KdfPreset::Production
            };
            let v = DeniableVault::open(&vault, &passphrase, kdf)
                .context("failed opening vault with supplied passphrase")?;
            let ctl_path = resolve_control_file(control_file);
            let (shut_tx, shut_rx) = watch::channel(false);

            let mut pairs = Vec::new();
            for spec in &quorum_pairs {
                pairs.push(parse_quorum_pair(spec)?);
            }

            let hosted_quorum: Option<QuorumPeerHandle> = if pairs.is_empty() {
                // Spin up an embedded volatile mlock()ed Quorum Pair locally so single-command hosting works immediately.
                let p1 = QuorumPeerServer::bind(
                    "127.0.0.1:0".parse().unwrap(),
                    1,
                    String::new(),
                    epoch_ms,
                    domain_bits,
                    32,
                )
                .await?;
                let p1_addr = p1.local_addr().to_string();
                let s1 = shut_rx.clone();
                tokio::spawn(async move {
                    let _ = p1.run(false, s1).await;
                });

                let p0 = QuorumPeerServer::bind(
                    "127.0.0.1:0".parse().unwrap(),
                    0,
                    p1_addr.clone(),
                    epoch_ms,
                    domain_bits,
                    32,
                )
                .await?;
                let p0_addr = p0.local_addr().to_string();
                let p0_handle = p0.handle();
                let s0 = shut_rx.clone();
                tokio::spawn(async move {
                    let _ = p0.run(true, s0).await;
                });

                pairs.push(QuorumPairConfig {
                    pair_id: "embedded-local".to_string(),
                    peer0_addr: p0_addr,
                    peer1_addr: p1_addr,
                });
                Some(p0_handle)
            } else {
                None
            };

            let engine = DaemonEngine::new(
                v,
                DaemonConfig {
                    epoch_ms,
                    domain_bits,
                    quorum_pairs: pairs,
                    socks5_proxy: socks5,
                    smtp_bind: smtp,
                    imap_bind: imap,
                    control_bind,
                    control_file: Some(ctl_path.clone()),
                    clearnet: Some(ClearnetConfig {
                        handle: handle.clone(),
                        http_bind,
                        public_url,
                        hosted_quorum,
                        epoch_override: None,
                    }),
                },
                None,
            )
            .await?;

            let pub_url = engine.clearnet_public_url().unwrap_or_default();
            let gw_local = engine.clearnet_local_addr().unwrap();
            let parsed_info = parse_clearnet_recipient(&pub_url);
            println!("Self-hosted NMEP/1 Clearnet Node active:");
            println!("  Clearnet Email URL : {pub_url}");
            if let Some(info) = parsed_info {
                println!("  Email Alias        : {}", info.email_alias);
                println!("  Beacon JSON        : {}", info.beacon_url);
            }
            println!("  HTTP Listener      : http://{gw_local}");
            if let Some(s) = engine.smtp_local_addr() {
                println!("  SMTP Airlock       : {s}");
            }
            if let Some(i) = engine.imap_local_addr() {
                println!("  IMAP Airlock       : {i}");
            }
            println!("  Control File       : {}", ctl_path.display());

            let run_shut = shut_rx.clone();
            tokio::spawn(async move {
                let _ = engine.run(run_shut).await;
            });
            wait_for_ctrl_c(shut_tx).await;
        }

        Commands::Daemon {
            vault,
            passphrase,
            quorum_pairs,
            epoch_ms,
            domain_bits,
            smtp,
            imap,
            socks5,
            handle,
            http_bind,
            public_url,
            control_bind,
            control_file,
            fast_kdf,
        } => {
            let kdf = if fast_kdf {
                KdfPreset::FastTest
            } else {
                KdfPreset::Production
            };
            let v =
                DeniableVault::open(&vault, &passphrase, kdf).context("failed opening vault")?;
            let mut pairs = Vec::with_capacity(quorum_pairs.len());
            for spec in &quorum_pairs {
                pairs.push(parse_quorum_pair(spec)?);
            }
            let ctl_path = resolve_control_file(control_file);
            let clearnet = match (handle, http_bind) {
                (Some(h), Some(hb)) => Some(ClearnetConfig {
                    handle: h,
                    http_bind: hb,
                    public_url,
                    hosted_quorum: None,
                    epoch_override: None,
                }),
                _ => None,
            };

            let engine = DaemonEngine::new(
                v,
                DaemonConfig {
                    epoch_ms,
                    domain_bits,
                    quorum_pairs: pairs,
                    socks5_proxy: socks5,
                    smtp_bind: smtp,
                    imap_bind: imap,
                    control_bind,
                    control_file: Some(ctl_path.clone()),
                    clearnet,
                },
                None,
            )
            .await?;

            println!(
                "AnonMail daemon running (control file: {}).",
                ctl_path.display()
            );
            if let Some(url) = engine.clearnet_public_url() {
                println!("  Clearnet Email URL : {url}");
            }
            if let Some(s) = engine.smtp_local_addr() {
                println!("  SMTP Airlock       : {s}");
            }
            if let Some(i) = engine.imap_local_addr() {
                println!("  IMAP Airlock       : {i}");
            }
            let (shut_tx, shut_rx) = watch::channel(false);
            let run_shut = shut_rx.clone();
            tokio::spawn(async move {
                let _ = engine.run(run_shut).await;
            });
            wait_for_ctrl_c(shut_tx).await;
        }

        Commands::Invite {
            petname,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::CreateInvite { petname })
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkInvite { uri } => println!("{uri}"),
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Accept {
            petname,
            uri,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            let resolved_uri = if let Some(parsed) = parse_clearnet_recipient(&uri) {
                let beacon = fetch_clearnet_beacon(&parsed.beacon_url, None).await?;
                beacon.invite_uri
            } else {
                uri
            };
            match send_control_request(
                &ctl,
                ControlRequest::AcceptInvite {
                    petname,
                    uri: resolved_uri,
                },
            )
            .await
            .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkUnit => println!("Accepted invite and queued intro PURB."),
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Send {
            to,
            subject,
            body,
            attachments,
            burn_after_read,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            let mut att_dtos = Vec::with_capacity(attachments.len());
            for path in attachments {
                let raw = std::fs::read(&path)
                    .with_context(|| format!("failed reading attachment {}", path.display()))?;
                let fname = Path::new(&path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file.bin")
                    .to_string();
                let cleaned = if raw.starts_with(&[0xFF, 0xD8]) {
                    anonmail_airlock::sanitizer::scrub_jpeg_metadata(&raw)
                } else if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
                    anonmail_airlock::sanitizer::scrub_png_metadata(&raw)
                } else {
                    raw
                };
                att_dtos.push(AttachmentDto {
                    filename: fname,
                    content_type: "application/octet-stream".to_string(),
                    data: cleaned,
                });
            }
            match send_control_request(
                &ctl,
                ControlRequest::SendMail {
                    to_petname: to,
                    subject,
                    body,
                    attachments: att_dtos,
                    burn_after_read,
                },
            )
            .await
            .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkQueued { msg_id_hex, chunks } => {
                    println!("Queued {chunks} PURB chunk(s) [{msg_id_hex}] for constant-rate epoch transmission.");
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Inbox { control_file } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::ListInbox)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkInbox { messages } => {
                    if messages.is_empty() {
                        println!("Inbox empty.");
                    } else {
                        for m in messages {
                            println!(
                                "{} | {} | {} | {}{} | {}",
                                m.id_hex,
                                m.direction,
                                m.petname,
                                m.subject,
                                if m.burn_after_read { " [BURN]" } else { "" },
                                if m.read { "READ" } else { "UNREAD" }
                            );
                        }
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Read {
            id_hex,
            no_burn,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(
                &ctl,
                ControlRequest::ReadMessage {
                    id_hex,
                    trigger_burn: !no_burn,
                },
            )
            .await
            .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkRead { message } => {
                    println!("From    : {}", message.petname);
                    println!("Subject : {}", message.subject);
                    println!("Epoch   : #{}", message.epoch_utc);
                    if message.burned_now {
                        println!("Status  : SHREDDED ON READ");
                    }
                    println!("\n{}", message.body_text);
                    for att in message.attachments {
                        println!(
                            "[Attachment: {} ({}, {} bytes)]",
                            att.filename,
                            att.content_type,
                            att.data.len()
                        );
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Burn {
            id_hex,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::BurnMessage { id_hex })
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkUnit => {
                    println!("Message blocks overwritten with OS CSPRNG bytes and removed.");
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::VerifyDeniability => {
            run_verify_deniability()?;
        }

        Commands::Status { control_file } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::Status)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkStatus { status } => {
                    println!("Partition       : {}", status.active_partition);
                    println!(
                        "Epoch Now       : #{} ({}ms)",
                        status.epoch_now, status.epoch_ms
                    );
                    println!("Last Sealed     : #{}", status.last_sealed_epoch);
                    println!(
                        "Constant Ticks  : {} real / {} chaff (queued: {})",
                        status.real_ticks, status.chaff_ticks, status.queued_outbound_chunks
                    );
                    println!(
                        "Quorum / Store  : {} pair(s), {} contact(s), {} inbox msg(s)",
                        status.quorum_pair_count, status.contact_count, status.inbox_count
                    );
                    if let Some(u) = status.clearnet_url {
                        println!("Clearnet URL    : {u}");
                    }
                    if let Some(s) = status.smtp_addr {
                        println!("SMTP Airlock    : {s}");
                    }
                    if let Some(i) = status.imap_addr {
                        println!("IMAP Airlock    : {i}");
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Tui { control_file } => {
            let ctl = resolve_control_file(control_file);
            tui::run_tui(ctl)?;
        }
    }

    Ok(())
}

fn run_verify_deniability() -> anyhow::Result<()> {
    let (pending, uri) = PendingContactInvite::generate(vec!["127.0.0.1:7100".into()])?;
    let accepted = BilateralRatchet::accept_invite(&uri, 100, DEFAULT_NUM_SLOTS)?;
    let mut bob = accepted.ratchet;
    let mut alice =
        pending.complete_from_intro_purb(&accepted.intro_purb, 100, DEFAULT_NUM_SLOTS)?;

    let text = b"Message verified by designated symmetric MAC without non-repudiation";
    let (msg_id, merkle_root, slices) = plan_purb_chunks(text)?;

    let send_mat = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS)?;
    let next_dh = alice.ensure_staged_dh_pub();
    let genuine_purb = seal_purb_chunk(
        &send_mat.purb_key,
        &send_mat.dv_mac_key,
        msg_id,
        0,
        1,
        0,
        next_dh,
        merkle_root,
        &slices[0],
    )?;

    let forged_text = b"Transcript constructed entirely by recipient using shared recv MAC key";
    let (f_id, f_root, f_slices) = plan_purb_chunks(forged_text)?;
    let forged_purb = bob.forge_incoming_purb_as_recipient(
        101,
        DEFAULT_NUM_SLOTS,
        f_id,
        0,
        1,
        0,
        f_root,
        &f_slices[0],
    )?;

    let bob_recv = bob.peek_recv_for_epoch(101, 101, DEFAULT_NUM_SLOTS)?;
    let genuine_ok = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&genuine_purb, &c.purb_key, &c.dv_mac_key).is_ok());
    let forged_ok = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&forged_purb, &c.purb_key, &c.dv_mac_key).is_ok());

    let _ = Arc::new(0u8);
    assert!(genuine_ok && forged_ok);
    println!("NMEP/1 Designated-Verifier Deniability Check: PASS");
    println!("  Genuine sender PURB AEAD + dv_mac verified : {genuine_ok}");
    println!("  Recipient locally forged PURB verified     : {forged_ok}");
    println!("  Result: No third party can cryptographically prove sender authorship.");
    Ok(())
}
