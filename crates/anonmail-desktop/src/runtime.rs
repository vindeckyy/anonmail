use crate::rpc::{hex_encode, ContactDto, OverviewDto};
use anonmail_airlock::{
    ensure_loopback,
    imap_local::{ImapAirlockServer, ImapMailboxBackend, ImapStoredMessage},
    sanitizer::{sanitize_petname, SanitizedAttachment, SanitizedEnvelope},
    smtp_local::SmtpAirlockServer,
};
use anonmail_crypto::{
    pir::{recombine_pir, PirQueryPair},
    pq_ratchet::{derive_intro_slot_material, BilateralRatchet, PendingContactInvite},
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler, FLAG_BURN_AFTER_READ,
    },
    vdpf::VdpfKey,
    DEFAULT_DOMAIN_BITS, PURB_LEN,
};
use anonmail_daemon::{
    clearnet::{
        build_clearnet_beacon, derive_beacon_pq_fingerprint, fetch_clearnet_beacon,
        parse_clearnet_recipient, quorum_rpc_exchange, ClearnetGatewayConfig,
        ClearnetGatewayServer,
    },
    engine::QuorumPairConfig,
    quorum_server::{
        current_unix_ms, epoch_from_unix_ms, QuorumPeerHandle, QuorumPeerServer, QuorumWireMessage,
        FIXED_PIR_BATCH_SIZE,
    },
    wire::{CLIENT_PIR_REQ_FRAME, CLIENT_WRITE_REQ_FRAME},
};
use anonmail_vault::{
    ActivePartition, ContactState, DeniableVault, HandleBeaconRecord, MessageDirection,
    NewVaultMessage, SentMessageInput, VaultAttachment, VaultContact, VaultMessageBody,
};
use rand_core::{OsRng, RngCore};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch, Mutex},
    task::JoinHandle,
};

#[derive(Clone, Debug)]
pub struct NetworkRuntimeConfig {
    pub handle: String,
    pub http_bind: SocketAddr,
    pub public_url: String,
    pub smtp_bind: Option<SocketAddr>,
    pub imap_bind: Option<SocketAddr>,
    pub socks5_proxy: Option<SocketAddr>,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub quorum_pairs: Vec<QuorumPairConfig>,
}

impl Default for NetworkRuntimeConfig {
    fn default() -> Self {
        Self {
            handle: "desktop".to_string(),
            http_bind: "127.0.0.1:0".parse().unwrap(),
            public_url: String::new(),
            smtp_bind: Some("127.0.0.1:0".parse().unwrap()),
            imap_bind: Some("127.0.0.1:0".parse().unwrap()),
            socks5_proxy: None,
            epoch_ms: 3000,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
enum OutboundWorkItem {
    Intro {
        petname: String,
        invite_uri: String,
        sender_alias: String,
    },
    DeferredChunks {
        to_petname: String,
        msg_id: [u8; 16],
        merkle_root: [u8; 32],
        flags: u8,
        slices: Vec<Vec<u8>>,
    },
    Chunk {
        to_petname: String,
        msg_id: [u8; 16],
        chunk_idx: u16,
        total_chunks: u16,
        flags: u8,
        merkle_root: [u8; 32],
        payload_slice: Vec<u8>,
    },
}

#[derive(Default)]
struct RuntimeCounters {
    real_ticks: u64,
    chaff_ticks: u64,
    last_sealed_epoch: u64,
}

pub struct RuntimeShared {
    pub vault: StdMutex<DeniableVault>,
    outbound_queue: StdMutex<VecDeque<OutboundWorkItem>>,
    counters: StdMutex<RuntimeCounters>,
    assembler: StdMutex<ChunkAssembler>,
    last_scanned_epoch: StdMutex<Option<u64>>,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub quorum_pairs: Vec<QuorumPairConfig>,
    pub socks5_proxy: Option<SocketAddr>,
}

struct VaultImapAdapter {
    shared: Arc<RuntimeShared>,
}

impl ImapMailboxBackend for VaultImapAdapter {
    fn epoch_duration_secs(&self) -> u64 {
        (self.shared.epoch_ms / 1000).max(1)
    }

    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String> {
        let mut v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let metas = v.list_messages().to_vec();
        let mut out = Vec::new();
        for meta in metas {
            let uid = (u32::from_le_bytes(meta.id[0..4].try_into().unwrap()) & 0x7FFF_FFFF) | 1;
            if let Ok((_, body, _)) = v.read_message(&meta.id, false) {
                out.push(ImapStoredMessage {
                    uid,
                    petname: meta.petname,
                    envelope: SanitizedEnvelope {
                        subject: body.subject,
                        body_text: body.body_text,
                        attachments: body
                            .attachments
                            .into_iter()
                            .map(|a| SanitizedAttachment {
                                filename: a.filename,
                                content_type: a.content_type,
                                data: a.data,
                            })
                            .collect(),
                        coarse_epoch_utc: meta.epoch_utc,
                        burn_after_read: meta.burn_after_read,
                    },
                    seen: meta.read,
                });
            }
        }
        Ok(out)
    }

    fn mark_seen(&self, _uids: &[u32]) -> Result<(), String> {
        Ok(())
    }

    fn burn_uids(&self, uids: &[u32]) -> Result<usize, String> {
        let mut v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let ids: Vec<[u8; 16]> = v
            .list_messages()
            .iter()
            .filter_map(|m| {
                let uid = (u32::from_le_bytes(m.id[0..4].try_into().unwrap()) & 0x7FFF_FFFF) | 1;
                if uids.contains(&uid) {
                    Some(m.id)
                } else {
                    None
                }
            })
            .collect();
        let count = ids.len();
        for id in ids {
            v.burn_message(&id).map_err(|e| e.to_string())?;
        }
        Ok(count)
    }
}

pub struct DesktopDaemonRuntime {
    pub shared: Arc<RuntimeShared>,
    pub vault_path: String,
    pub config: NetworkRuntimeConfig,
    pub clearnet_url: Option<String>,
    pub email_alias: Option<String>,
    pub beacon_url: Option<String>,
    pub pq_fingerprint: Option<String>,
    pub smtp_addr: Option<String>,
    pub imap_addr: Option<String>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DesktopDaemonRuntime {
    /// Starts the optional embedded Quorum Pair, Clearnet gateway, loopback airlocks, and epoch loop.
    pub async fn start(
        vault: DeniableVault,
        vault_path: String,
        mut config: NetworkRuntimeConfig,
    ) -> Result<Self, String> {
        if let Some(smtp) = config.smtp_bind {
            ensure_loopback(smtp).map_err(|e| e.to_string())?;
        }
        if let Some(imap) = config.imap_bind {
            ensure_loopback(imap).map_err(|e| e.to_string())?;
        }

        let epoch_ms = config.epoch_ms.max(50);
        config.epoch_ms = epoch_ms;
        let domain_bits = config.domain_bits;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        let (resolved_pairs, hosted_quorum) = if config.quorum_pairs.is_empty() {
            let p1 = QuorumPeerServer::bind(
                "127.0.0.1:0".parse().unwrap(),
                1,
                String::new(),
                epoch_ms,
                domain_bits,
                32,
            )
            .await
            .map_err(|e| format!("failed binding embedded quorum peer 1: {e}"))?;
            let p1_addr = p1.local_addr().to_string();
            let s1 = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = p1.run(false, s1).await;
            }));

            let p0 = QuorumPeerServer::bind(
                "127.0.0.1:0".parse().unwrap(),
                0,
                p1_addr.clone(),
                epoch_ms,
                domain_bits,
                32,
            )
            .await
            .map_err(|e| format!("failed binding embedded quorum peer 0: {e}"))?;
            let p0_addr = p0.local_addr().to_string();
            let p0_handle = p0.handle();
            let s0 = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = p0.run(true, s0).await;
            }));

            (
                vec![QuorumPairConfig {
                    pair_id: "embedded-local".to_string(),
                    peer0_addr: p0_addr,
                    peer1_addr: p1_addr,
                }],
                Some(p0_handle),
            )
        } else {
            (config.quorum_pairs.clone(), None)
        };

        let (smtp_tx, smtp_rx) = mpsc::channel(64);
        let shared = Arc::new(RuntimeShared {
            vault: StdMutex::new(vault),
            outbound_queue: StdMutex::new(VecDeque::new()),
            counters: StdMutex::new(RuntimeCounters::default()),
            assembler: StdMutex::new(ChunkAssembler::new()),
            last_scanned_epoch: StdMutex::new(None),
            epoch_ms,
            domain_bits,
            quorum_pairs: resolved_pairs.clone(),
            socks5_proxy: config.socks5_proxy,
        });

        let smtp_addr = if let Some(addr) = config.smtp_bind {
            let ep_fn = Arc::new(move || epoch_from_unix_ms(current_unix_ms(), epoch_ms));
            let srv = SmtpAirlockServer::bind(addr, smtp_tx, ep_fn)
                .await
                .map_err(|e| format!("failed binding SMTP airlock: {e}"))?;
            let bound = srv.local_addr().to_string();
            let shut = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = srv.run(shut).await;
            }));
            Some(bound)
        } else {
            None
        };

        let imap_addr = if let Some(addr) = config.imap_bind {
            let adapter = Arc::new(VaultImapAdapter {
                shared: shared.clone(),
            });
            let srv = ImapAirlockServer::bind(addr, adapter)
                .await
                .map_err(|e| format!("failed binding IMAP airlock: {e}"))?;
            let bound = srv.local_addr().to_string();
            let shut = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = srv.run(shut).await;
            }));
            Some(bound)
        } else {
            None
        };

        let (clearnet_url, email_alias, beacon_url, pq_fingerprint) = start_clearnet_gateway(
            &shared,
            &config,
            &resolved_pairs,
            hosted_quorum,
            &shutdown_rx,
            &mut tasks,
        )
        .await?;

        let tick_shared = shared.clone();
        let tick_shut = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            run_daemon_loop(tick_shared, smtp_rx, tick_shut).await;
        }));

        Ok(Self {
            shared,
            vault_path,
            config,
            clearnet_url,
            email_alias,
            beacon_url,
            pq_fingerprint,
            smtp_addr,
            imap_addr,
            shutdown_tx,
            tasks,
        })
    }

    /// Stops all background listeners/tasks and awaits their teardown before dropping state.
    pub async fn shutdown_and_take_vault(mut self) -> Result<DeniableVault, String> {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
        let arc_shared = self.shared;
        let inner = Arc::try_unwrap(arc_shared)
            .map_err(|_| "active runtime references still held during teardown".to_string())?;
        inner
            .vault
            .into_inner()
            .map_err(|_| "vault lock poisoned during teardown".to_string())
    }

    pub async fn shutdown_and_drop(self) {
        if let Ok(vault) = self.shutdown_and_take_vault().await {
            drop(vault);
        }
    }

    pub fn overview(&self, default_vault_path: &str) -> Result<OverviewDto, String> {
        let v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let q = self
            .shared
            .outbound_queue
            .lock()
            .map_err(|_| "queue lock poisoned".to_string())?;
        let c = self
            .shared
            .counters
            .lock()
            .map_err(|_| "counters lock poisoned".to_string())?;

        let active_partition = match v.active_partition() {
            ActivePartition::Outer => "Outer (Decoy)".to_string(),
            ActivePartition::Inner => "Inner (Real)".to_string(),
        };
        let counts = v.folder_counts();
        let pending_extra = q
            .iter()
            .filter(|item| match item {
                OutboundWorkItem::Intro { petname, .. } => v.get_contact(petname).is_none(),
                _ => false,
            })
            .count();

        Ok(OverviewDto {
            unlocked: true,
            vault_path: self.vault_path.clone(),
            default_vault_path: default_vault_path.to_string(),
            active_partition: Some(active_partition),
            daemon_running: true,
            epoch_now: epoch_from_unix_ms(current_unix_ms(), self.shared.epoch_ms),
            epoch_ms: self.shared.epoch_ms,
            last_sealed_epoch: if c.last_sealed_epoch > 0 {
                Some(c.last_sealed_epoch)
            } else {
                None
            },
            real_ticks: c.real_ticks,
            chaff_ticks: c.chaff_ticks,
            queued_outbound_chunks: q.len(),
            quorum_pair_count: self.shared.quorum_pairs.len(),
            contact_count: v.contacts().len() + pending_extra,
            inbox_unread_count: counts.inbox_unread,
            clearnet_url: self.clearnet_url.clone(),
            email_alias: self.email_alias.clone(),
            beacon_url: self.beacon_url.clone(),
            pq_fingerprint: self.pq_fingerprint.clone(),
            smtp_addr: self.smtp_addr.clone(),
            imap_addr: self.imap_addr.clone(),
        })
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactDto>, String> {
        let v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let q = self
            .shared
            .outbound_queue
            .lock()
            .map_err(|_| "queue lock poisoned".to_string())?;

        let mut out: Vec<ContactDto> = v
            .contacts()
            .iter()
            .map(|c| ContactDto {
                petname: c.petname.clone(),
                status: match c.state {
                    ContactState::PendingIntro(_) => "PENDING-INTRO".to_string(),
                    ContactState::Active(_) => "ACTIVE".to_string(),
                },
                quorum_hints: c.quorum_hints.clone(),
                created_epoch: c.created_epoch,
                last_sync_epoch: c.last_sync_epoch,
                fingerprint: contact_fingerprint(&c.state),
            })
            .collect();

        let cur_epoch = epoch_from_unix_ms(current_unix_ms(), self.shared.epoch_ms);
        for item in q.iter() {
            if let OutboundWorkItem::Intro {
                petname,
                invite_uri,
                ..
            } = item
            {
                if !out.iter().any(|c| c.petname == *petname) {
                    out.push(ContactDto {
                        petname: petname.clone(),
                        status: "PENDING-INTRO".to_string(),
                        quorum_hints: PendingContactInvite::parse_invite_uri(invite_uri)
                            .map(|b| b.quorum_hints)
                            .unwrap_or_default(),
                        created_epoch: cur_epoch,
                        last_sync_epoch: cur_epoch,
                        fingerprint: derive_beacon_pq_fingerprint(invite_uri),
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn queue_intro(&self, petname: String, invite_uri: String, sender_alias: String) {
        if let Ok(mut q) = self.shared.outbound_queue.lock() {
            q.push_back(OutboundWorkItem::Intro {
                petname,
                invite_uri,
                sender_alias,
            });
        }
    }

    pub async fn queue_outbound_mail(
        &self,
        to_target: &str,
        env: SanitizedEnvelope,
    ) -> Result<([u8; 16], usize, String), String> {
        queue_mail_for_target(&self.shared, to_target, env).await
    }

    /// Submits an end-to-end X25519 + ML-KEM-768 + VDPF drop targeting this vault's beacon.
    pub async fn send_loopback_demo_drop(
        &self,
        sender_alias: &str,
        subject: &str,
        body_text: &str,
        burn_after_read: bool,
    ) -> Result<(String, usize), String> {
        let beacon = {
            let v = self
                .shared
                .vault
                .lock()
                .map_err(|_| "vault lock poisoned".to_string())?;
            v.handle_beacon()
                .cloned()
                .ok_or_else(|| "no active handle beacon in unlocked partition".to_string())?
        };
        if self.shared.quorum_pairs.is_empty() {
            return Err("no quorum pairs configured".to_string());
        }

        let pairs: Vec<(String, String)> = self
            .shared
            .quorum_pairs
            .iter()
            .map(|q| (q.peer0_addr.clone(), q.peer1_addr.clone()))
            .collect();
        let num_slots = 1usize << self.shared.domain_bits;
        let now_ms = current_unix_ms();
        let cur_ep = epoch_from_unix_ms(now_ms, self.shared.epoch_ms);
        let in_ep = (now_ms % (self.shared.epoch_ms as u128)) as u64;
        // Aim for next epoch once near the 60% Quorum Peer seal window.
        let mut intro_epoch = if in_ep >= (self.shared.epoch_ms * 45 / 100) {
            cur_ep + 1
        } else {
            cur_ep
        };

        let clean_alias = if sender_alias.trim().is_empty() {
            "loopback-drop"
        } else {
            sender_alias.trim()
        };

        let mut accepted = BilateralRatchet::accept_invite_with_alias(
            &beacon.invite_uri,
            intro_epoch,
            num_slots,
            clean_alias,
        )
        .map_err(|e| format!("PQ encapsulation failed: {e}"))?;

        if let Err(retry_epoch) = submit_purb_across_quorums_checked(
            &pairs,
            self.shared.domain_bits,
            intro_epoch,
            accepted.intro_slot_primary,
            accepted.intro_slot_secondary,
            &accepted.intro_purb,
            self.shared.socks5_proxy,
        )
        .await
        {
            intro_epoch = retry_epoch;
            accepted = BilateralRatchet::accept_invite_with_alias(
                &beacon.invite_uri,
                intro_epoch,
                num_slots,
                clean_alias,
            )
            .map_err(|e| format!("PQ encapsulation retry failed: {e}"))?;

            submit_purb_across_quorums_checked(
                &pairs,
                self.shared.domain_bits,
                intro_epoch,
                accepted.intro_slot_primary,
                accepted.intro_slot_secondary,
                &accepted.intro_purb,
                self.shared.socks5_proxy,
            )
            .await
            .map_err(|_| "quorum peer rejected VDPF share for intro epoch".to_string())?;
        }

        let env = SanitizedEnvelope {
            subject: subject.to_string(),
            body_text: body_text.to_string(),
            attachments: Vec::new(),
            coarse_epoch_utc: intro_epoch + 1,
            burn_after_read,
        };
        let serialized =
            postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?;
        let (msg_id, merkle_root, slices) =
            plan_purb_chunks(&serialized).map_err(|e| e.to_string())?;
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

            submit_purb_across_quorums_checked(
                &pairs,
                self.shared.domain_bits,
                send_ep,
                mat.slot_primary,
                mat.slot_secondary,
                &purb,
                self.shared.socks5_proxy,
            )
            .await
            .map_err(|_| "quorum peer rejected VDPF share for message chunk".to_string())?;
        }

        Ok((hex_encode(&msg_id), total_chunks as usize))
    }
}

async fn start_clearnet_gateway(
    shared: &Arc<RuntimeShared>,
    config: &NetworkRuntimeConfig,
    resolved_pairs: &[QuorumPairConfig],
    hosted_quorum: Option<QuorumPeerHandle>,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> Result<
    (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    String,
> {
    let listener = tokio::net::TcpListener::bind(config.http_bind)
        .await
        .map_err(|e| format!("failed binding clearnet HTTP listener: {e}"))?;
    let gw_addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading clearnet listener address: {e}"))?;

    let clean_handle = sanitize_petname(&config.handle).unwrap_or_else(|| "desktop".to_string());
    let resolved_public = if config.public_url.trim().is_empty() {
        format!("http://{gw_addr}/u/{clean_handle}")
    } else {
        config.public_url.trim().to_string()
    };

    let pair_hints: Vec<String> = resolved_pairs
        .iter()
        .map(|q| format!("{},{}", q.peer0_addr, q.peer1_addr))
        .collect();

    let invite_uri = {
        let mut v = shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        if let Some(mut existing) = v.handle_beacon().cloned() {
            if existing.handle == clean_handle {
                if existing.public_url != resolved_public {
                    existing.public_url = resolved_public.clone();
                    v.set_handle_beacon(existing.clone())
                        .map_err(|e| e.to_string())?;
                }
                existing.invite_uri
            } else {
                let (pending, uri) =
                    PendingContactInvite::generate(pair_hints).map_err(|e| e.to_string())?;
                let ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
                let rec = HandleBeaconRecord {
                    handle: clean_handle.clone(),
                    public_url: resolved_public.clone(),
                    invite_uri: uri.clone(),
                    pending,
                    created_epoch: ep,
                };
                v.set_handle_beacon(rec).map_err(|e| e.to_string())?;
                uri
            }
        } else {
            let (pending, uri) =
                PendingContactInvite::generate(pair_hints).map_err(|e| e.to_string())?;
            let ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
            let rec = HandleBeaconRecord {
                handle: clean_handle.clone(),
                public_url: resolved_public.clone(),
                invite_uri: uri.clone(),
                pending,
                created_epoch: ep,
            };
            v.set_handle_beacon(rec).map_err(|e| e.to_string())?;
            uri
        }
    };

    let mut quorum_urls = Vec::new();
    if hosted_quorum.is_some() {
        let base_authority = resolved_public
            .split_once("://")
            .map(|(sc, rest)| {
                let auth = rest.split('/').next().unwrap_or("127.0.0.1");
                format!("{sc}://{auth}/nmep/v1/quorum")
            })
            .unwrap_or_else(|| format!("http://{gw_addr}/nmep/v1/quorum"));
        quorum_urls.push(base_authority);
    }
    for qp in resolved_pairs {
        quorum_urls.push(qp.peer0_addr.clone());
        quorum_urls.push(qp.peer1_addr.clone());
    }

    let beacon = build_clearnet_beacon(
        &clean_handle,
        &resolved_public,
        &invite_uri,
        quorum_urls,
        shared.epoch_ms,
        shared.domain_bits,
    )
    .map_err(|e| e.to_string())?;

    let clearnet_url = beacon.public_url.clone();
    let email_alias = beacon.email_alias.clone();
    let pq_fingerprint = beacon.pq_fingerprint.clone();
    let beacon_url = parse_clearnet_recipient(&clearnet_url)
        .map(|p| p.beacon_url)
        .unwrap_or_else(|| format!("http://{gw_addr}/.well-known/nmep/{clean_handle}"));

    let quorum_endpoints: Vec<(String, String)> = resolved_pairs
        .iter()
        .map(|q| (q.peer0_addr.clone(), q.peer1_addr.clone()))
        .collect();

    let gw_cfg = ClearnetGatewayConfig {
        handle: beacon.handle.clone(),
        public_url: beacon.public_url.clone(),
        beacon,
        quorum_endpoints,
        hosted_quorum,
        epoch_ms: shared.epoch_ms,
        domain_bits: shared.domain_bits,
        socks5_proxy: shared.socks5_proxy,
        epoch_override: None,
    };
    let srv = ClearnetGatewayServer::from_listener(listener, gw_cfg).map_err(|e| e.to_string())?;
    let shut = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = srv.run(shut).await;
    }));

    Ok((
        Some(clearnet_url),
        Some(email_alias),
        Some(beacon_url),
        Some(pq_fingerprint),
    ))
}

fn contact_fingerprint(state: &ContactState) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-contact-fp");
    match state {
        ContactState::PendingIntro(p) => {
            hasher.update(&p.intro_seed);
        }
        ContactState::Active(r) => {
            hasher.update(&r.base_epoch.to_le_bytes());
            hasher.update(&r.peer_dh_pub);
            hasher.update(&r.my_dh_pub);
        }
    }
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    format!(
        "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

async fn run_daemon_loop(
    shared: Arc<RuntimeShared>,
    mut smtp_rx: mpsc::Receiver<anonmail_airlock::smtp_local::QueuedSmtpMail>,
    mut shutdown: watch::Receiver<bool>,
) {
    let epoch_ms = shared.epoch_ms;
    let mut last_write_epoch = epoch_from_unix_ms(current_unix_ms(), epoch_ms).saturating_sub(1);
    {
        let mut last_g = shared.last_scanned_epoch.lock().unwrap();
        if last_g.is_none() {
            *last_g = Some(last_write_epoch.saturating_sub(2));
        }
    }
    let epoch_tick_lock = Mutex::new(());
    let mut smtp_open = true;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            maybe_smtp = smtp_rx.recv(), if smtp_open => {
                match maybe_smtp {
                    Some(mail) => {
                        for rcpt in mail.recipients {
                            if let Ok((msg_id, _chunks, petname)) = queue_mail_for_target(&shared, &rcpt, mail.envelope.clone()).await {
                                if let Ok(mut v) = shared.vault.lock() {
                                    let _ = v.record_sent_message(SentMessageInput {
                                        id: msg_id,
                                        petname,
                                        to_target: rcpt,
                                        epoch_utc: mail.envelope.coarse_epoch_utc,
                                        burn_after_read: mail.envelope.burn_after_read,
                                        body: VaultMessageBody {
                                            subject: mail.envelope.subject.clone(),
                                            body_text: mail.envelope.body_text.clone(),
                                            attachments: mail.envelope.attachments.iter().map(|a| VaultAttachment {
                                                filename: a.filename.clone(),
                                                content_type: a.content_type.clone(),
                                                data: a.data.clone(),
                                            }).collect(),
                                        },
                                    });
                                }
                            }
                        }
                    }
                    None => {
                        smtp_open = false;
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis((epoch_ms / 10).max(20))) => {
                let _guard = epoch_tick_lock.lock().await;
                let now_ms = current_unix_ms();
                let cur_ep = epoch_from_unix_ms(now_ms, epoch_ms);
                let in_epoch_ms = (now_ms % (epoch_ms as u128)) as u64;
                if cur_ep > last_write_epoch && in_epoch_ms >= (epoch_ms / 10) {
                    last_write_epoch = cur_ep;
                    run_outbound_tick(&shared, cur_ep).await;
                    run_inbound_pir_tick(&shared, cur_ep.saturating_sub(1)).await;
                    if let Ok(mut v) = shared.vault.lock() {
                        let _ = v.sweep_expired(cur_ep);
                    }
                }
            }
        }
    }
}

async fn queue_mail_for_target(
    shared: &Arc<RuntimeShared>,
    target: &str,
    env: SanitizedEnvelope,
) -> Result<([u8; 16], usize, String), String> {
    let serialized = postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?;
    let (msg_id, merkle_root, slices) = plan_purb_chunks(&serialized).map_err(|e| e.to_string())?;
    let total_chunks = slices.len();
    let flags = if env.burn_after_read {
        FLAG_BURN_AFTER_READ
    } else {
        0
    };

    if let Some(parsed) = parse_clearnet_recipient(target) {
        let contact_key = parsed.email_alias.clone();
        let already_ready = {
            let v = shared.vault.lock().map_err(|_| "vault lock".to_string())?;
            matches!(
                v.get_contact(&contact_key).map(|c| &c.state),
                Some(ContactState::Active(_))
            )
        };
        if already_ready {
            push_immediate_chunks(shared, &contact_key, msg_id, merkle_root, flags, slices)?;
            return Ok((msg_id, total_chunks, contact_key));
        }

        if !has_pending_intro_for(shared, &contact_key) {
            let beacon = fetch_clearnet_beacon(&parsed.beacon_url, shared.socks5_proxy)
                .await
                .map_err(|e| format!("failed resolving clearnet URL {}: {e}", parsed.beacon_url))?;
            let alias = my_alias_hint(shared);
            shared
                .outbound_queue
                .lock()
                .map_err(|_| "queue lock".to_string())?
                .push_back(OutboundWorkItem::Intro {
                    petname: contact_key.clone(),
                    invite_uri: beacon.invite_uri,
                    sender_alias: alias,
                });
        }

        shared
            .outbound_queue
            .lock()
            .map_err(|_| "queue lock".to_string())?
            .push_back(OutboundWorkItem::DeferredChunks {
                to_petname: contact_key.clone(),
                msg_id,
                merkle_root,
                flags,
                slices,
            });
        return Ok((msg_id, total_chunks, contact_key));
    }

    let petname = target.trim().to_string();
    let active_in_vault = {
        let v = shared.vault.lock().map_err(|_| "vault lock".to_string())?;
        if let Some(contact) = v.get_contact(&petname) {
            if matches!(contact.state, ContactState::PendingIntro(_)) {
                return Err(format!(
                    "contact '{petname}' still awaiting intro handshake"
                ));
            }
            true
        } else {
            false
        }
    };

    if active_in_vault {
        push_immediate_chunks(shared, &petname, msg_id, merkle_root, flags, slices)?;
        return Ok((msg_id, total_chunks, petname));
    }

    if has_pending_intro_for(shared, &petname) {
        shared
            .outbound_queue
            .lock()
            .map_err(|_| "queue lock".to_string())?
            .push_back(OutboundWorkItem::DeferredChunks {
                to_petname: petname.clone(),
                msg_id,
                merkle_root,
                flags,
                slices,
            });
        return Ok((msg_id, total_chunks, petname));
    }

    Err(format!("unknown contact '{petname}'"))
}

fn push_immediate_chunks(
    shared: &Arc<RuntimeShared>,
    to_petname: &str,
    msg_id: [u8; 16],
    merkle_root: [u8; 32],
    flags: u8,
    slices: Vec<Vec<u8>>,
) -> Result<(), String> {
    let total_chunks = slices.len() as u16;
    let mut q = shared
        .outbound_queue
        .lock()
        .map_err(|_| "queue lock".to_string())?;
    for (idx, slice) in slices.into_iter().enumerate() {
        q.push_back(OutboundWorkItem::Chunk {
            to_petname: to_petname.to_string(),
            msg_id,
            chunk_idx: idx as u16,
            total_chunks,
            flags,
            merkle_root,
            payload_slice: slice,
        });
    }
    Ok(())
}

fn has_pending_intro_for(shared: &Arc<RuntimeShared>, petname: &str) -> bool {
    shared
        .outbound_queue
        .lock()
        .map(|q| {
            q.iter().any(|item| match item {
                OutboundWorkItem::Intro { petname: p, .. } => p == petname,
                _ => false,
            })
        })
        .unwrap_or(false)
}

fn my_alias_hint(shared: &Arc<RuntimeShared>) -> String {
    shared
        .vault
        .lock()
        .ok()
        .and_then(|v| v.handle_beacon().map(|b| b.handle.clone()))
        .unwrap_or_else(|| "desktop".to_string())
}

struct OutboundChunkSpec<'a> {
    to_petname: &'a str,
    msg_id: [u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    merkle_root: [u8; 32],
    payload_slice: &'a [u8],
}

fn resolve_chunk_for_outbound(
    shared: &Arc<RuntimeShared>,
    write_epoch: u64,
    num_slots: usize,
    spec: OutboundChunkSpec<'_>,
) -> Option<Vec<(VdpfKey, VdpfKey)>> {
    let prepared = {
        let mut v = shared.vault.lock().ok()?;
        let contact = v
            .contacts_mut()
            .iter_mut()
            .find(|c| c.petname == spec.to_petname)?;
        match &mut contact.state {
            ContactState::Active(ratchet) => {
                let next_dh = ratchet.ensure_staged_dh_pub();
                let mat = ratchet.derive_send_for_epoch(write_epoch, num_slots).ok()?;
                let purb = seal_purb_chunk(
                    &mat.purb_key,
                    &mat.dv_mac_key,
                    spec.msg_id,
                    spec.chunk_idx,
                    spec.total_chunks,
                    spec.flags,
                    next_dh,
                    spec.merkle_root,
                    spec.payload_slice,
                )
                .ok()?;
                let _ = v.commit_index();
                Some((mat.slot_primary, mat.slot_secondary, purb))
            }
            ContactState::PendingIntro(_) => None,
        }
    };

    let (slot0, slot1, purb) = prepared?;
    let mut shares = Vec::with_capacity(shared.quorum_pairs.len());
    for pair_idx in 0..shared.quorum_pairs.len() {
        let slot = if pair_idx == 0 { slot0 } else { slot1 };
        shares.push(VdpfKey::generate_write(slot, shared.domain_bits, &purb).ok()?);
    }
    Some(shares)
}

async fn run_outbound_tick(shared: &Arc<RuntimeShared>, write_epoch: u64) {
    let num_slots = 1usize << shared.domain_bits;
    let work = shared
        .outbound_queue
        .lock()
        .ok()
        .and_then(|mut q| q.pop_front());

    let mut per_pair_shares: Vec<(VdpfKey, VdpfKey)> =
        Vec::with_capacity(shared.quorum_pairs.len());
    let mut is_real = false;

    if let Some(item) = work {
        match item {
            OutboundWorkItem::Intro {
                petname,
                invite_uri,
                sender_alias,
            } => {
                if let Ok(accepted) = BilateralRatchet::accept_invite_with_alias(
                    &invite_uri,
                    write_epoch,
                    num_slots,
                    &sender_alias,
                ) {
                    if let Ok(mut v) = shared.vault.lock() {
                        let _ = v.upsert_contact(VaultContact {
                            petname,
                            state: ContactState::Active(accepted.ratchet),
                            quorum_hints: accepted.quorum_hints,
                            created_epoch: write_epoch,
                            last_sync_epoch: write_epoch,
                        });
                    }
                    let mut all_ok = true;
                    for pair_idx in 0..shared.quorum_pairs.len() {
                        let slot = if pair_idx == 0 {
                            accepted.intro_slot_primary
                        } else {
                            accepted.intro_slot_secondary
                        };
                        match VdpfKey::generate_write(
                            slot,
                            shared.domain_bits,
                            &accepted.intro_purb,
                        ) {
                            Ok(pair) => per_pair_shares.push(pair),
                            Err(_) => {
                                all_ok = false;
                                break;
                            }
                        }
                    }
                    is_real = all_ok && !per_pair_shares.is_empty();
                }
            }
            OutboundWorkItem::DeferredChunks {
                to_petname,
                msg_id,
                merkle_root,
                flags,
                slices,
            } => {
                let total_chunks = slices.len() as u16;
                let mut iter = slices.into_iter().enumerate();
                if let Some((idx0, slice0)) = iter.next() {
                    let remaining: Vec<OutboundWorkItem> = iter
                        .map(|(idx, slice)| OutboundWorkItem::Chunk {
                            to_petname: to_petname.clone(),
                            msg_id,
                            chunk_idx: idx as u16,
                            total_chunks,
                            flags,
                            merkle_root,
                            payload_slice: slice,
                        })
                        .collect();
                    if !remaining.is_empty() {
                        if let Ok(mut q) = shared.outbound_queue.lock() {
                            for rem in remaining.into_iter().rev() {
                                q.push_front(rem);
                            }
                        }
                    }
                    if let Some(shares) = resolve_chunk_for_outbound(
                        shared,
                        write_epoch,
                        num_slots,
                        OutboundChunkSpec {
                            to_petname: &to_petname,
                            msg_id,
                            chunk_idx: idx0 as u16,
                            total_chunks,
                            flags,
                            merkle_root,
                            payload_slice: &slice0,
                        },
                    ) {
                        per_pair_shares = shares;
                        is_real = true;
                    }
                }
            }
            OutboundWorkItem::Chunk {
                to_petname,
                msg_id,
                chunk_idx,
                total_chunks,
                flags,
                merkle_root,
                payload_slice,
            } => {
                if let Some(shares) = resolve_chunk_for_outbound(
                    shared,
                    write_epoch,
                    num_slots,
                    OutboundChunkSpec {
                        to_petname: &to_petname,
                        msg_id,
                        chunk_idx,
                        total_chunks,
                        flags,
                        merkle_root,
                        payload_slice: &payload_slice,
                    },
                ) {
                    per_pair_shares = shares;
                    is_real = true;
                }
            }
        }
    }

    if !is_real {
        per_pair_shares.clear();
        for _ in 0..shared.quorum_pairs.len() {
            if let Ok(chaff) = VdpfKey::generate_chaff(shared.domain_bits) {
                per_pair_shares.push(chaff);
            }
        }
    }

    if let Ok(mut c) = shared.counters.lock() {
        if is_real {
            c.real_ticks += 1;
        } else {
            c.chaff_ticks += 1;
        }
    }

    for (pair_cfg, (k0, k1)) in shared.quorum_pairs.iter().zip(per_pair_shares) {
        let mut write_id = [0u8; 16];
        OsRng.fill_bytes(&mut write_id);

        let _ = quorum_rpc_exchange(
            &pair_cfg.peer0_addr,
            &QuorumWireMessage::SubmitWrite {
                epoch: write_epoch,
                write_id,
                key: k0,
            },
            CLIENT_WRITE_REQ_FRAME,
            shared.socks5_proxy,
            None,
        )
        .await;

        let _ = quorum_rpc_exchange(
            &pair_cfg.peer1_addr,
            &QuorumWireMessage::SubmitWrite {
                epoch: write_epoch,
                write_id,
                key: k1,
            },
            CLIENT_WRITE_REQ_FRAME,
            shared.socks5_proxy,
            None,
        )
        .await;
    }
}

async fn run_inbound_pir_tick(shared: &Arc<RuntimeShared>, candidate_epoch: u64) {
    if candidate_epoch == 0 {
        return;
    }
    let num_slots = 1usize << shared.domain_bits;
    let epochs_to_query: Vec<u64> = {
        let last = *shared.last_scanned_epoch.lock().unwrap();
        match last {
            Some(prev) if candidate_epoch > prev => {
                let start = (prev + 1).max(candidate_epoch.saturating_sub(30));
                (start..=candidate_epoch).collect()
            }
            Some(_) => return,
            None => vec![candidate_epoch],
        }
    };

    for ep in epochs_to_query {
        let mut slot_targets: Vec<usize> = Vec::new();
        if let Ok(mut v) = shared.vault.lock() {
            for contact in v.contacts_mut().iter_mut() {
                match &mut contact.state {
                    ContactState::PendingIntro(pending) => {
                        if let Ok(intro_mat) =
                            derive_intro_slot_material(&pending.intro_seed, ep, num_slots)
                        {
                            slot_targets.push(intro_mat.slot_primary);
                            slot_targets.push(intro_mat.slot_secondary);
                        }
                    }
                    ContactState::Active(ratchet) => {
                        if let Ok(mats) = ratchet.peek_recv_for_epoch(ep, ep, num_slots) {
                            if let Some(first) = mats.first() {
                                slot_targets.push(first.slot_primary);
                                slot_targets.push(first.slot_secondary);
                            }
                        }
                    }
                }
            }
            if let Some(beacon) = v.handle_beacon() {
                if let Ok(intro_mat) =
                    derive_intro_slot_material(&beacon.pending.intro_seed, ep, num_slots)
                {
                    slot_targets.extend_from_slice(&intro_mat.slots);
                }
            }
        }
        slot_targets.sort_unstable();
        slot_targets.dedup();

        let batch_count = slot_targets.len().div_ceil(FIXED_PIR_BATCH_SIZE).max(1);
        let mut recovered_slots: BTreeMap<usize, Vec<[u8; PURB_LEN]>> = BTreeMap::new();
        let mut epoch_was_sealed = false;
        let mut latest_sealed_seen = 0u64;

        for pair_cfg in &shared.quorum_pairs {
            for batch_idx in 0..batch_count {
                let mut q0_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
                let mut q1_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
                let mut mask_slot_map = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);

                for offset in 0..FIXED_PIR_BATCH_SIZE {
                    let pos = batch_idx * FIXED_PIR_BATCH_SIZE + offset;
                    if let Some(&slot) = slot_targets.get(pos) {
                        let Ok((m0, m1)) = PirQueryPair::generate(slot, num_slots) else {
                            return;
                        };
                        q0_batch.push(m0);
                        q1_batch.push(m1);
                        mask_slot_map.push(Some(slot));
                    } else {
                        let Ok((m0, m1)) = PirQueryPair::generate_chaff(num_slots) else {
                            return;
                        };
                        q0_batch.push(m0);
                        q1_batch.push(m1);
                        mask_slot_map.push(None);
                    }
                }

                let r0_opt =
                    query_single_peer(&pair_cfg.peer0_addr, ep, q0_batch, shared.socks5_proxy)
                        .await;
                let r1_opt =
                    query_single_peer(&pair_cfg.peer1_addr, ep, q1_batch, shared.socks5_proxy)
                        .await;

                if let (Some((s0, lat0, resp0)), Some((s1, lat1, resp1))) = (r0_opt, r1_opt) {
                    latest_sealed_seen = latest_sealed_seen.max(lat0).max(lat1);
                    if s0
                        && s1
                        && resp0.len() == FIXED_PIR_BATCH_SIZE
                        && resp1.len() == FIXED_PIR_BATCH_SIZE
                    {
                        epoch_was_sealed = true;
                        for (idx, maybe_slot) in mask_slot_map.iter().enumerate() {
                            if let Some(slot_num) = maybe_slot {
                                if let (Ok(a), Ok(b)) = (
                                    <&[u8; PURB_LEN]>::try_from(resp0[idx].as_slice()),
                                    <&[u8; PURB_LEN]>::try_from(resp1[idx].as_slice()),
                                ) {
                                    let combined = recombine_pir(a, b);
                                    if combined != [0u8; PURB_LEN] {
                                        let entry = recovered_slots.entry(*slot_num).or_default();
                                        if !entry.contains(&combined) {
                                            entry.push(combined);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if latest_sealed_seen > 0 {
            if let Ok(mut c) = shared.counters.lock() {
                c.last_sealed_epoch = latest_sealed_seen;
            }
        }
        if !epoch_was_sealed {
            if ep < latest_sealed_seen {
                *shared.last_scanned_epoch.lock().unwrap() = Some(ep);
                continue;
            }
            let mut last_g = shared.last_scanned_epoch.lock().unwrap();
            if last_g.is_none() && latest_sealed_seen > 0 {
                *last_g = Some(latest_sealed_seen.saturating_sub(2));
            }
            break;
        }
        *shared.last_scanned_epoch.lock().unwrap() = Some(ep);

        if !recovered_slots.is_empty() {
            process_recovered_epoch_slots(shared, ep, num_slots, &recovered_slots);
        }
    }
}

async fn query_single_peer(
    addr: &str,
    epoch: u64,
    masks: Vec<Vec<u8>>,
    socks5: Option<SocketAddr>,
) -> Option<(bool, u64, Vec<Vec<u8>>)> {
    let resp = quorum_rpc_exchange(
        addr,
        &QuorumWireMessage::QueryPirBatch { epoch, masks },
        CLIENT_PIR_REQ_FRAME,
        socks5,
        None,
    )
    .await
    .ok()?;
    match resp {
        QuorumWireMessage::PirBatchResponse {
            sealed,
            latest_sealed_epoch,
            responses,
            ..
        } => Some((sealed, latest_sealed_epoch, responses)),
        _ => None,
    }
}

fn process_recovered_epoch_slots(
    shared: &Arc<RuntimeShared>,
    epoch: u64,
    num_slots: usize,
    recovered_slots: &BTreeMap<usize, Vec<[u8; PURB_LEN]>>,
) {
    let mut completed_messages: Vec<(String, [u8; 16], bool, SanitizedEnvelope)> = Vec::new();
    let Ok(mut v) = shared.vault.lock() else {
        return;
    };
    let mut vault_dirty = false;

    for contact in v.contacts_mut().iter_mut() {
        let petname = contact.petname.clone();
        match &mut contact.state {
            ContactState::PendingIntro(pending) => {
                if let Ok(intro_mat) =
                    derive_intro_slot_material(&pending.intro_seed, epoch, num_slots)
                {
                    'intro_loop: for candidate_slot in
                        [intro_mat.slot_primary, intro_mat.slot_secondary]
                    {
                        if let Some(purbs) = recovered_slots.get(&candidate_slot) {
                            for purb in purbs {
                                if let Ok(ratchet) =
                                    pending.complete_from_intro_purb(purb, epoch, num_slots)
                                {
                                    contact.state = ContactState::Active(ratchet);
                                    contact.last_sync_epoch = epoch;
                                    vault_dirty = true;
                                    break 'intro_loop;
                                }
                            }
                        }
                    }
                }
            }
            ContactState::Active(ratchet) => {
                if let Ok(candidates) = ratchet.peek_recv_for_epoch(epoch, epoch, num_slots) {
                    if let Some(first) = candidates.first() {
                        let slot_list = [first.slot_primary, first.slot_secondary];
                        'slot_loop: for s_idx in slot_list {
                            if let Some(purbs) = recovered_slots.get(&s_idx) {
                                for purb in purbs {
                                    for cand in &candidates {
                                        if let Ok(chunk) =
                                            open_purb_chunk(purb, &cand.purb_key, &cand.dv_mac_key)
                                        {
                                            let next_dh = chunk.next_dh_pub;
                                            let used_staged = cand.used_staged_dh;
                                            let mut asm = shared.assembler.lock().unwrap();
                                            if let Ok(Some(full)) = asm.push_chunk(chunk) {
                                                if let Ok(env) =
                                                    postcard::from_bytes::<SanitizedEnvelope>(
                                                        &full.payload,
                                                    )
                                                {
                                                    let burn = (full.flags & FLAG_BURN_AFTER_READ)
                                                        != 0
                                                        || env.burn_after_read;
                                                    completed_messages.push((
                                                        petname.clone(),
                                                        full.msg_id,
                                                        burn,
                                                        env,
                                                    ));
                                                }
                                            }
                                            ratchet.mark_recv_consumed(
                                                epoch,
                                                used_staged,
                                                Some(next_dh),
                                            );
                                            contact.last_sync_epoch = epoch;
                                            vault_dirty = true;
                                            break 'slot_loop;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for (petname, msg_id, burn, env) in completed_messages {
        let _ = v.store_message(NewVaultMessage {
            id: msg_id,
            petname,
            direction: MessageDirection::Inbound,
            epoch_utc: env.coarse_epoch_utc,
            burn_after_read: burn,
            ttl_expiry_epoch: None,
            body: VaultMessageBody {
                subject: env.subject,
                body_text: env.body_text,
                attachments: env
                    .attachments
                    .into_iter()
                    .map(|a| VaultAttachment {
                        filename: a.filename,
                        content_type: a.content_type,
                        data: a.data,
                    })
                    .collect(),
            },
        });
        vault_dirty = false;
    }

    if let Some(beacon) = v.handle_beacon().cloned() {
        if let Ok(intro_mat) =
            derive_intro_slot_material(&beacon.pending.intro_seed, epoch, num_slots)
        {
            let mut new_contacts = Vec::new();
            let mut seen_purbs: Vec<[u8; PURB_LEN]> = Vec::new();
            for candidate_slot in intro_mat.slots {
                if let Some(purbs) = recovered_slots.get(&candidate_slot) {
                    for purb in purbs {
                        if seen_purbs.iter().any(|p| p == purb) {
                            continue;
                        }
                        if let Ok((ratchet, maybe_alias)) = beacon
                            .pending
                            .complete_from_intro_purb_with_alias(purb, epoch, num_slots)
                        {
                            seen_purbs.push(*purb);
                            let base_name = maybe_alias.unwrap_or_else(|| "clearnet".to_string());
                            let short = hex_encode(&blake3::hash(purb).as_bytes()[..2]);
                            let contact_name = if v.get_contact(&base_name).is_none()
                                && !new_contacts
                                    .iter()
                                    .any(|c: &VaultContact| c.petname == base_name)
                            {
                                base_name
                            } else {
                                format!("{base_name}-{short}")
                            };
                            new_contacts.push(VaultContact {
                                petname: contact_name,
                                state: ContactState::Active(ratchet),
                                quorum_hints: beacon.pending.quorum_hints.clone(),
                                created_epoch: epoch,
                                last_sync_epoch: epoch,
                            });
                        }
                    }
                }
            }
            for c in new_contacts {
                let _ = v.upsert_contact(c);
                vault_dirty = false;
            }
        }
    }

    if vault_dirty {
        let _ = v.commit_index();
    }
}

/// Returns Ok(()) on acceptance or Err(suggested_next_epoch) if a peer already sealed this epoch.
async fn submit_purb_across_quorums_checked(
    pairs: &[(String, String)],
    domain_bits: u8,
    epoch: u64,
    slot_primary: usize,
    slot_secondary: usize,
    purb: &[u8; PURB_LEN],
    socks5: Option<SocketAddr>,
) -> Result<(), u64> {
    for (idx, (p0, p1)) in pairs.iter().enumerate() {
        let slot = if idx == 0 {
            slot_primary
        } else {
            slot_secondary
        };
        let (k0, k1) = VdpfKey::generate_write(slot, domain_bits, purb).map_err(|_| epoch + 1)?;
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
        .map_err(|_| epoch + 1)?;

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
        .map_err(|_| epoch + 1)?;

        match (r0, r1) {
            (
                QuorumWireMessage::WriteAck { accepted: true, .. },
                QuorumWireMessage::WriteAck { accepted: true, .. },
            ) => {}
            (
                QuorumWireMessage::WriteAck {
                    latest_sealed_epoch: l0,
                    ..
                },
                QuorumWireMessage::WriteAck {
                    latest_sealed_epoch: l1,
                    ..
                },
            ) => {
                return Err(l0.max(l1).max(epoch) + 1);
            }
            _ => return Err(epoch + 1),
        }
    }
    Ok(())
}
