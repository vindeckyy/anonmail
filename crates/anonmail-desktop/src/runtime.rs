use crate::rpc::{
    hex_decode_16, hex_encode, ApprovedContactDto, ContactDto, OverviewDto, QuarantinedIntroDto,
};
use anonmail_airlock::{
    ensure_loopback,
    imap_local::{
        ImapAirlockConfig, ImapAirlockServer, ImapMailboxBackend, ImapMessageSummary,
        ImapStoredMessage,
    },
    sanitizer::{sanitize_alias, sanitize_petname, SanitizedAttachment, SanitizedEnvelope},
    smtp_local::{SmtpAirlockConfig, SmtpAirlockServer},
};
use anonmail_crypto::{
    pir::{recombine_pir, PirQueryPair},
    pq_ratchet::{
        derive_intro_slot_material, intro_replay_key, BilateralRatchet, PendingContactInvite,
        INTRO_BUCKET_SIZE, MAX_SKIP_EPOCHS,
    },
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler,
        DEFAULT_ASSEMBLY_TTL_EPOCHS, DEFAULT_MAX_BUFFERED_BYTES, DEFAULT_MAX_PENDING_MESSAGES,
        FLAG_BURN_AFTER_READ,
    },
    vdpf::VdpfKey,
    DEFAULT_DOMAIN_BITS, PURB_LEN,
};
use anonmail_daemon::{
    clearnet::{
        build_clearnet_beacon, derive_beacon_pq_fingerprint, derive_pair_slot,
        fetch_clearnet_beacon_with_options, parse_clearnet_recipient, quorum_rpc_exchange,
        split_purb_xor_shares, ClearnetGatewayConfig, ClearnetGatewayServer, PinnedQuorumPair,
    },
    engine::{QuorumPairConfig, DEFAULT_EPOCH_MS, MAX_QUARANTINED_INTROS},
    quorum_server::{
        current_unix_ms, epoch_from_unix_ms, QuorumPeerHandle, QuorumPeerServer, QuorumWireMessage,
        FIXED_PIR_BATCH_SIZE,
    },
    wire::{
        client_pir_req_frame, format_pinned_endpoint, parse_pinned_endpoint, Socks5Isolation,
        CLIENT_WRITE_REQ_FRAME,
    },
};
use anonmail_vault::{
    ContactState, DeniableVault, HandleBeaconRecord, MessageDirection, MessageUpdate,
    NewVaultMessage, SentMessageInput, VaultAttachment, VaultContact, VaultMessageBody,
};
use rand_core::{OsRng, RngCore};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{mpsc, watch, Mutex},
    task::JoinHandle,
};
use zeroize::Zeroizing;

pub const COLLOCATED_QUORUM_WARNING: &str =
    "Security warning: Quorum Peer 0 and Peer 1 are collocated on the same host or process. \
     A single host compromise exposes both VDPF/PIR shares and removes 2-server metadata privacy. \
     Configure independent remote quorum peer hosts for production use.";

const MAX_SEEN_INTRO_KEYS: usize = 256;

#[derive(Clone, Debug)]
pub struct NetworkRuntimeConfig {
    pub handle: String,
    pub http_bind: Option<SocketAddr>,
    pub public_url: String,
    pub public_quorum_urls: Vec<String>,
    pub smtp_bind: Option<SocketAddr>,
    pub imap_bind: Option<SocketAddr>,
    pub socks5_proxy: Option<SocketAddr>,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub quorum_pairs: Vec<QuorumPairConfig>,
    pub persist_beacon: bool,
    pub pir_batches_per_epoch: usize,
}

impl Default for NetworkRuntimeConfig {
    fn default() -> Self {
        Self {
            handle: "desktop".to_string(),
            http_bind: None,
            public_url: String::new(),
            public_quorum_urls: Vec::new(),
            smtp_bind: None,
            imap_bind: None,
            socks5_proxy: None,
            epoch_ms: DEFAULT_EPOCH_MS,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs: Vec::new(),
            persist_beacon: false,
            pir_batches_per_epoch: 2,
        }
    }
}

fn extract_endpoint_host(endpoint: &str) -> String {
    let clean = parse_pinned_endpoint(endpoint)
        .map(|(addr, _)| addr)
        .unwrap_or_else(|_| endpoint.trim().to_string());
    let without_scheme = clean
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&clean);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest).to_ascii_lowercase()
    } else if let Some((host, _port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            authority.to_ascii_lowercase()
        } else {
            host.to_ascii_lowercase()
        }
    } else {
        authority.to_ascii_lowercase()
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

pub fn is_quorum_pair_collocated(pair: &QuorumPairConfig) -> bool {
    let h0 = extract_endpoint_host(&pair.peer0_addr);
    let h1 = extract_endpoint_host(&pair.peer1_addr);
    if h0.is_empty() || h1.is_empty() {
        return false;
    }
    if is_loopback_host(&h0) && is_loopback_host(&h1) {
        return true;
    }
    h0 == h1
}

pub fn has_collocated_quorum(pairs: &[QuorumPairConfig], embedded_local: bool) -> bool {
    embedded_local || pairs.iter().any(is_quorum_pair_collocated)
}

#[derive(Clone)]
enum OutboundWorkItem {
    Intro {
        petname: String,
        invite_uri: String,
        sender_alias: String,
        auth_token: Option<Zeroizing<[u8; 32]>>,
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

struct QuarantinedIntroEntry {
    intro_id: [u8; 16],
    replay_key: [u8; 32],
    sender_alias: String,
    ratchet: BilateralRatchet,
    quorum_hints: Vec<String>,
    received_epoch: u64,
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
    live_beacon: StdMutex<Option<HandleBeaconRecord>>,
    quarantined_intros: StdMutex<VecDeque<QuarantinedIntroEntry>>,
    seen_intro_keys: StdMutex<VecDeque<[u8; 32]>>,
    self_loopback_intro_keys: StdMutex<HashSet<[u8; 32]>>,
    pub own_beacon_url: StdMutex<Option<String>>,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub quorum_pairs: Vec<QuorumPairConfig>,
    pub socks5_proxy: Option<SocketAddr>,
    pub pir_batches_per_epoch: usize,
    // (epoch, slots already polled) for the round-robin pass in progress.
    rr_state: StdMutex<Option<(u64, usize)>>,
}

impl RuntimeShared {
    pub fn my_alias_hint(&self) -> String {
        if let Ok(g) = self.live_beacon.lock() {
            if let Some(ref b) = *g {
                return b.handle.clone();
            }
        }
        self.vault
            .lock()
            .ok()
            .and_then(|v| v.handle_beacon().map(|b| b.handle.clone()))
            .unwrap_or_else(|| "desktop".to_string())
    }
}

fn uid_from_msg_id(id: &[u8; 16]) -> u32 {
    (u32::from_le_bytes(id[0..4].try_into().unwrap()) & 0x7FFF_FFFF) | 1
}

struct VaultImapAdapter {
    shared: Arc<RuntimeShared>,
}

impl ImapMailboxBackend for VaultImapAdapter {
    fn epoch_duration_ms(&self) -> u64 {
        self.shared.epoch_ms
    }

    fn list_summaries(&self) -> Result<Vec<ImapMessageSummary>, String> {
        let v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        Ok(v.list_messages()
            .iter()
            .map(|meta| ImapMessageSummary {
                uid: uid_from_msg_id(&meta.id),
                petname: meta.petname.clone(),
                subject: meta.subject_preview.clone(),
                coarse_epoch_utc: meta.epoch_utc,
                burn_after_read: meta.burn_after_read,
                seen: meta.read,
            })
            .collect())
    }

    fn get_message(&self, uid: u32) -> Result<Option<ImapStoredMessage>, String> {
        let mut v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let maybe_id = v
            .list_messages()
            .iter()
            .find(|m| uid_from_msg_id(&m.id) == uid)
            .map(|m| m.id);
        let Some(msg_id) = maybe_id else {
            return Ok(None);
        };
        let (meta, body) = v.peek_message(&msg_id).map_err(|e| e.to_string())?;
        Ok(Some(ImapStoredMessage {
            uid,
            petname: meta.petname.clone(),
            envelope: SanitizedEnvelope {
                subject: body.subject.clone(),
                body_text: body.body_text.clone(),
                attachments: body
                    .attachments
                    .iter()
                    .map(|a| SanitizedAttachment {
                        filename: a.filename.clone(),
                        content_type: a.content_type.clone(),
                        data: a.data.clone(),
                        sanitized: true,
                    })
                    .collect(),
                coarse_epoch_utc: meta.epoch_utc,
                burn_after_read: meta.burn_after_read,
            },
            seen: meta.read,
        }))
    }

    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String> {
        let mut v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let ids: Vec<[u8; 16]> = v.list_messages().iter().map(|m| m.id).collect();
        let mut out = Vec::with_capacity(ids.len());
        for msg_id in ids {
            if let Ok((meta, body)) = v.peek_message(&msg_id) {
                out.push(ImapStoredMessage {
                    uid: uid_from_msg_id(&meta.id),
                    petname: meta.petname.clone(),
                    envelope: SanitizedEnvelope {
                        subject: body.subject.clone(),
                        body_text: body.body_text.clone(),
                        attachments: body
                            .attachments
                            .iter()
                            .map(|a| SanitizedAttachment {
                                filename: a.filename.clone(),
                                content_type: a.content_type.clone(),
                                data: a.data.clone(),
                                sanitized: true,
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

    fn mark_seen(&self, uids: &[u32]) -> Result<(), String> {
        let mut v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let ids: Vec<[u8; 16]> = v
            .list_messages()
            .iter()
            .filter_map(|m| {
                if uids.contains(&uid_from_msg_id(&m.id)) {
                    Some(m.id)
                } else {
                    None
                }
            })
            .collect();
        v.update_messages(
            &ids,
            &MessageUpdate {
                read: Some(true),
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn mark_unseen(&self, uids: &[u32]) -> Result<(), String> {
        let mut v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let ids: Vec<[u8; 16]> = v
            .list_messages()
            .iter()
            .filter_map(|m| {
                if uids.contains(&uid_from_msg_id(&m.id)) {
                    Some(m.id)
                } else {
                    None
                }
            })
            .collect();
        v.update_messages(
            &ids,
            &MessageUpdate {
                read: Some(false),
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;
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
                if uids.contains(&uid_from_msg_id(&m.id)) {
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
    pub quorum_collocated: bool,
    pub clearnet_url: Option<String>,
    pub email_alias: Option<String>,
    pub beacon_url: Option<String>,
    pub pq_fingerprint: Option<String>,
    pub smtp_addr: Option<String>,
    pub smtp_auth_token: Option<Zeroizing<String>>,
    pub imap_addr: Option<String>,
    pub imap_auth_token: Option<Zeroizing<String>>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DesktopDaemonRuntime {
    /// Starts the optional embedded Quorum Pair, opt-in Clearnet gateway, opt-in loopback airlocks, and epoch loop.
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

        let embedded_local = config.quorum_pairs.is_empty();
        let (resolved_pairs, hosted_quorum) = if embedded_local {
            let p1 = QuorumPeerServer::bind_with_seal_addr(
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
                1,
                String::new(),
                None,
                epoch_ms,
                domain_bits,
                32,
            )
            .await
            .map_err(|e| format!("failed binding embedded quorum peer 1: {e}"))?;

            let p0 = QuorumPeerServer::bind_with_seal_addr(
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
                0,
                p1.seal_local_addr().to_string(),
                Some(p1.transport_pub()),
                epoch_ms,
                domain_bits,
                32,
            )
            .await
            .map_err(|e| format!("failed binding embedded quorum peer 0: {e}"))?;

            p1.set_partner_peer(p0.seal_local_addr().to_string(), p0.transport_pub())
                .await
                .map_err(|e| format!("failed linking embedded quorum peers: {e}"))?;

            let p0_addr = p0.local_addr().to_string();
            let p0_pub = p0.transport_pub();
            let p1_addr = p1.local_addr().to_string();
            let p1_pub = p1.transport_pub();
            let p0_handle = p0.handle();

            let s1 = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = p1.run(false, s1).await;
            }));
            let s0 = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = p0.run(true, s0).await;
            }));

            (
                vec![QuorumPairConfig {
                    pair_id: "embedded-local".to_string(),
                    peer0_addr: p0_addr,
                    peer0_pubkey: p0_pub,
                    peer1_addr: p1_addr,
                    peer1_pubkey: p1_pub,
                }],
                Some(p0_handle),
            )
        } else {
            (config.quorum_pairs.clone(), None)
        };

        let quorum_collocated = has_collocated_quorum(&resolved_pairs, embedded_local);

        let (smtp_tx, smtp_rx) = mpsc::channel(64);
        let shared = Arc::new(RuntimeShared {
            vault: StdMutex::new(vault),
            outbound_queue: StdMutex::new(VecDeque::new()),
            counters: StdMutex::new(RuntimeCounters::default()),
            assembler: StdMutex::new(ChunkAssembler::with_limits(
                DEFAULT_MAX_PENDING_MESSAGES,
                DEFAULT_MAX_BUFFERED_BYTES,
                DEFAULT_ASSEMBLY_TTL_EPOCHS,
            )),
            last_scanned_epoch: StdMutex::new(None),
            live_beacon: StdMutex::new(None),
            quarantined_intros: StdMutex::new(VecDeque::new()),
            seen_intro_keys: StdMutex::new(VecDeque::new()),
            self_loopback_intro_keys: StdMutex::new(HashSet::new()),
            own_beacon_url: StdMutex::new(None),
            epoch_ms,
            domain_bits,
            quorum_pairs: resolved_pairs.clone(),
            socks5_proxy: config.socks5_proxy,
            pir_batches_per_epoch: config.pir_batches_per_epoch.max(1),
            rr_state: StdMutex::new(None),
        });

        let (smtp_addr, smtp_auth_token) = if let Some(addr) = config.smtp_bind {
            let smtp_cfg = SmtpAirlockConfig::generate_ephemeral();
            let tok = Zeroizing::new(smtp_cfg.auth_token.as_str().to_string());
            let ep_fn = Arc::new(move || epoch_from_unix_ms(current_unix_ms(), epoch_ms));
            let srv = SmtpAirlockServer::bind(addr, smtp_cfg, smtp_tx, ep_fn)
                .await
                .map_err(|e| format!("failed binding SMTP airlock: {e}"))?;
            let bound = srv.local_addr().to_string();
            let shut = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = srv.run(shut).await;
            }));
            (Some(bound), Some(tok))
        } else {
            (None, None)
        };

        let (imap_addr, imap_auth_token) = if let Some(addr) = config.imap_bind {
            let imap_cfg = ImapAirlockConfig::generate_ephemeral();
            let tok = Zeroizing::new(imap_cfg.auth_token.as_str().to_string());
            let adapter = Arc::new(VaultImapAdapter {
                shared: shared.clone(),
            });
            let srv = ImapAirlockServer::bind(addr, imap_cfg, adapter)
                .await
                .map_err(|e| format!("failed binding IMAP airlock: {e}"))?;
            let bound = srv.local_addr().to_string();
            let shut = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let _ = srv.run(shut).await;
            }));
            (Some(bound), Some(tok))
        } else {
            (None, None)
        };

        let (clearnet_url, email_alias, beacon_url, pq_fingerprint) = init_beacon_and_gateway(
            &shared,
            &config,
            &resolved_pairs,
            hosted_quorum,
            &shutdown_rx,
            &mut tasks,
        )
        .await?;

        if let Ok(mut own) = shared.own_beacon_url.lock() {
            *own = beacon_url.clone();
        }

        let tick_shared = shared.clone();
        let tick_shut = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            run_daemon_loop(tick_shared, smtp_rx, tick_shut).await;
        }));

        Ok(Self {
            shared,
            vault_path,
            config,
            quorum_collocated,
            clearnet_url,
            email_alias,
            beacon_url,
            pq_fingerprint,
            smtp_addr,
            smtp_auth_token,
            imap_addr,
            imap_auth_token,
            shutdown_tx,
            tasks,
        })
    }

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
        let qi = self
            .shared
            .quarantined_intros
            .lock()
            .map_err(|_| "quarantine lock poisoned".to_string())?;

        // Always emit partition-neutral label ("Unlocked Vault") to preserve plausible deniability.
        let active_partition = v.active_partition().neutral_display_label().to_string();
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
            quorum_collocated: self.quorum_collocated,
            quorum_collocation_warning: if self.quorum_collocated {
                Some(COLLOCATED_QUORUM_WARNING.to_string())
            } else {
                None
            },
            contact_count: v.contacts().len() + pending_extra,
            quarantined_intro_count: qi.len(),
            inbox_unread_count: counts.inbox_unread,
            clearnet_url: self.clearnet_url.clone(),
            email_alias: self.email_alias.clone(),
            beacon_url: self.beacon_url.clone(),
            pq_fingerprint: self.pq_fingerprint.clone(),
            smtp_addr: self.smtp_addr.clone(),
            smtp_auth_token: self
                .smtp_auth_token
                .as_ref()
                .map(|t| t.as_str().to_string()),
            imap_addr: self.imap_addr.clone(),
            imap_auth_token: self
                .imap_auth_token
                .as_ref()
                .map(|t| t.as_str().to_string()),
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

    pub fn list_quarantined_intros(&self) -> Result<Vec<QuarantinedIntroDto>, String> {
        let q = self
            .shared
            .quarantined_intros
            .lock()
            .map_err(|_| "quarantine lock poisoned".to_string())?;
        Ok(q.iter()
            .map(|e| QuarantinedIntroDto {
                intro_id_hex: hex_encode(&e.intro_id),
                sender_alias: e.sender_alias.clone(),
                fingerprint: e.ratchet.contact_fingerprint(),
                received_epoch: e.received_epoch,
            })
            .collect())
    }

    pub fn approve_quarantined_intro(
        &self,
        intro_id_hex: &str,
        override_petname: Option<&str>,
    ) -> Result<ApprovedContactDto, String> {
        let target_id = hex_decode_16(intro_id_hex)
            .ok_or_else(|| "invalid quarantined intro id hex".to_string())?;
        let entry = {
            let mut q = self
                .shared
                .quarantined_intros
                .lock()
                .map_err(|_| "quarantine lock poisoned".to_string())?;
            q.iter()
                .position(|e| e.intro_id == target_id)
                .and_then(|pos| q.remove(pos))
                .ok_or_else(|| "quarantined intro not found".to_string())?
        };

        let mut v = self
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let desired = override_petname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&entry.sender_alias);
        let petname = allocate_unique_contact_name(&v, desired, &entry.replay_key);
        let fingerprint = entry.ratchet.contact_fingerprint();
        v.upsert_contact(VaultContact {
            petname: petname.clone(),
            state: ContactState::Active(entry.ratchet),
            quorum_hints: entry.quorum_hints,
            created_epoch: entry.received_epoch,
            last_sync_epoch: entry.received_epoch,
        })
        .map_err(|e| e.to_string())?;
        Ok(ApprovedContactDto {
            petname,
            fingerprint,
        })
    }

    pub fn reject_quarantined_intro(&self, intro_id_hex: &str) -> Result<(), String> {
        let target_id = hex_decode_16(intro_id_hex)
            .ok_or_else(|| "invalid quarantined intro id hex".to_string())?;
        let mut q = self
            .shared
            .quarantined_intros
            .lock()
            .map_err(|_| "quarantine lock poisoned".to_string())?;
        if let Some(pos) = q.iter().position(|e| e.intro_id == target_id) {
            q.remove(pos);
            Ok(())
        } else {
            Err("quarantined intro not found".to_string())
        }
    }

    pub fn queue_intro(
        &self,
        petname: String,
        invite_uri: String,
        sender_alias: String,
        auth_token: Option<Zeroizing<[u8; 32]>>,
    ) {
        if let Ok(mut q) = self.shared.outbound_queue.lock() {
            q.push_back(OutboundWorkItem::Intro {
                petname,
                invite_uri,
                sender_alias,
                auth_token,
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

    /// Submits an end-to-end X25519 + ML-KEM-768 + VDPF drop targeting this runtime's active beacon.
    pub async fn send_loopback_demo_drop(
        &self,
        sender_alias: &str,
        subject: &str,
        body_text: &str,
        burn_after_read: bool,
    ) -> Result<(String, usize), String> {
        let beacon = {
            let live = self
                .shared
                .live_beacon
                .lock()
                .map_err(|_| "beacon lock poisoned".to_string())?
                .clone();
            match live {
                Some(b) => b,
                None => {
                    let v = self
                        .shared
                        .vault
                        .lock()
                        .map_err(|_| "vault lock poisoned".to_string())?;
                    v.handle_beacon()
                        .cloned()
                        .ok_or_else(|| "no active handle beacon in unlocked vault".to_string())?
                }
            }
        };
        if self.shared.quorum_pairs.is_empty() {
            return Err("no quorum pairs configured".to_string());
        }

        let pairs = self.shared.quorum_pairs.clone();
        let num_slots = 1usize << self.shared.domain_bits;
        let now_ms = current_unix_ms();
        let cur_ep = epoch_from_unix_ms(now_ms, self.shared.epoch_ms);
        let in_ep = (now_ms % (self.shared.epoch_ms as u128)) as u64;
        let margin_ms = (self.shared.epoch_ms / 5).clamp(50, 2_000);
        let mut intro_epoch = if in_ep.saturating_add(margin_ms) >= self.shared.epoch_ms {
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

        let intro_rk = intro_replay_key(
            &accepted.intro_purb,
            &beacon.pending.intro_seed,
            intro_epoch,
            num_slots,
        )
        .map_err(|e| format!("failed computing intro replay key: {e}"))?;
        if let Ok(mut allow) = self.shared.self_loopback_intro_keys.lock() {
            allow.insert(intro_rk);
        }

        if let Err(retry_epoch) = submit_intro_purb_across_quorums_checked(
            &pairs,
            self.shared.domain_bits,
            intro_epoch,
            &beacon.pending.intro_seed,
            accepted.intro_slot_primary,
            &accepted.intro_purb,
            self.shared.socks5_proxy,
        )
        .await
        {
            intro_epoch = retry_epoch;
            wait_until_epoch_writable(intro_epoch, self.shared.epoch_ms).await;
            accepted = BilateralRatchet::accept_invite_with_alias(
                &beacon.invite_uri,
                intro_epoch,
                num_slots,
                clean_alias,
            )
            .map_err(|e| format!("PQ encapsulation retry failed: {e}"))?;

            let retry_rk = intro_replay_key(
                &accepted.intro_purb,
                &beacon.pending.intro_seed,
                intro_epoch,
                num_slots,
            )
            .map_err(|e| format!("failed computing retry intro replay key: {e}"))?;
            if let Ok(mut allow) = self.shared.self_loopback_intro_keys.lock() {
                allow.insert(retry_rk);
            }

            submit_intro_purb_across_quorums_checked(
                &pairs,
                self.shared.domain_bits,
                intro_epoch,
                &beacon.pending.intro_seed,
                accepted.intro_slot_primary,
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
        let flags = if burn_after_read {
            FLAG_BURN_AFTER_READ
        } else {
            0
        };
        let (msg_id, merkle_root, slices) =
            plan_purb_chunks(&serialized, flags).map_err(|e| e.to_string())?;
        let total_chunks = slices.len() as u16;
        let next_dh = accepted.ratchet.ensure_staged_dh_pub();

        let mut next_send_ep = intro_epoch + 1;
        for (idx, slice) in slices.into_iter().enumerate() {
            let mut send_ep = next_send_ep;
            wait_until_epoch_writable(send_ep, self.shared.epoch_ms).await;

            let mat = accepted
                .ratchet
                .derive_send_for_epoch(send_ep, num_slots)
                .map_err(|e| e.to_string())?;
            let purb = seal_purb_chunk(
                &mat.purb_key,
                &mat.dv_mac_key,
                send_ep,
                msg_id,
                idx as u16,
                total_chunks,
                flags,
                next_dh,
                merkle_root,
                &slice,
            )
            .map_err(|e| e.to_string())?;

            if let Err(retry_ep) = submit_purb_across_quorums_checked(
                &pairs,
                self.shared.domain_bits,
                send_ep,
                mat.slot_primary,
                mat.slot_secondary,
                &purb,
                self.shared.socks5_proxy,
            )
            .await
            {
                send_ep = retry_ep.max(send_ep + 1);
                wait_until_epoch_writable(send_ep, self.shared.epoch_ms).await;
                let retry_mat = accepted
                    .ratchet
                    .derive_send_for_epoch(send_ep, num_slots)
                    .map_err(|e| e.to_string())?;
                let retry_purb = seal_purb_chunk(
                    &retry_mat.purb_key,
                    &retry_mat.dv_mac_key,
                    send_ep,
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
                    retry_mat.slot_primary,
                    retry_mat.slot_secondary,
                    &retry_purb,
                    self.shared.socks5_proxy,
                )
                .await
                .map_err(|_| "quorum peer rejected VDPF share for message chunk".to_string())?;
            }
            next_send_ep = send_ep + 1;
        }

        Ok((hex_encode(&msg_id), total_chunks as usize))
    }
}

async fn wait_until_epoch_writable(target_epoch: u64, epoch_ms: u64) {
    loop {
        let now_ms = current_unix_ms();
        let cur_ep = epoch_from_unix_ms(now_ms, epoch_ms);
        if target_epoch <= cur_ep.saturating_add(1) {
            return;
        }
        let elapsed_in_ep = (now_ms % (epoch_ms as u128)) as u64;
        let rem_ms = epoch_ms.saturating_sub(elapsed_in_ep);
        tokio::time::sleep(Duration::from_millis(rem_ms.clamp(10, 250))).await;
    }
}

async fn init_beacon_and_gateway(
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
    let clean_handle = sanitize_petname(&config.handle).unwrap_or_else(|| "desktop".to_string());
    let pair_hints: Vec<String> = resolved_pairs
        .iter()
        .map(|q| {
            format!(
                "{},{}",
                format_pinned_endpoint(&q.peer0_addr, &q.peer0_pubkey),
                format_pinned_endpoint(&q.peer1_addr, &q.peer1_pubkey)
            )
        })
        .collect();

    let Some(http_bind) = config.http_bind else {
        // Keep an ephemeral beacon strictly in RAM unless persist_beacon is true so unlocking writes zero bytes.
        let beacon_rec = {
            let mut v = shared
                .vault
                .lock()
                .map_err(|_| "vault lock poisoned".to_string())?;
            if let Some(existing) = v.handle_beacon().cloned() {
                existing
            } else {
                let (pending, uri) =
                    PendingContactInvite::generate(pair_hints).map_err(|e| e.to_string())?;
                let ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
                let rec = HandleBeaconRecord {
                    handle: clean_handle,
                    public_url: String::new(),
                    invite_uri: uri,
                    pending,
                    created_epoch: ep,
                };
                if config.persist_beacon {
                    v.set_handle_beacon(rec.clone())
                        .map_err(|e| e.to_string())?;
                }
                rec
            }
        };
        let fp = derive_beacon_pq_fingerprint(&beacon_rec.invite_uri);
        if let Ok(mut live) = shared.live_beacon.lock() {
            *live = Some(beacon_rec);
        }
        return Ok((None, None, None, Some(fp)));
    };

    let listener = tokio::net::TcpListener::bind(http_bind)
        .await
        .map_err(|e| format!("failed binding clearnet HTTP listener: {e}"))?;
    let gw_addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading clearnet listener address: {e}"))?;

    let resolved_public = if config.public_url.trim().is_empty() {
        format!("http://{gw_addr}/u/{clean_handle}")
    } else {
        config.public_url.trim().to_string()
    };

    let beacon_rec = {
        let mut v = shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        if let Some(mut existing) = v
            .handle_beacon()
            .filter(|b| b.handle == clean_handle)
            .cloned()
        {
            if config.persist_beacon && existing.public_url != resolved_public {
                existing.public_url = resolved_public.clone();
                v.set_handle_beacon(existing.clone())
                    .map_err(|e| e.to_string())?;
            }
            existing
        } else {
            let (pending, uri) =
                PendingContactInvite::generate(pair_hints).map_err(|e| e.to_string())?;
            let ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
            let rec = HandleBeaconRecord {
                handle: clean_handle.clone(),
                public_url: resolved_public.clone(),
                invite_uri: uri,
                pending,
                created_epoch: ep,
            };
            if config.persist_beacon {
                v.set_handle_beacon(rec.clone())
                    .map_err(|e| e.to_string())?;
            }
            rec
        }
    };

    let invite_uri = beacon_rec.invite_uri.clone();
    if let Ok(mut live) = shared.live_beacon.lock() {
        *live = Some(beacon_rec);
    }

    let beacon = build_clearnet_beacon(
        &clean_handle,
        &resolved_public,
        &invite_uri,
        config.public_quorum_urls.clone(),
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

    let quorum_endpoints: Vec<PinnedQuorumPair> = resolved_pairs
        .iter()
        .map(|q| PinnedQuorumPair {
            peer0_addr: q.peer0_addr.clone(),
            peer0_pubkey: q.peer0_pubkey,
            peer1_addr: q.peer1_addr.clone(),
            peer1_pubkey: q.peer1_pubkey,
        })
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

pub fn contact_fingerprint(state: &ContactState) -> String {
    match state {
        ContactState::Active(r) => r.contact_fingerprint(),
        ContactState::PendingIntro(p) => {
            let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-pending-intro-fp");
            hasher.update(&p.intro_seed);
            let digest = hasher.finalize();
            let b = digest.as_bytes();
            format!(
                "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
            )
        }
    }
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
    let flags = if env.burn_after_read {
        FLAG_BURN_AFTER_READ
    } else {
        0
    };
    let (msg_id, merkle_root, slices) =
        plan_purb_chunks(&serialized, flags).map_err(|e| e.to_string())?;
    let total_chunks = slices.len();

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
            let allow_loopback = shared
                .own_beacon_url
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .as_deref()
                == Some(parsed.beacon_url.as_str());
            let beacon = fetch_clearnet_beacon_with_options(
                &parsed.beacon_url,
                shared.socks5_proxy,
                allow_loopback,
            )
            .await
            .map_err(|e| format!("failed resolving clearnet URL {}: {e}", parsed.beacon_url))?;
            let alias = shared.my_alias_hint();
            shared
                .outbound_queue
                .lock()
                .map_err(|_| "queue lock".to_string())?
                .push_back(OutboundWorkItem::Intro {
                    petname: contact_key.clone(),
                    invite_uri: beacon.invite_uri,
                    sender_alias: alias,
                    auth_token: None,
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
                    write_epoch,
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
    let num_pairs = shared.quorum_pairs.len();
    let xor_shares = split_purb_xor_shares(&purb, num_pairs);
    let mut shares = Vec::with_capacity(num_pairs);
    for (pair_idx, purb_share) in xor_shares.iter().enumerate() {
        let slot = derive_pair_slot(slot0, slot1, pair_idx, write_epoch, num_slots);
        shares.push(VdpfKey::generate_write(slot, shared.domain_bits, purb_share).ok()?);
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
                auth_token,
            } => {
                let tok_ref = auth_token.as_deref();
                if let Ok(bundle) = PendingContactInvite::parse_invite_uri(&invite_uri) {
                    if let (Ok(intro_mat), Ok(accepted)) = (
                        derive_intro_slot_material(&bundle.intro_seed, write_epoch, num_slots),
                        BilateralRatchet::accept_invite_with_options(
                            &invite_uri,
                            write_epoch,
                            num_slots,
                            &sender_alias,
                            tok_ref,
                        ),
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
                        let idx0 = intro_mat
                            .slots
                            .iter()
                            .position(|&s| s == accepted.intro_slot_primary)
                            .unwrap_or(0);
                        let num_pairs = shared.quorum_pairs.len();
                        let xor_shares = split_purb_xor_shares(&accepted.intro_purb, num_pairs);
                        let mut all_ok = true;
                        for (pair_idx, purb_share) in xor_shares.iter().enumerate() {
                            let slot = intro_mat.slots[(idx0 + pair_idx) % INTRO_BUCKET_SIZE];
                            match VdpfKey::generate_write(slot, shared.domain_bits, purb_share) {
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

    for (pair_idx, (pair_cfg, (k0, k1))) in
        shared.quorum_pairs.iter().zip(per_pair_shares).enumerate()
    {
        let mut write_id = [0u8; 16];
        OsRng.fill_bytes(&mut write_id);

        let iso0 = Socks5Isolation {
            purpose: "write",
            pair_idx,
            peer_bit: 0,
        };
        let iso1 = Socks5Isolation {
            purpose: "write",
            pair_idx,
            peer_bit: 1,
        };
        let msg0 = QuorumWireMessage::SubmitWrite {
            epoch: write_epoch,
            write_id,
            key: k0,
        };
        let msg1 = QuorumWireMessage::SubmitWrite {
            epoch: write_epoch,
            write_id,
            key: k1,
        };

        let _ = tokio::join!(
            quorum_rpc_exchange(
                &pair_cfg.peer0_addr,
                &pair_cfg.peer0_pubkey,
                &msg0,
                CLIENT_WRITE_REQ_FRAME,
                shared.socks5_proxy,
                shared.socks5_proxy.map(|_| &iso0),
                None,
            ),
            quorum_rpc_exchange(
                &pair_cfg.peer1_addr,
                &pair_cfg.peer1_pubkey,
                &msg1,
                CLIENT_WRITE_REQ_FRAME,
                shared.socks5_proxy,
                shared.socks5_proxy.map(|_| &iso1),
                None,
            ),
        );
    }
}

async fn run_inbound_pir_tick(shared: &Arc<RuntimeShared>, candidate_epoch: u64) {
    if candidate_epoch == 0 {
        return;
    }
    let num_slots = 1usize << shared.domain_bits;
    let Ok(pir_req_frame) = client_pir_req_frame(shared.domain_bits) else {
        return;
    };
    if let Ok(mut asm) = shared.assembler.lock() {
        asm.evict_expired(candidate_epoch);
    }

    // Scan at most one epoch per tick with a fixed batch budget so wire volume never scales
    // with contact or pending-intro count (constant-rate metadata privacy).
    let target_ep = {
        let last = *shared.last_scanned_epoch.lock().unwrap();
        match last {
            Some(prev) if candidate_epoch > prev => {
                (prev + 1).max(candidate_epoch.saturating_sub(MAX_SKIP_EPOCHS))
            }
            Some(_) => return,
            None => candidate_epoch,
        }
    };
    let already_scanned = *shared.last_scanned_epoch.lock().unwrap() == Some(target_ep);
    if already_scanned {
        return;
    }
    let epochs_to_query: Vec<u64> = vec![target_ep];

    let num_pairs = shared.quorum_pairs.len();
    for ep in epochs_to_query {
        let mut targets_per_pair: Vec<Vec<usize>> = vec![Vec::new(); num_pairs];
        if let Ok(v) = shared.vault.lock() {
            for contact in v.contacts().iter() {
                match &contact.state {
                    ContactState::PendingIntro(pending) => {
                        if let Ok(intro_mat) =
                            derive_intro_slot_material(&pending.intro_seed, ep, num_slots)
                        {
                            for (p, slots) in targets_per_pair.iter_mut().enumerate() {
                                for idx0 in 0..INTRO_BUCKET_SIZE {
                                    slots.push(intro_mat.slots[(idx0 + p) % INTRO_BUCKET_SIZE]);
                                }
                            }
                        }
                    }
                    ContactState::Active(ratchet) => {
                        if let Ok(mats) =
                            ratchet.peek_recv_for_epoch(ep, candidate_epoch, num_slots)
                        {
                            for cand in &mats {
                                for (p, slots) in targets_per_pair.iter_mut().enumerate() {
                                    slots.push(derive_pair_slot(
                                        cand.slot_primary,
                                        cand.slot_secondary,
                                        p,
                                        ep,
                                        num_slots,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        let beacon_opt = shared
            .live_beacon
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| {
                shared
                    .vault
                    .lock()
                    .ok()
                    .and_then(|v| v.handle_beacon().cloned())
            });
        if let Some(beacon) = beacon_opt {
            if let Ok(intro_mat) =
                derive_intro_slot_material(&beacon.pending.intro_seed, ep, num_slots)
            {
                for slots in &mut targets_per_pair {
                    slots.extend_from_slice(&intro_mat.slots);
                }
            }
        }
        for slots in &mut targets_per_pair {
            slots.sort_unstable();
            slots.dedup();
        }

        let mut per_pair_slots: Vec<BTreeMap<usize, [u8; PURB_LEN]>> =
            vec![BTreeMap::new(); num_pairs];
        let mut pair_sealed = vec![false; num_pairs];
        let mut latest_sealed_seen = 0u64;

        for (pair_idx, pair_cfg) in shared.quorum_pairs.iter().enumerate() {
            let slot_targets = &targets_per_pair[pair_idx];
            let batch_count = shared.pir_batches_per_epoch;
            let budget_slots = batch_count * FIXED_PIR_BATCH_SIZE;
            let rr_start = {
                let state = shared.rr_state.lock().unwrap();
                match *state {
                    Some((ep, cursor)) if ep == target_ep && slot_targets.len() > budget_slots => {
                        cursor % slot_targets.len()
                    }
                    _ => 0,
                }
            };

            for batch_idx in 0..batch_count {
                let mut q0_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
                let mut q1_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
                let mut mask_slot_map = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);

                for offset in 0..FIXED_PIR_BATCH_SIZE {
                    let pos = batch_idx * FIXED_PIR_BATCH_SIZE + offset;
                    let slot_opt = if slot_targets.len() > budget_slots {
                        slot_targets.get((rr_start + pos) % slot_targets.len())
                    } else {
                        slot_targets.get(pos)
                    };
                    if let Some(&slot) = slot_opt {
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

                let iso0 = Socks5Isolation {
                    purpose: "pir",
                    pair_idx,
                    peer_bit: 0,
                };
                let iso1 = Socks5Isolation {
                    purpose: "pir",
                    pair_idx,
                    peer_bit: 1,
                };

                let (r0_opt, r1_opt) = tokio::join!(
                    query_single_peer(
                        &pair_cfg.peer0_addr,
                        &pair_cfg.peer0_pubkey,
                        ep,
                        q0_batch,
                        pir_req_frame,
                        shared.socks5_proxy,
                        shared.socks5_proxy.map(|_| &iso0),
                    ),
                    query_single_peer(
                        &pair_cfg.peer1_addr,
                        &pair_cfg.peer1_pubkey,
                        ep,
                        q1_batch,
                        pir_req_frame,
                        shared.socks5_proxy,
                        shared.socks5_proxy.map(|_| &iso1),
                    ),
                );

                if let (Some((s0, lat0, resp0)), Some((s1, lat1, resp1))) = (r0_opt, r1_opt) {
                    latest_sealed_seen = latest_sealed_seen.max(lat0).max(lat1);
                    if s0
                        && s1
                        && resp0.len() == FIXED_PIR_BATCH_SIZE
                        && resp1.len() == FIXED_PIR_BATCH_SIZE
                    {
                        pair_sealed[pair_idx] = true;
                        for (idx, maybe_slot) in mask_slot_map.iter().enumerate() {
                            if let Some(slot_num) = maybe_slot {
                                if let (Ok(a), Ok(b)) = (
                                    <&[u8; PURB_LEN]>::try_from(resp0[idx].as_slice()),
                                    <&[u8; PURB_LEN]>::try_from(resp1[idx].as_slice()),
                                ) {
                                    let combined = recombine_pir(a, b);
                                    per_pair_slots[pair_idx].insert(*slot_num, combined);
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
        let all_sealed = !pair_sealed.is_empty() && pair_sealed.iter().all(|&s| s);
        if !all_sealed {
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
        // Keep scanning the same epoch until every target slot has been polled once.
        let max_targets_len = targets_per_pair.iter().map(Vec::len).max().unwrap_or(0);
        let budget_slots = shared.pir_batches_per_epoch * FIXED_PIR_BATCH_SIZE;
        let mut state = shared.rr_state.lock().unwrap();
        let cursor = match *state {
            Some((s_ep, c)) if s_ep == ep => c,
            _ => 0,
        };
        let next_cursor = cursor.saturating_add(budget_slots);
        if next_cursor >= max_targets_len {
            *state = None;
            drop(state);
            *shared.last_scanned_epoch.lock().unwrap() = Some(ep);
        } else {
            *state = Some((ep, next_cursor));
            drop(state);
        }

        if per_pair_slots.iter().any(|m| !m.is_empty()) {
            process_recovered_epoch_slots(shared, ep, candidate_epoch, num_slots, &per_pair_slots);
        }
    }
}

async fn query_single_peer(
    addr: &str,
    pubkey: &[u8; 32],
    epoch: u64,
    masks: Vec<Vec<u8>>,
    pir_req_frame: usize,
    socks5: Option<SocketAddr>,
    isolation: Option<&Socks5Isolation>,
) -> Option<(bool, u64, Vec<Vec<u8>>)> {
    let resp = quorum_rpc_exchange(
        addr,
        pubkey,
        &QuorumWireMessage::QueryPirBatch { epoch, masks },
        pir_req_frame,
        socks5,
        isolation,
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

fn recombine_across_pairs(
    per_pair_slots: &[BTreeMap<usize, [u8; PURB_LEN]>],
    pair_slots: &[usize],
) -> Option<Zeroizing<[u8; PURB_LEN]>> {
    if per_pair_slots.len() != pair_slots.len() || per_pair_slots.is_empty() {
        return None;
    }
    let mut acc = Zeroizing::new([0u8; PURB_LEN]);
    for (pair_map, &slot) in per_pair_slots.iter().zip(pair_slots.iter()) {
        let share = pair_map.get(&slot)?;
        for (dst, &b) in acc.iter_mut().zip(share.iter()) {
            *dst ^= b;
        }
    }
    if bool::from(acc.ct_eq(&[0u8; PURB_LEN])) {
        return None;
    }
    Some(acc)
}

fn contact_scope_id(petname: &str) -> u64 {
    let h = blake3::hash(petname.as_bytes());
    u64::from_le_bytes(h.as_bytes()[0..8].try_into().unwrap())
}

fn allocate_unique_contact_name(v: &DeniableVault, desired: &str, replay_key: &[u8; 32]) -> String {
    let base = sanitize_petname(desired).unwrap_or_else(|| "clearnet".to_string());
    if v.get_contact(&base).is_none() {
        return base;
    }
    let short = hex_encode(&replay_key[..2]);
    let candidate = format!("{base}-{short}");
    if v.get_contact(&candidate).is_none() {
        return candidate;
    }
    format!("{base}-{}", hex_encode(&replay_key[..4]))
}

fn process_recovered_epoch_slots(
    shared: &Arc<RuntimeShared>,
    epoch: u64,
    latest_epoch: u64,
    num_slots: usize,
    per_pair_slots: &[BTreeMap<usize, [u8; PURB_LEN]>],
) {
    let num_pairs = per_pair_slots.len();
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
                    for idx0 in 0..INTRO_BUCKET_SIZE {
                        let pair_slots: Vec<usize> = (0..num_pairs)
                            .map(|p| intro_mat.slots[(idx0 + p) % INTRO_BUCKET_SIZE])
                            .collect();
                        if let Some(combined) = recombine_across_pairs(per_pair_slots, &pair_slots)
                        {
                            if let Ok(ratchet) =
                                pending.complete_from_intro_purb(&combined, epoch, num_slots)
                            {
                                contact.state = ContactState::Active(ratchet);
                                contact.last_sync_epoch = epoch;
                                vault_dirty = true;
                                break;
                            }
                        }
                    }
                }
            }
            ContactState::Active(ratchet) => {
                if let Ok(candidates) = ratchet.peek_recv_for_epoch(epoch, latest_epoch, num_slots)
                {
                    for cand in &candidates {
                        let pair_slots: Vec<usize> = (0..num_pairs)
                            .map(|p| {
                                derive_pair_slot(
                                    cand.slot_primary,
                                    cand.slot_secondary,
                                    p,
                                    epoch,
                                    num_slots,
                                )
                            })
                            .collect();
                        if let Some(combined) = recombine_across_pairs(per_pair_slots, &pair_slots)
                        {
                            if let Ok(chunk) =
                                open_purb_chunk(&combined, &cand.purb_key, &cand.dv_mac_key, epoch)
                            {
                                let next_dh = chunk.next_dh_pub;
                                if ratchet
                                    .mark_recv_material_consumed(cand, Some(next_dh))
                                    .is_ok()
                                {
                                    let scope = contact_scope_id(&petname);
                                    let mut asm = shared.assembler.lock().unwrap();
                                    if let Ok(Some(full)) =
                                        asm.push_chunk_scoped(scope, epoch, chunk)
                                    {
                                        if let Ok(raw_env) =
                                            postcard::from_bytes::<SanitizedEnvelope>(&full.payload)
                                        {
                                            let clean_env = raw_env.validate_and_sanitize_inbound();
                                            let burn = (full.flags & FLAG_BURN_AFTER_READ) != 0
                                                || clean_env.burn_after_read;
                                            completed_messages.push((
                                                petname.clone(),
                                                full.msg_id,
                                                burn,
                                                clean_env,
                                            ));
                                        }
                                    }
                                    contact.last_sync_epoch = epoch;
                                    vault_dirty = true;
                                    break;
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

    let beacon_opt = shared
        .live_beacon
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .or_else(|| v.handle_beacon().cloned());

    if let Some(beacon) = beacon_opt {
        if let Ok(intro_mat) =
            derive_intro_slot_material(&beacon.pending.intro_seed, epoch, num_slots)
        {
            for idx0 in 0..INTRO_BUCKET_SIZE {
                let pair_slots: Vec<usize> = (0..num_pairs)
                    .map(|p| intro_mat.slots[(idx0 + p) % INTRO_BUCKET_SIZE])
                    .collect();
                let Some(combined) = recombine_across_pairs(per_pair_slots, &pair_slots) else {
                    continue;
                };
                let Ok(rk) =
                    intro_replay_key(&combined, &beacon.pending.intro_seed, epoch, num_slots)
                else {
                    continue;
                };
                {
                    let mut seen = shared.seen_intro_keys.lock().unwrap();
                    if seen.iter().any(|k| bool::from(k.ct_eq(&rk))) {
                        continue;
                    }
                    if seen.len() >= MAX_SEEN_INTRO_KEYS {
                        seen.pop_front();
                    }
                    seen.push_back(rk);
                }

                if let Ok((ratchet, maybe_alias)) = beacon
                    .pending
                    .complete_from_intro_purb_with_alias(&combined, epoch, num_slots)
                {
                    let clean_alias = maybe_alias
                        .as_deref()
                        .map(sanitize_alias)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "clearnet".to_string());

                    let is_self_loopback = shared
                        .self_loopback_intro_keys
                        .lock()
                        .map(|mut set| set.remove(&rk))
                        .unwrap_or(false);

                    if is_self_loopback {
                        let contact_name = allocate_unique_contact_name(&v, &clean_alias, &rk);
                        let _ = v.upsert_contact(VaultContact {
                            petname: contact_name,
                            state: ContactState::Active(ratchet),
                            quorum_hints: beacon.pending.quorum_hints.clone(),
                            created_epoch: epoch,
                            last_sync_epoch: epoch,
                        });
                        vault_dirty = false;
                    } else if let Ok(mut q) = shared.quarantined_intros.lock() {
                        if q.len() >= MAX_QUARANTINED_INTROS {
                            q.pop_front();
                        }
                        let mut intro_id = [0u8; 16];
                        intro_id.copy_from_slice(&rk[..16]);
                        q.push_back(QuarantinedIntroEntry {
                            intro_id,
                            replay_key: rk,
                            sender_alias: clean_alias,
                            ratchet,
                            quorum_hints: beacon.pending.quorum_hints.clone(),
                            received_epoch: epoch,
                        });
                    }
                }
            }
        }
    }

    if vault_dirty {
        let _ = v.commit_index();
    }
}

async fn submit_intro_purb_across_quorums_checked(
    pairs: &[QuorumPairConfig],
    domain_bits: u8,
    epoch: u64,
    intro_seed: &[u8; 32],
    intro_slot_primary: usize,
    purb: &[u8; PURB_LEN],
    socks5: Option<SocketAddr>,
) -> Result<(), u64> {
    let num_slots = 1usize << domain_bits;
    let intro_mat =
        derive_intro_slot_material(intro_seed, epoch, num_slots).map_err(|_| epoch + 1)?;
    let idx0 = intro_mat
        .slots
        .iter()
        .position(|&s| s == intro_slot_primary)
        .unwrap_or(0);
    let xor_shares = split_purb_xor_shares(purb, pairs.len());
    for (idx, (pair, purb_share)) in pairs.iter().zip(xor_shares.iter()).enumerate() {
        let slot = intro_mat.slots[(idx0 + idx) % INTRO_BUCKET_SIZE];
        submit_single_pair_checked(pair, idx, domain_bits, epoch, slot, purb_share, socks5).await?;
    }
    Ok(())
}

async fn submit_purb_across_quorums_checked(
    pairs: &[QuorumPairConfig],
    domain_bits: u8,
    epoch: u64,
    slot_primary: usize,
    slot_secondary: usize,
    purb: &[u8; PURB_LEN],
    socks5: Option<SocketAddr>,
) -> Result<(), u64> {
    let num_slots = 1usize << domain_bits;
    let xor_shares = split_purb_xor_shares(purb, pairs.len());
    for (idx, (pair, purb_share)) in pairs.iter().zip(xor_shares.iter()).enumerate() {
        let slot = derive_pair_slot(slot_primary, slot_secondary, idx, epoch, num_slots);
        submit_single_pair_checked(pair, idx, domain_bits, epoch, slot, purb_share, socks5).await?;
    }
    Ok(())
}

async fn submit_single_pair_checked(
    pair: &QuorumPairConfig,
    pair_idx: usize,
    domain_bits: u8,
    epoch: u64,
    slot: usize,
    purb_share: &[u8; PURB_LEN],
    socks5: Option<SocketAddr>,
) -> Result<(), u64> {
    let (k0, k1) = VdpfKey::generate_write(slot, domain_bits, purb_share).map_err(|_| epoch + 1)?;
    let mut write_id = [0u8; 16];
    OsRng.fill_bytes(&mut write_id);

    let iso0 = Socks5Isolation {
        purpose: "write",
        pair_idx,
        peer_bit: 0,
    };
    let iso1 = Socks5Isolation {
        purpose: "write",
        pair_idx,
        peer_bit: 1,
    };

    let msg0 = QuorumWireMessage::SubmitWrite {
        epoch,
        write_id,
        key: k0,
    };
    let msg1 = QuorumWireMessage::SubmitWrite {
        epoch,
        write_id,
        key: k1,
    };

    let (r0, r1) = tokio::join!(
        quorum_rpc_exchange(
            &pair.peer0_addr,
            &pair.peer0_pubkey,
            &msg0,
            CLIENT_WRITE_REQ_FRAME,
            socks5,
            socks5.map(|_| &iso0),
            None,
        ),
        quorum_rpc_exchange(
            &pair.peer1_addr,
            &pair.peer1_pubkey,
            &msg1,
            CLIENT_WRITE_REQ_FRAME,
            socks5,
            socks5.map(|_| &iso1),
            None,
        ),
    );

    let r0 = r0.map_err(|_| epoch + 1)?;
    let r1 = r1.map_err(|_| epoch + 1)?;
    match (r0, r1) {
        (
            QuorumWireMessage::WriteAck { accepted: true, .. },
            QuorumWireMessage::WriteAck { accepted: true, .. },
        ) => Ok(()),
        (
            QuorumWireMessage::WriteAck {
                latest_sealed_epoch: l0,
                ..
            },
            QuorumWireMessage::WriteAck {
                latest_sealed_epoch: l1,
                ..
            },
        ) => Err(l0.max(l1).max(epoch) + 1),
        _ => Err(epoch + 1),
    }
}
