use crate::{
    clearnet::{
        build_clearnet_beacon, fetch_clearnet_beacon, parse_clearnet_recipient,
        quorum_rpc_exchange, ClearnetGatewayConfig, ClearnetGatewayServer,
    },
    quorum_server::{
        current_unix_ms, epoch_from_unix_ms, QuorumPeerHandle, QuorumWireMessage,
        FIXED_PIR_BATCH_SIZE,
    },
    wire::{WireTapObserver, CLIENT_PIR_REQ_FRAME, CLIENT_WRITE_REQ_FRAME},
    DaemonError,
};
use anonmail_airlock::{
    ensure_loopback,
    imap_local::{ImapAirlockServer, ImapMailboxBackend, ImapStoredMessage},
    sanitizer::{SanitizedAttachment, SanitizedEnvelope},
    smtp_local::{QueuedSmtpMail, SmtpAirlockServer},
};
use anonmail_crypto::{
    pir::{recombine_pir, PirQueryPair},
    pq_ratchet::{derive_intro_slot_material, BilateralRatchet, PendingContactInvite},
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler, FLAG_BURN_AFTER_READ,
    },
    vdpf::VdpfKey,
    PURB_LEN,
};
use anonmail_vault::{
    ActivePartition, ContactState, DeniableVault, HandleBeaconRecord, MessageDirection,
    NewVaultMessage, VaultAttachment, VaultContact, VaultMessageBody,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{atomic::AtomicU64, Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Mutex},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuorumPairConfig {
    pub pair_id: String,
    pub peer0_addr: String,
    pub peer1_addr: String,
}

#[derive(Clone)]
pub struct ClearnetConfig {
    pub handle: String,
    pub http_bind: SocketAddr,
    pub public_url: String,
    pub hosted_quorum: Option<QuorumPeerHandle>,
    pub epoch_override: Option<Arc<AtomicU64>>,
}

#[derive(Clone)]
pub struct DaemonConfig {
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub quorum_pairs: Vec<QuorumPairConfig>,
    pub socks5_proxy: Option<SocketAddr>,
    pub smtp_bind: Option<SocketAddr>,
    pub imap_bind: Option<SocketAddr>,
    pub control_bind: SocketAddr,
    pub control_file: Option<PathBuf>,
    pub clearnet: Option<ClearnetConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlFileInfo {
    pub addr: String,
    pub token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactSummary {
    pub petname: String,
    pub status: String,
    pub created_epoch: u64,
    pub last_sync_epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxSummary {
    pub id_hex: String,
    pub petname: String,
    pub direction: String,
    pub subject: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub read: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttachmentDto {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReadMessageOutput {
    pub id_hex: String,
    pub petname: String,
    pub subject: String,
    pub body_text: String,
    pub attachments: Vec<AttachmentDto>,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub burned_now: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub epoch_now: u64,
    pub epoch_ms: u64,
    pub last_sealed_epoch: u64,
    pub active_partition: String,
    pub real_ticks: u64,
    pub chaff_ticks: u64,
    pub queued_outbound_chunks: usize,
    pub quorum_pair_count: usize,
    pub contact_count: usize,
    pub inbox_count: usize,
    pub smtp_addr: Option<String>,
    pub imap_addr: Option<String>,
    pub clearnet_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum ControlRequest {
    Status,
    ListContacts,
    CreateInvite {
        petname: String,
    },
    AcceptInvite {
        petname: String,
        uri: String,
    },
    SendMail {
        to_petname: String,
        subject: String,
        body: String,
        attachments: Vec<AttachmentDto>,
        burn_after_read: bool,
    },
    ListInbox,
    ReadMessage {
        id_hex: String,
        trigger_burn: bool,
    },
    BurnMessage {
        id_hex: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result")]
pub enum ControlResponse {
    OkStatus { status: DaemonStatus },
    OkContacts { contacts: Vec<ContactSummary> },
    OkInvite { uri: String },
    OkQueued { msg_id_hex: String, chunks: usize },
    OkInbox { messages: Vec<InboxSummary> },
    OkRead { message: ReadMessageOutput },
    OkUnit,
    Err { message: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ControlEnvelope {
    token: String,
    req: ControlRequest,
}

#[derive(Clone, Debug)]
enum OutboundWorkItem {
    Intro {
        petname: String,
        invite_uri: String,
        sender_alias: String,
    },
    DeferredEnvelope {
        to_petname: String,
        env: SanitizedEnvelope,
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
struct EngineRuntimeCounters {
    real_ticks: u64,
    chaff_ticks: u64,
    last_sealed_epoch: u64,
    smtp_addr: Option<String>,
    imap_addr: Option<String>,
    clearnet_url: Option<String>,
}

struct SharedState {
    vault: StdMutex<DeniableVault>,
    outbound_queue: StdMutex<VecDeque<OutboundWorkItem>>,
    counters: StdMutex<EngineRuntimeCounters>,
    assembler: StdMutex<ChunkAssembler>,
    last_scanned_epoch: StdMutex<Option<u64>>,
    epoch_ms: u64,
    domain_bits: u8,
    quorum_pairs: Vec<QuorumPairConfig>,
    socks5_proxy: Option<SocketAddr>,
    tap: Option<WireTapObserver>,
}

impl SharedState {
    fn queue_envelope(
        &self,
        to_petname: &str,
        env: SanitizedEnvelope,
    ) -> Result<([u8; 16], usize), String> {
        {
            let v = self
                .vault
                .lock()
                .map_err(|_| "vault lock poisoned".to_string())?;
            let Some(contact) = v.get_contact(to_petname) else {
                return Err(format!("unknown contact '{to_petname}'"));
            };
            if matches!(contact.state, ContactState::PendingIntro(_)) {
                return Err(format!(
                    "contact '{to_petname}' still awaiting intro handshake"
                ));
            }
        }

        let serialized =
            postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?;
        let (msg_id, merkle_root, slices) =
            plan_purb_chunks(&serialized).map_err(|e| e.to_string())?;
        let total_chunks = slices.len() as u16;
        let flags = if env.burn_after_read {
            FLAG_BURN_AFTER_READ
        } else {
            0
        };

        let mut q = self
            .outbound_queue
            .lock()
            .map_err(|_| "queue lock poisoned".to_string())?;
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
        Ok((msg_id, total_chunks as usize))
    }

    fn status(&self) -> Result<DaemonStatus, String> {
        let v = self.vault.lock().map_err(|_| "vault lock".to_string())?;
        let q = self
            .outbound_queue
            .lock()
            .map_err(|_| "queue lock".to_string())?;
        let c = self
            .counters
            .lock()
            .map_err(|_| "counter lock".to_string())?;
        let part = match v.active_partition() {
            ActivePartition::Outer => "Outer (Decoy)",
            ActivePartition::Inner => "Inner (Real)",
        };
        Ok(DaemonStatus {
            epoch_now: epoch_from_unix_ms(current_unix_ms(), self.epoch_ms),
            epoch_ms: self.epoch_ms,
            last_sealed_epoch: c.last_sealed_epoch,
            active_partition: part.to_string(),
            real_ticks: c.real_ticks,
            chaff_ticks: c.chaff_ticks,
            queued_outbound_chunks: q.len(),
            quorum_pair_count: self.quorum_pairs.len(),
            contact_count: v.contacts().len(),
            inbox_count: v.list_messages().len(),
            smtp_addr: c.smtp_addr.clone(),
            imap_addr: c.imap_addr.clone(),
            clearnet_url: c.clearnet_url.clone(),
        })
    }

    fn has_pending_intro_for(&self, petname: &str) -> bool {
        let q = self.outbound_queue.lock().unwrap();
        q.iter().any(|item| match item {
            OutboundWorkItem::Intro { petname: p, .. } => p == petname,
            _ => false,
        })
    }

    fn my_alias_hint(&self) -> String {
        let v = self.vault.lock().unwrap();
        v.handle_beacon()
            .map(|b| b.handle.clone())
            .unwrap_or_else(|| "remote-peer".to_string())
    }
}

struct VaultImapAdapter {
    shared: Arc<SharedState>,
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
            .map_err(|_| "vault lock".to_string())?;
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
            .map_err(|_| "vault lock".to_string())?;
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

pub struct DaemonEngine {
    shared: Arc<SharedState>,
    control_listener: Option<TcpListener>,
    control_addr: SocketAddr,
    control_token: String,
    smtp_server: Option<SmtpAirlockServer>,
    imap_server: Option<ImapAirlockServer>,
    clearnet_server: Option<ClearnetGatewayServer>,
    clearnet_local_addr: Option<SocketAddr>,
    smtp_rx: mpsc::Receiver<QueuedSmtpMail>,
}

impl DaemonEngine {
    pub async fn new(
        vault: DeniableVault,
        config: DaemonConfig,
        tap: Option<WireTapObserver>,
    ) -> Result<Self, DaemonError> {
        if config.quorum_pairs.is_empty() {
            return Err(DaemonError::Config(
                "at least one quorum pair must be configured".into(),
            ));
        }
        if !config.control_bind.ip().is_loopback() {
            return Err(DaemonError::NonLoopbackControl(config.control_bind));
        }
        let control_listener = TcpListener::bind(config.control_bind).await?;
        let control_addr = control_listener.local_addr()?;

        let mut token_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut token_bytes);
        let control_token = hex_encode(&token_bytes);

        if let Some(ctl_path) = &config.control_file {
            write_control_file(ctl_path, control_addr, &control_token)?;
        }

        let (smtp_tx, smtp_rx) = mpsc::channel(64);
        let epoch_ms = config.epoch_ms.max(50);

        let shared = Arc::new(SharedState {
            vault: StdMutex::new(vault),
            outbound_queue: StdMutex::new(VecDeque::new()),
            counters: StdMutex::new(EngineRuntimeCounters::default()),
            assembler: StdMutex::new(ChunkAssembler::new()),
            last_scanned_epoch: StdMutex::new(None),
            epoch_ms,
            domain_bits: config.domain_bits,
            quorum_pairs: config.quorum_pairs,
            socks5_proxy: config.socks5_proxy,
            tap,
        });

        let smtp_server = if let Some(addr) = config.smtp_bind {
            ensure_loopback(addr).map_err(DaemonError::Airlock)?;
            let ep_fn = Arc::new(move || epoch_from_unix_ms(current_unix_ms(), epoch_ms));
            let srv = SmtpAirlockServer::bind(addr, smtp_tx, ep_fn).await?;
            shared.counters.lock().unwrap().smtp_addr = Some(srv.local_addr().to_string());
            Some(srv)
        } else {
            None
        };

        let imap_server = if let Some(addr) = config.imap_bind {
            ensure_loopback(addr).map_err(DaemonError::Airlock)?;
            let adapter = Arc::new(VaultImapAdapter {
                shared: shared.clone(),
            });
            let srv = ImapAirlockServer::bind(addr, adapter).await?;
            shared.counters.lock().unwrap().imap_addr = Some(srv.local_addr().to_string());
            Some(srv)
        } else {
            None
        };

        let (clearnet_server, clearnet_local_addr) = if let Some(cc) = config.clearnet {
            let listener = TcpListener::bind(cc.http_bind).await?;
            let gw_addr = listener.local_addr()?;
            let resolved_public = if cc.public_url.trim().is_empty() {
                format!("http://{gw_addr}/u/{}", cc.handle)
            } else {
                cc.public_url.clone()
            };

            let pair_hints: Vec<String> = shared
                .quorum_pairs
                .iter()
                .map(|q| format!("{},{}", q.peer0_addr, q.peer1_addr))
                .collect();

            let (pending, invite_uri, created_epoch) = {
                let mut v = shared.vault.lock().unwrap();
                if let Some(existing) = v.handle_beacon().cloned() {
                    if existing.handle == cc.handle {
                        (
                            existing.pending,
                            existing.invite_uri,
                            existing.created_epoch,
                        )
                    } else {
                        let (p, u) = PendingContactInvite::generate(pair_hints.clone())?;
                        let ep = epoch_from_unix_ms(current_unix_ms(), epoch_ms);
                        let rec = HandleBeaconRecord {
                            handle: cc.handle.clone(),
                            public_url: resolved_public.clone(),
                            invite_uri: u.clone(),
                            pending: p.clone(),
                            created_epoch: ep,
                        };
                        v.set_handle_beacon(rec)?;
                        (p, u, ep)
                    }
                } else {
                    let (p, u) = PendingContactInvite::generate(pair_hints.clone())?;
                    let ep = epoch_from_unix_ms(current_unix_ms(), epoch_ms);
                    let rec = HandleBeaconRecord {
                        handle: cc.handle.clone(),
                        public_url: resolved_public.clone(),
                        invite_uri: u.clone(),
                        pending: p.clone(),
                        created_epoch: ep,
                    };
                    v.set_handle_beacon(rec)?;
                    (p, u, ep)
                }
            };
            let _ = (pending, created_epoch);

            let mut quorum_urls = Vec::new();
            if cc.hosted_quorum.is_some() {
                let base_authority = resolved_public
                    .split_once("://")
                    .map(|(sc, r)| {
                        let auth = r.split('/').next().unwrap_or("127.0.0.1");
                        format!("{sc}://{auth}/nmep/v1/quorum")
                    })
                    .unwrap_or_else(|| format!("http://{gw_addr}/nmep/v1/quorum"));
                quorum_urls.push(base_authority);
            }
            for qp in &shared.quorum_pairs {
                quorum_urls.push(qp.peer0_addr.clone());
                quorum_urls.push(qp.peer1_addr.clone());
            }

            let beacon = build_clearnet_beacon(
                &cc.handle,
                &resolved_public,
                &invite_uri,
                quorum_urls,
                epoch_ms,
                shared.domain_bits,
            )?;

            shared.counters.lock().unwrap().clearnet_url = Some(beacon.public_url.clone());
            let quorum_endpoints: Vec<(String, String)> = shared
                .quorum_pairs
                .iter()
                .map(|q| (q.peer0_addr.clone(), q.peer1_addr.clone()))
                .collect();

            let gw_cfg = ClearnetGatewayConfig {
                handle: beacon.handle.clone(),
                public_url: beacon.public_url.clone(),
                beacon,
                quorum_endpoints,
                hosted_quorum: cc.hosted_quorum,
                epoch_ms,
                domain_bits: shared.domain_bits,
                socks5_proxy: shared.socks5_proxy,
                epoch_override: cc.epoch_override,
            };
            let srv = ClearnetGatewayServer::from_listener(listener, gw_cfg)?;
            (Some(srv), Some(gw_addr))
        } else {
            (None, None)
        };

        Ok(Self {
            shared,
            control_listener: Some(control_listener),
            control_addr,
            control_token,
            smtp_server,
            imap_server,
            clearnet_server,
            clearnet_local_addr,
            smtp_rx,
        })
    }

    pub fn control_info(&self) -> ControlFileInfo {
        ControlFileInfo {
            addr: self.control_addr.to_string(),
            token: self.control_token.clone(),
        }
    }

    pub fn status(&self) -> Result<DaemonStatus, String> {
        self.shared.status()
    }

    pub fn smtp_local_addr(&self) -> Option<String> {
        self.shared.counters.lock().unwrap().smtp_addr.clone()
    }

    pub fn imap_local_addr(&self) -> Option<String> {
        self.shared.counters.lock().unwrap().imap_addr.clone()
    }

    pub fn clearnet_public_url(&self) -> Option<String> {
        self.shared.counters.lock().unwrap().clearnet_url.clone()
    }

    pub fn clearnet_local_addr(&self) -> Option<SocketAddr> {
        self.clearnet_local_addr
    }

    pub async fn execute_control(&self, req: ControlRequest) -> ControlResponse {
        handle_control_request(&self.shared, req).await
    }

    pub async fn drain_smtp_into_queue(&mut self) -> usize {
        let mut drained = 0;
        while let Ok(mail) = self.smtp_rx.try_recv() {
            for rcpt in mail.recipients {
                if queue_mail_for_target(&self.shared, &rcpt, mail.envelope.clone())
                    .await
                    .is_ok()
                {
                    drained += 1;
                }
            }
        }
        drained
    }

    pub async fn tick_epoch(&self, write_epoch: u64, read_epoch: u64) -> Result<(), DaemonError> {
        run_outbound_tick(&self.shared, write_epoch).await?;
        run_inbound_pir_tick(&self.shared, read_epoch).await?;
        Ok(())
    }

    pub fn spawn_airlock_and_control(&mut self, shutdown: watch::Receiver<bool>) {
        if let Some(smtp) = self.smtp_server.take() {
            let shut = shutdown.clone();
            tokio::spawn(async move {
                let _ = smtp.run(shut).await;
            });
        }
        if let Some(imap) = self.imap_server.take() {
            let shut = shutdown.clone();
            tokio::spawn(async move {
                let _ = imap.run(shut).await;
            });
        }
        if let Some(gw) = self.clearnet_server.take() {
            let shut = shutdown.clone();
            tokio::spawn(async move {
                let _ = gw.run(shut).await;
            });
        }
        if let Some(ctl_listener) = self.control_listener.take() {
            let ctl_shared = self.shared.clone();
            let ctl_token = self.control_token.clone();
            let mut ctl_shut = shutdown;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = ctl_shut.changed() => {
                            if *ctl_shut.borrow() {
                                break;
                            }
                        }
                        acc = ctl_listener.accept() => {
                            if let Ok((stream, peer)) = acc {
                                if !peer.ip().is_loopback() {
                                    continue;
                                }
                                let sh = ctl_shared.clone();
                                let tok = ctl_token.clone();
                                tokio::spawn(async move {
                                    let _ = handle_control_conn(stream, sh, &tok).await;
                                });
                            }
                        }
                    }
                }
            });
        }
    }

    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) -> Result<(), DaemonError> {
        self.spawn_airlock_and_control(shutdown.clone());

        let epoch_ms = self.shared.epoch_ms;
        let mut last_write_epoch =
            epoch_from_unix_ms(current_unix_ms(), epoch_ms).saturating_sub(1);
        {
            let mut last_g = self.shared.last_scanned_epoch.lock().unwrap();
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
                maybe_smtp = self.smtp_rx.recv(), if smtp_open => {
                    match maybe_smtp {
                        Some(mail) => {
                            for rcpt in mail.recipients {
                                let _ = queue_mail_for_target(&self.shared, &rcpt, mail.envelope.clone()).await;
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
                    // Submit outbound write early in epoch `cur_ep` (after 10%) and PIR-read sealed `cur_ep - 1`.
                    if cur_ep > last_write_epoch && in_epoch_ms >= (epoch_ms / 10) {
                        last_write_epoch = cur_ep;
                        let _ = run_outbound_tick(&self.shared, cur_ep).await;
                        let _ = run_inbound_pir_tick(&self.shared, cur_ep.saturating_sub(1)).await;
                        if let Ok(mut v) = self.shared.vault.lock() {
                            let _ = v.sweep_expired(cur_ep);
                        }
                    }
                }
            }
        }
        Ok(())
    }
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

async fn resolve_chunk_for_outbound(
    shared: &Arc<SharedState>,
    write_epoch: u64,
    num_slots: usize,
    spec: OutboundChunkSpec<'_>,
) -> Result<Option<Vec<(VdpfKey, VdpfKey)>>, DaemonError> {
    let prepared = {
        let mut v = shared.vault.lock().unwrap();
        let maybe_c = v
            .contacts_mut()
            .iter_mut()
            .find(|c| c.petname == spec.to_petname);
        if let Some(contact) = maybe_c {
            match &mut contact.state {
                ContactState::Active(ratchet) => {
                    let next_dh = ratchet.ensure_staged_dh_pub();
                    match ratchet.derive_send_for_epoch(write_epoch, num_slots) {
                        Ok(mat) => {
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
                            .ok();
                            let _ = v.commit_index();
                            purb.map(|p| (mat.slot_primary, mat.slot_secondary, p))
                        }
                        Err(_) => None,
                    }
                }
                ContactState::PendingIntro(_) => None,
            }
        } else {
            None
        }
    };

    if let Some((slot0, slot1, purb)) = prepared {
        let mut shares = Vec::with_capacity(shared.quorum_pairs.len());
        for pair_idx in 0..shared.quorum_pairs.len() {
            let slot = if pair_idx == 0 { slot0 } else { slot1 };
            shares.push(VdpfKey::generate_write(slot, shared.domain_bits, &purb)?);
        }
        Ok(Some(shares))
    } else {
        Ok(None)
    }
}

async fn run_outbound_tick(shared: &Arc<SharedState>, write_epoch: u64) -> Result<(), DaemonError> {
    let num_slots = 1usize << shared.domain_bits;
    let work = {
        let mut q = shared.outbound_queue.lock().unwrap();
        q.pop_front()
    };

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
                    let mut v = shared.vault.lock().unwrap();
                    let _ = v.upsert_contact(VaultContact {
                        petname,
                        state: ContactState::Active(accepted.ratchet),
                        quorum_hints: accepted.quorum_hints,
                        created_epoch: write_epoch,
                        last_sync_epoch: write_epoch,
                    });
                    drop(v);
                    for pair_idx in 0..shared.quorum_pairs.len() {
                        let slot = if pair_idx == 0 {
                            accepted.intro_slot_primary
                        } else {
                            accepted.intro_slot_secondary
                        };
                        let pair = VdpfKey::generate_write(
                            slot,
                            shared.domain_bits,
                            &accepted.intro_purb,
                        )?;
                        per_pair_shares.push(pair);
                    }
                    is_real = true;
                }
            }
            OutboundWorkItem::DeferredEnvelope { to_petname, env } => {
                if let Ok(serialized) = postcard::to_stdvec(&env) {
                    if let Ok((msg_id, merkle_root, slices)) = plan_purb_chunks(&serialized) {
                        let total_chunks = slices.len() as u16;
                        let flags = if env.burn_after_read {
                            FLAG_BURN_AFTER_READ
                        } else {
                            0
                        };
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
                                let mut q = shared.outbound_queue.lock().unwrap();
                                for rem in remaining.into_iter().rev() {
                                    q.push_front(rem);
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
                            )
                            .await?
                            {
                                per_pair_shares = shares;
                                is_real = true;
                            }
                        }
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
                )
                .await?
                {
                    per_pair_shares = shares;
                    is_real = true;
                }
            }
        }
    }

    if !is_real {
        per_pair_shares.clear();
        for _ in 0..shared.quorum_pairs.len() {
            per_pair_shares.push(VdpfKey::generate_chaff(shared.domain_bits)?);
        }
    }

    {
        let mut c = shared.counters.lock().unwrap();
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
            shared.tap.clone(),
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
            shared.tap.clone(),
        )
        .await;
    }
    Ok(())
}

async fn run_inbound_pir_tick(
    shared: &Arc<SharedState>,
    candidate_epoch: u64,
) -> Result<(), DaemonError> {
    if candidate_epoch == 0 {
        return Ok(());
    }
    let num_slots = 1usize << shared.domain_bits;
    let epochs_to_query: Vec<u64> = {
        let last = *shared.last_scanned_epoch.lock().unwrap();
        match last {
            Some(prev) if candidate_epoch > prev => {
                let start = (prev + 1).max(candidate_epoch.saturating_sub(24));
                (start..=candidate_epoch).collect()
            }
            Some(_) => return Ok(()),
            None => vec![candidate_epoch],
        }
    };

    for ep in epochs_to_query {
        let mut slot_targets: Vec<usize> = Vec::new();
        {
            let mut v = shared.vault.lock().unwrap();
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

        // Always issue at least one full FIXED_PIR_BATCH_SIZE query batch per Quorum Pair so idle ticks stay uniform.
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
                        let (m0, m1) = PirQueryPair::generate(slot, num_slots)?;
                        q0_batch.push(m0);
                        q1_batch.push(m1);
                        mask_slot_map.push(Some(slot));
                    } else {
                        let (m0, m1) = PirQueryPair::generate_chaff(num_slots)?;
                        q0_batch.push(m0);
                        q1_batch.push(m1);
                        mask_slot_map.push(None);
                    }
                }

                let r0_opt = query_single_peer(
                    &pair_cfg.peer0_addr,
                    ep,
                    q0_batch,
                    shared.socks5_proxy,
                    &shared.tap,
                )
                .await;
                let r1_opt = query_single_peer(
                    &pair_cfg.peer1_addr,
                    ep,
                    q1_batch,
                    shared.socks5_proxy,
                    &shared.tap,
                )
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
            shared.counters.lock().unwrap().last_sealed_epoch = latest_sealed_seen;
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

    Ok(())
}

async fn query_single_peer(
    addr: &str,
    epoch: u64,
    masks: Vec<Vec<u8>>,
    socks5: Option<SocketAddr>,
    tap: &Option<WireTapObserver>,
) -> Option<(bool, u64, Vec<Vec<u8>>)> {
    let resp = quorum_rpc_exchange(
        addr,
        &QuorumWireMessage::QueryPirBatch { epoch, masks },
        CLIENT_PIR_REQ_FRAME,
        socks5,
        tap.clone(),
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
    shared: &Arc<SharedState>,
    epoch: u64,
    num_slots: usize,
    recovered_slots: &BTreeMap<usize, Vec<[u8; PURB_LEN]>>,
) {
    let mut completed_messages: Vec<(String, [u8; 16], bool, SanitizedEnvelope)> = Vec::new();
    let mut v = shared.vault.lock().unwrap();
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
        vault_dirty = false; // store_message already committed index.
    }

    // Check reusable clearnet handle beacon for incoming Intro handshakes from any remote sender.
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

async fn queue_mail_for_target(
    shared: &Arc<SharedState>,
    target: &str,
    env: SanitizedEnvelope,
) -> Result<(String, usize), String> {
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
            let (id, chunks) = shared.queue_envelope(&contact_key, env)?;
            return Ok((hex_encode(&id), chunks));
        }

        if !shared.has_pending_intro_for(&contact_key) {
            let beacon = fetch_clearnet_beacon(&parsed.beacon_url, shared.socks5_proxy)
                .await
                .map_err(|e| format!("failed resolving clearnet URL {}: {e}", parsed.beacon_url))?;
            let alias = shared.my_alias_hint();
            shared
                .outbound_queue
                .lock()
                .unwrap()
                .push_back(OutboundWorkItem::Intro {
                    petname: contact_key.clone(),
                    invite_uri: beacon.invite_uri,
                    sender_alias: alias,
                });
        }

        let approx_chunks = postcard::to_stdvec(&env)
            .map(|b| {
                b.len()
                    .div_ceil(anonmail_crypto::purb::PURB_CHUNK_CAPACITY)
                    .max(1)
            })
            .unwrap_or(1);
        shared
            .outbound_queue
            .lock()
            .unwrap()
            .push_back(OutboundWorkItem::DeferredEnvelope {
                to_petname: contact_key,
                env,
            });
        return Ok(("deferred-intro".to_string(), approx_chunks));
    }

    let (id, chunks) = shared.queue_envelope(target, env)?;
    Ok((hex_encode(&id), chunks))
}

async fn handle_control_request(shared: &Arc<SharedState>, req: ControlRequest) -> ControlResponse {
    match req {
        ControlRequest::Status => match shared.status() {
            Ok(status) => ControlResponse::OkStatus { status },
            Err(e) => ControlResponse::Err { message: e },
        },
        ControlRequest::ListContacts => {
            let v = shared.vault.lock().unwrap();
            let contacts = v
                .contacts()
                .iter()
                .map(|c| ContactSummary {
                    petname: c.petname.clone(),
                    status: match c.state {
                        ContactState::PendingIntro(_) => "PENDING-INTRO".to_string(),
                        ContactState::Active(_) => "ACTIVE".to_string(),
                    },
                    created_epoch: c.created_epoch,
                    last_sync_epoch: c.last_sync_epoch,
                })
                .collect();
            ControlResponse::OkContacts { contacts }
        }
        ControlRequest::CreateInvite { petname } => {
            let hints: Vec<String> = shared
                .quorum_pairs
                .iter()
                .map(|q| format!("{},{}", q.peer0_addr, q.peer1_addr))
                .collect();
            match PendingContactInvite::generate(hints.clone()) {
                Ok((pending, uri)) => {
                    let now_ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
                    let mut v = shared.vault.lock().unwrap();
                    match v.upsert_contact(VaultContact {
                        petname,
                        state: ContactState::PendingIntro(pending),
                        quorum_hints: hints,
                        created_epoch: now_ep,
                        last_sync_epoch: now_ep,
                    }) {
                        Ok(()) => ControlResponse::OkInvite { uri },
                        Err(e) => ControlResponse::Err {
                            message: e.to_string(),
                        },
                    }
                }
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::AcceptInvite { petname, uri } => {
            let maybe_parsed = parse_clearnet_recipient(&uri);
            let is_clearnet = maybe_parsed.is_some();
            let resolved_uri = if let Some(parsed) = maybe_parsed {
                match fetch_clearnet_beacon(&parsed.beacon_url, shared.socks5_proxy).await {
                    Ok(beacon) => beacon.invite_uri,
                    Err(e) => {
                        return ControlResponse::Err {
                            message: format!("clearnet beacon lookup failed: {e}"),
                        };
                    }
                }
            } else {
                uri
            };
            if let Err(e) = PendingContactInvite::parse_invite_uri(&resolved_uri) {
                return ControlResponse::Err {
                    message: e.to_string(),
                };
            }
            let alias = if is_clearnet {
                shared.my_alias_hint()
            } else {
                String::new()
            };
            shared
                .outbound_queue
                .lock()
                .unwrap()
                .push_back(OutboundWorkItem::Intro {
                    petname,
                    invite_uri: resolved_uri,
                    sender_alias: alias,
                });
            ControlResponse::OkUnit
        }
        ControlRequest::SendMail {
            to_petname,
            subject,
            body,
            attachments,
            burn_after_read,
        } => {
            let ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
            let env = SanitizedEnvelope {
                subject,
                body_text: body,
                attachments: attachments
                    .into_iter()
                    .map(|a| SanitizedAttachment {
                        filename: a.filename,
                        content_type: a.content_type,
                        data: a.data,
                    })
                    .collect(),
                coarse_epoch_utc: ep,
                burn_after_read,
            };
            match queue_mail_for_target(shared, &to_petname, env).await {
                Ok((msg_id_hex, chunks)) => ControlResponse::OkQueued { msg_id_hex, chunks },
                Err(e) => ControlResponse::Err { message: e },
            }
        }
        ControlRequest::ListInbox => {
            let v = shared.vault.lock().unwrap();
            let messages = v
                .list_messages()
                .iter()
                .map(|m| InboxSummary {
                    id_hex: hex_encode(&m.id),
                    petname: m.petname.clone(),
                    direction: match m.direction {
                        MessageDirection::Inbound => "IN".to_string(),
                        MessageDirection::Outbound => "OUT".to_string(),
                    },
                    subject: m.subject_preview.clone(),
                    epoch_utc: m.epoch_utc,
                    burn_after_read: m.burn_after_read,
                    read: m.read,
                })
                .collect();
            ControlResponse::OkInbox { messages }
        }
        ControlRequest::ReadMessage {
            id_hex,
            trigger_burn,
        } => {
            let Some(id) = hex_decode_16(&id_hex) else {
                return ControlResponse::Err {
                    message: "invalid message id hex".into(),
                };
            };
            let mut v = shared.vault.lock().unwrap();
            match v.read_message(&id, trigger_burn) {
                Ok((meta, body, burned_now)) => ControlResponse::OkRead {
                    message: ReadMessageOutput {
                        id_hex,
                        petname: meta.petname,
                        subject: body.subject,
                        body_text: body.body_text,
                        attachments: body
                            .attachments
                            .into_iter()
                            .map(|a| AttachmentDto {
                                filename: a.filename,
                                content_type: a.content_type,
                                data: a.data,
                            })
                            .collect(),
                        epoch_utc: meta.epoch_utc,
                        burn_after_read: meta.burn_after_read,
                        burned_now,
                    },
                },
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::BurnMessage { id_hex } => {
            let Some(id) = hex_decode_16(&id_hex) else {
                return ControlResponse::Err {
                    message: "invalid message id hex".into(),
                };
            };
            let mut v = shared.vault.lock().unwrap();
            match v.burn_message(&id) {
                Ok(()) => ControlResponse::OkUnit,
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
    }
}

async fn handle_control_conn(
    stream: TcpStream,
    shared: Arc<SharedState>,
    expected_token: &str,
) -> Result<(), std::io::Error> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);
    let mut line = String::new();
    while lines.read_line(&mut line).await? > 0 {
        let resp = match serde_json::from_str::<ControlEnvelope>(line.trim()) {
            Ok(env) if env.token == expected_token => {
                handle_control_request(&shared, env.req).await
            }
            Ok(_) => ControlResponse::Err {
                message: "invalid control token".into(),
            },
            Err(e) => ControlResponse::Err {
                message: format!("malformed control request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp)
            .unwrap_or_else(|_| "{\"result\":\"Err\",\"message\":\"encode failed\"}".to_string());
        out.push('\n');
        writer.write_all(out.as_bytes()).await?;
        line.clear();
    }
    Ok(())
}

pub async fn send_control_request(
    control_file: &Path,
    req: ControlRequest,
) -> Result<ControlResponse, String> {
    let raw = std::fs::read_to_string(control_file).map_err(|e| {
        format!(
            "failed reading control file {}: {e}",
            control_file.display()
        )
    })?;
    let info: ControlFileInfo = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid control file {}: {e}", control_file.display()))?;
    let mut stream = TcpStream::connect(&info.addr)
        .await
        .map_err(|e| format!("failed connecting to daemon at {}: {e}", info.addr))?;
    let env = ControlEnvelope {
        token: info.token,
        req,
    };
    let mut json = serde_json::to_string(&env).map_err(|e| e.to_string())?;
    json.push('\n');
    stream
        .write_all(json.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str::<ControlResponse>(line.trim()).map_err(|e| e.to_string())
}

fn write_control_file(path: &Path, addr: SocketAddr, token: &str) -> Result<(), DaemonError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let info = ControlFileInfo {
        addr: addr.to_string(),
        token: token.to_string(),
    };
    let json = serde_json::to_string_pretty(&info).map_err(|_| DaemonError::Serialization)?;
    std::fs::write(path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn hex_decode_16(s: &str) -> Option<[u8; 16]> {
    let s = s.trim();
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16)? as u8;
        let lo = (chunk[1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}
