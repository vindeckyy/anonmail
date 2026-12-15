use crate::rpc::{
    hex_decode_16, hex_encode, ApprovedContactDto, ContactDto, MessageAttachmentDto, OverviewDto,
    QuarantinedIntroDto,
};
use anonmail_airlock::{
    ensure_loopback,
    imap_local::{
        ImapAirlockConfig, ImapAirlockServer, ImapMailboxBackend, ImapMessageSummary,
        ImapStoredMessage,
    },
    sanitizer::{
        is_active_attachment, sanitize_alias, sanitize_attachment_content_type, sanitize_filename,
        sanitize_petname, scrub_jpeg_metadata, scrub_png_metadata, SanitizedAttachment,
        SanitizedEnvelope,
    },
    smtp_local::{SmtpAirlockConfig, SmtpAirlockServer},
};
use anonmail_crypto::{
    pir::{recombine_pir, PirMask, PirQueryPair},
    pq_ratchet::{
        derive_intro_slot_material, intro_replay_key, pq_rekey_generation, BilateralRatchet,
        EpochSlotMaterial, PendingContactInvite, PqRekeyCommit, INTRO_BUCKET_SIZE, MAX_SKIP_EPOCHS,
    },
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler,
        DEFAULT_ASSEMBLY_TTL_EPOCHS, DEFAULT_MAX_BUFFERED_BYTES, DEFAULT_MAX_PENDING_MESSAGES,
        FLAG_BURN_AFTER_READ, FLAG_PQ_RATCHET_CONTROL,
    },
    vdpf::VdpfKey,
    DEFAULT_DOMAIN_BITS, PURB_LEN,
};
use anonmail_daemon::{
    clearnet::{
        build_clearnet_beacon_with_expiry, derive_beacon_pq_fingerprint,
        fetch_clearnet_beacon_verified, parse_clearnet_recipient, quorum_rpc_exchange,
        split_purb_xor_shares, ClearnetGatewayConfig, ClearnetGatewayHandle, ClearnetGatewayServer,
        PinnedQuorumPair,
    },
    engine::{QuorumPairConfig, DEFAULT_EPOCH_MS, MAX_QUARANTINED_INTROS},
    quorum_server::{
        current_unix_ms, epoch_from_unix_ms, QuorumPeerHandle, QuorumPeerServer, QuorumWireMessage,
        FIXED_PIR_BATCH_SIZE,
    },
    wire::{
        client_pir_req_frame, decode_x25519_pubkey, encode_x25519_pubkey, parse_pinned_endpoint,
        validate_static_pubkey, Socks5Isolation, CLIENT_WRITE_REQ_FRAME,
    },
};
use anonmail_vault::{
    ContactState, DeniableVault, HandleBeaconRecord, MailFolder, MessageDirection, MessageUpdate,
    NewVaultMessage, SentMessageInput, VaultAttachment, VaultContact, VaultError, VaultMessageBody,
    MAX_STORED_BEACONS,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use rand_core::{OsRng, RngCore};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as StdMutex, MutexGuard},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{mpsc, watch, Mutex, Semaphore},
    task::{JoinHandle, JoinSet},
};
use zeroize::Zeroizing;

pub const COLLOCATED_QUORUM_WARNING: &str =
    "Security warning: Quorum Peer 0 and Peer 1 are collocated on the same host or process. \
     A single host compromise exposes both VDPF/PIR shares and removes 2-server metadata privacy. \
     Configure independent remote quorum peer hosts for production use.";

const MAX_SEEN_INTRO_KEYS: usize = 256;
const MAX_PENDING_VAULT_STORES: usize = 128;
const MAX_OUTBOUND_RETRIES: u8 = 8;
const DEFAULT_BEACON_ROTATION_EPOCHS: u64 = 240;
const MAX_CONCURRENT_SMTP_RESOLVES: usize = 8;
const TASK_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// Poison-tolerant standard mutex lock helper (DESK-01).
fn lock_std<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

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

/// Canonical key-only per-pair hint: sorted base64url X25519 static keys.
/// Never leaks private hostnames or `127.0.0.1:port` bind addresses (DESK-12 / XMOD).
pub fn canonical_pair_hint(q: &QuorumPairConfig) -> String {
    let p0 = encode_x25519_pubkey(&q.peer0_pubkey);
    let p1 = encode_x25519_pubkey(&q.peer1_pubkey);
    if p0 <= p1 {
        format!("{p0},{p1}")
    } else {
        format!("{p1},{p0}")
    }
}

/// Extracts and sorts the pinned public keys from a pair hint, accepting either pinned endpoints
/// ("host:port#pk=...") or bare base64url keys. Rejects unpinned/malformed hints with `None`.
pub fn canonical_hint(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 2 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut keys = Vec::with_capacity(2);
    for part in parts {
        let pk = if let Ok((_, Some(pk))) = parse_pinned_endpoint(part) {
            pk
        } else if let Ok(pk) = decode_x25519_pubkey(part) {
            pk
        } else {
            return None;
        };
        validate_static_pubkey(&pk).ok()?;
        keys.push(encode_x25519_pubkey(&pk));
    }
    keys.sort();
    Some(keys.join(","))
}

/// Truthfully evaluates whether a stored attachment's bytes have been scrubbed of active/EXIF metadata (DESK-14 / SYSX-03).
pub fn is_attachment_sanitized(att: &VaultAttachment) -> bool {
    let clean_name = sanitize_filename(Some(&att.filename), 1);
    if is_active_attachment(&att.content_type, &clean_name, &att.data) {
        return false;
    }
    let safe_ct = sanitize_attachment_content_type(&att.content_type);
    if att.data.starts_with(&[0xFF, 0xD8, 0xFF]) || safe_ct == "image/jpeg" {
        scrub_jpeg_metadata(&att.data)
            .map(|cleaned| cleaned == att.data)
            .unwrap_or(false)
    } else if att.data.starts_with(b"\x89PNG\r\n\x1a\n") || safe_ct == "image/png" {
        scrub_png_metadata(&att.data)
            .map(|cleaned| cleaned == att.data)
            .unwrap_or(false)
    } else if safe_ct == "text/plain" {
        std::str::from_utf8(&att.data).is_ok()
    } else {
        false
    }
}

pub fn inspect_stored_attachment(
    att: &VaultAttachment,
    fallback_idx: usize,
) -> MessageAttachmentDto {
    let clean_name = sanitize_filename(Some(&att.filename), fallback_idx);
    let safe_ct = sanitize_attachment_content_type(&att.content_type);
    let sanitized = is_attachment_sanitized(att);
    MessageAttachmentDto {
        filename: clean_name,
        content_type: safe_ct,
        size_bytes: att.data.len(),
        data_base64: BASE64_STD.encode(&att.data),
        sanitized,
    }
}

enum OutboundWorkItem {
    Intro {
        petname: Zeroizing<String>,
        invite_uri: Zeroizing<String>,
        sender_alias: Zeroizing<String>,
        auth_token: Option<Zeroizing<[u8; 32]>>,
        retries: u8,
    },
    DeferredChunks {
        to_petname: Zeroizing<String>,
        msg_id: Zeroizing<[u8; 16]>,
        merkle_root: Zeroizing<[u8; 32]>,
        flags: u8,
        slices: Vec<Zeroizing<Vec<u8>>>,
        retries: u8,
    },
    Chunk {
        to_petname: Zeroizing<String>,
        msg_id: Zeroizing<[u8; 16]>,
        chunk_idx: u16,
        total_chunks: u16,
        flags: u8,
        merkle_root: Zeroizing<[u8; 32]>,
        payload_slice: Zeroizing<Vec<u8>>,
        retries: u8,
    },
    PqOffer {
        to_petname: Zeroizing<String>,
        retries: u8,
    },
    PqAccept {
        to_petname: Zeroizing<String>,
        payload: Zeroizing<Vec<u8>>,
        commit: PqRekeyCommit,
        retries: u8,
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

struct LiveBeaconState {
    handle: String,
    public_url: String,
    public_quorum_urls: Vec<String>,
    rotation_epochs: u64,
    persist_to_vault: bool,
    current: HandleBeaconRecord,
    previous: Option<HandleBeaconRecord>,
    gateway: Option<ClearnetGatewayHandle>,
}

struct PendingEpochShares {
    targets_snapshot: Vec<Vec<usize>>,
    per_pair: Vec<BTreeMap<usize, [u8; PURB_LEN]>>,
    slice_done_pairs: Vec<bool>,
    rr_cursor: usize,
    completed_slices: bool,
}

#[derive(Default)]
struct RuntimeCounters {
    real_ticks: u64,
    chaff_ticks: u64,
    last_sealed_epoch: u64,
    last_fs_commit_epoch: u64,
    vault_dirty: bool,
}

/// Volatile runtime state preserved across `configure_network` restarts (DESK-04).
pub struct PreservedRuntimeState {
    outbound_queue: VecDeque<OutboundWorkItem>,
    assembler: ChunkAssembler,
    quarantined_intros: VecDeque<QuarantinedIntroEntry>,
    seen_intro_keys: VecDeque<Zeroizing<[u8; 32]>>,
    pending_vault_stores: VecDeque<NewVaultMessage>,
}

impl Default for PreservedRuntimeState {
    fn default() -> Self {
        Self {
            outbound_queue: VecDeque::new(),
            assembler: ChunkAssembler::with_limits(
                DEFAULT_MAX_PENDING_MESSAGES,
                DEFAULT_MAX_BUFFERED_BYTES,
                DEFAULT_ASSEMBLY_TTL_EPOCHS,
            ),
            quarantined_intros: VecDeque::new(),
            seen_intro_keys: VecDeque::new(),
            pending_vault_stores: VecDeque::new(),
        }
    }
}

pub struct RuntimeShared {
    vault: StdMutex<Option<DeniableVault>>,
    outbound_queue: StdMutex<VecDeque<OutboundWorkItem>>,
    counters: StdMutex<RuntimeCounters>,
    assembler: StdMutex<ChunkAssembler>,
    last_scanned_epoch: StdMutex<Option<u64>>,
    pending_epoch_shares: StdMutex<BTreeMap<u64, PendingEpochShares>>,
    pending_vault_stores: StdMutex<VecDeque<NewVaultMessage>>,
    live_beacon: StdMutex<Option<LiveBeaconState>>,
    quarantined_intros: StdMutex<VecDeque<QuarantinedIntroEntry>>,
    seen_intro_keys: StdMutex<VecDeque<Zeroizing<[u8; 32]>>>,
    self_loopback_intro_keys: StdMutex<HashSet<[u8; 32]>>,
    pub own_beacon_url: StdMutex<Option<String>>,
    pub embedded_local: bool,
    pub beacon_polling_enabled: bool,
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub quorum_pairs: Vec<QuorumPairConfig>,
    pub socks5_proxy: Option<SocketAddr>,
    pub pir_batches_per_epoch: usize,
    shutdown_rx: watch::Receiver<bool>,
}

impl RuntimeShared {
    pub fn with_vault<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&DeniableVault) -> Result<R, String>,
    {
        let guard = lock_std(&self.vault);
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        f(vault)
    }

    pub fn with_vault_mut<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&mut DeniableVault) -> Result<R, String>,
    {
        let mut guard = lock_std(&self.vault);
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        f(vault)
    }

    pub fn pinned_quorum_hints(&self) -> Vec<String> {
        self.quorum_pairs.iter().map(canonical_pair_hint).collect()
    }

    /// A recipient's stored hints must match this node's pairs in exact order: N-of-N XOR shares
    /// and pair slot derivations are indexed by `pair_idx`, so mismatched order or unpinned hints
    /// cannot be reconstructed (DESK-03 / DESK-12).
    pub fn recipient_pairs_reachable(&self, hints: &[String]) -> bool {
        if hints.is_empty() {
            return true;
        }
        let local = self.pinned_quorum_hints();
        if hints.len() != local.len() {
            return false;
        }
        let mut remote = Vec::with_capacity(hints.len());
        for h in hints {
            let Some(canon) = canonical_hint(h) else {
                return false;
            };
            remote.push(canon);
        }
        local == remote
    }

    pub fn my_alias_hint(&self) -> String {
        if let Some(ref b) = *lock_std(&self.live_beacon) {
            return b.handle.clone();
        }
        self.with_vault(|v| {
            Ok(v.primary_handle_beacon()
                .map(|b| b.handle.clone())
                .unwrap_or_else(|| "desktop".to_string()))
        })
        .unwrap_or_else(|_| "desktop".to_string())
    }

    fn take_preserved_state(&self) -> PreservedRuntimeState {
        PreservedRuntimeState {
            outbound_queue: std::mem::take(&mut *lock_std(&self.outbound_queue)),
            assembler: std::mem::replace(
                &mut *lock_std(&self.assembler),
                ChunkAssembler::with_limits(
                    DEFAULT_MAX_PENDING_MESSAGES,
                    DEFAULT_MAX_BUFFERED_BYTES,
                    DEFAULT_ASSEMBLY_TTL_EPOCHS,
                ),
            ),
            quarantined_intros: std::mem::take(&mut *lock_std(&self.quarantined_intros)),
            seen_intro_keys: std::mem::take(&mut *lock_std(&self.seen_intro_keys)),
            pending_vault_stores: std::mem::take(&mut *lock_std(&self.pending_vault_stores)),
        }
    }

    fn wipe_volatile_state(&self) {
        lock_std(&self.outbound_queue).clear();
        *lock_std(&self.assembler) = ChunkAssembler::with_limits(
            DEFAULT_MAX_PENDING_MESSAGES,
            DEFAULT_MAX_BUFFERED_BYTES,
            DEFAULT_ASSEMBLY_TTL_EPOCHS,
        );
        lock_std(&self.quarantined_intros).clear();
        lock_std(&self.seen_intro_keys).clear();
        lock_std(&self.self_loopback_intro_keys).clear();
        lock_std(&self.pending_epoch_shares).clear();
        lock_std(&self.pending_vault_stores).clear();
        *lock_std(&self.live_beacon) = None;
        *lock_std(&self.own_beacon_url) = None;
    }

    fn should_poll_beacons(&self) -> bool {
        self.beacon_polling_enabled || !lock_std(&self.self_loopback_intro_keys).is_empty()
    }
}

struct VaultImapAdapter {
    shared: Arc<RuntimeShared>,
}

impl ImapMailboxBackend for VaultImapAdapter {
    fn epoch_duration_ms(&self) -> u64 {
        self.shared.epoch_ms
    }

    fn list_summaries(&self) -> Result<Vec<ImapMessageSummary>, String> {
        self.shared.with_vault(|v| {
            Ok(v.list_messages()
                .iter()
                .filter(|meta| meta.folder == MailFolder::Inbox)
                .map(|meta| ImapMessageSummary {
                    uid: meta.imap_uid,
                    petname: meta.petname.clone(),
                    subject: meta.subject_preview.clone(),
                    coarse_epoch_utc: meta.epoch_utc,
                    burn_after_read: meta.burn_after_read,
                    seen: meta.read,
                })
                .collect())
        })
    }

    fn get_message(&self, uid: u32) -> Result<Option<ImapStoredMessage>, String> {
        self.shared.with_vault_mut(|v| {
            let maybe_id = v
                .list_messages()
                .iter()
                .find(|m| m.folder == MailFolder::Inbox && m.imap_uid == uid)
                .map(|m| m.id);
            let Some(msg_id) = maybe_id else {
                return Ok(None);
            };
            let (meta, body) = v.peek_message(&msg_id).map_err(|e| e.to_string())?;
            Ok(Some(ImapStoredMessage {
                uid: meta.imap_uid,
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
                            sanitized: is_attachment_sanitized(a),
                        })
                        .collect(),
                    coarse_epoch_utc: meta.epoch_utc,
                    burn_after_read: meta.burn_after_read,
                },
                seen: meta.read,
            }))
        })
    }

    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String> {
        self.shared.with_vault_mut(|v| {
            let ids: Vec<[u8; 16]> = v
                .list_messages()
                .iter()
                .filter(|m| m.folder == MailFolder::Inbox)
                .map(|m| m.id)
                .collect();
            let mut out = Vec::with_capacity(ids.len());
            for msg_id in ids {
                if let Ok((meta, body)) = v.peek_message(&msg_id) {
                    out.push(ImapStoredMessage {
                        uid: meta.imap_uid,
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
                                    sanitized: is_attachment_sanitized(a),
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
        })
    }

    fn mark_seen(&self, uids: &[u32]) -> Result<(), String> {
        self.shared.with_vault_mut(|v| {
            let ids: Vec<[u8; 16]> = v
                .list_messages()
                .iter()
                .filter(|m| m.folder == MailFolder::Inbox && uids.contains(&m.imap_uid))
                .map(|m| m.id)
                .collect();
            if ids.is_empty() {
                return Ok(());
            }
            v.update_messages(
                &ids,
                &MessageUpdate {
                    read: Some(true),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    fn mark_unseen(&self, uids: &[u32]) -> Result<(), String> {
        self.shared.with_vault_mut(|v| {
            let ids: Vec<[u8; 16]> = v
                .list_messages()
                .iter()
                .filter(|m| m.folder == MailFolder::Inbox && uids.contains(&m.imap_uid))
                .map(|m| m.id)
                .collect();
            if ids.is_empty() {
                return Ok(());
            }
            v.update_messages(
                &ids,
                &MessageUpdate {
                    read: Some(false),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    fn burn_uids(&self, uids: &[u32]) -> Result<usize, String> {
        self.shared.with_vault_mut(|v| {
            let ids: Vec<[u8; 16]> = v
                .list_messages()
                .iter()
                .filter(|m| m.folder == MailFolder::Inbox && uids.contains(&m.imap_uid))
                .map(|m| m.id)
                .collect();
            let count = ids.len();
            for id in ids {
                v.burn_message(&id).map_err(|e| e.to_string())?;
            }
            Ok(count)
        })
    }
}

pub struct DesktopDaemonRuntime {
    pub shared: Arc<RuntimeShared>,
    pub vault_path: String,
    pub config: NetworkRuntimeConfig,
    pub embedded_local: bool,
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

impl Drop for DesktopDaemonRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
        let _ = lock_std(&self.shared.vault).take();
        self.shared.wipe_volatile_state();
    }
}

async fn drain_tasks_bounded(tasks: &mut Vec<JoinHandle<()>>) {
    for mut task in tasks.drain(..) {
        if tokio::time::timeout(TASK_SHUTDOWN_TIMEOUT, &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
}

async fn rollback_partial_start(
    shutdown_tx: watch::Sender<bool>,
    mut tasks: Vec<JoinHandle<()>>,
    shared: Arc<RuntimeShared>,
) -> (DeniableVault, PreservedRuntimeState) {
    let _ = shutdown_tx.send(true);
    drain_tasks_bounded(&mut tasks).await;
    let vault = lock_std(&shared.vault)
        .take()
        .expect("vault must still be present during startup rollback");
    let preserved = shared.take_preserved_state();
    shared.wipe_volatile_state();
    (vault, preserved)
}

impl DesktopDaemonRuntime {
    /// Starts the optional embedded Quorum Pair, opt-in Clearnet gateway, opt-in loopback airlocks, and epoch loop.
    pub async fn start(
        vault: DeniableVault,
        vault_path: String,
        config: NetworkRuntimeConfig,
    ) -> Result<Self, Box<(DeniableVault, String)>> {
        Self::start_with_preserved(vault, vault_path, config, PreservedRuntimeState::default())
            .await
            .map_err(|err| {
                let (v, _preserved, msg) = *err;
                Box::new((v, msg))
            })
    }

    /// Starts the runtime while preserving volatile outbound/quarantine/assembler state across restarts.
    /// On any bind or startup error, cleanly shuts down partial tasks and returns `Box<(vault, preserved, err)>` (DESK-04).
    pub async fn start_with_preserved(
        vault: DeniableVault,
        vault_path: String,
        mut config: NetworkRuntimeConfig,
        preserved: PreservedRuntimeState,
    ) -> Result<Self, Box<(DeniableVault, PreservedRuntimeState, String)>> {
        if let Some(smtp) = config.smtp_bind {
            if let Err(e) = ensure_loopback(smtp) {
                return Err(Box::new((vault, preserved, e.to_string())));
            }
        }
        if let Some(imap) = config.imap_bind {
            if let Err(e) = ensure_loopback(imap) {
                return Err(Box::new((vault, preserved, e.to_string())));
            }
        }

        let epoch_ms = config.epoch_ms.max(50);
        config.epoch_ms = epoch_ms;
        let domain_bits = config.domain_bits;
        let beacon_polling_enabled =
            config.http_bind.is_some() || !vault.handle_beacons().is_empty();
        let pir_batches_per_epoch = if beacon_polling_enabled {
            config.pir_batches_per_epoch.max(4)
        } else {
            config.pir_batches_per_epoch.max(1)
        };
        config.pir_batches_per_epoch = pir_batches_per_epoch;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        let embedded_local = config.quorum_pairs.is_empty();
        let (resolved_pairs, hosted_quorum) = if embedded_local {
            let p1 = match QuorumPeerServer::bind_with_seal_addr(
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
            {
                Ok(p) => p,
                Err(e) => {
                    return Err(Box::new((
                        vault,
                        preserved,
                        format!("failed binding embedded quorum peer 1: {e}"),
                    )));
                }
            };

            let p0 = match QuorumPeerServer::bind_with_seal_addr(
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
            {
                Ok(p) => p,
                Err(e) => {
                    return Err(Box::new((
                        vault,
                        preserved,
                        format!("failed binding embedded quorum peer 0: {e}"),
                    )));
                }
            };

            if let Err(e) = p1
                .set_partner_peer(p0.seal_local_addr().to_string(), p0.transport_pub())
                .await
            {
                return Err(Box::new((
                    vault,
                    preserved,
                    format!("failed linking embedded quorum peers: {e}"),
                )));
            }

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
        let PreservedRuntimeState {
            outbound_queue,
            assembler,
            quarantined_intros,
            seen_intro_keys,
            pending_vault_stores,
        } = preserved;

        let shared = Arc::new(RuntimeShared {
            vault: StdMutex::new(Some(vault)),
            outbound_queue: StdMutex::new(outbound_queue),
            counters: StdMutex::new(RuntimeCounters::default()),
            assembler: StdMutex::new(assembler),
            last_scanned_epoch: StdMutex::new(None),
            pending_epoch_shares: StdMutex::new(BTreeMap::new()),
            pending_vault_stores: StdMutex::new(pending_vault_stores),
            live_beacon: StdMutex::new(None),
            quarantined_intros: StdMutex::new(quarantined_intros),
            seen_intro_keys: StdMutex::new(seen_intro_keys),
            self_loopback_intro_keys: StdMutex::new(HashSet::new()),
            own_beacon_url: StdMutex::new(None),
            embedded_local,
            beacon_polling_enabled,
            epoch_ms,
            domain_bits,
            quorum_pairs: resolved_pairs.clone(),
            socks5_proxy: config.socks5_proxy,
            pir_batches_per_epoch,
            shutdown_rx: shutdown_rx.clone(),
        });

        let (smtp_addr, smtp_auth_token) = if let Some(addr) = config.smtp_bind {
            let smtp_cfg = SmtpAirlockConfig::generate_ephemeral();
            let tok = Zeroizing::new(smtp_cfg.auth_token.as_str().to_string());
            let ep_fn = Arc::new(move || epoch_from_unix_ms(current_unix_ms(), epoch_ms));
            match SmtpAirlockServer::bind(addr, smtp_cfg, smtp_tx, ep_fn).await {
                Ok(srv) => {
                    let bound = srv.local_addr().to_string();
                    let shut = shutdown_rx.clone();
                    tasks.push(tokio::spawn(async move {
                        let _ = srv.run(shut).await;
                    }));
                    (Some(bound), Some(tok))
                }
                Err(e) => {
                    let (v, p) = rollback_partial_start(shutdown_tx, tasks, shared).await;
                    return Err(Box::new((
                        v,
                        p,
                        format!("failed binding SMTP airlock: {e}"),
                    )));
                }
            }
        } else {
            (None, None)
        };

        let (imap_addr, imap_auth_token) = if let Some(addr) = config.imap_bind {
            let imap_cfg = ImapAirlockConfig::generate_ephemeral();
            let tok = Zeroizing::new(imap_cfg.auth_token.as_str().to_string());
            let adapter = Arc::new(VaultImapAdapter {
                shared: shared.clone(),
            });
            match ImapAirlockServer::bind(addr, imap_cfg, adapter).await {
                Ok(srv) => {
                    let bound = srv.local_addr().to_string();
                    let shut = shutdown_rx.clone();
                    tasks.push(tokio::spawn(async move {
                        let _ = srv.run(shut).await;
                    }));
                    (Some(bound), Some(tok))
                }
                Err(e) => {
                    let (v, p) = rollback_partial_start(shutdown_tx, tasks, shared).await;
                    return Err(Box::new((
                        v,
                        p,
                        format!("failed binding IMAP airlock: {e}"),
                    )));
                }
            }
        } else {
            (None, None)
        };

        let (clearnet_url, email_alias, beacon_url, pq_fingerprint) = match init_beacon_and_gateway(
            &shared,
            &config,
            &resolved_pairs,
            hosted_quorum,
            &shutdown_rx,
            &mut tasks,
        )
        .await
        {
            Ok(vals) => vals,
            Err(e) => {
                let (v, p) = rollback_partial_start(shutdown_tx, tasks, shared).await;
                return Err(Box::new((v, p, e)));
            }
        };

        *lock_std(&shared.own_beacon_url) = beacon_url.clone();

        let tick_shared = shared.clone();
        let tick_shut = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            run_daemon_loop(tick_shared, smtp_rx, tick_shut).await;
        }));

        Ok(Self {
            shared,
            vault_path,
            config,
            embedded_local,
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

    pub fn shutdown_subscribe(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub async fn shutdown_and_take_vault_with_state(
        mut self,
    ) -> Result<(DeniableVault, PreservedRuntimeState), String> {
        let _ = self.shutdown_tx.send(true);
        drain_tasks_bounded(&mut self.tasks).await;
        let vault = lock_std(&self.shared.vault)
            .take()
            .ok_or_else(|| "vault is already locked".to_string())?;
        let preserved = self.shared.take_preserved_state();
        self.shared.wipe_volatile_state();
        Ok((vault, preserved))
    }

    pub async fn shutdown_and_take_vault(self) -> Result<DeniableVault, String> {
        let (vault, _preserved) = self.shutdown_and_take_vault_with_state().await?;
        Ok(vault)
    }

    /// Deterministically revokes vault access, drops & zeroizes `DeniableVault`, wipes volatile queues,
    /// and drains all runtime tasks even if lingering external tasks briefly hold `Arc<RuntimeShared>` (DESK-01 / SYSX-01).
    pub async fn shutdown_and_drop(mut self) {
        let _ = self.shutdown_tx.send(true);
        let vault = lock_std(&self.shared.vault).take();
        drop(vault);
        self.shared.wipe_volatile_state();
        drain_tasks_bounded(&mut self.tasks).await;
    }

    pub fn purge_contact_volatile_state(&self, petname: &str) {
        {
            let mut q = lock_std(&self.shared.outbound_queue);
            q.retain(|item| match item {
                OutboundWorkItem::Intro { petname: p, .. } => p.as_str() != petname,
                OutboundWorkItem::DeferredChunks { to_petname, .. }
                | OutboundWorkItem::Chunk { to_petname, .. }
                | OutboundWorkItem::PqOffer { to_petname, .. }
                | OutboundWorkItem::PqAccept { to_petname, .. } => to_petname.as_str() != petname,
            });
        }
        {
            let mut p = lock_std(&self.shared.pending_vault_stores);
            p.retain(|msg| msg.petname != petname);
        }
    }

    pub fn rename_contact_volatile_state(&self, from: &str, to: &str) {
        {
            let mut q = lock_std(&self.shared.outbound_queue);
            for item in q.iter_mut() {
                match item {
                    OutboundWorkItem::Intro { petname, .. } if petname.as_str() == from => {
                        *petname = Zeroizing::new(to.to_string());
                    }
                    OutboundWorkItem::DeferredChunks { to_petname, .. }
                    | OutboundWorkItem::Chunk { to_petname, .. }
                    | OutboundWorkItem::PqOffer { to_petname, .. }
                    | OutboundWorkItem::PqAccept { to_petname, .. }
                        if to_petname.as_str() == from =>
                    {
                        *to_petname = Zeroizing::new(to.to_string());
                    }
                    _ => {}
                }
            }
        }
        {
            let mut p = lock_std(&self.shared.pending_vault_stores);
            for msg in p.iter_mut() {
                if msg.petname == from {
                    msg.petname = to.to_string();
                }
            }
        }
    }

    pub fn overview(&self, default_vault_path: &str) -> Result<OverviewDto, String> {
        // Read leaf mutexes strictly outside `with_vault` so `vault` and `live_beacon` never nest.
        let live_fp = lock_std(&self.shared.live_beacon)
            .as_ref()
            .map(|b| derive_beacon_pq_fingerprint(&b.current.invite_uri))
            .or_else(|| self.pq_fingerprint.clone());
        let (last_sealed_epoch, real_ticks, chaff_ticks) = {
            let c = lock_std(&self.shared.counters);
            (
                if c.last_sealed_epoch > 0 {
                    Some(c.last_sealed_epoch)
                } else {
                    None
                },
                c.real_ticks,
                c.chaff_ticks,
            )
        };
        let quarantined_intro_count = lock_std(&self.shared.quarantined_intros).len();
        let (queued_outbound_chunks, pending_intro_names): (usize, Vec<String>) = {
            let q = lock_std(&self.shared.outbound_queue);
            let names = q
                .iter()
                .filter_map(|item| match item {
                    OutboundWorkItem::Intro { petname, .. } => Some(petname.as_str().to_string()),
                    _ => None,
                })
                .collect();
            (q.len(), names)
        };

        let (active_partition, counts, contact_count) = self.shared.with_vault(|v| {
            // Always emit partition-neutral label ("Unlocked Vault") to preserve plausible deniability.
            let active_partition = v.active_partition().neutral_display_label().to_string();
            let counts = v.folder_counts();
            let pending_extra = pending_intro_names
                .iter()
                .filter(|name| v.get_contact(name.as_str()).is_none())
                .count();
            Ok((active_partition, counts, v.contacts().len() + pending_extra))
        })?;

        Ok(OverviewDto {
            unlocked: true,
            vault_path: self.vault_path.clone(),
            default_vault_path: default_vault_path.to_string(),
            active_partition: Some(active_partition),
            daemon_running: true,
            epoch_now: epoch_from_unix_ms(current_unix_ms(), self.shared.epoch_ms),
            epoch_ms: self.shared.epoch_ms,
            last_sealed_epoch,
            real_ticks,
            chaff_ticks,
            queued_outbound_chunks,
            quorum_pair_count: self.shared.quorum_pairs.len(),
            quorum_collocated: self.quorum_collocated,
            quorum_collocation_warning: if self.quorum_collocated {
                Some(COLLOCATED_QUORUM_WARNING.to_string())
            } else {
                None
            },
            contact_count,
            quarantined_intro_count,
            inbox_unread_count: counts.inbox_unread,
            clearnet_url: self.clearnet_url.clone(),
            email_alias: self.email_alias.clone(),
            beacon_url: self.beacon_url.clone(),
            pq_fingerprint: live_fp,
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
            socks5_proxy: self.config.socks5_proxy.map(|a| a.to_string()),
        })
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactDto>, String> {
        let mut out: Vec<ContactDto> = self.shared.with_vault(|v| {
            Ok(v.contacts()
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
                .collect())
        })?;

        let cur_epoch = epoch_from_unix_ms(current_unix_ms(), self.shared.epoch_ms);
        let q = lock_std(&self.shared.outbound_queue);
        for item in q.iter() {
            if let OutboundWorkItem::Intro {
                petname,
                invite_uri,
                ..
            } = item
            {
                if !out.iter().any(|c| c.petname == petname.as_str()) {
                    out.push(ContactDto {
                        petname: petname.as_str().to_string(),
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
        let q = lock_std(&self.shared.quarantined_intros);
        Ok(q.iter()
            .map(|e| QuarantinedIntroDto {
                intro_id_hex: hex_encode(&e.intro_id),
                sender_alias: e.sender_alias.clone(),
                fingerprint: e.ratchet.contact_fingerprint(),
                received_epoch: e.received_epoch,
            })
            .collect())
    }

    /// Persists the approved quarantined contact into the vault BEFORE removing from quarantine
    /// so vault errors never lose a pending introduction (DESK-11).
    pub fn approve_quarantined_intro(
        &self,
        intro_id_hex: &str,
        override_petname: Option<&str>,
    ) -> Result<ApprovedContactDto, String> {
        let target_id = hex_decode_16(intro_id_hex)
            .ok_or_else(|| "invalid quarantined intro id hex".to_string())?;
        let (replay_key, sender_alias, ratchet, quorum_hints, received_epoch) = {
            let q = lock_std(&self.shared.quarantined_intros);
            let entry = q
                .iter()
                .find(|e| e.intro_id == target_id)
                .ok_or_else(|| "quarantined intro not found".to_string())?;
            (
                entry.replay_key,
                entry.sender_alias.clone(),
                entry.ratchet.clone(),
                entry.quorum_hints.clone(),
                entry.received_epoch,
            )
        };

        let desired = override_petname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&sender_alias);
        let fingerprint = ratchet.contact_fingerprint();
        let petname = self.shared.with_vault_mut(|v| {
            let name = allocate_unique_contact_name(v, desired, &replay_key);
            v.upsert_contact(VaultContact {
                petname: name.clone(),
                state: ContactState::Active(ratchet),
                quorum_hints,
                created_epoch: received_epoch,
                last_sync_epoch: received_epoch,
            })
            .map_err(|e| e.to_string())?;
            Ok(name)
        })?;

        {
            let mut q = lock_std(&self.shared.quarantined_intros);
            if let Some(pos) = q.iter().position(|e| e.intro_id == target_id) {
                q.remove(pos);
            }
        }

        // Bounded retro-scan: rewind scan cursor back to received_epoch (clamped to MAX_SKIP_EPOCHS)
        // so any messages sent while quarantined are recovered at constant rate.
        let cur_ep = epoch_from_unix_ms(current_unix_ms(), self.shared.epoch_ms);
        let floor = cur_ep.saturating_sub(MAX_SKIP_EPOCHS);
        let rewind_to = received_epoch.max(floor);
        {
            let mut last = lock_std(&self.shared.last_scanned_epoch);
            if last.is_some_and(|prev| prev > rewind_to) {
                *last = Some(rewind_to);
            }
        }
        {
            let mut pending = lock_std(&self.shared.pending_epoch_shares);
            pending.retain(|&ep, _| ep <= rewind_to);
        }

        Ok(ApprovedContactDto {
            petname,
            fingerprint,
        })
    }

    pub fn reject_quarantined_intro(&self, intro_id_hex: &str) -> Result<(), String> {
        let target_id = hex_decode_16(intro_id_hex)
            .ok_or_else(|| "invalid quarantined intro id hex".to_string())?;
        let mut q = lock_std(&self.shared.quarantined_intros);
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
        lock_std(&self.shared.outbound_queue).push_back(OutboundWorkItem::Intro {
            petname: Zeroizing::new(petname),
            invite_uri: Zeroizing::new(invite_uri),
            sender_alias: Zeroizing::new(sender_alias),
            auth_token,
            retries: 0,
        });
    }

    pub async fn queue_outbound_mail(
        &self,
        to_target: &str,
        env: SanitizedEnvelope,
    ) -> Result<([u8; 16], usize, String), String> {
        queue_mail_for_target(&self.shared, to_target, env).await
    }

    /// Deterministically executes one outbound + inbound PIR tick at the supplied epochs.
    pub async fn tick_epoch_manual(&self, write_epoch: u64, read_epoch: u64) {
        maybe_rotate_clearnet_beacon(&self.shared, write_epoch).await;
        run_outbound_tick(&self.shared, write_epoch).await;
        run_inbound_pir_tick(&self.shared, read_epoch).await;
    }

    pub fn seen_intro_keys_len(&self) -> usize {
        lock_std(&self.shared.seen_intro_keys).len()
    }

    pub fn pending_vault_stores_len(&self) -> usize {
        lock_std(&self.shared.pending_vault_stores).len()
    }

    pub fn queued_outbound_len(&self) -> usize {
        lock_std(&self.shared.outbound_queue).len()
    }

    pub fn beacon_expires_epoch(&self) -> Option<u64> {
        lock_std(&self.shared.live_beacon)
            .as_ref()
            .and_then(|b| b.current.pending.expires_epoch)
    }

    pub fn set_last_scanned_epoch(&self, epoch: Option<u64>) {
        *lock_std(&self.shared.last_scanned_epoch) = epoch;
    }
}

/// Submits an end-to-end X25519 + ML-KEM-768 + VDPF drop targeting this runtime's active beacon.
/// Runs without holding the controller mutex and cancels promptly on `LockVault` shutdown (DESK-07).
pub async fn send_loopback_demo_drop_shared(
    shared: Arc<RuntimeShared>,
    mut shutdown_rx: watch::Receiver<bool>,
    sender_alias: &str,
    subject: &str,
    body_text: &str,
    burn_after_read: bool,
) -> Result<(String, usize), String> {
    if *shutdown_rx.borrow() {
        return Err("vault is locked".to_string());
    }
    let beacon = {
        let live = lock_std(&shared.live_beacon)
            .as_ref()
            .map(|b| b.current.clone());
        match live {
            Some(b) => b,
            None => shared.with_vault(|v| {
                v.primary_handle_beacon()
                    .cloned()
                    .ok_or_else(|| "no active handle beacon in unlocked vault".to_string())
            })?,
        }
    };
    if shared.quorum_pairs.is_empty() {
        return Err("no quorum pairs configured".to_string());
    }

    let pairs = shared.quorum_pairs.clone();
    let num_slots = 1usize << shared.domain_bits;
    let now_ms = current_unix_ms();
    let cur_ep = epoch_from_unix_ms(now_ms, shared.epoch_ms);
    let in_ep = (now_ms % (shared.epoch_ms as u128)) as u64;
    let margin_ms = (shared.epoch_ms / 5).clamp(50, 2_000);
    let mut intro_epoch = if in_ep.saturating_add(margin_ms) >= shared.epoch_ms {
        cur_ep + 1
    } else {
        cur_ep
    };

    let clean_alias = if sender_alias.trim().is_empty() {
        "loopback-drop"
    } else {
        sender_alias.trim()
    };

    let mut accepted = BilateralRatchet::accept_invite_with_options(
        &beacon.invite_uri,
        intro_epoch,
        num_slots,
        clean_alias,
        None,
    )
    .map_err(|e| format!("PQ encapsulation failed: {e}"))?;

    let intro_rk = intro_replay_key(
        &accepted.intro_purb,
        &beacon.pending.intro_seed,
        intro_epoch,
        num_slots,
    )
    .map_err(|e| format!("failed computing intro replay key: {e}"))?;
    lock_std(&shared.self_loopback_intro_keys).insert(intro_rk);

    if let Err(retry_epoch) = submit_intro_purb_across_quorums_checked(
        &pairs,
        shared.domain_bits,
        intro_epoch,
        &beacon.pending.intro_seed,
        accepted.intro_slot_primary,
        &accepted.intro_purb,
        shared.socks5_proxy,
    )
    .await
    {
        lock_std(&shared.self_loopback_intro_keys).remove(&intro_rk);
        intro_epoch = retry_epoch;
        wait_until_epoch_writable_cancellable(intro_epoch, shared.epoch_ms, &mut shutdown_rx)
            .await?;
        accepted = BilateralRatchet::accept_invite_with_options(
            &beacon.invite_uri,
            intro_epoch,
            num_slots,
            clean_alias,
            None,
        )
        .map_err(|e| format!("PQ encapsulation retry failed: {e}"))?;

        let retry_rk = intro_replay_key(
            &accepted.intro_purb,
            &beacon.pending.intro_seed,
            intro_epoch,
            num_slots,
        )
        .map_err(|e| format!("failed computing retry intro replay key: {e}"))?;
        lock_std(&shared.self_loopback_intro_keys).insert(retry_rk);

        if submit_intro_purb_across_quorums_checked(
            &pairs,
            shared.domain_bits,
            intro_epoch,
            &beacon.pending.intro_seed,
            accepted.intro_slot_primary,
            &accepted.intro_purb,
            shared.socks5_proxy,
        )
        .await
        .is_err()
        {
            lock_std(&shared.self_loopback_intro_keys).remove(&retry_rk);
            return Err("quorum peer rejected VDPF share for intro epoch".to_string());
        }
    }

    let env = SanitizedEnvelope {
        subject: subject.to_string(),
        body_text: body_text.to_string(),
        attachments: Vec::new(),
        coarse_epoch_utc: intro_epoch + 1,
        burn_after_read,
    };
    let serialized = Zeroizing::new(
        postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?,
    );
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
        wait_until_epoch_writable_cancellable(send_ep, shared.epoch_ms, &mut shutdown_rx).await?;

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
            shared.domain_bits,
            send_ep,
            &mat,
            &purb,
            shared.socks5_proxy,
        )
        .await
        {
            send_ep = retry_ep.max(send_ep + 1);
            wait_until_epoch_writable_cancellable(send_ep, shared.epoch_ms, &mut shutdown_rx)
                .await?;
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
                shared.domain_bits,
                send_ep,
                &retry_mat,
                &retry_purb,
                shared.socks5_proxy,
            )
            .await
            .map_err(|_| "quorum peer rejected VDPF share for message chunk".to_string())?;
        }
        next_send_ep = send_ep + 1;
    }

    Ok((hex_encode(&msg_id), total_chunks as usize))
}

async fn wait_until_epoch_writable_cancellable(
    target_epoch: u64,
    epoch_ms: u64,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    loop {
        if *shutdown_rx.borrow() {
            return Err("vault is locked".to_string());
        }
        let now_ms = current_unix_ms();
        let cur_ep = epoch_from_unix_ms(now_ms, epoch_ms);
        if target_epoch <= cur_ep.saturating_add(1) {
            return Ok(());
        }
        let elapsed_in_ep = (now_ms % (epoch_ms as u128)) as u64;
        let rem_ms = epoch_ms.saturating_sub(elapsed_in_ep);
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return Err("vault is locked".to_string());
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(rem_ms.clamp(10, 250))) => {}
        }
    }
}

fn is_persisted_beacon_valid(rec: &HandleBeaconRecord, clean_handle: &str, cur_ep: u64) -> bool {
    if rec.handle != clean_handle {
        return false;
    }
    let Ok(bundle) = PendingContactInvite::parse_invite_uri(&rec.invite_uri) else {
        return false;
    };
    if let Some(exp) = bundle.expires_epoch {
        if cur_ep > exp {
            return false;
        }
    }
    true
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
    let pair_hints = shared.pinned_quorum_hints();
    let rotation_epochs = DEFAULT_BEACON_ROTATION_EPOCHS;
    let cur_ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);

    let Some(http_bind) = config.http_bind else {
        // Keep ephemeral beacon strictly in RAM unless persist_beacon is true so Outer unlock writes zero bytes.
        let (current, previous) = shared.with_vault_mut(|v| {
            let valid: Vec<HandleBeaconRecord> = v
                .handle_beacons()
                .iter()
                .filter(|b| is_persisted_beacon_valid(b, &clean_handle, cur_ep))
                .cloned()
                .collect();
            if let Some(first) = valid.first().cloned() {
                let prev = valid.get(1).cloned();
                return Ok((first, prev));
            }
            let expires = Some(cur_ep.saturating_add(rotation_epochs));
            let (pending, uri) =
                PendingContactInvite::generate_public_beacon(pair_hints.clone(), expires)
                    .map_err(|e| e.to_string())?;
            let rec = HandleBeaconRecord {
                handle: clean_handle.clone(),
                public_url: String::new(),
                invite_uri: uri,
                pending,
                created_epoch: cur_ep,
            };
            if config.persist_beacon {
                v.set_handle_beacons(vec![rec.clone()])
                    .map_err(|e| e.to_string())?;
            }
            Ok((rec, None))
        })?;
        let fp = derive_beacon_pq_fingerprint(&current.invite_uri);
        *lock_std(&shared.live_beacon) = Some(LiveBeaconState {
            handle: clean_handle,
            public_url: String::new(),
            public_quorum_urls: config.public_quorum_urls.clone(),
            rotation_epochs,
            persist_to_vault: config.persist_beacon,
            current,
            previous,
            gateway: None,
        });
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

    let (current, previous) = shared.with_vault_mut(|v| {
        let valid: Vec<HandleBeaconRecord> = v
            .handle_beacons()
            .iter()
            .filter(|b| is_persisted_beacon_valid(b, &clean_handle, cur_ep))
            .cloned()
            .collect();
        if let Some(mut first) = valid.first().cloned() {
            let prev = valid.get(1).cloned();
            if config.persist_beacon && first.public_url != resolved_public {
                first.public_url = resolved_public.clone();
                let mut to_store = vec![first.clone()];
                if let Some(ref p) = prev {
                    to_store.push(p.clone());
                }
                to_store.truncate(MAX_STORED_BEACONS);
                v.set_handle_beacons(to_store).map_err(|e| e.to_string())?;
            }
            return Ok((first, prev));
        }
        let expires = Some(cur_ep.saturating_add(rotation_epochs));
        let (pending, uri) =
            PendingContactInvite::generate_public_beacon(pair_hints.clone(), expires)
                .map_err(|e| e.to_string())?;
        let rec = HandleBeaconRecord {
            handle: clean_handle.clone(),
            public_url: resolved_public.clone(),
            invite_uri: uri,
            pending,
            created_epoch: cur_ep,
        };
        if config.persist_beacon {
            v.set_handle_beacons(vec![rec.clone()])
                .map_err(|e| e.to_string())?;
        }
        Ok((rec, None))
    })?;

    let expires_epoch = current
        .pending
        .expires_epoch
        .unwrap_or_else(|| current.created_epoch.saturating_add(rotation_epochs));

    let beacon = build_clearnet_beacon_with_expiry(
        &clean_handle,
        &resolved_public,
        &current.invite_uri,
        config.public_quorum_urls.clone(),
        shared.epoch_ms,
        shared.domain_bits,
        expires_epoch,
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
    let gw_handle = srv.handle();

    *lock_std(&shared.live_beacon) = Some(LiveBeaconState {
        handle: clean_handle,
        public_url: resolved_public,
        public_quorum_urls: config.public_quorum_urls.clone(),
        rotation_epochs,
        persist_to_vault: config.persist_beacon,
        current,
        previous,
        gateway: Some(gw_handle),
    });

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

async fn maybe_rotate_clearnet_beacon(shared: &Arc<RuntimeShared>, current_epoch: u64) {
    let (persist_beacons, maybe_update) = {
        let mut guard = lock_std(&shared.live_beacon);
        let Some(ref mut state) = *guard else {
            return;
        };
        if state.gateway.is_none() {
            return;
        }
        let next_due = state
            .current
            .created_epoch
            .saturating_add(state.rotation_epochs);
        if current_epoch < next_due {
            return;
        }
        let pair_hints = shared.pinned_quorum_hints();
        let expires_epoch = current_epoch.saturating_add(state.rotation_epochs);
        let Ok((new_pending, new_uri)) =
            PendingContactInvite::generate_public_beacon(pair_hints, Some(expires_epoch))
        else {
            return;
        };
        let new_rec = HandleBeaconRecord {
            handle: state.handle.clone(),
            public_url: state.public_url.clone(),
            invite_uri: new_uri.clone(),
            pending: new_pending,
            created_epoch: current_epoch,
        };
        let Ok(new_beacon) = build_clearnet_beacon_with_expiry(
            &state.handle,
            &state.public_url,
            &new_uri,
            state.public_quorum_urls.clone(),
            shared.epoch_ms,
            shared.domain_bits,
            expires_epoch,
        ) else {
            return;
        };

        let old_current = std::mem::replace(&mut state.current, new_rec.clone());
        state.previous = Some(old_current.clone());
        let persist = if state.persist_to_vault {
            let mut to_store = vec![new_rec, old_current];
            to_store.truncate(MAX_STORED_BEACONS);
            Some(to_store)
        } else {
            None
        };
        (persist, state.gateway.clone().map(|gw| (gw, new_beacon)))
    };

    // Persist AFTER releasing `live_beacon` so `live_beacon` and `vault` never nest.
    if let Some(to_store) = persist_beacons {
        if shared
            .with_vault_mut(|v| v.set_handle_beacons(to_store).map_err(|e| e.to_string()))
            .is_err()
        {
            lock_std(&shared.counters).vault_dirty = true;
        }
    }

    if let Some((gw, beacon)) = maybe_update {
        gw.update_beacon(beacon).await;
    }
}

/// Computes a 128-bit contact fingerprint matching `BilateralRatchet::contact_fingerprint` (DEP-02 / M-04).
pub fn contact_fingerprint(state: &ContactState) -> String {
    match state {
        ContactState::Active(r) => r.contact_fingerprint(),
        ContactState::PendingIntro(p) => {
            let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(
                "nmep-v1-pending-intro-fp-v2",
            ));
            hasher.update(&p.intro_seed);
            let digest = hasher.finalize();
            let b = digest.as_bytes();
            format!(
                "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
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
        let mut last_g = lock_std(&shared.last_scanned_epoch);
        if last_g.is_none() {
            *last_g = if shared.embedded_local {
                Some(last_write_epoch)
            } else {
                Some(last_write_epoch.saturating_sub(2))
            };
        }
    }
    let epoch_tick_lock = Mutex::new(());
    let mut smtp_open = true;
    let smtp_resolve_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SMTP_RESOLVES));
    let mut smtp_resolve_tasks: JoinSet<()> = JoinSet::new();

    // Fixed-cadence interval avoids resetting the tick timer on SMTP traffic (DESK-07).
    let tick_period = Duration::from_millis((epoch_ms / 10).max(20));
    let mut poll_interval =
        tokio::time::interval_at(tokio::time::Instant::now() + tick_period, tick_period);
    poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        while smtp_resolve_tasks.try_join_next().is_some() {}

        tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_smtp = smtp_rx.recv(), if smtp_open => {
                match maybe_smtp {
                    Some(mail) => {
                        for rcpt in mail.recipients {
                            let env = mail.envelope.clone();
                            // Offload clearnet beacon resolution onto a bounded task so slow HTTP
                            // never stalls the constant-rate epoch ticker (DESK-07).
                            if let Ok(permit) = smtp_resolve_sem.clone().try_acquire_owned() {
                                let sh = shared.clone();
                                smtp_resolve_tasks.spawn(async move {
                                    let _permit = permit;
                                    if let Ok((msg_id, _chunks, petname)) =
                                        queue_mail_for_target(&sh, &rcpt, env.clone()).await
                                    {
                                        let _ = sh.with_vault_mut(|v| {
                                            v.record_sent_message(SentMessageInput {
                                                id: msg_id,
                                                petname,
                                                to_target: rcpt,
                                                epoch_utc: env.coarse_epoch_utc,
                                                burn_after_read: env.burn_after_read,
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
                                            })
                                            .map_err(|e| e.to_string())
                                        });
                                    }
                                });
                            }
                        }
                    }
                    None => {
                        smtp_open = false;
                    }
                }
            }
            _ = poll_interval.tick() => {
                if *shutdown.borrow() {
                    break;
                }
                let _guard = epoch_tick_lock.lock().await;
                let now_ms = current_unix_ms();
                let cur_ep = epoch_from_unix_ms(now_ms, epoch_ms);
                let in_epoch_ms = (now_ms % (epoch_ms as u128)) as u64;
                if cur_ep > last_write_epoch && in_epoch_ms >= (epoch_ms / 10) {
                    last_write_epoch = cur_ep;
                    maybe_rotate_clearnet_beacon(&shared, cur_ep).await;
                    run_outbound_tick(&shared, cur_ep).await;
                    run_inbound_pir_tick(&shared, cur_ep.saturating_sub(1)).await;
                    let _ = shared.with_vault_mut(|v| {
                        let _ = v.sweep_expired(cur_ep);
                        Ok(())
                    });
                }
            }
        }
    }

    smtp_resolve_tasks.abort_all();
    while smtp_resolve_tasks.join_next().await.is_some() {}
}

pub async fn queue_mail_for_target(
    shared: &Arc<RuntimeShared>,
    target: &str,
    env: SanitizedEnvelope,
) -> Result<([u8; 16], usize, String), String> {
    let serialized = Zeroizing::new(
        postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?,
    );
    let flags = if env.burn_after_read {
        FLAG_BURN_AFTER_READ
    } else {
        0
    };
    let (msg_id, merkle_root, raw_slices) =
        plan_purb_chunks(&serialized, flags).map_err(|e| e.to_string())?;
    let total_chunks = raw_slices.len();
    let slices: Vec<Zeroizing<Vec<u8>>> = raw_slices.into_iter().map(Zeroizing::new).collect();

    if let Some(parsed) = parse_clearnet_recipient(target) {
        let contact_key = parsed.email_alias.clone();
        let already_ready = shared.with_vault(|v| {
            if let Some(contact) = v.get_contact(&contact_key) {
                if matches!(contact.state, ContactState::Active(_)) {
                    if !shared.recipient_pairs_reachable(&contact.quorum_hints) {
                        return Err(
                            "contact quorum pairs do not match configured quorum pairs".to_string()
                        );
                    }
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        if already_ready {
            push_immediate_chunks(shared, &contact_key, msg_id, merkle_root, flags, slices);
            return Ok((msg_id, total_chunks, contact_key));
        }

        if !has_pending_intro_for(shared, &contact_key) {
            let allow_loopback =
                lock_std(&shared.own_beacon_url).as_deref() == Some(parsed.beacon_url.as_str());
            let mut shut = shared.shutdown_rx.clone();
            if *shut.borrow() {
                return Err("vault is locked".to_string());
            }
            let cur_ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
            let beacon = tokio::select! {
                res = shut.changed() => {
                    if res.is_err() || *shut.borrow() {
                        return Err("vault is locked".to_string());
                    }
                    return Err("vault is locked".to_string());
                }
                res = fetch_clearnet_beacon_verified(
                    &parsed.beacon_url,
                    shared.socks5_proxy,
                    allow_loopback,
                    Some(cur_ep),
                ) => {
                    res.map_err(|e| format!("failed resolving clearnet URL {}: {e}", parsed.beacon_url))?
                }
            };
            let bundle = PendingContactInvite::parse_invite_uri(&beacon.invite_uri)
                .map_err(|e| format!("invalid invite URI in clearnet beacon: {e}"))?;
            if !shared.recipient_pairs_reachable(&bundle.quorum_hints) {
                return Err(
                    "recipient beacon quorum pairs do not match configured quorum pairs"
                        .to_string(),
                );
            }
            // Ensure vault is still unlocked after network await.
            shared.with_vault(|_| Ok(()))?;
            let alias = shared.my_alias_hint();
            lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::Intro {
                petname: Zeroizing::new(contact_key.clone()),
                invite_uri: Zeroizing::new(beacon.invite_uri),
                sender_alias: Zeroizing::new(alias),
                auth_token: None,
                retries: 0,
            });
        }

        lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::DeferredChunks {
            to_petname: Zeroizing::new(contact_key.clone()),
            msg_id: Zeroizing::new(msg_id),
            merkle_root: Zeroizing::new(merkle_root),
            flags,
            slices,
            retries: 0,
        });
        return Ok((msg_id, total_chunks, contact_key));
    }

    let petname = target.trim().to_string();
    let active_in_vault = shared.with_vault(|v| {
        if let Some(contact) = v.get_contact(&petname) {
            if matches!(contact.state, ContactState::PendingIntro(_)) {
                return Err(format!(
                    "contact '{petname}' still awaiting intro handshake"
                ));
            }
            if !shared.recipient_pairs_reachable(&contact.quorum_hints) {
                return Err("contact quorum pairs do not match configured quorum pairs".to_string());
            }
            Ok(true)
        } else {
            Ok(false)
        }
    })?;

    if active_in_vault {
        push_immediate_chunks(shared, &petname, msg_id, merkle_root, flags, slices);
        return Ok((msg_id, total_chunks, petname));
    }

    if has_pending_intro_for(shared, &petname) {
        lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::DeferredChunks {
            to_petname: Zeroizing::new(petname.clone()),
            msg_id: Zeroizing::new(msg_id),
            merkle_root: Zeroizing::new(merkle_root),
            flags,
            slices,
            retries: 0,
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
    slices: Vec<Zeroizing<Vec<u8>>>,
) {
    let total_chunks = slices.len() as u16;
    let mut q = lock_std(&shared.outbound_queue);
    for (idx, slice) in slices.into_iter().enumerate() {
        q.push_back(OutboundWorkItem::Chunk {
            to_petname: Zeroizing::new(to_petname.to_string()),
            msg_id: Zeroizing::new(msg_id),
            chunk_idx: idx as u16,
            total_chunks,
            flags,
            merkle_root: Zeroizing::new(merkle_root),
            payload_slice: slice,
            retries: 0,
        });
    }
}

fn has_pending_intro_for(shared: &Arc<RuntimeShared>, petname: &str) -> bool {
    lock_std(&shared.outbound_queue)
        .iter()
        .any(|item| match item {
            OutboundWorkItem::Intro { petname: p, .. } => p.as_str() == petname,
            _ => false,
        })
}

fn has_pending_pq_offer_for(shared: &Arc<RuntimeShared>, petname: &str) -> bool {
    lock_std(&shared.outbound_queue)
        .iter()
        .any(|item| match item {
            OutboundWorkItem::PqOffer { to_petname, .. } => to_petname.as_str() == petname,
            _ => false,
        })
}

enum PendingVaultUpdate {
    UpsertActiveContact(VaultContact),
    UpdateRatchet {
        contact_fp: String,
        ratchet: BilateralRatchet,
        sync_epoch: u64,
    },
}

struct PreparedOutbound {
    shares: Vec<(VdpfKey, VdpfKey)>,
    vault_update: PendingVaultUpdate,
    needs_pq_offer_followup: bool,
}

enum PrepareResult {
    Ready(Box<PreparedOutbound>),
    RetryLater,
    DropItem,
}

#[allow(clippy::too_many_arguments)]
fn prepare_sealed_send_in_memory(
    shared: &Arc<RuntimeShared>,
    write_epoch: u64,
    num_slots: usize,
    to_petname: &str,
    msg_id: [u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    merkle_root: [u8; 32],
    payload: &[u8],
    commit_pq: Option<PqRekeyCommit>,
) -> PrepareResult {
    let contact_info = shared.with_vault(|v| {
        let Some(contact) = v.get_contact(to_petname) else {
            return Ok(None);
        };
        if !shared.recipient_pairs_reachable(&contact.quorum_hints) {
            return Err("quorum pair mismatch".to_string());
        }
        match &contact.state {
            ContactState::Active(r) => Ok(Some(r.clone())),
            ContactState::PendingIntro(_) => Ok(None),
        }
    });

    let mut ratchet = match contact_info {
        Ok(Some(r)) => r,
        Ok(None) => {
            // If contact is still pending intro, wait; if removed completely, drop item.
            let still_known = shared
                .with_vault(|v| Ok(v.get_contact(to_petname).is_some()))
                .unwrap_or(false)
                || has_pending_intro_for(shared, to_petname);
            return if still_known {
                PrepareResult::RetryLater
            } else {
                PrepareResult::DropItem
            };
        }
        Err(_) => return PrepareResult::DropItem,
    };

    let Ok(next_dh) = ratchet.try_ensure_staged_dh_pub() else {
        return PrepareResult::DropItem;
    };
    let Ok(mat) = ratchet.derive_send_for_epoch(write_epoch, num_slots) else {
        return PrepareResult::RetryLater;
    };
    let Ok(purb) = seal_purb_chunk(
        &mat.purb_key,
        &mat.dv_mac_key,
        write_epoch,
        msg_id,
        chunk_idx,
        total_chunks,
        flags,
        next_dh,
        merkle_root,
        payload,
    ) else {
        return PrepareResult::DropItem;
    };

    // For responder PQ Accept, fold the staged PQ state onto the cloned ratchet AFTER sealing
    // the gen-g Accept PURB; this only persists to the vault if WriteAck { accepted: true }.
    if let Some(commit) = commit_pq {
        if ratchet.commit_pq_rekey(commit, write_epoch).is_err() {
            return PrepareResult::DropItem;
        }
    }

    let num_pairs = shared.quorum_pairs.len();
    let xor_shares = split_purb_xor_shares(&purb, num_pairs);
    let mut shares = Vec::with_capacity(num_pairs);
    for (pair_idx, purb_share) in xor_shares.iter().enumerate() {
        let Ok(slot) = mat.derive_pair_slot(pair_idx, shared.domain_bits) else {
            return PrepareResult::DropItem;
        };
        let Ok(vdpf_pair) = VdpfKey::generate_write(slot, shared.domain_bits, purb_share) else {
            return PrepareResult::DropItem;
        };
        shares.push(vdpf_pair);
    }

    let needs_pq_offer_followup = ratchet.is_initiator
        && ratchet.needs_pq_rekey(write_epoch)
        && !has_pending_pq_offer_for(shared, to_petname);

    let contact_fp = ratchet.contact_fingerprint();
    PrepareResult::Ready(Box::new(PreparedOutbound {
        shares,
        vault_update: PendingVaultUpdate::UpdateRatchet {
            contact_fp,
            ratchet,
            sync_epoch: write_epoch,
        },
        needs_pq_offer_followup,
    }))
}

fn prepare_pq_offer_in_memory(
    shared: &Arc<RuntimeShared>,
    write_epoch: u64,
    num_slots: usize,
    to_petname: &str,
) -> PrepareResult {
    let contact_info = shared.with_vault(|v| {
        let Some(contact) = v.get_contact(to_petname) else {
            return Ok(None);
        };
        if !shared.recipient_pairs_reachable(&contact.quorum_hints) {
            return Err("quorum pair mismatch".to_string());
        }
        match &contact.state {
            ContactState::Active(r) => Ok(Some(r.clone())),
            ContactState::PendingIntro(_) => Ok(None),
        }
    });

    let mut ratchet = match contact_info {
        Ok(Some(r)) => r,
        _ => return PrepareResult::DropItem,
    };
    if !ratchet.is_initiator || !ratchet.needs_pq_rekey(write_epoch) {
        return PrepareResult::DropItem;
    }

    let Ok(offer_payload) = ratchet.initiate_pq_rekey(write_epoch) else {
        return PrepareResult::DropItem;
    };
    let Ok((msg_id, merkle_root, slices)) =
        plan_purb_chunks(&offer_payload, FLAG_PQ_RATCHET_CONTROL)
    else {
        return PrepareResult::DropItem;
    };
    let Some(slice) = slices.first() else {
        return PrepareResult::DropItem;
    };

    let Ok(next_dh) = ratchet.try_ensure_staged_dh_pub() else {
        return PrepareResult::DropItem;
    };
    let Ok(mat) = ratchet.derive_send_for_epoch(write_epoch, num_slots) else {
        return PrepareResult::RetryLater;
    };
    let Ok(purb) = seal_purb_chunk(
        &mat.purb_key,
        &mat.dv_mac_key,
        write_epoch,
        msg_id,
        0,
        slices.len() as u16,
        FLAG_PQ_RATCHET_CONTROL,
        next_dh,
        merkle_root,
        slice,
    ) else {
        return PrepareResult::DropItem;
    };

    let num_pairs = shared.quorum_pairs.len();
    let xor_shares = split_purb_xor_shares(&purb, num_pairs);
    let mut shares = Vec::with_capacity(num_pairs);
    for (pair_idx, purb_share) in xor_shares.iter().enumerate() {
        let Ok(slot) = mat.derive_pair_slot(pair_idx, shared.domain_bits) else {
            return PrepareResult::DropItem;
        };
        let Ok(vdpf_pair) = VdpfKey::generate_write(slot, shared.domain_bits, purb_share) else {
            return PrepareResult::DropItem;
        };
        shares.push(vdpf_pair);
    }

    let contact_fp = ratchet.contact_fingerprint();
    PrepareResult::Ready(Box::new(PreparedOutbound {
        shares,
        vault_update: PendingVaultUpdate::UpdateRatchet {
            contact_fp,
            ratchet,
            sync_epoch: write_epoch,
        },
        needs_pq_offer_followup: false,
    }))
}

async fn run_outbound_tick(shared: &Arc<RuntimeShared>, write_epoch: u64) {
    if shared.quorum_pairs.is_empty() {
        return;
    }
    let num_slots = 1usize << shared.domain_bits;

    // Expire unanswered PQ offers only when a change occurs (zero disk writes when idle/Outer).
    let _ = shared.with_vault_mut(|v| {
        let _ = v.try_update_contacts(|contacts| -> Result<(), ()> {
            let mut changed = false;
            for contact in contacts.iter_mut() {
                if let ContactState::Active(ratchet) = &mut contact.state {
                    changed |= ratchet.expire_stale_pq_offer(write_epoch);
                }
            }
            if changed {
                Ok(())
            } else {
                Err(())
            }
        });
        Ok(())
    });

    let mut work = lock_std(&shared.outbound_queue).pop_front();
    // On idle ticks, initiate periodic ML-KEM-768 PQ rekey for any initiator contact due for rekey.
    if work.is_none() {
        let due_petname = shared
            .with_vault(|v| {
                Ok(v.contacts()
                    .iter()
                    .find(|c| match &c.state {
                        ContactState::Active(r) => r.is_initiator && r.needs_pq_rekey(write_epoch),
                        ContactState::PendingIntro(_) => false,
                    })
                    .map(|c| c.petname.clone()))
            })
            .ok()
            .flatten();
        if let Some(petname) = due_petname {
            work = Some(OutboundWorkItem::PqOffer {
                to_petname: Zeroizing::new(petname),
                retries: 0,
            });
        }
    }

    let mut per_pair_shares: Vec<(VdpfKey, VdpfKey)> =
        Vec::with_capacity(shared.quorum_pairs.len());
    let mut is_real = false;
    let mut retry_on_reject: Option<OutboundWorkItem> = None;
    let mut extra_items_on_accept: Vec<OutboundWorkItem> = Vec::new();
    let mut pending_vault_update: Option<PendingVaultUpdate> = None;

    if let Some(item) = work {
        match item {
            OutboundWorkItem::Intro {
                petname,
                invite_uri,
                sender_alias,
                auth_token,
                retries,
            } => {
                let tok_ref = auth_token.as_deref();
                let prepared = PendingContactInvite::parse_invite_uri(&invite_uri)
                    .ok()
                    .filter(|bundle| {
                        shared.recipient_pairs_reachable(&bundle.quorum_hints)
                            && bundle
                                .expires_epoch
                                .map(|exp| write_epoch <= exp)
                                .unwrap_or(true)
                    })
                    .and_then(|bundle| {
                        let intro_mat =
                            derive_intro_slot_material(&bundle.intro_seed, write_epoch, num_slots)
                                .ok()?;
                        let accepted = BilateralRatchet::accept_invite_with_options(
                            &invite_uri,
                            write_epoch,
                            num_slots,
                            &sender_alias,
                            tok_ref,
                        )
                        .ok()?;
                        Some((intro_mat, accepted))
                    });

                if let Some((intro_mat, accepted)) = prepared {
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
                    if all_ok && per_pair_shares.len() == num_pairs {
                        pending_vault_update =
                            Some(PendingVaultUpdate::UpsertActiveContact(VaultContact {
                                petname: petname.as_str().to_string(),
                                state: ContactState::Active(accepted.ratchet),
                                quorum_hints: accepted.quorum_hints,
                                created_epoch: write_epoch,
                                last_sync_epoch: write_epoch,
                            }));
                        if retries < MAX_OUTBOUND_RETRIES {
                            retry_on_reject = Some(OutboundWorkItem::Intro {
                                petname,
                                invite_uri,
                                sender_alias,
                                auth_token,
                                retries: retries.saturating_add(1),
                            });
                        }
                        is_real = true;
                    }
                }
            }
            OutboundWorkItem::DeferredChunks {
                to_petname,
                msg_id,
                merkle_root,
                flags,
                slices,
                retries,
            } => {
                if let Some(slice0) = slices.first() {
                    let total_chunks = slices.len() as u16;
                    match prepare_sealed_send_in_memory(
                        shared,
                        write_epoch,
                        num_slots,
                        &to_petname,
                        *msg_id,
                        0,
                        total_chunks,
                        flags,
                        *merkle_root,
                        slice0,
                        None,
                    ) {
                        PrepareResult::Ready(prep) => {
                            per_pair_shares = prep.shares;
                            pending_vault_update = Some(prep.vault_update);
                            for (idx, slice) in slices.iter().enumerate().skip(1) {
                                extra_items_on_accept.push(OutboundWorkItem::Chunk {
                                    to_petname: to_petname.clone(),
                                    msg_id: msg_id.clone(),
                                    chunk_idx: idx as u16,
                                    total_chunks,
                                    flags,
                                    merkle_root: merkle_root.clone(),
                                    payload_slice: slice.clone(),
                                    retries: 0,
                                });
                            }
                            if prep.needs_pq_offer_followup {
                                extra_items_on_accept.push(OutboundWorkItem::PqOffer {
                                    to_petname: to_petname.clone(),
                                    retries: 0,
                                });
                            }
                            if retries < MAX_OUTBOUND_RETRIES {
                                retry_on_reject = Some(OutboundWorkItem::DeferredChunks {
                                    to_petname,
                                    msg_id,
                                    merkle_root,
                                    flags,
                                    slices,
                                    retries: retries.saturating_add(1),
                                });
                            }
                            is_real = true;
                        }
                        PrepareResult::RetryLater => {
                            if retries < MAX_OUTBOUND_RETRIES {
                                lock_std(&shared.outbound_queue).push_back(
                                    OutboundWorkItem::DeferredChunks {
                                        to_petname,
                                        msg_id,
                                        merkle_root,
                                        flags,
                                        slices,
                                        retries: retries.saturating_add(1),
                                    },
                                );
                            }
                        }
                        PrepareResult::DropItem => {}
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
                retries,
            } => {
                match prepare_sealed_send_in_memory(
                    shared,
                    write_epoch,
                    num_slots,
                    &to_petname,
                    *msg_id,
                    chunk_idx,
                    total_chunks,
                    flags,
                    *merkle_root,
                    &payload_slice,
                    None,
                ) {
                    PrepareResult::Ready(prep) => {
                        per_pair_shares = prep.shares;
                        pending_vault_update = Some(prep.vault_update);
                        if prep.needs_pq_offer_followup {
                            extra_items_on_accept.push(OutboundWorkItem::PqOffer {
                                to_petname: to_petname.clone(),
                                retries: 0,
                            });
                        }
                        if retries < MAX_OUTBOUND_RETRIES {
                            retry_on_reject = Some(OutboundWorkItem::Chunk {
                                to_petname,
                                msg_id,
                                chunk_idx,
                                total_chunks,
                                flags,
                                merkle_root,
                                payload_slice,
                                retries: retries.saturating_add(1),
                            });
                        }
                        is_real = true;
                    }
                    PrepareResult::RetryLater => {
                        if retries < MAX_OUTBOUND_RETRIES {
                            lock_std(&shared.outbound_queue).push_front(OutboundWorkItem::Chunk {
                                to_petname,
                                msg_id,
                                chunk_idx,
                                total_chunks,
                                flags,
                                merkle_root,
                                payload_slice,
                                retries: retries.saturating_add(1),
                            });
                        }
                    }
                    PrepareResult::DropItem => {}
                }
            }
            OutboundWorkItem::PqOffer {
                to_petname,
                retries,
            } => match prepare_pq_offer_in_memory(shared, write_epoch, num_slots, &to_petname) {
                PrepareResult::Ready(prep) => {
                    per_pair_shares = prep.shares;
                    pending_vault_update = Some(prep.vault_update);
                    if retries < MAX_OUTBOUND_RETRIES {
                        retry_on_reject = Some(OutboundWorkItem::PqOffer {
                            to_petname,
                            retries: retries.saturating_add(1),
                        });
                    }
                    is_real = true;
                }
                PrepareResult::RetryLater => {
                    if retries < MAX_OUTBOUND_RETRIES {
                        lock_std(&shared.outbound_queue).push_front(OutboundWorkItem::PqOffer {
                            to_petname,
                            retries: retries.saturating_add(1),
                        });
                    }
                }
                PrepareResult::DropItem => {}
            },
            OutboundWorkItem::PqAccept {
                to_petname,
                payload,
                commit,
                retries,
            } => {
                if let Ok((msg_id, merkle_root, slices)) =
                    plan_purb_chunks(&payload, FLAG_PQ_RATCHET_CONTROL)
                {
                    if let Some(slice) = slices.first() {
                        match prepare_sealed_send_in_memory(
                            shared,
                            write_epoch,
                            num_slots,
                            &to_petname,
                            msg_id,
                            0,
                            slices.len() as u16,
                            FLAG_PQ_RATCHET_CONTROL,
                            merkle_root,
                            slice,
                            Some(commit.clone()),
                        ) {
                            PrepareResult::Ready(prep) => {
                                per_pair_shares = prep.shares;
                                pending_vault_update = Some(prep.vault_update);
                                if retries < MAX_OUTBOUND_RETRIES {
                                    retry_on_reject = Some(OutboundWorkItem::PqAccept {
                                        to_petname,
                                        payload,
                                        commit,
                                        retries: retries.saturating_add(1),
                                    });
                                }
                                is_real = true;
                            }
                            PrepareResult::RetryLater => {
                                if retries < MAX_OUTBOUND_RETRIES {
                                    lock_std(&shared.outbound_queue).push_front(
                                        OutboundWorkItem::PqAccept {
                                            to_petname,
                                            payload,
                                            commit,
                                            retries: retries.saturating_add(1),
                                        },
                                    );
                                }
                            }
                            PrepareResult::DropItem => {}
                        }
                    }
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

    // Transmit all VDPF shares BEFORE committing vault state to eliminate fsync transmit jitter (DESK-03).
    let mut all_accepted = !per_pair_shares.is_empty();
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

        let mut flip = [0u8; 1];
        OsRng.fill_bytes(&mut flip);
        let (r0, r1) = if (flip[0] & 1) == 0 {
            tokio::join!(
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
            )
        } else {
            let (r1, r0) = tokio::join!(
                quorum_rpc_exchange(
                    &pair_cfg.peer1_addr,
                    &pair_cfg.peer1_pubkey,
                    &msg1,
                    CLIENT_WRITE_REQ_FRAME,
                    shared.socks5_proxy,
                    shared.socks5_proxy.map(|_| &iso1),
                    None,
                ),
                quorum_rpc_exchange(
                    &pair_cfg.peer0_addr,
                    &pair_cfg.peer0_pubkey,
                    &msg0,
                    CLIENT_WRITE_REQ_FRAME,
                    shared.socks5_proxy,
                    shared.socks5_proxy.map(|_| &iso0),
                    None,
                ),
            );
            (r0, r1)
        };

        let pair_ok = matches!(
            (r0, r1),
            (
                Ok(QuorumWireMessage::WriteAck { accepted: true, .. }),
                Ok(QuorumWireMessage::WriteAck { accepted: true, .. }),
            )
        );
        if !pair_ok {
            all_accepted = false;
        }
    }

    if is_real {
        if all_accepted {
            let mut resolved_petname: Option<String> = None;
            let commit_ok = if let Some(update) = pending_vault_update {
                match shared.with_vault_mut(|v| match update {
                    PendingVaultUpdate::UpsertActiveContact(contact) => v
                        .upsert_contact(contact)
                        .map(|_| None)
                        .map_err(|e| e.to_string()),
                    PendingVaultUpdate::UpdateRatchet {
                        contact_fp,
                        ratchet,
                        sync_epoch,
                    } => match v
                        .try_update_contacts(|contacts| -> Result<String, ()> {
                            if let Some(c) = contacts.iter_mut().find(|c| {
                                matches!(
                                    &c.state,
                                    ContactState::Active(r) if r.contact_fingerprint() == contact_fp
                                )
                            }) {
                                c.state = ContactState::Active(ratchet);
                                c.last_sync_epoch = c.last_sync_epoch.max(sync_epoch);
                                Ok(c.petname.clone())
                            } else {
                                Err(())
                            }
                        })
                        .map_err(|e| e.to_string())?
                    {
                        Ok(current_petname) => Ok(Some(current_petname)),
                        Err(()) => Err("contact removed before ratchet commit".to_string()),
                    },
                }) {
                    Ok(maybe_name) => {
                        resolved_petname = maybe_name;
                        true
                    }
                    Err(_) => false,
                }
            } else {
                true
            };
            if !extra_items_on_accept.is_empty() {
                if let Some(ref cur_name) = resolved_petname {
                    for rem in &mut extra_items_on_accept {
                        retarget_outbound_item(rem, cur_name);
                    }
                }
                let mut q = lock_std(&shared.outbound_queue);
                for rem in extra_items_on_accept.into_iter().rev() {
                    q.push_front(rem);
                }
            }
            let mut c = lock_std(&shared.counters);
            c.real_ticks += 1;
            if !commit_ok {
                c.vault_dirty = true;
            }
        } else if let Some(mut orig) = retry_on_reject {
            if let Some(PendingVaultUpdate::UpdateRatchet { contact_fp, .. }) = pending_vault_update
            {
                if let Ok(Some(cur_name)) = shared.with_vault(|v| {
                    Ok(v.contacts()
                        .iter()
                        .find(|c| {
                            matches!(
                                &c.state,
                                ContactState::Active(r) if r.contact_fingerprint() == contact_fp
                            )
                        })
                        .map(|c| c.petname.clone()))
                }) {
                    retarget_outbound_item(&mut orig, &cur_name);
                }
            }
            lock_std(&shared.outbound_queue).push_front(orig);
        }
    } else {
        let mut c = lock_std(&shared.counters);
        c.chaff_ticks += 1;
        if c.vault_dirty {
            drop(c);
            let committed = shared
                .with_vault_mut(|v| v.commit_index().map_err(|e| e.to_string()))
                .is_ok();
            if committed {
                lock_std(&shared.counters).vault_dirty = false;
            }
        }
    }
}

async fn run_inbound_pir_tick(shared: &Arc<RuntimeShared>, candidate_epoch: u64) {
    if candidate_epoch == 0 || shared.quorum_pairs.is_empty() {
        return;
    }
    let num_slots = 1usize << shared.domain_bits;
    let Ok(pir_req_frame) = client_pir_req_frame(shared.domain_bits) else {
        return;
    };
    lock_std(&shared.assembler).evict_expired(candidate_epoch);

    // Scan at most one epoch per tick; when caught up, still emit constant-rate chaff PIR (DESK-02).
    let (target_ep, already_scanned) = {
        let last = *lock_std(&shared.last_scanned_epoch);
        match last {
            Some(prev) if candidate_epoch > prev => (
                (prev + 1).max(candidate_epoch.saturating_sub(MAX_SKIP_EPOCHS)),
                false,
            ),
            Some(_) => (candidate_epoch, true),
            None => (candidate_epoch, false),
        }
    };

    let num_pairs = shared.quorum_pairs.len();
    let fixed_batches = shared.pir_batches_per_epoch;
    let budget_slots = fixed_batches * FIXED_PIR_BATCH_SIZE;

    let (targets_per_pair, rr_start, slice_already_done) = if already_scanned {
        (vec![Vec::new(); num_pairs], 0usize, vec![true; num_pairs])
    } else {
        let existing_pending = {
            let pending = lock_std(&shared.pending_epoch_shares);
            pending.get(&target_ep).map(|p| {
                (
                    p.targets_snapshot.clone(),
                    p.rr_cursor,
                    p.slice_done_pairs.clone(),
                )
            })
        };
        if let Some(existing) = existing_pending {
            existing
        } else {
            let mut targets = vec![Vec::new(); num_pairs];
            let _ = shared.with_vault(|v| {
                for contact in v.contacts().iter() {
                    match &contact.state {
                        ContactState::PendingIntro(pending) => {
                            if let Ok(intro_mat) = derive_intro_slot_material(
                                &pending.intro_seed,
                                target_ep,
                                num_slots,
                            ) {
                                for slots in &mut targets {
                                    slots.extend_from_slice(&intro_mat.slots);
                                }
                            }
                        }
                        ContactState::Active(ratchet) => {
                            if let Ok(mats) =
                                ratchet.peek_recv_for_epoch(target_ep, candidate_epoch, num_slots)
                            {
                                for cand in &mats {
                                    for (p, slots) in targets.iter_mut().enumerate() {
                                        if let Ok(slot) =
                                            cand.derive_pair_slot(p, shared.domain_bits)
                                        {
                                            slots.push(slot);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(())
            });

            if shared.should_poll_beacons() {
                let beacons = collect_active_beacons(shared);
                for beacon in &beacons {
                    if let Ok(intro_mat) =
                        derive_intro_slot_material(&beacon.pending.intro_seed, target_ep, num_slots)
                    {
                        for slots in &mut targets {
                            slots.extend_from_slice(&intro_mat.slots);
                        }
                    }
                }
            }

            for slots in &mut targets {
                slots.sort_unstable();
                slots.dedup();
            }
            (targets, 0usize, vec![false; num_pairs])
        }
    };

    let mut latest_sealed_seen = 0u64;
    let mut pair_sealed_this_tick = vec![false; num_pairs];
    let mut any_pair_permanently_unsealed = false;
    let mut newly_recovered: Vec<BTreeMap<usize, [u8; PURB_LEN]>> =
        vec![BTreeMap::new(); num_pairs];

    for (pair_idx, pair_cfg) in shared.quorum_pairs.iter().enumerate() {
        let slot_targets = &targets_per_pair[pair_idx];
        let mut selected_slots: Vec<Option<usize>> = Vec::with_capacity(budget_slots);
        if already_scanned || slice_already_done[pair_idx] || slot_targets.is_empty() {
            selected_slots.resize(budget_slots, None);
        } else if slot_targets.len() <= budget_slots {
            for &s in slot_targets {
                selected_slots.push(Some(s));
            }
            selected_slots.resize(budget_slots, None);
        } else {
            for offset in 0..budget_slots {
                selected_slots.push(Some(slot_targets[(rr_start + offset) % slot_targets.len()]));
            }
        }

        let mut pair_all_batches_ok = true;
        for batch_idx in 0..fixed_batches {
            let mut q0_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
            let mut q1_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
            let mut mask_slot_map = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);

            for offset in 0..FIXED_PIR_BATCH_SIZE {
                let pos = batch_idx * FIXED_PIR_BATCH_SIZE + offset;
                if let Some(slot) = selected_slots[pos] {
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

            let mut flip = [0u8; 1];
            OsRng.fill_bytes(&mut flip);
            let (r0_opt, r1_opt) = if (flip[0] & 1) == 0 {
                tokio::join!(
                    query_single_peer(
                        &pair_cfg.peer0_addr,
                        &pair_cfg.peer0_pubkey,
                        target_ep,
                        q0_batch,
                        pir_req_frame,
                        shared.socks5_proxy,
                        shared.socks5_proxy.map(|_| &iso0),
                    ),
                    query_single_peer(
                        &pair_cfg.peer1_addr,
                        &pair_cfg.peer1_pubkey,
                        target_ep,
                        q1_batch,
                        pir_req_frame,
                        shared.socks5_proxy,
                        shared.socks5_proxy.map(|_| &iso1),
                    ),
                )
            } else {
                let (r1, r0) = tokio::join!(
                    query_single_peer(
                        &pair_cfg.peer1_addr,
                        &pair_cfg.peer1_pubkey,
                        target_ep,
                        q1_batch,
                        pir_req_frame,
                        shared.socks5_proxy,
                        shared.socks5_proxy.map(|_| &iso1),
                    ),
                    query_single_peer(
                        &pair_cfg.peer0_addr,
                        &pair_cfg.peer0_pubkey,
                        target_ep,
                        q0_batch,
                        pir_req_frame,
                        shared.socks5_proxy,
                        shared.socks5_proxy.map(|_| &iso0),
                    ),
                );
                (r0, r1)
            };

            if let (Some((s0, lat0, resp0)), Some((s1, lat1, resp1))) = (r0_opt, r1_opt) {
                latest_sealed_seen = latest_sealed_seen.max(lat0).max(lat1);
                if s0
                    && s1
                    && resp0.len() == FIXED_PIR_BATCH_SIZE
                    && resp1.len() == FIXED_PIR_BATCH_SIZE
                {
                    for (idx, maybe_slot) in mask_slot_map.iter().enumerate() {
                        if let Some(slot_num) = maybe_slot {
                            if let (Ok(a), Ok(b)) = (
                                <&[u8; PURB_LEN]>::try_from(resp0[idx].as_slice()),
                                <&[u8; PURB_LEN]>::try_from(resp1[idx].as_slice()),
                            ) {
                                let combined = recombine_pir(a, b);
                                newly_recovered[pair_idx].insert(*slot_num, combined);
                            }
                        }
                    }
                } else {
                    pair_all_batches_ok = false;
                    // Quorum peers seal epochs monotonically; if both peers already sealed
                    // strictly past target_ep + 1 yet report target_ep unsealed, it will never seal.
                    if !s0
                        && !s1
                        && lat0 > target_ep.saturating_add(1)
                        && lat1 > target_ep.saturating_add(1)
                    {
                        any_pair_permanently_unsealed = true;
                    }
                }
            } else {
                pair_all_batches_ok = false;
            }
        }
        pair_sealed_this_tick[pair_idx] = pair_all_batches_ok;
    }

    if latest_sealed_seen > 0 {
        lock_std(&shared.counters).last_sealed_epoch = latest_sealed_seen;
    }

    if already_scanned {
        return;
    }

    // Abort cleanly if the vault was locked mid-PIR tick.
    if shared.with_vault(|_| Ok(())).is_err() {
        return;
    }

    let any_pair_progress =
        pair_sealed_this_tick.iter().any(|&s| s) || newly_recovered.iter().any(|m| !m.is_empty());

    let max_targets_len = targets_per_pair.iter().map(Vec::len).max().unwrap_or(0);
    let ready_per_pair: Option<Vec<BTreeMap<usize, [u8; PURB_LEN]>>> = if any_pair_progress {
        let mut pending = lock_std(&shared.pending_epoch_shares);
        let entry = pending
            .entry(target_ep)
            .or_insert_with(|| PendingEpochShares {
                targets_snapshot: targets_per_pair,
                per_pair: vec![BTreeMap::new(); num_pairs],
                slice_done_pairs: vec![false; num_pairs],
                rr_cursor: 0,
                completed_slices: false,
            });
        for pair_idx in 0..num_pairs {
            for (k, val) in std::mem::take(&mut newly_recovered[pair_idx]) {
                entry.per_pair[pair_idx].insert(k, val);
            }
            if pair_sealed_this_tick[pair_idx] {
                entry.slice_done_pairs[pair_idx] = true;
            }
        }

        if entry.slice_done_pairs.iter().all(|&done| done) {
            let next_cursor = entry.rr_cursor.saturating_add(budget_slots);
            if next_cursor >= max_targets_len {
                entry.completed_slices = true;
            } else {
                entry.rr_cursor = next_cursor;
                entry.slice_done_pairs.fill(false);
            }
        }

        let out = if entry.completed_slices {
            pending.remove(&target_ep).map(|p| p.per_pair)
        } else {
            None
        };

        while pending.len() > MAX_SKIP_EPOCHS as usize {
            if let Some(&oldest) = pending.keys().next() {
                pending.remove(&oldest);
            } else {
                break;
            }
        }
        out
    } else {
        None
    };

    if let Some(per_pair_slots) = ready_per_pair {
        *lock_std(&shared.last_scanned_epoch) = Some(target_ep);
        process_recovered_epoch_slots(
            shared,
            target_ep,
            candidate_epoch,
            num_slots,
            &per_pair_slots,
        );
    } else if any_pair_permanently_unsealed
        || target_ep.saturating_add(MAX_SKIP_EPOCHS) < latest_sealed_seen
    {
        lock_std(&shared.pending_epoch_shares).remove(&target_ep);
        *lock_std(&shared.last_scanned_epoch) = Some(target_ep);
    } else {
        let mut last_g = lock_std(&shared.last_scanned_epoch);
        if last_g.is_none() && latest_sealed_seen > 0 && target_ep > latest_sealed_seen {
            *last_g = Some(latest_sealed_seen.saturating_sub(2));
        }
    }
}

fn collect_active_beacons(shared: &Arc<RuntimeShared>) -> Vec<HandleBeaconRecord> {
    let live = lock_std(&shared.live_beacon);
    if let Some(ref bstate) = *live {
        let mut out = vec![bstate.current.clone()];
        if let Some(ref prev) = bstate.previous {
            out.push(prev.clone());
        }
        return out;
    }
    drop(live);
    shared
        .with_vault(|v| Ok(v.handle_beacons().to_vec()))
        .unwrap_or_default()
}

async fn query_single_peer(
    addr: &str,
    pubkey: &[u8; 32],
    epoch: u64,
    masks: Vec<PirMask>,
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

fn retarget_outbound_item(item: &mut OutboundWorkItem, new_petname: &str) {
    match item {
        OutboundWorkItem::Intro { petname, .. } => {
            *petname = Zeroizing::new(new_petname.to_string());
        }
        OutboundWorkItem::DeferredChunks { to_petname, .. }
        | OutboundWorkItem::Chunk { to_petname, .. }
        | OutboundWorkItem::PqOffer { to_petname, .. }
        | OutboundWorkItem::PqAccept { to_petname, .. } => {
            *to_petname = Zeroizing::new(new_petname.to_string());
        }
    }
}

fn contact_scope_id(contact_fp: &str) -> u64 {
    let h = blake3::hash(contact_fp.as_bytes());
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

fn queue_pending_vault_store(shared: &Arc<RuntimeShared>, msg: NewVaultMessage) {
    let mut q = lock_std(&shared.pending_vault_stores);
    if q.len() >= MAX_PENDING_VAULT_STORES {
        q.pop_front();
    }
    q.push_back(msg);
}

fn drain_pending_vault_stores(shared: &Arc<RuntimeShared>, vault: &mut DeniableVault) -> usize {
    let mut stored = 0;
    loop {
        let next = {
            let mut q = lock_std(&shared.pending_vault_stores);
            match q.front() {
                Some(_) => {
                    if vault.can_commit_index().is_err() {
                        return stored;
                    }
                    q.pop_front()
                }
                None => return stored,
            }
        };
        let Some(msg) = next else { return stored };
        match vault.store_message(msg.clone()) {
            Ok(_) | Err(VaultError::DuplicateMessageId) => {
                stored += 1;
            }
            Err(_) => {
                lock_std(&shared.pending_vault_stores).push_front(msg);
                return stored;
            }
        }
    }
}

struct PendingConsume {
    contact_fp: String,
    cand: EpochSlotMaterial,
    next_dh: [u8; 32],
    completed_msg: Option<(String, [u8; 16], bool, SanitizedEnvelope)>,
    pq_control: Option<Zeroizing<Vec<u8>>>,
}

struct ReadyConsume {
    contact_fp: String,
    cand: EpochSlotMaterial,
    next_dh: [u8; 32],
    pq_control: Option<Zeroizing<Vec<u8>>>,
}

fn process_recovered_epoch_slots(
    shared: &Arc<RuntimeShared>,
    epoch: u64,
    latest_epoch: u64,
    num_slots: usize,
    per_pair_slots: &[BTreeMap<usize, [u8; PURB_LEN]>],
) {
    let num_pairs = per_pair_slots.len();
    let (initial_vault_dirty, last_fs_ep) = {
        let c = lock_std(&shared.counters);
        (c.vault_dirty, c.last_fs_commit_epoch)
    };

    let vault_outcome = shared.with_vault_mut(|v| {
        let mut vault_dirty = initial_vault_dirty;
        let _ = drain_pending_vault_stores(shared, v);

        // Phase 1: decrypt & assemble without consuming ratchet state yet (store-before-consume, DESK-03).
        let mut completed_intros: Vec<(String, BilateralRatchet)> = Vec::new();
        let mut pending_consumes: Vec<PendingConsume> = Vec::new();

        for contact in v.contacts().iter() {
            let petname = contact.petname.clone();
            match &contact.state {
                ContactState::PendingIntro(pending) => {
                    if let Ok(intro_mat) =
                        derive_intro_slot_material(&pending.intro_seed, epoch, num_slots)
                    {
                        for idx0 in 0..INTRO_BUCKET_SIZE {
                            let pair_slots: Vec<usize> = (0..num_pairs)
                                .map(|p| intro_mat.slots[(idx0 + p) % INTRO_BUCKET_SIZE])
                                .collect();
                            if let Some(combined) =
                                recombine_across_pairs(per_pair_slots, &pair_slots)
                            {
                                if let Ok(ratchet) =
                                    pending.complete_from_intro_purb(&combined, epoch, num_slots)
                                {
                                    completed_intros.push((petname, ratchet));
                                    break;
                                }
                            }
                        }
                    }
                }
                ContactState::Active(ratchet) => {
                    if let Ok(candidates) =
                        ratchet.peek_recv_for_epoch(epoch, latest_epoch, num_slots)
                    {
                        for cand in &candidates {
                            let pair_slots: Option<Vec<usize>> = (0..num_pairs)
                                .map(|p| cand.derive_pair_slot(p, shared.domain_bits).ok())
                                .collect();
                            let Some(pair_slots) = pair_slots else {
                                continue;
                            };
                            if let Some(combined) =
                                recombine_across_pairs(per_pair_slots, &pair_slots)
                            {
                                if let Ok(chunk) = open_purb_chunk(
                                    &combined,
                                    &cand.purb_key,
                                    &cand.dv_mac_key,
                                    epoch,
                                ) {
                                    let next_dh = chunk.next_dh_pub;
                                    let contact_fp = ratchet.contact_fingerprint();
                                    let scope = contact_scope_id(&contact_fp);
                                    let assembled = {
                                        let mut asm = lock_std(&shared.assembler);
                                        asm.push_chunk_scoped(scope, epoch, chunk).ok().flatten()
                                    };
                                    let mut completed_msg = None;
                                    let mut pq_control = None;
                                    if let Some(full) = assembled {
                                        if (full.flags & FLAG_PQ_RATCHET_CONTROL) != 0 {
                                            pq_control = Some(Zeroizing::new(full.payload.clone()));
                                        } else if let Ok(raw_env) =
                                            postcard::from_bytes::<SanitizedEnvelope>(&full.payload)
                                        {
                                            let clean_env = raw_env.validate_and_sanitize_inbound();
                                            let burn = (full.flags & FLAG_BURN_AFTER_READ) != 0
                                                || clean_env.burn_after_read;
                                            completed_msg = Some((
                                                petname.clone(),
                                                full.msg_id,
                                                burn,
                                                clean_env,
                                            ));
                                        }
                                    }
                                    pending_consumes.push(PendingConsume {
                                        contact_fp,
                                        cand: cand.clone(),
                                        next_dh,
                                        completed_msg,
                                        pq_control,
                                    });
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Phase 2: store completed inbound messages FIRST; if storage fails (VaultFull / IndexOverflow),
        // buffer them in `pending_vault_stores` and flag `vault_dirty = true`, while STILL advancing
        // ratchet state (`next_dh`, FS consumption, `pq_control`) because `last_scanned_epoch` already
        // moved past `epoch` (DESK-03).
        let mut ready_consumes: Vec<ReadyConsume> = Vec::new();
        for item in pending_consumes {
            if let Some((from_petname, msg_id, burn, clean_env)) = item.completed_msg {
                let msg = NewVaultMessage {
                    id: msg_id,
                    petname: from_petname,
                    direction: MessageDirection::Inbound,
                    epoch_utc: clean_env.coarse_epoch_utc,
                    burn_after_read: burn,
                    ttl_expiry_epoch: None,
                    body: VaultMessageBody {
                        subject: clean_env.subject,
                        body_text: clean_env.body_text,
                        attachments: clean_env
                            .attachments
                            .into_iter()
                            .map(|a| VaultAttachment {
                                filename: a.filename,
                                content_type: a.content_type,
                                data: a.data,
                            })
                            .collect(),
                    },
                };
                if v.can_commit_index().is_err() {
                    queue_pending_vault_store(shared, msg);
                    vault_dirty = true;
                } else {
                    match v.store_message(msg.clone()) {
                        Ok(_) | Err(VaultError::DuplicateMessageId) => {}
                        Err(_) => {
                            queue_pending_vault_store(shared, msg);
                            vault_dirty = true;
                        }
                    }
                }
            }
            ready_consumes.push(ReadyConsume {
                contact_fp: item.contact_fp,
                cand: item.cand,
                next_dh: item.next_dh,
                pq_control: item.pq_control,
            });
        }

        // Phase 3a: atomically commit intros, ratchet consumptions, and PQ control responses.
        let mut committed_pq_accepts = Vec::new();
        if !completed_intros.is_empty() || !ready_consumes.is_empty() {
            let contact_commit = v.try_update_contacts(
                |contacts| -> Result<Vec<(String, Vec<u8>, PqRekeyCommit)>, ()> {
                    let mut changed = false;
                    let mut pq_accepts: Vec<(String, Vec<u8>, PqRekeyCommit)> = Vec::new();

                    for (petname, ratchet) in completed_intros {
                        if let Some(c) = contacts.iter_mut().find(|c| c.petname == petname) {
                            if matches!(c.state, ContactState::PendingIntro(_)) {
                                c.state = ContactState::Active(ratchet);
                                c.last_sync_epoch = epoch;
                                changed = true;
                            }
                        }
                    }

                    for ReadyConsume {
                        contact_fp,
                        cand,
                        next_dh,
                        pq_control,
                    } in ready_consumes
                    {
                        if let Some(c) = contacts.iter_mut().find(|c| {
                            matches!(
                                &c.state,
                                ContactState::Active(r) if r.contact_fingerprint() == contact_fp
                            )
                        }) {
                            let current_petname = c.petname.clone();
                            if let ContactState::Active(ratchet) = &mut c.state {
                                if ratchet
                                    .mark_recv_material_consumed(&cand, Some(next_dh))
                                    .is_ok()
                                {
                                    let _ = ratchet.promote_on_peer_ack(&cand);
                                    c.last_sync_epoch = c.last_sync_epoch.max(epoch);
                                    changed = true;
                                    if let Some(payload) = pq_control {
                                        if let Some((is_offer, _pq_gen)) =
                                            pq_rekey_generation(&payload)
                                        {
                                            if is_offer {
                                                // Pure &self encapsulation: commit_pq_rekey is deferred until
                                                // the Accept PURB receives WriteAck { accepted: true }!
                                                if !ratchet.is_initiator {
                                                    if let Ok((accept_bytes, commit)) =
                                                        ratchet.accept_pq_offer(&payload)
                                                    {
                                                        pq_accepts.push((
                                                            current_petname,
                                                            accept_bytes,
                                                            commit,
                                                        ));
                                                    }
                                                }
                                            } else if ratchet.is_initiator {
                                                let _ = ratchet.complete_pq_rekey(&payload, epoch);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if changed {
                        Ok(pq_accepts)
                    } else {
                        Err(())
                    }
                },
            );

            match contact_commit {
                Ok(Ok(pq_accepts)) => {
                    committed_pq_accepts = pq_accepts;
                }
                Ok(Err(())) => {}
                Err(_) => {
                    vault_dirty = true;
                }
            }
        }

        // Phase 3b: periodic idle forward secrecy in a separate transaction so frontier growth on
        // a nearly full vault can never roll back Phase 3a consumptions or PQ control replies.
        let mut commit_fs_epoch = false;
        if latest_epoch.saturating_sub(last_fs_ep) >= MAX_SKIP_EPOCHS {
            let fs_commit = v.try_update_contacts(|contacts| -> Result<(), ()> {
                let mut changed = false;
                for c in contacts.iter_mut() {
                    if let ContactState::Active(ratchet) = &mut c.state {
                        let prev_floor = ratchet.recv_min_epoch();
                        ratchet.advance_recv_window(latest_epoch);
                        if ratchet.recv_min_epoch() > prev_floor {
                            changed = true;
                        }
                    }
                }
                if changed {
                    Ok(())
                } else {
                    Err(())
                }
            });
            match fs_commit {
                Ok(Ok(())) => {
                    commit_fs_epoch = true;
                }
                Ok(Err(())) => {}
                Err(_) => {
                    vault_dirty = true;
                }
            }
        }

        if vault_dirty && v.commit_index().is_ok() {
            vault_dirty = false;
        }
        Ok((vault_dirty, commit_fs_epoch, committed_pq_accepts))
    });

    if let Ok((vault_dirty, commit_fs_epoch, committed_pq_accepts)) = vault_outcome {
        {
            let mut c = lock_std(&shared.counters);
            c.vault_dirty = vault_dirty;
            if commit_fs_epoch {
                c.last_fs_commit_epoch = latest_epoch;
            }
        }
        if !committed_pq_accepts.is_empty() {
            let mut q = lock_std(&shared.outbound_queue);
            for (petname, accept_bytes, commit) in committed_pq_accepts {
                q.push_back(OutboundWorkItem::PqAccept {
                    to_petname: Zeroizing::new(petname),
                    payload: Zeroizing::new(accept_bytes),
                    commit,
                    retries: 0,
                });
            }
        }
    }

    // Phase 4: scan active beacons AFTER releasing `vault` so `vault` and `live_beacon` never nest.
    if shared.should_poll_beacons() {
        let beacons = collect_active_beacons(shared);
        for beacon in beacons {
            scan_beacon_record(shared, &beacon, epoch, num_slots, per_pair_slots);
        }
    }
}

fn scan_beacon_record(
    shared: &Arc<RuntimeShared>,
    beacon: &HandleBeaconRecord,
    epoch: u64,
    num_slots: usize,
    per_pair_slots: &[BTreeMap<usize, [u8; PURB_LEN]>],
) {
    let num_pairs = per_pair_slots.len();
    let Ok(intro_mat) = derive_intro_slot_material(&beacon.pending.intro_seed, epoch, num_slots)
    else {
        return;
    };

    for idx0 in 0..INTRO_BUCKET_SIZE {
        let pair_slots: Vec<usize> = (0..num_pairs)
            .map(|p| intro_mat.slots[(idx0 + p) % INTRO_BUCKET_SIZE])
            .collect();
        let Some(combined) = recombine_across_pairs(per_pair_slots, &pair_slots) else {
            continue;
        };
        let Ok(rk) = intro_replay_key(&combined, &beacon.pending.intro_seed, epoch, num_slots)
        else {
            continue;
        };
        // Read-only duplicate check first; only record rk AFTER intro authentication succeeds (DESK-08).
        {
            let seen = lock_std(&shared.seen_intro_keys);
            if seen.iter().any(|k| bool::from(k.as_slice().ct_eq(&rk))) {
                continue;
            }
        }

        if let Ok((ratchet, maybe_alias)) = beacon
            .pending
            .complete_from_intro_purb_with_alias(&combined, epoch, num_slots)
        {
            {
                let mut seen = lock_std(&shared.seen_intro_keys);
                if seen.len() >= MAX_SEEN_INTRO_KEYS {
                    seen.pop_front();
                }
                seen.push_back(Zeroizing::new(rk));
            }

            let clean_alias = maybe_alias
                .as_deref()
                .map(sanitize_alias)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "clearnet".to_string());

            let is_self_loopback = lock_std(&shared.self_loopback_intro_keys).remove(&rk);

            if is_self_loopback {
                let hints = beacon.pending.quorum_hints.clone();
                let _ = shared.with_vault_mut(|v| {
                    let contact_name = allocate_unique_contact_name(v, &clean_alias, &rk);
                    let _ = v.upsert_contact(VaultContact {
                        petname: contact_name,
                        state: ContactState::Active(ratchet),
                        quorum_hints: hints,
                        created_epoch: epoch,
                        last_sync_epoch: epoch,
                    });
                    Ok(())
                });
            } else {
                let mut q = lock_std(&shared.quarantined_intros);
                if q.len() >= MAX_QUARANTINED_INTROS {
                    q.pop_front();
                }
                let mut intro_id = [0u8; 16];
                OsRng.fill_bytes(&mut intro_id);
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
    mat: &EpochSlotMaterial,
    purb: &[u8; PURB_LEN],
    socks5: Option<SocketAddr>,
) -> Result<(), u64> {
    let xor_shares = split_purb_xor_shares(purb, pairs.len());
    for (idx, (pair, purb_share)) in pairs.iter().zip(xor_shares.iter()).enumerate() {
        let slot = mat
            .derive_pair_slot(idx, domain_bits)
            .map_err(|_| epoch + 1)?;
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
