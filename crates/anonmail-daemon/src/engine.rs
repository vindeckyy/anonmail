use crate::{
    clearnet::{
        build_clearnet_beacon_with_expiry, derive_pair_slot, fetch_clearnet_beacon_with_options,
        parse_clearnet_recipient, quorum_rpc_exchange, split_purb_xor_shares,
        ClearnetGatewayConfig, ClearnetGatewayHandle, ClearnetGatewayServer, PinnedQuorumPair,
    },
    quorum_server::{
        current_unix_ms, epoch_from_unix_ms, QuorumPeerHandle, QuorumWireMessage,
        FIXED_PIR_BATCH_SIZE,
    },
    wire::{
        client_pir_req_frame, validate_static_pubkey, Socks5Isolation, WireTapObserver,
        CLIENT_WRITE_REQ_FRAME,
    },
    DaemonError,
};
use anonmail_airlock::{
    ensure_loopback, generate_session_token,
    imap_local::{
        ImapAirlockConfig, ImapAirlockServer, ImapMailboxBackend, ImapMessageSummary,
        ImapStoredMessage,
    },
    sanitizer::{sanitize_alias, SanitizedAttachment, SanitizedEnvelope},
    smtp_local::{QueuedSmtpMail, SmtpAirlockConfig, SmtpAirlockServer},
};
use anonmail_crypto::{
    pir::{recombine_pir, PirQueryPair},
    pq_ratchet::{
        derive_intro_slot_material, intro_replay_key, pq_rekey_generation, BilateralRatchet,
        EpochSlotMaterial, PendingContactInvite, INTRO_BUCKET_SIZE, MAX_SKIP_EPOCHS,
    },
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler,
        DEFAULT_ASSEMBLY_TTL_EPOCHS, DEFAULT_MAX_BUFFERED_BYTES, DEFAULT_MAX_PENDING_MESSAGES,
        FLAG_BURN_AFTER_READ, FLAG_PQ_RATCHET_CONTROL,
    },
    vdpf::VdpfKey,
    DEFAULT_DOMAIN_BITS, MAX_DOMAIN_BITS, PURB_LEN,
};
use anonmail_vault::{
    ContactState, DeniableVault, HandleBeaconRecord, MessageDirection, MessageUpdate,
    NewVaultMessage, VaultAttachment, VaultContact, VaultMessageBody,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{atomic::AtomicU64, Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Mutex},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

pub const DEFAULT_EPOCH_MS: u64 = 30_000;
pub const DEFAULT_CLEARNET_HTTP_BIND: &str = "127.0.0.1:8080";
pub const DEFAULT_PIR_BATCHES_PER_EPOCH: usize = 2;
pub const DEFAULT_BEACON_ROTATION_EPOCHS: u64 = 240;
pub const MAX_QUARANTINED_INTROS: usize = 32;
pub const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;
const MAX_SEEN_INTRO_KEYS: usize = 256;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(10);

fn lock_std<T>(m: &StdMutex<T>) -> StdMutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn ct_eq_token(candidate: &str, expected: &str) -> bool {
    let a = candidate.as_bytes();
    let b = expected.as_bytes();
    if b.is_empty() {
        return false;
    }
    let len_eq = (a.len() as u64).ct_eq(&(b.len() as u64));
    let mut diff = 0u8;
    for (idx, &eb) in b.iter().enumerate() {
        let cb = a.get(idx).copied().unwrap_or(0);
        diff |= cb ^ eb;
    }
    bool::from(len_eq & diff.ct_eq(&0u8))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumPairConfig {
    pub pair_id: String,
    pub peer0_addr: String,
    pub peer0_pubkey: [u8; 32],
    pub peer1_addr: String,
    pub peer1_pubkey: [u8; 32],
}

#[derive(Clone)]
pub struct ClearnetConfig {
    pub handle: String,
    pub http_bind: SocketAddr,
    pub public_url: String,
    pub public_quorum_urls: Vec<String>,
    pub hosted_quorum: Option<QuorumPeerHandle>,
    pub epoch_override: Option<Arc<AtomicU64>>,
    pub beacon_rotation_epochs: u64,
    pub persist_beacon: bool,
}

#[derive(Clone)]
pub struct DaemonConfig {
    pub epoch_ms: u64,
    pub domain_bits: u8,
    pub quorum_pairs: Vec<QuorumPairConfig>,
    pub socks5_proxy: Option<SocketAddr>,
    pub smtp_bind: Option<SocketAddr>,
    pub imap_bind: Option<SocketAddr>,
    pub smtp_auth_token: Option<String>,
    pub imap_auth_token: Option<String>,
    pub control_bind: SocketAddr,
    pub control_file: Option<PathBuf>,
    pub clearnet: Option<ClearnetConfig>,
    pub pir_batches_per_epoch: usize,
    pub allow_loopback_clearnet_for_tests: bool,
}

impl DaemonConfig {
    pub fn safe_defaults(quorum_pairs: Vec<QuorumPairConfig>) -> Self {
        Self {
            epoch_ms: DEFAULT_EPOCH_MS,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs,
            socks5_proxy: None,
            smtp_bind: None,
            imap_bind: None,
            smtp_auth_token: None,
            imap_auth_token: None,
            control_bind: "127.0.0.1:0".parse().unwrap(),
            control_file: None,
            clearnet: None,
            pir_batches_per_epoch: DEFAULT_PIR_BATCHES_PER_EPOCH,
            allow_loopback_clearnet_for_tests: false,
        }
    }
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
    pub fingerprint: Option<String>,
    pub created_epoch: u64,
    pub last_sync_epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantinedIntroSummary {
    pub intro_id_hex: String,
    pub sender_alias: String,
    pub fingerprint: String,
    pub received_epoch: u64,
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
    pub quarantined_intro_count: usize,
    pub inbox_count: usize,
    pub smtp_addr: Option<String>,
    pub imap_addr: Option<String>,
    pub clearnet_url: Option<String>,
    pub pending_vault_stores: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum ControlRequest {
    Status,
    ListContacts,
    RemoveContact {
        petname: String,
    },
    RenameContact {
        from: String,
        to: String,
    },
    CreateInvite {
        petname: String,
    },
    CreateAuthenticatedInvite {
        petname: String,
    },
    AcceptInvite {
        petname: String,
        uri: String,
    },
    AcceptInviteWithToken {
        petname: String,
        uri: String,
        auth_token_hex: Option<String>,
    },
    ListQuarantinedIntros,
    ApproveQuarantinedIntro {
        intro_id_hex: String,
        override_petname: Option<String>,
    },
    RejectQuarantinedIntro {
        intro_id_hex: String,
    },
    AirlockCredentials,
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
    OkStatus {
        status: DaemonStatus,
    },
    OkContacts {
        contacts: Vec<ContactSummary>,
    },
    OkContactRemoved {
        petname: String,
    },
    OkContactRenamed {
        from: String,
        to: String,
    },
    OkInvite {
        uri: String,
    },
    OkAuthenticatedInvite {
        uri: String,
        auth_token_hex: String,
    },
    OkQuarantinedIntros {
        intros: Vec<QuarantinedIntroSummary>,
    },
    OkApprovedContact {
        petname: String,
        fingerprint: String,
    },
    OkAirlockCredentials {
        smtp_addr: Option<String>,
        smtp_token: Option<String>,
        imap_addr: Option<String>,
        imap_token: Option<String>,
    },
    OkQueued {
        msg_id_hex: String,
        chunks: usize,
    },
    OkInbox {
        messages: Vec<InboxSummary>,
    },
    OkRead {
        message: ReadMessageOutput,
    },
    OkUnit,
    Err {
        message: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ControlEnvelope {
    token: String,
    req: ControlRequest,
}

#[derive(Clone)]
struct ZeroizingEnvelope(SanitizedEnvelope);

impl Drop for ZeroizingEnvelope {
    fn drop(&mut self) {
        self.0.subject.zeroize();
        self.0.body_text.zeroize();
        for att in &mut self.0.attachments {
            att.filename.zeroize();
            att.content_type.zeroize();
            att.data.zeroize();
        }
    }
}

#[derive(Clone)]
enum OutboundWorkItem {
    PendingBeaconResolve {
        petname: Zeroizing<String>,
        beacon_url: Zeroizing<String>,
        sender_alias: Zeroizing<String>,
    },
    Intro {
        petname: Zeroizing<String>,
        invite_uri: Zeroizing<String>,
        sender_alias: Zeroizing<String>,
        auth_token: Option<Zeroizing<[u8; 32]>>,
    },
    DeferredEnvelope {
        to_petname: Zeroizing<String>,
        env: ZeroizingEnvelope,
    },
    Chunk {
        to_petname: Zeroizing<String>,
        msg_id: Zeroizing<[u8; 16]>,
        chunk_idx: u16,
        total_chunks: u16,
        flags: u8,
        merkle_root: Zeroizing<[u8; 32]>,
        payload_slice: Zeroizing<Vec<u8>>,
    },
    PqControl {
        to_petname: Zeroizing<String>,
        payload: Zeroizing<Vec<u8>>,
        is_offer: bool,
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
    per_pair: Vec<Option<BTreeMap<usize, [u8; PURB_LEN]>>>,
    rr_cursor: usize,
    completed_slices: bool,
}

#[derive(Default)]
struct EngineRuntimeCounters {
    real_ticks: u64,
    chaff_ticks: u64,
    last_sealed_epoch: u64,
    last_fs_commit_epoch: u64,
    vault_dirty: bool,
    smtp_addr: Option<String>,
    smtp_token: Option<Zeroizing<String>>,
    imap_addr: Option<String>,
    imap_token: Option<Zeroizing<String>>,
    clearnet_url: Option<String>,
}

struct SharedState {
    vault: StdMutex<DeniableVault>,
    outbound_queue: StdMutex<VecDeque<OutboundWorkItem>>,
    counters: StdMutex<EngineRuntimeCounters>,
    assembler: StdMutex<ChunkAssembler>,
    last_scanned_epoch: StdMutex<Option<u64>>,
    pending_epoch_shares: StdMutex<BTreeMap<u64, PendingEpochShares>>,
    quarantined_intros: StdMutex<VecDeque<QuarantinedIntroEntry>>,
    seen_intro_replay_keys: StdMutex<VecDeque<[u8; 32]>>,
    live_beacon: StdMutex<Option<LiveBeaconState>>,
    // Decrypted envelopes the vault could not store yet (full/overflow). Bounded; retried each tick.
    pending_vault_stores: StdMutex<VecDeque<NewVaultMessage>>,
    epoch_ms: u64,
    domain_bits: u8,
    pir_batches_per_epoch: usize,
    allow_loopback_clearnet_for_tests: bool,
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
            let v = lock_std(&self.vault);
            let Some(contact) = v.get_contact(to_petname) else {
                return Err(format!("unknown contact '{to_petname}'"));
            };
            if matches!(contact.state, ContactState::PendingIntro(_)) {
                return Err(format!(
                    "contact '{to_petname}' still awaiting intro handshake"
                ));
            }
        }

        let serialized = Zeroizing::new(
            postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?,
        );
        let flags = if env.burn_after_read {
            FLAG_BURN_AFTER_READ
        } else {
            0
        };
        let (msg_id, merkle_root, slices) =
            plan_purb_chunks(&serialized, flags).map_err(|e| e.to_string())?;
        let total_chunks = slices.len() as u16;

        let mut q = lock_std(&self.outbound_queue);
        for (idx, slice) in slices.into_iter().enumerate() {
            q.push_back(OutboundWorkItem::Chunk {
                to_petname: Zeroizing::new(to_petname.to_string()),
                msg_id: Zeroizing::new(msg_id),
                chunk_idx: idx as u16,
                total_chunks,
                flags,
                merkle_root: Zeroizing::new(merkle_root),
                payload_slice: Zeroizing::new(slice),
            });
        }
        Ok((msg_id, total_chunks as usize))
    }

    fn status(&self) -> Result<DaemonStatus, String> {
        let v = lock_std(&self.vault);
        let q = lock_std(&self.outbound_queue);
        let c = lock_std(&self.counters);
        let qi = lock_std(&self.quarantined_intros);
        Ok(DaemonStatus {
            epoch_now: epoch_from_unix_ms(current_unix_ms(), self.epoch_ms),
            epoch_ms: self.epoch_ms,
            last_sealed_epoch: c.last_sealed_epoch,
            active_partition: v.active_partition().neutral_display_label().to_string(),
            real_ticks: c.real_ticks,
            chaff_ticks: c.chaff_ticks,
            queued_outbound_chunks: q.len(),
            quorum_pair_count: self.quorum_pairs.len(),
            contact_count: v.contacts().len(),
            quarantined_intro_count: qi.len(),
            inbox_count: v.list_messages().len(),
            smtp_addr: c.smtp_addr.clone(),
            imap_addr: c.imap_addr.clone(),
            clearnet_url: c.clearnet_url.clone(),
            pending_vault_stores: lock_std(&self.pending_vault_stores).len(),
        })
    }

    fn has_pending_intro_for(&self, petname: &str) -> bool {
        let q = lock_std(&self.outbound_queue);
        q.iter().any(|item| match item {
            OutboundWorkItem::Intro { petname: p, .. }
            | OutboundWorkItem::PendingBeaconResolve { petname: p, .. } => p.as_str() == petname,
            _ => false,
        })
    }

    fn my_alias_hint(&self) -> String {
        if let Some(ref b) = *lock_std(&self.live_beacon) {
            return b.handle.clone();
        }
        let v = lock_std(&self.vault);
        v.handle_beacon()
            .map(|b| b.handle.clone())
            .unwrap_or_else(|| "remote-peer".to_string())
    }

    fn pinned_quorum_hints(&self) -> Vec<String> {
        self.quorum_pairs.iter().map(canonical_pair_hint).collect()
    }

    // A recipient's stored hints must match this node's pairs as a set: N-of-N XOR shares are
    // indexed by pair order, so sending to a different pair set can never be read back.
    fn recipient_pairs_reachable(&self, hints: &[String]) -> bool {
        if hints.is_empty() {
            return true;
        }
        let local: BTreeSet<String> = self.pinned_quorum_hints().into_iter().collect();
        let remote: BTreeSet<String> = hints.iter().map(|h| canonical_hint(h)).collect();
        local == remote
    }
}

// Canonical per-pair identity: sorted peer static public keys. Transport addresses may differ
// between operators (TCP vs pinned HTTP quorum) without changing which pair a share belongs to.
fn canonical_pair_hint(q: &QuorumPairConfig) -> String {
    let p0 = crate::wire::encode_x25519_pubkey(&q.peer0_pubkey);
    let p1 = crate::wire::encode_x25519_pubkey(&q.peer1_pubkey);
    if p0 <= p1 {
        format!("{p0},{p1}")
    } else {
        format!("{p1},{p0}")
    }
}

// Extracts and sorts the pinned public keys from a hint, accepting either an endpoint
// ("host:port#pk=...") or a bare base64url key.
fn canonical_hint(raw: &str) -> String {
    let mut keys: Vec<String> = raw
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            if let Ok((_, Some(pk))) = crate::wire::parse_pinned_endpoint(part) {
                return Some(crate::wire::encode_x25519_pubkey(&pk));
            }
            crate::wire::decode_x25519_pubkey(part)
                .ok()
                .map(|pk| crate::wire::encode_x25519_pubkey(&pk))
        })
        .collect();
    keys.sort();
    keys.join(",")
}

struct VaultImapAdapter {
    shared: Arc<SharedState>,
}

fn uid_from_msg_id(id: &[u8; 16]) -> u32 {
    (u32::from_le_bytes(id[0..4].try_into().unwrap()) & 0x7FFF_FFFF) | 1
}

impl ImapMailboxBackend for VaultImapAdapter {
    fn epoch_duration_ms(&self) -> u64 {
        self.shared.epoch_ms
    }

    fn list_summaries(&self) -> Result<Vec<ImapMessageSummary>, String> {
        let v = lock_std(&self.shared.vault);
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
        let mut v = lock_std(&self.shared.vault);
        let maybe_id = v
            .list_messages()
            .iter()
            .find(|m| uid_from_msg_id(&m.id) == uid)
            .map(|m| m.id);
        let Some(msg_id) = maybe_id else {
            return Ok(None);
        };
        // Use read-only peek_message so EXAMINE and BODY.PEEK[] never mutate read flags or burn.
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
        let mut v = lock_std(&self.shared.vault);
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
        let mut v = lock_std(&self.shared.vault);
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
        let mut v = lock_std(&self.shared.vault);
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
        let mut v = lock_std(&self.shared.vault);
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

enum ControlListener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

pub struct DaemonEngine {
    shared: Arc<SharedState>,
    control_listener: Option<ControlListener>,
    control_addr_str: String,
    control_token: Zeroizing<String>,
    control_file_path: Option<PathBuf>,
    control_sock_path: Option<PathBuf>,
    smtp_server: Option<SmtpAirlockServer>,
    imap_server: Option<ImapAirlockServer>,
    clearnet_server: Option<ClearnetGatewayServer>,
    clearnet_handle: Option<ClearnetGatewayHandle>,
    clearnet_local_addr: Option<SocketAddr>,
    smtp_rx: mpsc::Receiver<QueuedSmtpMail>,
}

impl Drop for DaemonEngine {
    fn drop(&mut self) {
        if let Some(ref ctl) = self.control_file_path {
            let _ = std::fs::remove_file(ctl);
        }
        if let Some(ref sock) = self.control_sock_path {
            let _ = std::fs::remove_file(sock);
        }
    }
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
        if !(3..=MAX_DOMAIN_BITS).contains(&config.domain_bits) {
            return Err(DaemonError::Config(format!(
                "invalid domain_bits {}: expected 3..={MAX_DOMAIN_BITS}",
                config.domain_bits
            )));
        }
        for qp in &config.quorum_pairs {
            validate_static_pubkey(&qp.peer0_pubkey)?;
            validate_static_pubkey(&qp.peer1_pubkey)?;
        }
        if !config.control_bind.ip().is_loopback() {
            return Err(DaemonError::NonLoopbackControl(config.control_bind));
        }

        let mut token_bytes = Zeroizing::new([0u8; 24]);
        OsRng.fill_bytes(&mut *token_bytes);
        let control_token = Zeroizing::new(hex_encode(&*token_bytes));

        let (control_listener, control_addr_str, control_file_path, control_sock_path) =
            bind_control_channel(
                config.control_bind,
                config.control_file.as_deref(),
                &control_token,
            )
            .await?;

        let (smtp_tx, smtp_rx) = mpsc::channel(64);
        let epoch_ms = config.epoch_ms.max(50);
        let pir_batches_per_epoch = if config.pir_batches_per_epoch == 0 {
            if config.clearnet.is_some() {
                4
            } else {
                DEFAULT_PIR_BATCHES_PER_EPOCH
            }
        } else {
            config.pir_batches_per_epoch
        };

        let shared = Arc::new(SharedState {
            vault: StdMutex::new(vault),
            outbound_queue: StdMutex::new(VecDeque::new()),
            counters: StdMutex::new(EngineRuntimeCounters::default()),
            assembler: StdMutex::new(ChunkAssembler::with_limits(
                DEFAULT_MAX_PENDING_MESSAGES,
                DEFAULT_MAX_BUFFERED_BYTES,
                DEFAULT_ASSEMBLY_TTL_EPOCHS,
            )),
            last_scanned_epoch: StdMutex::new(None),
            pending_epoch_shares: StdMutex::new(BTreeMap::new()),
            quarantined_intros: StdMutex::new(VecDeque::new()),
            seen_intro_replay_keys: StdMutex::new(VecDeque::new()),
            live_beacon: StdMutex::new(None),
            pending_vault_stores: StdMutex::new(VecDeque::new()),
            epoch_ms,
            domain_bits: config.domain_bits,
            pir_batches_per_epoch,
            allow_loopback_clearnet_for_tests: config.allow_loopback_clearnet_for_tests,
            quorum_pairs: config.quorum_pairs,
            socks5_proxy: config.socks5_proxy,
            tap,
        });

        let smtp_server = if let Some(addr) = config.smtp_bind {
            ensure_loopback(addr).map_err(DaemonError::Airlock)?;
            let smtp_cfg = match config.smtp_auth_token {
                Some(tok) => SmtpAirlockConfig::new(tok)?,
                None => SmtpAirlockConfig::new(generate_session_token().as_str())?,
            };
            let tok_copy = Zeroizing::new(smtp_cfg.auth_token.as_str().to_string());
            let ep_fn = Arc::new(move || epoch_from_unix_ms(current_unix_ms(), epoch_ms));
            let srv = SmtpAirlockServer::bind(addr, smtp_cfg, smtp_tx, ep_fn).await?;
            let mut c = lock_std(&shared.counters);
            c.smtp_addr = Some(srv.local_addr().to_string());
            c.smtp_token = Some(tok_copy);
            Some(srv)
        } else {
            None
        };

        let imap_server = if let Some(addr) = config.imap_bind {
            ensure_loopback(addr).map_err(DaemonError::Airlock)?;
            let imap_cfg = match config.imap_auth_token {
                Some(tok) => ImapAirlockConfig::new(tok)?,
                None => ImapAirlockConfig::new(generate_session_token().as_str())?,
            };
            let tok_copy = Zeroizing::new(imap_cfg.auth_token.as_str().to_string());
            let adapter = Arc::new(VaultImapAdapter {
                shared: shared.clone(),
            });
            let srv = ImapAirlockServer::bind(addr, imap_cfg, adapter).await?;
            let mut c = lock_std(&shared.counters);
            c.imap_addr = Some(srv.local_addr().to_string());
            c.imap_token = Some(tok_copy);
            Some(srv)
        } else {
            None
        };

        let (clearnet_server, clearnet_handle, clearnet_local_addr) = if let Some(cc) =
            config.clearnet
        {
            let listener = TcpListener::bind(cc.http_bind).await?;
            let gw_addr = listener.local_addr()?;
            let resolved_public = if cc.public_url.trim().is_empty() {
                format!("http://{gw_addr}/u/{}", cc.handle)
            } else {
                cc.public_url.clone()
            };

            let pair_hints = shared.pinned_quorum_hints();
            let rotation_epochs = if cc.beacon_rotation_epochs == 0 {
                DEFAULT_BEACON_ROTATION_EPOCHS
            } else {
                cc.beacon_rotation_epochs
            };
            let cur_ep = cc
                .epoch_override
                .as_ref()
                .map(|ov| ov.load(std::sync::atomic::Ordering::Relaxed))
                .unwrap_or_else(|| epoch_from_unix_ms(current_unix_ms(), epoch_ms));

            // Keep ephemeral beacon in RAM unless persist_beacon is set so opening an Outer vault writes zero bytes.
            let beacon_rec = {
                let mut v = lock_std(&shared.vault);
                if let Some(existing) = v.handle_beacon().filter(|b| b.handle == cc.handle).cloned()
                {
                    existing
                } else {
                    let (p, u) = PendingContactInvite::generate(pair_hints)?;
                    let rec = HandleBeaconRecord {
                        handle: cc.handle.clone(),
                        public_url: resolved_public.clone(),
                        invite_uri: u,
                        pending: p,
                        created_epoch: cur_ep,
                    };
                    if cc.persist_beacon {
                        v.set_handle_beacon(rec.clone())?;
                    }
                    rec
                }
            };

            // Only publish explicitly configured public quorum URLs; never leak internal bind sockets.
            let beacon = build_clearnet_beacon_with_expiry(
                &cc.handle,
                &resolved_public,
                &beacon_rec.invite_uri,
                cc.public_quorum_urls.clone(),
                epoch_ms,
                shared.domain_bits,
                beacon_rec.created_epoch.saturating_add(rotation_epochs),
            )?;

            lock_std(&shared.counters).clearnet_url = Some(beacon.public_url.clone());

            let quorum_endpoints: Vec<PinnedQuorumPair> = shared
                .quorum_pairs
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
                hosted_quorum: cc.hosted_quorum,
                epoch_ms,
                domain_bits: shared.domain_bits,
                socks5_proxy: shared.socks5_proxy,
                epoch_override: cc.epoch_override,
            };
            let srv = ClearnetGatewayServer::from_listener(listener, gw_cfg)?;
            let gw_handle = srv.handle();

            *lock_std(&shared.live_beacon) = Some(LiveBeaconState {
                handle: cc.handle,
                public_url: resolved_public,
                public_quorum_urls: cc.public_quorum_urls,
                rotation_epochs,
                persist_to_vault: cc.persist_beacon,
                current: beacon_rec,
                previous: None,
                gateway: Some(gw_handle.clone()),
            });

            (Some(srv), Some(gw_handle), Some(gw_addr))
        } else {
            (None, None, None)
        };

        Ok(Self {
            shared,
            control_listener: Some(control_listener),
            control_addr_str,
            control_token,
            control_file_path,
            control_sock_path,
            smtp_server,
            imap_server,
            clearnet_server,
            clearnet_handle,
            clearnet_local_addr,
            smtp_rx,
        })
    }

    pub fn control_info(&self) -> ControlFileInfo {
        ControlFileInfo {
            addr: self.control_addr_str.clone(),
            token: self.control_token.as_str().to_string(),
        }
    }

    pub fn status(&self) -> Result<DaemonStatus, String> {
        self.shared.status()
    }

    pub fn smtp_local_addr(&self) -> Option<String> {
        lock_std(&self.shared.counters).smtp_addr.clone()
    }

    pub fn smtp_auth_token(&self) -> Option<String> {
        lock_std(&self.shared.counters)
            .smtp_token
            .as_ref()
            .map(|t| t.as_str().to_string())
    }

    pub fn imap_local_addr(&self) -> Option<String> {
        lock_std(&self.shared.counters).imap_addr.clone()
    }

    pub fn imap_auth_token(&self) -> Option<String> {
        lock_std(&self.shared.counters)
            .imap_token
            .as_ref()
            .map(|t| t.as_str().to_string())
    }

    pub fn clearnet_public_url(&self) -> Option<String> {
        lock_std(&self.shared.counters).clearnet_url.clone()
    }

    pub fn clearnet_local_addr(&self) -> Option<SocketAddr> {
        self.clearnet_local_addr
    }

    pub fn clearnet_handle(&self) -> Option<ClearnetGatewayHandle> {
        self.clearnet_handle.clone()
    }

    pub async fn flush_web_drop_tick(&self, epoch: u64) -> Result<bool, DaemonError> {
        if let Some(ref gw) = self.clearnet_handle {
            gw.flush_one_drop_tick(epoch).await
        } else {
            Ok(false)
        }
    }

    pub async fn execute_control(&self, req: ControlRequest) -> ControlResponse {
        handle_control_request(&self.shared, req).await
    }

    pub async fn drain_smtp_into_queue(&mut self) -> usize {
        let mut drained = 0;
        while let Ok(mail) = self.smtp_rx.try_recv() {
            for rcpt in mail.recipients {
                if queue_mail_for_target(&self.shared, &rcpt, mail.envelope.clone()).is_ok() {
                    drained += 1;
                }
            }
        }
        drained
    }

    pub async fn tick_epoch(&self, write_epoch: u64, read_epoch: u64) -> Result<(), DaemonError> {
        maybe_rotate_clearnet_beacon(&self.shared, write_epoch).await;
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
                match ctl_listener {
                    ControlListener::Tcp(listener) => loop {
                        tokio::select! {
                            _ = ctl_shut.changed() => {
                                if *ctl_shut.borrow() {
                                    break;
                                }
                            }
                            acc = listener.accept() => {
                                if let Ok((stream, peer)) = acc {
                                    if !peer.ip().is_loopback() {
                                        continue;
                                    }
                                    let sh = ctl_shared.clone();
                                    let tok = ctl_token.clone();
                                    tokio::spawn(async move {
                                        let _ = handle_control_conn(stream, sh, tok.as_str()).await;
                                    });
                                }
                            }
                        }
                    },
                    #[cfg(unix)]
                    ControlListener::Unix(listener) => {
                        let expected_uid = unsafe { libc::geteuid() };
                        loop {
                            tokio::select! {
                                _ = ctl_shut.changed() => {
                                    if *ctl_shut.borrow() {
                                        break;
                                    }
                                }
                                acc = listener.accept() => {
                                    if let Ok((stream, _)) = acc {
                                        let uid_ok = stream
                                            .peer_cred()
                                            .map(|cred| cred.uid() == expected_uid)
                                            .unwrap_or(false);
                                        if !uid_ok {
                                            continue;
                                        }
                                        let sh = ctl_shared.clone();
                                        let tok = ctl_token.clone();
                                        tokio::spawn(async move {
                                            let _ = handle_control_conn(stream, sh, tok.as_str()).await;
                                        });
                                    }
                                }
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
            let mut last_g = lock_std(&self.shared.last_scanned_epoch);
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
                                let _ = queue_mail_for_target(&self.shared, &rcpt, mail.envelope.clone());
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
                        maybe_rotate_clearnet_beacon(&self.shared, cur_ep).await;
                        let _ = run_outbound_tick(&self.shared, cur_ep).await;
                        let _ = run_inbound_pir_tick(&self.shared, cur_ep.saturating_sub(1)).await;
                        let mut v = lock_std(&self.shared.vault);
                        let _ = v.sweep_expired(cur_ep);
                    }
                }
            }
        }
        Ok(())
    }
}

async fn maybe_rotate_clearnet_beacon(shared: &Arc<SharedState>, current_epoch: u64) {
    let maybe_update = {
        let mut guard = lock_std(&shared.live_beacon);
        let Some(ref mut state) = *guard else {
            return;
        };
        if current_epoch
            < state
                .current
                .created_epoch
                .saturating_add(state.rotation_epochs)
        {
            return;
        }
        let pair_hints = shared.pinned_quorum_hints();
        let Ok((new_pending, new_uri)) = PendingContactInvite::generate(pair_hints) else {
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
            current_epoch.saturating_add(state.rotation_epochs),
        ) else {
            return;
        };

        let old_current = std::mem::replace(&mut state.current, new_rec.clone());
        state.previous = Some(old_current);
        if state.persist_to_vault {
            let mut v = lock_std(&shared.vault);
            let _ = v.set_handle_beacon(new_rec);
        }
        state.gateway.clone().map(|gw| (gw, new_beacon))
    };

    if let Some((gw, beacon)) = maybe_update {
        gw.update_beacon(beacon).await;
    }
}

enum PendingVaultUpdate {
    UpsertActiveContact(VaultContact),
    UpdateRatchet {
        petname: String,
        ratchet: BilateralRatchet,
        sync_epoch: u64,
    },
}

struct PreparedChunkSend {
    shares: Vec<(VdpfKey, VdpfKey)>,
    vault_update: PendingVaultUpdate,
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

// Seals an arbitrary payload as a PURB for a contact and returns per-pair VDPF shares.
#[allow(clippy::too_many_arguments)]
fn prepare_sealed_send(
    shared: &Arc<SharedState>,
    write_epoch: u64,
    num_slots: usize,
    to_petname: &str,
    msg_id: [u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    merkle_root: [u8; 32],
    payload: &[u8],
) -> Result<Option<PreparedChunkSend>, DaemonError> {
    let cloned_ratchet = {
        let v = lock_std(&shared.vault);
        let Some(contact) = v.get_contact(to_petname) else {
            return Ok(None);
        };
        if !shared.recipient_pairs_reachable(&contact.quorum_hints) {
            return Err(DaemonError::Config(format!(
                "contact '{}' was introduced on a different quorum pair set; \
                 every pair in its hints must be configured locally (N-of-N shares are pair-indexed)",
                to_petname
            )));
        }
        match &contact.state {
            ContactState::Active(r) => Some(r.clone()),
            ContactState::PendingIntro(_) => None,
        }
    };
    let Some(mut ratchet) = cloned_ratchet else {
        return Ok(None);
    };

    let next_dh = ratchet.ensure_staged_dh_pub();
    let Ok(mat) = ratchet.derive_send_for_epoch(write_epoch, num_slots) else {
        return Ok(None);
    };
    let purb = seal_purb_chunk(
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
    )?;

    let xor_shares = split_purb_xor_shares(&purb, shared.quorum_pairs.len());
    let mut vdpf_pairs = Vec::with_capacity(shared.quorum_pairs.len());
    for (pair_idx, share) in xor_shares.iter().enumerate() {
        let slot = derive_pair_slot(
            mat.slot_primary,
            mat.slot_secondary,
            pair_idx,
            write_epoch,
            num_slots,
        );
        vdpf_pairs.push(VdpfKey::generate_write(slot, shared.domain_bits, share)?);
    }

    let due_offer = if ratchet.is_initiator && ratchet.needs_pq_rekey(write_epoch) {
        ratchet.initiate_pq_rekey().ok()
    } else {
        None
    };
    if let Some(offer) = due_offer {
        lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::PqControl {
            to_petname: Zeroizing::new(to_petname.to_string()),
            payload: Zeroizing::new(offer),
            is_offer: true,
        });
    }
    Ok(Some(PreparedChunkSend {
        shares: vdpf_pairs,
        vault_update: PendingVaultUpdate::UpdateRatchet {
            petname: to_petname.to_string(),
            ratchet,
            sync_epoch: write_epoch,
        },
    }))
}

fn prepare_chunk_in_memory(
    shared: &Arc<SharedState>,
    write_epoch: u64,
    num_slots: usize,
    spec: &OutboundChunkSpec<'_>,
) -> Result<Option<PreparedChunkSend>, DaemonError> {
    prepare_sealed_send(
        shared,
        write_epoch,
        num_slots,
        spec.to_petname,
        spec.msg_id,
        spec.chunk_idx,
        spec.total_chunks,
        spec.flags,
        spec.merkle_root,
        spec.payload_slice,
    )
}

async fn run_outbound_tick(shared: &Arc<SharedState>, write_epoch: u64) -> Result<(), DaemonError> {
    let num_slots = 1usize << shared.domain_bits;
    {
        // Expire unanswered offers so a lost Accept cannot wedge rekeying forever.
        let mut v = lock_std(&shared.vault);
        let mut dirty = false;
        for contact in v.contacts_mut().iter_mut() {
            if let ContactState::Active(ratchet) = &mut contact.state {
                dirty |= ratchet.expire_stale_pq_offer(write_epoch);
            }
        }
        if dirty {
            let _ = v.commit_index();
        }
    }
    let popped = lock_std(&shared.outbound_queue).pop_front();

    let resolved_item = match popped {
        Some(OutboundWorkItem::PendingBeaconResolve {
            petname,
            beacon_url,
            sender_alias,
        }) => {
            match fetch_clearnet_beacon_with_options(
                &beacon_url,
                shared.socks5_proxy,
                shared.allow_loopback_clearnet_for_tests,
            )
            .await
            {
                Ok(beacon) => Some(OutboundWorkItem::Intro {
                    petname,
                    invite_uri: Zeroizing::new(beacon.invite_uri),
                    sender_alias,
                    auth_token: None,
                }),
                Err(_) => {
                    lock_std(&shared.outbound_queue).push_front(
                        OutboundWorkItem::PendingBeaconResolve {
                            petname,
                            beacon_url,
                            sender_alias,
                        },
                    );
                    None
                }
            }
        }
        other => other,
    };

    let mut per_pair_shares: Vec<(VdpfKey, VdpfKey)> =
        Vec::with_capacity(shared.quorum_pairs.len());
    let mut is_real = false;
    let mut retry_on_reject: Option<OutboundWorkItem> = None;
    let mut extra_chunks_on_accept: Vec<OutboundWorkItem> = Vec::new();
    let mut pending_vault_update: Option<PendingVaultUpdate> = None;

    if let Some(item) = resolved_item {
        match item {
            OutboundWorkItem::PendingBeaconResolve { .. } => {}
            OutboundWorkItem::Intro {
                petname,
                invite_uri,
                sender_alias,
                auth_token,
            } => {
                let auth_ref = auth_token.as_deref();
                let prepared = PendingContactInvite::parse_invite_uri(&invite_uri)
                    .ok()
                    .and_then(|bundle| {
                        let intro_mat =
                            derive_intro_slot_material(&bundle.intro_seed, write_epoch, num_slots)
                                .ok()?;
                        let accepted = BilateralRatchet::accept_invite_with_options(
                            &invite_uri,
                            write_epoch,
                            num_slots,
                            &sender_alias,
                            auth_ref,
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
                    let xor_shares =
                        split_purb_xor_shares(&accepted.intro_purb, shared.quorum_pairs.len());
                    for (pair_idx, share) in xor_shares.iter().enumerate() {
                        let slot = intro_mat.slots[(idx0 + pair_idx) % INTRO_BUCKET_SIZE];
                        per_pair_shares.push(VdpfKey::generate_write(
                            slot,
                            shared.domain_bits,
                            share,
                        )?);
                    }
                    pending_vault_update =
                        Some(PendingVaultUpdate::UpsertActiveContact(VaultContact {
                            petname: petname.as_str().to_string(),
                            state: ContactState::Active(accepted.ratchet),
                            quorum_hints: accepted.quorum_hints,
                            created_epoch: write_epoch,
                            last_sync_epoch: write_epoch,
                        }));
                    retry_on_reject = Some(OutboundWorkItem::Intro {
                        petname,
                        invite_uri,
                        sender_alias,
                        auth_token,
                    });
                    is_real = true;
                } else {
                    lock_std(&shared.outbound_queue).push_front(OutboundWorkItem::Intro {
                        petname,
                        invite_uri,
                        sender_alias,
                        auth_token,
                    });
                }
            }
            OutboundWorkItem::DeferredEnvelope { to_petname, env } => {
                let serialized = postcard::to_stdvec(&env.0).ok().map(Zeroizing::new);
                let flags = if env.0.burn_after_read {
                    FLAG_BURN_AFTER_READ
                } else {
                    0
                };
                let planned = serialized
                    .as_ref()
                    .and_then(|s| plan_purb_chunks(s, flags).ok());
                if let Some((msg_id, merkle_root, slices)) = planned {
                    let total_chunks = slices.len() as u16;
                    let mut iter = slices.into_iter().enumerate();
                    if let Some((idx0, slice0)) = iter.next() {
                        let spec = OutboundChunkSpec {
                            to_petname: &to_petname,
                            msg_id,
                            chunk_idx: idx0 as u16,
                            total_chunks,
                            flags,
                            merkle_root,
                            payload_slice: &slice0,
                        };
                        if let Some(prep) =
                            prepare_chunk_in_memory(shared, write_epoch, num_slots, &spec)?
                        {
                            per_pair_shares = prep.shares;
                            pending_vault_update = Some(prep.vault_update);
                            extra_chunks_on_accept = iter
                                .map(|(idx, slice)| OutboundWorkItem::Chunk {
                                    to_petname: to_petname.clone(),
                                    msg_id: Zeroizing::new(msg_id),
                                    chunk_idx: idx as u16,
                                    total_chunks,
                                    flags,
                                    merkle_root: Zeroizing::new(merkle_root),
                                    payload_slice: Zeroizing::new(slice),
                                })
                                .collect();
                            retry_on_reject =
                                Some(OutboundWorkItem::DeferredEnvelope { to_petname, env });
                            is_real = true;
                        } else {
                            // Contact not yet active or clock skewed: keep deferred envelope queued.
                            lock_std(&shared.outbound_queue)
                                .push_back(OutboundWorkItem::DeferredEnvelope { to_petname, env });
                        }
                    }
                }
            }
            OutboundWorkItem::PqControl {
                to_petname,
                payload,
                is_offer,
            } => {
                // Control PURBs carry the rekey payload as a single-chunk message under the
                // current epoch keys, flagged so the receiver routes them to the ratchet.
                let (msg_id, merkle_root, slices) =
                    plan_purb_chunks(&payload, FLAG_PQ_RATCHET_CONTROL)?;
                if let Some(slice) = slices.first() {
                    if let Some(prep) = prepare_sealed_send(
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
                    )? {
                        per_pair_shares = prep.shares;
                        pending_vault_update = Some(prep.vault_update);
                        retry_on_reject = Some(OutboundWorkItem::PqControl {
                            to_petname,
                            payload,
                            is_offer,
                        });
                        is_real = true;
                    } else {
                        lock_std(&shared.outbound_queue).push_front(OutboundWorkItem::PqControl {
                            to_petname,
                            payload,
                            is_offer,
                        });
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
                let spec = OutboundChunkSpec {
                    to_petname: &to_petname,
                    msg_id: *msg_id,
                    chunk_idx,
                    total_chunks,
                    flags,
                    merkle_root: *merkle_root,
                    payload_slice: &payload_slice,
                };
                if let Some(prep) = prepare_chunk_in_memory(shared, write_epoch, num_slots, &spec)?
                {
                    per_pair_shares = prep.shares;
                    pending_vault_update = Some(prep.vault_update);
                    retry_on_reject = Some(OutboundWorkItem::Chunk {
                        to_petname,
                        msg_id,
                        chunk_idx,
                        total_chunks,
                        flags,
                        merkle_root,
                        payload_slice,
                    });
                    is_real = true;
                } else {
                    // Re-queue rather than drop on backward NTP skew or temporary unavailability.
                    lock_std(&shared.outbound_queue).push_front(OutboundWorkItem::Chunk {
                        to_petname,
                        msg_id,
                        chunk_idx,
                        total_chunks,
                        flags,
                        merkle_root,
                        payload_slice,
                    });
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

    // Transmit all VDPF shares concurrently before committing vault index to eliminate fsync transmit jitter.
    let mut all_accepted = true;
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
                    shared.tap.clone(),
                ),
                quorum_rpc_exchange(
                    &pair_cfg.peer1_addr,
                    &pair_cfg.peer1_pubkey,
                    &msg1,
                    CLIENT_WRITE_REQ_FRAME,
                    shared.socks5_proxy,
                    shared.socks5_proxy.map(|_| &iso1),
                    shared.tap.clone(),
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
                    shared.tap.clone(),
                ),
                quorum_rpc_exchange(
                    &pair_cfg.peer0_addr,
                    &pair_cfg.peer0_pubkey,
                    &msg0,
                    CLIENT_WRITE_REQ_FRAME,
                    shared.socks5_proxy,
                    shared.socks5_proxy.map(|_| &iso0),
                    shared.tap.clone(),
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
            if !extra_chunks_on_accept.is_empty() {
                let mut q = lock_std(&shared.outbound_queue);
                for rem in extra_chunks_on_accept.into_iter().rev() {
                    q.push_front(rem);
                }
            }
            let commit_ok = if let Some(update) = pending_vault_update {
                let mut v = lock_std(&shared.vault);
                match update {
                    PendingVaultUpdate::UpsertActiveContact(contact) => {
                        v.upsert_contact(contact).is_ok()
                    }
                    PendingVaultUpdate::UpdateRatchet {
                        petname,
                        ratchet,
                        sync_epoch,
                    } => {
                        if let Some(c) = v.contacts_mut().iter_mut().find(|c| c.petname == petname)
                        {
                            c.state = ContactState::Active(ratchet);
                            c.last_sync_epoch = sync_epoch;
                        }
                        v.commit_index().is_ok()
                    }
                }
            } else {
                true
            };
            let mut c = lock_std(&shared.counters);
            c.real_ticks += 1;
            if !commit_ok {
                c.vault_dirty = true;
            }
        } else if let Some(orig) = retry_on_reject {
            lock_std(&shared.outbound_queue).push_front(orig);
        }
    } else {
        let mut c = lock_std(&shared.counters);
        c.chaff_ticks += 1;
        if c.vault_dirty {
            drop(c);
            let committed = lock_std(&shared.vault).commit_index().is_ok();
            if committed {
                lock_std(&shared.counters).vault_dirty = false;
            }
        }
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
    let pir_req_frame = client_pir_req_frame(shared.domain_bits)?;
    lock_std(&shared.assembler).evict_expired(candidate_epoch);

    // Scan at most one epoch per tick to maintain constant wire traffic without catch-up bursts.
    let target_ep = {
        let last = *lock_std(&shared.last_scanned_epoch);
        match last {
            Some(prev) if candidate_epoch > prev => {
                (prev + 1).max(candidate_epoch.saturating_sub(MAX_SKIP_EPOCHS))
            }
            Some(_) => candidate_epoch,
            None => candidate_epoch,
        }
    };
    let already_scanned =
        lock_std(&shared.last_scanned_epoch).is_some_and(|prev| target_ep <= prev);

    let num_pairs = shared.quorum_pairs.len();
    let mut targets_per_pair: Vec<Vec<usize>> = vec![Vec::new(); num_pairs];

    if !already_scanned {
        {
            let v = lock_std(&shared.vault);
            for contact in v.contacts() {
                match &contact.state {
                    ContactState::PendingIntro(pending) => {
                        if let Ok(intro_mat) =
                            derive_intro_slot_material(&pending.intro_seed, target_ep, num_slots)
                        {
                            for pair_targets in &mut targets_per_pair {
                                pair_targets.extend_from_slice(&intro_mat.slots);
                            }
                        }
                    }
                    ContactState::Active(ratchet) => {
                        if let Ok(mats) =
                            ratchet.peek_recv_for_epoch(target_ep, candidate_epoch, num_slots)
                        {
                            for cand in &mats {
                                for (pair_idx, pair_targets) in
                                    targets_per_pair.iter_mut().enumerate()
                                {
                                    pair_targets.push(derive_pair_slot(
                                        cand.slot_primary,
                                        cand.slot_secondary,
                                        pair_idx,
                                        target_ep,
                                        num_slots,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        {
            let live_b = lock_std(&shared.live_beacon);
            if let Some(ref bstate) = *live_b {
                for rec in std::iter::once(&bstate.current).chain(bstate.previous.iter()) {
                    if let Ok(intro_mat) =
                        derive_intro_slot_material(&rec.pending.intro_seed, target_ep, num_slots)
                    {
                        for pair_targets in &mut targets_per_pair {
                            pair_targets.extend_from_slice(&intro_mat.slots);
                        }
                    }
                }
            } else {
                let v = lock_std(&shared.vault);
                if let Some(beacon) = v.handle_beacon() {
                    if let Ok(intro_mat) =
                        derive_intro_slot_material(&beacon.pending.intro_seed, target_ep, num_slots)
                    {
                        for pair_targets in &mut targets_per_pair {
                            pair_targets.extend_from_slice(&intro_mat.slots);
                        }
                    }
                }
            }
        }
    }

    for pair_targets in &mut targets_per_pair {
        pair_targets.sort_unstable();
        pair_targets.dedup();
    }

    let fixed_batches = shared.pir_batches_per_epoch;
    let budget_slots = fixed_batches * FIXED_PIR_BATCH_SIZE;
    let rr_start = {
        let pending = lock_std(&shared.pending_epoch_shares);
        pending.get(&target_ep).map(|p| p.rr_cursor).unwrap_or(0)
    };

    let mut latest_sealed_seen = 0u64;
    let mut pair_sealed_this_tick = vec![false; num_pairs];
    let mut newly_recovered: Vec<BTreeMap<usize, [u8; PURB_LEN]>> =
        vec![BTreeMap::new(); num_pairs];

    for (pair_idx, pair_cfg) in shared.quorum_pairs.iter().enumerate() {
        let targets = &targets_per_pair[pair_idx];
        let mut selected_slots: Vec<Option<usize>> = Vec::with_capacity(budget_slots);
        if targets.is_empty() || already_scanned {
            selected_slots.resize(budget_slots, None);
        } else if targets.len() <= budget_slots {
            for &s in targets {
                selected_slots.push(Some(s));
            }
            selected_slots.resize(budget_slots, None);
        } else {
            for offset in 0..budget_slots {
                selected_slots.push(Some(targets[(rr_start + offset) % targets.len()]));
            }
        }

        for batch_idx in 0..fixed_batches {
            let mut q0_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
            let mut q1_batch = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
            let mut mask_slot_map = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);

            for offset in 0..FIXED_PIR_BATCH_SIZE {
                let pos = batch_idx * FIXED_PIR_BATCH_SIZE + offset;
                if let Some(slot) = selected_slots[pos] {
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
                    target_ep,
                    q0_batch,
                    pir_req_frame,
                    shared.socks5_proxy,
                    shared.socks5_proxy.map(|_| &iso0),
                    &shared.tap,
                ),
                query_single_peer(
                    &pair_cfg.peer1_addr,
                    &pair_cfg.peer1_pubkey,
                    target_ep,
                    q1_batch,
                    pir_req_frame,
                    shared.socks5_proxy,
                    shared.socks5_proxy.map(|_| &iso1),
                    &shared.tap,
                ),
            );

            if let (Some((s0, lat0, resp0)), Some((s1, lat1, resp1))) = (r0_opt, r1_opt) {
                latest_sealed_seen = latest_sealed_seen.max(lat0).max(lat1);
                if s0
                    && s1
                    && resp0.len() == FIXED_PIR_BATCH_SIZE
                    && resp1.len() == FIXED_PIR_BATCH_SIZE
                {
                    pair_sealed_this_tick[pair_idx] = true;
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
                }
            }
        }
    }

    if latest_sealed_seen > 0 {
        lock_std(&shared.counters).last_sealed_epoch = latest_sealed_seen;
    }

    if already_scanned {
        return Ok(());
    }

    let max_targets_len = targets_per_pair.iter().map(Vec::len).max().unwrap_or(0);
    let ready_per_pair: Option<Vec<BTreeMap<usize, [u8; PURB_LEN]>>> = {
        let mut pending = lock_std(&shared.pending_epoch_shares);
        let entry = pending
            .entry(target_ep)
            .or_insert_with(|| PendingEpochShares {
                per_pair: vec![None; num_pairs],
                rr_cursor: 0,
                completed_slices: false,
            });
        for pair_idx in 0..num_pairs {
            if pair_sealed_this_tick[pair_idx] {
                let slot_map = entry.per_pair[pair_idx].get_or_insert_with(BTreeMap::new);
                for (k, v) in std::mem::take(&mut newly_recovered[pair_idx]) {
                    slot_map.insert(k, v);
                }
            }
        }

        let all_pairs_sealed = entry.per_pair.iter().all(Option::is_some);
        if all_pairs_sealed {
            let next_cursor = entry.rr_cursor.saturating_add(budget_slots);
            if next_cursor >= max_targets_len {
                entry.completed_slices = true;
            } else {
                entry.rr_cursor = next_cursor;
            }
        }

        let complete = all_pairs_sealed && entry.completed_slices;
        let out = if complete {
            pending
                .remove(&target_ep)
                .map(|p| p.per_pair.into_iter().map(Option::unwrap).collect())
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
    } else if target_ep.saturating_add(MAX_SKIP_EPOCHS) < latest_sealed_seen {
        lock_std(&shared.pending_epoch_shares).remove(&target_ep);
        *lock_std(&shared.last_scanned_epoch) = Some(target_ep);
    } else {
        let mut last_g = lock_std(&shared.last_scanned_epoch);
        if last_g.is_none() && latest_sealed_seen > 0 && target_ep > latest_sealed_seen {
            *last_g = Some(latest_sealed_seen.saturating_sub(2));
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn query_single_peer(
    addr: &str,
    pubkey: &[u8; 32],
    epoch: u64,
    masks: Vec<Vec<u8>>,
    pir_req_frame: usize,
    socks5: Option<SocketAddr>,
    isolation: Option<&Socks5Isolation>,
    tap: &Option<WireTapObserver>,
) -> Option<(bool, u64, Vec<Vec<u8>>)> {
    let resp = quorum_rpc_exchange(
        addr,
        pubkey,
        &QuorumWireMessage::QueryPirBatch { epoch, masks },
        pir_req_frame,
        socks5,
        isolation,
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

const MAX_PENDING_VAULT_STORES: usize = 128;

// Bounded retry queue for decrypted envelopes that could not be stored (vault full/overflow).
fn queue_pending_vault_store(shared: &Arc<SharedState>, msg: NewVaultMessage) {
    let mut q = lock_std(&shared.pending_vault_stores);
    if q.len() >= MAX_PENDING_VAULT_STORES {
        q.pop_front();
    }
    q.push_back(msg);
}

// Retries queued envelopes each tick; returns how many were stored.
fn drain_pending_vault_stores(shared: &Arc<SharedState>, vault: &mut DeniableVault) -> usize {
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
        if vault.store_message(msg.clone()).is_err() {
            lock_std(&shared.pending_vault_stores).push_front(msg);
            return stored;
        }
        stored += 1;
    }
}

// (petname, matched material, advertised next DH pub, completed envelope, PQ control payload)
type PendingConsume = (
    String,
    EpochSlotMaterial,
    [u8; 32],
    Option<(String, [u8; 16], bool, SanitizedEnvelope)>,
    Option<Vec<u8>>,
);

fn process_recovered_epoch_slots(
    shared: &Arc<SharedState>,
    epoch: u64,
    latest_epoch: u64,
    num_slots: usize,
    per_pair_slots: &[BTreeMap<usize, [u8; PURB_LEN]>],
) {
    let num_pairs = per_pair_slots.len();
    let mut v = lock_std(&shared.vault);
    let mut vault_dirty = lock_std(&shared.counters).vault_dirty;

    let mut pending_consumes: Vec<PendingConsume> = Vec::new();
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
                                let scope = contact_scope_id(&petname);
                                let assembled = {
                                    let mut asm = lock_std(&shared.assembler);
                                    asm.push_chunk_scoped(scope, epoch, chunk).ok().flatten()
                                };
                                let mut completed = None;
                                let mut pq_control = None;
                                if let Some(full) = assembled {
                                    if full.flags & FLAG_PQ_RATCHET_CONTROL != 0 {
                                        pq_control = Some(full.payload.clone());
                                    } else if let Ok(raw_env) =
                                        postcard::from_bytes::<SanitizedEnvelope>(&full.payload)
                                    {
                                        let (clean_from, _, clean_env) = raw_env
                                            .validate_and_sanitize_inbound_with_aliases(
                                                &petname, "local",
                                            );
                                        let burn = (full.flags & FLAG_BURN_AFTER_READ) != 0
                                            || clean_env.burn_after_read;
                                        completed =
                                            Some((clean_from, full.msg_id, burn, clean_env));
                                    }
                                }
                                // Defer the store and the consume until after the contact borrow
                                // ends: a failed store must never lose an already-consumed epoch.
                                pending_consumes.push((
                                    petname.clone(),
                                    cand.clone(),
                                    next_dh,
                                    completed,
                                    pq_control,
                                ));
                                vault_dirty = true;
                                break;
                            }
                        }
                    }
                }
                let prev_floor = ratchet.recv_min_epoch();
                ratchet.advance_recv_window(latest_epoch);
                if ratchet.recv_min_epoch() > prev_floor {
                    let mut c = lock_std(&shared.counters);
                    if latest_epoch.saturating_sub(c.last_fs_commit_epoch) >= MAX_SKIP_EPOCHS {
                        c.last_fs_commit_epoch = latest_epoch;
                        vault_dirty = true;
                    }
                }
            }
        }
    }

    for (petname, cand, next_dh, completed, pq_control) in pending_consumes {
        if v.can_commit_index().is_err() {
            vault_dirty = true;
            continue;
        }
        if let Some((clean_from, msg_id, burn, clean_env)) = completed {
            let msg = NewVaultMessage {
                id: msg_id,
                petname: clean_from,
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
            if v.store_message(msg.clone()).is_err() {
                queue_pending_vault_store(shared, msg);
                vault_dirty = true;
                continue;
            }
        }
        if let Some(contact) = v.contacts_mut().iter_mut().find(|c| c.petname == petname) {
            if let ContactState::Active(ratchet) = &mut contact.state {
                if ratchet
                    .mark_recv_material_consumed(&cand, Some(next_dh))
                    .is_ok()
                {
                    contact.last_sync_epoch = epoch;
                    if let Some(payload) = pq_control {
                        if let Some((is_offer, pq_gen)) = pq_rekey_generation(&payload) {
                            let queued = if is_offer {
                                // Deterministic glare rule: the initiator side always responds,
                                // the other side only initiates, so both cannot offer at once.
                                match ratchet.respond_pq_rekey(&payload) {
                                    Ok((accept, commit)) => {
                                        ratchet.commit_pq_rekey(commit, epoch).ok();
                                        Some((accept, false))
                                    }
                                    Err(_) => None,
                                }
                            } else {
                                match ratchet.complete_pq_rekey(&payload, epoch) {
                                    Ok(()) => None,
                                    Err(_) => None,
                                }
                            };
                            if let Some((reply, is_offer_reply)) = queued {
                                lock_std(&shared.outbound_queue).push_back(
                                    OutboundWorkItem::PqControl {
                                        to_petname: Zeroizing::new(petname.clone()),
                                        payload: Zeroizing::new(reply),
                                        is_offer: is_offer_reply,
                                    },
                                );
                            }
                            let _ = pq_gen;
                        }
                    }
                }
            }
        }
    }

    // Borrow live clearnet beacons and quarantine unsolicited intros outside PartitionIndex.
    {
        let live_b = lock_std(&shared.live_beacon);
        if let Some(ref bstate) = *live_b {
            for rec in std::iter::once(&bstate.current).chain(bstate.previous.iter()) {
                scan_beacon_record_into_quarantine(shared, rec, epoch, num_slots, per_pair_slots);
            }
        } else if let Some(rec) = v.handle_beacon() {
            scan_beacon_record_into_quarantine(shared, rec, epoch, num_slots, per_pair_slots);
        }
    }

    if vault_dirty && v.commit_index().is_ok() {
        vault_dirty = false;
    }
    if drain_pending_vault_stores(shared, &mut v) > 0 && v.commit_index().is_ok() {
        vault_dirty = false;
    }
    lock_std(&shared.counters).vault_dirty = vault_dirty;
}

fn scan_beacon_record_into_quarantine(
    shared: &Arc<SharedState>,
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
        let Ok(replay_key) =
            intro_replay_key(&combined, &beacon.pending.intro_seed, epoch, num_slots)
        else {
            continue;
        };
        {
            let seen = lock_std(&shared.seen_intro_replay_keys);
            if seen.iter().any(|k| bool::from(k.ct_eq(&replay_key))) {
                continue;
            }
        }

        if let Ok((ratchet, maybe_alias)) = beacon
            .pending
            .complete_from_intro_purb_with_alias(&combined, epoch, num_slots)
        {
            {
                let mut seen = lock_std(&shared.seen_intro_replay_keys);
                if seen.len() >= MAX_SEEN_INTRO_KEYS {
                    seen.pop_front();
                }
                seen.push_back(replay_key);
            }

            let mut intro_id = [0u8; 16];
            OsRng.fill_bytes(&mut intro_id);
            let sender_alias = maybe_alias
                .as_deref()
                .map(sanitize_alias)
                .unwrap_or_else(|| "clearnet".to_string());

            let mut q = lock_std(&shared.quarantined_intros);
            while q.len() >= MAX_QUARANTINED_INTROS {
                q.pop_front();
            }
            q.push_back(QuarantinedIntroEntry {
                intro_id,
                replay_key,
                sender_alias,
                ratchet,
                quorum_hints: beacon.pending.quorum_hints.clone(),
                received_epoch: epoch,
            });
        }
    }
}

fn queue_mail_for_target(
    shared: &Arc<SharedState>,
    target: &str,
    env: SanitizedEnvelope,
) -> Result<(String, usize), String> {
    if let Some(parsed) = parse_clearnet_recipient(target) {
        let contact_key = parsed.email_alias.clone();
        let already_ready = {
            let v = lock_std(&shared.vault);
            matches!(
                v.get_contact(&contact_key).map(|c| &c.state),
                Some(ContactState::Active(_))
            )
        };
        if already_ready {
            let (id, chunks) = shared.queue_envelope(&contact_key, env)?;
            return Ok((hex_encode(&id), chunks));
        }

        // Schedule beacon lookup on the next epoch tick rather than firing a live GET at compose time.
        if !shared.has_pending_intro_for(&contact_key) {
            let alias = shared.my_alias_hint();
            lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::PendingBeaconResolve {
                petname: Zeroizing::new(contact_key.clone()),
                beacon_url: Zeroizing::new(parsed.beacon_url),
                sender_alias: Zeroizing::new(alias),
            });
        }

        let approx_chunks = postcard::to_stdvec(&env)
            .map(|b| {
                b.len()
                    .div_ceil(anonmail_crypto::purb::PURB_CHUNK_CAPACITY)
                    .max(1)
            })
            .unwrap_or(1);
        lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::DeferredEnvelope {
            to_petname: Zeroizing::new(contact_key),
            env: ZeroizingEnvelope(env),
        });
        return Ok(("deferred-intro".to_string(), approx_chunks));
    }

    let (id, chunks) = shared.queue_envelope(target, env)?;
    Ok((hex_encode(&id), chunks))
}

fn allocate_unique_contact_name(
    vault: &DeniableVault,
    base_raw: &str,
    replay_key: &[u8; 32],
) -> String {
    let base = sanitize_alias(base_raw);
    if vault.get_contact(&base).is_none() {
        return base;
    }
    let suffix64 = hex_encode(&replay_key[..8]);
    let candidate = format!("{base}-{suffix64}");
    if vault.get_contact(&candidate).is_none() {
        return candidate;
    }
    let mut counter = 1u64;
    loop {
        let numbered = format!("{base}-{suffix64}-{counter}");
        if vault.get_contact(&numbered).is_none() {
            return numbered;
        }
        counter = counter.saturating_add(1);
    }
}

async fn handle_control_request(shared: &Arc<SharedState>, req: ControlRequest) -> ControlResponse {
    match req {
        ControlRequest::Status => match shared.status() {
            Ok(status) => ControlResponse::OkStatus { status },
            Err(e) => ControlResponse::Err { message: e },
        },
        ControlRequest::ListContacts => {
            let v = lock_std(&shared.vault);
            let contacts = v
                .contacts()
                .iter()
                .map(|c| ContactSummary {
                    petname: c.petname.clone(),
                    status: match c.state {
                        ContactState::PendingIntro(_) => "PENDING-INTRO".to_string(),
                        ContactState::Active(_) => "ACTIVE".to_string(),
                    },
                    fingerprint: match &c.state {
                        ContactState::Active(r) => Some(r.contact_fingerprint()),
                        ContactState::PendingIntro(_) => None,
                    },
                    created_epoch: c.created_epoch,
                    last_sync_epoch: c.last_sync_epoch,
                })
                .collect();
            ControlResponse::OkContacts { contacts }
        }
        ControlRequest::RemoveContact { petname } => {
            let mut v = lock_std(&shared.vault);
            // Drop queued outbound work for the removed contact so nothing keeps sealing to it.
            lock_std(&shared.outbound_queue).retain(|item| match item {
                OutboundWorkItem::PendingBeaconResolve { petname: p, .. }
                | OutboundWorkItem::Intro { petname: p, .. }
                | OutboundWorkItem::DeferredEnvelope { to_petname: p, .. }
                | OutboundWorkItem::PqControl { to_petname: p, .. }
                | OutboundWorkItem::Chunk { to_petname: p, .. } => p.as_str() != petname,
            });
            match v.remove_contact(&petname) {
                Ok(()) => ControlResponse::OkContactRemoved { petname },
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::RenameContact { from, to } => {
            let mut v = lock_std(&shared.vault);
            match v.rename_contact(&from, &to) {
                Ok(()) => ControlResponse::OkContactRenamed { from, to },
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::CreateInvite { petname } => {
            let hints = shared.pinned_quorum_hints();
            match PendingContactInvite::generate(hints.clone()) {
                Ok((pending, uri)) => {
                    let now_ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
                    let mut v = lock_std(&shared.vault);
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
        ControlRequest::CreateAuthenticatedInvite { petname } => {
            let hints = shared.pinned_quorum_hints();
            match PendingContactInvite::generate_authenticated(hints.clone()) {
                Ok((pending, uri, token)) => {
                    let now_ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
                    let mut v = lock_std(&shared.vault);
                    match v.upsert_contact(VaultContact {
                        petname,
                        state: ContactState::PendingIntro(pending),
                        quorum_hints: hints,
                        created_epoch: now_ep,
                        last_sync_epoch: now_ep,
                    }) {
                        Ok(()) => ControlResponse::OkAuthenticatedInvite {
                            uri,
                            auth_token_hex: hex_encode(&*token),
                        },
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
            handle_accept_invite(shared, petname, uri, None).await
        }
        ControlRequest::AcceptInviteWithToken {
            petname,
            uri,
            auth_token_hex,
        } => {
            let token = match auth_token_hex {
                Some(ref h) => match hex_decode_32(h) {
                    Some(t) => Some(Zeroizing::new(t)),
                    None => {
                        return ControlResponse::Err {
                            message: "invalid 32-byte auth token hex".into(),
                        };
                    }
                },
                None => None,
            };
            handle_accept_invite(shared, petname, uri, token).await
        }
        ControlRequest::ListQuarantinedIntros => {
            let q = lock_std(&shared.quarantined_intros);
            let intros = q
                .iter()
                .map(|e| QuarantinedIntroSummary {
                    intro_id_hex: hex_encode(&e.intro_id),
                    sender_alias: e.sender_alias.clone(),
                    fingerprint: e.ratchet.contact_fingerprint(),
                    received_epoch: e.received_epoch,
                })
                .collect();
            ControlResponse::OkQuarantinedIntros { intros }
        }
        ControlRequest::ApproveQuarantinedIntro {
            intro_id_hex,
            override_petname,
        } => {
            let Some(target_id) = hex_decode_16(&intro_id_hex) else {
                return ControlResponse::Err {
                    message: "invalid quarantined intro id hex".into(),
                };
            };
            let entry_opt = {
                let mut q = lock_std(&shared.quarantined_intros);
                q.iter()
                    .position(|e| e.intro_id == target_id)
                    .and_then(|pos| q.remove(pos))
            };
            let Some(entry) = entry_opt else {
                return ControlResponse::Err {
                    message: "quarantined intro not found".into(),
                };
            };

            let mut v = lock_std(&shared.vault);
            let desired = override_petname.as_deref().unwrap_or(&entry.sender_alias);
            let petname = allocate_unique_contact_name(&v, desired, &entry.replay_key);
            let fingerprint = entry.ratchet.contact_fingerprint();
            let contact = VaultContact {
                petname: petname.clone(),
                state: ContactState::Active(entry.ratchet),
                quorum_hints: entry.quorum_hints,
                created_epoch: entry.received_epoch,
                last_sync_epoch: entry.received_epoch,
            };
            match v.upsert_contact(contact) {
                Ok(()) => ControlResponse::OkApprovedContact {
                    petname,
                    fingerprint,
                },
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::RejectQuarantinedIntro { intro_id_hex } => {
            let Some(target_id) = hex_decode_16(&intro_id_hex) else {
                return ControlResponse::Err {
                    message: "invalid quarantined intro id hex".into(),
                };
            };
            let mut q = lock_std(&shared.quarantined_intros);
            if let Some(pos) = q.iter().position(|e| e.intro_id == target_id) {
                q.remove(pos);
                ControlResponse::OkUnit
            } else {
                ControlResponse::Err {
                    message: "quarantined intro not found".into(),
                }
            }
        }
        ControlRequest::AirlockCredentials => {
            let c = lock_std(&shared.counters);
            ControlResponse::OkAirlockCredentials {
                smtp_addr: c.smtp_addr.clone(),
                smtp_token: c.smtp_token.as_ref().map(|t| t.as_str().to_string()),
                imap_addr: c.imap_addr.clone(),
                imap_token: c.imap_token.as_ref().map(|t| t.as_str().to_string()),
            }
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
                        sanitized: false,
                    })
                    .collect(),
                coarse_epoch_utc: ep,
                burn_after_read,
            };
            let clean_env = env.validate_and_sanitize_inbound();
            match queue_mail_for_target(shared, &to_petname, clean_env) {
                Ok((msg_id_hex, chunks)) => ControlResponse::OkQueued { msg_id_hex, chunks },
                Err(e) => ControlResponse::Err { message: e },
            }
        }
        ControlRequest::ListInbox => {
            let v = lock_std(&shared.vault);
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
            let mut v = lock_std(&shared.vault);
            match v.read_message(&id, trigger_burn) {
                Ok((meta, body, burned_now)) => ControlResponse::OkRead {
                    message: ReadMessageOutput {
                        id_hex,
                        petname: meta.petname.clone(),
                        subject: body.subject.clone(),
                        body_text: body.body_text.clone(),
                        attachments: body
                            .attachments
                            .iter()
                            .map(|a| AttachmentDto {
                                filename: a.filename.clone(),
                                content_type: a.content_type.clone(),
                                data: a.data.clone(),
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
            let mut v = lock_std(&shared.vault);
            match v.burn_message(&id) {
                Ok(()) => ControlResponse::OkUnit,
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
    }
}

async fn handle_accept_invite(
    shared: &Arc<SharedState>,
    petname: String,
    uri: String,
    auth_token: Option<Zeroizing<[u8; 32]>>,
) -> ControlResponse {
    let maybe_parsed = parse_clearnet_recipient(&uri);
    let is_clearnet = maybe_parsed.is_some();
    let resolved_uri = if let Some(parsed) = maybe_parsed {
        match fetch_clearnet_beacon_with_options(
            &parsed.beacon_url,
            shared.socks5_proxy,
            shared.allow_loopback_clearnet_for_tests,
        )
        .await
        {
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
    lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::Intro {
        petname: Zeroizing::new(petname),
        invite_uri: Zeroizing::new(resolved_uri),
        sender_alias: Zeroizing::new(alias),
        auth_token,
    });
    ControlResponse::OkUnit
}

enum ControlLineRead {
    Eof,
    Line(String),
    TooLong,
    TimedOut,
}

async fn read_bounded_control_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<ControlLineRead, std::io::Error> {
    let fut = async {
        let mut out = Vec::new();
        loop {
            let avail = reader.fill_buf().await?;
            if avail.is_empty() {
                if out.is_empty() {
                    return Ok(ControlLineRead::Eof);
                }
                return Ok(ControlLineRead::Line(
                    String::from_utf8_lossy(&out).into_owned(),
                ));
            }
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take = nl + 1;
                if out.len() + take > MAX_CONTROL_LINE_BYTES {
                    reader.consume(take);
                    return Ok(ControlLineRead::TooLong);
                }
                out.extend_from_slice(&avail[..take]);
                reader.consume(take);
                return Ok(ControlLineRead::Line(
                    String::from_utf8_lossy(&out).into_owned(),
                ));
            }
            let len = avail.len();
            if out.len() + len > MAX_CONTROL_LINE_BYTES {
                reader.consume(len);
                return Ok(ControlLineRead::TooLong);
            }
            out.extend_from_slice(avail);
            reader.consume(len);
        }
    };
    match tokio::time::timeout(CONTROL_IO_TIMEOUT, fut).await {
        Ok(res) => res,
        Err(_) => Ok(ControlLineRead::TimedOut),
    }
}

async fn handle_control_conn<S>(
    stream: S,
    shared: Arc<SharedState>,
    expected_token: &str,
) -> Result<(), std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader);

    loop {
        let line = match read_bounded_control_line(&mut lines).await? {
            ControlLineRead::Eof | ControlLineRead::TimedOut => break,
            ControlLineRead::TooLong => {
                let err =
                    "{\"result\":\"Err\",\"message\":\"control request exceeds 64 KiB cap\"}\n";
                let _ = tokio::time::timeout(CONTROL_IO_TIMEOUT, writer.write_all(err.as_bytes()))
                    .await;
                break;
            }
            ControlLineRead::Line(l) => l,
        };

        let (resp, auth_failed) = match serde_json::from_str::<ControlEnvelope>(line.trim()) {
            Ok(env) if ct_eq_token(&env.token, expected_token) => {
                (handle_control_request(&shared, env.req).await, false)
            }
            Ok(_) => (
                ControlResponse::Err {
                    message: "invalid control token".into(),
                },
                true,
            ),
            Err(e) => (
                ControlResponse::Err {
                    message: format!("malformed control request: {e}"),
                },
                true,
            ),
        };
        let mut out = serde_json::to_string(&resp)
            .unwrap_or_else(|_| "{\"result\":\"Err\",\"message\":\"encode failed\"}".to_string());
        out.push('\n');
        tokio::time::timeout(CONTROL_IO_TIMEOUT, writer.write_all(out.as_bytes()))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "control write timeout")
            })??;
        if auth_failed {
            break;
        }
    }
    Ok(())
}

async fn bind_control_channel(
    control_bind: SocketAddr,
    control_file: Option<&Path>,
    control_token: &str,
) -> Result<(ControlListener, String, Option<PathBuf>, Option<PathBuf>), DaemonError> {
    #[cfg(unix)]
    if let Some(ctl_path) = control_file {
        if let Some(parent) = ctl_path.parent() {
            create_secure_control_dir(parent)?;
        }
        let candidate_sock = ctl_path.with_extension("sock");
        // Keep Unix socket path below platform SUN_LEN (~104 bytes on macOS) via a 0700 per-UID fallback dir.
        let sock_path = if candidate_sock.as_os_str().len() < 96 {
            candidate_sock
        } else {
            let uid = unsafe { libc::geteuid() };
            let rt_dir = PathBuf::from(format!("/tmp/nmep-ctl-{uid}"));
            ensure_owner_only_dir(&rt_dir, uid)?;
            let digest = blake3::hash(ctl_path.to_string_lossy().as_bytes());
            rt_dir.join(format!("c-{}.sock", hex_encode(&digest.as_bytes()[..8])))
        };
        if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(DaemonError::Config(
                    "refusing unsafe existing path for control socket".into(),
                ));
            }
            std::fs::remove_file(&sock_path)?;
        }
        let listener = tokio::net::UnixListener::bind(&sock_path)?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
        let addr_str = format!("unix://{}", sock_path.display());
        write_control_file_atomic(ctl_path, &addr_str, control_token)?;
        return Ok((
            ControlListener::Unix(listener),
            addr_str,
            Some(ctl_path.to_path_buf()),
            Some(sock_path),
        ));
    }

    let listener = TcpListener::bind(control_bind).await?;
    let addr_str = listener.local_addr()?.to_string();
    let ctl_path_owned = if let Some(ctl_path) = control_file {
        if let Some(parent) = ctl_path.parent() {
            create_secure_control_dir(parent)?;
        }
        write_control_file_atomic(ctl_path, &addr_str, control_token)?;
        Some(ctl_path.to_path_buf())
    } else {
        None
    };

    Ok((
        ControlListener::Tcp(listener),
        addr_str,
        ctl_path_owned,
        None,
    ))
}

#[cfg(unix)]
fn ensure_owner_only_dir(dir: &Path, expected_uid: u32) -> Result<(), DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink()
            || !meta.file_type().is_dir()
            || meta.uid() != expected_uid
            || (meta.permissions().mode() & 0o077) != 0
        {
            return Err(DaemonError::Config(
                "unsafe control runtime directory ownership or permissions".into(),
            ));
        }
        return Ok(());
    }
    std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    Ok(())
}

fn create_secure_control_dir(parent: &Path) -> Result<(), DaemonError> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return Err(DaemonError::Config(
                    "refusing symlink parent directory for control channel".into(),
                ));
            }
            return Ok(());
        }
        let mut missing = Vec::new();
        let mut cur = parent;
        while !cur.exists() && !cur.as_os_str().is_empty() {
            missing.push(cur.to_path_buf());
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
        for dir in missing.into_iter().rev() {
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(parent)?;
        Ok(())
    }
}

fn write_control_file_atomic(path: &Path, addr: &str, token: &str) -> Result<(), DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DaemonError::Config(
                "refusing unsafe symlink or non-file control path".into(),
            ));
        }
        std::fs::remove_file(path)?;
    }

    let info = ControlFileInfo {
        addr: addr.to_string(),
        token: token.to_string(),
    };
    let json = Zeroizing::new(
        serde_json::to_string_pretty(&info).map_err(|_| DaemonError::Serialization)?,
    );

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    use std::io::Write;
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(json.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub async fn send_control_request(
    control_file: &Path,
    req: ControlRequest,
) -> Result<ControlResponse, String> {
    let raw = Zeroizing::new(std::fs::read_to_string(control_file).map_err(|e| {
        format!(
            "failed reading control file {}: {e}",
            control_file.display()
        )
    })?);
    let info: ControlFileInfo = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid control file {}: {e}", control_file.display()))?;

    let env = ControlEnvelope {
        token: info.token,
        req,
    };
    let mut json = Zeroizing::new(serde_json::to_string(&env).map_err(|e| e.to_string())?);
    json.push('\n');

    #[cfg(unix)]
    if let Some(sock_str) = info.addr.strip_prefix("unix://") {
        let sock_path = Path::new(sock_str);
        let meta = std::fs::symlink_metadata(sock_path)
            .map_err(|e| format!("invalid unix control socket {sock_str}: {e}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err("refusing non-socket or symlink control endpoint".into());
        }
        let stream = tokio::time::timeout(
            CONTROL_IO_TIMEOUT,
            tokio::net::UnixStream::connect(sock_path),
        )
        .await
        .map_err(|_| "control socket connect timed out".to_string())?
        .map_err(|e| format!("failed connecting to daemon socket {sock_str}: {e}"))?;
        return exchange_control_stream(stream, json.as_bytes()).await;
    }

    let sock_addr: SocketAddr = info
        .addr
        .parse()
        .map_err(|_| format!("invalid control endpoint '{}'", info.addr))?;
    ensure_loopback(sock_addr).map_err(|e| e.to_string())?;
    let stream = tokio::time::timeout(CONTROL_IO_TIMEOUT, TcpStream::connect(sock_addr))
        .await
        .map_err(|_| "control connect timed out".to_string())?
        .map_err(|e| format!("failed connecting to daemon at {sock_addr}: {e}"))?;
    exchange_control_stream(stream, json.as_bytes()).await
}

async fn exchange_control_stream<S>(stream: S, payload: &[u8]) -> Result<ControlResponse, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    tokio::time::timeout(CONTROL_IO_TIMEOUT, writer.write_all(payload))
        .await
        .map_err(|_| "control write timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let mut buf_reader = BufReader::new(reader);
    match read_bounded_control_line(&mut buf_reader)
        .await
        .map_err(|e| e.to_string())?
    {
        ControlLineRead::Line(line) => {
            serde_json::from_str::<ControlResponse>(line.trim()).map_err(|e| e.to_string())
        }
        ControlLineRead::TooLong => Err("control response exceeded 64 KiB cap".into()),
        ControlLineRead::TimedOut => Err("control response timed out".into()),
        ControlLineRead::Eof => Err("daemon closed control connection".into()),
    }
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

pub fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16)? as u8;
        let lo = (chunk[1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}
