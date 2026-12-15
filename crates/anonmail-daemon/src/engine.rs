use crate::{
    clearnet::{
        build_clearnet_beacon_with_expiry, fetch_clearnet_beacon_verified,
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
    sanitizer::{sanitize_alias, SanitizedAttachment, SanitizedEnvelope, MAX_ATTACHMENTS},
    smtp_local::{QueuedSmtpMail, SmtpAirlockConfig, SmtpAirlockServer},
};
use anonmail_crypto::{
    pir::{recombine_pir, PirMask, PirQueryPair},
    pq_ratchet::{
        derive_intro_slot_material, intro_replay_key, pq_rekey_generation, BilateralRatchet,
        EpochSlotMaterial, PendingContactInvite, PqRekeyCommit, DEFAULT_INVITE_TTL_EPOCHS,
        INTRO_BUCKET_SIZE, MAX_SKIP_EPOCHS,
    },
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler,
        DEFAULT_ASSEMBLY_TTL_EPOCHS, DEFAULT_MAX_BUFFERED_BYTES,
        DEFAULT_MAX_BUFFERED_BYTES_PER_SCOPE, DEFAULT_MAX_PENDING_MESSAGES,
        DEFAULT_MAX_PENDING_PER_SCOPE, FLAG_BURN_AFTER_READ, FLAG_PQ_RATCHET_CONTROL,
    },
    vdpf::VdpfKey,
    DEFAULT_DOMAIN_BITS, MAX_DOMAIN_BITS, MIN_DOMAIN_BITS, PURB_LEN,
};
use anonmail_vault::{
    ContactState, DeniableVault, HandleBeaconRecord, MailFolder, MessageDirection, MessageUpdate,
    NewVaultMessage, VaultAttachment, VaultContact, VaultError, VaultMessageBody,
    MAX_STORED_BEACONS,
};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{atomic::AtomicU64, Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Mutex, Semaphore},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

pub const DEFAULT_EPOCH_MS: u64 = 30_000;
pub const DEFAULT_CLEARNET_HTTP_BIND: &str = "127.0.0.1:8080";
pub const DEFAULT_PIR_BATCHES_PER_EPOCH: usize = 2;
pub const DEFAULT_BEACON_ROTATION_EPOCHS: u64 = 240;
pub const BEACON_GRACE_EPOCHS: u64 = 8;
pub const MAX_QUARANTINED_INTROS: usize = 32;
pub const MAX_CONTROL_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SEEN_INTRO_KEYS: usize = 256;
const MAX_CONTROL_CONCURRENT_CONNS: usize = 16;
const MAX_BEACON_RESOLVE_RETRIES: u8 = 5;
const MAX_COLLISION_RETRIES: u8 = 2;
const MAX_RETRO_SCAN_EPOCHS: usize = 64;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(10);

mod base64_bytes {
    use super::BASE64_STD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&BASE64_STD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        BASE64_STD
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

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

fn is_disallowed_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub fn validate_contact_petname(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("contact petname must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("contact petname exceeds 128-byte limit".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_control() || is_disallowed_bidi(c) || c == '/' || c == '\\' || c == '\r' || c == '\n'
    }) {
        return Err("contact petname contains disallowed control or path characters".to_string());
    }
    Ok(trimmed.to_string())
}

// Preserves clearnet `@` and `:` in validated vault petnames while stripping control/bidi chars.
fn sanitize_contact_petname_preserving_at(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !is_disallowed_bidi(*c) && *c != '/' && *c != '\\')
        .take(128)
        .collect();
    if clean.is_empty() {
        "unknown".to_string()
    } else {
        clean
    }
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
            // 0 = auto-size: 4 batches (16 slots/epoch) with clearnet beacon, 2 otherwise.
            pir_batches_per_epoch: 0,
            allow_loopback_clearnet_for_tests: false,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ControlFileInfo {
    pub addr: String,
    pub token: String,
}

impl fmt::Debug for ControlFileInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlFileInfo")
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .finish()
    }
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

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentDto {
    pub filename: String,
    pub content_type: String,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
}

impl fmt::Debug for AttachmentDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentDto")
            .field("filename", &self.filename)
            .field("content_type", &self.content_type)
            .field("data_len", &self.data.len())
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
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

impl fmt::Debug for ReadMessageOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadMessageOutput")
            .field("id_hex", &self.id_hex)
            .field("petname", &self.petname)
            .field("subject", &"[REDACTED]")
            .field("body_len", &self.body_text.len())
            .field("attachments_count", &self.attachments.len())
            .field("epoch_utc", &self.epoch_utc)
            .field("burn_after_read", &self.burn_after_read)
            .field("burned_now", &self.burned_now)
            .finish()
    }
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

#[derive(Clone, Serialize, Deserialize)]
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
    CreateInviteWithOptions {
        petname: String,
        #[serde(default = "default_true")]
        authenticated: bool,
        #[serde(default)]
        expires_epochs: Option<u64>,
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

fn default_true() -> bool {
    true
}

impl fmt::Debug for ControlRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("ControlRequest::Status"),
            Self::ListContacts => f.write_str("ControlRequest::ListContacts"),
            Self::RemoveContact { petname } => f
                .debug_struct("RemoveContact")
                .field("petname", petname)
                .finish(),
            Self::RenameContact { from, to } => f
                .debug_struct("RenameContact")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::CreateInvite { petname } => f
                .debug_struct("CreateInvite")
                .field("petname", petname)
                .finish(),
            Self::CreateAuthenticatedInvite { petname } => f
                .debug_struct("CreateAuthenticatedInvite")
                .field("petname", petname)
                .finish(),
            Self::CreateInviteWithOptions {
                petname,
                authenticated,
                expires_epochs,
            } => f
                .debug_struct("CreateInviteWithOptions")
                .field("petname", petname)
                .field("authenticated", authenticated)
                .field("expires_epochs", expires_epochs)
                .finish(),
            Self::AcceptInvite { petname, .. } => f
                .debug_struct("AcceptInvite")
                .field("petname", petname)
                .field("uri", &"[REDACTED]")
                .finish(),
            Self::AcceptInviteWithToken { petname, .. } => f
                .debug_struct("AcceptInviteWithToken")
                .field("petname", petname)
                .field("uri", &"[REDACTED]")
                .field("auth_token_hex", &"[REDACTED]")
                .finish(),
            Self::ListQuarantinedIntros => f.write_str("ControlRequest::ListQuarantinedIntros"),
            Self::ApproveQuarantinedIntro {
                intro_id_hex,
                override_petname,
            } => f
                .debug_struct("ApproveQuarantinedIntro")
                .field("intro_id_hex", intro_id_hex)
                .field("override_petname", override_petname)
                .finish(),
            Self::RejectQuarantinedIntro { intro_id_hex } => f
                .debug_struct("RejectQuarantinedIntro")
                .field("intro_id_hex", intro_id_hex)
                .finish(),
            Self::AirlockCredentials => f.write_str("ControlRequest::AirlockCredentials"),
            Self::SendMail {
                to_petname,
                attachments,
                burn_after_read,
                ..
            } => f
                .debug_struct("SendMail")
                .field("to_petname", to_petname)
                .field("subject", &"[REDACTED]")
                .field("body", &"[REDACTED]")
                .field("attachments_count", &attachments.len())
                .field("burn_after_read", burn_after_read)
                .finish(),
            Self::ListInbox => f.write_str("ControlRequest::ListInbox"),
            Self::ReadMessage {
                id_hex,
                trigger_burn,
            } => f
                .debug_struct("ReadMessage")
                .field("id_hex", id_hex)
                .field("trigger_burn", trigger_burn)
                .finish(),
            Self::BurnMessage { id_hex } => f
                .debug_struct("BurnMessage")
                .field("id_hex", id_hex)
                .finish(),
        }
    }
}

impl Zeroize for ControlRequest {
    fn zeroize(&mut self) {
        match self {
            Self::AcceptInvite { uri, .. } => uri.zeroize(),
            Self::AcceptInviteWithToken {
                uri,
                auth_token_hex,
                ..
            } => {
                uri.zeroize();
                if let Some(tok) = auth_token_hex {
                    tok.zeroize();
                }
            }
            Self::SendMail {
                subject,
                body,
                attachments,
                ..
            } => {
                subject.zeroize();
                body.zeroize();
                attachments.clear();
            }
            _ => {}
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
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

impl fmt::Debug for ControlResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OkStatus { status } => {
                f.debug_struct("OkStatus").field("status", status).finish()
            }
            Self::OkContacts { contacts } => f
                .debug_struct("OkContacts")
                .field("contacts_len", &contacts.len())
                .finish(),
            Self::OkContactRemoved { petname } => f
                .debug_struct("OkContactRemoved")
                .field("petname", petname)
                .finish(),
            Self::OkContactRenamed { from, to } => f
                .debug_struct("OkContactRenamed")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::OkInvite { .. } => f
                .debug_struct("OkInvite")
                .field("uri", &"[REDACTED]")
                .finish(),
            Self::OkAuthenticatedInvite { .. } => f
                .debug_struct("OkAuthenticatedInvite")
                .field("uri", &"[REDACTED]")
                .field("auth_token_hex", &"[REDACTED]")
                .finish(),
            Self::OkQuarantinedIntros { intros } => f
                .debug_struct("OkQuarantinedIntros")
                .field("intros_len", &intros.len())
                .finish(),
            Self::OkApprovedContact {
                petname,
                fingerprint,
            } => f
                .debug_struct("OkApprovedContact")
                .field("petname", petname)
                .field("fingerprint", fingerprint)
                .finish(),
            Self::OkAirlockCredentials {
                smtp_addr,
                imap_addr,
                ..
            } => f
                .debug_struct("OkAirlockCredentials")
                .field("smtp_addr", smtp_addr)
                .field("smtp_token", &"[REDACTED]")
                .field("imap_addr", imap_addr)
                .field("imap_token", &"[REDACTED]")
                .finish(),
            Self::OkQueued { msg_id_hex, chunks } => f
                .debug_struct("OkQueued")
                .field("msg_id_hex", msg_id_hex)
                .field("chunks", chunks)
                .finish(),
            Self::OkInbox { messages } => f
                .debug_struct("OkInbox")
                .field("messages_len", &messages.len())
                .finish(),
            Self::OkRead { message } => f.debug_struct("OkRead").field("message", message).finish(),
            Self::OkUnit => f.write_str("ControlResponse::OkUnit"),
            Self::Err { message } => f.debug_struct("Err").field("message", message).finish(),
        }
    }
}

impl Zeroize for ControlResponse {
    fn zeroize(&mut self) {
        match self {
            Self::OkInvite { uri } => uri.zeroize(),
            Self::OkAuthenticatedInvite {
                uri,
                auth_token_hex,
            } => {
                uri.zeroize();
                auth_token_hex.zeroize();
            }
            Self::OkAirlockCredentials {
                smtp_token,
                imap_token,
                ..
            } => {
                if let Some(t) = smtp_token {
                    t.zeroize();
                }
                if let Some(t) = imap_token {
                    t.zeroize();
                }
            }
            Self::OkRead { message } => {
                message.zeroize();
            }
            _ => {}
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ControlEnvelope {
    token: String,
    req: ControlRequest,
}

impl fmt::Debug for ControlEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlEnvelope")
            .field("token", &"[REDACTED]")
            .field("req", &self.req)
            .finish()
    }
}

impl Zeroize for ControlEnvelope {
    fn zeroize(&mut self) {
        self.token.zeroize();
        self.req.zeroize();
    }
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
        attempts: u8,
    },
    Intro {
        petname: Zeroizing<String>,
        invite_uri: Zeroizing<String>,
        sender_alias: Zeroizing<String>,
        auth_token: Option<Zeroizing<[u8; 32]>>,
        retry_count: u8,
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
        use_secondary_slot: bool,
        retry_count: u8,
    },
    PqControl {
        to_petname: Zeroizing<String>,
        payload: Zeroizing<Vec<u8>>,
        is_offer: bool,
        // Responder holds commit here until Accept PURB receives quorum WriteAck.
        pending_commit: Option<PqRekeyCommit>,
        use_secondary_slot: bool,
        retry_count: u8,
    },
}

#[derive(Clone)]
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
    previous_grace_until_epoch: Option<u64>,
    gateway: Option<ClearnetGatewayHandle>,
}

struct PendingEpochShares {
    expected_targets: Vec<Vec<usize>>,
    per_pair: Vec<BTreeMap<usize, [u8; PURB_LEN]>>,
    pair_confirmed_sealed: Vec<bool>,
    rr_cursor: usize,
    completed_slices: bool,
}

#[derive(Clone)]
struct PendingCollisionCheck {
    pair_slots: Vec<usize>,
    expected_purb_hash: [u8; 32],
    retry_item: OutboundWorkItem,
    retry_count: u8,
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
    retro_scan_epochs: StdMutex<VecDeque<u64>>,
    sent_pending_verify: StdMutex<BTreeMap<u64, PendingCollisionCheck>>,
    quarantined_intros: StdMutex<VecDeque<QuarantinedIntroEntry>>,
    seen_intro_replay_keys: StdMutex<VecDeque<[u8; 32]>>,
    live_beacon: StdMutex<Option<LiveBeaconState>>,
    // Decrypted envelopes the vault could not store yet (full/overflow). Bounded; retried each tick.
    pending_vault_stores: StdMutex<VecDeque<NewVaultMessage>>,
    // Completed PendingIntro -> Active upgrades that could not be committed immediately.
    pending_contact_upgrades: StdMutex<VecDeque<(String, BilateralRatchet, u64)>>,
    epoch_tick_lock: Mutex<()>,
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
            if !self.recipient_pairs_reachable(&contact.quorum_hints) {
                return Err(format!(
                    "contact '{to_petname}' was introduced on a different quorum pair order/set; \
                     every pair in its hints must be configured locally in matching order"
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
                use_secondary_slot: false,
                retry_count: 0,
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
        {
            let guard = lock_std(&self.live_beacon);
            if let Some(ref b) = *guard {
                return b.handle.clone();
            }
        }
        let v = lock_std(&self.vault);
        v.primary_handle_beacon()
            .map(|b| b.handle.clone())
            .unwrap_or_else(|| "remote-peer".to_string())
    }

    fn pinned_quorum_hints(&self) -> Vec<String> {
        self.quorum_pairs.iter().map(canonical_pair_hint).collect()
    }

    // A recipient's stored hints must match this node's pairs in exact order: N-of-N XOR shares
    // and pair slot derivations are indexed by pair_idx, so mismatched order or unpinned hints
    // cannot be reconstructed.
    fn recipient_pairs_reachable(&self, hints: &[String]) -> bool {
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

// Extracts and sorts the pinned public keys from a pair hint, accepting either pinned endpoints
// ("host:port#pk=...") or bare base64url keys. Rejects unpinned/malformed hints with None.
fn canonical_hint(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 2 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut keys = Vec::with_capacity(2);
    for part in parts {
        let pk = if let Ok((_, Some(pk))) = crate::wire::parse_pinned_endpoint(part) {
            pk
        } else if let Ok(pk) = crate::wire::decode_x25519_pubkey(part) {
            pk
        } else {
            return None;
        };
        validate_static_pubkey(&pk).ok()?;
        keys.push(crate::wire::encode_x25519_pubkey(&pk));
    }
    keys.sort();
    Some(keys.join(","))
}

struct VaultImapAdapter {
    shared: Arc<SharedState>,
}

fn attachment_is_truthfully_sanitized(content_type: &str) -> bool {
    matches!(content_type, "image/jpeg" | "image/png" | "text/plain")
}

impl ImapMailboxBackend for VaultImapAdapter {
    fn epoch_duration_ms(&self) -> u64 {
        self.shared.epoch_ms
    }

    fn list_summaries(&self) -> Result<Vec<ImapMessageSummary>, String> {
        let v = lock_std(&self.shared.vault);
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
    }

    fn get_message(&self, uid: u32) -> Result<Option<ImapStoredMessage>, String> {
        let mut v = lock_std(&self.shared.vault);
        let maybe_id = v
            .list_messages()
            .iter()
            .find(|m| m.folder == MailFolder::Inbox && m.imap_uid == uid)
            .map(|m| m.id);
        let Some(msg_id) = maybe_id else {
            return Ok(None);
        };
        // Use read-only peek_message so EXAMINE and BODY.PEEK[] never mutate read flags or burn.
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
                        sanitized: attachment_is_truthfully_sanitized(&a.content_type),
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
                                sanitized: attachment_is_truthfully_sanitized(&a.content_type),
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
                if m.folder == MailFolder::Inbox && uids.contains(&m.imap_uid) {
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
                if m.folder == MailFolder::Inbox && uids.contains(&m.imap_uid) {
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
                if m.folder == MailFolder::Inbox && uids.contains(&m.imap_uid) {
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
        if count > 0 {
            let _ = drain_pending_vault_stores(&self.shared, &mut v);
        }
        Ok(count)
    }
}

struct ControlPathCleanupGuard {
    ctl: Option<PathBuf>,
    sock: Option<PathBuf>,
}

impl ControlPathCleanupGuard {
    fn disarm(mut self) -> (Option<PathBuf>, Option<PathBuf>) {
        (self.ctl.take(), self.sock.take())
    }
}

impl Drop for ControlPathCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref ctl) = self.ctl {
            let _ = std::fs::remove_file(ctl);
        }
        if let Some(ref sock) = self.sock {
            let _ = std::fs::remove_file(sock);
        }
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
        if !(MIN_DOMAIN_BITS..=MAX_DOMAIN_BITS).contains(&config.domain_bits) {
            return Err(DaemonError::Config(format!(
                "invalid domain_bits {}: expected {MIN_DOMAIN_BITS}..={MAX_DOMAIN_BITS}",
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
        let ctl_cleanup = ControlPathCleanupGuard {
            ctl: control_file_path,
            sock: control_sock_path,
        };

        let (smtp_tx, smtp_rx) = mpsc::channel(64);
        let epoch_ms = config.epoch_ms.max(50);
        let has_beacons = config.clearnet.is_some() || !vault.handle_beacons().is_empty();
        let pir_batches_per_epoch = if config.pir_batches_per_epoch == 0 {
            if has_beacons {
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
            assembler: StdMutex::new(ChunkAssembler::with_scoped_limits(
                DEFAULT_MAX_PENDING_MESSAGES,
                DEFAULT_MAX_BUFFERED_BYTES,
                DEFAULT_MAX_PENDING_PER_SCOPE,
                DEFAULT_MAX_BUFFERED_BYTES_PER_SCOPE,
                DEFAULT_ASSEMBLY_TTL_EPOCHS,
            )),
            last_scanned_epoch: StdMutex::new(None),
            pending_epoch_shares: StdMutex::new(BTreeMap::new()),
            retro_scan_epochs: StdMutex::new(VecDeque::new()),
            sent_pending_verify: StdMutex::new(BTreeMap::new()),
            quarantined_intros: StdMutex::new(VecDeque::new()),
            seen_intro_replay_keys: StdMutex::new(VecDeque::new()),
            live_beacon: StdMutex::new(None),
            pending_vault_stores: StdMutex::new(VecDeque::new()),
            pending_contact_upgrades: StdMutex::new(VecDeque::new()),
            epoch_tick_lock: Mutex::new(()),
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
            // Validate persisted beacons against current handle, public_url, quorum_hints, and expiry.
            let (beacon_rec, previous_rec, previous_grace_until) = {
                let mut v = lock_std(&shared.vault);
                let persisted: Vec<HandleBeaconRecord> = v
                    .handle_beacons()
                    .iter()
                    .filter(|b| b.handle == cc.handle)
                    .cloned()
                    .collect();

                let valid_current = persisted.first().filter(|b| {
                    b.public_url == resolved_public
                        && shared.recipient_pairs_reachable(&b.pending.quorum_hints)
                        && b.pending.quorum_hints.len() == pair_hints.len()
                        && cur_ep < b.created_epoch.saturating_add(rotation_epochs)
                });

                if let Some(existing) = valid_current.cloned() {
                    let prev = persisted.get(1).cloned().filter(|p| {
                        shared.recipient_pairs_reachable(&p.pending.quorum_hints)
                            && cur_ep <= existing.created_epoch.saturating_add(BEACON_GRACE_EPOCHS)
                    });
                    let grace = prev
                        .as_ref()
                        .map(|_| existing.created_epoch.saturating_add(BEACON_GRACE_EPOCHS));
                    (existing, prev, grace)
                } else {
                    let expires = Some(cur_ep.saturating_add(rotation_epochs));
                    let (p, u) =
                        PendingContactInvite::generate_public_beacon(pair_hints.clone(), expires)?;
                    let rec = HandleBeaconRecord {
                        handle: cc.handle.clone(),
                        public_url: resolved_public.clone(),
                        invite_uri: u,
                        pending: p,
                        created_epoch: cur_ep,
                    };
                    let prev_candidate = persisted.into_iter().next().filter(|old| {
                        shared.recipient_pairs_reachable(&old.pending.quorum_hints)
                            && cur_ep
                                <= old
                                    .created_epoch
                                    .saturating_add(rotation_epochs)
                                    .saturating_add(BEACON_GRACE_EPOCHS)
                    });
                    let grace = prev_candidate
                        .as_ref()
                        .map(|_| cur_ep.saturating_add(BEACON_GRACE_EPOCHS));
                    if cc.persist_beacon {
                        let mut to_store = Vec::with_capacity(MAX_STORED_BEACONS);
                        to_store.push(rec.clone());
                        if let Some(ref prev) = prev_candidate {
                            if to_store.len() < MAX_STORED_BEACONS {
                                to_store.push(prev.clone());
                            }
                        }
                        v.set_handle_beacons(to_store)?;
                    }
                    (rec, prev_candidate, grace)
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
                previous: previous_rec,
                previous_grace_until_epoch: previous_grace_until,
                gateway: Some(gw_handle.clone()),
            });

            (Some(srv), Some(gw_handle), Some(gw_addr))
        } else {
            (None, None, None)
        };

        let (control_file_path, control_sock_path) = ctl_cleanup.disarm();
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
        let _guard = self.shared.epoch_tick_lock.lock().await;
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
            let conn_limit = Arc::new(Semaphore::new(MAX_CONTROL_CONCURRENT_CONNS));
            tokio::spawn(async move {
                match ctl_listener {
                    ControlListener::Tcp(listener) => loop {
                        tokio::select! {
                            res = ctl_shut.changed() => {
                                if res.is_err() || *ctl_shut.borrow() {
                                    break;
                                }
                            }
                            acc = listener.accept() => {
                                match acc {
                                    Ok((stream, peer)) => {
                                        if !peer.ip().is_loopback() {
                                            continue;
                                        }
                                        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                                            drop(stream);
                                            continue;
                                        };
                                        let sh = ctl_shared.clone();
                                        let tok = ctl_token.clone();
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            let _ = handle_control_conn(stream, sh, tok.as_str()).await;
                                        });
                                    }
                                    Err(_) => {
                                        tokio::time::sleep(Duration::from_millis(25)).await;
                                    }
                                }
                            }
                        }
                    },
                    #[cfg(unix)]
                    ControlListener::Unix(listener) => {
                        let expected_uid = unsafe { libc::geteuid() };
                        loop {
                            tokio::select! {
                                res = ctl_shut.changed() => {
                                    if res.is_err() || *ctl_shut.borrow() {
                                        break;
                                    }
                                }
                                acc = listener.accept() => {
                                    match acc {
                                        Ok((stream, _)) => {
                                            let uid_ok = stream
                                                .peer_cred()
                                                .map(|cred| cred.uid() == expected_uid)
                                                .unwrap_or(false);
                                            if !uid_ok {
                                                continue;
                                            }
                                            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                                                drop(stream);
                                                continue;
                                            };
                                            let sh = ctl_shared.clone();
                                            let tok = ctl_token.clone();
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                let _ = handle_control_conn(stream, sh, tok.as_str()).await;
                                            });
                                        }
                                        Err(_) => {
                                            tokio::time::sleep(Duration::from_millis(25)).await;
                                        }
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
        let mut tick_interval =
            tokio::time::interval(Duration::from_millis((epoch_ms / 10).max(20)));
        tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut smtp_open = true;

        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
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
                _ = tick_interval.tick() => {
                    let _guard = self.shared.epoch_tick_lock.lock().await;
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
    let (beacons_to_persist, maybe_gw_update) = {
        let mut guard = lock_std(&shared.live_beacon);
        let Some(ref mut state) = *guard else {
            return;
        };

        let needs_rotation = current_epoch
            >= state
                .current
                .created_epoch
                .saturating_add(state.rotation_epochs);

        if needs_rotation {
            let pair_hints = shared.pinned_quorum_hints();
            let expires = Some(current_epoch.saturating_add(state.rotation_epochs));
            let Ok((new_pending, new_uri)) =
                PendingContactInvite::generate_public_beacon(pair_hints, expires)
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
                current_epoch.saturating_add(state.rotation_epochs),
            ) else {
                return;
            };

            let old_current = std::mem::replace(&mut state.current, new_rec.clone());
            state.previous = Some(old_current.clone());
            state.previous_grace_until_epoch =
                Some(current_epoch.saturating_add(BEACON_GRACE_EPOCHS));
            let persist = if state.persist_to_vault {
                let mut vec = Vec::with_capacity(MAX_STORED_BEACONS);
                vec.push(new_rec);
                if vec.len() < MAX_STORED_BEACONS {
                    vec.push(old_current);
                }
                Some(vec)
            } else {
                None
            };
            let gw_upd = state.gateway.clone().map(|gw| (gw, new_beacon));
            (persist, gw_upd)
        } else if state.previous.is_some()
            && state
                .previous_grace_until_epoch
                .is_some_and(|until| current_epoch > until)
        {
            state.previous = None;
            state.previous_grace_until_epoch = None;
            let persist = if state.persist_to_vault {
                Some(vec![state.current.clone()])
            } else {
                None
            };
            (persist, None)
        } else {
            return;
        }
    };

    // Never hold live_beacon while locking vault (prevents AB-BA deadlock).
    if let Some(beacons) = beacons_to_persist {
        let ok = lock_std(&shared.vault).set_handle_beacons(beacons).is_ok();
        if !ok {
            lock_std(&shared.counters).vault_dirty = true;
        }
    }

    if let Some((gw, beacon)) = maybe_gw_update {
        gw.update_beacon(beacon).await;
    }
}

enum PendingVaultUpdate {
    UpsertActiveContact(VaultContact),
    UpdateRatchet {
        contact_fingerprint: String,
        ratchet: BilateralRatchet,
        sync_epoch: u64,
    },
}

struct PreparedChunkSend {
    shares: Vec<(VdpfKey, VdpfKey)>,
    pair_slots: Vec<usize>,
    purb_hash: [u8; 32],
    vault_update: PendingVaultUpdate,
    due_pq_offer: Option<OutboundWorkItem>,
}

enum PrepareOutcome {
    Ready(Box<PreparedChunkSend>),
    TemporaryUnavailable,
    DropItem,
}

struct OutboundChunkSpec<'a> {
    to_petname: &'a str,
    msg_id: [u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    merkle_root: [u8; 32],
    payload_slice: &'a [u8],
    use_secondary_slot: bool,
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
    use_secondary_slot: bool,
    allow_pq_offer_trigger: bool,
    pending_commit: Option<&PqRekeyCommit>,
) -> Result<PrepareOutcome, DaemonError> {
    let cloned_ratchet = {
        let v = lock_std(&shared.vault);
        let Some(contact) = v.get_contact(to_petname) else {
            return Ok(PrepareOutcome::DropItem);
        };
        if !shared.recipient_pairs_reachable(&contact.quorum_hints) {
            return Ok(PrepareOutcome::DropItem);
        }
        match &contact.state {
            ContactState::Active(r) => Some(r.clone()),
            ContactState::PendingIntro(_) => None,
        }
    };
    let Some(mut ratchet) = cloned_ratchet else {
        return Ok(PrepareOutcome::TemporaryUnavailable);
    };

    let contact_fingerprint = ratchet.contact_fingerprint();
    let next_dh = ratchet.try_ensure_staged_dh_pub()?;
    let Ok(mat) = ratchet.derive_send_for_epoch(write_epoch, num_slots) else {
        return Ok(PrepareOutcome::TemporaryUnavailable);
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
    let purb_hash = *blake3::hash(&purb).as_bytes();

    // If this is a responder Accept control PURB, seal under current gen-g keys FIRST, then stage
    // the gen-(g+1) PQ commit on the cloned ratchet so it persists ONLY after quorum WriteAck.
    if let Some(commit) = pending_commit {
        if ratchet
            .commit_pq_rekey(commit.clone(), write_epoch)
            .is_err()
        {
            return Ok(PrepareOutcome::DropItem);
        }
    }

    let xor_shares = split_purb_xor_shares(&purb, shared.quorum_pairs.len());
    let mut vdpf_pairs = Vec::with_capacity(shared.quorum_pairs.len());
    let mut pair_slots = Vec::with_capacity(shared.quorum_pairs.len());
    for (pair_idx, share) in xor_shares.iter().enumerate() {
        let (primary_slot, secondary_slot) = mat.derive_pair_slots(pair_idx, shared.domain_bits)?;
        let slot = if use_secondary_slot {
            secondary_slot
        } else {
            primary_slot
        };
        pair_slots.push(slot);
        vdpf_pairs.push(VdpfKey::generate_write(slot, shared.domain_bits, share)?);
    }

    let due_pq_offer =
        if allow_pq_offer_trigger && ratchet.is_initiator && ratchet.needs_pq_rekey(write_epoch) {
            ratchet
                .initiate_pq_rekey(write_epoch)
                .ok()
                .map(|offer| OutboundWorkItem::PqControl {
                    to_petname: Zeroizing::new(to_petname.to_string()),
                    payload: Zeroizing::new(offer),
                    is_offer: true,
                    pending_commit: None,
                    use_secondary_slot: false,
                    retry_count: 0,
                })
        } else {
            None
        };

    Ok(PrepareOutcome::Ready(Box::new(PreparedChunkSend {
        shares: vdpf_pairs,
        pair_slots,
        purb_hash,
        vault_update: PendingVaultUpdate::UpdateRatchet {
            contact_fingerprint,
            ratchet,
            sync_epoch: write_epoch,
        },
        due_pq_offer,
    })))
}

fn prepare_chunk_in_memory(
    shared: &Arc<SharedState>,
    write_epoch: u64,
    num_slots: usize,
    spec: &OutboundChunkSpec<'_>,
) -> Result<PrepareOutcome, DaemonError> {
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
        spec.use_secondary_slot,
        true,
        None,
    )
}

async fn run_outbound_tick(shared: &Arc<SharedState>, write_epoch: u64) -> Result<(), DaemonError> {
    let num_slots = 1usize << shared.domain_bits;
    {
        // Expire unanswered offers so a lost Accept cannot wedge rekeying forever.
        let mut v = lock_std(&shared.vault);
        let has_pending_offer = v.contacts().iter().any(
            |c| matches!(&c.state, ContactState::Active(r) if r.pending_pq_generation().is_some()),
        );
        if has_pending_offer {
            let _ = v.try_update_contacts(|contacts| {
                let mut dirty = false;
                for contact in contacts.iter_mut() {
                    if let ContactState::Active(ratchet) = &mut contact.state {
                        dirty |= ratchet.expire_stale_pq_offer(write_epoch);
                    }
                }
                if dirty {
                    Ok(())
                } else {
                    Err(())
                }
            });
        }
    }
    let popped = lock_std(&shared.outbound_queue).pop_front();

    let resolved_item = match popped {
        Some(OutboundWorkItem::PendingBeaconResolve {
            petname,
            beacon_url,
            sender_alias,
            attempts,
        }) => {
            let fetched = tokio::time::timeout(
                Duration::from_secs(5),
                fetch_clearnet_beacon_verified(
                    &beacon_url,
                    shared.socks5_proxy,
                    shared.allow_loopback_clearnet_for_tests,
                    Some(write_epoch),
                ),
            )
            .await;
            match fetched {
                Ok(Ok(beacon)) => {
                    let reachable = PendingContactInvite::parse_invite_uri(&beacon.invite_uri)
                        .map(|b| shared.recipient_pairs_reachable(&b.quorum_hints))
                        .unwrap_or(false);
                    if reachable {
                        Some(OutboundWorkItem::Intro {
                            petname,
                            invite_uri: Zeroizing::new(beacon.invite_uri),
                            sender_alias,
                            auth_token: None,
                            retry_count: 0,
                        })
                    } else {
                        None
                    }
                }
                _ => {
                    let next_attempts = attempts.saturating_add(1);
                    if next_attempts < MAX_BEACON_RESOLVE_RETRIES {
                        lock_std(&shared.outbound_queue).push_back(
                            OutboundWorkItem::PendingBeaconResolve {
                                petname,
                                beacon_url,
                                sender_alias,
                                attempts: next_attempts,
                            },
                        );
                    }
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
    let mut collision_check: Option<PendingCollisionCheck> = None;
    let mut extra_chunks_on_accept: Vec<OutboundWorkItem> = Vec::new();
    let mut due_pq_offer_on_accept: Option<OutboundWorkItem> = None;
    let mut pending_vault_update: Option<PendingVaultUpdate> = None;

    if let Some(item) = resolved_item {
        match item {
            OutboundWorkItem::PendingBeaconResolve { .. } => {}
            OutboundWorkItem::Intro {
                petname,
                invite_uri,
                sender_alias,
                auth_token,
                retry_count,
            } => {
                let auth_ref = auth_token.as_deref();
                let prepared = PendingContactInvite::parse_invite_uri(&invite_uri)
                    .ok()
                    .filter(|bundle| shared.recipient_pairs_reachable(&bundle.quorum_hints))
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
                    let purb_hash = *blake3::hash(&accepted.intro_purb).as_bytes();
                    let xor_shares =
                        split_purb_xor_shares(&accepted.intro_purb, shared.quorum_pairs.len());
                    let mut pair_slots = Vec::with_capacity(shared.quorum_pairs.len());
                    for (pair_idx, share) in xor_shares.iter().enumerate() {
                        let slot = intro_mat.slots[(idx0 + pair_idx) % INTRO_BUCKET_SIZE];
                        pair_slots.push(slot);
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
                    let retry_item = OutboundWorkItem::Intro {
                        petname,
                        invite_uri,
                        sender_alias,
                        auth_token,
                        retry_count: retry_count.saturating_add(1),
                    };
                    collision_check = Some(PendingCollisionCheck {
                        pair_slots,
                        expected_purb_hash: purb_hash,
                        retry_item: retry_item.clone(),
                        retry_count,
                    });
                    retry_on_reject = Some(OutboundWorkItem::Intro {
                        petname: match retry_item {
                            OutboundWorkItem::Intro { petname, .. } => petname,
                            _ => unreachable!(),
                        },
                        invite_uri: match &collision_check {
                            Some(PendingCollisionCheck {
                                retry_item: OutboundWorkItem::Intro { invite_uri, .. },
                                ..
                            }) => invite_uri.clone(),
                            _ => unreachable!(),
                        },
                        sender_alias: match &collision_check {
                            Some(PendingCollisionCheck {
                                retry_item: OutboundWorkItem::Intro { sender_alias, .. },
                                ..
                            }) => sender_alias.clone(),
                            _ => unreachable!(),
                        },
                        auth_token: match &collision_check {
                            Some(PendingCollisionCheck {
                                retry_item: OutboundWorkItem::Intro { auth_token, .. },
                                ..
                            }) => auth_token.clone(),
                            _ => unreachable!(),
                        },
                        retry_count,
                    });
                    is_real = true;
                }
                // Permanent invalid URI, expired invite, bad auth token, or unreachable hints:
                // drop cleanly and emit chaff rather than head-of-line wedging the queue.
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
                            use_secondary_slot: false,
                        };
                        match prepare_chunk_in_memory(shared, write_epoch, num_slots, &spec)? {
                            PrepareOutcome::Ready(prep) => {
                                per_pair_shares = prep.shares;
                                pending_vault_update = Some(prep.vault_update);
                                due_pq_offer_on_accept = prep.due_pq_offer;
                                collision_check = Some(PendingCollisionCheck {
                                    pair_slots: prep.pair_slots,
                                    expected_purb_hash: prep.purb_hash,
                                    retry_item: OutboundWorkItem::Chunk {
                                        to_petname: to_petname.clone(),
                                        msg_id: Zeroizing::new(msg_id),
                                        chunk_idx: idx0 as u16,
                                        total_chunks,
                                        flags,
                                        merkle_root: Zeroizing::new(merkle_root),
                                        payload_slice: Zeroizing::new(slice0),
                                        use_secondary_slot: true,
                                        retry_count: 1,
                                    },
                                    retry_count: 0,
                                });
                                extra_chunks_on_accept = iter
                                    .map(|(idx, slice)| OutboundWorkItem::Chunk {
                                        to_petname: to_petname.clone(),
                                        msg_id: Zeroizing::new(msg_id),
                                        chunk_idx: idx as u16,
                                        total_chunks,
                                        flags,
                                        merkle_root: Zeroizing::new(merkle_root),
                                        payload_slice: Zeroizing::new(slice),
                                        use_secondary_slot: false,
                                        retry_count: 0,
                                    })
                                    .collect();
                                retry_on_reject =
                                    Some(OutboundWorkItem::DeferredEnvelope { to_petname, env });
                                is_real = true;
                            }
                            PrepareOutcome::TemporaryUnavailable => {
                                lock_std(&shared.outbound_queue).push_back(
                                    OutboundWorkItem::DeferredEnvelope { to_petname, env },
                                );
                            }
                            PrepareOutcome::DropItem => {
                                // Only keep deferred envelope if an intro/beacon resolve is still in flight.
                                if shared.has_pending_intro_for(&to_petname) {
                                    lock_std(&shared.outbound_queue).push_back(
                                        OutboundWorkItem::DeferredEnvelope { to_petname, env },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            OutboundWorkItem::PqControl {
                to_petname,
                payload,
                is_offer,
                pending_commit,
                use_secondary_slot,
                retry_count,
            } => {
                // Control PURBs carry the rekey payload as a single-chunk message under the
                // current epoch keys, flagged so the receiver routes them to the ratchet.
                if let Ok((msg_id, merkle_root, slices)) =
                    plan_purb_chunks(&payload, FLAG_PQ_RATCHET_CONTROL)
                {
                    if let Some(slice) = slices.first() {
                        match prepare_sealed_send(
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
                            use_secondary_slot,
                            false,
                            pending_commit.as_ref(),
                        )? {
                            PrepareOutcome::Ready(prep) => {
                                per_pair_shares = prep.shares;
                                pending_vault_update = Some(prep.vault_update);
                                // If Accept collides after commit_pq_rekey succeeded, retransmit
                                // with pending_commit: None (gen g+1 is already staged).
                                collision_check = Some(PendingCollisionCheck {
                                    pair_slots: prep.pair_slots,
                                    expected_purb_hash: prep.purb_hash,
                                    retry_item: OutboundWorkItem::PqControl {
                                        to_petname: to_petname.clone(),
                                        payload: payload.clone(),
                                        is_offer,
                                        pending_commit: None,
                                        use_secondary_slot: true,
                                        retry_count: retry_count.saturating_add(1),
                                    },
                                    retry_count,
                                });
                                retry_on_reject = Some(OutboundWorkItem::PqControl {
                                    to_petname,
                                    payload,
                                    is_offer,
                                    pending_commit,
                                    use_secondary_slot,
                                    retry_count,
                                });
                                is_real = true;
                            }
                            PrepareOutcome::TemporaryUnavailable => {
                                lock_std(&shared.outbound_queue).push_back(
                                    OutboundWorkItem::PqControl {
                                        to_petname,
                                        payload,
                                        is_offer,
                                        pending_commit,
                                        use_secondary_slot,
                                        retry_count,
                                    },
                                );
                            }
                            PrepareOutcome::DropItem => {}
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
                use_secondary_slot,
                retry_count,
            } => {
                let spec = OutboundChunkSpec {
                    to_petname: &to_petname,
                    msg_id: *msg_id,
                    chunk_idx,
                    total_chunks,
                    flags,
                    merkle_root: *merkle_root,
                    payload_slice: &payload_slice,
                    use_secondary_slot,
                };
                match prepare_chunk_in_memory(shared, write_epoch, num_slots, &spec)? {
                    PrepareOutcome::Ready(prep) => {
                        per_pair_shares = prep.shares;
                        pending_vault_update = Some(prep.vault_update);
                        due_pq_offer_on_accept = prep.due_pq_offer;
                        collision_check = Some(PendingCollisionCheck {
                            pair_slots: prep.pair_slots,
                            expected_purb_hash: prep.purb_hash,
                            retry_item: OutboundWorkItem::Chunk {
                                to_petname: to_petname.clone(),
                                msg_id: msg_id.clone(),
                                chunk_idx,
                                total_chunks,
                                flags,
                                merkle_root: merkle_root.clone(),
                                payload_slice: payload_slice.clone(),
                                use_secondary_slot: true,
                                retry_count: retry_count.saturating_add(1),
                            },
                            retry_count,
                        });
                        retry_on_reject = Some(OutboundWorkItem::Chunk {
                            to_petname,
                            msg_id,
                            chunk_idx,
                            total_chunks,
                            flags,
                            merkle_root,
                            payload_slice,
                            use_secondary_slot,
                            retry_count,
                        });
                        is_real = true;
                    }
                    PrepareOutcome::TemporaryUnavailable => {
                        // Re-queue at back rather than wedging other contacts on temporary skew.
                        lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::Chunk {
                            to_petname,
                            msg_id,
                            chunk_idx,
                            total_chunks,
                            flags,
                            merkle_root,
                            payload_slice,
                            use_secondary_slot,
                            retry_count,
                        });
                    }
                    PrepareOutcome::DropItem => {}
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
                        contact_fingerprint,
                        ratchet,
                        sync_epoch,
                    } => v
                        .try_update_contacts(|contacts| {
                            if let Some(c) = contacts.iter_mut().find(|c| {
                                matches!(
                                    &c.state,
                                    ContactState::Active(r) if r.contact_fingerprint() == contact_fingerprint
                                )
                            }) {
                                c.state = ContactState::Active(ratchet);
                                c.last_sync_epoch = sync_epoch;
                                Ok(())
                            } else {
                                Err(())
                            }
                        })
                        .is_ok(),
                }
            } else {
                true
            };
            if commit_ok {
                if let Some(offer_item) = due_pq_offer_on_accept {
                    lock_std(&shared.outbound_queue).push_back(offer_item);
                }
            }
            if let Some(check) = collision_check {
                let mut pending = lock_std(&shared.sent_pending_verify);
                pending.insert(write_epoch, check);
                while pending.len() > MAX_SKIP_EPOCHS as usize {
                    if let Some(&oldest) = pending.keys().next() {
                        pending.remove(&oldest);
                    } else {
                        break;
                    }
                }
            }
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
            let mut v = lock_std(&shared.vault);
            drain_pending_contact_upgrades(shared, &mut v);
            let _ = drain_pending_vault_stores(shared, &mut v);
            let committed = v.commit_index().is_ok();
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

    let fixed_batches = shared.pir_batches_per_epoch;
    let budget_slots = fixed_batches * FIXED_PIR_BATCH_SIZE;
    let num_pairs = shared.quorum_pairs.len();

    // Check whether a bounded retroactive scan (from approving a quarantined intro) is queued
    // and no live multi-slice epoch is currently in progress.
    let (target_ep, is_retro_scan, already_scanned) = {
        let pending_live_empty = lock_std(&shared.pending_epoch_shares).is_empty();
        let retro_front = if pending_live_empty {
            lock_std(&shared.retro_scan_epochs).front().copied()
        } else {
            None
        };
        if let Some(retro_ep) = retro_front {
            (retro_ep, true, false)
        } else {
            // Scan at most one epoch per tick to maintain constant wire traffic without catch-up bursts.
            let last = *lock_std(&shared.last_scanned_epoch);
            let floor = candidate_epoch.saturating_sub(MAX_SKIP_EPOCHS.saturating_sub(1));
            let ep = match last {
                Some(prev) if candidate_epoch > prev => (prev + 1).max(floor),
                Some(_) => candidate_epoch,
                None => candidate_epoch,
            };
            let scanned = last.is_some_and(|prev| ep <= prev);
            (ep, false, scanned)
        }
    };

    // Snapshot expected targets on first tick for `target_ep` so mid-epoch contact changes cannot
    // shift round-robin slice indices across multi-slice ticks.
    let (targets_per_pair, rr_start): (Vec<Vec<usize>>, usize) = {
        let pending = lock_std(&shared.pending_epoch_shares);
        if let Some(existing) = pending.get(&target_ep) {
            (existing.expected_targets.clone(), existing.rr_cursor)
        } else {
            drop(pending);
            let mut targets: Vec<Vec<usize>> = vec![Vec::new(); num_pairs];
            if !already_scanned {
                let latest_for_peek = if is_retro_scan {
                    target_ep
                } else {
                    candidate_epoch
                };
                {
                    let v = lock_std(&shared.vault);
                    for contact in v.contacts() {
                        match &contact.state {
                            ContactState::PendingIntro(pending_intro) => {
                                if !is_retro_scan {
                                    if let Ok(intro_mat) = derive_intro_slot_material(
                                        &pending_intro.intro_seed,
                                        target_ep,
                                        num_slots,
                                    ) {
                                        for pair_targets in &mut targets {
                                            pair_targets.extend_from_slice(&intro_mat.slots);
                                        }
                                    }
                                }
                            }
                            ContactState::Active(ratchet) => {
                                if let Ok(mats) = ratchet.peek_recv_for_epoch(
                                    target_ep,
                                    latest_for_peek,
                                    num_slots,
                                ) {
                                    for cand in &mats {
                                        for (pair_idx, pair_targets) in
                                            targets.iter_mut().enumerate()
                                        {
                                            if let Ok((primary, secondary)) =
                                                cand.derive_pair_slots(pair_idx, shared.domain_bits)
                                            {
                                                pair_targets.push(primary);
                                                pair_targets.push(secondary);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if !is_retro_scan {
                    // Never hold live_beacon while locking vault (prevents AB-BA deadlock).
                    let active_beacon_seeds: Vec<[u8; 32]> = {
                        let live_b = lock_std(&shared.live_beacon);
                        if let Some(ref bstate) = *live_b {
                            let mut seeds = vec![bstate.current.pending.intro_seed];
                            if let Some(ref prev) = bstate.previous {
                                if bstate
                                    .previous_grace_until_epoch
                                    .is_none_or(|until| target_ep <= until)
                                {
                                    seeds.push(prev.pending.intro_seed);
                                }
                            }
                            seeds
                        } else {
                            drop(live_b);
                            let v = lock_std(&shared.vault);
                            v.handle_beacons()
                                .iter()
                                .map(|b| b.pending.intro_seed)
                                .collect()
                        }
                    };
                    for seed in active_beacon_seeds {
                        if let Ok(intro_mat) =
                            derive_intro_slot_material(&seed, target_ep, num_slots)
                        {
                            for pair_targets in &mut targets {
                                pair_targets.extend_from_slice(&intro_mat.slots);
                            }
                        }
                    }

                    // Fold sender collision-verification slots into spare PIR budget slots
                    // (zero extra wire frames; replaces chaff PIR masks).
                    let verify_slots_opt = lock_std(&shared.sent_pending_verify)
                        .get(&target_ep)
                        .map(|chk| chk.pair_slots.clone());
                    if let Some(verify_slots) = verify_slots_opt {
                        if verify_slots.len() == num_pairs {
                            for pair_targets in &mut targets {
                                pair_targets.sort_unstable();
                                pair_targets.dedup();
                            }
                            let fits_in_budget = targets
                                .iter()
                                .zip(verify_slots.iter())
                                .all(|(t, slot)| t.contains(slot) || t.len() < budget_slots);
                            if fits_in_budget {
                                for (pair_targets, &slot) in
                                    targets.iter_mut().zip(verify_slots.iter())
                                {
                                    pair_targets.push(slot);
                                }
                            }
                        }
                    }
                }
            }
            for pair_targets in &mut targets {
                pair_targets.sort_unstable();
                pair_targets.dedup();
            }
            (targets, 0)
        }
    };

    let mut latest_sealed_seen = 0u64;
    let mut pair_sealed_this_tick = vec![false; num_pairs];
    let mut any_peer_past_target = false;
    let mut newly_recovered: Vec<BTreeMap<usize, [u8; PURB_LEN]>> =
        vec![BTreeMap::new(); num_pairs];

    for (pair_idx, pair_cfg) in shared.quorum_pairs.iter().enumerate() {
        let targets = &targets_per_pair[pair_idx];
        let mut selected_slots: Vec<Option<usize>> = Vec::with_capacity(budget_slots);
        if targets.is_empty() || already_scanned || rr_start >= targets.len() {
            selected_slots.resize(budget_slots, None);
        } else {
            let end = (rr_start + budget_slots).min(targets.len());
            for &s in &targets[rr_start..end] {
                selected_slots.push(Some(s));
            }
            selected_slots.resize(budget_slots, None);
        }

        let mut pair_all_batches_ok = true;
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

            if let Some((s0, lat0, _)) = r0_opt.as_ref() {
                latest_sealed_seen = latest_sealed_seen.max(*lat0);
                if !s0 && *lat0 > target_ep {
                    any_peer_past_target = true;
                }
            }
            if let Some((s1, lat1, _)) = r1_opt.as_ref() {
                latest_sealed_seen = latest_sealed_seen.max(*lat1);
                if !s1 && *lat1 > target_ep {
                    any_peer_past_target = true;
                }
            }

            if let (Some((s0, _, resp0)), Some((s1, _, resp1))) = (r0_opt, r1_opt) {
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
                            } else {
                                pair_all_batches_ok = false;
                            }
                        }
                    }
                } else {
                    pair_all_batches_ok = false;
                }
            } else {
                pair_all_batches_ok = false;
            }
        }
        // Only mark this pair sealed when EVERY batch in `0..fixed_batches` succeeded.
        pair_sealed_this_tick[pair_idx] = pair_all_batches_ok;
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
                expected_targets: targets_per_pair,
                per_pair: vec![BTreeMap::new(); num_pairs],
                pair_confirmed_sealed: vec![false; num_pairs],
                rr_cursor: 0,
                completed_slices: false,
            });
        for pair_idx in 0..num_pairs {
            if pair_sealed_this_tick[pair_idx] {
                entry.pair_confirmed_sealed[pair_idx] = true;
                for (k, v) in std::mem::take(&mut newly_recovered[pair_idx]) {
                    entry.per_pair[pair_idx].insert(k, v);
                }
            }
        }

        // Only advance `rr_cursor` once EVERY pair has confirmed sealed and collected EVERY
        // slot belonging to the current slice `[rr_cursor .. rr_cursor + budget_slots]`.
        let slice_complete_all_pairs = (0..num_pairs).all(|pair_idx| {
            if !entry.pair_confirmed_sealed[pair_idx] {
                return false;
            }
            let pair_targets = &entry.expected_targets[pair_idx];
            if entry.rr_cursor >= pair_targets.len() {
                return true;
            }
            let end = (entry.rr_cursor + budget_slots).min(pair_targets.len());
            pair_targets[entry.rr_cursor..end]
                .iter()
                .all(|slot| entry.per_pair[pair_idx].contains_key(slot))
        });

        if slice_complete_all_pairs {
            let next_cursor = entry.rr_cursor.saturating_add(budget_slots);
            if next_cursor >= max_targets_len {
                entry.completed_slices = true;
            } else {
                entry.rr_cursor = next_cursor;
            }
        }

        let complete = entry.pair_confirmed_sealed.iter().all(|&b| b) && entry.completed_slices;
        let out = if complete {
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
    };

    if let Some(per_pair_slots) = ready_per_pair {
        if is_retro_scan {
            let mut retro = lock_std(&shared.retro_scan_epochs);
            if retro.front() == Some(&target_ep) {
                retro.pop_front();
            }
            drop(retro);
            process_recovered_epoch_slots(
                shared,
                target_ep,
                target_ep,
                num_slots,
                &per_pair_slots,
                true,
            );
        } else {
            *lock_std(&shared.last_scanned_epoch) = Some(target_ep);
            process_recovered_epoch_slots(
                shared,
                target_ep,
                candidate_epoch,
                num_slots,
                &per_pair_slots,
                false,
            );
        }
    } else if any_peer_past_target
        || target_ep.saturating_add(MAX_SKIP_EPOCHS.saturating_sub(1)) < latest_sealed_seen
    {
        // A quorum peer has already moved past `target_ep` without sealing it (or evicted it
        // beyond retention): drop pending partial shares and advance immediately to prevent livelock.
        lock_std(&shared.pending_epoch_shares).remove(&target_ep);
        if is_retro_scan {
            let mut retro = lock_std(&shared.retro_scan_epochs);
            if retro.front() == Some(&target_ep) {
                retro.pop_front();
            }
        } else {
            *lock_std(&shared.last_scanned_epoch) = Some(target_ep);
        }
    } else if !is_retro_scan {
        let mut last_g = lock_std(&shared.last_scanned_epoch);
        if last_g.is_none() && latest_sealed_seen > 0 && target_ep > latest_sealed_seen {
            // Anchor right before `latest_sealed_seen` so the very next tick scans it immediately.
            *last_g = Some(latest_sealed_seen.saturating_sub(1));
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn query_single_peer(
    addr: &str,
    pubkey: &[u8; 32],
    epoch: u64,
    masks: Vec<PirMask>,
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

enum SlotRecombine {
    Missing,
    AllZero,
    Data(Box<Zeroizing<[u8; PURB_LEN]>>),
}

fn recombine_across_pairs_checked(
    per_pair_slots: &[BTreeMap<usize, [u8; PURB_LEN]>],
    pair_slots: &[usize],
) -> SlotRecombine {
    if per_pair_slots.len() != pair_slots.len() || per_pair_slots.is_empty() {
        return SlotRecombine::Missing;
    }
    let mut acc = Box::new(Zeroizing::new([0u8; PURB_LEN]));
    for (pair_map, &slot) in per_pair_slots.iter().zip(pair_slots.iter()) {
        let Some(share) = pair_map.get(&slot) else {
            return SlotRecombine::Missing;
        };
        for (dst, &b) in acc.iter_mut().zip(share.iter()) {
            *dst ^= b;
        }
    }
    if bool::from(acc.ct_eq(&[0u8; PURB_LEN])) {
        return SlotRecombine::AllZero;
    }
    SlotRecombine::Data(acc)
}

fn recombine_across_pairs(
    per_pair_slots: &[BTreeMap<usize, [u8; PURB_LEN]>],
    pair_slots: &[usize],
) -> Option<Box<Zeroizing<[u8; PURB_LEN]>>> {
    match recombine_across_pairs_checked(per_pair_slots, pair_slots) {
        SlotRecombine::Data(acc) => Some(acc),
        SlotRecombine::Missing | SlotRecombine::AllZero => None,
    }
}

fn contact_scope_id(contact_fingerprint: &str) -> u64 {
    let h = blake3::hash(contact_fingerprint.as_bytes());
    u64::from_le_bytes(h.as_bytes()[0..8].try_into().unwrap())
}

const MAX_PENDING_VAULT_STORES: usize = 128;
const MAX_PENDING_CONTACT_UPGRADES: usize = 64;

// Bounded retry queue for decrypted envelopes that could not be stored (vault full/overflow).
fn queue_pending_vault_store(shared: &Arc<SharedState>, msg: NewVaultMessage) {
    let mut q = lock_std(&shared.pending_vault_stores);
    if q.iter().any(|existing| existing.id == msg.id) {
        return;
    }
    if q.len() >= MAX_PENDING_VAULT_STORES {
        q.pop_front();
    }
    q.push_back(msg);
}

// Retries queued envelopes each tick; returns how many were stored (or deduplicated).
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

fn drain_pending_contact_upgrades(shared: &Arc<SharedState>, vault: &mut DeniableVault) {
    let mut upgrades = Vec::new();
    {
        let mut q = lock_std(&shared.pending_contact_upgrades);
        while let Some(u) = q.pop_front() {
            upgrades.push(u);
        }
    }
    if upgrades.is_empty() {
        return;
    }
    let res = vault.update_contacts(|contacts| {
        for (petname, ratchet, sync_ep) in upgrades.iter() {
            if let Some(c) = contacts.iter_mut().find(|c| c.petname == *petname) {
                if matches!(c.state, ContactState::PendingIntro(_)) {
                    c.state = ContactState::Active(ratchet.clone());
                    c.last_sync_epoch = *sync_ep;
                }
            }
        }
    });
    if res.is_err() {
        let mut q = lock_std(&shared.pending_contact_upgrades);
        for u in upgrades {
            if q.len() >= MAX_PENDING_CONTACT_UPGRADES {
                q.pop_front();
            }
            q.push_back(u);
        }
    }
}

// (contact_fingerprint, petname, matched material, advertised next DH pub, completed envelope, PQ control payload)
type PendingConsume = (
    String,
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
    is_retro_scan: bool,
) {
    let num_pairs = per_pair_slots.len();

    // Check sender-side collision verification for `epoch` (M-10): if another real write
    // XOR-collided with our slot, automatically retransmit on the derived secondary slot.
    if !is_retro_scan {
        let maybe_check = {
            let mut verify_map = lock_std(&shared.sent_pending_verify);
            let stale_cutoff = epoch.saturating_sub(MAX_SKIP_EPOCHS);
            verify_map.retain(|&ep, _| ep >= stale_cutoff);
            verify_map.remove(&epoch)
        };
        if let Some(check) = maybe_check {
            match recombine_across_pairs_checked(per_pair_slots, &check.pair_slots) {
                SlotRecombine::Missing => {}
                SlotRecombine::AllZero => {
                    if check.retry_count < MAX_COLLISION_RETRIES {
                        lock_std(&shared.outbound_queue).push_back(check.retry_item);
                    }
                }
                SlotRecombine::Data(recombined) => {
                    let observed = *blake3::hash(&**recombined).as_bytes();
                    if !bool::from(observed.ct_eq(&check.expected_purb_hash))
                        && check.retry_count < MAX_COLLISION_RETRIES
                    {
                        lock_std(&shared.outbound_queue).push_back(check.retry_item);
                    }
                }
            }
        }
    }

    let mut completed_intros: Vec<(String, BilateralRatchet)> = Vec::new();
    let mut pending_consumes: Vec<PendingConsume> = Vec::new();
    let mut needs_fs_prune = false;

    {
        let v = lock_std(&shared.vault);
        for contact in v.contacts() {
            let petname = contact.petname.clone();
            match &contact.state {
                ContactState::PendingIntro(pending) => {
                    if !is_retro_scan {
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
                                    if let Ok(ratchet) = pending
                                        .complete_from_intro_purb(&combined, epoch, num_slots)
                                    {
                                        completed_intros.push((petname.clone(), ratchet));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                ContactState::Active(ratchet) => {
                    let contact_fp = ratchet.contact_fingerprint();
                    if let Ok(candidates) =
                        ratchet.peek_recv_for_epoch(epoch, latest_epoch, num_slots)
                    {
                        for cand in &candidates {
                            let mut primary_slots = Vec::with_capacity(num_pairs);
                            let mut secondary_slots = Vec::with_capacity(num_pairs);
                            let mut derived_ok = true;
                            for p in 0..num_pairs {
                                match cand.derive_pair_slots(p, shared.domain_bits) {
                                    Ok((s0, s1)) => {
                                        primary_slots.push(s0);
                                        secondary_slots.push(s1);
                                    }
                                    Err(_) => {
                                        derived_ok = false;
                                        break;
                                    }
                                }
                            }
                            if !derived_ok {
                                continue;
                            }

                            // Try primary slot first; fall back to derived secondary slot (M-10).
                            let opened_chunk =
                                recombine_across_pairs(per_pair_slots, &primary_slots)
                                    .and_then(|combined| {
                                        open_purb_chunk(
                                            &combined,
                                            &cand.purb_key,
                                            &cand.dv_mac_key,
                                            epoch,
                                        )
                                        .ok()
                                    })
                                    .or_else(|| {
                                        recombine_across_pairs(per_pair_slots, &secondary_slots)
                                            .and_then(|combined| {
                                                open_purb_chunk(
                                                    &combined,
                                                    &cand.purb_key,
                                                    &cand.dv_mac_key,
                                                    epoch,
                                                )
                                                .ok()
                                            })
                                    });

                            if let Some(chunk) = opened_chunk {
                                let next_dh = chunk.next_dh_pub;
                                let scope = contact_scope_id(&contact_fp);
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
                                        let clean_env = raw_env.validate_and_sanitize_inbound();
                                        let clean_from =
                                            sanitize_contact_petname_preserving_at(&petname);
                                        let burn = (full.flags & FLAG_BURN_AFTER_READ) != 0
                                            || clean_env.burn_after_read;
                                        completed =
                                            Some((clean_from, full.msg_id, burn, clean_env));
                                    }
                                }
                                pending_consumes.push((
                                    contact_fp,
                                    petname.clone(),
                                    cand.clone(),
                                    next_dh,
                                    completed,
                                    pq_control,
                                ));
                                break;
                            }
                        }
                    }
                    if !is_retro_scan
                        && ratchet.recv_min_epoch() < latest_epoch.saturating_sub(MAX_SKIP_EPOCHS)
                    {
                        needs_fs_prune = true;
                    }
                }
            }
        }
    }

    let mut vault_dirty = lock_std(&shared.counters).vault_dirty;
    let mut queued_pq_replies: Vec<(String, Vec<u8>, PqRekeyCommit)> = Vec::new();
    let persisted_beacons_fallback: Vec<HandleBeaconRecord>;

    {
        let mut v = lock_std(&shared.vault);

        drain_pending_contact_upgrades(shared, &mut v);

        if !completed_intros.is_empty() {
            let upgrades_snapshot = completed_intros.clone();
            let res = v.update_contacts(|contacts| {
                for (petname, ratchet) in completed_intros {
                    if let Some(c) = contacts.iter_mut().find(|c| c.petname == petname) {
                        if matches!(c.state, ContactState::PendingIntro(_)) {
                            c.state = ContactState::Active(ratchet);
                            c.last_sync_epoch = epoch;
                        }
                    }
                }
            });
            if res.is_err() {
                let mut q = lock_std(&shared.pending_contact_upgrades);
                for (petname, ratchet) in upgrades_snapshot {
                    if q.len() >= MAX_PENDING_CONTACT_UPGRADES {
                        q.pop_front();
                    }
                    q.push_back((petname, ratchet, epoch));
                }
                vault_dirty = true;
            }
        }

        for (contact_fp, _petname, cand, next_dh, completed, pq_control) in pending_consumes {
            // Store-before-consume: never drop decrypted messages on VaultFull/IndexOverflow;
            // buffer them in `pending_vault_stores`, while still advancing ratchet state (next_dh
            // & FS consumption) because `last_scanned_epoch` already moved past `epoch`.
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
                match v.store_message(msg.clone()) {
                    Ok(_) | Err(VaultError::DuplicateMessageId) => {}
                    Err(_) => {
                        queue_pending_vault_store(shared, msg);
                        vault_dirty = true;
                    }
                }
            }

            let update_res = v.try_update_contacts(
                |contacts| -> Result<Option<(String, Vec<u8>, PqRekeyCommit)>, ()> {
                    let Some(contact) = contacts.iter_mut().find(|c| {
                        matches!(
                            &c.state,
                            ContactState::Active(r) if r.contact_fingerprint() == contact_fp
                        )
                    }) else {
                        return Err(());
                    };
                    let current_petname = contact.petname.clone();
                    let ContactState::Active(ratchet) = &mut contact.state else {
                        return Err(());
                    };
                    if ratchet
                        .mark_recv_material_consumed(&cand, Some(next_dh))
                        .is_err()
                    {
                        return Err(());
                    }
                    let _ = ratchet.promote_on_peer_ack(&cand);
                    contact.last_sync_epoch = contact.last_sync_epoch.max(epoch);

                    let mut reply_out = None;
                    if let Some(payload) = pq_control {
                        if let Some((is_offer, _pq_gen)) = pq_rekey_generation(&payload) {
                            if is_offer {
                                // Responder: pure encapsulation ONLY. Defer `commit_pq_rekey` until
                                // the Accept PURB receives quorum WriteAck!
                                if !ratchet.is_initiator {
                                    if let Ok((accept, commit)) = ratchet.accept_pq_offer(&payload)
                                    {
                                        reply_out = Some((current_petname, accept, commit));
                                    }
                                }
                            } else if ratchet.is_initiator {
                                let _ = ratchet.complete_pq_rekey(&payload, epoch);
                            }
                        }
                    }
                    Ok(reply_out)
                },
            );

            match update_res {
                Ok(Ok(Some(reply))) => queued_pq_replies.push(reply),
                Ok(Ok(None)) | Ok(Err(())) => {}
                Err(_) => {
                    vault_dirty = true;
                }
            }
        }

        if needs_fs_prune {
            let should_commit_fs = {
                let c = lock_std(&shared.counters);
                latest_epoch.saturating_sub(c.last_fs_commit_epoch) >= MAX_SKIP_EPOCHS
            };
            if should_commit_fs {
                if v.update_contacts(|contacts| {
                    for contact in contacts.iter_mut() {
                        if let ContactState::Active(ratchet) = &mut contact.state {
                            ratchet.advance_recv_window(latest_epoch);
                        }
                    }
                })
                .is_ok()
                {
                    lock_std(&shared.counters).last_fs_commit_epoch = latest_epoch;
                } else {
                    vault_dirty = true;
                }
            }
        }

        if (drain_pending_vault_stores(shared, &mut v) > 0 || vault_dirty)
            && v.commit_index().is_ok()
        {
            vault_dirty = false;
        }

        persisted_beacons_fallback = v.handle_beacons().to_vec();
    }

    // Enqueue responder PQ Accept control items after vault lock is released.
    if !queued_pq_replies.is_empty() {
        let mut q = lock_std(&shared.outbound_queue);
        for (petname, accept, commit) in queued_pq_replies {
            let already_queued = q.iter().any(|item| {
                matches!(
                    item,
                    OutboundWorkItem::PqControl {
                        to_petname,
                        is_offer: false,
                        ..
                    } if to_petname.as_str() == petname
                )
            });
            if !already_queued {
                q.push_back(OutboundWorkItem::PqControl {
                    to_petname: Zeroizing::new(petname),
                    payload: Zeroizing::new(accept),
                    is_offer: false,
                    pending_commit: Some(commit),
                    use_secondary_slot: false,
                    retry_count: 0,
                });
            }
        }
    }

    // Borrow live clearnet beacons AFTER releasing vault lock (prevents AB-BA deadlock).
    if !is_retro_scan {
        let live_b = lock_std(&shared.live_beacon);
        if let Some(ref bstate) = *live_b {
            scan_beacon_record_into_quarantine(
                shared,
                &bstate.current,
                epoch,
                num_slots,
                per_pair_slots,
            );
            if let Some(ref prev) = bstate.previous {
                if bstate
                    .previous_grace_until_epoch
                    .is_none_or(|until| epoch <= until)
                {
                    scan_beacon_record_into_quarantine(
                        shared,
                        prev,
                        epoch,
                        num_slots,
                        per_pair_slots,
                    );
                }
            }
        } else {
            drop(live_b);
            for rec in &persisted_beacons_fallback {
                scan_beacon_record_into_quarantine(shared, rec, epoch, num_slots, per_pair_slots);
            }
        }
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

        // Validate PURB chunk payload limit upfront so oversized deferred mail fails immediately.
        let serialized = Zeroizing::new(
            postcard::to_stdvec(&env).map_err(|_| "envelope encode failed".to_string())?,
        );
        let flags = if env.burn_after_read {
            FLAG_BURN_AFTER_READ
        } else {
            0
        };
        let (_, _, slices) = plan_purb_chunks(&serialized, flags).map_err(|e| e.to_string())?;
        let chunk_count = slices.len();

        // Schedule beacon lookup on the next epoch tick rather than firing a live GET at compose time.
        if !shared.has_pending_intro_for(&contact_key) {
            let alias = shared.my_alias_hint();
            lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::PendingBeaconResolve {
                petname: Zeroizing::new(contact_key.clone()),
                beacon_url: Zeroizing::new(parsed.beacon_url),
                sender_alias: Zeroizing::new(alias),
                attempts: 0,
            });
        }

        lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::DeferredEnvelope {
            to_petname: Zeroizing::new(contact_key),
            env: ZeroizingEnvelope(env),
        });
        return Ok(("deferred-intro".to_string(), chunk_count));
    }

    let (id, chunks) = shared.queue_envelope(target, env)?;
    Ok((hex_encode(&id), chunks))
}

fn allocate_unique_contact_name(
    vault: &DeniableVault,
    base_raw: &str,
    replay_key: &[u8; 32],
) -> String {
    let base = sanitize_contact_petname_preserving_at(base_raw);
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

fn create_invite_in_vault(
    shared: &Arc<SharedState>,
    raw_petname: &str,
    authenticated: bool,
    expires_epochs: Option<u64>,
) -> ControlResponse {
    let petname = match validate_contact_petname(raw_petname) {
        Ok(p) => p,
        Err(message) => return ControlResponse::Err { message },
    };
    {
        let v = lock_std(&shared.vault);
        if v.get_contact(&petname).is_some() {
            return ControlResponse::Err {
                message: format!("contact '{petname}' already exists; remove or rename it first"),
            };
        }
    }
    let hints = shared.pinned_quorum_hints();
    let now_ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
    let expires = match expires_epochs {
        Some(0) => None,
        Some(ttl) => Some(now_ep.saturating_add(ttl)),
        None => Some(now_ep.saturating_add(DEFAULT_INVITE_TTL_EPOCHS)),
    };

    if authenticated {
        match PendingContactInvite::generate_authenticated(hints.clone(), expires) {
            Ok((pending, uri, token)) => {
                let mut v = lock_std(&shared.vault);
                if v.get_contact(&petname).is_some() {
                    return ControlResponse::Err {
                        message: format!(
                            "contact '{petname}' already exists; remove or rename it first"
                        ),
                    };
                }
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
    } else {
        match PendingContactInvite::generate_public_beacon(hints.clone(), expires) {
            Ok((pending, uri)) => {
                let mut v = lock_std(&shared.vault);
                if v.get_contact(&petname).is_some() {
                    return ControlResponse::Err {
                        message: format!(
                            "contact '{petname}' already exists; remove or rename it first"
                        ),
                    };
                }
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
            match v.remove_contact(&petname) {
                Ok(()) => {
                    // Drop queued outbound work for the removed contact so nothing keeps sealing to it.
                    lock_std(&shared.outbound_queue).retain(|item| match item {
                        OutboundWorkItem::PendingBeaconResolve { petname: p, .. }
                        | OutboundWorkItem::Intro { petname: p, .. }
                        | OutboundWorkItem::DeferredEnvelope { to_petname: p, .. }
                        | OutboundWorkItem::PqControl { to_petname: p, .. }
                        | OutboundWorkItem::Chunk { to_petname: p, .. } => p.as_str() != petname,
                    });
                    let _ = drain_pending_vault_stores(shared, &mut v);
                    ControlResponse::OkContactRemoved { petname }
                }
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::RenameContact { from, to } => {
            let clean_to = match validate_contact_petname(&to) {
                Ok(p) => p,
                Err(message) => return ControlResponse::Err { message },
            };
            let mut v = lock_std(&shared.vault);
            match v.rename_contact(&from, &clean_to) {
                Ok(()) => {
                    // Atomically rewrite queued outbound work to follow the renamed petname.
                    let mut q = lock_std(&shared.outbound_queue);
                    for item in q.iter_mut() {
                        match item {
                            OutboundWorkItem::PendingBeaconResolve { petname: p, .. }
                            | OutboundWorkItem::Intro { petname: p, .. }
                            | OutboundWorkItem::DeferredEnvelope { to_petname: p, .. }
                            | OutboundWorkItem::PqControl { to_petname: p, .. }
                            | OutboundWorkItem::Chunk { to_petname: p, .. } => {
                                if p.as_str() == from {
                                    *p = Zeroizing::new(clean_to.clone());
                                }
                            }
                        }
                    }
                    ControlResponse::OkContactRenamed { from, to: clean_to }
                }
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::CreateInvite { petname } => {
            create_invite_in_vault(shared, &petname, false, None)
        }
        ControlRequest::CreateAuthenticatedInvite { petname } => {
            create_invite_in_vault(shared, &petname, true, None)
        }
        ControlRequest::CreateInviteWithOptions {
            petname,
            authenticated,
            expires_epochs,
        } => create_invite_in_vault(shared, &petname, authenticated, expires_epochs),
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
            let validated_override = match override_petname {
                Some(ref raw) => match validate_contact_petname(raw) {
                    Ok(clean) => Some(clean),
                    Err(message) => return ControlResponse::Err { message },
                },
                None => None,
            };

            // Clone first and only remove from quarantine AFTER vault insertion succeeds!
            let entry_opt = {
                let q = lock_std(&shared.quarantined_intros);
                q.iter().find(|e| e.intro_id == target_id).cloned()
            };
            let Some(entry) = entry_opt else {
                return ControlResponse::Err {
                    message: "quarantined intro not found".into(),
                };
            };

            let (petname, fingerprint, received_epoch) = {
                let mut v = lock_std(&shared.vault);
                let desired = validated_override.as_deref().unwrap_or(&entry.sender_alias);
                let petname = allocate_unique_contact_name(&v, desired, &entry.replay_key);
                let fingerprint = entry.ratchet.contact_fingerprint();
                let received_epoch = entry.received_epoch;
                let contact = VaultContact {
                    petname: petname.clone(),
                    state: ContactState::Active(entry.ratchet),
                    quorum_hints: entry.quorum_hints,
                    created_epoch: received_epoch,
                    last_sync_epoch: received_epoch,
                };
                if let Err(e) = v.upsert_contact(contact) {
                    return ControlResponse::Err {
                        message: e.to_string(),
                    };
                }
                (petname, fingerprint, received_epoch)
            };

            {
                let mut q = lock_std(&shared.quarantined_intros);
                if let Some(pos) = q.iter().position(|e| e.intro_id == target_id) {
                    q.remove(pos);
                }
            }

            // Schedule bounded retroactive PIR scan over `(received_epoch..=last_scanned_epoch]`
            // so Web Drop or initial clearnet chunks delivered before approval are recovered.
            if let Some(last_ep) = *lock_std(&shared.last_scanned_epoch) {
                let start_ep = received_epoch
                    .saturating_add(1)
                    .max(last_ep.saturating_sub(MAX_SKIP_EPOCHS.saturating_sub(1)));
                if start_ep <= last_ep {
                    let mut retro = lock_std(&shared.retro_scan_epochs);
                    for ep in start_ep..=last_ep {
                        if !retro.contains(&ep) {
                            if retro.len() >= MAX_RETRO_SCAN_EPOCHS {
                                retro.pop_front();
                            }
                            retro.push_back(ep);
                        }
                    }
                }
            }

            ControlResponse::OkApprovedContact {
                petname,
                fingerprint,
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
            if attachments.len() > MAX_ATTACHMENTS {
                return ControlResponse::Err {
                    message: format!("too many attachments (max {MAX_ATTACHMENTS})"),
                };
            }
            let ep = epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms);
            let env = SanitizedEnvelope {
                subject,
                body_text: body,
                attachments: attachments
                    .into_iter()
                    .map(|a| SanitizedAttachment {
                        filename: a.filename.clone(),
                        content_type: a.content_type.clone(),
                        data: a.data.clone(),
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
                Ok((meta, body, burned_now)) => {
                    if burned_now {
                        let _ = drain_pending_vault_stores(shared, &mut v);
                    }
                    ControlResponse::OkRead {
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
                    }
                }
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
                Ok(()) => {
                    let _ = drain_pending_vault_stores(shared, &mut v);
                    ControlResponse::OkUnit
                }
                Err(e) => ControlResponse::Err {
                    message: e.to_string(),
                },
            }
        }
    }
}

async fn handle_accept_invite(
    shared: &Arc<SharedState>,
    raw_petname: String,
    uri: String,
    auth_token: Option<Zeroizing<[u8; 32]>>,
) -> ControlResponse {
    let petname = match validate_contact_petname(&raw_petname) {
        Ok(p) => p,
        Err(message) => return ControlResponse::Err { message },
    };
    {
        let v = lock_std(&shared.vault);
        if v.get_contact(&petname).is_some() || shared.has_pending_intro_for(&petname) {
            return ControlResponse::Err {
                message: format!(
                    "contact '{petname}' already exists or has a pending intro; remove or rename it first"
                ),
            };
        }
    }

    let maybe_parsed = parse_clearnet_recipient(&uri);
    let is_clearnet = maybe_parsed.is_some();
    let resolved_uri = if let Some(parsed) = maybe_parsed {
        let cur_ep = (!shared.allow_loopback_clearnet_for_tests)
            .then(|| epoch_from_unix_ms(current_unix_ms(), shared.epoch_ms));
        match tokio::time::timeout(
            CONTROL_IO_TIMEOUT,
            fetch_clearnet_beacon_verified(
                &parsed.beacon_url,
                shared.socks5_proxy,
                shared.allow_loopback_clearnet_for_tests,
                cur_ep,
            ),
        )
        .await
        {
            Ok(Ok(beacon)) => beacon.invite_uri,
            Ok(Err(e)) => {
                return ControlResponse::Err {
                    message: format!("clearnet beacon lookup failed: {e}"),
                };
            }
            Err(_) => {
                return ControlResponse::Err {
                    message: "clearnet beacon lookup timed out".into(),
                };
            }
        }
    } else {
        uri
    };

    let bundle = match PendingContactInvite::parse_invite_uri(&resolved_uri) {
        Ok(b) => b,
        Err(e) => {
            return ControlResponse::Err {
                message: e.to_string(),
            };
        }
    };
    if !shared.recipient_pairs_reachable(&bundle.quorum_hints) {
        return ControlResponse::Err {
            message: "invite quorum pair hints do not match this daemon's configured quorum pairs in order"
                .into(),
        };
    }
    if bundle.requires_auth_token && auth_token.is_none() {
        return ControlResponse::Err {
            message: "this invite requires an out-of-band 32-byte auth token".into(),
        };
    }

    let alias = if is_clearnet {
        shared.my_alias_hint()
    } else {
        String::new()
    };
    {
        let v = lock_std(&shared.vault);
        if v.get_contact(&petname).is_some() || shared.has_pending_intro_for(&petname) {
            return ControlResponse::Err {
                message: format!(
                    "contact '{petname}' already exists or has a pending intro; remove or rename it first"
                ),
            };
        }
        lock_std(&shared.outbound_queue).push_back(OutboundWorkItem::Intro {
            petname: Zeroizing::new(petname),
            invite_uri: Zeroizing::new(resolved_uri),
            sender_alias: Zeroizing::new(alias),
            auth_token,
            retry_count: 0,
        });
    }
    ControlResponse::OkUnit
}

enum ControlLineRead {
    Eof,
    Line(Zeroizing<String>),
    TooLong,
    TimedOut,
}

async fn read_bounded_control_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<ControlLineRead, std::io::Error> {
    let fut = async {
        let mut out = Zeroizing::new(Vec::new());
        loop {
            let avail = reader.fill_buf().await?;
            if avail.is_empty() {
                if out.is_empty() {
                    return Ok(ControlLineRead::Eof);
                }
                let s = String::from_utf8_lossy(&out).into_owned();
                return Ok(ControlLineRead::Line(Zeroizing::new(s)));
            }
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take = nl + 1;
                if out.len() + take > MAX_CONTROL_LINE_BYTES {
                    reader.consume(take);
                    return Ok(ControlLineRead::TooLong);
                }
                out.extend_from_slice(&avail[..take]);
                reader.consume(take);
                let s = String::from_utf8_lossy(&out).into_owned();
                return Ok(ControlLineRead::Line(Zeroizing::new(s)));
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
                    "{\"result\":\"Err\",\"message\":\"control request exceeds 8 MiB cap\"}\n";
                let _ = tokio::time::timeout(CONTROL_IO_TIMEOUT, writer.write_all(err.as_bytes()))
                    .await;
                break;
            }
            ControlLineRead::Line(l) => l,
        };

        let (mut resp, auth_failed) = match serde_json::from_str::<ControlEnvelope>(line.trim()) {
            Ok(mut env) if ct_eq_token(&env.token, expected_token) => {
                env.token.zeroize();
                (handle_control_request(&shared, env.req).await, false)
            }
            Ok(mut env) => {
                env.zeroize();
                (
                    ControlResponse::Err {
                        message: "invalid control token".into(),
                    },
                    true,
                )
            }
            Err(e) => (
                ControlResponse::Err {
                    message: format!("malformed control request: {e}"),
                },
                true,
            ),
        };
        drop(line);
        let mut out =
            Zeroizing::new(serde_json::to_string(&resp).unwrap_or_else(|_| {
                "{\"result\":\"Err\",\"message\":\"encode failed\"}".to_string()
            }));
        resp.zeroize();
        out.push('\n');
        tokio::time::timeout(CONTROL_IO_TIMEOUT, writer.write_all(out.as_bytes()))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "control write timeout")
            })??;
        drop(out);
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
        let expected_uid = unsafe { libc::geteuid() };
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DaemonError::Config(
                    "refusing symlink or non-directory parent for control channel".into(),
                ));
            }
            let mode = meta.permissions().mode();
            let sticky = (mode & 0o1000) != 0;
            if !sticky && (meta.uid() != expected_uid || (mode & 0o022) != 0) {
                return Err(DaemonError::Config(
                    "refusing shared or foreign-owned control directory".into(),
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
    let raw = {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(control_file).map_err(|e| {
            format!(
                "failed opening control file {}: {e}",
                control_file.display()
            )
        })?;
        let meta = file.metadata().map_err(|e| {
            format!(
                "failed inspecting control file {}: {e}",
                control_file.display()
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "refusing non-regular control file {}",
                control_file.display()
            ));
        }
        if meta.len() > 4096 {
            return Err(format!(
                "refusing oversized control file {}",
                control_file.display()
            ));
        }
        #[cfg(unix)]
        {
            let expected_uid = unsafe { libc::geteuid() };
            if meta.uid() != expected_uid {
                return Err(format!(
                    "refusing control file {} not owned by current user",
                    control_file.display()
                ));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "refusing control file {} with unsafe permissions {:04o}; require 0600",
                    control_file.display(),
                    mode
                ));
            }
        }
        use std::io::Read;
        let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
        file.read_to_end(&mut buf).map_err(|e| {
            format!(
                "failed reading control file {}: {e}",
                control_file.display()
            )
        })?;
        Zeroizing::new(
            String::from_utf8(buf.to_vec())
                .map_err(|_| format!("invalid UTF-8 in control file {}", control_file.display()))?,
        )
    };
    let info: ControlFileInfo = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid control file {}: {e}", control_file.display()))?;

    let mut env = Zeroizing::new(ControlEnvelope {
        token: info.token.clone(),
        req,
    });
    let mut json = Zeroizing::new(serde_json::to_string(&*env).map_err(|e| e.to_string())?);
    env.zeroize();
    drop(env);
    json.push('\n');

    #[cfg(unix)]
    if let Some(sock_str) = info.addr.strip_prefix("unix://") {
        let sock_path = Path::new(sock_str);
        let meta = std::fs::symlink_metadata(sock_path)
            .map_err(|e| format!("invalid unix control socket {sock_str}: {e}"))?;
        let expected_uid = unsafe { libc::geteuid() };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_socket()
            || meta.uid() != expected_uid
            || (meta.permissions().mode() & 0o077) != 0
        {
            return Err("refusing unsafe, foreign-owned, or symlink control endpoint".into());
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
        ControlLineRead::TooLong => Err("control response exceeded 8 MiB cap".into()),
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
