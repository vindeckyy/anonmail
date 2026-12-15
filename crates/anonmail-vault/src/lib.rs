use anonmail_crypto::pq_ratchet::{BilateralRatchet, PendingContactInvite};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use core::fmt;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions, TryLockError},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    path::Path,
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const VAULT_BLOCK_SIZE: usize = 4096;
pub const VAULT_NONCE_LEN: usize = 24;
pub const VAULT_TAG_LEN: usize = 16;
pub const VAULT_BLOCK_CAPACITY: usize = VAULT_BLOCK_SIZE - VAULT_NONCE_LEN - VAULT_TAG_LEN;
pub const VAULT_SALT_LEN: usize = 64;
pub const DEFAULT_BLOCKS_PER_PARTITION: usize = 1024;
pub const MIN_BLOCKS_PER_PARTITION: usize = 32;
pub const MAX_BLOCKS_PER_PARTITION: usize = 262_144;
pub const INDEX_SLOTS: usize = 16;
pub const MAX_STORED_BEACONS: usize = 2;
pub const MIN_PASSPHRASE_LEN: usize = 12;

const VAULT_ROOT_MAGIC: [u8; 8] = *b"NMEPVLT2";
const VAULT_FORMAT_VERSION: u32 = 3;
const BLOCK_KIND_ROOT: u8 = 0x00;
const BLOCK_KIND_INDEX: u8 = 0x01;
const BLOCK_KIND_DATA: u8 = 0x02;
const COVER_BLOCKS_PER_HALF: usize = 2;
const PENDING_SHRED_RESERVE_BYTES: usize = 64;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("passphrase must not be empty")]
    EmptyPassphrase,
    #[error("passphrase must be at least {MIN_PASSPHRASE_LEN} bytes for Production KDF")]
    WeakPassphrase,
    #[error("outer and inner passphrases must differ")]
    IdenticalPassphrases,
    #[error("weak FastTest KDF preset is disallowed outside debug test builds")]
    WeakKdfDisallowed,
    #[error("blocks per partition {0} below minimum {MIN_BLOCKS_PER_PARTITION}")]
    PartitionTooSmall(usize),
    #[error("blocks per partition {0} exceeds maximum {MAX_BLOCKS_PER_PARTITION}")]
    PartitionTooLarge(usize),
    #[error("vault file size {0} is malformed or truncated")]
    InvalidVaultSize(u64),
    #[error("vault file already exists")]
    VaultAlreadyExists,
    #[error("vault path is a symlink or not a regular file")]
    UnsafePath,
    #[error("vault file has unsafe permissions (expected mode 0600)")]
    UnsafePermissions,
    #[error("vault file is already locked by another handle or process")]
    Locked,
    #[error("invalid passphrase or corrupted vault block")]
    WrongPassphrase,
    #[error("vault block or message integrity verification failed")]
    IntegrityFailure,
    #[error("vault partition capacity exhausted")]
    VaultFull,
    #[error("vault index exceeds fixed metadata capacity")]
    IndexOverflow,
    #[error("message not found in active partition")]
    MessageNotFound,
    #[error("message with that id already exists in active partition")]
    DuplicateMessageId,
    #[error("contact not found in active partition")]
    ContactNotFound,
    #[error("contact with that petname already exists")]
    ContactExists,
    #[error("contact petname must not be empty")]
    InvalidPetname,
    #[error("too many handle beacons (maximum {MAX_STORED_BEACONS})")]
    TooManyBeacons,
    #[error("cryptographic key derivation failure")]
    KdfFailed,
    #[error("serialization failure")]
    Serialization,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfPreset {
    Production,
    FastTest,
}

impl KdfPreset {
    /// Disallows weak `FastTest` parameters in release builds (`not(debug_assertions)`),
    /// even when built with `--all-features`.
    pub const FAST_TEST_ALLOWED: bool =
        cfg!(all(debug_assertions, any(test, feature = "fast-test-kdf")));

    /// Resolves Argon2id parameters, rejecting `FastTest` when disallowed.
    pub fn params_with_gate(self, allow_fast_test: bool) -> Result<Params, VaultError> {
        match self {
            Self::Production => {
                Params::new(131_072, 3, 4, Some(32)).map_err(|_| VaultError::KdfFailed)
            }
            Self::FastTest => {
                if !allow_fast_test {
                    return Err(VaultError::WeakKdfDisallowed);
                }
                Params::new(1024, 1, 1, Some(32)).map_err(|_| VaultError::KdfFailed)
            }
        }
    }

    fn params(self) -> Result<Params, VaultError> {
        self.params_with_gate(Self::FAST_TEST_ALLOWED)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivePartition {
    Outer,
    Inner,
}

impl ActivePartition {
    fn tag(self) -> u8 {
        match self {
            Self::Outer => 0x0A,
            Self::Inner => 0x0B,
        }
    }

    /// Returns a partition-neutral label suitable for user-facing UI surfaces.
    pub fn neutral_display_label(self) -> &'static str {
        "Unlocked Vault"
    }
}

impl fmt::Display for ActivePartition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.neutral_display_label())
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ContactState {
    PendingIntro(PendingContactInvite),
    Active(BilateralRatchet),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultContact {
    pub petname: String,
    pub state: ContactState,
    pub quorum_hints: Vec<String>,
    pub created_epoch: u64,
    pub last_sync_epoch: u64,
}

impl Drop for VaultContact {
    fn drop(&mut self) {
        self.petname.zeroize();
        for hint in &mut self.quorum_hints {
            hint.zeroize();
        }
        self.quorum_hints.clear();
        self.created_epoch.zeroize();
        self.last_sync_epoch.zeroize();
    }
}

impl fmt::Debug for VaultContact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state_kind = match &self.state {
            ContactState::PendingIntro(_) => "PendingIntro([REDACTED])",
            ContactState::Active(_) => "Active([REDACTED])",
        };
        f.debug_struct("VaultContact")
            .field("petname", &"[REDACTED]")
            .field("state", &state_kind)
            .field("quorum_hints_count", &self.quorum_hints.len())
            .field("created_epoch", &self.created_epoch)
            .field("last_sync_epoch", &self.last_sync_epoch)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageDirection {
    Inbound,
    Outbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MailFolder {
    #[default]
    #[serde(alias = "Inbox")]
    Inbox,
    #[serde(alias = "Sent")]
    Sent,
    #[serde(alias = "Drafts")]
    Drafts,
    #[serde(alias = "Archive")]
    Archive,
    #[serde(alias = "Trash")]
    Trash,
}

impl MailFolder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Sent => "sent",
            Self::Drafts => "drafts",
            Self::Archive => "archive",
            Self::Trash => "trash",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "inbox" => Some(Self::Inbox),
            "sent" => Some(Self::Sent),
            "drafts" => Some(Self::Drafts),
            "archive" => Some(Self::Archive),
            "trash" => Some(Self::Trash),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

impl fmt::Debug for VaultAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultAttachment")
            .field("filename_len", &self.filename.len())
            .field("content_type", &self.content_type)
            .field("data_len", &self.data.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultMessageBody {
    pub subject: String,
    pub body_text: String,
    pub attachments: Vec<VaultAttachment>,
}

impl fmt::Debug for VaultMessageBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultMessageBody")
            .field("subject_len", &self.subject.len())
            .field("body_len", &self.body_text.len())
            .field("attachments", &self.attachments)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultMessageMeta {
    pub id: [u8; 16],
    pub petname: String,
    #[zeroize(skip)]
    pub direction: MessageDirection,
    pub subject_preview: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub read: bool,
    pub ttl_expiry_epoch: Option<u64>,
    pub data_blocks: Vec<usize>,
    #[serde(default)]
    #[zeroize(skip)]
    pub folder: MailFolder,
    #[serde(default)]
    pub starred: bool,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub to_target: String,
    #[serde(default)]
    pub has_attachments: bool,
    #[serde(default)]
    pub body_hash: [u8; 32],
    #[serde(default)]
    pub(crate) msg_key: [u8; 32],
    #[serde(default)]
    pub(crate) data_commit_gen: u64,
    /// Strictly monotonic per-partition IMAP UID (starts at 1, never reused after burn).
    #[serde(default)]
    pub imap_uid: u32,
}

impl PartialEq for VaultMessageMeta {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.petname == other.petname
            && self.direction == other.direction
            && self.subject_preview == other.subject_preview
            && self.epoch_utc == other.epoch_utc
            && self.burn_after_read == other.burn_after_read
            && self.read == other.read
            && self.ttl_expiry_epoch == other.ttl_expiry_epoch
            && self.data_blocks == other.data_blocks
            && self.folder == other.folder
            && self.starred == other.starred
            && self.labels == other.labels
            && self.snippet == other.snippet
            && self.to_target == other.to_target
            && self.has_attachments == other.has_attachments
            && self.data_commit_gen == other.data_commit_gen
            && self.imap_uid == other.imap_uid
            && bool::from(
                self.body_hash.ct_eq(&other.body_hash) & self.msg_key.ct_eq(&other.msg_key),
            )
    }
}

impl Eq for VaultMessageMeta {}

impl fmt::Debug for VaultMessageMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultMessageMeta")
            .field("id", &self.id)
            .field("imap_uid", &self.imap_uid)
            .field("petname", &"[REDACTED]")
            .field("direction", &self.direction)
            .field("subject_preview_len", &self.subject_preview.len())
            .field("epoch_utc", &self.epoch_utc)
            .field("burn_after_read", &self.burn_after_read)
            .field("read", &self.read)
            .field("ttl_expiry_epoch", &self.ttl_expiry_epoch)
            .field("data_blocks_len", &self.data_blocks.len())
            .field("folder", &self.folder)
            .field("starred", &self.starred)
            .field("labels_count", &self.labels.len())
            .field("has_attachments", &self.has_attachments)
            .field("msg_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct NewVaultMessage {
    pub id: [u8; 16],
    pub petname: String,
    pub direction: MessageDirection,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub ttl_expiry_epoch: Option<u64>,
    pub body: VaultMessageBody,
}

#[derive(Clone, Debug, Default)]
pub struct MessageFilter {
    pub folder: Option<MailFolder>,
    pub label: Option<String>,
    pub starred_only: bool,
    pub unread_only: bool,
    pub burn_only: bool,
    pub has_attachment: bool,
    pub query: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderCounts {
    pub inbox: usize,
    pub sent: usize,
    pub drafts: usize,
    pub archive: usize,
    pub trash: usize,
    pub inbox_unread: usize,
}

#[derive(Clone, Debug, Default)]
pub struct FilteredMessagesResult {
    pub messages: Vec<VaultMessageMeta>,
    pub folder_counts: FolderCounts,
    pub labels: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct MessageUpdate {
    pub folder: Option<MailFolder>,
    pub starred: Option<bool>,
    pub read: Option<bool>,
    pub labels: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct DraftMessageInput {
    pub draft_id: Option<[u8; 16]>,
    pub to_target: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub body: VaultMessageBody,
}

#[derive(Clone, Debug)]
pub struct SentMessageInput {
    pub id: [u8; 16],
    pub petname: String,
    pub to_target: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub body: VaultMessageBody,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HandleBeaconRecord {
    pub handle: String,
    pub public_url: String,
    pub invite_uri: String,
    pub pending: PendingContactInvite,
    pub created_epoch: u64,
}

impl fmt::Debug for HandleBeaconRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandleBeaconRecord")
            .field("handle", &self.handle)
            .field("public_url", &self.public_url)
            .field("invite_uri", &"[REDACTED]")
            .field("pending", &self.pending)
            .field("created_epoch", &self.created_epoch)
            .finish()
    }
}

fn default_next_imap_uid() -> u32 {
    1
}

#[derive(Clone, Serialize, Deserialize)]
struct PartitionIndex {
    contacts: Vec<VaultContact>,
    messages: Vec<VaultMessageMeta>,
    /// Handle beacons, newest first; older entries serve in-flight introductions
    /// (bounded by `MAX_STORED_BEACONS`).
    #[serde(default)]
    beacons: Vec<HandleBeaconRecord>,
    /// Physical block indices awaiting post-commit CSPRNG erasure (crash-safe burn & FS).
    #[serde(default)]
    pending_shred_blocks: Vec<u32>,
    /// Strictly monotonic IMAP UID counter (starts at 1, never reused even after burn).
    #[serde(default = "default_next_imap_uid")]
    next_imap_uid: u32,
}

impl Default for PartitionIndex {
    fn default() -> Self {
        Self {
            contacts: Vec::new(),
            messages: Vec::new(),
            beacons: Vec::new(),
            pending_shred_blocks: Vec::new(),
            next_imap_uid: 1,
        }
    }
}

impl PartitionIndex {
    fn alloc_imap_uid(&mut self) -> Result<u32, VaultError> {
        let uid = self.next_imap_uid.max(1);
        self.next_imap_uid = uid.checked_add(1).ok_or(VaultError::IndexOverflow)?;
        Ok(uid)
    }

    fn wipe_secrets(&mut self) {
        self.contacts.clear();
        for msg in &mut self.messages {
            msg.zeroize();
        }
        self.messages.clear();
        for beacon in &mut self.beacons {
            beacon.zeroize();
        }
        self.beacons.clear();
        self.pending_shred_blocks.zeroize();
        self.pending_shred_blocks.clear();
        self.next_imap_uid.zeroize();
    }
}

impl Drop for PartitionIndex {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct RootSuperblock {
    partition_tag: u8,
    commit_gen: u64,
    total_blocks: u64,
    layout_seed: [u8; 32],
    index_byte_len: u32,
    index_mac: [u8; 32],
    index_blocks: Vec<usize>,
    partner_root_block: usize,
}

struct LoadedPartition {
    root_a: Zeroizing<usize>,
    root_b: Zeroizing<usize>,
    active_root_is_b: Zeroizing<bool>,
    commit_gen: Zeroizing<u64>,
    layout_seed: Zeroizing<[u8; 32]>,
    pool_blocks: Zeroizing<Vec<usize>>,
    active_index_blocks: Zeroizing<Vec<usize>>,
    index: PartitionIndex,
    stale_partner_root: Option<(usize, RootSuperblock)>,
}

struct WrittenMessageBlocks {
    blocks: Vec<usize>,
    body_hash: [u8; 32],
    msg_key: Zeroizing<[u8; 32]>,
}

/// Headerless dual-passphrase encrypted vault providing **single-snapshot** plausible deniability.
///
/// Threat-model boundary: single-snapshot forensics (with or without a coerced outer passphrase)
/// observes uniform CSPRNG entropy, fixed file size, and IND$-CPA indistinguishable blocks across
/// `init` and `init_single_partition`. Multi-snapshot differential captures (e.g. comparing two
/// snapshots after compelling the outer passphrase's `layout_seed`, or tracking root-block update
/// frequency across repeated snapshots) and CoW/FTL storage media remain outside userspace
/// single-snapshot deniability.
pub struct DeniableVault {
    file: File,
    partition: ActivePartition,
    blocks_per_partition: usize,
    partition_salt: Zeroizing<[u8; 32]>,
    master_key: Zeroizing<[u8; 32]>,
    layout_seed: Zeroizing<[u8; 32]>,
    root_a: usize,
    root_b: usize,
    active_root_is_b: bool,
    commit_gen: u64,
    pool_blocks: Zeroizing<Vec<usize>>,
    active_index_blocks: Zeroizing<Vec<usize>>,
    index: PartitionIndex,
    #[cfg(test)]
    test_fail_before_root_write: bool,
    #[cfg(test)]
    test_fail_post_commit_shred: bool,
}

impl DeniableVault {
    fn zeroize_in_memory_secrets(&mut self) {
        self.index.wipe_secrets();
        self.master_key.zeroize();
        self.layout_seed.zeroize();
        self.partition_salt.zeroize();
        self.pool_blocks.zeroize();
        self.pool_blocks.clear();
        self.active_index_blocks.zeroize();
        self.active_index_blocks.clear();
        self.root_a.zeroize();
        self.root_b.zeroize();
        self.active_root_is_b.zeroize();
        self.commit_gen.zeroize();
    }
}

impl Drop for DeniableVault {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        self.zeroize_in_memory_secrets();
    }
}

impl fmt::Debug for DeniableVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeniableVault")
            .field("status", &self.partition.neutral_display_label())
            .field("blocks_per_partition", &self.blocks_per_partition)
            .field("commit_gen", &self.commit_gen)
            .field("contacts_count", &self.index.contacts.len())
            .field("messages_count", &self.index.messages.len())
            .field("master_key", &"[REDACTED]")
            .field("layout_seed", &"[REDACTED]")
            .finish()
    }
}

/// Computes Shannon entropy in bits per byte across a vault image snapshot.
pub fn verify_single_snapshot_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn validate_passphrase_for_init(passphrase: &str, kdf: KdfPreset) -> Result<(), VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::EmptyPassphrase);
    }
    if kdf == KdfPreset::Production && passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(VaultError::WeakPassphrase);
    }
    Ok(())
}

fn validate_blocks_per_partition(blocks_per_partition: usize) -> Result<(), VaultError> {
    if blocks_per_partition < MIN_BLOCKS_PER_PARTITION {
        return Err(VaultError::PartitionTooSmall(blocks_per_partition));
    }
    if blocks_per_partition > MAX_BLOCKS_PER_PARTITION {
        return Err(VaultError::PartitionTooLarge(blocks_per_partition));
    }
    Ok(())
}

fn derive_partition_key(
    passphrase: &str,
    salt32: &[u8; 32],
    domain: &str,
    kdf: KdfPreset,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut full_salt = Zeroizing::new(Vec::with_capacity(salt32.len() + domain.len()));
    full_salt.extend_from_slice(salt32);
    full_salt.extend_from_slice(domain.as_bytes());
    let params = kdf.params()?;
    let block_count = params.block_count();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut memory_blocks = Zeroizing::new(vec![Block::default(); block_count]);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into_with_memory(
            passphrase.as_bytes(),
            &full_salt,
            &mut *key,
            &mut *memory_blocks,
        )
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(key)
}

fn derive_subkey(master_key: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(master_key));
    hasher.update(domain);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn derive_msg_data_key(
    master_key: &[u8; 32],
    msg_key: &[u8; 32],
    msg_id: &[u8; 16],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(master_key));
    hasher.update(b"nmep-v2-msg-data-key");
    hasher.update(msg_key);
    hasher.update(msg_id);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn hash_plaintext_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Zeroizing::new(blake3::Hasher::new());
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

fn xof_uniform_below(xof: &mut blake3::OutputReader, bound: usize) -> usize {
    debug_assert!(bound > 0);
    let b = bound as u64;
    let rem = (u64::MAX - b + 1) % b;
    let mut buf = Zeroizing::new([0u8; 8]);
    loop {
        xof.fill(&mut *buf);
        let v = u64::from_le_bytes(*buf);
        if v >= rem {
            return (v % b) as usize;
        }
    }
}

fn osrng_uniform_below(bound: usize) -> usize {
    debug_assert!(bound > 0);
    let b = bound as u64;
    let rem = (u64::MAX - b + 1) % b;
    let mut buf = Zeroizing::new([0u8; 8]);
    loop {
        OsRng.fill_bytes(&mut *buf);
        let v = u64::from_le_bytes(*buf);
        if v >= rem {
            return (v % b) as usize;
        }
    }
}

fn shuffle_with_osrng<T>(slice: &mut [T]) {
    for i in (1..slice.len()).rev() {
        let j = osrng_uniform_below(i + 1);
        slice.swap(i, j);
    }
}

fn derive_root_candidates(
    master_key: &[u8; 32],
    partition_salt: &[u8; 32],
    blocks_per_partition: usize,
) -> ([usize; 2], [usize; 2]) {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(master_key));
    hasher.update(b"nmep-v2-root-candidates");
    hasher.update(partition_salt);
    hasher.update(&(blocks_per_partition as u64).to_le_bytes());
    let mut xof = Zeroizing::new(hasher.finalize_xof());

    let low0 = xof_uniform_below(&mut xof, blocks_per_partition);
    let mut low1 = xof_uniform_below(&mut xof, blocks_per_partition);
    while low1 == low0 {
        low1 = xof_uniform_below(&mut xof, blocks_per_partition);
    }

    let high0 = blocks_per_partition + xof_uniform_below(&mut xof, blocks_per_partition);
    let mut high1 = blocks_per_partition + xof_uniform_below(&mut xof, blocks_per_partition);
    while high1 == high0 {
        high1 = blocks_per_partition + xof_uniform_below(&mut xof, blocks_per_partition);
    }

    ([low0, low1], [high0, high1])
}

fn permute_half(
    start: usize,
    len: usize,
    layout_seed: &[u8; 32],
    half_tag: &[u8],
    total_blocks: usize,
) -> Zeroizing<Vec<usize>> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(layout_seed));
    hasher.update(b"nmep-v2-pool-perm");
    hasher.update(half_tag);
    hasher.update(&(total_blocks as u64).to_le_bytes());
    let mut xof = Zeroizing::new(hasher.finalize_xof());

    let mut out = Zeroizing::new((start..start + len).collect::<Vec<usize>>());
    for i in (1..out.len()).rev() {
        let j = xof_uniform_below(&mut xof, i + 1);
        out.swap(i, j);
    }
    out
}

fn partition_pool_blocks(
    layout_seed: &[u8; 32],
    partition: ActivePartition,
    blocks_per_partition: usize,
    root_a: usize,
    root_b: usize,
) -> Result<Zeroizing<Vec<usize>>, VaultError> {
    let total_blocks = blocks_per_partition
        .checked_mul(2)
        .ok_or(VaultError::PartitionTooLarge(blocks_per_partition))?;
    let perm_low = permute_half(0, blocks_per_partition, layout_seed, b"low", total_blocks);
    let perm_high = permute_half(
        blocks_per_partition,
        blocks_per_partition,
        layout_seed,
        b"high",
        total_blocks,
    );
    let outer_low_len = blocks_per_partition.div_ceil(2);
    let outer_high_len = blocks_per_partition / 2;

    let (low_slice, high_slice) = match partition {
        ActivePartition::Outer => (&perm_low[..outer_low_len], &perm_high[..outer_high_len]),
        ActivePartition::Inner => (&perm_low[outer_low_len..], &perm_high[outer_high_len..]),
    };

    if !low_slice.contains(&root_a) || !high_slice.contains(&root_b) {
        return Err(VaultError::IntegrityFailure);
    }

    let mut pool = Zeroizing::new(Vec::with_capacity(blocks_per_partition.saturating_sub(2)));
    for &b in low_slice {
        if b != root_a {
            pool.push(b);
        }
    }
    for &b in high_slice {
        if b != root_b {
            pool.push(b);
        }
    }
    Ok(pool)
}

fn sample_disjoint_layout_seed(
    blocks_per_partition: usize,
    outer_roots: (usize, usize),
    inner_roots: Option<(usize, usize)>,
) -> Zeroizing<[u8; 32]> {
    let total_blocks = blocks_per_partition * 2;
    let outer_low_len = blocks_per_partition.div_ceil(2);
    let outer_high_len = blocks_per_partition / 2;
    let mut seed = Zeroizing::new([0u8; 32]);

    loop {
        OsRng.fill_bytes(&mut *seed);
        let perm_low = permute_half(0, blocks_per_partition, &seed, b"low", total_blocks);
        let perm_high = permute_half(
            blocks_per_partition,
            blocks_per_partition,
            &seed,
            b"high",
            total_blocks,
        );
        let outer_low = &perm_low[..outer_low_len];
        let inner_low = &perm_low[outer_low_len..];
        let outer_high = &perm_high[..outer_high_len];
        let inner_high = &perm_high[outer_high_len..];

        let outer_ok = outer_low.contains(&outer_roots.0) && outer_high.contains(&outer_roots.1);
        let inner_ok = match inner_roots {
            Some((ia, ib)) => inner_low.contains(&ia) && inner_high.contains(&ib),
            None => true,
        };
        if outer_ok && inner_ok {
            return seed;
        }
    }
}

fn physical_file_offset(physical_block: usize) -> u64 {
    (VAULT_SALT_LEN as u64)
        .checked_add(
            (physical_block as u64)
                .checked_mul(VAULT_BLOCK_SIZE as u64)
                .expect("physical block offset overflow"),
        )
        .expect("vault file offset overflow")
}

fn root_block_aad(
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    total_blocks: usize,
    physical_block: usize,
) -> [u8; 58] {
    let mut aad = [0u8; 58];
    aad[0..8].copy_from_slice(b"NMEPV2RT");
    aad[8..40].copy_from_slice(partition_salt);
    aad[40] = partition.tag();
    aad[41] = BLOCK_KIND_ROOT;
    aad[42..50].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    aad[50..58].copy_from_slice(&(physical_block as u64).to_le_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn index_block_aad(
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    total_blocks: usize,
    physical_block: usize,
    commit_gen: u64,
    slot_idx: u32,
    total_index_blocks: u32,
) -> [u8; 74] {
    let mut aad = [0u8; 74];
    aad[0..8].copy_from_slice(b"NMEPV2IX");
    aad[8..40].copy_from_slice(partition_salt);
    aad[40] = partition.tag();
    aad[41] = BLOCK_KIND_INDEX;
    aad[42..50].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    aad[50..58].copy_from_slice(&(physical_block as u64).to_le_bytes());
    aad[58..66].copy_from_slice(&commit_gen.to_le_bytes());
    aad[66..70].copy_from_slice(&slot_idx.to_le_bytes());
    aad[70..74].copy_from_slice(&total_index_blocks.to_le_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn data_block_aad(
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    total_blocks: usize,
    physical_block: usize,
    commit_gen: u64,
    msg_id: &[u8; 16],
    chunk_idx: u32,
) -> [u8; 86] {
    let mut aad = [0u8; 86];
    aad[0..8].copy_from_slice(b"NMEPV2DB");
    aad[8..40].copy_from_slice(partition_salt);
    aad[40] = partition.tag();
    aad[41] = BLOCK_KIND_DATA;
    aad[42..50].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    aad[50..58].copy_from_slice(&(physical_block as u64).to_le_bytes());
    aad[58..66].copy_from_slice(&commit_gen.to_le_bytes());
    aad[66..82].copy_from_slice(msg_id);
    aad[82..86].copy_from_slice(&chunk_idx.to_le_bytes());
    aad
}

fn encrypt_block_with_aad(
    key: &[u8; 32],
    aad: &[u8],
    plain4056: &[u8; VAULT_BLOCK_CAPACITY],
) -> Result<[u8; VAULT_BLOCK_SIZE], VaultError> {
    let mut nonce = [0u8; VAULT_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    // Zeroize staging buffer on any error path so plaintext is never leaked.
    let mut out = Zeroizing::new([0u8; VAULT_BLOCK_SIZE]);
    out[0..VAULT_NONCE_LEN].copy_from_slice(&nonce);
    out[VAULT_NONCE_LEN..VAULT_NONCE_LEN + VAULT_BLOCK_CAPACITY].copy_from_slice(plain4056);

    let cipher = XChaCha20Poly1305::new(key.into());
    let tag = cipher
        .encrypt_in_place_detached(
            XNonce::from_slice(&nonce),
            aad,
            &mut out[VAULT_NONCE_LEN..VAULT_NONCE_LEN + VAULT_BLOCK_CAPACITY],
        )
        .map_err(|_| VaultError::Serialization)?;
    out[VAULT_NONCE_LEN + VAULT_BLOCK_CAPACITY..].copy_from_slice(tag.as_slice());
    Ok(*out)
}

fn decrypt_block_with_aad(
    key: &[u8; 32],
    aad: &[u8],
    raw4096: &[u8; VAULT_BLOCK_SIZE],
) -> Result<Zeroizing<[u8; VAULT_BLOCK_CAPACITY]>, VaultError> {
    let mut plain = Zeroizing::new([0u8; VAULT_BLOCK_CAPACITY]);
    plain.copy_from_slice(&raw4096[VAULT_NONCE_LEN..VAULT_NONCE_LEN + VAULT_BLOCK_CAPACITY]);
    let tag = Tag::from_slice(&raw4096[VAULT_NONCE_LEN + VAULT_BLOCK_CAPACITY..]);

    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(&raw4096[0..VAULT_NONCE_LEN]),
            aad,
            &mut *plain,
            tag,
        )
        .map_err(|_| VaultError::WrongPassphrase)?;
    Ok(plain)
}

fn encode_root_superblock(
    root: &RootSuperblock,
) -> Result<Zeroizing<[u8; VAULT_BLOCK_CAPACITY]>, VaultError> {
    if root.index_blocks.is_empty() || root.index_blocks.len() > INDEX_SLOTS {
        return Err(VaultError::IndexOverflow);
    }
    let mut buf = Zeroizing::new([0u8; VAULT_BLOCK_CAPACITY]);
    OsRng.fill_bytes(&mut *buf);
    buf[0..8].copy_from_slice(&VAULT_ROOT_MAGIC);
    buf[8..12].copy_from_slice(&VAULT_FORMAT_VERSION.to_le_bytes());
    buf[12] = root.partition_tag;
    buf[13..15].copy_from_slice(&(root.index_blocks.len() as u16).to_le_bytes());
    buf[15] = 0;
    buf[16..24].copy_from_slice(&root.commit_gen.to_le_bytes());
    buf[24..32].copy_from_slice(&root.total_blocks.to_le_bytes());
    buf[32..64].copy_from_slice(&root.layout_seed);
    buf[64..68].copy_from_slice(&root.index_byte_len.to_le_bytes());
    buf[68..100].copy_from_slice(&root.index_mac);
    for slot in 0..INDEX_SLOTS {
        let blk = root.index_blocks.get(slot).copied().unwrap_or(0);
        let val = u32::try_from(blk).map_err(|_| VaultError::IndexOverflow)?;
        let start = 100 + slot * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    let partner_u32 =
        u32::try_from(root.partner_root_block).map_err(|_| VaultError::IndexOverflow)?;
    buf[164..168].copy_from_slice(&partner_u32.to_le_bytes());
    Ok(buf)
}

fn decode_root_superblock(
    plain: &[u8; VAULT_BLOCK_CAPACITY],
    expected_partition: ActivePartition,
    expected_total_blocks: usize,
) -> Result<RootSuperblock, VaultError> {
    if plain[0..8] != VAULT_ROOT_MAGIC {
        return Err(VaultError::WrongPassphrase);
    }
    let version = u32::from_le_bytes(plain[8..12].try_into().unwrap());
    if version != VAULT_FORMAT_VERSION {
        return Err(VaultError::WrongPassphrase);
    }
    let partition_tag = plain[12];
    if partition_tag != expected_partition.tag() {
        return Err(VaultError::WrongPassphrase);
    }
    let index_block_count = u16::from_le_bytes(plain[13..15].try_into().unwrap()) as usize;
    if index_block_count == 0 || index_block_count > INDEX_SLOTS {
        return Err(VaultError::IntegrityFailure);
    }
    let commit_gen = u64::from_le_bytes(plain[16..24].try_into().unwrap());
    let total_blocks = u64::from_le_bytes(plain[24..32].try_into().unwrap());
    if total_blocks != expected_total_blocks as u64 || commit_gen == 0 {
        return Err(VaultError::IntegrityFailure);
    }
    let mut layout_seed = Zeroizing::new([0u8; 32]);
    layout_seed.copy_from_slice(&plain[32..64]);
    let index_byte_len = u32::from_le_bytes(plain[64..68].try_into().unwrap());
    let mut index_mac = [0u8; 32];
    index_mac.copy_from_slice(&plain[68..100]);

    let mut index_blocks = Vec::with_capacity(index_block_count);
    for slot in 0..index_block_count {
        let start = 100 + slot * 4;
        let blk = u32::from_le_bytes(plain[start..start + 4].try_into().unwrap()) as usize;
        if blk >= expected_total_blocks || index_blocks.contains(&blk) {
            return Err(VaultError::IntegrityFailure);
        }
        index_blocks.push(blk);
    }
    let partner_root_block = u32::from_le_bytes(plain[164..168].try_into().unwrap()) as usize;
    if partner_root_block >= expected_total_blocks {
        return Err(VaultError::IntegrityFailure);
    }

    Ok(RootSuperblock {
        partition_tag,
        commit_gen,
        total_blocks,
        layout_seed: *layout_seed,
        index_byte_len,
        index_mac,
        index_blocks,
        partner_root_block,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_index_mac(
    master_key: &[u8; 32],
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    total_blocks: usize,
    commit_gen: u64,
    index_byte_len: u32,
    index_blocks: &[usize],
    ciphertexts: &[[u8; VAULT_BLOCK_SIZE]],
    flat_padded: &[u8],
) -> Result<[u8; 32], VaultError> {
    let mac_key = derive_subkey(master_key, b"nmep-v2-index-mac");
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(&mac_key));
    hasher.update(b"NMEPV2IM");
    hasher.update(partition_salt);
    hasher.update(&[partition.tag()]);
    hasher.update(&(total_blocks as u64).to_le_bytes());
    hasher.update(&commit_gen.to_le_bytes());
    hasher.update(&index_byte_len.to_le_bytes());
    let blocks_len_u32 =
        u32::try_from(index_blocks.len()).map_err(|_| VaultError::IndexOverflow)?;
    hasher.update(&blocks_len_u32.to_le_bytes());
    for (slot, &blk) in index_blocks.iter().enumerate() {
        let blk_u32 = u32::try_from(blk).map_err(|_| VaultError::IndexOverflow)?;
        hasher.update(&blk_u32.to_le_bytes());
        hasher.update(&ciphertexts[slot]);
        let start = slot * VAULT_BLOCK_CAPACITY;
        hasher.update(&flat_padded[start..start + VAULT_BLOCK_CAPACITY]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn max_index_slots_for_partition(blocks_per_partition: usize) -> usize {
    INDEX_SLOTS
        .min(blocks_per_partition.saturating_sub(2) / 2)
        .max(1)
}

fn serialize_and_check_index(
    index: &PartitionIndex,
    blocks_per_partition: usize,
) -> Result<(Zeroizing<Vec<u8>>, usize), VaultError> {
    let serialized =
        Zeroizing::new(postcard::to_stdvec(index).map_err(|_| VaultError::Serialization)?);
    let max_slots = max_index_slots_for_partition(blocks_per_partition);
    let max_bytes = max_slots * VAULT_BLOCK_CAPACITY;
    let total_len = serialized
        .len()
        .checked_add(4)
        .ok_or(VaultError::IndexOverflow)?;
    if total_len > max_bytes {
        return Err(VaultError::IndexOverflow);
    }
    let needed_blocks = total_len.div_ceil(VAULT_BLOCK_CAPACITY).max(1);
    Ok((serialized, needed_blocks))
}

fn effective_future_index_slots(
    serialized_len: usize,
    needed_blocks: usize,
    blocks_per_partition: usize,
) -> usize {
    let max_slots = max_index_slots_for_partition(blocks_per_partition);
    serialized_len
        .saturating_add(4 + PENDING_SHRED_RESERVE_BYTES)
        .div_ceil(VAULT_BLOCK_CAPACITY)
        .min(max_slots)
        .max(needed_blocks)
}

fn extend_pending_shred_u32(dest: &mut Vec<u32>, blocks: &[usize]) -> Result<(), VaultError> {
    let mut set: BTreeSet<u32> = dest.iter().copied().collect();
    for &blk in blocks {
        let blk_u32 = u32::try_from(blk).map_err(|_| VaultError::IndexOverflow)?;
        set.insert(blk_u32);
    }
    dest.clear();
    dest.extend(set);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_index_and_root_atomic(
    file: &mut File,
    master_key: &[u8; 32],
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    blocks_per_partition: usize,
    layout_seed: &[u8; 32],
    commit_gen: u64,
    serialized: &[u8],
    index_blocks: &[usize],
    blocks_to_shred_before_root: &[usize],
    target_root_block: usize,
    partner_root_block: usize,
    #[cfg(test)] fail_before_root_write: bool,
) -> Result<(), VaultError> {
    let total_blocks = blocks_per_partition * 2;
    let block_count = index_blocks.len();
    let total_plain = block_count * VAULT_BLOCK_CAPACITY;
    let serialized_len_u32 =
        u32::try_from(serialized.len()).map_err(|_| VaultError::IndexOverflow)?;
    let block_count_u32 = u32::try_from(block_count).map_err(|_| VaultError::IndexOverflow)?;

    let mut flat = Zeroizing::new(vec![0u8; total_plain]);
    OsRng.fill_bytes(&mut flat[4 + serialized.len()..]);
    flat[0..4].copy_from_slice(&serialized_len_u32.to_le_bytes());
    flat[4..4 + serialized.len()].copy_from_slice(serialized);

    let index_key = derive_subkey(master_key, b"nmep-v2-index-key");
    let mut ciphertexts = Vec::with_capacity(block_count);
    for (slot, &phys_blk) in index_blocks.iter().enumerate() {
        let mut plain = Zeroizing::new([0u8; VAULT_BLOCK_CAPACITY]);
        plain
            .copy_from_slice(&flat[slot * VAULT_BLOCK_CAPACITY..(slot + 1) * VAULT_BLOCK_CAPACITY]);
        let slot_u32 = u32::try_from(slot).map_err(|_| VaultError::IndexOverflow)?;
        let aad = index_block_aad(
            partition_salt,
            partition,
            total_blocks,
            phys_blk,
            commit_gen,
            slot_u32,
            block_count_u32,
        );
        let enc = encrypt_block_with_aad(&index_key, &aad, &plain)?;
        file.seek(SeekFrom::Start(physical_file_offset(phys_blk)))?;
        file.write_all(&enc)?;
        ciphertexts.push(enc);
    }

    // For burn/sweep operations, erase retired message data blocks before publishing the new root
    // so burned bodies are unrecoverable even on an immediate power loss prior to root publication.
    if !blocks_to_shred_before_root.is_empty() {
        shred_physical_blocks(file, blocks_to_shred_before_root)?;
    }

    // Flush new data, index blocks, and pre-root burns before publishing the standby root.
    file.sync_all()?;

    #[cfg(test)]
    if fail_before_root_write {
        return Err(VaultError::Io(std::io::Error::other(
            "injected pre-root write I/O failure",
        )));
    }

    let index_mac = compute_index_mac(
        master_key,
        partition_salt,
        partition,
        total_blocks,
        commit_gen,
        serialized_len_u32,
        index_blocks,
        &ciphertexts,
        &flat,
    )?;
    let root = RootSuperblock {
        partition_tag: partition.tag(),
        commit_gen,
        total_blocks: total_blocks as u64,
        layout_seed: *layout_seed,
        index_byte_len: serialized_len_u32,
        index_mac,
        index_blocks: index_blocks.to_vec(),
        partner_root_block,
    };
    let root_plain = encode_root_superblock(&root)?;
    let root_key = derive_subkey(master_key, b"nmep-v2-root-key");
    let root_aad = root_block_aad(partition_salt, partition, total_blocks, target_root_block);
    let root_enc = encrypt_block_with_aad(&root_key, &root_aad, &root_plain)?;

    file.seek(SeekFrom::Start(physical_file_offset(target_root_block)))?;
    file.write_all(&root_enc)?;
    file.sync_all()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_index_for_root(
    file: &mut File,
    master_key: &[u8; 32],
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    blocks_per_partition: usize,
    root: &RootSuperblock,
    root_block_pos: usize,
    stale_partner_root: Option<(usize, RootSuperblock)>,
) -> Result<LoadedPartition, VaultError> {
    let total_blocks = blocks_per_partition * 2;
    let block_count = root.index_blocks.len();
    let max_bytes = block_count * VAULT_BLOCK_CAPACITY;
    let idx_len = root.index_byte_len as usize;
    let total_len = idx_len.checked_add(4).ok_or(VaultError::IntegrityFailure)?;
    if total_len > max_bytes {
        return Err(VaultError::IntegrityFailure);
    }

    let (root_a, root_b, active_root_is_b) = if root_block_pos < blocks_per_partition {
        if root.partner_root_block < blocks_per_partition {
            return Err(VaultError::IntegrityFailure);
        }
        (root_block_pos, root.partner_root_block, false)
    } else {
        if root.partner_root_block >= blocks_per_partition {
            return Err(VaultError::IntegrityFailure);
        }
        (root.partner_root_block, root_block_pos, true)
    };

    let pool_blocks = partition_pool_blocks(
        &root.layout_seed,
        partition,
        blocks_per_partition,
        root_a,
        root_b,
    )?;

    for &blk in &root.index_blocks {
        if !pool_blocks.contains(&blk) {
            return Err(VaultError::IntegrityFailure);
        }
    }

    let index_key = derive_subkey(master_key, b"nmep-v2-index-key");
    let mut flat = Zeroizing::new(Vec::with_capacity(max_bytes));
    let mut ciphertexts = Vec::with_capacity(block_count);
    let block_count_u32 = u32::try_from(block_count).map_err(|_| VaultError::IntegrityFailure)?;

    for (slot, &phys_blk) in root.index_blocks.iter().enumerate() {
        let mut raw = [0u8; VAULT_BLOCK_SIZE];
        file.seek(SeekFrom::Start(physical_file_offset(phys_blk)))?;
        file.read_exact(&mut raw)?;
        let slot_u32 = u32::try_from(slot).map_err(|_| VaultError::IntegrityFailure)?;
        let aad = index_block_aad(
            partition_salt,
            partition,
            total_blocks,
            phys_blk,
            root.commit_gen,
            slot_u32,
            block_count_u32,
        );
        let plain = decrypt_block_with_aad(&index_key, &aad, &raw)
            .map_err(|_| VaultError::IntegrityFailure)?;
        flat.extend_from_slice(&*plain);
        ciphertexts.push(raw);
    }

    let expected_mac = compute_index_mac(
        master_key,
        partition_salt,
        partition,
        total_blocks,
        root.commit_gen,
        root.index_byte_len,
        &root.index_blocks,
        &ciphertexts,
        &flat,
    )?;
    if !bool::from(expected_mac.ct_eq(&root.index_mac)) {
        return Err(VaultError::IntegrityFailure);
    }

    let stored_len = u32::from_le_bytes(flat[0..4].try_into().unwrap()) as usize;
    if stored_len != idx_len {
        return Err(VaultError::IntegrityFailure);
    }
    let index: PartitionIndex =
        postcard::from_bytes(&flat[4..4 + idx_len]).map_err(|_| VaultError::IntegrityFailure)?;

    if index.beacons.len() > MAX_STORED_BEACONS || index.next_imap_uid == 0 {
        return Err(VaultError::IntegrityFailure);
    }
    let mut seen_ids = BTreeSet::new();
    for msg in &index.messages {
        if !seen_ids.insert(msg.id) {
            return Err(VaultError::IntegrityFailure);
        }
        if msg.imap_uid >= index.next_imap_uid {
            return Err(VaultError::IntegrityFailure);
        }
    }

    Ok(LoadedPartition {
        root_a: Zeroizing::new(root_a),
        root_b: Zeroizing::new(root_b),
        active_root_is_b: Zeroizing::new(active_root_is_b),
        commit_gen: Zeroizing::new(root.commit_gen),
        layout_seed: Zeroizing::new(root.layout_seed),
        pool_blocks,
        active_index_blocks: Zeroizing::new(root.index_blocks.clone()),
        index,
        stale_partner_root,
    })
}

fn try_load_partition(
    file: &mut File,
    master_key: &[u8; 32],
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    blocks_per_partition: usize,
) -> Result<LoadedPartition, VaultError> {
    let total_blocks = blocks_per_partition * 2;
    let (low_cands, high_cands) =
        derive_root_candidates(master_key, partition_salt, blocks_per_partition);
    let all_candidates = [low_cands[0], low_cands[1], high_cands[0], high_cands[1]];
    let root_key = derive_subkey(master_key, b"nmep-v2-root-key");

    // Probe all 4 candidate root slots unconditionally for uniform open timing.
    let mut valid_roots: Vec<(usize, RootSuperblock)> = Vec::new();
    for cand in all_candidates {
        let mut raw = [0u8; VAULT_BLOCK_SIZE];
        file.seek(SeekFrom::Start(physical_file_offset(cand)))?;
        file.read_exact(&mut raw)?;
        let aad = root_block_aad(partition_salt, partition, total_blocks, cand);
        if let Ok(plain) = decrypt_block_with_aad(&root_key, &aad, &raw) {
            if let Ok(root) = decode_root_superblock(&plain, partition, total_blocks) {
                let partner_valid = if cand < blocks_per_partition {
                    high_cands.contains(&root.partner_root_block)
                } else {
                    low_cands.contains(&root.partner_root_block)
                };
                if partner_valid {
                    valid_roots.push((cand, root));
                }
            }
        }
    }

    if valid_roots.is_empty() {
        return Err(VaultError::WrongPassphrase);
    }
    if valid_roots.len() > 2 {
        return Err(VaultError::IntegrityFailure);
    }

    valid_roots.sort_by_key(|a| std::cmp::Reverse(a.1.commit_gen));
    let mut roots_iter = valid_roots.into_iter();
    let (best_pos, best_root) = roots_iter.next().unwrap();
    let stale_partner_root = if let Some((partner_pos, partner_root)) = roots_iter.next() {
        if partner_pos != best_root.partner_root_block
            || partner_root.commit_gen >= best_root.commit_gen
        {
            return Err(VaultError::IntegrityFailure);
        }
        Some((partner_pos, partner_root))
    } else {
        None
    };

    // Never fall back to an older generation when the highest authenticated root's index fails
    // verification (eliminates silent generation rollback).
    load_index_for_root(
        file,
        master_key,
        partition_salt,
        partition,
        blocks_per_partition,
        &best_root,
        best_pos,
        stale_partner_root,
    )
}

fn resume_interrupted_shreds(
    file: &mut File,
    loaded: &mut LoadedPartition,
) -> Result<(), VaultError> {
    let Some((partner_pos, partner_root)) = loaded.stale_partner_root.take() else {
        // Partner root is already erased, proving the previous commit's post-commit shreds synced;
        // clear in-memory intent list without touching disk (preserves zero-write read-only open).
        loaded.index.pending_shred_blocks.zeroize();
        loaded.index.pending_shred_blocks.clear();
        return Ok(());
    };

    let mut live = BTreeSet::new();
    live.insert(*loaded.root_a);
    live.insert(*loaded.root_b);
    for &blk in loaded.active_index_blocks.iter() {
        live.insert(blk);
    }
    for msg in &loaded.index.messages {
        for &blk in &msg.data_blocks {
            live.insert(blk);
        }
    }

    let mut to_shred_set = BTreeSet::new();
    for &blk_u32 in &loaded.index.pending_shred_blocks {
        let blk = blk_u32 as usize;
        if loaded.pool_blocks.contains(&blk) && !live.contains(&blk) {
            to_shred_set.insert(blk);
        }
    }
    for &blk in &partner_root.index_blocks {
        if loaded.pool_blocks.contains(&blk) && !live.contains(&blk) {
            to_shred_set.insert(blk);
        }
    }

    let to_shred: Vec<usize> = to_shred_set.into_iter().collect();
    if !to_shred.is_empty() {
        shred_physical_blocks(file, &to_shred)?;
        file.sync_all()?;
    }

    // Shred the stale partner root strictly last after pending blocks are synced, making recovery
    // idempotent across repeated crashes.
    shred_physical_blocks(file, &[partner_pos])?;
    file.sync_all()?;

    loaded.index.pending_shred_blocks.zeroize();
    loaded.index.pending_shred_blocks.clear();
    Ok(())
}

fn create_secure_parent_dirs(parent: &Path) -> Result<(), std::io::Error> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_dir() {
                return Ok(());
            }
            if meta.file_type().is_symlink() && parent.is_dir() {
                return Ok(());
            }
            return Err(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "parent path exists and is not a directory",
            ));
        }

        let mut missing = Vec::new();
        let mut cur = parent;
        while !cur.as_os_str().is_empty() {
            match std::fs::symlink_metadata(cur) {
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    missing.push(cur.to_path_buf());
                    match cur.parent() {
                        Some(p) => cur = p,
                        None => break,
                    }
                }
                Err(e) => return Err(e),
            }
        }
        for dir in missing.into_iter().rev() {
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    let meta = std::fs::symlink_metadata(&dir)?;
                    if !meta.file_type().is_dir() {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if parent.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(parent)
    }
}

fn sync_parent_dir(path: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir) = OpenOptions::new().read(true).open(parent) {
            if let Err(e) = dir.sync_all() {
                if e.raw_os_error() != Some(libc::EINVAL) {
                    return Err(VaultError::Io(e));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn lock_vault_file(file: &File) -> Result<(), VaultError> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(VaultError::Locked),
        Err(TryLockError::Error(e)) => Err(VaultError::Io(e)),
    }
}

struct InitFileGuard<'a> {
    path: &'a Path,
    committed: bool,
}

impl Drop for InitFileGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

fn create_secure_vault_file(path: &Path) -> Result<File, VaultError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(VaultError::UnsafePath);
            }
            return Err(VaultError::VaultAlreadyExists);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(VaultError::Io(e)),
    }

    let mut opts = OpenOptions::new();
    opts.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(VaultError::VaultAlreadyExists);
        }
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(VaultError::UnsafePath);
        }
        Err(e) => return Err(VaultError::Io(e)),
    };
    #[cfg(unix)]
    {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    lock_vault_file(&file)?;
    Ok(file)
}

fn open_secure_vault_file(path: &Path) -> Result<File, VaultError> {
    let link_meta = std::fs::symlink_metadata(path)?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(VaultError::UnsafePath);
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(VaultError::UnsafePath);
        }
        Err(e) => return Err(VaultError::Io(e)),
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(VaultError::UnsafePath);
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(VaultError::UnsafePermissions);
        }
    }
    lock_vault_file(&file)?;
    Ok(file)
}

fn make_subject_preview(subject: &str, burn_after_read: bool) -> String {
    // Never persist plaintext subject excerpts in index metadata for burn-after-read messages.
    if burn_after_read {
        return String::new();
    }
    subject.chars().take(72).collect()
}

fn make_snippet(body_text: &str, burn_after_read: bool) -> String {
    // Never persist body excerpts in index metadata for burn-after-read messages.
    if burn_after_read {
        return String::new();
    }
    let mut out = String::new();
    let mut char_count = 0usize;
    let mut truncated = false;
    for word in body_text.split_whitespace() {
        let needed = word.chars().count() + if out.is_empty() { 0 } else { 1 };
        if char_count + needed > 140 {
            if out.is_empty() {
                for ch in word.chars().take(137) {
                    out.push(ch);
                }
            }
            truncated = true;
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        char_count += needed;
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn clean_labels(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn shred_physical_blocks(file: &mut File, blocks: &[usize]) -> Result<(), VaultError> {
    let mut noise = Zeroizing::new([0u8; VAULT_BLOCK_SIZE]);
    for &blk in blocks {
        OsRng.fill_bytes(&mut *noise);
        file.seek(SeekFrom::Start(physical_file_offset(blk)))?;
        file.write_all(&*noise)?;
    }
    Ok(())
}

impl DeniableVault {
    pub fn init(
        path: &Path,
        outer_passphrase: &str,
        inner_passphrase: &str,
        blocks_per_partition: usize,
        kdf: KdfPreset,
    ) -> Result<(), VaultError> {
        validate_passphrase_for_init(outer_passphrase, kdf)?;
        validate_passphrase_for_init(inner_passphrase, kdf)?;
        if bool::from(
            outer_passphrase
                .as_bytes()
                .ct_eq(inner_passphrase.as_bytes()),
        ) {
            return Err(VaultError::IdenticalPassphrases);
        }
        validate_blocks_per_partition(blocks_per_partition)?;
        // Validate KDF gate before creating files on disk.
        let _ = kdf.params()?;

        if let Some(parent) = path.parent() {
            create_secure_parent_dirs(parent)?;
        }

        let mut file = create_secure_vault_file(path)?;
        let mut guard = InitFileGuard {
            path,
            committed: false,
        };

        let res = (|| -> Result<(), VaultError> {
            let mut salts = [0u8; VAULT_SALT_LEN];
            OsRng.fill_bytes(&mut salts);
            file.write_all(&salts)?;

            let total_blocks = blocks_per_partition * 2;
            let mut random_block = Zeroizing::new([0u8; VAULT_BLOCK_SIZE]);
            for _ in 0..total_blocks {
                OsRng.fill_bytes(&mut *random_block);
                file.write_all(&*random_block)?;
            }

            let outer_salt: [u8; 32] = salts[0..32].try_into().unwrap();
            let inner_salt: [u8; 32] = salts[32..64].try_into().unwrap();

            let outer_key =
                derive_partition_key(outer_passphrase, &outer_salt, "nmep-v2-vault-outer", kdf)?;
            let inner_key =
                derive_partition_key(inner_passphrase, &inner_salt, "nmep-v2-vault-inner", kdf)?;

            let (outer_low, outer_high) =
                derive_root_candidates(&outer_key, &outer_salt, blocks_per_partition);
            let (inner_low, inner_high) =
                derive_root_candidates(&inner_key, &inner_salt, blocks_per_partition);

            let outer_root_a = outer_low[0];
            let outer_root_b = outer_high[0];
            let inner_root_a = if inner_low[0] != outer_root_a {
                inner_low[0]
            } else {
                inner_low[1]
            };
            let inner_root_b = if inner_high[0] != outer_root_b {
                inner_high[0]
            } else {
                inner_high[1]
            };

            let layout_seed = sample_disjoint_layout_seed(
                blocks_per_partition,
                (outer_root_a, outer_root_b),
                Some((inner_root_a, inner_root_b)),
            );

            let mut outer_pool = partition_pool_blocks(
                &layout_seed,
                ActivePartition::Outer,
                blocks_per_partition,
                outer_root_a,
                outer_root_b,
            )?;
            let mut inner_pool = partition_pool_blocks(
                &layout_seed,
                ActivePartition::Inner,
                blocks_per_partition,
                inner_root_a,
                inner_root_b,
            )?;
            shuffle_with_osrng(&mut outer_pool);
            shuffle_with_osrng(&mut inner_pool);

            let empty = PartitionIndex::default();
            let (serialized, needed_blocks) =
                serialize_and_check_index(&empty, blocks_per_partition)?;
            if outer_pool.len() < needed_blocks || inner_pool.len() < needed_blocks {
                return Err(VaultError::VaultFull);
            }

            write_index_and_root_atomic(
                &mut file,
                &outer_key,
                &outer_salt,
                ActivePartition::Outer,
                blocks_per_partition,
                &layout_seed,
                1,
                &serialized,
                &outer_pool[..needed_blocks],
                &[],
                outer_root_a,
                outer_root_b,
                #[cfg(test)]
                false,
            )?;
            write_index_and_root_atomic(
                &mut file,
                &inner_key,
                &inner_salt,
                ActivePartition::Inner,
                blocks_per_partition,
                &layout_seed,
                1,
                &serialized,
                &inner_pool[..needed_blocks],
                &[],
                inner_root_a,
                inner_root_b,
                #[cfg(test)]
                false,
            )?;

            file.sync_all()?;
            sync_parent_dir(path)?;
            Ok(())
        })();

        let _ = file.unlock();
        drop(file);
        if res.is_ok() {
            guard.committed = true;
        }
        res
    }

    /// Initializes a single-partition vault indistinguishable on a single disk snapshot from a
    /// dual-partition vault.
    pub fn init_single_partition(
        path: &Path,
        passphrase: &str,
        blocks_per_partition: usize,
        kdf: KdfPreset,
    ) -> Result<(), VaultError> {
        validate_passphrase_for_init(passphrase, kdf)?;
        validate_blocks_per_partition(blocks_per_partition)?;
        let _ = kdf.params()?;

        if let Some(parent) = path.parent() {
            create_secure_parent_dirs(parent)?;
        }

        let mut file = create_secure_vault_file(path)?;
        let mut guard = InitFileGuard {
            path,
            committed: false,
        };

        let res = (|| -> Result<(), VaultError> {
            let mut salts = [0u8; VAULT_SALT_LEN];
            OsRng.fill_bytes(&mut salts);
            file.write_all(&salts)?;

            let total_blocks = blocks_per_partition * 2;
            let mut random_block = Zeroizing::new([0u8; VAULT_BLOCK_SIZE]);
            for _ in 0..total_blocks {
                OsRng.fill_bytes(&mut *random_block);
                file.write_all(&*random_block)?;
            }

            let outer_salt: [u8; 32] = salts[0..32].try_into().unwrap();
            let outer_key =
                derive_partition_key(passphrase, &outer_salt, "nmep-v2-vault-outer", kdf)?;
            let (outer_low, outer_high) =
                derive_root_candidates(&outer_key, &outer_salt, blocks_per_partition);
            let outer_root_a = outer_low[0];
            let outer_root_b = outer_high[0];

            let layout_seed = sample_disjoint_layout_seed(
                blocks_per_partition,
                (outer_root_a, outer_root_b),
                None,
            );
            let mut outer_pool = partition_pool_blocks(
                &layout_seed,
                ActivePartition::Outer,
                blocks_per_partition,
                outer_root_a,
                outer_root_b,
            )?;
            shuffle_with_osrng(&mut outer_pool);

            let empty = PartitionIndex::default();
            let (serialized, needed_blocks) =
                serialize_and_check_index(&empty, blocks_per_partition)?;
            if outer_pool.len() < needed_blocks {
                return Err(VaultError::VaultFull);
            }

            write_index_and_root_atomic(
                &mut file,
                &outer_key,
                &outer_salt,
                ActivePartition::Outer,
                blocks_per_partition,
                &layout_seed,
                1,
                &serialized,
                &outer_pool[..needed_blocks],
                &[],
                outer_root_a,
                outer_root_b,
                #[cfg(test)]
                false,
            )?;

            file.sync_all()?;
            sync_parent_dir(path)?;
            Ok(())
        })();

        let _ = file.unlock();
        drop(file);
        if res.is_ok() {
            guard.committed = true;
        }
        res
    }

    pub fn open(path: &Path, passphrase: &str, kdf: KdfPreset) -> Result<Self, VaultError> {
        let _ = kdf.params()?;
        if passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }

        let mut file = open_secure_vault_file(path)?;
        let len = file.metadata()?.len();
        let min_len = (VAULT_SALT_LEN as u64)
            + 2 * (MIN_BLOCKS_PER_PARTITION as u64) * (VAULT_BLOCK_SIZE as u64);
        let max_len = (VAULT_SALT_LEN as u64)
            + 2 * (MAX_BLOCKS_PER_PARTITION as u64) * (VAULT_BLOCK_SIZE as u64);
        if len < min_len
            || len > max_len
            || !(len - VAULT_SALT_LEN as u64).is_multiple_of(2 * VAULT_BLOCK_SIZE as u64)
        {
            return Err(VaultError::InvalidVaultSize(len));
        }
        let blocks_per_partition_u64 =
            (len - VAULT_SALT_LEN as u64) / (2 * VAULT_BLOCK_SIZE as u64);
        let blocks_per_partition = usize::try_from(blocks_per_partition_u64)
            .map_err(|_| VaultError::InvalidVaultSize(len))?;

        let mut salts = [0u8; VAULT_SALT_LEN];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut salts)?;

        let outer_salt: [u8; 32] = salts[0..32].try_into().unwrap();
        let inner_salt: [u8; 32] = salts[32..64].try_into().unwrap();

        // Always execute both Argon2id derivations and both probes to remove timing side channels.
        let outer_key = derive_partition_key(passphrase, &outer_salt, "nmep-v2-vault-outer", kdf)?;
        let inner_key = derive_partition_key(passphrase, &inner_salt, "nmep-v2-vault-inner", kdf)?;

        let outer_loaded = try_load_partition(
            &mut file,
            &outer_key,
            &outer_salt,
            ActivePartition::Outer,
            blocks_per_partition,
        );
        let inner_loaded = try_load_partition(
            &mut file,
            &inner_key,
            &inner_salt,
            ActivePartition::Inner,
            blocks_per_partition,
        );

        match (outer_loaded, inner_loaded) {
            (Ok(mut loaded), _) => {
                resume_interrupted_shreds(&mut file, &mut loaded)?;
                Ok(Self {
                    file,
                    partition: ActivePartition::Outer,
                    blocks_per_partition,
                    partition_salt: Zeroizing::new(outer_salt),
                    master_key: outer_key,
                    layout_seed: loaded.layout_seed,
                    root_a: *loaded.root_a,
                    root_b: *loaded.root_b,
                    active_root_is_b: *loaded.active_root_is_b,
                    commit_gen: *loaded.commit_gen,
                    pool_blocks: loaded.pool_blocks,
                    active_index_blocks: loaded.active_index_blocks,
                    index: loaded.index,
                    #[cfg(test)]
                    test_fail_before_root_write: false,
                    #[cfg(test)]
                    test_fail_post_commit_shred: false,
                })
            }
            (_, Ok(mut loaded)) => {
                resume_interrupted_shreds(&mut file, &mut loaded)?;
                Ok(Self {
                    file,
                    partition: ActivePartition::Inner,
                    blocks_per_partition,
                    partition_salt: Zeroizing::new(inner_salt),
                    master_key: inner_key,
                    layout_seed: loaded.layout_seed,
                    root_a: *loaded.root_a,
                    root_b: *loaded.root_b,
                    active_root_is_b: *loaded.active_root_is_b,
                    commit_gen: *loaded.commit_gen,
                    pool_blocks: loaded.pool_blocks,
                    active_index_blocks: loaded.active_index_blocks,
                    index: loaded.index,
                    #[cfg(test)]
                    test_fail_before_root_write: false,
                    #[cfg(test)]
                    test_fail_post_commit_shred: false,
                })
            }
            (Err(VaultError::Io(e)), _) | (_, Err(VaultError::Io(e))) => Err(VaultError::Io(e)),
            (Err(VaultError::IntegrityFailure), _) | (_, Err(VaultError::IntegrityFailure)) => {
                Err(VaultError::IntegrityFailure)
            }
            (Err(_), Err(_)) => Err(VaultError::WrongPassphrase),
        }
    }

    pub fn active_partition(&self) -> ActivePartition {
        self.partition
    }

    pub fn blocks_per_partition(&self) -> usize {
        self.blocks_per_partition
    }

    pub fn commit_gen(&self) -> u64 {
        self.commit_gen
    }

    pub fn next_imap_uid(&self) -> u32 {
        self.index.next_imap_uid
    }

    pub fn active_index_blocks(&self) -> &[usize] {
        &self.active_index_blocks
    }

    pub fn active_root_block(&self) -> usize {
        if self.active_root_is_b {
            self.root_b
        } else {
            self.root_a
        }
    }

    pub fn standby_root_block(&self) -> usize {
        if self.active_root_is_b {
            self.root_a
        } else {
            self.root_b
        }
    }

    pub fn contacts(&self) -> &[VaultContact] {
        &self.index.contacts
    }

    pub fn get_contact(&self, petname: &str) -> Option<&VaultContact> {
        self.index.contacts.iter().find(|c| c.petname == petname)
    }

    /// Transactionally mutates the contact list on a cloned candidate index and commits atomically.
    /// If the disk commit fails, in-memory contact/ratchet state stays synchronized with disk.
    pub fn update_contacts<F, R>(&mut self, f: F) -> Result<R, VaultError>
    where
        F: FnOnce(&mut Vec<VaultContact>) -> R,
    {
        let mut next = self.index.clone();
        let result = f(&mut next.contacts);
        self.commit_candidate_index(next, &[], &[], &[], false)?;
        Ok(result)
    }

    /// Fallible transactional contact mutation: only commits if `f` returns `Ok`.
    pub fn try_update_contacts<F, R, E>(&mut self, f: F) -> Result<Result<R, E>, VaultError>
    where
        F: FnOnce(&mut Vec<VaultContact>) -> Result<R, E>,
    {
        let mut next = self.index.clone();
        match f(&mut next.contacts) {
            Ok(val) => {
                self.commit_candidate_index(next, &[], &[], &[], false)?;
                Ok(Ok(val))
            }
            Err(err) => Ok(Err(err)),
        }
    }

    pub fn handle_beacons(&self) -> &[HandleBeaconRecord] {
        &self.index.beacons
    }

    pub fn primary_handle_beacon(&self) -> Option<&HandleBeaconRecord> {
        self.index.beacons.first()
    }

    /// Checks whether the current in-memory index fits inside the partition metadata ceiling
    /// and retains sufficient free pool blocks for subsequent A/B commits and burns.
    pub fn can_commit_index(&self) -> Result<(), VaultError> {
        let mut preview = self.index.clone();
        extend_pending_shred_u32(&mut preview.pending_shred_blocks, &self.active_index_blocks)?;
        let (serialized, needed_index_blocks) =
            serialize_and_check_index(&preview, self.blocks_per_partition)?;
        let effective_future_idx = effective_future_index_slots(
            serialized.len(),
            needed_index_blocks,
            self.blocks_per_partition,
        );
        let used_data = self.used_data_blocks(&self.index);
        if self.free_pool_blocks(&[]).len() < needed_index_blocks
            || used_data + 2 * effective_future_idx > self.pool_blocks.len()
        {
            return Err(VaultError::VaultFull);
        }
        Ok(())
    }

    pub fn set_handle_beacons(
        &mut self,
        beacons: Vec<HandleBeaconRecord>,
    ) -> Result<(), VaultError> {
        if beacons.len() > MAX_STORED_BEACONS {
            return Err(VaultError::TooManyBeacons);
        }
        let mut next = self.index.clone();
        for old in &mut next.beacons {
            old.zeroize();
        }
        next.beacons = beacons;
        self.commit_candidate_index(next, &[], &[], &[], false)
    }

    pub fn upsert_contact(&mut self, contact: VaultContact) -> Result<(), VaultError> {
        if contact.petname.trim().is_empty() {
            return Err(VaultError::InvalidPetname);
        }
        let mut next = self.index.clone();
        if let Some(existing) = next
            .contacts
            .iter_mut()
            .find(|c| c.petname == contact.petname)
        {
            *existing = contact;
        } else {
            next.contacts.push(contact);
        }
        self.commit_candidate_index(next, &[], &[], &[], false)
    }

    pub fn remove_contact(&mut self, petname: &str) -> Result<(), VaultError> {
        let mut next = self.index.clone();
        let before = next.contacts.len();
        next.contacts.retain(|c| c.petname != petname);
        if next.contacts.len() == before {
            return Err(VaultError::ContactNotFound);
        }
        self.commit_candidate_index(next, &[], &[], &[], true)
    }

    pub fn rename_contact(&mut self, from: &str, to: &str) -> Result<(), VaultError> {
        if to.trim().is_empty() {
            return Err(VaultError::InvalidPetname);
        }
        let mut next = self.index.clone();
        let Some(pos) = next.contacts.iter().position(|c| c.petname == from) else {
            return Err(VaultError::ContactNotFound);
        };
        if from == to {
            return Ok(());
        }
        if next.contacts.iter().any(|c| c.petname == to) {
            return Err(VaultError::ContactExists);
        }
        next.contacts[pos].petname.zeroize();
        next.contacts[pos].petname = to.to_string();
        self.commit_candidate_index(next, &[], &[], &[], false)
    }

    pub fn commit_index(&mut self) -> Result<(), VaultError> {
        let next = self.index.clone();
        self.commit_candidate_index(next, &[], &[], &[], false)
    }

    pub fn list_messages(&self) -> &[VaultMessageMeta] {
        &self.index.messages
    }

    pub fn get_message_meta(&self, msg_id: &[u8; 16]) -> Option<&VaultMessageMeta> {
        self.index.messages.iter().find(|m| &m.id == msg_id)
    }

    pub fn folder_counts(&self) -> FolderCounts {
        let mut counts = FolderCounts::default();
        for msg in &self.index.messages {
            match msg.folder {
                MailFolder::Inbox => {
                    counts.inbox += 1;
                    if !msg.read {
                        counts.inbox_unread += 1;
                    }
                }
                MailFolder::Sent => counts.sent += 1,
                MailFolder::Drafts => counts.drafts += 1,
                MailFolder::Archive => counts.archive += 1,
                MailFolder::Trash => counts.trash += 1,
            }
        }
        counts
    }

    pub fn distinct_labels(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for msg in &self.index.messages {
            for lbl in &msg.labels {
                let trimmed = lbl.trim();
                if !trimmed.is_empty() {
                    set.insert(trimmed.to_string());
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn list_messages_filtered(&self, filter: &MessageFilter) -> FilteredMessagesResult {
        let query_lower = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);
        let label_lower = filter
            .label
            .as_deref()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_ascii_lowercase);

        let mut indexed: Vec<(usize, &VaultMessageMeta)> = self
            .index
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                if let Some(folder) = filter.folder {
                    if m.folder != folder {
                        return false;
                    }
                }
                if filter.starred_only && !m.starred {
                    return false;
                }
                if filter.unread_only && m.read {
                    return false;
                }
                if filter.burn_only && !m.burn_after_read {
                    return false;
                }
                if filter.has_attachment && !m.has_attachments {
                    return false;
                }
                if let Some(ref lbl) = label_lower {
                    if !m.labels.iter().any(|l| l.to_ascii_lowercase() == *lbl) {
                        return false;
                    }
                }
                if let Some(ref q) = query_lower {
                    let matched = m.petname.to_ascii_lowercase().contains(q)
                        || m.subject_preview.to_ascii_lowercase().contains(q)
                        || m.snippet.to_ascii_lowercase().contains(q)
                        || m.to_target.to_ascii_lowercase().contains(q)
                        || m.labels.iter().any(|l| l.to_ascii_lowercase().contains(q));
                    if !matched {
                        return false;
                    }
                }
                true
            })
            .collect();

        indexed.sort_by(|(idx_a, a), (idx_b, b)| {
            b.epoch_utc.cmp(&a.epoch_utc).then_with(|| idx_b.cmp(idx_a))
        });

        FilteredMessagesResult {
            messages: indexed.into_iter().map(|(_, m)| m.clone()).collect(),
            folder_counts: self.folder_counts(),
            labels: self.distinct_labels(),
        }
    }

    pub fn raw_block_offset(&self, physical_block: usize) -> u64 {
        physical_file_offset(physical_block)
    }

    fn used_data_blocks(&self, index: &PartitionIndex) -> usize {
        index.messages.iter().map(|m| m.data_blocks.len()).sum()
    }

    fn free_pool_blocks(&self, extra_reserved: &[usize]) -> Vec<usize> {
        let mut used = BTreeSet::new();
        for &blk in self.active_index_blocks.iter() {
            used.insert(blk);
        }
        for msg in &self.index.messages {
            for &blk in &msg.data_blocks {
                used.insert(blk);
            }
        }
        for &blk_u32 in &self.index.pending_shred_blocks {
            used.insert(blk_u32 as usize);
        }
        for &blk in extra_reserved {
            used.insert(blk);
        }
        self.pool_blocks
            .iter()
            .copied()
            .filter(|blk| !used.contains(blk))
            .collect()
    }

    fn allocate_random_blocks(
        &self,
        count: usize,
        extra_reserved: &[usize],
    ) -> Result<Vec<usize>, VaultError> {
        let mut free = self.free_pool_blocks(extra_reserved);
        if free.len() < count {
            return Err(VaultError::VaultFull);
        }
        shuffle_with_osrng(&mut free);
        free.truncate(count);
        Ok(free)
    }

    fn commit_candidate_index(
        &mut self,
        mut next_index: PartitionIndex,
        newly_allocated_data: &[usize],
        blocks_to_shred_before_root: &[usize],
        blocks_to_shred_after_commit: &[usize],
        allow_shrink: bool,
    ) -> Result<(), VaultError> {
        // Record every block requiring post-commit erasure inside the candidate index before root
        // publication so a crash after root fsync deterministically finishes shredding on reopen.
        extend_pending_shred_u32(
            &mut next_index.pending_shred_blocks,
            &self.active_index_blocks,
        )?;
        extend_pending_shred_u32(
            &mut next_index.pending_shred_blocks,
            blocks_to_shred_after_commit,
        )?;

        let (serialized, needed_index_blocks) =
            match serialize_and_check_index(&next_index, self.blocks_per_partition) {
                Ok(v) => v,
                Err(err) => {
                    self.rollback_aborted_data_blocks(newly_allocated_data);
                    return Err(err);
                }
            };

        if !allow_shrink {
            let effective_future_idx = effective_future_index_slots(
                serialized.len(),
                needed_index_blocks,
                self.blocks_per_partition,
            );
            let used_data_after = self.used_data_blocks(&next_index);
            if used_data_after + 2 * effective_future_idx > self.pool_blocks.len() {
                self.rollback_aborted_data_blocks(newly_allocated_data);
                return Err(VaultError::VaultFull);
            }
        }

        let new_index_blocks =
            match self.allocate_random_blocks(needed_index_blocks, newly_allocated_data) {
                Ok(b) => b,
                Err(err) => {
                    self.rollback_aborted_data_blocks(newly_allocated_data);
                    return Err(err);
                }
            };

        let next_gen = match self.commit_gen.checked_add(1) {
            Some(g) => g,
            None => {
                self.rollback_aborted_data_blocks(newly_allocated_data);
                return Err(VaultError::IndexOverflow);
            }
        };
        let target_root = self.standby_root_block();
        let partner_root = self.active_root_block();

        if let Err(err) = write_index_and_root_atomic(
            &mut self.file,
            &self.master_key,
            &self.partition_salt,
            self.partition,
            self.blocks_per_partition,
            &self.layout_seed,
            next_gen,
            &serialized,
            &new_index_blocks,
            blocks_to_shred_before_root,
            target_root,
            partner_root,
            #[cfg(test)]
            self.test_fail_before_root_write,
        ) {
            self.rollback_aborted_data_blocks(newly_allocated_data);
            return Err(err);
        }

        // Durability boundary crossed: standby root (`next_gen`) is synced on disk.
        // Update in-memory state immediately and NEVER shred `newly_allocated_data` from here on.
        let _old_index_blocks = std::mem::replace(
            &mut self.active_index_blocks,
            Zeroizing::new(new_index_blocks),
        );
        self.commit_gen = next_gen;
        self.active_root_is_b = !self.active_root_is_b;
        self.index = next_index;

        let retired: Vec<usize> = self
            .index
            .pending_shred_blocks
            .iter()
            .map(|&b| b as usize)
            .collect();

        // Post-commit erasure: shred retired blocks + cover blocks + sync, THEN shred the prior
        // active root (`partner_root`) last so reopening after an error/crash resumes cleanly.
        let post_commit_res = (|| -> Result<(), VaultError> {
            #[cfg(test)]
            if self.test_fail_post_commit_shred {
                return Err(VaultError::Io(std::io::Error::other(
                    "injected post-commit shred I/O failure",
                )));
            }
            if !retired.is_empty() {
                shred_physical_blocks(&mut self.file, &retired)?;
            }
            self.cover_reencrypt_free_blocks(&retired)?;
            self.file.sync_all()?;
            shred_physical_blocks(&mut self.file, &[partner_root])?;
            self.file.sync_all()?;
            Ok(())
        })();

        if post_commit_res.is_ok() {
            self.index.pending_shred_blocks.zeroize();
            self.index.pending_shred_blocks.clear();
        }
        // If post-commit erasure failed, `self.index.pending_shred_blocks` remains populated and
        // `partner_root` remains unshredded so the next commit or `open()` retries shredding
        // without touching the committed live message blocks.
        Ok(())
    }

    fn rollback_aborted_data_blocks(&mut self, allocated: &[usize]) {
        if !allocated.is_empty() {
            let _ = shred_physical_blocks(&mut self.file, allocated);
            let _ = self.file.sync_all();
        }
    }

    /// Re-encrypts up to `COVER_BLOCKS_PER_HALF` free blocks in each half of the active partition's
    /// pool, degrading gracefully when one half has fewer than `COVER_BLOCKS_PER_HALF` free blocks.
    fn cover_reencrypt_free_blocks(&mut self, already_touched: &[usize]) -> Result<(), VaultError> {
        let free = self.free_pool_blocks(&[]);
        let mut free_low: Vec<usize> = free
            .iter()
            .copied()
            .filter(|b| *b < self.blocks_per_partition && !already_touched.contains(b))
            .collect();
        let mut free_high: Vec<usize> = free
            .iter()
            .copied()
            .filter(|b| *b >= self.blocks_per_partition && !already_touched.contains(b))
            .collect();

        shuffle_with_osrng(&mut free_low);
        shuffle_with_osrng(&mut free_high);
        free_low.truncate(COVER_BLOCKS_PER_HALF);
        free_high.truncate(COVER_BLOCKS_PER_HALF);

        let mut cover = Vec::with_capacity(free_low.len() + free_high.len());
        cover.extend_from_slice(&free_low);
        cover.extend_from_slice(&free_high);
        if !cover.is_empty() {
            shred_physical_blocks(&mut self.file, &cover)?;
        }
        Ok(())
    }

    fn prepare_and_write_message_blocks(
        &mut self,
        msg_id: &[u8; 16],
        body_bytes: &[u8],
        commit_gen: u64,
        needed_index_blocks: usize,
    ) -> Result<WrittenMessageBlocks, VaultError> {
        let body_len_u32 = u32::try_from(body_bytes.len()).map_err(|_| VaultError::VaultFull)?;
        let body_hash = hash_plaintext_bytes(body_bytes);
        let total_plain_len = body_bytes
            .len()
            .checked_add(4)
            .ok_or(VaultError::VaultFull)?;
        let needed_data_blocks = total_plain_len.div_ceil(VAULT_BLOCK_CAPACITY).max(1);

        let required_free = needed_data_blocks
            .checked_add(needed_index_blocks)
            .ok_or(VaultError::VaultFull)?;
        if self.free_pool_blocks(&[]).len() < required_free {
            return Err(VaultError::VaultFull);
        }

        let allocated = self.allocate_random_blocks(needed_data_blocks, &[])?;

        let mut msg_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *msg_key);
        let data_key = derive_msg_data_key(&self.master_key, &msg_key, msg_id);

        let mut padded = Zeroizing::new(vec![0u8; needed_data_blocks * VAULT_BLOCK_CAPACITY]);
        OsRng.fill_bytes(&mut padded[total_plain_len..]);
        padded[0..4].copy_from_slice(&body_len_u32.to_le_bytes());
        padded[4..4 + body_bytes.len()].copy_from_slice(body_bytes);

        let total_blocks = self.blocks_per_partition * 2;
        for (chunk_idx, &phys_blk) in allocated.iter().enumerate() {
            let chunk_idx_u32 = u32::try_from(chunk_idx).map_err(|_| VaultError::VaultFull)?;
            let mut plain = Zeroizing::new([0u8; VAULT_BLOCK_CAPACITY]);
            plain.copy_from_slice(
                &padded[chunk_idx * VAULT_BLOCK_CAPACITY..(chunk_idx + 1) * VAULT_BLOCK_CAPACITY],
            );
            let aad = data_block_aad(
                &self.partition_salt,
                self.partition,
                total_blocks,
                phys_blk,
                commit_gen,
                msg_id,
                chunk_idx_u32,
            );
            let enc = encrypt_block_with_aad(&data_key, &aad, &plain)?;
            self.file
                .seek(SeekFrom::Start(physical_file_offset(phys_blk)))?;
            self.file.write_all(&enc)?;
        }

        Ok(WrittenMessageBlocks {
            blocks: allocated,
            body_hash,
            msg_key,
        })
    }

    pub fn store_message(&mut self, msg: NewVaultMessage) -> Result<[u8; 16], VaultError> {
        if self.index.messages.iter().any(|m| m.id == msg.id) {
            return Err(VaultError::DuplicateMessageId);
        }
        let next_gen = self
            .commit_gen
            .checked_add(1)
            .ok_or(VaultError::IndexOverflow)?;
        let subject_preview = make_subject_preview(&msg.body.subject, msg.burn_after_read);
        let folder = match msg.direction {
            MessageDirection::Inbound => MailFolder::Inbox,
            MessageDirection::Outbound => MailFolder::Sent,
        };
        let to_target = if msg.direction == MessageDirection::Outbound {
            msg.petname.clone()
        } else {
            String::new()
        };
        let snippet = make_snippet(&msg.body.body_text, msg.burn_after_read);
        let has_attachments = !msg.body.attachments.is_empty();

        // Pre-validate index ceiling and post-commit reserve before writing data blocks to disk.
        let body_bytes =
            Zeroizing::new(postcard::to_stdvec(&msg.body).map_err(|_| VaultError::Serialization)?);
        let needed_data_blocks = body_bytes
            .len()
            .checked_add(4)
            .ok_or(VaultError::VaultFull)?
            .div_ceil(VAULT_BLOCK_CAPACITY)
            .max(1);
        let placeholder_blocks = vec![self.blocks_per_partition * 2; needed_data_blocks];

        let mut preview_index = self.index.clone();
        let imap_uid = preview_index.alloc_imap_uid()?;
        extend_pending_shred_u32(
            &mut preview_index.pending_shred_blocks,
            &self.active_index_blocks,
        )?;

        let mut candidate_meta = VaultMessageMeta {
            id: msg.id,
            petname: msg.petname,
            direction: msg.direction,
            subject_preview,
            epoch_utc: msg.epoch_utc,
            burn_after_read: msg.burn_after_read,
            read: false,
            ttl_expiry_epoch: msg.ttl_expiry_epoch,
            data_blocks: placeholder_blocks,
            folder,
            starred: false,
            labels: Vec::new(),
            snippet,
            to_target,
            has_attachments,
            body_hash: [0u8; 32],
            msg_key: [0u8; 32],
            data_commit_gen: next_gen,
            imap_uid,
        };

        preview_index.messages.push(candidate_meta.clone());
        let (preview_ser, needed_index_blocks) =
            serialize_and_check_index(&preview_index, self.blocks_per_partition)?;
        let effective_future_idx = effective_future_index_slots(
            preview_ser.len(),
            needed_index_blocks,
            self.blocks_per_partition,
        );
        let used_data_after = self.used_data_blocks(&self.index) + needed_data_blocks;
        if used_data_after + 2 * effective_future_idx > self.pool_blocks.len() {
            return Err(VaultError::VaultFull);
        }
        drop(preview_index);

        let written = self.prepare_and_write_message_blocks(
            &msg.id,
            &body_bytes,
            next_gen,
            needed_index_blocks,
        )?;
        let allocated = written.blocks;
        candidate_meta.data_blocks = allocated.clone();
        candidate_meta.body_hash = written.body_hash;
        candidate_meta.msg_key = *written.msg_key;

        let mut next_index = self.index.clone();
        let committed_uid = next_index.alloc_imap_uid()?;
        debug_assert_eq!(committed_uid, imap_uid);
        candidate_meta.imap_uid = committed_uid;
        next_index.messages.push(candidate_meta);
        self.commit_candidate_index(next_index, &allocated, &[], &[], false)?;
        Ok(msg.id)
    }

    pub fn record_sent_message(&mut self, input: SentMessageInput) -> Result<[u8; 16], VaultError> {
        if self.index.messages.iter().any(|m| m.id == input.id) {
            return Err(VaultError::DuplicateMessageId);
        }
        let next_gen = self
            .commit_gen
            .checked_add(1)
            .ok_or(VaultError::IndexOverflow)?;
        let subject_preview = make_subject_preview(&input.body.subject, input.burn_after_read);
        let snippet = make_snippet(&input.body.body_text, input.burn_after_read);
        let has_attachments = !input.body.attachments.is_empty();

        let body_bytes = Zeroizing::new(
            postcard::to_stdvec(&input.body).map_err(|_| VaultError::Serialization)?,
        );
        let needed_data_blocks = body_bytes
            .len()
            .checked_add(4)
            .ok_or(VaultError::VaultFull)?
            .div_ceil(VAULT_BLOCK_CAPACITY)
            .max(1);
        let placeholder_blocks = vec![self.blocks_per_partition * 2; needed_data_blocks];

        let mut preview_index = self.index.clone();
        let imap_uid = preview_index.alloc_imap_uid()?;
        extend_pending_shred_u32(
            &mut preview_index.pending_shred_blocks,
            &self.active_index_blocks,
        )?;

        let mut candidate_meta = VaultMessageMeta {
            id: input.id,
            petname: input.petname,
            direction: MessageDirection::Outbound,
            subject_preview,
            epoch_utc: input.epoch_utc,
            burn_after_read: input.burn_after_read,
            read: true,
            ttl_expiry_epoch: None,
            data_blocks: placeholder_blocks,
            folder: MailFolder::Sent,
            starred: false,
            labels: Vec::new(),
            snippet,
            to_target: input.to_target,
            has_attachments,
            body_hash: [0u8; 32],
            msg_key: [0u8; 32],
            data_commit_gen: next_gen,
            imap_uid,
        };

        preview_index.messages.push(candidate_meta.clone());
        let (preview_ser, needed_index_blocks) =
            serialize_and_check_index(&preview_index, self.blocks_per_partition)?;
        let effective_future_idx = effective_future_index_slots(
            preview_ser.len(),
            needed_index_blocks,
            self.blocks_per_partition,
        );
        let used_data_after = self.used_data_blocks(&self.index) + needed_data_blocks;
        if used_data_after + 2 * effective_future_idx > self.pool_blocks.len() {
            return Err(VaultError::VaultFull);
        }
        drop(preview_index);

        let written = self.prepare_and_write_message_blocks(
            &input.id,
            &body_bytes,
            next_gen,
            needed_index_blocks,
        )?;
        let allocated = written.blocks;
        candidate_meta.data_blocks = allocated.clone();
        candidate_meta.body_hash = written.body_hash;
        candidate_meta.msg_key = *written.msg_key;

        let mut next_index = self.index.clone();
        let committed_uid = next_index.alloc_imap_uid()?;
        debug_assert_eq!(committed_uid, imap_uid);
        candidate_meta.imap_uid = committed_uid;
        next_index.messages.push(candidate_meta);
        self.commit_candidate_index(next_index, &allocated, &[], &[], false)?;
        Ok(input.id)
    }

    pub fn save_or_update_draft(
        &mut self,
        input: DraftMessageInput,
    ) -> Result<[u8; 16], VaultError> {
        let next_gen = self
            .commit_gen
            .checked_add(1)
            .ok_or(VaultError::IndexOverflow)?;
        let subject_preview = make_subject_preview(&input.body.subject, input.burn_after_read);
        let snippet = make_snippet(&input.body.body_text, input.burn_after_read);
        let has_attachments = !input.body.attachments.is_empty();
        let petname = input.to_target.trim().to_string();

        let existing_pos = if let Some(existing_id) = input.draft_id {
            if let Some(pos) = self.index.messages.iter().position(|m| m.id == existing_id) {
                if self.index.messages[pos].folder != MailFolder::Drafts {
                    return Err(VaultError::MessageNotFound);
                }
                Some(pos)
            } else {
                None
            }
        } else {
            None
        };

        let id = match input.draft_id {
            Some(id) => id,
            None => {
                let mut generated = [0u8; 16];
                loop {
                    OsRng.fill_bytes(&mut generated);
                    if !self.index.messages.iter().any(|m| m.id == generated) {
                        break generated;
                    }
                }
            }
        };

        let body_bytes = Zeroizing::new(
            postcard::to_stdvec(&input.body).map_err(|_| VaultError::Serialization)?,
        );
        let needed_data_blocks = body_bytes
            .len()
            .checked_add(4)
            .ok_or(VaultError::VaultFull)?
            .div_ceil(VAULT_BLOCK_CAPACITY)
            .max(1);
        let placeholder_blocks = vec![self.blocks_per_partition * 2; needed_data_blocks];

        let mut preview_index = self.index.clone();
        let old_blocks = if let Some(pos) = existing_pos {
            let old = preview_index.messages[pos].data_blocks.clone();
            let target = &mut preview_index.messages[pos];
            target.data_blocks = placeholder_blocks;
            target.petname = petname.clone();
            target.to_target = input.to_target.clone();
            target.subject_preview = subject_preview.clone();
            target.snippet = snippet.clone();
            target.epoch_utc = input.epoch_utc;
            target.burn_after_read = input.burn_after_read;
            target.read = true;
            target.has_attachments = has_attachments;
            target.data_commit_gen = next_gen;
            old
        } else {
            let new_uid = preview_index.alloc_imap_uid()?;
            preview_index.messages.push(VaultMessageMeta {
                id,
                petname: petname.clone(),
                direction: MessageDirection::Outbound,
                subject_preview: subject_preview.clone(),
                epoch_utc: input.epoch_utc,
                burn_after_read: input.burn_after_read,
                read: true,
                ttl_expiry_epoch: None,
                data_blocks: placeholder_blocks,
                folder: MailFolder::Drafts,
                starred: false,
                labels: Vec::new(),
                snippet: snippet.clone(),
                to_target: input.to_target.clone(),
                has_attachments,
                body_hash: [0u8; 32],
                msg_key: [0u8; 32],
                data_commit_gen: next_gen,
                imap_uid: new_uid,
            });
            Vec::new()
        };

        extend_pending_shred_u32(
            &mut preview_index.pending_shred_blocks,
            &self.active_index_blocks,
        )?;
        extend_pending_shred_u32(&mut preview_index.pending_shred_blocks, &old_blocks)?;

        let (preview_ser, needed_index_blocks) =
            serialize_and_check_index(&preview_index, self.blocks_per_partition)?;
        let effective_future_idx = effective_future_index_slots(
            preview_ser.len(),
            needed_index_blocks,
            self.blocks_per_partition,
        );
        let used_data_after =
            self.used_data_blocks(&self.index) - old_blocks.len() + needed_data_blocks;
        if used_data_after + 2 * effective_future_idx > self.pool_blocks.len() {
            return Err(VaultError::VaultFull);
        }
        drop(preview_index);

        let written =
            self.prepare_and_write_message_blocks(&id, &body_bytes, next_gen, needed_index_blocks)?;
        let new_blocks = written.blocks;
        let body_hash = written.body_hash;
        let msg_key = written.msg_key;

        let mut next_index = self.index.clone();
        if let Some(pos) = existing_pos {
            let target = &mut next_index.messages[pos];
            target.petname.zeroize();
            target.to_target.zeroize();
            target.subject_preview.zeroize();
            target.snippet.zeroize();
            target.body_hash.zeroize();
            target.msg_key.zeroize();
            target.data_blocks = new_blocks.clone();
            target.petname = petname;
            target.to_target = input.to_target;
            target.subject_preview = subject_preview;
            target.snippet = snippet;
            target.epoch_utc = input.epoch_utc;
            target.burn_after_read = input.burn_after_read;
            target.read = true;
            target.has_attachments = has_attachments;
            target.body_hash = body_hash;
            target.msg_key = *msg_key;
            target.data_commit_gen = next_gen;
        } else {
            let new_uid = next_index.alloc_imap_uid()?;
            next_index.messages.push(VaultMessageMeta {
                id,
                petname,
                direction: MessageDirection::Outbound,
                subject_preview,
                epoch_utc: input.epoch_utc,
                burn_after_read: input.burn_after_read,
                read: true,
                ttl_expiry_epoch: None,
                data_blocks: new_blocks.clone(),
                folder: MailFolder::Drafts,
                starred: false,
                labels: Vec::new(),
                snippet,
                to_target: input.to_target,
                has_attachments,
                body_hash,
                msg_key: *msg_key,
                data_commit_gen: next_gen,
                imap_uid: new_uid,
            });
        }

        // Old draft blocks are shredded only after the new standby root commits cleanly.
        self.commit_candidate_index(next_index, &new_blocks, &[], &old_blocks, false)?;
        Ok(id)
    }

    pub fn delete_draft(&mut self, draft_id: &[u8; 16]) -> Result<(), VaultError> {
        let is_draft = self
            .index
            .messages
            .iter()
            .any(|m| &m.id == draft_id && m.folder == MailFolder::Drafts);
        if !is_draft {
            return Err(VaultError::MessageNotFound);
        }
        self.burn_message(draft_id)
    }

    pub fn update_messages(
        &mut self,
        ids: &[[u8; 16]],
        update: &MessageUpdate,
    ) -> Result<usize, VaultError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let cleaned_labels = update.labels.as_ref().map(|l| clean_labels(l));
        let mut next_index = self.index.clone();
        let mut updated = 0usize;
        for msg in &mut next_index.messages {
            if !ids.contains(&msg.id) {
                continue;
            }
            if let Some(folder) = update.folder {
                msg.folder = folder;
            }
            if let Some(starred) = update.starred {
                msg.starred = starred;
            }
            if let Some(read) = update.read {
                msg.read = read;
            }
            if let Some(ref lbls) = cleaned_labels {
                for old in &mut msg.labels {
                    old.zeroize();
                }
                msg.labels = lbls.clone();
            }
            updated += 1;
        }
        if updated > 0 {
            self.commit_candidate_index(next_index, &[], &[], &[], false)?;
        }
        Ok(updated)
    }

    fn decrypt_message_body(
        &mut self,
        meta: &VaultMessageMeta,
    ) -> Result<VaultMessageBody, VaultError> {
        let data_key = derive_msg_data_key(&self.master_key, &meta.msg_key, &meta.id);
        let total_blocks = self.blocks_per_partition * 2;
        let mut flat = Zeroizing::new(Vec::with_capacity(
            meta.data_blocks.len() * VAULT_BLOCK_CAPACITY,
        ));
        for (chunk_idx, &phys_blk) in meta.data_blocks.iter().enumerate() {
            if phys_blk >= total_blocks {
                return Err(VaultError::IntegrityFailure);
            }
            let chunk_idx_u32 =
                u32::try_from(chunk_idx).map_err(|_| VaultError::IntegrityFailure)?;
            let mut raw = [0u8; VAULT_BLOCK_SIZE];
            self.file
                .seek(SeekFrom::Start(physical_file_offset(phys_blk)))?;
            self.file.read_exact(&mut raw)?;
            let aad = data_block_aad(
                &self.partition_salt,
                self.partition,
                total_blocks,
                phys_blk,
                meta.data_commit_gen,
                &meta.id,
                chunk_idx_u32,
            );
            let plain = decrypt_block_with_aad(&data_key, &aad, &raw)
                .map_err(|_| VaultError::IntegrityFailure)?;
            flat.extend_from_slice(&*plain);
        }
        if flat.len() < 4 {
            return Err(VaultError::IntegrityFailure);
        }
        let body_len = u32::from_le_bytes(flat[0..4].try_into().unwrap()) as usize;
        let total_len = body_len
            .checked_add(4)
            .ok_or(VaultError::IntegrityFailure)?;
        if total_len > flat.len() {
            return Err(VaultError::IntegrityFailure);
        }
        let payload = &flat[4..total_len];
        let actual_hash = hash_plaintext_bytes(payload);
        if !bool::from(actual_hash.ct_eq(&meta.body_hash)) {
            return Err(VaultError::IntegrityFailure);
        }
        postcard::from_bytes(payload).map_err(|_| VaultError::Serialization)
    }

    /// Decrypts and verifies a message without mutating read state, burning, or writing disk.
    pub fn peek_message(
        &mut self,
        msg_id: &[u8; 16],
    ) -> Result<(VaultMessageMeta, VaultMessageBody), VaultError> {
        let pos = self
            .index
            .messages
            .iter()
            .position(|m| &m.id == msg_id)
            .ok_or(VaultError::MessageNotFound)?;
        let meta = self.index.messages[pos].clone();
        let body = self.decrypt_message_body(&meta)?;
        Ok((meta, body))
    }

    pub fn read_message(
        &mut self,
        msg_id: &[u8; 16],
        trigger_burn: bool,
    ) -> Result<(VaultMessageMeta, VaultMessageBody, bool), VaultError> {
        let pos = self
            .index
            .messages
            .iter()
            .position(|m| &m.id == msg_id)
            .ok_or(VaultError::MessageNotFound)?;
        let mut meta = self.index.messages[pos].clone();
        let body = self.decrypt_message_body(&meta)?;

        let should_burn = meta.burn_after_read && trigger_burn;
        if should_burn {
            self.burn_message(msg_id)?;
            meta.msg_key.zeroize();
        } else if !meta.read {
            let mut next_index = self.index.clone();
            next_index.messages[pos].read = true;
            self.commit_candidate_index(next_index, &[], &[], &[], false)?;
            meta.read = true;
        }
        Ok((meta, body, should_burn))
    }

    pub fn burn_message(&mut self, msg_id: &[u8; 16]) -> Result<(), VaultError> {
        let pos = self
            .index
            .messages
            .iter()
            .position(|m| &m.id == msg_id)
            .ok_or(VaultError::MessageNotFound)?;
        let mut next_index = self.index.clone();
        let mut removed = next_index.messages.remove(pos);
        let blocks_to_shred = removed.data_blocks.clone();
        removed.zeroize();

        // Erase message data blocks before publishing the new root (closing the crash window on
        // burned bodies), then erase old index blocks and stale partner root post-commit.
        self.commit_candidate_index(next_index, &[], &blocks_to_shred, &[], true)?;
        Ok(())
    }

    pub fn sweep_expired(&mut self, current_epoch: u64) -> Result<usize, VaultError> {
        let mut next_index = self.index.clone();
        let mut blocks_to_shred = Vec::new();
        let mut expired_count = 0usize;
        let mut kept = Vec::with_capacity(next_index.messages.len());
        for mut msg in next_index.messages.drain(..) {
            let is_expired = matches!(msg.ttl_expiry_epoch, Some(exp) if current_epoch >= exp);
            if is_expired {
                blocks_to_shred.extend_from_slice(&msg.data_blocks);
                msg.zeroize();
                expired_count += 1;
            } else {
                kept.push(msg);
            }
        }
        if expired_count == 0 {
            return Ok(0);
        }
        next_index.messages = kept;
        self.commit_candidate_index(next_index, &[], &blocks_to_shred, &[], true)?;
        Ok(expired_count)
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static UNIT_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_unit_vault_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = UNIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("anonmail_unit_{name}_{nanos}_{seq}.vault"))
    }

    fn unit_msg(id: [u8; 16], body: &str) -> NewVaultMessage {
        NewVaultMessage {
            id,
            petname: "alice".to_string(),
            direction: MessageDirection::Inbound,
            epoch_utc: 10,
            burn_after_read: false,
            ttl_expiry_epoch: None,
            body: VaultMessageBody {
                subject: "Subj".to_string(),
                body_text: body.to_string(),
                attachments: vec![],
            },
        }
    }

    #[test]
    fn vault_01_post_commit_shred_error_preserves_live_blocks_and_recovers_on_reopen() {
        let path = temp_unit_vault_path("vault01_post_commit");
        DeniableVault::init(
            &path,
            "outer-v01-unit",
            "inner-v01-unit",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest,
        )
        .unwrap();

        let mut vault = DeniableVault::open(&path, "inner-v01-unit", KdfPreset::FastTest).unwrap();
        let prev_root = vault.active_root_block();
        let prev_idx = vault.active_index_blocks().to_vec();
        let snap_before = std::fs::read(&path).unwrap();
        let prev_root_bytes = snap_before[physical_file_offset(prev_root) as usize
            ..physical_file_offset(prev_root) as usize + VAULT_BLOCK_SIZE]
            .to_vec();
        let prev_idx_bytes = snap_before[physical_file_offset(prev_idx[0]) as usize
            ..physical_file_offset(prev_idx[0]) as usize + VAULT_BLOCK_SIZE]
            .to_vec();

        // Inject I/O error strictly after standby root sync: live message MUST stay readable!
        vault.test_fail_post_commit_shred = true;
        let msg_id = [0x51u8; 16];
        vault
            .store_message(unit_msg(msg_id, "LIVE_COMMITTED_PAYLOAD_MUST_SURVIVE"))
            .unwrap();
        let (_, body) = vault.peek_message(&msg_id).unwrap();
        assert_eq!(body.body_text, "LIVE_COMMITTED_PAYLOAD_MUST_SURVIVE");
        assert!(
            !vault.index.pending_shred_blocks.is_empty(),
            "deferred shred list must be retained after post-commit I/O error"
        );
        drop(vault);

        // Before reopen, stale partner root and old index were still on disk due to injected error.
        let snap_interrupted = std::fs::read(&path).unwrap();
        assert_eq!(
            &snap_interrupted[physical_file_offset(prev_root) as usize
                ..physical_file_offset(prev_root) as usize + VAULT_BLOCK_SIZE],
            prev_root_bytes.as_slice()
        );

        // Reopen detects stale partner root, finishes shredding old index + partner root, and keeps
        // the committed live message intact.
        let mut reopened =
            DeniableVault::open(&path, "inner-v01-unit", KdfPreset::FastTest).unwrap();
        let (_, recovered) = reopened.peek_message(&msg_id).unwrap();
        assert_eq!(recovered.body_text, "LIVE_COMMITTED_PAYLOAD_MUST_SURVIVE");
        assert!(reopened.index.pending_shred_blocks.is_empty());
        drop(reopened);

        let snap_healed = std::fs::read(&path).unwrap();
        assert_ne!(
            &snap_healed[physical_file_offset(prev_root) as usize
                ..physical_file_offset(prev_root) as usize + VAULT_BLOCK_SIZE],
            prev_root_bytes.as_slice(),
            "reopen must shred stale partner root"
        );
        assert_ne!(
            &snap_healed[physical_file_offset(prev_idx[0]) as usize
                ..physical_file_offset(prev_idx[0]) as usize + VAULT_BLOCK_SIZE],
            prev_idx_bytes.as_slice(),
            "reopen must shred deferred old index block"
        );

        // Subsequent clean open must perform zero disk writes.
        let reopened2 = DeniableVault::open(&path, "inner-v01-unit", KdfPreset::FastTest).unwrap();
        drop(reopened2);
        let snap_after_clean_open = std::fs::read(&path).unwrap();
        assert_eq!(snap_healed, snap_after_clean_open);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn vault_01_pre_root_error_rolls_back_cleanly_without_mutating_state() {
        let path = temp_unit_vault_path("vault01_pre_root");
        DeniableVault::init(
            &path,
            "outer-v01-pre",
            "inner-v01-pre",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest,
        )
        .unwrap();

        let mut vault = DeniableVault::open(&path, "inner-v01-pre", KdfPreset::FastTest).unwrap();
        let gen_before = vault.commit_gen();
        vault.test_fail_before_root_write = true;

        let err = vault
            .store_message(unit_msg([0x52u8; 16], "ABORTED_MSG"))
            .unwrap_err();
        assert!(matches!(err, VaultError::Io(_)));
        assert_eq!(vault.commit_gen(), gen_before);
        assert!(vault.list_messages().is_empty());
        drop(vault);

        let reopened = DeniableVault::open(&path, "inner-v01-pre", KdfPreset::FastTest).unwrap();
        assert_eq!(reopened.commit_gen(), gen_before);
        assert!(reopened.list_messages().is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dep_03_argon2_memory_block_implements_zeroize_and_derives_deterministic_key() {
        let salt = [0x42u8; 32];
        let k1 = derive_partition_key(
            "test-passphrase-123",
            &salt,
            "nmep-v2-vault-outer",
            KdfPreset::FastTest,
        )
        .unwrap();
        let k2 = derive_partition_key(
            "test-passphrase-123",
            &salt,
            "nmep-v2-vault-outer",
            KdfPreset::FastTest,
        )
        .unwrap();
        assert_eq!(*k1, *k2);

        // Verify caller-owned Zeroizing<Vec<argon2::Block>> actually wipes block contents on drop/zeroize.
        let mut blocks = Zeroizing::new(vec![Block::default(); 4]);
        let params = KdfPreset::FastTest.params().unwrap();
        let block_count = params.block_count();
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        let mut full = Zeroizing::new(vec![Block::default(); block_count]);
        argon2
            .hash_password_into_with_memory(b"pass", &salt, &mut *out, &mut *full)
            .unwrap();
        assert!(full.iter().any(|b| b.as_ref().iter().any(|&w| w != 0)));
        full.zeroize();
        assert!(full.iter().all(|b| b.as_ref().iter().all(|&w| w == 0)));
        blocks.zeroize();
        assert!(blocks.iter().all(|b| b.as_ref().iter().all(|&w| w == 0)));
    }

    #[test]
    fn vault_11_drop_helper_zeroizes_layout_pool_roots_and_keys() {
        let path = temp_unit_vault_path("vault11_zeroize");
        DeniableVault::init(
            &path,
            "outer-v11-unit",
            "inner-v11-unit",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest,
        )
        .unwrap();

        let mut vault = DeniableVault::open(&path, "inner-v11-unit", KdfPreset::FastTest).unwrap();
        vault
            .store_message(unit_msg([0x11u8; 16], "secret payload"))
            .unwrap();
        assert!(!vault.pool_blocks.is_empty());
        assert!(!vault.active_index_blocks.is_empty());
        assert!(vault.commit_gen > 0);
        assert!(vault.master_key.iter().any(|&b| b != 0));

        vault.zeroize_in_memory_secrets();

        assert!(vault.master_key.iter().all(|&b| b == 0));
        assert!(vault.layout_seed.iter().all(|&b| b == 0));
        assert!(vault.partition_salt.iter().all(|&b| b == 0));
        assert!(vault.pool_blocks.is_empty());
        assert!(vault.active_index_blocks.is_empty());
        assert_eq!(vault.root_a, 0);
        assert_eq!(vault.root_b, 0);
        assert!(!vault.active_root_is_b);
        assert_eq!(vault.commit_gen, 0);
        assert!(vault.index.contacts.is_empty());
        assert!(vault.index.messages.is_empty());
        assert!(vault.index.beacons.is_empty());
        assert!(vault.index.pending_shred_blocks.is_empty());
        assert_eq!(vault.index.next_imap_uid, 0);

        drop(vault);
        let _ = std::fs::remove_file(&path);
    }
}
