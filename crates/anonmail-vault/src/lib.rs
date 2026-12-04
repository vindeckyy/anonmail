use anonmail_crypto::pq_ratchet::{BilateralRatchet, PendingContactInvite};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use core::fmt;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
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
pub const INDEX_SLOTS: usize = 16;

const VAULT_ROOT_MAGIC: [u8; 8] = *b"NMEPVLT2";
const VAULT_FORMAT_VERSION: u32 = 2;
const BLOCK_KIND_ROOT: u8 = 0x00;
const BLOCK_KIND_INDEX: u8 = 0x01;
const BLOCK_KIND_DATA: u8 = 0x02;
const COVER_BLOCKS_PER_HALF: usize = 2;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("passphrase must not be empty")]
    EmptyPassphrase,
    #[error("outer and inner passphrases must differ")]
    IdenticalPassphrases,
    #[error("weak FastTest KDF preset is disallowed outside test builds")]
    WeakKdfDisallowed,
    #[error("blocks per partition {0} below minimum {MIN_BLOCKS_PER_PARTITION}")]
    PartitionTooSmall(usize),
    #[error("vault file size {0} is malformed or truncated")]
    InvalidVaultSize(u64),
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
    #[error("contact not found in active partition")]
    ContactNotFound,
    #[error("contact with that petname already exists")]
    ContactExists,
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
    pub const FAST_TEST_ALLOWED: bool = cfg!(any(test, feature = "fast-test-kdf"));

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
        f.debug_struct("VaultContact")
            .field("petname", &self.petname)
            .field("state", &self.state)
            .field("quorum_hints", &self.quorum_hints)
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
            .field("filename", &self.filename)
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
            .field("petname", &self.petname)
            .field("direction", &self.direction)
            .field("subject_preview", &self.subject_preview)
            .field("epoch_utc", &self.epoch_utc)
            .field("burn_after_read", &self.burn_after_read)
            .field("read", &self.read)
            .field("ttl_expiry_epoch", &self.ttl_expiry_epoch)
            .field("data_blocks", &self.data_blocks)
            .field("folder", &self.folder)
            .field("starred", &self.starred)
            .field("labels", &self.labels)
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

#[derive(Clone, Default, Serialize, Deserialize)]
struct PartitionIndex {
    contacts: Vec<VaultContact>,
    messages: Vec<VaultMessageMeta>,
    #[serde(default)]
    beacon: Option<HandleBeaconRecord>,
}

impl PartitionIndex {
    fn wipe_secrets(&mut self) {
        self.contacts.clear();
        for msg in &mut self.messages {
            msg.zeroize();
        }
        self.messages.clear();
        if let Some(ref mut beacon) = self.beacon {
            beacon.zeroize();
        }
        self.beacon = None;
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
    root_a: usize,
    root_b: usize,
    active_root_is_b: bool,
    commit_gen: u64,
    layout_seed: Zeroizing<[u8; 32]>,
    pool_blocks: Vec<usize>,
    active_index_blocks: Vec<usize>,
    index: PartitionIndex,
}

struct WrittenMessageBlocks {
    blocks: Vec<usize>,
    body_hash: [u8; 32],
    msg_key: Zeroizing<[u8; 32]>,
}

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
    pool_blocks: Vec<usize>,
    active_index_blocks: Vec<usize>,
    index: PartitionIndex,
}

impl Drop for DeniableVault {
    fn drop(&mut self) {
        self.index.wipe_secrets();
        self.master_key.zeroize();
        self.layout_seed.zeroize();
        self.partition_salt.zeroize();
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

fn derive_partition_key(
    passphrase: &str,
    salt32: &[u8; 32],
    domain: &str,
    kdf: KdfPreset,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut full_salt = Zeroizing::new(Vec::with_capacity(salt32.len() + domain.len()));
    full_salt.extend_from_slice(salt32);
    full_salt.extend_from_slice(domain.as_bytes());
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, kdf.params()?);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &full_salt, &mut *key)
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(key)
}

fn derive_subkey(master_key: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(domain);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn derive_msg_data_key(
    master_key: &[u8; 32],
    msg_key: &[u8; 32],
    msg_id: &[u8; 16],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(b"nmep-v2-msg-data-key");
    hasher.update(msg_key);
    hasher.update(msg_id);
    Zeroizing::new(*hasher.finalize().as_bytes())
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
    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(b"nmep-v2-root-candidates");
    hasher.update(partition_salt);
    hasher.update(&(blocks_per_partition as u64).to_le_bytes());
    let mut xof = hasher.finalize_xof();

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
) -> Vec<usize> {
    let mut hasher = blake3::Hasher::new_keyed(layout_seed);
    hasher.update(b"nmep-v2-pool-perm");
    hasher.update(half_tag);
    hasher.update(&(total_blocks as u64).to_le_bytes());
    let mut xof = hasher.finalize_xof();

    let mut out: Vec<usize> = (start..start + len).collect();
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
) -> Result<Vec<usize>, VaultError> {
    let total_blocks = blocks_per_partition * 2;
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

    let mut pool = Vec::with_capacity(blocks_per_partition.saturating_sub(2));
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
    (VAULT_SALT_LEN + physical_block * VAULT_BLOCK_SIZE) as u64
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

    let mut out = [0u8; VAULT_BLOCK_SIZE];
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
    Ok(out)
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
        let val = root.index_blocks.get(slot).copied().unwrap_or(0) as u32;
        let start = 100 + slot * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[164..168].copy_from_slice(&(root.partner_root_block as u32).to_le_bytes());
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
    let mut layout_seed = [0u8; 32];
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
        layout_seed,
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
) -> [u8; 32] {
    let mac_key = derive_subkey(master_key, b"nmep-v2-index-mac");
    let mut hasher = blake3::Hasher::new_keyed(&mac_key);
    hasher.update(b"NMEPV2IM");
    hasher.update(partition_salt);
    hasher.update(&[partition.tag()]);
    hasher.update(&(total_blocks as u64).to_le_bytes());
    hasher.update(&commit_gen.to_le_bytes());
    hasher.update(&index_byte_len.to_le_bytes());
    hasher.update(&(index_blocks.len() as u32).to_le_bytes());
    for (slot, &blk) in index_blocks.iter().enumerate() {
        hasher.update(&(blk as u32).to_le_bytes());
        hasher.update(&ciphertexts[slot]);
        let start = slot * VAULT_BLOCK_CAPACITY;
        hasher.update(&flat_padded[start..start + VAULT_BLOCK_CAPACITY]);
    }
    *hasher.finalize().as_bytes()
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
    if 4 + serialized.len() > max_bytes {
        return Err(VaultError::IndexOverflow);
    }
    let needed_blocks = (4 + serialized.len()).div_ceil(VAULT_BLOCK_CAPACITY).max(1);
    Ok((serialized, needed_blocks))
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
    target_root_block: usize,
    partner_root_block: usize,
) -> Result<(), VaultError> {
    let total_blocks = blocks_per_partition * 2;
    let block_count = index_blocks.len();
    let total_plain = block_count * VAULT_BLOCK_CAPACITY;

    let mut flat = Zeroizing::new(vec![0u8; total_plain]);
    OsRng.fill_bytes(&mut flat[4 + serialized.len()..]);
    flat[0..4].copy_from_slice(&(serialized.len() as u32).to_le_bytes());
    flat[4..4 + serialized.len()].copy_from_slice(serialized);

    let index_key = derive_subkey(master_key, b"nmep-v2-index-key");
    let mut ciphertexts = Vec::with_capacity(block_count);
    for (slot, &phys_blk) in index_blocks.iter().enumerate() {
        let mut plain = Zeroizing::new([0u8; VAULT_BLOCK_CAPACITY]);
        plain
            .copy_from_slice(&flat[slot * VAULT_BLOCK_CAPACITY..(slot + 1) * VAULT_BLOCK_CAPACITY]);
        let aad = index_block_aad(
            partition_salt,
            partition,
            total_blocks,
            phys_blk,
            commit_gen,
            slot as u32,
            block_count as u32,
        );
        let enc = encrypt_block_with_aad(&index_key, &aad, &plain)?;
        file.seek(SeekFrom::Start(physical_file_offset(phys_blk)))?;
        file.write_all(&enc)?;
        ciphertexts.push(enc);
    }

    // Flush new data and index blocks before publishing the standby root generation.
    file.sync_all()?;

    let index_mac = compute_index_mac(
        master_key,
        partition_salt,
        partition,
        total_blocks,
        commit_gen,
        serialized.len() as u32,
        index_blocks,
        &ciphertexts,
        &flat,
    );
    let root = RootSuperblock {
        partition_tag: partition.tag(),
        commit_gen,
        total_blocks: total_blocks as u64,
        layout_seed: *layout_seed,
        index_byte_len: serialized.len() as u32,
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

fn load_index_for_root(
    file: &mut File,
    master_key: &[u8; 32],
    partition_salt: &[u8; 32],
    partition: ActivePartition,
    blocks_per_partition: usize,
    root: &RootSuperblock,
    root_block_pos: usize,
) -> Result<LoadedPartition, VaultError> {
    let total_blocks = blocks_per_partition * 2;
    let block_count = root.index_blocks.len();
    let max_bytes = block_count * VAULT_BLOCK_CAPACITY;
    let idx_len = root.index_byte_len as usize;
    if 4 + idx_len > max_bytes {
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

    for (slot, &phys_blk) in root.index_blocks.iter().enumerate() {
        let mut raw = [0u8; VAULT_BLOCK_SIZE];
        file.seek(SeekFrom::Start(physical_file_offset(phys_blk)))?;
        file.read_exact(&mut raw)?;
        let aad = index_block_aad(
            partition_salt,
            partition,
            total_blocks,
            phys_blk,
            root.commit_gen,
            slot as u32,
            block_count as u32,
        );
        let plain = decrypt_block_with_aad(&index_key, &aad, &raw)?;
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
    );
    if !bool::from(expected_mac.ct_eq(&root.index_mac)) {
        return Err(VaultError::IntegrityFailure);
    }

    let stored_len = u32::from_le_bytes(flat[0..4].try_into().unwrap()) as usize;
    if stored_len != idx_len {
        return Err(VaultError::IntegrityFailure);
    }
    let index: PartitionIndex =
        postcard::from_bytes(&flat[4..4 + idx_len]).map_err(|_| VaultError::IntegrityFailure)?;

    Ok(LoadedPartition {
        root_a,
        root_b,
        active_root_is_b,
        commit_gen: root.commit_gen,
        layout_seed: Zeroizing::new(root.layout_seed),
        pool_blocks,
        active_index_blocks: root.index_blocks.clone(),
        index,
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

    valid_roots.sort_by_key(|a| std::cmp::Reverse(a.1.commit_gen));
    for (root_pos, root) in &valid_roots {
        if let Ok(loaded) = load_index_for_root(
            file,
            master_key,
            partition_salt,
            partition,
            blocks_per_partition,
            root,
            *root_pos,
        ) {
            return Ok(loaded);
        }
    }

    Err(VaultError::WrongPassphrase)
}

fn create_secure_parent_dirs(parent: &Path) -> Result<(), std::io::Error> {
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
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
        std::fs::create_dir_all(parent)
    }
}

fn create_secure_vault_file(path: &Path) -> Result<File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(true).read(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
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
        if outer_passphrase.is_empty() || inner_passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }
        if bool::from(
            outer_passphrase
                .as_bytes()
                .ct_eq(inner_passphrase.as_bytes()),
        ) {
            return Err(VaultError::IdenticalPassphrases);
        }
        if blocks_per_partition < MIN_BLOCKS_PER_PARTITION {
            return Err(VaultError::PartitionTooSmall(blocks_per_partition));
        }
        // Validate KDF gate before creating or truncating files on disk.
        let _ = kdf.params()?;

        if let Some(parent) = path.parent() {
            create_secure_parent_dirs(parent)?;
        }

        let mut file = create_secure_vault_file(path)?;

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
        let (serialized, needed_blocks) = serialize_and_check_index(&empty, blocks_per_partition)?;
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
            outer_root_a,
            outer_root_b,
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
            inner_root_a,
            inner_root_b,
        )?;

        file.sync_all()?;
        Ok(())
    }

    /// Initializes a single-partition vault indistinguishable on disk from a dual-partition vault.
    pub fn init_single_partition(
        path: &Path,
        passphrase: &str,
        blocks_per_partition: usize,
        kdf: KdfPreset,
    ) -> Result<(), VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }
        if blocks_per_partition < MIN_BLOCKS_PER_PARTITION {
            return Err(VaultError::PartitionTooSmall(blocks_per_partition));
        }
        let _ = kdf.params()?;

        if let Some(parent) = path.parent() {
            create_secure_parent_dirs(parent)?;
        }

        let mut file = create_secure_vault_file(path)?;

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
        let outer_key = derive_partition_key(passphrase, &outer_salt, "nmep-v2-vault-outer", kdf)?;
        let (outer_low, outer_high) =
            derive_root_candidates(&outer_key, &outer_salt, blocks_per_partition);
        let outer_root_a = outer_low[0];
        let outer_root_b = outer_high[0];

        let layout_seed =
            sample_disjoint_layout_seed(blocks_per_partition, (outer_root_a, outer_root_b), None);
        let mut outer_pool = partition_pool_blocks(
            &layout_seed,
            ActivePartition::Outer,
            blocks_per_partition,
            outer_root_a,
            outer_root_b,
        )?;
        shuffle_with_osrng(&mut outer_pool);

        let empty = PartitionIndex::default();
        let (serialized, needed_blocks) = serialize_and_check_index(&empty, blocks_per_partition)?;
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
            outer_root_a,
            outer_root_b,
        )?;

        file.sync_all()?;
        Ok(())
    }

    pub fn open(path: &Path, passphrase: &str, kdf: KdfPreset) -> Result<Self, VaultError> {
        let _ = kdf.params()?;
        if passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }

        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        let min_len = (VAULT_SALT_LEN + 2 * MIN_BLOCKS_PER_PARTITION * VAULT_BLOCK_SIZE) as u64;
        if len < min_len
            || !(len - VAULT_SALT_LEN as u64).is_multiple_of(2 * VAULT_BLOCK_SIZE as u64)
        {
            return Err(VaultError::InvalidVaultSize(len));
        }
        let blocks_per_partition =
            ((len - VAULT_SALT_LEN as u64) / (2 * VAULT_BLOCK_SIZE as u64)) as usize;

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
            (Ok(loaded), _) => Ok(Self {
                file,
                partition: ActivePartition::Outer,
                blocks_per_partition,
                partition_salt: Zeroizing::new(outer_salt),
                master_key: outer_key,
                layout_seed: loaded.layout_seed,
                root_a: loaded.root_a,
                root_b: loaded.root_b,
                active_root_is_b: loaded.active_root_is_b,
                commit_gen: loaded.commit_gen,
                pool_blocks: loaded.pool_blocks,
                active_index_blocks: loaded.active_index_blocks,
                index: loaded.index,
            }),
            (_, Ok(loaded)) => Ok(Self {
                file,
                partition: ActivePartition::Inner,
                blocks_per_partition,
                partition_salt: Zeroizing::new(inner_salt),
                master_key: inner_key,
                layout_seed: loaded.layout_seed,
                root_a: loaded.root_a,
                root_b: loaded.root_b,
                active_root_is_b: loaded.active_root_is_b,
                commit_gen: loaded.commit_gen,
                pool_blocks: loaded.pool_blocks,
                active_index_blocks: loaded.active_index_blocks,
                index: loaded.index,
            }),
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

    pub fn contacts_mut(&mut self) -> &mut Vec<VaultContact> {
        &mut self.index.contacts
    }

    pub fn handle_beacon(&self) -> Option<&HandleBeaconRecord> {
        self.index.beacon.as_ref()
    }

    /// Checks whether the current in-memory index fits inside the partition metadata ceiling.
    pub fn can_commit_index(&self) -> Result<(), VaultError> {
        let _ = serialize_and_check_index(&self.index, self.blocks_per_partition)?;
        Ok(())
    }

    pub fn set_handle_beacon(&mut self, beacon: HandleBeaconRecord) -> Result<(), VaultError> {
        let mut next = self.index.clone();
        next.beacon = Some(beacon);
        self.commit_candidate_index(next, &[], &[])
    }

    pub fn upsert_contact(&mut self, contact: VaultContact) -> Result<(), VaultError> {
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
        self.commit_candidate_index(next, &[], &[])
    }

    pub fn remove_contact(&mut self, petname: &str) -> Result<(), VaultError> {
        let mut next = self.index.clone();
        let before = next.contacts.len();
        next.contacts.retain(|c| c.petname != petname);
        if next.contacts.len() == before {
            return Err(VaultError::ContactNotFound);
        }
        self.commit_candidate_index(next, &[], &[])
    }

    pub fn rename_contact(&mut self, from: &str, to: &str) -> Result<(), VaultError> {
        if from == to {
            return Ok(());
        }
        let mut next = self.index.clone();
        if next.contacts.iter().any(|c| c.petname == to) {
            return Err(VaultError::ContactExists);
        }
        let Some(contact) = next.contacts.iter_mut().find(|c| c.petname == from) else {
            return Err(VaultError::ContactNotFound);
        };
        contact.petname = to.to_string();
        self.commit_candidate_index(next, &[], &[])
    }

    pub fn commit_index(&mut self) -> Result<(), VaultError> {
        let next = self.index.clone();
        self.commit_candidate_index(next, &[], &[])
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

    fn free_pool_blocks(&self, extra_reserved: &[usize]) -> Vec<usize> {
        let mut used = BTreeSet::new();
        for &blk in &self.active_index_blocks {
            used.insert(blk);
        }
        for msg in &self.index.messages {
            for &blk in &msg.data_blocks {
                used.insert(blk);
            }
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
        next_index: PartitionIndex,
        newly_allocated_data: &[usize],
        blocks_to_shred_after_commit: &[usize],
    ) -> Result<(), VaultError> {
        let (serialized, needed_index_blocks) =
            serialize_and_check_index(&next_index, self.blocks_per_partition)?;
        let new_index_blocks =
            self.allocate_random_blocks(needed_index_blocks, newly_allocated_data)?;

        let next_gen = self
            .commit_gen
            .checked_add(1)
            .ok_or(VaultError::IndexOverflow)?;
        let target_root = self.standby_root_block();
        let partner_root = self.active_root_block();

        write_index_and_root_atomic(
            &mut self.file,
            &self.master_key,
            &self.partition_salt,
            self.partition,
            self.blocks_per_partition,
            &self.layout_seed,
            next_gen,
            &serialized,
            &new_index_blocks,
            target_root,
            partner_root,
        )?;

        let old_index_blocks = std::mem::replace(&mut self.active_index_blocks, new_index_blocks);
        self.commit_gen = next_gen;
        self.active_root_is_b = !self.active_root_is_b;
        self.index = next_index;

        let mut retired =
            Vec::with_capacity(old_index_blocks.len() + blocks_to_shred_after_commit.len());
        retired.extend_from_slice(&old_index_blocks);
        retired.extend_from_slice(blocks_to_shred_after_commit);
        shred_physical_blocks(&mut self.file, &retired)?;

        self.cover_reencrypt_free_blocks(&retired)?;
        self.file.sync_all()?;
        Ok(())
    }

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
        body: &VaultMessageBody,
        commit_gen: u64,
        reserve_index_slots: usize,
    ) -> Result<WrittenMessageBlocks, VaultError> {
        let body_bytes =
            Zeroizing::new(postcard::to_stdvec(body).map_err(|_| VaultError::Serialization)?);
        let body_hash = *blake3::hash(&body_bytes).as_bytes();
        let total_plain_len = 4 + body_bytes.len();
        let needed_data_blocks = total_plain_len.div_ceil(VAULT_BLOCK_CAPACITY).max(1);

        // Keep enough free pool blocks for both this A/B commit and a future burn commit.
        let required_free = needed_data_blocks + reserve_index_slots * 2;
        if self.free_pool_blocks(&[]).len() < required_free {
            return Err(VaultError::VaultFull);
        }

        let allocated = self.allocate_random_blocks(needed_data_blocks, &[])?;

        let mut msg_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *msg_key);
        let data_key = derive_msg_data_key(&self.master_key, &msg_key, msg_id);

        let mut padded = Zeroizing::new(vec![0u8; needed_data_blocks * VAULT_BLOCK_CAPACITY]);
        OsRng.fill_bytes(&mut padded[total_plain_len..]);
        padded[0..4].copy_from_slice(&(body_bytes.len() as u32).to_le_bytes());
        padded[4..4 + body_bytes.len()].copy_from_slice(&body_bytes);

        let total_blocks = self.blocks_per_partition * 2;
        for (chunk_idx, &phys_blk) in allocated.iter().enumerate() {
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
                chunk_idx as u32,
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
        let next_gen = self
            .commit_gen
            .checked_add(1)
            .ok_or(VaultError::IndexOverflow)?;
        let subject_preview: String = msg.body.subject.chars().take(72).collect();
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

        // Pre-validate index ceiling using exact expected block count before writing to disk.
        let body_bytes =
            Zeroizing::new(postcard::to_stdvec(&msg.body).map_err(|_| VaultError::Serialization)?);
        let needed_data_blocks = (4 + body_bytes.len()).div_ceil(VAULT_BLOCK_CAPACITY).max(1);
        let placeholder_blocks = vec![self.blocks_per_partition * 2; needed_data_blocks];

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
        };

        let mut preview_index = self.index.clone();
        preview_index.messages.push(candidate_meta.clone());
        let (_, needed_index_blocks) =
            serialize_and_check_index(&preview_index, self.blocks_per_partition)?;
        drop(preview_index);

        let written = self.prepare_and_write_message_blocks(
            &msg.id,
            &msg.body,
            next_gen,
            needed_index_blocks,
        )?;
        let allocated = written.blocks;
        candidate_meta.data_blocks = allocated.clone();
        candidate_meta.body_hash = written.body_hash;
        candidate_meta.msg_key = *written.msg_key;

        let mut next_index = self.index.clone();
        next_index.messages.push(candidate_meta);
        if let Err(err) = self.commit_candidate_index(next_index, &allocated, &[]) {
            let _ = shred_physical_blocks(&mut self.file, &allocated);
            return Err(err);
        }
        Ok(msg.id)
    }

    pub fn record_sent_message(&mut self, input: SentMessageInput) -> Result<[u8; 16], VaultError> {
        let next_gen = self
            .commit_gen
            .checked_add(1)
            .ok_or(VaultError::IndexOverflow)?;
        let subject_preview: String = input.body.subject.chars().take(72).collect();
        let snippet = make_snippet(&input.body.body_text, input.burn_after_read);
        let has_attachments = !input.body.attachments.is_empty();

        let body_bytes = Zeroizing::new(
            postcard::to_stdvec(&input.body).map_err(|_| VaultError::Serialization)?,
        );
        let needed_data_blocks = (4 + body_bytes.len()).div_ceil(VAULT_BLOCK_CAPACITY).max(1);
        let placeholder_blocks = vec![self.blocks_per_partition * 2; needed_data_blocks];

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
        };

        let mut preview_index = self.index.clone();
        preview_index.messages.push(candidate_meta.clone());
        let (_, needed_index_blocks) =
            serialize_and_check_index(&preview_index, self.blocks_per_partition)?;
        drop(preview_index);

        let written = self.prepare_and_write_message_blocks(
            &input.id,
            &input.body,
            next_gen,
            needed_index_blocks,
        )?;
        let allocated = written.blocks;
        candidate_meta.data_blocks = allocated.clone();
        candidate_meta.body_hash = written.body_hash;
        candidate_meta.msg_key = *written.msg_key;

        let mut next_index = self.index.clone();
        next_index.messages.push(candidate_meta);
        if let Err(err) = self.commit_candidate_index(next_index, &allocated, &[]) {
            let _ = shred_physical_blocks(&mut self.file, &allocated);
            return Err(err);
        }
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
        let subject_preview: String = input.body.subject.chars().take(72).collect();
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
                OsRng.fill_bytes(&mut generated);
                generated
            }
        };

        let body_bytes = Zeroizing::new(
            postcard::to_stdvec(&input.body).map_err(|_| VaultError::Serialization)?,
        );
        let needed_data_blocks = (4 + body_bytes.len()).div_ceil(VAULT_BLOCK_CAPACITY).max(1);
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
            });
            Vec::new()
        };

        let (_, needed_index_blocks) =
            serialize_and_check_index(&preview_index, self.blocks_per_partition)?;
        drop(preview_index);

        let written =
            self.prepare_and_write_message_blocks(&id, &input.body, next_gen, needed_index_blocks)?;
        let new_blocks = written.blocks;
        let body_hash = written.body_hash;
        let msg_key = written.msg_key;

        let mut next_index = self.index.clone();
        if let Some(pos) = existing_pos {
            let target = &mut next_index.messages[pos];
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
            });
        }

        // Old draft blocks are shredded only after the new standby root commits cleanly.
        if let Err(err) = self.commit_candidate_index(next_index, &new_blocks, &old_blocks) {
            let _ = shred_physical_blocks(&mut self.file, &new_blocks);
            return Err(err);
        }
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
                msg.labels = lbls.clone();
            }
            updated += 1;
        }
        if updated > 0 {
            self.commit_candidate_index(next_index, &[], &[])?;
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
                chunk_idx as u32,
            );
            let plain = decrypt_block_with_aad(&data_key, &aad, &raw)
                .map_err(|_| VaultError::IntegrityFailure)?;
            flat.extend_from_slice(&*plain);
        }
        if flat.len() < 4 {
            return Err(VaultError::IntegrityFailure);
        }
        let body_len = u32::from_le_bytes(flat[0..4].try_into().unwrap()) as usize;
        if 4 + body_len > flat.len() {
            return Err(VaultError::IntegrityFailure);
        }
        let payload = &flat[4..4 + body_len];
        let actual_hash = *blake3::hash(payload).as_bytes();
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
        } else if !meta.read {
            let mut next_index = self.index.clone();
            next_index.messages[pos].read = true;
            self.commit_candidate_index(next_index, &[], &[])?;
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

        // Commit the index without the per-message key first, then shred data and old index blocks.
        self.commit_candidate_index(next_index, &[], &blocks_to_shred)?;
        Ok(())
    }

    pub fn sweep_expired(&mut self, current_epoch: u64) -> Result<usize, VaultError> {
        let expired_ids: Vec<[u8; 16]> = self
            .index
            .messages
            .iter()
            .filter_map(|m| match m.ttl_expiry_epoch {
                Some(exp) if current_epoch >= exp => Some(m.id),
                _ => None,
            })
            .collect();
        let count = expired_ids.len();
        for id in expired_ids {
            self.burn_message(&id)?;
        }
        Ok(count)
    }
}
