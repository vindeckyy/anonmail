use anonmail_crypto::pq_ratchet::{BilateralRatchet, PendingContactInvite};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const VAULT_BLOCK_SIZE: usize = 4096;
pub const VAULT_NONCE_LEN: usize = 24;
pub const VAULT_TAG_LEN: usize = 16;
pub const VAULT_BLOCK_CAPACITY: usize = VAULT_BLOCK_SIZE - VAULT_NONCE_LEN - VAULT_TAG_LEN; // 4056 bytes
pub const VAULT_SALT_LEN: usize = 64;
pub const DEFAULT_BLOCKS_PER_PARTITION: usize = 1024;
pub const MIN_BLOCKS_PER_PARTITION: usize = 32;
pub const INDEX_SLOTS: usize = 16;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("outer and inner passphrases must differ")]
    IdenticalPassphrases,
    #[error("blocks per partition {0} below minimum {MIN_BLOCKS_PER_PARTITION}")]
    PartitionTooSmall(usize),
    #[error("vault file size {0} is malformed or truncated")]
    InvalidVaultSize(u64),
    #[error("invalid passphrase or corrupted vault block")]
    WrongPassphrase,
    #[error("vault partition capacity exhausted")]
    VaultFull,
    #[error("vault index exceeds fixed metadata capacity")]
    IndexOverflow,
    #[error("message not found in active partition")]
    MessageNotFound,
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
    fn params(self) -> Result<Params, VaultError> {
        match self {
            Self::Production => Params::new(65_536, 3, 1, Some(32)),
            Self::FastTest => Params::new(1024, 1, 1, Some(32)),
        }
        .map_err(|_| VaultError::KdfFailed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivePartition {
    Outer,
    Inner,
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum ContactState {
    PendingIntro(PendingContactInvite),
    Active(BilateralRatchet),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultContact {
    pub petname: String,
    pub state: ContactState,
    pub quorum_hints: Vec<String>,
    pub created_epoch: u64,
    pub last_sync_epoch: u64,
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
    /// Returns the lowercase wire name for this folder.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Sent => "sent",
            Self::Drafts => "drafts",
            Self::Archive => "archive",
            Self::Trash => "trash",
        }
    }

    /// Parses a folder name case-insensitively.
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMessageBody {
    pub subject: String,
    pub body_text: String,
    pub attachments: Vec<VaultAttachment>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMessageMeta {
    pub id: [u8; 16],
    pub petname: String,
    pub direction: MessageDirection,
    pub subject_preview: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub read: bool,
    pub ttl_expiry_epoch: Option<u64>,
    pub data_blocks: Vec<usize>,
    #[serde(default)]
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

/// Criteria for filtering decrypted message metadata in the active partition.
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

/// Per-folder message counts across the active partition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderCounts {
    pub inbox: usize,
    pub sent: usize,
    pub drafts: usize,
    pub archive: usize,
    pub trash: usize,
    pub inbox_unread: usize,
}

/// Result of a filtered message index query.
#[derive(Clone, Debug, Default)]
pub struct FilteredMessagesResult {
    pub messages: Vec<VaultMessageMeta>,
    pub folder_counts: FolderCounts,
    pub labels: Vec<String>,
}

/// Bulk metadata update fields applied to a set of message IDs.
#[derive(Clone, Debug, Default)]
pub struct MessageUpdate {
    pub folder: Option<MailFolder>,
    pub starred: Option<bool>,
    pub read: Option<bool>,
    pub labels: Option<Vec<String>>,
}

/// Parameters for creating or replacing an encrypted draft message.
#[derive(Clone, Debug)]
pub struct DraftMessageInput {
    pub draft_id: Option<[u8; 16]>,
    pub to_target: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub body: VaultMessageBody,
}

/// Parameters for recording a sent copy in the active partition's Sent folder.
#[derive(Clone, Debug)]
pub struct SentMessageInput {
    pub id: [u8; 16],
    pub petname: String,
    pub to_target: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub body: VaultMessageBody,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandleBeaconRecord {
    pub handle: String,
    pub public_url: String,
    pub invite_uri: String,
    pub pending: PendingContactInvite,
    pub created_epoch: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PartitionIndex {
    contacts: Vec<VaultContact>,
    messages: Vec<VaultMessageMeta>,
    #[serde(default)]
    beacon: Option<HandleBeaconRecord>,
}

#[derive(Clone, Debug, Deserialize)]
struct LegacyVaultMessageMeta {
    id: [u8; 16],
    petname: String,
    direction: MessageDirection,
    subject_preview: String,
    epoch_utc: u64,
    burn_after_read: bool,
    read: bool,
    ttl_expiry_epoch: Option<u64>,
    data_blocks: Vec<usize>,
}

impl From<LegacyVaultMessageMeta> for VaultMessageMeta {
    fn from(old: LegacyVaultMessageMeta) -> Self {
        let folder = match old.direction {
            MessageDirection::Inbound => MailFolder::Inbox,
            MessageDirection::Outbound => MailFolder::Sent,
        };
        Self {
            id: old.id,
            petname: old.petname,
            direction: old.direction,
            subject_preview: old.subject_preview,
            epoch_utc: old.epoch_utc,
            burn_after_read: old.burn_after_read,
            read: old.read,
            ttl_expiry_epoch: old.ttl_expiry_epoch,
            data_blocks: old.data_blocks,
            folder,
            starred: false,
            labels: Vec::new(),
            snippet: String::new(),
            to_target: String::new(),
            has_attachments: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct LegacyPartitionIndexV2 {
    contacts: Vec<VaultContact>,
    messages: Vec<LegacyVaultMessageMeta>,
    beacon: Option<HandleBeaconRecord>,
}

#[derive(Clone, Debug, Deserialize)]
struct LegacyPartitionIndexV1 {
    contacts: Vec<VaultContact>,
    messages: Vec<LegacyVaultMessageMeta>,
}

pub struct DeniableVault {
    file: File,
    partition: ActivePartition,
    blocks_per_partition: usize,
    master_key: [u8; 32],
    index: PartitionIndex,
}

impl Drop for DeniableVault {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

fn derive_partition_key(
    passphrase: &str,
    salt32: &[u8],
    domain: &str,
    kdf: KdfPreset,
) -> Result<[u8; 32], VaultError> {
    let mut full_salt = Vec::with_capacity(salt32.len() + domain.len());
    full_salt.extend_from_slice(salt32);
    full_salt.extend_from_slice(domain.as_bytes());
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, kdf.params()?);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), &full_salt, &mut key)
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(key)
}

fn block_aad(partition: ActivePartition, local_block: usize) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[0] = match partition {
        ActivePartition::Outer => 0x0A,
        ActivePartition::Inner => 0x0B,
    };
    aad[1..9].copy_from_slice(&(local_block as u64).to_le_bytes());
    aad
}

fn encrypt_block(
    key: &[u8; 32],
    partition: ActivePartition,
    local_block: usize,
    plain4056: &[u8; VAULT_BLOCK_CAPACITY],
) -> Result<[u8; VAULT_BLOCK_SIZE], VaultError> {
    let mut nonce = [0u8; VAULT_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = block_aad(partition, local_block);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain4056.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Serialization)?;
    let mut out = [0u8; VAULT_BLOCK_SIZE];
    out[0..VAULT_NONCE_LEN].copy_from_slice(&nonce);
    out[VAULT_NONCE_LEN..].copy_from_slice(&ct);
    Ok(out)
}

fn decrypt_block(
    key: &[u8; 32],
    partition: ActivePartition,
    local_block: usize,
    raw4096: &[u8; VAULT_BLOCK_SIZE],
) -> Result<[u8; VAULT_BLOCK_CAPACITY], VaultError> {
    let aad = block_aad(partition, local_block);
    let cipher = XChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&raw4096[0..VAULT_NONCE_LEN]),
            Payload {
                msg: &raw4096[VAULT_NONCE_LEN..],
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::WrongPassphrase)?;
    let mut out = [0u8; VAULT_BLOCK_CAPACITY];
    out.copy_from_slice(&plain);
    Ok(out)
}

fn file_offset(partition: ActivePartition, blocks_per_partition: usize, local_block: usize) -> u64 {
    let global_block = match partition {
        ActivePartition::Outer => local_block,
        ActivePartition::Inner => blocks_per_partition + local_block,
    };
    (VAULT_SALT_LEN + global_block * VAULT_BLOCK_SIZE) as u64
}

fn write_partition_index(
    file: &mut File,
    key: &[u8; 32],
    partition: ActivePartition,
    blocks_per_partition: usize,
    index: &PartitionIndex,
) -> Result<(), VaultError> {
    let serialized = postcard::to_stdvec(index).map_err(|_| VaultError::Serialization)?;
    let max_index_bytes = INDEX_SLOTS * VAULT_BLOCK_CAPACITY;
    if 4 + serialized.len() > max_index_bytes {
        return Err(VaultError::IndexOverflow);
    }

    let mut flat = vec![0u8; max_index_bytes];
    OsRng.fill_bytes(&mut flat[4 + serialized.len()..]);
    flat[0..4].copy_from_slice(&(serialized.len() as u32).to_le_bytes());
    flat[4..4 + serialized.len()].copy_from_slice(&serialized);

    for slot in 0..INDEX_SLOTS {
        let mut plain = [0u8; VAULT_BLOCK_CAPACITY];
        plain
            .copy_from_slice(&flat[slot * VAULT_BLOCK_CAPACITY..(slot + 1) * VAULT_BLOCK_CAPACITY]);
        let enc = encrypt_block(key, partition, slot, &plain)?;
        plain.zeroize();
        let off = file_offset(partition, blocks_per_partition, slot);
        file.seek(SeekFrom::Start(off))?;
        file.write_all(&enc)?;
    }
    flat.zeroize();
    Ok(())
}

fn decode_legacy_partition_index(bytes: &[u8]) -> Option<PartitionIndex> {
    if let Ok(v2) = postcard::from_bytes::<LegacyPartitionIndexV2>(bytes) {
        return Some(PartitionIndex {
            contacts: v2.contacts,
            messages: v2.messages.into_iter().map(Into::into).collect(),
            beacon: v2.beacon,
        });
    }
    if let Ok(v1) = postcard::from_bytes::<LegacyPartitionIndexV1>(bytes) {
        return Some(PartitionIndex {
            contacts: v1.contacts,
            messages: v1.messages.into_iter().map(Into::into).collect(),
            beacon: None,
        });
    }
    None
}

fn make_snippet(body_text: &str) -> String {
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

fn read_partition_index(
    file: &mut File,
    key: &[u8; 32],
    partition: ActivePartition,
    blocks_per_partition: usize,
) -> Result<PartitionIndex, VaultError> {
    let mut first_raw = [0u8; VAULT_BLOCK_SIZE];
    file.seek(SeekFrom::Start(file_offset(
        partition,
        blocks_per_partition,
        0,
    )))?;
    file.read_exact(&mut first_raw)?;
    let first_plain = decrypt_block(key, partition, 0, &first_raw)?;
    let total_len = u32::from_le_bytes(first_plain[0..4].try_into().unwrap()) as usize;
    let max_index_bytes = INDEX_SLOTS * VAULT_BLOCK_CAPACITY;
    if 4 + total_len > max_index_bytes {
        return Err(VaultError::WrongPassphrase);
    }

    let mut flat = Vec::with_capacity(INDEX_SLOTS * VAULT_BLOCK_CAPACITY);
    flat.extend_from_slice(&first_plain);
    let needed_blocks = (4 + total_len).div_ceil(VAULT_BLOCK_CAPACITY);
    for slot in 1..needed_blocks {
        let mut raw = [0u8; VAULT_BLOCK_SIZE];
        file.seek(SeekFrom::Start(file_offset(
            partition,
            blocks_per_partition,
            slot,
        )))?;
        file.read_exact(&mut raw)?;
        let plain = decrypt_block(key, partition, slot, &raw)?;
        flat.extend_from_slice(&plain);
    }

    let payload = &flat[4..4 + total_len];
    let index: PartitionIndex = match postcard::from_bytes(payload) {
        Ok(idx) => idx,
        Err(_) => decode_legacy_partition_index(payload).ok_or(VaultError::WrongPassphrase)?,
    };
    flat.zeroize();
    Ok(index)
}

impl DeniableVault {
    pub fn init(
        path: &Path,
        outer_passphrase: &str,
        inner_passphrase: &str,
        blocks_per_partition: usize,
        kdf: KdfPreset,
    ) -> Result<(), VaultError> {
        if outer_passphrase == inner_passphrase {
            return Err(VaultError::IdenticalPassphrases);
        }
        if blocks_per_partition < MIN_BLOCKS_PER_PARTITION {
            return Err(VaultError::PartitionTooSmall(blocks_per_partition));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)?;

        let mut salts = [0u8; VAULT_SALT_LEN];
        OsRng.fill_bytes(&mut salts);
        file.write_all(&salts)?;

        // Pre-fill every partition block with CSPRNG bytes so unallocated space leaves no signature.
        let total_blocks = blocks_per_partition * 2;
        let mut random_block = [0u8; VAULT_BLOCK_SIZE];
        for _ in 0..total_blocks {
            OsRng.fill_bytes(&mut random_block);
            file.write_all(&random_block)?;
        }
        random_block.zeroize();

        let mut outer_key =
            derive_partition_key(outer_passphrase, &salts[0..32], "nmep-v1-vault-outer", kdf)?;
        let mut inner_key =
            derive_partition_key(inner_passphrase, &salts[32..64], "nmep-v1-vault-inner", kdf)?;

        let empty = PartitionIndex::default();
        write_partition_index(
            &mut file,
            &outer_key,
            ActivePartition::Outer,
            blocks_per_partition,
            &empty,
        )?;
        write_partition_index(
            &mut file,
            &inner_key,
            ActivePartition::Inner,
            blocks_per_partition,
            &empty,
        )?;

        outer_key.zeroize();
        inner_key.zeroize();
        file.sync_all()?;
        Ok(())
    }

    pub fn open(path: &Path, passphrase: &str, kdf: KdfPreset) -> Result<Self, VaultError> {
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

        let mut outer_key =
            derive_partition_key(passphrase, &salts[0..32], "nmep-v1-vault-outer", kdf)?;
        if let Ok(index) = read_partition_index(
            &mut file,
            &outer_key,
            ActivePartition::Outer,
            blocks_per_partition,
        ) {
            return Ok(Self {
                file,
                partition: ActivePartition::Outer,
                blocks_per_partition,
                master_key: outer_key,
                index,
            });
        }
        outer_key.zeroize();

        let mut inner_key =
            derive_partition_key(passphrase, &salts[32..64], "nmep-v1-vault-inner", kdf)?;
        if let Ok(index) = read_partition_index(
            &mut file,
            &inner_key,
            ActivePartition::Inner,
            blocks_per_partition,
        ) {
            return Ok(Self {
                file,
                partition: ActivePartition::Inner,
                blocks_per_partition,
                master_key: inner_key,
                index,
            });
        }
        inner_key.zeroize();
        Err(VaultError::WrongPassphrase)
    }

    pub fn active_partition(&self) -> ActivePartition {
        self.partition
    }

    pub fn blocks_per_partition(&self) -> usize {
        self.blocks_per_partition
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

    pub fn set_handle_beacon(&mut self, beacon: HandleBeaconRecord) -> Result<(), VaultError> {
        self.index.beacon = Some(beacon);
        self.commit_index()
    }

    pub fn upsert_contact(&mut self, contact: VaultContact) -> Result<(), VaultError> {
        if let Some(existing) = self
            .index
            .contacts
            .iter_mut()
            .find(|c| c.petname == contact.petname)
        {
            *existing = contact;
        } else {
            self.index.contacts.push(contact);
        }
        self.commit_index()
    }

    pub fn commit_index(&mut self) -> Result<(), VaultError> {
        write_partition_index(
            &mut self.file,
            &self.master_key,
            self.partition,
            self.blocks_per_partition,
            &self.index,
        )?;
        self.file.sync_all()?;
        Ok(())
    }

    pub fn list_messages(&self) -> &[VaultMessageMeta] {
        &self.index.messages
    }

    pub fn get_message_meta(&self, msg_id: &[u8; 16]) -> Option<&VaultMessageMeta> {
        self.index.messages.iter().find(|m| &m.id == msg_id)
    }

    /// Computes per-folder message counts and Inbox unread total for the active partition.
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

    /// Collects sorted distinct labels currently assigned in the active partition.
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

    /// Returns filtered message metadata ordered newest-first alongside folder counts and labels.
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

    pub fn raw_block_offset(&self, local_block: usize) -> u64 {
        file_offset(self.partition, self.blocks_per_partition, local_block)
    }

    fn allocate_blocks(&self, count: usize) -> Result<Vec<usize>, VaultError> {
        let mut used = vec![false; self.blocks_per_partition];
        for slot in used.iter_mut().take(INDEX_SLOTS) {
            *slot = true;
        }
        for msg in &self.index.messages {
            for &blk in &msg.data_blocks {
                if blk < used.len() {
                    used[blk] = true;
                }
            }
        }
        let mut allocated = Vec::with_capacity(count);
        for (idx, &is_used) in used.iter().enumerate() {
            if !is_used {
                allocated.push(idx);
                if allocated.len() == count {
                    return Ok(allocated);
                }
            }
        }
        Err(VaultError::VaultFull)
    }

    fn write_encrypted_body_blocks(
        &mut self,
        body: &VaultMessageBody,
    ) -> Result<Vec<usize>, VaultError> {
        let body_bytes = postcard::to_stdvec(body).map_err(|_| VaultError::Serialization)?;
        let total_plain_len = 4 + body_bytes.len();
        let needed_blocks = total_plain_len.div_ceil(VAULT_BLOCK_CAPACITY).max(1);
        let allocated = self.allocate_blocks(needed_blocks)?;

        let mut padded = vec![0u8; needed_blocks * VAULT_BLOCK_CAPACITY];
        OsRng.fill_bytes(&mut padded[total_plain_len..]);
        padded[0..4].copy_from_slice(&(body_bytes.len() as u32).to_le_bytes());
        padded[4..4 + body_bytes.len()].copy_from_slice(&body_bytes);

        for (i, &local_blk) in allocated.iter().enumerate() {
            let mut plain = [0u8; VAULT_BLOCK_CAPACITY];
            plain
                .copy_from_slice(&padded[i * VAULT_BLOCK_CAPACITY..(i + 1) * VAULT_BLOCK_CAPACITY]);
            let enc = encrypt_block(&self.master_key, self.partition, local_blk, &plain)?;
            plain.zeroize();
            let off = file_offset(self.partition, self.blocks_per_partition, local_blk);
            self.file.seek(SeekFrom::Start(off))?;
            self.file.write_all(&enc)?;
        }
        padded.zeroize();
        Ok(allocated)
    }

    fn shred_blocks(&mut self, blocks: &[usize]) -> Result<(), VaultError> {
        let mut shred = [0u8; VAULT_BLOCK_SIZE];
        for &blk in blocks {
            OsRng.fill_bytes(&mut shred);
            let off = file_offset(self.partition, self.blocks_per_partition, blk);
            self.file.seek(SeekFrom::Start(off))?;
            self.file.write_all(&shred)?;
        }
        shred.zeroize();
        Ok(())
    }

    pub fn store_message(&mut self, msg: NewVaultMessage) -> Result<[u8; 16], VaultError> {
        let allocated = self.write_encrypted_body_blocks(&msg.body)?;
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
        let meta = VaultMessageMeta {
            id: msg.id,
            petname: msg.petname,
            direction: msg.direction,
            subject_preview,
            epoch_utc: msg.epoch_utc,
            burn_after_read: msg.burn_after_read,
            read: false,
            ttl_expiry_epoch: msg.ttl_expiry_epoch,
            data_blocks: allocated,
            folder,
            starred: false,
            labels: Vec::new(),
            snippet: make_snippet(&msg.body.body_text),
            to_target,
            has_attachments: !msg.body.attachments.is_empty(),
        };
        self.index.messages.push(meta);
        self.commit_index()?;
        Ok(msg.id)
    }

    /// Records a sent outbound message copy directly in the Sent folder.
    pub fn record_sent_message(&mut self, input: SentMessageInput) -> Result<[u8; 16], VaultError> {
        let allocated = self.write_encrypted_body_blocks(&input.body)?;
        let subject_preview: String = input.body.subject.chars().take(72).collect();
        let meta = VaultMessageMeta {
            id: input.id,
            petname: input.petname,
            direction: MessageDirection::Outbound,
            subject_preview,
            epoch_utc: input.epoch_utc,
            burn_after_read: input.burn_after_read,
            read: true,
            ttl_expiry_epoch: None,
            data_blocks: allocated,
            folder: MailFolder::Sent,
            starred: false,
            labels: Vec::new(),
            snippet: make_snippet(&input.body.body_text),
            to_target: input.to_target,
            has_attachments: !input.body.attachments.is_empty(),
        };
        self.index.messages.push(meta);
        self.commit_index()?;
        Ok(input.id)
    }

    /// Creates a new draft or replaces an existing draft, shredding superseded disk blocks.
    pub fn save_or_update_draft(
        &mut self,
        input: DraftMessageInput,
    ) -> Result<[u8; 16], VaultError> {
        let new_blocks = self.write_encrypted_body_blocks(&input.body)?;
        let subject_preview: String = input.body.subject.chars().take(72).collect();
        let snippet = make_snippet(&input.body.body_text);
        let has_attachments = !input.body.attachments.is_empty();
        let petname = input.to_target.trim().to_string();

        if let Some(existing_id) = input.draft_id {
            if let Some(pos) = self.index.messages.iter().position(|m| m.id == existing_id) {
                if self.index.messages[pos].folder != MailFolder::Drafts {
                    let _ = self.shred_blocks(&new_blocks);
                    return Err(VaultError::MessageNotFound);
                }
                let old_blocks =
                    std::mem::replace(&mut self.index.messages[pos].data_blocks, new_blocks);
                self.index.messages[pos].petname = petname;
                self.index.messages[pos].to_target = input.to_target;
                self.index.messages[pos].subject_preview = subject_preview;
                self.index.messages[pos].snippet = snippet;
                self.index.messages[pos].epoch_utc = input.epoch_utc;
                self.index.messages[pos].burn_after_read = input.burn_after_read;
                self.index.messages[pos].read = true;
                self.index.messages[pos].has_attachments = has_attachments;
                self.shred_blocks(&old_blocks)?;
                self.commit_index()?;
                return Ok(existing_id);
            }
        }

        let id = match input.draft_id {
            Some(id) => id,
            None => {
                let mut generated = [0u8; 16];
                OsRng.fill_bytes(&mut generated);
                generated
            }
        };
        let meta = VaultMessageMeta {
            id,
            petname,
            direction: MessageDirection::Outbound,
            subject_preview,
            epoch_utc: input.epoch_utc,
            burn_after_read: input.burn_after_read,
            read: true,
            ttl_expiry_epoch: None,
            data_blocks: new_blocks,
            folder: MailFolder::Drafts,
            starred: false,
            labels: Vec::new(),
            snippet,
            to_target: input.to_target,
            has_attachments,
        };
        self.index.messages.push(meta);
        self.commit_index()?;
        Ok(id)
    }

    /// Deletes a draft by ID and shreds its encrypted blocks with OS CSPRNG bytes.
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

    /// Applies bulk folder, star, read, or label updates to matching message IDs.
    pub fn update_messages(
        &mut self,
        ids: &[[u8; 16]],
        update: &MessageUpdate,
    ) -> Result<usize, VaultError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let cleaned_labels = update.labels.as_ref().map(|l| clean_labels(l));
        let mut updated = 0usize;
        for msg in &mut self.index.messages {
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
            self.commit_index()?;
        }
        Ok(updated)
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

        let mut flat = Vec::with_capacity(meta.data_blocks.len() * VAULT_BLOCK_CAPACITY);
        for &blk in &meta.data_blocks {
            let off = file_offset(self.partition, self.blocks_per_partition, blk);
            let mut raw = [0u8; VAULT_BLOCK_SIZE];
            self.file.seek(SeekFrom::Start(off))?;
            self.file.read_exact(&mut raw)?;
            let plain = decrypt_block(&self.master_key, self.partition, blk, &raw)?;
            flat.extend_from_slice(&plain);
        }
        if flat.len() < 4 {
            return Err(VaultError::Serialization);
        }
        let body_len = u32::from_le_bytes(flat[0..4].try_into().unwrap()) as usize;
        if 4 + body_len > flat.len() {
            return Err(VaultError::Serialization);
        }
        let body: VaultMessageBody =
            postcard::from_bytes(&flat[4..4 + body_len]).map_err(|_| VaultError::Serialization)?;
        flat.zeroize();

        let should_burn = meta.burn_after_read && trigger_burn;
        if should_burn {
            self.burn_message(msg_id)?;
        } else if !meta.read {
            self.index.messages[pos].read = true;
            meta.read = true;
            self.commit_index()?;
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
        let removed = self.index.messages.remove(pos);

        // Overwrite freed ciphertext blocks with fresh OS CSPRNG bytes to destroy all remnants.
        self.shred_blocks(&removed.data_blocks)?;
        self.commit_index()?;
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
