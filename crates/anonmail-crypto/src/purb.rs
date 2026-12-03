use crate::{CryptoError, PURB_LEN};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use core::fmt;
use rand_core::{OsRng, RngCore};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PURB_NONCE_LEN: usize = 24;
pub const PURB_TAG_LEN: usize = 16;
pub const PURB_PLAINTEXT_LEN: usize = PURB_LEN - PURB_NONCE_LEN - PURB_TAG_LEN;
pub const PURB_HEADER_LEN: usize = 120;
pub const PURB_CHUNK_CAPACITY: usize = PURB_PLAINTEXT_LEN - PURB_HEADER_LEN;
pub const MAX_CHUNK_PAYLOAD: usize = PURB_CHUNK_CAPACITY;
pub const MAX_CHUNKS_PER_MSG: usize = 1024;

pub const FLAG_BURN_AFTER_READ: u8 = 0x01;
pub const FLAG_PQ_RATCHET_CONTROL: u8 = 0x04;

pub const DEFAULT_MAX_PENDING_MESSAGES: usize = 64;
pub const DEFAULT_MAX_BUFFERED_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_ASSEMBLY_TTL_EPOCHS: u64 = 64;

const PURB_INNER_VERSION: u8 = 0x02;
const PURB_AEAD_DOMAIN: &[u8; 17] = b"nmep-v1-purb-aead";

fn purb_aead_aad(epoch: u64) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..17].copy_from_slice(PURB_AEAD_DOMAIN);
    aad[17..25].copy_from_slice(&epoch.to_le_bytes());
    aad
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecodedPurbChunk {
    pub msg_id: [u8; 16],
    pub chunk_idx: u16,
    pub total_chunks: u16,
    pub flags: u8,
    pub next_dh_pub: [u8; 32],
    pub merkle_root: [u8; 32],
    pub dv_mac: [u8; 32],
    pub payload: Vec<u8>,
}

impl fmt::Debug for DecodedPurbChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedPurbChunk")
            .field("chunk_idx", &self.chunk_idx)
            .field("total_chunks", &self.total_chunks)
            .field("flags", &self.flags)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl PartialEq for DecodedPurbChunk {
    fn eq(&self, other: &Self) -> bool {
        if self.chunk_idx != other.chunk_idx
            || self.total_chunks != other.total_chunks
            || self.flags != other.flags
            || self.payload.len() != other.payload.len()
        {
            return false;
        }
        let eq = self.msg_id.ct_eq(&other.msg_id)
            & self.next_dh_pub.ct_eq(&other.next_dh_pub)
            & self.merkle_root.ct_eq(&other.merkle_root)
            & self.dv_mac.ct_eq(&other.dv_mac)
            & self.payload.as_slice().ct_eq(other.payload.as_slice());
        bool::from(eq)
    }
}

impl Eq for DecodedPurbChunk {}

fn validate_chunk_bounds(
    chunk_idx: u16,
    total_chunks: u16,
    payload_len: usize,
) -> Result<(), CryptoError> {
    if total_chunks == 0 {
        return Err(CryptoError::MalformedPurb);
    }
    if (total_chunks as usize) > MAX_CHUNKS_PER_MSG {
        return Err(CryptoError::MessageTooLarge);
    }
    if chunk_idx >= total_chunks || payload_len > MAX_CHUNK_PAYLOAD {
        return Err(CryptoError::MalformedPurb);
    }
    Ok(())
}

// Length-framed per-chunk commitment binding msg_id, total_chunks, flags, chunk_idx, and slice lengths.
pub fn compute_message_merkle_root<S: AsRef<[u8]>>(
    msg_id: &[u8; 16],
    flags: u8,
    chunks: &[S],
) -> Result<[u8; 32], CryptoError> {
    if chunks.is_empty() {
        return Err(CryptoError::MalformedPurb);
    }
    if chunks.len() > MAX_CHUNKS_PER_MSG {
        return Err(CryptoError::MessageTooLarge);
    }
    let total_chunks = chunks.len() as u16;
    let mut root_hasher = blake3::Hasher::new_derive_key("nmep-v1-msg-root-v2");
    root_hasher.update(msg_id);
    root_hasher.update(&total_chunks.to_le_bytes());
    root_hasher.update(&[flags]);

    for (idx, chunk) in chunks.iter().enumerate() {
        let slice = chunk.as_ref();
        if slice.len() > MAX_CHUNK_PAYLOAD {
            return Err(CryptoError::MalformedPurb);
        }
        let mut leaf_hasher = blake3::Hasher::new_derive_key("nmep-v1-msg-chunk-leaf-v2");
        leaf_hasher.update(msg_id);
        leaf_hasher.update(&total_chunks.to_le_bytes());
        leaf_hasher.update(&[flags]);
        leaf_hasher.update(&(idx as u16).to_le_bytes());
        leaf_hasher.update(&(slice.len() as u64).to_le_bytes());
        leaf_hasher.update(slice);
        root_hasher.update(leaf_hasher.finalize().as_bytes());
    }

    Ok(*root_hasher.finalize().as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn compute_chunk_dv_mac(
    dv_mac_key: &[u8; 32],
    epoch: u64,
    msg_id: &[u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    next_dh_pub: &[u8; 32],
    merkle_root: &[u8; 32],
    payload: &[u8],
) -> Result<[u8; 32], CryptoError> {
    validate_chunk_bounds(chunk_idx, total_chunks, payload.len())?;
    let mut hasher = blake3::Hasher::new_keyed(dv_mac_key);
    hasher.update(&[PURB_INNER_VERSION]);
    hasher.update(&epoch.to_le_bytes());
    hasher.update(msg_id);
    hasher.update(&chunk_idx.to_le_bytes());
    hasher.update(&total_chunks.to_le_bytes());
    hasher.update(&[flags]);
    hasher.update(next_dh_pub);
    hasher.update(merkle_root);
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    Ok(*hasher.finalize().as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn seal_purb_chunk(
    purb_key: &[u8; 32],
    dv_mac_key: &[u8; 32],
    epoch: u64,
    msg_id: [u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    next_dh_pub: [u8; 32],
    merkle_root: [u8; 32],
    chunk_payload: &[u8],
) -> Result<[u8; PURB_LEN], CryptoError> {
    validate_chunk_bounds(chunk_idx, total_chunks, chunk_payload.len())?;

    let dv_mac = compute_chunk_dv_mac(
        dv_mac_key,
        epoch,
        &msg_id,
        chunk_idx,
        total_chunks,
        flags,
        &next_dh_pub,
        &merkle_root,
        chunk_payload,
    )?;

    let mut plain = Zeroizing::new([0u8; PURB_PLAINTEXT_LEN]);
    // Randomize unused tail bytes so padded chunks leak no length metadata.
    OsRng.fill_bytes(&mut plain[PURB_HEADER_LEN + chunk_payload.len()..]);

    plain[0] = PURB_INNER_VERSION;
    plain[1..17].copy_from_slice(&msg_id);
    plain[17..19].copy_from_slice(&chunk_idx.to_le_bytes());
    plain[19..21].copy_from_slice(&total_chunks.to_le_bytes());
    plain[21] = flags;
    plain[22..54].copy_from_slice(&next_dh_pub);
    plain[54..86].copy_from_slice(&merkle_root);
    plain[86..118].copy_from_slice(&dv_mac);
    plain[118..120].copy_from_slice(&(chunk_payload.len() as u16).to_le_bytes());
    plain[120..120 + chunk_payload.len()].copy_from_slice(chunk_payload);

    let mut nonce_bytes = [0u8; PURB_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = purb_aead_aad(epoch);

    let cipher = XChaCha20Poly1305::new(purb_key.into());
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce_bytes), &aad, &mut *plain)
        .map_err(|_| CryptoError::AeadFailed)?;

    let mut purb = [0u8; PURB_LEN];
    purb[0..PURB_NONCE_LEN].copy_from_slice(&nonce_bytes);
    purb[PURB_NONCE_LEN..PURB_NONCE_LEN + PURB_PLAINTEXT_LEN].copy_from_slice(&*plain);
    purb[PURB_NONCE_LEN + PURB_PLAINTEXT_LEN..].copy_from_slice(tag.as_slice());
    Ok(purb)
}

pub fn open_purb_chunk(
    purb: &[u8; PURB_LEN],
    purb_key: &[u8; 32],
    dv_mac_key: &[u8; 32],
    epoch: u64,
) -> Result<DecodedPurbChunk, CryptoError> {
    let nonce = XNonce::from_slice(&purb[0..PURB_NONCE_LEN]);
    let tag = Tag::from_slice(&purb[PURB_NONCE_LEN + PURB_PLAINTEXT_LEN..]);
    let aad = purb_aead_aad(epoch);

    let mut plain = Zeroizing::new([0u8; PURB_PLAINTEXT_LEN]);
    plain.copy_from_slice(&purb[PURB_NONCE_LEN..PURB_NONCE_LEN + PURB_PLAINTEXT_LEN]);

    let cipher = XChaCha20Poly1305::new(purb_key.into());
    cipher
        .decrypt_in_place_detached(nonce, &aad, &mut *plain, tag)
        .map_err(|_| CryptoError::AeadFailed)?;

    if plain[0] != PURB_INNER_VERSION {
        return Err(CryptoError::MalformedPurb);
    }

    let mut msg_id = [0u8; 16];
    msg_id.copy_from_slice(&plain[1..17]);
    let chunk_idx = u16::from_le_bytes(plain[17..19].try_into().unwrap());
    let total_chunks = u16::from_le_bytes(plain[19..21].try_into().unwrap());
    let flags = plain[21];

    let mut next_dh_pub = [0u8; 32];
    next_dh_pub.copy_from_slice(&plain[22..54]);

    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(&plain[54..86]);

    let mut dv_mac = [0u8; 32];
    dv_mac.copy_from_slice(&plain[86..118]);

    let chunk_len = u16::from_le_bytes(plain[118..120].try_into().unwrap()) as usize;
    validate_chunk_bounds(chunk_idx, total_chunks, chunk_len)?;

    let payload = plain[120..120 + chunk_len].to_vec();
    let expected_mac = compute_chunk_dv_mac(
        dv_mac_key,
        epoch,
        &msg_id,
        chunk_idx,
        total_chunks,
        flags,
        &next_dh_pub,
        &merkle_root,
        &payload,
    )?;
    if !constant_time_eq_32(&dv_mac, &expected_mac) {
        return Err(CryptoError::InvalidMac);
    }

    Ok(DecodedPurbChunk {
        msg_id,
        chunk_idx,
        total_chunks,
        flags,
        next_dh_pub,
        merkle_root,
        dv_mac,
        payload,
    })
}

pub type PlannedPurbChunks = ([u8; 16], [u8; 32], Vec<Vec<u8>>);

pub fn plan_purb_chunks(full_payload: &[u8], flags: u8) -> Result<PlannedPurbChunks, CryptoError> {
    let slices: Vec<Vec<u8>> = if full_payload.is_empty() {
        vec![Vec::new()]
    } else {
        full_payload
            .chunks(PURB_CHUNK_CAPACITY)
            .map(|c| c.to_vec())
            .collect()
    };
    if slices.len() > MAX_CHUNKS_PER_MSG {
        return Err(CryptoError::MessageTooLarge);
    }
    let mut msg_id = [0u8; 16];
    OsRng.fill_bytes(&mut msg_id);
    let merkle_root = compute_message_merkle_root(&msg_id, flags, &slices)?;
    Ok((msg_id, merkle_root, slices))
}

struct PartialMessage {
    total_chunks: u16,
    merkle_root: [u8; 32],
    flags: u8,
    last_seen_epoch: u64,
    bytes: usize,
    chunks: BTreeMap<u16, Zeroizing<Vec<u8>>>,
}

impl Drop for PartialMessage {
    fn drop(&mut self) {
        self.merkle_root.zeroize();
        self.chunks.clear();
        self.bytes = 0;
    }
}

pub struct ChunkAssembler {
    pending: BTreeMap<(u64, [u8; 16]), PartialMessage>,
    buffered_bytes: usize,
    max_pending_messages: usize,
    max_buffered_bytes: usize,
    ttl_epochs: u64,
}

impl fmt::Debug for ChunkAssembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkAssembler")
            .field("pending_messages", &self.pending.len())
            .field("buffered_bytes", &self.buffered_bytes)
            .field("max_pending_messages", &self.max_pending_messages)
            .field("max_buffered_bytes", &self.max_buffered_bytes)
            .field("ttl_epochs", &self.ttl_epochs)
            .finish()
    }
}

impl Default for ChunkAssembler {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_MAX_PENDING_MESSAGES,
            DEFAULT_MAX_BUFFERED_BYTES,
            DEFAULT_ASSEMBLY_TTL_EPOCHS,
        )
    }
}

impl Drop for ChunkAssembler {
    fn drop(&mut self) {
        self.pending.clear();
        self.buffered_bytes = 0;
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AssembledMessage {
    pub msg_id: [u8; 16],
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl fmt::Debug for AssembledMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssembledMessage")
            .field("flags", &self.flags)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl PartialEq for AssembledMessage {
    fn eq(&self, other: &Self) -> bool {
        if self.flags != other.flags || self.payload.len() != other.payload.len() {
            return false;
        }
        bool::from(
            self.msg_id.ct_eq(&other.msg_id)
                & self.payload.as_slice().ct_eq(other.payload.as_slice()),
        )
    }
}

impl Eq for AssembledMessage {}

impl ChunkAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(
        max_pending_messages: usize,
        max_buffered_bytes: usize,
        ttl_epochs: u64,
    ) -> Self {
        Self {
            pending: BTreeMap::new(),
            buffered_bytes: 0,
            max_pending_messages,
            max_buffered_bytes,
            ttl_epochs,
        }
    }

    pub fn pending_messages(&self) -> usize {
        self.pending.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub fn evict_expired(&mut self, current_epoch: u64) -> usize {
        let mut expired_keys = Vec::new();
        for (&key, entry) in &self.pending {
            if current_epoch.saturating_sub(entry.last_seen_epoch) > self.ttl_epochs {
                expired_keys.push(key);
            }
        }
        let evicted = expired_keys.len();
        for key in expired_keys {
            if let Some(removed) = self.pending.remove(&key) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(removed.bytes);
            }
        }
        evicted
    }

    pub fn push_chunk(
        &mut self,
        epoch: u64,
        chunk: DecodedPurbChunk,
    ) -> Result<Option<AssembledMessage>, CryptoError> {
        self.push_chunk_scoped(0, epoch, chunk)
    }

    // Validates headers, flags, duplicates, bounds, and final commitment before mutating or evicting pending state.
    pub fn push_chunk_scoped(
        &mut self,
        contact_scope: u64,
        epoch: u64,
        mut chunk: DecodedPurbChunk,
    ) -> Result<Option<AssembledMessage>, CryptoError> {
        self.evict_expired(epoch);
        validate_chunk_bounds(chunk.chunk_idx, chunk.total_chunks, chunk.payload.len())?;

        let msg_id = chunk.msg_id;
        let key = (contact_scope, msg_id);

        if chunk.total_chunks == 1 {
            if self.pending.contains_key(&key) {
                return Err(CryptoError::MalformedPurb);
            }
            let actual_root = compute_message_merkle_root(&msg_id, chunk.flags, &[&chunk.payload])?;
            if !constant_time_eq_32(&actual_root, &chunk.merkle_root) {
                return Err(CryptoError::MalformedPurb);
            }
            let payload = core::mem::take(&mut chunk.payload);
            return Ok(Some(AssembledMessage {
                msg_id,
                flags: chunk.flags,
                payload,
            }));
        }

        if let Some(entry) = self.pending.get(&key) {
            if entry.total_chunks != chunk.total_chunks
                || entry.flags != chunk.flags
                || !constant_time_eq_32(&entry.merkle_root, &chunk.merkle_root)
            {
                return Err(CryptoError::MalformedPurb);
            }
            if entry.chunks.contains_key(&chunk.chunk_idx) {
                return Err(CryptoError::MalformedPurb);
            }

            let completing = entry.chunks.len() + 1 == entry.total_chunks as usize;
            if completing {
                let mut ordered: Vec<&[u8]> = Vec::with_capacity(entry.total_chunks as usize);
                for idx in 0..entry.total_chunks {
                    if idx == chunk.chunk_idx {
                        ordered.push(chunk.payload.as_slice());
                    } else {
                        let part = entry
                            .chunks
                            .get(&idx)
                            .ok_or(CryptoError::MalformedPurb)?;
                        ordered.push(part.as_slice());
                    }
                }
                let actual_root = compute_message_merkle_root(&msg_id, entry.flags, &ordered)?;
                if !constant_time_eq_32(&actual_root, &entry.merkle_root) {
                    return Err(CryptoError::MalformedPurb);
                }

                let completed = self.pending.remove(&key).unwrap();
                self.buffered_bytes = self.buffered_bytes.saturating_sub(completed.bytes);
                let mut full = Vec::with_capacity(completed.bytes + chunk.payload.len());
                for idx in 0..completed.total_chunks {
                    if idx == chunk.chunk_idx {
                        full.extend_from_slice(&chunk.payload);
                    } else if let Some(part) = completed.chunks.get(&idx) {
                        full.extend_from_slice(part);
                    }
                }
                return Ok(Some(AssembledMessage {
                    msg_id,
                    flags: completed.flags,
                    payload: full,
                }));
            }

            let new_buffered = self
                .buffered_bytes
                .checked_add(chunk.payload.len())
                .ok_or(CryptoError::ResourceLimitExceeded)?;
            if new_buffered > self.max_buffered_bytes {
                return Err(CryptoError::ResourceLimitExceeded);
            }

            let entry_mut = self.pending.get_mut(&key).unwrap();
            let part_len = chunk.payload.len();
            let payload = core::mem::take(&mut chunk.payload);
            entry_mut.chunks.insert(chunk.chunk_idx, Zeroizing::new(payload));
            entry_mut.bytes += part_len;
            entry_mut.last_seen_epoch = entry_mut.last_seen_epoch.max(epoch);
            self.buffered_bytes = new_buffered;
            return Ok(None);
        }

        if self.pending.len() >= self.max_pending_messages {
            return Err(CryptoError::ResourceLimitExceeded);
        }
        let new_buffered = self
            .buffered_bytes
            .checked_add(chunk.payload.len())
            .ok_or(CryptoError::ResourceLimitExceeded)?;
        if new_buffered > self.max_buffered_bytes {
            return Err(CryptoError::ResourceLimitExceeded);
        }

        let part_len = chunk.payload.len();
        let payload = core::mem::take(&mut chunk.payload);
        let mut chunks = BTreeMap::new();
        chunks.insert(chunk.chunk_idx, Zeroizing::new(payload));
        self.pending.insert(
            key,
            PartialMessage {
                total_chunks: chunk.total_chunks,
                merkle_root: chunk.merkle_root,
                flags: chunk.flags,
                last_seen_epoch: epoch,
                bytes: part_len,
                chunks,
            },
        );
        self.buffered_bytes = new_buffered;
        Ok(None)
    }
}

pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

pub fn constant_time_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    bool::from(a.ct_eq(b))
}
