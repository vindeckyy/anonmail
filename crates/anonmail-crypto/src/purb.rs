use crate::{CryptoError, PURB_LEN};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use std::collections::BTreeMap;

pub const PURB_NONCE_LEN: usize = 24;
pub const PURB_TAG_LEN: usize = 16;
pub const PURB_PLAINTEXT_LEN: usize = PURB_LEN - PURB_NONCE_LEN - PURB_TAG_LEN; // 4056 bytes
pub const PURB_HEADER_LEN: usize = 120;
pub const PURB_CHUNK_CAPACITY: usize = PURB_PLAINTEXT_LEN - PURB_HEADER_LEN; // 3936 bytes
pub const MAX_CHUNKS_PER_MSG: usize = 1024;

pub const FLAG_BURN_AFTER_READ: u8 = 0x01;
pub const FLAG_HAS_DH_ROTATION: u8 = 0x02;

#[derive(Clone, Debug, PartialEq, Eq)]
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

pub fn compute_message_merkle_root(full_payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-msg-root");
    hasher.update(full_payload);
    *hasher.finalize().as_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn compute_chunk_dv_mac(
    dv_mac_key: &[u8; 32],
    msg_id: &[u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    next_dh_pub: &[u8; 32],
    merkle_root: &[u8; 32],
    payload: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(dv_mac_key);
    hasher.update(&[0x01]);
    hasher.update(msg_id);
    hasher.update(&chunk_idx.to_le_bytes());
    hasher.update(&total_chunks.to_le_bytes());
    hasher.update(&[flags]);
    hasher.update(next_dh_pub);
    hasher.update(merkle_root);
    hasher.update(&(payload.len() as u16).to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn seal_purb_chunk(
    purb_key: &[u8; 32],
    dv_mac_key: &[u8; 32],
    msg_id: [u8; 16],
    chunk_idx: u16,
    total_chunks: u16,
    flags: u8,
    next_dh_pub: [u8; 32],
    merkle_root: [u8; 32],
    chunk_payload: &[u8],
) -> Result<[u8; PURB_LEN], CryptoError> {
    if chunk_payload.len() > PURB_CHUNK_CAPACITY || total_chunks == 0 || chunk_idx >= total_chunks {
        return Err(CryptoError::MalformedPurb);
    }

    let dv_mac = compute_chunk_dv_mac(
        dv_mac_key,
        &msg_id,
        chunk_idx,
        total_chunks,
        flags,
        &next_dh_pub,
        &merkle_root,
        chunk_payload,
    );

    let mut plain = [0u8; PURB_PLAINTEXT_LEN];
    // Fill trailing unused capacity with CSPRNG bytes so padded length conveys zero information.
    OsRng.fill_bytes(&mut plain[PURB_HEADER_LEN + chunk_payload.len()..]);

    plain[0] = 0x01;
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

    let cipher = XChaCha20Poly1305::new(purb_key.into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), plain.as_slice())
        .map_err(|_| CryptoError::AeadFailed)?;

    debug_assert_eq!(ciphertext.len(), PURB_PLAINTEXT_LEN + PURB_TAG_LEN);
    let mut purb = [0u8; PURB_LEN];
    purb[0..PURB_NONCE_LEN].copy_from_slice(&nonce_bytes);
    purb[PURB_NONCE_LEN..].copy_from_slice(&ciphertext);
    Ok(purb)
}

pub fn open_purb_chunk(
    purb: &[u8; PURB_LEN],
    purb_key: &[u8; 32],
    dv_mac_key: &[u8; 32],
) -> Result<DecodedPurbChunk, CryptoError> {
    let nonce = XNonce::from_slice(&purb[0..PURB_NONCE_LEN]);
    let cipher = XChaCha20Poly1305::new(purb_key.into());
    let plain = cipher
        .decrypt(nonce, &purb[PURB_NONCE_LEN..])
        .map_err(|_| CryptoError::AeadFailed)?;

    if plain.len() != PURB_PLAINTEXT_LEN || plain[0] != 0x01 {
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
    if chunk_len > PURB_CHUNK_CAPACITY || total_chunks == 0 || chunk_idx >= total_chunks {
        return Err(CryptoError::MalformedPurb);
    }

    let payload = plain[120..120 + chunk_len].to_vec();
    let expected_mac = compute_chunk_dv_mac(
        dv_mac_key,
        &msg_id,
        chunk_idx,
        total_chunks,
        flags,
        &next_dh_pub,
        &merkle_root,
        &payload,
    );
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

pub fn plan_purb_chunks(full_payload: &[u8]) -> Result<PlannedPurbChunks, CryptoError> {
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
    let merkle_root = compute_message_merkle_root(full_payload);
    Ok((msg_id, merkle_root, slices))
}

#[derive(Clone, Debug)]
struct PartialMessage {
    total_chunks: u16,
    merkle_root: [u8; 32],
    flags: u8,
    chunks: BTreeMap<u16, Vec<u8>>,
}

#[derive(Default, Debug)]
pub struct ChunkAssembler {
    pending: BTreeMap<[u8; 16], PartialMessage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledMessage {
    pub msg_id: [u8; 16],
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl ChunkAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_chunk(
        &mut self,
        chunk: DecodedPurbChunk,
    ) -> Result<Option<AssembledMessage>, CryptoError> {
        if chunk.total_chunks as usize > MAX_CHUNKS_PER_MSG {
            return Err(CryptoError::MessageTooLarge);
        }
        let msg_id = chunk.msg_id;
        let entry = self
            .pending
            .entry(msg_id)
            .or_insert_with(|| PartialMessage {
                total_chunks: chunk.total_chunks,
                merkle_root: chunk.merkle_root,
                flags: chunk.flags,
                chunks: BTreeMap::new(),
            });

        if entry.total_chunks != chunk.total_chunks || entry.merkle_root != chunk.merkle_root {
            return Err(CryptoError::MalformedPurb);
        }

        entry.chunks.insert(chunk.chunk_idx, chunk.payload);

        if entry.chunks.len() == entry.total_chunks as usize {
            let completed = self.pending.remove(&msg_id).unwrap();
            let mut full = Vec::new();
            for idx in 0..completed.total_chunks {
                let part = completed
                    .chunks
                    .get(&idx)
                    .ok_or(CryptoError::MalformedPurb)?;
                full.extend_from_slice(part);
            }
            let actual_root = compute_message_merkle_root(&full);
            if !constant_time_eq_32(&actual_root, &completed.merkle_root) {
                return Err(CryptoError::MalformedPurb);
            }
            return Ok(Some(AssembledMessage {
                msg_id,
                flags: completed.flags,
                payload: full,
            }));
        }

        Ok(None)
    }
}

pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
