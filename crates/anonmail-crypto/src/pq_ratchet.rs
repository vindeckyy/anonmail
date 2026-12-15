use crate::{
    elligator2,
    purb::{constant_time_eq_32, seal_purb_chunk, PURB_NONCE_LEN, PURB_TAG_LEN},
    CryptoError, MAX_DOMAIN_BITS, MIN_DOMAIN_BITS, PURB_LEN,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use core::fmt;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const INVITE_PREFIX: &str = "nmep1:";
pub const INVITE_BUNDLE_VERSION: u8 = 2;
pub const DEFAULT_INVITE_TTL_EPOCHS: u64 = 2880;
pub const MAX_INVITE_URI_LEN: usize = 8192;
pub const MAX_QUORUM_HINTS: usize = 16;
pub const MAX_QUORUM_HINT_LEN: usize = 256;
pub const MAX_PQ_REKEY_WIRE_LEN: usize = 1280;
pub const MAX_SKIP_EPOCHS: u64 = 32;
pub const INTRO_BUCKET_SIZE: usize = 8;
pub const PQ_REKEY_EPOCH_INTERVAL: u64 = 128;

const INTRO_INNER_TAG_V2: u8 = 0xA2;
const MAX_INTRO_ALIAS_LEN: usize = 32;
const INTRO_OUTER_HEADER_LEN: usize = 32 + ml_kem_768::CT_LEN;
const INTRO_INNER_CT_LEN: usize = PURB_LEN - PURB_NONCE_LEN - INTRO_OUTER_HEADER_LEN;
const INTRO_INNER_PLAINTEXT_LEN: usize = INTRO_INNER_CT_LEN - PURB_TAG_LEN;
const INTRO_INNER_HEADER_LEN: usize = 1 + 8 + 32 + 32 + 1;

const GGM_BLOCK0_DEPTH: u8 = 10;
const GGM_MAX_BLOCK: u8 = 54;
const MAX_KEYGEN_ATTEMPTS: usize = 256;

fn is_ge_curve25519_prime(u: &[u8; 32]) -> bool {
    // Field prime p = 2^255 - 19: little-endian [0xed, 0xff, ..., 0xff, 0x7f].
    let mut middle_all_ff = 0xffu8;
    for &b in &u[1..31] {
        middle_all_ff &= b;
    }
    let high_eq_7f = u[31].ct_eq(&0x7f);
    let mid_eq_ff = middle_all_ff.ct_eq(&0xff);
    let low_ge_ed = u[0] >= 0xed;
    bool::from(high_eq_7f & mid_eq_ff) && low_ge_ed
}

// Rejects non-canonical u-coordinates (>= 2^255 - 19 or MSB set), reflection, and non-contributory DH.
pub fn checked_x25519(
    secret: &X25519Secret,
    peer_bytes: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if (peer_bytes[31] & 0x80) != 0 || is_ge_curve25519_prime(peer_bytes) {
        return Err(CryptoError::InvalidKey);
    }
    let my_pub = X25519Public::from(secret).to_bytes();
    if bool::from(peer_bytes.ct_eq(&my_pub)) {
        return Err(CryptoError::InvalidKey);
    }
    let shared = secret.diffie_hellman(&X25519Public::from(*peer_bytes));
    if !shared.was_contributory() || bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

fn validate_x25519_pubkey(peer_bytes: &[u8; 32]) -> Result<(), CryptoError> {
    if (peer_bytes[31] & 0x80) != 0 || is_ge_curve25519_prime(peer_bytes) {
        return Err(CryptoError::InvalidKey);
    }
    // Any clamped Curve25519 scalar annihilates every order-1/2/4/8 low-order point.
    let probe = X25519Secret::from([0x09u8; 32]);
    let shared = probe.diffie_hellman(&X25519Public::from(*peer_bytes));
    if !shared.was_contributory() || bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(())
}

fn validate_domain_bits(domain_bits: u8) -> Result<usize, CryptoError> {
    if !(MIN_DOMAIN_BITS..=MAX_DOMAIN_BITS).contains(&domain_bits) {
        return Err(CryptoError::InvalidDomainBits(domain_bits));
    }
    Ok(1usize << domain_bits)
}

fn validate_num_slots(num_slots: usize) -> Result<u8, CryptoError> {
    if !num_slots.is_power_of_two() {
        return Err(CryptoError::InvalidDomainBits(0));
    }
    let bits = num_slots.trailing_zeros().min(u8::MAX as u32) as u8;
    if !(MIN_DOMAIN_BITS..=MAX_DOMAIN_BITS).contains(&bits) {
        return Err(CryptoError::InvalidDomainBits(bits));
    }
    Ok(bits)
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

fn osrng_uniform_below(bound: usize) -> Result<usize, CryptoError> {
    debug_assert!(bound > 0);
    let b = bound as u64;
    let rem = (u64::MAX - b + 1) % b;
    let mut buf = Zeroizing::new([0u8; 8]);
    loop {
        OsRng
            .try_fill_bytes(&mut *buf)
            .map_err(|_| CryptoError::Rng)?;
        let v = u64::from_le_bytes(*buf);
        if v >= rem {
            return Ok((v % b) as usize);
        }
    }
}

fn encode_expiry_into(h: &mut blake3::Hasher, expires_epoch: Option<u64>, requires_auth: bool) {
    match expires_epoch {
        Some(exp) => {
            h.update(&[1u8]);
            h.update(&exp.to_le_bytes());
        }
        None => {
            h.update(&[0u8]);
            h.update(&[0u8; 8]);
        }
    }
    h.update(&[u8::from(requires_auth)]);
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteBundle {
    pub version: u8,
    pub x25519_pub: [u8; 32],
    pub ml_kem_ek: Vec<u8>,
    pub intro_seed: [u8; 32],
    pub quorum_hints: Vec<String>,
    pub expires_epoch: Option<u64>,
    pub requires_auth_token: bool,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingContactInvite {
    x25519_sec: [u8; 32],
    ml_kem_dk: Vec<u8>,
    ml_kem_ek_hash: [u8; 32],
    pub intro_seed: [u8; 32],
    pub quorum_hints: Vec<String>,
    invite_auth_token: Option<[u8; 32]>,
    pub expires_epoch: Option<u64>,
}

impl fmt::Debug for PendingContactInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingContactInvite")
            .field("x25519_sec", &"[REDACTED]")
            .field("ml_kem_dk_len", &self.ml_kem_dk.len())
            .field("quorum_hints", &self.quorum_hints)
            .field("requires_auth_token", &self.invite_auth_token.is_some())
            .field("expires_epoch", &self.expires_epoch)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub enum RecvCandidateKind {
    Current,
    StagedDhPrimary,
    StagedDhAlt,
    StagedPq,
    StagedPqDhPrimary,
    StagedPqDhAlt,
    StagedPqDhOrderAlt,
    SkippedCurrent,
    SkippedPreRotation,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EpochSlotMaterial {
    pub epoch: u64,
    pub slot_primary: usize,
    pub slot_secondary: usize,
    pub purb_key: [u8; 32],
    pub dv_mac_key: [u8; 32],
    pair_slot_key: [u8; 32],
    pub used_staged_dh: bool,
    pub candidate_kind: RecvCandidateKind,
    pub pq_gen: u64,
}

impl EpochSlotMaterial {
    /// Derives the primary secret slot index for quorum pair `pair_idx` (`>= 0`) directly
    /// from the per-epoch `pair_slot_key` (derived from `epoch_secret`).
    pub fn derive_pair_slot(&self, pair_idx: usize, domain_bits: u8) -> Result<usize, CryptoError> {
        let (primary, _) = self.derive_pair_slots(pair_idx, domain_bits)?;
        Ok(primary)
    }

    /// Derives a distinct `(primary, secondary)` pair of secret slot indices for quorum pair
    /// `pair_idx` (`>= 0`) directly from the per-epoch `pair_slot_key`.
    pub fn derive_pair_slots(
        &self,
        pair_idx: usize,
        domain_bits: u8,
    ) -> Result<(usize, usize), CryptoError> {
        let num_slots = validate_domain_bits(domain_bits)?;
        derive_distinct_pair_slots(&self.pair_slot_key, self.epoch, pair_idx, num_slots)
    }
}

impl fmt::Debug for EpochSlotMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochSlotMaterial")
            .field("epoch", &self.epoch)
            .field("slot_primary", &self.slot_primary)
            .field("slot_secondary", &self.slot_secondary)
            .field("purb_key", &"[REDACTED]")
            .field("dv_mac_key", &"[REDACTED]")
            .field("pair_slot_key", &"[REDACTED]")
            .field("used_staged_dh", &self.used_staged_dh)
            .field("candidate_kind", &self.candidate_kind)
            .field("pq_gen", &self.pq_gen)
            .finish()
    }
}

impl PartialEq for EpochSlotMaterial {
    fn eq(&self, other: &Self) -> bool {
        if self.epoch != other.epoch
            || self.slot_primary != other.slot_primary
            || self.slot_secondary != other.slot_secondary
            || self.used_staged_dh != other.used_staged_dh
            || self.candidate_kind != other.candidate_kind
            || self.pq_gen != other.pq_gen
        {
            return false;
        }
        bool::from(
            self.purb_key.ct_eq(&other.purb_key)
                & self.dv_mac_key.ct_eq(&other.dv_mac_key)
                & self.pair_slot_key.ct_eq(&other.pair_slot_key),
        )
    }
}

impl Eq for EpochSlotMaterial {}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IntroSlotMaterial {
    pub epoch: u64,
    pub slot_primary: usize,
    pub slot_secondary: usize,
    pub slots: [usize; INTRO_BUCKET_SIZE],
    pub outer_mask_key: [u8; 32],
}

impl fmt::Debug for IntroSlotMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntroSlotMaterial")
            .field("epoch", &self.epoch)
            .field("slots", &self.slots)
            .field("outer_mask_key", &"[REDACTED]")
            .finish()
    }
}

impl PartialEq for IntroSlotMaterial {
    fn eq(&self, other: &Self) -> bool {
        if self.epoch != other.epoch
            || self.slot_primary != other.slot_primary
            || self.slot_secondary != other.slot_secondary
            || self.slots != other.slots
        {
            return false;
        }
        bool::from(self.outer_mask_key.ct_eq(&other.outer_mask_key))
    }
}

impl Eq for IntroSlotMaterial {}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct GgmNode {
    rel_depth: u8,
    prefix: u64,
    seed: [u8; 32],
}

// Exponential-block forward-secure GGM tree supporting O(log delta) jumps across 0..=u64::MAX.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct EpochKeyTree {
    base_epoch: u64,
    min_offset: u64,
    block_idx: u8,
    exhausted: bool,
    next_spine_seed: Option<[u8; 32]>,
    frontier: Vec<GgmNode>,
}

fn ggm_block_spec(block_idx: u8) -> (u8, u64) {
    if block_idx == 0 {
        (GGM_BLOCK0_DEPTH, 0)
    } else {
        let depth = 9 + block_idx;
        (depth, 1u64 << depth)
    }
}

fn ggm_block_for_offset(offset: u64) -> (u8, u8, u64) {
    if offset < (1u64 << GGM_BLOCK0_DEPTH) {
        (0, GGM_BLOCK0_DEPTH, offset)
    } else {
        let msb_pos = (63 - offset.leading_zeros()) as u8;
        let block_idx = msb_pos - 9;
        let (depth, start) = ggm_block_spec(block_idx);
        (block_idx, depth, offset - start)
    }
}

fn ggm_spine_step(
    spine_seed: &[u8; 32],
    block_idx: u8,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-ggm-spine-v2"));
    h.update(spine_seed);
    h.update(&[block_idx]);
    let mut xof = Zeroizing::new(h.finalize_xof());
    let mut out = Zeroizing::new([0u8; 64]);
    xof.fill(&mut *out);
    let mut tree_root = Zeroizing::new([0u8; 32]);
    let mut next_spine = Zeroizing::new([0u8; 32]);
    tree_root.copy_from_slice(&out[..32]);
    next_spine.copy_from_slice(&out[32..]);
    (tree_root, next_spine)
}

fn ggm_split_node(
    seed: &[u8; 32],
    block_idx: u8,
    rel_depth: u8,
    prefix: u64,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-ggm-split-v2"));
    h.update(seed);
    h.update(&[block_idx, rel_depth]);
    h.update(&prefix.to_le_bytes());
    let mut xof = Zeroizing::new(h.finalize_xof());
    let mut out = Zeroizing::new([0u8; 64]);
    xof.fill(&mut *out);
    let mut left = Zeroizing::new([0u8; 32]);
    let mut right = Zeroizing::new([0u8; 32]);
    left.copy_from_slice(&out[..32]);
    right.copy_from_slice(&out[32..]);
    (left, right)
}

fn ggm_leaf_secret(seed: &[u8; 32], epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-ggm-leaf-v2"));
    h.update(seed);
    h.update(&epoch.to_le_bytes());
    let mut hash = h.finalize();
    let out = Zeroizing::new(*hash.as_bytes());
    hash.zeroize();
    out
}

fn ggm_node_range(node: &GgmNode, block_depth: u8) -> (u64, u64) {
    let height = block_depth - node.rel_depth;
    let start = node.prefix << height;
    let mask = (1u64 << height) - 1;
    (start, start | mask)
}

fn ggm_descend(
    start_seed: &[u8; 32],
    block_idx: u8,
    block_depth: u8,
    start_rel_depth: u8,
    start_prefix: u64,
    local_offset: u64,
    epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let mut cur_seed = Zeroizing::new(*start_seed);
    let mut prefix = start_prefix;
    for d in start_rel_depth..block_depth {
        let bit = (local_offset >> (block_depth - 1 - d)) & 1;
        let (left, right) = ggm_split_node(&cur_seed, block_idx, d, prefix);
        if bit == 0 {
            cur_seed = left;
            prefix <<= 1;
        } else {
            cur_seed = right;
            prefix = (prefix << 1) | 1;
        }
    }
    ggm_leaf_secret(&cur_seed, epoch)
}

impl EpochKeyTree {
    fn new(base_epoch: u64, chain_seed: &[u8; 32]) -> Self {
        if base_epoch == u64::MAX {
            return Self {
                base_epoch,
                min_offset: u64::MAX,
                block_idx: GGM_MAX_BLOCK,
                exhausted: true,
                next_spine_seed: None,
                frontier: Vec::new(),
            };
        }
        let (block0_root, next_spine) = ggm_spine_step(chain_seed, 0);
        let mut tree = Self {
            base_epoch,
            min_offset: 0,
            block_idx: 0,
            exhausted: false,
            next_spine_seed: Some(*next_spine),
            frontier: vec![GgmNode {
                rel_depth: 0,
                prefix: 0,
                seed: *block0_root,
            }],
        };
        // Valid message epochs are strictly greater than base_epoch, so offset 0 is pruned immediately.
        tree.advance_offset(1);
        tree
    }

    fn validate(&self) -> Result<(), CryptoError> {
        if self.block_idx > GGM_MAX_BLOCK || self.frontier.len() > 64 {
            return Err(CryptoError::Serialization);
        }
        let (block_depth, _) = ggm_block_spec(self.block_idx);
        for node in &self.frontier {
            if node.rel_depth > block_depth {
                return Err(CryptoError::Serialization);
            }
            if node.prefix >= (1u64 << node.rel_depth) {
                return Err(CryptoError::Serialization);
            }
        }
        Ok(())
    }

    fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    fn min_epoch(&self) -> u64 {
        if self.exhausted {
            u64::MAX
        } else {
            self.base_epoch.saturating_add(self.min_offset)
        }
    }

    fn derive_epoch_secret(&self, epoch: u64) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if self.exhausted {
            return Err(CryptoError::EpochExpired(epoch));
        }
        let offset = epoch
            .checked_sub(self.base_epoch)
            .ok_or(CryptoError::EpochExpired(epoch))?;
        if offset == 0 || offset < self.min_offset {
            return Err(CryptoError::EpochExpired(epoch));
        }

        let (target_block, target_depth, local_offset) = ggm_block_for_offset(offset);
        if target_block < self.block_idx {
            return Err(CryptoError::EpochExpired(epoch));
        }

        if target_block == self.block_idx {
            for node in &self.frontier {
                let (start, end) = ggm_node_range(node, target_depth);
                if local_offset >= start && local_offset <= end {
                    return Ok(ggm_descend(
                        &node.seed,
                        target_block,
                        target_depth,
                        node.rel_depth,
                        node.prefix,
                        local_offset,
                        epoch,
                    ));
                }
            }
            return Err(CryptoError::EpochExpired(epoch));
        }

        let mut spine = Zeroizing::new(
            self.next_spine_seed
                .ok_or(CryptoError::EpochExpired(epoch))?,
        );
        let mut b = self.block_idx + 1;
        while b < target_block {
            let (_discard_root, next_s) = ggm_spine_step(&spine, b);
            spine = next_s;
            b += 1;
        }
        let (target_root, _next_s) = ggm_spine_step(&spine, target_block);
        Ok(ggm_descend(
            &target_root,
            target_block,
            target_depth,
            0,
            0,
            local_offset,
            epoch,
        ))
    }

    fn mark_exhausted(&mut self) {
        self.frontier.clear();
        if let Some(ref mut s) = self.next_spine_seed {
            s.zeroize();
        }
        self.next_spine_seed = None;
        self.exhausted = true;
        self.block_idx = GGM_MAX_BLOCK;
        self.min_offset = u64::MAX;
    }

    fn advance_past(&mut self, consumed_epoch: u64) {
        match consumed_epoch.checked_add(1) {
            Some(next_min) => self.advance_to(next_min),
            None => self.mark_exhausted(),
        }
    }

    fn advance_to(&mut self, new_min_epoch: u64) {
        if self.exhausted {
            return;
        }
        let Some(target_offset) = new_min_epoch.checked_sub(self.base_epoch) else {
            return;
        };
        self.advance_offset(target_offset);
    }

    fn advance_offset(&mut self, new_min_offset: u64) {
        if self.exhausted || new_min_offset <= self.min_offset {
            return;
        }

        let (target_block, target_depth, local_offset) = ggm_block_for_offset(new_min_offset);

        if target_block > self.block_idx {
            self.frontier.clear();
            let Some(raw_spine) = self.next_spine_seed.as_mut() else {
                self.min_offset = new_min_offset;
                self.block_idx = target_block;
                return;
            };
            let mut spine = Zeroizing::new(*raw_spine);
            raw_spine.zeroize();
            self.next_spine_seed = None;

            let mut b = self.block_idx + 1;
            while b < target_block {
                let (_discard_root, next_s) = ggm_spine_step(&spine, b);
                spine = next_s;
                b += 1;
            }
            let (target_root, next_s) = ggm_spine_step(&spine, target_block);
            self.block_idx = target_block;
            self.next_spine_seed = if target_block < GGM_MAX_BLOCK {
                Some(*next_s)
            } else {
                None
            };
            self.frontier.push(GgmNode {
                rel_depth: 0,
                prefix: 0,
                seed: *target_root,
            });
        }

        let old_frontier = core::mem::take(&mut self.frontier);
        let mut new_frontier = Vec::with_capacity(target_depth as usize);
        for node in old_frontier {
            let (start, end) = ggm_node_range(&node, target_depth);
            if end < local_offset {
                drop(node);
            } else if start >= local_offset {
                new_frontier.push(node);
            } else {
                let mut cur_depth = node.rel_depth;
                let mut cur_prefix = node.prefix;
                let mut cur_seed = Zeroizing::new(node.seed);
                drop(node);

                while cur_depth < target_depth {
                    let bit = (local_offset >> (target_depth - 1 - cur_depth)) & 1;
                    let (left, right) =
                        ggm_split_node(&cur_seed, target_block, cur_depth, cur_prefix);
                    cur_depth += 1;
                    if bit == 0 {
                        new_frontier.push(GgmNode {
                            rel_depth: cur_depth,
                            prefix: (cur_prefix << 1) | 1,
                            seed: *right,
                        });
                        cur_seed = left;
                        cur_prefix <<= 1;
                    } else {
                        cur_seed = right;
                        cur_prefix = (cur_prefix << 1) | 1;
                    }
                }
                new_frontier.push(GgmNode {
                    rel_depth: cur_depth,
                    prefix: cur_prefix,
                    seed: *cur_seed,
                });
            }
        }
        self.frontier = new_frontier;
        self.min_offset = new_min_offset;
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StagedRecvState {
    root_key: [u8; 32],
    tree: EpochKeyTree,
    // Exact PQ generation folded into this receive tree.
    pq_gen: u64,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SkippedEpochKey {
    epoch_secret: [u8; 32],
    pre_rotation: bool,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StagedPqOffer {
    pq_gen: u64,
    offered_at_epoch: u64,
    ek_hash: [u8; 32],
    dk_bytes: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StagedPqSend {
    pq_gen: u64,
    root_key: [u8; 32],
    tree: EpochKeyTree,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PqRekeyCommit {
    pq_gen: u64,
    ek_hash: [u8; 32],
    ct_hash: [u8; 32],
    pq_ss: [u8; 32],
}

impl fmt::Debug for PqRekeyCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqRekeyCommit")
            .field("pq_gen", &self.pq_gen)
            .field("pq_ss", &"[REDACTED]")
            .finish()
    }
}

/// Returns `(is_offer, pq_gen)` of a well-formed Offer or Accept control payload, or `None` if malformed.
pub fn pq_rekey_generation(bytes: &[u8]) -> Option<(bool, u64)> {
    if bytes.len() > MAX_PQ_REKEY_WIRE_LEN {
        return None;
    }
    let (msg, trailing): (PqRekeyWire, &[u8]) = postcard::take_from_bytes(bytes).ok()?;
    if !trailing.is_empty() {
        return None;
    }
    match msg {
        PqRekeyWire::Offer { pq_gen, ek } if ek.len() == ml_kem_768::EK_LEN => Some((true, pq_gen)),
        PqRekeyWire::Accept { pq_gen, ct, .. } if ct.len() == ml_kem_768::CT_LEN => {
            Some((false, pq_gen))
        }
        _ => None,
    }
}

#[derive(Serialize, Deserialize)]
enum PqRekeyWire {
    Offer {
        pq_gen: u64,
        ek: Vec<u8>,
    },
    Accept {
        pq_gen: u64,
        ek_hash: [u8; 32],
        ct: Vec<u8>,
    },
}

#[derive(Clone, Serialize)]
pub struct BilateralRatchet {
    pub is_initiator: bool,
    pub base_epoch: u64,
    send_root: [u8; 32],
    recv_root: [u8; 32],
    send_tree: EpochKeyTree,
    send_last_epoch: u64,
    recv_tree: EpochKeyTree,
    my_dh_sec: [u8; 32],
    my_dh_pub: [u8; 32],
    staged_dh_sec: Option<[u8; 32]>,
    staged_dh_pub: Option<[u8; 32]>,
    peer_dh_pub: [u8; 32],
    staged_recv: Option<StagedRecvState>,
    staged_recv_alt: Option<StagedRecvState>,
    staged_recv_alt_peer_dh: Option<[u8; 32]>,
    skipped_recv_keys: BTreeMap<u64, Vec<SkippedEpochKey>>,
    initial_local_dh_pub: [u8; 32],
    initial_peer_dh_pub: [u8; 32],
    contact_fp_hash: [u8; 32],
    safety_hash: [u8; 32],
    // Active PQ generation on the send chain (also the committed generation on initiator/responder).
    pq_generation: u64,
    // Active PQ generation folded into `recv_root` / `recv_tree`.
    recv_pq_gen: u64,
    last_pq_rekey_epoch: u64,
    staged_pq_offer: Option<StagedPqOffer>,
    staged_pq_recv: Option<StagedRecvState>,
    staged_pq_dh_recv: Option<StagedRecvState>,
    staged_pq_dh_recv_alt: Option<StagedRecvState>,
    staged_pq_dh_recv_order_alt: Option<StagedRecvState>,
    staged_pq_send: Option<StagedPqSend>,
}

#[derive(Deserialize)]
struct BilateralRatchetWire {
    is_initiator: bool,
    base_epoch: u64,
    send_root: [u8; 32],
    recv_root: [u8; 32],
    send_tree: EpochKeyTree,
    send_last_epoch: u64,
    recv_tree: EpochKeyTree,
    my_dh_sec: [u8; 32],
    my_dh_pub: [u8; 32],
    staged_dh_sec: Option<[u8; 32]>,
    staged_dh_pub: Option<[u8; 32]>,
    peer_dh_pub: [u8; 32],
    staged_recv: Option<StagedRecvState>,
    staged_recv_alt: Option<StagedRecvState>,
    staged_recv_alt_peer_dh: Option<[u8; 32]>,
    skipped_recv_keys: BTreeMap<u64, Vec<SkippedEpochKey>>,
    initial_local_dh_pub: [u8; 32],
    initial_peer_dh_pub: [u8; 32],
    contact_fp_hash: [u8; 32],
    safety_hash: [u8; 32],
    pq_generation: u64,
    recv_pq_gen: u64,
    last_pq_rekey_epoch: u64,
    staged_pq_offer: Option<StagedPqOffer>,
    staged_pq_recv: Option<StagedRecvState>,
    staged_pq_dh_recv: Option<StagedRecvState>,
    staged_pq_dh_recv_alt: Option<StagedRecvState>,
    staged_pq_dh_recv_order_alt: Option<StagedRecvState>,
    staged_pq_send: Option<StagedPqSend>,
}

impl<'de> Deserialize<'de> for BilateralRatchet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let w = BilateralRatchetWire::deserialize(deserializer)?;
        let ratchet = Self {
            is_initiator: w.is_initiator,
            base_epoch: w.base_epoch,
            send_root: w.send_root,
            recv_root: w.recv_root,
            send_tree: w.send_tree,
            send_last_epoch: w.send_last_epoch,
            recv_tree: w.recv_tree,
            my_dh_sec: w.my_dh_sec,
            my_dh_pub: w.my_dh_pub,
            staged_dh_sec: w.staged_dh_sec,
            staged_dh_pub: w.staged_dh_pub,
            peer_dh_pub: w.peer_dh_pub,
            staged_recv: w.staged_recv,
            staged_recv_alt: w.staged_recv_alt,
            staged_recv_alt_peer_dh: w.staged_recv_alt_peer_dh,
            skipped_recv_keys: w.skipped_recv_keys,
            initial_local_dh_pub: w.initial_local_dh_pub,
            initial_peer_dh_pub: w.initial_peer_dh_pub,
            contact_fp_hash: w.contact_fp_hash,
            safety_hash: w.safety_hash,
            pq_generation: w.pq_generation,
            recv_pq_gen: w.recv_pq_gen,
            last_pq_rekey_epoch: w.last_pq_rekey_epoch,
            staged_pq_offer: w.staged_pq_offer,
            staged_pq_recv: w.staged_pq_recv,
            staged_pq_dh_recv: w.staged_pq_dh_recv,
            staged_pq_dh_recv_alt: w.staged_pq_dh_recv_alt,
            staged_pq_dh_recv_order_alt: w.staged_pq_dh_recv_order_alt,
            staged_pq_send: w.staged_pq_send,
        };
        ratchet
            .validate_state()
            .map_err(|_| serde::de::Error::custom("invalid BilateralRatchet state"))?;
        Ok(ratchet)
    }
}

impl Drop for BilateralRatchet {
    fn drop(&mut self) {
        self.send_root.zeroize();
        self.recv_root.zeroize();
        self.send_tree.zeroize();
        self.recv_tree.zeroize();
        self.my_dh_sec.zeroize();
        if let Some(ref mut s) = self.staged_dh_sec {
            s.zeroize();
        }
        self.staged_dh_sec = None;
        self.staged_recv = None;
        self.staged_recv_alt = None;
        self.staged_recv_alt_peer_dh = None;
        self.skipped_recv_keys.clear();
        self.safety_hash.zeroize();
        self.staged_pq_offer = None;
        self.staged_pq_send = None;
        self.staged_pq_recv = None;
        self.staged_pq_dh_recv = None;
        self.staged_pq_dh_recv_alt = None;
        self.staged_pq_dh_recv_order_alt = None;
    }
}

impl fmt::Debug for BilateralRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BilateralRatchet")
            .field("is_initiator", &self.is_initiator)
            .field("base_epoch", &self.base_epoch)
            .field("send_last_epoch", &self.send_last_epoch)
            .field("recv_min_epoch", &self.recv_tree.min_epoch())
            .field("skipped_recv_count", &self.skipped_recv_keys.len())
            .field("has_staged_dh", &self.staged_dh_pub.is_some())
            .field("pq_generation", &self.pq_generation)
            .field("recv_pq_gen", &self.recv_pq_gen)
            .finish()
    }
}

#[derive(Clone)]
pub struct AcceptedInviteOutput {
    pub ratchet: BilateralRatchet,
    pub intro_purb: [u8; PURB_LEN],
    pub intro_slot_primary: usize,
    pub intro_slot_secondary: usize,
    pub quorum_hints: Vec<String>,
}

impl fmt::Debug for AcceptedInviteOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedInviteOutput")
            .field("ratchet", &self.ratchet)
            .field("intro_slot_primary", &self.intro_slot_primary)
            .field("intro_slot_secondary", &self.intro_slot_secondary)
            .field("quorum_hints", &self.quorum_hints)
            .finish()
    }
}

fn derive_pair_slot_key(epoch_secret: &[u8; 32], epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-pair-slot-key-v2"));
    h.update(epoch_secret);
    h.update(&epoch.to_le_bytes());
    let mut hash = h.finalize();
    let out = Zeroizing::new(*hash.as_bytes());
    hash.zeroize();
    out
}

fn derive_distinct_pair_slots(
    pair_slot_key: &[u8; 32],
    epoch: u64,
    pair_idx: usize,
    num_slots: usize,
) -> Result<(usize, usize), CryptoError> {
    validate_num_slots(num_slots)?;
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-pair-slot-v2"));
    h.update(pair_slot_key);
    h.update(&epoch.to_le_bytes());
    h.update(&(pair_idx as u64).to_le_bytes());
    let mut xof = Zeroizing::new(h.finalize_xof());
    let s0 = xof_uniform_below(&mut xof, num_slots);
    let offset = 1 + xof_uniform_below(&mut xof, num_slots - 1);
    let s1 = (s0 + offset) % num_slots;
    Ok((s0, s1))
}

fn derive_intro_bucket(
    intro_seed: &[u8; 32],
    epoch: u64,
    num_slots: usize,
) -> Result<[usize; INTRO_BUCKET_SIZE], CryptoError> {
    validate_num_slots(num_slots)?;
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-intro-slot-v2"));
    h.update(intro_seed);
    h.update(&epoch.to_le_bytes());
    let mut xof = Zeroizing::new(h.finalize_xof());

    let mut slots = [0usize; INTRO_BUCKET_SIZE];
    for idx in 0..INTRO_BUCKET_SIZE {
        loop {
            let cand = xof_uniform_below(&mut xof, num_slots);
            if !slots[..idx].contains(&cand) {
                slots[idx] = cand;
                break;
            }
        }
    }
    Ok(slots)
}

pub fn derive_intro_slot_material(
    intro_seed: &[u8; 32],
    epoch: u64,
    num_slots: usize,
) -> Result<IntroSlotMaterial, CryptoError> {
    let slots = derive_intro_bucket(intro_seed, epoch, num_slots)?;

    let mut h_mask = Zeroizing::new(blake3::Hasher::new_derive_key(
        "nmep-v1-intro-outer-mask-key-v2",
    ));
    h_mask.update(intro_seed);
    h_mask.update(&epoch.to_le_bytes());
    let mut hash = h_mask.finalize();
    let outer_mask_key = *hash.as_bytes();
    hash.zeroize();

    Ok(IntroSlotMaterial {
        epoch,
        slot_primary: slots[0],
        slot_secondary: slots[1],
        slots,
        outer_mask_key,
    })
}

fn xor_intro_outer_header(
    outer_mask_key: &[u8; 32],
    nonce: &[u8; PURB_NONCE_LEN],
    header: &mut [u8; INTRO_OUTER_HEADER_LEN],
) {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key(
        "nmep-v1-intro-outer-mask-v2",
    ));
    h.update(outer_mask_key);
    h.update(nonce);
    let mut xof = Zeroizing::new(h.finalize_xof());
    let mut keystream = Zeroizing::new([0u8; INTRO_OUTER_HEADER_LEN]);
    xof.fill(&mut *keystream);
    for (dst, &k) in header.iter_mut().zip(keystream.iter()) {
        *dst ^= k;
    }
}

// Extracts a replay-deduplication identifier bound to unmasked (bob_rep, pq_ct) rather than outer ciphertext bytes.
pub fn intro_replay_key(
    purb: &[u8; PURB_LEN],
    intro_seed: &[u8; 32],
    epoch: u64,
    num_slots: usize,
) -> Result<[u8; 32], CryptoError> {
    let intro_mat = derive_intro_slot_material(intro_seed, epoch, num_slots)?;
    let nonce: [u8; PURB_NONCE_LEN] = purb[0..PURB_NONCE_LEN].try_into().unwrap();
    let mut header = Zeroizing::new([0u8; INTRO_OUTER_HEADER_LEN]);
    header.copy_from_slice(&purb[PURB_NONCE_LEN..PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN]);
    xor_intro_outer_header(&intro_mat.outer_mask_key, &nonce, &mut header);
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-intro-replay-id-v2"));
    h.update(&*header);
    let mut hash = h.finalize();
    let out = *hash.as_bytes();
    hash.zeroize();
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn derive_intro_inner_key_and_aad(
    dh_ss: &[u8; 32],
    pq_ss: &[u8; 32],
    alice_x25519_pub: &[u8; 32],
    bob_x25519_pub: &[u8; 32],
    bob_x25519_rep: &[u8; 32],
    alice_mlkem_ek_hash: &[u8; 32],
    pq_ct_hash: &[u8; 32],
    intro_seed: &[u8; 32],
    expires_epoch: Option<u64>,
    requires_auth_token: bool,
    epoch: u64,
) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut hk = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-intro-inner-key-v2"));
    hk.update(pq_ss);
    hk.update(dh_ss);
    hk.update(alice_x25519_pub);
    hk.update(bob_x25519_pub);
    hk.update(bob_x25519_rep);
    hk.update(alice_mlkem_ek_hash);
    hk.update(pq_ct_hash);
    hk.update(intro_seed);
    encode_expiry_into(&mut hk, expires_epoch, requires_auth_token);
    hk.update(&epoch.to_le_bytes());

    let mut ha = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-intro-inner-aad-v2"));
    ha.update(alice_x25519_pub);
    ha.update(bob_x25519_pub);
    ha.update(bob_x25519_rep);
    ha.update(alice_mlkem_ek_hash);
    ha.update(pq_ct_hash);
    ha.update(intro_seed);
    encode_expiry_into(&mut ha, expires_epoch, requires_auth_token);
    ha.update(&epoch.to_le_bytes());

    let mut k_hash = hk.finalize();
    let key = Zeroizing::new(*k_hash.as_bytes());
    k_hash.zeroize();
    let mut a_hash = ha.finalize();
    let aad = *a_hash.as_bytes();
    a_hash.zeroize();
    (key, aad)
}

#[allow(clippy::too_many_arguments)]
fn compute_invite_auth_tag(
    auth_token: &[u8; 32],
    alice_x25519_pub: &[u8; 32],
    bob_x25519_pub: &[u8; 32],
    bob_x25519_rep: &[u8; 32],
    alice_mlkem_ek_hash: &[u8; 32],
    pq_ct_hash: &[u8; 32],
    intro_seed: &[u8; 32],
    bob_next_dh_pub: &[u8; 32],
    expires_epoch: Option<u64>,
    epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let mut h = Zeroizing::new(blake3::Hasher::new_keyed(auth_token));
    h.update(b"nmep-v1-invite-auth-v2");
    h.update(alice_x25519_pub);
    h.update(bob_x25519_pub);
    h.update(bob_x25519_rep);
    h.update(alice_mlkem_ek_hash);
    h.update(pq_ct_hash);
    h.update(intro_seed);
    h.update(bob_next_dh_pub);
    encode_expiry_into(&mut h, expires_epoch, true);
    h.update(&epoch.to_le_bytes());
    let mut hash = h.finalize();
    let out = Zeroizing::new(*hash.as_bytes());
    hash.zeroize();
    out
}

#[allow(clippy::too_many_arguments)]
fn derive_root_key(
    dh_ss: &[u8; 32],
    pq_ss: &[u8; 32],
    alice_x25519_pub: &[u8; 32],
    bob_x25519_pub: &[u8; 32],
    bob_x25519_rep: &[u8; 32],
    alice_mlkem_ek_hash: &[u8; 32],
    pq_ct_hash: &[u8; 32],
    intro_seed: &[u8; 32],
    bob_next_dh_pub: &[u8; 32],
    expires_epoch: Option<u64>,
    requires_auth_token: bool,
    handshake_epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-root-v2"));
    h.update(alice_x25519_pub);
    h.update(bob_x25519_pub);
    h.update(bob_x25519_rep);
    h.update(alice_mlkem_ek_hash);
    h.update(pq_ct_hash);
    h.update(dh_ss);
    h.update(pq_ss);
    h.update(intro_seed);
    h.update(bob_next_dh_pub);
    encode_expiry_into(&mut h, expires_epoch, requires_auth_token);
    h.update(&handshake_epoch.to_le_bytes());
    let mut hash = h.finalize();
    let out = Zeroizing::new(*hash.as_bytes());
    hash.zeroize();
    out
}

fn derive_initial_directional_roots(
    root_key: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h_a2b = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-dir-root-a2b-v2"));
    h_a2b.update(root_key);
    let mut h_b2a = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-dir-root-b2a-v2"));
    h_b2a.update(root_key);
    let mut hash_a2b = h_a2b.finalize();
    let mut hash_b2a = h_b2a.finalize();
    let a2b = Zeroizing::new(*hash_a2b.as_bytes());
    let b2a = Zeroizing::new(*hash_b2a.as_bytes());
    hash_a2b.zeroize();
    hash_b2a.zeroize();
    (a2b, b2a)
}

fn derive_chain_seed_from_root(dir_root: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-dir-chain-seed-v2"));
    h.update(dir_root);
    let mut hash = h.finalize();
    let out = Zeroizing::new(*hash.as_bytes());
    hash.zeroize();
    out
}

// Folds fresh contributory X25519 entropy into a directional root and re-seeds both slots and payload keys.
fn kdf_dir_dh_step(
    dir_root: &[u8; 32],
    dh_ss: &[u8; 32],
    receiver_new_pub: &[u8; 32],
    sender_cur_pub: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-dir-dh-step-v2"));
    h.update(dir_root);
    h.update(dh_ss);
    h.update(receiver_new_pub);
    h.update(sender_cur_pub);
    let mut xof = Zeroizing::new(h.finalize_xof());
    let mut out = Zeroizing::new([0u8; 64]);
    xof.fill(&mut *out);
    let mut next_root = Zeroizing::new([0u8; 32]);
    let mut chain_seed = Zeroizing::new([0u8; 32]);
    next_root.copy_from_slice(&out[..32]);
    chain_seed.copy_from_slice(&out[32..]);
    (next_root, chain_seed)
}

fn kdf_dir_pq_step(
    dir_root: &[u8; 32],
    pq_ss: &[u8; 32],
    ek_hash: &[u8; 32],
    ct_hash: &[u8; 32],
    pq_gen: u64,
    direction_tag: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-dir-pq-step-v2"));
    h.update(dir_root);
    h.update(pq_ss);
    h.update(ek_hash);
    h.update(ct_hash);
    h.update(&pq_gen.to_le_bytes());
    h.update(direction_tag);
    let mut xof = Zeroizing::new(h.finalize_xof());
    let mut out = Zeroizing::new([0u8; 64]);
    xof.fill(&mut *out);
    let mut next_root = Zeroizing::new([0u8; 32]);
    let mut chain_seed = Zeroizing::new([0u8; 32]);
    next_root.copy_from_slice(&out[..32]);
    chain_seed.copy_from_slice(&out[32..]);
    (next_root, chain_seed)
}

fn derive_safety_hash(root_key: &[u8; 32], base_epoch: u64) -> [u8; 32] {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-safety-number-v2"));
    h.update(root_key);
    h.update(&base_epoch.to_le_bytes());
    let mut hash = h.finalize();
    let out = *hash.as_bytes();
    hash.zeroize();
    out
}

fn derive_contact_fingerprint_hash(
    base_epoch: u64,
    alice_x25519_pub: &[u8; 32],
    bob_x25519_pub: &[u8; 32],
    bob_next_dh_pub: &[u8; 32],
    alice_mlkem_ek_hash: &[u8; 32],
    pq_ct_hash: &[u8; 32],
) -> [u8; 32] {
    let (lo, hi) = if alice_x25519_pub <= bob_next_dh_pub {
        (alice_x25519_pub, bob_next_dh_pub)
    } else {
        (bob_next_dh_pub, alice_x25519_pub)
    };
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-contact-fp-v3"));
    h.update(&base_epoch.to_le_bytes());
    h.update(lo);
    h.update(hi);
    h.update(bob_x25519_pub);
    h.update(alice_mlkem_ek_hash);
    h.update(pq_ct_hash);
    *h.finalize().as_bytes()
}

fn slot_material_from_secret(
    epoch: u64,
    epoch_secret: &[u8; 32],
    num_slots: usize,
    used_staged_dh: bool,
    candidate_kind: RecvCandidateKind,
    pq_gen: u64,
) -> Result<EpochSlotMaterial, CryptoError> {
    let pair_slot_key = derive_pair_slot_key(epoch_secret, epoch);
    let (slot_primary, slot_secondary) =
        derive_distinct_pair_slots(&pair_slot_key, epoch, 0, num_slots)?;

    let mut h_purb = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-purb-key-v2"));
    h_purb.update(epoch_secret);
    h_purb.update(&epoch.to_le_bytes());
    let mut purb_hash = h_purb.finalize();
    let purb_key = *purb_hash.as_bytes();
    purb_hash.zeroize();

    let mut h_dv = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-dv-mac-key-v2"));
    h_dv.update(epoch_secret);
    h_dv.update(&epoch.to_le_bytes());
    let mut dv_hash = h_dv.finalize();
    let dv_mac_key = *dv_hash.as_bytes();
    dv_hash.zeroize();

    Ok(EpochSlotMaterial {
        epoch,
        slot_primary,
        slot_secondary,
        purb_key,
        dv_mac_key,
        pair_slot_key: *pair_slot_key,
        used_staged_dh,
        candidate_kind,
        pq_gen,
    })
}

// Formats 128 bits (16 bytes) as eight 4-hex-char groups for manual identity verification.
fn format_fingerprint_hex(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

// Sorts both public keys lexicographically so both parties derive an identical 128-bit fingerprint.
pub fn contact_fingerprint_from_keys(
    base_epoch: u64,
    key_a: &[u8; 32],
    key_b: &[u8; 32],
) -> String {
    let (lo, hi) = if key_a <= key_b {
        (key_a, key_b)
    } else {
        (key_b, key_a)
    };
    let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-contact-fp-v2"));
    hasher.update(&base_epoch.to_le_bytes());
    hasher.update(lo);
    hasher.update(hi);
    format_fingerprint_hex(hasher.finalize().as_bytes())
}

fn generate_valid_x25519_keypair(
    avoid_peer: Option<&[u8; 32]>,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), CryptoError> {
    for _ in 0..MAX_KEYGEN_ATTEMPTS {
        let mut sec = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut *sec)
            .map_err(|_| CryptoError::Rng)?;
        let static_sec = X25519Secret::from(*sec);
        let pub_bytes = X25519Public::from(&static_sec).to_bytes();
        if validate_x25519_pubkey(&pub_bytes).is_err() {
            continue;
        }
        if let Some(peer) = avoid_peer {
            if checked_x25519(&static_sec, peer).is_err() {
                continue;
            }
        }
        return Ok((sec, pub_bytes));
    }
    Err(CryptoError::InvalidKey)
}

impl PendingContactInvite {
    /// Generates a private one-time invite authenticated by an out-of-band 256-bit token
    /// with a default expiry of `DEFAULT_INVITE_TTL_EPOCHS` past `current_epoch`.
    pub fn generate(
        quorum_hints: Vec<String>,
        current_epoch: u64,
    ) -> Result<(Self, String, Zeroizing<[u8; 32]>), CryptoError> {
        let expires = Some(current_epoch.saturating_add(DEFAULT_INVITE_TTL_EPOCHS));
        Self::generate_authenticated(quorum_hints, expires)
    }

    /// Generates a private authenticated invite with an explicit optional expiry epoch.
    pub fn generate_authenticated(
        quorum_hints: Vec<String>,
        expires_epoch: Option<u64>,
    ) -> Result<(Self, String, Zeroizing<[u8; 32]>), CryptoError> {
        let mut token = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut *token)
            .map_err(|_| CryptoError::Rng)?;
        let (pending, uri) = Self::generate_inner(quorum_hints, Some(&*token), expires_epoch)?;
        Ok((pending, uri, token))
    }

    /// Generates an intentionally unauthenticated invite for public rotating Clearnet Beacons.
    pub fn generate_public_beacon(
        quorum_hints: Vec<String>,
        expires_epoch: Option<u64>,
    ) -> Result<(Self, String), CryptoError> {
        Self::generate_inner(quorum_hints, None, expires_epoch)
    }

    fn generate_inner(
        quorum_hints: Vec<String>,
        invite_auth_token: Option<&[u8; 32]>,
        expires_epoch: Option<u64>,
    ) -> Result<(Self, String), CryptoError> {
        if quorum_hints.len() > MAX_QUORUM_HINTS
            || quorum_hints.iter().any(|h| h.len() > MAX_QUORUM_HINT_LEN)
        {
            return Err(CryptoError::InvalidInviteUri);
        }
        let (x25519_sec, x25519_pub) = generate_valid_x25519_keypair(None)?;

        let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| CryptoError::Rng)?;
        let ek_bytes: [u8; ml_kem_768::EK_LEN] = ek.into_bytes();
        let ml_kem_ek_hash = *blake3::hash(&ek_bytes).as_bytes();
        let dk_bytes = Zeroizing::new(dk.into_bytes());

        let mut intro_seed = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut intro_seed)
            .map_err(|_| CryptoError::Rng)?;

        let bundle = InviteBundle {
            version: INVITE_BUNDLE_VERSION,
            x25519_pub,
            ml_kem_ek: ek_bytes.to_vec(),
            intro_seed,
            quorum_hints: quorum_hints.clone(),
            expires_epoch,
            requires_auth_token: invite_auth_token.is_some(),
        };
        let encoded = postcard::to_stdvec(&bundle).map_err(|_| CryptoError::Serialization)?;
        let uri = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(encoded));
        if uri.len() > MAX_INVITE_URI_LEN {
            return Err(CryptoError::InvalidInviteUri);
        }

        let pending = Self {
            x25519_sec: *x25519_sec,
            ml_kem_dk: dk_bytes.to_vec(),
            ml_kem_ek_hash,
            intro_seed,
            quorum_hints,
            invite_auth_token: invite_auth_token.copied(),
            expires_epoch,
        };
        Ok((pending, uri))
    }

    pub fn ml_kem_dk_len(&self) -> usize {
        self.ml_kem_dk.len()
    }

    pub fn requires_auth_token(&self) -> bool {
        self.invite_auth_token.is_some()
    }

    pub fn parse_invite_uri(uri: &str) -> Result<InviteBundle, CryptoError> {
        let trimmed = uri.trim();
        if trimmed.len() > MAX_INVITE_URI_LEN {
            return Err(CryptoError::InvalidInviteUri);
        }
        let payload = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or(CryptoError::InvalidInviteUri)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| CryptoError::InvalidInviteUri)?;
        let (bundle, trailing): (InviteBundle, &[u8]) =
            postcard::take_from_bytes(&bytes).map_err(|_| CryptoError::InvalidInviteUri)?;
        if !trailing.is_empty()
            || bundle.version != INVITE_BUNDLE_VERSION
            || bundle.ml_kem_ek.len() != ml_kem_768::EK_LEN
            || bundle.quorum_hints.len() > MAX_QUORUM_HINTS
            || bundle
                .quorum_hints
                .iter()
                .any(|h| h.len() > MAX_QUORUM_HINT_LEN)
        {
            return Err(CryptoError::InvalidInviteUri);
        }
        let ek_bytes: [u8; ml_kem_768::EK_LEN] = bundle
            .ml_kem_ek
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidInviteUri)?;
        ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|_| CryptoError::InvalidInviteUri)?;
        validate_x25519_pubkey(&bundle.x25519_pub).map_err(|_| CryptoError::InvalidInviteUri)?;
        Ok(bundle)
    }

    pub fn complete_from_intro_purb(
        &self,
        purb: &[u8; PURB_LEN],
        epoch: u64,
        num_slots: usize,
    ) -> Result<BilateralRatchet, CryptoError> {
        let (ratchet, _) = self.complete_from_intro_purb_with_alias(purb, epoch, num_slots)?;
        Ok(ratchet)
    }

    pub fn complete_from_intro_purb_with_alias(
        &self,
        purb: &[u8; PURB_LEN],
        epoch: u64,
        num_slots: usize,
    ) -> Result<(BilateralRatchet, Option<String>), CryptoError> {
        validate_num_slots(num_slots)?;
        if epoch == u64::MAX || self.expires_epoch.is_some_and(|exp| epoch > exp) {
            return Err(CryptoError::EpochExpired(epoch));
        }
        if bool::from(purb.ct_eq(&[0u8; PURB_LEN])) {
            return Err(CryptoError::AeadFailed);
        }

        let intro_mat = derive_intro_slot_material(&self.intro_seed, epoch, num_slots)?;
        let nonce: [u8; PURB_NONCE_LEN] = purb[0..PURB_NONCE_LEN].try_into().unwrap();
        let mut outer_header = Zeroizing::new([0u8; INTRO_OUTER_HEADER_LEN]);
        outer_header
            .copy_from_slice(&purb[PURB_NONCE_LEN..PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN]);
        xor_intro_outer_header(&intro_mat.outer_mask_key, &nonce, &mut outer_header);

        let mut bob_x25519_rep = [0u8; 32];
        bob_x25519_rep.copy_from_slice(&outer_header[0..32]);
        let bob_x25519_pub = elligator2::representative_to_u(&bob_x25519_rep);

        let pq_ct_bytes: [u8; ml_kem_768::CT_LEN] = outer_header[32..32 + ml_kem_768::CT_LEN]
            .try_into()
            .map_err(|_| CryptoError::InvalidCiphertext)?;

        let alice_inv_secret = X25519Secret::from(self.x25519_sec);
        let alice_x25519_pub = X25519Public::from(&alice_inv_secret).to_bytes();
        let dh_ss = checked_x25519(&alice_inv_secret, &bob_x25519_pub)?;

        let dk_bytes: Zeroizing<[u8; ml_kem_768::DK_LEN]> = Zeroizing::new(
            self.ml_kem_dk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKey)?,
        );
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_bytes)
            .map_err(|_| CryptoError::InvalidKey)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(pq_ct_bytes)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let pq_ss = Zeroizing::new(
            dk.try_decaps(&ct)
                .map_err(|_| CryptoError::DecapsFailed)?
                .into_bytes(),
        );
        let pq_ct_hash = *blake3::hash(&pq_ct_bytes).as_bytes();
        let requires_auth = self.invite_auth_token.is_some();

        let (inner_key, inner_aad) = derive_intro_inner_key_and_aad(
            &dh_ss,
            &pq_ss,
            &alice_x25519_pub,
            &bob_x25519_pub,
            &bob_x25519_rep,
            &self.ml_kem_ek_hash,
            &pq_ct_hash,
            &self.intro_seed,
            self.expires_epoch,
            requires_auth,
            epoch,
        );

        let ct_offset = PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN;
        let mut inner_plain = Zeroizing::new([0u8; INTRO_INNER_PLAINTEXT_LEN]);
        inner_plain.copy_from_slice(&purb[ct_offset..ct_offset + INTRO_INNER_PLAINTEXT_LEN]);
        let inner_tag = Tag::from_slice(&purb[ct_offset + INTRO_INNER_PLAINTEXT_LEN..]);

        let cipher = XChaCha20Poly1305::new((&*inner_key).into());
        cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(&nonce),
                &inner_aad,
                &mut *inner_plain,
                inner_tag,
            )
            .map_err(|_| CryptoError::AeadFailed)?;

        if inner_plain[0] != INTRO_INNER_TAG_V2 {
            return Err(CryptoError::MalformedPurb);
        }
        let handshake_epoch = u64::from_le_bytes(inner_plain[1..9].try_into().unwrap());
        if handshake_epoch != epoch {
            return Err(CryptoError::MalformedPurb);
        }

        let mut bob_next_dh_pub = [0u8; 32];
        bob_next_dh_pub.copy_from_slice(&inner_plain[9..41]);
        let _ = checked_x25519(&alice_inv_secret, &bob_next_dh_pub)?;

        let mut invite_auth_tag = [0u8; 32];
        invite_auth_tag.copy_from_slice(&inner_plain[41..73]);
        if let Some(ref token) = self.invite_auth_token {
            let expected_tag = compute_invite_auth_tag(
                token,
                &alice_x25519_pub,
                &bob_x25519_pub,
                &bob_x25519_rep,
                &self.ml_kem_ek_hash,
                &pq_ct_hash,
                &self.intro_seed,
                &bob_next_dh_pub,
                self.expires_epoch,
                handshake_epoch,
            );
            if !constant_time_eq_32(&invite_auth_tag, &expected_tag) {
                return Err(CryptoError::InvalidMac);
            }
        }

        let alias_len = inner_plain[73] as usize;
        if alias_len > MAX_INTRO_ALIAS_LEN {
            return Err(CryptoError::MalformedPurb);
        }
        let alias_slice = &inner_plain[INTRO_INNER_HEADER_LEN..INTRO_INNER_HEADER_LEN + alias_len];
        let sender_alias = if alias_len > 0 {
            let raw = String::from_utf8_lossy(alias_slice);
            let clean: String = raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .collect();
            if clean.is_empty() {
                None
            } else {
                Some(clean)
            }
        } else {
            None
        };

        let root_key = derive_root_key(
            &dh_ss,
            &pq_ss,
            &alice_x25519_pub,
            &bob_x25519_pub,
            &bob_x25519_rep,
            &self.ml_kem_ek_hash,
            &pq_ct_hash,
            &self.intro_seed,
            &bob_next_dh_pub,
            self.expires_epoch,
            requires_auth,
            handshake_epoch,
        );
        let (root_a2b, root_b2a) = derive_initial_directional_roots(&root_key);
        let seed_a2b = derive_chain_seed_from_root(&root_a2b);
        let seed_b2a = derive_chain_seed_from_root(&root_b2a);
        let safety_hash = derive_safety_hash(&root_key, handshake_epoch);
        let contact_fp_hash = derive_contact_fingerprint_hash(
            handshake_epoch,
            &alice_x25519_pub,
            &bob_x25519_pub,
            &bob_next_dh_pub,
            &self.ml_kem_ek_hash,
            &pq_ct_hash,
        );

        let ratchet = BilateralRatchet {
            is_initiator: true,
            base_epoch: handshake_epoch,
            send_root: *root_a2b,
            recv_root: *root_b2a,
            send_tree: EpochKeyTree::new(handshake_epoch, &seed_a2b),
            send_last_epoch: handshake_epoch,
            recv_tree: EpochKeyTree::new(handshake_epoch, &seed_b2a),
            my_dh_sec: self.x25519_sec,
            my_dh_pub: alice_x25519_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: bob_next_dh_pub,
            staged_recv: None,
            staged_recv_alt: None,
            staged_recv_alt_peer_dh: None,
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: alice_x25519_pub,
            initial_peer_dh_pub: bob_next_dh_pub,
            contact_fp_hash,
            safety_hash,
            pq_generation: 0,
            recv_pq_gen: 0,
            last_pq_rekey_epoch: handshake_epoch,
            staged_pq_offer: None,
            staged_pq_recv: None,
            staged_pq_dh_recv: None,
            staged_pq_dh_recv_alt: None,
            staged_pq_dh_recv_order_alt: None,
            staged_pq_send: None,
        };
        Ok((ratchet, sender_alias))
    }
}

impl BilateralRatchet {
    pub fn accept_invite(
        invite_uri: &str,
        target_epoch: u64,
        num_slots: usize,
    ) -> Result<AcceptedInviteOutput, CryptoError> {
        Self::accept_invite_with_options(invite_uri, target_epoch, num_slots, "", None)
    }

    pub fn accept_invite_with_alias(
        invite_uri: &str,
        target_epoch: u64,
        num_slots: usize,
        sender_alias: &str,
    ) -> Result<AcceptedInviteOutput, CryptoError> {
        Self::accept_invite_with_options(invite_uri, target_epoch, num_slots, sender_alias, None)
    }

    pub fn accept_invite_with_options(
        invite_uri: &str,
        target_epoch: u64,
        num_slots: usize,
        sender_alias: &str,
        invite_auth_token: Option<&[u8; 32]>,
    ) -> Result<AcceptedInviteOutput, CryptoError> {
        validate_num_slots(num_slots)?;
        if target_epoch == u64::MAX {
            return Err(CryptoError::EpochExpired(target_epoch));
        }
        let bundle = PendingContactInvite::parse_invite_uri(invite_uri)?;
        if bundle.expires_epoch.is_some_and(|exp| target_epoch > exp) {
            return Err(CryptoError::EpochExpired(target_epoch));
        }
        if bundle.requires_auth_token && invite_auth_token.is_none() {
            return Err(CryptoError::InvalidMac);
        }

        let ek_bytes: [u8; ml_kem_768::EK_LEN] = bundle
            .ml_kem_ek
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        let ek =
            ml_kem_768::EncapsKey::try_from_bytes(ek_bytes).map_err(|_| CryptoError::InvalidKey)?;
        let ek_hash = *blake3::hash(&ek_bytes).as_bytes();
        let (pq_ss_obj, pq_ct_obj) = ek.try_encaps().map_err(|_| CryptoError::Rng)?;
        let pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());
        let pq_ct: [u8; ml_kem_768::CT_LEN] = pq_ct_obj.into_bytes();
        let pq_ct_hash = *blake3::hash(&pq_ct).as_bytes();

        // Cofactor-blinded Elligator2 ephemeral keypair: outer_header[0..32] is uniform in {0,1}^256.
        let (bob_x25519_sec, bob_x25519_pub, bob_x25519_rep) =
            elligator2::generate_keypair_avoiding(Some(&bundle.x25519_pub))?;
        let dh_ss = checked_x25519(&X25519Secret::from(*bob_x25519_sec), &bundle.x25519_pub)?;
        drop(bob_x25519_sec);

        let (my_dh_sec, my_dh_pub) = generate_valid_x25519_keypair(Some(&bundle.x25519_pub))?;

        let root_key = derive_root_key(
            &dh_ss,
            &pq_ss,
            &bundle.x25519_pub,
            &bob_x25519_pub,
            &bob_x25519_rep,
            &ek_hash,
            &pq_ct_hash,
            &bundle.intro_seed,
            &my_dh_pub,
            bundle.expires_epoch,
            bundle.requires_auth_token,
            target_epoch,
        );
        let (root_a2b, root_b2a) = derive_initial_directional_roots(&root_key);
        let seed_a2b = derive_chain_seed_from_root(&root_a2b);
        let seed_b2a = derive_chain_seed_from_root(&root_b2a);
        let safety_hash = derive_safety_hash(&root_key, target_epoch);
        let contact_fp_hash = derive_contact_fingerprint_hash(
            target_epoch,
            &bundle.x25519_pub,
            &bob_x25519_pub,
            &my_dh_pub,
            &ek_hash,
            &pq_ct_hash,
        );

        let clean_alias: Vec<u8> = sender_alias
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.')
            .take(MAX_INTRO_ALIAS_LEN)
            .collect();

        let intro_mat = derive_intro_slot_material(&bundle.intro_seed, target_epoch, num_slots)?;
        let (inner_key, inner_aad) = derive_intro_inner_key_and_aad(
            &dh_ss,
            &pq_ss,
            &bundle.x25519_pub,
            &bob_x25519_pub,
            &bob_x25519_rep,
            &ek_hash,
            &pq_ct_hash,
            &bundle.intro_seed,
            bundle.expires_epoch,
            bundle.requires_auth_token,
            target_epoch,
        );

        let invite_auth_tag = match invite_auth_token {
            Some(token) => compute_invite_auth_tag(
                token,
                &bundle.x25519_pub,
                &bob_x25519_pub,
                &bob_x25519_rep,
                &ek_hash,
                &pq_ct_hash,
                &bundle.intro_seed,
                &my_dh_pub,
                bundle.expires_epoch,
                target_epoch,
            ),
            None => Zeroizing::new([0u8; 32]),
        };

        let mut inner_plain = Zeroizing::new([0u8; INTRO_INNER_PLAINTEXT_LEN]);
        OsRng
            .try_fill_bytes(&mut inner_plain[INTRO_INNER_HEADER_LEN + clean_alias.len()..])
            .map_err(|_| CryptoError::Rng)?;
        inner_plain[0] = INTRO_INNER_TAG_V2;
        inner_plain[1..9].copy_from_slice(&target_epoch.to_le_bytes());
        inner_plain[9..41].copy_from_slice(&my_dh_pub);
        inner_plain[41..73].copy_from_slice(&*invite_auth_tag);
        inner_plain[73] = clean_alias.len() as u8;
        inner_plain[INTRO_INNER_HEADER_LEN..INTRO_INNER_HEADER_LEN + clean_alias.len()]
            .copy_from_slice(&clean_alias);

        let mut nonce = [0u8; PURB_NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| CryptoError::Rng)?;

        let cipher = XChaCha20Poly1305::new((&*inner_key).into());
        let inner_tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &inner_aad, &mut *inner_plain)
            .map_err(|_| CryptoError::AeadFailed)?;

        let mut outer_header = Zeroizing::new([0u8; INTRO_OUTER_HEADER_LEN]);
        outer_header[0..32].copy_from_slice(&bob_x25519_rep);
        outer_header[32..32 + ml_kem_768::CT_LEN].copy_from_slice(&pq_ct);
        xor_intro_outer_header(&intro_mat.outer_mask_key, &nonce, &mut outer_header);

        let mut intro_purb = [0u8; PURB_LEN];
        intro_purb[0..PURB_NONCE_LEN].copy_from_slice(&nonce);
        intro_purb[PURB_NONCE_LEN..PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN]
            .copy_from_slice(&*outer_header);
        let ct_off = PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN;
        intro_purb[ct_off..ct_off + INTRO_INNER_PLAINTEXT_LEN].copy_from_slice(&*inner_plain);
        intro_purb[ct_off + INTRO_INNER_PLAINTEXT_LEN..].copy_from_slice(inner_tag.as_slice());

        let ratchet = BilateralRatchet {
            is_initiator: false,
            base_epoch: target_epoch,
            send_root: *root_b2a,
            recv_root: *root_a2b,
            send_tree: EpochKeyTree::new(target_epoch, &seed_b2a),
            send_last_epoch: target_epoch,
            recv_tree: EpochKeyTree::new(target_epoch, &seed_a2b),
            my_dh_sec: *my_dh_sec,
            my_dh_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: bundle.x25519_pub,
            staged_recv: None,
            staged_recv_alt: None,
            staged_recv_alt_peer_dh: None,
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: my_dh_pub,
            initial_peer_dh_pub: bundle.x25519_pub,
            contact_fp_hash,
            safety_hash,
            pq_generation: 0,
            recv_pq_gen: 0,
            last_pq_rekey_epoch: target_epoch,
            staged_pq_offer: None,
            staged_pq_recv: None,
            staged_pq_dh_recv: None,
            staged_pq_dh_recv_alt: None,
            staged_pq_dh_recv_order_alt: None,
            staged_pq_send: None,
        };

        // Always sample two distinct intro slots uniformly regardless of alias presence.
        let idx0 = osrng_uniform_below(INTRO_BUCKET_SIZE)?;
        let idx1 = (idx0 + 1 + osrng_uniform_below(INTRO_BUCKET_SIZE - 1)?) % INTRO_BUCKET_SIZE;
        let intro_slot_primary = intro_mat.slots[idx0];
        let intro_slot_secondary = intro_mat.slots[idx1];

        Ok(AcceptedInviteOutput {
            ratchet,
            intro_purb,
            intro_slot_primary,
            intro_slot_secondary,
            quorum_hints: bundle.quorum_hints,
        })
    }

    pub fn new_paired_for_test(base_epoch: u64) -> (Self, Self) {
        let mut root_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *root_key);
        let (root_a2b, root_b2a) = derive_initial_directional_roots(&root_key);
        let seed_a2b = derive_chain_seed_from_root(&root_a2b);
        let seed_b2a = derive_chain_seed_from_root(&root_b2a);
        let safety_hash = derive_safety_hash(&root_key, base_epoch);

        let (alice_dh_sec, alice_dh_pub) = generate_valid_x25519_keypair(None).unwrap();
        let (bob_dh_sec, bob_dh_pub) = generate_valid_x25519_keypair(Some(&alice_dh_pub)).unwrap();
        let contact_fp_hash = derive_contact_fingerprint_hash(
            base_epoch,
            &alice_dh_pub,
            &bob_dh_pub,
            &bob_dh_pub,
            &[0u8; 32],
            &[0u8; 32],
        );

        let alice = Self {
            is_initiator: true,
            base_epoch,
            send_root: *root_a2b,
            recv_root: *root_b2a,
            send_tree: EpochKeyTree::new(base_epoch, &seed_a2b),
            send_last_epoch: base_epoch,
            recv_tree: EpochKeyTree::new(base_epoch, &seed_b2a),
            my_dh_sec: *alice_dh_sec,
            my_dh_pub: alice_dh_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: bob_dh_pub,
            staged_recv: None,
            staged_recv_alt: None,
            staged_recv_alt_peer_dh: None,
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: alice_dh_pub,
            initial_peer_dh_pub: bob_dh_pub,
            contact_fp_hash,
            safety_hash,
            pq_generation: 0,
            recv_pq_gen: 0,
            last_pq_rekey_epoch: base_epoch,
            staged_pq_offer: None,
            staged_pq_recv: None,
            staged_pq_dh_recv: None,
            staged_pq_dh_recv_alt: None,
            staged_pq_dh_recv_order_alt: None,
            staged_pq_send: None,
        };
        let bob = Self {
            is_initiator: false,
            base_epoch,
            send_root: *root_b2a,
            recv_root: *root_a2b,
            send_tree: EpochKeyTree::new(base_epoch, &seed_b2a),
            send_last_epoch: base_epoch,
            recv_tree: EpochKeyTree::new(base_epoch, &seed_a2b),
            my_dh_sec: *bob_dh_sec,
            my_dh_pub: bob_dh_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: alice_dh_pub,
            staged_recv: None,
            staged_recv_alt: None,
            staged_recv_alt_peer_dh: None,
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: bob_dh_pub,
            initial_peer_dh_pub: alice_dh_pub,
            contact_fp_hash,
            safety_hash,
            pq_generation: 0,
            recv_pq_gen: 0,
            last_pq_rekey_epoch: base_epoch,
            staged_pq_offer: None,
            staged_pq_recv: None,
            staged_pq_dh_recv: None,
            staged_pq_dh_recv_alt: None,
            staged_pq_dh_recv_order_alt: None,
            staged_pq_send: None,
        };
        (alice, bob)
    }

    fn validate_state(&self) -> Result<(), CryptoError> {
        self.send_tree.validate()?;
        self.recv_tree.validate()?;
        for st in [
            self.staged_recv.as_ref(),
            self.staged_recv_alt.as_ref(),
            self.staged_pq_recv.as_ref(),
            self.staged_pq_dh_recv.as_ref(),
            self.staged_pq_dh_recv_alt.as_ref(),
            self.staged_pq_dh_recv_order_alt.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            st.tree.validate()?;
        }
        if let Some(ref s) = self.staged_pq_send {
            s.tree.validate()?;
        }
        if let Some(ref o) = self.staged_pq_offer {
            if o.dk_bytes.len() != ml_kem_768::DK_LEN {
                return Err(CryptoError::Serialization);
            }
        }
        validate_x25519_pubkey(&self.my_dh_pub)?;
        validate_x25519_pubkey(&self.peer_dh_pub)?;
        if bool::from(self.my_dh_pub.ct_eq(&self.peer_dh_pub)) {
            return Err(CryptoError::InvalidKey);
        }
        if self.staged_dh_sec.is_some() != self.staged_dh_pub.is_some() {
            return Err(CryptoError::Serialization);
        }
        if self.staged_dh_sec.is_none()
            && (self.staged_recv.is_some()
                || self.staged_recv_alt.is_some()
                || self.staged_recv_alt_peer_dh.is_some()
                || self.staged_pq_dh_recv.is_some()
                || self.staged_pq_dh_recv_alt.is_some()
                || self.staged_pq_dh_recv_order_alt.is_some())
        {
            return Err(CryptoError::Serialization);
        }
        if self.staged_recv_alt_peer_dh.is_some() && self.staged_recv_alt.is_none() {
            return Err(CryptoError::Serialization);
        }
        if let Some(alt_peer_dh) = self.staged_recv_alt_peer_dh {
            validate_x25519_pubkey(&alt_peer_dh)?;
        }
        if let Some(sp) = self.staged_dh_pub {
            validate_x25519_pubkey(&sp)?;
            if bool::from(sp.ct_eq(&self.my_dh_pub)) || bool::from(sp.ct_eq(&self.peer_dh_pub)) {
                return Err(CryptoError::InvalidKey);
            }
        }
        if self.skipped_recv_keys.len() > MAX_SKIP_EPOCHS as usize
            || self.skipped_recv_keys.values().any(|v| v.len() > 2)
        {
            return Err(CryptoError::Serialization);
        }
        Ok(())
    }

    pub fn my_dh_pub(&self) -> [u8; 32] {
        self.my_dh_pub
    }

    pub fn staged_dh_pub(&self) -> Option<[u8; 32]> {
        self.staged_dh_pub
    }

    pub fn peer_dh_pub(&self) -> [u8; 32] {
        self.peer_dh_pub
    }

    pub fn pq_generation(&self) -> u64 {
        self.pq_generation
    }

    pub fn pending_pq_generation(&self) -> Option<u64> {
        self.staged_pq_send
            .as_ref()
            .map(|s| s.pq_gen)
            .or_else(|| self.staged_pq_offer.as_ref().map(|o| o.pq_gen))
            .or_else(|| self.staged_pq_recv.as_ref().map(|r| r.pq_gen))
    }

    pub fn has_staged_pq_send(&self) -> bool {
        self.staged_pq_send.is_some()
    }

    pub fn contact_fingerprint(&self) -> String {
        format_fingerprint_hex(&self.contact_fp_hash)
    }

    pub fn safety_number(&self) -> String {
        format_fingerprint_hex(&self.safety_hash)
    }

    pub fn recv_min_epoch(&self) -> u64 {
        self.recv_tree.min_epoch()
    }

    pub fn send_last_epoch(&self) -> u64 {
        self.send_last_epoch
    }

    pub fn skipped_recv_count(&self) -> usize {
        self.skipped_recv_keys.len()
    }

    pub fn needs_pq_rekey(&self, current_epoch: u64) -> bool {
        self.is_initiator
            && self.staged_pq_offer.is_none()
            && self.staged_pq_send.is_none()
            && self.staged_pq_recv.is_none()
            && self.pq_generation < u64::MAX
            && current_epoch.saturating_sub(self.last_pq_rekey_epoch) >= PQ_REKEY_EPOCH_INTERVAL
    }

    // Drops an unanswered offer only after a full PQ_REKEY_EPOCH_INTERVAL elapsed since creation.
    pub fn expire_stale_pq_offer(&mut self, current_epoch: u64) -> bool {
        if let Some(ref offer) = self.staged_pq_offer {
            if current_epoch.saturating_sub(offer.offered_at_epoch) >= PQ_REKEY_EPOCH_INTERVAL {
                self.staged_pq_offer = None;
                return true;
            }
        }
        false
    }

    fn sync_tree_floor(tree: &mut EpochKeyTree, target_tree: &EpochKeyTree) {
        if target_tree.is_exhausted() {
            tree.mark_exhausted();
        } else {
            tree.advance_to(target_tree.min_epoch());
        }
    }

    // Generates a staged next DH keypair and precomputes matching post-rotation receive trees
    // across both the current receive root and any staged PQ receive root.
    pub fn try_ensure_staged_dh_pub(&mut self) -> Result<[u8; 32], CryptoError> {
        if let Some(pub_k) = self.staged_dh_pub {
            return Ok(pub_k);
        }
        let (next_sec, next_pub) = generate_valid_x25519_keypair(Some(&self.peer_dh_pub))?;
        let dh_ss = checked_x25519(&X25519Secret::from(*next_sec), &self.peer_dh_pub)?;
        let (next_recv_root, next_recv_seed) =
            kdf_dir_dh_step(&self.recv_root, &dh_ss, &next_pub, &self.peer_dh_pub);
        let mut staged_tree = EpochKeyTree::new(self.base_epoch, &next_recv_seed);
        Self::sync_tree_floor(&mut staged_tree, &self.recv_tree);

        let staged_pq_dh = if let Some(ref spq) = self.staged_pq_recv {
            let (pq_dh_root, pq_dh_seed) =
                kdf_dir_dh_step(&spq.root_key, &dh_ss, &next_pub, &self.peer_dh_pub);
            let mut pq_dh_tree = EpochKeyTree::new(self.base_epoch, &pq_dh_seed);
            Self::sync_tree_floor(&mut pq_dh_tree, &spq.tree);
            Some(StagedRecvState {
                root_key: *pq_dh_root,
                tree: pq_dh_tree,
                pq_gen: spq.pq_gen,
            })
        } else {
            None
        };

        self.staged_dh_sec = Some(*next_sec);
        self.staged_dh_pub = Some(next_pub);
        self.staged_recv = Some(StagedRecvState {
            root_key: *next_recv_root,
            tree: staged_tree,
            pq_gen: self.recv_pq_gen,
        });
        self.staged_recv_alt = None;
        self.staged_recv_alt_peer_dh = None;
        self.staged_pq_dh_recv = staged_pq_dh;
        self.staged_pq_dh_recv_alt = None;
        self.staged_pq_dh_recv_order_alt = None;
        Ok(next_pub)
    }

    pub fn ensure_staged_dh_pub(&mut self) -> [u8; 32] {
        self.try_ensure_staged_dh_pub()
            .expect("validated X25519 keypair must produce contributory DH")
    }

    /// Non-mutating helper deriving the primary secret slot for quorum pair `pair_idx` (`>= 0`)
    /// from the send chain's `epoch_secret` for `epoch > send_last_epoch`.
    pub fn derive_pair_slot(
        &self,
        epoch: u64,
        pair_idx: usize,
        domain_bits: u8,
    ) -> Result<usize, CryptoError> {
        let (primary, _) = self.derive_pair_slots(epoch, pair_idx, domain_bits)?;
        Ok(primary)
    }

    /// Non-mutating helper deriving the secondary secret slot (distinct from primary) for quorum
    /// pair `pair_idx` (`>= 0`) from the send chain's `epoch_secret`.
    pub fn derive_pair_secondary_slot(
        &self,
        epoch: u64,
        pair_idx: usize,
        domain_bits: u8,
    ) -> Result<usize, CryptoError> {
        let (_, secondary) = self.derive_pair_slots(epoch, pair_idx, domain_bits)?;
        Ok(secondary)
    }

    /// Non-mutating helper deriving `(primary, secondary)` distinct secret slots for quorum pair
    /// `pair_idx` (`>= 0`) from the send chain's `epoch_secret`.
    pub fn derive_pair_slots(
        &self,
        epoch: u64,
        pair_idx: usize,
        domain_bits: u8,
    ) -> Result<(usize, usize), CryptoError> {
        let num_slots = validate_domain_bits(domain_bits)?;
        if epoch <= self.send_last_epoch {
            return Err(CryptoError::EpochExpired(epoch));
        }
        let epoch_sec = self.send_tree.derive_epoch_secret(epoch)?;
        let pair_slot_key = derive_pair_slot_key(&epoch_sec, epoch);
        derive_distinct_pair_slots(&pair_slot_key, epoch, pair_idx, num_slots)
    }

    pub fn derive_send_for_epoch(
        &mut self,
        epoch: u64,
        num_slots: usize,
    ) -> Result<EpochSlotMaterial, CryptoError> {
        validate_num_slots(num_slots)?;
        if epoch <= self.send_last_epoch || self.send_tree.is_exhausted() {
            return Err(CryptoError::EpochExpired(epoch));
        }
        let epoch_sec = self.send_tree.derive_epoch_secret(epoch)?;
        let mat = slot_material_from_secret(
            epoch,
            &epoch_sec,
            num_slots,
            false,
            RecvCandidateKind::Current,
            self.pq_generation,
        )?;
        self.send_tree.advance_past(epoch);
        self.send_last_epoch = epoch;
        Ok(mat)
    }

    // Pure non-mutating derivation of candidate receive materials within the inclusive MAX_SKIP_EPOCHS window.
    pub fn peek_recv_for_epoch(
        &self,
        target_epoch: u64,
        latest_epoch: u64,
        num_slots: usize,
    ) -> Result<Vec<EpochSlotMaterial>, CryptoError> {
        validate_num_slots(num_slots)?;
        if target_epoch <= self.base_epoch {
            return Err(CryptoError::EpochExpired(target_epoch));
        }
        let window_floor = latest_epoch.saturating_sub(MAX_SKIP_EPOCHS);
        if target_epoch < window_floor {
            return Err(CryptoError::EpochExpired(target_epoch));
        }

        let mut candidates = Vec::with_capacity(7);

        if !self.recv_tree.is_exhausted() && target_epoch >= self.recv_tree.min_epoch() {
            if let Some(ref spq_dh) = self.staged_pq_dh_recv {
                if let Ok(sec) = spq_dh.tree.derive_epoch_secret(target_epoch) {
                    candidates.push(slot_material_from_secret(
                        target_epoch,
                        &sec,
                        num_slots,
                        true,
                        RecvCandidateKind::StagedPqDhPrimary,
                        spq_dh.pq_gen,
                    )?);
                }
            }
            if let Some(ref spq_dh_alt) = self.staged_pq_dh_recv_alt {
                if let Ok(sec) = spq_dh_alt.tree.derive_epoch_secret(target_epoch) {
                    candidates.push(slot_material_from_secret(
                        target_epoch,
                        &sec,
                        num_slots,
                        true,
                        RecvCandidateKind::StagedPqDhAlt,
                        spq_dh_alt.pq_gen,
                    )?);
                }
            }
            if let Some(ref spq_dh_ord) = self.staged_pq_dh_recv_order_alt {
                if let Ok(sec) = spq_dh_ord.tree.derive_epoch_secret(target_epoch) {
                    candidates.push(slot_material_from_secret(
                        target_epoch,
                        &sec,
                        num_slots,
                        true,
                        RecvCandidateKind::StagedPqDhOrderAlt,
                        spq_dh_ord.pq_gen,
                    )?);
                }
            }
            if let Some(ref staged) = self.staged_recv {
                if let Ok(sec) = staged.tree.derive_epoch_secret(target_epoch) {
                    candidates.push(slot_material_from_secret(
                        target_epoch,
                        &sec,
                        num_slots,
                        true,
                        RecvCandidateKind::StagedDhPrimary,
                        staged.pq_gen,
                    )?);
                }
            }
            if let Some(ref staged_alt) = self.staged_recv_alt {
                if let Ok(sec) = staged_alt.tree.derive_epoch_secret(target_epoch) {
                    candidates.push(slot_material_from_secret(
                        target_epoch,
                        &sec,
                        num_slots,
                        true,
                        RecvCandidateKind::StagedDhAlt,
                        staged_alt.pq_gen,
                    )?);
                }
            }
            if let Some(ref pq_staged) = self.staged_pq_recv {
                if let Ok(sec) = pq_staged.tree.derive_epoch_secret(target_epoch) {
                    candidates.push(slot_material_from_secret(
                        target_epoch,
                        &sec,
                        num_slots,
                        false,
                        RecvCandidateKind::StagedPq,
                        pq_staged.pq_gen,
                    )?);
                }
            }
            if let Ok(sec) = self.recv_tree.derive_epoch_secret(target_epoch) {
                candidates.push(slot_material_from_secret(
                    target_epoch,
                    &sec,
                    num_slots,
                    false,
                    RecvCandidateKind::Current,
                    self.recv_pq_gen,
                )?);
            }
        }

        if let Some(skipped_entries) = self.skipped_recv_keys.get(&target_epoch) {
            for entry in skipped_entries {
                let kind = if entry.pre_rotation {
                    RecvCandidateKind::SkippedPreRotation
                } else {
                    RecvCandidateKind::SkippedCurrent
                };
                candidates.push(slot_material_from_secret(
                    target_epoch,
                    &entry.epoch_secret,
                    num_slots,
                    false,
                    kind,
                    self.recv_pq_gen,
                )?);
            }
        }

        if candidates.is_empty() {
            return Err(CryptoError::EpochExpired(target_epoch));
        }
        Ok(candidates)
    }

    // Explicitly advances the forward-secret receive floor to latest_epoch - MAX_SKIP_EPOCHS (inclusive).
    pub fn advance_recv_window(&mut self, latest_epoch: u64) {
        let window_floor = latest_epoch.saturating_sub(MAX_SKIP_EPOCHS);
        self.recv_tree.advance_to(window_floor);
        if let Some(ref mut s) = self.staged_recv {
            s.tree.advance_to(window_floor);
        }
        if let Some(ref mut sa) = self.staged_recv_alt {
            sa.tree.advance_to(window_floor);
        }
        if let Some(ref mut spq) = self.staged_pq_recv {
            spq.tree.advance_to(window_floor);
        }
        if let Some(ref mut spq_dh) = self.staged_pq_dh_recv {
            spq_dh.tree.advance_to(window_floor);
        }
        if let Some(ref mut spq_dh_alt) = self.staged_pq_dh_recv_alt {
            spq_dh_alt.tree.advance_to(window_floor);
        }
        if let Some(ref mut spq_dh_ord) = self.staged_pq_dh_recv_order_alt {
            spq_dh_ord.tree.advance_to(window_floor);
        }
        self.prune_skipped_before(window_floor);
    }

    fn prune_skipped_before(&mut self, floor_epoch: u64) {
        let expired: Vec<u64> = self
            .skipped_recv_keys
            .keys()
            .copied()
            .filter(|&ep| ep < floor_epoch)
            .collect();
        for ep in expired {
            self.skipped_recv_keys.remove(&ep);
        }
        while self.skipped_recv_keys.len() > MAX_SKIP_EPOCHS as usize {
            if let Some(&oldest) = self.skipped_recv_keys.keys().next() {
                self.skipped_recv_keys.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn mark_all_skipped_pre_rotation(&mut self) {
        for bucket in self.skipped_recv_keys.values_mut() {
            for entry in bucket.iter_mut() {
                entry.pre_rotation = true;
            }
        }
    }

    fn cache_skipped_range(
        &mut self,
        tree: &EpochKeyTree,
        from_epoch: u64,
        to_epoch_exclusive: u64,
        pre_rotation: bool,
    ) {
        if tree.is_exhausted() || from_epoch >= to_epoch_exclusive {
            return;
        }
        let start = from_epoch.max(tree.min_epoch());
        for ep in start..to_epoch_exclusive {
            if let Ok(sec) = tree.derive_epoch_secret(ep) {
                let bucket = self.skipped_recv_keys.entry(ep).or_default();
                let already = bucket
                    .iter()
                    .any(|k| bool::from(k.epoch_secret.ct_eq(&*sec)));
                if !already && bucket.len() < 2 {
                    bucket.push(SkippedEpochKey {
                        epoch_secret: *sec,
                        pre_rotation,
                    });
                }
            }
        }
    }

    pub fn mark_recv_consumed(
        &mut self,
        epoch: u64,
        used_staged_dh: bool,
        new_peer_dh_pub: Option<[u8; 32]>,
    ) -> Result<(), CryptoError> {
        let kind = if self.recv_tree.is_exhausted() || epoch < self.recv_tree.min_epoch() {
            if !self.skipped_recv_keys.contains_key(&epoch) {
                return Err(CryptoError::EpochExpired(epoch));
            }
            RecvCandidateKind::SkippedPreRotation
        } else if used_staged_dh {
            if self.staged_recv.is_some() {
                RecvCandidateKind::StagedDhPrimary
            } else if self.staged_recv_alt.is_some() {
                RecvCandidateKind::StagedDhAlt
            } else {
                return Err(CryptoError::EpochExpired(epoch));
            }
        } else {
            RecvCandidateKind::Current
        };
        let matched_gen = match kind {
            RecvCandidateKind::StagedDhPrimary => self
                .staged_recv
                .as_ref()
                .map_or(self.recv_pq_gen, |s| s.pq_gen),
            RecvCandidateKind::StagedDhAlt => self
                .staged_recv_alt
                .as_ref()
                .map_or(self.recv_pq_gen, |s| s.pq_gen),
            _ => self.recv_pq_gen,
        };
        self.consume_recv_internal(epoch, kind, matched_gen, new_peer_dh_pub)
    }

    pub fn mark_recv_material_consumed(
        &mut self,
        mat: &EpochSlotMaterial,
        new_peer_dh_pub: Option<[u8; 32]>,
    ) -> Result<(), CryptoError> {
        self.consume_recv_internal(mat.epoch, mat.candidate_kind, mat.pq_gen, new_peer_dh_pub)
    }

    /// Explicitly promotes the staged PQ send chain if `matched` represents an authenticated
    /// peer message decrypted under the staged PQ generation. Returns `true` if promoted.
    pub fn promote_on_peer_ack(&mut self, matched: &EpochSlotMaterial) -> bool {
        if !matches!(
            matched.candidate_kind,
            RecvCandidateKind::StagedPq
                | RecvCandidateKind::StagedPqDhPrimary
                | RecvCandidateKind::StagedPqDhAlt
                | RecvCandidateKind::StagedPqDhOrderAlt
        ) {
            return false;
        }
        self.promote_staged_pq_send(matched.pq_gen)
    }

    // Promotes the staged PQ send chain once a tree folded with that generation decrypted a
    // peer PURB, proving the peer received the Accept. Never called on unproven receipt.
    fn promote_staged_pq_send(&mut self, matched_pq_gen: u64) -> bool {
        if let Some(staged_send) = self
            .staged_pq_send
            .take_if(|send| send.pq_gen == matched_pq_gen)
        {
            self.send_root.zeroize();
            self.send_root = staged_send.root_key;
            let mut promoted_send = staged_send.tree.clone();
            promoted_send.advance_past(self.send_last_epoch);
            self.send_tree.zeroize();
            self.send_tree = promoted_send;
            self.pq_generation = staged_send.pq_gen;
            return true;
        }
        false
    }

    fn consume_recv_internal(
        &mut self,
        epoch: u64,
        kind: RecvCandidateKind,
        matched_pq_gen: u64,
        new_peer_dh_pub: Option<[u8; 32]>,
    ) -> Result<(), CryptoError> {
        if epoch <= self.base_epoch {
            return Err(CryptoError::EpochExpired(epoch));
        }

        // Delayed out-of-order skipped packets are strictly older than an already-processed epoch
        // and must never trigger a peer DH rotation or rollback peer_dh_pub.
        let is_skipped = matches!(
            kind,
            RecvCandidateKind::SkippedCurrent | RecvCandidateKind::SkippedPreRotation
        ) || self.recv_tree.is_exhausted()
            || epoch < self.recv_tree.min_epoch();

        if is_skipped {
            if self.skipped_recv_keys.remove(&epoch).is_none() {
                return Err(CryptoError::EpochExpired(epoch));
            }
            return Ok(());
        }

        // Fail closed BEFORE mutating state if the requested staged candidate does not exist.
        match kind {
            RecvCandidateKind::StagedPqDhPrimary => {
                if self.staged_pq_dh_recv.is_none() || self.staged_dh_sec.is_none() {
                    return Err(CryptoError::InvalidPqRekey);
                }
            }
            RecvCandidateKind::StagedPqDhAlt => {
                if self.staged_pq_dh_recv_alt.is_none() || self.staged_dh_sec.is_none() {
                    return Err(CryptoError::InvalidPqRekey);
                }
            }
            RecvCandidateKind::StagedPqDhOrderAlt => {
                if self.staged_pq_dh_recv_order_alt.is_none() || self.staged_dh_sec.is_none() {
                    return Err(CryptoError::InvalidPqRekey);
                }
            }
            RecvCandidateKind::StagedPq => {
                if self.staged_pq_recv.is_none() {
                    return Err(CryptoError::InvalidPqRekey);
                }
            }
            RecvCandidateKind::StagedDhPrimary => {
                if self.staged_recv.is_none() || self.staged_dh_sec.is_none() {
                    return Err(CryptoError::EpochExpired(epoch));
                }
            }
            RecvCandidateKind::StagedDhAlt => {
                if self.staged_recv_alt.is_none() || self.staged_dh_sec.is_none() {
                    return Err(CryptoError::EpochExpired(epoch));
                }
            }
            RecvCandidateKind::Current => {}
            RecvCandidateKind::SkippedCurrent | RecvCandidateKind::SkippedPreRotation => {
                unreachable!()
            }
        }

        let promoting_dh = matches!(
            kind,
            RecvCandidateKind::StagedDhPrimary
                | RecvCandidateKind::StagedDhAlt
                | RecvCandidateKind::StagedPqDhPrimary
                | RecvCandidateKind::StagedPqDhAlt
                | RecvCandidateKind::StagedPqDhOrderAlt
        );
        let effective_my_dh_sec = Zeroizing::new(if promoting_dh {
            self.staged_dh_sec.unwrap_or(self.my_dh_sec)
        } else {
            self.my_dh_sec
        });
        let validated_rotation_dh: Option<([u8; 32], Zeroizing<[u8; 32]>)> =
            if let Some(pk) = new_peer_dh_pub {
                if !bool::from(pk.ct_eq(&self.peer_dh_pub)) {
                    // Reject reflection of our own staged DH key even when not promoting DH.
                    if !promoting_dh
                        && self
                            .staged_dh_pub
                            .is_some_and(|staged| bool::from(pk.ct_eq(&staged)))
                    {
                        return Err(CryptoError::InvalidKey);
                    }
                    let dh_ss = checked_x25519(&X25519Secret::from(*effective_my_dh_sec), &pk)?;
                    Some((pk, dh_ss))
                } else {
                    None
                }
            } else {
                None
            };
        drop(effective_my_dh_sec);

        let window_floor = epoch.saturating_sub(MAX_SKIP_EPOCHS);
        self.prune_skipped_before(window_floor);

        let old_min = self.recv_tree.min_epoch();
        let cache_start = old_min.max(window_floor);

        match kind {
            RecvCandidateKind::StagedPqDhPrimary
            | RecvCandidateKind::StagedPqDhAlt
            | RecvCandidateKind::StagedPqDhOrderAlt => {
                self.mark_all_skipped_pre_rotation();
                let old_recv_tree = self.recv_tree.clone();
                self.cache_skipped_range(&old_recv_tree, cache_start, epoch, true);
                drop(old_recv_tree);

                let mut promoted = match kind {
                    RecvCandidateKind::StagedPqDhPrimary => self.staged_pq_dh_recv.take().unwrap(),
                    RecvCandidateKind::StagedPqDhAlt => self.staged_pq_dh_recv_alt.take().unwrap(),
                    RecvCandidateKind::StagedPqDhOrderAlt => {
                        self.staged_pq_dh_recv_order_alt.take().unwrap()
                    }
                    _ => unreachable!(),
                };
                self.cache_skipped_range(&promoted.tree, cache_start, epoch, false);
                promoted.tree.advance_past(epoch);

                self.recv_root.zeroize();
                self.recv_root = promoted.root_key;
                self.recv_tree.zeroize();
                self.recv_tree = promoted.tree.clone();
                self.recv_pq_gen = promoted.pq_gen;

                if let (Some(staged_sec_ref), Some(staged_pub_val)) =
                    (self.staged_dh_sec.as_ref(), self.staged_dh_pub)
                {
                    let promoted_sec = Zeroizing::new(*staged_sec_ref);
                    self.my_dh_sec.zeroize();
                    self.my_dh_sec = *promoted_sec;
                    self.my_dh_pub = staged_pub_val;
                }
                if let Some(ref mut s) = self.staged_dh_sec {
                    s.zeroize();
                }
                self.staged_dh_sec = None;
                self.staged_dh_pub = None;
                self.staged_recv = None;
                self.staged_recv_alt = None;
                self.staged_recv_alt_peer_dh = None;
                self.staged_pq_recv = None;
                self.staged_pq_dh_recv = None;
                self.staged_pq_dh_recv_alt = None;
                self.staged_pq_dh_recv_order_alt = None;

                let _ = self.promote_staged_pq_send(promoted.pq_gen);
            }
            RecvCandidateKind::StagedDhPrimary | RecvCandidateKind::StagedDhAlt => {
                self.mark_all_skipped_pre_rotation();
                // Preserve unreceived pre-rotation epochs in-window before erasing the old receive tree.
                let old_recv_tree = self.recv_tree.clone();
                self.cache_skipped_range(&old_recv_tree, cache_start, epoch, true);
                drop(old_recv_tree);

                let mut promoted = match kind {
                    RecvCandidateKind::StagedDhPrimary => self.staged_recv.take().unwrap(),
                    RecvCandidateKind::StagedDhAlt => self.staged_recv_alt.take().unwrap(),
                    _ => unreachable!(),
                };
                self.staged_recv = None;
                self.staged_recv_alt = None;
                self.staged_recv_alt_peer_dh = None;

                self.cache_skipped_range(&promoted.tree, cache_start, epoch, false);
                promoted.tree.advance_past(epoch);
                self.recv_root.zeroize();
                self.recv_root = promoted.root_key;
                self.recv_tree.zeroize();
                self.recv_tree = promoted.tree.clone();
                self.recv_pq_gen = promoted.pq_gen;

                if let (Some(staged_sec_ref), Some(staged_pub_val)) =
                    (self.staged_dh_sec.as_ref(), self.staged_dh_pub)
                {
                    let promoted_sec = Zeroizing::new(*staged_sec_ref);
                    self.my_dh_sec.zeroize();
                    self.my_dh_sec = *promoted_sec;
                    self.my_dh_pub = staged_pub_val;
                }
                if let Some(ref mut s) = self.staged_dh_sec {
                    s.zeroize();
                }
                self.staged_dh_sec = None;
                self.staged_dh_pub = None;

                // If a PQ rekey was still staged on the peer (e.g. delayed Accept), advance
                // staged_pq_recv to the matching post-DH PQ receive root (Primary vs Alt) so
                // Accept completion still converges.
                if self.staged_pq_recv.is_some() {
                    let promoted_pq_dh = match kind {
                        RecvCandidateKind::StagedDhPrimary => self.staged_pq_dh_recv.take(),
                        RecvCandidateKind::StagedDhAlt => self.staged_pq_dh_recv_alt.take(),
                        _ => unreachable!(),
                    };
                    if let Some(mut pq_dh) = promoted_pq_dh {
                        pq_dh.tree.advance_past(epoch);
                        self.staged_pq_recv = Some(pq_dh);
                    } else if let Some(ref mut spq) = self.staged_pq_recv {
                        spq.tree.advance_past(epoch);
                    }
                }
                self.staged_pq_dh_recv = None;
                self.staged_pq_dh_recv_alt = None;
                self.staged_pq_dh_recv_order_alt = None;
                // Only promote staged_pq_send if this tree actually carried the staged PQ generation.
                if matched_pq_gen > self.pq_generation && promoted.pq_gen == matched_pq_gen {
                    let _ = self.promote_staged_pq_send(promoted.pq_gen);
                }
            }
            RecvCandidateKind::StagedPq => {
                self.mark_all_skipped_pre_rotation();
                let old_recv_tree = self.recv_tree.clone();
                self.cache_skipped_range(&old_recv_tree, cache_start, epoch, true);
                drop(old_recv_tree);

                let mut promoted = self.staged_pq_recv.take().unwrap();
                self.cache_skipped_range(&promoted.tree, cache_start, epoch, false);
                promoted.tree.advance_past(epoch);
                self.recv_root.zeroize();
                self.recv_root = promoted.root_key;
                self.recv_tree.zeroize();
                self.recv_tree = promoted.tree.clone();
                self.recv_pq_gen = promoted.pq_gen;

                self.staged_pq_dh_recv = None;
                self.staged_pq_dh_recv_alt = None;
                self.staged_pq_dh_recv_order_alt = None;

                // Refresh any still-unpromoted local staged DH receive tree against the newly
                // promoted PQ receive root so future DH promotion stays on the new PQ generation.
                if let (Some(staged_sec_ref), Some(staged_pub)) =
                    (self.staged_dh_sec.as_ref(), self.staged_dh_pub)
                {
                    let staged_sec = Zeroizing::new(*staged_sec_ref);
                    if let Ok(dh_ss) =
                        checked_x25519(&X25519Secret::from(*staged_sec), &self.peer_dh_pub)
                    {
                        let (st_root, st_seed) = kdf_dir_dh_step(
                            &self.recv_root,
                            &dh_ss,
                            &staged_pub,
                            &self.peer_dh_pub,
                        );
                        let mut st_tree = EpochKeyTree::new(self.base_epoch, &st_seed);
                        Self::sync_tree_floor(&mut st_tree, &self.recv_tree);
                        self.staged_recv = Some(StagedRecvState {
                            root_key: *st_root,
                            tree: st_tree,
                            pq_gen: self.recv_pq_gen,
                        });
                        if let Some(alt_peer_dh) = self.staged_recv_alt_peer_dh {
                            if let Ok(alt_dh_ss) =
                                checked_x25519(&X25519Secret::from(*staged_sec), &alt_peer_dh)
                            {
                                let (alt_root, alt_seed) = kdf_dir_dh_step(
                                    &self.recv_root,
                                    &alt_dh_ss,
                                    &staged_pub,
                                    &alt_peer_dh,
                                );
                                let mut alt_tree = EpochKeyTree::new(self.base_epoch, &alt_seed);
                                Self::sync_tree_floor(&mut alt_tree, &self.recv_tree);
                                self.staged_recv_alt = Some(StagedRecvState {
                                    root_key: *alt_root,
                                    tree: alt_tree,
                                    pq_gen: self.recv_pq_gen,
                                });
                            } else {
                                self.staged_recv_alt = None;
                                self.staged_recv_alt_peer_dh = None;
                            }
                        } else {
                            self.staged_recv_alt = None;
                        }
                    }
                }

                let _ = self.promote_staged_pq_send(promoted.pq_gen);
            }
            RecvCandidateKind::Current => {
                let old_recv_tree = self.recv_tree.clone();
                self.cache_skipped_range(&old_recv_tree, cache_start, epoch, false);
                drop(old_recv_tree);

                self.recv_tree.advance_past(epoch);
                // Prune unreachable <= epoch secrets from every staged receive tree too (RATCHET-06).
                if let Some(ref mut s) = self.staged_recv {
                    s.tree.advance_past(epoch);
                }
                if let Some(ref mut sa) = self.staged_recv_alt {
                    sa.tree.advance_past(epoch);
                }
                if let Some(ref mut spq) = self.staged_pq_recv {
                    spq.tree.advance_past(epoch);
                }
                if let Some(ref mut spq_dh) = self.staged_pq_dh_recv {
                    spq_dh.tree.advance_past(epoch);
                }
                if let Some(ref mut spq_dh_alt) = self.staged_pq_dh_recv_alt {
                    spq_dh_alt.tree.advance_past(epoch);
                }
                if let Some(ref mut spq_dh_ord) = self.staged_pq_dh_recv_order_alt {
                    spq_dh_ord.tree.advance_past(epoch);
                }
            }
            RecvCandidateKind::SkippedCurrent | RecvCandidateKind::SkippedPreRotation => {
                unreachable!()
            }
        }

        self.skipped_recv_keys.remove(&epoch);
        self.prune_skipped_before(window_floor);

        if let Some((pk, dh_ss)) = validated_rotation_dh {
            self.apply_peer_dh_rotation(pk, &dh_ss);
        }

        Ok(())
    }

    fn apply_peer_dh_rotation(&mut self, new_peer_dh_pub: [u8; 32], dh_ss: &[u8; 32]) {
        self.mark_all_skipped_pre_rotation();

        let (next_send_root, next_send_seed) =
            kdf_dir_dh_step(&self.send_root, dh_ss, &new_peer_dh_pub, &self.my_dh_pub);
        self.send_root.zeroize();
        self.send_root = *next_send_root;
        let mut next_send_tree = EpochKeyTree::new(self.base_epoch, &next_send_seed);
        next_send_tree.advance_past(self.send_last_epoch);
        self.send_tree.zeroize();
        self.send_tree = next_send_tree;

        // Also fold the peer's DH rotation into any staged PQ send chain so promotion never drops DH PCS.
        if let Some(ref mut spq_send) = self.staged_pq_send {
            let (next_pq_send_root, next_pq_send_seed) =
                kdf_dir_dh_step(&spq_send.root_key, dh_ss, &new_peer_dh_pub, &self.my_dh_pub);
            spq_send.root_key.zeroize();
            spq_send.root_key = *next_pq_send_root;
            let mut next_pq_tree = EpochKeyTree::new(self.base_epoch, &next_pq_send_seed);
            next_pq_tree.advance_past(self.send_last_epoch);
            spq_send.tree.zeroize();
            spq_send.tree = next_pq_tree;
        }

        let prev_peer_dh_pub = self.peer_dh_pub;
        self.peer_dh_pub = new_peer_dh_pub;

        // If a local DH key was already staged before cross-flight rotation, keep both candidate receive trees.
        if let (Some(staged_sec_ref), Some(staged_pub)) =
            (self.staged_dh_sec.as_ref(), self.staged_dh_pub)
        {
            let staged_sec = Zeroizing::new(*staged_sec_ref);
            if let Ok(updated_dh) =
                checked_x25519(&X25519Secret::from(*staged_sec), &new_peer_dh_pub)
            {
                let (updated_root, updated_seed) =
                    kdf_dir_dh_step(&self.recv_root, &updated_dh, &staged_pub, &new_peer_dh_pub);
                let mut updated_tree = EpochKeyTree::new(self.base_epoch, &updated_seed);
                Self::sync_tree_floor(&mut updated_tree, &self.recv_tree);
                self.staged_recv_alt = self.staged_recv.take();
                self.staged_recv_alt_peer_dh =
                    self.staged_recv_alt.as_ref().map(|_| prev_peer_dh_pub);
                self.staged_recv = Some(StagedRecvState {
                    root_key: *updated_root,
                    tree: updated_tree,
                    pq_gen: self.recv_pq_gen,
                });

                if let Some(ref spq_recv) = self.staged_pq_recv {
                    let (updated_pq_root, updated_pq_seed) = kdf_dir_dh_step(
                        &spq_recv.root_key,
                        &updated_dh,
                        &staged_pub,
                        &new_peer_dh_pub,
                    );
                    let mut updated_pq_tree = EpochKeyTree::new(self.base_epoch, &updated_pq_seed);
                    Self::sync_tree_floor(&mut updated_pq_tree, &spq_recv.tree);
                    self.staged_pq_dh_recv_alt = self.staged_pq_dh_recv.take();
                    self.staged_pq_dh_recv = Some(StagedRecvState {
                        root_key: *updated_pq_root,
                        tree: updated_pq_tree,
                        pq_gen: spq_recv.pq_gen,
                    });
                }
            }
        }
    }

    /// Initiates a periodic ML-KEM-768 post-quantum ratchet re-encapsulation offer.
    /// Only the session initiator may initiate (deterministic glare rule).
    pub fn initiate_pq_rekey(&mut self, current_epoch: u64) -> Result<Vec<u8>, CryptoError> {
        if !self.is_initiator
            || self.staged_pq_offer.is_some()
            || self.staged_pq_send.is_some()
            || self.staged_pq_recv.is_some()
        {
            return Err(CryptoError::InvalidPqRekey);
        }
        let next_gen = self
            .pq_generation
            .checked_add(1)
            .ok_or(CryptoError::InvalidPqRekey)?;
        let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| CryptoError::Rng)?;
        let ek_bytes: [u8; ml_kem_768::EK_LEN] = ek.into_bytes();
        let ek_hash = *blake3::hash(&ek_bytes).as_bytes();
        let dk_bytes = Zeroizing::new(dk.into_bytes());

        self.staged_pq_offer = Some(StagedPqOffer {
            pq_gen: next_gen,
            offered_at_epoch: current_epoch,
            ek_hash,
            dk_bytes: dk_bytes.to_vec(),
        });

        let msg = PqRekeyWire::Offer {
            pq_gen: next_gen,
            ek: ek_bytes.to_vec(),
        };
        postcard::to_stdvec(&msg).map_err(|_| CryptoError::Serialization)
    }

    /// Responder-side pure encapsulation against an initiator's ML-KEM-768 Offer.
    /// Does not mutate `self`: callers should transmit the Accept PURB and call
    /// `commit_pq_rekey(commit, write_epoch)` once accepted by the quorum.
    pub fn accept_pq_offer(
        &self,
        offer_bytes: &[u8],
    ) -> Result<(Vec<u8>, PqRekeyCommit), CryptoError> {
        if self.is_initiator || offer_bytes.len() > MAX_PQ_REKEY_WIRE_LEN {
            return Err(CryptoError::InvalidPqRekey);
        }
        let (msg, trailing): (PqRekeyWire, &[u8]) =
            postcard::take_from_bytes(offer_bytes).map_err(|_| CryptoError::InvalidPqRekey)?;
        if !trailing.is_empty() {
            return Err(CryptoError::InvalidPqRekey);
        }
        let PqRekeyWire::Offer { pq_gen, ek } = msg else {
            return Err(CryptoError::InvalidPqRekey);
        };
        let expected_gen = self
            .pq_generation
            .checked_add(1)
            .ok_or(CryptoError::InvalidPqRekey)?;
        if pq_gen != expected_gen || ek.len() != ml_kem_768::EK_LEN {
            return Err(CryptoError::InvalidPqRekey);
        }
        let ek_arr: [u8; ml_kem_768::EK_LEN] = ek
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPqRekey)?;
        let ek_obj = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|_| CryptoError::InvalidPqRekey)?;
        let ek_hash = *blake3::hash(&ek_arr).as_bytes();

        let (pq_ss_obj, pq_ct_obj) = ek_obj.try_encaps().map_err(|_| CryptoError::Rng)?;
        let pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());
        let pq_ct: [u8; ml_kem_768::CT_LEN] = pq_ct_obj.into_bytes();
        let ct_hash = *blake3::hash(&pq_ct).as_bytes();

        let accept_wire = PqRekeyWire::Accept {
            pq_gen,
            ek_hash,
            ct: pq_ct.to_vec(),
        };
        let accept_bytes =
            postcard::to_stdvec(&accept_wire).map_err(|_| CryptoError::Serialization)?;
        let commit = PqRekeyCommit {
            pq_gen,
            ek_hash,
            ct_hash,
            pq_ss: *pq_ss,
        };
        Ok((accept_bytes, commit))
    }

    /// Alias for `accept_pq_offer`.
    pub fn respond_pq_rekey(
        &self,
        offer_bytes: &[u8],
    ) -> Result<(Vec<u8>, PqRekeyCommit), CryptoError> {
        self.accept_pq_offer(offer_bytes)
    }

    /// Stages responder-side post-PQ send and receive chains without bumping `pq_generation`
    /// or overwriting live gen-`g` DH chains. Promotion occurs only when an authenticated
    /// peer PURB decrypts under the staged PQ generation.
    pub fn commit_pq_rekey(
        &mut self,
        commit: PqRekeyCommit,
        current_epoch: u64,
    ) -> Result<(), CryptoError> {
        if self.is_initiator {
            return Err(CryptoError::InvalidPqRekey);
        }
        let expected_gen = self
            .pq_generation
            .checked_add(1)
            .ok_or(CryptoError::InvalidPqRekey)?;
        if commit.pq_gen != expected_gen {
            return Err(CryptoError::InvalidPqRekey);
        }

        // Ensure a local DH key is staged BEFORE folding PQ entropy so whether the caller
        // calls `ensure_staged_dh_pub()` before or after `commit_pq_rekey`, the exact same
        // staged DH pubkey is folded into the staged PQ receive candidates without clobbering
        // the live gen-g `staged_recv` tree.
        let staged_pub = self.try_ensure_staged_dh_pub()?;

        let (next_send_root, next_send_seed) = kdf_dir_pq_step(
            &self.send_root,
            &commit.pq_ss,
            &commit.ek_hash,
            &commit.ct_hash,
            commit.pq_gen,
            b"resp-to-init",
        );
        let mut next_send_tree = EpochKeyTree::new(self.base_epoch, &next_send_seed);
        next_send_tree.advance_past(self.send_last_epoch);
        self.staged_pq_send = Some(StagedPqSend {
            pq_gen: commit.pq_gen,
            root_key: *next_send_root,
            tree: next_send_tree,
        });

        let (next_recv_root, next_recv_seed) = kdf_dir_pq_step(
            &self.recv_root,
            &commit.pq_ss,
            &commit.ek_hash,
            &commit.ct_hash,
            commit.pq_gen,
            b"init-to-resp",
        );
        let mut staged_pq_tree = EpochKeyTree::new(self.base_epoch, &next_recv_seed);
        Self::sync_tree_floor(&mut staged_pq_tree, &self.recv_tree);
        self.staged_pq_recv = Some(StagedRecvState {
            root_key: *next_recv_root,
            tree: staged_pq_tree,
            pq_gen: commit.pq_gen,
        });

        // Candidate 1 (Primary DH-then-PQ): Alice rotates DH with current `peer_dh_pub`, then
        // runs `complete_pq_rekey`. Strictly paired with `self.staged_recv`.
        let staged_pq_dh_primary = self.staged_recv.as_ref().map(|staged_dh| {
            let (dh_pq_root, dh_pq_seed) = kdf_dir_pq_step(
                &staged_dh.root_key,
                &commit.pq_ss,
                &commit.ek_hash,
                &commit.ct_hash,
                commit.pq_gen,
                b"init-to-resp",
            );
            let mut dh_pq_tree = EpochKeyTree::new(self.base_epoch, &dh_pq_seed);
            Self::sync_tree_floor(&mut dh_pq_tree, &staged_dh.tree);
            StagedRecvState {
                root_key: *dh_pq_root,
                tree: dh_pq_tree,
                pq_gen: commit.pq_gen,
            }
        });

        // Candidate 2 (Alt DH-then-PQ): Simultaneous cross-flight case where Bob staged DH before
        // seeing Alice's rotated DH pubkey, so Alice rotated her send chain with Bob's staged DH
        // and Alice's previous DH key (`staged_recv_alt`) before running `complete_pq_rekey`.
        // Strictly paired with `self.staged_recv_alt`.
        let staged_pq_dh_alt = self.staged_recv_alt.as_ref().map(|staged_dh_alt| {
            let (dh_pq_root, dh_pq_seed) = kdf_dir_pq_step(
                &staged_dh_alt.root_key,
                &commit.pq_ss,
                &commit.ek_hash,
                &commit.ct_hash,
                commit.pq_gen,
                b"init-to-resp",
            );
            let mut dh_pq_tree = EpochKeyTree::new(self.base_epoch, &dh_pq_seed);
            Self::sync_tree_floor(&mut dh_pq_tree, &staged_dh_alt.tree);
            StagedRecvState {
                root_key: *dh_pq_root,
                tree: dh_pq_tree,
                pq_gen: commit.pq_gen,
            }
        });

        // Candidate 3 (PQ-then-DH): Alice runs `complete_pq_rekey` first, then rotates DH later.
        let staged_pq_dh_order_alt = self.staged_dh_sec.as_ref().and_then(|sec_ref| {
            let sec = Zeroizing::new(*sec_ref);
            checked_x25519(&X25519Secret::from(*sec), &self.peer_dh_pub)
                .ok()
                .map(|dh_ss| {
                    let (pq_dh_root, pq_dh_seed) =
                        kdf_dir_dh_step(&next_recv_root, &dh_ss, &staged_pub, &self.peer_dh_pub);
                    let mut pq_dh_tree = EpochKeyTree::new(self.base_epoch, &pq_dh_seed);
                    Self::sync_tree_floor(&mut pq_dh_tree, &self.recv_tree);
                    StagedRecvState {
                        root_key: *pq_dh_root,
                        tree: pq_dh_tree,
                        pq_gen: commit.pq_gen,
                    }
                })
        });

        self.staged_pq_dh_recv = staged_pq_dh_primary;
        self.staged_pq_dh_recv_alt = staged_pq_dh_alt;
        self.staged_pq_dh_recv_order_alt = staged_pq_dh_order_alt;
        // Do NOT bump `self.pq_generation` yet: activation occurs only upon peer proof of receipt.
        self.last_pq_rekey_epoch = current_epoch;
        drop(commit);
        Ok(())
    }

    /// Initiator-side completion of a PQ rekey Offer upon receiving an authenticated Accept.
    pub fn complete_pq_rekey(
        &mut self,
        accept_bytes: &[u8],
        current_epoch: u64,
    ) -> Result<(), CryptoError> {
        if !self.is_initiator || accept_bytes.len() > MAX_PQ_REKEY_WIRE_LEN {
            return Err(CryptoError::InvalidPqRekey);
        }
        let (msg, trailing): (PqRekeyWire, &[u8]) =
            postcard::take_from_bytes(accept_bytes).map_err(|_| CryptoError::InvalidPqRekey)?;
        if !trailing.is_empty() {
            return Err(CryptoError::InvalidPqRekey);
        }
        let PqRekeyWire::Accept {
            pq_gen,
            ek_hash: accept_ek_hash,
            ct,
        } = msg
        else {
            return Err(CryptoError::InvalidPqRekey);
        };
        let offer = self
            .staged_pq_offer
            .as_ref()
            .ok_or(CryptoError::InvalidPqRekey)?;
        // Verify both generation and ek_hash in constant time BEFORE decapsulation so a stale
        // Accept for an expired Offer can never trigger ML-KEM implicit rejection corruption.
        if pq_gen != offer.pq_gen
            || ct.len() != ml_kem_768::CT_LEN
            || !constant_time_eq_32(&accept_ek_hash, &offer.ek_hash)
        {
            return Err(CryptoError::InvalidPqRekey);
        }
        let dk_arr: Zeroizing<[u8; ml_kem_768::DK_LEN]> = Zeroizing::new(
            offer
                .dk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidPqRekey)?,
        );
        let ct_arr: [u8; ml_kem_768::CT_LEN] = ct
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let dk_obj = ml_kem_768::DecapsKey::try_from_bytes(*dk_arr)
            .map_err(|_| CryptoError::InvalidPqRekey)?;
        let ct_obj = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let pq_ss = Zeroizing::new(
            dk_obj
                .try_decaps(&ct_obj)
                .map_err(|_| CryptoError::DecapsFailed)?
                .into_bytes(),
        );
        let ek_hash = offer.ek_hash;
        let ct_hash = *blake3::hash(&ct_arr).as_bytes();

        // Erase one-time ML-KEM decapsulation key immediately on verified decapsulation.
        self.staged_pq_offer = None;

        let (next_recv_root, next_recv_seed) = kdf_dir_pq_step(
            &self.recv_root,
            &pq_ss,
            &ek_hash,
            &ct_hash,
            pq_gen,
            b"resp-to-init",
        );
        // Stage the new receive chain while keeping live gen-g `recv_tree` and `staged_recv` intact.
        let mut next_recv_tree = EpochKeyTree::new(self.base_epoch, &next_recv_seed);
        Self::sync_tree_floor(&mut next_recv_tree, &self.recv_tree);
        self.staged_pq_recv = Some(StagedRecvState {
            root_key: *next_recv_root,
            tree: next_recv_tree,
            pq_gen,
        });

        let (next_send_root, next_send_seed) = kdf_dir_pq_step(
            &self.send_root,
            &pq_ss,
            &ek_hash,
            &ct_hash,
            pq_gen,
            b"init-to-resp",
        );
        self.send_root.zeroize();
        self.send_root = *next_send_root;
        let mut next_send_tree = EpochKeyTree::new(self.base_epoch, &next_send_seed);
        next_send_tree.advance_past(self.send_last_epoch);
        self.send_tree.zeroize();
        self.send_tree = next_send_tree;

        // Derive post-PQ staged DH receive trees without clobbering live gen-g `staged_recv*`.
        if let (Some(staged_sec_ref), Some(staged_pub)) =
            (self.staged_dh_sec.as_ref(), self.staged_dh_pub)
        {
            let staged_sec = Zeroizing::new(*staged_sec_ref);
            if let Ok(dh_ss) = checked_x25519(&X25519Secret::from(*staged_sec), &self.peer_dh_pub) {
                let (st_root, st_seed) =
                    kdf_dir_dh_step(&next_recv_root, &dh_ss, &staged_pub, &self.peer_dh_pub);
                let mut st_tree = EpochKeyTree::new(self.base_epoch, &st_seed);
                Self::sync_tree_floor(&mut st_tree, &self.recv_tree);
                self.staged_pq_dh_recv = Some(StagedRecvState {
                    root_key: *st_root,
                    tree: st_tree,
                    pq_gen,
                });
            } else {
                self.staged_pq_dh_recv = None;
            }
            self.staged_pq_dh_recv_alt = self.staged_recv_alt_peer_dh.and_then(|alt_peer_dh| {
                checked_x25519(&X25519Secret::from(*staged_sec), &alt_peer_dh)
                    .ok()
                    .map(|alt_dh_ss| {
                        let (alt_root, alt_seed) =
                            kdf_dir_dh_step(&next_recv_root, &alt_dh_ss, &staged_pub, &alt_peer_dh);
                        let mut alt_tree = EpochKeyTree::new(self.base_epoch, &alt_seed);
                        Self::sync_tree_floor(&mut alt_tree, &self.recv_tree);
                        StagedRecvState {
                            root_key: *alt_root,
                            tree: alt_tree,
                            pq_gen,
                        }
                    })
            });
            self.staged_pq_dh_recv_order_alt = self.staged_recv.as_ref().map(|staged_dh| {
                let (dh_pq_root, dh_pq_seed) = kdf_dir_pq_step(
                    &staged_dh.root_key,
                    &pq_ss,
                    &ek_hash,
                    &ct_hash,
                    pq_gen,
                    b"resp-to-init",
                );
                let mut dh_pq_tree = EpochKeyTree::new(self.base_epoch, &dh_pq_seed);
                Self::sync_tree_floor(&mut dh_pq_tree, &staged_dh.tree);
                StagedRecvState {
                    root_key: *dh_pq_root,
                    tree: dh_pq_tree,
                    pq_gen,
                }
            });
        } else {
            self.staged_pq_dh_recv = None;
            self.staged_pq_dh_recv_alt = None;
            self.staged_pq_dh_recv_order_alt = None;
        }

        self.pq_generation = pq_gen;
        self.last_pq_rekey_epoch = current_epoch;
        Ok(())
    }

    // Offline authorship deniability simulator: takes &self without mutating live ratchet state.
    #[allow(clippy::too_many_arguments)]
    pub fn forge_incoming_purb_as_recipient(
        &self,
        epoch: u64,
        num_slots: usize,
        msg_id: [u8; 16],
        chunk_idx: u16,
        total_chunks: u16,
        flags: u8,
        merkle_root: [u8; 32],
        payload: &[u8],
        next_dh_pub: Option<[u8; 32]>,
        use_staged_dh: bool,
    ) -> Result<[u8; PURB_LEN], CryptoError> {
        let candidates = self.peek_recv_for_epoch(epoch, epoch, num_slots)?;
        let mat = if use_staged_dh {
            candidates
                .iter()
                .find(|m| matches!(m.candidate_kind, RecvCandidateKind::StagedDhPrimary))
                .or_else(|| candidates.iter().find(|m| m.used_staged_dh))
        } else {
            candidates
                .iter()
                .find(|m| matches!(m.candidate_kind, RecvCandidateKind::Current))
                .or_else(|| candidates.iter().find(|m| !m.used_staged_dh))
        }
        .ok_or(CryptoError::EpochExpired(epoch))?;

        let advertised_dh = match next_dh_pub {
            Some(pk) => pk,
            None => {
                // Genuine senders avoid the recipient's DH pubkey (`self.my_dh_pub`).
                let (_ephem_sec, ephem_pub) = generate_valid_x25519_keypair(Some(&self.my_dh_pub))?;
                ephem_pub
            }
        };

        seal_purb_chunk(
            &mat.purb_key,
            &mat.dv_mac_key,
            epoch,
            msg_id,
            chunk_idx,
            total_chunks,
            flags,
            advertised_dh,
            merkle_root,
            payload,
        )
    }

    pub fn current_window_slots(
        &self,
        sealed_epochs: &[u64],
        latest_epoch: u64,
        num_slots: usize,
    ) -> BTreeMap<u64, Vec<EpochSlotMaterial>> {
        let mut out = BTreeMap::new();
        for &ep in sealed_epochs {
            if let Ok(mats) = self.peek_recv_for_epoch(ep, latest_epoch, num_slots) {
                out.insert(ep, mats);
            }
        }
        out
    }
}
