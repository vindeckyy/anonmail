use crate::{
    purb::{constant_time_eq_32, seal_purb_chunk, PURB_NONCE_LEN, PURB_TAG_LEN},
    CryptoError, PURB_LEN,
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
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const INVITE_PREFIX: &str = "nmep1:";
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

fn validate_num_slots(num_slots: usize) -> Result<(), CryptoError> {
    if num_slots < INTRO_BUCKET_SIZE || !num_slots.is_power_of_two() {
        return Err(CryptoError::InvalidDomainBits(0));
    }
    Ok(())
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteBundle {
    pub version: u8,
    pub x25519_pub: [u8; 32],
    pub ml_kem_ek: Vec<u8>,
    pub intro_seed: [u8; 32],
    pub quorum_hints: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingContactInvite {
    x25519_sec: [u8; 32],
    ml_kem_dk: Vec<u8>,
    ml_kem_ek_hash: [u8; 32],
    pub intro_seed: [u8; 32],
    pub quorum_hints: Vec<String>,
    invite_auth_token: Option<[u8; 32]>,
}

impl fmt::Debug for PendingContactInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingContactInvite")
            .field("x25519_sec", &"[REDACTED]")
            .field("ml_kem_dk_len", &self.ml_kem_dk.len())
            .field("quorum_hints", &self.quorum_hints)
            .field("requires_auth_token", &self.invite_auth_token.is_some())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub enum RecvCandidateKind {
    Current,
    StagedDhPrimary,
    StagedDhAlt,
    StagedPq,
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
    pub used_staged_dh: bool,
    pub candidate_kind: RecvCandidateKind,
    pub pq_gen: u64,
}

impl fmt::Debug for EpochSlotMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochSlotMaterial")
            .field("epoch", &self.epoch)
            .field("slot_primary", &self.slot_primary)
            .field("slot_secondary", &self.slot_secondary)
            .field("purb_key", &"[REDACTED]")
            .field("dv_mac_key", &"[REDACTED]")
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
        bool::from(self.purb_key.ct_eq(&other.purb_key) & self.dv_mac_key.ct_eq(&other.dv_mac_key))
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
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-ggm-spine-v2");
    h.update(spine_seed);
    h.update(&[block_idx]);
    let mut out = Zeroizing::new([0u8; 64]);
    h.finalize_xof().fill(&mut *out);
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
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-ggm-split-v2");
    h.update(seed);
    h.update(&[block_idx, rel_depth]);
    h.update(&prefix.to_le_bytes());
    let mut out = Zeroizing::new([0u8; 64]);
    h.finalize_xof().fill(&mut *out);
    let mut left = Zeroizing::new([0u8; 32]);
    let mut right = Zeroizing::new([0u8; 32]);
    left.copy_from_slice(&out[..32]);
    right.copy_from_slice(&out[32..]);
    (left, right)
}

fn ggm_leaf_secret(seed: &[u8; 32], epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-ggm-leaf-v2");
    h.update(seed);
    h.update(&epoch.to_le_bytes());
    Zeroizing::new(*h.finalize().as_bytes())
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
        let (block0_root, next_spine) = ggm_spine_step(chain_seed, 0);
        let mut tree = Self {
            base_epoch,
            min_offset: 0,
            block_idx: 0,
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

    fn min_epoch(&self) -> u64 {
        self.base_epoch.saturating_add(self.min_offset)
    }

    fn derive_epoch_secret(&self, epoch: u64) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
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

    fn advance_to(&mut self, new_min_epoch: u64) {
        let Some(target_offset) = new_min_epoch.checked_sub(self.base_epoch) else {
            return;
        };
        self.advance_offset(target_offset);
    }

    fn advance_offset(&mut self, new_min_offset: u64) {
        if new_min_offset <= self.min_offset {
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
    // PQ generation folded into this tree; promotion of staged PQ send state keys off it.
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

/// Returns the PQ generation of an Offer or Accept control payload, or None if malformed.
pub fn pq_rekey_generation(bytes: &[u8]) -> Option<(bool, u64)> {
    let (msg, trailing): (PqRekeyWire, &[u8]) = postcard::take_from_bytes(bytes).ok()?;
    if !trailing.is_empty() {
        return None;
    }
    match msg {
        PqRekeyWire::Offer { pq_gen, .. } => Some((true, pq_gen)),
        PqRekeyWire::Accept { pq_gen, .. } => Some((false, pq_gen)),
    }
}

#[derive(Serialize, Deserialize)]
enum PqRekeyWire {
    Offer { pq_gen: u64, ek: Vec<u8> },
    Accept { pq_gen: u64, ct: Vec<u8> },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BilateralRatchet {
    pub is_initiator: bool,
    pub base_epoch: u64,
    send_root: [u8; 32],
    recv_root: [u8; 32],
    send_tree: EpochKeyTree,
    send_last_epoch: u64,
    recv_tree: EpochKeyTree,
    my_dh_sec: [u8; 32],
    pub my_dh_pub: [u8; 32],
    staged_dh_sec: Option<[u8; 32]>,
    pub staged_dh_pub: Option<[u8; 32]>,
    pub peer_dh_pub: [u8; 32],
    staged_recv: Option<StagedRecvState>,
    staged_recv_alt: Option<StagedRecvState>,
    skipped_recv_keys: BTreeMap<u64, Vec<SkippedEpochKey>>,
    initial_local_dh_pub: [u8; 32],
    initial_peer_dh_pub: [u8; 32],
    safety_hash: [u8; 32],
    pub pq_generation: u64,
    last_pq_rekey_epoch: u64,
    staged_pq_offer: Option<StagedPqOffer>,
    staged_pq_recv: Option<StagedRecvState>,
    staged_pq_send: Option<StagedPqSend>,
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
        self.skipped_recv_keys.clear();
        self.staged_pq_offer = None;
        self.staged_pq_send = None;
        self.staged_pq_recv = None;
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

fn derive_distinct_slots(
    epoch_secret: &[u8; 32],
    num_slots: usize,
) -> Result<(usize, usize), CryptoError> {
    validate_num_slots(num_slots)?;
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-slot-coords-v2");
    h.update(epoch_secret);
    let mut xof = h.finalize_xof();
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
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-intro-slot-v2");
    h.update(intro_seed);
    h.update(&epoch.to_le_bytes());
    let mut xof = h.finalize_xof();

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

    let mut h_mask = blake3::Hasher::new_derive_key("nmep-v1-intro-outer-mask-key-v2");
    h_mask.update(intro_seed);
    h_mask.update(&epoch.to_le_bytes());
    let outer_mask_key = *h_mask.finalize().as_bytes();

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
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-intro-outer-mask-v2");
    h.update(outer_mask_key);
    h.update(nonce);
    let mut keystream = Zeroizing::new([0u8; INTRO_OUTER_HEADER_LEN]);
    h.finalize_xof().fill(&mut *keystream);
    for (dst, &k) in header.iter_mut().zip(keystream.iter()) {
        *dst ^= k;
    }
}

// Extracts a replay-deduplication identifier bound to (bob_x25519_pub, pq_ct) rather than outer ciphertext bytes.
pub fn intro_replay_key(
    purb: &[u8; PURB_LEN],
    intro_seed: &[u8; 32],
    epoch: u64,
    num_slots: usize,
) -> Result<[u8; 32], CryptoError> {
    let intro_mat = derive_intro_slot_material(intro_seed, epoch, num_slots)?;
    let nonce: [u8; PURB_NONCE_LEN] = purb[0..PURB_NONCE_LEN].try_into().unwrap();
    let mut header = [0u8; INTRO_OUTER_HEADER_LEN];
    header.copy_from_slice(&purb[PURB_NONCE_LEN..PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN]);
    xor_intro_outer_header(&intro_mat.outer_mask_key, &nonce, &mut header);
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-intro-replay-id-v2");
    h.update(&header);
    Ok(*h.finalize().as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn derive_intro_inner_key_and_aad(
    dh_ss: &[u8; 32],
    pq_ss: &[u8; 32],
    alice_x25519_pub: &[u8; 32],
    bob_x25519_pub: &[u8; 32],
    alice_mlkem_ek_hash: &[u8; 32],
    pq_ct_hash: &[u8; 32],
    intro_seed: &[u8; 32],
    epoch: u64,
) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut hk = blake3::Hasher::new_derive_key("nmep-v1-intro-inner-key-v2");
    hk.update(pq_ss);
    hk.update(dh_ss);
    hk.update(alice_x25519_pub);
    hk.update(bob_x25519_pub);
    hk.update(alice_mlkem_ek_hash);
    hk.update(pq_ct_hash);
    hk.update(intro_seed);
    hk.update(&epoch.to_le_bytes());

    let mut ha = blake3::Hasher::new_derive_key("nmep-v1-intro-inner-aad-v2");
    ha.update(alice_x25519_pub);
    ha.update(bob_x25519_pub);
    ha.update(alice_mlkem_ek_hash);
    ha.update(pq_ct_hash);
    ha.update(intro_seed);
    ha.update(&epoch.to_le_bytes());

    (
        Zeroizing::new(*hk.finalize().as_bytes()),
        *ha.finalize().as_bytes(),
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_invite_auth_tag(
    auth_token: &[u8; 32],
    alice_x25519_pub: &[u8; 32],
    bob_x25519_pub: &[u8; 32],
    alice_mlkem_ek_hash: &[u8; 32],
    pq_ct_hash: &[u8; 32],
    intro_seed: &[u8; 32],
    bob_next_dh_pub: &[u8; 32],
    epoch: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(auth_token);
    h.update(b"nmep-v1-invite-auth-v2");
    h.update(alice_x25519_pub);
    h.update(bob_x25519_pub);
    h.update(alice_mlkem_ek_hash);
    h.update(pq_ct_hash);
    h.update(intro_seed);
    h.update(bob_next_dh_pub);
    h.update(&epoch.to_le_bytes());
    *h.finalize().as_bytes()
}

#[allow(clippy::too_many_arguments)]
fn derive_root_key(
    dh_ss: &[u8; 32],
    pq_ss: &[u8; 32],
    alice_x25519_pub: &[u8; 32],
    bob_x25519_pub: &[u8; 32],
    alice_mlkem_ek_hash: &[u8; 32],
    pq_ct_hash: &[u8; 32],
    intro_seed: &[u8; 32],
    bob_next_dh_pub: &[u8; 32],
    handshake_epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-root-v2");
    h.update(alice_x25519_pub);
    h.update(bob_x25519_pub);
    h.update(alice_mlkem_ek_hash);
    h.update(pq_ct_hash);
    h.update(dh_ss);
    h.update(pq_ss);
    h.update(intro_seed);
    h.update(bob_next_dh_pub);
    h.update(&handshake_epoch.to_le_bytes());
    Zeroizing::new(*h.finalize().as_bytes())
}

fn derive_initial_directional_roots(
    root_key: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h_a2b = blake3::Hasher::new_derive_key("nmep-v1-dir-root-a2b-v2");
    h_a2b.update(root_key);
    let mut h_b2a = blake3::Hasher::new_derive_key("nmep-v1-dir-root-b2a-v2");
    h_b2a.update(root_key);
    (
        Zeroizing::new(*h_a2b.finalize().as_bytes()),
        Zeroizing::new(*h_b2a.finalize().as_bytes()),
    )
}

fn derive_chain_seed_from_root(dir_root: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-dir-chain-seed-v2");
    h.update(dir_root);
    Zeroizing::new(*h.finalize().as_bytes())
}

// Folds fresh contributory X25519 entropy into a directional root and re-seeds both slots and payload keys.
fn kdf_dir_dh_step(
    dir_root: &[u8; 32],
    dh_ss: &[u8; 32],
    receiver_new_pub: &[u8; 32],
    sender_cur_pub: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-dir-dh-step-v2");
    h.update(dir_root);
    h.update(dh_ss);
    h.update(receiver_new_pub);
    h.update(sender_cur_pub);
    let mut out = Zeroizing::new([0u8; 64]);
    h.finalize_xof().fill(&mut *out);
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
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-dir-pq-step-v2");
    h.update(dir_root);
    h.update(pq_ss);
    h.update(ek_hash);
    h.update(ct_hash);
    h.update(&pq_gen.to_le_bytes());
    h.update(direction_tag);
    let mut out = Zeroizing::new([0u8; 64]);
    h.finalize_xof().fill(&mut *out);
    let mut next_root = Zeroizing::new([0u8; 32]);
    let mut chain_seed = Zeroizing::new([0u8; 32]);
    next_root.copy_from_slice(&out[..32]);
    chain_seed.copy_from_slice(&out[32..]);
    (next_root, chain_seed)
}

fn derive_safety_hash(root_key: &[u8; 32], base_epoch: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-safety-number-v2");
    h.update(root_key);
    h.update(&base_epoch.to_le_bytes());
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
    let (slot_primary, slot_secondary) = derive_distinct_slots(epoch_secret, num_slots)?;

    let mut h_purb = blake3::Hasher::new_derive_key("nmep-v1-purb-key-v2");
    h_purb.update(epoch_secret);
    h_purb.update(&epoch.to_le_bytes());
    let purb_key = *h_purb.finalize().as_bytes();

    let mut h_dv = blake3::Hasher::new_derive_key("nmep-v1-dv-mac-key-v2");
    h_dv.update(epoch_secret);
    h_dv.update(&epoch.to_le_bytes());
    let dv_mac_key = *h_dv.finalize().as_bytes();

    Ok(EpochSlotMaterial {
        epoch,
        slot_primary,
        slot_secondary,
        purb_key,
        dv_mac_key,
        used_staged_dh,
        candidate_kind,
        pq_gen,
    })
}

fn format_fingerprint_hex(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]
    )
}

// Sorts both public keys lexicographically so both parties derive an identical fingerprint.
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
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-contact-fp-v2");
    hasher.update(&base_epoch.to_le_bytes());
    hasher.update(lo);
    hasher.update(hi);
    format_fingerprint_hex(hasher.finalize().as_bytes())
}

fn generate_valid_x25519_keypair(avoid_peer: Option<&[u8; 32]>) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    loop {
        let mut sec = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *sec);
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
        return (sec, pub_bytes);
    }
}

impl PendingContactInvite {
    pub fn generate(quorum_hints: Vec<String>) -> Result<(Self, String), CryptoError> {
        Self::generate_inner(quorum_hints, None)
    }

    // Generates a private one-time invite requiring an out-of-band auth token to prevent first-writer hijacking.
    pub fn generate_authenticated(
        quorum_hints: Vec<String>,
    ) -> Result<(Self, String, Zeroizing<[u8; 32]>), CryptoError> {
        let mut token = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *token);
        let (pending, uri) = Self::generate_inner(quorum_hints, Some(*token))?;
        Ok((pending, uri, token))
    }

    fn generate_inner(
        quorum_hints: Vec<String>,
        invite_auth_token: Option<[u8; 32]>,
    ) -> Result<(Self, String), CryptoError> {
        let (x25519_sec, x25519_pub) = generate_valid_x25519_keypair(None);

        let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| CryptoError::Rng)?;
        let ek_bytes: [u8; ml_kem_768::EK_LEN] = ek.into_bytes();
        let ml_kem_ek_hash = *blake3::hash(&ek_bytes).as_bytes();
        let dk_bytes = Zeroizing::new(dk.into_bytes());

        let mut intro_seed = [0u8; 32];
        OsRng.fill_bytes(&mut intro_seed);

        let bundle = InviteBundle {
            version: 1,
            x25519_pub,
            ml_kem_ek: ek_bytes.to_vec(),
            intro_seed,
            quorum_hints: quorum_hints.clone(),
        };
        let encoded = postcard::to_stdvec(&bundle).map_err(|_| CryptoError::Serialization)?;
        let uri = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(encoded));

        let pending = Self {
            x25519_sec: *x25519_sec,
            ml_kem_dk: dk_bytes.to_vec(),
            ml_kem_ek_hash,
            intro_seed,
            quorum_hints,
            invite_auth_token,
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
        let payload = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or(CryptoError::InvalidInviteUri)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| CryptoError::InvalidInviteUri)?;
        let (bundle, trailing): (InviteBundle, &[u8]) =
            postcard::take_from_bytes(&bytes).map_err(|_| CryptoError::InvalidInviteUri)?;
        if !trailing.is_empty()
            || bundle.version != 1
            || bundle.ml_kem_ek.len() != ml_kem_768::EK_LEN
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
        if bool::from(purb.ct_eq(&[0u8; PURB_LEN])) {
            return Err(CryptoError::AeadFailed);
        }

        let intro_mat = derive_intro_slot_material(&self.intro_seed, epoch, num_slots)?;
        let nonce: [u8; PURB_NONCE_LEN] = purb[0..PURB_NONCE_LEN].try_into().unwrap();
        let mut outer_header = [0u8; INTRO_OUTER_HEADER_LEN];
        outer_header
            .copy_from_slice(&purb[PURB_NONCE_LEN..PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN]);
        xor_intro_outer_header(&intro_mat.outer_mask_key, &nonce, &mut outer_header);

        let mut bob_x25519_pub = [0u8; 32];
        bob_x25519_pub.copy_from_slice(&outer_header[0..32]);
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

        let (inner_key, inner_aad) = derive_intro_inner_key_and_aad(
            &dh_ss,
            &pq_ss,
            &alice_x25519_pub,
            &bob_x25519_pub,
            &self.ml_kem_ek_hash,
            &pq_ct_hash,
            &self.intro_seed,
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
                &self.ml_kem_ek_hash,
                &pq_ct_hash,
                &self.intro_seed,
                &bob_next_dh_pub,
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
            &self.ml_kem_ek_hash,
            &pq_ct_hash,
            &self.intro_seed,
            &bob_next_dh_pub,
            handshake_epoch,
        );
        let (root_a2b, root_b2a) = derive_initial_directional_roots(&root_key);
        let seed_a2b = derive_chain_seed_from_root(&root_a2b);
        let seed_b2a = derive_chain_seed_from_root(&root_b2a);
        let safety_hash = derive_safety_hash(&root_key, handshake_epoch);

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
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: alice_x25519_pub,
            initial_peer_dh_pub: bob_next_dh_pub,
            safety_hash,
            pq_generation: 0,
            last_pq_rekey_epoch: handshake_epoch,
            staged_pq_offer: None,
            staged_pq_send: None,
            staged_pq_recv: None,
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
        let bundle = PendingContactInvite::parse_invite_uri(invite_uri)?;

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

        let (bob_x25519_sec, bob_x25519_pub) =
            generate_valid_x25519_keypair(Some(&bundle.x25519_pub));
        let dh_ss = checked_x25519(&X25519Secret::from(*bob_x25519_sec), &bundle.x25519_pub)?;
        drop(bob_x25519_sec);

        let (my_dh_sec, my_dh_pub) = generate_valid_x25519_keypair(Some(&bundle.x25519_pub));

        let root_key = derive_root_key(
            &dh_ss,
            &pq_ss,
            &bundle.x25519_pub,
            &bob_x25519_pub,
            &ek_hash,
            &pq_ct_hash,
            &bundle.intro_seed,
            &my_dh_pub,
            target_epoch,
        );
        let (root_a2b, root_b2a) = derive_initial_directional_roots(&root_key);
        let seed_a2b = derive_chain_seed_from_root(&root_a2b);
        let seed_b2a = derive_chain_seed_from_root(&root_b2a);
        let safety_hash = derive_safety_hash(&root_key, target_epoch);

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
            &ek_hash,
            &pq_ct_hash,
            &bundle.intro_seed,
            target_epoch,
        );

        let invite_auth_tag = match invite_auth_token {
            Some(token) => compute_invite_auth_tag(
                token,
                &bundle.x25519_pub,
                &bob_x25519_pub,
                &ek_hash,
                &pq_ct_hash,
                &bundle.intro_seed,
                &my_dh_pub,
                target_epoch,
            ),
            None => [0u8; 32],
        };

        let mut inner_plain = Zeroizing::new([0u8; INTRO_INNER_PLAINTEXT_LEN]);
        OsRng.fill_bytes(&mut inner_plain[INTRO_INNER_HEADER_LEN + clean_alias.len()..]);
        inner_plain[0] = INTRO_INNER_TAG_V2;
        inner_plain[1..9].copy_from_slice(&target_epoch.to_le_bytes());
        inner_plain[9..41].copy_from_slice(&my_dh_pub);
        inner_plain[41..73].copy_from_slice(&invite_auth_tag);
        inner_plain[73] = clean_alias.len() as u8;
        inner_plain[INTRO_INNER_HEADER_LEN..INTRO_INNER_HEADER_LEN + clean_alias.len()]
            .copy_from_slice(&clean_alias);

        let mut nonce = [0u8; PURB_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let cipher = XChaCha20Poly1305::new((&*inner_key).into());
        let inner_tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &inner_aad, &mut *inner_plain)
            .map_err(|_| CryptoError::AeadFailed)?;

        let mut outer_header = [0u8; INTRO_OUTER_HEADER_LEN];
        outer_header[0..32].copy_from_slice(&bob_x25519_pub);
        outer_header[32..32 + ml_kem_768::CT_LEN].copy_from_slice(&pq_ct);
        xor_intro_outer_header(&intro_mat.outer_mask_key, &nonce, &mut outer_header);

        let mut intro_purb = [0u8; PURB_LEN];
        intro_purb[0..PURB_NONCE_LEN].copy_from_slice(&nonce);
        intro_purb[PURB_NONCE_LEN..PURB_NONCE_LEN + INTRO_OUTER_HEADER_LEN]
            .copy_from_slice(&outer_header);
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
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: my_dh_pub,
            initial_peer_dh_pub: bundle.x25519_pub,
            safety_hash,
            pq_generation: 0,
            last_pq_rekey_epoch: target_epoch,
            staged_pq_offer: None,
            staged_pq_send: None,
            staged_pq_recv: None,
        };

        // Always sample two distinct intro slots uniformly regardless of alias presence.
        let idx0 = osrng_uniform_below(INTRO_BUCKET_SIZE);
        let idx1 = (idx0 + 1 + osrng_uniform_below(INTRO_BUCKET_SIZE - 1)) % INTRO_BUCKET_SIZE;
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

        let (alice_dh_sec, alice_dh_pub) = generate_valid_x25519_keypair(None);
        let (bob_dh_sec, bob_dh_pub) = generate_valid_x25519_keypair(Some(&alice_dh_pub));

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
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: alice_dh_pub,
            initial_peer_dh_pub: bob_dh_pub,
            safety_hash,
            pq_generation: 0,
            last_pq_rekey_epoch: base_epoch,
            staged_pq_offer: None,
            staged_pq_send: None,
            staged_pq_recv: None,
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
            skipped_recv_keys: BTreeMap::new(),
            initial_local_dh_pub: bob_dh_pub,
            initial_peer_dh_pub: alice_dh_pub,
            safety_hash,
            pq_generation: 0,
            last_pq_rekey_epoch: base_epoch,
            staged_pq_offer: None,
            staged_pq_send: None,
            staged_pq_recv: None,
        };
        (alice, bob)
    }

    pub fn contact_fingerprint(&self) -> String {
        contact_fingerprint_from_keys(
            self.base_epoch,
            &self.initial_local_dh_pub,
            &self.initial_peer_dh_pub,
        )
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
        self.staged_pq_offer.is_none()
            && self.staged_pq_send.is_none()
            && current_epoch.saturating_sub(self.last_pq_rekey_epoch) >= PQ_REKEY_EPOCH_INTERVAL
    }

    // Drops an unanswered offer after PQ_REKEY_EPOCH_INTERVAL epochs so a lost Accept cannot wedge rekeying.
    pub fn expire_stale_pq_offer(&mut self, current_epoch: u64) -> bool {
        if self.staged_pq_offer.is_some()
            && current_epoch.saturating_sub(self.last_pq_rekey_epoch) >= PQ_REKEY_EPOCH_INTERVAL
        {
            self.staged_pq_offer = None;
            return true;
        }
        false
    }

    // Generates a staged next DH keypair and precomputes the matching post-rotation receive tree.
    pub fn ensure_staged_dh_pub(&mut self) -> [u8; 32] {
        if let Some(pub_k) = self.staged_dh_pub {
            return pub_k;
        }
        let (next_sec, next_pub) = generate_valid_x25519_keypair(Some(&self.peer_dh_pub));
        let dh_ss = checked_x25519(&X25519Secret::from(*next_sec), &self.peer_dh_pub)
            .expect("validated X25519 keypair must produce contributory DH");
        let (next_recv_root, next_recv_seed) =
            kdf_dir_dh_step(&self.recv_root, &dh_ss, &next_pub, &self.peer_dh_pub);
        let mut staged_tree = EpochKeyTree::new(self.base_epoch, &next_recv_seed);
        staged_tree.advance_to(self.recv_tree.min_epoch());

        self.staged_dh_sec = Some(*next_sec);
        self.staged_dh_pub = Some(next_pub);
        self.staged_recv = Some(StagedRecvState {
            root_key: *next_recv_root,
            tree: staged_tree,
            pq_gen: self.pq_generation,
        });
        self.staged_recv_alt = None;
        next_pub
    }

    pub fn derive_send_for_epoch(
        &mut self,
        epoch: u64,
        num_slots: usize,
    ) -> Result<EpochSlotMaterial, CryptoError> {
        validate_num_slots(num_slots)?;
        if epoch <= self.send_last_epoch {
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
        self.send_tree.advance_to(epoch.saturating_add(1));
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

        let mut candidates = Vec::with_capacity(4);

        if target_epoch >= self.recv_tree.min_epoch() {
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
                    self.pq_generation,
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
                    self.pq_generation,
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

    fn cache_skipped_range(
        &mut self,
        tree: &EpochKeyTree,
        from_epoch: u64,
        to_epoch_exclusive: u64,
        pre_rotation: bool,
    ) {
        if from_epoch >= to_epoch_exclusive {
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
        let kind = if epoch < self.recv_tree.min_epoch() {
            let entries = self
                .skipped_recv_keys
                .get(&epoch)
                .ok_or(CryptoError::EpochExpired(epoch))?;
            if entries.iter().all(|e| e.pre_rotation) {
                RecvCandidateKind::SkippedPreRotation
            } else {
                RecvCandidateKind::SkippedCurrent
            }
        } else if used_staged_dh {
            RecvCandidateKind::StagedDhPrimary
        } else {
            RecvCandidateKind::Current
        };
        self.consume_recv_internal(epoch, kind, self.pq_generation, new_peer_dh_pub)
    }

    pub fn mark_recv_material_consumed(
        &mut self,
        mat: &EpochSlotMaterial,
        new_peer_dh_pub: Option<[u8; 32]>,
    ) -> Result<(), CryptoError> {
        self.consume_recv_internal(mat.epoch, mat.candidate_kind, mat.pq_gen, new_peer_dh_pub)
    }

    // Promotes the staged PQ send chain once a tree folded with that generation decrypted a
    // peer PURB, proving the peer received the Accept. Never called on unproven receipt.
    fn promote_staged_pq_send(&mut self, matched_pq_gen: u64) {
        if let Some(staged_send) = self
            .staged_pq_send
            .take_if(|send| send.pq_gen == matched_pq_gen)
        {
            self.send_root.zeroize();
            self.send_root = staged_send.root_key;
            let mut promoted_send = staged_send.tree.clone();
            promoted_send.advance_to(self.send_last_epoch.saturating_add(1));
            self.send_tree.zeroize();
            self.send_tree = promoted_send;
            self.pq_generation = staged_send.pq_gen;
        }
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

        // Pre-validate peer DH key rotation before mutating any state so invalid keys fail closed.
        let allow_dh_rotation = !matches!(kind, RecvCandidateKind::SkippedPreRotation);
        let promoting_dh = matches!(
            kind,
            RecvCandidateKind::StagedDhPrimary | RecvCandidateKind::StagedDhAlt
        );
        let effective_my_dh_sec = if promoting_dh {
            self.staged_dh_sec.unwrap_or(self.my_dh_sec)
        } else {
            self.my_dh_sec
        };
        let validated_rotation_dh: Option<([u8; 32], Zeroizing<[u8; 32]>)> = if allow_dh_rotation {
            if let Some(pk) = new_peer_dh_pub {
                if !bool::from(pk.ct_eq(&self.peer_dh_pub)) {
                    let dh_ss = checked_x25519(&X25519Secret::from(effective_my_dh_sec), &pk)?;
                    Some((pk, dh_ss))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if matches!(
            kind,
            RecvCandidateKind::SkippedCurrent | RecvCandidateKind::SkippedPreRotation
        ) || epoch < self.recv_tree.min_epoch()
        {
            if self.skipped_recv_keys.remove(&epoch).is_none() {
                return Err(CryptoError::EpochExpired(epoch));
            }
            if let Some((pk, dh_ss)) = validated_rotation_dh {
                self.apply_peer_dh_rotation(pk, &dh_ss);
            }
            return Ok(());
        }

        let window_floor = epoch.saturating_sub(MAX_SKIP_EPOCHS);
        self.prune_skipped_before(window_floor);

        let old_min = self.recv_tree.min_epoch();
        let cache_start = old_min.max(window_floor);

        match kind {
            RecvCandidateKind::StagedDhPrimary | RecvCandidateKind::StagedDhAlt => {
                // Preserve unreceived pre-rotation epochs in-window before erasing the old receive tree.
                let old_recv_tree = self.recv_tree.clone();
                self.cache_skipped_range(&old_recv_tree, cache_start, epoch, true);
                drop(old_recv_tree);

                let promoted_state = match kind {
                    RecvCandidateKind::StagedDhPrimary => self
                        .staged_recv
                        .take()
                        .or_else(|| self.staged_recv_alt.take()),
                    RecvCandidateKind::StagedDhAlt => self
                        .staged_recv_alt
                        .take()
                        .or_else(|| self.staged_recv.take()),
                    _ => None,
                };
                self.staged_recv = None;
                self.staged_recv_alt = None;

                if let Some(mut promoted) = promoted_state {
                    self.cache_skipped_range(&promoted.tree, cache_start, epoch, false);
                    promoted.tree.advance_to(epoch.saturating_add(1));
                    self.recv_root.zeroize();
                    self.recv_root = promoted.root_key;
                    self.recv_tree.zeroize();
                    self.recv_tree = promoted.tree.clone();
                } else {
                    self.recv_tree.advance_to(epoch.saturating_add(1));
                }

                if let (Some(staged_sec_val), Some(staged_pub_val)) =
                    (self.staged_dh_sec, self.staged_dh_pub)
                {
                    self.my_dh_sec.zeroize();
                    self.my_dh_sec = staged_sec_val;
                    self.my_dh_pub = staged_pub_val;
                }
                // Zeroize Option payload in place before flipping discriminant to None.
                if let Some(ref mut s) = self.staged_dh_sec {
                    s.zeroize();
                }
                self.staged_dh_sec = None;
                self.staged_dh_pub = None;
                self.promote_staged_pq_send(matched_pq_gen);
            }
            RecvCandidateKind::StagedPq => {
                let old_recv_tree = self.recv_tree.clone();
                self.cache_skipped_range(&old_recv_tree, cache_start, epoch, true);
                drop(old_recv_tree);

                if let Some(mut promoted) = self.staged_pq_recv.take() {
                    self.cache_skipped_range(&promoted.tree, cache_start, epoch, false);
                    promoted.tree.advance_to(epoch.saturating_add(1));
                    self.recv_root.zeroize();
                    self.recv_root = promoted.root_key;
                    self.recv_tree.zeroize();
                    self.recv_tree = promoted.tree.clone();
                } else {
                    self.recv_tree.advance_to(epoch.saturating_add(1));
                }
                self.promote_staged_pq_send(matched_pq_gen);
            }
            RecvCandidateKind::Current => {
                let old_recv_tree = self.recv_tree.clone();
                self.cache_skipped_range(&old_recv_tree, cache_start, epoch, false);
                drop(old_recv_tree);

                self.recv_tree.advance_to(epoch.saturating_add(1));
                if let Some(ref mut s) = self.staged_recv {
                    s.tree.advance_to(window_floor);
                }
                if let Some(ref mut sa) = self.staged_recv_alt {
                    sa.tree.advance_to(window_floor);
                }
                if let Some(ref mut spq) = self.staged_pq_recv {
                    spq.tree.advance_to(window_floor);
                }
            }
            RecvCandidateKind::SkippedCurrent | RecvCandidateKind::SkippedPreRotation => {}
        }

        self.skipped_recv_keys.remove(&epoch);
        self.prune_skipped_before(window_floor);

        if let Some((pk, dh_ss)) = validated_rotation_dh {
            self.apply_peer_dh_rotation(pk, &dh_ss);
        }

        Ok(())
    }

    fn apply_peer_dh_rotation(&mut self, new_peer_dh_pub: [u8; 32], dh_ss: &[u8; 32]) {
        let (next_send_root, next_send_seed) =
            kdf_dir_dh_step(&self.send_root, dh_ss, &new_peer_dh_pub, &self.my_dh_pub);
        self.send_root.zeroize();
        self.send_root = *next_send_root;
        let mut next_send_tree = EpochKeyTree::new(self.base_epoch, &next_send_seed);
        next_send_tree.advance_to(self.send_last_epoch.saturating_add(1));
        self.send_tree.zeroize();
        self.send_tree = next_send_tree;
        self.peer_dh_pub = new_peer_dh_pub;

        // If a local DH key was already staged before cross-flight rotation, keep both candidate receive trees.
        if let (Some(staged_sec), Some(staged_pub)) = (self.staged_dh_sec, self.staged_dh_pub) {
            if let Ok(updated_dh) =
                checked_x25519(&X25519Secret::from(staged_sec), &new_peer_dh_pub)
            {
                let (updated_root, updated_seed) =
                    kdf_dir_dh_step(&self.recv_root, &updated_dh, &staged_pub, &new_peer_dh_pub);
                let mut updated_tree = EpochKeyTree::new(self.base_epoch, &updated_seed);
                updated_tree.advance_to(self.recv_tree.min_epoch());
                self.staged_recv_alt = self.staged_recv.take();
                self.staged_recv = Some(StagedRecvState {
                    root_key: *updated_root,
                    tree: updated_tree,
                    pq_gen: self.pq_generation,
                });
            }
        }
    }

    // Initiates a periodic ML-KEM-768 post-quantum ratchet re-encapsulation offer.
    pub fn initiate_pq_rekey(&mut self) -> Result<Vec<u8>, CryptoError> {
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
            ek_hash,
            dk_bytes: dk_bytes.to_vec(),
        });

        let msg = PqRekeyWire::Offer {
            pq_gen: next_gen,
            ek: ek_bytes.to_vec(),
        };
        postcard::to_stdvec(&msg).map_err(|_| CryptoError::Serialization)
    }

    // Encapsulates against a peer's ML-KEM-768 rekey offer; call commit_pq_rekey after sealing the Accept PURB.
    pub fn respond_pq_rekey(
        &self,
        offer_bytes: &[u8],
    ) -> Result<(Vec<u8>, PqRekeyCommit), CryptoError> {
        let (msg, trailing): (PqRekeyWire, &[u8]) =
            postcard::take_from_bytes(offer_bytes).map_err(|_| CryptoError::InvalidPqRekey)?;
        if !trailing.is_empty() {
            return Err(CryptoError::InvalidPqRekey);
        }
        let PqRekeyWire::Offer { pq_gen, ek } = msg else {
            return Err(CryptoError::InvalidPqRekey);
        };
        if pq_gen <= self.pq_generation || ek.len() != ml_kem_768::EK_LEN {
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

    pub fn commit_pq_rekey(
        &mut self,
        commit: PqRekeyCommit,
        current_epoch: u64,
    ) -> Result<(), CryptoError> {
        if commit.pq_gen <= self.pq_generation {
            return Err(CryptoError::InvalidPqRekey);
        }
        // Stage the post-PQ send chain instead of swapping it in now: the Accept PURB may be
        // lost, and the peer only starts sending under the new generation after it arrives.
        // StagedPqSend is promoted on receipt of the first StagedPq PURB (see consume_recv_internal).
        let (next_send_root, next_send_seed) = kdf_dir_pq_step(
            &self.send_root,
            &commit.pq_ss,
            &commit.ek_hash,
            &commit.ct_hash,
            commit.pq_gen,
            b"resp-to-init",
        );
        let mut next_send_tree = EpochKeyTree::new(self.base_epoch, &next_send_seed);
        next_send_tree.advance_to(self.send_last_epoch.saturating_add(1));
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
        staged_pq_tree.advance_to(self.recv_tree.min_epoch());
        self.staged_pq_recv = Some(StagedRecvState {
            root_key: *next_recv_root,
            tree: staged_pq_tree,
            pq_gen: commit.pq_gen,
        });

        // If a DH key was also staged on the Accept message, fold PQ entropy into staged_recv too.
        if let Some(ref mut staged_dh) = self.staged_recv {
            let (dh_pq_root, dh_pq_seed) = kdf_dir_pq_step(
                &staged_dh.root_key,
                &commit.pq_ss,
                &commit.ek_hash,
                &commit.ct_hash,
                commit.pq_gen,
                b"init-to-resp",
            );
            staged_dh.root_key.zeroize();
            staged_dh.root_key = *dh_pq_root;
            staged_dh.pq_gen = commit.pq_gen;
            let floor = staged_dh.tree.min_epoch();
            let mut updated_tree = EpochKeyTree::new(self.base_epoch, &dh_pq_seed);
            updated_tree.advance_to(floor);
            staged_dh.tree.zeroize();
            staged_dh.tree = updated_tree;
        }

        self.pq_generation = commit.pq_gen;
        self.last_pq_rekey_epoch = current_epoch;
        drop(commit);
        Ok(())
    }

    pub fn complete_pq_rekey(
        &mut self,
        accept_bytes: &[u8],
        current_epoch: u64,
    ) -> Result<(), CryptoError> {
        let (msg, trailing): (PqRekeyWire, &[u8]) =
            postcard::take_from_bytes(accept_bytes).map_err(|_| CryptoError::InvalidPqRekey)?;
        if !trailing.is_empty() {
            return Err(CryptoError::InvalidPqRekey);
        }
        let PqRekeyWire::Accept { pq_gen, ct } = msg else {
            return Err(CryptoError::InvalidPqRekey);
        };
        let offer = self
            .staged_pq_offer
            .as_ref()
            .ok_or(CryptoError::InvalidPqRekey)?;
        if pq_gen != offer.pq_gen || ct.len() != ml_kem_768::CT_LEN {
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

        // Erase one-time ML-KEM decapsulation key immediately on decapsulation.
        self.staged_pq_offer = None;

        let (next_recv_root, next_recv_seed) = kdf_dir_pq_step(
            &self.recv_root,
            &pq_ss,
            &ek_hash,
            &ct_hash,
            pq_gen,
            b"resp-to-init",
        );
        // Stage the new receive chain: the old chain stays live until the peer actually sends
        // under the new generation, so a responder that never promotes cannot strand us.
        let recv_floor = self.recv_tree.min_epoch();
        let mut next_recv_tree = EpochKeyTree::new(self.base_epoch, &next_recv_seed);
        next_recv_tree.advance_to(recv_floor);
        if let Some(mut old) = self.staged_pq_recv.take() {
            old.tree.zeroize();
            old.root_key.zeroize();
        }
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
        next_send_tree.advance_to(self.send_last_epoch.saturating_add(1));
        self.send_tree.zeroize();
        self.send_tree = next_send_tree;

        // Refresh any staged local DH receive tree against the staged PQ receive root so both
        // staged trees carry the same PQ generation.
        if let (Some(staged_sec), Some(staged_pub)) = (self.staged_dh_sec, self.staged_dh_pub) {
            if let Ok(dh_ss) = checked_x25519(&X25519Secret::from(staged_sec), &self.peer_dh_pub) {
                let (st_root, st_seed) =
                    kdf_dir_dh_step(&next_recv_root, &dh_ss, &staged_pub, &self.peer_dh_pub);
                let mut st_tree = EpochKeyTree::new(self.base_epoch, &st_seed);
                st_tree.advance_to(self.recv_tree.min_epoch());
                self.staged_recv = Some(StagedRecvState {
                    root_key: *st_root,
                    tree: st_tree,
                    pq_gen,
                });
            }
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
        let mat = candidates
            .iter()
            .find(|m| m.used_staged_dh == use_staged_dh)
            .ok_or(CryptoError::EpochExpired(epoch))?;

        let advertised_dh = match next_dh_pub {
            Some(pk) => pk,
            None => {
                let (_ephem_sec, ephem_pub) =
                    generate_valid_x25519_keypair(Some(&self.peer_dh_pub));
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
