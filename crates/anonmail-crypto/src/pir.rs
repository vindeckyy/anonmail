use crate::{CryptoError, MAX_DOMAIN_BITS, PURB_LEN};
use core::fmt;
use core::ops::Deref;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const FIXED_PIR_BATCH_SIZE: usize = 4;
pub const MAX_PIR_SLOTS: usize = 1usize << MAX_DOMAIN_BITS;

const _: () = assert!(PURB_LEN.is_multiple_of(8));

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct PirMask(Vec<u8>);

impl PirMask {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_zeroizing_vec(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(core::mem::take(&mut self.0))
    }
}

impl Deref for PirMask {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for PirMask {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for PirMask {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for PirMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PirMask")
            .field("len", &self.0.len())
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl PartialEq for PirMask {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl Eq for PirMask {}

fn validate_pir_slots(num_slots: usize) -> Result<(), CryptoError> {
    if !(8..=MAX_PIR_SLOTS).contains(&num_slots) || !num_slots.is_power_of_two() {
        return Err(CryptoError::InvalidPirMask);
    }
    Ok(())
}

// Scales the fixed padded PIR request frame capacity dynamically across domain_bits 3..=14.
pub fn pir_req_frame_bytes(domain_bits: u8) -> Result<usize, CryptoError> {
    if !(3..=MAX_DOMAIN_BITS).contains(&domain_bits) {
        return Err(CryptoError::InvalidDomainBits(domain_bits));
    }
    let mask_bytes = (1usize << domain_bits) / 8;
    let raw = 128usize
        .checked_add(FIXED_PIR_BATCH_SIZE.saturating_mul(mask_bytes))
        .ok_or(CryptoError::InvalidDomainBits(domain_bits))?;
    Ok(raw.max(1024).next_multiple_of(256))
}

pub struct PirQueryPair;

impl PirQueryPair {
    pub fn checked_mask_byte_len(num_slots: usize) -> Result<usize, CryptoError> {
        validate_pir_slots(num_slots)?;
        Ok(num_slots / 8)
    }

    pub fn mask_byte_len(num_slots: usize) -> usize {
        Self::checked_mask_byte_len(num_slots).unwrap_or(0)
    }

    pub fn generate(
        target_slot: usize,
        num_slots: usize,
    ) -> Result<(PirMask, PirMask), CryptoError> {
        validate_pir_slots(num_slots)?;
        if target_slot >= num_slots {
            return Err(CryptoError::SlotOutOfBounds(target_slot, num_slots));
        }
        let len = num_slots / 8;
        let mut q0 = Zeroizing::new(vec![0u8; len]);
        OsRng
            .try_fill_bytes(&mut q0)
            .map_err(|_| CryptoError::Rng)?;
        let mut q1 = Zeroizing::new((*q0).clone());

        // Constant-time full-buffer scan avoids secret-indexed cache-line access on target_slot.
        let target_byte = target_slot / 8;
        let target_bit_idx = (target_slot % 8) as u8;
        let mut bit_mask = 0u8;
        for b in 0u8..8u8 {
            let is_b = b.ct_eq(&target_bit_idx);
            bit_mask |= u8::conditional_select(&0u8, &(1u8 << b), is_b);
        }
        for (idx, byte) in q1.iter_mut().enumerate() {
            let is_target = (idx as u64).ct_eq(&(target_byte as u64));
            *byte ^= u8::conditional_select(&0u8, &bit_mask, is_target);
        }

        Ok((
            PirMask(core::mem::take(&mut *q0)),
            PirMask(core::mem::take(&mut *q1)),
        ))
    }

    pub fn generate_chaff(num_slots: usize) -> Result<(PirMask, PirMask), CryptoError> {
        validate_pir_slots(num_slots)?;
        let mut rand_bytes = Zeroizing::new([0u8; 8]);
        OsRng
            .try_fill_bytes(&mut *rand_bytes)
            .map_err(|_| CryptoError::Rng)?;
        let target_slot = (u64::from_le_bytes(*rand_bytes) as usize) & (num_slots - 1);
        Self::generate(target_slot, num_slots)
    }
}

pub fn eval_pir_mask(slab: &[[u8; PURB_LEN]], mask: &[u8]) -> Result<[u8; PURB_LEN], CryptoError> {
    validate_pir_slots(slab.len())?;
    if mask.len().checked_mul(8) != Some(slab.len()) {
        return Err(CryptoError::InvalidPirMask);
    }

    let mut acc_words = Zeroizing::new([0u64; PURB_LEN / 8]);
    for (slot_idx, slot) in slab.iter().enumerate() {
        let bit = (mask[slot_idx / 8] >> (slot_idx % 8)) & 1;
        // Constant-time Choice mask avoids branch leakage over query bit patterns.
        let selected = Choice::from(bit);
        let word_mask = u64::conditional_select(&0u64, &u64::MAX, selected);
        for (w_idx, &chunk) in slot.as_chunks::<8>().0.iter().enumerate() {
            let word = u64::from_le_bytes(chunk);
            acc_words[w_idx] ^= word & word_mask;
        }
    }

    let mut out = [0u8; PURB_LEN];
    for (w_idx, word) in acc_words.iter().enumerate() {
        out[w_idx * 8..(w_idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

pub fn eval_pir_batch<M: AsRef<[u8]>>(
    slab: &[[u8; PURB_LEN]],
    masks: &[M],
) -> Result<Vec<[u8; PURB_LEN]>, CryptoError> {
    if masks.len() != FIXED_PIR_BATCH_SIZE {
        return Err(CryptoError::InvalidPirMask);
    }
    let mut responses = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
    for mask in masks {
        responses.push(eval_pir_mask(slab, mask.as_ref())?);
    }
    Ok(responses)
}

pub fn recombine_pir(r0: &[u8; PURB_LEN], r1: &[u8; PURB_LEN]) -> [u8; PURB_LEN] {
    let mut out = [0u8; PURB_LEN];
    for i in 0..PURB_LEN {
        out[i] = r0[i] ^ r1[i];
    }
    out
}
