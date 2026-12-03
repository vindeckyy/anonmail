use crate::{CryptoError, MAX_DOMAIN_BITS, PURB_LEN};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const FIXED_PIR_BATCH_SIZE: usize = 4;

fn validate_pir_slots(num_slots: usize) -> Result<(), CryptoError> {
    if num_slots < 8 || !num_slots.is_power_of_two() {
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
    pub fn mask_byte_len(num_slots: usize) -> usize {
        num_slots.div_ceil(8)
    }

    pub fn generate(
        target_slot: usize,
        num_slots: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        validate_pir_slots(num_slots)?;
        if target_slot >= num_slots {
            return Err(CryptoError::SlotOutOfBounds(target_slot, num_slots));
        }
        let len = num_slots / 8;
        let mut q0 = vec![0u8; len];
        OsRng.fill_bytes(&mut q0);
        let mut q1 = q0.clone();
        q1[target_slot / 8] ^= 1u8 << (target_slot % 8);
        Ok((q0, q1))
    }

    pub fn generate_chaff(num_slots: usize) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        validate_pir_slots(num_slots)?;
        let mut rand_bytes = Zeroizing::new([0u8; 8]);
        OsRng.fill_bytes(&mut *rand_bytes);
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
        // Constant-time word mask avoids branch leakage over query bit patterns.
        let word_mask = 0u64.wrapping_sub(bit as u64);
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

pub fn eval_pir_batch(
    slab: &[[u8; PURB_LEN]],
    masks: &[Vec<u8>],
) -> Result<Vec<[u8; PURB_LEN]>, CryptoError> {
    if masks.len() != FIXED_PIR_BATCH_SIZE {
        return Err(CryptoError::InvalidPirMask);
    }
    let mut responses = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
    for mask in masks {
        responses.push(eval_pir_mask(slab, mask)?);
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
