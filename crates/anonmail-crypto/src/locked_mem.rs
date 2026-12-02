use crate::PURB_LEN;
use zeroize::Zeroize;

// Volatile slab memory locked in RAM where OS limits permit and zeroized on drop.
#[derive(Debug)]
pub struct LockedEpochSlab {
    slots: Vec<[u8; PURB_LEN]>,
    mlocked: bool,
}

impl LockedEpochSlab {
    pub fn new(num_slots: usize) -> Self {
        let mut slots = vec![[0u8; PURB_LEN]; num_slots];
        let mlocked = Self::try_lock_memory(&mut slots);
        Self { slots, mlocked }
    }

    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    pub fn slots(&self) -> &[[u8; PURB_LEN]] {
        &self.slots
    }

    pub fn slots_mut(&mut self) -> &mut [[u8; PURB_LEN]] {
        &mut self.slots
    }

    pub fn xor_in_slab(&mut self, other: &[[u8; PURB_LEN]]) {
        assert_eq!(self.slots.len(), other.len());
        for (dst, src) in self.slots.iter_mut().zip(other.iter()) {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
    }

    pub fn shannon_entropy_bits_per_byte(&self) -> f64 {
        let mut counts = [0u64; 256];
        let mut total = 0u64;
        for slot in &self.slots {
            for &b in slot {
                counts[b as usize] += 1;
                total += 1;
            }
        }
        if total == 0 {
            return 0.0;
        }
        let total_f = total as f64;
        let mut entropy = 0.0f64;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / total_f;
                entropy -= p * p.log2();
            }
        }
        entropy
    }

    fn try_lock_memory(slots: &mut Vec<[u8; PURB_LEN]>) -> bool {
        let byte_len = slots.len().saturating_mul(PURB_LEN);
        if byte_len == 0 {
            return false;
        }
        let ptr = slots.as_mut_ptr().cast::<libc::c_void>();
        // Safety: ptr points to byte_len contiguous initialized bytes owned by `slots`.
        unsafe {
            let rc = libc::mlock(ptr, byte_len);
            if rc != 0 {
                return false;
            }
            #[cfg(target_os = "linux")]
            {
                let _ = libc::madvise(ptr, byte_len, libc::MADV_DONTDUMP);
            }
            true
        }
    }
}

impl Drop for LockedEpochSlab {
    fn drop(&mut self) {
        let byte_len = self.slots.len().saturating_mul(PURB_LEN);
        for slot in &mut self.slots {
            slot.zeroize();
        }
        if self.mlocked && byte_len > 0 {
            let ptr = self.slots.as_ptr().cast::<libc::c_void>();
            // Safety: ptr matches the exact range previously locked with libc::mlock.
            unsafe {
                let _ = libc::munlock(ptr, byte_len);
            }
        }
    }
}
