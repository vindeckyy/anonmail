use crate::{CryptoError, MAX_DOMAIN_BITS, PURB_LEN};
use core::fmt;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VDPF_VERIFY_CS_LEN: usize = 64;

mod serde_bytes_64 {
    use core::fmt;
    use serde::{
        de::{Error, SeqAccess, Visitor},
        ser::SerializeTuple,
        Deserializer, Serializer,
    };

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tup = serializer.serialize_tuple(64)?;
        for b in bytes {
            tup.serialize_element(b)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Array64Visitor;

        impl<'de> Visitor<'de> for Array64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 64-byte array")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<[u8; 64], A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(64, Array64Visitor)
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TreeCorrectionWord {
    pub seed_cw: [u8; 16],
    pub t_cw_left: u8,
    pub t_cw_right: u8,
}

impl fmt::Debug for TreeCorrectionWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeCorrectionWord")
            .field("seed_cw", &"[REDACTED]")
            .field("t_cw_left", &self.t_cw_left)
            .field("t_cw_right", &self.t_cw_right)
            .finish()
    }
}

impl PartialEq for TreeCorrectionWord {
    fn eq(&self, other: &Self) -> bool {
        let eq = self.seed_cw.ct_eq(&other.seed_cw)
            & self.t_cw_left.ct_eq(&other.t_cw_left)
            & self.t_cw_right.ct_eq(&other.t_cw_right);
        bool::from(eq)
    }
}

impl Eq for TreeCorrectionWord {}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VdpfKey {
    pub domain_bits: u8,
    pub root_seed: [u8; 16],
    pub root_t: u8,
    pub tree_cws: Vec<TreeCorrectionWord>,
    pub payload_cw: Vec<u8>,
    #[serde(with = "serde_bytes_64")]
    pub verify_cs: [u8; VDPF_VERIFY_CS_LEN],
}

impl fmt::Debug for VdpfKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VdpfKey")
            .field("domain_bits", &self.domain_bits)
            .field("root_seed", &"[REDACTED]")
            .field("root_t", &self.root_t)
            .field("tree_cws_len", &self.tree_cws.len())
            .field("payload_cw_len", &self.payload_cw.len())
            .field("verify_cs", &"[REDACTED]")
            .finish()
    }
}

impl PartialEq for VdpfKey {
    fn eq(&self, other: &Self) -> bool {
        if self.domain_bits != other.domain_bits
            || self.tree_cws.len() != other.tree_cws.len()
            || self.payload_cw.len() != other.payload_cw.len()
        {
            return false;
        }
        let mut eq = self.root_seed.ct_eq(&other.root_seed)
            & self.root_t.ct_eq(&other.root_t)
            & self.payload_cw.as_slice().ct_eq(other.payload_cw.as_slice())
            & self.verify_cs.ct_eq(&other.verify_cs);
        for (a, b) in self.tree_cws.iter().zip(other.tree_cws.iter()) {
            eq &= a.seed_cw.ct_eq(&b.seed_cw)
                & a.t_cw_left.ct_eq(&b.t_cw_left)
                & a.t_cw_right.ct_eq(&b.t_cw_right);
        }
        bool::from(eq)
    }
}

impl Eq for VdpfKey {}

fn prg_tree(seed: &[u8; 16]) -> (Zeroizing<[u8; 16]>, u8, Zeroizing<[u8; 16]>, u8) {
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-bgi16-tree");
    hasher.update(seed);
    let mut xof = hasher.finalize_xof();
    let mut buf = Zeroizing::new([0u8; 34]);
    xof.fill(&mut *buf);

    let mut sl = Zeroizing::new([0u8; 16]);
    let mut sr = Zeroizing::new([0u8; 16]);
    sl.copy_from_slice(&buf[0..16]);
    sr.copy_from_slice(&buf[16..32]);
    let tl = buf[32] & 1;
    let tr = buf[33] & 1;
    (sl, tl, sr, tr)
}

fn prg_payload(seed: &[u8; 16], out: &mut [u8; PURB_LEN]) {
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-bgi16-payload");
    hasher.update(seed);
    let mut xof = hasher.finalize_xof();
    xof.fill(out);
}

// Binding t_bit into the 512-bit leaf tag blocks identical-seed multi-slot poisoning and Wagner 4-XOR attacks.
fn leaf_proof_hash(leaf_idx: usize, t_bit: u8, seed: &[u8; 16]) -> Zeroizing<[u8; VDPF_VERIFY_CS_LEN]> {
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-vdpf-leaf-v2");
    hasher.update(&(leaf_idx as u64).to_le_bytes());
    hasher.update(&[t_bit & 1]);
    hasher.update(seed);
    let mut out = Zeroizing::new([0u8; VDPF_VERIFY_CS_LEN]);
    hasher.finalize_xof().fill(&mut *out);
    out
}

impl VdpfKey {
    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(3..=MAX_DOMAIN_BITS).contains(&self.domain_bits) {
            return Err(CryptoError::InvalidDomainBits(self.domain_bits));
        }
        if self.tree_cws.len() != self.domain_bits as usize || self.payload_cw.len() != PURB_LEN {
            return Err(CryptoError::MalformedVdpfKey);
        }
        if self.root_t > 1 {
            return Err(CryptoError::MalformedVdpfKey);
        }
        for cw in &self.tree_cws {
            if cw.t_cw_left > 1 || cw.t_cw_right > 1 {
                return Err(CryptoError::MalformedVdpfKey);
            }
        }
        if bool::from(self.verify_cs.ct_eq(&[0u8; VDPF_VERIFY_CS_LEN])) {
            return Err(CryptoError::MalformedVdpfKey);
        }
        Ok(())
    }

    pub fn generate_write(
        alpha: usize,
        domain_bits: u8,
        payload: &[u8; PURB_LEN],
    ) -> Result<(Self, Self), CryptoError> {
        if !(3..=MAX_DOMAIN_BITS).contains(&domain_bits) {
            return Err(CryptoError::InvalidDomainBits(domain_bits));
        }
        let num_slots = 1usize << domain_bits;
        if alpha >= num_slots {
            return Err(CryptoError::SlotOutOfBounds(alpha, num_slots));
        }

        // Fixed root control bits (0 for peer 0, 1 for peer 1) let relays enforce peer_bit directly.
        let root_t0: u8 = 0;
        let root_t1: u8 = 1;

        loop {
            let mut root_seed0 = Zeroizing::new([0u8; 16]);
            let mut root_seed1 = Zeroizing::new([0u8; 16]);
            OsRng.fill_bytes(&mut *root_seed0);
            OsRng.fill_bytes(&mut *root_seed1);

            let mut cur_s0 = root_seed0.clone();
            let mut cur_s1 = root_seed1.clone();
            let mut cur_t0 = root_t0;
            let mut cur_t1 = root_t1;

            let mut tree_cws = Vec::with_capacity(domain_bits as usize);

            for level in 0..domain_bits {
                let bit = ((alpha >> (domain_bits - 1 - level)) & 1) as u8;
                let (s0_l, t0_l, s0_r, t0_r) = prg_tree(&cur_s0);
                let (s1_l, t1_l, s1_r, t1_r) = prg_tree(&cur_s1);

                // Branchless selection avoids leaking secret alpha bits or control bits via timing.
                let keep_r_mask = 0u8.wrapping_sub(bit);
                let keep_l_mask = !keep_r_mask;

                let mut seed_cw = [0u8; 16];
                for i in 0..16 {
                    let lose_s0 = (s0_r[i] & keep_l_mask) | (s0_l[i] & keep_r_mask);
                    let lose_s1 = (s1_r[i] & keep_l_mask) | (s1_l[i] & keep_r_mask);
                    seed_cw[i] = lose_s0 ^ lose_s1;
                }
                let t_cw_left = (t0_l ^ t1_l ^ bit ^ 1) & 1;
                let t_cw_right = (t0_r ^ t1_r ^ bit) & 1;

                tree_cws.push(TreeCorrectionWord {
                    seed_cw,
                    t_cw_left,
                    t_cw_right,
                });

                let t0_mask = 0u8.wrapping_sub(cur_t0 & 1);
                let t1_mask = 0u8.wrapping_sub(cur_t1 & 1);
                for i in 0..16 {
                    let keep_s0 = (s0_l[i] & keep_l_mask) | (s0_r[i] & keep_r_mask);
                    let keep_s1 = (s1_l[i] & keep_l_mask) | (s1_r[i] & keep_r_mask);
                    cur_s0[i] = keep_s0 ^ (seed_cw[i] & t0_mask);
                    cur_s1[i] = keep_s1 ^ (seed_cw[i] & t1_mask);
                }

                let not_bit = bit ^ 1;
                let keep_t0 = (t0_l & not_bit) | (t0_r & bit);
                let keep_t1 = (t1_l & not_bit) | (t1_r & bit);
                let t_cw_keep = (t_cw_left & not_bit) | (t_cw_right & bit);
                cur_t0 = (keep_t0 ^ (cur_t0 & t_cw_keep)) & 1;
                cur_t1 = (keep_t1 ^ (cur_t1 & t_cw_keep)) & 1;
            }

            let lp0 = leaf_proof_hash(alpha, cur_t0, &cur_s0);
            let lp1 = leaf_proof_hash(alpha, cur_t1, &cur_s1);
            let mut verify_cs = [0u8; VDPF_VERIFY_CS_LEN];
            for i in 0..VDPF_VERIFY_CS_LEN {
                verify_cs[i] = lp0[i] ^ lp1[i];
            }
            if bool::from(verify_cs.ct_eq(&[0u8; VDPF_VERIFY_CS_LEN])) {
                continue;
            }

            let mut pad0 = Zeroizing::new([0u8; PURB_LEN]);
            let mut pad1 = Zeroizing::new([0u8; PURB_LEN]);
            prg_payload(&cur_s0, &mut pad0);
            prg_payload(&cur_s1, &mut pad1);

            let mut payload_cw = vec![0u8; PURB_LEN];
            for i in 0..PURB_LEN {
                payload_cw[i] = pad0[i] ^ pad1[i] ^ payload[i];
            }

            let k0 = Self {
                domain_bits,
                root_seed: *root_seed0,
                root_t: root_t0,
                tree_cws: tree_cws.clone(),
                payload_cw: payload_cw.clone(),
                verify_cs,
            };
            let k1 = Self {
                domain_bits,
                root_seed: *root_seed1,
                root_t: root_t1,
                tree_cws,
                payload_cw,
                verify_cs,
            };
            return Ok((k0, k1));
        }
    }

    pub fn generate_chaff(domain_bits: u8) -> Result<(Self, Self), CryptoError> {
        if !(3..=MAX_DOMAIN_BITS).contains(&domain_bits) {
            return Err(CryptoError::InvalidDomainBits(domain_bits));
        }
        let num_slots = 1usize << domain_bits;
        let mut rand_bytes = Zeroizing::new([0u8; 8]);
        OsRng.fill_bytes(&mut *rand_bytes);
        let alpha_rand = (u64::from_le_bytes(*rand_bytes) as usize) & (num_slots - 1);
        let zero_payload = [0u8; PURB_LEN];
        Self::generate_write(alpha_rand, domain_bits, &zero_payload)
    }

    pub fn cw_digest(&self) -> Result<[u8; 32], CryptoError> {
        self.validate()?;
        let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-vdpf-cw-v2");
        hasher.update(&[self.domain_bits]);
        for cw in &self.tree_cws {
            hasher.update(&cw.seed_cw);
            hasher.update(&[cw.t_cw_left, cw.t_cw_right]);
        }
        hasher.update(&self.payload_cw);
        hasher.update(&self.verify_cs);
        Ok(*hasher.finalize().as_bytes())
    }

    // Expands every leaf share and computes both the leaf proof digest and CW digest.
    pub fn eval_and_prove(
        &self,
        out_slab_delta: &mut [[u8; PURB_LEN]],
    ) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        self.validate()?;
        let num_slots = 1usize << self.domain_bits;
        if out_slab_delta.len() != num_slots {
            return Err(CryptoError::MalformedVdpfKey);
        }

        let cw_digest = self.cw_digest()?;
        let mut pi_hasher = blake3::Hasher::new_derive_key("nmep-v1-vdpf-pi-v2");
        let root_seed = Zeroizing::new(self.root_seed);
        self.eval_recursive(
            0,
            0,
            root_seed,
            self.root_t,
            out_slab_delta,
            &mut pi_hasher,
        );
        let pi_digest = *pi_hasher.finalize().as_bytes();
        Ok((pi_digest, cw_digest))
    }

    // Same as eval_and_prove while enforcing the server's fixed peer bit (0 or 1).
    pub fn eval_and_prove_for_peer(
        &self,
        peer_bit: u8,
        out_slab_delta: &mut [[u8; PURB_LEN]],
    ) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        if peer_bit > 1 || self.root_t != peer_bit {
            return Err(CryptoError::MalformedVdpfKey);
        }
        self.eval_and_prove(out_slab_delta)
    }

    fn eval_recursive(
        &self,
        level: usize,
        prefix_idx: usize,
        seed: Zeroizing<[u8; 16]>,
        t_bit: u8,
        out_slab_delta: &mut [[u8; PURB_LEN]],
        pi_hasher: &mut blake3::Hasher,
    ) {
        let mask = 0u8.wrapping_sub(t_bit & 1);
        if level == self.domain_bits as usize {
            let slot = &mut out_slab_delta[prefix_idx];
            prg_payload(&seed, slot);
            for (d, &c) in slot.iter_mut().zip(self.payload_cw.iter()) {
                *d ^= c & mask;
            }
            let mut leaf_tag = leaf_proof_hash(prefix_idx, t_bit, &seed);
            for (lt, &cs) in leaf_tag.iter_mut().zip(self.verify_cs.iter()) {
                *lt ^= cs & mask;
            }
            pi_hasher.update(&*leaf_tag);
            return;
        }

        let (mut sl, mut tl, mut sr, mut tr) = prg_tree(&seed);
        drop(seed);

        let cw = &self.tree_cws[level];
        for i in 0..16 {
            sl[i] ^= cw.seed_cw[i] & mask;
            sr[i] ^= cw.seed_cw[i] & mask;
        }
        tl ^= cw.t_cw_left & (t_bit & 1);
        tr ^= cw.t_cw_right & (t_bit & 1);

        let left_idx = prefix_idx << 1;
        let right_idx = left_idx | 1;
        self.eval_recursive(level + 1, left_idx, sl, tl & 1, out_slab_delta, pi_hasher);
        self.eval_recursive(level + 1, right_idx, sr, tr & 1, out_slab_delta, pi_hasher);
    }
}
