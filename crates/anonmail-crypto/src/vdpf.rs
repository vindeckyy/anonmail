use crate::{CryptoError, MAX_DOMAIN_BITS, PURB_LEN};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TreeCorrectionWord {
    pub seed_cw: [u8; 16],
    pub t_cw_left: u8,
    pub t_cw_right: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VdpfKey {
    pub domain_bits: u8,
    pub root_seed: [u8; 16],
    pub root_t: u8,
    pub tree_cws: Vec<TreeCorrectionWord>,
    pub payload_cw: Vec<u8>,
    pub verify_cs: [u8; 32],
}

fn prg_tree(seed: &[u8; 16]) -> ([u8; 16], u8, [u8; 16], u8) {
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-bgi16-tree");
    hasher.update(seed);
    let mut xof = hasher.finalize_xof();
    let mut buf = [0u8; 34];
    xof.fill(&mut buf);

    let mut sl = [0u8; 16];
    let mut sr = [0u8; 16];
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

fn leaf_proof_hash(leaf_idx: usize, seed: &[u8; 16]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-vdpf-leaf");
    hasher.update(&(leaf_idx as u64).to_le_bytes());
    hasher.update(seed);
    *hasher.finalize().as_bytes()
}

fn xor_16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

impl VdpfKey {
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

        let mut root_seed0 = [0u8; 16];
        let mut root_seed1 = [0u8; 16];
        let mut t_rand = [0u8; 1];
        OsRng.fill_bytes(&mut root_seed0);
        OsRng.fill_bytes(&mut root_seed1);
        OsRng.fill_bytes(&mut t_rand);
        let root_t0 = t_rand[0] & 1;
        let root_t1 = root_t0 ^ 1;

        let mut cur_s0 = root_seed0;
        let mut cur_s1 = root_seed1;
        let mut cur_t0 = root_t0;
        let mut cur_t1 = root_t1;

        let mut tree_cws = Vec::with_capacity(domain_bits as usize);

        for level in 0..domain_bits {
            let bit = ((alpha >> (domain_bits - 1 - level)) & 1) as u8;
            let (s0_l, t0_l, s0_r, t0_r) = prg_tree(&cur_s0);
            let (s1_l, t1_l, s1_r, t1_r) = prg_tree(&cur_s1);

            let seed_cw = if bit == 0 {
                xor_16(&s0_r, &s1_r)
            } else {
                xor_16(&s0_l, &s1_l)
            };
            let t_cw_left = (t0_l ^ t1_l ^ bit ^ 1) & 1;
            let t_cw_right = (t0_r ^ t1_r ^ bit) & 1;

            tree_cws.push(TreeCorrectionWord {
                seed_cw,
                t_cw_left,
                t_cw_right,
            });

            if bit == 0 {
                cur_s0 = if cur_t0 == 1 {
                    xor_16(&s0_l, &seed_cw)
                } else {
                    s0_l
                };
                cur_s1 = if cur_t1 == 1 {
                    xor_16(&s1_l, &seed_cw)
                } else {
                    s1_l
                };
                cur_t0 = (t0_l ^ (cur_t0 & t_cw_left)) & 1;
                cur_t1 = (t1_l ^ (cur_t1 & t_cw_left)) & 1;
            } else {
                cur_s0 = if cur_t0 == 1 {
                    xor_16(&s0_r, &seed_cw)
                } else {
                    s0_r
                };
                cur_s1 = if cur_t1 == 1 {
                    xor_16(&s1_r, &seed_cw)
                } else {
                    s1_r
                };
                cur_t0 = (t0_r ^ (cur_t0 & t_cw_right)) & 1;
                cur_t1 = (t1_r ^ (cur_t1 & t_cw_right)) & 1;
            }
        }

        let mut pad0 = [0u8; PURB_LEN];
        let mut pad1 = [0u8; PURB_LEN];
        prg_payload(&cur_s0, &mut pad0);
        prg_payload(&cur_s1, &mut pad1);

        let mut payload_cw = vec![0u8; PURB_LEN];
        for i in 0..PURB_LEN {
            payload_cw[i] = pad0[i] ^ pad1[i] ^ payload[i];
        }
        pad0.zeroize();
        pad1.zeroize();

        let lp0 = leaf_proof_hash(alpha, &cur_s0);
        let lp1 = leaf_proof_hash(alpha, &cur_s1);
        let mut verify_cs = [0u8; 32];
        for i in 0..32 {
            verify_cs[i] = lp0[i] ^ lp1[i];
        }

        cur_s0.zeroize();
        cur_s1.zeroize();

        let k0 = Self {
            domain_bits,
            root_seed: root_seed0,
            root_t: root_t0,
            tree_cws: tree_cws.clone(),
            payload_cw: payload_cw.clone(),
            verify_cs,
        };
        let k1 = Self {
            domain_bits,
            root_seed: root_seed1,
            root_t: root_t1,
            tree_cws,
            payload_cw,
            verify_cs,
        };
        Ok((k0, k1))
    }

    pub fn generate_chaff(domain_bits: u8) -> Result<(Self, Self), CryptoError> {
        if !(3..=MAX_DOMAIN_BITS).contains(&domain_bits) {
            return Err(CryptoError::InvalidDomainBits(domain_bits));
        }
        let num_slots = 1usize << domain_bits;
        let mut rand_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut rand_bytes);
        let alpha_rand = (u64::from_le_bytes(rand_bytes) as usize) % num_slots;
        let zero_payload = [0u8; PURB_LEN];
        Self::generate_write(alpha_rand, domain_bits, &zero_payload)
    }

    pub fn cw_digest(&self) -> Result<[u8; 32], CryptoError> {
        if self.payload_cw.len() != PURB_LEN || self.tree_cws.len() != self.domain_bits as usize {
            return Err(CryptoError::MalformedVdpfKey);
        }
        let mut hasher = blake3::Hasher::new_derive_key("nmep-v1-vdpf-cw");
        hasher.update(&[self.domain_bits]);
        for cw in &self.tree_cws {
            hasher.update(&cw.seed_cw);
            hasher.update(&[cw.t_cw_left & 1, cw.t_cw_right & 1]);
        }
        hasher.update(&self.payload_cw);
        hasher.update(&self.verify_cs);
        Ok(*hasher.finalize().as_bytes())
    }

    // Expands every leaf share and computes both the zero-leakage leaf proof digest and CW digest.
    pub fn eval_and_prove(
        &self,
        out_slab_delta: &mut [[u8; PURB_LEN]],
    ) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        if !(3..=MAX_DOMAIN_BITS).contains(&self.domain_bits) {
            return Err(CryptoError::InvalidDomainBits(self.domain_bits));
        }
        let num_slots = 1usize << self.domain_bits;
        if self.tree_cws.len() != self.domain_bits as usize
            || self.payload_cw.len() != PURB_LEN
            || out_slab_delta.len() != num_slots
        {
            return Err(CryptoError::MalformedVdpfKey);
        }

        let cw_digest = self.cw_digest()?;
        let mut pi_hasher = blake3::Hasher::new_derive_key("nmep-v1-vdpf-pi");
        self.eval_recursive(
            0,
            0,
            self.root_seed,
            self.root_t & 1,
            out_slab_delta,
            &mut pi_hasher,
        );
        let pi_digest = *pi_hasher.finalize().as_bytes();
        Ok((pi_digest, cw_digest))
    }

    fn eval_recursive(
        &self,
        level: usize,
        prefix_idx: usize,
        mut seed: [u8; 16],
        t_bit: u8,
        out_slab_delta: &mut [[u8; PURB_LEN]],
        pi_hasher: &mut blake3::Hasher,
    ) {
        if level == self.domain_bits as usize {
            let slot = &mut out_slab_delta[prefix_idx];
            prg_payload(&seed, slot);
            if t_bit == 1 {
                for (d, c) in slot.iter_mut().zip(self.payload_cw.iter()) {
                    *d ^= *c;
                }
            }
            let mut leaf_tag = leaf_proof_hash(prefix_idx, &seed);
            if t_bit == 1 {
                for (lt, &cs) in leaf_tag.iter_mut().zip(self.verify_cs.iter()) {
                    *lt ^= cs;
                }
            }
            pi_hasher.update(&leaf_tag);
            seed.zeroize();
            return;
        }

        let (mut sl, mut tl, mut sr, mut tr) = prg_tree(&seed);
        seed.zeroize();

        let cw = &self.tree_cws[level];
        if t_bit == 1 {
            sl = xor_16(&sl, &cw.seed_cw);
            sr = xor_16(&sr, &cw.seed_cw);
            tl ^= cw.t_cw_left & 1;
            tr ^= cw.t_cw_right & 1;
        }

        let left_idx = prefix_idx << 1;
        let right_idx = left_idx | 1;
        self.eval_recursive(level + 1, left_idx, sl, tl & 1, out_slab_delta, pi_hasher);
        self.eval_recursive(level + 1, right_idx, sr, tr & 1, out_slab_delta, pi_hasher);
    }
}
