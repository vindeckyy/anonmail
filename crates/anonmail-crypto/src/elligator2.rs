use crate::{pq_ratchet::checked_x25519, CryptoError};
use rand_core::{OsRng, RngCore};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

const MASK51: u64 = (1u64 << 51) - 1;
const CURVE25519_A: u64 = 486_662;
const MAX_KEYGEN_ATTEMPTS: usize = 256;

// sqrt(-1) mod (2^255 - 19) = 2^((p - 1) / 4) mod p (little-endian).
const SQRT_M1_BYTES: [u8; 32] = [
    176, 160, 14, 74, 39, 27, 238, 196, 120, 228, 47, 173, 6, 24, 67, 47, 167, 215, 251, 61, 153,
    0, 77, 43, 11, 223, 193, 79, 128, 36, 131, 43,
];

// Affine Montgomery coordinates (u, v) for the 6 non-identity, non-order-2 points
// of the Curve25519 8-torsion subgroup E[8] (v^2 = u^3 + 486662*u^2 + u mod p):
// T[0] = O, T[4] = (0, 0), and T[1..3, 5..7] below.
// Indexing table aligns with k in 0..8 (entries 0 and 4 are unused dummy slots).
const TORSION_U: [[u8; 32]; 8] = [
    [0u8; 32],
    [
        224, 235, 122, 124, 59, 65, 184, 174, 22, 86, 227, 250, 241, 159, 196, 106, 218, 9, 141,
        235, 156, 50, 177, 253, 134, 98, 5, 22, 95, 73, 184, 0,
    ],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        95, 156, 149, 188, 163, 80, 140, 36, 177, 208, 177, 85, 156, 131, 239, 91, 4, 68, 92, 196,
        88, 28, 142, 134, 216, 34, 78, 221, 208, 159, 17, 87,
    ],
    [0u8; 32],
    [
        95, 156, 149, 188, 163, 80, 140, 36, 177, 208, 177, 85, 156, 131, 239, 91, 4, 68, 92, 196,
        88, 28, 142, 134, 216, 34, 78, 221, 208, 159, 17, 87,
    ],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        224, 235, 122, 124, 59, 65, 184, 174, 22, 86, 227, 250, 241, 159, 196, 106, 218, 9, 141,
        235, 156, 50, 177, 253, 134, 98, 5, 22, 95, 73, 184, 0,
    ],
];

const TORSION_V: [[u8; 32]; 8] = [
    [0u8; 32],
    [
        211, 132, 175, 109, 124, 235, 120, 151, 178, 228, 127, 18, 214, 3, 196, 108, 168, 75, 215,
        25, 235, 211, 183, 214, 90, 124, 97, 169, 214, 62, 206, 70,
    ],
    [
        21, 68, 136, 156, 239, 72, 162, 233, 99, 147, 74, 40, 199, 17, 90, 99, 239, 166, 244, 215,
        122, 167, 31, 194, 175, 194, 169, 249, 151, 244, 228, 107,
    ],
    [
        54, 154, 127, 251, 189, 199, 239, 240, 34, 151, 85, 113, 185, 188, 91, 223, 234, 175, 4,
        186, 255, 53, 57, 206, 155, 113, 186, 194, 118, 108, 58, 23,
    ],
    [0u8; 32],
    [
        183, 101, 128, 4, 66, 56, 16, 15, 221, 104, 170, 142, 70, 67, 164, 32, 21, 80, 251, 69, 0,
        202, 198, 49, 100, 142, 69, 61, 137, 147, 197, 104,
    ],
    [
        216, 187, 119, 99, 16, 183, 93, 22, 156, 108, 181, 215, 56, 238, 165, 156, 16, 89, 11, 40,
        133, 88, 224, 61, 80, 61, 86, 6, 104, 11, 27, 20,
    ],
    [
        26, 123, 80, 146, 131, 20, 135, 104, 77, 27, 128, 237, 41, 252, 59, 147, 87, 180, 40, 230,
        20, 44, 72, 41, 165, 131, 158, 86, 41, 193, 49, 57,
    ],
];

// Field element in GF(2^255 - 19) using 5 x 51-bit limbs.
#[derive(Clone, Copy, Zeroize)]
struct Fe([u64; 5]);

impl ConditionallySelectable for Fe {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self([
            u64::conditional_select(&a.0[0], &b.0[0], choice),
            u64::conditional_select(&a.0[1], &b.0[1], choice),
            u64::conditional_select(&a.0[2], &b.0[2], choice),
            u64::conditional_select(&a.0[3], &b.0[3], choice),
            u64::conditional_select(&a.0[4], &b.0[4], choice),
        ])
    }
}

impl ConstantTimeEq for Fe {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_bytes().ct_eq(&other.to_bytes())
    }
}

#[inline]
fn load8_le(slice: &[u8]) -> u64 {
    u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ])
}

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    const A: Self = Self([CURVE25519_A, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut h = [
            load8_le(&bytes[0..8]) & MASK51,
            (load8_le(&bytes[6..14]) >> 3) & MASK51,
            (load8_le(&bytes[12..20]) >> 6) & MASK51,
            (load8_le(&bytes[19..27]) >> 1) & MASK51,
            (load8_le(&bytes[24..32]) >> 12) & MASK51,
        ];
        // Fold bit 255 via 2^255 == 19 (mod p).
        h[0] += 19 * ((bytes[31] >> 7) as u64);
        Self(h).carry_weak()
    }

    fn from_bytes_masked_254(bytes: &[u8; 32]) -> Self {
        let mut masked = *bytes;
        masked[31] &= 0x3f;
        let out = Self::from_bytes(&masked);
        masked.zeroize();
        out
    }

    #[inline]
    fn carry_weak(mut self) -> Self {
        let c0 = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c0;
        let c1 = self.0[1] >> 51;
        self.0[1] &= MASK51;
        self.0[2] += c1;
        let c2 = self.0[2] >> 51;
        self.0[2] &= MASK51;
        self.0[3] += c2;
        let c3 = self.0[3] >> 51;
        self.0[3] &= MASK51;
        self.0[4] += c3;
        let c4 = self.0[4] >> 51;
        self.0[4] &= MASK51;
        self.0[0] += c4 * 19;
        let c0 = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c0;
        self
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.carry_weak().carry_weak().0;
        // Now 0 <= h < 2^255 = p + 19. Subtract p iff h + 19 >= 2^255.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&(h[0] | (h[1] << 51)).to_le_bytes());
        out[8..16].copy_from_slice(&((h[1] >> 13) | (h[2] << 38)).to_le_bytes());
        out[16..24].copy_from_slice(&((h[2] >> 26) | (h[3] << 25)).to_le_bytes());
        out[24..32].copy_from_slice(&((h[3] >> 39) | (h[4] << 12)).to_le_bytes());
        h.zeroize();
        out
    }

    fn is_zero(&self) -> Choice {
        self.to_bytes().ct_eq(&[0u8; 32])
    }

    #[inline]
    fn add(&self, rhs: &Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .carry_weak()
    }

    #[inline]
    fn sub(&self, rhs: &Self) -> Self {
        // Add 4*p before subtracting so each limb stays strictly non-negative for all limbs < 2^52.
        const FOUR_P0: u64 = 4 * ((1u64 << 51) - 19);
        const FOUR_PI: u64 = 4 * ((1u64 << 51) - 1);
        Self([
            (self.0[0] + FOUR_P0) - rhs.0[0],
            (self.0[1] + FOUR_PI) - rhs.0[1],
            (self.0[2] + FOUR_PI) - rhs.0[2],
            (self.0[3] + FOUR_PI) - rhs.0[3],
            (self.0[4] + FOUR_PI) - rhs.0[4],
        ])
        .carry_weak()
    }

    #[inline]
    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn mul(&self, rhs: &Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = MASK51 as u128;
        t1 += t0 >> 51;
        t0 &= mask;
        t2 += t1 >> 51;
        t1 &= mask;
        t3 += t2 >> 51;
        t2 &= mask;
        t4 += t3 >> 51;
        t3 &= mask;
        t0 += (t4 >> 51) * 19;
        t4 &= mask;
        t1 += t0 >> 51;
        t0 &= mask;
        t2 += t1 >> 51;
        t1 &= mask;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    #[inline]
    fn square(&self) -> Self {
        self.mul(self)
    }

    fn pow2k(&self, k: u32) -> Self {
        let mut r = *self;
        for _ in 0..k {
            r = r.square();
        }
        r
    }

    // Returns (x^(2^250 - 1), x^11) via standard Curve25519 fixed addition chain.
    fn pow22501(&self) -> (Self, Self) {
        let t0 = self.square();
        let t1 = t0.square().square();
        let t1 = t1.mul(self);
        let t0 = t0.mul(&t1); // x^11
        let t2 = t0.square();
        let t1 = t1.mul(&t2); // x^(2^5 - 1)
        let t2 = t1.pow2k(5).mul(&t1); // x^(2^10 - 1)
        let t3 = t2.pow2k(10).mul(&t2); // x^(2^20 - 1)
        let t4 = t3.pow2k(20).mul(&t3); // x^(2^40 - 1)
        let t4 = t4.pow2k(10).mul(&t2); // x^(2^50 - 1)
        let t5 = t4.pow2k(50).mul(&t4); // x^(2^100 - 1)
        let t6 = t5.pow2k(100).mul(&t5); // x^(2^200 - 1)
        let t6 = t6.pow2k(50).mul(&t4); // x^(2^250 - 1)
        (t6, t0)
    }

    // Computes x^((p - 5) / 8) = x^(2^252 - 3).
    fn pow22523(&self) -> Self {
        let (t6, _) = self.pow22501();
        t6.pow2k(2).mul(self)
    }

    // Computes x^(p - 2) = x^(2^255 - 21); returns 0 on 0.
    fn invert(&self) -> Self {
        let (t6, t0) = self.pow22501();
        t6.pow2k(5).mul(&t0)
    }

    // Constant-time square root mod p = 2^255 - 19 (p == 5 mod 8).
    fn sqrt(&self) -> (Choice, Self) {
        let sqrt_m1 = Self::from_bytes(&SQRT_M1_BYTES);
        let cand = self.mul(&self.pow22523()); // self^((p + 3) / 8)
        let sq = cand.square();
        let is_direct = sq.ct_eq(self);
        let is_neg = sq.ct_eq(&self.neg());
        let cand_alt = cand.mul(&sqrt_m1);
        let root = Self::conditional_select(&cand, &cand_alt, is_neg);
        (is_direct | is_neg, root)
    }
}

// Constant-time check whether canonical bytes in [0, p) exceed (p - 1) / 2 = 2^254 - 10.
fn is_gt_half_p(bytes: &[u8; 32]) -> Choice {
    // (p - 1) / 2 in little-endian is [0xf6, 0xff, ..., 0xff, 0x3f].
    let bit254_set = ((bytes[31] >> 6) & 1).ct_eq(&1);
    let mut mid_all_ff = 0xffu8;
    for &b in &bytes[1..31] {
        mid_all_ff &= b;
    }
    let hi_eq_3f = bytes[31].ct_eq(&0x3f);
    let mid_eq_ff = mid_all_ff.ct_eq(&0xff);
    // bytes[0] > 0xf6 iff bytes[0] >= 0xf7. Constant-time unsigned comparison via u16 borrow.
    let diff = (0xf6u16).wrapping_sub(bytes[0] as u16);
    let low_gt_f6 = ((diff >> 8) as u8 & 1).ct_eq(&1);
    bit254_set | (hi_eq_3f & mid_eq_ff & low_gt_f6)
}

fn canonical_non_negative_root(r: &Fe) -> [u8; 32] {
    let bytes = r.to_bytes();
    let gt = is_gt_half_p(&bytes);
    let neg_bytes = r.neg().to_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::conditional_select(&bytes[i], &neg_bytes[i], gt);
    }
    out
}

/// Constant-time Curve25519 Elligator2 direct map (`r -> u`).
///
/// Clears the 2 random high padding bits (bits 254..=255) and maps `r in [0, 2^254)`
/// to a canonical Curve25519 Montgomery u-coordinate on `v^2 = u^3 + 486662*u^2 + u`.
pub fn representative_to_u(rep: &[u8; 32]) -> [u8; 32] {
    let r = Fe::from_bytes_masked_254(rep);
    let r2 = r.square();
    let two_r2 = r2.add(&r2);
    let denom = Fe::ONE.add(&two_r2);
    let neg_a = Fe::A.neg();
    let t1 = neg_a.mul(&denom.invert());
    let t2 = t1.neg().sub(&Fe::A);
    let gx1 = t1.mul(&t1.square().add(&Fe::A.mul(&t1)).add(&Fe::ONE));
    let (gx1_is_sq, _) = gx1.sqrt();
    let u = Fe::conditional_select(&t2, &t1, gx1_is_sq);
    u.to_bytes()
}

/// Constant-time Curve25519 Elligator2 inverse map (`u -> rep`).
///
/// Returns `Some(rep)` iff `u != 0`, `u != -A`, and `-2 * u * (u + A)` is a square in GF(p).
/// `branch_bit` uniformly selects between the two valid preimages (`t1` vs `t2` branch),
/// and the low 2 bits of `high_bits` populate the top 2 random padding bits of `rep[31]`.
pub fn u_to_representative(
    u_bytes: &[u8; 32],
    branch_bit: Choice,
    high_bits: u8,
) -> Option<[u8; 32]> {
    let u = Fe::from_bytes(u_bytes);
    let u_plus_a = u.add(&Fe::A);
    let two_u = u.add(&u);
    let two_u_plus_a = u_plus_a.add(&u_plus_a);

    let r2_0 = u_plus_a.neg().mul(&two_u.invert());
    let r2_1 = u.neg().mul(&two_u_plus_a.invert());
    let r2 = Fe::conditional_select(&r2_0, &r2_1, branch_bit);

    let (is_sq, r_raw) = r2.sqrt();
    let ok = is_sq & !u.is_zero() & !u_plus_a.is_zero();

    let mut rep = canonical_non_negative_root(&r_raw);
    rep[31] |= (high_bits & 0x03) << 6;

    if bool::from(ok) {
        Some(rep)
    } else {
        rep.zeroize();
        None
    }
}

// Constant-time addition of a uniform 8-torsion point T_k (k in 0..8) to (u, v) in E[l].
// Adding T_k spreads the public key uniformly across all 8 cosets of E[l] in E(GF(p)),
// eliminating the 1/8 prime-order subgroup distinguisher while leaving every clamped X25519
// shared secret completely unchanged (since clamp(s) == 0 mod 8 annihilates T_k).
fn add_torsion_point_ct(u: &Fe, v: &Fe, k: u8) -> Fe {
    let k_mod = k & 0x07;
    let is_k0 = k_mod.ct_eq(&0);
    let is_k4 = k_mod.ct_eq(&4);

    let mut tx = Fe::ZERO;
    let mut ty = Fe::ZERO;
    for idx in 0..8usize {
        let sel = k_mod.ct_eq(&(idx as u8));
        let cur_x = Fe::from_bytes(&TORSION_U[idx]);
        let cur_y = Fe::from_bytes(&TORSION_V[idx]);
        tx = Fe::conditional_select(&tx, &cur_x, sel);
        ty = Fe::conditional_select(&ty, &cur_y, sel);
    }

    // For k == 4 (T_4 = (0, 0)): chord addition yields u' = 1 / u.
    let u_k4 = u.invert();

    // For k in {1, 2, 3, 5, 6, 7}: u != tx because P has prime order l while T_k has order 4 or 8.
    let lam = v.sub(&ty).mul(&u.sub(&tx).invert());
    let u_general = lam.square().sub(&Fe::A).sub(u).sub(&tx);

    let out = Fe::conditional_select(&u_general, &u_k4, is_k4);
    Fe::conditional_select(&out, u, is_k0)
}

/// `(x25519_secret_bytes, cofactor_blinded_u_bytes, uniform_representative_bytes)`.
pub type Elligator2Keypair = (Zeroizing<[u8; 32]>, [u8; 32], [u8; 32]);

/// Generates an ephemeral X25519 keypair whose cofactor-blinded public key is Elligator2-encoded
/// into a 32-byte representative indistinguishable from uniform random bytes.
///
/// Returns `(secret_bytes, dirty_u_bytes, uniform_rep)` where:
/// - `representative_to_u(&uniform_rep) == dirty_u_bytes`
/// - Every clamped X25519 DH with `dirty_u_bytes` equals the standard DH with `secret_bytes`
/// - `checked_x25519(&X25519Secret::from(*secret_bytes), peer)` succeeds when `avoid_peer` is `Some(peer)`
pub fn generate_keypair_avoiding(
    avoid_peer: Option<&[u8; 32]>,
) -> Result<Elligator2Keypair, CryptoError> {
    for _ in 0..MAX_KEYGEN_ATTEMPTS {
        let mut sec = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut *sec)
            .map_err(|_| CryptoError::Rng)?;
        let mut rand_bits = Zeroizing::new([0u8; 1]);
        OsRng
            .try_fill_bytes(&mut *rand_bits)
            .map_err(|_| CryptoError::Rng)?;

        let static_sec = X25519Secret::from(*sec);
        let clean_pub = X25519Public::from(&static_sec).to_bytes();

        // Recover full affine point (u, +-v) on Curve25519 and add uniform 8-torsion T_k.
        let u_fe = Fe::from_bytes(&clean_pub);
        let rhs = u_fe.mul(&u_fe.square().add(&Fe::A.mul(&u_fe)).add(&Fe::ONE));
        let (has_v, v_pos) = rhs.sqrt();
        if !bool::from(has_v) {
            continue;
        }
        let flip_v = Choice::from(rand_bits[0] & 1);
        let v_fe = Fe::conditional_select(&v_pos, &v_pos.neg(), flip_v);

        let k = (rand_bits[0] >> 1) & 0x07;
        let branch_bit = Choice::from((rand_bits[0] >> 4) & 1);
        let high_bits = (rand_bits[0] >> 5) & 0x03;

        let u_dirty = add_torsion_point_ct(&u_fe, &v_fe, k);
        let dirty_bytes = u_dirty.to_bytes();

        let Some(rep) = u_to_representative(&dirty_bytes, branch_bit, high_bits) else {
            continue;
        };
        debug_assert_eq!(representative_to_u(&rep), dirty_bytes);

        if let Some(peer) = avoid_peer {
            if bool::from(dirty_bytes.ct_eq(peer)) || checked_x25519(&static_sec, peer).is_err() {
                continue;
            }
        }
        return Ok((sec, dirty_bytes, rep));
    }
    Err(CryptoError::InvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Constant-time RFC 7748 Montgomery ladder (unclamped scalar) returning (x_out, is_infinity).
    // Distinguishes point-at-infinity O (z == 0, order-l coset k=0) from the order-2 point
    // (0, 0) (z != 0, x == 0, coset k=4), which both project to 0 in affine x/z.
    fn montgomery_ladder_unclamped(scalar_le: &[u8; 32], u_bytes: &[u8; 32]) -> ([u8; 32], bool) {
        const A24: Fe = Fe([121_665, 0, 0, 0, 0]);
        let x_1 = Fe::from_bytes(u_bytes);
        let mut x_2 = Fe::ONE;
        let mut z_2 = Fe::ZERO;
        let mut x_3 = x_1;
        let mut z_3 = Fe::ONE;
        let mut swap = Choice::from(0u8);

        for t in (0..255).rev() {
            let k_t = Choice::from((scalar_le[t / 8] >> (t % 8)) & 1);
            swap ^= k_t;
            let nx2 = Fe::conditional_select(&x_2, &x_3, swap);
            let nx3 = Fe::conditional_select(&x_3, &x_2, swap);
            let nz2 = Fe::conditional_select(&z_2, &z_3, swap);
            let nz3 = Fe::conditional_select(&z_3, &z_2, swap);
            x_2 = nx2;
            x_3 = nx3;
            z_2 = nz2;
            z_3 = nz3;
            swap = k_t;

            let a = x_2.add(&z_2);
            let aa = a.square();
            let b = x_2.sub(&z_2);
            let bb = b.square();
            let e = aa.sub(&bb);
            let c = x_3.add(&z_3);
            let d = x_3.sub(&z_3);
            let da = d.mul(&a);
            let cb = c.mul(&b);
            x_3 = da.add(&cb).square();
            z_3 = x_1.mul(&da.sub(&cb).square());
            x_2 = aa.mul(&bb);
            z_2 = e.mul(&aa.add(&A24.mul(&e)));
        }
        let nx2 = Fe::conditional_select(&x_2, &x_3, swap);
        let nz2 = Fe::conditional_select(&z_2, &z_3, swap);
        let is_inf = bool::from(nz2.is_zero());
        (nx2.mul(&nz2.invert()).to_bytes(), is_inf)
    }

    // Curve25519 prime subgroup order l = 2^252 + 27742317777372353535851937790883648493 (LE).
    const ORDER_L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    #[test]
    fn field_invariants_and_torsion_table_valid() {
        // Verify sqrt(-1)^2 == -1 mod p.
        let i = Fe::from_bytes(&SQRT_M1_BYTES);
        assert_eq!(i.square().to_bytes(), Fe::ONE.neg().to_bytes());

        // Verify 2 is a quadratic non-residue mod p.
        let two = Fe::ONE.add(&Fe::ONE);
        assert!(!bool::from(two.sqrt().0));

        // Verify every TORSION_U/V entry satisfies v^2 == u^3 + A*u^2 + u.
        for k in [1usize, 2, 3, 5, 6, 7] {
            let u = Fe::from_bytes(&TORSION_U[k]);
            let v = Fe::from_bytes(&TORSION_V[k]);
            let rhs = u.mul(&u.square().add(&Fe::A.mul(&u)).add(&Fe::ONE));
            assert_eq!(v.square().to_bytes(), rhs.to_bytes(), "torsion entry {k}");
        }
    }

    #[test]
    fn elligator2_dh_roundtrip_and_zero_subgroup_distinguisher() {
        let mut alice_sec_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut alice_sec_bytes);
        let alice_sec = X25519Secret::from(alice_sec_bytes);
        let alice_pub = X25519Public::from(&alice_sec).to_bytes();

        let n = 400usize;
        let mut msb1_ell = 0usize;
        let mut bit254_ell = 0usize;
        let mut raw_prime_ell = 0usize;
        let mut decoded_prime_ell = 0usize;
        let mut decoded_order2_ell = 0usize;
        let mut decoded_prime_rand = 0usize;
        let mut decoded_order2_rand = 0usize;

        for _ in 0..n {
            let (bob_sec_bytes, bob_dirty_pub, bob_rep) =
                generate_keypair_avoiding(Some(&alice_pub)).unwrap();
            let recovered_u = representative_to_u(&bob_rep);
            assert_eq!(recovered_u, bob_dirty_pub);

            // Clamped X25519 DH with dirty pubkey MUST match Bob's DH with Alice's pubkey.
            let bob_sec = X25519Secret::from(*bob_sec_bytes);
            let ss_bob = checked_x25519(&bob_sec, &alice_pub).unwrap();
            let ss_alice = checked_x25519(&alice_sec, &recovered_u).unwrap();
            assert_eq!(*ss_bob, *ss_alice);

            if (bob_rep[31] & 0x80) != 0 {
                msb1_ell += 1;
            }
            if (bob_rep[31] & 0x40) != 0 {
                bit254_ell += 1;
            }
            // Raw representative prime-order check ([l]P == O -> ~1/32 = 3.125%, matching uniform noise).
            if (bob_rep[31] & 0x80) == 0 {
                let u_raw = Fe::from_bytes(&bob_rep);
                let rhs = u_raw.mul(&u_raw.square().add(&Fe::A.mul(&u_raw)).add(&Fe::ONE));
                if bool::from(rhs.sqrt().0) && montgomery_ladder_unclamped(&ORDER_L_LE, &bob_rep).1
                {
                    raw_prime_ell += 1;
                }
            }
            // Decoded point coset check: k=0 ([l]P == O) is ~12.5%, k=4 ([l]P == (0,0)) is ~12.5%.
            let (ell_l_u, ell_l_inf) = montgomery_ladder_unclamped(&ORDER_L_LE, &recovered_u);
            if ell_l_inf {
                decoded_prime_ell += 1;
            } else if ell_l_u == [0u8; 32] {
                decoded_order2_ell += 1;
            }

            let mut rand_rep = [0u8; 32];
            OsRng.fill_bytes(&mut rand_rep);
            let rand_u = representative_to_u(&rand_rep);
            let (rand_l_u, rand_l_inf) = montgomery_ladder_unclamped(&ORDER_L_LE, &rand_u);
            if rand_l_inf {
                decoded_prime_rand += 1;
            } else if rand_l_u == [0u8; 32] {
                decoded_order2_rand += 1;
            }
        }

        // Statistical bounds (wide 6-sigma around expected 50%, 50%, 3.125%, 12.5%, 12.5%).
        assert!(
            (140..=260).contains(&msb1_ell),
            "MSB=1 count {msb1_ell}/{n} must be ~50%"
        );
        assert!(
            (140..=260).contains(&bit254_ell),
            "bit254=1 count {bit254_ell}/{n} must be ~50%"
        );
        assert!(
            raw_prime_ell <= 35,
            "raw prime-order count {raw_prime_ell}/{n} must be ~3.125%, not 100%"
        );
        assert!(
            (15..=95).contains(&decoded_prime_ell),
            "decoded k=0 prime-order count {decoded_prime_ell}/{n} must be ~12.5% (cofactor-blinded)"
        );
        assert!(
            (15..=95).contains(&decoded_order2_ell),
            "decoded k=4 coset count {decoded_order2_ell}/{n} must be ~12.5% (cofactor-blinded)"
        );
        assert!(
            (15..=95).contains(&decoded_prime_rand),
            "uniform rand decoded k=0 count {decoded_prime_rand}/{n} must be ~12.5%"
        );
        assert!(
            (15..=95).contains(&decoded_order2_rand),
            "uniform rand decoded k=4 count {decoded_order2_rand}/{n} must be ~12.5%"
        );
    }
}
