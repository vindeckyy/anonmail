use anonmail_crypto::{
    locked_mem::LockedEpochSlab, vdpf::VdpfKey, CryptoError, DEFAULT_DOMAIN_BITS,
    DEFAULT_NUM_SLOTS, MAX_DOMAIN_BITS, PURB_LEN,
};
use rand_core::{OsRng, RngCore};

fn byte_entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

#[test]
fn vdpf_point_write_and_zero_vector_chaff_exactness() {
    let mut payload = [0u8; PURB_LEN];
    OsRng.fill_bytes(&mut payload);

    for &target_slot in &[0usize, 1, 511, 1023] {
        let (k0, k1) = VdpfKey::generate_write(target_slot, DEFAULT_DOMAIN_BITS, &payload).unwrap();
        assert_eq!(k0.salt, k1.salt);
        let mut s0 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
        let mut s1 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);

        let (pi0, cw0) = k0.eval_and_prove_for_peer(0, s0.slots_mut()).unwrap();
        let (pi1, cw1) = k1.eval_and_prove_for_peer(1, s1.slots_mut()).unwrap();

        assert_eq!(pi0, pi1, "valid write must satisfy pi_0 == pi_1");
        assert_eq!(cw0, cw1, "valid write must satisfy cw_0 == cw_1");

        s0.xor_in_slab(s1.slots()).unwrap();
        for (idx, slot) in s0.slots().iter().enumerate() {
            if idx == target_slot {
                assert_eq!(slot, &payload);
            } else {
                assert_eq!(slot, &[0u8; PURB_LEN]);
            }
        }
    }

    let (c0, c1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let mut cs0 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
    let mut cs1 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
    let (cpi0, ccw0) = c0.eval_and_prove_for_peer(0, cs0.slots_mut()).unwrap();
    let (cpi1, ccw1) = c1.eval_and_prove_for_peer(1, cs1.slots_mut()).unwrap();
    assert_eq!(cpi0, cpi1);
    assert_eq!(ccw0, ccw1);

    cs0.xor_in_slab(cs1.slots()).unwrap();
    for slot in cs0.slots() {
        assert_eq!(slot, &[0u8; PURB_LEN]);
    }
}

#[test]
fn vdpf_domain_boundaries_d3_to_d14_salt_binding_and_error_paths() {
    let mut payload = [0u8; PURB_LEN];
    OsRng.fill_bytes(&mut payload);

    // Invalid domain_bits and out-of-range alpha rejected cleanly.
    assert!(matches!(
        VdpfKey::generate_write(0, 2, &payload),
        Err(CryptoError::InvalidDomainBits(2))
    ));
    assert!(matches!(
        VdpfKey::generate_write(0, MAX_DOMAIN_BITS + 1, &payload),
        Err(CryptoError::InvalidDomainBits(_))
    ));
    assert!(matches!(
        VdpfKey::generate_chaff(2),
        Err(CryptoError::InvalidDomainBits(2))
    ));

    for d in [3u8, 4, 8, 10, 12, MAX_DOMAIN_BITS] {
        let num_slots = 1usize << d;
        assert!(matches!(
            VdpfKey::generate_write(num_slots, d, &payload),
            Err(CryptoError::SlotOutOfBounds(s, n)) if s == num_slots && n == num_slots
        ));

        let targets: &[usize] = if d == MAX_DOMAIN_BITS {
            &[0, num_slots - 1]
        } else {
            &[0, 1, num_slots / 2, num_slots - 1]
        };
        let mut s0 = LockedEpochSlab::new(num_slots);
        let mut s1 = LockedEpochSlab::new(num_slots);
        for &alpha in targets {
            let (k0, k1) = VdpfKey::generate_write(alpha, d, &payload).unwrap();
            let (pi0, cw0) = k0.eval_and_prove_for_peer(0, s0.slots_mut()).unwrap();
            let (pi1, cw1) = k1.eval_and_prove_for_peer(1, s1.slots_mut()).unwrap();
            assert_eq!(pi0, pi1);
            assert_eq!(cw0, cw1);

            s0.xor_in_slab(s1.slots()).unwrap();
            assert_eq!(s0.slots()[alpha], payload);
            let other = if alpha == 0 { num_slots - 1 } else { 0 };
            assert_eq!(s0.slots()[other], [0u8; PURB_LEN]);
        }
    }

    // Per-key salt is randomized across writes and bound into cw_digest and leaf evaluation.
    let (k0_a, _) = VdpfKey::generate_write(3, 3, &payload).unwrap();
    let (k0_b, k1_b) = VdpfKey::generate_write(3, 3, &payload).unwrap();
    assert_ne!(k0_a.salt, k0_b.salt);

    let mut bad_salt = k1_b.clone();
    bad_salt.salt[0] ^= 0x01;
    let mut d0 = LockedEpochSlab::new(8);
    let mut d1 = LockedEpochSlab::new(8);
    let (pi0, cw0) = k0_b.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
    let (pi1, cw1) = bad_salt.eval_and_prove_for_peer(1, d1.slots_mut()).unwrap();
    assert_ne!(cw0, cw1, "salt mismatch must alter cw_digest");
    assert_ne!(pi0, pi1, "salt mismatch must alter pi_digest");

    // eval_and_prove_for_peer rejects invalid peer_bit (> 1) and mismatched root_t.
    assert!(matches!(
        k0_b.eval_and_prove_for_peer(2, d0.slots_mut()),
        Err(CryptoError::MalformedVdpfKey)
    ));
    assert!(matches!(
        k0_b.eval_and_prove_for_peer(1, d0.slots_mut()),
        Err(CryptoError::MalformedVdpfKey)
    ));
    assert!(matches!(
        k1_b.eval_and_prove_for_peer(0, d1.slots_mut()),
        Err(CryptoError::MalformedVdpfKey)
    ));

    // Mismatched output slab returns SlabLengthMismatch.
    let mut wrong_slab = LockedEpochSlab::new(16);
    assert!(matches!(
        k0_b.eval_and_prove_for_peer(0, wrong_slab.slots_mut()),
        Err(CryptoError::SlabLengthMismatch {
            expected: 8,
            actual: 16
        })
    ));
}

#[test]
fn vdpf_real_write_vs_chaff_wire_indistinguishability() {
    let mut payload = [0u8; PURB_LEN];
    OsRng.fill_bytes(&mut payload);

    let (r0, r1) = VdpfKey::generate_write(317, DEFAULT_DOMAIN_BITS, &payload).unwrap();
    let (c0, c1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();

    let r0_bytes = postcard::to_stdvec(&r0).unwrap();
    let r1_bytes = postcard::to_stdvec(&r1).unwrap();
    let c0_bytes = postcard::to_stdvec(&c0).unwrap();
    let c1_bytes = postcard::to_stdvec(&c1).unwrap();

    assert_eq!(r0_bytes.len(), c0_bytes.len());
    assert_eq!(r1_bytes.len(), c1_bytes.len());
    // Exact postcard size with 16-byte per-key salt: 4197 + 18 * 10 = 4377 bytes.
    assert_eq!(r0_bytes.len(), 4377);

    let r_ent = byte_entropy(&r0_bytes);
    let c_ent = byte_entropy(&c0_bytes);
    assert!(r_ent > 7.75, "real VDPF share entropy too low: {r_ent}");
    assert!(c_ent > 7.75, "chaff VDPF share entropy too low: {c_ent}");
}

#[test]
fn vdpf_rejects_slab_poisoning_mutations() {
    let mut payload = [0u8; PURB_LEN];
    OsRng.fill_bytes(&mut payload);
    let (k0, k1) = VdpfKey::generate_write(42, DEFAULT_DOMAIN_BITS, &payload).unwrap();

    // Attack 1: flip a bit in a tree correction word on share 1 to corrupt multiple slots.
    let mut poisoned_tree = k1.clone();
    poisoned_tree.tree_cws[3].seed_cw[0] ^= 0x80;
    let mut s0 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
    let mut s1 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
    let (pi0, cw0) = k0.eval_and_prove_for_peer(0, s0.slots_mut()).unwrap();
    let (pi1, cw1) = poisoned_tree
        .eval_and_prove_for_peer(1, s1.slots_mut())
        .unwrap();
    assert!(
        pi0 != pi1 || cw0 != cw1,
        "tree CW poisoning must fail peer proof"
    );

    // Attack 2: forge identical CWs on both shares while desynchronizing root seed.
    let mut poisoned_root = k1.clone();
    poisoned_root.root_seed[5] ^= 0x01;
    let (pi0_b, cw0_b) = k0.eval_and_prove_for_peer(0, s0.slots_mut()).unwrap();
    let (pi1_b, cw1_b) = poisoned_root
        .eval_and_prove_for_peer(1, s1.slots_mut())
        .unwrap();
    assert_eq!(cw0_b, cw1_b);
    assert_ne!(pi0_b, pi1_b, "root seed tampering must fail leaf pi check");

    // Attack 3: tamper verify_cs on one share.
    let mut poisoned_cs = k1.clone();
    poisoned_cs.verify_cs[0] ^= 0xFF;
    let (pi0_c, cw0_c) = k0.eval_and_prove_for_peer(0, s0.slots_mut()).unwrap();
    let (pi1_c, cw1_c) = poisoned_cs
        .eval_and_prove_for_peer(1, s1.slots_mut())
        .unwrap();
    assert!(pi0_c != pi1_c && cw0_c != cw1_c);
}
