use anonmail_crypto::{
    locked_mem::LockedEpochSlab, vdpf::VdpfKey, DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS, PURB_LEN,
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
        let mut s0 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
        let mut s1 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);

        let (pi0, cw0) = k0.eval_and_prove(s0.slots_mut()).unwrap();
        let (pi1, cw1) = k1.eval_and_prove(s1.slots_mut()).unwrap();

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
    let (cpi0, ccw0) = c0.eval_and_prove(cs0.slots_mut()).unwrap();
    let (cpi1, ccw1) = c1.eval_and_prove(cs1.slots_mut()).unwrap();
    assert_eq!(cpi0, cpi1);
    assert_eq!(ccw0, ccw1);

    cs0.xor_in_slab(cs1.slots()).unwrap();
    for slot in cs0.slots() {
        assert_eq!(slot, &[0u8; PURB_LEN]);
    }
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
    let (pi0, cw0) = k0.eval_and_prove(s0.slots_mut()).unwrap();
    let (pi1, cw1) = poisoned_tree.eval_and_prove(s1.slots_mut()).unwrap();
    assert!(
        pi0 != pi1 || cw0 != cw1,
        "tree CW poisoning must fail peer proof"
    );

    // Attack 2: forge identical CWs on both shares while desynchronizing root seed.
    let mut poisoned_root = k1.clone();
    poisoned_root.root_seed[5] ^= 0x01;
    let (pi0_b, cw0_b) = k0.eval_and_prove(s0.slots_mut()).unwrap();
    let (pi1_b, cw1_b) = poisoned_root.eval_and_prove(s1.slots_mut()).unwrap();
    assert_eq!(cw0_b, cw1_b);
    assert_ne!(pi0_b, pi1_b, "root seed tampering must fail leaf pi check");

    // Attack 3: tamper verify_cs on one share.
    let mut poisoned_cs = k1.clone();
    poisoned_cs.verify_cs[0] ^= 0xFF;
    let (pi0_c, cw0_c) = k0.eval_and_prove(s0.slots_mut()).unwrap();
    let (pi1_c, cw1_c) = poisoned_cs.eval_and_prove(s1.slots_mut()).unwrap();
    assert!(pi0_c != pi1_c && cw0_c != cw1_c);
}
