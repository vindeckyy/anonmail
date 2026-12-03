use anonmail_crypto::{
    locked_mem::LockedEpochSlab,
    pir::{eval_pir_batch, eval_pir_mask, recombine_pir, PirQueryPair},
    vdpf::VdpfKey,
    DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS, PURB_LEN,
};
use rand_core::{OsRng, RngCore};

#[test]
fn pir_exact_recovery_and_single_server_uniformity() {
    let mut slab = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
    let mut expected_7 = [0u8; PURB_LEN];
    let mut expected_900 = [0u8; PURB_LEN];
    OsRng.fill_bytes(&mut expected_7);
    OsRng.fill_bytes(&mut expected_900);

    let (a0, a1) = VdpfKey::generate_write(7, DEFAULT_DOMAIN_BITS, &expected_7).unwrap();
    let (b0, b1) = VdpfKey::generate_write(900, DEFAULT_DOMAIN_BITS, &expected_900).unwrap();

    let mut d0 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);
    let mut d1 = LockedEpochSlab::new(DEFAULT_NUM_SLOTS);

    // Populate 32 background PURB slots alongside target slots 7 and 900.
    for bg_slot in (100..132).step_by(1) {
        let mut bg = [0u8; PURB_LEN];
        OsRng.fill_bytes(&mut bg);
        let (k0, k1) = VdpfKey::generate_write(bg_slot, DEFAULT_DOMAIN_BITS, &bg).unwrap();
        k0.eval_and_prove(d0.slots_mut()).unwrap();
        k1.eval_and_prove(d1.slots_mut()).unwrap();
        slab.xor_in_slab(d0.slots()).unwrap();
        slab.xor_in_slab(d1.slots()).unwrap();
    }

    a0.eval_and_prove(d0.slots_mut()).unwrap();
    a1.eval_and_prove(d1.slots_mut()).unwrap();
    slab.xor_in_slab(d0.slots()).unwrap();
    slab.xor_in_slab(d1.slots()).unwrap();

    b0.eval_and_prove(d0.slots_mut()).unwrap();
    b1.eval_and_prove(d1.slots_mut()).unwrap();
    slab.xor_in_slab(d0.slots()).unwrap();
    slab.xor_in_slab(d1.slots()).unwrap();

    let (q0_a, q1_a) = PirQueryPair::generate(7, DEFAULT_NUM_SLOTS).unwrap();
    let (q0_b, q1_b) = PirQueryPair::generate(900, DEFAULT_NUM_SLOTS).unwrap();
    let (q0_c, q1_c) = PirQueryPair::generate_chaff(DEFAULT_NUM_SLOTS).unwrap();
    let (q0_d, q1_d) = PirQueryPair::generate_chaff(DEFAULT_NUM_SLOTS).unwrap();

    let r0_batch = eval_pir_batch(slab.slots(), &[q0_a, q0_b, q0_c, q0_d]).unwrap();
    let r1_batch = eval_pir_batch(slab.slots(), &[q1_a, q1_b, q1_c, q1_d]).unwrap();

    assert_eq!(recombine_pir(&r0_batch[0], &r1_batch[0]), expected_7);
    assert_eq!(recombine_pir(&r0_batch[1], &r1_batch[1]), expected_900);

    // Verify statistical Hamming weight uniformity of individual server PIR masks.
    let mut total_ones = 0usize;
    let trials = 64;
    for _ in 0..trials {
        let (m0, _) = PirQueryPair::generate(7, DEFAULT_NUM_SLOTS).unwrap();
        total_ones += m0.iter().map(|b| b.count_ones() as usize).sum::<usize>();
    }
    let avg_ones = (total_ones as f64) / (trials as f64);
    assert!(
        (480.0..=544.0).contains(&avg_ones),
        "single-server mask Hamming weight deviated from 512: {avg_ones}"
    );

    let single = eval_pir_mask(
        slab.slots(),
        &PirQueryPair::generate(7, DEFAULT_NUM_SLOTS).unwrap().0,
    )
    .unwrap();
    assert_ne!(
        single, expected_7,
        "single peer response must not reveal plaintext slot"
    );
}
