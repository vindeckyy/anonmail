use anonmail_crypto::{
    locked_mem::LockedEpochSlab,
    pir::{
        eval_pir_batch, eval_pir_mask, pir_req_frame_bytes, recombine_pir, PirMask, PirQueryPair,
        FIXED_PIR_BATCH_SIZE, MAX_PIR_SLOTS,
    },
    purb::{
        compute_chunk_dv_mac, compute_message_merkle_root, open_purb_chunk, plan_purb_chunks,
        seal_purb_chunk, ChunkAssembler, DecodedPurbChunk, CHUNK_ENTRY_OVERHEAD_BYTES,
        DEFAULT_MAX_PENDING_PER_SCOPE, FLAG_BURN_AFTER_READ, FLAG_PQ_RATCHET_CONTROL,
        MAX_CHUNKS_PER_MSG, PURB_CHUNK_CAPACITY,
    },
    vdpf::VdpfKey,
    CryptoError, DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS, MAX_DOMAIN_BITS, PURB_LEN,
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
        k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
        k1.eval_and_prove_for_peer(1, d1.slots_mut()).unwrap();
        slab.xor_in_slab(d0.slots()).unwrap();
        slab.xor_in_slab(d1.slots()).unwrap();
    }

    a0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
    a1.eval_and_prove_for_peer(1, d1.slots_mut()).unwrap();
    slab.xor_in_slab(d0.slots()).unwrap();
    slab.xor_in_slab(d1.slots()).unwrap();

    b0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
    b1.eval_and_prove_for_peer(1, d1.slots_mut()).unwrap();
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

    // Verify statistical Hamming weight uniformity of BOTH m0 and m1 individual server PIR masks.
    let mut total_ones_m0 = 0usize;
    let mut total_ones_m1 = 0usize;
    let trials = 64;
    for _ in 0..trials {
        let (m0, m1) = PirQueryPair::generate(7, DEFAULT_NUM_SLOTS).unwrap();
        total_ones_m0 += m0.iter().map(|b| b.count_ones() as usize).sum::<usize>();
        total_ones_m1 += m1.iter().map(|b| b.count_ones() as usize).sum::<usize>();
    }
    let avg_ones_m0 = (total_ones_m0 as f64) / (trials as f64);
    let avg_ones_m1 = (total_ones_m1 as f64) / (trials as f64);
    assert!(
        (480.0..=544.0).contains(&avg_ones_m0),
        "m0 mask Hamming weight deviated from 512: {avg_ones_m0}"
    );
    assert!(
        (480.0..=544.0).contains(&avg_ones_m1),
        "m1 mask Hamming weight deviated from 512: {avg_ones_m1}"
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

#[test]
fn pir_bounds_d3_to_d14_upper_cap_and_mask_security() {
    // Reject slot counts above MAX_PIR_SLOTS (blocks OOM on direct callers, PIRPURB-07).
    assert!(matches!(
        PirQueryPair::generate(0, MAX_PIR_SLOTS << 1),
        Err(CryptoError::InvalidPirMask)
    ));
    assert!(matches!(
        PirQueryPair::generate_chaff(1usize << 30),
        Err(CryptoError::InvalidPirMask)
    ));
    assert!(matches!(
        PirQueryPair::checked_mask_byte_len(4),
        Err(CryptoError::InvalidPirMask)
    ));
    assert!(matches!(
        PirQueryPair::checked_mask_byte_len(MAX_PIR_SLOTS << 1),
        Err(CryptoError::InvalidPirMask)
    ));
    assert_eq!(PirQueryPair::mask_byte_len(4), 0);
    assert_eq!(PirQueryPair::mask_byte_len(MAX_PIR_SLOTS << 1), 0);

    // Exact recovery across boundary slots and all domain depths d = 3..=14.
    for d in [3u8, 4, 8, 10, 12, MAX_DOMAIN_BITS] {
        let num_slots = 1usize << d;
        assert_eq!(
            PirQueryPair::checked_mask_byte_len(num_slots).unwrap(),
            num_slots / 8
        );
        assert!(pir_req_frame_bytes(d).unwrap() >= 1024);

        // Out-of-bounds target_slot rejected.
        assert!(matches!(
            PirQueryPair::generate(num_slots, num_slots),
            Err(CryptoError::SlotOutOfBounds(s, n)) if s == num_slots && n == num_slots
        ));

        for &target in &[0usize, 1, num_slots / 2, num_slots - 1] {
            let (q0, q1) = PirQueryPair::generate(target, num_slots).unwrap();
            assert_eq!(q0.len(), num_slots / 8);
            assert_eq!(q1.len(), num_slots / 8);
            let mut diff_bits = 0usize;
            let mut flipped_slot = None;
            for idx in 0..num_slots {
                let b0 = (q0[idx / 8] >> (idx % 8)) & 1;
                let b1 = (q1[idx / 8] >> (idx % 8)) & 1;
                if b0 != b1 {
                    diff_bits += 1;
                    flipped_slot = Some(idx);
                }
            }
            assert_eq!(diff_bits, 1);
            assert_eq!(flipped_slot, Some(target));
        }
    }

    // End-to-end PIR recovery at minimum depth d = 3 (8 slots) and maximum depth d = 14 (16384 slots).
    for d in [3u8, MAX_DOMAIN_BITS] {
        let num_slots = 1usize << d;
        let mut slab = LockedEpochSlab::new(num_slots);
        let mut first = [0u8; PURB_LEN];
        let mut last = [0u8; PURB_LEN];
        OsRng.fill_bytes(&mut first);
        OsRng.fill_bytes(&mut last);
        slab.slots_mut()[0] = first;
        slab.slots_mut()[num_slots - 1] = last;

        let (q0_first, q1_first) = PirQueryPair::generate(0, num_slots).unwrap();
        let (q0_last, q1_last) = PirQueryPair::generate(num_slots - 1, num_slots).unwrap();
        let (q0_c1, q1_c1) = PirQueryPair::generate_chaff(num_slots).unwrap();
        let (q0_c2, q1_c2) = PirQueryPair::generate_chaff(num_slots).unwrap();

        let r0 = eval_pir_batch(slab.slots(), &[q0_first, q0_last, q0_c1, q0_c2]).unwrap();
        let r1 = eval_pir_batch(slab.slots(), &[q1_first, q1_last, q1_c1, q1_c2]).unwrap();
        assert_eq!(r0.len(), FIXED_PIR_BATCH_SIZE);
        assert_eq!(recombine_pir(&r0[0], &r1[0]), first);
        assert_eq!(recombine_pir(&r0[1], &r1[1]), last);
    }

    // PirMask redacts Debug and preserves exact postcard wire format of Vec<u8>.
    let (m0, _) = PirQueryPair::generate(3, 16).unwrap();
    let dbg = format!("{m0:?}");
    assert!(dbg.contains("[REDACTED]"));
    let mask_wire = postcard::to_stdvec(&m0).unwrap();
    let vec_wire = postcard::to_stdvec(&m0.as_slice().to_vec()).unwrap();
    assert_eq!(mask_wire, vec_wire);
    let roundtrip: PirMask = postcard::from_bytes(&mask_wire).unwrap();
    assert_eq!(roundtrip, m0);
}

#[test]
fn purb_assembler_scope_isolation_non_sliding_ttl_overhead_and_flag_validation() {
    // PIRPURB-03: single malicious contact cannot exhaust global 64-slot ChunkAssembler.
    let mut asm = ChunkAssembler::new();
    let make_chunk = |id_byte: u8, idx: u16, total: u16, flags: u8, body: &[u8]| {
        let msg_id = [id_byte; 16];
        DecodedPurbChunk {
            msg_id,
            chunk_idx: idx,
            total_chunks: total,
            flags,
            next_dh_pub: [0x11u8; 32],
            merkle_root: [0x22u8; 32],
            dv_mac: [0x33u8; 32],
            payload: body.to_vec(),
        }
    };

    for i in 0..DEFAULT_MAX_PENDING_PER_SCOPE {
        assert!(asm
            .push_chunk_scoped(1, 100 + i as u64, make_chunk(i as u8, 0, 1024, 0, b"a"))
            .unwrap()
            .is_none());
    }
    assert_eq!(
        asm.pending_messages_for_scope(1),
        DEFAULT_MAX_PENDING_PER_SCOPE
    );
    // Contact 1 is capped at DEFAULT_MAX_PENDING_PER_SCOPE (8).
    assert!(matches!(
        asm.push_chunk_scoped(1, 110, make_chunk(99, 0, 1024, 0, b"a")),
        Err(CryptoError::ResourceLimitExceeded)
    ));
    // Honest Contact 2 still completes multi-chunk assembly cleanly.
    let (honest_id, honest_root, slices) = plan_purb_chunks(
        &vec![0x5Au8; PURB_CHUNK_CAPACITY + 16],
        FLAG_BURN_AFTER_READ,
    )
    .unwrap();
    assert_eq!(slices.len(), 2);
    let c0 = DecodedPurbChunk {
        msg_id: honest_id,
        chunk_idx: 0,
        total_chunks: 2,
        flags: FLAG_BURN_AFTER_READ,
        next_dh_pub: [1u8; 32],
        merkle_root: honest_root,
        dv_mac: [0u8; 32],
        payload: slices[0].clone(),
    };
    let c1 = DecodedPurbChunk {
        msg_id: honest_id,
        chunk_idx: 1,
        total_chunks: 2,
        flags: FLAG_BURN_AFTER_READ,
        next_dh_pub: [1u8; 32],
        merkle_root: honest_root,
        dv_mac: [0u8; 32],
        payload: slices[1].clone(),
    };
    assert!(asm.push_chunk_scoped(2, 110, c0).unwrap().is_none());
    let done = asm.push_chunk_scoped(2, 111, c1).unwrap().unwrap();
    assert_eq!(done.payload.len(), PURB_CHUNK_CAPACITY + 16);
    assert_eq!(done.flags, FLAG_BURN_AFTER_READ);

    // Non-sliding TTL anchored to first_seen_epoch: sending refresh chunks cannot keep an entry alive.
    let mut ttl_asm = ChunkAssembler::with_scoped_limits(16, 65536, 4, 16384, 5);
    assert!(ttl_asm
        .push_chunk_scoped(7, 100, make_chunk(1, 0, 10, 0, b"c0"))
        .unwrap()
        .is_none());
    assert!(ttl_asm
        .push_chunk_scoped(7, 104, make_chunk(1, 1, 10, 0, b"c1"))
        .unwrap()
        .is_none());
    assert_eq!(ttl_asm.pending_messages(), 1);
    // At epoch 106 (106 - 100 = 6 > 5), entry expires despite chunk 1 arriving at epoch 104.
    assert_eq!(ttl_asm.evict_expired(106), 1);
    assert_eq!(ttl_asm.pending_messages(), 0);
    assert_eq!(ttl_asm.buffered_bytes(), 0);

    // PIRPURB-04: 0-byte chunks rejected when total_chunks > 1, and per-entry overhead counted.
    assert!(matches!(
        ttl_asm.push_chunk_scoped(7, 200, make_chunk(2, 0, 2, 0, b"")),
        Err(CryptoError::MalformedPurb)
    ));
    let mut tight_asm = ChunkAssembler::with_scoped_limits(16, 128, 4, 128, 10);
    assert!(tight_asm
        .push_chunk_scoped(7, 200, make_chunk(3, 0, 4, 0, b"x"))
        .unwrap()
        .is_none());
    assert_eq!(tight_asm.buffered_bytes(), 1 + CHUNK_ENTRY_OVERHEAD_BYTES);
    assert!(matches!(
        tight_asm.push_chunk_scoped(7, 200, make_chunk(3, 1, 4, 0, b"y")),
        Err(CryptoError::ResourceLimitExceeded)
    ));

    // PIRPURB-05: malformed chunk at elevated epoch must NOT evict existing honest pending messages.
    let mut evict_asm = ChunkAssembler::with_scoped_limits(8, 4096, 4, 2048, 10);
    assert!(evict_asm
        .push_chunk_scoped(1, 100, make_chunk(10, 0, 2, 0, b"honest"))
        .unwrap()
        .is_none());
    assert!(matches!(
        evict_asm.push_chunk_scoped(2, u64::MAX, make_chunk(11, 0, 0, 0, b"bad")),
        Err(CryptoError::MalformedPurb)
    ));
    assert_eq!(evict_asm.pending_messages(), 1);

    // PIRPURB-06: oversized payload rejected before allocation.
    let oversized = vec![0xAAu8; MAX_CHUNKS_PER_MSG * PURB_CHUNK_CAPACITY + 1];
    assert!(matches!(
        plan_purb_chunks(&oversized, 0),
        Err(CryptoError::MessageTooLarge)
    ));

    // PIRPURB-11: reserved and mutually exclusive PURB flags rejected everywhere.
    let pk = [0x41u8; 32];
    let dk = [0x42u8; 32];
    let dh = [0x43u8; 32];
    let id = [0x44u8; 16];
    let root = [0x45u8; 32];
    for bad_flags in [
        0x02u8,
        0x08,
        0x80,
        FLAG_BURN_AFTER_READ | FLAG_PQ_RATCHET_CONTROL,
    ] {
        assert!(matches!(
            plan_purb_chunks(b"hi", bad_flags),
            Err(CryptoError::MalformedPurb)
        ));
        assert!(matches!(
            compute_message_merkle_root(&id, bad_flags, &[b"hi".as_slice()]),
            Err(CryptoError::MalformedPurb)
        ));
        assert!(matches!(
            compute_chunk_dv_mac(&dk, 10, &id, 0, 1, bad_flags, &dh, &root, b"hi"),
            Err(CryptoError::MalformedPurb)
        ));
        assert!(matches!(
            seal_purb_chunk(&pk, &dk, 10, id, 0, 1, bad_flags, dh, root, b"hi"),
            Err(CryptoError::MalformedPurb)
        ));
    }

    // PIRPURB-08: open_purb_chunk rejects wrong dv_mac cleanly.
    let (vid, vroot, vslices) = plan_purb_chunks(b"secret body", 0).unwrap();
    let sealed = seal_purb_chunk(&pk, &dk, 42, vid, 0, 1, 0, dh, vroot, &vslices[0]).unwrap();
    let wrong_dk = [0x99u8; 32];
    assert!(matches!(
        open_purb_chunk(&sealed, &pk, &wrong_dk, 42),
        Err(CryptoError::InvalidMac)
    ));
}
