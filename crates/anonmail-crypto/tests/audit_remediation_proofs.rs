use anonmail_crypto::{
    checked_x25519,
    locked_mem::LockedEpochSlab,
    pir::{eval_pir_batch, eval_pir_mask, pir_req_frame_bytes, PirQueryPair, FIXED_PIR_BATCH_SIZE},
    pq_ratchet::{
        contact_fingerprint_from_keys, derive_intro_slot_material, intro_replay_key,
        BilateralRatchet, PendingContactInvite, RecvCandidateKind, INTRO_BUCKET_SIZE,
        INVITE_PREFIX, MAX_SKIP_EPOCHS,
    },
    purb::{
        compute_chunk_dv_mac, compute_message_merkle_root, constant_time_eq_32,
        constant_time_eq_64, open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler,
        DecodedPurbChunk, CHUNK_ENTRY_OVERHEAD_BYTES, FLAG_BURN_AFTER_READ, MAX_CHUNKS_PER_MSG,
        PURB_CHUNK_CAPACITY, PURB_NONCE_LEN,
    },
    vdpf::{TreeCorrectionWord, VdpfKey, VDPF_VERIFY_CS_LEN},
    CryptoError, DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS, MAX_DOMAIN_BITS, PURB_LEN,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand_core::{OsRng, RngCore};
use std::collections::HashSet;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

#[test]
fn finding_01_poc_1a_1b_verify_cp01_vdpf_all_slot_and_subcube_poisoning_blocked() {
    let domain_bits = DEFAULT_DOMAIN_BITS;
    let num_slots = DEFAULT_NUM_SLOTS;
    let payload_cw = vec![0xA5u8; PURB_LEN];
    let shared_seed = [0x11u8; 16];

    // PoC-1A / VERIFY-CP01: O(1) all-slot wipeout using identical root_seed, verify_cs = 0, t_cw = (1, 1).
    let all_split_cws = vec![
        TreeCorrectionWord {
            seed_cw: [0u8; 16],
            t_cw_left: 1,
            t_cw_right: 1,
        };
        domain_bits as usize
    ];
    let k0_zero_cs = VdpfKey {
        domain_bits,
        salt: [0x22u8; 16],
        root_seed: shared_seed,
        root_t: 0,
        tree_cws: all_split_cws.clone(),
        payload_cw: payload_cw.clone(),
        verify_cs: [0u8; VDPF_VERIFY_CS_LEN],
    };
    let mut k1_zero_cs = k0_zero_cs.clone();
    k1_zero_cs.root_t = 1;

    let mut d0 = LockedEpochSlab::new(num_slots);
    let mut d1 = LockedEpochSlab::new(num_slots);
    assert!(matches!(
        k0_zero_cs.eval_and_prove(d0.slots_mut()),
        Err(CryptoError::MalformedVdpfKey)
    ));
    assert!(matches!(
        k1_zero_cs.eval_and_prove(d1.slots_mut()),
        Err(CryptoError::MalformedVdpfKey)
    ));
    assert!(matches!(
        k0_zero_cs.cw_digest(),
        Err(CryptoError::MalformedVdpfKey)
    ));

    // Bypass attempt: non-zero verify_cs with identical seeds still fails pi equality across >= 2 active leaves.
    let mut non_zero_cs = [0u8; VDPF_VERIFY_CS_LEN];
    non_zero_cs[0] = 0x42;
    let mut k0_nonzero_all = k0_zero_cs.clone();
    k0_nonzero_all.verify_cs = non_zero_cs;
    let mut k1_nonzero_all = k1_zero_cs.clone();
    k1_nonzero_all.verify_cs = non_zero_cs;
    let (pi0, cw0) = k0_nonzero_all.eval_and_prove(d0.slots_mut()).unwrap();
    let (pi1, cw1) = k1_nonzero_all.eval_and_prove(d1.slots_mut()).unwrap();
    assert_eq!(cw0, cw1);
    assert_ne!(
        pi0, pi1,
        "t_bit binding must force pi0 != pi1 on multi-slot poisoning"
    );

    // PoC-1B / VERIFY-CP01: 2-slot subcube [0, 1] and 512-slot subcube [0..512] with non-zero verify_cs.
    let mut two_slot_cws = vec![
        TreeCorrectionWord {
            seed_cw: [0u8; 16],
            t_cw_left: 1,
            t_cw_right: 0,
        };
        domain_bits as usize
    ];
    two_slot_cws[domain_bits as usize - 1].t_cw_right = 1;

    let mut half_slab_cws = all_split_cws;
    half_slab_cws[0].t_cw_right = 0;

    // Compute exact verify_cs cancelling leaf 0 on the shared-seed tree; leaf 1 still breaks pi0 == pi1.
    let sub_salt = [0x22u8; 16];
    let mut leaf0_seed = shared_seed;
    for level in 0..domain_bits as usize {
        let mut h = blake3::Hasher::new_derive_key("nmep-v1-bgi16-tree");
        h.update(&sub_salt);
        h.update(&[level as u8]);
        h.update(&0u64.to_le_bytes());
        h.update(&leaf0_seed);
        let mut buf = [0u8; 34];
        h.finalize_xof().fill(&mut buf);
        leaf0_seed.copy_from_slice(&buf[0..16]);
    }
    let leaf_tag_for = |idx: usize, t: u8, s: &[u8; 16]| {
        let mut h = blake3::Hasher::new_derive_key("nmep-v1-vdpf-leaf-v2");
        h.update(&sub_salt);
        h.update(&(idx as u64).to_le_bytes());
        h.update(&[t & 1]);
        h.update(s);
        let mut out = [0u8; VDPF_VERIFY_CS_LEN];
        h.finalize_xof().fill(&mut out);
        out
    };
    let lp0 = leaf_tag_for(0, 0, &leaf0_seed);
    let lp1 = leaf_tag_for(0, 1, &leaf0_seed);
    let mut leaf0_cancel_cs = [0u8; VDPF_VERIFY_CS_LEN];
    for i in 0..VDPF_VERIFY_CS_LEN {
        leaf0_cancel_cs[i] = lp0[i] ^ lp1[i];
    }

    for subcube_cws in [two_slot_cws, half_slab_cws] {
        let k0_sub = VdpfKey {
            domain_bits,
            salt: sub_salt,
            root_seed: shared_seed,
            root_t: 0,
            tree_cws: subcube_cws.clone(),
            payload_cw: payload_cw.clone(),
            verify_cs: leaf0_cancel_cs,
        };
        let mut k1_sub = k0_sub.clone();
        k1_sub.root_t = 1;
        let (sub_pi0, _) = k0_sub.eval_and_prove(d0.slots_mut()).unwrap();
        let (sub_pi1, _) = k1_sub.eval_and_prove(d1.slots_mut()).unwrap();
        assert_ne!(
            sub_pi0, sub_pi1,
            "subcube poisoning must fail leaf proof verification"
        );
    }

    // PoC-1B equal root_t check: peer 1 rejects root_t == 0 via eval_and_prove_for_peer.
    assert!(matches!(
        k0_nonzero_all.eval_and_prove_for_peer(1, d1.slots_mut()),
        Err(CryptoError::MalformedVdpfKey)
    ));
}

#[test]
fn finding_52_49_vdpf_validation_canonical_bits_512bit_cs_and_xor_in_slab_result() {
    let mut payload = [0u8; PURB_LEN];
    OsRng.fill_bytes(&mut payload);
    let (k0, k1) = VdpfKey::generate_write(19, DEFAULT_DOMAIN_BITS, &payload).unwrap();
    assert_eq!(k0.verify_cs.len(), 64);
    assert_eq!(k0.root_t, 0);
    assert_eq!(k1.root_t, 1);

    // Postcard roundtrip preserves 64-byte verify_cs cleanly.
    let wire = postcard::to_stdvec(&k0).unwrap();
    let decoded: VdpfKey = postcard::from_bytes(&wire).unwrap();
    assert_eq!(k0, decoded);
    assert!(constant_time_eq_64(&k0.verify_cs, &decoded.verify_cs));

    // Invalid domain_bits rejected in cw_digest before hashing.
    let mut bad_domain = k0.clone();
    bad_domain.domain_bits = 2;
    assert!(matches!(
        bad_domain.cw_digest(),
        Err(CryptoError::InvalidDomainBits(2))
    ));
    bad_domain.domain_bits = MAX_DOMAIN_BITS + 1;
    assert!(matches!(
        bad_domain.cw_digest(),
        Err(CryptoError::InvalidDomainBits(_))
    ));

    // Non-canonical control bits (> 1) rejected instead of silently masked with & 1.
    let mut bad_root_t = k0.clone();
    bad_root_t.root_t = 2;
    assert!(matches!(
        bad_root_t.cw_digest(),
        Err(CryptoError::MalformedVdpfKey)
    ));
    let mut bad_cw_left = k0.clone();
    bad_cw_left.tree_cws[0].t_cw_left = 3;
    assert!(matches!(
        bad_cw_left.cw_digest(),
        Err(CryptoError::MalformedVdpfKey)
    ));
    let mut bad_cw_right = k0.clone();
    bad_cw_right.tree_cws[0].t_cw_right = 2;
    assert!(matches!(
        bad_cw_right.cw_digest(),
        Err(CryptoError::MalformedVdpfKey)
    ));

    // xor_in_slab returns Err rather than panicking on length mismatch.
    let mut slab_a = LockedEpochSlab::new(8);
    let slab_b = LockedEpochSlab::new(16);
    assert!(matches!(
        slab_a.xor_in_slab(slab_b.slots()),
        Err(CryptoError::SlabLengthMismatch {
            expected: 8,
            actual: 16
        })
    ));
}

#[test]
fn finding_33_16_pir_validation_fixed_batch_and_dynamic_frame_scaling_d3_to_d14() {
    // Reject non-power-of-two and < 8 slot counts.
    assert!(matches!(
        PirQueryPair::generate(0, 4),
        Err(CryptoError::InvalidPirMask)
    ));
    assert!(matches!(
        PirQueryPair::generate(0, 12),
        Err(CryptoError::InvalidPirMask)
    ));
    assert!(matches!(
        PirQueryPair::generate_chaff(24),
        Err(CryptoError::InvalidPirMask)
    ));

    // eval_pir_mask rejects non-power-of-two slabs and mismatched mask lengths.
    let non_pow2_slab = vec![[0u8; PURB_LEN]; 10];
    assert!(matches!(
        eval_pir_mask(&non_pow2_slab, &[0u8; 2]),
        Err(CryptoError::InvalidPirMask)
    ));
    let valid_slab = LockedEpochSlab::new(16);
    assert!(matches!(
        eval_pir_mask(valid_slab.slots(), &[0u8; 1]),
        Err(CryptoError::InvalidPirMask)
    ));

    // eval_pir_batch enforces FIXED_PIR_BATCH_SIZE strictly (blocks unbounded batch OOM).
    let (m0, _) = PirQueryPair::generate(3, 16).unwrap();
    assert!(matches!(
        eval_pir_batch(valid_slab.slots(), std::slice::from_ref(&m0)),
        Err(CryptoError::InvalidPirMask)
    ));
    let five_masks = vec![m0.clone(); FIXED_PIR_BATCH_SIZE + 1];
    assert!(matches!(
        eval_pir_batch(valid_slab.slots(), &five_masks),
        Err(CryptoError::InvalidPirMask)
    ));
    let four_masks = vec![m0; FIXED_PIR_BATCH_SIZE];
    assert_eq!(
        eval_pir_batch(valid_slab.slots(), &four_masks)
            .unwrap()
            .len(),
        4
    );

    // Dynamic PIR frame size covers d = 3..=14 and rejects invalid domain_bits.
    assert!(matches!(
        pir_req_frame_bytes(2),
        Err(CryptoError::InvalidDomainBits(2))
    ));
    assert!(matches!(
        pir_req_frame_bytes(15),
        Err(CryptoError::InvalidDomainBits(15))
    ));
    for d in 3..=MAX_DOMAIN_BITS {
        let frame = pir_req_frame_bytes(d).unwrap();
        let num_slots = 1usize << d;
        let mask_len = num_slots / 8;
        let payload_need = FIXED_PIR_BATCH_SIZE * mask_len + 64;
        assert!(
            frame >= payload_need && frame >= 1024 && frame.is_multiple_of(256),
            "domain_bits={d} frame={frame} must cover payload_need={payload_need}"
        );
    }
    assert_eq!(pir_req_frame_bytes(10).unwrap(), 1024);
    assert!(pir_req_frame_bytes(11).unwrap() > 1024);
    assert!(pir_req_frame_bytes(14).unwrap() >= 8448);
}

#[test]
fn finding_32_poc_4a_verify_cp03_purb_framed_commitment_flags_validation_and_aad() {
    let msg_id = [0x33u8; 16];

    // PoC-4A / VERIFY-CP03: 3 distinct chunk splits of "ABCD" must never collide.
    let root_ab_cd = compute_message_merkle_root(&msg_id, 0, &[b"AB".as_slice(), b"CD"]).unwrap();
    let root_abc_d = compute_message_merkle_root(&msg_id, 0, &[b"ABC".as_slice(), b"D"]).unwrap();
    let root_empty_abcd =
        compute_message_merkle_root(&msg_id, 0, &[b"".as_slice(), b"ABCD"]).unwrap();
    assert_ne!(root_ab_cd, root_abc_d);
    assert_ne!(root_ab_cd, root_empty_abcd);
    assert_ne!(root_abc_d, root_empty_abcd);

    // Flags are bound into the commitment itself.
    let root_burn =
        compute_message_merkle_root(&msg_id, FLAG_BURN_AFTER_READ, &[b"AB".as_slice(), b"CD"])
            .unwrap();
    assert_ne!(root_ab_cd, root_burn);

    // Epoch is bound into XChaCha20-Poly1305 AEAD AAD and dv_mac while keeping 4096B wire size.
    let purb_key = [0x21u8; 32];
    let dv_key = [0x22u8; 32];
    let next_dh = [0x23u8; 32];
    let (p_id, p_root, p_slices) = plan_purb_chunks(b"hello world", FLAG_BURN_AFTER_READ).unwrap();
    let sealed = seal_purb_chunk(
        &purb_key,
        &dv_key,
        500,
        p_id,
        0,
        1,
        FLAG_BURN_AFTER_READ,
        next_dh,
        p_root,
        &p_slices[0],
    )
    .unwrap();
    assert_eq!(sealed.len(), PURB_LEN);
    assert!(open_purb_chunk(&sealed, &purb_key, &dv_key, 500).is_ok());
    assert!(matches!(
        open_purb_chunk(&sealed, &purb_key, &dv_key, 501),
        Err(CryptoError::AeadFailed)
    ));

    // Reject total_chunks > MAX_CHUNKS_PER_MSG (e.g., 2000 or 65535) in seal_purb_chunk.
    assert!(matches!(
        seal_purb_chunk(&purb_key, &dv_key, 500, p_id, 0, 2000, 0, next_dh, p_root, b"x"),
        Err(CryptoError::MessageTooLarge)
    ));
    assert!(matches!(
        seal_purb_chunk(&purb_key, &dv_key, 500, p_id, 0, 65535, 0, next_dh, p_root, b"x"),
        Err(CryptoError::MessageTooLarge)
    ));

    // Reject oversized payload without u16 truncation in compute_chunk_dv_mac.
    let huge_payload = vec![0x55u8; 65536];
    assert!(matches!(
        compute_chunk_dv_mac(
            &dv_key,
            500,
            &p_id,
            0,
            1,
            0,
            &next_dh,
            &p_root,
            &huge_payload
        ),
        Err(CryptoError::MalformedPurb)
    ));

    // PoC-4A / VERIFY-CP03: out-of-order FLAG_BURN_AFTER_READ stripping, total_chunks=0, idx=99, duplicate idx.
    let mut asm = ChunkAssembler::new();
    let zero_total = DecodedPurbChunk {
        msg_id: [0x99u8; 16],
        chunk_idx: 0,
        total_chunks: 0,
        flags: 0,
        next_dh_pub: next_dh,
        merkle_root: [0u8; 32],
        dv_mac: [0u8; 32],
        payload: b"bad".to_vec(),
    };
    assert!(matches!(
        asm.push_chunk(100, zero_total),
        Err(CryptoError::MalformedPurb)
    ));
    assert_eq!(
        asm.pending_messages(),
        0,
        "total_chunks=0 must never leak pending entry"
    );

    // Push honest chunk 0 with FLAG_BURN_AFTER_READ.
    let honest_root = compute_message_merkle_root(
        &msg_id,
        FLAG_BURN_AFTER_READ,
        &[b"part0".as_slice(), b"part1"],
    )
    .unwrap();
    let chunk0 = DecodedPurbChunk {
        msg_id,
        chunk_idx: 0,
        total_chunks: 2,
        flags: FLAG_BURN_AFTER_READ,
        next_dh_pub: next_dh,
        merkle_root: honest_root,
        dv_mac: [0u8; 32],
        payload: b"part0".to_vec(),
    };
    assert!(asm.push_chunk(100, chunk0.clone()).unwrap().is_none());

    // Malformed idx=99 must be rejected WITHOUT evicting honest chunk 0.
    let mut bad_idx = chunk0.clone();
    bad_idx.chunk_idx = 99;
    bad_idx.payload = b"bad".to_vec();
    assert!(matches!(
        asm.push_chunk(101, bad_idx),
        Err(CryptoError::MalformedPurb)
    ));
    assert_eq!(asm.pending_messages(), 1);

    // Stripped flags on chunk 1 must be rejected WITHOUT evicting honest chunk 0.
    let mut stripped_flag_chunk1 = chunk0.clone();
    stripped_flag_chunk1.chunk_idx = 1;
    stripped_flag_chunk1.flags = 0;
    stripped_flag_chunk1.payload = b"part1".to_vec();
    assert!(matches!(
        asm.push_chunk(101, stripped_flag_chunk1),
        Err(CryptoError::MalformedPurb)
    ));
    assert_eq!(asm.pending_messages(), 1);

    // Duplicate chunk 0 must be rejected WITHOUT overwriting honest chunk 0.
    let mut dup_chunk0 = chunk0.clone();
    dup_chunk0.chunk_idx = 0;
    dup_chunk0.payload = b"EVIL0".to_vec();
    assert!(matches!(
        asm.push_chunk(101, dup_chunk0),
        Err(CryptoError::MalformedPurb)
    ));

    // Corrupted final chunk 1 failing commitment must be rejected WITHOUT evicting honest chunk 0.
    let mut corrupt_chunk1 = chunk0.clone();
    corrupt_chunk1.chunk_idx = 1;
    corrupt_chunk1.payload = b"WRONG".to_vec();
    assert!(matches!(
        asm.push_chunk(101, corrupt_chunk1),
        Err(CryptoError::MalformedPurb)
    ));
    assert_eq!(asm.pending_messages(), 1);

    // Now deliver honest chunk 1: assembly succeeds with original chunk 0 and FLAG_BURN_AFTER_READ intact.
    let mut honest_chunk1 = chunk0;
    honest_chunk1.chunk_idx = 1;
    honest_chunk1.payload = b"part1".to_vec();
    let assembled = asm.push_chunk(102, honest_chunk1).unwrap().unwrap();
    assert_eq!(assembled.payload, b"part0part1");
    assert_eq!(assembled.flags, FLAG_BURN_AFTER_READ);
    assert_eq!(asm.pending_messages(), 0);
    assert_eq!(asm.buffered_bytes(), 0);
}

#[test]
fn finding_17_chunk_assembler_bounds_ttl_scoping_and_no_honest_eviction() {
    let mut asm = ChunkAssembler::with_limits(2, 1024, 10);

    let make_partial = |id_byte: u8, payload_len: usize| {
        let msg_id = [id_byte; 16];
        let p0 = vec![id_byte; payload_len];
        let root = compute_message_merkle_root(&msg_id, 0, &[p0.as_slice(), b"tail"]).unwrap();
        DecodedPurbChunk {
            msg_id,
            chunk_idx: 0,
            total_chunks: 2,
            flags: 0,
            next_dh_pub: [1u8; 32],
            merkle_root: root,
            dv_mac: [0u8; 32],
            payload: p0,
        }
    };

    assert!(asm
        .push_chunk_scoped(1, 100, make_partial(1, 400))
        .unwrap()
        .is_none());
    assert!(asm
        .push_chunk_scoped(2, 100, make_partial(2, 400))
        .unwrap()
        .is_none());
    assert_eq!(asm.pending_messages(), 2);
    assert_eq!(asm.buffered_bytes(), 800 + 2 * CHUNK_ENTRY_OVERHEAD_BYTES);

    // Exceeds max_pending_messages (2).
    assert!(matches!(
        asm.push_chunk_scoped(3, 100, make_partial(3, 100)),
        Err(CryptoError::ResourceLimitExceeded)
    ));

    // Byte cap enforcement on a 3-chunk message exceeding 1024 total bytes.
    let mut asm_bytes = ChunkAssembler::with_limits(10, 500, 10);
    assert!(asm_bytes
        .push_chunk_scoped(1, 100, make_partial(10, 300))
        .unwrap()
        .is_none());
    assert!(matches!(
        asm_bytes.push_chunk_scoped(1, 100, make_partial(11, 300)),
        Err(CryptoError::ResourceLimitExceeded)
    ));

    // TTL eviction clears stale incomplete entries when epoch advances past ttl_epochs.
    assert_eq!(asm.evict_expired(111), 2);
    assert_eq!(asm.pending_messages(), 0);
    assert_eq!(asm.buffered_bytes(), 0);

    // Per-contact scoping isolates identical msg_id across distinct contacts.
    let shared_id = [0x77u8; 16];
    let root_a = compute_message_merkle_root(&shared_id, 0, &[b"A0".as_slice(), b"A1"]).unwrap();
    let root_b = compute_message_merkle_root(&shared_id, 0, &[b"B0".as_slice(), b"B1"]).unwrap();
    let mk = |idx: u16, root: [u8; 32], body: &[u8]| DecodedPurbChunk {
        msg_id: shared_id,
        chunk_idx: idx,
        total_chunks: 2,
        flags: 0,
        next_dh_pub: [1u8; 32],
        merkle_root: root,
        dv_mac: [0u8; 32],
        payload: body.to_vec(),
    };
    assert!(asm
        .push_chunk_scoped(10, 200, mk(0, root_a, b"A0"))
        .unwrap()
        .is_none());
    assert!(asm
        .push_chunk_scoped(20, 200, mk(0, root_b, b"B0"))
        .unwrap()
        .is_none());
    let done_a = asm
        .push_chunk_scoped(10, 201, mk(1, root_a, b"A1"))
        .unwrap()
        .unwrap();
    let done_b = asm
        .push_chunk_scoped(20, 201, mk(1, root_b, b"B1"))
        .unwrap()
        .unwrap();
    assert_eq!(done_a.payload, b"A0A1");
    assert_eq!(done_b.payload, b"B0B1");
    assert_eq!(MAX_CHUNKS_PER_MSG, 1024);
    assert_eq!(PURB_CHUNK_CAPACITY, 3936);
}

#[test]
fn finding_30_locked_epoch_slab_mmap_alignment_disjoint_pages_strict_and_redacted_debug() {
    let page = LockedEpochSlab::page_size();
    assert!(page >= 4096 && page.is_power_of_two());

    for &slots in &[1usize, 3, 8, 16, 64, 1024] {
        let slab = LockedEpochSlab::new(slots);
        assert!(
            slab.is_page_aligned(),
            "slab of {slots} slots must be page-aligned (page={page})"
        );
        assert_eq!((slab.as_ptr() as usize) % page, 0);
        assert_eq!(slab.slots().len(), slots);
    }

    // Two small 1-slot slabs must occupy distinct OS pages so munlock on one cannot unpin the other.
    let s_a = LockedEpochSlab::new(1);
    let s_b = LockedEpochSlab::new(1);
    assert_ne!(
        (s_a.as_ptr() as usize) / page,
        (s_b.as_ptr() as usize) / page,
        "anonymous mmap slabs must never share OS pages"
    );

    // Redacted Debug must never expose slab contents.
    let mut secret_slab = LockedEpochSlab::new(8);
    secret_slab.slots_mut()[0][0..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let dbg = format!("{secret_slab:?}");
    assert!(
        !dbg.contains("222"),
        "Debug must not dump raw slab bytes: {dbg}"
    );
    assert!(dbg.contains("LockedEpochSlab"));

    // new_strict succeeds when OS allows mlock (or fails closed with MemoryLockFailed).
    match LockedEpochSlab::new_strict(8) {
        Ok(strict) => {
            assert!(strict.is_mlocked());
            assert!(strict.is_page_aligned());
        }
        Err(CryptoError::MemoryLockFailed) => {}
        Err(other) => panic!("unexpected error from new_strict: {other}"),
    }
}

#[test]
fn finding_05_10_poc_3a_verify_rat_05_intro_confidentiality_tamper_epoch_and_auth_token() {
    let (pending, uri) =
        PendingContactInvite::generate_public_beacon(vec!["127.0.0.1:7100".to_string()], None)
            .unwrap();
    let bundle = PendingContactInvite::parse_invite_uri(&uri).unwrap();
    let slot_epoch = 5000u64;

    let accepted = BilateralRatchet::accept_invite_with_alias(
        &uri,
        slot_epoch,
        DEFAULT_NUM_SLOTS,
        "honest-bob",
    )
    .unwrap();

    // PoC-3A part 1: public intro_seed holder cannot read sender_alias from the wire Intro PURB.
    assert!(
        !accepted
            .intro_purb
            .windows(b"honest-bob".len())
            .any(|w| w == b"honest-bob"),
        "sender_alias must never appear in cleartext"
    );
    let public_intro_mat =
        derive_intro_slot_material(&bundle.intro_seed, slot_epoch, DEFAULT_NUM_SLOTS).unwrap();

    // PoC-3A part 2: tampering any byte of inner ciphertext or outer header fails authentication.
    let mut tampered_inner = accepted.intro_purb;
    tampered_inner[PURB_LEN - 32] ^= 0x01;
    assert!(matches!(
        pending.complete_from_intro_purb_with_alias(&tampered_inner, slot_epoch, DEFAULT_NUM_SLOTS),
        Err(CryptoError::AeadFailed)
    ));

    // Replaying an Intro PURB into a different slot epoch fails cleanly (InvalidKey or AeadFailed).
    assert!(matches!(
        pending.complete_from_intro_purb_with_alias(
            &accepted.intro_purb,
            slot_epoch + 1,
            DEFAULT_NUM_SLOTS
        ),
        Err(CryptoError::InvalidKey | CryptoError::AeadFailed)
    ));

    // Even if an attacker holding public intro_seed re-masks the outer header for slot_epoch + 1,
    // inner AEAD fails because epoch is bound into both inner_key and inner_aad.
    let mut remasked = accepted.intro_purb;
    let next_intro_mat =
        derive_intro_slot_material(&bundle.intro_seed, slot_epoch + 1, DEFAULT_NUM_SLOTS).unwrap();
    let nonce = &accepted.intro_purb[0..PURB_NONCE_LEN];
    const OUTER_HDR_LEN: usize = 32 + fips203::ml_kem_768::CT_LEN;
    let mut old_ks = [0u8; OUTER_HDR_LEN];
    let mut h_old = blake3::Hasher::new_derive_key("nmep-v1-intro-outer-mask-v2");
    h_old.update(&public_intro_mat.outer_mask_key);
    h_old.update(nonce);
    h_old.finalize_xof().fill(&mut old_ks);
    let mut new_ks = [0u8; OUTER_HDR_LEN];
    let mut h_new = blake3::Hasher::new_derive_key("nmep-v1-intro-outer-mask-v2");
    h_new.update(&next_intro_mat.outer_mask_key);
    h_new.update(nonce);
    h_new.finalize_xof().fill(&mut new_ks);
    for i in 0..OUTER_HDR_LEN {
        remasked[PURB_NONCE_LEN + i] ^= old_ks[i] ^ new_ks[i];
    }
    assert!(matches!(
        pending.complete_from_intro_purb_with_alias(&remasked, slot_epoch + 1, DEFAULT_NUM_SLOTS),
        Err(CryptoError::AeadFailed)
    ));

    // Replay deduplication key is deterministic for the same intro.
    let rk1 = intro_replay_key(
        &accepted.intro_purb,
        &bundle.intro_seed,
        slot_epoch,
        DEFAULT_NUM_SLOTS,
    )
    .unwrap();
    let rk2 = intro_replay_key(
        &accepted.intro_purb,
        &bundle.intro_seed,
        slot_epoch,
        DEFAULT_NUM_SLOTS,
    )
    .unwrap();
    assert_eq!(rk1, rk2);

    // Honest completion succeeds with alias preserved.
    let (_alice, alias) = pending
        .complete_from_intro_purb_with_alias(&accepted.intro_purb, slot_epoch, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_eq!(alias.as_deref(), Some("honest-bob"));

    // VERIFY-RAT-05: manually forge an Intro PURB for slot_epoch=5000 with inner handshake_epoch=u64::MAX
    // or 0 using Bob's own Elligator2 ephemeral keys (valid inner AEAD) and verify Alice strictly rejects it.
    let forge_bad_epoch_intro = |claimed_epoch: u64| -> [u8; PURB_LEN] {
        use anonmail_crypto::elligator2;
        use chacha20poly1305::{
            aead::{AeadInPlace, KeyInit},
            XChaCha20Poly1305, XNonce,
        };
        use fips203::ml_kem_768;
        use fips203::traits::{Encaps, SerDes};

        let ek_arr: [u8; ml_kem_768::EK_LEN] = bundle.ml_kem_ek.as_slice().try_into().unwrap();
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).unwrap();
        let ek_hash = *blake3::hash(&ek_arr).as_bytes();
        let (pq_ss_obj, pq_ct_obj) = ek.try_encaps().unwrap();
        let pq_ss = pq_ss_obj.into_bytes();
        let pq_ct: [u8; ml_kem_768::CT_LEN] = pq_ct_obj.into_bytes();
        let ct_hash = *blake3::hash(&pq_ct).as_bytes();

        let (bob_sec_bytes, bob_pub, bob_rep) =
            elligator2::generate_keypair_avoiding(Some(&bundle.x25519_pub)).unwrap();
        let bob_sec = X25519Secret::from(*bob_sec_bytes);
        let dh_ss = checked_x25519(&bob_sec, &bundle.x25519_pub).unwrap();

        let mut next_sec = [0u8; 32];
        OsRng.fill_bytes(&mut next_sec);
        let next_pub = X25519Public::from(&X25519Secret::from(next_sec)).to_bytes();

        let mut hk = blake3::Hasher::new_derive_key("nmep-v1-intro-inner-key-v2");
        hk.update(&pq_ss);
        hk.update(&*dh_ss);
        hk.update(&bundle.x25519_pub);
        hk.update(&bob_pub);
        hk.update(&bob_rep);
        hk.update(&ek_hash);
        hk.update(&ct_hash);
        hk.update(&bundle.intro_seed);
        hk.update(&[0u8; 10]); // expires_epoch=None, requires_auth=false
        hk.update(&slot_epoch.to_le_bytes());
        let inner_key = *hk.finalize().as_bytes();

        let mut ha = blake3::Hasher::new_derive_key("nmep-v1-intro-inner-aad-v2");
        ha.update(&bundle.x25519_pub);
        ha.update(&bob_pub);
        ha.update(&bob_rep);
        ha.update(&ek_hash);
        ha.update(&ct_hash);
        ha.update(&bundle.intro_seed);
        ha.update(&[0u8; 10]); // expires_epoch=None, requires_auth=false
        ha.update(&slot_epoch.to_le_bytes());
        let inner_aad = *ha.finalize().as_bytes();

        const OUTER_HDR: usize = 32 + ml_kem_768::CT_LEN;
        const INNER_PT_LEN: usize = PURB_LEN - PURB_NONCE_LEN - OUTER_HDR - 16;
        let mut inner_plain = [0u8; INNER_PT_LEN];
        inner_plain[0] = 0xA2;
        inner_plain[1..9].copy_from_slice(&claimed_epoch.to_le_bytes());
        inner_plain[9..41].copy_from_slice(&next_pub);
        inner_plain[73] = 0;

        let mut nonce = [0u8; PURB_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&inner_key).into());
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &inner_aad, &mut inner_plain)
            .unwrap();

        let intro_mat =
            derive_intro_slot_material(&bundle.intro_seed, slot_epoch, DEFAULT_NUM_SLOTS).unwrap();
        let mut h_mask = blake3::Hasher::new_derive_key("nmep-v1-intro-outer-mask-v2");
        h_mask.update(&intro_mat.outer_mask_key);
        h_mask.update(&nonce);
        let mut ks = [0u8; OUTER_HDR];
        h_mask.finalize_xof().fill(&mut ks);

        let mut hdr = [0u8; OUTER_HDR];
        hdr[0..32].copy_from_slice(&bob_rep);
        hdr[32..OUTER_HDR].copy_from_slice(&pq_ct);
        for (b, k) in hdr.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }

        let mut purb = [0u8; PURB_LEN];
        purb[0..PURB_NONCE_LEN].copy_from_slice(&nonce);
        purb[PURB_NONCE_LEN..PURB_NONCE_LEN + OUTER_HDR].copy_from_slice(&hdr);
        let off = PURB_NONCE_LEN + OUTER_HDR;
        purb[off..off + INNER_PT_LEN].copy_from_slice(&inner_plain);
        purb[off + INNER_PT_LEN..].copy_from_slice(tag.as_slice());
        purb
    };

    for bad_ep in [0u64, u64::MAX, slot_epoch - 1, slot_epoch + 1] {
        let bad_purb = forge_bad_epoch_intro(bad_ep);
        assert!(matches!(
            pending.complete_from_intro_purb_with_alias(&bad_purb, slot_epoch, DEFAULT_NUM_SLOTS),
            Err(CryptoError::MalformedPurb)
        ));
    }

    // FINDING-10: private one-time invite_auth_token prevents URI-interception first-writer hijacking.
    let (auth_pending, auth_uri, auth_token) = PendingContactInvite::generate_authenticated(
        vec!["127.0.0.1:7100".to_string()],
        Some(slot_epoch + 100),
    )
    .unwrap();
    assert!(auth_pending.requires_auth_token());

    // Attacker who stole auth_uri without auth_token is rejected immediately on accept_invite.
    assert!(matches!(
        BilateralRatchet::accept_invite(&auth_uri, slot_epoch, DEFAULT_NUM_SLOTS),
        Err(CryptoError::InvalidMac)
    ));

    // Wrong token is rejected.
    let wrong_token = [0xEEu8; 32];
    let wrong_intro = BilateralRatchet::accept_invite_with_options(
        &auth_uri,
        slot_epoch,
        DEFAULT_NUM_SLOTS,
        "mallory",
        Some(&wrong_token),
    )
    .unwrap();
    assert!(matches!(
        auth_pending.complete_from_intro_purb(
            &wrong_intro.intro_purb,
            slot_epoch,
            DEFAULT_NUM_SLOTS
        ),
        Err(CryptoError::InvalidMac)
    ));

    // Honest Bob with the out-of-band auth_token succeeds.
    let honest_intro = BilateralRatchet::accept_invite_with_options(
        &auth_uri,
        slot_epoch,
        DEFAULT_NUM_SLOTS,
        "bob",
        Some(&auth_token),
    )
    .unwrap();
    let (alice_auth, alias_auth) = auth_pending
        .complete_from_intro_purb_with_alias(
            &honest_intro.intro_purb,
            slot_epoch,
            DEFAULT_NUM_SLOTS,
        )
        .unwrap();
    assert_eq!(alias_auth.as_deref(), Some("bob"));
    assert_eq!(
        alice_auth.safety_number(),
        honest_intro.ratchet.safety_number()
    );
}

#[test]
fn finding_06_poc_3b_verify_rat_02a_02b_checked_x25519_transcript_binding_and_uks_blocked() {
    let mut sec_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut sec_bytes);
    let my_sec = X25519Secret::from(sec_bytes);
    let my_pub = X25519Public::from(&my_sec).to_bytes();

    // All canonical and non-canonical low-order points, >= p encodings, MSB-set, and reflection fail.
    let mut bad_points: Vec<[u8; 32]> = vec![
        [0u8; 32],
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        // p - 1 (order-2 point)
        {
            let mut p = [0xffu8; 32];
            p[0] = 0xec;
            p[31] = 0x7f;
            p
        },
        // p = 2^255 - 19 (non-canonical 0)
        {
            let mut p = [0xffu8; 32];
            p[0] = 0xed;
            p[31] = 0x7f;
            p
        },
        // p + 1 (non-canonical 1)
        {
            let mut p = [0xffu8; 32];
            p[0] = 0xee;
            p[31] = 0x7f;
            p
        },
        // Reflection (peer == my_pub)
        my_pub,
    ];
    // Valid peer pubkey with bit 255 flipped.
    let mut peer_sec_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut peer_sec_bytes);
    let valid_peer_pub = X25519Public::from(&X25519Secret::from(peer_sec_bytes)).to_bytes();
    let mut msb_flipped = valid_peer_pub;
    msb_flipped[31] ^= 0x80;
    bad_points.push(msb_flipped);

    for bad in &bad_points {
        assert!(
            matches!(checked_x25519(&my_sec, bad), Err(CryptoError::InvalidKey)),
            "checked_x25519 must reject bad/low-order/non-canonical/reflected key"
        );
    }
    assert!(checked_x25519(&my_sec, &valid_peer_pub).is_ok());

    // VERIFY-RAT-02a: flipping bit 255 (or bit 254) of the Elligator2 representative inside an Intro PURB is rejected.
    let (pending, uri) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let bundle = PendingContactInvite::parse_invite_uri(&uri).unwrap();
    let accepted = BilateralRatchet::accept_invite(&uri, 100, DEFAULT_NUM_SLOTS).unwrap();
    let mut flipped_purb = accepted.intro_purb;
    // Flip bit 255 directly in the masked outer header (XOR mask commutes with bit flip).
    flipped_purb[PURB_NONCE_LEN + 31] ^= 0x80;
    assert!(matches!(
        pending.complete_from_intro_purb(&flipped_purb, 100, DEFAULT_NUM_SLOTS),
        Err(CryptoError::AeadFailed | CryptoError::InvalidKey)
    ));
    let mut flipped_bit254 = accepted.intro_purb;
    flipped_bit254[PURB_NONCE_LEN + 31] ^= 0x40;
    assert!(matches!(
        pending.complete_from_intro_purb(&flipped_bit254, 100, DEFAULT_NUM_SLOTS),
        Err(CryptoError::AeadFailed | CryptoError::InvalidKey)
    ));

    // VERIFY-RAT-02b / PoC-3B: UKS downgrade replacing invite URI x25519_pub with [0; 32] is rejected.
    let mut downgraded_bundle = bundle;
    downgraded_bundle.x25519_pub = [0u8; 32];
    let downgraded_uri = format!(
        "{INVITE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(postcard::to_stdvec(&downgraded_bundle).unwrap())
    );
    assert!(matches!(
        PendingContactInvite::parse_invite_uri(&downgraded_uri),
        Err(CryptoError::InvalidInviteUri)
    ));
    assert!(matches!(
        BilateralRatchet::accept_invite(&downgraded_uri, 100, DEFAULT_NUM_SLOTS),
        Err(CryptoError::InvalidInviteUri)
    ));

    // PoC-3B / VERIFY-RAT-02b: mark_recv_consumed rejects non-zero order-8 point [1, 0..0] without mutating peer_dh_pub.
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let orig_peer = bob.peer_dh_pub();
    let _send = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();
    let mut order8 = [0u8; 32];
    order8[0] = 1;
    assert!(matches!(
        bob.mark_recv_consumed(101, false, Some(order8)),
        Err(CryptoError::InvalidKey)
    ));
    assert_eq!(bob.peer_dh_pub(), orig_peer);
    // Also rejects self-reflection (bob.my_dh_pub()).
    assert!(matches!(
        bob.mark_recv_consumed(101, false, Some(bob.my_dh_pub())),
        Err(CryptoError::InvalidKey)
    ));
    assert_eq!(bob.peer_dh_pub(), orig_peer);
}

#[test]
fn finding_08_verify_rat_03a_consumed_epoch_irreversible_forward_secrecy() {
    let (pending, uri) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let accepted = BilateralRatchet::accept_invite(&uri, 100, DEFAULT_NUM_SLOTS).unwrap();
    let mut bob = accepted.ratchet;
    let mut alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, 100, DEFAULT_NUM_SLOTS)
        .unwrap();

    // Alice sends epoch 101 staging A1; Bob consumes and replies at epoch 103.
    let a1 = alice.ensure_staged_dh_pub();
    let a_send = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();
    let (id1, root1, s1) = plan_purb_chunks(b"hello", 0).unwrap();
    let p1 = seal_purb_chunk(
        &a_send.purb_key,
        &a_send.dv_mac_key,
        101,
        id1,
        0,
        1,
        0,
        a1,
        root1,
        &s1[0],
    )
    .unwrap();
    let bob_cands = bob
        .peek_recv_for_epoch(101, 101, DEFAULT_NUM_SLOTS)
        .unwrap();
    let dec1 = open_purb_chunk(&p1, &bob_cands[0].purb_key, &bob_cands[0].dv_mac_key, 101).unwrap();
    bob.mark_recv_consumed(101, false, Some(dec1.next_dh_pub))
        .unwrap();

    let b1 = bob.ensure_staged_dh_pub();
    let b_send = bob.derive_send_for_epoch(103, DEFAULT_NUM_SLOTS).unwrap();
    let (id3, root3, s3) = plan_purb_chunks(b"Reply acknowledging rotated DH key", 0).unwrap();
    let reply_purb = seal_purb_chunk(
        &b_send.purb_key,
        &b_send.dv_mac_key,
        103,
        id3,
        0,
        1,
        0,
        b1,
        root3,
        &s3[0],
    )
    .unwrap();

    let alice_cands = alice
        .peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS)
        .unwrap();
    let (dec_reply, matched) = alice_cands
        .iter()
        .find_map(|c| {
            open_purb_chunk(&reply_purb, &c.purb_key, &c.dv_mac_key, 103)
                .ok()
                .map(|d| (d, c.clone()))
        })
        .unwrap();
    assert!(matched.used_staged_dh);
    alice
        .mark_recv_material_consumed(&matched, Some(dec_reply.next_dh_pub))
        .unwrap();

    // VERIFY-RAT-03a: dump Alice's full serialized ratchet state immediately after mark_recv_consumed(103).
    assert_eq!(alice.recv_min_epoch(), 104);
    let dumped_bytes = postcard::to_stdvec(&alice).unwrap();
    let seized_alice: BilateralRatchet = postcard::from_bytes(&dumped_bytes).unwrap();

    // Consumed epoch 103 is irreversibly gone from the GGM frontier and skipped store.
    assert!(matches!(
        seized_alice.peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(103))
    ));
    assert!(matches!(
        seized_alice.peek_recv_for_epoch(103, 130, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(103))
    ));
    // Sending side also erased epoch 101 on Alice.
    let mut seized_alice_mut = seized_alice;
    assert!(matches!(
        seized_alice_mut.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(101))
    ));
}

#[test]
fn finding_09_poc_3c_dh_slot_and_payload_pcs_hijack_blocked_and_pq_ratchet_pcs() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    // Snapshot both states at epoch 100 before rotations.
    let mut stale_alice = alice.clone();
    let mut stale_bob = bob.clone();

    let send_one =
        |sender: &mut BilateralRatchet, receiver: &mut BilateralRatchet, ep: u64, msg: &[u8]| {
            let next_dh = sender.ensure_staged_dh_pub();
            let mat = sender.derive_send_for_epoch(ep, DEFAULT_NUM_SLOTS).unwrap();
            let (id, root, slices) = plan_purb_chunks(msg, 0).unwrap();
            let purb = seal_purb_chunk(
                &mat.purb_key,
                &mat.dv_mac_key,
                ep,
                id,
                0,
                1,
                0,
                next_dh,
                root,
                &slices[0],
            )
            .unwrap();
            let cands = receiver
                .peek_recv_for_epoch(ep, ep, DEFAULT_NUM_SLOTS)
                .unwrap();
            let (dec, matched) = cands
                .iter()
                .find_map(|c| {
                    open_purb_chunk(&purb, &c.purb_key, &c.dv_mac_key, ep)
                        .ok()
                        .map(|d| (d, c.clone()))
                })
                .expect("receiver must decrypt");
            assert_eq!(dec.payload, msg);
            receiver
                .mark_recv_material_consumed(&matched, Some(dec.next_dh_pub))
                .unwrap();
            mat
        };

    // Perform 5 alternating DH rotations (epochs 101..=110).
    let mut ep = 101u64;
    for round in 0..5 {
        send_one(&mut alice, &mut bob, ep, format!("a2b-{round}").as_bytes());
        ep += 1;
        send_one(&mut bob, &mut alice, ep, format!("b2a-{round}").as_bytes());
        ep += 1;
    }

    // PoC-3C part 1: epoch 115 slots and keys MUST diverge from epoch-100 snapshot in BOTH directions.
    let real_a2b_115 = alice.derive_send_for_epoch(115, DEFAULT_NUM_SLOTS).unwrap();
    let stale_a2b_115 = stale_alice
        .derive_send_for_epoch(115, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_ne!(real_a2b_115.purb_key, stale_a2b_115.purb_key);
    assert_ne!(
        (real_a2b_115.slot_primary, real_a2b_115.slot_secondary),
        (stale_a2b_115.slot_primary, stale_a2b_115.slot_secondary),
        "A->B slot coordinates must heal after DH rotations"
    );

    let real_b2a_115 = bob.derive_send_for_epoch(115, DEFAULT_NUM_SLOTS).unwrap();
    let stale_b2a_115 = stale_bob
        .derive_send_for_epoch(115, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_ne!(real_b2a_115.purb_key, stale_b2a_115.purb_key);
    assert_ne!(
        (real_b2a_115.slot_primary, real_b2a_115.slot_secondary),
        (stale_b2a_115.slot_primary, stale_b2a_115.slot_secondary),
        "B->A slot coordinates must heal after DH rotations"
    );

    // PoC-3C part 2: post-rotation forgery from stale epoch-100 state carrying Eve's DH pubkey fails.
    let mut eve_sec = [0u8; 32];
    OsRng.fill_bytes(&mut eve_sec);
    let eve_pub = X25519Public::from(&X25519Secret::from(eve_sec)).to_bytes();
    let (fid, froot, fslices) = plan_purb_chunks(b"hijack", 0).unwrap();
    let forged = seal_purb_chunk(
        &stale_a2b_115.purb_key,
        &stale_a2b_115.dv_mac_key,
        115,
        fid,
        0,
        1,
        0,
        eve_pub,
        froot,
        &fslices[0],
    )
    .unwrap();
    let bob_115 = bob
        .peek_recv_for_epoch(115, 115, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(
        bob_115
            .iter()
            .all(|c| open_purb_chunk(&forged, &c.purb_key, &c.dv_mac_key, 115).is_err()),
        "stale pre-rotation snapshot must never decrypt or hijack post-rotation peer"
    );

    // Periodic ML-KEM-768 post-quantum ratchet heals BOTH directions even without DH changes.
    let mut pre_pq_alice = alice.clone();
    let mut pre_pq_bob = bob.clone();
    let offer = alice.initiate_pq_rekey(120).unwrap();
    let (accept, commit) = bob.accept_pq_offer(&offer).unwrap();
    bob.commit_pq_rekey(commit, 120).unwrap();
    alice.complete_pq_rekey(&accept, 120).unwrap();
    // Initiator advances send generation; responder keeps pq_generation at 0 until peer proves receipt.
    assert_eq!(alice.pq_generation(), 1);
    assert_eq!(bob.pq_generation(), 0);
    assert!(bob.has_staged_pq_send());

    // Alice sends at 121 under the new PQ generation; Bob decrypts via StagedPq and promotes.
    let alice_pq_121 = alice.derive_send_for_epoch(121, DEFAULT_NUM_SLOTS).unwrap();
    let pre_pq_alice_121 = pre_pq_alice
        .derive_send_for_epoch(121, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_ne!(alice_pq_121.purb_key, pre_pq_alice_121.purb_key);
    let bob_pq_121 = bob
        .peek_recv_for_epoch(121, 121, DEFAULT_NUM_SLOTS)
        .unwrap();
    let matched_pq = bob_pq_121
        .iter()
        .find(|c| c.pq_gen == 1 && c.purb_key == alice_pq_121.purb_key)
        .expect("Bob must match Alice PQ-ratcheted epoch 121 via a staged tree")
        .clone();
    assert!(matches!(
        matched_pq.candidate_kind,
        RecvCandidateKind::StagedPq
            | RecvCandidateKind::StagedPqDhPrimary
            | RecvCandidateKind::StagedPqDhAlt
            | RecvCandidateKind::StagedPqDhOrderAlt
    ));
    bob.mark_recv_material_consumed(&matched_pq, None).unwrap();
    assert_eq!(bob.pq_generation(), 1);

    // Bob's send chain is now promoted; pre-PQ snapshots cannot predict his slots or keys,
    // AND Alice decrypts Bob's promoted epoch 122 message.
    let bob_pq_122 = bob.derive_send_for_epoch(122, DEFAULT_NUM_SLOTS).unwrap();
    let pre_pq_bob_122 = pre_pq_bob
        .derive_send_for_epoch(122, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_ne!(bob_pq_122.purb_key, pre_pq_bob_122.purb_key);
    assert_ne!(
        (bob_pq_122.slot_primary, bob_pq_122.slot_secondary),
        (pre_pq_bob_122.slot_primary, pre_pq_bob_122.slot_secondary)
    );
    let alice_pq_122 = alice
        .peek_recv_for_epoch(122, 122, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(
        alice_pq_122
            .iter()
            .any(|c| c.pq_gen == 1 && c.purb_key == bob_pq_122.purb_key),
        "Alice must decrypt Bob's promoted PQ epoch 122 message"
    );
}

#[test]
fn finding_11_verify_rat_06_ggm_arbitrary_idle_jump_and_ooo_dh_promotion() {
    // VERIFY-RAT-06 part 1: jumps beyond old MAX_CHAIN_STEP_JUMP=4096 (even millions of epochs) succeed in O(log delta).
    let (mut alice, bob) = BilateralRatchet::new_paired_for_test(100);
    for &jump in &[4097u64, 100_000, 10_000_000, 1_000_000_000] {
        let target = 100 + jump;
        let send_mat = alice
            .derive_send_for_epoch(target, DEFAULT_NUM_SLOTS)
            .unwrap();
        let recv_cands = bob
            .peek_recv_for_epoch(target, target, DEFAULT_NUM_SLOTS)
            .unwrap();
        assert_eq!(recv_cands[0].slot_primary, send_mat.slot_primary);
        assert_eq!(recv_cands[0].purb_key, send_mat.purb_key);
        assert_eq!(recv_cands[0].dv_mac_key, send_mat.dv_mac_key);
    }

    // VERIFY-RAT-06 part 2: out-of-order arrival across a DH promotion (ep 102 before ep 101).
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let a1 = alice.ensure_staged_dh_pub();
    let a_ep101 = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();

    // Bob sends chunk 0 at epoch 101 BEFORE learning Alice's A1 (pre-rotation Gen 0).
    let bob_pre_101 = bob.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();
    let (id101, root101, s101) = plan_purb_chunks(b"pre-rotation-chunk-101", 0).unwrap();
    let purb_101 = seal_purb_chunk(
        &bob_pre_101.purb_key,
        &bob_pre_101.dv_mac_key,
        101,
        id101,
        0,
        1,
        0,
        bob.my_dh_pub(),
        root101,
        &s101[0],
    )
    .unwrap();

    // Now Bob learns Alice's A1 (from epoch 101) and rotates to Gen 1 for epoch 102.
    let _ = a_ep101;
    bob.mark_recv_consumed(101, false, Some(a1)).unwrap();
    let b1 = bob.ensure_staged_dh_pub();
    let bob_post_102 = bob.derive_send_for_epoch(102, DEFAULT_NUM_SLOTS).unwrap();
    let (id102, root102, s102) = plan_purb_chunks(b"post-rotation-chunk-102", 0).unwrap();
    let purb_102 = seal_purb_chunk(
        &bob_post_102.purb_key,
        &bob_post_102.dv_mac_key,
        102,
        id102,
        0,
        1,
        0,
        b1,
        root102,
        &s102[0],
    )
    .unwrap();

    // Alice receives epoch 102 FIRST, promoting staged DH a1 and updating peer_dh_pub to b1.
    let cands_102 = alice
        .peek_recv_for_epoch(102, 102, DEFAULT_NUM_SLOTS)
        .unwrap();
    let (dec_102, mat_102) = cands_102
        .iter()
        .find_map(|c| {
            open_purb_chunk(&purb_102, &c.purb_key, &c.dv_mac_key, 102)
                .ok()
                .map(|d| (d, c.clone()))
        })
        .expect("Alice must decrypt epoch 102");
    assert!(mat_102.used_staged_dh);
    assert_eq!(dec_102.payload, b"post-rotation-chunk-102");
    alice
        .mark_recv_material_consumed(&mat_102, Some(dec_102.next_dh_pub))
        .unwrap();
    assert_eq!(alice.peer_dh_pub(), b1);

    // Delayed pre-rotation epoch 101 arrives AFTER promotion: MUST still decrypt via cached skipped key
    // AND must NOT roll back alice.peer_dh_pub() from b1 to bob's old DH key.
    let cands_101 = alice
        .peek_recv_for_epoch(101, 102, DEFAULT_NUM_SLOTS)
        .unwrap();
    let (dec_101, mat_101) = cands_101
        .iter()
        .find_map(|c| {
            open_purb_chunk(&purb_101, &c.purb_key, &c.dv_mac_key, 101)
                .ok()
                .map(|d| (d, c.clone()))
        })
        .expect("Alice must still decrypt out-of-order pre-rotation epoch 101");
    assert_eq!(dec_101.payload, b"pre-rotation-chunk-101");
    alice
        .mark_recv_material_consumed(&mat_101, Some(dec_101.next_dh_pub))
        .unwrap();
    assert_eq!(
        alice.peer_dh_pub(),
        b1,
        "pre-rotation skipped packet must not roll back peer_dh_pub"
    );

    // Replaying epoch 101 after consumption is rejected.
    assert!(matches!(
        alice.peek_recv_for_epoch(101, 102, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(101))
    ));
}

#[test]
fn finding_35_poc_3d_verify_rat_09_inclusive_skip_window_non_mutating_peek_and_replay() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let before_min = bob.recv_min_epoch();

    // PoC-3D & VERIFY-RAT-09: exact window_floor = latest_epoch - MAX_SKIP_EPOCHS is inclusive and readable.
    let floor_150 = 150 - MAX_SKIP_EPOCHS; // 118
    let cands_118 = bob
        .peek_recv_for_epoch(floor_150, 150, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(!cands_118.is_empty());
    assert_eq!(
        bob.recv_min_epoch(),
        before_min,
        "peek_recv_for_epoch must be strictly non-mutating"
    );

    let floor_140 = 140 - MAX_SKIP_EPOCHS; // 108
    let cands_108 = bob
        .peek_recv_for_epoch(floor_140, 140, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(!cands_108.is_empty());

    // Even after advance_recv_window(150), floor_150 (118) stays inclusive while 117 is erased.
    bob.advance_recv_window(150);
    assert_eq!(bob.recv_min_epoch(), floor_150);
    assert!(matches!(
        bob.peek_recv_for_epoch(floor_150 - 1, 150, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(117))
    ));
    let send_118 = alice.derive_send_for_epoch(118, DEFAULT_NUM_SLOTS).unwrap();
    let recv_118 = bob
        .peek_recv_for_epoch(118, 150, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_eq!(recv_118[0].purb_key, send_118.purb_key);

    // Calling mark_recv_consumed(120) twice fails closed on the second call without double promotion.
    let next_dh = alice.ensure_staged_dh_pub();
    bob.mark_recv_consumed(120, false, Some(next_dh)).unwrap();
    assert!(matches!(
        bob.mark_recv_consumed(120, false, Some(next_dh)),
        Err(CryptoError::EpochExpired(120))
    ));
}

#[test]
fn finding_34_offline_deniability_simulator_non_mutating_fresh_dh_and_staged_mode() {
    let (_alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let _staged_pub = bob.ensure_staged_dh_pub();
    let min_before = bob.recv_min_epoch();

    let msg = b"forged offline transcript";
    let (id, root, slices) = plan_purb_chunks(msg, 0).unwrap();

    // Non-staged forgery takes &self (no mutation) and advertises a fresh next_dh_pub != peer_dh_pub.
    let forged_regular = bob
        .forge_incoming_purb_as_recipient(
            105,
            DEFAULT_NUM_SLOTS,
            id,
            0,
            1,
            0,
            root,
            &slices[0],
            None,
            false,
        )
        .unwrap();
    assert_eq!(bob.recv_min_epoch(), min_before);

    let cands = bob
        .peek_recv_for_epoch(105, 105, DEFAULT_NUM_SLOTS)
        .unwrap();
    let dec_reg = cands
        .iter()
        .find_map(|c| open_purb_chunk(&forged_regular, &c.purb_key, &c.dv_mac_key, 105).ok())
        .unwrap();
    assert_eq!(dec_reg.payload, msg);
    assert_ne!(dec_reg.next_dh_pub, bob.peer_dh_pub());
    assert_ne!(dec_reg.next_dh_pub, bob.my_dh_pub());

    // Staged-DH forgery also succeeds when use_staged_dh = true.
    let forged_staged = bob
        .forge_incoming_purb_as_recipient(
            105,
            DEFAULT_NUM_SLOTS,
            id,
            0,
            1,
            0,
            root,
            &slices[0],
            None,
            true,
        )
        .unwrap();
    let dec_staged = cands
        .iter()
        .find_map(|c| {
            open_purb_chunk(&forged_staged, &c.purb_key, &c.dv_mac_key, 105)
                .ok()
                .map(|d| (d, c.used_staged_dh))
        })
        .unwrap();
    assert!(dec_staged.1);
    assert_eq!(dec_staged.0.payload, msg);
    assert_ne!(dec_staged.0.next_dh_pub, bob.peer_dh_pub());
    assert_ne!(dec_staged.0.next_dh_pub, bob.my_dh_pub());
}

#[test]
fn finding_36_unbiased_slot_rejection_sampling_and_8_slot_randomized_intro_bucket() {
    // Verify INTRO_BUCKET_SIZE >= 8 distinct slots across all valid powers of two and rejects invalid num_slots.
    const { assert!(INTRO_BUCKET_SIZE >= 8) };
    let seed = [0xABu8; 32];
    assert!(derive_intro_slot_material(&seed, 100, 4).is_err());
    assert!(derive_intro_slot_material(&seed, 100, 12).is_err());

    for &m in &[8usize, 16, 1024, 16384] {
        let mat = derive_intro_slot_material(&seed, 100, m).unwrap();
        let uniq: HashSet<usize> = mat.slots.iter().copied().collect();
        assert_eq!(uniq.len(), INTRO_BUCKET_SIZE);
        assert!(mat.slots.iter().all(|&s| s < m));
    }

    // Statistical check: at M = 16, old linear probing gave 12.5% adjacency; rejection sampling gives ~1/15 (6.67%).
    let (mut alice, _) = BilateralRatchet::new_paired_for_test(100);
    let trials = 6000usize;
    let mut adjacent = 0usize;
    for i in 1..=trials {
        let mat = alice.derive_send_for_epoch(100 + i as u64, 16).unwrap();
        assert_ne!(mat.slot_primary, mat.slot_secondary);
        if mat.slot_secondary == (mat.slot_primary + 1) % 16 {
            adjacent += 1;
        }
    }
    let ratio = (adjacent as f64) / (trials as f64);
    assert!(
        (0.050..=0.085).contains(&ratio),
        "expected unbiased ~0.0667 adjacency ratio at M=16, got {ratio:.4}"
    );

    // Empty sender_alias must still randomize across the 8-slot intro bucket (not stuck on slots[0]).
    let (_pending, uri) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let mut observed_primaries = HashSet::new();
    for _ in 0..32 {
        let out = BilateralRatchet::accept_invite(&uri, 100, DEFAULT_NUM_SLOTS).unwrap();
        assert_ne!(out.intro_slot_primary, out.intro_slot_secondary);
        observed_primaries.insert(out.intro_slot_primary);
    }
    assert!(
        observed_primaries.len() >= 4,
        "empty-alias intros must randomize across the 8-slot bucket, saw only {}",
        observed_primaries.len()
    );
}

#[test]
fn finding_51_invite_uri_strict_validation_ek_modulus_trailing_bytes_alias_len_and_ct_eq() {
    let (_pending, uri) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let raw_b64 = uri.strip_prefix(INVITE_PREFIX).unwrap();
    let mut raw_bytes = URL_SAFE_NO_PAD.decode(raw_b64).unwrap();

    // Trailing garbage bytes must be rejected by parse_invite_uri.
    raw_bytes.extend_from_slice(&[0xDE, 0xAD]);
    let trailing_uri = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(&raw_bytes));
    assert!(matches!(
        PendingContactInvite::parse_invite_uri(&trailing_uri),
        Err(CryptoError::InvalidInviteUri)
    ));

    // Invalid ML-KEM-768 EK (out-of-range coefficients >= 3329) rejected upfront in parse_invite_uri.
    let mut bad_ek_bundle = PendingContactInvite::parse_invite_uri(&uri).unwrap();
    bad_ek_bundle.ml_kem_ek = vec![0xFFu8; bad_ek_bundle.ml_kem_ek.len()];
    let bad_ek_uri = format!(
        "{INVITE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(postcard::to_stdvec(&bad_ek_bundle).unwrap())
    );
    assert!(matches!(
        PendingContactInvite::parse_invite_uri(&bad_ek_uri),
        Err(CryptoError::InvalidInviteUri)
    ));

    // Invalid alias_len > 32 in an Intro PURB fails with MalformedPurb instead of clamping.
    let (pending2, uri2) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let bundle2 = PendingContactInvite::parse_invite_uri(&uri2).unwrap();
    let slot_epoch = 777u64;
    let bad_alias_purb = {
        use anonmail_crypto::elligator2;
        use chacha20poly1305::{
            aead::{AeadInPlace, KeyInit},
            XChaCha20Poly1305, XNonce,
        };
        use fips203::ml_kem_768;
        use fips203::traits::{Encaps, SerDes};

        let ek_arr: [u8; ml_kem_768::EK_LEN] = bundle2.ml_kem_ek.as_slice().try_into().unwrap();
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).unwrap();
        let ek_hash = *blake3::hash(&ek_arr).as_bytes();
        let (pq_ss_obj, pq_ct_obj) = ek.try_encaps().unwrap();
        let pq_ss = pq_ss_obj.into_bytes();
        let pq_ct: [u8; ml_kem_768::CT_LEN] = pq_ct_obj.into_bytes();
        let ct_hash = *blake3::hash(&pq_ct).as_bytes();

        let (bob_sec_bytes, bob_pub, bob_rep) =
            elligator2::generate_keypair_avoiding(Some(&bundle2.x25519_pub)).unwrap();
        let bob_sec = X25519Secret::from(*bob_sec_bytes);
        let dh_ss = checked_x25519(&bob_sec, &bundle2.x25519_pub).unwrap();

        let mut next_sec = [0u8; 32];
        OsRng.fill_bytes(&mut next_sec);
        let next_pub = X25519Public::from(&X25519Secret::from(next_sec)).to_bytes();

        let mut hk = blake3::Hasher::new_derive_key("nmep-v1-intro-inner-key-v2");
        hk.update(&pq_ss);
        hk.update(&*dh_ss);
        hk.update(&bundle2.x25519_pub);
        hk.update(&bob_pub);
        hk.update(&bob_rep);
        hk.update(&ek_hash);
        hk.update(&ct_hash);
        hk.update(&bundle2.intro_seed);
        hk.update(&[0u8; 10]); // expires_epoch=None, requires_auth=false
        hk.update(&slot_epoch.to_le_bytes());
        let inner_key = *hk.finalize().as_bytes();

        let mut ha = blake3::Hasher::new_derive_key("nmep-v1-intro-inner-aad-v2");
        ha.update(&bundle2.x25519_pub);
        ha.update(&bob_pub);
        ha.update(&bob_rep);
        ha.update(&ek_hash);
        ha.update(&ct_hash);
        ha.update(&bundle2.intro_seed);
        ha.update(&[0u8; 10]); // expires_epoch=None, requires_auth=false
        ha.update(&slot_epoch.to_le_bytes());
        let inner_aad = *ha.finalize().as_bytes();

        const OUTER_HDR: usize = 32 + ml_kem_768::CT_LEN;
        const INNER_PT_LEN: usize = PURB_LEN - PURB_NONCE_LEN - OUTER_HDR - 16;
        let mut inner_plain = [0u8; INNER_PT_LEN];
        inner_plain[0] = 0xA2;
        inner_plain[1..9].copy_from_slice(&slot_epoch.to_le_bytes());
        inner_plain[9..41].copy_from_slice(&next_pub);
        inner_plain[73] = 200; // exceeds MAX_INTRO_ALIAS_LEN (32)

        let mut nonce = [0u8; PURB_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&inner_key).into());
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &inner_aad, &mut inner_plain)
            .unwrap();

        let intro_mat =
            derive_intro_slot_material(&bundle2.intro_seed, slot_epoch, DEFAULT_NUM_SLOTS).unwrap();
        let mut h_mask = blake3::Hasher::new_derive_key("nmep-v1-intro-outer-mask-v2");
        h_mask.update(&intro_mat.outer_mask_key);
        h_mask.update(&nonce);
        let mut ks = [0u8; OUTER_HDR];
        h_mask.finalize_xof().fill(&mut ks);

        let mut hdr = [0u8; OUTER_HDR];
        hdr[0..32].copy_from_slice(&bob_rep);
        hdr[32..OUTER_HDR].copy_from_slice(&pq_ct);
        for (b, k) in hdr.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }

        let mut purb = [0u8; PURB_LEN];
        purb[0..PURB_NONCE_LEN].copy_from_slice(&nonce);
        purb[PURB_NONCE_LEN..PURB_NONCE_LEN + OUTER_HDR].copy_from_slice(&hdr);
        let off = PURB_NONCE_LEN + OUTER_HDR;
        purb[off..off + INNER_PT_LEN].copy_from_slice(&inner_plain);
        purb[off + INNER_PT_LEN..].copy_from_slice(tag.as_slice());
        purb
    };
    assert!(matches!(
        pending2.complete_from_intro_purb_with_alias(
            &bad_alias_purb,
            slot_epoch,
            DEFAULT_NUM_SLOTS
        ),
        Err(CryptoError::MalformedPurb)
    ));

    // Subtle-backed constant_time_eq_32 sanity.
    assert!(constant_time_eq_32(&[0x5Au8; 32], &[0x5Au8; 32]));
    assert!(!constant_time_eq_32(&[0x5Au8; 32], &[0x5Bu8; 32]));
}

#[test]
fn finding_55_symmetric_contact_fingerprint_and_safety_number_across_rotations() {
    let k_a = [0x11u8; 32];
    let k_b = [0xEEu8; 32];
    assert_eq!(
        contact_fingerprint_from_keys(42, &k_a, &k_b),
        contact_fingerprint_from_keys(42, &k_b, &k_a)
    );

    let (pending, uri) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let accepted = BilateralRatchet::accept_invite(&uri, 100, DEFAULT_NUM_SLOTS).unwrap();
    let mut bob = accepted.ratchet;
    let mut alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, 100, DEFAULT_NUM_SLOTS)
        .unwrap();

    let fp_initial = alice.contact_fingerprint();
    let sn_initial = alice.safety_number();
    // 128-bit formatted fingerprint = 32 hex chars + 7 hyphens = 39 chars.
    assert_eq!(fp_initial.len(), 39);
    assert_eq!(sn_initial.len(), 39);
    assert_eq!(fp_initial, bob.contact_fingerprint());
    assert_eq!(sn_initial, bob.safety_number());

    // Fingerprint and safety number remain symmetric and stable even mid-rotation.
    let a1 = alice.ensure_staged_dh_pub();
    let _ = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();
    bob.mark_recv_consumed(101, false, Some(a1)).unwrap();
    assert_eq!(alice.contact_fingerprint(), fp_initial);
    assert_eq!(bob.contact_fingerprint(), fp_initial);
    assert_eq!(alice.safety_number(), sn_initial);
    assert_eq!(bob.safety_number(), sn_initial);
}

#[test]
fn finding_37_redacted_debug_zeroize_and_simultaneous_cross_flight_convergence() {
    let (pending, uri) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let accepted = BilateralRatchet::accept_invite(&uri, 100, DEFAULT_NUM_SLOTS).unwrap();
    let bob = accepted.ratchet;
    let mut alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, 100, DEFAULT_NUM_SLOTS)
        .unwrap();

    // Redacted Debug on sensitive types never prints secret fields.
    assert!(format!("{pending:?}").contains("[REDACTED]"));
    let dbg_alice = format!("{alice:?}");
    assert!(!dbg_alice.contains("send_root") && !dbg_alice.contains("my_dh_sec"));
    let (v0, _) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    assert!(format!("{v0:?}").contains("[REDACTED]"));
    let send_m = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();
    assert!(format!("{send_m:?}").contains("[REDACTED]"));
    let intro_m = derive_intro_slot_material(&pending.intro_seed, 100, DEFAULT_NUM_SLOTS).unwrap();
    assert!(format!("{intro_m:?}").contains("[REDACTED]"));

    // Simultaneous cross-flight: both Alice and Bob stage DH keys and send at epoch 102 before receiving.
    let (mut a, mut b) = BilateralRatchet::new_paired_for_test(100);
    let a1 = a.ensure_staged_dh_pub();
    let b1 = b.ensure_staged_dh_pub();
    let a_m102 = a.derive_send_for_epoch(102, DEFAULT_NUM_SLOTS).unwrap();
    let b_m102 = b.derive_send_for_epoch(102, DEFAULT_NUM_SLOTS).unwrap();

    // Both receive each other's epoch 102 message simultaneously.
    let b_r102 = b.peek_recv_for_epoch(102, 102, DEFAULT_NUM_SLOTS).unwrap();
    let b_match = b_r102
        .iter()
        .find(|c| c.purb_key == a_m102.purb_key)
        .unwrap()
        .clone();
    b.mark_recv_material_consumed(&b_match, Some(a1)).unwrap();

    let a_r102 = a.peek_recv_for_epoch(102, 102, DEFAULT_NUM_SLOTS).unwrap();
    let a_match = a_r102
        .iter()
        .find(|c| c.purb_key == b_m102.purb_key)
        .unwrap()
        .clone();
    a.mark_recv_material_consumed(&a_match, Some(b1)).unwrap();

    // Now both send epoch 103 under their rotated send chains; both must decrypt via staged_recv_alt and converge.
    let a_m103 = a.derive_send_for_epoch(103, DEFAULT_NUM_SLOTS).unwrap();
    let b_m103 = b.derive_send_for_epoch(103, DEFAULT_NUM_SLOTS).unwrap();

    let b_r103 = b.peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS).unwrap();
    let b_m103_recv = b_r103
        .iter()
        .find(|c| c.purb_key == a_m103.purb_key)
        .expect("Bob must converge after simultaneous cross-flight")
        .clone();
    assert!(b_m103_recv.used_staged_dh);
    b.mark_recv_material_consumed(&b_m103_recv, None).unwrap();

    let a_r103 = a.peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS).unwrap();
    let a_m103_recv = a_r103
        .iter()
        .find(|c| c.purb_key == b_m103.purb_key)
        .expect("Alice must converge after simultaneous cross-flight")
        .clone();
    assert!(a_m103_recv.used_staged_dh);
    a.mark_recv_material_consumed(&a_m103_recv, None).unwrap();

    // Subsequent rotation (epoch 104) stays in sync.
    let a2 = a.ensure_staged_dh_pub();
    let a_m104 = a.derive_send_for_epoch(104, DEFAULT_NUM_SLOTS).unwrap();
    let b_r104 = b.peek_recv_for_epoch(104, 104, DEFAULT_NUM_SLOTS).unwrap();
    let b_m104_recv = b_r104
        .iter()
        .find(|c| c.purb_key == a_m104.purb_key)
        .unwrap()
        .clone();
    b.mark_recv_material_consumed(&b_m104_recv, Some(a2))
        .unwrap();
    let b_m105 = b.derive_send_for_epoch(105, DEFAULT_NUM_SLOTS).unwrap();
    let a_r105 = a.peek_recv_for_epoch(105, 105, DEFAULT_NUM_SLOTS).unwrap();
    assert!(a_r105
        .iter()
        .any(|c| c.purb_key == b_m105.purb_key && c.used_staged_dh));
    let _ = bob;
}

#[test]
fn finding_44_56_workspace_cargo_manifest_hardening() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let root_toml = std::fs::read_to_string(manifest_dir.join("../../Cargo.toml"))
        .expect("read root Cargo.toml");
    assert!(
        root_toml.contains(r#"blake3 = { version = "1.8", features = ["zeroize"] }"#),
        "blake3 must enable zeroize feature"
    );
    assert!(
        root_toml.contains(r#"argon2 = { version = "0.5", features = ["zeroize"] }"#),
        "argon2 must enable zeroize feature"
    );
    assert!(
        root_toml.contains(r#"subtle = { version = "2.6", features = ["core_hint_black_box"] }"#),
        "subtle must enable core_hint_black_box in workspace dependencies"
    );
    assert!(
        root_toml.contains(
            r#"postcard = { version = "1.2", default-features = false, features = ["use-std"] }"#
        ),
        "postcard must disable default features to exclude heapless/atomic-polyfill"
    );
    assert!(
        root_toml.contains("overflow-checks = true"),
        "release profile must enable overflow checks"
    );
    assert!(
        !root_toml.contains("tls12"),
        "tls12 must be removed from rustls/tokio-rustls"
    );
    assert!(
        !root_toml.contains("test-util"),
        "tokio test-util must not be enabled in workspace production dependencies"
    );
    assert!(
        !root_toml.contains("\nrand ="),
        "unused rand 0.8 must be removed from workspace dependencies"
    );
}

#[test]
fn wave1_ratchet_01_02_03_pq_rekey_with_dh_both_orders_glare_and_u64_max_guard() {
    use anonmail_crypto::pq_ratchet::{pq_rekey_generation, PQ_REKEY_EPOCH_INTERVAL};

    // Order A (matches engine.rs): Bob calls commit_pq_rekey BEFORE ensure_staged_dh_pub().
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let mut ep = 100 + PQ_REKEY_EPOCH_INTERVAL;

    // Glare rule: responder cannot initiate, initiator cannot accept an offer.
    assert!(matches!(
        bob.initiate_pq_rekey(ep),
        Err(CryptoError::InvalidPqRekey)
    ));
    let offer = alice.initiate_pq_rekey(ep).unwrap();
    assert!(matches!(
        alice.accept_pq_offer(&offer),
        Err(CryptoError::InvalidPqRekey)
    ));
    assert_eq!(pq_rekey_generation(&offer), Some((true, 1)));

    // RATCHET-03: crafted pq_gen = u64::MAX DoS offer is rejected by responder.
    let mut forged_max_offer = offer.clone();
    // Rebuild a valid postcard Offer with pq_gen = u64::MAX by swapping the varint gen 1 -> u64::MAX.
    // Offer enum tag = 0x00, pq_gen varint = 0x01, followed by ek bytes.
    assert_eq!(forged_max_offer[0], 0x00);
    assert_eq!(forged_max_offer[1], 0x01);
    let mut max_offer_wire = vec![0x00u8];
    max_offer_wire.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    max_offer_wire.extend_from_slice(&forged_max_offer[2..]);
    assert_eq!(pq_rekey_generation(&max_offer_wire), Some((true, u64::MAX)));
    assert!(matches!(
        bob.accept_pq_offer(&max_offer_wire),
        Err(CryptoError::InvalidPqRekey)
    ));
    forged_max_offer.clear();

    // Order A full bidirectional DH + PQ roundtrip across 3 rounds.
    let a_dh0 = alice.ensure_staged_dh_pub();
    let a_offer_mat = alice.derive_send_for_epoch(ep, DEFAULT_NUM_SLOTS).unwrap();
    let b_offer_match = bob
        .peek_recv_for_epoch(ep, ep, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == a_offer_mat.purb_key)
        .unwrap();
    bob.mark_recv_material_consumed(&b_offer_match, Some(a_dh0))
        .unwrap();

    let (accept, commit) = bob.accept_pq_offer(&offer).unwrap();
    assert_eq!(pq_rekey_generation(&accept), Some((false, 1)));
    // Bob commits BEFORE calling ensure_staged_dh_pub() (the exact order that bricked v0.3.0).
    bob.commit_pq_rekey(commit, ep).unwrap();
    let b_accept_dh = bob.ensure_staged_dh_pub();
    ep += 1;
    let b_accept_mat = bob.derive_send_for_epoch(ep, DEFAULT_NUM_SLOTS).unwrap();

    // Alice receives Accept (with b_accept_dh), consumes it, and completes PQ rekey.
    let a_acc_match = alice
        .peek_recv_for_epoch(ep, ep, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == b_accept_mat.purb_key)
        .expect("Alice must decrypt Bob Accept")
        .clone();
    alice
        .mark_recv_material_consumed(&a_acc_match, Some(b_accept_dh))
        .unwrap();
    alice.complete_pq_rekey(&accept, ep).unwrap();
    assert_eq!(alice.pq_generation(), 1);
    assert_eq!(bob.pq_generation(), 0);

    // Next 3 full roundtrips with ensure_staged_dh_pub() on every send must all decrypt cleanly.
    for _ in 0..3 {
        ep += 1;
        let a_next = alice.ensure_staged_dh_pub();
        let a_send = alice.derive_send_for_epoch(ep, DEFAULT_NUM_SLOTS).unwrap();
        let b_match = bob
            .peek_recv_for_epoch(ep, ep, DEFAULT_NUM_SLOTS)
            .unwrap()
            .into_iter()
            .find(|c| c.purb_key == a_send.purb_key)
            .expect("Bob must decrypt post-PQ Alice message")
            .clone();
        bob.mark_recv_material_consumed(&b_match, Some(a_next))
            .unwrap();
        assert_eq!(bob.pq_generation(), 1);

        ep += 1;
        let b_next = bob.ensure_staged_dh_pub();
        let b_send = bob.derive_send_for_epoch(ep, DEFAULT_NUM_SLOTS).unwrap();
        let a_match = alice
            .peek_recv_for_epoch(ep, ep, DEFAULT_NUM_SLOTS)
            .unwrap()
            .into_iter()
            .find(|c| c.purb_key == b_send.purb_key)
            .expect("Alice must decrypt post-PQ Bob reply")
            .clone();
        alice
            .mark_recv_material_consumed(&a_match, Some(b_next))
            .unwrap();
    }

    // Order B: cross-flight gen-0 DH rotation arrives at Bob while staged_pq_send is pending;
    // promotion must NOT drop the DH rotation (both directions stay in sync).
    let (mut a2, mut b2) = BilateralRatchet::new_paired_for_test(200);
    let offer_cf = a2.initiate_pq_rekey(328).unwrap();
    let (accept_cf, commit_cf) = b2.accept_pq_offer(&offer_cf).unwrap();
    b2.commit_pq_rekey(commit_cf, 329).unwrap();

    // Before Alice receives Accept, Alice sends a gen-0 message carrying a fresh staged DH key.
    let a2_dh = a2.ensure_staged_dh_pub();
    let a2_gen0 = a2.derive_send_for_epoch(330, DEFAULT_NUM_SLOTS).unwrap();
    let b2_m330 = b2
        .peek_recv_for_epoch(330, 330, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == a2_gen0.purb_key)
        .unwrap();
    b2.mark_recv_material_consumed(&b2_m330, Some(a2_dh))
        .unwrap();
    assert_eq!(b2.pq_generation(), 0);

    // Now Alice receives Accept (no DH), completes PQ rekey, and sends gen-1 to Bob.
    a2.complete_pq_rekey(&accept_cf, 331).unwrap();
    let a2_gen1 = a2.derive_send_for_epoch(332, DEFAULT_NUM_SLOTS).unwrap();
    let b2_m332 = b2
        .peek_recv_for_epoch(332, 332, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == a2_gen1.purb_key)
        .expect("Bob must decrypt Alice gen-1 after cross-flight DH")
        .clone();
    b2.mark_recv_material_consumed(&b2_m332, None).unwrap();
    assert_eq!(b2.pq_generation(), 1);

    // Bob's promoted reply (which folded a2_dh into staged_pq_send!) must decrypt on Alice.
    let b2_gen1 = b2.derive_send_for_epoch(333, DEFAULT_NUM_SLOTS).unwrap();
    let a2_cands_333 = a2.peek_recv_for_epoch(333, 333, DEFAULT_NUM_SLOTS).unwrap();
    assert!(
        a2_cands_333.iter().any(|c| c.purb_key == b2_gen1.purb_key),
        "Alice must decrypt Bob's promoted PQ reply after cross-flight DH"
    );
}

#[test]
fn wave1_ratchet_04_ooo_skipped_current_never_rolls_back_peer_dh_after_rotation() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);

    // Bob stages B1 and sends epoch 101 and epoch 102 (both carrying B1).
    let b1 = bob.ensure_staged_dh_pub();
    let b_101 = bob.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();
    let b_102 = bob.derive_send_for_epoch(102, DEFAULT_NUM_SLOTS).unwrap();

    // Epoch 102 arrives at Alice FIRST: caches 101 in skipped_recv_keys and rotates peer_dh_pub -> B1.
    let a_m102 = alice
        .peek_recv_for_epoch(102, 102, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == b_102.purb_key)
        .unwrap();
    alice
        .mark_recv_material_consumed(&a_m102, Some(b1))
        .unwrap();
    assert_eq!(alice.peer_dh_pub(), b1);

    // Alice replies at epoch 103 staging A1; Bob promotes B1, rotates send_root, stages B2, sends 104.
    let a1 = alice.ensure_staged_dh_pub();
    let a_103 = alice.derive_send_for_epoch(103, DEFAULT_NUM_SLOTS).unwrap();
    let b_m103 = bob
        .peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == a_103.purb_key)
        .unwrap();
    bob.mark_recv_material_consumed(&b_m103, Some(a1)).unwrap();

    let b2 = bob.ensure_staged_dh_pub();
    let b_104 = bob.derive_send_for_epoch(104, DEFAULT_NUM_SLOTS).unwrap();

    // Alice consumes epoch 104: promotes A1 and rotates peer_dh_pub -> B2.
    let a_m104 = alice
        .peek_recv_for_epoch(104, 104, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == b_104.purb_key)
        .unwrap();
    alice
        .mark_recv_material_consumed(&a_m104, Some(b2))
        .unwrap();
    assert_eq!(alice.peer_dh_pub(), b2);

    // Now delayed epoch 101 (carrying stale B1!) arrives within MAX_SKIP_EPOCHS.
    // It MUST decrypt, MUST NOT roll back alice.peer_dh_pub() from B2 to B1, and Alice's
    // subsequent epoch 105 message MUST decrypt on Bob.
    let a_m101 = alice
        .peek_recv_for_epoch(101, 104, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == b_101.purb_key)
        .expect("delayed epoch 101 must still decrypt via skipped key")
        .clone();
    alice
        .mark_recv_material_consumed(&a_m101, Some(b1))
        .unwrap();
    assert_eq!(
        alice.peer_dh_pub(),
        b2,
        "delayed SkippedCurrent packet must never roll back peer_dh_pub"
    );

    let a_105 = alice.derive_send_for_epoch(105, DEFAULT_NUM_SLOTS).unwrap();
    let b_cands_105 = bob
        .peek_recv_for_epoch(105, 105, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(
        b_cands_105.iter().any(|c| c.purb_key == a_105.purb_key),
        "Bob must decrypt Alice epoch 105 after delayed epoch 101 arrived"
    );
}

#[test]
fn wave1_ratchet_06_staged_pruning_and_u64_max_exhaustion_blocks_replay() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let _b1 = bob.ensure_staged_dh_pub();

    // Consuming a Current message at epoch 120 advances both recv_tree and staged_recv past 120.
    let a_120 = alice.derive_send_for_epoch(120, DEFAULT_NUM_SLOTS).unwrap();
    let b_m120 = bob
        .peek_recv_for_epoch(120, 120, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == a_120.purb_key)
        .unwrap();
    bob.mark_recv_material_consumed(&b_m120, None).unwrap();
    assert!(matches!(
        bob.peek_recv_for_epoch(120, 120, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(120))
    ));

    // Consuming u64::MAX must exhaust both send_tree and recv_tree so u64::MAX cannot be replayed.
    let a_max = alice
        .derive_send_for_epoch(u64::MAX, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(matches!(
        alice.derive_send_for_epoch(u64::MAX, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(u64::MAX))
    ));
    let b_max = bob
        .peek_recv_for_epoch(u64::MAX, u64::MAX, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.purb_key == a_max.purb_key)
        .expect("u64::MAX epoch must be derivable once")
        .clone();
    bob.mark_recv_material_consumed(&b_max, None).unwrap();
    assert!(
        matches!(
            bob.peek_recv_for_epoch(u64::MAX, u64::MAX, DEFAULT_NUM_SLOTS),
            Err(CryptoError::EpochExpired(u64::MAX))
        ),
        "consumed u64::MAX must be irreversibly pruned and never replayable"
    );
    assert!(matches!(
        bob.mark_recv_material_consumed(&b_max, None),
        Err(CryptoError::EpochExpired(u64::MAX))
    ));
}

#[test]
fn wave1_ratchet_07_m04_128bit_fingerprints_and_mlkem_binding() {
    let (pending_a, uri_a) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let mut bundle_b = PendingContactInvite::parse_invite_uri(&uri_a).unwrap();
    // Create a second invite with the exact same X25519 key & intro_seed, differing ONLY in ml_kem_ek.
    let (_pending_other, uri_other) =
        PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let bundle_other = PendingContactInvite::parse_invite_uri(&uri_other).unwrap();
    bundle_b.ml_kem_ek = bundle_other.ml_kem_ek;
    let uri_b = format!(
        "{INVITE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(postcard::to_stdvec(&bundle_b).unwrap())
    );

    let acc_a = BilateralRatchet::accept_invite(&uri_a, 100, DEFAULT_NUM_SLOTS).unwrap();
    let acc_b = BilateralRatchet::accept_invite(&uri_b, 100, DEFAULT_NUM_SLOTS).unwrap();
    let alice_a = pending_a
        .complete_from_intro_purb(&acc_a.intro_purb, 100, DEFAULT_NUM_SLOTS)
        .unwrap();

    assert_eq!(alice_a.contact_fingerprint().len(), 39);
    assert_eq!(alice_a.safety_number().len(), 39);
    assert_eq!(
        alice_a.contact_fingerprint(),
        acc_a.ratchet.contact_fingerprint()
    );
    assert_ne!(
        acc_a.ratchet.contact_fingerprint(),
        acc_b.ratchet.contact_fingerprint(),
        "contact_fingerprint must bind ml_kem_ek and change on PQ key substitution"
    );
}

#[test]
fn wave1_m05_private_invites_default_authenticated_and_enforce_expiry() {
    let (pending, uri, token) =
        PendingContactInvite::generate(vec!["127.0.0.1:7100".to_string()], 1000).unwrap();
    assert!(pending.requires_auth_token());
    let bundle = PendingContactInvite::parse_invite_uri(&uri).unwrap();
    assert!(bundle.requires_auth_token);
    let exp = bundle
        .expires_epoch
        .expect("default private invite must carry expires_epoch");
    assert_eq!(
        exp,
        1000 + anonmail_crypto::pq_ratchet::DEFAULT_INVITE_TTL_EPOCHS
    );

    // Missing token fails closed on accept.
    assert!(matches!(
        BilateralRatchet::accept_invite(&uri, 1000, DEFAULT_NUM_SLOTS),
        Err(CryptoError::InvalidMac)
    ));

    // Expired epoch fails closed on accept AND on complete.
    assert!(matches!(
        BilateralRatchet::accept_invite_with_options(
            &uri,
            exp + 1,
            DEFAULT_NUM_SLOTS,
            "bob",
            Some(&token)
        ),
        Err(CryptoError::EpochExpired(_))
    ));

    // Attacker stripping expires_epoch in URI cannot bypass Alice's expiry check or inner AEAD.
    let mut stripped = bundle.clone();
    stripped.expires_epoch = None;
    let stripped_uri = format!(
        "{INVITE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(postcard::to_stdvec(&stripped).unwrap())
    );
    let accepted_stripped = BilateralRatchet::accept_invite_with_options(
        &stripped_uri,
        1000,
        DEFAULT_NUM_SLOTS,
        "bob",
        Some(&token),
    )
    .unwrap();
    assert!(
        matches!(
            pending.complete_from_intro_purb(
                &accepted_stripped.intro_purb,
                1000,
                DEFAULT_NUM_SLOTS
            ),
            Err(CryptoError::AeadFailed)
        ),
        "stripping expires_epoch from invite URI must fail inner AEAD transcript binding"
    );

    // Honest acceptance at <= exp succeeds.
    let honest = BilateralRatchet::accept_invite_with_options(
        &uri,
        exp,
        DEFAULT_NUM_SLOTS,
        "bob",
        Some(&token),
    )
    .unwrap();
    let (alice, alias) = pending
        .complete_from_intro_purb_with_alias(&honest.intro_purb, exp, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_eq!(alias.as_deref(), Some("bob"));
    assert_eq!(alice.safety_number(), honest.ratchet.safety_number());
}

#[test]
fn wave1_pirpurb_02_ratchet_08_intro_purb_elligator2_indistinguishable_from_uniform() {
    let (pending, uri) = PendingContactInvite::generate_public_beacon(vec![], None).unwrap();
    let bundle = PendingContactInvite::parse_invite_uri(&uri).unwrap();
    let epoch = 500u64;
    let intro_mat =
        derive_intro_slot_material(&bundle.intro_seed, epoch, DEFAULT_NUM_SLOTS).unwrap();

    // Unmask outer_header[0..32] using ONLY public intro_seed (what a remote PIR observer sees)
    // and verify bit 255 and bit 254 are ~50/50 (not clamped to 0 as with raw Curve25519 keys!).
    let trials = 200usize;
    let mut msb_set = 0usize;
    let mut bit254_set = 0usize;
    for _ in 0..trials {
        let accepted = BilateralRatchet::accept_invite(&uri, epoch, DEFAULT_NUM_SLOTS).unwrap();
        // Verify Alice still completes every Elligator2 intro cleanly.
        let alice = pending
            .complete_from_intro_purb(&accepted.intro_purb, epoch, DEFAULT_NUM_SLOTS)
            .unwrap();
        assert_eq!(alice.safety_number(), accepted.ratchet.safety_number());

        let nonce = &accepted.intro_purb[0..PURB_NONCE_LEN];
        let mut h = blake3::Hasher::new_derive_key("nmep-v1-intro-outer-mask-v2");
        h.update(&intro_mat.outer_mask_key);
        h.update(nonce);
        let mut ks = [0u8; 32];
        h.finalize_xof().fill(&mut ks);
        let mut rep = [0u8; 32];
        for i in 0..32 {
            rep[i] = accepted.intro_purb[PURB_NONCE_LEN + i] ^ ks[i];
        }
        if (rep[31] & 0x80) != 0 {
            msb_set += 1;
        }
        if (rep[31] & 0x40) != 0 {
            bit254_set += 1;
        }
    }
    assert!(
        (60..=140).contains(&msb_set),
        "Elligator2 intro representative MSB=1 rate {msb_set}/{trials} must be ~50% (was 0% before fix)"
    );
    assert!(
        (60..=140).contains(&bit254_set),
        "Elligator2 intro representative bit254=1 rate {bit254_set}/{trials} must be ~50%"
    );
}

#[test]
fn wave1_m10_xmod_05_keyed_multi_pair_slot_derivation() {
    let (mut alice, bob) = BilateralRatchet::new_paired_for_test(100);
    let epoch = 105u64;
    let d = DEFAULT_DOMAIN_BITS;

    // Non-mutating ratchet helper matches derived EpochSlotMaterial across all pair_idx >= 0.
    let pre_p0 = alice.derive_pair_slot(epoch, 0, d).unwrap();
    let pre_p0_sec = alice.derive_pair_secondary_slot(epoch, 0, d).unwrap();
    let pre_p2 = alice.derive_pair_slot(epoch, 2, d).unwrap();
    assert_ne!(pre_p0, pre_p0_sec);

    let send_mat = alice
        .derive_send_for_epoch(epoch, DEFAULT_NUM_SLOTS)
        .unwrap();
    let recv_mat = &bob
        .peek_recv_for_epoch(epoch, epoch, DEFAULT_NUM_SLOTS)
        .unwrap()[0];
    assert_eq!(send_mat.slot_primary, pre_p0);
    assert_eq!(send_mat.slot_secondary, pre_p0_sec);
    assert_eq!(send_mat.derive_pair_slot(0, d).unwrap(), pre_p0);
    assert_eq!(send_mat.derive_pair_slot(2, d).unwrap(), pre_p2);

    for pair_idx in 0..6 {
        let (s_pri, s_sec) = send_mat.derive_pair_slots(pair_idx, d).unwrap();
        let (r_pri, r_sec) = recv_mat.derive_pair_slots(pair_idx, d).unwrap();
        assert_eq!((s_pri, s_sec), (r_pri, r_sec));
        assert_ne!(s_pri, s_sec);
        assert!(s_pri < DEFAULT_NUM_SLOTS && s_sec < DEFAULT_NUM_SLOTS);
    }

    // Invalid domain_bits rejected cleanly.
    assert!(matches!(
        send_mat.derive_pair_slot(0, 2),
        Err(CryptoError::InvalidDomainBits(2))
    ));
    assert!(matches!(
        send_mat.derive_pair_slot(0, MAX_DOMAIN_BITS + 1),
        Err(CryptoError::InvalidDomainBits(_))
    ));
}

#[test]
fn wave1_ratchet_09_11_12_locked_mem_bounds_caps_and_forge_selection() {
    use anonmail_crypto::pq_ratchet::{
        pq_rekey_generation, MAX_INVITE_URI_LEN, MAX_PQ_REKEY_WIRE_LEN, MAX_QUORUM_HINTS,
    };

    // RATCHET-09: LockedEpochSlab enforces isize::MAX and applies MADV_WIPEONFORK on Linux.
    assert!(matches!(
        LockedEpochSlab::try_new(usize::MAX / PURB_LEN),
        Err(CryptoError::MemoryAllocation)
    ));
    let slab = LockedEpochSlab::new(4);
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        assert!(slab.is_core_dump_excluded());
        assert!(slab.is_wipe_on_fork());
    }
    let _ = slab;

    // RATCHET-11: Invite URI & PqRekeyWire length/hint caps.
    let huge_uri = format!("{INVITE_PREFIX}{}", "A".repeat(MAX_INVITE_URI_LEN + 16));
    assert!(matches!(
        PendingContactInvite::parse_invite_uri(&huge_uri),
        Err(CryptoError::InvalidInviteUri)
    ));
    let too_many_hints = vec!["127.0.0.1:7100".to_string(); MAX_QUORUM_HINTS + 1];
    assert!(matches!(
        PendingContactInvite::generate(too_many_hints, 100),
        Err(CryptoError::InvalidInviteUri)
    ));
    let huge_pq_wire = vec![0u8; MAX_PQ_REKEY_WIRE_LEN + 1];
    assert_eq!(pq_rekey_generation(&huge_pq_wire), None);

    // Corrupted deserialized BilateralRatchet with invalid peer_dh_pub ([0; 32]) is rejected on Deserialize.
    let (mut valid_r, _) = BilateralRatchet::new_paired_for_test(100);
    let mut raw_r = postcard::to_stdvec(&valid_r).unwrap();
    let peer_bytes = valid_r.peer_dh_pub();
    let pos = raw_r
        .windows(32)
        .position(|w| w == peer_bytes)
        .expect("serialized ratchet must contain peer_dh_pub");
    raw_r[pos..pos + 32].fill(0u8);
    assert!(
        postcard::from_bytes::<BilateralRatchet>(&raw_r).is_err(),
        "deserializing BilateralRatchet with low-order peer_dh_pub must fail validation"
    );
    let _ = valid_r.ensure_staged_dh_pub();

    // RATCHET-12: forge_incoming_purb_as_recipient picks Current (not StagedPq) when use_staged_dh=false.
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let offer = alice.initiate_pq_rekey(228).unwrap();
    let (_accept, commit) = bob.accept_pq_offer(&offer).unwrap();
    bob.commit_pq_rekey(commit, 229).unwrap();

    let (id, root, slices) = plan_purb_chunks(b"forge current not staged pq", 0).unwrap();
    let forged = bob
        .forge_incoming_purb_as_recipient(
            230,
            DEFAULT_NUM_SLOTS,
            id,
            0,
            1,
            0,
            root,
            &slices[0],
            None,
            false,
        )
        .unwrap();
    let current_cand = bob
        .peek_recv_for_epoch(230, 230, DEFAULT_NUM_SLOTS)
        .unwrap()
        .into_iter()
        .find(|c| c.candidate_kind == RecvCandidateKind::Current)
        .unwrap();
    let opened = open_purb_chunk(
        &forged,
        &current_cand.purb_key,
        &current_cand.dv_mac_key,
        230,
    )
    .expect("forged PURB with use_staged_dh=false must seal under Current, not StagedPq");
    assert_eq!(opened.payload, b"forge current not staged pq");
    assert_ne!(opened.next_dh_pub, bob.my_dh_pub());
}

fn open_with_ratchet(
    ratchet: &BilateralRatchet,
    epoch: u64,
    purb: &[u8; PURB_LEN],
) -> (
    anonmail_crypto::pq_ratchet::EpochSlotMaterial,
    DecodedPurbChunk,
) {
    let candidates = ratchet
        .peek_recv_for_epoch(epoch, epoch, DEFAULT_NUM_SLOTS)
        .expect("peek_recv_for_epoch must succeed");
    for cand in candidates {
        if let Ok(decoded) = open_purb_chunk(purb, &cand.purb_key, &cand.dv_mac_key, epoch) {
            return (cand, decoded);
        }
    }
    panic!("no candidate decrypted PURB at epoch {epoch}");
}

#[test]
fn wave1_cross_flight_offer_and_message_pq_rekey_converges() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let num_slots = DEFAULT_NUM_SLOTS;

    // Simultaneous cross-flight at epoch 101:
    // Alice stages a1 + initiates PQ Offer under R_A2B;
    // Bob stages b1 + sends ordinary message M_B under R_B2A.
    let offer_bytes = alice.initiate_pq_rekey(101).unwrap();
    let a1 = alice.ensure_staged_dh_pub();
    let a_send_101 = alice.derive_send_for_epoch(101, num_slots).unwrap();
    let offer_purb = seal_purb_chunk(
        &a_send_101.purb_key,
        &a_send_101.dv_mac_key,
        101,
        [0x11; 16],
        0,
        1,
        0,
        a1,
        [0x11; 32],
        &offer_bytes,
    )
    .unwrap();

    let b1 = bob.ensure_staged_dh_pub();
    let b_send_101 = bob.derive_send_for_epoch(101, num_slots).unwrap();
    let mb_purb = seal_purb_chunk(
        &b_send_101.purb_key,
        &b_send_101.dv_mac_key,
        101,
        [0x22; 16],
        0,
        1,
        0,
        b1,
        [0x22; 32],
        b"bob cross-flight msg",
    )
    .unwrap();

    // Bob receives Offer (Current, Some(a1)) -> saves DH(R_A2B, b1, a0) into staged_recv_alt,
    // rotates send_root to R_B2A' = DH(R_B2A, a1, b0), then commits PQ rekey & sends Accept.
    let (bob_m101, bob_d101) = open_with_ratchet(&bob, 101, &offer_purb);
    assert_eq!(bob_m101.candidate_kind, RecvCandidateKind::Current);
    bob.mark_recv_material_consumed(&bob_m101, Some(bob_d101.next_dh_pub))
        .unwrap();
    let (accept_bytes, commit) = bob.accept_pq_offer(&bob_d101.payload).unwrap();
    bob.commit_pq_rekey(commit, 102).unwrap();

    // Serialization roundtrip while staged_recv_alt_peer_dh + all 3 staged_pq_dh_recv* are active.
    let bob_wire = postcard::to_stdvec(&bob).unwrap();
    bob = postcard::from_bytes(&bob_wire).unwrap();

    let b_send_102 = bob.derive_send_for_epoch(102, num_slots).unwrap();
    let accept_purb = seal_purb_chunk(
        &b_send_102.purb_key,
        &b_send_102.dv_mac_key,
        102,
        [0x33; 16],
        0,
        1,
        0,
        b1,
        [0x33; 32],
        &accept_bytes,
    )
    .unwrap();

    // Alice receives M_B (Current, Some(b1)) FIRST, then Accept (StagedDhAlt, Some(b1)),
    // then completes PQ rekey -> alice.send_root = PQ(DH(R_A2B, b1, a0)).
    let (a_m101, a_d101) = open_with_ratchet(&alice, 101, &mb_purb);
    assert_eq!(a_m101.candidate_kind, RecvCandidateKind::Current);
    assert_eq!(a_d101.payload, b"bob cross-flight msg");
    alice
        .mark_recv_material_consumed(&a_m101, Some(a_d101.next_dh_pub))
        .unwrap();

    let (a_m102, a_d102) = open_with_ratchet(&alice, 102, &accept_purb);
    assert_eq!(a_m102.candidate_kind, RecvCandidateKind::StagedDhAlt);
    alice
        .mark_recv_material_consumed(&a_m102, Some(a_d102.next_dh_pub))
        .unwrap();
    alice.complete_pq_rekey(&a_d102.payload, 102).unwrap();
    assert_eq!(alice.pq_generation(), 1);
    assert_eq!(alice.my_dh_pub(), a1);

    // Alice sends gen-1 message at epoch 103: Bob MUST decrypt via StagedPqDhAlt (PQ(staged_recv_alt))
    // and promote both b1 and pq_generation=1!
    let a_send_103 = alice.derive_send_for_epoch(103, num_slots).unwrap();
    let a_gen1_purb = seal_purb_chunk(
        &a_send_103.purb_key,
        &a_send_103.dv_mac_key,
        103,
        [0x44; 16],
        0,
        1,
        0,
        a1,
        [0x44; 32],
        b"alice gen-1 after cross-flight",
    )
    .unwrap();

    let (bob_m103, bob_d103) = open_with_ratchet(&bob, 103, &a_gen1_purb);
    assert_eq!(bob_m103.candidate_kind, RecvCandidateKind::StagedPqDhAlt);
    assert_eq!(bob_m103.pq_gen, 1);
    assert_eq!(bob_d103.payload, b"alice gen-1 after cross-flight");
    bob.mark_recv_material_consumed(&bob_m103, Some(bob_d103.next_dh_pub))
        .unwrap();
    assert_eq!(bob.pq_generation(), 1);
    assert_eq!(bob.my_dh_pub(), b1);

    // Bob sends gen-1 reply at epoch 104: Alice MUST decrypt via StagedPq and converge.
    let b_send_104 = bob.derive_send_for_epoch(104, num_slots).unwrap();
    let b_gen1_purb = seal_purb_chunk(
        &b_send_104.purb_key,
        &b_send_104.dv_mac_key,
        104,
        [0x55; 16],
        0,
        1,
        0,
        b1,
        [0x55; 32],
        b"bob gen-1 reply",
    )
    .unwrap();
    let (a_m104, a_d104) = open_with_ratchet(&alice, 104, &b_gen1_purb);
    assert_eq!(a_m104.candidate_kind, RecvCandidateKind::StagedPq);
    assert_eq!(a_m104.pq_gen, 1);
    assert_eq!(a_d104.payload, b"bob gen-1 reply");
    alice
        .mark_recv_material_consumed(&a_m104, Some(a_d104.next_dh_pub))
        .unwrap();

    // Subsequent gen-1 roundtrip confirms full steady-state convergence.
    let a_send_105 = alice.derive_send_for_epoch(105, num_slots).unwrap();
    let a_105_purb = seal_purb_chunk(
        &a_send_105.purb_key,
        &a_send_105.dv_mac_key,
        105,
        [0x66; 16],
        0,
        1,
        0,
        a1,
        [0x66; 32],
        b"steady state gen-1",
    )
    .unwrap();
    let (bob_m105, bob_d105) = open_with_ratchet(&bob, 105, &a_105_purb);
    assert_eq!(bob_m105.candidate_kind, RecvCandidateKind::Current);
    assert_eq!(bob_m105.pq_gen, 1);
    assert_eq!(bob_d105.payload, b"steady state gen-1");
}

#[test]
fn wave1_cross_flight_gen0_staged_dh_alt_before_accept_converges() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(200);
    let num_slots = DEFAULT_NUM_SLOTS;

    // Cross-flight Offer (a1) and M_B (b1) at epoch 201.
    let offer_bytes = alice.initiate_pq_rekey(201).unwrap();
    let a1 = alice.ensure_staged_dh_pub();
    let a_send_201 = alice.derive_send_for_epoch(201, num_slots).unwrap();
    let offer_purb = seal_purb_chunk(
        &a_send_201.purb_key,
        &a_send_201.dv_mac_key,
        201,
        [0x11; 16],
        0,
        1,
        0,
        a1,
        [0x11; 32],
        &offer_bytes,
    )
    .unwrap();

    let b1 = bob.ensure_staged_dh_pub();
    let b_send_201 = bob.derive_send_for_epoch(201, num_slots).unwrap();
    let mb_purb = seal_purb_chunk(
        &b_send_201.purb_key,
        &b_send_201.dv_mac_key,
        201,
        [0x22; 16],
        0,
        1,
        0,
        b1,
        [0x22; 32],
        b"bob msg",
    )
    .unwrap();

    // Bob processes Offer, commits PQ rekey, sends Accept at epoch 202.
    let (bob_m201, bob_d201) = open_with_ratchet(&bob, 201, &offer_purb);
    bob.mark_recv_material_consumed(&bob_m201, Some(bob_d201.next_dh_pub))
        .unwrap();
    let (accept_bytes, commit) = bob.accept_pq_offer(&bob_d201.payload).unwrap();
    bob.commit_pq_rekey(commit, 202).unwrap();
    let b_send_202 = bob.derive_send_for_epoch(202, num_slots).unwrap();
    let accept_purb = seal_purb_chunk(
        &b_send_202.purb_key,
        &b_send_202.dv_mac_key,
        202,
        [0x33; 16],
        0,
        1,
        0,
        b1,
        [0x33; 32],
        &accept_bytes,
    )
    .unwrap();

    // Alice receives M_B first (rotating send_root to DH(R_A2B, b1, a0)) and sends an ordinary
    // gen-0 message M_A0 at epoch 202 BEFORE receiving Accept.
    let (a_m201, a_d201) = open_with_ratchet(&alice, 201, &mb_purb);
    alice
        .mark_recv_material_consumed(&a_m201, Some(a_d201.next_dh_pub))
        .unwrap();
    let a_send_202 = alice.derive_send_for_epoch(202, num_slots).unwrap();
    let ma0_purb = seal_purb_chunk(
        &a_send_202.purb_key,
        &a_send_202.dv_mac_key,
        202,
        [0x44; 16],
        0,
        1,
        0,
        a1,
        [0x44; 32],
        b"alice gen-0 under staged_recv_alt",
    )
    .unwrap();

    // Bob receives M_A0 under StagedDhAlt: Bob must promote b1, keep pq_generation=0, AND
    // carry staged_pq_dh_recv_alt (PQ(staged_recv_alt)) — NOT staged_pq_dh_recv — into staged_pq_recv!
    let (bob_m202, bob_d202) = open_with_ratchet(&bob, 202, &ma0_purb);
    assert_eq!(bob_m202.candidate_kind, RecvCandidateKind::StagedDhAlt);
    assert_eq!(bob_m202.pq_gen, 0);
    assert_eq!(bob_d202.payload, b"alice gen-0 under staged_recv_alt");
    bob.mark_recv_material_consumed(&bob_m202, Some(bob_d202.next_dh_pub))
        .unwrap();
    assert_eq!(bob.pq_generation(), 0);
    assert_eq!(bob.my_dh_pub(), b1);

    // Now Alice receives Accept, completes PQ rekey, and sends gen-1 at epoch 203.
    let (a_m202, a_d202) = open_with_ratchet(&alice, 202, &accept_purb);
    assert_eq!(a_m202.candidate_kind, RecvCandidateKind::StagedDhAlt);
    alice
        .mark_recv_material_consumed(&a_m202, Some(a_d202.next_dh_pub))
        .unwrap();
    alice.complete_pq_rekey(&a_d202.payload, 202).unwrap();

    let a_send_203 = alice.derive_send_for_epoch(203, num_slots).unwrap();
    let a_gen1_purb = seal_purb_chunk(
        &a_send_203.purb_key,
        &a_send_203.dv_mac_key,
        203,
        [0x55; 16],
        0,
        1,
        0,
        a1,
        [0x55; 32],
        b"alice gen-1 after staged_dh_alt",
    )
    .unwrap();

    // Bob MUST decrypt Alice's gen-1 via StagedPq (promoted from staged_pq_dh_recv_alt) and promote!
    let (bob_m203, bob_d203) = open_with_ratchet(&bob, 203, &a_gen1_purb);
    assert_eq!(bob_m203.candidate_kind, RecvCandidateKind::StagedPq);
    assert_eq!(bob_m203.pq_gen, 1);
    assert_eq!(bob_d203.payload, b"alice gen-1 after staged_dh_alt");
    bob.mark_recv_material_consumed(&bob_m203, Some(bob_d203.next_dh_pub))
        .unwrap();
    assert_eq!(bob.pq_generation(), 1);

    // Bob's gen-1 reply decrypts cleanly on Alice.
    let b_send_204 = bob.derive_send_for_epoch(204, num_slots).unwrap();
    let b_gen1_purb = seal_purb_chunk(
        &b_send_204.purb_key,
        &b_send_204.dv_mac_key,
        204,
        [0x66; 16],
        0,
        1,
        0,
        b1,
        [0x66; 32],
        b"bob gen-1 ack",
    )
    .unwrap();
    let (a_m204, a_d204) = open_with_ratchet(&alice, 204, &b_gen1_purb);
    assert_eq!(a_m204.candidate_kind, RecvCandidateKind::StagedPq);
    assert_eq!(a_m204.pq_gen, 1);
    assert_eq!(a_d204.payload, b"bob gen-1 ack");
}

#[test]
fn wave1_cross_flight_initiator_staged_dh_before_accept_converges() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(300);
    let num_slots = DEFAULT_NUM_SLOTS;

    // Alice sends Offer at 301 without rotating DH.
    let offer_bytes = alice.initiate_pq_rekey(301).unwrap();
    let a0 = alice.my_dh_pub();
    let a_send_301 = alice.derive_send_for_epoch(301, num_slots).unwrap();
    let offer_purb = seal_purb_chunk(
        &a_send_301.purb_key,
        &a_send_301.dv_mac_key,
        301,
        [0x11; 16],
        0,
        1,
        0,
        a0,
        [0x11; 32],
        &offer_bytes,
    )
    .unwrap();

    // Bob receives Offer, commits PQ rekey (staging b1), sends Accept at 302 under R_B2A.
    let (bob_m301, bob_d301) = open_with_ratchet(&bob, 301, &offer_purb);
    bob.mark_recv_material_consumed(&bob_m301, Some(bob_d301.next_dh_pub))
        .unwrap();
    let (accept_bytes, commit) = bob.accept_pq_offer(&bob_d301.payload).unwrap();
    bob.commit_pq_rekey(commit, 302).unwrap();
    let b1 = bob.staged_dh_pub().unwrap();
    let b_send_302 = bob.derive_send_for_epoch(302, num_slots).unwrap();
    let accept_purb = seal_purb_chunk(
        &b_send_302.purb_key,
        &b_send_302.dv_mac_key,
        302,
        [0x22; 16],
        0,
        1,
        0,
        b1,
        [0x22; 32],
        &accept_bytes,
    )
    .unwrap();

    // Simultaneously before receiving Accept, Alice stages a1 and sends M_A at 302 under R_A2B.
    let a1 = alice.ensure_staged_dh_pub();
    let a_send_302 = alice.derive_send_for_epoch(302, num_slots).unwrap();
    let ma_purb = seal_purb_chunk(
        &a_send_302.purb_key,
        &a_send_302.dv_mac_key,
        302,
        [0x33; 16],
        0,
        1,
        0,
        a1,
        [0x33; 32],
        b"alice cross-flight dh",
    )
    .unwrap();

    // Bob receives M_A (Current, Some(a1)) BEFORE Alice's gen-1 arrives -> folds DH(a1, b0) into
    // bob.staged_pq_send and moves PQ(DH(R_A2B, b1, a0)) into bob.staged_pq_dh_recv_alt.
    let (bob_m302, bob_d302) = open_with_ratchet(&bob, 302, &ma_purb);
    assert_eq!(bob_m302.candidate_kind, RecvCandidateKind::Current);
    bob.mark_recv_material_consumed(&bob_m302, Some(bob_d302.next_dh_pub))
        .unwrap();

    // Alice receives Accept (Current, Some(b1)) -> moves DH(R_B2A, a1, b0) into staged_recv_alt
    // with staged_recv_alt_peer_dh = Some(b0), then completes PQ rekey.
    let (a_m302, a_d302) = open_with_ratchet(&alice, 302, &accept_purb);
    assert_eq!(a_m302.candidate_kind, RecvCandidateKind::Current);
    alice
        .mark_recv_material_consumed(&a_m302, Some(a_d302.next_dh_pub))
        .unwrap();
    alice.complete_pq_rekey(&a_d302.payload, 302).unwrap();

    // Alice sends gen-1 at 303 -> Bob opens via StagedPqDhAlt and promotes staged_pq_send = DH(PQ(R_B2A), a1, b0).
    let a_send_303 = alice.derive_send_for_epoch(303, num_slots).unwrap();
    let a_gen1_purb = seal_purb_chunk(
        &a_send_303.purb_key,
        &a_send_303.dv_mac_key,
        303,
        [0x44; 16],
        0,
        1,
        0,
        a1,
        [0x44; 32],
        b"alice gen-1",
    )
    .unwrap();
    let (bob_m303, bob_d303) = open_with_ratchet(&bob, 303, &a_gen1_purb);
    assert_eq!(bob_m303.candidate_kind, RecvCandidateKind::StagedPqDhAlt);
    assert_eq!(bob_m303.pq_gen, 1);
    bob.mark_recv_material_consumed(&bob_m303, Some(bob_d303.next_dh_pub))
        .unwrap();
    assert_eq!(bob.pq_generation(), 1);
    assert_eq!(bob.my_dh_pub(), b1);

    // Bob sends gen-1 reply at 304 under DH(PQ(R_B2A), a1, b0): Alice MUST open via StagedPqDhAlt!
    let b_send_304 = bob.derive_send_for_epoch(304, num_slots).unwrap();
    let b_gen1_purb = seal_purb_chunk(
        &b_send_304.purb_key,
        &b_send_304.dv_mac_key,
        304,
        [0x55; 16],
        0,
        1,
        0,
        b1,
        [0x55; 32],
        b"bob gen-1 using prev_peer_dh",
    )
    .unwrap();
    let (a_m304, a_d304) = open_with_ratchet(&alice, 304, &b_gen1_purb);
    assert_eq!(a_m304.candidate_kind, RecvCandidateKind::StagedPqDhAlt);
    assert_eq!(a_m304.pq_gen, 1);
    assert_eq!(a_d304.payload, b"bob gen-1 using prev_peer_dh");
    alice
        .mark_recv_material_consumed(&a_m304, Some(a_d304.next_dh_pub))
        .unwrap();
    assert_eq!(alice.my_dh_pub(), a1);

    // Steady-state roundtrip at 305.
    let a_send_305 = alice.derive_send_for_epoch(305, num_slots).unwrap();
    let a_305_purb = seal_purb_chunk(
        &a_send_305.purb_key,
        &a_send_305.dv_mac_key,
        305,
        [0x66; 16],
        0,
        1,
        0,
        a1,
        [0x66; 32],
        b"converged both directions",
    )
    .unwrap();
    let (bob_m305, bob_d305) = open_with_ratchet(&bob, 305, &a_305_purb);
    assert_eq!(bob_m305.candidate_kind, RecvCandidateKind::Current);
    assert_eq!(bob_m305.pq_gen, 1);
    assert_eq!(bob_d305.payload, b"converged both directions");
}
