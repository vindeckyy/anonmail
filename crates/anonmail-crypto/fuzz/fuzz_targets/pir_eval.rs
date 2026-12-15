#![no_main]
use anonmail_crypto::{
    pir::{
        eval_pir_batch, eval_pir_mask, pir_req_frame_bytes, recombine_pir, PirMask, PirQueryPair,
        FIXED_PIR_BATCH_SIZE, MAX_PIR_SLOTS,
    },
    CryptoError, MAX_DOMAIN_BITS, PURB_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Dynamic PIR frame sizing invariants across all u8 domain_bits.
    let d_raw = data[0];
    match pir_req_frame_bytes(d_raw) {
        Ok(frame) => {
            assert!((3..=MAX_DOMAIN_BITS).contains(&d_raw));
            assert!(frame >= 1024 && frame.is_multiple_of(256));
        }
        Err(CryptoError::InvalidDomainBits(got)) => {
            assert_eq!(got, d_raw);
            assert!(!(3..=MAX_DOMAIN_BITS).contains(&d_raw));
        }
        Err(_) => panic!("unexpected error variant from pir_req_frame_bytes"),
    }

    // 2. Slot upper-bound / power-of-two checks (must never OOM on arbitrary num_slots).
    if data.len() >= 8 {
        let raw_slots = u64::from_le_bytes(data[0..8].try_into().unwrap()) as usize;
        let valid_slots = (8..=MAX_PIR_SLOTS).contains(&raw_slots) && raw_slots.is_power_of_two();
        match PirQueryPair::checked_mask_byte_len(raw_slots) {
            Ok(bytes) => {
                assert!(valid_slots);
                assert_eq!(bytes, raw_slots / 8);
            }
            Err(CryptoError::InvalidPirMask) => {
                assert!(!valid_slots);
                assert_eq!(PirQueryPair::mask_byte_len(raw_slots), 0);
                assert!(matches!(
                    PirQueryPair::generate(0, raw_slots),
                    Err(CryptoError::InvalidPirMask)
                ));
            }
            Err(_) => panic!("unexpected error variant from checked_mask_byte_len"),
        }
    }

    // 3. End-to-end PIR recovery and error-handling invariants on small slabs (d = 3..=6).
    let d = 3 + (data[0] % 4);
    let num_slots = 1usize << d;
    let mut slab = vec![[0u8; PURB_LEN]; num_slots];
    for (idx, slot) in slab.iter_mut().enumerate() {
        let fill = data[idx % data.len()].wrapping_add(idx as u8);
        slot.fill(fill);
    }

    let target = if data.len() > 1 {
        (data[1] as usize) % num_slots
    } else {
        0
    };
    let (q0, q1) = PirQueryPair::generate(target, num_slots).expect("valid PIR query");
    assert_eq!(q0.len(), num_slots / 8);
    assert_eq!(q1.len(), num_slots / 8);

    // Verify exact 1-bit XOR difference at target slot and postcard transparency.
    let mut diff_count = 0usize;
    for i in 0..num_slots {
        let b0 = (q0[i / 8] >> (i % 8)) & 1;
        let b1 = (q1[i / 8] >> (i % 8)) & 1;
        if b0 != b1 {
            assert_eq!(i, target);
            diff_count += 1;
        }
    }
    assert_eq!(diff_count, 1);

    let wire = postcard::to_stdvec(&q0).expect("serialize PirMask");
    let decoded: PirMask = postcard::from_bytes(&wire).expect("deserialize PirMask");
    assert_eq!(decoded, q0);

    let (c0_a, c1_a) = PirQueryPair::generate_chaff(num_slots).expect("chaff");
    let (c0_b, c1_b) = PirQueryPair::generate_chaff(num_slots).expect("chaff");
    let (c0_c, c1_c) = PirQueryPair::generate_chaff(num_slots).expect("chaff");

    let r0 = eval_pir_batch(&slab, &[q0, c0_a, c0_b, c0_c]).expect("eval batch 0");
    let r1 = eval_pir_batch(&slab, &[q1, c1_a, c1_b, c1_c]).expect("eval batch 1");
    assert_eq!(r0.len(), FIXED_PIR_BATCH_SIZE);
    assert_eq!(recombine_pir(&r0[0], &r1[0]), slab[target]);

    // Wrong mask length and wrong batch size must always fail cleanly.
    let mut bad_len = vec![0u8; (num_slots / 8) + 1];
    if !data.is_empty() {
        bad_len[0] = data[0];
    }
    assert!(matches!(
        eval_pir_mask(&slab, &bad_len),
        Err(CryptoError::InvalidPirMask)
    ));
    assert!(matches!(
        eval_pir_batch(&slab, &[bad_len]),
        Err(CryptoError::InvalidPirMask)
    ));
});
