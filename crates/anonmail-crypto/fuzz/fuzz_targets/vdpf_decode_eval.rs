#![no_main]
use anonmail_crypto::{
    vdpf::{VdpfKey, VDPF_VERIFY_CS_LEN},
    CryptoError, MAX_DOMAIN_BITS, PURB_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = postcard::from_bytes::<VdpfKey>(data) {
        match key.validate() {
            Ok(()) => {
                assert!((3..=MAX_DOMAIN_BITS).contains(&key.domain_bits));
                assert!(key.root_t <= 1);
                assert_eq!(key.tree_cws.len(), key.domain_bits as usize);
                assert_eq!(key.payload_cw.len(), PURB_LEN);
                assert_ne!(key.verify_cs, [0u8; VDPF_VERIFY_CS_LEN]);
                let expected_cw = key.cw_digest().expect("validated key must hash cw_digest");

                // Bound slab expansion depth to keep fuzz iterations fast.
                if key.domain_bits <= 8 {
                    let num_slots = 1usize << key.domain_bits;
                    let mut delta = vec![[0u8; PURB_LEN]; num_slots];
                    let (pi, cw) = key
                        .eval_and_prove_for_peer(key.root_t, &mut delta)
                        .expect("validated key must evaluate for its own peer_bit");
                    assert_eq!(cw, expected_cw);
                    assert_ne!(pi, [0u8; 32]);
                    assert!(matches!(
                        key.eval_and_prove_for_peer(key.root_t ^ 1, &mut delta),
                        Err(CryptoError::MalformedVdpfKey)
                    ));
                    assert!(matches!(
                        key.eval_and_prove_for_peer(2, &mut delta),
                        Err(CryptoError::MalformedVdpfKey)
                    ));
                    assert!(matches!(
                        key.eval_and_prove(&mut delta[..num_slots - 1]),
                        Err(CryptoError::SlabLengthMismatch { .. })
                    ));
                }
            }
            Err(_) => {
                assert!(key.cw_digest().is_err());
                assert!(key.eval_and_prove_for_peer(0, &mut []).is_err());
            }
        }
    }

    if data.len() >= 4 {
        let domain_bits = 3 + (data[0] % 4);
        let num_slots = 1usize << domain_bits;
        let alpha = (data[1] as usize) % num_slots;
        let payload = [data[2]; PURB_LEN];
        let (k0, k1) =
            VdpfKey::generate_write(alpha, domain_bits, &payload).expect("valid write params");
        assert_eq!(k0.salt, k1.salt);
        let mut s0 = vec![[0u8; PURB_LEN]; num_slots];
        let mut s1 = vec![[0u8; PURB_LEN]; num_slots];
        let (pi0, cw0) = k0.eval_and_prove_for_peer(0, &mut s0).expect("eval k0");
        let (pi1, cw1) = k1.eval_and_prove_for_peer(1, &mut s1).expect("eval k1");
        assert_eq!(pi0, pi1);
        assert_eq!(cw0, cw1);
        for idx in 0..num_slots {
            let mut combined = [0u8; PURB_LEN];
            for b in 0..PURB_LEN {
                combined[b] = s0[idx][b] ^ s1[idx][b];
            }
            if idx == alpha {
                assert_eq!(combined, payload);
            } else {
                assert_eq!(combined, [0u8; PURB_LEN]);
            }
        }
    }
});
