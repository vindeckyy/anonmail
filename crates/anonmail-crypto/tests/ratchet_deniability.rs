use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite, MAX_SKIP_EPOCHS},
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler, FLAG_BURN_AFTER_READ,
    },
    CryptoError, DEFAULT_NUM_SLOTS,
};

#[test]
fn pq_invite_handshake_forward_secrecy_and_deniability() {
    let intro_epoch = 100u64;
    let (pending, invite_uri, auth_token) =
        PendingContactInvite::generate(vec!["127.0.0.1:7100".to_string()], intro_epoch).unwrap();

    let accepted = BilateralRatchet::accept_invite_with_options(
        &invite_uri,
        intro_epoch,
        DEFAULT_NUM_SLOTS,
        "",
        Some(&auth_token),
    )
    .unwrap();
    let mut bob = accepted.ratchet;
    let mut alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, intro_epoch, DEFAULT_NUM_SLOTS)
        .unwrap();

    assert_eq!(alice.contact_fingerprint(), bob.contact_fingerprint());
    assert_eq!(alice.safety_number(), bob.safety_number());

    // Alice sends a two-chunk message at epochs 101 and 102.
    let msg_bytes = vec![0x42u8; 4500];
    let (msg_id, merkle_root, slices) = plan_purb_chunks(&msg_bytes, FLAG_BURN_AFTER_READ).unwrap();
    assert_eq!(slices.len(), 2);

    let alice_next_dh = alice.ensure_staged_dh_pub();
    let mut assembler = ChunkAssembler::new();

    for (idx, slice) in slices.iter().enumerate() {
        let ep = 101 + idx as u64;
        let send_mat = alice.derive_send_for_epoch(ep, DEFAULT_NUM_SLOTS).unwrap();
        let purb = seal_purb_chunk(
            &send_mat.purb_key,
            &send_mat.dv_mac_key,
            ep,
            msg_id,
            idx as u16,
            slices.len() as u16,
            FLAG_BURN_AFTER_READ,
            alice_next_dh,
            merkle_root,
            slice,
        )
        .unwrap();

        let candidates = bob.peek_recv_for_epoch(ep, ep, DEFAULT_NUM_SLOTS).unwrap();
        assert_eq!(candidates[0].slot_primary, send_mat.slot_primary);
        assert_eq!(candidates[0].slot_secondary, send_mat.slot_secondary);

        let (decoded, matched_cand) = candidates
            .iter()
            .find_map(|c| {
                open_purb_chunk(&purb, &c.purb_key, &c.dv_mac_key, ep)
                    .ok()
                    .map(|d| (d, c.clone()))
            })
            .expect("Bob must decrypt Alice PURB");
        bob.mark_recv_material_consumed(&matched_cand, Some(decoded.next_dh_pub))
            .unwrap();
        let maybe_full = assembler.push_chunk(ep, decoded).unwrap();
        if idx == 0 {
            assert!(maybe_full.is_none());
        } else {
            let full = maybe_full.expect("second chunk completes commitment assembly");
            assert_eq!(full.payload, msg_bytes);
            assert_eq!(full.flags & FLAG_BURN_AFTER_READ, FLAG_BURN_AFTER_READ);
        }
    }

    // Bob replies at epoch 103, triggering Alice's DH ratchet promotion on receipt.
    let bob_next_dh = bob.ensure_staged_dh_pub();
    let reply_bytes = b"Reply acknowledging rotated DH key";
    let (r_id, r_root, r_slices) = plan_purb_chunks(reply_bytes, 0).unwrap();
    let bob_send = bob.derive_send_for_epoch(103, DEFAULT_NUM_SLOTS).unwrap();
    let reply_purb = seal_purb_chunk(
        &bob_send.purb_key,
        &bob_send.dv_mac_key,
        103,
        r_id,
        0,
        1,
        0,
        bob_next_dh,
        r_root,
        &r_slices[0],
    )
    .unwrap();

    let alice_candidates = alice
        .peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS)
        .unwrap();
    let (decoded_reply, matched_reply) = alice_candidates
        .iter()
        .find_map(|c| {
            open_purb_chunk(&reply_purb, &c.purb_key, &c.dv_mac_key, 103)
                .ok()
                .map(|d| (d, c.clone()))
        })
        .expect("Alice must decrypt Bob reply using staged DH");
    assert!(
        matched_reply.used_staged_dh,
        "Alice should promote staged DH on reply"
    );
    assert_eq!(decoded_reply.payload, reply_bytes);
    alice
        .mark_recv_material_consumed(&matched_reply, Some(decoded_reply.next_dh_pub))
        .unwrap();

    // Forward secrecy: consumed epoch 103 and expired epochs behind MAX_SKIP_EPOCHS are erased.
    assert!(matches!(
        alice.peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(103))
    ));
    let far_epoch = 104 + MAX_SKIP_EPOCHS + 5;
    alice.advance_recv_window(far_epoch);
    let _ = alice
        .peek_recv_for_epoch(far_epoch, far_epoch, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(matches!(
        alice.peek_recv_for_epoch(104, far_epoch, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(104))
    ));

    // Authorship deniability: Bob can locally forge a valid incoming PURB without mutating state.
    let forged_msg = b"Self-authored transcript indistinguishable from Alice";
    let (f_id, f_root, f_slices) = plan_purb_chunks(forged_msg, 0).unwrap();
    let forged_purb = bob
        .forge_incoming_purb_as_recipient(
            104,
            DEFAULT_NUM_SLOTS,
            f_id,
            0,
            1,
            0,
            f_root,
            &f_slices[0],
            None,
            false,
        )
        .unwrap();

    let bob_recv_104 = bob
        .peek_recv_for_epoch(104, 104, DEFAULT_NUM_SLOTS)
        .unwrap();
    let verified = bob_recv_104
        .iter()
        .find_map(|c| open_purb_chunk(&forged_purb, &c.purb_key, &c.dv_mac_key, 104).ok())
        .expect("recipient-forged PURB must satisfy identical AEAD and dv_mac checks");
    assert_eq!(verified.payload, forged_msg);
    assert_ne!(
        verified.next_dh_pub,
        bob.peer_dh_pub(),
        "forged PURB must advertise a fresh DH key matching genuine sender distribution"
    );
    assert_ne!(
        verified.next_dh_pub,
        bob.my_dh_pub(),
        "forged PURB must never reflect recipient my_dh_pub"
    );
}
