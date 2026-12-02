use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite, MAX_SKIP_EPOCHS},
    purb::{
        open_purb_chunk, plan_purb_chunks, seal_purb_chunk, ChunkAssembler, FLAG_BURN_AFTER_READ,
    },
    CryptoError, DEFAULT_NUM_SLOTS,
};

#[test]
fn pq_invite_handshake_forward_secrecy_and_deniability() {
    let (pending, invite_uri) =
        PendingContactInvite::generate(vec!["127.0.0.1:7100".to_string()]).unwrap();

    let intro_epoch = 100u64;
    let accepted =
        BilateralRatchet::accept_invite(&invite_uri, intro_epoch, DEFAULT_NUM_SLOTS).unwrap();
    let mut bob = accepted.ratchet;
    let mut alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, intro_epoch, DEFAULT_NUM_SLOTS)
        .unwrap();

    // Alice sends a two-chunk message at epochs 101 and 102.
    let msg_bytes = vec![0x42u8; 4500];
    let (msg_id, merkle_root, slices) = plan_purb_chunks(&msg_bytes).unwrap();
    assert_eq!(slices.len(), 2);

    let alice_next_dh = alice.ensure_staged_dh_pub();
    let mut assembler = ChunkAssembler::new();

    for (idx, slice) in slices.iter().enumerate() {
        let ep = 101 + idx as u64;
        let send_mat = alice.derive_send_for_epoch(ep, DEFAULT_NUM_SLOTS).unwrap();
        let purb = seal_purb_chunk(
            &send_mat.purb_key,
            &send_mat.dv_mac_key,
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

        let decoded = candidates
            .iter()
            .find_map(|c| {
                open_purb_chunk(&purb, &c.purb_key, &c.dv_mac_key)
                    .ok()
                    .map(|d| (d, c.used_staged_dh))
            })
            .expect("Bob must decrypt Alice PURB");
        bob.mark_recv_consumed(ep, decoded.1, Some(decoded.0.next_dh_pub));
        let maybe_full = assembler.push_chunk(decoded.0).unwrap();
        if idx == 0 {
            assert!(maybe_full.is_none());
        } else {
            let full = maybe_full.expect("second chunk completes Merkle assembly");
            assert_eq!(full.payload, msg_bytes);
            assert_eq!(full.flags & FLAG_BURN_AFTER_READ, FLAG_BURN_AFTER_READ);
        }
    }

    // Bob replies at epoch 103, triggering Alice's DH ratchet promotion on receipt.
    let bob_next_dh = bob.ensure_staged_dh_pub();
    let reply_bytes = b"Reply acknowledging rotated DH key";
    let (r_id, r_root, r_slices) = plan_purb_chunks(reply_bytes).unwrap();
    let bob_send = bob.derive_send_for_epoch(103, DEFAULT_NUM_SLOTS).unwrap();
    let reply_purb = seal_purb_chunk(
        &bob_send.purb_key,
        &bob_send.dv_mac_key,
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
    let (decoded_reply, used_staged) = alice_candidates
        .iter()
        .find_map(|c| {
            open_purb_chunk(&reply_purb, &c.purb_key, &c.dv_mac_key)
                .ok()
                .map(|d| (d, c.used_staged_dh))
        })
        .expect("Alice must decrypt Bob reply using staged DH");
    assert!(used_staged, "Alice should promote staged DH on reply");
    assert_eq!(decoded_reply.payload, reply_bytes);
    alice.mark_recv_consumed(103, used_staged, Some(decoded_reply.next_dh_pub));

    // Forward secrecy: consumed epoch 103 and expired epochs behind MAX_SKIP_EPOCHS are erased.
    assert!(matches!(
        alice.peek_recv_for_epoch(103, 103, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(103))
    ));
    let far_epoch = 104 + MAX_SKIP_EPOCHS + 5;
    let _ = alice
        .peek_recv_for_epoch(far_epoch, far_epoch, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(matches!(
        alice.peek_recv_for_epoch(104, far_epoch, DEFAULT_NUM_SLOTS),
        Err(CryptoError::EpochExpired(104))
    ));

    // Authorship deniability: Bob can locally forge a cryptographically valid incoming PURB
    // for epoch 104 without Alice ever computing or sending anything.
    let forged_msg = b"Self-authored transcript indistinguishable from Alice";
    let (f_id, f_root, f_slices) = plan_purb_chunks(forged_msg).unwrap();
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
        )
        .unwrap();

    let bob_recv_104 = bob
        .peek_recv_for_epoch(104, 104, DEFAULT_NUM_SLOTS)
        .unwrap();
    let verified = bob_recv_104
        .iter()
        .find_map(|c| open_purb_chunk(&forged_purb, &c.purb_key, &c.dv_mac_key).ok())
        .expect("recipient-forged PURB must satisfy identical AEAD and dv_mac checks");
    assert_eq!(verified.payload, forged_msg);
}
