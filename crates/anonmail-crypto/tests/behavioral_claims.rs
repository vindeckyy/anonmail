// Behavioral claim tests: these verify protocol behavior (not just constants), so a regression
// that silently unwires a mechanism fails here instead of passing a constant check.

use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, RecvCandidateKind, PQ_REKEY_EPOCH_INTERVAL},
    CryptoError, DEFAULT_NUM_SLOTS,
};

#[test]
fn pq_rekey_stages_until_peer_proves_receipt_and_recovers_from_lost_accept() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let offer_ep = 100 + PQ_REKEY_EPOCH_INTERVAL;

    // Step 1: Alice initiates Offer #1; Bob encapsulates and commits (stages) without bumping pq_generation.
    let offer1 = alice.initiate_pq_rekey(offer_ep).unwrap();
    let (accept1, commit1) = bob.accept_pq_offer(&offer1).unwrap();
    bob.commit_pq_rekey(commit1, offer_ep + 1).unwrap();
    assert_eq!(alice.pq_generation(), 0);
    assert_eq!(
        bob.pq_generation(),
        0,
        "responder must NOT bump pq_generation before initiator proves receipt of Accept"
    );
    assert!(bob.has_staged_pq_send());

    // Step 2: Simulate LOST Accept #1 — Alice NEVER calls complete_pq_rekey(&accept1).
    // Both live gen-0 chains AND gen-0 DH ratcheting must continue working without premature promotion.
    let bob_staged_dh = bob.ensure_staged_dh_pub();
    let bob_gen0_send = bob
        .derive_send_for_epoch(offer_ep + 2, DEFAULT_NUM_SLOTS)
        .unwrap();
    let alice_cands = alice
        .peek_recv_for_epoch(offer_ep + 2, offer_ep + 2, DEFAULT_NUM_SLOTS)
        .unwrap();
    let a_matched = alice_cands
        .iter()
        .find(|c| c.purb_key == bob_gen0_send.purb_key)
        .expect("lost Accept must not strand Bob -> Alice gen-0 chain")
        .clone();
    alice
        .mark_recv_material_consumed(&a_matched, Some(bob_staged_dh))
        .unwrap();

    // Alice rotates DH on gen-0 and sends back to Bob; Bob decrypts via gen-0 StagedDhPrimary
    // and must NOT prematurely promote staged_pq_send!
    let alice_dh1 = alice.ensure_staged_dh_pub();
    let alice_gen0_send = alice
        .derive_send_for_epoch(offer_ep + 3, DEFAULT_NUM_SLOTS)
        .unwrap();
    let bob_cands = bob
        .peek_recv_for_epoch(offer_ep + 3, offer_ep + 3, DEFAULT_NUM_SLOTS)
        .unwrap();
    let b_matched = bob_cands
        .iter()
        .find(|c| c.purb_key == alice_gen0_send.purb_key)
        .expect("lost Accept must not strand Alice -> Bob gen-0 DH chain")
        .clone();
    assert_eq!(b_matched.candidate_kind, RecvCandidateKind::StagedDhPrimary);
    assert_eq!(b_matched.pq_gen, 0);
    bob.mark_recv_material_consumed(&b_matched, Some(alice_dh1))
        .unwrap();
    assert_eq!(
        bob.pq_generation(),
        0,
        "gen-0 DH promotion must NEVER prematurely promote staged_pq_send"
    );
    assert!(bob.has_staged_pq_send());

    // Step 3: After full TTL, Alice expires Offer #1 and retries Offer #2 (gen 1).
    assert!(!alice.expire_stale_pq_offer(offer_ep));
    assert!(!alice.expire_stale_pq_offer(offer_ep + PQ_REKEY_EPOCH_INTERVAL - 1));
    assert!(alice.expire_stale_pq_offer(offer_ep + PQ_REKEY_EPOCH_INTERVAL));

    let retry_ep = offer_ep + PQ_REKEY_EPOCH_INTERVAL;
    let offer2 = alice.initiate_pq_rekey(retry_ep).unwrap();

    // Stale Accept #1 (wrong ek_hash) MUST be rejected without corrupting Offer #2 or send_tree.
    assert!(matches!(
        alice.complete_pq_rekey(&accept1, retry_ep + 1),
        Err(CryptoError::InvalidPqRekey)
    ));

    // Bob MUST accept retried gen-1 Offer #2 cleanly.
    let (accept2, commit2) = bob.accept_pq_offer(&offer2).unwrap();
    bob.commit_pq_rekey(commit2, retry_ep + 1).unwrap();
    let bob_accept_dh = bob.ensure_staged_dh_pub();
    let bob_acc_mat = bob
        .derive_send_for_epoch(retry_ep + 2, DEFAULT_NUM_SLOTS)
        .unwrap();

    // Alice receives Accept #2 (carrying bob_accept_dh), consumes it, then completes PQ rekey.
    let a_acc_cands = alice
        .peek_recv_for_epoch(retry_ep + 2, retry_ep + 2, DEFAULT_NUM_SLOTS)
        .unwrap();
    let a_acc_match = a_acc_cands
        .iter()
        .find(|c| c.purb_key == bob_acc_mat.purb_key)
        .expect("Alice must decrypt Bob Accept #2")
        .clone();
    alice
        .mark_recv_material_consumed(&a_acc_match, Some(bob_accept_dh))
        .unwrap();
    alice.complete_pq_rekey(&accept2, retry_ep + 2).unwrap();
    assert_eq!(alice.pq_generation(), 1);

    // Step 4: Alice sends gen-1 + fresh DH; Bob promotes BOTH PQ and DH and replies under gen-1 + DH.
    let alice_dh2 = alice.ensure_staged_dh_pub();
    let alice_gen1 = alice
        .derive_send_for_epoch(retry_ep + 3, DEFAULT_NUM_SLOTS)
        .unwrap();
    let bob_gen1_cands = bob
        .peek_recv_for_epoch(retry_ep + 3, retry_ep + 3, DEFAULT_NUM_SLOTS)
        .unwrap();
    let bob_gen1_match = bob_gen1_cands
        .iter()
        .find(|c| c.purb_key == alice_gen1.purb_key)
        .expect("Bob must decrypt Alice gen-1 + DH message")
        .clone();
    assert_eq!(
        bob_gen1_match.candidate_kind,
        RecvCandidateKind::StagedPqDhPrimary
    );
    assert_eq!(bob_gen1_match.pq_gen, 1);
    bob.mark_recv_material_consumed(&bob_gen1_match, Some(alice_dh2))
        .unwrap();
    assert_eq!(bob.pq_generation(), 1);
    assert!(!bob.has_staged_pq_send());

    // Step 5: Bob's promoted gen-1 + DH reply MUST decrypt on Alice.
    let bob_dh2 = bob.ensure_staged_dh_pub();
    let bob_gen1_reply = bob
        .derive_send_for_epoch(retry_ep + 4, DEFAULT_NUM_SLOTS)
        .unwrap();
    let alice_gen1_cands = alice
        .peek_recv_for_epoch(retry_ep + 4, retry_ep + 4, DEFAULT_NUM_SLOTS)
        .unwrap();
    let alice_gen1_match = alice_gen1_cands
        .iter()
        .find(|c| c.purb_key == bob_gen1_reply.purb_key)
        .expect("Alice must decrypt Bob promoted gen-1 + DH reply")
        .clone();
    assert_eq!(
        alice_gen1_match.candidate_kind,
        RecvCandidateKind::StagedPqDhPrimary
    );
    alice
        .mark_recv_material_consumed(&alice_gen1_match, Some(bob_dh2))
        .unwrap();
}

#[test]
fn pq_offer_survives_until_full_ttl_and_expires_cleanly() {
    let (mut alice, _bob) = BilateralRatchet::new_paired_for_test(100);
    let base = 100 + PQ_REKEY_EPOCH_INTERVAL;
    assert!(alice.needs_pq_rekey(base));
    let _offer = alice.initiate_pq_rekey(base).unwrap();
    assert!(
        !alice.needs_pq_rekey(base),
        "pending offer blocks a second offer"
    );
    // Must NOT expire at 0 epochs elapsed, 1 epoch elapsed, or TTL - 1 epochs elapsed.
    assert!(!alice.expire_stale_pq_offer(base));
    assert!(!alice.expire_stale_pq_offer(base + 1));
    assert!(!alice.expire_stale_pq_offer(base + PQ_REKEY_EPOCH_INTERVAL - 1));
    assert!(!alice.needs_pq_rekey(base + PQ_REKEY_EPOCH_INTERVAL - 1));
    // Expires strictly after full PQ_REKEY_EPOCH_INTERVAL since creation.
    assert!(
        alice.expire_stale_pq_offer(base + PQ_REKEY_EPOCH_INTERVAL),
        "unanswered offer expires after one full interval"
    );
    assert!(alice.needs_pq_rekey(base + PQ_REKEY_EPOCH_INTERVAL));
}

#[test]
fn dh_rotation_heals_slot_and_payload_keys_and_rejects_staged_reflection() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let mut compromised_bob = bob.clone();

    let a_next = alice.ensure_staged_dh_pub();
    let a_send_101 = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();

    // Staging Bob's own DH key and reflecting it back to Bob must be rejected as InvalidKey.
    let b_own_staged = bob.ensure_staged_dh_pub();
    let b_cands = bob
        .peek_recv_for_epoch(101, 101, DEFAULT_NUM_SLOTS)
        .unwrap();
    let matched = b_cands
        .iter()
        .find(|c| c.purb_key == a_send_101.purb_key)
        .expect("pre-rotation message readable")
        .clone();
    assert!(
        matches!(
            bob.mark_recv_material_consumed(&matched, Some(b_own_staged)),
            Err(CryptoError::InvalidKey)
        ),
        "reflecting Bob's own staged DH key must fail closed"
    );

    // Honest peer DH key (a_next) rotates Bob's send chain and heals both slots and keys.
    bob.mark_recv_material_consumed(&matched, Some(a_next))
        .unwrap();
    let healed_102 = bob.derive_send_for_epoch(102, DEFAULT_NUM_SLOTS).unwrap();
    let stale_102 = compromised_bob
        .derive_send_for_epoch(102, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert_ne!(healed_102.purb_key, stale_102.purb_key);
    assert_ne!(healed_102.dv_mac_key, stale_102.dv_mac_key);
    assert_ne!(
        (healed_102.slot_primary, healed_102.slot_secondary),
        (stale_102.slot_primary, stale_102.slot_secondary)
    );

    // Alice decrypts Bob's healed epoch-102 message via her staged DH receive tree.
    let alice_102 = alice
        .peek_recv_for_epoch(102, 102, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(alice_102
        .iter()
        .any(|c| c.used_staged_dh && c.purb_key == healed_102.purb_key));
}
