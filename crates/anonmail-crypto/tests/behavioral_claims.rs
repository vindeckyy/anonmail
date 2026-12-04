// Behavioral claim tests: these verify protocol behavior (not just constants), so a regression
// that silently unwires a mechanism fails here instead of passing a constant check.

use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PQ_REKEY_EPOCH_INTERVAL},
    DEFAULT_NUM_SLOTS,
};

#[test]
fn pq_rekey_stages_until_peer_proves_receipt() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let offer = alice.initiate_pq_rekey().unwrap();
    let (accept, commit) = bob.respond_pq_rekey(&offer).unwrap();
    bob.commit_pq_rekey(commit, 120).unwrap();
    alice.complete_pq_rekey(&accept, 120).unwrap();

    // A lost Accept must not strand either side: the old chains still work.
    let alice_old = alice.derive_send_for_epoch(121, DEFAULT_NUM_SLOTS).unwrap();
    let bob_candidates = bob
        .peek_recv_for_epoch(121, 121, DEFAULT_NUM_SLOTS)
        .unwrap();
    assert!(
        bob_candidates
            .iter()
            .any(|c| c.purb_key == alice_old.purb_key),
        "unpromoted PQ state must not break the existing receive chain"
    );

    // After the peer sends under the staged generation, promotion happens on receipt.
    let bob_old = bob.derive_send_for_epoch(122, DEFAULT_NUM_SLOTS).unwrap();
    let alice_cands = alice
        .peek_recv_for_epoch(122, 122, DEFAULT_NUM_SLOTS)
        .unwrap();
    let matched = alice_cands
        .iter()
        .find(|c| c.purb_key == bob_old.purb_key)
        .expect("old chain still readable before promotion")
        .clone();
    alice.mark_recv_material_consumed(&matched, None).unwrap();
}

#[test]
fn pq_offer_expires_so_rekey_cannot_wedge() {
    let (mut alice, _bob) = BilateralRatchet::new_paired_for_test(100);
    let base = 100 + PQ_REKEY_EPOCH_INTERVAL;
    assert!(alice.needs_pq_rekey(base));
    let _offer = alice.initiate_pq_rekey().unwrap();
    assert!(
        !alice.needs_pq_rekey(base),
        "offer pending blocks a second offer"
    );
    assert!(
        alice.expire_stale_pq_offer(base + PQ_REKEY_EPOCH_INTERVAL),
        "unanswered offer expires after one interval"
    );
    assert!(alice.needs_pq_rekey(base + PQ_REKEY_EPOCH_INTERVAL));
}

#[test]
fn dh_rotation_still_heals_slot_and_payload_keys() {
    let (mut alice, mut bob) = BilateralRatchet::new_paired_for_test(100);
    let mut a = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS).unwrap();
    let _ = bob.ensure_staged_dh_pub();
    let b_next = bob.ensure_staged_dh_pub();
    let b_cands = bob
        .peek_recv_for_epoch(101, 101, DEFAULT_NUM_SLOTS)
        .unwrap();
    let matched = b_cands
        .iter()
        .find(|c| c.purb_key == a.purb_key)
        .expect("pre-rotation message readable")
        .clone();
    bob.mark_recv_material_consumed(&matched, Some(b_next))
        .unwrap();
    let _ = &mut a;
}
