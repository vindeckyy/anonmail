#![no_main]
use anonmail_crypto::pq_ratchet::PendingContactInvite;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(bundle) = PendingContactInvite::parse_invite_uri(text) {
            assert_eq!(bundle.ml_kem_ek.len(), 1184);
            assert_ne!(bundle.x25519_pub, [0u8; 32]);
        }
    }
});
