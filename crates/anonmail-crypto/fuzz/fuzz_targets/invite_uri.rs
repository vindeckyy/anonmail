#![no_main]
use anonmail_crypto::pq_ratchet::PendingContactInvite;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = PendingContactInvite::parse_invite_uri(text);
    }
});
