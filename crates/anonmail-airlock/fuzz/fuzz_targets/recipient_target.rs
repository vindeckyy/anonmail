#![no_main]
use anonmail_airlock::sanitizer::{
    sanitize_filename, sanitize_header_value, sanitize_recipient_target,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let fname = sanitize_filename(Some(text), 1);
        assert!(!fname.is_empty() && fname.len() <= 128);
        assert!(!fname.contains('/') && !fname.contains('\\') && !fname.contains(".."));
        assert!(!fname.starts_with('.') && !fname.starts_with('-') && !fname.ends_with('.'));

        let hdr = sanitize_header_value(text, 256);
        assert!(!hdr.contains('\r') && !hdr.contains('\n') && !hdr.contains('\0'));
        assert!(hdr.chars().count() <= 256);

        if let Some(target) = sanitize_recipient_target(text) {
            assert!(!target.bytes().any(|b| b <= 0x20 || b >= 0x7F));
            assert!(!target.contains(".."));
            if target.contains("://") || target.contains('@') {
                assert!(!target.contains("169.254.169.254"));
                assert!(!target.contains("127.0.0.1"));
                assert!(!target.contains("[::1]"));
            }
        }
    }
});
