#![no_main]
use anonmail_airlock::sanitizer::{
    sanitize_filename, sanitize_header_value, sanitize_recipient_target,
};
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;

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

            let authority = if let Some(rest) = target
                .strip_prefix("http://")
                .or_else(|| target.strip_prefix("https://"))
            {
                rest.split_once('/').map(|(auth, _)| auth)
            } else {
                target.split_once('@').map(|(_, dom)| dom)
            };
            if let Some(auth) = authority {
                let host = if let Some(rest) = auth.strip_prefix('[') {
                    rest.split_once(']').map(|(h, _)| h).unwrap_or(auth)
                } else {
                    auth.rsplit_once(':').map(|(h, _)| h).unwrap_or(auth)
                };
                assert_ne!(host, "169.254.169.254");
                assert_ne!(host, "127.0.0.1");
                assert_ne!(host, "::1");
                assert_ne!(host, "::ffff:169.254.169.254");
                assert_ne!(host, "localhost");
                if let Ok(ip) = host.parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) => {
                            assert!(
                                !v4.is_loopback()
                                    && !v4.is_private()
                                    && !v4.is_link_local()
                                    && !v4.is_unspecified()
                            );
                        }
                        IpAddr::V6(v6) => {
                            assert!(
                                !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast()
                            );
                            if let Some(mapped) = v6.to_ipv4_mapped() {
                                assert!(
                                    !mapped.is_loopback()
                                        && !mapped.is_private()
                                        && !mapped.is_link_local()
                                );
                            }
                        }
                    }
                }
            }
        }
    }
});
