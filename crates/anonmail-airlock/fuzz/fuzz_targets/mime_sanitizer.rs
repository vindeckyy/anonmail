#![no_main]
use anonmail_airlock::sanitizer::{is_active_attachment, render_local_rfc5322, sanitize_rfc5322};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((_rcpts, env)) = sanitize_rfc5322(data, 1000, &["bob@anon.local".to_string()]) {
        // Re-sanitizing an already sanitized envelope must preserve core header/attachment invariants.
        let (from_alias, _to_alias, clean) =
            env.validate_and_sanitize_inbound_with_aliases("alice\r\nX-Injected: 1", "bob");
        assert!(!from_alias.contains('\r') && !from_alias.contains('\n'));
        assert!(!clean.subject.contains('\r') && !clean.subject.contains('\n'));
        for att in &clean.attachments {
            assert!(
                !is_active_attachment(&att.content_type, &att.filename, &att.data),
                "active attachment survived sanitization: {} ({})",
                att.filename,
                att.content_type
            );
        }
        let rendered = render_local_rfc5322(1, &from_alias, &clean, 30_000);
        assert!(
            !rendered.contains("\r\r\n"),
            "double CR emitted in RFC 5322 render"
        );
        assert!(
            !rendered.contains("X-Injected:"),
            "header injection survived render"
        );
        // Headers section must be pure 7-bit ASCII (RFC 2047 encoded when needed).
        if let Some((hdrs, _)) = rendered.split_once("\r\n\r\n") {
            assert!(
                hdrs.is_ascii(),
                "non-ASCII byte emitted in RFC 5322 header block"
            );
        }
    }
});
