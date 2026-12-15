#![no_main]
use anonmail_airlock::sanitizer::strip_html_to_text;
use libfuzzer_sys::fuzz_target;

fn is_forbidden_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let out = strip_html_to_text(text);
        // Security invariants: no NUL, CR, control chars (except \n/\t), or bidi overrides.
        for ch in out.chars() {
            assert_ne!(ch, '\0', "NUL leaked from strip_html_to_text");
            assert_ne!(ch, '\r', "CR leaked from strip_html_to_text");
            assert!(
                !is_forbidden_bidi(ch),
                "bidi control char leaked: U+{:04X}",
                ch as u32
            );
            assert!(
                !ch.is_control() || ch == '\n' || ch == '\t',
                "control char leaked: U+{:04X}",
                ch as u32
            );
        }
        let lower = out.to_ascii_lowercase();
        assert!(
            !lower.contains("javascript:"),
            "javascript: URI survived HTML stripping"
        );
        assert!(
            !lower.contains("vbscript:"),
            "vbscript: URI survived HTML stripping"
        );
        assert!(
            !lower.contains("@import"),
            "@import survived HTML stripping"
        );
        assert!(!lower.contains("url("), "CSS url() survived HTML stripping");
    }
});
