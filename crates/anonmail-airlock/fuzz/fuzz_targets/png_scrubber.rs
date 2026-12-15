#![no_main]
use anonmail_airlock::sanitizer::scrub_png_metadata;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(clean) = scrub_png_metadata(data) {
        assert!(
            clean.starts_with(b"\x89PNG\r\n\x1a\n"),
            "scrubbed PNG missing signature"
        );
        assert!(clean.len() >= 8 + 12 + 13 + 12, "scrubbed PNG too short");
        assert_eq!(&clean[12..16], b"IHDR", "scrubbed PNG must begin with IHDR");
        // Idempotency: scrubbing an already scrubbed PNG must succeed identically.
        let twice = scrub_png_metadata(&clean).expect("scrubbed PNG must remain valid");
        assert_eq!(clean, twice, "PNG scrubber must be idempotent");
    }
});
