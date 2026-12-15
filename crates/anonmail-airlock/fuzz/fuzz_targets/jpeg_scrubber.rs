#![no_main]
use anonmail_airlock::sanitizer::scrub_jpeg_metadata;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(clean) = scrub_jpeg_metadata(data) {
        assert!(
            clean.starts_with(&[0xFF, 0xD8]),
            "scrubbed JPEG missing SOI"
        );
        assert!(clean.ends_with(&[0xFF, 0xD9]), "scrubbed JPEG missing EOI");
        // Idempotency: scrubbing an already scrubbed JPEG must succeed identically.
        let twice = scrub_jpeg_metadata(&clean).expect("scrubbed JPEG must remain valid");
        assert_eq!(clean, twice, "JPEG scrubber must be idempotent");
    }
});
