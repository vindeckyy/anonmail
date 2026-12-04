#![no_main]
use anonmail_airlock::sanitizer::strip_html_to_text;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = strip_html_to_text(text);
    }
});
