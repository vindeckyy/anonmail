#![no_main]
use anonmail_airlock::fuzz_hooks::{fuzz_http_smuggling, fuzz_imap_parsers, fuzz_smtp_parsers};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz_smtp_parsers(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = fuzz_http_smuggling(text);
        fuzz_imap_parsers(text);
    }
});
