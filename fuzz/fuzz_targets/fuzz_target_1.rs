#![no_main]

use libfuzzer_sys::fuzz_target;
use rust_unique_pass::{MAX_PASSWORD_BYTES, MAX_PASSWORD_CHARS, zxcvbn_entropy_score};

fuzz_target!(|data: &[u8]| {
    // Lossy UTF-8 replacement can expand each invalid byte to three bytes.
    // Bound input first so one fuzz case cannot allocate an unbounded password.
    if data.len() > MAX_PASSWORD_BYTES + 1 {
        return;
    }
    let password = String::from_utf8_lossy(data);
    match zxcvbn_entropy_score(&password) {
        Ok((bits, score)) => {
            assert!(!password.is_empty());
            assert!(password.chars().count() <= MAX_PASSWORD_CHARS);
            assert!(password.len() <= MAX_PASSWORD_BYTES);
            assert!(bits.is_finite() && bits >= 0.0);
            assert!(score <= 4);
        }
        Err(_) => {
            assert!(
                password.is_empty()
                    || password.chars().count() > MAX_PASSWORD_CHARS
                    || password.len() > MAX_PASSWORD_BYTES
            );
        }
    }
});
