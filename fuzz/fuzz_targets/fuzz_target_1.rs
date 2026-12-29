#![no_main]

use libfuzzer_sys::fuzz_target;
use rust_unique_pass::{
    MAX_PASSWORD_BYTES, MAX_PASSWORD_CHARS, validate_password_length, zxcvbn_entropy_score,
};

const LENGTHS: [usize; 12] = [0, 1, 14, 15, 16, 100, 767, 768, 769, 1023, 1024, 1025];
const WIDTHS: [char; 4] = ['a', 'é', '界', '🌊'];

fn check_password(password: &str) {
    let length = password.chars().count();
    assert_eq!(
        validate_password_length(length).is_ok(),
        (15..=MAX_PASSWORD_CHARS).contains(&length)
    );
    match zxcvbn_entropy_score(password) {
        Ok((bits, score)) => {
            assert!(length > 0);
            assert!(length <= MAX_PASSWORD_CHARS);
            assert!(password.len() <= MAX_PASSWORD_BYTES);
            assert!(bits.is_finite() && bits >= 0.0);
            assert!(score <= 4);
        }
        Err(_) => {
            assert!(
                password.is_empty()
                    || length > MAX_PASSWORD_CHARS
                    || password.len() > MAX_PASSWORD_BYTES
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Lossy UTF-8 replacement can expand each invalid byte to three bytes.
    // Bound input first so one fuzz case cannot allocate an unbounded password.
    if data.len() > MAX_PASSWORD_BYTES + 1 {
        return;
    }
    let password = String::from_utf8_lossy(data);
    check_password(&password);

    if let Some((&length_selector, selectors)) = data.split_first() {
        let length = LENGTHS[length_selector as usize % LENGTHS.len()];
        let width_selectors = if selectors.is_empty() {
            data
        } else {
            selectors
        };
        let password: String = width_selectors
            .iter()
            .cycle()
            .take(length)
            .map(|byte| WIDTHS[*byte as usize % WIDTHS.len()])
            .collect();

        check_password(&password);
    }
});
