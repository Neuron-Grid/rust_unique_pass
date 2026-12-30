#![no_main]

use async_trait::async_trait;
use libfuzzer_sys::fuzz_target;
use rust_unique_pass::{
    ByteStream, GenerationError, MAX_PASSWORD_BYTES, MAX_PASSWORD_CHARS, PasswordStrengthEvaluator,
    Result, RupassArgs, UserInterface, generate_password_flow_with_evaluator, initialize_bundle,
    validate_password_length, zxcvbn_entropy_score,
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

struct DeterministicStream {
    state: u64,
    refills: u8,
    block: [u8; 256],
    available: usize,
    consumed: usize,
}

impl DeterministicStream {
    fn new(input: &[u8]) -> Self {
        let state = input.iter().fold(0x9e37_79b9_7f4a_7c15_u64, |state, byte| {
            state.rotate_left(7) ^ u64::from(*byte).wrapping_mul(0x100_0000_01b3)
        });
        Self {
            state: if state == 0 { 1 } else { state },
            refills: 0,
            block: [0; 256],
            available: 0,
            consumed: 0,
        }
    }
}

impl ByteStream for DeterministicStream {
    fn fill_next_block(&mut self) -> Result<()> {
        if self.refills == 128 {
            return Err(GenerationError::InvalidInput);
        }
        self.refills += 1;
        self.available = self.block.len();
        self.consumed = 0;
        for byte in &mut self.block {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *byte = self.state as u8;
        }
        Ok(())
    }

    fn remaining_bytes(&self) -> &[u8] {
        &self.block[self.consumed..self.available]
    }

    fn consume(&mut self, count: usize) {
        self.consumed += count.min(self.available.saturating_sub(self.consumed));
    }
}

struct QuietUi;

#[async_trait(?Send)]
impl UserInterface for QuietUi {
    async fn prompt(&mut self, _message: &str) -> Result<String> {
        Err(GenerationError::InvalidInput)
    }

    async fn print(&mut self, _message: &str) -> Result<()> {
        Ok(())
    }
}

struct FixedEvaluator;

impl PasswordStrengthEvaluator for FixedEvaluator {
    fn score_entropy(&self, _candidate: &str) -> Result<(u8, f64)> {
        Ok((4, 100.0))
    }
}

fn check_generation(data: &[u8]) {
    let selector = data.first().copied().unwrap_or_default() as usize;
    let use_wide_symbols = data.get(1).is_some_and(|byte| byte & 7 == 0);
    let length = if use_wide_symbols {
        769 + selector
    } else {
        15 + selector % 18
    };
    let symbols = if use_wide_symbols {
        "🌊"
    } else if selector & 1 == 0 {
        "!@#"
    } else {
        "~$%"
    };
    let args = RupassArgs {
        language: None,
        password_length: Some(length),
        all: true,
        no_prompt: true,
        numbers: false,
        no_numbers: false,
        uppercase: false,
        no_uppercase: false,
        lowercase: false,
        no_lowercase: false,
        symbols: false,
        no_symbols: false,
        symbols_set: Some(symbols.into()),
        timeout_ms: 10,
        min_score: 4,
        strict: true,
        show_strength: false,
        quiet: true,
    };
    let bundle =
        initialize_bundle(&args).unwrap_or_else(|_| panic!("fixed fuzz locale init failed"));
    let mut ui = QuietUi;
    let mut rng = DeterministicStream::new(data);
    let report = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread runtime creation failed")
        .block_on(generate_password_flow_with_evaluator(
            &mut ui,
            &bundle,
            &args,
            &FixedEvaluator,
            &mut rng,
        ))
        .unwrap_or_else(|_| panic!("bounded synthetic generation failed"));
    let password = report
        .password
        .as_str()
        .unwrap_or_else(|| panic!("generated password is not valid UTF-8"));
    check_password(password);
    assert!(
        password
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || symbols.contains(ch))
    );
    assert!(password.chars().any(|ch| ch.is_ascii_digit()));
    assert!(password.chars().any(|ch| ch.is_ascii_uppercase()));
    assert!(password.chars().any(|ch| ch.is_ascii_lowercase()));
    assert!(password.chars().any(|ch| symbols.contains(ch)));
    assert!(password.len() <= MAX_PASSWORD_BYTES);
    assert_eq!(password.chars().count(), length);
    assert!(report.reached_target);
}

fuzz_target!(|data: &[u8]| {
    // Lossy UTF-8 replacement can expand each invalid byte to three bytes.
    // Bound input first so one fuzz case cannot allocate an unbounded password.
    if data.len() > MAX_PASSWORD_BYTES + 1 {
        return;
    }
    check_generation(data);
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
