use async_trait::async_trait;
use rust_unique_pass::{
    GenerationError, PasswordStrengthEvaluator, Result, RupassArgs, UserInterface,
    generate_password_flow_with_evaluator, initialize_bundle,
};

mod common;
use common::DeterministicByteStream;
use std::sync::atomic::{AtomicUsize, Ordering};

struct WeakEvaluator(AtomicUsize);

impl PasswordStrengthEvaluator for WeakEvaluator {
    fn score_entropy(&self, _password: &str) -> Result<(u8, f64)> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok((3, 57.1))
    }
}

type TestResult<T> = std::result::Result<T, String>;

#[derive(Default)]
struct MockUI {}

#[async_trait(?Send)]
impl UserInterface for MockUI {
    async fn prompt(&mut self, _msg: &str) -> Result<String> {
        Err(GenerationError::InvalidInput)
    }

    async fn print(&mut self, msg: &str) -> Result<()> {
        let _ = msg;
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn strict_unmet_returns_error_when_min_score_unreachable() -> TestResult<()> {
    let args = RupassArgs {
        language: None,
        password_length: Some(15),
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
        symbols_set: None,
        timeout_ms: 10,
        min_score: 4,
        strict: true,
        show_strength: false,
        quiet: true,
    };

    let bundle = initialize_bundle(&args).map_err(|e| format!("bundle init failed: {e:?}"))?;
    let mut ui = MockUI::default();
    let mut rng = DeterministicByteStream::from_seed([0x31; 32]);
    let evaluator = WeakEvaluator(AtomicUsize::new(0));
    let res =
        generate_password_flow_with_evaluator(&mut ui, &bundle, &args, &evaluator, &mut rng).await;

    assert!(matches!(res, Err(GenerationError::StrictTargetUnmet)));
    assert!(evaluator.0.load(Ordering::Relaxed) > 0);
    Ok(())
}
