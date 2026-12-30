use async_trait::async_trait;
use fluent::{FluentBundle, FluentResource};
use rust_unique_pass::{
    GenerationError, PasswordStrengthEvaluator, Result, RupassArgs, UserInterface,
    generate_password_flow, generate_password_flow_with_evaluator,
};
use std::collections::VecDeque;

mod common;
use common::DeterministicByteStream;

// Mock evaluator for deterministic scenarios
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult<T> = std::result::Result<T, String>;

// Sequence of scores to return; last value repeats
struct MockEvaluator {
    seq: Vec<(u8, f64)>,
    idx: AtomicUsize,
}

impl MockEvaluator {
    fn new(seq: Vec<(u8, f64)>) -> Self {
        Self {
            seq,
            idx: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.idx.load(Ordering::Relaxed)
    }
}

impl PasswordStrengthEvaluator for MockEvaluator {
    fn score_entropy(&self, _pwd: &str) -> Result<(u8, f64)> {
        let i = self.idx.fetch_add(1, Ordering::Relaxed);
        let pos = i.min(self.seq.len().saturating_sub(1));
        Ok(self.seq[pos])
    }
}

// Lightweight UI mock to capture stdout lines
#[derive(Default)]
struct MockUI {
    inputs: VecDeque<String>,
}

impl MockUI {
    fn new(src: Vec<&str>) -> Self {
        Self {
            inputs: src.into_iter().map(String::from).collect(),
        }
    }
}

#[async_trait(?Send)]
impl UserInterface for MockUI {
    async fn prompt(&mut self, _msg: &str) -> Result<String> {
        self.inputs.pop_front().ok_or(GenerationError::InvalidInput)
    }
    async fn print(&mut self, msg: &str) -> Result<()> {
        let _ = msg;
        Ok(())
    }
}

// Use embedded English FTL for bundle
fn mock_bundle() -> TestResult<FluentBundle<FluentResource>> {
    static FTL_ENG: &str = include_str!("../translation/eng.ftl");
    let res =
        FluentResource::try_new(FTL_ENG.to_owned()).map_err(|e| format!("parse eng.ftl: {e:?}"))?;
    let mut bundle = FluentBundle::new(vec![]);
    bundle
        .add_resource(res)
        .map_err(|e| format!("add resource: {e:?}"))?;
    Ok(bundle)
}

fn test_rng(seed: u8) -> DeterministicByteStream {
    DeterministicByteStream::from_seed([seed; 32])
}

fn automation_args(timeout_ms: u64, strict: bool) -> RupassArgs {
    RupassArgs {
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
        timeout_ms,
        min_score: 4,
        strict,
        show_strength: false,
        quiet: false,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn early_exit_when_target_reached() -> TestResult<()> {
    let args = automation_args(1_000, true);
    let evaluator = MockEvaluator::new(vec![(0, 10.0), (0, 12.0), (4, 80.0)]);
    let mut ui = MockUI::default();
    let mut rng = test_rng(7);
    let bundle = mock_bundle()?;

    let report =
        generate_password_flow_with_evaluator(&mut ui, &bundle, &args, &evaluator, &mut rng)
            .await
            .map_err(|e| format!("generation failed: {e}"))?;
    assert_eq!(report.score, 4);
    assert!(report.reached_target);
    assert_eq!(evaluator.call_count(), 3);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn best_effort_when_unmet_non_strict() -> TestResult<()> {
    let args = automation_args(10, false);
    let evaluator = MockEvaluator::new(vec![(3, 57.1)]);
    let mut ui = MockUI::default();
    let mut rng = test_rng(9);
    let bundle = mock_bundle()?;

    let report =
        generate_password_flow_with_evaluator(&mut ui, &bundle, &args, &evaluator, &mut rng)
            .await
            .map_err(|e| format!("generation failed: {e}"))?;
    assert_eq!(report.score, 3);
    assert!((report.entropy_bits - 57.1).abs() < 0.05);
    assert!(!report.reached_target);
    assert!(!report.warnings.is_empty());
    assert!(evaluator.call_count() > 0);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn quiet_output_is_password_only() -> TestResult<()> {
    let args = RupassArgs {
        language: None,
        password_length: Some(15),
        all: false,
        no_prompt: false,
        numbers: true,
        no_numbers: false,
        uppercase: true,
        no_uppercase: false,
        lowercase: true,
        no_lowercase: false,
        symbols: true,
        no_symbols: false,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 2, // allow loose target for speed
        strict: false,
        show_strength: true, // should be ignored in quiet
        quiet: true,
    };

    let mut ui = MockUI::new(vec!["n", "n"]);
    let mut rng = test_rng(0x21);
    let bundle = mock_bundle()?;
    let report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e}"))?;
    // Only the password, no heading nor strength
    assert!(report.header.is_none());
    assert!(report.strength_line.is_none());
    assert!(report.warnings.is_empty());
    assert!(!report.password.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn show_strength_adds_line() -> TestResult<()> {
    let args = RupassArgs {
        language: None,
        password_length: Some(15),
        all: false,
        no_prompt: false,
        numbers: true,
        no_numbers: false,
        uppercase: true,
        no_uppercase: false,
        lowercase: true,
        no_lowercase: false,
        symbols: true,
        no_symbols: false,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 1,
        strict: false,
        show_strength: true,
        quiet: false,
    };
    let mut ui = MockUI::new(vec!["n", "n"]);
    let mut rng = test_rng(0x22);
    let bundle = mock_bundle()?;
    let report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e}"))?;
    assert_eq!(report.header.as_deref(), Some("Password Generation Result"));
    assert!(
        report
            .strength_line
            .as_deref()
            .unwrap_or_default()
            .contains("Strength:")
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn evaluator_injection_is_used_in_flow() -> TestResult<()> {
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
        strict: false,
        show_strength: false,
        quiet: true,
    };

    let evaluator = MockEvaluator::new(vec![(4, 80.0)]);
    let mut ui = MockUI::default();
    let mut rng = test_rng(0x23);
    let bundle = mock_bundle()?;
    generate_password_flow_with_evaluator(&mut ui, &bundle, &args, &evaluator, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e}"))?;
    assert!(evaluator.call_count() > 0);
    Ok(())
}
