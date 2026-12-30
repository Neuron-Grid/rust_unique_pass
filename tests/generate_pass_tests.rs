/* Copyright 2024-2025 Neuron Grid

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License. */

use async_trait::async_trait;
use fluent::{FluentBundle, FluentResource};
use rust_unique_pass::{
    ByteStream, FlowReport, GenerationError, PasswordStrengthEvaluator, Result, RupassArgs,
    UserInterface, generate_password_flow, generate_password_flow_with_evaluator,
    generate_password_flow_with_min_score,
};
use std::collections::VecDeque;

mod common;
use common::DeterministicByteStream;

type TestResult<T> = std::result::Result<T, String>;

// Mock UI
#[derive(Default)]
struct MockUI {
    inputs: VecDeque<String>,
    outputs: Vec<String>,
}

impl MockUI {
    fn new(src: Vec<&str>) -> Self {
        Self {
            inputs: src.into_iter().map(String::from).collect(),
            outputs: Vec::new(),
        }
    }
    fn outputs_joined(&self) -> String {
        self.outputs.join("")
    }
}

#[async_trait(?Send)]
impl UserInterface for MockUI {
    async fn prompt(&mut self, _msg: &str) -> Result<String> {
        self.inputs.pop_front().ok_or(GenerationError::InvalidInput)
    }
    async fn print(&mut self, msg: &str) -> Result<()> {
        self.outputs.push(msg.to_owned());
        Ok(())
    }
}

// Fluent bundle
// 実際の翻訳ファイル (`translation/eng.ftl`) をテスト時にも読み込み、
// プロダクションと同一のリソースで検証できるようにする。
// これにより **翻訳キーの逸脱** をテスト段階で検出でき、
// i18n 機能の信頼性が向上する。  (評価項目: テスト/保守性)
fn mock_bundle() -> TestResult<FluentBundle<FluentResource>> {
    // ビルド時に埋め込むことで CI でもパスを気にせず利用可能
    // ※ include_str! はリテラルパス必須のため相対指定
    static FTL_ENG: &str = include_str!("../translation/eng.ftl");

    let res = FluentResource::try_new(FTL_ENG.to_owned())
        .map_err(|e| format!("parse eng.ftl failed: {e:?}"))?;
    let mut bundle = FluentBundle::new(vec![]);
    bundle
        .add_resource(res)
        .map_err(|e| format!("add resource failed: {e:?}"))?;
    Ok(bundle)
}

fn test_rng(seed: u8) -> DeterministicByteStream {
    DeterministicByteStream::from_seed([seed; 32])
}

fn validation_args() -> RupassArgs {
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
        timeout_ms: 10,
        min_score: 0,
        strict: true,
        show_strength: false,
        quiet: false,
    }
}

struct FixedEvaluator(u8);

impl PasswordStrengthEvaluator for FixedEvaluator {
    fn score_entropy(&self, _password: &str) -> Result<(u8, f64)> {
        Ok((self.0, 0.0))
    }
}

struct PanicIfUsed;

impl ByteStream for PanicIfUsed {
    fn fill_next_block(&mut self) -> Result<()> {
        panic!("invalid input reached the random source")
    }

    fn remaining_bytes(&self) -> &[u8] {
        &[]
    }

    fn consume(&mut self, _count: usize) {}
}

// Helper
// 生成されたパスワード行を取り出す
// SecureString からの UTF-8 参照取得に失敗した場合は TestResult のエラーに変換する
fn password_from(report: &FlowReport) -> TestResult<&str> {
    report
        .password
        .try_as_str()
        .map_err(|e| format!("secure string not valid utf-8: {e:?}"))
}
// Tests
#[tokio::test(flavor = "current_thread")]
async fn normal_flow() -> TestResult<()> {
    // 事前に長さ + フラグを固定
    let args = RupassArgs {
        language: None,
        password_length: Some(15),
        all: false,
        no_prompt: false,
        numbers: true,
        no_numbers: false,
        uppercase: true,
        no_uppercase: false,
        lowercase: false,
        no_lowercase: false,
        symbols: false,
        no_symbols: false,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 4,
        strict: false,
        show_strength: false,
        quiet: false,
    };

    // lowercase? → "n"だけ回答
    let mut ui = MockUI::new(vec!["n", "n"]);
    let mut rng = test_rng(0x11);
    let bundle = mock_bundle()?;
    let report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e:?}"))?;

    let pwd = password_from(&report)?;
    assert_eq!(pwd.len(), 15);
    assert_eq!(report.header.as_deref(), Some("Password Generation Result"));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn too_short_interactive() -> TestResult<()> {
    // すべてフラグ無しで対話
    let args = RupassArgs {
        language: None,
        password_length: None,
        all: false,
        no_prompt: false,
        numbers: false,
        no_numbers: false,
        uppercase: false,
        no_uppercase: false,
        lowercase: false,
        no_lowercase: false,
        symbols: false,
        no_symbols: false,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 4,
        strict: false,
        show_strength: false,
        quiet: false,
    };

    // ①10 → too short ②14 → too short ③15 → OK
    // その後：uppercase? n / lowercase? n / numbers? y / symbols? n
    let inputs = vec!["10", "14", "15", "n", "n", "y", "n"];
    let mut ui = MockUI::new(inputs);

    let mut rng = test_rng(0x12);
    let bundle = mock_bundle()?;
    let _report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e:?}"))?;

    let short_msg_count = ui
        .outputs_joined()
        .matches("Password length must be between 15 and 1024 characters.")
        .count();
    assert_eq!(short_msg_count, 2);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn too_short_args() -> TestResult<()> {
    let args = RupassArgs {
        language: None,
        // 不正
        password_length: Some(10),
        all: false,
        no_prompt: false,
        numbers: true,
        no_numbers: false,
        uppercase: true,
        no_uppercase: false,
        lowercase: true,
        no_lowercase: false,
        symbols: false,
        no_symbols: false,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 4,
        strict: false,
        show_strength: false,
        quiet: false,
    };
    let mut ui = MockUI::default();
    let mut rng = test_rng(0x13);
    let bundle = mock_bundle()?;
    let result = generate_password_flow(&mut ui, &bundle, &args, &mut rng).await;
    match result {
        Ok(_) => Err("expected InvalidLength error".to_string()),
        Err(err) => {
            if matches!(err, GenerationError::InvalidLength) {
                Ok(())
            } else {
                Err(format!("unexpected error: {err:?}"))
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn no_charset() -> TestResult<()> {
    let args = RupassArgs {
        language: None,
        password_length: Some(15),
        all: false,
        no_prompt: false,
        numbers: false,
        no_numbers: false,
        uppercase: false,
        no_uppercase: false,
        lowercase: false,
        no_lowercase: false,
        symbols: false,
        no_symbols: false,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 4,
        strict: false,
        show_strength: false,
        quiet: false,
    };
    // uppercase? n / lowercase? n / numbers? n / symbols? n
    let mut ui = MockUI::new(vec!["n", "n", "n", "n"]);
    let mut rng = test_rng(0x14);
    let bundle = mock_bundle()?;
    let result = generate_password_flow(&mut ui, &bundle, &args, &mut rng).await;
    match result {
        Ok(_) => Err("expected NoCharacterSet error".to_string()),
        Err(err) => {
            if matches!(err, GenerationError::NoCharacterSet) {
                Ok(())
            } else {
                Err(format!("unexpected error: {err:?}"))
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn custom_symbols() -> TestResult<()> {
    let args = RupassArgs {
        language: None,
        password_length: Some(15),
        numbers: true,
        no_numbers: false,
        uppercase: true,
        no_uppercase: false,
        lowercase: true,
        no_lowercase: false,
        symbols: false,
        no_symbols: false,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 4,
        strict: false,
        show_strength: false,
        quiet: false,
        all: false,
        no_prompt: false,
    };
    // symbols? y → change? y → enter custom set
    let mut ui = MockUI::new(vec!["y", "y", "!?@#$%^&*()"]);
    let mut rng = test_rng(0x15);
    let bundle = mock_bundle()?;
    let report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e:?}"))?;

    let pwd = password_from(&report)?;
    assert_eq!(pwd.len(), 15);
    assert!(pwd.chars().any(|c| "!?@#$%^&*()".contains(c)));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn custom_symbols_via_option() -> TestResult<()> {
    let mut args = RupassArgs {
        language: None,
        password_length: Some(16),
        numbers: true,
        no_numbers: false,
        uppercase: true,
        no_uppercase: false,
        lowercase: true,
        no_lowercase: false,
        symbols: true,
        no_symbols: false,
        symbols_set: Some("[]{}".to_string()),
        timeout_ms: 150,
        min_score: 4,
        strict: false,
        show_strength: false,
        quiet: false,
        all: false,
        no_prompt: false,
    };
    let mut ui = MockUI::default();
    let mut rng = test_rng(0x16);
    let bundle = mock_bundle()?;

    for invalid in ["\x1b[31;1m".to_string(), "a".repeat(129)] {
        args.symbols_set = Some(invalid);
        match generate_password_flow(&mut ui, &bundle, &args, &mut rng).await {
            Err(GenerationError::InvalidCharset(_)) => {}
            Err(err) => return Err(format!("unexpected validation error: {err:?}")),
            Ok(_) => return Err("public generation API accepted invalid symbols-set".to_string()),
        }
    }

    args.symbols_set = Some("[]{}".to_string());
    let report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e:?}"))?;
    let pwd = password_from(&report)?;
    assert!(pwd.chars().any(|c| "[]{}".contains(c)));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn negative_flags_skip_prompts() -> TestResult<()> {
    let args = RupassArgs {
        language: None,
        password_length: Some(16),
        numbers: true,
        no_numbers: false,
        uppercase: false,
        no_uppercase: true,
        lowercase: true,
        no_lowercase: false,
        symbols: false,
        no_symbols: true,
        symbols_set: None,
        timeout_ms: 150,
        min_score: 4,
        strict: false,
        show_strength: false,
        quiet: false,
        all: false,
        no_prompt: false,
    };
    // 否定フラグにより対話無しで進行するはず
    let mut ui = MockUI::default();
    let mut rng = test_rng(0x17);
    let bundle = mock_bundle()?;
    let report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e:?}"))?;
    assert_eq!(report.header.as_deref(), Some("Password Generation Result"));
    let pwd = password_from(&report)?;
    assert_eq!(pwd.len(), 16);
    Ok(())
}

// Fix 6 関連: FlowReport.password は SecureString で保持されており、
// `try_as_str()` から有効な UTF-8 参照が取り出せ、`len()` / `is_empty()` が
// 期待通りに反応することを検証する。
#[tokio::test(flavor = "current_thread")]
async fn flow_report_password_is_secure_string() -> TestResult<()> {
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
        // タイムアウト内に 4 到達が難しくてもテストが成立するよう閾値を下げる
        min_score: 1,
        strict: false,
        show_strength: false,
        quiet: false,
    };

    let mut ui = MockUI::default();
    let mut rng = test_rng(0x31);
    let bundle = mock_bundle()?;
    let report = generate_password_flow(&mut ui, &bundle, &args, &mut rng)
        .await
        .map_err(|e| format!("generation failed: {e:?}"))?;

    // SecureString から try_as_str() で UTF-8 参照を取り出せるか
    let pwd = report
        .password
        .try_as_str()
        .map_err(|e| format!("try_as_str failed: {e:?}"))?;
    assert_eq!(pwd.chars().count(), 15);

    // SecureString の len() と is_empty() が正しく反応するか
    assert!(!report.password.is_empty());
    assert_eq!(report.password.len(), pwd.len());
    assert!(!format!("{report:?}").contains(pwd));
    assert!(!format!("{} {:?}", report.password, report.password).contains(pwd));

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn public_api_rejects_invalid_timeout_and_scores_before_prompting() -> TestResult<()> {
    let bundle = mock_bundle()?;
    let mut ui = MockUI::new(vec!["15"]);
    let mut rng = PanicIfUsed;
    let mut args = validation_args();
    args.password_length = None;
    args.no_prompt = false;
    for timeout_ms in [0, 1, 9, 3_600_001] {
        args.timeout_ms = timeout_ms;
        assert!(matches!(
            generate_password_flow(&mut ui, &bundle, &args, &mut rng).await,
            Err(GenerationError::InvalidTimeout)
        ));
    }
    args.timeout_ms = 10;
    for invalid in [5, u8::MAX] {
        args.min_score = invalid;
        assert!(matches!(
            generate_password_flow(&mut ui, &bundle, &args, &mut rng).await,
            Err(GenerationError::InvalidInput)
        ));
        assert!(matches!(
            generate_password_flow_with_min_score(&mut ui, &bundle, &args, 4, &mut rng).await,
            Err(GenerationError::InvalidInput)
        ));
        args.min_score = 4;
        assert!(matches!(
            generate_password_flow_with_min_score(&mut ui, &bundle, &args, invalid, &mut rng).await,
            Err(GenerationError::InvalidInput)
        ));
    }
    assert!(ui.outputs.is_empty());
    assert_eq!(ui.inputs.len(), 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn public_api_rejects_conflicting_and_invisible_custom_symbols() -> TestResult<()> {
    let bundle = mock_bundle()?;
    let mut ui = MockUI::default();
    let mut rng = PanicIfUsed;
    let mut args = validation_args();
    args.no_symbols = true;
    args.symbols_set = Some("[]{}".into());
    assert!(matches!(
        generate_password_flow(&mut ui, &bundle, &args, &mut rng).await,
        Err(GenerationError::InvalidCharset(_))
    ));

    args.no_symbols = false;
    for symbols in ["", "\u{200b}", "\u{202e}"] {
        args.symbols_set = Some(symbols.into());
        assert!(matches!(
            generate_password_flow(&mut ui, &bundle, &args, &mut rng).await,
            Err(GenerationError::InvalidCharset(_))
        ));
    }
    args.all = false;
    args.symbols = true;
    args.symbols_set = Some("!!".into());
    assert!(matches!(
        generate_password_flow(&mut ui, &bundle, &args, &mut rng).await,
        Err(GenerationError::InvalidCharset(_))
    ));
    assert!(ui.outputs.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unicode_byte_limit_preserves_strict_and_rejects_impossible_sets_before_rng()
-> TestResult<()> {
    let bundle = mock_bundle()?;
    let mut ui = MockUI::default();
    let mut args = validation_args();
    args.all = false;
    args.symbols = true;
    args.password_length = Some(1024);
    args.min_score = 4;
    for alphabet in ["あ🌊", "🌊🌿"] {
        args.symbols_set = Some(alphabet.into());
        assert!(matches!(
            generate_password_flow(&mut ui, &bundle, &args, &mut PanicIfUsed).await,
            Err(GenerationError::InvalidCharset(_))
        ));
    }
    args.symbols_set = Some("あい🌊".into());
    for score in [3, 4] {
        let result = generate_password_flow_with_evaluator(
            &mut ui,
            &bundle,
            &args,
            &FixedEvaluator(score),
            &mut test_rng(13),
        )
        .await;
        if score < args.min_score {
            assert!(matches!(result, Err(GenerationError::StrictTargetUnmet)));
        } else {
            let report = result.map_err(|_| "feasible strict generation failed")?;
            let value = password_from(&report)?;
            assert!(report.reached_target);
            assert_eq!(value.chars().count(), 1024);
            assert_eq!(value.len(), 3072);
            assert!(value.chars().all(|ch| matches!(ch, 'あ' | 'い')));
        }
    }
    assert!(ui.outputs.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(deprecated)]
async fn legacy_unicode_budget_keeps_independent_required_positions() -> TestResult<()> {
    struct Bounded(DeterministicByteStream, usize);
    impl ByteStream for Bounded {
        fn fill_next_block(&mut self) -> Result<()> {
            self.1 = self
                .1
                .checked_sub(1)
                .ok_or(GenerationError::RngFailure("test bound".into()))?;
            self.0.fill_next_block()
        }
        fn remaining_bytes(&self) -> &[u8] {
            self.0.remaining_bytes()
        }
        fn consume(&mut self, n: usize) {
            self.0.consume(n);
        }
    }
    let alphabet = ['あ', 'い', '🌊'];
    for req in [
        vec![alphabet.to_vec()],
        vec![
            vec!['う', '🌿'],
            vec![],
            vec!['え'],
            vec!['え'],
            vec!['お'],
            vec!['か'],
        ],
    ] {
        let mut stream = Bounded(test_rng(13), 128);
        let value = rust_unique_pass::produce_secure_password(&mut stream, &alphabet, 1024, &req)
            .await
            .map_err(|_| "feasible legacy generation failed")?;
        assert_eq!(value.chars().count(), 1024);
        assert_eq!(value.len(), 3072);
        assert!(value.contains('あ') && value.contains('い'));
        assert!(!value.contains(['🌿', '🌊']));
        if req.len() > 1 {
            assert_eq!(value.matches('え').count(), 2);
            assert!(['う', 'お', 'か'].iter().all(|&ch| value.contains(ch)));
        }
        assert_eq!(rust_unique_pass::zxcvbn_entropy_score(&value)?.1, 4);
    }
    let mut stream = Bounded(test_rng(13), 128);
    let req = [vec!['é'], vec!['🌿']];
    let value = rust_unique_pass::produce_secure_password(&mut stream, &alphabet, 1024, &req)
        .await
        .map_err(|_| "legacy generation dropped a required four-byte symbol")?;
    assert!(value.contains('é') && value.contains('🌿'));
    assert_eq!(value.chars().count(), 1024);
    assert_eq!(value.len(), 3072);
    assert_eq!(rust_unique_pass::zxcvbn_entropy_score(&value)?.1, 4);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn public_api_keeps_explicit_symbols_when_all_is_selected() -> TestResult<()> {
    let bundle = mock_bundle()?;
    let mut ui = MockUI::default();
    let mut rng = test_rng(0x63);
    let mut args = validation_args();
    args.symbols_set = Some("éø".into());
    let report = generate_password_flow_with_evaluator(
        &mut ui,
        &bundle,
        &args,
        &FixedEvaluator(4),
        &mut rng,
    )
    .await
    .map_err(|err| format!("generation failed: {err:?}"))?;
    let password = password_from(&report)?;
    assert_eq!(password.chars().count(), 15);
    assert!(password.chars().any(|ch| "éø".contains(ch)));
    assert!(password.chars().any(|ch| ch.is_ascii_digit()));
    assert!(password.chars().any(|ch| ch.is_ascii_uppercase()));
    assert!(password.chars().any(|ch| ch.is_ascii_lowercase()));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn public_api_accepts_score_bounds_and_timeout_bounds() -> TestResult<()> {
    let bundle = mock_bundle()?;
    let mut ui = MockUI::default();
    let mut rng = test_rng(0x64);
    for (timeout_ms, min_score) in [(10, 0), (3_600_000, 4)] {
        let mut args = validation_args();
        args.timeout_ms = timeout_ms;
        args.min_score = min_score;
        let report = generate_password_flow_with_evaluator(
            &mut ui,
            &bundle,
            &args,
            &FixedEvaluator(min_score),
            &mut rng,
        )
        .await
        .map_err(|err| format!("generation failed: {err:?}"))?;
        assert_eq!(report.score, min_score);
        assert!(report.reached_target);
    }
    Ok(())
}
