/* Copyright 2023-2025 Neuron Grid

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License. */

use crate::GenerationError;
use crate::cli::RupassArgs;
use crate::cli::UserInterface;
use crate::core::app_errors::Result;
use crate::crypto::global_rng::ByteStream;
use crate::crypto::zxcvbn_wrapper::EVALUATION_LIMIT;
use crate::password::character_set::assemble_character_set;
use crate::password::password_generation::{
    GenerationOutcome, MAX_SCORE, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS, PasswordStrengthEvaluator,
    SearchStatus, StrengthSearchConfig, ZxcvbnEvaluator, validate_charset_feasibility,
};
use crate::password::password_length::get_password_length;
use crate::password::policy::PolicyArgs;
use crate::password::reporting::{FlowReport, build_header, build_strength_line, build_warnings};
use fluent::{FluentBundle, FluentResource};

#[doc(alias = "generate")]
/// # Overview
/// パスワード生成の主要なフローを実行します。
/// ユーザーインターフェースを通じてパスワード長と使用文字セットを取得し、
/// パスワードを生成します。時間予算は10〜3,600,000 ms、目標スコアは0〜4です。
///
/// # Arguments
/// * `ui`: ユーザーとの対話に使用する [`UserInterface`] トレイトオブジェクト。
/// * `bundle`: 国際化対応に使用する [`FluentBundle`] オブジェクト。
/// * `args`: コマンドライン引数を格納した [`RupassArgs`] 構造体。
/// * `rng`: バイトストリームを提供する乱数ソース。
///
/// # Returns
/// パスワード生成フローが成功した場合は [`FlowReport`] を返します。
///
/// # Errors
/// パスワード長の取得、文字セットの組み立て、またはパスワード生成中にエラーが発生した場合、
/// [`GenerationError`] を含む [`Result`] を返します。
///
/// # Notes
/// 生成されたパスワードは [`crate::crypto::SecureString`] に格納され、
/// ロック済みセキュアメモリ上で保持されます。スコープを離れる際に
/// 自動的にゼロ化されます。出力文字列は [`FlowReport`] として返却され、
/// 表示は呼び出し元で行います。
// パスワード生成フローのエントリポイント
pub async fn generate_password_flow(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
    args: &RupassArgs,
    rng: &mut impl ByteStream,
) -> Result<FlowReport> {
    generate_password_flow_with_min_score(ui, bundle, args, args.min_score, rng).await
}

#[doc(alias = "generate")]
/// # Overview
/// 評価器を差し替えてパスワード生成フローを実行します。
/// 生成時の評価ロジックをテストや実験用途で差し替えるための入口です。
///
/// # Arguments
/// * `ui`: ユーザーとの対話に使用する [`UserInterface`] トレイトオブジェクト。
/// * `bundle`: 国際化対応に使用する [`FluentBundle`] オブジェクト。
/// * `args`: コマンドライン引数を格納した [`RupassArgs`] 構造体。
/// * `evaluator`: パスワード強度評価に使用する評価器。
/// * `rng`: バイトストリームを提供する乱数ソース。
///
/// # Returns
/// パスワード生成フローが成功した場合は [`FlowReport`] を返します。
///
/// # Errors
/// パスワード長の取得、文字セットの組み立て、またはパスワード生成中にエラーが発生した場合、
/// [`GenerationError`] を含む [`Result`] を返します。
pub async fn generate_password_flow_with_evaluator(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
    args: &RupassArgs,
    evaluator: &dyn PasswordStrengthEvaluator,
    rng: &mut impl ByteStream,
) -> Result<FlowReport> {
    let config = prepare(ui, bundle, args, args.min_score, &PolicyArgs::default()).await?;
    config
        .generate(
            bundle,
            args,
            Some(evaluator),
            rng,
            &mut SearchStatus::default(),
        )
        .await
}

/// # Overview
/// 最小スコアを明示的に指定してパスワード生成フローを実行します。
///
/// # Arguments
/// * `min_score`: 早期終了判定に使用する目標スコア。
/// * `rng`: バイトストリームを提供する乱数ソース。
pub async fn generate_password_flow_with_min_score(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
    args: &RupassArgs,
    min_score: u8,
    rng: &mut impl ByteStream,
) -> Result<FlowReport> {
    let config = prepare(ui, bundle, args, min_score, &PolicyArgs::default()).await?;
    config
        .generate(bundle, args, None, rng, &mut SearchStatus::default())
        .await
}

pub(crate) async fn prepare(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
    args: &RupassArgs,
    min_score: u8,
    options: &PolicyArgs,
) -> Result<StrengthSearchConfig> {
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&args.timeout_ms) {
        return Err(GenerationError::InvalidTimeout);
    }
    if args.min_score > MAX_SCORE || min_score > MAX_SCORE {
        return Err(GenerationError::InvalidInput);
    }
    if [
        (args.numbers, args.no_numbers),
        (args.uppercase, args.no_uppercase),
        (args.lowercase, args.no_lowercase),
        (args.symbols, args.no_symbols),
    ]
    .iter()
    .any(|&(yes, no)| (args.all || yes) && no)
    {
        return Err(GenerationError::InvalidCharset(
            "conflicting character flags".into(),
        ));
    }
    if let Some(raw) = &args.symbols_set {
        if !(args.symbols || args.all) {
            return Err(GenerationError::InvalidCharset(
                "symbols-set requires --symbols or --all".into(),
            ));
        }
        crate::cli::validate_symbols_set(raw).map_err(GenerationError::InvalidCharset)?;
    }

    let len = get_password_length(ui, bundle, args).await?;
    let mut sets = assemble_character_set(ui, bundle, args).await?;
    let policy = options.prepare(len, &mut sets.all, &mut sets.required, &sets.classes)?;
    validate_charset_feasibility(&sets.all, &sets.required, len)?;
    Ok(StrengthSearchConfig {
        all_vec: sets.all,
        req: sets.required,
        policy,
        len,
        timeout_ms: args.timeout_ms,
        min_score,
        strict: args.strict,
    })
}

impl StrengthSearchConfig {
    pub(crate) async fn generate(
        &self,
        bundle: &FluentBundle<FluentResource>,
        args: &RupassArgs,
        evaluator: Option<&dyn PasswordStrengthEvaluator>,
        rng: &mut impl ByteStream,
        status: &mut SearchStatus,
    ) -> Result<FlowReport> {
        let GenerationOutcome {
            password,
            score,
            entropy_bits,
            reached_target,
        } = self
            .search(rng, evaluator.unwrap_or(&ZxcvbnEvaluator), status)
            .await?;
        let range = evaluator
            .is_none()
            .then_some((self.len.min(EVALUATION_LIMIT), self.len));
        Ok(FlowReport {
            password,
            header: build_header(bundle, args),
            strength_line: build_strength_line(bundle, args, score, entropy_bits, range),
            warnings: build_warnings(args, self.min_score, reached_target, score, entropy_bits),
            reached_target,
            score,
            entropy_bits,
            show_blank_line: !args.quiet,
        })
    }
}
