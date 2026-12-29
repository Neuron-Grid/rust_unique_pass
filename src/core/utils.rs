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

use crate::cli::UserInterface;
use crate::core::app_errors::{GenerationError, Result};
use fluent::{FluentArgs, FluentBundle, FluentResource};
use futures::{FutureExt, future::LocalBoxFuture};
use std::fmt;

/// # Overview
/// 指定されたキーに対応する翻訳メッセージを [`FluentBundle`] から取得します。
/// 翻訳が見つからない場合は、指定されたフォールバック文字列を返します。
///
/// # Arguments
/// * `bundle`: 翻訳メッセージを取得する [`FluentBundle`] への参照。
/// * `key`: 取得する翻訳メッセージのキー。
/// * `fallback`: 翻訳が見つからなかった場合に返すフォールバック文字列。
/// * `args`: 翻訳メッセージに適用する引数を含む [`FluentArgs`] へのオプションの参照。
///
/// # Returns
/// 取得された翻訳メッセージまたはフォールバック文字列を含む [`String`] を返します。
#[doc(alias = "translate")]
#[doc(alias = "i18n")]
pub fn fallback_translation(
    bundle: &FluentBundle<FluentResource>,
    key: &str,
    fallback: &str,
    args: Option<&FluentArgs>,
) -> String {
    crate::core::i18n::get_translation(bundle, key, args).unwrap_or_else(|_| fallback.to_owned())
}

fn input_retry_message(
    bundle: Option<&FluentBundle<FluentResource>>,
    attempt: usize,
    max_attempts: usize,
) -> String {
    let fallback = format!("Failed to read input (attempt {attempt}/{max_attempts}).");
    if let Some(bundle) = bundle {
        let mut args = FluentArgs::new();
        args.set("attempt", attempt as i64);
        args.set("maxAttempts", max_attempts as i64);
        fallback_translation(bundle, "error_input_retry", &fallback, Some(&args))
    } else {
        fallback
    }
}

/// # Overview
/// ユーザーからの有効な入力を繰り返しプロンプト表示して取得するための非同期ループ。
/// 入力は指定されたパース関数によって検証され、無効な場合はエラーハンドラが実行されます。
/// 連続した入力エラーを制限し、システムの安定性を確保します。
///
/// # Arguments
/// * `ui`: ユーザーとの対話に使用する [`UserInterface`] トレイトオブジェクト。
/// * `prompt`: ユーザーに表示するプロンプトメッセージ。
/// * `parse_fn`: 入力文字列を目的の型 `T` にパースし、結果を [`std::result::Result<T, E>`] で返すクロージャ。
/// * `on_err`: パース関数がエラー `E` を返した場合に実行される非同期エラーハンドラクロージャ。
///
/// # Returns
/// パース関数によって返された有効な値 `T`。
///
/// # Type Parameters
/// * `T`: 期待される入力の型。
/// * `E`: パース関数が返すエラーの型。
/// * `F`: パース関数の型。
/// * `H`: エラーハンドラクロージャの型。
///
/// # Errors
/// 連続した入力読み取りエラー、または連続した parse 失敗が
/// 最大再試行回数(それぞれ10回)を超えた場合にエラーを返します。
#[doc(alias = "prompt")]
#[doc(alias = "input loop")]
pub async fn prompt_loop<T, E, F, H>(
    ui: &mut dyn UserInterface,
    prompt: &str,
    parse_fn: F,
    mut on_err: H,
) -> Result<T>
where
    F: Fn(&str) -> std::result::Result<T, E>,
    H: for<'a> FnMut(&'a mut dyn UserInterface, &'a E) -> LocalBoxFuture<'a, ()>,
    E: fmt::Display + 'static,
{
    prompt_loop_with_fallible_handler(ui, prompt, parse_fn, None, move |ui, error| {
        let future = on_err(ui, error);
        async move {
            future.await;
            Ok(())
        }
        .boxed_local()
    })
    .await
}

pub(crate) async fn prompt_loop_with_fallible_handler<T, E, F, H>(
    ui: &mut dyn UserInterface,
    prompt: &str,
    parse_fn: F,
    bundle: Option<&FluentBundle<FluentResource>>,
    mut on_err: H,
) -> Result<T>
where
    F: Fn(&str) -> std::result::Result<T, E>,
    H: for<'a> FnMut(&'a mut dyn UserInterface, &'a E) -> LocalBoxFuture<'a, Result<()>>,
    E: fmt::Display + 'static,
{
    // 入出力の連続失敗に対するガード値。
    const MAX_INPUT_FAILURES: usize = 10;
    // parse の連続失敗に対するガード値。`UserInterface` 実装が EOF 等で
    // 空文字を無限に返し続ける場合でも、有限時間で脱出するための防御深化。
    const MAX_PARSE_FAILURES: usize = 10;
    let mut state = PromptState::new();

    loop {
        let input = match ui.prompt(prompt).await {
            Ok(s) => {
                state.reset_input_failures();
                s
            }
            Err(e) => {
                state.register_input_failure();
                let retry_msg =
                    input_retry_message(bundle, state.input_failures, MAX_INPUT_FAILURES);

                ui.print(&retry_msg).await?;

                if state.input_reached_limit(MAX_INPUT_FAILURES) {
                    return Err(state.input_failure_error(MAX_INPUT_FAILURES, &e));
                }
                continue;
            }
        };

        match parse_fn(&input) {
            Ok(v) => break Ok(v),
            Err(e) => {
                on_err(ui, &e).await?;
                state.register_parse_failure();
                if state.parse_reached_limit(MAX_PARSE_FAILURES) {
                    return Err(state.parse_failure_error(MAX_PARSE_FAILURES, &e));
                }
            }
        }
    }
}

/// 入力失敗・parse 失敗の状態を保持する
struct PromptState {
    input_failures: usize,
    parse_failures: usize,
}

impl PromptState {
    fn new() -> Self {
        Self {
            input_failures: 0,
            parse_failures: 0,
        }
    }

    fn reset_input_failures(&mut self) {
        self.input_failures = 0;
    }

    fn register_input_failure(&mut self) {
        self.input_failures = self.input_failures.saturating_add(1);
    }

    fn register_parse_failure(&mut self) {
        self.parse_failures = self.parse_failures.saturating_add(1);
    }

    fn input_reached_limit(&self, max_limit: usize) -> bool {
        self.input_failures >= max_limit
    }

    fn parse_reached_limit(&self, max_limit: usize) -> bool {
        self.parse_failures >= max_limit
    }

    fn input_failure_error(&self, max_limit: usize, err: &dyn fmt::Display) -> GenerationError {
        GenerationError::InputFailure(format!(
            "Consecutive input errors exceeded maximum attempts ({max_limit}). Last error: {err}"
        ))
    }

    fn parse_failure_error(&self, max_limit: usize, err: &dyn fmt::Display) -> GenerationError {
        GenerationError::InputFailure(format!(
            "Consecutive parse failures exceeded maximum attempts ({max_limit}). Last error: {err}"
        ))
    }
}

/// # Overview
/// ユーザーに yes/no の質問を投げかけ、その回答をブール値として取得します。
/// 無効な入力の場合は繰り返し質問します。
///
/// # Arguments
/// * `ui`: ユーザーとの対話に使用する [`UserInterface`] トレイトオブジェクト。
/// * `bundle`: 国際化対応に使用する [`FluentBundle`] オブジェクト。
/// * `message`: ユーザーに表示する質問メッセージ。
///
/// # Returns
/// ユーザーの回答に対応するブール値 (`true` for yes, `false` for no) を含む [`Result<bool>`] を返します。
///
/// # Errors
/// 入出力エラーが発生した場合、[`Result`] を返します。
#[doc(alias = "ask")]
#[doc(alias = "yes no")]
pub async fn ask_user_yes_no(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
    message: &str,
) -> Result<bool> {
    if message.is_empty() {
        return Ok(false);
    }

    let invalid_msg = fallback_translation(
        bundle,
        "error_invalid_input",
        "Invalid input. Please enter yes or no.",
        None,
    );

    prompt_loop_with_fallible_handler(
        ui,
        message,
        parse_yes_no_input,
        Some(bundle),
        move |ui, _error| {
            let msg = invalid_msg.clone();
            async move { ui.print(&msg).await }.boxed_local()
        },
    )
    .await
}

/// # Overview
/// yes/no に関連する入力文字列をパースし、対応するブール値に変換します。
/// "y", "yes", "はい", "ja" は `true` に、"n", "no", "いいえ", "nein" は `false` にマッピングされます。
/// 大文字・小文字は区別されません。
///
/// # Arguments
/// * `s`: パースする入力文字列。
///
/// # Returns
/// パースに成功した場合、対応するブール値を含む [`std::result::Result<bool, GenerationError>`] を返します。
/// 有効な yes/no 入力でない場合、[`GenerationError::InvalidInput`] を含むエラーを返します。
#[doc(alias = "parse")]
#[doc(alias = "yes no")]
pub fn parse_yes_no_input(s: &str) -> std::result::Result<bool, GenerationError> {
    match s.trim().to_lowercase().as_str() {
        "y" | "yes" | "はい" | "ja" => Ok(true),
        "n" | "no" | "いいえ" | "nein" => Ok(false),
        _ => Err(GenerationError::InvalidInput),
    }
}
