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

// `prompt_loop` の防御深化(parse 失敗カウンタ)と、
// I/O 失敗が指数的に積み上がった場合の脱出条件を検証する。
// `UserInterface` 実装が EOF 相当の空文字を無限に返し続けても
// 有限時間で `GenerationError::InputFailure` に至ることが目的。

use async_trait::async_trait;
use futures::FutureExt;
use rust_unique_pass::{GenerationError, Result, UserInterface, prompt_loop};
use std::error::Error;
use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

type TestResult<T> = std::result::Result<T, String>;

/// 常に空文字を返すモック。`parse_fn` が失敗を量産するため、
/// parse 失敗カウンタが機能していなければ無限ループになる。
#[derive(Default)]
struct AlwaysEmpty {
    prompt_calls: usize,
    print_calls: usize,
}

#[async_trait(?Send)]
impl UserInterface for AlwaysEmpty {
    async fn prompt(&mut self, _msg: &str) -> Result<String> {
        self.prompt_calls = self.prompt_calls.saturating_add(1);
        Ok(String::new())
    }
    async fn print(&mut self, _msg: &str) -> Result<()> {
        self.print_calls = self.print_calls.saturating_add(1);
        Ok(())
    }
}

/// 常に I/O エラーを返すモック。
#[derive(Default)]
struct AlwaysFail {
    prompt_calls: usize,
}

#[async_trait(?Send)]
impl UserInterface for AlwaysFail {
    async fn prompt(&mut self, _msg: &str) -> Result<String> {
        self.prompt_calls = self.prompt_calls.saturating_add(1);
        Err(GenerationError::InvalidInput)
    }
    async fn print(&mut self, _msg: &str) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct RetryUi {
    failures_remaining: usize,
    prompt_calls: usize,
    messages: Vec<String>,
    fail_print: bool,
    display_calls: Arc<AtomicUsize>,
}

#[async_trait(?Send)]
impl UserInterface for RetryUi {
    async fn prompt(&mut self, _msg: &str) -> Result<String> {
        self.prompt_calls += 1;
        if self.failures_remaining > 0 {
            self.failures_remaining -= 1;
            Err(std::io::Error::other(CountedError(Arc::clone(&self.display_calls))).into())
        } else {
            Ok("42".into())
        }
    }

    async fn print(&mut self, msg: &str) -> Result<()> {
        self.messages.push(msg.to_owned());
        if self.fail_print {
            Err(GenerationError::InvalidInput)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug)]
struct CountedError(Arc<AtomicUsize>);

impl fmt::Display for CountedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fetch_add(1, Ordering::Relaxed);
        f.write_str("SAMPLE_MARKER")
    }
}

impl Error for CountedError {}

async fn read_number(ui: &mut RetryUi) -> Result<u32> {
    prompt_loop(ui, "enter number: ", str::parse::<u32>, |_, _| {
        panic!("input errors must not invoke the parse error callback")
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn parse_failure_limit_breaks_loop() -> TestResult<()> {
    // 全体に 5 秒のタイムアウトを掛ける(上限機能が壊れた場合の保険)。
    let fut = async {
        let mut ui = AlwaysEmpty::default();
        // 空文字は数値として parse できないので必ず失敗する。
        let result: Result<u32> = prompt_loop(
            &mut ui,
            "enter number: ",
            |s: &str| s.parse::<u32>().map_err(|e| e.to_string()),
            |_ui, _e| async {}.boxed_local(),
        )
        .await;
        (result, ui.prompt_calls)
    };
    let (result, prompt_calls) = tokio::time::timeout(std::time::Duration::from_secs(5), fut)
        .await
        .map_err(|_| "prompt_loop did not terminate within 5 seconds".to_owned())?;

    match result {
        Err(GenerationError::InputFailure(msg)) => {
            if !msg.contains("parse") && !msg.contains("Parse") {
                return Err(format!("unexpected failure message: {msg}"));
            }
        }
        Err(other) => return Err(format!("expected InputFailure, got {other:?}")),
        Ok(v) => return Err(format!("expected error, got Ok({v})")),
    }

    // 10 回の parse 失敗で脱出することを確認(上限ちょうど)。
    if prompt_calls != 10 {
        return Err(format!("expected 10 prompts, got {prompt_calls}"));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn input_failure_limit_breaks_loop() -> TestResult<()> {
    let mut ui = AlwaysFail::default();
    let result: Result<u32> = prompt_loop(
        &mut ui,
        "enter number: ",
        |s: &str| s.parse::<u32>().map_err(|e| e.to_string()),
        |_ui, _e| async {}.boxed_local(),
    )
    .await;

    match result {
        Err(GenerationError::InputFailure(msg)) => {
            if !msg.contains("input errors") {
                return Err(format!("unexpected failure message: {msg}"));
            }
        }
        Err(other) => return Err(format!("expected InputFailure, got {other:?}")),
        Ok(v) => return Err(format!("expected error, got Ok({v})")),
    }

    // 10 回の I/O 失敗で脱出することを確認。
    if ui.prompt_calls != 10 {
        return Err(format!("expected 10 prompts, got {}", ui.prompt_calls));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn automatic_retry_messages_omit_external_error_details() {
    let mut ui = RetryUi {
        failures_remaining: 1,
        ..RetryUi::default()
    };
    assert!(matches!(read_number(&mut ui).await, Ok(42)));
    assert_eq!(ui.display_calls.load(Ordering::Relaxed), 0);
    assert_eq!(ui.prompt_calls, 2);
    assert_eq!(ui.messages.len(), 1);
    assert!(ui.messages[0].contains("1/10"));
    assert!(!ui.messages[0].contains("SAMPLE_MARKER"));
}

#[tokio::test(flavor = "current_thread")]
async fn ten_input_failures_keep_the_caller_error_and_hide_it_from_retries() -> TestResult<()> {
    let mut ui = RetryUi {
        failures_remaining: 10,
        ..RetryUi::default()
    };
    match read_number(&mut ui).await {
        Err(GenerationError::InputFailure(message)) => {
            assert!(message.contains("SAMPLE_MARKER"));
            assert!(message.contains("10"));
        }
        _ => return Err("ten prompt failures should return InputFailure".into()),
    }
    assert_eq!(ui.display_calls.load(Ordering::Relaxed), 1);
    assert_eq!(ui.prompt_calls, 10);
    assert_eq!(ui.messages.len(), 10);
    assert!(
        ui.messages
            .iter()
            .all(|message| !message.contains("SAMPLE_MARKER"))
    );
    assert!(ui.messages[0].contains("1/10"));
    assert!(ui.messages[9].contains("10/10"));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn retry_print_failure_is_propagated() {
    let mut ui = RetryUi {
        failures_remaining: 1,
        fail_print: true,
        ..RetryUi::default()
    };
    assert!(matches!(
        read_number(&mut ui).await,
        Err(GenerationError::InvalidInput)
    ));
    assert_eq!(ui.prompt_calls, 1);
    assert_eq!(ui.display_calls.load(Ordering::Relaxed), 0);
}
