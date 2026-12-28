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

// 64-bit環境のみを対象とするため、ビルド時に明示的にガードする
#[cfg(all(not(target_pointer_width = "64"), not(feature = "allow-32bit")))]
compile_error!(
    "This crate currently supports only 64-bit targets. Enable the `allow-32bit` feature to override this check."
);

mod cli;
mod core;
mod crypto;
mod password;

/// CLI 出力の組み立てとエラーフォーマットを提供します。
pub use cli::{ReportOutput, build_report_output, format_generation_error, run_cli};
/// コマンドライン引数の解析に関連する機能を提供します。
pub use cli::{RupassArgs, parse_args};
/// 標準入出力によるユーザーインターフェースを提供します。
pub use cli::{StdioInterface, UserInterface};
/// CLI の終了コードマッピングを提供します。
pub use core::exit_code_for_error;
/// アプリケーション固有のエラー型とResultエイリアスを提供します。
pub use core::{GenerationError, Result};
/// 様々なユーティリティ関数を提供します。
pub use core::{ask_user_yes_no, fallback_translation, parse_yes_no_input, prompt_loop};
/// 国際化対応のためのロケールバンドルを初期化します。
pub use core::{get_translation, initialize_bundle};
pub use crypto::global_rng::{ByteStream, GlobalRng, GlobalRngStream};
pub use crypto::{
    AdditionalProtectionStatus, MemoryLockStatus, MemoryProtection, MemoryProtectionStatus,
    SecureString, TimingSafeOps, get_global_rng,
};
/// 暗号/ユーティリティ系の公開API。
pub use crypto::{CryptoError, GlobalRngStatistics, RngStatistics, SecureMemory, SecureRng};
pub use crypto::{MAX_PASSWORD_BYTES, MAX_PASSWORD_CHARS, zxcvbn_entropy_score};
/// パスワード生成の主要なフローを処理します。
// `produce_secure_password` is deprecated since 0.11.0. The re-export is kept
// for source compatibility until the next breaking release.
#[allow(deprecated)]
pub use password::{
    FlowReport, PasswordStrengthEvaluator, Warning, generate_password_flow,
    generate_password_flow_with_evaluator, generate_password_flow_with_min_score,
    produce_secure_password, validate_password_length,
};
