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

use crate::AdditionalProtectionStatus;
use crate::cli::{CliOptions, RupassArgs, StdioInterface};
use crate::core::app_errors::GenerationError;
use crate::core::utils::fallback_translation;
use crate::crypto::zxcvbn_wrapper::EVALUATION_LIMIT;
use crate::password::{generate_pass::prepare, password_generation::SearchStatus};
use clap::Parser;
use std::io::{self, Write};

use crate::password::FlowReport;
use crate::{exit_code_for_error, get_global_rng, initialize_bundle};
use fluent::{FluentArgs, FluentBundle, FluentResource};
use std::process::ExitCode;

/// CLI 出力の組み立て結果
pub struct ReportOutput<'a> {
    pub stdout: Vec<&'a str>,
    pub stderr: Vec<String>,
}

/// Run the CLI. Only the binary parser carries the additional output and policy options.
pub async fn run_cli() -> ExitCode {
    let mut options = match CliOptions::try_parse() {
        Ok(parsed) => parsed,
        Err(error) => {
            // clap can fail before it constructs the options, including on invalid UTF-8.
            let mut json = false;
            let mut automation = false;
            for arg in std::env::args_os().skip(1).take_while(|v| v != "--") {
                json |= arg == "--status-json";
                automation |= arg == "--automation";
            }
            if error.use_stderr() && automation && json {
                return finish_json(&mut io::stderr().lock(), &Status::default(), 2);
            }
            return if error.print().is_err() {
                ExitCode::FAILURE
            } else {
                exit_code_from_i32(error.exit_code())
            };
        }
    };
    if options.automation {
        options.args.no_prompt = true;
        options.args.strict = true;
        options.args.quiet = true;
    }
    let args = &options.args;
    let mut status = Status::default();
    let (error, bundle) = match initialize_bundle(args) {
        Ok(bundle) => (
            run_cli_with_args(&options, &bundle, &mut status)
                .await
                .err(),
            Some(bundle),
        ),
        Err(error) => (Some(error), None),
    };
    let code = error.as_ref().map_or(0, exit_code_for_error);
    if options.status_json {
        return finish_json(&mut io::stderr().lock(), &status, code);
    }
    if let Some(error) = error {
        let message = match bundle {
            Some(bundle) => format_generation_error(&error, args, &bundle, args.min_score),
            None => error.to_string(),
        };
        if write_line(&mut io::stderr().lock(), &message).is_err() {
            return ExitCode::FAILURE;
        }
    }
    exit_code_from_i32(code)
}

#[derive(Default)]
struct Status {
    search: SearchStatus,
    total: Option<usize>,
    reached: Option<bool>,
    locked: Option<bool>,
}

fn finish_json(writer: &mut impl Write, status: &Status, code: i32) -> ExitCode {
    // Only fixed enum literals, booleans and unsigned numbers enter this record.
    fn field(value: Option<impl std::fmt::Display>) -> String {
        value.map_or_else(|| "null".into(), |v| v.to_string())
    }
    let dump = match status.search.dump {
        None => "null",
        Some(AdditionalProtectionStatus::Applied) => r#""applied""#,
        Some(AdditionalProtectionStatus::Unsupported) => r#""unsupported""#,
        Some(AdditionalProtectionStatus::Failed) => r#""failed""#,
    };
    let evaluated = status
        .search
        .score
        .and(status.total)
        .map(|n| n.min(EVALUATION_LIMIT));
    let line = format!(
        r#"{{"success":{},"score":{},"reached_target":{},"evaluated_chars":{},"total_chars":{},"memory_locked":{},"dump_protection":{},"exit_code":{}}}"#,
        code == 0,
        field(status.search.score),
        field(status.reached),
        field(evaluated),
        field(status.total),
        field(status.locked),
        dump,
        code
    );
    if write_line(writer, &line).is_err() {
        ExitCode::FAILURE
    } else {
        exit_code_from_i32(code)
    }
}

async fn run_cli_with_args(
    options: &CliOptions,
    bundle: &FluentBundle<FluentResource>,
    status: &mut Status,
) -> crate::Result<()> {
    let args = &options.args;
    #[cfg(unix)]
    let mut dedicated = options
        .output_fd
        .map(super::output_fd::duplicate_output)
        .transpose()?;
    let mut ui = StdioInterface::for_prompts();
    let config = prepare(
        &mut ui,
        bundle,
        args,
        resolve_min_score(args),
        &options.policy,
    )
    .await?;
    status.total = args.password_length;
    if options.require_no_dump && !cfg!(target_os = "linux") {
        status.search.dump = Some(AdditionalProtectionStatus::Unsupported);
        return Err(GenerationError::GenerationFailed);
    }

    let report = config.generate(
        bundle,
        args,
        None,
        &mut get_global_rng()?.stream(),
        &mut status.search,
    );
    status.reached = status.search.score.map(|score| score >= args.min_score);
    let report = report?;
    let protection = report.password.protection_status();
    status.locked = Some(protection.is_locked());
    status.search.dump = Some(protection.additional_protection_status());
    if !protection.is_locked()
        || (options.require_no_dump
            && status.search.dump != Some(AdditionalProtectionStatus::Applied))
    {
        return Err(GenerationError::GenerationFailed);
    }
    #[cfg(unix)]
    if let Some(fd) = dedicated.as_mut() {
        let secret = report
            .password
            .try_as_str()
            .map_err(|_| GenerationError::GenerationFailed)?;
        return Ok(write_line(fd, secret)?);
    }
    let ReportOutput {
        stdout: lines,
        stderr: warnings,
    } = build_report_output(&report, args, bundle)?;
    {
        let mut stdout = io::stdout().lock();
        for line in lines {
            write_line(&mut stdout, line)?;
        }
    }
    drop(report);
    for warning in warnings {
        write_line(&mut io::stderr().lock(), &warning)?;
    }
    Ok(())
}

fn write_line(writer: &mut impl Write, message: &str) -> io::Result<()> {
    writer.write_all(message.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// # Overview
/// レポートから CLI 出力内容を組み立てます。
///
/// # Errors
/// `report.password` の UTF-8 バリデーションに失敗した場合、
/// [`GenerationError::GenerationFailed`] を返します。通常この経路は
/// 到達しませんが、`SecureString` の内部バッファが破損した場合の
/// 防御的な経路として `try_as_str` のエラーを伝播します。
pub fn build_report_output<'a>(
    report: &'a FlowReport,
    args: &RupassArgs,
    bundle: &FluentBundle<FluentResource>,
) -> crate::core::app_errors::Result<ReportOutput<'a>> {
    // SecureString から UTF-8 参照を取得する。失敗時は内容を漏らさないため、
    // 生のエラー情報は握り潰し GenerationFailed に統一する。
    let password_str = report
        .password
        .try_as_str()
        .map_err(|_| GenerationError::GenerationFailed)?;

    let mut stdout: Vec<&'a str> = Vec::new();
    if args.quiet {
        stdout.push(password_str);
    } else {
        if let Some(header) = report.header.as_deref() {
            stdout.push(header);
        }
        stdout.push(password_str);
        if report.show_blank_line {
            stdout.push("");
        }
        if let Some(line) = report.strength_line.as_deref() {
            stdout.push(line);
        }
    }

    let stderr = report
        .warnings
        .iter()
        .map(|warning| warning.to_message(bundle))
        .collect();

    Ok(ReportOutput { stdout, stderr })
}

/// CLI 向けエラーメッセージの種別
enum UserFacingError {
    StrictTargetUnmet {
        min_score: u8,
        timeout_ms: u64,
        quiet: bool,
    },
    NoCharacterSet,
    InvalidCharset,
    Other(String),
}

impl UserFacingError {
    fn from_generation_error(err: &GenerationError, args: &RupassArgs, min_score: u8) -> Self {
        match err {
            GenerationError::StrictTargetUnmet => UserFacingError::StrictTargetUnmet {
                min_score,
                timeout_ms: args.timeout_ms,
                quiet: args.quiet,
            },
            GenerationError::NoCharacterSet => UserFacingError::NoCharacterSet,
            GenerationError::InvalidCharset(_) => UserFacingError::InvalidCharset,
            GenerationError::StrengthEvaluationError(_) => {
                UserFacingError::Other("Password strength evaluation failed.".into())
            }
            GenerationError::RngFailure(_) => {
                UserFacingError::Other("Random generation failed.".into())
            }
            GenerationError::InputFailure(_) => {
                UserFacingError::Other("Failed to read input.".into())
            }
            GenerationError::IoError(_) => UserFacingError::Other("Input/output failed.".into()),
            _ => UserFacingError::Other(err.to_string()),
        }
    }

    fn to_message(&self, bundle: &FluentBundle<FluentResource>) -> String {
        match self {
            UserFacingError::StrictTargetUnmet {
                min_score,
                timeout_ms,
                quiet,
            } => {
                let default_msg = format!(
                    "Error: Could not reach target score {} within {} ms.",
                    min_score, timeout_ms
                );
                if *quiet {
                    return default_msg;
                }
                let mut eargs = FluentArgs::new();
                eargs.set("targetScore", *min_score as i64);
                eargs.set("budgetMs", *timeout_ms as i64);
                fallback_translation(
                    bundle,
                    "error_target_unmet_strict",
                    &default_msg,
                    Some(&eargs),
                )
            }
            UserFacingError::NoCharacterSet => fallback_translation(
                bundle,
                "error_no_charset_selected",
                "Error: No character set selected.",
                None,
            ),
            UserFacingError::InvalidCharset => fallback_translation(
                bundle,
                "error_invalid_charset",
                "Invalid character set or policy.",
                None,
            ),
            UserFacingError::Other(msg) => msg.clone(),
        }
    }
}

/// # Overview
/// 生成エラーを CLI 向けメッセージに変換します。
pub fn format_generation_error(
    err: &GenerationError,
    args: &RupassArgs,
    bundle: &FluentBundle<FluentResource>,
    min_score: u8,
) -> String {
    let user_error = UserFacingError::from_generation_error(err, args, min_score);
    user_error.to_message(bundle)
}

// 本番経路では、常にCLI引数の値を使用する。
#[cfg(not(test))]
fn resolve_min_score(args: &RupassArgs) -> u8 {
    args.min_score
}

// テスト時のみ、環境変数による上書きを許可する。
#[cfg(test)]
fn resolve_min_score(args: &RupassArgs) -> u8 {
    let override_raw = std::env::var("RUPASS_TEST_MIN_SCORE").ok();
    resolve_min_score_from_override(args, override_raw.as_deref())
}

#[cfg(test)]
fn resolve_min_score_from_override(args: &RupassArgs, override_raw: Option<&str>) -> u8 {
    match override_raw.and_then(parse_test_min_score_override) {
        Some(score) => score,
        None => args.min_score,
    }
}

#[cfg(test)]
fn parse_test_min_score_override(raw: &str) -> Option<u8> {
    let parsed = match raw.trim().parse::<u8>() {
        Ok(value) => value,
        Err(_) => return None,
    };
    if parsed <= 4 { Some(parsed) } else { None }
}

// 終了コードの範囲をu8へ正規化する
fn exit_code_from_i32(code: i32) -> ExitCode {
    let code_u8 = if (0..=u8::MAX as i32).contains(&code) {
        code as u8
    } else {
        1
    };
    ExitCode::from(code_u8)
}

#[cfg(test)]
#[path = "../../tests/unit/reporting_tests.rs"]
mod reporting_tests;
