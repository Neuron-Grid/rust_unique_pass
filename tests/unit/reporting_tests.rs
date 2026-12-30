use super::{parse_test_min_score_override, resolve_min_score_from_override};
use crate::cli::RupassArgs;
use crate::{GenerationError, format_generation_error, initialize_bundle};

fn args_with_min_score(min_score: u8) -> RupassArgs {
    RupassArgs {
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
        min_score,
        strict: false,
        show_strength: false,
        quiet: false,
    }
}

#[test]
fn parse_override_accepts_valid_range() {
    assert_eq!(parse_test_min_score_override("0"), Some(0));
    assert_eq!(parse_test_min_score_override("4"), Some(4));
    assert_eq!(parse_test_min_score_override(" 3 "), Some(3));
}

#[test]
fn parse_override_rejects_invalid_input() {
    assert_eq!(parse_test_min_score_override("5"), None);
    assert_eq!(parse_test_min_score_override("-1"), None);
    assert_eq!(parse_test_min_score_override("abc"), None);
}

#[test]
fn resolve_min_score_uses_override_when_valid() {
    let args = args_with_min_score(2);
    let resolved = resolve_min_score_from_override(&args, Some("4"));
    assert_eq!(resolved, 4);
}

#[test]
fn resolve_min_score_falls_back_when_override_invalid_or_missing() {
    let args = args_with_min_score(2);
    let invalid = resolve_min_score_from_override(&args, Some("9"));
    let missing = resolve_min_score_from_override(&args, None);
    assert_eq!(invalid, 2);
    assert_eq!(missing, 2);
}

#[test]
fn cli_generation_errors_use_selected_language_without_external_details() {
    for language in ["eng", "jpn", "deu"] {
        let args = clap::Parser::try_parse_from(["rupass", "-l", language]).unwrap();
        let bundle = initialize_bundle(&args).unwrap();
        for error in [
            GenerationError::InputFailure("SAMPLE_MARKER".into()),
            GenerationError::IoError(std::io::Error::other("SAMPLE_MARKER")),
            GenerationError::RngFailure("SAMPLE_MARKER".into()),
            GenerationError::StrengthEvaluationError("SAMPLE_MARKER".into()),
            GenerationError::TranslationMissing("SAMPLE_MARKER".into()),
            GenerationError::InvalidCharset("SAMPLE_MARKER".into()),
        ] {
            let message = format_generation_error(&error, &args, &bundle, 4);
            assert!(!message.is_empty() && !message.contains("SAMPLE_MARKER"));
        }
        let invalid = format_generation_error(&GenerationError::InvalidInput, &args, &bundle, 4);
        assert_eq!(invalid.lines().count(), 1, "{language}");
    }
    let empty = fluent::FluentBundle::new(vec![]);
    let mut args = args_with_min_score(4);
    assert_eq!(
        format_generation_error(&GenerationError::InvalidLength, &args, &empty, 4),
        "Invalid password length"
    );
    args.quiet = true;
    assert_eq!(
        format_generation_error(&GenerationError::StrictTargetUnmet, &args, &empty, 4),
        "Error: Could not reach target score 4 within 150 ms."
    );
}

#[test]
fn output_propagates_short_zero_broken_and_flush_errors() -> std::io::Result<()> {
    use std::io::{ErrorKind, Write};
    use std::process::ExitCode;

    struct Sink {
        limit: usize,
        written: usize,
        fail_flush: bool,
    }
    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.written >= self.limit && self.limit != 0 {
                return Err(ErrorKind::BrokenPipe.into());
            }
            let n = bytes.len().min(2).min(self.limit);
            self.written += n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            if self.fail_flush {
                return Err(ErrorKind::BrokenPipe.into());
            }
            Ok(())
        }
    }
    let mut writer = Sink {
        limit: usize::MAX,
        written: 0,
        fail_flush: false,
    };
    super::write_line(&mut writer, "test")?;
    assert_eq!(writer.written, 5);
    for (limit, fail_flush, kind) in [
        (0, false, ErrorKind::WriteZero),
        (2, false, ErrorKind::BrokenPipe),
        (usize::MAX, true, ErrorKind::BrokenPipe),
    ] {
        let mut writer = Sink {
            limit,
            written: 0,
            fail_flush,
        };
        assert_eq!(
            super::write_line(&mut writer, "test").unwrap_err().kind(),
            kind
        );
        writer.written = 0;
        assert_eq!(
            super::finish_json(&mut writer, &super::Status::default(), 0),
            ExitCode::FAILURE
        );
    }
    Ok(())
}
