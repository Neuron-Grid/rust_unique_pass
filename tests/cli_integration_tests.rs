#[cfg(unix)]
use std::io::Read;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rupass"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("rupass should start");
    child
        .stdin
        .take()
        .expect("stdin should be piped")
        .write_all(input)
        .expect("stdin should accept the test input");
    child.wait_with_output().expect("rupass should finish")
}

#[cfg(unix)]
fn run_with_output_fd(args: &[&str]) -> (Output, Vec<u8>) {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;

    let (mut reader, writer) = UnixStream::pair().expect("socket pair should be created");
    let writer_fd = writer.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rupass"));
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: dup2 is async-signal-safe and changes only child descriptor 99.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(writer_fd, 99) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().expect("rupass should start");
    drop(writer);

    let mut dedicated_output = Vec::new();
    reader
        .read_to_end(&mut dedicated_output)
        .expect("dedicated output should be readable");
    let output = child.wait_with_output().expect("rupass should finish");
    (output, dedicated_output)
}

const BASE: &[&str] = &["-p", "15", "--all", "--min-score", "0"];
const AUTO: &[&str] = &["--automation", "--status-json"];
const WEAK: &[&str] = &[
    "-p",
    "15",
    "--symbols",
    "--symbols-set",
    "!?",
    "--max-consecutive",
    "1",
    "--timeout-ms",
    "10",
    "--min-score",
    "4",
];

fn status(output: &Output, code: i32) -> &str {
    assert_eq!(output.status.code(), Some(code));
    let line = std::str::from_utf8(&output.stderr).expect("UTF-8 status");
    assert!(line.starts_with('{') && line.ends_with("}\n"));
    assert_eq!(line.lines().count(), 1);
    assert_eq!(line.split(',').count(), 8);
    assert!(line.contains(&format!("\"success\":{}", code == 0)));
    assert!(line.contains(&format!("\"exit_code\":{code}")));
    line
}

#[test]
fn normal_and_quiet_generation_keep_their_output_contracts() {
    let normal = run(&[BASE, &["--no-prompt"]].concat(), b"");
    assert_eq!(normal.status.code(), Some(0));
    assert!(!normal.stderr.is_empty());
    let lines: Vec<_> = std::str::from_utf8(&normal.stdout)
        .expect("UTF-8 success")
        .lines()
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[1].chars().count(), 15);
    assert!(
        !normal
            .stderr
            .windows(lines[1].len())
            .any(|window| window == lines[1].as_bytes())
    );
    for flag in ["--quiet", "--porcelain"] {
        let quiet = run(
            &[BASE, &["--no-prompt", flag, "--show-strength"]].concat(),
            b"",
        );
        assert_eq!(quiet.status.code(), Some(0));
        assert!(quiet.stderr.is_empty());
        let password = std::str::from_utf8(&quiet.stdout).expect("UTF-8 output");
        assert_eq!(password.chars().count(), 16);
        assert!(password.ends_with('\n') && password.lines().count() == 1);
    }
}

#[test]
fn show_strength_is_a_success_report_on_stdout() {
    let output = run(&[BASE, &["--no-prompt", "--show-strength"]].concat(), b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(!output.stderr.is_empty());
    let lines: Vec<_> = std::str::from_utf8(&output.stdout)
        .expect("UTF-8 report")
        .lines()
        .collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[3].contains("Strength:"));
    assert!(
        !output
            .stderr
            .windows(lines[1].len())
            .any(|window| window == lines[1].as_bytes())
    );
}

#[test]
fn prompts_and_input_errors_are_written_to_stderr() {
    let interactive = run(&["--quiet", "--all", "--min-score", "0"], b"15\n");
    assert_eq!(interactive.status.code(), Some(0));
    assert_eq!(
        interactive
            .stdout
            .iter()
            .filter(|byte| **byte == b'\n')
            .count(),
        1
    );
    assert!(!interactive.stderr.is_empty());

    let invalid = run(&["--no-prompt", "-p", "14", "--all"], b"");
    assert_ne!(invalid.status.code(), Some(0));
    assert!(invalid.stdout.is_empty());
    assert!(!invalid.stderr.is_empty());

    let invalid_utf8 = run(&["--quiet", "--all"], &[0xff, b'\n']);
    assert_ne!(invalid_utf8.status.code(), Some(0));
    assert!(invalid_utf8.stdout.is_empty());
    assert!(!invalid_utf8.stderr.is_empty());

    let oversized = run(&["--quiet", "--all"], &vec![b'x'; 1025]);
    assert_ne!(oversized.status.code(), Some(0));
    assert!(oversized.stdout.is_empty());
    assert!(!oversized.stderr.is_empty());
}

#[test]
fn localized_input_diagnostics_and_warnings_stay_on_stderr() {
    for (lang, range, warning, retry, terminal) in [
        (
            "eng",
            "between 15 and 1024",
            "Warning: very weak target score",
            "attempt",
            "Failed to read input.",
        ),
        (
            "jpn",
            "15〜1024文字",
            "警告",
            "回目",
            "入力を読み取れませんでした。",
        ),
        (
            "deu",
            "zwischen 15 und 1024",
            "Warnung",
            "Versuch",
            "Eingabe konnte nicht gelesen werden.",
        ),
    ] {
        let args = &["-l", lang, "--all"];
        let invalid = run(&[&args[..], &["--no-prompt", "-p", "14"]].concat(), b"");
        assert_eq!(invalid.status.code(), Some(1));
        assert!(invalid.stdout.is_empty());
        assert!(
            std::str::from_utf8(&invalid.stderr)
                .unwrap()
                .contains(range),
            "{lang}"
        );

        let weak = run(
            &[&args[..], &["--no-prompt", "-p", "16", "--min-score", "0"]].concat(),
            b"",
        );
        assert_eq!(weak.status.code(), Some(0));
        let diagnostic = std::str::from_utf8(&weak.stderr).unwrap();
        assert!(
            diagnostic.contains(warning) && diagnostic.replace("(0/1)", "").contains('0'),
            "{lang}"
        );
        assert!(!diagnostic.contains('$'));
        assert_eq!(
            std::str::from_utf8(&weak.stdout).unwrap().lines().count(),
            3
        );

        for prompt in [&args[..], &["-l", lang, "-p", "16"]] {
            let eof = run(prompt, b"");
            assert_eq!(eof.status.code(), Some(1));
            assert!(eof.stdout.is_empty());
            let diagnostic = std::str::from_utf8(&eof.stderr).unwrap();
            assert_eq!(diagnostic.matches(retry).count(), 10, "{lang}");
            assert!(diagnostic.trim_end().ends_with(terminal), "{lang}");
            assert!(!diagnostic.contains("stdin reached EOF") && !diagnostic.contains('$'));
        }

        let quiet = run(
            &[
                &args[..],
                &["--quiet", "--no-prompt", "-p", "16", "--min-score", "1"],
            ]
            .concat(),
            b"",
        );
        assert_eq!(quiet.status.code(), Some(0));
        assert!(quiet.stderr.is_empty());
        let json = run(&[&args[..], AUTO, &["-p", "14"]].concat(), b"");
        assert!(json.stdout.is_empty());
        assert!(status(&json, 1).contains("\"score\":null"));
    }
}

#[test]
fn default_and_explicit_unicode_byte_limits_agree() {
    for (alphabet, extra, code) in [
        ("あい🌊", &[][..], 0),
        ("あい🌊", &["--max-bytes", "3072"], 0),
        ("あい", &[], 0),
        ("🌊🌿", &[], 2),
        ("あい🌊", &["--max-bytes", "3071"], 2),
        ("あい🌊", &["--exclude-chars", "い"], 2),
        ("あい🌊", &["--exclude-chars", "🌊"], 0),
        ("あい", &["--exclude-chars", "あい"], 2),
    ] {
        let base = [
            "--no-prompt",
            "--quiet",
            "-p",
            "1024",
            "--symbols",
            "--symbols-set",
            alphabet,
        ];
        let output = run(&[&base[..], extra].concat(), b"");
        assert_eq!(output.status.code(), Some(code), "{alphabet} {extra:?}");
        if code != 0 {
            assert!(output.stdout.is_empty());
            continue;
        }
        assert!(output.stderr.is_empty());
        let value = std::str::from_utf8(&output.stdout)
            .unwrap()
            .strip_suffix('\n')
            .unwrap();
        assert_eq!(value.chars().count(), 1024);
        assert_eq!(value.len(), 3072);
        assert!(value.chars().all(|ch| matches!(ch, 'あ' | 'い')));
        assert!(value.contains('あ') && value.contains('い'));
    }
}

#[test]
fn custom_unicode_symbols_preserve_character_and_byte_lengths() {
    let output = run(
        &[
            "--no-prompt",
            "-p",
            "15",
            "--symbols",
            "--symbols-set",
            "∞€",
            "--quiet",
            "--min-score",
            "0",
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let password = std::str::from_utf8(&output.stdout).expect("password should be UTF-8");
    assert_eq!(password.chars().count(), 16);
    assert_eq!(password.trim_end_matches('\n').len(), 45);
    assert!(
        password
            .trim_end_matches('\n')
            .chars()
            .all(|ch| ch == '∞' || ch == '€')
    );
}

#[test]
fn all_prefers_explicit_custom_symbols() {
    let output = run(
        &[BASE, &["--automation", "--symbols-set", "+?"]].concat(),
        b"",
    );
    assert_eq!(output.status.code(), Some(0));
    let password = std::str::from_utf8(&output.stdout).expect("password should be UTF-8");
    assert_eq!(password.chars().count(), 16);
    assert!(password.contains('+') || password.contains('?'));
    assert!(
        password
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "+?\n".contains(ch))
    );
}

#[test]
fn explicit_policy_constraints_are_all_satisfied() {
    let output = run(
        &[
            "--automation",
            "--no-prompt",
            "-p",
            "15",
            "--all",
            "--ascii-only",
            "--exclude-ambiguous",
            "--exclude-chars",
            "xyz",
            "--min-numbers",
            "1",
            "--min-uppercase",
            "1",
            "--min-lowercase",
            "1",
            "--min-symbols",
            "1",
            "--max-bytes",
            "15",
            "--max-consecutive",
            "1",
            "--first-class",
            "uppercase",
            "--last-class",
            "symbols",
            "--min-score",
            "0",
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(0));
    let password = std::str::from_utf8(&output.stdout).expect("password should be UTF-8");
    let password = password.trim_end_matches('\n');
    assert_eq!(password.chars().count(), 15);
    assert!(password.is_ascii());
    let characters: Vec<_> = password.chars().collect();
    assert!(characters.first().is_some_and(char::is_ascii_uppercase));
    assert!(
        characters
            .last()
            .is_some_and(|ch| !ch.is_ascii_alphanumeric())
    );
    assert!(characters.iter().any(char::is_ascii_digit));
    assert!(characters.iter().any(char::is_ascii_uppercase));
    assert!(characters.iter().any(char::is_ascii_lowercase));
    assert!(characters.iter().any(|ch| !ch.is_ascii_alphanumeric()));
    assert!(!password.chars().any(|ch| "0O1Ilxyz".contains(ch)));
    assert!(password.len() <= 15);
    assert!(characters.windows(2).all(|pair| pair[0] != pair[1]));
}

#[test]
fn automation_emits_one_secret_free_json_status_and_keeps_password_on_stdout() {
    let output = run(&[AUTO, BASE].concat(), b"");
    let json = status(&output, 0);
    let secret = std::str::from_utf8(&output.stdout).expect("UTF-8 output");
    assert!(secret.ends_with('\n') && secret.lines().count() == 1 && secret.len() == 16);
    assert!(!json.contains(secret.trim_end()));
    for key in [
        "\"score\":",
        "\"reached_target\":true",
        "\"evaluated_chars\":15",
        "\"total_chars\":15",
        "\"memory_locked\":true",
        "\"dump_protection\":",
    ] {
        assert!(json.contains(key));
    }
}

#[test]
fn automation_rejects_options_outside_automation_and_never_outputs_failed_candidates() {
    let missing = run(&[BASE, &["--status-json", "--no-prompt"]].concat(), b"");
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty() && !missing.stderr.starts_with(b"{"));

    for (flag, value, expected_code) in [
        ("--timeout-ms", "9", 2),
        ("--timeout-ms", "3600001", 2),
        ("--min-score", "5", 2),
        ("--min-score", "255", 2),
        ("--password-length", "14", 1),
        ("--password-length", "1025", 1),
    ] {
        let output = run(&[AUTO, &["--all", flag, value]].concat(), b"");
        assert!(output.stdout.is_empty());
        assert!(status(&output, expected_code).contains("\"score\":null"));
    }

    for flags in [
        ["--all", "--no-numbers"],
        ["--numbers", "--no-numbers"],
        ["--all", "--no-symbols"],
        ["--symbols-set", "!"],
    ] {
        let output = run(
            &[
                "--automation",
                "--no-prompt",
                "-p",
                "15",
                flags[0],
                flags[1],
            ],
            b"",
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }

    let unmet = run(&[AUTO, WEAK].concat(), b"");
    assert!(unmet.stdout.is_empty());
    assert!(status(&unmet, 3).contains("\"reached_target\":false"));
    let strict = run(&[WEAK, &["--strict", "--no-prompt"]].concat(), b"");
    assert_eq!(strict.status.code(), Some(3));
    assert!(strict.stdout.is_empty() && !strict.stderr.is_empty());
    let quiet = run(&[WEAK, &["--quiet", "--no-prompt"]].concat(), b"");
    assert_eq!(quiet.status.code(), Some(0));
    assert!(quiet.stdout.len() == 16 && quiet.stderr.is_empty());
}

#[test]
fn strict_target_failure_uses_selected_language_in_every_text_mode() {
    for (language, expected) in [
        ("eng", "Could not reach target score"),
        ("jpn", "目標スコア"),
        ("deu", "Zielwert"),
    ] {
        for mode in [
            &[][..],
            &["--quiet"][..],
            &["--porcelain"][..],
            &["--automation"][..],
        ] {
            let output = run(
                &[
                    WEAK,
                    &["--language", language, "--strict", "--no-prompt"],
                    mode,
                ]
                .concat(),
                b"",
            );
            assert_eq!(output.status.code(), Some(3));
            assert!(output.stdout.is_empty());
            let diagnostic = std::str::from_utf8(&output.stderr).expect("UTF-8 diagnostic");
            assert!(diagnostic.contains(expected));
            assert_eq!(diagnostic.lines().count(), 1);
        }
    }
}

#[test]
fn strict_target_status_json_has_only_the_machine_readable_line() {
    for language in ["eng", "jpn", "deu"] {
        let output = run(
            &[
                WEAK,
                &["--language", language, "--automation", "--status-json"],
            ]
            .concat(),
            b"",
        );
        assert!(output.stdout.is_empty());
        let json = status(&output, 3);
        assert!(json.contains("\"reached_target\":false"));
    }
}

#[cfg(unix)]
#[test]
fn strict_target_failure_never_writes_a_candidate_to_output_fd() {
    for (language, expected) in [
        ("eng", "Could not reach target score"),
        ("jpn", "目標スコア"),
        ("deu", "Zielwert"),
    ] {
        for status_json in [false, true] {
            let mut args = vec!["--automation"];
            args.extend_from_slice(WEAK);
            args.extend(["--language", language, "--output-fd", "99"]);
            if status_json {
                args.push("--status-json");
            }
            let (output, dedicated_output) = run_with_output_fd(&args);
            assert_eq!(output.status.code(), Some(3));
            assert!(output.stdout.is_empty());
            assert!(dedicated_output.is_empty());
            if status_json {
                let json = status(&output, 3);
                assert!(json.contains("\"reached_target\":false"));
            } else {
                assert!(
                    std::str::from_utf8(&output.stderr)
                        .expect("UTF-8 diagnostic")
                        .contains(expected)
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn output_fd_rejects_standard_descriptors_and_invalid_descriptors() {
    for fd in ["0", "1", "2", "-1", "999999"] {
        let output = run(&[AUTO, BASE, &["--output-fd", fd]].concat(), b"");
        status(&output, if fd == "999999" { 1 } else { 2 });
        assert!(output.stdout.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn output_fd_rejects_a_duplicate_of_stdout() {
    use std::os::unix::process::CommandExt;

    let mut command = Command::new(env!("CARGO_BIN_EXE_rupass"));
    command
        .args(AUTO)
        .args(BASE)
        .args(["--output-fd", "99"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: dup2 is async-signal-safe and changes only child descriptor 99.
    unsafe {
        command.pre_exec(|| {
            if libc::dup2(1, 99) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().expect("rupass should start");
    let output = child.wait_with_output().expect("rupass should finish");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

#[test]
fn no_prompt_requires_an_explicit_password_length() {
    let output = run(&["--automation", "--no-prompt", "--all"], b"");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn require_no_dump_fails_closed_when_dump_exclusion_is_unsupported() {
    let output = run(&[AUTO, BASE, &["--require-no-dump"]].concat(), b"");
    assert!(output.stdout.is_empty());
    assert!(status(&output, 1).contains("\"dump_protection\":\"unsupported\""));
}

#[cfg(target_os = "linux")]
#[test]
fn require_no_dump_accepts_applied_dump_exclusion() {
    let output = run(&[AUTO, BASE, &["--require-no-dump"]].concat(), b"");
    assert!(status(&output, 0).contains("\"dump_protection\":\"applied\""));
    assert_eq!(output.stdout.len(), 16);
}

#[cfg(unix)]
#[test]
fn output_fd_writes_only_to_the_requested_pipe() {
    let (output, secret_output) =
        run_with_output_fd(&[AUTO, BASE, &["--output-fd", "99"]].concat());
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr.iter().filter(|byte| **byte == b'\n').count(),
        1
    );
    assert_eq!(
        secret_output.iter().filter(|byte| **byte == b'\n').count(),
        1
    );
    assert_eq!(
        std::str::from_utf8(&secret_output)
            .expect("password should be UTF-8")
            .chars()
            .count(),
        16
    );
}

#[test]
fn normal_prompt_retries_never_mix_with_success_output() {
    let output = run(&["--all", "--min-score", "0"], b"14\n15\n");
    assert_eq!(output.status.code(), Some(0));
    let stdout = std::str::from_utf8(&output.stdout).expect("UTF-8 success report");
    let stderr = std::str::from_utf8(&output.stderr).expect("UTF-8 prompts");
    assert!(stdout.starts_with("Password Generation Result\n"));
    assert_eq!(stdout.lines().count(), 3);
    assert_eq!(stderr.matches("Please enter a password length").count(), 2);
    assert_eq!(stderr.matches("Password length must be between").count(), 1);
    assert!(!stdout.contains("Please enter") && !stdout.contains("must be between"));
    for flags in [
        &["--all"][..],
        &["--no-prompt", "-p", "15"],
        &["--automation", "-p", "15"],
    ] {
        let error = run(flags, b"");
        assert_eq!(error.status.code(), Some(1));
        assert!(error.stdout.is_empty() && !error.stderr.is_empty());
    }
}

#[test]
fn byte_limits_and_class_ambiguity_are_enforced_before_search() {
    let base = [AUTO, BASE].concat();
    for flags in [
        &["--symbols-set", "1?", "--min-numbers", "1"][..],
        &["--symbols-set", "1?", "--last-class", "symbols"],
        &["--symbols-set", "界", "--max-bytes", "16"],
        &["--max-bytes", "3073"],
        &["--min-uppercase", "18446744073709551615"],
        &["--min-symbols", "14"],
        &["--max-consecutive", "0"],
        &["--ascii-only", "--symbols-set", "界"],
    ] {
        let error = run(&[base.as_slice(), flags].concat(), b"");
        assert_eq!(error.status.code(), Some(2));
        assert!(error.stdout.is_empty());
        assert!(
            error
                .stderr
                .starts_with(b"{\"success\":false,\"score\":null,")
        );
    }
    for flags in [
        &["--symbols-set", "1?", "--min-uppercase", "2"][..],
        &["--symbols", "--symbols-set", "1?", "--max-consecutive", "1"],
        &[
            "--symbols-set",
            "界",
            "--max-bytes",
            "17",
            "--last-class",
            "symbols",
        ],
    ] {
        let output = run(&[base.as_slice(), flags].concat(), b"");
        assert_eq!(output.status.code(), Some(0));
        let line = std::str::from_utf8(&output.stdout).expect("UTF-8 output");
        assert!(
            line.chars()
                .all(|c| c.is_ascii_alphanumeric() || "?界\n".contains(c))
        );
        if flags[1] == "界" {
            assert!(line.ends_with("界\n") && line.len() == 18);
        }
    }
}

#[test]
fn long_automation_status_reports_the_evaluated_prefix() {
    let output = run(
        &[
            "--automation",
            "--status-json",
            "-p",
            "101",
            "--all",
            "--min-score",
            "0",
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(0));
    let status = std::str::from_utf8(&output.stderr).expect("UTF-8 status");
    assert!(status.contains("\"evaluated_chars\":100,\"total_chars\":101"));
    assert_eq!(status.lines().count(), 1);
}

#[cfg(unix)]
#[test]
fn broken_password_pipe_never_falls_back_and_status_failure_is_fatal() -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let fd = writer.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rupass"));
    command.args(AUTO).args(BASE).args(["--output-fd", "98"]);
    // SAFETY: the parent retains writer until spawn, and only the async-signal-safe dup2 runs in the child.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(fd, 98) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let status = std::str::from_utf8(&output.stderr).expect("UTF-8 status");
    assert_eq!(status.lines().count(), 1);
    assert!(status.contains("\"reached_target\":true") && status.contains("\"success\":false"));
    let status_error = Command::new(env!("CARGO_BIN_EXE_rupass"))
        .args(AUTO)
        .args(BASE)
        .stderr(writer)
        .output()?;
    assert_eq!(status_error.status.code(), Some(1));
    let missing = run(&["--output-fd", "3", "-p", "15", "--all"], b"");
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    Ok(())
}
