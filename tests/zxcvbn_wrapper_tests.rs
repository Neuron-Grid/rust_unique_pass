use rust_unique_pass::{MAX_PASSWORD_CHARS, zxcvbn_entropy_score};
use zxcvbn::zxcvbn;

type TestResult<T> = std::result::Result<T, String>;

#[test]
fn empty_password() -> TestResult<()> {
    match zxcvbn_entropy_score("") {
        Ok(_) => Err("expected error for empty password".to_string()),
        Err(err) => {
            if err == "password cannot be empty" {
                Ok(())
            } else {
                Err(format!("unexpected error: {err}"))
            }
        }
    }
}

#[test]
fn too_long_password() -> TestResult<()> {
    let long = "a".repeat(MAX_PASSWORD_CHARS + 1);
    match zxcvbn_entropy_score(&long) {
        Ok(_) => Err("expected error for long password".to_string()),
        Err(err_msg) => {
            if err_msg.contains("character length") {
                Ok(())
            } else {
                Err(format!("unexpected error: {err_msg}"))
            }
        }
    }
}

#[test]
fn too_long_password_bytes() -> TestResult<()> {
    let long = "\u{1F980}".repeat(MAX_PASSWORD_CHARS);
    match zxcvbn_entropy_score(&long) {
        Ok(_) => Err("expected error for long password bytes".to_string()),
        Err(err_msg) => {
            if err_msg.contains("byte length") {
                Ok(())
            } else {
                Err(format!("unexpected error: {err_msg}"))
            }
        }
    }
}

#[test]
fn valid_password() -> TestResult<()> {
    let (bits, score) = zxcvbn_entropy_score("correcthorsebatterystaple")
        .map_err(|e| format!("expected valid result: {e}"))?;
    assert!(bits > 0.0);
    assert!(score <= 4);
    Ok(())
}

#[test]
fn entropy_uses_unsaturated_log_guess_estimate() -> TestResult<()> {
    let password = "A9!bC8@dE7#fG6$hI5%jK4";
    let analysis = zxcvbn(password, &[]);
    assert_eq!(analysis.guesses(), u64::MAX);
    let (bits, _) =
        zxcvbn_entropy_score(password).map_err(|e| format!("expected valid result: {e}"))?;
    assert!(bits.is_finite());
    assert!(bits > (u64::MAX as f64).log2());
    assert!((bits - analysis.guesses_log10() * std::f64::consts::LOG2_10).abs() < 0.0001);
    Ok(())
}

#[test]
fn strength_evaluation_is_limited_to_first_100_unicode_characters() -> TestResult<()> {
    for count in [15, 99, 100, 101, 256, 512, MAX_PASSWORD_CHARS] {
        let password = "パ".repeat(count);
        let (bits, score) =
            zxcvbn_entropy_score(&password).map_err(|e| format!("expected valid result: {e}"))?;
        assert!(bits.is_finite());
        assert!(score <= 4);
    }

    let evaluated = "a".repeat(100);
    let with_ignored_suffix = format!("{evaluated}Z");
    assert_eq!(
        zxcvbn_entropy_score(&evaluated),
        zxcvbn_entropy_score(&with_ignored_suffix)
    );
    Ok(())
}
