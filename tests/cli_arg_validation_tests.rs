use clap::Parser;
use rust_unique_pass::RupassArgs;

type TestResult<T> = std::result::Result<T, String>;

#[test]
fn invalid_timeout_ms_is_rejected() {
    let res = RupassArgs::try_parse_from([
        "rupass",
        "--timeout-ms",
        "5", // < 10
    ]);
    assert!(
        res.is_err(),
        "timeout < 10 must be rejected with code 2 by clap"
    );
}

#[test]
fn invalid_min_score_is_rejected() {
    let res = RupassArgs::try_parse_from(["rupass", "--min-score", "5"]);
    assert!(
        res.is_err(),
        "min-score > 4 must be rejected with code 2 by clap"
    );
}

#[test]
fn porcelain_alias_for_quiet() -> TestResult<()> {
    let res = RupassArgs::try_parse_from(["rupass", "--porcelain"])
        .map_err(|e| format!("parse porcelain flag failed: {e:?}"))?;
    assert!(res.quiet);
    Ok(())
}

#[test]
fn symbols_set_requires_symbols_flag() {
    let res = RupassArgs::try_parse_from(["rupass", "--symbols-set", "!@#"]);
    assert!(
        res.is_err(),
        "--symbols-set without --symbols should be rejected"
    );
}

#[test]
fn symbols_set_with_symbols_parses() -> TestResult<()> {
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", "!@#"])
        .map_err(|e| format!("parse symbols flag failed: {e:?}"))?;
    assert!(res.symbols);
    assert_eq!(res.symbols_set.as_deref(), Some("!@#"));
    Ok(())
}

#[test]
fn symbols_set_empty_is_rejected() {
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", ""]);
    assert!(res.is_err(), "empty --symbols-set must be rejected by clap");
}

#[test]
fn symbols_set_exceeding_char_cap_is_rejected() {
    // 129 ASCII chars > SYMBOLS_SET_MAX_CHARS (128)
    let big = "a".repeat(129);
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", &big]);
    assert!(
        res.is_err(),
        "--symbols-set exceeding char cap must be rejected by clap"
    );
}

#[test]
fn symbols_set_at_char_cap_boundary_parses() -> TestResult<()> {
    // 128 ASCII chars == SYMBOLS_SET_MAX_CHARS (boundary inclusive)
    let at_cap = "a".repeat(128);
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", &at_cap])
        .map_err(|e| format!("parse symbols-set at cap failed: {e:?}"))?;
    assert_eq!(res.symbols_set.as_deref(), Some(at_cap.as_str()));
    Ok(())
}

#[test]
fn symbols_set_exceeding_byte_cap_is_rejected() {
    // 65 four-byte chars = 65 chars / 260 bytes; 65 ≤ 128 chars OK,
    // but 260 > 256 bytes → must be rejected by the byte cap.
    let big_bytes: String = "🌟".repeat(65);
    assert!(big_bytes.chars().count() <= 128);
    assert!(big_bytes.len() > 256);
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", &big_bytes]);
    assert!(
        res.is_err(),
        "--symbols-set exceeding byte cap must be rejected by clap"
    );
}

// Fix 4: 制御文字 / ANSI エスケープシーケンスの拒否回帰テスト。
// `parse_symbols_set` の制御文字チェックによって、
// CLI 引数経路・対話経路・出力経路の三経路で制御文字混入を防ぐ。

#[test]
fn symbols_set_with_ansi_escape_is_rejected() {
    // ANSI カラー制御シーケンス "\x1b[31;1m" は ESC (U+001B) を含む。
    let ansi_escape = "\x1b[31;1m";
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", ansi_escape]);
    assert!(
        res.is_err(),
        "--symbols-set containing ANSI escape must be rejected"
    );
}

#[test]
fn symbols_set_with_newline_is_rejected() {
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", "a\nb"]);
    assert!(res.is_err(), "--symbols-set containing LF must be rejected");
}

#[test]
fn symbols_set_with_carriage_return_is_rejected() {
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", "a\rb"]);
    assert!(res.is_err(), "--symbols-set containing CR must be rejected");
}

#[test]
fn symbols_set_with_tab_is_rejected() {
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", "a\tb"]);
    assert!(
        res.is_err(),
        "--symbols-set containing TAB must be rejected"
    );
}

#[test]
fn symbols_set_with_nul_is_rejected() {
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", "a\0b"]);
    assert!(
        res.is_err(),
        "--symbols-set containing NUL must be rejected"
    );
}

#[test]
fn symbols_set_with_bell_is_rejected() {
    // BEL (U+0007) は C0 制御文字。
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", "a\x07b"]);
    assert!(
        res.is_err(),
        "--symbols-set containing BEL must be rejected"
    );
}

#[test]
fn symbols_set_with_printable_unicode_parses() -> TestResult<()> {
    // 印字可能な多国語文字 (∞ U+221E, € U+20AC) は制御文字ではないため
    // 通過することを回帰確認する。
    let printable = "∞€";
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", printable])
        .map_err(|e| format!("parse symbols-set with printable unicode failed: {e:?}"))?;
    assert_eq!(res.symbols_set.as_deref(), Some(printable));
    Ok(())
}

#[test]
fn symbols_set_with_ascii_space_parses() -> TestResult<()> {
    // 通常のスペース (U+0020) は制御文字ではないため通過する。
    let with_space = "a b";
    let res = RupassArgs::try_parse_from(["rupass", "--symbols", "--symbols-set", with_space])
        .map_err(|e| format!("parse symbols-set with space failed: {e:?}"))?;
    assert_eq!(res.symbols_set.as_deref(), Some(with_space));
    Ok(())
}
