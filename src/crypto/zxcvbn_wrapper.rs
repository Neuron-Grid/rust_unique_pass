use zxcvbn::zxcvbn;

pub const MAX_PASSWORD_CHARS: usize = 1024;
pub const MAX_PASSWORD_BYTES: usize = 3072;
pub(crate) const EVALUATION_LIMIT: usize = 100;

/// zxcvbnによるパスワード強度推定（推奨）
/// # 引数
/// - `password`: 評価対象のパスワード文字列
/// # 戻り値
/// - 成功時は推定試行回数の log2 値（ビット）とスコア（0〜4）を返します。
/// - 強度推定は先頭100 Unicode文字を対象とします。
/// - Err(String): エラー詳細
/// # セキュリティ考慮事項
/// - この関数はzxcvbnアルゴリズムを用いてパスワード強度を推定します。
/// - エラー時は詳細なエラー内容を返します。
pub fn zxcvbn_entropy_score(password: &str) -> Result<(f64, u8), String> {
    if password.is_empty() {
        return Err("password cannot be empty".to_string());
    }
    let char_len = password.chars().count();
    if char_len > MAX_PASSWORD_CHARS {
        return Err(format!(
            "password character length {} exceeds maximum allowed {}",
            char_len, MAX_PASSWORD_CHARS
        ));
    }
    let byte_len = password.len();
    if byte_len > MAX_PASSWORD_BYTES {
        return Err(format!(
            "password byte length {} exceeds maximum allowed {}",
            byte_len, MAX_PASSWORD_BYTES
        ));
    }

    let analysis = zxcvbn(password, &[]);
    let bits_of_guesses = analysis.guesses_log10() * std::f64::consts::LOG2_10;
    if !bits_of_guesses.is_finite() || bits_of_guesses < 0.0 {
        return Err("invalid strength estimate".to_string());
    }
    let score_u8: u8 = analysis.score().into();
    Ok((bits_of_guesses, score_u8))
}
