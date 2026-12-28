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

use crate::core::app_errors::Result;
use rand::{CryptoRng, Rng};
use subtle::{Choice, ConstantTimeEq};

/// 文字列や乱数を扱う補助関数です。厳密な定時間動作は保証しません。
pub struct TimingSafeOps;

impl TimingSafeOps {
    const HYBRID_ATTEMPTS: usize = 8;

    /// 全要素を順に走査して文字を選択します。
    ///
    /// # セキュリティ
    /// 実行時間は文字集合の長さやコンパイラ、ハードウェアに依存します。
    /// 定時間性やタイミング攻撃への耐性は保証しません。
    pub fn constant_time_select(chars: &[char], index: usize) -> Option<char> {
        if chars.is_empty() {
            return None;
        }

        // インデックスを安全な範囲に制限
        let len = chars.len();
        let safe_index = index % len;

        // 全要素を走査し、条件付きで選択
        let mut result = chars[0];
        for (i, &ch) in chars.iter().enumerate() {
            // i == safe_indexの場合に1、そうでない場合に0
            let is_target = Choice::from((i == safe_index) as u8);
            // choice による値選択だけを行う。周囲の処理時間は保証しない。
            result = Self::conditional_select_char(result, ch, is_target);
        }

        Some(result)
    }

    /// 条件付き文字選択
    fn conditional_select_char(a: char, b: char, choice: Choice) -> char {
        let a_val = a as u32;
        let b_val = b as u32;

        // choiceが1の場合はb、0の場合はaを選択
        let mask = u32::from(choice.unwrap_u8()).wrapping_neg();
        let result = (a_val & !mask) | (b_val & mask);

        // char::from_u32は無効なUnicodeコードポイントでNoneを返す可能性があるが、
        // a_valとb_valは既に有効なcharから来ているため、resultも有効なはず
        char::from_u32(result).unwrap_or(a)
    }

    /// 2つの文字列を比較します。
    ///
    /// # セキュリティ
    /// 同じ長さの場合は `subtle` のバイト列比較を使います。異なる長さでは
    /// 最大の入力長に応じて処理し、長さや実行環境から情報が漏れる可能性があります。
    /// この関数全体で厳密な定時間性は保証しません。
    pub fn constant_time_compare(a: &str, b: &str) -> bool {
        if a.len() != b.len() {
            // 入力長の差を含めて比較結果を返す。
            return Self::constant_time_compare_bytes(a.as_bytes(), b.as_bytes());
        }

        a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1
    }

    /// バイト列の定時間比較
    /// 長さが異なる場合も対応
    /// 入力長に比例して処理量が変わるため、長さの情報は漏れる可能性がある
    fn constant_time_compare_bytes(a: &[u8], b: &[u8]) -> bool {
        let len = a.len().max(b.len());
        let mut result = Choice::from(1u8);

        // 長さの比較
        result &= a.len().ct_eq(&b.len());

        // 内容の比較
        // パディングして同じ長さにする
        for i in 0..len {
            let a_byte = if i < a.len() { a[i] } else { 0 };
            let b_byte = if i < b.len() { b[i] } else { 0 };
            result &= a_byte.ct_eq(&b_byte);
        }

        result.unwrap_u8() == 1
    }

    /// 互換性のため残しているダミー演算です。
    ///
    /// # 注意
    /// 演算は予測可能で、タイミングノイズや攻撃耐性を提供しません。
    pub fn add_timing_noise() {
        let mut dummy = 0u64;
        for _ in 0..4 {
            dummy = dummy
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            // 最適化防止
            std::hint::black_box(dummy);
        }
    }

    /// セキュアなインデックス生成
    ///
    /// # セキュリティ
    /// 最初に成功した値を最大8回の候補取得から選びます。成功値が得られない場合は
    /// リジェクションサンプリングを続けるため、実行回数は一定ではありません。
    /// 定時間性は保証しません。
    ///
    /// `Rng` のエラー型は `Infallible` です。互換性のため戻り値は `Result` を維持します。
    pub fn secure_random_index<R>(rng: &mut R, max: usize) -> Result<usize>
    where
        R: Rng + CryptoRng + ?Sized,
    {
        if max == 0 {
            return Ok(0);
        }

        // 2の累乗に切り上げ
        let mask = match max.checked_next_power_of_two() {
            Some(power) => power - 1,
            None => usize::MAX,
        };

        // 固定回数の候補取得後、値がなければ一様性を優先して再取得する。
        let mut selected = 0usize;
        let mut selected_flag = 0u8;

        for _ in 0..Self::HYBRID_ATTEMPTS {
            let random_value = Self::next_random_usize(rng);
            let candidate = random_value & mask;
            let valid = (candidate < max) as u8;
            let take = valid & (selected_flag ^ 1);
            let choose_mask = (take as usize).wrapping_neg();
            selected = (selected & !choose_mask) | (candidate & choose_mask);
            selected_flag |= valid;
        }

        if selected_flag == 1 {
            return Ok(selected);
        }

        // フォールバック: バイアス排除を優先
        loop {
            let random_value = Self::next_random_usize(rng);
            let candidate = random_value & mask;
            if candidate < max {
                return Ok(candidate);
            }
        }
    }

    fn next_random_usize<R>(rng: &mut R) -> usize
    where
        R: Rng + CryptoRng + ?Sized,
    {
        const USIZE_BYTES: usize = std::mem::size_of::<usize>();
        let mut bytes = zeroize::Zeroizing::new([0u8; USIZE_BYTES]);
        rng.fill_bytes(bytes.as_mut());
        usize::from_le_bytes(*bytes)
    }
}

impl TimingSafeOps {
    /// 2つの文字列を先頭から最大 `max_len` 個のUnicodeスカラー値まで連結します。
    ///
    /// # 注意
    /// この関数は定時間性やタイミング攻撃への耐性を提供しません。
    pub fn constant_time_concat(s1: &str, s2: &str, max_len: usize) -> String {
        let cap = s1
            .len()
            .saturating_add(s2.len())
            .min(max_len.saturating_mul(4));
        let mut result = String::with_capacity(cap);
        for ch in s1.chars().chain(s2.chars()).take(max_len) {
            result.push(ch);
        }
        result
    }

    /// Fisher–Yates アルゴリズムでスライスをシャッフルします。
    ///
    /// # セキュリティ
    /// 乱数インデックス取得でのリジェクションにより実行時間が変わるため、
    /// 定時間性は保証しません。
    pub fn secure_shuffle<T, R>(items: &mut [T], rng: &mut R) -> Result<()>
    where
        R: Rng + CryptoRng + ?Sized,
    {
        let len = items.len();

        for i in (1..len).rev() {
            // セキュアなインデックス生成
            let j = TimingSafeOps::secure_random_index(rng, i + 1)?;
            items.swap(i, j);
        }

        Ok(())
    }
}
