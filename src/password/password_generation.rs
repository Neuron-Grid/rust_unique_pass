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
use crate::core::app_errors::{GenerationError, Result};
use crate::crypto::global_rng::ByteStream;
use crate::crypto::secure_memory::SecureString;
use crate::crypto::zxcvbn_wrapper::zxcvbn_entropy_score;
use crate::password::password_length::{validate_password_byte_length, validate_password_length};
use crate::password::policy::{Policy, needs_byte_limit};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const MAX_GENERATION_ATTEMPTS: usize = 500_000;
const YIELD_INTERVAL: usize = 32;
pub(crate) const MAX_TIMEOUT_MS: u64 = 3_600_000;
pub(crate) const MIN_TIMEOUT_MS: u64 = 10;
pub(crate) const MAX_SCORE: u8 = 4;

/// # Overview
/// 与えられた文字集合構成で `length` 文字のパスワードが
/// [`crate::crypto::zxcvbn_wrapper::MAX_PASSWORD_BYTES`] 以内に
/// 収まる可能性があるかを事前検査する。
///
/// 下限バイト数の計算:
/// - 非空の `required set` は必ず1文字ずつ含まれるので、各セットの最小 UTF-8
///   バイト長の合計が下限の一部となる。
/// - 残りの `length - 非空req数` 文字は `all_vec` から選ばれるため、
///   `all_vec` の最小 UTF-8 バイト長 × 残り文字数 を加算する。
///
/// この下限すら `MAX_PASSWORD_BYTES` を超える場合、どの候補も
/// バイト長超過で棄却されるため、探索ループに入らず即エラーとする。
/// DoS 防御を目的とした事前検査であり、パスワード強度評価とは独立している。
///
/// # Errors
/// - `length` が `all_vec`/`req` に対して論理的に成立しない場合
///   ([`GenerationError::InvalidLength`])
/// - 下限バイト数が [`MAX_PASSWORD_BYTES`] を超える場合
///   ([`GenerationError::InvalidCharset`])
pub(crate) fn validate_charset_feasibility(
    all_vec: &[char],
    req: &[Vec<char>],
    length: usize,
) -> Result<()> {
    if all_vec.is_empty() {
        return Err(GenerationError::GenerationFailed);
    }

    // 非空の required set を数え、各セットの最小バイト長を集める。
    let mut nonempty_req_count: usize = 0;
    let mut req_min_bytes_sum: usize = 0;
    for set in req {
        if set.is_empty() {
            continue;
        }
        nonempty_req_count += 1;
        let min_in_set = set.iter().map(|c| c.len_utf8()).min().unwrap_or(0);
        req_min_bytes_sum = req_min_bytes_sum.saturating_add(min_in_set);
    }

    if nonempty_req_count > length {
        return Err(GenerationError::InvalidLength);
    }

    let all_min_bytes = all_vec.iter().map(|c| c.len_utf8()).min().unwrap_or(0);

    let remaining = length - nonempty_req_count;
    let min_possible_bytes =
        req_min_bytes_sum.saturating_add(remaining.saturating_mul(all_min_bytes));

    if min_possible_bytes > crate::crypto::zxcvbn_wrapper::MAX_PASSWORD_BYTES {
        return Err(GenerationError::InvalidCharset(format!(
            "minimum possible byte length {} exceeds MAX_PASSWORD_BYTES {} for password length {}",
            min_possible_bytes,
            crate::crypto::zxcvbn_wrapper::MAX_PASSWORD_BYTES,
            length
        )));
    }

    // A homogeneous alphabet (including mandatory positions) can never pass.
    // A second distinct scalar must fit even when the cheapest choice for
    // every position is the same (e.g. 1024 three-byte symbols plus an emoji).
    let mut cheapest = None;
    let mut extra = usize::MAX;
    for set in req
        .iter()
        .map(Vec::as_slice)
        .chain((remaining > 0).then_some(all_vec))
    {
        let Some(&ch) = set.iter().min_by_key(|c| c.len_utf8()) else {
            continue;
        };
        if *cheapest.get_or_insert(ch) != ch {
            return Ok(());
        }
        if let Some(cost) = set
            .iter()
            .filter(|&&c| c != ch)
            .map(|c| c.len_utf8() - ch.len_utf8())
            .min()
        {
            extra = extra.min(cost);
        }
    }
    if min_possible_bytes.saturating_add(extra) > crate::MAX_PASSWORD_BYTES {
        return Err(GenerationError::InvalidCharset(
            "two distinct characters must fit".into(),
        ));
    }
    Ok(())
}

/// 時間予算による生成結果
///
/// 生成ループ終端で確定したパスワードは [`SecureString`] に格納される。
/// 生成途中の中間バッファは性能上の理由から `Zeroizing<String>` のまま保持し、
/// ベスト候補確定の瞬間にのみセキュアメモリへコピーされる。
pub(crate) struct GenerationOutcome {
    pub password: SecureString,
    pub score: u8,
    pub entropy_bits: f64,
    pub reached_target: bool,
}

/// 候補スコア情報
struct CandidateScore {
    score: u8,
    entropy_bits: f64,
}

/// 強度評価抽象化トレイト
pub trait PasswordStrengthEvaluator {
    fn score_entropy(&self, pwd: &str) -> Result<(u8, f64)>;
}

/// 実装: zxcvbn を用いた評価器
pub struct ZxcvbnEvaluator;

impl PasswordStrengthEvaluator for ZxcvbnEvaluator {
    fn score_entropy(&self, pwd: &str) -> Result<(u8, f64)> {
        let (bits, score) =
            zxcvbn_entropy_score(pwd).map_err(GenerationError::StrengthEvaluationError)?;
        Ok((score, bits))
    }
}

fn evaluate_candidate(
    candidate: &str,
    evaluator: &dyn PasswordStrengthEvaluator,
) -> Result<CandidateScore> {
    let (score, bits) = evaluator.score_entropy(candidate)?;
    if score > MAX_SCORE || !bits.is_finite() || bits < 0.0 {
        return Err(GenerationError::StrengthEvaluationError(
            "invalid strength estimate".into(),
        ));
    }
    Ok(CandidateScore {
        score,
        entropy_bits: bits,
    })
}

/// 時刻依存を分離するためのクロック抽象化
trait Clock {
    fn now(&self) -> Duration;
}

/// 実運用向けの単調時間クロック
struct SystemClock {
    start: Instant,
}

impl SystemClock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }
}

/// Validated before the first OS RNG request. Tests can inject a zero-duration clock budget.
pub(crate) struct StrengthSearchConfig {
    pub(super) all_vec: Vec<char>,
    pub(super) req: Vec<Vec<char>>,
    pub(super) policy: Option<Policy>,
    pub(super) len: usize,
    pub(super) timeout_ms: u64,
    pub(super) min_score: u8,
    pub(super) strict: bool,
}

/// Only non-secret observations survive a failed search.
#[derive(Default)]
pub(crate) struct SearchStatus {
    pub score: Option<u8>,
    pub dump: Option<AdditionalProtectionStatus>,
}

struct Workspace {
    chars: Zeroizing<Vec<char>>,
    text: Zeroizing<String>,
}

enum Selection<'a> {
    Policy(&'a Policy),
    Shuffle(&'a [char], &'a [Vec<char>]),
    BudgetedShuffle(&'a [(&'a [char], usize)]),
}

// The legacy API can require arbitrary sets, including sets outside the free alphabet.
// Reserve the cheapest suffix before drawing each position, then shuffle as usual.
fn budgeted_positions<'a>(
    all: &'a [char],
    req: &'a [Vec<char>],
    len: usize,
) -> Result<Vec<(&'a [char], usize)>> {
    let minimum = |set: &[char]| set.iter().map(|c| c.len_utf8()).min().unwrap_or(0);
    let mut positions = Vec::new();
    positions
        .try_reserve_exact(len)
        .map_err(|_| GenerationError::GenerationFailed)?;
    for set in req.iter().filter(|s| !s.is_empty()) {
        positions.push((set.as_slice(), minimum(set)));
    }
    positions.resize(len, (all, minimum(all)));
    let mut available = crate::MAX_PASSWORD_BYTES;
    for (_, width) in positions.iter_mut().rev() {
        let cost = *width;
        *width = available;
        available = available
            .checked_sub(cost)
            .ok_or(GenerationError::GenerationFailed)?;
    }
    Ok(positions)
}

fn text_buffer(len: usize) -> Result<Zeroizing<String>> {
    let capacity = len.checked_mul(4).ok_or(GenerationError::InvalidLength)?;
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(capacity)
        .map_err(|_| GenerationError::GenerationFailed)?;
    Ok(text)
}

impl Workspace {
    fn new(len: usize) -> Result<Self> {
        let mut chars = Zeroizing::new(Vec::new());
        chars
            .try_reserve_exact(len)
            .map_err(|_| GenerationError::GenerationFailed)?;
        Ok(Self {
            chars,
            text: text_buffer(len)?,
        })
    }

    fn assemble<S: ByteStream>(
        &mut self,
        sampler: &mut StreamingIndexSampler<S>,
        len: usize,
        selection: &Selection<'_>,
        mut swaps: Option<&mut usize>,
    ) -> Result<bool> {
        let chars = &mut self.chars;
        let filled = (|| -> Result<()> {
            match *selection {
                Selection::Policy(policy) => {
                    policy.fill(chars, |max| sampler.next_index(max))?;
                    if !policy.accepts(chars) {
                        return Err(GenerationError::GenerationFailed);
                    }
                    return Ok(());
                }
                Selection::Shuffle(all, req) => {
                    for set in req.iter().filter(|set| !set.is_empty()) {
                        chars.push(set[sampler.next_index(set.len())?]);
                    }
                    while chars.len() < len {
                        chars.push(all[sampler.next_index(all.len())?]);
                    }
                }
                Selection::BudgetedShuffle(positions) => {
                    let mut used = 0;
                    for &(set, limit) in positions {
                        let fits = |c: &&char| used + c.len_utf8() <= limit;
                        let mut eligible = set.iter().filter(fits);
                        let index = sampler.next_index(eligible.clone().count())?;
                        let ch = *eligible
                            .nth(index)
                            .ok_or(GenerationError::GenerationFailed)?;
                        chars.push(ch);
                        used += ch.len_utf8();
                    }
                }
            }
            for i in (1..chars.len()).rev() {
                let j = sampler.next_index(i + 1)?;
                chars.swap(i, j);
                if let Some(count) = swaps.as_deref_mut() {
                    *count += 1;
                }
            }
            Ok(())
        })();
        let valid =
            filled.is_ok() && chars.len() == len && chars.windows(2).any(|pair| pair[0] != pair[1]);
        if valid {
            for &ch in chars.iter() {
                self.text.push(ch);
            }
        }
        chars.zeroize();
        filled?;
        Ok(valid && validate_password_byte_length(&self.text).is_ok())
    }
}

impl StrengthSearchConfig {
    pub(super) async fn search(
        &self,
        rng: &mut impl ByteStream,
        evaluator: &dyn PasswordStrengthEvaluator,
        status: &mut SearchStatus,
    ) -> Result<GenerationOutcome> {
        produce_password_within_time_with_sampler_and_clock(
            &mut StreamingIndexSampler::new(rng),
            self,
            evaluator,
            &SystemClock::new(),
            status,
        )
        .await
    }
}

async fn produce_password_within_time_with_sampler_and_clock<S: ByteStream, C: Clock>(
    sampler: &mut StreamingIndexSampler<S>,
    config: &StrengthSearchConfig,
    evaluator: &dyn PasswordStrengthEvaluator,
    clock: &C,
    status: &mut SearchStatus,
) -> Result<GenerationOutcome> {
    let deadline = clock
        .now()
        .checked_add(Duration::from_millis(config.timeout_ms))
        .ok_or(GenerationError::InvalidTimeout)?;
    let mut workspace = Workspace::new(config.len)?;
    let selection = match &config.policy {
        Some(policy) => Selection::Policy(policy),
        None => Selection::Shuffle(&config.all_vec, &config.req),
    };
    let mut best: Option<(Zeroizing<String>, CandidateScore)> = None;
    let mut first = true;
    let mut batch = 0;

    // Always allow one attempt. No subsequent evaluation begins after the budget check fails.
    while first || clock.now() < deadline {
        first = false;
        if workspace.assemble(sampler, config.len, &selection, None)? {
            let scored = evaluate_candidate(&workspace.text, evaluator)?;
            if scored.score >= config.min_score {
                status.score = Some(scored.score);
                best = Some((workspace.text, scored));
                break;
            }
            if best.as_ref().is_none_or(|(_, old)| {
                (scored.score, scored.entropy_bits) > (old.score, old.entropy_bits)
            }) {
                status.score = Some(scored.score);
                let spare = match best.take() {
                    Some((old, _)) => old,
                    None => text_buffer(config.len)?,
                };
                best = Some((std::mem::replace(&mut workspace.text, spare), scored));
            }
        }
        workspace.text.zeroize();
        if clock.now() >= deadline {
            break;
        }
        batch += 1;
        if batch == YIELD_INTERVAL {
            batch = 0;
            tokio::task::yield_now().await;
        }
    }

    let (candidate, scored) = best.ok_or(GenerationError::GenerationFailed)?;
    let reached_target = scored.score >= config.min_score;
    if config.strict && !reached_target {
        return Err(GenerationError::StrictTargetUnmet);
    }
    let password = SecureString::new(&candidate).map_err(|err| {
        status.dump = err.additional_protection_status();
        GenerationError::GenerationFailed
    })?;
    drop(candidate);
    Ok(GenerationOutcome {
        password,
        score: scored.score,
        entropy_bits: scored.entropy_bits,
        reached_target,
    })
}

/// Legacy fixed-attempt API. The returned zeroizing buffer is not locked.
/// Use [`crate::generate_password_flow`] for a locked result.
#[deprecated(
    since = "0.11.0",
    note = "Use generate_password_flow for a locked result."
)]
pub async fn produce_secure_password(
    rng: &mut impl ByteStream,
    all_vec: &[char],
    len: usize,
    req: &[Vec<char>],
) -> Result<Zeroizing<String>> {
    validate_password_length(len)?;
    if req.len() > len {
        return Err(GenerationError::InvalidLength);
    }
    if all_vec
        .iter()
        .chain(req.iter().flatten())
        .copied()
        .any(crate::cli::forbidden_symbol)
    {
        return Err(GenerationError::InvalidCharset("invalid character".into()));
    }
    validate_charset_feasibility(all_vec, req, len)?;
    let positions;
    let selection = if needs_byte_limit(len, all_vec, req) {
        positions = budgeted_positions(all_vec, req, len)?;
        Selection::BudgetedShuffle(&positions)
    } else {
        Selection::Shuffle(all_vec, req)
    };
    let mut sampler = StreamingIndexSampler::new(rng);
    let mut workspace = Workspace::new(len)?;
    for attempt in 1..=MAX_GENERATION_ATTEMPTS {
        if workspace.assemble(&mut sampler, len, &selection, None)?
            && evaluate_candidate(&workspace.text, &ZxcvbnEvaluator)?.score == MAX_SCORE
        {
            return Ok(workspace.text);
        }
        workspace.text.zeroize();
        if attempt % YIELD_INTERVAL == 0 {
            tokio::task::yield_now().await;
        }
    }
    Err(GenerationError::GenerationFailed)
}

struct StreamingIndexSampler<S: ByteStream> {
    stream: S,
}

impl<S: ByteStream> StreamingIndexSampler<S> {
    fn new(stream: S) -> Self {
        Self { stream }
    }

    fn next_index(&mut self, max: usize) -> Result<usize> {
        if max == 0 {
            return Err(GenerationError::GenerationFailed);
        }

        let mask = match max.checked_next_power_of_two() {
            Some(power) => power.saturating_sub(1) as u64,
            None => u64::MAX,
        };

        // Even a defective caller-provided stream must eventually return control.
        for _ in 0..256 {
            let value = self.fetch_u64()?;
            let candidate = (value & mask) as usize;
            if candidate < max {
                return Ok(candidate);
            }
        }
        Err(GenerationError::GenerationFailed)
    }

    fn fetch_u64(&mut self) -> Result<u64> {
        const WORD: usize = std::mem::size_of::<u64>();
        let mut word = Zeroizing::new([0u8; WORD]);
        let mut filled = 0;

        while filled < WORD {
            if self.stream.remaining_bytes().is_empty() {
                self.stream.fill_next_block()?;
                if self.stream.remaining_bytes().is_empty() {
                    return Err(GenerationError::GenerationFailed);
                }
            }

            let available = self.stream.remaining_bytes();
            let take = (WORD - filled).min(available.len());
            word[filled..filled + take].copy_from_slice(&available[..take]);
            self.stream.consume(take);
            filled += take;
        }

        Ok(u64::from_le_bytes(*word))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/password_generation_tests.rs"]
mod password_generation_tests;
