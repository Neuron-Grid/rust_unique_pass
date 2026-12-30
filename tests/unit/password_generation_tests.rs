use super::*;
use rand::Rng;
use std::cell::Cell;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const TEST_STREAM_BLOCK_SIZE: usize = 256;

struct DeterministicOutcome {
    password: Zeroizing<String>,
    swap_count: usize,
    bytes_consumed: usize,
}

struct DeterministicByteStream<'a, R: Rng> {
    rng: &'a mut R,
    cache: Zeroizing<[u8; TEST_STREAM_BLOCK_SIZE]>,
    cursor: usize,
    available: usize,
    bytes_consumed: usize,
}

impl<'a, R: Rng> DeterministicByteStream<'a, R> {
    fn new(rng: &'a mut R) -> Self {
        Self {
            rng,
            cache: Zeroizing::new([0u8; TEST_STREAM_BLOCK_SIZE]),
            cursor: 0,
            available: 0,
            bytes_consumed: 0,
        }
    }

    fn bytes_consumed(&self) -> usize {
        self.bytes_consumed
    }
}

impl<R: Rng> ByteStream for DeterministicByteStream<'_, R> {
    fn fill_next_block(&mut self) -> Result<()> {
        self.rng.fill_bytes(self.cache.as_mut());
        self.cursor = 0;
        self.available = self.cache.len();
        Ok(())
    }

    fn remaining_bytes(&self) -> &[u8] {
        let end = self
            .cursor
            .saturating_add(self.available)
            .min(self.cache.len());
        &self.cache[self.cursor..end]
    }

    fn consume(&mut self, n: usize) {
        let take = n.min(self.available);
        self.cursor = (self.cursor + take).min(self.cache.len());
        self.available = self.available.saturating_sub(take);
        self.bytes_consumed += take;
        if self.available == 0 {
            self.cursor = 0;
        }
    }
}

impl<R: Rng> Drop for DeterministicByteStream<'_, R> {
    fn drop(&mut self) {
        self.cache.as_mut().zeroize();
        self.cursor = 0;
        self.available = 0;
    }
}

struct SequenceClock {
    timeline: Vec<Duration>,
    cursor: Cell<usize>,
}

impl SequenceClock {
    fn new(timeline: Vec<Duration>) -> Self {
        Self {
            timeline,
            cursor: Cell::new(0),
        }
    }
}

impl Clock for SequenceClock {
    fn now(&self) -> Duration {
        let index = self.cursor.get();
        self.cursor.set(index.saturating_add(1));
        match self.timeline.get(index).copied() {
            Some(t) => t,
            None => self.timeline.last().copied().unwrap_or(Duration::ZERO),
        }
    }
}

struct SequenceEvaluator {
    sequence: Vec<(u8, f64)>,
    calls: Cell<usize>,
}

impl SequenceEvaluator {
    fn new(sequence: Vec<(u8, f64)>) -> Self {
        Self {
            sequence,
            calls: Cell::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.get()
    }
}

impl PasswordStrengthEvaluator for SequenceEvaluator {
    fn score_entropy(&self, _pwd: &str) -> Result<(u8, f64)> {
        let index = self.calls.get();
        self.calls.set(index.saturating_add(1));
        let pos = index.min(self.sequence.len().saturating_sub(1));
        Ok(self.sequence.get(pos).copied().unwrap_or((0, 0.0)))
    }
}

async fn run_strength_search_with_clock(
    rng: &mut impl Rng,
    clock: &impl Clock,
    evaluator: &dyn PasswordStrengthEvaluator,
    timeout_ms: u64,
    min_score: u8,
    strict: bool,
) -> Result<GenerationOutcome> {
    let stream = DeterministicByteStream::new(rng);
    let mut sampler = StreamingIndexSampler::new(stream);
    let all_vec: Vec<char> = "AbCdef0123456789!@#$".chars().collect();
    let req = vec![vec!['A'], vec!['b']];
    let config = StrengthSearchConfig {
        all_vec,
        req,
        policy: None,
        len: 15,
        timeout_ms,
        min_score,
        strict,
    };

    produce_password_within_time_with_sampler_and_clock(
        &mut sampler,
        &config,
        evaluator,
        clock,
        &mut SearchStatus::default(),
    )
    .await
}

fn assemble_random_password_with_rng(
    rng: &mut impl Rng,
    all_vec: &[char],
    len: usize,
    req: &[Vec<char>],
) -> Result<Option<DeterministicOutcome>> {
    if all_vec.is_empty() {
        return Ok(None);
    }

    let stream = DeterministicByteStream::new(rng);
    let mut sampler = StreamingIndexSampler::new(stream);
    let mut swaps = 0usize;
    let mut workspace = Workspace::new(len)?;
    let valid = workspace.assemble(
        &mut sampler,
        len,
        &Selection::Shuffle(all_vec, req),
        Some(&mut swaps),
    )?;
    let password = valid.then_some(workspace.text);
    let StreamingIndexSampler { stream } = sampler;

    Ok(password.map(|password| DeterministicOutcome {
        password,
        swap_count: swaps,
        bytes_consumed: stream.bytes_consumed(),
    }))
}

#[test]
fn fisher_yates_executes_all_swaps() -> std::result::Result<(), String> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    let all_vec: Vec<char> = (33u8..=126).map(char::from).collect();
    let req = vec![
        ('0'..='9').collect::<Vec<char>>(),
        ('A'..='Z').collect::<Vec<char>>(),
        ('a'..='z').collect::<Vec<char>>(),
        vec!['!', '@', '#', '$', '%', '^'],
    ];

    let mut rng = ChaCha8Rng::from_seed([0x42; 32]);
    let len = 32;

    let outcome = assemble_random_password_with_rng(&mut rng, &all_vec, len, &req)
        .map_err(|e| format!("password generation failed: {e:?}"))?
        .ok_or_else(|| "password generation returned None".to_string())?;

    assert_eq!(outcome.password.chars().count(), len);
    assert_eq!(outcome.swap_count, len.saturating_sub(1));
    assert!(outcome.bytes_consumed >= outcome.swap_count * std::mem::size_of::<u64>());
    Ok(())
}

#[tokio::test]
async fn timeout_budget_limits_evaluator_invocations() -> std::result::Result<(), String> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    let mut rng = ChaCha8Rng::from_seed([0x43; 32]);
    let evaluator = SequenceEvaluator::new(vec![(0, 12.0)]);
    let clock = SequenceClock::new(vec![Duration::from_millis(0), Duration::from_millis(1)]);

    let outcome = run_strength_search_with_clock(&mut rng, &clock, &evaluator, 0, 4, false)
        .await
        .map_err(|e| format!("search failed: {e}"))?;

    assert_eq!(evaluator.call_count(), 1);
    assert_eq!(outcome.score, 0);
    assert!(!outcome.reached_target);
    Ok(())
}

#[tokio::test]
async fn strict_mode_keeps_contract_when_budget_expires() -> std::result::Result<(), String> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    let mut rng = ChaCha8Rng::from_seed([0x44; 32]);
    let evaluator = SequenceEvaluator::new(vec![(0, 8.0)]);
    let clock = SequenceClock::new(vec![Duration::from_millis(0), Duration::from_millis(1)]);

    let result = run_strength_search_with_clock(&mut rng, &clock, &evaluator, 0, 4, true).await;
    assert_eq!(evaluator.call_count(), 1);
    match result {
        Err(GenerationError::StrictTargetUnmet) => Ok(()),
        Err(other) => Err(format!("unexpected error: {other}")),
        Ok(_) => Err("strict mode should fail when target is unmet".to_string()),
    }
}

#[tokio::test]
async fn best_candidate_prefers_higher_entropy_on_same_score() -> std::result::Result<(), String> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    let mut rng = ChaCha8Rng::from_seed([0x45; 32]);
    let evaluator = SequenceEvaluator::new(vec![(2, 10.0), (2, 40.0)]);
    let clock = SequenceClock::new(vec![
        Duration::from_millis(0),
        Duration::from_millis(0),
        Duration::from_millis(0),
        Duration::from_millis(1),
    ]);

    let outcome = run_strength_search_with_clock(&mut rng, &clock, &evaluator, 1, 4, false)
        .await
        .map_err(|e| format!("search failed: {e}"))?;

    assert_eq!(evaluator.call_count(), 2);
    assert_eq!(outcome.score, 2);
    assert!((outcome.entropy_bits - 40.0).abs() < 0.0001);
    assert!(!outcome.reached_target);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn strength_search_yields_between_candidate_batches() -> Result<()> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    let mut rng = ChaCha8Rng::from_seed([0x46; 32]);
    let mut scores = vec![(0, 8.0); 70];
    scores.push((4, 64.0));
    let evaluator = std::rc::Rc::new(SequenceEvaluator::new(scores));
    let clock = SequenceClock::new(vec![Duration::ZERO]);
    let local = tokio::task::LocalSet::new();
    let observed = evaluator.clone();
    let (outcome, calls_at_observation) = local
        .run_until(async {
            let observer = tokio::task::spawn_local(async move { observed.call_count() });
            let outcome =
                run_strength_search_with_clock(&mut rng, &clock, evaluator.as_ref(), 10, 4, false)
                    .await;
            (outcome, observer.await.expect("observer completed"))
        })
        .await;
    let outcome = outcome?;
    assert!(
        calls_at_observation > 0 && calls_at_observation < 71,
        "observer saw {calls_at_observation} evaluator calls"
    );
    assert_eq!(evaluator.call_count(), 71);
    assert_eq!(outcome.score, 4);
    assert!(outcome.reached_target);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn strength_search_can_be_cancelled_at_a_batch_boundary() -> Result<()> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    let mut rng = ChaCha8Rng::from_seed([0x47; 32]);
    let mut scores = vec![(0, 8.0); 100];
    scores.push((4, 64.0));
    let evaluator = SequenceEvaluator::new(scores);
    let clock = SequenceClock::new(vec![Duration::ZERO]);
    let search = run_strength_search_with_clock(&mut rng, &clock, &evaluator, 10, 4, false);
    tokio::select! {
        biased;
        _ = search => panic!("search finished without yielding"),
        _ = std::future::ready(()) => {}
    }
    tokio::task::yield_now().await;
    assert_eq!(evaluator.call_count(), YIELD_INTERVAL);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn expired_budget_after_yield_stops_before_next_evaluation() {
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha8Rng::from_seed([0x48; 32]);
    let evaluator = SequenceEvaluator::new(vec![(0, 8.0)]);
    let mut times = vec![Duration::ZERO; 2 * YIELD_INTERVAL];
    times.push(Duration::from_millis(10));
    let clock = SequenceClock::new(times);
    let mut search = std::pin::pin!(run_strength_search_with_clock(
        &mut rng, &clock, &evaluator, 10, 4, true
    ));
    tokio::select! {
        biased;
        _ = &mut search => panic!("search did not yield"),
        _ = std::future::ready(()) => {}
    }
    assert!(matches!(
        search.await,
        Err(GenerationError::StrictTargetUnmet)
    ));
    assert_eq!(evaluator.call_count(), YIELD_INTERVAL);
}

#[test]
#[allow(deprecated)]
fn legacy_retries_yield_without_a_tokio_runtime() -> Result<()> {
    use std::task::{Context, Waker};
    // All-zero draws produce a homogeneous candidate, consuming 15 draws and 14 swaps.
    let batch_bytes = YIELD_INTERVAL * (15 + 14) * 8;
    let mut stream = LimitedStream(2 * batch_bytes);
    {
        let mut future = std::pin::pin!(produce_secure_password(&mut stream, &['a', 'b'], 15, &[]));
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
    }
    assert_eq!(stream.0, batch_bytes);
    Ok(())
}

// validate_charset_feasibility のユニットテスト
// 下限式: Σ min_utf8(req_set_i) + (length - 非空req数) * min_utf8(all_vec)

#[test]
fn feasibility_pure_ascii_charset_passes() {
    let all: Vec<char> = "abcdef0123!@#".chars().collect();
    let req: Vec<Vec<char>> = vec!["abc".chars().collect(), "012".chars().collect()];
    assert!(validate_charset_feasibility(&all, &req, 32).is_ok());
}

#[test]
fn feasibility_empty_all_vec_is_rejected() {
    let all: Vec<char> = vec![];
    let req: Vec<Vec<char>> = vec![];
    let err = validate_charset_feasibility(&all, &req, 16).unwrap_err();
    assert!(matches!(err, GenerationError::GenerationFailed));
}

#[test]
fn feasibility_too_many_required_sets_is_rejected() {
    // 3 個の非空 required set だが length = 2 → 不整合
    let all: Vec<char> = "abc".chars().collect();
    let req: Vec<Vec<char>> = vec![
        "a".chars().collect(),
        "b".chars().collect(),
        "c".chars().collect(),
    ];
    let err = validate_charset_feasibility(&all, &req, 2).unwrap_err();
    assert!(matches!(err, GenerationError::InvalidLength));
}

#[test]
fn feasibility_multibyte_only_charset_is_rejected_for_long_password() {
    // 4 バイト絵文字のみ。length = 1024 → 下限 4096 > MAX_PASSWORD_BYTES(3072)
    let all: Vec<char> = "🔥🌊🌟".chars().collect();
    let req: Vec<Vec<char>> = vec![];
    let err = validate_charset_feasibility(&all, &req, 1024).unwrap_err();
    assert!(matches!(err, GenerationError::InvalidCharset(_)));
}

#[test]
fn feasibility_multibyte_required_set_dominates_lower_bound() {
    // all_vec は ASCII のみだが、required set が 4 バイト絵文字のみのケース。
    // length = 16, 必須 set 1 つで 1 文字 (4B) + 残り 15 文字 (1B) = 19B → OK
    let all: Vec<char> = "abcde".chars().collect();
    let req: Vec<Vec<char>> = vec!["🔥".chars().collect()];
    assert!(validate_charset_feasibility(&all, &req, 16).is_ok());
}

#[test]
fn feasibility_required_multibyte_overflows_at_extreme_length() {
    // required set は ASCII 含むので min は 1B、しかし all_vec は絵文字のみ。
    // length = 1024 → 下限 1*1 + 1023*4 = 4093B > 3072B → reject
    let all: Vec<char> = "🔥🌊".chars().collect();
    let req: Vec<Vec<char>> = vec!["a".chars().collect()];
    let err = validate_charset_feasibility(&all, &req, 1024).unwrap_err();
    assert!(matches!(err, GenerationError::InvalidCharset(_)));
}

#[test]
fn feasibility_empty_required_sets_are_skipped() {
    // 空の required set は無視される
    let all: Vec<char> = "abcdef".chars().collect();
    let req: Vec<Vec<char>> = vec![vec![], vec![]];
    assert!(validate_charset_feasibility(&all, &req, 20).is_ok());
}

#[test]
fn feasibility_boundary_exactly_at_max_passes() {
    // ASCII のみで length = MAX_PASSWORD_BYTES の境界
    let all: Vec<char> = "abc".chars().collect();
    let req: Vec<Vec<char>> = vec![];
    // 下限 = 3072 * 1 = 3072 == MAX_PASSWORD_BYTES → OK
    assert!(validate_charset_feasibility(&all, &req, 3072).is_ok());
}

#[tokio::test]
async fn first_candidate_with_zero_estimates_is_retained() -> Result<()> {
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha8Rng::from_seed([13; 32]);
    let evaluator = SequenceEvaluator::new(vec![(0, 0.0)]);
    let outcome = run_strength_search_with_clock(
        &mut rng,
        &SequenceClock::new(vec![Duration::ZERO]),
        &evaluator,
        0,
        4,
        false,
    )
    .await?;
    assert_eq!(evaluator.call_count(), 1);
    assert_eq!(outcome.score, 0);
    assert_eq!(outcome.entropy_bits, 0.0);
    assert!(!outcome.reached_target && !outcome.password.is_empty());
    Ok(())
}

#[tokio::test]
async fn invalid_evaluation_never_returns_a_previous_candidate() {
    use rand::SeedableRng;
    for invalid in [
        (5, 1.0),
        (4, f64::NAN),
        (4, f64::INFINITY),
        (4, f64::NEG_INFINITY),
        (4, -1.0),
    ] {
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([14; 32]);
        let evaluator = SequenceEvaluator::new(vec![(3, 42.0), invalid]);
        let clock = SequenceClock::new(vec![
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_millis(10),
        ]);
        let result =
            run_strength_search_with_clock(&mut rng, &clock, &evaluator, 10, 4, false).await;
        assert!(matches!(
            result,
            Err(GenerationError::StrengthEvaluationError(_))
        ));
        assert_eq!(evaluator.call_count(), 2);
    }
}

struct LimitedStream(usize);
impl ByteStream for LimitedStream {
    fn fill_next_block(&mut self) -> Result<()> {
        Err(GenerationError::RngFailure("injected failure".into()))
    }
    fn remaining_bytes(&self) -> &[u8] {
        &[0; 256][..self.0.min(256)]
    }
    fn consume(&mut self, n: usize) {
        self.0 -= n;
    }
}

#[tokio::test]
async fn rng_failure_clears_partial_work_and_discards_the_best() -> Result<()> {
    let mut sampler = StreamingIndexSampler::new(LimitedStream(8));
    let mut workspace = Workspace::new(15)?;
    let req = vec![vec!['a'], vec!['b']];
    let result = workspace.assemble(
        &mut sampler,
        15,
        &Selection::Shuffle(&['a', 'b'], &req),
        None,
    );
    assert!(matches!(result, Err(GenerationError::RngFailure(_))));
    assert!(workspace.chars.is_empty() && workspace.text.is_empty());

    let mut sampler = StreamingIndexSampler::new(LimitedStream(8));
    let mut workspace = Workspace::new(1024)?;
    let positions = budgeted_positions(&['あ', 'い', '🌊'], &[], 1024)?;
    let result = workspace.assemble(
        &mut sampler,
        1024,
        &Selection::BudgetedShuffle(&positions),
        None,
    );
    assert!(matches!(result, Err(GenerationError::RngFailure(_))));
    assert!(workspace.chars.is_empty() && workspace.text.is_empty());

    let config = StrengthSearchConfig {
        all_vec: vec!['a', 'b'],
        req,
        policy: None,
        len: 15,
        timeout_ms: 10,
        min_score: 4,
        strict: false,
    };
    // One complete attempt (15 selections, 14 swaps), then a failed second selection.
    let mut sampler = StreamingIndexSampler::new(LimitedStream(30 * 8));
    let evaluator = SequenceEvaluator::new(vec![(2, 32.0)]);
    let result = produce_password_within_time_with_sampler_and_clock(
        &mut sampler,
        &config,
        &evaluator,
        &SequenceClock::new(vec![Duration::ZERO]),
        &mut SearchStatus::default(),
    )
    .await;
    assert!(matches!(result, Err(GenerationError::RngFailure(_))));
    assert_eq!(evaluator.call_count(), 1);
    Ok(())
}

#[test]
fn workspace_reuses_capacity_for_multibyte_characters() -> Result<()> {
    let mut workspace = Workspace::new(15)?;
    let buffers = (workspace.chars.as_ptr(), workspace.text.as_ptr());
    for _ in 0..2 {
        let mut sampler = StreamingIndexSampler::new(LimitedStream(256));
        assert!(workspace.assemble(
            &mut sampler,
            15,
            &Selection::Shuffle(&['🌊'], &[vec!['🔥']]),
            None
        )?);
        assert!(workspace.chars.is_empty());
        assert_eq!(workspace.text.len(), 60);
        assert_eq!(buffers, (workspace.chars.as_ptr(), workspace.text.as_ptr()));
        workspace.text.zeroize();
    }
    assert!(validate_charset_feasibility(&['界', '🌊'], &[], 1024).is_err());
    Ok(())
}

#[test]
fn rejection_sampling_stops_on_an_unusable_stream() {
    struct Stuck;
    impl ByteStream for Stuck {
        fn fill_next_block(&mut self) -> Result<()> {
            Ok(())
        }
        fn remaining_bytes(&self) -> &[u8] {
            &[u8::MAX; 8]
        }
        fn consume(&mut self, _: usize) {}
    }
    assert!(matches!(
        StreamingIndexSampler::new(Stuck).next_index(3),
        Err(GenerationError::GenerationFailed)
    ));
}
