use super::{AdditionalProtectionStatus, CryptoError, SecureMemory, SecureString, pages};
use std::cell::RefCell;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Event {
    Map,
    Lock,
    Additional,
    Copy,
    Wipe(bool),
    Unlock,
    Release(bool),
}
use Event::*;

#[derive(Default)]
struct Trace {
    fail_once: Option<Event>,
    calls: Vec<Event>,
    scanned: usize,
}

// 注入と観測を実行中のテストスレッドに限定し、バイト列やアドレスは記録しない。
thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

fn start(fail_once: Option<Event>) {
    TRACE.replace(Some(Trace {
        fail_once,
        ..Trace::default()
    }));
}

fn finish() -> Trace {
    TRACE.take().expect("trace started")
}

pub(super) fn event(op: Event) -> bool {
    TRACE
        .try_with(|state| {
            let Ok(mut state) = state.try_borrow_mut() else {
                return false;
            };
            let Some(trace) = state.as_mut() else {
                return false;
            };
            trace.calls.push(op);
            if trace.fail_once == Some(op) {
                trace.fail_once = None;
                return true;
            }
            false
        })
        .unwrap_or(false)
}

pub(super) fn scanned_byte() {
    TRACE.with_borrow_mut(|state| {
        if let Some(trace) = state {
            trace.scanned += 1;
        }
    });
}

#[test]
fn checked_mapping_lengths() -> Result<(), CryptoError> {
    for p in [pages::page_size().expect("OS page size"), 7] {
        for (requested, expected) in [
            (1, p),
            (p - 1, p),
            (p, p),
            (p + 1, 2 * p),
            (2 * p - 1, 2 * p),
            (2 * p, 2 * p),
            (2 * p + 1, 3 * p),
        ] {
            assert_eq!(pages::mapping_len(requested, Some(p))?, expected);
        }
    }
    let limit = isize::MAX as usize;
    assert_eq!(pages::mapping_len(limit - 1, Some(2))?, limit - 1);
    assert!(matches!(
        pages::mapping_len(1, None),
        Err(CryptoError::MemoryError(_))
    ));
    for (n, p) in [(0, 1), (1, 0), (limit, 2), (limit + 1, 1), (usize::MAX, 2)] {
        assert!(matches!(
            pages::mapping_len(n, Some(p)),
            Err(CryptoError::MemoryError(_))
        ));
    }
    start(None);
    assert!(SecureMemory::new(0).is_err());
    assert!(SecureMemory::new(usize::MAX).is_err());
    assert!(finish().calls.is_empty());
    Ok(())
}

#[test]
fn copies_only_after_protection_and_wipes_before_unlock() -> Result<(), CryptoError> {
    start(None);
    drop(SecureString::new("合成データ")?);
    assert_eq!(
        finish().calls,
        [
            Map,
            Lock,
            Additional,
            Copy,
            Wipe(true),
            Unlock,
            Release(true)
        ]
    );
    Ok(())
}

#[test]
fn construction_failures_never_copy_and_release_only_owned_resources() {
    const SAMPLE: &str = "合成データ";
    for (failure, expected) in [
        (Map, &[Map][..]),
        (Lock, &[Map, Lock, Release(true)]),
        (
            Additional,
            &[Map, Lock, Additional, Wipe(true), Unlock, Release(true)],
        ),
    ] {
        for constructor in [
            (|| SecureMemory::new(1).map(drop)) as fn() -> Result<(), CryptoError>,
            || SecureString::with_capacity(1).map(drop),
            || SecureString::new(SAMPLE).map(drop),
        ] {
            start(Some(failure));
            let error = constructor().expect_err("protection must be mandatory");
            assert!(matches!(error, CryptoError::MemoryError(_)));
            assert_eq!(
                error.additional_protection_status(),
                (failure == Additional).then_some(AdditionalProtectionStatus::Failed)
            );
            assert!(!format!("{error}").contains(SAMPLE));
            assert!(!format!("{error:?}").contains(SAMPLE));
            assert_eq!(finish().calls, expected);
        }
    }
}

#[test]
fn rejected_unlock_preserves_data_and_scans_padding_without_early_exit() -> Result<(), CryptoError>
{
    let p = pages::page_size().expect("OS page size");
    let mut memory = SecureMemory::new(p + 1)?;
    assert_eq!(memory.pages.bytes().len(), 2 * p);
    for index in [0, p, 2 * p - 1] {
        memory.pages.bytes_mut()[index] = 0xa5;
        start(None);
        assert!(matches!(
            memory.try_unlock(),
            Err(CryptoError::MemoryError(_))
        ));
        let trace = finish();
        assert!(trace.calls.is_empty());
        assert_eq!(trace.scanned, 2 * p);
        assert!(memory.protection_status().is_locked());
        assert_eq!(memory.len(), p + 1);
        assert_eq!(memory.pages.bytes()[index], 0xa5);
        memory.pages.bytes_mut()[index] = 0;
    }
    Ok(())
}

#[test]
fn zeroize_contents_keeps_os_unlock_range() -> Result<(), CryptoError> {
    let mut memory = SecureMemory::new(64)?;
    let mapped = memory.pages.bytes().len();
    memory.as_mut_slice().fill(0xa5);
    memory.as_mut_slice().zeroize();
    assert_eq!(memory.len(), 64);
    assert!(memory.as_slice().iter().all(|&b| b == 0));
    start(None);
    memory.try_unlock()?;
    assert!(!memory.protection_status().is_locked());
    memory.try_unlock()?;
    memory.as_mut_slice().fill(0x5a);
    memory.try_unlock()?;
    assert!(!memory.protection_status().is_locked());
    assert!(memory.as_slice().iter().all(|&b| b == 0x5a));
    drop(memory);
    let trace = finish();
    assert_eq!(trace.scanned, mapped);
    assert_eq!(trace.calls, [Unlock, Wipe(true), Release(true)]);
    Ok(())
}

#[test]
fn failed_unlock_is_retried_only_after_wiping_the_full_mapping() -> Result<(), CryptoError> {
    let mut memory = SecureMemory::new(1)?;
    start(Some(Unlock));
    assert!(matches!(
        memory.try_unlock(),
        Err(CryptoError::MemoryError(_))
    ));
    assert!(memory.protection_status().is_locked());
    assert!(memory.pages.bytes().iter().all(|&b| b == 0));
    memory.pages.bytes_mut().fill(0xa5);
    drop(memory);
    assert_eq!(finish().calls, [Unlock, Wipe(true), Unlock, Release(true)]);
    Ok(())
}

#[test]
fn drop_releases_even_if_unlock_fails() -> Result<(), CryptoError> {
    let mut memory = SecureMemory::new(1)?;
    memory.pages.bytes_mut().fill(0xa5);
    start(Some(Unlock));
    drop(memory);
    assert_eq!(finish().calls, [Wipe(true), Unlock, Release(true)]);
    Ok(())
}

#[test]
fn invalid_utf8_is_rejected() -> Result<(), CryptoError> {
    let mut text = SecureString::new("合成")?;
    text.data.as_mut_slice()[0] = 0xff;
    assert!(text.as_str().is_none());
    assert!(text.try_as_str().is_err());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn both_generation_paths_fail_closed_independently_of_strict_and_quiet() -> crate::Result<()>
{
    use crate::{
        GenerationError, PasswordStrengthEvaluator, RupassArgs, StdioInterface,
        exit_code_for_error, generate_password_flow_with_evaluator, get_global_rng,
        initialize_bundle,
    };
    use clap::Parser;

    struct Score(u8);
    impl PasswordStrengthEvaluator for Score {
        fn score_entropy(&self, _: &str) -> crate::Result<(u8, f64)> {
            Ok((self.0, 42.0))
        }
    }

    let mut args = RupassArgs::parse_from(["rupass", "--no-prompt", "--all", "-p", "16"]);
    let bundle = initialize_bundle(&args)?;
    let mut stream = get_global_rng()?.stream();
    let mut ui = StdioInterface::default();
    args.timeout_ms = 10;
    for (score, strict, quiet) in [(4, true, false), (4, false, true), (1, false, false)] {
        args.strict = strict;
        args.quiet = quiet;
        for failure in [Lock, Additional] {
            start(Some(failure));
            let result = generate_password_flow_with_evaluator(
                &mut ui,
                &bundle,
                &args,
                &Score(score),
                &mut stream,
            )
            .await;
            let error = result.expect_err("no report without mandatory protection");
            assert!(matches!(error, GenerationError::GenerationFailed));
            assert_eq!(exit_code_for_error(&error), 1);
            let trace = finish();
            assert!(trace.calls.contains(&failure));
            assert!(!trace.calls.contains(&Copy));
        }
    }
    Ok(())
}
