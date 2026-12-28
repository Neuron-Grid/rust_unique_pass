// src/crypto/secure_memory.rs のテストを分離

use rust_unique_pass::{
    AdditionalProtectionStatus, CryptoError, MemoryLockStatus, MemoryProtection,
    MemoryProtectionStatus, SecureMemory, SecureString,
};

type TestResult<T> = std::result::Result<T, String>;

#[test]
fn test_secure_string_creation() -> TestResult<()> {
    let secure =
        SecureString::new("test password").map_err(|e| format!("secure string failed: {e:?}"))?;
    assert_eq!(secure.len(), 13);
    assert!(secure.as_str() == Some("test password"));
    Ok(())
}

// Fix 6 関連: SecureString::try_as_str() で UTF-8 参照が安定して取得でき、
// 内容が入力と一致することを確認する。本番経路では FlowReport.password から
// 同じ try_as_str() を通って CLI 出力に繋がるため、その経路の健全性も担保する。
#[test]
fn test_secure_string_try_as_str_roundtrip() -> TestResult<()> {
    let original = "Rupass-Fix6-Test-01!";
    let secure = SecureString::new(original).map_err(|e| format!("secure string failed: {e:?}"))?;

    let borrowed = secure
        .try_as_str()
        .map_err(|e| format!("try_as_str failed: {e:?}"))?;
    assert!(borrowed == original);
    assert_eq!(secure.len(), original.len());
    assert!(!secure.is_empty());
    Ok(())
}

#[test]
fn test_memory_protection() {
    let mut data = vec![1u8, 2, 3, 4, 5];
    MemoryProtection::secure_clear(&mut data);
    assert!(data.iter().all(|&b| b == 0));

    let a = b"hello";
    let b = b"hello";
    let c = b"world";

    assert!(MemoryProtection::secure_compare(a, b));
    assert!(!MemoryProtection::secure_compare(a, c));
}

#[test]
fn test_secure_memory_large_allocation_error() -> TestResult<()> {
    let result = SecureMemory::new(usize::MAX);

    match result {
        Err(CryptoError::MemoryError(message)) => {
            assert_eq!(message, "Layout error");
            Ok(())
        }
        Err(other) => Err(format!("unexpected CryptoError variant: {other:?}")),
        Ok(_) => Err("expected Err(CryptoError::MemoryError), got Ok".to_string()),
    }
}

fn page_size() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: _SC_PAGESIZE is a valid sysconf selector and has no pointer arguments.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(page_size).expect("the OS returns a positive page size")
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

        let mut system_info = SYSTEM_INFO::default();
        // SAFETY: GetSystemInfo initializes the writable SYSTEM_INFO value for this process.
        unsafe { GetSystemInfo(&mut system_info) };
        usize::try_from(system_info.dwPageSize).expect("dwPageSize fits usize")
    }
}

fn clear(memory: &mut SecureMemory) {
    MemoryProtection::secure_clear(&mut memory.as_mut_slice().iter_mut());
}

#[test]
fn zero_length_requests_are_rejected() {
    assert!(matches!(
        SecureMemory::new(0),
        Err(CryptoError::MemoryError(_))
    ));
    assert!(matches!(
        SecureString::new(""),
        Err(CryptoError::MemoryError(_))
    ));
    assert!(matches!(
        SecureString::with_capacity(0),
        Err(CryptoError::MemoryError(_))
    ));
}

#[test]
fn page_boundary_capacities_are_preserved() -> Result<(), CryptoError> {
    let p = page_size();
    assert!(p > 1);
    for size in [1, p - 1, p, p + 1, 2 * p - 1, 2 * p, 2 * p + 1] {
        let memory = SecureMemory::new(size)?;
        assert_eq!(memory.len(), size);
        assert_eq!(memory.capacity(), size);
        assert_eq!(memory.as_slice().len(), size);
        assert!(!memory.is_empty());
        assert_eq!(memory.as_slice().as_ptr().addr() % p, 0);
        assert!(memory.as_slice().iter().all(|byte| *byte == 0));

        let empty = SecureString::with_capacity(size)?;
        assert_eq!(empty.capacity(), size);
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert!(empty.as_str() == Some(""));
    }
    Ok(())
}

#[test]
fn utf8_across_pages_and_redacted_formatting() -> Result<(), CryptoError> {
    let text = format!("{}🔐日本語 Grüße", "x".repeat(page_size() - 1));
    let secure = SecureString::new(&text)?;
    assert_eq!(secure.capacity(), text.len());
    assert_eq!(secure.len(), text.len());
    assert!(secure.try_as_str() == Ok(text.as_str()));
    assert!(secure.as_str() == Some(text.as_str()));
    for rendered in [format!("{secure}"), format!("{secure:?}")] {
        assert!(!rendered.contains("🔐"));
        assert!(!rendered.contains("Grüße"));
    }
    Ok(())
}

#[test]
fn protection_status_is_typed_and_secure_string_exposes_it() -> Result<(), CryptoError> {
    let memory = SecureMemory::new(1)?;
    let secure = SecureString::new("UTF-8")?;
    let status: &MemoryProtectionStatus = memory.protection_status();
    for status in [status, secure.protection_status()] {
        assert_eq!(status.lock_status(), MemoryLockStatus::Locked);
        assert!(status.is_locked());
        assert_eq!(
            status.additional_protection_status(),
            if cfg!(target_os = "linux") {
                AdditionalProtectionStatus::Applied
            } else {
                AdditionalProtectionStatus::Unsupported
            }
        );
        assert_eq!(status.additional_protection_error(), None);
    }
    Ok(())
}

#[test]
fn explicit_unlock_requires_zeroes_and_is_idempotent() -> Result<(), CryptoError> {
    let mut memory = SecureMemory::new(64)?;
    memory.as_mut_slice().fill(0xa5);
    assert!(matches!(
        memory.try_unlock(),
        Err(CryptoError::MemoryError(_))
    ));
    assert!(memory.as_slice().iter().all(|&b| b == 0xa5));
    assert!(memory.protection_status().is_locked());

    clear(&mut memory);
    assert!(memory.as_slice().iter().all(|&b| b == 0));
    memory.try_unlock()?;
    assert_eq!(
        memory.protection_status().lock_status(),
        MemoryLockStatus::Unlocked
    );
    memory.try_unlock()?;
    memory.as_mut_slice()[0] = 0x5a;
    memory.try_unlock()?;
    assert_eq!(memory.as_slice()[0], 0x5a);
    assert!(!memory.protection_status().is_locked());
    Ok(())
}

#[test]
fn instances_use_independent_page_ranges() -> Result<(), CryptoError> {
    let p = page_size();
    let mut first = SecureMemory::new(p + 1)?;
    let mut second = SecureMemory::new(p + 1)?;
    let a = first.as_slice().as_ptr().addr();
    let b = second.as_slice().as_ptr().addr();
    assert!(a.abs_diff(b) >= 2 * p);
    first.as_mut_slice().fill(0x31);
    second.as_mut_slice().fill(0x72);
    clear(&mut first);
    first.try_unlock()?;
    assert!(second.as_slice().iter().all(|&b| b == 0x72));
    drop(first);
    assert!(second.as_slice().iter().all(|&b| b == 0x72));
    assert!(second.protection_status().is_locked());
    Ok(())
}

#[test]
fn secure_memory_and_secure_string_are_send_and_sync() -> Result<(), CryptoError> {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SecureMemory>();
    assert_send_sync::<SecureString>();

    let memory = SecureMemory::new(page_size() + 1)?;
    let secure = SecureString::new("thread-safe")?;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert!(memory.as_slice().iter().all(|&b| b == 0));
            assert!(secure.as_str() == Some("thread-safe"));
        });
    });
    std::thread::spawn(move || drop((memory, secure)))
        .join()
        .expect("cross-thread drop");
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    // Adjacent mappings may merge or split. Check each VMA up to the final page.
    fn assert_flags(memory: &SecureMemory, locked: bool) -> std::io::Result<()> {
        let bytes = std::fs::read("/proc/self/smaps")?;
        let mut cursor = memory.as_slice().as_ptr().addr();
        let end = cursor + memory.len().next_multiple_of(page_size());
        let mut range = None;
        for line in String::from_utf8_lossy(&bytes).lines() {
            let mut fields = line.split_ascii_whitespace();
            let Some(first) = fields.next() else { continue };
            if let Some((a, b)) = first.split_once('-') {
                range = usize::from_str_radix(a, 16)
                    .ok()
                    .zip(usize::from_str_radix(b, 16).ok());
            } else if first == "VmFlags:"
                && let Some((a, b)) = range.take()
                && a <= cursor
                && cursor < b
            {
                assert_eq!(fields.clone().any(|flag| flag == "lo"), locked);
                assert!(fields.any(|flag| flag == "dd"));
                cursor = b.min(end);
                if cursor == end {
                    return Ok(());
                }
            }
        }
        Err(std::io::Error::other(
            "incomplete smaps coverage or missing VmFlags",
        ))
    }

    #[test]
    fn smaps_reports_independent_lock_and_dump_flags_across_pages()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut first = SecureMemory::new(page_size() + 1)?;
        let mut second = SecureMemory::new(page_size() + 1)?;
        second.as_mut_slice().fill(0x72);
        assert_flags(&first, true)?;
        assert_flags(&second, true)?;

        first.try_unlock()?;
        assert_flags(&first, false)?;
        assert_flags(&second, true)?;
        drop(first);
        assert_flags(&second, true)?;
        assert!(second.as_slice().iter().all(|&b| b == 0x72));
        Ok(())
    }
}
