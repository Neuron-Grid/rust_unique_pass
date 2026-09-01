use super::SecureMemory;

type TestResult<T> = std::result::Result<T, String>;

#[test]
fn zeroize_contents_keeps_os_unlock_range() -> TestResult<()> {
    let mut memory =
        SecureMemory::new(64).map_err(|e| format!("secure memory allocation failed: {e:?}"))?;
    let locked_len = memory.len();
    memory.as_mut_slice().fill(0xA5);

    memory.zeroize_contents();

    assert_eq!(memory.len(), locked_len);
    assert!(memory.as_slice().iter().all(|byte| *byte == 0));
    memory
        .try_unlock()
        .map_err(|e| format!("memory unlock failed: {e:?}"))?;
    assert!(!memory.locked);
    memory
        .try_unlock()
        .map_err(|e| format!("repeated memory unlock failed: {e:?}"))?;
    Ok(())
}
