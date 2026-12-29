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

//! インスタンスごとに専用ページを確保し、必要な保護が成功してから公開する。
//! 入力元や出力先など、この領域の外にあるコピーは保護対象外。

use super::{CryptoError, CryptoResult};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

#[cfg(test)]
use secure_memory_tests::{self as probe, Event};

/// OS によるロックと明示解除の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLockStatus {
    Locked,
    Unlocked,
}

/// Linux のコアダンプ除外の適用結果。ロック状態とは独立している。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdditionalProtectionStatus {
    Applied,
    Unsupported,
    /// 初期化に失敗したため、エラーからのみ取得できる。
    Failed,
}

// 公開済みの MemoryError(String) を維持し、OS 依存のエラー文言で判定しない。
const DUMP_PROTECTION_FAILED: &str = "Core dump exclusion failed";

impl CryptoError {
    /// ダンプ除外に失敗した場合だけ `Some(AdditionalProtectionStatus::Failed)` を返す。
    /// ライブラリが返したエラーの分類用。同じ文言で自作した `MemoryError` も同じ結果になる。
    pub fn additional_protection_status(&self) -> Option<AdditionalProtectionStatus> {
        match self {
            Self::MemoryError(message) if message == DUMP_PROTECTION_FAILED => {
                Some(AdditionalProtectionStatus::Failed)
            }
            _ => None,
        }
    }
}

/// このインスタンスが最後に確認した OS の保護状態。
#[derive(Debug, Clone)]
pub struct MemoryProtectionStatus {
    lock: MemoryLockStatus,
    additional: AdditionalProtectionStatus,
}

impl MemoryProtectionStatus {
    pub fn lock_status(&self) -> MemoryLockStatus {
        self.lock
    }

    pub fn is_locked(&self) -> bool {
        self.lock == MemoryLockStatus::Locked
    }

    pub fn additional_protection_status(&self) -> AdditionalProtectionStatus {
        self.additional
    }

    /// 互換性のために維持。必須保護の失敗はコンストラクタが返すため、
    /// 構築済みの値では常に `None`。適用の有無は `additional_protection_status` で確認する。
    pub fn additional_protection_error(&self) -> Option<&str> {
        None
    }
}

mod pages {
    use super::*;
    use std::{ptr::NonNull, slice};

    #[cfg(windows)]
    use windows_sys::Win32::System::{
        Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
            VirtualLock, VirtualUnlock,
        },
        SystemInformation::{GetSystemInfo, SYSTEM_INFO},
    };

    pub(super) fn page_size() -> Option<usize> {
        #[cfg(unix)]
        {
            // SAFETY: _SC_PAGESIZE はポインタ引数を必要としない sysconf の問い合わせ項目。
            let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            usize::try_from(size).ok().filter(|&n| n > 0)
        }
        #[cfg(windows)]
        {
            let mut info = SYSTEM_INFO::default();
            // SAFETY: info は呼び出し中有効で、SYSTEM_INFO 全体を排他的に書き込める。
            unsafe { GetSystemInfo(&mut info) };
            usize::try_from(info.dwPageSize).ok().filter(|&n| n > 0)
        }
        #[cfg(not(any(unix, windows)))]
        None
    }

    pub(super) fn mapping_len(requested: usize, page: Option<usize>) -> CryptoResult<usize> {
        if requested == 0 {
            return Err(CryptoError::MemoryError(
                "Zero-length memory allocation".into(),
            ));
        }
        let page = page.ok_or_else(|| CryptoError::MemoryError("Invalid page size".into()))?;
        requested
            .checked_next_multiple_of(page)
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| CryptoError::MemoryError("Layout error".into()))
    }

    // ロック失敗時には未使用のページに触れずに解放する。
    struct Mapping {
        base: NonNull<u8>,
        len: usize,
    }

    // SAFETY: プロセス内の専用領域を単独所有し、確保時と別のスレッドでも解除・解放できる。
    unsafe impl Send for Mapping {}
    // SAFETY: 共有参照からは読み取りのみ。書き込み、解除、解放は排他的な借用を要する。
    unsafe impl Sync for Mapping {}

    impl Mapping {
        fn new(requested: usize) -> CryptoResult<Self> {
            let len = mapping_len(requested, page_size())?;
            let failed = || CryptoError::MemoryError("Memory allocation failed".into());
            #[cfg(test)]
            if probe::event(Event::Map) {
                return Err(failed());
            }

            #[cfg(unix)]
            let base = {
                // SAFETY: 正のページ単位の長さで、アドレス指定のない匿名・非共有の読み書き領域を要求する。
                let ptr = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                if ptr == libc::MAP_FAILED {
                    return Err(failed());
                }
                let Some(base) = NonNull::new(ptr.cast::<u8>()) else {
                    // SAFETY: mmap は成功したがアドレス 0 から Rust の参照を作れない。元の範囲をそのまま返す。
                    unsafe { libc::munmap(ptr, len) };
                    return Err(failed());
                };
                base
            };
            #[cfg(windows)]
            let base = {
                // SAFETY: アドレスは OS に選ばせ、検証済みの全長を読み書き可能な状態で予約・コミットする。
                let ptr = unsafe {
                    VirtualAlloc(
                        std::ptr::null(),
                        len,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE,
                    )
                };
                NonNull::new(ptr.cast::<u8>()).ok_or_else(failed)?
            };
            #[cfg(any(unix, windows))]
            {
                Ok(Self { base, len })
            }
            #[cfg(not(any(unix, windows)))]
            Err(failed())
        }

        fn bytes(&self) -> &[u8] {
            // SAFETY: 単一の匿名領域はゼロ初期化済み。非 null かつ u8 に整列し、全長は
            // isize::MAX 以下。所有者の共有借用中は書き込み・解放されない。
            unsafe { slice::from_raw_parts(self.base.as_ptr(), self.len) }
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            // SAFETY: 非 null で u8 に整列した初期化済みの単一領域を全長 (isize::MAX 以下)
            // にわたって排他借用する。戻り値の寿命は所有者の借用に限定される。
            unsafe { slice::from_raw_parts_mut(self.base.as_ptr(), self.len) }
        }

        fn lock(&mut self) -> bool {
            #[cfg(test)]
            if probe::event(Event::Lock) {
                return false;
            }
            #[cfg(unix)]
            // SAFETY: 生存中の専用マッピングの先頭と全長を渡し、ページ属性だけを変更する。
            unsafe {
                libc::mlock(self.base.as_ptr().cast(), self.len) == 0
            }
            #[cfg(windows)]
            // SAFETY: 全ページがコミット済みで、呼び出し中に解放されない。
            unsafe {
                VirtualLock(self.base.as_ptr().cast(), self.len) != 0
            }
            #[cfg(not(any(unix, windows)))]
            false
        }

        fn exclude_from_dumps(&mut self) -> AdditionalProtectionStatus {
            #[cfg(test)]
            if probe::event(Event::Additional) {
                return AdditionalProtectionStatus::Failed;
            }
            #[cfg(target_os = "linux")]
            {
                // SAFETY: mmap のページ境界から所有範囲全体に DONTDUMP だけを適用する。
                let result = unsafe {
                    libc::madvise(self.base.as_ptr().cast(), self.len, libc::MADV_DONTDUMP)
                };
                if result == 0 {
                    AdditionalProtectionStatus::Applied
                } else {
                    AdditionalProtectionStatus::Failed
                }
            }
            #[cfg(not(target_os = "linux"))]
            AdditionalProtectionStatus::Unsupported
        }

        fn unlock(&mut self) -> bool {
            #[cfg(test)]
            if probe::event(Event::Unlock) {
                return false;
            }
            #[cfg(unix)]
            // SAFETY: ロックに成功した生存中の専用領域と同じ範囲を渡す。
            unsafe {
                libc::munlock(self.base.as_ptr().cast(), self.len) == 0
            }
            #[cfg(windows)]
            // SAFETY: VirtualLock に渡した範囲はコミット済みのまま排他的に所有している。
            unsafe {
                VirtualUnlock(self.base.as_ptr().cast(), self.len) != 0
            }
            #[cfg(not(any(unix, windows)))]
            false
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            #[cfg(unix)]
            // SAFETY: mmap で得た元の範囲を唯一の所有者が一度だけ解放する。借用は残っていない。
            let _released = unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) } == 0;
            #[cfg(windows)]
            // SAFETY: 借用は終了し、元の予約先頭とサイズ 0 で領域全体を一度だけ解放する。
            let _released = unsafe { VirtualFree(self.base.as_ptr().cast(), 0, MEM_RELEASE) } != 0;
            #[cfg(all(test, any(unix, windows)))]
            probe::event(Event::Release(_released));
        }
    }

    pub(super) struct PageAllocation {
        mapping: Mapping,
        status: MemoryProtectionStatus,
    }

    impl PageAllocation {
        pub(super) fn new(requested: usize) -> CryptoResult<Self> {
            let mut mapping = Mapping::new(requested)?;
            if !mapping.lock() {
                return Err(CryptoError::MemoryError("Memory protection failed".into()));
            }

            // 追加保護で失敗しても、ロック済みの領域には必ず Drop を適用する。
            let mut pages = Self {
                mapping,
                status: MemoryProtectionStatus {
                    lock: MemoryLockStatus::Locked,
                    additional: AdditionalProtectionStatus::Unsupported,
                },
            };
            pages.status.additional = pages.mapping.exclude_from_dumps();
            if pages.status.additional == AdditionalProtectionStatus::Failed {
                return Err(CryptoError::MemoryError(DUMP_PROTECTION_FAILED.into()));
            }
            Ok(pages)
        }

        pub(super) fn bytes(&self) -> &[u8] {
            self.mapping.bytes()
        }

        pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
            self.mapping.bytes_mut()
        }

        pub(super) fn status(&self) -> &MemoryProtectionStatus {
            &self.status
        }

        pub(super) fn try_unlock(&mut self) -> CryptoResult<()> {
            if !self.status.is_locked() {
                return Ok(());
            }

            // 可変スライスから再度書き込めるため、毎回全ページを確認する。
            let mut zero = Choice::from(1);
            for byte in self.bytes() {
                zero &= byte.ct_eq(&0);
                #[cfg(test)]
                probe::scanned_byte();
            }
            if !bool::from(zero) {
                return Err(CryptoError::MemoryError("Memory is not cleared".into()));
            }
            if !self.mapping.unlock() {
                return Err(CryptoError::MemoryError("Memory unlock failed".into()));
            }
            self.status.lock = MemoryLockStatus::Unlocked;
            Ok(())
        }
    }

    impl Drop for PageAllocation {
        fn drop(&mut self) {
            self.bytes_mut().zeroize();
            #[cfg(test)]
            probe::event(Event::Wipe(self.bytes().iter().all(|&b| b == 0)));
            if self.status.is_locked() {
                let _ = self.mapping.unlock();
            }
            // 解除の成否にかかわらず、続いて Mapping::drop が領域を解放する。
        }
    }

    #[cfg(all(test, windows))]
    mod windows_tests {
        use super::*;

        #[test]
        fn virtual_unlock_reports_an_already_unlocked_range() {
            let mut mapping = Mapping::new(page_size().expect("Windows page size") + 1)
                .expect("Windows mapping should be allocated");
            assert!(mapping.lock(), "VirtualLock should lock the mapping");
            assert!(mapping.unlock(), "VirtualUnlock should unlock the mapping");
            assert!(
                !mapping.unlock(),
                "VirtualUnlock should fail when the range is already unlocked"
            );
        }
    }
}

/// インスタンスごとに専用ページを所有する固定長のバッファ。
pub struct SecureMemory {
    pages: pages::PageAllocation,
    len: usize,
}

impl SecureMemory {
    /// ゼロ初期化した領域をロックし、Linux ではコアダンプからも除外する。
    ///
    /// # Errors
    /// 長さがゼロまたは過大な場合、確保または必須保護に失敗した場合は
    /// [`CryptoError::MemoryError`] を返す。保護を省いて再試行しない。
    pub fn new(len: usize) -> CryptoResult<Self> {
        Ok(Self {
            pages: pages::PageAllocation::new(len)?,
            len,
        })
    }

    /// 要求した長さのバイト列を返す。ページ末尾の余白は含まない。
    pub fn as_slice(&self) -> &[u8] {
        &self.pages.bytes()[..self.len]
    }

    /// 明示解除後も書き込めるが、再ロックは行わず、書き込んだ情報はスワップされ得る。
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.pages.bytes_mut()[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.len
    }

    /// 明示解除後に再度書き込んでも、ロック状態は解除済みのままになる。
    pub fn protection_status(&self) -> &MemoryProtectionStatus {
        self.pages.status()
    }

    /// 全ページがゼロの場合にだけロックを解除する。データは消去しない。
    /// ロック中は内容によらず全域を走査する。厳密な定時間性は保証しない。
    /// 解除済みなら再書き込み後も何もせず成功する。ダンプ除外の状態は変えない。
    /// 解除後も Drop 時には全ページをゼロ化する。
    ///
    /// # Errors
    /// 非ゼロのデータが残っている場合や OS が解除を拒否した場合は
    /// [`CryptoError::MemoryError`] を返し、解除済みとは記録しない。
    ///
    /// ```
    /// # use rust_unique_pass::{CryptoError, MemoryProtection, SecureMemory};
    /// # fn main() -> Result<(), CryptoError> {
    /// let mut memory = SecureMemory::new(16)?;
    /// MemoryProtection::secure_clear(&mut memory.as_mut_slice().iter_mut());
    /// memory.try_unlock()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn try_unlock(&mut self) -> CryptoResult<()> {
        self.pages.try_unlock()
    }
}

// 公開型の Drop 実装を維持し、領域本体の消去と解放は PageAllocation に任せる。
impl Drop for SecureMemory {
    fn drop(&mut self) {
        self.len.zeroize();
    }
}

/// パスワード用のセキュアな文字列型
/// 自動的にゼロ化され、メモリロックされた文字列を提供します。
pub struct SecureString {
    data: SecureMemory,
    len: usize,
}

impl SecureString {
    /// [`SecureMemory::new`] の必須保護がすべて成功してから文字列をコピーする。
    /// 空文字列や保護失敗時は [`CryptoError::MemoryError`] を返す。
    ///
    /// # Notes
    /// 注意: 入力の `&str` はコピーされるだけで、呼び出し側のバッファは
    /// ゼロ化されません。機密データを渡す場合は、呼び出し側で
    /// `Zeroizing<String>` などを使い、この関数呼び出しの直後に drop するよう
    /// スコープを最小化してください。内部のコピー先バッファは `SecureMemory`
    /// によってロック済みかつ drop 時に自動的にゼロ化されます。
    pub fn new(s: &str) -> CryptoResult<Self> {
        let bytes = s.as_bytes();
        let mut memory = SecureMemory::new(bytes.len())?;
        #[cfg(test)]
        probe::event(Event::Copy);
        memory.as_mut_slice().copy_from_slice(bytes);

        Ok(Self {
            data: memory,
            len: bytes.len(),
        })
    }

    /// [`SecureMemory::new`] と同じ保護を適用し、空の文字列を作成する。
    pub fn with_capacity(capacity: usize) -> CryptoResult<Self> {
        let memory = SecureMemory::new(capacity)?;

        Ok(Self {
            data: memory,
            len: 0,
        })
    }

    /// 文字列として参照
    /// # Returns
    /// 内部データが有効なUTF-8の場合、文字列スライスを返します。
    /// 無効なUTF-8の場合、`None`を返します。
    ///
    /// # Notes
    /// より厳密なエラーハンドリングが必要な場合は`try_as_str()`を使用してください。
    pub fn as_str(&self) -> Option<&str> {
        let slice = &self.data.as_slice()[..self.len];
        std::str::from_utf8(slice).ok()
    }

    /// 文字列として安全に参照
    pub fn try_as_str(&self) -> Result<&str, std::str::Utf8Error> {
        let slice = &self.data.as_slice()[..self.len];
        std::str::from_utf8(slice)
    }

    /// 内部の長さを取得
    pub fn len(&self) -> usize {
        self.len
    }

    /// 空かどうかをチェック
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 容量を取得
    pub fn capacity(&self) -> usize {
        self.data.capacity()
    }

    /// 文字列を格納している領域の保護状態を返す。
    pub fn protection_status(&self) -> &MemoryProtectionStatus {
        self.data.protection_status()
    }
}

impl Drop for SecureString {
    fn drop(&mut self) {
        self.len.zeroize();
    }
}

impl std::fmt::Display for SecureString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // セキュリティのため、内容を表示しない
        write!(f, "SECURE STRING: {} bytes", self.len)
    }
}

impl std::fmt::Debug for SecureString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // セキュリティのため、内容を表示しない
        f.debug_struct("SecureString")
            .field("len", &self.len)
            .field("capacity", &self.capacity())
            .finish()
    }
}

/// メモリ保護ユーティリティ
pub struct MemoryProtection;

impl MemoryProtection {
    /// スタック上の変数を安全にクリア
    #[inline(always)]
    pub fn secure_clear<T: Zeroize>(data: &mut T) {
        data.zeroize();

        // コンパイラの最適化を防ぐ
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    /// セキュアなメモリ比較
    pub fn secure_compare(a: &[u8], b: &[u8]) -> bool {
        let len = a.len().max(b.len());
        let mut result = Choice::from(1u8);

        result &= a.len().ct_eq(&b.len());

        for i in 0..len {
            let a_byte = if i < a.len() { a[i] } else { 0 };
            let b_byte = if i < b.len() { b[i] } else { 0 };
            result &= a_byte.ct_eq(&b_byte);
        }

        result.unwrap_u8() == 1
    }
}

#[cfg(test)]
#[path = "../../tests/unit/secure_memory_tests.rs"]
mod secure_memory_tests;
