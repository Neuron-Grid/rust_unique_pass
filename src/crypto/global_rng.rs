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

use crate::core::app_errors::Result as AppResult;
use crate::crypto::rng::SecureRng;
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, Zeroizing};

/// グローバルRNGインスタンスの管理
/// OS RNGの読み出しを共有し、統計と再取得タイミングを管理
pub struct GlobalRng {
    rng: SecureRng,
}

/// バイトストリーム抽象化
pub trait ByteStream {
    /// バッファを補充する。失敗した場合は [`crate::GenerationError`] を返す。
    fn fill_next_block(&mut self) -> AppResult<()>;

    /// 未消費のバイトスライスを取得する。
    fn remaining_bytes(&self) -> &[u8];

    /// 先頭から `n` バイトを消費する。利用可能バイト数を超える場合は切り詰める。
    fn consume(&mut self, n: usize);
}

// 参照でもByteStreamとして扱えるようにする
impl<T: ByteStream + ?Sized> ByteStream for &mut T {
    fn fill_next_block(&mut self) -> AppResult<()> {
        (**self).fill_next_block()
    }

    fn remaining_bytes(&self) -> &[u8] {
        (**self).remaining_bytes()
    }

    fn consume(&mut self, n: usize) {
        (**self).consume(n);
    }
}

impl GlobalRng {
    pub fn new() -> AppResult<Self> {
        Ok(Self {
            rng: SecureRng::new()?,
        })
    }

    /// 指定されたバッファに OS 由来の乱数を取得します。
    pub fn generate_bytes(&self, dest: &mut [u8]) -> AppResult<()> {
        self.rng.fill(dest, false)
    }

    /// バイト数と時間を基準にリセットされる統計を取得します。
    pub fn get_statistics(&self) -> GlobalRngStatistics {
        let statistics = self.rng.get_statistics();
        GlobalRngStatistics {
            output_bytes: statistics.output_bytes,
            last_reseed: statistics.last_reseed,
            reseed_threshold: SecureRng::RESEED_BYTES,
        }
    }

    /// グローバルRNGをオンデマンドで読み出すストリームを生成
    pub fn stream(self: &Arc<Self>) -> GlobalRngStream {
        GlobalRngStream::new(self.clone())
    }
}

const GLOBAL_STREAM_BLOCK_SIZE: usize = 256;

/// [`GlobalRng`] からチャンクごとに乱数を取得するストリーム
pub struct GlobalRngStream {
    rng: Arc<GlobalRng>,
    cache: Zeroizing<[u8; GLOBAL_STREAM_BLOCK_SIZE]>,
    cursor: usize,
    available: usize,
}

impl GlobalRngStream {
    pub fn new(rng: Arc<GlobalRng>) -> Self {
        Self {
            rng,
            cache: Zeroizing::new([0u8; GLOBAL_STREAM_BLOCK_SIZE]),
            cursor: 0,
            available: 0,
        }
    }
}

impl ByteStream for GlobalRngStream {
    fn fill_next_block(&mut self) -> AppResult<()> {
        if let Err(err) = self.rng.generate_bytes(self.cache.as_mut()) {
            self.cache.as_mut().zeroize();
            self.cursor = 0;
            self.available = 0;
            return Err(err);
        }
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
        if take > 0 {
            let start = self.cursor;
            let end = start.saturating_add(take).min(self.cache.len());
            self.cache.as_mut()[start..end].zeroize();
        }
        self.cursor = (self.cursor + take).min(self.cache.len());
        self.available = self.available.saturating_sub(take);
        if self.available == 0 {
            self.cursor = 0;
        }
    }
}

impl Drop for GlobalRngStream {
    fn drop(&mut self) {
        self.cache.as_mut().zeroize();
        self.cursor = 0;
        self.available = 0;
    }
}

#[derive(Debug, Clone)]
pub struct GlobalRngStatistics {
    pub output_bytes: u64,
    pub last_reseed: u64,
    pub reseed_threshold: u64,
}

// シングルトンパターン（thread-safe）
static GLOBAL_RNG: Mutex<Option<Arc<GlobalRng>>> = Mutex::new(None);

/// グローバルRNGインスタンスを取得
pub fn get_global_rng() -> AppResult<Arc<GlobalRng>> {
    let mut guard = GLOBAL_RNG.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(rng) = guard.as_ref() {
        return Ok(rng.clone());
    }
    let rng = Arc::new(GlobalRng::new()?);
    *guard = Some(rng.clone());
    Ok(rng)
}
