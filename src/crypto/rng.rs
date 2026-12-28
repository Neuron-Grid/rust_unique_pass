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
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// OS の暗号学的乱数源から直接バイト列を取得します。
pub struct SecureRng {
    state: Mutex<State>,
}

struct State {
    statistics: RngStatistics,
    started: Instant,
}

impl State {
    fn new() -> AppResult<Self> {
        probe_os_rng()?;
        let last_reseed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| std::io::Error::other("Time error"))?
            .as_secs();
        Ok(Self {
            statistics: RngStatistics {
                output_bytes: 0,
                requests: 0,
                last_reseed,
            },
            started: Instant::now(),
        })
    }
}

impl SecureRng {
    pub(super) const RESEED_BYTES: u64 = 1_048_576;
    const RESEED_REQUESTS: u64 = 10_000;
    const RESEED_SECONDS: u64 = 3600;

    /// OS の暗号学的乱数源が利用できることを確認して作成します。
    pub fn new() -> AppResult<Self> {
        Ok(Self {
            state: Mutex::new(State::new()?),
        })
    }

    /// 統計は OS からの乱数取得が成功した場合だけ更新します。
    pub fn generate_bytes(&self, dest: &mut [u8]) -> AppResult<()> {
        self.fill(dest, true)
    }

    pub(super) fn fill(&self, dest: &mut [u8], reset_on_requests: bool) -> AppResult<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.statistics.output_bytes >= Self::RESEED_BYTES
            || state.started.elapsed().as_secs() >= Self::RESEED_SECONDS
        {
            *state = State::new()?;
        } else if state.statistics.requests >= Self::RESEED_REQUESTS {
            if reset_on_requests {
                *state = State::new()?;
            } else {
                // GlobalRng exposes a byte/time window independent of the request probe.
                probe_os_rng()?;
                state.statistics.requests = 0;
            }
        }
        if let Err(error) = getrandom::fill(dest) {
            dest.zeroize();
            return Err(error.into());
        }
        state.statistics.output_bytes = state
            .statistics
            .output_bytes
            .saturating_add(dest.len() as u64);
        state.statistics.requests += 1;
        Ok(())
    }

    /// OS 乱数源を確認し、公開統計をリセットします。
    ///
    /// getrandom は各要求で OS 乱数源から直接取得するため、
    /// この操作はユーザー空間の疑似乱数器を再シードするものではありません。
    pub fn reseed(&self) -> AppResult<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *state = State::new()?;
        Ok(())
    }

    /// 統計情報の一貫したスナップショットを取得します。
    pub fn get_statistics(&self) -> RngStatistics {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .statistics
            .clone()
    }
}

#[derive(Debug, Clone)]
pub struct RngStatistics {
    pub output_bytes: u64,
    pub requests: u64,
    pub last_reseed: u64,
}

fn probe_os_rng() -> AppResult<()> {
    let mut probe = Zeroizing::new([0u8; 32]);
    getrandom::fill(probe.as_mut())?;
    Ok(())
}
