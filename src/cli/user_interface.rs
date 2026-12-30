/* Copyright 2024-2025 Neuron Grid

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License. */

use crate::core::app_errors::{GenerationError, Result};
use async_trait::async_trait;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt, BufReader};

/// # Overview
/// 対話プロンプトで 1 行として受け付ける入力の最大バイト数。
/// UTF-8 最大 4 バイト × 概ね 256 文字分を想定した上限値で、
/// 異常に長い入力によるメモリ消費や DoS の緩和を目的とする。
const MAX_PROMPT_INPUT_BYTES: usize = 1024;

/// # Overview
/// ユーザーとの入出力を抽象化するためのトレイト。
/// これにより、CLI、GUI、Webなど、様々なユーザーインターフェースの実装を
/// アプリケーションのコアロジックから分離できます。
#[async_trait(?Send)]
pub trait UserInterface {
    /// # Overview
    /// ユーザーにメッセージを表示し、一行の入力を受け付けます。
    ///
    /// # Arguments
    /// * `message`: ユーザーに表示するプロンプトメッセージ。
    ///
    /// # Returns
    /// ユーザーが入力した文字列を返します。
    ///
    /// # Errors
    /// 入出力エラーが発生した場合、[`Result`] を返します。
    async fn prompt(&mut self, message: &str) -> Result<String>;

    /// # Overview
    /// ユーザーにメッセージを表示します。
    ///
    /// # Arguments
    /// * `message`: ユーザーに表示するメッセージ。
    ///
    /// # Returns
    /// 処理が成功した場合、`Ok(())` を返します。
    ///
    /// # Errors
    /// 入出力エラーが発生した場合、[`Result`] を返します。
    async fn print(&mut self, message: &str) -> Result<()>;
}

/// # Overview
/// 標準入出力 (stdin/stdout) を使用した [`UserInterface`] の実装。
///
/// # Notes
/// 入力読み取りのために [`BufReader`] を内部で使用し、効率的な読み取りを行います。
#[doc(alias = "stdio")]
pub struct StdioInterface {
    reader: BufReader<io::Stdin>,
    print_to_stderr: bool,
}

impl Default for StdioInterface {
    /// # Overview
    /// [`StdioInterface`] のデフォルトインスタンスを作成します。
    /// 標準入力に対する [`BufReader`] を初期化します。
    fn default() -> Self {
        Self {
            reader: BufReader::new(io::stdin()),
            print_to_stderr: false,
        }
    }
}

impl StdioInterface {
    pub(crate) fn for_prompts() -> Self {
        Self {
            print_to_stderr: true,
            ..Self::default()
        }
    }

    /// # Overview
    /// [`StdioInterface`] の新しいインスタンスを作成します。
    /// [`Default::default()`] と同じです。
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait(?Send)]
impl UserInterface for StdioInterface {
    /// # Overview
    /// 標準エラーにプロンプトメッセージを表示し、標準入力から一行読み取ります。
    ///
    /// # Arguments
    /// * `message`: ユーザーに表示するプロンプトメッセージ。
    ///
    /// # Returns
    /// ユーザーが入力した文字列を返します。末尾の改行はトリムされます。
    ///
    /// # Errors
    /// 標準入出力エラーが発生した場合、[`Result`] を返します。
    async fn prompt(&mut self, message: &str) -> Result<String> {
        let mut stderr = io::stderr();

        // メッセージを複製せずに直接書き出し
        stderr.write_all(message.as_bytes()).await?;
        stderr.write_all(b"\n").await?;
        stderr.flush().await?;

        // 1 バイトずつ読み取り、行長上限を厳密に適用しつつ EOF も検知する。
        // tokio の `read_line` は EOF でも `Ok(0)` と空文字列を返すため、
        // 呼び出し側からは正常入力と区別できず無限ループの原因になりうる。
        // ここでは受領バイト数を直接追跡することで EOF を明確に検出する。
        let mut buf: Vec<u8> = Vec::with_capacity(64);
        let mut got_any_byte = false;
        loop {
            let mut byte = [0u8; 1];
            let n = self.reader.read(&mut byte).await?;
            if n == 0 {
                // stdin が EOF に到達した。まだ 1 バイトも読んでいなければ
                // 入力失敗として扱い、呼び出し元のリトライロジックに委ねる。
                if !got_any_byte {
                    return Err(GenerationError::InputFailure("stdin reached EOF".into()));
                }
                // 途中まで読んだバイトは改行なしで終わったので、そのまま採用する。
                break;
            }
            got_any_byte = true;
            let b = byte[0];
            if b == b'\n' {
                break;
            }
            if buf.len() >= MAX_PROMPT_INPUT_BYTES {
                // 上限到達。次のプロンプトが汚染されないよう、
                // 改行または EOF まで 1 バイトずつ読み捨ててから入力失敗として返す。
                loop {
                    let mut discard = [0u8; 1];
                    let m = self.reader.read(&mut discard).await?;
                    if m == 0 || discard[0] == b'\n' {
                        break;
                    }
                }
                return Err(GenerationError::InputFailure(
                    "prompt input exceeded maximum allowed length".into(),
                ));
            }
            buf.push(b);
        }
        // 末尾の CR(CRLF 改行対策)を取り除く。
        if buf.last().copied() == Some(b'\r') {
            buf.pop();
        }
        let line = String::from_utf8(buf).map_err(|e| {
            GenerationError::InputFailure(format!("stdin contained invalid UTF-8: {e}"))
        })?;
        Ok(line)
    }

    /// # Overview
    /// インスタンスの出力先にメッセージを表示します。
    ///
    /// # Arguments
    /// * `message`: ユーザーに表示するメッセージ。
    ///
    /// # Returns
    /// 処理が成功した場合、`Ok(())` を返します。
    ///
    /// # Errors
    /// 出力先への書き込みエラーが発生した場合、[`Result`] を返します。
    async fn print(&mut self, message: &str) -> Result<()> {
        // ヒープに複製を作らずに書き出し
        if self.print_to_stderr {
            let mut stderr = io::stderr();
            stderr.write_all(message.as_bytes()).await?;
            stderr.write_all(b"\n").await?;
            stderr.flush().await?;
        } else {
            let mut stdout = io::stdout();
            stdout.write_all(message.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
        Ok(())
    }
}
