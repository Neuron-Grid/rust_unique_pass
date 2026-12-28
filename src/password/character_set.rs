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

use crate::cli::RupassArgs;
use crate::cli::UserInterface;
use crate::core::app_errors::{GenerationError, Result};
use fluent::{FluentArgs, FluentBundle, FluentResource};

const DEFAULT_SPECIAL_CHARS: &str = "~!@#$%^&*_-+=(){}[]:;<>,.?/";

pub(super) struct CharacterSet {
    pub all: Vec<char>,
    pub required: Vec<Vec<char>>,
    pub classes: Vec<usize>,
}

pub(super) async fn assemble_character_set(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
    args: &RupassArgs,
) -> Result<CharacterSet> {
    let mut enabled = [
        args.numbers || args.all,
        args.uppercase || args.all,
        args.lowercase || args.all,
    ];
    if !args.no_prompt {
        for (id, skip, key) in [
            (1, args.no_uppercase, "question_uppercase"),
            (2, args.no_lowercase, "question_lowercase"),
            (0, args.no_numbers, "question_numbers"),
        ] {
            if !skip && !enabled[id] {
                let question = crate::core::utils::fallback_translation(bundle, key, "", None);
                enabled[id] = crate::core::utils::ask_user_yes_no(ui, bundle, &question).await?;
            }
        }
    }

    let special = resolve_special_characters(
        ui,
        bundle,
        resolve_special_chars_mode(args, !args.no_prompt),
    )
    .await?;
    let mut all = Vec::new();
    let mut required = Vec::new();
    let mut classes = Vec::new();
    for (id, set) in [
        "0123456789",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "abcdefghijklmnopqrstuvwxyz",
        special.as_str(),
    ]
    .into_iter()
    .enumerate()
    {
        if set.is_empty() || (id < 3 && !enabled[id]) {
            continue;
        }
        // Keep the class identity even when a custom set looks like an ASCII class.
        let mut chars = Vec::new();
        for ch in set.chars() {
            if !chars.contains(&ch) {
                chars.push(ch);
            }
            if !all.contains(&ch) {
                all.push(ch);
            }
        }
        required.push(chars);
        classes.push(id);
    }
    if all.is_empty() {
        return Err(GenerationError::NoCharacterSet);
    }
    Ok(CharacterSet {
        all,
        required,
        classes,
    })
}

/// 特殊文字の選択モード
enum SpecialCharsMode<'a> {
    Skip,
    UseDefault,
    UseCustom(&'a str),
    AskUser,
}

/// # Overview
/// 対話可否とフラグから特殊文字の選択モードを決定します。
fn resolve_special_chars_mode(args: &RupassArgs, interactive: bool) -> SpecialCharsMode<'_> {
    if args.no_symbols {
        return SpecialCharsMode::Skip;
    }

    if let Some(custom) = args.symbols_set.as_ref() {
        return SpecialCharsMode::UseCustom(custom.as_str());
    }

    if args.symbols || args.all {
        return SpecialCharsMode::UseDefault;
    }

    if interactive {
        SpecialCharsMode::AskUser
    } else {
        SpecialCharsMode::Skip
    }
}

/// # Overview
/// 決定済みのモードに従って特殊文字セットを確定します。
async fn resolve_special_characters(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
    mode: SpecialCharsMode<'_>,
) -> Result<String> {
    match mode {
        SpecialCharsMode::Skip => Ok(String::new()),
        SpecialCharsMode::UseDefault => Ok(DEFAULT_SPECIAL_CHARS.to_owned()),
        SpecialCharsMode::UseCustom(custom) => Ok(custom.to_owned()),
        SpecialCharsMode::AskUser => prompt_special_characters(ui, bundle).await,
    }
}

/// # Overview
/// ユーザーに特殊文字の利用可否を確認し、必要に応じて入力を受け取ります。
async fn prompt_special_characters(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
) -> Result<String> {
    let mut fargs = FluentArgs::new();
    fargs.set("specialChars", DEFAULT_SPECIAL_CHARS);

    let def_msg = crate::core::utils::fallback_translation(
        bundle,
        "default_special_chars_message",
        &format!("Default special chars: {DEFAULT_SPECIAL_CHARS}"),
        Some(&fargs),
    );
    ui.print(&def_msg).await?;

    let q = crate::core::utils::fallback_translation(
        bundle,
        "question_special_chars",
        "Use special characters?",
        None,
    );
    if crate::core::utils::ask_user_yes_no(ui, bundle, &q).await? {
        ask_special_chars(ui, bundle).await
    } else {
        Ok(String::new())
    }
}

/// # Overview
/// ユーザーに特殊文字を変更するかどうか、および使用する特殊文字を入力するかどうかを尋ねます。
///
/// # Arguments
/// * `ui`: ユーザーとの対話に使用する [`UserInterface`] トレイトオブジェクト。
/// * `bundle`: 国際化対応に使用する [`FluentBundle`] オブジェクト。
///
/// # Returns
/// ユーザーが指定した特殊文字の文字列を返します。デフォルトを使用する場合はデフォルトの特殊文字を返します。
///
/// # Errors
/// ユーザー入力の処理中にエラーが発生した場合、[`GenerationError`] を含む [`Result`] を返します。
async fn ask_special_chars(
    ui: &mut dyn UserInterface,
    bundle: &FluentBundle<FluentResource>,
) -> Result<String> {
    let change_q = crate::core::utils::fallback_translation(
        bundle,
        "question_change_special_chars",
        "Change the default special chars?",
        None,
    );

    if crate::core::utils::ask_user_yes_no(ui, bundle, &change_q).await? {
        let enter_msg = crate::core::utils::fallback_translation(
            bundle,
            "question_enter_special_chars",
            "Enter special chars:",
            None,
        );
        let inp = ui.prompt(&enter_msg).await?;
        // ユーザー入力の特殊文字もバリデーション
        if inp.is_empty() {
            let fallback_msg = crate::core::utils::fallback_translation(
                bundle,
                "warning_empty_special_chars",
                "Empty input received, using default special characters.",
                None,
            );
            ui.print(&fallback_msg).await?;
            Ok(DEFAULT_SPECIAL_CHARS.to_owned())
        } else {
            // CLI 引数経路と同一の検証ロジックを通過させる。
            // 文字数/バイト長/制御文字の各ハードキャップがここでも適用される。
            crate::cli::parse_symbols_set(&inp).map_err(GenerationError::InvalidCharset)
        }
    } else {
        Ok(DEFAULT_SPECIAL_CHARS.to_owned())
    }
}
