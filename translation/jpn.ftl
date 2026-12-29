# Copyright 2023 Neuron Grid
# Licensed under the Apache License, Version 2.0.
# See the LICENSE file for full details.

# エラーメッセージ
error_invalid_input = "無効な入力です。
 yまたはnを入力してください。
 「はい」か「いいえ」でも良いです。"
error_user_input = "入力を読み取れませんでした。"
error_invalid_request = "操作がキャンセルされたか、入力が無効です。"
error_invalid_number = "有効な数値を入力してください。"
error_bundle_load = "翻訳バンドルのロードに失敗しました。"
read_error = "読み込みに失敗しました。"
error_parse = "解析に失敗しました。"
error_password_too_short = "パスワードの長さは15〜1024文字である必要があります。"
error_invalid_charset = "エラー: 選択した文字集合またはパスワードポリシーが無効です。"
error_generation = "パスワードの生成時にエラーが発生しました。"
error_io = "入出力に失敗しました。"
error_rng = "乱数生成に失敗しました。"
error_strength_evaluation = "パスワード強度の評価に失敗しました。"
error_invalid_timeout = "タイムアウト値が無効です。"
error_entropy = "OS からのエントロピー取得に失敗しました。"
error_input_retry = "入力に失敗しました（{ $maxAttempts }回中{ $attempt }回目）。"
warning_weak_target_score = "警告: 非常に弱い目標スコア { $score } が指定されました (0/1)"

# 質問とプロンプト
error_no_charset_selected = "エラー: 文字セットが選択されていません。
 --numbers(-n), --uppercase(-u), --lowercase(-w), --symbols(-s)、または --all を指定してください。
 非対話モード(--no-prompt)ではこれらのフラグ指定が必須です。"
question_enter_special_chars = "使用する特殊文字を入力してください (例 = !@#|$)"
question_password_length = "パスワードの長さを入力してください。
 15〜1024文字で指定してください。"
question_change_special_chars = "使用する特殊文字を変更しますか？"
question_special_chars = "特殊文字を含めますか？"
question_lowercase = "小文字を含めますか？"
question_uppercase = "大文字を含めますか？"
question_numbers = "数字を含めますか？"

# 特殊文字
default_special_chars_message = "デフォルトで使用される特殊文字は{ $specialChars }です。"

# その他
generated_password = "パスワードが生成されました。"

# 新規: 時間予算ベース探索のメッセージ
warning_empty_special_chars = "入力が空のため、既定の記号を使用します。"
warning_best_effort_used = "警告: { $budgetMs } ms 以内に目標スコア { $targetScore } に到達できませんでした。最良候補を使用します: スコア { $bestScore } (推定試行回数: { $entropyBits } bits)。"
error_target_unmet_strict = "エラー: { $budgetMs } ms 以内に目標スコア { $targetScore } に到達できませんでした。"
error_infeasible_charset = "エラー: 選択された文字セットでは、要求された長さのパスワードをバイト長上限内に収められません ({ $detail })。"
info_strength_line = "強度: { $score }/4 (推定試行回数: { $entropyBits } bits)"
info_strength_line_evaluated = "強度: { $score }/4 (推定試行回数: { $entropyBits } bits、評価文字数: { $evaluatedChars }/{ $totalChars })"
