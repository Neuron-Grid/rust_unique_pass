# GitLab CI の運用設定

正本は GitLab の `neuron-grid/rust_unique_pass` です。GitHub の `Neuron-Grid/rust_unique_pass` には同名の `main` と `develop`、指定した新しいリリースタグだけを送ります。

## 管理者が設定する項目

| 変数 | 権限と適用先 |
| --- | --- |
| `GITHUB_MIRROR_TOKEN` | GitHub の対象リポジトリだけを選んだ fine-grained token。Contents は Read and write、Metadata は Read。GitLab では Protected、Masked、環境スコープは `github-mirror`。 |
| `CARTIS_API_KEY` | crates.io の対象クレートへの公開権限。GitLab では Protected、Masked、環境スコープは `crates-io-publish`。 |
| `MIRROR_RELEASE_TAG` | タグを同期するときだけ、保護された `main` の手動パイプラインで指定するタグ名。 |

- GitLab の `main` とリリースタグを保護し、パイプライン変数の指定とスケジュールの管理は信頼できる担当者に限ります。定義済みの `CI_*` 変数を上書きしないでください。
- GitHub 側では同期用のアカウントに通常の更新と新規タグ作成を許可します。強制更新や削除の権限は不要です。

## 同期のタイミング

- この CI 定義を正本の `main` に反映すると、保護された `main` への push 後にテスト、audit、deny がすべて成功した場合に同期します。
- `develop` だけが更新された場合の自動追従には、別途 `main` を対象にしたスケジュールが必要です。手動でも GitLab の画面から `main` のパイプラインを実行できます。`develop` のコードは同期ジョブで実行しません。
- 新しいタグは、保護状態、形式、`Cargo.toml` のバージョン、正本の最新 `main` と参照コミットの一致を確認します。同じ名前のタグでオブジェクトが異なる場合や、ブランチを fast-forward できない場合は同期を止めます。`v0.11.0` 以前のタグは対象外です。
- crates.io への公開は保護タグのパイプラインで行う別の手動操作です。同期ジョブは公開を開始しません。

## 任意の検証

`windows-tests` と `fuzz-smoke` は手動ジョブです。利用枠を確認してから実行してください。Windows では PowerShell を使う `saas-windows-medium-amd64` で、通常テストと release の VirtualUnlock テストを実行します。fuzz では AddressSanitizer を有効にし、libFuzzer のカバレッジカウンターが増えたことを確認します。未実行のジョブは検証済みとして扱いません。
