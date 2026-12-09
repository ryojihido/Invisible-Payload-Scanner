# v0.7.0 配布前検証

確認日：2026年12月9日。状態：**公開済み（2026年12月9日）。** 以下の配布前検証は公開前に行ったものです。公開後の確認は末尾の「公開」に記録しています。

## 配布物

- ZIP：`dist/InvisiblePayloadScanner-v0.7.0.zip`
- サイズ：1,124,251 bytes
- SHA-256：`F254B90725E23FF0884AAF6BD91D9B4F6B8B21AD99F39CF3E651AC6652B301C5`
- チェックサム：`dist/InvisiblePayloadScanner-v0.7.0.zip.sha256`
- ファイル別ハッシュ一覧：`dist/InvisiblePayloadScanner-v0.7.0.manifest.json`
- 起動時に表示される `Start-InvisiblePayloadScanner.ps1` のSHA-256：`B7EA8604AB6CBCAD850AFECBA223720D9326E9770029B2EB219DFE14A2A4C09B`
- 梱包元：commit `5e4ff9a`（梱包時に追跡ファイルの未commit変更がないことを確認）

ZIP内は単一の `InvisiblePayloadScanner-v0.7.0` フォルダーです。本体・ランチャー・画面・ルール6ファイル・日英READMEとSECURITY・LICENSE・READMEの画像6枚・変更点の計21ファイルを、commit済みの内容から明示して梱包しました。テスト、内部計画、検証ログ、スキャン結果、Git情報は含めていません。

v0.6.0との構成の違い：READMEが新しい画像を参照するため、`docs/preview-v0.6.0-start.png` の代わりに `docs/readme-*.png` の6枚を入れました。変更点は `docs/release-notes-v0.7.0.md` です。

全21ファイルについて、展開後のSHA-256がcommit済みの内容と一致しました。起動用CMDはCRLFです。README・SECURITY・変更点のローカルリンクと画像は、展開したフォルダー内ですべて見つかりました。配布テキストに実ユーザーのパス、メールアドレス、作業フォルダー名が含まれないことを確認しました（READMEの「`C:\Users\自分の名前`」は説明用の例）。画像6枚は目視で確認し、写る場所は例示用の `C:\work` だけです。パターン照合を秘密情報の完全な不存在証明とは扱いません。

## 起動と操作の確認

| 項目 | 結果 |
| --- | --- |
| ZIPの展開 | 日本語と空白を含む新規フォルダーへ展開 |
| ランチャー | 展開した同梱CMDを `cmd.exe /d /c` から実行。Windows PowerShell 5.1で起動し、既定のブラウザが開いた。停止後は待機せず終了コード0で閉じた。マウスでのダブルクリック自体は行っていない |
| 起動時ハッシュ | 表示された `Script SHA-256` が展開したPS1のSHA-256と一致 |
| 画面 | v0.7.0表示。開始画面・結果カード・「詳しく見る」を日英で確認 |
| ローカルAPI | 通常APIとNDJSON、検査範囲、Origin / Host / トークン拒否、安全ヘッダーの16チェック成功（展開版をWindows PowerShell 5.1で起動） |
| 10月事案のAPI | 10チェック成功（同上） |
| JSON・テキスト保存 | 展開版で `MyTool.zip` を検査し、保存ボタンが作る内容を確認。JSONは `toolVersion` 0.7.0、`reportSchemaVersion` 2、検査範囲 complete、`readme-ai-instruction` 1件。テキストには日時、scan ID、判定、検査範囲がある。ブラウザが実際にファイルとして保存したかは確認していない |

## 自動検証

特記がないものは、展開したZIPに対して Windows PowerShell 5.1 と PowerShell 7 の両方で実行しました。

- PowerShell構文（チェックリストのコマンド）とルールJSON 6件：成功。
- `-SelfTest`：成功（不可視文字3件、供給網32件）。
- 検査範囲の回帰（`Test-ScanCoverage`）：42チェック成功。
- 10月事案（`Test-OctoberIncidents -ScannerRoot <展開したフォルダー>`）：62チェック成功。
- ZIP検査（`Test-ZipScan`）・Markdown検査（`Test-MarkdownScan`）：成功。
- 依存判定（`Test-DependencyTriage`）：56チェック成功。
- リンク境界（`Test-ReparseBoundary`）：2チェック成功。
- 結果画面の回帰（`node tests/Test-ResultUI.cjs`、リポジトリで実行）：103チェック成功。
- ローカルAPI（`Test-LocalApi.cjs`）16チェック、10月事案のAPI（`Test-OctoberIncidentApi.cjs`）10チェック：成功（展開版の専用ポートのサーバーに対して実行）。

実行条件：`-SelfTest`・`Test-ScanCoverage`・`Test-LocalApi.cjs` は、ごみ箱を経由しない削除を含むため、隔離したコピーで後始末を「保持」に変えて実行しました。`Test-ScanCoverage` の欠落ルールの試験は、削除の代わりに名前変更で行いました。検証本体と期待値は変えていません。合成データは削除せずに残しています。

検査対象のコマンド・hook・install/buildは実行していません。

## 残る確認

- スクリーンリーダーによる実音声の確認、初めて使う人の操作観察は行っていません。新しい画面は利用者が実機で確認しました。
- ブラウザの保存ダイアログを経たJSON・テキストファイルの読み直しは行っていません。

## 公開

- PR #2 を利用者がmergeし、`main` は `ebbe779` になりました。配布ZIPに入れた21ファイルは、この `main` の内容と一致します。
- GitHub Release v0.7.0 を2026年12月9日に作成しました。タグ `v0.7.0` は `ebbe779` を指し、最新版（Latest）です。添付は `InvisiblePayloadScanner-v0.7.0.zip`（1,124,251 bytes）と `InvisiblePayloadScanner-v0.7.0.zip.sha256` です。
- Releaseページからダウンロードし直したZIPのSHA-256は `F254B90725E23FF0884AAF6BD91D9B4F6B8B21AD99F39CF3E651AC6652B301C5` で、配布候補および添付の `.sha256` と一致しました。
- READMEのダウンロードリンクと、`main` のREADMEの画像が開けることを確認しました。
