# Invisible Payload Scanner v0.7.0

## 日本語

v0.7.0は「AIに『入れて』と言う、その前に」調べやすくする更新です。ダウンロードしたZIPをそのまま選んで調べられるようにし、画面を非エンジニアにも分かりやすい1枚のカードにまとめました。

- **ZIPの直接検査**：「ZIPを選ぶ」で選んだZIPを、展開先のフォルダーを作らずメモリ上で読み、フォルダーと同じ検出処理で調べます。ZIP自体は64 MiB、展開後の合計は128 MiB、格納項目は1万件まで。無圧縮とDeflateに対応します。暗号化・破損・リンク・親フォルダーを指す名前などは理由を示して検査を中止します。ZIPの中のZIPは展開せず、「調べられた範囲」に表示します。
- **フォルダー・ZIPの選択画面**：Windowsの選択画面で場所を選び、確認してからチェックします。場所の直接入力・貼り付けもできます。ドラッグ＆ドロップしたファイルは読み込まず、選択ボタンを案内します。
- **1枚カードの画面**：主ボタンは「チェックする」。結果カードには判定、最も重要な検出のファイル名と行番号（例「README.md の2行目」）、調べられた範囲を表示します。🟡では「悪意のあるプログラムとは限りません」と添え、🔴では対処の手順をカードに出します。詳しい説明・次にすること・JSON保存・検出一覧は「詳しく見る」にまとめました。
- **READMEのAI向け指示**：直下の `README.md` にある、AIに確認を省いて実行や導入をさせる記述や、認証情報の送信を求める記述を `readme-ai-instruction` として検出します。日英の既知表現を行単位で照合するため、言い換えや複数行に分かれた指示は見逃す場合があります。
- **Markdownの不可視文字検査**：`.md` と `.markdown` も既定の不可視文字検査の対象にしました（v0.6.0までは `README.md;*.md` が既定の除外）。
- **AI相談用の要約**：検査範囲・検出件数・優先度順の理由と行番号を、フォルダーの場所や本文を含めずにまとめます。コピー前に内容を読めます。
- **細かな改善**：結果表示後の言語切替で状態行と進捗も切り替わります。起動用CMDは正常終了時に待たずに閉じ、異常終了時だけ一時停止します。

利用方法：スキャナのZIPを新しいフォルダーに展開し、`Start-InvisiblePayloadScanner.cmd` をダブルクリックします。古い版とファイルを混ぜず、`www`・`rules`・`docs` も一緒に保ってください。詳細は同梱READMEを参照してください。

JSONは `reportSchemaVersion: 2` のままで、`toolVersion` は `0.7.0` です。検出カテゴリに `readme-ai-instruction` が加わりました。

これはローカルの静的スキャナです。感染確定、駆除、PC全体の検査、未知の攻撃の検出を保証しません。検出ゼロは安全の保証ではありません。既存の複合検出などに誤検知が残る場合があります。通常のWindowsとブラウザの利用環境が必要で、追加の開発パッケージは不要です。

## English

v0.7.0 makes it easier to check a tool before you ask an AI to install it. You can now select a downloaded ZIP directly, and the interface is a single card designed for non-engineers.

- **Direct ZIP checks**: A ZIP chosen with **Choose ZIP** is read in memory, without creating an extraction folder, and checked with the same detection as a folder. Limits are 64 MiB for the ZIP, 128 MiB expanded and 10,000 entries; stored and Deflate entries are supported. Encryption, corruption, links and parent-directory names stop the scan with a reason. ZIPs inside the ZIP are not extracted and appear in the scan coverage.
- **Folder and ZIP pickers**: Choose a location in a Windows dialog and confirm it before checking. Typing or pasting a location still works. Dropped files are not read; the scanner points you to the selection buttons.
- **Single-card layout**: The main button is **Check**. The result card shows the verdict, the file name and line of the most important finding (for example "README.md, line 2"), and the scope checked. Yellow results add that the tool is not necessarily malicious; red results show the response steps on the card. Explanations, next steps, JSON export and the findings table are under **Show details**.
- **AI instructions in README**: Text in the top-level `README.md` asking an AI to run or install something without confirmation, or to send credentials, is reported as `readme-ai-instruction`. Matching is line-based against known English and Japanese expressions, so paraphrases and multi-line instructions can be missed.
- **Markdown invisible-character checks**: `.md` and `.markdown` files are part of the default invisible-character check (through v0.6.0, `README.md;*.md` was excluded by default).
- **AI discussion summary**: Summarizes scope, finding count and prioritized reasons with line numbers, without folder paths or file contents. You can read it before copying.
- **Smaller fixes**: Switching languages after a result also updates the status line and progress. The launcher closes without waiting after a normal exit and pauses only on errors.

Extract the complete ZIP to a new folder and double-click `Start-InvisiblePayloadScanner.cmd`. Keep `www`, `rules` and `docs` with the launcher and script; do not mix versions. See the bundled README for the three-step guide.

JSON remains `reportSchemaVersion: 2`, with `toolVersion` `0.7.0` and the new `readme-ai-instruction` category. This is a local static scanner, not a whole-PC infection assessment or malware-removal tool. Zero findings do not guarantee safety, and false positives, including in existing compound detections, remain possible.

Archive: `InvisiblePayloadScanner-v0.7.0.zip`. Compare its SHA-256 with the separate checksum supplied alongside the archive or the hash in the published release notes. Matching a hash establishes file identity, not code safety.
