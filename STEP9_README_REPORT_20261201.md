# Retryloom Step 9 README 配布手順改善レポート（2026-12-02）

## 変更した節と理由

- **Installation / Getting started**: Python 3.12+, Git, `uv` と `uv sync --extra dev` を使う導入手順を追加。開発 extra に pytest が含まれる点と、`init` の最初の実行を明記。
- **Scan agents and source locations**: `--agent` の指定例、Codex / Claude / omp / Hermes / OpenCode の既定データパスと JSON(L)・SQLite の形式、`--source-root` の役割を追加。初見利用者が読み取り対象とリポジトリ指定を区別できるようにした。
- **What `rejected` means**: `rejected` 条件を、adapter の read/parse/validate 失敗と、absolute cwd から Git root を解決できない場合として列挙。空・relative cwd、別 repository、既存 ID の `skipped` と区別。
- **From `learn` to `replay`**: `scan` と `learn` の前提、候補 Lesson、ReplayCase の commit ID と required check、preflight と `--execute` の違いを順序で記載。omp / Hermes / OpenCode は `base_commit=None` で取り込まれ、learn 自体には commit を要しない。Preflight は完全な OID の形式とローカル存在・一致を検証するが、session 時点の歴史的正しさは確認しない。Replay では利用者が正しい過去の commit ID を別途特定する必要がある。
- **現状表示**: 冒頭の `CONTROL 0/3 → REFLEX 0/3`、`VALID NEUTRAL RESULT`、改善未実証、評価 `rejected` / Lesson `candidate`、リリース未準備の表示は弱めず維持。

## 文書と実装の不一致・未確認事項

- README の既存 Replay 説明（`--guest-runtime` が唯一のライブ実行境界で、host authentication を使わない）は、現作業木の CLI 実装と一致しない。`src/retryloom/main.py` は `--host-auth` オプションを公開し、`src/retryloom/cli_workflows.py` の `execute_replay` は有効時に許可対象の認証環境変数を子プロセス環境に渡す。コードは変更していない。この実装はアーカイブ済みの承認済み設計（guest 境界）とも矛盾するため、README の説明を実装に合わせて承認済み挙動として書き換えてはいない。
- README 末尾は公開リポジトリを `larhalt0515/reflex` とし、Retryloom への rename は未実施と記載している。一方、この checkout の `origin` URL は `https://github.com/larhalt0515/retryloom.git` で、作業依頼も Retryloom の GitHub URL を指定している。ローカル remote の URL だけでは GitHub 上の公開状態は確認できないため、外部 URL への接続や clone 確認は行っていない。README に追加した clone URL の公開到達性は未検証。
- 現 checkout の `HEAD` / index には omp / Hermes / OpenCode adapter ファイルがなく、現在の selector 変更を含む `main.py` と追加 adapter/test 群も未コミットだった（着手時 `git status --short` で確認）。そのためこの checkout の README に記した五つの agent の手順は、未コミット実装を含む作業木での説明であり、README だけを公開しても五つの agent が公開 clone で動くとは限らない。コードは編集・公開していない。
- 初期状態から README を含む多数の tracked / untracked ファイルに既存変更があった。これらは保持し、コードと `tools/omp-agent-org-offline/` は編集していない。完了時の `git diff --stat` は tracked 24 ファイル（956 insertions, 102 deletions）を表示した。着手前からの変更を含むため、「作業木全体で README だけ」とは確認できない。今回の編集対象は README と本レポートのみ。

## テスト

- 編集前ベースライン: `uv run --extra dev pytest -q` → **942 passed, 0 failed**（159.90 秒）。
- README 最終編集後: `uv run --extra dev pytest -q` → **942 passed, 0 failed**（165.42 秒）。この件数には未コミットの adapter / CLI / tests を含む dirty working tree が対象であり、公開 clone のテスト件数や品質指標ではない。

## 未実施

- `replay --execute`、プロバイダ接続、課金を伴う操作は未実施。
- 新しい clone によるインストール確認、clone URL の外部到達性確認は未実施。
- 公開リポジトリ名の不一致は、外部確認なしでは確定できないため未解決。
