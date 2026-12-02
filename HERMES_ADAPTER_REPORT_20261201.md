# Hermes Adapter 実装レポート（2026-12-01）

## 変更ファイル

- `src/retryloom/adapters/hermes.py`: Hermes の SQLite セッション読取・正規化。
- `src/retryloom/main.py`: `scan --agent hermes` の登録と、DB 1つから複数 Session を取り込む処理。
- `tests/test_hermes.py`: 一時 SQLite ファイルと合成データを使った6テスト。
- `README.md`: Hermes の利用方法、読み取り方式、base commit 制約、WAL の注意を追記。

`SessionAdapter` Protocol の既存 `parse(path) -> Session` 契約と Codex / Claude / Omp の挙動は維持した。Hermes は DB に複数セッションを含むため `parse_many(path)` を持つ。parse 不良は該当 Session だけを rejected とし、有効な Session は取り込む。

## 写像と安全性の判断

- 接続 URI は `mode=ro&immutable=1`。Hermes DB には書き込まず、WAL チェックポイントも実行しない。
- `sessions.git_repo_root` を優先し、無い場合は `sessions.cwd` を repository に使用する。
- HEAD commit の列が無いため `base_commit=None` を常に設定する。現在の HEAD から推測しない。Replay には呼び出し側から正しい履歴 commit の指定が必要。
- `messages.role=user` → `user_message`、`assistant` → `agent_message`、assistant の `tool_calls` → `tool_call`、`tool` → `tool_result`。
- Tool call の command は arguments 内の `command` または `cmd` を使用する。tool result は `tool_call_id` で command を対応付ける。Hermes のメッセージスキーマに exit code が無いため推定せず `None` とする。
- セッション単位の token counter は、少なくとも一方が非ゼロなら `token_input` / `token_output` に写す。両方ゼロは DDL の既定値と未記録を区別できないため `None` とする。
- event は `active=1` の message を挿入 ID 順に処理する。圧縮された parent/child session は統合しない。
- source record を各 event の `metadata["source_record"]` に保持する。不正 JSON arguments は当該 Session を rejected として数え、有効な別 Session の parse/import は続ける。
- `immutable=1` のため、未チェックポイントの WAL 内更新は読み取りに含まれない場合がある。

## 検証結果

- 着手時点: `uv run --extra dev pytest -q` → **927 passed**。
- 対象テスト: `uv run --extra dev pytest -q tests/test_hermes.py tests/test_codex.py tests/test_claude.py tests/test_omp.py tests/test_cli.py` → **47 passed**。
- 最終全体: `uv run --extra dev pytest -q` → **933 passed**。
- WAL 合成テスト: 未チェックポイントの Session は parse 対象外で、parse 前後の WAL / SHM hash 不変を確認。
- 実 DB: 読み取り専用・immutable 接続で sessions **76** / messages **719**。`HermesAdapter.parse_many` は **76 sessions** をエラーなく parse し、全 Session の `base_commit=None` を確認。実メッセージ本文は出力・転記していない。
- Provider 接続と `replay --execute` は未実施。
