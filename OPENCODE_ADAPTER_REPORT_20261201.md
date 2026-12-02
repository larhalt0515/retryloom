# OpenCode アダプタ実装報告（2026-12-01）

## 変更ファイル

- `src/retryloom/adapters/opencode.py`: OpenCode SQLite 読み取りアダプタ。
- `src/retryloom/main.py`: `scan --agent opencode` が `iter_sessions()` を逐次消費。Hermes は従来どおり `parse_many()` を使用。
- `tests/test_opencode.py`: 実 DB の session/message/part CREATE TABLE DDL を写した合成・一時 SQLite fixture による9テスト。
- `README.md`: scan 例、写像、読取制約、`base_commit=None` を記載。
- `OPENCODE_ADAPTER_REPORT_20261201.md`: 本報告。

既存 Codex / Claude / Omp / Hermes アダプタの実装は変更していない。

## 写像と実装判断

- `message.data.role=user` の text part を `user_message`、`assistant` の text part を `agent_message` にする。
- tool part は常に `tool_call`。`completed` / `error` のみ `tool_result` を作り、`pending` / `running` は result を作らない。status/output/error を保持する。
- `state.metadata.exit` は値が厳密に整数の場合だけ `exit_code` に設定し、欠落・非整数は unknown とする。終了値は推測しない。
- `session.directory` を repository、session/message/part の時刻を epoch milliseconds として扱う。DB 接続は `mode=ro&immutable=1` のみ。scan は1セッションずつ処理し、`parse_many()` は互換用に残す。
- OpenCode session に履歴上の HEAD commit は無いため、アダプタ docstring と README に記載し、`base_commit=None` を設定。現在の Git HEAD は代用しない。
- `session.tokens_input` / `tokens_output` は assistant message に usage があれば集計列を採用し、無ければ `None`。実データ3セッションで per-message 合計と集計列が一致した。session.model は実データで text 47件 / NULL 20件、fixture は両方を含める。

## 検証結果

- 着手時全体テスト: **933 passed**。
- 追加テスト: `uv run pytest -q tests/test_opencode.py` → **9 passed**。
- 全体テスト: `uv run pytest -q` → **942 passed**（着手時933件 + 追加9件）。
- 合成DBのscan統合テスト: 初回2件取り込み、再実行2件スキップ。source DB と合成WAL/SHM sidecar の内容は不変。

## 実 DB の限定構造検証

`~/.local/share/opencode/opencode.db`（625,590,272 bytes）を `mode=ro&immutable=1` と `PRAGMA query_only=ON` で確認。全件 JSON 本文の走査はしていない。DBヘッダーのjournal versionは `02 02`（WAL）で、`-wal` / `-shm` sidecar が存在。immutable 接続の `PRAGMA journal_mode` は `delete` と返るため、WAL状態の判定にはヘッダーを使った。読み取りはメインDBに限定し、checkpoint は行っていない。

- `session`: 67 rows
- `message`: 1,452 rows
- `part`: 4,809 rows
- 先頭3セッションをアダプタで逐次parse: 11 messages / 8 parts、3/3成功、parse error 0。8 parts は全て text、`synthetic=true` は0件。
- tool part を含む別サンプル1セッションも正規化: 11 messages / 35 parts、tool 3件すべて `completed` / outputあり、errorなし。`metadata.exit` は整数0が1件、未設定が2件。結果exit_codeは0が1件、unknownが2件。本文は出力・転記していない。
- immutable read は未checkpointのWAL変更を取り込まない可能性がある。実DB全件 parse はしていない。

## 未実施・制約

実DB全件 parse、provider 接続、`replay --execute`、課金操作、commit/push は実施していない。`tools/omp-agent-org-offline/` は変更していない。

