# OmpAdapter 実装報告（2026-12-01）

Step 6: omp (oh-my-pi) セッションアダプタの実装報告。実セッション本文は一切転記していない（構造と件数のみ）。

## 追加・変更ファイル

| ファイル | 状態 | 内容 |
|---|---|---|
| `src/retryloom/adapters/omp.py` | 既存 working tree にあり（本タスクで修正） | OmpAdapter 本体。実データで発覚した行分割バグを修正、review 指摘を反映（exit_code / command 補完 / token 合算 / 枝の扱いを docstring に明記） |
| `tests/test_omp.py` | 既存 working tree にあり（本タスクで修正） | 合成フィクスチャテスト 11 件（NEL 回帰、成功時 exit_code 不推測、分岐構造の3件を追加） |
| `src/retryloom/main.py` | 既存 working tree にあり | `scan` の agent 選択肢に `omp` を登録済み（`{"codex","claude","omp"}`、分岐 `OmpAdapter(source_root)`） |
| `README.md` | 既存 working tree にあり | omp アダプタ節に discover 範囲、base_commit=None 制約、learn E2E 実施、exit_code 制約（成功時は記録無し→補正証拠の matched 路線が omp 単独では成立しない）を明記 |

## 写像の実装判断（診断 §6.2 対応）

- `session` レコード → Session メタデータ（id/cwd/started_at、`version` は agent_version）。**base_commit は常に None**（全 session レコードに git commit 無し、実測どおり推測しない）。
- user テキスト → 先頭を `task`、全て `user_message` イベント。
- assistant テキスト → 最後を `result`、全て `agent_message` イベント。
- assistant `toolCall` ブロック → `tool_call`（`arguments.command` が文字列のときだけ command に入る）。`custom/tool_execution_start` は使わない（二重計上を避ける）。
- `toolResult` メッセージ → `tool_result`。**`details.exitCode` は存在すればそのまま写す**（実測: 失敗した bash だけが持ち、2091 件全て isError=true。成功走行・背景起動は記録無し → isError=false から 0 を推測しない。exit_code 付き 2091 件のうち 0 は 0 件）。**command は toolCallId で対応する toolCall から補完**（23,210 件に付与、claude.py と同型）。
- assistant `usage` → `token_input` / `token_output` を **assistant メッセージ毎に合算**（実測: usage の input はターン毎にリセットされる per-message 値、累積ではない。codex は累積 total_token_usage の最後勝ち、claude は合算で、omp は claude と同じ合算が正）。`model_usage` レコードは用途別の二重管理 ledger なので無視。
- thinking / image / 未知ブロック、`title` / `model_change` / `compaction` / `custom` 等の補助レコード → `source_record` 付きイベントとして保持（provenance）。
- **id/parentId の木の扱い**: 物理行順でパースし鎖は解決しない。実 505 ファイル中 54 ファイルに親が同じファイル内で解決する真の分岐が計 300 箇所あり、内訳は model_usage 415 / custom 83 / message 182（user メッセージ再生成 2 箇所を含む）。分岐枝も全てイベントとして残る（再生成リトライは重複 user/agent メッセージとして可視）。docstring に「Chain model」として明記。
- discover は `sessions/<encoded-cwd>/*.jsonl` の**トップレベルのみ**。`sessions/<cwd>/<session-dir>/` の3階層目の派生記録（advisor 等）は独立セッションなので対象外（フィクスチャテストで担保）。
- 厳密性: 不正 usage 値（負数・非 int）は無視、`arguments` 非 dict は空 dict 正規化、session レコード無し・タイムスタンプ無し・壊れた JSON 行は ValueError。

## learn パイプラインでの動作（合成データ E2E 実施）

- 合成 omp セッション → `retryloom scan --agent omp`（使い捨て git リポジトリ、実 DB はテンポラリ）→ `Imported: 1`。
- 同セッション → `retryloom learn` → `Lesson ...: candidate; audit=ACCEPT`。explicit_user_correction 経由の補正証拠抽出は omp イベント型で動作することを確認。
- **制約**: `extract_correction_evidence` の test/build_failure 補正（matched）は成功側 check の `exit_code == 0` を要求するが、omp は成功時に exit code を記録しないため、omp セッション単独では test/build_failure の補正証拠は成立しない（failure 検知自体は `details.exitCode` により発火する）。README に明記済み。
- 実ルートへの `scan` 実行はしていない（save_session が source_record 本文を DB に書くため）。

## 実装中に見つけた実データ起因のバグと修正

実セッション 505 件の検証で 10 件が `malformed JSON` エラーになった。原因: omp がツール出力内に**生の U+0085（NEL）**を JSON 文字列内に格納することがあり、Python の `str.splitlines()` は行途中の NEL でも分割するため、1 レコードが 2 行に割れて JSON パースに失敗する。

修正: `adapters/omp.py` の行分割を `.splitlines()` から `.split("\n")` に変更（JSONL の物理行区切りは LF のみが正）。回帰テスト `test_line_content_splitting_keeps_nel_records_intact` を追加（`ensure_ascii=False` で生 NEL を書き出し、修正前は失敗・修正後は通ることを確認）。

既存アダプタへの影響は検証のみで変更はしない（タスクの制約）:
- `claude.py` も `splitlines()` を使うが、壊れた行は `issues` に入るだけで非致命。NEL を含む実 Claude セッションは degraded パースになる可能性がある（今回の修正範囲外）。
- `codex.py` も同様の `splitlines()` を使い、こちらは致命的エラーになり得る潜在的問題（範囲外につき未変更）。

## テスト結果

- 追加テスト: `tests/test_omp.py` **11 passed**（NEL 回帰、成功時 exit_code 不推測、分岐構造を含む）。
- 全体: `uv run pytest -q` → **913 passed**（診断時基準: 公開版 443 / 作業ツリー 902。増分は作業ツリーの他タスク分と本タスクの追加テスト 3 件を含む）。
- scan 登録: `tests/test_cli.py` / `tests/test_phase10_cli.py` を含め通過。

## 実セッションでの構造検証（件数のみ・本文は読まない）

`OmpAdapter` を実ルート `~/.omp/agent/sessions/` に向け、**構造と件数のみ**確認（adapter 直接呼び出し、DB 書き込み無し）:

- discover: **505 件**のトップレベル JSONL（診断時実測 約3,100 から減少。セッションの自然減・掃除のため。整合性の問題ではない）。
- parse: **505 件全て成功、0 エラー**（NEL 修正後）。
- `base_commit is None`: **505/505**（制約どおり）。
- イベント件数（合計）: tool_call 114,515 / tool_result 114,509 / custom 119,471 / thinking 93,744 / agent_message 10,445 / custom_message 8,904 / mode_change 4,842 / user_message 3,608。
- `details.exitCode` 付き tool_result: **2,091 件、全て isError=true、うち 0 は 0 件**（成功時不推測の方針と実データが一致）。
- command 補完された tool_result: **23,210 件**。
- 真の分岐（親が同ファイル内で解決し子が複数）: **54 ファイル 300 箇所**（内訳 model_usage 415 / custom 83 / message 182 / custom_message 16 / model_change 2 / title_change 1 / branch_summary 1）。

検証スクリプトはメモリ内で parse して捨てており、本文・パス・内容は一切出力・転記していない。

## 未実施・詰まった点

- 実ルートへの `retryloom scan --agent omp` 実行（実 DB への本文書き込み）はしていない。代わりに合成セッション → 使い捨て git リポジトリへのテンポラリ DB で scan→learn を E2E 実施（前節）。
- `replay` は本タスクの範囲外（禁止事項）。omp 由来セッションの replay にはユーザー指定 base_commit が必要（README 明記）。
- claude / codex アダプタの NEL 問題は認識したが、既存アダプタの挙動を変えない制約により未修正。別タスクでの対処を推奨。
