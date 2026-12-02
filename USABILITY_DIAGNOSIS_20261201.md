# Retryloom 他人環境ユーザビリティ診断（2026-12-01）

第1段: 診断と計画のみ。実装変更なし。測定はすべてこの Mac の `~/試作品/reflex` 実物による。
scratch: `/tmp/retryloom-diag-20261201/`（検証後もリポジトリ外に残置）。
spec-archive/INDEX.md の Retryloom 行（NOT READY / RELEASE BLOCKED、live/認証系は外部検証）と矛盾しない範囲で判定している。

---

## 1. テストスイート（実測）

- **公開版（新規 clone adc2f16）**: `uv sync --locked` は dev 依存を入れないため `uv run pytest` は "No module named pytest"。`uv run --extra dev pytest -q` で **443 passed / 0 failed**（116.9 秒）。README の「443 full-suite」記述と公開版で一致。
- **working tree（未コミット guest 一式込み・dirty）**: `uv run pytest -q` で **902 passed / 0 failed**（178.8 秒）。差分 459 件は guest runtime 系テスト（test_guest_*.py, test_linux_runtime.py 等 14 ファイル）。**902 は未追跡コード込みの値**であり公開版の品質指標ではない。

## 2. CLI 健全性（実測）

- `retryloom` は PATH にインストールされていない。**`uv run retryloom ...` が唯一の起動方法**（README もこの形で記載、整合）。
- `--help` と 6 サブコマンド（init / scan / learn / replay / apply / stats）の `--help` は全件正常表示。
- scratch git リポジトリ `/tmp/retryloom-diag-20261201/demo`（空 commit 1 件）で実行:
  - `init`: 成功。`.retryloom/`（config.toml, retryloom.db, lessons/, logs/, replays/, reports/）を生成。「Agent CLIs (PATH lookup only): codex=available; claude=unavailable」と表示。
  - `scan --agent codex`: `Imported: 0; skipped: 29; rejected: 1295`
  - `scan --agent claude`: `Imported: 0; skipped: 2; rejected: 749`
  - `stats`: 正常出力（全項目 0 / N/A）。
- scan 実行は `~/.codex/sessions`（1324件）・`~/.claude/projects`（751件）を実データで読んだ（取り込み 0、詳細は下の補足）。
- 補足（実測）: アダプタ単体では Codex 1324 件 / Claude 751 件の全ファイルが `parse()` 成功する。scan の rejected は **parse 失敗ではなく、セッションの cwd に当たるリポジトリが現存せず `git rev-parse --show-toplevel` が失敗した件数**（main.py:79-83 の分岐）。「実セッションの大半を拒否」ではなく「取り込み先リポジトリがローカルに無い」が正しい読み。README にこの説明が無いのは配布改善候補。
- learn / replay / apply は scratch では未実行（フィクスチャ要件と実行禁止事項のため）。learn は対応するリポジトリのセッションが無いと失敗する設計（README「Known Limitations」どおり）。

## 3. Release Gate 14 項目の棚卸し

証拠実測: `benchmarks/results/csv-fixture-neutral-20261008/artifact-sha256.json` の 16 点（base.bundle, case.json, replay.json, evaluation.json, lesson.json, reflex.db 等）を `shasum -a 256 -c` で照合 → **16/16 OK**。保持フィクスチャの改変は無い。
判定は「合成フィクスチャ上で満たす（実測根拠あり）」と「実リリースケースの証拠が無い（＝Gate 未達）」を分けて書く。`docs/RELEASE_GATE.md` の自己判定と本診断の結論は一致。

| # | 項目 | 判定 | 根拠 |
|---|---|---|---|
| 1 | Real Session | **実ケース証拠なし** | 保持16点の証拠はすべて合成フィクスチャ（csv-fixture-neutral-20261008/）。実セッション由来のリリースケースは未構築 |
| 2 | Real Failure | **実ケース証拠なし** | failure.json は合成（フィクスチャ内で改変無しは SHA-256 照合済み） |
| 3 | Real Correction | **実ケース証拠なし** | 修正は作者手動（README 明記）。calls.json/session.json も合成 |
| 4 | Generated Lesson | **実ケース証拠なし** | lesson.json は生成・凍結済みだが合成セッション由来。Lesson 状態は candidate のまま |
| 5 | Replay Isolation | **合成フィクスチャ上で満たす** | isolation.py の独立 clone（base commit 制限・alternates 拒否・remote 削除）をコード確認。実エージェントでの証拠は無し |
| 6 | Fair CONTROL vs REFLEX | **合成フィクスチャ上で満たす** | engine.py の凍結 Lesson 一意注入・実行前後ハッシュ再検証（engine.py:117-146）を確認 |
| 7 | Multiple Runs | **合成フィクスチャ上で満たす** | 最小 2 / 既定 3（`_validate_plan`）。replay.json に 3+3 記録 |
| 8 | Deterministic Evaluation | **合成フィクスチャ上で満たす** | 同一レポート 10 回評価が一致（evaluation.json、SHA-256 照合済み） |
| 9 | Measured Improvement | **実ケース証拠なし** | フィクスチャ結果 0/3 vs 0/3、Evaluation=rejected。実改善の証拠ゼロ |
| 10 | No Benchmark Leakage | **合成フィクスチャ上で満たす** | preregistration/calls.json の記録（照合済み） |
| 11 | No Lesson Leakage | **合成フィクスチャ上で満たす** | 機械監査（fence/行番号/回答コピー検知、engine.py `_verify_lesson`）をコード確認 |
| 12 | No Fabricated Metrics | **合成フィクスチャ上で満たす** | 未知メトリクスは null/N/A（stats 実測でも N/A 表示を確認） |
| 13 | Repository Safe | **合成フィクスチャ上で満たす** | repository-state.json（照合済み）+ engine の finally 再検証（engine.py:158-168） |
| 14 | Privacy Safe | **合成物限定で満たす** | 認証情報非保持の設計（auth.py「Non-secret Codex boundary descriptor」）。将来の live 実行は別途検証要 |

まとめ: **合成フィクスチャ上で 9 項目満たす（実測根拠あり）+ 実ケース証拠なし 5 項目、リリースは blocked**（GATE 文書の自己判定と一致）。今回の実測で判定を覆す材料は出ていない。Gates 1–4, 9 は実エージェントの実走証拠が無い限り埋まらない。

## 4. `replay --execute` の詰まりどころ

### 4.1 コードの2状態（実測。他人が触るのは A、開発木は B）

- **状態 A: 公開版 adc2f16（新規 clone で他人が得るもの）**
  - `git show origin/main:src/retryloom/main.py` に **guest-runtime 関連は 0 件**（grep 実測）。CLI に `--guest-runtime` は存在しない。
  - runner（origin/main runner.py）は素朴な `codex exec --json --ephemeral --sandbox workspace-write` のみ。boundary 概念無し、`validate_configuration` は model_settings 検査だけ。**ただし下記のとおり、ホストの codex CLI ログインは子プロセスに届かない**。
  - **preflight 実測（新規 clone + 保持フィクスチャ DB/case を復元、`--no-execute`）**: init 成功 → case リポジトリ不一致 → `only CodexRunner is supported; Claude replay is unavailable`（case.json の agent が "synthetic-fixture" のため）→ agent を codex に直すと `case ID already records different inputs` → 新 case ID で `lesson scope differs from the exact repository root` → **DB 内 lesson の trigger_json.repository を実 clone パスに書き換えると `stored lesson differs from frozen context`（repository.py:224）で停止**。つまり他人は case.repository と lesson scope を **レコード凍結済みの DB に一致させなければならず**、合成フィクスチャをそのまま借りるだけでは preflight を通せない。自分の実セッションから learn まで通す必要がある（これが事実上の学習コスト）。
  - **認証は静的に届かない（実測コード経路、`--execute` 未走）**: ① `allowed_environment()`（origin/main cli_workflows.py:36-39）が子プロセス env を **PATH/LANG/LC_ALL/LC_CTYPE/TZ のみ**に制限し、認証系 env（OPENAI_API_KEY 等）を落とす ② `run_environment()`（isolation.py:77-89）が HOME/CODEX_HOME を使い捨て空ディレクトリに向け、`~/.codex` のログイン状態は参照されない ③ `execute_process()`（subprocess.py:34）が `env=dict(env)` で **os.environ をマージしない**。→ 状態 A の `codex exec` は「未ログインの空 CODEX_HOME」で起動され、CLI 経路に認証手段が無い。isolation.py:3-4 の docstring（「Live CLI authentication may therefore be unavailable unless the caller explicitly supplies a supported auth environment」）がこの設計を明言している。**止まる位置は codex exec の認証エラー（stderr）と静的に確定**。つまり状態 A の `--execute` は「コードは完結しているが、認証の受け渡し設計が未実装」であり、そのままでは誰の環境でも動かない
  - ②の補足（sandbox）: macOS では nested sandbox-exec が作者環境で失敗（README Known Limitations 6）。ただし認証が先に切れるため、sandbox 問題は認証解決後に顕在化する順序
- **状態 B: ローカル working tree（未コミット・公開されていない）**: `auth.py`（`CodexAuthBoundary`）、`managed_runtime.py`、`linux_runtime.py`、`guest_transport.py`、`guest_worker.py` 等を追加。fail-closed 設計:
  - `auth.py:122-124` `require_execution_ready()` が常に `BoundaryUnavailableError("external runtime/proxy execution boundary is not implemented")` を投げる。
  - `runner.py validate_configuration()` が boundary 無しの実行を拒否（`BoundaryConfigurationError`）。

### 4.2 詰まりどころの列挙（コード位置つき）

| 箇所 | 状態A（公開版） | 状態B（working tree） |
|---|---|---|
| (a) 認証の渡し方 | **届かない（静的に確定）**: `allowed_environment()` が env を PATH/LANG 系のみに制限（cli_workflows.py:36-39）+ `run_environment()` が HOME/CODEX_HOME を空 dir 化（isolation.py:77-89）+ `execute_process()` が os.environ 非マージ（subprocess.py:34）。ホストログインも API キー env も子プロセスに届かない | guest 路線では ChatGPT 認証をゲスト内 `/control/auth` に人間が作る前提（docs/LINUX_GUEST_RUNTIME.md:19-21）。canonical README.md:63-67「--guest-runtime is the only supported live boundary … rather than using host authentication」どおり |
| (b) サンドボックスは必須か | Codex CLI 自前の `--sandbox workspace-write` のみで必須層は無い。ただし macOS の nested sandbox-exec は作者環境で失敗（README Known Limitations 6） | **Linux guest VM（ARM64, network 0, vsock 1）が必須**（managed_runtime.py RuntimeLaunchPlan.validate、linux_runtime.py LinuxVMConfig.validate） |
| (c) Retryloom コードで完結するか | runner 呼び出しは完結。ただし**認証の受け渡しが未設計**（上記 (a)）で、これを埋める変更は Gate 14 と衝突する。残る環境要件は case/lesson 整備 | **完結しない**: ① VM launcher・guest.raw/kernel.Image/seed.iso（リポジトリ外、SHA-256 固定。linux_runtime.py:84-94）② owner-only Ed25519 トラスト鍵と署名済み descriptor ③ ゲスト内 ChatGPT ログイン（人手）④ ライブ承認手順 |
| (d) Claude live runner | **存在しない**。origin/main cli_workflows.py:238「only CodexRunner is supported; Claude replay is unavailable」 | 同左（working tree cli_workflows.py:281） |
| (e) 実行対象の固定 | preflight が絶対一致リポジトリルート・完全 40/64 桁 commit OID・local 存在コミット・promisor/partial clone 拒否（cli_workflows.py:255-278 側）+ **lesson scope の repository が DB に凍結済み**（上の preflight 実測）。履歴が無い他人のリポジトリでは base_commit 指定自体が難しい | 同左 |

### 4.3 (a)(b)(c) の切り分け結論

- **ホスト路線（状態 A、他人が今 clone するもの）**: runner 呼び出しのコードは完結しているが、**認証が子プロセスに届く経路が静的に存在しない**（§4.1 実測コード経路）。env allowlist への認証キー追加は Gate 14（Privacy Safe）と isolation 設計思想（isolation.py:1「no host configuration or credentials are copied」）に抵触するため、**認証方式の設計判断が未解決**。よって状態 A の `--execute` は「そのままでは誰の環境でも動かない」が現状の正しい記述。
- **guest 路線（状態 B）**: canonical の指定路線（spec-archive retryloom/canonical/README.md:63-67、DECISIONS.md 2026-10-24 で controller=MacBook ホスト・guest=隔離 Linux VM を確定済み）。Retryloom 側コードだけでは完結せず、VM ランナー・鍵・ゲストログイン・承認という**利用者（ここでは作者）の手作業が必須**。他人が使うにはさらに配布物（VM イメージ配布方針、鍵運用）が必要で、v0.1 のスコープを超える。

## 5. 配布の状態（README 記述と実態の食い違い）

実測: `git ls-remote origin HEAD` → 公開 main = `adc2f16`、`curl api.github.com` → `pushed_at 2026-10-09T03:45:42Z`、**GitHub Actions は adc2f16 で success**（2026-10-09T03:45:44Z、実測）。rename は commit・push・remote CI 済み。

| # | 食い違い・問題 | 実態 |
|---|---|---|
| 1 | **README/FOLLOW_UP の「rename は未 push・remote CI 未」記述が古い** | 実測で push 済み・CI success（上記）。README「awaits commit, public repository rename and push approval」、FOLLOW_UP COMMIT-1 / CI-1 は obsolete。docs/LINUX_GUEST_RUNTIME.md・RUNTIME_TRUST.md と guest runtime モジュール群は**まだ push されていない**（65 ファイルが uncommitted/untracked） |
| 2 | **公開版と working tree の機能差が大きい** | 公開版に auth.py / guest_*.py / linux_runtime.py は存在しない（`git ls-tree origin/main src/retryloom/replay/` 実測）。他人が clone して得られるのは「最小 Codex ランナー版」。README（working tree 版）は guest-runtime オプションを説明しているが、clone した環境ではそのオプションが存在しない（§4.1 実測） |
| 3 | **リポジトリ内の不用杂物** | `-.png`(379KB), `a.o`, `:-`, `.claude/`, `.omp/`, `tasks/`, `reports/`, `tools/omp-agent-org-offline/`（凍結プロジェクト）が working tree に混在。clone 直後の見た目・sdist 除外設定（pyproject.toml）では除外されるが、git 履歴には乗る |
| 4 | インストール手順 | README どおり clone 直後の `uv run retryloom --help` は動く（新規 clone で実測、§4.1）。Python 3.12+ / Git / macOS or Linux の要件記述も pyproject（requires-python >=3.12）と整合。ただし **pytest は `--extra dev` が要る**（`uv sync --locked` だけでは "No module named pytest"、README「uv run pytest」は dev extras 未記載）。PyPI 等の公開は無く、clone→uv 前提で破綻はない |
| 5 | scan の初見挙動 | §2 のとおり、rejected は「parse 失敗」ではなく「取り込み先リポジトリがローカルに現存しない」件数。README にこの説明が無い（改善候補） |
| 6 | **replay の学習コスト** | §4.1 の preflight 実測どおり、他人は「自分の実セッション → scan → learn → case 作成」を自分で通さないと replay に到達できない。フィクスチャ DB を借りる道は凍結検証で塞がれている。この前提を README が利用者視点で書いていない（改善候補） |

## 6. アダプタ拡張の調査

### 6.1 既存アダプタの構造（新規アダプタに必要な部品）

- 契約: `adapters/base.py` の `SessionAdapter` Protocol — **`discover() -> list[Path]`** と **`parse(path) -> Session`** の2メソッドのみ。
- 正規モデル（models.py）: `Session`（id, agent, agent_version, model, repository, base_commit, started_at, ended_at, task, result, token_input/output/total, tool_call_count, events[]）と `SessionEvent`（type, timestamp, command, exit_code, file_path, content, metadata{source_record}）。`metadata["source_record"]` に原レコードを保持する規約。
- イベント型の使われ方（analysis 層が依存する型）: `user_message`, `agent_message`, `tool_call`, `tool_result`, `file_edit`, `token_count`（codex.py 参照）。exit_code は tool_result から。
- 新規アダプタで触る既存コード:
  - `main.py:63-69` — `agent not in {"codex","claude"}` の gate と Adapter 分岐に新名前を追加。
  - `config/models.py:7` `default_agent`（apply の target 既定も codex/claude 前提。main.py:253）。
  - テスト: `tests/test_codex.py` / `tests/test_claude.py` と同型のフィクスチャテスト。
- 学習パイプライン（failure detection / correction 抽出）がイベント型に依存するため、**アダプタは「パースできる」だけでなく上記イベント型を正しく出せる必要がある**。

### 6.2 omp のセッション構造（この Mac で実測。本文は読んでいない）

場所: `~/.omp/agent/sessions/<cwd を - と -- に置換したディレクトリ>/<ISO時刻>_<uuid7>.jsonl`（サブディレクトリに `__advisor.*.jsonl` 等の派生記録）。約 9,000 ファイル（.jsonl 約 3,100）。

メイン JSONL の構造（キーと型のみ確認。version 3）:

| record `type` | キー | 備考 |
|---|---|---|
| `session` | version, id, timestamp, cwd | リポジトリ= cwd、開始時刻。**git commit は記録されていない**（確認した全 session レコードに無し → base_commit は取得不可、推測ではなく観測） |
| `message` | id, parentId, timestamp, message | `message.role` = user / assistant / **toolResult**。assistant は `model` + `usage{input,output,cacheRead,cacheWrite,totalTokens,cost}` を持つ |
| `message.content[]` | type: text / thinking / **toolCall** | toolCall = {type, id, name, arguments} |
| toolResult メッセージ | role, toolCallId, toolName, content, isError, details, timestamp | **exit code は直接持たない**（isError のみ） |
| `model_usage` | timestamp, provider, model, api, usage, duration, stopReason, purpose | 用途別（title 等の副仕事含む）の使用量。メッセージ側 usage と二重管理なので集計注意 |
| `custom` | customType, data | `tool_execution_start`（177件/1セッション）, `session_exit`, `system-prompt-digest` 等の補助イベント |
| その他 | title, model_change, compaction, thinking_level_change, custom_message | |

写像の見込み: user→`user_message`、assistant text→`agent_message`、toolCall→`tool_call`（command は arguments から）、toolResult→`tool_result`（exit_code は原則 None、isError は metadata へ）、usage→token_input/output。**omp アダプタは既存2つと同型で作れる**。制約: repository cwd は書き込み時点のもの、**base_commit 無し**（session レコードに git commit 列は無い、実測）→ learn の failure→replay 鎖のうち replay 側の base_commit は別途ユーザー指定が必要。bash ツールのコマンド文字列は `custom/tool_execution_start` の `data.args.command` から取れる（キー経路のみ実測）。一次資料は omp 同梱の型定義（@oh-my-pi/pi-coding-agent の session-manager 型: id/parentId の木 + leaf pointer）で、本診断の jq 結果と整合。

### 6.3 Hermes のセッション形式（確定できた。DB は開かずソースで確定）

- **形式は確定**: Hermes はファイルではなく **SQLite（`~/.hermes/state.db`, WAL）が正本**。DDL は `~/.hermes/hermes-agent/hermes_state_common.py`（sessions: :382〜、messages: :449〜）で確認:
  - `sessions`: id, model, started_at/ended_at（**REAL epoch 秒**）, message_count, tool_call_count, input_tokens/output_tokens, **git_branch / git_repo_root**（:410-411）, estimated_cost_usd（:416）, **parent_session_id**（圧縮は parent チェーン）。
  - `messages`: session_id, role, content, tool_calls, tool_name, timestamp（REAL）, token_count, finish_reason, reasoning*。
  - **git HEAD（base commit）列は無い**（git_branch/git_repo_root はある）。→ Hermes でも omp と同様、**Session.base_commit=None 前提**でアダプタ設計する。
  - 実測（`file:...?mode=ro&immutable=1` のみで開いた）: sessions 76 / messages 719、FTS5（messages_fts）付き、parent_session_id 列あり（schema 実測）。
- 外部からの DB オープン注意: Hermes は foreign holder 検出と close 時 checkpoint 抑止を持つ（hermes_state.py）。**アダプタ実装時は `file:...?mode=ro&immutable=1` に限定**し、素で開かない。WAL 中の最新データは immutable 読みでは見えない点も計画に織り込む。
- トランスクリプト JSONL（`~/.hermes/sessions/<id>.jsonl`）は state.db が置き換わった時の退避先（hermes_state.py divert_session_transcript_jsonl）で、通常は空。
- 結論: **アダプタは「ディレクトリ走査+JSONLパース」ではなく SQLite リードになる**。`discover() -> list[Path]` と合わない → Protocol の小変更か、db を1ファイルとして discover し parse 内で全セッションを返す変形が必要。**形式確定: 可能**。

### 6.4 追加候補ハーネス

| 候補 | 根拠 | 形態 |
|---|---|---|
| **opencode** | この Mac に実在し、`~/.local/share/opencode/opencode.db` の `session` / `message` / `part` テーブル構造を実測。SQLite + message.data JSON。**Hermes と同じ SQLite 型**（JSONL「同型」ではない）で、Hermes アダプタ（Step 7）と実装を共用できる | SQLite |
| Gemini CLI / Cursor / Aider | この Mac に実データ無し、公式仕様も今回未調査。**根拠無しの列挙はしない（除外）** | — |

## 7. 「他人の環境で使える」までの段階計画

前提の順序主義: 本命（replay --execute 実走）は配布の前に証拠が要る。アダプタ拡張は本命と独立なので並行可。

| Step | 内容 | 担当 | 目安規模 |
|---|---|---|---|
| 1 | **working tree の整理と push 可否判断**（65 ファイル: guest runtime モジュール+docs+tests）。杂物（-.png, a.o, :-) 等）を除外してコミットする内容を確定。push はハルの承認制 | AI が提案・差分整理、ハルが承認と push | AI 1-2h |
| 2 | **古い記述の同期**: README / docs/FOLLOW_UP.md の「rename 未 push・COMMIT-1」を現状（push 済み）に更新。RELEASE_GATE の CI 参照も確認 | AI | 1h |
| 3 | **認証方式の設計判断（Step 3 の前提）**: 状態 A（公開版）は env allowlist が認証を落とすため `--execute` が認証エラーで止まる（§4.1 実測コード経路）。①env allowlist に認証キーを追加（ホスト認証 → Gate 14 と canonical 設計思想と衝突）②guest 路線を完成させる（canonical 指定だが VM/鍵/ログインの人手作業が必須）③認証なし dry-run モードの新設、の択一。**canonical（--guest-runtime のみが supported live boundary）からの転換ならハル決定 + DECISIONS.md 追記が要る** | ハル決定、AI が選択肢比較を準備 | AI 1h + 決定 |
| 4 | **live smoke（LIVE-1）**: Step 3 の決定に条件付け。①なら allowlist 変更+テスト後、公開版 runner の `--execute` を nested sandbox 制約の無い環境で 1 回実走。②なら guest 配布可否の準備（VM イメージ配布方針・鍵運用）に移る。事前承認が必要（ハルの手） | **ハル**（環境準備・承認）+ AI が手順書作成 | ハル 30分〜、AI 2h |
| 5 | **実証ケースの構築（EVIDENCE-1 → Gates 1-4, 9）**: 小さな実リポジトリで実 failure→correction→learn→replay を 1 本通す。docs/FOLLOW_UP.md の手順書がそのまま使える。プロバイダ課金が発生するためハル承認制 | ハル（実行承認・課金）+ AI（ケース設計・計測支援） | 数時間〜1日（3+3 ラン、timeout 1800s を見込むと実時間が支配） |
| 6 | **omp アダプタ**: `OmpAdapter`（discover: sessions ルート走査、parse: 上記 6.2 の写像）+ scan の agent 追加 + フィクスチャテスト。**base_commit=None 前提**（session レコードに git commit 無し、実測）→ learn までに限定するか、replay 用 base_commit をユーザー指定にするかを README に明記 | AI で完結可能 | 半日（テスト込み） |
| 7 | **Hermes アダプタ**: SQLite 読み取り型（`mode=ro&immutable=1` 限定）。**base_commit=None 前提**（git_branch/git_repo_root 列はあるが HEAD commit 列は無い、hermes_state_common.py 実測）。SessionAdapter Protocol の小変更（または db パスを受け取る変形）+ フィクスチャ（sqlite を tests/fixtures に作成） | AI で完結可能（注意: Protocol 変更は codex/claude 両アダプタに波及） | 1日 |
| 8 | **opencode アダプタ**（任意）: 6.4 の構造で Hermes と同型 | AI | 半日 |
| 9 | **README の配布手順改善**: scan の rejected の意味、learn→replay に必要なもの（base_commit つきリポジトリ、required checks）を利用者視点で追記 | AI | 2h |

依存関係: 3 が 4/5 の前提（canonical 転換の可否はハル決定事項）。3→4→5 が Release Gate の「実ケース証拠なし」5 項目を直接埋める。6-8 は独立。2 は 1 に従属。

## 8. 未解決・正直な補記

- `replay --execute` の実走は今回**一度も実行していない**（禁止事項）。公開版の `--execute` が**認証エラーで止まることはコード経路から静的に確定**（§4.1: allowed_environment の env 制限 + 空 CODEX_HOME + os.environ 非マージ）。「止まる位置」は確定しているが、実際のエラーメッセージと sandbox 層の挙動は実走まで未確認。
- learn パイプライン（failure 抽出）が omp/Hermes のイベント型で実用精度になるかは実データでの検証が未着手。
- Hermes immutable 読み取りでは WAL 中の未 checkpoint データが見えない（§6.3）。アダプタ実装時に最新性の扱いを決める必要がある。
- scratch は `/tmp/retryloom-diag-20261201/` に残置: demo（scan 実測用）、clone（adc2f16、pytest 443 実測）、base-repo（フィクスチャ base 08f8f4c9 復元済み、preflight 実測用）、fixture.db、case-fixed.json。
- 本文転記方針: 実セッション由来の文字列（プロンプト・返信本文等）は一切転記していない。構造（キー・イベント型・時刻・モデル名・件数）のみ記載。
