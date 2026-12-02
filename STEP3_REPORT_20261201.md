# Step 3 実装報告: `replay --execute` のホスト認証（env allowlist）

日付: 2026-12-01
決定: 所有者が 2026-12-01 に選択肢①（env allowlist に認証キーを追加するホスト認証）を確定。
根拠: `USABILITY_DIAGNOSIS_20261201.md` §4.1 / §7 Step 3。
実走: **今回も `replay --execute` の実走は一度も行っていない**（禁止事項どおり）。

## 変更ファイルと内容

### 1. `src/retryloom/replay/auth.py`
- `HOST_AUTH_ENV_KEYS = ("OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN")` を追加。名前の allowlist はコード固定。
- `AUTH_ENVIRONMENT_MARKER = "RETRYLOOM_AUTH_ENVIRONMENT_JSON"` を追加。呼び出し側が「どの allowlist 名を選んだか」だけを JSON 配列で伝えるマーカー。値は含まない。
- `approved_execution_environment()` を変更: マーカーがある場合のみ、allowlist 名に一致し値が非空文字列の変数を子プロセス env へコピー。マーカー自身は戻り値から必ず削除（子に届かない）。マーカーが無ければ従来どおり認証系 env は一切渡らない（fail-closed 変化なし）。
- docstring を 2026-12-01 決定に合わせ更新。

### 2. `src/retryloom/replay/isolation.py`
- `baseline_environment()` を変更: マーカーが選んだ allowlist 名のみ env から落とさない。マーカーが無ければ従来どおり（認証系 env はここで落ちる）。
- `run_environment()` を変更: マーカーを検証し、選択名の値が揃っていれば子ラン env に維持、揃っていなければマーカーごと削除（fail-closed）。
- docstring 更新。

### 3. `src/retryloom/replay/runner.py`
- `CodexRunner.__init__` に `host_auth_environment: bool = False` を追加（明示オプトイン）。
- runner `_execution_environment()`（runner.py:76-93）: host-auth 時はマーカー必須チェック → `approved_execution_environment` → caller env から PATH を転送（実行ファイル解決のため）。非 host-auth 時はマーカーを剥がしてから検証（従来動作）。
- `validate_configuration()` を変更: `host_auth_environment=True` かつ Linux guest boundary の組み合わせを拒否（guest は独自認証境界を持つため）。

### 4. `src/retryloom/cli_workflows.py`
- `host_auth_environment_marker()` を追加: このプロセスの `os.environ` から allowlist 名のうち値が存在するものの**名前だけ**を JSON で返す。値は読まない・返さない・シリアライズしない。
- `execute_replay()` に `host_auth_environment` 引数を追加: `--host-auth` 時にマーカーと選択変数を engine env へ流す。認証変数が1つも無い環境では明示エラー。

### 5. `src/retryloom/main.py`
- `replay` コマンドに `--host-auth` フラグを追加。
- `--host-auth` と `--guest-runtime` の同時使用を拒否。
- `execute_replay` へフラグを伝播。

### 6. `engine.py` / `subprocess.py` / `checks.py`
- `engine.py`: run metadata の `auth` 記述を host-auth 使用時に「host authentication environment selected by caller」へ切替（従来の "no host credentials copied" は host-auth 時には虚偽になるため。値は記録しない）。
- `subprocess.py` / `checks.py`: 変更なし。`subprocess.py` は既に `env=dict(env)` で明示 env のみを渡すため、`os.environ` 非マージの問題は上位で解消される（§4.1 ③の解消）。

### レビュー対応（advisor 指摘の反映）
- `validate_configuration` の boundary 必須条件は host-auth でも維持（boundary 無し + `--host-auth` は拒否される。ホスト認証は「どの変数が渡るか」の緩和であって、boundary 要件の緩和ではない）。これを固定するテスト `test_host_auth_runner_without_boundary_rejected` を追加。
- engine metadata の auth 記述を host-auth 時に実態どおりへ修正（上記）。
- **PATH 問題の解消**: `approved_execution_environment` は子 env をゼロから組み立てるため PATH を含まず、macOS の `execvp` フォールバック（`/bin:/usr/bin`）では `codex`（`/opt/homebrew/bin`）が解決できない。host-auth 時のみ `runner._execution_environment` が caller env（engine env、由来は `allowed_environment()` の PATH）から PATH を子に転送する。非 host-auth では従来どおり PATH は渡らない。テストでオプトイン時のみ PATH が渡ることを確認済み。

## 診断 §4.1 の3つの詰まりへの対応

| 詰まり | 対応 |
|---|---|
| ① `allowed_environment()` が認証 env を落とす | `execute_replay()` が `--host-auth` 時のみ allowlist 名+値を engine env へ追加。`allowed_environment()` 自体は変更せず（git 動作に影響しない） |
| ② `run_environment()` が CODEX_HOME を空ディレクトリ化 | **意図的に維持**。CODEX_HOME は使い捨てのまま。認証は env 変数で渡す方式のため `~/.codex` の参照は不要。`auth.json`（ChatGPT モードのトークン）は読まない。**API キー認証が前提**（`codex login --with-api-key` 相当） |
| ③ `execute_process()` が os.environ 非マージ | 変更不要。`execute_replay()` → engine → runner と値を明示 env で運ぶことで解消 |

## DECISIONS.md

`docs/DECISIONS.md` を新規作成（リポジトリに既存の DECISIONS.md は無いことを確認）。内容: 選択肢①の採用、canonical（`--guest-runtime` のみが supported live boundary）からの転換、理由（利用者本人の自分のマシンで `--execute` を使えるようにするため）、Gate 14 への影響（allowlist・redaction・非永続化による緩和、live ケースでの再評価が必要）、guest 路線との排他。archive 側 `~/試作品/spec-archive/retryloom/canonical/DECISIONS.md` は本リポジトリ外のため未更新（同期は別作業）。

## テスト

### 追加分: `tests/test_host_auth_environment.py`（14 件、全てダミー値のみ）
- `SYNTHETIC_DUMMY_CREDENTIAL_NOT_A_REAL_SECRET` という合成値のみ使用。実在の認証情報の値・`~/.codex/auth.json` の内容は読んでいない・書いていない・ログに出していない。
- カバー: オプトイン時のみダミー値が子 env に渡る（実サブプロセスで `os.environ` を観測して検証）、非オプトインでは渡らない、allowlist 外はオプトインでも渡らない、allowlist 名はコード固定、マーカー不正（未知の名前・重複・値欠落）で fail-closed、オプトインにマーカーが無ければ fail-closed、マーカー自身は子に届かない、runner メタデータ/repr にダミー値が現れない、CLI マーカー生成は名前だけを記録（`monkeypatch` で env を隔離）、boundary 無し + host-auth の拒否（`validate_configuration` は host-auth を許可しない）。

### 全体
- 診断時点の基準: 公開版 443 件 / 作業ツリー 902 件（全 pass）。
- 今回の作業ツリー全体: **927 passed / 0 failed**（`uv run pytest tests/ -q`、約 140 秒、3 回連続で同結果）。内訳は既存 913 件 + 今回追加 14 件。
- 既存 902 → 913 の差 (+11) の出所は特定していない。診断後に guest runtime 一式のテスト追加など未コミット差分があるため、その影響が最も疑わしいが、コミット単位での裏付けは取っていない（コミット禁止のため）。公開版 443 は別ツリーの数値であり本実行とは比較しない。
- 重点既存ファイルも個別確認済み: `test_codex_boundary_integration.py` + `test_codex_boundary.py` 96 passed、`test_phase6.py` + `test_release_cli.py` 87 passed（`--execute` の fail-closed 系・guest 統合系を含む）。

## 検証

- 検証: `uv run pytest tests/ -q` → 927 passed / 0 failed（約 140 秒、3 回実行して同結果）。途中 1 回のみ `test_phase6.py` のタイムアウト系テスト（`test_nested_process_group_timeout_preserves_logs` 等、stdout を観測するフレーキー構造）が 1 件落ちたが、単独再実行・全体再実行ともに pass し、本変更と無関係の既知の非決定性と判断（stash した診断前ツリーでも pass を確認済み）。
- 検証: `uv run pytest tests/test_host_auth_environment.py -q` → 14 passed（新規、ダミー値のみ）。
- 検証: `uv run python -c "import retryloom.replay.runner, retryloom.replay.auth, retryloom.cli_workflows"` → 成功。
- 非検証（未実施・禁止事項）: `replay --execute` 実走、プロバイダ接続、実認証情報を用いる一切の操作。

## Step 4（live smoke / LIVE-1）に進むための前提条件

1. **所有者の明示承認**（診断 §7 Step 4 のとおり、ハルの手）。
2. **API キー認証の確認**: 本方式は `OPENAI_API_KEY` 系 env 認証が前提。現在の `~/.codex/auth.json` は `auth_mode: chatgpt`（診断時観測はしないが、env 認証が有効かは `codex login --with-api-key` か env の設定状態で事前確認が必要）。ChatGPT モードのトークンは env allowlist 経路では渡らない。
3. **nested sandbox の制約確認**: 診断 §4.1 ②補足どおり、macOS では `codex exec --sandbox workspace-write` の nested sandbox-exec が失敗した実績がある。認証解決後はこの層が顕在化する可能性があるため、sandbox 制約の無い環境（または README Known Limitations 6 の回避策）での実走が望ましい。
4. **case / lesson の整備**: preflight は凍結済み DB の lesson scope と実 clone パスの一致を要求する（診断 §4.1 preflight 実測）。実走には repository 一致の lesson を持つ case が必要。
5. **コマンド**: `uv run retryloom replay --repository <root> --case <case.json> --execute --host-auth`（`--guest-runtime` 系オプションとは併用不可）。

## 正直な補記

- `--host-auth` 無しの挙動は従来と完全に同一のはずだが、`baseline_environment` の実装を書き換えたため、マーカー変数名そのもの（`RETRYLOOM_AUTH_ENVIRONMENT_JSON`）がホスト環境に存在する極端なケースでの挙動は新規テストでしか確認していない。テスト上は fail-closed を確認済み。
- Engine の `tool_env_keys`（run metadata の `tool_environment_keys`）は子ラン env の全キーを記録するため、`--host-auth` 使用時は認証変数の**名前**が ReplayRun metadata に残る。値は残らない（テストで確認済み）。この点は Gate 14 再評価時の論点として DECISIONS.md に記載の redaction と併せて扱うべき。
- archive（`spec-archive/`）の canonical 側ドキュメントは今回の決定をまだ反映していない。canonical の「--guest-runtime のみ」記述と現在のコードは一時的に食い違う状態であり、archive 同期は別タスクとする。
