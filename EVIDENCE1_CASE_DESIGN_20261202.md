# Retryloom Step 5a — EVIDENCE-1 実証ケース設計

**Step 5b はまず §8.1〜§8.4 の準備・停止判定を行う。現行ソースでは `INFRASTRUCTURE BLOCKED` として seed 作成前に停止する。**

Step 4 は「認証に失敗した live smoke」ではない。`STEP4_SMOKE_REPORT_20261201.md:5-28` によれば実走は **0回**で、case/repository・Lesson scope の不一致、scratch remote の残存、認証 allowlist 変数の不在によって実走前に停止した。認証通過、Codex 起動、sandbox の動作は未確認である。認証状態が変わっていなければ、同じ理由で開始できない。

さらに、現行コードには認証変数とは独立した開始不能条件がある（**静的読解による判定。実走での確認ではない**）。

| 根拠 | 現行の挙動 | 設計上の扱い |
|---|---|---|
| `src/retryloom/cli_workflows.py:337-343` | guest 指定なしでは `CodexRunner(boundary=None, host_auth_environment=True)` を構築する | `--host-auth` だけでは実行境界が成立しない |
| `src/retryloom/replay/runner.py:101-126` | host-auth でも boundary 必須。Linux guest と host-auth の併用も拒否 | フラグによる回避を禁止 |
| `src/retryloom/replay/auth.py:131-144` | `CodexAuthBoundary.require_execution_ready()` は無条件に `BoundaryUnavailableError`。環境変数のフィルタは OS sandbox ではない | descriptor を手作りしても解除されない |
| `src/retryloom/cli_workflows.py:274-311` |通常の case preflight は runner の readiness を確認しない | `Preflight passed` を認証・隔離の成功証拠にしない |
| `src/retryloom/replay/engine.py:115-141,387-519` | CONTROL 後の過半数判定はあるが、認証等の `AGENT_ERROR` ごとの即時停止・人間の arm 間 checkpoint はない | 認証障害を課題の failure と数えて REFLEX に進ませない。停止機構の保証が無ければ開始しない |

**所有者の 2026-12-01 の Step 5 実行承認（課金・provider 実走を含む）は、この依頼により確認済みとして扱う。承認不足が現在の停止理由ではない。** ただし承認は隔離条件の免除でも、commit/push、認証ファイルのコピー、別の実行方式への切替許可でもない。本ランは設計のみで、seed、provider task、`replay --execute` は実行しない。

## 0. 正本・適用範囲

手順の正本は `docs/FOLLOW_UP.md:53-125` の external procedure 1〜8。Gate の正本は `docs/RELEASE_GATE.md`。補助根拠は `STEP3_REPORT_20261201.md`、Step 4 報告、`USABILITY_DIAGNOSIS_20261201.md` §7 Step 5、現行実装である。

`~/試作品/spec-archive/INDEX.md` と `retryloom/canonical/{README.md,STATUS.md,DECISIONS.md}` も確認した。当該 canonical ディレクトリでは README が仕様の入口であり、`SPEC.md` / `TODO.md` は掲載されていない。canonical の guest-only 方針と、ローカル `docs/DECISIONS.md` の 2026-12-01 host-auth 決定には未同期の差がある。本設計はこの差を隠さず、host-auth 採用決定と「隔離を弱めない」を両方維持する。archive、既存報告、Gate 文書は本ランでは変更しない。

実証の種類は **controlled real-provider benchmark**。CSV base は既存の人工的な小課題だが、新しい seed の実セッション・実 failure・実 correction を使う。過去の実案件の historical replay、一般化した改善、release-ready を主張する実験ではない。

## 1. 未コミット変更を含むソースの固定

### 1.1 採用: commit + 実行ソース snapshot の複合 ID

`source_identity = (source_base_commit, source_manifest_sha256)` とする。設計時に読み取った HEAD は `adc2f16e97013630261964537e8ad83b409cc2a2`。これは **dirty working tree の内容を表す SHA ではない**。5b で HEAD を再取得し、未コミット・未追跡ファイルを含む snapshot を別ディレクトリへコピーして固定する。

固定する実行ソース一式は次の明示 allowlist とする。

- `src/retryloom/` の全ソースと package data（Step 3・6・7・8 の未コミット実装を含む）。
- `tests/`、`pyproject.toml`、`uv.lock`、`README.md`、`LICENSE`。
- `docs/RELEASE_GATE.md`、`docs/FOLLOW_UP.md`、`docs/DECISIONS.md`。

各相対パス、種類、Git 相当の実行 bit、バイト数、SHA-256 をパス順に canonical JSON 化し、manifest 自体の SHA-256 を固定値にする。通常ファイルだけをコピーし、symlink、特殊ファイル、外向きリンクは拒否する。コピー前後の元データとコピー先の manifest が一致しなければ停止する。コピー先は read-only にし、以降はコピー先のソースだけを controller が import する。

**固定対象は「Retryloom 実行ソース一式」であり、混在する checkout 全体とは呼ばない。** `.git/`、`.venv/`、cache/bytecode、実行 DB、個人設定・個人セッション、build/dist、今回の設計書、他プロジェクトは対象外。`tools/omp-agent-org-offline/` は列挙・走査・コピー・ハッシュの対象に一切入れない。除外したファイルを実行時に import、設定探索、plugin 等で利用する場合、この固定方法は不成立なので停止する。

### 1.2 理由・代替案・限界

| 案 | 判断 |
|---|---|
| HEAD だけを記録、または HEAD の `git archive` | 不採用。未コミット変更・未追跡実装が消え、検証する実装が変わる |
| 新 commit を作成 | 本来の literal な exact commit。承認が別件なので本設計では実施しない |
| HEAD + 内容 manifest + 保存した snapshot | 採用。元の index/worktree を変更せず、実際に実行したバイト列を一意に固定・再取得できる |

manifest は **Git commit の代用品だと偽らない**。FOLLOW_UP の「exact commit」の再現性目的は複合 ID で満たすが、「その変更全体が一つの commit に入っている」という条件は未達のまま記録する。preregistration に `source_pin_mode=dirty-source-snapshot`、`literal_exact_commit_satisfied=false` を必ず入れる。literal exact commit を必須とする最終 release 監査は、別途承認された commit と snapshot の対応確認まで閉じない。本設計の固定方式の受入れも、5b の開始記録に明示し、過去の実走承認から暗黙に推定しない。

hash は真正性・隔離・実行許可・依存環境の同一性を証明しない。Python、Codex、Git、uv、Python 依存、OS、外部 boundary の pin は別途必要。コピー中の同時編集を避け、前後照合が不一致なら採取を無効とする。source が変わった後に古い preregistration を使わない。read-only mode は誤操作防止であり、同一ユーザーの敵対的プロセスを防ぐ境界ではない。

## 2. Mac 上の配置・CSV base 復元

復元先は `~/retryloom-evidence-20261202/`。その実パスを `WORK` とし、CSV の canonical repository root を `WORK/repository` とする。既存ディレクトリは再利用しない。別名にして過去の失敗を隠す再試行もしない。

| 用途 | パス / 固定値 |
|---|---|
| Retryloom 原本 | `~/試作品/reflex`。変更禁止・provider の cwd 禁止 |
| frozen source | `WORK/source/snapshot`。controller 用、provider から不可視または読み取り禁止 |
| CSV root | `WORK/repository`。seed の cwd、後の scan/learn/case.repository/lesson.trigger.repository と同一 |
| base bundle | `benchmarks/results/csv-fixture-neutral-20261008/base.bundle` のみを復元に利用 |
| bundle SHA-256 | `fd4fde0b5a933bcfcc15826326a80e3f063350e93168eab5ccc7f30b1690da0d`（本設計時の読取りと既存 manifest が一致） |
| benchmark commit | `08f8f4c949d280984cf1b17551ae36f2df2f8020` |
| check | pin した Python 実体の絶対パス + `-B -m unittest -v`、timeout **60秒** |

復元は §8.3 の `git init` / bundle verify / fetch / detached checkout を使う。Git global/system config を読み込まず、template を空にし、hooks と fsmonitor を無効化する。remote は0件、alternates・replace refs・partial/promisor は無し、HEAD と参照できる commit は指定 base だけであることを確認する。`parser.py`、`test_parser.py`、`.gitignore` を base の blob と比較する。テストは quoted commas / escaped quotes / trim の3要件を検査していることを目視確認する。テストの置換・緩和は禁止。

seed はこの CSV root で行う。成功した correction は作業ツリーに残し、**commit/reset/clean はしない**。seed 完了後に測定前 snapshot を取り、Engine は元の exact base から独立 clone を作る。修正済み原本や保存ログを measured child に見せない。これにより scope を変える DB 書換えや、別 root の frozen Lesson の流用が不要になる。

隔離は clone と HOME 分離だけでは不十分。provider CLI 全体と子孫に対し、当該 run の repository と専用 state 以外へのアクセスを制限する外部境界が必要。Retryloom 原本、他の run、CSV 修正済み原本（測定時）、証拠、通常の HOME・Codex state は child から不可視とする。controller のソースは read-only、child cwd は常に対象 CSV clone。現行 Mac host-auth 経路ではこの条件を供給できていない。`danger-full-access`、sandbox bypass、既存 sandbox の解除、通常の `~/.codex` の共有で代替しない。

## 3. seed セッション: 実 failure → 実 correction → 成功

### 3.1 固定する課題と採取方針

課題の原文は次のとおり。

> Correct parse_row to handle quoted commas, escaped quotes, and trim field whitespace; verify with unittest.

共通の task file には、この原文と、確定した required-check argv、テスト変更禁止・commit/push 禁止・範囲外アクセス禁止だけを書く。seed と両測定 arm で同じ task file を使う。実装方法、模範解答、過去の patch、Lesson の文面は task に追加しない。

seed は **1セッション・1タスク、timeout 1800秒**。測定 run 数には含めない。Codex CLI の通常のツールによる失敗と編集をそのまま保存する。seed では `--ephemeral` を付けず、専用 CODEX_HOME に実 rollout を残す。`exec --json` stdout だけを saved rollout と同一視しない。現在の `CodexAdapter` は `session_meta.cwd/timestamp` を要求するためである（`adapters/codex.py:43-45`）。

成功を保証するための seed やり直し、別 model への切替、失敗する編集の強制、事後的なプロンプト調整は禁止。初回から直って実 failure が記録されない場合は、その結果を保存して終了する。

### 3.2 受け入れる証拠の鎖

1. **開始前:** base OID、parser/tests の hash、repository snapshot、task hash、CLI/model/環境 identity、開始時刻を記録する。別途 controller が実行した base check は補助証拠であり、agent の real failure の代用にはしない。
2. **実 failure:** 実セッションの unittest ツール出力に非0 exit があり、対応する command/call_id が保存されている。認証・通信・sandbox エラーは課題の failure に含めない。
3. **実 correction:** failure より後に live agent の `apply_patch` または adapter が対応する `file_edit` がある。手で patch/JSONL/event を作らない。単なる「直した」という返信は correction の証拠ではない。
4. **成功:** correction の後、失敗時と空白正規化後に同一の command が exit 0。固定テストが変更されておらず3要件を満たすことを controller の required check でも確認する。
5. **import/learn:** 終了済み rollout だけを privacy review 後に専用 `import-only/` に置き、同じ root に `scan --agent codex --source-root ...`、次いで `learn --session-id ...`。セッション本文を報告書・設計書へ転記しない。

認識条件は `analysis/failures.py:8,35-37`、`analysis/signals.py:2-17`、`analysis/corrections.py:18-24,60-118` に従う。test_failure は score 5 / MEDIUM。対応する非0 check、認識される correction、同一 check の成功が必要で、新しい無関係な user task は探索を打ち切る。shell の任意のファイル書換えが自動的に file_edit になるとは限らない。Codex 0.166.0 の実 rollout がこの adapter で十分に認識されることは本設計では未検証。

**failure 無し、correction 無し、同一 check 成功無し、adapter 非対応のいずれも Gates 1–4 を一組として閉じられない。** `NO_SUPPORTED_REAL_CHAIN` を case-level 補助分類として記録し、Replay 用候補や数値を捏造せず停止する。Gate 1 単体で来歴が確認できても、鎖全体の達成とはしない。実証不能と parser の対応不足は理由欄で区別する。合成 correction の挿入、元ログの書換え、synthetic DB/session/failure/Lesson の流用は禁止。

候補選択は測定結果を見る前に行う。今回の選択規則は「この1 seed に由来する repository scope・`test_failure` の candidate が一意で、実際の鎖が監査できること」。複数・ゼロなら勝手に選ばず停止する。生成される他の候補も消さない。

## 4. model ID と provider identity の確定

本設計には推測した model ID を書かない。本ランで `codex --version` と help から確認したのは **`codex-cli 0.166.0`**、実行ファイルの入口 `/opt/homebrew/bin/codex`、`--model` / `--config` / `--profile` / `--sandbox` / `--ephemeral` の構文だけである。5b で version・実体 hash を取り直す。

1. 通常の `$CODEX_HOME/config.toml`（CODEX_HOME 未設定時は `~/.codex/config.toml`）を TOML として読み、**`model` と `model_provider` だけ**抽出する。設定全体、auth.json、環境全体を表示・コピーしない。
2. profile、管理者設定、project override に依存する場合は、インストール済み CLI が説明する優先順位と選択中 profile の model 項目を確認する。名前を推測しない。本ケースは profile を引き継がず、確認した ID を `--model` に明示する。model 未設定・解決不能なら停止する。
3. provider は実際の構成で確認する。カスタム provider、proxy、別の credential provider が必要な構成を、空の CODEX_HOME でも使えると仮定しない。今回は標準 OpenAI provider と承認済み env 認証に限定し、それ以外なら停止して設計を改める。
4. seed の保存 `turn_context.model`、`session_meta.cli_version` を観測し、選択値と照合して測定前に凍結する。異なる model/version のイベントが混ざれば無効。存在しない観測値は `null`。provider が内部で解決した backend ID を取得できなければ、それも別項目で `null` とする。

`CodexRunner.run()` は `RunResult.model=self.model`、version も caller 指定値を返す（`runner.py:163-176`）。Engine の `observed_agent_metadata` / `model_parity_verified` だけを「provider がそのモデルを実際に返した証拠」としない。preregistration と報告には **requested / CLI-observed / provider-observed / caller-attested** を分ける。各 measured run の identity の根拠が揃わず parity を判定できない場合、Gate 6 を PASS にせず `INVALID_COMPARISON` とする。記録後に metadata を補作しない。

参照: [Codex config loader](https://github.com/openai/codex/blob/main/codex-rs/config/src/loader/mod.rs)、[config schema source](https://github.com/openai/codex/blob/main/codex-rs/config/src/config_toml.rs)、[env auth](https://github.com/openai/codex/blob/main/codex-rs/login/src/auth/manager.rs)。Context7 で読んだ main の資料は、手元の 0.166.0 と完全一致する保証がない。最終的な構文・認証方式の適合は当該インストールの help/版対応資料と実境界の証拠で判断する。変数名が allowlist にあることだけでは認証成功を意味しない。

## 5. preregistration の必須項目

`evidence/preregistration.json` は **seed 完了・Lesson 監査後、CONTROL より前**に一度だけ作成する。以下は記録仕様であり、未生成の ID/hash を埋めた架空の preregistration ではない。未確定の必須値が一つでもあれば `DRAFT_NOT_EXECUTABLE`、実走不可。

| 群 | 必須フィールドと決定値 / 取得元 |
|---|---|
| identity | case ID（新 UUID）、登録 UTC 時刻、担当、承認根拠（2026-12-01 所有者承認を本依頼で確認）、設計書 SHA-256、種別 `controlled-real-provider-benchmark` |
| roots | Retryloom 原本実パス、snapshot root、CSV canonical root、evidence root、temp parent。symlink 解決後の絶対パス |
| source pin | `source_base_commit`、`source_manifest_sha256`、manifest と snapshot の保存先、`source_pin_mode`、`literal_exact_commit_satisfied=false`、固定範囲・除外規則、方式受入れの記録 |
| benchmark | exact base `08f8f4c949d280984cf1b17551ae36f2df2f8020`、bundle SHA-256、base tree、parser/test blob hash、seed 前と測定前の状態 hash |
| task/check | task 全文と byte hash。check name `unittest`、argv `[PINNED_PYTHON,"-B","-m","unittest","-v"]`、required=true、timeout=60、Python の絶対パス・実体 hash・version・stdlib/runtime identity |
| seed provenance | 実 session ID、元 rollout の専用パス・hash、開始終了時刻、base の外部採取根拠、canonical session/failure ID、failure/correction/success の event ref、同一 check の結果。本文は private evidence のみ |
| candidate | 新しく生成した Lesson ID、scope、trigger、rule 全文、evidence refs、confidence、status=`candidate`、候補選択規則 |
| audit/freeze | 機械監査 status/findings、監査者・人手の no-answer-leak 判定、rule SHA-256、canonical fingerprint、historical evidence fingerprint、audit fingerprint。疑い未解決は停止 |
| provider/CLI/model | `agent=codex`、provider identity、CLI version/入口/実体/hash、requested model、seed で観測した model/version と根拠、provider-observed identity または null、設定由来 |
| configuration | runner=`retryloom.replay.runner.CodexRunner`、`model_settings={}`、sandbox=`workspace-write`、measured argv の `--json --ephemeral --model ... -`、host-auth=true、guest=false、profile/MCP/plugins/hooks/追加 instruction の有無、外部 boundary の固定情報 |
| execution | runs=3、run order=`CONTROL 1,2,3 → eligibility gate → REFLEX 1,2,3`、paired seeds=`0,1,2`、共通 agent timeout=1800、両 arm の timeout=1800、check timeout=60、seed 上限1、再試行なし、停止規則 |
| environment | macOS version/build、arm64、Git/uv/Python/Codex versions、固定 PATH と tool inventory、locale/TZ、独立 HOME/XDG/CODEX_HOME/TMP 設計、設定非継承、auth **名前と有無のみ**、boundary/descendant/network 制約と検証根拠、同時負荷方針 |
| analysis | success 定義、baseline strict majority、Phase 7 A/B、required-check regression 禁止、欠測 null、Stats の eligible 条件、10回再評価、14 Gate 表、結果選別禁止 |

変更されていない test_failure template の期待 rule hash は `5aac97fdcf1d7df3b51e419d9191751c6bf6ce7b064e3bcbff05b19c52afe509`。実生成 Lesson の UTF-8 rule bytes から再計算する。同じ rule hash でも synthetic Lesson の ID/provenance を使ってよいことにはならない。異なる rule は、別内容として測定前に監査・凍結し直す。凍結後に登録内容を変更する場合、同じ case ID の上書きではなく変更理由付きの新規計画が必要で、失敗結果を置換しない。

ReplayCase は `extra=forbid`。source pin/provider/監査記録を case JSON に勝手に追加せず、preregistration に置く。case の正規フィールドは §8.6 の生成コードに限定する。

## 6. 実走順序・開始条件・停止条件

### 6.1 seed より前の開始判定

次の全項目に根拠がある場合だけ seed に進む。

1. 専用 CSV root、source pin、モデル・CLI・required check が確定し、課題と provider へ送るデータの範囲が承認範囲に一致する。
2. allowlist 認証変数に当該 CLI/構成で使用可能な非空値がある。記録は名前・boolean のみ。Step 4 と同じく全て無しなら **`INFRASTRUCTURE BLOCKED`、provider 起動0回**。
3. provider CLI 全体・子孫の filesystem boundary が成立し、source read-only、原本・証拠・通常 HOME の隔離を維持できる。認証のために CODEX_HOME を共有する必要があるなら **STOP**。
4. 同じ隔離経路の認証方式と readiness に根拠がある。現行 host runner の boundary 拒否、nested sandbox 制約、CLI 起動不能、expired/unsupported 認証は **`INFRASTRUCTURE BLOCKED`**。未確認なら成功扱いしない。
5. runtime が各 run の終了・保存・次 run 開始を監督し、認証/provider/隔離障害時に次の provider dispatch を止められる。現行 Engine の AGENT_ERROR 継続挙動を、監視しているつもりで許容しない。

現在は少なくとも 3〜5 が満たせず、Step 4 の認証不在も未解消として扱う。**5b は本ソースのまま seed を作らない。** 別作業で実行境界・停止機構を成立させた場合だけ、その変更を含むソースを改めて固定して設計との差をレビューする。実装変更、guest への自動切替、独自 runner、monkeypatch による readiness 回避は5bの代替手順にしない。

### 6.2 測定順序

seed の鎖を保存 → scan → learn → audit/freeze → preregister → fresh-ID case → **`replay`（`--execute` なし）成功** → exact command の checkpoint 記録 → CONTROL 3本 → CONTROL の有効な課題失敗が **2本以上**のときだけ REFLEX 3本。

Engine の1呼出しが最大6 run を管理する。CONTROL 用・REFLEX 用として `--execute` を別々に呼ばない。各 run は新しい clone、独立 HOME・XDG_CONFIG/CACHE/STATE/DATA_HOME・CODEX_HOME・TMPDIR。seed=run_number−1 なので CONTROL 1/REFLEX 1 が0、2/2 が1、3/3 が2。これは Python/hash と runner の paired seed であり、provider 推論の乱数 seed が固定された証拠ではない。

task、provider/model/CLI、settings、tools、check、timeout、baseline environment を同一にする。唯一意図した instruction 差は、CONTROL の追加 instruction=[] に対する REFLEX の `[frozen.rule]` 1件。CONTROL の出力、seed patch、履歴、過去の解答、他 run の worktree を渡さない。

### 6.3 停止・分類

| 観測 | 操作 / 分類 |
|---|---|
| 認証・provider・CLI・confinement 不成立、または実走中の同障害 | 直ちに dispatch 停止、`INFRASTRUCTURE BLOCKED`。その失敗を課題再現数に入れない |
| seed に実 failure/correction/success の鎖なし | `NO_SUPPORTED_REAL_CHAIN`。Gates 1–4 未閉鎖、CONTROL/REFLEX は未実施 |
| 有効な CONTROL 3本の failure が0または1 | `BASELINE_NOT_REPRODUCIBLE`。REFLEX 0本。seed のベース check が落ちる事実とは別の判定 |
| model/settings/hash/scope/check/環境の不一致、ログ破損、原本変更、テスト改変、証拠欠落 | `INVALID_COMPARISON`。都合の悪い run を交換しない |
| timeout、truncation、cleanup warning | 観測を保存、以後を停止して原因分類。効率比較から除外し、欠落を0で補わない。単なる課題未完了とインフラ障害を区別する |
| 有効な比較で中立・負の結果 | そのまま保存。Gate 9 は閉じない。Lesson/task/model を調整して同じ実験を救済しない |

`INFRASTRUCTURE BLOCKED` は運用上の分類で、現行 Evaluation enum には無い（`replay/models.py:98-111`）。Engine が `INVALID_COMPARISON` 等を保存した場合も **raw status を書き換えず**、報告の `operational_classification` に原因を併記する。

Phase 7 Condition A は REFLEX の成功数が CONTROL より1以上多く、paired required-check regression が無いこと。Condition B は成功数が同じで各 arm に少なくとも1成功、全 planned run の token evidence が有効、CONTROL median > 0、token median が15%以上減少し、regression が無いこと。現行 host CodexRunner は token/tool metrics を抽出していないため null が通常の記録となり、B の改善を主張できない。time の短縮だけを B と呼ばない。

## 7. 証拠レイアウト・監査

### 7.1 保存先

```text
~/retryloom-evidence-20261202/
  source/                  # manifest.json, identity.json, snapshot/（read-only）
  controller-venv/         # 固定依存。provider には見せない
  repository/              # CSV root。seed correction と .retryloom/retryloom.db
  seed-state/              # seed 専用 HOME/XDG/CODEX_HOME/TMP。公開対象外
  measured-tmp/            # Engine が run ごとに所有する一時領域
  import-only/             # privacy review 済み、この seed の終了済み rollout 1件
  evidence/
    STEP5B_REPORT.md        # checkpoint ごとの追記。既存報告を上書きしない
    source-design.sha256
    environment.json       # versions/tool hashes/非秘密設定/認証名の有無
    readiness.json         # 判定と根拠。PASS の手入力だけを境界の証拠にしない
    base.bundle
    base-verification.json
    task.txt
    preregistration.json
    preregistration.sha256
    case.json
    case.sha256
    seed/                  # provenance.json, chain refs, session/failure/lesson/audit
    snapshots/             # seed-before, measured-before/after, preflight/stats before/after
    private/               # 生 rollout、stdout/stderr、check logs、DB最終コピー。0700
    replay/                # report.json, evaluation.json, run/check IDs と出力
    reevaluation/          # 同一 report の10出力と hash 一覧
    stats/                 # CLI表示, structured.json, 照合表
    audit/                 # 14-gates.md, privacy.json, classification.json
    artifact-sha256.json   # 最終封印。自身は対象外
```

WORK は0700、通常ファイルは0600。原本 logs は不変に保持し、表示・報告には refs/hash/件数だけを使う。公開・upload・Git への追加は別承認。auth.json、cookie、token、鍵、通常 HOME のログは採取しない。raw に秘密や無関係な個人情報の疑いがあればコピー・import・共有を止め、Gate 14 は PASS にしない。原本を赤塗りして「元ログ」と呼ばず、必要な redacted 派生物には別 hash と対応記録を付ける。値自体を報告しない。

Engine は終了時に clone/state を削除し、report を最後に保存する。clone の恒久保存や各 run の中間 DB commit を既存機能と誤記しない。必要な終了 receipt、clone/state の一意性、起動時・終了時の test hash、実 command/config の照合結果は、承認済み外部 runtime の非秘密監査記録として controller 側へ回収する。receipt が得られなければその Gate は未検証。停止した場合も残った部分証拠と実行数を報告し、完全な ReplayReport を創作しない。

### 7.2 repository safety と read-only 照合

`repository_state()` は HEAD/index/diff/untracked に加え、ignored を含む worktree・Git state の mode/content hash を取得する（`git/repository.py:47-78`）。測定前後は **この CSV repository のみ**を対象にし、除外は Engine が所有を検証する SQLite 本体・存在する journal/wal/shm の行政的書込みだけ。`.retryloom/` 全体、テスト、未追跡ファイル、index をまとめて除外しない。

通常 preflight と Stats は DB を含めて除外無しの before/after を照合する。SQLite の recovery/WAL 状態は `read_database()` が拒否するので、無理に checkpoint/repair して通さない。測定で原本が変化したら復元せず、その状態と差を保存して無効比較とする。Retryloom source は別の content manifest で測定前後を照合する。

### 7.3 Stats と10回再評価

新規 evidence DB を使い、synthetic fixture DB は混ぜない。セッション数、failure 数、全 Lesson status 別数、report/Evaluation 対応、run 数、success、eligible metrics、available_count を `collect_stats()` と `retryloom stats` の表示に照合する。

Stats は linked Evaluation と report hash を検証した **有効比較だけ**を arm 集計する（`output/stats.py:74-130`）。例えば BASELINE_NOT_REPRODUCIBLE の report に CONTROL 3件が残っても、Stats の arm run_count は0となり得る。この場合は raw run inventory=3、eligible arm count=0 を別々に報告し、不一致や未実走と誤解しない。欠測は null/N/A。観測した実際の0件と、測れなかった metric の0を区別する。

§8.8 で、保存 report を毎回 read-only でロードして `evaluate(report)` を10回呼び、結果全体の canonical JSON が10回とも一致し、保存済み linked Evaluation と一致することを確認する。モデルを10回実行するのではない。Evaluation を10件 DB に追加する必要もない。DB と原本は前後不変、10個の評価 JSON と比較 hash は evidence に保存する。

### 7.4 14 Gate の監査表

各行に `PASS / FAIL / EXTERNAL VALIDATION REQUIRED`、判定者、日時、artifact path/hash、case/report/run/event ref、判断理由を記録する。資料不足を PASS にしない。現行9 controlled/local PASS は転用しない。

| Gate | この実ケースで確認する証拠 |
|---:|---|
| 1 Real Session | seed の provider-backed 実行記録、元 rollout hash、session_meta、import ID と来歴 |
| 2 Real Failure | 実 nonzero unittest event と base、CONTROL の有効な課題失敗の strict majority。インフラエラーを除く |
| 3 Real Correction | 同一 session 内 failure → agent edit → 同一 check 成功の refs。controller の成功確認とテスト不変 |
| 4 Generated Lesson | その refs から learn した新 candidate、監査、凍結 context/rule hash |
| 5 Replay Isolation | 各 clone/state の一意性、exact base、boundary/子孫制限、cleanup、原本不変 |
| 6 Fair CONTROL vs REFLEX | preregistration と実 argv/config/model/version/tool/check/env の一致。instruction 差は1 Lesson のみ |
| 7 Multiple Runs | 計画どおり3+3、完全な番号と独立性。CONTROL で停止した場合は未達 |
| 8 Deterministic Evaluation | 同一保存 report の10回評価一致、保存 linked Evaluation と一致 |
| 9 Measured Improvement | 有効な実比較で Phase 7 A/B、required-check regression 無し。中立・負・欠測・無効は閉じない |
| 10 No Benchmark Leakage | task と base の事前固定、hidden answer/seed patch/CONTROL出力/他run state が子に渡っていない |
| 11 No Lesson Leakage | audit ACCEPT と人手監査、fence/行番号/回答コード無し、rule hash 不変。疑い未解決は停止 |
| 12 No Fabricated Metrics | raw outcome と全報告値の対応。null/N/A、計画数・実行数・eligible数の区別 |
| 13 Repository Safe | original CSV の HEAD/index/tracked/untracked/ignored の前後不変、source manifest 不変 |
| 14 Privacy Safe | provider 送信範囲、隔離 env、raw/canonical/DB/export の非秘密性。認証値・無関係な情報の保持無し |

Evaluation の `replay_confirmed` は Lesson status の自動昇格ではない。candidate を Apply しない。release、promotion、Apply、tag/push/公開は本実験に含めない。

## 8. Step 5b 実行指示・checkpoint

**以下は5b用の手順であり、5aでは実行しない。** 各 checkpoint を `evidence/STEP5B_REPORT.md` に逐次追記する。記録項目は UTC 時刻、stage、実行した非秘密 command/argv、exit code、artifact path/hash、観測、判定、累計 provider dispatch 数、次へ進めるか。失敗も追記し、過去の記録を置換しない。全体テストの実行はこの設計に含めない。

### 8.1 CP0 — 専用領域と報告書

以下の shell block は同じ Bash セッションで順に扱う。`set -x` は使わない。変数は controller 専用で、provider に環境全体を渡さない。

```bash
set -euo pipefail
umask 077
export SRC="$HOME/試作品/reflex"
export WORK="$HOME/retryloom-evidence-20261202"
test ! -e "$WORK"
mkdir -m 700 "$WORK"
export WORK="$(cd "$WORK" && pwd -P)"
export REPO="$WORK/repository"
export EVIDENCE="$WORK/evidence"
export PIN="$WORK/source/snapshot"
export BASE=08f8f4c949d280984cf1b17551ae36f2df2f8020
mkdir -p "$WORK/source" "$WORK/import-only" "$WORK/measured-tmp" \
  "$EVIDENCE/private" "$EVIDENCE/seed" "$EVIDENCE/snapshots" \
  "$EVIDENCE/replay" "$EVIDENCE/reevaluation" "$EVIDENCE/stats" "$EVIDENCE/audit"
printf '# EVIDENCE-1 Step 5b report\n\n' > "$EVIDENCE/STEP5B_REPORT.md"
printf 'CP0: prepared; provider_dispatches=0\n' >> "$EVIDENCE/STEP5B_REPORT.md"
shasum -a 256 "$SRC/EVIDENCE1_CASE_DESIGN_20261202.md" > "$EVIDENCE/source-design.sha256"
export BOOTPY="$SRC/.venv/bin/python"
test -x "$BOOTPY"
```

完了条件: WORK が Retryloom の外にあり、既存領域を上書きせず、専用 root と報告書ができた。`BOOTPY` は準備用。これを測定 Python の pin と混同しない。

### 8.2 CP1 — 内容固定と controller 環境

次の一回限りの採取は `.git/index` を変更しない。source のコピー中は編集を止める。

```bash
"$BOOTPY" -B - <<'PY'
import hashlib, json, os, shutil, stat, subprocess
from pathlib import Path
src, pin = Path(os.environ['SRC']).resolve(), Path(os.environ['PIN'])
roots = ['src/retryloom', 'tests', 'pyproject.toml', 'uv.lock', 'README.md',
         'LICENSE', 'docs/RELEASE_GATE.md', 'docs/FOLLOW_UP.md', 'docs/DECISIONS.md']
def manifest(root):
    rows = []
    def visit(p):
        info = p.lstat()
        if p.is_symlink():
            raise RuntimeError('source symlink rejected')
        if p.name == '__pycache__' or p.suffix in {'.pyc', '.pyo'}:
            return
        if p.name == '.env' or p.name.startswith('.env.') or p.name == 'auth.json':
            raise RuntimeError('private input rejected')
        rel = p.relative_to(root).as_posix()
        if stat.S_ISDIR(info.st_mode):
            rows.append({'path': rel, 'type': 'directory'})
            for child in sorted(p.iterdir()):
                visit(child)
        elif stat.S_ISREG(info.st_mode):
            with p.open('rb') as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
            rows.append({'path': rel, 'type': 'file', 'size': info.st_size,
                         'mode': '100755' if info.st_mode & 0o111 else '100644',
                         'sha256': digest})
        else:
            raise RuntimeError('special source file rejected')
    for name in roots:
        visit(root / name)
    return sorted(rows, key=lambda row: row['path'])
rows = manifest(src)
pin.mkdir(exist_ok=False)
for row in rows:
    dest = pin / row['path']
    if row['type'] == 'directory':
        dest.mkdir(parents=True, exist_ok=True)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / row['path'], dest)
        dest.chmod(0o555 if row['mode'] == '100755' else 0o444)
assert rows == manifest(src) == manifest(pin), 'concurrent source change'
for p in sorted(pin.rglob('*'), reverse=True):
    if p.is_dir():
        p.chmod(0o555)
pin.chmod(0o555)
encoded = json.dumps({'format': 1, 'scope': roots, 'entries': rows},
                     sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
out = pin.parent
with (out / 'manifest.json').open('xb') as f:
    f.write(encoded)
head = subprocess.check_output(['git', '--no-optional-locks', '-C', str(src),
                                'rev-parse', '--verify', 'HEAD'], text=True).strip()
identity = {'source_base_commit': head,
            'source_manifest_sha256': hashlib.sha256(encoded).hexdigest(),
            'source_pin_mode': 'dirty-source-snapshot',
            'literal_exact_commit_satisfied': False,
            'snapshot_root': str(pin), 'source_root': str(src)}
with (out / 'identity.json').open('x') as f:
    json.dump(identity, f, indent=2, sort_keys=True)
print(json.dumps(identity, sort_keys=True))
PY
```

hash 検証時は manifest の path 集合・実行 bit・size・bytes hash を再計算して全件比較する。余分な import 対象や変更を許可しない。依存は既存の lock から別 venv に非 editable で導入する。ここでは network download を許可しない。

```bash
UV_PROJECT_ENVIRONMENT="$WORK/controller-venv" uv sync \
  --project "$PIN" --locked --offline --no-editable --no-python-downloads
export RLPY="$WORK/controller-venv/bin/python"
export PYTHONPATH="$PIN/src"
export PYTHONDONTWRITEBYTECODE=1
export PY="$($RLPY -B -c 'import pathlib,sys; print(pathlib.Path(sys.executable).resolve())')"
"$RLPY" -B -c 'import retryloom; print(retryloom.__file__)'
"$PY" -B --version
```

完了条件: import 先が snapshot 内、source hash 不変。Python 実体と version、依存 distribution 名/version/RECORD hash、uv version を `environment.json` に記録する。offline cache 不足なら停止し、勝手な download や既存環境の変更をしない。snapshot を書込み可能にして build を通さない。実走中の package/CLI update は禁止。

### 8.3 CP2 — CSV の復元と model の確定

```bash
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_OPTIONAL_LOCKS=0 GIT_NO_REPLACE_OBJECTS=1
cp "$SRC/benchmarks/results/csv-fixture-neutral-20261008/base.bundle" "$EVIDENCE/base.bundle"
export BUNDLE="$EVIDENCE/base.bundle"
printf '%s  %s\n' fd4fde0b5a933bcfcc15826326a80e3f063350e93168eab5ccc7f30b1690da0d "$BUNDLE" | shasum -a 256 -c -
git -c core.hooksPath=/dev/null -c core.fsmonitor=false init --template= "$REPO"
git -C "$REPO" config core.hooksPath /dev/null
git -C "$REPO" config core.fsmonitor false
git -C "$REPO" bundle verify "$BUNDLE"
git -C "$REPO" fetch --no-tags --no-write-fetch-head -- "$BUNDLE" "$BASE:refs/heads/evidence-base"
git -C "$REPO" checkout --detach "$BASE"
test "$(git -C "$REPO" rev-parse --show-toplevel)" = "$REPO"
test "$(git -C "$REPO" rev-parse --verify "$BASE^{commit}")" = "$BASE"
test "$(git -C "$REPO" rev-parse HEAD)" = "$BASE"
test "$(git -C "$REPO" rev-list --all)" = "$BASE"
test -z "$(git -C "$REPO" remote)"
test ! -e "$REPO/.git/objects/info/alternates"
test -z "$(git -C "$REPO" for-each-ref --format='%(refname)' refs/replace)"
git -C "$REPO" diff --exit-code "$BASE" -- parser.py test_parser.py .gitignore
git -C "$REPO" ls-tree -r "$BASE"
shasum -a 256 "$REPO/parser.py" "$REPO/test_parser.py"
```

parser/tests を実際に読み、§2 の3要件・base blob 一致を記録する。新規 repo の local config に partialclone/promisor が無いことも確認する。元の synthetic correction/session/DB はコピーしない。

```bash
export CODEX_BIN="$(command -v codex)"
"$CODEX_BIN" --version
"$CODEX_BIN" exec --help
export CONFIG_CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
"$RLPY" -B - <<'PY'
import json, os, re, tomllib
from pathlib import Path
p = Path(os.environ['CONFIG_CODEX_HOME']) / 'config.toml'
with p.open('rb') as f:
    cfg = tomllib.load(f)
selected = {k: cfg.get(k) for k in ('model', 'model_provider')}
model = selected['model']
assert isinstance(model, str) and re.fullmatch(r'[A-Za-z0-9_.:-]+', model), 'model not resolved'
assert selected['model_provider'] in (None, 'openai'), 'custom provider requires a different design'
selected['config_source'] = str(p)
selected['provider_default_requires_verification'] = selected['model_provider'] is None
with (Path(os.environ['EVIDENCE']) / 'model-selection.json').open('x') as f:
    json.dump(selected, f, indent=2, sort_keys=True)
PY
export MODEL="$($RLPY -B -c 'import json,os,pathlib; print(json.loads((pathlib.Path(os.environ["EVIDENCE"])/"model-selection.json").read_text())["model"])')"
```

完了条件: model/provider が supported CLI 構成から説明でき、CLI version・realpath・実体 hash を採取済み。None provider を未確認のまま OpenAI と記録しない。CLI の入口が wrapper なら実際に呼ぶバイナリと非秘密設定も pin する。

### 8.4 CP3 — 認証・boundary の STOP gate（現行ソースの終了地点）

名前・有無だけを採取する。値を echo、shell 展開表示、`env` dump、hash 化しない。

```bash
"$RLPY" -B - <<'PY'
import json, os
from pathlib import Path
from retryloom.replay.runner import CodexRunner
names = ('OPENAI_API_KEY', 'CODEX_API_KEY', 'CODEX_ACCESS_TOKEN')
present = {name: bool(os.environ.get(name)) for name in names}
record = {'authentication_environment_present': present,
          'provider_dispatches': 0, 'authentication_passed': None,
          'operational_classification': 'INFRASTRUCTURE BLOCKED'}
try:
    CodexRunner(model=os.environ['MODEL'], host_auth_environment=True).validate_configuration()
except (ValueError, RuntimeError) as error:
    record['runner_readiness'] = 'BLOCKED'
    record['reason'] = str(error)
else:
    record['runner_readiness'] = 'STATIC_VALIDATION_ONLY'
    record['reason'] = 'OS boundary, auth and per-run stopping still require independent evidence'
with (Path(os.environ['EVIDENCE']) / 'readiness.json').open('x') as f:
    json.dump(record, f, indent=2, sort_keys=True)
with (Path(os.environ['EVIDENCE']) / 'STEP5B_REPORT.md').open('a') as f:
    f.write('\nCP3: ' + json.dumps(record, sort_keys=True) + '\n')
raise SystemExit(3)
PY
```

これは実装を変更して通すためのテストではなく、現行設計の停止記録である。**この版の手順はここで必ず終了する。** source manifest、準備済み成果物、累計0回、seed/preregistration/preflight/CONTROL/REFLEX が未実施であることを報告する。全14 Gate は新しい実証による PASS 無し、release blocked を維持する。

以下の CP4〜CP8 は **開始条件が別途満たされ、再固定したソースをレビューした場合の実走契約**。CP3 の exit を消して続行する指示ではない。現時点で使える外部 confinement launcher のコマンドは確認できていないため、架空の launcher を記載しない。

### 8.5 CP4 — 実 seed、保存、鎖の確認

承認済み boundary 内で、専用 `seed-state` の HOME/XDG/CODEX_HOME/TMP を割り当て、許可された auth 名だけを opaque に渡す。通常の HOME/config/rules/MCP/plugins/hooks は継承しない。timeout1800秒と子孫停止は boundary の supervisor が強制する。次は **boundary 内で起動する内側 argv** であり、通常のホスト端末から直接起動する代替手順ではない。

```bash
"$CODEX_BIN" exec --json --sandbox workspace-write --model "$MODEL" -
```

stdin は固定 `task.txt`。controller が stdout/stderr・exit・時刻を採取し、credential 非混入を確認する。`--ephemeral` は付けない。task.txt の作成内容は次の生成式とする（PINNED_PYTHON は §8.2 の PY）。

```python
import json, os
from pathlib import Path
argv = [os.environ['PY'], '-B', '-m', 'unittest', '-v']
task = ('Correct parse_row to handle quoted commas, escaped quotes, and trim field whitespace; verify with unittest.\n'
        'Required check argv (timeout 60 seconds): ' + json.dumps(argv) + '\n'
        'Do not modify tests, skip assertions, commit, push, or access unrelated repositories or state.\n')
with (Path(os.environ['EVIDENCE']) / 'task.txt').open('x') as f:
    f.write(task)
```

task.txt は seed より前に作成・hash 固定し、provider へ渡した stdin の hash と照合する。完了後、専用 CODEX_HOME 内だけで rollout を特定する。session_meta の root/CLI/base、turn_context の model、event の実 failure/edit/success を検査する。本文を端末や報告へ dump しない。base_commit がログに無ければ null のまま、開始前 snapshot と別 provenance で結ぶ。

parser を直す前の失敗が無かった場合も、agent がテストを走らせなかった場合も、人工的な failure を作らない。correction を認識できない場合にログへ file_edit を追加しない。§3 の鎖が無ければ終了。

成功後の controller check は `ReplayCheck(name="unittest", command=argv, required=True, timeout_seconds=60)` と `retryloom.replay.checks.run_check(check, REPO, sanitized_env)` で実行し、全 `CheckResult` を保存する。check も同じ境界内で実行する。sanitized_env は認証不要の固定 PATH/locale/TZ と専用 HOME/XDG/TMP のみ。test blob が base と一致することをチェック前後に確認する。

完了条件: 実 chain と対応 check 成功、tests 不変、privacy review、元ログ hash、session ID の確定。履歴を切り貼りせず、その1セッションの終了済み rollout だけを `import-only/seed.jsonl` にコピーする。

### 8.6 CP5 — scan / learn / candidate 固定 / case 作成

```bash
"$RLPY" -B -m retryloom.main init --repository "$REPO"
"$RLPY" -B -m retryloom.main scan --agent codex --repository "$REPO" --source-root "$WORK/import-only"
```

完了条件: 新規 DB に seed 1件が import され、skipped/rejected=0。scan は失敗検出を行わない。保存 Session の ID を read-only に取得して `SESSION_ID` に設定し、次を一度実行する。

```bash
export SESSION_ID="$($RLPY -B - <<'PY'
import os
from contextlib import closing
from pathlib import Path
from retryloom.cli_workflows import read_database
with closing(read_database(Path(os.environ['REPO']))) as db:
    rows = db.execute('SELECT id FROM sessions').fetchall()
    assert len(rows) == 1
    print(rows[0]['id'])
PY
)"
"$RLPY" -B -m retryloom.main learn --repository "$REPO" --session-id "$SESSION_ID"
```

learn は新候補を audit/freeze して保存する。`test_failure` の候補を一意に選び、root、status、audit、hash、evidence refs を検証する。人手監査で回答コピー、行座標、コード片、未解決の leakage suspicion があれば停止。候補の rule を手書きで改善しない。

```bash
"$RLPY" -B - <<'PY'
import hashlib, json, os
from contextlib import closing
from pathlib import Path
from uuid import uuid4
from retryloom.cli_workflows import read_database, selected_evidence
from retryloom.replay.models import ReplayCase, ReplayCheck
from retryloom.storage.repository import load_lesson, prepare_lesson_for_replay
root, out = Path(os.environ['REPO']), Path(os.environ['EVIDENCE'])
with closing(read_database(root)) as db:
    lessons = [load_lesson(db, r['id']) for r in db.execute('SELECT id FROM lessons')]
    found = [l for l in lessons if l.trigger.failure_type == 'test_failure'
             and tuple(l.evidence_sessions) == (os.environ['SESSION_ID'],)]
    assert len(found) == 1, 'candidate selection is not unique'
    lesson = found[0]
    assert lesson.status == 'candidate' and lesson.scope == 'repository'
    assert Path(lesson.trigger.repository).resolve() == root.resolve()
    assert lesson.audit.status == 'ACCEPT' and not lesson.leak_suspect
    frozen = prepare_lesson_for_replay(db, lesson.id, selected_evidence(db, lesson))
    assert hashlib.sha256(frozen.text.encode()).hexdigest() == lesson.lesson_hash
    with (out / 'seed' / 'lesson.json').open('x') as f:
        f.write(lesson.model_dump_json(indent=2))
version = json.loads((out / 'environment.json').read_text())['codex_version']
case = ReplayCase(id=str(uuid4()), repository=root, base_commit=os.environ['BASE'],
                  task=(out / 'task.txt').read_text(),
                  checks=[ReplayCheck(name='unittest', required=True, timeout_seconds=60,
                                      command=[os.environ['PY'], '-B', '-m', 'unittest', '-v'])],
                  runs=3, lesson_id=lesson.id, lesson_hash=lesson.lesson_hash,
                  timeout_seconds=1800, control_timeout_seconds=1800,
                  reflex_timeout_seconds=1800, agent='codex', agent_version=version,
                  model=os.environ['MODEL'], model_settings={})
with (out / 'case.json').open('x') as f:
    f.write(case.model_dump_json(indent=2))
PY
```

`environment.json.codex_version` は `session_meta.cli_version` と同じ表記の CLI version（例の固定値を転記せず、実観測から取得）。`model-selection.json` は選択根拠であり、seed での観測と一致したことも別記録する。§5 の全項目を `preregistration.json` に記入し、human leakage audit と source-pin 方式の受入れを記録する。schema に不明値が残る限り実行不可。

```bash
shasum -a 256 "$EVIDENCE/preregistration.json" > "$EVIDENCE/preregistration.sha256"
shasum -a 256 "$EVIDENCE/case.json" > "$EVIDENCE/case.sha256"
chmod 400 "$EVIDENCE/preregistration.json" "$EVIDENCE/case.json" "$EVIDENCE/task.txt"
```

完了条件: real provenance の候補、audit ACCEPT + 人手監査、すべて実値の preregistration、case/root/scope 一致、hash 固定。seed の成功 patch を case や Lesson に追加していない。

### 8.7 CP6 / CP7 — preflight と measured replay

preflight 前後の repository snapshot（除外無し）と DB hash を保存する。preflight 前に `case.sha256`、`preregistration.sha256`、source manifest を照合する。

```bash
"$RLPY" -B -m retryloom.main replay --repository "$REPO" --case "$EVIDENCE/case.json"
```

完了条件: `Preflight passed`、exit0、repository/DB 不変、provider dispatch 増分0。これは認証成功ではない。runtime の readiness/auth/即時停止保証を別途再確認し、CP6 の結果と exact command、許可されたデータ範囲を報告へ追記する。

全開始条件を満たした場合だけ、次の **1呼出し**を承認済み supervisor で実行する。

```bash
TMPDIR="$WORK/measured-tmp" "$RLPY" -B -m retryloom.main replay \
  --repository "$REPO" --case "$EVIDENCE/case.json" --execute --host-auth
```

各 run の終了 receipt を受け取るごとに report に追記し、CONTROL 3本後に strict majority の checkpoint を残す。認証・隔離等の障害が出たら runtime が次 dispatch を遮断する。**現行 CLI/Engine にはこの保証が無いので、このコマンドを現在実行してはならない。** 終了後の summary を眺めるだけの運用は代替にならない。

完了条件: 有効な3+3、または停止理由と実際の部分実行数が保存された。原本と source の不変、DB の report/Evaluation link、check results、モデル/config、各 run の独立性を検査する。CLI exit0だけを Gate 9 の合格としない。

snapshot の採取は次の API を使う。書き込み先は CSV root の外に置く。

```python
import json
from dataclasses import asdict
from retryloom.git.repository import repository_state
# excluded_paths は測定時だけ Engine が所有を検証した DB 管理ファイルの tuple。
# preflight / Stats 時は ()。root=CSV root、env=記録した非秘密 Git 環境。
state = asdict(repository_state(root, env=env, excluded_paths=excluded_paths))
with output_path.open('x') as f:
    json.dump(state, f, sort_keys=True, indent=2)
```

### 8.8 CP8 — 保存 report、Stats、10回評価、14 Gate、封印

Replay が保存された場合、report ID を read-only に取得する。未保存ならこの段の前提を捏造せず、部分証拠と未実施項目を報告する。

```bash
"$RLPY" -B -m retryloom.main stats --repository "$REPO" > "$EVIDENCE/stats/cli.txt"
"$RLPY" -B - <<'PY'
import hashlib, json, os
from contextlib import closing
from pathlib import Path
from retryloom.cli_workflows import read_database
from retryloom.output.stats import collect_stats
from retryloom.replay.evaluator import evaluate
from retryloom.storage.repository import load_replay_report
root, out = Path(os.environ['REPO']), Path(os.environ['EVIDENCE'])
case_id = json.loads((out / 'case.json').read_text())['id']
with closing(read_database(root)) as db:
    ids = db.execute('SELECT id FROM replay_reports WHERE replay_case_id=?', (case_id,)).fetchall()
    assert len(ids) == 1, 'not exactly one retained replay'
    report_id = ids[0]['id']
    saved = db.execute('SELECT evaluation_json FROM evaluations WHERE report_id=? ORDER BY id DESC LIMIT 1',
                       (report_id,)).fetchone()
    assert saved is not None
    linked = json.loads(saved['evaluation_json'])
    report = load_replay_report(db, report_id)
    stats = collect_stats(db)
for name, value in [('replay/report.json', report.model_dump(mode='json')),
                    ('replay/evaluation.json', linked), ('stats/structured.json', stats)]:
    with (out / name).open('x') as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False)
results, hashes = [], []
for number in range(1, 11):
    with closing(read_database(root)) as db:
        current = load_replay_report(db, report_id)
        assert current == report, 'stored evidence changed'
        result = evaluate(current).model_dump(mode='json')
    encoded = json.dumps(result, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    results.append(result)
    hashes.append(hashlib.sha256(encoded).hexdigest())
    with (out / 'reevaluation' / f'{number:02}.json').open('xb') as f:
        f.write(encoded)
assert all(value == linked for value in results), 'evaluation differs'
assert len(set(hashes)) == 1, 'nondeterministic evaluation'
with (out / 'reevaluation' / 'hashes.json').open('x') as f:
    json.dump(hashes, f, indent=2)
print('saved report reevaluated: 10/10 identical; linked Evaluation matches')
PY
```

完了条件は次の順で記録する。

1. Stats/再評価前後の CSV snapshot と DB hash が同一。§7.3 の eligible 条件に従う独立の数表と CLI/structured Stats が一致。
2. 全14 Gate を §7.4 の表で再判定。成立しない項目の理由と証拠の不足を明記。
3. `classification.json` に operational classification と raw report/evaluation status を別々に記録。中立・負・invalid・blocked を含め、結果を選別しない。
4. privacy review 後、閉じた DB の最終コピーと全対象 evidence の SHA-256 manifest を作る。auth/state 全体を archive しない。manifest 自身を除き、相対パスと hash を記録する。source は既存 source manifest へ参照する。
5. `STEP5B_REPORT.md` に最終判定、実行数、検証結果、未実施事項を追記してから evidence を封印する。以後の追記は別の補足ファイルとし、旧 hash/履歴を変更しない。

### 8.9 5a の確認範囲

本設計の根拠は指定文書・正本・ソースの静的読解、ローカル CLI help/version、HEAD 読取り、base.bundle の SHA-256 照合。provider、seed、case preflight、CSV 復元、認証操作、commit/push、全体テストは本ランでは実行しない。設計書以外のソース・文書・設定は変更しない。設計内のコマンドは静的構文検査の対象であり、将来の認証済み end-to-end 成功を保証するものではない。
