# Retryloom 段1 実装継続ラン 実施報告

作成日: 2026-12-04
実行モデル: Ollama DeepSeek V4 Pro（Codex 5時間枠上限からの引き継ぎ）
状態: **段1実装を継続して完成。段1受入は未達（BLOCKED）を維持。release は BLOCKED。**

本報告は v2（Codex 版、12:13 発射、13:11 usage_limit_reached で中断）の作業ツリーを引き継いだ Ollama ラン（第3回）の実施結果である。v2 由来の成果物は破棄・巻き戻しせず、その上に続けて実装した。

---

## 要約

- Phase 0〜1 の前提確認、Phase 2（型・IPC 完成）、Phase 3（supervisor IPC ループ + transport/boundary）、Phase 4（独立 deployment pin）、Phase 5（SBPL 雛形 + 合成 Python closure 採取）を実施した。
- 最終全 suite: **1109 passed**（`./.venv/bin/python -m pytest -q`、152.99s）。残存試験プロセスなし。
- 段1受入は**未達**のまま。release は **BLOCKED** のまま。受入可否は末尾の条件表で充足／未達を読み取れる形にしてある。

---

## Phase 0 — OJ-1 採用記録の確認

**状態: 完了。** `BOUNDARY_STAGE1_OJ1_DECISION_20261204.md` を全文読み、以下が揃っていることを確認した。

- OJ-1 の問い（原本「probe は network deny」と「provider と同一 outbound-IP 許可 profile で probe」の衝突）
- A と B の定義
- 2026-12-04 に所有者が **B** を採用したこと
- B で変わること（同一 profile 試験が可能になる／その probe への OS の network 拒否保証は無くなり、無通信は観測確認のみ）と変わらないこと（段1受入と release BLOCKED は自動的には変わらず、配備値測定・完成実装・実機 probe・独立 pin 採用・別途実走承認が引き続き必要）

不足はなく、追補ファイルは作成していない。この記録ファイルは本ランの commit に含めた。

## Phase 1 — 前提確認と残作業の棚卸し

**状態: 完了。** 開始時 HEAD は `e56e710`（Hiruma 実測と一致）。作業ツリーの変更は v2 由来4ファイル（host_protocol.py 新規、test_host_protocol.py 新規、host_supervisor.py 変更、test_host_supervisor_macos.py 変更）と OJ-1 記録の範囲に収まっていた。想定外の変更はなし。

`BOUNDARY_STAGE1_DETERMINATION_20261204.md` を全文読み、段1実装項目・確定値・受入条件を列挙した。確定案に値が無い新規項目は見つからなかった。

v2 の棚卸し: host_protocol.py（1399行）と test_host_protocol.py（838行）はテストが先行し実装が追いついていない状態で、`tests/test_host_protocol.py` + `tests/test_host_supervisor_macos.py` 合算 **59 failed / 84 passed** だった。

## Phase 2 — 型・IPC の実装を完成させる

**状態: 完了。** 59件の失敗はすべて同一原因ではなく3点に収束した。

1. `tests/test_host_protocol.py` が `PROTOCOL` を import していなかった（58件の `NameError: name 'PROTOCOL' is not defined`）。import を追加した。
2. 同ファイルが `MAX_EXECUTE_FRAME` を import していなかった（1件）。import を追加した。
3. `host_protocol.py` の outcome 検証で `output_limit_reached` と `reason_code=output_limit` の整合性エラーの文言が、テストが期待する2種類（`output_limit reason` / `output_limit flag`）に分かれていなかった（1件）。エラーを2文に分離し、`output_limit_reached` 側は `output_limit_reached requires the output_limit reason`、`reason_code` 側は `output_limit reason requires the output_limit flag` とした。

いずれもテスト側の意図（確定案 §1.5 の固定条件）を変えない範囲の修正である。テストの期待値・検証強度は変更していない。

結果: `tests/test_host_protocol.py` + `tests/test_host_supervisor_macos.py` → **143 passed**。

## Phase 3 — supervisor IPC ループ / transport / boundary の実装

**状態: 完了（段1成果物として実装）。** 段1（§9.2）は §1.2 の5ファイル（host_supervisor・host_boundary・host_policy・host_sandbox.sb・manifest）の実装を含むため、以下を実装した。§9.3 の Runner 明示構築（配線）は段2 であり本ラン対象外。

- `src/retryloom/replay/host_supervisor.py`: supervisor 側 IPC ループ（`run_supervisor`）を追加。hello/prepare/prepared/execute/started/child_output/terminal/cancel を処理し、合成 child（`start_new_session=True`）の spawn → snapshot → 出力ストリーム → `stop_process_group` → outcome まで通す。
  - **fail-closed**: `probe=None` なら prepare で `blocked(phase=prepare, reason_code=probe_failed)` を返して lease を発行しない（合成 probe hash で prepared を発行する旧挙動を廃止）。
  - `layout_unchanged` は request の directory identities を live `lstat` 再照合して算出。`pipe_drain_complete` は stdout/stderr 双方の EOF 到達で算出。常時 True にしない。
  - spawn 失敗は `started(launch_result=spawn_failed)` + `terminal(status=aborted, reason_code=spawn_failed, stop=no-child)` を返す。
- `src/retryloom/replay/host_boundary.py`（新規）: `HostSupervisorTransport`（spawn/handshake/prepare/execute/cancel、LeaseRegistry 所有）と `HostSupervisedBoundary`（fail-closed な execution-ready ゲート）。lease は exact instance + live process でのみ honoured。
- 保証範囲の文言: `host_supervisor.py` の module docstring と `stop_process_group` の docstring を「PGID 外へ離脱したプロセスの停止は保証しない」趣旨に統一。保証を広げる表現は入れていない。

テスト（新規）: `tests/test_host_supervisor_ipc.py`（3件）、`tests/test_host_boundary.py`（4件）。いずれも合成 child（`python -c`）と合成 probe（決定論的 hash）で、native CLI・認証・provider は使っていない。

## Phase 4 — 独立 deployment pin の実装

**状態: 実装完了。配備値の所有者採用は未実施（BLOCKED）。**

- `src/retryloom/replay/host_policy.py` に `HostApprovalRecord`（独立承認記録の閉じた schema + parse）、`read_approval_record`（単一link・非group書込み・owner 検査つき読取り）、`verify_deployment`（deployment raw bytes hash を承認記録と照合 → descriptor 内の自己申告 manifest/source-inventory hash を承認記録と照合）を追加した。
- 信頼の非循環を維持: descriptor 自身の hash から期待値を作らず、承認記録の `deployment_sha256` から始める。descriptor 内の自己申告 hash は承認記録との一致確認のみに使う。
- 配備値の実測（本ランで測定、採用はしていない）:

| 項目 | 値 |
|---|---|
| OS | macOS 15.7.3 (build 24G419), arm64 |
| sandbox-exec | `/usr/bin/sandbox-exec`, sha256 `e7e596515c7357d2e50a182f7db5fef2b71762d85efaac9594599ccb6e0a73d5`, root:wheel 0755 |
| native Codex | `/opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex`, sha256 `39acf979729dd290f9a24ee38b2914e036c91b65952872e28ae2a6b88a7db7c1`, 版 0.166.0（package.json より、実行していない） |
| codex launcher (JS) | `/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js`（`/opt/homebrew/bin/codex` はこれへの symlink）, sha256 `e14fc83739c13c1074b12bd1acce4010c893c7f6fbfc1593b4a31d74cabb57af` |
| node | `/opt/homebrew/Cellar/node/26.7.0/bin/node`, sha256 `aa7c3390685f1388f3b898b7d7f84edf95fcee4aa062725aa56dee348afbe6be` |
| python3（system） | `/opt/homebrew/Cellar/python@3.14/3.14.6/Frameworks/Python.framework/Versions/3.14/bin/python3.14` 3.14.6 |
| .venv python | `…/reflex/.venv/bin/python` → `/opt/homebrew/Cellar/python@3.14/3.14.6/Frameworks/Python.framework/Versions/3.14/bin/python3.14`, sha256 `4d4c42c0ebf9bf42e9aa2c0e56843632347a1f1c22d4a9f680b4f87fb241d0e6` |
| git | `/opt/homebrew/Cellar/git/2.53.0_1/bin/git`, sha256 `18cccc666b60d80cf763f008e5999a434e9ac4e6c665b89f74bd3542a11d04bf` |
| sh | `/bin/sh`, sha256 `fcde7861d5e4f86f3a90d4fc3132f8712cf139f9fda52a59361d35007b605d61` |

- **BLOCKED（配備値採用）**: `deployment.json`、`host_supervisor_manifest.json`、`~/.config/retryloom/host-approvals/` は本環境に存在しない。独立承認記録は所有者の別操作で作成・採用されるもので、本ランが代わりに作成・採用しない。完成した source inventory / runtime inventory の hash も所有者採用前なので作成していない。

テスト（新規）: `tests/test_host_deployment_pin.py`（6件）。tamper・manifest digest 不一致・non-owner mode・self-report schema・unsupported contract の fail-closed を検証。

## Phase 5 — SBPL と closure 採取

**状態: SBPL 雛形と合成 Python closure の採取を実施。完成 profile（native Codex closure・最小 system IPC・同一 profile の正負 probe 全項目成立）は未達（BLOCKED）。**

- `src/retryloom/replay/host_sandbox.sb`（新規）: `(version 1)` + `(deny default)` のレビュー対象雛形。writable root は `REPOSITORY`/`STATE_ROOT` の `-D` parameter、`/dev/null` のみ `file-write-data`。network はコメントで deployment-scoped（seed/run は outbound、check は deny）とし、incoming listener・任意 Unix socket・SSH/Docker socket を許可しない。runtime/tool closure は `RUNTIME_ROOT` parameter に置き、採取で置換する placeholder と明記している。
- **合成 Python closure の採取（本ランで実測）**: 固定 interpreter `/opt/homebrew/Cellar/python@3.14/3.14.6/…/python3.14` を `sandbox-exec` の deny-default で起動し、`log show` の拒否ログを1件ずつ allow に反映する反復で exit 0 に到達した。最終 grant は `(allow sysctl-read)`、`(allow file-read-metadata)`、`(allow file-read-data (path "/"))`、`(allow file-read* (subpath "/usr/lib"))`、`(allow file-read* (subpath "/System"))`、`(allow file-read* (subpath "/opt/homebrew"))`。これを雛形に「合成 Python child の実測 closure（採用ではない）」として反映した。
- **SBPL 実測（deny-default profile での負試験）**: 上記 grant + `(allow file-write* (subpath "/private/tmp/sbpl-spike"))` の profile で、`/private/tmp/sbpl-spike` 内 write は成功、外側 write は `Operation not permitted`、socket `connect(127.0.0.1:9)` は `Operation not permitted` で拒否。これは **network deny profile の SBPL spike 結果**であり、provider と同一の outbound-IP 許可 profile の結果ではない。
- **offline probe（OJ-1=B）は未実施**: 本ランで実行したのは合成 probe（決定論的 hash を返す関数、subprocess/socket を持たない）と supervisor ループへの注入のみ。B profile（provider と同一 outbound 許可）で固定 probe を走らせた実測も、audit hook 等による無通信観測機構も無い。**「B probe 実施済み」「無通信を観測した」とは扱わない。** 観測で通信が検出された場合の停止経路も本ランでは未実装。
- **BLOCKED（完成 profile）**: native Codex/Node/Git の dylib closure と最小 system IPC allowlist の採取・削減・レビュー、および同一 profile の正負 probe（§3.6 の5条件）は未達。推測した allowlist を「完成 profile」として配備しない。

## Phase 6 — 検証

- 最終全 suite: `./.venv/bin/python -m pytest -q` → **1109 passed in 152.99s**。
- 内訳（本タスク追加分）: test_host_protocol 139、test_host_supervisor_macos 4、test_host_supervisor_ipc 3、test_host_boundary 4、test_host_deployment_pin 6、test_host_policy 11。
- 途中の全 suite 実行で `test_guest_runtime.py::test_offline_supervisor_keeps_redacted_evidence_and_cleans_owned_state[success]` が 1 回 flaky に失敗した（`timed_out` の時間競合）。単独再実行 4 passed。原因は既存 `subprocess.py` の timeout race であり、本ランの変更由来ではない。最終全 suite は全緑。
- 試験プロセス残存: `pgrep -fl 'time[.]sleep\(3600\)|pytest|retryloom-replay|sandbox-exec'` → 一致なし。

## 変更ファイル一覧

- 新規: `src/retryloom/replay/host_protocol.py`、`src/retryloom/replay/host_boundary.py`、`src/retryloom/replay/host_sandbox.sb`、`tests/test_host_protocol.py`、`tests/test_host_supervisor_ipc.py`、`tests/test_host_boundary.py`、`tests/test_host_deployment_pin.py`
- 変更: `src/retryloom/replay/host_supervisor.py`（stop receipt 拡張 + IPC ループ）、`tests/test_host_supervisor_macos.py`、`src/retryloom/replay/host_policy.py`（deployment pin）
- 記録: `BOUNDARY_STAGE1_OJ1_DECISION_20261204.md`（Phase 0、既存）

## 段1受入条件表

| 受入条件（§9.2 完了条件） | 状態 | 根拠 |
|---|---|---|
| §7.1 改竄・不在・自己申告偽装・IPC再使用を拒否 | 充足（合成） | host_protocol の strict schema/seq/lease、host_policy の独立 pin、host_boundary の exact-instance lease。合成・単体試験のみ |
| §7.2 offline 正負操作が同じ profile で成立 | 未達 | 同一 profile（provider と同一 outbound 許可）の正負 probe は未実施。network deny profile の負試験のみ実測 |
| 実機確認なしの platform は ready=false | 充足 | `require_execution_ready` は fail-closed、probe なしで lease を発行しない |
| trust manifest は実装完成時の bytes にのみ更新 | 未達 | manifest は所有者採用前のため作成していない |
| 配備値の測定 | 実測のみ（採用なし） | OS/sandbox-exec/native Codex/codex.js/node/python/git/sh の sha256 を測定。承認記録・deployment は不存在 |
| 完成実装 | 部分 | supervisor IPC ループ・transport/boundary・pin 検証器は実装。Runner 配線（§9.3 段2）と実機 probe は未実施 |
| 実機 probe | 未達 | 合成 probe のみ。実 Codex nested-sandbox 経路は未検証。OJ-1=B の probe は未実施 |
| 独立 pin 採用 | 未達 | 所有者の別操作による採用が前提で、本ランでは行わない |
| 別途実走承認（live replay） | 未達 | 本ランで実施しない |

**段1受入は未達。release は BLOCKED。**

## 残件

1. 完成 SBPL: 固定 Python/Codex の runtime/library closure 採取・削減・レビュー、最小 system IPC allowlist の確定。所有者採用の deployment が先に必要。
2. 実機 probe: 実 Codex の local nested-sandbox 経路で同一 profile の正負試験。native CLI は本ラン対象外（dispatch-free）。
3. 独立 deployment pin 採用: 所有者が `~/.config/retryloom/host-approvals/<id>.json` と `WORK/source/deployment.json`、`host_supervisor_manifest.json` を別操作で作成・採用する。
4. Runner 配線（§9.3 段2）: `HostSupervisedBoundary` の明示構築、host 直接 `execute_process` 経路の削除。段2 なので本ラン対象外。
5. 別途の所有者承認を得た live replay。

## commit

Phase 単位で commit した（push はしていない）。ステージングは本タスクの変更ファイルのみ明示パス指定（`git add -A` / `git add .` 不使用）。

- `c97aff3` feat(replay): add stage-1 strict IPC contract and limited-PGID stop receipt
- `ff109f1` feat(replay): supervisor IPC loop and controller transport/boundary
- `7164c76` feat(replay): independent deployment pin validators
- `8ee05e0` docs(replay): stage-1 SBPL template and implementation report

後続のレビュー反映（deployment pin の TOCTOU/型検査の強化、`host_boundary` の `read_frame_line` 化・stderr DEVNULL、native Codex hash の再測定、合成 Python closure の採取反映、本報告書の事実訂正）は上記4 commit より後の作業ツリー変更として残っている。
