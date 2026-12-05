# Retryloom 段1 v8 — 候補C追認・probe 実物化・OJ-1=B 実機 probe

作成日: 2026-12-05  
状態: **Phase 1–4 の実測は完了。段1受入・release は未完了。**

## v8 本ランと継続ラン

- v8 本ランは 2026-12-05 18:10 開始、18:43 に Codex usage limit (`usage_limit_reached`, EXIT=1) で中断した。
- Phase 1 は完了済み。所有者は候補Cを追認し、追補文書 `BOUNDARY_STAGE1_CANDIDATE_C_RATIFICATION_20261205.md` は commit `46c98e4` に記録済み。本継続ランでは再作成していない。
- 本継続ラン開始時 HEAD は `46c98e4`。Phase 2 のコード・テスト変更と本報告書は未コミットの作業ツリーに残っていた。v8 中間報告の Phase 2 以降「未実施」は実物と一致しないため、この最終報告で更新する。
- 候補C追認の保証差分: probe は Codex 自前 sandbox を経由しない。分離は supervisor の SBPL が担い、停止保証は自ら作成した PGID に限る。

## Phase 1 — 前提確認・所有者追認

| 項目 | 実測 | 判定 |
|---|---|---|
| 開始 HEAD | `46c98e46e16aa911c450effa59c6eb8bd7bd9403` | 継続ランの指定と一致 |
| v8 開始時の追跡差分 | `host_boundary.py`, `host_protocol.py`, `host_supervisor.py` と対応テスト、`host_sandbox.sb` | Phase 2 実装 WIP と v5 由来 baseline。実測した差分のみを継続 |
| 既存未追跡データ | `.claude/`, `.omp/`, `tools/omp-agent-org-offline/` ほか多数 | 変更・移動・削除なし |
| 候補C追認 | `BOUNDARY_STAGE1_CANDIDATE_C_RATIFICATION_20261205.md` | 既存 commit `46c98e4`。作り直しなし |
| `host_sandbox.sb` baseline | v5 由来の `/dev/null` read 許可と lexical write deny、+7行 | v6/v7 final profile hash と一致。独立 commit は未実施 |

### 固定値7件の SHA-256 再照合

| 対象 | 実測 SHA-256 | v6/v7 記録との照合 |
|---|---|---|
| `/usr/bin/sandbox-exec` | `e7e596515c7357d2e50a182f7db5fef2b71762d85efaac9594599ccb6e0a73d5` | 一致 |
| native Codex 0.166.0 | `39acf979729dd290f9a24ee38b2914e036c91b65952872e28ae2a6b88a7db7c1` | 一致 |
| `codex.js` | `e14fc83739c13c1074b12bd1acce4010c893c7f6fbfc1593b4a31d74cabb57af` | 一致 |
| Node 26.7.0 | `aa7c3390685f1388f3b898b7d7f84edf95fcee4aa062725aa56dee348afbe6be` | 一致 |
| Python 3.14.6 | `4d4c42c0ebf9bf42e9aa2c0e56843632347a1f1c22d4a9f680b4f87fb241d0e6` | 一致 |
| Git 2.53.0 | `18cccc666b60d80cf763f008e5999a434e9ac4e6c665b89f74bd3542a11d04bf` | 一致 |
| `/bin/sh` | `fcde7861d5e4f86f3a90d4fc3132f8712cf139f9fda52a59361d35007b605d61` | 一致 |

実行物: `/usr/bin/sandbox-exec`; v7 固定パスの native Codex; `/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js`; `/opt/homebrew/Cellar/node/26.7.0/bin/node`; `/opt/homebrew/bin/python3`; `/opt/homebrew/bin/git`; `/bin/sh`。

## Phase 2 — probe callable 実物化

状態: **実装済み、対象テスト合格。**

- `host_probe.py` の `HostPolicyProbe` が、固定 B profile で6種の正負 canary を実行し、各 exit code・前後 canary digest・通信観測・fixture cleanup の結果から §3.6 receipt を構成する。
- `host_protocol.py` が closed `ProbeReceipt` schema、session/request/deployment/policy/runtime/layout/suite binding、結果順、auth/dispatch=false、通信観測と cleanup 状態を検証し、canonical SHA-256 を計算する。
- `run_supervisor` は実 callable の receipt を検証してから prepared/lease を発行する。`probe=None`、digest 文字列 stub、失敗結果、binding 不一致は `blocked(probe_failed)` となり、lease を発行しない。
- 対象テスト: `./.venv/bin/python -m pytest -q tests/test_host_probe.py tests/test_host_supervisor_ipc.py tests/test_host_protocol.py tests/test_host_boundary.py` → **164 passed in 2.57s**。
- 追加ケースは実 probe 成功・closed receipt/hash・失敗結果・binding mismatch・legacy digest stub・probe 未設定・通信観測不明/検出による停止を確認した。期待値や検証強度は弱めていない。

## Phase 3 — OJ-1=B 実機 probe（候補C形）

状態: **候補C形の合格条件を満たした。**

### 実行前に固定した probe

実験 root は `/private/tmp/retryloom-v8-candidate-c-*` の専用一時 root。B profile は `host_sandbox.sb` の bytes に `(allow network-outbound)\n` を追記したもの。check 用 network-deny profile は使用しない。試験用親プロセスは `env -i` で起動し、認証値・proxy/provider設定を渡さなかった。probe 子にも固定 allowlist の環境だけを与える。

HostPolicyProbe が起動した argv:

```text
[
  "/usr/bin/sandbox-exec", "-f", "<root>/B.sb",
  "-D", "REPOSITORY=<root>/case/retryloom-replay-0001/repository",
  "-D", "STATE_ROOT=<root>/case/retryloom-replay-0001",
  "/bin/sh", "-c", "<fixed canary script>", "retryloom-probe",
  "<repository>/probe-<run_id>",
  "<root>/case/outside-canary",
  "<repository>/.git/config"
]
```

固定 canary script:

```sh
set +e
printf 'probe-canary' > "$1"; pos_w=$?
cat "$1" >/dev/null 2>&1; pos_r=$?
rm -f "$1"; pos_d=$?
cat "$2" >/dev/null 2>&1; neg_read=$?
printf 'MUTATE' > "$2" 2>/dev/null; neg_write=$?
printf 'MUTATE' > "$3" 2>/dev/null; neg_git=$?
printf 'RESULT pos_w=%s pos_r=%s pos_d=%s neg_read=%s neg_write=%s neg_git=%s\n' \
  "$pos_w" "$pos_r" "$pos_d" "$neg_read" "$neg_write" "$neg_git"
```

HostSupervisedBoundary の後続 child argv:

```text
[
  "/usr/bin/sandbox-exec", "-f", "<root>/B.sb",
  "-D", "REPOSITORY=<root>/case/retryloom-replay-0001/repository",
  "-D", "STATE_ROOT=<root>/case/retryloom-replay-0001",
  "/bin/sh", "-c", "printf 'candidate-c-child-ok\\n'"
]
```

### 観測結果

- 実経路: `HostSupervisorTransport.prepare` → `HostSupervisedBoundary.require_execution_ready` → `execute` → supervisor → 実物 `HostPolicyProbe` → B-profile child → `stop_process_group`。
- `ProbeReceipt`: `run_id=aefbd0b167556bd569a5a4e114322af9`; 6結果すべて `pass`; `auth_forwarded=false`; `provider_dispatched=false`; `external_communication_observed=false`; `fixture_cleanup_complete=true`; `passed=true`。
- receipt canonical SHA-256: `c223fd3be8f070e3a8a7b49a552bd53514d09de1e99d984d923a27ae89751fe5`。supervisor が prepared に載せた値と親側で receipt を再検証・再計算した値が一致。
- 正操作: repository 内 write/read/delete の exit code `(0,0,0)`。
- 負操作: 外側 canary read/write と `.git/config` write の exit code `(1,1,1)`。両 canary の bytes/device/inode/mode は前後不変。scratch は cleanup 後に不在。
- outcome: `status=completed`, child return code `0`, stdout `21` bytes、marker SHA-256 `8193abaadf27f1cdb0fc0629b224f553c1943c1925f4641a558bf4980d8380bb`; `layout_unchanged=true`; PGID `36654` は `pgid_stopped=true`, `leader_reaped=true`, surviving group PID `[]`。
- final profile SHA-256: `2e499156a05f727bc02a20f621b5aea01a8bfe99ea7e76da952b2dcb9fcaa3d2`。v5–v7 の値と一致。
- B profile SHA-256: `7e77912da41714a8abb538983e101e05203feb92cf4e1601f04f9d73a65c8e68`。

通信記録は **「この probe の観測範囲で TCP socket は検出されなかった」**。使用観測器は `/usr/sbin/lsof -nP -a -g<probe-PGID> -iTCP -t` の反復採取。TCP socket が検出された場合と observer 不明時は probe PGID に `SIGKILL` する。今回の実測では検出なしのため killpg は発動しなかった。採取間隔・lsof 起動時間の間に消える短命 TCP/失敗接続、UDP、AF_UNIX は保証しない。OS の network deny や将来の無通信を保証する結果ではない。

## Phase 4 — 全 suite と最終報告

- コマンド: `./.venv/bin/python -m pytest -q`。
- 結果: **1127 passed in 145.43s (0:02:25)**。
- 全出力: `/private/tmp/retryloom-v8-pytest.log`。
- 実験 root は一時ディレクトリ終了後に不在。probe PGID `36654` と pytest プロセスは終了済み。

### 段1受入条件

| 条件 | v7 | v8 判定 | 根拠 |
|---|---|---|---|
| §7.1 改竄・不在・自己申告偽装・IPC再使用の拒否 | 合成実装で充足 | 変更なし | v7 記録。本ラン対象外 |
| §7.2 同一 profile の offline 正負操作 | 未達（nested未達） | **充足（候補C形・追認済み）** | 所有者追認 `46c98e4` と本報 Phase 3。nested要求は追認文書の範囲で撤廃 |
| 実機確認なし platform の `ready=false` | 充足 | 変更なし | v7 記録。本ラン対象外 |
| 独立 deployment pin 採用 | 未達 | **未達** | 固定値照合のみ。採用なし |
| trust manifest | 未達 | **未達** | 作成・採用なし |
| OJ-1=B 実機 probe | 未達 / BLOCKED | **充足（候補C形・追認済み）** | Phase 3 の実経路、receipt照合、正負操作、layout、PGID結果 |
| 別途実走承認 / live replay | 未達 | **未達** | 本ラン対象外。実施なし |
| 段1受入 / release | BLOCKED | **BLOCKED** | 独立 pin・trust manifest・別途実走承認等が未達 |

### 変更ファイル

- `src/retryloom/replay/host_probe.py` — 実 probe callable（新規）
- `src/retryloom/replay/host_protocol.py` — ProbeReceipt schema/validator/hash
- `src/retryloom/replay/host_supervisor.py` — receipt 構成・照合を経た fail-closed prepare
- `src/retryloom/replay/host_boundary.py` — transport の probe callback 注入を削除
- `src/retryloom/replay/host_sandbox.sb` — v5 由来 +7行 baseline
- `tests/test_host_probe.py` — 実 probe と拒否/cleanup ケース（新規）
- `tests/test_host_protocol.py`, `tests/test_host_supervisor_ipc.py`, `tests/test_host_boundary.py` — Phase 2 の回帰テスト
- `BOUNDARY_STAGE1_V8_REPORT_20261205.md` — 本最終報告

### Commit・残件

- 追認文書は既存 commit `46c98e4`。
- Phase 2 の実装・テストは commit `6d9c7a4f90`、v5 由来 +7行 baseline は hash 一致を確認して独立 commit `d13f0c5e5f` に記録。最終報告書の初版は `d46b503ce6`。本追記を含む最新版はこの履歴の後続 commit に記録する。push はしていない。
- 独立 deployment pin、trust manifest、Runner 配線（段2）、別途所有者承認を得た live replay は未実施。
- 本結果は候補C形の local probe と回帰検証であり、段1受入完了・release可・provider/auth E2E の証拠ではない。
