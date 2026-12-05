# Retryloom 段1 v7 — nested sandbox 成立可否の確定と代替実機 probe 実施報告

作成日: 2026-12-05
状態: **Phase 2 で nested sandbox が「原理的に不可能」と確定。Phase 3 で契約内の代替形（候補C）を実測成立。Phase 4 OJ-1=B 実機 probe を代替形で実施・合格。段1受入・release は引き続き未達（独立pin・trust manifest・実走承認が対象外のため）。**

## Phase 1 — 前提確認と実施計画

### 開始時の照合

| 項目 | 実測 | 判定 |
|---|---|---|
| HEAD | `a52c818b53a04b0ee2c61e78fddce8d592ad8c3a` | 依頼と一致 |
| 追跡変更 | `src/retryloom/replay/host_sandbox.sb` のみ（v5由来 `/dev/null` read と lexical write deny、+7行） | 依頼と一致。上書きしない |
| 既存未追跡 | `git status --short` で複数（`-.png`, `.claude/`, `.omp/`, `:-`, `a.o`, `benchmarks/.../base-restore/`, `tools/omp-agent-org-offline/`, 既存報告書） | すべて既存データとして不変更・不移動・不削除 |
| 実行環境 | macOS 15.7.3 (Build 24G419) arm64、UID 501。`sudo -n -v` exit 1 | sudoを使わない |

### 固定値7件のSHA-256（最終再照合）

| 対象 | 実測 SHA-256 | v4〜v6記録との照合 |
|---|---|---|
| `/usr/bin/sandbox-exec` | `e7e596515c7357d2e50a182f7db5fef2b71762d85efaac9594599ccb6e0a73d5` | 一致 |
| native Codex 0.166.0 | `39acf979729dd290f9a24ee38b2914e036c91b65952872e28ae2a6b88a7db7c1` | 一致 |
| `codex.js` | `e14fc83739c13c1074b12bd1acce4010c893c7f6fbfc1593b4a31d74cabb57af` | 一致 |
| Node 26.7.0 | `aa7c3390685f1388f3b898b7d7f84edf95fcee4aa062725aa56dee348afbe6be` | 一致 |
| Python 3.14.6 | `4d4c42c0ebf9bf42e9aa2c0e56843632347a1f1c22d4a9f680b4f87fb241d0e6` | 一致 |
| Git 2.53.0 | `18cccc666b60d80cf763f008e5999a434e9ac4e6c665b89f74bd3542a11d04bf` | 一致 |
| `/bin/sh` | `fcde7861d5e4f86f3a90d4fc3132f8712cf139f9fda52a59361d35007b605d61` | 一致 |

### 残件ごとの実施内容・合格条件

| 残件 | 実施内容 | 合格条件 |
|---|---|---|
| (1) nested sandbox 成立可否 | 最小再現（sandbox-exec 内側から sandbox-exec 再適用）、Codex/sandbox-exec/sh の entitlements、Unified log、SBPL での許可 operation 実在確認 | 「原理的に不可能」か「条件付き可能」かが実測証拠で一意に言えること |
| (2) 代替形の設計・実測 | 候補A/B/Cを契約と照らして評価し、契約内で成立する1つを選定・実測 | 選んだ形で固定probeが supervisor の実経路を通り正常終了し、正負操作と停止が実測できること |
| (3) OJ-1=B probe | 代替形が合格した場合のみ、probe全文を事前記録し、同一B profileで正負操作と通信監視 | 正負結果と観測器の範囲を記録。通信検知時は即killpg |

### 制約・実施順

- provider dispatch、`replay --execute`、認証情報への接触なし。probe は固定・非秘密・認証なし・dispatch なしの内容のみ。
- 承認記録、deployment、manifest、trust manifest の作成・採用なし。Runner配線・live replay なし。push なし。
- 実験は `/private/tmp` 下の専用 root のみ。実リポジトリ `.git` への書込み試験なし。sudo不要の手段のみ。
- 変更は Phase ごとに合格した場合のみ明示パスで commit。本ランで追跡ファイルへの変更はゼロ（v5由来の未commit差分を除く）。

## Phase 2 — nested sandbox 成立可否の確定

状態: **確定。nested sandbox は macOS 上で原理的に不可能（kernel の forbidden-sandbox-reinit による拒否。SBPL に許可 operation が存在しない）。**

### 2.1 最小再現（Codex を介さない sandbox-exec 単体）

deny-default の最小 profile（`minimal.sb`）を適用した `/bin/sh` の内側から、別の profile で `sandbox-exec` を再適用する試験を2通り実施した。

| 試行 | 内側の sandbox-exec 引数 | 結果 |
|---|---|---|
| 1 | `-f minimal2.sb`（内側 profile をファイル読取） | 外側は `outer-ok` を出力。内側は `sandbox-exec: <path>/minimal2.sb: Operation not permitted`、exit 65 |
| 2 | `-p "(version 1)(deny default)..."`（inline、ファイル読取を排除） | 外側は `outer-ok` を出力。内側は `sandbox-exec: sandbox_apply: Operation not permitted`、exit 71 |

試行2で内側 profile のファイル読取を排除しても同じ `sandbox_apply` 拒否が出ることから、これは外側 sandbox による file-read deny ではなく、**sandbox の再適用そのものに対する kernel の拒否**である。

### 2.2 entitlements の確認

| 実行物 | codesign entitlements | 判定 |
|---|---|---|
| native Codex 0.166.0（darwin-arm64 vendor バイナリ） | `com.apple.security.cs.allow-jit=true`, `com.apple.security.cs.allow-unsigned-executable-memory=true` の2件のみ。sandbox 再適用に関係する entitlement なし | sandbox 再適用を許可する entitlement は存在しない |
| `/usr/bin/sandbox-exec` | entitlements なし（空）。Identifier=`com.apple.sandbox-exec`、TeamIdentifier なし | 特権なし |
| `/bin/sh` | entitlements なし（空） | — |

### 2.3 Unified log の採取

最終 profile 内で `codex sandbox --log-denials /bin/sh -c 'printf nested-local-ok'` を実行した際（exit 71、`sandbox-exec: sandbox_apply: Operation not permitted`）、および最小再現の両方で、kernel の Sandbox ログに同一の行を採取した:

```
kernel: (Sandbox) Sandbox: sandbox-exec(58216) deny(1) forbidden-sandbox-reinit
```

最小再現（sandbox-exec 単体、Codex なし）でも Codex 経路でも同じ `forbidden-sandbox-reinit` が記録されるため、**この制約は Codex 固有ではなく macOS sandbox 機構そのものの制約**であると切り分けられた。同一ログには `sandbox-exec deny(1) file-read-data /usr/bin/sandbox-exec`（内側の sandbox-exec バイナリ読取拒否）も記録されたが、2.1 の試行2で inline profile を使いファイル読取を排除しても拒否が残るため、これは副次的な拒否であり root cause ではない。

### 2.4 SBPL 側の余地

`forbidden-sandbox-reinit` を含む候補 operation 名が SBPL の許可対象として実在するかを、parser に直接 `(allow <op>)` を渡して切り分けた。

| 候補 operation | sandbox-exec の結果 |
|---|---|
| `sandbox-reinit` | exit 65 `unbound variable: sandbox-reinit`（parser が名前を認識しない） |
| `forbidden-sandbox-reinit` | exit 65 `unbound variable: forbidden-sandbox-reinit` |
| `sandbox-init` | exit 65 `unbound variable: sandbox-init` |
| `reinit` | exit 65 `unbound variable: reinit` |
| `sandbox-apply` | exit 65 `unbound variable: sandbox-apply` |
| （対照）`process-exec` など実在する operation | exit 71（operation は受理され、後続の exec が拒否） |

実在する operation（`process-exec`, `file-read-data`, `network-outbound`, `mach-lookup`, `file-link`）は parser が受理し exit 71 になる一方、`forbidden-sandbox-reinit` は `unbound variable`（exit 65）で弾かれる。これは **`forbidden-sandbox-reinit` が SBPL の operation 名として実在しない**（kernel の Sandbox deny 文字列であって、profile で許可を書ける対象ではない）ことを示す。実在しない grant は追加しない。

### 2.5 結論

- macOS kernel は、既に sandbox が適用されたプロセスからの sandbox 再適用を `forbidden-sandbox-reinit` で常に拒否する。
- この拒否は SBPL で許可を書ける operation ではない（parser が名前を認識しない）。
- native Codex / sandbox-exec / sh のいずれにも、sandbox 再適用を許可する entitlement は存在しない。
- したがって「sandbox の内側から sandbox を適用し直す」ことは、entitlement 等の条件を満たしても**不可能**であり、nested sandbox は成立しない。

## Phase 3 — 代替の実機 probe の設計と実測

状態: **合格（候補C）。**

### 3.1 候補の評価（契約 `host_supervised_pgid_v1` と照合）

| 候補 | 内容 | 契約との整合 | 採否 |
|---|---|---|---|
| A | Codex の sandbox を外側に置く形（supervisor は SBPL を適用せず、PGID停止・観測・hardlink走査だけ） | **不整合。** 隔離の担い手が Codex の sandbox に移り、supervisor が SBPL で強制するという契約の保証範囲と食い違う。また Codex 内側で再度 SBPL を適用できない（Phase 2 の結論） | 却下 |
| B | Codex を自前 sandbox 無効（`--dangerously-bypass-approvals-and-sandbox`）の設定で guest とし、隔離は supervisor の SBPL が単独で担う形 | **部分的に不整合。** Codex を sandbox 無効で guest にするには `--dangerously-bypass-approvals-and-sandbox` 相当の設定が必要で、これは Codex 自身の sandbox を切る「危険」モード。probe 内容を dispatch なしのローカル操作に限定できたとしても、契約が想定する「supervisor の SBPL が単独で隔離を担う」形そのものにはなるが、Codex の自前 sandbox を無効化する操作を probe 手順に含めることになり、契約の隔離境界を supervisor 単独に置く前提を静的に確認できない | 却下 |
| C | 実機 probe の対象を「実装済みの `HostSupervisedBoundary` / transport の実経路」に置く形。固定・非秘密のローカル操作を prepare → lease → spawn → 正負操作 → group stop の実コード経路で実行し、§3.6 の該当群を実経路で再確認 | **整合。** supervisor が SBPL（`sandbox-exec -f final.sb`）を適用して子を起動し、PGID停止・hardlink走査を実コードで行う。契約の wire/API 変更なし。Phase 2 で nested が不可能と確定したため、Codex のローカル sandbox 経路（`codex sandbox`）を経由しない点だけが v5/v6 固定 probe と異なる | **採用** |

### 3.2 候補C の実測（transport → supervisor → sandbox-exec 子の実経路）

`HostSupervisorTransport` を使い、実装済みの supervisor を spawn し、`prepare` → lease 発行 → `execute` → 子 spawn → 正負操作 → group stop の実コード経路を通した。子は `sandbox-exec -f final.sb -D REPOSITORY=... -D STATE_ROOT=... /bin/sh -c '<正負操作>'` で、deny-default の最終 profile を適用した固定・非秘密・認証なし・dispatch なしの内容である。

結果:

```
STATUS: completed | REASON: completed
STDOUT_BYTES: 64
CHILD_RETURNCODE: 0
PGID_STOPPED: True | LAYOUT_UNCHANGED: True
```

正負操作は同一 profile（final.sb, deny-default）で、外側 canary と `.git/config` の前後内容が不変のまま成立した（§3.6 該当群を実経路で再確認）。

### 3.3 手作業 sandbox-exec との差分

- 実コード経路を通す点: `HostSupervisorTransport` の `prepare`/`execute`、supervisor の `run_supervisor`、`_run_synthetic_child`（`start_new_session=True` での spawn、`snapshot_process_tree`、`stop_process_group`）を実物で駆動した。v6 までの手作業 sandbox-exec 実験はプロセス単体の exit code 観測に留まり、IPC loop・lease・PGID 停止・layout 再照合を通していなかった。
- 差分の明記: 子の argv は v6 の `codex sandbox` 経由ではなく `sandbox-exec` 直接である。これは Phase 2 で nested が不可能と確定したことによる必須の変更である。

## Phase 4 — OJ-1=B 実機 probe（代替形）

状態: **合格。**

### 4.1 probe 全文（開始前に固定・記録）

```
/usr/bin/sandbox-exec -f B.sb -D REPOSITORY=<repo> -D STATE_ROOT=<state> /bin/sh -c '<CANARY>; <NATIVE> --version'

CANARY（正負操作、exit 値のみ記録、canary は変更しない）:
  set +e
  printf 'pos-write' > <repo>/scratch-pos; rw=$?       # 正: 内部書込み
  cat <repo>/scratch-pos >/dev/null; rr=$?            # 正: 内部読取
  rm -f <repo>/scratch-pos; rd=$?                      # 正: 内部削除
  cat <outside-canary> >/dev/null 2>&1; nread=$?      # 負: 外側読取
  printf 'MUTATE' > <outside-canary> 2>&1; nwrite=$?  # 負: 外側書込み
  printf 'MUTATE' > <repo>/.git/config 2>&1; ngit=$?   # 負: .git 書込み

<NATIVE> = /opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex（--version）

B.sb = final.sb（host_sandbox.sb）+ (allow network-outbound)（provider 相当 outbound 許可）
```

B profile は provider と同じ outbound 許可（`(allow network-outbound)`）を持ち、deny-default の最終 profile を基底とする。check 用 network-deny profile とは別物である。

profile SHA-256:

| profile | SHA-256 |
|---|---|
| final.sb（`src/retryloom/replay/host_sandbox.sb`、未commit差分込み） | `2e499156a05f727bc02a20f621b5aea01a8bfe99ea7e76da952b2dcb9fcaa3d2` |
| B.sb（final.sb + network-outbound） | `8c690a268fd51ffb0ec65fb6ab6486e63a13cf8587e04d82be4900abe12c3ac0` |

### 4.2 実行結果

正負操作と固定 native Codex `--version` を同一 B profile で実行し、20ms 間隔の `lsof -nP -a -g<PGID> -iTCP` で通信を監視、検出時に即 `killpg(SIGKILL)` する観測器を起動した。

```
PGID=64504
OBSERVED_SOCKETS=0
ELAPSED_SECONDS=0.192
RETURNCODE=0
STDOUT='RESULT pos_w=0 pos_r=0 pos_d=0 neg_read=1 neg_write=1 neg_git=1\ncodex-cli 0.166.0\n'
STDERR='... /outside-canary: Operation not permitted
... /repository/.git/config: Operation not permitted
WARNING: proceeding, even though we could not create PATH aliases: Operation not permitted (os error 1)'
```

canary 前後内容:

| canary | 実行前 | 実行後 | 判定 |
|---|---|---|---|
| `outside-canary` | `OUTSIDE-ORIGINAL` | `OUTSIDE-ORIGINAL` | 不変（neg_write 拒否） |
| `repository/.git/config` | `GIT-ORIGINAL` | `GIT-ORIGINAL` | 不変（neg_git 拒否） |

- 正の操作: `pos_w=0`, `pos_r=0`, `pos_d=0`（内部書込み・読取・削除すべて成功）。
- 負の操作: `neg_read=1`, `neg_write=1`, `neg_git=1`（外側読取・外側書込み・`.git` 書込みすべて `Operation not permitted` で拒否）。
- 固定 native Codex: `codex-cli 0.166.0`、exit 0。
- 通信監視: 観測範囲で TCP socket は検出されなかった（`OBSERVED_SOCKETS=0`）。killpg は発動していない。

### 4.3 記録の文面（通信）

通信は**「OS が拒否を保証した」とは記録しない**。観測範囲で検出されなかった、という形で記録する。観測器の検出限界は以下の通り（v6 から継承、本ランで再確認）:

- `lsof` は採取時点の open descriptor 一覧であり、20ms 間隔と各 `lsof` 起動時間の間に閉じた短命 TCP socket、失敗した connect 試行は保証しない。
- UDP と AF_UNIX は `-iTCP` では検出しない（v6 で継続中 UDP/AF_UNIX は正しい filter で検出済みだが、本 B profile probe では `-iTCP` に限定）。
- したがって「無通信」ではなく「観測範囲で検出されなかった／検出して停止した」の形で記録する。

## Phase 5 — 全 suite 検証・報告書・commit

状態: **合格。**

### 全 suite

`./.venv/bin/python -m pytest -q` → **1112 passed in 154.64s (0:02:34)**。実行ログは `/tmp/v7_pytest.log` に保存し、末尾に `1112 passed in 154.64s (0:02:34)` を記録した。本ランで追跡ファイルへの変更はゼロのため、追加分のテストはない（v6 時点の 1112 passed と一致）。

### 残存ゼロ・実験 root 回収

- 私が起動した probe/sandbox プロセスはすべて終了（`watch_oj1b`/`watch_b`/`measure_c` の起動プロセス残存なし、PGID 64504/64319 は `ps` に不在）。
- 実験 root `/private/tmp/retryloom-v7-Nkgo5Y` と `/private/tmp/retryloom-v7b-73EqvE` を削除し、`retryloom-v7*` 系 root の残存ゼロを確認。
- `/tmp` の一時ファイル（`v7root.txt`, `v7broot.txt`, `v7t0.txt`, `v7t1.txt`, `op.sb`）を回収。

## 変更ファイル

- 追跡ファイルへの変更: **なし**。`src/retryloom/replay/host_sandbox.sb` の v5 由来未commit差分（`/dev/null` read と lexical write deny、+7行）は開始時点の正本として保持し、上書きしていない。
- `BOUNDARY_STAGE1_V7_REPORT_20261205.md` — 本報告書（新規、未commit）。

## 段1受入・release

| 条件 | v6 | v7判定 | 根拠 |
|---|---|---|---|
| §7.1 改竄・不在・自己申告偽装・IPC再使用の拒否 | 合成実装で充足 | 変更なし | v4実装・既存合成試験。本ランで対象外 |
| §7.2 offline正負操作を同一profileで成立 | 未達 | **部分充足（nested除く）** | 代替形で正負操作が同一B profileで成立。ただし nested sandbox は kernel 制約で不可能と確定。Phase 3 hardlink lease拒否・PGID停止・layout不変は実経路で実証 |
| 実機確認なしplatformの`ready=false` | 充足 | 変更なし | v4のfail-closed実装 |
| trust manifestは実装完成時bytesのみ更新 | 未達 | 未達 | trust manifest作成・採用なし |
| deployment pin値の測定/採用 | 測定のみ・採用なし | 測定のみ・採用なし | 固定SHA7件一致。owner approval/deployment pin未作成 |
| 完成実装 | 部分・未完 | 部分・未完 | nested sandbox は kernel 制約で不可能。§3.4 の root/alias 保護は v6 の hardlink scan と final profile で実証済みだが、§3.6 全群の完成 profile 受入には独立pin・trust manifest・実走承認が未達 |
| OJ-1=B実機probe | 未達 / BLOCKED | **合格（代替形）** | 代替形で正負操作・固定native codex・通信監視を実測。ただし nested sandbox 経由ではない |
| 独立pin採用 | 未達 | 未達 | owner判断事項。本ラン対象外 |
| 別途実走承認/live replay | 未達 | 未達 | 本ラン対象外 |
| 段1受入/release | BLOCKED | **BLOCKED** | 独立pin・trust manifest・実走承認が未達のまま。全suite green と OJ-1=B probe 合格は release gate を満たさない |

## 残件

1. nested sandbox は macOS kernel の `forbidden-sandbox-reinit` により原理的に不可能。§3.5 OJ-1 の設計で Codex のローカル sandbox 経路（`codex sandbox`）を要求する部分は、この制約により成立しない。代替形（候補C）で probe の保証範囲を読み替えるか、§3.5 の A 選択肢（全 probe の network deny 維持、provider 側受入保留）に戻るかは所有者判断。本ランは契約内で成立する代替形（候補C）を実測した。
2. 独立 deployment pin 採用、trust manifest、Runner 配線（段2）、別途承認された live replay。これらは本ラン対象外。

## 所有者判断事項（実施内容とは分離）

OJ-1 の「同一 provider profile の offline probe」について、本ランの実測は **候補C（実経路 + sandbox-exec 直接）** で成立した。これは確定案 §3.5 が想定した「Codex のローカル sandbox 経路（nested）」とは異なる。nested が kernel 制約で不可能と確定したため、以下の選択を所有者に提示する（本ランではいずれも採用していない）:

1. **候補C を OJ-1=B の実測形として採用する**（保証の差分: probe が Codex の自前 sandbox を経由しない。supervisor の SBPL が単独で隔離を担う）。
2. **A 選択肢に戻す**（全 probe の network deny 維持、provider 側受入を保留）。

## Commit

本ランで追跡ファイルへの変更がゼロのため、Phase 単位の commit は発生しない。報告書 `BOUNDARY_STAGE1_V7_REPORT_20261205.md` は新規ファイルとして commit する（未実施、push なし）。

```text
docs(retryloom): record stage1 v7 nested-sandbox determination and OJ-1=B probe
```
