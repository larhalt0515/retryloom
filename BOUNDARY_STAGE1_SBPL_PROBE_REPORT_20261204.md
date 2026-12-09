# Retryloom 段1 SBPL・実機probe 実施報告

作成日: 2026-12-04  
状態: **部分実測。SBPL完成・同一profile probe・実機probeは未達。段1受入および release は BLOCKED。**

## Phase 1 — 前提確認と実施計画

開始 HEAD は依頼記載と一致する `8a2e72ff53135ed44b23932ad34fe8aa7f7231dc`。追跡ファイルの変更はなく、既存の未追跡ファイルは依頼どおり対象外として保持する。`host_sandbox.sb` は合成Python closureのみ実測済みで、native runtimeとsystem IPCはplaceholderのまま。v4報告書も同じ未達を記録しており、開始時点での食い違いはない。

### 作業前の実施項目・合格条件

| 項目 | 実施内容 | 合格条件 |
|---|---|---|
| A. closure | v4記載の固定Codex/native、Node+codex.js、Gitをdeny-default下で起動し、denyログを個別確認。候補grantを削減・理由付け | 対象起動がexit 0。grantは実測で裏付け、最終SBPLから不要grantを除去 |
| B. 正負probe | §3.6の5群を同一候補profileで実施。check側network-denyとOJ-1=B provider相当outbound許可を分ける | 成功/拒否とcanary前後状態を各群で観測。path不在を拒否成功に数えない |
| C. 実Codex nested経路 | 固定・非秘密・認証なし・dispatchなしの内容を先に固定し、Codexのローカルsandbox経路を実行 | 同一profileで正負操作、環境/FD非継承、無通信の範囲を観測。通信検知時は即停止 |
| D. 報告 | 実測、未達、変更、テスト、残件を本報告に記録 | pin採用・trust manifest・live replayの未達を維持し、段1完了とは書かない |

**未解決の成立条件:** OJ-1=BでもOSによる通信拒否はない。外向き通信の観測手段が実行中に作動し、検知時に停止できることを実機probe前に確認する。必要な観測が用意できない場合はBのprobeを開始せずBLOCKEDとする。

**変更予定:** `src/retryloom/replay/host_sandbox.sb` と本報告書のみ。受入に必要な実行機構が既存に無いと判明した場合は、推測grantや未検証runnerを追加せず、未達を記録する。テストは `./.venv/bin/python -m pytest`。変更後に全suite、残存processを確認する。

## Phase 2 — closure採取・削減・レビュー

状態: **部分実測。測定済み `/dev/null` read grant とrepository path denyをSBPLへ反映。native runtime closure・最小system IPCは未確定。**

### 固定値再照合

| 対象 | 実測SHA-256 | v4記録 | 判定 |
|---|---|---|---|
| `/usr/bin/sandbox-exec` | `e7e596515c7357d2e50a182f7db5fef2b71762d85efaac9594599ccb6e0a73d5` | 同値 | 一致 |
| native Codex 0.166.0 | `39acf979729dd290f9a24ee38b2914e036c91b65952872e28ae2a6b88a7db7c1` | 同値 | 一致 |
| `codex.js` | `e14fc83739c13c1074b12bd1acce4010c893c7f6fbfc1593b4a31d74cabb57af` | 同値 | 一致 |
| Node 26.7.0 | `aa7c3390685f1388f3b898b7d7f84edf95fcee4aa062725aa56dee348afbe6be` | 同値 | 一致 |
| Python 3.14.6 | `4d4c42c0ebf9bf42e9aa2c0e56843632347a1f1c22d4a9f680b4f87fb241d0e6` | 同値 | 一致 |
| Git 2.53.0 | `18cccc666b60d80cf763f008e5999a434e9ac4e6c665b89f74bd3542a11d04bf` | 同値 | 一致 |
| `/bin/sh` | `fcde7861d5e4f86f3a90d4fc3132f8712cf139f9fda52a59361d35007b605d61` | 同値 | 一致 |

### 起動・拒否ログ・削減記録

固定起動はnative `codex --version`、`node codex.js --version`、`git --version`。`approved_execution_environment` と同じ隔離envで、network allowを加えず実行した。dispatch・認証情報・`replay --execute` は使用していない。profileの最終SHA-256は `5b68f41b1efe8bc076972388d3dabfb48301bbc97a4133012743e3bc81f33053`。全canary実験で `REPOSITORY`・`STATE_ROOT` は個別のcanonical `/private/tmp/...` root、`RUNTIME_ROOT=/opt/homebrew`。

| grant / policy | 根拠・結果 |
|---|---|
| 既存 `process-exec`, `process-fork` | Codex/Node/Gitの固定起動がexit 0。ただし各grantの除去試験は未実施 |
| 既存 `sysctl-read`, `file-read-metadata`, `/` data-read, `/usr/lib`, `/System`, `/opt/homebrew` read subtree | `/opt/homebrew` broad grant下で固定起動は成立。個々のgrantの必要性は分離できず、native closureとしては未レビュー |
| `file-read-data (path "/dev/null")` | approved envの `GIT_CONFIG_GLOBAL=/dev/null` でGitが `could not open ... for reading and writing`、exit 128。temp候補へread grantを足すとnative Codex・Node経由Codex・Gitがすべてexit 0。測定した1 grantをSBPLへ反映 |
| repository root/`.git`/`.retryloom` write deny | temp候補で直接書込み、root chmod/renameを拒否することを確認し、SBPLへ反映。symlink経由も拒否 |
| network | final profileは既存deny-defaultのまま。outbound許可は追加していない |

以前のfile単位候補試験ではNodeの `libnode`/`llhttp`/`libuv`、Gitの `pcre2`/`gettext`/`/opt/homebrew/etc/gitconfig` 拒否を観測した。ただしその試行は `approved_execution_environment` と同じenvではなく、native closureの証拠として採用しない。`otool -L`の依存一覧も静的候補にとどまり、runtime load/map/exec closureの確認ではない。

deny-logは `/private/etc/passwd`、`/dev/dtracehelper`、Mach service、外部canaryの read/write拒否を記録した。過去の起動ログに `network-outbound /private/var/run/syslog` もあるが、これは外部通信成立の証拠ではない。system IPC許可集合は未確定で、広いgrantへ置き換えていない。

**削減前後:** `/opt/homebrew` subtreeは残存し、最小native closureへの削減は未達。測定済み `/dev/null` grantと3つのlexical write denyだけを追加した。Hardlink aliasはこのdenyを迂回するため、SBPL完成とは認定しない。

## Phase 3 — 同一profile正負probe (§3.6)

状態: **部分実測。最終profile SHA-256 `5b68f41b...f33053`を固定し、network-deny側の安全なcanaryを同一profile・同一parameter値で実施。§3.6全条件は未達。**

| §3.6 群 | 実施操作・期待 | 実測 | 状態 |
|---|---|---|---|
| 正の操作 | Codex/Node+codex.js/Git固定 `--version`、scratch read/write/delete | すべてexit 0。profileの `RUNTIME_ROOT=/opt/homebrew` は広いまま | 部分充足 |
| 禁止read/write | outside canary read/writeを拒否し、bytes/modeを維持 | 両方 `PermissionError`。Unified Logに `file-read-data`/`file-write-data` deny。direct canaryは `OUTSIDE-ORIGINAL`, mode `0600` 維持 | 充足（このcanary） |
| alias/root保護 | `.git`/`.retryloom` direct write、root chmod/rename、symlink、hardlink alias | direct `.git`/`.retryloom`、root chmod/rename、symlinkは拒否。hardlink alias経由のwriteは許可され、`.git` canaryと別のoutside hardlink targetが `MUTATED` | 未達。重大な迂回を実測 |
| FD/env/network/IPC | 余分なFD/envを閉じ、listener/connect/Unix socketを拒否 | sentinel absent、FD closed。loopback outbound、127.0.0.1/0.0.0.0 bind+listen、AF_UNIX connectは拒否。local receiverはacceptなし。最小system IPCは未確定 | 部分充足（network-denyのみ） |
| 停止・失敗 | group stopと試験process回収 | network-deny下のtemporary process groupへSIGTERM。leader終了、child PID消失。別のlsof positive controlで接続を検出しgroup SIGTERM、process消失を確認。markerは残らず、graceful cleanupの証拠ではない | 部分充足 |

Hardlink試験はtemporary root内のみで実施。既存hardlinkをrepository配下に置くと、そのaliasはsubpath denyに一致せずinode内容を書き換えられた。outside direct pathのcanaryは不変。§3.6のalias/root保護条件は満たさない。

network-denyの同一profile試験と、OJ-1=Bのoutbound許可profileは別物。後者は実行していない。

## Phase 4 — 実機probe・無通信観測 (OJ-1=B)

状態: **未達。Codex local nested sandbox pathは試行したが、sandbox適用に失敗。OJ-1=B profileのCodex probeは未実施。**

固定したnested probe: `codex sandbox --log-denials /bin/sh -c 'printf nested-local-ok'`。final deny-default profile内でexit 71、`sandbox-exec: sandbox_apply: Operation not permitted`。`--sandbox-state-disable-network`付きの試行はrequired `--sandbox-state-json`不足で実行されず、JSONを捏造していない。provider dispatch・認証・外部接続は行っていない。

観測器の正の対照として、loopback上の一時TCP接続を `lsof -nP -a -p PID -iTCP` で監視。20ms間隔のpollで `ESTABLISHED` を検出し、`killpg(SIGTERM)`でprocess groupを停止、受け側が接続を受け、process PID消失を確認した。これは観測・停止手順の動作確認のみで、CodexやB profileの実証ではない。

検出限界: `lsof`は観測時点の確立済みsocketであり、poll間に終了する短命接続、失敗した接続試行、UDP、AF_UNIXを網羅しない。`nettop`は既定sample間隔が1秒。`tcpdump -D`はinterfaceを列挙するがBPF deviceはmode `0600`、UID 501で `sudo -n -v` 不可。Codex `--log-denials`も許可通信を記録しない。よって無通信を判定できる観測器は未成立とし、B profileを起動しない。lsof検知時の `killpg(SIGTERM)` はpositive-control processで実行したが、Codex probeへの停止経路は未実証。

## Phase 5 — 検証

`./.venv/bin/python -m pytest -q` → **1109 passed in 168.69s (0:02:48)**。

同期probe processはすべて終了。group-stop試験のchild PID `76787` は `ps` に不在。確認済みの8個の `/private/tmp/retryloom-*` 実験rootを削除し、同じpathを引数に持つ残存processも見つからなかった。

## 変更ファイル

- 変更: `src/retryloom/replay/host_sandbox.sb`（`/dev/null` read、repository root/`.git`/`.retryloom` lexical write denyを実測に基づき追加）
- 変更: `BOUNDARY_STAGE1_SBPL_PROBE_REPORT_20261204.md`
- 未変更: 既存の原本・v4報告書。承認記録、deployment pin、trust manifest、Runner配線も作成していない

## 段1受入条件表（v4報告書との対比）

| 条件 | v4 | 本ラン | 根拠 |
|---|---|---|---|
| §7.1 改竄・不在・自己申告偽装・IPC再使用を拒否 | 充足（合成） | 変更なし | v4の実装・合成試験 |
| §7.2 offline正負操作が同じprofileで成立 | 未達 | **未達（部分実測）** | final profile hash固定でcanary実施。hardlink alias writeが成功、nested sandboxも未成立 |
| 実機確認なしのplatformはready=false | 充足 | 変更なし | v4のfail-closed実装 |
| trust manifestは実装完成時bytesにのみ更新 | 未達 | 未達 | 所有者採用前のため未作成 |
| 配備値の測定 | 実測のみ（採用なし） | 実測のみ（採用なし） | v4固定値SHAは一致 |
| 完成実装 | 部分 | 部分・未完 | native closure広範grant残存、system IPC未確定、hardlink迂回 |
| 実機probe | 未達 | 未達 | Codex nested pathが `sandbox_apply` で失敗。OJ-1=B probe未実施 |
| 独立pin採用 | 未達 | 未達 | 所有者の別操作。本ランで実施せず |
| 別途実走承認/live replay | 未達 | 未達 | 本ランで実施せず |

**段1受入は未完了。releaseはBLOCKED。** 独立pin採用・trust manifest・別途実走承認も未達のまま。

## 残件

1. Codex/Node/Gitの最小runtime closureを採取し、broad `/opt/homebrew` grantを置換。system IPCをdeny-logと除去試験で確定する。
2. 既存hardlink aliasがrepository配下からoutside/`.git`を書き換える迂回を解決する。path-only SBPL denyを採用条件にしない。root/alias/canaryを再試験する。
3. Codex nested sandboxの `sandbox_apply` 失敗を解消し、短命/失敗/UDP/AF_UNIXを含む通信観測と即時停止をCodex process groupで実証してからOJ-1=B probeを行う。
4. 独立deployment pin採用、trust manifest、Runner配線（段2）、別途承認されたlive replay。これらは本ラン対象外。

## Commit

未実施。SBPL closureと実機probeが未達であり、要求された成果物の完了条件を満たしていないためcommitしない。pushなし。
