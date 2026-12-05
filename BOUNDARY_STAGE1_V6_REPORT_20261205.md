# Retryloom 段1 v6 — SBPL closure・hardlink・nested sandbox 実施報告

作成日: 2026-12-05  
状態: **Phase 1 前提確認済み。後続 Phase 未実施。段1受入・release は BLOCKED。**

## Phase 1 — 前提確認と実施計画

### 開始時の照合

| 項目 | 実測 | 判定 |
|---|---|---|
| HEAD | `8a2e72ff53135ed44b23932ad34fe8aa7f7231dc` | 依頼と一致 |
| 追跡変更 | `src/retryloom/replay/host_sandbox.sb` のみ。v5の `/dev/null` read grant と3つのpath denyを含む差分 | 依頼と一致。上書きしない |
| 既存未追跡 | `git status --short` で複数存在。`tools/omp-agent-org-offline/` を含む | すべて既存データとして不変更・不移動・不削除 |
| 実行環境 | macOS arm64、UID 501。`sudo -n -v` は失敗（exit 1） | sudoを使わない |
| v5 profile SHA-256 | `5b68f41b1efe8bc076972388d3dabfb48301bbc97a4133012743e3bc81f33053` | 一致 |

### 固定値7件のSHA-256

| 対象 | v6実測 SHA-256 | v5記録との照合 |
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
| (1) runtime closure / system IPC | approved envを固定し、native Codex・Node+codex.js・Gitのdeny-default起動を反復。deny-logでgrant候補を絞り、grantごとに除去→失敗→復帰を記録。IPCもdeny-log対象を個別に除去試験 | `/opt/homebrew` 広域grantなし。3起動すべてexit 0。最終grantすべての必要性を除去試験で裏付け |
| (2) hardlink alias | 契約 `host_supervised_pgid_v1` と既存prepare/supervisor実装を調査し、契約内の最小機構を選定。専用実験rootで`.git`・外側canary aliasを試験し、direct write・symlink・root chmod/renameも再試験 | hardlink aliasの変更を阻止、または検知・停止・証拠記録まで実測。path-only denyを根拠にしない |
| (3a) nested sandbox | v5固定probeをdeny-log下で調査し、不足grantを1件ずつ測定・除去試験 | `codex sandbox --log-denials /bin/sh -c 'printf nested-local-ok'` がexit 0。成立しなければprofileで与えられない制約まで切り分け記録 |
| (3b) 通信観測・停止 | sudoなしの観測候補を実測。Codex型の親→子→孫PGIDでloopback検知からkillpg、全PID消失まで確認 | 観測器の限界を定量記録し、実行中検知とPGID停止の両方を実証。満たさなければPhase 5は開始しない |
| (3c) OJ-1=B | Phase 4全条件を満たす場合のみ、probe全文を事前記録し、同一B profileで正負操作と通信監視 | 正負結果と観測器の範囲を記録。通信検知時は即killpg。Phase 4未達ならBLOCKEDのまま実施しない |

### 制約・実施順

- provider dispatch、`replay --execute`、認証情報への接触なし。固定・非秘密・認証なしprobeのみ。
- 承認記録、deployment、manifest、trust manifestの作成・採用なし。Runner配線・live replayなし。pushなし。
- 実験rootは専用 `/private/tmp` 下のみ。実リポジトリ`.git`へ書込み試験しない。sudo不要の手段だけ使う。
- 変更はPhaseごとに合格した場合のみ明示パスでcommit。未達Phaseの変更はcommitしない。
- 最終試験は `./.venv/bin/python -m pytest -q`。試験プロセスと実験rootの残存ゼロを確認する。

### 初期観測

v5の記録では、広域 `/opt/homebrew` read grantが残存し、system IPC集合未確定、既存hardlink aliasから`.git`およびoutside targetへの書込み成功、nested sandboxが `sandbox_apply: Operation not permitted` で失敗、20ms lsof観測が短命・失敗接続・UDP・AF_UNIXを網羅せず、Codex process group形の停止経路も未実証である。各記録は v5 報告書の該当表に由来し、v6では実測で再確認する。

## Phase 2 — runtime closure / system IPC

状態: **合格。** profileから `/opt/homebrew` の広域read grantと `RUNTIME_ROOT` subtree grantを除去し、固定起動3種・個別grant除去試験を完了。変更ファイル `src/retryloom/replay/host_sandbox.sb`。最終SHA-256: `f39f56d08a4ee97aca4cf2ae71a6cbfe11f7c430c6685a4b8ab4093e729eb719`。

`approved_execution_environment` が生成したtemp HOME/XDG/TMP環境、`PATH=/usr/bin:/bin`、専用 `/private/tmp/retryloom-v6-xvecil8l` root、deny-default profileを使用。固定起動結果: native Codex `codex-cli 0.166.0` exit 0、Node+`codex.js` `codex-cli 0.166.0` exit 0、Git `git version 2.53.0` exit 0。最終profileを直接使った再実行でも3種すべてexit 0。

各path grantを単独で外し、3コマンドすべてを再実行。結果欄は `native / Node / Git` のexit code。すべての行で少なくとも1起動が失敗し、各grantは固定起動に必要だった。

| 個別除去したgrantのpath | exit code |
|---|---|
| `/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js` | `0 / 1 / 0` |
| `/opt/homebrew/Cellar/node/26.7.0/lib/libnode.147.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/llhttp/9.4.3/lib/libllhttp.9.4.3.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/libuv/1.53.0/lib/libuv.1.0.0.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/ada-url/4.0.0/lib/libada.4.0.0.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/simdjson/4.6.4/lib/libsimdjson.33.0.0.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/brotli/1.2.1/lib/libbrotlidec.1.2.1.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/brotli/1.2.1/lib/libbrotlienc.1.2.1.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/c-ares/1.34.9/lib/libcares.2.19.8.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/hdrhistogram_c/0.12.1/lib/libhdr_histogram.6.5.4.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/merve/1.2.2_2/lib/libmerve.1.2.2.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/nbytes/0.1.4/lib/libnbytes.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/libnghttp2/1.71.0/lib/libnghttp2.14.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/libnghttp3/1.19.0/lib/libnghttp3.9.9.1.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/libngtcp2/1.26.0/lib/libngtcp2.16.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/sqlite/3.54.1/lib/libsqlite3.3.54.1.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/libffi/3.8.0/lib/libffi.8.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/uvwasi/0.0.23/lib/libuvwasi.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/zstd/1.5.7_1/lib/libzstd.1.5.7.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/openssl@3/3.6.4_1/lib/libcrypto.3.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/openssl@3/3.6.4_1/lib/libssl.3.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/icu4c@78/78.3/lib/libicui18n.78.3.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/icu4c@78/78.3/lib/libicuuc.78.3.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/brotli/1.2.1/lib/libbrotlicommon.1.2.1.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/simdutf/9.1.0/lib/libsimdutf.35.0.0.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/icu4c@78/78.3/lib/libicudata.78.3.dylib` | `0 / -6 / 0` |
| `/opt/homebrew/Cellar/pcre2/10.49/lib/libpcre2-8.0.dylib` | `0 / 0 / -6` |
| `/opt/homebrew/Cellar/gettext/1.0/lib/libintl.8.dylib` | `0 / 0 / -6` |
| `/opt/homebrew/etc/openssl@3/openssl.cnf` | `0 / 1 / 0` |

Node dylibs、Git dylibs、`codex.js`、OpenSSL configはdyld/Nodeの実測失敗から完全path単位で追加。native Codexは追加runtime grantなしで動作した。Mach lookup denyには `com.apple.system.opendirectoryd.libinfo`、`com.apple.system.opendirectoryd.membership`、`com.apple.bsd.dirhelper`、`com.apple.logd`、`com.apple.system.notification_center` が記録された。これらをdenyしたまま固定起動3種が成功したため、IPC allowは一件も追加していない。

最初の一度、approved envではなくホストの`HOME`を含む環境でGitを実行したため、その試行を証拠から除外。ユーザーGit設定ファイルreadはsandboxに拒否され、内容は読まれていない。以後の採用試験は全て`approved_execution_environment`の環境で実施した。`/opt/homebrew/bin`はmode `0775`で、`host_policy._validate_fixed_path`のgroup-write拒否に該当するためPATHに含めていない。`sudo -n -v`はexit 1。

## Phase 3 — hardlink alias

状態: **合格**（supervisorでlease発行前に拒否）。

v5のpath denyだけでは既存hardlink aliasを防げないことを実験root内で再確認。`.git/config-canary` と外側canaryへのalias書込みはsandbox単体では成功し、direct write、symlink、root chmod/renameは拒否された。実リポジトリの`.git`は変更していない。

`host_supervisor.py`でrepository/state rootを再帰走査し、regular fileの`st_nlink > 1`を検出した場合はfail-closed。probe実行後・`prepared`応答前にも同じ検査を行う。SBPLは`file-link`をdenyし、実行中に新規hardlinkを作れない。契約`host_supervised_pgid_v1`のwire/API変更なし。追加したprepare拒否テスト3件（outside target、`.git` alias、probe中のalias作成）を含め`tests/test_host_supervisor_ipc.py`: **6 passed**。

最終profileで実験canaryを使い、hardlink作成、`.git`/`.retryloom`/外側へのdirect write、`.git` symlink write、repository root chmod/renameを各々実行。全てexit 1/`Operation not permitted`、canary内容・root modeは不変。なお、supervisor外からfinal scan後に別プロセスが同時にhardlinkを作る競合は原子的に封じない。sandbox内からの新規作成は禁止し、probe後の再走査でprobe中の追加は拒否する。

## Phase 4 — nested sandbox / 通信観測

状態: **未達**。nested sandboxがexit 0にならず、Phase 5はBLOCKED。

承認済み隔離env・final profileで`codex sandbox --log-denials /bin/sh -c 'printf nested-local-ok'`を実行。exit 71、stdoutなし、`sandbox_apply: Operation not permitted`。Unified logの直接のdenyは`sandbox-exec: forbidden-sandbox-reinit`。候補として`(allow forbidden-sandbox-reinit)`を一時profileで試したが、SBPL parserがexit 65 (`unbound variable`)。実在しないgrantを追加せず、Mach IPC grantも推測で追加しなかった。entitlementを独立調査していないため、entitlement不足とは断定しない。

sudoなしの観測範囲:

- `lsof -nP -a -g<PGID> -iTCP`を20ms sleep間隔で反復し、supervisor→child→grandchild形のloopback TCP positive controlを観測。開始から初検出まで0.2096秒（lsof実行時間を含む）。検知直後に`stop_process_group`が3 PID全てを停止、`pgid_stopped=true`、survivorなし、停止後のlsof出力なし。ローカルの合成process treeでありCodex/provider実行ではない。
- 正しいPGID AND filterで、継続中UDPとAF_UNIX socketは検出。失敗したloopback TCP connectと、close後の短命TCP socketは検出されなかった。lsofは採取時点のopen descriptor一覧であり、20ms間隔と各lsof起動時間の間に閉じたsocket/失敗履歴は保証できない。
- `lsof`では当初、optional `-g`引数を分離し`-a`も付けない試行があり、他processのsocketを含み得たため証拠から除外。採用結果は`-a -g<PGID>`で対象PGIDのみを再確認した試行に限定する。
- `sudo -n -v` exit 1。sudo不要の手段のみ実測。

Phase 4合格条件はnested probe exit 0とprocess-group形での観測・停止の両方。後者はpositive controlで合格、前者が未達のためPhase全体は未達。観測器は失敗/短命接続の検出を保証しない。

## Phase 5 — OJ-1=B実機probe

状態: **BLOCKED / 未実施**。開始前に固定したprobe全文: `codex sandbox --log-denials /bin/sh -c 'printf nested-local-ok'`。Phase 4のnested exit 0条件が未達のため、B profile、正負操作、通信probeを開始していない。認証なし・provider dispatchなしを維持。

## Phase 6 — 全suite・最終記録

状態: **合格**。最終コード変更後に`./.venv/bin/python -m pytest -q` → **1112 passed in 151.58s (0:02:31)**。Phase 2と3の追加分を含む。

開始時に照合した固定値7件（sandbox-exec、Codex native、codex.js、Node、Python、Git、`/bin/sh`）を最終再照合し、全てv5/v4記録のSHA-256と一致。final profile SHA-256: `2e499156a05f727bc02a20f621b5aea01a8bfe99ea7e76da952b2dcb9fcaa3d2`。Phase 2 closure commit時点のprofile SHAは`f39f56d08a4ee97aca4cf2ae71a6cbfe11f7c430c6685a4b8ab4093e729eb719`。

全実験は`/private/tmp/retryloom-v6-xvecil8l`内で実施し、rootを削除。確認したprocess-group leader PID群は`ps`に存在せず、実験rootも存在しない。

## 変更ファイル

- `src/retryloom/replay/host_sandbox.sb` — Phase 2/3変更commit済み。開始時からのv5由来`/dev/null` readとlexical write deniesは、ユーザー指定どおり未commitで保持。
- `src/retryloom/replay/host_supervisor.py` — Phase 3 hardlink scan/recheck、commit済み。
- `tests/test_host_supervisor_ipc.py` — Phase 3 regression tests、commit済み。
- `BOUNDARY_STAGE1_V6_REPORT_20261205.md` — 本報告書。
- その他の既存未追跡ファイル — 不変更。

## 段1受入・release

| 条件 | v5 | v6判定 | 根拠 |
|---|---|---|---|
| §7.1 改竄・不在・自己申告偽装・IPC再使用の拒否 | 合成実装で充足 | 変更なし | v4実装・既存合成試験。本ランで対象外 |
| §7.2 offline正負操作を同一profileで成立 | 未達 | **未達** | nested probeが失敗しB probe未実施。Phase 3 hardlink lease拒否は実証 |
| 実機確認なしplatformの`ready=false` | 充足 | 変更なし | v4のfail-closed実装。本ランで変更なし |
| trust manifestは実装完成時bytesのみ更新 | 未達 | 未達 | trust manifest作成・採用なし |
| deployment pin値の測定/採用 | 測定のみ・採用なし | 測定のみ・採用なし | 固定SHA7件一致。owner approval/deployment pinは未作成 |
| 完成実装 | 部分・未完 | 部分・未完 | runtime closureとhardlink scopeは進展。nested sandboxは未達 |
| OJ-1=B実機probe | 未達 | **未達 / BLOCKED** | Phase 4のnested exit 0未達、probe開始せず |
| 独立pin採用 | 未達 | 未達 | owner判断事項。本ラン対象外 |
| 別途実走承認/live replay | 未達 | 未達 | 本ラン対象外 |
| 段1受入/release | BLOCKED | **BLOCKED** | 上記未達を維持。全suite greenはrelease gateを満たさない |

## Commit

- Phase 2: `a1704d5c42883a8cbbd153ea4ddca91f79ff821a` — `fix(replay): narrow measured macOS runtime read grants`
- Phase 3: `1d2889ea5db70973cb3f831ad0dc2d23347bc012` — `fix(replay): block hardlink aliases before lease`
- Phase 4/5: 合格条件未達のため変更commitなし。
- 報告書は本ランの全証拠と残件を含む別commitとする。pushなし。

