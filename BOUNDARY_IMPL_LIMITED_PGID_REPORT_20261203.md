# Retryloom 境界実装 — 限定PGID契約 実施報告

実施日: 2026-12-03  
契約: **ホスト監督型・限定PGID契約**  
作業ブランチ/開始HEAD: `9ecc8b5c591910ccb27396eb896cd8fed29fa8c5`  
provider dispatch: 0回。`replay --execute`、seed実走、認証値・認証ファイルの読取りは実施していない。

## Phase 0 — 契約追補

**状態: 完了。** `BOUNDARY_DESIGN_ADDENDUM_LIMITED_PGID_20261203.md` に、所有者決定、full-tree調査報告への参照、PGID内停止保証と離脱範囲外、best-effort検出、§0.3/§3.4/§9.1読み替えを記録した。設計書原本と既存報告書は変更していない。

## Phase 1 — 段0再判定

**状態: PASS（限定PGID契約の範囲）。** 既存supervisor実装経路がないため、Python試験専用プロセスで新規session/PGID起動・停止経路を実証した。試験プロセスは無限sleepし、providerや認証環境を使っていない。

- PGID内停止: 親→子→孫の3 PIDを持つツリーに対し、PGID宛てSIGKILLを3回実行。各試行の全PIDについて `kill(pid, 0)` が不在を示した。
  - 試行1: PGID 6616; PID `6616, 6618, 6621` — 全PID不在。
  - 試行2: PGID 6622; PID `6622, 6623, 6624` — 全PID不在。
  - 試行3: PGID 6625; PID `6625, 6627, 6629` — 全PID不在。
- 離脱検出: 起動時libprocツリーsnapshotは `[6632, 6634, 6635]`。PID 6635 が `setsid()` で別sessionへ離脱した。PGID停止後もPID 6635 は生存し、停止後 `proc_listallpids` sweep で同PIDを検出した。
- cleanup: 試験側が離脱PID 6635 をSIGKILLし、全試験PID `6632, 6634, 6635` の不在を確認。PGID試験の全PIDも各試行で不在確認済み。
- 限界: これは1回の合成offline検出実証であり、全離脱子の捕捉・停止を保証しない。限定PGID外の停止は契約外である。

**判定理由:** PGID内の全PID不在が3/3回確認され、離脱プロセスの残存とlibproc sweepでのPID検出・記録を確認したため、追補で定義した段0条件を満たす。

## Phase 2 — 段1 trust root / policy / protocol

**状態: 部分実装、段1受入未達。** 段0 PASS後、設計上明確な境界プリミティブのみ実装した。これを段1完成、Step 5 ready、または full-tree termination と扱わない。

- `src/retryloom/replay/host_supervisor.py`: macOS libproc による起動ツリーidentity snapshot、`start_new_session=True` で起動した試験/呼出側が渡す leader のPGIDへのSIGKILL、leader reap、PGID内不在確認、snapshot後に別PGIDとなったPIDの離脱記録を実装した。製品transportからの起動統合は未実装。離脱PIDは停止せず、停止保証にも含めない。
- `src/retryloom/replay/host_policy.py`: 独立した期待manifest hash、固定component名、dirfd相対O_NOFOLLOW読取り、所有者/mode/link/device/inode/bytesの検証と、検証済みbytes返却を実装した。明示 `ExecutionLayout` はrepository/state/親のidentityを照合し、0700 private directory、paired seed、env allowlist、選択auth名、deployment固定PATHのみを環境へ含める。
- `auth.py` は境界descriptor/error typeとallowlist名を維持し、旧env helperを削除。`runner.py` の全callerを新helperへ移し、caller PATHを除外。`isolation.py` はstate directory/repositoryを0700で作成する。
- 新規テストはPGID停止3回、`setsid()` 離脱の検出とtest-side cleanup、manifest pin/tamper/symlink/hardlink、layout差替え、固定PATH、check auth拒否、paired seed、synthetic env transferを検証する。実認証値・認証ファイル・providerは使用していない。

**段1の残件:** `HostSupervisedBoundary`/transport、§9.2のrequest/outcome/lease型とstrict IPC event payload schema、controller管理deployment descriptorと実運用の独立pinが未実装。§3.3の完成SBPLにはruntime/library closure、許可system IPC、保護領域・unlink規則と同一profileでのoffline probeが必要だが、確定したruntime/deployment値が無い。推測したwire schema、自己pin、空の成功profileは追加していない。

**段1受入判定: 未達（部分実装）。** §9.2を完了したとの証拠はなく、段2以降へは進めていない。

## テスト実測

- 変更後の関連テスト: `uv run pytest -q tests/test_host_policy.py tests/test_host_supervisor_macos.py tests/test_host_auth_environment.py tests/test_codex_boundary.py tests/test_codex_boundary_integration.py` → **123 passed in 15.01s**。
- 変更前の関連テスト実測: `uv run pytest -q tests/test_host_auth_environment.py tests/test_codex_boundary.py tests/test_codex_boundary_integration.py` → **110 passed in 16.43s**。変更前値であり、今回の合否には使わない。
- 変更前の全suite実測: `uv run pytest -q` → **942 passed in 194.23s**。今回の変更後全suiteの代替には使わない。変更後全suite結果は最終検証後に追記する。

## 未決事項

- 段1受入未達の残件は上記のtransport/型/schema、実運用deployment pin、完成SBPLと同一policy probe。canonical statusのLinux-only acceptanceと「NOT READY / RELEASE BLOCKED」は変更していない。
- canonical archiveの実体は `~/試作品/spec-archive/retryloom/canonical/`。所有者決定を `DECISIONS.md` に追記し、conversation-derived evidenceと `MANIFEST.json` を同期した。canonical `STATUS.md` は変更していない。`TODO.md` は存在しない。
- commitは作成していない。開始時HEADは `9ecc8b5c591910ccb27396eb896cd8fed29fa8c5`。最終HEADと変更後全suite結果は最終検証後に追記する。

## 最終追補 — 回帰修正と段1残件判定（2026-12-04）

### 回帰12件

**状態: 修正済み。** テスト側の期待値・検証強度は変更していない。

- `tests/test_guest_transport.py` 2件: `CodexRunner._execution_environment()` が Linux guest 経路にも host の `ExecutionLayout` 検証を適用し、guest IPCへ到達する前に拒否していた。guest 経路では host の Codex 実行環境を構築せず、host側 Git の `PATH` と paired seed のみを使い、`run` / `check` は従来どおり guest transport へ送る。
- `tests/test_phase11_controlled.py` 10件: `create_clone()` が `--no-checkout` の後に必要な `checkout --detach <commit>` を実行せず、作業ツリーが空のままだった。checkout を戻し、その後にrepository modeを設定する。

### 段1残件

**状態: 未達。** 既存のhost policy・PGID supervisor部分実装は維持した。未確定仕様を補って動作したように見せる実装は追加していない。

- `HostSupervisedBoundary` / transport統合、request/outcome/leaseの型とstrict IPC schema: §1.4はevent順序、frame共通概念、制限を定めるが、全eventの厳密なfield schemaとcanonical request hash対象を確定していない（設計書 §1.4、§9.2）。独立したdeployment pinも未確定（§1.2、§2.2）。推測したwire schemaや自己pinを追加せず、未実装のまま残す。
- 完成SBPLと同一profileのoffline probe: runtime/library closure、最小system IPC allowlist、保護領域・root unlink規則の具体値が未確定であり、§3.3は現状を設計断片と明記する。完成profile、probe成功、readinessは主張しない。
- 段1受入判定: **未達**。この状態をStep 5 readiness、provider実走、release readinessへ昇格しない。契約表記は「ホスト監督型・限定PGID契約」とし、PGID外へ離脱したプロセスの停止は保証せず、best-effort検出のみとする。

### 最終検証

- `uv run pytest -q tests/test_guest_transport.py tests/test_phase11_controlled.py` → **34 passed in 18.30s**。
- 最終コード変更後の `uv run pytest -q` → **955 passed in 155.39s**。変更前の942件全緑実測を含む、今回の現行treeでの全suite実測。
- provider dispatch、`replay --execute`、seed実走、認証値・認証ファイル読取りは実施していない。段0の実証は再実施しておらず、上記修正は段0証拠に触れていない。
- 試験PID確認: `pgrep -fl 'pytest|phase11-parent|controlled_benchmark.py|synthetic-csv-neutral'` → **一致なし**。suiteと試験子プロセスは残存していない。
- 実装・回帰修正commit: `0ae59ee51ddc535ae850591bcdba470ce8bb2fcd`。pushしていない。報告書の本追補は別commitで記録する。

## 再確認追補 — guest layout と試験PID（2026-12-04）

- 先行追補のguest回帰原因の説明を訂正する。原因は `tests/test_guest_transport.py` が使う `prepare_test_b()` のrepository作成modeが0755だったこと（`src/retryloom/replay/fixture.py`）で、host policyの0700検査（`src/retryloom/replay/host_policy.py`）によりtransport前に拒否されていた。fixtureを0700で作り、runnerのlayout検査を迂回しない。required checkではauth-free `required_check` layoutを使う。
- 修正後の `uv run pytest -q tests/test_guest_transport.py tests/test_guest_runtime.py tests/test_guest_worker.py` → **113 passed in 28.91s**。
- 最終コード変更後の `uv run pytest -q` → **955 passed in 158.95s**。
- supervisor試験が起動する `time.sleep(3600)` を含むプロセスを `pgrep -fl 'time[.]sleep\(3600\)'` で確認 → **一致なし**。前追補の広いパターンによる確認をこの結果で置き換える。
- 追加修正commit: `6fb3922011c69c4121e1d2d86bd3181c553a0131`。pushしていない。段1受入れは引き続き未達。
