# BOUNDARY_STAGE2_IMPL2_REPORT_20261207

## 結論

Phase 2〜4 の受入条件は未達。実走・production gate は閉鎖したまま。Stage 1 受入と release は BLOCKED。

## Phase 0

- 採用記録 `BOUNDARY_STAGE2_ADDENDUM_ADOPTION_20261207.md` を追加。
- Commit: `e7e0c0578c982b6bbdf18ad0882eabcb0c4b279a` (`docs(retryloom): adopt stage-2 design addendum`)
- 設計追補の採用、固定script＋専用FD方式、OJ-2=A、D-1 fail-closed、production gate閉鎖を記録。

## Phase 2

実装済み範囲は、固定argv/環境とbootstrap snapshot helper、`RETRYLOOM_BOOTSTRAP_FD` の読取り検証、operation context の発行、固定Git clone、protected root の非重複検査、`/2` protocol と one-shot lease 検証の一部。実デプロイの実走はなく、`ready=false` を維持する。

受入条件の未達項目:

- C側の固定 `Popen` 起動とS側bootstrap後のhello/prepare IPC loop。
- S同一profile probe、C独立観測、probe receipt 保存・照合からlease発行までの接続。
- `next_check` と親runのcompleted-run record検証。`host_policy.validate_completed_run_record()` は親terminal・layout・seed等を要求するが、transport側のterminal保存・完了記録発行が未実装。
- `HostOperationAuthority.finalize_run()`、cleanup disposition の判定と `cleanup-result.json` 保存。

未完の実装を装う `next_check` 仮実装は削除した。ゼロdigestや呼出元選択値を使う仮コードも残していない。

## Phase 3

未達。`CodexRunner.for_host`、`run_host`、`run_host_check`、`run_seed`、`host_result` の有効な実装と、typed result の保存・出力取り込みは未接続。transportがstdout/stderr本文を返さずhashとbyte数だけを持つ状態であり、hashから表示本文を生成する実装は採用していない。既存のhost-auth CLI拒否経路は維持した。

## Phase 4

未達。`ReplayEngine` のhost分岐、fatal latch、deadline、check/run打切り、finalize/cleanup、部分report・stats連携は未実装。既存guest経路の意味は変更していない。

## 検証

- `./.venv/bin/python -m pytest -q tests/test_host_supervisor_ipc.py tests/test_host_boundary.py tests/test_host_probe.py tests/test_host_protocol.py tests/test_host_policy.py tests/test_host_operation_issuance.py` → 244 passed in 0.81s。
- `./.venv/bin/python -m pytest` → 1223 passed in 142.17s。
- Phase 2〜4 のphase commitは未作成。受入条件未達のため、実装途中のソース・テスト変更は未commitのまま残る。Phase 0の採用記録commitは上記。

## 作業復旧

委譲agentが `host_supervisor.py` に `git checkout` を実行し、`host_boundary.py` を全面上書きした。`host_boundary.py` は委譲前の546行snapshotとfail-closed transport tailから復元し、`host_supervisor.py` は委譲前に確認したbootstrap parser、entrypoint、module registryを復元した。復元後のfocused testsは244 passed。全suiteの再実行結果は下記に記録する。

## 設計との差異・残件

意図した設計差異は採用していない。未実装の受入条件を成功扱いにせず、dispatch・live replay・provider実走・認証情報の参照・pin/manifest/approvalの作成または採用は行っていない。pushも行っていない。

残件:

- 実物 qualification。
- pin/manifest/approval の採用。
- canonical archive 同期。
- OJ-2 live gate。
- Phase 2〜4 の全受入条件と各phase commit。

Stage 1受入とreleaseは BLOCKED のまま。production gateは閉じたまま。
