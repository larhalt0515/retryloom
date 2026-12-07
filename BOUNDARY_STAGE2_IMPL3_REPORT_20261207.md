# Retryloom 段2実装 impl3 — Phase 2〜4 再開結果

**状態: 未完了。Phase 2〜4 の受入条件は満たしていない。** 本ランで変更したのはdispatch失効とprotocol解析停止の分離・lease失効処理とそのテストのみ。Phase commitは作成していない。段1受入・releaseは引き続き **BLOCKED**、実配備の `ready=false` を維持する。

## 変更と検証

### Phase 2

本ランで追加した変更:

- `src/retryloom/replay/host_protocol.py`: `ProtocolSession` にdispatch失効状態を追加。dispatch失効後はcontrollerの新規hello/prepare/executeとlease再利用を拒否する一方、parserを閉じず、cancelとin-flight frameを厳密にdrainできるようにした。
- `LeaseRegistry`: issued leaseのexact instanceをregistry closeまで保持。consume後の個別invalidateとglobal invalidateもlease状態・dispatch権限へ反映する。
- `tests/test_host_protocol.py`: dispatch失効後のcancel/started/output/terminal検査、consume後の個別失効、global失効を追加。

Phase 2 の未達: 固定Popen起動とS bootstrap/hello/prepare loop、same-profile probeと独立observer、probe receiptの保存・照合からのlease発行、completed-run recordの検証・発行、`next_check`、`HostOperationAuthority.finalize_run()`、`cleanup-result.json`。`host_boundary.py` のtransportは引き続きfail-closed、`host_supervisor.py` のstandalone entrypointはbootstrap後も実行を拒否する。

### Phase 3

未実装: `CodexRunner.for_host`、`run_host`、`run_host_check`、`run_seed`、`host_result`、typed resultの保存・出力取り込み、Engineからのhost専用利用。既存host-auth拒否経路は変更していない。

### Phase 4

未実装: `ReplayEngine` host分岐、fatal latch/deadline/cancel/check打切り、finalize/cleanup、部分report・stats連携。guest実行経路には変更を加えていない。

## 阻害点・設計差異

- `host_policy.verify_host_deployment()` はsynthetic locator以外を拒否し、発行deploymentを `production_ready=False` とする。これは本ランでも解除していない。
- `host_probe.py` はprobe eligibilityと観測evidence validatorのみで、runtime probe producer/independent observerを実装していない。`tests/test_host_probe.py` のfixtureはschema/evidence検証用で、実際のcanary実行・独立観測を提供しない。
- typed `HostOperationResult` と親completed-runのlive registryも未実装。試行したPhase 2委譲は、P2-4 probe/observer APIとtyped-result/parent registryがなく、追補外のAPIを推測しない条件により停止。agentはファイル変更なし。
- 追補§6.1–6.3の実装受入条件を満たしたとは扱わない。実配備不在・未採用の値を捏造せず、provider実走やauthorizationで迂回しない。

## 検証

- 開始時focused suite: `./.venv/bin/python -m pytest -q tests/test_host_supervisor_ipc.py tests/test_host_boundary.py tests/test_host_probe.py tests/test_host_protocol.py tests/test_host_policy.py tests/test_host_operation_issuance.py` → **244 passed in 0.83s**。
- 最終変更後focused suite: `./.venv/bin/python -m pytest -q tests/test_host_protocol.py tests/test_host_boundary.py tests/test_host_supervisor_ipc.py tests/test_host_probe.py` → **215 passed in 0.57s**。
- 全suite: `./.venv/bin/python -m pytest` → **1225 passed in 137.09s**。
- focused/full suiteはいずれも合成・offline tests。live host qualificationやdispatchの証拠ではない。

## Commit・残件

- Phase 2/3/4 code commit: **なし**。Phase 2〜4を完了したcommitは存在しない。
- 本報告書: この文書のみcommit対象。
- 未完了の次手: 追補にないprobe/independent-observerの実装契約と合成fixtureを確定し、その後に固定Popen/S IPC、lease・親run結果registry、runner/engine配線をPhase単位で実装・検証する。仕様上の未決が解けるまではproduction gateを閉じたままにする。
- 別作業の残件: 実物qualification、pin/trust manifest/approvalの採用、canonical archive同期、OJ-2 live gate。これらを本ランで作成・採用していない。
- 段1受入・release: **BLOCKED**。

本ランではpin/trust manifest/approval/authorizationを作成・採用せず、dispatch、live replay、provider実走、認証情報参照、課金、pushを行っていない。既存untracked filesは変更・削除・移動していない。
