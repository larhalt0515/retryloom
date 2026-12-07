# Retryloom 段2実装 impl4 — Phase 2〜4 続行結果

## 結論

**Phase 2〜4 は未完了。** Phase 2 は、追補2 §4.4 が要求するACL/xattrの固定component/OS契約の未確定箇所で停止した。Phase 3・4はPhase 2の実行結果・terminalを受け取る経路がないため未着手。Phase 2〜4の受入条件は満たしていない。

実配備不在の `ready=false`、段1受入・releaseの **BLOCKED**、production gate閉鎖を維持する。

## Phase 0 — 採用記録

- 設計追補2 `BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md` を commit `78cbd4da2fb42d0ab23984680eb9316a2caffc56` (`docs(retryloom): add stage-2 design addendum 2`)。
- 採用記録 `BOUNDARY_STAGE2_ADDENDUM2_ADOPTION_20261207.md` を commit `8b8281c1b89d0a583658ab666fff7e90e094d766` (`docs(retryloom): record stage-2 addendum 2 adoption`)。
- 所有者決定、合成fixture限定、authorization/approval/実走なし、production gate閉鎖、段1受入・release BLOCKEDを記録した。

## Phase 2 — 部分実装、受入未達

`src/retryloom/replay/host_probe.py` に、trusted `phase` / `mode` から固定test invocation sequenceを導出する `_probe_invocations()` を追加した。`tests/test_host_probe.py` はprepare/qualificationとprovider/checkの組合せ、protected-entry形状、qualification反復、無効なphase/modeを合成入力で検証する。固定sequenceはtransportやsupervisorにつながっておらず、Phase 2受入の証拠ではない。

未実装: 固定probe child、C-owned fixture/escrow、全matrixと独立観測、observer/rendezvous記録、修復・cleanup、receipt検証とlease発行までの接続。`HostSupervisorTransport.prepare/execute` は引き続き `contract_unsupported` でdispatch latchを閉じ、standalone supervisorも実行を拒否する。

### 停止理由

追補2 §4.4 は、ACL/xattrの対象名・内容・native ABIを採用済みの固定component/OS契約で閉じること、OS/API対応が不明なら停止することを要求する（§4.4）。採用済み設計文書に、これらの具体値を定めた契約がない。未定義のABIや対象名・内容を推測すると、受入条件とユーザーの「設計にないfield等を補わない」に反するため、そのmatrixの実装を続けなかった。`target_id` は既存schema上のfieldであり、固定catalog内の値を実装定数として決めること自体は停止理由ではない。

## Phase 3〜4 — 未実装

Phase 3のtyped host result、runner API、completed-run parent registryとPhase 4のEngine fatal cutoff、finalize/cleanup、partial report連携は変更していない。Phase 2の実行結果・terminal producerが未実装のため、それらのend-to-end acceptanceは行えない。

## 検証

- 開始時 focused suite: `./.venv/bin/python -m pytest -q tests/test_host_supervisor_ipc.py tests/test_host_boundary.py tests/test_host_probe.py tests/test_host_protocol.py tests/test_host_policy.py tests/test_host_operation_issuance.py` → **246 passed in 0.81s**（部分実装前）。
- 最終 full suite: `./.venv/bin/python -m pytest` → **1232 passed in 140.62s**。変更後の `test_host_probe.py` 28件を含む。
- すべてのhost probe確認はsynthetic/offline。実物qualification、dispatch、provider/live replay、production readinessを検証した結果ではない。

## Commitと安全境界

- Phase 2/3/4のコードcommitは作成していない。受入未達のため、部分的な `_probe_invocations()` とテストは既存WIPとともに未commitのまま残す。
- この報告書のみをcommit対象とする。
- pin/trust manifest/approval/authorizationを作成・採用せず、dispatch・live replay・provider実走・認証情報参照・課金・pushを行っていない。canonical archiveのrelease状態も変更していない。
- 段1受入とreleaseは **BLOCKED**。実配備不在で `ready=false` を維持する。
