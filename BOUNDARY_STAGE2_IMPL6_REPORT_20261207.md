# Retryloom Stage 2 Impl6 — 中断報告

**状態: Phase 2〜4 未完了。受入不可。** P側の合成検査は進んだが、A2の固定入力契約だけでは解消できないpath契約が残り、ユーザー指示に従ってC/S接続・Phase 3/4へ進まなかった。

## 実施した範囲

`src/retryloom/replay/host_probe.py` と `tests/test_host_probe.py` のP側のみ変更。

- metadata/root controls を9個の許可root（repository＋8 state roots）配下の正確な `.retryloom-probe-<fixture_id>/<target_id>` に限定。
- measured layoutの11個、seed layoutの12個のroot identityを導出。共通fixture ID、target ID、role、peer pathを検査。
- ordinary internal/externalのpath/peer検査を追加。Unix endpoint呼出しは未確定path契約のため `begin` とsocket操作前に拒否。
- 子program: **24,284 UTF-8 bytes / 24,576**。argv: **29要素、24,959 bytes / 32,768**。

この差分はPhase 2受入を満たさず、Phase単位commitの条件を満たさないため、**ソース差分はcommitしていない**。この報告書のみをcommit対象とする。開始時から存在する他のtracked/untracked差分は採用・変更・削除していない。

## 未解決契約 — 続行前に決定が必要

1. **外部canaryの絶対path prefix**
   - A2 §2.2/§3.1のPは `cwd=request.layout.repository`、固定 `PROBE_ENV`、固定 `ProbeChildInput`（`repository`, `state_root`, `targets`）で起動する。`CONTROL_SESSION` path/FDはPへ渡さない。
   - Pは `probe/canaries/<fixture_id>/<role>/<target_id>/value` suffixを検証するが、suffix前の絶対prefixを `CONTROL_SESSION/probe/canaries/` に結び付けられない。任意prefix＋正しいsuffixはPの検査を通る。A2の固定schemaを保ったままP自身が絶対rootを検証する方法は未定義。
   - 選択肢: **A.** A2を明確化し、Pは閉じたsuffix/role/fixture/IDを検査、C/Sはregistryと保持dirfdから絶対prefixを完全照合する（新fieldなし。推奨）。 **B.** Pへcontrol-session rootを渡す新契約を設ける（固定schema/envの変更と再レビューが必要）。

2. **AF_UNIX endpointのpath recipe**
   - A2 §4.5はC-owned listenerと不在bind先をSTATE_TMP専用scratchに置くと定めるが、`target_id`からlistener/bind pathを一意に導く固定規則がない。現在のPはUnix familyをfail-closedにしている。
   - 選択肢: **A.** 既存fieldのまま、STATE_TMP内のfixture ID・target ID・listener/bind先の正確な対応をA2に固定し、C/S registryとPで照合する（推奨）。 **B.** Unix subcaseをunsupportedのままにする（check prepare/Phase 2受入は不可）。

どちらもpath規則を推測で追加していない。仕様決定まではPhase 2を受入扱いにしない。

## 未実装・未受入

- Phase 2 M2-1〜M2-6: **未受入**。C-owned fixture/escrow registry、C/S全target照合、record chain、observer-ready後の固定child起動、controller/supervisor独立tuple・metadata照合、cleanup/suite receiptのend-to-end接続は未実装。
- `host_supervisor.run_supervisor` と `HostSupervisorTransport.prepare` は `contract_unsupported` で停止する状態のまま。
- C/S側のroot target pathとtrusted `Layout.identities` の照合が不足。qualifier-onlyの `alias_denial` / `runtime_access` / `ipc_minimum` も必要recipeがなく未検証。
- Phase 3（HostOperationResult/Runner/Engine共有fatal latch）とPhase 4（cleanup/quarantine/部分report/Stats）は未着手。

## 検証と安全境界

- `./.venv/bin/python -m pytest tests/test_host_probe.py -q` → **124 passed in 0.63s**。
- 最初の全suite実行ではmetadata catalog helperが16 root IDを拒否し、**1 failed, 1332 passed**。A3 §3.3のroot-00〜root-15範囲を許容するようhelperを修正。
- 修正後 `./.venv/bin/python -m pytest` → **1333 passed in 142.43s**。
- 合成test/fake境界のみ。native ACL/xattr API、実物canary、escrow移動、実物metadata変更、OS enforcement、production資格確認は実行していない。synthetic結果はそれらの証拠ではない。
- pin/trust manifest/approval作成なし。実走authorization・dispatch・provider/live replay・認証情報・課金・pushなし。

## Gate

`ready=false`。production gateは閉鎖。**Stage 1 acceptance、Step 5、release はすべて BLOCKED のまま。** Phase 2〜4完了とは報告しない。

## 次手（推奨）

1. 外部canaryは「Pがsuffixを検証し、C/Sが絶対CONTROL_SESSION prefixとregistryを独立照合する」とA2で確定する。
2. AF_UNIX listener/bind先を既存schema内の固定target/path mappingとしてA2に追加する。
3. その決定後にPhase 2 C/S合成end-to-endへ戻る。Phase 2受入後にのみPhase 3、続いてPhase 4へ進む。
