# Retryloom 段2 実装8 報告 — 2026-12-07

## 結果

Phase 2〜4 を既存契約のまま合成実装・検証した。固定 probe child PROGRAM は上限内に収まった。production readiness、実走資格、release readiness は変わらない。

- `PROBE_CHILD_PROGRAM_V1`: **24,530 UTF-8 bytes / 24,576-byte cap / margin 46 bytes**。
- supervisor argv: **5 elements / 210 UTF-8 bytes / `pass_fds=1`**。
- probe argv: **29 elements / 25,822 UTF-8 bytes / `pass_fds=0`**, 8 synthetic invocations。probe argv cap 32,768 bytes。
- 固定 argv、専用 FD、native signature、ACL recipe、xattr 名・値、metadata record v2、payload/peer direction、filesystem comparison、失敗分類、AF_UNIX mapping と byte limit は変更していない。圧縮は固定 PROGRAM 内の共通化と冗長表現削減に限定した。

## Phase 完了と commit

1. **Phase 2** — 固定 probe child と evidence validation、合成 probe coverage。
   - Commit: `2e9b42aa25f9f340cc3c6c146f3adf4d156e936f`
   - 検証: `tests/test_host_probe.py`, `tests/test_host_boundary.py`, `tests/test_host_supervisor_ipc.py`, `tests/test_host_protocol.py`, `tests/test_host_policy.py` → **429 passed**。
2. **Phase 3** — authority-bound host boundary、固定 supervisor protocol、operation issuance、親 run 完了証拠と runner 接続。
   - Commit: `e09b722d17aa9aa712e717a93ce837bfcea6725e`
   - 検証: `tests/test_host_phase3_runner.py` → **34 passed**。
3. **Phase 4** — fatal-stop、quarantine、cleanup receipt/latch、stats exclusion、final report persistence gate。
   - Commit: `bcb2de1872035ea4e26e51220015a1173b076d9c`
   - 検証: `tests/test_host_phase4.py` → **17 passed**。

4. **Review follow-up** — preserve typed supervisor-blocked reasons when stderr closes empty; cover final REFLEX cleanup failure and stats exclusion.
   - Commit: `ece77fa517e9c7c5b4e70394d6504878530ac00b`
   - 検証: EOF-reason regression + final-REFLEX cleanup regression → **2 passed**。

## 合成 E2E と全 suite

- 固定 probe suite の synthetic E2E: **1 passed**。計測値は上記の argv/FD 表のとおり。supervisor は専用 FD 1 本を渡し、probe child には継承 FD を渡さない。
- 全 suite: `./.venv/bin/python -m pytest -q` → **1479 passed in 82.85s**。
- PROGRAM 実測: `len(PROBE_CHILD_PROGRAM_V1.encode("utf-8"))` と `probe_child_program_bytes()` の長さが一致し、24,530 bytes。

fixture と test-only 境界差替えを使用した。suite には隔離した synthetic Python child の process-group supervisor test が含まれるが、provider replay/dispatch、認証 lookup、実走 authorization、native ACL/xattr setter、canary/escrow metadata 操作、socket qualification は実行していない。OS enforcement や production 適合性を示す証拠ではない。

## Gate と残件

- `ready=false`。production gate は閉鎖のまま。
- pin / trust manifest / approval は作成・採用していない。実走 authorization は発行していない。push なし。
- Phase 1 acceptance、Step 5、release は **BLOCKED**。
- 実 ACL/OS 適合、native xattr/ACL enforcement、socket 永続証拠の完全 export、短い適格 layout の実在は未検証。bool/null 記録から実測を補完していない。socket 完全保存証拠を要求する qualification 採用は BLOCKED のまま。

## 保存範囲

実物の採用記録ではなく、合成 fixture/test database とこの報告書だけに証拠を保存した。未追跡の addendum/review 文書、`.bak`/`.orig`、ローカル設定、`tools/omp-agent-org-offline/`、`tests/test_host_operation_issuance.py` は変更・commit していない。
