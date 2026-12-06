# Retryloom 段2準備 — 実装状況報告

作成日: 2026-12-06  
状態: **未完了 / BLOCKED。段1受入・release可を意味しない。**

## 結論

棚卸し、所有者採用パッケージ草稿、`requires_isolated_checks` への caller 移行は行った。provider-capable な deployment 検証・supervisor 起動経路と seed/run/check 配線は未実装であり、段2の完了条件は満たしていない。pin 未採用・manifest 不在の状態でprovider起動を試していない。認証、provider dispatch、live replay、課金、push、approval/pin/manifest作成は実施していない。

## 開始時の状態

- HEAD: `7f8c7af1f014b5a1c5d8091fa555f41d7a5e1afd`。tracked差分なし。
- 既存の未追跡データ: `-.png`, `.claude/`, `.omp/`, `:-`, `AGENTS.md`, `BOUNDARY_STAGE1_SBPL_PROBE_REPORT_20261204.md`, `a.o`, `benchmarks/results/csv-fixture-neutral-20261008/base-restore/`, `tools/omp-agent-org-offline/`。本作業では変更・削除していない。
- 初回停止理由の再確認: `host_boundary.py` の transport はcaller提供の `supervisor_argv` / `child_argv` を受け取り、`host_supervisor.py:416-523` は `child_argv` と `probe` を受け取る。probeが無ければ `blocked(probe_failed)` とする。実行部は `_run_synthetic_child` (`host_supervisor.py:514-517,526`)。`cli_workflows.py:314-344` はguest transport経路だけをrunnerへ渡す。従ってtransportをRunnerへ単純接続しても、native Codex・seed・checkの§9.3契約にはならない。
- `host_policy.py` には `read_approval_record`, `verify_deployment`, `verify_manifest` があるが、deployment検査はraw hash、5 groupの存在、部分的identity bindingまでで、runtime inventory / policy / profileの完全なschema検証・実行時接続はない。現在の `src/retryloom/replay/` に `host_supervisor_manifest.json` はない。

## 変更

- `runner.py` の `requires_guest_checks` を `requires_isolated_checks` に改名し、`engine.py` のdispatcherと `test_guest_transport.py` のfake callerを移行した。Linux guestの実行経路とready semanticsは変更していない。
- `BOUNDARY_STAGE2_OWNER_ADOPTION_PACKAGE_20261206.md` を追加した。既存CLI・検証関数・実在パスを記述し、採用record生成、runtime inventory、end-to-end verifier、rollback commandを未実装と明記した。実在のapproval/pin/manifestは作成していない。
- Runnerのhost direct `execute_process` 分岐 (`runner.py:143-156`) と、synthetic childを受け取るsupervisor APIは残っている。従って「supervisorなしでproviderを起動できる裏経路がない」とは確認できず、この条件は未達。

## 実装停止の根拠

`BOUNDARY_STAGE1_DETERMINATION_20261204.md:330-338,387-401` はdeployment群・runtime inventoryの責務と採取手順を定めるが、source inventory、runtime inventory、policy/profile/allowanceの閉じたparse schemaは定義していない。完成profileの必要条件も同文書 `:452-493` に残る。approvalとdeployment実物も未採用である。

この状態でsupervisorのPython/native Codex/check実行物やprofileを決めるには、信頼される入力schemaと意味を新規に仮定する必要がある。安全な代案は、根拠のないschemaや合成launch vectorで動作を装わず、provider経路の実装を止めてBLOCKEDを維持すること。従って以下は未実装:

1. 完成profile・deployment pin・trust manifestを通すend-to-end verifier。
2. 検証済みbytesからのみ起動する固定supervisor entry pointとnative Codex実行。
3. host-auth only / missing supervisor / guest併用の拒否を含むCLIのboundary構築。
4. supervisor経由のseed/run/check、ephemeral差、60/1800秒、check auth/network deny。
5. host required-checkのsupervisor経由実行と直接host checkの排除。

## 段1受入条件の差分

| 条件 | 本ランの結果 |
|---|---|
| §9.3 Runner/seed/check 3項目 | `requires_isolated_checks` 名のcaller移行のみ。Supervisor配線、seed/run/check、ephemeral/timeout契約は未実装。 |
| host direct provider起動経路なし | 未達。`runner.py:143-156` に直接 `execute_process` 分岐が残る。既存 boundary gateが通常条件で拒否することと、裏経路除去は同義ではない。 |
| pin未採用時のfail-closed | 本ランで新しいhost deployment pathがないため、配線済み経路のblockedテストは実施できていない。既存host protocolのsynthetic probe失敗テストは実provider/approval経路の証明ではない。 |
| 独立deployment pin / trust manifest | 未達。作成・採用なし。 |
| live replay / provider / auth | 未達。明示的に未実施。 |
| 段1受入 / release | **BLOCKEDのまま**。 |

## 検証

- `./.venv/bin/python -m pytest -q tests/test_phase6.py tests/test_codex_boundary_integration.py` → **65 passed in 84.11s**。
- `./.venv/bin/python -m pytest -q tests/test_guest_transport.py::test_replay_guest_checks_never_fall_back_to_host` → **3 passed in 2.36s**。
- `./.venv/bin/python -m pytest -q` → **1127 passed in 147.23s**。全出力: `/private/tmp/retryloom-stage2-pytest-20261206.log`。
- 初回の全suite実行はrename後にfake test callerが旧 `requires_guest_checks` 名のまま残ったため **3 failed, 1124 passed**。fixture callerを新名へ移行し、対象3ケースと全suiteの再実行でpassを確認した。失敗は実装挙動ではなく旧capability名によるtest fixture設定漏れ。
- provider dispatchを含むend-to-end検証は実施していない。今回のテスト成功をdeployment readinessや段1受入の証拠にしない。

## 残件・次に必要な入力

1. owner/canonical decisionで、source inventory・runtime inventory・policy/profile/allowance/probe-suiteの閉じたschemaと、各artifactの固定配置・独立pin chainを定義する。
2. そのschemaに従う検証・fixed supervisor entry point・native Codex/check argv導出を実装し、synthetic fixtureで正常/改竄/不在を試験する。実物採用・provider dispatchなしで完了できる範囲と、所有者の手順を分離する。
3. その後Runner/seed/check統合、fail-closed absent-pin試験、全suite、Phase単位commitをやり直す。

本ランでは実装要件が未達のため、段1受入完了・release可・provider-capable起動経路完成とは報告しない。
