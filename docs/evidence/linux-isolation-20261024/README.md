# Linux isolation probe acceptance — 2026-10-24

**PASS — 実行済みの固定disposable probeに限定。** 認証runtime・実agent E2E・
release readinessは未検証のままです。今回の受入整理でVMは再実行していません。

## 証拠と照合

- [result.json](result.json)、[exit-receipts.json](exit-receipts.json)、
  [manifest.json](manifest.json) は成功runのsanitized原本とbyte一致します。
- [acceptance.json](acceptance.json) に原本path、SHA-256、関連資産16件の照合、
  実行時の `probe_success()` 全文と判定、異常値20ケースの拒否結果を記録しました。
- [artifact-sha256.json](artifact-sha256.json) はこの受入bundleの整合性索引です。
  これは署名済みruntime descriptorや認証証明ではありません。
- 独立したread-only advisorはprobe限定の受入にAPPROVE。ブラウザ通信は行っていません。

## 正式probe受入の対応表

| 要件 | 結果と実測根拠 |
|---|---|
| PID namespace / source exclusion / tool socket denial / descendant containment | 各対応フィールドtrue。PIDは構造的比較PASS |
| Network namespace / bounded timeout | loopback-only、namespace、timeoutチェックPASS |
| Private VSOCK | host受信・返信、guest検証・completeの全フィールドtrue |
| 外側shell終了 | supervisorが待った `OUTER_PROBE_SHELL` の `OUTER_EXIT=0`。PID1の終了ではない |
| Host receipt永続化 | 同じrun nonce、seq1/2、`OUTER_EXIT=0` / `POWER_EXEC=0`、phase STOP |
| Host ACK / guest ACK検証 | fsync後ACK、exact nonce/seq ACK検証の実行コードと、その後の観測による制御フロー上の裏付け。独立したACKログではない |
| Poweroff exec | 自分で生成した子の `PTRACE_EVENT_EXEC` に基づく `POWER_EXEC` receipt。事前markerだけの主張ではない |
| VM正常停止 | `vm_guest_stopped=true`、`vm_forced_stopped=false`、`timed_out=false`、process exit0 |
| Completion / cleanup / canonical保全 | completion/shutdown marker true、reap/cleanup true、cleanup error false、guest/kernel before/after hash一致 |
| 実行境界 | network=0、directory sharing=0、socket=1、port45729、auth=false、provider=0 |

Poweroffの戻り値は `null`（未観測）、旧serial欄 `guest_power_cmd_evidence` はUNKNOWNの
ままです。reboot syscallの直接観測、停止原因の独立した因果証明、poweroff return0は
主張しません。事前にレビューした受入条件はexec receiptと正常停止を別々に要求し、
POWER_RETURN観測時は0でもFAILです。この条件は変更していません。

## 適用限界と履歴

このprobeはguest内disposable fixtureと固定control通信の実測です。
productionの最小rootfs、guest認証領域、実Codex tool経路、HTTPS proxyを統合した
managed runtime全体の証明ではありません。後続環境へ無条件に転用できません。

原本の実行前 `OFFLINE_RESULTS.json` / `APPROVAL_REVIEW.md` のHOLD/PENDINGと、
以前の失敗resultは当時の記録として変更していません。この新しい受入記録が、
[旧HOLD](../../../tasks/hold-linux-isolation-acceptance.md) のprobe終了証拠問題を解消します。
次工程の未確認事項は[認証runtime HOLD](../../../tasks/hold-authenticated-runtime.md)を参照。
