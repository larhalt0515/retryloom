# Linux isolation acceptance HOLD

## 解消記録 — 2026-10-24

Status: **RESOLVED / PASS — exact disposable isolation probe only**。

[正式受入記録](../docs/evidence/linux-isolation-20261024/README.md)と、その
`result.json` / `exit-receipts.json` / `manifest.json` を照合済みです。
Linux隔離4項目、VSOCK、outer shell exit0、POWER_EXEC receipt、正常VM停止、
cleanup/reap、canonical guest/kernel保全が同じ成功runで成立しました。

- result SHA-256: `9af60e0685d30e4b0495fcc35d0f5a813910954a269bfe6a22523bf61786b7ee`
- receipts SHA-256: `a00b9ed034debd8d92d9e5b13edb7a228073709d79652e1fa48b793634137fdc`
- runner SHA-256: `be33d302031cad507a2d29dd8794fa08a128fe9a45ee749655619b8c294436b0`

元の受入predicateを変更せず再評価してPASS。異常値20ケースは拒否されます。
旧serial power markerはUNKNOWN、poweroff戻り値はnullのまま保持します。
exec receiptとhost正常停止を別の証拠として採用し、return0やreboot syscallの直接証明へ
読み替えていません。ACKは受信ログ単独でなく、ACK必須のコード経路と後続観測で裏付けます。

AUTHENTICATED_READY、real-agent E2E、benchmark、releaseのHOLDは解消していません。
依存関係と再開条件は[次工程のHOLD](hold-authenticated-runtime.md)に分離しました。
この更新ではVM・認証・provider・外部通信を実行していません。

## 以下は2026-10-23時点のHOLD履歴（保持）

Status: HOLD (2026-10-23)

この記録は、正式なrelease statusやAUTHENTICATED_READYを変更しない運用記録です。

## 確認済み事実

- Linux isolationの主要4項目、v17のVSOCK handshake、guest setup exit=0、host VM normal stop、cleanup/reapは既存証拠で確認済み。
- Offline acceptance repair regressionは16件PASS。
- 最新の許可済み1回実測は `/private/tmp/retryloom-acceptance-repair.f_55opux/result.json` と `measurement-acceptance.json` に保存。
- 最新実測は `vm_started=true`、`guest_setup_exit_code=0`、`vm_guest_stopped=true`、`vm_forced_stopped=false`、`timed_out=false`、`process_reaped=true`、`cleanup_error=false`、canonical hashes unchanged。
- `offline_setup_exit=null`、`guest_power_cmd_evidence=UNKNOWN`、`guest_power_cmd_returned=false`。したがって外側shell終了コードとpoweroff実行証拠は未観測。
- canonical VM artifacts、v17 evidence、Retryloom source、HEAD/index、dirty worktreeは保護されている。

## 原因候補と証拠の強さ

1. **serial/lifecycle境界での欠落（候補）** — Swiftはguest serialを標準出力へ転送し、`guestDidStop`で停止marker後すぐ終了する。停止直前のserial配送が失われる可能性はあるが、実測だけでは確定できない。
2. **marker未生成** — Swiftのcommand列にはmarker生成処理があるが、実際にguest shellが実行したことは未観測。
3. **受信後parser欠落** — オフラインで分割入力、改行なしEOF、末尾drain、長行、非ゼロ終了を検証済み。今回の `cleanup_error=false` からEOF drain失敗とは確認できない。
4. **poweroff成功** — `GUEST_POWER_CMD_ATTEMPTED` は事前checkpointに過ぎず、`VM_GUEST_STOPPED` はhost停止観測であり、poweroff成功を証明しない。

## 未解決条件と影響

- 必須の外側shell exit receiptがない。
- `GUEST_POWER_CMD_ATTEMPTED` と `GUEST_POWER_CMD_RETURNED` がない。
- そのため正式なLinux isolation acceptanceはHOLD。AUTHENTICATED_READY、authenticated E2E、provider実行許可へは昇格できない。
- 未解決条件は、marker生成・serial転送・受信・parserのどの境界で消えたかを区別する追加観測に依存する。

## 再開条件

- VM再実行前に、停止直前の外側shell receiptを確実に観測できる設計を確定する。
- 1回限定の新規VM測定で、外側shell exit、poweroff事前checkpoint、可能ならreturn receipt、host停止を別々に取得する。
- network=0、directory sharing=0、private VSOCK 45729、180秒timeout、canonical hash gateを維持する。
- 失敗・欠測はHOLDのまま保存し、既存v17証拠を上書きしない。

## 独立タスク分類

- **A: 実装可能** — 現時点で受入HOLDに依存しない製品実装不具合は確認されていない。追加の推測修正は保留。
- **B: オフライン検証のみ** — runtime/attestation/guest boundary関連回帰は通常環境で255 passed。sandbox内AF_UNIX EPERMは通常環境では再現せず、実装HOLDではない。
- **C: HOLD解消後** — Linux isolation acceptance、外側shell/poweroff証跡の正式判定、AUTHENTICATED_READY、authenticated E2E、実provider benchmark。
- **D: 別途承認** — VM再実行、authentication、credentials、provider、外部network、Git commit/push/tag/release。
- **E: 仕様・観測不足** — 現行v17/v17修正版の証拠だけでは、marker未生成・serial未転送・受信欠落・parser欠落を一意に決められない。

## 再開時に検証する仮説

停止処理がguest serialの未配送データを捨てていないかを、raw outputを保存せず、固定receiptだけで切り分ける。現時点ではこの仮説を根拠に実装や受入条件を変更しない。

