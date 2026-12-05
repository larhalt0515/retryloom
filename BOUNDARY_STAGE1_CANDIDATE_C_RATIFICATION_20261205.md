# Retryloom 段1 — 候補C追認記録

決定日: 2026-12-05  
決定者: 所有者  
状態: **所有者決定 — 候補Cを追認**

## 決定の根拠

v7 報告書 §2.5 は、macOS kernel が sandbox の再適用を `forbidden-sandbox-reinit` で拒否し、SBPL から許可できず、native Codex・`sandbox-exec`・`sh` に再適用を許す entitlement もないと実測記録した。deny-default と allow-default の外側 profile の双方で同じ拒否が再現されている（`BOUNDARY_STAGE1_V7_REPORT_20261205.md` §2.1–2.5）。

この確定結果を理由に、所有者は v7 報告書 §「所有者判断事項」の選択肢1を採用した。

## 採用内容

1. `BOUNDARY_STAGE1_DETERMINATION_20261204.md` §3.5 が完成 profile の受入に要求する、Codex のローカル sandbox 経路（nested）の要件を撤廃する。
2. `HostSupervisedBoundary` / transport の実経路で prepare → probe → lease → spawn を通し、子を supervisor の SBPL を適用した `sandbox-exec` 直接で起動する形を、完成 profile 実測形の候補Cとして追認する。
3. 保証差分を明記する。probe は Codex の自前 sandbox を経由しない。隔離は supervisor の SBPL が単独で担う。停止保証は `host_supervised_pgid_v1` の限定PGID契約（自ら作った PGID 内）であり、全子孫停止を保証しない。
4. v7 で stub だった probe callable を実物化する。固定・非秘密の操作を実行して §3.6 の閉じた `ProbeReceipt` を構成・照合し、照合不成立時は prepared/lease を発行しない。

## 判定への影響

`BOUNDARY_STAGE1_DETERMINATION_20261204.md` §7.2 と OJ-1=B は、本追認と v8 Phase 3 の実測が合格した場合に限り「充足（候補C形・追認済み）」と判定できる。これは nested 経路の実測ではなく、追認後の代替形の判定である。

独立 pin 採用、trust manifest、別途承認された実走、Runner 配線および live replay は本決定の対象外である。段1受入完了・release 可を意味しない。

## 原本との関係・出典

`BOUNDARY_STAGE1_DETERMINATION_20261204.md`、`BOUNDARY_STAGE1_OJ1_DECISION_20261204.md`、`BOUNDARY_STAGE1_V7_REPORT_20261205.md` の既存本文は変更しない。本記録は所有者判断の追補である。

- v7 報告書: `BOUNDARY_STAGE1_V7_REPORT_20261205.md` §2.1–2.5（nested 不可能の実測）、§3.1–3.3（候補Cの定義と当時の stub）、§4（OJ-1=B 補助実測）、§「所有者判断事項」1（本決定の選択肢）
- 確定案: `BOUNDARY_STAGE1_DETERMINATION_20261204.md` §3.5、§3.6、§7
- OJ-1 記録: `BOUNDARY_STAGE1_OJ1_DECISION_20261204.md`（2026-12-04 に B 採用済み）

Provenance: source_type conversation-derived evidence; source_date 2026-12-05; source_status explicit owner determination; path null; sha256 null.
