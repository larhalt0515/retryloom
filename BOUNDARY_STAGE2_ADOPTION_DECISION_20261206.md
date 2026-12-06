# Retryloom 段2 canonical 設計の採用記録

決定日: 2026-12-06 23:31
状態: **設計契約採用。実装・deployment 採用・実走承認ではない。段1受入・release は BLOCKED。**

## 採用範囲

所有者は `BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md`（開始時点 `f90024f`）を段2実装の設計契約として採用した（D-2 推奨案）。設計に定める schema、型、検証順序、固定起動、Runner 統合の範囲を実装対象とする。既存文書は書き換えない。

- **OJ-2 = A:** 既存の `exec --json --sandbox workspace-write --model MODEL -` argv を維持する。run の設計上の `--ephemeral` 差分も維持する。native Codex の実ツール動作・nested sandbox 適合は別ゲートで止める。sandbox bypass、`danger-full-access`、設計にない flag/argv を追加しない。
- **D-1:** 採取・確認できた値だけを記録対象にする。必須資源が1件でも未確認なら deployment 全体を拒否する。空配列や過去 hash で不足を埋めない。
- **Production gate:** 閉じたまま。採用済み実配備が存在しない状態では `ready=false`。合成 fixture の結果は配備採用・実行 ready を示さない。
- 段1受入、Step 5、release readiness は **BLOCKED** のまま。

## 禁止・対象外

この記録は pin、trust manifest、deployment、approval、実物 qualification の作成・採用を認めない。認証情報へのアクセス、provider dispatch、live replay、provider 実走、課金、push も含まない。実物 qualification、独立 pin/manifest/approval の採用、canonical archive 同期は別作業とする。

## Provenance

`source_type: conversation-derived evidence`; `source_date: 2026-12-06`; `source_status: explicit owner decision`; `path: null`; `sha256: null`。これは会話で明示された設計選択の記録であり、独立 approval record や deployment pin ではない。
