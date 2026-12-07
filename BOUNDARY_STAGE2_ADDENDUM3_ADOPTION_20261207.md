# Retryloom 段2設計追補3 採用記録

採用日: 2026-12-07

## 所有者決定

所有者は2026-12-07に、ACL/xattrの対象名・内容・native ABIを定めた固定component/OS契約 `darwin_arm64_acl_xattr_v1` を含む `BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md` を採用し、追補3 §8 に基づくPhase 2〜4の実装・合成検証を委任した。

provenance: `source_type: conversation-derived evidence`, `source_date: 2026-12-07`, `source_status: owner-delegated design adoption and implementation (implementation authorization delegated; real-world qualification excluded)`, `path: null`, `sha256: null`。

## 採用範囲

- 追補3 §§1–6の固定ACL/xattr component/OS契約、metadata観測・記録、失敗分類、撤去・汚染境界。
- §8のM2-1〜M2-6およびPhase 3・4追加受入条件。
- 追補1・2、canonical設計で既に採用されたPhase 2〜4契約との整合。契約間に矛盾があれば推測で補わず停止する。
- 合成fixtureとtest-onlyのnative境界差替えに限定した実装・検証。実物の副作用を伴うqualificationは別許可を要する。

## 権限・状態の制約

本記録は設計追補の採用と実装委任だけを記録する。pin、trust manifest、approval、production authorization、実走authorizationを作成・採用・発行しない。実走authorizationの提示ではなく、実物のACL/xattr native API実行、canary作成、metadata変更、escrow移動などの実物qualificationは許可しない。dispatch、live replay、provider実走、認証情報参照、課金、pushも許可しない。

Test-onlyのnative境界差替えは合成証拠であり、OS enforcement、実filesystem適合、production資格確認の代替ではない。実配備がないため `ready=false`、production gate閉鎖を維持する。段1受入、Step 5、releaseは **BLOCKED** のままとする。canonical archive同期は本記録の範囲外であり、同期済みとは扱わない。
