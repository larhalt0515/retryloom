# Retryloom 段2設計追補2 採用記録

採用日: 2026-12-07

## 所有者決定

所有者は2026-12-07に「進めよう」と述べ、設計追補2に基づく実装作業を委任した。対象文書 `BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md` を採用する。

provenance: `source_type: conversation-derived evidence`, `source_date: 2026-12-07`, `source_status: owner decision and delegated implementation (「進めよう」＋承認委任)`, `path: null`, `sha256: null`。

## 採用範囲

- probe child固定argvと `retryloom-probe-child/1` 入出力契約。
- C-owned canaryの生成、identity照合、独立観測、限定的撤去・復帰境界。
- Phase 2〜4の受入条件およびfailure/quarantine契約。
- 既採用の固定script＋専用FD方式、OJ-2=A、D-1 fail-closed、限定PGID契約、直接起動遮断を維持する。

本記録は設計採用と実装委任のみを記録する。pin、trust manifest、approval、実走authorizationを作成・採用せず、実走、dispatch、live replay、provider実行、認証情報参照、課金、pushを許可しない。合成fixtureによる実装・試験に限定する。

## 状態の制約

production gateは閉鎖したままとし、実配備不在では `ready=false`。段1受入、Step 5、releaseは **BLOCKED** のままである。canonical archiveの同期および実配備の採用・実走はこの記録の範囲外。
