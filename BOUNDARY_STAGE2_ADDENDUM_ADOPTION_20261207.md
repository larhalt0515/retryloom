# Retryloom 段2設計追補 採用記録

採用日: 2026-12-07 02:07（所有者の明示選択）  
対象: `BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md`  
記録種別: 会話由来の設計採用記録。実装・配備・実走承認ではない。

## 採用内容

- 段2実装の設計追補を採用する。特に、S2 §7.3 の独自 `--protocol` / `--bootstrap-fd 3` 案を置き換える「固定script + 専用read-only FD」方式を採用する。
- IPC `/2`、固定supervisor起動vector、C-owned trusted operation context、発行済みexact authorization handleの検証、拒否経路、C schedule、S bootstrap/IPC、Runner/Engine配線を合成fixtureで実装する。
- OJ-2=Aを維持する。D-1推奨どおり必須資源に一件でも未確認があれば配備全体を拒否する。production gateは閉鎖し、実配備不在では `ready=false` とする。

## 維持する禁止・状態

pin、trust manifest、approval、承認記録、実走authorizationを作成・採用しない。dispatch、live replay、provider実走、認証情報参照、課金、pushを行わない。設計にないfield・flag・argvを追加しない。canonical archiveは同期しない。段1受入、Step 5、releaseはBLOCKEDのままとする。

## 出典とprovenance

所有者の選択は依頼文に記録された会話由来の証拠である。`source_type: conversation-derived evidence`、`source_date: 2026-12-07`、`source_status: owner-approved design addendum`、`path: null`、`sha256: null`。セッション記録や認証情報は複製しない。

採用対象の追補SHA-256: `210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547`。

本記録は設計追補の採用だけを示し、実装完成、実物qualification、配備採用、live許可、段1受入、release可を意味しない。既存設計・報告書は変更しない。
