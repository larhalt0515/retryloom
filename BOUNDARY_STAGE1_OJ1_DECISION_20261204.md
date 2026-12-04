# Retryloom 段1 OJ-1 所有者決定

決定日: 2026-12-04  
状態: **所有者決定 — B 採用**

## 問い

原本には「probe は network deny」とする規定がある一方、段1では provider と同一の outbound-IP 許可 profile を使う probe が必要とされている。この2条件は同時には満たせないため、probe に適用する network 保証範囲を選択する。

## 選択肢

- **A:** 全 probe で従来どおり OS による network deny を維持する。同一 outbound-IP 許可 profile での probe は実施しない。
- **B:** 固定・非秘密・認証なし・dispatch なしの probe に限り、provider と同じ outbound-IP 許可 profile で検査してよい。

## 決定

所有者は **B** を採用した。

B により、対象条件を満たす probe は provider と同じ outbound-IP 許可 profile で試験できる。その probe については **OS による network 拒否の保証はない**。無通信であることは実測・観測で確認する。観測で通信が検出された場合は直ちに probe を止め、結果を証拠に記録する。

## 変わらない条件

この選択だけでは、段1受入や release readiness は成立しない。いずれも引き続き BLOCKED とし、次が別途必要である。

- 配備値の測定
- 完成した実装
- 実機 probe
- 所有者が別保管した承認記録を起点とする独立 deployment pin の採用
- 別途の所有者承認を得た live replay

この決定は認証値への接触、provider dispatch、`replay --execute`、課金、または live replay を許可しない。

## 原本との関係

`BOUNDARY_DESIGN_20261202.md`、`BOUNDARY_DESIGN_ADDENDUM_LIMITED_PGID_20261203.md`、`BOUNDARY_STAGE1_DETERMINATION_20261204.md` は変更しない。この記録は OJ-1 の採用を記録する新規文書であり、設計原本の改変ではない。
