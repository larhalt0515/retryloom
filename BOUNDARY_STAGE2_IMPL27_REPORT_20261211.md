# Retryloom 段2 impl27 報告 — design5 Slice U5-D5-C1

## 結論

**U5-D5-C1を合成受入の範囲で完了した。** REALDEVIDと通常viewの値が異なる場合のfindingを、同一FDの破損と断定せず「通常viewとの差、論理／物理対応は未資格」と説明するよう変更した。findingは引き続き`unresolved`であり、比較条件・停止条件・eligible集合・A3・全ancestor walkは変更していない。実hostの観測・資格化ではない。

## 範囲とprovenance

- 変更対象: `src/retryloom/replay/u5_research.py`、`tests/test_u5_research.py`。
- reader変更後SHA-256: `e4690873616192c8859f7fe51033c50e65bfd24db609bed6937cc56f112e6cc2`。
- impl26保存recordのcollector SHA-256: `dfed4e0616ec52d149fac7fe29f61033a4894dea7ed2d405bb79d016160c46f4`。
- 作業開始時の現行reader SHA-256は`492e4ec9210ecc03f26a4fd8366a97aac2c933381bc8d0fa154dbdf0a735f6f0`で、impl26保存recordとは不一致だった。既知のimpl26研究出力にはobservation、run-status、native-references、projectionのみがあり、実行reader bytesは含まれていない。**impl26実行bytes未回収**として扱い、source OID・過去164 passed・SHAの記録だけで同一性を補っていない。現行readerへの別の合成受入として進めた。
- hash確認範囲はdesign5指定の既知recordのみ。履歴・全環境の探索、過去recordの書換えはしていない。
- impl26の実測、研究record、raw、過去報告、A3原本とerror 42 rawは変更していない。

## 必須合成case

| design5 §6.1 case | 結果 |
|---|---|
| component 0でACL NULL＋ENOENT、identity差なし | **PASS** — unresolved、node 1件。child `open_at`は0回、ACL getterはrootのbefore／after各1回。両momentでerrno=2、raw不在、ACE/A0成功記録なし。 |
| root ACL=A0、通常／実view間だけのREALDEVID差 | **PASS** — 未資格のcross-view差を診断しunresolvedを維持。同一viewのREALFSIDと`fstatfs.f_fsid`の一致を矛盾扱いしない。artifact保存後のcross-validationも元observationと一致。 |
| ACL NULL＋ENOENTとREALDEVID差の同時発生 | **PASS** — 両findingが保存され、unresolved、node 1件、child open／ACL callなし。ACL rawを作らず、保存・projection・再検証後もobservationが一致。 |
| ACL errno=42および別API error | **PASS** — errno 42／EIOを保持し、errno=2へ変換しない。両momentのrawは不在。 |
| before／after差、必要attribute欠落 | **PASS** — ACL errnoの変化（EIO→42）を保持し、差をunresolved findingとして記録。必要attribute欠落もerror／unresolvedで停止。 |
| root==target、role VのACL失敗 | **PASS** — target nodeのbefore／after双方でerrno=42とraw不在を保持し、roleによる免除なしでunresolved。 |
| 同一view REALFSID不一致、NOFIRMLINKPATH差、親子mount遷移 | **PASS** — 既存の別findingと停止判定を維持（`test_attribute_identity_mismatches_are_unresolved`、`test_mount_identity_transition_between_components`）。 |
| 全条件成立の既存合成正常系 | **PASS** — 既存full-walk合成eligible経路を維持（`test_full_walk_identity_match_is_synthetic_research_eligible`）。 |

合成target値はfixture内だけで使用した。native libraryのload、実target open、mount table/raw blobのfixture転記はしていない。

## 検証と維持状態

検証: `cd ~/試作品/reflex && .venv/bin/python -m pytest tests/test_u5_research.py -q` → **172 passed in 0.86s、失敗0件**。変更後readerの直接呼出し・collector・projection・validator・artifact保存／cross-validationを含む専用test fileを実行した。`rg -l 'u5_research' src tests`では直接importを含むtest fileは`tests/test_u5_research.py`のみで、別のproduction配線はない。

REALDEVIDの不等値停止は削除せず、通常viewとの差と対応未資格をreason文字列で明示する。REALFSID対fstatfs、NOFIRMLINKPATH、親子mount遷移のfindingは別条件のまま。schema v2、field集合、projection、過去artifact互換性を変更していない。

`ready=false`、production gate閉鎖、段2全体・mode qualification・deployment採用BLOCKEDを維持する。段1受入・Step 5・release・live replayはBLOCKED／未実施。所有者判断O1〜O5はいずれも未採用。実host再観測、別exact target選択、layout／ACL変更、R4 native baseline、FilePin／pin／manifest／approval作成・採用、registration／dispatch／認証／課金／削除／公開、commit／pushは行っていない。
