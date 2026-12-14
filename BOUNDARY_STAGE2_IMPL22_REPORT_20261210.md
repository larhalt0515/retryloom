# Retryloom 段2 impl22 報告 — U5 backend reader

## 結論

U5 readerと合成試験を追加した。reader内のraw ACL header entry count照合は未達のため、U5受入と段2全体の受入は **BLOCKED** のまま。実host観測・mode qualification・deployment採用・段1受入・Step 5・release・live replayは実施していない。`ready=false`、production gateは閉鎖状態を維持する。

## 変更

- `src/retryloom/replay/u5_research.py`
  - libSystem ACL、mount、attribute APIのreaderとopaque ACE decode、component walkを研究専用moduleに実装した。
  - filesystem rootから各ancestor、登録root、対象まで保持dirfd/no-followで照合し、before/afterとabsolute re-walkを検査する。mount identityはfstatfs全fieldで比較する。
  - A0は渡されたA3参照bytesとの完全一致だけを認め、NULL＋ENOENTをA0へ補完しない。A1はfixture-recognizedとして記録し、node/result eligibleにはしない。
  - JSON validator、raw/JSON/TSV writer、独立cross-validatorを追加した。検証関数はrecord外から渡される`AclReferences`を必須とし、A0/A1 matchを参照bytesのdigest・length・shapeに照合する。
  - 既存collector、qualification graph、registration setter、production配線は変更していない。
- `tests/test_u5_research.py`
  - native APIを呼ばず、pytestの隔離tmp領域と合成APIだけで reader、拒否経路、raw/JSON/TSVの対応を検査する。
  - forged A0/A1 match、A1 eligible昇格、raw/JSON/TSV改変を拒否する試験を含む。
- `BOUNDARY_STAGE2_IMPL22_REPORT_20261210.md`
  - この実装報告を追加した。

## 検証

検証: `cd /Users/hiroeharuto/試作品/reflex && .venv/bin/python -m pytest tests/test_u5_research.py -q` → **126 passed in 0.36s**。検証範囲はU5専用の合成unit/integration testであり、実host/APIの実行ではない。

合成end-to-endではreader結果からJSON、2種のTSV、raw artifactをtmp領域へ作成し、`cross_validate_artifacts(..., REFS)`で再検証する。テストはrawの欠落・追加・改変とJSON/TSVの改変を拒否する。A0/A1参照`REFS`も合成値であり、A3固定recipeによる実host参照値ではない。

## 未達・残件

1. **ACL raw header entry count照合は未実装。** design3 §3.2はraw header countとの照合を要求する一方、§3.1はexternal encodingの手解析を禁じる。手元のMacOSX 26.2 SDK `acl_copy_ext(3)`もexternal representationの内部構造を仮定しないよう記載している。推測したheader parserは追加せず、native `acl_get_entry`列挙・opaque raw re-import一致までに留めた。この矛盾は解決していないためU5 acceptanceは未達。
2. **参照bytesの信頼起点はこのsliceでは生成・資格確認していない。** JSON/raw再検証時には、recordから取り出した値でなく、A3の固定recipeから独立に得た信頼済み`AclReferences`を呼出側が供給する必要がある。合成試験値はnative証拠ではない。
3. `/Volumes/RL`等の所有者選択実host pathは読んでいない。R4 native baseline、A3 baseline CLI、ACL setter、layout作成` t/w/r `、registration/pin/manifest/approval、qualification、production接続は未実施。
4. A3 absence契約とnative baseline error 42 raw recordは変更していない。未知・不確かなACL状態をeligibleへ補完しない。

## 4段階判定

| 段階 | 判定 | 根拠 |
|---|---|---|
| U5 reader・合成試験の受入 | **BLOCKED（部分実装）** | 126件の専用合成試験は通過。raw header entry count照合が設計上の未解決で残る。 |
| 実host mode qualification | **BLOCKED／未実施** | 実path/native observation、R4、A3基準値、mapping artifact、全ancestorの実測なし。 |
| deployment adoption | **BLOCKED／未採用** | registration有効化、pin/manifest/approval、production接続なし。 |
| 段1受入・Step 5・release・live replay | **BLOCKED／未実施** | 本sliceの対象外であり、いずれも開始していない。 |

## 禁止事項・状態維持

dispatch、live replay、認証接触・転送、課金、保存リセ消費、削除・原本上書き、公開、個人情報開示、absence契約変更、pin/manifest/approval作成・採用、registration有効化、layout作成、commit/pushは行っていない。A3不変、error 42 raw保持、`ready=false`、production gate閉鎖、段2全体・mode qualification・deployment採用BLOCKEDを維持する。
