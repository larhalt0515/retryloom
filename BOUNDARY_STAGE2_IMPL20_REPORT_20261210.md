# Retryloom 段2 impl20 R4・実layout実測報告

## 結論

`/Volumes/RL` は現状のmodeが設計上のprivate layout条件を満たさないため、適格性確認をここで停止した。既存状態を変更せず、`t`・`w`・`r`を作成せず、R4 native baselineは実行していない。mode不適合をchmod等で補正することも行っていない。

`ready=false`、production gate閉鎖、段2全体コード受入・mode qualification・deployment採用はBLOCKED、段1受入・Step 5・release・live replayはBLOCKED／未実施のまま。

## 対象と実施内容

参照した必読資料:

- `BOUNDARY_STAGE2_IMPL19_REPORT_20261209.md`
- `BOUNDARY_STAGE2_ADDITIONAL_DESIGN2_20261209.md`

2026-12-10に`/Volumes/RL`とその既存直下を読み取り確認した。既存volume、既存データ、元checkout、WIPは変更していない。出力先の本報告書は作成前に不存在を確認した。

## V適格性の実測

| 項目 | 実測 | 判定 |
|---|---|---|
| Filesystem / mount | `diskutil info`: APFS、device `disk3s8`、mount point `/Volumes/RL`、Owners Enabled、read-onlyではない。`mount`: `/dev/disk3s8 on /Volumes/RL (apfs, local, journaled, protect)`。 | filesystem種とmount entryは確認。 |
| mount境界 | `/Volumes`のdeviceは`16777232`、`/Volumes/RL`は`16777239`。`/Volumes/RL`のinodeは2。mount情報も別volumeを示す。 | volume mount境界を確認。firmlink/backendの詳細な適格性までは確認していない。 |
| owner / group | `/Volumes/RL`: uid `501`、gid `20`。 | ownerは予定uid/gidと一致。 |
| mode | `/Volumes/RL`: `0775`。`/Volumes`と`/`はroot所有・`0755`。 | **不適格。** RL rootのgroupにwrite権限があり、private root条件を満たさない。 |
| ACL | `/bin/ls -ldeO@ /Volumes/RL`では明示ACL entryは表示されなかった。 | 表示上の結果のみ。native `acl_get_fd_np`のraw bytes、A0一致、ACE解釈は未測定であり、ACL適格とは判定しない。 |
| 既存layout leaf | `/Volumes/RL/t`、`/Volumes/RL/w`、`/Volumes/RL/r`はいずれも不存在。直下には`.Spotlight-V100`、`.Trashes`、`.fseventsd`が存在。 | leafは未作成。既存volume管理物はそのまま保持。 |

root modeがprivate条件を満たさないため、設計v2 §3.5の停止条件に従い、後続のlayout作成・baseline取得へ進まなかった。既存nodeをchmod/chown/ACL操作で適格化しない同設計§3.4も維持した。

## Layout / R4

- `TRUST_ROOT=/Volumes/RL/t`、`WORK=/Volumes/RL/w`、`run_parent=/Volumes/RL/r`およびその子rootは作成していない。
- owner/mode/ACLのroot照合は、作成対象がないため未実施。
- A3 baseline native reader、ACL/XATTRのnative getter、positive control、socket/native probeは実行していない。
- pin、trust manifest、approval、authorizationは作成・採用していない。registrationは無効のまま。
- dispatch、live replay、credential接触、課金・契約、保存リセ消費、原本上書き・削除、公開、absence契約変更は行っていない。commit/pushも行っていない。

## 残件と4段階判定

| 段階 | 判定 |
|---|---|
| 段2全体コード受入 | **BLOCKED**。R1〜R3の研究資料収集はimpl19の結果のまま。U1〜U7の不足とR4未実施は未解消。 |
| mode qualification | **BLOCKED／未実施**。V rootのmode不適合により停止。R4 native baselineも未実施。 |
| deployment採用 | **BLOCKED／未選択**。registration無効。pin/trust manifest/approval/authorizationなし。 |
| 段1受入・Step 5・release・live replay | **BLOCKED／未実施**。 |

## 検証

- `/usr/bin/stat -f ... /Volumes/RL` → owner `501:20`、mode `0775`、device `16777239`、inode `2`。
- `/usr/sbin/diskutil info /Volumes/RL`および`/sbin/mount` → APFS、Owners Enabled、`disk3s8`が`/Volumes/RL`へmount。
- `/bin/ls -laeO@ /Volumes/RL` → 設計対象leafはなく、既存volume管理directory 3件を確認。書込みなし。
- `/usr/bin/stat`と`/bin/ls -ldeO@` → ancestorとvolume rootのowner/modeを確認。RL rootの`0775`を不適格と判定し、layout/native実行を停止。

V rootのnative ACL raw取得・意味解析とfirmlink/backend全適格性、実layout各root、R4 native観測は未検証である。mode不適合の解消は本作業では行わない。
