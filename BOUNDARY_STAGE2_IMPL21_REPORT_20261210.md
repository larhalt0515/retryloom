# Retryloom 段2 impl21 R4・実layout適格性再確認報告

## 結論

`/Volumes/RL` の基本属性はAPFS、Owners Enabled、uid/gid `501:20`、mode `0700` で、impl20で問題となったgroup writeは解消している。しかし、設計v2が要求するnative ACL raw取得・ACE解釈とmount/firmlink backendによるU5確認は完了していないため、Vの適格性は確定できない。設計v2 §3.5の停止条件に従い、layout作成とR4 native実行には進まなかった。

## 実施内容とVの実測

2026-12-10に、`diskutil info`、`stat`、`mount`、`ls -ldeO@`で読み取り確認した。volumeのformat/mount/rename、既存volume管理物・データ・元checkout・WIPへの変更は行っていない。

| 項目 | 実測 | 判定 |
|---|---|---|
| Filesystem / mount | APFS、device `disk3s8`、mount point `/Volumes/RL`、Owners Enabled。`/dev/disk3s8 on /Volumes/RL (apfs, local, journaled, protect)`。volumeはread-onlyではない。 | 基本属性を確認。 |
| mount境界 | `/Volumes` はdevice `16777232`、`/Volumes/RL` はdevice `16777239`・inode `2`。 | 別volumeへのmount境界を確認。firmlink/backendの厳密な適格性は未確認。 |
| owner / group / mode | `/Volumes/RL`: uid `501`、gid `20`、mode `0700`、flags `0`、directory。`/`と`/Volumes`はroot所有・mode `0755`。 | impl20の`0775`から変更後の値を再確認。owner/modeの基本条件に合致。 |
| ACL | `ls -ldeO@`の表示に明示ACL entryはなかった。 | native `acl_get_fd_np` raw、A0 bytesとの一致、ACEのprincipal/permission/flags解釈は未測定。ACL適格とは判定しない。 |
| 既存volume管理物 | `.Spotlight-V100`、`.Trashes`、`.fseventsd`が存在。いずれも保持し、変更していない。 | 既存物を保全。 |
| layout leaf | `/Volumes/RL/t`、`/Volumes/RL/w`、`/Volumes/RL/r`はいずれも不存在。 | 作成せず停止。 |

## R4・layout

- TRUST_ROOT、WORK、run_parentおよびその子rootは作成していない。各rootの作成後owner/mode/ACL照合も未実施。
- `research-tools/design2_collect.py` の `a3-baseline` は、固定出力先を確認した後に「impl17 scope外、target selection/permission未登録」として拒否する実装である（679–693行）。したがって、このCLIからR4 baselineを実行していない。
- native ACL getter、XATTR reader、A3 baseline raw採取、positive control、socket/native probeは実行していない。setterは使用していない。
- pin、trust manifest、approval、authorizationは作成・採用していない。registrationは無効のまま。

## 残件と4段階判定

| 段階 | 判定 |
|---|---|
| 段2全体コード受入 | **BLOCKED**。impl19でR1〜R3の研究資料収集は完了。U1〜U7の不足とR4未実施は未解消。 |
| mode qualification | **BLOCKED／未実施**。Vのnative ACL raw/ACE意味解析とmount/firmlink backend確認がなく、layoutも未作成。 |
| deployment採用 | **BLOCKED／未選択**。registration無効。pin/trust manifest/approval/authorizationなし。 |
| 段1受入・Step 5・release・live replay | **BLOCKED／未実施**。 |

`ready=false`、production gate閉鎖を維持する。dispatch、live replay、認証情報への接触・転送、課金・契約、保存リセ消費、データ削除・原本上書き、公開、個人情報開示、absence観測契約の変更（A3不変、error 42 raw保持）は行っていない。commit/pushなし。

## 検証

- `/usr/sbin/diskutil info /Volumes/RL` → APFS、Owners Enabled、device `disk3s8`、read-onlyでないことを確認。
- `/usr/bin/stat -f ... / /Volumes /Volumes/RL` → ancestorとvolume rootのowner/mode/device/inode/flags/typeを確認。RL rootは`501:20`・`0700`。
- `/sbin/mount`、`/bin/ls -ldeO@`、`/bin/ls -laeO@ /Volumes/RL` → mount entry、ACL表示、既存管理物を確認。書込みなし。
- `/usr/bin/grep -n -E 'a3-baseline|baseline' research-tools/design2_collect.py` → 679–693行でbaseline実行がscope外として拒否されることを確認。
- `/usr/bin/stat`によるleaf照会 → `t`、`w`、`r`は不存在。

native ACL rawとACE意味、mount/firmlink backend、実layout各root、R4 A3 baselineは未検証・未実施である。R1〜R3および1772件のsuite結果はimpl19報告からの引継ぎであり、本ランでは再実行していない。
