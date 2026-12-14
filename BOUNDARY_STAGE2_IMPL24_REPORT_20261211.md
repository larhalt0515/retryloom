# Retryloom 段2 impl24 報告 — design4 Slice U5-C2

## 結論

Slice U5-C2のnativeメモリ内参照・codec検査を実施した。macOS 15.7.3 / build 24G419 / arm64、Python 3.14.6、固定library `/usr/lib/libSystem.B.dylib` でA0、A1、既知2 ACEの参照ACLを作成し、既存再構築codecのrawとlength・SHA-256・全bytesが各ケースで一致した。実object、filesystem getter、target pathには触れていない。`ready=false`、production gate閉鎖、段2全体・mode qualification・deployment採用BLOCKED、段1受入・Step 5・release・live replay BLOCKED／未実施を維持する。

## 実装・修正

- `src/retryloom/replay/u5_research.py`: SDKに存在しない`acl_get_permset_np`を必須bindingから除去した。SDK宣言どおり`acl_set_permset_mask_np(entry, mask)`を直接呼ぶよう変更し、再構築error operation一覧も合わせた。A3 §3.2の固定setter recipeを満たすために必要な最小修正。
- `tests/test_u5_research.py`: direct entry+mask呼出しとsetter失敗のdiagnosticを検査するテストへ更新。旧bindingの未対応getter経路は削除した。
- ACL recipeはA3固定値のまま。新しいproduction setter・汎用probe・filesystem設定経路は追加していない。

## Native参照記録

実行環境は`platform.platform()`で`macOS-15.7.3-arm64-arm-64bit-Mach-O`、machine=`arm64`、Python `3.14.6`。固定libraryは`/usr/lib/libSystem.B.dylib`、選択SDKは`xcrun --show-sdk-version`で`26.2`。SDKはhost条件ではなく開発資料として記録した。

すべてのnative callは直前にerrnoをclearし、returnと直後のerrnoを記録した。各caseの構築・codec再構築で、`acl_get_flagset_np`、`acl_clear_flags_np`、`acl_create_entry_np`（ACEごと）、`acl_set_tag_type`、`acl_set_qualifier`、`acl_set_permset_mask_np`、entry flag clear/set callsはすべてreturn=0 / errno=0。`acl_size`と`acl_copy_ext`は下表のbytes長を返しerrno=0、`acl_free`はreturn=0 / errno=0。`acl_init`は各回non-NULL / errno=0。0 ACEの終端recordは`ACL_FIRST_ENTRY`、1件以上は`ACL_NEXT_ENTRY`、return=-1 / errno=EINVALをcodec入力として与えた。native `acl_get_entry`による対象ACL列挙ではない。

| 参照 | 固定recipe / codec入力ACE順 | raw length | SHA-256 | 全bytes一致 |
|---|---|---:|---|---|
| A0 | `acl_init(0)`、flags=0、0 ACE | 44 | `cf30a0fb0558451a58479c98595d7419245dfb0f2937d8fb0f6921da355ff0f2` | yes |
| A1 | flags=0、ALLOW / OWNER GUID `abcdefabcdefabcdefabcdef0000000a` / READ_ATTRIBUTES `0x80` / entry flags=0 | 68 | `d70a36f03212442192c9cf6dd46203f41cdd0b6bd6438e2876517d5c3fee527c` | yes |
| known-multi | 上記A1 ACEの後にDENY / EVERYBODY GUID `abcdefabcdefabcdefabcdef0000000c` / READ_DATA `0x2` / entry flags=0 | 92 | `b7664922c43e32233c940c30a6393847303a96855d38758d7add005f529e9da6` | yes |

参照raw hex（codec再構築rawも同一）:
- A0: `012cc16d00000000000000000000000000000000000000000000000000000000000000000000000000000000`
- A1: `012cc16d00000000000000000000000000000000000000000000000000000000000000000000000100000000abcdefabcdefabcdefabcdef0000000a0000000100000080`
- known-multi: `012cc16d00000000000000000000000000000000000000000000000000000000000000000000000200000000abcdefabcdefabcdefabcdef0000000a0000000100000080abcdefabcdefabcdefabcdef0000000c0000000200000002`

A0はACL作成・clear flags・size/copy/free、A1はこれにACE create・tag・qualifier・permission-mask・entry-flag callsを各1回追加、known-multiはACE field callsを順序どおり2回実行した。再構築codecでも同じcall集合を各ケースで実行し、A0/A1/multiそれぞれrawを完全比較した。呼出しログでは全callのreturn/errnoを確認し、ポインタ戻り値はnon-NULLとして記録した。合成`REFS`はこの検査の参照値に使っていない。

初回native loadは`acl_get_permset_np`のdlsym不在で停止した。SDK 26.2の`sys/acl.h`は`acl_set_permset_mask_np(acl_entry_t, acl_permset_mask_t)`を宣言し、SDK man pageもentry handleへmaskを直接設定すると定義しているため、既存bindingの不一致を修正してから再実行した。A3のraw比較条件を緩めず、初回失敗を含む原因と修正を記録した。

## 検証

検証: `PYTHONPATH="$PWD/src" ~/試作品/reflex/.venv/bin/python`によるnativeメモリ内実行 → A0/A1/2 ACEの全native call結果を記録し、raw length・SHA-256・全bytes一致を確認。`cd ~/試作品/reflex && .venv/bin/python -m pytest tests/test_u5_research.py -q` → **163 passed in 0.89s**。

## 完了境界・未検証事項

- U5-C2 native参照・メモリ内codec検査: **PASS（このhost/libraryでの実測限定）**。
- 実filesystem getter支持、実host target ACL、全ancestor適格性: **未検証**。対象path未選択のためSlice U5-R3は実施していない。
- native成功は実objectへの設定、filesystem上のA0/A1観測、mode qualification、deployment採用の証拠ではない。
- A3 absence契約およびerror 42 raw保持、`ready=false`、production gate閉鎖、段2全体・mode qualification・deployment採用BLOCKED、段1受入・Step 5・release・live replay BLOCKED／未実施を維持。
- dispatch、live replay、認証接触・転送、課金、保存リセ消費、削除・原本上書き、公開、個人情報開示、pin/manifest/approval作成・採用、registration有効化、layout作成、実host target観測、commit・push、UID→GUID変換、`mbr_*`、Directory Services、account名・資格情報探索は未実施。
