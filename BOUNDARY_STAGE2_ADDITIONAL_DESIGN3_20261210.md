# Retryloom 段2 追加設計 v3 — U5 native ACL・mount/firmlink・閉じた観測record

- 作成日: 2026-12-10
- 対象: U5 locatorのnative ACL／mount／firmlink検証と、次回の研究reader実装範囲
- 配置案: `candidate-20261209`
- immutable source: `d6f3914d560da4e32f83b6db8a59ef33a9eb2284`
- 観測host: macOS 15.7.3 / build `24G419` / arm64、kernel `xnu-11417.140.69.705.2~1/RELEASE_ARM64_T8132`
- 確認SDK: MacOSX 26.2 SDK / build `25C58`

## 0. 結論と固定境界

本書はU5の研究用reader、合成試験、実host readonly観測を具体化する。**実装・layout作成・`/Volumes/RL`の観測・R4 native baseline・ACL positive setterは今回実行しない。** `ready=false`、production gate閉鎖、段2全体／mode qualification／deployment採用はBLOCKED、段1受入・Step 5・release・live replayはBLOCKEDまたは未実施のままである。

本書の最終判定は `eligible` / `ineligible` / `unresolved` の三分類とする。`eligible` は研究対象pathを次のreadonly観測へ進められることだけを意味し、productionの `passed`、approval、NativeMetadataRecordの成功、deployment採用を意味しない。`ineligible` は明示した不適合、`unresolved` はAPI／ABI／意味／観測が不十分な停止である。どちらもproduction gateを開かない。`missing-layout` と `transition-observed` は三分類とは別の観測状態であり、どちらも最終的な `eligible` ではない。

A3のabsence契約は変更しない。A0はnon-NULL ACLの独立した0 ACE external bytes完全一致であり、NULL＋ENOENTをA0へ補完しない。native baseline error 42のraw recordと再現手順も変更しない。既存CLI `research-tools/design2_collect.py a3-baseline` の対象選択・許可未登録による実行拒否も変更しない。

禁止事項は継続する: dispatch、live replay、認証接触・転送、課金、保存リセット消費、削除・原本上書き、公開、個人情報開示、absence契約変更、pin/manifest/approval作成・採用、registration有効化、layout作成、commit・push。UID→GUID変換、`mbr_*`、Directory Services、account名・資格情報探索も導入しない。

## 1. 一次資料と証拠の格付け

確認した定義は、hostのMacOSX 26.2 SDKの `usr/include/sys/acl.h`, `attr.h`, `kauth.h`, `mount.h`、`acl_copy_ext(3)`, `getattrlist(2)`, `statfs(2)`, `getmntinfo(3)` とする。`libSystem.B.dylib` の存在とexport確認は利用可能性の証拠であり、実行hostでの成功を保証しない。

XNU／Libc sourceは次を参照する。

- XNU `bsd/kern/kern_authorization.c`: ACL evaluator、well-known GUID、credential/group判定。
- XNU `bsd/kern/kern_credential.c`: owner／everybody等の判定補助。
- XNU `bsd/vfs/vfs_syscalls.c`: `fstatfs` とuserlandへexportするmount flag。
- XNU `bsd/vfs/vfs_attrlist.c`: FD版 `fgetattrlist`、extended common attributes、path構築。
- Libc `posix1e/acl.c`, `acl_entry.c`, `acl_file.c`, `acl_perm.c`, `acl_flag.c`, `aclvar.h`: opaque ACL APIのDarwin固有の戻り値と所有権。

確認用URLは `https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-11417.140.69/` と `https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/` の対応pathである。`acl_copy_ext.c` は確認できていないため引用しない。`acl_copy_ext(3)` とSDKをexternal encodingの根拠に使う。

XNU tagとSDK declarationは設計・ABIの根拠であり、稼働kernel bytesの完全同一性証明ではない。合成fixture成功もnative qualificationではない。実host観測、SDK／source照合、合成試験を別欄で記録し、相互に昇格させない。

## 2. U5の入力と非目標

次回readerの入力は、所有者が選んだ登録対象path、componentの期待role、host identity、source OID、collector identityだけとする。`candidate-20261209` のlauncher／controller／config、TRUST_ROOT、WORK_ROOT、run parent、approval格納dir、B／T／Vを対象候補とするが、存在しないleafは作らない。

実在しない予定leafについては、存在する保持親までを検査して `missing-layout` とする。`ENOENT` を安全なleaf、A0、no-firmlink、登録済みmountと解釈しない。既存objectのchmod／chown／ACL／xattr変更、layout補完、別volume作成、mount変更、symlink短縮も行わない。

system ancestorには、S2／A4／A5のowner `0` または採用時euid、group/other writeなし、書込みACLなしを適用する。A3のprobe root／直接親にだけ課すowner=euid、A0／X0／flags=0を全system ancestorへ拡張しない。逆に、system ancestorの条件でprobe fixture条件を緩めない。

## 3. ACL raw ABIとopaque ACE decoder

### 3.1 raw取得

対象は既にno-followでopenし保持したFDである。Pythonなら `ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)` を使い、少なくとも次のprototypeを固定する。pointer所有権とerrnoは各call直後に保存する。

| API | 固定契約 |
|---|---|
| `acl_get_fd_np(int fd, acl_type_t type)` | `ACL_TYPE_EXTENDED=0x00000100`。restypeはopaque `acl_t`。NULLならerrnoを保存して失敗 |
| `acl_size(acl_t acl)` | non-NULL ACLについてexternal byte数を返す。1..4096 bytes以外は拒否 |
| `acl_copy_ext(void *buf, acl_t acl, ssize_t size)` | 返却lengthが `acl_size` と完全一致した場合だけraw bytesを採用。short copy、負値、超過は拒否 |
| `acl_free(void *obj)` | ACLとqualifierの所有権に従って解放。解放成否を観測成功の代替にしない |

raw artifactは `acl_copy_ext` のbytesをそのまま保持し、Hfile／SHA-256、取得FD identity、size、return/errnoと結合する。`acl_copy_ext_native`、hand-rolled struct parse、`acl_to_text` を正規decoderに使わない。textは人間向け補助にも必須とせず、rawとopaque APIを正とする。

non-NULL rawとACE解釈を分離する。A0完全一致だけでは、別ACLにおける他者write／delete／rename／owner変更の不在を証明しない。non-NULL rawを保存せずtextやmaskだけを残すことも不可とする。

### 3.2 ACE走査

同一のnon-NULL `acl_t` から次を使う。

1. `acl_get_entry(acl, ACL_FIRST_ENTRY, &entry)` で開始し、以後 `ACL_NEXT_ENTRY` でraw順に走査する。Darwinでは成功 `0`、終端または失敗 `-1`＋`EINVAL` であり、Linuxの1/0規則を使わない。raw external headerのentry countと独立に照合し、途中終端・過剰entry・128超を拒否する。
2. 各entryで `acl_get_tag_type`、entryに対する `acl_get_flagset_np`、`acl_get_permset_mask_np`、`acl_get_qualifier` を呼ぶ。戻り値、errno、tag、16-byte `guid_t`、permission mask、entry flag maskを保存する。`acl_get_qualifier` が返すqualifierは呼出側が `acl_free` する。
3. ACL自体にも `acl_get_flagset_np` を適用し、ACL flagsを保存する。成功時は内部fieldへの非NULL borrowed pointerを受け取り、参照中は元objectを保持する。戻り値 `0` でも出力pointerがNULLなら `unresolved` とし、mask 0へ補完しない。flagの個別確認に `acl_get_flag_np` を使う場合は、flag不在の正常値 `0` と失敗を区別する。mask decoderを正とし、flagが1つも立っていないmask 0を取得失敗と誤判定しない。
4. 未知tag、qualifier取得失敗、未知permission／entry flag／ACL flag bit、entry count不一致、raw digest不一致を `unresolved` とする。kernelがentryをskipするからといってRetryloomもskipしない。

SDK上のtagは `ACL_EXTENDED_ALLOW=1`, `ACL_EXTENDED_DENY=2`。permission known maskは `READ_DATA/LIST_DIRECTORY=1<<1`, `WRITE_DATA/ADD_FILE=1<<2`, `EXECUTE/SEARCH=1<<3`, `DELETE=1<<4`, `APPEND_DATA/ADD_SUBDIRECTORY=1<<5`, `DELETE_CHILD=1<<6`, `READ_ATTRIBUTES=1<<7`, `WRITE_ATTRIBUTES=1<<8`, `READ_EXTATTRIBUTES=1<<9`, `WRITE_EXTATTRIBUTES=1<<10`, `READ_SECURITY=1<<11`, `WRITE_SECURITY=1<<12`, `CHANGE_OWNER=1<<13`, `SYNCHRONIZE=1<<20` の和とする。ここにないbitは既知の別名へ推測変換しない。

entry flag known maskは `INHERITED=1<<4`, `FILE_INHERIT=1<<5`, `DIRECTORY_INHERIT=1<<6`, `LIMIT_INHERIT=1<<7`, `ONLY_INHERIT=1<<8` の和とする。ACL flagは `DEFER_INHERIT=1<<16`, `NO_INHERIT=1<<17` を記録する。SDK `ACL_FLAG_NO_INHERIT` とXNU定義を混ぜて低bit `1<<0` をDEFER_INHERITとしない。下位16bitはfilesystem privateであり、nonzeroを無視せず `unresolved` とする。

### 3.3 principalの閉じた集合

raw GUIDの16 bytesをhexで保存し、次のwell-known値だけを名前へ対応させる。

| principal | GUID hex |
|---|---|
| OWNER | `abcdefabcdefabcdefabcdef0000000a` |
| EVERYBODY | `abcdefabcdefabcdefabcdef0000000c` |
| GROUP | `abcdefabcdefabcdefabcdef00000010` |
| NOBODY | `abcdefabcdefabcdefabcdeffffffffe` |

対象nodeの `st_uid` がowner `0` またはeuidという別条件を満たす場合に限り、OWNER ACEの権利主体はそのownerとする。OWNER以外の通常GUIDをUIDへ逆変換しない。EVERYBODY以外の通常GUID、GROUP、NOBODYを含むACEは、許可／拒否の安全側解釈を推測せず `unresolved` とする。特に通常GUID／GROUPのALLOWについてgroup membershipを解決しない。kernelのmembership解決失敗時の保守経路を、userland readerによる全subject安全性証明へ流用しない。

XNU `kauth_acl_evaluate` はACEを上から順に評価し、適用ALLOWでresidual rightsを消し、requested rightsが全て充足されれば後続DENYを読まずに許可し得る。適用DENYがrequested rightsと交われば即DENY、最後まで未充足ならDEFERである。したがって「DENYが常に勝つ」「DENYがあれば後続ALLOWは安全」としない。`ONLY_INHERIT` をkernelが現在nodeの判定でskipしても、子孫への継承意味まで消えない。

## 4. ACL許容対応表

権限分類は次とする。

- **MUTATE**: `WRITE_DATA`, `APPEND_DATA`, `DELETE`, `DELETE_CHILD`, `WRITE_ATTRIBUTES`, `WRITE_EXTATTRIBUTES`, `WRITE_SECURITY`, `CHANGE_OWNER`。
- **READ_TRAVERSE**: `READ_DATA`, `EXECUTE`, `READ_ATTRIBUTES`, `READ_EXTATTRIBUTES`, `READ_SECURITY`。
- **SYNC**: `SYNCHRONIZE`。単独ではfile内容・名前・securityの変更権へ拡張しない。
- 上記以外のbitはunknownであり、0へ丸めない。

| ACL／ACE状態 | 判定 | 条件・理由 |
|---|---|---|
| A0 | `eligible` | non-NULL、A3が固定した0 ACE external bytesへ完全一致、raw／size／digest／entry countが一致 |
| A1 positive fixture | `fixture-recognized` | ALLOW／OWNER／`READ_ATTRIBUTES`のみ、ACL・entry flags=0の1 ACE。合成試験専用で、実layoutへ設定せず適格fixtureへ昇格しない |
| OWNER ALLOW | `eligible`候補 | ownerが0/euidで、他の全条件も合格すること。MUTATEを含んでも許可主体は登録ownerだけと閉じる |
| EVERYBODY ALLOW、READ_TRAVERSE／SYNCのみ | `eligible`候補 | 現在nodeへの作成・変更・削除・rename・owner/security変更を許さない。ただしdirectoryのread/searchを秘密性保証と誤記しない |
| EVERYBODY ALLOW、MUTATEを1bit以上含む | `ineligible` | 他者による作成・内容変更・削除・子変更・metadata/security/owner変更を排除できない |
| 未知tag／通常GUID／GROUP／NOBODY | `unresolved` | principalまたは適用条件を閉じた集合で証明できない。kernelのskip／conservative pathを流用しない |
| DENY ACE | `unresolved`を原則 | 他ACEの危険性を打ち消す根拠にしない。全ACEの順序と適用を保存し、読み取り可用性・継承影響を含む別規則がない限り適格へ昇格しない |
| `ONLY_INHERIT`を含むALLOW | `unresolved`、危険権限を子孫へ与えるなら`ineligible` | 現在nodeへ非適用でも将来子孫のwrite/delete等を評価する必要がある。単にskipしない |
| `FILE_INHERIT`／`DIRECTORY_INHERIT`／`LIMIT_INHERIT`／`INHERITED` | 個別に保存し、危険権限をowner以外へ継承するなら`ineligible`、意味を確定できなければ`unresolved` | 現在nodeのmaskだけで安全を決めない。LIMIT_INHERITは無制限継承の証明ではない |
| ACL `NO_INHERIT`／`DEFER_INHERIT`／下位private bits | `NO_INHERIT`のみ既知flagとして記録。その他またはprivate nonzeroは`unresolved` | inheritance schedule／filesystem固有意味を推測しない |
| 取得失敗、NULL、size範囲外、short copy、decode不全 | `unresolved` | `ENOENT`を含めてA0・書込みACLなし・no-ACLへ補完しない |

この表は「read/search可能」までを拒否するものではなく、**信頼pathの改変不能性**を判定する。`READ_TRAVERSE`を許す判定を、OS sandboxのread grantや秘密情報の公開許可へ流用しない。

DENYを原則 `unresolved` とするのは、ALLOWとの順序、owner/euidの運用可用性、子孫への影響を別のpositive proofなしに安全側へ畳まないためである。将来DENYを許す場合も、要求rightsごとのordered evaluator、principal集合、継承対象を閉じて定義し、別reviewなしに本表を緩めない。

## 5. mountのexact FD APIとrecord

### 5.1 `fstatfs` とmount table

各保持FDに `fstatfs(fd, struct statfs *)` を呼ぶ。return/errnoと、少なくとも `f_fsid.val[0..1]`, `f_owner`, `f_type`, `f_flags`, `f_fssubtype`, `f_fstypename`, `f_mntonname`, `f_mntfromname` をtyped fieldとして保存する。文字列fieldはNUL終端を検証し、fixed bufferのpaddingをpath文字列へ混入させない。容量・block統計を保存しても、資格性の根拠に流用しない。

加えて `getmntinfo_r_np(struct statfs **mntbufp, 0)` を呼ぶ。成功時のcount、失敗時errno、返却arrayを記録し、使用後に呼出側が `free` する。保持FDの `fstatfs` と、fsid、type、flags、subtype、owner、mountpoint、sourceの全比較fieldが一致するentryを探す。0件、複数の矛盾entry、観測前後の変化は `unresolved` とする。path文字列だけが一致するentry、同じ `st_dev` だけ、realpath一致だけを採用しない。

`fstatfs` は当該FDのvnodeが属するmount、mount tableは観測時点のmount集合を結ぶ補助証拠である。どちらも単独で、あるabsolute pathが将来も同じvnodeへ解決されることを保証しない。保持dirfd、component identity、absolute path再照合と組み合わせる。

XNU `munge_statfs` ではuserland `f_flags = mp->mnt_flag & MNT_VISFLAGMASK` である。したがってprivate kernel flagや `MNTK_SYSTEMDATA` を `fstatfs` から直接得られると書かない。`MNT_UNKNOWNPERMISSIONS` はVFSがownership情報を無視するflagとして扱い、locatorのowner検査を無効化するものとして拒否する。

### 5.2 mount許容対応表

| 観測 | 判定 | 扱い |
|---|---|---|
| 既知flagのみ、対応mount entryが1つに確定、before/after一致 | `eligible`候補 | 次componentへ進める。FD identityとpath再照合も必須 |
| `MNT_UNKNOWNPERMISSIONS` | `ineligible` | mode/ownerの検査をVFS ownership semanticsの証拠にできない |
| `MNT_RDONLY`／`MNT_NOSUID`等の既知flag | 値として保存、単独では合格／不合格にしない | read-onlyをpath改変不能の代替証拠にしない。nosuidを実行許可へ変換しない |
| 未知のvisible `f_flags` bit | `unresolved` | maskで除去せずrawを保持して停止 |
| FD `fstatfs` とmount tableの0件／矛盾複数件 | `unresolved` | mountpoint文字列またはfsidの部分一致で選ばない |
| component間でmount identityが変化 | 状態`transition-observed`、最終decision`unresolved` | 実在する遷移として記録し、unknownを無視しない。登録済みmappingの最終照合は別gate |
| mountpoint／source／fstypeの変化、対応entryの差替え | `unresolved` | 旧recordを再利用しない |
| `fstatfs`／`getmntinfo_r_np` のerror、truncation、文字列不正 | `unresolved` | 空recordや既定mountへ補完しない |

volume attributeを追加する場合は `ATTR_VOL_INFO` を必須とし、returned bitmapを検査する。`ATTR_VOL_MOUNTFLAGS` は `f_flags` 相当の補助値であり、MOUNTPOINT／MOUNTEDDEVICE／UUID／FSTYPENAME／OWNERとの対応を保存できる。ただしmount root以外での `EINVAL`、FD版の支持、UUIDの有無を推測で補わない。volume UUIDだけでfirmlink対応を証明しない。

## 6. firmlink／attributeのexact FD API

### 6.1 `fgetattrlist` buffer契約

各保持FDに `fgetattrlist(fd, &attrlist, buffer, bufferSize, options)` を呼ぶ。`FSOPT_ATTR_CMN_EXTENDED` を指定し、`ATTR_CMNEXT_*` を `forkattr` fieldで要求する。fork attributesとの同時指定はしない。`options` は0を基準とし、`FSOPT_RETURN_REALDEV` を使う場合はそのbitをrecordへ明示する。

要求集合は次を基本とする。

- common: `ATTR_CMN_RETURNED_ATTRS`, `ATTR_CMN_FSID`, `ATTR_CMN_FILEID`, `ATTR_CMN_PARENTID`, 必要に応じて `ATTR_CMN_OBJTYPE`, `ATTR_CMN_FLAGS`。
- extended common (`forkattr`): `ATTR_CMNEXT_NOFIRMLINKPATH=0x20`, `ATTR_CMNEXT_REALDEVID=0x40`, `ATTR_CMNEXT_REALFSID=0x80`。hardlink／link対応の解析に必要な場合だけ `ATTR_CMNEXT_RELPATH=0x4`, `ATTR_CMNEXT_LINKID=0x10` を追加する。
- `fileattr`／`dirattr` の対象固有fieldを追加する場合は、型・支持・required bitを別に固定する。不要な全属性取得をしない。

buffer先頭は `u_int32_t` length、次に `ATTR_CMN_RETURNED_ATTRS` 指定時の `attribute_set_t` を読む。以後はSDKの型と4-byte alignmentに従い、可変長値は `attrreference_t` のoffset／lengthをbuffer全体に対して検証する。pathはNULを含む長さ、UTF-8、`PATH_MAX`上限を検証する。

buffer不足では要求属性が黙って欠落し得るため、`required common/fork bits ⊆ returned bits`、全offset／length／alignmentの範囲内、返却lengthとbuffer sizeの整合を必須とする。required returned bit欠落、length不足、不正offset、unsupported、`EINVAL`／`ENOTSUP`を「属性なし」「firmlinkなし」へ変換しない。十分な固定上限bufferで再取得しても欠落するなら `unresolved` とする。

`FSOPT_RETURN_REALDEV` はreal device／fsidを返す根拠だが、それ単独ではlogical→physicalの全mappingを証明しない。`ATTR_CMNEXT_REALDEVID` は `st_dev` 相当、`REALFSID` は `f_fsid` 相当として照合する。`FILEID`／`LINKID` は別IDであり、類似した数値でも同一視しない。

FD版はopen済みvnodeへ束縛される。`FSOPT_NOFOLLOW_ANY` はpath版 `getattrlist`／`getattrlistat` のpath解決に意味を持つflagであり、保持FD版のno-follow証明として記録しない。no-followはwalk時の `lstat`／`fstatat(AT_SYMLINK_NOFOLLOW)` とopen FDの `fstat` 照合で示す。

### 6.2 firmlink許容対応表

| 観測 | 判定 | 扱い |
|---|---|---|
| 全required bitが返り、NOFIRMLINKPATHが期待canonical spellingと一致、REALDEV／REALFSID／identity／mountが整合 | 当該nodeについて`eligible`候補 | 1 nodeの一致を全ancestorや全mappingの証明へ拡大しない |
| NOFIRMLINKPATHとlogical absolute pathが差異 | 状態`transition-observed`、最終decision`unresolved` | 実在mapping artifactとlogical／physical identityを記録する。登録済みmappingによる最終照合は別gate |
| REALDEV／REALFSIDとFDのstat／statfsが不整合 | `unresolved` | 片方を選んで採用しない。hardlink／mount／API支持を含めて停止 |
| required bit欠落、短いbuffer、offset／length異常、非UTF-8／非NUL path | `unresolved` | no-firmlinkや空pathへ補正しない |
| `EINVAL`／`ENOTSUP`／その他error | `unresolved` | unsupportedを資格ありとみなさない |
| 同じlogical prefixに複数mapping、循環、prefix外redirect | `ineligible` | 任意redirectとして拒否 |
| mapping artifact未登録、実在しないmapping file、identity不明 | `unresolved` | ownerが文字列対応表を書くだけではOS根拠にしない |

S2 §3.4の `Firmlink` へ昇格するには、`logical_prefix`, `physical_prefix`, 実在OS mapping artifactの `FilePin`, logical／physical双方の `NodeIdentity` が必要である。本研究readerはそのFilePin・mapping登録を作らない。観測差異を既存qualification graphへ未知edgeとして混入させず、研究recordに留める。

## 7. 実物の全ancestor readonly手順

対象は登録launcher／controller／config、TRUST_ROOT、WORK_ROOT、run parent、approval格納dir、B／T／Vと、それぞれの実在する全ancestorである。全HOME、mount配下、Directory Servicesを走査しない。手順は次の順序に固定する。

1. **入力正規化とpath spellingの拒否**: 絶対path、登録root内、期待roleを照合する。相対、`~`、HOME／XDG変数、`..`、重複slash、case／Unicode aliasを修正して採用しない。期待spellingとcanonical spellingを別fieldに保存する。
2. **rootからleafへのcomponent walk**: 信頼済みroot FDから1 componentずつ、親dirfd基準で `fstatat(AT_SYMLINK_NOFOLLOW)` とno-follow openを行う。open前のpath側metadataとopen後FDの `fstat` を照合し、次componentの親dirfdとして保持する。通常fileのopenにはexecを伴わない。O_NOFOLLOW等の実flagsとerrnoを保存する。
3. **node metadataの取得**: 各nodeでtype、dev／ino、uid／gid、mode、flags、nlink、size上限を記録する。symlink、dangling symlink、special file、hardlink regular file、期待外typeを拒否する。ancestorはowner 0/euid、group/other writeなし。private file／dir、config、approval等のmode／nlinkは各A4／A5条件で別判定する。
4. **ACL・mount・attributeの同一FD観測**: §3〜6を実行し、raw ACL、ACE、mount、firmlink bufferとreturned masksをnode identityへ結合する。別pathを開き直した結果で代用しない。
5. **不存在の停止**: 予定leafが存在しなければ作成せず、実在する保持親までのrecordを残して `missing-layout` とする。途中の `EACCES`, `ENOTDIR`, `ELOOP`, `ESTALE`, `EIO`等を `ENOENT` や安全な不在へ置換しない。
6. **before/after再照合**: 全対象について保持FDのidentityとmetadataを再取得し、absolute pathをrootから再度no-followで辿って同じcomponent identity列になることを確認する。mount metadata、ACL raw digest、firmlink attributesの変化も比較する。保持dirfdだけの一致、現在absolute pathだけの一致は受理しない。
7. **研究recordの確定**: 全required nodeが合格の場合だけ研究上 `eligible`。不適合は `ineligible`、欠測・未知・支持不明は `unresolved` とする。どの結果もproduction graphへ接続しない。

`st_dev`一致、`realpath`一致、同じpath文字列、同じNOFIRMLINKPATH一点、mount tableの1行はいずれも単独証拠にしない。観測中に差替えられた可能性を示すdev／ino／nlink／flags／mount／ACL／attribute変化は、最新値で上書きせずbefore／after双方を残して停止する。

## 8. 閉じた研究record

### 8.1 artifact構成

v2の `E/u5/nodes.tsv` と `E/u5/acl-meaning.tsv` の役割を維持し、次を対応付ける。TSVは検索・差分表示用のprojection、strict JSONは検証対象の構造化record、raw filesはbytesの正本とする。JSON／TSV／rawのtarget ID、component index、digestが一致しない場合は拒否する。新しい研究recordを既存qualification graphの未知edgeとして追加しない。

- `E/u5/nodes.tsv`: componentごとのpath、identity、owner／mode／flags、mount／firmlink状態、研究判定のprojection。
- `E/u5/acl-meaning.tsv`: ACE index、raw ACL digest、tag、GUID hex、permission／flag mask、unknown bits、判定理由のprojection。
- `E/u5/observation.json`: 下記の閉じたschema。研究専用IDを使い、既存NativeMetadataRecordのschema versionを名乗らない。
- `E/u5/raw/<target>/<component>/<moment>/acl.bin`: `moment` を `before`／`after` とした `acl_copy_ext` raw bytes。各JSON call recordが対応するmomentのHfile／SHA-256を参照する。
- `E/u5/raw/<target>/<component>/<moment>/attr.bin`: 成功時の `fgetattrlist` 返却buffer。先頭lengthまでを正本とし、確保した未使用領域をdigestへ含めない。

before／afterで同じpathを使って上書きしない。取得call自体が失敗したmomentにはraw fileを作らず、対応callの `status="error"`、return／errno、失敗段階を残す。成功と失敗のraw有無の規則は§8.2のとおりである。

### 8.2 JSONの必須field

`U5ResearchObservation` は研究schema version 1とし、node envelopeの全field必須、未知／重複key拒否、整数へbool不可、既知enum以外拒否とする。欠落観測を `null` で成功の代替にしない。各観測領域は、以下で固定する `ObservationStatus` 付きの閉じたvariant objectとする。variantに属さないfieldは省略ではなく禁止とする。

| 領域 | variantと必須内容 |
|---|---|
| envelope | `schema_version`, 研究専用`contract_id`, host product/build/arch/kernel、source OID、collector identity／hash、target root ID、登録path spelling、component index、収録時刻 |
| path/node | logical absolute path、期待canonical spelling、parent identity、before／afterのdev／ino／type／uid／gid／mode／flags／nlink、open／stat戻り値とerrno。失敗時は到達した最後のcomponentまでrecordし、未取得metadata variantを使う |
| ACL call | 下記 `AclObservation`。`status`と失敗段階に応じて、raw／ACEの有無を機械的に判定する |
| ACE | 下記 `AceObservation` のraw index順array。成功ACLのcountと完全一致し、失敗ACLには存在しない |
| mount | 下記 `MountObservation`。`fstatfs`とmount tableを別call recordとして持つ |
| firmlink | 下記 `AttrObservation`。要求していないoptional attributeはdecoded objectへ追加しない |
| result | `decision`: `eligible`／`ineligible`／`unresolved`、`observation_state`: `complete`／`missing-layout`／`transition-observed`、停止理由、raw artifact参照、TSV projection digest。後二者のdecisionは`unresolved` |

`ObservationStatus` は `not_called` / `success` / `error`。`not_called` は `{status, reason}` のみを持ち、前段の明示失敗またはmissing-layoutでそのcallを行わなかった場合だけ許す。`error` は `{status, stage, return, errno, requested}` を共通fieldとし、部分的に得られた出力pointerやcountも別のoptional presence fieldではなく、stage固有の `{present: boolean, value: ...}` で表す。`present=false` の場合に `value` は存在しない。`success` では下記の全required fieldを非nullで持つ。

- `AclObservation` は `{status, stage, calls, requested, raw, acl_flags, ace_count, a0_match, a1_match}`。`calls` は `acl_get_fd_np`, `acl_size`, `acl_copy_ext` それぞれのreturn／errnoを持つ。`success` はnon-NULL取得、size 1..4096、copy length一致、raw `{path, sha256, length}`、flags、0..128のcount、A0／A1比較の完了を意味する。NULL＋ENOENTを含む失敗では `raw`, `acl_flags`, `ace_count`, `a0_match`, `a1_match` を持たず、status／stage／errnoを成功値へ変換しない。raw取得成功後にACE decodeだけが失敗する場合は `status="error"`、raw referenceと失敗entry indexを保持し、ACE arrayを成功とはみなさない。
- `AceObservation` は `{index, tag, guid_hex, permission_mask, entry_flag_mask, unknown_bits, principal_class, rights_classes, decision, reason}`。unknown値も数値／hexとして保存し、unknown bitを0へ落とさない。
- `MountObservation` は `{status, stage, fstatfs_call, mount_table_call, fstatfs, mount_table, match}`。成功時の `fstatfs` はfsid／owner／type／flags／subtype／fstypename／mountpoint／source、mount tableはcountと全entryの同field、matchは一意indexまたは明示した0件／矛盾結果を持つ。一方のcall失敗時は他方の独立結果を保存できるが、match未成立を一致へ補完しない。
- `AttrObservation` は `{status, stage, call, options, requested_common, requested_fork, buffer_length, returned_common, returned_fork, decoded, buffer_checks}`。`decoded` は返却された必須attributeと、要求したoptional attributeだけを持つ。未要求の `RELPATH`／`LINKID` は `requested_fork` にも `decoded` にも出さない。required bit欠落は `status="error"`、`stage="validate_returned_masks"` とし、欠落bitを `buffer_checks` に列挙する。成功時はraw `{path, sha256, length}` を必須とする。失敗時でも完全な返却bufferが存在すればrawを保存できるが、先頭length自体を信用できない場合はbufferを正本とせず、呼出し戻り値と取得byte数をerror fieldへ残す。

unknown schema version、未知field、duplicate key、bool-as-int、そのvariantのrequired field欠落、成功callのraw artifact欠落、失敗callの成功専用field混入、digest不一致、component index重複、pathとidentityの不整合を拒否する。観測できなかった値を0、空文字列、`false`、空配列へ潰さない。

collector hashは実際に実行したfile bytesのHfile／SHA-256とする。source OIDだけで編集済みworking treeの同一性を主張しない。観測時刻・順序・host buildは再現条件であり、時刻が新しいことだけを合格根拠にしない。

## 9. fail-closed停止条件

次の1件でも対象targetを停止し、他nodeの成功で相殺しない。

- pathのalias、symlink、special file、hardlink regular file、期待外type、owner／mode／nlink不適合。
- ACLのNULL＋ENOENT補完要求、size異常、short copy、raw欠落、未知tag／GUID／permission／flag、危険なALLOW、DENY／継承の未解釈。
- mountの未知flag、`MNT_UNKNOWNPERMISSIONS`、FDとmount tableの不一致、未登録transition、before／after変化。
- firmlinkのrequired bit欠落、buffer異常、unsupported、path差異の未登録mapping、real ID不整合。
- absolute path再walkと保持FDの不一致、dev／ino／metadata変化、API errorを別errnoやemptyへ置換する状況。
- recordの未知／欠落field、raw／digest不整合、collector identity不明、研究recordをproduction graphへ接続する要求。

`unresolved` を「後で通す」defaultへ自動変更しない。失敗したcallを無条件retryせず、同種errorが2回出たら前提を最小再現で確認する。readonly観測であっても全HOMEやmountの広域scanへ拡張しない。

## 10. 次implの実装slice

### Slice U5-R1: raw／ACE研究reader

1. 既存collectorの拒否経路を変更せず、新しい研究専用moduleへlibSystem prototypes、ACL raw取得、opaque ACE decode、A0／A1比較を実装する。
2. `fstatfs`, `getmntinfo_r_np`, `fgetattrlist` adapterを実装し、returned maskとbuffer boundsを検証する。
3. 研究JSON／TSV／raw writerを追加し、既存qualification graph、registration setter、production配線へ接続しない。

### Slice U5-R2: component walkと合成試験

1. rootからの保持dirfd walk、no-follow照合、missing-layout、before／after再walkを実装する。
2. 実pathへACLをsetせず、mock／合成buffer／隔離された非native fixtureでreaderを試験する。合成成功をnative qualifiedと表示しない。
3. 試験後にreader自身のunit／integration testだけを実行する。R4 native baseline、既存 `a3-baseline`、positive setter、layout作成は実行しない。

必須の合成負例は次とする。

- ACL: 非NULL A0、NULL＋ENOENT、size 0／4097、short copy、未知tag／GUID／permission／flag、危険なALLOW→DENY順序、ALLOW充足後のDENY、各継承ACE。
- mount: entry 0件、矛盾複数件、unknown visible flag、`MNT_UNKNOWNPERMISSIONS`、mountpoint／fsid差異、before／after変化。
- attribute: buffer truncation、required returned bit欠落、offset／length越界、NOFIRMLINKPATH差異、REALDEV／REALFSID不一致。
- walk: symlink、hardlink regular file、case／Unicode alias、途中不存在、identity変化、保持dirfd一致だがabsolute path差替え。

正常系も、非NULL A0、A1 decoder、読み取り専用EVERYBODY ALLOW、既知mount一致、no-firmlinkの全required attributes、全component identity一致を試験する。ただしDENY・GROUP・通常GUID・危険継承の正常化は行わない。

### Slice U5-R3: 所有者が選んだ実host pathのreadonly観測

別の明示runで、選択された実在pathだけを対象にreaderを実行する。先に対象とrecord保存先を提示し、全ancestorの結果を `E/u5` 研究recordとして保存する。`eligible` でもregistration有効化、pin／manifest／approval作成、R4 native baseline、layout作成、production接続は別gateとする。

## 11. 受入条件と維持するBLOCKED

次implの受入は、上記readerと合成試験が閉じ、raw／JSON／TSVの対応を独立に再検証できることである。API declarationやmock成功だけで実host `eligible` を出してはならない。実host観測があっても、mapping artifact、identity、全ancestor、before／after照合の不足は残す。

本書は次を開かない。

- A3 absence、A4 path／layout、A6 U6 mutation positive controlの変更。
- `t/w/r` layout、R4 native baseline、A1／X1等のpositive setter。
- production registration、pin／manifest／approval、段2全体のmode qualification、deployment採用。
- 段1受入、Step 5、release、live replay、provider dispatch。

したがって現状態は **U5のAPI／record／判定設計は具体化済み、native実装と実host qualificationは未実施、ready=false** である。
