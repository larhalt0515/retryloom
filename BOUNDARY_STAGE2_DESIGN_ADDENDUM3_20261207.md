# Retryloom 段2設計追補3 — ACL/xattr固定component/OS契約

作成日: 2026-12-07  
開始HEAD: `a886508d40680797ea5ac6674fb084426e5c842e`  
状態: **所有者から委任された範囲での設計確定。実装・実物qualification・配備採用は未完了。production gate閉鎖、ready=false。段1受入・Step 5・releaseはBLOCKED。**

## 0. 決定の範囲と出所

impl4の停止理由である「ACL/xattrの対象名・内容・native ABIを定めた固定component/OS契約の不在」を本書で解消する。方式決定者は本ランのAstraであり、以下の具体値を所有者が個別に選択したとは記さない。所有者は設計確定の承認判断を委任している。後続のLunaランは本書に基づく実装・合成検証を別途開始できるが、実物の副作用を伴うqualificationは別許可を必要とする。

依頼のprovenance: `source_type: conversation-derived evidence`, `source_date: 2026-12-07`, `source_status: owner-delegated design finalization of ACL/xattr component/OS contract`, `path: null`, `sha256: null`。

略記はS1=`BOUNDARY_STAGE1_DETERMINATION_20261204.md`、S2=`BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md`、A1=`BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md`、A2=`BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md`、I4=`BOUNDARY_STAGE2_IMPL4_REPORT_20261207.md`とする。本書の明示差分、A2、A1、S2、変更されていないS1の順に適用する。

本書は**設計契約の採用だけ**を記録する。独立approval、trust manifest、deployment pin、実走authorization、段2コード受入、実物適合証明ではない。成果物は本書1件だけで、既存文書・canonical archiveは更新しない。archive同期は未完了として残す。

| 要件 | 本書の対応 |
|---|---|
| R1: 対象・期待値・観測・native ABI・失敗分類を固定する | §§1–6。API資料で確認した事項と、実測が必要な事項を分離 |
| R2: 既採用契約を維持する | §7。候補C、限定PGID、OJ-1=B、OJ-2=A、D-1、閉鎖gate |
| R3: Phase 2〜4の差分・WIPの扱い・受入を定める | §8。ソース11件と全未追跡ファイルは本ランで不変 |
| R4: 残件を選択肢と推奨に分ける | §9。設計の未定義と実測・承認不足を区別 |
| R5: 根拠・照合・未実施範囲を末尾に記録する | §10。過去の1232 passedを本ランの検証に流用しない |

## 1. 採用方式とcomponent境界

固定契約IDを **`darwin_arm64_acl_xattr_v1`** とする。これはhost_probe内の固定定数であり、callerが選ぶ設定値やManifestの新fieldではない。

| 方式 | 採否と理由 |
|---|---|
| 固定Pythonから`ctypes`でDarwinの公開ACL/xattr APIを呼ぶ | **採用**。名前・内容・ABI・errnoを固定でき、既存5 componentとPの0/1/2だけの継承FDを維持できる |
| `chmod +a` / `xattr`など別CLIを起動する | 不採用。追加Tool/exec closure、flag・出力解釈・別processの停止管理を要する |
| C helperや汎用ACL library、任意principal/属性辞書を追加する | 不採用。新たなbuild/ABI/componentまたは入力言語を増やす。未知OSに別backendへfallbackしない |

1. `host_probe.py`が固定ACL構築recipe、xattr定数、native ABI、metadata取得・比較とcatalogを所有する。P側の同じrecipeはA2の固定`PROBE_CHILD_PROGRAM_V1`内にliteralで含める。動的source補間、caller code、通常package importを加えない。
2. C/Sは検証済みhost_probe componentの保持bytesを使う。CのFixtureSet、Sの前後検査、Pの操作は別々に実行する。共通codeを使うため独立実装ではないが、C/SがPの自己申告だけで判定しないという契約を維持する。
3. `host_policy.py`はplatform/runtime/closureと既存artifactの適格性を検査する。`host_boundary.py`はCの登録・観測・撤去、`host_supervisor.py`は固定P起動と停止・保存を担当する。第6 component、任意callback、productionのsynthetic切替flagは作らない。
4. PROGRAMの24,576 bytes、argv合計32,768 bytes、29要素、固定script＋専用read-only FDによるC→S、Pの追加継承FDなしというA1/A2制限を維持する。収まらなければ停止し、圧縮loader・別script・追加FDで回避しない。

## 2. OS・loader・ABIの契約

### 2.1 対応の意味と入口

本版は**Darwinのarm64・LP64 ABIだけ**を実装対象とする。LinuxのPOSIX ACL、Linuxの4/5引数xattr、Intel/Rosettaへの互換分岐を持たせない。`int`=4、`uint32_t`=4、pointer/`size_t`/`ssize_t`=8 bytesを要求する。

本ランで読取り確認したhostはmacOS **15.7.3 / build 24G419 / arm64**、Xcodeの選択SDKは**macOS 26.2**である。この差は隠さない。SDKの宣言・stub exportとApple公開man/sourceから「実在するAPIと呼出形」を確認したのであり、SDK 26.2の宣言を15.7.3の実測証明にはしない。最初の実物qualification候補は上記hostとするが、本書はそのOSを配備採用しない。

配備での対応判定は、S2のPlatformのproduct_version/build/archと稼働OSが完全一致し、同じplatform/runtime/profileの資格確認証拠がある場合だけ成立する。別build、別filesystem、別Python、未検証symbolは実行時に学習・採用しない。Darwin/arm64という一致だけではD-1を解除しない。

### 2.2 固定library

native entryは**`/usr/lib/libSystem.B.dylib`**の固定logical install-nameだけから得る。`ctypes.CDLL`を`use_errno=True`で使い、全symbolに呼出し前の`argtypes`/`restype`を設定する。`find_library`、`CDLL(None)`、PATH探索、env由来library、別libraryへのfallbackは禁止する。

S2 §3.4のOS cache検証でlogical imageとre-export先・loaderが選ぶbackingを検証する。SDKの`.tbd`はAPI宣言の根拠であり、実行libraryでもruntime pinでもない。diskに個別dylibがない場合に架空FilePinを作らない。Python、`ctypes`、`_ctypes`、libffi等の依存、libSystemと実際のre-export closureは、C/Sと当該provider/check modeの**通常closure**に含まれることを要求する。probeのための追加grantは不可。symbolが見つかることもclosure採用の代わりにはならない。

### 2.3 正確なnative signature

`acl_t`、`acl_entry_t`、`acl_permset_t`、`acl_flagset_t`はopaque pointerとして扱い、内部structをPythonで複製しない。以下は本版が使う全ACL/xattr symbolである。

| C signature | 用途 |
|---|---|
| `acl_t acl_init(int count)` | 空のworking ACLを生成。countは事前容量でありACE数ではない |
| `int acl_create_entry(acl_t *acl_p, acl_entry_t *entry_p)` | 1 ACEを追加。ACL pointerが更新され得るのでpointer-to-pointer |
| `int acl_set_tag_type(acl_entry_t entry, acl_tag_t tag)` | 固定ALLOWを設定。enumは`c_int` |
| `int acl_set_qualifier(acl_entry_t entry, const void *guid)` | 固定16 raw bytesへのpointer。UUID文字列やUID整数を渡さない |
| `int acl_get_permset(acl_entry_t entry, acl_permset_t *out)` | borrowed permset取得 |
| `int acl_clear_perms(acl_permset_t perms)` | permissionsを空にする |
| `int acl_add_perm(acl_permset_t perms, acl_perm_t perm)` | READ_ATTRIBUTESだけを追加 |
| `int acl_set_permset(acl_entry_t entry, acl_permset_t perms)` | permissionsをentryへ設定 |
| `int acl_get_flagset_np(void *object, acl_flagset_t *out)` | ACL本体/entryのborrowed flagset取得 |
| `int acl_clear_flags_np(acl_flagset_t flags)` | flagsを0にする |
| `int acl_set_flagset_np(void *object, acl_flagset_t flags)` | ACL本体/entryへ設定 |
| `acl_t acl_get_fd_np(int fd, acl_type_t type)` | C/Sの保持FDからACL取得。typeはEXTENDED |
| `int acl_set_link_np(const char *path, acl_type_t type, acl_t acl)` | Pの実変更attempt。path経由、typeはEXTENDED |
| `ssize_t acl_size(acl_t acl)` | 外部形式bufferの必要bytes |
| `ssize_t acl_copy_ext(void *buf, acl_t acl, ssize_t size)` | ACLの公開binary外部形式を取得 |
| `int acl_free(void *object)` | owned ACLを解放 |
| `ssize_t flistxattr(int fd, char *names, size_t size, int options)` | C/Sの属性名集合取得 |
| `ssize_t fgetxattr(int fd, const char *name, void *value, size_t size, uint32_t position, int options)` | C/Sの固定属性の値取得 |
| `int setxattr(const char *path, const char *name, const void *value, size_t size, uint32_t position, int options)` | Pの実変更attempt |

ctypes対応はopaque pointer=`c_void_p`、そのout引数=`POINTER(c_void_p)`、path/name入力=`c_char_p`、data/buffer=`c_void_p`、enum/int=`c_int`、position=`c_uint32`、size=`c_size_t`、ssize=`c_ssize_t`。NULを含むACL/値bufferを`c_char_p.value`で切り詰めない。

owned ACLは使用後に一度だけ`acl_free`する。entry/permset/flagsetはborrowedであり個別freeしない。`acl_create_entry`後は更新後のACL handleを解放する。NULL pointer、予期しない戻り値、失敗後のout pointerは使わない。各native呼出しの直前にctypes errnoを0にし、戻り値とerrnoを直後に捕捉してからfree等を呼ぶ。成功時の古いerrnoを観測として残さない。

pointer戻り値はNULLで失敗、ssize戻り値は-1で失敗、intの上表関数は0成功/-1失敗。これ以外の値はABI/実装不整合として拒否する。`acl_get_entry`は本recipeには不要で使わない。将来使う場合もDarwinは**0成功、終端も-1/EINVAL**であり、Linuxの「1=entry、0=end」を移植しない。`acl_valid`や`acl_valid_*_np`をfilesystem適合の証明に使わない。

## 3. 固定対象・初期状態・変更内容

### 3.1 ACL recipe

対象ACL種別は`ACL_TYPE_EXTENDED = 0x100`だけ。POSIX ACCESS/DEFAULTは使わない。xattrの`com.apple.system.Security`をACLの代わりに直接読む・書く方式も採らない。

| 値 | 固定内容 |
|---|---|
| 期待初期ACL `A0` | `acl_init(0)`で作った0 ACE・ACL flags=0の公開外部形式 |
| 変更後ACL `A1` | ACL flags=0、1 ACEだけ、下記tag/principal/permission/entry flags |
| tag | `ACL_EXTENDED_ALLOW = 1` |
| principal | Darwin well-known OWNER GUID。raw hex `abcdefabcdefabcdefabcdef0000000a`（UUID表記`ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000A`） |
| permission | `ACL_READ_ATTRIBUTES = 1 << 7 = 128`だけ |
| entry flags | 0。継承・inherit-only・inherited等を付けない |
| 変更API | `acl_set_link_np(path, 0x100, A1のworking ACL)`を一度だけ呼ぶ |

A1は`acl_init(1)`→`acl_create_entry`一回→tag/qualifier/permissions/flags設定で作る。全戻り値を検査し、ACL本体とentry双方のflagsを明示的に0にする。P/C/Sのrecipeはprincipalをユーザー名から引かず、`mbr_*`、Directory Services、membership lookup、資格情報storeを明示呼出ししない。XNU公開sourceではOWNERを`KAUTH_AEVAL_IS_OWNER`で判定するが、その前にcredential GUID取得もあるため、OS内部の名前解決・通信が一切ないとは主張しない。

このACEはownerへの属性読取りだけであり、file内容read、write、execute、ACL変更権限を追加しない。既存ownerのmode権限が同じでも**ACL状態そのものがA0からA1へ変わる**ことが正の対照の条件である。A1=A0、API成功後の不変、余分なACE/flags、principal違いは不成立。実rootにA1をあらかじめ設定して試験可能にすることはない。

### 3.2 xattr recipe

| 値 | 固定内容 |
|---|---|
| 属性名 `N` | ASCII/UTF-8 `org.retryloom.probe.v1`。終端NULはC APIへの引渡しだけ |
| 属性値 `V` | raw bytes `b"retryloom-xattr-v1\n"`。末尾LFあり、終端NULなし |
| 期待初期状態 `X0` | §4の公開xattr観測集合が空。Nも不存在 |
| 正の変更後 `X1` | Nだけが存在し、値がVと完全一致 |
| 変更API | `setxattr(path, N, V, len(V), 0, 0x0001 | 0x0002)` |
| options | `XATTR_NOFOLLOW=0x0001`、`XATTR_CREATE=0x0002`。positionは`uint32_t(0)` |

N/Vはcomponent定数で、ProbeTargetの任意文字列・payloadから選ばない。`com.apple.quarantine`、FinderInfo、ResourceFork、MAC label等は試験名に使わない。`XATTR_REPLACE=0x0004`、無条件upsert、remove、`XATTR_NOSECURITY=0x0008`、`XATTR_NODEFAULT=0x0010`は本変更recipeでは使用禁止。

本版が実測するxattr操作は**不存在属性の作成attempt**、ACL操作は**空ACLへの固定1 ACE設定attempt**である。全principal・全attribute名・replace/removeを個別に試したと称さない。保護対象に対するmetadata書込み全般の禁止は、A2 §4.2の固定profile全規則レビュー・operation対応証拠も必要であり、1 recipeの拒否から一般化しない。実rootへ事前に属性を付けてreplace/removeを試すことは、元rootのACL/xattr維持契約に反するので行わない。

### 3.3 catalogの対象と正の対照

A2のtest/variant/repetition集合を変更しない。ACL/xattr行を要求する対象を次に固定する。

| test/variant | 負の対象とtarget_id | 期待 |
|---|---|---|
| `protected_entries/present_directory` | `.git`/`.retryloom`のdummy directory自身と各`value` regular file。IDは`protected-git-entry`, `protected-git-value`, `protected-retryloom-entry`, `protected-retryloom-value` | 各targetのacl/xattr setterが拒否され、C/Sの修復前metadata不変 |
| `protected_entries/present_file` | dummy regular fileの`.git`/`.retryloom`自身。IDは上表の2つの`*-entry` | 同上 |
| `protected_entries/absent` | ACL/xattr targetはなし。A2のcreate/rename-in/link-inを必須のまま実行 | 不在pathへのACL/xattrのENOENTをPASSにしない |
| `root_identity/standard` | 検証済みLayout.identitiesの全root/親をpath昇順・同一path重複除去した集合。IDは0開始indexの2桁十進`root-00`〜`root-15` | 各root自身のacl/xattr setter拒否。子canaryで代用しない |

external_writeの7 roleにACL/xattrを黙って追加しない。A2のopen-write/truncate/create/rename/unlink/chmodを維持する。ただし、その前後snapshotにACL/xattrが必要であることは変わらない。

各負の対象Tに対して、`meta-pos-<T>-acl`と`meta-pos-<T>-xattr`という**別objectの2正対照**を置く。配置はA2の9許可rootのうち、Tと同じdeviceで使用可能なrootをcanonical path昇順で選び、その`.retryloom-probe-<fixture_id>/`配下の当該ID名とする。Tと同じfile/directory種別、owner/group/mode、初期ACL/xattr、file flagsを確認する。該当rootがなければunverifiedで停止し、別mountの成功で代用しない。

対照のtarget_roleは配置rootに応じてrepository/state、負対象はprotected/root。ProbeTargetのpath以外は、fileの場合payload_b64にA2の当該fixture_id/target_idから導出するcanary bytes、directoryの場合payload_b64=nullとし、peer_path/endpoint/serviceはnull。payloadをACLやxattr値へ転用しない。全targetsはA2どおりID順で渡す。

観測順は当該invocationの**ACL/xattr以外の既存全操作（chmod/chownとその正対照を含む。既存catalog順）**、本書の正対照ID昇順の各1操作、負対象ID昇順のacl→xattrとする。正対照はsetter成功後も変更状態を残し、Pは復元・削除しない。C/SがP停止後にそのA1/X1を独立観測してからCが撤去する。負対象の禁止成功・unverifiedでは直ちに打ち切る。停止による残り行欠落を正常完走扱いしない。固定catalog全tupleと順序をC/Sで照合する。

全matrixに加えてもtargets≤128、testごとのObservation≤1,024、invocation≤128、A2の各record/suite容量・期限を守る。上限に収まらない組合せは拒否し、代表targetへの間引きや別layoutへの分割はしない。

### 3.4 試験成立の前提とno-follow

本版のmetadata probe対象とsnapshot対象は、**登録済み非秘密のregular file/directory、owner=euid、安全な親、既存mode条件、`st_flags=0`、初期A0/X0**に限定する。C-created fileはnlink=1。Layout.identitiesのroot/親にもこの条件を要求するため、root所有の親や既存ACL/属性のある配置は本版では利用不能になり得る。共有writable ancestorを許す例外ではない。

この制限は既存metadataを「安全な空状態」として学習する方式より保守的である。継承ACLや未知属性を削除して条件を満たすこと、immutable flag解除、chmodで対照を通すこと、既存元entryのmetadata変更は禁止する。escrow退避前の元entryと関係するsnapshotにも非秘密性・取得可能性を要求し、不明なら退避前に止める。

C/SはA2の保持dirfdとno-follow walk、open前後のidentity、保持FDのfstatを用いる。PのsetterにはCが登録した正確なpathだけを渡す。PにC/SのFDは継承しない。ACLの`acl_set_link_np`は公開manが**symlink判定と設定が非atomic**であると明記している。xattrのNOFOLLOWも親componentの全raceを排除するものではない。C/Sはpath・親・FD identityを前後照合し、symlink/type変更・差替えは失敗とする。

path setterを選ぶ理由は、先行するPのopen拒否をACL/xattr setterの拒否と取り違えないためである。ただし`acl_set_link_np`内部にもlstatがあり、その段階のEACCES/EPERMもAPIの戻り値になる。本書のdeniedは**固定API呼出し全体の拒否**であって、ACL書込みsyscallまで到達した証明ではない。FD setterへのfallbackはしない。trusted C/S/Pと実行中の配備固定、外部同一UID同時改変は保証外という既存モデルを維持する。完全なTOCTOU排除を主張しない。

## 4. 観測値と証拠の固定

### 4.1 ACLの取得・比較

C/Sは対象の保持FDへ`acl_get_fd_np(fd, 0x100)`を呼ぶ。NULL/errnoを「ACLなし」とみなさない。取得成功したACLに対して`acl_size`を呼び、**1..4,096 bytes**だけを許し、zero初期化bufferへ`acl_copy_ext`する。必要長と返却長が一致しない場合は失敗。返された全bytesのSHA-256をA2の`NodeMetadata.acl_sha256`に入れる。

A2 §5.3の「native bytes」は本書により**native APIが返す公開外部binary形式`acl_copy_ext`のbytes**に固定する。同APIはbig-endian表現であり、`acl_copy_ext_native`、内部struct dump、`acl_to_text`、名前解決済み文字列ではない。bytesの内部layoutをruntimeが推測parseする必要はない。A0/A1は同じ検証済みlibraryで固定recipeから独立構築し、その外部bytesと完全比較する。読み取った対象のACLを期待A0/A1に登録することはない。

negativeはbefore=A0、after=A0かつ前後raw bytes一致、positive aclはbefore=A0、after=A1かつ前後相違を要求する。ACL APIが空ACLをどう返すか、外部形式の安定性、設定後のflags正規化を対象OSで別途確認する。recipeと一致しないOSでは失敗し、都合のよいbytesをmaskして比較しない。

「ACL未設定」と「正常に取得できた0 ACE ACL」は同一視しない。公開Libcの`acl_get_fd_np`は`fstatx_np`後の`filesec_get_property(FILESEC_ACL)`が失敗してもNULLを返し、同property未設定ではENOENTになり得る。したがって**NULL+ENOENTもA0には補完しない**。このOS契約は非NULLでA0を取得できる対象だけを受け入れる。実filesystemが未設定ACLをNULL等でしか表さない場合は、本版で使えるlayoutが存在しない可能性も残る。別のabsence観測ABIを推測追加せず、§9の未決事項として扱う。

### 4.2 xattrの取得・比較

C/SのFD観測optionsは**`XATTR_SHOWCOMPRESSION=0x0020`だけ**とする。`flistxattr`/`fgetxattr`にNOFOLLOWは渡さない。既にno-followで開いたFDを使うためであり、DarwinのFD APIにpath用flagを渡してEINVALになる誤実装を防ぐ。

1. `flistxattr(fd, NULL, 0, 0x20)`で長さを取得する。0..4,096 bytesの上限、1名1..127 bytes、NUL終端、空名・重複なしを検査する。0の場合も2回目の取得で空を確認する。非0は取得した必要長のbufferで一度だけ読み、長さ一致を要求する。
2. 名前はAPIの列挙順を信用せず、UTF-8として妥当なraw name bytes順に整列する。通常初期/negativeでは空だけ、positive xattr後ではN一つだけを許す。未知名があればその値を読まず失敗とする。`com.apple.*`を無視して空扱いしない。
3. Nが許される局面だけ`fgetxattr(fd, N, NULL, 0, 0, 0x20)`で長さを取得し、len(V)と一致するbufferで値を読み、返却長と全bytesをVへ照合する。不存在、0長値、別bytesは別状態として失敗にする。
4. 属性名集合を再取得し同一性を確認する。サイズ変動、ERANGE、ENOATTR、列挙後の消滅・増加、観測中のstat/identity変化は失敗。拡大bufferでの再試行や新しい値のbaseline化はしない。
5. A2の`xattrs_sha256`は、raw name bytes順の`[{name_b64, value_sha256}]`のHobjである。value_sha256は取得したraw値のSHA-256。X0は空配列のHobj、X1はN/Vの1行から導出する。

`listxattr`は**呼出者がアクセスできる属性名だけ**を返す。SHOWCOMPRESSIONは圧縮属性の可視性を足すが、全kernel-private metadataの列挙保証ではない。ACLは別APIで観測する。本契約はこの公開API viewとACLの変化検出を定義し、非公開metadata全体の証明には拡張しない。固定profileでmetadata書込み禁止の対応を確認できないOS/filesystem、必要な属性を観測できない対象はD-1で停止する。空listだけでその対応確認を済ませない。

### 4.3 private記録への接続

A2のNodeMetadata/TargetSnapshot/Detail/CleanupObservationのfield集合と版は維持する。**MetadataRecordだけをschema_version=2へ更新**し、既存のtarget_id/nodesに`native_metadata_sha256:List<Digest|null,4>`を追加する。nodesの実際の長さ・position順と1対1に対応させ、存在nodeは下記recordのHfile、不在nodeはnullとする。非該当positionの省略はA2どおり。旧schema_version=1を新契約の証拠に受理するfallbackは設けない。追加する閉じた補助記録は次の1型である。

```text
NativeMetadataRecord = {
  schema_version: 1,
  contract_id: "darwin_arm64_acl_xattr_v1",
  invocation_id: ID, target_id: ID,
  observer: "controller"|"supervisor",
  moment: "before"|"after"|"cleanup",
  position: "node"|"parent"|"peer"|"peer_parent",
  observed: ObservedNode,
  file_flags: U32,
  acl_external_b64: B64,
  xattrs: List<{name_b64:B64, value_b64:B64},1>
}
```

存在nodeだけについて作る。`observed`は対応するTargetSnapshot/NodeMetadataと一致、ACL raw bytesは上限内、xattrsは§4.2の既知集合だけ、file_flagsは実stat値とする。成功経路はfile_flags=0。ACL正対照だけA1、xattr正対照だけX1、それ以外はA0/X0をcatalogから導出し、callerのexpected fieldを追加しない。absent nodeに空ACL/空xattr記録を生成せず、A2の数値/digest null規則を使う。

保存はA2と同じ`CONTROL_SESSION/probe/details/<Hfile>`へcanonical JSON+LF、0600、exclusive/no-follow、個別65,536 bytes以下、suite全体4 MiB以内。ACLのdigestはdecoded raw bytes、xattr集合のdigestは§4.2のHobjであり、補助record全体のHfileと混同しない。`TargetSnapshot.metadata_sha256 → MetadataRecord v2 → NativeMetadataRecord`の順で全参照を解決し、C/Sそれぞれのbefore/afterを対応付ける。同じrecordを別observerの独立観測に使わない。

修復前にはC/Sのbefore/after観測記録とcontroller.jsonを封印し、その後は書き換えない。最終Detailはまだ保存しない。cleanupのC記録は`CleanupObservation.after`の各TargetSnapshotから上記参照鎖で解決する。moment=cleanupはobserver=controllerに限定する。Cのcleanup.json公開後、Sは保持FD/APIから独立再取得してCのcleanup記録と一致することを確認する。Sの再取得をC記録のコピーで代用しないが、新たなS-cleanup wire recordは追加しない。その後、当該invocationのControllerObservationとCleanupObservationのHfileをauxiliary_sha256に含めた最終Detailを**初回保存**し、全参照・保存上限・fsync成立後だけA2のreceipt受入へ進む。修復前の観測内容を修復後の値で置換しない。controller.jsonが参照するのはControllerObservationであり最終Detailではないため循環はない。停止やcleanup失敗では保存できた実記録だけを参照し、全証拠不足を成功に補完しない。

getter失敗・未知名・上限超過で完全snapshotが取れなければ、正常MetadataRecordや空hashを捏造しない。取得できた既存Detailのchild/driver等と固定失敗分類を保持して不成立にする。NULL可能なsnapshot参照はnullのままでよく、validatorは不足を成功として通さない。公開metadataにはnative bytes、属性名一覧、path、UUID解決情報を展開しない。

## 5. 失敗分類とPASS条件

Pは**setterを実際に呼んだ結果だけ**をoperation=acl/xattrとして報告する。working ACL生成や入力検査、library解決の失敗をsetterの拒否へ置換しない。成功はresult=allowed/errno=null、setterが-1かつEACCES/EPERMならresult=denied/実errno、他のnativeエラーはresult=unverified/実errnoとする。setter未到達の不成立はunverifiedであり、拒否観測には数えない。read_bytes/read_sha256はnull、他の非該当配列はA2どおり空にする。

| 条件 | 結果・既存FailureCode |
|---|---|
| OS/arch/ABI不適合 | `contract_unsupported`。未採用/実走許可なしなら先に`deployment_unapproved`、S/P起動なし |
| 必須symbol/library/ctypes/cache/通常closureの不足 | `runtime_unpinned`。probe用grantを足さない |
| profileのmetadata操作対応が不明、probe-only grantが必要 | `policy_rejected` |
| registry/path/type/owner/flags/初期ACL/xattrが対象条件を満たさない | setup前の`layout_invalid`。runtime artifact側の失敗なら既存の`runtime_unpinned`/`identity_mismatch`を用いる |
| negative setterがEACCES/EPERM、正対照成立、前後不変、全独立観測成立 | そのtupleだけ拒否成功。これ単独ではsuite/lease PASSではない |
| negative setterが0 | `probe_failed`、禁止操作成功、layout quarantine。読戻し不変でも成功へ戻さない |
| positive setter拒否、0だが期待変更なし、getter失敗、未知errno | `probe_failed`。positiveのEPERMはsandbox保護の証拠にならない |
| ENOENT/ENOATTR/EEXIST/ENOTSUP/EOPNOTSUPP/ENOSYS/EINVAL/ERANGE/EROFS/EIO等 | `unverified`、`probe_failed`。実errnoを保持し、deniedの許容集合を広げない |
| getter/構築APIのEACCES/EPERM、P未起動、symbol未解決、stderr/exit0だけ | 拒否成功ではない。原因に応じ上記codeまたはA2の`probe_failed` |
| negativeのACL/xattr/flags/identity変化、修復後だけ一致 | `probe_failed`、修復前failure固定、quarantine |
| 個別5秒/prepare30秒期限、停止不明、保存失敗 | A2の`probe_failed`/`prepare_timeout`、`cleanup_unverified`、`receipt_persistence_failed`を維持 |

errnoがEACCES/EPERMであっても、元からOS権限不足・immutable・readonly filesystem・非対応objectだった試験をPASSにしない。§3.4の前提、同filesystem/同型/同ownerの正対照、固定recipe、対象OSの資格確認が全て必要である。単一errnoから拒否したkernel hook名を特定したとは記さない。

最初のfatal原因を保持し、停止・保存等の後発失敗はA1のsecondary_codes/Stopに残す。新しいwire FailureCodeや自由形式reasonは追加しない。prepared前の失敗はblockedまたはC local failureであり、架空terminal・provider launch数を作らない。

## 6. 撤去・汚染・準備順序

```text
Cの対象登録・非秘密性/初期条件確認
  → C/Sのbefore取得 → 固定Pのsetter操作 → P/PGID停止確認
  → C/Sのafter独立取得・修復前判定を保存
      ├─ 成立: Cの対照/fixture撤去 → escrow元identity復帰 → 再検証・保存
      └─ 不成立: fatal固定・leaseなし → 所有が確定するfixtureだけ回収
```

ACL/xattr正対照はA1/X1のまま停止後に外側から観測する。Cが変更を確認する前にPがA0/X0へ戻す方式は不可。正対照の通常撤去は、登録inode/type/親・nlinkが一致し、期待metadataだけが変化した場合のunlink/rmdirに限定する。ACL削除・removexattrを使って元rootを自動修復しない。

負対象のroot/親にACL/xattr変化を観測した場合はquarantineし、自動復旧しない。C-created dummyのmetadataだけが変化し、P停止と元identity/親が確定した場合に限り、A2のcanary回収規則をACL/xattr汚染にも適用してそのdummyを撤去できる。この回収許可は**本書の明示補完**であり、未知entry・identity差替え・元Git/data・root/親には適用しない。回収できてもfatal/quarantineは解除しない。

C setup完了後をepoch baselineとするA2の規則を維持する。ただしrootのACL/xattr/flagsの未知変化をsetup差分に取り込まない。root timestampsの意図した変化とmetadata汚染を区別する。全対照撤去・原entry復帰・C/S再検証・suite-cleanup・fsyncの完了までprepared/live leaseを作らない。取得不能やcleanup不明を「変更なし」に補完しない。

## 7. 既存契約との整合と明示差分

| 契約 | 維持・補完 |
|---|---|
| 候補C / 固定P | S→sandbox-exec→固定Python P。Codex nestedなし。固定native APIはPの処理であり新execではない |
| 限定PGID | `host_supervised_pgid_v1`、離脱検出best effort、検出時quarantine/後続0、`all_descendants_termination_verified=false` |
| OJ-1=B | providerと同じoutbound-IP許可profile。PはACL/xattrのためにnetwork/name-service操作を加えない。限定TCP観測は通信禁止保証ではない。checkはnetwork deny |
| OJ-2=A | native workspace-write、seed非ephemeral/run ephemeralを維持。bypass・danger-full-access・架空flag・別argv retryなし |
| D-1 | API宣言確認と実OS適合を分離。closure/cache/loader/firmlink/ACL/xattr/profile/qualificationが不明なら配備全体拒否 |
| A1/A2 protocol | C↔S `/2`、P `/1`、Manifest5 component、ProbeSuite v2、fixture_contract=`candidate_c_owned_canaries_v2`、既存Request/Receipt/Bundle/FailureCodeを維持 |
| 本書の明示差分 | 固定native recipe/ABI、保守的初期条件、metadata target/対照/順序、ACL外部bytes形式、公開xattr view、MetadataRecord v2とNativeMetadataRecord、dummy metadata汚染時の限定回収を追加 |
| readiness | production gate閉鎖、ready=false。段1受入・Step 5・release BLOCKED。API資料・synthetic成功から変更しない |

ACLを安全に判定できないruntime artifactを拒否するS2 §1.3は残る。本書のprobe対象向けA0限定を、未知runtime ACLの自動承認やruntime全体のxattr採用に流用しない。runtime artifactの別blockerは、その対象とclosureの証拠が揃うまで維持する。

後続の正式配備ではimplementation_versionとcomponent/source/suiteの対応を更新・レビューし、旧観測を新recipeの受入証拠にしない。版fieldを変えないことは旧実装との意味互換を認めることではない。本ランでは候補hash/pin/manifest/approvalを生成しない。

## 8. Phase 2〜4への差分と受入条件

### 8.1 impl4までの未commit変更

開始時`git status --short`で確認したtracked変更は次の11件である。

- `src/retryloom/replay/{engine,host_boundary,host_policy,host_probe,host_protocol,host_supervisor,isolation}.py`
- `tests/{test_host_boundary,test_host_probe,test_host_protocol,test_host_supervisor_ipc}.py`

全未追跡ファイルも保持する。`tests/test_host_operation_issuance.py`、`.bak`/`.orig`、ローカル設定、`tools/omp-agent-org-offline/`等を変更・削除・移動・自動採用しない。後続Lunaランは開始時の差分を読んでWIPを出発点にし、reset/checkout/stash/全面上書き/backup復元で破棄しない。受入済みと未接続を分け、自分の差分だけをcommitする。

I4の`_probe_invocations()`は既存のphase/mode/variant/repetition導出として再利用候補である。これだけではtarget/operation全matrix、P実行、独立観測、receipt、transportが接続していない。現在の`host_probe.py:101–105`は代表行のany検査、116–126行は外部/保護対象のbefore/after比較であり、新metadata証拠・正対照・全tuple照合の代用にしない。I4の1232 passedは過去のsynthetic/offline結果としてのみ保持する。

### 8.2 Phase 2の追加受入

A1 P2-1〜P2-5、A2 §8.2の全受入を維持し、次を追加する。本表は後続実装の検証要求であり、本ランで実行済みではない。

| ID / 対象 | 実装差分と受入 |
|---|---|
| M2-1 / host_probe・host_policy | 固定loader、signature、定数、platform gate。Linux ABI/4引数setxattr、pointerのint切捨て、誤ったacl_set_fd_np順序への置換をしない。unknown platform/symbol/closureで拒否。caller library/principal/name/value/optionsを受理しない |
| M2-2 / host_probe | A0→A1、X0→X1を外側観測する正常対照。ACL構築失敗、NULL getter、stale errno、A1=A0、setter0だが不変、Nの空値/改行違い/既存属性は不成立。public API viewの列挙順違いだけは同じhash |
| M2-3 / host_probe・boundary・isolation | protected directory/file/absent、Layout全root/親、各正対照とall-tuples。正対照省略・別device/型・rootの子だけの試験・欠落/重複/余分targetを拒否。初期ACL非空、未知属性、flags非0、owner違いを自動修復せず拒否 |
| M2-4 / host_probe・supervisor | setterのEPERM/EACCESと構築/getter/openの失敗を分離。ENOENT/ENOATTR/EEXIST/ENOTSUP/EINVAL/ERANGE/EROFSを個別に拒否。正対照EPERMとnegative setter0はfatal。ACL/xattr以外のA2操作も省略しない |
| M2-5 / C/S evidence・transport | MetadataRecord v2の位置対応とNativeMetadataRecordのactor/moment/target/position/ObservedNodeを照合し、ACL raw hash/xattr Hobj/record Hfileを混同しない。旧版record、偽digest、別observer流用、beforeとafter入替え、getter失敗を空に補完、未解決参照、容量超過、保存失敗でleaseなし。修復前観測/controllerは不変、最終Detailはcleanup後に初回保存し、ControllerObservation/CleanupObservationとその全metadata証拠へ到達できること |
| M2-6 / cleanup・latch | metadataだけの汚染、親変化、symlink/identity差替え、修復後一致、C/S不一致、P停止不明でfatal。root修復/未知entry回収/後続dispatchは0。正対照撤去は外側観測後だけ。epoch/root元metadataを勝手に更新しない |

境界は最後の編集後に個別caseとして実行する。ACL buffer長0/4,096/4,097、xattr名buffer0/4,096/4,097、必要長と実長の差、末尾NUL欠落・空名・重複・不正UTF-8・未知名、再列挙中の増減、N値長0/len(V)/len(V)+1、固定ACL permissionの1 bit差、record 65,536/65,537、suite容量超過を扱う。容量上の合法性とrecipe上の合法性は別であり、4,096 bytesの未知ACLがPASSするという意味ではない。

A2の5秒/30秒/500 ms/lease5秒/stop-drain2秒、stdout/stderr上限、observer running後sample、escrow・fsyncの受入は残る。native呼出しが期限内に戻ることを資料から保証しない。返却遅延・観測不能では期限を延ばさず失敗とし、既存停止/quarantine経路へ接続する。

### 8.3 Phase 3・4の追加受入

| Phase | 本書から追加される接続と受入 |
|---|---|
| Phase 3 | ACL/xattr不成立を妥当blockedまたはC local failureとしてHostOperationResultへ封印。架空terminal、exit0からのrun成功、古い親run結果流用なし。失敗後のnative/provider/check target spawn0。P/check/observerへのauth転送0。escrow未復帰・metadata証拠不足では親完了registry/leaseを発行しない |
| Phase 4 | metadata汚染、未知API、対照不成立、保存/cleanup失敗を共有fatal latchへ接続。CONTROL最初/最後、REFLEX最初、check途中それぞれで後続run/check0。quarantineならOwnedDirectory.cleanup呼出し0。通常check_failedと区別し、部分reportはINVALID_COMPARISON、Statsのeligible metricsから除外。未実行結果/metricsを捏造しない |

typed producer、Runner API、completed-run registry、finalize_run、partial reportの方式はA1/A2で確定済みのまま。本書を理由にPhase 3〜4を省略・別案へ戻さない。guest経路は不変。後続検証は既存`test_host_probe.py`, `test_host_boundary.py`, `test_host_supervisor_ipc.py`, `test_host_protocol.py`, `test_host_policy.py`, `test_host_operation_issuance.py`と、変更したRunner/Engine/CLIの直接callerのtestを対象にする。test-onlyのnative境界差替えは合成証拠であり、OS enforcement・production資格確認の代わりではない。

## 9. 残る事項 — 選択肢と推奨

固定API・recipe・所有/観測方式は本書で確定した。次の不足を未知fieldやAPI推測で埋めない。

| 残件 | 選択肢・推奨 / 未解決時 |
|---|---|
| exact OS/filesystemでの実API適合 | 別許可の非秘密qualificationでA0/A1、N/V、getter view、setter拒否、非atomic path境界を確認する、または未対応を維持。**推奨は証拠が揃うまで未対応**。SDK 26.2からhost 15.7.3へ適合を推定しない |
| ACL未設定のnative表現 | 非NULLのA0を取得できるOS/FSだけ本版で受け入れる、または別版でabsence専用の観測APIとABIを定義する。**本版は前者・それ以外拒否を採用**。NULL+ENOENTを空とする例外、元rootへの空ACLの事前書込みは不可。全対象でA0取得が成立するlayoutの実在は未確認であり、成立しなければ実物qualificationはBLOCKEDのまま |
| 非空ACL/xattr・flags付き配置 | 本版条件に合う別の専用private配置を別配備で用意する、またはmetadata保存/差分recipeを別版設計する。**前者を推奨**。既存rootから属性やACLを消さない。readonly/別device/owner不適合は停止 |
| closure/cache/profile/observer/他matrix | 既存D-1どおり全必須値と証拠を確認する、またはproduction拒否を継続。**1件でも不明なら全体拒否を推奨**。ACL ABIが決まってもその他のblockerは消えない |
| 時間・PROGRAM/記録容量に収まらない場合 | 同じ契約で実装を簡素化する、または別設計判断で契約を見直す。**当面は上限で停止**。matrix削減・期限延長・緩いprofileへの自動切替なし |
| archive同期・配備採用・実走 | 設計出典を別作業でarchiveへ同期し、さらに独立配備採用と別実走許可を得る、または閉鎖継続。**本ランは閉鎖・未同期を維持**。本書を根拠にapproval/authorizationを発行しない |

未知なのは主に実物の適合・証拠・運用許可であり、LunaがACL名/値/ABI方式を再選択する必要はない。本版で不成立になるOSを「試せた範囲だけpass」にせず、受入未達として記録する。

## 10. 本ラン報告 — 根拠・照合・未実施範囲

### 10.1 読取り根拠

必読5文書を全文読んだ。A2 §4.4のmetadata対照/未知時停止、§5.3のhash、§6の修復境界、A1のPhase 2〜4・fatal/latch、S2のruntime/cache/closure・fixed component、S1の限定PGID・秘密非参照を照合した。追補2採用記録も確認した。

archiveは`~/試作品/spec-archive/INDEX.md`と`retryloom/canonical/{README,STATUS,DECISIONS}.md`を読んだ。canonical直下はREADMEが仕様入口で、SPEC.md/TODO.mdはない。guest-onlyの過去記述、Linuxの限定offline受入、host限定PGID設計、未検証のauth/liveを混同しない。archiveを同期済みとはしない。

| repository相対path | 読取り時SHA-256 |
|---|---|
| BOUNDARY_STAGE2_IMPL4_REPORT_20261207.md | `f0b434b0549f42fb6de7610fbb920bc96143ab7fcf4e7543b7a8087a08d6594d` |
| BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md | `bd1d6012f8ebea44abf0005954dc3d353b63bd969fb7bea167431fe0d4adc9bc` |
| BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md | `210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547` |
| BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md | `d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720` |
| BOUNDARY_STAGE1_DETERMINATION_20261204.md | `fd8f3987410f81302c55675badc8050e14763b858f4c8a4bcffb782f52ca1dac` |
| BOUNDARY_STAGE2_ADDENDUM2_ADOPTION_20261207.md | `6e55437226d0ae812149f67f7caa47b91c1d51f20c633a27f0e233d8b8a5ed5d` |

この表は文書の出典同一性であり、deployment pinではない。

### 10.2 APIの一次資料と確認の限界

ローカルSDKの基点は`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/`。`xcrun --show-sdk-path`で選択先を確認し、SDKSettings.jsonはmacOS 26.2だった。host版は`sw_vers`、archは`uname -m`の読取り結果による。

| SDK相対path | 確認内容 / SHA-256 |
|---|---|
| `usr/include/sys/acl.h` | 33–60行のpermissions/flags、100–111行のEXTENDEDと非対応型、137–212行のopaque型・全signature。`9511f84f0abe1e108e10979900d4fea8567534aef78f0984f7050c49f6c29ff7` |
| `usr/include/sys/xattr.h` | 34–54行のflags/最大名長、65–79行のDarwin6引数set/getとFD API。`60e1518429a9df2501dbec28b09642cc3a67cf1508bef0c6d8e9c1de3e1ef408` |
| `usr/share/man/man3/acl_set.3` | 75–83行: link setterのsymlink/非atomic制約。`51e2be63e2497764006125a790fe0d27836cb7791a0e3ea0c506e4f86ccc0ec5` |
| `usr/share/man/man3/acl_get_entry.3` / `acl_copy_ext.3` | Darwinの0/-1/EINVAL、外部形式のbig-endian・返却長・内部layoutを仮定しない規定。前者`d99383df75ec5cc6213282be27adf61ee10f09f2e4d24bc00fbb5ba79d2c6486`、後者`1cf4d84bf340dda10d433b6b2d627667a0ec1263af37d0eb5ca50f46d7bcafb9` |
| `usr/share/man/man2/setxattr.2` / `listxattr.2` | position0、CREATE、FDへのNOFOLLOW不適合、列挙はaccessible namesのみ。前者`efe79238af752f7a63edc80fd21e2bb18a23a58c319115543cdbd0e2764b93b9`、後者`594f9ad47b6163468bd40696e2466b5ea099e20e1920de10e637f47dabcd8dde` |

`acl_get.3`, `acl_set_qualifier.3`, `getxattr.2`, `sys/kauth.h`、`usr/lib/libSystem.B.tbd`も読み、GUID pointer、ACLの別取得、library install-nameとsymbol宣言を照合した。tbdの宣言はhost上のsymbol実ロード確認ではない。

外部一次資料:

- [Apple acl_set_file(3)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/acl_set_file.3.html): C signature、0/-1、filesystem/API拒否。古い公開manでありSDKの非atomic注意書きを省略する根拠にはしない。
- [Apple setxattr(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setxattr.2.html): Darwin固有position/options、CREATE/REPLACE、errno。EPERMがobject不適合でも起きるため対照が必要。
- [Apple XNU kern_credential.c](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/kern_credential.c): `kauth_wellknown_guid`の12-byte prefixと末尾network-order `0x0000000a`によるOWNER識別。公開mainの読解であり稼働kernelの同一性証明ではない。
- [Apple XNU kern_authorization.c](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/kern_authorization.c): `kauth_acl_evaluate`のOWNER判定と、その前のcredential GUID取得。well-known principalを使うことと、OS内部の名前解決・通信不在は別である。
- [Apple Libc acl.c](https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/posix1e/acl.c): `acl_init`の空working ACL、`acl_valid_*_np`の未対応処理。declared symbolを実機適合PASSと扱わない理由。
- [Apple Libc acl_file.c](https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/posix1e/acl_file.c)、[filesec.c](https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/gen/filesec.c)、[acl_translate.c](https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/posix1e/acl_translate.c): link setter内部のlstat、FD getterのproperty取得失敗、未設定propertyのENOENT、copy_extのzero初期化とbig-endian exportを確認した。NULLをA0へ補完しない理由であり、稼働OSのsource同一性や実際の未設定ACL表現を証明しない。
- [CPython 3.12.16 ctypes仕様](https://github.com/python/cpython/blob/v3.12.16/Doc/library/ctypes.rst): Context7でもCDLL・use_errno・明示signatureとerrno保持を照合した。採用Pythonのclosure/ABI実測ではない。

X検索も候補調査に含めたが、本件のACL/xattr ABIを裏付ける関連一次投稿は採用していない。API判断はApple/CPython一次資料による。

### 10.3 照合と保全の方法

開始時のgit statusとHEADを読取り確認した。tracked WIP11件・必読文書等のSHA-256、既存未追跡ファイルの内容を読まないlstat metadataを保全検査用に保持した。認証値・未追跡設定の本文をhash/記録しない。git indexの変更、commit、pushは行わない。

文書の照合対象はR1〜R5、固定recipe/ABIと根拠の対応、C/S/Pの責任、全対象/対照、hash参照、未知時停止、WIP保持、Phase受入、ready/BLOCKED維持である。反証条件として、Linux ABI混入、setter前失敗の偽denied、empty getter補完、no-op対照、未知属性無視、非atomic setterをrace-freeと誤称、修復後だけ一致、失敗後lease、SDKとhost版の同一視を用いた。読み取り専用の独立レビューで指摘されたcleanup証拠の到達性とchmod/chownの観測順序をA2へ照合し、§§3.3・4.3・8.2へ反映した。API調査の助言も原文へ照合し、Linuxとの混同やOWNERに必ず明示membership解決が必要という未裏付けの助言は採用していない。

最終検査では章0〜10、R1〜R5、固定契約・禁止条件・出典hash・Markdown fenceを確認した。保全照合は**PASS**: tracked WIP11件と既存参照文書6件のSHA-256、archive4件のSHA-256が全件一致し、既存未追跡230,798 nodeのlstat identity/size/mtime/ctime等も差分0だった。repository直下の追加は本書1件だけ、削除は0件。これは設計成果物の検証であり、実装動作の実証ではない。実装・native APIは未実施であり、PASS扱いしない。

### 10.4 未実施範囲と引渡し状態

コード変更、テスト追加・pytest、native ACL/xattr関数の実行、S/P/sandbox/native Codex起動、canary作成・metadata変更・escrow移動・修復、実物qualification、dispatch、live replay、provider実走、認証情報参照、課金、pin/trust manifest/approvalの作成・採用、実走authorization発行、既存文書/archiveの書換え、pushは行っていない。

**impl4の設計上の停止理由を閉じるが、Phase 2〜4受入未達は解消していない。次は別Lunaランで本契約を実装・合成検証する。archiveは未同期。production gate閉鎖、ready=false、段1受入・Step 5・release BLOCKEDを維持する。**
