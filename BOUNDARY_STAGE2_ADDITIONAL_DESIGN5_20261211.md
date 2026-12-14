# Retryloom 段2 追加設計 v5 — impl26の二つの停止理由と次sliceの境界

- 作成日: 2026-12-11
- 範囲: 保存済みimpl26観測、既存設計・reader・test、SDKとApple公開sourceの静的調査による追加設計のみ。
- 結論: **ACL取得の停止は現行契約どおり。REALDEVIDと通常のst_devの無条件一致を要求する前提は、論理／物理identityの区別を欠く。ただし、この前提を是正してもACL停止は残る。**
- 次に進められるもの: **所有者判断不要の、診断の是正とcomponent 0停止を固定する合成slice U5-D5-C1**。実hostをeligibleにするsliceではない。本ランでは実装しない。
- 維持状態: `ready=false`、production gate閉鎖。段2全体・mode qualification・deployment採用 **BLOCKED**。段1受入・Step 5・release・live replay **BLOCKED／未実施**。

## 0. 要件・判断の範囲

| 要件 | 回答箇所 |
|---|---|
| R1: `/`でのNULL＋ENOENTの意味とAPI使用法を切り分ける | §2。実測、一次資料で確認できる経路、未確定の原因を分離する。 |
| R2: REALDEVID差異とmount／firmlinkの意味を説明する | §3。保存値とSDK／XNUの値の出所を対照する。 |
| R3: 現行契約でのeligible到達可能性を判断する | §4。同じroot観測が続くという条件付きで全targetが停止する。 |
| R4: absence不変の案と契約変更案を分ける | §5。absence不変でもancestor／identity契約の変更なら所有者判断必須とする。 |
| R5: 所有者判断の要否別に次sliceを定義する | §6–7。別path選択・自動再試行を含めない。 |

所有者の進行承認は、禁止事項の解除や新しい受入述語の採用ではない。本書は診断と後続作業の範囲を定義するが、A3、既存の研究判定契約、過去recordを変更しない。既存文書の誤った一般化を指摘することと、その停止条件を削除してeligibleを増やすことを分ける。

本ランが作成する成果物は本書1件だけ。実装・test・前提資料・研究record・canonical archiveを編集しない。以下のsliceは将来の別ラン向けであり、この設計依頼を実装許可に読み替えない。

## 1. 根拠と証拠の限界

### 1.1 読取り対象とprovenance

コードの実体は `~/試作品/reflex/` にある。研究出力のある作業ディレクトリに `src/` と `tests/` があるとは扱わない。以下のコード行番号は今回読んだ現行ファイルの位置であり、impl26実行bytesそのものの行番号とは断定しない。

| 根拠 | 用途 |
|---|---|
| [impl26報告](BOUNDARY_STAGE2_IMPL26_REPORT_20261211.md):5,9–13,25–37 | exact target、二つの停止理由、未観測範囲、保存再検証と164 passedという過去結果。 |
| 非公開の `research/impl26-u5-r3-002/observation.json` と `run-status.json` | component 0のbefore／after、getter引数・return／errno、stat・mount・attributeの保存値。研究出力の絶対基点は `/Users/hiroeharuto/muse/retryloom-boundary-impl/`。 |
| [design4](BOUNDARY_STAGE2_ADDITIONAL_DESIGN4_20261211.md) §3.3・§5・§7 U5-R3・§8 | NULL非補完、明示対象、filesystem rootから全ancestor、失敗時停止、非公開保存、別path自動再試行禁止。 |
| [A3](BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md):58–86,92–106,146–164,303–310 | 固定ABI、A0と未設定の区別、利用可能layoutが存在しない可能性を明示した契約。 |
| [design3](BOUNDARY_STAGE2_ADDITIONAL_DESIGN3_20261210.md):42,98–110,120–175,177–189 | system-ancestorとprobe条件の区別、ACL意味、mount遷移、REALDEVIDの比較規則。 |
| [S2](BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md):73–81,194–202 | 全componentの改変不能性、未知ACL拒否、実在mapping artifact、sealed OSへの保証読み替え禁止。 |
| `src/retryloom/replay/u5_research.py`、`tests/test_u5_research.py` | ABI、walk、早期停止、identity比較、合成試験の静的読解。 |
| [impl23](BOUNDARY_STAGE2_IMPL23_REPORT_20261211.md)、[impl24](BOUNDARY_STAGE2_IMPL24_REPORT_20261211.md) | 合成受入とメモリ内native参照の成功は、filesystem getter成功の証拠ではない。 |

**collector同一性の未解決事項:** impl26報告・保存recordの実行reader SHA-256は `dfed4e0616ec52d149fac7fe29f61033a4894dea7ed2d405bb79d016160c46f4`。今回読んだreaderのSHA-256は `492e4ec9210ecc03f26a4fd8366a97aac2c933381bc8d0fa154dbdf0a735f6f0` で一致しなかった。変更理由・時点・差分は本書で特定していない。保存recordの実測は実測として保持する一方、現行コードの読解を「impl26実行bytesの完全監査」と呼ばない。比較元source OIDや過去の164 passedでもこの差を埋めない。次sliceの入口でこの区別を記録する。

`~/試作品/spec-archive/INDEX.md`、Retryloom canonicalの配置と`STATUS.md`も確認した。過去のLinux限定probeや合成受入から、このDarwin hostの資格性を昇格させない。既存archiveは同期・上書きしない。

### 1.2 一次資料

`xcrun --show-sdk-path`で次のSDKを確認した。`SDKSettings.json`のVersionは26.2である。これは開発資料の版であり、impl26保存hostのmacOS 15.7.3／24G419／arm64と同一ではない。

`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk`

| SDK内の相対path | 根拠 |
|---|---|
| `usr/include/sys/acl.h`:100–111,137–145,194–211 | EXTENDED=0x100、ACCESS／DEFAULT非対応、opaque pointer、getterとexportの宣言。 |
| `usr/share/man/man3/acl_get.3`:44–99,109–128 | FDから独立したworking ACLを取得、成功pointer／失敗NULL。errno一覧は未設定propertyの経路を網羅する説明ではない。 |
| `usr/include/sys/fcntl.h`:96,123,133,141,153 | O_RDONLY、O_NOFOLLOW、O_EVTONLY、O_DIRECTORY、O_CLOEXECの定数。 |
| `usr/include/sys/attr.h`:53–54,407–410,556–562 | extended common指定、RETURN_REALDEV、通常FSIDとREALDEVID／REALFSIDは別属性。 |
| `usr/share/man/man2/getattrlist.2`:268–272,416–438,1258–1292 | volume groupでは通常DEVID／FSIDが共通の論理値になり得る。REAL属性の説明にあるstat相当という記述だけで全条件の等値性を推定しない。 |

Apple公開sourceも読み、SDKの短い説明を補った。外部への要求は以下の公開source URLだけで、非公開研究recordやhostのraw値を検索・送信していない。Xは一次投稿の候補媒体ではあるが、本件のABI／errno根拠はローカルSDKとApple sourceで足りるため、X投稿を証拠には採用していない。

- [Libc `acl_file.c`](https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/posix1e/acl_file.c): `acl_get_fd_np`、`acl_get_file1`。
- [Libc `filesec.c`](https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/gen/filesec.c): `filesec_get_property`の`FILESEC_ACL`分岐。
- [XNU `vfs_attrlist.c`](https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-11417.140.69/bsd/vfs/vfs_attrlist.c): `attr_pack_common`（1725–1755）、`attr_pack_common_extended`（2452–2477）、呼出側（3043–3061）、VA_REALFSID指定（3372–3374）。
- [XNU `vfs_vnops.c`](https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-11417.140.69/bsd/vfs/vfs_vnops.c): `vn_stat_noauth`（1489,1512–1515,1537–1540）。

Libcは公開main、XNUは`xnu-11417.140.69` tagである。保存kernelは`xnu-11417.140.69.705.2~1/RELEASE_ARM64_T8132`であり、公開sourceと稼働binaryの完全同一性は未証明。sourceで成立する経路と、このrunでその内部経路を実行したという証明を混同しない。

## 2. R1 — ACL NULL＋ENOENT

### 2.1 実測として確定していること

保存recordの`nodes[0]`はlogical path `/`、role `system-ancestor`。before／afterとも次の同じ結果である。

| 項目 | 保存値 |
|---|---|
| walk | lstat成功、open成功、fstat成功。保持対象はdirectory。 |
| open flags | 17826048。SDK定数の `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` と一致する。O_EVTONLYではない。 |
| ACL要求 | `acl_get_fd_np`、type=256（0x100、ACL_TYPE_EXTENDED）。 |
| ACL結果 | return=`null`、errno=2、status=`error`、stage=`acl_get_fd_np`。 |
| ACL raw | `present=false`。ACE列・A0一致・成功countは存在しない。対象のACL raw fileもない。 |

ファイルが存在しないことによるwalkのENOENTではない。`/Volumes`や`/Volumes/RL`の不存在・ACL不適合を示す結果でもない。両者は未観測である。

### 2.2 API使用法に誤りは見つかったか

**今回読んだ範囲では、getterの引数、FDの開き方、prototype、errno取得方法の誤りは見つからない。**

- reader:222は`(c_int, c_int) -> c_void_p`、276–283はcall直前のerrno clearと直後のcapture、418–420は固定libSystemと`use_errno=True`、719–730はEXTENDED指定とNULL非補完である。
- reader:1081–1086は`/`をreadonly・directory・no-follow・CLOEXECで開き、1374–1395は開いたFDのidentityを照合した後、同じFDを観測する。保存flags・引数はこれと整合する。
- `ACL_TYPE_ACCESS`や`ACL_TYPE_DEFAULT`へ変える案はSDKの非対応定義に反する。`acl_get_file`へfallbackする案も、公開Libcでは同じfilesec property経路を使い、保持FDの保証を弱めるだけで原因解消の証拠がない。
- 観測対象に`/`を含めたことはdesign4 §7 U5-R3 item 2どおり。登録root `/Volumes/RL`だけを開くのが正しい、という読み替えはできない。

これは現行コードと保存callの静的整合である。§1.1のhash差があるため、impl26実行bytes全体に誤りがなかったとの証明にはしない。

### 2.3 ENOENTは何を意味し得るか

公開Libcの`acl_get_fd_np`は、型を検査し、filesecを初期化し、`fstatx_np(fd, &sb, fsec)`成功後に`filesec_get_property(fsec, FILESEC_ACL, &acl)`を呼ぶ。ACL変数はNULLで始まる。`filesec_get_property`はACL propertyのvalid bitがない場合に`-1/ENOENT`を返すため、**有効なFDと存在するobjectでも、ACL propertyを取得できない表現としてNULL＋ENOENTになり得る**。

この経路の存在は一次資料で確認済みであり、A3:164にも既に明記されている。一方、impl26は内側の`fstatx_np`やproperty取得の個別returnを保存していない。したがって次を分ける。

| 強さ | 結論 |
|---|---|
| 確認済み | 存在する`/`に対する外側getterがbefore／afterともNULL＋ENOENT。公開Libcにproperty未設定から同じ結果になる経路がある。 |
| [INFERENCE] 有力な説明 | このrunもACL property未設定の表現を返した可能性がある。通常のmacOS ACL取得の実装経路で説明でき、SSV専用のエラー機構を仮定する必要はない。 |
| 未確認 | 稼働libSystemの内部分岐、APFS内部のACL状態、sealed system volumeであること自体がENOENTを決定するという因果関係。 |

**「SSVなら必ずENOENT」「ENOENTだからACLなし」「root所有／readonlyだからACL不要」のいずれも採用しない。** 保存recordにはsealの検証結果がなく、既知のmount flagやfile flagsだけでseal保証を作らない。SDKのmanにあるENOENTのpath説明だけで「FDが間違っている」と結論するのも誤りである。

現時点では修正すべきgetter誤用は特定されておらず、観測をA0に変換する根拠もない。**この停止理由はA3／design4の意図どおりの安全側停止である。**

## 3. R2 — REALDEVIDとst_devの差

### 3.1 保存値の関係

以下は`nodes[0].moments.before`と`after`で一致している必要最小限の数値である。mount table全体、mount source、raw buffer、個人pathを本書へ転載しない。

| 値の出所 | 保存値 | 関係 |
|---|---:|---|
| `metadata.dev`（fstat st_dev） | 16777232 | 通常のobject側device値。 |
| `attr.decoded.fsid`（ATTR_CMN_FSID） | [16777232, 26] | 第1要素はst_devと一致。これは保存値の関係であり、全OSの一般則とはしない。 |
| `attr.decoded.realdevid` | 16777236 | st_devとは異なる。 |
| `attr.decoded.realfsid` | [16777236, 26] | REALDEVIDはこの第1要素と一致。 |
| `mount.fstatfs.fsid`（TSVのmount_fsid相当） | [16777236, 26] | REALFSIDと全要素一致。 |

attribute optionsは32（FSOPT_ATTR_CMN_EXTENDEDのみ）で、FSOPT_RETURN_REALDEVは指定されていない。要求／返却common maskはともに2248409100、fork maskはともに224、buffer lengthは80、callは0／errno=0、buffer_checksは欠落・余分なしである。

NOFIRMLINKPATHは`/`でlogical pathと同じ。FILEID=2はst_ino=2と一致し、PARENTID=2。fstatfsはAPFS、mountpoint=`/`、mount table照合はunique index 0である。root nodeなので前componentとのmount遷移はそもそも比較できない。before／afterの値の差として発生したfindingでもない。

したがって保存値は、**通常view内で整合する組と、実mount view内で整合する組が、異なるdevice値を持つ**という形である。「REALFSIDとfstatfsが不一致」「rootでfirmlink path差異を観測」「mountpointを跨いだ」という結果ではない。

### 3.2 なぜ異なる値があり得るのか

SDK `getattrlist(2)`:268–272は、volume group対応filesystemで通常DEVID／FSIDが共通の論理値になる可能性と、FSOPT_RETURN_REALDEVが物理volume側の値を要求することを説明する。

XNUの公開sourceでは、次の異なる出所を確認できる。

1. `vn_stat_noauth`はfilesystemの`va_fsid`を`st_dev`へ入れる。real値の要求には別途`needsrealdev`／`VA_REALFSID`がある。
2. 通常の`attr_pack_common`は、RETURN_REALDEVなしなら支持された`va_fsid`／`va_fsid64`を使える。RETURN_REALDEVありではmount側の値を使う。
3. `attr_pack_common_extended`のREALDEVID／REALFSIDは、FDに結び付いたvnode／mountがある経路では`mnt_vfsstat.f_fsid`側を返す。通常属性へRETURN_REALDEVを指定するかどうかと、明示的なREAL属性を要求することは別である。

この区別は保存値の組合せと整合する。**通常st_devとREALDEVIDの無条件等値はAPI全般の不変条件ではない。** SDK:1270–1280の「st_dev相当」を、volume groupを含むすべてのviewで必ず等しいという規定に広げたdesign3:159の前提は不十分である。

ただし、公開sourceと値の整合は、このhostの論理／物理volumeの対応を資格確認した証拠ではない。値の16777232／16777236を特定disk名へ逆引きせず、SSV snapshotやData volumeの具体的対応は未確認とする。

### 3.3 readerの判定は正しいか

三つを区別する。

| 層 | 判断 |
|---|---|
| 差の検出 | reader:1304–1305は保存された不等値を正しく検出している。byte packingの誤りを示す証拠は今回見つからない。 |
| 差の意味付け | 差だけを同一FDの破損・差替え・誤APIの証明にするのは誤り。design3 §6.1／6.2にも同じ無条件比較があり、実装だけの逸脱ではない。 |
| 最終停止 | 現行の未資格identity関係を受け入れないというfail-closed方針ではunresolvedを維持する。数値の説明が付いたことだけではmapping／OS支持の証明にならない。 |

`REALFSID == fstatfs.f_fsid`という比較はこの記録で成立しており、mount tableの全field照合も成功している。だからといって、REALDEVIDのfindingだけ消して全identityを合格にしてはならない。通常viewの整合を確かめるなら通常DEVIDなど、比較対象と同じviewの証拠が必要である。現行要求集合はATTR_CMN_DEVIDを含まないため、その値を保存済み観測から新たに取得したことにはできない。

**是正できるのはまず診断の意味付けである。** 「二つのviewの差、対応は未資格」と「同一view内の矛盾」を区別し、どちらもunresolvedを維持できる。異なる値を許して次componentへ進む変更はdesign3 §6の受入条件を変えるため、本書では採用せず所有者判断必須とする。

### 3.4 firmlink／mount境界との区別

reader:1308–1311はNOFIRMLINKPATH差を、1430–1437は親子のfstatfs全record差を、別々に未登録transitionとして止める。この規則はdesign3 §5.2／§6.2およびdesign4に沿っている。

impl26の`observation_state="complete"`は、現行collector:1536–1550がmissing／transitionを記録しなかった場合の状態値である。**全path観測完了を意味しない。** node_count=1、decision=unresolvedが到達範囲を示している。rootのREALDEVID差からstateを過去に遡ってtransitionへ書き換えない。

仮にrootの二つの停止理由を将来解決しても、未観測の`/Volumes`や`/Volumes/RL`には別のACL／firmlink／mount gateがある。impl26に実測値はなく、通過も失敗も断定できない。root==targetの合成test（1049–1070）は、role Vでも親からmount identityが変わればtransition-observed／unresolvedとする。role Vの選択はmount境界の登録や採用ではない。

## 4. R3 — 現行契約のeligible到達可能性

**同じhostの同じfilesystem namespaceで、`/`のgetter結果がimpl26と同じである限り、現行readerが扱うどの妥当なabsolute targetもcomponent 0でunresolvedになり、eligibleへ到達しない。** REALDEVID比較だけを是正しても変わらない。

根拠はreader:1169–1180,1411–1418,1527–1550である。登録rootの深さやroot==targetにかかわらず、walkは`/`のnodeを先に作る。`read_acl`のNULL findingが残ると`open_node`はfalseとなり、子へ進まない。targetがfilesystem root自体でもACL失敗は残る。roleの変更でgetterを省略する分岐はない。不正入力はwalk前に拒否されるため、「すべての入力が同じunresolved recordを返す」という意味ではない。

これは保存済みの一時点の値と、契約・現行制御構造からの条件付き結論である。将来のOS更新、namespace変更、root状態の変更後まで「このhostは永久に同じerrno」と保証するものではない。別targetを観測してこの結論を試す必要もなく、本ランでは行わない。

### 安全側停止か、構造的欠陥か

- **安全性の観点では意図どおり。** A3:164,306は、non-NULL A0を取得できないOS／FSでは利用可能layoutが存在しない可能性を明示し、拒否を採用している。design3は非空ACLの意味判定も認めるが、NULLの補完は禁止したままである。
- **可用性の観点では、このroot状態に対してtarget選択では解消できない構造的な不適合。** 全targetの共通ancestorを必須とするため、より深いprivate配置や別volumeへのpath変更でrootの失敗を避けられない。
- **readerの単純な停止バグとは分ける。** REALDEVIDの一般化には設計上の誤りがあるが、ACLの停止を解除する契約上の根拠はない。現在hostを対象に必ずeligibleを出すことが製品要件なら、現行契約はその要件を満たさない。安全契約を黙って緩めるのではなく所有者が境界を選ぶ必要がある。

```mermaid
flowchart TD
    A[妥当なtarget] --> B[component 0]
    B --> C{ACL取得成功?}
    C -->|impl26は否| D[unresolved]
    C -->|将来成立| E[identity検査]
    E --> F[全ancestor検査]
    F --> G{全条件成立?}
    G -->|はい| H[研究eligible]
    G -->|いいえ| D
    H --> I[production閉鎖]
```

図は契約上の依存関係であり、将来成功の予告ではない。実装は同じnodeのmount／attrも取得するため、ACL失敗とREALDEVID差の両方を保存できている。

## 5. R4 — 選択肢と保証の差

### 5.1 absenceを変更せず、他の受入境界も変更しない案

| 案 | 安全上の意味・失う保証 | 得るもの・限界 | 判断 |
|---|---|---|---|
| N1: 現hostの不適合を保持し、二原因を分離する合成診断・回帰試験を追加 | 全ancestor、NULL非補完、未知identity拒否を維持。失う受入保証はない。 | 誤った原因説明と、REALDEVID是正でeligibleになるという誤解を防ぐ。hostは通らない。 | **推奨。追加の所有者判断不要。§6.1。** |
| N2: system-ancestorの既存の役割を明記 | owner 0/euid・group/other writeなし・ACL意味確認を維持。probeのA0/X0/flags=0を全ancestorへ拡大しない。 | rootのflagsや非空だが許容されるACLを、probe条件と混同しない。ただしNULLは依然拒否。 | 本書で明確化。ACLを省略する権限は生じない。 |
| N3: 観測開始点を既存契約どおり明記 | 開始点はfilesystem root `/`。登録rootはrole／入力境界であり、上位ancestorの免除点ではない。 | design3の「信頼済みroot」という表現を、design4の明示規則で一意に読む。 | 本書で明確化。開始点の変更は下表C3。 |

### 5.2 absenceは維持するが、別の契約変更・選択を要する案

| 案 | 安全上の意味・失う保証 | 得るもの・限界 | 判断 |
|---|---|---|---|
| C1: 論理／物理identityの同じview内比較を定義し、資格確認済みの差を許す | 不正確な交差比較を置換するが、単なる不等値停止より受入集合が広がる。通常view／実mount view／path解決の対応を別々に証明し、前後変化・未知mapping拒否は保持する必要がある。 | 正常なvolume-group表現を破損扱いしない。ACL NULLは解決しない。 | **所有者判断必須。** design3 §6の受入述語を変更するため。診断だけの是正はN1で可能。 |
| C2: system-ancestorだけACL取得を免除し、検証済みsystem保護の証拠へ置換 | ancestorのACLを直接読み、書込み許可がないことを確認する保証を失う。seal／mount固定／置換不能性などを独立に定義・検証する必要がある。root所有やreadonlyだけでは不足。 | system ancestorのNULLを回避し得る。実objectのA3 absenceは維持できても、全ancestorの観測契約は変わる。 | **所有者判断必須。** 「役割の明確化」という名目で採用しない。 |
| C3: 登録root／volume rootから観測を開始 | 上位ancestorとabsolute path再walkの連続した保証を失う。起点FDを誰がどの根拠で信頼するか、上位rename／mount差替えをどう検知するかの代替契約が必要。 | `/`のACLを読まない経路になり得るが、従来と同じpath適格性の証明ではない。 | **所有者判断必須。** 新しい起点が必要ならexact path／roleを所有者が選択する。推定しない。 |
| C4: 現行契約が成立する別host／namespace／対象を選ぶ | 契約自体は維持可能。ただし元hostの観測証拠やqualificationを流用できない。 | 将来別環境で成立する余地はあるが、存在を未確認。現host内のpath変更だけでは共通root停止を解消しない。 | **所有者判断必須。** 新しいexact target pathとhost条件の選択が必要。候補探索・自動試行はしない。 |

### 5.3 absence契約そのものを変更する案

| 案 | 安全上の意味・失う保証 | 得るもの・限界 | 判断 |
|---|---|---|---|
| A1: 別版で「未設定ACL」を独立した観測variantとして扱う | non-NULL外部bytesだけを証拠とする保証を変更する。A0とabsenceを別状態に保ち、内側APIの成功／property不在／権限不足／未対応／raceを区別できる固定API・ABI・record・再検証を設計し直す必要がある。 | 未設定ACLを正しく観測できれば対応対象を広げ得る。具体的ABIや成功を本書では採用・実証していない。 | **所有者判断必須。** A3 §9の別版案に相当。A3原本・error 42 rawは不変のまま。 |
| A2: NULL＋ENOENTをA0またはACLなしへ直接変換 | 失敗／不在の区別と実raw取得の保証を失う。0 ACEやA0 bytesを捏造する危険がある。 | 表面的には停止を消せるが、適格性の証拠を得られない。 | **不採用を推奨。所有者判断必須の契約変更案であり、現契約下では禁止。** |

実rootやancestorへ空ACLを設定して合わせる案、ACL削除・修復、seal設定変更は選択肢として実行しない。本書で契約変更を議論できることは、これらの実object操作を承認したことにならない。

## 6. R5 — 次slice

### 6.1 U5-D5-C1: 診断是正・component 0停止の合成受入（追加の所有者判断不要）

**目的:** 二原因を独立に再現し、論理／物理viewの差を破損と断定しない診断へ整える。現行の停止／eligible集合、A3、全ancestor walkは変更しない。

**将来の対象ファイル:** `src/retryloom/replay/u5_research.py`、`tests/test_u5_research.py`。既存`_Collector.attr_checks`／`read_acl`／`collect_target`／projection／validatorを使う。新backend、汎用probe、production配線、新しい研究wire fieldは不要。必要な診断は既存reason文字列に収め、schema v2のfield集合と過去artifactを維持する。

**入口と手順:**

1. §1.1のhash差を記録し、現在コードと過去の実測を区別する。既知の保存資料に実行bytesがあれば限定的に照合する。見つからなければ「impl26実行bytes未回収」と明記し、現行readerの別の合成受入として進める。履歴・全環境の広域探索、過去recordのhash書換え、source OIDによる同一性補完はしない。
2. 既存fake adapter／walk fixtureで、rootにNULL＋ENOENTと論理／物理差を独立に与えられる合成caseを定義する。実hostのmount tableやraw blobをfixtureへコピーしない。exact targetは合成namespace内の値であり、実hostの新対象として選択しない。
3. REALDEVID差のdiagnosticを「通常viewとの不等値、対応は未資格」と明示する。同一view内のREALFSID対fstatfs不一致、NOFIRMLINKPATH差、親子mount遷移のfindingと区別する。**差を既知の安全なvirtualizationとして受理しない。** raw return／errno、元findingの情報、before／afterを落とさない。
4. 最後の編集後に下表のcaseと専用test、実際に影響する直接callerのtestを実行する。現行の確認済みコマンド例は `cd ~/試作品/reflex && .venv/bin/python -m pytest tests/test_u5_research.py -q`。本書では実行していない。native libraryをloadせず、実targetを開かず、隔離された合成fixtureの保存・再検証まで通す。
5. 受入は合成診断の是正に限定する。研究record・過去164 passed・実hostのunresolvedを更新しない。成功後も次の実host runへ自動移行しない。

**必須合成caseと受入条件:**

| case | 必ず観測する結果 |
|---|---|
| root ACL=NULL＋ENOENT、identity差なし | component 0でunresolved、子componentのopen／ACL callは0回。before／afterのerrno=2とraw不在を保持し、A0／空ACE成功を作らない。 |
| root ACL=non-NULL A0、通常／実viewだけが異なる | 差の診断が出てunresolvedのまま。REALFSIDとfstatfsの一致を誤って矛盾と呼ばず、資格確認済みとも呼ばない。 |
| 上記二原因を同時に与える | 両原因を保持する。片方の診断是正で他方を消さず、node_count=1、子へ進まない。保存・再検証後も同じ判定。 |
| root ACLのerrno=42、その他API error／before-after変化／必要attribute欠落 | errnoを2へ変更せず停止する。rawがない時に作らない。既存error 42原本は触らず、合成caseとして確認する。 |
| root==target、同一view内のREALFSID不一致、path差、親子mount遷移、全条件が成立する既存合成正常系 | root==targetでもroot ACL失敗を免除しない。各不整合とtransitionは停止し、V roleでも免除しない。正常系だけは従来の研究eligibleを維持する。 |

**失う保証:** なし。判定の説明と合成coverageだけを改善する。**得ないもの:** 実hostのeligible、実行bytesの過去同一性、absenceの内部分岐証明、mapping／mount資格確認、native qualification。

このsliceを終えても、現hostでeligibleへ進むには下記の所有者判断が残る。診断変更を足場に、同じランで比較条件を削除してはならない。

### 6.2 U5-D5-ID: identity契約是正案の確定と合成実装（所有者判断後のみ）

**依存:** §5.2 C1の採否・変更範囲を所有者が判断する。absenceとancestorは維持できるが、design3 §6の無条件比較を置換することへの判断が必要。

**定義するもの:** 通常viewと実mount viewのfield集合、各API options、同一FDでの比較規則、論理／物理対応を未資格とする条件、before／after・re-walk・mount／firmlink遷移の拒否条件。通常DEVIDを新たに要求する場合はSDK型・bitmap・packing・schema版・旧recordの検証境界を一括で定義する。FSOPT_RETURN_REALDEVを付ければ通常fstatも物理値になる、とはしない。

**成果・受入:** 同一view内の矛盾と未資格のcross-view差を別の合成caseで拒否する。受入可能とする関係には、単なる数値一致以外の必要証拠を固定する。旧recordのfieldを補完せず、過去のunresolvedを再ラベルしない。実host runは含めない。

**限界:** rootのACL NULLを残す限り、このsliceだけで現hostをeligibleにすることはできない。新しいexact target pathはこの合成sliceには不要。

### 6.3 U5-D5-BOUNDARY: absence／ancestor境界の別版設計（所有者判断後のみ）

**依存:** §5.2 C2／C3、§5.3 A1、または現行契約を維持して未対応とする方針の選択。これらを一括承認とせず、どの保証を変更するかを明示する。

**成果・受入:** 変更する契約箇所、適用対象、代替証拠、失敗variant、TOCTOU・mount差替えの扱い、既存A3との差、必要な将来観測の許可範囲を新しい設計書へ記す。A3原本は変更しない。未設定をA0へ偽装しない。seal／anchorを採る場合も存在や安全性を推定で埋めない。単に「system-ancestorなので無視」とする案は受入条件を満たさない。

新しい起点・別host・別targetが必要なら、**所有者によるexact target path、root、期待role、host条件の明示選択が必要**。本書はそのpathを選択・推定しない。

### 6.4 U5-D5-R3: 将来の限定readonly観測（別の明示runのみ）

本ランでは禁止。新しい設計が必要な場合はその採否・合成受入を先に閉じる。既選択の`/Volumes/RL`を維持する場合でも、再観測をこの設計依頼から自動開始しない。対象を変えなければ新しいexact pathの選択は不要だが、runの対象・保存先・collector bytes・native参照条件をdesign4 §5どおり明示する必要がある。

実行後の受入は、取得できた範囲の正直な記録と独立再検証である。未観測下位nodeは補完しない。unresolvedなら停止し、別pathへretryしない。R4、layout、ACL設定、mapping FilePin、registration、production採用には接続しない。

## 7. 所有者判断必須事項

| 判断 | 今回の推奨・未採用の境界 |
|---|---|
| O1: 現hostを現行契約の未対応として維持するか | **当面維持を推奨。** N1の合成sliceはこの判断待ちで止める必要がない。eligible到達を約束しない。 |
| O2: design3 §6の論理／物理identity比較を置換するか | 意味の是正は必要だが、受入拡大は所有者判断必須。ACL停止は別に残る。 |
| O3: absenceまたはsystem-ancestor／開始点契約を変更するか | 必要なら別版設計に限定して進める。NULL直接A0化は不採用を推奨。seal・trusted anchorの保証も未取得。 |
| O4: 新しいhost／exact target／観測起点を選ぶか | 必要になった時だけ所有者が明示選択する。本書から候補pathを推定しない。現host内のpath変更によるroot回避は不可。 |
| O5: 将来の実host再観測を明示runとして行うか | 本ランでは行わない。契約変更の承認と実観測の許可を分け、対象・保存先を確定する。 |

commit・push、ACL設定・修復、layout作成、R4、FilePin／pin／manifest／approval、registration・dispatch・live replayは上表の判断に含まれず、引き続き禁止である。

## 8. 設計の照合と完了境界

### 8.1 反証条件との照合

| 誤った結論の候補 | 照合結果 |
|---|---|
| NULL＋ENOENTはFDが存在しない証拠 | 保存walkは成功し、公開Libcにはproperty不在によるENOENT経路があるため、この断定は棄却。内部分岐そのものは未確定。 |
| REALDEVID不一致は必ず物理identityの破損 | 通常viewとreal viewの異なる出所、および保存値の各view内整合に反するため、必然性を棄却。正常な対応の資格確認は別途必要。 |
| REALDEVID比較を直せばeligibleになる | ACL NULLが独立の停止原因として残るため棄却。 |
| system-ancestorはA0必須なので既存契約の緩和が必要 | design3:42,98–110は非空の許容ACLを区別する。A0一律必須という読みは棄却。ただしNULLを免除する根拠にはならない。 |
| 別の深いtargetならrootを通らない／completeは全path完了 | design4のfilesystem-root規則とcollectorの早期停止・state算出に反するため棄却。 |

### 8.2 検証範囲

本書の検証は、保存JSONの必要fieldと一次資料・現行コード・設計の静的照合、R1〜R5の記載、所有者判断境界、非公開raw非転載、既存参照ファイルの保全に限定する。検証でcodeをimport／実行せず、native ACL API・実host targetへ接触しない。impl26の`same_observation=true`と164 passedは過去の報告・保存statusとして引用したもので、本ランで再実行した結果ではない。

検証時に使用する保全対象は、参照した既存設計／報告7件、reader／test2件、impl26研究出力7件の計16ファイル。新規文書の検査は設計成果物の品質確認であり、reader修正やnative qualificationの成功とは呼ばない。

### 8.3 実行しないものと維持状態

実装・コード変更、実host target再観測、新しいexact target pathの選択・推定、layout作成、実objectへのACL設定・修復、R4 native baseline、mapping FilePin作成、registration有効化、dispatch、live replay、認証接触・転送、課金、保存リセ消費、削除・既存原本上書き、公開、個人情報開示、absence契約変更、pin／manifest／approval作成・採用、commit・pushは行わない。UID→GUID変換、`mbr_*`、Directory Services、account名・資格情報探索、全環境dumpも追加しない。

**A3不変、error 42 raw保持。ready=false、production gate閉鎖。段2全体・mode qualification・deployment採用BLOCKED。段1受入・Step 5・release・live replay BLOCKED／未実施。**
