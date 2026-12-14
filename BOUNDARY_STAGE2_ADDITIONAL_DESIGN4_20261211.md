# Retryloom 段2 追加設計 v4 — raw entry count矛盾の解消と実host観測への条件

- 作成日: 2026-12-11
- 範囲: U5研究readerのACL列挙完全性、研究record、次impl sliceの設計のみ。
- 状態: **設計上の矛盾は本書で解消する。実装・受入・native支持の確認は別であり、完了へ昇格させない。**
- 固定状態: `ready=false`、production gate閉鎖。段2全体・mode qualification・deployment採用は **BLOCKED**。段1受入・Step 5・release・live replayは **BLOCKED／未実施**。

## 0. 決定

**raw external headerからentry countを読み出す要求を撤回する。raw bytesの手解析禁止は維持する。** 代わりに、opaque APIで列挙したACE全件から新しいworking ACLをメモリ内だけで再構築し、その`acl_copy_ext`出力と取得元のraw bytesを完全比較する。件数は「列挙数と、独立した新規ACLへ作成できたACE数」を照合する。raw header countを観測したとは記録しない。

単なる要求削除ではない。列挙の途中終端やACEの取り落としを防ぐ目的は、**列挙された全field・順序・個数がraw全bytesを再現できること**へ置き換える。再構築・完全比較を実装して試験するまでは、impl22のU5 reader受入はBLOCKEDのままとする。

この一致は同じ検証対象libSystemに依存する整合性検査であり、独立実装によるkernel ACL意味の証明ではない。ライブラリ自体の共通故障、対象hostのABI支持、実pathの適格性は別の証拠を要する。

## 1. 出典と適用範囲

### 1.1 必須資料と現実装

以下の相対pathは本書と同じ`reflex`を基準とする。行番号は本設計時点の読取り位置であり、将来の編集後も固定された行番号だとは扱わない。

|出典|確認内容と本書での扱い|
|---|---|
|[impl22報告](BOUNDARY_STAGE2_IMPL22_REPORT_20261210.md):23–32,38–45|126 passedは既存報告の合成試験結果。raw header count矛盾、A3参照bytesの信頼起点、実host未観測を残している。本ランではpytestを再実行していない。|
|[design3](BOUNDARY_STAGE2_ADDITIONAL_DESIGN3_20261210.md):57,65–68|§3.1は手解析を禁止し、§3.2はraw header countとの独立照合を要求する。この組合せを本書の明示差分で解消する。|
|[A3](BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md):58–86,90–106,156–164|opaque API、固定A0/A1 recipe、全bytes比較、NULL＋ENOENT非補完を維持する。|
|[現reader](src/retryloom/replay/u5_research.py):446–506,514–585|列挙は`-1/EINVAL`で終了する。再import後に同じ列挙処理と再exportを照合するが、列挙したfieldからの再構築はしていない。|
|[現validator](src/retryloom/replay/u5_research.py):2041–2105|JSON／TSV／rawのdigest・length・対応を検査する。一般ACLの保存rawからACE意味を独立に再検証する処理ではない。|

仕様アーカイブの`INDEX.md`、`OPERATIONS.md`、`retryloom/canonical/STATUS.md`も確認した。過去のLinux限定probeや合成試験の成功を、U5 native qualificationやreleaseの証拠へ転用しない。本書は新規追補のみであり、既存文書・archive・manifestを上書きせず、採用状態も変更しない。

### 1.2 今回読んだローカル一次資料

SDKルートは`xcrun --show-sdk-path`で得た次のpathである。これはSDK所在の確認だけであり、対象pathのnative観測ではない。

`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk`

|SDK内の資料|直接確認した根拠|
|---|---|
|`usr/share/man/man3/acl_copy_ext.3`:37–89,156–167|external representationはbinary、`acl_copy_ext`はbig-endian。内部構造を仮定しない。`acl_size`はbyte数でありentry数ではない。|
|`usr/share/man/man3/acl_get_entry.3`:80–118|index指定はDarwin拡張。成功0、失敗-1。無効ACLと列挙終端はともにEINVALになり得る。|
|`usr/share/man/man3/acl_init.3`:44–53|countは容量指定であり、新規ACLの初期entry数は0。|
|`usr/share/man/man3/acl_create_entry.3`:55–75|`acl_create_entry_np`の`ACL_LAST_ENTRY`は末尾追加。取得済みentry handleの寿命に注意が必要。|
|`usr/include/sys/acl.h`:69,117–147,150–211|128上限、opaque型、作成・field設定・export APIの宣言。`acl_set_flagset_np.3`、`acl_add_flag_np.3`も参照した。|

design3記載のhostとSDK版は既存資料の値であり、本ランで再観測したhost identityではない。SDK宣言の存在から実host成功を断言しない。今回はローカル一次資料と既存実装の静的照合に限定し、Web/Xの投稿をAPI根拠に追加していない。

## 2. design3への明示差分

本書は次のU5研究契約だけを更新する。A3および上位のabsence／qualification／deployment契約より優先するものではない。

|design3の箇所|v4での確定内容|
|---|---|
|§3.1 raw取得|維持。`acl_copy_ext_native`、内部struct parse、header offset推測、text decoderは使わない。|
|§3.2 item 1|「raw external headerのentry countと独立に照合」を、§3の列挙数・作成数・再構築raw完全一致へ置換する。`-1/EINVAL`だけでは完全列挙と認めない。|
|§3.2 item 4および§4 A0行|entry count不一致は列挙数／作成数／ACE配列長の不一致を指す。raw全bytesの不一致も停止条件。A0の参照一致・0 ACE・flags=0はそのまま必要。|
|§8.2|新しい件数照合証拠を研究schema v2へ追加する。v1を同じ意味のまま合格させる互換補完はしない。|
|§10–11|次implは§7のsliceと§6の試験を満たすこと。旧126件の成功だけでv4受入としない。|

`raw_entry_count`／`raw_header_entry_count`という数値fieldは導入しない。観測していないcountに0や列挙数を代入しない。schema外の説明では「raw header count: 未取得・v4では要求しない」と表記し、成功したraw count測定と区別する。

### 2.1 比較した方式

|方式|制約・最も危うい前提|変更範囲・判断|
|---|---|---|
|raw header parserを追加|external内部構造が契約として固定されているとの前提がSDKの注意と衝突する。|parser・ABI版管理が増えるため不採用。|
|impl22の再import＋同じ列挙だけで受入|元ACLと再import ACLの両方で同じ途中終端が起きると、同じ短い配列同士が一致し得る。再exportは見落としたACEもそのまま保持し得る。|最小変更だが完全性の不足が残るため不採用。|
|列挙fieldから新規ACLを再構築し全bytes比較|公開APIが同じACL内容を同じexternal bytesへexportすることが必要。不成立ならunresolvedで止まる。|研究module・専用test・研究schemaの局所変更で済み、raw parserを増やさない。本書の選択。|

direct-index照合だけも、同じAPIの有効性判断への依存は残る。必須経路を二重に増やさず、新規構築＋全bytes一致を完全性条件とする。将来、完全一致が成立しないhostを観測しても、padding除去・mask・順序sortで通さない。新しい設計判断が必要になる。

## 3. rawとentry countの確定契約

### 3.1 数えるもの

`N`は元のnon-NULL ACLから**全fieldを取得できたACEの個数**、`M`は別の新規working ACLへ**作成と全field設定を完了したACEの個数**とする。`acl_init(N)`の引数をMに数えない。rawのlength、headerらしい値、TSV行数からNを逆算しない。

成功条件は次のすべてである。

1. 元ACLのsizeは1..4096 bytes、copy返却長はsizeと一致し、取得raw全bytesを保持する。
2. 列挙はDarwinの0成功規則を使い、全entry pointerとfield取得を検査する。`0 <= N <= 128`。128件読んだ後も終端確認を1回行い、129件目が返れば停止する。
3. 全fieldを使った新規構築が成功し、`N == M == len(aces)`。indexは0からN−1まで連続し、順序・重複ACEをそのまま保持する。
4. 再構築ACLのsizeとcopy返却長も1..4096で一致し、再構築rawのlengthと全bytesが取得rawに一致する。SHA-256の一致だけでbytes比較を代用しない。
5. A0/A1参照との比較、ACL意味判定、全ancestor・mount・firmlink・before/afterの既存条件も成立する。構造の一致だけではnode/resultをeligibleにしない。

終端の`-1/EINVAL`は「終端候補」としてreturn/errnoを保存する。その他の戻り値、成功＋NULL entry、field取得失敗は停止する。途中のEINVALを正常な0件や安全な短いACLとして採用せず、上記の再構築一致を要求する。

### 3.2 メモリ内再構築

再構築対象は新規に所有するworking ACLだけである。観測元のACL handle、取得FD、filesystem objectへsetterを適用しない。

1. `acl_init(N)`で新規ACLを得る。ACL flagsを明示clearし、記録済みの支持するflagだけを公開APIで再設定する。
2. 元の順序で、各ACEを`acl_create_entry_np(&acl, &entry, ACL_LAST_ENTRY)`で末尾に追加する。pointer-to-pointerの更新後handleを保持する。
3. tag、16-byte GUID、permission mask、entry flag maskを取得済みの数値から設定する。tag/qualifierは`acl_set_tag_type`／`acl_set_qualifier`、permissionsは`acl_set_permset_mask_np`を使う。flagsetは`acl_get_flagset_np`→`acl_clear_flags_np`→各既知bitの`acl_add_flag_np`→`acl_set_flagset_np`で設定する。
4. 作成・設定の全call成功を数えてMとする。`acl_size`／`acl_copy_ext`でexportし、元rawと完全比較する。元rawの再import、元entryのopaque copy、取得bytesのheader修正から再構築物を作らない。
5. 全経路でowned ACL／qualifierを解放する。borrowed entry／flagsetはfreeしない。解放失敗は成功へ隠さず、先の失敗原因を上書きしない。

追加prototypeはSDK宣言どおり固定する。`acl_init`は`int -> acl_t`、`acl_create_entry_np`は`acl_t* / acl_entry_t* / int -> int`、tag／flag enumは`int`、`acl_permset_mask_t`は`uint64`、qualifierは16-byte bufferへのpointerとする。`ACL_LAST_ENTRY=-2`は末尾追加指定にだけ使用する。errnoは各call直前にclearし、returnとともに直後に取得する。

ACL flagsの再構築対象は0または既存規則で支持する`NO_INHERIT`だけとする。DEFER_INHERIT、private nonzero、未知flag／permission／tagは値を残してunresolvedとし、切り捨てて再構築しない。SDKのtentativeな低bitのDEFER_INHERITを、design3のXNU側bitへ勝手に対応させない。既知entry継承flagは全bitを再現しても、意味上のunresolved／ineligible判定を維持する。通常GUID／GROUP／NOBODYの名前解決も行わない。

`acl_set_fd`、`acl_set_fd_np`、`acl_set_file`、`acl_set_link_np`はこの研究再構築のbinding／経路へ追加しない。メモリ内のfield setterはfilesystemのpositive setter実行ではない。

### 3.3 A0/A1と失敗の扱い

A0はA3の固定recipeで独立構築した0 ACE・flags=0のbytesであり、対象rawから学習しない。対象がnon-NULL、N=M=0、flags=0、raw完全一致の場合だけA0候補とする。NULL＋ENOENTは従来どおりunresolvedで、rawを捏造しない。0 ACEでも参照bytesと違えばunresolvedである。

A1はA3の固定OWNER／ALLOW／READ_ATTRIBUTESのみ・flags=0・1 ACEを維持する。メモリ内参照の生成は可能だが、実objectへの設定・U6 positive controlの実施とは別である。A1を認識しても`fixture-recognized`に留め、node/result eligibleへ昇格しない。

再構築できない値、API失敗、N/M不一致、raw不一致はunresolved。元raw取得後の失敗では元rawを保持する。部分列挙、再構築途中のfield、解放失敗は診断用証拠であり、成功ACE配列や成功件数へ変換しない。**A3 absence契約とnative baseline error 42 raw record・再現手順は変更しない。**

## 4. 研究recordと再検証

### 4.1 schema境界

次implで研究専用`schema_version=2`、`contract_id="retryloom.u5.research-observation.v2"`へ切り替える。これは本書で定める新しい研究IDであり、現在の実装済みIDでもNativeMetadataRecordの版でもない。production schema、FailureCode、recipe IDには変更を加えない。

v1 artifactはそのまま保存し、v4証拠としては拒否する。欠けた照合fieldをdefaultで埋める、v1を読み込んでv2成功へ変換する、旧成果物を上書きする処理は作らない。研究readerとそのvalidator・writer・testを一括でv2に合わせる。

### 4.2 ACL成功variantへの追加field

既存の`ace_count`はNのまま残す。成功ACLには次の`count_check`を必須追加し、このobjectの未知fieldを拒否する。

|field|型・制約|
|---|---|
|`method`|固定文字列`opaque-rebuild-exact-v1`。raw header解析を意味しない。|
|`enumerated_count`, `created_count`|bool不可の整数0..128。両方とも`ace_count`およびACE配列長に一致。|
|`terminal`|閉じた`{entry_id, return, errno}`。entry_idはN=0ならACL_FIRST_ENTRY、N>0ならACL_NEXT_ENTRY。return=-1、errno=EINVAL。|
|`rebuilt_raw`|閉じた`{length, sha256}`。lengthは1..4096、SHA-256は64桁小文字hex。元raw参照のlength/digestと一致。|
|`bytes_equal`|booleanのtrueだけ。ただし自己申告を信頼せず、§4.3の再検証で確かめる。|

これは成功時だけの証拠である。`not_called`にcount_checkを付けない。ACL errorでは成功専用の`ace_count`／`a0_match`／`a1_match`／count_check／成功ACE配列を付けない。

再構築関連errorは固定stageを`rebuild_init`、`rebuild_entry`、`rebuild_fields`、`rebuild_export`、`rebuild_compare`、`rebuild_free`とする。既存error envelopeのraw presenceとfailed_entry presenceを維持し、追加の`rebuild_diagnostic`をこれらのstageにだけ必須とする。内容は`{operation, enumerated_count, created_count, observed, rebuilt_raw}`の閉じたobjectとする。

- `operation`は本書§3.2のAPI名または`compare`。未実行callのreturn／errnoを作らない。compareのreturn／errnoは実API値ではないため、error envelopeでは「API call失敗」と「比較不一致」を別variantにし、比較不一致に架空errnoを付けない。
- diagnosticの各count、`observed`、`rebuilt_raw`は`{present: false}`または`{present: true, value: ...}`。observedは取得済みACL flagsと、取得済みentryのindex/tag/GUID/permission/flag数値だけを持つ部分記録で、成功ACE配列ではない。未知値も消さない。
- `rebuilt_raw`のvalueはlength/digestで、export完了時だけ存在する。failed_entryはentry固有の失敗でだけ実indexを残す。部分取得を0、空配列、falseの成功値で埋めない。

既存の取得／列挙errorにも未知数値を保存できるstage別診断を用意するが、成功variantへ混ぜない。API失敗の元return／errnoと、ローカル比較不一致を区別する。raw取得に失敗した場合にraw fileを作らない規則は維持する。

### 4.3 独立再検証の意味

既存のdigest／length／厳密JSON／TSV完全projection／raw集合検査は維持する。さらに成功ACLごとに、保存JSONの構造検査済みACE数値とACL flagsから**新しいworking ACLを別に構築**し、exportしたbytesと保存rawを完全比較する。collectorが記録した`bytes_equal=true`だけでは通さない。これにより、rawを維持したままJSONとTSVのACEを一緒に短縮・変更してdigestを更新したrecordも拒否する。

保存rawを`acl_copy_int`へ渡す方式は採らない。同APIには入力length引数がなく、保存blobは検証前には不信データだからである。JSONの型・上限・known bit・GUID長・順序を検査してから公開setterへ渡し、rawは上限付きのbytes比較対象として扱う。生rawのparserやpaddingによる安全性推測は導入しない。

再構築に使うAPI adapterは検証呼出側が明示供給する。JSON／環境変数／record中のlibrary pathから選ばない。host-readonly recordの意味検証は同じ検証対象host/library条件で行い、対応環境がない場合は「構造・digest検査のみ、意味再検証未実施」とする。合成adapterをnative証拠へ昇格しない。構造parse関数だけを意味検証完了と呼ばない。

A0/A1の`AclReferences`もrecord外の信頼起点から供給する。再構築の共通helperを使うことは可能だが、artifactの内容から参照bytesを作らない。error recordの保全検査に成功しても、対象ACLの完全性・eligibleを認めたことにはならない。

再構築rawは元rawとの比較用であり、新しい正本fileを重複保存しなくてよい。元のbefore/after rawはそれぞれ別pathに保持する。全検査は高々128 ACE／4096 bytesの範囲に閉じ、filesystemやaccountの探索を追加しない。

## 5. 次implでのnative参照と実host観測の前提

次implは研究上の進行承認を、全path・全操作への包括許可へ広げない。実host readonly観測は次の入口条件がすべて揃った明示runだけで行う。

1. §7 Slice U5-C1の合成受入が完了している。実行するreader bytes・collector identityと、比較元source OIDを区別して記録する。旧immutable source OIDだけでimpl22以後のworking treeを固定済みと呼ばない。
2. ownerが選択したexact target path・期待role・rootと、新しい研究出力先が特定されている。過去の`/Volumes/RL`配置案を実選択済みと推定しない。欠けていれば対象を探索せず停止する。
3. 次の別runで、A3 recipeによるA0/A1の**メモリ内のみ**の独立構築・exportを行い、同じ実行library／hostに結び付ける。各return／errno、raw bytes、length/digest、期待shapeを記録する。参照bytes不明・不一致ならtarget観測へ進まない。
4. 同runの実host/build/arch・library ABI条件と、研究recordの非秘密な保存範囲を確認する。SDK版をhost版として使わず、対応不明なら停止する。mount表やpath/GUIDのrawは非公開の研究記録に限定し、account名逆引き・資格情報接触・全環境dumpを行わない。
5. 記録先の作成権限・安全な親・exclusive/no-follow保存が確認されている。研究record用directoryと`t/w/r`等の実行layoutは別物である。既存出力名、symlink、保存前提不成立では上書きせず停止する。

メモリ内A0/A1の成功はgetterが実filesystemでA0を返す証拠ではなく、U6/R4の正対照でもない。実hostでNULL＋ENOENTまたはerror 42が返ればraw return/errnoを保全して停止する。別pathへの自動再試行、A0を実rootに設定する修復、absence契約の緩和をしない。

## 6. 必須試験と受入表

次implの合成試験では、fake codecのexportをreaderの出力や申告countから作らない。独立したfixtureの完全なACL内容からexportさせ、列挙だけを途中で止められるようにする。otherwise、誤った短縮結果同士が一致する試験になってしまう。

### 6.1 件数・内容の境界

|入力／障害|期待結果|
|---|---|
|non-NULL A0、N=M=0、raw参照完全一致|既存の他条件も成立した場合だけ研究eligible。NULL＋ENOENT、0 ACEで別bytesはunresolved。|
|1件、128件の既知ACEと正常終端／129件目の成功|前二者は構造検査成功、意味判定は別。129件目はentry_limitで拒否。0/128境界でも終端callを省略しない。|
|実rawは2件以上だが列挙を0件または途中でEINVAL終了させる|再構築raw不一致でunresolved。元ACL／再importで同じ短縮が起きるケースも、この新契約では受け入れない。|
|同じ個数のままtag/GUID/permission/entry flags/ACL flagsを変更、ACE順序変更、重複ACEを脱落|各々のraw完全比較で拒否。意味が同じという理由でsort・重複除去しない。|
|size 0/4097、short/negative/over copy、作成・設定・解放失敗|元取得／再構築の該当stageで停止。元raw取得済みなら保全し、成功専用fieldを持たせない。|

### 6.2 意味・record・境界維持

|入力／障害|期待結果|
|---|---|
|A1、DENY、通常GUID/GROUP/NOBODY、危険ALLOW、各継承、unknown/private bits|design3のfixture-recognized／unresolved／ineligibleを維持。構造一致で意味判定を上げない。未知数値を診断から消さない。|
|count_check欠落、bool-as-int、不一致count、偽terminal、false bytes_equal、v1 schema|v2 validatorが拒否。default補完なし。|
|元rawを固定しJSON／TSV／projection digestを整合させてACE数・fieldを改変|artifact意味再検証で拒否。collectorの成功flagを信頼しない。|
|rawの欠落・追加・改変、JSON／TSV改変、A0/A1参照偽装|従来の拒否を維持。保存rawをnative importしない。error rawの保全を成功ACLへ昇格しない。|
|mount/firmlink差異、missing-layout、before/after差替え、上位ancestor不適格|既存U5試験を維持。missing-layout／transition-observedのdecisionはunresolved。作成や登録で解消しない。|

検証対象は`tests/test_u5_research.py`と、次implで実際に影響する直接callerの専用testだけとする。確認済みの既存実行例は以下であり、本書では実行していない。

```sh
cd /Users/hiroeharuto/試作品/reflex
.venv/bin/python -m pytest tests/test_u5_research.py -q
```

最後のコード変更後に各境界caseを実行する。126という旧件数への到達を成功条件にせず、上表の失敗が実際に拒否されることと、研究recordのend-to-end保存・再検証を条件にする。

## 7. 次impl slice

writing-plansの分解方針に従い、合成受入と実host観測を分ける。本節は将来の実装指示であり、本ランで実行した作業ではない。

### Slice U5-C1: opaque再構築・研究schema v2・合成受入

- 対象: `src/retryloom/replay/u5_research.py`、`tests/test_u5_research.py`。
- 入口: impl22と本書。既存collector、qualification graph、registration、production配線には触れない。
- 成果: 元ACLの列挙結果と保存JSONの両方から使えるメモリ内再構築、count_check、v2 validator／writer／projection、artifact意味再検証。

1. 現在の`read_acl`／`cross_validate_artifacts`の直接callerを確認し、§6の途中終端・整合改変・上限・失敗caseを追加する。
2. §3–4の処理へ一括で切り替える。再importだけを独立count proofとする処理・説明・未使用bindingは新契約への切替に伴い除く。元raw取得と意味判定は保持する。
3. callerに再検証adapterを明示供給させ、旧v1 successの自動補完を作らない。raw/JSON/TSVの全対応を検証する。
4. 最後の変更後、専用testと直接callerのtestを実行し、合成end-to-endで研究出力の再検証まで通す。native library／実host targetはまだ呼ばない。
5. 受入を「v4研究reader・合成試験」に限定して報告する。未達ならBLOCKEDを維持し、次sliceへ進まない。

### Slice U5-C2: メモリ内native参照の開始前検査

§5の明示runの一部として実施する。A3の固定recipeを変えずにnative A0/A1参照と再構築codecの支持をメモリ内で確認する。新しいproduction setterや汎用probeを作らない。実行記録にはhost／library条件、recipe、call結果、参照rawを結び付け、合成REFSと区別する。

0件・A1の1件・既知の複数ACEを使い、順序・field・全bytes一致を確認する。実objectへACLを設定しない。支持不明・不一致・予期しない戻り値なら停止し、raw比較を緩めず原因を記録する。ここを通過しても実filesystemのgetter支持や全ancestor適格性は未検証である。

### Slice U5-R3: 選択済み実host pathのreadonly観測

1. §5のexact対象・保存先・参照bytesを確認してから、既存`TargetSpec`／`Provenance`／`collect_target`の研究経路で1 targetずつ観測する。未実装のCLIがあるかのようなコマンドは提示しない。
2. filesystem rootから実在する全ancestor、登録root、対象まで保持dirfd/no-followで観測する。対象fileの内容や資格情報を読まずmetadataに限定する。不存在なら保持親までのmissing-layoutを保存し、leafを作らない。
3. 各momentの元rawとv2 recordを保存し、before/after・absolute re-walk・mount/firmlink・ACL意味を照合する。失敗を別errno、空ACL、no-firmlinkへ補完しない。
4. 保存物を別の検証呼出しで構造・digest・projection・再構築rawまで再検証する。保存失敗や検証失敗も未完了として記録し、既存出力を上書きしない。
5. targetごとのeligible／ineligible／unresolved、停止node、未観測範囲を報告する。eligibleは研究readonly観測の判定だけであり、mode qualificationや採用ではない。

U5-R3は失敗結果を正しく保全して終わる場合もある。「全target eligibleになるまで対象を変える」作業ではない。R4 native baseline、既存`research-tools/design2_collect.py a3-baseline`の拒否解除、mapping FilePin作成、layout準備、registrationは次implにも含めない。

## 8. 完了境界と維持する禁止事項

|段階|本書作成後の状態|解除に必要なもの|
|---|---|---|
|design3 §3.1/§3.2の矛盾|設計解消。raw header count要求を撤回し、opaque再構築完全一致へ置換。|本書の範囲では追加のraw parser設計は不要。|
|v4 U5研究reader・合成受入|**BLOCKED／未実装**。impl22の126 passedは過去の部分実装証拠。|U5-C1の実装と§6の実行結果。|
|実host readonly観測／mode qualification|観測は**未実施**、mode qualificationは**BLOCKED**。|C2とR3の実測。実測だけではmode qualificationの別条件は解除しない。|
|deployment採用|**BLOCKED／未採用**。|本書・次sliceの対象外。|
|段1受入・Step 5・release・live replay|**BLOCKED／未実施**。|本書・次sliceの対象外。|

本ランは新規設計書だけを作成する。実host対象の観測、native ACL API実行、R4、layout作成、登録、採用、commit・pushは行わない。実装・試験・前提資料の原本も変更しない。

継続禁止: dispatch、live replay、認証接触・転送、課金、保存リセ消費、削除・原本上書き、公開、個人情報開示、absence契約変更、pin/manifest/approval作成・採用、registration有効化、layout作成、commit・push。UID→GUID変換、`mbr_*`、Directory Services、account名・資格情報探索も追加しない。

**A3不変、error 42 raw保持、ready=false、production gate閉鎖。段2全体・mode qualification・deployment採用BLOCKED、段1受入・Step 5・release・live replay BLOCKED／未実施を維持する。**
