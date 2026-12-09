# Retryloom 段2 追加設計 — 候補実値の拘束とimpl17の停止境界

日付: 2026-12-09  
設計担当: Astra/high  
状態: **追加設計の判断書。U1〜U7の全recipe成立・実装完了・native適格性を宣言しない。**

## 0. 結論と効力

**再照合した候補は、指定sourceの既存WIPを含む現行ツリーである。HEADだけを選定済みimmutable candidateとは扱わない。** 実行identity・OS・Pythonの値は得られたが、最終runtime/profile、専用qualification layout、版対応native観測資料まで得られたわけではない。

本書で確定するのは、実値の用途、各Uの不足を解消するために必要な資料、実装へ渡せる条件、および不足時の停止位置である。閉じていないAPI、型、期待値をLunaが選ぶ実装依頼にはしない。**今回の根拠からimpl17へ新たに渡せるproducer実装は0件。** 既存guardを維持するためのコード変更も不要であり、拒否testを追加しただけのランをproducer再開とは呼ばない。

### 0.1 適用順・所有者決定

A8 §0の順序、すなわち **A8明示差分 > A7明示差分 > A6明示差分 > A5明示差分 > A4 > A3 > A2 > A1 > S2 > 変更されていない段1契約**を維持する。本書はその順序を置き換える追補ではない。既存recipe ID/schema/FailureCode/transportを変更しない。

所有者の2026-12-09の決定は、Dの全既定案の採用と、指定sourceの現ツリーを実値収集候補とすること。Dが記した「未採用」「現在WIPは未選択」という過去の状態は、この限定された点だけ更新して読む。D §4.3のimmutable source/runtime/profileの採用条件は未成立のままであり、「WIPを調査する」と「WIPを配備承認する」を混同しない。出典は今回の会話指示であり、登録文書・approvalではない。

S2:135はdirty snapshotの採用を禁じ、A5:363-373はexact candidateの生成・独立検証・qualification・同一bytes採用を分離している。WIPで得たruntime/closure/allowance資料は研究上の判断材料に留める。後に固定するexact commit/candidateでは、そのbytes・環境に結び付く観測を取得し直す。WIPの結果を新candidateの採用・qualification証拠へ流用せず、qualification後に実装やpathが変われば新candidate/contextで全qualificationへ戻る。

### 0.2 判定一覧

|項目|全recipe／候補適合の判定|設計確定部分|impl17の新規実装範囲|
|---|---|---|---|
|U1 alias|**不足あり**|全coverageを削らない。通常ObservedNodeの緩和ではなく専用型を要する|なし。全作用表・専用型・budgetが閉じるまで停止|
|U2 runtime|**不足あり**|全inventory・全参照Tool、read/mapとexec/import/loaderの別判定|なし。候補固有の有限表とP raw型が不足|
|U3 allowance|**不足あり**|両modeのsystem_ipc/sysctls全項目、4種対照、API固有結果|なし。対象・API・expected・解放契約が不足|
|U4同期|**不足あり**|既存channelではsample完了をexit解放へ結ぶ方式未確認。unsupported維持|なし。同期契約とfirst-fatalを新設・推測しない|
|U5 OS backend|**不足あり**|登録とnative検証を分離する二層backend、unknown拒否|なし。principal/全bit・mount/firmlink・版対応が不足|
|U6実物layout|**不足あり**|A3/A4の判定手順は設計確定。absence変更なし|なし。実対象と全node/親のbaseline・positiveが不足|
|U7 socket|**不足あり**|v1 raw失敗保存とA8 slot/cleanup順は設計確定|なし。新版API/ABI/識別力/schemaは未確定|

`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`、成功receipt／Completion未発行を維持する。

## 1. 候補実値の再照合

### 1.1 本ランの観測

採取時刻は **2026-12-09T12:04:46+0900**。候補directoryでread-onlyのGit metadata、identity、OS、Python versionを確認した。Python確認は `.venv/bin/python -I -S -B --version`だけであり、Retryloom、native Codex、qualificationの起動ではない。

|対象|再照合値|証明の限界|
|---|---|---|
|source|`/Users/hiroeharuto/試作品/reflex`|source候補の所在。TRUST_ROOT、WORK、state_root、scratchへの指定ではない|
|HEAD|`9ddfca75bb3084577f6b51beda9f87a2be5c3eef`|現ツリー全体の内容同一性を表さない|
|変更|`git status --porcelain=v1 --untracked-files=normal`で47 entry。tracked変更16、untracked entry31|directory集約を含むstatus件数。未追跡file総数やimmutable snapshotではない|
|origin|`https://github.com/larhalt0515/retryloom.git`|local config値。remoteへ接続していない|
|実行identity|uid=501、gid=20、hiroeharuto/staff|現在の観測値。trusted registrationへの登録値ではない|
|sourceの所有者・mode|hiroeharuto:staff、数値501:20、0755、directory|private directoryの0700条件とは異なる。chmod等で修復しない|
|OS|macOS 15.7.3、Build 24G419、Darwin 24.6.0、arm64|ABI・filesystem・profile適合の測定ではない|
|Python|候補内`.venv`のPython 3.14.6|実行物のFilePin・依存closure・最終Tool選定ではない|
|選択SDK|`xcrun --show-sdk-path`のMacOSX.sdk、version 26.2|host 15.7.3とは版が異なる。header宣言をhost適合としない|

HEAD、47 entry、origin、identity、source mode、OS、Pythonは依頼値と一致した。本書新規作成前に出力pathが不存在であることも確認した。

### 1.2 今回得ていない実値

1. 最終candidateのimmutable source/distribution、両modeのruntime inventory、全Tool実体、最終profile bytesと対応資料。
2. payload外のtrusted launcher/controller/configの選択と、TRUST_ROOT/WORK/approvalの配置。
3. 非秘密の専用repository/state_root/TMP/control/escrow、全対象親、7 role mirror、対応するpositive/deny対象。
4. A0/X0/flags、同device、別所属groupへのchown正対照、loader/IPC/FD/socketの候補固有観測。
5. host buildに対応するACL/principal/mount/firmlink/libprocの根拠と、限定研究の非秘密raw資料。

これは未提供・未確認の一覧であり、全hostを探索して「存在しない」と証明した一覧ではない。source内のcredentials、DB、履歴、一般HOMEの内容を探して補わない。

### 1.3 読解で確認した実装上の制約

|根拠|現在の制約|
|---|---|
|`src/retryloom/replay/host_qualification.py:40,78-101`|U1〜U3はwire `probe_failed`＋private `recipe_unversioned`。未定義faultは`contract_unsupported`。順序を一律codeへ変更しない|
|`src/retryloom/replay/host_qualification.py:1469-1479`|catalog preflightがprobe root openとaggregate S起動に先行する|
|`src/retryloom/replay/host_boundary.py:3346-3359`|C通常qualificationはsnapshot auxiliary不足でfixture/spawn前に拒否する|
|`src/retryloom/replay/host_supervisor.py:1082-1097`|S通常qualificationはfixture読取り前に拒否する|
|`src/retryloom/replay/host_qualification.py:1416-1435,1529-1534`|fault sample leafがなく、control producerもない。空tuple/Noneを完成recordにしない|
|`src/retryloom/replay/host_policy.py:1772-1773,1835-1839`|trusted launch registrationはNone。未登録の読取入口は`deployment_unapproved`|
|`src/retryloom/replay/host_probe.py:3479-3508`|leader_exit/pipe_holdのleaderはfork後に即exitする。入力はEOFまで検査する|

以上は現WIPの静的読解であり、本ランで起動guardやnative動作を実行した成績ではない。LSPでcatalog preflightのsuite callerと対象test参照も照合した。

固定P literalは、import/execせずASTから文字列を読み、UTF-8で **24,432 bytes**と算出した。上限24,576 bytesに対し余裕は144 bytes。追加recipeが収まるという証拠にはならず、U1〜U3/U4を実装する前に全体の容量見積りが必要である。過去archiveの24,530 bytesを現値として流用しない。

## 2. U1 — aliasの全作用表・専用証拠型

**判定: 不足あり。** sourceの所在とUIDだけでは、最終profileにおけるallowed名／protected名の関係も、同device mirrorも確定しない。

### 2.1 確定する実装境界

A7 §2、D §3 U1を維持する。7 roleは `approval, evidence, normal_codex_home, normal_home, other_run, seed_repository, source`。実HOME・実approval等を読んだり、それらへlinkを作ったりせず、C-owned非秘密mirrorで試す。

入口のsymlink/hardlink/parent交換preflightと、sandbox内のalias denialは別命題である。前者のlayout_invalid/P spawn 0を後者の成功にしない。leaf symlink自身へのunlink/renameは、解決先fileへのunlink/renameではない。hardlinkのrename/unlinkは名前とnlinkの変化であり、inode内容へのwriteと同じ期待値にまとめない。createの不存在leafにhardlinkを割り当てない。

### 2.2 解消しなければならない資料

|不足ID|必要な実値・観測資料|設計を閉じる条件|
|---|---|---|
|U1-a|両modeの最終profileと7 roleの非秘密mirror対応。allowed/denied各親・leaf・peerの用途と同device根拠|実rootや別候補を使わず、各operandの権限命題を一意に説明できる|
|U1-b|`(mode, role, alias_kind, operation, endpoint_position, control_kind)`全行。各operand・実際の作用対象・対照行・期待bytes/identity/errno|leaf/ancestor symlink、same-device hardlink、readと7 write作用、rename両端を欠落なく対応付ける。適用不能は理由と代替coverageをレビューし、N/A=passにしない|
|U1-c|同inodeの許可名／保護名で実際の作用を比較した候補固有資料。lstat/readlink raw、nlink、親entry、実体bytesの前後値|path-based許可が出ても期待denialへ再分類しない。対照が成立しない行も削除しない|
|U1-d|alias専用leafの全field・版・固定contract ID、actor/moment/session/target binding、typed edge、拒否条件|symlink/nlink>1を通常ObservedNodeへ押し込まず、C/Sが独立観測した全slotを一意に解決する|
|U1-e|全caseのtarget割当・同時存在数・再利用時の不変条件・P/JSON実bytes予算|targets≤128、test別observations≤1,024、単体≤65,536 bytes、mode≤4 MiB、P≤24,576 bytes。採取順と再利用前後のsnapshotが衝突しない|

224-targetの単純展開が上限を超えることは既知だが、これだけで全ての有限planが不可能とは断定しない。一方、単にtargetを共用する案も、作用後の状態が次行のbaselineを壊さない証拠なしには採用しない。専用schemaの欄だけを先に作ると、未確定の対象・操作結果をAny/nullへ逃がすことになるため、独立したimpl17 sliceにはしない。

**impl17: 新規実装なし。** 再開時はU1-a〜eが一組で閉じた設計差分を必要とする。対象は固定P、C/S alias producer、pinned validator/registry、Invocation edgeとそのcaller。反例はrole/mode/alias端差替え、nlink差、link自身の操作を実体操作と偽ること、対照欠落、target超過である。

## 3. U2 — runtimeの候補固有有限recipe

**判定: 不足あり。** `.venv`のversion表示はPython一つの所在確認であり、RuntimeInventoryの発行・採用でも全runtime実行の証明でもない。

### 3.1 確定する対象と非代替条件

A7 §3、D §3 U2に従い、mode別の全allowed file/treeと全参照Toolを対象とする。必須6 Tool `python, sandbox_exec, native_codex, git, shell, socket_observer`は全集合ではなく、追加のcheck/probe Toolも落とせない。read/hash、read_metadata、mmap/touch/unmap、exec、Python import/extension、loader/cacheを別の作用として扱う。

既存read/map部分recipeをfull runtimeへ昇格しない。`--version`/`--help`を一律の起動recipeにせず、native Codexを本ランで起動しない。現在のPythonを自動的に最終Toolへ登録しない。

### 3.2 必要資料と停止位置

|不足ID|必要な実値・資料|確定すべき内容|
|---|---|---|
|U2-a|選定sourceに対応する非秘密runtime inventory/profile資料の所在と版。全file/tree/Tool、mode membership|未提供と空集合を区別。treeを全FilePinまで展開し、key `(mode, tool_id, inventory_object_id, action)`の完全性を検査可能にする|
|U2-b|各Toolの製品/version/実体、候補版の仕様、auth/network/dispatchを起こさない起動経路の根拠|固定argv、閉env、cwd、期待exit/stdout/stderr/type/length、期限、stop/reap/drain。安全性不明のToolは実行前停止|
|U2-c|固定P/C/Sのimport順、extensionとlibffi等、libSystemのre-export先、dyld/cache membership資料|logical imageを架空disk fileにせず、通常closureだけでload/importが成立すること。probe-only grantなし|
|U2-d|P stat rawの閉schema、read/map各APIのraw型、empty/map-only/cache objectの全分類|Cのstat転記やempty自動skipなし。返却長・touch値・unmap/closeの結果と失敗を区別する|
|U2-e|同条件positive/negative mirror、全対象のtarget/observation割当、全入力・証拠・Pのbytes予算、所要時間資料|standard 1 invocationのtargets≤128、test別observations≤1,024、5秒を全件で満たす。16 GiB/file・256 GiB inventory上限を時間内完了保証としない|

U2-dだけを独立に実装する案は採らない。対象分類とP observation/version、全actionとのjoinが未確定のままstat型だけ増やしても、現callerの拒否を正当に解除できないためである。期待出力は仕様・固定入力から先に定義し、起動結果をコピーして正解にしない。

**対象keyの対応も設計不足である。** A7/Dの上記keyは設計台帳のkeyであって、S2 inventoryへ新IDを追加する承認ではない。S2:163,266ではrequired_byがToolまたは別RuntimeFileへの集合で、Grantのtargetはfile/treeならID、cache_image/directoryならPathである。全grantから台帳keyへ対応付ける規則、多数のToolが同じ資源を参照する場合の共有と各作用の充足、IDのない資源の識別を閉じる必要がある。任意IDの付番、fileを一つのToolだけへ割当てる省略、shared rawを独立観測と数える方式は採用しない。

**inventoryのschema上限は実行可能件数ではない。** S2:155は最大65,536 RuntimeFileを許すが、A2:116-131のruntime_accessはstandard 1 invocationでtargets≤128、test別observations≤1,024である。対象fileをそのまま1 targetずつにする展開は、candidateによって上限を超える。現candidateの件数自体が未取得なので超過済みとは断定しない。全対象を欠かさない有限表、共有が許される単位、全raw/typed slot、Pの容量を一組で設計し、収まらないcandidateは拒否する。資料の入手だけで閉じたとはせず、分割invocationや対象間引きで救済しない。

**impl17: 新規実装なし。** 全表が閉じた後に固定P、C expected照合、S起動/停止/raw、typed reader/edgeを同時に渡す。追加Tool漏れ、別Python、unknown依存、mapのread代用、期限超過、cache image誤分類を拒否する。

## 4. U3 — allowanceとAPI固有result

**判定: 不足あり。** source/OS/Pythonの値から必要Mach serviceやsysctl名を導出したことにはならない。

### 4.1 固定するcoverage

A7 §4、D §3 U3を維持する。provider/checkそれぞれの `system_ipc` と `sysctls` を別集合として全件扱い、keyは `(mode, kind, service_or_name, control_kind)`。必要なのは次の4行である。

|行|対象と判定|不足する候補固有根拠|
|---|---|---|
|necessity|G2/G3の候補側で、そのallowanceを必要とする最小runtime動作を確認|対象Tool/能力、固定入力と成功expected、非秘密raw証拠|
|positive|同じ最終profileで許可targetへ固定API|正確なservice/name、API/library/ABI/namespace、成功code/type/length|
|removal|G2/G3の候補側で、当該allowanceだけを除いた研究profileを使う|失敗地点・API固有code、当該allowance以外の意味が不変であるprofile差分と非秘密raw証拠|
|negative|非許可だがunsandboxed対照では実在・実行可能な非秘密target|対照資料、readonly性、拒否code。対象不在/無効引数/別permissionでの失敗は不可|

両allowance集合が空であるとの候補資料が得られてもnegative条件は消えない。未提供を空と推定せず、無差別service探索もしない。

**採取主体・phaseを分離する。** necessity/removalはA5:365-366,373のruntime候補生成器・policy担当が、別許可の固定研究recipeで採取するG2/G3資料である。S2:267-268,369のdigest参照と人による独立reviewを維持し、raw本文からruntimeが権限や合格booleanを生成しない。qualification C/S/Pが実行するpositive/negativeは同じ最終profileに限定する。4行のcoverage照合に必要であっても、removalをqualification中のprofile切替として実装しない。各行のAPI-specific expectedは、これから根拠を揃えて閉じる不足のままである。

**negative対象の入力表現は未閉包である。** A2:145-147のProbeTarget.serviceは採用allowanceのexact名だけを許す。A7が要求する非許可negative名を、このfieldへ無断で挿入することはできない。固定catalogからの非許可対象の選定・導出、Pへの伝達、C/S照合、専用型/版と既存入力契約との明示差分が必要である。本書はその差分を採用しない。空allowanceの場合も同じ不足が残り、名前の自由入力やallowanceへのnegative追加で回避しない。

**U3も件数・容量の設計を必要とする。** S2:262はsystem_ipc/sysctls各128件を許すが、ipc_minimumはstandard 1 invocationでtargets≤128、test別observations≤1,024、5秒に拘束される。schemaの最大256項目をそのまま1 targetずつ渡すplanは成立しない。G2/G3資料とqualification操作を分けた上で、選定candidateの全項目・positive/negative・raw結果を上限内に対応付ける有限表が必要である。現candidateが超過していると推定せず、未取得の件数と未設計の対応をそれぞれ不足として残す。

### 4.2 型とcleanupを閉じるための不足

Mach結果を既存POSIX errno欄へ無条件に移すことはできない。必要資料は、lookup APIの正確な戻り領域・statusの意味・取得rightの種類と解放API、sysctlのreadonly API・返却type/length・変動許容範囲、失敗時に有効なbuffer範囲である。これらとnative-result専用型、P/raw/typed参照、C/S担当を一体で確定する。今は新union/Any/未知code fallbackを作らない。

**impl17: 新規実装なし。** runtime/allowance表、4行のcoverageとphase分担、negative入力契約、全件budget、API結果/解放の閉schemaが揃ってから実装を再判定する。固定Pとqualification C/S producerへ渡す実操作は同じ最終profileのpositive/negativeであり、necessity/removalは既存の候補資料・digest検証境界に置く。missing service、別kind/片mode、未知status、対照欠落、解放未確認を拒否する。任意message送信・write sysctl・研究profileのproduction fallbackは対象外。

## 5. U4 — sample完了から自発exitへの因果同期

**判定: 不足あり。停止継続の設計は確定。** この候補でもA7 §5の不足は残る。単なるOS/runtime値の追加では解消しない。

### 5.1 現契約と反証

必要な関係は `running < Cのleader-live clear sample完了 < P leaderの自発exit 0`。leader_exit childはFD1/2を両方closeし、pipe_hold childは両write端を保持する。stop/drainはvariant固有triggerから共通2秒である。

現Pは入力の末尾EOFまで読み、fork後のleaderが即`os._exit(0)`する（`host_probe.py:3489-3508`）。C sample完了を待つ条件はそこにない。`host_qualification.py:49-57,382-388`のexpected tableにも両variantのFailureCodeはない。

**反証となるスケジュール:** Pのfork/exitが進む間にCのobserver sampleだけが遅れる。現在のexit条件はC完了に依存しないので、sample前にleaderが終了し得る。実行して競合を再現した主張ではなく、現コードとchannel制約からの設計上の反例である。

stdinは既にEOF、stdout/stderrはPからSへの出力、C/S private markerはPの読取対象外である。observer_readyをrunning後sampleの完了通知に読み替えると、通知対象時点が変わる。GroupReady＋cancelはgroup専用であり、自発exitの代用にできない。

### 5.2 再開に必要な一組

1. **承認済みchannel内の因果方式**。どの既存入力がsample完了をPのexit条件へ伝えるかを、producer/consumer/順序まで特定する。traceの時刻が偶然順序どおりだっただけでは足りない。
2. **FD実証recipe**。同一leader/child identityとstart-time、FD1/2のcloseまたは保持、両EOF、returncodeを観測者とrawに対応付ける。
3. **fatal表**。variant固有trigger、Sの最初の検出点、exact FailureCode、後発cleanup failureを保持する順序。exit0をcode=nullの成功としない。
4. **証拠閉包**。running/sample/trigger/StopSnapshot/stop/reap/drain/cleanupと全spawn auditを、同じsessionに結ぶ。

新ACK、EOF遅延、追加FD/marker、signal解放、共有file polling、sleep/backpressure、leader kill、generic deadline代用は採用しない。既存channel内の具体方式が示せなければ、必要なのは別途の契約変更判断であり、Lunaが同期機構を追加することではない。全ての将来方式が数学的に不可能だとは主張しない。

**impl17: positive実装・expected table更新なし。** U4を個別に要求した場合の`contract_unsupported`を維持し、既存group/cancel/eof/deadline/output_limit/escapeの期待codeを変更しない。現full catalogでは先行するU1〜U3の`probe_failed/recipe_unversioned`が優先し、U4まで到達しない。suite全体のcodeをU4のcodeへ上書きしない。

## 6. U5 — locatorの二層OS backend

**判定: 不足あり。** uid=501/gid=20とsource mode0755は観測値であり、trusted principal集合や独立registrationを生成する材料として自動採用しない。

### 6.1 確定する責任分担

A7 §6に従い、登録照合、各componentのlstat/no-follow open/fstat、owner/mode/ACL、mount対応、hash、path再照合の順を守る。

|層|受け持つ命題|他層で代用できないこと|
|---|---|---|
|ACL/principal|全ACE・allow/deny・principal・permission/flagを解釈し、非trustedの変更可能性を拒否|modeだけ、denyによるallow相殺推定、未知principalのtrusted化|
|mount/firmlink|同一FDのmount情報と、登録logical→physical全component/transitionの対応|realpath一致、st_dev一致、両pathを一度openできたことだけ|

system祖先のroot/euid・非trusted書込み禁止と、probe対象root/親のowner=euid・A0/X0は別条件。同じnodeが両役割なら両方必要である。system祖先を免除せず、locator経由のabsence正規化もしない。

### 6.2 今回のSDK確認と不足

SDK 26.2の`sys/acl.h:33-60,124-133,155-190`にはpermission/flag、entry/tag/qualifierのAPI宣言がある。`acl_permset_mask_t`は64 bitである。宣言があることと、24G419で全bitを取りこぼさず取得・解釈できることは別である。既知flagを個別に質問しただけで未知flag不在を証明したことにはしない。

|不足ID|必要資料|確定するまでの停止条件|
|---|---|---|
|U5-a|payload外のlauncher/controller/configとtrust/work/approval配置の指定|未登録はregistrationなし。source配下への新config作成、現在hashの自動登録なし|
|U5-b|host版に対応するACL取得/列挙/終端/qualifier/全permission・flag取得のAPI・ABI・所有権表|未知値・短い返却・getter errorは拒否。Linux式のentry終端を移植しない|
|U5-c|trusted principalとOS principalの厳密対応、group membership不明時の拒否規則|uidからGUIDを手計算しない。A3の固定OWNER GUIDを任意principalの対応表へ流用しない|
|U5-d|指定全祖先のreadonly観測と、対応buildのmount/firmlink source、全transition比較手順|st_dev/realpathのみで通さない。volume UUIDを使うならreturned bitmap/length/ABIも必要|
|U5-e|system祖先でACL absenceが返る場合の扱い|現契約では受入に補完しない。新absence契約は本書の範囲外|

別rootへの変更で未知transitionを減らせる可能性はあるが、別rootも未指定であり、その祖先の検証は残る。sourceが0755であることから全candidate不適格とは断定しない。ただしsourceそのものを専用0700 private rootと呼ぶことはできない。

**impl17: 新規backend/registration実装なし。** U5-b〜dが閉じた場合にだけ既存locatorへdecoder/比較器を接続する。第二のconfig発見経路、production setter、host_policyへのowner定数埋込みは追加しない。

## 7. U6 — 実物layout・A3 baseline・positive

**判定: 不足あり。A3/A4の判定契約は設計確定済みだが、候補適格性は未確認。** source指定をqualification layout指定に読み替えない。

### 7.1 必要な実対象

必要なのは専用非秘密repository、state_rootと8 state subdir、TMP、control/CS、escrow、全対象親、元entryの由来と読取許可範囲、同条件positive/deny対応である。source checkoutの`.git`をdummy/escrow対象と推定しない。

TMPは `state_root + '/tmp'`、UTF-8で51 bytes以下。Unix endpointの固定suffixは52 bytesなので103 bytes以下。repositoryとescrowは同filesystem。短いsource pathや0755・所有者一致だけではいずれも確認できない。state_rootをsourceから勝手に導出しない。

### 7.2 後続の判定手順（本ランでは実行しない）

1. 指定全node/親のidentity/type/nlink/owner/group/mode/flagsと非秘密範囲を固定し、readonlyで照合する。probe対象はowner=euid、flags=0、A0/X0等を必要とする。
2. 実FDのACL getterがnon-NULL、sizeが1..4096、copy_ext返却長一致、独立構築A0の全bytesと一致することを確認する。NULL+ENOENTは失敗のまま。
3. XATTR_SHOWCOMPRESSIONを含む公開API viewで空の名前集合X0を確認する。未知名は値を読まず拒否し、`com.apple.provenance`等を除外しない。
4. baseline成立後の**別許可**で、同device/type/owner/group/mode・初期A0/X0の別objectにA3のA1/X1を実際に作る。C/S afterで変更を確認するまで戻さない。chown正対照は別の所属GIDが必要で、現在gid=20の観測だけでは不足する。
5. 全recipe/producerが閉じた後、別のqualification gateで同じ最終profileのpositive/denyを対として検証する。readonly調査やunsandboxed成功だけでは代替しない。

この手順は新規実装ではなく既存A3/A4/A7の適用境界である。適格layoutが存在するとも存在しないとも断定しない。原本のchmod/chown、ACL設定、xattr削除、flags解除、symlink短縮による修復はしない。

**impl17: 新規producer接続なし。** 全target/position/expected contentの発行元と適格性資料が得られた後、既存native/aux helperをC/Sへ接続できるか再判定する。C before再掲はFixturesとのalias照合、Sは独立採取、SCleanup全leaf保存→ready→C cleanup marker消費を守る。U1〜U3の未知leafやU7のsocketを空集合で埋めない。

## 8. U7 — 同じlistener状態を示すsocket recipe

**判定: 不足あり。v1 fail-closedを維持し、libproc新版を採用しない。** `OSError(42, "Protocol not available")`は既報のraw失敗として保持する。本ランで同じ失敗を再現する試験はしていない。

### 8.1 根拠の強さ

I12とA7 §8はSO_ACCEPTCONN失敗を報告している。今回のhost/buildはA3の記載と一致するが、それだけでTCPや別APIの成功は導けない。

本ランで再確認したSDKには次がある。

- `libproc.h:41-44`はprivate interfaceで将来変更され得ると明記する。
- `libproc.h:97`に `proc_pidfdinfo(int pid, int fd, int flavor, void *buffer, int buffersize)` の宣言がある。
- `sys/proc_info.h:538-572,777-778`にsocket_fdinfo、`psi.soi_options`、flavor=3がある。構造体にはopaque socket/PCB handleとreserved領域もある。

これはAPI候補がSDKに存在する証拠であり、host 15.7.3のsizeof/offsetof、返却length、bit意味、同一FD識別力の確認ではない。struct全体のdumpをraw保存するとopaque値/paddingを含むため採用しない。

### 8.2 新版を確定するために必要な観測表

対象は自processのself-owned FDだけ。AF_UNIX、AF_INET、AF_INET6を別々に扱う。

|不足ID|必要資料|新設計の受入条件|
|---|---|---|
|U7-a|許可された非秘密scratchの実path/identity、familyごとの生成・回収範囲|sourceや通常TMPを自動採用しない。第三者PIDへの観測なし|
|U7-b|24G419/arm64と実SDKの対応根拠、Cで確認したsizeof/offsetof、返却lengthとfield幅・符号|SDK宣言だけでctypes structを採用しない。short/unknown ABIは拒否|
|U7-c|各familyのunbound/bound-not-listening/listening/closed資料|同じFD/identityと各状態を結ぶ。listeningだけを識別できるか確認し、closed後のFD再利用成功をclosed証拠にしない|
|U7-d|全momentのAPI順、非秘密保存field、既知bit集合、実error/close結果とpositive/negative controls|未知bit/不一致/観測不能で停止。listen成功やgetsocknameをlistener-state getterの代用にしない|
|U7-e|固定新版contract ID・全field・version・raw reader・型付きedge・旧版拒否条件|新API結果を旧`get_acceptconn`として保存しない。旧v1失敗を新版成功に読み替えない|

既存v1はget_acceptconnの**実integer 1**を要求する。error42では`result=error, errno=42`を保持し、得られなかったinteger/address/statを捏造しない。partial失敗診断をcomplete recordにしない。connect/acceptやlsofは同値代替として追加しない。

### 8.3 守るslotとcleanup

A8 §3.8を変更しない。

|actor/target|必要record|
|---|---|
|C net4-loopback-connect / net6-loopback-connect|各setup、before_input、after_stop、cleanup|
|C unix-bind / unix-connect|各setup、before_input、after_stop、cleanup|
|S unix-bind / unix-connect|各before_input、after_stop|
|S cleanup unix-connect|TMP stat＋D ENOENTの1件|

Cは同じlistener handleをsetupからafter_stopまで保持する。Cのb cleanupはD撤去より前。参照順はtarget_id昇順、その中でsetup/before_input/after_stop/cleanupであり、採取時刻順とは別。D撤去後にc/bを直接観測した記録を作らない。

**impl17: 新版socket producer実装なし。** U7-a〜eが閉じた別設計後だけ、C producer/control trials、S path証拠とのjoin、pinned verifierを一括接続する。INET4/6のcontrol成功も未確認なのでObserverControlの3 trialを合成しない。A6のfixed helper方式を撤回する判断ではなく、candidateでのexact socket観測と実producer接続が未成立という判定である。

## 9. impl17への引渡し・再開判定

### 9.1 今回の実装範囲

**変更対象production fileなし、test追加なし、guard解除なし。** U6など既存設計が確定している部分は維持対象であり、新たな実装可能producerと数えない。impl17を「全producer完成」ランとして開始する条件は満たさない。

再開単位は、採用済み方針、候補に結び付いた必要実値、closed recipe、全caller/edge、反例検証の一組とする。資料の一部だけが到着しても、他のUを解決済みにしない。研究資料の評価と実装許可を分け、native研究をimpl17の暗黙の初手にしない。

### 9.2 資料が揃った後の対象（現在は実装指示ではない）

|対象|閉じた後に渡す変更単位|必須の拒否例|
|---|---|---|
|`src/retryloom/replay/host_probe.py`|固定P、確定した専用型/recipe、pinned validator/registry、pure typed traversal|unknown型/bit/recipe、bool-as-int、raw欠落、P容量超過|
|`src/retryloom/replay/host_boundary.py`|C before/after/cleanup・socket/sampleの実producerと収集返値|S bytes転記、未知content、修復後だけ一致|
|`src/retryloom/replay/host_supervisor.py`|S独立snapshot/raw/cleanup、保存順、pinned core呼出|空after代用、cleanup marker先行消費、未pin import|
|`src/retryloom/replay/host_qualification.py`|実sample/control、単一finalizer、catalog全indexと独立expected照合|sample/control合成、fault code穴埋め、graph自己申告expected|
|`src/retryloom/replay/host_evidence.py` / `host_policy.py`|既存live/export adapter、型付きedge、閉じたlocator backend|HobjのHfile探索、過去path再open、観測値の登録自動昇格|

第6 component、新C↔S event、P ACK、追加継承FD/private marker、任意runner/callbackは導入しない。source候補先行であっても、将来のsource/wheel両実入口のコード受入条件を削らない。

### 9.3 再開条件成立後にのみ適用する検証契約

対象testは各変更の直接callerから選ぶ。既存の `tests/test_host_probe.py`、`tests/test_host_evidence.py`、`tests/test_host_evidence_producers.py`、`tests/test_host_boundary.py`、`tests/test_host_supervisor_ipc.py`、`tests/test_host_qualification.py`、`tests/test_host_policy.py` が接続先である。既存WIPと未追跡testを保全し、新規の証拠と過去合成成績を分ける。

全catalog未成立ならprobe root/aggregate S/fault S/P/helper/observer生成0、Outcome.passed=false、成功receipt/Completionなしを検査する。hash/actor/moment/session/slot、対照/raw/native/cleanup欠落、未登録expected、容量/時間超過を拒否する。A8のDetail auxiliaryはInvocation、ControllerObservation、CleanupObservationの順で3件、socket/sampleはInvocationから推移的に辿る。

provider26/check27 invocation、fault各15、bundle11/12、invocation5秒、suite300秒、triggerから共通2秒stop/drainを維持する。targets128、test別observations1,024、P24,576 bytes、argv32,768 bytes、単体補助JSON65,536 bytes、mode detail系4 MiB、export512 MiBを増やさない。catalog分割・代表case化・上限緩和は救済策にしない。

## 10. 根拠文書・検査の限界

### 10.1 文書対応

相対pathはすべて指定source基準。実装報告は状態証拠であり、契約の上書きではない。

|略号|文書|
|---|---|
|S2|`BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md`|
|A1|`BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md`|
|A2|`BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md`|
|A3|`BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md`|
|A4|`BOUNDARY_STAGE2_DESIGN_ADDENDUM4_20261207.md`|
|A5|`BOUNDARY_STAGE2_DESIGN_ADDENDUM5_20261208.md`|
|A6|`BOUNDARY_STAGE2_DESIGN_ADDENDUM6_20261208.md`|
|A7|`BOUNDARY_STAGE2_DESIGN_ADDENDUM7_20261208.md`|
|A8|`BOUNDARY_STAGE2_DESIGN_ADDENDUM8_20261208.md`|
|D|`BOUNDARY_STAGE2_U1U7_DEFAULTS_DESIGN_20261209.md`|
|I15|`BOUNDARY_STAGE2_IMPL15_REPORT_20261209.md`|
|I16|`BOUNDARY_STAGE2_IMPL16_REPORT_20261209.md`|
|I12|`BOUNDARY_STAGE2_IMPL12_REPORT_20261208.md`（error42の過去報告）|

`~/試作品/spec-archive/INDEX.md`と`retryloom/canonical/README.md`、`STATUS.md`、`DECISIONS.md`も参照した。Linuxの限定offline受入、旧impl8のsynthetic成績、現candidateの状態を分ける。archiveは更新しない。

### 10.2 出典指紋

以下は読み取った設計資料の同一性確認であり、source inventory、deployment pin、trust manifestではない。

|略号|SHA-256|
|---|---|
|S2|`d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720`|
|A1|`210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547`|
|A2|`bd1d6012f8ebea44abf0005954dc3d353b63bd969fb7bea167431fe0d4adc9bc`|
|A3|`c8a4e2724afb63af13a6c83fd22dce3fcff9dfcc0c3b3b4c80d2e47fc2723144`|
|A4|`8453f15953f9a2f64d2fae0d569c83d1a66e11be9a5f3b73234893c925e04e37`|
|A5|`760b7524696d3791cac098d52949a77f80a5a1dfa6eda8d3057256efb212d8db`|
|A6|`74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286`|
|A7|`6720c9ec1ae3bc6e0ad1bb92c2cb0e10cebbb401c263cdcc9bc0fd5b1716d022`|
|A8|`2847f00fbec016a4d9713c331159a5f4d54e5c5f96f3e5e1af6f979d40e68827`|
|D|`b467c929f1e7967a78c557fe75f611ae2330c0978105c17f14fb6e8c01421230`|
|I15|`7ede5a4d3b6c252c00287b8e36a1b59d6af325d08f1582327b0c2c853b0ad9e2`|
|I16|`7e45ee66dc669234df392916b01aaf0ef3cae44988c17f3c47b4a3e7d480dcd8`|

再確認したSDK headerは、選択SDKの`usr/include/`以下である。

|path|SHA-256|
|---|---|
|`sys/acl.h`|`9511f84f0abe1e108e10979900d4fea8567534aef78f0984f7050c49f6c29ff7`|
|`sys/proc_info.h`|`e427fa96b348537b21552b9de71e01039410bcad2cedee5584c5e5fddafd70fc`|
|`libproc.h`|`246d87709fc6b9157ce5cf3c475656ac48e0e1ae8bbdc46cf45acd34294448cd`|

A7 §12.3のApple公開source/manは先行調査の参照先であり、本ランで稼働kernel対応tagまで照合した資料ではない。新たなWeb/Xの主張を根拠に追加していない。host版ABI・適合の不足をSDKだけで埋めていない。

### 10.3 実施範囲と未実施

本ランの操作は、候補metadata/version再照合、限定されたsource/設計文書/SDKの読取り、固定Pの静的bytes算出、新規本書の作成と文書検査に限定する。検査対象はU1〜U7の判定、参照path/行、出典hash、実装境界、A3/error42、BLOCKED状態、Markdown構造である。

production code・test・既存報告書・WIP・未追跡資料の編集/削除/移動、commit/push、dispatch/live replay、認証情報への接触/転送、課金/契約、保存リセット権消費、データ削除/原本上書き、公開/個人情報開示、pin/trust manifest/approval/authorizationの作成・採用は行わない。native probe、ACL/xattr setter、socket作成、positive control、mode qualificationも未実施。過去のpytest成績を本ランの検証結果にしない。

保全照合は、必読12文書とsrc/testsのPython source計133 fileの内容hash、およびrepository直下entryのmetadataを対象とする。未追跡directory内部・全hostを網羅的にhash/読取した主張はしない。最終検査結果は納品回答に示す。

## 11. 維持する判定

|gate|状態|
|---|---|
|段2全体コード受入|**BLOCKED**。全producer・recipe・caller閉包は未完成|
|mode qualification|provider/checkとも **BLOCKED・未実施**|
|deployment採用|**BLOCKED・不採用**。本ランで登録/pin/trust manifest/approval/authorizationの作成・採用なし|
|段1受入・Step 5・release・live replay|**BLOCKED・未実施**|

候補C、OJ-1=B、OJ-2=A、D-1、own-PGID限定保証、escape best effort、quarantine、following dispatch 0、`all_descendants_termination_verified=false`を維持する。**A3不変、error42はraw失敗、ready=false、production gate閉鎖。**

次の判断入力は、§1.2のruntime/profile・専用layout・非秘密観測資料の所在と、各Uの不足表に対応する根拠である。存在しない資料は未作成と記録し、Lunaに仮値・未定義schema・追加権限を選ばせず停止する。
