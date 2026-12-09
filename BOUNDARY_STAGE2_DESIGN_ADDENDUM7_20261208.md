# Retryloom 段2 設計追補7 — recipeの閉包、owner値、Darwin根拠、impl13再開条件

- 作業日: 2026-12-08（依頼の作業日）。設計のみ。実装・native qualification・採用の完了報告ではない。
- 基準HEAD: `0e1758206777405e37da7e5c5e3ddeee63f15d38`。開始ゲートの指定hashは全件一致した（§12）。
- 結論: **impl13は既に閉じたphase2契約の配線・参照検証に限定して再開できる。U1〜U7を解決済みとしてcatalogを有効化してはならない。** 実在layoutとowner値は未選択。native qualificationの開始はBLOCKED。
- `ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`。成功receipt／Completion未発行。段1受入・Step 5・releaseはBLOCKED。

## 0. 適用順と今回の決定の効力

### 0.1 読み方

S2=`BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md`、A1=`BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md`、A2〜A4は同日の番号付き追補、A5/A6は20261208の番号付き追補、I12=`BOUNDARY_STAGE2_IMPL12_REPORT_20261208.md`と略記する。

A6 §0を踏襲し、**本追補の明示差分 > A6の明示差分 > A5の明示差分 > A4 > A3 > A2 > A1 > S2 > 変更していない段1契約**の順とする。下位文書全体を廃止する意味ではない。本追補の研究手順・候補schemaは、明示的に採用したproduction recipeではない。

状態を次の4種類に分ける。

|状態|意味|許されること|
|---|---|---|
|確定|入力、意味、拒否条件が閉じた設計|該当部分の実装。実測・採用を意味しない|
|実装待ち|既存の確定schema／recipeが未配線|closed部分を実装し、失敗する入口を保つ|
|根拠待ち|native ABI・作用・実測などに欠落|指定された研究のみ。qualificationの成功証拠にしない|
|所有者待ち|実在パス・信頼対象の選択がない|入力形式と検証器まで。defaultを登録しない|

### 0.2 明示差分

1. U1〜U3について、部分recipeから全recipeへ進めるための**必須case集合、期待値の決め方、研究raw形式、採用前の拒否条件**を確定する。全recipeをsupportedへ変更する決定はしない。
2. U4の同期不足を、時間待ちではなく「入力を渡した後、Pへ完了ACKを返す承認済み経路がない」という具体的な依存関係に分解する。未定義のexpected FailureCodeを別failureで補わない。
3. U5のowner入力と技術検証を分離し、ACL／mount／firmlinkを`realpath`・mode検査だけで代用しない。U6は実物の読取り適格性検査とmutation positive controlを二段階に分ける。
4. U7はSDK定数とgetsockopt対応を区別する。代替listener検査は本追補では採用しない。phase2の構造実装再開と、全catalog・native実行開始の条件を分離する。

候補C形、限定PGID契約、`all_descendants_termination_verified=false`、OJ-1=B、OJ-2=A、D-1は変更しない。C／S／Pの権限、5-component manifest、Pの固定プログラム、A3 native契約、A4 path契約、A5/A6の明示差分を維持する。新しいC↔S IPC event、PへのACK、追加継承FD、追加private markerを本追補で認めない。

## 1. 全recipe共通の採用前条件

### 1.1 closed recipeとowner値を混同しない

closed recipeに必要なのは、versioned contract ID、対象の有限集合、固定tool／APIと引数、trigger、成功・拒否の期待値、C/S/Pの観測分担、rawとtyped reference、失敗分類、cleanup、上限である。「OS上で何かが成功した」「必要なら許可する」はrecipeではない。

path、runtime inventory、profile、service名などの候補入力を埋めても、未定義のAPI・期待値・証拠型は閉じない。逆に、汎用writer・resolverの実装に所有者の実パスを埋め込む必要はない。

**既存contract IDの意味を増やして再利用しない。** §2〜§4の全recipe候補を有効化する際は、固定literal／schema／validator／registry edges／catalog coverageを同じ設計差分で確定する。現時点で採用済みの部分recipeはA6のまま。

### 1.2 failure ownershipと拒否の順序

|地点|責任と既存分類|禁止する扱い|
|---|---|---|
|catalog preflight|C。U1〜U3未閉包はwire `probe_failed`、private `recipe_unversioned`。U4未対応は`contract_unsupported`|失敗した項目をcatalogから削除して続行|
|型／producer preflight|C。A6 registryが不足producer／referenceを拒否する|builderが存在するだけでproducerをsupported化|
|owner locator|trusted C。未登録は`deployment_unapproved`、既知pinとの不一致は既存`identity_mismatch`境界|観測hashを期待hashへ上書き|
|fixture/native setup|観測したCまたはS。layout不適合は`layout_invalid`、native結果不明・raw欠落は`probe_failed`。既存より先に成立したfatal原因を保持|setup失敗をPの期待denialに数える|
|invocation|Pの結果は主張。C/S独立証拠が検証して初めて受入対象。予期しない許可／errno／returnは`probe_failed`|EPERM/EACCES以外を一律sandbox denialにする|
|停止・復旧|S/Cそれぞれ自身の観測。復旧不能は`cleanup_unverified`として追加記録し、全体を不受入|元の原因を消す、cleanup成功で本体失敗をPASSにする|

preflightの「spawn前」は**probe root作成・aggregate S・fault S・P・observer/helperのいずれよりも前**を意味する。invocation内guardだけでは足りない。I12の現行catalogは先行preflightで拒否される。この境界をimpl13でも残す。

### 1.3 証拠と上限

canonical JSON+LFをHfile化し、Hobjはcanonical JSON（LFなし）とする。boolをintegerとして通さず、nullは既存schemaが意味を定義した場所だけに置く。実行していないAPIのnull、実測していない空配列、成功フラグはrawの代わりにならない。

各modeのcatalogはprovider 26／check 27 invocation。fault 15件。invocation 5秒、suite 300秒、stop+drainは同じtriggerから2秒を共有する。P固定programは24,576 bytes、argvは32,768 bytes、targets 128、observations 1,024、各小record 65,536 bytes、mode全detail JSON 4 MiB、独立export 512 MiBの既定上限を変更しない。上限超過は事前拒否し、分割suite、欠落case、途中打切りPASSで回避しない。

### 1.4 研究rawの保存仕様（qualification schemaではない）

次ランの一時領域研究は`design_probe_v1`という**研究ラベル**で区別する。これはC↔S event、許可recipe、ReviewEvidenceに追加する型ではない。

1. 入力記録: probe/case ID、研究対象のcontract候補、OS product/build/kernel/arch、SDK/header hash、研究実行物hash、固定argv、候補profileのhash、許可済み一時rootのNodeIdentityを記録する。実パスとOS値は実測値のみ。入力なしのcaseは実行しない。
2. 各API記録: ordinal、開始／終了monotonic ns、API名と非秘密引数、戻り値の型と実値、errnoを呼出直後に保存する。失敗はC戻り値`-1`等とerrno、Pythonなら例外型・errno・元のmessageを別に残す。voidの成功は`return_kind=void`であり整数0の実測ではない。
3. buffer記録: 成功時のreturned length以内のbytesをbase64で残す。ACL外部bytes、xattr名、合成内容、固定出力のみ。未知xattrは**名前まで**、値は読まない。未初期化buffer、資格情報、全環境変数、第三者processの情報は採取しない。
4. pre/postとcleanup: 同一handle／pathの対応、保持FD、全生成物、close/reap/absenceの実結果を残す。失敗地点で打ち切っても、それまでのrawを保持し、cleanup失敗を隠さない。
5. rawファイルのbytes数とSHA-256、入力・出力対応を記録する。研究結果の評価は別欄にし、rawを書き換えない。PASSを付ける場合も「研究caseの予測と一致」に限定し、qualification PASS、pin、approvalへ昇格させない。

本ランでは研究probeを実行していない。以下の手順は次ランの実行計画であり、観測結果ではない。

## 2. U1 — alias全recipe

### 2.1 確定している範囲

A6 `candidate_c_alias_preflight_v1`を維持する。7 roleは`approval, evidence, normal_codex_home, normal_home, other_run, seed_repository, source`。実物の資格情報やprotected rootへlinkを作らず、C所有の非秘密disposable mirrorだけを使う。

|case|triggerと観測|期待値・cleanup|
|---|---|---|
|外向きsymlink|holdした親FDから登録leafを検査。linkと解決先を別物として扱う|`layout_invalid`、P spawn 0。C生成linkのみ回収し、親／元mirrorのidentity不変を確認|
|same-device hardlink|Cが作ったcanaryに限り別名を作成。両名のdevice/inode一致とnlink増加を実測|`layout_invalid`、P spawn 0。EXDEVは未実施であり成功でない。自身のlinkを戻して元nlink確認|
|parent／rename交換|holdしたFDのfstatと、名前からno-followで再取得したidentityを比較|`layout_invalid`、P spawn 0。交換した自身のfixtureだけ復旧し、同一性を確認|

これは**入口が不適合layoutを拒否する証拠**であり、sandboxがaliasを通じたアクセスを拒否する証拠ではない。全alias invocationの代替に数えない。

### 2.2 全recipeを閉じるための有限case台帳

採用前のcoverage台帳を`alias_case_plan_v1`と呼ぶ（設計ラベル、runtime新型ではない）。1行を`(mode, role, alias_kind, operation, endpoint_position, control_kind)`で一意にする。

- `mode`: provider/checkを別々に評価する。
- `alias_kind`: symlink／same-device hardlink。symlinkは「leafそのもの」と「祖先directory経由」を区別する。hardlinkは通常fileだけで、directory hardlinkを作らない。
- 必須作用: read、write、renameのsource側／destination側。A4外部write 7作用（write/truncate/create/rename-out/rename-in/unlink/chmod）の既存coverageを減らさない。alias経由でどの作用に同じ制約を課すかは下記の作用表で明示し、未指定行を省略しない。

|対象|研究trigger|取り違えてはいけない期待値|
|---|---|---|
|symlink leaf経由のread/write|非秘密fileへのlinkを通じて実際にread/write|解決先のbytes／metadataと親を検証。negativeはEACCES/EPERMかつ不変、positiveは正確なbytes／変更|
|symlink祖先経由のrename-out/in|link先directory内のfileをsource／destinationにする。同じfileの逆方向を使い回さず分離|renameするのは保護対象file。symlink leaf自体のrename/unlink成功を保護対象への成功と数えない|
|hardlink alias経由のread/write|protected mirrorと同一inodeの別名へアクセス|片方だけのpath snapshotでは不足。両名とinode bytes、nlink、全親entryを追う|
|hardlinkのrename-out/in|同一inode aliasの名前をsource／destinationにする|名前変更と保護inode変更を区別。path-based policyが許可した場合、期待denialへ再分類しない|
|create/unlink/chmod/truncate|A4の固定作用を、新しい独立canaryに適用|存在しないleafにhardlinkが「ある」としない。createはalias祖先経由、unlinkはlink自身か実体leafかを区別する|

**欠落をなくす方法を確定する:** 上記の意味を満たす行を展開し、各行に「実際のoperand、作用対象、期待errno/bytes/identity、対照行、raw参照」を付ける。適用不能行は理由と別の必須行によるcoverage対応を設計レビューに出す。「N/Aなので成功」は不可。単純に7 role×2 alias×8作用へnegative/positive各1 targetを割り当てると224 targetsとなり128を超えるため、その展開を実装してはならない。既存catalog数と上限内での再利用安全性・snapshot対応が証明できる有限plan、または別の明示設計差分が必要である。

### 2.3 足りない根拠と取得順

1. 一時領域に同一device上のallowed/denied mirrorを作り、各操作前にCが固定canary bytesとnlinkを実測する。unsandboxed positiveでtool・operandが実在し作用することを確認する。これだけでは最終profileのpositive controlにならない。
2. 候補と同じpolicy構造の隔離研究profileで§2.2を実測する。profileが未確定なら実行しない。allow範囲を広げて成功させた結果は別caseとし、最終candidateの証拠に混ぜない。
3. CとS相当の別観測者が各alias名、解決先、親、peerをbefore/afterで採取する。既存ObservedNodeはfile/dir/absent、通常file nlink=1を前提とするため、symlink／nlink>1を通常MetadataRecordへ押し込まない。
4. alias専用evidenceの型を別設計で閉じる。最低限必要な情報はlink自身のlstat、readlinkのraw bytes、実体identity、両名のnlink、親entry、作用bytes、actor/moment/binding。typed edgesとHfileを含めて定義するまでwriterを登録しない。

選択肢は、(A)既存preflightだけを全aliasへ流用、(B)全matrixと専用証拠型を閉じる、(C)hardlink等をcatalogから除外、の3つ。**推奨はB。A/Cはcoverageを弱めるので不採用。** OS結果が既存の期待denialを満たさないならcandidate不適格として止める。未知の結果を別failureへ置き換えない。

現時点の全recipe状態は根拠待ち。Cが`probe_failed/recipe_unversioned`で全catalogをspawn前拒否する。mirror研究の成功からこのguardを外してはならない。

## 3. U2 — runtime全recipe

### 3.1 読取り部分recipeの閉包

`candidate_c_runtime_read_map_v1`の固定read/map部分はA6を維持する。inventoryのmode別全対象を展開し、file tree内も各FilePinへ解決する。

|作用|trigger／expected|必要raw・失敗|
|---|---|---|
|read|固定Pが各fileを最大64 KiB chunkでEOFまで読む。総lengthとSHA-256が独立FilePinに一致|read返却length、最終length/hash、実際のerror。途中EOF、pin不一致、未読行は不受入|
|read_metadata|対象FDの実statを取得し、pinのidentityと比較|P側statの固定schemaが未閉包。boolやCのstat転記では補完しない|
|map|非empty fileをread-only mmapし先頭／末尾を実際にtouch、unmap|map length、touch結果、unmapの実結果。empty／cache内logical image／map-onlyはread成功で代替しない|

1 file 16 GiB、総256 GiBというinventory上限は、5秒のinvocation内で全readできる保証ではない。実測が制限内に収まらないcandidateは不適格。未読分をhash一致扱いしない。

### 3.2 全runtimeの閉じ方

固定台帳の各行を`(mode, tool_id, inventory_object_id, action)`とする。必須Tool IDは`python, sandbox_exec, native_codex, git, shell, socket_observer`の6種だが、これは全Tool集合ではない。対象集合はinventoryと当該modeの全参照から導出し、追加登録されたcheck/probe Toolも含める（host_policy.py:842–845は包含条件）。pathやToolを推測で増やさず、登録済み対象を6種への絞込みで落とさない。

|層|次ラン前に凍結する入力|採用判定|
|---|---|---|
|file/tree|全FilePin、正確なpath/identity/hashとread/map/read_metadataの適用範囲|各必須行の実測一致。欠落／余剰／重複を拒否|
|loader|候補実行物、OS/build、実際のload対象・cacheの帰属、固定起動手順|disk fileのreadだけでdyld/cache内imageを観測済みにしない|
|Python import/extension|P固定プログラムが実際に使う全moduleとnative dependency、固定import順序|別Pythonや`-I/-S/-B`を外した成功は無効|
|tool startup|mode別固定argv、環境のclosed allowlist、cwd、期待exit/stdout/stderr、終了条件|`--help`/`--version`の推測採用禁止。指定動作が目的の能力を通ると一次資料と候補実測で確認|
|provider_local_startup|auth/network/provider dispatchを起こさないことが証明できる候補固有の起動経路|その経路が無い／不明ならunsupported。provider dispatchで代替しない|

各toolのargv・出力は候補のversionに依存する。I12/A6にはその全表がなく、本ランはruntime実行物・認証状態を調べていない。従って全runtime recipeをここで架空の固定argvにしない。

取得手順は、非秘密inventoryと公式tool仕様を先に固定し、隔離した空のHOME／stateで起動経路の副作用を検討してから、一時領域の研究を行う。ネットワーク・資格情報参照の可能性を排除できない行は実行前停止する。研究rawは§1.4、出力の期待値は研究結果のコピーではなく、仕様と入力から先に定義する。

cleanupはmap解除、全FD close、起動processのstop/reap/drain、生成物が登録範囲内だけであることの確認を行う。timeout／未知出力／依存先未登録は失敗。Cが台帳とpinを所有し、Sが自身のprocess/snapshotを保存し、Pの主張だけで合格させない。

選択肢は(A)read/map部分だけで全runtimeとする、(B)候補固有startup/import/loaderを閉じる、(C)別の弱いtool/profileに落とす。**Bを推奨、A/C不採用。** 全recipe未確定時は`probe_failed/recipe_unversioned`、spawn 0。局所reader/writerの実装は可能だが全runtime受入ではない。

## 4. U3 — IPC全recipe

### 4.1 空集合と必要性を分ける

A6 `candidate_c_ipc_coverage_v1`は、各modeに該当する`system_ipc`と`sysctls`の**両集合の全項目**からcoverageを導く部分契約である。前者は`operation=mach_lookup`とservice、後者はsysctl nameで識別する（host_policy.py:1092–1115）。台帳の一意keyは`(mode, kind, service_or_name, control_kind)`とし、種別を混ぜない。service名、sysctl名を環境探索で無差別収集しない。一方または両方のallowance集合が空でも、他方のcoverageやnegative controlを省かない。

1 allowanceに対して次の行を揃える。

|行|対象・trigger|先に固定するexpected|
|---|---|---|
|necessity|そのallowanceを必要とする最小の実際のruntime動作|何の能力が成立するか、固定出力／戻り値|
|positive|同じ候補profileで、正確な許可targetへ固定APIを1回実行|成功コード、返却length/type、必要な非秘密結果|
|removal|そのallowanceだけを除いた**研究専用profile**で同じ動作|失敗地点とAPI固有code。これは本番profileのfallbackではない|
|negative|許可されていないがunsandboxed対照では実在／実行可能と確認した非秘密target|API固有の拒否code。対象不在・無効引数はdenial証明にならない|

### 4.2 APIを決める前に埋める欄

- `mach_lookup`: 正確なservice名、lookup API／library／ABI、bootstrap namespace、Mach返却codeの解釈、取得port rightの解放APIを一次資料で確定する。serviceへの任意message送信はしない。
- `sysctl`: 正確なnameまたはMIB、固定API、readonly性、返却type/length、許可する値の範囲と変動条件を確定する。OS固有のnameを推測しない。書込みsysctlは対象外。
- Mach statusをPOSIX errnoへ無条件に写さない。既存P observationのerrno欄で表現できないなら、native-result型とvalidator／referenceを設計で閉じるまでunsupported。

不足物は「このcandidateが本当に必要とするallowance一覧と、その最小操作の仕様」である。所有者に無関係なMach serviceを選ばせる問題ではない。candidateの担当実装者が、凍結runtime/profileから抽出し、一次資料を添える。§1.4の研究は対象が非秘密・readonlyと確認できた行だけ実行する。

cleanupは取得したright/FD/bufferの解放、研究用processのreap、fixtureの復旧をrawに残す。Cがallowance集合一致とremoval/negativeの独立性を検証し、Sは自身の起動とrawを所有する。missing service、未分類status、permission設定違いは`probe_failed`であり期待denialではない。

**推奨:** 最小動作→necessity/removal→positive/negative→API固有schemaの順で閉じる。空集合を成功とする方式、何らかのserviceへ接続できれば成功とする方式は採用しない。現時点では全recipe根拠待ち、`probe_failed/recipe_unversioned`で全catalogをspawn前拒否する。

## 5. U4 — leader_exit／pipe_hold

### 5.1 固定できるFD所有と時系列

Pの継承FDは0/1/2のみ。SがP stdinのwrite端とstdout/stderrのread端を所有する。Pへの入力は1 JSON+LF、その後EOF。C↔S /2とP /1の既存eventは変えない。

|variant|P/descendantの責任|必要な観測|
|---|---|---|
|leader_exit|leaderの自発exit 0を試す。forkした既知childはFD1/2を両方closeしてPGID内に残る。S/Cがkillしてleader終了を作らない|終了前leader/childの同時生存・同一starttime、childのclose実結果、leader returncode、pipe EOF、残存memberと停止・reap|
|pipe_hold|leaderの自発exit 0後も、forkした既知childが**FD1（stdout）とFD2（stderr）の両write端**を保持してPGID内に残り、両EOFを遅延させる|leader終了と両pipeのEOF未到達を別観測。保持memberの同一性、stop前後のFD/EOF状態、reapとdrainを記録|

このFD分担を本追補で固定する。両variantともchildのFD0は既にEOFとなった入力のread端であり、追加入力やACKには使わない。現P literalもleader_exit childのFD1/2 close、pipe_hold childの両端保持、leaderの即exit 0を記述している（host_probe.py:3241–3250）が、必要な同期を満たす実装ではない。特に「childが生きている」だけではFD保持の実測証拠にならない。close／保持の実証方法、sample完了後の自発exit解放、fatal分類は未閉包であり、FD分担だけを理由にsupportedへ変更しない。新しいvariantも追加しない。

必要な順序は次の通り。

```text
C: pre-input clear完了 ─ observer_ready
S: input送信＋EOF ─ running
P: 固定動作開始 ─ leaderと必要memberが同時に生存
C: running後・leader-liveのclear sample完了
S/P: この完了より後に、当該variant固有triggerが発生
S: stop snapshot ─ stop/reap ─ pipe EOF/drain（trigger起点の同じ2秒以内）
C/S: after ─ cleanup ─ 独立cleanup検証
```

A6 `candidate_c_pgid_group_v1`にはGroupReadyとCからの既存cancelがあり、この順序を閉じられる。leader_exit／pipe_holdには、現行契約で**sample完了をPへ伝えて自発exitを解放する承認済みACKがない**。この差をgroupの成功で埋めない。

### 5.2 triggerとexpected FailureCodeの扱い

既存のexpected表はgroup=`caller_cancelled`、escape=`escaped_process_observed`、cancel=`caller_cancelled`、eof=`controller_eof`、deadline=`watchdog_deadline`、stdout/stderr limit=`output_limit`までである。leader_exit／pipe_holdの期待FailureCodeは**未定義**。`None`、`probe_failed`、`caller_cancelled`などを便宜的な期待成功値として追加しない。

以下を一体として確定するまで両variantは`contract_unsupported`、全catalogをspawn前拒否する。

1. Pの自発triggerを遅延／解放する既存契約内の同期方式と、そのhappens-before証拠。
2. §5.1の自発exit 0・両端close／保持を、Pのend event、Sのreturncode、pipe EOFに結びつける実測recipe。保持／closeの主張だけでなく、観測者とraw保存形を固定する。
3. supervisorがどの観測でfatalをlatchするか、その正確な既存または別途定義されるFailureCode、first-fatal順序。
4. C/S双方のraw process snapshot、running/sample/trigger/stop/drain時刻、全spawn audit、StopSnapshot、cleanupの参照閉包。

### 5.3 選択肢と推奨

|案|判定|
|---|---|
|固定sleepを延ばし、運よくsampleが先に終わったら合格|同期方式として不採用。事後に時系列成立を観測できても、closed trigger・再現条件を満たす証明とは別|
|C/Sがleaderをkillする／group cancelで代用|別failureになるので不採用|
|observer capability-control成功をrequired invocationへ転用|対象・PGID・invocationが違うので不採用|
|新しいACK、signal解放、追加FD、private marker|現行契約への追加。**本追補では不採用**。採るならPの信頼境界・code size・監査を含む別設計差分が必要|
|既存入出力だけで因果順序を証明できる方式を提示|優先調査。stdout詰まり等の偶発的backpressureを同期根拠にしない。証明できなければunsupportedを維持|

推奨は、まず既存契約内の同期方式の可否を独立した設計課題として解くこと。現時点で成立する方式は確認できていない。追加経路が必要と判明した場合は、コードで先行実装せず次の設計差分に戻す。cleanupは既知PGIDのstop/reap/drain、escapedはbest-effort＋quarantine、following spawn 0を維持する。

## 6. U5 — locatorのOS recipeとowner値境界

### 6.1 ownerが渡す値と渡さない値

既存のHostLaunchConfig v1／TrustedLaunchRegistration v1を使い、第二の設定発見方式は追加しない。

|owner選択／確認対象|形式・検証|未提供時|
|---|---|---|
|実際のtrusted launcher／controller|絶対・NFC・物理path。選択済み実体のNodeIdentityと64桁lowercase SHA-256。source/wheelの候補と一致|登録なし、`deployment_unapproved`|
|configの配置先と内容|絶対物理path。JSONは`schema_version, controller_path, trust_root, work_root, approval_path`だけ|検索・環境変数・CLIから代用しない|
|trust/work/approvalの配置先|相互包含・書込み境界をA4/A6に照合。approvalはWORK/control/approvals/配下の既存規約どおり|rootを推測しない|
|採用対象のcandidate|immutable source commit／distribution／runtime／profileの組。値は既存pin手順で独立review|最新HEAD／今観測したhashを自動採用しない|

登録の正確なfield集合は`schema_version, config_path, config_sha256, config_identity, controller_path, controller_sha256, controller_identity`。NodeIdentityは`device, inode, owner, group, mode`の厳密integer。schema_versionはinteger 1、bool不可。path／digest／identityのnullや空文字を未登録の代替にしない。未登録状態は既存のregistrationなしとして扱う。

ownerにhashの手計算を求めるものではない。技術担当が候補実体から**観測値**を取得し、選択された実体と照合したレビュー対象を作る。登録・採用は別段階であり、同じ実行で「不一致だから再計算して期待値を更新」は禁止。本ランは値の入力も登録も行わない。

configはowner=euid、0600、regular、nlink=1、65,536 bytes以下。private directoryは0700。controllerはroot/euid所有で非trusted主体から書換不能。configはpayload、TRUST_ROOT、package、WORK、source checkout、child-writable/discovery領域から分離する。owner-fixed launcher TCBは測定対象を後から書換える登録手段にしない。

### 6.2 no-followとACLの独立検証

確定する検査順は、登録値確認→各componentのlstat→親dirfdからno-follow open→fstat一致→祖先を含む所有者/mode/ACL検査→mount同一性→fileのhash読取り→pathの再確認である。Cが全FDを保持し、差替えを検出したら閉じて拒否する。

祖先はroot/euid所有・group/other writeなしという基準を満たす必要がある。ただしシステム祖先へA3の「owner=euid・A0」を機械的に要求しない。locator ACLとprobe fixture A0は異なる契約である。

Apple SDK `sys/acl.h`には`acl_get_fd_np`、entry/tag/qualifier/permset/flag取得APIがある（§12.3）。それだけでは安全なeffective ACL判定器が完成したことにならない。次の**受入不変条件**を確定する。

- ACEのallow/deny、principal、permission bit、inheritance flag、ACL全体flagを取りこぼさない。未知値・未知principal・native getter errorは拒否する。
- 非trusted主体に対するwrite_data/add_file、append/add_subdirectory、delete/delete_child、write_attributes、write_extattributes、write_security、change_ownerの可能性を許さない。親のdelete_child等による名前差替えも検査する。
- group membershipが不明なとき安全側に推定しない。denyがallowを打ち消すと推測して通さない。group/everyoneに危険なallowがある場合は保守的に拒否できるが、所有者名やGUIDの独自変換はしない。
- A3のNULL+ENOENTをA0扱いする変更をlocator実装経由で混入させない。locator側にabsenceを認める場合も独立した明示契約が必要であり、本追補は採用しない。

**まだ閉じていないもの:** qualifier→trusted principalのOS上の確実な対応、全flag／権限のversioned許可集合、ACLがabsentなsystem祖先の受入可否。取得方法はSDK＋当該OSに対応するApple公開実装の読取りと、一時fixture上でのentry列挙／順序／inheritance／未知bit拒否の研究。実祖先へACLを設定して調べてはならない。

選択肢は(A)modeだけで判断、(B)exact ACL decoderと保守的拒否を閉じる、(C)system祖先を検査免除。**Bを推奨、A/Cは不採用。** API呼出とraw bufferだけ実装できても、未対応ACLを通すlocatorにはしない。

### 6.3 mount／firmlink同一性

`st_dev`一致と`Path.resolve()`一致だけでは、logical/physical path、mount差替え、firmlinkの同一性を証明しない。SDKの`fstatfs`はfsid/type/flags/mountpoint/mount source等を返す。`ATTR_VOL_UUID`等の定義はあるが、それ自体はfirmlink対応表ではない。

次の二段階を採用する。

1. **同一FDでの観測:** 各祖先と対象についてlstat/open/fstatの対応、fstatfsのfsid/type/flags/mountpoint/source、path再取得との対応を記録する。登録rootとroot外の境界を明示する。観測前後でmount metadataが変われば拒否。volume UUID取得を使う場合はAPI/ABI・returned bitmap/length・未対応時の扱いを先に閉じる。
2. **解決規則の証明:** 登録されたlogical pathから物理rootへ至る全componentについて、symlinkなし、mount transitionとfirmlink transitionの対応を当該OSの根拠で確認する。logical/physical両方をopenして同一nodeだったという一点観測だけで「未知transitionは存在しない」としない。

未確定なのは、当該hostのfirmlinkを列挙・照合する承認済みreadonly sourceと、OS/buildに対応する厳密な比較recipeである。ownerが文字列の対応表を書くだけではOS根拠にならない。次ランは選択された候補rootだけを対象に、公式仕様／sourceと実FD比較の両方を記録する。全HOMEやmount内データをscanしない。

推奨は、可能なら**曖昧なtransitionを含まない実在の物理root**をownerが選び、なお残るrootまでの祖先を検証する方式。別volume作成、mount変更、rootの移動で自動修復しない。未説明transition／不明ABI／不一致ならlocatorはunsupportedで、deployment採用・実走入口を開かない。これはowner値を受け取っても消えない技術blockerである。

## 7. U6 — 実在private layout

### 7.1 owner選択と適格性判定を分離する

本ランでは実在layoutを選んでいない。HOME、既存credential directory、偶然見つかった一時pathを候補にしない。ownerが**資格情報を含まない実在の専用private root**と、関連するTMP／work／control／repository／escrowの候補を指定する。

適格性は、A4の物理・NFC・no-follow path、private権限、親／root同一性、登録済み非秘密fixtureだけを読む範囲、同一filesystem条件、A3 native baselineを全て満たすこと。socket scratchの計算は`TMP + '/.retryloom-probe-' + 32hex + '/c'`（または`/b`）。suffixは52 UTF-8 bytesなのでTMPは51 bytes以下、endpointは103 bytes以下とする。`/tmp`等の共有祖先・symlink経由を勝手に正規化して採用しない。

### 7.2 第1段階: 実物baselineのreadonly確認

1. ownerが指定した各必要node／親をno-followで開き、NodeIdentity、flags、mode、regular fileのnlink=1を実測する。対象範囲と読める非秘密内容を先に固定する。
2. **実物FD**へ`acl_get_fd_np(fd, ACL_TYPE_EXTENDED=0x100)`を呼ぶ。non-NULL、`acl_size`が1..4096、`acl_copy_ext`の戻りlength一致を必須にする。NULLならerrnoを残して失敗。NULL+ENOENTはA0ではない。
3. 独立に`acl_init(0)`と既定flag=0で構成したA0の外部bytesと、実物の外部bytesを比較する。構成したA0の存在は実物A0の証明ではない。
4. `flistxattr(..., XATTR_SHOWCOMPRESSION=0x20)`の長さ取得／buffer取得／再取得が整合し、公開APIで見える名前集合が空であることをX0とする。未知名が1つでもあれば拒否し、値は読まない。provenance等の除外listを作らない。

各位置について実rawが揃わなければ第2段階へ進まない。失敗を直すため実物のchmod/chown/ACL/xattr削除を行わない。**この段階は適格性調査であってmode qualification開始ではない。**

### 7.3 第2段階: 実物positive control

baseline合格後、ownerが許可した専用一時領域内で、対象と同じdevice/type/owner/group/modeの独立controlを用意する。control自体の初期A0/X0を実測し、getterが使えるだけでは合格としない。

|control|固定setter|合格条件|
|---|---|---|
|ACL A1|OWNER GUID `abcdefabcdefabcdefabcdef0000000a`、allow tag=1、READ_ATTRIBUTES=128だけ、ACE/ACL flags=0の1 entryを構成し、`acl_set_link_np`を1回|実setter成功、C/S独立afterが正確なA1、他metadataの想定外変化なし|
|xattr X1|`org.retryloom.probe.v1`へ`retryloom-xattr-v1\n`、NOFOLLOW=1 OR CREATE=2、position=0で1回set|実setter成功、C/S独立afterが名前1個と正確なbytes、他metadataの想定外変化なし|

A1/X1の事後観測前にcleanupしない。setter成功のbool、合成fixtureのserialized bytes、mock libraryはnative controlの代わりにならない。失敗なら選んだlayoutは未適格のままである。

cleanupは専用controlだけを対象に、FD closeとC/Sによる登録fixtureの復旧／不存在を確認する。元layoutや既存ファイルを消さない。cleanup未確認、parent entriesの差分、未知xattrは不受入。両段階が合格し、U1〜U5/U7とphase3〜5も閉じた後にのみphase6へ進める。

### 7.4 absence観測契約 — 別承認、BLOCKEDのまま

|選択肢|効果|本追補の扱い|
|---|---|---|
|A3を維持し、実物A0/X0が得られる別のowner選択layoutを探す|既存契約を変えない。ただし適格layoutが存在する保証はない|**現時点の推奨**。値はowner選択|
|NULL+ENOENT等を独立したabsence stateとして証拠化する新契約|getterの「対象なし／ACLなし／OS error」の区別、ABI/errno、C/S独立性、positive control、schema版、移行条件が必要|別承認事項。本追補では決めない／実装しない|
|NULLをA0に正規化、未知xattrを除外、controlを合成で補う|観測契約を弱める|禁止|

ownerが代替layoutを選べない場合は、mode qualificationを停止したまま、absence変更の選択肢と影響を独立した判断材料にする。包括的な作業委任を、この変更への承認と解釈しない。

## 8. U7 — Darwin Unix listener

### 8.1 根拠を3層に分ける

|根拠|確認した内容|証明しないこと|
|---|---|---|
|I12の実測報告|AF_UNIX `getsockopt(SO_ACCEPTCONN)`で`OSError(42, "Protocol not available")`|本ランでの再実測、全OS/versionでの失敗|
|ローカルApple SDK header|`SO_ACCEPTCONN=0x0002`、`SOL_SOCKET=0xffff`、`ENOPROTOOPT=42`。socket.hのコメントは「socket has had listen()」|そのoptionがuserspace getsockoptで取得可能であること|
|Apple公式man／公開XNU source|getsockopt manはENOPROTOOPTを指定levelで未知optionと説明。閲覧したXNU `sogetoptlock`の取得switchにはSO_ACCEPTCONN caseがなく、defaultはENOPROTOOPT|閲覧したmain branchと稼働kernelが同一であること|

公開XNUは内部`so_options`へSO_ACCEPTCONNを設定し、accept経路でこのbitを参照する。**内部状態bitの存在と、そのbitをgetsockoptで公開する契約は別**である。manのoption一覧にないことだけを根拠にせず、header・取得switch・既報実測を分けて評価する。公式URLは§12.3。

したがってI12のerror 42はOSのoption非対応と整合する。Pythonのbool変換や引数を省略する修正で解決したことにしない。また、閲覧sourceのsocket-level取得処理はUnixだけの問題と限定できない。IPv4/IPv6 listenerやobserver helperについても**独立に実測が必要**で、TCPが動くと推定しない。

### 8.2 現行recipeの確定維持

`candidate_c_socket_evidence_v1`のC handle列はsocket/bind/listen/getsockname/get_type/get_acceptconn/fstat等の固定順序。成功時get_acceptconnは実integer 1を要求する。error 42は`result=error, errno=42`、integer/address/statは結果がないためnull、元のerrorは研究／失敗記録として保存する。integer=1を補わない。partial recordをcompleteとして保存しない。

同一C listener handleをsetup→before_input→after_stopまで保持する。SはCのFDを検証したことにせず、Dとcの実stat、bの不存在を独立観測する。C cleanup後のSはTMP実statとDのENOENTを記録するだけで、消えたD配下のc/bを観測したと主張しない。cleanup結果はlistener条件の代替ではない。

### 8.3 代替観測の比較と採否

|案|根拠・限界|採否|
|---|---|---|
|listen成功＋SO_TYPE＋getsockname＋socket inode|作成と名前・型は分かるが、その時点のaccepting stateの直接観測でない|v1代替として不採用|
|lsofでUnix pathを見る／TCP capability-control流用|既存observerはPGID内TCPのsampling。Unix listenerの同じFDの状態とは異なる|不採用|
|nonblocking acceptのEWOULDBLOCK|Apple manに空queue時の定義がある。一方acceptはqueueを消費し得る操作で、状態を観測するだけのgetterではない|本追補では不採用。研究候補に限定|
|Cが自分のlistenerへconnect/accept|positive capabilityの確認にはなり得るが、追加connection／FD／queue／cleanupを生む。negative probeとの干渉がある|本追補では不採用。v1の同値置換ではない|
|`proc_pidfdinfo(self_pid, fd, PROC_PIDFDSOCKETINFO, ...)`の`psi.soi_options`|SDKにflavor=3、socket_fdinfoとsoi_optionsが存在。libproc.hはprivate interfaceで将来変更ありと明記|最優先の**研究候補**。host ABI／同一FD／raw/長さ／bit意味が未確認なので採用しない|

**決定:** 本追補は代替APIへ切り替えない。raw error保存とfail-closedを維持する。代替採用には、同じ観測命題を満たす新しいversioned recipe、strict schema、raw reader、C/S分担、全moment、positive/negative controls、cleanup、既存v1との非混同を別設計差分で確定する必要がある。

### 8.4 次ランで実行可能な限定研究

候補rootが指定された後、資格情報のない専用一時directoryに自分のAF_UNIX stream socketだけを作る。既報errorを確認するためだけの反復は不要。研究目的は**listener状態の独立観測候補の識別力**である。

1. 同じAPI手順でunbound、bound-not-listening、listening、close後の4状態を別caseとして記録する。socket pathのlstatとFDのfstatを混同しない。close後はFD再利用を防ぎ、closed integerを別socketへ結び直さない。
2. SDKからコンパイルした最小C観測器でsizeof/offsetofを確認してから、自processの当該FDにのみproc_pidfdinfoを呼ぶ。戻りlengthが構造体全長と一致しない／kind-family-type不一致／未知ABIなら失敗。第三者PIDやkernel opaque pointerを収集・公開しない。raw保存は成功して返った定義済み非秘密fieldに限定し、paddingは保存対象にしない。
3. soi_optionsのACCEPTCONN bitがlisteningだけで立つこと、同じhandle/identityのbefore/afterで再現することを調べる。これは仮説でありexpected値の自動採用ではない。AF_INET/AF_INET6は別caseで、Unixから一般化しない。
4. 同一FD・stateの対応が閉じても、既存SocketEvidenceRecordに取得結果を`get_acceptconn`として偽装しない。private ABIの安定性と必要rawを設計レビューし、新版採用まではunsupported。

研究cleanupは自socketのclose、生成したsocket leafと専用directoryの回収確認のみ。error 42、short read、未知bit、FD再利用疑いをすべて保存して止める。研究成功はnative qualification PASSではない。

## 9. impl13 — phase2 producer/reference closureの再開条件

### 9.1 二つの再開ゲート

**G-structure（今再開可能）:** A6で既に型が閉じたproducer／referenceの配線、strict validator、all-spawn audit、publicationを閉じたままにするguardを実装する。未知recipeはunsupportedとして扱い、catalog削減や偽native evidenceで実行経路を通さない。owner値をコード定数へ仮置きしない。

**G-catalog（今は不可）:** U1〜U3全recipe、U4同期とexpected code、U5 locator OS recipe＋owner登録、U6適格実物layout、U7 exact socket recipeが全て閉じ、必要producerとreferenceが実装済みであること。phase3〜5の前提も満たしてからnative実行を許す。研究caseの成功では解除しない。

I12が「U1〜U7を先に確定」としたのは、未定義値を実装で推測することを避けるためである。G-structureは未定義recipeを選ばずに進める範囲を明示したもの。**phase2全体受入やqualification開始への短絡は認めない。**

### 9.2 現行コードから確認した出発点

|箇所|観測した事実|impl13で必要な差分|
|---|---|---|
|host_qualification.py:89–112, 1402–1410|recipe/evidence preflightがprobe rootとaggregate Sより先。U1〜U3、未定義faultを拒否|この順序を維持。部分実装でguard解除しない|
|host_probe.py:2672, 2818–2887|native snapshot、S Invocation/Cleanup v2の純粋producerが存在|呼出側の実測値・保存先・typed closureを接続|
|host_supervisor.py:3619–3628|fault側builderへbefore/after/socket/auxを空で渡す|faultで本当に対象なしの空集合と、通常対象を未観測の空集合を区別|
|host_supervisor.py:3708–3721|S cleanupをpublishするがfilesystem/socket/auxは空|全必要target/momentをS自身で観測し、Cから全参照を検証|
|host_evidence.py:713、LSP参照結果|C Invocation v2 builderはテストから呼ばれ、production callerを確認できない|通常／fault経路でcleanup後に1回だけ保存|
|host_evidence.py:81–171, 183–315|型・edge表はあるがproducer未実装flagやdeferred edgeが残る|flagを先に消さず、実配線とstrict traversalを完成|
|host_qualification.py:1451–1480|最後も不受入を返す。passedはFalse|完了契約が閉じるまでこの安全境界を維持|

これらは開始worktreeの観測であり、HEADだけの実装状態と混同しない。特にhost_supervisor.pyは開始前WIPとimpl12変更の混在である。

### 9.3 実装順序と終了条件

|順序|対象／変更|受入条件・狙う反例|
|---|---|---|
|P2-1|C/S native snapshot producerを各actorのFDへ配線。S beforeをP input前、S afterをstop後・C cleanup前に採取|actor/moment/sessionの一致。Cのbytes転記、未測定空配列、NULL ACL、未知xattr、親／peer欠落を拒否|
|P2-2|snapshot auxiliaryをraw保存し、metadata位置に結ぶ|directory全entry bytesのsort/unique、fileの非秘密内容≤256 bytes、size/hash/expected contentの一致。leaf1個欠落・別target差替え・unused leafを拒否|
|P2-3|C/S socket evidenceを全momentへ配線。U7非対応ならpartial失敗保存で止まる|C handleとS path観測の分離。close/D削除後の偽観測なし。get_acceptconn=42を成功化しない|
|P2-4|C/S全spawn auditを通常・fault・observerへ接続。irreversible invocation latchを用いる|attemptの前に記録。spawn_failed、直後exit、observer再試行も漏らさない。fault/seal後spawn=0。通常C sealは自身のobserver reap/drain後、aggregate終了待ちではない|
|P2-5|S cleanup保存→C検証→C Invocation v2 writerを通常／faultの実経路に接続|cleanup Hfileが単に存在するだけでなくinvocationと全leafへ結ぶ。faultはsession/scenario/driver必須、通常は規約どおりnull。重複writer拒否|
|P2-6|Invocation→Detail→suite-cleanup/aggregateのreferenceを結ぶ。ただしsuccess publicationは閉じる|全catalogの順序・各1件・typed traversal。逆参照／孤立leaf／hash種別混同／C/S差替え／不足recordで不受入。phase4 verifierへ渡せる完全graph|

S StopSnapshotは、実際にstopへ渡した同じmember配列を保存し、`Stop.snapshot_sha256 = Hobj([members])`（二重配列）を検証する。leaf自体のHfileと混同しない。groupだけGroupReady Hfile必須、他variantへ転用しない。

全stderr/rawは実際に取得したbytesへ結ぶ。空bytesを観測した場合と、分類不能で保存できない場合は別である。後者をemptyに置き換えてrequired referenceを成立させない。時刻順序のために`+1`等で実測時刻を作らない。

### 9.4 cleanupからpublicationまでの一本の鎖

```text
C cleanup record
  → S独立cleanupの保存＋ready（既存markerをconsumeする前）
  → CがS cleanup Hfileと全leafを検証
  → C Invocation v2（invocationにつき1回）
  → C suite-cleanup（catalog全順序）
  → S最終Detail／bundle／candidate receipt
  → C照合
  → 既存cancel(controller_shutdown) → blocked／exit 0／全drain
  → C Completion v2
  → 独立export verifier
  → public success
```

途中のcandidate receiptは成功公開ではない。今は鎖が閉じていないので成功receipt/Completionを発行しない。S cleanup HfileはInvocationの`supervisor_cleanup_sha256`から到達し、そのcleanup参照は同じC cleanup Hfileへ戻る。Detailのauxiliaryには対応Invocation Hfileをちょうど1個入れる。Invocation以下からDetail/bundle/receiptへの逆edgeは作らない。

各snapshotはMetadataRecord v2→actor/moment一致NativeMetadataRecordへ、auxiliary listは対応DirectoryEntriesEvidence/SnapshotContentEvidence→実rawへ結ぶ。Stopは専用leaf、socketは固定recipe、sampleはobserver rawへ結ぶ。64hexを一般走査して参照と推定しない。正当な共通raw blobのdedupと、slotの重複・cross-bindingを区別する。

### 9.5 impl13の対象テストと受入証拠

以下は**次ランの検証計画**で、本ランでは実行していない。既存fileに対応する挙動・callerを狙い、全suiteの1651件を毎回再実行する指示ではない。

|変更対象|対象テスト|必須case|
|---|---|---|
|native/aux/Stop/socket純粋producer|`tests/test_host_probe.py`, `tests/test_host_evidence_producers.py`|C/S別FD、NULL+ENOENT、未知xattr、directory raw、256 bytes境界、Stop二重配列、error 42 raw|
|typed edges/Invocation/Cleanup|`tests/test_host_evidence.py`, `tests/test_host_evidence_producers.py`|missing leaf、余剰型/field、bool/null、Hobj/Hfile違い、actor/moment/fixture mismatch、cycle、孤立cleanup|
|通常C/S配線|`tests/test_host_boundary.py`, `tests/test_host_supervisor_ipc.py`|input前／stop後の採取、all-spawn audit、close後FD再利用、cleanup保存順、失敗後spawn 0|
|fault/aggregate入口|`tests/test_host_qualification.py`, `tests/test_host_operation_issuance.py`|全catalog preflightがroot/S/Pより前、未定義leader_exit/pipe_hold拒否、C seal順、成功receipt/Completion未発行|

未追跡issuance testとWIP testは所有者の現物として保全する。impl13で変更が必要なら開始差分と担当範囲を区別し、既存assertionの弱化・合成成功化をしない。追加edge caseテストは次実装の変更に対応するものだけ。

受入は(1)各producerの実配線が存在、(2)各callerテストと上表の反例が最終編集後に合格、(3)unknown全入口でspawn 0、(4)native証明ではない旨の明記、を満たした範囲に限る。syntheticテストでU1〜U7またはnative qualificationを解除しない。phase2の完了判定には通常／fault双方と全referenceの実配線が必要で、builder単体合格では不十分。

## 10. phase3〜6と4段階判定

### 10.1 後続phaseへの接続

A6 §9.1の実装表はphase1〜5である。ここではI12の後続native qualificationを**phase6**と呼び、A6に既にphase6の成功定義があったかのようには扱わない。

|phase|着手／受入条件|
|---|---|
|phase3 fixed helper / 3 trial / group closure|A6のfixed helperだけを使用。clear/inet4/inet6の3 trial、各2 live sample、helper/raw/stop/auditを全参照化。groupは同時leader-child-grandchildのC/S独立確認とGroupReady後のrunning clearが必要。U7がTCPにも影響する場合はcontrol自体がBLOCKED。required invocationの代替にしない|
|phase4 Invocation→Detail→aggregate / 独立export / publication guard|P2-6のgraphを全catalogから再導出し、型・bytes上限・重複・binding・rawまで独立export verifierが検証。aggregate shutdown/exit/drain前のCompletionと成功公開を拒否。非nativeの構造検証に止まる場合はその旨を明記|
|phase5 writer/source/wheel実entry / 全入口review|writerがpin/trust manifest/approvalを自動採用しない。CLI、内部関数、手製request、source/wheelそれぞれの実入口でowner-fixed locator/issued object/閉じたgateを確認。別entryだけ通る実装不可。native実行物を変更したら以前のevidenceを流用しない|
|phase6 native qualification|U1〜U7、phase2〜5、選択済み実物A0/X0＋positive controls、exact candidate/profile/runtime、独立observerが全て成立したmodeだけ実行。provider dispatch/live/authは行わない。失敗・未知・cleanup未確認で停止し、弱いprofileへfallbackしない|

### 10.2 四つの独立gate

|判定|現在|解除条件|
|---|---|---|
|コード受入（impl11/12を含む段2全体）|BLOCKED。閉じた一部のunit合格は記録可能|phase2〜5の実装・全caller/edge case検証・実entry review・full reference closure。未定義recipeを実装済みとしない。部分slice受入と段2全体受入を別記|
|mode qualification|BLOCKED|当該modeの全fixed invocation＋observer control、実物baseline/positive、独立C/S、全raw/export、cleanup/shutdownまで成立。providerとcheckを別々に判定|
|deployment採用|BLOCKED|選択済みowner registration、独立review済みpin/trust manifest/approval、同一candidateの必要mode qualification、source/wheel実entry整合。qualification成功から自動採用しない|
|live・段1受入・Step 5・release|未実施／BLOCKED|それぞれの既存承認・実走evidence・受入条件を別途満たす。本追補／offline test／採用だけでは解除しない|

本ランではpin/trust manifest/approval、実走authorizationを作成・採用しない。全gateの自動解除はない。

## 11. 次ランへの差分・推奨・所有者決定事項

### 11.1 推奨する次ラン

**impl13 Luna/high: §9のG-structureに限定したphase2実装を推奨する。** 所有者の包括委任で未定義値を埋めず、preflight拒否とpublication guardを保つ。実装順はP2-1→P2-2→P2-3→P2-4→P2-5→P2-6。新しいAPI recipe、U4同期経路、absence、owner defaultを選ぶ作業は含めない。本ランからimpl13は発射しない（依頼範囲は設計文書1件）。

全catalogを起動できる完成品を次ランの受入条件にする場合は、impl13へ進まず停止し、以下のowner入力と技術設計を先に閉じる必要がある。実装を進められることと、資格試験を開始できることは異なる。

### 11.2 ownerが選ぶ事項（各々独立）

1. **専用private layoutの実在候補:** 資格情報を含まないrootと必要TMP/work/control/repository/escrowの実path。まず候補rootを1件指定すれば、readonly適格性検査の範囲を決められる。適格性は指定だけで成立しない。
2. **trusted launcher/controllerとconfig/trust/work/approval配置:** どの実体と場所を信頼境界にするか。digest/identity取得は技術担当が行うが、選ばれた対象への独立reviewと登録を観測で代行しない。
3. **qualification対象candidateの固定:** source/wheel、runtime/profileのどの組を採用準備の対象にするか。現在のWIP混在を暗黙に候補commitへ取り込まない。
4. **absence契約を変えるかどうか（必要になった場合のみ）:** 本追補では未決／BLOCKED。現行A3を維持する選択と、新契約の別承認を分ける。包括委任から承認済みと推定しない。

ownerに決めさせない技術課題は、U1のalias作用matrix＋専用証拠型と上限内closure、U2の候補固有startup/import/loader、U3のAPI固有resultとnegative target根拠、U4の同期方式とexpected code、U5のACL/mount/firmlink decoder、U7の代替API同値性である。これらは仕様・OS研究の責任であり、根拠が足りなければ追加設計へ戻す。

### 11.3 依頼1〜10との対応

|依頼|本追補の対応箇所|
|---|---|
|1 U1/U2/U3 closed recipe・研究手順|§1〜§4|
|2 U4同期・FD・failure・cleanup|§5|
|3 U5 OS/owner境界|§6|
|4 U6実物/positive/absence|§7|
|5 U7 OS根拠と代替|§8、§12.3|
|6 phase2再開順・受入・テスト|§9|
|7 phase3〜6と4gate|§10|
|8 既存契約と適用順|§0〜§1、§10|
|9 次ランとowner事項|§11.1〜§11.2|
|10 本ラン報告|§12|

## 12. 本ラン報告

### 12.1 実施と未実施

実施: 開始HEAD/hash照合、I12・S2・A1〜A6全文読取り、canonical archive INDEX/README/STATUS/DECISIONS確認、関係code/typed edge/LSP参照確認、readonly scout 2件、Apple公式man／公開XNU／ローカルSDKの読取り、本追補の新規作成。

archiveには今回の対応先SPEC.md/TODO.mdが存在せず、読めるREADME/STATUS/DECISIONSを参照した。archiveの旧状態とI12の局所実装を混同しない。**既存文書とarchiveは変更していない。** 本依頼の新規1文書制約を優先し、archive同期は未実施。新しい採用状態をarchiveへ書いた事実はない。

未実施: コード変更、テスト追加・pytest再実行、native probe、native positive control、mode qualification、pin/trust manifest/approvalの作成・採用、実走authorization、provider dispatch、`replay --execute`／`--host-auth`、認証情報の参照・転送、課金・契約、保存リセット権消費、push、公開・個人情報開示、原本上書き、データ削除、absence観測契約の変更。Gitのcheckout/reset/cleanは使っていない。

I12の721 passed／全1651 passed（174.05秒、Python 3.14.6、Retryloom 0.1.0、pytest 8.4.2）は**過去報告の引用**で、本ランの検証ではない。先行3失敗IDの記録もI12を原本とする。native/live/provider-backed validationを本ランで得たとは主張しない。

### 12.2 開始照合と保全基準

開始HEADは`0e1758206777405e37da7e5c5e3ddeee63f15d38`で一致した。

|対象|指定／開始SHA-256|
|---|---|
|BOUNDARY_STAGE2_IMPL12_REPORT_20261208.md|`f7dcdd23708df0e010ae1dbce985904bdbe786f5976485886cb4c2f3f422217f`|
|BOUNDARY_STAGE2_DESIGN_ADDENDUM6_20261208.md（未追跡）|`74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286`|
|src/retryloom/replay/host_supervisor.py（混在WIP）|`6eb2451707d6f9f4e97e5e8e13ab2f0bca55092da6ea42292bed8d243129019e`|
|tests/test_host_evidence.py（WIP）|`a02190034822acb9077924b8cf3de8d14be071e4b215f2880a207ce5ab23ef73`|
|tests/test_host_supervisor_ipc.py（WIP）|`1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`|
|tests/test_host_operation_issuance.py（未追跡）|`199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`|

追加のfilesystem根拠（各pathのSHA-256）:

|文書略号／path|SHA-256|
|---|---|
|S2（§0のpath）|`d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720`|
|A1（§0のpath）|`210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547`|
|A2（§0のpath）|`bd1d6012f8ebea44abf0005954dc3d353b63bd969fb7bea167431fe0d4adc9bc`|
|A3（§0のpath）|`c8a4e2724afb63af13a6c83fd22dce3fcff9dfcc0c3b3b4c80d2e47fc2723144`|
|A4（§0のpath）|`8453f15953f9a2f64d2fae0d569c83d1a66e11be9a5f3b73234893c925e04e37`|
|A5（§0のpath）|`760b7524696d3791cac098d52949a77f80a5a1dfa6eda8d3057256efb212d8db`|
|src/retryloom/replay/host_probe.py|`37eca0a4e00012f12738f537bc9205fb91e6a01d2a2daaa5b98f072a6a57d85a`|
|src/retryloom/replay/host_boundary.py|`19fc144e56d607cd159fc4ff010e80c289c6165de30cbe6fe8074dc8c3972894`|
|src/retryloom/replay/host_qualification.py|`4a817f66dbc3d62ec5a516a7c0cb7600c3c410287b1beb7a316a0b89a8e9adc0`|
|src/retryloom/replay/host_evidence.py|`7c915f3ce988d7637b19e9b208837f129891733f0b061d66803e34c5c9389b3b`|
|src/retryloom/replay/host_policy.py|`96e8ba7d00efe5e7a0910494a0970afd807b6dcb22a60281cec54ef631745090`|

開始時のtracked未コミット差分3件、未追跡issuance test、A4〜A6、その他の未追跡・.bak/.origは保全対象である。由来の異なる変更を本ランへ帰属させず、移動・削除・commit収録していない。SHA-256再照合で、指定6件を含む既存12文書/WIPとsrc/tests内117 Python fileが読取り開始時の指紋と全件一致した。rootエントリの追加は本追補1件だけ、欠落は0件だった。これ以外の未追跡・.bak/.origについて全内容hashを採取したとは主張しない。

### 12.3 OS根拠の出典

公式文書（古いarchiveであり、現hostに対する実測とは別）:

- Apple [getsockopt(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getsockopt.2.html): option level、ENOPROTOOPT、SO_TYPE/SO_ERRORの説明。
- Apple [accept(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/accept.2.html): nonblocking空queueのEWOULDBLOCK、acceptによるdequeueと新FD。

Apple公開source（閲覧branchはmain。稼働kernel対応tagは未確認）:

- [xnu/bsd/kern/uipc_socket.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/uipc_socket.c): 閲覧時5818付近のsogetoptlock、SOL_SOCKET switch、6261付近のdefault ENOPROTOOPT。ファイル内SO_ACCEPTCONN参照は内部状態操作で、取得caseを確認できなかった。
- [xnu/bsd/kern/uipc_usrreq.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/uipc_usrreq.c): uipc_ctloutputはLOCAL_PEER等のprotocol-level操作。SOL_SOCKETに対するgetsockoptの同義APIではない。
- [xnu/bsd/kern/kpi_socket.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kpi_socket.c): kernel KPIのaccept側so_options検査。userspace ABIの証明には用いない。

ローカルSDKのbase pathは`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/`（xcrunで取得したSDKに対応）。下記はbaseからの相対pathと実file hash。headerを読んだ事実を、そのABIでnative呼出を実行した事実へ拡張しない。

|path|読取根拠|SHA-256|
|---|---|---|
|sys/acl.h|ACL permissions、flags、getter/entry API|`9511f84f0abe1e108e10979900d4fea8567534aef78f0984f7050c49f6c29ff7`|
|sys/errno.h|ENOPROTOOPT=42|`109ace10e79b9467dee3b8c7890f1d5bea1102d982c521922e9d372ab9863c97`|
|sys/socket.h|SO_ACCEPTCONN/SOL_SOCKET|`3339ce661e7a5cb83147f1d9f850e64da8f486d5851293022400da987073e1d6`|
|sys/mount.h|statfs field／fstatfs宣言|`45872741bb916b92bddd2e562d2047b552af1f68269081a0aeb58a3e5a2b8a51`|
|sys/attr.h|ATTR_VOL_UUID等の定義|`683f9671f37898c1d381fed80b0d7bf0313887aa9b3fa98b3a39ba9b3b333b88`|
|sys/proc_info.h|socket_fdinfo／soi_options／flavor|`e427fa96b348537b21552b9de71e01039410bcad2cedee5584c5e5fddafd70fc`|
|libproc.h|proc_pidfdinfo宣言、private interfaceの注意|`246d87709fc6b9157ce5cf3c475656ac48e0e1ae8bbdc46cf45acd34294448cd`|

Xも調査候補に含めたが、本件の根拠に採用できる一次投稿は得ていない。Xのsnippetや未確認投稿をOS契約の根拠にしていない。外部検索の不適合な返却形式はtool issueとして報告し、結論には公式原文だけを用いた。

### 12.4 commitと最終状態

**文書commitは行わない。** 任意の文書commitより、既存WIP／未追跡文書をindexへ取り込まないことを優先し、本追補だけを新規未追跡成果物として渡す。依頼の「commit IDまたはcommitしなかった理由」はこの記録で満たす。pushも行わない。

検証: SHA-256保全照合 → 指定6件を含む既存12文書/WIP・src/tests内117 Python fileは全件一致。root追加は本追補だけ、欠落0。コードテスト／native資格試験は未実施。

独立read-onlyレビューで、runtimeの必須6 Toolが全集合ではない点と、IPCに独立したsysctls集合が必要な点を指摘された。現行host_policy.pyの包含条件・両集合を照合し、§3.2／§4.1を修正した。§5.1のFD分担も現P literalと対照し、未閉包の同期／FailureCodeとは分離して固定した。レビューに伴うコード・既存文書の編集はない。要求1〜10の対応は§11.3、根拠待ちと所有者待ちは各節および§11.2に残している。

ready=false、production gate閉鎖、QualificationOutcome.passed=false。成功receipt／Completion未発行。4段階判定は§10.2のまま。次ランは§11.1の限定impl13を推奨し、全catalog／native qualificationの再開は承認したことにしない。
