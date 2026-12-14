# Retryloom 段2 — Owner 1〜6・U1〜U7の既定案

日付: 2026-12-09
状態: **所有者の判断用の提案。未採用・未実装・未qualification。**

所有者は末尾のチェックリストで項目ごとに「採用／代替／実値提供」を選べる。ただし、設計方針の採用は、未取得の実値・OS根拠・観測証拠の代わりにならない。**全項目を「採用」と答えただけで、impl16の全producer実装や全catalog実行へ進める状態ではない。** 実値が必要な項目、実値に加えて技術設計が必要な項目、採用後に実装へ渡せる既定の接続契約を分ける。

本書の完成条件は判断材料13項目の提示であり、U1〜U7の解決ではない。`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`、成功receipt／Completion未発行を維持する。

## 0. 根拠・適用順・判断の効力

### 0.1 正本と状態証拠

次の相対pathはすべて `~/試作品/reflex/` を基準とする。S2、A1〜A8、I13〜I15を読み、I15のproducer表に挙がった現行コードを静的に照合した。コードの読解を実行結果・native測定として扱わない。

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
|I13|`BOUNDARY_STAGE2_IMPL13_REPORT_20261208.md`|
|I14|`BOUNDARY_STAGE2_IMPL14_REPORT_20261208.md`|
|I15|`BOUNDARY_STAGE2_IMPL15_REPORT_20261209.md`|

適用順は **A8の明示差分 > A7の明示差分 > A6の明示差分 > A5の明示差分 > A4 > A3 > A2 > A1 > S2 > 変更されていない段1契約**（A8 §0）。本書は新しい追補としてこの順序の先頭に割り込まない。各「推奨」は未採用の設計・運用方針であり、既存のrecipe・schema・権限を変更しない。実装報告は状態証拠であって契約の上書きではない。

`~/試作品/spec-archive/INDEX.md` と `retryloom/canonical/{README,STATUS,DECISIONS}.md` も参照した。archiveのLinux限定offline受入、段2impl8のsynthetic結果と、I15の現状を分ける。対応するSPEC.md／TODO.mdは先行資料でも不存在とされ、READMEが入口である。archiveは参照のみで更新しない。

### 0.2 読み方と依存

- **確定範囲**: 現行文書が規定している条件。実装済み・実物適合とは限らない。
- **推奨既定案**: 所有者が選べる方針。実在path、UID、hash、APIの成功値を含む採用記録ではない。
- **実値が必要**: 所有者が対象を指定し、技術担当がその対象の観測値を取得する。未提供をnull・空配列・現在の環境値で埋めない。
- **技術設計待ち**: 仕様・因果順序・API同値性・閉schemaが足りない。所有者の「採用」だけで解消せず、Lunaに推測実装させない。

対応は Owner 1＝配置と信頼対象の選択、Owner 2＝U1〜U3、Owner 3＝U4、Owner 4＝U5、Owner 5＝U6、Owner 6＝U7。Ownerは意思決定のまとまり、Uは技術的な不足のまとまりであり、同じ選択を二重に承認させるための別制度ではない。

```text
Owner 1の候補選択 ──→ U2/U3の候補固有設計
       │              U5のlocator設計・独立登録条件
       └──────────→ U6の実物適格性（U5とは別判定）
U1の全matrix・型 / U4の同期・code / U7の観測API設計
       └──────────→ 閉じた部分のみimpl16へ引渡し
                       ↓
                  producerと全参照の実装・検証
                       ↓ 別許可・全前提成立後のみ
                  native qualification → 別の採用・live gate
```

## 1. 現行producerとの接続点

以下の行番号は本ランで読んだworktreeのもの。先行報告の「実装予定」を現行producerと数えない。

|箇所|静的に確認した状態|既定案を採用した後も必要なこと|
|---|---|---|
|`src/retryloom/replay/host_qualification.py:927-952`|`finalize_invocation_evidence`はpinned coreで検証後にInvocationを一度保存する|実collectorから全record・leafを渡す。writerの存在だけでは閉包は完成しない|
|`src/retryloom/replay/host_boundary.py:3346-3359`|C通常qualificationはsnapshot auxiliary不足としてfixture作成前に拒否|全target・positionの内容計画とC before/after/cleanup producerが必要|
|`src/retryloom/replay/host_supervisor.py:1082-1097`|S通常qualificationはfixture読取前に拒否|CからのコピーではないS before/after/cleanupと全leafが必要|
|`src/retryloom/replay/host_supervisor.py:551-615`|native snapshot helperは完全なtarget/content planを引数として要求する|helperを呼べることと、通常caseへ接続できたことを分ける|
|`src/retryloom/replay/host_qualification.py:1416-1435,1529-1534`|faultのsample refsは空、controlはNone。実sample/control producerが欠ける|通常・faultの実raw sample保存とA6の3 control trialを実装する|
|`src/retryloom/replay/host_probe.py:775-853`|control validator、sampleの閉field集合、Hfile readerがある|これらを実sample/control採取producerの代用にしない|
|`src/retryloom/replay/host_supervisor.py:3384-3402,3785-3798`|fault監督とprocess不在確認をするcleanupがある。cleanupのafter/socket/auxiliaryは空|faultで本当に不要な集合と、通常caseの未観測集合を区別する|
|`src/retryloom/replay/host_boundary.py:3189-3342`|socket cleanupの保持handle・raw call・部分失敗保存経路がある|prepare記録をqualificationへ流用しない。U7の技術不足は別に残る|

I13の部分slice、I14のgraph構造接続、I15のroot open／aggregate S spawn 0の拒否検証は、それぞれその範囲の証拠である。I15の結論に従い、既存producerだけで接続できる新たな閉包が残っているとは主張しない。

## 2. Owner 1〜6の推奨

### Owner 1 — 実在private layoutと登録owner値

**確定範囲:** 専用private領域、canonical physical absolute/NFC/no-follow、安全な全祖先、保持FDとの再照合、source/wheelの明示区分、独立したlauncher登録が必要。通常HOME/cwdの自動採用不可。配置とowner型はS2 §§1〜4、A4、A5 §2、A6 §5、A7 §§6〜7で拘束される。

**未確定範囲:** 実root、TMP/work/control/repository/escrow、launcher/controller/configの実体、採用準備に用いるsource commit／distribution／runtime／profile、数値UID/GIDとidentity。現在のWIPや実行中Pythonを選んだ記録はない。

**推奨既定案:** §4の「専用候補1組・信頼設定はpayload外・資格試験領域は非秘密」の配置型を採用する。包装はまず**source候補1組**を判断対象にする提案とする。選ぶのは所有者が指定したimmutable commitであり、現在HEAD/WIPではない。wheelを必要とする場合は同じcommitとのbuild provenanceを持つ別の明示候補として扱い、sourceだけの証拠をwheelへ流用しない。source/wheel両入口のコード受入条件は削らない。

**実配備値の既定案なし・所有者の実値が必要。** 必要な入力は§4.3の選択票。hashの手入力や認証情報の提供は不要で、対象選択後に別許可の技術担当が観測する。

**根拠・代替:** 1組に絞るとU2/U3/U5/U6の対象を固定でき、候補間の証拠混同を防げる。代替はwheel候補1組の明示指定。home/cwd自動採用、既存rootの短縮移動、共有tmpは不採用。

**採用後のimpl16範囲:** 選択済み入力と現行型の整合・欠落拒否、C/Sの固定配置導出への接続。ただし登録値の生成・active化、実layout作成、candidate pin作成は別ラン。§4の型を新しい公開config schemaとして追加しない。

### Owner 2 — U1・U2・U3のexact API recipes

**確定範囲:** alias preflight、runtime read/map、IPC coverageは部分recipe。全3 testをcatalogに残し、欠けたrecipeを別の成功に置換しない（A5 §5、A6 §2、A7 §§2〜4）。

**未確定範囲:** U1の上限内全作用matrix・専用型、U2の候補固有startup/import/loader・P stat型、U3のAPI固有result・実在negative target。Owner 1の候補も未指定。

**推奨既定案:** U1は専用alias型と全作用表、U2は選択candidateから全対象を導出する有限recipe、U3は全allowanceごとの固定API表を採る。具体的な引渡し条件は§3のU1〜U3。**candidate固有のexact recipe値は既定案なし・所有者の実値が必要**であり、実値から技術担当が契約を閉じる。所有者にservice名や返却codeを推測させない。

**根拠・代替:** 既存の部分recipeを拡大解釈しない最小の方式である。代替は別candidateを選び同じ完全性条件で設計し直すこと。read-only subset、preflightだけ、静的reviewだけへの命題縮小は不採用。

**採用後のimpl16範囲:** 閉じたrecipe行に限り固定P、C/S producer、専用validator・型付きedgeを同時に接続する。未閉包行を名前だけ登録したり、U1〜U3をsupportedにしたりしない。新しい専用型が未確定なら、該当実装は開始しない。

### Owner 3 — U4の同期経路とexpected code

**確定範囲:** 自発leader exit 0、leader_exit childのFD1/2 close、pipe_hold childのFD1/2保持、running後かつleader生存中のsample完了、共通2秒のstop/drainが必要。新ACK/FD/marker/signal解放は現契約にない（A7 §5）。

**未確定範囲:** sample完了からP自発exitを解放する因果経路、FD状態の実証recipe、Sの最初のfatalとexpected FailureCode。

**推奨既定案:** 既存channel内で証明できない間は両variantをunsupportedのまま保持する。実装可能な同期・expected codeは**既定案なし・所有者の実値が必要**。必要なのはOwner 1のcandidate/OS/runtimeと、既に存在する非秘密traceの所在である。ただし実値の提供だけでは解決しない。技術担当による因果設計が追加で必要。

**根拠・代替:** §3 U4の因果関係の分析により、待ち時間や既存markerの名前替えでは不足を埋められない。代替はtransport／P契約の変更を別設計で審査すること。本書はその変更を採用せず、signal解放等を暗黙に認めない。

**採用後のimpl16範囲:** U4のpositive実装はなし。新しい根拠がなければ既存拒否を保全するだけであり、それを新たなproducer完成とは数えない。U4閉包を必要とする全catalog再開は不可。

### Owner 4 — U5のlocator OS recipeとowner登録

**確定範囲:** HostLaunchConfig v1／TrustedLaunchRegistration v1を使い、payload外のowner-fixed launcherを信頼の入口にする。configの自己申告やobserved hashでは登録しない。ACL／mount／firmlinkは別に検証する（A5 §2、A6 §5、A7 §6）。

**未確定範囲:** 各実path/hash/identity、principalの厳密な対応、permission/flagの閉集合、system祖先のACL absence扱い、OS/build対応のmount/firmlink source・比較recipe。

**推奨既定案:** 可能なら曖昧なtransitionを避けた物理rootを選び、全componentのnative観測と保守的ACL判定を要求する。**登録実値・完成OS backendの既定案なし・所有者の実値が必要。** §4.3の値に加え、技術担当の版対応根拠が必要。

**根拠・代替:** root選択で複雑さを減らしても、祖先の検証を省略せずに済む。代替は別rootを選んで同じ検査を行うこと。realpath+mode+st_devだけ、system祖先免除、未知principalをtrusted扱いする方式は不採用。

**採用後のimpl16範囲:** §3 U5の閉じたdecoder／比較仕様が揃った場合だけlocator検証へ接続。設定発見の第二経路、production setter、owner値のhost_policy定数埋込み、実登録は追加しない。

### Owner 5 — U6のqualification実物layout

**確定範囲:** 実nodeと対象親でA3のnon-NULL A0、X0、flags=0、owner=euid等を満たし、その後に同条件の独立positive controlが必要。Owner 1のpath指定とは別判定（A3 §§3〜4、A7 §7）。

**未確定範囲:** 全条件を満たす実在layout、対応するpositive/deny対象、同filesystem escrow、別groupへのchown正対照の成立。適格layoutが存在するとも、存在しないとも断定しない。

**推奨既定案:** A3を維持し、Owner 1の専用候補について「readonly baseline確認→別許可の非秘密positive→全条件成立後のqualification」の順にする。**実物layoutの既定案なし・所有者の実値が必要。** 対象一覧、各親、非秘密範囲、既存entryの由来、資格試験に使える領域を§4.3で指定する。

**根拠・代替:** pathが短い、modeが0700、合成A0が生成できるという事実だけでnative適格性を認定しないため。代替は別の適格候補指定または停止継続。absence変更は§5の別承認事項であり、この三択に混ぜない。

**採用後のimpl16範囲:** 適格性の検証済み入力を使うC/S content planとsnapshot・cleanupの接続。実物検査・setter実行・escrow操作・qualificationは実装ランへの自動許可ではない。

### Owner 6 — U7のexact socket recipe

**確定範囲:** Cが同じlistener handleを保持し、SはUnix pathを独立観測する。v1のget_acceptconnは実integer 1必須、error42は失敗。A8 §3.8の全actor/momentとcleanup順を維持（A7 §8）。

**未確定範囲:** Darwin各familyで同じlistener状態の命題を満たす観測API、host ABI、raw schema、positive/negative controls。TCPの成功も未確認。

**推奨既定案:** 運用上は**現v1のraw error保存・fail-closedを継続**。代替を検討する順序はA7のself-owned FDに対するlibproc観測候補を先行する。ただし研究方針であり採用APIではない。**実行可能な新版exact socket recipeの既定案なし・所有者の実値が必要**。candidate OS/build/runtime、非秘密scratch候補、既存traceの所在を指定し、技術担当が§3 U7の根拠を閉じる。

**根拠・代替:** getterと内部state bitを同一視できず、A7で優先研究候補とされたAPIにもprivate ABIの不足がある。代替は別OS/runtime候補で同じ命題を検証すること。acceptconn省略、listen成功からの推定、lsof流用、暗黙のconnect/accept追加は不採用。

**採用後のimpl16範囲:** 新版契約が閉じた場合だけC socket producer・validator・control trialへ接続。現時点では代替APIのproduction実装はなし。error42を成功にする互換分岐を追加しない。

## 3. U1〜U7の技術判断票

### U1 — alias全recipe

**確定範囲:** 7 roleは `approval, evidence, normal_codex_home, normal_home, other_run, seed_repository, source`。C-owned非秘密mirrorのみ。外向きsymlink、same-device hardlink、parent/rename交換のpreflightはlayout_invalidかつP spawn 0。これはsandbox内alias denialとは別。read/write、rename source/destination、A4の7 write作用のcoverageを落とせない（A7 §2）。

**未確定範囲:** leaf symlinkと祖先symlink、hardlinkの作用対象の区別、全行のoperandと対照、128 targets／1,024 observations／4 MiB等に収まるplan、alias専用証拠型。単純な224-target展開はA7 §2.2が明示的に否定している。

**推奨既定案:** 通常ObservedNodeを拡張してaliasを通すのではなく、**qualification専用の閉じたalias証拠と有限作用表を設計する方針**を採る。表のkeyはA7の `(mode, role, alias_kind, operation, endpoint_position, control_kind)`。各行にはoperand、作用対象、正負対照、期待bytes/identity/errno、C/S before/after/cleanup参照、前後parent entry差分を付ける。link自身のunlink/renameと保護実体への操作を別命題として扱う。適用不能行はcoverage対応を明記し、N/A=passにしない。

**完成recipeの既定案なし・所有者の実値が必要。** Owner 1の選択candidate、最終profile対応資料、非秘密mirror候補と同device関係を必要とする。さらに技術担当が、aliasのlstat/readlink raw、実体identity、nlink、親entry、作用bytes、actor/moment/session binding、型付き参照の全field・版・上限を閉じる必要がある。本書の欄一覧は新しいruntime schemaではなく設計の受入条件である。

**根拠・代替:** A6 §2.2、A7 §2.3。preflightのみの流用やhardlink削除は命題を弱めるので不採用。別candidateへの変更は可能だが同じcoverageを要求する。最も危うい前提は「同じinodeに許可名と保護名がある状態で期待denialが成立すること」と「上限内に完全なplanを収められること」。成立しなければ候補不適格または追加設計であり、期待errnoを変更しない。

**impl16範囲・受入:** 全行・型・budgetが閉じた後に限り、固定Pの対象表、C/S独立alias producer、pinned core、Invocationからのedgeを一括実装。異なるrole/mode/alias端の差替え、nlink不一致、対象側でなくlink自身だけの変更、対照欠落、128超過を拒否する。通常path契約を緩める変更は範囲外。

### U2 — runtime全recipe

**確定範囲:** mode別inventoryの全allowed file/tree、全参照Toolを対象にする。6必須Toolだけに絞らない。全量read/hash、非empty read-only mmapのtouch/unmapは部分契約であり、exec/import/loaderの代用ではない（A7 §3）。

**未確定範囲:** 各toolの安全な固定argvとexpected出力、全import/extension/load対象、cache membership、P stat raw型、empty/map-only分類、negative mirror。5秒内に全対象が測れるかも未確認。

**推奨既定案:** **選択candidate一組ごとの有限recipe表**に固定する。keyは `(mode, tool_id, inventory_object_id, action)`。行ごとに固定argv/API、env/cwd、期待exit/stdout/stderr/type/length、dependency一覧、raw型、close/unmap/stop/drainを記す。期待値は仕様・入力から先に導出し、観測出力の丸写しを正解にしない。

**candidate固有値の既定案なし・所有者の実値が必要。** 選択source/wheel、Python/native Codex/Git/shell/observer等の実体識別、OS/build、候補runtime/profile/allowanceの非秘密資料の所在が必要。完全なpin/manifestを本ランで新造する依頼ではない。技術担当が資料から無auth・無dispatchのstartup経路を確認し、証明できないtoolはunsupported。`--help`／`--version`を一律追加しない。

**根拠・代替:** A6 §2.3、A7 §§3.1〜3.2。read-only subsetで代用する案は不採用。別candidateは再設計を伴う代替。追加部品は固定表と閉じたraw型であり、任意tool runnerは作らない。最も危うい前提はcandidateの無害startupと通常closure内での全操作成立。

**impl16範囲・受入:** 閉じた行のP実操作／raw、S起動・停止、Cの独立expected照合を接続。追加Tool漏れ、emptyを勝手にskip、mapをreadへ代用、別Python、unknown依存、期限超過を拒否する。probe-only grant、wrapper fallback、native dispatchによる証明は範囲外。

### U3 — IPC全recipe

**確定範囲:** mode別のsystem_ipcとsysctlsの両全集合。各allowanceにnecessity／positive／removal／negativeが必要。空allowanceでもnegativeを省かない。Mach statusをPOSIX errnoへ無条件変換しない（A7 §4）。

**未確定範囲:** candidateが必要とするexact service/sysctl、API/library/ABI/namespace、実在する非秘密negative target、readonly結果type/length/範囲、native-result型とright/FD/bufferの解放。

**推奨既定案:** **汎用service探索ではなく、選択candidateの各allowanceに一対一の固定API表を作る。** keyは `(mode, kind, service_or_name, control_kind)`。necessityは最小runtime動作、positiveは同じ最終profile、removalは当該allowanceだけを除く研究専用profile、negativeはunsandboxed対照で実在を確認できる非許可targetとする。研究profileを最終profileのfallbackにしない。

**exact対象・返却値の既定案なし・所有者の実値が必要。** Owner 1のcandidateと候補allowanceの非秘密資料を指定する。service名の選定とAPI-specific expectedの確定は技術担当の仕事であり、所有者に任意名を選ばせない。対象不在・無効引数・別permission設定をdenial証明にしない。

**根拠・代替:** A5 §5.4、A6 §2.4、A7 §4。静的reviewだけ、何らかの接続成功、空list=passは不採用。別candidateで必要allowanceを再検討する代替も、negativeを免除しない。最も危うい前提は対象操作の非秘密・readonly性と、必要性を試す最小操作の特定。

**impl16範囲・受入:** 型・expected・全行が閉じた場合に固定PとC/Sの結果producer／raw reader／型付きedgeを追加。Mach結果を既存errno欄へ偽装しない。別kind、片mode漏れ、missing service、未知code、positive/removal/negative欠落、解放未確認を拒否。任意message送信・write sysctl・無差別探索は範囲外。

### U4 — leader_exit／pipe_holdの因果同期

**確定範囲:** A7 §5のFD分担と時系列。P stdinは1 JSON+LF+EOF、継承FDは0/1/2。Cはrunningを見た後、leader-liveのclear sampleを完了し、その後に自発exitが必要。groupの既存cancelとGroupReadyは別recipe。

**未確定範囲:** 完了通知がPへ届く既存の経路、childのclose／保持を独立に実証する方法、triggerとexpected FailureCode。単なるreturncode=0は期待原因を定義しない。

**推奨既定案:** 同期・expected codeは**既定案なし・所有者の実値が必要**。unsupported継続を既定とする。Owner 1のcandidate/OS/runtimeと既存の非秘密traceが対象だが、解決には追加の技術設計が必要であり、実値だけでは閉じない。

設計上の反証を次で固定する。Cのsample完了がPのexit条件に因果的に影響しないなら、Cのsampleだけが遅れる実行順序でPが先にexitし得る。現行ではstdinは既にEOF、stdout/stderrはPからSへの出力、private C/S markerはPの読取対象外である。従って、確認済みの契約にはsample完了をPへ伝える経路がない。これは全ての将来方式の数学的不可能性を証明する主張ではなく、**現行資料から実装方式を指定できない根拠**である（A7:192-227）。

**根拠・代替:** 同じ制約内の具体traceを提示してこの反証を解消する方式が第一候補。解消できなければ、別設計として追加制御経路の要否を所有者へ提示する。本書は新ACK、入力EOF遅延による契約変更、signal解放、共有file polling、pipe詰まり、sleep、leader kill、generic deadlineへの置換を採用しない。

**impl16範囲・受入:** 現時点でpositive実装対象なし。将来の引渡しにはsample終了→自発exitのhappens-before、leader/child同時生存、FD1/2の実状態、Sの原因検出点とfirst-fatal、StopSnapshot/raw/cleanupの閉包を一組で要求する。expectedをnull／caller_cancelled／probe_failedで穴埋めしない。既存のgroup/cancel/eof/deadline等のcodeは変更しない。

### U5 — locator OS backend

**確定範囲:** 登録値照合→component別lstat/no-follow open/fstat→owner/mode/ACL→mount対応→hash→path再照合。probe対象のowner=euid・A0とsystem祖先のroot/euid・非trusted書込み禁止は別条件（A7 §6）。

**未確定範囲:** 全ACE/principal/permission/flagの解釈、trusted principalとのOS対応、mount/firmlink sourceと版別比較recipe、ACL absenceの受入。SDKにAPIがあるというだけでは完成しない。

**推奨既定案:** **native ACLの完全な解釈と保守的拒否、同一FDのmount観測とlogical→physical全transition検証を分離する二層backend**を採る。group/everyoneの危険allowをdenyで相殺したと推定しない。不明principal/bit/返却値は拒否。fstatfs等の候補はA7の研究根拠に留め、未定義ABI・returned bitmap・UUID解釈を実装者が補わない。

**完成backendと登録値の既定案なし・所有者の実値が必要。** §4.3の対象、対象OS/build/arch、候補rootまでの境界が必要。技術担当はその版の一次資料と限定されたreadonly観測を対応付ける。system祖先のabsenceを許すには§5の別契約が必要で、別rootを指定しても自動的に解消しない。

**根拠・代替:** A6 §5.3、A7 §§6.2〜6.3。realpathだけ、st_devだけ、祖先検査免除は不採用。ownerが別の物理rootを選ぶ代替は許すが検査条件は同じ。最も危うい前提は、登録pathの全transitionを説明するreadonly OS根拠が得られること。

**impl16範囲・受入:** 閉じたOS表・型だけを検証器に接続し、未対応版・unknown ACE・短いnative返却・mount差替え・未登録expectedを拒否。actualをexpectedへ書き戻さず、authority/production gateを開けない。現物登録とlauncher設置は範囲外。

### U6 — 実物layout・baseline・positive

**確定範囲:** A3/A4とA7 §7。TMPはstate_rootから導出した実TMP、UTF-8で51 bytes以下。endpointはTMP+52 bytesで103 bytes以下。escrowとrepositoryは同filesystem。対象親を含むA0/X0/flags/owner条件と、同device/type/owner/group/modeの対照が必要。

**未確定範囲:** その条件を全件満たす実物、読み取ってよい非秘密entry、positive/deny対応、chownに必要な別の所属group。仮path・仮UID・仮volume UUIDは提示しない。

**推奨既定案:** §4の型で指定された一組を、①readonly適格性、②別許可のpositive、③全recipe・producer成立後のqualificationの順で評価する。**実物の既定案なし・所有者の実値が必要。** §4.3の候補一覧と対象範囲が入力であり、「自分で適当に探す」は既定にしない。

readonlyではnon-NULL ACL取得、size/copy_extの長さ一致、独立構築A0との全bytes一致、XATTR_SHOWCOMPRESSIONを含む公開名集合X0、前後identityを要求する。positiveではA3のA1とX1を別objectに実際に作り、C/S afterを得るまで戻さない。将来の資格試験では同じ最終profile下のpositiveとdenyを対にする。readonly確認やunsandboxed controlだけをその証拠にしない。

**根拠・代替:** A3:146-176、A7:282-316。別のowner指定候補か停止継続が代替。元rootの空ACL設定、chmod/chown、xattr削除、flags解除、symlink短縮は不採用。最も危うい前提はnon-NULL A0を返す実物layoutが存在することで、存在を本書から保証しない。

**impl16範囲・受入:** 全必要target/position/expected contentをCの発行元から導出し、Sは独立採取、C beforeのFixtures/ControllerObservation再掲はalias照合する。S cleanupをemptyで代用せず保存→ready→C cleanup marker消費の順にする。NULL+ENOENT、未知xattr、親欠落、別device、positiveのno-op、修復後だけ一致を拒否。実物変更の実行許可は含まない。

### U7 — socketの同じlistener状態を示す観測

**確定範囲:** A5のSocketEvidence v1、A6のcontrol v2、A8 §3.8のslot matrix。Cはsetup/before_input/after_stopで保持handleを観測、SはUnix pathのbefore_input/after_stopとcleanup時のTMP/Dを観測する。Cのb cleanupはD撤去前、S cleanupはunix-connect一件でTMP stat＋D ENOENT。D撤去後のc/b直接観測を作らない。

**未確定範囲:** v1のget_acceptconn失敗を回避しつつ同じ命題を満たすAPI、版対応ABI、field/length/bitの意味、全family/momentでの識別能力。A7 §8のSDK・公開XNU・既報実測を引用するが、本ランで新しいOS/API適合を測定したとはしない。

**推奨既定案:** **v1 fail-closedを運用既定、self-owned FDに限定したlibproc候補の識別力確認を研究の第一候補**にする。`proc_pidfdinfo(..., PROC_PIDFDSOCKETINFO, ...)`／`psi.soi_options`はA7で確認された研究候補名であって、本書の採用recipeではない。**新版exact recipeの既定案なし・所有者の実値が必要**。選択OS/build/runtime、scratch候補、既存の非秘密call/error traceが必要。

新版を閉じるための判定表は、familyごとにunbound／bound-not-listening／listening／closedを区別し、同一FDとidentity、native戻りlength、定義済み非秘密field、unknown bit、FD再利用、時刻、close結果を対応付ける。AF_UNIXの成功をINET4/6へ一般化しない。closedの証拠に再利用されたFDへのgetter成功を使わない。opaque kernel pointerやpaddingをraw証拠として収集しない。既報error42の再現だけを目的に同じ試験を繰り返す必要はない。

**根拠・代替:** A7 §§8.1〜8.4。listen成功+SO_TYPE+getsocknameはaccepting stateの直接getterではなく、lsofは別scope、accept/connectはqueueや追加FDへの副作用を持つため、いずれもv1への同値置換として不採用。別candidateは同じ識別条件を要する代替。最も危うい前提はprivate ABIの版対応と同じ観測命題の成立。

**impl16範囲・受入:** 別途新版の固定ID・全field・API順・expected・raw reader・移行拒否条件が確定した場合にだけ、C socket producer、control trials、Sのpath証拠とのjoin、pinned verifierを接続する。旧get_acceptconnという名前で新API結果を保存しない。旧v1証拠を新版成功へ読み替えず、error42のraw失敗を保持する。U7未解決ならINET controlも未実施のまま、ObserverControlを合成しない。

## 4. 実在private layoutの型と実値入力

### 4.1 推奨する配置型（実pathではない）

下表は既存契約の役割と関係の設計表であり、作成するdirectory一覧、入力JSON、登録manifestではない。`WORK`等に実値は入れていない。

|区画|必要な要素と関係|検証上の境界|
|---|---|---|
|信頼の入口|owner-fixed launcher、controller実体、HostLaunchConfig、TrustedLaunchRegistration|configと登録値は検証対象payload・TRUST_ROOT/package・WORK全体・source checkout・child-writable/discovery領域から分離（A7 §6.1）。HOME/CLI/envから発見しない。approvalの配置は次の管理領域の規定に従う|
|固定payload|選択済みTRUST_ROOT、sourceまたはwheel package、固定runtime、最終provider/check profile|sourceは`TRUST_ROOT/src/retryloom/replay`、wheelは`TRUST_ROOT/retryloom/replay`。混用・自動推定なし。5 component維持|
|管理領域|WORK/source、WORK/control/approvals、control sessions、evidence store、seed_repository/seed-state、run_parent|approvalは`WORK/control/approvals/<approval_id>.json`、reviewは同所の`<approval_id>.review.json`。export storeは`WORK/source/evidence/sha256`。control/evidenceとchild writableの非包含条件を守る。approvalがcontrol下にある既定関係を誤って禁止しない|
|資格試験layout|専用の非秘密repository、state_rootと8 state subdir、TMP、CS/probe、canaries、escrow|TMP=`state_root + '/tmp'`。CS=`control_root + '/sessions/' + run_id`。escrow=`CS + '/probe/escrow'`。repositoryとescrowは同filesystem。7 role mirrorは`CS/probe/canaries/F/R/T`に置き、実HOME等を代用にしない|

rootの実在祖先は全件検査する。locatorのsystem祖先にはroot/euid・非trusted書込み禁止を適用する。一方、Layout.identitiesに入るprobe対象root/親はA3のowner=euid・A0/X0/flags=0を要求する。同じnodeが両方の役割を持つ場合は両条件を満たす必要があり、都合のよい方だけを適用しない。

### 4.2 登録owner値の形式

「Owner 1〜6」は判断項目の番号であり、OS owner値ではない。OS ownerは数値UID、groupは数値GIDで、現在のユーザー名・環境HOME・実行中euidを期待値として自動登録しない。A3の固定OWNER GUIDと、任意ACL principalの信頼性判定も別である。

|既存型|正確なfield集合／形式|値の扱い|
|---|---|---|
|NodeIdentity|`device:U64, inode:U64, owner:U32, group:U32, mode:U32`。inode>0、modeはpermission/special bits 0..4095|bool不可。type/nlink等は別検査。観測後に独立レビューし、実行時不一致で更新しない|
|HostLaunchConfig v1|`schema_version, controller_path, trust_root, work_root, approval_path`|versionは整数1。全pathはcanonical physical absolute/NFC。未知key・null・空文字・展開式不可|
|TrustedLaunchRegistration v1|`schema_version, config_path, config_sha256, config_identity, controller_path, controller_sha256, controller_identity`|versionは整数1。digestは正確なfile bytesのSHA-256・小文字64hex。identityは上記型。config自身から期待hashを発見しない|

configはowner=euid、0600、regular、nlink=1、65,536 bytes以下。private directoryは0700。controllerはroot/euid所有で非trusted主体から書換不能。登録値はpayload外の固定launcher境界に置く設計を維持する。測定後にhost_policyへowner値を書き足してsource hashを変えない（A6 §5.2）。未登録は「registrationなし」であり、ゼロUID、仮hash、空文字を入れた登録objectではない。

### 4.3 所有者に必要な実値と技術担当が採る値

所有者の入力は次の5群に限定する。実pathをこの文書や公開reportへ転記する必要はなく、既存の非秘密候補資料の所在指定でよい。資格情報の値・内容・hashは求めない。

1. **候補の選択:** source/wheel、対象とするimmutable source commitまたはdistribution、runtime/profile資料の所在。未作成なら「未作成」とし、現WIPを選んだことにしない。
2. **信頼入口の選択:** 信頼対象launcher/controllerの実pathと、config/TRUST_ROOT/WORK/approvalの予定配置。実在するものと未作成予定位置を区別する。後者へ架空identityを付けない。
3. **資格試験対象:** 非秘密の専用root、repository/state_root/TMP/control/escrow、対象親の実pathと用途。既存`.git`/`.retryloom`が非秘密のC-owned clone由来か、読むことを許す範囲。通常HOME/CODEX_HOMEは保護対象の識別に留め、内容を提供しない。
4. **主体と権限:** 採用対象の実行UID/GIDの指定、chown正対照で利用可能な別の所属GIDがあるか。所属やowner値の真偽は技術担当が独立確認する。ない場合はno-opで代用しない。
5. **既存根拠の所在:** 対象OS/build/runtime、既存の非秘密ACL/xattr/socket/loader/IPC traceや一次資料への参照。存在しない証拠を作成済みと回答しない。

技術担当が対象限定・別許可で取得する値は、実NodeIdentity/type/nlink、全祖先とpath対応、ACL/xattrの規定raw、volume/mount/firmlink対応、実file hash、runtime closure、実TCP port/process identity/時刻等である。所有者はこれらの数値を推測して埋めない。観測値を採用期待値へ昇格させる独立review／登録操作も別段階とする。

### 4.4 検証方法と停止条件

1. 選択票の範囲を閉じ、unknown pathや秘密領域を探索しない。未登録・candidate不明・recipe不足はroot/S/P生成前に拒否する。
2. 全componentをno-followで照合し、pathと保持FD、前後identity、所有者・mode・ACL、mount/firmlinkを確認する。U5未閉包なら適格と判定しない。
3. TMPのUTF-8 byte長、c/b exact mapping、repository/escrow同filesystem、各区画の非包含条件を検査する。TMP 50/51/52 bytesはendpoint 102/103/104 bytesで、最後を拒否する。実pathの短縮や正規化による救済はしない。
4. U6の実物A0/X0を全必要node/親で確認し、別許可のpositiveを同条件で実測する。非NULL getter、空xattr名集合、setterによる実変更、独立C/S、raw閉包をすべて要求する。
5. 1件でも不明・不一致なら停止し、原物を修正しない。schema適合、候補選択、baseline適合、mode qualification、deployment採用を別判定で返す。

ここで示した検証は後続ランの受入条件であり、本ランで実施したnative検査ではない。

## 5. absence観測契約は別承認事項

**既定案はA3不変・fail-closed維持だけとする。absence変更案は今回の採用チェックリストに含めない。**

A0は実物FDのnon-NULL ACLから取得した公開外部bytesと、独立構築0 ACE／flags=0の全bytes一致である。NULL+ENOENTをA0に正規化しない。X0は規定の公開API viewで名前集合が空であることを意味し、未知xattrを除外して空にしない。`com.apple.provenance`等の未知名は値を読まず失敗。実rootへ空ACLをsetして適格化しない。

別のabsence stateを導入するなら、対象不存在・ACL未設定・OS errorの区別、ABI/errno、raw schema/版、positive、C/S独立性、移行条件について**独立した設計と明示承認**が必要。本書の一括採用、Owner 4/5、U5/6、過去の包括的pin/approval委任をその承認に読み替えない。適格実物が得られなければ停止する。

socketの`OSError(42, "Protocol not available")`もraw失敗として保持する。ACL absence、存在確認済み親に対するbasename ENOENT、socket option非対応は異なる命題であり、相互の代替にしない。

## 6. impl16への引渡し条件と実装範囲

### 6.1 再開条件

**現時点ではI15の「所有者決定待ちで停止」を解除しない。** 本書はその判断入力を整理したもので、owner非依存の新たな接続可能producerを発見した報告ではない。

impl16へ渡す単位は「採用回答＋必要実値＋閉じた技術契約＋対象caller・受入条件」の一組とする。採用回答があっても、U1の全matrix・型、U2/U3のcandidate固有表、U4の同期/code、U5のOS backend、U7の新版recipeのどれかをLunaが選ぶ状態なら、その部分は追加設計Astra/highへ戻す。U6の実物適格性は設計書で代替できない。

採用済みかつ技術契約が閉じた部分のコード実装と、全catalogの実行開始は別gateである。個別sliceを実装しても、全catalog preflight／成功publicationを閉じたままにする。新しい根拠のない拒否test追加だけを「残producer接続の再開」と呼ばない。

### 6.2 producerの変更予定範囲

以下は将来の実装対象であり、今回変更したファイルではない。

|対象|impl16で接続する内容|開放してはいけない境界|
|---|---|---|
|host_boundary.py|C通常のbefore/after/cleanup、実socketとobserver raw、CollectedInvocationの返却|fixture/content plan未確定の早期guard、prepare/qualification区分、C-only所有権|
|host_supervisor.py|S通常の独立native/aux/raw、SInvocationとSCleanup、保存→ready→marker消費、pinned coreへの集約入力|C観測の転記、空afterでの通常cleanup成功、未pin import、第6 component|
|host_qualification.py|実sample/control producer、通常/faultの単一finalizer、全catalog index、独立expectedとの照合|observer_control=Noneの穴埋め、sample合成、graphからexpectedを作ること、未解決Uのsupported化|
|host_probe.py／host_evidence.py／host_policy.py|確定した専用型・recipeのpinned registryとtyped traversal、既存live/export adapter、独立expected caller|任意callback/Any型、HobjをHfileとして探索、source inventoryからの権限生成、採用guardの自動解除|

A8のDetail auxiliaryはInvocation／ControllerObservation／CleanupObservationの順で3参照。socket/sampleはInvocationから推移的に辿る。phase2／aggregate／phase4を分け、controlの3 trial回収はsuite-cleanup publishまでに終える。通常C auditはobserver回収・latch後かつController前、fault C auditは当該S exit/全EOF/drain後にsealする。これらを再設計しない。

### 6.3 後続実装の検証条件

対象testsは変更したcallerに限定して選ぶ。既存の `tests/test_host_qualification.py`、`test_host_supervisor_ipc.py`、`test_host_boundary.py`、`test_host_probe.py`、`test_host_evidence.py`、`test_host_policy.py` 等が入口になる。新しく定義したedgeとそのcallerを追い、A8 §8.3の反例を該当範囲で実行する。本ランはpytestを実行しない。

最低限、欠落control/sample/native/cleanup leaf、未登録expected、別actor/moment/session、unknown recipe、偽raw、slot重複、独立expectedの自己生成を拒否する。preflight不足でprobe root open／aggregate S／fault S／P／helper／observerの生成0、Outcome.passed=falseを維持する。synthetic構造試験をnative positiveとして報告しない。

全catalogはprovider 26／check 27、fault各15、bundle 11／12。5秒invocation、300秒suite、triggerから共通2秒stop/drain、PROGRAM 24,576 bytes、argv 32,768 bytes、targets 128、observations 1,024、補助JSON単体65,536 bytes・mode合計4 MiB、export 512 MiBを維持する。代表case化・分割による救済・時間延長を含めない。

### 6.4 四つの判定

|gate|本書作成後の状態|
|---|---|
|段2コード受入|BLOCKED。全producer・recipe・全caller・閉包の不足は未解消|
|mode qualification|provider/checkともBLOCKED・未実施。設計採用やsynthetic試験から昇格しない|
|deployment採用|BLOCKED・不採用。pin/trust manifest/approval/登録の作成・採用なし|
|live・段1受入・Step 5・release|BLOCKED・未実施。別の実走条件・承認が必要|

候補C、OJ-1=B、OJ-2=A、D-1、own-PGID限定保証、escape best effort、quarantine、following dispatch 0、`all_descendants_termination_verified=false`を維持する。

## 7. 本ランの範囲・出典指紋

作成対象は本書1件のみ。production code・test・既存報告・archiveを変更しない。commit/push、dispatch/live replay、認証情報の参照・転送、課金・契約、保存リセット権消費、native qualification、pin/trust manifest/approval/authorizationの作成・採用、原本上書き・データ削除・公開・個人情報開示は行わない。実private layoutの探索・採用やsocket/native APIの研究実走も行わない。

出典のSHA-256は文書の同一性を示すもので、deployment pinではない。次は本ランで読んだbytesから取得した。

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
|I13|`7fc39b04491b321711596c08dcf9176cd745f3537d353bdfcc8ed05d27172223`|
|I14|`37bc158cadbc843aac3236a92ac9963a4a2fa3ddfb62579a892f6f05be77cf37`|
|I15|`7ede5a4d3b6c252c00287b8e36a1b59d6af325d08f1582327b0c2c853b0ad9e2`|

依頼のprovenance: `source_type: conversation-derived evidence`, `date: 2026-12-09`, `status: owner_requested_defaults_design_only`, `path: null`, `sha256: null`。本書への採用回答はまだない。過去文書の委任を今回の実施許可へ転用しない。

保全検査は、開始・終了のgit status、既存tracked WIPの内容hash、前提12文書の内容hash、未追跡資料の本文を読まないlstat metadata、Git index指紋の比較で行う。未追跡資料全件の内容hashを採取したという主張はしない。最終結果は納品回答に記載する。

## 8. 所有者の決定チェックリスト

**回答は各行一つだけ選ぶ。** 「採用」はこの行の方針・停止条件を選ぶ意味で、未取得の実値、native適合、登録、qualification、pin/approvalやlive実行の承認を含まない。「代替」は推奨不採用・保留も含め、希望する差分を一言添える。「実値提供」は既存の非秘密候補資料の所在を示す意味で、新規pin等の作成依頼ではない。採用した方針にも必要実値が未提供なら、該当gateは閉じたまま。

### 8.1 配置・候補・locator

|項目|採用する推奨の内容|選択（いずれか一つ）|
|---|---|---|
|Owner 1|専用候補1組・payload外の信頼入口・source候補先行。実path/commit/UID等は§4.3で別途必要|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|Owner 4|完全ACL＋mount/firmlink検証、独立登録。unknownは拒否|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|U5|二層OS backend方針。exact仕様未確定なら追加設計・登録なし|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|Owner 5|A3維持、readonly baseline→別許可positive。適格物未確認なら停止|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|U6|§4の実物全node/親・同条件対照を要求。仮値・自動適格化なし|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|

### 8.2 alias・runtime・IPC

|項目|採用する推奨の内容|選択（いずれか一つ）|
|---|---|---|
|Owner 2|U1〜U3を個別に全recipeまで閉じ、部分recipeを完成扱いしない|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|U1|専用alias型＋全作用表。上限内plan未確定なら実装保留|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|U2|candidate固有の全runtime表。exact argv/API/expected未取得は拒否|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|U3|全allowanceに固定API・necessity/positive/removal/negative。空集合でもnegative維持|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|

### 8.3 同期・socket

|項目|採用する推奨の内容|選択（いずれか一つ）|
|---|---|---|
|Owner 3|既存channel内での因果設計が成立するまでU4停止。契約変更は別判断|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|U4|同期・expected codeの既定案なしを受け入れ、Lunaの推測実装を禁止|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|Owner 6|v1 fail-closed継続。libproc候補は研究優先順位だけで、API採用ではない|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|
|U7|各familyの識別力・ABI・新版schemaが閉じるまで代替実装なし。error42保持|[ ] 採用　[ ] 代替: ______　[ ] 実値提供: ______|

回答例: `Owner 1=採用、U4=採用（停止継続）、U6=実値提供（非秘密候補資料の所在）`。Ownerと対応Uの回答が矛盾した場合は自動的に片方を優先せず、その差分だけ再確認する。未回答は不採用と断定せず「未決」のまま扱う。
