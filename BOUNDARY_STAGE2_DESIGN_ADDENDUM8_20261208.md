# Retryloom 段2設計追補8 — P2-6 graph input/API・verifier caller接続契約

日付: 2026-12-08（依頼上の日付）。対象: impl13報告HEAD `9ddfca75bb3084577f6b51beda9f87a2be5c3eef` と、開始照合したworktree。

**確定するのはimpl13項目7の接続設計であり、P2-6の実装完了ではない。owner項目1〜6、U1〜U7、absence変更は未決／BLOCKED。ready=false、production gate閉鎖、QualificationOutcome.passed=false。成功receipt／Completion未発行、段1受入・Step 5・releaseはBLOCKED。**

## 0. 適用範囲・根拠・読み方

### 0.1 適用順

本書の明示差分 > 追補7の明示差分 > 追補6の明示差分 > 追補5の明示差分 > 追補4 > 追補3 > 追補2 > 追補1 > 段2正本 > 変更されていない段1契約。追補7 §0.1を踏襲する。新しい一般規則を理由に、古い具体的な安全条件を黙って緩和しない。

|略号|全文確認した根拠文書（repository相対path）|
|---|---|
|I13|`BOUNDARY_STAGE2_IMPL13_REPORT_20261208.md`|
|S2|`BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md`|
|A1|`BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md`|
|A2|`BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md`|
|A3|`BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md`|
|A4|`BOUNDARY_STAGE2_DESIGN_ADDENDUM4_20261207.md`|
|A5|`BOUNDARY_STAGE2_DESIGN_ADDENDUM5_20261208.md`|
|A6|`BOUNDARY_STAGE2_DESIGN_ADDENDUM6_20261208.md`|
|A7|`BOUNDARY_STAGE2_DESIGN_ADDENDUM7_20261208.md`|

archiveの`~/試作品/spec-archive/INDEX.md`とRetryloom canonicalのREADME/STATUS/DECISIONSも参照した。該当canonical directoryにSPEC.md/TODO.mdはない。archiveの旧実装状態、正本としての地位、実物適格性、release readinessを同一視しない。本ランは既存文書を変更しない。

### 0.2 明示差分と不変部分

本書で確定する差分は次の五つ。

1. 既存recordの閉包を受け渡す、非永続・process内の段階別入力型と厳密な参照消費契約。**A6 §4.6の未参照object拒否のscopeは、live mode inventoryと明示GraphBytes入力全体に限定し、共有content-addressed cacheの外周へは適用しない明示差分**を置く。必要slot／明示入力内の孤立leaf・余剰recordの拒否は維持する。
2. qualification Detailのauxiliaryを「Invocation、ControllerObservation、CleanupObservation」の3参照に固定する。socket/sampleはInvocationから推移的に必ず辿る。A5の直接列挙をこの点だけ変更する。
3. Scenario.fixture_plan_sha256のtyped traversal、重複したbefore snapshotのalias照合、全nodeのslot別検証を明文化する。
4. pinned Sが利用できる共有検証coreの配置、C／aggregate S／独立export verifierの実caller接続、独立expectedと動的session anchorの区別、既存suite-cleanupをcontrol完了境界として使う順序を確定する。
5. impl14のowner非依存sliceと、owner決定・技術根拠が必要な残配線の受入境界。

Request、ProbeReceipt、ObservationBundle、IPC `/2`、P `/1`、ProbeSuite v2、manifestの5 componentは変更しない。新規wire event、PへのACK、継承FD、private marker、graph保存ファイルは導入しない。下記API名は**次実装の指定名であり、現行で実装済みという記述ではない**。

### 0.3 現コードの停止箇所

|読取根拠|観測した制約|
|---|---|
|`host_evidence.py:419–440`|`consume()`はdeferred edgeにhandlerを渡すと拒否し、handlerなしでは未解決boolを返す。単にvalidatorを追加してもcallerから消費できない|
|`host_policy.py:2421–2637`|`_verify_qualification()`はsuite-cleanup、Detail auxiliary、observer trialsを閉じず、closure unsupportedを残す。contextの独立binding blockerも別に残る|
|`host_boundary.py:3471–3482`|通常C qualification入口はsnapshot auxiliary interface未完成として拒否|
|`host_qualification.py:1413–1516`|suite callerはcatalog preflight後も最終的にcontract_unsupported／passed=false。aggregate graph受け渡し・成功publicationは未接続|
|`host_supervisor.py:3774–3787`|S cleanup builder呼出はafter/socket/auxiliaryが空。全leaf closureの実装とはいえない|
|`host_supervisor.py:3790–3906`|aggregate Sは全Invocation→Detail→receiptの集約をまだ実装していない|
|`host_supervisor.py:2618–2687,3253–3276`|Sはprotocol/policy/probe/supervisorの4 Python componentとtemplateのみをpin。host_evidence／host_boundary／host_qualificationの通常importで検証を補えない|

I13の対象475 passed／全1,689 passedは過去報告の引用。本ランでpytestやnative試験を実行した結果ではない。

## 1. 決定: 既存private transportを維持し、入力を3段階に分ける

### 1.1 集約前と終了後を同じ「完全graph」と呼ばない

```text
C/Sのinvocation別証拠（全26/27件）
  → Cの単一Invocation v2 writer → suite-cleanup v2
  → Phase2GraphInput（集約前の全invocation閉包）
  → aggregate Sのtyped検証 → 最終Detail／bundles／container／private receipt候補
  → AggregateGraphInput（集約Sの終了証拠はまだ存在しない）
  → Cの独立再検証 → 既存cancel(controller_shutdown)
  → S blocked(prepare,controller_shutdown)／exit0／Cが両方向EOF・drain確認
  → Completion v2＋observer-control閉包
  → Phase4GraphInput（終了後の完全graph）
  → 元CSに依存しないexport verifier → 別のpublication／採用guard
```

逆方向の参照を作らない。Invocationから最終Detailやreceipt、suite-cleanupからCompletion、receiptからCompletionを要求すると未生成物待ちになるため不採用。Detail→Invocationが保存edgeの向きであり、「Invocation→Detail」は生成順を表す。

### 1.2 採用しない案

|案|判定／理由|
|---|---|
|任意dict＋callback resolverをverifierへ渡す|不採用。型・探索範囲・所有権・閉包inventoryをcallerが変更できる|
|独立validatorだけ追加して既存callerを据置き|不採用。I13と同じ停止状態で、受入にならない|
|新しいgraph JSON／IPC／marker／FDで渡す|不要・不採用。既存suite-cleanupのInvocation indexとprivate recordから再構成できる|
|Sからhost_evidenceを通常importする／manifestを6 componentにする|不採用。pinned boundaryを破る。§6.1の配置変更で解決する|
|全catalogが閉じるまで全実装を停止する|全体受入の判断としては正しいが、strict入力・拒否・caller配線の非実走sliceまで止める必要はない。§8の限定impl14を採用|

## 2. phase2／phase4 graph入力の閉じた型

### 2.1 共通型とhashの区別

以下は内部型のfield集合を固定する仕様表記である。`Frozen`は全階層immutable、`Tuple`は順序付き、`One<T>`は必須1件。自由追加field、任意Mapping、汎用payload、任意root path、任意関数は持たせない。

|型|field／条件|
|---|---|
|`Hfile`|小文字64hex。保存された**正確なbytes**のSHA-256。JSONはcanonical bytes＋LF 1個|
|`Hobj`|小文字64hex。canonical JSON bytes、LFなしのSHA-256。Hfileとして解決してはならない|
|`BlobRef`|既存の`{sha256:Hfile, bytes:uint}`。長さも必須照合。boolはuintでない|
|`ArtifactRef`|既存S2の閉じた型。指定されたexport store内の実bytesを安全に読み、Hfileと長さを照合して内部refへ正規化。本文の歴史的pathを書換えない|
|`StoredBytes`|`hfile:Hfile, raw:bytes`。JSON／rawの解釈は参照元edgeで決まり、データ自身の自己申告typeに委ねない|
|`GraphBytes`|`entries:Tuple<StoredBytes>`。Hfile昇順、同Hfileの重複entry禁止。同bytesは1 entryを共有。受領時に全hashを照合|
|`CatalogSlot`|`invocation_id,test_id,variant,repetition`。A2/A7の固定catalogから導出。ユーザー入力でcatalogを短縮・並替え不可|
|`SnapshotSlot`|`session_context_hfile, invocation_id, actor, moment, target_id, position`。actorはC/S、momentはbefore/after/cleanup、positionはnode/parent/peer/peer_parent|
|`SocketSlot`|`session_context_hfile, invocation_id, actor, target_id, moment`。許されるmomentは既存socket recipeの有限集合|
|`SampleSlot`|`session_context_hfile, invocation_id, sample_index`。通常とobserver-controlを別namespaceにし、A6のcontrol sample index 0〜5を維持|

request／argv／policy／layoutの比較digest、ACL external bytesのdigest、xattr／directory entriesのdigestはそれぞれ既定の計算方法で比較する。一般の64hex走査でrecord参照と推定しない。

特に`Stop.snapshot_sha256 = Hobj([members])`は二重arrayの既存契約。`SupervisorInvocationEvidence.stop_snapshot_sha256`はStopSnapshotEvidence全体のHfile。`receipt.results[].evidence_sha256`はbundleのHobjであり、store filenameではない。

### 2.2 trusted expectedはgraphとは別の入力

`GraphExpectation`は内部issued objectとして次の固定期待条件を保持する。**aggregateの独立expected**を検証対象graphからコピーして発行する構成は禁止する。一方、実行時に初めて発行されるfault session IDや実PIDを事前expected値と偽装しない。それらは下記のsource anchorと固定関係式で検証する動的証拠である。

- `phase=qualification`、mode、固定catalog、expected test IDs／ordered operation tuples。
- aggregate OperationContextの正確なbytes／Hfile、candidate・deployment・runtime・suite・profileの独立に検証されたbinding、machine／boot／時間境界。
- 各invocationのsession binding規則と、固定recipeから導出したtarget、position、socket、sample、process、audit、raw input/outputの条件。まだ存在しないfault session mapは保持しない。
- 同じcandidateの固定runtime／tool／helper／argv、native baselineとpositive controlに要求する根拠。
- qualification registry／将来の独立登録入口に結び付いたorigin。未登録owner値をdefaultで埋めない。

実装はこの説明を自由なdict fieldにせず、既存のvalidated context/candidate/registryから構築する閉じた型にする。`RecipePlan`は固定catalogの**実装済みrecipeだけ**をコンパイルする純関数の出力であり、任意の期待件数を外から注入するAPIではない。未定義U1〜U7、owner未登録、未知型／recipeを`None`や空配列で埋めず`contract_unsupported`にする。U1〜U3に必要となる将来の専用leaf型を、この版のunionへ`Any`として先取りしない。

検証用synthetic expectationは実物のissued objectを生成しない。内部構造検査を通してもqualification/adoption権限を持たない。実callerのpreflightとpublication guardを差替えて実candidateを通す試験を受入証拠にしない。

#### 2.2.1 独立expectedの発行者・時点と動的sessionの拘束

|consumer|独立expectedの供給元／時点|fault sessionの扱い|
|---|---|---|
|C invocation finalizer／suite caller|verifier-issued candidateとCの現在のQualificationRegistry。registry生成時のaggregate context exact bytesを保持|`issue_scenario()`が各fault開始前に発行する。Cは自分のissued registryのexact instance、保存Scenario、launch handle、全recordを照合してからInvocationを保存|
|aggregate S|既存bootstrap FD／aggregate_context_sha256に束縛されたcontextと、Sが独立再検証したpinned candidate。起動時に確定しgraphから上書きしない|suite-cleanup ready後、既存C-privateのScenarioを**動的source anchor**として読む。未発行session mapをbootstrapへ足さない。下記の固定関係式とS raw/transcriptを全件検査|
|export verifier／adoption caller|A5 §2のtrusted launch registrationから得るhandleと、独立reviewされたcandidate・operation context・machine/boot binding。ReviewEvidence読取前に供給する|保存Scenarioの発行経路を含むtrusted C/Sのprovenanceと、同じ固定関係式・transcript・全recordを再検査。新たな独立session ID値を証拠から発行したとは扱わない|

固定関係式は、(a) catalog slotとfixture plan Hfileの一致、(b) Scenarioのaggregate context/request binding、(c) session以外のcontext fieldの完全一致、(d) aggregateおよび全fault間のrun_id/nonce非再利用、(e) request hashのsession付き再計算、(f) fault bootstrapに使われたcontext HfileとSessionEvidence.context_sha256、hello/prepareの実raw、全C/S envelopeの一致、(g) 同じS launch identityと終了/drainの対応、である。**単にScenarioの自己申告値を別recordへコピーしただけでは成立しない。**

新たな署名attestationを設けない。A5 §0のwriter provenance（固定C/S、保持dirfd、発行registry、起動handle、順序）を継承する。actor文字列／0700／hash一致だけでwriterの正当性を認定しない。export verifierは過去のOS handleを復元せず、その取得経路の独立reviewと保存閉包の整合を確認する。trusted registration／independent operation bindingが未成立ならcontext blockerを残す。これはowner項目1/4・phase5依存であり、item7を理由に解除しない。

phase4 callerは`_verify_qualification(..., *, expected_by_mode)`としてprovider/check順のissued expectationを明示的に必須受領する。上位`_verify_artifact_set`とadoption入口まで同じ引数を伝播する。未登録入口はこの引数をgraphから生成せずfail-closed。現行のsuite/deployment/runtime digest引数だけを「独立expected完成」と扱わない。

### 2.3 段階別入力と出力（全field必須）

|型|正確なfield集合|意味|
|---|---|---|
|`Phase2GraphInput`|`context:Hfile, suite_cleanup:Hfile, store:GraphBytes`|suite-cleanup v2から全Invocationと全leafへ到達する集約前閉包。Detail/receipt/Completion/controlは含まない|
|`AggregateGraphInput`|`context:Hfile, suite_cleanup:Hfile, observations:BlobRef, receipt:BlobRef, store:GraphBytes`|同じphase2閉包＋最終Detail＋全bundleを内包するcontainer＋private receipt候補。Completionは含まない|
|`Phase4GraphInput`|`context:Hfile, receipt:Hfile, completion:Hfile, review_bundles:Tuple<Hfile>, store:GraphBytes`|context/receipt/completion/review_bundlesは同じReviewEvidence qualification行のArtifactRefを正規化する。Completionからcontainer/suite-cleanup/aggregate transcripts/controlを辿り、Completion.receiptがroot receiptと同一であることも照合|
|`ClosedPhase2Graph`|`input:Phase2GraphInput, invocation_index:Tuple<ValidatedInvocation>`|全catalogの構造・binding・必要leaf検査を終えた内部結果。公開可否やnative合格を表さない|
|`CheckedAggregateGraph`|`input:AggregateGraphInput, phase2:ClosedPhase2Graph`|Detailと全invocationのjoin、結果導出を検査した内部結果。Sの終了確認は未済|
|`CheckedPhase4Graph`|`input:Phase4GraphInput, aggregate:CheckedAggregateGraph`|全終了証拠・control・export closureまで確認した内部結果。deployment採用／production readinessではない|

`ValidatedInvocation`は`slot:CatalogSlot, invocation:Hfile, cleanup:Hfile, supervisor_cleanup:Hfile, session_context:Hfile`の固定fieldだけを持つ。必要なrecord本体はstore内のimmutable bytesを参照し、深いJSONコピーを重ねない。上記結果型のconstructorは検証coreだけが使用し、呼出側のboolや手製instanceを承認tokenとして信用しない。最終入口ではbytesから再検証する。

正常入力にoptional rootはない。欠落を許すのは§3で明記する既存nullable fieldだけ。未完入力はこの3入力型の「部分成功」ではなく、別の失敗診断である。診断を閉包入力に昇格させない。

段階を下げて再検証するときは、外側入力から型付きedgeで到達した下位stageの集合だけを持つimmutable store viewを作る。例えばAggregateのphase2 viewはcontext＋suite-cleanup以下であり、最終Detail/receiptは含めない。共有rawは複製しない。**孤立record検査はまず外側の全root／全inventoryに対して必須**であり、下位viewを作るために不明な余剰recordを黙って捨ててはならない。下位stageの到達集合と外側追加stageの到達集合の和が外側storeと一致しなければ拒否する。

### 2.4 bytes取得と所有権

1. C/Sのlive adapterは既に保持する検証済みCS/probeのdirfdだけを使う。これをPへ継承しない。fixed filename、details、rawの既存名前空間だけを読む。graph本文の任意pathからopenしない。
2. producerの既存exclusive create／no-follow／0600／file・marker・directory fsyncを継続する。readerはowner/mode/nlink/identity、容量、読取前後のfstatとhashを照合する。固定名recordは既存digest名保存／export手順で同一bytesとして解決する。新しい通知markerは作らない。
3. 取得時にbytesを所有する。mutable buffer、呼出側に書換権限のあるdict/listを検証中に参照しない。privateに構築したindexとtuple/bytesだけを公開し、元Mappingの単なるproxy化をfreezeと呼ばない。raw bytesは同じHfileで共有できる。
4. liveのready markerは取得の同期条件であって永続graph nodeではない。消費済markerの再作成を求めず、取得済みbytesと既存recordの因果bindingを検査する。mtimeだけを順序証拠にしない。
5. export adapterは元CSに一切アクセスせず、ReviewEvidenceの正確なstore参照から読む。export store自体のA4 ancestor/owner/mode/nlink条件も必要。context/argv内の歴史的pathは比較用データのままで再openしない。

**inventoryのscopeは到達走査前に固定する。** liveでは当該mode用にCが保持するCS/probe全体（fixed records、details、raw）とCS直下の既存probe-observations/probe-receipt/controller-resultだけが証拠領域である。dirfdの実identityとmode/contextをregistryへbindし、対象領域のentry名・identity・bytes長を先に列挙する。資格情報や他のWORK領域を探索しない。source側の未到達JSON/rawは孤立recordとして拒否し、到達集合だけを後から拾って隠さない。

transport除外は有限とする。catalog IDから導く既存fixtures/launch/observer-ready/running/stopped/controller/cleanup/supervisor-cleanup/group-ready、suite-cleanup、aggregate固定recordに対する**そのwriterが規定する既存ready markerだけ**を除外できる。対応recordなし、未知basename、任意の`.ready` suffixは除外不可。input/output/stderrのfixed rawは除外せず同Hfileのraw entryと照合する。既存context/bootstrapはCS/qualification側の指定hash名をsource anchorとして読み、CS/probe内の余剰fileをそれらだと推定しない。fixed名とdigest名の正当な同bytes aliasは1 StoredBytesに正規化し、両方の実entryをinventory照合済みにする。

成功用inventoryのstage完了条件も固定する。phase3の3 control trialとその全回収はsuite-cleanup publishまでに終える。Cは既存ObserverControlEvidence Hfileを保持し、Sのadapterはdetails内から閉schema・同contextのrootをちょうど1件特定して、同じregistryでその**全control側閉包**を検証する。これを名前だけでtransport扱いして捨てない。全inventoryを「phase2閉包＋control閉包＋規定transport」に分割して一致させてからPhase2GraphInputのviewを作る。control root/leaf不足や複数rootでは成功viewを作らない。追加のcontrol通知markerは不要である。

|取得stage|既存の完了境界／許されるrecord集合|
|---|---|
|集約前|Cが全Invocationとcontrol回収後にsuite-cleanup v2と既存readyをpublish。aggregate Sはそのready後に固定inventoryを取得。最終Detail/receipt/Completionが先行していれば拒否|
|集約candidate|Sが全最終Detail/containerを保存し、最後に既存probe-receipt readyをpublish。Cはその後にphase2＋control＋集約recordのinventoryを取得。Sは以後recordを書換えず既存cancelを待つ|
|終了後／export|CがS exit/全EOF/drain後に既存controller-result保存を完了し、保持する封印済みhandleからexporterへ渡す。新しい完了markerは追加しない。全graph/transportの読取前後identityとinventoryが不変であることを確認|

共有`WORK/source/evidence/sha256`全体は**content-addressed cacheであり、単一modeのinventoryではない**。任意rawのbytesからmode所属を推定できない。export batchでは上記live inventoryから得た全StoredBytesを明示入力として渡し、GraphBytes内の孤立・余剰recordを拒否する。後日のReviewEvidence読込では、その行のtyped roots/indexが主張する閉包をcacheから解決する。cache中の非参照blobはそのmodeの証拠入力ではなく、無関係の他mode・旧deploymentのblobを余剰失敗にしない。これはcache全体に孤立fileがないという保証ではない。外部から明示GraphBytesを受ける入口では、参照外entryをloaderが削ってから検証してはならない。live inventory検査、必要slot検査、渡されたGraphBytesの完全一致検査を分けることで、未生成leafや欠けたindexをshared cacheで補完しない。

このscope規則は内部の列挙・検証状態だけであり、永続inventory manifest／新markerを作らない。partial失敗診断は成功inventoryへ混ぜず、成功への昇格も行わない。

## 3. node/edge registryと各1件条件

### 3.1 node unionとversion

本文のrecord field集合はS2/A2/A3/A5/A6の閉schemaをそのまま使用し、本書の明示変更だけ適用する。versionをdowngradeしない。全recordで未知field、重複JSON key、非canonical JSON、bool-as-intを拒否する。

|node群|version／writer／必要数|
|---|---|
|OperationContext|v1／C／aggregate 1。fault contextはScenario内embeddedで各fault 1|
|QualificationSuiteCleanup|v2／C／mode 1|
|QualificationInvocationRecord|v2／C／catalog slotごと1、provider 26／check 27|
|QualificationScenarioRecord|v1／C／fault各1、合計15。通常は0|
|Fixtures、Launch、ObserverReady、Running、Controller、Cleanup record|v1／順にC,S,C,S,C,C／invocationごと各1|
|StoppedRecord|v2／当該S／invocationごと1|
|ControllerObservation、CleanupObservation|v1／C／invocationごと各1|
|SupervisorInvocationEvidence、SupervisorCleanupEvidence|v2／当該S／invocationごと各1|
|MetadataRecord、NativeMetadataRecord|v2、v1／各actor自身／§3.5の実在positionごとに閉包|
|DirectoryEntriesEvidence、SnapshotContentEvidence|v1／各actor自身／directory/fileの各slotに対応型を1件だけ|
|StopSnapshotEvidence|v1／当該S／invocationごと1。control trialについてはCが各1|
|GroupReadyRecord|v1／S／pgid_stop.groupの各invocationで1、それ以外0|
|SocketEvidenceRecord、ObserverSampleEvidence|v1／許可actor／固定recipeのslotごと1|
|Detail|v1／aggregate S／全expected observation tupleごと1。全test ordinalを0開始連続|
|ObservationBundle、ProbeObservations、ProbeReceipt|bundle v1、container v1、receipt v2／aggregate S／bundleはtestごと1（11/12）、container/receiptはmode各1|
|ObserverControlEvidence、ObserverControlTrial|v2、v1／C／control 1、clear/inet4/inet6 trial各1|
|QualificationCompletion|v2／C／mode 1、aggregate終了後のみ|
|AggregateTranscript／RawBlob|raw bytes／採取actor／各BlobRefを必ず解決。空でも正確な0 bytesを持つ|

ReviewEvidence v2は外側のadoption indexでありPhase4GraphInputに任意reviewを内包させない。provider/check順の各qualification行を独立に正規化する。

### 3.2 上位rootと集約edge

表の「1」は必須1件。「catalog」は固定catalog順かつ同じslotの1対1。`→`だけが到達edgeであり、比較専用hashは§3.6に分ける。

|source.field|種別 → target|件数／順序／join条件|
|---|---|---|
|Phase2/Aggregate.context、Phase4.context|Hfile → OperationContext|1。独立expectedとbytes一致|
|Phase2/Aggregate.suite_cleanup|Hfile → QualificationSuiteCleanup|1|
|SuiteCleanup.cleanup_sha256[]|Hfile → CleanupRecord(C)|catalog、26/27。各Invocation.cleanup_sha256と同一|
|SuiteCleanup.invocation_evidence_sha256[]|Hfile → Invocation(C)|catalog、26/27。ID/index/tupleが完全一致|
|Aggregate.observations / receipt|BlobRef → container / receipt(S)|各1。container.bundlesはembedded、test順|
|Phase4.completion|Hfile → Completion(C)|1|
|Completion.receipt / observations / suite_cleanup|BlobRef → receipt / container / SuiteCleanup|各1。別経路の同じrecordとbytes一致|
|Completion.aggregate_session.c_to_s / s_to_c|BlobRef → raw transcript(C採取)|各1。seq/state machineを再投入|
|Completion.observer_control_sha256|Hfile → ObserverControlEvidence(C)|1、§3.7|
|Phase4.review_bundles[]|Hfile → ObservationBundle(S)|test順11/12。containerのembedded bundleとcanonical bytesが一致|
|Phase4.receipt|Hfile → ProbeReceipt(S)|ReviewEvidence.receiptの実bytes。Completion.receiptのHfile/bytesと同一、同じ行のsuite_sha256も独立expectedと一致|
|Bundle.observations[].detail_sha256|Hfile → Detail(S)|expected operation tupleごと1。test-wide ordinalと観測順一致|
|Detail.qualification_scenario_sha256|Hfile → Scenario(C)|faultは1、通常はnull|
|Detail.auxiliary_sha256|Hfile → Invocation、ControllerObservation、CleanupObservation(C)|**この順で各1、合計3**。同一invocationの参照先と同一Hfile|

Detailへsocket/sampleを追加で直接列挙しない。Invocation側の完全リストから必ず辿るため証拠を減らす変更ではない。128件のDetail補助上限と最大1024 sampleの衝突を解消する明示差分であり、上限を引き上げない。prepareのDetail契約は変更しない。既存qualification Detailの任意subset／socket直接列挙の受入を残す互換shimは作らない。

### 3.3 Invocation・rendezvous・fault edge

|source.field|種別 → target|条件|
|---|---|---|
|Invocation.scenario_sha256|Hfile → Scenario(C)|fault 1／通常null。Detailと一致|
|Invocation.fixtures_sha256 / launch_sha256 / observer_ready_sha256 / running_sha256 / stopped_sha256 / controller_sha256 / cleanup_sha256 / supervisor_cleanup_sha256|Hfile → 同名record|各1。actorは§3.1通り|
|Invocation.supervisor_session.c_to_s / s_to_c|BlobRef → transcript(C採取)|faultは各1。通常supervisor_sessionはnullでaggregate終了証拠をCompletionから検査|
|Invocation.socket_records[]|Hfile → C SocketEvidence|§3.8。非該当は空、重複不可|
|Invocation.observer_samples[]|Hfile → C ObserverSample|sample_index順、全実施sample。欠落/重複/事後sample代用不可|
|Invocation.snapshot_auxiliary_sha256[]|Hfile → C DirectoryEntries/Content|before/after/cleanupの全slot、Hfile昇順unique、§3.5|
|Scenario.fixture_plan_sha256|Hfile → Fixtures(C)|1。同invocationのfixtures_sha256と一致。**現registry未列挙のため追加する**|
|Scenario.context|embedded OperationContext|faultごと1、独立session。qualification_context/request hashはaggregateへの比較binding|
|Launch.payload.fixture_plan_sha256|Hfile → Fixtures(C)|1|
|ObserverReady/Running/Stopped.payload.launch_sha256|Hfile → Launch(S)|それぞれ1|
|Stopped.payload.evidence_sha256|Hfile → SInvocation v2|1|
|Controller.payload.fixture_plan_sha256 / launch_sha256 / stopped_sha256|Hfile → Fixtures / Launch / Stopped|各1、Invocationの対応参照と一致|
|Controller.payload.observation_sha256|Hfile → ControllerObservation(C)|1|
|Cleanup.payload.controller_sha256 / cleanup_observation_sha256|Hfile → Controller / CleanupObservation(C)|各1|
|SCleanup.cleanup_sha256|Hfile → Cleanup(C)|1、Invocation.cleanup_sha256と同一|
|GroupReady.launch_sha256 / running_sha256|Hfile → Launch / Running(S)|groupのみ各1、同invocation|

Invocationのqualification_context_sha256はaggregate contextを指す比較binding。faultのC/S envelope・raw証拠はScenario.contextのrun_id/nonce/requestへbindする。Scenarioの全sessionはaggregateとも相互ともrun_id/nonceを再利用しない。session以外のcontext fieldはA2の同一性条件を満たす。sessionを省略した「同じinvocation_idだから一致」は拒否する。

### 3.4 S evidenceとraw edge

|source.field|種別 → target|条件|
|---|---|---|
|SInvocation.input / stdout / stderr|BlobRef → RawBlob(S)|各1。受領した実bytes。長さから再構成しない|
|SInvocation.before / after|embedded TargetSnapshot[]|expected target順、各target各moment 1、§3.5|
|SInvocation.socket_records[]|Hfile → S SocketEvidence|before_input/after_stopの全必要slot|
|SInvocation.snapshot_auxiliary_sha256[]|Hfile → S DirectoryEntries/Content|before/afterの全slot、Hfile昇順unique|
|SInvocation.stop_snapshot_sha256|Hfile → S StopSnapshot|1。Stopped内Stopと照合|
|SInvocation.group_ready_sha256|Hfile → GroupReady|groupのみ1、それ以外null|
|SCleanup.after[]|embedded TargetSnapshot[]|独立Sのcleanup target全件。通常で空に代用不可|
|SCleanup.socket_records[]|Hfile → S SocketEvidence|§3.8のcleanup 1件、非該当0|
|SCleanup.snapshot_auxiliary_sha256[]|Hfile → S DirectoryEntries/Content|cleanupの全slot、Hfile昇順unique|
|SnapshotContentEvidence.content|BlobRef → RawBlob(同actor)|1。固定非秘密contentと一致、最大256 bytes|
|ObserverSample.stdout / stderr|BlobRef → RawBlob(C)|各1、sampleを実rawから再導出|

StopSnapshot.membersは既存1〜1024件、PID昇順・identity重複なし。分類PIDはmembersのsubset、Stopのhash・PGIDと一致。空snapshotや擬造memberで既存契約を埋めない。natural exitで現契約を満たす証拠が採れない場合も成功化せず停止する。

### 3.5 snapshot／metadata／auxiliaryの閉包

TargetSnapshotの閉fieldは`target_id,node,parent,peer,peer_parent,metadata_sha256`。sourceはFixtures.payload.before、ControllerObservation.before/after、CleanupObservation.after、SInvocation.before/after、SCleanup.after。

- filesystem targetは各必要momentにつきMetadata v2が1件。ネットワークtargetは規定のnull snapshotとsocket側証拠を使い、filesystem不存在と混同しない。faultに不要なfilesystem集合は既存recipe通り空であり、通常の不足を空で通さない。
- Metadata.nodesは必要positionを`node,parent,peer,peer_parent`の順に格納。native_metadata_sha256は同じ長さ・位置。存在nodeにはNative v1 Hfileが1件、規定の不存在positionにはnull。JSON nullをA0の根拠にしない。
- Native v1はinvocation/target/observer/moment/position/observedを対応slotに照合する。Native/Metadataにsession fieldを追加せず、検証済み親recordとslotのsession scopeから拘束する。
- directoryにはDirectoryEntries v1を1件、非秘密fileにはContent v1を1件。symlink/socket/absentへ架空directory/content leafを足さない。auxiliaryリストの集合と全必要slotの集合を双方向に一致させる。
- DirectoryEntries/Content.metadata_sha256は同slotのMetadata Hfileとの**比較**。これをMetadataへの逆向き探索edgeとして辿らない。content raw、entries_b64、metadata内digestを独立再計算する。

**Fixtures.beforeとControllerObservation.beforeは同じC beforeの再掲**として扱う。1回のC採取結果をcanonical sourceであるFixturesから参照し、ControllerObservation.beforeはtarget順・全値・metadata Hfileまで一致必須。二つを独立slotとして登録してduplicate拒否したり、二度のnative採取として数えたりしない。S.beforeは独立採取であり、このalias規則の対象外。Detail内四つのsnapshotも対応tupleのcanonical C/S before/afterと全値一致する再掲であって、新しい観測ではない。ここでnullを選べるのは元のtarget／fault recipeがnullを要求する場合だけ。

各slotは1 recordだけが充足する。異なるslotを同じdigestで埋めても、そのrecordに必要なactor/moment/targetが一致しなければ拒否する。同じraw空bytesや固定非秘密contentの共有は許すが、bytes dedupを独立観測の証明に数えない。

### 3.6 比較であり探索しないhash

qualification_context/request、session.context_sha256、runtime/tool/helper/program/profile/suite/deployment、argv、layout identity、input/stdout/stderrのrecord内summary、fixture/input binding、metadata内ACL/xattr/entries/content summary、Stop.snapshot_sha256、receiptのbundle Hobjは、それぞれ正規の取得元／計算式と照合する。

比較fieldを飛ばしてよいという意味ではない。例えばScenario.fixture_plan_sha256は実ファイル参照なので§3.3のedgeとしても必須、context Hfileはrootまたはembedded contextの正確なbytesに比較する。型で分類し、同じ64hex形式だから全て探索／全て無視という処理は禁止する。

### 3.7 observer-control閉包（phase3からphase4へ）

|source.field|edge／各1件条件|
|---|---|
|ObserverControlEvidence.trials[]|Hfile → C Trial、clear/inet4/inet6順の3件。重複不可|
|Trial.input / ready / stderr|BlobRef → C採取raw、各1。固定helperの実bytesと結果|
|Trial.socket_records[]|clearは0、inet4/inet6は各4。setup,before_input,after_stop,cleanup順|
|Trial.samples[]|Hfile → C Sample、各2。clear/inet4/inet6を通じsample_index 0〜5|
|Trial.stop_snapshot_sha256|Hfile → C StopSnapshot、各1|
|Sample.stdout / stderr|BlobRef → raw、各1。正常clearは空、detectedは正しいPID行を再parse|

予約ID observer-controlはこの閉包内だけで許可する。26/27 invocationや通常sampleに混ぜない。controlだけ成功してもPのrequired invocationを代替しない。U7がINET対照にも影響すればphase3もBLOCKED。

### 3.8 socket slot matrix

check_networkの既存C/S観測について、以下は**現行recipeの必要slotの列挙であり、U7の代替API採用ではない**。

|actor/target|momentごとのrecord数|
|---|---|
|C net4-loopback-connect、net6-loopback-connect|setup/before_input/after_stop/cleanup 各1|
|C unix-connect|setup/before_input/after_stop/cleanup 各1|
|C unix-bind|setup/before_input/after_stop/cleanup 各1。cleanupのb確認はD撤去前|
|S unix-connect、unix-bind|D実在中before_input/after_stop 各1|
|S cleanup unix-connect|TMP stat＋D ENOENTの1件。D撤去後にc/bを直接観測した記録にしない|

Cのunix-bind cleanupを先に採取し、unix-connect cleanupのD撤去を後にする。**参照配列の意味上の順序はA6 §4.4通りtarget_id昇順、次にmoment（setup,before_input,after_stop,cleanup）順**とする。Cのtarget順はnet4-loopback-connect,net6-loopback-connect,unix-bind,unix-connect、各target4件。SInvocationはunix-bind,unix-connect順で各before_input/after_stopの2件、SCleanupはunix-connectの1件。この並びはcanonical slot順であって全recordの採取時刻順ではない。実時刻を並替え・書換えず、C b確認→D撤去など実採取の因果順を別に検査する。外部connect／bind-listenのP tupleをC listener recordで捏造しない。各recordのexact call順・戻り値・raw errorはA5〜A7とhost_probeの固定recipeで検査し、未確定APIをこの表から推定しない。

### 3.9 数量・時間・bytes上限

provider 26／check 27 invocation、fault各15、test bundle 11／12を維持する。IDはcatalog indexの8桁小文字hex。variant/repetition順、test ID順、operation tuple順は既存catalogから導出し、lexical hash順に置換しない。

|対象|上限／要求|
|---|---|
|target / rendezvous invocations|各128以内。実必要数との完全一致も別途検査|
|test observations / C observer samples|各既存1024以内。観測0や必要momentなしを許す上限ではない|
|単体Detail/Invocation/ControllerObservation/補助JSON|65,536 bytes。現codeのControllerObservation 4 MiB許容はA5へ揃える|
|mode内detail系JSON合計|通常/fault/controlの全session合算4 MiB。既存同一Hfileへの再参照は同一実bytesとして一度計上し、別slotの必要数検査を省略しない|
|receipt/container|各4 MiB|
|P input / stdout / stderr|65,536 bytes／1 MiB／通常4,096 bytes未満、cancel_output.stderr_limitのみ既存1 MiB上限|
|observer stdout/stderr|各65,536 bytes未満。到達で不成立|
|C↔S transcript|各方向1 MiB。fault各sessionとaggregateをそれぞれ検査|
|全mode evidence export|既存dedup上限512 MiB。生bytes、context/control/transcriptも漏らさない|
|時間|invocation 5秒、suite 300秒（集約を含む）、stop＋drain共通2秒。既存observer 500ms境界／実sample時刻も維持|

重複参照で容量を二重計上しない一方、per-record上限、per-slotの件数、mode全体の予算を別々に検査する。新しいsessionでカウンタをresetして予算を回避しない。monotonicは同boot、同じ時計の実測値だけを使い、順序を成立させるために+1nsを足さない。

## 4. typed traversalのアルゴリズムと拒否条件

### 4.1 必須処理順

1. independent expected／mode／catalogを確定する。未定義recipeまたは未登録expectedは、root作成・S/P起動より前に拒否する。graph入力を理由にそのpreflightを迂回しない。
2. storeをfreezeしhash/長さ/閉JSON schemaを検査。rootのexact型/versionから、registryに宣言されたedgeだけを取り出す。未知fieldの中を走査しない。
3. `active`と`resolved`を分けてDFS等で巡回検知する。解析済みbytesをcacheしても、incoming edgeごとのtype/actor/session/slot/cardinality検証は省略しない。型違いで同じdigestを再解釈した要求も検査する。
4. root→catalog index→Invocation→rendezvous/S evidence→metadata/native/auxiliary/rawへ辿る。aliasは§3.5の明示された再掲だけ。expected target/operation/sample/socket/auditとの集合・順序・時刻joinを完了する。
5. 集約段階ではDetail→Invocation、container→bundle→Detail、receipt→bundle Hobjをjoinする。phase4はCompletion→suite/aggregate session/controlとReviewEvidenceのbundle indexをjoinする。最後にinventoryの未到達recordが0、必要recordの欠落が0であることを確認する。

parse cacheは最適化であり「このhashを一度見たから別contextでの再検証不要」というtrust cacheではない。探索に任意の再帰展開やunbounded bytes allocationを使わず、既存容量上限と有限registryに拘束する。

### 4.2 拒否条件（反例IDの基礎）

|ID|拒否する具体例|
|---|---|
|G01|HobjをHfileとして解決、canonical+LFを欠く、BlobRef.bytes不一致、同hashで異なるraw|
|G02|未宣言type/version/field、未知edge、64hexの注入で参照を増減、schema bool/null代用|
|G03|receipt/Detailから祖先へ戻る追加参照、cycle、reverse lookupでしか得られないleaf|
|G04|必要raw/native/metadata/auxiliaryの欠落、孤立leaf、余剰record、余剰invocation/Detail|
|G05|C/S差替え、before/after/cleanup差替え、target/position差替え、同PIDでstart-time違い|
|G06|faultとaggregateのsession混同、別mode/candidate/runtime/bootのrecord混入、request再利用|
|G07|同slotを異なるhashで二重充足、同hash重複entry、同じsample index／catalog ID／ordinalを再使用|
|G08|許可aliasを二重観測と数える、正当raw dedupを理由に異なるslotの検証をskip、S観測をC bytesで代用|
|G09|suite-cleanup配列の順序/個数不一致、Detailが違うInvocationへjoin、欠けたtest tupleを同じDetailで水増し|
|G10|Hfile refsは揃うがlaunch/audit/stop/drain/cleanup時系列不整合、未封印audit、spawn attempt漏れ|
|G11|S cleanup marker消費だけで受入、S cleanup leaf欠落、D撤去後のc/b観測捏造、escrow heldを最終restored扱い|
|G12|Completion先行、aggregate early EOF、余分frame、stderr非空、shutdown code違い、observer-control raw欠落|
|G13|個別／mode容量超過、session別予算reset、timeout後の成功化、unknownを別FailureCodeへfallback|
|G14|export検証が元CS／歴史的path／cwd moduleにアクセス、mutable入力のTOCTOU、独立expectedなし|

不明・unsupportedは失敗。raw error42を捨てたSocketEvidence、NULL+ENOENT=A0、未知xattrを除いたMetadata、合成positiveを実物と称した入力は閉包が構造的に揃っていても拒否する。

## 5. graph producer APIとdeferred edgeの消費者

### 5.1 actor・moment・生成責任

|時点／actor|生成・確定するもの|次のconsumer|
|---|---|---|
|C fixture準備／before|Fixtures、C Metadata/Native/Directory/Content、socket setup/before_input|Sの入力前検証、C ControllerObservationのbefore alias|
|S入力前／P開始|S独立before、実input raw、Launch、Running、S socket before_input、全spawn audit|C observer-ready/running照合、後のSInvocation|
|C observer実行|spawn前にaudit attempt、実stdout/stderr、sample index、observer回収記録|C ControllerObservationとInvocation|
|S停止／drain後・修復前|実output raw、StopSnapshot、独立after、socket after_stop、SInvocation v2、Stopped v2|Cのcontroller判定、後のaggregate S|
|C停止後・修復前|C独立after、socket after_stop、observerの回収/drain、再dispatch禁止latch、Controller。**通常だけ**このController前にaudit seal。faultはまだsealしない|cleanup writer|
|C cleanup|独立cleanup観測／C sockets、CleanupObservation、Cleanup|S cleanup検証|
|当該S cleanup|C Cleanupに対応するS独立after/aux/socket/process/layoutを保存、SCleanup v2を固定名保存しreadyをpublish|**publish後に**既存C cleanup markerをconsume。CはSCleanup全leafを検証|
|C invocation最終化|通常は既封印C auditを使用。faultはController/Cleanup→SCleanup ready→fault S exit/両EOF/drain→C audit sealの順を完了してからInvocation v2を1度だけ保存|C suite-cleanup、aggregate S|
|C mode末尾|全catalog Invocation／Cleanup index、3 control trialの閉包と回収、全fixture回収／最終layout／escrow復帰、SuiteCleanup v2|aggregate Sが既存suite-cleanup readyを読む|
|aggregate S|全Phase2GraphInputを再検証してから最終Detail、bundle、container、private receipt候補|CがAggregateGraphInputを独立再検証|
|C aggregate終了後|raw transcripts、終了証拠、controlとのbinding、Completion v2|export workerと独立phase4 verifier|

通常C auditはaggregate Sのexitを待たず、**そのinvocationのC observer回収と不可逆latch後、Controller前**に封印する。fault C auditはA6 §4.4通り当該fault S終了までを含め、Controller/Cleanupの生成条件にseal済みを要求しない。fault latch後の新規spawnは禁止のまま、既に所有するhandleの回収・終了観測を続け、S exit/drain後にsealする。これによりSがController/Cleanupを待つ間にCがS exitを待つ循環を防ぐ。S側probe auditとC側observer auditは別責任であり、roleやattemptを合成しない。fault Sは自身の終了後transcriptを含む最終Detailを作らず、aggregate Sが後で作成する。

### 5.2 内部APIの接続指定

以下のAPIは既存record writerを包むprocess内境界であり、新transportを作らない。

- `finalize_invocation_evidence(collected, *, expected, private_scope) -> ValidatedInvocation`：Cのhost_qualification側入口。collectedは既存各recordの凍結bytesを持つ閉じたinvocation収集型。全record/leafとaudit/cleanup/sessionを検査し、既存Invocation v2 builder＋既存private writerを1回呼ぶ。通常とfaultの別writerを作らない。失敗時は診断を保持し、Invocation成功を保存しない。
- `read_phase2_graph(private_scope, expected) -> Phase2GraphInput`：C側はhost_evidence、S側はhost_supervisorのIO adapter。既存suite-cleanup readyを境に、§2.4のinventoryから全閉包を取得する。private_scopeは既存保持dirfdの内部scopeであり外部path引数ではない。producerの保存先もこの明示scopeを使い、global状態から暗黙取得しない。継承FDの追加はない。
- `verify_phase2_graph(graph, *, expected) -> ClosedPhase2Graph`：pure pinned core。全typed traversalを行う。追加IO／OS観測／record書換えを行わない。
- `build_aggregate_evidence(closed, *, expected, private_scope) -> AggregateGraphInput`：host_supervisorのaggregate S入口。検証済み生観測から結果を導出し、最終Detailを初回保存する既存writerにつなぐ。純検証／組立はpinned probeを呼び、IOはS adapterに限定する。C accepted、事前生成Detail、空leafだけからpassを作らない。§6.4のguardが閉じている間は成功保存に到達させない。
- `verify_aggregate_graph(graph, *, expected) -> CheckedAggregateGraph`と`verify_phase4_graph(graph, *, expected) -> CheckedPhase4Graph`：同じpure registry/coreを使う。Cとexport verifierはSが渡したChecked objectを信用せずbytesから再実行する。

`collected`のfieldは`slot, context, fixtures, launch, observer_ready, running, stopped, controller, cleanup, supervisor_cleanup, controller_audit, fault_session, scenario, driver, socket_refs, sample_refs, snapshot_auxiliary_refs, store`だけ。contextは当該sessionのbytes、storeはGraphBytes、recordはHfile、各refsはtuple。fault_sessionは既存SupervisorSessionEvidence、driverは既存DriverObservation。fault_session/scenario/driverはfaultのみ必須・通常null、controller_auditは閉じた既存LaunchAudit。driverの主張はSの実raw/Stop/時刻/後続dispatchと再照合する。一般payload/任意callback/成功bool fieldを認めない。

通常C producerはcleanup hashだけでなくこの収集結果をsuiteへ返す。fault driverも同じ最終化入口へ返す。現行return値の変更はその全callerを同時移行し、prepare分岐の返値・契約を無関係に変更しない。

### 5.3 deferredをいつ消費するか

|現行deferred edge|最初の必須consumer|phase4での再検査|
|---|---|---|
|SuiteCleanup.cleanup_sha256[]|aggregate Sのverify_phase2_graph|同じcatalogとInvocationへのjoinを再検査|
|SuiteCleanup.invocation_evidence_sha256[]|aggregate Sのverify_phase2_graph|全invocationとleafまで再検査|
|Detail.auxiliary_sha256[]|Sの集約自己検査、Cのverify_aggregate_graph|3参照と推移的socket/sample閉包を再検査|
|ObserverControlEvidence.trials[]|Cのphase3 control検査|verify_phase4_graphで全3trial/rawを再検査|

現行`consume()`の「deferredならhandler禁止」を無条件バイパスしない。移行時に上のedgeを明示handlerありの必須edgeへ切替え、呼出境界ごとの許容rootを固定する。必要handlerがない場合は即unsupported。deferred boolを無視してpassする返値は廃止する。partial検査が必要なら診断専用入口に分離し、成功型を返さない。

owner未決により全catalog recipeが閉じていなくても、**消費APIそのものは実装できる**。その時点ではpreflight／publicationのunsupportedは残る。registryのproducer blockerを文字列削除しただけで閉包完了とはしない。

## 6. verifier caller・配置・失敗・publication guard

### 6.1 5 componentを守る配置

共有の純粋部分（RecordType/Edge registry、閉schema validator、typed walker、graph型、pure Invocation builder、scenario/group/envelopeの純検証）を既存pinned `host_probe.py`へ集約する。`host_probe`は既存のpinned policy/protocolにのみ依存し、boundary/qualification/evidenceを遅延importするvalidatorを残さない。

`host_evidence.py`はC側の取得/export adapterとcaller orchestrationを担当する。共有registryの第二コピー、旧symbolの互換re-export、S向け通常package importは作らない。現在の`_scenario`→host_qualification、`_envelope`→host_boundary、`_group_ready`→host_qualificationという依存は純検証部分を移して切る。boundary/qualificationはそのcoreを呼ぶ。policyからprobeへの参照は必要関数内で行い、現在のprobe→policy importと初期化cycleを作らない。

Sは`_load_qualification_registry()`で既に得るpinned probe moduleに対して直接呼ぶ。Sの経路では`host_policy._verify_qualification()`のC用export adapterを呼ばない。S candidate verificationが未pin moduleを必要とする経路へ入るなら拒否し、通常importによる補完は禁止する。component数は5のまま、将来実装後の新bytesに対応するcandidate/hash再固定はphase5の別作業。本ランも限定impl14もmanifestの作成・採用を伴わない。

### 6.2 実callerと入口

|caller|入力取得→呼出→結果の利用|
|---|---|
|`host_qualification.run_qualification_suite`|通常/faultの収集結果→単一Invocation writer→suite-cleanup→Cによるaggregate graph再読取・検証。guardが閉じる間Outcome.passed=false|
|`host_supervisor._serve_qualification_stdio`|既存suite-cleanup ready待ち→pinned probe.verify_phase2_graph→最終Detail/aggregate構築→自己検査→既存receipt ready待受方式。新S→C completion eventなし|
|C aggregate shutdown caller|verify_aggregate_graph成立後に既存cancel(controller_shutdown)。正確なblocked/exit0/両EOF/drainを検査後、phase3 controlを含むCompletionの準備|
|`host_policy._verify_qualification`|ReviewEvidence各行→C adapterがPhase4GraphInputを構築→pinned仕様と同じverify_phase4_graphを呼ぶ。既存の部分visit traversalを置換し、別の第二verifierとして併存させない|
|将来`verify_adoption_candidate`|独立登録expected／export境界を確認して上記phase4 callerを使う。任意dictからVerifiedDeploymentを構築しない|

`verify_qualification_candidate`は実行物のcandidate検証であり、mode qualification合格の入口ではない。この関数をgraph検証の代わりに使わない。単体`validate_qualification_snapshot_chain`や`validate_*`が全緑でも、上表の実callerで欠落・改竄を拒否できなければP2-6受入は未達。

### 6.3 失敗分類

新wire FailureCodeを増やさず、次の既存codeへ境界で写像する。内部の`G01`等はprivate診断IDであってIPC codeではない。

|原因|扱い|
|---|---|
|未定義recipe/producer/consumer、未登録owner expected、unknown OS capability|contract_unsupported。spawn前拒否。closure/context/producerの各blockerを区別して保持|
|hash／raw bytes／identity差|identity_mismatch|
|session／request／context cross-binding|request_mismatch。handshake入口では既存input_binding_mismatch規則を保持|
|未知型、欠落・余剰・重複・cycle・不正schema・不正結果導出|probe_failed|
|cleanup/escrow/S cleanup不成立|cleanup_unverified|
|必須record/ready/fsync/export保存失敗|receipt_persistence_failed|
|期限・stop/drain不成立|該当する既存watchdog／stop契約のcode。別failureへfallbackしない|

独立policy verifier内ではHostPolicyError／既存blockersへ対応する具体的private理由を保持する。汎用catchで全てunsupportedやpassに丸めない。first fatalを保持し、cleanup等の二次失敗は既存secondary_codesへ記録する。faultの**期待された原因**とunexpected fatalを区別し、期待原因1件だけが成立し全cleanupが閉じた場合に限り次scenarioへ進む。

### 6.4 成功publicationの二重guard

本ラン・限定impl14で次は全て閉鎖したまま。

1. **実走開始guard:** 全catalogの定義・producer/reference closure・owner/OS条件が揃うまでroot/S/P生成前拒否。subset catalogや弱いprofileでの代走なし。
2. **private成功receipt guard:** aggregate Sの完全phase2＋結果導出＋必要な上流能力/recipeが閉じるまで`passed=true` receiptを保存しない。内部構造テストで作ったbytesを実receiptとしてpublishしない。
3. **Completion/publication guard:** private Completion候補の封印には完全aggregate graph、正確なshutdown/exit/drain、phase3 observer-control、独立expectedを要求する。その候補自身を含む閉包をexportし、独立phase4 verifierが受理するまでは公開成功にしない。exportをprivate Completionの生成前提にはせず、Completion→export→独立検証→公開の順序を守る。現在は上流未成立なので成功Completion候補も発行しない。
4. **adoption/production guard:** qualificationの完了は採用やlease発行でない。owner登録、pin/trust manifest/approvalの独立採用、production authorizationは別境界。ready=false／production gate閉鎖を本追補で解除しない。

A5のprivate receipt候補と公開成功は別物である。将来、全前提が閉じたランではSのprivate候補をCが検査してからshutdownする順序を維持する。Completionを先に要求してSを待たせる循環guardは作らない。今は前提未成立なので、その候補の成功発行自体に到達させない。

## 7. P2-1/3/4/5残配線とP2-6の対応

|slice／I13の残り|満たすnode/edge・実caller|owner依存と停止境界|
|---|---|---|
|P2-1 通常C/S before/after|Fixtures/ControllerObservation/SInvocation→Metadata→Native、Directory/Content/raw。§3.5のC aliasは1採取として扱う|取得・結果型の配線と厳密拒否はowner非依存。全targetの実測とpositiveは項目1/2/5、U1〜U3/U6待ち|
|P2-2 snapshot auxiliary closure|Invocation/SInvocation/SCleanupの3リストとsnapshot slotの完全一致|既存sliceを再利用。ただしhelper単体では足りず§4の全graphから呼ぶ。Uの未知leafは追加したふりをしない|
|P2-3 全actor/moment socket|C Invocation sockets、SInvocation before/after、SCleanup cleanup、control trials|slots/edge/失敗raw保全の配線は可能。exact native成功は項目6/U7、実layoutは1/5待ち。error42維持|
|P2-4 全spawn audit|Invocation.launch_audit、SInvocation.launch_audit、Trial audit、sample observer身份とprocess/stop照合|attempt-before-Popen／回収後seal／latchの配線は可能。U4 leader_exit/pipe_holdの同期・expected codeは項目3待ち|
|P2-5 S cleanup全leaf|SCleanup→同C Cleanup、S cleanup Metadata/Native/aux/socket/process/layout|空after等を成功扱いしない。必要実targetは項目1/2/5/6待ち。通常/fault双方でmarker順を検証|
|P2-5 単一Invocation v2 writer|通常/fault収集結果→同finalize入口→suite-cleanupのcatalog順index|writer／graph受渡しはowner非依存。通常Cの古い早期guardを外すのは全required配線完了後のみ。global preflightは残す|
|P2-6 完全traversal/caller|§2〜6の3段階入力、Scenario edge、Detail joins、deferred全消費|項目7は本書で設計確定。全catalogを成功として通す資格は項目1〜6やphase3〜5未完のためBLOCKED|

「owner非依存」は実物layoutを暗黙選択してよいという意味ではない。recordを受け取る型・既存producerを呼ぶ構造・拒否経路を実装できるという意味であり、native evidenceやqualification成功を得たとは報告しない。

## 8. impl14再開条件・変更範囲・受入

### 8.1 推奨順序（owner非依存の限定impl14）

1. **入力/coreを先に閉じる。** §2〜4の型、全edge、slot registry、freeze/limitsを実装。pure validatorをpinned probeへ移す。LSPで移動symbolの全callerを確定し同時切替えする。
2. **収集結果と単一writerを接続する。** 通常C/S before/after、audit、SCleanup全leafの保存・読取を既存APIへつなぎ、通常/fault収集型とfinalize入口を統一。未知recipeは拒否を残す。既存WIPと本差分を混同しない。
3. **集約前と集約candidate callerを接続する。** suite-cleanup readyからgraph読取、aggregate Sのpure core、Cの再検査を接続。Detail直接auxiliaryを3件へ切替え、推移閉包でsocket/sampleを必須化する。
4. **phase4入口とguardを接続する。** `_verify_qualification`を新入力へ切替え、export-only再検査、control/shutdown欠落拒否まで配線する。phase3未完成なら明示blockerを残す。
5. **最後の変更後に対象テストを実行し、sliceごとに報告する。** 未実装／未定義producerを完成と数えず、full catalogの実走開始と成功publicationを閉じたまま確認する。

これはP2-6単体validatorだけを足すランではなく、閉じたAPIを実callerへ接続するラン。owner決定なしで完成可能なのはG-structureの該当sliceであり、段2コード全体／全producer実測の受入ではない。

### 8.2 ファイル単位の範囲

|file|必要変更／非変更境界|
|---|---|
|`src/retryloom/replay/host_probe.py`|pure registry/validators/graph型/walker、Scenario fixture edge、alias規則、Detail3参照、純Invocation builder。native APIを推測追加しない|
|`src/retryloom/replay/host_evidence.py`|C側live/export adapter、段階別入力構築。移したregistry/validatorの重複実装と旧aliasを除く|
|`src/retryloom/replay/host_boundary.py`|通常C採取結果、全socket/audit、S cleanup leaf検証、単一writerへ返す収集型。prepare契約は維持|
|`src/retryloom/replay/host_supervisor.py`|通常/faultの独立S採取、全SCleanup leaf、ready順、aggregate graph読取・pinned core呼出、cleanup後Detail初回保存。WIPを保全し担当差分を分離|
|`src/retryloom/replay/host_qualification.py`|通常/fault収集結果統合、Invocation一度だけ保存、suite-cleanup、aggregate再検証/shutdown/Completion guard。owner defaultなし|
|`src/retryloom/replay/host_policy.py`|`_verify_qualification`のgraph caller置換とexpected_by_mode必須化、`_verify_artifact_set`／上位入口まで伝播、独立expected・export binding、部分closure blockerの適切な解除条件。他のtrust/production blockerは維持|
|`src/retryloom/replay/host_protocol.py`|wire/schema/event変更なし。既存protocolの利用。新FailureCodeもなし|
|manifest/host_sandbox/owner config/archive|限定impl14の自動変更対象外。実物pin/manifest/approval採用は別ラン・別受入|

既存guardが除去できるのは、そのguardが示した**特定の構造不足**が全callerで解消した場合だけ。catalog preflightのU1〜U7拒否や成功publication拒否をまとめて除去しない。source/wheelで実行物が変われば古いevidenceの再利用は不可。

### 8.3 具体的対象テストと反例ID案

下表は次ランのテスト計画であり、本ランで追加・実行したものではない。既存ファイルへbehaviorに必要な反例を追加する。syntheticは構造・拒否の証拠に限定し、native／positive controlの証拠にしない。

|既存test file|反例ID案／観測する結果|
|---|---|
|`tests/test_host_evidence.py`|A8-G01〜G09: hash種別、strict node、cycle/逆参照、orphan/missing/extra、actor/session swap、slot重複、合法raw dedup、before alias、catalog/Detail join。受入可能な構造sliceと拒否を区別|
|`tests/test_host_probe.py`|A8-P01: Detail auxiliary3件とtransitive socket/sample。P02: Native actor/moment/position。P03: Directory/Content比較bindingを逆探索しない。P04: bool/null・未知leaf拒否|
|`tests/test_host_evidence_producers.py`|A8-C01: 通常/fault同一finalize、二重保存拒否。C02: C/S別採取結果。C03: S cleanup全leafが欠けると保存成功なし|
|`tests/test_host_socket_wiring.py`|A8-S01: §3.8全moment不足/重複。S02: C b cleanupがD撤去後なら拒否。S03: S D不在をc/b直接観測へ誤変換しない。S04: error42 raw保持・fail-closed|
|`tests/test_host_boundary.py`|A8-B01: audit attempt前spawn拒否、seal/latch後追加spawn拒否。B02: marker消滅だけではcleanup受入不可。B03: 収集返値をsuiteが消費しprepare挙動維持|
|`tests/test_host_supervisor_ipc.py`|A8-I01: SCleanup bytes/leaf/ready→C cleanup consume順。I02: suite-cleanupからaggregate実callerが全graph検証。I03: 新event/ACKなし、early EOF/余分frame/shutdown違い拒否|
|`tests/test_host_qualification.py`|A8-Q01: 全catalog未定義でroot/S/P spawn0。Q02: fault contextとaggregate混同拒否。Q03: suite-cleanup欠落/順序差。Q04: 成功receipt/Completionなし、Outcome.passed=falseを実callerで確認。Q05: C issued mapとScenario差、Sの動的session freshness違反。Q06: faultはController/Cleanup後のS exit/drainを経てaudit seal、通常はController前seal|
|`tests/test_host_policy.py`|A8-V01: ReviewEvidenceからphase4全closureを実際に辿り欠損leafで拒否。V02: context独立expectedなし。V03: control trial/raw/Completion transcript欠落。V04: store上限/可変input拒否|
|`tests/test_host_artifacts.py`|A8-E01: exportのみで判定し元CSアクセスなし。E02: fixed名の正確なbytesとHfile名、余剰/欠落inventory。E03: Hobj filename探索禁止。E04: shared cacheの無関係blobは入力外、同blobを明示GraphBytesに余剰混入した場合は拒否。E05: control root0/2件、未知ready名、stage先行recordを拒否し、Completionは既存sealed handleだけを境界にする|
|`tests/test_host_protocol.py`|A8-W01: 既存shutdown/fault transcriptの再投入。新eventなし、seq/state/末尾余剰bytes拒否|

`tests/test_host_operation_issuance.py`は未追跡の所有者成果物。既存内容を保全し、入口拒否の参照・実行対象にはできるが本ランの新規テストと称しない。移動した関数の実callerに関する既存assertionも確認し、上表にない直接caller testがあれば追加対象を明記する。変更と無関係の全suiteを受入の代用品にしない。

### 8.4 slice受入と全体受入の区別

限定impl14の最低受入は、(a) registryが一つでSがpinned coreを実際に呼ぶ、(b) 3段階入力の実callerが不完全graphを拒否する、(c) 新transport不要、(d) owner未決のpreflightでspawn0、(e) 成功publicationなし、(f) 最終編集後の対象caller tests／上表の該当反例が合格、の全条件。

純parserの成功だけ、`verifier_deferred=False`への置換だけ、未知recipeを既知扱いするfixture、必要catalogを減らすテストは受入でない。P2-1/3/4/5の全通常/fault producerとnative recipeが閉じていなければ、**P2-6の構造接続slice受入**と書き、**phase2全体完了**とは書かない。

owner決定後に初めて進められるのは、選択済みcandidate/layout/ownerの実値binding、U1〜U7の確定recipeを使う全producer closure、phase3の実能力証拠、phase5実entry、phase6 native qualificationである。ownerの選択だけではOS/API根拠を満たしたことにならない。

## 9. A6 §9.1／A7 §10への接続と4段階判定

### 9.1 phase3〜6

A6 §9.1のphase1〜5に、A7 §10がnative qualificationをphase6として接続した呼称を維持する。

|phase|本追補で変わる接続条件／変わらない停止条件|
|---|---|
|phase3 fixed helper／3 trial／group|control→trial→socket/sample/raw/stopを§3.7でPhase4GraphInputへ必須接続。groupはSInvocation→GroupReadyへ接続。helper recipeやU4/U7の不足をgraphで補わない。未完分BLOCKED|
|phase4 aggregate／独立export／publication|§2の段階型と§6の実callerを採用。全Invocation＋Detail＋suite-cleanup＋control＋終了証拠を元CSなしで再検証。item7の設計待ちを解消するが実装と全catalog evidenceは未完、BLOCKED|
|phase5 writer/source/wheel/全入口|pure coreを既存pinned probeへ置く。component追加なし。source/wheel両実entryの再検証と独立owner registrationが必要。pin/trust manifest/approval自動採用なし、BLOCKED|
|phase6 native qualification|項目1〜6、U1〜U7、phase2〜5、実物A0/X0＋positive control、exact candidate/runtime/profile、独立C/Sとobserverが全て成立したmodeだけ着手。未開始／BLOCKED|

### 9.2 独立した4 gate

|判定|現在|本追補による解除条件の追加・明確化|
|---|---|---|
|段2コード受入|BLOCKED|pure core単体でなく§6.2実caller、全phase2通常/fault producer/reference closure、phase3〜5・全入口review・最終caller testsが必要。構造sliceを全体受入へ昇格しない|
|mode qualification|provider/checkともBLOCKED|閉じたPhase4GraphInputは必要条件に追加するが、それだけでは十分でない。各mode全catalog実物実測、positive、cleanup/shutdown、独立export・同candidate bindingが必要|
|deployment採用|BLOCKED|変更なし。owner登録、必要mode合格、独立review済みpin/trust manifest/approval、source/wheel整合。構造graphの成功やmode合格から自動採用しない|
|live・段1受入・Step 5・release|未実施／BLOCKED|変更なし。それぞれ別承認・既存live受入証拠・release条件が必要。本書／offline tests／採用だけでは解除しない|

## 10. 既存契約との整合

|既存契約|維持する境界|
|---|---|
|候補C形|C/S/P分離、S→sandbox-exec→固定P。graphはC/Sのprivate bytesでありPへ渡さない|
|限定PGID|own-group停止、escape best effort、quarantine/following0、all_descendants_termination_verified=false。graphの閉包を全descendant停止証明にしない|
|OJ-1=B|provider最終profileの同outbound-IP条件。C-owned TCP対照をprovider通信の証明にしない|
|OJ-2=A|native workspace-write、seed非ephemeral/run ephemeral。bypass/flags/retryで回避しない|
|D-1|unknown OS/runtime/cache/loader/alias/ACL/xattr/recipeが1件でも採用拒否。typed graphのunknown field許容なし|
|A3 OS|native ABI/A0/A1/X0/X1、独立C/S観測。NULL+ENOENT=A0や未知xattr除外を禁止|
|A4 path|canonical absolute/NFC/no-symlink/祖先/保持dirfd再照合、TMP UTF-8 51 bytes・Unix endpoint103 bytes等を維持。U5の未確定mount/firmlinkをrealpathだけで通さない|
|A5〜A7|方式A、v2 records、raw evidence、全catalog、shared stop/drain、通常/fault別のC seal、group/control、first-failureを維持。Detail直接aux3件・alias・API配置・expected発行・inventory scope/完了境界の明示差分は§0.2／§2に限定|
|transport／gate|新C↔S event／P ACK／追加継承FD／private markerなし。ready=false／production gate閉鎖、成功receipt/Completion未発行|

## 11. 次ランへの差分・推奨とowner決定事項

### 11.1 推奨

**次ランはimpl14 Luna/highを、§8.1〜8.4のowner非依存G-structure接続sliceに限定して再開できる。** item7について同じAPI設計待ちを繰り返す必要はない。ただし「全producer closureの完成」「全catalog実走開始」「native qualification」を次ランの完了条件にするなら、先に以下1〜6を閉じるまで停止する。

本ランからimpl14は発射しない。依頼範囲は新規設計文書1件であり、実装・所有者値選択・native実行は別ランである。

### 11.2 I13項目1〜6（独立して未決）

|項目|決定すべき事項／不足する根拠|入手方法・選択肢＋推奨／確定までの境界|
|---|---|---|
|1 実在private layout・登録owner値|選択対象のroot/TMP/work/control/repository/escrow、trusted launcher/controller/config、trust/approval配置、candidate source/wheel/runtime/profile。数値ownerやpathは未登録|ownerが資格情報を含まない候補rootと採用対象を指定し、技術担当がreadonly identity/ancestor/ACL等の根拠を採取して独立reviewする。推奨は専用候補を1組選ぶこと。既存home/cwdを暗黙採用する案は不採用。未確定なら登録・authority発行不可|
|2 U1〜U3 API recipes|U1 alias作用matrixと専用証拠型、U2 candidate固有startup/import/loader、U3 API固有result/negative target根拠が不足|A7 §2〜4の研究手順でOS/API一次資料と選択candidateの読取証拠を得て、閉schema/実positive条件を追補設計する。推奨は必要recipeを個別確定。catalog削減や別failureへ差替え不可。owner選択だけで技術的成立を認定しない|
|3 U4同期経路とexpected code|leader_exit/pipe_holdの既存channelだけで成立する因果同期・期待原因が未確定|A7 §5の既存path/ready/output関係を候補ごとに検証し、正確なtraceとdeadline/stop/drainを設計する。推奨は新event/ACK/FDなしで証明できる方式のみ採用。追加transportが不可避なら契約衝突として別設計で停止。本書では追加案を採用せずunsupported|
|4 U5 locator OS recipe・owner登録|ACL ACE/principal、mount/firmlink logical→physical、volume/root identityのexact OS backendとexpected登録が不足|A7 §6／A6 §5.3に従い固定Darwinの公式ABI/sourceとreadonly実測を対応付け、選択対象を独立登録する。推奨は完全OS recipe。realpath+mode+st_dev代用は不採用。採用／locator gateはBLOCKED|
|5 U6 qualification実物layout|A3を満たす実在A0/X0 baseline、同条件positive/deny対象が未確認。項目1のpath選択だけでは十分でない|ownerが選んだ候補でreadonly適格性→非秘密positive→独立C/Sの順に別ランで検証する。推奨は現A3を維持できる候補。適格物なしなら停止。原本chmod/chown/ACL/xattr除去、合成fixture代用不可|
|6 U7 exact socket recipe|SO_ACCEPTCONN失敗を含むDarwin各family/momentの観測同値性が未確定。TCPも成功と推定しない|A7 §8のOS根拠と実call/error traceから版付きrecipeを別設計する。推奨は根拠が揃うまで現recipe fail-closed。OSError(42, "Protocol not available")をraw保存し、acceptconn省略／getsockname等への無根拠代替は不採用|

項目1と5は「ownerが対象を選ぶ」と「その対象がnative条件を満たす」を分けたもの。項目2/3/4/6の技術的適否をownerの希望だけで決めない。必要なのは対象選択／採用判断と、技術担当による不足根拠の取得・設計の両方である。

### 11.3 absenceは別承認事項

選択肢A（推奨）: A3を変えず、選択された適格実物layoutで検証する。適格物未確認ならBLOCKED。

選択肢B: native absenceを独立分類する新観測契約を別途設計し、OS根拠、positive、移行条件について別承認を得る。本書では採用しない。

NULL+ENOENT=A0、未知xattr無視、bool/null・合成fixtureでnative positiveを補完する案は選択肢に含めず禁止する。包括的なpin/approval作成委任をabsence変更の承認に読み替えない。

### 11.4 依頼1〜9の対応

|依頼|本書|
|---|---|
|1 閉じたgraph入力／拒否条件|§2〜4|
|2 producer API／deferred消費|§5|
|3 verifier caller／guard|§6|
|4 P2残配線／owner依存|§7|
|5 impl14条件／file／tests|§8|
|6 phase3〜6／4判定|§9|
|7 既存契約整合|§0、§10|
|8 次ラン／owner1〜6|§11|
|9 本ラン報告|§12|

## 12. 本ラン報告

### 12.1 根拠・開始照合

開始HEAD `9ddfca75bb3084577f6b51beda9f87a2be5c3eef` は指定値に一致。以下7ファイルのSHA-256も全件一致したため設計に進んだ。I13は94行、A7は569行、A6は697行。

|対象|指定値と一致した開始SHA-256|
|---|---|
|I13|`7fc39b04491b321711596c08dcf9176cd745f3537d353bdfcc8ed05d27172223`|
|A7（未追跡）|`6720c9ec1ae3bc6e0ad1bb92c2cb0e10cebbb401c263cdcc9bc0fd5b1716d022`|
|A6（未追跡）|`74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286`|
|`src/retryloom/replay/host_supervisor.py`（既存WIP混在）|`9d62adc46fcc46aa15068e7ee924e7acdddb66b41ac7320bb19d2ccbfe81bc69`|
|`tests/test_host_evidence.py`（既存WIP）|`a02190034822acb9077924b8cf3de8d14be071e4b215f2880a207ce5ab23ef73`|
|`tests/test_host_supervisor_ipc.py`（既存WIP）|`1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`|
|`tests/test_host_operation_issuance.py`（未追跡）|`199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`|

追加のfilesystem根拠（pathは§0.1の略号またはrepository相対）:

|path|開始SHA-256|
|---|---|
|S2|`d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720`|
|A1|`210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547`|
|A2|`bd1d6012f8ebea44abf0005954dc3d353b63bd969fb7bea167431fe0d4adc9bc`|
|A3|`c8a4e2724afb63af13a6c83fd22dce3fcff9dfcc0c3b3b4c80d2e47fc2723144`|
|A4|`8453f15953f9a2f64d2fae0d569c83d1a66e11be9a5f3b73234893c925e04e37`|
|A5|`760b7524696d3791cac098d52949a77f80a5a1dfa6eda8d3057256efb212d8db`|
|`src/retryloom/replay/host_evidence.py`|`3b4c53420179e9db988c09d04fcbdbb22d8d86870559de167ffbf3a7103d7904`|
|`src/retryloom/replay/host_probe.py`|`37eca0a4e00012f12738f537bc9205fb91e6a01d2a2daaa5b98f072a6a57d85a`|
|`src/retryloom/replay/host_policy.py`|`96e8ba7d00efe5e7a0910494a0970afd807b6dcb22a60281cec54ef631745090`|
|`src/retryloom/replay/host_qualification.py`|`de451fd0a4e1934455b3af115e85d7ecb1acbde539d122889f6523a0016ff6cc`|
|`src/retryloom/replay/host_boundary.py`|`6d5bb99ad5297c00821c19d40cf5a216b87f492bb8026a76e74d9cf68d6e8f53`|

設計判断の承認範囲は本依頼によるconversation-derived evidence（date/status: 2026-12-08・項目7のみ確定委任、path: null、sha256: null）。所有者の1〜6の値やU1〜U7の技術的成立が承認された証拠にはしない。

### 12.2 実施／未実施と保全

実施: 指定HEAD/hash照合、必読全文とcanonical archive読取り、現code／LSP参照の読み取り調査、新規設計文書1件、読み取り専用の独立レビュー。レビューで挙がった独立expected発行元、inventory所属/完了境界、fault C audit封印順の3点は原本/codeと照合して補正した。追加確認ではCompletionに新ready markerを作らないこと、control rootを厳密に1件特定すること、shared cacheのscopeを明示差分にすることを反映した。初期scoutは調査未完のため、その完了を根拠とせず主担当が必要箇所を確認した。

検証: 読取専用Python検査で、主見出し13章、依頼1〜9の対応表、コードフェンス・表の列数、参照27 pathの実在、掲載18 SHA-256と開始値の一致を確認した。これは文書検査であり、提案APIの実装・実走成立を検証したものではない。

開始時点のtracked差分3件と未追跡issuance testは別originの所有者成果物。A4〜A7、その他未追跡、.bak/.origを変更・削除・移動・commit収録していない。SHA-256再照合で、指定7件を含む既存stage2文書とsrc/tests Pythonの計148ファイルは全件開始値と一致、Git indexも不変。root entryの追加は追補8だけ、欠落0件だった。それ以外の全未追跡ファイルの内容hashを採取したという主張はしない。

未実施: コード変更、テスト追加、pytest/native probe/positive control/mode qualification、pin/trust manifest/approvalの作成・採用、実走authorization発行、provider dispatch、live replay（replay --execute / --host-auth）、認証情報の参照・転送、課金・契約、保存リセット権消費、push、公開・個人情報開示、原本上書き、データ削除、absence観測契約変更。checkout/reset/clean等の破棄系操作なし。

archiveは参照のみ。新規1文書という本依頼の範囲を守り、archive同期は未実施。canonicalであることを実装済み／native適格／release-readyへ変更していない。

### 12.3 commitと引渡し状態

**commitしない。** 文書commitは必須ではなく、未commit理由を記載する完了条件を選択した。既存の混在WIP・未追跡追補・indexを一切収録／変更せず、所有者が追補8単体を確認できるよう新規ファイルのまま引き渡す。commit IDはない。pushも行わない。

引渡し: 項目7は接続設計を確定。impl14は§8の限定sliceへ進めるが、owner1〜6／U1〜U7／absenceは未決。**段2全体コード受入・mode qualification・deployment採用・live／段1受入／Step 5／releaseはBLOCKED。ready=false、production gate閉鎖、QualificationOutcome.passed=false、成功receipt／Completion未発行。**
