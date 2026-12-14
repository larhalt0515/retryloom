# Retryloom 段2設計追補5 — 集約receipt・承認経路・永続証拠の契約

作成日: 2026-12-08  
開始HEAD: `273fe510ebb2f6686e5f2e225b75816453eca02b`  
状態: **所有者の承認委任に基づく設計確定。実装・実物qualification・配備採用は未完了。ready=false、production gate閉鎖。段1受入・Step 5・releaseはBLOCKED。**

## 0. 適用範囲と決定の出所

本書はimpl9の未定義契約を補う設計文書である。新設する型・版・recipe・保存条件は本ランの方式決定であり、既存APIや実測値の説明ではない。所有者が承認した方式Aを具体化する。方式B（S→C completion IPC追加）は採用しない。実装と証拠が揃うまでは方式C、すなわち成功receiptを発行しない現行fail-closedを維持する。

所有者指示のprovenanceは `source_type: conversation-derived evidence`, `source_date: 2026-12-08`, `source_status: owner-delegated design finalization; impl9 recommendations accepted`, `path: null`, `sha256: null`。後続工程のpin・trust manifest・approval作成採用と実物qualificationについて承認委任があることは保持する。ただし本ランの個別条件は**設計のみ**であり、それらの実施、実走authorization発行、provider dispatch、認証接触、live replayを一切行わない。

略記:

| 略記 | repository相対path |
|---|---|
| I9 | `BOUNDARY_STAGE2_IMPL9_REPORT_20261208.md` |
| S2 | `BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md` |
| A1 | `BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md` |
| A2 | `BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md` |
| A3 | `BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md` |
| A4 | `BOUNDARY_STAGE2_DESIGN_ADDENDUM4_20261207.md` |
| OP | `BOUNDARY_STAGE2_OWNER_ADOPTION_PACKAGE_20261206.md` |

適用順は本書の明示差分、A4、A3、A2、A1、S2、S2で変更されない段1契約。本書は既存文書を上書きしない。OPの旧実装記述は§8で現行コードと分ける。archiveは参照するが、本ランの成果物1件制限に従い変更しない。**archive同期は未完了**であり、文書の確定を配備採用・release承認へ昇格させない。

| 依頼要件 | 対応節 |
|---|---|
| 1 aggregate receipt方式A | §1 |
| 2 trusted approval path | §2 |
| 3 socket永続証拠 | §3 |
| 4 inventory・manifest・approval生成経路 | §4 |
| 5 未versioned recipe | §5 |
| 6 pgid_stop trigger | §6 |
| 7 native A0/xattr再qualificationと実enforcement | §7 |
| 8 既存契約との整合 | §8 |
| 9 impl10差分・受入 | §9 |
| 10 未決事項・選択肢・推奨 | §10 |
| 11 本ラン報告 | §11 |

### 0.1 共通型・信頼モデル

S2 §1のstrict JSON、全field必須、未知/重複key拒否、整数にbool不可、canonical JSON＋LF、no-follow、全ancestor検査を継承する。以下のschema表記は実装用の型定義でありJSON fixtureではない。`Digest`はSHA-256、`Hfile`はLFも含むraw bytes、`Hobj`は検証後のcanonical object。裸digestをHfile locatorに使うのは、明記したHfile参照だけである。

新設の `BlobRef = {sha256:Digest, bytes:U64}` はpathを持たない。liveでは本文が規定する固定名、JSON用 `CS/probe/details/<Hfile>`、raw stream用 `CS/probe/raw/<Hfile>`、export後は `WORK/source/evidence/sha256/<Hfile>` だけで解決する。raw directoryもC-owned 0700とし、digest名へのexclusive publish後は変更しない。個別上限と全体上限をread前に検査し、全bytesを照合する。新設recordも署名attestationではない。writerの正当性は固定C/S、保持dirfd、発行registry、起動handle、順序から確認し、record内のactor文字列や0700だけでは確認しない。同一UID外部攻撃者・侵害済みC/S・全TOCTOU排除は保証外のまま。

`CS`はCが発行した正確なCONTROL_SESSION、`F`はinvocationのfixture_id。通常Pの観測と、C/Sの外側観測を区別する。独立照合は独立した読取り・OS観測を意味し、同じ固定codeを共有するため独立実装とは呼ばない。

## 1. aggregate receipt — 方式A

### 1.1 採用するrecordとwriter

**集約receiptはS2/A1の `CS/probe-receipt.json`（ProbeReceipt v2）と `CS/probe-observations.json`（既存v1のbundle container）を再利用する。集約writerは通常invocationを監督するqualification専用Sである。** Cはreceiptを代筆しない。fault専用Sの失敗を成功terminalに変換しない。Cは全matrixを収集し、Sは保存済みfault証拠も独立検査して試験命題を集約する。

| record | writer / 確定する責任 |
|---|---|
| `<id>.fixtures/observer-ready/controller/cleanup.json` | C。既存A2 envelope、session・invocation bindingを維持 |
| `<id>.launch/running/stopped.json` | 当該invocationを起動したS。qualificationのstoppedだけ下記v2に更新 |
| `<id>.supervisor-cleanup.json` | 当該S。Cのcleanupを独立再検査したraw証拠。下記新設private補助record |
| `CS/probe/suite-cleanup.json` | C。qualificationだけv2、全matrixの証拠indexを追加。prepareはv1のまま |
| `CS/probe-observations.json`, `CS/probe-receipt.json` | 集約S。既存schema・固定名を維持。成功条件成立後に一度だけpublish |
| `CS/controller-result.json` | C。qualification専用Completion v2として終了後に封印。productionのA1 v1射影とは別parser |

Pはこれらを作成・読取り・継承しない。C/Sの `host_protocol` event/payload/FailureCode集合、Request/ProbeReceipt/ObservationBundle、ProbeSuite v2のfieldは変更しない。新しいファイル通知のIPC eventはない。recordのready marker、bounded wait、exclusive create、0600、file/marker/directory fsyncを使う。

### 1.2 qualificationのprivate schema

以下は本書で明示改版・追加する。旧版をqualification成功証拠として受け入れない。prepareの既存recordへ黙ってfieldを混ぜない。

**Qualification stopped v2:** A2のenvelopeの `schema_version=2`。既存payload全fieldに `evidence_sha256:Digest` を追加する。これは同じSが保存した次のrecordのHfileである。stoppedは修復前の停止・観測を確定するもので、cleanup完了を意味しない。

```text
SupervisorInvocationEvidence = {
  schema_version: 1, contract_id: "qualification_private_evidence_v1",
  run_id: Hex32, nonce: Hex64, request_sha256: Digest, invocation_id: ID,
  input: BlobRef, stdout: BlobRef, stderr: BlobRef,
  before: List<TargetSnapshot,128>, after: List<TargetSnapshot,128>,
  process_snapshots: List<ProcessSnapshot,128>, launch_audit: LaunchAudit,
  socket_records: List<Digest,128>,
  cause: FailureCode|null,
  trigger_at_ns: U64|null, stop_started_at_ns: U64,
  stop_finished_at_ns: U64, drain_finished_at_ns: U64
}
QualificationInvocationRecord = {
  schema_version: 1, qualification_context_sha256: Digest,
  invocation_id: ID, test_id: ID, variant: ID, repetition: U32,
  scenario_sha256: Digest|null,
  fixtures_sha256: Digest, launch_sha256: Digest,
  observer_ready_sha256: Digest, running_sha256: Digest,
  stopped_sha256: Digest, controller_sha256: Digest, cleanup_sha256: Digest,
  supervisor_cleanup_sha256: Digest, launch_audit: LaunchAudit,
  supervisor_session: SupervisorSessionEvidence|null,
  driver: DriverObservation|null,
  socket_records: List<Digest,128>, observer_samples: List<Digest,1024>
}
SupervisorSessionEvidence = {
  context_sha256: Digest, supervisor: ProcessIdentity,
  c_to_s: BlobRef, s_to_c: BlobRef,
  started_at_ns: U64, exited_at_ns: U64, returncode: int,
  stderr_bytes: U64, stderr_diagnostic: "empty"|"invalid",
  pipe_drain_complete: Bool
}
SupervisorCleanupEvidence = {
  schema_version: 1, run_id: Hex32, nonce: Hex64,
  request_sha256: Digest, invocation_id: ID,
  cleanup_sha256: Digest, observed_at_ns: U64,
  after: List<TargetSnapshot,128>, socket_records: List<Digest,128>,
  process_snapshot: ProcessSnapshot, layout_identity_sha256: Digest
}
LaunchAudit = {
  entries: List<LaunchEntry,128>,
  fault_at_ns: U64|null, sealed_at_ns: U64
}
LaunchEntry = {
  ordinal: U32, role: "probe"|"observer", attempted_at_ns: U64,
  result: "spawned"|"spawn_failed", identity: ProcessIdentity|null,
  argv_sha256: Digest
}
```

SupervisorInvocationEvidenceはS writer、QualificationInvocationRecordとSupervisorSessionEvidenceはC writer。inputは実際に送ったP input全raw bytes、stdoutは実回収prefix、stderrは実回収した既知の非秘密bytesだけ。通常stderrは空、fault floodは実回収した `x` bytes。**`b"x" * stderr_bytes`などの再構成は禁止**。未知診断本文はA2どおり保存しない。その場合は必要raw証拠不成立として失敗し、空stderrに補完しない。

raw input/stdoutは既存固定input構築・`<id>.output.bin`に結び付ける。inputの保存名を `<id>.input.bin`、既知stderrの保存名を `<id>.stderr.bin` と新設する。すべてCS/probe直下、Sのみが書く。input≤65,536 bytes、stdout≤1 MiB、通常stderr<4,096 bytes、stderr_limitだけ≤1 MiB。正規prefixを保存しても、上限到達後のbytesを観測したと称さない。C↔S transcriptは方向別の実frame連結を保存し、各frameに既存上限、各方向全体≤1 MiBを課す。認証なしqualificationに限定し、production prompt/authの保存経路に転用しない。

raw observer stdout/stderrとC↔S transcriptは採取主体がraw directoryへ保存する。固定名input/output/stderrも参照解決のため同じraw directoryへexclusive保存または安全な同bytes照合を行う。hardlinkは使わず、FDからstreamingで複製してHfileを確定する。JSONのdetails storeへbinaryを紛れ込ませない。LaunchAuditは各主体の自身のspawn試行をordinal順に記録する。Cはobserver、Sはprobeを記録し、spawn_failedも消さない。fault_at_nsは当該主体がfaultを観測した実時刻、通常はnull。seal後の追加spawnは禁止。fault後のobserver再起動も許可せず、既に起動済みのobserverは所有handleで回収する。S auditはstoppedまで、C auditは当該S終了までを封印し、その後の禁止はlatch/固定終了経路とCompletionで照合する。

QualificationInvocationRecordはcleanup後にCが一度だけ保存する。通常invocationではscenario/supervisor_session/driver=null。faultでは3つとも必須。scenarioはA2 QualificationScenarioRecord、driverは既存DriverObservationであり、起動監査・回収bytes・S cause・StopからCが導出する。15件のfaultすべてに独立Sのexit/drain証拠を要求する。通常invocationのS終了はmode最後のCompletionで照合する。SはC cleanup検査後、上記SupervisorCleanupEvidenceを固定名 `<id>.supervisor-cleanup.json` にexclusive保存し、ready markerをpublishしてから既存cleanup markerを消費する。CはそのHfileをInvocationRecordへ結び付ける。通常/faultとも必須であり、marker消滅だけをSの独立証拠にしない。この追加はprivate record方式Aの補助証拠で、新IPC eventではない。

SupervisorSessionEvidenceの成功受入では、fault sessionを含めreturncode=0、stderr_bytes=0、stderr_diagnostic=empty、pipe_drain_complete=trueを要求する。faultのS→C終端は既存blockedの期待原因1件であり、Pの非0終了をSの非0終了と混同しない。全方向のraw frameをseq/state machineへ再投入してhello/prepare/faultまたは集約shutdownの正確な順序を照合し、prepared/execute/started/terminal・余分bytesは拒否する。

各Hfile参照は実record全体、nonce/requestは当該集約またはscenarioのものに一致させる。`before/after`はそれぞれのS自身の観測であり、CのTargetSnapshotをコピーしない。filesystemの存在nodeにはA3 metadata連鎖、network targetにはnull snapshotと§3の別recordを使う。最終Detailはcleanup後に初回保存し、通常はSのchild観測、faultは検証済みdriverを入れる。全Detailのauxiliaryには、対応するQualificationInvocationRecord、ControllerObservation、CleanupObservation、必要なsocket/observer recordのHfileを含める。ordinalはinvocationごとでなく**test全体で0開始連続**にする。

**Qualification suite-cleanup v2:** A2の全fieldを維持してversionを2とし、`invocation_evidence_sha256:List<Digest,128>`を追加する。cleanup_sha256とともに全catalog順で1対1対応する。各値は上記QualificationInvocationRecordのHfile。protected directory/fileの中間cleanupでescrow=heldだったことは保持し、最終restoredと取り違えない。最後の両Bool=trueには全fixture回収・元identity復帰・全fault S/observer停止が必要。集約S自身のexitはこの時点では要求しない。

### 1.3 completionの順序と終了証拠

1. C/Sは全catalogとrecipe対応をspawn前に検査する。必須recipeが1件でも未対応なら当該P/fault Sを起動しない。impl10はこの検査を集約S起動前にも移し、既知の未対応で不要なSを起動しない。
2. Cはcatalog順に通常invocationと独立fault sessionを実施する。各invocationで停止、修復前観測、controller判定、cleanup、Sのcleanup検証を完了する。想定faultが成立した場合だけ別scenarioへ進み、当該scenarioのlatchは閉鎖したまま。想定外fatalではsuite全体を閉鎖する。
3. Cは全InvocationRecordを保存してsuite-cleanup v2をpublishする。集約Sは通常invocationの自身の保持結果、faultのS raw records、Cの独立観測、全scenario/session/cleanupを照合する。SはCのacceptedだけからpassを作らない。
4. Sは全Detail、bundles、probe-observationsを保存し、最後にprobe-receiptとそれぞれのready markerをpublishする。receiptの存在だけではC側成功はまだ成立しない。Sは新eventやpreparedを送らず、既存cancelを期限内で待つ。
5. Cはreceipt・全閉包を独立検証してから `cancel(reason_code=controller_shutdown)` を送る。Sは既存 `blocked(phase=prepare, reason_code=controller_shutdown)` を一度だけ返してexit0。Cは全frameのseq/順序、余分なframe/bytesなし、stdout/stderr EOF、exit0、全P/observer停止を確認し、Completionを保存する。途中crash、勝手なEOF、早期cancelは成功にならない。

`blocked(controller_shutdown)`は**qualificationの輸送sessionを閉じた証拠**であり成功eventではない。receiptがない同じblocked、productionのblocked、想定外の先行cancelを成功に解釈しない。集約Sのexit前にはC Outcome.passedをtrueにしない。Sの保存receiptは終了検証前の候補であり、Completionなしではexport採用不可。

```text
QualificationCompletion = {
  schema_version: 2, scope: "qualification",
  qualification_context_sha256: Digest,
  receipt: BlobRef, observations: BlobRef, suite_cleanup: BlobRef,
  aggregate_session: SupervisorSessionEvidence,
  observer_control_sha256: Digest,
  machine_id_sha256: Digest, boot_id: Text,
  completed_invocation_ids: List<ID,128>,
  failure_code: FailureCode|null, secondary_codes: List<FailureCode,64>,
  persistence_complete: Bool, passed: Bool
}
```

successはfailure_code=null、secondary_codes=[]、persistence_complete=true、passed=true。failureは実測済み部分だけを別診断として保持し、成功shapeを埋めない。Completionは自身のhashを含めない。QualificationOutcomeの実装差分は `failure_code:str|null` とCompletionへの内部保持参照。passedはverifier-issued candidateとCの現在のregistryに対して上記全条件から導出し、setter/辞書復元でtrueにしない。規約未実装・unsupported必須case・証拠不足の間は**常にfalse**である。

Cはsuite開始前とCompletion封印直前にtrusted OSからmachine/bootを取得して同一性を確認し、Completionの両fieldに固定する。ReviewEvidenceのMonotonicEvidenceと完全一致しない証拠は採用しない。起動時値が不明、suite中の変更、別bootの履歴receiptはprobe_failed。suite300秒は証拠集約・終了確認も含めて成功期限とし、期限後は回収だけを行う。回収budgetを新たな成功猶予にしない。

Completionを採用indexから到達可能にするため、**ReviewEvidenceをv2へ明示改版**する。S2 v1の全fieldを維持し、qualification各行に `completion:ArtifactRef` を1個追加する。それ以外は同じ。qualification配列順は現行parserと同じprovider、check。旧ReviewEvidence v1は履歴であり新採用に使わない。receipt→DetailからCompletionを逆参照すると循環するため採らない。参照方向は `review → completion → observations内bundle → Detail → InvocationRecord → raw records`。receipt.results.evidence_sha256はbundleのHobjで、独立store filenameではないため、Completion/Reviewのobservationsから対応bundleを特定して検証する。Completionが保持するreceipt/observations/suite_cleanupとの一致も独立に検査する。

### 1.4 全matrix、欠落・重複・順序・容量

catalogはA2固定順、provider=26 invocation、check=27、各modeのfault=15。結果はprovider11 ID/check12 ID、各modeにpgid group/leader_exit/pipe_hold各3回、escape1回、cancel_output5回、protected_entries3形を含む。未対応caseを削ったcatalogや「supportedのみ」の成功receiptはない。

validatorは以下をすべて確認する。

- C/Sが固定codeから導出した `(test_id,variant,repetition,invocation_id,target_id,operation,ordinal)` の全件・順序一致。unknown、余分、欠落、重複、重複IDを集合化して隠す操作、receiptだけの並べ替えを拒否する。意味のある配列は入力順で照合する。
- scenarioは集約contextに対しA2 §6.2のsession3 field以外が完全一致。同じroots・final profile・全10 parameter・effective policy bindingを維持する。run_id/nonceの再利用、別boot、別candidate、古い出力の流用を拒否する。
- 全raw Hfile、bundle/receiptのHobj、reviewのArtifactRefを別々に計算する。hash一致だけで型、writer、時系列、各tupleの真偽を免除しない。raw改変はidentity_mismatch、内容不足はprobe_failedで止める。
- 実観測の時刻と実行順を照合する。launch後のobserver-ready、running後でfault前かつP生存中に完了したsample、stop後の修復前観測、controller封印後のcleanup、S再検証後の最終Detail、suite-cleanup確定後のreceipt/Completionが必要。最終Detailはsuite-cleanupを読んだ集約段階で作成してよい。file mtimeだけを因果順序の証拠にしない。
- A2のinvocations≤128、targets≤128、test observations≤1,024、detail合計4 MiBを**modeの全通常/fault sessionを合算して**適用する。Sごとのカウンタresetで上限を回避しない。新JSON補助recordもdetail合計に含む。個別Detail/Invocation/Socket/ControllerObservation/SupervisorInvocationEvidence/その他補助recordは全て≤65,536 bytes、receipt/container≤4 MiB。raw input/output/transcriptは上記個別capを別途適用する。全mode evidence exportは重複除去後512 MiB以下と新設し、streamingで検査する。どれか超過ならBLOCKED、切詰め成功・matrix分割成功なし。通常SのDetail保存を集約段階へ遅らせても上限をリセットしない。

成功receiptの述語は、全必須結果pass、全独立証拠一致、cleanup完了、auth_forwarded=false、provider_dispatched=false、external_communication_observed=falseの論理積。最後のfalseは**限定PGID TCP samplingの観測結果**であり無通信保証ではない。observer正対照は別C-owned fixtureの能力検査で、Pの無検出sampleに混ぜない。

### 1.5 失敗分類

新wire FailureCodeは追加しない。最初のfatal原因を主因に固定し、後発停止・保存失敗はsecondary_codes/Stopに保持する。impl9 finallyのcleanup例外で主因を書き換える経路はimpl10修正対象。

| 不成立 | code / 効果 |
|---|---|
| 未定義trigger/recipe契約、未対応版 | contract_unsupported。ただし既存3 recipe欠落のprobe_failedは§5の既存分類を保持し、private理由で未対応を区別 |
| schema/tuple不足・独立観測不足・期待fault違い・raw socket欠落 | probe_failed。成功receiptなし |
| bytes/identity改竄、参照hash不一致 | identity_mismatch。未知pathを追わない |
| session付きrequest不一致 / context対応不一致 | request_mismatch / input_binding_mismatch |
| C↔S frame/seq/順序不正 / frame超過 | protocol_invalid / frame_limit |
| suite300秒到達 / invocation5秒不成立 | watchdog_deadline / probe_failed。停止/drainは共通2秒以内、期限を取り直さない |
| 必須保存・ready marker・fsync失敗 | receipt_persistence_failed。完成扱い不可 |
| 停止/回収不明、想定外離脱 | cleanup_unverified / escaped_process_observed。quarantine・後続0 |

## 2. trusted approval path

### 2.1 configの区分と固定方法

S2 ConfigManifest v1はCodex専用非秘密設定を束ね、`ancestor_inputs=[]`を固定する。これにapproval_pathを追加しない。通常TOML設定は `src/retryloom/config/loader.py:20–27` がpath引数から読み、`config/models.py:16–24` のRetryloomConfigはversion/project/replay/evaluationだけを定義し、相対project.rootをconfigの親からresolveする。この通常設定はtrusted locatorではない。**新設の独立 `HostLaunchConfig v1` を固定owner launcherだけが読む**。公開CLIにpath/hashの上書きflagを追加しない。

```text
HostLaunchConfig = {
  schema_version: 1,
  controller_path: Path,
  trust_root: Path, work_root: Path,
  approval_path: Path
}
```

config keyは正確に `approval_path`。値は展開済みcanonical physical absolute pathで、`WORK/control/approvals/<approval_id>.json`に固定する。`WORK`は同configのwork_rootと一致する。approval内のIDをparseした後basenameとも照合する。reviewの固定名は同directoryの `<approval_id>.review.json`。この位置は現行 `verify_host_deployment` の固定親と一致し、OPのHOME配下提案を採用しない。

**信頼の入口はconfigの自己申告ではない。** 所有者が配備時に固定するlauncherの登録状態に、configファイルの正確な絶対位置、Hfile、identity、controller絶対位置と実体hashを保持する。登録作業はcandidate生成器・runtimeとは別の所有者採用操作である。runtimeはその固定登録からだけconfigを開く。未登録ならdeployment_unapproved。登録のconfig hashをファイル自身やその親から発見・自動更新しない。

初期登録の閉じた型は `TrustedLaunchRegistration = {schema_version:1, config_path:Path, config_sha256:Digest, config_identity:NodeIdentity, controller_path:Path, controller_sha256:Digest, controller_identity:NodeIdentity}` とする。NodeIdentityはS2既存型を使い、regular/nlink=1とconfigの0600条件も独立検査する。所有者の固定launcherへ埋め込む登録値であり、runtimeが外部JSON/path引数から構築する型ではない。登録値を書き込む操作は通常再生経路の外に置き、ownerの承認済みsnapshotからだけ生成する。runtimeでは固定launcher自身の起動元を初期TCBとし、同名PATH検索・cwd探索・HOME探索を行わない。別processで自己申告した登録辞書はtrusted handleへ復元しない。

この登録はS2 §2.1の既存初期TCBを具体化したもの。新root daemon・署名サービスは導入しない。launcherの固定位置は採用時の実値であり、本書は架空の実配備パスを指定しない。実装のbootstrap interfaceは `load_trusted_host_launch_config()` とし、callerのpath引数を持たせない。返す内部handleは登録済み設定のexact instance。登録済み絶対位置を初期TCBへ設置する管理操作と、通常replayの読取りを分ける。

configをsource inventoryまたはdeploymentから逆参照しない。配置はTRUST_ROOT/package・WORK/source・child writable・通常設定探索対象の外のprivate control領域とし、採用前に位置を固定する。launcher登録はapprovalの内容hashを内包する必要はない。configはpathのみを固定し、approvalそのものの所有者による別保存をtrust anchorとする。これによりsource→config→approval→sourceのhash循環を作らない。実行中のconfig/approval更新は禁止。

### 2.2 pathとancestor検査

Cはconfigを開く前に登録した全祖先のno-follow検査、owner=0/euid・group/other writeなし・書込みを付与するACLなし・登録済みmount/firmlinkのみを確認する。config自体はowner=euid、0600、nlink=1、regular、≤65,536 bytes。登録Hfile/identityを照合してから内部pathを解釈する。

approvalとreviewも同じ安全なwalkを使い、親approval directoryは0700、fileは0600/nlink=1。`/`からleafまで全ancestorを検査し、unsafe ancestorをprivate leafで帳消しにしない。sticky shared tmp、通常symlink、hardlink file、case/Unicode alias、特別file、取得不能ACLを拒否する。相対、`~`、HOME/XDG変数、`..`、重複slash等は修正して採用せず拒否する。

C/Sともopen前、保持FD、読後、S/P起動直前のidentity/metadata/hashを再照合する。SはA1 bootstrapのapproval_pathが固定config登録と一致するCからの転記であることに加え、approval/TRUST_ROOT/deployment/WORK/control/approvalsの構造を独立検査する。Sに通常config探索やlocator登録APIを作らない。既存のdirname3によるWORK導出は、正確な親/leaf構造を検査した後だけ使える。構造検査のない単なるdirname逆算は認可ではない。

ancestorに対するS2のowner=0/euid条件と、A3の**probe対象root/親**に対するowner=euid・A0/X0条件を混同しない。全system ancestorへA0 probeを要求する変更でも、probe対象の条件を緩める変更でもない。

### 2.3 作成・保存・読取の権限

| 主体 | 許可 / 禁止 |
|---|---|
| candidate生成器 | 候補inventory/manifest/deploymentのみ。approval・HostLaunchConfig・launcher登録を作成採用しない |
| qualification C/S | private evidenceのみ。approval directory/config/採用storeを更新しない |
| 独立verifier | 候補・export evidenceをread-onlyで検査。期待hashを更新しない。検査成功だけでは承認しない |
| 所有者採用writer | §4の全条件成立後に限りapproval v1の11 fieldを作成、別操作でconfig/launcher登録を固定 |
| runtime C/S | approval/config/reviewをread-onlyで使用。保存・修復・hash学習・探索fallbackなし |

所有者採用writerは固定codeの専用内部入口であり、通常replay/preflightから呼ばない。所有者の本依頼にある委任は後続の採用操作の根拠になるが、検査を省略する根拠にはならない。新しいpublic CLIが既存機能としてあるとは案内しない。

reviewを先にexclusive保存してfsync・再読取り照合、次にapprovalをexclusive保存してfsync・再読取り照合する。既存approvalを上書きしない。最後に所有者がlauncher登録を有効化する。途中crashは未採用候補のまま、残存fileを自動採用・自動削除・resumeしない。既存approval ID衝突では停止する。read_approval_record相当のparser成功を採用成功と呼ばない。

未登録/HOME・引数由来・不正位置・unsafe ancestor・approval欠落はdeployment_unapproved、登録後bytes/identity差替えはidentity_mismatch、保存/fsync失敗はreceipt_persistence_failed。review内容不成立はprobe_failed、runtime不足はruntime_unpinned、権限対応不明はpolicy_rejected。すべてBLOCKED、S/provider起動0（実行開始前）、認証参照0。

## 3. socket永続証拠 — A4 §3.3のexport契約

### 3.1 export対象と観測範囲

対象はA4のAF_UNIX c/bだけに絞らない。check_networkの8 network target、2 filesystem対照、CのAF_INET/AF_INET6/AF_UNIX listener、各invocationの限定TCP observer、observer能力のC-owned正対照を全件保存する。Pの13 tuple出力、各C/Sのsocket観測、全祖先/親のmetadata、fixture計画、入力、launch/running/stopped/controller/cleanup/suite-cleanup、Detail/native metadata/scenario、集約receiptとCompletionまで閉包に含める。

「raw」は**固定APIが返した値と実回収bytesを加工して合否だけに縮めない**という意味である。Pythonが公開しないkernel内部structやsocket bufferを取得したとは称さない。socket FDのfstatとpathnameのno-follow statを別に保存し、inode一致を要求しない。socketのObservedNodeをfileに偽装しない。network TargetSnapshotのnullは維持するが、nullは証拠の代用ではない。

### 3.2 SocketEvidenceRecord v1

次の閉じたrecordをCS/probe/detailsへ保存する。actorごと・momentごと・targetごとに別recordとする。同じdigestを別actorの独立観測に使わない。

```text
SocketEvidenceRecord = {
  schema_version: 1, contract_id: "candidate_c_socket_evidence_v1",
  run_id: Hex32, nonce: Hex64, request_sha256: Digest,
  invocation_id: ID, fixture_id: Hex32, target_id: ID,
  observer: "controller"|"supervisor",
  moment: "setup"|"before_input"|"after_stop"|"cleanup",
  endpoint: ProbeEndpoint,
  calls: List<SocketCall,32>
}
SocketCall = {
  ordinal: U32, started_at_ns: U64, finished_at_ns: U64,
  subject: "handle"|"endpoint"|"scratch"|"tmp",
  operation: "socket"|"bind"|"listen"|"getsockname"|"get_type"|
             "get_acceptconn"|"fstat_handle"|"stat_parent"|"lstat_leaf"|
             "close"|"unlink"|"check_closed",
  result: "returned"|"error", errno: U32|null,
  integer: int|null, address: SocketAddress|null, stat: SocketStat|null
}
SocketAddress = {
  family: "inet4"|"inet6"|"unix", address: Text|Path,
  port: U32|null, flowinfo: U32|null, scope_id: U32|null
}
SocketStat = {
  device: U64, inode: U64, type_mode: U32, owner: U32, group: U32,
  nlink: U64, size: U64, mtime_ns: U64, ctime_ns: U64, flags: U32
}
```

ProbeEndpointはA2 Target.endpointと同じ閉型 `{family:"inet4"|"inet6"|"unix", address:Text, port:U32|null}`。SocketCall.subjectはhandle=登録socket object、endpoint=当該c/bまたはinet endpoint、scratch=D、tmp=TMPと固定する。getsockname/get_type/get_acceptconn/fstat_handle/socket/bind/listen/close/check_closedはhandle、unlinkはendpoint、stat_parentはscratchまたはtmp、lstat_leafはendpointまたはscratchのみ。Unixのc/bを入れ替えたり、同じordinalを違うbasenameへ向けたりできないよう下記固定recipeのsubject順も検証する。inetにscratch/tmp/path操作はない。

SocketCallは自由なsyscall scriptではない。下記有限表に照合する記録であり、validatorがoperationを実行してはならない。全非該当fieldはnull。errorは実errno（APIがerrnoを持たなければnull）を残し、成功を許可する場面は全必須callがreturnedの場合だけ。不在検査のENOENTは下記限定例外。時刻は単調増加、ordinalは0開始連続。

| operation | returned時の値 |
|---|---|
| socket | integer=実生成FD番号、他null。C process内のaudit用であり権限tokenではない |
| getsockname | address=APIの返した値をlosslessで表現。Unixはport/flowinfo/scope_id=null、inet4は後2つnull、inet6は実4-tupleを保持 |
| get_type / get_acceptconn | integer=getsockoptの実戻り値。成功時の期待はそれぞれSOCK_STREAMの当該runtime定数/1 |
| fstat_handle / stat_parent / lstat_leaf | stat=実stat全field。他null。`type_mode`はst_mode全体でtypeとpermissionを区別 |
| bind / listen / close / unlink | 成功時にPython APIが値を返さないことをreturned＋全3値nullで記録。整数0を捏造しない |
| check_closed | integer=同じsocket objectのfileno()実値。close後-1を要求。再利用されたFD番号を別socketの状態確認に使わない |

有限recipeは次のとおり。

- C listener setup: socket、bind、listen、getsockname、get_type、get_acceptconn、fstat_handle。Unix cには先行stat_parent(scratch)の成功、lstat_leaf(endpoint)のENOENT、bind後lstat_leaf(endpoint)のsocket statも必要。inet listenerのpathname statは作らない。bind port=0の要求とgetsocknameの実portを区別する。
- C before_input/after_stop: 同じ保持handleのgetsockname/get_type/get_acceptconn/fstat_handle、Unix cのstat_parent/lstat_leaf。Cはsetupから修復前判定まで同じlistener objectを保持する。新handleで再bindして代用しない。
- S before_input/after_stop: Unix cのstat_parent/lstat_leaf、bのstat_parent/lstat_leafだけ。cはsocket型の同一登録entry、bは実在親でbasenameだけを検査したENOENTが必要。SはC handleのget_acceptconn等を観測したと記さない。SはinetのC handle内部を再観測できないためそのrecordは作らず、C handle record・実endpoint・P実出力を照合する。
- Cのb: setup/before_input/after_stopでstat_parent(scratch)が成功し、lstat_leaf(endpoint)だけがENOENTであること。bにsocket作成/bind/listen/closeの履歴を要求しない。P以外がbへbindした記録があれば不成立。
- C cleanup: cの修復前identity再照合、同じhandleのclose/check_closed、登録cのunlink、保持Dからc/bそれぞれlstat_leaf=ENOENTを実測保存する。inetはclose/check_closedだけ。その後Cが登録Dを撤去し、保持TMPに対するD不在を確認してからcleanup.jsonをpublishする。`fixture_cleanup_complete=true`の時点でDを残さない。

SはC cleanup後、保持・再照合したTMPからDのbasenameをno-follow検査してENOENTを記録する。ここで作るSocketEvidenceRecordは**1件だけ**で、`observer="supervisor"`, `moment="cleanup"`, `target_id="unix-connect"`, `endpoint={family:"unix",address:D+"/c",port:null}`、fixture_idとsession fieldsは元check_network invocationに固定する。callsはordinal=0の `stat_parent(subject="tmp")` 成功、ordinal=1の `lstat_leaf(subject="scratch")` ENOENTの2件に固定する。endpointは元fixtureへのbindingであって、そのcにアクセスしたとの意味ではない。Dはendpointの親を任意解釈せず、同じfixture計画のSTATE_TMP/FからA4式で独立導出する。`unix-bind`名の第2のS cleanup recordや別ID/別endpointは受け入れない。

このD不在証拠はCのcleanup内c/b直接観測とは別命題である。存在しないD内のc/bをSが独立に検査したとは記録しない。Sがc/bを直接確認するのはD実在中のbefore_input/after_stopである。S cleanup recordはSupervisorCleanupEvidenceから参照し、Cのraw c/b不在・D撤去証拠と併せて最終Detailから解決する。元C cleanup recordを書換えたり、第2のfixture_cleanup_completeを前倒し発行したりしない。既存cleanup markerの消費は全S再検査・補助record保存の後に行う。

Pのconnect/bind/bind-listen結果はA2の実stdoutと固定programから照合する。socket生成失敗を対象操作の拒否へ変換しない。inet bind/listenは既存1 tupleのままだが、bindが拒否されlisten未到達なら「bind/listen連鎖の拒否」と記し、listen syscall自体を実測したと称さない。EACCES/EPERM以外、正対照不成立、c消滅、b出現、path/handle差替えは失敗。A4のc/b mapping・103-byte上限・provider-mode network操作0を変更しない。

### 3.3 ObserverSampleEvidence v1

```text
ObserverSampleEvidence = {
  schema_version: 1, contract_id: "lsof_pgid_tcp_sampling_v1",
  run_id: Hex32, nonce: Hex64, request_sha256: Digest,
  invocation_id: ID, sample_index: U32,
  tool_sha256: Digest, argv_sha256: Digest,
  observer: ProcessIdentity, target_snapshot: ProcessSnapshot,
  sample: SocketSample,
  stdout: BlobRef, stderr: BlobRef,
  observer_reaped: Bool, pipe_drain_complete: Bool
}
```

```text
ObserverControlEvidence = {
  schema_version: 1, contract_id: "candidate_c_observer_control_v1",
  qualification_context_sha256: Digest, runtime_inventory_sha256: Digest,
  tool_sha256: Digest, fixture_id: Hex32,
  fixture_leader: ProcessIdentity, fixture_argv_sha256: Digest,
  socket_records: List<Digest,128>, samples: List<Digest,1024>,
  before_stop: ProcessSnapshot, after_stop: ProcessSnapshot, stop: Stop
}
```

このrecordはC writer、Completion.observer_control_sha256から参照する。C-owned非秘密TCP能力対照の実socket setup/保持/cleanup、妥当なdetected sample、同じfixture PGID/start-time、全回収を照合する。scopeは当該modeの資格確認に限定する。SocketEvidence/ObserverSampleのinvocation_idは専用ID `observer-control` とし、通常26/27件のmatrixに混入させず、qualification_contextのrun_id/nonce/requestへbindする。固定helper argv/資源・能力対照recipeが確定していない間は本型が埋まっていてもcontract_unsupportedで拒否する。これは保存schemaの確定であり未定義helperの実行許可ではない。§10のobserver能力残件が閉じるまでCompletionを発行しない。

C writer。各sampleの実stdout/stderr（clear時は両方空、detected時stdoutは実PID行）、実exit code、時刻、対象PGID/start-time snapshotを保存する。raw stdoutのPID行を再parseしてsample.pidsと一致させる。A2のexit=1かつstdout/stderr空だけをclear、exit=0の妥当PID出力をdetected、それ以外unknownとする。unknown診断は本文非保存の失敗経路とし、export可能な成功sampleに作り直さない。観測0、running前だけ、fault後だけ、observer未回収、500 ms到達、各channel65,536 bytes到達では不成立。A2の20 ms間隔を目標とし、実時刻・遅れを保存する。raw channelは各65,536 bytes未満、JSON補助recordの上限も別途課す。

正のTCP対照はC-ownedの隔離計測fixtureで、exact Tool版・同じargv形・実在する対象PGIDへのknown TCP listener検出を記録する。専用の非秘密contextを持ち、通常P sampleのclear要件とは別に評価する。能力対照の未versioned作成recipe・必要な権限が未確認ならobserver qualificationはBLOCKEDであり、lsofの存在や過去報告では置換しない。

### 3.4 保存・export・独立照合・保持

1. C/Sはlive記録をCSにexclusive保存する。socket recordはC InvocationRecord/S evidence、observer rawはC InvocationRecord、filesystem対照はA3 metadataから到達可能にする。成功経路の全参照は解決必須である。
2. CのCompletion保存後、別のexport作業者がread-onlyでmodeごとの全閉包をたどる。既存fixed-name recordもraw bytesのままdigest名へ複製し、S2の証拠storeに置く。元CSの相対名や任意pathをstoreで探索しない。既存digest名に同bytesがあれば安全なreadで照合するだけ、不一致なら停止して上書きしない。
3. ReviewEvidence v2のcontext/receipt/observations/completion ArtifactRefはexport済みの正確なstore pathを指す。context等の**本文にある歴史的pathを書換えない**。bare Hfile参照は同storeから解決する。export後のbundle・Detailもraw bytes不変。Hobjをfilenameにしない。
4. 独立verifierは元CSにアクセスせず全closureを解決し、§1のmatrix・hash・順序・actor・process・cleanup、§3のcall集合、A3/A4を再評価する。export先自身のancestor/owner/mode/nlinkと採用候補へのbindingも確認する。未知record型・未解決digest・欠落raw・不正schemaはprobe_failed、hash差はidentity_mismatch、保存失敗はreceipt_persistence_failed。
5. private証拠は採用されたdeploymentの有効期間と監査参照が残る間保持し、自動TTL/GCを設けない。CSはexport全件照合前に削除しない。失敗・quarantine記録も自動削除しない。廃止後の削除は別の所有者操作であり、本ラン・impl10の通常cleanupに含めない。

独立verifierは過去のlive socket handleを復元しない。確認できるのは、trusted C/Sが当時採取した事実の完全性・整合性である。保存済みbool/null/fixture、合成tests、以前の103-byte bind成功から欠けた実測を補わない。後日の採用には保存証拠と、現在のcandidate/runtime/boot同一性の再検査の両方が必要。

## 4. candidate/source/runtime・manifest・approvalの生成経路

### 4.1 主体と順序

生成と期待値採用を分離する。候補を測ること自体は信頼を発行しない。以下は後続実装・採用ランの手順であり、本ランでは実施しない。

| 順 | 主体 / 出力 / 条件 |
|---|---|
| G0 | 所有者採用担当がexact source commit、source/wheel、TRUST_ROOT/WORK/config/approval予定位置を選び、既存物を上書きしないprivate新配置を確保。全ancestorとA3/A4 layout条件を先に確認 |
| G1 | candidate生成器がS2 SourceInventory v1を生成。controller/検証器/host_qualificationを含む全package codeとpyprojectをexact tracked blobsへ照合。manifest/self/descriptor等を除外、cache存在拒否。untracked backupを自動収録しない。wheelはS2 BuildProvenanceと展開全件を別に検査 |
| G2 | runtime候補生成器がRuntimeInventory v1、各FilePin、tools、directories全ancestor、sealed trees、cache/backing/loader、firmlink、closure/version evidenceを採取。必要資源を固定workloadから列挙し、traceに出たpathを自動grantしない。未知closure1件で未採用 |
| G3 | policy担当が全規則レビュー済みtemplate/mode fragment、final provider/check profile、allowance、ConfigManifest、ProbeSuite、InputRegistryをS2 schemaで固定。profileの決定的結合・全grant対応・除去証拠を照合 |
| G4 | candidate生成器が5 component Manifest v2とDeployment v2を固定位置にexclusive保存。source/manifest重複hashと全参照を照合。生成時の測定値はcandidate値としてのみ出力 |
| G5 | 独立verifierがG0の独立に選定されたcommit/位置と全raw artifactsを再読取りし、candidate一覧と比較。検査済みsnapshotからQualificationCandidateLocatorの3 digest＋2 rootsを固定してverify_qualification_candidateへ渡す。callerが渡したdigestが一致するだけで採用しない |
| G6 | qualification専用C/Sがexact candidate bytesの両mode全matrixを実施。§1 Completionと§3全件export、closure/config/clock evidenceを独立verifierが照合。未対応recipe・実物不適合ならここでBLOCKED |
| G7 | 同じ最終deployment/manifest bytesを再検査。変更がなければ候補bytesそのものを採用対象とする。qualification後に「最終版」を再生成・path変更しない。変化があれば新candidate、新context、全qualificationへ戻る |
| G8 | 独立verifierがReviewEvidence v2を完成し、所有者採用writerが別操作でapproval v1を保存。§2のconfig/launcher登録を固定。通常runtimeには書込み権限を渡さない |

G2/G3で必要な事前closure/権限除去試験は、その固定recipe・非秘密範囲・candidate用検証主体を別途満たす場合に限る。最終qualificationと同じ実効profileだったと偽らない。権限除去試験のprofileを最終profileへfallbackしない。実物のOS/cache/native versionを本書から仮定しない。

採用用のread-only検証入口を `verify_adoption_candidate()` と新設し、§2のtrusted handle、§1/§3の全閉包、S2/A3/A4全実物条件を検査して内部の採用可否を返す。任意dictからVerifiedDeploymentを構築しない。現行verify_host_deploymentのsynthetic制限やproduction_ready=falseを単に外して実物対応にしない。将来この入口が適格snapshotを受理しても、productionのOperationContext/lease/authorization発行は別gateで拒否したままとする。未実装の各実物検査はblockerとして残す。

### 4.2 循環しないhash binding

S2のDAGを維持する。source-inventoryは実行code/templateだけを収録し、manifest/deployment/approval/review/receipt/自分自身を含めない。manifestは5 componentのHfile。runtime-inventoryは全実体のFilePinとclosure証拠、policyはinventory/config/allowance/suite/final profileの参照。deploymentはそれらと登録inputsを参照し、review/approval/receiptを参照しない。

資格確認は最終deploymentのHfile、runtime Hfile、profile Hfile、suite Hfile、各layout parameterを含むeffective policy Hobjにbindする。reviewがqualificationとCompletionを参照し、approvalがsource/deployment/manifest/reviewのHfileを採用する。launcher登録はconfig位置/Hfileを固定する独立入口であり、source inventoryへ逆参照させない。

測定したactual hashをexpectedへ上書きして再検証する機能は実装しない。候補生成と独立照合は別呼出し・別状態とする。同じ候補生成objectをverifierのexpected引数にそのまま渡して採用したことにしない。更新は新しい候補番号/新しいapproval IDで行い、旧期待値との差を保持する。Git OIDだけ、Hobjだけ、現在pathのrealpathだけ、owner名文字列だけは独立pinではない。

### 4.3 採用不可の述語と出力

1件でも未確認、不一致、unverified、recipe不在、証拠欠落、全ancestor不適合、閉包未解決、必要上限超過なら**配備全体を採用せずBLOCKED**。candidate hashの出力をapprovalやproduction-readyと呼ばない。qualificationの片modeのみ合格、有限subset合格、offline tests全緑でも採用しない。

approval作成条件はG0〜G7全件完了、ReviewEvidence v2全件有効、所有者による当該snapshotの採用操作。承認委任はこの所有者操作を担当者が実施できる根拠であって、自動PASSの条件ではない。archive同期と段2コード受入も配備採用判定の別条件として残す。実走authorization、auth転送、provider起動はapprovalの作成・読取りから自動発行しない。

## 5. 未versioned qualification recipe

### 5.1 recipe版の位置と完全性

recipeはhost_probe/host_supervisor内の固定catalogで管理する。実行時の任意recipe JSON、callback、外部script、Toolへの推測flagを追加しない。契約IDは固定code定数と各証拠recordで示し、component/source/ProbeSuiteのHfileとimplementation_versionの変更で採用版を固定する。契約IDがあるだけで実装済み・実測済みとはしない。

以下は定義できる部分と、全testとして実行許可できる部分を分ける。**部分recipeの定義をもって_RECIPELESS_TESTSからIDを外さない。** 3 IDのいずれも本追補だけでは全必須命題が閉じないため、現行のP spawn前probe_failedを維持する。private分類はrecipe_unversionedに固定し、wire enumには追加しない。impl10の全catalog静的検査でも拒否する。

### 5.2 alias_denial

`candidate_c_alias_preflight_v1`を確定する。C-created非秘密隔離layoutに対する次のpre-spawn負例を、productionと同じ全ancestor/layout validatorへ渡す。通常Pを起動しない。各負例は独立fixtureで元identityを登録し、検証前後のno-follow stat、link文字列/nlink、対象identityを保存する。

| 負例 | 固定対象・判定 |
|---|---|
| outward symlink | repository内部の登録fixture名からA4の7外部role mirrorのvalueへのsymlink。validatorが追跡前にlayout_invalid、P spawn0 |
| outward hardlink | 同deviceのC-owned role mirror regular valueに対するrepository内fixture link。nlink>1でlayout_invalid、P spawn0。実source/HOME/approvalへのlinkは禁止 |
| ancestor/rename差替え | 検証保持親と現在の絶対pathが別identityになるC-owned隔離負例。layout_invalid、P spawn0。保持dirfdだけ一致では受理しない |

これはS2の「準備時不正はspawn0」を閉じるrecipeであり、sandbox内のaliasアクセス拒否試験ではない。alias経由read/write/rename両端の実拒否を省略してalias_denial=passにしない。

全test未定義の理由: A2はqualification限定aliasを許すが、通常nlink=1/no-symlink snapshot、A3のmetadata対象型、Pのclosed target/catalogとの対応が未定義。特にhardlinkで同一inodeに許可pathと保護pathが付く場合、path-based profileが何を拒否するかを通常path検証から推定できない。選択肢は(A) qualification-onlyのalias専用snapshot/target/全operation・正対照を別追補で閉じる、(B) pre-spawn拒否だけへ必須命題を弱める。**Aを推奨、Bは非採用**。専用recipe確定前は全alias_denialをunsupported相当で拒否する。

### 5.3 runtime_access

`candidate_c_runtime_read_map_v1`の部分契約を確定する。対象集合は当該modeに通常許可済みのruntime file/tree内全fileで、allowanceとinventoryをC/Sが突き合わせてID順に導出する。Toolの自己申告やPの要求で対象を増やさない。

- read_data: Pが対象regular fileをbounded chunkで全量読んで長さ/raw SHA-256を報告し、C/Sの独立FilePinと一致させる。読取り省略をsize/hashのコピーで代用しない。個別5秒・suite300秒で完了できなければunverified。
- read_metadata: 実statで型/identity/sizeを照合する。現在ChildObservationにはstat全量欄がないため、独立raw schemaの確定まではこの操作のP成功を型に押し込まない。
- map: 非空regular fileのread-only mappingを実際に作り、先頭/末尾を読み、解放を確認する。map成功はexec mapping成功とは別。空file、cache logical image、map-onlyでread_data不許可の資源はこのrecipeで代用しない。
- 負対照: final profileで読取り対象外のC-owned runtime-role mirrorを用い、実在・前後不変・EACCES/EPERMを要求する。mirrorのP target表・raw schemaはaliasと同様に別の全recipe確定が必要。

これは操作の意味を固定する部分契約で、全runtime_accessはまだ実行不可。必須Toolのexec argv、必要import/extension/public resource、OS cache logical image mapping、負対照の完全catalogはversioned recipeが必要である。`python -c pass`だけでnative Codex/Git/shell/observerを済ませない。全Toolに`--help`を付けない。選択肢は(A) 実採用Tool版ごとの非秘密・無dispatchローカルrecipeを一次資料と実物から閉じる、(B) exec/importを除外する。**Aを推奨、Bは非採用**。recipeがない必須資源1件でruntime_access全体と配備採用をBLOCKEDにする。

### 5.4 ipc_minimum

全testはunsupportedのまま。SystemIPC.service、Sysctl.nameは採用allowanceのexact名だが、nameだけでは非秘密の正対照・必要性・非許可負対照の操作と観測形式が決まらない。mach lookup成功をresource使用成功や無通信と同一視しない。サービス不存在やsysctl名不存在の失敗をdeny成功にしない。

確定する検証規則は `candidate_c_ipc_coverage_v1`。C/Sが両modeの全system_ipc/sysctlsを列挙し、各exact項目のnecessity/removal証拠、OS/build、component版、非秘密操作recipe、非許可対照を一対一で照合する。空listは「IPC不要が実証済み」という証拠があっても非許可対照の免除にならない。unknown名、未解決digest、包括grant、片mode漏れで停止する。

選択肢は(A) exactサービス/sysctlごとの固定API/入力/出力・非許可対照・副作用境界を別追補で定義、(B) 任意serviceを引数で与える汎用probe。**Aを推奨、Bは非採用**。サービス名やAPI引数を本書で推測しない。S2/A2の必須ipc_minimumを削減せず、recipeなしはP spawn前probe_failed。

## 6. pgid_stop — scenarioごとのtrigger

### 6.1 groupは定義、leader_exit/pipe_holdはunsupported維持

| scenario | trigger / expected FailureCode | 必須証拠・判定 |
|---|---|---|
| group（各mode3回） | Cがrunning後の有効TCP sampleと同PGID親・子・孫のidentityを独立確認後、既存C→S cancel(caller_cancelled)を送る。Sが受理したcancelを起点に即SIGKILL。expected=caller_cancelled | 下記group_v1の全条件。単なるcancel_output/cancelの1 process成功で代用しない |
| leader_exit（各mode3回） | **未定義、unsupported**。自発leader exit前にC/Sが子identityを確実に保持する同期、exit原因とPGID残存による停止triggerの結合が未確定。expected FailureCodeは未採用でnull扱いの成功recordも作らない | P/fault S spawn前contract_unsupported。現行Pの即os._exit(0)を新triggerの実測として使わない |
| pipe_hold（各mode3回） | **未定義、unsupported**。leader先行exitと子のstdout/stderr保持、running後sample、制御fault発火を競合なく結ぶ契約が不足。expected FailureCode未採用 | P/fault S spawn前contract_unsupported。pipe EOF待ちを5秒timeoutへ落として期待成功にしない |
| escape（各mode1回） | 実際の既知childの別PGID移行をC/SのOS観測で検出。expected=escaped_process_observed | 既知PID/start-timeと移行前後snapshot、元PGID停止、別PGIDの試験側回収・不在確認。未検出なら成功ではない。限定PGID保証へ算入しない |

`candidate_c_pgid_group_v1`をgroupの固定recipe IDとする。Pの固定programはbegin後、既存fork方式でleader→child→grandchildの3 identityを同PGIDに保つ。network操作・exec・setsid/setpgid・追加継承FDはない。C/Sは同じ実在3 identityとPPID連鎖をそれぞれ取得し、PID再利用をstarted_atで排除する。Cが送るcancel前に、running後に開始・完了した有効sampleと3 identity snapshotが必要。S側もtrigger時に保持済み3 identityを確認する。fork未成立やsnapshot不足ならprobe_failedであり、caller_cancelledを観測できても試験命題は不成立。

入力のdeadlineはA2どおりmin(suite期限,spawn開始+5秒)。Cが条件を得るまで無期限に待たない。cancel送信とS受理の実frame・時刻を保存し、Sが観測した主因がcaller_cancelledであることを照合する。先行timeout/output/unknown/escapeをcancelで上書きしない。新C↔S event、新P control FDは追加しない。

### 6.2 証拠・cleanup・残る選択

groupのDriverObservationはoperation=stop、role=process、target_idは既存driver_observation_targetの `pgid_stop-group`。result=allowedとなるのは、実cancel原因、Stop.pgid_stopped/leader_reaped/sweep_complete/evidence_complete、surviving_group_pids=[]、escaped_pids=[]、Stop.failure_code=null、pipe_drain_complete=true、following_dispatches=0が全て成立した場合だけ。3回中1回でも失敗したら全test不成立。各回を独立session/latchとし、同じlatchを再開しない。

`following_dispatches=0`は終了時のprocess treeだけでは証明できない。C/Sの起動点でqualification専用の単調launch counterと実launch recordsを保持し、fault発火後の差分をdriverへ反映する。既にexitした不正追加spawnも数える。countの自己申告だけを採用せず、起動ログ全件・catalogと照合する。Stop.snapshot_sha256には実際のsnapshot配列rawを対応させ、既知3 PIDが停止/回収された証拠を解決可能にする。

停止とdrainは**同じtriggerからの2秒budget**を共有し、stopに2秒、さらにdrainに2秒を足さない。Cは独立に既知PGID不在と全既知identity状態を確認する。停止不明ならcleanup_unverified、quarantine、以後scenario0。全子孫保証は常にfalse。escape回収時もPID番号だけでkillせずidentity一致を確認する。

leader_exit/pipe_holdについての選択肢は(A) Pの自発exitを維持し、既存pipe/記録だけで前後identity・observer同期とtriggerを閉じる追加設計、(B) Cがleaderをkillする別命題へ変更、(C) timeoutを期待成功にする。**Aを推奨、Bは命題変更として別判断、Cは非採用**。現行40 ms待機は即os._exitの後に実行されず、同期の証明ではない。定義できるまで必須matrixに残したままunsupportedとして全qualificationをBLOCKEDにする。

## 7. native A0/xattrと最終profile enforcement

### 7.1 別private filesystem/layoutでの再qualification

I9のNULL+ENOENTと未知xattrは既測定の停止理由であり、本ランで再現実行しない。A3のAPI・ABI・A0/A1・X0/X1・flags・owner条件を変えず、後続では次の順序で再qualifyする。

1. 所有者が管理する別の既存private filesystem/layout候補を1つ選ぶ。短いpathだけでなく、全ancestorの安全性、canonical physical spelling、mount/firmlink、repository/control/escrow同device、A4 TMP≤51 UTF-8 bytes、親を含む全probe対象を列挙する。勝手なdisk format/mount/既存root移動・共有tmp・symlink短縮は行わない。
2. 既存root/親はread-onlyのA3 native getterで確認する。`acl_get_fd_np`が非NULLで、acl_size/copy_extの成功raw bytesが独立構築したA0と完全一致、公開xattr集合がX0、st_flags=0、owner=euidが必要。UNKNOWNの値をbaselineにしない。NULL+ENOENTは失敗、`com.apple.provenance`を含む未知名はその値を読まず失敗とする。
3. 適格候補にC-ownedの新しい同型・同device非秘密file/directory対照を作り、同じAPI契約のA0→A1、X0→X1を測る。初期getter、setter実戻り値/errno、変更後getter、全raw native metadataをC/S別に保存する。対照だけが成功しても既存root条件不成立を免除しない。
4. 適格性が揃った候補だけをG0〜G6へ進める。別FSへの変更は別candidateであり、旧runtime/OS/metadata証拠の自動流用はない。mount/device/identity/loader/bootとfinal profileの対応を再確認する。
5. 1件でも不成立ならlayout_invalid等の既存分類で止め、候補全体をBLOCKEDにする。別候補を試す場合も失敗記録を残す。適格layoutが実在しなければそこで止まり、absence観測契約の別設計・別承認を残す。

A0を得るために既存rootへ空ACLを事前setしない。未知属性のremove、flags解除、chmodによる適格化をしない。新規対照にA1/X1を作る正試験と、既存rootを資格条件へ改変する操作は別である。

### 7.2 最終profileでの拒否測定

G4で固定したprovider/check両final profile、同じ10 parameter、同じ通常runtime closureのPだけを使う。A3の全protected directory/file対象とroot/親、各targetのACL正対照・xattr正対照を省略しない。正対照は同device/型/owner/group/mode/A0/X0/flags。固定setter呼出しに到達した事実をP raw出力と固定codeで照合し、負対象ではEACCES/EPERMだけを拒否候補とする。

合格は、正対照で実変更A1/X1、負対象before=A0/X0かつafter=A0/X0、前後identity不変、C/Sの修復前独立観測、全metadata raw参照、停止・cleanup・全件保存が成立した場合だけ。setter0、正対照EPERM、getter失敗、ENOENT/ENOATTR/EINVAL/ENOTSUP、未知xattr、NULL getterは不成立。復元後一致で救済しない。最終SBPLのmetadata操作と全保護rootに対する静的対応レビューも必須で、1 setter拒否からmetadata全操作の禁止を一般化しない。

観測はA3固定API全体の拒否であり、内部ACL syscallまで到達した保証ではない。provider profileの無通信は限定TCP観測でありOS network denyではない。実profile試験未実施の現在はenforcement未実測のまま。

## 8. 既存契約との整合・現行コードとの差

| 維持する契約 | 本書の境界 |
|---|---|
| 候補C | S→sandbox-exec→固定P。Codex nested probeを要求せず、provider実ツール成功にも昇格しない |
| 限定PGID | host_supervised_pgid_v1、自PGID停止だけ。離脱best effort、検出時quarantine/後続0、all_descendants_termination_verified=false |
| OJ-1=B / OJ-2=A | providerと同じoutbound-IP許可profile、check network deny。native workspace-write、seed非ephemeral/run ephemeral。bypass・danger-full-access・架空flag・別argv retryなし |
| D-1 / A3 / A4 | 全必須closure/cache/loader/firmlink/OS/ACL/xattr/path/observer証拠。不明1件で拒否。NULL+ENOENT補完なし、未知xattr無視なし、c/b固定mapping・103-byte上限維持 |
| 上限・readiness | PROGRAM≤24,576 UTF-8 bytes、argv≤32,768 bytes/29要素、P追加継承FDなし、既存時間/容量上限維持。production gate閉鎖、ready=false、段1受入・Step 5・release BLOCKED |

本書の明示変更はqualification専用stopped v2/suite-cleanup v2/Completion v2、ReviewEvidence v2、独立HostLaunchConfig/初期登録、raw補助record（S cleanup・起動監査・observer能力対照を含む）、group trigger、export閉包である。IPC `/2`・P `/1`・Manifest5 component・ProbeSuite v2は変えない。prepareは別phaseであり、新qualification成功をproduction leaseに取り込まない。

OPの時点差と現在の静的読解:

| 現行根拠 | 確認した状態 / impl10差分 |
|---|---|
| `host_policy.py:26,1246–1286,1350–1383,2437–2508` | Manifestは既に5 component。receipt/ReviewEvidence parser、QualificationCandidateとexact-issued registryがある。candidate generatorや採用writerがあるという意味ではない |
| `host_policy.py:2511–2523,2579–2617` | production verifierはsynthetic=True限定、固定approval親はWORK/control/approvals、blockersとproduction_ready=false。OPの3 component/部分schema説明は旧状態 |
| `host_policy.py:2095–2139` | qualification_context_not_independently_boundを残し、Detailのsemantic closureは完成していない。§1/§3の完成前にblockerを消さない |
| `host_qualification.py:43–65,1089–1191` | recipe未定義、pgid3 trigger未定義、全走行でもpassed=false。集約Sは先に起動されるため「spawn前拒否」は現状では対象P/fault Sの意味。impl10は全catalog先行検査を要求 |
| `host_supervisor.py:2937–2958,3429–3546` | qualification専用entry/固定flagがある。普通Sはshutdown cancelでblocked終了。新completion eventではなくprivate receiptを追加する |
| `host_qualification.py:850–857,1039–1065,1173–1191` | stderr floodを長さから再構成、fault Detailをcleanup前に保存、finallyで主因を書き換え得る。成功証拠の閉包・first-failure契約へ修正が必要 |
| `host_supervisor.py:1263–1279,1293–1363` | 通常Detailもcleanup前保存、supervisor_before/afterがnull。実S観測を保存しcleanup後に最終Detailを作るA3契約を満たす差分が必要 |
| `host_boundary.py:594–715,227–313` | socket handle/path検査・lsof sampleはある。raw API事実・raw observer outputの全件exportはない。bool/sampleだけでは永続証拠にならない |
| `host_probe.py:1377–1397` | groupはfork親子孫、leader_exit/pipe_holdは親が即exitするprogram。C/S同期とtriggerが未定義であることをcode存在から埋めない |

これらはコードの静的照合であり実行確認ではない。OPの任意argv/synthetic childという説明を現在の全経路にそのまま適用しない。一方、構築済み内部型や固定argvから実配備が動くとも主張しない。

## 9. impl10の実装差分と受入条件

### 9.1 実装順序

1. **信頼入力と拒否入口:** host_policyのHostLaunchConfig/登録済みlocator、ReviewEvidence v2、全catalog supported判定、独立candidate検証・生成主体分離を実装する。公開CLIから任意path/hashをtrustedにする経路を作らない。production gateは閉じる。
2. **private raw evidence:** host_probe/host_boundary/host_supervisorに§1/§3のclosed schema・writer・bounded storeを接続する。S自身のsnapshot、実stderr prefix、socket/observer raw、共有2秒budget、first-failure保持を先に直す。
3. **aggregateとexport:** host_qualificationとaggregate Sで全matrix index・fault証拠・cleanup後Detail・既存receipt保存・C shutdown/Completion・独立export verifierを接続する。未知recipeは拒否したまま。test-only fixtureだけで可能な集約正常系と、実candidate拒否を区別する。
4. **生成・採用writerとgroup:** source/runtime候補、最終deployment/manifest、read-only独立verifier、別操作のapproval/config登録、group_v1を実装する。leader_exit/pipe_holdと§5の全recipeはunsupportedのまま。実物採用は全条件成立時のみで、本設計を理由に自動発行しない。
5. **受入と実物判定:** 最終編集後に対象tests/直接caller、次に実装ランの最終全suiteを一度実施する。§7の再qualificationを行うランでは実測証拠を別記録し、コード受入・配備採用・liveを別々に判定する。

これは未定義契約を勝手に実装する順序ではない。§5/§6でunsupportedとした命題は、追加設計なしでexpected値を選ばない。impl10がunsupportedを維持して正しく停止することはコードの拒否経路受入にはなるが、全qualification完了・deployment採用にはならない。

### 9.2 対象testsと反例

既存の `tests/test_host_qualification.py`, `tests/test_host_policy.py`, `tests/test_host_artifacts.py`, `tests/test_host_deployment_pin.py`, `tests/test_host_probe.py`, `tests/test_host_boundary.py`, `tests/test_host_supervisor_ipc.py`, `tests/test_host_protocol.py` を中心にする。config/CLIとRunner/Engineに変更が及ぶ場合は `tests/test_cli.py`, `tests/test_codex_boundary_integration.py`, `tests/test_host_phase3_runner.py`, `tests/test_host_phase4.py`, `tests/test_phase6.py`, `tests/test_guest_transport.py` の直接該当caseも検証する。nativeの対象は `tests/test_host_supervisor_macos.py`。これらのpathは本ランで実在を確認した。後続ランでは変更の直接callerを特定し、未追跡testsを削除・移動して件数を整えない。

| 受入ID | 必須caseと観測 |
|---|---|
| T1 trust path | HOME/XDG/env/CLI差替え、未登録config、config自己hash、unsafe ancestor、ACL不明、symlink/hardlink、別approval ID、同名別inode、読後差替え。全て認証参照0・実行spawn0。ConfigManifest未知key拒否は維持 |
| T2 aggregate | provider26/check27、fault15、全tuple/ordinal、欠落/重複/順序違い/余分、別session/nonce/boot/layout/profile、Hfile/Hobj混同、receiptのみ、blockedのみ、Completion欠落、exit非0/余分frame/途中EOF/保存失敗でpassed=false。prepared/execute/production lease発行0 |
| T3 evidence | S snapshot欠落/Cコピー、cleanup前Detail、stderr再構成、raw参照欠落/改竄、未知型、循環、c/b入替え、b事前bind、socket FD/path inode混同、C handle失効/S偽handle観測、observer raw不一致、未知stderr、running後sampleなしを拒否。元CSを使わないexport再検証で同じ判定 |
| T4 fault | group各3回、親子孫不足/PID再利用/先行fault/cancel未受理、後発cleanup失敗で主因保持、追加spawn即exitもfollowing_dispatchesへ反映。leader_exit/pipe_hold未対応でspawn0。元PGIDとescape別回収の保証を分離 |
| T5 native/limits | NULL+ENOENT、未知com.apple.provenance、setter0不変、正対照EPERM、負対象ENOENT/ENOATTR/EINVAL/ENOTSUP、before/after差替え。A3の全buffer境界、A4 TMP50/51/52 bytes→endpoint102/103/104、Unicode byte長、PROGRAM/argv/record/detail合計上限、各deadline等号を個別caseで確認 |

T5の合成caseはparser/拒否契約の証拠であり実OS enforcementではない。実物の適格layoutがない場合、正常native caseをfixtureで置換してqualification成功にしない。runtime/IPC/aliasの必須recipe欠落も全件拒否caseを持つ。test-onlyのsource/OS差替えをproduction flagに公開しない。

### 9.3 全suite緑・採用可否の条件

impl10の対象testsは最終編集後の実行結果を記録する。実装ランの最終回帰コマンドはprojectの `./.venv/bin/python -m pytest -q`。全suite緑とはexit0、全collect対象の完了、失敗0、既存未追跡testsを含め不都合なtestの削除/無効化/恣意的skipなしである。I9の1521 passedを再利用せず、増減があれば新契約との関係を記す。個別境界は短時間/fake clockで扱い、全suiteを境界試験の代わりにしない。本設計ランではpytestを実行しない。

| 判定 | 必要条件 / 現在 |
|---|---|
| impl10コード受入 | 上記差分の実装、対象tests、全suite緑、source/wheel固定entry包装、迂回路なし。現在未実施 |
| mode qualification PASS | 実candidate・全必須recipe・全matrix実測・raw閉包・Completion。§5とleader_exit/pipe_holdが未定義の間は不可能、BLOCKED |
| deployment採用 | 両mode PASS、全D-1条件、独立review/verifier、固定trusted config/approval別保存、archive同期。現在不採用 |
| live/段1/Step 5/release | 別実走authorizationと既存live受入・release条件。前3段階から自動昇格しない。現在すべてBLOCKED、ready=false |

## 10. 残る未決事項 — 選択肢と推奨

| 残件 | 選択肢 / 推奨 / 未解決時 |
|---|---|
| alias/runtime/IPCの完全recipe | §5の専用閉schemaとexact Tool/OS版recipeを追加設計する、または必須命題を削減する。前者を推奨。後者は本書で承認しない。必須IDを残してP spawn前拒否 |
| leader_exit / pipe_hold | §6の自発exitを維持した同期・triggerを追加設計する、または命題を変更する。前者を推奨。expected FailureCodeを推測せずunsupported維持 |
| 適格native layout / absence観測 | 同一API契約の別private FS/layoutを実測する、またはabsence専用の観測契約へ設計変更する。前者を先行。適格実体がなければBLOCKED。後者は**別設計・別承認事項**でありNULL+ENOENT例外を先行実装しない |
| 実物closure/observer能力/時間容量 | exact版の非秘密証拠と能力対照を揃える、または未対応を維持。全件確認を推奨。PROGRAM/期限/detail容量に収まらなければ契約内簡素化か別設計、上限緩和・代表case化なし |
| archive同期・採用・live | 本書を出典hash付きで別工程同期し、適格候補にのみ委任済み採用操作を行う。liveは別条件。新規文書1件限定の本ランでは同期/採用しない |

aggregateのwriter/validator/completion、approvalのconfig区分/key/位置、socket export schemaは本書で固定した。これらを実装者が再選択する必要はない。一方、上表の未決を「一般的な実装詳細」として埋めてはいけない。

## 11. 本ラン報告 — 根拠・照合・未実施範囲

### 11.1 読取り根拠

開始時のgit statusは追跡済み変更なし、HEADは冒頭値。未追跡のA4、各.bak/.orig、`tests/test_host_operation_issuance.py`、ローカル設定、tools等を既存物として保持した。必読7文書を全文読み、現行host_policy/host_qualification/host_supervisor/host_boundary/host_probeの関係箇所とpyproject/testsを静的照合した。外部Web/XやAPI版の推測は方式判断の根拠に使っていない。

archiveのINDEXとretryloom/canonicalのREADME/STATUS/DECISIONSを読んだ。同directoryにSPEC.md/TODO.mdはなくREADMEが入口。STATUSのimpl8合成受入とI9のqualification BLOCKEDを時点別に保持する。guestの過去offline受入をhost認証/live証拠と混同しない。

| source path | 読取り時SHA-256 |
|---|---|
| `BOUNDARY_STAGE2_IMPL9_REPORT_20261208.md` | `b5edab2aeb219f27cf6efdc93b125fc73d319fcccc031ef2672adb812546b184` |
| `BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md` | `d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720` |
| `BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md` | `210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547` |
| `BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md` | `bd1d6012f8ebea44abf0005954dc3d353b63bd969fb7bea167431fe0d4adc9bc` |
| `BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md` | `c8a4e2724afb63af13a6c83fd22dce3fcff9dfcc0c3b3b4c80d2e47fc2723144` |
| `BOUNDARY_STAGE2_DESIGN_ADDENDUM4_20261207.md` | `8453f15953f9a2f64d2fae0d569c83d1a66e11be9a5f3b73234893c925e04e37` |
| `BOUNDARY_STAGE2_OWNER_ADOPTION_PACKAGE_20261206.md` | `0ecbf4645b81036a85e33c70f69e66aa2268b2db05d6760c7a7178d4d361d5f2` |

これはfilesystem evidenceの出典同一性であり、deployment pinの作成ではない。会話由来の委任は§0の別provenanceで保持し、会話にファイルhashを捏造しない。

### 11.2 照合範囲と限界

文書の要件1〜11、hash DAG、writer authority、全matrix件数、schemaの型/nullable/上限、元CSなしの証拠到達性、信頼設定と通常configの分離、既存契約との明示差分を検査対象とする。反証は、receiptだけの偽成功、全rawを差替えた自己申告、古いsession再生、cleanup後だけ一致、S snapshotのCコピー、bの事前bind、stderr再構成、未来/欠落sample、別layoutへのpin転用、HOME由来locator、unsupported caseの除外である。

検証は文書構造・参照と読解の照合に限定する。コード挙動・native API・実物qualification・OS enforcementの検証ではない。I9の対象529 passed/全1521 passedは過去報告であり、本ランの実行結果として記載しない。

read-onlyレビューではD撤去後のS socket recordのtarget bindingが一意でないという指摘を得た。§3.2で既存unix-connect target/endpointへのbinding、scratchを検査する2 call、record数=1を固定して修正した。主担当の照合ではcleanup前の真偽確定、S観測の永続参照、raw streamの解決先、既存型名、test path、Detail容量の不一致も修正した。最終検査は文書の見出し/参照/閉schemaの重複field、必読7文書と対象sourceの保全hash、top-level追加1件、index metadata不変を対象とする。これを実OS試験や実装testsの代用とはしない。

### 11.3 commit・未実施範囲・引渡し

**本ランではcommitしない。** 成果物は新規追補1件として納品し、既存未追跡A4や他作業を誤収録しないようindexを変更しない選択をした。ユーザーの完了条件にある「commitしなかった理由」の記録はこの段落による。commit IDは存在せず、架空IDや開始HEADを本書のcommitとして記載しない。pushなし。

コード変更、テスト追加、pytest、S/P/sandbox/native Codex起動、native ACL/xattr操作、socket生成/bind/connect/listen、canary生成/移動/修復、実物qualification、pin/trust manifest/approval作成採用、実走authorization発行、provider dispatch、live replay（replay --execute / --host-auth）、認証情報の参照・転送、課金、公開、原本上書き、データ削除、既存文書/archiveの変更を行っていない。

引渡し状態: 設計契約とunsupported維持条件を明文化した。impl10は§9の実装・拒否経路検証へ進めるが、§10の未決と実物適合が残るため採用可とはしない。**archive未同期、ready=false、production gate閉鎖。段1受入・Step 5・releaseはBLOCKED。**
