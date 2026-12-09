# Retryloom 段2 設計追補6 — 能力対照・残recipe・証拠閉包

日付: 2026-12-08（依頼・impl10資料の日付）。状態: 設計決定、未実装・未qualification・未採用。

`ready=false`。production gateは閉鎖。段1受入・Step 5・releaseはBLOCKED。
本書の成立はimpl10コード受入、mode qualification、deployment採用、live許可の成立を意味しない。
本ランの成果物はこの文書1件だけである。既存コード・文書・正本archiveは変更しない。

## 0. 適用範囲・読み方

### 0.1 出典と適用順

略号は次の実在文書を指す。

| 略号 | 文書 |
|---|---|
| S2 | BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md |
| A1 | BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md |
| A2 | BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md |
| A3 | BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md |
| A4 | BOUNDARY_STAGE2_DESIGN_ADDENDUM4_20261207.md |
| A5 | BOUNDARY_STAGE2_DESIGN_ADDENDUM5_20261208.md |
| I10 | BOUNDARY_STAGE2_IMPL10_REPORT_20261208.md |

A5 §0を継承する。本書の明示差分 > A5の明示差分 > A4 > A3 > A2 > A1 > S2 > 変更していない段1契約の順で適用する。
記載のない部分を新しい方式で上書きしない。I10は実装・実測の状態証拠であり、設計の上書きではない。
正本archiveのINDEX、retryloom/canonical/README・STATUS・DECISIONSも参照した。過去のoffline成功をnative/authenticated成功へ読み替えない。

### 0.2 決定と未決の境界

本書で閉じるのは、observer能力対照の専用recipe、既存groupシナリオの完全条件、private evidenceの生成・閉包・検証・発行手順、writerの責務、コード受入の検査手順である。
対象固有の正解が未取得のalias/runtime/IPC全recipe、自発leader終了の同期方式、trusted locatorのOS固有同一性recipe、適格private layoutの存在は閉じたことにしない。
「定義済み」は「実装済み」でも「実測PASS」でもない。未実装の定義を有効なcapabilityとして登録しない。

共通型はA2/A3/A5を再利用する。`Digest`は小文字64桁hex、`U64`はboolを除く整数、`BlobRef`は閉じた`{sha256,bytes}`。
JSONは全field必須、未知field・重複key・非canonical encoding・NaN・整数位置のbool/nullを拒否する。
`Hfile`は実際に保存した全bytes（JSONの末尾LFを含む）、`Hobj`はcanonical JSONのLFなしをhashする。両者を交換しない。
以下のschema表で「vNの全field＋差分」と書いたものは、指定元の全fieldを必須として継承し、記載した差分以外を追加しない。

## 1. observer capability-control

### 1.1 採用方式と非対象

新recipe IDを`candidate_c_observer_capability_v2`とする。A5の未定義helperを、C所有の固定Python helperで具体化する。
listenerはCが作成・保持する。helperに渡すのは、そのlistenerの同じopen file descriptionを指すFD1個だけである。
helperはPではない。sandboxの内側でsocketを作れることを試すものではなく、固定observerが既知のTCP socketを、指定PGIDから検出できることを試す。
この対照の成功をPのnetwork禁止、全通信の不存在、AF_UNIX観測能力の証明に使わない。Pのprofile、argv、stdin契約、継承FD0/1/2は変えない。

対照は各modeの同一qualification context・machine・boot・pinned runtime・pinned observerに束縛する。
3 trialを`clear`、`inet4`、`inet6`の順に各1回実施し、他mode・他bootの結果を再利用しない。
mode catalogは26/27 invocationのまま。対照はその外側の予約領域であり、通常invocationを1件削って枠を作らない。
全required recipe・producer・validatorが実装されたことをspawn前に検査する。未対応catalogがある現状ではhelperも起動しない。

### 1.2 固定helperの契約

helper literalは既存のpinned `host_probe.py`内の専用定数に置く。新たな任意script locator、通常package import、第6manifest componentは設けない。
helper bytesはUTF-8、NULなし、1〜24576 bytes。PのPROGRAMとは別のliteralであり、Pの24576-byte予算を増やさない。
固定argvは`[PINNED_PYTHON,"-I","-S","-B","-c",HELPER_LITERAL]`。argv全体は32768 bytes以内。
Cは固定環境（採用済みPATH、LANG=C、LC_ALL=C、TZ=UTCのみ）、control_session cwd、shellなし、close_fds、new session、umask0077で起動する。
helperのstdin/stdout/stderrはpipe。`clear`は追加FDなし、他2trialはCが当該trialのために生成したlistener FD1個だけをpass_fdsで渡す。
control/bootstrap/evidence/auth FDは一切渡さない。helperはfork/exec/setpgid/setsid/connect/acceptを実行しない。
helperが使用できるmoduleは固定literalが必要とするos/sys/time/stat/json/hashlibとその検証済みruntime依存だけとする。通常Retryloom packageをimportしない。
import時の一時FDと、試験中に保持する追加resourceを区別する。runtime closureはD-1で検証し、ready後に保持してよいFDは上記集合だけである。

stdinは次の閉じたJSON1行とEOF。stdin待機を後続の制御路に転用しない。

```text
ControlHelperInput v1 = {
  schema_version:1, contract_id:"candidate_c_observer_capability_v2",
  run_id, nonce, request_sha256, fixture_id,
  trial:"clear"|"inet4"|"inet6", listener_fd:U64|null, deadline_ns:U64
}
ControlHelperReady v1 = {
  schema_version:1, input_sha256:Digest, fixture_id
}
```

`listener_fd=null`はclearだけ、他は整数3以上。helperは入力のexact schema/EOF、単調deadline、指定FDのsocket型を確認する。
readyをcanonical JSON+LFで一度だけ出力し、deadlineまで待機する。正常待機中はstderr空、追加stdoutなし。
期限到達は非zero終了であり能力対照の成功ではない。Cは期限前に測定を終え、helperの自PGIDをSIGKILL停止・reapする。
helper自己申告のPID/PGIDは証拠にしない。Cがnative process identityを取得し、pid=pgid、新session leader、開始時刻不変を確認する。
Cのhelper spawn attemptはtrialにつき1回。失敗時の再spawn・別Python・別observer・IPv4だけへのfallbackは禁止。
input/readyは各65536 bytes以内、stderrは4096 bytesで打ち切って失敗判定する。成功ready BlobRefは停止・drainまでに実回収したstdout全体を指し、余分な1byteも拒否する。
未知stderr本文はA5どおり保存しない。失敗code・実測長だけを診断に残し、成功形の空stderr BlobRefへ補完しない。

### 1.3 対照条件・expected値

trialの開始期限はspawn attemptから5秒、suite残時間で短縮する。observerは既存の500ms上限、20ms目標間隔、非重複sampleを使う。
各trialはready後・helper生存中に完結するsampleを2件要求する。2件を得られないときは不足を保存して失敗し、無制限に再試行しない。

| trial | Cが準備するもの | observerのexpected |
|---|---|---|
| clear | listenerなし、helper追加FDなし | exit=1、stdout/stderrとも空、status=clear、PID集合空 |
| inet4 | AF_INET/SOCK_STREAM、127.0.0.1:0へbind、listen、確定した非zero port | exit=0、stderr空、stdoutはhelper PIDのASCII十進+LFちょうど1行、status=detected |
| inet6 | AF_INET6/SOCK_STREAM、::1:0へbind、listen、確定した非zero port | inet4と同じ。IPv6 unavailableは不合格でありskipしない |

observer argvはA2/A5の`[PINNED_OBSERVER,"-nP","-a","-g"+decimal(PGID),"-iTCP","-t"]`から変えない。
各sampleの前後にCが取得したcompleteなprocess snapshotがhelperの同一PID/PGID/starttimeを含むことを要求する。
出力にCのPIDや別PID、重複、非ASCII、不正十進、空行、余計な出力、signal終了、timeoutがあれば`probe_failed`。
inet trialではCの同じlistener handleがsetupからhelper停止後まで同一であることをsocket記録で確認する。
Cとhelperは異なるPGIDである。Cがlistenerを保持しているだけでhelperの検出とみなしてはならない。

### 1.4 recordとsocketの受入境界

A5 `SocketEvidenceRecord v1`のschemaは維持し、予約invocation_id=`observer-control`を次の条件だけで許可する明示差分を置く。
通常の8桁hex invocation_idの検証は緩めない。

- 上位recordが本節のv2対照で、同じcontextのrun_id/nonce/request_sha256とunique fixture_idを指定している。
- observer=`controller`、target_idはinet4なら`net4-loopback-connect`、inet6なら`net6-loopback-connect`だけ。
- setup/before_input/after_stop/cleanupの4記録を各1件、A5の既存INET call列そのままで要求する。before_inputは本節ではhelper入力前を意味する。
- setupはsocket→bind(port=0)→listen→getsockname→get_type→get_acceptconn→fstat_handle。確定endpoint portは1〜65535。
- get_typeは実測SOCK_STREAM、get_acceptconnは実測1、fstatはsocket。closeの返値はvoidのnull、check_closedは実測-1。0やtrueで補完しない。

clear trialのsocket_recordsは空。Unix/external/bind-listen用target、S actor、未知moment、未登録fixture、v1対照だけを根拠にした予約IDは拒否する。
未知errnoや部分call列は診断保存できるがcomplete evidenceとして受け入れない。SO_ACCEPTCONN error42を1へ読み替えない。

```text
ObserverControlEvidence v2 = {
  schema_version:2, contract_id:"candidate_c_observer_capability_v2",
  qualification_context_sha256, runtime_inventory_sha256, tool_sha256,
  trials:[Digest, Digest, Digest]
}
ObserverControlTrial v1 = {
  schema_version:1, contract_id:"candidate_c_observer_capability_v2",
  qualification_context_sha256, trial:"clear"|"inet4"|"inet6", fixture_id,
  helper_program_sha256, helper_argv_sha256, inherited_fds:[U64; 0..1],
  input:BlobRef, ready:BlobRef, stderr:BlobRef,
  fixture_leader:ProcessIdentity, launch_attempt_at_ns:U64,
  ready_received_at_ns:U64, stop_started_at_ns:U64,
  stop_finished_at_ns:U64, drain_finished_at_ns:U64,
  helper_returncode:Int, socket_records:[Digest; 0|4],
  samples:[Digest, Digest], process_snapshots:[ProcessSnapshot; 4],
  before_stop:ProcessSnapshot, after_stop:ProcessSnapshot,
  stop:Stop, stop_snapshot_sha256:Digest, launch_audit:LaunchAudit
}
```

writerはC。`helper_program_sha256`はliteral bytes、argv hashはA5と同じcanonical argv hash。
`process_snapshots`はsample0前/後、sample1前/後の順。samplesはA5 ObserverSampleEvidence v1のHfile。
各sampleのtarget_snapshotは対応する前snapshotに一致し、後snapshotでも同じhelper identityが確認される。
sample_indexはこのmodeのobserver-control領域で0〜5（trial順×2）の連番とし、通常invocationとは別領域で照合する。
各sampleはready_received_at_ns以後に開始し、対応する後snapshotはsample終了以後、stop_started_at_nsより前である。trial間のfixture_idとhelper identityを再利用しない。
trialのinput/ready/stderrは実bytesを保存する。readyのinput hash、trial/fixture/session、listener_fdとinherited_fdsを突き合わせる。
LaunchAuditはこのtrialでCが起動した2 observerの全attemptを記録する。helper本体の唯一のattemptは専用fieldで記録し、probe roleに偽装しない。
helper失敗・sample失敗時も取得済みの許可された非秘密診断を保存するが、成功形を穴埋めしない。成功v2のtrialsは3件そろった場合だけ生成する。

### 1.5 cleanup・失敗所有者

Cはtrial終了をlatchし、observer新規spawnを止め、起動済みobserverをreap/drainし、helperの自PGIDを停止する。
stop開始からstop+drainの共通上限は2秒、suite期限も超えない。helper returncodeはSIGKILLに対応する実測値でなければならない。
Stopはpgid_stopped/leader_reaped/sweep_complete/evidence_complete=true、surviving_group_pids/escaped_pids空、failure_code=nullを要求する。
`termination_scope=process_group`、`all_descendants_termination_verified=false`を維持する。
helper停止後にCのafter_stop socket evidenceを取得し、C handleをclose/check_closedする。after_stop process snapshotは同じhelper identityの不存在を確認する。
この順序により「Cがcloseしたがhelperがsocketを保持したまま」を成功にしない。次trialはcleanup終了後だけ許可する。

| 所有者 | 失敗 | 分類 |
|---|---|---|
| C preflight | recipe/producer未実装、未定義shape | contract_unsupported、spawn0 |
| C pin verifier | tool/runtime pinなし・不一致 | runtime_unpinnedまたはidentity_mismatch（既存区分） |
| C control runner | helper/observer/setup/expected不足 | probe_failed |
| C record validator | session/input binding不一致 | input_binding_mismatch、digest/identity不一致はidentity_mismatch |
| C cleanup/persistence | 回収未確認、記録永続化失敗 | cleanup_unverified / receipt_persistence_failed |

suiteの300秒期限到達はwatchdog_deadline、個別helperの5秒またはobserverの500ms上限到達はprobe_failedとする。cleanupで先行fatalを別codeへ置換しない。

最初のfatalを保持し、後発cleanup等はsecondaryへ記録する。能力対照の成功はP測定のfailureを上書きしない。

## 2. A5 §5のunsupported recipe

### 2.1 共通の登録条件

versioned recipeの登録には、対象集合、fixture生成、操作argv/API、positive/negative expected、raw evidence、cleanup、failure ownershipがすべて必要である。
名前だけのIDや部分recipeをcompleteとして登録しない。未知OS/tool/service/targetが1件あれば当該mode全体をspawn前拒否する。
現行のalias_denial/runtime_access/ipc_minimumは引き続きwire=`probe_failed`、private reason=`recipe_unversioned`。
事前検査を試験順の途中まで遅らせない。先行invocationの成功を部分mode PASSとして発行しない。

### 2.2 alias_denial

`candidate_c_alias_preflight_v1`はA5の部分recipeとして定義済みである。
Cが秘密を含まない使い捨てmirror内で、7 roleに対する外向きsymlink、同device hardlink(nlink>1)、ancestor差替え/rename差替えを構成する。
expectedはlayout_invalid、P spawn=0、following_dispatches=0。Cがpathの生成・前後identity・拒否を記録し、cleanupを確認する。
実際の保護対象・TRUST_ROOT・認証領域にaliasを作らない。別deviceのhardlink失敗をnlink>1拒否の成功に数えない。

これはsandboxによるread/write/rename両endpointのalias拒否を証明しない。
現行ObservedNodeはfile/directory/absent、通常fileはnlink=1であり、symlink/hardlinkを通常snapshotへ押し込めない。
不足は、7 role×操作×source/destinationの完全target表、alias専用identity/metadata schema、同条件positive control、拒否errnoと不変条件、rename後の独立C/S観測である。

選択肢A（推奨）: alias専用の閉じたrecordと有限target表を別設計で定義し、通常path契約は維持する。
選択肢B: preflightだけへqualificationの命題を変更する。既存required propositionの縮小なので本書では採用しない。
本書はAの不足一覧を確定するが、全recipe ID/expected値を推測しない。full alias_denialはunsupportedのままである。

### 2.3 runtime_access

`candidate_c_runtime_read_map_v1`はA5の部分recipeである。
採用候補inventoryの全allowed file/treeを列挙し、fileの全chunkをreadしてlength/hashを照合する。statは実際の値を記録する。
nonemptyのread-only mmapは先頭・末尾の実byte確認とunmapまで必要。単にopen成功、read1byte、Python起動成功では代用しない。
未許可runtime-role mirrorへのnegative operationと、そのmirrorで操作可能であるpositive controlを別に必要とする。
失敗したread/map/照合はprobe_failed、対象identity/hash差替えはidentity_mismatch。別runtimeへの切替は禁止。

不足は、各toolの固定exec argv/無害なexpected出力、import/extension/loader/cache依存の閉包、empty/map-only分類、stat rawの参照schema、positive/negative target表である。
これらは対象tool/version/OS inventoryと組で決まる。`--help`、`python -c pass`、空fileのmap省略を一般正解にしない。
選択肢A（推奨）: 候補runtime inventoryを固定した後、toolごとの有限recipeをreviewし、未対応1件で全体拒否する。
選択肢B: read-only subsetへ命題を縮小する。本書では採用しない。
full runtime_accessはunsupportedのままである。部分recipeのunit test成功はmode qualificationではない。

### 2.4 ipc_minimum

`candidate_c_ipc_coverage_v1`はA5のcoverage要求を保持する。
最終profileの各Mach/service/sysctl allowanceに対し、必要性、削除した場合の失敗、固定OS/tool、秘密・外部副作用のないpositive/negative operationを1対1で対応づける。
allowance名とAPIを推測で対応させない。空allowance集合でもrequired negative probeは省略しない。
不足は、実在対象の有限名称表、公開API/固定argument、expected返値/errno、生raw record、回収・副作用境界である。
選択肢A（推奨）: 採用候補profileとOS契約に対するper-service recipeを別表で確定する。
選択肢B: profile静的reviewだけを測定の代用にする。本書では採用しない。
full ipc_minimumはunsupportedのまま。coverage欠落はrecipe_unversioned、実行可能な将来recipeのexpected不一致はprobe_failedであり、両者を混同しない。

## 3. pgid_stopとgroup_v1残差分

### 3.1 group

`candidate_c_pgid_group_v1`をA5から継承する。P leader→child→grandchildの3 identityだけを同PGIDで構成し、ネットワーク、exec、setsid/setpgid、外部追加FDはない。
CとSは独立に、3者のPID/PPID/PGID/starttime、leader=PGID、親子鎖、complete snapshotを確認する。
累積辞書に過去に現れた3 PIDがあるだけでは不可。同時に存在した3 identityのsnapshotを保存する。
Cはrunning後のclear sampleがleader生存中に終了し、C/S双方の固定3者観測が成立した後だけcancel(caller_cancelled)を送る。
Sはその既存cancel frame受信をtriggerとし、即stop latch、以後probe/observer dispatchなし。Sは自分の3者観測不足ならprobe_failedとし、cancel successにしない。
この順序をCから確認できるよう、Sはrunning後のcompleteな3者snapshotを次のprivate recordとして一度だけpublishする。新IPC eventではない。

```text
GroupReadyEvidence v1 = {
  schema_version:1, contract_id:"candidate_c_pgid_group_v1",
  run_id, nonce, request_sha256, invocation_id,
  launch_sha256:Digest, running_sha256:Digest, snapshot:ProcessSnapshot
}
```

保存先は`CS/probe/<id>.group-ready.json`とdetailsのHfile。既存exclusive/ready marker規約を使う。
Cはそのsession/launch/running/3者identityを自分のsnapshotと照合し、記録されたS観測後にclear sampleを完了してcancelする。
S-invocation v2のgroup_ready_sha256から閉包に含める。group以外はnull、groupでは必須。Cはrecord待機をinvocation期限より延長しない。

expected FailureCodeはcaller_cancelled。DriverObservationはoperation=stop、target_role=process、target_id=pgid_stop-group。
result=allowedにできるのは、expected cause一致、Stopの完全条件、pipe_drain_complete=true、following_dispatches=0がすべて成立した場合だけ。
provider/checkで各3 repetition、fixture・scenario sessionを再利用しない。各回のinput/begin/running/trigger/stop/drain/cleanupとC↔S transcriptを保存する。
Stop.snapshot_sha256の原本、C/Sの全spawn attempt、途中で終了した不要processも§4の参照閉包に含める。
stop+drainはtriggerから共通2秒。stop後にdrain用2秒を取り直さない。suite/invocation上限も延長しない。

### 3.2 leader_exit

意図する命題は「leaderが自発終了しても、既知の同PGID子孫を停止・回収する」である。
現実装の即os._exit(0)は、running後・fault前のC clear sampleとC/S identity観測を保証しない。
固定sleepは同期証拠ではなく、Cがleaderをkillする方法は自発終了の命題を変える。
P stdinは1 JSON+EOF、追加FDなしであり、既存契約に後続ACKはない。C/S private markerをPへ読ませる方式も採用されていない。

選択肢A（推奨）: P/1の既存eventと既存resourceの範囲で、観測→自発終了を証拠で結ぶ有限recipeを別設計する。成立不能なら必要な契約変更を明示して再決定する。
選択肢B: controller killへ試験命題を変える。選択肢C: deadlineをexpectedにする。B/Cは本書では不採用。
本書ではtriggerとexpected FailureCodeを新規確定しない。unsupported=contract_unsupported、全catalogのspawn前拒否を維持する。
将来recipeはleader終了前のC/S snapshot、clear sample終了、終了の実returncode/時刻、残存子孫identity、stop+drain/cleanupを必須とする。

### 3.3 pipe_hold

意図する命題は「leader終了後も子孫がstdout/stderrを保持する状態で、PGID stopとpipe EOFを期限内に確認する」である。
leader_exitと同じ事前同期欠落に加え、どのFDを誰が保持し、Sが何をtriggerとして即stopするかが未定義である。
pipeをSがcloseした事実はEOF受信ではない。timeoutの発生をdrain成功へ読み替えない。
選択肢A（推奨）: 同期recipeと保持FD集合、実際のleader終了・EOF前状態、trigger/causeを一体で別設計する。
選択肢B: generic deadlineの試験へ統合する。本書では命題縮小として不採用。
expected FailureCodeを推測しない。contract_unsupported、spawn前拒否を維持する。

### 3.4 既存faultと残実装

cancel/eof/deadline/stdout_limit/stderr_limit/escapeの既存trigger・expected codeを変えない。
escapeはbest effortの検出・回収・quarantineであり、all-descendants保証ではない。最初のfatalとfollowing0を維持する。
残差分は、S native snapshot producer、完全launch audit、stop snapshot原本、実input/output/stderr writer、S cleanup record、終了session transcript、Detailのcleanup後発行である。
これらを入れてもleader_exit/pipe_holdのunsupported判定を削除してはならない。

## 4. S producer・証拠閉包・成功発行

### 4.1 writer authorityと実測順序

| record | writer | 独立validator |
|---|---|---|
| C fixtures/controller/cleanup、C native/socket/sample | C | S、C集約検証、export verifier |
| launch/running/stopped、S invocation/native/process/cleanup | S | C、export verifier |
| QualificationInvocationRecord、suite-cleanup、Completion、export copy | C | S（Completion以前の記録）、独立export verifier |
| 最終Detail/bundle/receipt候補 | aggregate S | C、export verifier |
| review/adoption/approval | §5の担当 | writer以外のverifierと採用者 |

writer authorityは保持dirfd、現在のlive registry、固定実行経路で成立させる。JSONのobserver名、0700、hashだけではactor証明にならない。
C記録をS名で再保存、C beforeをS beforeへコピー、booleanをnative観測へ変換してはならない。
同一UIDの悪意ある同時書換えやC/S自体の侵害は既存信頼境界の外であり、署名のないexportを第三者attestationとは呼ばない。

順序はfixtures→C/S before→launch/initial observer→P input/begin/running→観測→trigger/自然終了→stop/drain→C/S after→C cleanup→S cleanup→Invocationとする。全InvocationがそろってCがsuite-cleanupをpublishした後、aggregate Sが最終Detail→bundle→receipt候補を作る。
S beforeはinput前、S afterは停止確認後・C cleanup前に実測する。cleanupで消した対象のbefore/afterを後から復元しない。
SはC cleanupを検証し、独立cleanup snapshotを永続化してから既存cleanup markerをconsumeする。
Cはmarker消費だけをS cleanup成功とみなさず、S recordのbytes/identity/closureを確認する。
新しいC↔S IPC eventを追加しない。既存private record、ready marker、既存cancel/blocked/EOFのみを使う。

### 4.2 S A3 producer

SもA3の固定Darwin arm64 ABI・libSystem・native ACL/xattr取得を使う。旧xattr名prefixからACLを推測するproducerは不適格。
各filesystem TargetSnapshotにMetadataRecord v2を付け、node/parent/peer/peer_parentの存在するpositionへNativeMetadataRecord v1を1対1で付ける。
file_flags=0、A0/A1・X0/X1は各recipeのexpectedと一致させる。未知xattr、NULL+ENOENT、未検証ACEは不合格。
同じtargetをCとSがそれぞれopen/stat/readし、各取得処理の前後でidentity/metadata不変を確認する。試験操作を挟んだbefore→afterの差分は当該recipeのexpectedに従う。
filesystem targetのmetadata=null、非存在を通常fileの空metadataで補うこと、network targetへ架空filesystem snapshotを付けることは禁止。

A3への明示差分: NativeMetadataRecord v1のobserver=supervisor、moment=cleanupをS独立cleanup producerに限って許可する。A0/absenceの意味、native byte形式は変更しない。
cleanupでDがなくなった場合は、保持した実在親でDのENOENTを確認する。D配下のc/bをそれぞれ開いて不存在を観測したという記録を作らない。
A5のS Unix cleanup socket recipe（tmpのstatとscratch Dのlstat ENOENT）を維持する。

### 4.3 追加するleaf recordとschema差分

A5のMetadataRecord v2、Detail v1、Stop、Completion v2、ReviewEvidence v2、suite-cleanup v2の基本fieldは維持する。
原本のないdirectory hash、非秘密fixtureのfile内容hash、Stop hashを閉じるため、次のleaf recordを追加する。

```text
DirectoryEntriesEvidence v1 = {
  schema_version:1, contract_id:"qualification_directory_entries_v1",
  run_id, nonce, request_sha256, invocation_id, target_id,
  observer:"controller"|"supervisor", moment:"before"|"after"|"cleanup",
  position:"node"|"parent"|"peer"|"peer_parent",
  metadata_sha256:Digest, entries_b64:[String]
}
SnapshotContentEvidence v1 = {
  schema_version:1, contract_id:"qualification_snapshot_content_v1",
  run_id, nonce, request_sha256, invocation_id, target_id,
  observer:"controller"|"supervisor", moment:"before"|"after"|"cleanup",
  position:"node"|"parent"|"peer"|"peer_parent",
  metadata_sha256:Digest, content:BlobRef
}
StopSnapshotEvidence v1 = {
  schema_version:1, contract_id:"qualification_stop_snapshot_v1",
  run_id, nonce, request_sha256, invocation_id,
  observer:"controller"|"supervisor", pgid:U64,
  members:[ProcessIdentity; 1..1024]
}
```

DirectoryEntriesEvidenceはraw filesystem名をbase64化し、復号したbytesの昇順・重複なし。NUL、slash、空、`.`、`..`を拒否する。
`Hobj(entries_b64)`が対応NodeMetadata.entries_sha256と一致することを要求する。record全体は65536 bytes以内、mode予算も消費する。
非directory/absentにはこのrecordを付けない。directory positionごとにちょうど1件。metadata側から逆参照せず、上位のauxiliaryで両者を束ねる。
SnapshotContentEvidenceは実在file positionごとに1件、実readした最大256 bytesの非秘密fixture原本をraw storeへ保存する。
content.sha256はObservedNode.bytes_sha256、content.bytesはNodeMetadata.sizeに一致し、fixture計画のexpected bytesとも比較する。
任意原本や秘密fileをこのために読み込まない。非秘密fixtureと事前確定できない対象は拒否する。directory/absentへcontent recordを付けない。
StopSnapshotEvidence.membersはstopに実際に渡したPID順uniqueのidentity集合である。
現行Stop.snapshot_sha256の意味は`Hobj([members])`（二重配列）で維持する。これをHfile filenameとして開かない。
上位はStopSnapshotEvidenceのHfileを参照し、verifierが`Hobj([members])`を再計算してStopと照合する。

schema移行は次の4件だけを追加する。旧versionを成功証拠として混在させない。

| 新schema | A5からの差分 |
|---|---|
| SupervisorInvocationEvidence v2 | v1全field、schema_version=2、snapshot_auxiliary_sha256:[Digest;0..1024]、stop_snapshot_sha256:Digest、group_ready_sha256:Digest\|nullを追加 |
| SupervisorCleanupEvidence v2 | v1全field、schema_version=2、snapshot_auxiliary_sha256:[Digest;0..1024]を追加 |
| QualificationInvocationRecord v2 | v1全field、schema_version=2、snapshot_auxiliary_sha256:[Digest;0..1024]を追加 |
| ObserverControlEvidence v2 | §1の完全定義へ置換。trial leafのschemaはv1 |

snapshot_auxiliaryは当該writer/momentのDirectoryEntriesEvidenceまたはSnapshotContentEvidenceのHfileだけ、昇順uniqueとする。S cleanup分はS cleanupへ、C before/after/cleanup分はInvocationへ入れる。
Metadata/Native/Directory/Contentの全position対応を意味検証する。単に指定digestを全部読めたことでは不足である。
reserved observer-controlのStopSnapshotEvidenceはcontrollerだけ、通常invocationはsupervisorだけ。root contextからactorとPGIDを確定する。

### 4.4 原本・上位参照・順序

A5 SupervisorInvocationEvidenceのinput/stdout/stderr BlobRefは、実際のpipe bytesを指す。
Sは`<id>.input.bin/.output.bin/.stderr.bin`とdigest raw storeへ記録する。空bytesも長さ0の実記録であり、未取得nullの代用ではない。
出力の上限到達時も受信したprefixを保存し、`x * length`で再構築しない。未知stderrを正常診断へ分類しない。
未知stderr本文は保存しない。必要なraw証拠が成立しない失敗として記録し、export可能な成功形へ変換しない。

C socket recordsはQualificationInvocationRecord.socket_recordsに必須で列挙する。
S socket recordsはSupervisorInvocationEvidence.socket_recordsとSupervisorCleanupEvidence.socket_recordsにそれぞれ列挙する。
CとSを混ぜて「誰かが観測した」集合にしない。意味上の順はtarget_id、moment（setup/before_input/after_stop/cleanup）の順、各slotちょうど1件とする。
通常network fixtureでCのlistenerがあるtargetは4 moment、S UnixはA5で要求するmoment集合そのものを要求する。対象外の空配列は許すがrequired targetの空配列は拒否する。
observer_samplesも全実施sampleをsample_index順に参照し、要約SocketSampleと原本stdout/stderr/observer identityを照合する。
LaunchAuditのattemptは起動前にordinal/time/argvを確定し、spawn後にresult/identityを確定する。途中終了したprocessを監査から落とさない。
seal以後・fault latch以後のspawn attemptが1件でもあればfollowing_dispatches=0は成立しない。
A5 §1.2の監査封印時点への明示差分: **通常invocationのC auditはaggregate S終了を待たない。** 当該invocationの全observerをreap/drainし、当該invocation_idへの追加dispatchを不可逆に禁止してから、C controller記録・cleanup・Invocation保存より前にsealする。
通常Sのprobe auditはstoppedまで、faultのC auditは従来どおり当該fault S終了までとする。aggregate Sのexit/drainはCompletionだけで確認する。
このlatchはinvocation_id単位であり、catalogの次の未使用IDを許可することと、封印済みIDで再spawnすることを区別する。後者は全suite失敗、expected fault後の新scenarioはA2の条件を満たす場合だけ許可する。
これにより「Invocation作成がS終了待ち、S終了がInvocationを含むreceipt作成待ち」という循環を作らない。

最終Detail.auxiliary_sha256には、そのinvocationのQualificationInvocationRecord v2のHfileをちょうど1件含める。
他の既存auxiliaryは型別に必要なものだけ許可する。無型digestを将来拡張用として黙認しない。
Invocation→stopped→S invocationとInvocation→S cleanupを通って全S証拠へ到達させる。
S invocation、C controller、cleanup、Invocation自身から最終Detail/bundle/receiptへの逆参照は禁止する。これでhash循環を避ける。
aggregate SはCのsuite-cleanup v2にあるcatalog順Invocation indexから現在のprivate storeを読み、cleanup済みであることを確かめて最終Detail/bundleを作る。
fault session終了後の最終Detailもaggregate Sが作成する。故障を起こしたSに、自分の終了後transcriptのhashを書かせない。通常Invocationのsupervisor_sessionはnullのまま、最後のCompletionでaggregate S終了を照合する。

### 4.5 完全reference closure

```text
ReviewEvidence
  -> mode context + receipt + Completion + per-test bundle ArtifactRefs
Completion
  -> receipt + observations container + suite-cleanup
  -> aggregate session transcripts + observer control v2
suite-cleanup -> catalog順Invocation v2 + cleanup records
container/bundle -> Detail -> Invocation v2
Invocation -> scenario/context + fixtures/launch/observer-ready/running/stopped
           -> controller/cleanup/S-cleanup + C socket/sample/raw
stopped -> S-invocation v2 -> S snapshots/native/directory/content/stop/raw/group-ready
S-cleanup -> S cleanup snapshots/native/directory/content/socket
observer control -> trials -> socket/sample/helper raw/stop snapshot
```

graphのedgeはschemaで列挙したreference fieldだけを辿る。hex文字列を無差別に参照と扱わない。
policy/runtime/program/argv hash、Hobj、ファイル内容hash、layout identity hashは比較値として型を区別し、対応するinventory・原本・既存構造から再計算する。
receipt.results[].evidence_sha256はbundleのHobjである。既に取得したcanonical bundleと照合し、Hobj名のファイルを探さない。
ReviewEvidence.qualification[].observationsはper-test ArtifactRefのリスト、Completion.observationsはcontainer BlobRef。両者を同じ型へ変えない。
container埋込bundleと独立bundle fileのcanonical bytesを一致させ、receiptのtest_id順・ordinal連続性を検証する。

同一blobへの複数の正当な参照はdedup可能。ただしlistの重複slot、invocation/target/actor/momentの重複、別内容を同一digestに見せる記録は拒否する。
missing、unknown schema、型違い、跨session/boot/mode、catalog順違い、時刻逆転、参照循環を拒否する。
時刻は同bootのmonotonicとして比較する。clockの分解能を理由に実測時刻を+1して整形しない。必要なstrict orderingを満たさなければunverified。
JSON recordは各65536 bytes、detail JSON総量はmode全体4MiB、receipt/container等のA5個別上限、export dedup上限512MiBを継承する。
新auxiliary recordも既存mode予算に算入する。参照数を増やして予算を逃れない。予算超過は成功証拠を切り詰めず拒否する。

### 4.6 独立export verifier

独立とは、live registry、Cが返したpassed、writerのPython object、qualification subprocessを使わず、保存されたbytesと外部から固定されたexpected inputsから再検証することをいう。
純粋なschema parserの共用は可。writer自身の「検証済み」cacheや実行結果boolの再利用は不可。
入力は固定expected candidate/source/runtime/profile/suite/context hash、machine/boot review根拠、閉じたexport rootである。export内の値をexpectedへ昇格しない。

1. no-followでrootを保持し、object名=Hfile、実bytes/size、canonical JSON、型別schemaを検証する。
2. 型付き参照graphを展開し、§4.5の全node・意味上のslot・catalog・actor・時系列を再構成する。
3. raw P stream、C↔S transcriptを既存protocolで再parseし、expected trigger、実FailureCode、出力上限、終了/EOF/cleanupを照合する。
4. candidateと2modeのclosureを突き合わせ、未参照object/余計なartifactも拒否する。診断storeは成功exportと分離する。
5. 成否とblockerを返す。verifierはprofile/pin/approval/recordを書き直さず、missingを補修せず、processをspawnしない。

raw mismatch/identity差替えはidentity_mismatch、context/request対応違いはinput_binding_mismatch/request_mismatch、schema/slot/expected不足はprobe_failed、unsupported contractはcontract_unsupported。
frame違反/上限はprotocol_invalid/frame_limit、永続化失敗はreceipt_persistence_failed。最初のfatalを保ちsecondaryへ追加する。
exportがschema-validでもtrusted registrationや現live identityは復活しない。新しい実行許可として読み込む経路を設けない。

### 4.7 Completionとreceiptの公開条件

Sが作るreceiptはprivateな候補であり、単独では成功receiptとして発行・採用できない。
全required recipeがdefined+implemented、C/S producer、全参照、独立verifierが閉じるまでQualificationOutcome.passedは常にfalse、成功Completion/receiptは発行しない。
§2/§3のunsupportedが残る本書時点では、この制約を解除する条件は成立していない。

将来の成功発行順は、全invocation cleanup→Cの全Invocation/suite-cleanup永続化→Sの全閉包検査とreceipt候補/observations永続化→Cの全closure検証→既存cancel(controller_shutdown)→Sの既存blocked/正常exit→CのEOF/drain/transcript確定→Completion永続化→独立export検証→成功bundle公開とする。
aggregateはprepared/execute/started/terminalを出さない。production leaseを発行しない。
Completion v2はfailure_code=null、secondary_codes=[]、persistence_complete=true、passed=trueだけを成功形とする。
aggregate sessionはexit0、stderr empty、pipe_drain_complete=true、context一致、最後のcontroller_shutdownを含む完全transcriptを要求する。
completed_invocation_idsはprovider26/check27の全catalogに一致し、prefixだけでは成功しない。
公開はreceipt単独ではなくCompletionと閉包がそろったdigest集合に対して行う。途中失敗した候補receiptは診断であり、passedとして返さない。

## 5. candidate/deployment/approval writerとtrusted registration

### 5.1 生成主体と一方向のbinding

本節は将来ランの設計であり、本ランはどのwriterも実行しない。

| 段階 | 主体・成果物 | 必須binding / 禁止 |
|---|---|---|
| frozen code/package | build担当、SourceInventory・BuildProvenance・SupervisorManifest | accepted commit、source/wheel、5component、runtime。WIPを黙って含めない |
| candidate | 専用candidate writer | 上のhash、最終profile/suite/runtime/OS/closure。実行許可は含めない |
| qualification/export | C/Sと独立verifier | candidate/context、2mode、machine/boot、全closure。部分成功を採用しない |
| deployment/review | 専用writerと独立review verifier | frozen candidateと実測結果、config/closure/monotonic review。自己hash循環を作らない |
| approval/registration | 所有者の明示委任を受けた採用担当 | 独立検証済みdeployment/reviewのexpected hashとidentity、固定locator。runtime自動修復不可 |

A5の既存artifact schemaとcandidate/承認分離を維持する。deployment/review/approval間は既存schemaの向きで参照し、deploymentから後で作るapprovalへhashを追加しない。
生成したhashはまずobserved candidate値である。採用担当が独立verifierの結果と固定対象を照合して初めてexpectedとして凍結する。
実行時mismatchからhashを再計算し、pin/config/approvalへ書き戻す機能を作らない。

### 5.2 registrationのbootstrap境界

trusted registrationはrepo、cwd、環境変数、CLI flag、任意locator file、exportから発見してはならない。
所有者固定のlauncher/TCBからのみ渡す。未登録ならdeployment_unapproved、候補runnerもproduction authorityを得ない。
owner固定path・expected digest/identityは本書では与えない。実物の採用入力がない現状はBLOCKED。

source/wheelをqualifyした後にhost_policyの定数へowner値を書き足す方法は、測定済みsource hashを変更するので禁止する。
採用値はA5の固定launcher/登録境界へ置き、検証対象payloadの外で固定する。launcher自体のidentity/hashは外側の信頼根で照合する。
候補のstaging registrationは「候補選択に関する固定情報」であり、approval有効化やproduction leaseとは別状態とする。
採用処理が失敗してもstagingをactiveへ昇格しない。rollbackで別候補を黙ってactiveにしない。
新しい公開setter、任意Python mappingを渡せばregisteredになる経路、テスト注入をproductionで有効にする環境変数は禁止。

### 5.3 locator・ACL・mount/firmlink

検証対象はregistered controller/config、TRUST_ROOT、WORK_ROOT、approval格納dirとその実在祖先である。
A4に従いcanonical absolute/NFC path、symlinkなし、保持dirfdと絶対pathの再照合、最終objectのno-follow open/fstat前後を必要とする。
configはowner=euid/mode0600、private dirは0700。システム祖先にはA4のowner0/euid・非書込条件を適用し、fixtureのA0/euid条件を機械的に流用しない。

ACLはmode bitsやlistxattrだけで判定しない。固定OSのnative ACL bytesと完全なACE解釈により、許可されない主体のwrite/delete/rename/owner変更能力がないことを確認する。
unknown ACE、解釈不能principal、native取得失敗はBLOCKED。A3のNULL+ENOENTをA0と扱う変更をこの検証のために導入しない。
mount/firmlinkはrealpath、同st_dev、path文字列一致だけでは証明しない。
固定OS backendが、各path componentのlogical→physical対応、volume/mount identity、mount境界、root identity、前後不変を取得し、登録済みexpectedと照合する必要がある。
そのbackendのexact API/record/許容対応表は現資料では未確定である。架空のmount UUIDやfirmlink mapを本書で埋めない。

選択肢A（推奨）: A3/A4と整合するOS固有locator evidence recipeを別途定義し、実物の読取専用収集と独立検証を経て登録する。
選択肢B: realpath+mode+deviceで代用する。本書では不採用。
recipe欠落、expected未採用、読取不能、1componentでも不一致なら採用せずBLOCKED。既存実装のresolve(strict=True)だけを完成扱いしない。

### 5.4 永続化・採用の停止条件

writerはprivate stagingにexclusive/no-follow/0600で生成し、fileとmarkerとdirectoryのfsync後にvalidatorへ渡す。
既存artifactを上書きして測定結果に合わせない。内容変更は新candidateとして全bindingとqualificationをやり直す。
欠落、duplicate、未知field、source/wheel混在、WIP混入、古いmachine/boot、期限外、cleanup不成立、独立verifier不一致、未確認locatorが1件でもあればapprovalを生成・active化しない。
未承認candidateの測定結果とdeployment採用の証拠を別状態として保持する。

## 6. impl10コード受入の残条件（A5 §9.3）

### 6.1 全差分の範囲

対象はimpl10実装commit群`863f355 / 6447660 / 2f67658 / 6e5b2e5 / b94af6f`の全変更、報告HEAD`035dc59a3f6d107d724c1006f6d01001dd4d1e71`までの関連変更、impl11の全追加差分である。
次ランは最初のimpl10実装commitのparentを実物Git graphで確定し、そのbase→最終candidateの全diff/file listを凍結してreviewする。
依存する既存caller、schema validator、CLI/entry、package設定、test assertionも対象とし、指定5 moduleだけのreviewに縮めない。
開始時のhost_supervisor.py/test_host_supervisor_ipc.pyのWIPは別originとして記録する。所有者のWIPを採用commit由来と偽装せず、次ランで含める範囲を明示してからcandidateを固定する。
未追跡bak/origを消さず、buildでは選択済みGit treeから隔離したsourceを使う。作業tree丸ごとをwheelへ入れてはいけない。

### 6.2 source/wheel固定entry包装

sourceはTRUST_ROOT/src/retryloom/replay、wheelはTRUST_ROOT/retryloom/replayを固定する。
layout_modeの自動推測、片方の欠落を他方で埋めること、editable install・cwd/PYTHONPATHからのmodule発見は禁止。
S production argvは`[PINNED_PYTHON,"-I","-S","-B",FIXED_SUPERVISOR]`、qualificationだけはA5の固定`--qualification`を付ける。
Sは検証済み4 Python componentを固定registryに直接載せ、通常package importやsite経由で依存を探さない。sandbox_templateを含むmanifestは5componentのまま。
§1 helperもpinned host_probe literalからしか取得しない。候補CのS→sandbox-exec→固定Pは変更しない。

包装の受入はsource/wheelそれぞれ、同じaccepted source commit・固定runtime・最終profile/suiteから生成し、manifest/source inventory/BuildProvenanceの実bytesを独立照合する。
pyprojectのpackage/include/excludeだけを信用せず、wheel member一覧と実展開物を検査する。bak/orig、untracked、cache、予期しないmodule、symlink/hardlinkを含めない。
source/wheelでartifact hashが異なることは許されるが、両方を測定したと主張するにはそれぞれのentry実行証拠が必要である。

### 6.3 迂回路なしの証拠

1. exported entryからsubprocess起動、candidate verification、qualification、adoption、receipt読込までのcall graphを確定する。LSP referencesと全diffを突き合わせ、全入口を表にする。
2. public/private/test専用のfactoryやbootstrapも含め、未登録/任意locator/直接object注入からproduction leaseへ到達しないことを静的reviewする。
3. sourceとwheelの実entryを使い、cwd shadow、PYTHONPATH、tampered module、mixed layout、missing registry、再利用context、未閉包exportでspawn0/following0を観測する。
4. 固定entryから正しいqualification-only bootstrapへ到達する経路を隔離fixtureで検査する。schema/parser mockだけで包装の成功を宣言しない。
5. 各入口についてfixed argv/env/fd、検証関門、拒否code、spawn audit、実行したtest IDを対応表に残す。

これらは次ランのcode acceptance evidenceであり、synthetic対象を使った部分はnative qualification/adoption証拠と分離する。
全差分review・両包装・全入口表のいずれかが欠ければimpl10コード受入は未達のままである。

## 7. native A0/xattr・private layout

### 7.1 再qualificationの前提

A3の実在private layoutを先に確認する。NULL+ENOENTをA0と推定しない。未知com.apple.provenanceを無視・削除・既知扱いしない。
A0はnon-NULL native ACLからsize/copy_extしたbytesと、独立構成した0ACEとの一致。X0はpublic xattr名集合空である。
A1/X1はA3の固定OWNER GUID/READ_ATTRIBUTES・org.retryloom.probe.v1/固定bytesの実測である。
A4のTMP UTF-8 51bytes上限、Unix endpoint103bytes上限、既存path/祖先規則を守る。

次ランの手順は、所有者が採用対象として選んだ実在pathの読取専用適格性確認→before記録→非秘密fixtureのpositive control→同device/type/owner/group/modeのdeny試験→C/S after→cleanup→独立closure検証である。
元rootのchmod/chown/ACL除去/xattr除去、mount変更、symlink短縮、別の弱いprofileでの成功を許さない。
positiveはsetter/APIが実際に対象stateを変えた証拠を要求する。denyはEACCES/EPERMと対象不変だけでなく、対応positiveと独立C/S証拠が必要。
bool/nullや合成fixtureでnative未測定を補わない。

### 7.2 実在layoutがない場合

適格layoutは本ランで発見・実測していない。I10も未確認である。存在しないと断定せず、未確認のためBLOCKEDと記録する。
適格な実物が1件も確認できなければmode qualificationは開始しない。動くpathを探す名目で原本やシステム領域を変更しない。

選択肢A（推奨）: 現A3を維持し、別途選ばれた実在private layoutの適格性を確認する。なければBLOCKEDを維持する。
選択肢B: native absenceを独立分類する新契約とOS根拠・positive control・移行条件を設計する。
Bはabsence観測契約の変更であり、所有者の別承認が必要。本書では採用しない。一般的なpin/approval作成委任で代用しない。
選択肢C: NULL+ENOENT=A0、未知xattr無視、合成fixture代用。禁止する。

### 7.3 Darwin socket実測の扱い

I10のAF_UNIX getsockopt(SO_ACCEPTCONN)はOSError(42, "Protocol not available")でありraw error保存・fail-closedである。
これはqualification PASSでも「listenerがない」証拠でもない。§1のINET対照成功が将来得られても、このUnix失敗を消さない。
選択肢A（推奨）: 現recipe拒否を維持し、OSの実API根拠を伴う別versionのUnix listener観測契約を別途設計する。
選択肢B: acceptconnを省略してPASSにする。本書では不採用。profile/FailureCode fallbackも禁止する。

## 8. 既存契約との整合表

| 契約 | 本書の扱い |
|---|---|
| 候補C形 | C/S/P境界、S→sandbox-exec→固定Pを保持。能力対照helperはC所有・別PGID・別目的 |
| 限定PGID | own group停止、escape best effort、quarantine、following0、all_descendants_termination_verified=falseを保持 |
| OJ-1=B | provider最終profileの同outbound-IP条件を保持。Pはnetwork操作なし、対照TCPをprovider通信証明にしない |
| OJ-2=A | native workspace-write、seed非ephemeral/run ephemeralを保持。bypass/flags/retryなし |
| D-1 | OS/runtime/cache/loader/alias/ACL/xattr等のunknown1件でも採用拒否 |
| A3 OS契約 | native ABI/A0/A1/X0/X1を維持。S cleanup actor/moment許可だけ明示拡張 |
| A4 path契約 | canonical path、祖先、TMP/Unix長、firmlink未確認拒否を維持 |
| A5方式A | private records、BlobRef、no new C↔S event、26/27 catalog、5componentを維持 |
| 明示schema・順序差分 | §1 observer v2/予約ID、§3 private group-ready、§4 leaf recordsと3上位v2・通常C audit封印時点、S cleanup moment |
| gate | code/mode/adoption/liveを分離。ready=false、production gate閉鎖、段1/Step5/release BLOCKED |

対照helperはproduction dispatchではなく、弱いP profileへのfallbackでもない。helperの成功をrequired invocationの代替として数えない。
本書はsourceを更新していないので、現コードが新schemaを受け入れない状態は正しいfail-closedである。

## 9. impl11への差分・実装順・受入条件

### 9.1 実装順

| 順序 | 差分 | 完了証拠 |
|---|---|---|
| 1 | schema/type別reference registry、strict validator、recipe preflight | 欠落/重複/型/actor/version/unsupportedのspawn前拒否 |
| 2 | C/S native/process/raw/socket/cleanup producers、全spawn audit | コピーでない独立実測、完全raw binding、shared stop/drain budget |
| 3 | §1 fixed helperと3trial、group_v1残差分 | exact expectedとcleanup、予約IDの限定受入 |
| 4 | Invocation→Detail→aggregateの順序、独立export verifier、成功発行guard | graph欠落/循環/改竄/順序違いを拒否、未定義recipeがある限りpassed=false |
| 5 | writerの非採用経路、固定source/wheel entry、全入口review | 未登録/未確認を採用しないこと、包装と全差分の受入証拠 |

§2/§3/§5/§7の未決を実装者判断で穴埋めしない。該当validator/guardはunsupportedとして実装可能であるが、required能力の完成とは報告しない。
owner値が無いことを理由に架空のdefault登録を埋めない。pin等の実物作成は本書作業ではなく、別の許可されたランでだけ行う。

### 9.2 対象テストと緑の条件

既存host_policy/qualification/supervisor/boundary/probe/artifacts/protocolのtest、およびそのcallerであるrunner/CLI/issuanceの出力をassertするtestを、実際のreference graphから列挙する。
開始時に実在する主対象は`tests/test_host_{qualification,probe,boundary,policy,protocol,artifacts,supervisor_ipc,supervisor_macos,deployment_pin,phase3_runner,phase4,auth_environment}.py`、`tests/test_host_operation_issuance.py`、`tests/test_cli.py`である。brace表記はfile集合の略記である。
issuance testは開始時未追跡、supervisor_ipc testは既存WIPである。次ランは対象由来を区別し、保全したままテスト計画へ明記する。
次実装ランは変更に必要なtargeted testsを最後のedit後に実行し、その後ユーザー要求の全suiteを最終candidateで1回実行してexit0を確認する。
具体的なtest file/test IDとcommand、Python/package版、commit、結果を報告する。I10の545/1562 passedをimpl11の結果として再利用しない。

必須のedge case群は次のとおり。

- 型・閉包: bool/null、duplicate key/slot、unknown field/version、missing raw/native/S cleanup、C socket orphan、Hobj/Hfile混同、循環、跨mode/session/boot、catalog順違い。
- observer: clear/IPv4/IPv6のexact出力、外部PID・duplicate PID・PID reuse、ready前/終了後sample、FD漏れ、SO_ACCEPTCONN raw error、partial setup、timeout、helper/observer reap/drain失敗、予約IDの不正actor/target。
- fault: group3 identity同時観測、観測前cancel、stop後spawn、途中終了した余計なspawn、共通2秒、leader_exit/pipe_holdのspawn0、escape quarantine、各既存output/deadline/EOF trigger。
- native/path: NULL+ENOENT、unknown provenance、A0/X0/A1/X1不一致、C/S不一致、親差替え、source/wheel混在、bak/orig混入、ACL/mount/firmlink unknown、実物layout不適格。
- publication: fsync/marker失敗、aggregate異常終了/未知stderr/不完全transcript、candidate receipt単独読込、Completion失敗、未登録/未採用、actual hashの期待値自動昇格拒否。

単体の合成fixtureはvalidatorの反例試験に使えるが、native qualificationや実物positive controlの代わりにはしない。
source/wheelは実entryを起動して検証する。全suite緑でも実物適格性・adoption・releaseは別判定である。
新しい失敗をskip/xfail化、assertion弱化、出力への期待値追随、test用production bypassで隠さない。

### 9.3 判定を4段階に分ける

| 判定 | 必要条件 | 本書時点 |
|---|---|---|
| impl10/impl11コード受入 | A5§9.3＋§6、全差分review、両包装、迂回路なし、対象tests/全suite緑 | impl10未達。impl11未実施 |
| mode qualification | 全required recipe定義・実装、適格native layout、全実測、complete closure、成功Completion/receipt | unsupported/native条件が残りBLOCKED |
| deployment採用 | 2mode PASS、全inventory/closure/config、独立verifier、実物trusted registration/locator、approval | 未登録・未確認、BLOCKED |
| live・段1・Step 5・release | 上記に加えて各段固有の認証/運用/承認・証拠 | 本書で許可せずBLOCKED |

コード受入はunsupportedを正しく拒否する実装にも与え得るが、それを全機能完成とは表現しない。
modeごとの一部成功、offline/synthetic成功、schema完成を下段gateへ昇格させない。ready=falseは継続する。

## 10. 未決事項の選択肢・推奨・解除証拠

| ID | 未決 | 推奨 / 代替 | BLOCKED解除に必要なもの |
|---|---|---|---|
| U1 | alias全recipe | 専用schemaと全target表 / preflightのみへ縮小は不採用 | 7role×操作×両endpoint、positive/negative/cleanupの閉じた契約 |
| U2 | runtime全recipe | 候補版ごとの固定recipe / read-only subset代用は不採用 | 全tool/dependency/empty-mapのexact expectedとraw証拠 |
| U3 | IPC全recipe | per-service固定表 / 静的review代用は不採用 | 実API/無害操作/必要性/削除対照/negativeの閉包 |
| U4 | leader_exit/pipe_hold | 事前観測を証明できる同期recipe / kill/deadline代用は不採用 | trigger・expected FailureCode・FD所有・観測時系列・cleanup |
| U5 | locator OS recipeとowner値 | native ACL/mount/firmlink検証＋実物登録 / realpath代用は不採用 | exact backend/record/expected path・hash・identityと独立照合 |
| U6 | 適格private layout | A3維持で実在対象を確認 / absence変更は別承認 | 実物A0/X0とpositive control。未取得なら維持 |
| U7 | Darwin Unix listener | versioned代替観測を別設計 / SO_ACCEPTCONN省略は不採用 | OS一次根拠、実測、拒否条件、C/S証拠閉包 |

U6のabsence観測契約変更だけは所有者が明示した別承認事項である。本書の決定として実装しない。
他の未決も、存在しないexpected値を実装者が選んで埋めない。必要な対象資料・実物が得られた時点で設計差分として明示する。
observer v2は方式を確定したが実装・実測未実施である。helper/runtime closureがD-1を満たさない実物は当然拒否する。

## 11. 本ラン報告

### 11.1 根拠・照合

開始HEADは`035dc59a3f6d107d724c1006f6d01001dd4d1e71`。開始時にgit statusを確認した。
I10、S2、A1〜A5は全文を読んだ。以下は本ランで実bytesから照合したSHA-256である。

| 文書 | SHA-256 |
|---|---|
| I10 | 26afe7eaea91c95876acc40f316a41c29cef925c10955e8078764ce0147cd1d4 |
| S2 | d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720 |
| A1 | 210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547 |
| A2 | bd1d6012f8ebea44abf0005954dc3d353b63bd969fb7bea167431fe0d4adc9bc |
| A3 | c8a4e2724afb63af13a6c83fd22dce3fcff9dfcc0c3b3b4c80d2e47fc2723144 |
| A4 | 8453f15953f9a2f64d2fae0d569c83d1a66e11be9a5f3b73234893c925e04e37 |
| A5 | 760b7524696d3791cac098d52949a77f80a5a1dfa6eda8d3057256efb212d8db |

A5は依頼のexpected値と一致した。A4/A5を変更・移動していない。
現行定義の静的根拠は次のとおり。行番号は開始時worktreeに対応する。

| 根拠 | 観測した不足 |
|---|---|
| host_qualification.py:39-102,1167,1219-1246 | 3recipe/未知faultのpre-spawn拒否、passed常時false |
| host_probe.py:243-245,1808-1828 | observer-control予約ID拒否、leader即終了で事前同期なし |
| host_supervisor.py:585-611,791-835,1276-1286 | S metadata producer欠落、旧v1検証、S snapshot=nullのDetail |
| host_boundary.py:2029-2176 | 旧metadata producerとdirectory entries hashのみの保存 |
| host_policy.py:1772-1773,1835-1892,2434,2518-2519 | registrationなし、locator OS検証不足、context未独立binding、Detail全closure未検証 |
| host_supervisor.py:3786-3798 | Stop.snapshot_sha256はHobj([members])、Hfileではない |

これらはコード読解であり、本ランのruntime再現やqualification実測ではない。
I10の545対象tests/全suite1562 passed（exit0）は過去報告の引用であり、本ランで再実行していない。

### 11.2 既存未コミット差分・未追跡物

開始時にtracked差分があった2件は本ランで編集していない。

| path | 開始時worktree SHA-256 |
|---|---|
| src/retryloom/replay/host_supervisor.py | d88718797891bb344d710f927b06b527392690e95f92110ef1f01e098d99244c |
| tests/test_host_supervisor_ipc.py | 1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7 |

A4/A5は未追跡。ほかに`-.png`、`.claude/`、`.omp/`、`:-`、AGENTS.md、段1報告、PHASE4_BLOCKER.md、REVIEW_ADDENDUM3_ACL_XATTR.md、REVIEW_SUMMARY.md、a.o、benchmark base-restore、tools/omp-agent-org-offline、tests/test_host_operation_issuance.py、host_boundary/host_supervisor/runnerの.bak/.orig等が存在した。
いずれも削除・移動・取り込み・内容修正しない。git checkout/reset/clean等は実行しない。

### 11.3 検証と未実施範囲

本ランの検証対象は文書の要求1〜11、参照/hash/schema差分・時系列・failure ownershipの整合、既存file指紋とindexの保全である。
設計の独立読取reviewと文書の静的検査を行い、その結果は最終回答に記録する。コードの動作を文書検査で検証したとは主張しない。
独立reviewで通常C audit封印とaggregate S終了の待ち合わせ循環が指摘され、§4.4にinvocation単位の封印時点を明示した。未決事項を成功条件から除外する修正はしていない。
コード変更・test追加・pytest実行、native/observer/socket/qualification実走、pin/trust manifest/approval作成・採用、authorization発行は行わない。
provider dispatch、live replay、認証情報の参照・転送、課金、公開、push、原本上書き・削除も行わない。
正本archiveは参照のみ。新規文書1件という範囲を守るため同期しておらず、archive同期完了とは報告しない。

### 11.4 commit・最終状態

本ランはcommitしない。理由: 文書commitは任意であり、既存WIPと未追跡物があるworktreeで、新規追補6だけを未commitの成果物として残すためである。
したがって本ランのcommit IDはない。開始HEADを成果物commit IDと誤記しない。
コード受入は未達、mode qualification・deployment採用・live・段1受入・Step 5・releaseはBLOCKED、ready=false、production gate閉鎖を維持する。
