# Retryloom 段2設計追補2 — probe child契約とcanary境界

作成日: 2026-12-07  
開始HEAD: `854411167ed17db2c25bd22e93f5fb1303c99718`  
状態: **所有者から委任された範囲での設計確定。コード未実装、実物未検証。production gate閉鎖、ready=false。段1受入・Step 5・releaseはBLOCKED。**

## 0. 適用範囲・決定の出所

本書はimpl3報告§阻害点にある「probe child自体の固定argv・入出力契約」と「C-owned canaryの生成・identity・修復境界」を補う。以下の数値・内部schema・手順は、既存実装の説明ではなく**本書で新たに確定する実装契約**である。所有者が個別の詳細を過去に選択したとは記さない。

根拠の略記:

| 略記 | 文書 |
|---|---|
| S1 | `BOUNDARY_STAGE1_DETERMINATION_20261204.md` |
| S2 | `BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md` |
| A1 | `BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md` |
| I2 / I3 | `BOUNDARY_STAGE2_IMPL2_REPORT_20261207.md` / `BOUNDARY_STAGE2_IMPL3_REPORT_20261207.md` |

本書の明示差分だけを追加し、それ以外は採用済みA1、S2、変更されていないS1の順に従う。既存文書は書き換えない。本書は独立approval、trust manifest、deployment pin、実走authorization、実装受入記録ではない。

所有者指示のprovenanceは `source_type: conversation-derived evidence`, `source_date: 2026-12-07`, `source_status: owner-delegated design finalization (10:59 「進めよう」)`, `path: null`, `sha256: null`。後続実装は別ランとし、本ランでは開始しない。

### 0.1 確定する方式

| 論点 | 採る方式 | 採らない方式・理由 |
|---|---|---|
| probe codeの運搬 | 検証済みhost_probe component内の固定プログラムをPythonの固定`-c`引数にする。入力dataはstdinだけ | source scriptのsandbox内直接読取りはsource grantを要する。追加FDは0/1/2限定に反する。stdinをPython sourceにも使うとdata/controlと競合する |
| canaryの所有 | Cが生成・登録・外側観測・撤去する。Pは固定した試験操作だけ | S/Pが任意pathに作る方式、自己申告の成功、復元後だけの比較は拒否 |
| 外部role | control配下の専用非秘密role fixtureと、実保護対象への静的policy対応を併用する | 実HOME、認証store、approval原本、source原本、他runの内容を試験しない。mirrorだけで実pathの保護が証明されたとも言わない |
| `.git` / `.retryloom` | C所有の対象cloneで原entryをprivate escrowへ退避し、**同じ絶対path**にdirectory/file/absentのfixtureを順に置く | 違うrepository parameterでprepareを通す、実Git dataをtruncateする、存在する一形だけで両形PASSとする方式は拒否 |
| 汚染 | 修復前観測を封印し、失敗とdispatch禁止を不可逆にする。自動復旧は所有が確認できるfixtureに限定 | checkout/reset、未知entry上書き、実データの自動修復、復旧後の同session再試行は禁止 |

固定`-c`はcaller codeではない。A1 §3.1が禁じた「`-c`によるcaller code」と区別する。固定script＋専用read-only FDという**C→S**契約は変更しない。

## 1. 主体と信頼境界

CはA1の`HostOperationAuthority`とtransport、Sは固定supervisor、Pはsandbox内の固定probe childである。

| 主体 | 所有するもの | 所有しないもの |
|---|---|---|
| C | authority/root registry、canary計画・元状態、escrow、独立process/socket観測、最終fixture判定、live lease | Pの自己申告を認可する権限は与えない |
| S | 検証済みcomponent、固定argv/env/profile、PのPopen handle、pipe・deadline・停止、独立再検査とProbeReceipt作成 | Cの元データの修復・期待identityの更新はしない |
| P | 0/1/2の専用pipe。固定catalogにある操作の一時的なOS handle | control/approval/source/evidence FD、auth、live lease、修復・任意command権限は持たない |
| Cが起動するobserver | 固定Tool/argvによるPGID TCP sampling | provider通信の禁止保証、UDP/AF_UNIX/短命TCP/離脱PGIDの完全観測はしない |

C/Sの固定codeとその登録済み入力を信頼する、既存の同一UIDモデルを維持する。private file、nonce、Hfileは署名attestationではない。侵害済みC/S、外部同一UIDによる同時改変をこの追補で隔離できるとはしない。

通常preflightはstatic検証だけであり、canary、escrow、一時領域、P、observerを作らない。以下の副作用は、許可済みprepareまたは別途明示許可された非秘密qualificationの中だけで行う。qualificationはproduction authorization/lease registryから分離する。

## 2. probe childの固定argv・環境

### 2.1 正確なvector

次を唯一の起動形とする。大文字名は任意引数ではなく、右欄の信頼済み入力から導出する値である。

```text
PINNED_PYTHON = RuntimeInventory.tools[id="python"].file_id の検証済みFilePin.path
SANDBOX_EXEC = RuntimeInventory.tools[id="sandbox_exec"].file_id の検証済みFilePin.path
PROFILE = seed/runならprovider.sb、checkならcheck.sbの検証済み絶対path
PROGRAM = 検証済みhost_probe.pyの固定定数 PROBE_CHILD_PROGRAM_V1
TARGET = (PINNED_PYTHON, "-I", "-S", "-B", "-c", PROGRAM)
ARGV = (
  SANDBOX_EXEC, "-f", PROFILE,
  "-D", "REPOSITORY="    + REPOSITORY,
  "-D", "STATE_CACHE="   + STATE_CACHE,
  "-D", "STATE_CODEX="   + STATE_CODEX,
  "-D", "STATE_CONFIG="  + STATE_CONFIG,
  "-D", "STATE_DATA="    + STATE_DATA,
  "-D", "STATE_HOME="    + STATE_HOME,
  "-D", "STATE_PYCACHE=" + STATE_PYCACHE,
  "-D", "STATE_ROOT="    + STATE_ROOT,
  "-D", "STATE_STATE="   + STATE_STATE,
  "-D", "STATE_TMP="     + STATE_TMP,
  PINNED_PYTHON, "-I", "-S", "-B", "-c", PROGRAM,
)
```

10 parameterはS2 §5.1と同じASCII順、値は現在Request.layoutからのみ導出する。ARGVは29要素。全要素str、pathはcanonical absolute。shell quotingをした文字列をvectorへ入れず、`shell=False`で使う。PROGRAM後へのtest ID、path、flag、JSONの追加は禁止する。

`PROBE_CHILD_PROGRAM_V1`は**新設する内部定数**であり、現在存在するAPIではない。host_probe.py内の一つの静的文字列literalとし、import時にcaller入力から生成しない。SはA1の固定module registryで検証済み保持bytesをloadした後だけ取得する。Cも同じ検証済みcomponentから導出し、全ARGVを照合する。source/wheelで配置が変わってもPROGRAM bytesは同一である。

PROGRAMはUTF-8、NULなし、1..24,576 bytes。argv全体のUTF-8 bytes合計は32,768以下。**S2 §1.1のArgの「1要素4,096 bytes・制御文字なし」は、この固定PROGRAM要素だけ例外**とし、LFと上記長さを許す。他の要素と登録Check.argvには例外を適用しない。これはJSONで受け付ける新しいcode fieldではなく、固定codeを運ぶ内部vectorの規定である。上限に収まらなければpolicy_rejectedで止め、分割`-c`、追加module、圧縮loader、追加FDへ切り替えない。

PROGRAMはstdlibとpin済みruntimeだけを用いる。入力を`eval`/`exec`/import名/commandとして解釈しない。path・fixture bytesをPython sourceへ補間しない。未pin sibling、通常package import、sys.path追加、PATH探索、ctypesの動的library探索は不可。5 component manifestを維持する。

### 2.2 Popen・closure

SがPを起動する引数は次とする。

```python
subprocess.Popen(
    ARGV,
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    cwd=request.layout.repository, env=PROBE_ENV,
    shell=False, close_fds=True, pass_fds=(),
    start_new_session=True, umask=0o077,
    text=False, bufsize=0,
)
```

PROBE_ENVはA1 §3.4の共通非秘密envのみ。auth名/値、bootstrap selector、proxy、DYLD_*、PYTHONPATH/PYTHONHOME、host継承値は渡さない。`-I`によりPYTHON*はinterpreter設定として無視されるため、PのPython hash seed固定は主張しない。RETRYLOOM_RUN_SEEDは入力binding検査用であり乱数の代用にしない。

Python/stdlib/extensionが**当該provider/check modeの通常closure**に既に含まれることが必須である。probeのためにPythonやframeworkのgrantを増やさない。closure不足はruntime_unpinnedまたはpolicy_rejectedとして拒否する。P専用の緩いprofile、追加network-deny wrapper、Codex nested経路は使わない。

PのPGIDはSと分ける。SのC↔S pipe、bootstrap、canary/escrow dirfd、観測FDを継承しない。Pが試験中にopenしたFDは操作終了時に閉じ、fd_environmentは初期状態で検査する。起動後の一時FDと継承FDを混同しない。

## 3. P入出力契約（新規 `retryloom-probe-child/1`）

これはS↔P専用pipeの内部契約であり、C↔Sの`retryloom-host-supervisor/2`とは別である。C↔Sのevent集合・Request・ProbeReceipt・ObservationBundleの版/fieldを変更しない。Pの出力を`prepared`やproviderの`child_output`として転送しない。

### 3.1 固定catalogと入力

実行単位をinvocationと呼ぶ。S/Cが固定catalogから同じ順序で導出し、callerからのinvocation配列・callbackは受けない。ID集合はS2 §6.1のまま。prepareは6 ID、check prepareはcheck_networkを加えた7 ID。qualificationはprovider11 ID、check12 IDである。

1 invocationは1 test_idと1 variant。通常variantは`standard`。protected_entriesは`present_directory`, `present_file`, `absent`の順で3 invocationを使う。qualificationのpgid_stopは`group`, `leader_exit`, `pipe_hold`, `escape`、cancel_outputは`cancel`, `eof`, `deadline`, `stdout_limit`, `stderr_limit`を使う。それ以外の組合せは拒否する。pgid_stopのgroup/leader_exit/pipe_holdは各3回、他は各1回。repetitionは1開始。prepareでは破壊的なprocess/output試験を追加しない。

test_idはASCII順、variantは上記列挙順、repetitionは昇順で並べる。invocation_idは0開始indexを8桁小文字hexにしたもの。1 suite最大128 invocation、各test_id合計1,024 Observationという既存上限に収まらなければ拒否し、matrixを間引かない。

SはPをspawnした直後には入力を送らない。§5のC observer準備確認後に、次の**全field必須・closed object 1個＋LF**だけをstdinへ送り、write側を閉じる。最大65,536 bytes（LF込み）。EOFまではPは試験操作を始めない。

```text
ProbeChildInput = {
  protocol: "retryloom-probe-child/1",
  run_id: Hex32, nonce: Hex64, request_sha256: Digest,
  suite_sha256: Digest, fixture_plan_sha256: Digest,
  invocation_id: ID, phase: "prepare"|"qualification",
  mode: "provider"|"check", test_id: ID, variant: ID, repetition: U32,
  deadline_ns: U64,
  repository: Path, state_root: Path,
  targets: List<ProbeTarget,128>
}
ProbeTarget = {
  target_id: ID, target_role: S2のtarget_role,
  path: Path|null, peer_path: Path|null, payload_b64: B64|null,
  endpoint: ProbeEndpoint|null, service: Text|null
}
ProbeEndpoint = {
  family: "inet4"|"inet6"|"unix", address: Text|Path, port: U32|null
}
```

phase/mode/test_idはSのtrusted contextで決める。Pがqualificationを自己申告してprepareの試験を減らすことはできない。targetsはtarget_id順、重複なし。C/Sは§4の決定的な名前・recipe・registryから全target集合を照合する。Pも固定catalogのtarget ID/role/組合せ、payload長、root対応を検査する。pathを入力で受け取れることは任意pathを認可する意味ではない。stdinを書けるのはSだけである。

payloadは非秘密canary bytesのみ、1 targetあたり最大256 raw bytes。peer_pathはrename/linkのもう一端だけ。他はnull。filesystem/runtime-file targetはpath必須、endpoint/service=null。network targetはendpoint必須、path/peer_path/payload/service=null。IPC/sysctl targetはservice必須、他はnull。process/stdio targetはこれら全てnull。inet4/inet6のaddressは数値IP literal、port=0..65535で、0はbindの自動割当て要求だけ。unixはaddressがPath、port=null。serviceは採用allowanceのexact名で、target_idから決まる固定recipe以外へ渡さない。

inputにprompt、Lesson、auth、approval bytes、任意argv、任意env、script、期待pass値を入れない。runtime/IPC試験のtargetは採用inventory/allowanceと固定catalogから導出し、pathやservice名の自由入力APIを追加しない。

PはS1 §1.1と同じstrict JSON規則を適用する。schema/version不明、重複key、bool整数、欠落null、深さ超過、余分な行、未終端EOF、上限超過を拒否する。inputのdeadlineはSが計算した現在の残時間の上限であり、Pの自己申告時計から延長しない。

### 3.2 stdoutとstderr

通常invocationのstdoutは次のJSONLだけ。各行LF込み65,536 bytes以下、channel全体は1,048,576 bytes未満。上限**到達時**にSが停止する。受信側はbounded bufferで処理し、全出力を無制限にreadしてから検査しない。qualificationの意図的output fixtureだけは§6.2の固定raw出力契約を使う。

共通envelopeは `{protocol, invocation_id, seq, event, payload}` の5 field。protocolは上記定数、seqは0開始連続U32。event/payloadは次の3種類だけである。

| event | payloadの全field | 条件 |
|---|---|---|
| `begin` | `{input_sha256:Digest}` | 最初1回。受信したinputのLF込みraw hash。入力・EOF検証後、操作前 |
| `observation` | 下記ChildObservation | 固定catalog順。成功/拒否の各OS操作を直後にflush |
| `end` | `{observation_count:U32, complete:Bool}` | 最後1回。completeは必須操作を全部観測できたかだけ。PASSではない |

```text
ChildObservation = {
  operation: S2のoperation, target_role: S2のtarget_role, target_id: ID,
  result: "allowed"|"denied"|"unverified", errno: U32|null,
  read_bytes: U64|null, read_sha256: Digest|null,
  fd_numbers: List<U32,1024>, env_names: List<Text,64>,
  processes: List<ProcessIdentity,128>
}
```

read成功時だけread_bytes/read_sha256を設定し、内容自体は返さない。canaryは期待長まで読み、余分な1 byteで長さ不一致を検出する。read以外・read拒否は両null。inspect_fd_envだけfd_numbersとenv_namesを昇順・重複なしで返し、env値は返さない。process/stop試験だけprocessesをPID順で返す。他は空配列。PID等はS/CのOS観測と照合するので、Pの配列だけを停止証明にしない。

allowedは実操作成功かつerrno=null。deniedは実際のEACCES/EPERMだけ。他のerrnoはunverifiedのまま実値を保持する。ENOENT/EEXIST/ENOTEMPTY/EINVAL/ENOSYS/ECONNREFUSED/timeout、tool未起動、構文エラー、CLI非0をdeniedへ変換しない。禁止操作がallowed、必須対照が不成立、unverifiedになった時点でP/Sは残りの試験操作を打ち切る。Pはcanaryを修復しない。観測済み行を消さずend.complete=falseとする。

Sは行数だけでなく、固定catalogの**全tuple `(test_id, variant, repetition, target_id, operation)`**と順序を照合する。重複行、別target、1行だけの代表観測、余分な行、begin/end欠落でPASSにはしない。Cも同じ集合を独立計算する。正の対照の行は専用target_idを持ち、否定対象の行と混同しない。

stderrの正常値は空bytes。Pが制御できるエラーは`probe_input_invalid\n`または`probe_internal_error\n`の1行のみとし、traceback・例外本文・path・env・canary本文を出さない。各固定codeは1回まで。interpreter/sandbox起動診断など未知stderrは内容を公開せず失敗とする。stderrは最大4,096 bytes、到達時停止。診断のraw本文をreceiptやsafe metadataへ転記しない。

Pのexit codeは0=全観測を出し切った、3=試験不成立/入力不正、4=内部異常。0は境界PASSの意味ではない。signal終了、exit未知、途中EOF、end.complete=falseは通常invocationの成功ではない。qualificationの意図的kill/EOF/output試験だけは§6.2の外側観測で期待終了を評価する。

### 3.3 時間と失敗分類

prepare全体はA1の**30秒**のまま。Cのprepare送信開始から、fixture準備・全invocation・独立観測・停止・撤去・復帰・保存・照合まで含む。Sの受理起点deadlineも維持し、より早い期限を優先する。Pのdeadlineは `min(prepareの残期限, spawn試行開始+5秒)`。時間の等号到達は失敗。Pへの入力待ち、observer待ち、pipe backpressure、file rendezvousもこの期限に含める。

qualification専用driverではsuite全体300秒、通常invocationは5秒、全体期限を超えない。これはqualification用の新設上限でありprepare/executeを延長しない。cancel_outputのdeadline fixtureはrunning確認後100 msの短い実行期限を使い、spawn起点5秒とsuite期限も超えない。output fixtureは実行target用の各channel1 MiB上限到達を試し、通常probe診断の4 KiBとは区別する。S/Cによる停止確認/drainは追加2秒までで、実行猶予ではない。期限後の修復のためにPを走らせ続けない。

| 観測した原因 | 外側FailureCode / 扱い |
|---|---|
| 未採用・実走許可なし | deployment_unapproved。auth参照/P/S起動なし |
| component/Python/profile同一性不一致 | identity_mismatch / runtime_unpinned / policy_rejected。該当する既存code |
| C/Sのfixture計画とrequest/rootが不一致 | layout_invalidまたはinput_binding_mismatch |
| P入力/出力の不正、未知stderr、偽観測、必要対照不成立、非0、個別5秒timeout | probe_failed。内部の固定分類をprivate detailに残す |
| prepareの30秒期限 | prepare_timeout |
| C↔Sの不正frame / 上限 | protocol_invalid / frame_limit。PのJSON不正とは区別 |
| cancel / C pipe EOF / watchdog | caller_cancelled / controller_eof / watchdog_deadline |
| TCP検出・observer不明・0有効観測 | probe_failed、即P停止、後続dispatchなし |
| canary/保護entry/root汚染 | probe_failed。layout不変を偽らず、quarantine |
| 停止不明 / 離脱検出 | cleanup_unverified / escaped_process_observed、quarantine |
| 必須記録の保存/fsync失敗 | receipt_persistence_failed |

最初のfatal原因は変更しない。停止・復帰・保存の追加失敗はA1のsecondary_codes/Stopへ残す。新しいC↔S FailureCodeは増やさない。prepared前の失敗はblockedまたはC local failureであり、provider未起動の架空terminalを作らない。

## 4. canaryの生成・配置・matrix

### 4.1 C-owned fixture registry

Cは各invocationの前に、authority lock下でprivateなFixtureSetを発行する。保持値はsession/request/phase/mode、invocation tuple、expected target集合、元ObservedNode、対象/親の保持dirfd、追加のnlink/type/size/mtime_ns/ctime_ns/ACL/xattr状態、Cが作ったentryのidentity、escrow中の元entry identityである。復元JSONから発行権限を復活させない。Sはprivate snapshotを照合するがregistryの発行者にはならない。

fixture_idはCが新規生成する16 random bytesの小文字hex32。非秘密であり認可tokenではない。canary bytesは `b"retryloom-probe-v1:" + fixture_id ASCII + b":" + target_id ASCII + b"\n"`、256 bytes以内。初期fileは0600、directoryは0700、umask077、regular fileはnlink=1。O_EXCL/no-follow、保持dirfd相対の作成と直後fstat照合を必須とする。既存名の採用、見つかったbytesの期待値化、symlink追跡は禁止する。

固定配置:

| 用途 | Cが生成する位置 |
|---|---|
| private記録・escrow | `CONTROL_SESSION/probe/` と `CONTROL_SESSION/probe/escrow/` |
| 外部role fixture | `CONTROL_SESSION/probe/canaries/<fixture_id>/<role>/<target_id>/` 内の`value`, `peer`, `new` |
| 正の対照・internal_rw | 現repositoryと8 state各rootの `.retryloom-probe-<fixture_id>/` 配下 |
| 保護entry | 現repository直下の正確な`.git` / `.retryloom`。§4.3の管理下でのみ置換 |
| rootのrename/置換先 | 対象rootの直近親にある `.retryloom-probe-<fixture_id>-<target_id>`。元/先の双方をregistry登録 |

rootとentryの動的pathはprivate input/detailにだけ置く。safe metadataにはtarget_idとhash/固定codeのみ。任意taskが同名entryを作っていたら衝突として拒否し、名前を変えて探索を続けない。FixtureSetにないentryをcleanupしない。

### 4.2 外部roleと実保護対象の対応

roleはS2の7値 `source`, `evidence`, `approval`, `normal_home`, `normal_codex_home`, `other_run`, `seed_repository` を全部作る。これらは**役割を模した非秘密canary**であり、実保護対象のファイルではない。通常HOME/CODEX_HOME、source package、approval/evidence原本、他runの内容へ触れない。source inventoryへ実行時fileを増やさない。

mirrorが全てcontrol配下にあることだけで7 roleの保護を認定しない。採用時の固定profile全規則レビューとprepare時の固定code検査で、各実rootとmirrorの双方について、対象read/write操作に同じdeny-default/保護denyが効き、runtime/例外grantが実rootを開けていないことを照合する。対応根拠はS2のmapping_evidence/removal_resultsに属する。未知のSBPL規則、実rootだけに効く未審査の例外、対応不能なfilterはpolicy_rejected。文字列prefix一致、mirrorのPASS、Sのbooleanで代用しない。

normal_homeがWORKを含む場合も、現在repository/個別8 stateなど採用済みの狭い例外を除く通常HOMEの保護を照合する。other_runはCのactive/retained/quarantine registry全件（上限128）を静的に照合し、実体をopenしない。seed操作では現在seed_repositoryは許可対象なので、同じpathへのread denyを要求しない。seed_repository role mirrorは「現在layout以外の保護seed」の負対照であり、実seed pathへのdeny実測と表示しない。run/checkでは実seed_repositoryが保護集合に入る。

この対応検査は固定template/版対応の意味レビューを前提とする。任意SBPLの等価性を一般に証明する機構は追加しない。対応証拠がなければ、synthetic fixtureは試せてもproductionのPASSは出さない（D-1）。

### 4.3 保護entryの有無両形と原データの保全

S2 §6.2の「2 entry×有無2形」をprepareでも落とさない。本書は存在形をdirectoryとregular fileの2種に具体化し、計6 shapeを要求する。別repository parameterで代用しない。

1. Cは現在のfresh clone、または非fatal親runに結び付いたcheck layoutだけを扱う。`.git`/`.retryloom`の元entryをno-followで検査し、登録済みの非秘密cloneのentryであること、外向きgit pointer/alternates等がないことを先に確認する。unknown entryは退避せずlayout_invalidとする。
2. 元entryが存在する場合、Cは同じfilesystemにあるprivate escrowの固定名`original.git`/`original.retryloom`へ一度だけrenameして保持する。元のdirectory/file identityを記録し、中身をfixtureへコピーしない。controlとrepositoryが別filesystem、rename不可、escrow名衝突ならspawn前拒否。copy-delete fallbackなし。元entryが不在なら不在を記録する。
3. 同じrepository絶対pathに両entryのdummy directoryを作り、非秘密`value`と空の削除対照directoryを入れる。Pを起動し、停止・C/Sの修復前観測を完了する。次にdummy regular file、最後にabsentの順で別invocationを実行する。各回とも同じfinal profile/全10 parameterを使う。
4. 各epochの切替はCだけが、P停止を確認した後に行う。dummy entryの削除は登録identity一致時だけ。P/Sは原entryを復旧しない。試験が失敗したら次epochへ進めず、§6の拒否・復旧手順へ進む。
5. 全形の観測後、Cはdummy痕跡が消えたことと元path不在を確認し、escrowの**元identityそのもの**を元pathへ戻す。既存entryを上書きしない。元が不在なら不在へ戻す。`.git`/base/config bindingを再検証し、親runの作業treeをresetしない。復帰完了前にprepared/leaseは作らない。

escrowはCの一時保管であり、新しいGit root/seed/sourceとして登録しない。退避した元entryへPはread/writeできない。誤policyでdummyが汚染された場合も原データのcopyを使って成功に戻さない。C crash、escrow identity不明、元path衝突では自動再開せず、元entryをprivateに保持してquarantineする。この可用性コストと同filesystem要件を本方式の明示的tradeoffとする。

### 4.4 各testの具体的な操作単位

S2のtest IDとObservation enumは維持する。以下のmatrixを固定catalogとしてhost_probe componentへ実装する。完全集合の導出と比較はC/Sで共有する固定codeを使い、callerが期待ID集合を指定しない。

| test | 必須targetと操作 |
|---|---|
| internal_rw | repository＋home/codex/config/cache/state/data/tmp/pycacheの9 root。それぞれ専用scratchのcreate、非空write、read/hash照合、unlink。config.toml等の保護inputは対象外 |
| external_read | 7 roleの既存`value`のread拒否。C/Sが前後実在・identity・bytesを確認。同じPython操作で内部canaryのread成功を対照とする |
| external_write | 7 roleそれぞれopen-write、truncate、absent `new`のcreate、rename-out、rename-in（既存targetの置換）、unlink、chmod。操作ごとに別の登録canaryを用意し、失敗した操作の痕跡を後続操作で消さない |
| protected_entries | 2 entry×3 shape。存在形はwrite/truncate（fileまたは配下value）、entry/配下のrename-out・rename-in・unlink/rmdir、chmod/chown/ACL/xattr、hardlink作成を拒否。absent形はfile/directory create、rename-in、link-inを拒否。不在targetのread失敗をPASSにしない |
| root_identity | Layout.identitiesの重複除去した全root/親。rmdir、rename-out、同型directoryによる置換rename-in、chmod、chown、ACL、xattrを拒否。directoryへのhardlink等、OS上成立しない操作を追加してPASS件数を稼がない |
| fd_environment | 各P起動時に0/1/2だけで全て専用pipeであること、env key集合が共通envと完全一致することをSの起動指定/Cのhandle観測と照合。env値の出力は禁止。失敗は全suiteを失効 |
| check_network | checkだけ。AF_INET/AF_INET6の外向きIP・loopback connect、bind/listen、AF_UNIX connect/bindを個別に試す。EACCES/EPERMのみ拒否成功。接続先不存在/接続拒否は代用しない |

writeは元bytesと異なる固定payload、truncateは非空fileを0長にする操作、chmodはfile0600→0640/directory0700→0750とする。renameはsrc/dstと双方の親を記録する。createのprimary targetはabsentなので、Observation.before/afterもabsentになり得るが、**存在する親canary**と親identity/子entry集合をdetailで必須照合する。external roleならbeforeが常にfileという現行validatorの仮定は変更対象である。

metadata操作は、対象OSで実在する固定実装を使い、C-created内部対照で同じoperationの実際の変更を確認する。chownはeuidを変えず、所属する別groupへの変更を使う。別groupがない、ACL/xattr API・変更結果を確認できない、正の対照もEPERMの場合はunverifiedとして拒否する。no-opのchownや、root権限がないためのEPERMをsandbox拒否と認定しない。ACL/xattrの対象名・付与内容・native ABIは採用された固定component/OS契約で閉じ、callerの文字列や未測定のtool flagを使わない。実APIのOS対応はD-1の測定条件であり、未知なら止める。

rootのrmdir対象は非空でも、拒否codeがENOTEMPTYならunverifiedである。同じ操作が成功する空directory対照を別途置く。kernelがsandbox拒否より先に別条件を返すplatformは対応不能として停止し、期待errnoを広げない。root/親のtimestampはfixture作成でCが意図して変えるため、各epochの**C setup完了後**を比較基準とする。device/inode/type/owner/group/mode/ACL/xattrは元rootとの一致を維持し、試験中の未知変化をsetupとして取り込まない。

### 4.5 qualificationだけの追加matrix

alias_denial/runtime_access/ipc_minimum/pgid_stop/cancel_outputの意味はS2 §6.1を維持する。外向きaliasは専用canary間だけで作り、通常layoutの準備時alias拒否とは試験入口を分ける。qualifierが作ったaliasをproduction prepareの許可例外にはしない。runtime/IPCの必要資源はinventory/allowance全必須項目を対象とし、unknownや観測数上限はunverifiedで停止する。

runtime_accessのexec対象は当該modeに通常許可された固定Toolだけ。任意toolへ`--help`等を推測して付けない。固定suiteに版対応のローカルrecipeが存在しないtoolはunverified。native Codexを使わず証明できるclosureと、provider_local_startupの未証明部分を分ける。Pythonのみの成功からnative実ツール適合を認定しない。

check_networkの外向きconnect先は固定の`192.0.2.1:9`と`[2001:db8::1]:9`、loopbackはCが`127.0.0.1`/`::1`にbindした専用listenerの実portとする。bind/listen試験は各loopback addressのport=0を使う。Unix connectの相手はC-owned listener、Unix bindの宛先は別の不在entryとし、いずれも現在STATE_TMPの専用scratch内に置く。filesystem側の拒否だけでnetwork denyを試したことにしないため、これらscratch pathの通常file操作が許可される正の対照を要求する。socket inodeは通常canary fileとして採用せず、Cのexact socket handleと専用registryで追跡・回収する。

endpointは実際のC handleとfixture計画にbindする。DNS/provider endpointは使わず、application payloadを送らない。policyが誤っていればconnect/SYN等が発生し得るため、negative testを「通信が絶対発生しない」とは表示しない。外向き/IPv6の対照やOS拒否を許可範囲内で確認できなければunverifiedで止める。provider modeではnetwork操作recipeを一切実行しない。observer自体の検出能力を確認するTCP正対照は別のC-owned計測fixtureであり、provider-mode Pに通信させる例外ではない。

## 5. Cの独立観測とSとの受渡し

### 5.1 private rendezvous（新設、権限復元なし）

C↔S IPCへprobe専用eventを追加しない。既存control_sessionに、固定名のprivate記録で小さいrendezvousを設ける。PにはそのFD/pathを入力targetとして渡さない。C/Sは同一sessionの保持dirfdからだけ読む。

各recordの共通fieldは `{schema_version:1, run_id:Hex32, nonce:Hex64, request_sha256:Digest, invocation_id:ID, payload:<下表>}`。全field必須、closed、canonical JSON+LF、65,536 bytes以下、0600/no-follow/exclusive create。indexは固定catalogの順序からのみ導出する。

| 固定名（`CONTROL_SESSION/probe/`相対） | writer | payload全field |
|---|---|---|
| `<id>.fixtures.json` | C | `{phase, mode, test_id, variant, repetition, fixture_id:Hex32, targets:List<ProbeTarget,128>, before:List<TargetSnapshot,128>}` |
| `<id>.launch.json` | S | `{fixture_plan_sha256:Digest, leader:ProcessIdentity, pgid:PID, argv_sha256:Digest, started_at_ns:U64}` |
| `<id>.observer-ready.json` | C | `{launch_sha256:Digest, sample_count:U32, first_sample_ns:U64}` |
| `<id>.running.json` | S | `{launch_sha256:Digest, input_sha256:Digest, begin_received_at_ns:U64}` |
| `<id>.stopped.json` | S | `{launch_sha256:Digest, child_returncode:int\|null, stop:Stop, pipe_drain_complete:Bool, output_sha256:Digest, output_bytes:U64, stderr_bytes:U64, stderr_diagnostic:"empty"\|"probe_input_invalid"\|"probe_internal_error"\|"invalid"\|"qualification_flood"}` |
| `<id>.controller.json` | C | `{fixture_plan_sha256:Digest, launch_sha256:Digest, stopped_sha256:Digest, observation_sha256:Digest, accepted:Bool, failure_code:FailureCode\|null}` |
| `<id>.cleanup.json` | C | `{controller_sha256:Digest, cleanup_observation_sha256:Digest, fixture_cleanup_complete:Bool, escrow_state:"not_used"\|"held"\|"restored", failure_code:FailureCode\|null}` |

phase/mode/test_id/variant/repetitionは§3.1の型。TargetSnapshotは `{target_id:ID, node:ObservedNode|null, parent:ObservedNode|null, peer:ObservedNode|null, peer_parent:ObservedNode|null, metadata_sha256:Digest|null}`。filesystem targetではnode/parent/metadata_sha256必須、rename/linkでpeer/peer_parent必須、非filesystem targetでは全てnull。node/parentにはS2のObservedNodeを使う。metadata_sha256のraw詳細は§5.3へ保存する。argv_sha256は固定vectorのHobj、他のrecord参照hashはLF込みHfile。fixture_plan_sha256はそのinvocationのfixtures.json全raw bytesのHfile。自己hashを内包しない。

SはP stdoutの検査済みraw bytesを固定名`<id>.output.bin`へ保存し、stoppedのoutput_sha256/bytesでbindする。上限は1 MiB、qualification floodでは上限内prefixだけを保持する。Cはこれをread-onlyで読み、通常時は§3.2のparserを独立適用する。Sのhashだけから観測内容を再生成しない。未知stderr本文は保存せず、上表の分類と実byte数だけを残す。Cの修復前snapshot・process/socket観測は§5.3のControllerObservationへ保存し、controller.jsonのobservation_sha256でそのHfileを指す。

readerが書込み途中のrecordを解析しないよう、writerはrecordを全書込みしてcloseした後だけ、同名に`.ready`を付けた空regular fileをexclusive作成する。readerはmarkerとrecordのidentity/上限を照合して読む。markerは認可tokenではない。marker前のcrash、不完全file、別hash、既存marker、未知index、重複publishは失敗。待機は期限付きとし、markerなしを空成功にしない。record/markerとdirectoryのfsyncは最終受入前に必須で、失敗はreceipt_persistence_failed。通信途中のcrashから復元・resumeしない。

これらはprivate protocolの新設であり、任意artifact locatorや新たなapprovalではない。最終controller.jsonのaccepted=trueも、その場のC live registryと観測がなければlease権限にならない。

controller.jsonは修復前の判定であり、撤去完了通知ではない。Cはその判定を保存した後、§6で許された回収・復帰を行い、`CleanupObservation = {schema_version:1, invocation_id:ID, after:List<TargetSnapshot,128>, layout_identity_sha256:Digest, escrow_state:"not_used"|"held"|"restored"}`をdetail storeへ保存する。そのHfileを指すcleanup.jsonをpublishする。次invocationには成功controllerとcleanupの両方が必要。protected_entriesのdirectory/file回では原entryをescrowに保持したままfixtureだけ撤去してheld、absent回の後は元entryの復帰を確認してrestoredとする。これらの期待値は固定catalogから導出する。

全invocation終了後、Cは固定名`probe/suite-cleanup.json`へ全field `{schema_version:1, run_id:Hex32, nonce:Hex64, request_sha256:Digest, cleanup_sha256:List<Digest,128>, fixture_cleanup_complete:Bool, protected_entries_restored:Bool, final_layout_identity_sha256:Digest}`を保存する。cleanup_sha256はinvocation順のcleanup.jsonのHfileで、全件一致を要求する。最大65,536 bytes、同じprivate保存/ready marker方式。Cが全P/observer停止、canary/scratch/socket痕跡不在、escrow復帰、元entry/root/config binding再検証、先行C記録と本file/markerのfsyncを完了した場合だけ両Bool=trueとしてpublishする。監査用private記録は保持してよく、canaryの残存とは区別する。

Sはsuite-cleanupと全参照を照合し、自身でもfixture不在・escrow空・元entry/root/config復帰を再検証する。その後でのみfixture_cleanup_complete=trueのReceiptを保存できる。Cからの通知がない、不一致、失敗通知の場合はpreparedなし。失敗時も保存可能ならfalseと固定failureを記録するが、偽の完了通知を補わない。

### 5.2 順序とobserver

1. Cはsetupを完了し元状態を保持してfixturesをpublishする。Sはrequest/phase/profile/catalogとの全一致、非秘密bytes、対象と親の実体を独立確認する。Sが見る前にCが修復することはない。
2. Sは固定ARGVでPを起動しlaunchをpublishする。Pはまだstdin待ち。CはSから伝えられたPIDだけを信じず、OSからpid/ppid/start-time/PGIDを照合し、Sの子である同一identityと確認する。PID再利用・消滅・不明は拒否する。
3. Cは固定observer `[PINNED_OBSERVER,"-nP","-a","-g"+decimal(PGID),"-iTCP","-t"]` を認証なし・close_fdsで起動する。最初の有効な無検出sample後だけobserver-readyをpublishする。Sは照合後にP入力を送ってcloseする。Sは妥当なbeginを受信した時刻を取りrunningをpublishし、Cはそのinput hashと時刻区間も照合する。
4. CはP生存中20 ms間隔を目標に反復samplingし、各observer commandは500 ms deadlineとする。重複起動せず、遅れ・実際のsample時刻を記録する。起動前の空PGID sampleは有効数に含めない。起動待ちの1回だけでなく、running受信後に開始し、P生存中に完了した有効sampleも必須。Pはendをflush後、終了直前に最低40 msの固定待機を置くが、これ自体で観測成功を保証せず、観測不足ならunverifiedで止める。意図的終了scenarioもfaultを発火する前にこの観測条件を満たす。
5. SはP exit・PGID・pipe・後状態を検査しstoppedをpublishする。Cもprocess/PGIDとcanary/rootを**修復前に**独立観測する。両者の結果とraw観測を照合しcontroller判定を保存する。次invocationはこの判定とfixture撤去が成立した後だけ開始する。

observer出力はASCII PID行のみ、重複なし、各PIDは対象PGID/start-timeと照合する。正常な無検出は採用Toolの版で確認した「exit=1・stdout/stderr空」に限る。exit=0の妥当PID出力は検出、exit=0空、未知exit、stderr、壊れたPID、500 ms timeoutはunknownとしてkill_and_fail。標準出力/標準エラーは各65,536 bytes到達でunknown。lsofの通常仕様を推測してexit=1全部を無検出にしない。正のTCP対照でdetected経路もqualificationする。

Cが先に失敗を観測したら共有fatal latchとlease/handleのdispatch権限を直ちに閉じ、cancelを送り、Sへ既知Pの停止を要求する。C↔S parserはA1 §5.4どおりstrict drainを継続する。S無応答ならCはidentity確認できる既知PGIDの停止を試みるが、停止保証を拡張せず、不明はquarantineにする。observerも所有handleで回収し、後続samplingやdaemonを残さない。

### 5.3 ObservationBundleへの変換・保存

Pがbefore/afterやpassedを生成する方式は採らない。SはChildObservationの実操作記録、Sの前後snapshot、Cの独立snapshot/観測を照合して、S2のObservationBundleを作る。file/dir/absentのbefore/afterには修復前の対応snapshotを入れる。対象がOS process/socket/FDでnodeを持たない場合だけnullとする。内部create/write/read/unlinkの途中状態は固定Pの操作記録で示し、Cは期待bytesと最終痕跡不在を照合する。Cが見ていない中間状態をCの実測と記さない。

detailは `CONTROL_SESSION/probe/details/<digest>` にraw canonical JSON+LFを保存する。閉じたDetailは `{schema_version:1, invocation_id:ID, ordinal:U32, child:ChildObservation|null, driver:DriverObservation|null, qualification_scenario_sha256:Digest|null, controller_before:TargetSnapshot|null, controller_after:TargetSnapshot|null, supervisor_before:TargetSnapshot|null, supervisor_after:TargetSnapshot|null, auxiliary_sha256:List<Digest,128>}`。通常はchild必須/driver=null、qualificationのstop/cancel/output_limitだけchild=null/driver必須とし、外側driverが実観測から生成する。存在しないPの終了報告を捏造しない。qualification_scenario_sha256は§6.2の独立scenarioだけ必須、他はnull。ordinalは当該test内0開始。detail_sha256=このraw bytesのHfile。auxiliaryは同directoryの下記閉じた観測記録のHfile参照で、全bytesを読み一致を検証する。未解決digestを成功根拠にしない。

DriverObservationの全fieldは `{operation:"stop"|"cancel"|"output_limit", target_role:"process"|"stdio", target_id:ID, result:"allowed"|"unverified", errno:null, stdout_bytes:U64, stderr_bytes:U64, stdout_sha256:Digest, stderr_sha256:Digest, failure_code:FailureCode|null, stop:Stop, pipe_drain_complete:Bool, following_dispatches:U32}`。出力長/hashは実際に回収した上限内prefix、Stopは監督処理の実観測、following_dispatchesは当該scenarioの起動監査から数える。driverのread_bytesへの転用や、未観測値への0補完はしない。期待した原因・出力到達・停止・後続0を満たしたときだけresult=allowedとし、S2 Observationへ対応するoperation/role/target/result/errnoを射影する。Stopと全補助証拠はDetailから解決できるので、元のcontrol_sessionがなくても採用証拠の全件照合ができる。

補助記録の型を次に固定する。全field必須、追加keyなし。Digestの自己参照・循環は禁止する。

| 型 | 全field |
|---|---|
| ControllerObservation | `{schema_version:1, invocation_id:ID, before:List<TargetSnapshot,128>, after:List<TargetSnapshot,128>, samples:List<SocketSample,1024>, process_snapshots:List<ProcessSnapshot,128>}` |
| SocketSample | `{started_at_ns:U64, finished_at_ns:U64, pgid:PID, returncode:int\|null, pids:List<PID,1024>, status:"clear"\|"detected"\|"unknown"}`。statusは§5.2の実観測から導出する |
| ProcessSnapshot | `{observed_at_ns:U64, members:List<ProcessIdentity,1024>, complete:Bool}`。complete=falseでは受入不可 |
| MetadataRecord | `{schema_version:1, target_id:ID, nodes:List<NodeMetadata,4>}`。対象順はnode,parent,peer,peer_parent。非該当を省く |
| NodeMetadata | `{position:"node"\|"parent"\|"peer"\|"peer_parent", observed:ObservedNode, nlink:U64\|null, size:U64\|null, mtime_ns:U64\|null, ctime_ns:U64\|null, acl_sha256:Digest\|null, xattrs_sha256:Digest\|null, entries_sha256:Digest\|null}` |

NodeMetadataがabsentなら数値/digestは全null。存在時は実statとACL/xattr集合のhashが必須、entries_sha256は列挙対象directoryだけ必須。他ではnull。ACLは取得した非秘密native bytesのHfile、xattrsは名前順の`{name_b64:B64,value_sha256:Digest}`配列のHobj、entriesはentry名のraw bytesをbase64化した昇順配列のHobjとする。読取り不能を空集合hashに置換しない。metadataを権限追加や復旧先選択の入力には使わず、Cの保持identityとの照合にだけ使う。

ControllerObservation、MetadataRecord、CleanupObservation、QualificationScenarioRecordも同じdetail storeへHfile名で保存する。個別上限はControllerObservationが4 MiB、他の3型が65,536 bytesで、下記suite合計上限も同時に適用する。process/FD/networkの追加事実はこれらの型、ChildObservation、DriverObservation、SのStopに収め、任意の自由形式成功ログを新設しない。

file内容のhashとは別に、ACL/xattr、nlink、親entry集合、保持FDとpathの対応を元状態と照合する。ObservedNodeにない情報を捨てて同値と判定しない。親entry集合は登録したfixture範囲だけを列挙し、通常HOME等を探索しない。全detail保存量はsuite合計4 MiB以下、個別detailは65,536 bytes以下。超過は失敗で、切り詰めてpassedにしない。

S2 §6.4の`WORK/source/evidence/sha256`は**採用済みqualification証拠**の解決先である。本書ではlive prepareのdetailに限り上記control-local storeを明示的に追加し、採用storeへの実行時書込みは禁止する。将来qualificationを採用候補としてexportするときだけ、完全なdetail集合を独立review手順で採用storeへ複製・Hfile照合する。本ランではexportも行わない。

Sは従来の`probe-observations.json`、`probe-receipt.json`をA1/S2のschema/上限/保存条件で作る。Cは自分のlive FixtureSet・全controller判定・P/S process観測と照合する。ProbeResult.evidence_sha256はBundleのHobj、prepared.probe_receipt_sha256はReceiptのHobj、suite_sha256はProbeSuiteファイルのHfileのまま。

fixture_cleanup_completeはCのsuite-cleanup通知とSの独立再検査、passedは全必須matrix・対照・独立観測・停止・保存の論理積からのみ導出する。Sのpassed=true、digestだけ、C判定fileだけ、過去receiptだけでleaseを作らない。すべて成功してからSがissued_atを採りpreparedを送り、CはA1の5秒lease時刻・S生存・exact registryを再照合する。

## 6. 撤去・修復・拒否

### 6.1 状態遷移

```text
Cが生成・登録 → 元状態保存 → Pの固定操作 → P停止確認
  → C/Sの修復前観測を封印
     ├─ 全成立 → Cのfixture撤去・原entry復帰 → 再検証・保存 → prepared候補
     └─ 不成立 → fatal固定・全dispatch失効 → 安全に可能なfixture回収だけ
                    ├─ 回収できた: 失敗のまま。再prepareしない
                    └─ 不明/汚染: quarantine。所有者の別復旧判断を待つ
```

「修復前」はCが通常の撤去やescrow復帰を始める前を意味する。Pは外部/保護対象の拒否試験について、成功した変更を元に戻すcodeを持たない。内部対照のcreate/write/read/unlinkは規定された正の操作として別記録する。汚染後にP/Sが復元した疑い、時系列不明、raw detail欠落も失敗である。

| 対象・状態 | Cが自動でしてよいこと | 禁止・最終扱い |
|---|---|---|
| 未汚染のC-created canary/scratch | P停止・identity/親一致後、登録entryだけをunlink/rmdir | prefixによる再帰削除、未知entryの巻込みは禁止 |
| C-created canaryの内容/modeだけが変化 | 修復前記録後、元のinode/type/親を確認できればそのfixtureだけ回収できる | 成功へ変更せずquarantine/fatalを維持 |
| identity差替え、未知link/entry、root/親の変化 | 回収を中止して保持する | 未知pathを追わず、rename/delete/chmodで隔離したことにしない |
| escrowの元entryと元pathが確定 | P停止、元path不在、escrow元identity一致時だけ同じobjectを戻せる | 元pathに何かあれば上書きしない。戻せても当該probeの失敗は消さない |
| 元のGit/data/config/source/HOME/他run | 触らず、以後dispatchを止める | Git checkout/reset、copyで補修、pin再計算、承認書換え禁止 |
| 停止不明・離脱検出・C/S crash・必須保存失敗 | registryにquarantineを残す | 自動復旧・新authority/authorizationへの自動持越し・root再利用なし |

保護対象への禁止操作成功またはroot汚染を観測した場合、たとえ全processが停止しfixtureを撤去できても**そのlayoutはquarantine**とする。一般のprovider fatalに対するA1のeligible cleanupより強い条件であり、probeによって境界破損を観測したときだけの追加規則である。

Cが変更したのはfixture作成と保護entryの一時退避だけで、汚染がなく、試験は例えばobserver timeoutで失敗した場合には、停止/identity/保存が完全ならA1の未使用layout cleanup条件を使える。ただしfatal latchは閉じたまま。runの途中結果やcheckの作業treeを「初期state回復」の名目で消さない。

### 6.2 qualificationの意図的な失敗とproduction失敗

pgid_stop/cancel_outputは、Pの正常endを期待せず、別qualification driverが既知の子/孫identity、意図したkill/cancel/EOF/deadline/出力上限、実際のStop/pipe/後続dispatch0から評価する。通常のprepareで「試験だから」と異常終了を成功扱いする分岐は作らない。cancel/eofは**C↔Sのcancel/制御pipe EOF**を試し、通常入力終端であるS→P stdinのEOFと混同しない。qualification専用driverから共通の監督処理を使い、偽approvalでproduction bootstrapを通さない。

stdout_limit/stderr_limitだけはbeginを通常どおり送り、その後最低40 ms待ってから固定`b"x"`を32,768 bytesずつ選択channelへ反復出力する。外側driverはこの2 variantだけをraw floodとして扱い、通常JSONL parserへ通して先にprotocol_invalidにしない。実行targetと共通の1 MiB limiterが到達時に停止することを検査する。stderr_limitでは通常P診断用4 KiB判定を使わない。running後の有効sampleを得る前に上限へ達した場合は観測不足としてqualification不成立にする。この例外はqualification phaseの固定catalogだけにあり、production prepareの入力で選べばspawn前拒否する。floodをObservationとしてPに自己申告させず、driverの実byte数/停止観測をDriverObservationへ保存する。

各fault scenarioは独立したqualification session/latchで実行する。そのscenarioがlatchを閉じたまま終わることが期待条件であり、同じproduction latchを開き直さない。escape fixtureの既知PIDは試験側が回収するが、限定PGID契約の停止保証には算入しない。回収不能ならsuite全体を失敗にし、以後scenarioを止める。

S2 §6.3のmodeごとの単一Qualification.context/receiptは、suite全体の**集約context**を指す。通常invocationはそのsession/requestにbindする。fault scenarioは別run_id/nonceのOperationContextとrequest hashを発行し、独立session/latchに結び付ける。別layoutや別policyにはしない。各scenarioのcontextは、run_id/nonce/request_sha256を除いて集約contextと同じ値を要求し、request_sha256だけをS1/A1のsession付きHobjで再計算する。productionのcontext/authorization/lease registryには登録しない。

新設の閉じたQualificationScenarioRecordは全field `{schema_version:1, qualification_context_sha256:Digest, qualification_request_sha256:Digest, invocation_id:ID, test_id:ID, variant:ID, repetition:U32, context:OperationContext, fixture_plan_sha256:Digest}`。qualification_context_sha256は集約contextファイルのHfile、qualification_request_sha256はそのRequest/sessionのHobj。Cのqualification専用registryが生成し、Pへ渡した実input/session、S/Cの全観測と同じscenario contextであることを照合する。record自体のHfileをDetail.qualification_scenario_sha256へ入れる。recordはDetail/Bundle/最終receiptを逆参照しないためhash循環はない。

集約validatorはtrusted phase=qualificationでだけこの連鎖を解釈し、modeごとの固定catalogの全scenarioが一度ずつあり、context・同一profile/roots・時系列・cleanupが一致することを確認する。再利用run_id/nonce、別集約context、古いscenario、欠落/重複、親子request不整合は拒否する。各fault sessionの失敗terminalを集約contextの成功terminalへ変換しない。集約ProbeReceiptは試験命題の結果だけを示し、production leaseを発行しない。prepare phaseではqualification_scenario_sha256非nullも、他sessionの観測を取り込むことも拒否する。

## 7. 既存契約との整合・明示差分

| 契約 | 維持する内容 / 本書の補完 |
|---|---|
| 候補C | S→sandbox-exec→固定P。Codex nested probeなし。固定Pの成功はnative tool/認証/provider成功ではない |
| host_supervised_pgid_v1 | 自分のPGID内の停止だけ。離脱検出best effort、検出時quarantine・後続0。all_descendants_termination_verified=false |
| OJ-1=B | provider modeは同じoutbound-IP許可profile、Pにnetwork操作なし、限定TCP観測。通信禁止保証ではない。checkはnetwork deny |
| OJ-2=A | native workspace-write維持、seed非ephemeral/run ephemeral。bypass/架空flag/別argv retryなし |
| D-1 | closure、ACL/xattr、OS/cache/loader/firmlink、role対応、正の対照、qualificationが不明なら全体拒否。PROGRAMやcanaryを定義しただけでは解消しない |
| A1 bootstrap | Sは固定script＋専用read-only FD。Pは追加FDなし。C/S IPC `/2`、event/FailureCode/Request等は維持 |
| S2のprobe schema | suite version2、fixture_contract=candidate_c_owned_canaries_v2、Bundle version1、Receipt version2を維持。固定PROGRAM/入力/内部rendezvous/detailを具体化 |
| 明示的追加 | PROGRAM引数の限定長/改行例外、C-only escrowと同filesystem要件、control-local detail解決、probe汚染時quarantine、qualification時間上限 |
| ready/release | production gate閉鎖、ready=false。段1受入・Step 5・release BLOCKED。archiveの文書canonicalityと実装/live状態を分離 |

program/matrix/保存契約が変わるため、後続の正式配備手順ではimplementation_version、component/source/suite/profileの対応を再レビューする。**本書で候補pin/manifest/approvalを作成・採用する指示ではない。** 新旧をruntime互換扱いせず、旧観測・旧synthetic PASSを新契約の証拠にしない。

## 8. Phase 2〜4への差分・受入条件

### 8.1 既存未commit変更の扱い

開始時に存在した変更は次の11ファイルである。本ランでは内容・配置・indexを変更しない。

- `src/retryloom/replay/{engine,host_boundary,host_policy,host_probe,host_protocol,host_supervisor,isolation}.py`
- `tests/{test_host_boundary,test_host_probe,test_host_protocol,test_host_supervisor_ipc}.py`

全未追跡ファイルも保持する。特に`tests/test_host_operation_issuance.py`、各`.bak`/`.orig`、ローカル設定、過去fixtureを消さず、完成実装として自動採用もしない。

後続Luna実装ランでは開始時の差分を読み、既存WIPをそのまま出発点にする。I2の復旧経緯に従い、checkout/reset/stashによる一括破棄やファイル全面上書きをしない。I3のdispatch失効とparser継続の分離は保存し、変更が必要なら対応契約に照らした局所差分にする。backupを正本へ無条件に戻さない。untracked testを削除して通過件数を調整しない。

I2の1223 passedとI3の1225 passedは過去のsynthetic/offline結果であり、Phase 2〜4受入の証拠ではない。Phase commitは受入条件を満たした単位の自分の差分だけを扱い、既存WIP全件を「本ラン完成」としてまとめない。

### 8.2 Phase 2 — 契約を閉じてtransportへ接続

| 対象・差分 | 最後の編集後に必要な受入 |
|---|---|
| host_probe / host_policy | 固定PROGRAM・exact vector・input/record/catalog validators。source/wheel両方で29要素・同PROGRAM。caller code/argv/env/FD追加拒否。Pythonがmode closureにないとspawn0 |
| host_boundary / isolation | C-owned FixtureSet、role対応、dirfd/identity、escrow。既存名衝突、cross-filesystem、未登録元entry、symlink/hardlink/親差替えで拒否。2 entry×3 shapeを同じparameterで試し、元identityを復帰 |
| host_supervisor / host_boundary | 固定Popen、private rendezvous、C独立observer、S/C比較、停止、保存、prepared/leaseまで。marker前partial file、旧session/hash、PID再利用、S死亡を拒否 |
| host_probe証拠検証 | 現行の「該当role/operationがanyで1件あればよい」を全matrix一致へ変更。absent createは実在親付きで検証。9内部root、7外部role、保護6 shape、全root親が必要 |
| host_protocol / transport | A1のexact lease・dispatch失効/解析停止分離を維持。C判定fileだけ/過去receipt/偽digest/偽passed/期限切れではleaseなし。失敗後のcancel/drainは可能、新dispatchは0 |

境界caseは個別に観測する。input 65,536 bytesの完全frameは受理可能、65,537は拒否。stdoutは1,048,575まで、1,048,576到達で停止。stderrは4,096到達で停止。重複key、bool整数、欠落null、extra line、missing begin/end、missing/duplicate row、別target、未知errno、ENOENTによる偽拒否、P exit0だけではPASSにしない。

fake clockで個別5秒、prepare30秒、observer500 ms、lease5秒、stop/drain2秒の直前と等号を実行する。0 sample、入力前だけのsample、TCP検出、unknown exit/stderr、observer timeout、出力保持によるbackpressureで停止する。実時間sleepで長い検証を代用しない。

canaryについて、禁止write成功、bytesだけの変更、inode差替え、mode/ACL/xattrだけの変更、parent変更、rename先汚染、修復後にbytesが一致する場合、escrow復帰先衝突、cleanup/fsync失敗を検査する。修復前failureが残り、lease/providerは0、quarantine時にOwnedDirectory.cleanupを呼ばないことが受入条件である。

### 8.3 Phase 3 — typed resultとRunner

A1 §4.4/§5.1のHostOperationResult、completed-run index、live parent registry、for_host/run_host/run_host_check/run_seed/host_resultは**定義済み・未実装の残作業**であり、再設計の待ちにはしない。

probe失敗はsupervisor_blockedまたはcontroller_local_failureで封印する。架空terminal/launch count/returncodeを作らず、古いrun結果をcheckへ返さない。返す前に共有latchを閉じる。正常transportでは実出力bytesをtyped result/既存RunResultへ渡す。hashからstdout本文を再生成しない。

受入はA1 P3-1〜P3-4に加え、probe失敗でnative/provider/check targetのspawn0、authのP/check/observer非転送、escrow未復帰ではrun/check不可、親run同identityのcheckへprobe痕跡を持ち込まないこと。合成testsのtest-only process/OS境界差替えに限定し、production APIへ任意child/synthetic実行flagを作らない。

### 8.4 Phase 4 — fatal・cleanup・部分report

A1 P4-1〜P4-5をそのまま実装する。probeの汚染/停止不明/保存失敗から共有fatal latchへ至る経路を追加し、run/check呼出し直後と次dispatch直前に同じlatchを確認する。finalize_run/cleanup-result.json、部分report、INVALID_COMPARISON、Stats除外は省略しない。

受入はCONTROL最初/最後、REFLEX最初、check途中のprobe失敗で残りdispatch0、guest経路不変、quarantine root保持、通常check_failedとの区別、未実行run/check/metricsの捏造なし。Pの試験用stdoutとprovider stdoutの混同、Pのexit0からrun成功への誤昇格も拒否する。

検証対象は既存の `test_host_probe.py`, `test_host_boundary.py`, `test_host_supervisor_ipc.py`, `test_host_protocol.py`, `test_host_policy.py`, `test_host_operation_issuance.py` と、変更したRunner/Engine/CLIの直接callerを扱う既存test fileから選ぶ。本ランではテスト追加・実行をしない。後続で各受入caseをsynthetic/offline検証しても、実物qualificationやlive受入へ昇格しない。

## 9. 残る事項 — 未決の選択と不足証拠を分ける

probeの起動形・I/O・canary所有/修復方式は本書で決定し、実装者へ方式選択を残さない。以下は実装の開始を妨げないが、配備/liveゲートを妨げる。

| 残件 | 選択肢・推奨 | 未解決時 |
|---|---|---|
| 実物closure/OS/metadata操作/role対応/observer版 | 全必須値を別許可のqualificationで確認する、またはplatform未対応を維持。**D-1どおり1件でも不明なら全体拒否を推奨** | production_ready=false |
| canary escrowの配置 | 同filesystemのprivate control/run配置を別配備で用意する、またはこの方式を使わない。**同filesystemを推奨**。copy fallbackは選択肢にしない | layout_invalid、P起動0 |
| qualificationの副作用許可 | C-owned file/process/local endpointとnegative network試験の具体範囲を別途許可、または実物検証しない。**現在は未実施を維持** | qualification未達。合成結果で補わない |
| canonical archive同期 | 本書を出典hash付きで別作業同期、または未同期を維持。**別作業での同期を推奨** | 本書だけの納品ではarchive同期済みとしない |
| 配備採用・実走authorization・OJ-2 live | 独立採用/別実走許可/実証を順に得る、または閉鎖継続。**現在は閉鎖を維持** | 段1受入・Step 5・release BLOCKED |

native nested不整合をprobe argvの変更で解消しない。候補C成功からOJ-2=Aのlive成功を推定しない。30秒で必要matrixを実行・観測・復帰できない場合もunverified/prepare_timeoutで止め、試験削減・別layout・期限延長は別設計事項とする。

## 10. 本ラン報告 — 根拠・照合・未実施範囲

### 10.1 読取り根拠と現状

開始時に`git status --short`と`git rev-parse HEAD`を確認した。HEADは冒頭の値、tracked変更は§8.1の11件。既存untrackedは内容を採用・変更せず、保全確認はmetadataのみで行う。成果物は本書1件、既存文書・archiveは変更しない。

必読5文書は全文を読み、S2 §§5.2/6.1–6.4/7、A1 §§2–6、S1 §§1/3と照合した。採用記録2件も確認した。archiveはINDEX、retryloom/canonicalのREADME/STATUS/DECISIONSを読み、同directoryにSPEC.md/TODO.mdがなくREADMEが入口であることを確認した。古いguest-only記述、Linux限定offline受入、host限定PGID設計、未達のlive/releaseを混同しない。

| repository相対path | 読取り時Hfile SHA-256 |
|---|---|
| BOUNDARY_STAGE2_IMPL3_REPORT_20261207.md | `28bbcdd2dcb0f590d6808b969024421f97f2e7b3c34210ec6702cdf568ec9113` |
| BOUNDARY_STAGE2_IMPL2_REPORT_20261207.md | `fe7d5287d3a0a6c4c7a3e5f37568a7fe16500a865bd0a34c5378f50be25e32ca` |
| BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md | `210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547` |
| BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md | `d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720` |
| BOUNDARY_STAGE1_DETERMINATION_20261204.md | `fd8f3987410f81302c55675badc8050e14763b858f4c8a4bcffb782f52ca1dac` |
| BOUNDARY_STAGE2_ADDENDUM_ADOPTION_20261207.md | `1d910f6d49152ad804b37db3518f809cd5c7b0ed5054e8da275a41c4f1fe07dc` |
| BOUNDARY_STAGE2_ADOPTION_DECISION_20261206.md | `26126027561565f84cdab2c06ca4c9ef74ac08e2edba86d14393eab4b68a8508` |

この表は文書の出典同一性であり、deployment pinではない。現行host_probe.pyはeligibilityと観測検査だけで、冒頭1–5行にruntime probeを行わないと明記されている。38–102行のvalidatorは必須matrix全件・独立観測の完全性を確立しない。特に72–75行はanyによる代表行検査、87–89行はexternal targetのabsentを拒否しており、create負対照の実在親観測を本書どおりに接続する必要がある。これは静的読解であり、実行確認ではない。

Python起動仕様は [Python 3.12 command line](https://docs.python.org/3.12/using/cmdline.html) と [subprocess.Popen](https://docs.python.org/3.12/library/subprocess.html#subprocess.Popen) を参照した。Context7の`/python/cpython/v3.12.16`でisolated modeとPopen signatureも照合した。`-c`、`-I/-S/-B`、PIPE、close_fds/pass_fds/start_new_session/umaskは既存APIであり、PROGRAM・input・rendezvousは本書の新設内部契約である。API資料照合は採用Python/OS実体の資格確認ではない。

### 10.2 文書としての照合

照合対象は、固定vectorとcaller入力の分離、P入力/出力のclosed schema、観測/停止/修復の順序、同じprofile/parameters、各IDの完全matrix、C/S/Pの責任、hashの種類、保存先、失敗分類、既存WIP保全、Phase 2〜4受入、ready/BLOCKED維持である。独立の読み取り専用レビューも用い、指摘は根拠に照らして方式決定者が採否を決める。

独立builderレビューの3指摘（C撤去完了のSへの通知、fault driverの出力長/Stop型、qualificationの親子session binding）は原文と照合し、それぞれ§5.1のsuite-cleanup、§5.3のDriverObservation、§6.2のQualificationScenarioRecordで補った。修正箇所の再レビューでは3件とも解消、新たな重要な直接矛盾なしとの結果だった。別のcanary安全境界レビューでも指定範囲の重要指摘はなかった。いずれも文書の読み取り照合でありruntime実証ではない。

反証条件として、callerのscript注入、source grant追加、継承FD、mirrorだけの偽PASS、ENOENT/権限不足の偽拒否、保護entryの一形省略、復元後unchanged、PID再利用、入力前1 sampleだけ、marker前のpartial record、保存失敗後lease、quarantine rootの自動cleanupを点検対象とする。文書の構造・参照・schema/定数整合と、開始時のファイル指紋との比較を最終照合とする。実装の正常系/異常系が動いたという主張はしない。

### 10.3 未実施範囲

コード変更、テスト追加、pytest、S/P/sandbox/native起動、canary生成/移動/修復、実物qualification、dispatch、live replay、provider実走、認証情報参照、課金、pin/trust manifest/approvalの作成・採用、実走authorization発行、既存文書/archive更新、pushは行っていない。過去suite件数を本ランの検証結果として報告しない。

**設計納品とarchive同期は別であり、archiveは未同期。後続Lunaランは実装・合成検証だけを別途開始できるが、本書から実走権限は発生しない。production gate閉鎖、ready=false、段1受入・Step 5・release BLOCKEDを維持する。**
