# Retryloom 段2設計追補 — IPC /2・固定 supervisor argv・trusted operation context

作成日: 2026-12-07  
対象実装: `cffeeda`  
状態: **実装用の設計確定案。新たな所有者採用記録、配備承認、実走承認ではない。production gate は閉鎖、ready=false。段1受入・Step 5・release は BLOCKED。**

## 0. 適用範囲と決定一覧

本書は `BOUNDARY_STAGE2_IMPL_REPORT_20261206.md` §Design differences の不足3点を補う。既存文書は変更しない。以下で「確定」は本追補が提示する実装契約を一つに絞った意味であり、所有者がこの追補を採用したという記録ではない。

根拠文書の略記は、**S1**=`BOUNDARY_STAGE1_DETERMINATION_20261204.md`、**S2**=`BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md` とする。S2の採用範囲は `BOUNDARY_STAGE2_ADOPTION_DECISION_20261206.md` に従う。新設・変更は本書で明記した箇所だけ。それ以外はS2、S2で変更されないS1の順に適用する。

| 項目 | 本追補の確定案 | 現状との区別 |
|---|---|---|
| IPC | runtime は `/2` のみ。event名・payload集合を継承し、Request/ProbeReceipt/policy bindingをv2へ一括移行 | 現行 `host_protocol.PROTOCOL` は `/1`。数字だけの置換ではない |
| supervisor起動 | 検証済み絶対Python + `-I -S -B` + 固定 `host_supervisor.py`。独自CLI flagなし。専用read-only FDを `pass_fds` で渡す | S2 §7.3の未実装flagとfd3固定案を明示的に置換する |
| operation認可 | C所有のcase・Lesson・schedule・owned layout・親完了記録から一回限りの内部handleを発行する | RequestやJSONの型検査だけでは認可しない |
| outcomeとEngine | Sのterminalを検証した型と、C側のblocked/local failureを区別する。handle指定accessorと共有fatal latchを接続する | 常にNoneのaccessor、偽terminal、RunResult.successだけの判定を作らない |

維持する制約は次のとおり。

1. **OJ-2=A**。nativeの `workspace-write` とrunの `--ephemeral` 差を維持する。bypass、`danger-full-access`、存在しないnative flagは追加しない。
2. **D-1推奨を維持**。必須資源・ACL・OS cache/loader・firmlink・source/wheel provenance・qualificationが未確認なら配備全体を拒否する。argvが導出できることは `production_ready=true` の理由ではない。
3. **限定PGID契約** `host_supervised_pgid_v1`。自分のPGID内だけを停止保証の対象にする。離脱検出はbest effort、検出時はquarantineと後続dispatch禁止。`all_descendants_termination_verified=false` を維持する。
4. **候補CとOJ-1=B**。固定probeはS→sandbox-exec→固定probe子であり、Codex nested probeを要求しない。provider profile下の無通信観測は通信禁止保証ではない。checkはnetwork deny。候補Cの成功をnative実ツール動作・認証・provider実走へ昇格させない。
5. pin/trust manifest/approvalの作成・採用、認証値参照、dispatch、live replay、課金、pushは本ランの対象外。archiveは未同期のままとし、本書の作成・commitでrelease状態を変えない。

## 1. 根拠となる実装状態と方式比較

### 1.1 静的読解で確認した接続不足

| 実物（開始HEADの行） | 確認した状態 | 本書で埋める箇所 |
|---|---|---|
| `src/retryloom/replay/host_protocol.py:33,702-754,854-902` | protocol、Request、live ProbeReceiptはv1。suite hashも旧ID配列のHobj | §2 |
| `src/retryloom/replay/host_policy.py:1587-1625,2076-2342` | exact-issued deployment registryはある。locatorはsynthetic限定、argvは空tuple、production_readyはfalse | §3。既存の未検証blockerを無条件に消さない |
| `src/retryloom/replay/host_boundary.py:50-124` | 任意argvを削除済み。prepare/executeはfail-closed。typed return annotationはあるがproducerはない | §4–§5 |
| `src/retryloom/replay/host_supervisor.py:333-340,384-528` | run_supervisorは拒否入口。既起動processの監督helperはあるが、standalone entrypointとproduction IPC loopはない | §3、§5 |
| `src/retryloom/replay/runner.py:125-204` | host直接起動を削除済み。run/checkの実経路はguestのみ | §4.4 |
| `src/retryloom/replay/engine.py:115-144,406-455,501-514` | run直後にもcheckへ進み、finallyでowned cleanupする。host fatal/cleanup判定の接続が必要 | §5.4 |

S2 §7.3はargvとOperationContextの**草案自体を既に記している**。不足は、草案が現行入口・FD引渡し・権限発行APIへ落ちていないことにある。「既存CLIがそのflagを受け付ける」とは解釈しない。

### 1.2 選択肢と推奨

| 論点 | 選択肢 | 制約・危険な前提／追加部品・変更コスト | 推奨・確定案 |
|---|---|---|---|
| protocol | `/1`をruntimeに残し二重decoderにする | 古いprobe/hash意味から権限を復活させる危険。2状態機械と互換分岐が増える。S2のclean cutoverに反する | 不採用 |
| protocol | `/2`へ一本化し、過去文書・receiptは非実行履歴として保持 | 既存protocol試験の期待値・producer・consumerを一括移行する必要がある。永続lease移行は不要 | **推奨・確定** |
| bootstrap | 未実装の `--protocol` / `--bootstrap-fd 3` parserを追加 | flagは現在実在しない。Popenのpass_fdsはfd3への再番号付けAPIではない。親のdup2やpreexec_fnで埋めると共有FD/threadsの危険を増やす | 不採用 |
| bootstrap | 独自flagなしの固定script + C専用envで専用FD番号を指定 | 新設するのは小さい内部bootstrap契約のみ。Popenの実在APIでcwd/env/FDを指定できる。S2 §7.3の明示差分が必要 | **推奨・確定** |
| context | Runner引数のcase/condition/seed/path/hashを信用する | 呼出者が認可対象を選べる。型付きdataclassにしても出所の問題は消えない | 不採用 |
| context | Cのschedule/registryから内部handleを発行する | Cがtrustedであり配備が更新されないという既存前提に依存。daemon・署名サービスは不要。Runner/Engineへの明示配線は必要 | **推奨・確定** |

実測値の不在と設計の未決を分ける。配備のPython絶対path・hashは本書で仮置きせず、検証済みToolから機械的に導出する。これで実装者がPythonやsupervisorの起動方式を選ぶ余地はなくなるが、実配備が存在するとは主張しない。

## 2. IPC `/2` の確定契約

### 2.1 版・型・hashの移行

共通envelopeは **`{protocol, run_id, nonce, seq, event, payload}` の6 fieldだけ**。protocolは `retryloom-host-supervisor/2`、run_idはHex32、nonceはHex64、seqは方向ごと0開始の連続整数0..2147483647。型、closed object、全field必須、明示null、整数token、UTF-8、duplicate-key拒否、depth16、canonical bytesはS1 §1.1–§1.7を継承する。

| 対象 | `/2`の値・規則 |
|---|---|
| Request | S1 §1.4の全field・条件をそのまま使い、`schema_version=2`。case/condition/parentをwire fieldとして追加しない。S2 §7.3のC-owned OperationContextに保持する |
| Request hash | `Hobj({protocol:"retryloom-host-supervisor/2",run_id,nonce,request:RequestV2})`。`/1` hashの再利用不可 |
| Layout / ProcessIdentity / Stop / Outcome | S1のfield集合・型・nullable・条件を継承。元々schema_versionがない型に推測でversion fieldを足さない |
| ProbeReceipt | S1 §3.6の全field、`schema_version=2`。`probe_suite_sha256`はS2 ProbeSuiteファイルの**Hfile**。resultsはS2 §6.1のphase/mode集合 |
| policy binding | S2 §5.4のv2。final profileのHfile、ConfigManifestのHfile、全10 parameterを含む |
| Manifest / Deployment | S2のv2、protocol `/2`、manifestの5 component。未知・旧versionは実行入口で拒否 |
| bootstrap / OperationContext / ObservationBundle | S2のschema_version=1を維持。これらをprotocol番号と連動させて2に上げない |

capabilitiesはS1の固定集合を維持する。ASCII順で `bounded_output_v1`, `deny_default_fs_v1`, `env_allowlist_v1`, `limited_pgid_stop_v1`, `offline_same_profile_probe_v1`, `one_shot_lease_v1`, `strict_ipc_v1`。末尾v1は個々の能力名であり、protocol `/1` の受理を意味しない。未知・不足・別順を拒否する。

`validate_probe_receipt` のruntime入口は、verified deployment、request、session、trusted phaseを受け、必須IDとsuite Hfileを**内部導出**する。callerが `expected_result_ids` やsuite hashを与えて認可するAPIは設けない。現行 `host_policy.validate_probe_receipt_v2(..., expected_result_ids=...)` は形の検査に限定し、live受入の代用にしない。旧 `probe_suite_sha256()` のID配列hash生成はruntimeから削除する。

### 2.2 全eventとpayload

以下のfieldはすべて必須。`D`=Digest、`R`=RequestV2、`O`=S1 Outcome、`P`=S1 ProcessIdentity。U32/U64/ID/B64/Bool等はS1の型であり、boolを整数として受理しない。9 event名、helloの方向別schemaを含め10種類のpayloadである。

| 方向・event | payloadの全field | 状態・拘束 |
|---|---|---|
| C→S hello | `expected_implementation_version: ID` | 最初、seq=0。検証済みmanifestの値 |
| S→C hello | `implementation_version: ID`, `capabilities: List<ID,16>` | 正常最初、seq=0。双方完全一致 |
| C→S prepare | `request: R`, `request_sha256: D` | hello後1回。bootstrap contextのrequest/hash/sessionと完全一致 |
| S→C prepared | `request_sha256: D`, `layout_identity_sha256: D`, `policy_sha256: D`, `probe_receipt_sha256: D`, `lease_issued_at_ns: U64`, `lease_ttl_ns: 5000000000` | 独立照合可能なprivate receiptの保存後1回 |
| S→C blocked | `request_sha256: D\|null`, `phase: handshake\|prepare\|prepared`, `reason_code: FailureCode` | execute**受理前**の終端。受理したrequestがなければnull。後続terminalなし |
| C→S execute | `request_sha256: D`, `prompt_b64: B64\|null`, `check_id: ID\|null` | PREPARED、期限内、1回。seed/runは非空prompt・check_id=null、checkはprompt=null・登録check_id |
| S→C started | `request_sha256: D`, `launch_attempts: 1`, `native_cli_spawn_attempts: 0..1`, `launch_result: spawned\|spawn_failed`, `leader: P\|null`, `pgid: PID\|null` | execute受理後のtarget chain起動試行1回。checkはnative=0、seed/runは1。spawn_failedはleader/pgid=null |
| S→C child_output | `request_sha256: D`, `channel: stdout\|stderr`, `chunk_index: U32`, `data_b64: B64`, `raw_bytes: 1..32768` | spawned後terminal前。channel別index連続、decode長一致 |
| S→C terminal | `outcome: O` | execute受理後の終端1回。受理後再検証失敗ならstartedなし・launch_attempts=0 |
| C→S cancel | `request_sha256: D\|null`, `reason_code: caller_cancelled\|controller_shutdown\|watchdog_deadline` | hello完了後、終端前、1回。prepare送信後はそのhash |

`started`はsandbox-execを入口とするlaunch chainの試行であり、native exec到達・API通信・認証成功ではない。target_exec_observedは独立証拠がなければnull、authentication_passedはnull固定。

### 2.3 順序・競合・lease

```text
C-owned context保存 → S固定起動 → hello往復 → prepare
  ├─ 検証/probe失敗 → blocked → C側結果保存 → latch閉鎖
  └─ private probe記録保存 → prepared → C独立照合 → live lease
       ├─ cancel / EOF / 期限切れ → 失効、provider 0
       └─ execute受理・消費 → 再検証 → started → child_output* → terminal
```

時間はhello5秒、prepare30秒、lease5秒、seed/run1800秒、check60秒、停止確認/drain2秒。control frameはLF込み65,536 bytes、executeだけ1,048,576 bytes、outputはchannel別1,048,576 bytesで**到達時**停止。prompt encode後の全frame長をprepare前に算出する。上限・期限の変更、圧縮・分割prompt・再送resumeはない。

Cのexecute送信とSの受理は別状態とする。**現行 `ProtocolSession._advance` の「Cがexecuteを送ったらblocked拒否」は修正対象**。Sが完全executeを受理する時刻にleaseが切れていれば、Sは `blocked(phase=prepared, reason_code=lease_expired)` を返せる。Cはexecute送信済みでも、started/terminal未受信なら、この受理前失敗を受け付ける。これを成功や再送許可にはしない。Sが受理した後は必ずterminal側に進む。

Cはexecuteの最初のbyteを送る前にexact leaseを消費し、Sは完全frame検証後の受理と消費を不可分に行う。両側とも失敗しても未使用へ戻さない。書込み途中のdeadline/EOFはlocal failureとなり、受理の有無を推測しない。Cのwatchdogはexecute送信開始を起点、Sは受理を起点とする。いずれも後から期限を延ばさない。

Cがcancel送信後に既送信prepared/started/output/terminalを受け取っても、証拠として検査するだけでreadyを復活させない。cancelとcompletedが交差した場合、Sのterminalを改変せず、Cの先行cancelをlocal failureとして保持する。terminal後のoutput・二重終端・seq欠番/再利用はprotocol_invalid。Sは終端後の遅延cancelで新しい処理を開始しない。

Cでのlease登録には、S process handleの生存、全binding、保存済みreceipt/bundles、C独立観測、prepare送信時刻 <= issued_at <= prepared受信時刻、受信時刻 < issued_at+5秒が必要。時刻の等号で期限に到達したら失効。digestだけからのregisterを禁止する。`LeaseRegistry.register` はtransport所有の検証完了recordのexact instanceも要求するよう変更する。

### 2.4 失敗分類と旧protocol

S1のFailureCodeとStopFailureCodeを増減しない。新しい説明文をwire reasonに流さない。主な対応を固定する。

| 条件 | code / 記録先 |
|---|---|
| `/1`、未知protocol/version/event/key、欠落null、型/seq/順序違反、未知capability | `protocol_invalid`。不正helloは返信を捏造せず終了。C側local failure |
| manifest実装版・source/artifact bytesが期待値と違う | `identity_mismatch` |
| 未採用locator/approval、実走許可なし | `deployment_unapproved`、auth参照・S/provider起動0 |
| runtime/closure/cache不足・不一致 | `runtime_unpinned` |
| profile/権限意味不明 | `policy_rejected` |
| case/condition/number/seed/parent/prompt/check登録の不一致 | `input_binding_mismatch`。session request hashの不一致だけは `request_mismatch` |
| layout identity/配置違反 | `layout_invalid` |
| 旧receipt/suite意味、偽PASS、独立観測不足、probe失敗 | `probe_failed`。IPC envelope自体が不正なら先に `protocol_invalid` |
| frame超過、hello/prepare期限、lease期限/偽造 | `frame_limit`, `handshake_timeout`, `prepare_timeout`, `lease_expired` / `lease_invalid` |
| SがC pipe EOFを観測 | Sの `controller_eof`。CがSの途中EOF・異常exit・終端欠落を観測した場合はCの `protocol_invalid`。同名でも主体を混同しない |
| receiptの作成/fsync/保存失敗 | `receipt_persistence_failed`。probeの受入条件も未達。成功へ変換しない |
| target spawn失敗 / provider fatal /必要provider終端なし | `spawn_failed` / `provider_or_cli_error` / `provider_terminal_missing` |
| registered checkの通常非0 | `completed/check_failed`。fatalではない。timeout/output/停止不明とは区別 |
| 停止不明 / 離脱検出 | `cleanup_unverified` / `escaped_process_observed`。追加停止失敗はStop内に保持、quarantine |

最初に観測したfatal原因を主因として固定する。後から起きた停止/保存失敗は構造化した副次codeで残し、主因を上書きしない。異常が既知enumに対応しない場合だけinternal_error。例外本文、provider本文、auth値はreasonへ入れない。

`/1`は実行parser・session・leaseの経路から切る。旧fixtureの成功期待はv2で同等条件を試す形に更新し、旧版拒否の負例は残す。旧文書・保存receiptは変更しない。履歴readerが存在する場合も表示専用であり、runtime decoderへ接続しない。本ランを理由に新たな互換readerを作る必要はない。新版不一致時に旧binary/旧pinへfallbackしない。

## 3. 固定 supervisor argv とbootstrap

### 3.1 正確な起動vector

以下は**後続実装に要求する契約**であり、現行supervisorが起動可能だという主張ではない。

```text
SOURCE_PACKAGE = TRUST_ROOT / "src/retryloom/replay"   (layout_mode=source)
WHEEL_PACKAGE  = TRUST_ROOT / "retryloom/replay"       (layout_mode=wheel)
FIXED_SUPERVISOR = 選択された上記package / "host_supervisor.py"
PINNED_PYTHON = RuntimeInventory.tools[id="python"].file_id の FilePin.path
fixed_supervisor_argv = (PINNED_PYTHON, "-I", "-S", "-B", FIXED_SUPERVISOR)
```

全要素はstr、Python/scriptはcanonical absolute path。packageはsource/wheelの明示enumでのみ選ぶ。PATH検索、sys.executableの無条件採用、`python -m retryloom...`、shell、`-c`によるcaller code、script後の追加引数を禁止する。

固定vectorはowner採用済みsource内の定数と、独立に検証したPython/scriptのidentity/hashから**決定的に導出**する。manifestやdeploymentへ任意argv fieldを増やさない。verifierが `VerifiedDeployment.fixed_supervisor_argv` にこのtupleを格納し、transportは同じ導出値との完全一致を起動直前に確認する。空tuple、異なるscript、同名別Pythonならspawn0。synthetic fixtureでの導出成功は実行許可を発生させない。

### 3.2 S2 §7.3からの明示差分と実在API

S2の `--protocol retryloom-host-supervisor/2 --bootstrap-fd 3` は削除する。protocolは固定codeとhelloで指定する。bootstrap FDの**番号を3に固定しない**。FDの用途・読取り専用・C由来・child非継承という契約は維持する。

CがPopenに渡す引数を次に固定する。`B`はCが開いた専用snapshotのread-only FD、`SENV`は§3.4の新規dict、`CONTROL_SESSION`は§4.3のprivate path。

```python
subprocess.Popen(
    fixed_supervisor_argv,
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    cwd=CONTROL_SESSION, env=SENV,
    shell=False, close_fds=True, pass_fds=(B,),
    start_new_session=True, umask=0o077,
    text=False, bufsize=0,
)
```

executable override、preexec_fn、親processでのchdir/umask/dup2、shell redirectは使わない。Bは3以上で、0/1/2との衝突を拒否する。`pass_fds`は既存FDを保持する機能であり再番号付けではない。Cは `SENV["RETRYLOOM_BOOTSTRAP_FD"]=str(B)` を設定する。この名前は**本書で新設するC→S専用内部env契約**であり、既存の公開設定やCLI flagではない。通常envからコピーせず、callerによる上書き入口を持たせない。Sは正規10進整数・3以上・有効FD・read-only regular fileであることを検査し、使用後にenv項目を除去してFDを閉じる。

この方式はPython 3.12で文書化されたPopenの `pass_fds`, `cwd`, `env`, `start_new_session`, `umask` と、既存の `-I`, `-S`, `-B`, script起動だけを使う。資料は§8に示す。未実装の独自flagや、macOSで存在確認していないspawn拡張を前提にしない。Popen自体のprocess生成をOS側で常に中断できるとは保証しない。起動がhello期限を超えて戻った場合も即失敗・回収とし、期限を起動完了から取り直さない。

### 3.3 snapshotと最小entrypoint

bootstrapはS2の6 fieldを維持する。

`{schema_version:1, approval_path:Path, approval_sha256:Digest, deployment_sha256:Digest, control_session:Path, request_context_sha256:Digest}`

1. Cは `CONTROL_SESSION/bootstrap.json` をexclusive create、0600、no-follow、nlink=1で作る。canonical JSON+LF、65,536 bytes以下。source/approvalの期待値は保持済みの採用snapshot、context hashはC自身が保存したraw bytesから得る。
2. fileとdirectoryの保存を確認し、write FDを閉じる。directory FD基準で同一fileをO_RDONLY/no-followで再openし、前後identity/size/Hfileを照合する。Bを先頭offsetに置く。pathの再探索や無名の既存FDを採用しない。fsync失敗はS起動前に停止する。
3. Sはscript起動時刻からhelloまでの5秒内で、Bのbounded bytesを読み、型検査、cwdとcontrol_sessionのidentity一致、request-context.jsonのHfileを検証する。期待approval hashの出所はCの専用bootstrapであり、prepare Requestではない。approval pathはCに登録された固定locatorだけを転記し、Sはapproval/trust_root/deployment/package配置との整合も再検査する。S単独の公開起動でlocatorを登録する機能はない。
4. Sは自分のscript bytes、manifest、source、runtime、policy/inputを独立に再検証する。四つのPython componentは検証済み保持bytesだけを固定module registryへloadする。通常package import、sys.path追加、cwd探索、.pth/sitecustomize、未pin sibling importは禁止。起動済みscriptとstdlibが初期TCBであり、自己hashが侵害済みcodeを安全に戻すとは主張しない。
5. 最小entrypointを **`host_supervisor.py` 内に実装**する。現行のhost_boundaryへの相対importをstandaloneで使わず、production eligibilityの共有検証をpin対象のhost_policy内へ置く。host_protocol、host_policy、host_probe、supervisorの固定registryで完結させ、未登録6番目のcomponentを追加しない。code変更時はimplementation_versionと候補hashを後続の正式手順で更新する。

C/Sの信頼は既存の「固定controller・独立approval・同一UID外部攻撃者は保証外」という前提による。envのFD番号や0700だけを暗号学的認証とは呼ばない。CはS起動後にBを閉じる。Sはsnapshotを読み終えたらBを閉じ、child/probe/observerには渡さない。supervisor stderrは固定非秘密codeのみ、最大65,536 bytesをCが期限付きでdrainする。超過/非規約診断はprotocol_invalid、本文を公開しない。stdoutはIPC専用である。

### 3.4 環境・cwd・入力

共通の非秘密envは空dictから、**次のkeyだけ**を作る。`STATE`はRequest.layout.state_root、`SEED`は認可済みRequest.seedのcanonical10進文字列。

| key | 値 |
|---|---|
| HOME / CODEX_HOME | STATE/home / STATE/codex |
| XDG_CONFIG_HOME / XDG_CACHE_HOME / XDG_STATE_HOME / XDG_DATA_HOME | STATE/config / STATE/cache / STATE/state / STATE/data |
| TMPDIR / TMP / TEMP | STATE/tmp |
| PYTHONPYCACHEPREFIX | STATE/pycache |
| PYTHONHASHSEED / RETRYLOOM_RUN_SEED | SEED |
| PATH | deployment.execution.path_entriesを順序保持で `:` 結合した値 |
| PYTHONDONTWRITEBYTECODE | `1` |
| LANG / LC_ALL / TZ | `C` / `C` / `UTC` |
| GIT_CONFIG_NOSYSTEM / GIT_CONFIG_GLOBAL | `1` / `/dev/null` |
| GIT_OPTIONAL_LOCKS / GIT_NO_REPLACE_OBJECTS | `0` / `1` |

Sには共通env + `RETRYLOOM_BOOTSTRAP_FD`。seed/runでは別実走許可・host-auth opt-in・採用deployment・認可contextが全て成立した後だけ、CODEX_API_KEYをopaque transferする。checkのSには認証key自体を渡さない。`-I`はSのPYTHON*環境設定を無視するため、SのPython hash seed固定を主張しない。child用のSEEDはrequestから別に構築する。

providerには共通env + CODEX_API_KEY、check/probeには共通envだけ。Git/observerにも認証、bootstrap selector、RETRYLOOM_AUTH_ENVIRONMENT_JSONを渡さない。proxy、DYLD_*、PYTHONPATH、PYTHONHOME、shell startup等をhostから引き継がない。値の記録・hash・repr・再読込みは禁止。必要な追加envが判明しても自動継承せずD-1として停止する。

SのcwdはCONTROL_SESSION。provider/checkのcwdはRequest.layout.repository。childは別stdin/stdout/stderr PIPE、close_fds=True、pass_fds=()、umask077、新session/PGID。probeも同じprofile/parameters、認証ゼロ、専用pipeを使う。SのPGIDと実行childのPGIDは別であり、Sをkillしただけでchild停止とはしない。

| operation | sandbox内target argv | stdinとstate |
|---|---|---|
| seed | `[NATIVE,"exec","--json","--sandbox","workspace-write","--model",MODEL,"-"]` | 登録task原UTF-8 bytesのみ。fresh seed-state、非ephemeral、実rollout保持 |
| run | `[NATIVE,"exec","--json","--ephemeral","--sandbox","workspace-write","--model",MODEL,"-"]` | task + CONTROL空 / REFLEX凍結Lesson1件の既存連結。fresh run state |
| check | 登録Check.argvそのもの。初期契約は `[PINNED_PYTHON,"-B","-m","unittest","-v"]` | 空stdinを即close。直前runと同じrepository/state、別S/request/lease、60秒 |

外側argvはS2 §8.1の `[SANDBOX_EXEC,"-f",PROFILE,"-D",NAME1+"="+VALUE1,...,TARGET_ARGV...]` をそのまま適用する。10 parameterはS2 §5.1のASCII順。これは新規native flagの提案ではない。

promptはCの認可済みhandleにbytesとして保持し、executeでのみbase64化する。Sはdecode長とraw hashをcontext/requestへ照合してから、そのbytesをchild stdinへ送る。trim、改行変換、suffix追加をしない。partial writeとbackpressure中もcancel/deadlineを監視する。check command、env、cwdをexecute payloadへ追加しない。

## 4. Trusted operation context — 認可主体と内部API

### 4.1 authorityの入口とデータの出所

**認可主体は固定sourceから起動したCの `HostOperationAuthority`（新規、host_boundary.py内）とする。** SはC-owned contextを独立照合する第二の検証者であり、任意caller入力に認可を与える主体ではない。内部型もPythonの同一process侵害を隔離するsecurity boundaryではなく、型偽造・古い結果・誤った呼出しを拒否するためのexact-instance契約である。

Cはhost専用実行入口で、guest排他、明示execute、host-auth、固定locator、verifier-issued deployment、別実走承認を確認する。**別実走承認はCLI booleanやcase JSONから作らない**。trusted起動主体が所有者の明示許可を受けて発行する、process-localの `HostExecutionAuthorization` を使う。新規内部型の全保持値は、発行元registry identity、deploymentのexact instance、許可case ID、scope=`seed`または`replay`、状態=`unbound`/`bound`/`revoked`、bound authority identity（未結合時null）。authority構築時に発行元registryの同じlockでunboundからboundへ一度だけ進め、結合先を固定する。二つ目のauthorityへの結合、構築失敗後の再利用、fatal後の再発行を拒否する。scope=replayは登録されたCONTROL/REFLEX各runとそのrequired checksのみを許し、scope=seedはseed一回のみを許す。永続化・copy・pickle・別processへの復元は不可。発行時に所有者許可を実際に得ていることが必要で、内部constructorを呼べるという事実は許可の代用にならない。新しいauthorityには新しい所有者許可に対応するauthorizationが必要で、自動更新しない。

本ランおよび別実走許可のない後続実装ランでは、その発行元に**production authorizationは存在しない**。合成fixtureはtests内の別registryで扱い、production発行関数のflagによる切替は設けない。実走承認を提示する運用入口の有効化は§7の別ゲートに残す。これにより、コードを合成入力で完成させることと実物を動かすことを分離する。

| 値 | 認可の根拠・導出者 | 認可根拠にしないもの |
|---|---|---|
| case/task/model/base/checks/config | CがInputRegistryの一意caseを選び、検証済みraw artifactsとReplayCase全対応値を照合。Gitは登録Tool/空からのenvでexact OIDを確認 | caller caseをそのままimmutableにしただけのobject |
| Lesson | `FrozenLesson.verify`、Engineの `_verify_lesson` と `_stored_lesson` のaudit/frozen hash確認、registry/configのfrozen_lesson_sha256一致 | providerが返したinstruction、過去run出力 |
| condition/run_number/seed | C-owned schedule。CONTROL 1..N、baseline成立後にREFLEX 1..N。seed=run_seeds[number-1]=number-1 | run envのRETRYLOOM_RUN_SEEDやcallerのcondition文字列 |
| layout/other_run_roots | CのOwnedDirectory発行registryと、active/retained/quarantined root registry。fresh生成時と直前のidentity | arbitrary Path、directory名のprefixだけ |
| prompt | seedはtask原bytes。CONTROLはtaskのみ、REFLEXはtask+`"\n\n"`+凍結Lesson本文をUTF-8化。task自体の改行を保持 | prepareの自己申告prompt hashだけ |
| check/parent | 同authorityの直前runの検証済み・保存済み非fatal完了と、登録checksの順序cursor | `RunResult.success`、任意request hash、過去JSONだけ |

同authorityではoperationを直列化し、同時active handleは最大1件。check間は同じparent runを保持する。root registry更新とcontext snapshotを同じlockで行い、S終了まで当該snapshotに関係するrootの再割当てを禁止する。quarantine rootは登録から消さない。other_run_rootsが128件を超えたら拒否し、listを切り詰めない。複数controller間で同じcontrol/run rootsを共有する運用は本契約では認めない。

### 4.2 OperationContextと発行順序

保存objectはS2 §7.3の全fieldを維持する。

`{schema_version:1, run_id:Hex32, nonce:Hex64, request:RequestV2, request_sha256:Digest, case_id:ID, condition:"seed"|"CONTROL"|"REFLEX", run_number:U32|null, parent_run_request_sha256:Digest|null, other_run_roots:List<DirectoryIdentity,128>}`

seedはcondition=seed、number/parent=null、seed=seed_seed。runはcondition=CONTROL/REFLEX、number=1..N、parent=null。checkは対象runと同じcondition/number/seed、parentにそのrun request hash。seedに対する外側required checkは本版では発行しない。

1. authorizationとdeploymentをexact-instance照合し、case/Lesson/config/baseを再検証する。authorityはscheduleの次slotだけを予約する。外部からoperation/numberを指定してslotを飛ばせない。
2. Cが所有するlayoutを選ぶ。runはfresh clone、seedは初回seed root、checkは保存された親run layout。source/control/evidence/normal-home/他runとの不適切な重複を拒否する。
3. source/deployment/runtime/policy/layout/inputとprompt/checkを確定し、新規run_id/nonceを生成する。RequestV2→request hash→OperationContext bytes→context Hfileの順で作る。context hashをRequestへ逆参照させない。
4. contextをexclusive保存した後、authority所有registryへ `TrustedHostOperation` のexact instanceを登録する。内部保持値はauthority identity、deployment exact instance、context immutable値/raw hash、prompt bytes（checkはNone）、OwnedDirectory handle（seedはNone）、検証済みExecutionLayout、状態=`issued`。reprは本文/path/nonceを出さない。
5. transportがprepareを開始するとhandleは`preparing`、lease完成で`prepared`、execute消費で`consumed`、結果封印で`finished`へ進む。失敗は`invalidated`。逆遷移・copyによる復活なし。同じcontextの再prepareも不可。明示再試行には新しい実行セッション/authorizationが必要で、自動retryしない。

### 4.3 Sへの受渡しとcheckの親証拠

Cは `administration.control_root/sessions/<run_id>` を0700でexclusive作成し、ここをCONTROL_SESSIONとする。配下の固定名は `request-context.json`, `bootstrap.json`, `probe-receipt.json`, `probe-observations.json`, `terminal.json`, `controller-result.json`。context/probe/observationsは各4 MiB以下、terminalは全frame65,536 bytes以下、controller-resultは65,536 bytes以下。全て0600、no-follow、exclusive create、fsync。既存entry・置換・linkは拒否。S2のHfile/Hobj区別を維持する。

Sはbootstrapのcontext Hfileを検証してから、context内の全fieldを閉じたschemaとして検証する。case/input bindingの一意性、condition/number/seed、layout、hash、登録task/check/modelとprepareの全一致を確認する。expected promptはCが構築したcontextから得る。SがLesson storageを独自探索して認可し直す方式は採らない。freeze/auditの責任はC、その正確な転記と実際に送るbytesの一致検査はSが担う。

checkでは親の証拠を任意pathから読ませない。Cはrunが非fatalに完了し、全出力・terminal・S exit・保存を検証した後だけ、次の固定indexを作る。

- path: `control_root/completed-runs/<parent_request_sha256>.json`。directoryは0700、recordは0600、exclusive、最大64 KiB。
- 閉じたrecord全field: `{schema_version:1, context:ArtifactRef, terminal:ArtifactRef, terminal_receipt_sha256:Digest, supervisor_exit_code:0}`。
- context/terminal pathは `control_root/sessions/<親run_id>/{request-context,terminal}.json` に限定する。contextのrun_idから導出し、prefix一致だけでは許可しない。各ArtifactRefはHfile/bytes、terminal_receipt_sha256だけはterminal.payloadのHobj。

親terminalはSから受け取った**完全なterminal frame**をcanonicalで保存する。Cは受信seq、output累積hash/長、stop/layout、exit=0、保存成功を確認済みでなければindexを発行しない。Sはindex→raw context/terminal→RequestV2/session/hash→completed/completed、停止/pipe/layout完全性を再照合する。case/condition/number/seed/deploymentと、layoutのkind以外のrepository/state/identitiesが現在checkと一致必須。kindはrun=`measured_run`、check=`required_check`なのでLayout hash自体の同値は要求しない。

C側はdisk indexだけで親を復活させず、現在authorityのlive registryにある直前runのexact handleと封印結果も必須とする。再起動後のindexは履歴であり新checkの権限にならない。Sによるoutput全streamの再監査は行わず、Cが検証後に発行したindexを信頼する範囲を明示する。Sはcallerの「成功した」というbooleanだけを受け取るのではない。

qualificationはS2 §6.3の別入口・trusted phase=`qualification`に限定し、production context/lease registryに登録しない。採用前にはapprovalがないため、production bootstrapを偽approvalで動かさない。review用OperationContextは同じshapeを検証するが、check modeの親実走記録やlive authorizationを要求する経路とは分ける。qualificationのshapeをprepare phaseとして受理したら拒否する。

### 4.4 Runner/transportの内部interface

以下は**新設または変更するinterface**で、現行APIが存在するという記述ではない。定義場所と使用者を固定する。

| 定義場所 | interface | 責任 |
|---|---|---|
| host_boundary.py | `HostOperationAuthority(deployment: VerifiedDeployment, authorization: HostExecutionAuthorization, case: ReplayCase, frozen_lesson: FrozenLesson, connection: sqlite3.Connection)` | authorizationを一度だけ結合。caseを再validate/deep snapshotしInputRegistryと全値照合、Lesson/auditと固定Gitのexact baseを自ら検証。source/Lessonの非秘密snapshot、schedule、root/結果registry、共有latchを所有 |
| 同 | `create_run_layout() -> OwnedDirectory` | 次slotが発行可能なときだけ固定run_parent配下にfresh layoutを作成し、固定Gitでclone。exact handleを内部registryへ登録。未消費layoutは最大1件 |
| 同 | `next_run(owned: OwnedDirectory) -> TrustedHostOperation` | 自authorityが直前に発行した未消費ownedだけ受理し、次のCONTROL/REFLEX slotを内部導出。number/conditionを外部から受けない |
| 同 | `next_check(parent: TrustedHostOperation) -> TrustedHostOperation` | 同registryの直前runと未実行check cursorから導出。caller command/check_idを受けない |
| 同 | `seed() -> TrustedHostOperation` | seed scopeで一度だけ。固定seed root/state/repositoryを内部でfresh作成しidentityを登録。callerのOwnedDirectory/pathは受けない。replay scopeからは拒否 |
| 同 | `HostSupervisorTransport(deployment, authority)` | 同deploymentのauthorityに限定し、そのlatchを共有。任意argv/env/probe callableは受けない |
| 同 | `prepare(operation: TrustedHostOperation) -> PreparedHostExecution` | raw Requestを受ける現行入口からclean cutover。独立receiptを検証してexact lease発行 |
| 同 | `execute(lease: PreparedHostExecution) -> HostExecutionOutcome` | promptはoperationの保持bytesからのみ取得。外部prompt引数を削除。completed/aborted/internal_errorを含む妥当terminalを検証・保存後にreturn。fatalならreturn前に共有latchを閉じる |
| runner.py | `CodexRunner.for_host(boundary: HostSupervisedBoundary, authority: HostOperationAuthority) -> CodexRunner` | host専用構築。guest transportや任意executableを併せて受けない |
| 同 | `run_host(operation: TrustedHostOperation) -> RunResult` / `run_host_check(operation: TrustedHostOperation) -> CheckResult` | operation種別一致を確認してprepare/execute、§5の結果を必ず封印。既存guest用run/run_checkの意味は変えない |
| 同 | `run_seed(operation: TrustedHostOperation) -> HostOperationResult` | seed専用明示入口。replay実行へ暗黙に混ぜない |
| 同 | `host_result(operation: TrustedHostOperation) -> HostOperationResult` | exact handleに対応する封印済み結果のみ。未完了・別authority・未知handleなら例外とlatch閉鎖。Noneや前回結果を返さない |
| host_boundary.py | `finalize_run(parent: TrustedHostOperation) -> CleanupDisposition` | §5.2の全run/check結果と共有latchからcleanupを一回判定・実行。親の封印結果を変更せず、別cleanup記録とreportへ反映 |

constructorに未定義の「検証済みcase」を渡す方式は採らない。replayではEngineの `_verify_lesson` / `_stored_lesson` の既存検証をC内の共有関数へ抽出し、Engineとauthorityが同じ検証を使う。authorityは渡されたcase/Lesson/connectionの存在自体を認可根拠にせず、登録case・frozen hash・保存Lesson/auditとの一致を要求し、以後は保持snapshotだけを使う。seed scopeでは同constructorのcase/Lessonの登録値も照合するが、Lessonをpromptへ注入せず、replayのbaseline/check scheduleを開始しない。seed用に未登録caseを許す例外は設けない。

host layoutの発行者はauthorityだけとする。現行 `OwnedDirectory.create(parent)` が生成する名前はmeasured run用であり、そのhandleをseedへ流用しない。`create_run_layout` は既存OwnedDirectoryのidentity/cleanup契約を使い、固定run_parent、S2 layout、固定Git/envを満たすようisolation.pyのhost経路へ接続する。clone失敗・予約放棄でもslotを自動再発行せずlatchを閉じ、未使用rootのcleanup可否を記録する。

host Runnerで従来の `run(task,cwd,instructions,timeout,env)` / `run_check(check,cwd,env)` を呼んだら、authority context不在としてspawn前に拒否する。Engineのhost分岐だけが新APIを使い、guest/その他runnerにはhost accessorを必須化しない。host識別は `type(boundary) is HostSupervisedBoundary` とfactoryによる同authority結合を検証し、自由なmetadataの `host=true` を使わない。

Engineは既存loopのcondition/numberと、authorityの発行contextが一致することを確認する。CONTROL全N件の非fatal完了・全required checksの結果が揃い、通常課題失敗が厳密過半数の場合だけauthorityもREFLEXへ進める。Engineから渡されたbaseline_ok booleanでは開かない。baseline不成立は正常な比較中止でありfatalにはしない。中断したrunの再実行やcondition変更を同authorityで許可しない。

## 5. Typed outcome、local failure、fatal latch

### 5.1 生成元を分ける

Sのproduction IPC loopが、実際のstarted/output/process/stop/layout観測からS1の `HostExecutionOutcome` を生成し、terminalへ載せる。Cでは `ProtocolSession.receive` と `validate_outcome` がこれをimmutable型にする。schemaに通っただけでは採用せず、session/出力hash・累積長・started整合・S exit・private保存までtransportで検証する。

現行 `ProcessSupervisionResult` は部分観測でありHostExecutionOutcomeではない。provider event監視、operation別check結果、launch count、readiness、no-child Stopを補完する責任はSのloopにある。callerの成功boolを埋めて型だけ成立させない。

C側の新規 `HostOperationResult` はhost_boundary.pyに置く。全保持fieldを次に固定する（wire Outcomeへfieldを追加しない）。

| field | 型・意味 |
|---|---|
| operation | exact `TrustedHostOperation`。repr/公開metadataには展開しない |
| source | `supervisor_terminal` / `supervisor_blocked` / `controller_local_failure` |
| terminal | `HostExecutionOutcome\|null`。完全に検証できたterminalだけ。未受信・不正frameならnull |
| blocked | 検証済みblocked payloadのimmutable値またはnull |
| local_failure | `HostLocalFailure\|null` |
| supervisor_exit_code | 実観測intまたはnull |
| terminal_receipt_sha256 | 検証済みterminal.payloadのHobjまたはnull |
| persistence_complete | Bool。必要private recordsの保存が全て完了した場合だけtrue |
| fatal | Bool。下記規則から導出し、caller setterなし |
| cleanup_disposition | `retain_seed` / `eligible_for_owned_cleanup` / `quarantine`。Cの保守的な最終判断 |

`HostLocalFailure` の全fieldは `{reason_code:FailureCode, phase:"authorization"|"bootstrap"|"handshake"|"prepare"|"prepared"|"execute"|"drain"|"persist"|"cleanup", secondary_codes:tuple[FailureCode,...]}`。secondaryは観測順・重複なし、FailureCode集合の個数以下。秘密・自由文字列なし。最初のC側原因を変更しない。

source=supervisor_terminalではterminal必須、blocked/local_failure=null。source=supervisor_blockedではblocked必須、terminal/local_failure=null。source=controller_local_failureではlocal_failure必須、terminalまたはblockedは**先に妥当なものを受信済みの場合だけ**保持できる。S exit不一致、cancel競合、保存失敗で受信terminalを消さず、controller_local_failureを外側の結論にする。偽のterminal、架空launch count、未観測returncode/経過時間は作らない。

transportは妥当なterminal以外を `HostBoundaryFailure`（新規、閉じた `HostOperationResult` を保持）で返し、Runnerはその結果を封印して既存RunResult/CheckResultへ変換する。予期しない例外はC local internal_errorとして封印し、latchを閉じる。handle発行以前の失敗はEngineのsetup failureであり、実行していないReplayRunを生成しない。

controller-result.jsonには上表のoperationを展開せず、`schema_version:1`, `request_sha256:Digest`, `source`, `terminal_receipt_sha256`, `blocked`（上記payloadまたはnull）, `local_failure`（上記objectまたはnull、secondary_codesはarray）, `supervisor_exit_code`, `persistence_complete`, `fatal`, `cleanup_disposition` の閉じた射影を保存する。terminal本体はterminal.jsonだけ。保存自身が失敗した場合はmemory結果のpersistence_complete=falseとし、diskに成功記録があると主張しない。保存済み射影は監査用で、live権限を復元しない。

### 5.2 fatalとcleanupの導出

非fatalを許すのはsource=supervisor_terminal、local failureなし、保存成功、正しいS exit=0で、次のいずれかに限る。

- seed/run: `status=completed, reason_code=completed`、S1のcompleted全条件、providerイベント正常終端。
- check: `status=completed, reason_code=completed|check_failed`、S1のcompleted全条件。通常非0のcheck_failedも非fatal。

それ以外はfatal。特にblocked、lease/IPC失敗、auth/infra、provider fatal、CLI非0、必要終端欠落、timeout、出力到達、停止不明、保存失敗は後続dispatch禁止である。Sが完了と言ってもCの通信/保存検証が失敗すればfatal。

cleanupはfatalと別判定にする。seedは正常時retain_seed、異常時quarantine。run/checkは全operationの対象PGID停止・leader回収・pipe完了・root identity・Stop完全性が確認され、離脱未検出、C/S双方の状態が確定したときだけeligible_for_owned_cleanup。provider fatalでも停止を完全に確認できればcleanup可能であるが、次dispatchは開かない。receipt不明、S死亡時のchild不明、既知離脱、保存失敗、identity変化ならquarantine。child未起動をCが確定できた場合だけ、owned identity再検査後に未使用layoutをcleanupできる。

run後にeligibleと表示されても、required checksが全て終了するまではCがrootを保持する。check一件の成功receiptだけでrun全体のcleanupを許可しない。quarantineはowner registryの状態とprivate記録で保持し、未停止rootをrename/deleteして隔離したことにはしない。

`finalize_run` は非fatalな全required checks完了時、またはfatalで残りchecksを打ち切った時に一度だけ呼ぶ。後者でも§5.2の停止確認条件を満たせばcleanupできる。§4.3の固定名へ親run専用の `cleanup-result.json` を追加し、`control_root/sessions/<親run_id>/cleanup-result.json` に全field `{schema_version:1, parent_run_request_sha256:Digest, cleanup_disposition:CleanupDisposition, cleanup_attempted:Bool, cleanup_complete:Bool, reason_code:FailureCode|null}` を0600/exclusive/no-follow/fsync、64 KiB以下で保存する。ここでCleanupDispositionは上表の3値。実削除成功だけcleanup_complete=true、削除前のquarantineはattempted/complete=false。削除を試みて失敗したquarantineはattempted=true/complete=false。削除失敗はcleanup_unverified、保存失敗はreceipt_persistence_failedとして共有latch/reportへ記録し、保存成功を装わない。封印済みHostOperationResult/controller-result.jsonを上書きしない。部分削除失敗の残存rootもquarantine registryに残す。seedはこの削除APIの対象外でretain/quarantineのまま。

### 5.3 Runner accessorの鮮度

Runnerは戻り値を返す前、または境界例外を変換する前に、該当operationへ結果を一回だけ封印する。`host_result(operation)` は同じimmutable結果を返す読取り専用accessorであり、消費型キューでも「最後の結果」propertyでもない。run/checkは別handleなので古いrun成功をcheck成功として取り出せない。未発行/偽造/copy/別authority handle、未封印、二重封印は拒否する。

RunResult/CheckResultへは観測済み値だけを射影する。未知metricsはNone。raw typed terminalとredacted stdout/stderrの表示結果を混同しない。check_failedは通常課題失敗、infraはagent_error/errorとefficiency_usable=falseを伴う。successは監督正常終了とrequired check結果から求め、認証成功の推定には使わない。

### 5.4 Engineへの接続点

authorityが所有する**一方向の共有latchを1個**使い、transport・Runner・Engineが同じobjectを参照する。transportごとに独立したlatchを新設して次runで開き直さない。fatal観測時はまずclose(first_reason)、全lease/未消費handleの**dispatch権限**をinvalidateし、その後停止・保存へ進む。closeと新dispatchの認可は同じlockで直列化する。Sのsession latchも一方向で、C共有latchの代わりにはしない。

**dispatch失効とIPC解析停止を分離する。** 現行 `LeaseRegistry.invalidate/invalidate_all` が呼ぶ `ProtocolSession.latch()` は送受信を一律拒否するため、そのままfatal/cancel処理へ接続しない。権限失効後はprepare/execute/lease再発行を禁止する一方、既存sessionのcancel送信と、in-flight prepared/started/output/blocked/terminalのstrict検査・期限付きdrainは許す。受信preparedから新leaseを作らず、受信成功でlatchを開かない。不正frame/seqなどで解析継続不能になったときだけprotocol-closedへ進め、以後のbytesを証拠として採用せず、独立process handleで期限付き回収を試みる。停止不明はquarantine。二つの状態を同じboolで表さない。

1. `ReplayEngine.execute` の事前検証後にauthorityを結合する。各run前（現行115–122行付近）にlatchとscheduleを確認する。host layout/Gitはdeploymentの固定Tool/env/run_parentを使い、現行baseline_environmentやPATH Gitをhostへ流用しない。
2. `_execute_run` のhost provider呼出しを `run_host(operation)` に置換する。戻り値/例外処理の**直後、現行419行のcheck分岐より前**に `host_result(operation)` を検査する。fatalならcheckを発行しない。accessorの欠落・例外・結果binding不一致もinternal_errorで停止する。
3. required checkの各呼出し前後に同じ確認を行う。check_failedは次checkへ進めるが、timeout/infra/fatalなら残りcheckを発行しない。hostではmissing run_host_checkをlocal host checkへfallbackしない。
4. `_execute_run` のfinally（現行501–514行）では `authority.finalize_run(parent)` が§5.2のcleanup判定を先に行う。quarantineなら `OwnedDirectory.cleanup()` を呼ばない。cleanup自体の失敗も共有latchと別cleanup記録へ反映し、封印済みoperation結果は書き換えない。次run/次armに移る前に再評価する。
5. 外側loopは観測済みのrunだけをreportへ追加した後、**CONTROL過半数計算より先**にfatalを評価して終了する。report.statusは既存の `INVALID_COMPARISON`、efficiency_usable=false。infraを通常CONTROL failureの分母/分子へ入れず、REFLEXを開始しない。未実行run/checkやmetricsをゼロで補わない。

既存Report/RunResultの保存済みfieldの意味を変えず、report.metadataの閉じたhost要約にfirst fatal code、観測済みrequest/terminal digest、dispatch時ready、現在ready=false、cleanup disposition、部分実行であることを記録する。raw path/nonce/prompt/envはsafe metadataへ出さない。原本 §9.4のpartial report・再評価・Stats除外が確認できるまでlive gateを開かない。guestのready semanticsは変更しない。

## 6. Phase 2〜4への差分と受入条件

以下は後続実装の作業分解であり、本ランでコード・testを追加/実行する指示ではない。Phase 1を完了済みと再認定せず、必要な整合変更をPhase 2の先頭に含める。各行は既存Phase案への追加・置換である。

### 6.1 Phase 2 — `/2`、fixed bootstrap、C-owned lease

| 順 | 対象・作業 | 受入条件 |
|---|---|---|
| P2-1 | host_protocol.py、host_policy.py。§2のclean cutover、context/parser、単一v2 receipt意味、固定argv導出 | `/1`/旧suite/Request v1拒否。合法な空白差はHobj同値・Hfile別。nonce/condition/seed/context差替えは拒否。bool整数、重複key、欠落null、未知versionはspawn0 |
| P2-2 | host_supervisor.py、host_boundary.py。§3のentrypoint/FD/env/cwd、保持bytes module registry | source/wheel両配置で同一5要素argv。fd3が既使用でも安全な別Bを使う。read-write/closed FD、B=0/1/2、未知selector、追加script引数、unsafe cwd、snapshot/context改竄は拒否。child継承FDは0/1/2だけ |
| P2-3 | host_boundary.py、host_policy.py。authority/context/root/親完了index、§4のexact-instance発行 | caller JSON/コピー/別authority/別deployment/別case/parent再送ではhandleなし。同authorizationの二重authority構築は拒否。外部OwnedDirectoryは拒否。CONTROL→REFLEXをcaller booleanで開けない。parent fatal/未保存/別layoutならcheck0 |
| P2-4 | host_probe.py、host_sandbox.sb、host_boundary.py、host_supervisor.py。同profile probeとC独立照合、bounded IPC/保存/lease | prepareの6 ID、checkの追加check_network、qualificationのmode別集合を混同しない。fake pass/digestのみ、観測0/unknown/TCP検出、canary改変後復元、receipt保存失敗でleaseなし |
| P2-5 | host_protocol.py、host_boundary.py。受理前後の区別、cancel競合、exact lease消費、dispatch失効と解析停止の分離 | execute送信後のlease_expired blockedを失敗として受理。受理後拒否はlaunch0 terminal。期限ちょうど、再送、copy、死んだS、未来issued_at、prepare送信前issued_atは拒否。PREPAREDで失効してもcancel送信・in-flight frame検査は可能、新dispatch/lease再利用は0 |

現行のsynthetic-only/ACL/cache/firmlink/source provenance/qualification意味のblockerは、それぞれ独立した実装と証拠が揃うまで残す。argvやprotocol修正のついでにproduction_readyを真にしない。合成transport E2Eはtests内の非秘密固定fixture/OS境界差替えだけで行い、production APIへ任意childやsynthetic=Trueの実行スイッチを作らない。

### 6.2 Phase 3 — seed/run/checkとRunner接続

| 順 | 対象・作業 | 受入条件 |
|---|---|---|
| P3-1 | runner.py、host_boundary.py。for_host、run_host/run_host_check/run_seed、結果封印/accessor | 本物のproducerからresultを取得。常時Noneのshimなし。未封印/別handle/copy/前回結果は拒否。旧run引数だけではhost起動0 |
| P3-2 | isolation.py、engine.py。C-owned layoutと固定Git、schedule、prompt組立 | CONTROL空、REFLEX1件、番号1/Nのseed=0/N-1、seed_seed別値。runは毎回fresh、checkは親と同identity。caller envのseed/PATHやcase commandで起動内容が変わらない |
| P3-3 | runner.py、cli_workflows.py、main.py。host専用構築とauthより前の全gate | host-authのみ、host+guest、未採用pin、missing S、authorization不在、case/lesson不一致ではauth参照0/provider0。通常preflightはprocess/temp作成0 |
| P3-4 | 同上、seed専用入口。§3.4のoperation別vector/input | seedのephemeralなし、runはあり、exact model/cwd/stdin hash、check登録argv/60秒/auth0/network deny。seed実rollout保持。replayへseedを無断挿入しない |

新しい公開CLI flag/seed commandをこの追補だけで既存機能として案内しない。S2の `--host-supervised` は後続実装対象であり、今回確認した現行CLIにはない。別実走承認がない限り、これらの入口を追加してもproductionは拒否のまま。

### 6.3 Phase 4 — fatal・部分証拠・cleanup

| 順 | 対象・作業 | 受入条件 |
|---|---|---|
| P4-1 | host_supervisor.py、host_boundary.py。S typed outcome、C local failure、first-reason latch | provider top-level error/turn.failed/item error/CLI非0/必要終端欠落でfatal。tool command非0だけはfatalにしない。check通常非0はcompleted/check_failed |
| P4-2 | 同上。非同期read/write、deadline/cancel/EOF/output、PGID回収 | fake clockで1799.999/1800、59.999/60、prepare30、lease5、drain2秒。1801/61秒要求拒否。stdout/stderr各上限到達即停止。leader先行exit・pipe保持・S無応答でも無期限待機なし |
| P4-3 | engine.py、runner.py。§5.4の前後guardとcleanup判定 | CONTROL最初/最後、REFLEX最初、check途中のfatalで残りcheck/run0。例外/accessor不整合/保存失敗でも停止。旧run成功を次checkへ使えない |
| P4-4 | engine.pyと既存評価/保存/Statsの直接caller | infraはINVALID_COMPARISON・eligible metrics除外。check_failedは真の課題失敗として有効。部分report再評価が決定的。未実行run/check/metricsを作らない |
| P4-5 | isolation.pyとEngine cleanup | 停止不明/離脱/identity変更/receipt保存失敗はcleanup呼出し0、quarantine保持。非fatal全check完了、またはfatal打切り後の停止完全確認時だけowned cleanup。cleanup失敗は共有latchを閉じ、封印結果を上書きしない。seedはretain/quarantine。全子孫verifiedは常にfalse |

後続実装の検証候補は実在する `tests/test_host_protocol.py`, `test_host_artifacts.py`, `test_host_deployment_pin.py`, `test_host_policy.py`, `test_host_boundary.py`, `test_host_supervisor_ipc.py`, `test_host_probe.py`, `test_codex_boundary_integration.py`, `test_host_auth_environment.py`, `test_phase6.py`, `test_cli.py`, `test_guest_transport.py`。変更と直接callerを担当するcaseを選び、最後の編集後に対象file単位で実行する。Darwin実機probeは別途許可範囲だけ。全suite1153 passedという過去報告を新規配線の検証結果にしない。

**段2コード受入**にはP2〜P4の全条件とsource/wheel包装確認が必要。Phase 2/3だけを終えてlive入口を開けない。実物qualification・配備採用・live受入は別であり、合成testを全て通しても段1受入/releaseはBLOCKEDのままである。

## 7. 未決事項と所有者判断の境界

不足3点の実装方式について、実装者へ選択を残さない。未提供なのは実物の値・承認・検証証拠である。

| 残件 | 選択肢と推奨 | 誰が判断するか／未決時 |
|---|---|---|
| 本追補の採用、とくにS2 §7.3の独自flag/fd3固定からの差分 | 本書の固定script+専用FD方式を採用する、または旧案を再設計する。**本書を推奨**。信頼境界は維持し、危険なFD再番号付けを不要にする | 所有者。本書は採用記録ではない。実物dispatch権限は発生しない |
| 実Python/OS/runtime/profile/closure/source provenance | D-1どおり確認できた値だけを採用候補にする、または未対応として拒否。**必須1件でも不明なら全体拒否を推奨** | 配備作業者が測定、所有者が別操作で採用。production closed |
| 別実走承認の発行運用 | trusted起動主体で許可case/scope/deploymentを限定したprocess-local authorizationを発行する、または発行しない。**現在は発行しない** | 所有者の明示実走許可が必要。自動承認・CLI booleanへの置換不可 |
| native tool/nested適合 | OJ-2=Aを維持。失敗なら停止。argv方式を変える案は別設計・別判断 | Aは既に採用済みで再質問しない。候補Cだけではlive gateを開けない |
| canonical archive同期 | 追補採用後に出典/hashと採否を別作業で同期する。**同期後も実装/配備/live statusを分離** | 本ランは新規1文書のみのため更新しない。未同期をrelease許可と扱わない |

実走authorizationの発行運用が未採用でも、発行済みexact handleの検証、拒否経路、C schedule、S bootstrap/IPC、Runner/Engineの配線は合成fixtureで実装できる。未知の実物値を補ったり、approvalを生成して実装を通す必要はない。

## 8. 本ラン報告 — 根拠・照合・未実施範囲

### 8.1 読取り根拠

開始時 `git status --short` は追跡ファイル差分なし、`git rev-parse --short HEAD` は `cffeeda`。既存未追跡ファイルは変更・削除・移動しない。成果物は本書1件のみ。

必読の実装報告、S2、S1、採用記録は全文を読み、原本 §9.3（および接続する§9.4–§9.5）と照合した。`7e3b270..cffeeda` のhost artifact verifier、fail-closed boundary/supervisor、Runner/CLI直接起動削除の差分を読み、該当する現行実体を照合した。読み取り専用調査・独立レビューは補助者を用い、方式決定と本書執筆はAstraが担当した。補助調査の結論は原文と照合し、本文の根拠は主担当が直接確認した。コードの説明は**静的読解**であり、runtime実証ではない。

| 根拠ファイル（repository相対path） | 読取り時Hfile SHA-256 |
|---|---|
| BOUNDARY_STAGE2_IMPL_REPORT_20261206.md | `e5249866683403966484559a40a89517647c589004ffa2b233b369f7d45044da` |
| BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md | `d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720` |
| BOUNDARY_STAGE1_DETERMINATION_20261204.md | `fd8f3987410f81302c55675badc8050e14763b858f4c8a4bcffb782f52ca1dac` |
| BOUNDARY_DESIGN_20261202.md | `86b4662fce5304b56d0ed24f7d27d54d4a68e7ace0bf88f3f51cba65a14053d7` |
| BOUNDARY_STAGE2_ADOPTION_DECISION_20261206.md | `26126027561565f84cdab2c06ca4c9ef74ac08e2edba86d14393eab4b68a8508` |

これらは出典同一性の記録であり、実配備のpinではない。archiveは `~/試作品/spec-archive/INDEX.md` と `retryloom/canonical/{README,STATUS,DECISIONS}.md` を確認した。canonical直下にSPEC.md/TODO.mdはなくREADMEが入口。guestの過去offline受入とhost限定PGID決定を分離し、古いREADMEのguest-only記述を本書で勝手に更新しない。

起動APIの一次資料は [Python 3.12 subprocess.Popen](https://docs.python.org/3.12/library/subprocess.html#subprocess.Popen) と [Python 3.12 command line](https://docs.python.org/3.12/using/cmdline.html)。Context7の `/python/cpython/v3.12.16` からもpass_fds/close_fds/start_new_session/preexec_fnの契約を照合した。Python 3.12以上という下限は `pyproject.toml:9` にある。資料照合は採用Python実体の資格確認ではない。

### 8.2 文書としての照合

検証対象は、§2のevent/型/版/hash意味、§3の実在するPython起動APIと新設内部契約の区別、§4の権限の出所・親run binding、§5のtyped producer/accessor/latch、§6の受入条件への対応、§7の承認/実測残件の分離である。文書の見出し・表・code fence・参照と、要件網羅を検査する。独立レビューで指摘されたlease失効とIPC全面停止の混同は、現行host_protocol.py:1385–1388,1689–1703と照合し、§5.4とP2-5で状態を分離した。実装testのPASSを主張しない。

反証シナリオとして、旧版receiptの再生、FD3の既使用、callerが正しいhashを計算した偽context、別runを親とするcheck、期限切れexecuteとblockedの競合、cancelとcompletedの交差、S terminal後の保存失敗、古いaccessor結果、fatal後finally cleanupを照合した。それぞれ§2.4、§3.2、§4.1–§4.3、§2.3、§5.1–§5.4に拒否または非成功の扱いを定義した。

### 8.3 未実施範囲とprovenance

コード変更、テスト追加、pytest、supervisor/sandbox/native起動、dispatch、live replay、provider実走、認証情報参照、課金、pin/trust manifest/approvalの作成・採用、承認記録作成、既存文書/archiveの書換え、pushは実施しない。報告書の1153 passedは過去ランの証拠であり、本ランの検証結果ではない。

依頼のprovenance: `source_type: conversation-derived evidence`, `source_date: 2026-12-07`, `source_status: owner_requested_design_addendum`, `path: null`, `sha256: null`。モデル指定の経緯は依頼本文によるもので、別の承認recordを生成していない。

**本書のcommitは設計成果物の納品だけである。production gate閉鎖・ready=false、段1受入・Step 5・release BLOCKEDを維持する。**
