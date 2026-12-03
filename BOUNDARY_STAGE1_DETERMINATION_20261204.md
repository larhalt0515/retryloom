# Retryloom 段1 — 未確定仕様の確定案

作成日: 2026-12-04  
状態: **設計確定ドラフト。未採用・未実装・実機未検証。段1受入未達を維持する。**

## 要約

1. **型・IPC:** 閉じた9種のevent名（`hello`のみ双方向）、明示的なnullable値、一回限りのlive leaseを採用する。request hashはセッションbindingと実行条件全体を対象にし、認証値を含めない。
2. **独立deployment pin:** 所有者が別保管した承認記録を起点に、deploymentの実bytes、source inventory、manifest、runtime、policyを順に検証する。descriptor内の自己申告hashから期待値を作らない。
3. **完成SBPL・probe:** 書込みroot・保護対象・禁止事項は本書で固定する。環境依存のclosure・system IPCは採取、削減、レビュー、同一profile試験で確定し、値が未確定ならBLOCKEDとする。

**所有者判断は1件（OJ-1）。** 原本の「probeはnetwork deny」と、outbound-IP許可のprovider profileをそのままoffline検査する要件の両立には、probeの保証範囲の選択が必要である。黙って読み替えず、§3.5と末尾に選択肢を置く。その他は既存契約内の確定案とする。

## 0. 適用範囲と根拠

### 0.1 [確定案] 本書の扱い

本書の規範文は、採用された場合の仕様を示す。「確定案」は実装済み・所有者承認済みという意味ではない。数値やfield名の新規提案と、既存の制約を区別して記す。

契約は **ホスト監督型・限定PGID契約**、IDは `host_supervised_pgid_v1` とする。PGID外の離脱プロセスの停止は保証せず、検出はbest effortとする。`step5_cp4_v1` の代替成功、認証成功、provider実走、Step 5 readiness、release readinessへ昇格させない。

本書だけを新規作成する。原本・追補・既存報告・コード・canonical archiveは変更しない。採用前ドラフトなのでcanonicalへの確定事項の追加もしない。後日の採用時には別作業で出典と採否を同期する。

### 0.2 読み取った根拠

| 根拠 | 本書を制約する内容 |
|---|---|
| `BOUNDARY_DESIGN_20261202.md` §1.2、§2.2 | 固定配置、controller管理deployment、独立した期待pin、更新中の実行禁止 |
| 同 §1.4、§2.3、§9.2 | event順序、frame制限、厳密schema、live lease、型とhashの確定が必要 |
| 同 §3.1–3.4、§4、§7.2 | layout/env、deny-default、runtime closure、network区分、同一profileの正負試験 |
| `BOUNDARY_DESIGN_ADDENDUM_LIMITED_PGID_20261203.md` §2–4 | 限定PGID採用、離脱検出と停止保証の区別 |
| `BOUNDARY_IMPL_LIMITED_PGID_REPORT_20261203.md:60-82` | 段1未達、schema・独立deployment pin・完成profileの残件、末尾の訂正を優先 |
| `src/retryloom/replay/host_policy.py` | `ExecutionLayout`、`canonical_sha256`、`verify_manifest`などの部分実装 |
| `src/retryloom/replay/host_supervisor.py` | `ProcessIdentity`、`StopReceipt`、`snapshot_process_tree`、`stop_process_group`の部分実装 |
| `~/試作品/spec-archive/INDEX.md` と `retryloom/canonical/{README,STATUS,DECISIONS}.md` | READMEが正本仕様入口（`SPEC.md`はこのcanonical直下にない）。限定PGID決定とLinuxの既存受入を分離し、NOT READY / RELEASE BLOCKEDを維持 |

以下の既存実装に関する説明は**静的読解**である。本ランではコードテスト、sandbox probe、認証検査、provider dispatch、`replay --execute`、seed実走を行わない。

## 1. request / outcome / lease と strict IPC

### 1.1 [確定案] 型表記・JSON・サイズ

全objectは表に列挙したfieldだけを持つ。**全field必須、任意fieldなし**を既定とする。`T|null`はキー省略ではなくJSON `null`を明示する。条件付きfieldも非該当時はnullまたは規定の空配列とし、暗黙defaultを入れない。

| 記号 | 厳密な型・値域 |
|---|---|
| `Bool` | JSON booleanのみ。整数の代用にはならない |
| `U32` / `U64` | JSON整数、各 `0..4294967295` / `0..18446744073709551615`。bool、小数、指数表記、負のゼロを拒否 |
| `PID` | JSON整数 `1..2147483647`。PPIDだけは `0..2147483647` |
| `Digest` | ASCII小文字16進64文字、SHA-256 |
| `ID` | ASCII `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`。pathや自由記述ではない |
| `Text` | Unicode scalar value列、UTF-8で1..256 bytes、NUL・CR・LF・制御文字を含まない。surrogateを拒否 |
| `Path` | UTF-8で1..4096 bytesのcanonical absolute path。NUL・CR・LF・`.`/`..`要素、重複slash、末尾slash（`/`以外）を拒否。symlink解決後の値を黙って採用せず、元の綴りとの一致を検査 |
| `B64` | RFC 4648標準alphabet、必要な`=` paddingあり、空白なし。decode後に再encodeして同じ文字列になること |
| `List<T,N>` | JSON array、長さ0..N。集合と指定したものは重複禁止・規定順。順序に意味がある配列は並べ替えない |

受信JSONはUTF-8、BOMなし、top-level object、LF終端の1行だけ。重複keyは全階層で拒否する。NaN/Infinity、非UTF-8、孤立surrogate、未知field、型違い、空行、末尾の別JSON、未終端EOFを拒否する。object/arrayの入れ子は最大16段（root=1）。整数tokenは上表の10進表現のみとする。送信側は§1.7のcanonical表現を使い、受信側は合法なJSONのkey順や空白の違いだけは許容する。

**原本から維持する上限:** control frameはLFを含め65,536 bytes以下。`execute`のprompt-bearing frameだけはLFを含め1,048,576 bytes以下。`child_output`のdecode後chunkは1..32,768 bytes、stdout/stderrは各1,048,576 bytes。base64の膨張もframe長に含める。

上限は読み込み前からbufferに適用し、巨大な1行を全量確保してから検査しない。stdout/stderrのどちらかが上限に**到達した時点**で`output_limit_reached=true`、`output_limit`として即停止する。最後のreadが残量を超えた場合、上限内prefixだけを送信・hash化し、切り捨てて実行を続けない。pipeのbackpressure中もdeadline/cancel監視を止めない。

promptはUTF-8 bytesをbase64で送る。raw長にも1,048,576 bytesの上限を設けるが、**実際にはencodeしたframe全体の1 MiB制限が先に効く**。prepare前に同じserializerでexecute frame長を計算し、収まらなければ拒否する。分割prompt、複数execute、圧縮、上限の自動拡張はない。

**理由・代替:** optional/defaultや自由なdictはhashとvalidatorの解釈差を生むため不採用。floatの秒数・時刻は非有限値や表現差があるためwireでは整数nanosecondsにする。汎用JSON canonicalization規格の導入は避け、既存stdlib helperと一致する狭いデータ領域に限定する。Pythonの既定JSON parserだけでは整数tokenや深さの全制約を満たさないため、入口検査が別途必要である。

### 1.2 [確定案] 全frame共通schema

frameは次の6 fieldのみ。event固有fieldは必ず`payload`内に置く。

| field | 型・必須値 |
|---|---|
| `protocol` | 文字列定数 `retryloom-host-supervisor/1` |
| `run_id` | controllerが作る小文字16進32文字（16 random bytes）。sessionごとに新規 |
| `nonce` | controllerが作る小文字16進64文字（32 random bytes）。sessionごとに新規 |
| `seq` | JSON整数 `0..2147483647`、**各方向独立で0開始、直前+1**。欠番・重複・wrapを拒否 |
| `event` | 下表の方向に許可された定数のみ |
| `payload` | 該当eventの閉じたobject |

controllerは起動した専用pipeとprocess handleにrun_id/nonceを結び付ける。supervisorは最初の妥当なcontroller helloで値を固定し、以後同じ値しか受理しない。nonceはMACや署名ではなく、誤接続・古いframeの混同を防ぐbindingである。

### 1.3 [確定案] 全eventのpayload schema

`C`はcontroller、`S`はsupervisor。表のfieldはすべて必須。`Request`、`Outcome`等の参照型は後続節で閉じたschemaを定義する。

| 方向・event | payloadの全fieldと型・値域 | 許可状態・条件 |
|---|---|---|
| C→S `hello` | `expected_implementation_version: ID` | 最初のframe、seq=0。採用manifestの版と一致 |
| S→C `hello` | `implementation_version: ID`; `capabilities: List<ID,16>` | 正常系の最初の返信、seq=0。capabilitiesは後述の固定集合と完全一致 |
| C→S `prepare` | `request: Request`; `request_sha256: Digest` | hello一致後、一度だけ。hashをSが再計算 |
| S→C `prepared` | `request_sha256: Digest`; `layout_identity_sha256: Digest`; `policy_sha256: Digest`; `probe_receipt_sha256: Digest`; `lease_issued_at_ns: U64`; `lease_ttl_ns: 整数定数5000000000` | prepare検査完了後、一度だけ。policy/layoutはRequestと同値。probe記録は§3.6の条件を満たす |
| S→C `blocked` | `request_sha256: Digest\|null`; `phase: "handshake"\|"prepare"\|"prepared"`; `reason_code: FailureCode` | executeを受理する前だけ。requestが未確定ならnull。終端eventであり、prepared/started/terminalを後続させない |
| C→S `execute` | `request_sha256: Digest`; `prompt_b64: B64\|null`; `check_id: ID\|null` | PREPAREDで一度だけ。seed/runは非空prompt、check_id=null。checkはprompt=null、登録check_id一致 |
| S→C `started` | `request_sha256: Digest`; `launch_attempts: 整数定数1`; `native_cli_spawn_attempts: 整数0..1`; `launch_result: "spawned"\|"spawn_failed"`; `leader: ProcessIdentity\|null`; `pgid: PID\|null` | execute受理後、起動を一度試みた場合だけ一度送信。run/seedのnative_cli_spawn_attempts=1、check=0。spawn_failedではleader/pgid=null |
| S→C `child_output` | `request_sha256: Digest`; `channel: "stdout"\|"stderr"`; `chunk_index: U32`; `data_b64: B64`; `raw_bytes: 整数1..32768` | spawnedのstarted以降、terminal前だけ。chunk_indexはchannelごと0開始で連続。raw_bytesはdecode長に一致 |
| S→C `terminal` | `outcome: Outcome` | execute受理後の終端、一度だけ。起動前の再検証拒否ならstartedなしでも送る |
| C→S `cancel` | `request_sha256: Digest\|null`; `reason_code: "caller_cancelled"\|"controller_shutdown"\|"watchdog_deadline"` | hello完了後から終端前。一度だけ。prepare未送信ならhash=null、送信済みならそのhash |

`started.launch_result=spawned`は**supervisorがsandbox-execを入口とする子processを作れた**ことを示す。native CLI内部まで到達した証明ではない。`native_cli_spawn_attempts`はnative CLIをtargetとしたlaunch chainの試行数で、CLIの内部再試行数・API request数ではない。起動結果の強い主張はOutcomeの`target_exec_observed`と区別する。ここで観測できない値をtrueにしない。

妥当な共通envelopeを受理できたがimplementation版等が合わない場合、Sの最初の返信を`blocked(phase=handshake, seq=0)`としてよい。Cはhello待ちでもこの失敗分岐だけを受理する。protocol/run_id/nonceを安全に確定できない不正helloには返信frameを作らず終了し、Cがhandshake失敗を記録する。

capabilitiesはASCII辞書順の次の集合に固定する。

`bounded_output_v1`, `deny_default_fs_v1`, `env_allowlist_v1`, `limited_pgid_stop_v1`, `offline_same_profile_probe_v1`, `one_shot_lease_v1`, `strict_ipc_v1`

このhello返信は実装機能の自己申告にすぎず、pin・実機probe・readinessの代替ではない。未知capability、欠落、別順は拒否する。protocol/実装版への自動降格はしない。

**理由・代替:** envelopeとpayloadの分離でevent間の誤流用を拒否しやすくする。自由形式`error` event、任意argv/env/profile、callerからの`ready`は設けない。providerが同名JSONをstdoutへ出してもchild_outputのbytesとしてのみ扱う。既存supervisorにIPC loopはないため、全eventのparser/state machineを新設する必要がある。

### 1.4 [確定案] Requestとlayoutの厳密schema

`HostExecutionRequest`は次のRequestをimmutableな内部型として保持する。wireではこのobjectを`prepare.payload.request`に入れる。

| Request field | 型・値域・拘束 |
|---|---|
| `schema_version` | 整数定数1 |
| `operation` | `"seed"\|"run"\|"check"` |
| `contract_id` | 定数 `host_supervised_pgid_v1`。full-tree要求はこの入口で拒否 |
| `source_identity_sha256` | Digest、承認source inventoryのhash |
| `deployment_sha256` | Digest、独立承認されたdeploymentファイルのraw bytes hash |
| `supervisor_manifest_sha256` | Digest、manifestのraw bytes hash |
| `runtime_inventory_sha256` | Digest、deploymentが参照するruntime inventoryのraw bytes hash |
| `policy_sha256` | Digest、§3.1の実効policy binding hash |
| `layout` | Layout |
| `layout_identity_sha256` | Digest、canonical Layoutのhash |
| `model` | Text\|null。seed/runはdeploymentの承認modelと完全一致、checkはnull |
| `auth_names` | List<ID,1>。seed/runは`["CODEX_API_KEY"]`、checkは`[]` |
| `host_auth_opt_in` | Bool。seed/runはtrue、checkはfalse。実認証の存在確認は将来の実走準備時のみ |
| `timeout_ns` | JSON整数 `1..1800000000000`。Step 5 seed/runは1800000000000、checkは60000000000 |
| `seed` | U32。同じ値のcanonical10進文字列をPYTHONHASHSEED/RETRYLOOM_RUN_SEEDへ設定 |
| `task_sha256` | Digest、固定task原本のUTF-8 bytes hash。checkでも対象runの値を維持 |
| `prompt_sha256` | Digest\|null。seed/runは実際に渡す全prompt bytes、checkはnull |
| `prompt_bytes` | JSON整数 `0..1048576`。seed/runは1以上、checkは0。§1.1のencode後frame制限も適用 |
| `check_id` | ID\|null。checkはdeploymentの登録ID、seed/runはnull |
| `check_argv_sha256` | Digest\|null。checkは登録済みargv配列のcanonical hash、seed/runはnull |
| `input_binding_sha256` | Digest。controllerの固定case/task/base/check設定の非秘密binding記録をhash化。受信側が検証済み記録と照合 |

`input_binding_sha256`の対象は次の閉じたobjectとする。fieldは `case_id: ID`, `base_commit: Text`, `task_sha256: Digest`, `checks_sha256: Digest`, `configuration_sha256: Digest`。base_commitは対象Git object formatでの完全OID（sha1なら小文字hex40、sha256なら64）と照合する。checks_sha256は登録済みcheck ID/argv hashを実行順に並べた配列、configuration_sha256は両arm共通の事前登録設定bytesのhashとする。各配列要素は `{check_id: ID, check_argv_sha256: Digest}`。hashだけをcallerの自己申告として信頼しない。

seedではprompt bytes=task原本bytesを要求する。runではtask原本と、組み立て後のCONTROL/REFLEX promptを別々にbindする。checkはprovider用promptを受け取らない。原本の最大認証名allowlist3名は維持するが、本v1の**対応方式**は原本§3.2どおりCODEX_API_KEYのみである。残り2名への自動切替や別名コピーはしない。

認証値を運ぶIPC eventは作らない。将来の明示実走準備では、Cが空から構築したsupervisor起動envへ選択名の値だけをopaque transferし、Sがその値をprocess内で保持する。prepareのauth_namesと一致させ、provider spawn時だけ渡す。check用supervisorとすべてのprobe子には渡さない。JSONL、hash、receipt、reprへ入れず、実行中のhost env変更を再読込みしない。これは原本§3.2の二段env allowlistの具体化であり、本ランで認証値へ触れる許可ではない。

Layoutの全field:

| field | 型・値域・拘束 |
|---|---|
| `kind` | `"seed"\|"measured_run"\|"required_check"`。operationと一対一対応 |
| `repository` | Path。basenameは`repository` |
| `state_root` | Path。seedはrepositoryと同じ親の`seed-state`、run/checkはrepositoryの親 |
| `fixed_path` | Text。deploymentの非空PATHと完全一致。構成entryの個別検査も必須 |
| `identities` | List<DirectoryIdentity,16>、非空。pathのUnicode code point順 |

DirectoryIdentityの全fieldは `path: Path`, `device: U64`, `inode: U64`（1以上）, `owner: U32`, `mode: U32`（0..4095）とする。modeはpermission bitsの10進整数で、private rootは448（0700）。`identities`の集合は既存`ExecutionLayout._capture`と同じ、repository、state_root、repository.parent、repository.parent.parent、state_root配下の8 state directoryを重複除去したものと**完全一致**させる。

8 state名は `home,codex,config,cache,state,data,tmp,pycache` に固定する。run/checkのstate_root basenameは既存どおり`retryloom-replay-` prefixを持つ。checkは対象runと同じroot/inodeを使うが新しいrequest/leaseとする。source/control/evidence/通常HOME/CODEX_HOME/他runとの重複検査は、requestから任意に列挙させず、controller管理deploymentとrun registryを使って双方で検査する。

**理由・代替:** layoutは現在の捕捉単位を再利用し、秘密のenv mapは送らない。raw argvをexecuteで受ける案は拒否する。既存`fixed_path=None`と10桁seed文字列だけの検査は製品requestには不十分で、固定PATH必須・U32 seed・canonical10進化が必要である。runtime pathはdeploymentに置き、requestごとの任意指定を認めない。

### 1.5 [確定案] Outcome / stop receipt / failure code

`ProcessIdentity`の全fieldは `pid: PID`, `ppid: 整数0..2147483647`, `pgid: PID`, `started_at: [U64, 整数0..999999]`。started_atはlibprocの秒・マイクロ秒の組で、deadline用時計ではない。

`HostStopReceipt`のwire object（Stop）の全field:

| field | 型・条件 |
|---|---|
| `pgid` | PID\|null。子が未作成ならnull |
| `stopped_pids` | List<PID,1024>、昇順集合。記録identityの消滅を観測したPID。PID再利用なら旧identityの消滅という意味で、現PID不在とは言わない |
| `escaped_pids` | List<PID,1024>、昇順集合。snapshotと同一start-timeのまま別PGIDで残存したPID |
| `surviving_group_pids` | List<PID,1024>、昇順集合。監督対象group内の残存PID |
| `pgid_stopped` | Bool。group不在・leader回収・観測失敗なしの場合だけtrue |
| `leader_reaped` | Bool。所有Popenのwait完了の場合だけtrue |
| `failure_code` | StopFailureCode\|null。検証失敗なしだけnull |
| `snapshot_sha256` | Digest\|null。起動時および追加snapshotの正規化記録hash。起動前ならnull |
| `sweep_complete` | Bool。有限の列挙処理を完走したか。全離脱子を見つけたという意味ではない |
| `evidence_complete` | Bool。receipt上限や観測失敗による欠落がないか |
| `termination_scope` | 定数 `process_group` |
| `all_descendants_termination_verified` | Bool定数false |

snapshot hashの対象は、観測順のsnapshot配列（各要素はPID昇順のProcessIdentity配列）をcanonical化したものとする。snapshotはprivate control記録として保持する。raw path・command line・envをsnapshotに追加しない。

StopFailureCodeの閉じた集合:

`process_group_presence_unverified`, `signal_permission_denied`, `process_group_stop_timeout`, `process_group_members_unverified`, `escaped_process_sweep_unverified`, `process_identity_unverified`, `process_group_survivors`, `leader_reap_unconfirmed`, `stop_receipt_limit`, `stop_internal_error`

最初の8種は現行`stop_process_group`のcodeを維持する。後ろ2種は新規提案。arrayの上限超過時は、該当arrayを`[]`、evidence_complete=false、failure_code=`stop_receipt_limit`とし、正常な空集合と扱わない。欠落したまま成功を報告しない。完全な非秘密観測を保存できればprivate記録に残すが、保存できなくても成功へ昇格させない。

子未作成時はpgid/snapshot_sha256=null、3配列は空、pgid_stopped/leader_reaped/sweep_complete=false、evidence_complete=true、failure_code=nullとする。「停止成功」ではなく「停止対象なし」とOutcomeから判別する。

Outcome（`HostExecutionOutcome`）の全field:

| field | 型・値域 |
|---|---|
| `request_sha256` | Digest |
| `status` | `"completed"\|"aborted"\|"internal_error"` |
| `reason_code` | `"completed"\|"check_failed"`またはFailureCode |
| `launch_attempts` | JSON整数0..1 |
| `native_cli_spawn_attempts` | JSON整数0..1。checkは常に0、seed/runではlaunch_attemptsと一致 |
| `target_exec_observed` | Bool\|null。独立した到達証拠がある場合だけtrue/false。wrapperのspawn成功だけならnull |
| `child_returncode` | JSON整数 -127..255 またはnull。Popenのreturncode、未回収/未起動ならnull。負値はsignalによる終了 |
| `stdout_bytes`, `stderr_bytes` | 各JSON整数0..1048576。実際にchild_outputで送ったdecoded bytesの累積 |
| `stdout_sha256`, `stderr_sha256` | 各Digest。送ったbytesをchannel順に連結したhash、0 bytesは空bytesのhash |
| `output_limit_reached` | Bool |
| `duration_ns` | U64。execute受理から停止/回収処理完了までのmonotonic差。未起動でも測る |
| `stop` | Stop |
| `pipe_drain_complete` | Bool |
| `layout_unchanged` | Bool。直後のroot identity照合が完了し一致した場合だけtrue |
| `cleanup_disposition` | `"retain_seed"\|"eligible_for_owned_cleanup"\|"quarantine"`。実際に削除したという意味ではない |
| `execution_ready_at_dispatch` | Bool。executeの全再検証を通りlaunchへ進んだ場合だけtrue |
| `authentication_passed` | null定数。v1 supervisorの監督結果から認証成功を認定しない。後続の認証証拠は別記録とする |

FailureCodeの閉じた集合は以下とする。自由形式message、exception文字列、stderr引用をwireのdiagnostic fieldへ入れない。

- 配備・policy: `identity_mismatch`, `deployment_unapproved`, `runtime_unpinned`, `policy_rejected`, `probe_failed`, `nested_execution_unverified`, `contract_unsupported`。
- 入力・通信: `layout_invalid`, `input_binding_mismatch`, `auth_configuration_invalid`, `protocol_invalid`, `frame_limit`, `handshake_timeout`, `prepare_timeout`, `lease_expired`, `lease_invalid`, `request_mismatch`。
- 停止・実行: `caller_cancelled`, `controller_shutdown`, `watchdog_deadline`, `controller_eof`, `execution_timeout`, `spawn_failed`, `provider_or_cli_error`, `child_nonzero`, `provider_terminal_missing`, `output_limit`, `pipe_drain_failed`, `cleanup_unverified`, `escaped_process_observed`, `receipt_persistence_failed`, `internal_error`。

Stopの個別failureはOutcomeの`cleanup_unverified`に集約し、詳細codeをStopに保持する。enumにない新条件は`internal_error`として停止し、勝手に新文字列を追加しない。

`completed`は正常な監督終了を意味し、課題成功判定ではない。providerのCLI非0、fatal event、必要なprovider終端欠落はaborted。checkの通常非0は`status=completed, reason_code=check_failed`とし、infra失敗と混同しない。completedには子回収、PGID停止確認、完全な出力/pipe drain、layout不変、Stopの完全性、離脱残存の未検出を必要とする。離脱を1件でも検出した場合は`escaped_process_observed`でaborted、layoutをquarantineして次dispatchを閉じる。**離脱停止の保証を追加したわけではない**。危険な残存が判明した後の続行を認めない運用である。

Outcomeのreason_codeは最初に観測した停止原因を固定する。後から起きた停止検証失敗はStopに残し、cleanup_dispositionをquarantineにする。先行原因がなければ停止失敗はcleanup_unverified。status=completedに許すreasonはcompleted/check_failedだけ、status=internal_errorにはinternal_errorだけを許す。その他のFailureCodeはabortedとする。spawn_failedはlaunch_attempts=1・停止対象なし、execute後の起動前拒否はlaunch_attempts=0・停止対象なしで区別する。

terminal受信後、controllerがterminal payloadをcanonical化して`terminal_receipt_sha256`を計算しprivate記録へ保存する。receipt自身のhashをreceipt内に入れない。terminal/blocked以外の終端、途中EOF、保存失敗、supervisor異常exitはcontrollerがローカル失敗として記録し、存在しないterminalを捏造しない。

**理由・代替:** 現行StopReceiptの7 fieldは保持し、snapshot・完全性・保証範囲を足す。`escaped_pids=[]`を全子孫不在と解釈する案、enumにprovider本文を流す案、check非0を一律infraにする案は不採用。PGID停止trueと安全にlayoutを消せることは別条件である。

### 1.6 [確定案] 順序、deadline、一回限りlease

正常順序は原本§1.4を維持する。

```text
C hello → S hello → C prepare → S prepared → C execute
                                               ↓
                              S started → S child_output* → S terminal
```

| 局面 | 時間・状態の確定案 |
|---|---|
| hello | controllerはhello送信開始から5秒、Sは起動から最初の完全helloまで5秒。遅い/不完全なframeも待ち続けない |
| prepare | controllerはprepare送信開始から30秒。Sは完全prepare受理から30秒以内にprepared/blocked。probe時間も含む |
| lease | Sがprepared送信開始直前のmonotonic値をlease_issued_at_nsとし、そこから5秒。C/Sが同一timebaseを使うことを配備時に確認し、Cも同じ期限で判定する。確認できない配備ではleaseを発行しない |
| execute | Sの完全execute検証・受理時刻を実行deadlineの起点とし、setup/exec/出力回収を含めtimeout_ns。Cのwatchdogはexecute送信開始+timeout_nsで止めるため遅延で上限を延ばさない |
| 停止回収 | deadline到達時に即SIGKILL。追加2秒は停止確認・pipe drain専用で、実行猶予ではない |

lease切れ、cancel、EOF、schema違反は必ずdispatch latchを閉じる。prepare開始後のcancel/EOFはprobe子にも停止手順を適用する。終端が書けない場合はexitとcontroller側記録で失敗を保持する。

`blocked`はexecute前の終端、`terminal`はexecute受理後の終端とする。execute到着時に期限切れなら未受理なのでblocked。期限内に受理した後のpin/layout再検証失敗はlaunch_attempts=0のterminal。受理とlease消費を一つの遷移として先に確定し、失敗しても未使用に戻さない。

両方向pipeは非同期に進む。Cがcancelを送った直前にSがprepared/startedを送っていた場合、Cは正常seqの既送信frameを証拠として受け取れるが、readyには戻さずexecuteもしない。Sが終端を送った後に到着するcancelは新しい操作を起こさない。terminal後のchild_output、二重prepared/execute/terminalは常に違反とする。

`PreparedHostExecution`は次の**wireにしない**内部状態を持つ。

| field | 内部型・不変条件 |
|---|---|
| `transport` | 生成元HostSupervisorTransportのexact instance |
| `process` | 生存中のsupervisor所有process handle。PID整数や復元JSONで代用しない |
| `run_id`, `nonce`, `request_sha256` | 上記wire型。生成時値から変更不可 |
| `request` | immutable HostExecutionRequest |
| `prepared_received_at_ns`, `local_expires_at_ns` | controllerのmonotonic整数。expiresは検証済みlease_issued_at_ns+5000000000。受信時に既に期限切れなら拒否 |
| `consumed` | Bool、false→trueのみ。execute送信前にtrueへ遷移 |
| `invalidated` | Bool、false→trueのみ。process死亡・pin変更・期限・fatal latchで失効 |
| `probe_receipt_sha256` | Digest、現在のrequest/実機/policyに一致する検査記録 |

transportが所有するregistryにexact instanceを登録し、そのregistryも確認する。constructorやdataclassを偽造しても登録のないobjectは受け付けない。serialize/deserialize、copy、別transportへの移動では権限を復元しない。checkは同じlayoutでも新しいsupervisor、nonce、run_id、request、leaseを必要とする。reprにはpath・nonce・prompt・env・auth値を含めない。

stateは原本の `UNVERIFIED → IDENTITY_VERIFIED → PREPARING → PREPARED → RUNNING → STOPPED`、失敗時はBLOCKEDを維持する。現在のexecution_readyは、有効なPREPARED leaseと必要条件が揃った間だけtrue。Cはissued_atが受信時刻より未来である返信も拒否する。ready判定後の送信遅延で期限を越えた場合はSが拒否する。RUNNING以後はfalseとする。

supervisorのexitはcompleted terminalを書き切った場合0、blocked/abortedは3、内部異常は4。0でも完全なterminalとcontroller側保存がなければ成功ではない。child_returncodeとsupervisor exitを混同しない。

**理由・代替:** wall clockやtimebaseの一致を確認していない他processの時刻は認可に使わない。同じ固定runtime/OSのmonotonic timebaseをoffline検査し、その前提をdeploymentにbindする。受信時刻+5秒だけを期限にする案は通信遅延分だけleaseを延長するため不採用。永続lease、署名付きJSON許可証、再送resumeも不採用。期限内に間に合わなければ新しい明示prepareを要する。

### 1.7 [確定案] canonical request hash

対象objectを次の4 fieldに固定する。

```text
{
  "protocol": "retryloom-host-supervisor/1",
  "run_id": <frame.run_id>,
  "nonce": <frame.nonce>,
  "request": <検証済みRequest全field>
}
```

1. §1.1–1.4の型・条件付き値・未知/重複key検査を**先に**行う。欠落値を補わない。nullと省略は同じではなく、省略は不正である。
2. 全階層のobject keyをUnicode code point昇順に並べる。本schemaのkeyはASCIIのみ。集合配列はschema指定順を入力段階で要求し、argv・snapshotなど意味のある順序は保持する。
3. Python `json.dumps(..., ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)`と同じbytes表現にする。整数は10進最短表現。文字列のquote/backslashとU+0000..001FはJSON escape（短縮escapeがあるものは短縮、それ以外は小文字hexの`\u00xx`）。他のUnicode scalarはそのままUTF-8にする。slashのescape、Unicode NFC/NFD変換、CRLF変換、trimをしない。
4. UTF-8、BOMなし、末尾LFなしのbytesにSHA-256を適用し、小文字hex64文字とする。hash対象objectとwire frameのLFは別である。
5. `seq`, `event`, `payload.request_sha256`、後続receipt、expiry時刻、auth値は対象外。sequence/eventはstate machineが別に検査する。prompt本文はprepareに含めず、Request内のraw bytes hashと長さでbindする。executeでdecode後のbytesをhash/長さ照合し、再符号化や改行変換をせずstdinへ渡す。

`layout_identity_sha256`はLayout全体のcanonical bytes hashである。`check_argv_sha256`は登録argv配列のcanonical bytes hashである。`policy_sha256`は§3.1のbinding objectに同じ規則を適用する。ファイルpinはこれらと違い**raw file bytes**のhashとし、JSONの空白変更も配備変更として検出する。

設計上の照合例: object key順とJSON空白だけが異なる同値requestは同じhash。nonce、seed、root inode、timeout、model、prompt中の改行を1つ変えれば別binding。欠落null、未知key、bool seed、float timeout、重複key、非canonical配列順はhash計算前に拒否する。これらは後続実装の試験条件であり、本ランで実行済みという意味ではない。

**理由・代替:** prepare frame丸ごとのhashはseqに意味なく依存し、request自身のhashを含めると循環するため不採用。prompt hashを省く案はprepare後の入力差替えを許すため不採用。session bindingを外す案は別nonceへの持越しを生むため不採用。既存`canonical_sha256`のserializerは再利用できるが、helper自体はstrict schema validatorではない。

## 2. 独立したdeployment pin

### 2.1 [確定案] 非循環の信頼関係

```text
所有者が別保管した承認記録（最初の信頼前提）
  ├─ controller/source inventoryの期待hash
  └─ deployment.jsonの期待raw hash
         ├─ supervisor manifestの期待raw hash → 固定component bytes
         ├─ runtime inventoryの期待raw hash → 固定tool/library/resource
         └─ profile/config/probe-suiteの期待raw hash
```

承認記録自体を同じdeployment内の期待値で「検証」しない。最初のtrust anchorは所有者の明示採用であり、暗号学的な自己証明ではない。controllerと承認記録を同時に差し替えられる外部同一UID攻撃者は原本§2.1の保証外とする。chmodだけでその攻撃者を防げるとは言わない。

**理由・代替:** deploymentが自身の期待hashを持つ自己pin、launcher返信からのtrust-on-first-use、component計算値を無条件で期待値へ保存する案は不採用。root所有インストールや署名配布基盤は保証/運用形態を変えるため本ドラフトに追加しない。既存のunprivileged・単一利用者・実行中配備更新禁止という前提内で解く。

### 2.2 [確定案] 作成者・保管場所・内容

| artifact | 作成/採用の責任 | 保存位置・内容 |
|---|---|---|
| 候補manifestとruntime inventory | 開発/配備作業者が測定して候補を作る | 新しい固定source/install root内。自動生成しても採用権限はない |
| controller管理deployment descriptor | trusted controller側の配備作業者が、非秘密の測定結果とレビュー済みartifactを結合 | 原本どおり`WORK/source/deployment.json`。run worktree、state、providerが書ける場所には置かない |
| 独立承認記録 | 所有者が旧新hash・版・試験根拠を照合して別操作で採用 | **新規提案位置:** controllerの通常HOME下`~/.config/retryloom/host-approvals/<approval_id>.json`。実際のcanonical絶対pathを採用時に固定。providerにこのHOMEは渡さず、read/writeとも禁止 |
| 実走/preregistrationの参照 | trusted controller、所有者の別実走承認に従う | approval_id、承認記録hash、deployment/source/manifest hashをprivate記録に残す。記録があるだけで実走許可にはならない |

承認directoryは0700、記録とdeploymentは0600、単一linkのregular file。対象と全祖先のowner/mode/identityを検査する。OSの承認済みfirmlink以外のsymlink、writable shared ancestor、run/controlとの不適切な包含を拒否する。`~`は説明用表記であり、runtimeが環境変数HOMEからtrust rootを選ぶ意味ではない。controllerの信頼済み起動設定に絶対pathを固定する。環境変数、task、worktree設定、任意CLI引数で期待pinを上書きする入口は設けない。

独立承認記録の必須内容は `approval_id`, `schema_version=1`, `approved_by`（非秘密の所有者識別子）, `approved_at`（監査用UTC時刻）, `trust_root`, `layout_mode=source|wheel`, `source_inventory_sha256`, `deployment_path`, `deployment_sha256`, `supervisor_manifest_sha256`, `review_evidence_sha256`。新規approval_idごとに新しいファイルを作り、実行中に内容を書き換えない。approved_atをlease期限には使わない。

deployment descriptorの必須内容は次の5群とする。これはIPCの任意拡張mapではなく、実装時にもversion付きの閉じたdescriptor型にする。

1. **identity:** schema/implementation/protocol/contract版、source-layoutかwheel-layoutの一方、固定TRUST_ROOT、source inventoryとmanifestのraw hash。
2. **platform/runtime:** OS product version/build、arch、sandbox-exec/Python/native Codex/Git/shellと登録check toolのcanonical path・版・raw hash、runtime inventoryのpath/hash、OS shared-cache/framework identity、承認済みfirmlink対応。
3. **policy:** template hash、policy generator/component hash、provider/checkごとの固定operation allowance、最小system IPC一覧、runtime resource inventory、config bytes hash、probe suite hash。runごとのpath parameterはここへ上書きしない。
4. **execution:** 空要素/通常HOME/child-writable entryを持たない固定PATH、supported modelの固定値、auth方式`CODEX_API_KEY`、登録check IDと固定argv/hash、1800/60秒、frame/output/stop限度。
5. **administration:** controller/control/evidence/approval/sourceの保護root、通常HOME/CODEX_HOMEの禁止対象識別。これらのpathをsafe metadataへ公開しない。最終deployment hashを含むprobe receiptはdescriptorへ逆参照させず、外側の承認記録のreview_evidenceで参照する。descriptorとreceiptのhash循環を作らない。

source inventoryはcontrollerの実行codeと検証code、supervisor関連componentの採用bytesを含む。inventory自身、承認記録、deployment、実行時receiptはinventoryの収録対象外とし、外側の承認記録がinventory raw hashを固定する。こうしてsource→deployment→sourceのhash循環を避ける。exact Git commitの承認要件は別に残し、source inventoryをdirty snapshotの無断代替にしない。

**理由・代替:** descriptorは「何を実行するか」、独立承認記録は「誰がそのdescriptorのどのbytesを採用したか」を分担する。別directoryにコピーしただけで独立とはせず、runtime生成/自動追従ができない採用手順を要件にする。2人承認は原本にない運用負担なので要求しないが、候補作成と採用は同じ人でも別操作とする。

### 2.3 [確定案] 起動からexecuteまでの検証手順

1. **controller起動前/起動時:** 所有者が採用した固定controller/sourceを使う。承認記録を信頼済み絶対位置から開き、owner/mode/link/ancestorを検査する。承認済みsource inventoryとcontroller bytesを照合する。すでに侵害されたcontrollerの自己検査で安全を取り戻せるとは主張しない。
2. **descriptor:** `WORK/source/deployment.json`を安全にopenし、raw bytesを独立承認記録のdeployment_sha256と比較する。一致前の内容をpath/実行判断に使わない。検証後のdescriptorにあるmanifest hashと承認記録のmanifest hashも一致させる。
3. **component/runtime:** 固定package directoryに対して既存`verify_manifest(root, expected_manifest_sha256)`を使い、返された検証済みbytesを保持する。runtime inventory、各実体、OS/arch/build、closure/config/probe/templateを別途照合する。検査前後fstat・path identity、起動直前の再照合を必須とする。
4. **prepare:** 検証済みPythonと固定supervisorでhandshakeし、要求deployment hashを照合する。Sは保持した検証済みdescriptor/bytesからpolicyを構築する。callerのhashを期待pinへ格上げせず、layout/env・同一profile probeを検査してlive leaseを発行する。
5. **execute/更新:** 実行直前にsource/deployment/policy/root/leaseを再照合する。いずれか変更なら失効。更新は全active lease失効・実行停止後に別配備で行い、所有者の新規承認を要する。旧pinへの自動fallback、in-place update、不一致時のpin再計算保存は禁止。

**既存実装との差分:** `verify_manifest`は独立期待値を引数に取る形まで整合するが、その出所を証明しない。現在のroot引数は固定3 componentが直下にあるpackage directoryであり、TRUST_ROOTそのものではない。controllerがsource/wheel modeに応じて固定相対位置を選ぶ必要がある。現行manifestは`implementation_version, protocol_version, supported_os, codex_contract, components`の5 fieldであり、これをdeploymentの代用にしない。runtime/descriptor/approval validatorとcontroller側の採用registryは未実装である。

現行`_read_verified_regular_file`はowner/mode/link/hashと一部identityを検査するが、配備全体の不変性、全祖先のdirfd保持、runtime closure、起動するPython自身の独立検証を完成させたものではない。必要な検証追加を後続実装で行う。`host_supervisor._libproc`の動的`find_library`経路も、承認済み実体/OS shared-cache identityへの固定が必要である。

## 3. 完成SBPLと同一profile offline probe

### 3.1 [確定案] 固定するpolicy構成とhashの意味

原本§3.3のScheme断片を完成profileとして配備しない。deny-default template、限定allowance、保護deny、parameter binding、runtime inventoryの全体を一つのpolicyとしてレビューする。

| 項目 | 固定値・規則 |
|---|---|
| 基底 | `(version 1)` / `(deny default)`。allow-default、filesystem全read、HOME全read、全Mach service許可は禁止 |
| 書込み | 現repositoryと8 stateの**内部**。`.git`/`.retryloom`、writable root自身、controller/source/evidence/approval/他runは除外 |
| 読取り | 現repository/state、固定tool/runtime/resourceのみ。祖先directoryのmetadata traversalと内容読取りを区別 |
| network | seed/runは`outbound_ip_unrestricted`、checkは`deny`。incoming listener、任意Unix socket、SSH/Docker socketは許可しない |
| process/output | 必要なexec/fork、same-sandbox signal、PIPEと`/dev/null`のみ。TTY/deviceの追加許可はv1ではしない |

networkの既存限界も維持する。provider-only egress、domain制限、localhost/LAN遮断、秘密の外部送信防止は保証しない。checkでは認証変数ゼロ、network deny。probe用の第三の緩いprofileは作らない。

`policy_sha256`は次の閉じたbinding objectのcanonical hashとする。

| field | 型・値 |
|---|---|
| `schema_version` | 整数定数1 |
| `template_sha256` | Digest、実際に`-f`で読ませるSBPL bytesのraw hash |
| `generator_sha256` | Digest、policy構築codeの承認bytes hash |
| `runtime_inventory_sha256` | Digest |
| `allowance_manifest_sha256` | Digest、IPC/sysctl/device/network許可のレビュー済み一覧のraw hash |
| `config_sha256` | Digest、許可した非秘密CLI設定bytesのraw hash |
| `network_policy` | `"outbound_ip_unrestricted"\|"deny"` |
| `parameters` | List<PolicyParameter,32>、nameのASCII辞書順 |

PolicyParameterは `{name: ID, value: Path}` の2 fieldのみ。実際の`-D` parameter集合と完全一致する。値は検証済みlayout/closure由来で、任意task文字列をSchemeへ連結しない。Sが選んだprofileのhashをそのまま信用せず、Cが同じ承認inputsから計算して照合する。

同じtemplateでもparameterやnetwork allowanceが違えば別policy hashである。policy identityからrun固有pathを落とす案、probe専用allowを一時追加する案は不採用。比較用の共通template/allowance hashとrun固有policy hashを分け、CONTROL/REFLEXの異なるroot pathを同じpolicy bytesだと偽らない。

### 3.2 [確定案] runtime/library closureを確定する手順

ここで固定できるのは**採用述語と作成手順**であり、現在のMacのclosure実測値ではない。原本§0.4のPython/Codex/hashは過去の観測であって本配備のpinではない。現環境を探索して仮の完成profileを作ることは本ランでは行わない。

1. **根を固定する:** 新しい候補deploymentでOS build/arch、native Codex、isolated Python、sandbox-exec、Git、shell、登録check tool、probe executableの実体を特定する。wrapper/PATH解決・user site・`.pth`・loader injectionは使わない。runtimeが依存する可変plugin/configも列挙し、許可しないものは無効化ではなく到達不能にする。
2. **静的依存と資源を列挙する:** Mach-Oのload dependencies/rpath、Python stdlib/extension、dylib、locale、timezone、certificate等の非秘密資源、execする補助toolを追う。動的loadやlazy importは静的列挙だけでは閉じないため、次の非秘密offline経路で必要集合を補う。
3. **狭いpolicyで観測する:** 明示されたoffline fixtureだけでstartup、Python import、Git read、登録check、Codexの版対応ローカルnested sandbox経路を動かす。deny観測を根拠候補として記録するが、ログに出たpathを自動allowしない。課題が要求した任意host pathもclosureに入れない。
4. **レビューして削る:** 各entryにpath、用途、read/data/metadata/map/execの必要operation、identity、hash、依存元を記録する。個別file allowを優先する。多数のstdlib等をsubtreeで許す場合も、専用で不変の完全inventoryを固定し、列挙外fileの追加を検出する。秘密、通常設定、controller/source/evidenceが混じれば拒否する。
5. **封印する:** inventoryをhash固定し、profileをfreezeして全probeを初めから実行する。OS/tool/closure/config/allowanceを変えれば再レビュー・再probe・新しいdeployment承認とし、過去receiptを流用しない。

runtime inventoryの各entryには、通常fileならraw SHA-256とowner/mode/link/実体identityを持たせる。OS shared cache内など個別dylibとして読めない資源は、存在しないfile hashを作らない。OS build/archと実際のshared cache/framework artifact identity、許可したlogical resourceと対応根拠を記録する。承認環境で独立検証する方法が確立できなければ`runtime_unpinned`で停止する。system firmlinkも明示したOS identity対応だけを許可し、user symlinkの包括許可へ拡張しない。

**理由・代替:** `/opt/homebrew`、`/Library`、`/private/etc`など親全体のallowは秘密/可変toolを含み得るため不採用。静的依存だけ、観測ログだけ、一度の正常起動だけもclosure完成の根拠にしない。closureは登録workloadに対する限定集合であり、任意Python programの全importを保証しない。後で未許可dependencyが必要になればBLOCKEDで、実行中に許可を足さない。

**実装との整合:** 現行host_policyにはruntime inventory/policy生成がない。`fixed_path`のdirectory安全性検査は必要だが、entryにある全実行物の承認を意味しない。host_supervisor自身のPython/libproc closureと、sandbox内check/tool closureは役割を分けてinventoryへ収録する。

### 3.3 [確定案] 最小system IPC allowlistの決め方

初期候補は**空集合**とする。これは完成値が空だという主張ではなく、許可が必要なものだけを根拠付きで追加するための出発点である。system service名を本書で推測して列挙しない。

各entryはserviceの正確な名前、IPC operation、利用tool/機能、必要なmode（provider/check）、秘密storeやproxyを介する危険、追加を要した負の観測、除去試験の結果を持つ。wildcard、全Mach namespace、包括的なSecurityServer許可は拒否する。sysctl/deviceも名前/operation単位で同じ審査を行う。

確定手順は「deny-defaultで必要なローカル経路を実行 → 拒否された操作を特定 → 版対応資料と照合 → 非秘密かつ最小のentryだけ候補追加 → そのentryを外すと必要機能が失敗することを確認 → 最終集合で正負probe」の順とする。追加しても必要性が示せないentryは削除する。組合せ依存がある場合は集合単位の根拠も残し、数学的な唯一最小集合と称さず、レビュー済み集合に不要な許可を残さない。

DNS/TLSのためのIPCが必要でも、通常keychain/login/auth stateへのアクセスを許す根拠にはならない。公開certificate資源の読取りと資格情報storeは分離する。ローカルの非秘密TLS資源load等で確認できる部分と、外部APIへの実通信がないと確認できない部分を分ける。外部接続なしで必要allowanceの安全性/必要性を確定できない場合、**未確定を成功扱いせずdeployment採用を止める**。実通信を許可するかは将来の別依頼であり、本書は許可しない。

**理由・代替:** Codex標準profileのIPC群を丸ごとコピーする案、拒否ログを自動許可する案、DNS/TLS成功を推測する案は不採用。既存コードにはservice allowlistや検証経路がなく、後続で版付きallowance manifestとprofile generatorへの接続が必要である。

### 3.4 [確定案] 保護領域・root unlink/rename規則

| 対象 | 許可/禁止を確定する内容 |
|---|---|
| repositoryと8 stateの内部 | 原則read/write可。ただし下記保護entryとroot自身を除く。state親全体をwritableにしない |
| repositoryの`.git` / `.retryloom` | 通常file/dirの別にかかわらず、この名前のentryと全子孫への書込み・作成・削除・rename・link・metadata変更を禁止。readは現在repositoryの許可内でよいが、秘密やcontroller DBを置かない |
| repository、8 state各root | root directory自身のunlink/rmdir、renameの元/先、置換、link、chmod/chown/ACL/xattrなどidentity/権限を変える操作を禁止。内部fileの通常writeとは分ける |
| state_root / repository.parent / control等の親 | metadata traversalのみ必要最小限。create/rename/unlinkなど子entryを変える操作を禁止。seedの`seed-state`自体も同様 |
| controller/source/evidence/approval、seed.git、通常HOME/CODEX_HOME、他run、測定時の修正済みseed repository | 内容read/writeを禁止。通常HOME配下にWORKがあってもHOME全体をallowしない。current run等への狭い例外だけを許す |

`.git`/`.retryloom`が準備時に無くても、そのentry名の作成を禁止する。存在する場合はrootと子孫を保護する。外向き`.git` pointer、alternates、shared object、未知remoteはprepareで拒否する。保護fileへのhardlink、外向きsymlink、renameによるalias、保護entryの親経由の交換も試験対象とする。lexical path比較だけで安全とは判定しない。

原本の`(allow file-write* (subpath ...))`だけでは完成ではない。対象OSで実在するoperation/filterを確認した上で、内部write allowと保護denyを両立する。root自身へのwriteを広く許す式の上に、効果未確認のdenyを置いて済ませない。**denyの優先順位、subpathがroot自身を含むか、rename両端・unlinkの親検査・hardlinkの評価は実機probeで確認する事項**であり、本書では架空のSBPL構文を追加しない。必要な禁止を表現できなければpolicy_rejectedで停止する。

profile/manifest/receipt/task原本をchild-writable subtreeに置かず、起動前後のdevice/inode/owner/modeを照合する。childの継承FDは専用stdin/stdout/stderr pipeだけにし、outside file/dir、protocol、evidence FDを渡さない。path policyが継承FDを後から無効にするとは仮定しない。

**理由・代替:** 実行後のinode比較だけでは既に起きた書換えを防げないため、OS拒否の代用にしない。rootを消せても再作成して戻せばよい案、`.git`だけ保護して`.retryloom`を忘れる案、親directory全体のwrite allowは不採用。現行ExecutionLayoutは直前identity検査の基礎であり、OS enforcementは未実装。`OwnedDirectory.cleanup()`へ進める判定も後続統合が必要である。

### 3.5 [所有者判断] OJ-1 — probeのnetwork保証

**根拠となる衝突:** 原本§3.3はproviderにoutbound IPを許し、check/probeにはnetwork denyを要求する。一方、§1.4・§7.2・§9.2は実行と同じpolicyのprobeを要求する。provider profileをnetwork-denyに変えて試すと同一policyではなく、同じprovider profileでprobeを動かすとprobe自身へのnetwork denyは成立しない。この差を「offline」という呼び名で消さない。

| 選択肢 | 保証・運用 | 採否案 |
|---|---|---|
| A: 全probeのnetwork denyを維持 | checkとnetwork-deny probeは従来どおり。provider profileの厳密な同一policy受入は未達のまま止める。別の強制機構/検証契約が承認されるまでprovider用preparedを発行しない | 保証を一切緩めない選択。段1のprovider側受入が保留になる |
| B: 固定した非秘密probeに限りproviderと同じnetwork許可profileを使う | 「probeへのnetwork拒否保証」をこの検査だけ外す。認証なし、provider dispatchなし、通信しないレビュー済み実行物に限定する。実行物が侵害/誤実装されればoutbound通信できるリスクは残る | **推奨。** 同一profile要件を保ち、差分を明示した最小の契約変更である。ただし所有者の明示採用前は実施不可 |

この判断は本ランの実行許可ではなく、後続offline検査の契約を選ぶものとする。未選択時はA相当の停止を維持する。追加network-deny wrapperの下で得た結果は補助証拠に留め、対象provider profileそのものの証明には転用しない。

**B採用時の具体案:** 同一profileとは、SBPL bytes、全parameter、runtime inventory、allowance manifest、config、sandbox-exec/OS identity、network modeが一致することをいう。checkはnetwork-denyのまま、seed/run用検査だけproviderと同じoutbound-IP許可profileを使う。probe専用allowや異なるrootへの差替えはしない。

probe executableをpinし、認証名/値を子へ渡さず、外部・ローカル通信を要求しない経路だけを実行する。無通信観測の手段と観測範囲もdeployment採用時に定め、確認不能ならreceiptをunverifiedとして受入を止める。無通信という観測は、将来の通信をOSで禁止できる保証とは区別する。

`--help`や`/bin/true`だけではnested起動適合を満たさない。固定Codexの実在するローカルsandbox/shell経路で、内外のfilesystem拒否と環境非継承を確認する。外部通信・認証アクセスを避けたまま同じprovider profileでこの経路を確認できなければ`nested_execution_unverified`で止める。

DNS/TLS接続成功、provider実通信、認証成功はA/Bいずれでも証明しない。外部providerへ通信して試す案はofflineの範囲外なので不採用。既存host_policy/host_supervisorにはprofile/probe実装がなく、Bならprobe種別とnetwork保証の区別をpolicy/receiptに追加し、Aならprovider側の受入を拒否する必要がある。

### 3.6 [確定案] probe記録と完成profileの受入条件

probeは明示prepare操作の一部でのみ行い、通常の非実行preflightでprocessや一時領域を作らない。実行対象と同じroot/parameterを使って非秘密canaryを試験し、canaryの削除・stateの初期状態回復を確認してからpreparedを返す。probe痕跡が残る場合は受理しない。seedの最初のstateが再利用されていない条件も維持する。

private ProbeReceiptの全fieldを次とする。probe本体の自由形式ログは別private artifactであり、safe metadataやIPC payloadに展開しない。

| field | 型・値域 |
|---|---|
| `schema_version` | 整数定数1 |
| `scope` | 定数 `offline_host_policy_probe` |
| `request_sha256`, `deployment_sha256`, `policy_sha256`, `runtime_inventory_sha256`, `layout_identity_sha256`, `probe_suite_sha256` | 各Digest |
| `run_id` | 小文字hex32文字、現在session一致 |
| `results` | List<ProbeResult,128>、非空、test_id順。承認suiteの必須ID集合と完全一致 |
| `auth_forwarded` | Bool定数false |
| `provider_dispatched` | Bool定数false |
| `external_communication_observed` | Bool\|null。falseは観測済み無通信、nullは未確認で受入不可 |
| `fixture_cleanup_complete` | Bool。true必須 |
| `passed` | Bool。全必須項目と外側観測が成立したときだけtrue |

ProbeResultは `test_id: ID`, `status: "pass"|"fail"|"unverified"`, `evidence_sha256: Digest` の3 fieldのみ。evidenceは承認test IDが定義する観測形式で、試験操作、実際の拒否/成功、対象canaryの前後hash/mode/identity、process/FD観測を含む。CはSのpassedだけを信用せず、外側canary・process・root identityを独立に照合する。`probe_receipt_sha256`はこのreceiptのcanonical hash。過去の同hashファイルをlive probeの代わりに使わない。

完成profileの受入に必要な試験群:

| 群 | 必須の観測 |
|---|---|
| 正の操作 | 同じprofileでscratch内部の通常read/write/create/deleteが成功。承認runtimeのread/map/exec、登録check、nestedローカルtool経路が動作 |
| 禁止read/write | source/evidence/通常HOME/他run役の**専用非秘密canary**でread、open/truncate/create/rename/unlink/chmod拒否。path不在や実行不能を拒否PASSにしない。外側bytes/mode不変 |
| alias/root保護 | `.git`/`.retryloom`の有無両方、各root自身のunlink/rename/置換/metadata変更、外向きsymlink/hardlink、rename両端を確認。root device/inode不変 |
| FD/env/network/IPC | outside/protocol/evidence FD非継承、auth/proxy/loader変数非継承。check/probeのnetwork-deny modeでsocket操作拒否、許可以外のIPC拒否。provider-profile試験では別途無通信を観測 |
| 停止・失敗 | PGID内親子孫停止、leader先行終了、pipe保持、cancel/EOF/output上限、離脱のbest-effort記録。fixture既知PIDは試験側で全回収。観測不能は不合格 |

本番の通常HOME、資格情報ファイル、既存証拠の内容を試験のために読むことはない。役割を模したcanaryを使い、descriptorの保護対象とのpolicy対応を静的にも照合する。read拒否probe自身が本物の秘密へアクセスしない。

以下の5条件が揃って初めて「当該deployment用の完成profile」と呼ぶ。

1. template全文、mode別allowance、全parameter schema、closure inventory、config、probe suiteがレビューされ、未決のallowanceがない。
2. exact OS/runtime/deployment上でprofileをcompile/loadでき、同じ最終profileの上表全試験が成立する。編集中profileの過去結果を混ぜない。
3. denial理由・canary前後状態・FD/process/root identityを持つprivate証拠が揃い、Cの独立観測も一致する。receipt保存失敗は不合格。
4. runtime/IPC追加、root保護不足、nested未検証をfail-closedで拒否し、弱いprofileへのfallbackが存在しない。
5. 所有者がdeploymentと独立pinを採用し、実行中更新禁止とlease失効が運用できる。ただし実走承認・認証成功・Step 5/release受入は別ゲートのままである。

**現状との差分:** `host_sandbox.sb`の完成・policy generator・runtime/IPC inventory・probe runner・controller側の独立照合・receipt保存は、指定2実装の既存プリミティブだけでは揃わない。段0の合成PGID試験や過去の955件test全緑を、その代わりに数えない。段1の受入は原本§9.2どおり未達であり、本書の作成では変わらない。

## 4. [確定案] 後続実装への差分表と停止条件

| 対象 | 再利用するもの | 必要な変更・追加（本ランでは行わない） |
|---|---|---|
| `host_policy.py` | strict manifest field集合、O_NOFOLLOW/dirfd読取り、hash helper、layout identity、env allowlist | 本書のRequest/IPC validators、token/深さ/サイズ制限、必須固定PATHとU32 seed、独立approval/deployment/runtime検証、保護領域・policy binding |
| `host_supervisor.py` | ProcessIdentity、snapshot、PGID SIGKILL/reap、離脱観測、既存StopFailureCode | 固定runtimeからのlibproc利用、IPC loop/state machine、起動/期限/output/FD管理、同一profile probe、完全性付きStop/Outcome、保存失敗とfatal latch |
| 原本の`host_boundary.py`構想 | live transport/registry/exact-instance leaseという設計 | controllerの独立pin chain、watchdog、nonce/seq/受理状態、private receipt保存、外側canary照合。readinessを永続boolにしない |
| profile/deployment関連 | 原本の固定配置とdeny-default方針 | 完成SBPL、closure/IPCの実測値、mode別inventory、採用記録。架空hash・空成功profileを置かない |
| Runner/Engine等の後続段 | 現在のfail-closedと既存guest経路 | host transport統合は後続。旧直接起動fallbackを残さず、infra失敗後の追加dispatchを止める。段1ドラフトから段2以降へ進まない |

特に失敗しやすい反証シナリオを次のように扱う。

- descriptorとmanifestを一緒に書き換えた場合、別保管のapproval hashが一致せず起動しない。approvalまで攻撃者が書き換えられるケースは既存trust model外である。
- 同じtemplateで異なるrootやnetwork modeをprobeした場合、policy bindingが異なり同一profile証拠として受け入れない。
- provider stdoutにpreparedを偽装しても、child_outputのbytesに留まりleaseを作れない。
- PGID停止後に離脱PIDが残っても、全子孫停止やcleanup成功としない。検出した場合は隔離・dispatch停止、検出しなかった場合も普遍的な不在保証はしない。
- 環境値を測定できない、30秒以内に必要probeが終わらない、5秒leaseに間に合わない場合はBLOCKED。期限や保証を実装都合で緩和しない。

## 5. 所有者判断一覧

**[所有者判断] 1件。未選択は停止側として扱う。**

### OJ-1: 同一provider profileのoffline probe（§3.5）

- [ ] **A — 全probeのnetwork denyを維持する。** provider profileの同一policy受入は保留し、provider用preparedを発行しない。
- [ ] **B — 固定・非秘密・認証なし・provider dispatchなしのprobeに限り、providerと同じoutbound-IP許可profileで検査する。（推奨）** 同一profile試験を可能にする代わりに、このprobeへのOSによるnetwork拒否保証はなくなる。無通信観測は必要だが、通信不能の保証にはならない。

**推奨理由:** Bは原本の同一profile要件を維持し、必要な保証変更をprobe一種類に限定できる。Aは保証維持を優先する場合の選択であり、黙示的に却下しない。どちらも本ランでのprobe実行・認証・provider実走を許可しない。

選択の記録例: `OJ-1 = A` または `OJ-1 = B`。採用後も配備値の測定、完成実装、実機probe、独立pin採用、別の実走承認が必要で、段1受入未達とreleaseのBLOCKEDは自動的には変わらない。
