# Retryloom 段2 impl12 報告

日付: 2026-12-08  
開始HEAD: `81ba9bc80feb6de78e5c0d419fba70a239881726`  
impl11報告 SHA-256: `c0327d1e491d4bb8906a72227c98cf907a504a46fe98148159fd706a18b06c64` — 指定値と一致  
追補6 SHA-256: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286` — 指定値と一致  
impl12 code phase commits: `6054e358d55a7f6d9377f456064b3b17d227c1e9`, `d92dcb5caeaca37d9a4fa082f29ec7d8ab59c1ce`, `a5bcf5b16d3464d285202a59eb2f1755014cf452`, `71651ad8885a51a5925583fda24d44ef5a7c2901`

## 結論

**impl12は部分実装であり、コード受入・mode qualification・deployment採用はBLOCKED。** 3種類のsnapshot leaf evidence validator、C snapshot auxiliary interface未実装時のlower-level guard、qualification recipe preflightでのv2 evidence contract unavailable guardを追加した。recipe理由の既存失敗優先順位を維持し、v2 producer/semantic closureが無い場合はprobe root・aggregate S起動前に`contract_unsupported`で拒否する。lower-level guard単独の入口はaggregate S起動後である。reference registry/preflightへの完全統合と§9.1の後続実装は未達であり、全機能完成とは扱わない。`ready=false`、production gate閉鎖を維持した。

## 実装・commit範囲

`host_probe.py`に`DirectoryEntriesEvidence v1`、`SnapshotContentEvidence v1`、`StopSnapshotEvidence v1`の厳格validatorを追加した。directory名のcanonical base64・昇順・重複・禁止名、metadata digest/target/position/kind、非秘密fixture原本と最大256-byteのexact content、BlobRefを照合する。StopではmembersのPID昇順/一意性、receipt分類PIDの相互非重複・membersへの包含、record/receipt PGID、`Hobj([members])`を照合する。escaped memberはreceipt PGIDと異なるPGIDでも受け入れる。native metadataでは追補6が許可するsupervisor/cleanupの組合せを受け入れ、position validationは維持した。通常Stop snapshotはsupervisor actor、予約`observer-control`はcontroller actorに限定する。

`tests/test_host_probe.py`に正常・不正version/bool・予約ID・directory名・metadata/content不一致・Stop actor・escaped member・分類subset・snapshot hash tamperの合成validator試験を追加した。hash tamper試験では分類PIDをtampered PIDへ合わせ、subset guardを通したうえでhash不一致を確認する。合成fixtureはvalidatorの反例試験だけであり、native qualificationや実物positive controlの証拠ではない。

commit `6054e358d55a7f6d9377f456064b3b17d227c1e9`は`host_probe.py`と`tests/test_host_probe.py`だけ、commit `d92dcb5caeaca37d9a4fa082f29ec7d8ab59c1ce`は`host_boundary.py`と`tests/test_host_boundary.py`だけを含む。後者のinvocation guardはfixture setup/P spawn前に拒否するが、呼出元ではaggregate Sが既に起動済みである。現行catalogは既存catalog preflightでaggregate起動前に拒否される。commit `a5bcf5b16d3464d285202a59eb2f1755014cf452`は`host_probe.py`と`tests/test_host_probe.py`のStop receipt membership/hash修正だけを含む。commit `71651ad8885a51a5925583fda24d44ef5a7c2901`は`host_qualification.py`と`tests/test_host_qualification.py`だけを含み、v2 evidence contract unavailableをrecipe preflightで拒否する。`host_supervisor.py`、`tests/test_host_supervisor_ipc.py`、未追跡`tests/test_host_operation_issuance.py`はcommitに含めず編集していない。開始時からのsupervisor WIPとIPC test WIPは対象テスト計画に残した。issuance testは未追跡のまま保全した。後者2つのsha256はそれぞれ`1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`、`199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`。`host_supervisor.py`の検証時sha256は`edc8041d542e8f171a8adf6ac401f30e140c0592d3a5623e6083c6166f9b2b6e`。追補4〜6、その他の未追跡・`.bak`/`.orig`等は変更・削除・移動・commit収録していない。

## 未実装・fail-closed境界

§9.1 phase 1も未完了である。leaf validatorは独立関数であり、全schema/type別reference registry、snapshot auxiliary producer/validatorによる完全な参照閉包、recipe preflightとの全catalog接続はない。phase 2ではC leaf producer未実装を理由にqualification invocationをfixture setup/P spawn前に`contract_unsupported`で拒否するguardを追加した。このguard呼出元はaggregate S起動後だが、qualification recipe preflightにもv2 evidence contract unavailable時の拒否を追加し、probe root・aggregate起動前に拒否する。後続の必須作業も未実装である。

- C/S native/process/raw/socket/cleanup producersと全spawn audit、S-invocation v2 / S-cleanup v2 / C QualificationInvocationRecord v2、raw input保存とshared stop/drain budget。
- fixed helper literal・固定argv・3 trial、group_v1残差分と`group_ready_sha256` closure。
- Invocation→Detail→aggregate順序、独立export verifier、成功Completion/receipt公開guard。
- writerの非採用経路、固定source/wheel entryの実起動、全入口・全差分review。

`QualificationOutcome.passed`はfalseのまま。未定義recipeが残るため成功receipt/Completionは発行していない。`./.venv/bin/retryloom --help`は実起動したが、これはinstalled CLIのhelp表示のみで、wheel entryやqualification runnerの実証ではない。source/wheelの包装検証は未完了。

追補6 §10のU1〜U7は未解決のまま維持した。

- U1 alias全recipe、U2 runtime全recipe、U3 IPC全recipeは、閉じたexpected・raw証拠・cleanup契約が不足。
- U4 `leader_exit`/`pipe_hold`は同期recipe・trigger・FD所有・時系列・cleanup契約が不足。
- U5 locatorのOS recipeとowner値は未確定。
- U6 適格な実在private layoutは未確認。mode qualificationを開始していない。NULL+ENOENTをA0とせず、未知xattrも無視していない。
- U7 Darwin Unix listenerは`SO_ACCEPTCONN`の`OSError(42, "Protocol not available")`をraw errorとして保存するfail-closedを維持。省略してPASSにしていない。

## 検証

Python `3.14.6`、Retryloom `0.1.0`、pytest `8.4.2`。

leaf validator追加後の5-file suiteを、後続のC phase guard追加前に実行した:

```text
./.venv/bin/python -m pytest -q tests/test_host_probe.py tests/test_host_qualification.py tests/test_host_boundary.py tests/test_host_supervisor_ipc.py tests/test_host_supervisor_macos.py
367 passed in 12.65s; exit 0
```

phase guard後の直接影響test:

```text
./.venv/bin/python -m pytest -q tests/test_host_boundary.py
66 passed in 3.65s; exit 0
```

追補6 §9.2の対象14ファイルと未追跡issuance testを最終code candidate（commit `71651ad8885a51a5925583fda24d44ef5a7c2901`）で実行した:

```text
./.venv/bin/python -m pytest -q tests/test_host_qualification.py tests/test_host_probe.py tests/test_host_boundary.py tests/test_host_policy.py tests/test_host_protocol.py tests/test_host_artifacts.py tests/test_host_supervisor_ipc.py tests/test_host_supervisor_macos.py tests/test_host_deployment_pin.py tests/test_host_phase3_runner.py tests/test_host_phase4.py tests/test_host_auth_environment.py tests/test_host_operation_issuance.py tests/test_cli.py
667 passed in 20.79s; exit 0
```

StopSnapshot leaf test file単独:

```text
./.venv/bin/python -m pytest -q tests/test_host_probe.py
174 passed in 7.45s; exit 0
```

最終candidate（commit `71651ad8885a51a5925583fda24d44ef5a7c2901`）の全suiteを1回実行した:

```text
./.venv/bin/python -m pytest -q
1597 passed in 158.60s; exit 0
```

その前の候補では`tests/test_guest_runtime.py::test_fake_descendant_terminated_on_timeout_or_leader_exit[False]`が1件失敗し、同じtest IDの単独再実行はpassだった。これはpreflight cleanup前の候補であり、最終candidateの全suite結果は上記のとおり全件pass。skip/xfail化や期待値変更はしていない。

また`./.venv/bin/retryloom --help`は実entryからCLI helpを表示して終了した。wheel build/entry、qualification source entry、native runtimeは未検証。impl11の過去成績はimpl12の結果として再利用していない。

## 4段階判定

| 判定 | 状態 | 根拠 |
|---|---|---|
| impl11/impl12コード受入 | **BLOCKED** | leaf validatorsとfail-closed preflight/guardまで。14-file targetと全suiteは緑だが、全reference registry/producers、§9.1 phase 2–5、全diff/両包装/迂回路reviewが未達 |
| mode qualification | **BLOCKED** | U1–U7未解決・未確認、適格private layout未確認、native/helper実測とcomplete closureなし |
| deployment採用 | **BLOCKED** | mode PASSと独立export verifier/実物registrationなし。pin/trust manifest/approvalは作成・採用せず、所在・hash照合は該当なし |
| live・段1受入・Step 5・release | **未実施 / BLOCKED** | 採用後の別工程。実施なし |

provider dispatch、live replay（`replay --execute`/`--host-auth`）、認証情報参照・転送、課金・契約、保存リセ消費、push、削除・原本上書き、公開・個人情報開示、absence観測契約変更は行っていない。

## 次ラン推奨

**実装継続を推奨する。** 次ランは§9.1順を守り、まず§4.3–4.5に確定記載されたschema/type別reference registryとstrict validatorを実装し、spawn-zero recipe preflightへ接続する。producerが未実装の記録はrequired能力として`contract_unsupported`のまま拒否し、合成試験だけで実物成功扱いにしない。その後にC/S v2 producers・spawn audit、fixed helper/group closure、Invocation→Detail→aggregate verifier/publication guard、writer/source/wheel reviewを順に進める。Luna / highを推奨する。U1–U5/U7はrecipe・OS根拠・owner値を確定する設計追補が必要な場合だけそこで止める。U6は所有者が選ぶ実在private layoutの適格性確認までBLOCKEDを維持し、pin/adoptionは全条件が独立検証された後だけ行う。

## impl12 継続ラン — 2026-12-08

この節は、本報告の前節にある過去candidateのcommit・test件数を更新する。今回の最終candidateはworktree上のimpl12差分を含む。旧impl12結果を今回の証拠として再利用していない。

### 実装と境界

開始時に指定されたHEAD `81ba9bc80feb6de78e5c0d419fba70a239881726`、impl11報告SHA-256 `c0327d1e491d4bb8906a72227c98cf907a504a46fe98148159fd706a18b06c64`、追補6 SHA-256 `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286` はすべて指定値と一致した。

今回、schema/type別validator・reference preflight、snapshot native producer、S/C evidence builder、raw input/blob保存、S cleanup recordのC側読取り・binding確認・private保存、LaunchAudit検証とshared stop/drain cleanupを追加した。qualificationの通常S起動、observer起動、fault P起動は、必要producer/closureが未接続のためspawn前に`contract_unsupported`で拒否する。`QualificationOutcome.passed`はfalseのまま。新しいIPC eventは追加していない。

commit `51a33408c341f43249cd8f4e8f2aefc366c37ed7` は7 pathに選択したimpl12差分だけを含む。`host_supervisor.py`には開始前からのWIPとimpl12変更が混在しているため、commitでは確認できた安全なhunkだけを選択した。`host_supervisor.py`のS producer追加hunkの一部は未commitのworktree差分に残る。元のWIPを取り込まず、捨ててもいない。impl12 phase1 commit `967ceae1a715af1d687715ed151fdf1c25250062` と合わせ、pushはしていない。

`host_supervisor.py`の開始時SHA-256は`edc8041d542e8f171a8adf6ac401f30e140c0592d3a5623e6083c6166f9b2b6e`、今回のworktree SHA-256は`6eb2451707d6f9f4e97e5e8e13ab2f0bca55092da6ea42292bed8d243129019e`。既存WIPを含む差分とimpl12差分の双方を含むhashであり、impl12単独のhashではない。

保全対象は変更なし:

| path | 開始時 / 現在 SHA-256 |
|---|---|
| `tests/test_host_supervisor_ipc.py` | `1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7` |
| `tests/test_host_operation_issuance.py`（開始時未追跡） | `199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a` |

### 残る実装・未決事項

phase 2は未完了。S invocation builderは実際のbefore/after native snapshot・socket・snapshot auxiliaryを閉包せず、C/S全spawn auditとC `QualificationInvocationRecord v2` writerもproduction pathへ接続されていない。S cleanup Hfileは読取り・保存されるが、invocation/detail/aggregateの完全reference closureに入っていない。従ってreceipt/Completion公開経路は有効化していない。

§9.1はphase 2のproducer closure未達で停止しており、phase 3（fixed helper/3 trial/group closure）、phase 4（Invocation→Detail→aggregate、独立export verifier、publication guard）、phase 5（writer/source/wheel実entryと全入口review）、phase 6（適格private layoutでのnative qualification）は完了していない。`host_supervisor.py`のWIP混在hunkも含め、追加実装を報告上で完了扱いにしていない。

U1〜U7はすべて未解決。特にU1 alias全recipe、U2 runtime全recipe、U3 IPC全recipe、U4 `leader_exit`/`pipe_hold`の同期recipe、U5 locator OS recipeとowner値、U6 適格private layoutの実物A0/X0とpositive control、U7 Darwin Unix listenerのOS根拠・代替観測が残る。absence観測契約は変更していない。U6の実物layoutを確認できていないため、native mode qualificationは開始していない。`SO_ACCEPTCONN`の`OSError(42, "Protocol not available")`はraw error保存・fail-closedを維持し、省略してPASSにしていない。

### 検証

Python `3.14.6`、Retryloom `0.1.0`、pytest `8.4.2`。

最終コード編集後の対象16-file suite:

```text
./.venv/bin/python -m pytest -q tests/test_host_qualification.py tests/test_host_probe.py tests/test_host_boundary.py tests/test_host_policy.py tests/test_host_protocol.py tests/test_host_artifacts.py tests/test_host_supervisor_ipc.py tests/test_host_supervisor_macos.py tests/test_host_deployment_pin.py tests/test_host_phase3_runner.py tests/test_host_phase4.py tests/test_host_auth_environment.py tests/test_host_operation_issuance.py tests/test_cli.py tests/test_host_evidence.py tests/test_host_evidence_producers.py
721 passed in 18.31s; exit 0
```

同じ最終candidateの全suite:

```text
./.venv/bin/python -m pytest -q
1651 passed in 174.05s; exit 0
```

先行する対象suite試行は718 passed / 3 failedだった。失敗は`tests/test_host_evidence_producers.py::test_native_snapshot_produces_metadata_native_and_leaf_chain`と`::test_supervisor_invocation_v2_binds_actual_raw_bytes`（audit時刻がstopより後）および`::test_supervisor_persists_empty_raw_bytes_as_a_real_record`（重複blobで`FileExistsError`）である。fixtureのaudit時系列と重複blobの例外assertionを契約に合わせて修正した後、上記最終対象suiteと全suiteを実行し、skip/xfail化・assertion弱化・production bypassは追加していない。合成native fixtureはvalidator反例試験だけであり、native qualificationや実物positive controlの証拠ではない。

### 4段階判定・運用境界

| 判定 | 状態 | 根拠 |
|---|---|---|
| impl11/impl12コード受入 | **BLOCKED** | phase 2 production producer/reference closureとphase 3〜5が未完了。対象suite・全suiteはpassしたが、全機能完成ではない |
| mode qualification | **BLOCKED** | U1〜U7、適格private layout、native実物測定、complete evidence closureが未確認 |
| deployment採用 | **BLOCKED** | mode PASS、trusted registration/locator、独立verifierがない。pin/trust manifest/approvalは作成・採用していない |
| live・段1受入・Step 5・release | **未実施 / BLOCKED** | 本ランの対象外。live replayも未実施 |

`ready=false`、production gate閉鎖を維持した。provider dispatch、`replay --execute`/`--host-auth`、認証情報の参照・転送、課金・契約、保存リセ消費、push、削除・原本上書き、公開・個人情報開示、absence観測契約変更は行っていない。

### 次ラン推奨

次ランは**実装ではなく設計追補**を推奨する。Luna / high。U1〜U5・U7のclosed recipe/owner/OS根拠と、U6の適格な実在private layoutを先に確定する必要があり、実装を続けるには仕様にない値の推測が発生するためである。absence契約は変更せず、実物A0/X0・positive controlを確認できない間はqualification/adoptionをBLOCKEDのまま保つ。その後、phase 2のproducer/reference closureから§9.1順に再開する。

