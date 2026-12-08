# Retryloom 段2 impl12 報告

日付: 2026-12-08  
開始HEAD: `81ba9bc80feb6de78e5c0d419fba70a239881726`  
impl11報告 SHA-256: `c0327d1e491d4bb8906a72227c98cf907a504a46fe98148159fd706a18b06c64` — 指定値と一致  
追補6 SHA-256: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286` — 指定値と一致  
impl12 code phase commits: `6054e358d55a7f6d9377f456064b3b17d227c1e9`, `d92dcb5caeaca37d9a4fa082f29ec7d8ab59c1ce`, `a5bcf5b16d3464d285202a59eb2f1755014cf452`

## 結論

**impl12は部分実装であり、コード受入・mode qualification・deployment採用はBLOCKED。** 3種類のsnapshot leaf evidence validatorと、C snapshot auxiliary interface未実装時のqualification invocation guardを追加した。lower-level guardはfixture setup/P spawn前に拒否するが、その入口はaggregate S起動後である。現行catalogは既存のcatalog preflightでaggregate起動前に拒否される。reference registry/preflightへの完全統合と§9.1の後続実装は未達であり、全機能完成とは扱わない。`ready=false`、production gate閉鎖を維持した。

## 実装・commit範囲

`host_probe.py`に`DirectoryEntriesEvidence v1`、`SnapshotContentEvidence v1`、`StopSnapshotEvidence v1`の厳格validatorを追加した。directory名のcanonical base64・昇順・重複・禁止名、metadata digest/target/position/kind、非秘密fixture原本と最大256-byteのexact content、BlobRefを照合する。StopではmembersのPID昇順/一意性、receipt分類PIDの相互非重複・membersへの包含、record/receipt PGID、`Hobj([members])`を照合する。escaped memberはreceipt PGIDと異なるPGIDでも受け入れる。native metadataでは追補6が許可するsupervisor/cleanupの組合せを受け入れ、position validationは維持した。通常Stop snapshotはsupervisor actor、予約`observer-control`はcontroller actorに限定する。

`tests/test_host_probe.py`に正常・不正version/bool・予約ID・directory名・metadata/content不一致・Stop actor・escaped member・分類subset・snapshot hash tamperの合成validator試験を追加した。hash tamper試験では分類PIDをtampered PIDへ合わせ、subset guardを通したうえでhash不一致を確認する。合成fixtureはvalidatorの反例試験だけであり、native qualificationや実物positive controlの証拠ではない。

commit `6054e358d55a7f6d9377f456064b3b17d227c1e9`は`host_probe.py`と`tests/test_host_probe.py`だけ、commit `d92dcb5caeaca37d9a4fa082f29ec7d8ab59c1ce`は`host_boundary.py`と`tests/test_host_boundary.py`だけを含む。後者のinvocation guardはfixture setup/P spawn前に拒否するが、呼出元ではaggregate Sが既に起動済みである。現行catalogは既存catalog preflightでaggregate起動前に拒否される。commit `a5bcf5b16d3464d285202a59eb2f1755014cf452`は`host_probe.py`と`tests/test_host_probe.py`のStop receipt membership/hash修正だけを含む。`host_supervisor.py`、`tests/test_host_supervisor_ipc.py`、未追跡`tests/test_host_operation_issuance.py`はcommitに含めず編集していない。開始時からのsupervisor WIPとIPC test WIPは対象テスト計画に残した。issuance testは未追跡のまま保全した。後者2つのsha256はそれぞれ`1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`、`199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`。`host_supervisor.py`の検証時sha256は`edc8041d542e8f171a8adf6ac401f30e140c0592d3a5623e6083c6166f9b2b6e`。追補4〜6、その他の未追跡・`.bak`/`.orig`等は変更・削除・移動・commit収録していない。

## 未実装・fail-closed境界

§9.1 phase 1も未完了である。leaf validatorは独立関数であり、全schema/type別reference registry、snapshot auxiliary producer/validatorによる完全な参照閉包、recipe preflightとの全catalog接続はない。phase 2ではC leaf producer未実装を理由にqualification invocationをfixture setup/P spawn前に`contract_unsupported`で拒否するguardのみ追加した。このguard呼出元はaggregate S起動後だが、現行catalogは上流preflightでaggregate起動前に拒否される。後続の次の必須作業も未実装である。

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

追補6 §9.2の対象14ファイルと未追跡issuance testをStopSnapshot correction後のcode candidate（commit `a5bcf5b16d3464d285202a59eb2f1755014cf452`）で実行した:

```text
./.venv/bin/python -m pytest -q tests/test_host_qualification.py tests/test_host_probe.py tests/test_host_boundary.py tests/test_host_policy.py tests/test_host_protocol.py tests/test_host_artifacts.py tests/test_host_supervisor_ipc.py tests/test_host_supervisor_macos.py tests/test_host_deployment_pin.py tests/test_host_phase3_runner.py tests/test_host_phase4.py tests/test_host_auth_environment.py tests/test_host_operation_issuance.py tests/test_cli.py
666 passed in 15.19s; exit 0
```

StopSnapshot leaf test file単独:

```text
./.venv/bin/python -m pytest -q tests/test_host_probe.py
174 passed in 7.45s; exit 0
```

最終candidateの全suiteを1回実行した:

```text
./.venv/bin/python -m pytest -q
1 failed, 1595 passed in 154.13s; exit 1
```

唯一の失敗は`tests/test_guest_runtime.py::test_fake_descendant_terminated_on_timeout_or_leader_exit[False]`で、0.3秒timeout時に`stdout`が空だった。全suite後に同じtest IDを単独実行すると`1 passed in 2.76s`だった。suite全体の失敗は残したまま報告し、skip/xfail化や期待値変更はしていない。

また`./.venv/bin/retryloom --help`は実entryからCLI helpを表示して終了した。wheel build/entry、qualification source entry、native runtimeは未検証。impl11の過去成績はimpl12の結果として再利用していない。

## 4段階判定

| 判定 | 状態 | 根拠 |
|---|---|---|
| impl11/impl12コード受入 | **BLOCKED** | leaf validatorsとinvocation-level fail-closed guardまで。14-file targetは緑だが全suiteは1件失敗。全reference registry/producers、§9.1 phase 2–5、全diff/両包装/迂回路reviewも未達 |
| mode qualification | **BLOCKED** | U1–U7未解決・未確認、適格private layout未確認、native/helper実測とcomplete closureなし |
| deployment採用 | **BLOCKED** | mode PASSと独立export verifier/実物registrationなし。pin/trust manifest/approvalは作成・採用せず、所在・hash照合は該当なし |
| live・段1受入・Step 5・release | **未実施 / BLOCKED** | 採用後の別工程。実施なし |

provider dispatch、live replay（`replay --execute`/`--host-auth`）、認証情報参照・転送、課金・契約、保存リセ消費、push、削除・原本上書き、公開・個人情報開示、absence観測契約変更は行っていない。

## 次ラン推奨

**実装継続を推奨する。** 次ランは§9.1順を守り、まず§4.3–4.5に確定記載されたschema/type別reference registryとstrict validatorを実装し、spawn-zero recipe preflightへ接続する。producerが未実装の記録はrequired能力として`contract_unsupported`のまま拒否し、合成試験だけで実物成功扱いにしない。その後にC/S v2 producers・spawn audit、fixed helper/group closure、Invocation→Detail→aggregate verifier/publication guard、writer/source/wheel reviewを順に進める。Luna / highを推奨する。U1–U5/U7はrecipe・OS根拠・owner値を確定する設計追補が必要な場合だけそこで止める。U6は所有者が選ぶ実在private layoutの適格性確認までBLOCKEDを維持し、pin/adoptionは全条件が独立検証された後だけ行う。
