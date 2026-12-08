# Retryloom 段2 impl12 報告

日付: 2026-12-08  
開始HEAD: `81ba9bc80feb6de78e5c0d419fba70a239881726`  
impl11報告 SHA-256: `c0327d1e491d4bb8906a72227c98cf907a504a46fe98148159fd706a18b06c64` — 指定値と一致  
追補6 SHA-256: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286` — 指定値と一致  
impl12 code phase commits: `6054e358d55a7f6d9377f456064b3b17d227c1e9`, `d92dcb5caeaca37d9a4fa082f29ec7d8ab59c1ce`

## 結論

**impl12は部分実装であり、コード受入・mode qualification・deployment採用はBLOCKED。** 3種類のsnapshot leaf evidence validatorと、C側snapshot auxiliary producerが未実装のqualification phaseをspawn前に拒否するguardを追加した。reference registry/preflightへの完全統合と§9.1の後続実装は未達であり、全機能完成とは扱わない。`ready=false`、production gate閉鎖を維持した。

## 実装・commit範囲

`host_probe.py`に`DirectoryEntriesEvidence v1`、`SnapshotContentEvidence v1`、`StopSnapshotEvidence v1`の厳格validatorを追加した。directory名のcanonical base64・昇順・重複・禁止名、metadata digest/target/position/kind、非秘密fixture原本と最大256-byteのexact content、BlobRef、StopのPID順・PGID・`Hobj([members])`を照合する。native metadataでは追補6が許可するsupervisor/cleanupの組合せを受け入れ、position validationは維持した。通常Stop snapshotはsupervisor actor、予約`observer-control`はcontroller actorに限定する。

`tests/test_host_probe.py`に正常・不正version/bool・予約ID・directory名・metadata/content不一致・Stop actor/PID不一致の合成validator試験を追加した。合成fixtureはvalidatorの反例試験だけであり、native qualificationや実物positive controlの証拠ではない。

commit `6054e358d55a7f6d9377f456064b3b17d227c1e9`は`host_probe.py`と`tests/test_host_probe.py`だけ、commit `d92dcb5caeaca37d9a4fa082f29ec7d8ab59c1ce`は`host_boundary.py`と`tests/test_host_boundary.py`だけを含む。後者はC snapshot auxiliary interfaceが未実装の間、qualificationを`contract_unsupported`でsetup前に拒否する。`host_supervisor.py`、`tests/test_host_supervisor_ipc.py`、未追跡`tests/test_host_operation_issuance.py`はcommitに含めず編集していない。開始時からのsupervisor WIPとIPC test WIPは対象テスト計画に残した。issuance testは未追跡のまま保全した。後者2つのsha256はそれぞれ`1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`、`199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`。`host_supervisor.py`の検証時sha256は`edc8041d542e8f171a8adf6ac401f30e140c0592d3a5623e6083c6166f9b2b6e`。追補4〜6、その他の未追跡・`.bak`/`.orig`等は変更・削除・移動・commit収録していない。

## 未実装・fail-closed境界

§9.1 phase 1も未完了である。leaf validatorは独立関数であり、全schema/type別reference registry、snapshot auxiliary producer/validatorによる完全な参照閉包、recipe preflightとの全catalog接続はない。phase 2ではC leaf producer未実装を理由にqualificationを`contract_unsupported`でfixture setup前に拒否するguardのみ追加した。後続の次の必須作業も未実装である。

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

追補6 §9.2の対象14ファイルと未追跡issuance testを最終candidateで実行した:

```text
./.venv/bin/python -m pytest -q tests/test_host_qualification.py tests/test_host_probe.py tests/test_host_boundary.py tests/test_host_policy.py tests/test_host_protocol.py tests/test_host_artifacts.py tests/test_host_supervisor_ipc.py tests/test_host_supervisor_macos.py tests/test_host_deployment_pin.py tests/test_host_phase3_runner.py tests/test_host_phase4.py tests/test_host_auth_environment.py tests/test_host_operation_issuance.py tests/test_cli.py
666 passed in 15.15s; exit 0
```

commit後、コードを変更せず全suiteを1回実行した:

```text
./.venv/bin/python -m pytest -q
1596 passed in 165.34s (0:02:45); exit 0
```

また`./.venv/bin/retryloom --help`は実entryからCLI helpを表示して終了した。wheel build/entry、qualification source entry、native runtimeは未検証。impl11の過去成績はimpl12の結果として再利用していない。

## 4段階判定

| 判定 | 状態 | 根拠 |
|---|---|---|
| impl11/impl12コード受入 | **BLOCKED** | Addendum6で定義されたqualification preflight拒否guardとleaf validators、対象/全suiteは緑だが、全reference registry/producers、§9.1 phase 2–5、全diff/両包装/迂回路reviewが未達 |
| mode qualification | **BLOCKED** | U1–U7未解決・未確認、適格private layout未確認、native/helper実測とcomplete closureなし |
| deployment採用 | **BLOCKED** | mode PASSと独立export verifier/実物registrationなし。pin/trust manifest/approvalは作成・採用せず、所在・hash照合は該当なし |
| live・段1受入・Step 5・release | **未実施 / BLOCKED** | 採用後の別工程。実施なし |

provider dispatch、live replay（`replay --execute`/`--host-auth`）、認証情報参照・転送、課金・契約、保存リセ消費、push、削除・原本上書き、公開・個人情報開示、absence観測契約変更は行っていない。

## 次ラン推奨

**実装継続を推奨する。** まずC snapshot auxiliaryのupper-record参照fieldとexpected fixture/native inputsを閉じたschemaで実装し、leaf producer/reference registry/preflightを統合する。その後S/C v2 producerとspawn audit、fixed helper/group closure、独立export verifier・publication guard、writer/entry reviewを順番に進める。Luna / highを推奨する。U1–U5/U7は確定recipe・OS根拠・owner値が揃った場合だけ設計追補へ戻し、U6は所有者が選んだ実在private layoutの適格性が確認できるまでBLOCKEDを維持する。pin/adoptionは全条件が独立検証された後だけ行う。
