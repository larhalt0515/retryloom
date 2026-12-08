# Retryloom 段2 impl13 実装報告

## 結論

追補7 §9 の G-structure に限って部分実装した。対象テスト475件と全suite 1,689件は通過したが、P2-1・P2-3・P2-4・P2-5は部分実装、P2-6は未実装であり、段2コード受入は **BLOCKED** のまま。これはproducer/reference closureの完了でもnative qualificationでもない。合成テストはnative実測の証拠ではない。

## 開始時点・保全

- 作業場所: `~/試作品/reflex`
- 開始HEAD: `0e1758206777405e37da7e5c5e3ddeee63f15d38`。指定されたimpl12報告書末尾およびA7の開始条件と一致。
- 必読資料の開始時SHA-256照合結果:
  - Addendum7: `6720c9ec1ae3bc6e0ad1bb92c2cb0e10cebbb401c263cdcc9bc0fd5b1716d022`
  - impl12 report: `f7dcdd23708df0e010ae1dbce985904bdbe786f5976485886cb4c2f3f422217f`
  - Addendum6: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286`
- 既存WIPは混入・破棄せず保全した。`tests/test_host_evidence.py`, `tests/test_host_supervisor_ipc.py`, 未追跡 `tests/test_host_operation_issuance.py` のSHA-256は作業後も開始値と一致:
  - `a02190034822acb9077924b8cf3de8d14be071e4b215f2880a207ce5ab23ef73`
  - `1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`
  - `199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`
- `host_supervisor.py` の開始時WIP混在差分からは、impl13のsnapshot helper hunkだけを選択してcommitした。既存WIPはcommitに含めていない。

## 実装状況

1. **P2-1 — 部分実装。** actor内でnative snapshotを採取し、Metadata/Native/Auxiliary leafとraw contentを保存する共通helperおよびsynthetic testsを追加した。通常C/S producerからのbefore/after配線はない。対象とexpected content planが閉じていないためcallerは接続せず、native qualification経路・preflight guardも開放していない。
2. **P2-2 — 実装済みの構造slice。** Snapshot auxiliaryを同じwriter record・actor・moment・session・target・positionへ厳密に結び、raw/Hfile、内容一致、directory entriesのcanonical sort/unique、missing/unused/cross-bindingを検証するstrict closureを追加した。未実装のproducer配線を補うものではない。
3. **P2-3 — 部分実装。** TCP cleanupを閉じた`close/check_closed` recipeに限定し、handleを閉じた後の観測を作らない。AF_UNIX `after_stop` の`SO_ACCEPTCONN` error 42がraw partial evidenceとして保存され、complete判定はfail-closedとなるsynthetic testを追加した。全C/S・全momentのproducer配線は完了しておらず、U7 socket recipeもunsupportedのまま。
4. **P2-4 — 部分実装。** controller observerのspawn attemptをPopen前に記録し、失敗・再試行拒否・reap/drain後のsealを扱うaudit sliceとtestsを追加した。全C/S通常・fault・observer経路の監査closureはない。通常S qualification spawnは既存guardで停止する。
5. **P2-5 — 部分実装。** fault controller cleanup recordをsession/controller/cleanup observationに結ぶvalidatorを追加し、fault observer audit callerも接続した。S cleanup v2の全leaf検証、通常経路、通常/fault両方の単一Invocation v2 writer、ready marker順序の全配線は完了していない。
6. **P2-6 — 未実装・BLOCKED。** Invocation→Detail→suite-cleanup/aggregateの完全typed traversalは追加していない。現行APIには閉じたphase2 graph inputがなく、deferred edgeをconsumeするcallerも閉じている。切り離されたvalidatorだけでは完全graphをphase4 verifierへ渡せず、受入条件を満たさないためfail-closedで停止した。成功publicationは閉じたまま。

## 検証

環境: Python `3.14.6`、pytest `8.4.2`、retryloom `0.1.0`。

- 最終コード編集後の対象suite:
  `./.venv/bin/python -m pytest -q tests/test_host_probe.py tests/test_host_evidence_producers.py tests/test_host_evidence.py tests/test_host_boundary.py tests/test_host_supervisor_ipc.py tests/test_host_qualification.py tests/test_host_operation_issuance.py tests/test_native_snapshot_capture.py tests/test_host_socket_wiring.py tests/test_controller_observer_audit.py tests/test_fault_cleanup_binding.py`
  結果: **475 passed in 16.20s**。
- 最終candidate全suite:
  `./.venv/bin/python -m pytest -q`
  結果: **1,689 passed in 96.01s (0:01:36), exit 0**。
- 対象テストの新規IDには `test_capture_persists_actor_bound_native_and_raw`、`test_capture_rejects_copied_or_incomplete_evidence`、`test_acceptconn_error_is_published_as_partial`、`test_observer_spawn_failure_is_recorded_before_retry_is_refused`、`test_observer_raw_drain_and_reap_precede_seal`、`test_fault_controller_cleanup_binding` が含まれる。全parametrize caseは対象suite実行に含まれる。
- test suite通過はsynthetic contract確認であり、native観測・実物layout qualification・U1–U7の解決を意味しない。

## phase commit

pushなし。各commitはimpl13所有の選択範囲のみを含む。

- P2-1 slice: `efbd3d47df2b9b100a97450c6c66912d0a12a23b`
- P2-2 slice: `5c64894cb6e1d1d151e9790915cf9986df3d9362`
- P2-3 slice: `1b9e57eb86d15aa7bbb11ae54a715daf46efd502`
- P2-4 slice: `4941c0254da67fa8ac27dd4967484790131f5c6c`
- P2-5 slice: `39882c6708fc4b0bc483c6913952abd173bf551d`
- P2-6は変更なし。報告書は別commitに収録する。

## 4段階判定

| 判定 | 状態 | 根拠 |
|---|---|---|
| 段2コード受入（impl11/12を含む） | **BLOCKED** | P2-1/3/4/5部分実装、P2-6未実装、通常/fault全producer・reference closure未完了。対象と全suiteが緑でも不足配線は埋まらない。 |
| mode qualification | **BLOCKED** | native qualificationは開始していない。U1–U7・実物layout・owner値が未確定。 |
| deployment採用 | **BLOCKED** | pin/trust manifest/approvalは作成・採用していない。qualificationと全条件が未成立。 |
| live・段1受入・Step 5・release | **BLOCKED / 未実施** | dispatch、live replay、段1受入、Step 5、releaseはいずれも未実施。 |

`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`を維持し、成功receipt/Completionは発行していない。pin、trust manifest、approval、実走authorizationも作成・採用していない。

## 未解決のowner決定・次の推奨

G-catalogは有効化しない。次の項目は推測で埋めず、owner判断または設計契約の確定を待つ。

1. 実在private layoutの選択と登録owner値。
2. U1–U3のAPI recipes。
3. U4同期経路とexpected code。
4. U5 locator OS recipeとowner登録。
5. U6 qualificationに使う実物layout。
6. U7 exact socket recipe。
7. P2-6を接続するphase2 graph input/APIおよびverifier callerの契約・変更範囲。

推奨は、**追加設計Astra/highで項目7の接続契約を閉じ、ownerに1〜6を個別選択してもらってから、impl14 Luna/highで残るG-structure配線を再開すること**。これらが未決のまま進められるのはstrict validatorやsynthetic testsの範囲に限られ、producer/reference closure全体を完了させる実装はない。

## 禁止操作の確認

provider dispatch、live replay、認証情報の参照・転送、課金・契約、保存リセ消費、push、データ削除・原本上書き、公開・個人情報開示、absence観測契約変更は行っていない。新API recipe、U4同期経路、owner default、owner値定数、新IPC event/ACK/FD/markerも追加していない。

## 判定フロー

```mermaid
flowchart TD
    A[impl13 G-structure slices] --> B[対象 475 passed]
    B --> C[全suite 1689 passed]
    C --> D{producer / graph closure complete?}
    D -->|No: P2-1/3/4/5 partial, P2-6 blocked| E[段2コード受入 BLOCKED]
    E --> F[U1-U7・owner/layout・graph input contract unresolved]
    F --> G[ready=false / production gate closed]
    G --> H[receipt・Completion・pin・manifest・approvalなし]
```
