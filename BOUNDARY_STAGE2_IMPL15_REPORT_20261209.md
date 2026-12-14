# Retryloom 段2 impl15 実装報告

## 結論

既存producerが供給する実記録だけでclosureを安全に閉じられる接続経路は確認できなかった。C通常invocationは必要leafを作る前に拒否し、S通常invocationもfixture読取前に拒否する。CのObserverControl／ObserverSample producerとSの完全な通常case／cleanup leafが不足しているため、入口guardは変更せず、production recordも合成しなかった。

Cのproducer不足時にprobe rootのopenとaggregate supervisor起動がともに0であることを直接確認する拒否assertionを追加した。これは限定的な拒否sliceの受入であり、phase2 graph接続でも段2全体受入でもない。Owner判断なしで続けられるproducer接続作業は残っていない。**所有者決定待ちで停止**を推奨する。

## 開始時照合・保全

- 作業場所: `~/試作品/reflex`
- 開始HEAD: `9ddfca75bb3084577f6b51beda9f87a2be5c3eef`（依頼値一致）
- 指定SHA-256照合（全件一致）:
  - impl14報告: `37bc158cadbc843aac3236a92ac9963a4a2fa3ddfb62579a892f6f05be77cf37`
  - 追補8: `2847f00fbec016a4d9713c331159a5f4d54e5c5f96f3e5e1af6f979d40e68827`
  - 追補7: `6720c9ec1ae3bc6e0ad1bb92c2cb0e10cebbb401c263cdcc9bc0fd5b1716d022`
  - 追補6: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286`
- 追補1〜8、canonical design、impl13報告、impl14報告とRetryloom archiveの現状を照合。適用順は追補8 §0に従った。
- 既存WIP・未追跡資料・`.bak`/`.orig`・未追跡testを変更・削除・移動していない。既存assertionの弱化、production bypass、catalog縮小なし。

## producer棚卸し（現行コード）

| 対象 | 現行producerが供給するrecord / leaf | 不足・拒否理由 |
|---|---|---|
| C通常invocation | `finalize_invocation_evidence` はcollectorから渡された実recordをpinned coreで検証し、Invocation recordを一度だけ保存する（`host_qualification.py:927-952`）。 | Qualification phaseのC caller `_controller_run_probe_invocation` は、必要なsnapshot auxiliary interfaceが無いとして、fixture生成・読取・P spawnより前に `contract_unsupported` を返す（`host_boundary.py:3346-3359`）。したがってInvocation closureに渡せる通常case producer recordはない。 |
| C ObserverControl / ObserverSample | 既存schema validatorとgraph root readerがある（`host_probe.py:775-821, 824-853`）。一部のobserver sampling/audit記録はproducer側にある。 | ObserverControlの実producerはない。suite終了時に `observer_control=None` を渡しwriterが拒否する（`host_qualification.py:1529-1534`）。Fault側もCにObserverSampleEvidence producerがなく、sample refsの不足でfinalizerが拒否すると明記（`host_qualification.py:1416-1435`）。 |
| S通常case | ordinary qualification entry `_run_probe_invocation` はphase=`qualification`で、fixture recordを読む前に `contract_unsupported` を返す（`host_supervisor.py:1082-1097`）。 | 通常caseのS producer記録／closureは供給されない。呼出元のguardを除いてもproducerが無いため進められない。 |
| S fault / cleanup | `_run_qualification_fault` はfault trigger、stop、drain、launch audit等の一部recordを生成する（`host_supervisor.py:3384-3402`）。S cleanup writerも実行後process group不在を確認してrecordを保存する（`host_supervisor.py:3785-3798`）。 | 現行cleanupは `after=[]`, `socket_records=[]`, `snapshot_auxiliary=[]`。必要な通常caseおよびA8 closure leafを満たさず、C側sample leafも欠落する。これを完全recordと見なせない。 |
| P2-1 native snapshot | `_capture_native_snapshots` はcallerが全targetとexpected contentを供給した場合、metadata/native/aux/raw-contentを実際に採取・保存・bindするhelper（`host_supervisor.py:551-615`）。 | 通常qualification callerはhelperへ到達する前に拒否。helper-levelの可用性をC/S producerの接続済み証拠として数えない。 |
| P2-3 socket | prepare側にsocket recorder・Cのnetwork fixture/cleanup producerがある（`host_boundary.py:3189-3342`）。 | qualification通常caseではC callerが先に拒否し、S側通常recordはない。U7 exact socket recipeも未確定。prepare記録をqualificationへ流用しない。 |
| P2-4 observer | C observer/auditの一部recordおよびS fault launch auditは存在する。 | C ObserverSampleEvidence leafのproducerがない（`host_qualification.py:1420-1423`）。ObserverControl producerもない。部分auditからsample/control closureを組み立てない。 |
| P2-5 cleanup | C fault cleanup observationとS fault cleanup recordの一部はproducerから得られる（`host_qualification.py:1389-1406`, `host_supervisor.py:3785-3798`）。 | S cleanup recordのempty leaf集合とC sample不足が残る。既存recordだけでfull catalog/phase2 closureを構成できない。 |

以上は現行コードの静的なproducer棚卸し。欠落leafをfixture、bool/null、既存prepare記録、異なるfailureで補っていない。owner-dependent recipeも実装していない。

## 変更・拒否条件

- 変更: `tests/test_host_qualification.py` の producer不足拒否testを強化。証拠producer contractで拒否されたとき、`_controller_open_probe_root` と `_QualificationSupervisor.start` が両方0回で、qualification latchが閉じることを検査する。
- production code、graph API、IPC、FailureCode、catalog、guard、absence契約は変更なし。
- 既存拒否testも含め、次を確認する:
  - 欠落control trial leaf: `test_phase2_reader_rejects_control_with_missing_trial_record`
  - unknown recipe: `test_recipeless_qualification_test_fails_before_supervisor_spawn`
  - expected issuer不在: `test_qualification_requires_independent_expectations_and_rejects_forgery`
  - producer不足によるroot open / aggregate supervisor spawn 0: `test_unavailable_evidence_contract_fails_before_probe_root_or_supervisor`
  - S側のgraph不在時probe spawn拒否: `test_qualification_caller_blocks_before_probe_spawn_without_graph`

この合成test証拠は構造的拒否だけを示す。native測定やpositive controlではない。

## 検証

環境: Python `3.14.6`、pytest `8.4.2`、retryloom `0.1.0`。

- 対象tests（最終コード変更後）:
  `./.venv/bin/python -m pytest -q tests/test_host_evidence.py tests/test_host_qualification.py tests/test_host_policy.py tests/test_host_supervisor_ipc.py`
  結果: **189 passed in 1.51s**。
- 全suite（最終コード候補）:
  `./.venv/bin/python -m pytest -q`
  結果: **1762 passed in 93.89s (0:01:33)、exit 0**。
- impl14の過去件数は流用していない。今回のコマンド実行結果を記載した。

## commit・禁止操作

commitなし。開始時からtracked WIPと多数の未追跡資料が混在し、依頼でそれらをindex/commitへ含めないよう指定されている。今回のtest変更と本報告だけを安全に分離するcommitを作らず、indexも変更していない。pushなし。

provider dispatch、`replay --execute` / `--host-auth`、認証情報への接触・転送、課金・契約、保存リセ消費、native qualification、pin/trust manifest/approval/authorizationの作成・採用、データ削除・原本上書き、公開、個人情報開示、absence契約変更はいずれもなし。

## 4段階判定

| Gate | 判定 | 根拠 |
|---|---|---|
| 段2コード受入 | **BLOCKED** | producer不足拒否の部分sliceのみ。C ObserverControl/ObserverSample、C通常invocation、S通常caseおよび完全cleanup leaf、全producer closureが未接続。全suite greenはこの不足を解消しない。phase2全体完了とはしない。 |
| mode qualification | **BLOCKED / 未実施** | owner依存条件・U1〜U7・実物closureが未解決。native qualificationを開始していない。 |
| deployment採用 | **BLOCKED / 不採用** | pin / trust manifest / approvalは作成・採用していない。全条件成立なし。 |
| live・段1受入・Step 5・release | **BLOCKED / 未実施** | dispatch/live replay等は実施していない。段1受入・Step 5・releaseもBLOCKED。 |

`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`を維持する。成功receipt/Completionは未発行。

## 残件と次ラン推奨

所有者決定事項:

1. Owner 1: 実在private layoutと登録owner値。
2. Owner 2: U1、U2、U3のexact API recipes。
3. Owner 3: U4の同期経路とexpected code。
4. Owner 4: U5のlocator OS recipeとowner登録。
5. Owner 5: U6のqualification実物layout。
6. Owner 6: U7のexact socket recipe。

その他の未解決範囲:

- U1〜U7はいずれも未解決。上記で契約に記載のある区分を示したが、U1〜U3の個別recipe内容は本報告で推測していない。
- Absence観測契約は別承認事項。A3を変更せず、未確認ならBLOCKED。NULL+ENOENTをA0と推定せず、未知xattrを無視せず、`OSError(42, "Protocol not available")` のraw保存・fail-closedを維持する。
- 段1受入、Step 5、release、live replayはいずれもBLOCKED。

次ラン推奨: **所有者決定待ちで停止**。現在の実producerでは追加のowner非依存closure接続ができない。Owner 1〜6とU1〜U7の決定・実在producer/recipeが揃った後に impl16 Luna/high で再開する。recipe契約自体の選択が必要になった場合は追加設計 Astra/high とし、推測で続行しない。
