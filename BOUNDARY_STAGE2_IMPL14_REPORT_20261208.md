# Retryloom 段2 impl14 実装報告 — 2026-12-08

## 結論

impl14はowner非依存G-structureの**部分実装**。型・registry・graph reader・caller接続を追加したが、追補8 §8.3の段2コード受入最低条件をend-to-endでは満たさず、4 gateはいずれもBLOCKEDのまま。phase2全体完了、native qualification、deployment採用とは扱わない。

Sの pinned `verify_phase2_graph` 呼出しと不完全catalog拒否は `_verify_qualification_phase2` の実装・helper-level反例テストで確認した。一方、Sの実行入口は通常case producer不足で先に拒否する。Cのgraph reader呼出しもsuite-cleanup v2 writerがObserverControl closure不足で拒否するため到達しない。どちらの実runnerも現状はgraph verifierまで進まない。

## 実装範囲

- `host_probe.py`: phase2 graph型・expectation・single registry/walker・pure validatorとInvocation builderを配置。Detail auxiliaryの3参照、typed edge、closure/orphan拒否を維持した。未定義recipeやowner期待値は推測していない。
- `host_evidence.py` / `host_qualification.py`: C IO側へinventory freezeと`read_phase2_graph(private_scope, expected)`を接続し、単一callerからpinned coreを呼ぶ構造を追加。control rootはfrozen inventoryのDetail Hfileからのみ選び、trial orderとclosureを既存validatorで検証する。Cのcontrol producerが未実装のためsuite-cleanup writerは`contract_unsupported`で停止する。
- `host_supervisor.py`: S側inventory reader・phase2 graph adapter・ready後のpinned core呼出しを追加。通常catalogを処理するproducerが未完のため、S entry guardは弱めず早期拒否する。Detail 1件65,536-byte上限と`frame_limit`伝播も適用した。
- `host_policy.py`: phase4 verifierに期待値必須のgraph adapterを接続。独立`expected_by_mode`が無い場合はReviewEvidenceその他のartifactを読む前に拒否し、S standaloneもReviewEvidence読取・pinned component実行前に停止する。
- `host_boundary.py`: Detail読取の`OSError`を従来どおりfail-closedにしつつ`native_errno`を保持する。`OSError(42, "Protocol not available")`を代替観測・成功へ変換しない。
- wire/schema/event、FailureCode、追加FD、private marker、absence=A3契約は変更していない。pin・trust manifest・approvalの作成／採用、成功receipt／Completion、provider dispatch、live replay、認証情報接触、課金、pushは行っていない。

## 検証

Python 3.14.6、pytest 8.4.2、retryloom 0.1.0。

追補8 §8.3の10 test filesに、変更された直接callerの`test_controller_observer_audit.py`、`test_native_snapshot_capture.py`、`test_host_deployment_pin.py`を加えた最終対象コマンド:

```sh
.venv/bin/python -m pytest -q \
  tests/test_host_evidence.py tests/test_host_probe.py \
  tests/test_host_evidence_producers.py tests/test_host_socket_wiring.py \
  tests/test_host_boundary.py tests/test_host_supervisor_ipc.py \
  tests/test_host_qualification.py tests/test_host_policy.py \
  tests/test_host_artifacts.py tests/test_host_protocol.py \
  tests/test_controller_observer_audit.py tests/test_native_snapshot_capture.py \
  tests/test_host_deployment_pin.py
```

結果: **736 passed**（16.44秒）。control rootのraw-only誤認、control trial欠落／順序、per-record limit、phase2 incomplete graph、expected issuer不在時のread前拒否、errno保持を拒否系テストで確認した。初回対象実行ではsuite-cleanup拒否経路に`NameError`が見つかったため、共有の`host_evidence._unsupported`へ接続して修正し、上記最終実行で再検証した。

最終候補の全suite（対象testsの後に1回実行）:

```sh
.venv/bin/python -m pytest -q
```

結果: **1762 passed**（94.94秒、exit 0）。この最終候補で全suiteを実行し、以後のソース変更はない。

## 4 gate判定

1. **段2コード受入: BLOCKED。** Sのtop-level routeは通常case producer guardで拒否し、Cのreaderもcontrol producer未実装のためsuite-cleanup writerから到達しない。helper-level S testは不完全catalogをpinned coreへ渡して拒否するが、これを実runnerのend-to-end接続受入とは数えない。P2-1/3/4/5全producerとrequired recipe closureも未完了。
2. **mode qualification（provider/check）: BLOCKED／未実施。** full catalog実走、native evidence、positive control、適格実物layout qualificationは開始していない。
3. **deployment採用: BLOCKED。** independent expectation issuer、pin、trust manifest、approvalが未作成／未採用。
4. **live・段1受入・Step 5・release: 未実施／BLOCKED。** dispatch、`replay --execute`、`replay --host-auth`、認証接触、課金、公開、pushは行っていない。

`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`、成功receipt／Completion未発行を維持。absence観測はA3のまま。canonical archiveのrelease statusも変更していない。

## owner決定と残件

owner項目1〜6は未決のまま:

1. 実在private layoutと登録owner値。
2. U1 alias作用matrix、U2 candidate固有startup/import/loader、U3 API固有result/negative-target recipes。
3. U4同期経路とexpected code。
4. U5 Darwin locator OS recipeとowner登録。
5. U6 A3適格qualification実物layout、positive/deny target。
6. U7 exact socket recipe。

U1〜U7はいずれも未決・未代替。absence契約変更は別承認事項で、本ランでは未変更。実物未確認・native未実施の条件はBLOCKEDのまま。

owner決定を待たずに進められるstrict structural connection/refusal workは残る。ただし未定義producerやowner-dependent recipeの代走は不可。次ランは**impl15 Luna/high**を推奨し、既存producerが実際に供給するrecordだけを接続して、欠落leaf・期待値・producerを厳密拒否のまま残す。全catalog/native qualificationは開始しない。

## commit・保全

commitなし（開始時HEAD `9ddfca75bb3084577f6b51beda9f87a2be5c3eef`）。開始時に追補8、impl13報告書、追補6・7の指定SHA-256を照合した。`host_supervisor.py`には開始前からWIPが混在し、未追跡追補・indexもあるため、追補8 §12.3に従いそれらを混ぜずにphase commitできないと判断してcommitを見送った。開始前のWIP／未追跡物の削除・移動・commit収録、push、原本上書きは行っていない。

### 開始時照合値

- Addendum8: `2847f00fbec016a4d9713c331159a5f4d54e5c5f96f3e5e1af6f979d40e68827`
- impl13 report: `7fc39b04491b321711596c08dcf9176cd745f3537d353bdfcc8ed05d27172223`
- Addendum7: `6720c9ec1ae3bc6e0ad1bb92c2cb0e10cebbb401c263cdcc9bc0fd5b1716d022`
- Addendum6: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286`

開始前の混在WIP／未追跡物のSHA-256:

- `src/retryloom/replay/host_supervisor.py`: `9d62adc46fcc46aa15068e7ee924e7acdddb66b41ac7320bb19d2ccbfe81bc69`
- `tests/test_host_evidence.py`: `a02190034822acb9077924b8cf3de8d14be071e4b215f2880a207ce5ab23ef73`
- `tests/test_host_supervisor_ipc.py`: `1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`
- `tests/test_host_operation_issuance.py`（未追跡）: `199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`
