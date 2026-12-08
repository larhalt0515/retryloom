# Retryloom 段2 impl11 報告

日付: 2026-12-08  
開始HEAD: `035dc59a3f6d107d724c1006f6d01001dd4d1e71`  
追補6 SHA-256: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286` — 指定値と一致

## 結論

**impl11の実装・コード受入は未達。4段階判定すべてBLOCKEDであり、完了報告ではない。** 本ランではソースコードの編集・pin/trust manifest/approvalの作成・採用・実物qualificationを行っていない。`ready=false`、production gate閉鎖を維持する。

## 適用文書・現状確認

追補6 §0の適用順を確認し、canonical設計、追補1〜5、impl10報告およびcanonical archiveのINDEX/README/STATUS/DECISIONSを参照した。追補6のSHA-256は一致した。I10のSHA-256は`26afe7eaea91c95876acc40f316a41c29cef925c10955e8078764ce0147cd1d4`。追補5の指定SHA-256も一致する。

HEADは指定値と一致した。開始時からある追跡対象WIPの内容は編集していない。

| path | 本ランで確認したSHA-256 | 出自・扱い |
|---|---|---|
| `src/retryloom/replay/host_supervisor.py` | `d88718797891bb344d710f927b06b527392690e95f92110ef1f01e098d99244c` | 開始時WIP。impl11差分へ取り込まず、維持 |
| `tests/test_host_supervisor_ipc.py` | `1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7` | 開始時WIP。impl11差分へ取り込まず、維持 |
| `tests/test_host_operation_issuance.py` | `199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a` | 開始時未追跡。維持し、対象テストとして実行 |

開始時からあるその他の未追跡仕様・`.bak`/`.orig`・ローカル設定・benchmark・別ツリーは変更、削除、移動していない。`git checkout/reset/clean`は実行していない。追補4〜6も変更・削除・移動・commit収録していない。

## 実装状況と拒否境界

現行コードには、資格確認の全catalogを走行前に検査し、`alias_denial`/`runtime_access`/`ipc_minimum`を`probe_failed`・private reason `recipe_unversioned`で拒否し、`leader_exit`/`pipe_hold`を`contract_unsupported`で拒否する経路がある。`QualificationOutcome.passed`は常にfalseで、集約receiptがない状態を成功扱いしない。これらは本ランの新規実装ではなく、開始時コードの状態である。既存テストにも当該拒否ケースがある。

一方、追補6で追加・改版されたschema/type別reference closure、observer-control v2のfixed helper/3 trial、group-ready証拠、S native/process/raw/cleanup producer、cleanup後Detail、Completion v2、独立export verifier、source/wheel entry包装・全入口reviewは本ランで実装していない。U1〜U7は解決した扱いにせず、該当能力をPASSへ昇格させていない。特に適格private layoutは確認しておらず、native qualificationは開始していない。Darwinの`SO_ACCEPTCONN` error 42を省略してPASSにする処理も追加していない。

したがって、拒否経路の一部が既に存在することやテストが緑であることをimpl11受入・全機能完成とは扱わない。コード差分を作っていないため、本ランの実装commitはない。現在HEAD `035dc59a3f6d107d724c1006f6d01001dd4d1e71`は開始点であり、本ラン成果commitではない。

## 検証

Python `3.14.6`、Retryloom `0.1.0`、pytest `8.4.2`。

対象テストは§9.2に列挙された全ファイルと未追跡issuance testを実行した。

```text
./.venv/bin/python -m pytest -q tests/test_host_qualification.py tests/test_host_probe.py tests/test_host_boundary.py tests/test_host_policy.py tests/test_host_protocol.py tests/test_host_artifacts.py tests/test_host_supervisor_ipc.py tests/test_host_supervisor_macos.py tests/test_host_deployment_pin.py tests/test_host_phase3_runner.py tests/test_host_phase4.py tests/test_host_auth_environment.py tests/test_host_operation_issuance.py tests/test_cli.py
632 passed in 18.96s; exit 0
```

全suiteは最終コード状態で一度実行した。

```text
./.venv/bin/python -m pytest -q
```

結果: **1 failed, 1561 passed in 152.22s; exit 1**。失敗は`tests/test_host_boundary.py::test_synthetic_prepare_runs_fixed_provider_suite_end_to_end`。`00000007.launch.json`を期限内に読み取れず、`probe record wait timed out`となった（`local://1.log`）。対象テスト群では同じtest fileを含め632件が通ったが、全suite失敗を解消したとは主張しない。同じ全suiteを再実行しておらず、原因は未確定である。再実行による修正確認も未実施。

`git diff --check`はexit 0。プロダクトコードの最終差分は本ランにない。差分検証で確認した開始時WIP以外の変更は、この報告書のみ。

## 4段階判定

| 判定 | 状態 | 根拠 |
|---|---|---|
| impl10/impl11コード受入 | **BLOCKED** | impl11必須差分を実装しておらず、source/wheel両entryの実起動・全入口reviewも未実施。対象testsは緑だが全suiteは1件失敗 |
| mode qualification | **BLOCKED** | U1〜U7、raw/reference closure、Completion・独立verifier、適格private layoutが未確認。qualification実走なし |
| deployment採用 | **BLOCKED** | 新たなpin/trust manifest/approvalは作成・採用していない。採用可能なmode qualification証拠・locator実測なし |
| live・段1受入・Step 5・release | **未実施 / BLOCKED** | 採用後の別工程。実施なし |

Pin/trust manifest/approvalの所在・hashは、本ランで新規作成・採用していないため該当なし。既存物を作成済み・採用済みと主張しない。provider dispatch、live replay（`replay --execute`/`--host-auth`）、認証情報参照・転送、課金、push、削除、原本上書き、公開、absence観測契約変更は行っていない。

## 次ラン推奨

**設計追補を先行する。** U1〜U5/U7の未決、group/native能力の実物要件、source/wheel qualificationを埋めるための必要資料・ownerが選ぶ実物locatorが揃っていない状態で実装者が補完値を選べない。まず選択肢と不足する解除証拠を追補として確定し、その後Luna highで§9.1順に実装する。実装ランでは実データに触れず、U6のabsence変更も採用しない。未追跡WIP・backup類はcandidateへ含めず、変更の由来を分離してから最終候補を固定する。
