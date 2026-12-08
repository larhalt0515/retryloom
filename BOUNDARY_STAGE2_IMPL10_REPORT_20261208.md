# Retryloom 段2 impl10 報告

日付: 2026-12-08  
基点: impl9 `273fe510ebb2f6686e5f2e225b75816453eca02b`  
追補5: `BOUNDARY_STAGE2_DESIGN_ADDENDUM5_20261208.md`  
追補5 SHA-256照合: `760b7524696d3791cac098d52949a77f80a5a1dfa6eda8d3057256efb212d8db` — 一致

## 結論

impl10の一部契約と拒否経路を実装したが、追補5 §9.3 の**impl10コード受入自体が未達**。mode qualification・deployment採用も **BLOCKED**。pin、trust manifest、approvalは作成・採用していない。`ready=false`、production gate閉鎖を維持。

## 実装とcommit

1. `863f355e59d8ad55287500e00252f08ac993cac2` — 全catalogのsupported判定をspawn前に実行し、未対応recipeを拒否。
2. `6447660a0ce99bd88a7aa14f8138c00665dcb97f` — qualification faultのstderr prefix・PGID group束縛を実装。
3. `2f676586467f9281962da4d9c0afa9cb14239620` — HostLaunchConfig / ReviewEvidence v2 の閉じた検証とaggregate completion検査を追加。trusted registrationが無い場合の拒否を維持。
4. `6e5b2e518f5ac934e29c2039d7cb256fc5efc041` — 固定recipeのSocketEvidenceRecord v1、bounded serializer/recorder、C側socket観測のprivate detail保存とsetup-failure cleanupを追加。
5. `b94af6f658950b0f5ff47defa07495e6a36fd64f` — C listener evidenceを`net4/net6-loopback-connect`へbindし、未定義`observer-control`記録を拒否。recipe未versionedのprivate分類を`recipe_unversioned`とし、wire codeは`probe_failed`のまま維持。

追補4・追補5等の未追跡仕様ファイル、`.bak` / `.orig`、他作業者の変更は編集・削除・移動・commitしていない。

## 実装範囲と拒否動作

- 信頼入力: HostLaunchConfigとReviewEvidence v2を閉じたschemaで検証。CLI callerが任意path/hashをtrustedへ昇格できない。登録済みlocatorは未設定のため、production eligibilityを拒否する。
- catalog: 全matrixをspawn前に確認。`alias_denial`、`runtime_access`、`ipc_minimum`をwire `probe_failed`で拒否し、ProtocolErrorにprivate reason `recipe_unversioned`を保持。別profileやfailureへのfallbackなし。
- socket証拠: C-owned inet listener setupを対応する`net4/net6-loopback-connect`へbind。port=0 bind requestとgetsocknameの実portを区別。`observer-control`はrecipe未確定のため拒否。controllerの固定recipeに限り実APIの結果・errno・stat・timestampを記録する。
- Sのprivate evidence producer、aggregate/exportの完全なreference closure、成功Completion/receipt、candidate/deployment/approval writer、group_v1の完全実装は未完了。`QualificationOutcome.passed`は成功にならない。

## 検証

対象テスト（追補5 §9.2の既存群と直接関係するcase）:

```text
./.venv/bin/python -m pytest -q tests/test_host_qualification.py tests/test_host_policy.py tests/test_host_artifacts.py tests/test_host_deployment_pin.py tests/test_host_probe.py tests/test_host_boundary.py tests/test_host_supervisor_ipc.py tests/test_host_protocol.py tests/test_host_supervisor_macos.py
```

結果: **545 passed in 17.48s**。

全suite:

```text
./.venv/bin/python -m pytest -q
```

結果: **1562 passed in 104.27s (0:01:44)、exit 0**。impl9の1521件を再利用せず再実行。テストの削除・無効化・恣意的skipなし。

Darwin実測: AF_UNIX socketへの`getsockopt(SO_ACCEPTCONN)`が`OSError(42, "Protocol not available")`を返した。raw errorをdetailへ保存し、観測を成功扱いせずfail-closed。該当testはraw error evidenceと一時fixture cleanupを確認する。これはmode qualification PASSではない。

## 採用判定とBLOCKED理由

| 判定 | 状態 | 根拠 |
|---|---|---|
| impl10コード受入 | BLOCKED（部分実装） | 対象testsと全suiteは緑だが、§9.3が求める全差分・source/wheel固定entry包装・迂回路なしの確認は完了していない。 |
| mode qualification | BLOCKED | §5の`alias_denial`、`runtime_access`、`ipc_minimum`、`leader_exit`、`pipe_hold`がunsupported。S側のsnapshot/invocation/cleanup evidence producerとmetadata bindingも無い。 |
| deployment採用 | BLOCKED | trusted registrationが無く、C socket Hfileも上位invocation/aggregate証拠から参照されない。独立export verifier・完全なCompletion closureが未実装。 |
| live / 段1 / Step 5 / release | 未実施 | 採用前の別工程。 |

さらに、trusted locator用のACL・mount/firmlink同一性検証が未実装。所有者固定pathやexpected値を推測していない。observer capability-controlの能力対照recipeは未確定で、`observer-control`のsocket evidenceを拒否する。未知xattr `com.apple.provenance` を無視する根拠は無く、NULL+ENOENTをA0と推定していない。追補§7の別private layoutは適格な実在layoutを確認できず実測していない。absence契約変更は別承認事項。

このため pin / trust manifest / approvalを作成・採用せず、実物qualificationも行っていない。provider dispatch、live replay/host auth、認証情報参照・転送、課金、push、データ削除、原本上書き、公開はいずれも無し。

## 次のラン

推奨: **設計追補を先行**。observer capability-controlと§5のunsupported recipeを、expected値・failure ownership・evidence closure込みで閉じる。拒否やfallbackの条件を推測して実装しない。契約確定後、SのA3 metadata/process snapshot producer、invocation/cleanup writer、C socket digestの上位参照、独立export verifierをLuna highで実装する。実在する適格private layoutが無い状態でabsence観測契約を変更する場合は、別承認を得る。
