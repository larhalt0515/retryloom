# Retryloom 段2 impl11 報告

日付: 2026-12-08  
開始HEAD: `035dc59a3f6d107d724c1006f6d01001dd4d1e71`  
追補6 SHA-256: `74dc137c029aee2a5c6de76b891b75d419f612dd143610cba6b332422aba7286` — 指定値と一致  
impl11ソースphase commit: `87944e4f1d49e3219ec24f2b5ca1928f42f1e208`

## 結論

**impl11は部分実装で、コード受入・mode qualification・deployment採用はBLOCKED。** 全suiteは最終作業ツリーで緑だが、追補6の必須producer・reference closure・fixed helper・独立export verifier等が未実装であり、テスト成功を全機能完成へ読み替えない。`ready=false`、production gate閉鎖を維持した。

## 状態・出自

- 追補6 §0の適用順、canonical設計、追補1〜5、impl10報告およびcanonical archiveを参照した。impl10報告SHA-256は`26afe7eaea91c95876acc40f316a41c29cef925c10955e8078764ce0147cd1d4`。
- 開始時からのWIP: `src/retryloom/replay/host_supervisor.py` SHA-256 `d88718797891bb344d710f927b06b527392690e95f92110ef1f01e098d99244c`、`tests/test_host_supervisor_ipc.py` SHA-256 `1687dfda6fa16200ebb3ec3c7608917d43cc4d663975863e37dd5fb11e81b1e7`。後者は未編集。前者はWIPとimpl11変更が同一ファイルに混在するため、commitには選択したimpl11 hunksだけを含め、混在hunkを残した。
- `tests/test_host_operation_issuance.py` は開始時から未追跡、SHA-256 `199a289fe382c47918a9ccef74666e83a50b09569e2d8e10afcf4a96bbac894a`。変更・削除せず対象テストとして実行した。
- 追補4〜6、その他の未追跡文書、`.bak`/`.orig`、ローカル設定、別ツリーは変更・削除・移動・commit収録していない。`git checkout/reset/clean`は実行していない。

## 実装した範囲

1. `host_probe.py`にObserverControlEvidence v2 / ObserverControlTrial v1の閉じたschema検証と、sample Hfile/raw stdout・stderr、StopSnapshot Hfile、socket Hfile、session/context/tool hashを照合するvalidatorを追加した。合成fixtureで欠落・重複・順序違い・型違い・session違い・fault・digest改竄を検査した。固定helperのspawn・3 trial実走はない。
2. group-ready S recordの作成/C側検証と、全PGID memberを列挙しPID identityの変化を拒否するsnapshot関数を追加した。Cはcomplete-group snapshotをgroup-ready recordと比較する。S-invocation v2の`group_ready_sha256` closureは未実装。混在WIPのため、Sのcancel時再snapshot変更はソースphase commitから除外され、作業ツリー差分に残る。
3. AF_UNIX `SO_ACCEPTCONN`相当の`OSError(42, "Protocol not available")`を注入するテストで、実際のpartial SocketEvidenceRecord Hfileにerrno 42が保存され、complete recordとしては拒否されることを確認した。これはnative getsockopt実測ではない。
4. `QualificationOutcome.passed`は`false`のまま。成功Completion/receipt、pin/trust manifest/approvalを作成・採用していない。

## 未実装・拒否境界

次の定義済み必須実装が残るため、impl11コード受入はBLOCKED:

- schema/type別の全reference registry、`DirectoryEntriesEvidence`・`SnapshotContentEvidence`・`StopSnapshotEvidence`とsnapshot auxiliaryのproducer/validator、S native/process/raw/socket/cleanup producer、raw inputの保存。
- S-invocation v2 / S-cleanup v2 / C `QualificationInvocationRecord` v2、Invocation→Detail→aggregateの閉包、独立export verifier、Completion/receipt公開guard。
- 固定helper literal、固定argv、observer capability-controlの3 trial実行と実spawn/FD/runtime pin binding。
- source/wheel各entryの実起動、fixed writer/non-adoption経路、全入口・全差分review。

Addendum6 §10の未決U1〜U7も解決していない: U1 alias recipe、U2 runtime_access完全recipe、U3 IPC per-service recipe、U4 leader_exit/pipe_hold同期、U5 locator OS recipe/owner値、U6 適格private layout、U7 Unix listener strategy。対応能力はunsupported/未確認のまま。U1〜U5/U7を埋める新しい正解を推測せず、U6の不在からnative mode qualificationを開始しなかった。

## 検証

Python `3.14.6`、Retryloom `0.1.0`、pytest `8.4.2`。

追補6 §9.2の対象14ファイルと開始時未追跡issuance testを、最後のコード編集後に実行した:

```text
./.venv/bin/python -m pytest -q tests/test_host_qualification.py tests/test_host_probe.py tests/test_host_boundary.py tests/test_host_policy.py tests/test_host_protocol.py tests/test_host_artifacts.py tests/test_host_supervisor_ipc.py tests/test_host_supervisor_macos.py tests/test_host_deployment_pin.py tests/test_host_phase3_runner.py tests/test_host_phase4.py tests/test_host_auth_environment.py tests/test_host_operation_issuance.py tests/test_cli.py
```

結果: **658 passed, 2 failed in 20.75s; exit 1**。

- `tests/test_host_boundary.py::test_synthetic_prepare_runs_fixed_provider_suite_end_to_end`: invocation `00000007`のlaunch/running record待ちが失敗。これは開始前の全suiteでも同一testが失敗していた。最終全suiteでは通過した。
- `tests/test_host_phase4.py::test_cleanup_failure_stops_engine_and_preserves_sealed_result[cleanup_returns_error]`: この対象実行ではsupervisor数が1、期待値3。単独実行は`1 passed in 0.27s`、最終全suiteでも通過した。対象実行時の順序依存要因は特定できていない。

ユーザー指定どおり、最終作業ツリーで全suiteを一度実行した:

```text
./.venv/bin/python -m pytest -q
pytest: 1590 passed in 176.67s (0:02:56); exit 0
```

全suiteは緑だが、上記の対象実行失敗を隠さず記録する。最終全suiteはソースphase commit前の完全作業ツリーで実行しており、commitから除外した混在supervisor hunksを含む。native qualification、実private layout、source/wheel entryの実起動・独立reviewは未検証。

## 4段階判定

| 判定 | 状態 | 根拠 |
|---|---|---|
| impl10/impl11コード受入 | **BLOCKED** | §9必須producer・reference closure・helper・独立verifier・entry review未達。対象test実行に2 failureあり |
| mode qualification | **BLOCKED** | U1〜U7未決/未確認、eligible private layoutなし、native/helper実走なし |
| deployment採用 | **BLOCKED** | qualification/export閉包なし。pin/trust manifest/approvalは作成・採用せず、所在/hashは該当なし |
| live・段1受入・Step 5・release | **未実施 / BLOCKED** | 採用後の別工程。実施なし |

provider dispatch、live replay（`replay --execute`/`--host-auth`）、認証情報参照・転送、課金・契約、保存リセ消費、push、削除・原本上書き、公開・個人情報開示、absence観測契約変更は行っていない。

## 次ラン推奨

**実装ランを続ける。** 追補6で閉じているS/C v2 record、leaf evidence producer/reference registry、fixed helperとspawn binding、independent export verifierをLuna highで実装し、unsupported guardとpassed=falseを維持する。U1〜U5/U7は正解資料・owner値が揃った場合にのみ設計追補へ戻し、U6は適格な実在private layoutが確認できるまでBLOCKEDとする。pin/adoptionは全条件成立後だけ行う。
