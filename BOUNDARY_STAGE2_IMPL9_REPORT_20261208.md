# Retryloom 段2 実装9 報告 — 2026-12-08

## 結論

**BLOCKED。qualification-only の C/S 経路は追加したが、pin・trust manifest・approval は作成・採用していない。** 実ACL初期状態と未知xattrが契約条件を満たさず、実OS enforcement と採用前qualificationは未実施。`ready=false`、production gate と release は閉鎖のまま。

この実装は候補検証と隔離qualificationの入口を追加するが、qualification成功・adoption・production readinessを発行しない。実物qualificationを通していない。認証値、provider dispatch、課金、live replayには触れていない。

## 実装

- `host_policy.py`: 明示されたdigest/pathを使う、承認前 `QualificationCandidate` verifierを追加。C/S共通のeffective policy bindingを要求し、raw policy descriptor hashだけでは受理しない。pinやmanifestの自動生成ではない。
- `host_qualification.py`: 固定matrix、session-bound fault scenario、C側driverを追加。各faultは個別のqualification S processを使う。recipeのない `alias_denial` / `runtime_access` / `ipc_minimum` はspawn前に失敗する。
- `host_supervisor.py`: `--qualification` 専用entrypointとcandidate再検証を追加。既存のproduction approval entryと共有するのはpinned module loaderだけ。production `run_supervisor()` は引き続きfail-closed。
- `host_boundary.py` / `host_probe.py`: qualification phaseに限定したP起動・詳細record検証を追加。C↔Sは既存A1 `/2` framingを使い、普通のprobeとfault probe双方で既知P identityを追跡する。停止未確認は `cleanup_unverified` で失敗する。
- 実行可能なqualification recipeがないケース、`pgid_stop` の `group` / `leader_exit` / `pipe_hold` trigger対応、および全matrixを集約するpassing receipt経路は未完了。`QualificationOutcome.passed` は常にfalseで、成功receiptを発行しない。

## 実物preflight測定

| 項目 | 実測 | 判定 |
|---|---|---|
| OS / architecture | macOS 15.7.3、build 24G419、arm64 | 環境値のみ。OS適合PASSとはしない |
| Python | project venv Python 3.14.6、pointer size 8 bytes | LP64確認のみ。採用runtime closure未確認 |
| observer binaries | `/usr/bin/sandbox-exec`、`/usr/sbin/lsof` が存在 | identity/version pinおよび起動は未実施 |
| ACL recipe | A0 44 bytes、A1 68 bytes。`acl_set_link_np(A1)` は0を返し、getterは68 bytesのA1を返した。`acl_set_link_np(A0)` も0だが、getterは `NULL` / `ENOENT` | **BLOCKED**。A3に従い、NULL+ENOENTをA0と推定しない |
| xattr | `flistxattr` は21 bytes。`com.apple.provenance` を列挙しstrict parserが未知属性として拒否。scratch fileへの固定setterは0、`fgetxattr` は19 bytes | **BLOCKED**。setter/getter値をsandbox enforcement証拠に転用しない |
| 短い隔離layout | root 37 bytes、state tmp 41 bytes、mapped socket endpoint 93 bytes。directory owner=euid、mode 0700、同一device | path長・基本metadataのみ適合。A0/xattr条件不成立のため適格layoutではない |
| AF_UNIX境界 | 103-byte pathname endpointはbind/listen/connect/accept成功。104 bytesはPythonが `AF_UNIX path too long` で拒否（`errno` は `None`） | 測定値のみ。OS errnoを捏造しない |
| ACL/xattr enforcement | 最終profile/pinがなく、実sandboxでdenyを測っていない | **未実測** |
| socket永続証拠 | Addendum4 §3.3でraw evidence export/schemaが未定義 | **BLOCKED** |
| cleanup | 試行用temporary layoutを削除し、終了後に不在を確認 | 一時layout外への書込みなし |

この測定は実OS APIの実測であり、合成fixtureやbool/null値で補完していない。ただし、実物qualification runではない。

## 採用判断と未実装経路

**不採用。** pin / trust manifest / approval recordは存在せず、hashを自動再計算して期待値へ昇格させていない。理由:

1. A0取得が `NULL+ENOENT` で、未知の `com.apple.provenance` xattrもある。
2. 最終profileによる実ACL/xattr拒否を測っていない。
3. socket永続証拠の全件export・独立照合schemaが未定義。
4. candidate/source/runtime inventoryの生成、最終deployment/trust manifest作成、approval作成・保存が未実装。approvalの固定trusted path/config keyも未決定。
5. qualification matrixに未versioned recipeと未定義triggerが残り、aggregate passing receiptを発行するcontract上の経路がない。

### fail-closedで止めた方式判断

- **aggregate receipt:** 選択肢は (A) 既存のprivate evidence recordを用いる、writer・validator・completion条件を追補で定義する、(B) S→C completion IPCを追加する、(C) passing receiptを発行せずBLOCKEDを維持する。**推奨: Cを維持し、Aのrecord/schema/writer authorityをAddendumで固定してから実装する。** BはA2の「新しいIPC eventを増やさない」制約と衝突するため選ばない。
- **approval trust path:** 選択肢は固定されたtrusted absolute config path、または呼出し側任意path。**推奨: trusted configが管理する絶対pathを固定し、`HOME`由来pathや引数だけの信頼を避ける。** config key/pathの採用は未決定。
- **pgid_stop group/leader_exit/pipe_hold:** trigger・expected FailureCode・証拠条件が不足。**推奨: unsupportedのままspawn前に拒否し、追補でシナリオごとに定義する。** 弱いprofileや別failureへfallbackしない。
- **native A0/xattr:** A3の条件を満たすprivate filesystem/layoutで再qualifyするか、absence観測契約を設計変更する選択肢がある。**推奨: まず同一API契約の別private filesystemを確認し、設計変更は別承認にする。**

## 検証・commit

- `tests/test_host_qualification.py` → **42 passed**。
- impl9対象9ファイルのfocused suite → **529 passed in 17.21s**。
- `./.venv/bin/python -m pytest -q` → **1521 passed in 95.71s**。
- 実装phase commit: `c658d7d59e93e68018ff0db46791f728910a070b` (`feat(retryloom): add fail-closed qualification driver`)。
- 本報告は実装commit後に別phaseでcommit。pushなし。

`replay --execute` / `--host-auth`、provider dispatch、認証値の参照・転送、課金、push、原本削除・上書きはいずれも0。

## 残件

- 段1受入: **BLOCKED**。
- Step 5: **BLOCKED**。
- release / production gate: **BLOCKED**、`ready=false`。
- pin / trust manifest / approval adoption: **未実施**。
- 実qualification・adoption後のlive replay: **未実施、別工程**。
