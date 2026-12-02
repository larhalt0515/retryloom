# Retryloom Step 5d — ホスト監督型 boundary 実装報告

実施日: 2026-12-02  
判定: **段0 BLOCKED。設計書 §9.1 の停止条件により実装段へ進まない。**  
provider dispatch: **0回**。`replay --execute`、seed、認証値・認証ファイルの読取りは実施していない。

## 段ごとの状態

| 段 | 状態 | 根拠 |
|---|---|---|
| 0 成立性 | **BLOCKED** | 別session/PGIDの子が親側PGIDへのSIGKILL後も生存することを隔離した実験で確認。full-tree terminationの強制機構と反証試験が揃わない。§9.1に従い停止。 |
| 1 trust root / policy / protocol | **未着手** | 段0不成立のため大量実装を停止。 |
| 2 Runner / seed / check | **未着手** | 同上。直接provider経路の変更なし。 |
| 3 Engine停止・部分証拠 | **未着手** | 同上。 |
| 4 回帰・採用・文書同期 | **未着手** | 同上。canonicalおよびrelease文書の状態は変更していない。 |

## 段0の実測

- 固定実体の確認: Codex `codex-cli 0.166.0`、Python `3.14.6`（`/opt/homebrew/Cellar/python@3.14/3.14.6/Frameworks/Python.framework/Versions/3.14/bin/python3.14`）、`/usr/bin/sandbox-exec` を確認。`sandbox-exec` のローカルmanはdeprecatedと記載。
- 認証無しのCodex local sandbox起動: `codex sandbox -- /usr/bin/true` は終了コード0。provider要求は行っていない。これはCodex管理sandbox内でのlocal command起動確認であり、設計どおりの外側固定policyとnested `sandbox-exec` の組合せ、設定非継承、必要system IPC、filesystem負試験の成立を証明しない。
- 停止限界: Pythonで親を新しいsession/process groupで起動し、その子が`setsid()`で別session/PGIDへ離脱する試験を実行。親PGIDにSIGKILLを送った後も、離脱子のPIDは存在した（`detached_alive_after_leader_pgid_SIGKILL=True`）。試験自身がそのPIDをSIGKILLし、終了を確認した。したがって単一PGID停止は全子孫停止ではない。
- 現行 `src/retryloom/replay/subprocess.py` は`start_new_session=True`で起動し、そのPGIDへSIGKILLする実装。設計書§0.3/§3.4もprocess groupとprocess treeを区別し、PID走査を保証として認めていない。
- full-tree terminationを強制するmacOS機構はこの段0で確立できなかった。単一PGID・PID走査・試験成功を代替保証として採用しない。限定PGID契約への変更は設計書が禁止しているため行わない。

## fail-closed 条件と現状の対応

| 条件 | 実装状態 / このランの判定 |
|---|---|
| supervisor/helper/template/manifest不在・pin不一致 | 新規実装なし。現行実行readinessは許可されない。`auth.py`の`CodexAuthBoundary.require_execution_ready()`は`BoundaryUnavailableError`を送出する。 |
| nested sandbox・必要policy/IPC・設定非継承の未検証 | 成立証拠なし。readyと扱わない。Codex local sandboxの`true`成功を境界probeに昇格しない。 |
| 要求が全子孫停止、実証できるのはPGID停止のみ | **段0 BLOCKED**。CP4 readinessを許可しない。 |
| host-auth・認証状態 | host-auth pathの変更なし。認証値・認証ファイルに触れていない。 |
| protocol・lease・layout・provider/check dispatch | 実装なし。provider dispatch 0回。 |
| Engine fatal stop・部分report・comparison除外 | 実装なし。既存挙動を変更していない。 |

この表は未実装機能を実装済みと主張するものではない。実行可能状態へのfail-closedは既存境界の拒否に依存し、新しい`HostSupervisedBoundary`は存在しない。

## テスト実測・残件

- 段0のlocal command起動と別PGID停止限界の確認のみ実行。テストスイートは実行していない。段0 BLOCKEDのため実装・回帰テストは開始していない。
- `942 passed`は依頼で示された基準値であり、このランの実測値ではない。前回報告`STEP5_EVIDENCE_REPORT_20261202.md`には過去の実行結果として942 passedが記録されている。
- 文書同期は未実施。canonical READMEはguest runtimeのみを対応live boundaryとし、host実行・releaseはblockedと記録している。段0で未成立の案を採用済み仕様へ昇格させない。
- 残件: §9.1の条件を満たすfull-tree termination機構、その強制性を示す反証試験、同一policyでのnested sandbox/allowlist/IPC/設定非継承確認。これらが得られた別ランで段0から再開する必要がある。

## 変更・commit範囲

このBLOCKED終了で追加した成果物は本報告書のみ。commit対象は本報告書と既存未追跡の`BOUNDARY_DESIGN_20261202.md`のみとし、既存ソース、設計以外の未追跡物、指定除外対象は変更しない。
