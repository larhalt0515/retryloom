# Retryloom 段2 impl17 実装報告

## 対象・変更

R1〜R3の研究専用collectorとテストを追加した。候補本体・既存テスト・既存WIPは変更していない。

- `reflex-candidate/candidate-20261209/research-tools/design2_collect.py`
  - `source`: 固定コミット `d6f3914d560da4e32f83b6db8a59ef33a9eb2284` のOID・tree・blobだけを静的収集。candidateをimport/実行せず、対象外path・mode・cache・manifest・衝突を拒否する。
  - `host`: 固定allowlistのhost/SDKコマンド、上限・timeout付き証拠、固定SDKヘッダーとsupport tableを収集する実装。今回、実機コマンドは実行していない。
  - `layout-plan`: B/T/V、trust/work/run/E、seed/control/launcher等の固定path、UTF-8長・TMP境界・分離判定、U1〜U4の計画・予算・未観測項目を生成する。filesystemには触れず、実layoutは作らない。
  - 既存出力を拒否するdirfd/O_NOFOLLOW/O_EXCL書き込みと、全成果物の成功後だけ作るcompletion markerを実装。`a3-baseline`は対象外として拒否する。
- `reflex/tests/test_design2_collect.py`
  - 9件: frozen Git object/path拒否と非import、U4静的行証拠、host allowlist/SDK対応表/mismatch/timeout/上限、U1〜U3網羅と境界値、排他的出力・部分失敗marker・R4拒否を検証する。
- 本報告書

## 検証

- 対象: `.venv/bin/pytest -q tests/test_design2_collect.py` → **9 passed in 0.03s**。
- 全suite: `.venv/bin/pytest -q` → **1771 passed in 97.84s**。
- source/host/layout-plan collector自体は実データに対して実行していない。テストはfixture/mocked Git・hostコマンドを用い、実機host/SDK値・source inventory・E収集成果物を生成していない。

## 境界・残件

- `/Volumes/RL` の実在・適格性、format/mount、実layout作成は未確認・未実施。R4 native実行も未実施。
- V適格性、host `15.7.3 / 24G419`との一致、SDK実情報は未確認。pin/trust manifest/approval/authorizationは作成・採用していない。
- Eの研究出力ディレクトリ・収集成果物は作成していない。`a3-baseline`は使用不可。
- dispatch、live replay、資格情報への接触/転送、課金、保存リセ消費、原本上書き/削除、公開、個人情報開示は行っていない。absence観測契約を変更していない（A3不変、error 42 raw保持）。

## 4段階判定・状態維持

| 判定 | 状態 |
|---|---|
| 段2全体コード受入 | **BLOCKED**（impl17の限定sliceのみ。R4・実データ確認は未実施） |
| provider/check mode qualification | **BLOCKED / 未実施** |
| deployment採用 | **BLOCKED / 未選択**（registration無効、pin/trust/approval/authorizationなし） |
| live replay | **BLOCKED / 未実施** |

`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`を維持。段1受入・Step 5・releaseもBLOCKED/未実施。commit/pushなし。
