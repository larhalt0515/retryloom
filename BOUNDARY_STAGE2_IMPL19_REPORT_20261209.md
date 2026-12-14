# Retryloom 段2 impl19 collector修正・実データ収集報告

## 結論

collectorの親directory再mkdirバグを修正し、同一親配下の複数ファイルとsymlink拒否を回帰テストで確認した。対象テスト10件、全suite 1772件が通過した。実データのR1 source / R2 host / R3 layout-planを `impl19-001` に収集し、各完了markerを確認した。段2全体のコード受入・mode qualification・deployment採用・live replayは引き続きBLOCKED／未実施。

## 修正

対象collectorは `/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209/research-tools/design2_collect.py`。

`_safe_write` は、親directoryを作成した後に別ファイルの保存で再び同じdirectoryに遭遇すると `mkdir` が `FileExistsError` になる実装だった。既存directoryは単純に許可せず、保持中の `dir_fd` から `O_DIRECTORY | O_NOFOLLOW` で開き、`fstat` でdirectory型・実行uid所有・group/other権限なしを確認してから再利用する。ファイルは従来どおり `O_EXCL | O_NOFOLLOW` と0600で作成する。

`tests/test_design2_collect.py` に、同じ `os-source/stderr/` の下へ複数ファイルを書き込むケースと、既存symlinkを拒否して参照先へ書き込まないケースを追加した。

## 検証

- 対象: `.venv/bin/pytest -q tests/test_design2_collect.py` → **10 passed in 0.05s**。
- 全suite: `.venv/bin/pytest -q` → **1772 passed in 97.61s**。
- 収集コマンド: `/usr/bin/python3 -I -S -B <collector> source|host|layout-plan --out <E>/<command>` → 3コマンドすべてexit 0、各 `.source.complete` / `.host.complete` / `.layout-plan.complete` に `complete` を確認。
- 収集先の初回指定では `/Users/...` の論理表記がcollector固定値 `/System/Volumes/Data/Users/...` と一致せず、source実行後の保存先検証で拒否された。生成物がない空のE directoryについてdevice/inodeが両表記で同一、owner=501、mode=0700であることを確認し、固定値と同じ物理表記で収集を完了した。`impl17-001` は変更・削除・移動していない。

## 実データ収集結果

出力先: `/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209/research/impl19-001`

| R | 結果 |
|---|---|
| R1 source | `source/` と `.source.complete` を生成。`commit.txt` は `d6f3914d560da4e32f83b6db8a59ef33a9eb2284`。独立した `git rev-parse --verify` も同OIDを返し、固定OIDと一致。 |
| R2 host | `host/`、`os-source/` と `.host.complete` を生成。`command-evidence.json` の12コマンドはすべて `ok`。実値はmacOS `15.7.3` / build `24G419` で設計値に一致。 |
| R2 SDK | SDK pathは `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX26.2.sdk`、version `26.2`、build `25C58`。指定7 headerすべてを取得し、`sdk-headers.tsv` にbyte数とSHA-256を記録。 |
| R3 layout-plan | `layout-plan/` と `.layout-plan.complete` を生成。計画・path表のみで、実layoutは作成していない。 |

SDK headerの取得と版情報は、稼働host ABIとの適合証拠ではない。`support-table.tsv` は公開sourceとの対応をunresolved、稼働host対応をunconfirmed、実測をnot_measuredのまま記録している。

## 残件・4段階判定

| 判定 | 状態 |
|---|---|
| 段2全体コード受入 | **BLOCKED**（R1〜R3の研究資料収集のみ完了。U1〜U7の不足、R4 native実行・実layout未実施） |
| provider/check mode qualification | **BLOCKED / 未実施** |
| deployment採用 | **BLOCKED / 未選択**（registration無効。pin/trust manifest/approval/authorizationを作成・採用していない） |
| live replay | **BLOCKED / 未実施** |

XNU build対応と稼働host ABI適合は未確認。段1受入・Step 5・releaseもBLOCKED／未実施。`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`を維持する。`/Volumes/RL`のformat/mount、実layout作成、R4 native実行は行っていない。

dispatch、live replay、認証情報への接触・転送、課金・契約、保存リセ消費、原本上書き・削除、公開、個人情報開示、absence観測契約変更（A3不変、error 42 raw保持）は行っていない。commit/pushなし。
