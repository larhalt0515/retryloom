# Retryloom 段2 impl18 実データ収集報告

## 結論

R1 source は固定OID一致で完了した。R2 host は実機コマンドを完走しmacOS/buildとSDKの版情報を取得したが、成果物保存中にcollectorが失敗して未完了。R3 layout-plan は未実行。既存・部分生成出力を上書き・削除せず、追加実行を停止した。

## 実行条件・成果物

- collector: `/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209/research-tools/design2_collect.py` (`design2_collect/1`)
- 起動Python: `/usr/bin/python3`、Python 3.9.6。実行は `-I -S -B`。
- E: `/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209/research/impl17-001`
- R1 source: `E/source/` と `E/.source.complete`。`commit.txt` は `d6f3914d560da4e32f83b6db8a59ef33a9eb2284`。`files.tsv`、`tree.bin`、`program.json` を確認し、collectorが検証したcommit OIDと固定OIDが一致。
- R2 host: `E/host/` と `E/os-source/` に部分出力あり。`command-evidence.json` の12コマンドはすべて `ok`。hostは macOS `15.7.3` / build `24G419` と一致。SDKは version `26.2` / build `25C58`、compiler所在情報も取得済み。
- R2のSDK header群および完全なhost成果物は保存されず、`E/.host.complete` もない。`os-source/stderr/product-version.bin` までの部分出力を保持している。
- R3: `E/layout-plan/` は存在せず、未実行。
- 既存の部分出力は調査後も変更・削除していない。報告ファイルは `~/試作品/reflex/BOUNDARY_STAGE2_IMPL18_REPORT_20261209.md`。

## 停止理由

R2の最初の実行で `FileExistsError: [Errno 17] File exists: 'stderr'` が発生した。collectorは `os-source/stderr/` 以下に複数ファイルを作る際、既に作成した親directoryを次のfileごとに再度 `mkdir` しようとして失敗する。`host/`、`os-source/` とその一部内容は残り、完了markerは作られなかった。2回目のhost起動では `host/` が既に存在するためcollectorが停止し、既存出力は上書きしていない。この衝突後はR2を再試行せず、R3もE内に不完全な出力が残った状態で新たな収集を続けないため実行していない。

このためSDK headerの実hash、XNU公開sourceとbuild `24G419` の対応表、R3計画出力は未取得。SDKの版情報取得をhost ABI適合の証拠とは扱わない。

## 4段階判定・状態維持

| 判定 | 状態 |
|---|---|
| 段2全体コード受入 | **BLOCKED**（impl17限定実装のR1は収集完了。R2成果物不完全、R3未実行、R4 native実行・実layout未実施） |
| provider/check mode qualification | **BLOCKED / 未実施** |
| deployment採用 | **BLOCKED / 未選択**（registration無効。pin/trust manifest/approval/authorizationなし） |
| live replay | **BLOCKED / 未実施** |

`ready=false`、production gate閉鎖、`QualificationOutcome.passed=false`を維持する。段1受入・Step 5・releaseもBLOCKED/未実施。`/Volumes/RL`のformat/mountおよび実layout作成はしていない。dispatch、live replay、資格情報への接触・転送、課金、保存リセ消費、原本上書き・削除、公開、個人情報開示、absence観測契約変更（A3不変、error 42 raw保持）は行っていない。commit/pushなし。

## 検証

- 固定commit照合: `git --no-replace-objects --no-lazy-fetch rev-parse --verify <OID>^{commit}` → 指定OIDと一致。
- source実行・確認: collector `source --out E/source` → `.source.complete` と全4成果物を確認し、`commit.txt` が指定OIDと一致。
- host実行・確認: collector `host --out E/host` → 12コマンドは全て `ok`、host値とSDK版を確認。ただし保存処理が失敗し、完全成果物ではない。
- R3: 未実行。
