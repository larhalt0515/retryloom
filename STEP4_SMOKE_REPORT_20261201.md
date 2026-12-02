# Step 4 LIVE-1 smoke 報告

実施日: 2026-12-02  
手順: [`LIVE1_SMOKE_PROCEDURE_20261201.md`](LIVE1_SMOKE_PROCEDURE_20261201.md)  
結論: **LIVE-1 は未実施。安全前提が不成立のため `replay --execute` は0回。**

## 前提確認

| 項目 | 結果 |
|---|---|
| `/tmp/retryloom-diag-20261201/base-repo` | 存在。Git top-level は指定 scratch ディレクトリと一致 |
| `case-fixed.json` / `fixture.db` | 両方存在 |
| Git remote | `base-repo` に1件設定あり。手順の「remote なし」を満たさない |
| case の repository | scratch `base-repo` と不一致。実際の設定値は安全のため本報告に記録しない |
| case agent / base commit | `synthetic-fixture` / `08f8f4c949d280984cf1b17551ae36f2df2f8020` |
| case の frozen lesson scope | scratch `base-repo` との一致を確認できず |
| host-auth allowlist | `OPENAI_API_KEY`、`CODEX_API_KEY`、`CODEX_ACCESS_TOKEN` は全て未設定。値の取得・表示・記録なし |
| CLI 定義 | `src/retryloom/main.py:159-183` に `--case`、`--repository`、`--execute`、`--host-auth` を確認。guest runtime は今回指定しない |

case が scratch repo と一致せず、lesson scope も不一致で、Git remote も残っている。さらに allowlist の認証変数が0個。いずれも手順書の停止条件に該当するため、コマンドは実行しなかった。case が指す先のパスや remote URL は表示・記録していない。

## 実走結果

- `replay --execute --host-auth` 実行回数: **0回**
- 終了コード: 該当なし
- 認証通過・到達点: 実走なしのため未確認
- 停止位置 / エラー分類: 実走時エラーではなく、実走前安全チェックで停止。原因は case/repository と frozen lesson scope の不一致、scratch remote の残存、認証変数不在。
- 再試行: なし。対象・条件を変更した実走もなし。

## テスト

- 実走前の全体テスト: `uv run pytest tests/ -q` → **942 passed**（175.40 秒）
- 実走判断後の全体テスト: `uv run pytest tests/ -q` → **942 passed**（177.52 秒）
- 件数・合否: 942 passed / 0 failed で一致。ソースコード・テストコードの変更なし。手順書と本報告書のみ作成。
- Step 3 報告の 927 件との差: 今回の実測は両回とも942件。今回の二つの実測値を本報告の比較基準とし、過去記載との差の由来は未調査。

## Release Gate / Step 5

- **LIVE-1: 未達（安全前提不成立につき未実施）。** 失敗の live smoke 結果ではなく、実走開始前の停止記録。
- `docs/RELEASE_GATE.md` の現行判定（9 controlled/local PASS、5 EXTERNAL VALIDATION REQUIRED）を変更する証拠はない。実証ケースや実プロバイダの成功は示しておらず、Release Gate 1–4/9 は未達のまま。Release blocked を維持。
- Step 5（実証ケース構築）へ進むには、まず scratch の remote を含む参照先を整理し、ケース repository と frozen lesson scope が同一の専用 scratch repo を用意すること。今回の環境では allowlist 認証変数が未設定なので、承認済みの認証方式と適切な隔離環境も用意・確認が必要。
- Step 5 本体では、実セッション由来の failure → correction → Lesson の根拠を作り、測定前に case / provider / model / checks / run order を凍結・preregister する。課金が生じる provider execution は別途承認が必要。合成 fixture 上の LIVE-1 smoke 成功だけではこの証拠要件を満たさない。

## 未実施事項

- 前提条件により `replay --execute --host-auth` は未実行。
- 認証状態、Codex 起動、sandbox 挙動、replay の到達点は未検証。
- 修正・条件変更・再試行は実施していない。
