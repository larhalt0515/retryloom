# LIVE-1 live smoke 実施手順

日付: 2026-12-02  
対象: Retryloom Step 4 / LIVE-1  
承認: 所有者による 2026-12-01 の実走1回承認（本手順のフィクスチャ限定コマンドに限る）

## 目的と制約

`--host-auth` を使い、診断用 scratch フィクスチャで `replay --execute` を正確に1回実行する。成功・失敗のどちらも結果として保存し、通すための変更・再試行はしない。対象は `/tmp/retryloom-diag-20261201/base-repo` と同ディレクトリの `case-fixed.json` のみ。作業中の Retryloom リポジトリ、個人セッション、認証ファイルには `--execute` を向けない。

認証環境変数は `OPENAI_API_KEY`、`CODEX_API_KEY`、`CODEX_ACCESS_TOKEN` の allowlist に限定する。値は表示、採取、記録せず、存在する変数名だけを記録する。`~/.codex/auth.json` 等の認証ファイルは読まない。

## 前提条件

実走前に次を全て確認し、結果を `STEP4_SMOKE_REPORT_20261201.md` に記録する。

1. `/tmp/retryloom-diag-20261201/base-repo`、`case-fixed.json`、`fixture.db` が存在する。
2. `base-repo` が Git リポジトリで、Git top-level がその scratch ディレクトリ自身。remote が設定されていないこと。対象が実プロジェクトや他のユーザーデータを指す場合は中止。
3. `case-fixed.json` の repository が上記 `base-repo` と一致し、case の agent / base commit / lesson ID がフィクスチャのもの。JSON 内の task 内容は報告へ転記しない。
4. `base-repo/.retryloom/retryloom.db` が存在し、ケースで参照する lesson が同じ scratch リポジトリに属している。DB 内容や認証情報を出力しない。
5. allowlist 変数の有無を boolean 判定で調べ、名前だけを記録する。値は shell 出力・ログ・報告へ出さない。1つも存在しなければ実走しない。
6. `src/retryloom/main.py` の `replay` 定義に `--case`、`--repository`、`--execute`、`--host-auth` があること。`--guest-runtime` は指定しない。
7. `uv run pytest tests/ -q` で実走前のテスト件数を確定する。

## 実走コマンド

前提条件が全て安全に満たされた後、以下を一度だけ実行する。シェルの `set -x` やコマンド環境出力を有効にせず、出力は認証値を含まないことを確認して採取する。

```sh
uv run retryloom replay \
  --repository /tmp/retryloom-diag-20261201/base-repo \
  --case /tmp/retryloom-diag-20261201/case-fixed.json \
  --execute \
  --host-auth
```

この `--execute` 呼び出しを一度行った時点で LIVE-1 実走回数は1回。終了コード、標準出力/標準エラーの認証情報を含まない主要行、認証段階を通過したか、最終到達点、失敗位置とエラー分類を記録する。生ログを保存する場合も、値が出ていないことを確認し、認証情報・個人情報を含むものは保存しない。

## 停止条件

- 前提条件のいずれかが不成立、曖昧、または実リポジトリ等を指す場合は実走せず停止する。
- allowlist の認証変数が0個なら実走せず停止する。
- 実走が認証、Codex 起動、sandbox、preflight、ケース検証、その他どの段階で失敗しても停止する。コード変更、条件変更、同じコマンドや別バリエーションでの再実行は禁止。
- 実走後の全体テストが失敗しても、LIVE-1 を再実行しない。テスト結果をそのまま報告する。

## 事後確認と証拠

実走後に `uv run pytest tests/ -q` を一度実行し、実走前の件数・pass/fail 件数と比較する。手順書・報告書以外は変更しない。報告書には以下を残す。

- scratch fixture の存在・Git top-level・remote 有無・case と DB の repository 整合結果
- allowlist 環境変数の名前と有無のみ（値は一切記録しない）
- 実際の CLI 構文、実走前テスト結果
- 実走1回の日時、対象パス、終了コード、主要出力、認証通過有無、到達点、停止位置とエラー分類
- 事後全体テスト結果と実走前との差
- LIVE-1 の判定、および Step 5 に進むための不足条件

この smoke は合成フィクスチャ上のライブ実行確認に限る。成功しても実証ケース、実セッション由来の証拠、測定改善、または Release Gate 1–4/9 の達成とは扱わず、release readiness も変更しない。
