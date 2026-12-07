# Retryloom 段2 実装9 報告 — 2026-12-08

## 結論

**BLOCKED。pin / trust manifest / approval は作成・採用していない。実物資格要件が未達で、採用前qualificationを起動する production 経路も存在しない。** 失敗を実測値で補完せず、弱いprofileや別filesystemへ切り替えていない。

実装範囲の調査では、候補artifactのschema validatorと合成artifact verifierは存在するが、candidate生成・runtime inventory実測生成・approvalの作成/保存経路は見つからなかった。`verify_host_deployment()` は `locator.synthetic is True` 以外を入口で拒否し、返す `VerifiedDeployment` も `synthetic=True, production_ready=False` と固定する。`run_supervisor()` はその後も `contract_unsupported` で停止する。既存の型・validatorがあることをproduction採用可能と読み替えていない。

## 実測

| 項目 | 実測値 | 判定 |
|---|---|---|
| OS / arch | macOS 15.7.3 / build 24G419 / arm64 | A3の候補OSと一致。これだけではOS適合PASSではない |
| Python ABI | project venv Python 3.14.6、`sizeof(void*)=8` | 固定LP64の一部だけ確認。runtime closure・loader・採用Python契約は未確認 |
| sandbox / observer | `/usr/bin/sandbox-exec` と `/usr/sbin/lsof` は存在 | qualificationでは起動せず、採用Tool identity/versionも未確認 |
| 既定TMPのAF_UNIX path | physical path 56 UTF-8 bytes、固定mapping endpoint 108 bytes | 103-byte上限超過。既定TMPは不適格 |
| 隔離一時rootの長さ | HOME内mode 0700の一時root 30 bytes、対応endpoint 82 bytes、owner=euid、対象file nlink=1 / mode 0600 | 長さ・一部metadataのみ合格。A0不成立のため「適格layout」とは認定しない。終了後の削除を確認 |
| 実ACL getter | 固定 `acl_get_fd_np(fd, ACL_TYPE_EXTENDED)` が `NULL`, errno `ENOENT`。固定A0/A1 recipe bytesは44/68 bytes | **BLOCKED**。A3はNULL+ENOENTをA0へ補完することを禁止 |
| 実xattr列挙 | 固定FD APIが21 bytesを報告。strict parserが未知属性名として拒否 | **BLOCKED**。未知属性を読み飛ばさず、値は読んでいない |
| ACL/xattr enforcement | 最終採用provider/check profileがなく、qualification runnerも `contract_unsupported` で閉鎖 | 未実測。native getter結果やsynthetic testをOS enforcementの証拠にしていない |
| socket evidence export | socket handle/lifetimeはlive registryで確認する設計だが、A4 §3.3は永続raw証拠schemaが未定義と明記 | **BLOCKED**。bool/nullや`accepted=true`から証拠を復元していない |

一時ディレクトリは実験中にだけ作成し、Python `TemporaryDirectory` 終了後に不在を確認した。実HOMEの内容、認証情報、Codex実行、provider dispatchには触れていない。ACL/xattr setterは、A0取得失敗と未知xattrの時点で実行していない。

## 現行コードで確認した経路

- **存在:** 閉じたschema validator（`host_policy.py:621`, `741`, `882`, `1000`, `1036`, `1063`, `1131`, `1160`）、approval parser（`host_policy.py:409-462`）、raw bytesとancestorのno-follow検証（`host_policy.py:1397-1535`）。
- **未実装:** candidate生成、runtime inventory実測生成、独立したproduction locator/manifest pinの登録、approval recordの作成・保存。CLIにもこれらのコマンドはない（`main.py` の現行command群）。
- **production verifierは fail-closed:** `verify_host_deployment()` はsynthetic locatorだけを受ける（`host_policy.py:2208-2211`）。その結果を常にsynthetic/non-readyとして発行し、固定blockerを残す（`host_policy.py:2437-2483`）。
- **全ancestor検査は未完成:** directory/fileのowner、mode、identity、no-followは検査するが、ACL/xattr enforcementとancestor ACL状態は照合しない（`host_policy.py:1415-1435`, `1538-1582`）。
- **qualification経路は閉鎖:** `run_supervisor()` は `contract_unsupported` を返す（`host_supervisor.py:3236-3243`）。`host_probe.is_probe_eligible()` もproduction-ready verifier-issued deployment以外を拒否する（`host_probe.py:20-30`）。
- **socket永続証拠:** A4で現在のschemaではsocket handleの完全なraw evidence exportを定義していないと明記されている（`BOUNDARY_STAGE2_DESIGN_ADDENDUM4_20261207.md:147-159`）。

## 採用判断

採用条件を満たさないため採用しない。具体的な停止理由:

1. A3の対象filesystemでACL未設定状態が `NULL+ENOENT`。A3 §4.1/§9に従い、この状態からA0を推測できない。
2. 新規mode-0600 fileにも未知xattr nameがあり、固定recipeの空xattr初期条件を満たさない。
3. 既定TMPのsocket pathが上限を超過。短い一時rootはpath長だけ測定できたが、ACL/xattr条件を満たさず、永続的な採用layoutとして残していない。
4. provider/checkの最終profileで実ACL/xattr拒否を確認できていない。
5. qualificationのsocket固有証拠を全件export・再照合するschema/経路がない。
6. production verifier・candidate生成・approval作成/保存・全ancestor ACL検証が揃っていない。

hashを自動再計算して期待値に昇格せず、approvalファイル・locator登録・manifest・pinを作っていない。`ready=false`、production gate closedを維持する。

## 残る方式判断・推奨

- **ACL未設定表現:** A3は本版の受入条件を「非NULL A0を取得できる環境」に固定し、それ以外は拒否する。候補は (A) 同じOS/API契約を満たす別のprivate filesystem/layoutで再qualifyする、(B) A0 absence用の別観測API/ABIを新設計する。**推奨: まずAを別qualificationで調べ、成立しなければBLOCKEDを維持。BはA3の契約変更なので、この実装ランでは行わない。**
- **socket証拠:** (A) 新たな閉じたsocket observation recordとexport/照合契約を設計する、(B) 永続採用を拒否し続ける。**推奨: A4が明記した未解決を所有者承認の追補で閉じるまでB。** 現行bool/nullは代替不可。
- **qualification経路:** schema、固定operation matrix、実物条件を変えずにqualification-only driverを有効化するには、専用入口と保存証拠の責務を確定する必要がある。今回確認した現在の `run_supervisor()` は明示的に閉鎖されているため、productionのauth/dispatch境界を迂回するdriverは追加していない。

## 変更・検証・commit

- 実装コードとtestは変更なし。既存のproduction fail-closed条件を取り除くと、未適格のartifactを実行権限へ昇格させるため。
- 対象テスト: `tests/test_host_deployment_pin.py`, `tests/test_host_policy.py`, `tests/test_host_probe.py`, `tests/test_host_boundary.py`, `tests/test_host_supervisor_ipc.py` → **278 passed**。
- 全suite: `./.venv/bin/python -m pytest -q` → **1479 passed in 82.64s**。
- 実装Phase commitなし（qualification blocked）。報告commit: `32729a9319b0254c0f1427a18489fa18d5ed946d`。この後のcommitは報告hash記録のみ。
- `replay --execute` / `--host-auth`、provider dispatch、認証値参照・転送、課金、push、既存データ削除は0。

## 残件

- 段1受入: **BLOCKED**。
- Step 5: **BLOCKED**。
- release / production gate: **BLOCKED**、`ready=false`。
- 実 qualification adoption後のlive replay: **未実施・別工程**。本作業では許可範囲外のまま。
