# Retryloom 段2 — 所有者向け deployment pin / trust manifest 採用手順（ドラフト）

作成日: 2026-12-06  
状態: **採用前ドラフト。独立 deployment pin と trust manifest は未採用。段1受入と release は BLOCKED のまま。**

## 結論

**現行コードでは採用手続きが完結しない。今は approval record を作らず、dispatch を許可しない。** 本書は、必要な実装と候補証拠がそろった後の owner 手順案であり、pin・承認・実走許可ではない。段1 v8 は候補C/OJ-1=Bのprobeを報告したが、独立 deployment pin、trust manifest、別途 live replay 承認は未達である。

本書は `BOUNDARY_DESIGN_20261202.md` §9.3 の Runner/seed/check 統合を実装・受入したものではない。段1受入、release readiness、認証成功、provider実走は主張しない。

## 現行コードと利用可能なコマンド

- `pyproject.toml` は `retryloom = retryloom.main:app` を登録する。`src/retryloom/main.py` のCLIは `init`, `scan`, `learn`, `replay`, `apply`, `stats`。pin、manifest、deployment、approval の作成・採用コマンドは **UNIMPLEMENTED**。
- `replay --case <file> [--repository <path>]` はpreflight。`--execute` はCodex実行と証拠保存を開始し、`--host-auth` はexecute経路で許可名のhost認証値をchildへ渡す。本作業で両flagを使わない。preflightもdeployment採用証明ではない。
- `host_policy.py` には manifest parser、`verify_manifest(root, expected_digest)`、`read_approval_record`、`verify_deployment` がある。manifestは3 componentを照合する。deployment validatorはraw hash、5つのgroup、限定されたidentity bindingまでで、groupの完全schemaやruntime closure全体を検証しない。これらをowner approvalから実行時まで一貫して呼ぶ経路は **UNIMPLEMENTED**。
- `host_boundary.py` はcallerから `supervisor_argv` / `child_argv` を受け取り、`host_supervisor.py` はdeployment pinやsandbox policyを読み込まずsynthetic childを実行する。provider実行に使わない。`host_probe.py` のprobe実装とv8実測は、採用・実走許可の代替ではない。
- 読み取った `src/retryloom/replay` に `host_supervisor_manifest.json` はない。`WORK/source/deployment.json` とapproval recordは設計上の成果物で、現行CLIから作成・採用できない。候補生成、runtime inventory、safe end-to-end verifierは **UNIMPLEMENTED**。

v8の候補C probeはproviderと同じoutbound-IP許可profileで行われ、採取範囲ではTCP socketを検出しなかったという報告である。OSによるnetwork deny、将来の無通信、UDP/AF_UNIX、短命通信の不存在は保証しない。実通信や認証を試さない。

## Owner adoption 手順案

以下は候補生成・安全な検証経路が実装された後に進める。現状では作業を開始せず、recordを作らない。

1. **sourceとlayoutを固定する。** 採用するexact Git commitとsource inventoryを一致させる。v8 reportの過去commit IDやdirty snapshotを代用しない。`source` / `wheel` の一方だけを選び、固定absolute `TRUST_ROOT` とpackage directoryを指定する。無関係なuntracked dataは含めない。
2. **candidate manifestとinventoryを作る。** 現行parserのmanifest fieldsは `implementation_version`, `protocol_version`, `supported_os`, `codex_contract`, `components`。`components` は `supervisor`, `policy`, `sandbox_template` の3つで、対応fileは `host_supervisor.py`, `host_policy.py`, `host_sandbox.sb`。manifestの期待raw hashはapproval recordから独立に固定する。source inventoryはcontroller・verification codeも含め、runtime inventoryはOS/build/arch、Python、`/usr/bin/sandbox-exec`、native Codex、Git、shell、check tool、必要closure/resourceを実測する。過去の値を今回のpinに流用しない。
3. **final deploymentとprobe evidenceを作る。** `WORK/source/deployment.json` にversion 1の `identity`, `platform`, `policy`, `execution`, `administration` groupをすべて記入する。source/manifest/runtime/policy/profile/config/allowance/probe-suite hashes、固定PATH、model、auth方式 `CODEX_API_KEY`、check ID/argv、seed/run 1800秒・check 60秒をbindする。未確定のclosureやallowance、空欄、仮hashがあれば停止する。秘密値はartifact、hash、receipt、logに入れない。
4. **final bytesのprobe receiptを検証する。** receiptはdeployment/policy/runtime/layout/suiteに結び付け、`auth_forwarded=false`, `provider_dispatched=false`, `external_communication_observed=false`, `fixture_cleanup_complete=true`, `passed=true` を要求する。必須結果に `fail` / `unverified` がなく、外側canaryとroot identityも一致すること。過去receiptやreportの本文だけを別deploymentに転用しない。
5. **ownerが独立照合してから採用する。** 先にpath/owner/mode/link/ancestor identityを確認し、raw bytesのhashをcandidate manifest/deploymentと独立比較する。macOSの `shasum -a 256 <absolute-paths...>` はhash測定に使えるが、symlink/TOCTOU/権限検査や採用を代替しない。差分があれば停止する。

approval recordはversion 1で `approval_id`, `schema_version`, `approved_by`, `approved_at`, `trust_root`, `layout_mode`, `source_inventory_sha256`, `deployment_path`, `deployment_sha256`, `supervisor_manifest_sha256`, `review_evidence_sha256` を持つ。deployment hashはraw bytes。recordはdeployment外のowner-controlled locationに別操作で保存する。提案場所は `~/.config/retryloom/host-approvals/<approval_id>.json` だが、実際のcanonical absolute pathを信頼済み設定に固定し、environment `HOME` 等から選ばない。directoryは0700、record/deploymentは0600 single-link regular fileとし、全ancestorを確認する。**現在このrecordの生成・保存・全ancestor検証はUNIMPLEMENTEDであり、本書では作成しない。**

## Stop conditions と rollback

次のいずれかで候補をBLOCKEDにする。hashを自動再計算して期待値に採用したり、弱いprofileや別runtimeへfallbackしない。

- source commit/inventory、layout、fixed trust root、descriptor/manifest/approval/evidence hashの不一致・欠落・循環pin。
- symlink、hardlink、special file、unsafe owner/mode/ancestor、または採用前後のbytes/path identity変化。
- runtime/closure/allowance/fixed PATH/OS build/check argvが未pinまたは実測不能。
- probe失敗・unverified・receipt保存失敗・canary変化・cleanup未完了・auth/provider dispatchあり・通信観測unknown/true。
- escaped process、stop/pipe/evidenceの不完全、approval recordや保護祖先の独立検証不能。

`host_supervised_pgid_v1` はPGID停止契約であり、process tree全体の停止保証ではない。escaped processの検出はbest effort。検出時はquarantineして後続dispatchを止め、未検出を全子孫不在の証明にしない。

現状、adoption済みdeploymentもproduction live pathもなく、実行可能なrollback commandは **UNIMPLEMENTED**。将来の更新ではdispatch停止・active lease失効後、新しいrootに一式を作り直す。旧deploymentはin-place変更せず、自動fallbackもしない。rollbackはownerが過去の承認済みdeploymentを明示選択し、source/deployment/manifest/runtime/profile hashと環境identityを再照合した場合だけ行う。不一致ならBLOCKEDのままにする。

## Adoption後の acceptance table 更新

後日、別途許可された報告更新でv8履歴を保持したままdated addendumを追加する。秘密path/auth値は表に載せない。

| v8 row | 採用後の扱い |
|---|---|
| 独立 deployment pin / trust manifest | owner approvalとraw bytes、source inventory、manifest componentの独立照合が完了した行だけをadoptedにする。未実装のvalidatorやhash一覧だけなら未達のまま。 |
| OJ-1=B probe | v8実測は履歴として残す。新deploymentは同じdeployment/profile/runtime/layout/suiteにreceiptがbindされた場合だけpass。 |
| 別途実走承認 / live replay | adoptionとは別の明示承認を別行に記録する。本書では未承認・未実施。 |
| 段1受入 / release | pin/manifest採用だけではBLOCKEDのまま。残る受入条件を別々に確認した報告でのみ再判定する。 |

§9.3のRunner/seed/check統合、direct provider起動経路の除去、required check隔離、argv/cwd/state/input binding検査は別の未完了項目として追跡する。

## Live replay は別承認

本書はlive replay、provider dispatch、認証値の参照・転送、billing、pushを許可しない。`replay --execute` と `--host-auth` を使わない。将来のlive replayには、採用済みdeploymentに結び付く別のowner承認と新しいpreregistration / CP0–CP3が必要である。対象case/task/base commit/model/layout/timeout/checks/auth方式とapproval/deployment/source/manifest/probe receiptを限定する。現在のCLIがhost-supervised経路を使うと証明できない限り実行しない。

## 根拠

- `BOUNDARY_STAGE1_DETERMINATION_20261204.md` §2–4、§3.5–3.6: approval chain、deployment、probe、停止条件。
- `BOUNDARY_DESIGN_20261202.md` §2.1–2.4、§9.3: pin更新、rollback、Runner/seed/check分離。
- `BOUNDARY_STAGE1_V8_REPORT_20261205.md` §1、§3–4: 候補C/OJ-1=B probeと、pin/manifest/live承認/段1受入の未達。
- `src/retryloom/main.py`, `cli_workflows.py`, `replay/host_policy.py`, `host_boundary.py`, `host_supervisor.py`, `host_probe.py`, `pyproject.toml`: 現行CLIと実装状態。
