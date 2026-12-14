# Retryloom 段2 impl16 実装・判定レポート

**日付:** 2026-12-09  
**既定案の決定:** 所有者は2026-12-09 11:51に設計書§8の全13項目を採用。これは方針・停止条件の採用であり、実値提供、producerの適格性、pin/approval、qualification、deployment/live実施の承認を含まない。

## 1. 結論

- 13項目を `a: 今すぐ実装可能`、`b: 実値が必要`、`c: 追加技術設計が必要` に分類した。複数分類にまたがる項目がある。
- **今回追加できるproducer実装は0件。** 採用済みの停止条件を維持し、実path・commit・UID等も、U4/U7等の閉じていない契約も補わなかった。設計書§6.1も、owner非依存の新しい接続可能producerは確認されていないと明記している。根拠のない拒否テストだけをproducer再開と扱うこともしない。
- production code／testsは編集していない。WIPを含む既存コードのfail-closed境界を保ち、producer不足時は `contract_unsupported` 等で停止する状態を変更していない。
- 対象11 test files **589 passed**、全suite **1762 passed**。詳細は§5。

## 2. 13項目の分類

`b`と`c`は排他的ではない。実値がそろっても技術契約が未確定なら実装開始条件を満たさない。

| # | 採用項目 | 分類 | 残る内容 |
|---:|---|---|---|
| 1 | Owner 1: 専用候補1組、payload外の信頼入口、source候補先行 | b | 対象source/runtime/profile、実配置、commit、UID等を特定する。 |
| 2 | Owner 4: 完全ACL＋mount/firmlink検証、独立登録、unknown拒否 | b+c | 実path・実物メタデータが必要。U5のOS backend詳細も設計する。 |
| 3 | U5: 二層OS backend、仕様未確定なら追加設計・登録なし | b+c | 対象OS・配置が必要。ACL decoderとmount/firmlink APIの確定が必要。 |
| 4 | Owner 5: A3維持、readonly baseline後に別許可positive、適格物未確認なら停止 | b | 実際の専用layoutと適格物が必要。absence契約は変更しない。 |
| 5 | U6: 全node/親と同条件対照を要求、仮値・自動適格化なし | b | 実layout全体と実行identityが必要。A3の判定条件自体は既定済み。 |
| 6 | Owner 2: U1〜U3を個別に全recipeまで閉じ、部分recipeは未完成 | b+c | 候補/runtimeの実値に加え、U1〜U3の各契約が必要。 |
| 7 | U1: 専用alias型＋全作用表、plan未確定なら保留 | b+c | alias候補の実物に加え、全作用matrix・型・上限内planを設計する。 |
| 8 | U2: candidate固有runtime表、exact argv/API/expected未取得は拒否 | b+c | 候補/runtime資料に加え、全argv/API/expectedと失敗条件を閉じる。 |
| 9 | U3: allowanceごとに固定API・necessity/positive/removal/negative | b+c | 対象runtime/allowanceに加え、APIと各対照・cleanupを設計する。空集合でもnegativeは維持。 |
| 10 | Owner 3: 既存channel内の因果設計ができるまでU4停止 | b+c | 対象channel・非秘密traceが必要。同期の因果設計が未確定。 |
| 11 | U4: 同期・expected codeの既定案なし、推測実装禁止 | b+c | 対象実値に加え、同期順序・fatal条件・expected codeを追加設計する。 |
| 12 | Owner 6: v1 fail-closed継続、libprocは研究優先順位のみ | b+c | macOS/build等と実socket候補が必要。API採用は未決で設計が必要。 |
| 13 | U7: family識別力・ABI・新版schema確定まで代替実装なし、error 42保持 | b+c | OS/runtime/trace候補に加え、socket recipeとschemaの追加設計が必要。 |

### 今すぐ実装可能な範囲 (a)

追加producerコードは該当なし。実施可能なことは、既にある保護境界をそのまま維持することだけであり、コード変更は不要だった。具体的には、producer不足時の拒否、qualification前の入口guard、A3のabsence契約、U4未対応、U7の未対応とraw `OSError(42, "Protocol not available")` の失敗扱い、固定catalogと4段階gateを緩めていない。新しいrecipe、登録、pin、trust manifest、approval、authorizationも作成・採用していない。

## 3. 必要な実値リスト (b)

以下は**値を埋める依頼リスト**であり、本ランでは収集・探索・採用していない。秘密・認証情報は対象外。所有者が候補を選んだ後、既存の非秘密資料または対象環境のread-only metadataから取得する。

1. **候補sourceとruntime** — source checkoutの絶対pathとimmutable Git commit（40桁hex）、またはwheelの絶対pathとSHA-256（64桁hex）。対象runtimeの正確な製品名/version、profile IDと既存文書の絶対path/SHA-256。取得元は所有者が選ぶ既存checkout/build成果物とprofile資料。
2. **信頼入口と配置** — launcher/controller/config/trust root、および予定するwork/approval領域の絶対path。実行UID/GID（10進数）と、選択した既存launcher/config等の所有者・mode・NodeIdentity（device/inode/type/nlink/uid/gid/mode）・digest。取得元は所有者指定の配置資料と、選定後に許可された対象のread-only metadata。値がそろってもpin等は別承認なしに作らない。
3. **専用private layoutと実行identity** — 専用root、repo/state/TMP/control/escrowの絶対path、各親path、許可する非秘密node種別。実行euid/gid、関連group（数値と既存membership）。取得元は所有者指定の既存layout資料と対象環境metadata。未存在pathや未知nodeを仮値で補完しない。
4. **OS/runtimeと非秘密観測資料** — macOS/Darwinのversion/build、architecture、選択runtime/version、候補ごとの既存ACL/xattr/mount・firmlink/socket/loader/IPC/sysctl traceの所在と取得条件。取得元は対象環境の既存非秘密診断記録・一次資料。生のACL/xattr等の適格性測定は対象選択と許可が成立した後に限る。
5. **候補に結び付いた対照材料** — U1〜U3のsource/runtime固有資料、U4既存channel trace、U7 socket APIの既存非秘密trace/ABI資料、およびOwner 5/6のbaseline/positive-control用layout候補。取得元は所有者が示す既存の非秘密候補資料。これらは追加設計を代替しない。

## 4. 追加技術設計リスト (c)

- **U1 alias:** 対象作用の完全matrix、専用typed evidence/schema、別名・親子・同一実体等の作用範囲、拒否条件と上限内plan。全作用・対照が閉じるまでは接続しない。
- **U2 runtime:** 候補ごとの完全なargv/API/import・loader/環境表、期待raw/typed resultとfailure code、期限・cleanupを含むpositive/negative契約。
- **U3 allowance:** 各allowanceの固定API、必要性、positive/removal/negative対照、観測型、resource cleanup。空集合でもnegative条件を維持する。
- **U4 同期・expected code:** 既存channel内の因果sequence、producer間の同期点、event ordering/closure evidence、どの欠落・失敗でfatalになるか、exact expected codeとraw値の契約。ACK/sleep等を推測採用しない。
- **U5 OS backend:** 完全ACLの取得・decode・未知ACE/principal/flagsの扱い、二層backendの役割境界、macOS ACLとmount/firmlinkの固定API・version/ABI・path対応・error処理。unknownは拒否し、独立登録条件も閉じる。
- **U7 socket recipe:** 対象socket familyごとの識別力、API/ABI・struct/length/field、option順序と取得時点、raw/schema version、expected typed result、positive/negative対照とerror mapping。`OSError(42, "Protocol not available")`はraw失敗のまま保持し、代替観測へ読み替えない。

**不変条件:** A3のabsence観測契約は変更しない。A0のNULL+ENOENT正規化、未知xattrの無視、実rootへの空ACL設定、absence状態の追加は行わない。既存absence/positive対照も本作業では実行・変更しない。

## 5. テスト結果

実行環境: `/Users/hiroeharuto/試作品/reflex/.venv/bin/python -m pytest`。本作業はproduction code/testsを変更していない。対象テストは変更済みproducer境界およびimpl15からの入口拒否関連を含む11ファイル。

- **対象tests:** `tests/test_controller_observer_audit.py`, `tests/test_host_artifacts.py`, `tests/test_host_boundary.py`, `tests/test_host_deployment_pin.py`, `tests/test_host_evidence.py`, `tests/test_host_evidence_producers.py`, `tests/test_host_policy.py`, `tests/test_host_probe.py`, `tests/test_host_qualification.py`, `tests/test_host_supervisor_ipc.py`, `tests/test_host_operation_issuance.py` — **589 passed in 10.60s**。
- **全suite:** `./.venv/bin/python -m pytest`（pytest `testpaths = tests`）— **1762 passed in 98.14s**。

## 6. 4段階判定・状態維持

| gate | 判定 |
|---|---|
| 段2全体コード受入 | **BLOCKED** — 全producer/recipe/caller/closureが未完了。 |
| mode qualification | provider/checkとも **BLOCKED・未実施**。 |
| deployment採用 | **BLOCKED・不採用**。pin/trust manifest/approval/authorization/登録の作成・採用なし。 |
| live・段1受入・Step 5・release | **BLOCKED・未実施**。 |

`ready=false`、production gate閉鎖を維持する。テストsuite成功はsynthetic/host testの結果であり、native positive、mode qualification、deployment採用、live成功を意味しない。

## 7. 根拠とprovenance

必須設計書 `BOUNDARY_STAGE2_U1U7_DEFAULTS_DESIGN_20261209.md` のSHA-256は `b467c929f1e7967a78c557fe75f611ae2330c0978105c17f14fb6e8c01421230` と一致した。canonical designと追補1〜8は追補8 §0の順序（A8 > A7 > A6 > A5 > A4 > A3 > A2 > A1 > canonical design > stage1）で参照した。impl15報告も参照した。

所有者による全13項目採用の出典は会話由来の指示である（`source_type: conversation-derived evidence`, `date: 2026-12-09`, `status: adopted defaults only`, `path: null`, `sha256: null`）。会話内容や秘密情報は複製していない。採用の範囲は方針・停止条件に限定し、未取得実値や別gateの承認へ拡張していない。
