# Boundary Stage 2 Impl5 報告

## 結論

**未完了。Phase 2〜4 の受入条件は満たしていない。** Phase 0 の追補3採用記録と、ACL/xattr固定契約の合成テスト可能な内部ヘルパーまでは用意したが、probe child、C/S証拠経路、Runner/Engine連携、Phase 4のfatal処理は未接続である。Phase 2〜4のコードを完了扱いでcommitしていない。

## Phase 0

- `BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md` をcommit: `5c95132b00`。
- 委任された採用決定を `BOUNDARY_STAGE2_ADDENDUM3_ADOPTION_20261207.md` に記録してcommit: `4c5ee0bdea`。
- 採用記録はpin、trust manifest、approval、実走authorizationではない。実走authorizationは発行していない。

## Phase 2〜4

### Phase 2 — 未完了

`src/retryloom/replay/host_probe.py` に固定ACL/xattr契約のnative ABI、ACL recipe、xattr名・値、失敗分類、`NativeMetadataRecord`／`MetadataRecord` の検証・解決ヘルパーを追加した。`acl_create_entry`後に更新されたACL handleをflag操作とfreeに使う。`tests/test_host_probe.py` に偽native関数を使う合成テストを追加した。実物のACL/xattr APIは呼び出していない。

ただし、固定 `PROBE_CHILD_PROGRAM_V1`、固定invocation/target catalog、C/S側のfixture・escrow・完全tuple照合、probeの起動・結果の証拠保存には接続していない。実行経路は未成立である。`host_supervisor.py:494-501` の `run_supervisor` は `contract_unsupported` で停止し、`host_boundary.py:566-605` のtransportもprepare/executeを同じ理由で拒否する。

### Phase 3 — 未完了

`HostOperationResult`、`HostLocalFailure`、閉じた結果の封印/accessor、controller-result保存とC/S terminal結合が未実装である。`runner.py` にhost専用入口がなく、既存Engine経路は `engine.py:403-459` で `runner.run`／`runner.run_check` またはローカルcheckを呼ぶ。host operationの結果を既存RunResult/CheckResultへ射影する経路もない。

### Phase 4 — 未完了

host transport・Runner・Engineを結ぶ一方向共有fatal latch、dispatch失効とstrict drainの分離、`finalize_run`／cleanup receipt、quarantine registry、部分reportとStats除外の接続が未実装である。現行 `engine.py:505-516` はowned directoryを無条件cleanupする通常経路であり、host operation結果に基づくquarantine判断ではない。

したがって、追補3 §8 の M2-1〜M2-6、Phase 3追加受入、Phase 4追加受入は未受入である。直接起動迂回路がないことも、Phase 2〜4全体としては未検証である。

## 検証

- `./.venv/bin/python -m pytest tests/test_host_probe.py` → **60 passed in 0.11s**。
- `./.venv/bin/python -m pytest` → **1264 passed in 143.04s**。
- `lsp diagnostics` → `host_probe.py` はエラー0件。`tests/test_host_probe.py` には今回編集していない行52、96〜97にPyrightエラー4件が残る。
- FakeAPIがACL handleを`0x1111`から`0x1234`へ差し替える。回帰テストはACL/entryのflag操作と`acl_free`が更新後handleを使い、旧handleをfreeしないことを確認する。
- 最初の対象テスト実行は `host_probe.py:418-421` の `xattrs_sha256` 内で `IndentationError` を検出した。条件本体の欠落を修正し、対象テストと全suiteを最終コード変更後に再実行して上記結果を得た。
- テストは合成fixtureと偽native関数を使う。macOSのACL/xattr enforcement、OS資格、実配備資格を示さない。native APIの実物実行、canary作成、metadata変更、escrow移動、dispatch、live replay、provider実走はしていない。

## 安全状態・未達

- 実走authorization、pin、trust manifest、approvalは作成していない。
- 実配備がなく `ready=false`、production gateは閉鎖状態のまま。
- 段1受入、Step 5、releaseは **BLOCKED**。
- Phase 2〜4 のコード差分はcommitしていない。追補3に関係する今回の追加は `host_probe.py` と `tests/test_host_probe.py` に残り、既存の未commit変更・未追跡ファイルを破棄・変更していない。

## 推奨する次手

まず固定probe childとC/S側のcatalog・fixture・証拠照合を接続し、Phase 2のsynthetic end-to-end受入を成立させる。その後、`HostOperationResult`からRunner・Engineの共有latch、cleanup/quarantine、部分reportまでを段階的に接続する。現状のヘルパーテストだけを根拠にPhase 2〜4を受入済みとは扱わない。

## 独立レビューの扱い

レビュー担当は `REVIEW_ADDENDUM3_ACL_XATTR.md` と `REVIEW_SUMMARY.md` を作成したと報告した。これらは本実装・報告へ採用せず、変更・削除せず、自分のcommitにも含めていない。

レビューの「ACL外部buffer境界テスト不足」と「1-bit ACL差分テスト不足」は既存テストと矛盾する。`tests/test_host_probe.py:196-203` はACL buffer長0/4096/4097を検査し、`:326-333` は1-bit差分を拒否する。ACL pointer更新後のflag操作とfreeも`:256-326` で検査する。レビューが挙げたgetterのnative error経路の追加カバレッジは未確認であり、Phase 2受入済みの根拠にはしていない。
