# Retryloom 段2 impl26 報告 — design4 Slice U5-R3

## 結論

**Slice U5-R3は未完了、対象 `/Volumes/RL` は `unresolved`。** impl25は未完了で終了し、`/Volumes/RL` のlstat属性だけを見てACL観測・参照確認・保存・再検証・テスト・報告を行っていなかった。本implではその未検証変更を監査し、root==targetの合成経路を修正して試験した後、選択済みexact pathをreadonly観測した。ACL取得はfilesystem rootでNULL＋ENOENTとなったため、設計どおりそこで停止した。`/Volumes` と `/Volumes/RL` は観測していない。

## 対象・出典

- target: `/Volumes/RL`、期待role `V`、`root_path == registered_path`。
- 研究出力: `/Users/hiroeharuto/muse/retryloom-boundary-impl/research/impl26-u5-r3-002`。
- 比較元source OID: `d6f3914d560da4e32f83b6db8a59ef33a9eb2284`。
- 実行reader: `src/retryloom/replay/u5_research.py`、SHA-256 `dfed4e0616ec52d149fac7fe29f61033a4894dea7ed2d405bb79d016160c46f4`。source OIDは比較元であり、実行reader bytesやcollector identityの代用ではない。
- A0/A1はmacOS 15.7.3 / build 24G419 / arm64、Python 3.14.6、`/usr/lib/libSystem.B.dylib` で今回メモリ内構築した。A0は44 bytes、SHA-256 `cf30a0fb0558451a58479c98595d7419245dfb0f2937d8fb0f6921da355ff0f2`。A1は68 bytes、SHA-256 `d70a36f03212442192c9cf6dd46203f41cdd0b6bd6438e2876517d5c3fee527c`。impl24の値と全bytes一致し、各API callはreturn=0 / errno=0（`acl_init`はnon-NULL）だった。call一覧とraw bytesは非公開の `native-references.json` に保存した。

## 実装・合成確認

- `split_registered_path` の未定義 `prefix` を修正し、rootとregistered pathが同じ場合は空の相対component列を返す。
- 同一root/targetのnodeをregistered roleとして生成し、validatorも同じrole規則で検査する。`V` targetは観測mountpointがtarget pathと一致することを要求する。
- node findingによる停止前に当該componentのmount identity差を記録する。未解決findingがあれば下位componentへ進まず、観測済みrawとbefore/afterを保持する。
- root==target合成testでは、対象nodeをregistered roleで記録し、親からのmount境界を `transition-observed / unresolved` として停止する。合成ACL NULL＋ENOENT caseでも当該ancestor以降を観測しない。
- 変更前の専用testは `prefix` 未定義が原因で31 failed、102 passed、31 errorsだった。最後のコード変更後は専用test全件が通過した。

## 実host readonly観測

観測recordはfilesystem root node（component index 0）で停止した。before/afterの `acl_get_fd_np` はreturn=`null`、errno=`2`（ENOENT）で、A0・ACLなしへ補完していない。このcallにraw ACL bytesは存在しないためACL raw fileは作成していない。root nodeには別途 `REALDEVID differs from fstat st_dev` も記録されている。

- 判定: **unresolved**。
- 停止node: component 0 `/`、role `system-ancestor`。
- 未観測: `/Volumes`、`/Volumes/RL`、およびその下位componentのACL・mount・firmlink metadata。
- 出力先は新規作成し、directory mode `0700`、files mode `0600`。JSON、TSV、取得できたraw、A0/A1参照recordを保存した。
- 別の検証呼出しでJSON/schema、digest、TSV projection、raw集合、および保存recordからのACL再構築を検査し、`same_observation=true` で通過した。これは保存済み範囲の整合性確認であり、未観測nodeを補わない。

## 検証と維持状態

検証: `cd /Users/hiroeharuto/試作品/reflex && .venv/bin/python -m pytest tests/test_u5_research.py -q` → **164 passed in 0.79s**。最新のreader validatorで保存済みrecordを別呼出しにより再検証し、`decision=unresolved`、`node_count=1`で成功した。`collect_target` / artifact writer / validatorの別の直接caller test fileは見つからず、この専用test fileが該当callerを網羅する。

`ready=false`、production gate閉鎖、段2全体・mode qualification・deployment採用BLOCKED、段1受入・Step 5・release・live replay BLOCKED／未実施を維持する。mode qualification・deployment採用・段1受入・Step 5・release・live replayは実施していない。禁止されたlayout作成、ACL変更、R4、FilePin、registration、dispatch、認証、課金、削除・原本上書き、公開、commit・pushも実施していない。
