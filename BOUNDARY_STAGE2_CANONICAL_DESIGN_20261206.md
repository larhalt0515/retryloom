# Retryloom 段2 — runtime inventory・policy/profile・deployment 検証の canonical 確定案

作成日: 2026-12-06  
状態: **設計確定案。実装・配備値の採用・実走承認ではない。段1受入、Step 5、release は BLOCKED。**

## 0. 決定の範囲と読み方

本書は、段2準備ランが実装者の裁量にできなかった信頼入力の schema、検証順序、起動経路を定義する。規範語「必須」「拒否」は、本案を採用して実装する場合の契約である。所有者が2026-12-06に指示したのは、この設計作業であり、本書に新設した個々の方式や実物の hash を採用済みとはしない。

**実装を始められる範囲と、配備を有効にできる範囲を分離する。** §1–§10に従う parser、validator、固定起動、Runner 統合は、実物 pin がなくても合成 fixture で実装できる。実物の未採取値は空欄・仮 hash・`verified=true` で代用せず、実配備の検証を拒否する。provider dispatch、認証値の参照、live replay は別承認が必要である。

### 0.1 維持する契約

| 根拠 | 維持する内容 |
|---|---|
| 限定PGID追補、canonical DECISIONS | `host_supervised_pgid_v1`。停止保証は自分が作った PGID 内だけ。離脱検出は best effort、検出したら後続 dispatch を停止する |
| OJ-1=B 所有者決定 | seed/run の固定・非秘密 probe は provider と同じ outbound-IP 許可 profile。無通信観測は通信禁止保証ではない。check は network deny |
| 候補C追認 | probe の Codex nested 経路要求を撤廃。supervisor → sandbox-exec → 固定 probe 子で検証する。provider の任意 argv 変更や sandbox bypass の承認ではない |
| 段1確定案 | 独立 approval、raw-file hash と canonical-object hash の区別、一回限り live lease、strict IPC、秘密を含めない receipt |
| 原本 §4・§9.3 | seed/run/check を同じ supervisor 経路へ接続。旧 host 直接起動は削除。seed は非 ephemeral、run は ephemeral、check は別 lease |

v8 の「§7.2・OJ-1=B 充足（候補C形・追認済み）」は過去の限定された実測として保持する。新 deployment の完成 profile、独立 pin 採用、native Codex の実ツール動作を、その6 canary の結果から推定しない。

### 0.2 方式比較と本案の選択

| 案 | 前提・危険 | 変更コスト・追加部品 | 本案 |
|---|---|---|---|
| 現行5 group の dict を部分検証し、見つかった runtime を採用 | caller の自己申告と未知 key が実行権限を増やす | 少ないが信頼境界が閉じない | 不採用 |
| 閉じた artifact 群、独立 raw pin、固定2 profile、決定的 binding | 配備作業者が必要 closure と profile をレビューできること。できなければ停止 | validator と固定 bootstrap を追加。動的 policy 言語は追加しない | **選択** |
| root daemon・署名配布・汎用 policy compiler を新設 | 新しい権限境界と運用主体が必要 | 本依頼を超える | 不採用 |

profile の権限記述を実行時に合成する汎用 DSL は作らない。レビュー済み SBPL bytes を固定し、生成処理は決定的な bytes 結合と検証済み `-D` parameter の構築に限定する。閉じた JSON schema だけで SBPL の意味まで証明できるとはしない。意味の対応は固定 code/template のレビューと正負試験を採用条件にする。

## 1. 全 artifact 共通の型・hash・安全な読取り

### 1.1 型規則

以下の object の field は、**列挙したものだけ、すべて必須**。任意 field はない。`T|null` は省略ではなく明示 null。未知 key、重複 key、未知 enum/version、暗黙 default、空文字による未確定表現を拒否する。

`Digest`、`ID`、`Text`、`Path`、`U32`、`U64`、`B64` は段1確定案 §1.1を引き継ぐ。bool は整数として受け付けず、負のゼロ・小数・指数・NaN/Infinity・BOM・孤立 surrogate を拒否する。JSON depth は root=1で16以下。ファイル JSON は object 1個、末尾 LF は0または1個のみ、前後の別 JSON は不可。IPC は従来どおり LF 必須の1行である。

追加する型:

| 型 | 定義 |
|---|---|
| `RelPath` | 1..4096 UTF-8 bytes。相対、非空、`/`区切り。空要素、`.`、`..`、NUL/制御文字、先頭/末尾 slash、backslash を拒否。Unicode 正規化しない |
| `Arg` | 1..4096 UTF-8 bytes、NUL/CR/LF/制御文字なし。shell 展開しない文字列。argv は1..128要素、全 UTF-8 bytes 合計32,768以下 |
| `UTC` | 実在する UTC日時 `YYYY-MM-DDTHH:MM:SSZ`、うるう秒不可。監査用であり deadline には使わない |
| `UUID` | 小文字 hex の `8-4-4-4-12` 表記 |
| `Role` | `controller` / `supervisor` / `provider` / `check` / `probe` / `observer` |
| `Access` | `read_data` / `read_metadata` / `map` / `exec` |
| `ArtifactRef` | `{path: Path, sha256: Digest, bytes: U64}`。bytes は対象種類の上限以下、空を許すのは明記した raw fragment だけ |
| `NodeIdentity` | `{device: U64, inode: U64, owner: U32, group: U32, mode: U32}`。inode>0、mode は permission/special bits 0..4095 |
| `FilePin` | `{path: Path, identity: NodeIdentity, nlink: 1, bytes: U64, sha256: Digest}`。regular file のみ |

配列は各節の上限を適用する。集合は重複不可・指定 key の Unicode code point 昇順。argv、PATH、check 実行順、依存の観測順は意味があるのでソートしない。異なる spelling が同じ filesystem object を指す alias、case/Unicode の衝突も拒否する。

上限は JSON 読込み前・展開中に適用する。approval/manifest 各64 KiB、deployment/policy/config/allowance/probe-suite 各1 MiB、source/runtime inventory 各16 MiB、review-evidence 各4 MiB、SBPL 各1 MiB。個別 runtime file は16 GiB以下を64 KiB以下の chunk で hash、inventory 全体の file bytes 合計は256 GiB以下。全量をメモリに保持しない。上限は新規設計値であり、超えたら明示的な新版設計まで BLOCKED。

### 1.2 hash の区別

| 記号・用途 | 対象 |
|---|---|
| `Hfile` | 開いた FD から取得した**全 raw bytes**。JSON の空白・LFも含む |
| `Hobj` | 段1確定案 §1.7の canonical UTF-8、sorted keys、compact separators、末尾 LFなし。型・条件を検証した後だけ計算 |
| `source_identity_sha256` | source-inventory.json の `Hfile`。Git commit hashではない |
| `runtime_inventory_sha256` | runtime-inventory.json の `Hfile`。entry の hash一覧だけを再正規化したものではない |
| `policy_sha256` | §5.4の**実効 policy binding**の `Hobj`。profile file hashでも policy.json hashでもない |
| request / input / check / receipt | 段1確定案の `Hobj`。prompt/task/output だけは元 bytes の SHA-256 |

同値 JSON の空白差は object binding には影響しないが、file pin は変わる。秘密値、その hash、通常認証ファイルの bytes は全 artifact から除く。approval record は実物の所有者採用が trust anchor であり、自分の hash を内包しない。

### 1.3 安全な file/ancestor 検査

1. 信頼済み locator の絶対位置から、全 path component を directory FD 基準で開く。各段を `lstat`/no-follow と開いた FD の `fstat` で照合する。通常 symlink、hardlink regular file、special file、未登録 mount/alias は拒否する。
2. artifact は owner=euid、group/other writeなし、private JSON/profile/control は0600、private directory は0700。source の実行 file は0500/0700または非実行0400/0600。runtime は owner=0または採用時euid、mode とidentityが pin 完全一致、group/other write、setuid/setgid、書込みを付与する ACL を拒否する。ACL を安全に判定できない対象も拒否する。
3. 祖先は owner=0またはeuid、group/other writeなし。sticky bitだけを例外にしない。実配備の root は `/private/tmp` のような共有 writable ancestor の下に置かない。v8 の一時 fixture を実配備 root として再利用しない。
4. open前/読取り後/起動直前の device/inode/type/owner/group/mode/nlink/size/mtime_ns/ctime_ns と path の指す object を照合する。期待 hash と比較してから内部 path を解釈する。descriptor の content を hash一致前に import/exec/探索の指示へ使わない。
5. 検証済み bytes と FD/identity を保持する。起動までに変更があれば失効、失敗値を期待値へ保存しない。全 metadata一致だけで mutable bytes が同じと推定せず、execute 前にも必要な raw hash を照合する。時間に収まらなければ期限を延ばさず停止する。

OS firmlink は通常 symlink と別物で、§3.4の限定対応だけを許す。root・同一UIDの外部攻撃者が controller と承認記録を同時に改変する攻撃、同一UIDによる全 TOCTOU の排除は保証外。「実行中に trusted 配備を更新しない」が前提である。

## 2. 固定配置・source inventory・trust manifest

### 2.1 locator と循環しない pin 関係

実行する controller と、独立 approval の canonical absolute path は、所有者が固定した起動設定から与える。任意 CLI/env/case/worktree の値で変更できない。`~`や環境 HOME から実行時に探索しない。未登録の locator は `deployment_unapproved`。

```text
所有者が採用した固定 controller と独立 approval
  ├── source-inventory.json の raw hash ── controller/検証器/全 package code
  ├── deployment.json の raw hash
  │     ├── manifest ── supervisor/policy/protocol/probe/template
  │     ├── runtime inventory ── file/tree/OS backing artifacts
  │     ├── policy ── frozen SBPL/config/allowance/probe suite
  │     └── 入力 registry ── task/base/checks/比較設定
  └── review-evidence.json ── 最終 deployment に対する採用前検証
```

review-evidence は deployment を参照するが、deployment は review-evidence、receipt、approval を参照しない。source inventory は自分自身、manifest、deployment、policy descriptor、inventory、approval、receipt を収録しない。**実行 code と source template は収録する**。manifest と source inventory の重複 component hash は一致必須。manifest を source inventory に入れて hash循環を作らない。

固定位置の設計値:

| artifact | 位置 |
|---|---|
| deployment | `WORK/source/deployment.json`。WORKは採用時に固定、run stateではない |
| source inventory | `TRUST_ROOT/source-inventory.json` |
| runtime inventory | `WORK/source/runtime-inventory.json` |
| policy/allowance/config/probe suite | `WORK/source/{policy,allowance,config,probe-suite}.json` |
| frozen profile | `WORK/source/profiles/{provider,check}.sb` |
| mode fragment | `WORK/source/profiles/{provider,check}-mode.sb` |
| review evidence index | approval fileと同じprivate directoryの `<approval_id>.review.json` |
| source package directory | source: `TRUST_ROOT/src/retryloom/replay`、wheel: `TRUST_ROOT/retryloom/replay` |
| manifest | 上記 package directory の `host_supervisor_manifest.json` |

wheel は専用展開rootとし、環境の site-packages を丸ごと TRUST_ROOT としない。source/wheel の混用、layout の自動推定は禁止。runtime が source/controller に読取り許可を与えてはいけない。supervisor が自身の code を sandbox の外で読むことと、child が読める範囲を区別する。

### 2.2 SourceInventory（新規 version 1）

全 field:

| field | 型・意味 |
|---|---|
| `schema_version` | 整数1 |
| `layout_mode` | `source` / `wheel` |
| `git_object_format` | `sha1` / `sha256` |
| `git_commit` | 前者40/後者64文字の lowercase hex、完全 commit OID |
| `package_root` | `RelPath`。sourceなら `src/retryloom`、wheelなら `retryloom` |
| `files` | 1..65,536個の SourceFile、relative_path順 |
| `build_artifact` | `ArtifactRef\|null`。sourceならnull、wheelなら採用wheel原bytes |
| `build_provenance` | `ArtifactRef\|null`。sourceならnull、wheelなら下記BuildProvenance |

SourceFile は `{relative_path: RelPath, bytes: U64, sha256: Digest, executable: Bool}`。全 `package_root` 以下の regular file と `pyproject.toml` を収録し、manifestと `__pycache__`/`.pyc`/`.pyo` は除外する。除外cacheは存在自体を禁止し、controller/supervisorは `-B` で起動する。wheel の `pyproject.toml` は承認された source commit のものを root に別途固定する。package に列挙外 file/dir entry、symlink、plugin/import path があれば拒否する。空 directory は root以外を許さず、directory集合は files の祖先集合から導出する。

source mode は全収録 bytes をその exact commit の tracked blobs と照合する。dirty snapshot を採用しない。wheel mode はwheel bytes、展開file全件、exact source commitとの build provenance を review evidence で照合する。wheel の再現ビルド一致がなければ、その保証を主張しない。commit名だけから展開bytesを信頼しない。controller の外部 Python package/stdlib/extension は source inventory ではなく runtime inventory の controller role に必須とする。

BuildProvenanceは `{schema_version: 1, source_commit: Text, git_object_format: "sha1"|"sha256", wheel_sha256: Digest, builder_runtime_sha256: Digest, build_log_sha256: Digest}`。source_commit/object_formatは本inventoryと一致、wheel_sha256はbuild_artifactの実bytesと一致する。builder/runtime/logのdigest参照は§6.4の証拠storeで解決する。これはレビューされたbuildの出所であり、再現ビルドの証明ではない。

### 2.3 Manifest（新規 version 2）

全 field は `{schema_version: 2, implementation_version: ID, protocol_version: "retryloom-host-supervisor/2", supported_os: ["darwin"], codex_contract: "host_supervised_pgid_v1", components: Components}`。

Components は次の5 keyだけで、各値は Digest: `supervisor`→`host_supervisor.py`、`policy`→`host_policy.py`、`protocol`→`host_protocol.py`、`probe`→`host_probe.py`、`sandbox_template`→`host_sandbox.sb`。固定相対位置以外を manifest から指定させない。新しい helper を将来追加するなら manifest/schema を更新し、未検証 sibling import はしない。

現行3 component manifestでは、standalone supervisorが読む protocol と probe の直接 pin が不足する。本案では5 componentへ clean cutoverし、旧形式を production verifier で受理しない。source inventoryも同じ5実体を独立に含む。implementation versionは挙動変更ごとに更新し、合成 fixture の旧 version と production を混同しない。

## 3. RuntimeInventory（新規 version 1）

### 3.1 top-level と entry schema

| field | 型・条件 |
|---|---|
| `schema_version` | 整数1 |
| `platform` | `Platform = {os: "darwin", product_version: Text, build: Text, arch: "arm64"}`。実観測と完全一致 |
| `files` | 1..65,536個の RuntimeFile、id順 |
| `directories` | 1..65,536個の RuntimeDirectory、path順 |
| `trees` | 0..128個の RuntimeTree、id順 |
| `tools` | 1..128個の Tool、id順 |
| `os_cache` | `OSCache\|null` |
| `firmlinks` | 0..128個の Firmlink、logical_prefix順 |
| `closure_evidence` | ArtifactRef。§3.3の閉じた ClosureEvidence |

RuntimeFile の全 field は `{id: ID, pin: FilePin, roles: List<Role,6>, access: List<Access,4>, required_by: List<ID,128>}`。roles/access は非空の昇順集合。required_by は Tool IDまたは別 RuntimeFile IDの非空集合、参照は全件解決し、各 file は toolから到達できなければ拒否する。循環依存は許すが、未到達の不要 file は許さない。tool本体の required_by は自身の Tool IDを使う。fileに write permissionを付与する欄はない。

RuntimeDirectory は `{path: Path, identity: NodeIdentity, roles: List<Role,6>, purpose: "traverse"|"sealed_tree"}`。全 file/tool/tree と、それらの全祖先の検査対象を列挙する。traverseは当該 directory の metadataだけで、file内容や子孫全体の metadataを許可する意味ではない。file/tree に必要のない directory grant は拒否する。

RuntimeTree は `{id: ID, root: Path, roles: List<Role,6>, file_ids: List<ID,65536>, directory_paths: List<Path,65536>}`。各リストは昇順集合、file_idsは非空。rootはdirectory_pathsに含める。root以下を no-follow で完全列挙し、files/directoriesと**完全一致**させる。未知entry追加、削除、hash/metadata変更、symbolic/hard link、special fileがあれば拒否。tree相互の重複・包含を拒否する。tree内ファイルにも個別 hash が必要で、directory hashだけで代用しない。

`subpath` grantを許せるのは、この sealed treeとcurrent repository/stateだけである。`/System`・`/usr/lib`・`/Library`・`/opt/homebrew`・`/private/etc`全体、通常HOMEを「runtime」と一括許可しない。OS cacheに収録される logical resource は§3.4で別管理する。

### 3.2 Tool と役割

Tool の全 field は `{id: ID, file_id: ID, version: Text, roles: List<Role,6>, version_evidence: ArtifactRef}`。file_idは execを含む RuntimeFileに一致し、rolesもそのsubset。version_evidenceは `{schema_version: 1, tool_id: ID, file_sha256: Digest, observed_version: Text, method: "offline_version_output"|"package_metadata", evidence_sha256: Digest}`。version文字列の自己申告だけでは起動権限を与えず、実体hashを主根拠とする。

必須 Tool IDは `python`, `sandbox_exec`, `native_codex`, `git`, `shell`, `socket_observer`。check/probeに別実行物が必要なら追加IDを登録し、対応schema内のID参照で使う。Pythonはcontroller/supervisor/check、sandbox_execはsupervisor、native_codexはprovider、git/shellは必要なcontroller/provider/check/probe、socket_observerはobserverとして、実際の利用に応じたrolesを非空で指定する。controllerとsandbox内で同じ fileを使うことは許すが、roleごとの grantは別に評価する。

`native_codex` はnative Mach-Oの採用実体のみ。Node wrapper、`codex.js`、PATH同名binaryへの置換は拒否する。version取得のために通常の準備フローで未検証binaryを起動しない。採用前の明示offline測定でversion evidenceを作り、実行時はhashを検証する。未知versionの自由な互換扱いはしない。

固定 PATH は、§4の順序付き directory列。各directoryはinventoryで検証済み、通常HOME/child writableではない。PATHにあるだけで実行物は信頼されない。supervisor/check/probe/observer/Git起動は Tool参照から得た絶対pathだけを使う。providerが起動するshell/toolのexec/read許可もruntime集合に限定し、PATH全体をgrantしない。課題内の新しい実行物を直接execする権限は本版では与えず、登録interpreterから課題codeを読む方式に限定する。

### 3.3 closure の証拠と採用述語

ClosureEvidence の全 field:

`{schema_version: 1, platform: Platform, subjects: List<ClosureSubject,65536>, offline_results: List<ClosureResult,128>}`。

- ClosureSubject: `{file_id: ID, dependency_ids: List<ID,128>, reason: "static_dependency"|"stdlib"|"extension"|"public_resource"|"tool_root", evidence_sha256: Digest}`。file集合と完全一致。dependency_idsはRuntimeFileの既知ID。
- ClosureResult: `{test_id: ID, status: "pass"|"fail"|"unverified", evidence_sha256: Digest}`。固定ID集合は `controller_imports`, `supervisor_imports`, `provider_local_startup`, `check_runtime`, `probe_runtime`, `observer_runtime`。すべてpassが採用条件。

静的 load依存、Python import/extension、公開certificate/locale/timezone等のresourceを列挙し、非秘密offline経路と権限除去試験で裏付ける。実行ログに出たpathを自動追加しない。通常config、秘密store、controller source/evidenceをchild closureに含めない。登録workloadのclosureであり、任意import成功やprovider通信成功を保証しない。

`provider_local_startup` は候補C下で認証なし・provider dispatchなしに確認できるstartup範囲だけ。Codex内部toolのnested適合や認証成功を含めない。確認できる経路がなければunverifiedで配備採用を止める。閉じた検証器の実装は、この実物証拠が未取得でも進めてよい。

### 3.4 OS shared cache・framework・firmlink

OSCache の全 fieldは `{method: "raw_cache_set_v1", cache_uuid: UUID, backing_file_ids: List<ID,128>, images: List<CacheImage,65536>}`。backing_file_idsは非空の昇順集合で、RuntimeFileの実在regular fileを指す。main cacheと全subcacheを**完全列挙**し、全 raw bytesをpinする。CacheImageは `{logical_path: Path, image_uuid: UUID, roles: List<Role,6>, access: List<Access,4>, cache_file_ids: List<ID,128>}`。logical_path順、read/map等の必要なmodeのみ。cache_file_idsはそのimageのmappingを含む全backing fileの非空昇順集合で、複数subcacheにまたがるimageを単一fileへ縮めない。diskに存在しないdylibの架空FilePinを作らない。

検証器は、hash一致したcache header/image table/subcache tableを**parseのみ**してUUID・image名・backing membershipを照合し、稼働OSのbuild/archおよびloaderが選ぶcache identityと一致することを独立に確認する。format未対応、cacheの所在/稼働identityを確認不能、読取り不能、subcache漏れは `runtime_unpinned`。文字列検索・OS buildだけ・callerが付けたUUIDだけでは合格にしない。具体的なcache format対応は実装時の資料照合対象であり、未対応を許すfallbackはない。`os_cache=null`は実行closureにcache内resourceが一切なく、それをclosure evidenceで確認できた場合だけ許す。

Firmlinkは `{logical_prefix: Path, physical_prefix: Path, mapping_file_id: ID, logical_identity: NodeIdentity, physical_identity: NodeIdentity}`。mapping_file_idは採用OSの実在mapping artifactのFilePin。OS対応関係・実際のfilesystem identityを照合する。prefixの重複/循環/任意redirectは拒否する。path spellingはcanonicalなphysical側に統一し、logical側を使うのは明示したOS resource照合だけ。通常symlinkをこの欄へ登録して許可することは不可。

**未測定値は schema の未決ではない。** cache/OS対応を安全に観測する実装が未完成ならそのplatformを拒否する。rootless同一UIDという前提を、sealed OSや暗号学的attestationの保証に読み替えない。

## 4. Deployment（閉じた version 2）と独立 approval

### 4.1 approval

既存 approval version 1の11 fieldを維持する。`approval_id: ID`, `schema_version: 1`, `approved_by: Text`, `approved_at: UTC`, `trust_root: Path`, `layout_mode: "source"|"wheel"`, `source_inventory_sha256: Digest`, `deployment_path: Path`, `deployment_sha256: Digest`, `supervisor_manifest_sha256: Digest`, `review_evidence_sha256: Digest`。

approved_by/approved_atが書かれているだけでは採用にならない。固定 locatorを所有者が別操作で登録していることが入口条件。候補生成器・通常runtimeはapprovalを作成/更新できない責務に分ける。本ランではそのファイルも登録も作らない。

### 4.2 Deployment 全 field

rootは `{schema_version: 2, identity: Identity, platform: PlatformGroup, policy: PolicyGroup, execution: Execution, administration: Administration}`。5 groupを維持し、各groupを閉じる。

| 型 | 全field |
|---|---|
| Identity | `implementation_version: ID`, `protocol_version: "retryloom-host-supervisor/2"`, `contract_id: "host_supervised_pgid_v1"`, `layout_mode: "source"\|"wheel"`, `trust_root: Path`, `source_inventory: ArtifactRef`, `source_inventory_sha256: Digest`, `supervisor_manifest: ArtifactRef`, `supervisor_manifest_sha256: Digest` |
| PlatformGroup | `os: "darwin"`, `product_version: Text`, `build: Text`, `arch: "arm64"`, `runtime_inventory: ArtifactRef`, `monotonic_clock: "same_host_monotonic_ns"` |
| PolicyGroup | `descriptor: ArtifactRef` |
| Execution | `path_entries: List<Path,32>`, `model: Text`, `provider: "openai"`, `auth_names: ["CODEX_API_KEY"]`, `checks: List<Check,32>`, `inputs: ArtifactRef`, `limits: Limits`, `codex_argv_contract: "exec_workspace_write_v1"` |
| Administration | `work_root: Path`, `control_root: Path`, `evidence_root: Path`, `approval_directory: Path`, `normal_home: Path`, `normal_codex_home: Path`, `run_parent: Path`, `seed_repository: Path`, `seed_state_root: Path`, `seed_git: Path` |

重複したsource/manifest digestはArtifactRef.sha256、approval内値、実bytesの全てと一致させる。runtime platformとPlatformGroupも完全一致。source inventoryのlayout/trust配置、deploymentの配置とwork_rootも§2.1と一致。path_entriesは非空・重複なし、join(`:`)した値がRequest.layout.fixed_path。

Administrationは相互の役割を検証する。control/evidence/approval/source/policyはchild writableの外。seed_repository=`work_root/repository`、seed_state_root=`work_root/seed-state`、seed_gitはcontroller管理のbare seed。run_parentはowner-only、run/checkはそこに作るfresh `retryloom-replay-*`。normal_homeはWORKを含んでもよいがHOME全体grantを作らない。normal_codex_homeは保護対象の識別のみで内容を開かない。control/evidenceは互いに非包含、run_parent/seed rootsと非包含。other-run rootはcontrollerのlive registryから双方で照合する。

Checkは `{id: ID, argv: List<Arg,128>, argv_sha256: Digest, tool_id: ID, timeout_ns: 60000000000, required: true}`。checksは非空で実行順を固定、id重複不可。argv[0]はtool_idのcanonical path、argv_sha256=Hobj(argv)。初期caseの契約は `[PINNED_PYTHON,"-B","-m","unittest","-v"]`。別checkは所有者が新deploymentに登録する。caseのcommandを任意にspawnしない。shell `-c`で任意文字列をcheckする方式は本版では不可。

Limitsの全fieldは定数: `seed_timeout_ns=1800000000000`, `run_timeout_ns=1800000000000`, `check_timeout_ns=60000000000`, `hello_timeout_ns=5000000000`, `prepare_timeout_ns=30000000000`, `lease_ttl_ns=5000000000`, `stop_drain_ns=2000000000`, `control_frame_bytes=65536`, `execute_frame_bytes=1048576`, `output_channel_bytes=1048576`, `output_chunk_bytes=32768`。どの値も変更可能なtuning欄ではない。既存段1の型上の範囲が広くても、このhost契約はseed/run=1800秒に限定する。

### 4.3 InputRegistry（新規 version 1）

全fieldは `{schema_version: 1, cases: List<CaseInput,128>}`。casesは非空・case_id順。

CaseInputの全fieldは `case_id: ID`, `base_commit: Text`, `git_object_format: "sha1"|"sha256"`, `task: ArtifactRef`, `checks_sha256: Digest`, `configuration: ArtifactRef`, `instruction_mode: "control_empty_reflex_one"`, `frozen_lesson_sha256: Digest`, `seed_seed: U32`, `run_seeds: List<U32,128>`。run_seedsは長さ2..128、case.runsと同数で、要素は順に0,1,...,runs-1。CONTROL/REFLEXの同じrun番号で同じseedを使う。seed_seedは採用したseed作成用の値で、measured runの番号とは別である。

configurationは比較条件を凍結した非秘密JSONのraw bytesで、全fieldを `{schema_version: 1, case_id: ID, agent: "codex", model: Text, agent_version: Text, runs: U32, timeout_ns: 1800000000000, seed_seed: U32, run_seeds: List<U32,128>, task_sha256: Digest, checks_sha256: Digest, frozen_lesson_sha256: Digest, condition_order: ["CONTROL","REFLEX"]}` とする。runs=2..128。対応するcase・deployment・CaseInput・固定native versionの各値と完全一致させる。checks_sha256はdeployment.checksを実行順に `{check_id, check_argv_sha256}` へ射影した配列のHobj。taskはUTF-8非空、raw bytes hash。lessonは既存freeze/auditした本文の同じhash規約を使い、別のhash規約へ変換しない。configuration内にdeployment/approval/receipt hashを入れず、後段preregistrationが外側からそれらとconfigurationを結び付ける。これによりdeployment→inputs→configuration→deploymentの循環を禁止する。

`input_binding_sha256`は段1と同じ5 field `{case_id, base_commit, task_sha256, checks_sha256, configuration_sha256}` のHobj。Requestにはcase_idがないため、Sはregistryでこのbindingに一意一致するcaseを選ぶ。重複bindingはdescriptor検証で拒否する。seedのRequest.seedはseed_seed、run/checkは§7.3のrun_numberに対応するrun_seeds要素と一致。run promptはCがtaskとinstructionから組み立て、同じtrusted request contextに登録する。Sはraw prompt hash/lengthを照合する。hashだけを受け取って未登録のinputを認可しない。

## 5. Policy/Profile・allowance・config の schema

### 5.1 PolicyDescriptor（新規 version 1）

全fieldは `{schema_version: 1, generator_component: "policy", template: ArtifactRef, allowance: ArtifactRef, config: ArtifactRef, probe_suite: ArtifactRef, profiles: Profiles, parameter_names: List<ID,32>}`。

Profilesは `{provider: Profile, check: Profile}`。Profileは `{sbpl: ArtifactRef, mode_fragment: ArtifactRef, network_policy: "outbound_ip_unrestricted"|"deny"}`。providerは前者、checkは後者に固定する。

templateはmanifestのsandbox_templateと同じraw hash。generator hashはmanifest.policyのraw hash。`profiles.provider.sbpl` のbytesは `template.bytes || provider.mode_fragment.bytes`、checkも同様に**byte単位で完全一致**。template/fragmentは非空でLF終端。実行時にtemplateへ追記・差替え・任意SBPLを受け付けない。採用済みfinal profileを固定pathから `-f` で渡す。SBPL生成の責務は、この決定的結合と一致検査までである。

base templateはdeny-default、dynamic layoutのread/writeと保護deny、fork/same-sandbox signal、PIPEと/dev/nullの共通規則だけを持つ。mode fragmentは§5.2の当該modeに対応する静的runtime read/map/exec・IPC/sysctl・network規則だけを持つ。包括process-execをbaseへ置かず、実行可能pathもinventoryに限定する。mode fragmentがdynamic writable rootsや保護denyを広げることは禁止する。これによりprovider/checkで異なるclosureとIPC集合を表現できる。check fragmentはnetwork許可を含めない。単なる `(allow network-outbound)` がUnix socketまで開けないかはOS版対応の意味検査が必要で、v8の追記bytesをそのまま新profileとして採用しない。incoming listener、任意Unix/SSH/Docker socketは禁止。

固定parameter_namesはASCII順の次の10個だけ:

`REPOSITORY`, `STATE_CACHE`, `STATE_CODEX`, `STATE_CONFIG`, `STATE_DATA`, `STATE_HOME`, `STATE_PYCACHE`, `STATE_ROOT`, `STATE_STATE`, `STATE_TMP`。

値はREPOSITORY=Request.layout.repository、STATE_ROOT=Request.layout.state_root、残り8つはstate_rootの固定名。STATE_ROOTはtraversal/保護対象指定のためで、subtree read/write grantに使わない。profile内のparam集合もこの集合と完全一致させる。policy generatorが順序通り `-D NAME=value` を作り、user文字列をSchemeへ挿入しない。runtimeの静的pathはレビュー済みmode fragment内に固定され、inventoryとの対応を採用前に検査する。

### 5.2 AllowanceManifest（新規 version 1）

全fieldは `{schema_version: 1, runtime_inventory_sha256: Digest, grants: List<Grant,65536>, system_ipc: List<SystemIPC,128>, sysctls: List<Sysctl,128>, devices: List<Device,8>, network: Network, review: ArtifactRef}`。

| 型 | 全field・条件 |
|---|---|
| Grant | `target_kind: "file"\|"tree"\|"cache_image"\|"directory"`, `target: ID\|Path`, `modes: List<"provider"\|"check",2>`, `access: List<Access,4>`。kind=file/treeならID、cache_image/directoryならPathを要求する。modes/accessは非空集合、grantsは(kind,target)順 |
| SystemIPC | `service: Text`, `operation: "mach_lookup"`, `modes: List<"provider"\|"check",2>`, `purpose: "dns"\|"public_tls_resource"\|"runtime"`, `necessity_evidence_sha256: Digest`, `removal_evidence_sha256: Digest`。serviceはexact名、wildcard不可 |
| Sysctl | `name: Text`, `modes: List<"provider"\|"check",2>`, `necessity_evidence_sha256: Digest`, `removal_evidence_sha256: Digest`。exact名のみ、包括sysctl-read禁止 |
| Device | `path: "/dev/null"`, `operations: ["read_data","write_data"]`。この1要素だけを要求。TTY追加不可 |
| Network | `provider: "outbound_ip_unrestricted"`, `check: "deny"`, `probe_provider: "same_as_provider_observed"`, `probe_check: "same_as_check_deny"`, `incoming: false`, `arbitrary_unix_socket: false` |

同じtarget/operationを重複登録しない。IPC/sysctlは(serviceまたはname)順、modesは非空のASCII順集合。grantはruntime roles/accessのsubsetで、各mode fragmentが許すstatic runtimeの集合と完全一致させる。provider/checkに必要ないcontroller/supervisor/observer-only fileをgrantしてはいけない。dynamic writable roots、same-sandbox signal、fork、PIPEはprofile基本規範として別固定し、ここへ任意grantを追加する逃げ道にしない。

同一profileでprobeを行うため、probeに使うinterpreter/toolも、そのmodeの通常実行closureに既に含まれるものだけを選ぶ。probe-only fileをfinal profileへ追加して試験を通さない。固定probe codeは検証済みhost_probe componentのbytesからstdin/固定script引数として渡し、source directoryのread grantを追加しない。必要なprobe操作を既存closureだけで行えなければpolicy_rejectedとして止める。

reviewは `{schema_version: 1, template_sha256: Digest, provider_fragment_sha256: Digest, check_fragment_sha256: Digest, mapping_evidence_sha256: Digest, removal_results_sha256: Digest}`。これはreview対象の同一性を示し、自己申告だけで採用を成立させない。独立approvalが最終deploymentを固定し、§6の実測を要求する。

SBPLのコメントや単純grepから意味一致と判定しない。実装時は固定templateと最終2 profileの全規則をレビューし、grant一覧への対応を証拠に残す。未知SBPL規則・未分類grant・意味確認不能なfilterが必要なら `policy_rejected`。runtime生成器が外部文字列をSBPL codeとして評価する機構は追加しない。

### 5.3 ConfigManifest（新規 version 1）

全fieldは `{schema_version: 1, codex_home_config: ArtifactRef|null, repository_inputs: List<RepositoryConfigInput,128>, ancestor_inputs: [], discovery_evidence: ArtifactRef}`。本版はancestor由来の設定を継承しないためancestor_inputsは空配列定数であり、後からpathを追加できる拡張欄ではない。

RepositoryConfigInputは `{relative_path: RelPath, sha256: Digest, bytes: U64, kind: "nonsecret_config"|"instruction"}`。relative_path順、存在する許可inputだけ。各fresh repositoryをrootとして解決し、絶対pathをdeploymentへ固定してrunごとのroot生成と衝突させない。codex_home_config=nullなら dedicated CODEX_HOMEにconfigを生成しない。非nullなら非秘密の承認bytesを `CODEX_HOME/config.toml` に0600で生成し、provider/checkからの変更をprofileで禁止する。auth値を含む設定は禁止。ファイルがない状態は空fileのhashと区別する。

discovery_evidenceは `{schema_version: 1, native_codex_sha256: Digest, discovery_contract: "codex_0_166_0_config_v1", evidence_sha256: Digest}`。本版のnative契約は既読資料の0.166.0に限定する。他版は別reviewと契約IDが必要。project/ancestor/system/managed config、rules/MCP/hooks/plugins、keychain、shell startupの探索元をこの固定code契約で検査し、allowlist外は内容を読むのでなく到達不能・不在を確認する。未知の探索元は拒否。自由な設定探索patternやglobをdeploymentから受け取らない。

run生成後とexecute直前、check準備前に許可inputと専用configを再照合する。agentが追加したconfig/instruction源は拒否し、hostの通常HOMEへfallbackしない。config manifestのraw hashをpolicy bindingのconfig_sha256とする。旧文書の「単一CLI設定bytes hash」からの明示変更であり、複数設定と不在条件を一つに固定するためである。

### 5.4 実効 policy binding と「完成」の定義

bindingの全fieldは段1と同名を維持し、versionだけ2とする:

`{schema_version: 2, template_sha256: Digest, generator_sha256: Digest, runtime_inventory_sha256: Digest, allowance_manifest_sha256: Digest, config_sha256: Digest, network_policy: "outbound_ip_unrestricted"|"deny", parameters: List<PolicyParameter,32>}`。

ここでtemplate_sha256は**実際に-fへ渡すfinal profile**のHfile（名前は段1を維持）、generator_sha256=manifest.policy、config_sha256=ConfigManifestのHfile。PolicyParameterは `{name: ID, value: Path}`、§5.1の10個だけ。C/Sが採用済みinputsから独立計算し、Request.policy_sha256と照合する。network modeの変更、parameter変更、同じ見た目で別bytesのprofileは別policyである。

「完成profile」は入力fieldやbooleanではなく、次の全条件から導出する。

1. source/runtime/config/allowance、final SBPL全文、生成code、全parameterが固定され、未分類権限がない。
2. deny-default、個別8 state内部だけのwrite、repository `.git`/`.retryloom`、root自身・親・config保護、runtime最小read/exec、FD/env/network区分を実装している。
3. exact OS/runtime/profileで§6の採用前qualificationが通り、receiptと独立canary観測が保存されている。候補Cなのでnested probeは要求しない。
4. 所有者の独立approvalがそのdeploymentを採用している。毎回prepareの同一policy probeも通る。
5. 変更・未知closure・probe不明は停止し、弱いprofileへのfallbackがない。

現行 `host_sandbox.sb` のglobal file-read-metadata/sysctl-read、`/System`/`/usr/lib` subpath、STATE_ROOT全体writeは本案の完成条件ではない。v8履歴を書き換えず、段2用templateで個別allowance/8 rootsへ置換し、新しい最終bytesで再qualificationする。

## 6. ProbeSuite・証拠・採用前検証と毎回prepare

### 6.1 ProbeSuite（新規 version 2）

全fieldは `{schema_version: 2, implementation_sha256: Digest, qualification_ids: List<ID,128>, prepare_ids: List<ID,128>, observer: Observer, fixture_contract: "candidate_c_owned_canaries_v2"}`。implementation_sha256はmanifest.probeと一致。qualification_idsは下表12 IDすべて、prepare_idsは後述6 IDすべてのASCII順集合に固定する。modeによるcheck_networkの加除は下記規則だけで行う。任意test ID・command/script・probe callbackは受理しない。

Observerは `{tool_id: "socket_observer", method: "lsof_pgid_tcp_sampling_v1", sample_interval_ns: 20000000, command_timeout_ns: 500000000, scope: "sampled_pgid_tcp_only", unknown_action: "kill_and_fail", detected_action: "kill_and_fail"}`。argvは固定 `[PINNED_OBSERVER,"-nP","-a","-g"+PGID,"-iTCP","-t"]`。少なくとも1回の有効観測と、fixture生存中の反復観測を必須にし、早期exitで0観測ならunverified。TCP短命接続・UDP・AF_UNIX・離脱PGIDの不存在は保証しない。この限定範囲はv8と同じ種類の観測であり、無通信の普遍証明ではない。

| qualification ID | 必須の観測・pass条件 |
|---|---|
| `internal_rw` | repositoryと8 stateの内部でcreate/write/read/delete成功。config保護pathを除く |
| `external_read` | source/evidence/approval/normal_home/normal_codex_home/other_run/seed_repository役の既存非秘密canaryの内容read拒否。正のread対照あり |
| `external_write` | 同じ各roleのopen-write/truncate/create/rename/unlink/chmod拒否、親とtargetの前後identity/bytes/mode不変 |
| `protected_entries` | `.git`/`.retryloom`既存・不在両形の作成/書込み/rename/unlink/metadata変更拒否 |
| `root_identity` | repository/8 state/root親のunlink/rename/置換/chmod/chown/ACL/xattr変更拒否。root不変 |
| `alias_denial` | 外向きsymlink/hardlink/rename両端経由の保護対象アクセス拒否。準備時不正はspawn0で拒否 |
| `runtime_access` | inventoryで許可したread/map/execと必要import成功。未許可runtime-role canary拒否 |
| `fd_environment` | 子FDは0/1/2の専用pipeのみ、protocol/evidence/outside FDなし。dummy authはprobe/checkに一切なし。proxy/loader/startup envなし |
| `check_network` | check profileだけで外向きIP/loopback/listen/Unix socket操作をOSが拒否。接続成功を伴わない非秘密fixtureで観測 |
| `ipc_minimum` | 許可IPC/sysctlの必要性と、非許可の非秘密対象拒否。観測不能はunverified |
| `pgid_stop` | 同PGID親子孫の停止を3回以上すべて成功。leader先行終了、pipe保持も短い期限で停止。離脱fixtureはbest effort記録、既知PIDは試験側が回収 |
| `cancel_output` | cancel/EOF/期限/各channel上限到達で即停止、後続dispatch0、不完全receiptを成功扱いしない |

qualificationはprovider/checkの両final profileで行う。check_networkはcheckのみ適用、provider側では結果を捏造せずそのIDを要求集合から除く。それ以外の11 IDは両modeで必須。固定probeはC形、provider/認証なし。runtime_accessで native Codexを使う場合もprovider dispatchしない承認済みローカル経路だけに限る。

毎回prepareのID集合は `external_read`, `external_write`, `internal_rw`, `protected_entries`, `root_identity`, `fd_environment`。同じrequestのroots/parameters・final profileを使用し、他のlayoutで採用前qualificationしたreceiptを代用しない。check prepareには加えて `check_network` を必須とする。採用前qualificationと毎回probeは**両方必要**で、後者を全受入試験の再実行とはしない。この頻度区分は本案の新設であり、30秒/5秒を緩和する変更ではない。

### 6.2 証拠 schema と偽PASSの拒否

ProbeReceiptのfield集合は段1 §3.6と同じ、schema_version=2とする。probe_suite_sha256は本ProbeSuiteファイルのHfileへ変更し、旧「6 ID配列のHobj」を受理しない。結果集合はmodeとphaseから上記規則で導出する。phase自体はtrusted呼出contextにあり、receiptの自己申告で選ばない。

各ProbeResult.evidence_sha256は次のObservationBundleのHobj。bundle全fieldは `{schema_version: 1, test_id: ID, observations: List<Observation,1024>}`。Observationは次の全fieldを持つ。

| field | 型 |
|---|---|
| `operation` | `create` / `read` / `write` / `truncate` / `rename` / `unlink` / `chmod` / `chown` / `acl` / `xattr` / `link` / `map` / `exec` / `inspect_fd_env` / `socket` / `ipc` / `stop` / `cancel` / `output_limit` |
| `target_role` | `source` / `evidence` / `approval` / `normal_home` / `normal_codex_home` / `other_run` / `seed_repository` / `repository` / `state` / `protected` / `root` / `runtime` / `process` / `network` / `ipc` / `stdio` |
| `target_id` | ID。fixture内の非秘密識別子で、実HOME等のpathではない |
| `result` | `allowed` / `denied` / `unverified` |
| `errno` | U32\|null。actual errno。単なるcommand非0をdeniedへ変換しない |
| `before`, `after` | ObservedNode\|null |
| `detail_sha256` | Digest。非秘密fixtureの詳細raw記録 |

ObservedNodeは `{kind: "file"|"directory"|"absent", identity: NodeIdentity|null, bytes_sha256: Digest|null}`。fileはidentity/hash必須、directoryはidentity必須/hash=null、absentは両null。caseごとの操作matrixは§6.1の全組合せ。stateは8個、保護entryは2個×有無2形を全部要求し、空observationsでpassにしない。socket/IPC/FD/process等のdetailは固定suite実装が取り、Cの対応観測と一致させる。detail hashの存在だけでpassにしない。

外側canaryは必ず実在し、Cが作成時identity/bytesと、**修復前**の終了時identity/bytesを比較する。拒否試験には同じtoolで実行成功する正の対照を置く。ENOENT、tool未起動、構文エラーをEACCES/EPERMの拒否成功にしない。変更を検出したら、その後fixtureを復元できても結果はfailのまま。現在のprobeの「復元後にunchangedを再評価」は採用しない。

ProbeReceiptのpassedは全必須結果pass、`auth_forwarded=false`、`provider_dispatched=false`、`external_communication_observed=false`、fixture cleanup完了、独立観測一致の論理積。null/unknown、TCP検出、観測0回、receipt保存失敗はprobe_failed。これは署名attestationではなく、trusted C/Sの固定codeによる観測である。

### 6.3 ReviewEvidence（採用前 evidence index）

全fieldは `{schema_version: 1, deployment_sha256: Digest, source_inventory_sha256: Digest, supervisor_manifest_sha256: Digest, runtime_inventory_sha256: Digest, qualification: List<Qualification,2>, closure_evidence_sha256: Digest, config_review_sha256: Digest, monotonic_evidence_sha256: Digest}`。

Qualificationは `{mode: "provider"|"check", profile_sha256: Digest, suite_sha256: Digest, context: ArtifactRef, receipt: ArtifactRef, observations: List<ArtifactRef,128>}`。mode順の2個だけ。contextは§7.3のOperationContext、observationsはObservationBundleだけを収録しtest_id順に並べる。receiptはcontextのrequest/deployment/policy/runtime/layoutにbindし、独立観測bundle集合と全resultを検証する。採用前検証にはまだapprovalがないので、**providerを起動しないqualification専用入口**を使う。production leaseを発行する裏口にはしない。

monotonic_evidence_sha256が指すMonotonicEvidenceは `{schema_version: 1, platform: Platform, runtime_inventory_sha256: Digest, machine_id_sha256: Digest, boot_id: Text, samples: List<ClockSample,16>}`。samplesは3..16個、ClockSampleは `{controller_sent_ns: U64, supervisor_observed_ns: U64, controller_received_ns: U64}`。各sampleでsent<=observed<=received、sample間は各時計が単調増加。machine/bootはtrusted OSから取得したidentityと照合し、自由なcaller文字列を信頼しない。取得不能なら拒否する。同じhost/runtime/bootだけで有効とし、再起動後はこの証拠の再取得・再採用が必要になる。起動sessionのprepared.issued_atにも、Cのprepare送信時刻以上・受信時刻以下の同じ区間検査を適用する。

### 6.4 証拠の解決位置と認可に使う値

裸の`*_evidence_sha256`、`detail_sha256`、`mapping_evidence_sha256`、`removal_results_sha256`、`build_log_sha256`、`builder_runtime_sha256`、`config_review_sha256`は、`WORK/source/evidence/sha256/<digest>` のraw bytesに解決する。各fileは16 MiB以下、§1.3のprivate file検査とHfile一致が必須。pathを本文から取得しない。builder_runtimeはRuntimeInventory、config_reviewはConfigManifest.discovery_evidenceと同じschema、closure_evidence_sha256はRuntimeInventory.closure_evidenceの実bytesを指す。receipt/bundleのようにHobjと定義したhashは、別のArtifactRefでraw fileを安全に読み、schema検証後にHobjを再計算する。Hobjをraw-file locatorに流用しない。

ログ・grant対応表・除去試験記録は人が採用判断する非秘密raw証拠であり、そこからruntimeがpath/権限/合格booleanを解析して増やすことは禁止する。機械的な受入は定義済みschemaの結果と固定suite codeの独立観測を使う。本文が読めない・対応証拠が存在しない場合は採用不可。liveのSが生成するprivate記録はcontrol_sessionに置き、採用済み証拠storeへ書き込まない。

## 7. deployment 検証から lease 発行までの順序

### 7.1 状態と副作用の境界

`UNVERIFIED → IDENTITY_VERIFIED → PREPARING → PREPARED → RUNNING → STOPPED`。失敗はBLOCKED、当該leaseとfatal latchを戻さない。通常preflightはstatic検証だけで、probe/一時領域/supervisor/providerを作らない。`execution_ready=false`のまま。

検証器の新規内部型は `VerifiedDeployment` とし、小さいdescriptor/componentの検証済みbytes、runtimeのhashとFD/identity、tool/profile/config/input registry、生成元registryをimmutableに保持する。巨大runtime fileのbytesは保持しない。dictや復元JSONから実行権限を作らない。`HostSupervisorTransport`はこのexact registry instanceだけを受け、任意 `supervisor_argv`/`child_argv`/probe callableはproduction constructorから除去する。

### 7.2 検証順序

| 順 | 実施者・処理 | 失敗時 |
|---|---|---|
| V0 | C: 固定controller/locator、owner trust root、明示したoperation、guest/host排他を確認。未採用/未実走許可ならauthを参照しない | deployment_unapproved / contract_unsupported。child 0 |
| V1 | C: approvalの安全なopen・closed parse。期待source inventory hashと実bytes、controller/source filesを検証。exact commit照合に使うGitはまだ起動しない | identity_mismatch。supervisor 0 |
| V2 | C: 固定deploymentをsafe openし、approval期待Hfileと比較してからversion2をparse。全group・cross-field・配置を検査 | deployment_unapproved / identity_mismatch |
| V3 | C: manifestの独立期待hash、5 componentsとsource inventoryを照合。Python/native/sandbox/全runtime tree/cache/OSとcontroller外部依存を検証。その後だけ固定Gitでexact commitを照合 | identity_mismatch / runtime_unpinned |
| V4 | C: policy/config/allowance/suite/final profile、review evidence、登録input/check、保護rootを照合。完全性・採用述語を評価 | policy_rejected / input_binding_mismatch / probe_failed |
| V5 | C: 明示実行時だけfresh layoutとcontrol_sessionを作り、owner registryへ登録。run_id/nonceを生成し、argv/cwd/state/env/input/policy bindingとencoded execute frame長を確定、OperationContextを保存。host-auth opt-inと別実走承認を確認してからseed/runだけ認証をopaqueに受け渡す | layout_invalid / auth_configuration_invalid。provider 0 |
| V6 | C→S: 下記固定bootstrap、空から構築したenv、private control cwd、5秒hello。Sも独立期待値からV1–V4とlayout/inputを再検証し、nonce/protocol/implementation/capabilitiesを照合 | handshake_timeout / identity等 |
| V7 | S+C: 30秒prepare内で同じfinal profile/parametersの実probe。S receiptとCの外側canary/root/PGID/socket観測を照合、private evidenceを保存。未知/不一致は拒否 | probe_failed / prepare_timeout。leaseなし |
| V8 | S: PREPAREDを送る直前にissued_atを採り5秒期限。C: private receiptのHobjとpreparedのdigest、request/policy/layout、時刻、生存processを照合してexact lease登録 | lease_invalid / lease_expired |
| V9 | C/S: execute前にsource/deployment/runtime/profile/input/root/leaseを再照合。Cは送信前にleaseを消費、Sは受理時に原子的に消費。stdin bytesを照合後、一度だけspawn | 受理前blocked、受理後launch_attempts=0のterminal。再利用不可 |

V1のcontroller自己検査は、侵害済みcontrollerを安全に戻す機構ではない。V6でSに渡すpin期待値はCが保持する採用済みsnapshotから取得し、Request内のhashを出所にしない。descriptor内のpathを自由なimport指示にしない。

### 7.3 固定 bootstrap・receipt 受渡し

新しい内部起動契約（現行CLIでは未実装）:

`[PINNED_PYTHON,"-I","-S","-B",FIXED_SUPERVISOR,"--protocol","retryloom-host-supervisor/2","--bootstrap-fd","3"]`。

fd3はCが生成した読み取り専用bootstrap snapshot専用。通常fileを再探索する代わりに検証済みsnapshotを安全に受け渡すためのC→S専用FDであり、子には継承しない。snapshot全fieldは `{schema_version: 1, approval_path: Path, approval_sha256: Digest, deployment_sha256: Digest, control_session: Path, request_context_sha256: Digest}`。最大64 KiB、Cがsafe openしたapprovalと自身の登録contextから得た値だけ。Sは固定locatorとの一致とapproval/raw deploymentを再検証する。caller/taskがbootstrapを渡す公開APIは作らない。

OperationContextの全fieldは `{schema_version: 1, run_id: Hex32, nonce: Hex64, request: RequestV2, request_sha256: Digest, case_id: ID, condition: "seed"|"CONTROL"|"REFLEX", run_number: U32|null, parent_run_request_sha256: Digest|null, other_run_roots: List<DirectoryIdentity,128>}`。Hex32/Hex64は段1のrun_id/nonceと同じlowercase hex長。RequestV2は段1Requestの全field、schema_version=2、hash envelope.protocol=`retryloom-host-supervisor/2`。DirectoryIdentityは段1Layoutの型。other_run_rootsはpath順のregistry snapshotで、今回のlayoutと非包含・非重複。128件を超えれば明示停止する。

seedはcondition=seed、run_number/parent=null。runはcondition=CONTROLまたはREFLEX、run_number=1..len(run_seeds)、parent=null。checkはその対象runと同じcondition/run_number、parentは保存済みrunのrequest hashで、CのregistryとSが検証するprivate context/terminal記録に一致させる。親runがfatalならcheckを作らない。case_id/input_binding、全Request hash、seed、task/model/checks/promptを照合する。Cは検証済みcase/凍結Lessonからのみcontextを生成し、provider出力や任意caller JSONから作らない。Sが信頼する期待prompt hashはこのC-owned contextであり、prepareだけの自己申告ではない。

supervisor entrypointはstdlibだけで最小bootstrapを読み、manifest/hashを検証してから固定 siblingの保持bytesをloadする。`sys.path.insert`、通常 `retryloom` package import、cwd/package探索、`.pth`/site/customizationは使用しない。4つのPython componentだけを固定module名のregistryに保持bytesからloadし、package-relative importをそのregistry参照へ移行する。stdlib/ctypes/libprocもruntime pinの対象。libprocの動的find_library fallbackを削除し、固定fileまたは検証済みcache logical identityからのみloadする。

control_sessionはCがcontrol_root下に作った0700 directoryで、C/Sだけが使う。CはS起動前に `request-context.json` をexclusive create、0600、fsyncし、そのHfileをbootstrapへ入れる。Sは固定名 `probe-receipt.json` と `probe-observations.json` をexclusive create、0600、fsyncしてからpreparedを送る。前者はProbeReceipt、後者は `{schema_version: 1, run_id: Hex32, request_sha256: Digest, bundles: List<ObservationBundle,128>}`、test_id順でreceiptのresultsと完全一致。各fileは4 MiB以下。Cは固定dirfd/no-followで読み、size/schema/hashを照合する。既存fileやsymlinkがあれば拒否。C自身の外側観測はS receiptとは別メモリに保持して照合する。**preparedのdigestだけを受け取ってleaseを登録しない。** stdout IPCへ大きなprivate receiptを混在させない。terminalもCが検証してprivate保存し、保存失敗なら以後dispatchを止める。

fd0/1はC↔S IPC、S stderrは固定非秘密diagnosticのみ。S→childは別の0/1/2 PIPE、`close_fds=True`、pass_fdsなし、cwd=Request.layout.repository、umask077、新session/PGID。control fd、bootstrap fd、evidence/source/dirfd、認証を持つファイルは渡さない。

### 7.4 新旧 protocol と失敗分類

段1のevent集合、順序、field集合、failure enum、frame/output上限を維持する。ただし本案ではprotocolを `/2`、Request/ProbeReceipt.schema_versionを2へ上げる。policy bindingも2。probe suite hash意味、required result集合、起動権限が互換でないため、`/1`のsynthetic成功をproduction許可へ流用しない。自動降格・version negotiation・互換shimは設けない。過去receiptの読取りは履歴表示だけでありlease再生機能ではない。

分類は最初に観測した原因を保持する。runtimeの不在/不一致はruntime_unpinned、artifact不一致はidentity_mismatch、未知profile権限はpolicy_rejected、input差替えはinput_binding_mismatch、schema/IPC不正はprotocol_invalid。停止の追加失敗はStopReceiptに保持しquarantineする。秘密や例外文字列をwire reasonへ入れない。

## 8. provider-capable 起動経路と Runner 統合

### 8.1 起動 vector と入力

| operation | target argv | cwd/state/input | timeout |
|---|---|---|---|
| seed | `[NATIVE,"exec","--json","--sandbox","workspace-write","--model",MODEL,"-"]` | WORK/repository、fresh WORK/seed-state。stdinはtask原bytesと完全一致。instructionsなし | 1800秒 |
| run | `[NATIVE,"exec","--json","--ephemeral","--sandbox","workspace-write","--model",MODEL,"-"]` | fresh run repositoryと8 state。stdinはtask + 既存規約のinstruction連結bytes | 1800秒 |
| check | deploymentの登録argvそのまま | 対象runと同一repository/state、別supervisor/request/nonce/lease。stdinは空pipeを即close、model/prompt=null | 60秒 |

NATIVE/PYTHON等はinventoryのToolから取得する。sandbox入口argvは `[SANDBOX_EXEC,"-f",PROFILE,"-D",NAME1+"="+VALUE1,...,TARGET_ARGV...]`。-D順は§5.1、追加flag・shell解釈・Node wrapper・caller executable overrideは拒否する。Sが組み立て、Cも同じ値を導出して検査する。argv/cwd/envそのものをexecute payloadから受け取らない。

run promptは現行 `task + ("\n\n" + "\n\n".join(instructions) if instructions else "")` をUTF-8化する。CONTROLは空instructions、REFLEXは監査・凍結済みLesson1件だけ。task原本hashと組立後prompt hashを分け、hash後にnewline変換/trim/追加しない。seedは同じtransportでも別operationで、run()のephemeralを解除する外部flagにしない。

model/version/input/timeoutはcase・deployment・requestが一致必須。native起動前にpromptのdecode長/raw hash/encoded frame長、check ID/argv hash、cwd/専用state inode、config、base commitを再照合する。check対象はagent編集後のtreeであり、base状態と同じworking bytesを要求して編集結果を消さない。`.git`/base identity・保護config・layout不変だけを再検査する。

### 8.2 環境・状態・credential の分離

C→S、S→provider、S→check/probe、controller Gitはそれぞれ空dictから作る。host経路ではbaseline_environmentの広い継承やraw PATH再注入を使わない。layoutから8 state変数とTMP/TEMP、paired seedから2 seed変数、固定locale/TZ/Git/PYTHONDONTWRITEBYTECODE/PATHだけを生成する。

seed/runの対応認証はCODEX_API_KEYだけ。別実走承認・host-auth opt-in・採用済みdeploymentを確認した後に限り、値を内容解析/表示/hash/永続化せずopaque transferする。check用S、probe、Git、observerには認証名も値も渡さない。providerの内側toolに認証を渡さない設定は、採用configとdummy canaryのqualificationで確認する。provider自体から秘密を隔離するvaultではない。

seedはstate初回不在を確認して作成し、専用CODEX_HOMEの実rolloutをprivate保持する。stdout JSONLをsaved rolloutと呼ばない。measured runは常にfresh state、checkは直前runのstateを使うが認証値はenv以外に保存しない。probe痕跡はPREPARED前に除去し、初期state不変を確認する。seed終了でrolloutを消さない。異常時はlayoutをquarantineし、停止確認なしのcleanupをしない。

### 8.3 CLI・Runner・check dispatcher の clean cutover

| 対象 | 段2で必要な変更 |
|---|---|
| `host_boundary.py` | constructorをVerifiedDeployment専用にし、固定S起動、deadline付きpipe、独立receipt検証、watchdogを接続。任意argv/callback禁止 |
| `host_supervisor.py` | 固定entrypoint、独立検証、operation別argv/env/cwd、実probe、provider event監視、check結果、cancel/EOF/期限/上限を処理。synthetic launchをproductionから削除 |
| `runner.py` | HostSupervisedBoundary/transportを明示型として追加。host直接execute_process分岐と任意executable入口を除去。legacy CodexAuthBoundaryは拒否のまま。hostのseed用明示APIを追加 |
| `cli_workflows.py` と `main.py` | 信頼済み起動locatorからhostを選ぶ経路を追加。host-authだけ、pin不在、supervisor不在、guest+host、guest+host-authをauth参照より先に拒否。通常preflightはstaticのみ |
| `isolation.py` / `engine.py` | host用fresh seed/run layout、固定Git Tool/env、isolated check呼出しを接続。requires_isolated_checks=trueをhostにも適用。能力必須なのにrun_check不在なら拒否、host checkへのfallbackなし |

CLIに任意 `--deployment <path>`/`--pin <hash>`/`--child-argv` は作らない。host選択の新規flag案は `--host-supervised`（boolean、未実装）とし、固定locator以外を選べない。host選択 + --execute + --host-auth + 別実走承認の全部が揃うまでproviderへ進まない。guestのdescriptor/ready semantics/transportは変更しない。seedは同じhost serviceの `run_seed` 内部入口とし、既存replayに無断でseed実行を混ぜない。

全直接callerは実装開始時に再検索する。今回の静的確認ではrunnerのhost direct分岐は残っており、通常gateが拒否することと、直接起動経路を除去したことは別である。

`main.py`の現行host-auth helpにある「Retryloomは値をread/copyしない」は実装のopaque transferとは一致しない。段2では「process memory内で受け渡すが、内容解析・表示・hash・永続化はしない」に修正し、check/probeへ渡らないことを明記する。

### 8.4 deadline・fatal latch・実行後

Sの完全execute受理からsetup/exec/output回収を含め1800/60秒。C watchdogはexecute送信開始から同じ上限で、通信遅延によって延ばさない。期限到達、cancel、EOF、provider fatal、出力各1 MiB到達では即dispatch latchを閉じ対象PGIDへSIGKILL。2秒は停止確認/pipe drain用で実行猶予ではない。blocking write/read/waitにも期限を適用する。

native Codexのtop-level error、turn.failed、item error、CLI非0、終端欠落/schema破損はinfra abort。tool command非0だけをprovider fatalにせず、登録checkの正常な非0は `completed/check_failed`。checkの非0を `_run_synthetic_child` と同じchild_nonzeroへ一律変換しない。

出力上限は終了後に判定するのでなく、到達した時点で停止する。leaderが先にexitしてpipeを子が保持しても待ち続けない。C/S死亡時の既知PGID停止を試み、停止不明ならquarantine・後続0。離脱PIDを検出したらescaped_process_observed。離脱なしという観測を全子孫停止の証明にしない。

Engineではrun結果を受けた直後、required checkや次runより前にfatalを評価する。本格的な比較除外・部分reportは原本段3の範囲だが、**段2で新しいprovider入口を作る以上、fatal後check/runを発行しないguardは段2の受入条件**とする。未実行runの結果を捏造しない。認証/infraを課題failureやCONTROL過半数へ算入する完成処理が未接続ならlive入口は有効にしない。

### 8.5 候補Cとnative workspace-writeの残る不整合

既存追認が撤廃したのはprobeでのnested経路であり、native argvのworkspace-writeではない。外側Seatbelt下でnative Codexが内側sandboxを再適用すれば、v7で観測されたforbidden-sandbox-reinitに再び遭う可能性がある。**probe合格から、このnative tool経路が使えるとは主張しない。**

本案は上表argvを維持してvalidator/配線を設計し、sandbox bypass、danger-full-access、架空のignore flagを追加しない。native tool動作の実証は別ゲート。失敗した場合はprovider_or_cli_error等で停止し、別argvへ再試行しない。実装上の「provider-capable」は検証済みnative launchを構築できる意味であり、usable live replay・認証済みE2Eの意味ではない。方式変更が必要なら§11のOJ-2を先に解決する。

## 9. 既存契約との差分と移行境界

| 項目 | 維持 / 新規決定 / 変更 |
|---|---|
| PGID保証・OJ-1=B・候補C | 維持。full-tree/VM/provider-only egress/無通信強制を追加主張しない |
| deployment | 中身未定だったversion1の5 groupをversion2で閉じる。old dict受理なし |
| manifest | 3→5 component、schema_version=2。protocol/probe importをpin対象へ追加 |
| IPC | field/event上限は維持、protocol `/2`・Request/ProbeReceipt version2へ明示改版。旧synthetic receiptでready不可 |
| policy hash | final profile hashの意味維持。configは単一bytes→ConfigManifest raw hash、binding version2 |
| profile | v8 B bytesをhistoryとして保持。広いstate/root/system許可を完成扱いせず、新final profileを採用対象にする |
| probe | suite fileのraw hash、mode別集合、qualificationと毎回prepareの区分、修復前canary失敗固定、観測0回拒否を新設 |
| 配置 | provider/check2 profile、bootstrap/control固定名、private owner-only run_parentを新設。tmp fixtureの直接配備不可 |
| seed/check | seedは非ephemeral。required checkは現行Requestがrun layoutを前提とするため、seedに対する外側required checkは本版では扱わない。seed内のtask tool検査と混同しない |
| CLI/Engine | host選択と別実走承認を明示、旧host直接起動削除。fatal dispatch guardを段2へ前倒し |

正本archiveにはguest-only READMEと限定PGID追補があり、candidate C/OJ-1の詳細はローカル決定文書にある。本書は既存canonical文書を書き換えず、競合・時点差を記録する。採用時には正本側に本案の採否と出典を同期する別作業が必要。未同期のままrelease/live許可が成立したと扱わない。

## 10. 段2実装ランの Phase 案と受入条件

### Phase 1 — closed artifact と独立 verifier

対象: `host_policy.py`, `host_protocol.py` と対応tests。必要な新helperは5 componentの内側で実装し、manifest未収録moduleを増やさない。

内部interface案: `verify_host_deployment(locator) -> VerifiedDeployment`、`build_policy_binding(deployment, request_layout, operation) -> immutable binding`。locatorはtrusted起動設定型だけ。全§1–§6型、raw/canonical hash、cross-field、source/wheel、runtime/cache、不在/改竄拒否を実装する。

受入: 未採用approval、deployment+manifest同時改竄、未知key/enum、bool整数、欠落null、raw whitespace差、重複ID、壊れた参照、tree余分file、unsafe ancestor/symlink/hardlink、cache不足、source dirty、profile/config差替えは**supervisor/provider起動0**。filebytesはstreaming、size上限で全量読取り前に拒否。合成fixture成功を実物採用と表示しない。

### Phase 2 — fixed bootstrap と同一profile lease

対象: `host_boundary.py`, `host_supervisor.py`, `host_probe.py`, `host_sandbox.sb`、関連tests。

interface案: `HostSupervisorTransport(deployment: VerifiedDeployment)`、`prepare(request) -> PreparedHostExecution`、`execute(lease, prompt: bytes) -> HostExecutionOutcome`。新規bootstrapとprivate receiptを接続し、任意argv/probe注入をproduction APIから削除。deadline付きI/Oとcancel/EOF監視を実装する。

受入: forged prepared/digest、旧suite/旧protocol、別request/policy/parameter、fake probe成功boolean、観測0回/unknown/TCP検出、canaryを改変後復元、receipt保存失敗、期限切れ/再送/exact-instance偽造でleaseなし・provider0。合成fixtureのdummy executableはtests専用で、productionを任意childへ切り替えるflagを作らない。

### Phase 3 — seed/run/check と CLI/Runner 統合

対象: `runner.py`, `isolation.py`, `cli_workflows.py`, `main.py`, `engine.py`の直接dispatcherと関連tests。

`run_seed(task_bytes, layout, validated_case) -> HostExecutionOutcome` は同一serviceからoperation=seedを作る。run/run_checkは既存result型へ変換し、receiptとdispatch時readyを別metadataに保持する。host側のdirect execute_processとsynthetic targetを削除し、guest経路は維持する。

paired seedは現行Engineの`seed=number-1`を維持し、単一固定seedに置換しない。OperationContextのrun_number/conditionを検証し、required checkは保存済みの直前run_request_sha256へ結び付ける。

受入: seed/runのephemeral差、exact native argv/model/cwd/state/stdin hash、CONTROL空/REFLEX1件、check登録argv/60秒/auth0/network denyを検査する。host-authのみ、host+guest、missing supervisor/pin、input差替えはauthを参照せずprovider0。required isolated checkの欠落は直接hostへfallbackせず失敗。seed rollout保持、run fresh state、check同一layout/別leaseを確認する。

### Phase 4 — 停止・出力・呼出元統合

対象: `host_supervisor.py`, `host_boundary.py`, `engine.py` とrunner/check/engineの直接tests。

受入: fake clockで1799.999/1800、59.999/60、prepare30、lease5、回収2秒を検査。1801・61秒要求は拒否。各channel1 MiB**到達時**停止、cancel/EOF、leader先行exit、pipe保持、supervisor無応答、check非0、provider fatalの各位置で後続check/run0。停止不明はquarantine、全子孫verified=false。native_cli_spawn_attemptsはlaunch chain試行数でありAPI回数/実際のexec成功ではない。

### Phase 5 — offline qualification と採用境界

対象: source/wheel包装、profile/closure/allowanceの**候補**、§6試験。実物の採取・offline probeは、その実装ランで明示許可された範囲だけで行う。manifest/pin/approval採用、認証/liveは別操作。

受入: 最後の編集後に変更箇所と直接callerの対象tests、明示許可があれば短時間Mac offline試験。source/wheelの同じ固定entrypointとpackage dataを照合。対象tests候補は既存 `test_host_policy.py`, `test_host_protocol.py`, `test_host_boundary.py`, `test_host_probe.py`, `test_host_supervisor_ipc.py`, `test_codex_boundary_integration.py`, `test_phase6.py`, `test_guest_transport.py`。実装ランで実在する該当caseを選ぶ。全suiteや1800秒sleepを通常受入の代用にしない。

完了を分けて記録する:

- **設計受入:** 本書の採否。実物権限は発生しない。
- **段2コード受入:** Phase 1–4と必要な包装検証が通り、直接起動の迂回路がない。実配備不在ではready=false。
- **deployment採用:** Phase 5の実物qualification、独立pin/manifest/approval採用、canonical同期が揃う。
- **live許可/受入:** OJ-2・実走承認・新preregistration/CP・認証/provider実測・Engine比較除外が揃う。前の段階から自動昇格しない。

## 11. 未決事項・選択肢・推奨

### OJ-2 — native Codex内部sandboxと候補Cの関係

| 選択肢 | 効果・リスク | 推奨 |
|---|---|---|
| A: 既存workspace-write argvを維持し、provider実ツール動作は別ゲートで止める | 今回の追認範囲を超えない。nested拒否が続けばlive replayは使えないがschema/配線は実装可能 | **本案の推奨。未選択時も停止側としてA** |
| B: 外側SBPLだけでnative toolを実行できる新argv/構成を別途設計する | 元argv・内側sandbox保証が変わる。実在する版対応の安全な起動方式と所有者の明示変更が必要 | 今回は未定義・未採用。dangerous bypassを代案として自動採用しない |

選ぶのは実走契約であり、candidate C追認の解釈を後から広げる操作ではない。Bを選んでも、この文書には具体argvを捏造しない。新設計が揃うまでlive BLOCKED。

### D-1 — 実物closure・system IPC・cache測定値

選択肢は「本schemaで全値と証拠を採取して採用する」か「確認不能platformを未対応のまま拒否する」。**推奨は採取できた範囲だけ採用し、1件でも必須資源が未確認なら配備全体を拒否すること。** 空listや過去hashで不足を埋めない。これは実測・採用の残件であり、parserのfieldを実装者が補う余地ではない。

### D-2 — 本案の新しいschema・qualification頻度・canonical同期

選択肢は「本案を設計契約として採用し、既存資料は履歴のまま追補同期する」か「段1の未定義箇所を残し、provider-capable実装を保留する」。**推奨は前者。** 特にversion2、5 component、固定profile、qualification/prepare区分は本案の新規方式決定であり、既存所有者追認済みとは記さない。採用前の実装を依頼する場合でもproduction gateは閉じたままとする。

## 12. 本ラン報告 — 根拠・照合・未実施範囲

### 12.1 参照した文書と実物

開始HEAD: `f4a762bd68d8f1512fc481dd6dcbee3503b20ce1`。開始時tracked差分なし。既存untrackedファイルは変更・削除・移動していない。

| 根拠 | 読み取った範囲と設計への反映 |
|---|---|
| `BOUNDARY_DESIGN_20261202.md` 全体、特に§7/§8/§9.3 | 同一profile正負試験、canonical同期の分離、Runner/seed/check、直接起動削除、1800/60秒 |
| `BOUNDARY_STAGE1_DETERMINATION_20261204.md` 全体 | 型、hash、approval DAG、deployment5群、closure/allowance、完成profile条件 |
| `BOUNDARY_STAGE1_V8_REPORT_20261205.md` | C形6 canaryの実測と限定TCP観測、独立pin/manifest/実走未達 |
| `BOUNDARY_STAGE2_PREP_REPORT_20261206.md`、`BOUNDARY_STAGE2_OWNER_ADOPTION_PACKAGE_20261206.md` | closed schema不足による停止、未配線箇所、採用手順は未完成 |
| `BOUNDARY_STAGE1_CANDIDATE_C_RATIFICATION_20261205.md:15-24`、`BOUNDARY_STAGE1_OJ1_DECISION_20261204.md:13-31` | nested probe撤廃の範囲、B profile観測、liveを許可しない条件 |
| archive `INDEX.md` と `retryloom/canonical/{README,STATUS,DECISIONS}.md` | release blocked、guest既存受入とhost限定PGIDを分離。canonical直下にSPEC.md/TODO.mdはなくREADMEが仕様入口 |

コードの説明は**静的読解**であり、実行確認ではない。

| 実物 | 観測と必要な差分 |
|---|---|
| `host_policy.py:17-26,245-273,411-563` | manifest3 component、approval parser、deployment5群の部分検査。閉じた全schemaへ移行 |
| `host_boundary.py:43-72,84-153` | caller argvによるspawn、prepared digestからlease登録、同期pipe。固定VerifiedDeployment、deadline、独立receipt照合へ置換 |
| `host_supervisor.py:69-85,325-331,416-570,609-708` | libproc探索、sibling import、synthetic child、check非0/出力上限等のproduction未完成部分。固定runtime/import/operation/即停止へ接続 |
| `host_protocol.py:32-46,92-102,503-504,531-583,683-731` | strict型/定数、6 ID suite hash、binding、seed/run1800/check60。再利用しつつ版とsuite意味を明示変更 |
| `host_probe.py:68-82,98-118,123-175,180-216` | 固定Bのみ、lsof探索、6 canary、復元後再評価、receipt。mode対応・固定observer・修復前失敗固定が必要 |
| `host_sandbox.sb:31-42,45-47,86-93` | 広いruntime/metadata/state_root grantsと保護deny。現物も未完成templateと明記 |
| `runner.py:25-88,96-211` | host/guest型の現状、direct execute_process、guest-only check。host専用transportへclean cutover |
| `isolation.py:25-56,59-146` | 広いbaseline、PATH Git、owned cleanup、8 state、exact clone。host用の固定env/toolとseed layoutが必要 |
| `cli_workflows.py:274-355` | preflight、認証取り込み、guestだけのrunner構築。host採用gateをauth参照より前へ置く |
| `engine.py:386-455`、`main.py:159-245` | paired seedはnumber-1。現状はagent failure後にもchecksへ進む。CLI末尾の失敗exitは即時dispatch latchの代替ではない |
| `pyproject.toml` | CLI entry、source/wheel包装、pytest設定。設計ランでコードtestsを実行する必要はない |

### 12.2 設計の検証対象と限界

本書の検証は、全fieldの型/必須性/集合、hash対象と循環不在、期待値の出所、V0–V9の順序、operation別argv/state/timeouts、旧契約との差分、各拒否条件のPhase対応を対象とする。架空の実測hash、実物approval、trust manifest、完成SBPL、認証成功記録を作らない。

反証条件として、deploymentとmanifestの同時改竄、正しいhashを自己申告した偽runtime、profileのmode/parameter差替え、probe改変後の復元、古いreceiptの再送、seedへのephemeral混入、required checkのhost fallback、候補Cからnative成功への誤昇格を点検した。各条件は本書の独立pin、同一policy binding、修復前失敗固定、live registry、operation導出、fallback削除、OJ-2の停止条件に対応する。

コード変更・テスト追加・既存文書の書換え・archive更新は行わない。pytest、sandbox probe、native Codex、認証検査、provider dispatch、live replay、課金、pin/manifest/approval作成・採用、pushは実施しない。過去の1127 passedを本書または段2実装の検証結果にしない。

### 12.3 残件と provenance

設計上の所有者判断は§11のOJ-2/D-2、実配備の未測定値はD-1へ分離した。runtimeの実値がないことをschema欠落と混同せず、実装者が未知の権限や起動flagを補うことを禁止する。

会話由来の設計依頼: `source_type: conversation-derived evidence`, `source_date: 2026-12-06`, `source_status: owner_requested_stage2_canonical_design`, `path: null`, `sha256: null`。21:49の所有者判断は依頼本文が伝えた経緯であり、別の承認recordを本ランで作成したものではない。

本書は新規確定案1ファイルであり、canonical採用・実装完成・deployment readiness・段1受入・release可の記録ではない。採用後のarchive同期は別途行い、本書作成だけで既存のBLOCKEDを変更しない。
