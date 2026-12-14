# Retryloom 段2 追加設計v2 — 固定sourceから配置・観測資料へ

## 0. 結論と適用範囲

**最初に所有者が確認するのは§3.4の配置採用チェックリスト。作成や登録を実行するチェックリストではない。** immutable sourceは確定した。distributionはsource方式を本書の具体案とし、配置、layout作成順、研究用資料の取得手順、impl17の限定実装範囲を定める。一方、実物runtime、適格layout、host build対応、未定義recipeは未確定である。**U1〜U7の全体判定はいずれも「不足あり」。** 配置案の設計と実物の適格性を分けて扱う。

### 0.1 固定された入力

|入力|値／根拠の強さ|
|---|---|
|immutable source|`d6f3914d560da4e32f83b6db8a59ef33a9eb2284`。本ランでGit commit objectの存在とOIDを読取り確認|
|候補の所在|`/Users/hiroeharuto/試作品/reflex`、ブランチ`candidate-20261209`。以後の取得はブランチ名やHEADでなく上記OIDを使う|
|固定作業の範囲|31ファイル、`.bak`・一時ファイル17件を除外、pushなし（所有者提示）。31をcommit tree全体のファイル数と解釈しない|
|実行identity|uid=501、gid=20（所有者提示）。補助group、実行時euid、各nodeの実ownerは未観測|
|host|macOS 15.7.3、build 24G419、arm64、Python 3.14.6（所有者提示）。Pythonの実ファイル・hash・依存closureは未固定|

既定案`BOUNDARY_STAGE2_U1U7_DEFAULTS_DESIGN_20261209.md`は全採用済みとして扱う。ここで再選択しない。ただし既定案採用は、未知APIの採用、実物登録、研究実行、native qualificationの許可ではない。

**ready=false、production gate閉鎖、QualificationOutcome.passed=false。段2全体コード受入・mode qualification・deployment採用はBLOCKED。段1受入・Step 5・release・live replayはBLOCKED／未実施。** 成功receipt／Completion、pin、trust manifest、approval、authorizationを本書から発行しない。

### 0.2 読んだ前提と優先順位

以下はすべて同じ`reflex` directory内の資料。略号を本書の出典参照に使う。

|略号|資料|
|---|---|
|V1|`BOUNDARY_STAGE2_ADDITIONAL_DESIGN_20261209.md`|
|D|`BOUNDARY_STAGE2_U1U7_DEFAULTS_DESIGN_20261209.md`|
|I16|`BOUNDARY_STAGE2_IMPL16_REPORT_20261209.md`|
|S2|`BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md`|
|A1|`BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md`|
|A2|`BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md`|
|A3|`BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md`|
|A4|`BOUNDARY_STAGE2_DESIGN_ADDENDUM4_20261207.md`|
|A5|`BOUNDARY_STAGE2_DESIGN_ADDENDUM5_20261208.md`|
|A6|`BOUNDARY_STAGE2_DESIGN_ADDENDUM6_20261208.md`|
|A7|`BOUNDARY_STAGE2_DESIGN_ADDENDUM7_20261208.md`|
|A8|`BOUNDARY_STAGE2_DESIGN_ADDENDUM8_20261208.md`|

適用順はA8 §0どおり、**A8の明示差分 > A7 > A6 > A5 > A4 > A3 > A2 > A1 > S2 > 変更されていない段1契約**。本書は新しいwire schema／recipe version／FailureCode／制御channelを追加する追補ではない。研究資料の表やファイル名はqualification evidence型ではない。canonical archiveのINDEXとretryloom/canonicalのREADME・STATUS・DECISIONSも参照したが、更新していない。

## 1. v1から閉じたこと、閉じていないこと

|対象|v2で設計確定した範囲|依然不足するもの|
|---|---|---|
|source|固定OIDからのblob読取り、WIP非混入、source配布の具体案、再固定条件|実配置、SourceInventoryの生成と独立照合、wheel包装の受入|
|配置|外側TCB／研究資料／TRUST_ROOT／WORKの分離、短い専用volume案、固定artifact予定位置|所有者の配置採用、実在volume、各ancestorの適格性、launcher実装と登録|
|観測|研究出力の保存先、読取りcommands、native研究の前提と停止条件|実結果、host buildとの対応、全recipe・raw schemaへの採用|
|impl17|§12の静的収集・計画検査・閉じたA3研究collectorの限定slice|新しいU1〜U7全recipe producerを有効にできる項目は0件|

immutable sourceは「入力が動かない」という不足だけを閉じる。Git OIDはHfileでもruntime pinでもない。impl17がpayloadを変更すれば、d6f3914は比較元となり、変更後payloadは別candidateである。新しいimmutable sourceを所有者が別途固定するまで、旧candidateのqualification証拠へ差分を継ぎ足さない。本書の作成も既存commitを変えない。

### 1.1 固定commitの静的根拠

下表の行番号は作業treeではなく、上記OIDの`src/retryloom/replay/`配下に対するもの。candidateをimport／実行せずGit blobとASTから確認した。

|根拠|確認したこと／設計への制約|
|---|---|
|`host_policy.py:1772–1773,1835–1839`|registrationはNone、未登録時はdeployment_unapproved。owner値はsource固定によって出現しない|
|`host_policy.py:118–123,150–165`|seedはWORK/repositoryとWORK/seed-state。runはretryloom-replay-* root自体がstate_rootで、その直下がrepository|
|`host_boundary.py:4396–4403,1813–1818`|run_parentの下でOwnedDirectoryを作り、repositoryとseed.gitをその中へ置く。TMPはstate_root/tmp|
|`host_probe.py:3138`以降の`PROBE_CHILD_PROGRAM_V1`|AST/literal_evalによる全programは24,432 UTF-8 bytes。上限24,576まで残り144 bytes。protocol文字列Pの長さではなくprogram全体の値|
|同literalのAST|先頭import順はbase64,ctypes,errno,hashlib,json,os,platform,sys,time。分岐内にresource/socket importもある。先頭だけをruntime closureとしない|
|`host_policy.py:482–483`|必須6 Tool IDを定義するが、実path／installed versionのpinではない|
|`host_supervisor.py:4285–4299`|libprocはfind_library(\"proc\")または`/usr/lib/libproc.dylib`からload。文字列の存在を実loader解決先の固定と混同しない|
|`host_policy.py:656,2178,2662`|manifest固定名は`host_supervisor_manifest.json`。SourceInventoryのfile列からは除外する|

出典blobのSHA-256はhost_policy.pyが`df54bff6c8546af0741d2b7c8f6d49ae6302eef7d21620e58eb56b9a141d1b0f`、host_probe.pyが`b38ffab93508928ccbd02c026d81936f331e8473e794872ef56dae42e9b6a23a`。これは読解対象の同一性メモであり、pin／trust manifestの作成や採用ではない。

## 2. Source distribution案と取得手順

### 2.1 sourceを先行する

**具体案はsource layout**とし、`TRUST_ROOT/src/retryloom/replay`を使う。これは所有者が採用できる案であり、本ランでdistribution採用や配置を済ませたという意味ではない。wheelを暗黙に選ばず、editable install、作業treeのコピー、cwd／PYTHONPATHによる探索をしない。

固定commitの`pyproject.toml`はPython `>=3.12`、通常CLIは`retryloom.main:app`、wheel packageは`src/retryloom`、build backendはhatchling。通常依存の版指定は範囲であり、Python 3.14.6や依存packageの実体pinではない。通常CLIがpayload外のtrusted launcherであるとの根拠にもならない。

source packageへの投入集合は、固定treeの`src/retryloom/`配下の全fileと`pyproject.toml`をS2 SourceInventory規則で分類した集合。manifest自身は別生成物として除外し、自分自身やdeployment／approval／receiptを収録しない。`host_qualification`、controller／検証器を勝手に省かない。cacheは除外して合格にするのではなく存在を拒否する。tracked backup、symlink、submodule、予期しない型があれば停止して集合をreviewする。docs/tests/toolsをruntime payloadへ丸ごと入れない。元checkoutのGit objectは読取りに使うが、`.git`自体をpayloadへ複製せず、認証／remote設定、untracked、`.env`、HOMEの設定を列挙・収集しない。

### 2.2 exact bytesを得るコマンド（将来の読取り用）

以下は**本書の手順例**。本ランではlayout作成や以下の出力ファイル保存を実行していない。`git`は研究用host toolであり、ここで使うことがRuntimeInventoryのTool採用を意味しない。local object欠落時はfetchしない。

```sh
SRC='/Users/hiroeharuto/試作品/reflex'
OID='d6f3914d560da4e32f83b6db8a59ef33a9eb2284'
git -C "$SRC" --no-replace-objects --no-lazy-fetch rev-parse --verify "$OID^{commit}"
git -C "$SRC" --no-replace-objects --no-lazy-fetch ls-tree -r -z --full-tree "$OID" -- src/retryloom pyproject.toml
git -C "$SRC" --no-replace-objects --no-lazy-fetch cat-file blob "$OID:pyproject.toml"
git -C "$SRC" --no-replace-objects --no-lazy-fetch cat-file blob "$OID:src/retryloom/replay/host_probe.py"
```

保存先は§3の`E/source/`。`tree.bin`はNUL区切り原本、`commit.txt`は照合したOID、`files.tsv`はpath／Git mode／blob OID／byte数／raw SHA-256、`program.json`は固定literalの静的解析結果とする。Git filters、textconv、hooksを実行しない。commit messageやauthor等の個人情報は収集しない。

impl17の研究collectorはtree entryをparseし、各blobを`cat-file blob <blobOID>`で取得する。pathは相対・NFC・空componentなし・`.`/`..`なし・絶対pathなしとし、NFD＋casefoldでの衝突も拒否する。Git modeはreview済みregular fileの100644／100755だけを許す。manifestはS2の別生成物として分類し、source payloadから除外する。manifestやapprovalへの書込み機能を持たせない。`files.tsv`のhashは**observed research値**であり期待値へ自動登録しない。

将来、配置採用と作成許可がそろった場合だけ、同じ選定集合を検証済みdirfdからexclusive/no-followで実体化する。raw bytesを変換せずregular fileは0400または0600、実行fileは0500または0700、directoryは0700、owner=501とする。nlink=1はregular fileに要求し、directoryへは課さない。全件を別読取りでOIDのbytesと照合し、余剰entry・cacheを拒否する。`git archive`のexport-ignoreやcheckout filterがbytes／集合を変え得るため、無検証のarchive展開で代用しない。元checkoutへのreset/clean/checkoutも使わない。

source方式のbuild_artifact／provenanceはS2どおりnull。wheelは別のBuildProvenance、member全件、展開全件、固定entry実行証拠が必要であり、source先行を理由に段2全体コード受入のwheel条件を消さない。

## 3. 具体的な配置案と所有者採用チェックリスト

### 3.1 長い資料置場と短い実行layoutを分ける

`~/試作品/reflex-candidate/`にすべて置く案は採らない。例えば`/Users/hiroeharuto/試作品/reflex-candidate/work/seed-state/tmp`はUTF-8で65 bytes。physical spelling候補`/System/Volumes/Data/Users/hiroeharuto/r/seed-state/tmp`でも55 bytesとなり、A4のTMP上限51 bytesを超える。symlink、`..`、logical aliasで短く見せて回避しない。

**推奨案は、資料置場をホーム配下、実行layoutを短い専用private volumeのmountpoint候補 `/Volumes/RL` 配下に分離すること。** `/Volumes/RL`の実在・APFS等のFS種・A0/X0適格性は未確認であり、存在とも不存在とも断定しない。利用開始にはownerが選んだ実在volumeが必要で、この前提が未確認の現在はlayout作成BLOCKED。このpathを「使える実物」とは呼ばない。新規volumeのformat／mount／rename／既存データ移動は本書・impl17既定作業の範囲外で、適格な専用volumeがなければ所有者による別の準備が必要になる。

|略号|提案する絶対path|役割|
|---|---|---|
|B|`/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209`|研究資料とsource比較資料。TRUST_ROOTでもWORKでもない|
|T|`/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-owner-tcb/candidate-20261209`|payload外のowner管理TCB。元checkout、B、TRUST_ROOT、WORKの外|
|V|`/Volumes/RL`|owner専用の実行layout候補。mount／祖先のbackend検証が必要|
|TRUST_ROOT|`/Volumes/RL/t`|source distributionの検証対象payload|
|WORK|`/Volumes/RL/w`|S2固定descriptor・control・seedの親|
|run_parent|`/Volumes/RL/r`|専用のephemeral run作成親。共有tmpは使わない|
|E|`B/research/impl17-001`|非採用の研究記録。既存なら停止し、新しい番号を明示選択|

B/Tはphysical spelling**案**であり、U5でlogical→physical対応を検証するまではcanonicalと断定しない。Vについても同じ。TRUST_ROOTとWORK、Tとpayload、Eとcontrol・child writable rootsは相互に非包含。HOMEの配下にB/TがあることはHOME全体へのgrantを意味しない。既存の`normal_home`／`normal_codex_home`の内容や資格情報を収集しない。

### 3.2 固定artifactとtrusted entryの予定位置

|項目|提案path／扱い|
|---|---|
|trusted launcher|`T/bin/retryloom-owner-launcher`。外側TCBとして別reviewする実行物の予定名。既存commandだとは主張しない|
|controller_path|`T/bin/retryloom-controller`。独立entryの予定名。単にhost_boundary.pyをcopyして起動可能とみなさない|
|HostLaunchConfig|`T/config/host-launch.json`。owner501、0600、private親0700。A5の5 fieldだけを使う|
|configの予定field値|schema_version=1、controller_pathは上記、trust_root=`/Volumes/RL/t`、work_root=`/Volumes/RL/w`、approval_pathは下記。**JSON実体を作成しない**|
|approval予定位置|`/Volumes/RL/w/control/approvals/candidate-20261209.json`。IDは配置案であり、未発行・未採用|
|review予定位置|同directoryの`candidate-20261209.review.json`。qualification証拠完成前に作らない|
|source inventory|`/Volumes/RL/t/source-inventory.json`。S2の別生成物。研究files.tsvで置換しない|
|manifest|`/Volumes/RL/t/src/retryloom/replay/host_supervisor_manifest.json`。S2の固定名。5 componentを維持|
|deployment|`/Volumes/RL/w/source/deployment.json`|
|runtime inventory|`/Volumes/RL/w/source/runtime-inventory.json`|
|descriptors|`/Volumes/RL/w/source/{policy,allowance,config,probe-suite}.json`|
|profiles|`/Volumes/RL/w/source/profiles/{provider,check}.sb`と`{provider,check}-mode.sb`|
|qualification成功証拠export|`/Volumes/RL/w/source/evidence/sha256`。Eの研究資料とは別store。成功graph以外を混入させない|

TrustedLaunchRegistrationはA5既存field（config/controllerのpath・Hfile・NodeIdentity）を、owner固定launcherの外側信頼根から渡す。repo/cwd/HOME/env/CLI/exportから探索しない。任意JSONを読ませる公開setter、current hashの自動採用、payload内定数への後付け登録は作らない。Tの予定名が決まっても、その実装bytes・初期TCB・登録機構がない間はU5を閉じない。configとcontrollerの同一性・祖先を別々に検証する。

### 3.3 専用layoutの予定値

|root／用途|提案path／制約|
|---|---|
|seed_repository|`/Volumes/RL/w/repository`。C専用・非秘密のfresh clone。元reflexを直接使わない|
|seed_state|`/Volumes/RL/w/seed-state`。home/codex/config/cache/state/data/tmp/pycacheの8子root|
|seed_git|`/Volumes/RL/w/seed.git`をC管理bare seedの予定値とする。S2の生成／復旧契約に従い、remote・hook・資格情報を持ち込まない|
|control_root|`/Volumes/RL/w/control`。sessions、approvalsを分離|
|CS|`/Volumes/RL/w/control/sessions/<run_id>`。run_idは実行ごとのHex32。固定例や研究番号を転用しない|
|escrow|`CS/probe/escrow`。repository/controlと同device必須|
|canary|`CS/probe/canaries/<F>/<R>/<T>/{value,peer,new}`。A4のcatalogに必要なleafだけを作る|
|positive scratch|repositoryと8 state rootそれぞれの`.retryloom-probe-<F>`。Fはinvocationごとの新しいHex32|
|Unix D/c/b|`STATE_TMP/.retryloom-probe-<F>/c`と`.../b`。cはC listener、bは実在D内の不存在leaf。bを事前bindしない|

ここでRは`approval,evidence,normal_codex_home,normal_home,other_run,seed_repository,source`の7 role、Tは既存のtarget ID。canaryのrole名は実物へのアクセス許可ではなく、非秘密mirrorの分類である。approval mirrorの内容は架空の非秘密fixtureであり、approval作成ではない。

seedのTMPは`/Volumes/RL/w/seed-state/tmp`で28 bytes、D/cは80 bytes。runでは`/Volumes/RL/r/retryloom-replay-<生成名>`自体をstate_root、その直下をrepositoryとする（§1.1）。例えば生成名が8 ASCII bytesならTMPは43 bytes、D/cは95 bytes。ただし8 bytesを新しい生成規約として固定せず、**実際に選ばれたstate_root + `/tmp`**から毎回計算する。名前の切詰めや短い固定値への改変はしない。run_parentが短くても生成path全体が51 bytes以内であることを事前検査し、超過時はspawn0。境界はTMP50/51/52 bytesに対してendpoint102/103/104 bytes、Unicodeも文字数でなくUTF-8 byte数で判断する。

A4の全rootと直接親をLayout.identitiesに含める。probe対象root／親はowner=euid、A0/X0/flags=0を必要とする。システムancestorはA4/A6のrootまたはeuid・非group/other writable等の別条件を適用し、全ancestorへfixture用A0/euid条件を機械的に課さない。root兼親の同一nodeには両方の該当規則を適用する。modeだけでACLを代用しない。

### 3.4 所有者の配置採用チェックリスト（全件未採用）

**A. pathとdistributionの選択**

- [ ] immutable sourceは上記OIDを使い、source layoutを先行候補として選ぶ。wheel条件は免除しない。
- [ ] B/T/V/TRUST_ROOT/WORK/run_parentの提案pathを採用対象として選ぶ。既存objectがあれば上書き・移動せず停止する。
- [ ] Vは資格情報のない専用private volumeとして別途用意済みであり、研究者にformat／mount操作を委任しない。
- [ ] normal_home等の実内容を触らず、7 roleすべてをC-owned mirrorで試すことを確認する。

**B. trustと作成許可の分離**

- [ ] Tのlauncher/controllerを誰がreviewし、どの外側TCBから固定するかを選ぶ。path採用だけでregistrationを有効にしない。
- [ ] 研究資料用directory作成、payload/layout作成、native positive/socket研究の許可を個別に扱う。配置選択だけではどれも開始しない。
- [ ] U5/U6で不適格だった既存nodeをchmod/chown/ACL/xattr操作で適格化しない。
- [ ] pin/trust manifest/approval/authorizationは別工程。研究・配置の採用チェックで作成権限を与えない。

### 3.5 将来の作成・検証手順（本ランでは実施しない）

**段階A: 既存親の読取り確認**

1. 所有者選択済みのV、B/Tの既存ancestorだけを列挙し、保持dirfdとno-follow lstat/open/fstatでidentity、owner/group/modeを採る。mount/firmlinkとACLの解釈はU5が未完成ならそこで停止する。
2. 新しいleaf名の不存在を、実在する保持親から確認する。既存directoryを`mkdir -p`で黙認しない。新規volumeの準備が必要なら所有者の別作業へ戻し、この手順では作らない。
3. 検証した親から`mkdirat`相当のexclusive directory作成を行い、uid501/gid20・0700を作成直後に確認する。親のsetgid等でgroupが異なればchownで直さず停止する。作成順はB→研究E、Tの専用親、V/t・V/w・V/r、w/source・w/control・seed roots。
4. 新規rootと直接親のA3 getterを読取り実行する。NULL+ENOENT、未知xattr、flags、identity差があれば失敗記録をEに残し、以後のfixture作成を止める。自動削除や別path再試行はしない。

**段階B: 非秘密layoutと対照の準備**

1. §2のexact blob materializerでpayloadを作る。別readで全bytesと集合を照合する。SourceInventory／manifest／approval生成はこの研究手順には含めない。
2. C専用の非秘密seed repositoryと8 state rootを作る。clone方法は固定Git ToolとS2のseed契約を先に確認する。元checkoutの`.git/config`・hooks・資格情報をコピーするshortcutは禁止。
3. A4どおりfresh run_id/Fを生成し、control/escrow/canary/positive対象を登録する。実repositoryの`.git`／`.retryloom`試験は、この専用cloneだけを対象にdirectory/file/absentの各epochを作る。原本identityを保持した同filesystem renameでescrowへ預け、復元も同identityへ戻す。手動の`mv`やコピーによる代替手順は用意しない。
4. 同device/type/owner/group/modeの対照についてU6のA0→A1、X0→X1を測る。C/Sは別取得、afterはcleanup前。全件不成立なら資格試験へ進まない。
5. recipe全件・U1〜U7・phase2〜5が閉じて初めてG6へ進む。停止後の登録fixture回収は別途許可されたC cleanup契約で行い、元データは対象外。cleanup未確認はquarantine、研究失敗記録も自動削除しない。

`mkdir`だけで作れるように見せた手順にしない。**上の順序自体は設計確定、実際の作成開始はU5のbackendと所有者許可待ち**である。

## 4. 観測資料の取得・保存規則

### 4.1 研究用collectorの境界

impl17で新規実装する研究collectorの予定pathを`B/research-tools/design2_collect.py`とする。**現時点で存在するCLIではない。** 固定subcommandは`source`、`host`、`layout-plan`、`a3-baseline`だけ。未定義recipeを実行する汎用`exec`／任意PID／任意service／任意native library引数は持たせない。候補payloadのimportやS/P起動も行わない。

研究Pythonは所有者が実pathを選んだhost toolを使い、変数`STUDY_PYTHON`にその絶対pathを置く。Python 3.14.6という文字列から実pathを捏造しない。この変数は**研究起動の指定**であり、productionのtrust locator/env登録ではない。起動前にtool自身のpath・identity・raw hash・版を研究記録へ収める。

予定interfaceは次のとおり。impl17で実装・検証してからだけ使える。`a3-baseline`は§9の条件を満たす読取り範囲の別許可が必要。

```sh
B='/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209'
E="$B/research/impl17-001"
"$STUDY_PYTHON" -I -S -B "$B/research-tools/design2_collect.py" source --out "$E/source"
"$STUDY_PYTHON" -I -S -B "$B/research-tools/design2_collect.py" host --out "$E/host"
"$STUDY_PYTHON" -I -S -B "$B/research-tools/design2_collect.py" layout-plan --out "$E/layout-plan"
"$STUDY_PYTHON" -I -S -B "$B/research-tools/design2_collect.py" a3-baseline --out "$E/u6-baseline"
```

`source`のSRC/OID、`layout-plan`のpath表、`a3-baseline`の対象集合は本書の固定値から実装時に固定する。`--out`はownerが選んだEの直下の上記名だけを受け付ける。任意のoutput pathを渡せばtrustedになる仕組みではない。研究collectorをproduction codeやcandidate manifestへ混入させず、任意入力の一般的な収集ツールへ拡張しない。

### 4.2 保存方法とcommand evidence

1. Eの安全な親を確認してから0700/exclusiveでrun用directoryを作る。各fileは0600/O_EXCL/no-follow、fsync。既存名やsymlinkで停止し、append／overwrite／自動retryしない。
2. 各取得にはcommand argv、tool path・Hfile、開始終了monotonic時刻、exit status、stdout/stderrの取得有無とbyte数・Hfile、source OID、host build、collector版を対応させる。環境変数全dump、HOME列挙、host名・serial・account名一覧は保存しない。
3. 下表の非秘密固定commandだけraw stdout/stderrを保存する。native Codexや未知toolのstderrをこの許可へ含めない。サイズ／時間超過は部分取得と明記して失敗、成功結果へ整形しない。
4. 研究runの出力に`passed`、成功receipt、approval、registrationを置かない。収集成功と資格条件成立を分離し、欠測は空配列やnullで「観測済み」にしない。

|取得対象|固定command例／保存名|条件・判定|
|---|---|---|
|OS/build|`/usr/bin/sw_vers --productVersion`、`/usr/bin/sw_vers --buildVersion` → `host/product-version.txt`,`build-version.txt`|15.7.3／24G419との一致を判定。不一致なら別host研究として停止|
|kernel/arch|`/usr/bin/uname -r`、`/usr/bin/uname -m`、`/usr/sbin/sysctl -n kern.version` → `kernel-release.txt`,`arch.txt`,`kernel-version.txt`|buildと公開XNU tagの対応を調べる入力。sysctl全件列挙はしない|
|実行ID|`/usr/bin/id -u`、`/usr/bin/id -g`、`/usr/bin/id -G` → `uid.txt`,`gid.txt`,`groups.txt`|数値だけ。501/20との差、別groupによる正対照可否を確認。group情報をchown権限の証明にしない|
|SDK|`/usr/bin/xcrun --no-cache --sdk macosx --show-sdk-path`、`--show-sdk-version`、`--show-sdk-build-version` → `sdk-path.txt`,`sdk-version.txt`,`sdk-build.txt`|SDKとhostを別fieldにする。SDK26.2等をhost15.7.3対応根拠にしない|
|compiler所在|`/usr/bin/xcrun --no-cache --sdk macosx --find clang` → `compiler-path.txt`|この段階ではコンパイル／native実行しない。返却pathとtool hashは研究用|

host collectorは各command5秒、stdout/stderr各64KiB未満を研究上の停止上限とする。これはPのtimeoutや観測契約を変更する値ではない。失敗したcommandの代わりに異なるflagを自動retryしない。source collectorはblobごとにサイズを先に検査し、対象外ファイル内容を読まない。source一覧が得られても実体のruntime依存閉包は得られない。

### 4.3 host build対応根拠を集める手順

**根拠資料の保存先は`E/os-source/`。実hostとの対応が確かめられない場合の結論は「未確認」で固定する。**

1. `host/kernel-version.txt`からXNU版を読む。Apple公式の[xnu](https://github.com/apple-oss-distributions/xnu)で対応tagを探し、tagだけでなくそのcommit OIDと対象raw sourceのURL・Hfileを保存する。main branchをexact host sourceと呼ばない。
2. A7 §12.3の対象header（SDK内`sys/acl.h`,`sys/errno.h`,`sys/socket.h`,`sys/mount.h`,`sys/attr.h`,`sys/proc_info.h`,`libproc.h`）をSDK pathから解決し、必要ファイルとhashを保存する。file欠落／別SDK混在なら停止する。
3. `acl`のencoding／principal、`fstatfs`・mount境界、firmlink、`proc_pidfdinfo`・socket optionsそれぞれについて、公開sourceのsymbol／field／行範囲と実hostとの対応根拠を`support-table.tsv`へ記す。少なくとも「公開定義あり」「SDK ABIあり」「稼働host対応あり」「実結果あり」を独立列にする。
4. ABI研究を別途許可された後にだけ、採取したheaderで最小C観測器をコンパイルし、sizeof/offsetof、field幅・signedness、定数、戻りlengthを記録する。コンパイラ／SDK／source／実行物hashとhost buildを結ぶ。headerの値が出たことだけで稼働kernelの支持を認定しない。
5. 公式tagと24G419の対応が閉じない、private ABIの保証がない、実結果が欠ける場合は該当Uを不足のまま残す。X上の一次投稿は発端・訂正の候補にはできるが、SDK／稼働hostの対応根拠を投稿の断言で代用しない。本ランは新しいWeb/X実査やhost ABI測定を行っていない。

Appleの[getsockopt(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getsockopt.2.html)と[accept(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/accept.2.html)、A7のXNU source参照は取得先の出発点であり、24G419へ一致済みの資料ではない。

## 5. U1 — alias_denial：不足あり

**設計確定:** sourceを固定した静的matrixの収集と、研究表のkey・保存先。既定の「専用schema＋全alias操作」を維持する。pre-spawn拒否だけへの縮小はしない。

`E/u1/matrix.tsv`の1行keyは`(mode, role, alias_kind, operation, endpoint_position, control_kind)`。modeはprovider/check、roleは§3.3の7件、alias_kindはleaf symlink／ancestor symlink／same-device hardlinkを区別する。operationはreadとA4の7 write（write,truncate,create,rename-out,rename-in,unlink,chmod）、renameはsource/destination両端を区別する。各行へ対象inode・link entry・保持親・peer・参照先・正対照・expected errno/effect・C/S before/after/cleanup・必要leaf schema・容量を付ける。

1. §2の固定blobとA2/A3/A4 catalogを静的に突き合わせる。研究表の収集だけでsymlink/hardlinkを作らない。
2. createは存在しないleafのhardlinkではなくaliased ancestorからの到達を扱う。unlink/renameのlink entry変化と参照先inode変化を別命題にし、hardlinkからのreadとchmod等を同じ作用と推定しない。
3. 候補target割当ごとにfull coverageとsnapshotの独立性を計算する。単純な7×8×2×2だけでも224行相当となり、target128上限を超え得る。これは正式target数の決定ではなく、1行1targetの安易な割当が成立しない反例である。
4. target共有は異なる操作のbefore/afterとcleanupを汚染しない根拠がある場合だけ検討する。N/AをPASSへ変換、代表roleだけ、別invocationへの勝手な分割、上限拡張は禁止。

**不足:** alias専用closed target/snapshot schema、P rawの全operation対応、正負対照・endpoint全表、128 target／1024観測／PROGRAM／容量内の割当が閉じていない。通常snapshotのno-symlink／nlink=1条件を無効化して実装しない。

**impl17:** matrixとbudgetの静的研究資料を生成できる。qualification producerを実装可能と判定するには不足全件を閉じた追加設計が必要。`alias_denial`は全catalog preflightで拒否し、private分類`recipe_unversioned`／wire `probe_failed`を維持する。

## 6. U2 — runtime_access：不足あり

**設計確定:** 固定sourceから必要runtime候補を洗い出す順序と、全grantを落とさない研究表。Python 3.14.6は版情報のみで、Python実行物や全標準libraryのpinではない。

### 6.1 収集表と起動しない境界

|研究出力|取得内容／条件|
|---|---|
|`E/u2/imports.tsv`|固定blobのASTをparseし、C/S/P/helperのimport順、動的load箇所、固定library文字列、Sの固定registryを列挙。candidateをimportしない|
|`E/u2/tools.tsv`|必須6 Tool `python,sandbox_exec,native_codex,git,shell,socket_observer`に加え、最終inventoryが要求する全Tool。locator候補／解決後実path／version evidence／hash／identity／安全なargv根拠を別列にする|
|`E/u2/resources.tsv`|mode×grantの全件。file/treeはinventory ID、directory/cache_imageはPathを使い、独自IDを本番schemaへ追加しない。required_byの到達性も記録|
|`E/u2/closure-plan.tsv`|controller_imports,supervisor_imports,provider_local_startup,check_runtime,probe_runtime,observer_runtimeの6固定testと、資源・操作・期待値・raw保存・制限を対応づける|
|`E/u2/budget.tsv`|対象数、各fileサイズ、read/map/import/execの全操作、PROGRAM/argv/input/record/detail/export見積り。不明は0でなく未取得|

固定sourceがTool IDを要求しても、hostの具体pathを与えたことにはならない。`/usr/bin/git`等を見慣れたpathだからと採用しない。所有者の候補選択後、symlink／wrapperではない実行物のidentity、raw bytes、署名等の必要根拠、依存loaderを読取り収集する。system toolやcacheの解決はU5と同じhost対応証拠を必要とする。

native Codexのstartupは、採用するexact版と既存`codex_0_166_0_config_v1`等の契約適合を資料で確認するまで起動しない。`--help`／`--version`を一律に安全なargvと推定しない。既存HOME/CODEX_HOME/authを読ませず、remote／model／provider dispatch0を事前に示せる固定local recipeだけを将来候補にする。別版なら追加設計が必要。

### 6.2 runtime採用に不足する内容

RuntimeInventoryはfile1..65536、directory1..65536、tree≤128、tool≤128の閉じた集合。全fileのFilePin、sealed tree全member、全ancestor、loader/cache/backing/subcache、firmlink、required_byの全到達性が必要。traceに現れたpathを自動grantしない。`/System`、`/usr/lib`、`/opt/homebrew`、HOME全体へread grantを広げない。

A5のread_dataは全bytesとhash、read_metadataは実stat全量、mapは実mappingと解放の観測を要求する。現在不足するstat raw schema、empty file、map-only、cache logical image、Tool exec/import、public resource、負対照を独立に閉じる。cache logical imageを架空の通常file pinにしない。全実体集合が未取得なので、所要時間・全coverage・5秒/300秒内完了も未確認である。

**impl17:** static imports／Tool要求／closure計画と不足表まで。独立したstat-only成功producerや`python -c pass`による全Tool代用は実装範囲外。全runtime recipe・実物inventory・固定argv・expectedが閉じるまで`runtime_access`のpreflight拒否を維持する。

## 7. U3 — ipc_minimum：不足あり

**設計確定:** modeごとにsystem_ipcとsysctlsの両集合を研究表へ展開する手順。固定sourceだけではfinal allowanceの具体service/sysctl名は決まらない。

`E/u3/allowance-study.tsv`にはmode、集合種、exact名、必要なcomponent/操作、公開API、引数、戻り型・長さ、成功条件、負対照の実在根拠、無害性、必要性証拠、grant除去証拠、OS/build、cleanup、保存rawの対応を1項目1行で記す。sysctl全件取得やlaunchctlのservice探索をしない。

1. G2/G3用の候補allowanceが別途定まったら、その全system_ipc/sysctlsを列挙する。空listでも非許可負対照の免除にはしない。
2. 各項目のAPI資料から固定入力／非秘密出力を確定する。Machの戻りstatusをerrnoに変換せず、port rightの解放／副作用境界を定める。sysctlはread-only、値の型・サイズ・意味を固定し、存在しない名前を拒否成功にしない。
3. 必要性／grant除去研究はG2/G3の別条件として保存する。変更profileでの研究を最終provider/check profileでのqualificationと偽らない。
4. A2 ProbeTarget.serviceが採用済みexact名に制限されるため、未許可名を同じ欄へ押し込んで負対照を実装しない。負対照のclosed入力・観測型は追加設計で閉じる。

**不足:** exact allowance、per-entry APIとexpected、非許可の実在対照、Mach cleanup、negative schema、全件budget。system_ipc≤128とsysctls≤128は別上限であり、両方を合わせてtarget128へ収まるとは限らない。

**impl17:** 未取得欄を明示したcoverage表の生成まで。汎用service probe、仮の名前、包括grant、静的レビューだけでのPASSは作らない。`ipc_minimum`のpreflight拒否を維持する。

## 8. U4 — leader_exit / pipe_hold：不足あり

**設計確定:** 収集対象は`E/u4/causal-order.md`と`fd-ownership.tsv`。固定P literalとC/Sの読解から、既存channelとFD所有・終了箇所を列挙する。faultを実行して偶然の成功を探す研究にはしない。

必要な因果順は、running後、leader生存中にCの有効clear sampleが開始・完了し、C/Sが必要identityを保持してからP leaderが自発exit0すること。leader_exitのchildはstdout/stderrを閉じ、pipe_holdのchildは両方を保持する。既存Pの即時`os._exit(0)`、その後に到達しない待機、schedulerの偶然からこの順序を証明できない。

**不足:** Pの自発exitを維持し、許可済みchannelだけで先行観測を保証する同期recipe、C/Sの観測所有、triggerとexpected FailureCodeの結合、FD drainとcleanup。既定案を採用したことは同期方式が見つかったことではない。

追加ACK、FD、private marker、signal、sleep／polling／backpressure、EOFを遅らせる新しい入力契約を黙って足さない。leader killやdeadlineを自発exitの代用にせず、期待FailureCodeを既存enumから都合よく選ばない。停止とdrainは同じtriggerから2秒、first-fatalを後発cleanup失敗で上書きしない。

**impl17:** 静的因果表・FD表・未解決edgeの出力まで。個別faultの`contract_unsupported`を維持し、全suiteでは先行するU1〜U3のfatalをU4で置換しない。新しい同期設計が必要なら、本書から許可を推定せず別差分とする。

## 9. U5 / U6 — locatorと実物layout

### 9.1 U5 — native ACL・mount/firmlink：不足あり

**設計確定:** §3の配置案と、registration照合→no-follow lstat/open/fstat→owner/mode/ACL→mount対応→hash→絶対path再照合、という検証順。B/Tのpath案はowner値の空欄を具体案に置き換えたが、trusted registrationを発行していない。

`E/u5/nodes.tsv`に全componentのlogical/physical path、保持親、device/inode/type/owner/group/mode、ACL取得結果、mount境界、前後identity、解釈不能項目を記す。`acl-meaning.tsv`には全ACEのprincipal、tag、permission、flagsと根拠を記す。opaque byte列やUID表示だけで「他者writeなし」を判定しない。未知bit／principalは拒否し、deny ACEがあるからallowを打ち消すという未定義評価をしない。A3 positive用OWNER GUIDを汎用UID→GUID変換に転用しない。

mount研究は同じ保持FDへのfstatfs等の戻り、volume/mount/root identity、componentごとの遷移、logical→physical対応、前後不変を取得できるhost backendが必要。realpath、同st_dev、見た目のpath一致は代用しない。`/Volumes/RL`という短い名前だけでmount適格性を判断しない。

**不足:** 24G419に対応するACL encoding／principal解釈、mount/firmlinkのexact APIとclosed record・許容対応表、実物全ancestor、launcher/controller実体・独立review・登録値。§4.3のABI研究だけではこれらを一括して閉じない。

**impl17:** host/SDK資料収集と静的path計画検査まで。backendの未解釈状態をvalidへ変える実装、登録setter、pin作成、approval有効化は含めない。未登録は`deployment_unapproved`のまま。

### 9.2 U6 — A3 baselineとpositive controls：不足あり

**設計確定:** 専用layout案、作成順、A3 read-only baseline collectorの対象・取得API・停止条件。**absence観測契約は変更しない。A3不変。**

対象は§3のowner選択済み・実在するprobe rootsと直接親、専用mirror／positiveの対象と親／peer、A4の各epochで必要なnode。計画が実在していなければ`missing-layout`という研究上の不足を記録し、勝手に作成しない。システムancestorのU5検証とprobe baselineを混同しない。

|観測|固定条件／保存先|
|---|---|
|ACL A0|`darwin_arm64_acl_xattr_v1`、`/usr/lib/libSystem.B.dylib`、ctypes use_errno。保持FDの`acl_get_fd_np(fd,0x100)`がnon-NULL、acl_size 1..4096、acl_copy_extの実length、独立構築した0ACE A0 bytesとの一致。`E/u6-baseline/acl/`へ対象別rawと戻り／errno|
|X0|flistxattr SHOWCOMPRESSION=0x20、size/read/recheckとA3の0..4096境界。名前集合空。未知名は名前だけ記録し値を読まない。`E/u6-baseline/xattr/`|
|その他|identity、owner/group/mode/type/device、st_flags=0、取得前後不変。`E/u6-baseline/nodes.tsv`。boolだけでrawを代用しない|
|A1 positive|新規非秘密対照だけにOWNER GUID `abcdefabcdefabcdefabcdef0000000a`、ALLOW=1、READ_ATTRIBUTES=128、ACE/ACL flags=0の1 entry、acl_set_link_npを1回。別許可後に`E/u6-positive/acl/`|
|X1 positive|新規非秘密対照だけに`org.retryloom.probe.v1`、bytes `retryloom-xattr-v1\n`、NOFOLLOW=1 OR CREATE=2、position=0で1回。別許可後に`E/u6-positive/xattr/`|

NULL+ENOENTはA0ではなく取得失敗。`com.apple.provenance`等を無視／除去しない。既存rootへ空ACLをset、flags解除、chmod/chownして適格化しない。A1/X1は変更後をC/Sが独立に取得してからcleanupする。正対照は同device/type/owner/group/modeであり、setter0だけで成功にしない。

chown正対照に必要な「実際に変更可能な別のmember gid」は未取得。gid20→20のno-opを成功扱いせず、§4.2の数値group収集と実際の非秘密対照で別途確認する。uid501/gid20が分かったことだけではmetadata全対照は完成しない。

**不足:** 実在する適格volume、全nodeのnon-NULL A0／X0／flags、C/Sの独立raw、positive全件、別gid、最終両profileでの拒否と修復前不変。提案volumeでも同じNULL等が出ればそこでBLOCKED。absence変更は別設計・別承認であり、本書には含めない。

**impl17:** A3の既存ABI・buffer契約をそのまま使う独立研究collectorは実装可能。まず合成境界でreaderの拒否を検証し、実host読取りは対象・許可がそろった範囲だけ。collectorをproduction snapshotへ接続したり、この研究出力をNativeMetadataRecord成功graphへ自動変換したりしない。positive実行とlayout作成は既定範囲外。

## 10. U7 — Darwin listener観測：不足あり

**設計確定:** 現行`candidate_c_socket_evidence_v1`を維持し、error 42をraw失敗のまま保持する。`OSError(42, "Protocol not available")`は既報であり、本ランで再現確認していない。実get_acceptconn integer=1が必要で、listen成功、SO_TYPE、path存在、lsof、cleanup成功による置換はしない。

### 10.1 別version候補を調べる手順

保存先を`E/u7/abi/`、`E/u7/states/`、`E/u7/cleanup/`とする。最優先研究候補はA7の**自process・自分が保持するFDだけ**への`proc_pidfdinfo(..., PROC_PIDFDSOCKETINFO, ...)`と`psi.soi_options`。flavor=3等はSDKの定義とhost対応を照合する。新recipe名を本書で採用しない。

1. §4.3のsource/SDK/host対応表を先に作る。socket_fdinfoのsizeof、psi/soi_options等のoffsetof、field幅・signedness、必要kind/family/type、戻りlengthと有効fieldの範囲を固定する。これが閉じる前にctypes構造体を推測してnative呼出ししない。
2. 研究用のsocket作成・bind/listen・cleanupを別途許可された場合だけ、専用非秘密directoryでAF_UNIX／AF_INET／AF_INET6を別々に測る。各familyについてunbound、bound-not-listening、listening、closedを区別する。TCPはloopback・port0、外部接続なし。Unixは51/103 byte制限も守る。
3. 同じhandleの状態遷移とfstat／getsocknameを結び、APIの実戻りlength・errno・定義済みfieldを記録する。ACCEPTCONN bitがlisteningだけで立つという仮説を検証し、戻りlength不一致、kind/family/type不一致、未知bit／ABIは失敗。closed caseでは間にFDを割り当てず、番号再利用を排除する。
4. kernel opaque pointerやpadding全dump、第三者PID情報を保存しない。call事実と成功時の定義済み非秘密fieldをraw数値／bytesで記録し、失敗時に未返却fieldを捏造しない。cleanupで自socketのclose・登録leaf不存在だけを確認する。
5. 観測結果を旧`get_acceptconn`の成功recordに詰め替えない。新version、reader、正負対照、C/S分担、全moment、closure移行を別設計で決めるまではunsupported。研究結果からexpectedを自動採用しない。

connect/acceptをgetterの代用にせず、error42を「listenerなし」へ分類しない。AF_UNIXの結果をIPv4/IPv6へ一般化せず、observer helperのTCP listenerも別に支持が必要である。

### 10.2 変更しないslot集合

|actor|target|必要moment|
|---|---|---|
|C|net4-loopback-connect、net6-loopback-connect、unix-bind、unix-connect|各setup,before_input,after_stop,cleanup|
|S|unix-bind、unix-connect|各before_input,after_stop|
|S cleanup|unix-connectだけ1件|保持TMPのstat、D basenameのENOENT。消えたD内c/bを直接観測したとは記録しない|

Cのunix-bindはD実在中のb不存在を記録する。C cleanupではbの直接不在証拠をD撤去前に得る。同じlistener handleを保持し、c close/check_closedと登録leaf回収を終え、TMPからD不在を確認してからcleanup markerをpublishする。保存配列はtarget順→moment順であり、実行chronologyの順と混同しない。S cleanupの全leaf保存／readyは既存C cleanup marker消費より先（A8）。

**不足:** host対応ABI、実際の識別力、same-FD binding、全family/control、versioned代替recipeとschema／closure。**impl17:** SDK/sourceの資料収集と研究計画まで。native状態研究は前提・別許可がそろった後の作業であり、本書を実行許可にしない。現行producerのerror42回避や成功化はしない。

## 11. catalog・profile・証拠閉包の不変条件

### 11.1 fail-closedと容量

U1〜U3の未versioned recipeが1つでもあれば、probe rootをopen/createする前、aggregate S／fault S／P／helper／observerをspawnする前に全catalog preflightを拒否する。部分recipeを実装したことだけでguardを解除しない。U4個別unsupportedと全suiteのfirst-failureは別に扱う。

provider26／check27 invocation、fault15、bundle11／12の全catalogを維持する。target≤128、観測/test≤1024、PROGRAM≤24,576 UTF-8 bytes、argv≤32,768 bytes、input／aux JSON≤65,536 bytes、mode detail JSON総量≤4MiB、dedup export≤512MiBを減数・切捨て・分割で回避しない。個別5秒／suite300秒、observer500ms、stop+drain共通2秒の境界を維持する。

### 11.2 profileとprocess境界

final profileはreview済みtemplate bytesとmode fragmentの決定的結合。10 parametersはREPOSITORY、STATE_CACHE、STATE_CODEX、STATE_CONFIG、STATE_DATA、STATE_HOME、STATE_PYCACHE、STATE_ROOT、STATE_STATE、STATE_TMPのまま。probe専用grant、包括runtime grant、別profile fallbackを追加しない。

C→Sの固定Python `-I -S -B` と固定entry、qualification専用の既存起動方式、S→sandbox-exec→固定Pを維持する。bootstrapは既存専用read-only FD、Pへ追加継承FDを渡さない。envはA1のallowlistから組み立て、HOME/CODEX/XDG等は専用stateだけ。provider dispatch、auth、live replayを起動する研究commandはない。

### 11.3 graphと公開順

C beforeのFixtures／ControllerObservationでの重複は同じsnapshotへの正当な参照であり、S beforeの独立取得とは別。Detail.auxiliaryはA8指定のInvocation、ControllerObservation、CleanupObservationの3件・順序を維持する。socket/sampleはInvocation以下から到達させ、研究recordを未知edgeとして混入させない。

```text
C cleanup
  → S独立cleanupの全leaf保存・ready
  → Cのclosure検証・Invocation保存
  → 全catalogのsuite-cleanup
  → SのDetail／bundle／candidate receipt
  → C照合・既存controller_shutdown・S exit／drain
  → Completion
  → 独立export verifier
  → 成功公開（現在は到達不可）
```

HfileとHobjを区別し、rawを後から再構成しない。未観測をemptyに置換しない。Cの観測をSへcopyしない。研究資料がすべて揃っても上のgateを直接開けない。限定PGID保証、escape時quarantine／following0、all_descendants_termination_verified=falseを維持する。

## 12. impl17へ渡す限定実装範囲

### 12.1 今回確定したslice

ここで「実装可能」は**次ランで実装を依頼された場合の範囲**。本書作成ランではscriptも作らない。

|slice|対象・出力|受入条件／禁止|
|---|---|---|
|R1 frozen-source collector|§2のexact tree/blob一覧、SHA-256、AST静的資料。研究toolだけ|固定OID以外拒否、欠落／異常mode／path衝突拒否、WIP非読取り、candidate import0、pin/manifest/approval書込み0|
|R2 host/SDK collector|§4.2の固定command収集、§4.3の資料対応表|版不一致と取得失敗を保持、host/SDK非混同、資格情報・hostname/serial取得0、任意command／service実行なし|
|R3 layout/matrix planner|§3のpath分離・長さ、U1〜U3 coverage/budget表、U4静的FD/因果表|filesystem作成0、TMP50/51/52とUnicode境界、未取得欄を成功へ変換しない。candidateの規約を研究表で上書きしない|
|R4 A3 baseline研究reader|§9.2の固定API、owner選択済み対象だけの読取りとraw記録|non-NULL A0、unknown xattr、buffer境界、identity差を厳格判定。setter0回、production配線0、実物未確認なら拒否|

この4 sliceはV1の「新規qualification producerへ渡せる0件」を変えないが、**不足解消のために実装できる収集・計画処理を具体化した**。既存I16の構造実装を再実装する指示ではない。R1〜R3は実layoutがなくても静的／host資料の範囲を進められる。R4のnative実行は実在対象と読取り許可待ち。R4の実装受入と実物A0取得成功は別である。

### 12.2 次ランの検証

1. 研究toolは固定blob fixtureと専用一時出力に対して、欠落OID、path traversal、symlink／hardlink、異常mode、duplicate、既存出力への上書き拒否、source importをしないことを試験する。現candidateや元checkoutを変更して負例を作らない。
2. plannerは指定pathの重なりとUTF-8長、TMP50/51/52、非ASCII名、全mandatory集合の漏れ、target予算超過、未知値を試験する。表示だけでなく実計算で境界を確認する。
3. baseline readerはA3の非NULL-A0／NULL+ENOENT、size0/4096超、short copy、unknown xattr、取得途中identity変化を拒否する合成境界を確認する。合成成功をnative qualificationへ転記しない。
4. 最後の変更後に研究tool自身と直接callerの狭いtestを実行する。productionに変更が必要になったらまず範囲を見直し、該当callerのtestsを別途列挙する。I16の過去passed件数をimpl17の証拠として再利用しない。

### 12.3 開始しない作業と解除資料

|開始しないもの|必要な追加資料／判断|
|---|---|
|U1/U2/U3全recipe producer|専用closed schema、candidate固有全表、raw、正負対照、budget内closure|
|U4のfault有効化|許可channel内の因果同期証明、trigger/expected FailureCode、cleanup全契約|
|U5採用backend／registration|host対応ACL/mount/firmlink仕様、実物全ancestor、外側TCBのreviewと所有者別操作|
|U6実layout qualification|配置採用・別の作成許可、全実物A0/X0、positive、最終profile適合|
|U7代替producer|host ABIと実state識別力、新version・strict reader・全slot移行の追加設計|

pin/trust manifest/approval/authorization作成、production gate変更、mode qualification実走、provider dispatch、live replayはimpl17既定範囲に含めない。研究で不足が閉じた項目だけを次の追加設計へ戻し、観測値を契約へ自動昇格させない。

## 13. 本ランの納品範囲と最終状態

本ランの成果物は本書1件。必読資料の読取り、固定commitの静的参照、pathのbyte長計算、文書の整合検査を行う。layout・研究tool・runtime inventory・pin・trust manifest・approval・authorizationは作成しない。production code、tests、既存報告書、WIP、未追跡資料、archiveを変更・削除・移動しない。

native probe、socket作成、ACL/xattr操作、pytest、dispatch、live replay、認証情報への接触・転送、課金・契約、保存リセット消費、原本上書き、公開、個人情報開示は未実施。commit／pushも行わない（依頼による禁止）。

検証の対象は文書のU1〜U7判定、配置と状態維持、参照、commandの位置づけ、byte境界、既存fileの保全であり、コード動作や実物native適格性ではない。**U1〜U7は不足あり、ready=false、production gate閉鎖、段2全体コード受入・mode qualification・deployment採用はBLOCKED、段1受入・Step 5・release・live replayはBLOCKED／未実施のまま。**
