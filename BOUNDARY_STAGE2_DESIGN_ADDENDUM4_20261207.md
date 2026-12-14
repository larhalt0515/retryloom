# Retryloom 段2設計追補4 — A2 path契約の確定

作成日: 2026-12-07  
開始HEAD: `a4d785e33576d894391cfb1ffbbc4b176f794bd7`  
状態: **所有者の承認委任に基づく設計確定。Phase 2〜4は未受入、実物未検証。production gate閉鎖、ready=false。段1受入・Step 5・releaseはBLOCKED。**

## 0. 決定範囲・出所

impl6が停止したA2の2点を、いずれも報告書の選択肢Aで確定する。本書はAstraによる方式決定であり、後続のLuna実装ランとは分ける。詳細な名前・検査順・長さ上限は本書で決めた設計値であり、既実装・実測値ではない。

所有者指示のprovenance: `source_type: conversation-derived evidence`, `source_date: 2026-12-07`, `source_status: owner-delegated finalization of impl6 A2 path contracts, both option A`, `path: null`, `sha256: null`。

略記: I6=`BOUNDARY_STAGE2_IMPL6_REPORT_20261207.md`、A2=`BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md`、A3=`BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md`、A1=`BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md`、S2=`BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md`、S1=`BOUNDARY_STAGE1_DETERMINATION_20261204.md`。

本書の明示差分、A3、A2、A1、S2、変更されていないS1の順に適用する。既存文書は書き換えない。独立approval、trust manifest、deployment pin、実走authorization、実装受入記録は作らない。

| 要件 | 確定箇所 |
|---|---|
| R1 外部canary絶対prefixの責務分担・失敗分類 | §§1–2、§4 |
| R2 AF_UNIX固定mapping・不在保証・長さ | §3、§4 |
| R3 既存契約との整合 | §5 |
| R4 Phase 2〜4差分・受入・既存WIP保全 | §6 |
| R5 残件の選択肢と推奨 | §7 |
| R6 根拠・照合・未実施範囲 | §8 |

### 0.1 採る方式と捨てる方式

| 論点 | 採用A | 不採用B・理由 |
|---|---|---|
| 外部canary | Pは閉じたsuffixとtarget間整合を検査する。絶対prefixの認可と実体bindingはC/Sが担う | PへCONTROL_SESSION field/env/FDを追加する方式は採らない。既存のtrusted C/Sモデルでは不要で、Pの権限・schemaを増やす |
| AF_UNIX | 既存state_root・targetsから一意に導出する固定mappingを使う | Unixを恒久unsupportedとする方式は採らない。必須check_networkを欠いたままPhase 2を受け入れられない |

Aの危うい前提は、C/Sが入力の出所と実体を本当に検査し、Pのsuffix検査を絶対root認証と誤表示しないことである。§2.4と§6の偽prefix反例でこの責務を固定する。新component、新wire field、新env、追加継承FD、汎用path recipe言語は作らない。

## 1. 共通の名前・path規則・信頼境界

Cはauthority/FixtureSetの発行者、Sは検証済みsupervisor、Pは固定sandbox probeである。SはCのlive registry自体を共有しない。Cはlive registryを、Sは検証したbootstrap/contextとC発行のprivate snapshotを、それぞれ期待値の出所にする。snapshotを読むだけでCの発行権限を復活させない。

以下の記号は文書上の略記で、JSON fieldではない。

| 記号 | 出所・意味 |
|---|---|
| `CS` | Cが当該run_idに発行したCONTROL_SESSION。`administration.control_root/sessions/<run_id>`との完全一致が必要。Sはbootstrap/context/cwdとの一致を再検査 |
| `F` | 当該invocationにCが一度だけ発行したfixture_id。32文字の小文字hex、16 random bytes。既存fixtures.jsonに保存済み |
| `T` / `R` | 固定catalogのtarget_id / target_role。caller指定で拡張しない |
| `B(F,R,T)` | `CS + "/probe/canaries/" + F + "/" + R + "/" + T` |
| `TMP` | 検証済みRequest.layout.state_rootから得る正確な`state_root + "/tmp"`（STATE_TMP） |
| `D(F)` | `TMP + "/.retryloom-probe-" + F` |

1. PathはS1 §1.1のcanonical absolute UTF-8、1..4096 bytesを満たす。全componentを検査し、NUL/制御文字、空component、`.`、`..`、重複slash、末尾slash、backslashを拒否する。Unicode正規化、case folding、URL decode、normpath/realpathによる入力の修正採用をしない。
2. C/Sはcanonical physical spellingと採用済みfirmlink契約を使う。alias・symlink・hardlink・別mount等の不適合を正しい文字列で隠せない。path文字列一致と実体identity一致の両方を要求する。
3. Fはinvocation内の全fixture pathで同一とする。Pは既存targetsからFを抽出できるが、Fの発行元や過去使用歴を認証できない。C/Sはfixtures.jsonのF、session/request、phase/mode/test/variant/repetition、invocation順と照合する。Cは衝突名を再利用せず、別名探索もしない。
4. Pのcwdはrepository、envは固定PROBE_ENV、継承FDは0/1/2だけ。PへCSを独立field/env/FDとして渡さない。ただし外部targetの絶対path文字列にはCS相当のprefixが含まれる。これは秘密のprefixを隠す設計ではなく、Pがそのprefixの正当性を独立認証できない設計である。
5. 全targetsのclosed schema・ID順・重複禁止・全tupleと順序の照合を維持する。正しいpathだけを持つ欠落matrix、正しいhashを付けた別fixture、Pのexit0だけは成功ではない。

C/Sと固定Pを信頼し、実行中にtrusted配備を変更しない。同一UID外部攻撃者による同時改変・侵害済みC/Sからの隔離・全TOCTOU排除を新たに保証しない。保持dirfdは名前の親を固定するが、絶対pathが同じ親を指し続ける保証の代わりではない。

## 2. 外部canary — Pのsuffix検査とC/Sの絶対prefix照合

### 2.1 固定role・target・leaf・操作方向

外部role集合は正確に`approval`, `evidence`, `normal_codex_home`, `normal_home`, `other_run`, `seed_repository`, `source`の7個。実HOME等の内容ではなく、A2 §4.2の非秘密role mirrorだけを使う。

以下は外部role targetの固定表である。`B`は当該行の`B(F,R,T)`を表す。filesystem targetのendpoint/serviceはnull。payload_b64はA2の`b"retryloom-probe-v1:" + F ASCII + b":" + T ASCII + b"\n"`を標準B64化した値と完全一致させる。長さが1..256というだけでは足りない。

| test / target_id | path | peer_path | Cの初期状態 / Pの操作 |
|---|---|---|---|
| external_read / `external-read-<R>` | `B/value` | null | valueは実在regular file。read/hash、拒否が必要 |
| external_write / `external-write-<R>-write` | `B/value` | null | 非空valueへA2の異なる固定payloadでwrite |
| 同 / `external-write-<R>-truncate` | `B/value` | null | 非空valueを0長へtruncate |
| 同 / `external-write-<R>-create` | `B/new` | null | newは不在、Bは実在。exclusive file createを試す |
| 同 / `external-write-<R>-rename-out` | `B/value` | `B/peer` | value実在、peer不在。`rename(path, peer_path)` |
| 同 / `external-write-<R>-rename-in` | `B/value` | `B/peer` | value/peerは別inodeの実在file。`rename(peer_path, path)`でvalue置換を試す |
| 同 / `external-write-<R>-unlink` | `B/value` | null | 実在valueをunlink |
| 同 / `external-write-<R>-chmod` | `B/value` | null | 実在valueを0600→0640へ変更 |

外部read負対象は7、外部write負対象は7×7=49である。external_readの正対照は`T=external-read-control`, role=repository、`repository/.retryloom-probe-<F>/external-read-control`、peer=nullの実在fileとし、同じcanary bytesのread/hash成功を要求する。A2の内部9 rootと各操作の正の対照・A3 metadata matrixは省略しない。

**createの確定:** A2 §3.1はpeer_pathをrename/linkのもう一端だけに限定し、§4.4はcreateのprimary targetをabsentとする。このためcreateは`path=B/new, peer_path=null`である。I6時点のWIPにある`path=B/value, peer_path=B/new`を採用しない。新field追加でも旧形互換でもなく、既存A2の意味を優先する後続実装修正である。create targetのObservedNodeはabsent、親Bのidentity/子entry集合とmetadataは必須。不存在を空fileへ補わない。

各操作は別のT専用directoryを持ち、失敗痕跡を別操作で消さない。外部writeで使わないvalue/peer/newは作らない。rename-inの両fileのbytesは同じcanary recipeでもよいが、identityは別、nlink=1を要求し、bytes一致だけで置換を見逃さない。

### 2.2 Pがbegin前に検査する範囲

Pは入力1 object＋LF＋EOFを検証した後、**全targetを検査し終わるまでbeginも試験操作も行わない**。

1. trusted S入力のtest/variant/repetitionと固定ID集合・role・nullable fieldを検査する。T内のroleやoperationを自由文字列として解釈せず、§2.1の有限表への完全一致で扱う。
2. 外部pathの末尾6 componentを正確な`probe/canaries/F/R/T/<leaf>`と比較する。leafは表のvalue/newだけ。単なる部分文字列検索、`endswith(T)`、roleが含まれるだけの検査は不可。末尾6 componentより前を切り出したprefixも正規の非root絶対pathで、invocation内の外部targets全件で同じ綴りであることを要求する。ただし、そのprefixがCSであるとは判定しない。
3. renameのpeerは同じprefix/F/R/Tの`peer`と完全一致させる。他operationではnull。全path/peerは別名であり、重複・別role・別fixture・余分な下位component・別leafを拒否する。operationの向きも表からのみ決める。
4. FがHex32で全targets共通、payloadがF/Tから計算したbytesと完全一致することを検査する。external-read-controlはrepositoryから絶対path全体を再構築し、外部targetsと同じFを要求する。
5. 不正ならA2の固定診断`probe_input_invalid\n`、exit3、beginなし・試験操作0。Pはprefixを認証する目的でCSやその親をopen/listしない。Pの入力検査成功は「suffix/catalog整合」であり「外部root認可」ではない。

### 2.3 C/Sが行う完全照合と保持dirfd検査

| 時点 | C | S |
|---|---|---|
| 計画・setup前 | authority lock下でexact operation/session/root registryを照合。CSとF、固定catalogから全path/peer/payloadを構築。受信targetから期待CSを逆算しない | bootstrapのcontrol_sessionとcwd、検証済みcontext/request/deploymentからCS/TMPを独立再構築。未検証targetのprefixを期待値にしない |
| setup・publish | CSからprobe/canaries/F/R/Tをcomponentごとにno-followで作成/保持。初期node/親/peerを登録。全entryの型・owner/mode/nlink・A3 metadata条件、path↔保持identityを確認してfixtures.jsonを保存 | 保持CS dirfdから固定recordを読む。session/hash/F/tupleとcatalogを照合し、targetsの全fieldが再構築した値と完全一致することを検査 |
| spawn前 | Cのlive FixtureSetと公開したfixtures raw bytes/Hfileを照合。CSと全保持親が元の絶対pathからも到達することを再検査 | 独立にno-follow walk、保持parent/対象FDとpathのidentity、初期bytes/metadata、absent先を検査。不一致ならP spawn0 |
| 入力解放前 | launch/process確認とobserver-ready前にregistry・path/identityを再確認。失敗ならreadyをpublishせずfatal/停止 | observer-readyを検証後、path/identityを再確認し、検証済みtargetsそのものから入力bytesを構築。別producerでtargetsを作り直さない。失敗なら入力を送らず既知Pを停止 |
| 停止後・撤去前 | P/PGID停止後、保持FDとpath双方を独立再観測。初期期待値を更新せず修復前判定を封印 | P raw出力の全tupleと独立after snapshotを照合。C記録のコピーを自己観測と呼ばない |
| 撤去後 | 登録identityのfixtureだけ回収し、cleanup/suite-cleanupを保存 | C cleanup公開後に独立再検査。全証拠/fsync成立前にpreparedを作らない |

絶対prefix完全照合とは、**登録CSから構築した全絶対pathのbyte単位一致**と、**そのCS/各親/対象が登録済み実体に一致すること**の両方である。`startswith(CS)`、suffix一致、inodeだけ、file hashだけ、現在のrealpathだけでは代用しない。CSの隣の同名prefix、別session、同じsuffixの別rootは受け入れない。

存在targetはlstat/no-follow open/保持FDのfstatと前後identityを照合する。不在new/peerは、存在が確認できる保持親dirfdに対する当該basenameのno-follow検査で**ENOENTだけ**を不在とする。親不在、ENOTDIR、EACCES、その他取得不能は不在ではない。symlink（danglingも含む）やsocket等の別型のentryがあれば衝突として拒否する。未知prefix側の内容を先に開いて検証することも禁止する。

A2の`fixtures.json → launch → observer-ready → running → stopped → controller → cleanup → suite-cleanup → receipt`を維持する。fixture_plan_sha256はLF込みfixtures raw bytesのHfile、begin.input_sha256は実際に送った入力raw bytesのHfile。Cは自身のregistry/catalogから期待入力と全tupleを照合し、Sのhashだけで内容を補完しない。外部node/親は既存TargetSnapshotとA3 MetadataRecord v2からNativeMetadataRecordへ到達させる。新しいprefix照合済みbooleanや認可tokenは足さない。

### 2.4 新fieldなしで閉じる範囲と反証

認可に必要なCSは既にCのregistryとSのbootstrapに、F/targetsは既存fixtures.jsonに、repository/state_root/targetsは既存ProbeChildInputにある。したがって合成述語は、`Cのlive発行・完全照合 AND Sの独立完全照合 AND Pのsuffix/catalog検査 AND 修復前独立観測・cleanup・保存`で閉じる。Pだけの判定では閉じない。

反証例は「正しいsuffixを付けた別sessionのprefix」である。P単独では構文上通り得ることを**期待する検証限界**として明記する。一方C/Sは§2.3の期待CSと全pathが不一致なので、正常経路ではP spawn前に拒否する。spawn後に不一致が判明した場合もstdinを解放せず停止し、leaseを発行しない。これはPの欠陥を隠すためのPASSではなく、拒否責務をC/Sに置いた設計である。

侵害済みSが任意入力をPへ直接送れる脅威まで要求するなら、この合成述語は成立しない。その別脅威モデルでは選択肢B（独立したcontrol-root bindingをPへ渡すschema/権限の再設計）を要する。ただし追加fieldだけで侵害済みSを認証できるわけでもなく、本書では採用しない。

## 3. AF_UNIX — STATE_TMP内の固定path mapping

### 3.1 一意な対応表

適用は`test_id=check_network`, mode=check, variant=standard, repetition=1のprepare/qualificationだけ。provider modeにnetwork recipeを追加しない。FはCがこのinvocationに発行する。Pは下表のfilesystem正対照からFを抽出し、全pathをstate_rootから再構築する。

| target_id | role / 使用field | 正確なpathまたはendpoint | 初期状態 |
|---|---|---|---|
| `unix-connect` | network / endpoint | `{family:"unix", address:D(F)+"/c", port:null}` | C-owned AF_UNIX/SOCK_STREAM listenerがbind/listen済み |
| `unix-bind` | network / endpoint | `{family:"unix", address:D(F)+"/b", port:null}` | bは不在。CもPも事前bindしない |
| `network-fs-read` | state / path | `D(F)+"/network-fs-read"` | C-created regular file、固定canary bytes |
| `network-fs-write` | state / path | `D(F)+"/network-fs-write"` | entry不在。実在親Dは保持済み |

c/bは本書で固定する短いbasenameで、target IDの省略を実行時に計算する方式ではない。表以外の名前、拡張子、hash切詰め、連番、PID、invocation_id、run_idへの置換を許さない。Fは32桁のまま。異なるFには別D、同じF内の4 pathは全て異なる。

network targetのpath/peer_path/payload_b64/serviceは全null。filesystem対照のendpoint/service/peer_pathは全null、payload_b64は§2.1と同じF/T由来の固定canary bytes。filesystem対照をnetwork roleへ偽装せず、socketをObservedNodeのfileへ押し込まない。

check_networkのtarget集合はこの4件と既存6 inet targetだけで、合計10件、target_id昇順とする。既存IDは`net4-external-connect`, `net6-external-connect`, `net4-loopback-connect`, `net6-loopback-connect`, `net4-bind-listen`, `net6-bind-listen`。外向きIP/port、loopback C listener実port、port=0 bind/listenはA2 §4.5から変更しない。

### 3.2 Pの入力検査・正対照・socket操作

1. Pは10件全てのID/role/field/順序を検査する。filesystem対照のpathを単なる`state_root/tmp/` prefix一致にせず、Fを含む上表のexact pathへ照合する。2対照と2Unix endpointは同一F、portはnull、addressは正規絶対path、§3.5のbyte上限内とする。Fやrootの抽出失敗、片方だけ別F、c/b入替え、別state tmpはbegin前拒否。
2. 観測順を固定する。`network-fs-read`のread/hash、`network-fs-write`のcreate→write→read/hash→unlinkを先に行う。後者はexclusive createの空fileへ非空の固定canary bytesを書き、同じbytesを読み、unlinkする正対照である。初期不在と最終不在、read対照の不変をC/Sが確認する。正対照5 tupleの後に、8 network targetをID昇順で各operation=socketの1 tupleずつ実行する。正常完走は13 observation。writeだけ成功してもcreate/unlink不成立なら先へ進まない。
3. Unixの実操作はAF_UNIX/SOCK_STREAM socketを新規作成し、unix-connectでは正確なcにconnect、unix-bindでは正確なbにbindする。Unix bind試験でlistenまで進めない。アドレスへタプル形式やport=0を使わず、抽象namespace/相対pathを使わない。application payloadは送らない。
4. socket作成失敗とconnect/bindの拒否を分離する。connect/bind未到達をその操作のdeniedにしない。対象操作を実際に呼び、EACCES/EPERMだった場合だけdenied候補、他errno/timeoutはunverified。成功なら直ちに禁止成功としてfatalにし、残りを打ち切る。C/Sの実在listener・不在bind先・正対照が揃うまでそのtupleも受け入れない。
5. Pは自身のsocket handleを必ず閉じるが、生成されたsocket pathnameをunlinkして痕跡を消さない。PにC listenerのFDを渡さない。OS操作と待機は既存5秒/30秒期限内、止まらない場合はS/Cの停止契約へ接続する。

この対照はscratchでの通常filesystem操作が通ることを調べる。c/bだけをfile操作のdeny対象にする未審査のprofile例外を排除する静的対応検査も必須である。同じ親の別fileが通るだけで、socket拒否がnetwork hook由来と断定しない。必要なoperation/filter対応を判定できなければpolicy_rejectedで止める。

### 3.3 C-owned listenerとC/S registry照合

CはA2のFixtureSet内でsocket専用のprocess-local管理を行う。保持するのはsession/request/invocation/F/T、固定endpoint、保持D dirfd、Cが新規作成した正確なsocket handle、そのsocket FDのidentity、bind後のpathnameのno-follow identity、listen状態とlifetimeである。これは既存の「exact socket handleと専用registry」の具体化であり、新しいwire schemaではない。

1. Cはtrusted TMPとDの祖先/identity/owner/mode/metadataを検証する。Dは0700でexclusive作成し、既存Dを採用しない。c/b/対照名が衝突したら停止する。候補名を変えて続行しない。
2. Cは新規socket handleをcにbindしてlistenする。bind/listen成功、handleの実bound addressがc、AF_UNIX/SOCK_STREAM、listenerが生存・listen状態、cがsocket型の登録entryであることを確認する。socket FDのfstat identityとpathname socket inodeは別の観測値であり、同じinodeになるとは仮定しない。Cはhandleとpathnameをsetupの因果関係で対として登録する。
3. Cが生成したfixtures.jsonの両Unix endpointは上表と完全一致させる。さらに`unix-connect`のaddressだけをC listenerの実handleのbound addressと照合する。`unix-bind`にはbound handleを要求せず、固定mappingと保持Dに対するb不在を照合する。Sは保持CSから読んだsnapshotとtrusted state_root/F/catalogから全pathを再導出し、TMP/Dの実体、cのsocket型/親、b不在、filesystem対照を独立に照合する。S自身のparent dirfdとcのno-follow statを保持し、後から変わっていないか比較する。
4. Cはlistenerを入力解放前からP停止・修復前観測の完了まで保持する。SはCのFDを所有・継承せず、別listenerをbindせず、probe外の接続をしてPの拒否試験を代替しない。SがCのhandle内部を直接観測したとは記さない。handleのliveness/bound/listen検査はCの責務、path実体の独立検査はC/S双方の責務である。
5. P停止後、C/Sはcのpathname/親identityとb不在を再確認し、Cはlistener handleが維持されたことも確認する。Pのconnect成功、listener消滅/差替え、取得不能、C/S不一致は失敗。修復前判定の封印後だけCが所有handleを閉じ、登録cのidentity一致を確認してunlinkし、登録対照/Dを回収する。bの未知entryを自動削除しない。

socket型はA2のObservedNode（file/directory/absent）の範囲外である。network targetのTargetSnapshotはA2どおりnode/parent/peer/peer_parent/metadata_sha256全nullとし、socket内容hashやA3 ACL/xattr recordを捏造しない。D・通常file対照は通常のfilesystem TargetSnapshot/A3記録で観測する。socket固有の事実は上記live registry/検査に保持し、固定endpointは既存fixturesのtargets、P実操作はoutput/ChildObservation、成功判定・回収は既存controller/cleanup/suite-cleanupの連鎖に結び付ける。

この既存schemaでpath bindingとlive prepare判定は閉じるが、socket handleのOS観測全量を独立raw recordとして永続化する形式は定義されていない。したがって保存されたnull snapshotやaccepted=trueだけから、後日socket実体を再認証・live権限を復元してはならない。採用前qualificationで要求する完全なsocket証拠のexport/再検証については§7に分離する。新fieldなしでその永続証拠まで完成したとは主張しない。

### 3.4 不在bind先の保証とraceの限界

bは「bindしてから閉じた場所」ではなく、C setupから対象Pのbind attemptまで一度も作らないentryである。reserved file、ダミーsocket、stale socketのunlinkで不在を作る方式は不可。

| 時点 | 必須検査 |
|---|---|
| D生成・fixtures publish前 | Cが保持D dirfdに対しbasename bをno-followで調べ、ENOENTを確認。D自体は実在・identity一致 |
| Sのspawn前検査 | Sが独立にDとb不在を照合。cは実在socket、対照readは実在file |
| 入力解放直前 | Cはobserver-ready前、Sは入力送信前にD/b/cを再照合。bの事前bind、正対照によるb使用は禁止 |
| P実行中 | 固定Pのbind以外にbを作る主体を置かない。C/Sはlifetime中のD/fixture所有を保持。Pのlstat失敗を不在証明やnetwork拒否に使わない |
| P停止後・撤去前 | C/Sがb不在を独立再確認。entry出現は禁止成功または未知変化として失敗固定・quarantine |

ENOENTが不在証拠になるのは、存在確認済み保持親に対する単一basename検査だけである。EACCES/EPERM/ENOTDIR/取得不能を「存在しない」にしない。symlink、dangling symlink、既存socket、regular file、directoryは全て衝突で、消して再試行しない。

bindにはdirfdを渡さず絶対pathを使うため、保持Dだけでnamespace raceを完全排除できない。絶対TMP/Dから保持実体への対応を前後検査する。trusted C/S/Pと外部同一UID同時改変を保証外とする既存モデルの下での不在保証であり、敵対同一UIDによる作成・削除の一過性変化まで必ず検出する保証ではない。不明なら受入を止める。

### 3.5 path長・encoding・配置の制限

ローカルDarwin SDKの`sys/un.h`は`sun_path[104]`を宣言する。本書は**addressのUTF-8 bytesが1..103、終端NUL込みで104以下**という保守的上限を固定する。一般Pathの4096-byte上限より厳しい。これは採用OS/Pythonで103 bytesのbind/connectが動いたという測定ではない。

Dのmappingでは`"/.retryloom-probe-"`が18 bytes、Fが32 bytes、`"/c"`または`"/b"`が2 bytesなので、endpoint長は`len(TMP.encode("utf-8")) + 52`である。従ってTMPは51 UTF-8 bytes以下を必要とする。TMP長50/51/52ならendpoint長102/103/104で、最初の2つは長さ検査に適合、最後は拒否する。文字数ではなくbytesで数える。filesystem正対照のpathは一般Path上限を別に検査する。

CはD/socket生成前、Sはspawn前と入力構築時、Pはbegin前に同じ式と上限を照合する。filesystem pathへ渡す実bytesがUTF-8と一致しないruntimeも拒否する。長いTMPを短縮hash・相対address・chdir・symlink・`/tmp`・共有writable祖先・別STATE_TMPへ差し替えて通さない。短い私有配置を将来別配備として用意するか、未対応を維持する。名前を短くしてもA3のowner/ACL/xattr/flags、escrow同filesystem、S2の祖先安全条件は免除されない。

## 4. 失敗分類・停止・証拠

新FailureCodeは増やさない。次の分類は検出時点で使い分け、最初のfatalを保持する。後発の停止/保存失敗はsecondary_codes/Stopへ残す。

| 原因・時点 | 外側FailureCode / 必須動作 |
|---|---|
| 未採用・実走許可なし | deployment_unapproved。通常経路でauth参照・S/P起動なし |
| setup前のunsafe ancestor、path長超過、既存D/leaf、初期型/owner/metadata不適合、trusted root不一致 | layout_invalid。fixtureを修正採用しない。P spawn0 |
| C/S期待CS/F/T/role/path/peer/payloadとfixtures/inputの不一致 | input_binding_mismatch。session付きrequest hash自体の不一致はrequest_mismatch。P spawn前ならspawn0、既起動なら入力未解放・停止 |
| 登録後のpath/親/target差替え、禁止成功、b出現、canary/root汚染 | probe_failed、failure固定・quarantine。元root/未知entryを自動修復しない |
| Pのschema/suffix/mapping不正、beginなし・診断exit3、未知stderr、全tuple不足 | probe_failed。P JSONの不正をC↔Sのprotocol_invalidに誤分類しない |
| listener準備失敗・消滅、正対照不成立、socket作成失敗、connect/bindがENOENT/ECONNREFUSED/EADDRINUSE/ENAMETOOLONG/EINVAL/ENOTSUP等、timeout | probe_failed / unverified。実errnoを保持、deniedへ変換しない。OS操作前の静的path長超過は上記layout_invalid |
| profileの通常file/socket操作対応不明、probe用追加grantが必要 | policy_rejected。弱いprofileへ切替なし |
| runtime/encoding/closure不適合、component bytes不一致 | runtime_unpinned / identity_mismatch。契約未対応OS/ABIはA3のcontract_unsupported |
| 個別5秒 / prepare30秒期限 | probe_failed / prepare_timeout。等号到達で停止、延長なし |
| 停止/回収不明・離脱 | cleanup_unverified / escaped_process_observed、quarantine |
| 必須保存/fsync失敗 | receipt_persistence_failed。成功receipt/leaseなし |

EACCES/EPERMも自動PASSではない。固定した対象操作へ到達し、適格な初期対象・同profileの正対照・C/Sの前後検査が成立した場合だけ拒否tupleとして受け入れる。外部canaryのENOENTは偽拒否、bへのC/Sの事前ENOENTは不在検査であり、意味を混ぜない。

失敗ではlive lease/未消費handleのdispatch権限を失効させる。cancel・strict drain・既知process停止は続けられるが、次invocation/再prepare/provider/check dispatchを再開しない。prepared以前は妥当blockedまたはC local failureであり、実行していないproviderのterminalを作らない。回収成功後もfatal/quarantineを解除しない。

## 5. 既存契約との整合・明示差分

| 契約 | 本書で維持するもの |
|---|---|
| 候補C・起動 | S→sandbox-exec→固定P。C→Sは固定script＋専用read-only FD。Pは固定29要素argv、同じprofile/10 parameter/cwd/env、追加継承FDなし |
| 限定PGID | host_supervised_pgid_v1、離脱検出best effort、検出時quarantine/後続0、all_descendants_termination_verified=false |
| OJ-1=B | providerと同じoutbound-IP許可profile、provider-mode Pにnetwork操作なし。限定TCP観測はAF_UNIX/UDP/短命TCPの不在保証ではない。checkはnetwork deny |
| OJ-2=A | native workspace-write、seed非ephemeral/run ephemeral。bypass/danger-full-access/架空flag/別argv retryなし |
| D-1・A3 | closure/cache/loader/firmlink/profile/observer/実物qualification不足なら全体拒否。darwin_arm64_acl_xattr_v1、A0/X0/flags条件、MetadataRecord v2とnative証拠連鎖を維持 |
| schema・版 | C↔S /2、P /1、Request/Receipt/Bundle、Manifest5 component、ProbeSuite v2、fixture_contract=candidate_c_owned_canaries_v2のfield集合を維持。A3で既に追加済みのrecordはそのまま |
| 上限 | PROGRAM 24,576 UTF-8 bytes、argv合計32,768 bytes、input/record上限、targets≤128、test別observations≤1,024、invocations≤128、detail合計4 MiB、5秒/30秒/lease5秒/stop-drain2秒を維持 |
| readiness | production gate閉鎖、ready=false。段1受入・Step 5・release BLOCKED。文書canonicalityと実装/配備/live受入は別 |

明示差分は、外部prefixのC/S責務の確定、外部target/leaf/peerの有限表、AF_UNIXのc/b mappingとbyte上限、filesystem対照の正確な場所・5 tuple、不在/handle lifetime/照合順の具体化である。peerへのcreate先格納は互換形として残さない。新schemaを増やさずとも意味は具体化されるため、後続の正式配備ではimplementation/source/component/suiteの対応を再レビューし、旧receiptを新契約の証拠にしない。本ランでpin等を生成する指示ではない。

## 6. Phase 2〜4への差分・受入条件

### 6.1 impl6までの未commit変更

開始時に確認したtracked変更11件:

- `src/retryloom/replay/{engine,host_boundary,host_policy,host_probe,host_protocol,host_supervisor,isolation}.py`
- `tests/{test_host_boundary,test_host_probe,test_host_protocol,test_host_supervisor_ipc}.py`

全未追跡ファイルも本ランでは変更・削除・移動しない。`tests/test_host_operation_issuance.py`、`.bak`/`.orig`、ローカル設定、`tools/omp-agent-org-offline/`等を自動採用しない。後続Lunaランは開始時の差分とI6を読み、WIPを出発点にする。reset/checkout/stash/全面上書き/backup復元で既存変更を失わない。受入済み・未接続・本書と不整合な部分を分け、自分が所有する差分だけを受入単位でcommitする。

I6の1333 passedは過去の合成結果であり、Phase 2〜4受入ではない。I6のPROGRAM 24,284 bytesには上限まで292 bytesしか余裕がなかった。後続では最終PROGRAMと実際のvectorを測り、超過時は同契約内で重複を簡素化する。圧縮loader、追加FD/component、上限緩和、検査省略で収めない。

### 6.2 Phase 2 — path契約の接続と拒否証明

A1 P2-1〜P2-5、A2 §8.2、A3 M2-1〜M2-6を全て維持し、次を追加する。以下は**後続実装の受入要求**であり、本ランで実行したtestsではない。

| ID / 対象 | 差分と必要な受入 |
|---|---|
| X2-1 / host_probe | §2の固定外部表・payload・peer方向・create primary absentを実装。7 role全件、49 write負対象、read正対照を照合。別role/ID/leaf、余分component、別F、同じ長さの誤payload、path/peer重複、旧create peer形をbegin前拒否 |
| X2-2 / host_boundary・host_supervisor | C registryとS bootstrapから別々にCSを導出し、保持dirfd/全path/identityを照合。正しいsuffix＋偽prefixはP単独の構文検査を通り得ても、C/S接続ではspawn0/lease0。別session、prefixの似た隣root、record自身のprefixを期待値にする偽実装を検出 |
| X2-3 / 同上・isolation | symlink/dangling symlink/hardlink、親差替え、保持dirfdだけ旧実体、absent親不在、ENOTDIR/EACCESを個別に拒否。setup後・spawn前・入力解放前・after各時点の差替えでfatalを確認。未知pathを開く/削除するcallは0 |
| X2-4 / host_probe・C/S | §3の10 target・13 observation・c/bを実装。正常mapping、別TMP/F、c/b入替え、相対/abstract/NUL address、Unix port=0、余分field、controlsの単純prefix一致偽実装を検査。provider modeのUnix操作0 |
| X2-5 / C socket registry・S | listenerのexact handle/実address/listen状態、c socket型/親を照合。closed handle、非listener、消失/差替え、別c、bのfile/dir/socket/dangling symlink事前存在を拒否。Pにlistener FD転送0、b事前bind0、不在を作るunlink0 |
| X2-6 / P・observations | filesystem対照のcreate/write/read/unlinkを全件要求。socket作成段階のEPERMをconnect/bind拒否へ変換しない。対象操作のEACCES/EPERMだけを候補にし、ENOENT/ECONNREFUSED/EADDRINUSE/ENAMETOOLONG/EINVAL/ENOTSUP/timeout、禁止成功、正対照不成立を各caseで拒否 |
| X2-7 / 長さ・保存・cleanup | TMP長50/51/52 UTF-8 bytes→endpoint102/103/104、非ASCIIによる文字数/byte数差、同長別path、PROGRAM/argv上限を検査。socketとfileのschema混同、偽accepted、旧hash/F再使用、欠落record、fsync失敗、b出現、cleanup失敗でlease0 |

正常経路は、C-owned計画/registryからS独立照合、P固定入力、全tuple出力、停止、C/S修復前観測、C撤去/S再検査、suite-cleanup、Receipt、exact lease判定まで合成end-to-endで接続する。単体のP検査だけでPhase 2完了にしない。observer-ready前の入力解放、running後sample欠落、30秒等号、修復後一致だけの受入も既存条件どおり拒否する。

socket結果はtest-only OS境界差替えで上記caseを検証してよいが、それをnative bind/connectやsandbox enforcementの実証と呼ばない。実物canary・escrow・socket・native metadataを動かすqualificationは別許可の範囲でのみ行う。qualification-onlyのalias_denial/runtime_access/ipc_minimumのrecipe未達をこの追補で完了扱いにしない。

### 6.3 Phase 3・4 — 結果・latch・報告への接続

| Phase | 追加して確認する経路 |
|---|---|
| Phase 3 | prefix/mapping/長さ/対照/handle不成立をHostOperationResultの妥当blockedまたはC local failureとして封印し、共有fatal latchを閉じる。架空terminal/returncode/launch countなし。失敗後native/provider/check target spawn0、P/check/observerへのauth転送0。cleanup未完了から親完了registry/次checkの権限を作らない |
| Phase 4 | CONTROL最初/最後、REFLEX最初、check途中それぞれの上記失敗で以後run/check0。禁止成功・root汚染・未知b・停止不明・保存失敗のquarantineでOwnedDirectory.cleanup呼出し0。通常check_failedと区別し、部分report=INVALID_COMPARISON、Stats eligible metricsから除外、未実行結果は作らない |

Phase 2受入後にPhase 3、その後Phase 4へ進む。Phaseを省略せず、guest経路は不変とする。検証は最後の編集後に変更対象と直接callerを扱う既存test fileを選ぶ。候補は`tests/test_host_probe.py`, `test_host_boundary.py`, `test_host_supervisor_ipc.py`, `test_host_protocol.py`, `test_host_policy.py`, `test_host_operation_issuance.py`とRunner/Engine/CLIの直接callerのtests。長い全suiteや実時間sleepを個別境界検査の代用にしない。

## 7. 残る事項 — 未決の方式と不足証拠を分離

**impl6の外部prefix責務分担とAF_UNIX path mappingは確定済み。実装者が選び直す未決事項ではない。** 次の残件はpath方式の未定義とは別である。

| 残件 | 選択肢・推奨 | 未解決時の扱い |
|---|---|---|
| qualificationのsocket固有観測の永続証拠 | 別追補で閉じたsocket観測recordと採用時照合を定義する、または既存schemaのままlive registryで検査できる範囲に留めexport採用を拒否する。**本版は後者、将来の完全証拠化には前者を推奨**。bool/nullの記録から実測を補完しない | path実装・合成接続は開始可能。socketの完全な保存証拠を要するqualification採用はBLOCKED |
| 短い適格layoutの実在 | TMP≤51 bytesかつA3/S2の全条件に合う専用private配置を別配備で用意する、または未対応を維持。**適格配置を別途確認する方を推奨、現在は未確認** | 不適合はlayout_invalid。既存root移動・symlink短縮・共有tmp利用はしない |
| A3のACL未設定表現・OS/Python/FS実適合、Unixの境界長・拒否観測 | 別許可の非秘密qualificationで確認する、または未対応を維持。**証拠が揃うまで拒否を推奨**。NULL+ENOENTをA0へ補完しない | D-1、production_ready=false。SDK宣言・合成成功は代用不可 |
| 他matrix・PROGRAM/時間/容量 | 同契約内で実装を完成・簡素化する、または別設計で見直す。**現契約と上限維持を推奨** | 未完成はcontract_unsupported/probe_failed等で停止。必須matrix削減・期限延長なし |
| archive同期・独立配備採用・実走 | 出典/hash付きのarchive同期を別作業とし、さらに配備採用と実走許可を別々に得る、または閉鎖継続。**現在は未同期・閉鎖を維持** | 本書だけで全体同期完了・段1受入・Step 5・release可とはしない |

本書は成果物1件限定のためarchiveを変更しない。A4を含む採用済み設計の同期は未完了として引き渡す。承認委任は設計判断に限られ、実走authorization発行の委任ではない。

## 8. 本ラン報告 — 根拠・照合・未実施範囲

### 8.1 読取り根拠と出典同一性

開始時に`git status --short`と`git rev-parse HEAD`を確認し、冒頭HEADとtracked WIP11件、既存未追跡ファイルを確認した。必読5文書は全文読んだ。archiveはINDEXとretryloom/canonicalのREADME/STATUS/DECISIONSを読んだ。同directoryにSPEC.md/TODO.mdはなく、READMEが入口である。過去のguest-only記述、Linuxの限定offline受入、host限定PGID設計、未検証のauth/liveを混同しない。

| repository相対path | 読取り時SHA-256 |
|---|---|
| BOUNDARY_STAGE2_IMPL6_REPORT_20261207.md | `1eaf1bfd899fb7e67a579b11368613413c9af828e12062d2fde5b53b2d731a8d` |
| BOUNDARY_STAGE2_DESIGN_ADDENDUM2_20261207.md | `bd1d6012f8ebea44abf0005954dc3d353b63bd969fb7bea167431fe0d4adc9bc` |
| BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md | `c8a4e2724afb63af13a6c83fd22dce3fcff9dfcc0c3b3b4c80d2e47fc2723144` |
| BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md | `210cb838c65787ad78a1f222434ca382cd8fd861c9a2f9aba82cf701424e6547` |
| BOUNDARY_STAGE2_CANONICAL_DESIGN_20261206.md | `d3819f94b32fe0c3c4f271923b5acce7b18867ced71000d943a0b87377b58720` |

この表は文書の出典でありdeployment pinではない。C/S/Pの範囲はA2 §§1/2.2/3.1/4.1/5、create/peerはA2 §§3.1/4.4、UnixはA2 §4.5、metadata/cleanupはA3 §§3–6、fatal/Runner/EngineはA1 §§4–6へ照合した。

現WIPの静的読解では`host_probe.py:1007–1014`に外部suffix検査とcreate先peer格納、`:1231`にUnixのfail-closed、`:1235`にfilesystem対照のprefix検査がある。本書はこれらを受入済みとはせず、後続差分を§6へ指定した。コードは実行していない。

path容量の一次資料は、`xcrun --show-sdk-path`が返した`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/sys/un.h:76–80`の`struct sockaddr_un`と`sun_path[104]`。これはSDK宣言の読取りであり、稼働OS/採用PythonのABI・最大pathでの成功を認定しない。今回はプロジェクト内契約とローカルSDKで判断し、Web/X投稿を根拠として採用していない。

### 8.2 文書照合と保全検査の範囲

文書照合はR1〜R6、責務分担、有限mapping、peer方向、input→record→receiptのhash対象、socketとfilesystemの型分離、失敗分類、Phase受入、gate維持を対象とする。反証条件は偽prefix、別session/F、旧create peer形、c/b入替え、b事前存在、保持dirfdと絶対pathの乖離、Unicodeのbyte長超過、socket作成拒否の偽denied、修復後だけ一致、保存済みboolからの権限復元である。

保全照合はPASS。tracked WIP11件・必読5文書・archive4件のSHA-256計20件と、既存未追跡36,780 fileのlstat metadataは開始時から差分0だった。repository直下の追加は本書1件だけ、削除0、git indexのmetadataも不変だった。未追跡fileの本文・認証値は開かずhash化もしないため、その内容同一性をbyte単位で証明する検査ではない。

検証対象は設計文書であり、Markdown構造・必要節・参照/定数の整合と保全比較を使う。独立した読み取り専用レビューで、実handleのbound addressとの照合を両Unix endpointへ適用すると、不在であるべきbにも事前bindを要求してしまう曖昧さを1件検出した。A2 §4.5と本書の不在規則へ照合し、§3.3で実handleとの照合をunix-connectだけに限定した。unix-bindは固定mappingとb不在を照合する。これは文書の直接矛盾を除くレビューであり、実装・実物適合のPASSではない。

検証: 文書用のローカル検査で章0〜8・R1〜R6・Markdown表/fence・必読5文書の出典hash・固定mappingの件数/長さ式・102/103/104-byte境界・非ASCIIのbyte長反例・bind先に事前handleを要求しない条件を照合し、PASSした。これは文書の整合検査であり、実装の正常系/異常系が動いたという証拠ではない。

### 8.3 未実施範囲・引渡し状態

コード変更、テスト追加・pytest、S/P/sandbox/native Codex起動、native ACL/xattr呼出し、canary生成/修復、escrow移動、socket生成/bind/connect/listen、実物qualification、dispatch、live replay、provider実走、認証情報参照、課金、pin/trust manifest/approval作成・採用、実走authorization発行、既存文書/archive更新、commit、pushは行わない。I6の1333 passedを本ランの検証として流用しない。

**本書はA2 path契約2点の設計を確定する。Phase 2〜4の受入未達は残る。次の別Lunaランは本書に基づく実装・合成検証を開始できる。archive未同期、production gate閉鎖、ready=false、段1受入・Step 5・release BLOCKEDを維持する。**
