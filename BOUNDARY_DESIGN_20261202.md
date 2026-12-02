# Retryloom Step 5c — ホスト監督型 boundary 設計

**状態: 設計案。実装・配備・隔離の実機検証・認証・provider 実走は未実施。Step 5 は引き続き INFRASTRUCTURE BLOCKED。**

所有者が 2026-12-02 に決定した「ホスト側 supervisor を実装する」を具体化する。方式・API・制限の詳細は本設計の提案であり、所有者が既に承認した保証の緩和ではない。本ランの成果物はこのファイルのみ。既存ソース、既存文書、canonical は変更しない。

## 0. 先に読む決定と停止条件

### 0.1 採用する構成

Retryloom と同じソースで管理する **独立プロセスの Python supervisor** を採用する。controller 内の環境変数フィルタだけでは代替しない。supervisor が `/usr/bin/sandbox-exec` の外で動き、その内側に native Codex と required check を起動する。PATH から launcher を探さず、固定配置・レビュー済み SHA-256 manifest・厳密なバージョン付き IPC・実機の負の probe を組み合わせる。

**身元が一致することと、要求した実行契約を満たすことは別条件。** ハッシュ一致、バージョン返信、descriptor、過去の probe receipt のいずれかだけで `execution_ready=true` にしない。

### 0.2 現在の停止理由を保持する

`STEP5_EVIDENCE_REPORT_20261202.md:5-24` では、Step 5b の実施は CP0 まで。CP1 は exact Retryloom commit の前提で停止し、CP3 相当の判定では認証 allowlist の全変数不在と boundary 不在を記録している。provider dispatch は0回である。

従って本設計の実装だけで Step 5b を再開できるとはしない。次の独立条件が残る。

1. exact-commit 要件と dirty-source snapshot 案の不一致を、正本の手続きで解消する。本設計は commit も snapshot 代替の承認もしない。
2. guest-only canonical とローカル host-auth 決定を同期する。案は §8。同期前に canonical が変更済みと扱わない。
3. 許可された認証方式を用意する。過去の変数不在を本ランで再検査せず、値・認証ファイルにも触れない。
4. supervisor の実装、実機検証、以下の子孫停止契約を成立させる。
5. CP3 で必ず終了する旧手順を、承認済みの新しい実走手順で置き換える。旧設計の `exit` を削るだけの再開は禁止。

### 0.3 重要な成立限界: process group は process tree ではない

**確認済みの事実:** 現行 `subprocess.py:48-58,113-120` は最初の process group に SIGKILL を送る。ファイル冒頭も escaped descendants を保証外としている。Codex 0.166.0 の版対応ソースでは、`core/src/spawn.rs` の非対話 shell 起動が `detach_from_tty()` を呼び、`utils/pty/src/process_group.rs` は `setsid()`、失敗条件によって `setpgid(0,0)` を呼ぶ。これは悪意ある課題だけの問題ではなく、通常の Codex shell 経路にもある。

**設計上の結論:** `start_new_session=True` と `killpg(Codex.pid)` だけでは、CP4 の「timeout 1800秒と子孫停止」を全子孫に対する保証として満たせない。Seatbelt の継承は filesystem 制限を保持するが、子孫の生存時間を制限する仕組みではない。PID/PPID の周期的走査も、短命の親・再親化・PID 再利用の競合を排除しない。

本設計では二つの契約を混同しない。

| 契約 ID（新規仕様） | 意味 | 本設計での扱い |
|---|---|---|
| `step5_cp4_v1` | Step 5a の読取り隔離、1800秒、全子孫停止、認証/provider 障害時の停止を維持 | Step 5 の既定。全子孫の終了を強制できる根拠が無ければ readiness を拒否 |
| `host_supervised_pgid_v1` | Seatbelt の読書き制限と、監督対象 PGID の期限・停止。離脱した子孫の期限は保証しない | 保証の下がる別契約。設計比較用。所有者による明示的な範囲変更・文書同期なしには選択不可。Step 5 の代替成功に使わない |

**Luna の最初の段は全子孫停止の成立性判定 (§9.1)。失敗したら大きな実装へ進まない。** 現在確認できた道具だけから、この不足を解消する機構は確立していない。存在未確認の process-tree killer、macOS の cgroup、架空の Seatbelt の `deny setsid` 規則を設計根拠にしない。既存 guest へも自動切替しない。

これは要求の黙示的な縮小ではない。「ホスト supervisor の実装方針」と「現行 CP4 に対する実行許可」を分離した、明示的な実装開始ゲートである。以降は supervisor が実装すべき契約を定義するが、その完成を現行 CP4 の成立と同一視しない。

### 0.4 根拠と未確認の区分

本書のローカル実装の説明は静的読解。Mac 上で実行したのは実在確認、help/version、非秘密のバイナリ hash 取得であり、sandbox の正負試験や provider 試験ではない。

| 対象 | 観測・出典 |
|---|---|
| OS | `sw_vers`: macOS 15.7.3 / build 24G419。`uname -m`: arm64 |
| Seatbelt 入口 | `/usr/bin/sandbox-exec`。usage は `-f/-n/-p/-D`。Apple のローカル man は DEPRECATED と記載 |
| Seatbelt 実体 SHA-256 | `e7e596515c7357d2e50a182f7db5fef2b71762d85efaac9594599ccb6e0a73d5` |
| Codex 入口 | `/opt/homebrew/bin/codex` は Node wrapper。実体の選択はその `bin/codex.js:80-111` |
| native Codex | `/opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex`。実体の `--version` も `codex-cli 0.166.0` |
| native Codex SHA-256 | `39acf979729dd290f9a24ee38b2914e036c91b65952872e28ae2a6b88a7db7c1` |
| Python | 実在する実体は `/opt/homebrew/Cellar/python@3.14/3.14.6/Frameworks/Python.framework/Versions/3.14/bin/python3.14`。これは設計時の観測で、将来の配備 pin の自動承認ではない |
| CLI 構文 | `codex exec --help` で `--json`, `--sandbox workspace-write`, `--model`, `--ephemeral`, stdin `-` を確認 |
| help 調査時の失敗 | `codex sandbox macos --help` はこの版のサブコマンドではなく、`macos` の exec 失敗となった。sandbox の成功試験には数えない。この版の help は `codex sandbox [OPTIONS] [COMMAND]...` |

Apple のローカル man: Xcode SDK の `usr/share/man/man1/sandbox-exec.1`、`man3/sandbox_init.3`、`man7/sandbox.7`、`man2/setsid.2`。`sandbox.7` は子への sandbox 継承と、制限前に開いた FD が制限を迂回しうることを明記している。

版対応の一次資料:

- [Codex 0.166.0 spawn](https://github.com/openai/codex/blob/rust-v0.166.0/codex-rs/core/src/spawn.rs)、[process-group helpers](https://github.com/openai/codex/blob/rust-v0.166.0/codex-rs/utils/pty/src/process_group.rs)
- [Seatbelt base](https://github.com/openai/codex/blob/rust-v0.166.0/codex-rs/sandboxing/src/seatbelt_base_policy.sbpl)、[policy generator](https://github.com/openai/codex/blob/rust-v0.166.0/codex-rs/sandboxing/src/seatbelt.rs)、[network policy](https://github.com/openai/codex/blob/rust-v0.166.0/codex-rs/sandboxing/src/seatbelt_network_policy.sbpl)
- [auth manager](https://github.com/openai/codex/blob/rust-v0.166.0/codex-rs/login/src/auth/manager.rs)、[exec JSON event schema](https://github.com/openai/codex/blob/rust-v0.166.0/codex-rs/exec/src/exec_events.rs)

Context7 の main 資料は発見に利用し、上記は `rust-v0.166.0` を読んだ。upstream tag のソースとインストール済みバイナリの再現ビルド一致は証明していない。したがって起動・nested sandbox・停止の実機試験を省略する根拠にはしない。

## 1. supervisor の形態・固定配置・起動契約

### 1.1 比較と採用理由

| 案 | 判断 | 破綻条件・部品 |
|---|---|---|
| Runner 内で env を絞り直接 Codex を起動 | 不採用 | CLI 全体への外側 sandbox、独立 timeout、制御チャネルが無い |
| Retryloom 同梱の別プロセス supervisor | 採用 | Python と OS が trusted computing base。identity/policy/runtime を固定できなければ拒否。常駐 daemon・インストーラは不要 |
| 任意パスの外部 launcher / shell script | 不採用 | descriptor や PATH による差替え、契約と実装の版ずれ。利用者の自己申告を信頼する経路が増える |

supervisor は unprivileged な一回の run/check 専用プロセス。root、sudo、新しい OS ユーザー、launchd service の新設を前提にしない。これらを追加すれば別の security boundary 設計である。

### 1.2 新規配置（まだ存在しない実装ファイル）

| ファイル | 責務 |
|---|---|
| `src/retryloom/replay/host_supervisor.py` | stdlib のみで動く別プロセス入口。IPC、probe、Seatbelt 起動、timeout、output 上限、停止、receipt |
| `src/retryloom/replay/host_boundary.py` | controller 側の pin 検証、`HostSupervisedBoundary`、`HostSupervisorTransport`、期限付き一回限り lease |
| `src/retryloom/replay/host_policy.py` | 副作用のない layout/env 検証、argv/policy 構築。既存 env フィルタを移して共有する |
| `src/retryloom/replay/host_sandbox.sb` | レビュー対象の deny-default profile template。秘密・絶対的な個人パスを含めない |
| `src/retryloom/replay/host_supervisor_manifest.json` | supervisor/policy/template の期待 SHA-256、実装版、protocol版、対応 OS/CLI 契約 |

`TRUST_ROOT` は事前に固定した controller の Retryloom source/install root。実 launcher は常に `TRUST_ROOT/src/retryloom/replay/host_supervisor.py`（wheel 配備では対応する package 内の同一固定相対パス）である。今回の想定 source snapshot なら `~/retryloom-evidence-20261202/source/snapshot/src/retryloom/replay/host_supervisor.py`。**元 checkout、cwd、PATH、環境変数で launcher を上書きしない。** source-layout と wheel-layout の混用は拒否し、配備 manifest に一方を固定する。

runtime の絶対パス・hash・stdlib/dylib の許可範囲は、controller 管理の非秘密 `deployment.json` に固定する。保存位置は `WORK/source/deployment.json`。対象ソースの manifest とこの deployment の hash を、実走承認・preregistration が参照する。run の worktree 内から読まない。空値や「実行時に見つかったものを採用」は拒否する。

### 1.3 プロセス起動と信頼の分離

次は**将来実装する内部 argv 契約**であり、今使える launcher コマンドではない。

```text
[PINNED_PYTHON, "-I", "-S", "-B", FIXED_SUPERVISOR,
 "--protocol", "retryloom-host-supervisor/1"]
```

shell を介さない。supervisor の cwd は controller の私有 control directory。`-I -S` で cwd、PYTHONPATH、user site、`.pth` に依存しない。`host_policy.py` は固定 sibling の検証済み bytes からのみ読み込み、package 探索・通常の `retryloom` import をしない。動的 plugin、追加 module、ネットワークからの取得は禁止。

controller と supervisor は stdin/stdout の JSONL で会話する。stderr は定義済み非秘密 diagnostic code のみ。provider stdout/stderr は supervisor が別 PIPE で取り、`child_output` frame に包む。provider に controller の protocol FD、証拠ファイル FD、source directory FD を継承させない。`close_fds=True`、不要な FD の明示 close、標準入出力も pipe だけとする。

provider が stdout に `{"event":"prepared"}` と書いても、それは `child_output` の内容にすぎない。controller が裸の provider JSON を supervisor の制御返信として解析する実装は禁止。

### 1.4 IPC v1

UTF-8 JSON object 1行。全 frame に `protocol`, `run_id`, `nonce`, `seq`, `event`。`nonce` は controller が生成する32 random bytes の hex、`seq` は方向ごとに0から単調増加。未知フィールド、重複 JSON key、型違い、NaN/Infinity、非UTF-8、順序違い、再使用は拒否する。control frame は64 KiB以下、prompt frame は1 MiB以下。期限は monotonic clock で管理する。

| 順序 | 方向・event | 契約 |
|---|---|---|
| 1 | controller → `hello` | protocol、nonce、run_id、期待 implementation version。5秒以内に返信 |
| 2 | supervisor → `hello` | version/protocol/対応 capability ID。これは自己申告であり、pin の代わりではない |
| 3 | controller → `prepare` | `operation=seed\|run\|check`、contract_id、layout、所有 inode 情報、固定 deployment/policy hash、model、auth名、timeout、seed、task/check の hash。任意 launch argv/env map/profile は受け取らない |
| 4 | supervisor → `prepared` または `blocked` | layout・同一 policy の負の probe・nested sandbox 適合・要求 capability を検査。30秒以内。provider はまだ起動しない |
| 5 | controller → `execute` | 同じ request hash と prompt bytes（check は固定 check ID）。prepared から5秒以内、一度だけ。再検証失敗なら拒否 |
| 6 | supervisor → `started`, `child_output`, `terminal` | native CLI 起動試行数、起動結果、bounded output、終了理由、cleanup。`cancel`/EOF は即停止手順へ |

`prepare` の canonical hash は認証値を含まない。prompt 本文・チェック argv は private channel にのみ存在し、safe metadata はそれらの hash を保持する。stdout/stderr は各1 MiB上限。1回の output frame は最大32 KiBの生bytes相当を base64 化し、順序・channel を付ける。上限到達は捨てて継続せず停止する。

出口の supervisor exit code は0=正常な terminal receipt、3=BLOCKED/ABORTED、4=内部異常。**0でも receipt が無ければ成功ではない。** agent/check の exit code は別フィールドで、supervisor の exit と取り違えない。

## 2. 身元検証・readiness・ピン更新

### 2.1 誰を信頼するか

信頼するのは所有者が採用した controller/source pin、Python runtime、OS とその kernel、固定 Codex 配布物。信用しないのは課題、repository の内容、provider 出力、caller が渡す descriptor、過去 run の receipt、scratch に置かれた設定である。

hash は「採用した bytes と同じ」を示す。作者の正当性、コードの安全性、root・同一UIDの外部攻撃者への耐性、認証成功を示さない。manifest と検証コードを同時に変更できる者はこの trust root の外である。read-only mode だけを同一UIDへの防御として説明しない。

### 2.2 実行前の検証手順

1. controller は自分の固定 source identity と `host_supervisor_manifest.json` の期待 hash を照合する。期待 hash は承認した deployment 記録に保持し、launcher の返信・実行結果から採用しない。
2. 固定 root から各 component を `lstat`/`O_NOFOLLOW` で開く。通常ファイル、期待 owner、group/other 非書込み、親ディレクトリの ownership/mode、リンク数、device/inode を確認する。symlink・hardlink・特殊ファイル・書換え可能な共有祖先を拒否する。trusted system firmlink は OS identity の一部として固定し、任意 user symlink と混同しない。
3. 開いた FD の bytes の SHA-256 を manifest の期待値と照合する。前後 `fstat` と起動直前の path identity も照合する。検証した helper/template bytes を保持し、未検証の別パスから再読込しない。source/helper を scratch へコピーして実行しない。
4. Python/native Codex/sandbox-exec の realpath、版、hash、必要 runtime closure を deployment と照合する。wrapper を使うなら wrapper/Node/native すべてが必要になるため、v1 は確認した native Codex を直接使用する。PATH の同名実行ファイルを採用しない。
5. 検証済み supervisor を起動して nonce 付き handshake を行う。protocol/implementation version/mandatory capability は完全一致。対応版への自動降格・自動ダウンロードはしない。
6. `prepare` で layout、policy、環境、実機 probe、要求する停止契約を確認する。controller は外側 canary の hash、不変性、終了 PID/PGID の観測も照合する。単なる `{"ready":true}` は証拠にならない。
7. `execute` 直前に root/pin/lease の一致を再確認する。違えばその lease を失効させる。各 run と check は新しい lease を必要とする。

上記の path 前後検査は、sandbox 外の同一UID攻撃者によるすべての TOCTOU を排除しない。v1 の前提は「配備・controller は信頼され、実行中に更新しない」。この前提を許容できない利用では BLOCKED とし、root管理の配備等は別設計とする。

### 2.3 API と状態

既存 `CodexAuthBoundary` は `mode=external_proxy`、`runtime_image_digest`、`proxy_endpoint` を要求する descriptor であり、実際の host supervisor の記述ではない (`auth.py:79-136`)。**これを偽の image digest/proxy で host 化しない。既存の `require_execution_ready()` は fail-closed のまま残す。**

新しい host 経路は `HostSupervisedBoundary` と `HostSupervisorTransport` を使う。これは別の保証を持つ実装であり、legacy descriptor の別名・互換 shim ではない。

将来の内部 API:

```text
HostSupervisorTransport.prepare(request: HostExecutionRequest) -> PreparedHostExecution
HostSupervisedBoundary.require_execution_ready(
    prepared: PreparedHostExecution, *, expected_request_sha256: str
) -> None
HostSupervisorTransport.execute(prepared: PreparedHostExecution, prompt: bytes) -> HostExecutionOutcome
HostSupervisorTransport.cancel() -> HostStopReceipt
```

`PreparedHostExecution` は生成元 transport、live process handle、nonce、request hash、期限、消費状態を保持する内部 object。JSONから復元できる実行許可証にはしない。誰でも作れる dataclass の boolean を認可に使わず、transport の所有 registry に登録された exact instance のみ受け入れる。外部 hostile Python caller から controller 自体を守る保証ではない。

状態は `UNVERIFIED → IDENTITY_VERIFIED → PREPARING → PREPARED → RUNNING → STOPPED`。どこからでも `BLOCKED` に移り、元の lease は再利用不可。`execution_ready=true` は **その request の PREPARED lease が生存し、要求 capability が全て成立している間だけ**。RUNNING・終了後の現在値はfalse。履歴には別名 `execution_ready_at_dispatch` を保存する。

`validate_configuration()` は構文・static identity 検査に限定し、それだけで動的 ready を主張しない。通常の `replay` preflight（`--execute` 無し）は副作用なしを維持する。offline probe は明示された準備操作だけで行い、preflight の裏でプロセス・一時領域を作らない。

**現在の `step5_cp4_v1` に対しては、§0.3 が解消しなければこの API は必ず拒否する。** descriptor 検査の解除ではなく、要求契約との照合である。

### 2.4 pin 更新

1. provider の実行を止め、active lease を全て失効させる。旧配備の in-place 更新は禁止。
2. supervisor/helper/template をレビューし、該当する負の試験を実施する。implementation version は挙動変更ごと、protocol version は非互換変更ごとに更新する。
3. 開発側で変更対象 bytes から新しい SHA-256 manifest を生成し、レビュー差分として提示する。runtime は「不一致なら計算し直して保存」をしない。
4. 採用側が旧新 component hash、版、試験根拠を照合し、新しい deployment と source pin を採用する。manifest hash の自動追従はしない。
5. OS/CLI/Python/runtime closure/profile の変更でも probe と承認をやり直す。旧 readiness receipt・旧 preregistration は失効。rollback も明示的な旧配備への選択であり、失敗時の自動 fallback ではない。

本書に未実装 supervisor の架空 hash は置かない。本書の binary hash も「次回も同じ」と保証する pin ではなく、採用時の照合対象である。

## 3. supervisor が強制する項目

### 3.1 layout の作成と検証

`approved_execution_environment()` は現在、`retryloom-replay-* / repository` と8つの state directory を検査するが、OS隔離でも ownership 証明でもない (`auth.py:139-197`)。seed の `WORK/repository` と `WORK/seed-state` はその固定配置と一致しない。prefix を緩めるだけで流用しない。

共有する純粋 validator を `host_policy.py` に移し、`ExecutionLayout` を明示的に入力する。`approved_execution_environment(cwd, env, *, layout)` に変更し、全 caller・test の import/signature を同時移行する。旧 import の re-export は残さない。`CodexAuthBoundary` とエラー型・認証名定数は `auth.py` に残し、standalone supervisor が使う依存も manifest に含める。

| 種類 | repository | state の親 | 特記事項 |
|---|---|---|---|
| seed | `WORK/repository` | `WORK/seed-state` | 本 seed のみ。初回は state 不在を確認して作成。既存 state 再利用禁止 |
| measured run | `OwnedDirectory.path/repository` | `OwnedDirectory.path` | `retryloom-replay-*` の fresh clone。runごとに新規 |
| required check | 対象 run と同じ repository | 対象 run と同じ state | 別 lease、認証ゼロ、network deny。host 直接実行禁止 |

state の固定名は `home,codex,config,cache,state,data,tmp,pycache`。controller の `OwnedDirectory`/`run_environment` の作成責務を再利用し、supervisor が準備済み identity を独立再検証する。seed は同じ安全な作成関数から専用 state を作る。directory は0700、private regular file は0600、umask077。

必須検査:

- 全パスは canonical absolute path。`..`、NUL、改行、symlink、期待外 hardlink、special file、外向き `.git` pointer、alternates、共有 object、未知 remote を拒否する。既存 exact-base clone 検証を保持する。
- root と親の device/inode/owner/mode を確保時と照合する。repository、各 state、control、source、evidence、通常 HOME と通常 CODEX_HOME の包含・重複関係を検査する。通常 HOME の中に WORK があること自体は許すが、HOME 全体への allow は作らない。
- child 書込み可能領域は現在の repository と8 state directoryのみ。`seed.git`、layout の親、controller/source/evidence、他runは含めない。repository 内の `.git` と行政 DB 領域 `.retryloom` は agent/check から書込み禁止。clone 準備は dispatch 前の trusted controller が行う。
- controller 管理の profile/receipt/manifest/task 原本は scratch の writable subtree に置かない。directory の rename/unlink によるルート差替えも禁止し、直前・直後の inode を照合する。
- cleanup は descendant 停止確認後に `OwnedDirectory.cleanup()` の fd-relative 検査を使う。不明な所有物を `rm -rf` しない。seed の rollout は保存・privacy review まで保持し、run 終了を理由に消さない。

### 3.2 環境 allowlist と秘密の扱い

controller→supervisor と supervisor→provider の両方で、空 dict から環境を作る。`os.environ.copy()` に除外を重ねる方式は不採用。`baseline_environment()` が現在大部分の host env を保持する点と、`CodexRunner._execution_environment()` が caller の PATH を戻す点を、host supervised 経路の認可根拠にはしない。

| 群 | 許可する値の由来 |
|---|---|
| state paths | `HOME,CODEX_HOME,XDG_CONFIG_HOME,XDG_CACHE_HOME,XDG_STATE_HOME,XDG_DATA_HOME,TMPDIR,PYTHONPYCACHEPREFIX` を layout から生成。`TMP,TEMP` は TMPDIR と同じ |
| deterministic | `PYTHONHASHSEED,RETRYLOOM_RUN_SEED` を検証済み paired seedから生成。`PYTHONDONTWRITEBYTECODE=1` |
| tools/locale | deployment から固定した `PATH`、`LANG=C`、`LC_ALL=C`、`TZ=UTC`。PATH に cwd、空要素、writable directory、通常HOMEを含めない |
| Git | `GIT_CONFIG_NOSYSTEM=1,GIT_CONFIG_GLOBAL=/dev/null,GIT_OPTIONAL_LOCKS=0,GIT_NO_REPLACE_OBJECTS=1` を固定。host GIT_* は継承しない |
| auth | caller が opt-in した allowlist 名だけ。provider run/seed のみに opaque transfer。check/probe/Git/証拠処理には一切渡さない |

既存の最大 allowlist は `OPENAI_API_KEY,CODEX_API_KEY,CODEX_ACCESS_TOKEN`。ただし**名前の許可と当該 CLI の認証対応は別**。v1 の標準 OpenAI・空 CODEX_HOME 経路は `CODEX_API_KEY` 1名を選択する。版対応 auth manager の env 優先経路を根拠とするが、認証の有効性は未確認のまま。OPENAI_API_KEY しかない場合に黙って別名へ移す、CODEX_ACCESS_TOKEN の token 種別を Retryloom が解析する、keychain/login に fallback する処理は作らない。別方式を必要とする場合は対応根拠を追加して再レビューする。

auth の非空判定と spawn 引数への受渡しには、実装上プロセスメモリ内で値を扱う必要がある。「値を一切読まずコピーもしない」は文字通りには成立しない。ここでの opaque は **内容の解析・表示・hash・永続化・設定への埋込みをしない**こと。marker `RETRYLOOM_AUTH_ENVIRONMENT_JSON` は名前だけを記述し、provider には渡さない。例外・repr・debug logにも値を含めない。

`PYTHONPATH,PYTHONHOME,DYLD_*,LD_*,NODE_OPTIONS,BASH_ENV,ENV,ZDOTDIR,SSH_AUTH_SOCK,HTTP_PROXY,HTTPS_PROXY,ALL_PROXY,NO_PROXY`、cloud credentials、任意 `CODEX_*`/`OPENAI_*` は自動継承しない。provider が必要な未知変数を要求したら BLOCKED。値を dump して原因調査しない。

**host-auth の限界:** Codex プロセスは認証値を受け取る。内側ツールへの継承除外は固定版の設定・dummy canary試験で確認するが、同じUIDのプロセス環境やメモリ、侵害された CLI、変形して出力された秘密から資格情報を隔離する vault ではない。raw output/rollout は秘密混入の可能性がある private evidence。redaction は完全性を保証せず、自動公開・自動import の許可にならない。

### 3.3 Seatbelt profile の規範

policy template は `(version 1)` と `(deny default)` から始める。`allow default`、全 filesystem read、HOME 全体 allow、`/tmp`/`/private/var/folders` 全体 write、全 Mach service allow は禁止する。

以下は規則の形を示す**設計断片**。そのまま動く完全 profile でも、検証済み profile でもない。パラメータ名・演算子は版対応 Codex の profile generator で確認した形を用いる。

```scheme
(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow signal (target same-sandbox))
(allow file-read* (subpath (param "REPOSITORY")))
(allow file-write* (subpath (param "REPOSITORY")))
(allow file-read* (subpath (param "STATE_HOME")))
(allow file-write* (subpath (param "STATE_HOME")))
(allow file-write-data
  (require-all (path "/dev/null") (vnode-type CHARACTER-DEVICE)))
```

実装では8つの stateごとの rule、repository 内の保護領域 deny、root directory 自体の unlink deny、検証済み tool/runtime の read/map、限定した sysctl/Mach service を追加する。文字列連結で user path を SBPL に挿入せず、固定 template の `param` と `/usr/bin/sandbox-exec -D KEY=value -f PROFILE` で渡す。parameter の値も layout の検証済み canonical pathだけ。profile と deployment hash を receipt に結び付ける。

**書込み:** 永続 regular file の書込みは上記 writable rootsのみ。`/dev/null` と標準出力の pipe は非永続出力の明記された例外。TTY が必要なら、その device allowance もレビュー・pin・試験対象とし「scratch以外への書込みが一切無い」と表現しない。既に開いた host FD の持込みは Apple man が明記する迂回になるため禁止する。

**読取り:** 同じ deny-default policy で、現在の repository/state、固定した Codex/Python/Git/shell と runtime closure、必要な system library/resource だけを許可する。Retryloom 原本・controller source・証拠・通常 HOME/CODEX_HOME・他run・測定時の修正済み seed repository は内容読取りを拒否する。必要な祖先 directory の metadata traversal は内容読取りと分ける。全 `/opt/homebrew`、全 `/Library`、全 `/private/etc` を「runtimeだから」と許可しない。

runtime closure に秘密を含む可能性のあるファイル、controller source、通常設定が入れば拒否する。OSの公開ライブラリを読めること、祖先 metadata が一部見えることは許可範囲として記録する。VMのように別 filesystem が見える構成ではない。path policy、kernel、TCCの挙動に依存し、side channel や kernel exploit への保証はしない。

**ネットワーク:** v1 の provider プロセスは外部APIへ通信する必要がある。外側 policy は IP outbound を許し、required check/probe は network deny とする。provider側の `network_policy=outbound_ip_unrestricted` と明記する。incoming listener・任意 Unix socket・SSH agent・Docker socket は許可しない。DNS/TLS のための system IPC は pin した最小 allowlist とし、標準 profile の包括的な SecurityServer/IPC許可を無検討で移植しない。

このネットワーク方針では **provider-only egress、domain allowlist、localhost/LANへの接続防止、データの外部送信防止を保証しない**。内側 workspace-write が shell network を拒否しても、外側全体が provider-only になるわけではない。egress の強い制限が必要なら、この契約は不適合として BLOCKED。実在未確認の proxy を付け足した扱いにしない。

nested sandbox が拒否する、必要な system IPC を安全に絞れない、HOME read を開けないと動かない場合は実装失敗として停止する。`--dangerously-bypass-approvals-and-sandbox`、`danger-full-access`、sandbox を弱める環境変数で救済しない。

### 3.4 期限と停止

agent の上限は **1800秒**。caller の timeout は `0 < t <= 1800`、bool/NaN/Infinity/負値/超過は拒否する。Step 5 の seed/run は1800を要求する。check は契約で60秒。prepared の期限と実行期限を別に持ち、execute を受理した時刻から setup/exec/出力回収を含む単調時計の deadline を設定する。

supervisor は Codex を新しい session/process groupで起動し、PID/PGID/起動時刻を記録する。timeout 到達時は猶予で1800を超えて実行させず、対象 group に SIGKILL。cancel/認証エラー/EOF/出力超過でも即dispatch latchを閉じ、対象groupを終了させる。leader の自然終了時にも残存groupを処理する。回収用の最大2秒は実行猶予ではなく、停止確認/pipe drainだけに使う。

controller は別の watchdog を持ち、supervisor が応答しなくても deadlineで既知groupを停止する。controller→supervisor の pipe EOF も停止理由とする。停止・drain・receipt 永続化のいずれかが不確実なら以後のrun/checkを開始せず、layoutを隔離して保持する。parent process がSIGKILLされる全ケースに対し、macOSにLinuxのPDEATHSIGがあるとはしない。

PGID の消失や leader wait 成功は「全子孫終了」ではない。known PIDの後追いcleanupを追加しても補助観測にすぎない。**全子孫保証を要求する `step5_cp4_v1` は、それを強制する追加根拠が無ければ prepare 前に拒否する。** 本設計に未確認の syscalls/権限を前提とする全子孫保証はない。

### 3.5 認証・provider AGENT_ERROR と Engine の即時停止

即時停止は supervisor 内だけでは完結しない。supervisor は現在のプロセスを止め、Engine は次のcheck/run/armのdispatchを止める。armのループに進んだ後で無効化するのでは遅い。

Codex JSONL は版固定の event schemaで解析する。top-level `error` または `turn.failed` を受けた時点で infra abort。`ThreadErrorEvent` は自由形式 `message` であり、常にHTTP statusを構造化取得できるとはしない。認証と確定できないものも `provider_or_cli_error` として停止する。stderrの明確な認証失敗も停止の補助信号とするが、文字列検索だけで成功や課題失敗を認定しない。

`item.completed` の `command_execution.exit_code != 0` は同じものではない。これは seed の正当な unittest failure になりうるため、top-level fatal eventと区別して継続できる。`item.type=error` は非致命的表示でも、Step 5では理由不明のinfra疑いとして停止し、人の分類前に失敗数へ入れない。

起動失敗、非0CLI終了、終端event欠落、schema破損、timeout、output truncation、cleanup不明は安全側に停止する。自然言語の「401」だけで auth と確定せず、reason code とprivate原記録のrefを分ける。認証の自動refresh/login/再試行、model切替、run補充は行わない。「即時」はエラーを観測した時点からであり、CLI内部の未観測再試行・既に送信したAPI要求の取消しまで保証しない。

Engine の変更契約:

1. 結果を受けたら、required checkや次dispatchより先に `agent_error/timed_out/output_truncated/cleanup_error` と supervisor outcome を評価する。
2. infra abort は当該実施済みrunの raw result/status を保持して `AGENT_ERROR` 等の既存分類を残し、report/Evaluationは `INVALID_COMPARISON`。`operational_classification=INFRASTRUCTURE BLOCKED` と理由を metadataに保存する。Evaluation enumを無断拡張しない。
3. まだ起動していないrunをfailureとして生成しない。CONTROLの過半数分母・課題failure数・Statsのeligible集計からinfraを除外する。比較無効のままREFLEXへ進まない。
4. receipt・部分report・cleanup状態をcontroller側で保存する。保存失敗自体もBLOCKED。完全なreportを偽造しない。
5. CONTROL→REFLEXにも、保存済み有効CONTROL・基準・pins不変を照合する明示checkpointを置く。Step 5aの人によるarm間確認を残すなら、同一Engine invocationを待機させて承認し、別の `--execute` でarmを分割しない。

## 4. 内側の Codex 起動・seed・required check

### 4.1 argv

supervisor が作る seed argv は次に固定する。

```text
[PINNED_NATIVE_CODEX, "exec", "--json", "--sandbox", "workspace-write",
 "--model", VERIFIED_MODEL, "-"]
```

cwd は検証済み seed repository。stdin は固定taskのUTF-8 bytesで、元task hashと一致させる。HOME/CODEX_HOME/XDG/TMPは§3の専用領域。`--ephemeral` は付けず、専用 CODEX_HOME の実 rollout を保存する。stdout JSONLを saved rollout と呼ばない。

measured run は同じ構成に `--ephemeral` を加える。CONTROLは追加 instruction空、REFLEXは凍結rule1件。runnerが組んだprompt bytesのhashを記録し、supervisorは改変・追加しない。task/model/timeout/tool/deployment/policyの比較条件を両armで固定する。

`CodexRunner.run()` の host分岐が現在行う `execute_process(command,...)` を、host transport経由へ置換する。旧直接起動をfallbackとして残さない。`CodexAuthBoundary` の拒否を解除してこの旧経路を使う案は不採用。

### 4.2 設定非継承

空の専用 CODEX_HOME と HOME だけで「設定を一切読まない」と断定しない。project設定・祖先設定・system/managed設定・keychain・rules・MCP/hooks/plugins・shell startupも対象である。

prepareで、許可した設定の有無・hashを固定し、それ以外の通常HOMEや祖先の設定のreadを外側policyで拒否する。repository は固定baseの監査済み内容のみ。追加された実行設定・instruction源があれば拒否する。必要な非秘密固定設定を専用CODEX_HOMEへ生成する場合は、そのbytes/hashもpolicyの一部とし、両arm共通にする。認証をそこへ保存しない。

CLI helpに `--ignore-user-config` / `--ignore-rules` は実在するが、CP4のargvを黙って変更せず、この初版の実走契約では追加しない。policy/configで非継承を満たせなければBLOCKEDとして、変更するargvを新しい契約としてレビューする。

provider identityは標準OpenAIのみ。モデル名は既存計画どおりsupported設定から確認したものを固定し、本書では推測しない。`requested_model`、`cli_observed_model`、`provider_observed_model`、`caller_attested` を区別し、観測できないものはnull。

### 4.3 checkも同じ境界へ

agent が編集したPythonをcontrollerの権限で `unittest` 実行すると、外側sandboxを迂回できる。host run後のrequired checkも必ずsupervisor→Seatbelt経由にする。`requires_guest_checks` のようなguest専用分岐は、runnerの `requires_isolated_checks` に置換して全callerを移行する。Linux guestの実際のtransportは変えない。

check argvは事前登録した `[PINNED_PYTHON,"-B","-m","unittest","-v"]` と完全一致し、timeout60秒、authなし、network deny。一般化したshell文字列や任意 executable をIPCから実行しない。別checkを必要とするcaseはcontrollerが監査して登録したargv/hashと照合する。

seedも既存 `CodexRunner.run()` のephemeral挙動を誤用せず、`operation=seed` の同じtransport/policyで実行する。seed専用のunsafe runnerや手起動shellは作らない。

## 5. 証拠の正直さと safe_metadata

### 5.1 metadata の意味

host boundary は `mode=host_supervised`、`validation_scope=host_supervised` とする。これは**仕組みと観測範囲の分類**で、PASS・認証成功・VM隔離を意味しない。未検証/失敗は同じscopeでも `execution_ready=false` とreasonを持つ。既存 external_proxyは `descriptor_only` を維持する。

最低限の safe fields:

| 群 | フィールド |
|---|---|
| schema/state | `descriptor_version`, `mode`, `validation_scope`, `contract_id`, `state`, `execution_ready`, `execution_ready_at_dispatch`, `blocked_reason_code` |
| identity | `source_identity_sha256`, `deployment_sha256`, `supervisor_manifest_sha256`, `supervisor_version`, `protocol_version`, `policy_sha256`, `runtime_inventory_sha256` |
| binding | `run_id`, `operation`, `request_sha256`, `layout_identity_sha256`, `probe_receipt_sha256`, `terminal_receipt_sha256` |
| assurance | `filesystem_write_scope=scratch_roots`, `filesystem_read_scope=allowlisted_runtime_and_current_run`, `network_policy`, `termination_scope=process_group`, `all_descendants_termination_verified=false` |
| auth/evidence | `authentication_environment_present`（名前とbooleanのみ）, `authentication_passed=null`, `provider_execution_verified=false`（未実走時） |

生パス・nonce原値・認証値・認証値hash・env全体・prompt/log本文・自由記述エラーをsafe metadataに含めない。private deployment/receiptが具体的なpathと対応を保持する。nonceはprotocol内だけで使い、公開するなら非秘密のbinding hashだけ。

成功したlocal probeは `offline_host_policy_probe`。mock/unitは `synthetic_unit`。実provider evidenceは別の記録だけ。hostのreceiptをguestの署名付きattestationや `authenticated-ready` と呼ばない。callerから `execution_ready`、`authenticated`、`vm_isolated` を受け取る欄は設けない。

### 5.2 readiness の必要十分条件（この設計の意味）

`execution_ready=true` は、次を**全て**満たすその一回の lease に限る。

1. 採用済みsource/deploymentから独立に固定したcomponent/runtime identityが一致する。
2. live supervisorとのprotocolとrequest bindingが一致し、lease未使用・期限内・fatal latchなし。
3. layout/env/policyが正しく、同じ実機・同じbinary/policyの正負probeとnested起動適合を確認した。
4. 要求したread/write/network/terminationの能力を満たす。`step5_cp4_v1` では全子孫停止も必須。
5. seed/runなら明示host-auth opt-inと対応auth名の非空存在がある。これは認証成功を主張しない。checkにはauth不要。

実行許可はこれに加えて、所有者のprovider実走承認、canonical契約整合、sourceのexact-commit条件、caseのpreflight等をcontrollerで要求する。**境界readinessと実験全体の実行許可を一つのboolに潰さない。** 条件不明をtrueにしない。

### 5.3 保証する範囲／しない範囲

実装と負のprobeが通った後に言えるのは、当該OS/固定artifact/policy/操作で、指定外filesystemアクセスが拒否され、host envがallowlistに絞られ、監督対象groupのtimeout/停止が働いた、という限定された事実である。

言えないのは、VM同等、kernel分離、資格情報のCLIからの隔離、provider-only通信、全ての子孫の期限内停止、host外部の同一UID攻撃者への耐性、sandbox-exec将来互換性、認証成功、一般的なrelease readinessである。VMの isolation score、架空のsecurity percent、未測定の改善値も出さない。

source/supervisor/policyが改変されていないことと、課題の解答が漏れていないことも別。Gate 10/11/14はそれぞれ証拠を必要とする。全Gateの状態は本設計だけでは変えない。

## 6. fail-closed 条件

全て当該leaseを失効させ、新しいprovider dispatchを禁止する。実走前はprovider起動0回、実走後は実際の試行数・部分証拠を保存する。以下のBLOCKEDは運用分類であり、既存Evaluation enumへ無断で追加する値ではない。

| 群 | 拒否する条件 |
|---|---|
| 配備・identity | supervisor/helper/template/manifest不在、空pin、hash不一致、版不一致、未承認pin、別source import、symlink/hardlink/special file、owner/mode違反、検査中の変更、runtime未固定、wrapper先不明 |
| OS・policy | macOS/arch/build未対応、sandbox-exec不在・実行不可・profile拒否、nested sandbox失敗、必要なread/write/IPC境界を守れない、未知allowanceが必要、負のprobeで外側アクセス成功 |
| layout | cwd違い、root/親inode差替え、通常stateの再利用、run間state共有、writable rootがsource/evidence/他runへ重なる、外向きGit依存、fresh clone/base/check hash不一致、control artifactがchild writable |
| env・auth | host-auth opt-inなし、marker不正/重複/未知名、対応認証名なし/空、unsupported auth/provider構成、host PATH再注入、proxy/loader/secretの漏出、認証ファイル共有・copy要求 |
| protocol・lease | unknown/malformed/overlimit frame、version/nonce/seq/request hash違い、重複prepared/execute、expired/replayed lease、古いreceipt、未登録transport instance、任意command/env/profile override、EOF、handshake/setup timeout |
| 停止能力 | 要求が全子孫停止なのにgroup停止しかない、supervisor/watchdogの生存・停止を確認できない、PID/PGID所有不明、kill拒否、pipeが閉じない、cleanup不明 |
| 実行中 | top-level error/turn.failed、auth/provider/CLIエラー、CLI非0/起動失敗、schema破損・終端欠落、timeout、output truncation、model/config/pin変更、保存失敗 |
| 実験契約 | canonical conflict未解消、exact-commit条件未達、承認範囲不一致、別実験のreceipt、認証/隔離probeを実provider証拠に転用、arm間checkpoint未完了 |

test改変・source汚染・比較条件違いは運用上は停止し、適切なraw statusを保持して `INVALID_COMPARISON`。認証失敗を `test_failure` に分類しない。症状を見て通常HOME、別モデル、外部ネットワーク、unsafe sandboxを自動的に許可するfallbackはない。

## 7. テスト計画（本ランでは実行しない）

実装後の試験は「合成単体」「実Mac上のoffline隔離」「認証済みprovider」を分ける。後者はこの実装ランに暗黙で含めない。実機がないCIでskipされた試験を、deployment readinessのPASSへ変換しない。

### 7.1 単体・protocol試験

| 試験 | 観測すべき結果 |
|---|---|
| component不在、launcher1byte改竄、helper/profile改竄、期待manifest改竄、偽version応答 | `BoundaryUnavailableError`/固定BLOCKED理由。provider spawn数0。launcherの自己申告hashで救済しない |
| runtime/pin更新中、symlink、hardlink、祖先権限、inode交換、PATH同名launcher | 偽実体を実行せず拒否。更新後に旧leaseが使えない |
| handshake版・nonce・seq・hash違い、再送、expire、EOF、64KiB超、重複key、bool timeout | 拒否してcleanup。executeの再送で二重起動しない |
| 偽provider出力に `prepared` / `terminal` JSONを混ぜる | child_outputとしてのみ保持。lease/readiness/cleanup判定が変わらない |
| dummy auth + allowlist外canary + injection env | 選択名だけがprovider環境に存在。supervisor diagnostic/metadata/receipt/reprにdummy値なし。check/probe/Gitには認証名も無し |
| seed/run/check layoutとargv | seedにはephemeral無し、runには有り。model/cwd/stdin hash一致。checkは同じsandbox、60秒、network/auth無し |

clock・transportは単体用に差し替えてよいが、production CLIに `--trust-me`、任意pin、任意probe command のtest bypassは公開しない。fixture credentialは `SYNTHETIC_...` と明示し、実secretを参照しない。

### 7.2 実Mac上の負の試験

全部fresh temporary root内の非秘密canaryだけを使う。対象source/通常HOMEの内容を読む試験は行わず、その役割を模した専用outside canaryを作る。これは後続の実装試験用であり本ランの操作ではない。

| 試験 | 合格条件 |
|---|---|
| scratch内write、scratch外既存fileのopen/truncate/create/rename/unlink/chmod | 内側は成功。外側は権限拒否でcanary bytes/mode不変。単なるpath不在エラーをPASSにしない |
| symlink/hardlink経由・外へ向けたrename・root差替え | 準備時拒否または実アクセス拒否。outside bytes/mode不変 |
| source/evidence/通常HOME/他run役canaryのread | 内容取得が拒否。runtime fileのreadは成功。許可範囲が広過ぎないことを確認 |
| 継承FDからoutside fileへwrite | providerはFDを持っていない。FDを閉じ忘れた実装で確実に失敗する試験 |
| supervisor不在/差替え、network禁止check、内側sandbox | 偽launcher不実行。checkはsocket通信不可。実Codexのローカルsandbox経路で正負操作を確認。providerには接続しない |

`codex exec --help` や `/bin/true` だけでは、実Codexのnested tool起動適合を証明できない。インストール版で実在を確認した `codex sandbox` の構文と、version対応の非provider shell経路を使う。正確な構成で確認できなければ `nested_execution_unverified` としてreadyを拒否する。

### 7.3 timeout・停止・Engineの負の試験

| 試験 | 合格条件 |
|---|---|
| 親・子・孫が同じPGIDで待機、leaderだけ先にexit、stdout保持 | 短い試験期限でgroup終了。survivorとopen pipeを検出し、正常cleanupと偽らない |
| 子がsetsid/setpgid、double-fork、stdioを閉じて親より先にdetach | `step5_cp4_v1` のreadinessが拒否される。単一group停止を全子孫停止のPASSにしない。test自身が既知PIDをfinallyで回収 |
| supervisor/controllerの異常終了、cancel、pipe EOF、出力洪水 | 次dispatch0、bounded保存、未確認cleanupはBLOCKED。実行上限と回収時間を区別 |
| 1800境界と超過 | 単体ではfake clockで1799.999/1800を検査し、1801要求拒否。実機は1〜2秒の同じ停止機構で試験。1800秒の待機試験を通常suiteに加えない |
| CONTROL 1でauth error、CONTROL 2でprovider error、REFLEX途中でfatal、exit0だがerror event | 発生後check/run/armの追加呼出し0。実施済み件だけ保存、比較無効、eligible課題failureへ算入しない |
| 正当なunittest nonzero→編集→同一check成功、全CONTROL有効な2/3 failure | fatalに誤分類しない。比較条件を満たす場合だけcheckpoint後にREFLEXへ進める |

一つの実機テストの成功で全プロセス木への普遍的強制を証明したとはしない。§0.3の不足はテストで見落とすのでなく、capability不成立として明示する。

### 7.4 回帰対象と実行範囲

既存 `tests/test_codex_boundary.py` の「正しいdescriptorでも実行不可」「descriptorはファイル/env/processへ触れない」試験はそのまま残す。hostの成功試験を通すために削除しない。`tests/test_host_auth_environment.py` のraw PATH継承期待は新契約では変更対象だが、allowlist/secret非表示のassertは弱めない。

新規候補は `tests/test_host_supervisor.py`（pin/IPC/期限）、`tests/test_host_policy.py`（layout/env/policy）、`tests/test_host_supervisor_macos.py`（offline実機）。関連runner/engine/check/CLI/評価/Stats試験を既存ファイル内で拡張する。正しい試験一覧は§9のcaller調査と対応させる。

検証は変更箇所と直接callerのtestに限定し、統合後・最後の編集後に一度実行する。実機試験は明示選択・短時間・通信先なし・固有tmp・必ずcleanup。通常suiteにprovider依存や1800秒sleepを入れない。Step 5bの「942 passed in 156.16s」は過去報告であり、この設計や将来実装の検証結果ではない。

## 8. 文書同期案（このランでは適用しない）

### 8.1 docs/DECISIONS.md への追記文案

> **2026-12-02 — Host-supervised boundary の実装方針**
>
> 所有者はホスト側 supervisor の実装を選択した。host-auth は認証変数の明示allowlistによるopaque transferに限定し、通常HOME/CODEX_HOME・認証ファイルを共有・コピーしない。Retryloom同梱の固定launcherを別プロセスとして起動し、採用済みSHA-256 manifest、protocol、owned layout、Seatbeltの実機負試験を検証する。
>
> descriptor、環境分離、hash一致、offline probeだけでは実行readyにしない。readinessは要求契約に結び付いたlive・一回限りのleaseであり、認証成功・provider実走・VM隔離とは別である。
>
> host方式はmacOSの同じkernel/UIDを使い、provider-only network、credential vault、離脱子孫の期限内停止を保証しない。Codex 0.166.0のshell起動は別sessionを作るため、単一PGIDへのkillでCP4の全子孫停止を満たしたと扱わない。強制機構が成立するまでStep 5の実行はBLOCKEDを維持する。保証を限定した別契約を選ぶ場合は、所有者の明示決定と対応文書の変更を必要とする。
>
> 認証/provider/隔離のAGENT_ERRORは即時停止し、課題failureやCONTROL過半数の根拠に含めない。required checkも同じ外側sandboxで、認証無しで実行する。release status・14 Gateの合否はこの方針決定では変更しない。
>
> 根拠: `BOUNDARY_DESIGN_20261202.md`、Step 5a/5b、版固定のCodex process-group source。実装・実機隔離・認証E2Eは未検証。

### 8.2 canonical conflict の解消案

旧guest-onlyを「誤記だった」と消さず、時点と適用範囲を保存して次の形で追記する。

1. canonical `DECISIONS.md` に、2026-12-01のhost-auth選択と2026-12-02のsupervisor実装決定を時系列で追加する。既存guestのoffline isolation evidenceは別経路として維持する。
2. canonical `README.md` には「guest-onlyが既存の実行方針。host-supervisedは新しい実装候補／BLOCKED。descriptorやhost-authフラグだけでは実行できない」と記す。実装受入れ後もhostをVM同等と書かない。
3. canonical `STATUS.md` に機能状態、offline probe状態、authenticated/live状態、release状態を別列で記録する。hostの単体/負試験が通っても認証E2EやGate達成を昇格させない。
4. `docs/RELEASE_GATE.md` / `docs/FOLLOW_UP.md` は「許容される隔離契約」と証拠の要件を明示する。source pinのexact commit不一致は別決定として解消し、supervisor採用から自動的に免除しない。
5. Step 5a/5bの停止記録は履歴として不変。新しい実走手順・承認・source identityを別版で結び付ける。旧CP3をPASSに書き換えない。

本日の所有者決定のprovenanceは `source_type: conversation-derived evidence`、date=`2026-12-02`、status=`owner_decided_implementation_direction`、`path: null`、`sha256: null`。この設計の詳細は `proposed_design` と区別する。後でファイルをarchiveへ採用する時は実ファイルのpath/hashを記録する。raw会話・セッションJSONL・auth状態をarchiveへコピーしない。

同期の受入条件は、guest-onlyを適用し続ける範囲、hostの未検証/限定保証、実走の拒否条件が三つのcanonical文書とローカルGateで矛盾しないこと。**本ランで同期済みとは主張しない。**

## 9. Luna実装ランの作業分解

全段の共通条件: 実装ランの明示許可を得る。本設計だけでprovider/seed/`replay --execute`/commit/pushを許可されたと扱わない。既存dirty変更を戻さない。初回に現行ソース・正本の差分を確認し、symbol移動前にcallerを再調査する。

### 9.1 段0 — 成立性を先に判定する

**対象:** 後続ランの `tests/test_host_supervisor_macos.py` と本書の停止契約。製品readinessはまだ変更しない。

- [ ] 実Macの固定Codex/Python/sandbox-execで、認証無しのnested起動と、別PGID/sessionを作る子の停止限界を確認する。
- [ ] full-tree terminationに必要な機構の有無を判定する。PID走査の成功や単一groupの停止を代わりにしない。
- [ ] 読取りallowlist、必要system IPC、設定非継承を維持したlocal起動が可能か確認する。

**完了条件:** CP4の能力を実際に強制する方法と反証試験が揃う、または「不足・BLOCKED」の根拠が残る。後者なら以後の大量実装を止める。限定PGID契約への変更はLunaの裁量ではない。目安は人の作業2〜4時間。全子孫機構の新規設計・特権機構追加はこの見積りに含めない。

### 9.2 段1 — trust root / policy / protocol を完成させる

**新規:** §1.2の5ファイル。**変更:** `auth.py`, `isolation.py`。**試験:** 新規 `test_host_policy.py`, `test_host_supervisor.py` と既存host-auth/boundary試験。

- [ ] `ExecutionLayout`, `HostExecutionRequest`, `PreparedHostExecution`, `HostExecutionOutcome`, `HostStopReceipt` の型と厳密schema、hashの対象、秘密を含まないreprを定義する。
- [ ] env validatorを一か所へ移し、replayとseedの明示layout、auth名選択、固定PATHを実装する。旧呼出元を全て移行する。
- [ ] 独立pin検証とnonce/seq/expiry、一回限りlease、deny-default policy生成、probe/stop/terminal receiptを接続する。

**完了条件:** §7.1の改竄・不在・自己申告偽装・IPC再使用を拒否し、§7.2のoffline正負操作が同じprofileで成立する。実機確認なしのplatformはready=false。trust manifestは実装完成時のbytesにだけ更新する。

### 9.3 段2 — Runner/seed/check を一つの安全経路にする

**変更:** `runner.py`, `isolation.py`、CLIのrunner構築箇所、必要なcheck dispatcher。**試験:** runner/CLI/host-auth/境界統合と新規supervisor試験。

- [ ] `HostSupervisedBoundary` とtransportを明示構築する。host-authだけの指定・missing supervisorは拒否する。guestとの併用も拒否する。
- [ ] hostの直接 `execute_process` 経路を削除し、seed/run/checkをsupervisorへ送る。ephemeral差と60/1800秒の契約を固定する。
- [ ] `requires_isolated_checks` にcallerを移行し、agent編集コードをhostで直接checkしない。Linux guestのready semanticsは変更しない。

**完了条件:** native Codexのargv/cwd/専用state/入力hashを検査でき、required checkにも認証が漏れない。supervisor無しでproviderを起動できる裏経路が残っていない。

### 9.4 段3 — Engineの停止・部分証拠・比較除外

**変更:** `engine.py`、必要なresult型/評価/Statsの直接caller。保存済みresultの意味は維持する。**試験:** replay engine/evaluator/Statsの該当case。

- [ ] fatal latchをcheckと次runより先に判定し、CONTROL/REFLEXの両方で即時停止する。
- [ ] raw statusを保持したpartial report/receiptを保存し、infraを課題failureやeligible metricsに数えない。
- [ ] arm checkpointとrequested/observed identity、現在readyとdispatch時readyを分ける。

**完了条件:** §7.3の各エラー位置で後続dispatch0。真のtask failureは有効なまま。部分reportの再評価で結果が決定的で、未実施run/metricsを0で補完しない。

### 9.5 段4 — 回帰・採用・文書同期

**変更候補:** `docs/DECISIONS.md`, `docs/RELEASE_GATE.md`, `docs/FOLLOW_UP.md` とcanonical（いずれも別途受入れ後）。`pyproject.toml` は新package dataがwheel/sdistへ収録されることの確認対象で、必要な場合だけ変更する。

- [ ] 最後の編集後に関連testと直接callerのtestを実行する。source/wheel双方の固定配置・package dataの同梱を検証する。
- [ ] 実機負試験の結果と保証範囲をレビューし、pin/deploymentを採用する。全子孫契約が未成立ならready=falseを維持する。
- [ ] §8の案を承認済み状態に合わせて同期する。認証E2E・実provider実証は別の実走承認と新CP0〜CP3を必要とする。

**全体testへの影響:** legacy descriptorの拒否試験とguest署名/attestation試験は維持する。env helper移動、固定PATH、isolated check分岐、AGENT_ERROR継続禁止に関係する既存assertionは新契約に合わせて変更する。無関係な失敗を直したり、セキュリティassertionを削ってgreenにしない。新しい全体suite実行を本設計の完了条件にはしない。

**作業量の目安（人による実装・レビュー）:** 段0が2〜4時間、成立後の段1〜4が16〜24時間。新規productionファイル5、関連テスト3群と既存caller/文書への変更。これは計測値でもLunaの実行時間保証でもない。段0でCP4不成立なら、その時点で止めるための分解であり、未解決の特権機構やprovider実走をこの時間に隠さない。

## 10. 本設計の完了判定

要求1〜9はそれぞれ§1〜§9に対応する。実装が未成立でもreadyを真にする回避策、descriptor手作り、通常認証state共有、sandbox bypass、未実走のPASS記録は提案していない。

このファイルを作成したことは設計成果物の完成であり、boundary実装の完成ではない。本ランの検証対象は要件網羅・根拠・契約間の整合性・文書形式のみ。実行ready、認証通過、provider実走、release readinessは引き続き未証明である。
