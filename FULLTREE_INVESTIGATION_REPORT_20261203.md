# Retryloom full-tree termination 調査報告

実施日: 2026-12-03  
環境: macOS 15.7.3 (24G419), arm64, UID 501。試験コマンドは root/sudo なしで実行。  

## 全体結論

**段0を通過できる方式は確認できなかった。段0は BLOCKED のまま。** `libproc` の再帰列挙は列挙後に fork・setsid・double-fork された孫を取り逃がした。launchd の job 停止は job leader を止めても離脱した子・孫を残した。kqueue は終了イベントを通知したが停止を強制しなかった。`sandbox-exec` は実行時の sandbox policy であり、子孫停止機構ではない。いずれも §9.1 の「CP4の能力を実際に強制する方法と反証試験」の条件を満たさない。

従って、この調査の結果として採用候補はない。段0が通らない場合に残る設計上の選択肢は、所有者が別途判断する**限定PGID契約への設計変更**である。本報告はその変更を採用せず、設計書・既存実装も変更していない。

## 1. 試験条件

- 既存記録 `BOUNDARY_IMPL_REPORT_20261202.md:17-23` の Step 5d 段0と同じく、親から `setsid()` で離脱したプロセスと孫を生成し、候補手段を発動した後に PID の生存を `kill(pid, 0)` で調べた。
- 子孫は無限 sleep の試験専用 Python プロセス。libproc race 試験では、最初の列挙後に trigger を与え、子が `setsid()` 後 double-fork してから列挙済み PID だけを kill した。
- libproc の通常ケースでは親→setsidした子→孫が列挙中も生存。launchd 試験は GUI domain の LaunchAgent として起動し、job leader が setsid した子と孫を作った。
- 終了判定では、終了済みの子の reaping 待ちを含め、候補試験の全 PID に対して `kill(pid, 0)` が失敗することを確認した。各試験の詳細と PID は以下。

## 2. 候補別の実測

### A. libproc `proc_listchildpids` 再帰列挙

**判定: full-tree termination は強制できない。列挙時点の tree を kill できる場合はあるが、fork と列挙・kill の間の race が残る。**

- API: macOS SDK の `libproc.h` が `proc_listchildpids(pid_t ppid, void *buffer, int buffersize)` を公開。`ctypes` から libSystem の同 API を呼び、各 PID を再帰列挙した。実機で戻り値はバイト数ではなく PID 件数として観測した。対象は自分の UID の試験プロセス。
- 通常の離脱子・孫: 新 session の root `21688`、setsid した child `21690`、grandchild `21691`。列挙結果は `[21688, 21690, 21691]`。列挙 PID への SIGKILL 後、child と grandchild は不在。root は `Popen.wait()` で回収後に不在となった。つまり固定された列挙時点の tree は止められた。
- 反証 race: root `21706`、既に列挙された child `21708`、列挙後に生成された setsid/double-fork grandchild `21711`。列挙結果 `[21706, 21708]` を固定し、列挙完了後に trigger を与えた。孫の生成確認後、古い列挙結果へ SIGKILL を送ると `21711` は `kill(pid, 0)` に成功し、生存した。試験側が `21711` を SIGKILL し、root を wait 後、3 PID 全て不在を確認。
- 制約: `proc_listchildpids` は呼出しごとの子リストを返す API であり、プロセス生成を原子的に凍結する契約はない。列挙を繰り返しても、各走査の直後に fork/setsid する競合、再親化後に PPID からたどれなくなる問題、PID 再利用、他 UID 等への signal 権限不足を除去しない。列挙成功は full-tree の停止保証ではない。

### B. launchd GUI job

**判定: GUI domain の job 管理は一般ユーザー権限で利用できる条件があるが、job 単位の停止は full-tree termination を強制できない。**

- API/配置: `launchctl help` は `gui/<uid>` domain の変更をそのユーザー本人が実行でき、root も変更できると説明。`bootstrap`, `kickstart`, `kill`, `bootout` を確認。root/sudo なしで、ユーザー所有の一時 plist を `/tmp` から `launchctl bootstrap gui/501 <plist>` し、job を起動できた。ログイン時に継続利用する場合はユーザー管理の LaunchAgent plist（通常 `~/Library/LaunchAgents`）と GUI セッションが必要。system domain/LaunchDaemon とは権限条件が異なる。
- 共通構図: LaunchAgent の job leader が `start_new_session=True` で worker を起動。worker は setsid した child と grandchild を生成。`ps` で worker/root の PGID と SID が job leader と異なることを確認した。
- 試験 1 (`launchctl kill`): label `org.retryloom.fulltree.session.kill.26578`。job leader `26583`、新 session の root `26657`、setsid child `26669`、grandchild `26670`。`launchctl kill SIGKILL gui/501/<label>` 成功後、job leader は不在、root・child・grandchild は生存。
- 試験 2 (`launchctl bootout`): label `org.retryloom.fulltree.session.bootout.26578`。job leader `26676`、新 session の root `26679`、setsid child `26681`、grandchild `26682`。`launchctl bootout gui/501 <plist>` 成功後、job leader は不在、root・child・grandchild は生存。
- 両試験で残存 PID を試験側が SIGKILL し、後続 `kill(pid, 0)` で全 PID 不在を確認。job は bootout で unload 済み。試験 plist は一時配置で、永続設定は追加していない。
- 条件と限界: launchd は GUI domain に job を登録・起動し、その job instance を停止できる。実測上、job leader が停止しても別 session の worker とその離脱子孫は生存した。管理された起動と子孫全体の containment は別契約。試験アカウントは UID 501 で実行時 root ではなかったが admin グループ所属のアカウントであるため、別の非管理者アカウントでの独立実測はしていない。権限条件の一般化は `launchctl help` の記述に基づく。

### C. kqueue `EVFILT_PROC` / `NOTE_EXIT`

**判定: 監視はできるが、それ自体で停止を強制できない。**

- API: Python `select.kqueue()` と `kevent(..., filter=KQ_FILTER_PROC, flags=KQ_EV_ADD|KQ_EV_ONESHOT, fflags=KQ_NOTE_EXIT)` を使用。SDK man page `kevent(2)` は `NOTE_EXIT` を「process has exited」と定義する。
- PID: root `23334`、離脱 child `23336`、grandchild `23337`。3 PID に NOTE_EXIT を登録後、root に SIGKILL を送って `Popen.wait()` した。kqueue は root `23334` の `NOTE_EXIT` (`fflags=0x80000000`) を返した。root は reaping 後不在だが、`23336` と `23337` は `kill(pid, 0)` に成功し生存した。
- 停止には別途 `kill(2)` 等が必要であり、監視イベントは停止命令ではない。各 PID を監視しても、未登録の新規子孫の終了を自動で強制する機能にはならない。試験側が残る2 PID を SIGKILL し、後続確認で全 PID 不在。

### D. `sandbox-exec`

**判定: full-tree termination を強制できない。**

- `/usr/bin/sandbox-exec` のローカル man は deprecated と明記し、実行を sandbox profile 内に置く入口として説明している。停止を管理する job/tree API は示していない。
- 終了試験では `sandbox-exec -p '(version 1)(allow default)'` 経由で worker を起動し、session/process group leader `23341`、setsid child `23342`、grandchild `23343` を作成。leader の PGID に SIGKILL 後、`23341` は不在、`23342` と `23343` は生存。試験側が残存 PID を SIGKILL し、全 PID 不在を確認した。
- この profile は停止機構の切り分け用で、書込み制限の負試験ではない。書込み制限は sandbox policy の責務で、プロセス生存時間の強制とは別。Step 5d 報告の `BOUNDARY_IMPL_REPORT_20261202.md:19-23` と設計書 §3.3-3.4 の記録を追認し、sandbox の書込み隔離と子孫停止を同一視しない。

### E. 単一 process group / session 停止（既存方式）

**判定: full-tree termination は強制できない。**

- Step 5d 段0で、setsid により別 PGID/session へ離脱した child が親 PGID の SIGKILL 後も生存したことを記録済み (`BOUNDARY_IMPL_REPORT_20261202.md:21-23`)。このランではその結果を既存 evidence として採用し、同一試験の重複実行はしない。
- 現行 `src/retryloom/replay/subprocess.py:34-37,48-58,113-120` は `start_new_session=True` と `os.killpg(process.pid, SIGKILL)` を使用する。設計書 §0.3/§3.4 は process group と全子孫の区別を明記する。

## 3. 残る方式・採否

上記候補のうち、段0を通過するものはない。libproc の列挙済み PID への kill はスナップショット内の処理に限られ、launchd job は job leader、kqueue はイベント監視、sandbox-exec は実行時 policy にとどまった。いずれも race/離脱を含む full-tree termination の強制機構ではない。追加の特権サービス・新規 OS job 管理等を段0の解決策として確認できる証拠も得ていない。

段0を BLOCKED とし、後続実装へ進まない。限定PGID契約は設計書 §0.3 が別契約として区別し、所有者判断を要求するため、このランでは採用しない。

## 4. 試験プロセスの cleanup

試験で生成した PID の最終 `kill(pid, 0)` 確認は全て `ProcessLookupError`（不在）。確認対象:

- libproc: `21043, 21044, 21046, 21063, 21066, 21071, 21475, 21476, 21477, 21688, 21690, 21691, 21706, 21708, 21711`
- launchd: `22532, 22536, 22537, 22746, 22750, 22751, 26583, 26657, 26669, 26670, 26676, 26679, 26681, 26682`。両 session 試験の service label は bootout 済み。
- kqueue / sandbox-exec: `23059, 23060, 23061, 23334, 23336, 23337, 23341, 23342, 23343`

各候補試験は残存プロセスを試験側で SIGKILL して終了確認した。launchd job は bootout した。試験プロセスは残っていない。

## 5. スコープ

provider dispatch、`replay --execute`、seed 実走、認証ファイル・認証値への接触はなし。設計書、既存ソース、canonical 文書の変更なし。既存テストは実行していない。成果物は本報告書のみ。
