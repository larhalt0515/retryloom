# Retryloom boundary 設計追補 — ホスト監督型・限定PGID契約

作成日: 2026-12-03  
状態: 所有者決定に基づく契約追補。設計書原本・既存報告書は変更しない。

## 1. 変更の根拠と適用

所有者は2026-12-03、境界契約として**限定PGID契約を採用する**と決定した。これは `BOUNDARY_DESIGN_20261202.md` §0.3 が区別する `host_supervised_pgid_v1` を実装対象に選択する明示的な範囲変更である。これは `step5_cp4_v1` の全子孫停止を満たしたという意味ではなく、Step 5のreadiness・実走・releaseを成立させない。

`FULLTREE_INVESTIGATION_REPORT_20261203.md` §1–3 は libproc 再帰列挙、launchd job、kqueue、sandbox-exec、単一PGID方式の候補すべてについて、full-tree termination の強制を反証し、段0をBLOCKEDとした。本追補はその結論を取り消さず、保証範囲を限定する。`BOUNDARY_IMPL_REPORT_20261202.md` の見出し「段0の実測」にあるBLOCKED記録も履歴として維持する。

本追補と設計書が異なる場合、以下の箇所だけ本追補で読み替える。他の設計要件は変更しない。

## 2. 限定PGID契約

境界の表記は**「ホスト監督型・限定PGID契約」**とする。supervisor は、自ら新しいセッション／プロセスグループとして起動した作業プロセスについて、そのPGID内に留まるプロセスすべてへSIGKILLを送り、PID不在を確認するまで停止処理を行う。

作業プロセスが `setsid()`、`setpgid()`、double-forkその他の方法で別セッション／PGIDへ離脱した場合、その離脱プロセスの停止は保証しない。これは契約範囲外であり、証拠・metadata・報告書で隠さず、full-tree termination を保証する表現を使わない。

離脱検出はbest effortとする。起動時のプロセスツリーsnapshotと停止後のホストプロセス列挙／sweep（macOS libproc等）を用い、生存PIDを検出して証拠へ「離脱プロセスが残存した」事実を記録する。段0では、離脱子がPGID停止後も生存し得ること、sweepがそのPIDを検出・記録することを停止保証とは分けて実証する。sweepが常に全離脱子を捕捉する保証はしない。

`sandbox-exec` の書込み隔離と環境allowlistは従来どおり不変である。書込み隔離はセッション／PGIDに依存せず、プロセスへ適用され継承される。provider環境へ渡し得る認証名は `OPENAI_API_KEY`、`CODEX_API_KEY`、`CODEX_ACCESS_TOKEN` のみで、fail-closedとする。認証値・認証ファイルには触れない。

## 3. 原設計の読み替え一覧

- **§0.3**: 実装対象契約を `step5_cp4_v1` ではなく `host_supervised_pgid_v1` とする。これは原文の「所有者による明示的な範囲変更・文書同期なしには選択不可」に対する本決定の適用である。PGID外に離脱した子孫の停止は要求しない。full-tree契約に対する不成立の調査結論を維持し、同節の「Step 5 の代替成功に使わない」も維持する。
- **§3.4**: 新規セッション／PGID内の停止とPID不在確認を要求する。離脱子孫については停止を保証せず、起動時snapshotおよび停止後sweepによるbest-effort検出と証拠記録を追加する。supervisor/watchdog、deadline、即時停止、pipe drain、cleanup不明時のfail-closed要件は維持する。
- **§9.1**: CP4全子孫停止の成立性判定を限定PGID契約の段0へ置き換える。段0 PASSは、(1) 親・子・孫が同じPGIDに留まる試験の反復全成功、(2) setsid離脱子が残存し得ることとsweepでの検出・記録、(3) 試験PIDの完全cleanup、のすべてを満たす場合に限る。失敗時は段1へ進まない。

## 4. 段0での停止・記録条件

PGID内試験は試験専用の無限sleep Pythonプロセスのみを使い、親→子→孫を起動する。各試行でPGID宛てSIGKILL後、記録した全PIDについて `kill(pid, 0)` が不在を示すことを確認する。3回以上実施し、全回成功を要求する。

離脱検出試験でも同じ試験専用プロセスだけを使う。停止後も生存する離脱子PIDが検出され記録されたことを確認し、試験側がSIGKILL後にすべての試験PIDの不在を確認する。これらは合成offline実証であり、認証・provider・実行readiness・release readinessの証明ではない。
