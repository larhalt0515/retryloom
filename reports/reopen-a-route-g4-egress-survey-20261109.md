# egress (ii) 限定静的調査 — 2026-11-09

## 一次判定
**判定不能。** (iii) へ進める材料の一次判定に必要な実物対象が、指定パスに存在しなかった。したがって egress の実効性は指定どおり **UNPROVEN** のまま。対象外パスの探索、実行、VM 起動、署名操作、ビルド、インストール、observer 作成・起動は行っていない。

## 停止理由
次の指定対象を読み取りしようとしたが、いずれも `No such file or directory` だった。

- `acquisition-20261107/build/backend-runner-v4-signed/`
- `src/backend-runner/`
- `reports/reopen-a-route-g4-launch-origin-decision-20261107.md`
- `reports/reopen-a-route-g3p0-g4design-20261105.md`

指定作業ディレクトリの `src/` には `retryloom/` のみがあり、指定された runner・reports は確認できなかった。対象範囲外の探索は停止した。

## SDK 静的証拠（読み取り済み）

### App Sandbox / sandbox
`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/sandbox.h`

- 7–10行: `sandbox.h` は deprecated。App Sandbox Design Guide を使うよう記載。
- 23–26行: `sandbox_init` は現在プロセスを sandbox に置く API。既に sandbox 内なら新 profile は無視される。
- 60–68行: `kSBXProfileNoInternet` / `kSBXProfileNoNetwork` は TCP/IP または全 socket networking を禁止する名前付き profile と記載。
- 61–68行: 当該 profile API は macOS 10.8 までの deprecated 表示で、現行 App Sandbox entitlement の実物証拠ではない。

このヘッダだけでは、App Sandbox の network deny が exec、helper、XPC、DNS、loopback、代理 IPC にどう及ぶかは決着しない。

### EndpointSecurity observer 候補
`.../usr/include/EndpointSecurity/ESClient.h`

- 628–640行: `es_new_client` は ES subsystem に接続する。呼び出し側には `com.apple.developer.endpoint-security.client` entitlement が必要で、Full Disk Access の TCC 承認も必要と記載。
- 653–656行: TCC 承認状態の確認は `es_new_client` の `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED` 処理で行うと記載。
- 79–131行: auth event には allow/deny 応答 API がある。
- 134–170行: audit token による process mute API がある。ただし mute は observer の egress deny 自体を意味しない。

`.../usr/include/EndpointSecurity/ESMessage.h`

- 144–185行: process identity、audit token、team ID、executable、parent audit token、コード署名状態の説明。
- 300–363行: exec event と target process 情報の説明。
- 183–202行: exec event のコード署名フィールドは exec 完了後・対象コード開始前の kernel 状態であり、全ページ検証完了を意味しない。
- 2702–2714行: auth/notify event と auth response deadline の説明。deadline 前に応答しない client は kill されると記載。

公開ヘッダの静的証拠から、独立 observer に必要な entitlement と TCC/FDA 要件は確認できる。しかし observer 喪失時の fail-closed、deny の継承閉包、DNS/loopback/代理 IPC の実効遮断は証明できない。

### Virtualization.framework
指定された SDK `usr/include/` 直下には Virtualization 名の公開ヘッダは見つからなかった。Framework 内ヘッダや同梱ドキュメントへ範囲を広げる探索は行っていない。

## (iii) に残る未証明点

1. 指定済み署名 runner v4 の実 entitlements（`com.apple.security.app-sandbox`、Virtualization entitlement、network 系 entitlement）。
2. runner v4/v3 ソースにおける process/exec/helper/XPC 起動経路。
3. App Sandbox と Virtualization.framework の当該構成での VM 起動可否。
4. sandbox network deny の継承閉包、DNS、loopback、代理 IPC の挙動。
5. observer の署名・entitlement・TCC/FDA 承認の実物適合性。
6. observer 喪失時に runner が fail-closed になること。
7. 上記を実行せずに証明できないため、egress 実効性。

## 読み取り対象の件数・一覧

**件数: 4ファイル（SDKヘッダ）。**

- `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/sandbox.h`
- `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/EndpointSecurity/EndpointSecurity.h`
- `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/EndpointSecurity/ESClient.h`
- `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/EndpointSecurity/ESMessage.h`

対象不存在を確認した指定パスは別掲の停止理由に記載した。成果物のサイズと SHA-256 は、最終編集後に読み取り専用コマンドで記録する。

### 成果物ハッシュ（フッター直前の本文）

- 本文サイズ（このフッター2行を除く）: 4977 bytes
- 本文 SHA-256（このフッター2行を除く）: `1bef502ebb04323e0b0e69ace9a50ffa99c27aff02bb309d357f6c54d215304b`
