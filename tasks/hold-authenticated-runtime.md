# Authenticated managed runtime — HOLD (2026-10-24)

Linux isolation **probe**は[正式受入PASS](../docs/evidence/linux-isolation-20261024/README.md)。
認証runtimeへの昇格ではありません。基準は[LINUX_GUEST_RUNTIME](../docs/LINUX_GUEST_RUNTIME.md)
と[RELEASE_GATE](../docs/RELEASE_GATE.md)。安全条件・閾値は変更していません。

## 依存関係と現在の証拠

| ID / 重大度 | 状態・根拠 | 再開条件 / 人間境界 |
|---|---|---|
| R1 / BLOCKER: 信頼と配備 | `runtime.py` にowner-only descriptor、Ed25519、公開鍵ファイルSHA pinの検証は実装済み。実際に登録済みの信頼anchor・署名descriptor・常駐controllerの稼働証拠は今回取得していない。秘密鍵/credentialsを探索していない | 信頼するcontroller、公開鍵と固定SHA、runtime配備manifestを確定。実鍵へのアクセス/署名・新規VMは別途承認 |
| R2 / BLOCKER: production境界への統合 | `guest_worker` / `guest_tools` / `guest_tunnel` は部品。probeのSwift controllerは固定probe/receipt専用で、managed `status/run/check` serviceではない。probeは `--ro-bind / /`、production計画は `/opt/agent-runtime` の最小rootfs。source・auth・evidence・tool経路を組み合わせた実証はまだない | R1と独立した配備/entrypointの確定が必要。固定実行資産を用意し、最初はauthなしの統合測定を別途1回承認。probeをHTTPS proxyへ無断転用しない |
| R3 / BLOCKER: readiness attestation | `runtime_attestation.py` はruntime/session/boot・nonce/operation・時刻・hashに束縛された **ISOLATION_ONLY専用**。`guest_transport.py` の別プロトコルはdescriptor署名とnonce/operation responseを検証するが、auth readiness payloadにruntime/session/boot/有効期限の統合は未実装。両者を同一のREADY証明と扱えない | R1/R2のcontroller identityとsession生成責任を確定し、実測を根拠にしたstatus発行とclient bindingを統合。自己申告や新規鍵だけでREADYを作らない |
| R4 / BLOCKER: auth/egress | guest-native auth未確認。`guest_egress` は `auth.openai.com` / `chatgpt.com` の限定policy、`guest_tunnel` は外部管理connectorを要求。実clientの必要endpoint全体、予算、model、認証成功、toolからのauth不可視性は未検証 | R1–R3の成立後に、guest認証・443 allowlist・期限・cleanupを限定した人間承認。既存host認証の流用は禁止 |
| R5 / RELEASE BLOCKER: real case/比較 | 実failure→correction→success→Lessonと同条件CONTROL/REFLEXが未検証。隔離PASSでrelease gate 1–4/9は変わらない。9つのcontrolled gateも将来のreal caseで再評価 | R4、固定case/base/model/CLI/Lesson/checks、実行数/コスト上限を確定しprovider実行を別途承認。commit/push/releaseも別承認 |

## 今回完了した独立作業

- exact probeのstrict JSON、原本SHA、manifest、receipt nonce/sequence、既存acceptance
  predicateを照合。保存済み証拠だけで受入PASSを確定し、旧HOLDの履歴を保全。
- `tests/test_isolation_readiness_boundary.py`: 16 passed。正しい署名でも別runtime/
  session/boot/nonce/operation/image/artifact/model/versionと時刻範囲外は拒否。
  probe/ISOLATION_ONLY/未認証のstatusはREADYにできず、未署名descriptorはIPC前に拒否。
- 新しい実装不具合はこの検証では確認されず、productionコードの推測修正はしていない。
  関連attestation回帰を含む22件が0.11秒でPASS。既存255件全体・過去のVM/protocol
  回帰は再実行していない。

## 安全な再開範囲

R3の統合は単なるfield追加ではなく、誰がboot/session identityを発行し、どのtrusted
controllerに結び付けるかに依存します。未確定のidentityや鍵でfake READYを実装しません。
既存の検証器と拒否テストを保持し、配備責任/信頼入力が確定したらmockによる統合を先行します。
実証なしにHOLDを解除しません。必要な安全入力は公開鍵の識別情報と配備manifestであり、
秘密鍵・token・cookieをチャットへ提出する必要はありません。

次の人間操作: 信頼するcontroller公開鍵ファイルと固定SHA-256、または新規trust anchorの
明示登録方針を指定する。新規VM・認証・外部通信・providerはその指定だけでは許可されません。
推奨担当: 読み取り専用advisor（Astra）、Effort: high。既知の隔離診断の繰り返しは不要。

## Offline trust-boundary closure (2026-10-24)

The historical rows above remain as the original observation. R3's client-side
identity/freshness integration is now implemented and tested locally; it is no
longer an unimplemented verifier field set. This is not deployed status issuance
or authentic READY evidence. Current boundaries/responsibilities are documented
in [RUNTIME_TRUST](../docs/RUNTIME_TRUST.md).

- Confirmed/fixed: unsigned public preflight could cache authority; authority
  file reading accepted an ancestor symlink. Both were reproduced offline first.
- Added: descriptor-pinned runtime/session/boot, signed response expiry, nonce
  reuse rejection, authority-file revalidation, rejected-preflight cache clearing.
- R1 remains HOLD: actual controller/custodian and approved public trust pin are
  missing from the authorized inputs. Existing real key locations were not searched.
- R2/R3 deployment remain HOLD: a trusted controller must bind real boot/session,
  protect its signer, independently observe readiness, and serve the new fields.
  No fake readiness issuer or production key was created.
- Rotation/global revocation is a separate operator policy. Local public-file
  invalidation is implemented; it is not instantaneous cancellation or a global CRL.
- R4/R5 unchanged: guest auth/egress, provider/E2E/benchmark need separate approval.

Resume: identify the trusted controller and key custodian; review the public-only
registration target and fixed fingerprint. No secrets should be submitted in chat.
VM/auth/provider/network authorization is not implied by registration.

Validation: [offline trust results](../docs/evidence/runtime-trust-20261024/offline-results.json): 150 focused PASS; 48 AF_UNIX/CLI PASS; final affected CLI case 1 PASS (overlapping counts). Independent read-only advisor: APPROVE for offline verifier scope only.

## Approved Mac placement and offline hardening (2026-10-24)

Historical rows above are retained. The user has now selected MacBook Air M4 host
Controller, existing isolated Linux guest, private VSOCK preferred, user key
custody, and separate descriptor-root/runtime-response keys. Design approval only;
production public keys/pins, storage paths and registration are still unknown.
The current contract is [RUNTIME_TRUST](../docs/RUNTIME_TRUST.md).

Completed offline work:
- A valid root-signed descriptor could reuse the root as its runtime signer. A
  negative fixture reproduced this; signed loading now rejects equal decoded keys.
- Lifecycle group signaling could target the caller's/non-owned PGID. Mocked tests
  reproduced both; cleanup now rejects an unexpected group without signaling it.
- A timed-out wait discarded the process handle and reported process_alive=false.
  The handle is now retained after failed wait; cleanup failure remains visible.
- Fixtures cover distinct/equal keys with/without LF, explicit root-pin rotation,
  runtime-signature rotation and cleanup failure. No real keys or processes used.

Remaining dependencies (not completion claims):

| HOLD | Missing implementation/evidence | Dependency / resume condition |
|---|---|---|
| R1 | Actual public keys/pins, protected signer locations and enrollment | Placement/custodian decision resolved; storage/provisioning and registration still need separate approval. No existing anchor replaced |
| R2 | Mac production lifecycle adapter, owner-bound VM lifecycle, AF_UNIX-to-VSOCK status/run/check service, minimal rootfs integration | Keep Linux-only guard. Review exact deployed launcher, configuration binding and lifecycle ownership before actual VM startup; the probe is not the service |
| R3 | Trusted observation source and authentic status issuer | R2; observed boot/session plus actual isolation/auth/egress. No worker self-report or default-true payload may establish READY |
| R6 | Durable revocation/rollback handling and in-flight cancellation | Operator-approved policy plus service integration; local public-file invalidation and offline rotation tests do not supply global revocation |
| R4/R5 | Guest auth/egress and real E2E/CONTROL-REFLEX | R1–R3 plus separate VM/auth/network/provider approval; unchanged |

The process-group fix does not claim containment of detached descendants or solve
all PID-reuse races. Normal VM shutdown, descendant containment, signal failure and
reap must still be measured for the actual production adapter. No VM guard was
relaxed and no production authenticated signer was added.

Focused regressions: 166 passed, 2 deselected (unchanged actual descendant-cleanup
tests excluded); 7.80 seconds. This is offline fixture evidence, not new Linux or
authenticated runtime evidence. All readiness/release gates remain unchanged.

## Controller lifecycle connectivity investigation (2026-10-24)

### Confirmed implemented

- `RuntimeLaunchPlan` / `LinuxVMConfig` validate the fixed device policy, disposable
  artifact identity, ownership, hashes, environment, timeout, and empty host mounts.
- The Linux lifecycle path is bounded and fail-closed. It launches only a caller-supplied
  external launcher on Linux; it does not provision a VM, configure networking, or authenticate.
- `ManagedGuestTransport` handles signed `status` / `run` / `check` requests over an
  owner-only AF_UNIX endpoint and requires `AUTHENTICATED_READY` before execution.
- Isolation attestation and the guest tunnel remain policy/verifier components. Isolation-only
  evidence cannot authorize real-agent execution.

### Confirmed unconnected

- No production Mac Virtualization.framework launcher or Controller service exists in the
  repository. The disposable VSOCK probe is test infrastructure, not a production service.
- No production private-VSOCK-to-AF_UNIX bridge implements the protocol expected by
  `ManagedGuestTransport`.
- No trusted boot/session observer or production issuer can independently establish
  `AUTHENTICATED_READY`.
- `CodexRunner` consumes an injected transport; the CLI loads a descriptor and transport but
  does not discover or start a Controller lifecycle.

### HOLD and resume condition

This is a lifecycle integration HOLD, separate from the passing isolation and signature
verification tests. Implementing the Mac Controller adapter, private VSOCK bridge, trusted
observation source, and deployment manifest requires a concrete service protocol and an
approved public trust-key pin. A separately authorized real VM measurement is required before
readiness can be established.

No production code was changed by this investigation. Resume when the service protocol, signed
observation source, approved public key path/hash, and deployment manifest are available. Until
then, retain `AUTHENTICATED_READY` as `NOT_VERIFIED` and do not promote `ISOLATION_ONLY` evidence.

## Offline controller lifecycle adapter (2026-10-24)

The safe local portion is now implemented in
`src/retryloom/replay/controller_lifecycle.py` and covered by
`tests/test_controller_lifecycle.py`:

- fixed zero-network/zero-directory-sharing/one-private-VSOCK policy with port 45729;
- injected observer boundary for runtime/session/boot identity and bounded artifact facts;
- injected private-channel adapter with status-only forwarding;
- signed `ISOLATION_ONLY` issuance from observed facts, with no authenticated-ready path;
- fail-closed startup, status-channel failure, stop/cleanup failure, reconnect, and
  `run`/`check` authentication rejection.

The adapter deliberately does not open AF_UNIX/VSOCK sockets, start a VM, load keys,
authenticate, or issue production readiness. The Mac service, real private-VSOCK bridge,
trusted observation source, public-key registration, and authenticated E2E remain the same
deployment HOLDs above.

Validation: new lifecycle tests 7 passed; combined lifecycle/managed/Linux transport,
attestation and tunnel tests 79 passed outside the sandbox. No canonical artifact,
credential, Git state or existing evidence was changed by this implementation.
