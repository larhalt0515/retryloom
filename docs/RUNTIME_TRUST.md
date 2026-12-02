# Managed runtime trust boundary

Status: local verifier implementation, offline fixture validation only.
No production anchor is enrolled by this module or by this change. No actual
authentication, managed deployment, or real-agent E2E is established here.
Existing isolation probe acceptance and its evidence remain unchanged.

## Trust chain and identities

The operator supplies `--guest-runtime-trust-key` and
`--guest-runtime-trust-key-sha256` independently of the descriptor and guest.
The file holds exactly 64 lowercase hexadecimal characters for an Ed25519
**public** key, optionally followed by one LF. The pin hashes the complete file
bytes, including that LF. It is not the SHA-256 of the 32 decoded public bytes
used by the separate isolation-status verifier. These hashes are not interchangeable.
There is no default-key discovery, trust-on-first-use, or automatic enrollment.
The operator must establish provenance of the public key and its pin through
an independently trusted process; hash agreement alone is not authorization.

That public key verifies `descriptor_signature` over the canonical descriptor.
The descriptor pins the runtime controller's `runtime_public_key`, exact
endpoint, image/artifact hashes, model/client, policy, and `runtime_identity`:
`runtime_id`, `session_id`, and `boot_id`. These are bounded public identifiers;
they must be assigned/validated by the trusted supervisor, not copied from
an untrusted worker response. `boot_id` must correspond to the observed guest
boot, while session identity changes for a new managed session. The concrete
trusted provisioning/boot-observation service remains a deployment HOLD.

A root signing authority and runtime response signer have different roles.
The approved deployment decision requires separate keys. Signed descriptor
loading rejects equal decoded root/runtime public keys after root signature
verification. This enforces distinct key identities, not independent storage or
access control. No production public key or pin has been selected or enrolled.
The protected signing operation must be unavailable to worker/tools and must
only attest facts independently observed by the trusted controller. A valid
signature proves signer/key control, not truth of arbitrary guest assertions.

All descriptors and trust public files are owner-only, single-link regular files.
Every ancestor is opened with no-follow directory handles; writable ancestors
are rejected except root-owned sticky temporary ancestors. The immediate parent
is owned by the user and not writable by others. Reads are bounded (descriptor
64 KiB, public file 65 bytes), nonblocking for special-file rejection, and checked
for substitution/change. No private-key decoder, key search, or registry writer
is provided. A 32-byte private seed encoded as hex cannot be distinguished by
shape from a public key; operator provenance is essential, and verification
under a wrongly interpreted key cannot authenticate the intended signer.

## Status and operation binding

Every response signature covers protocol version, the request nonce, operation,
and the full payload. Each payload also contains the exact pinned
`runtime_identity`, `issued_at`, and `expires_at`. Timestamps are integers,
lifetime is positive and at most 300 seconds (the existing isolation-attestation
ceiling), and issue-time skew is at most 5 seconds. At expiry the response is
rejected. Readiness cache expiry also uses a monotonic deadline so wall-clock
rollback cannot prolong a verified window. Host/controller clock synchronization
is a real deployment prerequisite, not evidence supplied by an unsigned worker.

A fresh request nonce is generated per exchange. Reuse on the same transport is
rejected before IPC; 4096 remembered requests bound memory and require a new
explicitly loaded transport thereafter. This is not a global replay database.
The separate `verify_isolation_status()` is stateless: its caller must supply a
fresh outstanding challenge and must consume it once. It never authorizes execution.

All public entry points enforce descriptor verification. `run`/`check` request
a fresh full preflight; stale cached readiness cannot authorize direct data IPC.
Rejected signatures, identities, freshness, authority files, or readiness clear
the prior ready state. Inspection of unsigned metadata never authorizes IPC.
Legacy signed descriptors remain inspectable, but without pinned identity they
cannot become ready. Old response payloads without identity/time also fail closed.
This is an intentional compatibility gate; there is no insecure legacy fallback.

## Authentication state transitions

| Observed inputs | Local gate result | What remains prohibited |
|---|---|---|
| Unsigned descriptor / absent trust / changed authority | reject before IPC | all execution |
| Signed descriptor with missing identity | metadata only; not ready | all execution |
| Valid isolation status or probe PASS | ISOLATION_ONLY; execution_authorized=false | auth/provider |
| Signed current status but unauthenticated, expired, missing approval, or missing isolation fact | reject; clear ready cache | run/check |
| Valid pinned current status plus every existing AUTHENTICATED_READY predicate | preflight can pass | any operation lacking separate human authorization |

The signed descriptor's `auth_state_ready` bit is a local eligibility/approval
constraint, not proof of credentials. Live status must still report exact
`AUTHENTICATED`, `/control/auth`, execution approval, source exclusion, no host
mounts, isolated checks, disabled tool network, descendant containment, and
matching artifact/model/egress facts. No new READY issuer or automatic promotion
is implemented. There is no transition from probe PASS to authenticated READY.

Synthetic fixture signatures exercise verifier branches only. They are neither
registered keys nor authentic status evidence; `safe_metadata().execution_ready`
remains false and no real readiness record is persisted by tests.

## Generation, storage, registration, rotation, revocation

| Operation | Responsible party / boundary | Procedure |
|---|---|---|
| Generate production root/controller keys | human-approved trusted key custodian | separate protected process/storage; no private bytes in logs, chat, repo, evidence, or worker |
| Store signer | controller administrator | owner-restricted storage outside worker/tool mounts; credential handling separately approved |
| Register public key + full-file pin | human/operator through trusted host configuration | verify source and fingerprint independently; never derive trust from the guest or descriptor |
| Issue descriptor/session | authorized trusted controller/signer | bind exact artifacts, endpoint, runtime/session/observed boot; no evidence-free readiness issuance |
| Rotate or revoke | human/operator and controller administrator | stop using affected configuration; replace/reissue only with explicit approval; preserve audit provenance without key material |

This implementation rechecks public trust and descriptor bytes, device/inode identity, and permissions before
and after each request. Removing the referenced public file, changing it, changing
the signed descriptor, or invalid permissions rejects an already loaded transport
on its next boundary. It does not create a CRL, change pins, or cancel an in-flight
provider process atomically. A copied old trust file and old pin remain a trust
input if explicitly supplied again: global/distributed revocation needs a trusted
registry policy and remains HOLD. No implicit old-key grace period is accepted.

Rotation therefore requires a separately approved new public pin, newly signed
descriptor with current identity, fresh client transport/case fingerprint (including public trust-file and signed
descriptor-file digests), and
independent verification. Existing anchors must not be overwritten speculatively.
Changing the key pin does not authorize VM startup, authentication, HTTPS, or
provider execution. Those approvals remain separate.

## Confirmed deployment decision (2026-10-24)

Source: explicit user decision in this conversation (conversation-derived
evidence; source path and source SHA-256 are null). This approves the design only.

- Controller: the user's MacBook Air M4 host; guest: the existing isolated Linux
  VM. Prefer the existing private VSOCK channel, fixed port 45729.
- Key custodian: the user. Descriptor root and runtime response signing keys
  must be separate. No private keys in the repository, Git, logs, evidence, or
  guest. Existing anchors must not be changed without explicit authorization.
- Public key identity, full-file SHA-256 pin, protected signer locations and real
  registration remain unconfirmed. This decision does not approve key creation,
  secret-key use, registration, VM startup, login, networking or provider work.

Implementation boundary: the host client currently expects a same-UID owner-only
AF_UNIX endpoint, while the VM uses private VSOCK. A trusted host service must
bridge the reviewed management operations; agent tools must not access either
management endpoint. The fixed isolation-probe controller is not that service.
`RuntimeLifecycle.start()` remains Linux-only. Enabling Darwin for arbitrary
`RuntimeLaunchPlan.argv` would not establish a verified Mac VM adapter, launcher
identity, or production status/run/check implementation, so that guard remains.

## Operational key procedure (planned, not executed)

1. Review explicit new host-only storage paths and ownership before creating any
   key. Private directories should be owner-only (0700), private files owner-only
   (0600), outside checkout/export/evidence/guest paths, with non-following file
   access. No path is configured by this document. Same-UID/root compromise is
   outside the protection provided by these file modes.
2. After separate approval, the user provisions distinct Ed25519 root/runtime
   keys in protected host storage. The root signer is used only for authorized
   descriptor issuance; do not supply it to the resident response-signing service.
   Never serialize private bytes into a fixture, log, manifest or evidence file.
3. Review public-key provenance independently, then separately approve the exact
   public-file path and whole-file SHA-256 pin. Merely generating a key does not
   enroll trust. Descriptor contents bind the runtime key, approved artifacts,
   exact endpoint, model/client and supervisor-observed runtime/session/boot.
4. Rotation stops acceptance of the affected configuration, provisions a separately
   approved replacement, reissues descriptors, and explicitly replaces the caller
   pin/transport/case identity. No automatic old-key grace or overwriting of an
   existing anchor. Root rotation and runtime-key rotation are separate operations.
5. On compromise, deny new work and invalidate the affected trusted configuration;
   require bounded stop/reap evidence for in-flight work. Public-file invalidation
   alone neither cancels that work nor rejects all copies of an old pin. A durable
   operator-authorized revocation/rollback policy and its service integration remain
   HOLD; no global revocation claim is made.

## Production readiness still required

The host service must independently observe the actual guest boot, deployed minimal
tool rootfs, isolation and containment, the guest-only authentication boundary, and
approved egress. It must bind those observations to the signed descriptor identity
and issue nonce/operation-bound, time-limited status responses. An arbitrary worker
dictionary or a signature over fixture facts cannot supply these observations.
No authenticated status issuer or automatic READY promotion has been implemented.

Next human-controlled boundary: approve concrete signer storage/provisioning and
public trust enrollment only after the host service/observation implementation and
revocation procedure have been reviewed. Do not submit secrets in chat. VM startup,
authentication, HTTPS and provider execution require their own explicit approvals.
