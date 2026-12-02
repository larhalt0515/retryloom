# Offline Linux guest execution boundary

The package defines a policy, private IPC transport, guest workspace primitives,
and hardened tool routing. It does not provision/start a VM, authenticate, or
authorize provider execution. Offline mocks and real-guest check executions are
not authenticated Codex E2E evidence.

## Required runtime separation

- Run the reviewed Retryloom wheel in a clean host controller runtime and its
  guest worker inside the dedicated Linux VM. The source checkout is not mounted.
- Do not mount host HOME, credentials, the source checkout, evidence storage,
  management sockets, or shared folders into the agent environment.
- Export only an audited disposable repository, through bounded UTF-8 task
  files and a reviewed base-only SHA-1 Git bundle. Reject credential filenames,
  known secret patterns, symlinks, special files and hardlinks before export.
  The guest verifies the pack and exact commit; no Git hooks/config/remotes cross.
  This minimal transport does not support binary task files or arbitrary history.
- Keep guest-created ChatGPT authentication at `/control/auth`, separate from
  `/work/repository`, and controller evidence at `/control/evidence`.
- Guest login and authentication refresh require separate human authorization.
  No private credential format is parsed and no host credential is copied.
- Agent tools read only a reviewed minimal runtime rootfs and their disposable
  repository, HOME and temporary files. Tools cannot read authentication/evidence.
  Namespace destruction must terminate all descendants, including detached sessions.
  Required checks also execute in that guest boundary, never on the host after a
  guest check failure. Per-run HOME/XDG/tmp state must be reset by the managed
  runtime; authentication remains a separate controller-only boundary.
- Agent tools have no network. Controller HTTPS egress uses an explicit hostname
  allowlist, default deny, controlled DNS, and redirect revalidation. The complete
  endpoint set required by the pinned Codex version remains unvalidated.

`LinuxGuestBoundary.tool_sandbox_argv()` produces a guest-side bubblewrap tool
plan with separate PID/mount/network namespaces. It never executes the plan.
`guest_tools` validates the pinned Codex/system-bubblewrap route, substitutes a
reviewed minimal rootfs, drops capabilities, disables nested user namespaces,
and denies tool IP/packet/VSOCK sockets and inherited controller descriptors.
The managed runtime must enforce this route. `ManagedGuestTransport` uses a
private owner-only Unix endpoint and validates runtime attestations before each
run/check. Missing authentication, approval, isolated checks, a valid runtime,
or a verified descriptor fails closed. The local lifecycle contract validates
zero network devices, zero directory sharing devices, one fixed VSOCK device,
immutable artifact hashes, bounded process cleanup, and Linux-only startup; it
does not provision a VM or claim OS-level isolation. An attestation alone does
not prove authenticated E2E.

## Guest-native CLI preflight

`retryloom replay --guest-runtime PATH --guest-runtime-trust-key TRUST_KEY
--guest-runtime-trust-key-sha256 TRUST_KEY_FILE_SHA256 --case CASE` loads an
owner-only JSON descriptor and verifies its detached Ed25519 signature with the
owner-only trust key, whose complete file SHA-256 is pinned by the caller,
before execution. The
descriptor contains only image/artifact hashes, Codex/model identity, a
descriptor-pinned Ed25519 controller public key, the source and evidence
directory paths, the fixed controller egress allowlist, the private Unix
endpoint, the local approval bit, and `descriptor_signature`. Execution also
requires a descriptor-signed `runtime_identity` (runtime/session/boot). Legacy
signed descriptors without that binding remain metadata-only. It does not
contain credentials. The case JSON must pin the matching `agent_version`,
`model`, and `guest_runtime_fingerprint`; reusing a case ID with a different
descriptor is rejected. A descriptor without detached trust verification can
be inspected as metadata but cannot authorize execution.

Before the normal ReplayCase/lesson preflight returns, Retryloom queries the
endpoint's read-only `status` operation. The status and every subsequent
`run`/`check` response must carry a valid nonce- and operation-bound Ed25519
signature. Every signed response also binds the pinned runtime/session/boot
identity and a bounded issue/expiry window. Public preflight requires descriptor
verification, and changed/revoked public input files invalidate a loaded transport.
See [RUNTIME_TRUST](RUNTIME_TRUST.md) for exact formats, lifecycle responsibilities,
compatibility limits, and remaining deployment requirements.
Status must report the exact `AUTHENTICATED_READY` state,
`AUTHENTICATED` guest auth state, `/control/auth` boundary, explicit execution
approval, source exclusion, isolated checks, disabled tool networking,
descendant containment, and matching image/artifact/identity attestations.

The same transport is passed to every CONTROL/REFLEX run and required check.
Each job exports a self-contained shallow Git bundle containing only the exact
base commit and its tree; no reachable historical commits are sent. The runner
never falls back to host Codex or host checks. Missing or changed guest
readiness fails closed. The descriptor, signature, and attestation are
readiness gates, not authenticated E2E evidence; the external runtime, normal
guest login, provider request, and human live-approval procedure remain
separate.

## Offline validation

`run_offline_probe()` executes only built-in local Python fake scenarios with a
filtered environment. It checks ordinary process-group timeout/termination and
owned-directory cleanup, retaining redacted diagnostics outside cleaned state.
That helper alone does not test namespace enforcement or escaped `setsid()`
descendants. Separate operator-retained real Linux offline verification exercised
the pinned Codex sandbox path, restored Git commit, private job handoff, fresh
state, denied sockets/paths, detached descendants and cleanup. It used synthetic
checks, with no authentication or provider request. Revalidate against the exact
deployed artifact/runtime; these results do not certify a future live run.

Output protection handles known secret fields, bearer/basic headers, common key
prefixes, JWTs, private-key blocks, credential URLs, device/user/authorization
codes and partial secret JSON fields. Guest and controller protect result output
before retention; known-secret task files are withheld as failures.
Ordinary output and unknown numeric metrics remain unchanged. This is conservative
pattern protection, not a guarantee that arbitrary unlabelled secrets are detected.
No real credentials are used in tests. Existing historical evidence is unchanged.

## Disposable Test B

`prepare_test_b()` creates a fresh owned repository outside the checkout, with a
reproducible initial commit, a tiny broken `add_one` function and two deterministic
checks. Its separate evidence directory contains a synthetic Session, detected
Failure, audited/frozen candidate Lesson, case and provenance manifest. This tests
execution plumbing, not improvement. No live run or promotion occurs during setup.

Review sanitized diagnostic evidence before calling the fixture's guarded cleanup;
fixture cleanup intentionally removes its own repository and synthetic database.
Probe evidence lives outside the cleaned probe directory and is retained.

## Before any live execution

A separately approved runtime must demonstrate source exclusion, tool read/write
restrictions, authentication exclusion, egress enforcement and descendant cleanup
on Linux. Pin artifact/image hashes, CLI/model identity, fixture commit, Lesson and
check hashes, timeout and call budget. Review provider-visible inputs and obtain
explicit authentication and live-execution approval. `guest_tunnel` starts no
service automatically: default egress is denied, and an approved connector must
enforce exact CONNECT host/TLS SNI, public addresses, connection/byte/time limits.
Actual authentication, approved live egress and authenticated E2E remain
unvalidated. Current live readiness is NO-GO.

## Accepted offline probe evidence (2026-10-24)

The [fixed disposable Linux isolation probe](evidence/linux-isolation-20261024/README.md)
now has accepted real measurements for the required isolation checks, private
VSOCK, supervised outer-shell exit, durable POWER_EXEC receipt, normal VM stop,
cleanup and unchanged canonical input hashes. The original reviewed probe
predicate passed; no acceptance condition was relaxed. Poweroff return remains
unobserved, and exec evidence is distinct from the host stop observation.

This acceptance applies only to that pinned probe. Its fixed controller and
guest-root probe are not the deployed authenticated managed service or the
minimal production tool rootfs. Registered trust, controller/session identity,
authenticated status integration, guest-native login and approved live egress
remain [separate HOLDs](../tasks/hold-authenticated-runtime.md). ISOLATION_ONLY
evidence cannot authorize agent execution or change any real-agent release gate.
