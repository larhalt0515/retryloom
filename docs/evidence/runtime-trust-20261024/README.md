# Offline runtime trust closure — 2026-10-24

[Results and source hashes](offline-results.json) record local verifier validation.
Independent read-only review approved only the supplied offline verifier changes.
Two defects were reproduced before repair: unsigned public preflight could retain
authority, and the public metadata reader accepted an ancestor symlink.

New request gates bind controller runtime/session/boot, signed issue/expiry and
nonce/operation. Public authority bytes, file identity and permissions are
rechecked; invalid state clears readiness. Key/signature formats, stale identity,
replay, expiry, file replacement and readiness promotion paths were rejected.

150 focused tests passed. Two unchanged descendant cleanup tests were deliberately
not repeated. The 48 AF_UNIX/CLI fixture cases passed following explicit sandbox
approval; the single CLI case affected by the final fingerprint change was then
rerun and passed. Counts overlap; they are not summed as unique tests.

No production key, anchor registration, VM, auth, provider or external network was
used. Existing Linux isolation evidence was preserved. Authentication readiness,
real managed deployment, E2E and release remain HOLD. See
[trust responsibilities](../../RUNTIME_TRUST.md) and
[runtime HOLD](../../../tasks/hold-authenticated-runtime.md).
