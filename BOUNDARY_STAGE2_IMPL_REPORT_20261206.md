# Retryloom Stage 2 Implementation Report

**Status: PARTIAL / BLOCKED.** The production gate remains closed. No real deployment was adopted, so `ready=false`. Stage 1 acceptance and release remain **BLOCKED**.

## Scope and safety

- Implemented fail-closed artifact checks, synthetic supervisor safety, and removal of the host direct-execution path.
- No pin, trust manifest, or approval was created or adopted. No provider dispatch, live replay, credential lookup, billing, push, or real runtime qualification was performed.
- Launch and verification tests used synthetic artifacts, fixtures, or local synthetic process trees. No provider was started.

## Phase results

### Phase 0 — adoption record

Recorded the owner-approved D-2 design choice, OJ-2=A, D-1 fail-closed policy, closed production gate, and blocked Stage 1/release status. Existing design documents were not rewritten.

### Phase 1 — closed schemas and verifier

- Added strict bounded artifact decoding, closed schema validators, no-follow/hash-verified reads, deployment locator verification, weak-identity issuance checks, and policy binding.
- Issued deployments are synthetic-only (`synthetic=true`, `production_ready=false`). The old `verify_deployment` path was removed.
- Focused tests: **185 passed** before cleanup; after cleanup, combined Phase 1/2 tests passed: **203 passed in 0.61s**.
- Tests do not demonstrate a complete end-to-end successful `VerifiedDeployment` issuance from a fully populated fixture.

### Phase 2 — host boundary and supervisor

- Removed caller-selected supervisor argv, child argv, and probe controls. Require an exact verifier-issued deployment; fail closed before spawn when absent or unapproved.
- Added bounded synthetic process supervision, timeout/output handling, first-fatal-reason latching, and quarantine disposition.
- Focused Phase 2 tests: **18 passed**. Combined Phase 1/2 verification: **203 passed in 0.61s**.
- The canonical fixed bootstrap, `/2` IPC handshake, production lease issuance, full request/policy binding and receipt persistence, same-profile probe suite, and provider argv/env/cwd construction remain blocked; details are below.

### Phase 3 — Runner/CLI safe cutover

- Removed the host provider `execute_process` fallback. Host-auth attempts reject before auth-environment lookup. Isolated checks cannot fall back to local host execution. Guest dispatch and the existing `requires_isolated_checks` route remain.
- Updated CLI help to state that host-auth execution is blocked.
- No host seed/run/check path was added because the Phase 2 transport cannot launch safely under the accepted constraints.
- Focused tests: **37 passed in 19.11s**. Restored temporary-parent regression assertions after review identified their accidental removal; that test passed (**1 passed in 0.89s**). Updated stale no-spawn test patches to permit Git inspection while still rejecting a non-Git local child; those cases passed (**4 passed in 1.53s**).

### Phase 4 — stop/output/deadline/fatal latch

**Blocked; no Phase 4 code commit.** The Engine has no real typed host-outcome producer or Runner accessor to consume. Phase 3 adds no always-empty shim, and Phase 2 emits no runtime `HostExecutionOutcome` while deployment readiness is false. Engine-level fatal-stop and quarantine cleanup integration therefore cannot be implemented without inventing an API or falsely claiming a reachable host execution path.

### Phase 5 — offline qualification

- Full suite: `./.venv/bin/python -m pytest` → **1153 passed in 140.51s**.
- The suite includes four Darwin limited-PGID tests using synthetic local process trees. It did not perform provider execution or a real host-sandbox qualification.
- The final run followed the Phase 3 test corrections. An earlier run found four stale tests monkeypatching the removed `runner.execute_process` symbol; those assertions now target the actual subprocess boundary.

## Commit list

| Commit | Scope |
|---|---|
| `7e3b27089ec74a2d302488be0fc93fbcb24676c1` | Phase 0 adoption record |
| `9563d7ac0983694c7b9899370097fce8a1e4f190` | Phase 1 artifact verifier and tests |
| `3f4f2b0e576c456d3fca5c4f5a501ccdb5972440` | Phase 2 fail-closed host boundary and synthetic process tests |
| `37fac7a132309465ac8842ac98b410a14018e89c` | Phase 3 host direct-execution cutover |
| `b4b897e6e452deb0afe14c43045982913c5d672f` | Remove unused verifier helpers |
| `154d6af426c22db9308444a0dc4dfe67d4c3ccf2` | Update no-spawn test guards for host cutover |

## Design differences and remaining blockers

1. The canonical Phase 2 design requires protocol `/2` and Request/ProbeReceipt schema v2. The existing host protocol remains `/1`; downgrading or building a parallel guessed protocol would violate the canonical no-downgrade rule.
2. The verifier has no pinned fixed supervisor argv (`fixed_supervisor_argv=()`); source/wheel provenance is not sufficient to choose a launch vector. No argv was guessed and no pin was created.
3. There is no trusted operation-context API for the C-owned case/condition/run/parent binding. Deriving those fields from caller input would invent authority-bearing context.
4. Production verification still lacks exact source-commit/wheel provenance, ACL checks, shared-cache loader identity/closure, firmlink mapping, native runtime/supervisor evidence, and complete qualification semantics. The verifier remains fail-closed for these requirements.
5. Real qualification and pin/trust-manifest/approval adoption remain out of scope. OJ-2's live-tool gate remains closed. Canonical archive synchronization remains pending until a complete, accepted implementation exists.

No production readiness or release claim follows from these offline tests. Stage 1 acceptance and release remain **BLOCKED**.
