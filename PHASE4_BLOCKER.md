# Phase 4 Engine Host Integration Blocker

## Date
2026-12-07

## Blocker
Required Runner/typed result API is absent from runner.py.

## Missing API
From `BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md` §5.4 and §6 Phase 4 acceptance:

1. `run_host(operation: TrustedHostOperation) -> RunResult`
2. `run_host_check(operation: TrustedHostOperation, check: ReplayCheck) -> CheckResult`
3. `run_seed(operation: TrustedHostOperation) -> HostOperationResult`

## Current State
- runner.py: NO `run_host`, `run_host_check`, `run_seed`, `host_result` methods exist
- host_boundary.py: NO `finalize_run` method exists
- Engine has only lesson verification refactoring (no Phase 4 host integration)

## Evidence
- Grep for `run_host\|run_host_check\|run_seed\|host_result` in runner.py returned no matches (exit code 1)
- RunnerAdapter additions were removed by parent

## Constraints
- Explicitly instructed: "Modify only `src/retryloom/replay/engine.py` and directly relevant tests"
- Explicitly instructed: "The Runner/typed result API in the shared context is the interface; do not edit runner.py or host_boundary.py"
- Parent message: "I have removed the invalid RunnerAdapter additions from runner.py/host_boundary.py, including the `HostOperationResult` placeholder types and fail-closed wrapper stubs. Do not import these absent symbols. If your engine-only slice cannot be implemented without them, stop and report the exact dependency; do not add local substitutes."

## Required Action
Implement the missing Runner/typed result API in runner.py before engine.py can be updated for Phase 4 host integration.

## Design Addendum Requirements (§5.4 and §6.3)
1. Pre-dispatch checks: authority's shared one-way latch and internal schedule
2. Post-operation `host_result(exact_operation)` checks
3. Fatal/invalid/missing result handling with latch closure
4. `check_failed` nonfatal vs timeout/infra fatal distinction
5. `authority.finalize_run(parent)` calls
6. Host metadata only (no raw paths, nonce, prompt, or env)
7. Quarantine cleanup suppression

## Conclusion
Cannot proceed with Phase 4 Engine host integration until the required Runner/typed result API is implemented in runner.py.
