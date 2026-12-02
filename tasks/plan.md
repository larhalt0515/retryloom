# Managed Linux runtime implementation

## Scope

Implement the smallest local runtime slice required before a real Linux
isolation probe. The slice must build a fail-closed VM launch plan, provide a
Linux-only bubblewrap executor with bounded process cleanup, and preserve the
existing signed descriptor/readiness gate.

## Ordered work

1. Add tests for launcher policy, immutable inputs, Linux-only execution, and
   bounded descendant cleanup.
2. Implement the disposable-root/CoW launch plan and Linux executor.
3. Add tests for isolation-only attestation and readiness rejection.
4. Run targeted regressions, then inspect the diff and worktree preservation.

## Explicit non-goals

No VM startup, authentication, network access, provider execution, credential
access, canonical artifact mutation, or Git mutation is part of this slice.
