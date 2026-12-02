# Controller placement and offline hardening - 2026-10-24

Design approved; production keys, deployment, auth and E2E remain unverified.
[Results](offline-results.json): 166 PASS / 2 deselected, plus 18 Linux runtime PASS.
Signal tests used FakeProcess and mocked signals. No VM or actual signal was used.
The same-key defect and three cleanup cases were reproduced before fixes.
Independent review approved supplied code only; it did not execute tests.
Existing Linux isolation and prior trust evidence remain unchanged.

Placement source: conversation-derived evidence, source_date 2026-10-24,
source_status explicit human design approval, path null, sha256 null.
See ../../RUNTIME_TRUST.md and ../../../tasks/hold-authenticated-runtime.md.
