# Retryloom decisions

## 2026-12-01 - Host authentication via allowlisted environment variables for `replay --execute`

CONFIRMED DECISION (owner selection, supersedes the earlier canonical position
that `--guest-runtime` is the only supported live boundary):

- Option 1 from `USABILITY_DIAGNOSIS_20261201.md` §7 Step 3 is selected: the
  host authentication path. `replay --execute --host-auth` passes only
  allowlisted authentication variable NAMES (`OPENAI_API_KEY`,
  `CODEX_API_KEY`, `CODEX_ACCESS_TOKEN`) from the host environment into the
  isolated child `codex exec` process.
- Reason: make `replay --execute` usable in the owner's own environment on the
  owner's own machine. The guest-runtime route remains implemented but requires
  VM/key/login manual work that blocks all use; host authentication restores
  function while keeping every other isolation property.
- Credential VALUES are never read, copied, logged, or persisted by Retryloom.
  The child inherits each value opaquely at spawn from the caller's
  environment. Retained evidence records only which allowlisted names were
  selected, never their contents.
- This is a deliberate reversal of the previous canonical position ("rather
  than using host authentication") and of the isolation design note
  "no host configuration or credentials are copied". Without `--host-auth`,
  the previous fail-closed behavior is unchanged: no auth variable crosses.
- Gate 14 (Privacy Safe) impact: gate evidence must be re-assessed for any
  live replay run using `--host-auth`. The gate's failure mode (credentials or
  unrelated private data exposed or retained) is mitigated by the allowlist
  (names fixed in code), redaction (`redaction.py` patterns cover
  `*_API_KEY`/`*_ACCESS_TOKEN` values in retained outputs), and the
  no-persistence rule above. Gate 14 remains PASS only for synthetic fixture
  evidence until a live case is reassessed.
- The managed Linux guest route (`--guest-runtime`) is unchanged and rejects
  `--host-auth` (the guest uses its own authentication boundary).

Provenance: source_type conversation-derived evidence; source_date 2026-12-01;
source_status explicit human decision (option 1 selected);
evidence `USABILITY_DIAGNOSIS_20261201.md` §4.1 and §7 Step 3;
path null; sha256 null. No credential value or transcript was copied.
