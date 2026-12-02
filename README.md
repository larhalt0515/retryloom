# Retryloom

Derive lessons from agent failures. Test them through replay.

**Measured synthetic benchmark: 0/3 → 0/3 (CONTROL → REFLEX).
VALID NEUTRAL RESULT. Improvement in a real coding agent has not been demonstrated.**

| Retained evidence | Result |
|---|---|
| CONTROL / REFLEX successes | 0/3 / 0/3 |
| Baseline / comparison integrity | Passed for the controlled fixture |
| Evaluation / current Lesson status | `rejected` / `candidate` |
| Token / tool-call metrics | Unknown (`N/A`), not zero |
| Authenticated live Codex / Claude | `INFRASTRUCTURE BLOCKED` |

See the [benchmark evidence](benchmarks/README.md). This development snapshot is
**not release-ready**: the [fixed 14-item Release Gate](docs/RELEASE_GATE.md)
has external validation requirements. The tagline describes the workflow, not a proven improvement guarantee.

Retryloom is an experimental local framework for deriving, replaying, evaluating,
and applying Lessons from agent failure evidence. The CLI connects the existing
components; real-provider end-to-end behavior and improvement remain unvalidated.

## Evidence Categories

| Category | What it establishes | Current status |
|---|---|---|
| Synthetic fixture | Offline behavior of the pipeline | Phase 11 exercised; no real-agent learning claim |
| Real saved session parsing | Read-only normalization of previously recorded agent logs | Exercised in earlier Codex/Claude/omp adapter work; does not prove authenticated execution or improvement |
| Authenticated live execution | A fresh provider-backed agent run in a verified execution environment | Infrastructure blocked for both providers; no successful authenticated smoke is claimed |

The Phase 11 transcript is synthetic even though its local subprocess exit codes
and check outputs were observed. Its correction was author-supplied, not made by
a live coding agent. These evidence categories are not interchangeable.

## Installation

Requirements: Python 3.12+, Git, and `uv`; macOS and Linux are supported.
From a terminal, clone the repository and install the project and its development
extra (which includes pytest):

```sh
git clone https://github.com/larhalt0515/retryloom.git
cd retryloom
uv sync --extra dev
uv run retryloom --help
```

Run Retryloom commands with `uv run retryloom`. Initialize it from the Git
repository whose sessions you want to analyze:

```sh
uv run retryloom init --repository /path/to/project
```

## Getting started

### Scan agents and source locations

Select exactly one adapter with `--agent` (the default is `codex`). `--source-root`
overrides the adapter's default source path; it does not change `--repository`,
which must name the Git repository to import sessions from.

| `--agent` | Default source | Stored format |
|---|---|---|
| `codex` | `~/.codex/sessions/` | JSONL and JSON session records |
| `claude` | `~/.claude/projects/` | JSONL and JSON transcripts |
| `omp` | `~/.omp/agent/sessions/` | JSONL transcripts; only main transcripts are discovered |
| `hermes` | `~/.hermes/state.db` | SQLite database |
| `opencode` | `~/.local/share/opencode/opencode.db` | SQLite database |

Run a scan for each agent whose records you want to import:

```sh
uv run retryloom scan --agent codex --repository /path/to/project
uv run retryloom scan --agent claude --repository /path/to/project
uv run retryloom scan --agent omp --repository /path/to/project
uv run retryloom scan --agent hermes --repository /path/to/project
uv run retryloom scan --agent opencode --repository /path/to/project
```

Use `--source-root /path/to/source` when an agent's data lives elsewhere. For
example, Hermes and OpenCode accept a database file path. Scan reads local saved
records; it does not start an agent or contact a provider. It imports only
sessions whose recorded working directory resolves to the selected repository.
Existing session IDs are skipped, even if the source transcript later changes.
These commands describe this working tree. At this checkout, the omp, Hermes,
and OpenCode adapter files and their CLI selection changes are uncommitted.
A clone of a commit that does not include those code changes cannot use those
three adapters; publishing this README alone does not distribute their implementation.

### What `rejected` means

The scan summary reports `Imported`, `skipped`, and `rejected` counts.
`rejected` counts discovered source records that Retryloom could not import:
the adapter could not read, parse, or validate the source/session (for example,
malformed data or missing required fields), or a session had an absolute
recorded working directory whose Git root could not be resolved. A missing or
relative working-directory path is counted as `skipped` instead. A failure to
resolve an absolute path can mean that the directory is gone or inaccessible,
is not a Git repository, or that the Git lookup failed or timed out.

This is not a judgment that the agent or its supported format is unusable.
`skipped` also includes sessions belonging to a different selected repository
and IDs already imported. Therefore rejected counts can reflect old or
inaccessible local repositories, not only malformed session data. Scan does
not refresh previously imported IDs.

### From `learn` to `replay`

1. Keep the Git repository used by the session available locally, then run
   `scan` for its agent. `scan` imports evidence but does not create a Lesson.
2. Run `learn --session-id ID` for an imported session. Learning requires a
   medium- or high-confidence failure and supported correction plus matching
   success evidence. It saves a `candidate` Lesson; missing evidence is an error.
   A session does not need a `base_commit` for this analysis step.
3. To prepare Replay, create a case JSON with the exact absolute repository
   root, the full commit ID of the historical base, task, candidate `lesson_id`
   and frozen `lesson_hash`, and checks. Preflight requires a full lowercase
   commit OID that resolves to that exact commit in the local repository. This
   validates format and local availability, not that the commit is the session's
   historical base: today's `HEAD` also passes if its full OID is supplied.
   Establish historical provenance separately; do not treat a locally valid
   commit as proof of when the session ran.
4. Include at least one `required: true` deterministic check whose command
   verifies the task's result (for example, the project's test command). These
   checks, not agent prose or process exit alone, decide task success. Keep the
   same checks and run configuration for CONTROL and REFLEX.
5. Run `replay --case /path/to/case.json` to validate the case without starting
   an agent. The current CLI supports the Codex runner only. For the documented
   managed-guest execution path, configure the guest runtime and trust inputs
   described below. `--execute` is a separate explicit operation that starts
   the configured runner and writes Replay/Evaluation records. Preflight success
   alone is not evidence of a successful live run or improvement.

The `omp`, `hermes`, and `opencode` session formats do not record the Git
commit at session time. Their imported sessions therefore have
`base_commit=None`: this does not by itself prevent `learn`, but it cannot
provide Replay's historical baseline. To use a Lesson learned from one of
these sessions in Replay, supply the **correct historical full commit ID**
yourself in the case JSON and ensure that commit exists locally. Do not
substitute today's `HEAD` unless it is known to be the actual historical base.
Codex and Claude imports may also lack a usable base commit; check the imported
record rather than assuming it is available.

## Current CLI

Python 3.12+, Git, and macOS or Linux are required. For example, use
`uv run retryloom --help` in the project environment. Help lists all six names;
appearing in help does not establish implementation.

| Command | Current behavior | Mutation |
|---|---|---|
| `retryloom init` | Initializes local storage/config in the selected Git root; preserves existing data; idempotent | Required Retryloom-owned files/directories only |
| `retryloom scan` | Imports selected-repository Codex/Claude/omp/Hermes/OpenCode saved sessions; skips existing IDs | Writes local `.retryloom/retryloom.db` |
| `retryloom learn` | Analyzes an imported `--session-id`, persists evidenced candidates with audit/frozen hash | Local failure/Lesson records; no promotion or Replay |
| `retryloom replay` | Validates `--case` JSON; optional `--guest-runtime` performs a read-only managed-guest auth preflight; `--execute` explicitly starts the selected runner | Preflight is read-only; execution persists Replay/Evaluation, not Lesson status; no host fallback |
| `retryloom apply` | Lists eligible Lessons, previews a selected change, requires confirmation | Confirmed target and application persistence only |
| `retryloom stats` | Reads structured persisted counts and eligible comparison metrics | Read-only |

Implemented command examples; substitute your own paths and eligible Lesson ID:

```sh
uv run retryloom init --repository /path/to/project
uv run retryloom scan --agent codex --repository /path/to/project
uv run retryloom scan --agent claude --repository /path/to/project --source-root /path/to/transcripts
uv run retryloom scan --agent omp --repository /path/to/project --source-root /path/to/sessions
uv run retryloom scan --agent hermes --repository /path/to/project --source-root ~/.hermes/state.db
uv run retryloom scan --agent opencode --repository /path/to/project --source-root ~/.local/share/opencode/opencode.db
uv run retryloom learn --repository /path/to/project --session-id ID
uv run retryloom replay --repository /path/to/project --case /path/to/case.json --guest-runtime /path/to/guest-runtime.json --guest-runtime-trust-key /path/to/runtime-trust.pub --guest-runtime-trust-key-sha256 TRUST_KEY_FILE_SHA256
uv run retryloom stats --repository /path/to/project
uv run retryloom apply --repository /path/to/project --lesson-id ID --target AGENTS.md --preview
```

`--guest-runtime` is the only supported live boundary: its owner-only descriptor,
detached owner-only Ed25519 trust key (`--guest-runtime-trust-key`) pinned by
the complete trust-key file SHA-256 (`--guest-runtime-trust-key-sha256`), and
signed read-only guest status preflight must pass before `--execute` can hand
work to the managed guest. The case must pin the matching agent version, model,
and guest-runtime fingerprint. Without a verified descriptor, the normal Codex
runner fails closed rather than using host authentication or host-side checks. The
descriptor and status signature are readiness evidence, not authenticated E2E
evidence; the external Linux runtime, guest login, provider request, and human
approval remain separate. Case JSON follows
[ReplayCase](src/retryloom/replay/models.py); repository, base_commit, task,
checks, lesson_id and lesson_hash are required. Runs default to 3 (minimum 2),
agent to Codex, and timeout to 1800 seconds. Use a fresh case ID for changed
inputs.

Scan persists Sessions; it does not automatically detect failures, generate
Lessons, or run Replay. Existing IDs, including changed transcripts, are skipped;
automatic refresh is not implemented. Source history is read only. All adapters
use the same canonical Session/Event model and database. A missing historical
base commit stays unavailable; current HEAD is not proof of a historical base.

The `omp` adapter (`retryloom scan --agent omp`) reads omp (oh-my-pi) session
transcripts from `~/.omp/agent/sessions/` (override with `--source-root`). Only
top-level transcripts are discovered; per-session subdirectories (advisor runs,
bash logs) are separate derived sessions and are out of scope. omp session
records do not contain a git commit, so imported omp Sessions always
have `base_commit=None`. Analysis up to `learn` works on such sessions (verified
end to end on synthetic data: `scan --agent omp` imports and `learn` produces a
candidate Lesson), but `replay` compares against a historical base commit: for
an omp-derived session the caller must supply the correct `base_commit`
explicitly in the ReplayCase. An omitted or guessed base commit invalidates
comparison. omp records exit codes only on failed bash tool results
(`details.exitCode`); successful runs carry no exit code, so correction evidence
that requires a successful check with `exit_code == 0` cannot form from omp
sessions alone — explicit-user-correction evidence works, and test/build-failure
evidence stops at detection without a matching success record.

The `hermes` adapter (`retryloom scan --agent hermes`) reads the SQLite database
at `~/.hermes/state.db` (override with `--source-root`). It opens the database
strictly with `mode=ro&immutable=1`; it does not write or checkpoint it.
Hermes stores `git_branch` and `git_repo_root`, but no HEAD commit, so imported
Sessions always have `base_commit=None`. Uncheckpointed WAL data may be absent.
It imports only active messages in stored message-ID order. A zero/zero token count
is treated as unavailable because those columns default to zero. Compressed parent
sessions are not merged. Scan imports records; end-to-end Hermes learning has not
been validated. Replay requires the caller to supply the correct historical
`base_commit` explicitly in the ReplayCase. Current Git HEAD is never inferred
as historical provenance.

The `opencode` adapter (`retryloom scan --agent opencode`) reads the SQLite
database at `~/.local/share/opencode/opencode.db` (override with `--source-root`).
It opens the source with `mode=ro&immutable=1` and never writes or checkpoints
it. An active rollback journal is rejected.

Immutable mode does not consume WAL/SHM sidecars; uncheckpointed WAL changes
may be absent.
User text maps to `user_message`, assistant text to `agent_message`, and tool
parts to `tool_call`. Only completed/error states emit `tool_result`; pending
and running states have no result event. Integer `state.metadata.exit` maps to
`exit_code`; other/missing values remain unknown. Error states use the stored
error as result content. Status/error metadata is preserved. OpenCode sessions
have no historical HEAD
commit, so imported Sessions always use `base_commit=None`; Replay requires
the caller to supply the correct historical `base_commit` explicitly. The
session-level token counters are used only when message usage data exists;
otherwise token metrics remain unknown.

Apply supports `AGENTS.md`, `CLAUDE.md`, and `--target skills` for `.retryloom/skills/`.
The default instruction file follows the configured agent. Only a recorded
`replay_confirmed` Lesson with matching frozen content and linked Evaluation is
eligible. Candidate/rejected Lessons cannot be applied. Preview is non-mutating;
declining confirmation leaves files and status unchanged. Existing UTF-8 content
is preserved and duplicate Apply is a no-op. Target content/identity are checked
again immediately before replacement and guarded rollback.

## How It Works

The commands connect the existing Python components. Scan, Learn, Replay, Stats,
and confirmed Apply are explicit separate operations:

1. Normalize selected session records, preserving source provenance and available metrics.
2. Detect failure signals and select a correction followed by matching success evidence.
3. Generate a scoped `candidate` behavioral rule. Failure confidence is not Lesson confidence.
4. Mechanically audit, canonicalize, and freeze the Lesson's SHA-256 hash before Replay.
5. Execute independent CONTROL runs and the baseline gate, then REFLEX runs receiving exactly the frozen Lesson. Execute required deterministic checks.
6. Persist Replay evidence and evaluate it with the deterministic Phase 7 evaluator. Evaluation does not rerun agents or modify Lesson state.
7. Read persisted evidence through Stats. Apply remains a separate confirmed operation for eligible Lessons.

### Lesson Safety and Status

Lessons are behavioral guidance, not stored answer patches. Mechanical auditing
rejects correction/final-answer copying, source coordinates, fenced code,
secrets, and unsupported generalization. Correction-only identifiers or word-trigram
overlap **strictly greater than 30%** are suspect and require explicit audit
resolution before Replay. Rewritten content must be audited again. A one-off
preference does not automatically become a universal instruction.

Historical evidence cannot silently rewrite frozen content. A changed hash/context
invalidates comparison. Public Lesson statuses are `candidate`, `replay_confirmed`,
`rejected`, and `applied`.

**`replay_confirmed` means improvement evidence under the tested Replay conditions
only. It does not establish universal correctness or cross-task generalization.**
Generation alone never establishes confirmation.

In the retained benchmark, **Evaluation is `rejected`, while the Lesson is still
`candidate`**. They are separate records: Evaluation persistence does not
implicitly change Lesson status. No promotion or Apply occurred.

## Replay Fairness

Each run uses an independent Git clone at the exact resolved base commit, with
separate working tree, index, and local Git state. No Git worktrees are shared.
History is restricted to the permitted base, and source remotes are removed.
Task, runner/provider, available model/version metadata, settings, timeouts,
checks, and baseline environment must match. Unknown metadata is not invented.

Every run receives temporary HOME/XDG/CODEX_HOME/state paths. The intentional
behavioral difference is one frozen Lesson for REFLEX and none for CONTROL.
Historical corrections/final patches, CONTROL output, and hidden answers are not
included in REFLEX instructions. Original repository state is checked before/after;
owned `.retryloom` database files are explicit administrative exclusions, not permission
for arbitrary source changes.

### Replay Engine Boundaries

Minimum runs are **2 per condition**; default **3**. Fewer than 2 are rejected.
CONTROL failures must form a strict majority. With three runs, 0 or 1 CONTROL
success is eligible; 2 or more yields `BASELINE_NOT_REPRODUCIBLE`.

The engine runs CONTROL first and REFLEX only after baseline eligibility. It does
not interleave/randomize trials; this order is recorded. Phase 6 produces
ReplayRun/ReplayReport data, not Condition A/B decisions or Lesson promotion.
Phase 7 evaluates recorded evidence.

Live Codex authentication inside isolated Replay remains unverified. Claude
saved-session import does not imply a working authenticated Claude Replay runner.

## Metric Gaming Protections

Required checks determine task success; agent prose or a normal process exit
alone does not. Invalid or baseline-ineligible comparisons cannot support improvement.
Given an eligible baseline and no required-check regression:

- **Condition A:** REFLEX gains at least one successful run.
- **Condition B:** Success counts are equal, at least one CONTROL succeeds, and REFLEX median tokens are at most 85% of CONTROL's positive median, using complete usable token evidence for all planned runs.

0/3 versus 0/3 cannot confirm through token savings. Missing metrics do not
automatically fail a run, but prevent decisions depending on those metrics.
Timeouts, crashes, unusable/truncated accounting, and cleanup problems cannot
masquerade as efficient completed runs. Timeout mismatch invalidates comparison.

Stats uses persisted report/Evaluation attestations, excludes invalid comparisons,
and keeps CONTROL/REFLEX separate. Unknown values are `N/A`; measured zero remains
zero. Medians use eligible observations and expose availability counts. No token
estimates from text length are presented as measurements.

Claude usage is deduplicated by API message ID; missing usage on a distinct
assistant message leaves aggregate usage unknown. Cache categories remain in
source metadata rather than fabricated totals. Claude exit codes require structured
status uniquely associated with the corresponding result; unknown stays unknown.

## Privacy

Retryloom has no account, telemetry, cloud sync, or automatic session/source upload.
Import, mechanical auditing, deterministic evaluation, and Stats run locally.
Sessions, commands, tool output, stdout/stderr, and local databases can contain
secrets; treat them as private and review them before sharing.

External agent execution is different from local parsing: an invoked CLI may
contact its provider and transmit task/context. No successful authenticated live
execution is claimed here. The retained controlled fixture uses an allowlisted
environment, synthetic records, and no provider/network calls. Credentials,
raw private home history, and unrelated private logs are not benchmark artifacts.

## Known Limitations

- Timeout/process-group cleanup is **best-effort**. Orphans may remain; no zero-orphan guarantee.
- Independent clones separate files/Git state; they are **not a complete hostile-code sandbox**. Pollution warnings are advisory, not isolation proof.
- Persistent state isolation depends on CLI redirect support. HOME changes do not prove keychain or every external state store is isolated.
- Live Codex/Claude are infrastructure blocked here. Nested macOS sandbox execution is unavailable; safety was not weakened to obtain a successful smoke. Provider/auth settings were not changed to bypass it.
- Historical commits are often absent; consulting today's HEAD cannot establish historical Replay provenance.
- Retryloom-owned storage workflows reject WAL/non-default SQLite journaling and active recovery state rather than creating sidecars or silently reading stale evidence. Default Retryloom storage uses DELETE journaling.
- Filesystem writes and SQLite commits are not one crash-atomic transaction. Guarded restoration handles ordinary failures. A crash may leave Lesson text without an application record; recovery requires a fresh preview/confirmation. Residual replacement races and hostile directory replacement are not completely prevented.
- The minimal Codex runner retains raw output and leaves unparsed metrics unknown. A canonical authenticated Claude live runner is not complete/verified.
- Lesson generalization, held-out evaluation, and multi-session automatic promotion are not v0.1 features.
- Replay CLI currently supports CodexRunner only; Claude saved-session import is supported, but Claude live Replay has no supported CLI runner.
- Replay requires an absolute matching repository root, an exact full commit OID, a managed candidate, required automatic checks, and `--execute` to launch the provider. Default preflight does not start agents. Promisor/partial repositories are rejected to avoid implicit Git fetch.
- `learn` requires an imported session with supported failure/correction/success evidence. Missing evidence is an error, not a guessed Lesson. Replay persists Evaluation without automatic Lesson promotion.

## Benchmark Methodology

The retained CSV case is an **offline synthetic pipeline benchmark**. Required
unittest checks cover quoted commas, escaped quotes, and whitespace. Its transcript
is author-constructed from observed local failure/correction/success outputs.
The fixture makes the same inadequate whitespace-only edit in both conditions;
it accepts but does not interpret Lesson guidance.

Before measurement, the exact task, base commit, checks, three runs per arm,
10-second timeouts, runner configuration, frozen Lesson/hash, implementation source
hashes, and ordering were recorded. Setup/debug runs were not counted. Neither
condition received the historical solution. Actual checks produced 0/3 versus 0/3.
The report is complete and Evaluation rejected. Ten evaluations of the same report
agree; Stats matches the database. Runtime is measured, but no efficiency gain is claimed.

See [preregistration](benchmarks/results/csv-fixture-neutral-20261008/preregistration.json),
[Replay](benchmarks/results/csv-fixture-neutral-20261008/replay.json),
[Evaluation](benchmarks/results/csv-fixture-neutral-20261008/evaluation.json),
[Stats](benchmarks/results/csv-fixture-neutral-20261008/stats.json), and
[artifact hashes](benchmarks/results/csv-fixture-neutral-20261008/artifact-sha256.json).
The [benchmark guide](benchmarks/README.md) describes reproduction in a fresh
repository outside Retryloom; live authentication is not required for that fixture.

## Development and Release Status

```sh
uv run retryloom --help
uv run pytest
```

Phase 11 baseline: **10 focused tests, 397 full-suite tests passed**.
Release closure validation: **64 focused tests passed; 440 full-suite tests passed
from the wheel installed into a fresh temporary virtual environment**.
These regression results do not demonstrate real-agent improvement.
The original Reflex candidate was committed as `69d939757646bf12645e05d349539acd2eedca3c`.
The Retryloom rename was committed as `adc2f16e97013630261964537e8ad83b409cc2a2`
and pushed to the public [larhalt0515/retryloom](https://github.com/larhalt0515/retryloom)
repository. The retained Phase 11 trial identifies its original implementation through source hashes.

All [14 Release Gates](docs/RELEASE_GATE.md) must pass. Required external validation
is not an assumed PASS. CLI wiring is implemented; the [CI workflow](.github/workflows/tests.yml)
is configured for deterministic tests on Linux Python 3.12/3.13/3.14 and macOS 3.14.
[GitHub Actions passed all four jobs](https://github.com/larhalt0515/retryloom/actions/runs/37880750919)
for rename commit `adc2f16e97013630261964537e8ad83b409cc2a2`.
That result does not validate real-agent improvement. Safe live integration, real
improvement evidence, and release preparation remain [separate approval checkpoints](docs/FOLLOW_UP.md).
This documentation does not authorize execution, promotion, production Apply,
push, release, publication, or external artifact transmission.

## Pre-v0.1 identity migration

Local rename validation: **67 focused tests and 443 full-suite tests passed**.
The full suite used the renamed wheel installed in a fresh Python 3.14 environment.
All seven help pages, Init/idempotency, empty Stats and expected user errors passed
outside the checkout. These are offline checks, not authenticated agent evidence.

Retryloom replaces the original Reflex distribution, import namespace and CLI.
Use a fresh environment: `import retryloom` and `retryloom --help`. New local
state is `.retryloom/retryloom.db`; old `.reflex/` state and previously applied
instructions are not automatically moved, rewritten or deleted. No old CLI or
import alias is supplied. Shared task coordination and model escalation are
development operating policies, not implemented Retryloom commands or automatic
routing features.

The immutable historical benchmark still uses `REFLEX` for the Lesson-injected
arm. This condition label and serialized `reflex_*` fields/SQL columns remain
record-format identifiers so existing Replay/Evaluation evidence stays readable.
They are not the current project brand. New public descriptions call this the
Lesson-assisted workflow. See [historical evidence](benchmarks/README.md).

The public repository is [larhalt0515/retryloom](https://github.com/larhalt0515/retryloom).
