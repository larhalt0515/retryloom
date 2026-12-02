# Project-scoped OMP agent organization

This repository defines two **read-only** OMP agents for Retryloom investigation:

| Agent | Model role | Scope |
|---|---|---|
| `retryloom-log-scout` | `@research` → configured `openai-codex/gpt-5.6-luna:low` | Failure and diagnostic evidence |
| `retryloom-test-scout` | `@research` → configured `openai-codex/gpt-5.6-luna:low` | Python tests and verification gaps |

Definitions in `.omp/agents/` declare only `read`, `grep`, and `glob` as built-in
tools, do not spawn children, and must not edit files, run commands, use Git,
contact external services, or inspect credentials/private session data.
MCP, extension, and custom tools remain additive; the prohibition is a policy
instruction, not an OS-level sandbox.

## Use

Select the strategic commander explicitly; the global `default` remains unchanged.
For Codex Astra:

```sh
omp --model openai-codex/gpt-6-astra
```

Ask the commander to use one `task` call with a `tasks` array containing the two
agent names. Keep the tasks independent and read-only. The current global limit is
`task.maxConcurrency: 2`; this project does not raise it.

Example request:

```text
Retryloomについて、retryloom-log-scout と retryloom-test-scout に独立した読み取り調査を委任する。前者は指定した診断資料と公開コードの失敗要因、後者は指定した実装に対する既存テストの不足を調べる。各タスクに agent、task、solutionSpace を指定し、結果を根拠行・不確実性・未確認事項付きで統合する。ファイル変更、コマンド、Git操作、外部通信、秘密探索はしない。
```

## Phase 2 experimental router

`.omp/extensions/retryloom-router.ts` is a project-scoped routing extension.
Project extensions are discovered at session startup; `--no-extensions`
disables them. The extension observes `task` tool inputs and results, records
decisions per parent session for up to 15 minutes, and applies them at child
spawn. A failed `task` result discards pending routes for its task names. It
does not change global OMP configuration or Retryloom source code.

Automatic routing requires all of these lines in the task text:

```text
language: python
difficulty: light
duration: short
risk: low
```

The language must be one of `c`, `cpp`, `go`, `javascript`, `python`, `rust`,
`typescript`, or `docs`. The initial policy is deliberately small:

| Metadata | Result |
|---|---|
| `risk: low`, `difficulty: light`, `duration: short` | route to `@research` |
| `risk: low`, any other supported difficulty or duration | route to `@worker` |
| `risk: medium` or `risk: high` | block the whole task call before child dispatch for human review |
| Missing or unsupported metadata | leave the normal OMP routing unchanged |

The language is validated and included in the routing note; this MVP does not
claim language-specific model superiority. Risk is checked before language,
difficulty, and duration validation, so `risk: high` still blocks when the
language is unsupported. Low-risk routing selects the current global role
mapping: `@research` resolves to `openai-codex/gpt-5.6-luna:low`, while
`@worker` resolves to `openai-codex/gpt-5.6-luna:max`. The extension still
does not add provider model IDs or change global configuration.
Task names are required for correlation. When `spawnKey` exists, an exact
task-name match is preferred; if absent, a unique numeric allocation suffix
such as `Name-2` may match. Agent-only fallback is used only when the host
omits `spawnKey`. Duplicate names or ambiguous/failed correlation fail closed
and leave normal OMP routing unchanged. The `risk` value is caller-supplied
metadata, not an independent risk detector.

Example:

```text
Retryloomについて、retryloom-log-scout に読み取り専用の調査を委任する。
taskの名前は RouterSmoke とし、次のメタデータをタスク本文の先頭に置く。
language: python
difficulty: light
duration: short
risk: low
README.mdをreadで確認し、path:lineの事実を2件返す。変更やコマンドはしない。
```

The acceptance slice is: exact or unambiguous correlation returns the routing
note and selected existing role; missing, unsupported, duplicate, or
ambiguous metadata preserves the normal route; failed task results discard
pending routes; and explicit medium/high risk blocks the `task` call before
child dispatch. This is not an OS-level sandbox, an automatic escalation
system, a performance proof, or a risk classifier. Use `--no-extensions` to
run without project extensions, and restart an existing OMP session after
adding or changing the extension.

## Boundary


The agent definitions declare the tool allowlist and the no-child rule; the smoke
run used only those tools. Language, path, completion, and escalation rules are
agent instructions; they are not an OS-level path sandbox or a complete
permission system. The base agent definitions do not implement failure-based
model escalation, result correctness, or speed guarantees. The commander still
decides whether a higher-level review is needed.

`task.isolation.enabled` and the project agent definitions do not authorize
parallel writes to this dirty worktree. Write-capable agents and automatic
patch application remain out of scope.

## Cross-CLI adapters

The OMP extension cannot be loaded by Claude Code or Codex CLI, so this
project keeps provider-native adapters with the same metadata policy:

| CLI | Native integration | Low light/short | Other low-risk | Medium/high risk |
|---|---|---|---|---|
| Claude Code | `.claude/settings.local.json` → `Agent` `PreToolUse` hook | `haiku` | `sonnet` | deny before dispatch |
| Codex CLI | project `AGENTS.md` + global `~/.codex/agents/research.toml` | `research` agent | `worker` agent | parent must not dispatch |

Claude's hook can rewrite the `Agent` input model and deny a call. Codex's
confirmed hook contract does not expose equivalent task-input rewriting, so
Codex uses explicit native agent selection from the project instruction. Both
adapters fail open for missing, malformed, or unsupported metadata; they do
not infer risk.

For Claude Code, restart the session after adding or changing the project
settings or hook. For Codex CLI, start a new session after changing the
global agent definition or project `AGENTS.md`.

## Verification

Phase 1 was verified in an isolated copy with `--mode json` and only
`task,read,grep,glob` enabled: Codex Astra launched both named agents in one
`tasks` batch, both completed read-only reports, and the child history resolved
`@research` to `openai-codex/gpt-5.6-luna` without fallback.

Phase 2 was checked with `bun build --no-bundle` and actual OMP smokes in a
temporary work directory. A two-task batch recorded `spawnKey=RouterB2` and
`spawnKey=RouterA2`: the metadata-free `RouterB2` used the configured
`claude-sonnet-5`, while the low-risk `RouterA2` used `gpt-5.6-luna`; both
children completed read-only README work. A sequential same-name smoke
recorded `spawnKey=ReuseProbe` and then `spawnKey=ReuseProbe-2`; both children
used `gpt-5.6-luna`. A direct handler smoke covered session isolation,
exact-key-only correlation, numeric name-suffix correlation, failed-result
invalidation, the `@research` low-risk route, high-risk blocking with
unsupported language, and incomplete metadata passthrough; the returned route
contained only the host routing fields. The parent smoke process timed out
while waiting on async delivery; child results and model traces were observed.

The Claude adapter passed direct hook smokes for `haiku` and `sonnet` routing,
medium/high denial, incomplete metadata passthrough, wrong-project passthrough,
and lone-CR parser parity. JSON, TOML, Python syntax, LSP diagnostics, and
`claude doctor` checks passed. `codex doctor --summary` loaded configuration,
authentication, runtime, and connectivity but exited nonzero for the unrelated
unreadable `TERMINFO` check. Live Claude provider execution could not be
validated because the account returned `Credit balance is too low`; no
provider-backed success claim is made.

These checks prove routing behavior and read-only delegation, not a reduction
in total wall-clock time. Measure a fixed task against a Luna-only baseline
before making any performance claim.
## Offline Phase 3–5 closure

The repository now contains an isolated offline implementation at
`tools/omp-agent-org-offline/`. Its fake-host adapter wires host routing,
trusted fixture delegation, permission decisions, bounded escalation, and
synthetic result integration without loading as an OMP extension.
It does not modify the existing Retryloom source, project router, Claude hook,
Codex configuration, global OMP settings, credentials, or active sessions.

| Phase | Local result | Boundary |
|---|---|---|
| 3: escalation | **PASS — offline only** | Deterministic `STOP`/`HOLD`/`PROPOSE_ESCALATION`, low-risk independently authorized read-only tasks, maximum two attempts, maximum one escalation, duplicate-dispatch ledger, JSON restart recovery, and fake executor |
| 4: permissions | **PASS — policy gate only** | Operation/path allowlist, traversal and symlink escape rejection, unexpected filesystem errors fail closed, disposable-root write gate, explicit approval token, and negative fixtures |
| 5: metrics | **PASS — harness only** | Reproducible synthetic arm summaries, medians, quality comparability gate, and `claimable: false` for synthetic measurements |
| Offline fake-host integration | **PASS — disposable fixture only** | `src/fake-host.ts` connects route, trusted task, permission gate, `executeOffline()`, and result state; it is not a real-host or OS boundary |
| Offline host bridge contract | **PASS — offline only** | `src/host-bridge.ts` defines versioned input/output envelopes, route correlation, read-only observation checks, bounded-attempt checks, and complete-success result acceptance; it is not an OMP runtime or OS enforcement layer |
| Offline runtime adapter envelope | **PASS — normalized evidence only** | `src/runtime-adapter.ts` enforces redacted normalized input, zero retries, 120-second bounded execution, task correlation, exact `toolCallId` call/result correlation, known-tool/local-target mapping, observation equality, and fail-closed unknown/error/spawn/timeout handling; it does not parse undocumented raw OMP payloads or prove OS isolation |
| Offline OMP runtime event bridge | **PASS — synthetic connection only** | `src/runtime-event-bridge.ts` follows the active OMP `18.12.6` runtime/docs contract for `tool_call`, `tool_result`, `before_subagent_spawn`, and `session_shutdown`, requires `tool_result.details`, subagent `patterns`, non-ambiguous agent identity, and `ctx.agent.kind === "main"`, maps only known local targets, ignores subagent/advisor context without changing state while open, returns `HOLD` for post-final events, rejects duplicates/late/invalid events including `task_call`, holds missing/malformed runtime context, records shutdown before explicit finalization, and requires an explicit process snapshot; it has no I/O and is not registered in the real host. The global `17.4.2` type tree is stale and intentionally not imported |
| Host parity | **PARTIAL** | Offline policy comparison for OMP/Claude/Codex; Codex remains `enforced: false` because the local runtime contract is not proven |

Phase 3 の自動昇格は、`createTrustedFixtureTask()` が返す immutable canonical
fixture admission marker を要求する。`source` と `independentlyAuthorized` を
含むJSONを復元しただけでは、自動昇格の認可にならない。

The local acceptance command is:

```sh
tsc -p tools/omp-agent-org-offline/tsconfig.json
bun test tools/omp-agent-org-offline/tests
bun run tools/omp-agent-org-offline/run.ts
```

The observed offline result was 21 passing tests across two files: the existing
16-test regression set plus five fake-host integration tests. The synthetic
report had three runs per arm, `qualityComparable: true`, `speedupRatio: 1.25`,
and `claimable: false` with `reason: "SYNTHETIC_ONLY"`. The new fake-host path
routes a disposable fixture, applies the permission gate on each attempt, feeds
the result into bounded escalation, and returns the final offline state.
Permission denial produces `UNKNOWN_RESULT`/`HOLD`; it does not trigger
escalation. These tests do not prove OS-enforced isolation, real-host parity,
provider behavior, or Luna performance.

The host bridge contract was checked with a disposable throwaway smoke: valid
input returned `PASS`, a network observation returned `STOP`, malformed host
output returned `HOLD`, and an invalid schema was rejected. No permanent test
count was increased. This remains provider-free contract evidence, not runtime
host isolation.

The runtime adapter envelope received a throwaway static smoke: the valid
normalized envelope returned `PASS`; task mismatch, unknown operation, spawn
ambiguity, unredacted evidence, extra evidence keys, event mismatch/order,
tool-result error, and timeout overrun all returned `HOLD`. This checked the new
normalized-envelope boundary only; no OMP process, provider, network, or
session was started.
The runtime event bridge received a provider-free synthetic smoke through its
registration surface: the normalized read call/result path returned `PASS`;
exact-ID mismatch, duplicate call, unknown event, shutdown-before-finalize
late event, duplicate shutdown, URL target, subagent spawn, missing process
snapshot, and timeout cases returned `HOLD`. No raw tool content was retained,
and no OMP process, provider, network, session, or Router was started.

`tools/omp-agent-org-offline/PERFORMANCE_PLAN.md` defines the fixed-arm
protocol and quality gate for a future Luna comparison; it is preparation only
and does not authorize provider execution or create performance evidence.

The strict/noEmit TypeScript check for the offline source and `run.ts` also
returned no errors. Its local Node API declarations add no runtime dependency
or network access.

Independent browser review was report-based, not source-audit evidence. The first
multiline request was split at its first paragraph and returned `HOLD` while
requesting the missing evidence; it is not counted as the final review. A
second full short-form request returned `APPROVE` for the provider-free test
additions and kept provider E2E, OS enforcement, host integration, canonical
patching, and performance claims on `HOLD`. Its statement that
`networkAllowed=true` should deny conflicts with the implemented policy and
test; that subclaim was rejected.

A final short review after the 14-test update returned `APPROVE` for the
limited offline scope. It found no new STOP-level issue, accepted the
scope-mutation regression and documentation boundaries, and kept provider E2E,
OS enforcement, real-host integration, canonical patching, real performance,
production authorization, and TOCTOU resistance on `HOLD`. This review was
still evidence-based rather than a source audit.

Provider-backed automatic redelegation, Claude/Codex E2E, OS-enforced isolation,
canonical-worktree patch application, and real performance claims remain
**HOLD**. A policy-gate pass is not an OS boundary or authenticated provider
validation.

The exact RED request drafts are in
`tools/omp-agent-org-offline/RED_GATES.md`. Provider E2E remains **HOLD**
because the host does not yet prove fixture-only read, network/credential/session
boundaries, OS enforcement, or a monetary cost ceiling. The next operation is
limited to the provider-free CLI capability preflight in
`GATE_A_ACCEPTANCE_PLAN.md`; it is not permission or isolation evidence.

The permission gate is intentionally offline-only: `approvalToken` is the
fixed sentinel `"offline-approved"` and is not user-, base-digest-, scope-,
or changed-path-bound. Path validation is also separate from later use; no OS
file descriptor or atomic check-to-use guarantee is provided, so TOCTOU and
canonical patch application remain outside the proof boundary.
