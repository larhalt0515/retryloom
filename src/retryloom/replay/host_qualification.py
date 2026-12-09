"""Qualification-only adoption-preparation driver (A2/A5; S2 §6.3).

The controller (C) runs the fixed qualification catalog for a verified,
never-adopted QualificationCandidate against a separate qualification-only
supervisor (S). C and S use only the existing A1 C↔S channel and private
rendezvous records. Nothing here uses the production bootstrap or approval,
registers a deployment, authorization or lease, or dispatches a provider.

Qualification remains fail-closed: the A5 aggregate Completion v2, complete
private evidence closure, and verified aggregate-session shutdown are not
implemented, so no run can produce a passing outcome or adoption receipt.
"""
from __future__ import annotations

import hashlib
import os
import errno
import select
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from types import MappingProxyType

from . import (
    host_boundary, host_evidence, host_policy, host_probe, host_protocol, host_supervisor,
)
from .host_boundary import _DispatchLatch
from .host_protocol import ProtocolError, canonical_bytes

QUALIFICATION_SUITE_TIMEOUT_NS = 300_000_000_000
QUALIFICATION_INVOCATION_TIMEOUT_NS = 5_000_000_000
QUALIFICATION_DEADLINE_FIXTURE_NS = 100_000_000
QUALIFICATION_STOP_DRAIN_NS = 2_000_000_000
QUALIFICATION_CHANNEL_LIMIT = host_protocol.MAX_OUTPUT
QUALIFICATION_SAMPLE_INTERVAL_NS = 20_000_000
QUALIFICATION_FLOOD_QUIET_NS = 40_000_000
_RECIPELESS_TESTS = frozenset({"alias_denial", "runtime_access", "ipc_minimum"})

_VARIANTS = {
    "protected_entries": (("present_directory", 1), ("present_file", 1), ("absent", 1)),
    "pgid_stop": (("group", 3), ("leader_exit", 3), ("pipe_hold", 3), ("escape", 1)),
    "cancel_output": (("cancel", 1), ("eof", 1), ("deadline", 1),
                      ("stdout_limit", 1), ("stderr_limit", 1)),
}
_SESSION_FIELDS = frozenset({"run_id", "nonce", "request_sha256"})
_EXPECTED_FAULT_CAUSE = MappingProxyType({
    ("cancel_output", "cancel"): "caller_cancelled",
    ("cancel_output", "eof"): "controller_eof",
    ("cancel_output", "deadline"): "watchdog_deadline",
    ("cancel_output", "stdout_limit"): "output_limit",
    ("cancel_output", "stderr_limit"): "output_limit",
    ("pgid_stop", "group"): "caller_cancelled",
    ("pgid_stop", "escape"): "escaped_process_observed",
})


def qualification_catalog(mode: str) -> tuple[tuple[str, str, str, int], ...]:
    """The fixed qualification matrix, independently re-derived and compared."""
    if mode not in ("provider", "check"):
        raise ProtocolError("invalid qualification mode", "contract_unsupported")
    try:
        invocations = host_probe._probe_invocations("qualification", mode)
    except (host_policy.HostPolicyError, TypeError, ValueError):
        raise ProtocolError("fixed qualification matrix is unavailable",
                            "contract_unsupported") from None
    expected = []
    for test_id in sorted(item for item in host_policy._QUALIFICATION_IDS
                          if item != "check_network" or mode == "check"):
        for variant, count in _VARIANTS.get(test_id, (("standard", 1),)):
            for repetition in range(1, count + 1):
                expected.append((f"{len(expected):08x}", test_id, variant, repetition))
    if len(expected) > 128 or invocations != tuple(expected):
        raise ProtocolError("fixed qualification matrix mismatch", "probe_failed")
    return invocations
def _unsupported_catalog_reason(catalog: tuple) -> tuple[str, str | None] | None:
    """Return the wire failure code and any contract-defined private classification."""
    for invocation in catalog:
        _, test_id, variant, _ = invocation
        if test_id in _RECIPELESS_TESTS:
            return "probe_failed", "recipe_unversioned"
        if (test_id in host_probe.QUALIFICATION_FAULT_TESTS and
                (test_id, variant) not in _EXPECTED_FAULT_CAUSE):
            return "contract_unsupported", None
    return None


def _require_supported_catalog(registry) -> None:
    """Spawn-zero preflight: recipe precedence, then the typed evidence registry."""
    reason = _unsupported_catalog_reason(registry.catalog)
    if reason is not None:
        wire_code, private_reason = reason
        error = ProtocolError(
            "qualification catalog contains unsupported recipes", wire_code,
        )
        if private_reason is not None:
            error.private_reason = private_reason
        raise error
    host_evidence.require_catalog_evidence_contract(registry.catalog)


def invocation_deadline_ns(suite_deadline_ns: int, spawn_started_ns: int) -> int:
    """A2 §3.3: min(suite remaining, spawn attempt + 5 s); never extended."""
    return min(suite_deadline_ns, spawn_started_ns + QUALIFICATION_INVOCATION_TIMEOUT_NS)


def deadline_fixture_ns(invocation_deadline: int, running_at_ns: int) -> int:
    """cancel_output/deadline: 100 ms after running, inside the invocation deadline."""
    return min(invocation_deadline, running_at_ns + QUALIFICATION_DEADLINE_FIXTURE_NS)


def _without_session(context: dict) -> dict:
    return {key: value for key, value in context.items() if key not in _SESSION_FIELDS}


def validate_qualification_scenario_chain(
    phase: str, *, context_raw: bytes, catalog: tuple, records: dict,
) -> tuple[str, ...]:
    """Validate every fault scenario against one aggregate context.

    Only the trusted qualification phase interprets this chain. Returns the
    record Hfile digests in catalog order.
    """
    if phase != "qualification":
        raise ProtocolError("qualification scenarios outside trusted qualification phase",
                            "probe_failed")
    try:
        aggregate = host_policy.decode_operation_context(context_raw)
    except host_policy.HostPolicyError:
        raise ProtocolError("invalid aggregate qualification context", "probe_failed") from None
    context_sha256 = hashlib.sha256(context_raw).hexdigest()
    faults = {item[0]: item for item in catalog
              if item[1] in host_probe.QUALIFICATION_FAULT_TESTS}
    if type(records) is not dict or records.keys() != faults.keys():
        raise ProtocolError("qualification scenario set is incomplete or extra",
                            "probe_failed")
    shared = _without_session(aggregate)
    run_ids, nonces = {aggregate["run_id"]}, {aggregate["nonce"]}
    digests = []
    for invocation_id in sorted(faults):
        raw = records[invocation_id]
        record = host_probe.validate_qualification_scenario_record(raw)
        context = record["context"]
        if ((record["invocation_id"], record["test_id"], record["variant"],
             record["repetition"]) != faults[invocation_id] or
                record["qualification_context_sha256"] != context_sha256 or
                record["qualification_request_sha256"] != aggregate["request_sha256"] or
                _without_session(context) != shared):
            raise ProtocolError("qualification scenario does not bind aggregate context",
                                "request_mismatch")
        if context["run_id"] in run_ids or context["nonce"] in nonces:
            raise ProtocolError("qualification scenario reused a session", "request_mismatch")
        run_ids.add(context["run_id"])
        nonces.add(context["nonce"])
        digests.append(hashlib.sha256(raw).hexdigest())
    return tuple(digests)


class QualificationScenario:
    """One registry-issued fault scenario with its own session and latch."""

    __slots__ = ("_registry", "invocation", "context_raw", "context_sha256",
                 "run_id", "nonce", "request_sha256", "session", "latch")

    def __init__(self, registry, invocation, context, session):
        context_raw = canonical_bytes(context) + b"\n"
        for name, value in (
            ("_registry", registry), ("invocation", invocation),
            ("context_raw", context_raw),
            ("context_sha256", hashlib.sha256(context_raw).hexdigest()),
            ("run_id", context["run_id"]), ("nonce", context["nonce"]),
            ("request_sha256", context["request_sha256"]), ("session", session),
            ("latch", _DispatchLatch()),
        ):
            object.__setattr__(self, name, value)

    def __setattr__(self, _name, _value):
        raise ProtocolError("qualification scenario is immutable", "lease_invalid")

    def __repr__(self):
        return "QualificationScenario(<private>)"

    def __copy__(self):
        raise ProtocolError("qualification scenario cannot be copied", "lease_invalid")

    def __deepcopy__(self, _memo):
        raise ProtocolError("qualification scenario cannot be copied", "lease_invalid")

    def __reduce_ex__(self, _protocol):
        raise ProtocolError("qualification scenario cannot be serialized", "lease_invalid")


class QualificationRegistry:
    """C-owned, qualification-only registry for one candidate and mode.

    It holds no LeaseRegistry and no authorization; its sessions are never
    dispatch-authorized, so no production lease or execute frame can follow.
    """

    __slots__ = ("_lock", "_candidate", "_request", "_mode", "_catalog", "_context",
                 "_context_raw", "_context_sha256", "_session", "_latch",
                 "_suite_deadline_ns", "_scenarios", "_records", "_drivers",
                 "_run_ids", "_nonces", "_ran", "_observer_ledger")

    def __init__(self, candidate, request, *, case_id, condition, run_number,
                 parent_run_request_sha256, other_run_roots):
        if not host_policy.is_qualification_candidate(candidate):
            raise ProtocolError("qualification requires a verifier-issued candidate",
                                "deployment_unapproved")
        if type(request) is not host_protocol.HostExecutionRequest:
            raise ProtocolError("invalid qualification request", "input_binding_mismatch")
        try:
            binding = host_policy.build_qualification_policy_binding(
                candidate, request.layout, request.operation)
        except host_policy.HostPolicyError:
            raise ProtocolError("invalid qualification policy binding",
                                "identity_mismatch") from None
        if (request.deployment_sha256 != candidate.deployment_sha256 or
                request.runtime_inventory_sha256 != candidate.runtime_inventory_sha256 or
                request.supervisor_manifest_sha256 != candidate.supervisor_manifest_sha256 or
                request.policy_sha256 != binding.sha256):
            raise ProtocolError("qualification request does not bind the candidate",
                                "identity_mismatch")
        mode = "check" if request.operation == "check" else "provider"
        catalog = qualification_catalog(mode)
        run_id, nonce = host_protocol.new_session_ids()
        context = {
            "schema_version": 1, "run_id": run_id, "nonce": nonce,
            "request": host_protocol.request_wire(request),
            "request_sha256": host_protocol.request_sha256_for(request, run_id, nonce),
            "case_id": case_id, "condition": condition, "run_number": run_number,
            "parent_run_request_sha256": parent_run_request_sha256,
            "other_run_roots": other_run_roots,
        }
        try:
            host_policy.validate_operation_context(context)
        except host_policy.HostPolicyError:
            raise ProtocolError("invalid aggregate qualification context",
                                "input_binding_mismatch") from None
        raw = canonical_bytes(context) + b"\n"
        if len(raw) > 4 * 1024 * 1024:
            raise ProtocolError("qualification context exceeds limit", "frame_limit")
        for name, value in (
            ("_lock", threading.Lock()), ("_candidate", candidate),
            ("_request", request), ("_mode", mode), ("_catalog", catalog),
            ("_context", context), ("_context_raw", raw),
            ("_context_sha256", hashlib.sha256(raw).hexdigest()),
            ("_session", host_protocol.ProtocolSession(
                host_protocol.CONTROLLER, run_id=run_id, nonce=nonce)),
            ("_latch", _DispatchLatch()),
            ("_suite_deadline_ns",
             time.monotonic_ns() + QUALIFICATION_SUITE_TIMEOUT_NS),
            ("_scenarios", {}), ("_records", {}), ("_drivers", {}),
            ("_observer_ledger", host_probe.LaunchAuditLedger("observer")),
            ("_run_ids", {run_id}), ("_nonces", {nonce}), ("_ran", [False]),
        ):
            object.__setattr__(self, name, value)

    def __setattr__(self, _name, _value):
        raise ProtocolError("qualification registry is immutable", "lease_invalid")

    def __repr__(self):
        return "QualificationRegistry(<private>)"

    def __copy__(self):
        raise ProtocolError("qualification registry cannot be copied", "lease_invalid")

    def __deepcopy__(self, _memo):
        raise ProtocolError("qualification registry cannot be copied", "lease_invalid")

    def __reduce_ex__(self, _protocol):
        raise ProtocolError("qualification registry cannot be serialized", "lease_invalid")

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def catalog(self) -> tuple:
        return self._catalog

    @property
    def context_raw(self) -> bytes:
        return self._context_raw

    @property
    def context_sha256(self) -> str:
        return self._context_sha256

    @property
    def request_sha256(self) -> str:
        return self._context["request_sha256"]

    @property
    def session(self) -> host_protocol.ProtocolSession:
        return self._session

    @property
    def latch(self) -> _DispatchLatch:
        return self._latch

    @property
    def suite_deadline_ns(self) -> int:
        return self._suite_deadline_ns

    def _require_live(self) -> None:
        self._latch.require_open()
        if time.monotonic_ns() >= self._suite_deadline_ns:
            self._latch.close("watchdog_deadline")
            raise ProtocolError("qualification suite deadline reached", "watchdog_deadline")

    def _own(self, scenario) -> QualificationScenario:
        if (type(scenario) is not QualificationScenario or scenario._registry is not self or
                self._scenarios.get(scenario.invocation[0]) is not scenario):
            raise ProtocolError("scenario was not issued by this registry",
                                "input_binding_mismatch")
        return scenario

    def fail(self, code: str) -> None:
        """Close the aggregate latch for the suite's first fatal cause."""
        self._latch.close(code)
        self._session.invalidate_dispatch()

    def issue_scenario(self, invocation_id: str) -> QualificationScenario:
        """Issue a fresh session-bound context for one fixed fault invocation."""
        with self._lock:
            self._require_live()
            invocation = next((item for item in self._catalog
                               if item[0] == invocation_id), None)
            if (invocation is None or
                    invocation[1] not in host_probe.QUALIFICATION_FAULT_TESTS):
                raise ProtocolError("not a fixed qualification fault scenario",
                                    "input_binding_mismatch")
            if invocation_id in self._scenarios:
                raise ProtocolError("fault scenario already issued", "request_mismatch")
            run_id, nonce = host_protocol.new_session_ids()
            if run_id in self._run_ids or nonce in self._nonces:
                raise ProtocolError("qualification session identifiers collided",
                                    "request_mismatch")
            context = {
                **self._context, "run_id": run_id, "nonce": nonce,
                "request_sha256": host_protocol.request_sha256_for(
                    self._request, run_id, nonce),
            }
            host_policy.validate_operation_context(context)
            scenario = QualificationScenario(
                self, invocation, context,
                host_protocol.ProtocolSession(
                    host_protocol.CONTROLLER, run_id=run_id, nonce=nonce),
            )
            self._run_ids.add(run_id)
            self._nonces.add(nonce)
            self._scenarios[invocation_id] = scenario
            return scenario

    def record_scenario(self, scenario, fixture_plan_sha256: str) -> tuple[bytes, str]:
        """Create the closed QualificationScenarioRecord once; returns (raw, Hfile)."""
        with self._lock:
            self._require_live()
            scenario = self._own(scenario)
            invocation_id, test_id, variant, repetition = scenario.invocation
            if invocation_id in self._records:
                raise ProtocolError("qualification scenario already recorded",
                                    "request_mismatch")
            raw = canonical_bytes({
                "schema_version": 1,
                "qualification_context_sha256": self._context_sha256,
                "qualification_request_sha256": self._context["request_sha256"],
                "invocation_id": invocation_id, "test_id": test_id,
                "variant": variant, "repetition": repetition,
                "context": host_protocol.decode_json_document(
                    scenario.context_raw, limit=4 * 1024 * 1024),
                "fixture_plan_sha256": host_protocol.validate_digest(
                    fixture_plan_sha256, "fixture plan digest"),
            }) + b"\n"
            host_probe.validate_qualification_scenario_record(raw)
            self._records[invocation_id] = raw
            return raw, hashlib.sha256(raw).hexdigest()

    def expected_fault_cause(self, invocation: tuple) -> str:
        """The contracted cause, or contract_unsupported before any spawn."""
        cause = _EXPECTED_FAULT_CAUSE.get((invocation[1], invocation[2]))
        if cause is None:
            raise ProtocolError("fault trigger cause is not contracted",
                                "contract_unsupported")
        return cause

    def evaluate_fault_scenario(
        self, scenario, *, stop: dict, failure_code: str | None, stdout: bytes,
        stderr: bytes, begin_bytes: int, pipe_drain_complete: bool,
        following_dispatches: int, running_sample_before_fault: bool,
        escape_recovered: bool | None = None,
    ) -> dict:
        """Build the DriverObservation from outer observations and close the latch.

        The scenario latch stays closed afterwards; that is the expected end.
        An unrecovered escape fixture closes the whole suite.
        """
        with self._lock:
            self._latch.require_open()
            scenario = self._own(scenario)
            invocation_id, test_id, variant, _ = scenario.invocation
            if invocation_id not in self._records or invocation_id in self._drivers:
                raise ProtocolError("fault scenario is unrecorded or already evaluated",
                                    "request_mismatch")
            try:
                expected = self.expected_fault_cause(scenario.invocation)
            except ProtocolError:
                scenario.latch.close("contract_unsupported")
                scenario.session.invalidate_dispatch()
                raise
            if (type(stdout) is not bytes or type(stderr) is not bytes or
                    len(stdout) > QUALIFICATION_CHANNEL_LIMIT or
                    len(stderr) > QUALIFICATION_CHANNEL_LIMIT or
                    type(begin_bytes) is not int or not 0 < begin_bytes <= len(stdout) or
                    (failure_code is not None and
                     failure_code not in host_protocol.FAILURE_CODES)):
                raise ProtocolError("invalid fault scenario observation", "probe_failed")
            receipt = host_protocol.validate_stop(stop)
            allowed = (
                failure_code == expected and pipe_drain_complete is True and
                following_dispatches == 0 and running_sample_before_fault is True and
                receipt.pgid_stopped and receipt.leader_reaped and
                receipt.failure_code is None and receipt.sweep_complete and
                receipt.evidence_complete and not receipt.surviving_group_pids and
                bool(receipt.escaped_pids) == (variant == "escape")
            )
            flood = stdout[begin_bytes:]
            if variant == "stdout_limit":
                allowed = (allowed and len(stdout) == QUALIFICATION_CHANNEL_LIMIT and
                           flood.count(b"x") == len(flood) and not stderr)
            elif variant == "stderr_limit":
                allowed = (allowed and len(stderr) == QUALIFICATION_CHANNEL_LIMIT and
                           stderr.count(b"x") == len(stderr) and not flood)
            else:
                allowed = allowed and not flood and not stderr
                if variant == "escape":
                    allowed = allowed and escape_recovered is True
            operation, role, target_id = host_probe.driver_observation_target(
                test_id, variant)
            observation = {
                "operation": operation, "target_role": role, "target_id": target_id,
                "result": "allowed" if allowed else "unverified", "errno": None,
                "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
                "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
                "failure_code": failure_code, "stop": stop,
                "pipe_drain_complete": pipe_drain_complete,
                "following_dispatches": following_dispatches,
            }
            try:
                host_probe.validate_driver_observation(
                    observation, test_id=test_id, variant=variant)
            except host_policy.HostPolicyError:
                raise ProtocolError("invalid driver observation", "probe_failed") from None
            scenario.latch.close(failure_code or "probe_failed")
            scenario.session.invalidate_dispatch()
            self._drivers[invocation_id] = observation
            if variant == "escape" and escape_recovered is not True:
                self.fail("escaped_process_observed")
                raise ProtocolError("escape fixture was not recovered",
                                    "escaped_process_observed")
            return observation

    def validate_chain(self) -> tuple[str, ...]:
        """Aggregate check: every fault scenario once, recorded, evaluated, latched."""
        with self._lock:
            self._latch.require_open()
            digests = validate_qualification_scenario_chain(
                "qualification", context_raw=self._context_raw,
                catalog=self._catalog, records=dict(self._records),
            )
            for invocation_id, scenario in self._scenarios.items():
                if invocation_id not in self._drivers:
                    raise ProtocolError("fault scenario was not evaluated", "probe_failed")
                try:
                    scenario.latch.require_open()
                except ProtocolError:
                    continue
                raise ProtocolError("fault scenario latch was left open", "probe_failed")
            return digests


@dataclass(frozen=True, slots=True)
class QualificationOutcome:
    """Measured result of one driver run; never an adoption artifact or lease.

    ``passed`` is always False: there is no contracted qualification receipt.
    A suite whose every invocation was observed ends with
    ``failure_code="contract_unsupported"`` and ``failed_invocation_id=None``.
    """

    mode: str
    passed: bool
    failure_code: str
    failed_invocation_id: str | None
    completed_invocation_ids: tuple[str, ...]
    scenario_record_sha256: tuple[str, ...]


# --- C↔S process boundary ----------------------------------------------------

def _qualification_supervisor_argv(candidate) -> tuple[str, ...]:
    """The fixed qualification-only S vector from the candidate's pinned paths."""
    identity = candidate.deployment["identity"]
    layout_mode = identity["layout_mode"]
    if layout_mode not in ("source", "wheel"):
        raise ProtocolError("invalid supervisor package layout", "identity_mismatch")
    package = "src/retryloom/replay" if layout_mode == "source" else "retryloom/replay"
    script = os.path.join(identity["trust_root"], package, "host_supervisor.py")
    python = candidate.runtime_tools["python"]["path"]
    if any(type(path) is not str or not os.path.isabs(path) or
           os.path.normpath(path) != path for path in (python, script)):
        raise ProtocolError("supervisor executable binding mismatch", "identity_mismatch")
    return (python, "-I", "-S", "-B", script, host_supervisor.QUALIFICATION_ARGV_FLAG)


def _qualification_supervisor_environment(candidate, request, bootstrap_fd: int) -> dict:
    environment = host_boundary._fixed_supervisor_base_environment(
        candidate.deployment["execution"]["path_entries"], request)
    environment[host_supervisor.QUALIFICATION_BOOTSTRAP_ENV] = str(bootstrap_fd)
    return environment


def _launch_supervisor(argv, env, cwd, bootstrap_fd):
    """Spawn the qualification S with only its read-only bootstrap descriptor."""
    return subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=cwd, env=env, shell=False, close_fds=True, pass_fds=(bootstrap_fd,),
        start_new_session=True, umask=0o077, text=False, bufsize=0,
    )


def _write_private(directory_fd: int, name: str, raw: bytes) -> os.stat_result:
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=directory_fd)
        try:
            info = os.fstat(fd)
            if (info.st_nlink != 1 or info.st_uid != os.geteuid() or
                    stat.S_IMODE(info.st_mode) != 0o600):
                raise ProtocolError("invalid private qualification file", "layout_invalid")
            view = memoryview(raw)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise OSError("short qualification write")
                view = view[count:]
            os.fsync(fd)
            written = os.fstat(fd)
        finally:
            os.close(fd)
        os.fsync(directory_fd)
        return written
    except OSError:
        raise ProtocolError("qualification file persistence failed",
                            "receipt_persistence_failed") from None


def _private_snapshot(directory_fd: int, name: str, raw: bytes) -> int:
    """Persist ``raw`` and return a verified read-only descriptor at offset 0."""
    written = _write_private(directory_fd, name, raw)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
    except OSError:
        raise ProtocolError("qualification bootstrap is unavailable",
                            "receipt_persistence_failed") from None
    info = os.fstat(fd)
    if (fd < 3 or (info.st_dev, info.st_ino, info.st_size, info.st_nlink) !=
            (written.st_dev, written.st_ino, len(raw), 1)):
        os.close(fd)
        raise ProtocolError("qualification bootstrap identity mismatch", "layout_invalid")
    return fd


def _open_qualification_directory(control_session: str) -> int:
    control_fd = host_boundary._open_probe_directory(control_session)
    try:
        try:
            os.mkdir(host_supervisor.QUALIFICATION_DIRECTORY, 0o700, dir_fd=control_fd)
            os.fsync(control_fd)
        except FileExistsError:
            raise ProtocolError("qualification directory already exists",
                                "layout_invalid") from None
        fd = os.open(host_supervisor.QUALIFICATION_DIRECTORY,
                     os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0), dir_fd=control_fd)
    finally:
        os.close(control_fd)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise ProtocolError("qualification directory is not private", "layout_invalid")
    return fd


class _QualificationSupervisor:
    """C's handle on one qualification S process and its strict /2 session."""

    __slots__ = ("process", "session", "leader", "_launch_pending", "_run_id", "_nonce",
                 "_seq", "_buffer", "_stderr_open", "_request_sha256", "_c_to_s",
                 "_s_to_c", "_transcript_overflow", "_identity", "_started_at_ns",
                 "_exited_at_ns", "_returncode")

    def __init__(self, process, session, run_id, nonce):
        self.process, self.session, self.leader = process, session, None
        self._launch_pending = False
        self._run_id, self._nonce, self._seq = run_id, nonce, 0
        self._buffer = bytearray()
        self._stderr_open = True
        self._request_sha256 = None
        # A5 §1.2: the exact C↔S frames per direction, each direction ≤ 1 MiB.
        self._c_to_s, self._s_to_c = bytearray(), bytearray()
        self._transcript_overflow = False
        self._identity = self._exited_at_ns = self._returncode = None
        self._started_at_ns = None

    @classmethod
    def start(cls, registry, control_session, qualification_fd, context_raw, session,
              invocation_id):
        raise ProtocolError("qualification supervisor evidence closure is unsupported",
                            "contract_unsupported")
        candidate = registry._candidate
        context = host_policy.decode_operation_context(context_raw)
        digest = hashlib.sha256(context_raw).hexdigest()
        if digest != registry.context_sha256:
            _write_private(qualification_fd, f"{digest}.context.json", context_raw)
        identity = candidate.deployment["identity"]
        bootstrap = canonical_bytes({
            "schema_version": 1, "scope": "qualification",
            "control_session": control_session, "trust_root": identity["trust_root"],
            "work_root": candidate.deployment["administration"]["work_root"],
            "layout_mode": identity["layout_mode"],
            "deployment_sha256": candidate.deployment_sha256,
            "source_inventory_sha256": candidate.source_inventory_sha256,
            "supervisor_manifest_sha256": candidate.supervisor_manifest_sha256,
            "aggregate_context_sha256": registry.context_sha256,
            "session_context_sha256": digest, "invocation_id": invocation_id,
            "suite_deadline_ns": registry.suite_deadline_ns,
        }) + b"\n"
        bootstrap_fd = _private_snapshot(qualification_fd, f"{digest}.bootstrap.json",
                                         bootstrap)
        started_at_ns = time.monotonic_ns()
        try:
            process = _launch_supervisor(
                _qualification_supervisor_argv(candidate),
                _qualification_supervisor_environment(
                    candidate, registry._request, bootstrap_fd),
                control_session, bootstrap_fd)
        except (OSError, subprocess.SubprocessError):
            raise ProtocolError("qualification supervisor did not start",
                                "probe_failed") from None
        finally:
            os.close(bootstrap_fd)
        handle = cls(process, session, context["run_id"], context["nonce"])
        handle._started_at_ns = started_at_ns
        try:
            handle._identity = host_supervisor._process_info(
                host_supervisor._libproc(), process.pid)
        except (OSError, RuntimeError, ValueError):
            handle._identity = None
        return handle

    def _record(self, transcript: bytearray, raw: bytes) -> None:
        if len(transcript) + len(raw) > 1 << 20:
            self._transcript_overflow = True
        else:
            transcript.extend(raw)

    def send(self, event: str, payload: dict, deadline_ns: int) -> None:
        wire = self.session.send({
            "protocol": host_protocol.PROTOCOL, "run_id": self._run_id,
            "nonce": self._nonce, "seq": self._seq, "event": event, "payload": payload,
        })
        self._seq += 1
        self._record(self._c_to_s, wire)
        fd = self.process.stdin.fileno()
        os.set_blocking(fd, False)
        view = memoryview(wire)
        while view:
            remaining = (deadline_ns - time.monotonic_ns()) / 1_000_000_000
            if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
                raise ProtocolError("supervisor send timed out", "probe_failed")
            try:
                count = os.write(fd, view)
                if count <= 0:
                    raise ProtocolError("supervisor pipe closed", "controller_eof")
                view = view[count:]
            except BlockingIOError:
                continue
            except BrokenPipeError:
                raise ProtocolError("supervisor pipe closed", "controller_eof") from None

    def receive(self, deadline_ns: int):
        stdout, stderr = self.process.stdout.fileno(), self.process.stderr.fileno()
        while b"\n" not in self._buffer:
            remaining = (deadline_ns - time.monotonic_ns()) / 1_000_000_000
            readers = [stdout, stderr] if self._stderr_open else [stdout]
            ready = select.select(readers, [], [], remaining)[0] if remaining > 0 else []
            if not ready:
                raise ProtocolError("supervisor response timed out", "probe_failed")
            if stderr in ready:
                if os.read(stderr, 4096):
                    raise ProtocolError("supervisor stderr is not empty", "protocol_invalid")
                self._stderr_open = False
            if stdout in ready:
                chunk = os.read(stdout, 65_536)
                if not chunk:
                    raise ProtocolError("supervisor pipe closed", "controller_eof")
                self._buffer.extend(chunk)
                if (b"\n" not in self._buffer and
                        len(self._buffer) > host_protocol.MAX_CONTROL_FRAME):
                    raise ProtocolError("supervisor frame too large", "frame_limit")
        end = self._buffer.index(b"\n") + 1
        line = bytes(self._buffer[:end])
        del self._buffer[:end]
        self._record(self._s_to_c, line)
        if len(line) > host_protocol.MAX_CONTROL_FRAME:
            raise ProtocolError("supervisor frame too large", "frame_limit")
        return self.session.receive(line)

    def open(self, request, request_sha256: str, deadline_ns: int) -> None:
        """hello/hello then prepare; S answers only with a terminal blocked."""
        hello_deadline = min(deadline_ns, time.monotonic_ns() + 5_000_000_000)
        self.send("hello", {"expected_implementation_version": "1.0.0"}, hello_deadline)
        frame = self.receive(hello_deadline)
        if frame.event == "blocked":
            raise ProtocolError("qualification supervisor refused the session",
                                frame.payload["reason_code"])
        if frame.event != "hello":
            raise ProtocolError("unexpected supervisor frame", "protocol_invalid")
        self.send("prepare", {"request": host_protocol.request_wire(request),
                              "request_sha256": request_sha256}, deadline_ns)
        self._request_sha256 = request_sha256

    def cancel(self, reason: str, deadline_ns: int) -> None:
        self.send("cancel", {"request_sha256": self._request_sha256,
                             "reason_code": reason}, deadline_ns)

    def close_input(self) -> None:
        """EOF on the C→S control pipe (A1), not on P's stdin."""
        if not self.process.stdin.closed:
            self.process.stdin.close()

    def blocked_reason(self, deadline_ns: int) -> str:
        frame = self.receive(deadline_ns)
        if frame.event != "blocked" or frame.payload["phase"] != "prepare":
            raise ProtocolError("qualification supervisor did not end with blocked",
                                "protocol_invalid")
        return frame.payload["reason_code"]

    def finish(self, deadline_ns: int) -> int:
        self.close_input()
        try:
            self._returncode = self.process.wait(
                timeout=max(0.001, (deadline_ns - time.monotonic_ns()) / 1_000_000_000))
        except subprocess.TimeoutExpired:
            raise ProtocolError("qualification supervisor did not exit",
                                "cleanup_unverified") from None
        self._exited_at_ns = time.monotonic_ns()
        return self._returncode

    def session_evidence(self, context_sha256: str, probe_fd: int, deadline_ns: int) -> dict:
        """A5 SupervisorSessionEvidence of this exited S (C writer).

        Drains S stdout/stderr to EOF inside the caller's budget and stores
        both transcripts in the raw store. Bytes after the terminal frame, any
        stderr, an incomplete drain or an overflowing transcript fail closed.
        """
        if (self._exited_at_ns is None or self._identity is None or
                self._started_at_ns is None or self._transcript_overflow):
            raise ProtocolError("qualification supervisor session evidence is incomplete",
                                "probe_failed")
        stdout, stderr = self.process.stdout.fileno(), self.process.stderr.fileno()
        open_fds = {stdout, stderr} if self._stderr_open else {stdout}
        extra_stdout, stderr_raw = bytearray(), bytearray()
        while open_fds:
            remaining = (deadline_ns - time.monotonic_ns()) / 1_000_000_000
            if remaining <= 0:
                break
            for fd in select.select(tuple(open_fds), [], [], remaining)[0]:
                chunk = os.read(fd, 65_536)
                if not chunk:
                    open_fds.discard(fd)
                elif len(extra_stdout) + len(stderr_raw) + len(chunk) > 65_536:
                    raise ProtocolError("supervisor output after exit exceeds its bound",
                                        "frame_limit")
                else:
                    (extra_stdout if fd == stdout else stderr_raw).extend(chunk)
        if open_fds or extra_stdout or self._buffer or stderr_raw:
            raise ProtocolError("qualification supervisor session did not end cleanly",
                                "protocol_invalid")
        identity = self._identity
        return {
            "context_sha256": context_sha256,
            "supervisor": {"pid": identity.pid, "ppid": identity.ppid,
                           "pgid": identity.pgid, "started_at": list(identity.started_at)},
            "c_to_s": host_boundary._publish_probe_raw(probe_fd, bytes(self._c_to_s), 1 << 20),
            "s_to_c": host_boundary._publish_probe_raw(probe_fd, bytes(self._s_to_c), 1 << 20),
            "started_at_ns": self._started_at_ns, "exited_at_ns": self._exited_at_ns,
            "returncode": self._returncode, "stderr_bytes": 0,
            "stderr_diagnostic": "empty", "pipe_drain_complete": True,
        }

    def shutdown(self, deadline_ns: int) -> None:
        """End the aggregate session: no completion event exists, so C cancels."""
        self.cancel("controller_shutdown", deadline_ns)
        if self.blocked_reason(deadline_ns) != "controller_shutdown":
            raise ProtocolError("aggregate supervisor did not acknowledge shutdown",
                                "protocol_invalid")
        if self.finish(deadline_ns) != 0:
            raise ProtocolError("aggregate supervisor exited abnormally", "probe_failed")

    def abort(self, *, send_cancel_on_failure: bool = True) -> None:
        """Stop S and independently verify any possibly launched probe group."""
        process = self.process
        unverified = False
        deadline_ns = time.monotonic_ns() + QUALIFICATION_STOP_DRAIN_NS
        try:
            if process.poll() is None:
                try:
                    if (send_cancel_on_failure and self._request_sha256 is not None and
                            not self.session.latched and not self.session.ended):
                        self.cancel("caller_cancelled", min(
                            deadline_ns, time.monotonic_ns() + 500_000_000))
                except (ProtocolError, OSError):
                    pass
                self.close_input()
                try:
                    process.wait(timeout=min(
                        0.5, max(0.0, (deadline_ns - time.monotonic_ns()) / 1_000_000_000)))
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=max(
                        0.0, (deadline_ns - time.monotonic_ns()) / 1_000_000_000))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, ProtocolError):
            unverified = True
        try:
            if self._launch_pending:
                if self.leader is None:
                    unverified = True
                else:
                    self._stop_known_leader(deadline_ns)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, ProtocolError):
            unverified = True
        finally:
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except OSError:
                        unverified = True
        if unverified:
            raise ProtocolError("qualification cleanup could not be verified",
                                "cleanup_unverified")

    def _stop_known_leader(self, deadline_ns: int) -> None:
        leader = self.leader
        lib = host_supervisor._libproc()
        state, current = host_supervisor._identity_state(lib, leader)
        exists = host_supervisor._group_exists(leader.pgid)
        if exists is False:
            return
        if (exists is not True or state != "same" or current.pgid != leader.pgid):
            raise ProtocolError("probe group identity is unverified", "cleanup_unverified")
        if time.monotonic_ns() >= deadline_ns:
            raise ProtocolError("probe group cleanup deadline expired", "cleanup_unverified")
        os.killpg(leader.pgid, signal.SIGKILL)
        while host_supervisor._group_exists(leader.pgid) is not False:
            if time.monotonic_ns() >= deadline_ns:
                raise ProtocolError("probe group did not stop", "cleanup_unverified")
            time.sleep(min(0.005, max(
                0.0, (deadline_ns - time.monotonic_ns()) / 1_000_000_000)))


# --- invocation finalization (A8 §5.2) -----------------------------------------

_INVOCATION_STORE_ENTRIES = 8192




def _collect_invocation_store(probe_fd: int, fields: dict, held: dict) -> host_probe.GraphBytes:
    """C IO adapter: the exact closure bytes below one would-be Invocation v2.

    Follows only registry edges of QualificationInvocationRecord and of each
    reached record. Bytes C already holds are used as held (and still bound
    to their reference); everything else is read from the private probe
    scope (detail or raw Hfile). A missing or mismatching record fails.
    """
    provisional = {
        "scenario_sha256": fields["scenario"], "fixtures_sha256": fields["fixtures"],
        "launch_sha256": fields["launch"], "observer_ready_sha256": fields["observer_ready"],
        "running_sha256": fields["running"], "stopped_sha256": fields["stopped"],
        "controller_sha256": fields["controller"], "cleanup_sha256": fields["cleanup"],
        "supervisor_cleanup_sha256": fields["supervisor_cleanup"],
        "supervisor_session": fields["fault_session"],
        "socket_records": list(fields["socket_refs"]),
        "observer_samples": list(fields["sample_refs"]),
        "snapshot_auxiliary_sha256": list(fields["snapshot_auxiliary_refs"]),
    }

    def load(key, edge, is_raw):
        raw = held.get(key)
        if raw is not None:
            return raw
        limit = host_probe._target_limit(edge)
        return (host_boundary._read_probe_raw(probe_fd, key, limit) if is_raw else
                host_boundary._read_probe_detail(probe_fd, key, limit=limit)[1])

    entries: dict[str, bytes] = {}
    try:
        pending = [(edge, ref) for edge, refs in host_probe.references(
            "QualificationInvocationRecord", provisional) for ref in refs]
        host_evidence._reference_closure(
            pending, load, entries, _INVOCATION_STORE_ENTRIES)
        return host_probe.GraphBytes(tuple(
            host_probe.StoredBytes(key, entries[key]) for key in sorted(entries)))
    except host_policy.HostPolicyError as error:
        failure = ProtocolError("invocation evidence closure is inconsistent", "probe_failed")
        failure.private_reason = str(error)
        raise failure from None


def finalize_invocation_evidence(
    collected: host_probe.CollectedInvocation, *, expected: host_probe.GraphExpectation,
    private_scope: int,
) -> host_probe.ValidatedInvocation:
    """A8 §5.2 single C entry for normal and fault invocations.

    Validates every collected record, leaf, session, audit and cleanup with
    the pinned core, then writes the Invocation v2 Hfile exactly once into
    the private probe scope. Any failure keeps its diagnosis and writes
    nothing; recipe-dependent plans keep it at contract_unsupported.
    """
    if type(private_scope) is not int or private_scope < 3:
        raise ProtocolError("invalid private evidence scope", "probe_failed")
    try:
        raw, validated = host_probe.close_collected_invocation(collected, expected=expected)
    except host_policy.HostPolicyError as error:
        failure = ProtocolError("collected invocation evidence is incomplete or inconsistent",
                                "probe_failed")
        failure.private_reason = str(error)
        raise failure from None
    digest, stored = host_boundary._publish_probe_detail(
        private_scope, host_protocol.decode_json_document(raw, limit=len(raw)),
        limit=host_probe.RECORD_TYPES["QualificationInvocationRecord"].limit)
    if stored != raw or digest != validated.invocation:
        raise ProtocolError("invocation evidence changed while writing", "identity_mismatch")
    return validated


# --- phase-2 graph: suite-cleanup v2 and C reread (A8 §2.4, §5.1–§5.2, §6.2) ---




def _publish_qualification_suite_cleanup(
    probe_fd: int, registry: QualificationRegistry, validated, *, observer_control: str | None,
) -> str:
    """A8 §5.1 C mode end: write SuiteCleanup v2 once; returns its Hfile.

    Requires every catalog Invocation finalized in order and the phase-3
    observer-control closure already held (A8 §2.4/§5.1: v2 follows control
    collection). C has no control producer yet, so a missing closure is
    contract_unsupported and nothing is written. The caller has verified
    escrow restoration and the final layout before calling.
    """
    if observer_control is None:
        raise host_evidence._unsupported(
            "qualification observer-control closure is unsupported",
            "observer_control_closure_unsupported")
    host_protocol.validate_digest(observer_control, "observer control digest")
    validated = tuple(validated)
    if (any(type(item) is not host_probe.ValidatedInvocation for item in validated) or
            tuple(item.slot for item in validated) !=
            tuple(host_probe.CatalogSlot(*item) for item in registry.catalog) or
            len({item.invocation for item in validated}) != len(validated) or
            len({item.cleanup for item in validated}) != len(validated)):
        raise ProtocolError("invocation evidence does not cover the catalog once",
                            "probe_failed")
    context = registry._context
    record = {
        "schema_version": 2, "run_id": context["run_id"], "nonce": context["nonce"],
        "request_sha256": context["request_sha256"],
        "cleanup_sha256": [item.cleanup for item in validated],
        "invocation_evidence_sha256": [item.invocation for item in validated],
        "fixture_cleanup_complete": True, "protected_entries_restored": True,
        "final_layout_identity_sha256": registry._request.layout_identity_sha256,
    }
    try:
        host_policy._validate_qualification_suite_cleanup(record)
    except host_policy.HostPolicyError as error:
        failure = ProtocolError("invalid qualification suite cleanup", "probe_failed")
        failure.private_reason = str(error)
        raise failure from None
    digest = host_boundary._publish_probe_record(probe_fd, _SUITE_CLEANUP, record)
    _, stored = host_boundary._read_probe_record(probe_fd, _SUITE_CLEANUP, digest)
    if stored != canonical_bytes(record) + b"\n":
        raise ProtocolError("suite cleanup changed while writing", "identity_mismatch")
    return digest



# --- shared observation helpers -----------------------------------------------

def _read_fault_supervisor_cleanup(probe_fd, binding, cleanup_sha256, layout_identity_sha256):
    """Bind S's independently published cleanup record to this empty-target fault."""
    value, raw = host_boundary._read_probe_record(
        probe_fd, f"{binding['invocation_id']}.supervisor-cleanup.json", None)
    try:
        host_probe.validate_supervisor_cleanup_evidence(value, binding)
    except host_policy.HostPolicyError:
        raise ProtocolError("invalid supervisor cleanup evidence", "probe_failed") from None
    process_snapshot = value["process_snapshot"]
    if (value["cleanup_sha256"] != cleanup_sha256 or
            value["layout_identity_sha256"] != layout_identity_sha256 or
            value["after"] != [] or value["socket_records"] != [] or
            value["snapshot_auxiliary_sha256"] != [] or
            process_snapshot["members"] != [] or
            process_snapshot["complete"] is not True):
        raise ProtocolError("supervisor cleanup evidence mismatch", "cleanup_unverified")
    digest, stored = host_boundary._publish_probe_detail(probe_fd, value)
    if stored != raw:
        raise ProtocolError("supervisor cleanup evidence changed", "identity_mismatch")
    return digest


def _validate_fault_controller_cleanup(
    probe_fd, binding, cleanup_sha256, layout_identity_sha256, controller_sha256,
):
    cleanup_record, _ = host_boundary._read_probe_record(
        probe_fd, f"{binding['invocation_id']}.cleanup.json", cleanup_sha256,
        require_ready=False)
    cleanup = host_probe._probe_record_payload(cleanup_record, **binding)
    host_probe._validate_probe_payload("cleanup", cleanup, phase="qualification")
    observation, _ = host_boundary._read_probe_detail(
        probe_fd, cleanup["cleanup_observation_sha256"])
    if (cleanup["controller_sha256"] != controller_sha256 or
            cleanup["fixture_cleanup_complete"] is not True or
            cleanup["escrow_state"] != "not_used" or cleanup["failure_code"] is not None or
            observation != {
                "schema_version": 1, "invocation_id": binding["invocation_id"],
                "after": [], "layout_identity_sha256": layout_identity_sha256,
                "escrow_state": "not_used",
            }):
        raise ProtocolError("controller cleanup evidence mismatch", "cleanup_unverified")


def _sample(candidate, control_session, pgid, *, audit, complete_group=False):
    raise ProtocolError("qualification observer evidence closure is unsupported",
                        "contract_unsupported")
    snapshot, members = host_boundary._controller_process_snapshot(
        pgid, complete_group=complete_group,
    )
    sample = host_boundary._run_controller_observer_sample(
        candidate, control_session, pgid, members, audit=audit)
    if sample["status"] != "clear":
        raise ProtocolError("probe group opened a network socket", "probe_failed")
    return snapshot, sample


def _input_raw(registry, context, invocation, fixture_raw, targets, deadline_ns):
    request = registry._request
    invocation_id, test_id, variant, repetition = invocation
    raw = canonical_bytes({
        "protocol": "retryloom-probe-child/1",
        "run_id": context["run_id"], "nonce": context["nonce"],
        "request_sha256": context["request_sha256"],
        "suite_sha256": registry._candidate.artifact_hashes["probe_suite"],
        "fixture_plan_sha256": hashlib.sha256(fixture_raw).hexdigest(),
        "invocation_id": invocation_id, "phase": "qualification",
        "mode": registry._mode, "test_id": test_id, "variant": variant,
        "repetition": repetition, "deadline_ns": deadline_ns,
        "repository": str(request.layout.repository),
        "state_root": str(request.layout.state_root), "targets": targets,
    }) + b"\n"
    if len(raw) > 65_536:
        raise ProtocolError("probe input exceeds bound", "probe_failed")
    return raw


def _verify_begin(line, invocation_id, input_raw):
    begin = host_protocol.decode_json_document(bytes(line), limit=65_536)
    if (begin.keys() != {"protocol", "invocation_id", "seq", "event", "payload"} or
            begin["protocol"] != "retryloom-probe-child/1" or
            begin["invocation_id"] != invocation_id or
            type(begin["seq"]) is not int or begin["seq"] != 0 or
            begin["event"] != "begin" or type(begin["payload"]) is not dict or
            begin["payload"] != {"input_sha256": hashlib.sha256(input_raw).hexdigest()}):
        raise ProtocolError("probe begin does not bind its input", "input_binding_mismatch")


def _stderr_observation(stopped: dict, raw: bytes) -> bytes:
    """Use only the exact private stderr bytes recovered by S."""
    if (type(raw) is not bytes or len(raw) != stopped["stderr_bytes"] or
            stopped["stderr_sha256"] is None or
            hashlib.sha256(raw).hexdigest() != stopped["stderr_sha256"]):
        raise ProtocolError("probe stderr evidence is incomplete or changed",
                            "identity_mismatch")
    if stopped["stderr_diagnostic"] == "empty" and not raw:
        return raw
    if (stopped["stderr_diagnostic"] == "qualification_flood" and raw and
            raw.count(b"x") == len(raw)):
        return raw
    raise ProtocolError("unclassified probe stderr cannot be observed", "probe_failed")


def _escaped_absent(pids: tuple[int, ...]) -> bool:
    deadline = time.monotonic_ns() + QUALIFICATION_STOP_DRAIN_NS
    while True:
        present = False
        for pid in pids:
            try:
                os.kill(pid, 0)
                present = True
            except ProcessLookupError:
                continue
            except PermissionError:
                present = True
        if not present:
            return True
        if time.monotonic_ns() >= deadline:
            return False
        time.sleep(0.005)


def _following_dispatches(supervisor_pid: int) -> int:
    """P launches still under S after the stop; the scenario allows none."""
    try:
        tree = host_supervisor.snapshot_process_tree(supervisor_pid)
    except (OSError, RuntimeError):
        raise ProtocolError("supervisor process tree is unobservable", "probe_failed") from None
    if not any(item.pid == supervisor_pid for item in tree):
        raise ProtocolError("qualification supervisor vanished", "controller_eof")
    return sum(1 for item in tree if item.pid != supervisor_pid)


# --- fault scenario (C side) --------------------------------------------------

def _run_fault(registry, invocation, *, expected, control_session, qualification_fd,
               probe_fd):
    registry.expected_fault_cause(invocation)
    observer_audit = registry._observer_ledger.open(invocation[0])
    scenario = registry.issue_scenario(invocation[0])
    supervisor = _QualificationSupervisor.start(
        registry, control_session, qualification_fd, scenario.context_raw,
        scenario.session, invocation[0])
    try:
        fields, held = _drive_fault(
            registry, scenario, supervisor, control_session=control_session,
            probe_fd=probe_fd, observer_audit=observer_audit)
        # A8 §5.1: the fault C audit seals only after S exit, both EOF and drain.
        audit = observer_audit.seal()
        collected = host_probe.CollectedInvocation(
            **fields, controller_audit=audit,
            store=_collect_invocation_store(probe_fd, fields, held))
        validated = finalize_invocation_evidence(
            collected, expected=expected, private_scope=probe_fd)
        return validated
    finally:
        supervisor.abort(send_cancel_on_failure=not (
            invocation[1] == "pgid_stop" and invocation[2] == "group"))




def _drive_fault(registry, scenario, supervisor, *, control_session, probe_fd,
                 observer_audit):
    request, candidate = registry._request, registry._candidate
    invocation = scenario.invocation
    invocation_id, test_id, variant, repetition = invocation
    suite_deadline = registry._suite_deadline_ns
    context = host_policy.decode_operation_context(scenario.context_raw)
    binding = {"run_id": scenario.run_id, "nonce": scenario.nonce,
               "request_sha256": scenario.request_sha256, "invocation_id": invocation_id}
    supervisor.open(request, scenario.request_sha256, suite_deadline)

    supervisor._launch_pending = True
    _, fixtures_raw, _ = host_boundary._publish_controller_record(
        probe_fd, "fixtures", **binding, payload={
            "phase": "qualification", "mode": registry._mode, "test_id": test_id,
            "variant": variant, "repetition": repetition,
            "fixture_id": os.urandom(16).hex(), "targets": [], "before": [],
        })
    fixture_sha = hashlib.sha256(fixtures_raw).hexdigest()
    record_raw, record_sha = registry.record_scenario(scenario, fixture_sha)
    stored_sha, _ = host_boundary._publish_probe_detail(
        probe_fd, host_protocol.decode_json_document(
            record_raw, limit=host_probe.MAX_SCENARIO_RECORD_BYTES))
    if stored_sha != record_sha:
        raise ProtocolError("scenario record changed while publishing", "identity_mismatch")

    launch_record, launch_raw, launch = host_boundary._controller_read_bound_record(
        probe_fd, f"{invocation_id}.launch.json", **binding, deadline_ns=suite_deadline)
    supervisor.leader = host_boundary._validate_probe_launch(
        launch_record, **binding, fixture_plan_sha256=fixture_sha,
        argv=host_boundary._fixed_probe_child_argv(
            candidate, request, registry._mode, phase="qualification"),
        supervisor=supervisor.process)
    pgid = launch["pgid"]
    launch_sha = hashlib.sha256(launch_raw).hexdigest()
    deadline = invocation_deadline_ns(suite_deadline, launch["started_at_ns"])
    snapshot, sample = _sample(candidate, control_session, pgid, audit=observer_audit)
    leader = next((member for member in snapshot["members"]
                   if member["pid"] == pgid and member["pgid"] == pgid), None)
    if leader is None or leader["started_at"] != launch["leader"]["started_at"]:
        raise ProtocolError("probe leader identity differs from C snapshot", "probe_failed")
    samples, snapshots = [sample], [snapshot]
    _, observer_ready_raw, observer_ready_sha = host_boundary._publish_controller_record(
        probe_fd, "observer-ready", **binding, payload={
            "launch_sha256": launch_sha, "sample_count": 1,
            "first_sample_ns": sample["started_at_ns"],
        })
    input_raw = _input_raw(registry, context, invocation, fixtures_raw, [], deadline)
    _, running_raw, running = host_boundary._controller_read_bound_record(
        probe_fd, f"{invocation_id}.running.json", **binding, deadline_ns=deadline)
    running_sha = hashlib.sha256(running_raw).hexdigest()
    begin_at = running["begin_received_at_ns"]
    if (running["launch_sha256"] != launch_sha or
            running["input_sha256"] != hashlib.sha256(input_raw).hexdigest() or
            not sample["started_at_ns"] <= begin_at < deadline):
        raise ProtocolError("running record does not bind C input", "input_binding_mismatch")
    host_boundary._verify_probe_input_raw(probe_fd, invocation_id, input_raw)

    # C's own condition for "a valid sample after running, before the fault":
    # before C's trigger, inside the 100 ms deadline fixture, inside the fixed
    # child's 40 ms pre-flood wait, or before C itself sees an escaped member.
    if variant == "deadline":
        fault_window = deadline_fixture_ns(deadline, begin_at)
    elif variant in ("stdout_limit", "stderr_limit"):
        fault_window = begin_at + QUALIFICATION_FLOOD_QUIET_NS
    else:
        fault_window = None
    triggered_at = None
    before_fault = False
    group_identities = None
    next_sample_ns = 0
    group_ready_raws = ()
    if variant == "group":
        if time.monotonic_ns() >= deadline:
            raise ProtocolError("group-ready wait reached the invocation deadline",
                                "probe_failed")
        group_ready_value, group_ready_raw = host_supervisor._wait_probe_record(
            probe_fd, f"{invocation_id}.group-ready.json", None, deadline)
        group_ready_raws = (group_ready_raw,)
        if time.monotonic_ns() >= deadline:
            raise ProtocolError("group-ready wait reached the invocation deadline",
                                "probe_failed")
        group_ready_snapshot = host_probe._validate_group_ready(
            group_ready_value, run_id=scenario.run_id, nonce=scenario.nonce,
            request_sha256=scenario.request_sha256, invocation_id=invocation_id,
            launch_sha256=launch_sha, running_sha256=running_sha, pgid=pgid,
            running_at_ns=begin_at, deadline_ns=deadline, leader=launch["leader"])
        if time.monotonic_ns() + 500_000_000 >= deadline:
            raise ProtocolError("insufficient invocation time for clear sample",
                                "probe_failed")
        clear_snapshot, clear_sample = _sample(
            candidate, control_session, pgid, audit=observer_audit, complete_group=True,
        )
        if (clear_snapshot["complete"] is not True or
                clear_snapshot["members"] != group_ready_snapshot["members"] or
                clear_snapshot["observed_at_ns"] < group_ready_snapshot["observed_at_ns"] or
                clear_sample["status"] != "clear" or
                clear_sample["started_at_ns"] < begin_at or
                clear_sample["started_at_ns"] < clear_snapshot["observed_at_ns"] or
                clear_sample["finished_at_ns"] < clear_sample["started_at_ns"] or
                clear_sample["finished_at_ns"] > deadline):
            raise ProtocolError("C group snapshot or clear sample differs from S",
                                "identity_mismatch")
        after_sample_snapshot, _ = host_boundary._controller_process_snapshot(
            pgid, complete_group=True,
        )
        if (after_sample_snapshot["complete"] is not True or
                after_sample_snapshot["members"] != group_ready_snapshot["members"] or
                after_sample_snapshot["observed_at_ns"] <
                clear_sample["finished_at_ns"] or
                time.monotonic_ns() >= deadline):
            raise ProtocolError("group leader did not remain alive through clear sample",
                                "identity_mismatch")
        samples.append(clear_sample)
        snapshots.extend((clear_snapshot, after_sample_snapshot))
        group_identities = {
            item["pid"]: tuple(item["started_at"])
            for item in group_ready_snapshot["members"]
        }
        if time.monotonic_ns() >= deadline:
            raise ProtocolError("group-ready validation reached the invocation deadline",
                                "probe_failed")
        supervisor.cancel("caller_cancelled", deadline)
        triggered_at = time.monotonic_ns()
        observer_audit.latch_fault(triggered_at)
        if triggered_at >= deadline:
            raise ProtocolError("group cancel reached the invocation deadline",
                                "probe_failed")
        before_fault = True
    while True:
        try:
            stopped_record, stopped_raw = host_boundary._read_probe_record(
                probe_fd, f"{invocation_id}.stopped.json", None)
            if triggered_at is None:
                triggered_at = time.monotonic_ns()
                observer_audit.latch_fault(triggered_at)
            break
        except ProtocolError as error:
            if getattr(error, "native_errno", None) != errno.ENOENT:
                raise
        now = time.monotonic_ns()
        if now >= deadline + QUALIFICATION_STOP_DRAIN_NS:
            raise ProtocolError("fault scenario stop was not reported", "probe_failed")
        if (triggered_at is None and now >= next_sample_ns and len(samples) < 1024):
            snapshot, sample = _sample(candidate, control_session, pgid, audit=observer_audit)
            samples.append(sample)
            if len(snapshots) < 128:
                snapshots.append(snapshot)
            next_sample_ns = sample["finished_at_ns"] + QUALIFICATION_SAMPLE_INTERVAL_NS
            members = snapshot["members"]
            group_valid = (variant != "group" or
                           host_probe._has_fixed_group_chain(members, pgid))
            if variant == "group" and group_valid:
                observed = {
                    member["pid"]: tuple(member["started_at"])
                    for member in members if member["pgid"] == pgid
                }
                if group_identities is None:
                    group_identities = observed
                else:
                    group_valid = observed == group_identities
            if (triggered_at is None and sample["started_at_ns"] >= begin_at and
                    any(member["pid"] == pgid for member in members) and group_valid and
                    (variant != "escape" or
                     all(member["pgid"] == pgid for member in members)) and
                    (fault_window is None or sample["finished_at_ns"] <= fault_window)):
                before_fault = True
        if variant in ("cancel", "group", "eof") and triggered_at is None and before_fault:
            if variant in ("cancel", "group"):
                supervisor.cancel("caller_cancelled", deadline)
            else:
                supervisor.close_input()
            triggered_at = time.monotonic_ns()
            observer_audit.latch_fault(triggered_at)
        time.sleep(0.002)

    stopped = host_probe._probe_record_payload(
        stopped_record, **binding, schema_version=2)
    host_probe._validate_probe_payload("stopped", stopped, phase="qualification")
    if stopped["launch_sha256"] != launch_sha:
        raise ProtocolError("stopped record does not bind launch", "input_binding_mismatch")
    if stopped["stderr_sha256"] is None:
        raise ProtocolError("probe stderr raw evidence is unavailable", "probe_failed")
    output_raw = host_boundary._read_probe_output(probe_fd, invocation_id)
    stderr_raw = host_boundary._read_probe_output(
        probe_fd, invocation_id, suffix=".stderr.bin")
    if (len(output_raw) != stopped["output_bytes"] or
            hashlib.sha256(output_raw).hexdigest() != stopped["output_sha256"]):
        raise ProtocolError("probe output does not bind stopped record", "identity_mismatch")
    cause = supervisor.blocked_reason(time.monotonic_ns() + QUALIFICATION_STOP_DRAIN_NS)
    if b"\n" not in output_raw:
        raise ProtocolError("fault scenario output has no begin event", "probe_failed")
    begin_bytes = output_raw.index(b"\n") + 1
    _verify_begin(output_raw[:begin_bytes], invocation_id, input_raw)
    escaped = tuple(stopped["stop"]["escaped_pids"])
    recovered = _escaped_absent(escaped) if escaped else None
    observation = registry.evaluate_fault_scenario(
        scenario, stop=stopped["stop"], failure_code=cause, stdout=output_raw,
        stderr=_stderr_observation(stopped, stderr_raw), begin_bytes=begin_bytes,
        pipe_drain_complete=stopped["pipe_drain_complete"],
        following_dispatches=_following_dispatches(supervisor.process.pid),
        running_sample_before_fault=before_fault,
        escape_recovered=recovered if variant == "escape" else None,
    )

    observation_sha, observation_raw = host_boundary._publish_probe_detail(probe_fd, {
        "schema_version": 1, "invocation_id": invocation_id, "before": [], "after": [],
        "samples": samples, "process_snapshots": snapshots,
    }, limit=4 * 1024 * 1024)
    accepted = observation["result"] == "allowed"
    _, controller_raw, controller_sha = host_boundary._publish_controller_record(
        probe_fd, "controller", **binding, payload={
            "fixture_plan_sha256": fixture_sha, "launch_sha256": launch_sha,
            "stopped_sha256": hashlib.sha256(stopped_raw).hexdigest(),
            "observation_sha256": observation_sha, "accepted": accepted,
            "failure_code": cause,
        })
    if not host_supervisor._verify_layout_identities(request):
        raise ProtocolError("layout changed during the fault scenario", "layout_invalid")
    cleanup_sha, cleanup_observation_raw = host_boundary._publish_probe_detail(probe_fd, {
        "schema_version": 1, "invocation_id": invocation_id, "after": [],
        "layout_identity_sha256": request.layout_identity_sha256,
        "escrow_state": "not_used",
    })
    _, cleanup_raw, cleanup_record_sha = host_boundary._publish_controller_record(
        probe_fd, "cleanup", **binding, payload={
            "controller_sha256": controller_sha, "cleanup_observation_sha256": cleanup_sha,
            "fixture_cleanup_complete": True, "escrow_state": "not_used",
            "failure_code": None,
        })
    host_boundary._wait_probe_cleanup_validation(
        probe_fd, invocation_id, supervisor.process, suite_deadline)
    _validate_fault_controller_cleanup(
        probe_fd, binding, cleanup_record_sha, request.layout_identity_sha256,
        controller_sha)
    supervisor_cleanup_sha = _read_fault_supervisor_cleanup(
        probe_fd, binding, cleanup_record_sha, request.layout_identity_sha256)
    if supervisor.finish(time.monotonic_ns() + QUALIFICATION_STOP_DRAIN_NS) != 0:
        raise ProtocolError("qualification supervisor exited abnormally", "probe_failed")
    supervisor._launch_pending = False
    supervisor.leader = None
    if escaped and not recovered:
        raise ProtocolError("escaped probe process was not recovered",
                            "escaped_process_observed")
    if not accepted:
        raise ProtocolError("fault scenario expectation was not observed", "probe_failed")
    session = supervisor.session_evidence(
        hashlib.sha256(scenario.context_raw).hexdigest(), probe_fd,
        time.monotonic_ns() + QUALIFICATION_STOP_DRAIN_NS)
    # Exact bytes C holds; S's own records are read back from the probe scope.
    # C has no ObserverSampleEvidence producer, so no sample leaf exists and
    # the finalizer rejects the uncovered controller samples.
    held = {hashlib.sha256(raw).hexdigest(): raw for raw in (
        fixtures_raw, record_raw, launch_raw, observer_ready_raw, running_raw, input_raw,
        stopped_raw, output_raw, stderr_raw, observation_raw, controller_raw,
        cleanup_observation_raw, cleanup_raw, *group_ready_raws)}
    fields = {
        "slot": host_probe.CatalogSlot(*invocation), "context": scenario.context_raw,
        "fixtures": fixture_sha, "launch": launch_sha,
        "observer_ready": observer_ready_sha, "running": running_sha,
        "stopped": hashlib.sha256(stopped_raw).hexdigest(), "controller": controller_sha,
        "cleanup": cleanup_record_sha, "supervisor_cleanup": supervisor_cleanup_sha,
        "fault_session": session, "scenario": record_sha, "driver": observation,
        "socket_refs": (), "sample_refs": (), "snapshot_auxiliary_refs": (),
    }
    return fields, held


# --- suite --------------------------------------------------------------------

def _qualification_code(registry, code: str) -> str:
    """Shared C helpers report prepare_timeout; qualification has its own bounds."""
    if code != "prepare_timeout":
        return code
    return ("watchdog_deadline" if time.monotonic_ns() >= registry._suite_deadline_ns
            else "probe_failed")


def run_qualification_suite(registry: QualificationRegistry, *,
                            control_session: str) -> QualificationOutcome:
    """Run the fixed qualification catalog once against qualification-only S processes.

    Stops at the first fatal cause (A2 §3.3/§6.1). Never issues a production
    lease, dispatches a provider or produces a passing receipt.
    """
    if type(registry) is not QualificationRegistry:
        raise ProtocolError("qualification requires its registry", "deployment_unapproved")
    with registry._lock:
        if registry._ran[0]:
            raise ProtocolError("qualification registry already ran", "request_mismatch")
        registry._ran[0] = True
    request, candidate = registry._request, registry._candidate
    fixtures = probe_fd = probe_path = None
    qualification_fd = aggregate = None
    completed, fixture_ids, validated = [], set(), []
    protected_escrow = None
    escrow_holder = {"value": None}
    current = None
    scenario_hashes = ()
    try:
        _require_supported_catalog(registry)
        expected = host_probe._issue_graph_expectation(registry._mode, registry.context_raw)
        fixtures, probe_fd, probe_path = host_boundary._controller_open_probe_root(
            control_session, request)
        qualification_fd = _open_qualification_directory(control_session)
        _write_private(qualification_fd, f"{registry.context_sha256}.context.json",
                       registry.context_raw)
        aggregate = _QualificationSupervisor.start(
            registry, control_session, qualification_fd, registry.context_raw,
            registry.session, None)
        aggregate.open(request, registry.request_sha256, registry.suite_deadline_ns)
        for invocation in registry.catalog:
            current = invocation[0]
            with registry._lock:
                registry._require_live()
            if invocation[1] in host_probe.QUALIFICATION_FAULT_TESTS:
                if fixtures is not None:
                    fixtures.close()
                    fixtures = None
                validated.append(_run_fault(
                    registry, invocation, expected=expected,
                    control_session=control_session, qualification_fd=qualification_fd,
                    probe_fd=probe_fd))
            else:
                fixture_id = os.urandom(16).hex()
                if fixture_id in fixture_ids:
                    raise ProtocolError("qualification reused a fixture ID", "layout_invalid")
                fixture_ids.add(fixture_id)
                if fixtures is None:
                    fixtures = host_boundary._ControllerFixtureSet()
                    host_boundary._controller_hold_fixture_directories(
                        fixtures, control_session, probe_path, request.layout.identities)
                try:
                    # The producer seals its observer audit before Controller
                    # (A8 §5.1) and returns the collected invocation.
                    observer_audit = registry._observer_ledger.open(invocation[0])
                    collected, protected_escrow = (
                        host_boundary._controller_run_probe_invocation(
                            deployment=candidate, request=request, context=registry._context,
                            invocation=invocation, fixture_id=fixture_id,
                            control_session=control_session, probe_fd=probe_fd,
                            fixtures=fixtures, supervisor=aggregate.process,
                            prepare_deadline_ns=registry.suite_deadline_ns,
                            protected_escrow=protected_escrow, escrow_holder=escrow_holder,
                            phase="qualification", qualification_supervisor=aggregate,
                            observer_audit=observer_audit,
                        ))
                    validated.append(finalize_invocation_evidence(
                        collected, expected=expected, private_scope=probe_fd))
                finally:
                    fixtures.close()
                    fixtures = None
            completed.append(invocation[0])
        current = None
        if protected_escrow is not None:
            raise ProtocolError("protected entry escrow was not restored",
                                "cleanup_unverified")
        if not host_supervisor._verify_layout_identities(request):
            raise ProtocolError("layout changed after qualification", "layout_invalid")
        scenario_hashes = registry.validate_chain()
        # A8 §5.1: SuiteCleanup v2 follows the phase-3 observer-control closure.
        # C has no control producer, so the writer refuses before writing.
        observer_control = None
        suite_cleanup = _publish_qualification_suite_cleanup(
            probe_fd, registry, validated, observer_control=observer_control)
        # A8 §6.2: C rereads the same ready graph and runs the pinned core before
        # any aggregate shutdown; its contract_unsupported blocker propagates.
        graph = host_evidence.read_phase2_graph(probe_fd, expected)
        if graph.suite_cleanup != suite_cleanup:
            raise ProtocolError("reread suite cleanup differs from the written record",
                                "identity_mismatch")
        host_probe.verify_phase2_graph(graph, expected=expected)
    except ProtocolError as error:
        code = _qualification_code(registry, error.code)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError,
            host_policy.HostPolicyError):
        code = "probe_failed"
    finally:
        if aggregate is not None:
            try:
                aggregate.abort()
            except ProtocolError as error:
                code = error.code
        if fixtures is not None:
            fixtures.close()
        if escrow_holder["value"] is not None:
            held = escrow_holder["value"]
            host_boundary._controller_close_escrow(
                held, restored=held["state"] == "restored")
        if qualification_fd is not None:
            os.close(qualification_fd)
        if probe_fd is not None:
            os.close(probe_fd)
    registry.fail(code)
    return QualificationOutcome(registry._mode, False, code, current, tuple(completed),
                                scenario_hashes)
