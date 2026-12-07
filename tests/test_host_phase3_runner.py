"""Phase 3 host seed/run/check wiring over synthetic OS boundaries only.

No production authorization is issued, no provider or real supervisor is
started, and the production gate stays closed outside these monkeypatches.
"""
import base64
import copy
import dataclasses
import hashlib
import io
import json
import os
import threading
import time
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from retryloom.replay import engine as engine_module
from retryloom.replay import host_boundary, host_policy, host_protocol, host_supervisor
from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.engine import InvalidComparison, ReplayEngine
from retryloom.replay.injection import FrozenLesson
from retryloom.replay.models import ReplayCase, ReplayCheck
from retryloom.replay.runner import CodexRunner
from retryloom.storage.database import connect

P = host_protocol
EMPTY = hashlib.sha256(b"").hexdigest()
CHECKS = (
    {"id": "unit", "argv": ("/usr/bin/true",), "required": True,
     "timeout_ns": P.CHECK_TIMEOUT_NS, "argv_sha256": P.canonical_sha256(["/usr/bin/true"])},
    {"id": "lint", "argv": ("/usr/bin/false",), "required": False,
     "timeout_ns": P.CHECK_TIMEOUT_NS, "argv_sha256": P.canonical_sha256(["/usr/bin/false"])},
)


CASE_CHECKS = [ReplayCheck(name="unit", command=["/usr/bin/true"]),
               ReplayCheck(name="lint", command=["/usr/bin/false"], required=False)]


class FakeSupervisor:
    """Pipe-backed stand-in for S: scripted stdout frames, recorded stdin."""

    def __init__(self, stdout, exit_code=0):
        self._in_read, in_write = os.pipe()
        out_read, out_write = os.pipe()
        err_read, err_write = os.pipe()
        os.write(out_write, stdout)
        os.close(out_write)
        os.close(err_write)
        self.stdin = os.fdopen(in_write, "wb", buffering=0)
        self.stdout = os.fdopen(out_read, "rb", buffering=0)
        self.stderr = os.fdopen(err_read, "rb", buffering=0)
        self.exit_code = exit_code
        self.done = False
        self.sent = b""

    def poll(self):
        return self.exit_code if self.done else None

    def wait(self, timeout=None):
        if not self.done:
            os.set_blocking(self._in_read, False)
            try:
                self.sent += os.read(self._in_read, 1 << 20)
            except BlockingIOError:
                pass
            os.close(self._in_read)
        self.done = True
        return self.exit_code

    def kill(self):
        self.done = True


def _frame(context, seq, event, payload):
    return P.canonical_bytes({
        "protocol": P.PROTOCOL, "run_id": context["run_id"], "nonce": context["nonce"],
        "seq": seq, "event": event, "payload": payload,
    }) + b"\n"


def _outcome(request_sha256, operation, reason="completed", output=b"done\n",
             layout_unchanged=True):
    status = "aborted" if reason not in ("completed", "check_failed") else "completed"
    returncode = 0 if reason == "completed" else 1
    if operation == "seed" and reason == "completed":
        cleanup_disposition = "retain_seed"
    elif layout_unchanged:
        cleanup_disposition = "eligible_for_owned_cleanup"
    else:
        cleanup_disposition = "quarantine"
    return {
        "request_sha256": request_sha256, "status": status, "reason_code": reason,
        "launch_attempts": 1, "native_cli_spawn_attempts": 0 if operation == "check" else 1,
        "target_exec_observed": None, "child_returncode": returncode,
        "stdout_bytes": len(output), "stderr_bytes": 0,
        "stdout_sha256": hashlib.sha256(output).hexdigest(), "stderr_sha256": EMPTY,
        "output_limit_reached": False, "duration_ns": 2_500_000_000,
        "stop": {"pgid": 4242, "stopped_pids": [4242], "escaped_pids": [],
                 "surviving_group_pids": [], "pgid_stopped": True, "leader_reaped": True,
                 "failure_code": None, "snapshot_sha256": "8" * 64, "sweep_complete": True,
                 "evidence_complete": True, "termination_scope": "process_group",
                 "all_descendants_termination_verified": False},
        "pipe_drain_complete": True, "layout_unchanged": layout_unchanged,
        "cleanup_disposition": cleanup_disposition,
        "execution_ready_at_dispatch": True, "authentication_passed": None,
    }


def _script(context, request, reason="completed", output=b"done\n", layout_unchanged=True):
    digest = context["request_sha256"]
    return b"".join((
        _frame(context, 2, "started", {
            "request_sha256": digest, "launch_attempts": 1,
            "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
            "launch_result": "spawned", "pgid": 4242,
            "leader": {"pid": 4242, "ppid": 1, "pgid": 4242, "started_at": [1, 0]},
        }),
        _frame(context, 3, "child_output", {
            "request_sha256": digest, "channel": "stdout", "chunk_index": 0,
            "data_b64": base64.b64encode(output).decode(), "raw_bytes": len(output),
        }),
        _frame(context, 4, "terminal", {
            "outcome": _outcome(digest, request.operation, reason, output,
                                layout_unchanged)}),
    ))


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(host_boundary, "_is_verified_deployment", lambda _: True)
    monkeypatch.setattr(host_boundary, "_require_production_deployment", lambda _: None)
    monkeypatch.setattr(host_policy, "_safe_directory", lambda path, **_: Path(path).stat())
    monkeypatch.setattr(host_policy, "_validate_fixed_path", lambda *args: None)
    monkeypatch.setattr(host_policy, "build_policy_binding",
                        lambda *args: SimpleNamespace(sha256="5" * 64))

    def factory(scope="replay", script=None, exit_code=0, name=None):
        base = tmp_path / (name or scope)
        for name in ("work", "runs", "control", "control/sessions", "source"):
            (base / name).mkdir(parents=True, mode=0o700)
        task = b"task\n"
        admin = {
            "work_root": str(base / "work"), "run_parent": str(base / "runs"),
            "control_root": str(base / "control"), "evidence_root": str(base / "evidence"),
            "approval_directory": str(base / "approvals"), "normal_home": str(base / "home"),
            "normal_codex_home": str(base / "home" / "codex"),
            "seed_repository": str(base / "work" / "repository"),
            "seed_state_root": str(base / "work" / "seed-state"),
            "seed_git": str(base / "work" / "seed.git"),
        }
        deployment = SimpleNamespace(
            deployment={"identity": {"trust_root": str(base / "trust")},
                        "administration": admin,
                        "execution": {"path_entries": ["/usr/bin"], "model": "model",
                                      "checks": CHECKS}},
            source_inventory_sha256="1" * 64, deployment_sha256="2" * 64,
            supervisor_manifest_sha256="3" * 64, runtime_inventory_sha256="4" * 64,
            runtime_tools={"native_codex": {"path": "/usr/bin/codex"},
                           "sandbox_exec": {"path": "/usr/bin/sandbox-exec"}},
            profile_paths={"provider": "/synthetic/provider.sb",
                           "check": "/synthetic/check.sb"},
        )
        authority = object.__new__(host_boundary.HostOperationAuthority)
        authorization = host_boundary.HostExecutionAuthorization(deployment, "case", scope)
        object.__setattr__(authorization, "state", "bound")
        object.__setattr__(authorization, "authority", authority)
        monkeypatch.setitem(host_boundary._authorizations, id(authorization), authorization)
        lesson = FrozenLesson.freeze("Prefer the smallest fix.")
        authority.__dict__.update(
            _deployment=deployment, _authorization=authorization, _lesson=lesson,
            _case=ReplayCase(id="case", repository=base / "source", base_commit="a" * 40,
                             task="task\n", checks=CASE_CHECKS, runs=2, lesson_id="lesson-1",
                             lesson_hash=lesson.lesson_hash, agent_version="0.1",
                             model="model"),
            _entry={"case_id": "case", "base_commit": "a" * 40,
                    "task": {"sha256": hashlib.sha256(task).hexdigest()},
                    "checks_sha256": "6" * 64, "configuration": {"sha256": "7" * 64},
                    "seed_seed": 17, "run_seeds": (0, 1)},
            _task=task, _latch=host_boundary._DispatchLatch(), _lock=threading.RLock(),
            _pending_layout=None, _roots={}, _operations={}, _active=None,
            _next_number=1, _condition="CONTROL", _seed_issued=False,
        )

        def clone(root, destination, seed):
            destination.mkdir(mode=0o700)
            for name in P.STATE_NAMES:
                (root / name).mkdir(mode=0o700)
        authority._clone = clone
        transport = host_boundary.HostSupervisorTransport(deployment, authority)
        boundary = host_boundary.HostSupervisedBoundary(transport)
        supervisors = []

        def prepare(operation):
            authority._require_operation(operation)
            object.__setattr__(operation, "state", "prepared")
            context = host_policy.decode_operation_context(operation.context_raw)
            request = P.validate_request(context["request"])
            session = P.ProtocolSession(P.CONTROLLER, run_id=context["run_id"],
                                        nonce=context["nonce"])
            ids = {"protocol": P.PROTOCOL, "run_id": context["run_id"],
                   "nonce": context["nonce"]}
            session.send({**ids, "seq": 0, "event": "hello",
                          "payload": {"expected_implementation_version": "impl"}})
            session.receive(_frame(context, 0, "hello", {
                "implementation_version": "impl", "capabilities": list(P.CAPABILITIES)}))
            sent = time.monotonic_ns()
            session.send({**ids, "seq": 1, "event": "prepare", "payload": {
                "request": P.request_wire(request),
                "request_sha256": context["request_sha256"]}})
            session.receive(_frame(context, 1, "prepared", {
                "request_sha256": context["request_sha256"],
                "layout_identity_sha256": request.layout_identity_sha256,
                "policy_sha256": request.policy_sha256, "probe_receipt_sha256": "9" * 64,
                "lease_issued_at_ns": time.monotonic_ns(), "lease_ttl_ns": P.LEASE_TTL_NS}))
            received = time.monotonic_ns()
            chosen = (script or (lambda c, r: _script(c, r)))(context, request)
            process = FakeSupervisor(chosen, exit_code)
            supervisors.append(process)
            verified = P._VerifiedPrepare(session, process, sent, received)
            transport._verified_prepares[id(verified)] = verified
            return transport._registry.register(session, process, received_at_ns=received,
                                                verified=verified)
        transport.prepare = prepare
        runner = CodexRunner.for_host(boundary, authority)
        return SimpleNamespace(authority=authority, transport=transport, runner=runner,
                               control=base / "control", supervisors=supervisors)
    return factory


def _context(operation):
    return host_policy.decode_operation_context(operation.context_raw)


def test_run_host_seals_supervisor_terminal_and_projects_observed_values(host):
    h = host()
    operation = h.authority.next_run(h.authority.create_run_layout())
    result = h.runner.run_host(operation)

    sealed = h.runner.host_result(operation)
    assert sealed is h.runner.host_result(operation)
    assert (sealed.source, sealed.fatal, sealed.supervisor_exit_code) == (
        "supervisor_terminal", False, 0)
    assert sealed.persistence_complete is True
    assert (result.success, result.exit_code, result.stdout) == (True, 0, "done\n")
    assert result.elapsed_seconds == 2.5 and result.token_total is None
    execute = P.decode_json_line(h.supervisors[0].sent)
    assert base64.b64decode(execute["payload"]["prompt_b64"]) == b"task\n"
    session = h.control / "sessions" / _context(operation)["run_id"]
    stored = json.loads((session / "controller-result.json").read_text())
    assert (stored["fatal"], stored["source"]) == (False, "supervisor_terminal")
    assert json.loads((session / "terminal.json").read_text())["event"] == "terminal"
    index = h.control / "completed-runs" / f"{_context(operation)['request_sha256']}.json"
    assert json.loads(index.read_text())["terminal_receipt_sha256"] == (
        sealed.terminal_receipt_sha256)


def test_sealed_result_is_not_reused_or_copied(host):
    h = host()
    operation = h.authority.next_run(h.authority.create_run_layout())
    h.runner.run_host(operation)
    with pytest.raises(P.ProtocolError) as error:
        h.runner.run_host(operation)
    assert error.value.code == "lease_invalid"
    with pytest.raises(P.ProtocolError):
        h.authority._latch.require_open()
    with pytest.raises(P.ProtocolError):
        copy.copy(operation)
    assert len(h.supervisors) == 1


def test_unknown_or_unsealed_handle_has_no_result_and_closes_latch(host):
    h = host()
    operation = h.authority.next_run(h.authority.create_run_layout())
    with pytest.raises(P.ProtocolError):
        h.runner.host_result(operation)
    with pytest.raises(P.ProtocolError):
        h.authority._latch.require_open()
    other = host(name="other")
    with pytest.raises(P.ProtocolError):
        other.runner.host_result(operation)


def test_legacy_run_entry_points_never_reach_the_host_transport(host):
    h = host()
    with pytest.raises(BoundaryUnavailableError):
        h.runner.run("task", Path("/tmp"), [], 10, {})
    with pytest.raises(BoundaryUnavailableError):
        h.runner.run_check(ReplayCheck(name="unit", command=["true"]), Path("/tmp"), {})
    assert h.supervisors == []


def test_for_host_rejects_boundary_of_another_authority(host):
    first, second = host(), host(name="other")
    with pytest.raises(BoundaryConfigurationError):
        CodexRunner.for_host(first.runner.boundary, second.authority)


def test_check_is_issued_only_from_live_sealed_parent_with_same_layout(host):
    h = host()
    run = h.authority.next_run(h.authority.create_run_layout())
    with pytest.raises(P.ProtocolError):
        h.authority.next_check(run)

    h2 = host(name="second")
    run = h2.authority.next_run(h2.authority.create_run_layout())
    h2.runner.run_host(run)
    check = h2.authority.next_check(run)
    context, parent = _context(check), _context(run)
    assert context["parent_run_request_sha256"] == parent["request_sha256"]
    assert (context["condition"], context["run_number"], context["request"]["seed"]) == (
        "CONTROL", 1, 0)
    assert context["request"]["check_id"] == "unit" and check.prompt is None
    assert context["request"]["auth_names"] == [] and context["request"]["model"] is None
    assert context["request"]["layout"]["kind"] == "required_check"
    assert context["request"]["layout"]["identities"] == parent["request"]["layout"]["identities"]
    assert run.owned.path.as_posix() not in {r["path"] for r in context["other_run_roots"]}
    with pytest.raises(P.ProtocolError):
        h2.authority.next_check(run)


def test_check_failed_is_nonfatal_and_projected_as_task_failure(host):
    h = host(script=lambda c, r: _script(
        c, r, "completed" if r.operation == "run" else "check_failed"))
    run = h.authority.next_run(h.authority.create_run_layout())
    h.runner.run_host(run)
    result = h.runner.run_host_check(h.authority.next_check(run))
    sealed = h.runner.host_result(run.checks[0])
    assert sealed.fatal is False and sealed.terminal.reason_code == "check_failed"
    assert (result.name, result.command, result.success, result.exit_code, result.error) == (
        "unit", ["/usr/bin/true"], False, 1, None)
    h.authority._latch.require_open()
    execute = P.decode_json_line(h.supervisors[1].sent)
    assert execute["payload"] == {"request_sha256": _context(run.checks[0])["request_sha256"],
                                  "prompt_b64": None, "check_id": "unit"}


def test_fatal_run_blocks_checks_and_completed_index(host):
    h = host(script=lambda c, r: _script(c, r, "provider_or_cli_error"))
    run = h.authority.next_run(h.authority.create_run_layout())
    result = h.runner.run_host(run)
    sealed = h.runner.host_result(run)
    assert sealed.fatal and sealed.reason_code == "provider_or_cli_error"
    assert result.success is False and result.efficiency_usable is False
    assert not (h.control / "completed-runs").exists()
    with pytest.raises(P.ProtocolError) as error:
        h.authority.next_check(run)
    assert error.value.code == "provider_or_cli_error"


def test_supervisor_exit_mismatch_keeps_terminal_as_local_failure(host):
    h = host(exit_code=3)
    run = h.authority.next_run(h.authority.create_run_layout())
    h.runner.run_host(run)
    sealed = h.runner.host_result(run)
    assert sealed.source == "controller_local_failure" and sealed.fatal
    assert sealed.terminal is not None and sealed.local_failure.phase == "drain"
    assert sealed.supervisor_exit_code == 3


def test_engine_host_schedule_prompts_seeds_and_reflex_gate(host):
    def script(context, request):
        return _script(context, request,
                       "check_failed" if request.check_id == "unit" else "completed")
    h = host(script=script)
    plan = h.authority._case
    runs = [ReplayEngine._execute_host_run(plan, condition, number, h.runner, "m" * 64)
            for condition in ("CONTROL", "REFLEX") for number in (1, 2)]
    assert [run.statuses for run in runs] == [["REQUIRED_CHECK_FAILED"]] * 4
    assert [run.seed for run in runs] == [0, 1, 0, 1]
    prompts = [base64.b64decode(P.decode_json_line(s.sent)["payload"]["prompt_b64"])
               for s in h.supervisors[::3]]
    lesson = h.authority._lesson.text.encode()
    assert prompts == [b"task\n", b"task\n", b"task\n\n\n" + lesson, b"task\n\n\n" + lesson]
    roots = {run.metadata["host_request_sha256"] for run in runs}
    assert len(roots) == 4 and list((h.control.parent / "runs").iterdir()) == []


def test_reflex_stays_closed_without_control_failure_majority(host):
    h = host()
    plan = h.authority._case
    for number in (1, 2):
        assert ReplayEngine._execute_host_run(
            plan, "CONTROL", number, h.runner, "m" * 64).statuses == ["COMPLETED"]
    with pytest.raises(P.ProtocolError):
        h.authority.create_run_layout()


@pytest.mark.parametrize("layout_unchanged", [True, False])
def test_fatal_run_cleanup_follows_stop_evidence_not_fatality(host, layout_unchanged):
    h = host(script=lambda c, r: _script(c, r, "provider_or_cli_error",
                                         layout_unchanged=layout_unchanged))
    run = h.authority.next_run(h.authority.create_run_layout())
    h.runner.run_host(run)
    expected = "eligible_for_owned_cleanup" if layout_unchanged else "quarantine"
    assert h.authority.finalize_run(run) == expected
    assert run.owned.path.exists() is not layout_unchanged
    record = json.loads((h.control / "sessions" / _context(run)["run_id"] /
                         "cleanup-result.json").read_text())
    assert (record["cleanup_attempted"], record["cleanup_complete"], record["reason_code"]) == (
        layout_unchanged, layout_unchanged, "provider_or_cli_error")
    with pytest.raises(P.ProtocolError):
        h.authority.finalize_run(run)


def test_seed_runs_only_through_seed_entry_and_is_retained(host):
    h = host("seed")
    operation = h.authority.seed()
    with pytest.raises(P.ProtocolError):
        h.runner.run_host(operation)
    h2 = host("seed", name="seed2")
    seed = h2.authority.seed()
    sealed = h2.runner.run_seed(seed)
    assert sealed.fatal is False and sealed.cleanup_disposition == "retain_seed"
    assert not (h2.control / "completed-runs").exists()


def test_result_persistence_failure_keeps_terminal_and_withholds_parent_index(host):
    h = host()
    run = h.authority.next_run(h.authority.create_run_layout())
    session = h.control / "sessions" / _context(run)["run_id"]
    (session / "controller-result.json").write_bytes(b"occupied")
    result = h.runner.run_host(run)
    sealed = h.runner.host_result(run)
    assert sealed.fatal and sealed.persistence_complete is False
    assert sealed.local_failure.reason_code == "receipt_persistence_failed"
    assert sealed.terminal is not None and result.success is False
    # The index is written before the projection; a failed projection removes it.
    assert not (h.control / "completed-runs" /
                f"{_context(run)['request_sha256']}.json").exists()
    assert (session / "controller-result.json").read_bytes() == b"occupied"
    with pytest.raises(P.ProtocolError):
        h.authority.next_check(run)


def test_projection_write_failure_persists_fatal_projection(host, monkeypatch):
    h = host()
    run = h.authority.next_run(h.authority.create_run_layout())
    session = h.control / "sessions" / _context(run)["run_id"]
    original = host_boundary._write_host_record
    failed = False

    def fail_projection_once(directory, name, value):
        nonlocal failed
        if name == "controller-result.json" and not failed:
            failed = True
            raise OSError("synthetic projection write failure")
        return original(directory, name, value)

    monkeypatch.setattr(host_boundary, "_write_host_record", fail_projection_once)
    result = h.runner.run_host(run)
    sealed = h.runner.host_result(run)
    stored = json.loads((session / "controller-result.json").read_text())
    assert failed and result.success is False
    assert sealed.fatal and sealed.reason_code == "receipt_persistence_failed"
    assert stored["fatal"] is True
    assert stored["source"] == "controller_local_failure"
    assert stored["persistence_complete"] is False
    assert not (h.control / "completed-runs" /
                f"{_context(run)['request_sha256']}.json").exists()


# --- Phase 3 review regressions -------------------------------------------------


def _database(tmp_path, authority):
    database = connect(tmp_path / "db" / "retryloom.db")
    database.execute(
        "INSERT INTO lessons(id,scope,trigger_json,rule,evidence_sessions_json,confidence,"
        "status,lesson_hash,leak_suspect) VALUES (?,?,?,?,?,?,?,?,?)",
        ("lesson-1", "repository", "{}", authority._lesson.text, "[]", 0.5, "candidate",
         authority._lesson.lesson_hash, 0))
    database.commit()
    return database


def _forbid_guest_setup(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("guest repository/Git/env/temp setup reached on the host path")
    for name in ("ensure_repository", "repository_state", "git_command", "run_environment",
                 "create_clone"):
        monkeypatch.setattr(engine_module, name, forbidden)
    monkeypatch.setattr(engine_module, "OwnedDirectory",
                        SimpleNamespace(create=forbidden))


def test_engine_host_path_skips_guest_repository_git_env_and_temp_setup(
        host, tmp_path, monkeypatch):
    h = host()
    database = _database(tmp_path, h.authority)
    never = tmp_path / "never-temp"
    engine = ReplayEngine(h.runner, database, {"PATH": "/caller/bin"}, temp_parent=never)
    _forbid_guest_setup(monkeypatch)
    report = engine.execute(h.authority._case, h.authority._lesson)
    assert report.status == "BASELINE_NOT_REPRODUCIBLE", report.reason
    assert [(run.condition, run.statuses) for run in report.runs] == [
        ("CONTROL", ["COMPLETED"]), ("CONTROL", ["COMPLETED"])]
    assert report.metadata["resolved_base_commit"] == "a" * 40
    assert not never.exists()
    database.close()


@pytest.mark.parametrize("update", [
    {"base_commit": "b" * 40},
    {"checks": [ReplayCheck(name="unit", command=["/usr/bin/false"]), CASE_CHECKS[1]]},
    {"checks": [ReplayCheck(name="unit", command=["/usr/bin/true"], timeout_seconds=30),
                CASE_CHECKS[1]]},
    {"checks": [CASE_CHECKS[0], ReplayCheck(name="lint", command=["/usr/bin/false"])]},
    {"timeout_seconds": 5},
])
def test_host_run_requires_exact_case_and_check_binding_before_dispatch(host, update):
    h = host()
    plan = h.authority._case.model_copy(update=update)
    with pytest.raises(InvalidComparison):
        ReplayEngine._execute_host_run(plan, "CONTROL", 1, h.runner, "m" * 64)
    assert h.supervisors == []
    assert list((h.control.parent / "runs").iterdir()) == []


def test_engine_rejects_changed_case_before_any_layout(host, tmp_path, monkeypatch):
    h = host()
    database = _database(tmp_path, h.authority)
    engine = ReplayEngine(h.runner, database, {})
    _forbid_guest_setup(monkeypatch)
    changed = h.authority._case.model_copy(update={"checks": [
        ReplayCheck(name="unit", command=["/bin/sh", "-c", "exit 0"]), CASE_CHECKS[1]]})
    report = engine.execute(changed, h.authority._lesson)
    assert report.status == "INVALID_COMPARISON" and report.runs == []
    assert "different replay case" in report.reason
    assert h.supervisors == [] and list((h.control.parent / "runs").iterdir()) == []
    database.close()


@pytest.mark.parametrize("stage", ["create_run_layout", "next_run"])
def test_pre_issuance_failure_propagates_without_a_run_record(host, tmp_path, monkeypatch,
                                                              stage):
    h = host()

    def fail(*_args):
        raise P.ProtocolError("synthetic pre-issuance failure", "layout_invalid")
    monkeypatch.setattr(h.authority, stage, fail)
    with pytest.raises(P.ProtocolError):
        ReplayEngine._execute_host_run(h.authority._case, "CONTROL", 1, h.runner, "m" * 64)
    assert h.supervisors == []

    h = host(name="engine")
    monkeypatch.setattr(h.authority, stage, fail)
    database = _database(tmp_path, h.authority)
    report = ReplayEngine(h.runner, database, {}).execute(h.authority._case, h.authority._lesson)
    assert report.status == "INVALID_COMPARISON" and report.runs == []
    assert "synthetic pre-issuance failure" in report.reason
    assert h.supervisors == []
    database.close()


def _blocked(context, request):
    if request.operation == "run":
        return _script(context, request)
    return _frame(context, 2, "blocked", {
        "request_sha256": context["request_sha256"], "phase": "prepared",
        "reason_code": "lease_expired"})


@pytest.mark.parametrize("script, source, reason", [
    (_blocked, "supervisor_blocked", "lease_expired"),
    (lambda c, r: _script(c, r) if r.operation == "run" else b"",
     "controller_local_failure", "controller_eof"),
])
def test_terminal_less_check_is_projected_without_crash(host, script, source, reason):
    h = host(script=script)
    run = h.authority.next_run(h.authority.create_run_layout())
    h.runner.run_host(run)
    check = h.authority.next_check(run)
    result = h.runner.run_host_check(check)
    sealed = h.runner.host_result(check)
    assert (sealed.source, sealed.terminal, sealed.fatal, sealed.reason_code) == (
        source, None, True, reason)
    assert (result.name, result.success, result.exit_code, result.elapsed_seconds,
            result.timed_out, result.error) == (
        "unit", False, None, 0.0, False, f"host check failed: {reason}")
    with pytest.raises(P.ProtocolError):
        h.authority._latch.require_open()


def test_terminal_less_run_is_projected_without_crash(host):
    h = host(script=lambda c, r: _frame(c, 2, "blocked", {
        "request_sha256": c["request_sha256"], "phase": "prepared",
        "reason_code": "lease_expired"}))
    run = h.authority.next_run(h.authority.create_run_layout())
    result = h.runner.run_host(run)
    assert (result.success, result.exit_code, result.elapsed_seconds, result.agent_error) == (
        False, None, 0.0, "host run failed: lease_expired")


def test_prepare_blocked_reason_survives_empty_supervisor_stderr_eof(host, monkeypatch):
    h = host(name="blocked-stderr-eof")
    operation = h.authority.next_run(h.authority.create_run_layout())
    h.authority._deployment.approval_path = "/synthetic/approval"
    h.authority._deployment.approval_sha256 = "a" * 64
    h.authority._deployment.implementation_version = "impl"
    monkeypatch.setattr(
        host_boundary, "_fixed_supervisor_argv",
        lambda _deployment: ("/synthetic/python", "-I", "-S", "-B",
                             "/synthetic/host_supervisor.py"),
    )
    context = _context(operation)
    supervisor = P.ProtocolSession(P.SUPERVISOR)
    supervisor.receive(_frame(context, 0, "hello", {
        "expected_implementation_version": "impl",
    }))
    wire = supervisor.send({
        "protocol": P.PROTOCOL, "run_id": context["run_id"], "nonce": context["nonce"],
        "seq": 0, "event": "blocked",
        "payload": {
            "request_sha256": None, "phase": "handshake", "reason_code": "lease_expired",
        },
    })
    process = FakeSupervisor(wire)
    monkeypatch.setattr(
        host_boundary.subprocess, "Popen", lambda *_args, **_kwargs: process,
    )
    monkeypatch.setattr(
        h.transport, "prepare",
        host_boundary.HostSupervisorTransport.prepare.__get__(
            h.transport, host_boundary.HostSupervisorTransport,
        ),
    )

    result = h.runner.run_host(operation)
    sealed = h.runner.host_result(operation)

    assert (sealed.source, sealed.fatal, sealed.reason_code) == (
        "supervisor_blocked", True, "lease_expired",
    )
    assert sealed.blocked["reason_code"] == "lease_expired"
    assert result.agent_error == "host run failed: lease_expired"
    with pytest.raises(P.ProtocolError):
        h.authority._latch.require_open()



def test_index_failure_after_terminal_keeps_projection_and_memory_in_agreement(host):
    h = host()
    run = h.authority.next_run(h.authority.create_run_layout())
    (h.control / "completed-runs").write_bytes(b"not a directory")
    result = h.runner.run_host(run)
    sealed = h.runner.host_result(run)
    stored = json.loads((h.control / "sessions" / _context(run)["run_id"] /
                         "controller-result.json").read_text())
    assert sealed.fatal and sealed.persistence_complete is False
    assert sealed.local_failure.reason_code == "receipt_persistence_failed"
    assert (stored["fatal"], stored["persistence_complete"], stored["source"],
            stored["local_failure"]["reason_code"]) == (
        True, False, "controller_local_failure", "receipt_persistence_failed")
    assert stored["cleanup_disposition"] == sealed.cleanup_disposition == "quarantine"
    assert result.success is False
    with pytest.raises(P.ProtocolError):
        h.authority.next_check(run)


def test_host_operation_result_rejects_open_source_payload_combinations(host):
    h = host()
    run = h.authority.next_run(h.authority.create_run_layout())
    h.runner.run_host(run)
    sealed = h.runner.host_result(run)
    blocked = MappingProxyType({"request_sha256": _context(run)["request_sha256"],
                                "phase": "prepared", "reason_code": "lease_expired"})
    failure = host_boundary.HostLocalFailure("internal_error", "execute")
    for changes in (
        {"source": "supervisor_success"},
        {"terminal": None},
        {"terminal_receipt_sha256": None},
        {"terminal_receipt_sha256": "not-a-digest"},
        {"blocked": blocked},
        {"local_failure": failure},
        {"source": "supervisor_blocked"},
        {"source": "supervisor_blocked", "terminal": None, "terminal_receipt_sha256": None},
        {"source": "controller_local_failure"},
        {"source": "controller_local_failure", "local_failure": failure, "blocked": blocked},
        {"supervisor_exit_code": True},
        {"persistence_complete": 1},
        {"local_failure": ("internal_error", "execute")},
    ):
        with pytest.raises(ValueError):
            dataclasses.replace(sealed, **changes)
    other = host(name="other")
    foreign = other.authority.next_run(other.authority.create_run_layout())
    with pytest.raises(ValueError):
        dataclasses.replace(sealed, operation=foreign)
    # Closed shapes remain constructible.
    dataclasses.replace(sealed, source="controller_local_failure", local_failure=failure)
    dataclasses.replace(sealed, source="supervisor_blocked", terminal=None,
                        terminal_receipt_sha256=None, blocked=blocked)


def test_transport_compares_received_output_with_terminal_evidence(host, monkeypatch):
    monkeypatch.setattr(P.ProtocolSession, "_check_terminal", lambda *_args: None)

    def script(context, request):
        digest = context["request_sha256"]
        frames = _script(context, request).splitlines(keepends=True)
        frames[-1] = _frame(context, 4, "terminal", {
            "outcome": _outcome(digest, request.operation, output=b"dome\n")})
        return b"".join(frames)
    h = host(script=script)
    run = h.authority.next_run(h.authority.create_run_layout())
    result = h.runner.run_host(run)
    sealed = h.runner.host_result(run)
    assert (sealed.source, sealed.terminal, sealed.terminal_receipt_sha256) == (
        "controller_local_failure", None, None)
    assert sealed.local_failure.reason_code == "protocol_invalid"
    assert result.success is False
    session = h.control / "sessions" / _context(run)["run_id"]
    assert not (session / "terminal.json").exists()
    assert not (h.control / "completed-runs").exists()


def test_supervisor_validates_parent_completed_run_before_check(host):
    h = host()
    run = h.authority.next_run(h.authority.create_run_layout())
    h.runner.run_host(run)
    check = h.authority.next_check(run)
    context = _context(check)
    request = P.validate_request(context["request"])
    deployment = h.authority._deployment
    validate = host_supervisor._require_parent_completed_run
    validate(deployment, context, request, host_policy, P)
    validate(deployment, _context(run), P.validate_request(_context(run)["request"]),
             host_policy, P)

    index = h.control / "completed-runs" / f"{context['parent_run_request_sha256']}.json"
    original = index.read_bytes()
    record = json.loads(original)
    record["terminal_receipt_sha256"] = "0" * 64
    index.unlink()
    index.write_bytes(P.canonical_bytes(record) + b"\n")
    index.chmod(0o600)
    with pytest.raises(ValueError):
        validate(deployment, context, request, host_policy, P)
    index.unlink()
    with pytest.raises(host_policy.HostPolicyError):
        validate(deployment, context, request, host_policy, P)


def test_supervisor_blocks_check_prepare_without_parent_index(tmp_path, monkeypatch):
    run_id, nonce, request_sha = "a" * 32, "b" * 64, "c" * 64
    request = SimpleNamespace(operation="check")
    wire = {"deployment_sha256": "f" * 64}
    context = {"run_id": run_id, "nonce": nonce, "request_sha256": request_sha,
               "request": wire, "parent_run_request_sha256": "e" * 64}
    frames = iter([SimpleNamespace(event="hello"),
                   SimpleNamespace(event="prepare", parsed=request,
                                   payload={"request_sha256": request_sha},
                                   run_id=run_id, nonce=nonce)])
    sent, probed = [], []

    class Session:
        _run_id, _nonce = run_id, nonce

        def __init__(self, _role):
            pass

        def receive(self, frame):
            return frame

        def send(self, frame):
            sent.append(frame)
            return b"frame\n"

        def latch(self):
            pass

    class Reader:
        def __init__(self, *_args):
            pass

        def read(self, *_args, **_kwargs):
            return next(frames)

        def has_data(self):
            return False

    (tmp_path / "control").mkdir(mode=0o700)
    deployment = SimpleNamespace(deployment={"administration": {
        "control_root": str(tmp_path / "control")}})
    monkeypatch.setattr(host_protocol, "ProtocolSession", Session)
    monkeypatch.setattr(host_protocol, "request_wire", lambda _request: wire)
    monkeypatch.setattr(host_policy, "decode_operation_context", lambda _raw: context)
    monkeypatch.setattr(host_supervisor, "_DeadlineFrameReader", Reader)
    monkeypatch.setattr(host_supervisor, "_STANDALONE_DEPLOYMENT", deployment, raising=False)
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    monkeypatch.setattr(host_supervisor, "_run_prepare_suite",
                        lambda *_args: probed.append(True) or "9" * 64)
    assert host_supervisor._serve_standalone_stdio(
        {"deployment_sha256": "f" * 64}, b"context", io.BytesIO(), io.BytesIO()) == 0
    assert [frame["event"] for frame in sent] == ["hello", "blocked"]
    assert sent[-1]["payload"] == {"request_sha256": request_sha, "phase": "prepare",
                                   "reason_code": "input_binding_mismatch"}
    assert probed == []
