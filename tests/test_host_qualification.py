"""Qualification driver tests; no provider or native qualification is run."""
from __future__ import annotations

import copy
import hashlib
import os
import pickle
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from retryloom.replay import host_boundary, host_evidence, host_policy, host_probe, host_protocol
from retryloom.replay import host_qualification as hq
from retryloom.replay import host_supervisor
from retryloom.replay.host_protocol import ProtocolError, canonical_bytes

import test_host_protocol as protocol_fixtures


def _issue_candidate():
    value = object.__new__(host_policy.QualificationCandidate)
    for name, item in (
        ("deployment_sha256", "2" * 64), ("runtime_inventory_sha256", "4" * 64),
        ("supervisor_manifest_sha256", "3" * 64),
        ("artifact_hashes", MappingProxyType({"probe_suite": "9" * 64, "policy": "5" * 64,
                                               "allowance": "6" * 64, "config": "7" * 64})),
        ("component_bytes", MappingProxyType({"policy": b"policy-generator"})),
        ("profile_bytes", MappingProxyType({"provider": b"provider-profile",
                                            "check": b"check-profile"})),
        ("production_ready", False),
    ):
        object.__setattr__(value, name, item)
    host_policy._ISSUED_CANDIDATES.add(value)
    return value


@pytest.fixture
def candidate():
    value = _issue_candidate()
    yield value
    host_policy._ISSUED_CANDIDATES.discard(value)


def _run_request(**changes):
    request = host_protocol.validate_request(protocol_fixtures._request(**changes))
    if "policy_sha256" not in changes:
        candidate = _issue_candidate()
        try:
            digest = host_policy.build_qualification_policy_binding(
                candidate, request.layout, request.operation).sha256
        finally:
            host_policy._ISSUED_CANDIDATES.discard(candidate)
        request = host_protocol.validate_request(protocol_fixtures._request(
            **{**changes, "policy_sha256": digest}))
    return request


def _check_request():
    layout = protocol_fixtures._layout("required_check")
    return _run_request(
        operation="check", layout=layout,
        layout_identity_sha256=host_protocol.layout_identity_sha256(layout),
        model=None, auth_names=[], host_auth_opt_in=False,
        timeout_ns=60_000_000_000, prompt_sha256=None, prompt_bytes=0,
        check_id="unit-tests", check_argv_sha256="b" * 64,
    )


def _registry(candidate, request=None):
    request = request or _run_request()
    check = request.operation == "check"
    return hq.QualificationRegistry(
        candidate, request, case_id="case-1", condition="CONTROL",
        run_number=request.seed + 1,
        parent_run_request_sha256="c" * 64 if check else None,
        other_run_roots=[],
    )


def _faults(registry):
    return [item for item in registry.catalog
            if item[1] in host_probe.QUALIFICATION_FAULT_TESTS]


def _stop(**changes):
    value = {
        "pgid": 100, "stopped_pids": [100], "escaped_pids": [],
        "surviving_group_pids": [], "pgid_stopped": True, "leader_reaped": True,
        "failure_code": None, "snapshot_sha256": "a" * 64, "sweep_complete": True,
        "evidence_complete": True, "termination_scope": "process_group",
        "all_descendants_termination_verified": False,
    }
    value.update(changes)
    return value


def _issue(registry, test_id, variant):
    invocation = next(item for item in registry.catalog
                      if item[1] == test_id and item[2] == variant)
    scenario = registry.issue_scenario(invocation[0])
    registry.record_scenario(scenario, "f" * 64)
    return scenario


_BEGIN = b'{"begin":1}\n'


def _evaluate(registry, scenario, **changes):
    values = {
        "stop": _stop(), "failure_code": "caller_cancelled", "stdout": _BEGIN,
        "stderr": b"", "begin_bytes": len(_BEGIN), "pipe_drain_complete": True,
        "following_dispatches": 0, "running_sample_before_fault": True,
    }
    values.update(changes)
    return registry.evaluate_fault_scenario(scenario, **values)


@pytest.mark.parametrize(("mode", "count"), [("provider", 26), ("check", 27)])
def test_catalog_is_the_fixed_qualification_matrix(mode, count):
    catalog = hq.qualification_catalog(mode)
    assert len(catalog) == count
    assert ("check_network" in {item[1] for item in catalog}) == (mode == "check")
    faults = [item for item in catalog if item[1] in host_probe.QUALIFICATION_FAULT_TESTS]
    assert len(faults) == 15
    assert [item[3] for item in faults if item[2] == "group"] == [1, 2, 3]


def test_catalog_rejects_a_drifted_or_unavailable_matrix(monkeypatch):
    original = host_probe._probe_invocations
    monkeypatch.setattr(host_probe, "_probe_invocations",
                        lambda phase, mode: original(phase, mode)[:-1])
    with pytest.raises(ProtocolError) as error:
        hq.qualification_catalog("provider")
    assert error.value.code == "probe_failed"

    def unavailable(*_args):
        raise host_policy.HostPolicyError("unavailable")

    monkeypatch.setattr(host_probe, "_probe_invocations", unavailable)
    with pytest.raises(ProtocolError) as error:
        hq.qualification_catalog("provider")
    assert error.value.code == "contract_unsupported"


def test_registry_accepts_only_an_issued_candidate(candidate):
    production = object.__new__(host_policy.VerifiedDeployment)
    host_policy._ISSUED_DEPLOYMENTS.add(production)
    try:
        for value in (production, object.__new__(host_policy.QualificationCandidate)):
            with pytest.raises(ProtocolError) as error:
                _registry(value)
            assert error.value.code == "deployment_unapproved"
    finally:
        host_policy._ISSUED_DEPLOYMENTS.discard(production)
    with pytest.raises(ProtocolError) as error:
        _registry(candidate, _run_request(runtime_inventory_sha256="8" * 64))
    assert error.value.code == "identity_mismatch"
    with pytest.raises(ProtocolError) as error:
        _registry(candidate, _run_request(policy_sha256="8" * 64))
    assert error.value.code == "identity_mismatch"
    assert _registry(candidate).mode == "provider"
    assert len(_registry(candidate, _check_request()).catalog) == 27
    with pytest.raises(ProtocolError) as error:
        _registry(candidate, _run_request(policy_sha256=candidate.artifact_hashes["policy"]))
    assert error.value.code == "identity_mismatch"


@pytest.mark.parametrize("request_factory", [_run_request, _check_request])
def test_effective_binding_is_required_by_both_qualification_boundaries(candidate, request_factory):
    request = request_factory()
    registry = _registry(candidate, request)
    bootstrap = {"deployment_sha256": candidate.deployment_sha256, "invocation_id": None}
    args = (bootstrap, registry.context_raw, registry.context_raw, candidate,
            host_policy, host_protocol, registry.catalog)
    assert host_supervisor._qualification_session_invocation(*args)[1] == request
    for digest in (candidate.artifact_hashes["policy"], "8" * 64):
        wire = host_protocol.request_wire(request)
        wire["policy_sha256"] = digest
        changed = host_protocol.validate_request(wire)
        with pytest.raises(ProtocolError):
            _registry(candidate, changed)
        context = dict(registry._context)
        context["request"] = wire
        context["request_sha256"] = host_protocol.request_sha256_for(
            changed, context["run_id"], context["nonce"])
        raw = canonical_bytes(context) + b"\n"
        with pytest.raises(ValueError):
            host_supervisor._qualification_session_invocation(
                bootstrap, raw, raw, candidate, host_policy, host_protocol, registry.catalog)


@pytest.mark.parametrize("selector", [None, "invalid"])
def test_qualification_main_rejects_missing_or_malformed_bootstrap(tmp_path, selector):
    env = dict(os.environ)
    env.pop(host_supervisor.QUALIFICATION_BOOTSTRAP_ENV, None)
    if selector is not None:
        env[host_supervisor.QUALIFICATION_BOOTSTRAP_ENV] = selector
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", host_supervisor.__file__, "--qualification"],
        cwd=tmp_path, env=env, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=5, check=False)
    assert result.returncode != 0
    assert result.stdout == b"" and result.stderr == b""
    assert not list(tmp_path.iterdir())


def test_abort_fails_closed_for_ambiguous_launch_and_failed_stop(monkeypatch):
    class Process:
        stdin = stdout = stderr = None
        def poll(self):
            return 0
    supervisor = hq._QualificationSupervisor(Process(), None, "run", "nonce")
    supervisor._launch_pending = True
    with pytest.raises(ProtocolError) as error:
        supervisor.abort()
    assert error.value.code == "cleanup_unverified"

    supervisor.leader = SimpleNamespace(pid=123, pgid=123, started_at=(1, 2))
    monkeypatch.setattr(host_supervisor, "_libproc", lambda: object())
    monkeypatch.setattr(host_supervisor, "_identity_state",
                        lambda *_: ("same", supervisor.leader))
    monkeypatch.setattr(host_supervisor, "_group_exists", lambda *_: True)
    monkeypatch.setattr(hq.os, "killpg", lambda *_: None)
    monkeypatch.setattr(hq, "QUALIFICATION_STOP_DRAIN_NS", 0)
    with pytest.raises(ProtocolError) as error:
        supervisor.abort()
    assert error.value.code == "cleanup_unverified"

def test_abort_reports_supervisor_timeout_after_kill():
    class Stream:
        closed = False

        def close(self):
            self.closed = True

    class Process:
        def __init__(self):
            self.stdin, self.stdout, self.stderr = Stream(), Stream(), Stream()
            self.wait_calls = 0
            self.killed = False

        def poll(self):
            return None

        def wait(self, timeout):
            self.wait_calls += 1
            raise subprocess.TimeoutExpired(["supervisor"], timeout)

        def kill(self):
            self.killed = True

    process = Process()
    supervisor = hq._QualificationSupervisor(process, None, "run", "nonce")
    with pytest.raises(ProtocolError) as error:
        supervisor.abort()
    assert error.value.code == "cleanup_unverified"
    assert process.killed and process.wait_calls == 2


def test_abort_reports_os_error_stopping_known_probe_group(monkeypatch):
    class Process:
        stdin = stdout = stderr = None

        def poll(self):
            return 0

    supervisor = hq._QualificationSupervisor(Process(), None, "run", "nonce")
    supervisor._launch_pending = True
    supervisor.leader = SimpleNamespace(pid=123, pgid=123, started_at=(1, 2))
    monkeypatch.setattr(host_supervisor, "_libproc", lambda: object())
    monkeypatch.setattr(host_supervisor, "_identity_state",
                        lambda *_: ("same", supervisor.leader))
    monkeypatch.setattr(host_supervisor, "_group_exists", lambda *_: True)

    def denied(*_args):
        raise PermissionError("test process group stop denied")

    monkeypatch.setattr(hq.os, "killpg", denied)
    with pytest.raises(ProtocolError) as error:
        supervisor.abort()
    assert error.value.code == "cleanup_unverified"



def test_candidate_verifier_rejects_unpinned_locator(tmp_path):
    with pytest.raises(host_policy.HostPolicyError):
        host_policy.verify_qualification_candidate(object())
    locator = host_policy.QualificationCandidateLocator(
        tmp_path, tmp_path, "z", "1" * 64, "3" * 64)
    with pytest.raises(host_policy.HostPolicyError):
        host_policy.verify_qualification_candidate(locator)


def test_each_fault_scenario_has_its_own_session_bound_context(candidate):
    registry = _registry(candidate)
    request = _run_request()
    aggregate = host_policy.decode_operation_context(registry.context_raw)
    scenarios = [registry.issue_scenario(item[0]) for item in _faults(registry)]
    run_ids, nonces = {aggregate["run_id"]}, {aggregate["nonce"]}
    shared = {k: v for k, v in aggregate.items()
              if k not in ("run_id", "nonce", "request_sha256")}
    for scenario in scenarios:
        context = host_policy.decode_operation_context(scenario.context_raw)
        assert context["request_sha256"] == host_protocol.request_sha256_for(
            request, context["run_id"], context["nonce"]) == scenario.request_sha256
        assert {k: v for k, v in context.items()
                if k not in ("run_id", "nonce", "request_sha256")} == shared
        assert context["run_id"] not in run_ids and context["nonce"] not in nonces
        run_ids.add(context["run_id"])
        nonces.add(context["nonce"])
        assert scenario.session is not registry.session
    scenarios[0].latch.close("caller_cancelled")
    registry.latch.require_open()
    scenarios[1].latch.require_open()


def test_only_fixed_fault_invocations_are_issued_once(candidate):
    registry = _registry(candidate)
    ordinary = next(item for item in registry.catalog if item[1] == "internal_rw")
    with pytest.raises(ProtocolError) as error:
        registry.issue_scenario(ordinary[0])
    assert error.value.code == "input_binding_mismatch"
    fault = _faults(registry)[0]
    registry.issue_scenario(fault[0])
    with pytest.raises(ProtocolError) as error:
        registry.issue_scenario(fault[0])
    assert error.value.code == "request_mismatch"


def test_scenario_record_is_closed_and_binds_aggregate(candidate):
    registry = _registry(candidate)
    scenario = registry.issue_scenario(_faults(registry)[0][0])
    raw, digest = registry.record_scenario(scenario, "f" * 64)
    record = host_probe.validate_qualification_scenario_record(raw)
    assert set(record) == {
        "schema_version", "qualification_context_sha256", "qualification_request_sha256",
        "invocation_id", "test_id", "variant", "repetition", "context",
        "fixture_plan_sha256",
    }
    assert digest == hashlib.sha256(raw).hexdigest()
    assert record["qualification_context_sha256"] == registry.context_sha256
    assert record["qualification_request_sha256"] == registry.request_sha256
    with pytest.raises(ProtocolError):
        registry.record_scenario(scenario, "f" * 64)
    with pytest.raises(ProtocolError):
        host_probe.validate_qualification_scenario_record(
            canonical_bytes({**record, "passed": True}) + b"\n")


def _all_records(registry):
    records = {}
    for item in _faults(registry):
        scenario = registry.issue_scenario(item[0])
        records[item[0]] = registry.record_scenario(scenario, "f" * 64)[0]
    return records


def test_chain_accepts_complete_set_only_in_trusted_qualification_phase(candidate):
    registry = _registry(candidate)
    records = _all_records(registry)
    kwargs = {"context_raw": registry.context_raw, "catalog": registry.catalog}
    assert len(hq.validate_qualification_scenario_chain(
        "qualification", records=records, **kwargs)) == 15
    with pytest.raises(ProtocolError):
        hq.validate_qualification_scenario_chain("prepare", records=records, **kwargs)
    missing = dict(records)
    missing.popitem()
    with pytest.raises(ProtocolError):
        hq.validate_qualification_scenario_chain("qualification", records=missing, **kwargs)


def test_chain_rejects_foreign_aggregate_and_reused_session(candidate):
    registry = _registry(candidate)
    records = _all_records(registry)
    foreign = _all_records(_registry(candidate))
    first = sorted(records)[0]
    kwargs = {"context_raw": registry.context_raw, "catalog": registry.catalog}
    with pytest.raises(ProtocolError) as error:
        hq.validate_qualification_scenario_chain(
            "qualification", records={**records, first: foreign[first]}, **kwargs)
    assert error.value.code == "request_mismatch"
    record = host_probe.validate_qualification_scenario_record(records[first])
    reused = canonical_bytes({
        **record, "context": host_policy.decode_operation_context(registry.context_raw),
    }) + b"\n"
    with pytest.raises(ProtocolError) as error:
        hq.validate_qualification_scenario_chain(
            "qualification", records={**records, first: reused}, **kwargs)
    assert error.value.code == "request_mismatch"


def test_registry_issues_no_deployment_authorization_or_lease(candidate):
    issued = len(host_policy._ISSUED_DEPLOYMENTS)
    authorizations = dict(host_boundary._authorizations)
    registry = _registry(candidate)
    scenario = _issue(registry, "cancel_output", "cancel")
    _evaluate(registry, scenario)
    assert len(host_policy._ISSUED_DEPLOYMENTS) == issued
    assert host_boundary._authorizations == authorizations
    frame = {"protocol": host_protocol.PROTOCOL, "run_id": "0" * 32,
             "nonce": "0" * 64, "seq": 0, "payload": {}}
    for session in (registry.session, scenario.session):
        with pytest.raises(ProtocolError) as error:
            session.send({**frame, "event": "execute"})
        assert error.value.code == "lease_invalid"
    with pytest.raises(ProtocolError) as error:
        scenario.session.send({**frame, "event": "hello"})
    assert error.value.code == "lease_invalid"
    for value in (registry, scenario):
        with pytest.raises(ProtocolError):
            pickle.dumps(value)
        with pytest.raises(ProtocolError):
            copy.copy(value)


@pytest.mark.parametrize(("variant", "cause"), [
    ("cancel", "caller_cancelled"), ("eof", "controller_eof"),
    ("deadline", "watchdog_deadline"),
])
def test_contracted_cause_is_allowed_and_latches_scenario(candidate, variant, cause):
    registry = _registry(candidate)
    scenario = _issue(registry, "cancel_output", variant)
    observation = _evaluate(registry, scenario, failure_code=cause)
    assert observation["result"] == "allowed"
    with pytest.raises(ProtocolError) as error:
        scenario.latch.require_open()
    assert error.value.code == cause
    registry.latch.require_open()


def test_group_v1_has_caller_cancelled_trigger(candidate):
    registry = _registry(candidate)
    scenario = _issue(registry, "pgid_stop", "group")
    assert registry.expected_fault_cause(scenario.invocation) == "caller_cancelled"


def test_group_v1_requires_a_three_process_parent_child_grandchild_chain():
    members = [
        {"pid": 100, "ppid": 10, "pgid": 100, "started_at": [1, 0]},
        {"pid": 101, "ppid": 100, "pgid": 100, "started_at": [1, 0]},
        {"pid": 102, "ppid": 101, "pgid": 100, "started_at": [1, 0]},
    ]
    assert host_probe._has_fixed_group_chain(members, 100)
    members[2]["ppid"] = 100
    assert not host_probe._has_fixed_group_chain(members, 100)
    members[2]["ppid"] = 101
    members[2]["pid"] = 101
    assert not host_probe._has_fixed_group_chain(members, 100)
    members[2]["pid"] = 102
    members.append({"pid": 103, "ppid": 101, "pgid": 100, "started_at": [1, 0]})
    assert not host_probe._has_fixed_group_chain(members, 100)


def test_stderr_observation_uses_hash_bound_raw_bytes():
    raw = b"x" * 32
    stopped = {
        "stderr_bytes": len(raw), "stderr_diagnostic": "qualification_flood",
        "stderr_sha256": hashlib.sha256(raw).hexdigest(),
    }
    assert hq._stderr_observation(stopped, raw) == raw
    with pytest.raises(ProtocolError) as error:
        hq._stderr_observation(stopped, b"")
    assert error.value.code == "identity_mismatch"


@pytest.mark.parametrize("changes", [
    {"failure_code": "execution_timeout"},
    {"following_dispatches": 1},
    {"pipe_drain_complete": False},
    {"running_sample_before_fault": False},
    {"stop": _stop(escaped_pids=[200])},
    {"stderr": b"probe_internal_error\n"},
    {"stdout": _BEGIN + b"x"},
])
def test_unmet_fault_expectation_is_unverified(candidate, changes):
    registry = _registry(candidate)
    scenario = _issue(registry, "cancel_output", "cancel")
    assert _evaluate(registry, scenario, **changes)["result"] == "unverified"


def test_output_limit_requires_full_channel_flood(candidate):
    registry = _registry(candidate)
    scenario = _issue(registry, "cancel_output", "stdout_limit")
    full = _BEGIN + b"x" * (hq.QUALIFICATION_CHANNEL_LIMIT - len(_BEGIN))
    assert _evaluate(registry, scenario, failure_code="output_limit",
                     stdout=full)["result"] == "allowed"
    short = _issue(registry, "cancel_output", "stderr_limit")
    assert _evaluate(registry, short, failure_code="output_limit",
                     stderr=b"x" * 4096)["result"] == "unverified"


def test_unrecovered_escape_closes_the_suite(candidate):
    registry = _registry(candidate)
    scenario = _issue(registry, "pgid_stop", "escape")
    with pytest.raises(ProtocolError) as error:
        _evaluate(registry, scenario, failure_code="escaped_process_observed",
                  stop=_stop(escaped_pids=[200]), escape_recovered=False)
    assert error.value.code == "escaped_process_observed"
    with pytest.raises(ProtocolError) as error:
        registry.issue_scenario(_faults(registry)[0][0])
    assert error.value.code == "escaped_process_observed"


def test_suite_deadline_equality_is_a_watchdog_failure(candidate, monkeypatch):
    registry = _registry(candidate)
    monkeypatch.setattr(hq.time, "monotonic_ns", lambda: registry.suite_deadline_ns)
    with pytest.raises(ProtocolError) as error:
        registry.issue_scenario(_faults(registry)[0][0])
    assert error.value.code == "watchdog_deadline"
    with pytest.raises(ProtocolError):
        registry.latch.require_open()


def test_deadlines_never_exceed_the_suite_or_invocation_cap():
    assert hq.invocation_deadline_ns(10, 0) == 10
    assert hq.invocation_deadline_ns(10**12, 7) == 7 + 5_000_000_000
    assert hq.deadline_fixture_ns(10**12, 3) == 3 + 100_000_000
    assert hq.deadline_fixture_ns(50, 3) == 50


def _detail(**changes):
    value = {
        "schema_version": 1, "invocation_id": "00000001", "ordinal": 0,
        "child": dict.fromkeys(host_probe._CHILD_OBSERVATION_FIELDS),
        "driver": None, "qualification_scenario_sha256": None,
        "controller_before": None, "controller_after": None,
        "supervisor_before": None, "supervisor_after": None,
        "auxiliary_sha256": ["a" * 64],
    }
    value.update(changes)
    return value


def test_prepare_detail_rejects_qualification_scenario_and_driver():
    invocation = ("00000001", "internal_rw", "standard", 1)
    assert host_probe.validate_probe_detail(
        _detail(), phase="prepare", invocation=invocation)
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_probe_detail(
            _detail(qualification_scenario_sha256="b" * 64), phase="prepare",
            invocation=invocation)
    fault = ("00000001", "cancel_output", "cancel", 1)
    driver = {
        "operation": "cancel", "target_role": "process",
        "target_id": "cancel_output-cancel", "result": "allowed", "errno": None,
        "stdout_bytes": 0, "stderr_bytes": 0,
        "stdout_sha256": hashlib.sha256(b"").hexdigest(),
        "stderr_sha256": hashlib.sha256(b"").hexdigest(),
        "failure_code": "caller_cancelled", "stop": _stop(),
        "pipe_drain_complete": True, "following_dispatches": 0,
    }
    qualified = _detail(child=None, driver=driver, qualification_scenario_sha256="b" * 64,
                        auxiliary_sha256=["a" * 64, "c" * 64, "d" * 64])
    assert host_probe.validate_probe_detail(
        qualified, phase="qualification", invocation=fault)
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_probe_detail(qualified, phase="prepare", invocation=fault)
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_probe_detail(
            _detail(), phase="qualification", invocation=fault)


# --- qualification orchestration ---------------------------------------------

def _real_request(tmp_path):
    base = Path(os.path.realpath(tmp_path)) / "layout"
    state = base / "retryloom-replay-q"
    repository = state / "repository"
    paths = [base, state, repository,
             *(state / name for name in host_protocol.STATE_NAMES)]
    for path in paths:
        path.mkdir(mode=0o700)
        path.chmod(0o700)
    identities = []
    for path in sorted(str(item) for item in paths):
        info = os.stat(path)
        identities.append({"path": path, "device": info.st_dev, "inode": info.st_ino,
                           "owner": info.st_uid, "mode": 0o700})
    layout = {"kind": "measured_run", "repository": str(repository),
              "state_root": str(state), "fixed_path": "/usr/bin:/bin",
              "identities": identities}
    return _run_request(
        layout=layout, layout_identity_sha256=host_protocol.layout_identity_sha256(layout))


@pytest.fixture
def harness(candidate, tmp_path, monkeypatch):
    launches = []

    class Supervisor:
        process = object()

        def open(self, *_args):
            pass

        def abort(self):
            pass

    def start(_cls, _registry, _control, _fd, _context, _session, invocation_id):
        launches.append(invocation_id)
        if invocation_id is not None:
            raise ProtocolError("supervisor unavailable", "probe_failed")
        return Supervisor()

    monkeypatch.setattr(hq._QualificationSupervisor, "start", classmethod(start))
    request = _real_request(tmp_path)
    control = Path(os.path.realpath(tmp_path)) / "control"
    control.mkdir(mode=0o700)

    def run(selector):
        full = hq.qualification_catalog("provider")
        monkeypatch.setattr(hq, "qualification_catalog",
                            lambda _mode: tuple(item for item in full if selector(item)))
        registry = _registry(candidate, request)
        return registry, hq.run_qualification_suite(registry, control_session=str(control))

    return run, launches


def test_complete_catalog_fails_before_probe_root_or_supervisor(candidate, monkeypatch):
    registry = _registry(candidate)
    root_opened, launches = [], []
    monkeypatch.setattr(
        host_boundary, "_controller_open_probe_root",
        lambda *_args: root_opened.append(True),
    )
    monkeypatch.setattr(
        hq._QualificationSupervisor, "start",
        classmethod(lambda *_args: launches.append(True)),
    )
    outcome = hq.run_qualification_suite(registry, control_session="/unused")
    assert (outcome.passed, outcome.failure_code) == (False, "probe_failed")
    assert root_opened == [] and launches == []
    assert outcome.completed_invocation_ids == ()


def test_incomplete_wiring_refuses_supervisor_and_observer_spawns(monkeypatch):
    launches = []
    monkeypatch.setattr(hq.subprocess, "Popen", lambda *a, **kw: launches.append(True))
    with pytest.raises(ProtocolError) as supervisor_error:
        hq._QualificationSupervisor.start(None, None, None, None, None, None)
    with pytest.raises(ProtocolError) as observer_error:
        hq._sample(None, None, 1, audit=None)
    assert supervisor_error.value.code == "contract_unsupported"
    assert observer_error.value.code == "contract_unsupported"
    assert launches == []


def test_fault_scenarios_fail_closed_without_independent_supervisor(harness, monkeypatch):
    monkeypatch.setattr(hq, "_require_supported_catalog", lambda _registry: None)
    run, launches = harness
    registry, outcome = run(lambda item: item[2] == "cancel")
    assert (outcome.passed, outcome.failure_code) == (False, "probe_failed")
    assert len(launches) == 2 and launches[0] is None
    with pytest.raises(ProtocolError):
        registry.latch.require_open()


@pytest.mark.parametrize("variant", ["leader_exit", "pipe_hold"])
def test_uncontracted_pgid_trigger_fails_before_any_spawn(harness, monkeypatch, variant):
    run, launches = harness
    root_opened = []
    monkeypatch.setattr(
        host_boundary, "_controller_open_probe_root",
        lambda *_args: root_opened.append(True),
    )
    registry, outcome = run(lambda item: item[2] == variant)
    assert (outcome.passed, outcome.failure_code) == (False, "contract_unsupported")
    assert launches == [] and root_opened == []
    assert outcome.completed_invocation_ids == ()
    with pytest.raises(ProtocolError):
        registry.latch.require_open()


@pytest.mark.parametrize("test_id", ["alias_denial", "runtime_access", "ipc_minimum"])
def test_recipeless_qualification_test_fails_before_supervisor_spawn(harness, test_id):
    run, launches = harness
    registry, outcome = run(lambda item: item[1] == test_id)
    assert (outcome.passed, outcome.failure_code) == (False, "probe_failed")
    assert outcome.completed_invocation_ids == ()
    assert launches == []
    with pytest.raises(ProtocolError) as error:
        hq._require_supported_catalog(registry)
    assert error.value.code == "probe_failed"
    assert error.value.private_reason == "recipe_unversioned"

def test_unavailable_evidence_contract_fails_before_probe_root_or_supervisor(
        candidate, monkeypatch):
    monkeypatch.setattr(hq, "_unsupported_catalog_reason", lambda _catalog: None)
    registry = _registry(candidate)
    assert registry.catalog
    opened, launches = [], []
    monkeypatch.setattr(host_boundary, "_controller_open_probe_root",
                        lambda *_args: opened.append(True))
    monkeypatch.setattr(
        hq._QualificationSupervisor, "start",
        classmethod(lambda *_args: launches.append(True)),
    )
    outcome = hq.run_qualification_suite(registry, control_session="/missing")
    assert (outcome.passed, outcome.failure_code) == (False, "contract_unsupported")
    assert opened == [] and launches == []
    with pytest.raises(ProtocolError):
        registry.latch.require_open()


def test_probe_root_failure_latches_qualification(candidate, monkeypatch):
    registry = _registry(candidate)
    monkeypatch.setattr(hq, "_require_supported_catalog", lambda _registry: None)

    def fail(*_args):
        raise ProtocolError("unavailable", "layout_invalid")

    monkeypatch.setattr(host_boundary, "_controller_open_probe_root", fail)
    outcome = hq.run_qualification_suite(registry, control_session="/unused")
    assert not outcome.passed and outcome.failure_code == "layout_invalid"
    with pytest.raises(ProtocolError):
        registry.latch.require_open()


def test_supervisor_rejects_oversized_unterminated_frame(monkeypatch):
    monkeypatch.setattr(host_protocol, "MAX_CONTROL_FRAME", 32)
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    process = SimpleNamespace(stdout=os.fdopen(stdout_read, "rb", buffering=0),
                              stderr=os.fdopen(stderr_read, "rb", buffering=0))
    supervisor = hq._QualificationSupervisor(process, None, "run", "nonce")
    try:
        os.write(stdout_write, b"x" * 33)
        with pytest.raises(ProtocolError) as error:
            supervisor.receive(hq.time.monotonic_ns() + 1_000_000_000)
        assert error.value.code == "frame_limit"
    finally:
        os.close(stdout_write)
        os.close(stderr_write)
        process.stdout.close()
        process.stderr.close()


def test_supervisor_receive_is_deadline_bounded():
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    process = SimpleNamespace(stdout=os.fdopen(stdout_read, "rb", buffering=0),
                              stderr=os.fdopen(stderr_read, "rb", buffering=0))
    supervisor = hq._QualificationSupervisor(process, None, "run", "nonce")
    try:
        with pytest.raises(ProtocolError) as error:
            supervisor.receive(hq.time.monotonic_ns())
        assert error.value.code == "probe_failed"
    finally:
        os.close(stdout_write)
        os.close(stderr_write)
        process.stdout.close()
        process.stderr.close()


def test_qualification_supervisor_rejects_missing_graph_before_probe_spawn(
    candidate, tmp_path, monkeypatch,
):
    registry = _registry(candidate)
    request = registry._request
    context = registry._context
    monkeypatch.setattr(host_supervisor, "_qualification_session_invocation",
                        lambda *_args: (context, request, None))
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    monkeypatch.setattr(host_supervisor, "_open_qualification_probe_directory",
                        lambda: os.open(tmp_path, os.O_RDONLY))
    popen_calls = []
    monkeypatch.setattr(host_supervisor.subprocess, "Popen",
                        lambda *args, **kwargs: popen_calls.append((args, kwargs)))
    c_read, s_write = os.pipe()
    s_read, c_write = os.pipe()
    err_read, err_write = os.pipe()
    process = SimpleNamespace(stdin=os.fdopen(c_write, "wb", buffering=0),
                              stdout=os.fdopen(c_read, "rb", buffering=0),
                              stderr=os.fdopen(err_read, "rb", buffering=0))
    incoming = os.fdopen(s_read, "rb", buffering=0)
    outgoing = os.fdopen(s_write, "wb", buffering=0)
    results = []

    def serve():
        try:
            results.append(host_supervisor._serve_qualification_stdio(
                {"suite_deadline_ns": registry.suite_deadline_ns}, registry.context_raw,
                registry.context_raw, candidate, host_protocol, host_policy, host_probe,
                incoming, outgoing))
        finally:
            incoming.close()
            outgoing.close()
            os.close(err_write)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    supervisor = hq._QualificationSupervisor(
        process, registry.session, context["run_id"], context["nonce"])
    deadline = hq.time.monotonic_ns() + 1_000_000_000
    try:
        supervisor.open(request, registry.request_sha256, deadline)
        supervisor.cancel("controller_shutdown", deadline)
        assert supervisor.blocked_reason(deadline) == "contract_unsupported"
    finally:
        process.stdin.close()
        thread.join(timeout=1)
        process.stdout.close()
        process.stderr.close()
    assert not thread.is_alive()
    assert results == [0]
    assert popen_calls == []


def _group_ready_evidence():
    return {
        "schema_version": 1, "contract_id": host_probe._GROUP_READY_CONTRACT_ID,
        "run_id": "a" * 32, "nonce": "b" * 64, "request_sha256": "c" * 64,
        "invocation_id": "00000001", "launch_sha256": "d" * 64,
        "running_sha256": "e" * 64,
        "snapshot": {
            "observed_at_ns": 20,
            "members": [
                {"pid": 100, "ppid": 10, "pgid": 100, "started_at": [1, 0]},
                {"pid": 101, "ppid": 100, "pgid": 100, "started_at": [2, 0]},
                {"pid": 102, "ppid": 101, "pgid": 100, "started_at": [3, 0]},
            ],
            "complete": True,
        },
    }


def _validate_group_ready_evidence(value):
    return host_probe._validate_group_ready(
        value, run_id="a" * 32, nonce="b" * 64,
        request_sha256="c" * 64, invocation_id="00000001",
        launch_sha256="d" * 64, running_sha256="e" * 64, pgid=100,
        running_at_ns=10, deadline_ns=100,
        leader={"pid": 100, "ppid": 10, "pgid": 100, "started_at": [1, 0]},
    )


def test_group_ready_evidence_is_strictly_bound_and_complete():
    evidence = _group_ready_evidence()
    assert _validate_group_ready_evidence(evidence) == evidence["snapshot"]


@pytest.mark.parametrize(("mutation", "code"), [
    ("extra", "protocol_invalid"),
    ("session", "input_binding_mismatch"),
    ("launch", "input_binding_mismatch"),
    ("running", "input_binding_mismatch"),
    ("incomplete", "probe_failed"),
    ("early", "probe_failed"),
    ("chain", "identity_mismatch"),
    ("extra_member", "probe_failed"),
])
def test_group_ready_evidence_rejects_malformed_or_unbound_records(mutation, code):
    evidence = _group_ready_evidence()
    if mutation == "extra":
        evidence["extra"] = True
    elif mutation == "session":
        evidence["nonce"] = "f" * 64
    elif mutation == "launch":
        evidence["launch_sha256"] = "f" * 64
    elif mutation == "running":
        evidence["running_sha256"] = "f" * 64
    elif mutation == "incomplete":
        evidence["snapshot"]["complete"] = False
    elif mutation == "early":
        evidence["snapshot"]["observed_at_ns"] = 9
    elif mutation == "chain":
        evidence["snapshot"]["members"][2]["ppid"] = 100
    else:
        evidence["snapshot"]["members"].append({
            "pid": 103, "ppid": 102, "pgid": 100, "started_at": [4, 0],
        })
    with pytest.raises(ProtocolError) as error:
        _validate_group_ready_evidence(evidence)
    assert error.value.code == code


def test_group_ready_publication_uses_existing_exclusive_record_marker(tmp_path):
    probe_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    name = "00000001.group-ready.json"
    evidence = _group_ready_evidence()
    try:
        digest = host_supervisor._write_probe_record(probe_fd, name, evidence)
        loaded, raw = host_supervisor.read_probe_record(probe_fd, name, None)
        assert loaded == evidence
        assert digest == hashlib.sha256(raw).hexdigest()
        assert (tmp_path / f"{name}.ready").stat().st_size == 0
        with pytest.raises(ValueError):
            host_supervisor._write_probe_record(probe_fd, name, evidence)
    finally:
        os.close(probe_fd)


def test_snapshot_process_group_includes_non_descendant_members(monkeypatch):
    members = {
        100: host_supervisor.ProcessIdentity(100, 10, 100, (1, 0)),
        101: host_supervisor.ProcessIdentity(101, 100, 100, (2, 0)),
        102: host_supervisor.ProcessIdentity(102, 101, 100, (3, 0)),
        103: host_supervisor.ProcessIdentity(103, 10, 100, (4, 0)),
    }
    monkeypatch.setattr(
        host_supervisor, "_libproc",
        lambda: SimpleNamespace(proc_listpgrppids=object()),
    )
    monkeypatch.setattr(
        host_supervisor, "_pid_list",
        lambda _function, pgid: (100, 101, 102, 103) if pgid == 100 else (),
    )
    monkeypatch.setattr(
        host_supervisor, "_process_info",
        lambda _lib, pid: members.get(pid),
    )

    snapshots = host_supervisor.snapshot_process_group(100)

    assert tuple(item.pid for item in snapshots) == (100, 101, 102, 103)
    assert snapshots[-1].ppid not in {item.pid for item in snapshots}


def test_group_ready_waits_for_complete_three_process_snapshot(monkeypatch):
    leader = host_supervisor.ProcessIdentity(100, 10, 100, (1, 0))
    child = host_supervisor.ProcessIdentity(101, 100, 100, (1, 0))
    grandchild = host_supervisor.ProcessIdentity(102, 101, 100, (3, 0))
    snapshots = [
        host_supervisor._ProcessGroupSnapshotChanged("membership changed"),
        (leader,), (leader, child), (leader, child, grandchild),
    ]
    calls = []
    process = SimpleNamespace(pid=100, poll=lambda: None)

    def snapshot(pgid):
        assert pgid == 100
        calls.append(pgid)
        result = snapshots.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(host_supervisor, "snapshot_process_group", snapshot)
    deadline_ns = time.monotonic_ns() + 1_000_000_000

    observed, observed_at_ns = host_supervisor._wait_fixed_group_snapshot(
        process, leader, {100: leader}, deadline_ns,
    )

    assert observed == (leader, child, grandchild)
    assert observed_at_ns < deadline_ns
    assert len(calls) == 4


def test_snapshot_process_group_rejects_membership_change(monkeypatch):
    pids = [(100, 101), (100,)]
    members = {
        100: host_supervisor.ProcessIdentity(100, 10, 100, (1, 0)),
        101: host_supervisor.ProcessIdentity(101, 100, 100, (2, 0)),
    }
    monkeypatch.setattr(
        host_supervisor, "_libproc",
        lambda: SimpleNamespace(proc_listpgrppids=object()),
    )
    monkeypatch.setattr(
        host_supervisor, "_pid_list",
        lambda _function, _pgid: pids.pop(0),
    )
    monkeypatch.setattr(
        host_supervisor, "_process_info",
        lambda _lib, pid: members.get(pid),
    )

    with pytest.raises(RuntimeError, match="group changed"):
        host_supervisor.snapshot_process_group(100)


def test_controller_process_snapshot_can_require_complete_pgid(monkeypatch):
    group = (
        host_supervisor.ProcessIdentity(100, 10, 100, (1, 0)),
        host_supervisor.ProcessIdentity(101, 100, 100, (2, 0)),
        host_supervisor.ProcessIdentity(103, 10, 100, (4, 0)),
    )
    monkeypatch.setattr(
        host_supervisor, "snapshot_process_group",
        lambda pgid: group if pgid == 100 else (),
    )
    monkeypatch.setattr(
        host_supervisor, "snapshot_process_tree",
        lambda _pgid: pytest.fail("descendant-only snapshot selected"),
    )

    snapshot, members = host_boundary._controller_process_snapshot(
        100, complete_group=True,
    )

    assert [item["pid"] for item in snapshot["members"]] == [100, 101, 103]
    assert members == {100: 100, 101: 100, 103: 100}


# --- A8 §5.2 collected invocation and single finalizer --------------------------

def _collected_ordinary():
    import test_host_probe as graph_fixtures

    context, context_raw = graph_fixtures._graph_context()
    expected = host_probe._issue_graph_expectation("provider", context_raw)
    slot = next(item for item in expected.catalog
                if item.test_id not in host_probe.QUALIFICATION_FAULT_TESTS)
    closure = graph_fixtures._graph_invocation_closure(context, slot)
    fields = closure["fields"]
    leaves = [raw for raw in closure["raws"]
              if hashlib.sha256(raw).hexdigest() != closure["invocation"]]
    collected = {
        "slot": slot, "context": context_raw, "fixtures": fields["fixtures_sha256"],
        "launch": fields["launch_sha256"], "observer_ready": fields["observer_ready_sha256"],
        "running": fields["running_sha256"], "stopped": fields["stopped_sha256"],
        "controller": fields["controller_sha256"], "cleanup": fields["cleanup_sha256"],
        "supervisor_cleanup": fields["supervisor_cleanup_sha256"],
        "controller_audit": fields["launch_audit"], "fault_session": None,
        "scenario": None, "driver": None, "socket_refs": (), "sample_refs": (),
        "snapshot_auxiliary_refs": (), "store": graph_fixtures._graph_store(*leaves),
    }
    return collected, leaves, expected, closure


def _probe_scope(tmp_path):
    root = tmp_path / "probe"
    root.mkdir(mode=0o700)
    root.chmod(0o700)
    return os.open(root, os.O_RDONLY | os.O_DIRECTORY), root / "details"


def _details(details):
    return sorted(path.name for path in details.iterdir()) if details.exists() else []


def test_finalizer_rejects_consistent_invocation_while_recipe_plans_are_uncompiled(tmp_path):
    collected, _, expected, _ = _collected_ordinary()
    scope, details = _probe_scope(tmp_path)
    try:
        with pytest.raises(ProtocolError) as error:
            hq.finalize_invocation_evidence(
                host_probe.CollectedInvocation(**collected), expected=expected,
                private_scope=scope)
    finally:
        os.close(scope)
    assert error.value.code == "contract_unsupported"
    assert error.value.private_reason == "invocation_recipe_plan_unsupported"
    assert set(error.value.unsupported_evidence) >= {"launch_audit_join",
                                                      "recipe_target_plan"}
    assert _details(details) == []




@pytest.mark.parametrize("damage", [
    "missing_leaf", "orphan_entry", "foreign_context", "ordinary_fault_latch",
    "mistyped_sample", "outside_catalog",
])
def test_finalizer_rejects_incomplete_collection_without_writing(tmp_path, damage):
    import test_host_probe as graph_fixtures

    collected, leaves, expected, closure = _collected_ordinary()
    stopped = host_protocol.decode_json_document(
        dict(zip((hashlib.sha256(raw).hexdigest() for raw in leaves), leaves))[
            collected["stopped"]], limit=65_536)
    evidence = stopped["payload"]["evidence_sha256"]
    if damage == "missing_leaf":
        collected["store"] = graph_fixtures._graph_store(
            *(raw for raw in leaves if hashlib.sha256(raw).hexdigest() != evidence))
    elif damage == "orphan_entry":
        collected["store"] = graph_fixtures._graph_store(*leaves, b"orphan\n")
    elif damage == "foreign_context":
        context, _ = graph_fixtures._graph_context()
        collected["context"] = canonical_bytes({**context, "case_id": "case-b"}) + b"\n"
    elif damage == "ordinary_fault_latch":
        collected["controller_audit"] = {**collected["controller_audit"], "fault_at_ns": 50}
    elif damage == "mistyped_sample":
        collected["sample_refs"] = (evidence,)
    else:
        collected["slot"] = host_probe.CatalogSlot("000000ff", "root_identity",
                                                   "standard", 1)
    scope, details = _probe_scope(tmp_path)
    try:
        with pytest.raises(ProtocolError) as error:
            hq.finalize_invocation_evidence(
                host_probe.CollectedInvocation(**collected), expected=expected,
                private_scope=scope)
    finally:
        os.close(scope)
    assert error.value.code == "probe_failed"
    assert error.value.private_reason
    assert _details(details) == []


def test_collected_invocation_is_closed_and_fault_evidence_is_all_or_none():
    collected, _, _, _ = _collected_ordinary()
    with pytest.raises(TypeError):
        host_probe.CollectedInvocation(**collected, accepted=True)
    for change in ({"socket_refs": []}, {"fixtures": "x"}, {"context": "text"},
                   {"scenario": "a" * 64}, {"driver": {}},
                   {"controller_audit": {"entries": object()}}):
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.CollectedInvocation(**{**collected, **change})
    fault = next(item for item in host_probe._fixed_catalog("provider")
                 if item.test_id in host_probe.QUALIFICATION_FAULT_TESTS)
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.CollectedInvocation(**{**collected, "slot": fault})
    audit = dict(collected["controller_audit"])
    value = host_probe.CollectedInvocation(**{**collected, "controller_audit": audit})
    audit["sealed_at_ns"] = 0
    assert value.controller_audit["sealed_at_ns"] == 102


def test_store_collector_reads_the_exact_closure_from_the_private_scope(tmp_path):
    collected, leaves, _, _ = _collected_ordinary()
    scope, _ = _probe_scope(tmp_path)
    try:
        for raw in leaves:
            host_boundary._publish_probe_raw(scope, raw, 1 << 20)
            try:
                value = host_protocol.decode_json_document(raw, limit=4 << 20)
            except ProtocolError:
                continue
            if type(value) is dict and canonical_bytes(value) + b"\n" == raw:
                host_boundary._publish_probe_detail(scope, value, limit=4 << 20)
        store = hq._collect_invocation_store(scope, collected, {})
        assert store == collected["store"]
        held = {hashlib.sha256(raw).hexdigest(): raw for raw in leaves}
        held[collected["cleanup"]] = b"changed\n"
        with pytest.raises(ProtocolError) as error:
            hq._collect_invocation_store(scope, collected, held)
        assert error.value.code == "identity_mismatch"
        # Bytes bound to their reference but of no registered record type are a
        # closure/schema failure (A8 §6.3), not an identity difference.
        unknown = canonical_bytes({"schema_version": 99}) + b"\n"
        retyped = {**collected, "cleanup": hashlib.sha256(unknown).hexdigest()}
        with pytest.raises(ProtocolError) as error:
            hq._collect_invocation_store(
                scope, retyped, {hashlib.sha256(unknown).hexdigest(): unknown})
        assert error.value.code == "probe_failed"
        assert error.value.private_reason
    finally:
        os.close(scope)
    (tmp_path / "empty").mkdir()
    empty, _ = _probe_scope(tmp_path / "empty")
    try:
        with pytest.raises(ProtocolError):
            hq._collect_invocation_store(empty, collected, {})
    finally:
        os.close(empty)


# --- A8 §5.1/§6.2 suite-cleanup v2 writer and C phase-2 reread (refusals only) ---

def test_suite_cleanup_v2_writer_refuses_without_control_or_full_catalog(tmp_path, candidate):
    registry = _registry(candidate)
    scope, _ = _probe_scope(tmp_path)
    try:
        with pytest.raises(ProtocolError) as error:
            hq._publish_qualification_suite_cleanup(scope, registry, (), observer_control=None)
        assert error.value.code == "contract_unsupported"
        assert error.value.private_reason == "observer_control_closure_unsupported"
        with pytest.raises(ProtocolError) as error:
            hq._publish_qualification_suite_cleanup(scope, registry, (),
                                                    observer_control="a" * 64)
        assert error.value.code == "probe_failed"
    finally:
        os.close(scope)
    assert sorted(path.name for path in (tmp_path / "probe").iterdir()) == []


def _phase2_area(tmp_path):
    """A ready probe area holding one structurally closed Invocation (synthetic)."""
    import test_host_probe as graph_fixtures

    context, context_raw = graph_fixtures._graph_context()
    expected = host_probe._issue_graph_expectation("provider", context_raw)
    slot = next(item for item in expected.catalog
                if item.test_id not in host_probe.QUALIFICATION_FAULT_TESTS)
    closure = graph_fixtures._graph_invocation_closure(context, slot)
    scope, _ = _probe_scope(tmp_path)
    for raw in closure["raws"]:
        host_boundary._publish_probe_raw(scope, raw, 1 << 20)
        try:
            value = host_protocol.decode_json_document(raw, limit=4 << 20)
        except ProtocolError:
            continue
        if type(value) is dict and canonical_bytes(value) + b"\n" == raw:
            host_boundary._publish_probe_detail(scope, value, limit=4 << 20)
    launch = host_protocol.decode_json_document(
        {hashlib.sha256(raw).hexdigest(): raw for raw in closure["raws"]}[
            closure["fields"]["launch_sha256"]], limit=65_536)
    host_boundary._publish_probe_record(scope, f"{slot.invocation_id}.launch.json", launch)
    (tmp_path / "probe" / f"{slot.invocation_id}.output.bin").write_bytes(b"out")
    (tmp_path / "probe" / f"{slot.invocation_id}.output.bin").chmod(0o600)
    host_boundary._publish_probe_record(scope, "suite-cleanup.json", {
        "schema_version": 2, "run_id": context["run_id"], "nonce": context["nonce"],
        "request_sha256": context["request_sha256"], "cleanup_sha256": [closure["cleanup"]],
        "invocation_evidence_sha256": [closure["invocation"]],
        "fixture_cleanup_complete": True, "protected_entries_restored": True,
        "final_layout_identity_sha256": "3" * 64,
    })
    return scope, expected, slot, closure


def test_phase2_reader_derives_control_root_from_inventory_and_refuses_without_it(tmp_path):
    scope, expected, _, _ = _phase2_area(tmp_path)
    try:
        with pytest.raises(ProtocolError) as error:
            host_evidence.read_phase2_graph(scope, expected)
        assert error.value.code == "contract_unsupported"
        assert error.value.private_reason == "observer_control_closure_unsupported"
        with pytest.raises(TypeError):
            host_evidence.read_phase2_graph(scope, expected, observer_control="a" * 64)
    finally:
        os.close(scope)


def test_phase2_reader_rejects_control_with_missing_trial_record(tmp_path):
    scope, expected, _, _ = _phase2_area(tmp_path)
    control = _phase2_control_closure(scope, expected)
    probe = tmp_path / "probe"
    evidence = host_protocol.decode_json_document(
        (probe / "details" / control).read_bytes(), limit=65_536)
    (probe / "details" / evidence["trials"][0]).unlink()
    try:
        with pytest.raises(ProtocolError) as error:
            host_evidence.read_phase2_graph(scope, expected)
    finally:
        os.close(scope)
    assert error.value.code == "probe_failed"


def test_phase2_reader_rejects_control_trials_in_wrong_order(tmp_path):
    scope, expected, _, _ = _phase2_area(tmp_path)
    control = _phase2_control_closure(scope, expected)
    probe = tmp_path / "probe"
    control_path = probe / "details" / control
    evidence = host_protocol.decode_json_document(control_path.read_bytes(), limit=65_536)
    evidence["trials"][0], evidence["trials"][1] = (
        evidence["trials"][1], evidence["trials"][0])
    control_path.unlink()
    host_boundary._publish_probe_detail(scope, evidence, limit=65_536)
    try:
        with pytest.raises(ProtocolError) as error:
            host_evidence.read_phase2_graph(scope, expected)
    finally:
        os.close(scope)
    assert error.value.code == "probe_failed"


def test_phase2_reader_rejects_detail_over_per_record_limit(tmp_path):
    scope, expected, _, _ = _phase2_area(tmp_path)
    raw = b'{"oversized":"' + b"x" * 65_523 + b'"}\n'
    assert len(raw) > 65_536
    digest = hashlib.sha256(raw).hexdigest()
    path = tmp_path / "probe" / "details" / digest
    path.write_bytes(raw)
    path.chmod(0o600)
    try:
        with pytest.raises(ProtocolError) as error:
            host_evidence.read_phase2_graph(scope, expected)
    finally:
        os.close(scope)
    assert error.value.code == "frame_limit"


@pytest.mark.parametrize("damage, code", [
    ("orphan_detail", "probe_failed"), ("missing_leaf", "probe_failed"),
    ("unknown_entry", "probe_failed"), ("stray_marker", "probe_failed"),
    ("foreign_id", "probe_failed"), ("not_ready", "probe_failed"),
    ("aggregate_first", "probe_failed"), ("fixed_raw_alias", "probe_failed"),
    ("changes_while_read", "identity_mismatch"),
])
def test_phase2_reader_rejects_incomplete_or_unscoped_area(tmp_path, monkeypatch, damage, code):
    scope, expected, slot, closure = _phase2_area(tmp_path)
    probe = tmp_path / "probe"
    stopped = host_protocol.decode_json_document(
        {hashlib.sha256(raw).hexdigest(): raw for raw in closure["raws"]}[
            closure["fields"]["stopped_sha256"]], limit=65_536)
    if damage == "orphan_detail":
        host_boundary._publish_probe_detail(scope, {"schema_version": 1, "orphan": True})
    elif damage == "missing_leaf":
        (probe / "details" / stopped["payload"]["evidence_sha256"]).unlink()
        (probe / "raw" / stopped["payload"]["evidence_sha256"]).unlink()
    elif damage == "unknown_entry":
        (probe / "escrow").mkdir(mode=0o700)
    elif damage == "stray_marker":
        (probe / f"{slot.invocation_id}.running.json.ready").touch(mode=0o600)
    elif damage == "foreign_id":
        (probe / "ffffffff.output.bin").write_bytes(b"out")
    elif damage == "not_ready":
        (probe / "suite-cleanup.json.ready").unlink()
    elif damage == "aggregate_first":
        (tmp_path / "probe-receipt.json").write_bytes(b"{}\n")
    elif damage == "fixed_raw_alias":
        (probe / f"{slot.invocation_id}.output.bin").chmod(0o700)
        (probe / f"{slot.invocation_id}.output.bin").write_bytes(b"other")
        (probe / f"{slot.invocation_id}.output.bin").chmod(0o600)
    else:
        read_raw = host_boundary._read_probe_raw

        def grow(probe_fd, digest, limit):
            if not (probe / "details" / ("0" * 64)).exists():
                (probe / "details" / ("0" * 64)).write_bytes(b"{}\n")
                (probe / "details" / ("0" * 64)).chmod(0o600)
            return read_raw(probe_fd, digest, limit)

        monkeypatch.setattr(host_boundary, "_read_probe_raw", grow)
    try:
        with pytest.raises(ProtocolError) as error:
            host_evidence.read_phase2_graph(scope, expected)
    finally:
        os.close(scope)
    assert error.value.code == code


# --- A8 §2.4/§5.2/§6.2 aggregate S phase-2 read and pinned core (refusals only) ---

def _phase2_control_closure(scope, expected, *, tool="3" * 64):
    """Publish one synthetic same-context ObserverControlEvidence closure; its root Hfile."""
    import test_host_probe as graph_fixtures

    case = graph_fixtures._synthetic_observer_control_closure_case()
    for trial in case["trials"]:
        trial["qualification_context_sha256"] = expected.context
    evidence = {**graph_fixtures._synthetic_observer_control_evidence(case["trials"]),
                "qualification_context_sha256": expected.context, "tool_sha256": tool}
    for raw in case["raw_blobs"].values():
        host_boundary._publish_probe_raw(scope, raw, 1 << 20)
    hfiles = [*case["observer_sample_hfiles"], *case["stop_snapshot_hfiles"],
              *(raw for trial in case["socket_record_hfiles"] for raw in trial)]
    for value in (*(host_protocol.decode_json_document(raw, limit=65_536) for raw in hfiles),
                  *case["trials"], evidence):
        host_boundary._publish_probe_detail(scope, value, limit=4 << 20)
    return hashlib.sha256(canonical_bytes(evidence) + b"\n").hexdigest()

def test_phase2_reader_does_not_accept_raw_control_record_as_root(tmp_path):
    scope, expected, _, _ = _phase2_area(tmp_path)
    control = _phase2_control_closure(scope, expected)
    detail_path = tmp_path / "probe" / "details" / control
    raw = detail_path.read_bytes()
    detail_path.unlink()
    host_boundary._publish_probe_raw(scope, raw, 65_536)
    try:
        with pytest.raises(ProtocolError) as error:
            host_evidence.read_phase2_graph(scope, expected)
    finally:
        os.close(scope)
    assert error.value.code == "probe_failed"


def test_supervisor_phase2_reader_builds_no_view_without_control_root(tmp_path):
    scope, expected, _, _ = _phase2_area(tmp_path)
    try:
        with pytest.raises(ProtocolError) as error:
            host_supervisor._read_phase2_graph(scope, expected, host_probe, host_protocol,
                                               host_policy)
    finally:
        os.close(scope)
    assert error.value.code == "contract_unsupported"
    assert error.value.private_reason == "observer_control_closure_unsupported"

def test_supervisor_phase2_reader_rejects_detail_over_per_record_limit(tmp_path):
    scope, expected, _, _ = _phase2_area(tmp_path)
    raw = b'{"oversized":"' + b"x" * 65_523 + b'"}\n'
    assert len(raw) > 65_536
    digest = hashlib.sha256(raw).hexdigest()
    path = tmp_path / "probe" / "details" / digest
    path.write_bytes(raw)
    path.chmod(0o600)
    try:
        with pytest.raises(ProtocolError) as error:
            host_supervisor._read_phase2_graph(
                scope, expected, host_probe, host_protocol, host_policy)
    finally:
        os.close(scope)
    assert error.value.code == "frame_limit"



def test_aggregate_supervisor_rejects_incomplete_graph_through_pinned_core(
    tmp_path, monkeypatch,
):
    scope, expected, _, closure = _phase2_area(tmp_path)
    control = _phase2_control_closure(scope, expected)
    calls = []
    core = host_probe.verify_phase2_graph

    def spy(graph, *, expected):
        calls.append(graph)
        return core(graph, expected=expected)

    monkeypatch.setattr(host_probe, "verify_phase2_graph", spy)
    try:
        with pytest.raises(host_policy.HostPolicyError):
            host_supervisor._verify_qualification_phase2(
                scope, expected.context_raw, "provider", hq.time.monotonic_ns() + 10**9,
                None, host_probe, host_protocol, host_policy)
    finally:
        os.close(scope)
    # The one-invocation suite does not cover the fixed catalog; the core rejects.
    assert len(calls) == 1
    graph = calls[0]
    stored = {entry.hfile for entry in graph.store.entries}
    assert type(graph) is host_probe.Phase2GraphInput
    assert {expected.context, graph.suite_cleanup, closure["invocation"]} <= stored
    assert control not in stored
    assert not (tmp_path / "probe-receipt.json").exists()


@pytest.mark.parametrize("damage", [
    "duplicate_control", "foreign_control", "suite_cleanup_v1", "unknown_entry",
    "aggregate_first", "orphan_detail",
])
def test_supervisor_phase2_reader_rejects_unclosed_or_unscoped_area(tmp_path, damage):
    scope, expected, _, _ = _phase2_area(tmp_path)
    probe = tmp_path / "probe"
    _phase2_control_closure(scope, expected)
    if damage == "duplicate_control":
        _phase2_control_closure(scope, expected, tool="4" * 64)
    elif damage == "foreign_control":
        evidence = host_protocol.decode_json_document(next(
            path.read_bytes() for path in (probe / "details").iterdir()
            if b'"trials"' in path.read_bytes()), limit=65_536)
        host_boundary._publish_probe_detail(
            scope, {**evidence, "qualification_context_sha256": "e" * 64})
    elif damage == "suite_cleanup_v1":
        old = host_protocol.decode_json_document(
            (probe / "suite-cleanup.json").read_bytes(), limit=65_536)
        (probe / "suite-cleanup.json").unlink()
        (probe / "suite-cleanup.json.ready").unlink()
        old.pop("invocation_evidence_sha256")
        host_boundary._publish_probe_record(scope, "suite-cleanup.json",
                                            {**old, "schema_version": 1})
    elif damage == "unknown_entry":
        (probe / "escrow").mkdir(mode=0o700)
    elif damage == "aggregate_first":
        (tmp_path / "probe-receipt.json").write_bytes(b"{}\n")
    else:
        host_boundary._publish_probe_detail(scope, {"schema_version": 1, "orphan": True})
    try:
        with pytest.raises(ProtocolError) as error:
            host_supervisor._read_phase2_graph(scope, expected, host_probe, host_protocol,
                                               host_policy)
    finally:
        os.close(scope)
    assert error.value.code == "probe_failed"
