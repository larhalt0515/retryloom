"""Synthetic tests for the strict stage-1 host supervisor IPC contract."""
import base64
import copy
import hashlib
import io
import json
import pickle
import threading
from types import SimpleNamespace

from retryloom.replay import host_boundary
from retryloom.replay import host_policy

import pytest

from retryloom.replay.host_protocol import (
    CAPABILITIES,
    CONTROLLER,
    LEASE_TTL_NS,
    MAX_CONTROL_FRAME,
    MAX_EXECUTE_FRAME,
    MAX_OUTPUT,
    PROTOCOL,
    SUPERVISOR,
    LeaseRegistry,
    _VerifiedPrepare,
    PreparedHostExecution,
    ProtocolError,
    ProtocolSession,
    decode_frame,
    decode_json_line,
    layout_identity_sha256,
    read_frame_line,
    canonical_bytes,
    decode_json_document,
    validate_artifact_ref,
    validate_file_pin,
    validate_node_identity,
    validate_frame,
    validate_outcome,
    validate_request,
    validate_stop,
    PROBE_TEST_IDS,
    probe_receipt_sha256,
    validate_probe_receipt,
    request_sha256_for,
)


def _probe_receipt(request, run_id):
    return {
        "schema_version": 2, "scope": "offline_host_policy_probe",
        "request_sha256": _digest("a"), "deployment_sha256": request.deployment_sha256,
        "policy_sha256": request.policy_sha256,
        "runtime_inventory_sha256": request.runtime_inventory_sha256,
        "layout_identity_sha256": request.layout_identity_sha256,
        "probe_suite_sha256": _digest("b"), "run_id": run_id,
        "results": [{"test_id": test_id, "status": "pass",
                     "evidence_sha256": _digest("c")} for test_id in PROBE_TEST_IDS],
        "auth_forwarded": False, "provider_dispatched": False,
        "external_communication_observed": False,
        "fixture_cleanup_complete": True, "passed": True,
    }

RUN_ID = "0123456789abcdef0123456789abcdef"
NONCE = "f" * 64
OTHER_NONCE = "e" * 64
PROMPT = b"Fix the bug.\nThen stop.\n"
VERSION = "1.0.0"
ROOT = "/private/tmp/case/retryloom-replay-0001"
STATE_NAMES = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")


def _digest(char):
    return char * 64


def _layout(kind="measured_run"):
    repository = f"{ROOT}/repository"
    private = {ROOT, repository, *(f"{ROOT}/{name}" for name in STATE_NAMES)}
    paths = sorted(private | {"/private/tmp/case"})
    identities = [
        {"path": path, "device": 16777230, "inode": 1000 + index, "owner": 501,
         "mode": 448 if path in private else 493}
        for index, path in enumerate(paths)
    ]
    return {"kind": kind, "repository": repository, "state_root": ROOT,
            "fixed_path": "/usr/bin:/bin", "identities": identities}


def _request(**changes):
    layout = _layout()
    value = {
        "schema_version": 2,
        "operation": "run",
        "contract_id": "host_supervised_pgid_v1",
        "source_identity_sha256": _digest("1"),
        "deployment_sha256": _digest("2"),
        "supervisor_manifest_sha256": _digest("3"),
        "runtime_inventory_sha256": _digest("4"),
        "policy_sha256": _digest("5"),
        "layout": layout,
        "layout_identity_sha256": layout_identity_sha256(layout),
        "model": "gpt-5-codex",
        "auth_names": ["CODEX_API_KEY"],
        "host_auth_opt_in": True,
        "timeout_ns": 1_800_000_000_000,
        "seed": 17,
        "task_sha256": _digest("6"),
        "prompt_sha256": hashlib.sha256(PROMPT).hexdigest(),
        "prompt_bytes": len(PROMPT),
        "check_id": None,
        "check_argv_sha256": None,
        "input_binding_sha256": _digest("7"),
    }
    value.update(changes)
    return value


def _frame(seq, event, payload, *, nonce=NONCE):
    return {"protocol": PROTOCOL, "run_id": RUN_ID, "nonce": nonce, "seq": seq,
            "event": event, "payload": payload}


def _line(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


def _empty_stop():
    return {"pgid": None, "stopped_pids": [], "escaped_pids": [], "surviving_group_pids": [],
            "pgid_stopped": False, "leader_reaped": False, "failure_code": None,
            "snapshot_sha256": None, "sweep_complete": False, "evidence_complete": True,
            "termination_scope": "process_group",
            "all_descendants_termination_verified": False}


def _stopped(pgid=4242, **changes):
    value = {"pgid": pgid, "stopped_pids": [pgid], "escaped_pids": [],
             "surviving_group_pids": [], "pgid_stopped": True, "leader_reaped": True,
             "failure_code": None, "snapshot_sha256": _digest("8"), "sweep_complete": True,
             "evidence_complete": True, "termination_scope": "process_group",
             "all_descendants_termination_verified": False}
    value.update(changes)
    return value


def _outcome(request_hash, *, stdout=b"", **changes):
    value = {
        "request_sha256": request_hash, "status": "completed", "reason_code": "completed",
        "launch_attempts": 1, "native_cli_spawn_attempts": 1, "target_exec_observed": None,
        "child_returncode": 0, "stdout_bytes": len(stdout), "stderr_bytes": 0,
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(b"").hexdigest(), "output_limit_reached": False,
        "duration_ns": 12345, "stop": _stopped(), "pipe_drain_complete": True,
        "layout_unchanged": True, "cleanup_disposition": "eligible_for_owned_cleanup",
        "execution_ready_at_dispatch": True, "authentication_passed": None,
    }
    value.update(changes)
    return value


class _Process:
    def __init__(self):
        self.returncode = None

    def poll(self):
        return self.returncode



class _Transport:
    def __init__(self):
        self._verified_prepares = {}
        self._verified_prepares_lock = threading.Lock()


def _register(registry, session, process, *, received_at_ns):
    evidence = _VerifiedPrepare(session, process, 0, received_at_ns)
    registry._transport._verified_prepares[id(evidence)] = evidence
    return registry.register(session, process, received_at_ns=received_at_ns,
                             verified=evidence)


def test_lease_requires_exact_registered_prepare_evidence():
    controller, _, _ = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    evidence = _VerifiedPrepare(controller, process, 900, 1010)
    with pytest.raises(TypeError):
        registry.register(controller, process, received_at_ns=1010)
    with pytest.raises(ProtocolError):
        registry.register(controller, process, received_at_ns=1010, verified=evidence)
    transport._verified_prepares[id(evidence)] = evidence
    forged = _VerifiedPrepare(controller, process, 900, 1010)
    with pytest.raises(ProtocolError):
        registry.register(controller, process, received_at_ns=1010, verified=forged)
    with pytest.raises(ProtocolError):
        copy.copy(evidence)
    lease = registry.register(controller, process, received_at_ns=1010, verified=evidence)
    assert registry.is_ready(lease, now_ns=1020)
    with pytest.raises(ProtocolError):
        registry.register(controller, process, received_at_ns=1010, verified=evidence)


def test_lease_rejects_issue_before_prepare_was_sent():
    controller, _, _ = _handshake(issued_at=1000)
    transport, process = _Transport(), _Process()
    evidence = _VerifiedPrepare(controller, process, 1001, 1010)
    transport._verified_prepares[id(evidence)] = evidence
    with pytest.raises(ProtocolError) as error:
        LeaseRegistry(transport).register(
            controller, process, received_at_ns=1010, verified=evidence)
    assert error.value.code == "lease_invalid"


def test_invalidation_keeps_cancel_and_inflight_frames_parseable():
    controller, supervisor, request_hash = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1010)
    registry.invalidate(lease)
    supervisor.receive(controller.send(_frame(2, "cancel", {
        "request_sha256": request_hash, "reason_code": "caller_cancelled"})))
    blocked = supervisor.send(_frame(2, "blocked", {
        "request_sha256": request_hash, "phase": "prepared", "reason_code": "lease_expired",
    }))
    assert controller.receive(blocked).event == "blocked"


def test_global_invalidation_revokes_consumed_dispatch_before_send():
    controller, _, request_hash = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1010)
    registry.consume(lease, transport=transport, process=process, now_ns=1020)
    registry.invalidate_all()
    assert lease.invalidated
    with pytest.raises(ProtocolError):
        controller.send(_frame(2, "execute", {
            "request_sha256": request_hash,
            "prompt_b64": base64.b64encode(PROMPT).decode(), "check_id": None,
        }))
    assert not controller.latched
    controller.send(_frame(2, "cancel", {
        "request_sha256": request_hash, "reason_code": "caller_cancelled",
    }))


def test_controller_accepts_expired_lease_after_execute_was_sent():
    controller, _, request_hash = _dispatch()
    blocked = _frame(2, "blocked", {
        "request_sha256": request_hash, "phase": "prepared", "reason_code": "lease_expired",
    })
    assert controller.receive(_line(blocked)).event == "blocked"


def test_supervisor_environment_is_derived_without_inherited_secrets(monkeypatch):
    request = validate_request(_request())
    deployment = object.__new__(host_policy.VerifiedDeployment)
    object.__setattr__(deployment, "deployment_sha256", request.deployment_sha256)
    object.__setattr__(deployment, "deployment", {
        "execution": {"path_entries": ["/usr/bin", "/bin"]},
    })
    monkeypatch.setattr(host_policy, "is_verified_deployment", lambda value: value is deployment)
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "secret")
    monkeypatch.setenv("CODEX_API_KEY", "secret")
    env = host_boundary._supervisor_environment(deployment, request, 17)
    assert env["RETRYLOOM_BOOTSTRAP_FD"] == "17"
    assert env["PATH"] == "/usr/bin:/bin"
    assert env["RETRYLOOM_RUN_SEED"] == "17"
    assert "DYLD_INSERT_LIBRARIES" not in env and "CODEX_API_KEY" not in env
    with pytest.raises(ProtocolError):
        host_boundary._supervisor_environment(deployment, request, 2)


@pytest.mark.parametrize(("mode", "package"), [
    ("source", "src/retryloom/replay"), ("wheel", "retryloom/replay"),
])
def test_fixed_supervisor_argv_is_derived_from_verified_layout(monkeypatch, mode, package):
    deployment = object.__new__(host_policy.VerifiedDeployment)
    object.__setattr__(deployment, "deployment", {
        "identity": {"layout_mode": mode, "trust_root": "/private/trust"},
    })
    object.__setattr__(deployment, "runtime_tools", {"python": {"path": "/private/python"}})
    argv = ("/private/python", "-I", "-S", "-B",
            f"/private/trust/{package}/host_supervisor.py")
    object.__setattr__(deployment, "fixed_supervisor_argv", argv)
    monkeypatch.setattr(host_policy, "is_verified_deployment", lambda value: value is deployment)
    assert host_boundary._fixed_supervisor_argv(deployment) == argv
    object.__setattr__(deployment, "fixed_supervisor_argv", argv + ("--extra",))
    with pytest.raises(ProtocolError):
        host_boundary._fixed_supervisor_argv(deployment)

def _supervisor_hello():
    return {"implementation_version": VERSION, "capabilities": list(CAPABILITIES)}


def _prepared_payload(request_hash, issued_at):
    return {"request_sha256": request_hash, "layout_identity_sha256":
            layout_identity_sha256(_layout()), "policy_sha256": _digest("5"),
            "probe_receipt_sha256": _digest("9"), "lease_issued_at_ns": issued_at,
            "lease_ttl_ns": LEASE_TTL_NS}


def _handshake(request=None, *, issued_at=1_000):
    """Drive both sides through hello, prepare and prepared."""
    request = _request() if request is None else request
    request_hash = request_sha256_for(request, RUN_ID, NONCE)
    controller = ProtocolSession(CONTROLLER, run_id=RUN_ID, nonce=NONCE)
    supervisor = ProtocolSession(SUPERVISOR)
    supervisor.receive(controller.send(_frame(
        0, "hello", {"expected_implementation_version": VERSION})))
    controller.receive(supervisor.send(_frame(0, "hello", _supervisor_hello())))
    supervisor.receive(controller.send(_frame(
        1, "prepare", {"request": request, "request_sha256": request_hash})))
    controller.receive(supervisor.send(_frame(
        1, "prepared", _prepared_payload(request_hash, issued_at))))
    return controller, supervisor, request_hash


def _dispatch(issued_at=1_000):
    controller, supervisor, request_hash = _handshake(issued_at=issued_at)
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=issued_at + 10)
    assert registry.consume(lease, transport=transport, process=process,
                            now_ns=issued_at + 20) == request_hash
    execute = _frame(2, "execute", {"request_sha256": request_hash,
                                    "prompt_b64": base64.b64encode(PROMPT).decode(),
                                    "check_id": None})
    received = supervisor.receive(controller.send(execute))
    assert received.parsed == PROMPT
    return controller, supervisor, request_hash


def _started(request_hash, pgid=4242):
    return {"request_sha256": request_hash, "launch_attempts": 1,
            "native_cli_spawn_attempts": 1, "launch_result": "spawned",
            "leader": {"pid": pgid, "ppid": 4000, "pgid": pgid, "started_at": [1700000000, 5]},
            "pgid": pgid}


def _output(request_hash, index, data, channel="stdout"):
    return {"request_sha256": request_hash, "channel": channel, "chunk_index": index,
            "data_b64": base64.b64encode(data).decode(), "raw_bytes": len(data)}


# --------------------------------------------------------------------------
# accepted path


def test_full_session_is_accepted_on_both_sides():
    controller, supervisor, request_hash = _dispatch()
    frames = [
        _frame(2, "started", _started(request_hash)),
        _frame(3, "child_output", _output(request_hash, 0, b"part one ")),
        _frame(4, "child_output", _output(request_hash, 1, b"part two")),
        _frame(5, "terminal", {"outcome": _outcome(request_hash, stdout=b"part one part two")}),
    ]
    for value in frames:
        received = controller.receive(supervisor.send(value))
    assert received.parsed.status == "completed"
    assert received.parsed.stop.all_descendants_termination_verified is False
    assert controller.ended and supervisor.ended
    # a cancel that races the terminal frame starts no new operation but is accepted
    supervisor.receive(controller.send(_frame(3, "cancel", {
        "request_sha256": request_hash, "reason_code": "caller_cancelled"})))

def test_dispatch_invalidation_blocks_new_controller_work_and_drains_inflight_frames():
    controller, supervisor, request_hash = _dispatch()
    controller.invalidate_dispatch()

    for event, seq in (("hello", 4), ("prepare", 4), ("execute", 4)):
        with pytest.raises(ProtocolError, match="dispatch"):
            controller.send(_frame(seq, event, {}))

    supervisor.receive(controller.send(_frame(3, "cancel", {
        "request_sha256": request_hash, "reason_code": "caller_cancelled"})))
    frames = [
        _frame(2, "started", _started(request_hash)),
        _frame(3, "child_output", _output(request_hash, 0, b"partial")),
        _frame(4, "terminal", {"outcome": _outcome(
            request_hash, status="aborted", reason_code="caller_cancelled",
            stdout=b"partial", child_returncode=-9)}),
    ]
    for value in frames:
        controller.receive(supervisor.send(value))
    assert controller.ended
    assert controller.dispatch_invalidated




def test_request_hash_is_canonical_and_session_bound():
    request = _request()
    shuffled = json.loads(json.dumps(dict(reversed(list(request.items())))))
    digest = request_sha256_for(request, RUN_ID, NONCE)
    assert request_sha256_for(shuffled, RUN_ID, NONCE) == digest
    assert request_sha256_for(request, RUN_ID, OTHER_NONCE) != digest
    assert request_sha256_for(request, "1" * 32, NONCE) != digest
    assert request_sha256_for(_request(seed=18), RUN_ID, NONCE) != digest
    with pytest.raises(ProtocolError):
        request_sha256_for(_request(auth_value="SYNTHETIC-SECRET"), RUN_ID, NONCE)


def test_prepare_hash_is_recomputed_against_the_frame_session():
    request = _request()
    foreign_hash = request_sha256_for(request, RUN_ID, OTHER_NONCE)
    with pytest.raises(ProtocolError) as error:
        validate_frame(_frame(1, "prepare", {"request": request,
                                             "request_sha256": foreign_hash}),
                       direction=CONTROLLER)
    assert error.value.code == "request_mismatch"


def test_subsequent_events_are_bound_to_the_session_request_hash():
    controller, supervisor, request_hash = _dispatch()
    with pytest.raises(ProtocolError) as error:
        supervisor.send(_frame(2, "started", _started(_digest("a"))))
    assert error.value.code == "request_mismatch"
    with pytest.raises(ProtocolError) as error:
        controller.receive(_line(_frame(2, "started", _started(_digest("a")))))
    assert error.value.code == "request_mismatch"
    with pytest.raises(ProtocolError, match="closed"):
        controller.receive(_line(_frame(2, "started", _started(request_hash))))


# --------------------------------------------------------------------------
# strict JSON line parser


@pytest.mark.parametrize("raw", [
    b'{"a":1,"a":2}\n',
    b'{"a":{"b":1,"b":1}}\n',
    b'{"a":"\xff"}\n',
    b'{"a":"\\ud800"}\n',
    b'{"a":1.0}\n',
    b'{"a":1e2}\n',
    b'{"a":-0}\n',
    b'{"a":NaN}\n',
    b'{"a":Infinity}\n',
    b'{"a":1}{"b":2}\n',
    b'{"a":1}\n{"b":2}\n',
    b'{"a":1}',
    b'\n',
    b'\xef\xbb\xbf{"a":1}\n',
    b'{"a":1}\r\n',
    b'[1]\n',
])
def test_json_line_parser_rejects_malformed_input(raw):
    with pytest.raises(ProtocolError):
        decode_json_line(raw)


def test_json_depth_limit_counts_containers_from_root():
    assert decode_json_line(_line(json.loads('{"a":' * 1 + "[" * 15 + "1" + "]" * 15 + "}")))
    with pytest.raises(ProtocolError, match="nesting"):
        decode_json_line(_line(json.loads('{"a":' + "[" * 16 + "1" + "]" * 16 + "}")))
    with pytest.raises(ProtocolError):
        decode_json_line(b'{"a":' + b"[" * 5000 + b"]" * 5000 + b"}\n")


def test_frame_size_limits_are_direction_and_event_specific():
    padding = "x" * MAX_CONTROL_FRAME
    with pytest.raises(ProtocolError) as error:
        decode_frame(_line({"pad": padding}), direction=SUPERVISOR)
    assert error.value.code == "frame_limit"
    big_hello = _frame(0, "hello", {"expected_implementation_version": VERSION, "pad": padding})
    with pytest.raises(ProtocolError) as error:
        decode_frame(_line(big_hello), direction=CONTROLLER)
    assert error.value.code == "frame_limit"
    stream = io.BytesIO(b"{" + b" " * (MAX_CONTROL_FRAME + 10) + b"}\n")
    with pytest.raises(ProtocolError) as error:
        read_frame_line(stream, direction=SUPERVISOR)
    assert error.value.code == "frame_limit"
    with pytest.raises(ProtocolError):
        read_frame_line(io.BytesIO(b'{"a":1}'), direction=SUPERVISOR)
    with pytest.raises(ProtocolError) as error:
        read_frame_line(io.BytesIO(b""), direction=SUPERVISOR)
    assert error.value.code == "controller_eof"

def test_controller_reader_uses_extended_limit_only_for_expected_execute():
    padding = "x" * MAX_CONTROL_FRAME
    control = _line(_frame(0, "hello", {
        "expected_implementation_version": VERSION, "pad": padding}))
    stream = io.BytesIO(control)
    with pytest.raises(ProtocolError) as error:
        read_frame_line(stream, direction=CONTROLLER)
    assert error.value.code == "frame_limit"
    assert stream.tell() == MAX_CONTROL_FRAME + 1

    execute = _line(_frame(2, "execute", {
        "request_sha256": _digest("a"),
        "prompt_b64": base64.b64encode(b"x" * 60_000).decode(),
        "check_id": None}))
    assert MAX_CONTROL_FRAME < len(execute) < MAX_EXECUTE_FRAME
    assert read_frame_line(
        io.BytesIO(execute), direction=CONTROLLER, expected_event="execute",
    ) == execute
    with pytest.raises(ProtocolError, match="extended frame"):
        read_frame_line(io.BytesIO(_line(_frame(0, "cancel", {
            "request_sha256": None, "reason_code": "caller_cancelled"}))),
            direction=CONTROLLER, expected_event="execute")


def test_output_limit_reason_and_flag_must_match():
    with pytest.raises(ProtocolError, match="output_limit reason"):
        validate_outcome(_outcome(
            _digest("a"), status="aborted", reason_code="child_nonzero",
            stdout_bytes=MAX_OUTPUT, stdout_sha256=_digest("b"),
            output_limit_reached=True, child_returncode=1,
        ))
    with pytest.raises(ProtocolError, match="output_limit flag"):
        validate_outcome(_outcome(
            _digest("a"), status="aborted", reason_code="output_limit",
            stdout_bytes=MAX_OUTPUT, stdout_sha256=_digest("b"),
            output_limit_reached=False, child_returncode=1,
        ))


def test_prepare_rejects_prompt_whose_execute_frame_cannot_fit():
    prompt_bytes = 1_048_576
    request = _request(prompt_bytes=prompt_bytes, prompt_sha256=_digest("c"))
    controller = ProtocolSession(CONTROLLER, run_id=RUN_ID, nonce=NONCE)
    controller.send(_frame(0, "hello", {"expected_implementation_version": VERSION}))
    controller.receive(_line(_frame(0, "hello", _supervisor_hello())))
    with pytest.raises(ProtocolError) as error:
        controller.send(_frame(1, "prepare", {
            "request": request, "request_sha256": request_sha256_for(request, RUN_ID, NONCE)}))
    assert error.value.code == "frame_limit"


# --------------------------------------------------------------------------
# closed schemas


@pytest.mark.parametrize("mutate", [
    lambda f: f.pop("payload"),
    lambda f: f.update(extra=1),
    lambda f: f.update(event="ready"),
    lambda f: f.update(event=["hello"]),
    lambda f: f.update(event={"hello": 1}),
    lambda f: f.update(protocol=["x"]),
    lambda f: f.update(seq=True),
    lambda f: f.update(seq=-1),
    lambda f: f.update(seq=2_147_483_648),
    lambda f: f.update(run_id="0123456789ABCDEF0123456789ABCDEF"),
    lambda f: f.update(nonce={"x": 1}),
    lambda f: f["payload"].update(extra=None),
    lambda f: f["payload"].pop("expected_implementation_version"),
    lambda f: f["payload"].update(expected_implementation_version=["1"]),
    lambda f: f["payload"].update(expected_implementation_version=1.5),
])
def test_frame_schema_is_closed_and_fails_closed_on_hostile_values(mutate):
    value = _frame(0, "hello", {"expected_implementation_version": VERSION})
    mutate(value)
    with pytest.raises(ProtocolError):
        validate_frame(value, direction=CONTROLLER)


@pytest.mark.parametrize("event,payload,direction", [
    ("prepare", {}, SUPERVISOR),
    ("prepared", {}, CONTROLLER),
    ("terminal", {}, CONTROLLER),
    ("execute", {}, SUPERVISOR),
    ("cancel", {}, SUPERVISOR),
    ("started", {}, CONTROLLER),
])
def test_events_are_rejected_in_the_wrong_direction(event, payload, direction):
    with pytest.raises(ProtocolError, match="direction"):
        validate_frame(_frame(1, event, payload), direction=direction)


def test_only_hello_is_bidirectional_with_distinct_schemas():
    validate_frame(_frame(0, "hello", _supervisor_hello()), direction=SUPERVISOR)
    with pytest.raises(ProtocolError):
        validate_frame(_frame(0, "hello", _supervisor_hello()), direction=CONTROLLER)
    with pytest.raises(ProtocolError):
        validate_frame(_frame(0, "hello", {**_supervisor_hello(),
                                           "capabilities": list(reversed(CAPABILITIES))}),
                       direction=SUPERVISOR)


@pytest.mark.parametrize("changes", [
    {"seed": True},
    {"seed": -1},
    {"seed": 4_294_967_296},
    {"timeout_ns": 1.8e12},
    {"timeout_ns": 60_000_000_000},
    {"model": None},
    {"model": "gpt\nx"},
    {"model": "\ud800"},
    {"auth_names": []},
    {"auth_names": ["OPENAI_API_KEY"]},
    {"auth_names": [["CODEX_API_KEY"]]},
    {"host_auth_opt_in": 1},
    {"operation": ["run"]},
    {"operation": "check"},
    {"contract_id": "host_supervised_full_tree_v1"},
    {"contract_id": {"x": 1}},
    {"check_id": "lint"},
    {"prompt_bytes": 0},
    {"prompt_sha256": "A" * 64},
    {"schema_version": 1},
    {"layout_identity_sha256": _digest("0")},
    {"unknown": None},
])
def test_request_schema_rejects_invalid_values(changes):
    with pytest.raises(ProtocolError):
        validate_request(_request(**changes))


def test_request_rejects_missing_and_implicit_null_fields():
    request = _request()
    request.pop("check_id")
    with pytest.raises(ProtocolError):
        validate_request(request)


def test_check_request_has_no_prompt_or_auth():
    layout = _layout("required_check")
    request = validate_request(_request(
        operation="check", layout=layout, layout_identity_sha256=layout_identity_sha256(layout),
        model=None, auth_names=[], host_auth_opt_in=False, timeout_ns=60_000_000_000,
        prompt_sha256=None, prompt_bytes=0, check_id="unit-tests",
        check_argv_sha256=_digest("b")))
    assert request.operation == "check" and request.auth_names == ()
    with pytest.raises(ProtocolError):
        validate_request(_request(
            operation="check", layout=layout,
            layout_identity_sha256=layout_identity_sha256(layout), model=None,
            auth_names=["CODEX_API_KEY"], host_auth_opt_in=True, timeout_ns=60_000_000_000,
            prompt_sha256=None, prompt_bytes=0, check_id="unit-tests",
            check_argv_sha256=_digest("b")))


@pytest.mark.parametrize("mutate", [
    lambda layout: layout["identities"].pop(),
    lambda layout: layout["identities"].reverse(),
    lambda layout: layout["identities"].append(dict(layout["identities"][-1])),
    lambda layout: layout["identities"][0].update(path="/private/tmp/other"),
    lambda layout: layout["identities"][1].update(mode=493),
    lambda layout: layout["identities"][0].update(mode=511),
    lambda layout: layout["identities"][0].update(inode=0),
    lambda layout: layout["identities"][0].update(extra=1),
    lambda layout: layout.update(kind="seed"),
    lambda layout: layout.update(repository=f"{ROOT}/repo"),
    lambda layout: layout.update(fixed_path="/usr/bin:relative"),
    lambda layout: layout.update(fixed_path="/usr//bin"),
])
def test_layout_identity_set_is_exact(mutate):
    layout = _layout()
    mutate(layout)
    with pytest.raises(ProtocolError):
        layout_identity_sha256(layout)


def test_layout_hash_mismatch_is_rejected():
    layout = _layout()
    digest = layout_identity_sha256(layout)
    layout["identities"][2]["inode"] += 1
    with pytest.raises(ProtocolError) as error:
        validate_request(_request(layout=layout, layout_identity_sha256=digest))
    assert error.value.code == "layout_invalid"


@pytest.mark.parametrize("value", ["aGk", "aGl=", "aG k=", "aGk=\n", "aGk==", "", "\u00e9A=="])
def test_child_output_requires_canonical_base64(value):
    payload = {"request_sha256": _digest("a"), "channel": "stdout", "chunk_index": 0,
               "data_b64": value, "raw_bytes": 2}
    with pytest.raises(ProtocolError):
        validate_frame(_frame(3, "child_output", payload), direction=SUPERVISOR)


# --------------------------------------------------------------------------
# outcome, stop receipt and limited-PGID scope


def test_full_descendant_guarantee_stays_false():
    with pytest.raises(ProtocolError, match="full-descendant"):
        validate_stop(_stopped(all_descendants_termination_verified=True))
    with pytest.raises(ProtocolError):
        validate_stop(_stopped(termination_scope="process_tree"))
    receipt = validate_stop(_stopped())
    assert receipt.all_descendants_termination_verified is False


@pytest.mark.parametrize("changes", [
    {"stopped_pids": [5, 4]},
    {"stopped_pids": [4, 4]},
    {"escaped_pids": [0]},
    {"surviving_group_pids": [7]},
    {"snapshot_sha256": None},
    {"failure_code": "made_up"},
    {"failure_code": ["process_group_survivors"]},
    {"failure_code": "stop_receipt_limit"},
    {"pgid_stopped": True, "leader_reaped": False},
])
def test_stop_receipt_rejects_inconsistent_evidence(changes):
    with pytest.raises(ProtocolError):
        validate_stop(_stopped(**changes))


def test_no_child_stop_receipt_is_distinct_from_success():
    assert validate_stop(_empty_stop()).pgid is None
    with pytest.raises(ProtocolError):
        validate_stop({**_empty_stop(), "pgid_stopped": True})


@pytest.mark.parametrize("changes", [
    {"stop": _stopped(escaped_pids=[9000])},
    {"stop": _stopped(pgid_stopped=False, leader_reaped=True,
                      failure_code="process_group_survivors", surviving_group_pids=[4243])},
    {"pipe_drain_complete": False},
    {"layout_unchanged": False},
    {"child_returncode": 1},
    {"status": "aborted"},
    {"status": "internal_error"},
    {"reason_code": "spawn_failed"},
    {"authentication_passed": True},
    {"execution_ready_at_dispatch": False},
    {"stdout_sha256": _digest("d")},
    {"reason_code": ["completed"]},
])
def test_outcome_invariants_fail_closed(changes):
    with pytest.raises(ProtocolError):
        validate_outcome(_outcome(_digest("a"), **changes))


def test_escaped_process_requires_aborted_quarantine():
    outcome = validate_outcome(_outcome(
        _digest("a"), status="aborted", reason_code="escaped_process_observed",
        stop=_stopped(escaped_pids=[9000]), cleanup_disposition="quarantine"))
    assert outcome.cleanup_disposition == "quarantine"


def test_unlaunched_and_spawn_failed_outcomes_report_no_child():
    no_child = dict(child_returncode=None, stop=_empty_stop(), status="aborted",
                    cleanup_disposition="quarantine")
    validate_outcome(_outcome(_digest("a"), reason_code="spawn_failed", **no_child))
    validate_outcome(_outcome(_digest("a"), reason_code="identity_mismatch",
                              launch_attempts=0, native_cli_spawn_attempts=0,
                              execution_ready_at_dispatch=False, **no_child))
    with pytest.raises(ProtocolError):
        validate_outcome(_outcome(_digest("a"), reason_code="identity_mismatch",
                                  launch_attempts=0, native_cli_spawn_attempts=0,
                                  execution_ready_at_dispatch=False,
                                  **{**no_child, "stop": _stopped()}))


def test_started_leader_must_lead_the_process_group():
    payload = _started(_digest("a"))
    payload["leader"]["pid"] = 4243
    with pytest.raises(ProtocolError):
        validate_frame(_frame(2, "started", payload), direction=SUPERVISOR)


def test_terminal_output_evidence_must_match_streamed_chunks():
    controller, supervisor, request_hash = _dispatch()
    controller.receive(supervisor.send(_frame(2, "started", _started(request_hash))))
    controller.receive(supervisor.send(_frame(3, "child_output",
                                              _output(request_hash, 0, b"abc"))))
    with pytest.raises(ProtocolError, match="output evidence"):
        controller.receive(_line(_frame(4, "terminal", {
            "outcome": _outcome(request_hash, stdout=b"abd")})))


def test_child_output_chunks_must_be_contiguous_per_channel():
    controller, supervisor, request_hash = _dispatch()
    controller.receive(supervisor.send(_frame(2, "started", _started(request_hash))))
    controller.receive(_line(_frame(3, "child_output", _output(request_hash, 0, b"x", "stderr"))))
    with pytest.raises(ProtocolError, match="chunk"):
        controller.receive(_line(_frame(4, "child_output", _output(request_hash, 2, b"y"))))


# --------------------------------------------------------------------------
# sequence and event order


def _started_supervisor():
    supervisor = ProtocolSession(SUPERVISOR)
    supervisor.receive(_line(_frame(0, "hello", {"expected_implementation_version": VERSION})))
    return supervisor


@pytest.mark.parametrize("seq", [0, 2, 2_147_483_647])
def test_sequence_gap_duplicate_or_wrap_is_rejected(seq):
    supervisor = _started_supervisor()
    supervisor.send(_frame(0, "hello", _supervisor_hello()))
    request = _request()
    with pytest.raises(ProtocolError, match="sequence"):
        supervisor.receive(_line(_frame(seq, "prepare", {
            "request": request, "request_sha256": request_sha256_for(request, RUN_ID, NONCE)})))
    with pytest.raises(ProtocolError, match="closed"):
        supervisor.receive(_line(_frame(1, "prepare", {
            "request": request, "request_sha256": request_sha256_for(request, RUN_ID, NONCE)})))


def test_sequence_numbers_are_independent_per_direction():
    controller, supervisor, _ = _handshake()
    # each side has sent exactly two frames (seq 0 and 1)
    with pytest.raises(ProtocolError, match="sequence"):
        controller.receive(_line(_frame(3, "blocked", {
            "request_sha256": None, "phase": "prepared", "reason_code": "lease_expired"})))


def test_session_binding_is_fixed_by_the_first_controller_hello():
    supervisor = _started_supervisor()
    supervisor.send(_frame(0, "hello", _supervisor_hello()))
    with pytest.raises(ProtocolError, match="binding"):
        supervisor.receive(_line(_frame(1, "cancel", {
            "request_sha256": None, "reason_code": "caller_cancelled"}, nonce=OTHER_NONCE)))


def test_duplicate_and_out_of_order_events_are_rejected():
    supervisor = _started_supervisor()
    with pytest.raises(ProtocolError, match="duplicate"):
        supervisor.receive(_line(_frame(1, "hello", {"expected_implementation_version": VERSION})))

    supervisor = _started_supervisor()
    request = _request()
    with pytest.raises(ProtocolError, match="supervisor hello"):
        supervisor.receive(_line(_frame(1, "prepare", {
            "request": request, "request_sha256": request_sha256_for(request, RUN_ID, NONCE)})))

    controller, supervisor, request_hash = _handshake()
    with pytest.raises(ProtocolError, match="lease"):
        controller.send(_frame(2, "execute", {
            "request_sha256": request_hash, "prompt_b64": base64.b64encode(PROMPT).decode(),
            "check_id": None}))

    controller, supervisor, request_hash = _dispatch()
    controller.receive(supervisor.send(_frame(2, "terminal", {"outcome": _outcome(
        request_hash, status="aborted", reason_code="identity_mismatch", launch_attempts=0,
        native_cli_spawn_attempts=0, child_returncode=None, stop=_empty_stop(),
        execution_ready_at_dispatch=False, cleanup_disposition="quarantine")})))
    with pytest.raises(ProtocolError, match="terminal"):
        controller.receive(_line(_frame(3, "child_output", _output(request_hash, 0, b"late"))))


def test_blocked_phase_and_binding_follow_session_state():
    supervisor = _started_supervisor()
    with pytest.raises(ProtocolError, match="phase"):
        supervisor.send(_frame(0, "blocked", {
            "request_sha256": None, "phase": "prepare", "reason_code": "identity_mismatch"}))
    supervisor = _started_supervisor()
    supervisor.send(_frame(0, "blocked", {
        "request_sha256": None, "phase": "handshake", "reason_code": "identity_mismatch"}))
    assert supervisor.ended
    with pytest.raises(ProtocolError):
        supervisor.send(_frame(1, "hello", _supervisor_hello()))



def test_blocked_is_rejected_after_execute_acceptance_before_started():
    controller, supervisor, request_hash = _dispatch()
    with pytest.raises(ProtocolError, match="blocked after execute"):
        supervisor.send(_frame(2, "blocked", {
            "request_sha256": request_hash, "phase": "prepared",
            "reason_code": "execution_timeout"}))
def test_implementation_version_must_match_controller_expectation():
    controller = ProtocolSession(CONTROLLER, run_id=RUN_ID, nonce=NONCE)
    controller.send(_frame(0, "hello", {"expected_implementation_version": VERSION}))
    with pytest.raises(ProtocolError) as error:
        controller.receive(_line(_frame(0, "hello", {**_supervisor_hello(),
                                                     "implementation_version": "2.0.0"})))
    assert error.value.code == "identity_mismatch"


def test_execute_prompt_must_match_bound_hash_and_length():
    controller, supervisor, request_hash = _handshake()
    with pytest.raises(ProtocolError) as error:
        supervisor.receive(_line(_frame(2, "execute", {
            "request_sha256": request_hash,
            "prompt_b64": base64.b64encode(PROMPT + b" ").decode(), "check_id": None})))
    assert error.value.code == "request_mismatch"


# --------------------------------------------------------------------------
# one-shot live lease


def test_lease_is_consumed_exactly_once():
    controller, _, request_hash = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    assert registry.is_ready(lease, now_ns=1_020)
    assert registry.consume(lease, transport=transport, process=process,
                            now_ns=1_020) == request_hash
    assert lease.consumed and not registry.is_ready(lease, now_ns=1_020)
    with pytest.raises(ProtocolError) as error:
        registry.consume(lease, transport=transport, process=process, now_ns=1_030)
    assert error.value.code == "lease_invalid"
    with pytest.raises(ProtocolError):
        _register(registry, controller, process, received_at_ns=1_040)


def test_lease_expiry_is_measured_from_supervisor_issue_time():
    controller, _, _ = _handshake(issued_at=1_000)
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_000 + LEASE_TTL_NS - 1)
    with pytest.raises(ProtocolError) as error:
        registry.consume(lease, transport=transport, process=process,
                         now_ns=1_000 + LEASE_TTL_NS)
    assert error.value.code == "lease_expired"
    assert lease.consumed and lease.invalidated and not controller.latched


@pytest.mark.parametrize("received_at,code", [(999, "lease_invalid"),
                                              (1_000 + LEASE_TTL_NS, "lease_expired")])
def test_lease_rejects_future_or_already_expired_issue(received_at, code):
    controller, _, _ = _handshake(issued_at=1_000)
    with pytest.raises(ProtocolError) as error:
        _register(LeaseRegistry(_Transport()), controller, _Process(), received_at_ns=received_at)
    assert error.value.code == code


def test_lease_is_not_honoured_by_a_foreign_registry_or_transport():
    controller, _, _ = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    foreign = LeaseRegistry(transport)
    with pytest.raises(ProtocolError, match="not registered"):
        foreign.consume(lease, transport=transport, process=process, now_ns=1_020)
    with pytest.raises(ProtocolError, match="another transport"):
        registry.consume(lease, transport=object(), process=process, now_ns=1_020)
    assert lease.invalidated


def test_lease_requires_the_same_live_process():
    controller, _, _ = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    process.returncode = 0
    with pytest.raises(ProtocolError):
        registry.consume(lease, transport=transport, process=process, now_ns=1_020)

def test_invalidate_consumed_lease_revokes_dispatch():
    controller, _, request_hash = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    assert registry.consume(lease, transport=transport, process=process,
                            now_ns=1_020) == request_hash

    registry.invalidate(lease)

    assert lease.consumed and lease.invalidated
    assert controller.dispatch_invalidated and not controller.latched
    with pytest.raises(ProtocolError, match="dispatch"):
        controller.send(_frame(2, "execute", {
            "request_sha256": request_hash,
            "prompt_b64": base64.b64encode(PROMPT).decode(),
            "check_id": None}))

def test_readiness_invalidates_a_dead_supervisor_process():
    controller, _, _ = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    process.returncode = 0
    assert not registry.is_ready(lease, now_ns=1_020)
    assert lease.invalidated and not controller.latched


def test_lease_cannot_be_forged_copied_or_serialized():
    controller, _, _ = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    with pytest.raises(ProtocolError):
        PreparedHostExecution(object(), request_sha256="0" * 64)
    forged = object.__new__(PreparedHostExecution)
    with pytest.raises(ProtocolError, match="not registered"):
        registry.consume(forged, transport=transport, process=process, now_ns=1_020)
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(ProtocolError):
            operation(lease)
    with pytest.raises(ProtocolError):
        lease.consumed = False
    with pytest.raises(ProtocolError):
        pickle.dumps(controller)
    assert registry.consume(lease, transport=transport, process=process, now_ns=1_020)


def test_cancel_or_invalidation_closes_dispatch():
    controller, supervisor, request_hash = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    registry.invalidate(lease)
    with pytest.raises(ProtocolError):
        registry.consume(lease, transport=transport, process=process, now_ns=1_020)

    controller, supervisor, request_hash = _handshake()
    supervisor.receive(controller.send(_frame(2, "cancel", {
        "request_sha256": request_hash, "reason_code": "watchdog_deadline"})))
    with pytest.raises(ProtocolError):
        _register(LeaseRegistry(_Transport()), controller, _Process(), received_at_ns=1_010)
    controller, supervisor, request_hash = _handshake()
    transport, process = _Transport(), _Process()
    registry = LeaseRegistry(transport)
    lease = _register(registry, controller, process, received_at_ns=1_010)
    supervisor.receive(controller.send(_frame(2, "cancel", {
        "request_sha256": request_hash, "reason_code": "watchdog_deadline"})))
    assert not registry.is_ready(lease, now_ns=1_020)
    assert lease.invalidated and not controller.latched
    with pytest.raises(ProtocolError):
        registry.consume(lease, transport=transport, process=process, now_ns=1_030)


# --------------------------------------------------------------------------
# secrets never reach repr or errors


def test_repr_and_errors_do_not_leak_bound_values():
    controller, _, request_hash = _handshake()
    lease = _register(LeaseRegistry(_Transport()), controller, _Process(), received_at_ns=1_010)
    request = validate_request(_request())
    texts = [repr(lease), repr(controller), repr(request), repr(request.layout),
             repr(validate_frame(_frame(0, "hello", {"expected_implementation_version": VERSION}),
                                 direction=CONTROLLER))]
    for text in texts:
        assert NONCE not in text and request_hash not in text and ROOT not in text
    secret = "sk SYNTHETIC/SECRET VALUE"
    with pytest.raises(ProtocolError) as error:
        validate_frame(_frame(0, "hello", {"expected_implementation_version": secret}),
                       direction=CONTROLLER)
    assert secret not in str(error.value)
    with pytest.raises(ProtocolError) as error:
        validate_frame({**_frame(0, "hello", {}), "nonce": secret}, direction=CONTROLLER)
    assert secret not in str(error.value)
def test_probe_receipt_is_closed_bound_and_hashed(monkeypatch):
    session, _, request_hash = _handshake()
    request = session.request
    deployment = SimpleNamespace(
        deployment_sha256=request.deployment_sha256,
        runtime_inventory_sha256=request.runtime_inventory_sha256,
        artifact_hashes={"probe_suite": _digest("b")},
    )
    monkeypatch.setattr(host_policy, "is_verified_deployment", lambda value: value is deployment)
    payload = _probe_receipt(request, RUN_ID)
    payload["request_sha256"] = request_hash
    receipt = validate_probe_receipt(
        payload, request=request, deployment=deployment, session=session, phase="prepare",
    )

    assert receipt.passed is True
    assert tuple(result.test_id for result in receipt.results) == PROBE_TEST_IDS
    assert probe_receipt_sha256(receipt) == hashlib.sha256(
        canonical_bytes(payload)
    ).hexdigest()


@pytest.mark.parametrize("mutate", [
    lambda value: value.update(extra="not allowed"),
    lambda value: value.update(fixture_cleanup_complete=False, passed=True),
    lambda value: value.update(external_communication_observed=None, passed=True),
])
def test_probe_receipt_rejects_open_or_inconsistent_evidence(mutate, monkeypatch):
    session, _, request_hash = _handshake()
    request = session.request
    deployment = SimpleNamespace(
        deployment_sha256=request.deployment_sha256,
        runtime_inventory_sha256=request.runtime_inventory_sha256,
        artifact_hashes={"probe_suite": _digest("b")},
    )
    monkeypatch.setattr(host_policy, "is_verified_deployment", lambda value: value is deployment)
    payload = _probe_receipt(request, RUN_ID)
    payload["request_sha256"] = request_hash
    mutate(payload)

    with pytest.raises(ProtocolError):
        validate_probe_receipt(
            payload, request=request, deployment=deployment, session=session, phase="prepare",
        )


def test_protocol_and_request_v1_are_rejected():
    with pytest.raises(ProtocolError):
        validate_request(_request(schema_version=1))
    with pytest.raises(ProtocolError):
        validate_frame({**_frame(0, "hello", {"expected_implementation_version": VERSION}),
                        "protocol": "retryloom-host-supervisor/1"}, direction=CONTROLLER)


def test_operation_context_binds_session_and_schedule():
    request = _request(seed=0)
    context = {
        "schema_version": 1, "run_id": RUN_ID, "nonce": NONCE,
        "request": request, "request_sha256": request_sha256_for(request, RUN_ID, NONCE),
        "case_id": "case-a", "condition": "CONTROL", "run_number": 1,
        "parent_run_request_sha256": None, "other_run_roots": [],
    }
    assert host_policy.validate_operation_context(context) is context
    for changes in ({"nonce": OTHER_NONCE}, {"condition": "seed"},
                    {"run_number": 2}, {"parent_run_request_sha256": _digest("a")},
                    {"schema_version": True}):
        with pytest.raises(host_policy.HostPolicyError):
            host_policy.validate_operation_context({**context, **changes})


def test_operation_context_json_preserves_hobj_vs_hfile_distinction():
    request = _request(seed=0)
    context = {
        "schema_version": 1, "run_id": RUN_ID, "nonce": NONCE,
        "request": request, "request_sha256": request_sha256_for(request, RUN_ID, NONCE),
        "case_id": "case-a", "condition": "CONTROL", "run_number": 1,
        "parent_run_request_sha256": None, "other_run_roots": [],
    }
    compact = canonical_bytes(context)
    spaced = compact.replace(b",", b", ")
    assert host_policy.decode_operation_context(compact) == context
    assert host_policy.decode_operation_context(spaced) == context
    assert hashlib.sha256(compact).digest() != hashlib.sha256(spaced).digest()

    duplicate = compact.replace(b'"case_id":"case-a"',
                                b'"case_id":"case-a","case_id":"case-a"')
    with pytest.raises(host_policy.HostPolicyError):
        host_policy.decode_operation_context(duplicate)

def test_bounded_artifact_json_decoder_rejects_ambiguous_documents():
    assert decode_json_document(b'{"schema_version":2}\n', limit=1024) == {
        "schema_version": 2,
    }
    for raw in (
        b"\xef\xbb\xbf{}",
        b'{"x":1,"x":2}',
        b'{"x":-0}',
        b'{"x":1.0}',
        b'{"x":NaN}',
        b'{"x":1}\r\n',
        b'{"x":1}\n\n',
        b'{"x":1}\n{"y":2}',
        b"[1]",
        b'{"x":' + b"[" * 16 + b"0" + b"]" * 16 + b"}",
    ):
        with pytest.raises(ProtocolError):
            decode_json_document(raw, limit=1024)
    with pytest.raises(ProtocolError):
        decode_json_document(b"{}" * 513, limit=1024)


def test_closed_artifact_types_reject_unknown_fields_and_integer_booleans():
    digest = "a" * 64
    artifact = {"path": "/private/tmp/artifact", "bytes": 1, "sha256": digest}
    assert validate_artifact_ref(artifact, max_bytes=8).sha256 == digest
    with pytest.raises(ProtocolError):
        validate_artifact_ref({**artifact, "extra": True}, max_bytes=8)
    with pytest.raises(ProtocolError):
        validate_artifact_ref({**artifact, "bytes": True}, max_bytes=8)

    identity = {"device": 1, "inode": 2, "owner": 3, "group": 4, "mode": 0o600}
    assert validate_node_identity(identity).inode == 2
    with pytest.raises(ProtocolError):
        validate_node_identity({**identity, "extra": 1})
    with pytest.raises(ProtocolError):
        validate_node_identity({**identity, "device": True})

    pin = {
        "path": "/private/tmp/runtime", "identity": identity, "nlink": 1,
        "bytes": 1, "sha256": digest,
    }
    assert validate_file_pin(pin, max_bytes=8).nlink == 1
    with pytest.raises(ProtocolError):
        validate_file_pin({**pin, "nlink": 2}, max_bytes=8)
