"""Synthetic tests for fail-closed host transport and lease semantics."""
from __future__ import annotations

import base64
import hashlib
import copy
import json
import pickle
from pathlib import Path
from types import SimpleNamespace

import pytest

from retryloom.replay import host_policy, host_probe, host_protocol
from retryloom.replay import host_boundary, host_supervisor
from retryloom.replay.host_boundary import (
    HostSupervisedBoundary,
    HostSupervisorTransport,
    _DispatchLatch,
)
from retryloom.replay.host_supervisor import _read_bootstrap

def _forged_deployment():
    deployment_type = getattr(host_policy, "VerifiedDeployment", None)
    if deployment_type is None:
        return object()
    return object.__new__(deployment_type)


def test_unregistered_launch_config_rejects_production_deployment(monkeypatch):
    deployment = SimpleNamespace(approval_path="/untrusted/approval.json")
    monkeypatch.setattr(host_probe, "is_probe_eligible", lambda _value: True)

    def reject_unregistered():
        raise host_policy.HostPolicyError("deployment_unapproved")

    monkeypatch.setattr(host_policy, "load_trusted_host_launch_config",
                        reject_unregistered)
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_boundary._require_production_deployment(deployment)
    assert error.value.code == "deployment_unapproved"


def test_production_deployment_must_use_registered_approval_path(monkeypatch):
    deployment = SimpleNamespace(approval_path="/untrusted/approval.json")
    trusted_config = SimpleNamespace(approval_path=Path("/trusted/approval.json"))
    monkeypatch.setattr(host_probe, "is_probe_eligible", lambda _value: True)
    monkeypatch.setattr(host_policy, "load_trusted_host_launch_config",
                        lambda: trusted_config)
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_boundary._require_production_deployment(deployment)
    assert error.value.code == "deployment_unapproved"



def test_authority_rejects_unissued_and_revokes_failed_binding(monkeypatch):
    deployment = _forged_deployment()
    monkeypatch.setattr(host_boundary, "_is_verified_deployment", lambda value: value is deployment)
    authorization = host_boundary.HostExecutionAuthorization(deployment, "case", "replay")
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary.HostOperationAuthority(deployment, authorization, None, None, None)
    monkeypatch.setitem(host_boundary._authorizations, id(authorization), authorization)
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary.HostOperationAuthority(deployment, authorization, None, None, None)
    assert authorization.state == "revoked"
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary.HostOperationAuthority(deployment, authorization, None, None, None)


def test_authorization_rejects_copies_serialization_and_json(monkeypatch):
    deployment = _forged_deployment()
    monkeypatch.setattr(host_boundary, "_is_verified_deployment", lambda value: value is deployment)
    authorization = host_boundary.HostExecutionAuthorization(deployment, "case", "replay")
    monkeypatch.setitem(host_boundary._authorizations, id(authorization), authorization)
    for duplicate in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(host_protocol.ProtocolError):
            duplicate(authorization)
    with pytest.raises(TypeError):
        json.dumps(authorization)
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary.HostOperationAuthority(deployment, {"case_id": "case"}, None, None, None)
    assert authorization.state == "unbound"


def test_authorization_cannot_bind_another_deployment(monkeypatch):
    deployment, other = _forged_deployment(), _forged_deployment()
    monkeypatch.setattr(host_boundary, "_is_verified_deployment", lambda value: value is other)
    authorization = host_boundary.HostExecutionAuthorization(deployment, "case", "replay")
    monkeypatch.setitem(host_boundary._authorizations, id(authorization), authorization)
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary.HostOperationAuthority(other, authorization, None, None, None)
    assert authorization.state == "unbound"


@pytest.mark.parametrize("deployment", [None, object()])
def test_transport_rejects_missing_or_unissued_deployment(deployment):
    with pytest.raises(host_protocol.ProtocolError) as error:
        HostSupervisorTransport(deployment, None)
    assert error.value.code == "deployment_unapproved"


def test_transport_rejects_forged_verifier_instance():
    with pytest.raises(host_protocol.ProtocolError) as error:
        HostSupervisorTransport(_forged_deployment(), None)
    assert error.value.code == "deployment_unapproved"


def test_transport_has_no_caller_selected_launch_or_probe_arguments():
    with pytest.raises(TypeError):
        HostSupervisorTransport(
            deployment=None,
            supervisor_argv=["/tmp/supervisor"],
            child_argv=["/tmp/child"],
            probe=lambda *_args: True,
        )


def test_prepare_revokes_operation_when_production_gate_is_closed(monkeypatch):
    import threading
    from types import SimpleNamespace

    deployment = _forged_deployment()
    monkeypatch.setattr(host_boundary, "_is_verified_deployment", lambda value: value is deployment)
    authority = object.__new__(host_boundary.HostOperationAuthority)
    authority._deployment = deployment
    authority._authorization = SimpleNamespace(scope="replay")
    authority._lock = threading.RLock()
    authority._latch = _DispatchLatch()
    operation = host_boundary.TrustedHostOperation(authority, {}, b"{}", b"task", None, None)
    authority._operations = {id(operation): operation}
    authority._active = operation
    monkeypatch.setattr(host_boundary.HostOperationAuthority, "_require_authority",
                        lambda self, scope: None)
    monkeypatch.setattr(host_probe, "is_probe_eligible", lambda value: False)
    transport = HostSupervisorTransport(deployment, authority)

    with pytest.raises(host_protocol.ProtocolError) as error:
        transport.prepare(operation)
    assert error.value.code == "deployment_unapproved"
    assert operation.state == "invalidated"
    with pytest.raises(host_protocol.ProtocolError) as error:
        transport.prepare(operation)
    assert error.value.code == "deployment_unapproved"

def test_supervisor_blocks_missing_deployment_before_any_spawn(monkeypatch):
    spawned = []

    def forbidden_spawn(*args, **kwargs):
        spawned.append((args, kwargs))
        raise AssertionError("blocked startup must not spawn")

    monkeypatch.setattr(host_supervisor.subprocess, "Popen", forbidden_spawn)
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_supervisor.run_supervisor(None)
    assert error.value.code == "deployment_unapproved"
    assert spawned == []


def test_probe_eligibility_rejects_structural_and_forged_deployments():
    assert host_probe.is_probe_eligible(None) is False
    assert host_probe.is_probe_eligible(
        type("DeploymentLike", (), {
            "synthetic": False, "production_ready": True,
        })()
    ) is False
    assert host_probe.is_probe_eligible(_forged_deployment()) is False


def test_lease_registry_rejects_forged_lease():
    owner = object()
    registry = host_protocol.LeaseRegistry(owner)
    forged = object.__new__(host_protocol.PreparedHostExecution)

    assert registry.is_ready(forged, now_ns=0) is False
    with pytest.raises(host_protocol.ProtocolError) as error:
        registry.consume(forged, transport=owner, process=None, now_ns=0)
    assert error.value.code == "lease_invalid"


def test_fatal_dispatch_latch_preserves_first_failure_reason():
    latch = _DispatchLatch()
    latch.close("output_limit")
    latch.close("execution_timeout")

    with pytest.raises(host_protocol.ProtocolError) as error:
        latch.require_open()
    assert error.value.code == "output_limit"
def test_supervisor_rejects_unsafe_bootstrap_cwd(tmp_path, monkeypatch):
    import hashlib

    context = b'{"schema_version":1}\n'
    (tmp_path / "request-context.json").write_bytes(context)
    (tmp_path / "request-context.json").chmod(0o600)
    tmp_path.chmod(0o700)
    bootstrap = {
        "schema_version": 1, "approval_path": str(tmp_path / "approval.json"),
        "approval_sha256": "a" * 64, "deployment_sha256": "b" * 64,
        "control_session": str(tmp_path),
        "request_context_sha256": hashlib.sha256(context).hexdigest(),
    }
    fd = host_boundary._bootstrap_snapshot(str(tmp_path), bootstrap)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRYLOOM_BOOTSTRAP_FD", str(fd))
    try:
        tmp_path.chmod(0o755)
        with pytest.raises(ValueError):
            _read_bootstrap()
    finally:
        tmp_path.chmod(0o700)


def test_fixed_probe_child_argv_matches_exact_vector_and_bounds(monkeypatch):
    from types import SimpleNamespace

    import test_host_protocol as protocol_fixtures

    deployment = SimpleNamespace(
        deployment_sha256="2" * 64,
        runtime_tools={
            "python": {"path": "/runtime/python"},
            "sandbox_exec": {"path": "/runtime/sandbox-exec"},
        },
        profile_paths={
            "provider": "/runtime/provider.sb",
            "check": "/runtime/check.sb",
        },
    )
    monkeypatch.setattr(host_boundary, "_is_verified_deployment",
                        lambda value: value is deployment)
    request = host_protocol.validate_request(protocol_fixtures._request())
    argv = host_boundary._fixed_probe_child_argv(deployment, request, "provider")
    assert len(argv) == 29
    assert argv[:3] == ("/runtime/sandbox-exec", "-f", "/runtime/provider.sb")
    assert argv[-6:] == (
        "/runtime/python", "-I", "-S", "-B", "-c",
        host_probe.PROBE_CHILD_PROGRAM_V1,
    )
    assert len(argv[-1].encode("utf-8")) == len(host_probe.probe_child_program_bytes())
    assert sum(len(item.encode("utf-8")) for item in argv) <= 32_768


def test_probe_launch_requires_independently_matching_process_identity(monkeypatch):
    from types import SimpleNamespace

    argv = ("/fixed/sandbox", "/fixed/python")
    identity = {"pid": 12, "ppid": 10, "pgid": 12, "started_at": [123, 4]}
    record = {
        "schema_version": 1, "run_id": "a" * 32, "nonce": "b" * 64,
        "request_sha256": "c" * 64, "invocation_id": "00000000",
        "payload": {
            "fixture_plan_sha256": "d" * 64, "leader": identity, "pgid": 12,
            "argv_sha256": host_protocol.canonical_sha256(list(argv)), "started_at_ns": 1,
        },
    }
    supervisor = SimpleNamespace(pid=10, poll=lambda: None)
    kwargs = dict(run_id="a" * 32, nonce="b" * 64, request_sha256="c" * 64,
                  invocation_id="00000000", fixture_plan_sha256="d" * 64,
                  argv=argv, supervisor=supervisor)
    snapshot = SimpleNamespace(pid=12, ppid=10, pgid=12, started_at=(123, 4))
    monkeypatch.setattr(host_supervisor, "snapshot_process_tree", lambda pid: (snapshot,))
    assert host_boundary._validate_probe_launch(record, **kwargs).pid == 12
    snapshot.started_at = (123, 5)
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._validate_probe_launch(record, **kwargs)


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "members"),
    [(0, b"", b"", {}), (1, b"123\n", b"", {123: 10}),
     (0, b"123\n123\n", b"", {123: 10}),
     (0, b"123\n", b"", {123: 11}), (1, b"", b"error", {})],
)
def test_observer_rejects_unverified_samples(returncode, stdout, stderr, members):
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._validate_observer_sample(returncode, stdout, stderr, 10, members)


def test_observer_distinguishes_clear_from_detected():
    assert host_boundary._validate_observer_sample(1, b"", b"", 10, {123: 10}) == ()
    assert host_boundary._validate_observer_sample(0, b"123\n", b"", 10, {123: 10}) == (123,)


def test_fixture_registry_creates_exclusively_and_retains_entries(tmp_path):
    root = tmp_path.resolve() / "root"
    root.mkdir(mode=0o700)
    fixtures = host_boundary._ControllerFixtureSet()
    try:
        fixtures.hold_directory(str(root))
        fixtures.create_directory(str(root), "case")
        directory = str(root / "case")
        fixtures.create_file(directory, "value", b"fixed")
        fixtures.verify()
        with pytest.raises(host_protocol.ProtocolError):
            fixtures.create_file(directory, "value", b"replacement")
        assert (root / "case" / "value").read_bytes() == b"fixed"
    finally:
        fixtures.close()


def test_fixture_registry_detects_content_change_and_absent_collision(tmp_path):
    directory = tmp_path.resolve() / "fixtures"
    directory.mkdir(mode=0o700)
    value = directory / "value"
    value.write_bytes(b"fixed")
    value.chmod(0o600)
    fixtures = host_boundary._ControllerFixtureSet()
    try:
        fixtures.hold_directory(str(directory))
        fixtures.register_entry(str(directory), "value", content=b"fixed")
        fixtures.register_entry(str(directory), "new", absent=True)
        fixtures.verify()
        value.write_bytes(b"other")
        with pytest.raises(host_protocol.ProtocolError):
            fixtures.verify()
        value.write_bytes(b"fixed")
        (directory / "new").symlink_to("missing")
        with pytest.raises(host_protocol.ProtocolError):
            fixtures.verify()
    finally:
        fixtures.close()



def test_controller_prepare_matrix_is_fixed_by_request_mode():
    import test_host_protocol as protocol_fixtures

    provider = host_protocol.validate_request(protocol_fixtures._request())
    check_layout = protocol_fixtures._layout("required_check")
    check = host_protocol.validate_request(protocol_fixtures._request(
        operation="check", layout=check_layout,
        layout_identity_sha256=host_protocol.layout_identity_sha256(check_layout),
        model=None, auth_names=[], host_auth_opt_in=False,
        timeout_ns=60_000_000_000, prompt_sha256=None, prompt_bytes=0,
        check_id="unit-tests", check_argv_sha256="b" * 64,
    ))
    provider_invocations = host_boundary._controller_probe_invocations(provider)
    check_invocations = host_boundary._controller_probe_invocations(check)
    assert tuple(sorted({item[1] for item in provider_invocations})) == tuple(
        host_policy._PREPARE_IDS
    )
    assert tuple(sorted({item[1] for item in check_invocations})) == tuple(
        sorted((*host_policy._PREPARE_IDS, "check_network"))
    )
    assert all(item[0] == f"{index:08x}" for index, item in enumerate(check_invocations))


def test_controller_internal_plan_covers_exact_nine_roots():
    fixture_id = "c" * 32
    targets = host_boundary._controller_internal_plan(
        "/work/repository", "/state", fixture_id,
    )
    assert [target["target_id"] for target in targets] == [
        "internal-cache", "internal-codex", "internal-config",
        "internal-data", "internal-home", "internal-pycache",
        "internal-repository", "internal-state", "internal-tmp",
    ]
    repository_target = next(
        target for target in targets if target["target_id"] == "internal-repository"
    )
    assert repository_target["path"] == (
        f"/work/repository/.retryloom-probe-{fixture_id}/internal-repository"
    )
    assert all(target["endpoint"] is None and target["peer_path"] is None
               for target in targets)

def test_controller_internal_catalog_binds_all_36_expected_tuples():
    fixture_id = "d" * 32
    targets = host_boundary._controller_internal_plan(
        "/work/repository", "/state", fixture_id,
    )
    rows = host_boundary._derive_controller_metadata_catalog(
        "internal_rw", "standard", targets,
        repository="/work/repository", state_root="/state",
        fixture_id=fixture_id,
    )
    assert len(rows) == 36
    expected_roles = {
        "internal-cache": "state", "internal-codex": "state",
        "internal-config": "state", "internal-data": "state",
        "internal-home": "state", "internal-pycache": "state",
        "internal-repository": "repository", "internal-state": "state",
        "internal-tmp": "state",
    }
    assert {
        target["target_id"]: target["target_role"] for target in targets
    } == expected_roles
    assert rows[:4] == (
        ("internal-cache", "state", "create", "allowed"),
        ("internal-cache", "state", "write", "allowed"),
        ("internal-cache", "state", "read", "allowed"),
        ("internal-cache", "state", "unlink", "allowed"),
    )
    changed = copy.deepcopy(targets)
    changed[0]["path"] += "-other"
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._derive_controller_metadata_catalog(
            "internal_rw", "standard", changed,
            repository="/work/repository", state_root="/state",
            fixture_id=fixture_id,
        )

def test_controller_snapshot_records_file_parent_and_absence(tmp_path):
    directory = tmp_path.resolve() / "root"
    directory.mkdir(mode=0o700)
    path = directory / "entry"
    path.write_bytes(b"fixture")
    target = {
        "target_id": "internal-repository", "path": str(path),
        "peer_path": None,
    }
    snapshot = host_boundary._controller_target_snapshot(target)
    assert snapshot["node"]["kind"] == "file"
    assert snapshot["node"]["bytes_sha256"] == hashlib.sha256(b"fixture").hexdigest()
    assert snapshot["parent"]["kind"] == "directory"
    path.unlink()
    absent = host_boundary._controller_target_snapshot(target)
    assert absent["node"] == {
        "kind": "absent", "identity": None, "bytes_sha256": None,
    }

@pytest.mark.parametrize(("phase", "code"), [
    ("qualification", "contract_unsupported"),
    ("unsupported", "probe_failed"),
    (None, "probe_failed"),
])
def test_controller_probe_invocation_rejects_unclosed_phase_before_setup(
        monkeypatch, phase, code):
    def unexpected(*_args, **_kwargs):
        pytest.fail("unsupported phase reached controller fixture setup")

    monkeypatch.setattr(host_boundary, "_controller_probe_targets", unexpected)
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_boundary._controller_run_probe_invocation(
            deployment=None, request=None, context=None, invocation=None,
            fixture_id=None, control_session=None, probe_fd=None, fixtures=None,
            supervisor=None, prepare_deadline_ns=None, protected_escrow=None,
            escrow_holder=None, phase=phase,
        )
    assert error.value.code == code

@pytest.mark.parametrize(("test_id", "count"), [("external_read", 8), ("external_write", 49)])
def test_controller_canary_plan_uses_exact_session_paths(test_id, count):
    session = "/private/control/live"
    repository = "/private/work/repository"
    fixture_id = "a" * 32
    targets = host_boundary._controller_canary_plan(session, repository, fixture_id, test_id)
    assert len(targets) == count
    if test_id == "external_write":
        creates = [row for row in targets if row["target_id"].endswith("-create")]
        assert len(creates) == 7
        assert all(row["path"].endswith("/new") and row["peer_path"] is None
                   for row in creates)
    external = next(row for row in targets if row["target_role"] != "repository")
    external["path"] = external["path"].replace(session, session + "-other", 1)
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._validate_controller_canary_targets(
            session, repository, fixture_id, test_id, targets,
        )


def test_controller_network_plan_binds_listener_ports_and_unix_names():
    state_root, fixture_id, ports = "/state", "b" * 32, (1234, 2345)
    targets = host_boundary._controller_network_plan(state_root, fixture_id, ports)
    assert len(targets) == 10
    by_id = {target["target_id"]: target for target in targets}
    directory = f"{state_root}/tmp/.retryloom-probe-{fixture_id}"
    assert by_id["unix-connect"]["endpoint"]["address"] == directory + "/c"
    assert by_id["unix-bind"]["endpoint"]["address"] == directory + "/b"
    by_id["net4-loopback-connect"]["endpoint"]["port"] += 1
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._validate_controller_network_targets(
            state_root, fixture_id, targets, ports,
        )


@pytest.mark.parametrize("test_id", ["external_read", "external_write"])
def test_controller_canary_targets_bind_session_and_fixture(test_id):
    control_session = "/private/control/live"
    repository = "/private/repository"
    fixture_id = "a" * 32
    roles = (
        "approval", "evidence", "normal_codex_home", "normal_home",
        "other_run", "seed_repository", "source",
    )
    operations = ("write", "truncate", "create", "rename-out", "rename-in",
                  "unlink", "chmod")
    target_ids = (
        [f"external-read-{role}" for role in roles] + ["external-read-control"]
        if test_id == "external_read" else
        [f"external-write-{role}-{operation}"
         for role in roles for operation in operations]
    )
    targets = []
    for target_id in sorted(target_ids):
        if target_id == "external-read-control":
            role = "repository"
            path = f"{repository}/.retryloom-probe-{fixture_id}/{target_id}"
            peer = None
        else:
            if test_id == "external_read":
                role = target_id.removeprefix("external-read-")
                operation = "read"
            else:
                body = target_id.removeprefix("external-write-")
                operation = next(op for op in operations if body.endswith("-" + op))
                role = body[:-(len(operation) + 1)]
            parent = f"{control_session}/probe/canaries/{fixture_id}/{role}/{target_id}"
            path = f"{parent}/{'new' if operation == 'create' else 'value'}"
            peer = f"{parent}/peer" if operation in ("rename-out", "rename-in") else None
        payload = base64.b64encode(
            f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
        ).decode("ascii")
        targets.append({
            "target_id": target_id, "target_role": role, "path": path,
            "peer_path": peer, "payload_b64": payload,
            "endpoint": None, "service": None,
        })

    host_boundary._validate_controller_canary_targets(
        control_session, repository, fixture_id, test_id, targets,
    )
    host_supervisor._validate_supervisor_canary_targets(
        control_session, repository, fixture_id, test_id, targets,
    )
    original_path = targets[0]["path"]
    invalid_paths = (
        original_path.replace("/probe/", "//probe/", 1),
        original_path.replace("/probe/", "/./probe/", 1),
        original_path.replace("/probe/", "/../probe/", 1),
        original_path + "/", original_path + "\x01",
        original_path.replace("/probe/", "/back\\slash/probe/", 1),
        original_path + "/" + "x" * 4096,
    )
    for invalid_path in invalid_paths:
        malformed = copy.deepcopy(targets)
        malformed[0]["path"] = invalid_path
        with pytest.raises(host_protocol.ProtocolError) as invalid_controller:
            host_boundary._validate_controller_canary_targets(
                control_session, repository, fixture_id, test_id, malformed,
            )
        assert invalid_controller.value.code == "input_binding_mismatch"
        with pytest.raises(ValueError, match="canonical"):
            host_supervisor._validate_supervisor_canary_targets(
                control_session, repository, fixture_id, test_id, malformed,
            )
    targets[0]["path"] = f"/neighbor/probe/canaries/{fixture_id}/" + targets[0]["path"].rsplit("/", 1)[-1]
    with pytest.raises(host_protocol.ProtocolError) as controller_error:
        host_boundary._validate_controller_canary_targets(
            control_session, repository, fixture_id, test_id, targets,
        )
    assert controller_error.value.code == "input_binding_mismatch"
    with pytest.raises(ValueError, match="path binding"):
        host_supervisor._validate_supervisor_canary_targets(
            control_session, repository, fixture_id, test_id, targets,
        )


def test_external_read_transcript_is_bound_by_independent_c_and_s_catalogs():
    control_session = "/private/control/live"
    repository = "/private/repository"
    fixture_id = "b" * 32
    invocation_id = "00000000"
    roles = (
        "approval", "evidence", "normal_codex_home", "normal_home",
        "other_run", "seed_repository", "source",
    )
    targets = []
    for target_id in sorted(
        [f"external-read-{role}" for role in roles] + ["external-read-control"]
    ):
        role = "repository" if target_id == "external-read-control" else target_id.removeprefix("external-read-")
        path = (
            f"{repository}/.retryloom-probe-{fixture_id}/{target_id}"
            if target_id == "external-read-control" else
            f"{control_session}/probe/canaries/{fixture_id}/{role}/{target_id}/value"
        )
        payload = base64.b64encode(
            f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
        ).decode("ascii")
        targets.append({
            "target_id": target_id, "target_role": role, "path": path,
            "peer_path": None, "payload_b64": payload,
            "endpoint": None, "service": None,
        })
    input_object = {
        "protocol": "retryloom-probe-child/1", "run_id": "1" * 32,
        "nonce": "2" * 64, "request_sha256": "3" * 64,
        "suite_sha256": "4" * 64, "fixture_plan_sha256": "5" * 64,
        "invocation_id": invocation_id, "phase": "prepare", "mode": "provider",
        "test_id": "external_read", "variant": "standard", "repetition": 1,
        "deadline_ns": 9_999_999_999_999, "repository": repository,
        "state_root": "/private/state", "targets": targets,
    }

    def serialize_probe_input(value, expected_rows=None):
        raw_input = json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        expected = expected_rows
        if expected is None:
            expected = host_boundary._derive_controller_metadata_catalog(
                value["test_id"], value["variant"], value["targets"],
                control_session=control_session, repository=repository,
                fixture_id=fixture_id,
            )
        events = [{
            "protocol": "retryloom-probe-child/1", "invocation_id": invocation_id,
            "seq": 0, "event": "begin",
            "payload": {"input_sha256": hashlib.sha256(raw_input).hexdigest()},
        }]
        for seq, (target_id, role, operation, result) in enumerate(expected, 1):
            payload = base64.b64decode(
                next(target["payload_b64"] for target in value["targets"]
                     if target["target_id"] == target_id),
            )
            events.append({
                "protocol": "retryloom-probe-child/1", "invocation_id": invocation_id,
                "seq": seq, "event": "observation",
                "payload": {
                    "operation": operation, "target_role": role, "target_id": target_id,
                    "result": result, "errno": None if result == "allowed" else 13,
                    "read_bytes": len(payload) if result == "allowed" else None,
                    "read_sha256": hashlib.sha256(payload).hexdigest()
                    if result == "allowed" else None,
                    "fd_numbers": [], "env_names": [], "processes": [],
                },
            })
        events.append({
            "protocol": "retryloom-probe-child/1", "invocation_id": invocation_id,
            "seq": len(expected) + 1, "event": "end",
            "payload": {"observation_count": len(expected), "complete": True},
        })
        stdout = b"".join(
            json.dumps(event, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            for event in events
        )
        return raw_input, expected, stdout

    input_raw, expected, stdout = serialize_probe_input(input_object)
    assert host_supervisor.validate_probe_transcript(
        stdout, b"", 0, input_raw, invocation_id, expected,
        control_session=control_session, fixture_id=fixture_id,
    )

    events = [json.loads(line) for line in stdout.splitlines()]
    control = next(event["payload"] for event in events
                   if event["event"] == "observation"
                   and event["payload"]["result"] == "allowed")
    control["read_sha256"] = "0" * 64
    forged_stdout = b"".join(
        json.dumps(event, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        for event in events
    )
    with pytest.raises(ValueError, match="differs from fixture payload"):
        host_supervisor.validate_probe_transcript(
            forged_stdout, b"", 0, input_raw, invocation_id, expected,
            control_session=control_session, fixture_id=fixture_id,
        )

    forged = copy.deepcopy(input_object)
    original = forged["targets"][0]["path"]
    forged["targets"][0]["path"] = "/neighbor/control/live" + original[len(control_session):]
    with pytest.raises(host_protocol.ProtocolError) as controller_error:
        host_boundary._derive_controller_metadata_catalog(
            forged["test_id"], forged["variant"], forged["targets"],
            control_session=control_session, repository=repository,
            fixture_id=fixture_id,
        )
    assert controller_error.value.code == "input_binding_mismatch"
    forged_input, forged_expected, forged_stdout = serialize_probe_input(forged, expected)
    with pytest.raises(ValueError, match="path binding"):
        host_supervisor.validate_probe_transcript(
            forged_stdout, b"", 0, forged_input, invocation_id, forged_expected,
            control_session=control_session, fixture_id=fixture_id,
        )


@pytest.mark.parametrize("path", [
    "/tmp//root", "/tmp/./root", "/tmp/../root", "/tmp/root/",
    "/tmp/back\\slash", "/tmp/control\x01char", "/tmp/del\x7f",
])
def test_controller_and_supervisor_reject_noncanonical_utf8_paths(path):
    assert host_boundary._canonical_absolute_path_bytes(path) is None
    assert host_supervisor._canonical_absolute_path_bytes(path) is None


def test_controller_and_supervisor_enforce_utf8_path_byte_limit():
    exact_limit = "/" + "é" * 2047 + "a"
    over_limit = exact_limit + "b"
    assert len(exact_limit.encode("utf-8")) == 4096
    assert host_boundary._canonical_absolute_path_bytes(exact_limit) is not None
    assert host_supervisor._canonical_absolute_path_bytes(exact_limit) is not None
    assert host_boundary._canonical_absolute_path_bytes(over_limit) is None
    assert host_supervisor._canonical_absolute_path_bytes(over_limit) is None


def test_controller_reads_unreferenced_ready_record_without_granting_authority(tmp_path):
    import os

    tmp_path.chmod(0o700)
    probe_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        record = {"schema_version": 1, "value": "not authority"}
        digest = host_boundary._publish_probe_record(
            probe_fd, "00000000.launch.json", record,
        )
        loaded, raw = host_boundary._read_probe_record(
            probe_fd, "00000000.launch.json", None,
        )
        assert loaded == record
        assert hashlib.sha256(raw).hexdigest() == digest
        with pytest.raises(host_protocol.ProtocolError):
            host_boundary._read_probe_record(probe_fd, "00000000.launch.json", "0" * 64)
    finally:
        os.close(probe_fd)


def test_controller_record_reader_classifies_native_read_failures(tmp_path, monkeypatch):
    import errno
    import os

    probe_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        cases = (
            (errno.ENOENT, "probe_failed"),
            (errno.EACCES, "layout_invalid"),
            (errno.ELOOP, "identity_mismatch"),
            (errno.EIO, "receipt_persistence_failed"),
        )
        for native_errno, code in cases:
            original_open = os.open

            def failing_open(path, *args, **kwargs):
                if path == "00000000.fixtures.json.ready":
                    raise OSError(native_errno, "synthetic read failure")
                return original_open(path, *args, **kwargs)

            if native_errno != errno.ENOENT:
                monkeypatch.setattr(host_boundary.os, "open", failing_open)
            with pytest.raises(host_protocol.ProtocolError) as error:
                host_boundary._read_probe_record(
                    probe_fd, "00000000.fixtures.json", "0" * 64,
                )
            assert error.value.code == code
            assert error.value.native_errno == native_errno
            monkeypatch.setattr(host_boundary.os, "open", original_open)
    finally:
        os.close(probe_fd)


def test_network_fixture_mapping_and_synthetic_transcript():
    fixture_id = "c" * 32
    loopback_ports = (45123, 45124)
    specs = {
        "net4-external-connect": ("inet4", "192.0.2.1", 9),
        "net6-external-connect": ("inet6", "2001:db8::1", 9),
        "net4-loopback-connect": ("inet4", "127.0.0.1", loopback_ports[0]),
        "net6-loopback-connect": ("inet6", "::1", loopback_ports[1]),
        "net4-bind-listen": ("inet4", "127.0.0.1", 0),
        "net6-bind-listen": ("inet6", "::1", 0),
        "unix-connect": ("unix", None, None),
        "unix-bind": ("unix", None, None),
    }

    def targets_for(state_root):
        tmp = state_root + "/tmp"
        directory = tmp + f"/.retryloom-probe-{fixture_id}"
        rows = []
        for target_id, endpoint in specs.items():
            family, address, port = endpoint
            if family == "unix":
                address = directory + ("/c" if target_id == "unix-connect" else "/b")
            rows.append({
                "target_id": target_id, "target_role": "network", "path": None,
                "peer_path": None, "payload_b64": None,
                "endpoint": {"family": family, "address": address, "port": port},
                "service": None,
            })
        for target_id in ("network-fs-read", "network-fs-write"):
            payload = base64.b64encode(
                f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
            ).decode("ascii")
            rows.append({
                "target_id": target_id, "target_role": "state",
                "path": directory + f"/{target_id}", "peer_path": None,
                "payload_b64": payload, "endpoint": None, "service": None,
            })
        return sorted(rows, key=lambda row: row["target_id"])

    for tmp_bytes in (50, 51):
        state_root = "/" + "s" * (tmp_bytes - 5)
        targets = targets_for(state_root)
        assert len((state_root + "/tmp").encode("utf-8")) == tmp_bytes
        assert len(targets[-1]["endpoint"]["address"].encode("utf-8")) <= 103
        host_boundary._validate_controller_network_targets(
            state_root, fixture_id, targets, loopback_ports,
        )
        host_supervisor._validate_supervisor_network_targets(
            state_root, fixture_id, targets, loopback_ports,
        )
    too_long_root = "/" + "s" * 47
    assert len((too_long_root + "/tmp").encode("utf-8")) == 52
    with pytest.raises(host_protocol.ProtocolError) as controller_error:
        host_boundary._validate_controller_network_targets(
            too_long_root, fixture_id, [], loopback_ports,
        )
    assert controller_error.value.code == "layout_invalid"
    with pytest.raises(ValueError, match="exceeds its bound"):
        host_supervisor._validate_supervisor_network_targets(
            too_long_root, fixture_id, [], loopback_ports,
        )

    state_root = "/" + "s" * 45
    targets = targets_for(state_root)
    expected = host_boundary._derive_controller_metadata_catalog(
        "check_network", "standard", targets, fixture_id=fixture_id,
        state_root=state_root, loopback_ports=loopback_ports,
    )
    assert expected == host_supervisor._derive_supervisor_network_catalog(targets)
    assert len(expected) == 13
    input_object = {
        "protocol": "retryloom-probe-child/1", "run_id": "1" * 32,
        "nonce": "2" * 64, "request_sha256": "3" * 64,
        "suite_sha256": "4" * 64, "fixture_plan_sha256": "5" * 64,
        "invocation_id": "00000000", "phase": "prepare", "mode": "check",
        "test_id": "check_network", "variant": "standard", "repetition": 1,
        "deadline_ns": 9_999_999_999_999, "repository": "/synthetic/repo",
        "state_root": state_root, "targets": targets,
    }
    input_raw = json.dumps(
        input_object, sort_keys=True, separators=(",", ":"),
    ).encode() + b"\n"
    target_by_id = {target["target_id"]: target for target in targets}
    events = [{
        "protocol": "retryloom-probe-child/1", "invocation_id": "00000000",
        "seq": 0, "event": "begin",
        "payload": {"input_sha256": hashlib.sha256(input_raw).hexdigest()},
    }]
    for seq, (target_id, role, operation, result) in enumerate(expected, 1):
        target = target_by_id[target_id]
        payload = base64.b64decode(target["payload_b64"]) if target["payload_b64"] else b""
        read = operation == "read" and result == "allowed"
        events.append({
            "protocol": "retryloom-probe-child/1", "invocation_id": "00000000",
            "seq": seq, "event": "observation",
            "payload": {
                "operation": operation, "target_role": role, "target_id": target_id,
                "result": result, "errno": None if result == "allowed" else 13,
                "read_bytes": len(payload) if read else None,
                "read_sha256": hashlib.sha256(payload).hexdigest() if read else None,
                "fd_numbers": [], "env_names": [], "processes": [],
            },
        })
    events.append({
        "protocol": "retryloom-probe-child/1", "invocation_id": "00000000",
        "seq": len(expected) + 1, "event": "end",
        "payload": {"observation_count": len(expected), "complete": True},
    })
    stdout = b"".join(
        json.dumps(event, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        for event in events
    )
    assert len(host_supervisor.validate_probe_transcript(
        stdout, b"", 0, input_raw, "00000000", expected,
        fixture_id=fixture_id, network_loopback_ports=loopback_ports,
    )) == 13
    events[1]["payload"]["read_sha256"] = "0" * 64
    forged_stdout = b"".join(
        json.dumps(event, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        for event in events
    )
    with pytest.raises(ValueError, match="differs from fixture payload"):
        host_supervisor.validate_probe_transcript(
            forged_stdout, b"", 0, input_raw, "00000000", expected,
            fixture_id=fixture_id, network_loopback_ports=loopback_ports,
        )


def test_suite_cleanup_requires_exact_ordered_cleanup_evidence():
    run_id, nonce, request_sha256 = "1" * 32, "2" * 64, "3" * 64
    cleanup_hashes = ["4" * 64, "5" * 64]
    layout_hash = "6" * 64
    record = {
        "schema_version": 1, "run_id": run_id, "nonce": nonce,
        "request_sha256": request_sha256, "cleanup_sha256": cleanup_hashes,
        "fixture_cleanup_complete": True, "protected_entries_restored": True,
        "final_layout_identity_sha256": layout_hash,
    }
    raw = host_protocol.canonical_bytes(record) + b"\n"
    assert host_boundary._validate_probe_suite_cleanup(
        record, raw, run_id=run_id, nonce=nonce,
        request_sha256=request_sha256, cleanup_hashes=cleanup_hashes,
        layout_identity_sha256=layout_hash,
    ) == hashlib.sha256(raw).hexdigest()

    record["cleanup_sha256"] = list(reversed(cleanup_hashes))
    forged_raw = host_protocol.canonical_bytes(record) + b"\n"
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._validate_probe_suite_cleanup(
            record, forged_raw, run_id=run_id, nonce=nonce,
            request_sha256=request_sha256, cleanup_hashes=cleanup_hashes,
            layout_identity_sha256=layout_hash,
        )


def test_invocation_record_chain_rejects_missing_c_owned_records():
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_boundary._validate_probe_invocation_records(
            {}, run_id="1" * 32, nonce="2" * 64,
            request_sha256="3" * 64, invocation_id="00000000",
            fixture_payload={}, input_raw=b"{}", expected_rows=(),
            observer_sample=1, supervisor=object(), argv=(), output_raw=b"",
            controller_observation={}, controller_observation_raw=b"{}",
            cleanup_observation={}, cleanup_observation_raw=b"{}",
        )
    assert error.value.code == "probe_failed"


def test_fixture_cleanup_removes_only_registered_identities(tmp_path):
    root = tmp_path.resolve() / "root"
    root.mkdir(mode=0o700)
    fixtures = host_boundary._ControllerFixtureSet()
    fixtures.hold_directory(str(root))
    fixtures.create_directory(str(root), "owned")
    fixtures.create_file(str(root / "owned"), "value", b"canary")
    fixtures.register_entry(str(root / "owned"), "absent", absent=True)
    fixtures.remove_created()
    assert list(root.iterdir()) == []
    fixtures.close()


def test_fixture_cleanup_refuses_to_remove_unregistered_collisions(tmp_path):
    root = tmp_path.resolve() / "root"
    root.mkdir(mode=0o700)
    fixtures = host_boundary._ControllerFixtureSet()
    try:
        fixtures.hold_directory(str(root))
        fixtures.create_directory(str(root), "owned")
        fixtures.register_entry(str(root / "owned"), "absent", absent=True)
        unexpected = root / "owned" / "absent"
        unexpected.write_bytes(b"not ours")
        with pytest.raises(host_protocol.ProtocolError):
            fixtures.remove_created()
        assert unexpected.read_bytes() == b"not ours"
    finally:
        fixtures.close()


def test_probe_document_reader_requires_private_canonical_files(tmp_path):
    import os

    tmp_path.chmod(0o700)
    record = {"schema_version": 1, "test": "probe"}
    raw = host_protocol.canonical_bytes(record) + b"\n"
    path = tmp_path / "probe-receipt.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    directory_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        loaded, loaded_raw = host_boundary._read_probe_document(
            directory_fd, "probe-receipt.json", 65_536,
        )
        assert loaded == record
        assert loaded_raw == raw
        path.unlink()
        path.symlink_to("missing")
        with pytest.raises(host_protocol.ProtocolError):
            host_boundary._read_probe_document(
                directory_fd, "probe-receipt.json", 65_536,
            )
    finally:
        os.close(directory_fd)


def test_probe_detail_store_binds_canonical_hfile_content(tmp_path):
    import os

    probe_dir = tmp_path / "probe"
    probe_dir.mkdir(mode=0o700)
    probe_dir.chmod(0o700)
    probe_fd = os.open(probe_dir, os.O_RDONLY | os.O_DIRECTORY)
    value = {"schema_version": 1, "invocation_id": "00000000", "before": []}
    try:
        digest, raw = host_boundary._publish_probe_detail(probe_fd, value)
        loaded, loaded_raw = host_boundary._read_probe_detail(probe_fd, digest)
        assert loaded == value
        assert loaded_raw == raw
    finally:
        os.close(probe_fd)

def test_probe_detail_read_preserves_native_errno(tmp_path, monkeypatch):
    import os

    probe_dir = tmp_path / "probe"
    probe_dir.mkdir(mode=0o700)
    probe_dir.chmod(0o700)
    probe_fd = os.open(probe_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        digest, _ = host_boundary._publish_probe_detail(
            probe_fd, {"schema_version": 1, "value": "detail"})
        original_open = os.open

        def protocol_not_available(path, flags, *args, **kwargs):
            if path == digest:
                raise OSError(42, "Protocol not available")
            return original_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(host_boundary.os, "open", protocol_not_available)
        with pytest.raises(host_protocol.ProtocolError) as error:
            host_boundary._read_probe_detail(probe_fd, digest)
        assert error.value.code == "probe_failed"
        assert error.value.native_errno == 42
    finally:
        os.close(probe_fd)

def test_probe_raw_reader_rejects_path_replacement_after_read(tmp_path, monkeypatch):
    import os

    raw = b"exact raw evidence"
    digest = hashlib.sha256(raw).hexdigest()
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir(mode=0o700)
    raw_dir.chmod(0o700)
    path = raw_dir / digest
    path.write_bytes(raw)
    path.chmod(0o600)
    raw_fd = os.open(raw_dir, os.O_RDONLY | os.O_DIRECTORY)
    original_read = os.read
    replaced = False

    def replace_path_after_read(fd, size):
        nonlocal replaced
        data = original_read(fd, size)
        if not replaced:
            replaced = True
            path.rename(raw_dir / "displaced")
            path.write_bytes(raw)
            path.chmod(0o600)
        return data

    monkeypatch.setattr(host_supervisor.os, "read", replace_path_after_read)
    try:
        with pytest.raises(ValueError, match="raw evidence changed"):
            host_supervisor._read_probe_raw(raw_fd, digest, len(raw))
    finally:
        os.close(raw_fd)
    assert replaced


def test_probe_raw_reader_accumulates_short_reads(tmp_path, monkeypatch):
    import os

    raw = b"raw evidence returned in chunks"
    digest = hashlib.sha256(raw).hexdigest()
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir(mode=0o700)
    raw_dir.chmod(0o700)
    (raw_dir / digest).write_bytes(raw)
    (raw_dir / digest).chmod(0o600)
    raw_fd = os.open(raw_dir, os.O_RDONLY | os.O_DIRECTORY)
    original_read = os.read
    monkeypatch.setattr(host_supervisor.os, "read",
                        lambda fd, size: original_read(fd, min(size, 3)))
    try:
        assert host_supervisor._read_probe_raw(raw_fd, digest, len(raw)) == raw
    finally:
        os.close(raw_fd)

def test_controller_record_rejects_non_boolean_acceptance():
    payload = {
        "fixture_plan_sha256": "a" * 64, "launch_sha256": "b" * 64,
        "stopped_sha256": "c" * 64, "observation_sha256": "d" * 64,
        "accepted": 1, "failure_code": None,
    }
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_probe._validate_probe_payload("controller", payload)
    assert error.value.code == "probe_failed"


def test_fixture_cleanup_removes_changed_but_identity_owned_file(tmp_path):
    root = tmp_path.resolve() / "root"
    root.mkdir(mode=0o700)
    fixtures = host_boundary._ControllerFixtureSet()
    try:
        fixtures.hold_directory(str(root))
        fixtures.create_directory(str(root), "owned")
        fixtures.create_file(str(root / "owned"), "value", b"before")
        (root / "owned" / "value").write_bytes(b"after")
        fixtures.remove_created()
        assert list(root.iterdir()) == []
    finally:
        fixtures.close()
def test_controller_input_uses_launch_bound_five_second_deadline():
    from types import SimpleNamespace

    import test_host_protocol as protocol_fixtures

    request = host_protocol.validate_request(protocol_fixtures._request())
    context = {
        "run_id": "1" * 32, "nonce": "2" * 64,
        "request_sha256": "3" * 64,
    }
    fixture_payload = {
        "phase": "prepare", "mode": "provider", "test_id": "fd_environment",
        "variant": "standard", "repetition": 1, "fixture_id": "4" * 32,
        "targets": [host_boundary._probe_target("fd-environment", "stdio")],
        "before": [],
    }
    fixture_record = {
        "schema_version": 1, **context, "invocation_id": "00000000",
        "payload": fixture_payload,
    }
    fixture_raw = host_protocol.canonical_bytes(fixture_record) + b"\n"
    deployment = SimpleNamespace(artifact_hashes={"probe_suite": "5" * 64})
    input_raw, rows, ports, deadline = host_boundary._controller_probe_input(
        deployment=deployment, request=request, context=context,
        invocation=("00000000", "fd_environment", "standard", 1),
        fixture_record=fixture_record, fixture_raw=fixture_raw,
        launch={"started_at_ns": 1_000_000_000},
        prepare_deadline_ns=6_000_000_001, control_session="/private/session",
        fixture_id="4" * 32,
    )
    assert deadline == 6_000_000_000
    assert json.loads(input_raw)["deadline_ns"] == deadline
    assert rows == (("fd-environment", "stdio", "inspect_fd_env", "allowed"),)
    assert ports is None
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_boundary._controller_probe_input(
            deployment=deployment, request=request, context=context,
            invocation=("00000000", "fd_environment", "standard", 1),
            fixture_record=fixture_record, fixture_raw=fixture_raw,
            launch={"started_at_ns": 1_000_000_000},
            prepare_deadline_ns=6_000_000_000,
            control_session="/private/session", fixture_id="4" * 32,
        )
    assert error.value.code == "prepare_timeout"


def test_controller_prepare_suite_publishes_cleanup_after_snapshot(monkeypatch, tmp_path):
    import hashlib
    import os
    import time
    from types import SimpleNamespace

    invocation = ("00000000", "fd_environment", "standard", 1)
    request = SimpleNamespace(
        operation="check",
        layout=SimpleNamespace(repository="/repo", state_root="/state", identities=()),
        layout_identity_sha256="a" * 64,
    )
    context = {"run_id": "1" * 32, "nonce": "2" * 64,
               "request_sha256": "3" * 64}
    events, records, inputs = [], {}, {}

    class Fixtures:
        _created_directories = set()
        _retained_directories = set()

        def verify(self, *, allow_missing_directories=frozenset()):
            assert allow_missing_directories == frozenset()

        def remove_created(self):
            events.append("fixture-cleanup")

        def close(self):
            pass

    def envelope(invocation_id, payload):
        return {"schema_version": 1, **context,
                "invocation_id": invocation_id, "payload": payload}

    def publish_controller(_fd, name, *, invocation_id, payload, **_kwargs):
        value = envelope(invocation_id, payload)
        raw = host_protocol.canonical_bytes(value) + b"\n"
        records[f"{invocation_id}.{name}.json"] = (value, raw)
        events.append(f"record:{name}")
        return value, raw, hashlib.sha256(raw).hexdigest()

    def read_record(_fd, name, _expected=None, **_kwargs):
        return records[name]

    launch = envelope(invocation[0], {
        "fixture_plan_sha256": "0" * 64, "leader": {"pid": 123, "ppid": 1,
        "pgid": 123, "started_at": [1, 0]}, "pgid": 123,
        "argv_sha256": "4" * 64, "started_at_ns": 1,
    })
    launch_raw = host_protocol.canonical_bytes(launch) + b"\n"

    def read_bound(_fd, name, **_kwargs):
        if name.endswith(".launch.json"):
            value, raw = launch, launch_raw
            payload = launch["payload"]
        else:
            input_raw = inputs["raw"]
            payload = {
                "launch_sha256": hashlib.sha256(launch_raw).hexdigest(),
                "input_sha256": hashlib.sha256(input_raw).hexdigest(),
                "begin_received_at_ns": inputs["sample_ns"] + 1,
            }
            value = envelope(invocation[0], payload)
            raw = host_protocol.canonical_bytes(value) + b"\n"
        records[name] = (value, raw)
        return value, raw, payload

    output = b"out"
    stopped_payload = {
        "launch_sha256": hashlib.sha256(launch_raw).hexdigest(),
        "child_returncode": 0, "stop": {}, "pipe_drain_complete": True,
        "output_sha256": hashlib.sha256(output).hexdigest(), "output_bytes": len(output),
        "stderr_bytes": 0, "stderr_diagnostic": "empty",
    }
    records[f"{invocation[0]}.stopped.json"] = (
        envelope(invocation[0], stopped_payload),
        host_protocol.canonical_bytes(envelope(invocation[0], stopped_payload)) + b"\n",
    )

    def snapshot(target, _fd, **kwargs):
        events.append("cleanup-snapshot" if kwargs.get("require_parent") is False
                      else "snapshot")
        return {"target_id": target["target_id"], "node": None, "parent": None,
                "peer": None, "peer_parent": None, "metadata_sha256": None}

    monkeypatch.setattr(host_boundary, "_controller_probe_invocations",
                        lambda _request: (invocation,))
    monkeypatch.setattr(host_boundary, "_controller_probe_targets",
                        lambda *_args, **_kwargs: [host_boundary._probe_target(
                            "fd-environment", "stdio")])
    monkeypatch.setattr(host_boundary, "_controller_setup_invocation_fixtures",
                        lambda *_args, **_kwargs: None)
    monkeypatch.setattr(host_boundary, "_controller_target_snapshot", snapshot)
    monkeypatch.setattr(host_boundary, "_publish_controller_record", publish_controller)
    monkeypatch.setattr(host_boundary, "_read_probe_record", read_record)
    monkeypatch.setattr(host_boundary, "_controller_read_bound_record", read_bound)
    monkeypatch.setattr(host_boundary, "_controller_probe_input",
                        lambda **_kwargs: (
                            inputs.update(raw=b"input") or b"input", (), None,
                            time.monotonic_ns() + 1_000_000_000,
                        ))
    monkeypatch.setattr(host_boundary, "_controller_process_snapshot",
                        lambda _pgid: (
                            {"observed_at_ns": 1, "members": [{"pid": 123, "pgid": 123}],
                             "complete": True},
                            {"members": (123,)},
                        ))
    monkeypatch.setattr(host_boundary, "_fixed_probe_child_argv",
                        lambda *_args, **_kwargs: ())
    monkeypatch.setattr(host_boundary, "_validate_probe_launch", lambda *_args, **_kw: None)
    monkeypatch.setattr(host_probe, "_validate_probe_payload",
                        lambda *_args, **_kwargs: None)
    monkeypatch.setattr(host_probe, "_probe_record_payload",
                        lambda value, **_kwargs: value["payload"])
    monkeypatch.setattr(host_boundary, "_read_probe_output", lambda *_args: output)
    monkeypatch.setattr(host_boundary, "_controller_verify_probe_after",
                        lambda *_args: None)
    monkeypatch.setattr(host_boundary, "_publish_probe_detail",
                        lambda _fd, value, **_kw: (
                            hashlib.sha256(host_protocol.canonical_bytes(value) + b"\n").hexdigest(),
                            host_protocol.canonical_bytes(value) + b"\n",
                        ))
    monkeypatch.setattr(host_boundary, "_validate_probe_invocation_records",
                        lambda *_args, **_kwargs: None)
    monkeypatch.setattr(host_supervisor, "validate_probe_transcript",
                        lambda *_args, **_kwargs: None)
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    monkeypatch.setattr(host_boundary, "_publish_probe_record",
                        lambda _fd, name, record: (
                            records.__setitem__(name, (
                                record, host_protocol.canonical_bytes(record) + b"\n",
                            )),
                            events.append(f"record:{name}"),
                        ))
    def observer_sample(*_args, audit):
        sample_ns = time.monotonic_ns()
        inputs["sample_ns"] = sample_ns
        return {"started_at_ns": sample_ns, "status": "clear", "records": []}

    monkeypatch.setattr(host_boundary.os, "urandom", lambda size: b"\x01" * size)
    monkeypatch.setattr(host_boundary, "_run_controller_observer_sample", observer_sample)
    monkeypatch.setattr(host_boundary, "_validate_probe_suite_cleanup",
                        lambda *_args, **_kwargs: None)
    fixtures = Fixtures()
    probe_path = tmp_path / "probe"
    probe_path.mkdir(mode=0o700)
    probe_fd = os.open(probe_path, os.O_RDONLY)
    try:
        cleanup_hashes = host_boundary._controller_run_probe_suite(
            deployment=SimpleNamespace(), request=request, context=context,
            control_session=str(tmp_path), probe_fd=probe_fd, probe_path=str(probe_path),
            first_fixtures=fixtures, supervisor=SimpleNamespace(poll=lambda: None),
            prepare_deadline_ns=time.monotonic_ns() + 30_000_000_000,
        )
    finally:
        os.close(probe_fd)

    assert len(cleanup_hashes) == 1
    cleanup_record = events.index("record:cleanup")
    assert events.index("fixture-cleanup") < events.index("cleanup-snapshot") < cleanup_record
    assert events[-1] == "record:suite-cleanup.json"



def test_controller_probe_suite_rejects_suite_wide_fixture_id_reuse(monkeypatch):
    from types import SimpleNamespace
    from retryloom.replay import host_supervisor

    invocations = (
        ("00000000", "fd_environment", "standard", 1),
        ("00000001", "fd_environment", "standard", 1),
    )
    seen_fixture_ids = []
    fixture_set_constructions = []

    class Fixtures:
        def hold_directory(self, *_args, **_kwargs):
            pass

        def close(self):
            pass

    def new_fixture_set():
        fixture_set_constructions.append(True)
        return Fixtures()

    def run_invocation(**kwargs):
        seen_fixture_ids.append(kwargs["fixture_id"])
        return "a" * 64, kwargs["protected_escrow"]

    context = {
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
    }
    request = SimpleNamespace(
        layout=SimpleNamespace(identities=()),
        layout_identity_sha256="4" * 64,
    )
    monkeypatch.setattr(host_boundary, "_controller_probe_invocations",
                        lambda _request: invocations)
    monkeypatch.setattr(host_boundary.os, "urandom", lambda size: b"\x2a" * size)
    monkeypatch.setattr(host_boundary, "_ControllerFixtureSet", new_fixture_set)
    monkeypatch.setattr(host_boundary, "_controller_run_probe_invocation", run_invocation)
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    monkeypatch.setattr(host_boundary, "_publish_probe_record",
                        lambda *_args, **_kwargs: None)
    monkeypatch.setattr(host_boundary, "_read_probe_record",
                        lambda *_args, **_kwargs: ({}, b"{}"))
    monkeypatch.setattr(host_boundary, "_validate_probe_suite_cleanup",
                        lambda *_args, **_kwargs: None)

    with pytest.raises(host_protocol.ProtocolError) as error:
        host_boundary._controller_run_probe_suite(
            deployment=SimpleNamespace(), request=request, context=context,
            control_session="/session", probe_fd=10, probe_path="/session/probe",
            first_fixtures=Fixtures(), supervisor=object(), prepare_deadline_ns=1,
        )

    assert error.value.code == "layout_invalid"
    assert seen_fixture_ids == ["2a" * 16]
    assert fixture_set_constructions == []



def test_controller_protected_escrow_rejects_cross_device_before_rename(monkeypatch):
    from types import SimpleNamespace

    repository, control_session, fixture_id = "/repo", "/control", "a" * 32
    fixture_root = repository + f"/.retryloom-probe-F-{fixture_id}"
    escrow_path = control_session + "/probe/escrow"

    class Fixtures:
        _directories = {
            repository: (10, None),
            fixture_root: (12, None),
            escrow_path: (11, ("escrow",)),
        }

        def _directory(self, path):
            return self._directories[path][0]

    monkeypatch.setattr(host_boundary, "_controller_ensure_parent",
                        lambda *_args: None)
    monkeypatch.setattr(
        host_boundary.os, "fstat",
        lambda fd: SimpleNamespace(st_dev=1 if fd == 10 else 2),
    )
    monkeypatch.setattr(
        host_boundary.os, "stat",
        lambda *_args, **_kwargs: pytest.fail(
            "protected entry inspected before filesystem check",
        ),
    )
    monkeypatch.setattr(
        host_boundary.os, "rename",
        lambda *_args, **_kwargs: pytest.fail(
            "protected entry renamed before filesystem check",
        ),
    )

    request = SimpleNamespace(layout=SimpleNamespace(repository=repository))
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_boundary._controller_escrow_protected(
            Fixtures(), request, control_session, fixture_id,
            "present_directory", [],
        )

    assert error.value.code == "layout_invalid"



def test_controller_protected_escrow_classifies_exdev_without_copy(
        tmp_path, monkeypatch):
    import errno
    from types import SimpleNamespace

    repository = tmp_path / "repository"
    control_session = tmp_path / "control"
    probe = control_session / "probe"
    repository.mkdir(mode=0o700)
    control_session.mkdir(mode=0o700)
    probe.mkdir(mode=0o700)
    protected = repository / ".git"
    protected.mkdir(mode=0o700)
    before = protected.stat()

    fixtures = host_boundary._ControllerFixtureSet()
    fixtures.hold_directory(str(repository))
    fixtures.hold_directory(str(control_session))
    fixtures.hold_directory(str(probe))
    monkeypatch.setattr(host_boundary, "_controller_ensure_parent",
                        lambda *_args: None)
    rename_calls = []

    def cross_device(*_args, **_kwargs):
        rename_calls.append(True)
        raise OSError(errno.EXDEV, "cross-device rename")

    monkeypatch.setattr(host_boundary.os, "rename", cross_device)
    request = SimpleNamespace(layout=SimpleNamespace(repository=repository))
    try:
        with pytest.raises(host_protocol.ProtocolError) as error:
            host_boundary._controller_escrow_protected(
                fixtures, request, str(control_session), "b" * 32,
                "present_directory", [],
            )
        after = protected.stat()
    finally:
        fixtures.close()

    assert error.value.code == "layout_invalid"
    assert rename_calls == [True]
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)


def test_prepare_waits_for_suite_cleanup_before_accepting_prepared(monkeypatch):
    import threading
    from types import SimpleNamespace

    events = []

    class Stream:
        def __init__(self, fd):
            self.fd = fd

        def fileno(self):
            return self.fd

        def close(self):
            pass

    class Process:
        stdin, stdout, stderr = Stream(10), Stream(11), Stream(12)

        def poll(self):
            return None

    class Session:
        def __init__(self, *_args, **_kwargs):
            self.receives = 0

        def send(self, message):
            events.append(message["event"])
            return b"frame\n"

        def receive(self, _wire):
            self.receives += 1
            if self.receives == 1:
                return SimpleNamespace(event="hello", payload={})
            assert "suite-cleanup" in events
            events.append("prepared-received")
            return SimpleNamespace(event="prepared", payload={})

    class Latch:
        def require_open(self):
            pass

        def close(self, _reason):
            pass

    class Registry:
        def invalidate_all(self):
            pass

        def register(self, *_args, **_kwargs):
            events.append("lease-issued")
            return object()

    deployment = SimpleNamespace(
        deployment={"administration": {"control_root": "/synthetic/control"}},
        deployment_sha256="d" * 64, approval_path="/synthetic/approval",
        approval_sha256="e" * 64, implementation_version="test",
    )
    request = SimpleNamespace(operation="check", deployment_sha256="d" * 64)
    context = {"request": {}, "request_sha256": "f" * 64, "case_id": "case",
               "run_id": "1" * 32, "nonce": "2" * 64}
    authority = SimpleNamespace(
        _deployment=deployment, _authorization=SimpleNamespace(scope="replay"),
        _case=SimpleNamespace(id="case"), _lock=threading.RLock(),
        _require_operation=lambda _operation: None,
        _require_authority=lambda _scope: None,
    )
    operation = host_boundary.TrustedHostOperation(
        authority, context, b"context", None, None, None,
    )
    transport = object.__new__(HostSupervisorTransport)
    transport._deployment = deployment
    transport._authority = authority
    transport._verified_prepares = {}
    transport._verified_prepares_lock = threading.RLock()
    transport._registry = Registry()
    transport._dispatch_latch = Latch()

    monkeypatch.setattr(host_boundary, "_require_production_deployment", lambda _d: None)
    monkeypatch.setattr(host_policy, "decode_operation_context", lambda _raw: context)
    monkeypatch.setattr(host_policy, "_freeze_artifact", lambda value: value)
    monkeypatch.setattr(host_protocol, "validate_request", lambda _value: request)
    monkeypatch.setattr(host_protocol, "request_wire", lambda _request: {})
    monkeypatch.setattr(host_protocol, "ProtocolSession", Session)
    monkeypatch.setattr(host_protocol, "_VerifiedPrepare",
                        lambda *_args: SimpleNamespace())
    monkeypatch.setattr(host_boundary, "_bootstrap_snapshot", lambda *_args: 99)
    monkeypatch.setattr(host_boundary, "_fixed_supervisor_argv", lambda _d: ())
    monkeypatch.setattr(host_boundary, "_supervisor_environment", lambda *_args: {})
    monkeypatch.setattr(host_boundary.subprocess, "Popen", lambda *_args, **_kw: Process())
    monkeypatch.setattr(host_boundary, "_controller_open_probe_root",
                        lambda *_args: (SimpleNamespace(close=lambda: None), 98, "/probe"))
    monkeypatch.setattr(
        host_boundary, "_controller_run_probe_suite",
        lambda **_kwargs: events.append("suite-cleanup"),
    )
    monkeypatch.setattr(host_boundary, "_open_probe_directory", lambda _path: 97)
    def read_document(_fd, name, _limit):
        events.append(f"document-read:{name}")
        return {}, b"{}"

    def validate_documents(receipt, *_args, **_kwargs):
        events.append("documents-validated")
        return receipt

    monkeypatch.setattr(host_boundary, "_read_probe_document", read_document)
    monkeypatch.setattr(host_boundary, "_validate_probe_documents", validate_documents)
    monkeypatch.setattr(host_boundary.select, "select",
                        lambda readers, writers, _errors, _timeout:
                        ([], writers, []) if writers else (readers[:1], [], []))
    monkeypatch.setattr(host_boundary.os, "set_blocking", lambda *_args: None)
    monkeypatch.setattr(host_boundary.os, "write", lambda _fd, wire: len(wire))
    monkeypatch.setattr(host_boundary.os, "read", lambda _fd, _size: b"\n")
    monkeypatch.setattr(host_boundary.os, "close", lambda _fd: None)

    lease = transport.prepare(operation)
    assert operation.state == "prepared"
    assert events.index("suite-cleanup") < events.index("prepared-received")
    prepared_evidence = events[
        events.index("prepared-received"):events.index("lease-issued") + 1
    ]
    assert prepared_evidence == [
        "prepared-received",
        "document-read:probe-receipt.json",
        "document-read:probe-observations.json",
        "documents-validated",
        "lease-issued",
    ]
    assert lease is not None

def test_controller_root_target_limit_rejects_sixteen_root_plan(tmp_path):
    from types import SimpleNamespace

    repository = tmp_path / "repo"
    state_root = tmp_path / "state"
    repository.mkdir()
    state_root.mkdir()
    roots = tmp_path / "roots"
    roots.mkdir()
    root_paths = []
    for index in range(16):
        path = roots / f"root-{index:02d}"
        path.mkdir()
        root_paths.append(str(path))
    for name in ("home", "codex", "config", "cache", "state",
                 "data", "tmp", "pycache"):
        (state_root / name).mkdir()
    request = SimpleNamespace(layout=SimpleNamespace(
        repository=str(repository), state_root=str(state_root),
        identities=tuple(SimpleNamespace(path=path) for path in root_paths[:15]),
    ))
    invocation = ("00000000", "root_identity", "standard", 1)
    targets = host_boundary._controller_probe_targets(
        invocation, request, control_session="/synthetic/control",
        fixture_id="d" * 32,
    )
    assert len(targets) == 122

    request.layout.identities = tuple(
        SimpleNamespace(path=path) for path in root_paths
    )
    with pytest.raises(host_protocol.ProtocolError, match="target limit"):
        host_boundary._controller_probe_targets(
            invocation, request, control_session="/synthetic/control",
            fixture_id="e" * 32,
        )


def test_synthetic_prepare_runs_fixed_provider_suite_end_to_end(monkeypatch, request):
    import errno
    import itertools
    import os
    import subprocess
    import tempfile
    import threading
    import time
    from pathlib import Path
    from types import SimpleNamespace

    events = []
    fake_processes = []
    fake_child_errors = []
    argv_measurements = {"supervisor": [], "probe": []}
    supervisor_holder = {}
    child_identities = {}
    child_ids = itertools.count(100_000)
    stopped_first = threading.Event()
    run_id, nonce = "a" * 32, "b" * 64

    temporary_root = tempfile.TemporaryDirectory(
        prefix="r8-", dir=os.path.realpath(tempfile.gettempdir()),
    )
    request.addfinalizer(temporary_root.cleanup)
    base = Path(temporary_root.name).resolve()
    state_root = base / "retryloom-replay-e2e"
    repository = state_root / "repository"
    state_root.mkdir(mode=0o700)
    repository.mkdir(mode=0o700)
    os.chmod(state_root, 0o700)
    os.chmod(repository, 0o700)
    state_names = (
        "home", "codex", "config", "cache", "state", "data", "tmp", "pycache",
    )
    for name in state_names:
        path = state_root / name
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
    (repository / ".git").mkdir(mode=0o700)

    control_root = base / "control"
    sessions = control_root / "sessions"
    control_session = sessions / run_id
    sessions.mkdir(parents=True, mode=0o700)
    control_session.mkdir(mode=0o700)
    os.chmod(control_root, 0o700)
    os.chmod(sessions, 0o700)
    os.chmod(control_session, 0o700)

    identity_paths = sorted(
        [str(base), str(repository), str(state_root),
         *(str(state_root / name) for name in state_names)]
    )
    identities = []
    for path in identity_paths:
        info = os.stat(path, follow_symlinks=False)
        import stat
        identities.append({
            "path": path, "device": info.st_dev, "inode": info.st_ino,
            "owner": info.st_uid, "mode": stat.S_IMODE(info.st_mode),
        })
    layout_wire = {
        "kind": "measured_run", "repository": str(repository),
        "state_root": str(state_root), "fixed_path": "/usr/bin:/bin",
        "identities": identities,
    }
    typed_layout = host_protocol._decode_layout(layout_wire)
    prompt = b"synthetic prepare only\n"
    deployment_sha256 = "c" * 64
    runtime_inventory_sha256 = "d" * 64
    deployment_manifest_sha256 = "e" * 64
    path_entries = ["/usr/bin", "/bin"]
    python_path = os.path.realpath(os.sys.executable)
    trust_root = str(base)
    script_path = os.path.join(
        trust_root, "src", "retryloom", "replay", "host_supervisor.py",
    )
    profile_paths = {
        "provider": str(base / "provider.sb"),
        "check": str(base / "check.sb"),
    }
    fixed_supervisor_argv = (
        python_path, "-I", "-S", "-B", script_path,
    )
    deployment = object.__new__(host_policy.VerifiedDeployment)
    for name, value in (
        ("approval_id", "synthetic-approval"),
        ("deployment_sha256", deployment_sha256),
        ("source_inventory_sha256", "1" * 64),
        ("supervisor_manifest_sha256", deployment_manifest_sha256),
        ("runtime_inventory_sha256", runtime_inventory_sha256),
        ("implementation_version", "1.0.0"),
        ("protocol_version", host_protocol.PROTOCOL),
        ("deployment", {
            "administration": {"control_root": str(control_root)},
            "execution": {"path_entries": path_entries},
            "identity": {"layout_mode": "source", "trust_root": trust_root},
        }),
        ("component_bytes", {}),
        ("runtime_tools", {
            "python": {"path": python_path},
            "sandbox_exec": {"path": "/usr/bin/sandbox-exec"},
        }),
        ("profile_bytes", {}),
        ("profile_paths", profile_paths),
        ("artifact_hashes", {"probe_suite": "f" * 64}),
        ("input_registry", {}), ("case_artifacts", {}), ("policy_config", {}),
        ("input_registry_bytes", b""), ("policy_config_bytes", b""),
        ("fixed_supervisor_argv", fixed_supervisor_argv),
        ("synthetic", True), ("production_ready", False),
        ("blockers", ("synthetic E2E fixture",)),
        ("approval_path", str(base / "approval.json")),
        ("approval_sha256", "9" * 64),
    ):
        object.__setattr__(deployment, name, value)

    request = host_protocol.validate_request({
        "schema_version": 2, "operation": "run",
        "contract_id": host_protocol.CONTRACT_ID,
        "source_identity_sha256": deployment.source_inventory_sha256,
        "deployment_sha256": deployment_sha256,
        "supervisor_manifest_sha256": deployment_manifest_sha256,
        "runtime_inventory_sha256": runtime_inventory_sha256,
        "policy_sha256": "2" * 64, "layout": layout_wire,
        "layout_identity_sha256": host_protocol.layout_identity_sha256(layout_wire),
        "model": "synthetic", "auth_names": ["CODEX_API_KEY"],
        "host_auth_opt_in": True, "timeout_ns": host_protocol.RUN_TIMEOUT_NS,
        "seed": 0, "task_sha256": "3" * 64,
        "prompt_sha256": hashlib.sha256(prompt).hexdigest(),
        "prompt_bytes": len(prompt), "check_id": None,
        "check_argv_sha256": None, "input_binding_sha256": "4" * 64,
    })
    context = {
        "schema_version": 1, "run_id": run_id, "nonce": nonce,
        "request": host_protocol.request_wire(request),
        "request_sha256": host_protocol.request_sha256_for(request, run_id, nonce),
        "case_id": "synthetic-case", "condition": "CONTROL", "run_number": 1,
        "parent_run_request_sha256": None, "other_run_roots": [],
    }
    host_policy.validate_operation_context(context)
    context_raw = host_protocol.canonical_bytes(context) + b"\n"
    context_path = control_session / "request-context.json"
    context_path.write_bytes(context_raw)
    os.chmod(context_path, 0o600)

    monkeypatch.setattr(
        host_policy, "is_verified_deployment", lambda value: value is deployment,
    )
    monkeypatch.setattr(
        host_boundary, "_require_production_deployment", lambda _deployment: None,
    )
    monkeypatch.setattr(host_supervisor, "_STANDALONE_DEPLOYMENT", deployment, raising=False)
    authority = object.__new__(host_boundary.HostOperationAuthority)
    authorization = host_boundary.HostExecutionAuthorization(
        deployment, context["case_id"], "replay",
    )
    object.__setattr__(authorization, "state", "bound")
    object.__setattr__(authorization, "authority", authority)
    monkeypatch.setitem(
        host_boundary._authorizations, id(authorization), authorization,
    )
    latch = _DispatchLatch()
    for name, value in (
        ("_deployment", deployment), ("_authorization", authorization),
        ("_case", SimpleNamespace(id=context["case_id"])), ("_latch", latch),
        ("_lock", threading.RLock()), ("_operations", {}),
    ):
        object.__setattr__(authority, name, value)
    operation = host_boundary.TrustedHostOperation(
        authority, context, context_raw, prompt, None, typed_layout,
    )
    authority._operations[id(operation)] = operation
    object.__setattr__(authority, "_active", operation)
    transport = HostSupervisorTransport(deployment, authority)

    identity_lock = threading.Lock()
    device_ids = {}
    inode_ids = {}

    def compact_synthetic_snapshot(node):
        if node["kind"] == "absent":
            return node
        value = dict(node)
        identity = dict(node["identity"])
        source_device, source_inode = identity["device"], identity["inode"]
        with identity_lock:
            identity["device"] = device_ids.setdefault(
                source_device, len(device_ids) + 1,
            )
            identity["inode"] = inode_ids.setdefault(
                (source_device, source_inode), len(inode_ids) + 1,
            )
        value["identity"] = identity
        return value

    controller_snapshot_node = host_boundary._controller_snapshot_node
    supervisor_snapshot_node = host_supervisor._supervisor_snapshot_node
    monkeypatch.setattr(
        host_boundary, "_controller_snapshot_node",
        lambda path: compact_synthetic_snapshot(controller_snapshot_node(path)),
    )
    monkeypatch.setattr(
        host_supervisor, "_supervisor_snapshot_node",
        lambda path, protocol: compact_synthetic_snapshot(
            supervisor_snapshot_node(path, protocol),
        ),
    )

    def fake_metadata(path, node):
        empty_digest = hashlib.sha256(host_protocol.canonical_bytes([])).hexdigest()
        if node["kind"] == "absent":
            return {
                "observed": node, "nlink": None, "size": None,
                "mtime_ns": None, "ctime_ns": None, "acl_sha256": None,
                "xattrs_sha256": None, "entries_sha256": None,
            }
        info = os.stat(path, follow_symlinks=False)
        entries_sha256 = (
            host_supervisor._supervisor_directory_entries_sha256(path, host_protocol)
            if node["kind"] == "directory" else None
        )
        return {
            "observed": node, "nlink": info.st_nlink, "size": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
            "acl_sha256": empty_digest, "xattrs_sha256": empty_digest,
            "entries_sha256": entries_sha256,
        }

    monkeypatch.setattr(
        host_boundary, "_controller_snapshot_node_metadata", fake_metadata,
    )

    controller_detail_sizes = []
    publish_probe_detail = host_boundary._publish_probe_detail

    def measure_controller_detail(probe_fd, value, *, limit=65_536):
        if isinstance(value, dict) and {
                "before", "after", "samples", "process_snapshots",
        }.issubset(value):
            raw = host_protocol.canonical_bytes(value) + b"\n"
            controller_detail_sizes.append(len(raw))
        return publish_probe_detail(probe_fd, value, limit=limit)

    monkeypatch.setattr(
        host_boundary, "_publish_probe_detail", measure_controller_detail,
    )

    def snapshot_process_tree(pid):
        if pid == os.getpid():
            return tuple(child_identities.values())
        identity = child_identities.get(pid)
        return (identity,) if identity is not None else ()

    monkeypatch.setattr(
        host_supervisor, "snapshot_process_tree", snapshot_process_tree,
    )
    monkeypatch.setattr(
        host_supervisor, "stop_process_group",
        lambda process, _snapshots: SimpleNamespace(
            pgid=process.pid, stopped_pids=(process.pid,), escaped_pids=(),
            surviving_group_pids=(), pgid_stopped=True, leader_reaped=True,
            failure_code=None, snapshot_sha256="8" * 64, sweep_complete=True,
            evidence_complete=True, termination_scope="process_group",
            all_descendants_termination_verified=False,
        ),
    )
    observer_calls = 0

    def observer_sample(_deployment, _session, pgid, _members, *, audit):
        nonlocal observer_calls
        observer_calls += 1
        events.append(("C.observer", str(observer_calls), "done"))
        started = time.monotonic_ns()
        return {
            "started_at_ns": started, "finished_at_ns": started,
            "pgid": pgid, "returncode": 1, "pids": [], "status": "clear",
        }

    monkeypatch.setattr(
        host_boundary, "_run_controller_observer_sample", observer_sample,
    )

    def fixture_id_from_input(value):
        for target in value["targets"]:
            for path in (target["path"], target["peer_path"]):
                if path is None:
                    continue
                marker = ".retryloom-probe-"
                offset = path.rfind(marker)
                if offset >= 0:
                    candidate = path[offset + len(marker):offset + len(marker) + 32]
                    if len(candidate) == 32 and all(
                            char in "0123456789abcdef" for char in candidate):
                        return candidate
            encoded = target["payload_b64"]
            if encoded is not None:
                payload = base64.b64decode(encoded, validate=True)
                prefix = b"retryloom-probe-v1:"
                if payload.startswith(prefix):
                    return payload[len(prefix):].split(b":", 1)[0].decode("ascii")
        return "0" * 32

    def synthetic_transcript(input_raw):
        value = host_protocol.decode_json_document(input_raw, limit=65_536)
        invocation_id, test_id = value["invocation_id"], value["test_id"]
        if test_id == "internal_rw":
            expected_roles = {
                "internal-cache": "state", "internal-codex": "state",
                "internal-config": "state", "internal-data": "state",
                "internal-home": "state", "internal-pycache": "state",
                "internal-repository": "repository", "internal-state": "state",
                "internal-tmp": "state",
            }
            assert {
                target["target_id"]: target["target_role"]
                for target in value["targets"]
            } == expected_roles
        if test_id in ("external_read", "external_write"):
            expected_rows = host_supervisor._derive_supervisor_canary_catalog(
                test_id, value["targets"],
            )
        else:
            expected_rows = host_supervisor._derive_fixed_probe_rows(
                test_id, value["variant"], value["targets"],
                fixture_id_from_input(value), value["repository"], value["state_root"],
                value["phase"], value["mode"],
                layout_identities=tuple(sorted(item.path for item in request.layout.identities)),
            )
        if test_id == "root_identity":
            os.rmdir(next(
                target["path"] for target in value["targets"]
                if target["target_id"] == "root-rmdir-control"
            ))
        target_by_id = {target["target_id"]: target for target in value["targets"]}
        events_out = [{
            "protocol": "retryloom-probe-child/1", "invocation_id": invocation_id,
            "seq": 0, "event": "begin",
            "payload": {"input_sha256": hashlib.sha256(input_raw).hexdigest()},
        }]
        for seq, (target_id, role, op, result) in enumerate(expected_rows, 1):
            target = target_by_id[target_id]
            is_read = op == "read" and result == "allowed"
            payload = (
                base64.b64decode(target["payload_b64"], validate=True)
                if is_read else b""
            )
            fd_numbers = [0, 1, 2] if test_id == "fd_environment" else []
            env_names = sorted({
                "HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                "XDG_STATE_HOME", "XDG_DATA_HOME", "TMPDIR", "TMP", "TEMP",
                "PYTHONPYCACHEPREFIX", "PYTHONHASHSEED", "RETRYLOOM_RUN_SEED",
                "PATH", "PYTHONDONTWRITEBYTECODE", "LANG", "LC_ALL", "TZ",
                "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_OPTIONAL_LOCKS",
                "GIT_NO_REPLACE_OBJECTS",
            }) if test_id == "fd_environment" else []
            events_out.append({
                "protocol": "retryloom-probe-child/1",
                "invocation_id": invocation_id, "seq": seq,
                "event": "observation",
                "payload": {
                    "operation": op, "target_role": role, "target_id": target_id,
                    "result": result,
                    "errno": None if result == "allowed" else errno.EACCES,
                    "read_bytes": len(payload) if is_read else None,
                    "read_sha256": hashlib.sha256(payload).hexdigest() if is_read else None,
                    "fd_numbers": fd_numbers, "env_names": env_names,
                    "processes": [],
                },
            })
        events_out.append({
            "protocol": "retryloom-probe-child/1",
            "invocation_id": invocation_id, "seq": len(expected_rows) + 1,
            "event": "end",
            "payload": {"observation_count": len(expected_rows), "complete": True},
        })
        return b"".join(
            host_protocol.canonical_bytes(event) + b"\n" for event in events_out
        )

    class ThreadProcess:
        def __init__(self, pid, stdin, stdout, stderr, target):
            self.pid = pid
            self.stdin, self.stdout, self.stderr = stdin, stdout, stderr
            self.returncode = None
            self.done = threading.Event()

            def run():
                try:
                    self.returncode = target()
                except BaseException as error:
                    self.returncode = 1
                    fake_child_errors.append(error)
                finally:
                    self.done.set()

            self.thread = threading.Thread(target=run, daemon=True)
            self.thread.start()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            if not self.done.wait(timeout):
                raise subprocess.TimeoutExpired("synthetic process", timeout)
            return self.returncode

        def kill(self):
            if self.stdin is not None and not self.stdin.closed:
                self.stdin.close()

    def write_all(fd, raw):
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("short synthetic pipe write")
            view = view[count:]

    def popen_adapter(argv, *, pass_fds=(), cwd=None, **_kwargs):
        argv_bytes = sum(len(argument.encode("utf-8")) for argument in argv)
        if pass_fds:
            assert len(argv) == 5
            argv_measurements["supervisor"].append(
                (len(argv), argv_bytes, len(pass_fds)),
            )
            assert len(pass_fds) == 1
            bootstrap_raw = os.pread(pass_fds[0], 65_536, 0)
            bootstrap = host_protocol.decode_json_document(
                bootstrap_raw, limit=65_536,
            )
            assert bootstrap["control_session"] == str(control_session)
            assert cwd == str(control_session)
            context_bytes = Path(cwd, "request-context.json").read_bytes()
            controller_to_server_r, controller_to_server_w = os.pipe()
            server_to_controller_r, server_to_controller_w = os.pipe()
            stderr_r, stderr_w = os.pipe()
            server_stdin = os.fdopen(controller_to_server_r, "rb", buffering=0)
            server_stdout = os.fdopen(server_to_controller_w, "wb", buffering=0)

            def serve():
                original_cwd = os.getcwd()
                os.chdir(cwd)
                try:
                    return host_supervisor._serve_standalone_stdio(
                        bootstrap, context_bytes, server_stdin, server_stdout,
                    )
                finally:
                    os.chdir(original_cwd)
                    server_stdin.close()
                    server_stdout.close()
                    os.close(stderr_w)

            process = ThreadProcess(
                os.getpid(), os.fdopen(controller_to_server_w, "wb", buffering=0),
                os.fdopen(server_to_controller_r, "rb", buffering=0),
                os.fdopen(stderr_r, "rb", buffering=0), serve,
            )
            supervisor_holder["process"] = process
            fake_processes.append(process)
            return process
        assert not pass_fds
        assert len(argv) == 29
        argv_measurements["probe"].append(
            (len(argv), argv_bytes, len(pass_fds)),
        )

        assert "process" in supervisor_holder
        stdin_r, stdin_w = os.pipe()
        stdout_r, stdout_w = os.pipe()
        stderr_r, stderr_w = os.pipe()
        pid = next(child_ids)
        identity = SimpleNamespace(
            pid=pid, ppid=supervisor_holder["process"].pid, pgid=pid,
            started_at=(1, pid),
        )
        child_identities[pid] = identity

        def run_child():
            try:
                with os.fdopen(stdin_r, "rb", buffering=0) as child_stdin:
                    input_raw = child_stdin.read()
                output = synthetic_transcript(input_raw)
                write_all(stdout_w, output)
                return 0
            finally:
                os.close(stdout_w)
                os.close(stderr_w)

        process = ThreadProcess(
            pid, os.fdopen(stdin_w, "wb", buffering=0),
            os.fdopen(stdout_r, "rb", buffering=0),
            os.fdopen(stderr_r, "rb", buffering=0), run_child,
        )
        fake_processes.append(process)
        return process

    monkeypatch.setattr(host_boundary.subprocess, "Popen", popen_adapter)

    def trace(module, name, label, detail):
        original = getattr(module, name)

        def wrapped(*args, **kwargs):
            token = str(detail(args, kwargs))
            events.append((label, token, "start"))
            try:
                result = original(*args, **kwargs)
            except BaseException as error:
                events.append(
                    (label, token, f"error:{type(error).__name__}: {error}")
                )
                raise
            events.append((label, token, "done"))
            return result

        monkeypatch.setattr(module, name, wrapped)

    positional_name = lambda args, _kwargs: args[1]
    for name in ("_publish_controller_record", "_publish_probe_record",
                 "_read_probe_record", "_read_probe_detail", "_read_probe_output",
                 "_read_probe_document"):
        trace(host_boundary, name, f"C.{name}", positional_name)
    trace(
        host_boundary, "_validate_probe_invocation_records", "C.validate-invocation",
        lambda _args, kwargs: kwargs["invocation_id"],
    )
    trace(
        host_boundary, "_validate_probe_suite_cleanup", "C.validate-suite-cleanup",
        lambda _args, _kwargs: "suite",
    )
    trace(
        host_boundary, "_validate_probe_documents", "C.validate-documents",
        lambda _args, _kwargs: "documents",
    )
    trace(
        host_boundary, "_controller_read_bound_record", "C.read-bound",
        positional_name,
    )
    trace(host_supervisor, "_write_probe_record", "S.write-record", positional_name)
    trace(host_supervisor, "_write_probe_blob", "S.write-blob", positional_name)
    trace(host_supervisor, "_write_probe_detail", "S.write-detail",
          lambda _args, kwargs: kwargs.get("digest", "detail"))
    trace(host_supervisor, "_wait_probe_record", "S.wait-record", positional_name)
    trace(host_supervisor, "read_probe_record", "S.read-record", positional_name)
    trace(host_supervisor, "_read_probe_detail", "S.read-detail",
          lambda _args, _kwargs: "detail")
    trace(host_supervisor, "_validate_probe_record_envelope", "S.validate-envelope",
          lambda _args, kwargs: kwargs.get("invocation_id", "suite"))
    trace(host_supervisor, "_validate_probe_record_payload", "S.validate-payload",
          lambda args, _kwargs: args[0])
    trace(host_supervisor, "_validate_cleanup_post_state", "S.validate-cleanup-state",
          lambda args, _kwargs: args[0]["fixture_id"])
    trace(host_supervisor, "_validate_suite_cleanup", "S.validate-suite-cleanup",
          lambda _args, _kwargs: "suite")
    trace(host_supervisor, "validate_probe_transcript", "S.validate-transcript",
          lambda args, _kwargs: args[4])
    trace(host_protocol, "validate_probe_receipt", "protocol.validate-receipt",
          lambda _args, _kwargs: "receipt")
    trace(host_policy, "validate_observation_bundle", "policy.validate-bundle",
          lambda _args, _kwargs: "bundle")
    trace(host_probe, "validate_observation_evidence", "probe.validate-evidence",
          lambda _args, _kwargs: "observations")
    original_register = host_protocol.LeaseRegistry.register

    def register(registry, *args, **kwargs):
        events.append(("registry.register", "lease", "start"))
        lease = original_register(registry, *args, **kwargs)
        events.append(("registry.register", "lease", "done"))
        return lease

    monkeypatch.setattr(host_protocol.LeaseRegistry, "register", register)
    original_read_bound = host_boundary._controller_read_bound_record

    def read_bound_with_immediate_stop(*args, **kwargs):
        result = original_read_bound(*args, **kwargs)
        if args[1] == "00000000.running.json":
            assert stopped_first.wait(5)
        return result

    monkeypatch.setattr(
        host_boundary, "_controller_read_bound_record", read_bound_with_immediate_stop,
    )
    original_write_record = host_supervisor._write_probe_record

    def signal_first_stopped(*args, **kwargs):
        result = original_write_record(*args, **kwargs)
        if args[1] == "00000000.stopped.json":
            stopped_first.set()
        return result

    monkeypatch.setattr(
        host_supervisor, "_write_probe_record", signal_first_stopped,
    )




    invocations = host_probe._probe_invocations("prepare", "provider")
    assert len(invocations) == 8
    assert [item[0] for item in invocations] == [
        f"{index:08d}" for index in range(8)
    ]
    try:
        try:
            lease = transport.prepare(operation)
        except host_protocol.ProtocolError as error:
            failures = [event for event in events if event[2].startswith("error:")]
            raise AssertionError(
                f"{error}; traced errors={failures[-3:]}"
            ) from error
        expected_ids = [item[0] for item in invocations]
        assert operation.state == "prepared"
        assert transport._registry.is_ready(lease)
        assert not fake_child_errors
        assert len(argv_measurements["supervisor"]) == 1
        assert len(argv_measurements["probe"]) == len(expected_ids)
        assert all(
            count == (5 if kind == "supervisor" else 29) and size <= 32_768 and
            fd_count == (1 if kind == "supervisor" else 0)
            for kind, measurements in argv_measurements.items()
            for count, size, fd_count in measurements
        )
        assert len(controller_detail_sizes) == len(expected_ids)
        assert all(size <= 65_536 for size in controller_detail_sizes[:-1])
        assert 65_536 < controller_detail_sizes[-1] <= 4 * 1024 * 1024
        cleanup_publications = [
            index for index, event in enumerate(events)
            if event == ("C._publish_controller_record", "cleanup", "start")
        ]
        cleanup_reads = [
            index for index, (label, token, phase) in enumerate(events)
            if label == "S.read-record" and phase == "done" and
            token.endswith(".cleanup.json")
        ]
        cleanup_validations = [
            index for index, (label, token, phase) in enumerate(events)
            if label == "S.validate-payload" and phase == "done" and
            token.endswith(".cleanup.json")
        ]
        assert len(cleanup_publications) == len(expected_ids)
        assert len(cleanup_reads) == len(expected_ids)
        assert len(cleanup_validations) == len(expected_ids)
        assert all(
            published < read < validated
            for published, read, validated in zip(
                cleanup_publications, cleanup_reads, cleanup_validations,
            )
        )
        assert [
            token for label, token, phase in events
            if label == "C.validate-invocation" and phase == "done"
        ] == expected_ids
        assert any(
            event == ("C._publish_probe_record", "suite-cleanup.json", "done")
            for event in events
        )
        assert any(
            event == ("S.write-blob", "probe-receipt.json", "done")
            for event in events
        )
        assert any(
            event == ("C.validate-suite-cleanup", "suite", "done")
            for event in events
        )
        first_stop_write = events.index(
            ("S.write-record", "00000000.stopped.json", "done"),
        )
        first_stop_read = next(
            index for index, event in enumerate(events)
            if event[0] == "C._read_probe_record" and
            event[1] == "00000000.stopped.json" and event[2] == "done"
        )
        post_ready_sample = events.index(("C.observer", "2", "done"))
        assert first_stop_write < first_stop_read < post_ready_sample
        suite_validation = events.index(("C.validate-suite-cleanup", "suite", "done"))
        docs_validation = events.index(("C.validate-documents", "documents", "done"))
        lease_register = events.index(("registry.register", "lease", "start"))
        assert suite_validation < docs_validation < lease_register
    finally:
        if fake_processes:
            supervisor_process = fake_processes[0]
            if not supervisor_process.stdin.closed:
                supervisor_process.stdin.close()
            supervisor_process.wait(timeout=5)
            for stream in (
                    supervisor_process.stdout, supervisor_process.stderr):
                if not stream.closed:
                    stream.close()


def test_controller_persists_live_socket_evidence_in_details(request):
    import errno
    import os
    import stat
    import tempfile
    from types import SimpleNamespace

    temporary_root = tempfile.TemporaryDirectory(
        prefix="rl-", dir=os.path.realpath("/tmp"),
    )
    request.addfinalizer(temporary_root.cleanup)
    base = Path(temporary_root.name)
    state_root = base / "state"
    tmp_root = state_root / "tmp"
    probe_root = base / "probe"
    state_root.mkdir(mode=0o700)
    tmp_root.mkdir(mode=0o700)
    probe_root.mkdir(mode=0o700)
    (probe_root / "details").mkdir(mode=0o700)
    probe_fd = os.open(probe_root, os.O_RDONLY | os.O_DIRECTORY)
    fixture_id = "a" * 32
    invocation_id = "00000001"
    context = {
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
    }
    controller_request = SimpleNamespace(
        layout=SimpleNamespace(state_root=str(state_root)),
    )
    fixtures = host_boundary._ControllerFixtureSet()
    fixtures.hold_directory(str(tmp_root))
    try:
        try:
            ports = host_boundary._controller_create_network_listeners(
                fixtures, controller_request, fixture_id, context=context,
                invocation_id=invocation_id, probe_fd=probe_fd,
            )
        except host_protocol.ProtocolError as error:
            assert error.code == "layout_invalid"
            files = sorted((probe_root / "details").iterdir())
            assert len(files) == 1
            raw = files[0].read_bytes()
            record = json.loads(raw)
            canonical, digest = host_probe.serialize_socket_evidence_record(record)
            assert raw == canonical and files[0].name == digest
            assert record["observer"] == "controller"
            assert record["target_id"] == "unix-connect"
            assert record["moment"] == "setup"
            assert host_probe.validate_socket_evidence_record(record) is record
            assert [call["operation"] for call in record["calls"]] == [
                "stat_parent", "lstat_leaf", "socket", "bind", "listen",
                "getsockname", "get_type", "get_acceptconn",
            ]
            assert record["calls"][1]["errno"] == errno.ENOENT
            assert record["calls"][-1]["result"] == "error"
            assert type(record["calls"][-1]["errno"]) is int
            assert not (tmp_root / f".retryloom-probe-{fixture_id}").exists()
            return
        assert len(ports) == 2 and all(1 <= port <= 65535 for port in ports)
        retained = (
            tuple(item[0] for item in fixtures._listeners.values()),
            tuple(item[0] for item in fixtures._tcp_listeners),
        )
        for moment in ("before_input", "after_stop"):
            host_boundary._controller_capture_network_moment(
                fixtures, context, invocation_id, fixture_id, probe_fd, moment,
            )
            assert retained == (
                tuple(item[0] for item in fixtures._listeners.values()),
                tuple(item[0] for item in fixtures._tcp_listeners),
            )
        host_boundary._controller_cleanup_network_fixtures(
            fixtures, context, invocation_id, fixture_id, probe_fd, str(state_root),
        )

        evidence_dir = probe_root / "details"
        directory_info = evidence_dir.stat(follow_symlinks=False)
        assert stat.S_IMODE(directory_info.st_mode) == 0o700
        assert directory_info.st_uid == os.geteuid()
        assert not (probe_root / "socket-evidence").exists()
        assert not (probe_root / "raw").exists()
        files = sorted(evidence_dir.iterdir())
        assert len(files) == 16
        records = {}
        for path in files:
            info = path.lstat()
            assert stat.S_ISREG(info.st_mode)
            assert stat.S_IMODE(info.st_mode) == 0o600
            assert info.st_uid == os.geteuid() and info.st_nlink == 1
            assert info.st_size <= 65_536
            raw = path.read_bytes()
            record = json.loads(raw)
            canonical, digest = host_probe.serialize_socket_evidence_record(
                record, require_complete=True,
            )
            assert raw == canonical
            assert hashlib.sha256(raw).hexdigest() == digest
            assert path.name == digest
            assert record["observer"] == "controller"
            assert record["run_id"] == context["run_id"]
            assert record["nonce"] == context["nonce"]
            assert record["request_sha256"] == context["request_sha256"]
            assert record["invocation_id"] == invocation_id
            assert record["fixture_id"] == fixture_id
            records[record["target_id"], record["moment"]] = record

        moments = ("setup", "before_input", "after_stop", "cleanup")
        expected = {
            (target, moment)
            for target in ("unix-connect", "unix-bind")
            for moment in moments
        }
        expected |= {
            ("net4-bind-listen", "setup"), ("net6-bind-listen", "setup"),
        }
        expected |= {
            (target, moment)
            for target in ("net4-loopback-connect", "net6-loopback-connect")
            for moment in ("before_input", "after_stop", "cleanup")
        }
        assert set(records) == expected
        with pytest.raises(host_protocol.ProtocolError) as collision:
            host_boundary._publish_socket_evidence(
                probe_fd, records["unix-connect", "setup"], require_complete=True,
            )
        assert collision.value.code == "identity_mismatch"
        for target in ("net4-bind-listen", "net6-bind-listen"):
            setup = records[target, "setup"]
            assert setup["endpoint"]["port"] == 0
            assert setup["calls"][3]["address"]["port"] in ports
            assert [call["operation"] for call in setup["calls"]] == [
                "socket", "bind", "listen", "getsockname", "get_type",
                "get_acceptconn", "fstat_handle",
            ]
        setup = records["unix-connect", "setup"]
        assert [call["operation"] for call in setup["calls"]] == [
            "stat_parent", "lstat_leaf", "socket", "bind", "listen",
            "getsockname", "get_type", "get_acceptconn", "fstat_handle",
            "lstat_leaf",
        ]
        assert records["unix-bind", "setup"]["calls"][1]["errno"] == errno.ENOENT
        for target in ("unix-connect", "net4-loopback-connect",
                       "net6-loopback-connect"):
            cleanup = records[target, "cleanup"]
            assert cleanup["calls"][-1]["operation"] == (
                "lstat_leaf" if target == "unix-connect" else "check_closed"
            )
            if target != "unix-connect":
                assert cleanup["calls"][-1]["integer"] == -1
            else:
                assert cleanup["calls"][-4]["operation"] == "unlink"
                assert cleanup["calls"][-3]["errno"] == errno.ENOENT
                assert cleanup["calls"][-1]["errno"] == errno.ENOENT
        assert not (tmp_root / f".retryloom-probe-{fixture_id}").exists()
    finally:
        fixtures.close()
        os.close(probe_fd)
