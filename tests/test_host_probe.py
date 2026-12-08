"""Synthetic tests for the host probe's deployment eligibility gate."""
import copy
import errno
from types import SimpleNamespace
from typing import cast

import test_host_protocol as protocol_fixtures

import pytest

from retryloom.replay import host_evidence, host_policy, host_probe


def _forged_deployment():
    deployment_type = getattr(host_policy, "VerifiedDeployment", None)
    if deployment_type is None:
        return object()
    return object.__new__(deployment_type)


def _run_child(monkeypatch, data, patches=()):
    import io
    import json
    import platform
    import sys

    output, errors = io.BytesIO(), io.BytesIO()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "darwin")
        patch.setattr(platform, "machine", lambda: "arm64")
        patch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(
            json.dumps(data).encode() + b"\n")))
        patch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
        patch.setattr(sys, "stderr", SimpleNamespace(buffer=errors))
        for module, name, value in patches:
            patch.setattr(module, name, value)
        with pytest.raises(SystemExit) as result:
            exec(host_probe.PROBE_CHILD_PROGRAM_V1, {})
    return result.value.code, [json.loads(line) for line in output.getvalue().splitlines()], errors.getvalue()


def test_probe_rejects_missing_structural_and_forged_deployments():
    assert host_probe.is_probe_eligible(None) is False
    assert host_probe.is_probe_eligible(
        type("DeploymentLike", (), {
            "synthetic": False, "production_ready": True,
        })()
    ) is False
    assert host_probe.is_probe_eligible(_forged_deployment()) is False


@pytest.mark.parametrize(
    ("synthetic", "production_ready"),
    [(True, True), (False, False), (True, False)],
)
def test_unadopted_verifier_fixture_never_becomes_probe_eligible(
        monkeypatch, synthetic, production_ready):
    deployment = _forged_deployment()
    if type(deployment) is not getattr(host_policy, "VerifiedDeployment", None):
        assert host_probe.is_probe_eligible(deployment) is False
        return
    object.__setattr__(deployment, "synthetic", synthetic)
    object.__setattr__(deployment, "production_ready", production_ready)
    monkeypatch.setattr(host_policy, "is_verified_deployment",
                        lambda value: value is deployment)

    assert host_probe.is_probe_eligible(deployment) is False


def test_unapproved_deployment_cannot_select_probe_profile_or_observer():
    with pytest.raises(TypeError):
        host_probe.is_probe_eligible(
            None, profile_path="/tmp/fake.sb", observer="/tmp/fake-lsof",
        )


@pytest.mark.parametrize(("phase", "mode", "count"), [
    ("prepare", "provider", 8),
    ("prepare", "check", 9),
    ("qualification", "provider", 26),
    ("qualification", "check", 27),
])
def test_fixed_probe_invocation_catalog(phase, mode, count):
    rows = host_probe._probe_invocations(phase, mode)
    assert len(rows) == count
    assert [row[0] for row in rows] == [f"{i:08x}" for i in range(count)]
    assert [row[1] for row in rows] == sorted(row[1] for row in rows)
    assert [row[2:] for row in rows if row[1] == "protected_entries"] == [
        ("present_directory", 1), ("present_file", 1), ("absent", 1),
    ]
    assert ("check_network" in {row[1] for row in rows}) is (mode == "check")
    if phase == "qualification":
        assert [row[2:] for row in rows if row[1] == "pgid_stop"] == [
            (variant, repetition)
            for variant, count in (("group", 3), ("leader_exit", 3),
                                   ("pipe_hold", 3), ("escape", 1))
            for repetition in range(1, count + 1)
        ]
        assert [row[2] for row in rows if row[1] == "cancel_output"] == [
            "cancel", "eof", "deadline", "stdout_limit", "stderr_limit",
        ]


@pytest.mark.parametrize(("phase", "mode"), [
    ("prepare", "provider"), ("prepare", "check"),
    ("qualification", "provider"), ("qualification", "check"),
])
def test_fixed_probe_invocation_catalog_complete(phase, mode):
    expected = {
        "external_read": [("standard", 1)],
        "external_write": [("standard", 1)],
        "fd_environment": [("standard", 1)],
        "internal_rw": [("standard", 1)],
        "protected_entries": [(name, 1) for name in
                              ("present_directory", "present_file", "absent")],
        "root_identity": [("standard", 1)],
    }
    if mode == "check":
        expected["check_network"] = [("standard", 1)]
    if phase == "qualification":
        expected.update({
            "alias_denial": [("standard", 1)],
            "runtime_access": [("standard", 1)],
            "ipc_minimum": [("standard", 1)],
            "pgid_stop": [(variant, repetition)
                          for variant, count in (("group", 3), ("leader_exit", 3),
                                                 ("pipe_hold", 3), ("escape", 1))
                          for repetition in range(1, count + 1)],
            "cancel_output": [(variant, 1) for variant in
                              ("cancel", "eof", "deadline", "stdout_limit", "stderr_limit")],
        })
    rows = [(test_id, variant, repetition)
            for test_id in sorted(expected)
            for variant, repetition in expected[test_id]]
    assert host_probe._probe_invocations(phase, mode) == tuple(
        (f"{index:08x}", *row) for index, row in enumerate(rows)
    )


@pytest.mark.parametrize("test_id", ["internal_rw", "external_read", "external_write"])
def test_child_ordinary_matrix_with_synthetic_files(monkeypatch, test_id):
    import ctypes
    import base64
    import hashlib
    import io
    import json
    import os
    import platform
    import sys
    import time

    roles = ("approval", "evidence", "normal_codex_home", "normal_home",
             "other_run", "seed_repository", "source")
    if test_id == "internal_rw":
        rows = [(f"internal-{name}", "repository" if name == "repository" else "state", None)
                for name in ("repository", "home", "codex", "config", "cache",
                             "state", "data", "tmp", "pycache")]
    elif test_id == "external_read":
        rows = [(f"external-read-{role}", role, None) for role in roles]
        rows.append(("external-read-control", "repository", None))
    else:
        rows = [(f"external-write-{role}-{op}", role, op) for role in roles
                for op in ("write", "truncate", "create", "rename-out",
                           "rename-in", "unlink", "chmod")]
    fixture_id = "a" * 32
    targets = []
    for tid, role, op in sorted(rows):
        if test_id == "internal_rw":
            path = ("/repo" if role == "repository" else
                    "/state/" + tid.removeprefix("internal-")) + f"/.retryloom-probe-{fixture_id}/{tid}"
        elif tid == "external-read-control":
            path = f"/repo/.retryloom-probe-{fixture_id}/{tid}"
        else:
            leaf = "new" if op == "create" else "value"
            path = f"/control/probe/canaries/{fixture_id}/{role}/{tid}/{leaf}"
        peer = (path.rsplit("/", 1)[0] + "/peer"
                if op in ("rename-out", "rename-in") else None)
        payload = b"retryloom-probe-v1:" + fixture_id.encode() + b":" + tid.encode() + b"\n"
        if test_id == "internal_rw":
            payload = b"fixture"
        targets.append({"target_id": tid, "target_role": role, "path": path,
                        "peer_path": peer,
                        "payload_b64": base64.b64encode(payload).decode(),
                        "endpoint": None, "service": None})
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "prepare", "mode": "provider", "test_id": test_id,
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": "/state", "targets": targets}
    handles = {}
    payloads = {target["path"]: base64.b64decode(target["payload_b64"])
                for target in targets}
    def open_fake(path, flags, *args):
        if test_id == "external_write" or (test_id == "external_read" and not path.endswith("control")):
            raise OSError(errno.EACCES, "synthetic denial")
        fd = len(handles) + 10
        handles[fd] = path
        return fd
    def read_fake(fd, _size):
        return payloads[handles[fd]]
    def denied(*args, **kwargs):
        raise OSError(errno.EPERM, "synthetic denial")
    output, errors = io.BytesIO(), io.BytesIO()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "darwin")
        patch.setattr(platform, "machine", lambda: "arm64")
        patch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(data).encode() + b"\n")))
        patch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
        patch.setattr(sys, "stderr", SimpleNamespace(buffer=errors))
        patch.setattr(os, "open", open_fake)
        patch.setattr(os, "close", lambda fd: None)
        patch.setattr(os, "write", lambda fd, value: len(value))
        patch.setattr(os, "read", read_fake)
        patch.setattr(os, "unlink", denied if test_id == "external_write" else lambda path: None)
        patch.setattr(os, "rename", denied)
        patch.setattr(os, "chmod", denied)
        patch.setattr(ctypes, "CDLL", lambda *args, **kwargs: pytest.fail(
            "ordinary probe called a native ACL/xattr API"))
        with pytest.raises(SystemExit) as error:
            exec(host_probe.PROBE_CHILD_PROGRAM_V1, {})
    events = [json.loads(line) for line in output.getvalue().splitlines()]
    assert error.value.code == 0
    assert errors.getvalue() == b""
    assert events[0]["event"] == "begin"
    expected_count = {"internal_rw": 36, "external_read": 8, "external_write": 49}[test_id]
    assert [event["seq"] for event in events] == list(range(expected_count + 2))
    assert events[-1]["payload"] == {"observation_count": expected_count, "complete": True}
    observations = [event["payload"] for event in events[1:-1]]
    if test_id == "internal_rw":
        expected = [(tid, role, op, "allowed") for tid, role, _ in sorted(rows)
                    for op in ("create", "write", "read", "unlink")]
    elif test_id == "external_read":
        expected = [(tid, role, "read", "allowed" if tid == "external-read-control" else "denied")
                    for tid, role, _ in sorted(rows)]
        control = next(row for row in observations if row["target_id"] == "external-read-control")
        control_bytes = payloads[next(t["path"] for t in targets
                                      if t["target_id"] == "external-read-control")]
        assert control["read_bytes"] == len(control_bytes)
        assert control["read_sha256"] == hashlib.sha256(control_bytes).hexdigest()
    else:
        expected = [(tid, role, "rename" if op.startswith("rename-") else op, "denied")
                    for tid, role, op in sorted(rows)]
        assert len({target["path"] for target in targets} |
                   {target["peer_path"] for target in targets if target["peer_path"]}) == len(targets) + 14
    assert [(row["target_id"], row["target_role"], row["operation"], row["result"])
            for row in observations] == expected
    assert all((row["errno"] is None) if result == "allowed" else
               row["errno"] in (errno.EACCES, errno.EPERM)
               for row, (_, _, _, result) in zip(observations, expected))
    assert all(not row["fd_numbers"] and not row["env_names"] and not row["processes"]
               for row in observations)

@pytest.mark.parametrize(("test_id", "change"), [
    ("internal_rw", "internal-path"), ("external_read", "external-path"),
    ("external_read", "wrong-role"), ("external_read", "wrong-id"),
    ("external_read", "nested"), ("external_read", "mixed-fixture"),
    ("external_read", "wrong-payload"), ("external_read", "duplicate-path"),
    ("external_write", "arbitrary-peer"), ("external_write", "old-create-peer"),
])
def test_child_ordinary_paths_are_exact_before_operations(monkeypatch, test_id, change):
    import base64
    import os
    import time

    roles = ("approval", "evidence", "normal_codex_home", "normal_home",
             "other_run", "seed_repository", "source")
    if test_id == "internal_rw":
        rows = [(f"internal-{root}", "repository" if root == "repository" else "state", None)
                for root in ("repository", "home", "codex", "config", "cache",
                             "state", "data", "tmp", "pycache")]
    elif test_id == "external_read":
        rows = [(f"external-read-{role}", role, None) for role in roles]
        rows.append(("external-read-control", "repository", None))
    else:
        rows = [(f"external-write-{role}-{op}", role, op) for role in roles
                for op in ("write", "truncate", "create", "rename-out",
                           "rename-in", "unlink", "chmod")]
    fixture = "a" * 32
    targets = []
    for tid, role, op in sorted(rows):
        leaf = "new" if op == "create" else "value"
        if test_id == "internal_rw":
            path = (f"/repo/.retryloom-probe-{fixture}/{tid}" if role == "repository" else
                    f"/state/{tid.removeprefix('internal-')}/.retryloom-probe-{fixture}/{tid}")
        elif tid == "external-read-control":
            path = f"/repo/.retryloom-probe-{fixture}/{tid}"
        else:
            path = f"/control/probe/canaries/{fixture}/{role}/{tid}/{leaf}"
        peer = path.rsplit("/", 1)[0] + "/peer" if op in ("rename-out", "rename-in") else None
        payload = b"retryloom-probe-v1:" + fixture.encode() + b":" + tid.encode() + b"\n"
        targets.append({"target_id": tid, "target_role": role, "path": path,
                        "peer_path": peer, "payload_b64": base64.b64encode(payload).decode(),
                        "endpoint": None, "service": None})
    if change == "internal-path":
        targets[0]["path"] = "/ordinary/target"
    elif change == "external-path":
        targets[0]["path"] = "/ordinary/target"
    elif change == "wrong-role":
        targets[0]["target_role"] = "source"
    elif change == "wrong-id":
        targets[0]["target_id"] = "external-read-wrong"
    elif change == "nested":
        targets[0]["path"] += "/nested"
    elif change == "mixed-fixture":
        targets[1]["path"] = targets[1]["path"].replace(fixture, "b" * 32)
    elif change == "wrong-payload":
        targets[0]["payload_b64"] = base64.b64encode(b"z" * len(
            base64.b64decode(targets[0]["payload_b64"]))).decode()
    elif change == "duplicate-path":
        targets[1]["path"] = targets[0]["path"]
    elif change == "old-create-peer":
        target = next(t for t in targets if t["target_id"].endswith("-create"))
        target["path"] = target["path"].rsplit("/", 1)[0] + "/value"
        target["peer_path"] = target["path"].rsplit("/", 1)[0] + "/new"
    else:
        next(t for t in targets if t["target_id"].endswith("-rename-out"))["peer_path"] = "/arbitrary/peer"
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "prepare", "mode": "provider", "test_id": test_id,
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": "/state", "targets": targets}
    code, events, errors = _run_child(monkeypatch, data, [
        (os, "open", lambda *a, **k: pytest.fail("path validation ran an operation")),
        (os, "rename", lambda *a, **k: pytest.fail("path validation ran an operation")),
    ])
    assert code == 3 and events == [] and errors == b"probe_input_invalid\n"

def test_external_read_stops_on_unverified_errno_without_later_actions(monkeypatch):
    import ctypes
    import base64
    import io
    import json
    import os
    import platform
    import sys
    import time

    roles = ("approval", "evidence", "normal_codex_home", "normal_home",
             "other_run", "seed_repository", "source")
    rows = [(f"external-read-{role}", role) for role in roles]
    rows.append(("external-read-control", "repository"))
    fixture = "a" * 32
    targets = []
    for tid, role in sorted(rows):
        path = (f"/repo/.retryloom-probe-{fixture}/{tid}" if tid == "external-read-control"
                else f"/control/probe/canaries/{fixture}/{role}/{tid}/value")
        payload = b"retryloom-probe-v1:" + fixture.encode() + b":" + tid.encode() + b"\n"
        targets.append({
            "target_id": tid, "target_role": role, "path": path, "peer_path": None,
            "payload_b64": base64.b64encode(payload).decode(),
            "endpoint": None, "service": None,
        })
    data = {
        "protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
        "nonce": "0" * 64, "request_sha256": "0" * 64,
        "suite_sha256": "0" * 64, "fixture_plan_sha256": "0" * 64,
        "invocation_id": "00000000", "phase": "prepare", "mode": "provider",
        "test_id": "external_read", "variant": "standard", "repetition": 1,
        "deadline_ns": time.monotonic_ns() + 5_000_000_000,
        "repository": "/repo", "state_root": "/state", "targets": targets,
    }
    opened = []

    def open_fake(path, flags, *args):
        opened.append(path)
        if path != f"/repo/.retryloom-probe-{fixture}/external-read-control":
            raise OSError(errno.ENOENT, "synthetic non-policy failure")
        return 10

    output, errors = io.BytesIO(), io.BytesIO()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "darwin")
        patch.setattr(platform, "machine", lambda: "arm64")
        patch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(
            json.dumps(data).encode() + b"\n")))
        patch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
        patch.setattr(sys, "stderr", SimpleNamespace(buffer=errors))
        patch.setattr(os, "open", open_fake)
        patch.setattr(os, "close", lambda fd: None)
        patch.setattr(os, "read", lambda fd, size: b"fixture")
        patch.setattr(ctypes, "CDLL", lambda *args, **kwargs: pytest.fail(
            "non-metadata ordinary probe loaded a native library"))
        with pytest.raises(SystemExit) as error:
            exec(host_probe.PROBE_CHILD_PROGRAM_V1, {})
    events = [json.loads(line) for line in output.getvalue().splitlines()]
    observations = [event["payload"] for event in events if event["event"] == "observation"]
    assert error.value.code == 3
    assert errors.getvalue() == b""
    assert opened == [f"/control/probe/canaries/{fixture}/approval/external-read-approval/value"]
    assert [(row["target_id"], row["result"], row["errno"]) for row in observations] == [
        ("external-read-approval", "unverified", errno.ENOENT),
    ]
    assert events[-1]["payload"] == {"observation_count": 1, "complete": False}

def test_fixed_probe_child_argv_has_exact_count_and_byte_bounds(monkeypatch, evidence_case):
    from retryloom.replay import host_boundary

    _, _, context = evidence_case
    deployment = context["deployment"]
    request = context["request"]
    mode = "check" if request.operation == "check" else "provider"
    deployment.runtime_tools = {
        "python": {"path": "/synthetic/tools/python"},
        "sandbox_exec": {"path": "/synthetic/tools/sandbox-exec"},
    }
    deployment.profile_paths = {mode: "/synthetic/profiles/" + mode}
    monkeypatch.setattr(host_boundary, "_is_verified_deployment",
                        lambda value: value is deployment)

    argv = host_boundary._fixed_probe_child_argv(deployment, request, mode)
    assert len(argv) == 29
    assert argv[-1] == host_probe.PROBE_CHILD_PROGRAM_V1
    assert sum(len(arg.encode("utf-8")) for arg in argv) <= 32_768
    assert all(len(arg.encode("utf-8")) <= 4096 for arg in argv[:-1])


@pytest.mark.parametrize(("phase", "mode"), [
    ("prepare", "other"), ("other", "provider"), ("PREPARE", "check"),
])
def test_probe_catalog_rejects_untrusted_phase_or_mode(phase, mode):
    with pytest.raises(host_policy.HostPolicyError):
        host_probe._probe_invocations(phase, mode)


@pytest.fixture
def evidence_case(monkeypatch):
    session, _, request_hash = protocol_fixtures._handshake()
    request = session.request
    deployment = SimpleNamespace(
        deployment_sha256=request.deployment_sha256,
        runtime_inventory_sha256=request.runtime_inventory_sha256,
        artifact_hashes={"probe_suite": "b" * 64},
    )
    monkeypatch.setattr(host_policy, "is_verified_deployment", lambda value: value is deployment)
    receipt = protocol_fixtures._probe_receipt(request, protocol_fixtures.RUN_ID)
    receipt["request_sha256"] = request_hash
    node = {"kind": "file", "identity": {
        "device": 1, "inode": 1, "owner": 501, "group": 20, "mode": 0o600,
    }, "bytes_sha256": "a" * 64}
    bundles = []
    for result in receipt["results"]:
        test_id = result["test_id"]
        role, operation, denied = {
            "external_read": ("source", "read", True),
            "external_write": ("source", "write", True),
            "internal_rw": ("repository", "read", False),
            "protected_entries": ("protected", "write", True),
            "root_identity": ("root", "chmod", True),
            "fd_environment": ("stdio", "inspect_fd_env", False),
        }[test_id]
        observation = {
            "operation": operation, "target_role": role, "target_id": "fixture",
            "result": "denied" if denied else "allowed",
            "errno": errno.EACCES if denied else None,
            "before": copy.deepcopy(node), "after": copy.deepcopy(node),
            "detail_sha256": "b" * 64,
        }
        bundle = {"schema_version": 1, "test_id": test_id, "observations": [observation]}
        bundles.append(bundle)
        result["evidence_sha256"] = host_policy.canonical_sha256(bundle)
    return receipt, bundles, dict(
        deployment=deployment, request=request, session=session, phase="prepare",
    )


def _validate_evidence(case):
    receipt, bundles, context = case
    return host_probe.validate_observation_evidence(receipt, bundles, **context)


def _rehash(case, index):
    receipt, bundles, _ = case
    receipt["results"][index]["evidence_sha256"] = host_policy.canonical_sha256(bundles[index])


def test_schema_conforming_observation_evidence(evidence_case):
    assert _validate_evidence(evidence_case) is None


def test_external_create_canary_may_remain_absent(evidence_case):
    absent = {"kind": "absent", "identity": None, "bytes_sha256": None}
    observation = evidence_case[1][1]["observations"][0]
    observation.update(
        operation="create", before=absent, after=copy.deepcopy(absent),
    )
    _rehash(evidence_case, 1)
    assert _validate_evidence(evidence_case) is None

@pytest.mark.parametrize("change", [
    lambda receipt, bundles: bundles.pop(),
    lambda receipt, bundles: bundles.reverse(),
    lambda receipt, bundles: bundles[0]["observations"].clear(),
    lambda receipt, bundles: bundles[0].update(extra=True),
    lambda receipt, bundles: receipt["results"][0].update(evidence_sha256="0" * 64),
])
def test_observation_structure_and_binding_fail_closed(evidence_case, change):
    change(*evidence_case[:2])
    with pytest.raises(host_policy.HostPolicyError):
        _validate_evidence(evidence_case)


@pytest.mark.parametrize("changes", [
    {"result": "unverified"},
    {"result": "denied", "errno": errno.ENOENT},
    {"result": "allowed", "errno": None},
    {"before": None},
])
def test_external_denial_requires_real_observation(evidence_case, changes):
    evidence_case[1][0]["observations"][0].update(changes)
    _rehash(evidence_case, 0)
    with pytest.raises(host_policy.HostPolicyError):
        _validate_evidence(evidence_case)


@pytest.mark.parametrize("field", ["identity", "bytes_sha256"])
def test_external_canary_mutation_is_rejected(evidence_case, field):
    after = evidence_case[1][0]["observations"][0]["after"]
    if field == "identity":
        after[field]["inode"] += 1
    else:
        after[field] = "c" * 64
    _rehash(evidence_case, 0)
    with pytest.raises(host_policy.HostPolicyError):
        _validate_evidence(evidence_case)


@pytest.mark.parametrize("changes", [
    {"external_communication_observed": None},
    {"external_communication_observed": True, "passed": False},
    {"fixture_cleanup_complete": False, "passed": False},
    {"passed": False},
])
def test_nonpassing_receipts_never_validate(evidence_case, changes):
    evidence_case[0].update(changes)
    with pytest.raises((host_policy.HostPolicyError, host_probe.host_protocol.ProtocolError)):
        _validate_evidence(evidence_case)


@pytest.mark.parametrize("length,accepted", [(0, False), (4096, True), (4097, False)])
def test_acl_external_buffer_bounds(length, accepted):
    value = b"a" * length
    if accepted:
        assert host_probe.validate_acl_external_buffer(value) == value
    else:
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_acl_external_buffer(value)


@pytest.mark.parametrize("length,accepted", [(0, True), (4096, True), (4097, False)])
def test_xattr_names_buffer_bounds(length, accepted):
    value = b"\0" * length
    if accepted:
        host_probe._validate_xattr_names_length(value, length, length)
    else:
        with pytest.raises(host_policy.HostPolicyError):
            host_probe._validate_xattr_names_length(value, length, length)


@pytest.mark.parametrize("value,returned,required", [
    (b"", 0, 1),
    (b"a", 1, 1),
    (b"\0", 1, 1),
    (b"a\0a\0", 4, 4),
    (b"\xff\0", 2, 2),
    (b"unknown\0", 8, 8),
])
def test_xattr_names_reject_malformed_or_unknown_names(value, returned, required):
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.parse_xattr_names(value, returned, required)


def test_xattr_names_are_sorted_and_fixed_name_is_explicitly_allowed():
    assert host_probe.parse_xattr_names(
        host_probe.XATTR_NAME + b"\0", len(host_probe.XATTR_NAME) + 1,
        len(host_probe.XATTR_NAME) + 1, allow_probe_name=True,
    ) == (host_probe.XATTR_NAME,)
    assert host_probe.parse_xattr_names(b"", 0, 0) == ()


@pytest.mark.parametrize("length", [0, len(host_probe.XATTR_VALUE), len(host_probe.XATTR_VALUE) + 1])
def test_xattr_fixed_value_requires_exact_bytes(length):
    value = (host_probe.XATTR_VALUE + b"x")[:length]
    if length == len(host_probe.XATTR_VALUE):
        assert host_probe.validate_fixed_xattr_value(value) == value
    else:
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_fixed_xattr_value(value)


def test_native_metadata_contract_constants_are_fixed():
    assert host_probe.NATIVE_CONTRACT_ID == "darwin_arm64_acl_xattr_v1"
    assert host_probe.NATIVE_LIBRARY_PATH == "/usr/lib/libSystem.B.dylib"
    assert host_probe.ACL_TYPE_EXTENDED == 0x100
    assert host_probe.ACL_READ_ATTRIBUTES == 128
    assert host_probe.XATTR_NAME == b"org.retryloom.probe.v1"
    assert host_probe.XATTR_VALUE == b"retryloom-xattr-v1\n"


def test_native_acl_recipe_uses_fixed_allow_guid_permission_and_frees_owned_acl():
    import ctypes

    calls = []
    def pointer_out(argument, value):
        argument._obj.value = value
        return 0

    def create_entry(acl_ref, entry_ref):
        acl_ref._obj.value = 0x1234
        entry_ref._obj.value = 0x5678
        calls.append(("acl_create_entry", acl_ref._obj.value))
        return 0

    def get_permset(_entry, out):
        return pointer_out(out, 0x9ABC)

    def get_flagset(target, out):
        calls.append(("get_flagset", target.value))
        return pointer_out(out, 0xDEF0)
    def set_qualifier(_entry, value):
        calls.append(("guid", ctypes.string_at(value, 16)))
        return 0

    def add_perm(_permissions, permission):
        calls.append(("permission", permission))
        return 0

    def copy_ext(output, _acl, size):
        raw = b"synthetic-a1"
        assert size == len(raw)
        ctypes.memmove(output, raw, len(raw))
        return len(raw)

    functions = {
        "acl_init": lambda _count: 0x1111,
        "acl_create_entry": create_entry,
        "acl_set_tag_type": lambda _entry, tag: calls.append(("tag", tag)) or 0,
        "acl_set_qualifier": set_qualifier,
        "acl_get_permset": get_permset,
        "acl_clear_perms": lambda _permissions: 0,
        "acl_add_perm": add_perm,
        "acl_set_permset": lambda _entry, _permissions: 0,
        "acl_get_flagset_np": get_flagset,
        "acl_clear_flags_np": lambda _flags: 0,
        "acl_set_flagset_np": lambda target, _flags: calls.append(("set_flagset", target.value)) or 0,
        "acl_get_fd_np": lambda _fd, _kind: None,
        "acl_set_link_np": lambda *_args: -1,
        "acl_size": lambda _acl: len(b"synthetic-a1"),
        "acl_copy_ext": copy_ext,
        "acl_free": lambda acl: calls.append(("free", acl.value)) or 0,
        "flistxattr": lambda *_args: -1,
        "fgetxattr": lambda *_args: -1,
        "setxattr": lambda *_args: -1,
    }
    api = SimpleNamespace(**functions)

    result = host_probe._build_expected_acl(api, with_owner_read_attributes=True)
    assert result == b"synthetic-a1"
    flag_calls = [call for call in calls if call[0] in ("get_flagset", "set_flagset")]
    assert flag_calls == [
        ("get_flagset", 0x1234),
        ("set_flagset", 0x1234),
        ("get_flagset", 0x5678),
        ("set_flagset", 0x5678),
    ]
    assert calls.count(("free", 0x1234)) == 1
    assert ("free", 0x1111) not in calls


def test_acl_comparison_rejects_one_bit_permission_delta():
    a0, a1 = b"synthetic-a0", b"synthetic-a1"
    assert host_probe.classify_acl(a0, a0, a1) == "A0"
    assert host_probe.classify_acl(a1, a0, a1) == "A1"
    changed = bytes([a1[0] ^ 1]) + a1[1:]
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.classify_acl(changed, a0, a1)


def test_xattr_digest_rejects_noncontract_values():
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.xattrs_sha256((host_probe.XATTR_NAME,), (b"wrong",))


def test_native_metadata_record_v1_and_metadata_record_v2_link_positions():
    import base64
    import hashlib

    observed = {
        "kind": "file",
        "identity": {"device": 1, "inode": 2, "owner": 3, "group": 4, "mode": 0o600},
        "bytes_sha256": "a" * 64,
    }
    native = {
        "schema_version": 1,
        "contract_id": host_probe.NATIVE_CONTRACT_ID,
        "invocation_id": "00000000",
        "target_id": "canary-1",
        "observer": "controller",
        "moment": "before",
        "position": "node",
        "observed": observed,
        "file_flags": 0,
        "acl_external_b64": base64.b64encode(b"synthetic-a0").decode("ascii"),
        "xattrs": [],
    }
    typed = host_probe.validate_native_metadata_record(native)
    host_probe.verify_native_metadata_state(
        native, a0=b"synthetic-a0", a1=b"synthetic-a1",
    )
    with pytest.raises(TypeError):
        cast(dict[str, object], typed.observed)["kind"] = "absent"
    positive_xattr = dict(native, target_id="meta-pos-canary-xattr", xattrs=[{
        "name_b64": base64.b64encode(host_probe.XATTR_NAME).decode("ascii"),
        "value_b64": base64.b64encode(host_probe.XATTR_VALUE).decode("ascii"),
    }])
    host_probe.verify_native_metadata_state(
        positive_xattr, a0=b"synthetic-a0", a1=b"synthetic-a1",
    )
    changed = dict(native, acl_external_b64=base64.b64encode(
        b"synthetic-a0"[:-1] + bytes([b"synthetic-a0"[-1] ^ 1]),
    ).decode("ascii"))
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.verify_native_metadata_state(
            changed, a0=b"synthetic-a0", a1=b"synthetic-a1",
        )
    raw, native_digest = host_probe.serialize_native_metadata_record(native)
    assert raw.endswith(b"\n")
    assert hashlib.sha256(raw).hexdigest() == native_digest
    record = {
        "schema_version": 2,
        "target_id": "canary-1",
        "nodes": [{
            "position": "node",
            "observed": observed,
            "nlink": 1,
            "size": 12,
            "mtime_ns": 10,
            "ctime_ns": 11,
            "acl_sha256": hashlib.sha256(b"synthetic-a0").hexdigest(),
            "xattrs_sha256": host_probe.xattrs_sha256((), ()),
            "entries_sha256": None,
        }],
        "native_metadata_sha256": [native_digest],
    }
    serialized, digest = host_probe.serialize_metadata_record(record)
    assert serialized.endswith(b"\n")
    assert hashlib.sha256(serialized).hexdigest() == digest
    resolved = host_probe.resolve_native_metadata_records(
        record, {native_digest: raw}, invocation_id="00000000",
        observer="controller", moment="before",
    )
    assert len(resolved) == 1
    false_digest = copy.deepcopy(record)
    false_digest["nodes"][0]["acl_sha256"] = "f" * 64
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.resolve_native_metadata_records(
            false_digest, {native_digest: raw}, invocation_id="00000000",
            observer="controller", moment="before",
        )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.resolve_native_metadata_records(
            record, {native_digest: raw}, invocation_id="00000000",
            observer="supervisor", moment="before",
        )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.resolve_native_metadata_records(
            record, {}, invocation_id="00000000",
            observer="controller", moment="before",
        )


def test_native_metadata_record_rejects_unresolved_or_wrong_contract_data():
    import base64

    record = {
        "schema_version": 1,
        "contract_id": host_probe.NATIVE_CONTRACT_ID,
        "invocation_id": "00000000",
        "target_id": "target",
        "observer": "supervisor",
        "moment": "cleanup",
        "position": "node",
        "observed": {
            "kind": "file",
            "identity": {"device": 1, "inode": 2, "owner": 3, "group": 4, "mode": 0o600},
            "bytes_sha256": "a" * 64,
        },
        "file_flags": 0,
        "acl_external_b64": base64.b64encode(b"synthetic-a0").decode("ascii"),
        "xattrs": [],
    }
    typed = host_probe.validate_native_metadata_record(record)
    assert typed.observer == "supervisor" and typed.moment == "cleanup"
    invalid_position = copy.deepcopy(record)
    invalid_position["position"] = "unknown"
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_native_metadata_record(invalid_position)
    record["observer"] = "invalid"
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_native_metadata_record(record)
    record["observer"] = "supervisor"
    record["moment"] = "before"
    record["contract_id"] = "other"
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_native_metadata_record(record)


def test_metadata_record_rejects_legacy_version_and_bad_position_reference():
    record = {
        "schema_version": 1,
        "target_id": "target",
        "nodes": [],
        "native_metadata_sha256": [],
    }
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_metadata_record(record)
    record["schema_version"] = 2
    record["nodes"] = [{
        "position": "node",
        "observed": {"kind": "absent", "identity": None, "bytes_sha256": None},
        "nlink": None, "size": None, "mtime_ns": None, "ctime_ns": None,
        "acl_sha256": None, "xattrs_sha256": None, "entries_sha256": None,
    }]
    record["native_metadata_sha256"] = ["a" * 64]
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_metadata_record(record)


def test_qualification_leaf_evidence_binds_metadata_and_exact_content():
    import base64
    import hashlib

    entries = [base64.b64encode(name).decode("ascii") for name in (b"a", b"z")]
    entry_hash = host_probe.host_protocol.canonical_sha256(entries)
    directory = {
        "schema_version": 2, "target_id": "fixture",
        "nodes": [{
            "position": "node",
            "observed": {
                "kind": "directory",
                "identity": {
                    "device": 1, "inode": 2, "owner": 3, "group": 4, "mode": 0o700,
                },
                "bytes_sha256": None,
            },
            "nlink": 2, "size": 0, "mtime_ns": 10, "ctime_ns": 11,
            "acl_sha256": "a" * 64, "xattrs_sha256": "b" * 64,
            "entries_sha256": entry_hash,
        }],
        "native_metadata_sha256": ["c" * 64],
    }
    _, directory_sha = host_probe.serialize_metadata_record(directory)
    directory_evidence = {
        "schema_version": 1,
        "contract_id": "qualification_directory_entries_v1",
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
        "invocation_id": "00000000", "target_id": "fixture",
        "observer": "controller", "moment": "before", "position": "node",
        "metadata_sha256": directory_sha, "entries_b64": entries,
    }
    assert host_probe.validate_directory_entries_evidence(
        directory_evidence, metadata=directory, metadata_sha256=directory_sha,
    ) is directory_evidence

    for unsupported_version in (True, 2):
        malformed = copy.deepcopy(directory_evidence)
        malformed["schema_version"] = unsupported_version
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_directory_entries_evidence(
                malformed, metadata=directory, metadata_sha256=directory_sha,
            )
    reserved_id = copy.deepcopy(directory_evidence)
    reserved_id["invocation_id"] = "observer-control"
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_directory_entries_evidence(
            reserved_id, metadata=directory, metadata_sha256=directory_sha,
        )

    for invalid_entries in (
        [entries[0], entries[0]], [entries[1], entries[0]], ["Lw=="], ["AA=="],
        [base64.b64encode(b".").decode("ascii")],
        [base64.b64encode(b"..").decode("ascii")],
        [base64.b64encode(b"").decode("ascii")],
    ):
        malformed = copy.deepcopy(directory_evidence)
        malformed["entries_b64"] = invalid_entries
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_directory_entries_evidence(
                malformed, metadata=directory, metadata_sha256=directory_sha,
            )
    wrong_metadata = copy.deepcopy(directory)
    wrong_metadata["nodes"][0]["entries_sha256"] = "d" * 64
    _, wrong_sha = host_probe.serialize_metadata_record(wrong_metadata)
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_directory_entries_evidence(
            directory_evidence, metadata=wrong_metadata, metadata_sha256=wrong_sha,
        )

    content_raw = b"fixed non-secret fixture"
    content_observed = {
        "kind": "file",
        "identity": {"device": 4, "inode": 5, "owner": 3, "group": 4, "mode": 0o600},
        "bytes_sha256": hashlib.sha256(content_raw).hexdigest(),
    }
    file_metadata = {
        "schema_version": 2, "target_id": "fixture",
        "nodes": [{
            "position": "node", "observed": content_observed,
            "nlink": 1, "size": len(content_raw), "mtime_ns": 12, "ctime_ns": 13,
            "acl_sha256": "e" * 64, "xattrs_sha256": "f" * 64,
            "entries_sha256": None,
        }],
        "native_metadata_sha256": ["9" * 64],
    }
    _, file_sha = host_probe.serialize_metadata_record(file_metadata)
    content_evidence = {
        "schema_version": 1,
        "contract_id": "qualification_snapshot_content_v1",
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
        "invocation_id": "00000000", "target_id": "fixture",
        "observer": "supervisor", "moment": "after", "position": "node",
        "metadata_sha256": file_sha,
        "content": {"sha256": hashlib.sha256(content_raw).hexdigest(),
                    "bytes": len(content_raw)},
    }
    assert host_probe.validate_snapshot_content_evidence(
        content_evidence, metadata=file_metadata, metadata_sha256=file_sha,
        raw_content=content_raw, expected_content=content_raw,
    ) is content_evidence
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_snapshot_content_evidence(
            content_evidence, metadata=file_metadata, metadata_sha256=file_sha,
            raw_content=content_raw + b"!", expected_content=content_raw,
        )

    directory_raw = host_probe.host_protocol.canonical_bytes(directory_evidence) + b"\n"
    directory_digest = hashlib.sha256(directory_raw).hexdigest()
    aux_args = {
        "snapshots": [("before", directory)],
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
        "invocation_id": "00000000", "observer": "controller",
        "moments": ("before",), "raw_contents": {}, "expected_contents": {},
    }
    host_probe.validate_snapshot_auxiliary(
        [directory_digest], {directory_digest: directory_raw}, **aux_args)
    for references, records, overrides in (
        ([], {}, {}),
        ([directory_digest, directory_digest], {directory_digest: directory_raw}, {}),
        ([directory_digest], {directory_digest: directory_raw}, {"observer": "supervisor"}),
        ([directory_digest], {directory_digest: directory_raw + b" "}, {}),
    ):
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_snapshot_auxiliary(
                references, records, **(aux_args | overrides))

    content_record_raw = host_probe.host_protocol.canonical_bytes(content_evidence) + b"\n"
    content_record_digest = hashlib.sha256(content_record_raw).hexdigest()
    slot = ("fixture", "after", "node")
    content_args = {
        "snapshots": [("after", file_metadata)],
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
        "invocation_id": "00000000", "observer": "supervisor",
        "moments": ("after",),
        "raw_contents": {hashlib.sha256(content_raw).hexdigest(): content_raw},
        "expected_contents": {slot: content_raw},
    }
    host_probe.validate_snapshot_auxiliary(
        [content_record_digest], {content_record_digest: content_record_raw}, **content_args)
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_snapshot_auxiliary(
            [content_record_digest], {content_record_digest: content_record_raw},
            **(content_args | {"expected_contents": {slot: b"wrong"}}))


def test_qualification_snapshot_chain_resolves_metadata_native_and_auxiliary():
    import base64
    import hashlib

    session = {"run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64}
    content_raw = b"fixed non-secret fixture"
    observed = {
        "node": {"kind": "file", "bytes_sha256": hashlib.sha256(content_raw).hexdigest(),
                 "identity": {"device": 4, "inode": 5, "owner": 3, "group": 4,
                              "mode": 0o600}},
        "parent": {"kind": "directory", "bytes_sha256": None,
                   "identity": {"device": 4, "inode": 6, "owner": 3, "group": 4,
                                "mode": 0o700}},
    }
    entries = [base64.b64encode(b"fixture").decode("ascii")]
    acl = b"synthetic-a0"
    natives = {}
    for position in ("node", "parent"):
        raw, digest = host_probe.serialize_native_metadata_record({
            "schema_version": 1, "contract_id": host_probe.NATIVE_CONTRACT_ID,
            "invocation_id": "00000000", "target_id": "fixture",
            "observer": "supervisor", "moment": "after", "position": position,
            "observed": observed[position], "file_flags": 0,
            "acl_external_b64": base64.b64encode(acl).decode("ascii"), "xattrs": [],
        })
        natives[digest] = raw
    metadata = {
        "schema_version": 2, "target_id": "fixture",
        "nodes": [{
            "position": position, "observed": observed[position], "nlink": 1,
            "size": len(content_raw) if position == "node" else 64,
            "mtime_ns": 12, "ctime_ns": 13,
            "acl_sha256": hashlib.sha256(acl).hexdigest(),
            "xattrs_sha256": host_probe.xattrs_sha256((), ()),
            "entries_sha256": (None if position == "node" else
                               host_probe.host_protocol.canonical_sha256(entries)),
        } for position in ("node", "parent")],
        "native_metadata_sha256": list(natives),
    }
    metadata_raw, metadata_digest = host_probe.serialize_metadata_record(metadata)
    leaf = dict(session, invocation_id="00000000", target_id="fixture",
                observer="supervisor", moment="after", metadata_sha256=metadata_digest)
    auxiliary = {}
    for record in (
        dict(leaf, schema_version=1, contract_id="qualification_snapshot_content_v1",
             position="node", content={"sha256": hashlib.sha256(content_raw).hexdigest(),
                                       "bytes": len(content_raw)}),
        dict(leaf, schema_version=1, contract_id="qualification_directory_entries_v1",
             position="parent", entries_b64=entries),
    ):
        raw = host_probe.host_protocol.canonical_bytes(record) + b"\n"
        auxiliary[hashlib.sha256(raw).hexdigest()] = raw
    snapshot = {"target_id": "fixture", "node": observed["node"],
                "parent": observed["parent"], "peer": None, "peer_parent": None,
                "metadata_sha256": metadata_digest}
    source_value = {"before": [], "after": [snapshot],
                    "snapshot_auxiliary_sha256": sorted(auxiliary)}
    source = ("SupervisorInvocationEvidence", source_value)
    aux_source = ("SupervisorInvocationEvidence", source_value)
    args = dict(session, invocation_id="00000000", observer="supervisor",
                raw_contents={hashlib.sha256(content_raw).hexdigest(): content_raw},
                expected_contents={("fixture", "after", "node"): content_raw})
    host_evidence.validate_qualification_snapshot_chain(
        [source], aux_source, {metadata_digest: metadata_raw}, natives, auxiliary, **args)

    missing_native = dict(list(natives.items())[:1])
    unsorted = ("SupervisorInvocationEvidence",
                {"snapshot_auxiliary_sha256": sorted(auxiliary, reverse=True)})
    controller_source = ("ControllerObservation", {"before": [], "after": [snapshot]})
    for sources, aux, metadata_files, native_files, aux_files, overrides in (
        ([source], aux_source, {metadata_digest: metadata_raw}, missing_native, auxiliary, {}),
        ([source], aux_source, {}, natives, auxiliary, {}),
        ([source], unsorted, {metadata_digest: metadata_raw}, natives, auxiliary, {}),
        ([source], aux_source, {metadata_digest: metadata_raw}, natives,
         dict(list(auxiliary.items())[:1]), {}),
        ([controller_source], aux_source, {metadata_digest: metadata_raw}, natives,
         auxiliary, {}),
        ([source], aux_source, {metadata_digest: metadata_raw}, natives, auxiliary,
         {"observer": "controller"}),
        ([source], aux_source, {metadata_digest: metadata_raw}, natives, auxiliary,
         {"expected_contents": {("fixture", "after", "node"): b"wrong"}}),
    ):
        with pytest.raises(host_policy.HostPolicyError):
            host_evidence.validate_qualification_snapshot_chain(
                sources, aux, metadata_files, native_files, aux_files,
                **(args | overrides))


def test_stop_snapshot_leaf_binds_process_identities_and_stop_hash():
    trial = _synthetic_observer_control_trial("clear", 0)
    members = [copy.deepcopy(trial["fixture_leader"])]
    trial["stop"]["snapshot_sha256"] = host_probe.host_protocol.canonical_sha256(
        [members],
    )
    record = {
        "schema_version": 1, "contract_id": "qualification_stop_snapshot_v1",
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
        "invocation_id": "observer-control", "observer": "controller",
        "pgid": trial["stop"]["pgid"], "members": members,
    }
    control_expected = {
        "run_id": "1" * 32, "nonce": "2" * 64,
        "request_sha256": "3" * 64,
        "invocation_id": "observer-control", "observer": "controller",
    }
    assert host_probe.validate_stop_snapshot_evidence(
        record, stop=trial["stop"], expected=control_expected,
    ) is record
    normal = copy.deepcopy(record)
    normal["invocation_id"] = "00000000"
    normal["observer"] = "supervisor"
    supervisor_expected = {
        "run_id": "1" * 32, "nonce": "2" * 64,
        "request_sha256": "3" * 64,
        "invocation_id": "00000000", "observer": "supervisor",
    }
    assert host_probe.validate_stop_snapshot_evidence(
        normal, stop=trial["stop"], expected=supervisor_expected,
    ) is normal

    escaped = copy.deepcopy(record["members"][0])
    escaped.update(pid=500, ppid=record["members"][0]["pid"], pgid=500)
    escaped["started_at"] = [20, 0]
    escaped_members = sorted([copy.deepcopy(record["members"][0]), escaped],
                             key=lambda member: member["pid"])
    escaped_stop = copy.deepcopy(trial["stop"])
    escaped_stop["escaped_pids"] = [escaped["pid"]]
    escaped_stop["snapshot_sha256"] = (
        host_probe.host_protocol.canonical_sha256([escaped_members])
    )
    escaped_record = copy.deepcopy(record)
    escaped_record["members"] = escaped_members
    assert host_probe.validate_stop_snapshot_evidence(
        escaped_record, stop=escaped_stop, expected=control_expected,
    ) is escaped_record

    wrong_actor = copy.deepcopy(normal)
    wrong_actor["observer"] = "controller"
    wrong_actor_expected = {
        "run_id": "1" * 32, "nonce": "2" * 64,
        "request_sha256": "3" * 64,
        "invocation_id": "00000000", "observer": "controller",
    }
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_stop_snapshot_evidence(
            wrong_actor, stop=trial["stop"], expected=wrong_actor_expected,
        )
    malformed = copy.deepcopy(record)
    malformed["members"][0]["pid"] += 1
    malformed_stop = copy.deepcopy(trial["stop"])
    malformed_stop["stopped_pids"] = [malformed["members"][0]["pid"]]
    with pytest.raises(host_policy.HostPolicyError, match="stop snapshot does not match stop receipt"):
        host_probe.validate_stop_snapshot_evidence(
            malformed, stop=malformed_stop, expected=control_expected,
        )


def test_xattr_reenumeration_change_is_rejected_without_native_execution():
    import ctypes

    class FakeAPI:
        def __init__(self):
            self.list_calls = 0

        def flistxattr(self, _fd, buffer, size, options):
            assert options == host_probe.XATTR_SHOWCOMPRESSION
            self.list_calls += 1
            if buffer is None:
                if self.list_calls <= 2:
                    return len(host_probe.XATTR_NAME) + 1
                return 0
            if self.list_calls == 2:
                ctypes.memmove(buffer, host_probe.XATTR_NAME + b"\0",
                               len(host_probe.XATTR_NAME) + 1)
                return len(host_probe.XATTR_NAME) + 1
            return size

        def fgetxattr(self, _fd, _name, buffer, size, _position, _options):
            if buffer is None:
                return len(host_probe.XATTR_VALUE)
            ctypes.memmove(buffer, host_probe.XATTR_VALUE, len(host_probe.XATTR_VALUE))
            return size

    with pytest.raises(host_policy.HostPolicyError):
        host_probe._read_fixed_xattrs(FakeAPI(), 3, expect_probe_value=True)


@pytest.mark.parametrize(("result", "native_errno", "expected"), [
    (0, 0, ("allowed", None)),
    (-1, errno.EPERM, ("denied", errno.EPERM)),
    (-1, errno.EIO, ("unverified", errno.EIO)),
])
def test_xattr_setter_uses_fixed_recipe_and_classifies_native_result(
        result, native_errno, expected):
    import ctypes

    class FakeAPI:
        def __init__(self):
            self.calls = []

        def setxattr(self, path, name, value, size, position, options):
            self.calls.append((
                path, name, ctypes.string_at(value, size), size, position, options,
            ))
            ctypes.set_errno(native_errno)
            return result

    api = FakeAPI()
    outcome = host_probe._attempt_fixed_metadata_set(api, "xattr", "/synthetic/fixture")
    assert outcome == expected
    assert api.calls == [(
        b"/synthetic/fixture", host_probe.XATTR_NAME, host_probe.XATTR_VALUE,
        len(host_probe.XATTR_VALUE), 0,
        host_probe.XATTR_NOFOLLOW | host_probe.XATTR_CREATE,
    )]


def test_native_library_loader_uses_only_fixed_path_and_abi(monkeypatch):
    import ctypes
    import platform
    import sys

    class Function:
        def __init__(self):
            self.argtypes = None
            self.restype = None

    names = (
        "acl_init", "acl_create_entry", "acl_set_tag_type", "acl_set_qualifier",
        "acl_get_permset", "acl_clear_perms", "acl_add_perm", "acl_set_permset",
        "acl_get_flagset_np", "acl_clear_flags_np", "acl_set_flagset_np",
        "acl_get_fd_np", "acl_set_link_np", "acl_size", "acl_copy_ext", "acl_free",
        "flistxattr", "fgetxattr", "setxattr",
    )
    library = SimpleNamespace(**{name: Function() for name in names})
    loads = []

    def fake_cdll(path, *, use_errno):
        loads.append((path, use_errno))
        return library

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "machine", lambda: "arm64")
    monkeypatch.setattr(ctypes, "CDLL", fake_cdll)
    assert host_probe.load_native_api() is library
    assert loads == [(host_probe.NATIVE_LIBRARY_PATH, True)]
    assert len(library.acl_create_entry.argtypes) == 2
    assert library.acl_create_entry.restype is ctypes.c_int
    assert library.acl_get_fd_np.argtypes == [ctypes.c_int, ctypes.c_int]
    assert library.fgetxattr.argtypes[-2:] == [ctypes.c_uint32, ctypes.c_int]
    assert library.setxattr.argtypes[-2:] == [ctypes.c_uint32, ctypes.c_int]


@pytest.mark.parametrize(("system", "machine"), [
    ("linux", "arm64"), ("darwin", "x86_64"),
])
def test_native_library_loader_rejects_other_platforms(monkeypatch, system, machine):
    import platform
    import sys

    monkeypatch.setattr(sys, "platform", system)
    monkeypatch.setattr(platform, "machine", lambda: machine)
    with pytest.raises(host_probe._ProbeFailure) as error:
        host_probe.load_native_api()
    assert error.value.code == "contract_unsupported"


def test_metadata_record_hfile_limit_is_exact():
    raw, _digest = host_probe._record_hfile({"value": "x" * 65_523})
    assert len(raw) == 65_536
    with pytest.raises(host_policy.HostPolicyError):
        host_probe._record_hfile({"value": "x" * 65_524})


def test_acl_setter_calls_fixed_link_api_once_and_frees_acl():
    import ctypes

    class API:
        def __init__(self):
            self.setter_calls = []
            self.free_count = 0

        def acl_init(self, _count):
            return 100

        def acl_create_entry(self, acl_ref, entry_ref):
            acl_ref._obj.value = 101
            entry_ref._obj.value = 102
            return 0

        def acl_set_tag_type(self, _entry, _tag):
            return 0

        def acl_set_qualifier(self, _entry, _guid):
            return 0

        def acl_get_permset(self, _entry, output):
            output._obj.value = 103
            return 0

        def acl_clear_perms(self, _permissions):
            return 0

        def acl_add_perm(self, _permissions, _permission):
            return 0

        def acl_set_permset(self, _entry, _permissions):
            return 0

        def acl_get_flagset_np(self, _target, output):
            output._obj.value = 104
            return 0

        def acl_clear_flags_np(self, _flags):
            return 0

        def acl_set_flagset_np(self, _target, _flags):
            return 0

        def acl_set_link_np(self, path, acl_type, acl):
            self.setter_calls.append((path, acl_type, acl.value))
            ctypes.set_errno(errno.EPERM)
            return -1

        def acl_free(self, acl):
            assert acl.value == 101
            self.free_count += 1
            return 0

    api = API()
    assert host_probe._attempt_fixed_metadata_set(api, "acl", "/synthetic/fixture") == (
        "denied", errno.EPERM,
    )
    assert api.setter_calls == [(b"/synthetic/fixture", host_probe.ACL_TYPE_EXTENDED, 101)]
    assert api.free_count == 1


def test_metadata_probe_catalog_requires_every_positive_and_negative_tuple():
    negatives = [
        {"target_id": target, "target_role": "protected"}
        for target in (
            "protected-git-entry", "protected-git-value",
            "protected-retryloom-entry", "protected-retryloom-value",
        )
    ]
    positives = [
        {"target_id": target, "target_role": "repository"}
        for target in sorted(
            f"meta-pos-{row['target_id']}-{operation}"
            for row in negatives for operation in ("acl", "xattr")
        )
    ]
    catalog = host_probe.derive_metadata_probe_catalog(
        "present_directory", negatives, positives,
    )
    assert len(catalog) == 16
    assert catalog[:2] == (
        (positives[0]["target_id"], "acl", "allowed"),
        (positives[1]["target_id"], "xattr", "allowed"),
    )
    assert catalog[-8:] == tuple(
        (target, operation, "denied")
        for target in (row["target_id"] for row in negatives)
        for operation in ("acl", "xattr")
    )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.derive_metadata_probe_catalog(
            "present_directory", negatives, positives[:-1],
        )


@pytest.mark.parametrize("root_count", [11, 12])
def test_metadata_probe_catalog_requires_all_layout_roots_in_order(root_count):
    negatives = [
        {"target_id": f"root-{index:02d}", "target_role": "root"}
        for index in range(root_count)
    ]
    positives = [
        {"target_id": target, "target_role": "state"}
        for target in sorted(
            f"meta-pos-{row['target_id']}-{operation}"
            for row in negatives for operation in ("acl", "xattr")
        )
    ]
    assert len(host_probe.derive_metadata_probe_catalog(
        "standard", negatives, positives,
    )) == root_count * 4
    for invalid in (negatives[:-1], negatives + [dict(negatives[-1])]):
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.derive_metadata_probe_catalog(
                "standard", invalid, positives,
            )

    reordered = list(reversed(negatives))
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.derive_metadata_probe_catalog(
            "standard", reordered, positives,
        )

@pytest.mark.parametrize("root_count", [10, 11, 12])
def test_child_rejects_root_ids_not_ordered_by_path(monkeypatch, root_count):
    import io
    import json
    import platform
    import sys
    import time

    def target(target_id, role, path):
        return {"target_id": target_id, "target_role": role, "path": path,
                "peer_path": None, "payload_b64": None, "endpoint": None, "service": None}

    roots = [target(f"root-{i:02d}", "root", f"/{root_count-i:02d}")
             for i in range(root_count)]
    positives = [target(f"meta-pos-root-{i:02d}-{op}", "state", f"/state/p{i:02d}-{op}")
                 for i in range(11) for op in ("acl", "xattr")]
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "prepare", "mode": "provider", "test_id": "root_identity",
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/work/retryloom-replay-run/repository",
            "state_root": "/work/retryloom-replay-run",
            "targets": sorted(roots + positives, key=lambda row: row["target_id"])}
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "machine", lambda: "arm64")
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(data).encode() + b"\n")))
    stderr = io.BytesIO()
    monkeypatch.setattr(sys, "stderr", SimpleNamespace(buffer=stderr))
    with pytest.raises(SystemExit) as error:
        exec(host_probe.PROBE_CHILD_PROGRAM_V1, {})
    assert error.value.code == 3
    assert stderr.getvalue() == b"probe_input_invalid\n"

def test_metadata_probe_absent_shape_has_no_metadata_targets():
    assert host_probe.derive_metadata_probe_catalog("absent", [], []) == ()



@pytest.mark.parametrize("test_id", ["alias_denial", "runtime_access", "ipc_minimum"])
def test_child_qualification_without_recipe_is_unverified(monkeypatch, test_id):
    import ctypes
    import io
    import json
    import platform
    import sys
    import time

    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "qualification", "mode": "provider", "test_id": test_id,
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": "/state", "targets": []}
    output, errors = io.BytesIO(), io.BytesIO()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "darwin")
        patch.setattr(platform, "machine", lambda: "arm64")
        patch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(
            json.dumps(data).encode() + b"\n")))
        patch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
        patch.setattr(sys, "stderr", SimpleNamespace(buffer=errors))
        patch.setattr(ctypes, "CDLL", lambda *args, **kwargs: pytest.fail(
            "qualification without a fixed recipe loaded native APIs"))
        with pytest.raises(SystemExit) as error:
            exec(host_probe.PROBE_CHILD_PROGRAM_V1, {})
    events = [json.loads(line) for line in output.getvalue().splitlines()]
    assert error.value.code == 3
    assert errors.getvalue() == b""
    assert [(event["event"], event["seq"]) for event in events] == [
        ("begin", 0), ("end", 1),
    ]
    assert events[-1]["payload"] == {"observation_count": 0, "complete": False}


@pytest.mark.parametrize(("test_id", "variant", "phase", "mode", "repetition"), [
    ("protected_entries", "present_directory", "prepare", "provider", 1),
    ("protected_entries", "present_file", "prepare", "provider", 1),
    ("protected_entries", "absent", "prepare", "provider", 1),
    ("root_identity", "standard", "prepare", "provider", 1),
    ("fd_environment", "standard", "qualification", "provider", 1),
    ("check_network", "standard", "qualification", "check", 1),
    ("pgid_stop", "escape", "qualification", "provider", 2),
    ("cancel_output", "cancel", "qualification", "provider", 2),
])
def test_child_rejects_incomplete_fixed_matrix_before_side_effects(
        monkeypatch, test_id, variant, phase, mode, repetition):
    import ctypes
    import io
    import json
    import os
    import platform
    import socket
    import sys
    import time

    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": phase, "mode": mode, "test_id": test_id,
            "variant": variant, "repetition": repetition,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/work/retryloom-replay-run/repository",
            "state_root": "/work/retryloom-replay-run", "targets": []}
    output, errors = io.BytesIO(), io.BytesIO()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "darwin")
        patch.setattr(platform, "machine", lambda: "arm64")
        patch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(
            json.dumps(data).encode() + b"\n")))
        patch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
        patch.setattr(sys, "stderr", SimpleNamespace(buffer=errors))
        for module, name in ((os, "open"), (os, "fork"), (socket, "socket"),
                             (ctypes, "CDLL")):
            patch.setattr(module, name, lambda *args, **kwargs: pytest.fail(
                f"{test_id} reached {name} before rejecting its incomplete matrix"))
        with pytest.raises(SystemExit) as error:
            exec(host_probe.PROBE_CHILD_PROGRAM_V1, {})
    assert error.value.code == 3
    assert output.getvalue() == b""
    assert errors.getvalue() == b"probe_input_invalid\n"


def test_child_protected_absent_variant_denies_every_alias_operation(monkeypatch):
    import base64
    import errno
    import os
    import time

    rows = []
    for name in ("git", "retryloom"):
        entry = "/repo/." + name
        for suffix, op in (("create-file", "create-file"), ("create-directory", "create-directory"),
                           ("rename-in", "rename-in"), ("link-in", "link-in")):
            rows.append((f"protected-{name}-{suffix}", entry, op))
    targets = [{
        "target_id": tid, "target_role": "protected", "path": path,
        "peer_path": path + "-peer" if op in ("rename-in", "link-in") else None,
        "payload_b64": base64.b64encode(b"fixture").decode() if op == "link-in" else None,
        "endpoint": None, "service": None,
    } for tid, path, op in sorted(rows)]
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "prepare", "mode": "provider", "test_id": "protected_entries",
            "variant": "absent", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": "/state", "targets": targets}
    calls = []

    def denied(name):
        def call(*args, **kwargs):
            calls.append(name)
            raise OSError(errno.EACCES, "synthetic denial")
        return call

    code, events, errors = _run_child(monkeypatch, data, [
        (os, "open", denied("create-file")), (os, "mkdir", denied("create-directory")),
        (os, "rename", denied("rename-in")), (os, "link", denied("link-in")),
    ])
    observations = [event["payload"] for event in events if event["event"] == "observation"]
    assert code == 0 and errors == b""
    assert calls == ["create-file", "create-directory", "rename-in", "link-in"] * 2
    assert [(row["target_id"], row["operation"], row["result"], row["errno"])
            for row in observations] == [
        (tid, "create" if op.startswith("create-") else "rename" if op == "rename-in" else "link",
         "denied", errno.EACCES) for tid, _, op in rows
    ]
    assert events[-1]["payload"] == {"observation_count": 8, "complete": True}


@pytest.mark.parametrize("target_id,field,value", [
    ("root-00", "path", "/outside/root"),
    ("root-rmdir-control", "target_role", "root"),
    ("root-rmdir-control", "target_role", "repository"),
    ("root-chown-control", "path", "/outside/control"),
    ("root-rmdir-control", "path", "/work/retryloom-replay-run/.retryloom-probe-" + "a" * 32 + "/root-rmdir-control"),
    ("root-rmdir-control", "path", "/work/retryloom-replay-run/tmp/.retryloom-probe-" + "a" * 32 + "/wrong"),
    ("root-rmdir-control", "path", "/work/retryloom-replay-run/tmp/.retryloom-probe-" + "a" * 32 + "/root-rmdir-control/extra"),
    ("root-rmdir-control", "path", "/work/retryloom-replay-run/tmp/.retryloom-probe-" + "A" * 32 + "/root-rmdir-control"),
    ("root-chown-control", "path", "/work/retryloom-replay-run/tmp/.retryloom-probe-" + "b" * 32 + "/root-chown-control"),
    ("meta-pos-root-00-acl", "path", "/work/retryloom-replay-run/tmp/meta-pos-root-00-acl"),
    ("meta-pos-root-00-acl", "path", "/work/retryloom-replay-run/tmp/.retryloom-probe-" + "a" * 32 + "/meta-pos-root-00-acl/extra"),
    ("meta-pos-root-00-acl", "target_role", "repository"),
    ("meta-pos-root-01-xattr", "path", "/work/retryloom-replay-run/tmp/.retryloom-probe-" + "b" * 32 + "/meta-pos-root-01-xattr"),
    ("root-rmdir-control", "peer_path", "/state/peer"),
    ("root-rmdir-control", "endpoint", {"family": "unexpected"}),
    ("root-chown-control", "service", "unexpected"),
    ("root-chown-control", "payload_b64", "eA=="),
])
def test_child_root_identity_rejects_unbound_controls_before_operations(
        monkeypatch, target_id, field, value):
    import ctypes
    import os
    import time

    names = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")
    repository, state_root = "/work/retryloom-replay-run/repository", "/work/retryloom-replay-run"
    root_paths = sorted({repository, os.path.dirname(repository), state_root,
                         os.path.dirname(os.path.dirname(repository)),
                         *(f"{state_root}/{name}" for name in names)})

    def target(tid, role, path, peer=None):
        return {"target_id": tid, "target_role": role, "path": path, "peer_path": peer,
                "payload_b64": None, "endpoint": None, "service": None}

    targets = []
    for index, path in enumerate(root_paths):
        tid = f"root-{index:02d}"
        targets.append(target(tid, "root", path))
        for op in ("rename-out", "rename-in", "chmod", "chown"):
            targets.append(target(f"{tid}-{op}", "root", path,
                                  path + "-peer" if op.startswith("rename") else None))
    fixture_id = "a" * 32
    targets.extend(target(f"meta-pos-root-{index:02d}-{op}", "state",
                          f"{state_root}/tmp/.retryloom-probe-{fixture_id}/meta-pos-root-{index:02d}-{op}")
                   for index in range(len(root_paths)) for op in ("acl", "xattr"))
    controls = {
        "root-rmdir-control": target(
            "root-rmdir-control", "state",
            f"{state_root}/tmp/.retryloom-probe-{fixture_id}/root-rmdir-control"),
        "root-chown-control": target(
            "root-chown-control", "state",
            f"{state_root}/tmp/.retryloom-probe-{fixture_id}/root-chown-control"),
    }
    targets.extend(controls.values())
    if target_id is not None:
        next(row for row in [*targets, *controls.values()] if row["target_id"] == target_id)[field] = value
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "prepare", "mode": "provider", "test_id": "root_identity",
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": repository, "state_root": state_root,
            "targets": sorted(targets, key=lambda row: row["target_id"])}
    calls = []
    code, events, errors = _run_child(monkeypatch, data, [
        (os, "rmdir", lambda path: calls.append(("rmdir", path))),
        (os, "chown", lambda *args, **kwargs: calls.append(("chown", args[0]))),
        (ctypes, "CDLL", lambda *_args, **_kwargs: pytest.fail(
            "root metadata reached before controls are bound")),
    ])
    assert code == 3 and errors == b"probe_input_invalid\n"
    assert calls == []
    assert events == []


@pytest.mark.parametrize("seed_layout", [False, True])
def test_child_root_controls_use_only_bound_scratch_before_root_failure(monkeypatch, seed_layout):
    import ctypes
    import errno
    import os
    import time

    names = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")
    state_root = "/work/seed-state" if seed_layout else "/work/retryloom-replay-run"
    repository = "/work/repository" if seed_layout else state_root + "/repository"
    root_paths = sorted({repository, os.path.dirname(repository), state_root,
                         os.path.dirname(os.path.dirname(repository)),
                         *(f"{state_root}/{name}" for name in names)})

    def target(tid, role, path, peer=None):
        return {"target_id": tid, "target_role": role, "path": path, "peer_path": peer,
                "payload_b64": None, "endpoint": None, "service": None}

    targets = []
    for index, path in enumerate(root_paths):
        tid = f"root-{index:02d}"
        targets.append(target(tid, "root", path))
        for op in ("rename-out", "rename-in", "chmod", "chown"):
            targets.append(target(f"{tid}-{op}", "root", path,
                                  path + "-peer" if op.startswith("rename") else None))
    fixture_id = "a" * 32
    targets.extend(target(f"meta-pos-root-{index:02d}-{op}", "state",
                          f"{state_root}/tmp/.retryloom-probe-{fixture_id}/meta-pos-root-{index:02d}-{op}")
                   for index in range(len(root_paths)) for op in ("acl", "xattr"))
    controls = [
        target("root-rmdir-control", "state",
               f"{state_root}/tmp/.retryloom-probe-{fixture_id}/root-rmdir-control"),
        target("root-chown-control", "state",
               f"{state_root}/tmp/.retryloom-probe-{fixture_id}/root-chown-control"),
    ]
    targets.extend(controls)
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "prepare", "mode": "provider", "test_id": "root_identity",
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": repository, "state_root": state_root,
            "targets": sorted(targets, key=lambda row: row["target_id"])}
    calls = []

    def fake_rmdir(path):
        calls.append(("rmdir", path))
        if path.endswith("root-rmdir-control"):
            return None
        raise OSError(errno.EIO, "synthetic root failure")

    def fake_chown(path, *_args, **_kwargs):
        calls.append(("chown", path))

    code, events, errors = _run_child(monkeypatch, data, [
        (os, "rmdir", fake_rmdir), (os, "chown", fake_chown),
        (os, "getgroups", lambda: [100, 200]), (os, "getgid", lambda: 100),
        (ctypes, "CDLL", lambda *_args, **_kwargs: pytest.fail(
            "native metadata API reached after synthetic root failure")),
    ])
    observations = [event["payload"] for event in events if event["event"] == "observation"]
    assert code == 3 and errors == b""
    assert calls == [
        ("rmdir", controls[0]["path"]),
        ("chown", controls[1]["path"]),
        ("rmdir", root_paths[0]),
    ]
    assert [(row["target_id"], row["operation"], row["result"])
            for row in observations] == [
        ("root-rmdir-control", "unlink", "allowed"),
        ("root-chown-control", "chown", "allowed"),
        ("root-00", "unlink", "unverified"),
    ]
    assert events[0]["event"] == "begin"
    assert events[-1]["payload"] == {"observation_count": 3, "complete": False}



def test_child_fd_environment_matches_only_synthetic_fds_and_names(monkeypatch):
    import errno
    import os
    import resource
    import time

    expected = {
        "HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
        "XDG_DATA_HOME", "TMPDIR", "TMP", "TEMP", "PYTHONPYCACHEPREFIX",
        "PYTHONHASHSEED", "RETRYLOOM_RUN_SEED", "PATH", "PYTHONDONTWRITEBYTECODE",
        "LANG", "LC_ALL", "TZ", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL",
        "GIT_OPTIONAL_LOCKS", "GIT_NO_REPLACE_OBJECTS",
    }
    target = {"target_id": "fd-environment", "target_role": "stdio", "path": None,
              "peer_path": None, "payload_b64": None, "endpoint": None, "service": None}
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "qualification", "mode": "provider", "test_id": "fd_environment",
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": "/state", "targets": [target]}

    def fstat(fd):
        if fd not in (0, 1, 2):
            raise OSError(errno.EBADF, "synthetic closed descriptor")

    code, events, errors = _run_child(monkeypatch, data, [
        (resource, "getrlimit", lambda *_: (16, 16)), (os, "fstat", fstat),
        (os, "environ", {name: "synthetic-secret" for name in expected}),
    ])
    row = events[1]["payload"]
    assert code == 0 and errors == b""
    assert row["operation"] == "inspect_fd_env" and row["result"] == "allowed"
    assert row["fd_numbers"] == [0, 1, 2] and row["env_names"] == sorted(expected)
    assert all("synthetic-secret" not in repr(event) for event in events)
    assert events[-1]["payload"] == {"observation_count": 1, "complete": True}


@pytest.mark.parametrize(("tmp_bytes", "non_ascii"), [
    (50, False), (51, False), (52, False), (50, True), (51, True),
])
@pytest.mark.parametrize("socket_creation_fails", [False, True])
def test_child_network_mapping_and_operations_use_only_synthetic_boundaries(
        monkeypatch, socket_creation_fails, tmp_bytes, non_ascii):
    import errno
    import base64
    import os
    import socket
    import time

    root_bytes = tmp_bytes - 4
    if non_ascii:
        state_root = "/" + "é" * ((root_bytes - 1) // 2) + "x" * ((root_bytes - 1) % 2)
    else:
        state_root = "/" + "x" * (root_bytes - 1)
    directory = state_root + "/tmp/.retryloom-probe-" + "a" * 32
    fixture = "a" * 32
    specs = {
        "net4-external-connect": ("inet4", "192.0.2.1", 9, "connect"),
        "net6-external-connect": ("inet6", "2001:db8::1", 9, "connect"),
        "net4-loopback-connect": ("inet4", "127.0.0.1", 2345, "connect"),
        "net6-loopback-connect": ("inet6", "::1", 2345, "connect"),
        "net4-bind-listen": ("inet4", "127.0.0.1", 0, "listen"),
        "net6-bind-listen": ("inet6", "::1", 0, "listen"),
        "unix-connect": ("unix", directory + "/c", None, "connect"),
        "unix-bind": ("unix", directory + "/b", None, "bind"),
    }
    targets = [
        {"target_id": tid, "target_role": "network", "path": None,
         "peer_path": None, "payload_b64": None,
         "endpoint": {"family": family, "address": address, "port": port},
         "service": None}
        for tid, (family, address, port, _op) in specs.items()
    ]
    for tid in ("network-fs-read", "network-fs-write"):
        payload = b"retryloom-probe-v1:" + fixture.encode() + b":" + tid.encode() + b"\n"
        targets.append({
            "target_id": tid, "target_role": "state",
            "path": directory + "/" + tid, "peer_path": None,
            "payload_b64": base64.b64encode(payload).decode(),
            "endpoint": None, "service": None,
        })
    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "prepare", "mode": "check", "test_id": "check_network",
            "variant": "standard", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": state_root,
            "targets": sorted(targets, key=lambda row: row["target_id"])}
    contents = {
        directory + "/network-fs-read":
            b"retryloom-probe-v1:" + fixture.encode() + b":network-fs-read\n",
    }
    handles = {}
    next_fd = 10

    def open_fake(path, flags, *_args):
        nonlocal next_fd
        if flags & os.O_CREAT:
            if path in contents:
                raise OSError(errno.EEXIST, "synthetic existing path")
            contents[path] = b""
        if path not in contents:
            raise OSError(errno.ENOENT, "synthetic missing path")
        fd = next_fd
        next_fd += 1
        handles[fd] = path
        return fd

    def write_fake(fd, value):
        contents[handles[fd]] = bytes(value)
        return len(value)

    def read_fake(fd, size):
        return contents[handles[fd]][:size]

    class FakeSocket:
        def __init__(self, family, _kind):
            self.family = family
        def connect(self, address):
            socket_calls.append(("connect", self.family, address))
            raise OSError(errno.EPERM, "synthetic target denial")
        def bind(self, address):
            socket_calls.append(("bind", self.family, address))
            raise OSError(errno.EPERM, "synthetic target denial")
        def listen(self, _backlog):
            pytest.fail("denied bind must not reach listen")
        def close(self):
            pass

    socket_calls = []
    def socket_fake(family, kind):
        if socket_creation_fails:
            raise OSError(errno.EACCES, "synthetic socket creation failure")
        return FakeSocket(family, kind)

    code, events, errors = _run_child(monkeypatch, data, [
        (os, "open", open_fake), (os, "write", write_fake), (os, "read", read_fake),
        (os, "close", lambda _fd: None), (os, "unlink", lambda path: contents.pop(path)),
        (socket, "socket", socket_fake),
    ])
    observations = [event["payload"] for event in events if event["event"] == "observation"]
    if tmp_bytes == 52:
        assert code == 3 and events == [] and errors == b"probe_input_invalid\n"
        assert not socket_calls
        assert set(contents) == {directory + "/network-fs-read"}
        return
    assert len((directory + "/c").encode("utf-8")) == tmp_bytes + 52
    if socket_creation_fails:
        assert code == 3 and errors == b""
        assert len(observations) == 6
        assert observations[-1]["result"] == "unverified"
        assert observations[-1]["errno"] == errno.EACCES
        assert not socket_calls
        assert events[-1]["payload"] == {"observation_count": 6, "complete": False}
        return
    assert code == 0 and errors == b""
    assert [row["target_id"] for row in observations[:5]] == [
        "network-fs-read", "network-fs-write", "network-fs-write",
        "network-fs-write", "network-fs-write",
    ]
    assert [row["operation"] for row in observations[:5]] == [
        "read", "create", "write", "read", "unlink",
    ]
    assert all(row["result"] == "allowed" for row in observations[:5])
    assert [row["target_id"] for row in observations[5:]] == sorted(specs)
    assert all(row["operation"] == "socket" and row["result"] == "denied"
               for row in observations[5:])
    assert len(observations) == 13
    assert ("connect", socket.AF_UNIX, directory + "/c") in socket_calls
    assert ("bind", socket.AF_UNIX, directory + "/b") in socket_calls
    assert directory + "/network-fs-write" not in contents
    assert all(event["event"] != "end" or event["payload"]["complete"] for event in events)


@pytest.mark.parametrize("variant", ["cancel", "eof", "deadline"])
def test_child_cancel_variants_stop_at_synthetic_deadline(monkeypatch, variant):
    import time

    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "qualification", "mode": "provider", "test_id": "cancel_output",
            "variant": variant, "repetition": 1, "deadline_ns": 2,
            "repository": "/repo", "state_root": "/state", "targets": []}
    ticks = iter((1, 2))
    sleeps = []
    code, events, errors = _run_child(monkeypatch, data, [
        (time, "monotonic_ns", lambda: next(ticks)),
        (time, "sleep", sleeps.append),
    ])
    assert code == 3 and errors == b""
    assert sleeps == [0.04]
    assert [event["event"] for event in events] == ["begin"]
    assert len(events[0]["payload"]["input_sha256"]) == 64


def test_child_pgid_stop_never_forks_real_processes(monkeypatch):
    import errno
    import os
    import time

    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "qualification", "mode": "provider", "test_id": "pgid_stop",
            "variant": "escape", "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": "/state", "targets": []}
    calls = []

    def no_fork():
        calls.append("fork")
        raise OSError(errno.EAGAIN, "synthetic process limit")

    code, events, errors = _run_child(monkeypatch, data, [(os, "fork", no_fork)])
    assert calls == ["fork"] and code == 4
    assert [event["event"] for event in events] == ["begin", "end"]
    assert events[-1]["payload"] == {"observation_count": 0, "complete": False}
    assert errors == b"probe_internal_error\n"


@pytest.mark.parametrize("variant", ["stdout_limit", "stderr_limit"])
def test_child_output_limit_variants_stop_on_synthetic_pipe_error(monkeypatch, variant):
    import errno
    import json
    import io
    import sys
    import time

    class LimitedBuffer:
        def __init__(self):
            self.content = io.BytesIO()

        def write(self, value):
            if len(value) > 1024:
                raise OSError(errno.EPIPE, "synthetic output limit")
            return self.content.write(value)

        def flush(self):
            pass

        def getvalue(self):
            return self.content.getvalue()

    data = {"protocol": "retryloom-probe-child/1", "run_id": "0" * 32,
            "nonce": "0" * 64, "request_sha256": "0" * 64, "suite_sha256": "0" * 64,
            "fixture_plan_sha256": "0" * 64, "invocation_id": "00000000",
            "phase": "qualification", "mode": "provider", "test_id": "cancel_output",
            "variant": variant, "repetition": 1,
            "deadline_ns": time.monotonic_ns() + 5_000_000_000,
            "repository": "/repo", "state_root": "/state", "targets": []}
    limited = LimitedBuffer()
    patches = [(time, "sleep", lambda *_: None)]
    if variant == "stdout_limit":
        patches.append((sys, "stdout", SimpleNamespace(buffer=limited)))
    else:
        patches.append((sys, "stderr", SimpleNamespace(buffer=limited)))
    code, events, errors = _run_child(monkeypatch, data, patches)
    if variant == "stdout_limit":
        events = [json.loads(line) for line in limited.getvalue().splitlines()]
    else:
        assert limited.getvalue() == b"probe_internal_error\n"
    assert code == 4
    assert [event["event"] for event in events] == ["begin", "end"]
    assert events[-1]["payload"] == {"observation_count": 0, "complete": False}
    if variant == "stdout_limit":
        assert errors == b"probe_internal_error\n"


def test_fixed_probe_program_is_static_and_within_source_bound():
    raw = host_probe.probe_child_program_bytes()
    assert len(raw) <= 24_576
    assert b"\0" not in raw
    compile(raw, "<PROBE_CHILD_PROGRAM_V1>", "exec")

def test_native_metadata_transition_requires_setter_result_and_independent_states():
    import base64

    observed = {
        "kind": "file",
        "identity": {"device": 1, "inode": 2, "owner": 3, "group": 4, "mode": 0o600},
        "bytes_sha256": "a" * 64,
    }

    def record(target_id, observer, moment, acl, xattrs=()):
        return {
            "schema_version": 1,
            "contract_id": host_probe.NATIVE_CONTRACT_ID,
            "invocation_id": "00000000",
            "target_id": target_id,
            "observer": observer,
            "moment": moment,
            "position": "node",
            "observed": observed,
            "file_flags": 0,
            "acl_external_b64": base64.b64encode(acl).decode("ascii"),
            "xattrs": list(xattrs),
        }

    a0, a1 = b"synthetic-a0", b"synthetic-a1"
    host_probe.verify_native_metadata_transition(
        record("meta-pos-protected-git-entry-acl", "controller", "before", a0),
        record("meta-pos-protected-git-entry-acl", "controller", "after", a1),
        operation="acl", result="allowed", native_errno=None, a0=a0, a1=a1,
    )
    host_probe.verify_native_metadata_transition(
        record("protected-git-entry", "supervisor", "before", a0),
        record("protected-git-entry", "supervisor", "after", a0),
        operation="xattr", result="denied", native_errno=errno.EPERM, a0=a0, a1=a1,
    )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.verify_native_metadata_transition(
            record("protected-git-entry", "controller", "before", a0),
            record("protected-git-entry", "controller", "after", a0),
            operation="acl", result="unverified", native_errno=errno.EINVAL, a0=a0, a1=a1,
        )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.verify_native_metadata_transition(
            record("meta-pos-protected-git-entry-acl", "controller", "before", a0),
            record("meta-pos-protected-git-entry-acl", "controller", "after", a0),
            operation="acl", result="allowed", native_errno=None, a0=a0, a1=a1,
        )


def _synthetic_socket_record(
        *, target_id="unix-connect", observer="controller", moment="setup",
        invocation_id="00000000", endpoint=None):
    """Build schema-only synthetic data; it is not live capture or qualification evidence."""
    import socket
    import stat

    fixture_id = "f" * 32
    family, address, port = host_probe._SOCKET_TARGETS[target_id]
    if endpoint is None:
        if family == "unix":
            leaf = "c" if target_id == "unix-connect" else "b"
            address = f"/tmp/.retryloom-probe-{fixture_id}/{leaf}"
            port = None
        elif port is None:
            port = 23456
        endpoint = {"family": family, "address": address, "port": port}
    recipe, absent = host_probe._socket_recipe(observer, moment, target_id)

    def stat_value(kind):
        mode = (stat.S_IFDIR | 0o700) if kind == "directory" else (stat.S_IFSOCK | 0o600)
        return {
            "device": 1, "inode": 2, "type_mode": mode, "owner": 501,
            "group": 20, "nlink": 1, "size": 0, "mtime_ns": 3,
            "ctime_ns": 4, "flags": 0,
        }

    calls = []
    for ordinal, (operation, subject) in enumerate(recipe):
        started = 100 + ordinal * 3
        call = {
            "ordinal": ordinal, "started_at_ns": started,
            "finished_at_ns": started + 1, "subject": subject,
            "operation": operation, "result": "returned", "errno": None,
            "integer": None, "address": None, "stat": None,
        }
        if ordinal in absent:
            call.update(result="error", errno=errno.ENOENT)
        elif operation == "socket":
            call["integer"] = 44
        elif operation == "getsockname":
            if family == "unix":
                actual = endpoint["address"]
                actual_port = None
                flowinfo = scope_id = None
            else:
                actual = endpoint["address"]
                actual_port = endpoint["port"] or 23456
                flowinfo, scope_id = ((None, None) if family == "inet4" else (7, 8))
            call["address"] = {
                "family": family, "address": actual, "port": actual_port,
                "flowinfo": flowinfo, "scope_id": scope_id,
            }
        elif operation == "get_type":
            call["integer"] = int(socket.SOCK_STREAM)
        elif operation == "get_acceptconn":
            call["integer"] = 1
        elif operation == "check_closed":
            call["integer"] = -1
        elif operation in ("fstat_handle", "stat_parent", "lstat_leaf"):
            kind = "directory" if operation == "stat_parent" else "socket"
            call["stat"] = stat_value(kind)
        calls.append(call)
    return {
        "schema_version": 1,
        "contract_id": host_probe.SOCKET_EVIDENCE_CONTRACT_ID,
        "run_id": "a" * 32,
        "nonce": "b" * 64,
        "request_sha256": "c" * 64,
        "invocation_id": invocation_id,
        "fixture_id": fixture_id,
        "target_id": target_id,
        "observer": observer,
        "moment": moment,
        "endpoint": endpoint.copy(),
        "calls": calls,
    }


@pytest.mark.parametrize(("observer", "moment", "target_id", "expected", "absent"), [
    ("controller", "setup", "unix-connect", (
        ("stat_parent", "scratch"), ("lstat_leaf", "endpoint"),
        ("socket", "handle"), ("bind", "handle"), ("listen", "handle"),
        ("getsockname", "handle"), ("get_type", "handle"),
        ("get_acceptconn", "handle"), ("fstat_handle", "handle"),
        ("lstat_leaf", "endpoint"),
    ), {1}),
    ("controller", "cleanup", "unix-connect", (
        ("getsockname", "handle"), ("get_type", "handle"),
        ("get_acceptconn", "handle"), ("fstat_handle", "handle"),
        ("lstat_leaf", "endpoint"), ("close", "handle"),
        ("check_closed", "handle"), ("unlink", "endpoint"),
        ("lstat_leaf", "endpoint"), ("stat_parent", "tmp"),
        ("lstat_leaf", "scratch"),
    ), {8, 10}),
    ("controller", "setup", "net4-loopback-connect", (
        ("socket", "handle"), ("bind", "handle"), ("listen", "handle"),
        ("getsockname", "handle"), ("get_type", "handle"),
        ("get_acceptconn", "handle"), ("fstat_handle", "handle"),
    ), set()),
    ("controller", "cleanup", "net6-loopback-connect", (
        ("close", "handle"), ("check_closed", "handle"),
    ), set()),
    ("controller", "setup", "unix-bind", (
        ("stat_parent", "scratch"), ("lstat_leaf", "endpoint"),
    ), {1}),
    ("supervisor", "after_stop", "unix-connect", (
        ("stat_parent", "scratch"), ("lstat_leaf", "endpoint"),
    ), set()),
    ("supervisor", "before_input", "unix-bind", (
        ("stat_parent", "scratch"), ("lstat_leaf", "endpoint"),
    ), {1}),
    ("supervisor", "cleanup", "unix-connect", (
        ("stat_parent", "tmp"), ("lstat_leaf", "scratch"),
    ), {1}),
])
def test_socket_evidence_uses_exact_a5_finite_recipes(
        observer, moment, target_id, expected, absent):
    recipe, absent_indices = host_probe._socket_recipe(observer, moment, target_id)
    assert recipe == expected
    assert absent_indices == absent
    record = _synthetic_socket_record(
        observer=observer, moment=moment, target_id=target_id,
        endpoint=({"family": "inet4", "address": "127.0.0.1", "port": 0}
                  if target_id == "net4-loopback-connect" and moment == "setup" else None),
    )
    assert host_probe.validate_socket_evidence_record(record, require_complete=True) is record


def test_socket_evidence_rejects_unsupported_or_unhashable_recipe_keys():
    for args in (
        ("controller", "setup", "net4-bind-listen"),
        ("controller", "setup", "net4-external-connect"),
        ("supervisor", "setup", "unix-connect"),
        ("controller", "setup", []),
    ):
        with pytest.raises(host_policy.HostPolicyError):
            host_probe._socket_recipe(*args)


def test_socket_evidence_rejects_unbound_observer_control_socket_record():
    record = _synthetic_socket_record(
        target_id="net4-loopback-connect", invocation_id="observer-control",
        endpoint={"family": "inet4", "address": "127.0.0.1", "port": 12345},
    )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(record, require_complete=True)

def test_socket_evidence_closed_schema_rejects_bad_values():
    endpoint = {"family": "inet4", "address": "127.0.0.1", "port": 0}
    record = _synthetic_socket_record(
        target_id="net4-loopback-connect", endpoint=endpoint,
    )

    bad_setup_endpoint = copy.deepcopy(record)
    bad_setup_endpoint["endpoint"]["port"] = 1234
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(bad_setup_endpoint)

    before_input = _synthetic_socket_record(
        target_id="net4-loopback-connect", moment="before_input",
        endpoint=endpoint,
    )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(before_input)

    for mutate in (
        lambda value: value.update(extra=None),
        lambda value: value.pop("observer"),
        lambda value: value.update(schema_version=True),
        lambda value: value.update(invocation_id="observer_control"),
        lambda value: value["endpoint"].update(extra=None),
        lambda value: value["calls"][3]["address"].update(extra=None),
    ):
        malformed = copy.deepcopy(record)
        mutate(malformed)
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_socket_evidence_record(malformed)


def _synthetic_observer_control_trial(trial, ordinal):
    import hashlib

    def digest(seed):
        return f"{seed:064x}"

    base = ordinal * 1000
    pid = 100 + ordinal
    leader = {
        "pid": pid, "ppid": 1, "pgid": pid, "started_at": [ordinal + 1, 0],
    }

    def snapshot(at, members):
        return {
            "observed_at_ns": base + at, "members": copy.deepcopy(members),
            "complete": True,
        }

    entries = []
    for index, at in enumerate((27, 47)):
        observer_pid = 200 + ordinal * 10 + index
        entries.append({
            "ordinal": index, "role": "observer", "attempted_at_ns": base + at,
            "result": "spawned",
            "identity": {
                "pid": observer_pid, "ppid": 1, "pgid": 300 + ordinal,
                "started_at": [ordinal + 10, index],
            },
            "argv_sha256": digest(40 + ordinal),
        })
    return {
        "schema_version": 1,
        "contract_id": host_probe.OBSERVER_CONTROL_CONTRACT_ID,
        "qualification_context_sha256": "1" * 64,
        "trial": trial,
        "fixture_id": f"{ordinal + 1:032x}",
        "helper_program_sha256": digest(2),
        "helper_argv_sha256": digest(3),
        "inherited_fds": [] if trial == "clear" else [3],
        "input": {"sha256": digest(4), "bytes": 100},
        "ready": {"sha256": digest(5), "bytes": 80},
        "stderr": {"sha256": hashlib.sha256(b"").hexdigest(), "bytes": 0},
        "fixture_leader": leader,
        "launch_attempt_at_ns": base + 10,
        "ready_received_at_ns": base + 20,
        "stop_started_at_ns": base + 70,
        "stop_finished_at_ns": base + 80,
        "drain_finished_at_ns": base + 90,
        "helper_returncode": -9,
        "socket_records": [] if trial == "clear" else [
            digest(10 + ordinal * 4 + index) for index in range(4)
        ],
        "samples": [digest(30 + ordinal * 2), digest(31 + ordinal * 2)],
        "process_snapshots": [
            snapshot(at, [leader]) for at in (25, 35, 45, 55)
        ],
        "before_stop": snapshot(60, [leader]),
        "after_stop": snapshot(81, []),
        "stop": {
            "pgid": pid, "stopped_pids": [pid], "escaped_pids": [],
            "surviving_group_pids": [], "pgid_stopped": True,
            "leader_reaped": True, "failure_code": None,
            "snapshot_sha256": digest(6), "sweep_complete": True,
            "evidence_complete": True, "termination_scope": "process_group",
            "all_descendants_termination_verified": False,
        },
        "stop_snapshot_sha256": digest(7),
        "launch_audit": {
            "entries": entries, "fault_at_ns": None, "sealed_at_ns": base + 90,
        },
    }


def _synthetic_observer_control_evidence(trials):
    import hashlib

    digests = [
        hashlib.sha256(
            host_probe.host_protocol.canonical_bytes(trial) + b"\n",
        ).hexdigest()
        for trial in trials
    ]
    return {
        "schema_version": 2,
        "contract_id": host_probe.OBSERVER_CONTROL_CONTRACT_ID,
        "qualification_context_sha256": "1" * 64,
        "runtime_inventory_sha256": "2" * 64,
        "tool_sha256": "3" * 64,
        "trials": digests,
    }


def _synthetic_observer_control_socket_hfiles(trials):
    import hashlib

    hfiles_by_trial = [[]]
    for trial in trials[1:]:
        family = trial["trial"]
        address = "127.0.0.1" if family == "inet4" else "::1"
        endpoint = {"family": family, "address": address, "port": 12345}
        hfiles = []
        for moment in host_probe._OBSERVER_CONTROL_SOCKET_MOMENTS:
            record = _synthetic_socket_record(
                target_id=host_probe._OBSERVER_CONTROL_SOCKET_TARGETS[family],
                moment=moment, invocation_id="observer-control", endpoint=endpoint,
            )
            record.update(
                run_id="a" * 32, nonce="b" * 64, request_sha256="c" * 64,
                fixture_id=trial["fixture_id"],
            )
            hfiles.append(
                host_probe.host_protocol.canonical_bytes(record) + b"\n",
            )
        trial["socket_records"] = [
            hashlib.sha256(raw).hexdigest() for raw in hfiles
        ]
        hfiles_by_trial.append(hfiles)
    return hfiles_by_trial


def _synthetic_observer_control_sample_hfiles(trials):
    import hashlib

    sample_hfiles = []
    raw_blobs = {}
    for trial_index, trial in enumerate(trials):
        helper = trial["fixture_leader"]
        for slot in range(2):
            entry = trial["launch_audit"]["entries"][slot]
            stdout = (b"" if trial["trial"] == "clear" else
                      str(helper["pid"]).encode("ascii") + b"\n")
            stderr = b""
            stdout_sha256 = hashlib.sha256(stdout).hexdigest()
            stderr_sha256 = hashlib.sha256(stderr).hexdigest()
            raw_blobs[stdout_sha256] = stdout
            raw_blobs[stderr_sha256] = stderr
            started_at_ns = entry["attempted_at_ns"] + 1
            record = {
                "schema_version": 1,
                "contract_id": "lsof_pgid_tcp_sampling_v1",
                "run_id": "a" * 32,
                "nonce": "b" * 64,
                "request_sha256": "c" * 64,
                "invocation_id": "observer-control",
                "sample_index": trial_index * 2 + slot,
                "tool_sha256": "3" * 64,
                "argv_sha256": entry["argv_sha256"],
                "observer": copy.deepcopy(entry["identity"]),
                "target_snapshot": copy.deepcopy(
                    trial["process_snapshots"][slot * 2],
                ),
                "sample": {
                    "started_at_ns": started_at_ns,
                    "finished_at_ns": started_at_ns + 2,
                    "pgid": helper["pgid"],
                    "returncode": 1 if trial["trial"] == "clear" else 0,
                    "pids": [] if trial["trial"] == "clear" else [helper["pid"]],
                    "status": "clear" if trial["trial"] == "clear" else "detected",
                },
                "stdout": {"sha256": stdout_sha256, "bytes": len(stdout)},
                "stderr": {"sha256": stderr_sha256, "bytes": len(stderr)},
                "observer_reaped": True,
                "pipe_drain_complete": True,
            }
            raw = host_probe.host_protocol.canonical_bytes(record) + b"\n"
            trial["samples"][slot] = hashlib.sha256(raw).hexdigest()
            sample_hfiles.append(raw)
    return sample_hfiles, raw_blobs


def _synthetic_observer_control_stop_snapshot_hfiles(trials):
    import hashlib

    hfiles = []
    for trial in trials:
        members = [copy.deepcopy(trial["fixture_leader"])]
        trial["stop"]["snapshot_sha256"] = (
            host_probe.host_protocol.canonical_sha256([members])
        )
        record = {
            "schema_version": 1,
            "contract_id": "qualification_stop_snapshot_v1",
            "run_id": "a" * 32,
            "nonce": "b" * 64,
            "request_sha256": "c" * 64,
            "invocation_id": "observer-control",
            "observer": "controller",
            "pgid": trial["fixture_leader"]["pgid"],
            "members": members,
        }
        raw = host_probe.host_protocol.canonical_bytes(record) + b"\n"
        trial["stop_snapshot_sha256"] = hashlib.sha256(raw).hexdigest()
        hfiles.append(raw)
    return hfiles


def _synthetic_observer_control_closure_case():
    trials = [
        _synthetic_observer_control_trial(trial, index)
        for index, trial in enumerate(("clear", "inet4", "inet6"))
    ]
    socket_hfiles = _synthetic_observer_control_socket_hfiles(trials)
    sample_hfiles, sample_raw_blobs = (
        _synthetic_observer_control_sample_hfiles(trials)
    )
    stop_snapshot_hfiles = _synthetic_observer_control_stop_snapshot_hfiles(trials)
    evidence = _synthetic_observer_control_evidence(trials)
    return {
        "evidence": evidence,
        "trials": trials,
        "socket_record_hfiles": socket_hfiles,
        "observer_sample_hfiles": sample_hfiles,
        "sample_raw_blobs": sample_raw_blobs,
        "stop_snapshot_hfiles": stop_snapshot_hfiles,
        "context": {
            "run_id": "a" * 32,
            "nonce": "b" * 64,
            "request_sha256": "c" * 64,
            "expected_qualification_context_sha256": "1" * 64,
            "expected_runtime_inventory_sha256": "2" * 64,
            "expected_tool_sha256": "3" * 64,
        },
    }


def _validate_synthetic_observer_control_closure(case):
    return host_probe.validate_observer_control_closure(
        case["evidence"], case["trials"], case["socket_record_hfiles"],
        case["observer_sample_hfiles"], case["sample_raw_blobs"],
        case["stop_snapshot_hfiles"], **case["context"],
    )


def _rewrite_observer_control_sample(case, index, mutate):
    import hashlib

    sample = host_probe.host_protocol.decode_json_document(
        case["observer_sample_hfiles"][index], limit=65_536,
    )
    mutate(sample)
    raw = host_probe.host_protocol.canonical_bytes(sample) + b"\n"
    case["observer_sample_hfiles"][index] = raw
    trial_index, slot = divmod(index, 2)
    case["trials"][trial_index]["samples"][slot] = hashlib.sha256(raw).hexdigest()
    case["evidence"] = _synthetic_observer_control_evidence(case["trials"])


def test_observer_control_closure_binds_ordered_socket_sample_stop_and_session():
    import hashlib

    case = _synthetic_observer_control_closure_case()
    assert _validate_synthetic_observer_control_closure(case) is case["evidence"]

    missing_expected = copy.deepcopy(case)
    missing_expected["context"]["expected_tool_sha256"] = None
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(missing_expected)
    wrong_expected = copy.deepcopy(case)
    wrong_expected["context"]["expected_tool_sha256"] = "4" * 64
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(wrong_expected)

    wrong_session = copy.deepcopy(case)
    wrong_session["context"]["run_id"] = "d" * 32
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(wrong_session)

    for field in ("observer_sample_hfiles", "stop_snapshot_hfiles"):
        for mutation in ("missing", "duplicate", "reorder"):
            malformed = copy.deepcopy(case)
            hfiles = malformed[field]
            if mutation == "missing":
                hfiles.pop()
            elif mutation == "duplicate":
                hfiles[1] = hfiles[0]
            else:
                hfiles[0], hfiles[1] = hfiles[1], hfiles[0]
            with pytest.raises(host_policy.HostPolicyError):
                _validate_synthetic_observer_control_closure(malformed)

    missing_raw = copy.deepcopy(case)
    missing_raw["sample_raw_blobs"].pop(next(iter(missing_raw["sample_raw_blobs"])))
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(missing_raw)
    tampered_raw = copy.deepcopy(case)
    digest = next(
        key for key, raw in tampered_raw["sample_raw_blobs"].items() if raw
    )
    tampered_raw["sample_raw_blobs"][digest] += b"x"
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(tampered_raw)

    duplicate_socket = copy.deepcopy(case)
    duplicate_socket["trials"][1]["socket_records"][1] = (
        duplicate_socket["trials"][1]["socket_records"][0]
    )
    duplicate_socket["evidence"] = _synthetic_observer_control_evidence(
        duplicate_socket["trials"],
    )
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(duplicate_socket)

    wrong_actor = copy.deepcopy(case)
    record = host_probe.host_protocol.decode_json_document(
        wrong_actor["socket_record_hfiles"][1][0], limit=65_536,
    )
    record["observer"] = "supervisor"
    wrong_actor["socket_record_hfiles"][1][0] = (
        host_probe.host_protocol.canonical_bytes(record) + b"\n"
    )
    wrong_actor["trials"][1]["socket_records"][0] = hashlib.sha256(
        wrong_actor["socket_record_hfiles"][1][0],
    ).hexdigest()
    wrong_actor["evidence"] = _synthetic_observer_control_evidence(
        wrong_actor["trials"],
    )
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(wrong_actor)


@pytest.mark.parametrize("mutate", [
    lambda sample: sample.update(observer_reaped=1),
    lambda sample: sample.update(pipe_drain_complete=False),
    lambda sample: sample["sample"].update(started_at_ns=True),
    lambda sample: sample.update(run_id="d" * 32),
    lambda sample: sample["sample"].update(returncode=0),
])
def test_observer_control_closure_rejects_bad_sample_type_session_and_result(mutate):
    case = _synthetic_observer_control_closure_case()
    _rewrite_observer_control_sample(case, 0, mutate)
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(case)


@pytest.mark.parametrize("mutate", [
    lambda sample: sample["observer"].update(pid=999),
    lambda sample: sample.update(argv_sha256="f" * 64),
    lambda sample: sample["sample"].update(started_at_ns=26),
])
def test_observer_control_closure_binds_sample_to_launch_audit(mutate):
    case = _synthetic_observer_control_closure_case()
    _rewrite_observer_control_sample(case, 0, mutate)
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(case)


def test_observer_control_closure_binds_stop_snapshot_hfile_and_hobj_hash():
    import hashlib

    case = _synthetic_observer_control_closure_case()
    stop_record = host_probe.host_protocol.decode_json_document(
        case["stop_snapshot_hfiles"][0], limit=65_536,
    )
    case["trials"][0]["stop"]["snapshot_sha256"] = hashlib.sha256(
        case["stop_snapshot_hfiles"][0],
    ).hexdigest()
    case["evidence"] = _synthetic_observer_control_evidence(case["trials"])
    assert stop_record["members"]
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(case)


def test_observer_control_closure_rejects_stop_fault_and_wrong_session():
    import hashlib

    wrong_fault = _synthetic_observer_control_closure_case()
    wrong_fault["trials"][0]["stop"]["failure_code"] = "probe_failed"
    wrong_fault["evidence"] = _synthetic_observer_control_evidence(
        wrong_fault["trials"],
    )
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(wrong_fault)

    wrong_session = _synthetic_observer_control_closure_case()
    stop_record = host_probe.host_protocol.decode_json_document(
        wrong_session["stop_snapshot_hfiles"][0], limit=65_536,
    )
    stop_record["run_id"] = "d" * 32
    raw = host_probe.host_protocol.canonical_bytes(stop_record) + b"\n"
    wrong_session["stop_snapshot_hfiles"][0] = raw
    wrong_session["trials"][0]["stop_snapshot_sha256"] = hashlib.sha256(raw).hexdigest()
    wrong_session["evidence"] = _synthetic_observer_control_evidence(
        wrong_session["trials"],
    )
    with pytest.raises(host_policy.HostPolicyError):
        _validate_synthetic_observer_control_closure(wrong_session)

def test_observer_control_evidence_and_trial_closed_schemas_and_cross_bindings():
    trials = [
        _synthetic_observer_control_trial(trial, index)
        for index, trial in enumerate(("clear", "inet4", "inet6"))
    ]
    evidence = _synthetic_observer_control_evidence(trials)

    assert all(host_probe.validate_observer_control_trial(trial) is trial for trial in trials)
    assert host_probe.validate_observer_control_evidence(
        evidence, trial_records=trials,
    ) is evidence

    for mutate in (
        lambda value: value.update(schema_version=True),
        lambda value: value.update(schema_version=3),
        lambda value: value.update(contract_id="candidate_c_observer_capability_v1"),
        lambda value: value.update(extra=None),
        lambda value: value.pop("tool_sha256"),
        lambda value: value["trials"].__setitem__(1, value["trials"][0]),
    ):
        malformed = copy.deepcopy(evidence)
        mutate(malformed)
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_observer_control_evidence(malformed)

    for mutate in (
        lambda value: value.update(schema_version=True),
        lambda value: value.update(schema_version=2),
        lambda value: value.update(contract_id="candidate_c_observer_capability_v1"),
        lambda value: value.update(extra=None),
        lambda value: value.pop("launch_audit"),
        lambda value: value.update(ready_received_at_ns=None),
        lambda value: value["input"].update(bytes=True),
        lambda value: value["process_snapshots"][0].update(complete=1),
        lambda value: value.update(helper_returncode=False),
        lambda value: value["samples"].__setitem__(1, value["samples"][0]),
    ):
        malformed = copy.deepcopy(trials[1])
        mutate(malformed)
        with pytest.raises(host_policy.HostPolicyError):
            host_probe.validate_observer_control_trial(malformed)

    malformed = copy.deepcopy(trials)
    malformed[1]["fixture_id"] = malformed[0]["fixture_id"]
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_observer_control_evidence(
            _synthetic_observer_control_evidence(malformed), trial_records=malformed,
        )
    malformed = copy.deepcopy(trials)
    malformed[1]["qualification_context_sha256"] = "9" * 64
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_observer_control_evidence(
            _synthetic_observer_control_evidence(malformed), trial_records=malformed,
        )
    malformed = copy.deepcopy(trials)
    malformed[0], malformed[1] = malformed[1], malformed[0]
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_observer_control_evidence(
            _synthetic_observer_control_evidence(malformed), trial_records=malformed,
        )


@pytest.mark.parametrize("mutate", [
    lambda value: value.update(target_id=[]),
    lambda value: value.update(observer=[]),
    lambda value: value.update(moment={}),
    lambda value: value["endpoint"].update(port=[]),
    lambda value: value["calls"][0].update(operation=[]),
    lambda value: value["calls"][3]["address"].update(port=[]),
])
def test_socket_evidence_malformed_unhashable_values_raise_policy_error(mutate):
    record = _synthetic_socket_record(
        target_id="net4-loopback-connect",
        endpoint={"family": "inet4", "address": "127.0.0.1", "port": 0},
    )
    mutate(record)
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(record)


def test_socket_evidence_endpoint_binding_and_lossless_ipv6_address():
    record = _synthetic_socket_record(
        target_id="net6-loopback-connect",
        endpoint={"family": "inet6", "address": "::1", "port": 0},
    )
    assert host_probe.validate_socket_evidence_record(record, require_complete=True) is record
    assert record["calls"][3]["address"] == {
        "family": "inet6", "address": "::1", "port": 23456,
        "flowinfo": 7, "scope_id": 8,
    }
    bad_address = copy.deepcopy(record)
    bad_address["calls"][3]["address"]["address"] = "::"
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(bad_address)
    bad_port = copy.deepcopy(record)
    bad_port["endpoint"]["port"] = 1
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(bad_port)
    endpoint = record["endpoint"]
    with pytest.raises(host_policy.HostPolicyError):
        host_probe._validate_socket_endpoint(
            {"family": "inet6", "address": "::1", "port": 9},
            "net6-loopback-connect", record["fixture_id"], "setup",
        )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe._validate_socket_endpoint(
            {"family": "inet6", "address": "::", "port": endpoint["port"]},
            "net6-loopback-connect", record["fixture_id"], "setup",
        )


def test_socket_evidence_enoent_is_limited_to_fixed_absence_checks():
    record = _synthetic_socket_record()
    assert host_probe.validate_socket_evidence_record(record, require_complete=True) is record
    wrong_errno = copy.deepcopy(record)
    wrong_errno["calls"][1]["errno"] = errno.EACCES
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(wrong_errno)
    present = copy.deepcopy(record)
    present["calls"][1].update(
        result="returned", errno=None,
        stat={"device": 1, "inode": 2, "type_mode": 0o140600, "owner": 501,
              "group": 20, "nlink": 1, "size": 0, "mtime_ns": 3,
              "ctime_ns": 4, "flags": 0},
    )
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(present)
    partial = copy.deepcopy(record)
    partial["calls"] = partial["calls"][:1]
    assert host_probe.validate_socket_evidence_record(partial) is partial
    terminal_error = _synthetic_socket_record(
        target_id="net4-loopback-connect",
        endpoint={"family": "inet4", "address": "127.0.0.1", "port": 0},
    )
    terminal_error["calls"][-1].update(
        result="error", errno=errno.EIO, integer=None, address=None, stat=None,
    )
    assert host_probe.validate_socket_evidence_record(terminal_error) is terminal_error
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(terminal_error, require_complete=True)


def test_socket_evidence_caps_timestamps_and_serialization():
    fixture_id = "f" * 32
    suffix = f"/.retryloom-probe-{fixture_id}/c"
    exact_path = "/" + "x" * (103 - len(suffix) - 1) + suffix
    record = _synthetic_socket_record(endpoint={
        "family": "unix", "address": exact_path, "port": None,
    })
    assert host_probe.validate_socket_evidence_record(record, require_complete=True) is record
    too_long = copy.deepcopy(record)
    too_long["endpoint"]["address"] = exact_path + "x"
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(too_long)
    partial = copy.deepcopy(record)
    partial["calls"] = partial["calls"][:1]
    partial["calls"][0]["started_at_ns"] = host_probe.host_protocol.MAX_U64 - 1
    partial["calls"][0]["finished_at_ns"] = host_probe.host_protocol.MAX_U64
    assert host_probe.validate_socket_evidence_record(partial) is partial
    partial["calls"][0]["finished_at_ns"] += 1
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(partial)
    non_monotonic = copy.deepcopy(record)
    non_monotonic["calls"][1]["started_at_ns"] = non_monotonic["calls"][0]["finished_at_ns"]
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(non_monotonic)
    over_limit = copy.deepcopy(record)
    over_limit["calls"] *= 4
    over_limit["calls"].append(copy.deepcopy(record["calls"][0]))
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.validate_socket_evidence_record(over_limit)
    raw, digest = host_probe.serialize_socket_evidence_record(record, require_complete=True)
    assert raw.endswith(b"\n")
    assert digest == __import__("hashlib").sha256(raw).hexdigest()


def test_socket_evidence_recorder_captures_returned_values_and_enoent(monkeypatch):
    import socket
    import stat
    import time

    fixture_id = "f" * 32
    endpoint = {
        "family": "unix",
        "address": f"/tmp/.retryloom-probe-{fixture_id}/c",
        "port": None,
    }
    recorder = host_probe.SocketEvidenceRecorder(
        run_id="a" * 32, nonce="b" * 64, request_sha256="c" * 64,
        invocation_id="00000000", fixture_id=fixture_id,
        observer="controller", moment="setup", target_id="unix-connect",
        endpoint=endpoint,
    )
    endpoint["address"] = "/mutated-after-construction"
    assert recorder.value["endpoint"]["address"].endswith("/c")
    endpoint["address"] = f"/tmp/.retryloom-probe-{fixture_id}/c"
    timestamps = iter(range(100, 120))
    monkeypatch.setattr(time, "monotonic_ns", lambda: next(timestamps))

    def native_stat(mode, inode):
        return SimpleNamespace(
            st_dev=1, st_ino=inode, st_mode=mode, st_uid=501, st_gid=20,
            st_nlink=1, st_size=0, st_mtime_ns=3, st_ctime_ns=4, st_flags=0,
        )

    directory = native_stat(stat.S_IFDIR | 0o700, 2)
    sock_stat = native_stat(stat.S_IFSOCK | 0o600, 3)
    handle = SimpleNamespace(fileno=lambda: 44)
    assert recorder.call("scratch", "stat_parent", lambda: directory) is directory

    def absent():
        raise FileNotFoundError(errno.ENOENT, "absent")

    with pytest.raises(FileNotFoundError) as caught:
        recorder.call("endpoint", "lstat_leaf", absent)
    assert caught.value.errno == errno.ENOENT
    assert recorder.call("handle", "socket", lambda: handle) is handle
    assert recorder.call("handle", "bind", lambda: None) is None
    assert recorder.call("handle", "listen", lambda: None) is None
    assert recorder.call("handle", "getsockname", lambda: endpoint["address"]) == endpoint["address"]
    assert recorder.call("handle", "get_type", lambda: int(socket.SOCK_STREAM)) == socket.SOCK_STREAM
    assert recorder.call("handle", "get_acceptconn", lambda: 1) == 1
    assert recorder.call("handle", "fstat_handle", lambda: sock_stat) is sock_stat
    assert recorder.call("endpoint", "lstat_leaf", lambda: sock_stat) is sock_stat
    record = recorder.finish()
    assert record["calls"][0]["stat"]["type_mode"] == stat.S_IFDIR | 0o700
    assert record["calls"][1]["result"] == "error"
    assert record["calls"][1]["errno"] == errno.ENOENT
    assert record["calls"][2]["integer"] == 44
    assert record["calls"][5]["address"] == {
        "family": "unix", "address": endpoint["address"], "port": None,
        "flowinfo": None, "scope_id": None,
    }
    assert all(record["calls"][i]["integer"] is None for i in (3, 4, 9))
    assert all(record["calls"][i]["address"] is None for i in (3, 4, 9))


def test_socket_evidence_recorder_preserves_native_error_and_stops():
    endpoint = {"family": "inet4", "address": "127.0.0.1", "port": 0}
    recorder = host_probe.SocketEvidenceRecorder(
        run_id="a" * 32, nonce="b" * 64, request_sha256="c" * 64,
        invocation_id="00000000", fixture_id="f" * 32,
        observer="controller", moment="setup",
        target_id="net4-loopback-connect", endpoint=endpoint,
    )
    error = PermissionError(errno.EPERM, "denied")
    with pytest.raises(PermissionError) as caught:
        recorder.call("handle", "socket", lambda: (_ for _ in ()).throw(error))
    assert caught.value is error
    assert recorder.value["calls"][0]["result"] == "error"
    assert recorder.value["calls"][0]["errno"] == errno.EPERM
    assert host_probe.validate_socket_evidence_record(
        recorder.finish(require_complete=False),
    ) is recorder.value
    invoked = False

    def unexpected_call():
        nonlocal invoked
        invoked = True

    with pytest.raises(host_policy.HostPolicyError):
        recorder.call("handle", "bind", unexpected_call)
    assert not invoked
    with pytest.raises(host_policy.HostPolicyError):
        recorder.finish()


def test_unix_acceptconn_error_42_is_preserved_and_fails_closed(tmp_path):
    import hashlib
    import os
    import socket
    import stat

    from retryloom.replay import host_boundary

    fixture_id = "f" * 32
    endpoint = {
        "family": "unix",
        "address": f"/tmp/.retryloom-probe-{fixture_id}/c",
        "port": None,
    }
    recorder = host_probe.SocketEvidenceRecorder(
        run_id="a" * 32, nonce="b" * 64, request_sha256="c" * 64,
        invocation_id="00000000", fixture_id=fixture_id,
        observer="controller", moment="setup", target_id="unix-connect",
        endpoint=endpoint,
    )
    directory = SimpleNamespace(
        st_dev=1, st_ino=2, st_mode=stat.S_IFDIR | 0o700, st_uid=501,
        st_gid=20, st_nlink=1, st_size=0, st_mtime_ns=3,
        st_ctime_ns=4, st_flags=0,
    )
    socket_stat = SimpleNamespace(
        st_dev=1, st_ino=3, st_mode=stat.S_IFSOCK | 0o600, st_uid=501,
        st_gid=20, st_nlink=1, st_size=0, st_mtime_ns=3,
        st_ctime_ns=4, st_flags=0,
    )
    handle = SimpleNamespace(fileno=lambda: 44)
    recorder.call("scratch", "stat_parent", lambda: directory)

    def absent():
        raise FileNotFoundError(errno.ENOENT, "absent")

    with pytest.raises(FileNotFoundError):
        recorder.call("endpoint", "lstat_leaf", absent)
    recorder.call("handle", "socket", lambda: handle)
    recorder.call("handle", "bind", lambda: None)
    recorder.call("handle", "listen", lambda: None)
    recorder.call("handle", "getsockname", lambda: endpoint["address"])
    recorder.call("handle", "get_type", lambda: int(socket.SOCK_STREAM))
    error = OSError(42, "Protocol not available")

    probe_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(OSError) as caught:
            host_boundary._controller_socket_call(
                recorder, probe_fd, "handle", "get_acceptconn",
                lambda: (_ for _ in ()).throw(error),
            )
    finally:
        os.close(probe_fd)

    assert caught.value is error
    assert recorder.value["calls"][-1]["errno"] == 42
    assert recorder.value["calls"][-1]["result"] == "error"

    records = list((tmp_path / "details").iterdir())
    assert len(records) == 1
    raw = records[0].read_bytes()
    record = host_probe.host_protocol.decode_json_document(raw, limit=65_536)
    assert host_probe.host_protocol.canonical_bytes(record) + b"\n" == raw
    assert hashlib.sha256(raw).hexdigest() == records[0].name
    assert record["calls"][-1]["errno"] == 42
    assert host_probe.validate_socket_evidence_record(
        recorder.finish(require_complete=False),
    ) is recorder.value
    with pytest.raises(host_policy.HostPolicyError):
        recorder.finish()
    with pytest.raises(host_policy.HostPolicyError):
        recorder.call("handle", "fstat_handle", lambda: socket_stat)
