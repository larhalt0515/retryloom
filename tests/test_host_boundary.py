"""Synthetic tests for the controller-side host transport and boundary.

These drive ``HostSupervisorTransport`` against a real spawned supervisor
process (the stage-1 supervisor loop) with a non-secret synthetic child.  The
native Codex CLI, credentials, provider dispatch and ``replay --execute`` are
never used.  The happy path (child spawn, snapshot, stop) requires macOS
libproc and is skipped elsewhere.
"""
import hashlib
import os
import stat
import sys

import pytest

from retryloom.replay import host_protocol
from retryloom.replay.host_boundary import (
    HostSupervisedBoundary,
    HostSupervisorTransport,
)

RUN_ID = "0123456789abcdef0123456789abcdef"
PROMPT = b"print('hello')\n"
STATE_NAMES = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")


def _digest(char):
    return char * 64


def _make_layout(tmp_path):
    parent = tmp_path / "case"
    parent.mkdir()
    root = parent / "retryloom-replay-0001"
    root.mkdir(mode=0o700)
    repository = root / "repository"
    repository.mkdir(mode=0o700)
    for name in STATE_NAMES:
        (root / name).mkdir(mode=0o700)
    private = {root, repository, *(root / name for name in STATE_NAMES)}
    paths = sorted(private | {parent}, key=str)

    def identity(path):
        info = os.lstat(path)
        return {"path": str(path), "device": info.st_dev, "inode": info.st_ino,
                "owner": info.st_uid, "mode": stat.S_IMODE(info.st_mode)}

    return {
        "kind": "measured_run", "repository": str(repository), "state_root": str(root),
        "fixed_path": "/usr/bin:/bin",
        "identities": [identity(path) for path in paths],
    }


def _request(layout):
    value = {
        "schema_version": 1, "operation": "run",
        "contract_id": "host_supervised_pgid_v1",
        "source_identity_sha256": _digest("1"), "deployment_sha256": _digest("2"),
        "supervisor_manifest_sha256": _digest("3"),
        "runtime_inventory_sha256": _digest("4"), "policy_sha256": _digest("5"),
        "layout": layout,
        "layout_identity_sha256": host_protocol.layout_identity_sha256(layout),
        "model": "gpt-5-codex", "auth_names": ["CODEX_API_KEY"],
        "host_auth_opt_in": True, "timeout_ns": 1_800_000_000_000, "seed": 17,
        "task_sha256": _digest("6"),
        "prompt_sha256": hashlib.sha256(PROMPT).hexdigest(),
        "prompt_bytes": len(PROMPT), "check_id": None, "check_argv_sha256": None,
        "input_binding_sha256": _digest("7"),
    }
    return host_protocol.validate_request(value)


def _supervisor_launcher():
    # The supervisor must be launched as a separate process; this launcher
    # calls run_supervisor with a synthetic child and a fixed probe.
    return (
        "import sys; sys.path.insert(0, 'src'); "
        "from retryloom.replay import host_supervisor as hs; "
        "hs.run_supervisor(stdin=sys.stdin.buffer, stdout=sys.stdout.buffer, "
        "implementation_version='1.0.0', "
        "child_argv=[sys.executable, '-B', '-c', "
        "'import sys; sys.stdout.write(sys.stdin.read())'], "
        "timeout_ns=60_000_000_000, "
        "probe=lambda req: 'a' * 64)"
    )


def _transport(tmp_path):
    return HostSupervisorTransport(
        supervisor_argv=[sys.executable, "-B", "-c", _supervisor_launcher()],
        child_argv=[sys.executable, "-B", "-c",
                    "import sys; sys.stdout.write(sys.stdin.read())"],
        implementation_version="1.0.0",
        timeout_ns=60_000_000_000,
        probe=lambda _req: _digest("a"),
    )


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_transport_prepare_and_execute_completes(tmp_path):
    request = _request(_make_layout(tmp_path))
    transport = _transport(tmp_path)
    try:
        prepared = transport.prepare(request)
        boundary = HostSupervisedBoundary(transport)
        expected = host_protocol.request_sha256_for(request, prepared.run_id, prepared.nonce)
        boundary.require_execution_ready(prepared, expected_request_sha256=expected)
        outcome = transport.execute(prepared, PROMPT)
        assert outcome.status == "completed"
        assert outcome.reason_code == "completed"
        assert outcome.child_returncode == 0
        assert outcome.authentication_passed is None
    finally:
        transport.close()


def test_boundary_rejects_mismatched_request_hash(tmp_path):
    request = _request(_make_layout(tmp_path))
    transport = _transport(tmp_path)
    try:
        prepared = transport.prepare(request)
        boundary = HostSupervisedBoundary(transport)
        with pytest.raises(host_protocol.ProtocolError, match="request"):
            boundary.require_execution_ready(prepared, expected_request_sha256=_digest("f"))
    finally:
        transport.close()


def test_lease_cannot_be_reused(tmp_path):
    request = _request(_make_layout(tmp_path))
    transport = _transport(tmp_path)
    try:
        prepared = transport.prepare(request)
        transport.execute(prepared, PROMPT)
        with pytest.raises(host_protocol.ProtocolError, match="lease"):
            transport.execute(prepared, PROMPT)
    finally:
        transport.close()


def test_transport_requires_host_boundary_supervisor(tmp_path):
    with pytest.raises(host_protocol.ProtocolError, match="transport"):
        HostSupervisedBoundary(None)  # type: ignore[arg-type]
