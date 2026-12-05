"""Synthetic tests for the supervisor-side stage-1 IPC loop.

These drive ``run_supervisor`` in-process with a non-secret synthetic child.
The native Codex CLI, credentials, provider dispatch and ``replay --execute``
are never used.  The happy path (child spawn, snapshot, stop) requires macOS
libproc and is skipped elsewhere.
"""
import base64
import hashlib
import io
import json
import os
import stat
import sys
import time
from types import SimpleNamespace

import pytest

from retryloom.replay import host_protocol
from retryloom.replay import host_supervisor

RUN_ID = "0123456789abcdef0123456789abcdef"
NONCE = "f" * 64
PROMPT = b"print('hello')\n"
STATE_NAMES = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")


def _digest(char):
    return char * 64


def _probe_receipt(request, run_id, request_sha256, *, statuses=None):
    statuses = statuses or {}
    return {
        "schema_version": 1, "scope": "offline_host_policy_probe",
        "request_sha256": request_sha256,
        "deployment_sha256": request.deployment_sha256,
        "policy_sha256": request.policy_sha256,
        "runtime_inventory_sha256": request.runtime_inventory_sha256,
        "layout_identity_sha256": request.layout_identity_sha256,
        "probe_suite_sha256": host_protocol.probe_suite_sha256(),
        "run_id": run_id,
        "results": [
            {"test_id": test_id, "status": statuses.get(test_id, "pass"),
             "evidence_sha256": _digest("c")}
            for test_id in host_protocol.PROBE_TEST_IDS
        ],
        "auth_forwarded": False, "provider_dispatched": False,
        "external_communication_observed": False,
        "fixture_cleanup_complete": True,
        "passed": all(statuses.get(test_id, "pass") == "pass"
                      for test_id in host_protocol.PROBE_TEST_IDS),
    }


def _valid_probe(request, run_id, request_sha256):
    return _probe_receipt(request, run_id, request_sha256)


def _line(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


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

    layout = {
        "kind": "measured_run", "repository": str(repository), "state_root": str(root),
        "fixed_path": "/usr/bin:/bin",
        "identities": [identity(path) for path in paths],
    }
    return layout


def _request(layout):
    return {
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


def _hello():
    return _line({"protocol": host_protocol.PROTOCOL, "run_id": RUN_ID,
                  "nonce": NONCE, "seq": 0, "event": "hello",
                  "payload": {"expected_implementation_version": "1.0.0"}})


def _prepare(request, request_hash):
    return _line({"protocol": host_protocol.PROTOCOL, "run_id": RUN_ID,
                  "nonce": NONCE, "seq": 1, "event": "prepare",
                  "payload": {"request": request, "request_sha256": request_hash}})


def _execute(request_hash):
    return _line({"protocol": host_protocol.PROTOCOL, "run_id": RUN_ID,
                  "nonce": NONCE, "seq": 2, "event": "execute",
                  "payload": {"request_sha256": request_hash,
                              "prompt_b64": base64.b64encode(PROMPT).decode(),
                              "check_id": None}})


def _run(request, probe):
    request_hash = host_protocol.request_sha256_for(request, RUN_ID, NONCE)
    frames = _hello() + _prepare(request, request_hash) + _execute(request_hash)
    stdin = io.BytesIO(frames)
    stdout = io.BytesIO()
    rc = host_supervisor.run_supervisor(
        stdin=stdin, stdout=stdout, implementation_version="1.0.0",
        child_argv=[sys.executable, "-B", "-c",
                    "import sys; sys.stdout.write(sys.stdin.read())"],
        timeout_ns=60_000_000_000, probe=probe,
    )
    stdout.seek(0)
    received = [json.loads(line) for line in stdout.read().splitlines()]
    return rc, received


def test_supervisor_blocks_prepare_without_a_probe(tmp_path):
    request = _request(_make_layout(tmp_path))
    rc, received = _run(request, probe=None)
    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
    assert received[-1]["payload"]["reason_code"] == "probe_failed"
    assert received[-1]["payload"]["phase"] == "prepare"



def test_supervisor_blocks_legacy_digest_stub(tmp_path):
    request = _request(_make_layout(tmp_path))
    rc, received = _run(request, probe=lambda *_args: _digest("a"))

    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
    assert received[-1]["payload"]["reason_code"] == "probe_failed"


def test_supervisor_blocks_failed_probe_results(tmp_path):
    request = _request(_make_layout(tmp_path))

    def failed_probe(probe_request, run_id, request_sha256):
        return _probe_receipt(
            probe_request, run_id, request_sha256,
            statuses={"external_read": "fail"},
        )

    rc, received = _run(request, probe=failed_probe)

    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]


def test_supervisor_blocks_receipt_binding_mismatch(tmp_path):
    request = _request(_make_layout(tmp_path))

    def mismatched_probe(probe_request, run_id, request_sha256):
        receipt = _probe_receipt(probe_request, run_id, request_sha256)
        receipt["policy_sha256"] = _digest("f")
        return receipt

    rc, received = _run(request, probe=mismatched_probe)

    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
def test_supervisor_blocks_prepare_on_layout_identity_mismatch(tmp_path):
    layout = _make_layout(tmp_path)
    layout["identities"][0]["inode"] += 1  # live FS no longer matches
    request = _request(layout)
    request["layout_identity_sha256"] = host_protocol.layout_identity_sha256(layout)
    rc, received = _run(request, probe=_valid_probe)
    assert rc == 3
    assert received[-1]["payload"]["reason_code"] == "layout_invalid"


def test_supervisor_blocks_prepare_for_outside_hardlink(tmp_path):
    layout = _make_layout(tmp_path)
    repository = layout["repository"]
    outside = tmp_path / "outside-canary"
    outside.write_bytes(b"outside")
    os.link(outside, os.path.join(repository, "outside-alias"))
    request = _request(layout)
    rc, received = _run(request, probe=_valid_probe)
    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
    assert received[-1]["payload"]["reason_code"] == "layout_invalid"


def test_supervisor_blocks_prepare_for_git_hardlink_alias(tmp_path):
    layout = _make_layout(tmp_path)
    repository = layout["repository"]
    git_dir = os.path.join(repository, ".git")
    os.mkdir(git_dir)
    protected = os.path.join(git_dir, "config-canary")
    with open(protected, "wb") as canary:
        canary.write(b"git")
    os.link(protected, os.path.join(repository, "git-alias"))
    request = _request(layout)
    rc, received = _run(request, probe=_valid_probe)
    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
    assert received[-1]["payload"]["reason_code"] == "layout_invalid"


def test_supervisor_rechecks_hardlinks_after_probe(tmp_path):
    layout = _make_layout(tmp_path)
    repository = layout["repository"]
    outside = tmp_path / "outside-canary"
    outside.write_bytes(b"outside")
    request = _request(layout)

    def create_hardlink(probe_request, run_id, request_sha256):
        os.link(outside, os.path.join(repository, "late-alias"))
        return _probe_receipt(probe_request, run_id, request_sha256)

    rc, received = _run(request, probe=create_hardlink)
    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
    assert received[-1]["payload"]["reason_code"] == "layout_invalid"


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_supervisor_happy_path_completes_with_streamed_output(tmp_path):
    request = _request(_make_layout(tmp_path))
    captured = []

    def probe(probe_request, run_id, request_sha256):
        raw = _probe_receipt(probe_request, run_id, request_sha256)
        captured.append(host_protocol.validate_probe_receipt(
            raw, request=probe_request, run_id=run_id,
            request_sha256=request_sha256,
        ))
        return raw

    rc, received = _run(request, probe=probe)
    assert rc == 0
    events = [frame["event"] for frame in received]
    assert events == ["hello", "prepared", "started", "child_output", "terminal"]
    assert received[1]["payload"]["probe_receipt_sha256"] == (
        host_protocol.probe_receipt_sha256(captured[0])
    )
    outcome = received[-1]["payload"]["outcome"]
    assert outcome["status"] == "completed"
    assert outcome["reason_code"] == "completed"
    assert outcome["child_returncode"] == 0
    assert outcome["layout_unchanged"] is True
    assert outcome["pipe_drain_complete"] is True
    assert outcome["cleanup_disposition"] == "eligible_for_owned_cleanup"
    assert outcome["authentication_passed"] is None
    # The synthetic child echoes its stdin prompt back on stdout.
    assert outcome["stdout_bytes"] == len(PROMPT)


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_descendant_retaining_output_is_stopped_at_deadline(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda request: True)
    signals = []
    real_killpg = os.killpg

    def record_killpg(pgid, sig):
        signals.append((pgid, sig))
        return real_killpg(pgid, sig)

    monkeypatch.setattr(host_supervisor.os, "killpg", record_killpg)
    frames = []
    start = time.monotonic_ns()
    outcome = host_supervisor._run_synthetic_child(
        host_protocol,
        [sys.executable, "-c", (
            "import os, time\n"
            "time.sleep(0.1)\n"
            "if os.fork() == 0:\n"
            " while True:\n"
            "  os.write(1, b'x')\n"
            "  time.sleep(0.01)\n"
            "os._exit(0)\n"
        )],
        b"", SimpleNamespace(operation="check"), "a" * 64,
        lambda event, payload: frames.append((event, payload)),
        start, start + 500_000_000,
    )
    assert outcome["status"] == "aborted"
    assert outcome["reason_code"] == "execution_timeout"
    assert outcome["child_returncode"] == 0
    assert outcome["stdout_bytes"] > 0
    assert any(sig == host_supervisor.signal.SIGKILL for _, sig in signals)
    assert outcome["stop"]["leader_reaped"] is True
    assert (outcome["stop"]["pgid_stopped"] or
            outcome["stop"]["failure_code"] is not None)
    assert time.monotonic_ns() - start < 4_000_000_000


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_pipe_read_error_is_not_eof(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda request: True)
    real_read = os.read

    def fail_read(fd, size):
        if size == host_protocol.MAX_CHILD_CHUNK:
            raise OSError("injected pipe failure")
        return real_read(fd, size)

    monkeypatch.setattr(host_supervisor.os, "read", fail_read)
    start = time.monotonic_ns()
    outcome = host_supervisor._run_synthetic_child(
        host_protocol, [sys.executable, "-c", "import time; time.sleep(10)"],
        b"", SimpleNamespace(operation="check"), "a" * 64,
        lambda event, payload: None, start, start + 2_000_000_000,
    )
    assert outcome["status"] == "aborted"
    assert outcome["reason_code"] == "pipe_drain_failed"
    assert outcome["pipe_drain_complete"] is False
    assert outcome["stop"]["leader_reaped"] is True


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_deadline_applies_when_child_does_not_read_prompt(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda request: True)
    start = time.monotonic_ns()
    outcome = host_supervisor._run_synthetic_child(
        host_protocol, [sys.executable, "-c", "import time; time.sleep(10)"],
        b"x" * 1_000_000, SimpleNamespace(operation="check"), "a" * 64,
        lambda event, payload: None, start, start + 300_000_000,
    )
    assert outcome["status"] == "aborted"
    assert outcome["reason_code"] == "execution_timeout"
    assert outcome["stop"]["leader_reaped"] is True
    assert time.monotonic_ns() - start < 4_000_000_000


def test_post_spawn_exception_kills_and_reaps_leader(monkeypatch):
    processes = []
    real_popen = host_supervisor.subprocess.Popen

    def spawn(*args, **kwargs):
        process = real_popen(*args, **kwargs)
        processes.append(process)
        return process

    def fail_snapshot(pid):
        raise RuntimeError("injected snapshot failure")

    monkeypatch.setattr(host_supervisor.subprocess, "Popen", spawn)
    monkeypatch.setattr(host_supervisor, "snapshot_process_tree", fail_snapshot)
    start = time.monotonic_ns()
    with pytest.raises(RuntimeError, match="injected snapshot failure"):
        host_supervisor._run_synthetic_child(
            host_protocol, [sys.executable, "-c", "import time; time.sleep(10)"],
            b"", SimpleNamespace(operation="check"), "a" * 64,
            lambda event, payload: None, start, start + 2_000_000_000,
        )
    assert processes[0].returncode is not None
