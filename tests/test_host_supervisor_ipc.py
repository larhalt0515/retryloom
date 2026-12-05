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

import pytest

from retryloom.replay import host_protocol
from retryloom.replay import host_supervisor

RUN_ID = "0123456789abcdef0123456789abcdef"
NONCE = "f" * 64
PROMPT = b"print('hello')\n"
STATE_NAMES = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")


def _digest(char):
    return char * 64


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


def test_supervisor_blocks_prepare_on_layout_identity_mismatch(tmp_path):
    layout = _make_layout(tmp_path)
    layout["identities"][0]["inode"] += 1  # live FS no longer matches
    request = _request(layout)
    request["layout_identity_sha256"] = host_protocol.layout_identity_sha256(layout)
    rc, received = _run(request, probe=lambda _req: _digest("a"))
    assert rc == 3
    assert received[-1]["payload"]["reason_code"] == "layout_invalid"


def test_supervisor_blocks_prepare_for_outside_hardlink(tmp_path):
    layout = _make_layout(tmp_path)
    repository = layout["repository"]
    outside = tmp_path / "outside-canary"
    outside.write_bytes(b"outside")
    os.link(outside, os.path.join(repository, "outside-alias"))
    request = _request(layout)
    rc, received = _run(request, probe=lambda _req: _digest("a"))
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
    rc, received = _run(request, probe=lambda _req: _digest("a"))
    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
    assert received[-1]["payload"]["reason_code"] == "layout_invalid"


def test_supervisor_rechecks_hardlinks_after_probe(tmp_path):
    layout = _make_layout(tmp_path)
    repository = layout["repository"]
    outside = tmp_path / "outside-canary"
    outside.write_bytes(b"outside")
    request = _request(layout)

    def create_hardlink(_request):
        os.link(outside, os.path.join(repository, "late-alias"))
        return _digest("a")

    rc, received = _run(request, probe=create_hardlink)
    assert rc == 3
    assert [frame["event"] for frame in received] == ["hello", "blocked"]
    assert received[-1]["payload"]["reason_code"] == "layout_invalid"


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_supervisor_happy_path_completes_with_streamed_output(tmp_path):
    request = _request(_make_layout(tmp_path))
    rc, received = _run(request, probe=lambda _req: _digest("a"))
    assert rc == 0
    events = [frame["event"] for frame in received]
    assert events == ["hello", "prepared", "started", "child_output", "terminal"]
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
