"""Synthetic tests for the blocked supervisor gate and process limits."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from retryloom.replay import host_protocol
from retryloom.replay import host_supervisor


def test_supervisor_blocks_unapproved_deployment_before_spawn(monkeypatch):
    spawned = []

    def forbidden_spawn(*args, **kwargs):
        spawned.append((args, kwargs))
        raise AssertionError("blocked startup must not spawn")

    monkeypatch.setattr(host_supervisor.subprocess, "Popen", forbidden_spawn)
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_supervisor.run_supervisor(None)
    assert error.value.code == "deployment_unapproved"
    assert spawned == []


def test_supervisor_has_no_child_or_probe_override():
    with pytest.raises(TypeError):
        host_supervisor.run_supervisor(
            None, child_argv=["/tmp/child"], probe=lambda *_args: True,
        )


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_synthetic_child_is_stopped_at_execution_deadline(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", "import time; time.sleep(10)"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    start_ns = time.monotonic_ns()
    try:
        result = host_supervisor._supervise_spawned_child(
            process, host_protocol, b"", SimpleNamespace(operation="check"),
            "a" * 64, lambda *_frame: None, start_ns, start_ns + 150_000_000,
        )
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()

    assert result.status == "aborted"
    assert result.reason_code == "execution_timeout"
    assert result.stop.leader_reaped is True


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_synthetic_child_is_stopped_when_output_limit_is_reached(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    script = (
        "import os,time; "
        f"os.write(1,b'x'*{host_protocol.MAX_OUTPUT + 1}); "
        "time.sleep(10)"
    )
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", script],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    start_ns = time.monotonic_ns()
    frames = []
    try:
        result = host_supervisor._supervise_spawned_child(
            process, host_protocol, b"", SimpleNamespace(operation="check"),
            "b" * 64, lambda event, payload: frames.append((event, payload)),
            start_ns, start_ns + 5_000_000_000,
        )
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()

    assert result.status == "aborted"
    assert result.reason_code == "output_limit"
    assert result.output_limit_reached is True
    assert result.stdout_bytes == host_protocol.MAX_OUTPUT
    assert sum(payload["raw_bytes"] for event, payload in frames
               if event == "child_output") == host_protocol.MAX_OUTPUT
    if (result.stop.failure_code is not None or not result.stop.pgid_stopped or
            not result.stop.evidence_complete or not result.layout_unchanged):
        assert result.cleanup_disposition == "quarantine"
