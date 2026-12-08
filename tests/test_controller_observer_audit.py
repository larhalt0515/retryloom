import os
import time
from types import SimpleNamespace

import pytest

from retryloom.replay import host_boundary, host_evidence, host_policy, host_probe, host_protocol, host_supervisor


@pytest.fixture
def deployment(monkeypatch):
    monkeypatch.setattr(host_policy, "_safe_read_absolute", lambda *args, **kwargs: None)
    return SimpleNamespace(
        runtime_tools={"socket_observer": {
            "path": "/observer", "sha256": "a" * 64, "bytes": 1, "identity": {},
        }},
        deployment={"execution": {"path_entries": ["/bin"]}},
    )


def test_observer_spawn_failure_is_recorded_before_retry_is_refused(monkeypatch, deployment):
    ledger = host_probe.LaunchAuditLedger("observer")
    audit = ledger.open("00000001")

    def fail(*args, **kwargs):
        assert audit._entries[0]["result"] is None
        raise OSError("spawn failed")

    monkeypatch.setattr(host_boundary.subprocess, "Popen", fail)
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._run_controller_observer_sample(deployment, "/tmp", 10, {}, audit=audit)
    result = audit.seal()
    assert result["entries"][0]["result"] == "spawn_failed"
    assert result["entries"][0]["identity"] is None
    host_evidence.validate_launch_audit(result, role="observer")
    with pytest.raises(host_policy.HostPolicyError):
        ledger.open("00000001")


def test_observer_raw_drain_and_reap_precede_seal(monkeypatch, deployment):
    audit = host_probe.LaunchAuditRecorder("observer")
    events = []

    def pipe(data):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, data)
        os.close(write_fd)
        return os.fdopen(read_fd, "rb", buffering=0)

    class Process:
        pid = 42
        stdout = pipe(b"10\n")
        stderr = pipe(b"")

        def poll(self):
            return 0

        def wait(self, timeout):
            events.append("reaped")
            return 0

    process = Process()
    monkeypatch.setattr(host_boundary.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(host_supervisor, "_libproc", lambda: None)
    monkeypatch.setattr(host_supervisor, "_process_info", lambda *args: SimpleNamespace(
        pid=42, ppid=1, pgid=42, started_at=(1, 2)))
    evidence = {}
    try:
        sample = host_boundary._run_controller_observer_sample(
            deployment, "/tmp", 10, {10: 10}, audit=audit, evidence=evidence)
        assert events == ["reaped"]
        assert evidence["stdout"] == b"10\n" and evidence["stderr"] == b""
        assert sample["pids"] == [10]
        sealed = audit.seal()
        assert sealed["entries"][0]["result"] == "spawned"
        assert sealed["sealed_at_ns"] >= sample["finished_at_ns"]
        host_evidence.validate_launch_audit(sealed, role="observer")
    finally:
        process.stdout.close()
        process.stderr.close()


@pytest.mark.parametrize("state", ["fault", "seal"])
def test_observer_refuses_post_fault_or_seal_without_popen(monkeypatch, deployment, state):
    audit = host_probe.LaunchAuditRecorder("observer")
    if state == "fault":
        audit.latch_fault(time.monotonic_ns())
    else:
        audit.seal()
    calls = []
    monkeypatch.setattr(host_boundary.subprocess, "Popen", lambda *args, **kwargs: calls.append(True))
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary._run_controller_observer_sample(deployment, "/tmp", 10, {}, audit=audit)
    assert calls == []
    assert audit.refused_attempts == 1
