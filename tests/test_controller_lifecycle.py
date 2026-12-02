"""Offline controller lifecycle adapter tests; no VM or real socket is used."""
from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.controller_lifecycle import (
    BootSessionObservation,
    ControllerBridge,
    ControllerBridgeConfig,
    ControllerLifecycle,
    IsolationStatusIssuer,
    FIXED_VSOCK_PORT,
)
from retryloom.replay.runtime_attestation import RuntimeIdentity


def observation() -> BootSessionObservation:
    return BootSessionObservation(
        RuntimeIdentity("runtime-1", "session-1", "boot-1"),
        "sha256:" + "1" * 64, "2" * 64, "0.162.1", "offline-model",
    )


class Observer:
    def __init__(self, value=None, error=None):
        self.value = value or observation()
        self.error = error
        self.calls = 0

    def observe(self):
        self.calls += 1
        if self.error:
            raise self.error
        return self.value


class Channel:
    def __init__(self, error=None, close_error=None):
        self.requests = []
        self.closed = 0
        self.error = error
        self.close_error = close_error

    def request(self, operation, payload, timeout):
        if self.error:
            raise self.error
        self.requests.append((operation, payload, timeout))
        return {"state": "ISOLATION_ONLY"}

    def close(self):
        self.closed += 1
        if self.close_error:
            raise self.close_error


def lifecycle(observer=None, channel=None):
    channel = channel or Channel()
    bridge = ControllerBridge(channel, ControllerBridgeConfig())
    return ControllerLifecycle(observer or Observer(), bridge,
                               IsolationStatusIssuer(Ed25519PrivateKey.generate())), channel


def test_device_policy_rejects_network_sharing_and_wrong_port():
    for kwargs in (
        {"network_devices": 1}, {"directory_sharing_devices": 1},
        {"socket_devices": 0}, {"vsock_port": FIXED_VSOCK_PORT + 1},
        {"host_mounts": ("/host",)}, {"external_egress_hosts": ("auth.openai.com",)},
    ):
        with pytest.raises(BoundaryConfigurationError):
            ControllerBridge(Channel(), ControllerBridgeConfig(**kwargs))


def test_start_issues_isolation_only_and_status_uses_injected_channel():
    service, channel = lifecycle()
    service.start()
    signed = service.issue_isolation_status(
        nonce="a" * 64, operation="status", issued_at=100, expires_at=130,
    )
    assert signed["status"] == "ISOLATION_ONLY"
    assert signed["auth_state_ready"] is False
    assert service.status({"probe": "fixed"}) == {"state": "ISOLATION_ONLY"}
    assert channel.requests == [("status", {"probe": "fixed"}, 5)]


def test_run_and_check_never_bypass_authentication_gate():
    service, _ = lifecycle()
    service.start()
    with pytest.raises(BoundaryUnavailableError):
        service._bridge.request("run", {}, 5)
    with pytest.raises(BoundaryUnavailableError):
        service._bridge.request("check", {}, 5)


def test_bridge_rejects_invalid_timeout_and_status_failure_is_terminal():
    for timeout in (0, 301, True, "5"):
        with pytest.raises(BoundaryConfigurationError):
            ControllerBridge(Channel(), ControllerBridgeConfig()).request("status", {}, timeout)
    service, _ = lifecycle(channel=Channel(error=OSError("channel failed")))
    service.start()
    with pytest.raises(OSError):
        service.status({})
    assert service.state == "FAILED"


def test_observer_failure_is_terminal_and_does_not_issue_status():
    service, _ = lifecycle(Observer(error=BoundaryUnavailableError("not observed")))
    with pytest.raises(BoundaryUnavailableError):
        service.start()
    assert service.state == "FAILED"
    with pytest.raises(BoundaryUnavailableError):
        service.issue_isolation_status(
            nonce="a" * 64, operation="status", issued_at=100, expires_at=130,
        )


def test_stop_and_reconnect_reobserve_session():
    observer = Observer()
    service, channel = lifecycle(observer)
    service.start()
    service.stop()
    assert service.state == "STOPPED"
    assert channel.closed == 1
    service.reconnect()
    assert service.state == "RUNNING"
    assert observer.calls == 2


def test_cleanup_failure_is_not_reported_as_success():
    service, _ = lifecycle(channel=Channel(close_error=OSError("close failed")))
    service.start()
    with pytest.raises(BoundaryUnavailableError):
        service.stop()
    assert service.state == "FAILED"
