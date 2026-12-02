"""Offline controller lifecycle adapter with a fail-closed trust boundary.

This module connects the existing lifecycle, observation and attestation
contracts without opening sockets, starting a VM, loading keys from disk or
promoting isolation evidence to authenticated readiness.  A production Mac
controller must supply the private-VSOCK channel and an independently trusted
observation source.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .auth import BoundaryConfigurationError, BoundaryUnavailableError
from .runtime_attestation import RuntimeIdentity, issue_isolation_status


FIXED_VSOCK_PORT = 45729
_OPERATIONS = frozenset({"status", "run", "check"})


class PrivateVsockChannel(Protocol):
    """Injected guest channel; the adapter never creates an OS socket."""

    def request(self, operation: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]: ...

    def close(self) -> None: ...


class BootSessionObserver(Protocol):
    """Trusted host-side observation source supplied by deployment code."""

    def observe(self) -> "BootSessionObservation": ...


@dataclass(frozen=True)
class ControllerBridgeConfig:
    """The only device policy accepted by the controller adapter."""

    network_devices: int = 0
    directory_sharing_devices: int = 0
    socket_devices: int = 1
    vsock_port: int = FIXED_VSOCK_PORT
    host_mounts: tuple[str, ...] = ()
    external_egress_hosts: tuple[str, ...] = ()

    def validate(self) -> None:
        if (self.network_devices, self.directory_sharing_devices,
                self.socket_devices, self.vsock_port) != (0, 0, 1, FIXED_VSOCK_PORT):
            raise BoundaryConfigurationError("controller device policy rejected")
        if self.host_mounts or self.external_egress_hosts:
            raise BoundaryConfigurationError("controller host/network boundary rejected")


@dataclass(frozen=True)
class BootSessionObservation:
    """Facts independently observed by the host before status issuance."""

    runtime_identity: RuntimeIdentity
    image_digest: str
    artifact_sha256: str
    codex_version: str
    model: str

    def validate(self) -> None:
        if not isinstance(self.runtime_identity, RuntimeIdentity):
            raise BoundaryConfigurationError("runtime identity observation rejected")
        if (type(self.image_digest) is not str or
                re.fullmatch(r"sha256:[0-9a-f]{64}", self.image_digest) is None or
                type(self.artifact_sha256) is not str or
                re.fullmatch(r"[0-9a-f]{64}", self.artifact_sha256) is None or
                type(self.codex_version) is not str or
                re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", self.codex_version) is None or
                type(self.model) is not str or
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.model) is None):
            raise BoundaryConfigurationError("controller observation format rejected")


class IsolationStatusIssuer:
    """Issue only signed ``ISOLATION_ONLY`` status from observed facts.

    The key is injected by tests or a future trusted controller.  This class
    has no key-file discovery or authenticated-ready issuance path.
    """

    def __init__(self, signing_key: Ed25519PrivateKey):
        if not isinstance(signing_key, Ed25519PrivateKey):
            raise BoundaryConfigurationError("controller status signer rejected")
        self._signing_key = signing_key

    def issue(self, observation: BootSessionObservation, *, nonce: str,
              operation: str, issued_at: int, expires_at: int) -> dict[str, Any]:
        observation.validate()
        return issue_isolation_status(
            self._signing_key,
            runtime_id=observation.runtime_identity.runtime_id,
            session_id=observation.runtime_identity.session_id,
            boot_id=observation.runtime_identity.boot_id,
            nonce=nonce,
            operation=operation,
            issued_at=issued_at,
            expires_at=expires_at,
            image_digest=observation.image_digest,
            artifact_sha256=observation.artifact_sha256,
            codex_version=observation.codex_version,
            model=observation.model,
        )


class ControllerBridge:
    """Forward status only through an injected private-VSOCK channel.

    ``run`` and ``check`` remain rejected until the real controller proves
    authenticated readiness.  There is intentionally no local override.
    """

    def __init__(self, channel: PrivateVsockChannel, config: ControllerBridgeConfig):
        config.validate()
        if not hasattr(channel, "request") or not hasattr(channel, "close"):
            raise BoundaryConfigurationError("private VSOCK channel rejected")
        self._channel = channel
        self.config = config

    def request(self, operation: str, payload: dict[str, Any], timeout: float = 5) -> dict[str, Any]:
        self.config.validate()
        if (operation not in _OPERATIONS or type(payload) is not dict or
                type(timeout) not in (int, float) or isinstance(timeout, bool) or
                not 0 < timeout <= 300):
            raise BoundaryConfigurationError("controller operation rejected")
        if operation != "status":
            raise BoundaryUnavailableError("authenticated controller bridge is not ready")
        return self._channel.request(operation, payload, timeout)

    def close(self) -> None:
        try:
            self._channel.close()
        except Exception as error:
            raise BoundaryUnavailableError("controller bridge cleanup failed") from error


class ControllerLifecycle:
    """Bounded offline lifecycle state machine for the future host service."""

    def __init__(self, observer: BootSessionObserver, bridge: ControllerBridge,
                 issuer: IsolationStatusIssuer):
        self._observer = observer
        self._bridge = bridge
        self._issuer = issuer
        self._observation: BootSessionObservation | None = None
        self._state = "STOPPED"

    @property
    def state(self) -> str:
        return self._state

    @property
    def observation(self) -> BootSessionObservation | None:
        return self._observation

    def start(self) -> BootSessionObservation:
        if self._state == "RUNNING":
            raise BoundaryConfigurationError("controller lifecycle already running")
        try:
            observation = self._observer.observe()
            observation.validate()
            self._observation = observation
            self._state = "RUNNING"
            return observation
        except Exception:
            self._observation = None
            self._state = "FAILED"
            raise

    def issue_isolation_status(self, *, nonce: str, operation: str,
                               issued_at: int, expires_at: int) -> dict[str, Any]:
        if self._state != "RUNNING" or self._observation is None:
            raise BoundaryUnavailableError("controller lifecycle is not running")
        return self._issuer.issue(
            self._observation, nonce=nonce, operation=operation,
            issued_at=issued_at, expires_at=expires_at,
        )

    def status(self, payload: dict[str, Any], timeout: float = 5) -> dict[str, Any]:
        if self._state != "RUNNING":
            raise BoundaryUnavailableError("controller lifecycle is not running")
        try:
            return self._bridge.request("status", payload, timeout)
        except Exception:
            self._state = "FAILED"
            raise

    def stop(self) -> None:
        if self._state == "STOPPED":
            return
        try:
            self._bridge.close()
        except Exception:
            self._state = "FAILED"
            raise
        self._observation = None
        self._state = "STOPPED"

    def reconnect(self) -> BootSessionObservation:
        self.stop()
        return self.start()
