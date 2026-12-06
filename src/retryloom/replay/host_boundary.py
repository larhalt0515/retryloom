"""Fail-closed controller boundary for verifier-issued host deployments."""
from __future__ import annotations

import threading
import time

from . import host_policy, host_probe
from .host_protocol import (
    HostExecutionOutcome,
    HostExecutionRequest,
    LeaseRegistry,
    PreparedHostExecution,
    ProtocolError,
)


def _is_verified_deployment(value: object) -> bool:
    deployment_type = getattr(host_policy, "VerifiedDeployment", None)
    predicate = getattr(host_policy, "is_verified_deployment", None)
    return (deployment_type is not None and type(value) is deployment_type and
            callable(predicate) and predicate(value) is True)


def _require_production_deployment(value: object) -> None:
    if not host_probe.is_probe_eligible(value):
        raise ProtocolError("host deployment is not production-approved",
                            "deployment_unapproved")


class _DispatchLatch:
    """One-way stop for all later host dispatch after a fatal condition."""

    __slots__ = ("_reason", "_lock")

    def __init__(self) -> None:
        self._reason = None
        self._lock = threading.Lock()

    def close(self, reason: str = "lease_invalid") -> None:
        with self._lock:
            if self._reason is None:
                self._reason = reason

    def require_open(self) -> None:
        with self._lock:
            if self._reason is not None:
                raise ProtocolError("host dispatch is latched closed", self._reason)


class HostSupervisorTransport:
    """Transport that accepts only the exact deployment issued by the verifier.

    Runtime dispatch stays disabled until the deployment is independently
    adopted and production-ready; no caller-supplied launch or probe vector is
    accepted by this API.
    """

    def __init__(self, deployment: host_policy.VerifiedDeployment):
        if not _is_verified_deployment(deployment):
            raise ProtocolError("transport requires a verifier-issued deployment",
                                "deployment_unapproved")
        self._deployment = deployment
        self._registry = LeaseRegistry(self)
        self._dispatch_latch = _DispatchLatch()

    def prepare(self, request: HostExecutionRequest) -> PreparedHostExecution:
        self._dispatch_latch.require_open()
        try:
            _require_production_deployment(self._deployment)
        except ProtocolError as error:
            self._dispatch_latch.close(error.code)
            self._registry.invalidate_all()
            raise
        self._dispatch_latch.close("contract_unsupported")
        self._registry.invalidate_all()
        raise ProtocolError("host runtime qualification is not adopted",
                            "contract_unsupported")

    def execute(self, prepared: PreparedHostExecution,
                prompt: bytes) -> HostExecutionOutcome:
        self._dispatch_latch.require_open()
        try:
            _require_production_deployment(self._deployment)
        except ProtocolError as error:
            self._dispatch_latch.close(error.code)
            self._registry.invalidate_all()
            raise
        self._dispatch_latch.close("contract_unsupported")
        self._registry.invalidate_all()
        raise ProtocolError("host runtime qualification is not adopted",
                            "contract_unsupported")

    def cancel(self) -> None:
        self._dispatch_latch.close("caller_cancelled")
        self._registry.invalidate_all()

    def close(self) -> None:
        self.cancel()

    def __repr__(self) -> str:
        return "HostSupervisorTransport(<deployment-blocked>)"


class HostSupervisedBoundary:
    """Fail-closed execution-ready gate over a host supervisor transport."""

    def __init__(self, transport: HostSupervisorTransport):
        if (type(transport) is not HostSupervisorTransport or
                not _is_verified_deployment(transport._deployment)):
            raise ProtocolError("boundary requires a verified host transport",
                                "deployment_unapproved")
        self._transport = transport

    def require_execution_ready(self, prepared: PreparedHostExecution, *,
                                expected_request_sha256: str) -> None:
        if (type(prepared) is not PreparedHostExecution or
                prepared.request_sha256 != expected_request_sha256):
            raise ProtocolError("prepared request does not match the expected hash",
                                "request_mismatch")
        _require_production_deployment(self._transport._deployment)
        if not self._transport._registry.is_ready(
                prepared, now_ns=time.monotonic_ns()):
            raise ProtocolError("execution is not ready for this prepared lease",
                                "lease_invalid")

    def __repr__(self) -> str:
        return "HostSupervisedBoundary(<fail-closed>)"
