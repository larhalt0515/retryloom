"""Synthetic tests for fail-closed host transport and lease semantics."""
from __future__ import annotations

import pytest

from retryloom.replay import host_policy, host_probe, host_protocol
from retryloom.replay.host_boundary import (
    HostSupervisedBoundary,
    HostSupervisorTransport,
    _DispatchLatch,
)
from retryloom.replay import host_supervisor


def _forged_deployment():
    deployment_type = getattr(host_policy, "VerifiedDeployment", None)
    if deployment_type is None:
        return object()
    return object.__new__(deployment_type)


@pytest.mark.parametrize("deployment", [None, object()])
def test_transport_rejects_missing_or_unissued_deployment(deployment):
    with pytest.raises(host_protocol.ProtocolError) as error:
        HostSupervisorTransport(deployment)
    assert error.value.code == "deployment_unapproved"


def test_transport_rejects_forged_verifier_instance():
    with pytest.raises(host_protocol.ProtocolError) as error:
        HostSupervisorTransport(_forged_deployment())
    assert error.value.code == "deployment_unapproved"


def test_transport_has_no_caller_selected_launch_or_probe_arguments():
    with pytest.raises(TypeError):
        HostSupervisorTransport(
            deployment=None,
            supervisor_argv=["/tmp/supervisor"],
            child_argv=["/tmp/child"],
            probe=lambda *_args: True,
        )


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


def test_boundary_rejects_missing_transport():
    with pytest.raises(host_protocol.ProtocolError) as error:
        HostSupervisedBoundary(None)
    assert error.value.code == "deployment_unapproved"
