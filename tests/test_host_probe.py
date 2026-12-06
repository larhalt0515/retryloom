"""Synthetic tests for the host probe's deployment eligibility gate."""
import pytest

from retryloom.replay import host_policy, host_probe


def _forged_deployment():
    deployment_type = getattr(host_policy, "VerifiedDeployment", None)
    if deployment_type is None:
        return object()
    return object.__new__(deployment_type)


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
