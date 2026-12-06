"""Eligibility gate for the fixed host-policy probe.

This module deliberately performs no runtime probes. Qualification remains
blocked until an independently adopted production deployment is available.
"""
from __future__ import annotations

from . import host_policy


def is_probe_eligible(deployment: object) -> bool:
    deployment_type = getattr(host_policy, "VerifiedDeployment", None)
    predicate = getattr(host_policy, "is_verified_deployment", None)
    return (
        deployment_type is not None
        and type(deployment) is deployment_type
        and callable(predicate)
        and predicate(deployment) is True
        and getattr(deployment, "synthetic", True) is False
        and getattr(deployment, "production_ready", False) is True
    )
