"""Synthetic tests for Phase 1 artifact validation and safe reads."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from retryloom.replay import host_policy

from retryloom.replay.host_policy import (
    HostApprovalRecord,
    HostDeploymentLocator,
    HostPolicyError,
    _safe_read_absolute,
    verify_host_deployment,
)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def test_unadopted_production_locator_fails_before_filesystem_access():
    locator = HostDeploymentLocator(
        Path("/missing/approval.json"), Path("/missing/trust"),
        Path("/missing/work"), False,
    )
    with pytest.raises(HostPolicyError, match="production deployment adoption"):
        verify_host_deployment(locator, expected_by_mode=None)


def test_synthetic_locator_missing_expectation_fails_before_artifact_reads(
        tmp_path, monkeypatch):
    locator = HostDeploymentLocator(
        tmp_path / "control/approvals/fixture.json",
        tmp_path / "trust", tmp_path / "work", True,
    )
    monkeypatch.setattr(
        host_policy, "_safe_read_absolute",
        lambda *_args, **_kwargs: pytest.fail("read before independent expectation"),
    )
    with pytest.raises(
            HostPolicyError, match="qualification independent expectation issuer"):
        verify_host_deployment(locator, expected_by_mode=None)


def test_safe_reader_checks_hash_and_retains_bounded_bytes(tmp_path):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    path = _write(root / "artifact.json", b'{"schema_version":1}\n')
    result = _safe_read_absolute(
        path, "fixture artifact", 1024, expected_sha256=_digest(path.read_bytes()),
        expected_bytes=path.stat().st_size, private=True,
    )
    assert result.raw == path.read_bytes()
    assert result.sha256 == _digest(result.raw)


@pytest.mark.parametrize("attack", ["symlink", "hardlink", "writable_ancestor"])
def test_safe_reader_rejects_unsafe_artifact_paths(tmp_path, attack):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    original = _write(root / "original", b"pinned bytes")
    target = root / "artifact"
    if attack == "symlink":
        target.symlink_to(original)
    elif attack == "hardlink":
        os.link(original, target)
    else:
        target = original
        root.chmod(0o777)
    with pytest.raises(HostPolicyError):
        _safe_read_absolute(target, "fixture artifact", 1024, private=True)


def test_approval_record_schema_is_closed_and_hash_typed():
    approval = {
        "approval_id": "fixture-approval",
        "schema_version": 1,
        "approved_by": "synthetic owner",
        "approved_at": "2026-12-07T00:00:00Z",
        "trust_root": "/tmp/trust",
        "layout_mode": "source",
        "source_inventory_sha256": "a" * 64,
        "deployment_path": "/tmp/work/source/deployment.json",
        "deployment_sha256": "b" * 64,
        "supervisor_manifest_sha256": "c" * 64,
        "review_evidence_sha256": "d" * 64,
    }
    parsed = HostApprovalRecord.parse(json.dumps(approval).encode())
    assert parsed.approval_id == "fixture-approval"
    with pytest.raises(HostPolicyError):
        HostApprovalRecord.parse(json.dumps({**approval, "extra": True}).encode())
    with pytest.raises(HostPolicyError):
        HostApprovalRecord.parse(
            json.dumps({key: value for key, value in approval.items()
                        if key != "deployment_sha256"}).encode())
