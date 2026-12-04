"""Synthetic tests for the independent deployment pin validators."""
import hashlib
import json
from pathlib import Path

import pytest

from retryloom.replay.host_policy import (
    HostPolicyError,
    read_approval_record,
    verify_deployment,
)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def _deployment(manifest_sha, inventory_sha):
    return json.dumps({
        "schema_version": 1,
        "identity": {
            "implementation_version": "1.0.0",
            "protocol_version": "retryloom-host-supervisor/1",
            "contract_id": "host_supervised_pgid_v1",
            "layout_mode": "source",
            "source_inventory_sha256": inventory_sha,
            "supervisor_manifest_sha256": manifest_sha,
        },
        "platform": {"os": "macos-arm64"},
        "policy": {"network_policy": "outbound_ip_unrestricted"},
        "execution": {"timeout_ns": 1_800_000_000_000},
        "administration": {"approval_root": "/unused"},
    }, sort_keys=True, separators=(",", ":")).encode()


def _approval(tmp_path, deployment_raw, manifest_sha, inventory_sha):
    return {
        "approval_id": "test-approval-1",
        "schema_version": 1,
        "approved_by": "owner",
        "approved_at": "2026-12-04T00:00:00Z",
        "trust_root": "/unused/trust-root",
        "layout_mode": "source",
        "source_inventory_sha256": inventory_sha,
        "deployment_path": str(tmp_path / "deployment.json"),
        "deployment_sha256": _sha(deployment_raw),
        "supervisor_manifest_sha256": manifest_sha,
        "review_evidence_sha256": "0" * 64,
    }


def _setup(tmp_path):
    manifest_sha = "1" * 64
    inventory_sha = "2" * 64
    deployment_raw = _deployment(manifest_sha, inventory_sha)
    deployment_path = _write(tmp_path / "deployment.json", deployment_raw)
    approval_raw = json.dumps(_approval(tmp_path, deployment_raw, manifest_sha,
                                        inventory_sha),
                              sort_keys=True, separators=(",", ":")).encode()
    approval_path = _write(tmp_path / "host-approvals" / "test-approval-1.json",
                           approval_raw)
    return approval_path, deployment_path, approval_raw


def test_approval_record_parses_and_verifies_matching_deployment(tmp_path):
    approval_path, _, _ = _setup(tmp_path)
    approval = read_approval_record(approval_path)
    assert approval.approval_id == "test-approval-1"
    assert approval.layout_mode == "source"
    descriptor = verify_deployment(approval)
    assert descriptor["identity"]["contract_id"] == "host_supervised_pgid_v1"


def test_deployment_tamper_fails_against_approval(tmp_path):
    approval_path, deployment_path, _ = _setup(tmp_path)
    approval = read_approval_record(approval_path)
    deployment_path.write_bytes(b"tampered descriptor")
    deployment_path.chmod(0o600)
    with pytest.raises(HostPolicyError, match="digest mismatch"):
        verify_deployment(approval)


def test_deployment_manifest_digest_disagreement_is_rejected(tmp_path):
    approval_path, deployment_path, _ = _setup(tmp_path)
    approval = read_approval_record(approval_path)
    # Rewrite the descriptor's self-reported manifest digest to a different
    # digest, then re-adopt the tampered descriptor so its raw hash matches
    # the approval while its manifest digest no longer does.
    value = json.loads(deployment_path.read_text())
    value["identity"]["supervisor_manifest_sha256"] = "f" * 64
    tampered = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    deployment_path.write_bytes(tampered)
    deployment_path.chmod(0o600)
    approval_value = _approval(tmp_path, tampered, "1" * 64, "2" * 64)
    # approval keeps its original manifest digest "1"*64 while the descriptor
    # now reports "f"*64.
    approval_path.write_bytes(
        json.dumps(approval_value, sort_keys=True, separators=(",", ":")).encode())
    approval_path.chmod(0o600)
    approval = read_approval_record(approval_path)
    with pytest.raises(HostPolicyError, match="manifest digest disagrees"):
        verify_deployment(approval)


def test_approval_record_rejects_non_owner_mode(tmp_path):
    approval_path, _, _ = _setup(tmp_path)
    approval_path.chmod(0o644)
    with pytest.raises(HostPolicyError, match="unsafe approval record"):
        read_approval_record(approval_path)


def test_approval_record_rejects_self_reporting_schema(tmp_path):
    _, _, approval_raw = _setup(tmp_path)
    value = json.loads(approval_raw)
    value["schema_version"] = 2
    bad = _write(tmp_path / "bad-approval.json",
                 json.dumps(value, sort_keys=True).encode())
    with pytest.raises(HostPolicyError, match="invalid approval record"):
        read_approval_record(bad)


def test_deployment_rejects_unsupported_contract(tmp_path):
    manifest_sha = "1" * 64
    inventory_sha = "2" * 64
    deployment_raw = _deployment(manifest_sha, inventory_sha)
    value = json.loads(deployment_raw)
    value["identity"]["contract_id"] = "full_tree_v1"
    deployment_raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    _write(tmp_path / "deployment.json", deployment_raw)
    approval_value = _approval(tmp_path, deployment_raw, manifest_sha, inventory_sha)
    approval_path = _write(tmp_path / "host-approvals" / "a.json",
                           json.dumps(approval_value, sort_keys=True).encode())
    approval = read_approval_record(approval_path)
    with pytest.raises(HostPolicyError, match="contract mismatch"):
        verify_deployment(approval)
