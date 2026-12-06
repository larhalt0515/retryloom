"""Synthetic tests for host supervisor pin verification."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from retryloom.replay.host_policy import (
    AUTH_ENVIRONMENT_MARKER,
    ExecutionLayout,
    HostPolicyError,
    HostSupervisorManifest,
    approved_execution_environment,
    canonical_sha256,
    verify_manifest,
)
from retryloom.replay.isolation import run_environment


def _layout(tmp_path):
    root = tmp_path / "trusted-root"
    root.mkdir(mode=0o700)
    components = {
        "supervisor": ("host_supervisor.py", b"supervisor bytes"),
        "policy": ("host_policy.py", b"policy bytes"),
        "protocol": ("host_protocol.py", b"protocol bytes"),
        "probe": ("host_probe.py", b"probe bytes"),
        "sandbox_template": ("host_sandbox.sb", b"sandbox template bytes"),
    }
    for filename, content in components.values():
        path = root / filename
        path.write_bytes(content)
        path.chmod(0o600)
    manifest = {
        "schema_version": 2,
        "implementation_version": "2.0.0",
        "protocol_version": "retryloom-host-supervisor/2",
        "supported_os": ["darwin"],
        "codex_contract": "host_supervised_pgid_v1",
        "components": {
            name: hashlib.sha256(content).hexdigest()
            for name, (_, content) in components.items()
        },
    }
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    path = root / "host_supervisor_manifest.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    return root, raw, components


def _execution_layout(tmp_path, *, fixed_path="/usr/bin"):
    root = tmp_path / "retryloom-replay-policy"
    root.mkdir(mode=0o700)
    repository = root / "repository"
    repository.mkdir(mode=0o700)
    (repository / ".git").mkdir(mode=0o700)
    env = run_environment(root, {"PATH": "/untrusted"}, 17)
    layout = ExecutionLayout.measured_run(repository, fixed_path=fixed_path)
    return repository, env, layout


def test_execution_layout_builds_only_fixed_allowlisted_environment(tmp_path):
    repository, env, layout = _execution_layout(tmp_path)
    env.update(PATH="/host/path", PYTHONPATH="/injection", OPENAI_API_KEY="SYNTHETIC")
    approved = approved_execution_environment(repository, env, layout=layout)
    assert approved["PATH"] == "/usr/bin"
    assert approved["LANG"] == "C" and approved["TZ"] == "UTC"
    assert approved["GIT_CONFIG_NOSYSTEM"] == "1"
    assert "PYTHONPATH" not in approved and "OPENAI_API_KEY" not in approved
    assert str(repository) not in repr(layout)


def test_execution_layout_detects_state_directory_replacement(tmp_path):
    repository, env, layout = _execution_layout(tmp_path, fixed_path=None)
    state = Path(env["CODEX_HOME"])
    state.rmdir()
    state.mkdir(mode=0o700)
    with pytest.raises(HostPolicyError, match="identity changed"):
        approved_execution_environment(repository, env, layout=layout)


def test_required_check_layout_rejects_auth_selection(tmp_path):
    repository, env, layout = _execution_layout(tmp_path)
    env[AUTH_ENVIRONMENT_MARKER] = json.dumps(["OPENAI_API_KEY"])
    with pytest.raises(HostPolicyError, match="authentication"):
        approved_execution_environment(
            repository, env, layout=layout.for_required_check())


def test_execution_layout_rejects_unpaired_seed(tmp_path):
    repository, env, layout = _execution_layout(tmp_path)
    env["RETRYLOOM_RUN_SEED"] = "18"
    with pytest.raises(HostPolicyError, match="paired"):
        approved_execution_environment(repository, env, layout=layout)


def test_independent_manifest_pin_returns_only_verified_component_bytes(tmp_path):
    root, raw, components = _layout(tmp_path)
    manifest, verified = verify_manifest(root, hashlib.sha256(raw).hexdigest())
    assert manifest.protocol_version == "retryloom-host-supervisor/2"
    assert manifest.schema_version == 2
    assert verified == {name: content for name, (_, content) in components.items()}


def test_manifest_cannot_self_authorize_without_external_pin(tmp_path):
    root, _, _ = _layout(tmp_path)
    with pytest.raises(HostPolicyError, match="independent component pin"):
        verify_manifest(root, "")


def test_component_tampering_fails_against_the_pinned_manifest(tmp_path):
    root, raw, _ = _layout(tmp_path)
    path = root / "host_policy.py"
    path.write_bytes(b"tampered policy")
    path.chmod(0o600)
    with pytest.raises(HostPolicyError, match="digest mismatch"):
        verify_manifest(root, hashlib.sha256(raw).hexdigest())


def test_hardlinked_component_is_rejected(tmp_path):
    root, raw, _ = _layout(tmp_path)
    os.link(root / "host_policy.py", root / "extra")
    with pytest.raises(HostPolicyError, match="unsafe file identity"):
        verify_manifest(root, hashlib.sha256(raw).hexdigest())


def test_symlinked_component_is_rejected(tmp_path):
    root, raw, _ = _layout(tmp_path)
    path = root / "host_policy.py"
    original = root / "original"
    path.rename(original)
    path.symlink_to(original)
    with pytest.raises(HostPolicyError, match="could not be opened safely"):
        verify_manifest(root, hashlib.sha256(raw).hexdigest())


def test_manifest_duplicate_keys_and_unsupported_contract_are_rejected():
    with pytest.raises(HostPolicyError, match="duplicate JSON key"):
        HostSupervisorManifest.parse(b'{"implementation_version":"1","implementation_version":"2"}')
    with pytest.raises(HostPolicyError, match="manifest values"):
        HostSupervisorManifest.parse(json.dumps({
            "schema_version": 2,
            "implementation_version": "1.0.0",
            "protocol_version": "retryloom-host-supervisor/2",
            "supported_os": ["macos-arm64"],
            "codex_contract": "step5_cp4_v1",
            "components": {name: "a" * 64 for name in (
                "supervisor", "policy", "protocol", "probe", "sandbox_template")},
        }).encode())


def test_request_hash_is_canonical_and_rejects_nonfinite_numbers():
    assert canonical_sha256({"a": 1, "b": 2}) == canonical_sha256({"b": 2, "a": 1})
    with pytest.raises(HostPolicyError, match="canonical JSON"):
        canonical_sha256({"value": float("nan")})
