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
from retryloom.replay import host_policy
from retryloom.replay.host_protocol import NodeIdentity
from retryloom.replay.host_policy import (
    HostLaunchConfig,
    TrustedLaunchRegistration,
    load_trusted_host_launch_config,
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


def test_host_launch_config_v1_is_closed_and_uses_fixed_approval_location():
    config = {
        "schema_version": 1,
        "controller_path": "/opt/retryloom/controller",
        "trust_root": "/opt/retryloom/trust",
        "work_root": "/var/lib/retryloom",
        "approval_path": "/var/lib/retryloom/control/approvals/approval-1.json",
    }
    loaded = HostLaunchConfig.parse(json.dumps(config).encode())
    assert loaded.controller_path == Path(config["controller_path"])
    assert loaded.approval_path == Path(config["approval_path"])

    with pytest.raises(HostPolicyError, match="schema"):
        HostLaunchConfig.parse(json.dumps({**config, "caller_path": "/tmp"}).encode())
    with pytest.raises(HostPolicyError, match="approval path"):
        HostLaunchConfig.parse(json.dumps({
            **config, "approval_path": "/tmp/approval-1.json",
        }).encode())


def _forged_registration(tmp_path):
    identity = NodeIdentity(
        device=1, inode=2, owner=os.geteuid(), group=os.getegid(), mode=0o600,
    )
    return TrustedLaunchRegistration(
        schema_version=1,
        config_path=tmp_path / "untrusted-config.json",
        config_sha256="a" * 64,
        config_identity=identity,
        controller_path=tmp_path / "untrusted-controller",
        controller_sha256="b" * 64,
        controller_identity=identity,
    )


def _forbid_launch_input_reads(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unregistered launch attempted filesystem access")

    monkeypatch.setattr(host_policy, "_safe_read_absolute", forbidden)
    monkeypatch.setattr(host_policy, "_safe_directory", forbidden)


def test_missing_host_launch_registration_denies_before_candidate_config_approval_reads(
        monkeypatch):
    monkeypatch.setattr(host_policy, "_TRUSTED_HOST_LAUNCH_REGISTRATION", None)
    _forbid_launch_input_reads(monkeypatch)

    with pytest.raises(HostPolicyError, match="deployment_unapproved"):
        load_trusted_host_launch_config()


def test_malformed_host_launch_registration_denies_before_any_read(monkeypatch, tmp_path):
    malformed = TrustedLaunchRegistration(
        schema_version=True,
        config_path=str(tmp_path / "caller-config.json"),
        config_sha256="not-a-digest",
        config_identity=object(),
        controller_path=tmp_path / "caller-controller",
        controller_sha256="not-a-digest",
        controller_identity=object(),
    )
    monkeypatch.setattr(
        host_policy, "_TRUSTED_HOST_LAUNCH_REGISTRATION", malformed)
    _forbid_launch_input_reads(monkeypatch)

    with pytest.raises(HostPolicyError, match="deployment_unapproved"):
        load_trusted_host_launch_config()


def test_caller_paths_and_hashes_cannot_register_a_trusted_launch(
        monkeypatch, tmp_path):
    forged = _forged_registration(tmp_path)
    assert host_policy._TRUSTED_HOST_LAUNCH_REGISTRATION is None
    monkeypatch.setattr(host_policy, "_TRUSTED_HOST_LAUNCH_REGISTRATION", None)
    _forbid_launch_input_reads(monkeypatch)

    with pytest.raises(TypeError):
        load_trusted_host_launch_config(
            config_path=forged.config_path, config_sha256=forged.config_sha256,
        )
    with pytest.raises(HostPolicyError, match="deployment_unapproved"):
        load_trusted_host_launch_config()


def test_qualification_requires_independent_expectations_and_rejects_forgery(
        monkeypatch, tmp_path):
    from retryloom.replay import host_protocol

    def forbidden(*_args, **_kwargs):
        pytest.fail("qualification verifier read evidence without an expectation")

    monkeypatch.setattr(host_policy, "_read_evidence", forbidden)
    args = ({"qualification": []}, "0" * 64, "0" * 64, "0" * 64, {}, tmp_path)
    with pytest.raises(TypeError, match="expected_by_mode"):
        host_policy._verify_qualification(*args)
    # Missing independent expectation never silently validates the review rows.
    with pytest.raises(host_protocol.ProtocolError) as unsupported:
        host_policy._verify_qualification(*args, expected_by_mode=None)
    assert unsupported.value.code == "contract_unsupported"
    for forged in ({"provider": {}, "check": {}}, {}, ["provider", "check"]):
        with pytest.raises(HostPolicyError, match="invalid qualification expectation"):
            host_policy._verify_qualification(*args, expected_by_mode=forged)


def test_deployment_verifier_requires_explicit_expectation_input():
    with pytest.raises(TypeError, match="expected_by_mode"):
        host_policy.verify_host_deployment(None)

