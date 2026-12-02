"""Offline contract tests only; no sandbox, authentication, or E2E claim."""
from dataclasses import FrozenInstanceError
import json
import socket
import subprocess

import pytest

from retryloom.replay.auth import (BoundaryConfigurationError,
                                   BoundaryUnavailableError, CodexAuthBoundary)


def config(**changes):
    values = dict(mode="external_proxy", proxy_endpoint="https://proxy.example.invalid/v1",
                  runtime_image_digest="sha256:" + "a" * 64, codex_version="0.162.0",
                  provider_identity="openai", model="fixture-model", network_policy_id="offline-policy")
    values.update(changes)
    return values


def test_valid_descriptor_is_not_execution_permission():
    boundary = CodexAuthBoundary.from_mapping(config())
    assert boundary.safe_metadata()["execution_ready"] is False
    assert boundary.safe_metadata()["validation_scope"] == "descriptor_only"
    with pytest.raises(BoundaryUnavailableError, match="not implemented"):
        boundary.require_execution_ready()


@pytest.mark.parametrize("missing", list(config()))
def test_missing_required_field_fails_closed(missing):
    values = config(); del values[missing]
    with pytest.raises(BoundaryConfigurationError):
        CodexAuthBoundary.from_mapping(values)


@pytest.mark.parametrize("extra", ["api_key", "auth_json", "credential_path", "headers",
                                  "environment", "mounts", "command", "execution_ready"])
def test_no_credentials_or_runtime_override_fields(extra):
    with pytest.raises(BoundaryConfigurationError) as caught:
        CodexAuthBoundary.from_mapping(config(**{extra: "SYNTHETIC_SECRET_CANARY"}))
    assert "SYNTHETIC_SECRET_CANARY" not in str(caught.value)
    assert extra not in str(caught.value)


@pytest.mark.parametrize("values", [None, [], "SYNTHETIC_SECRET_CANARY", {}, {"secret": "canary"}])
def test_malformed_mapping_has_safe_error(values):
    with pytest.raises(BoundaryConfigurationError) as caught:
        CodexAuthBoundary.from_mapping(values)
    assert "CANARY" not in str(caught.value)


@pytest.mark.parametrize("endpoint", [
    "http://proxy.example.invalid/v1", "file:///v1", "https://user:CANARY@proxy.invalid/v1",
    "https://proxy.invalid/v1?token=CANARY", "https://proxy.invalid/v1#CANARY",
    "https://proxy.invalid/v1?", "https://proxy.invalid/v1#", "https://proxy.invalid/other",
    "https://proxy.invalid/v1/../auth.json", "https://proxy.invalid/%76%31",
    "https://proxy.invalid\\CANARY/v1", "https://proxy.invalid/v1\n",
    " https://proxy.invalid/v1", "https://proxy.invalid:0/v1", "https://proxy.invalid:65536/v1",
    "https://proxy.invalid:CANARY/v1", "https://[broken/v1", "https:///v1",
    "https://bad_label.invalid/v1", "https://proxy.invalid./v1", "https://0.0.0.0/v1",
    "https://224.0.0.1/v1", "https://[::]/v1", "https://api-secret-canary.invalid/v1",
    "https://proxy.invalid:/v1", "https://[::1]unexpected/v1",
])
def test_unsafe_endpoint_rejected_without_echo(endpoint):
    with pytest.raises(BoundaryConfigurationError) as caught:
        CodexAuthBoundary.from_mapping(config(proxy_endpoint=endpoint))
    assert str(caught.value) == "invalid proxy endpoint"
    assert caught.value.__cause__ is None


@pytest.mark.parametrize("changes", [
    {"mode": "host_login"}, {"mode": None}, {"provider_identity": "other"},
    {"runtime_image_digest": "latest"}, {"runtime_image_digest": "sha256:" + "A" * 64},
    {"codex_version": "latest"}, {"codex_version": 162}, {"model": ""},
    {"model": "sk-SYNTHETIC_SECRET_CANARY"}, {"model": ["fixture"]},
    {"network_policy_id": "../outside"}, {"network_policy_id": "token-canary"},
    {"proxy_endpoint": 1},
])
def test_invalid_fields_rejected(changes):
    with pytest.raises(BoundaryConfigurationError) as caught:
        CodexAuthBoundary.from_mapping(config(**changes))
    assert "CANARY" not in str(caught.value)


def test_canonical_endpoint_and_order_produce_identical_hash():
    first = CodexAuthBoundary.from_mapping(config())
    values = config(proxy_endpoint="https://PROXY.EXAMPLE.INVALID:443/v1/")
    second = CodexAuthBoundary.from_mapping(dict(reversed(list(values.items()))))
    assert first == second
    assert len(first.fingerprint) == 64
    assert [first.fingerprint for _ in range(10)] == [second.fingerprint] * 10


@pytest.mark.parametrize("changes", [
    {"proxy_endpoint": "https://other.example.invalid/v1"},
    {"runtime_image_digest": "sha256:" + "b" * 64}, {"codex_version": "0.163.0"},
    {"model": "other-model"}, {"network_policy_id": "other-policy"},
])
def test_material_configuration_change_changes_fingerprint(changes):
    assert CodexAuthBoundary.from_mapping(config()).fingerprint != CodexAuthBoundary.from_mapping(config(**changes)).fingerprint


def test_descriptor_is_immutable_and_independent_of_input():
    values = config(); boundary = CodexAuthBoundary.from_mapping(values)
    before = boundary.fingerprint
    values["proxy_endpoint"] = "https://other.example.invalid/v1"
    with pytest.raises(FrozenInstanceError):
        boundary.mode = "host_login"
    assert boundary.fingerprint == before
    metadata = boundary.safe_metadata(); metadata["execution_ready"] = True
    assert boundary.safe_metadata()["execution_ready"] is False


def test_metadata_and_repr_do_not_dump_configuration():
    boundary = CodexAuthBoundary.from_mapping(config())
    output = json.dumps(boundary.safe_metadata()) + repr(boundary) + str(boundary)
    for value in (boundary.proxy_endpoint, boundary.model, boundary.network_policy_id,
                  boundary.runtime_image_digest, boundary.codex_version):
        assert value not in output
    assert set(boundary.safe_metadata()) == {"descriptor_version", "mode", "provider_identity",
                                           "fingerprint", "validation_scope", "execution_ready"}


@pytest.mark.parametrize("endpoint", ["https://127.0.0.1:8443/v1", "https://[::1]:8443/v1"])
def test_literal_endpoint_is_syntax_only(endpoint):
    boundary = CodexAuthBoundary.from_mapping(config(proxy_endpoint=endpoint))
    assert boundary.proxy_endpoint == endpoint
    with pytest.raises(BoundaryUnavailableError):
        boundary.require_execution_ready()


def test_contract_never_reads_files_environment_or_starts_processes(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("forbidden side effect")

    from pathlib import Path
    import builtins
    import os
    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(os, "environ", {})
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    boundary = CodexAuthBoundary.from_mapping(config())
    assert boundary.safe_metadata()["validation_scope"] == "descriptor_only"
    with pytest.raises(BoundaryUnavailableError):
        boundary.require_execution_ready()
    assert list(tmp_path.iterdir()) == []


def test_offline_storage_of_safe_metadata_is_not_auth_evidence():
    import sqlite3
    boundary = CodexAuthBoundary.from_mapping(config())
    with sqlite3.connect(":memory:") as connection:
        connection.execute("CREATE TABLE offline_contract (metadata TEXT)")
        connection.execute("INSERT INTO offline_contract VALUES (?)", (json.dumps(boundary.safe_metadata()),))
        restored = json.loads(connection.execute("SELECT metadata FROM offline_contract").fetchone()[0])
    assert restored == boundary.safe_metadata()
    assert restored["execution_ready"] is False
    assert "proxy_endpoint" not in restored
