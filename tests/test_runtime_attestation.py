"""Offline signed isolation-only status tests."""
from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from retryloom.replay.auth import BoundaryUnavailableError
from retryloom.replay.runtime_attestation import (
    issue_isolation_status,
    verify_isolation_status,
)


def _inputs():
    now = int(time.time())
    return dict(
        runtime_id="runtime-01",
        session_id="session-01",
        boot_id="boot-01",
        nonce="a" * 64,
        operation="status",
        issued_at=now,
        expires_at=now + 30,
        image_digest="sha256:" + "1" * 64,
        artifact_sha256="2" * 64,
        codex_version="0.162.1",
        model="offline-model",
    )


def test_isolation_status_is_signed_bound_and_never_execution_ready():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    status = issue_isolation_status(key, **_inputs())
    verified = verify_isolation_status(
        status, trust_public_key=public, expected_public_key_sha256=_sha(public),
        now=int(time.time()), **_inputs_for_verify(),
    )
    assert verified["status"] == "ISOLATION_ONLY"
    assert verified["auth_state_ready"] is False
    assert verified["execution_authorized"] is False


def _sha(value: bytes) -> str:
    import hashlib
    return hashlib.sha256(value).hexdigest()


def _inputs_for_verify():
    values = _inputs()
    return {
        "expected_runtime_id": values["runtime_id"],
        "expected_session_id": values["session_id"],
        "expected_boot_id": values["boot_id"],
        "expected_nonce": values["nonce"],
        "expected_operation": values["operation"],
        "expected_image_digest": values["image_digest"],
        "expected_artifact_sha256": values["artifact_sha256"],
        "expected_codex_version": values["codex_version"],
        "expected_model": values["model"],
    }


@pytest.mark.parametrize("mutation", ["nonce", "operation", "runtime_id", "auth_state_ready"])
def test_isolation_status_replay_or_forgery_is_rejected(mutation):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    status = issue_isolation_status(key, **_inputs())
    if mutation == "auth_state_ready":
        status["auth_state_ready"] = True
    else:
        status[mutation] = "tampered"
    with pytest.raises(BoundaryUnavailableError):
        verify_isolation_status(
            status, trust_public_key=public,
            expected_public_key_sha256=_sha(public), now=int(time.time()),
            **_inputs_for_verify(),
        )


def test_expired_isolation_status_is_rejected():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    values = _inputs()
    values["issued_at"] -= 100
    values["expires_at"] -= 50
    status = issue_isolation_status(key, **values)
    with pytest.raises(BoundaryUnavailableError):
        verify_isolation_status(
            status, trust_public_key=public,
            expected_public_key_sha256=_sha(public), now=int(time.time()),
            **_inputs_for_verify(),
        )
