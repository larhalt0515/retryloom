"""Signed, replay-bound isolation-only runtime status.

The signer is a host/controller responsibility. This module never creates a
trust anchor, never reads a key file, and never emits AUTHENTICATED_READY.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .auth import BoundaryConfigurationError, BoundaryUnavailableError


_FIELDS = frozenset({
    "status", "runtime_id", "session_id", "boot_id", "nonce", "operation",
    "issued_at", "expires_at", "image_digest", "artifact_sha256",
    "codex_version", "model", "source_excluded", "host_mounts",
    "network_default_deny", "tool_network_disabled", "descendants_contained",
    "auth_state_ready",
})
_SIGNED_FIELDS = _FIELDS
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_NONCE = re.compile(r"[0-9a-f]{64}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")


@dataclass(frozen=True)
class RuntimeIdentity:
    """Public identity pinned by a trusted descriptor, never by a status reply."""

    runtime_id: str
    session_id: str
    boot_id: str

    @classmethod
    def from_mapping(cls, value: dict) -> RuntimeIdentity:
        names = {"runtime_id", "session_id", "boot_id"}
        if (type(value) is not dict or set(value) != names or
                any(type(v) is not str or not _IDENTIFIER.fullmatch(v) for v in value.values())):
            _reject("managed runtime identity rejected")
        return cls(**value)

    def as_dict(self) -> dict[str, str]:
        return {"runtime_id": self.runtime_id, "session_id": self.session_id, "boot_id": self.boot_id}


def verify_response_binding(payload: dict, identity: RuntimeIdentity | None, *, now: float) -> float:
    """Check already-signed IPC context; return a bounded remaining lifetime.

    This validates identity/freshness only. Authentication and isolation facts
    remain separate mandatory checks; no READY status is issued here.
    """
    try:
        if identity is None or type(payload) is not dict:
            raise ValueError
        received = RuntimeIdentity.from_mapping(payload.get('runtime_identity'))
        issued, expires = payload.get('issued_at'), payload.get('expires_at')
        if (received != identity or type(issued) is not int or type(expires) is not int or
                not 0 < expires - issued <= 300 or type(now) not in (int, float) or
                not math.isfinite(now) or now < issued - 5 or now >= expires):
            raise ValueError
    except (BoundaryConfigurationError, ValueError, TypeError):
        raise BoundaryUnavailableError('managed guest identity/freshness is not ready') from None
    return min(expires - now, 300)


def _reject(message: str = "managed isolation attestation rejected") -> None:
    raise BoundaryConfigurationError(message)


def _validate_inputs(values: dict[str, Any]) -> None:
    for field in ("runtime_id", "session_id", "boot_id", "operation", "model"):
        if type(values[field]) is not str or not _IDENTIFIER.fullmatch(values[field]):
            _reject()
    if (type(values["nonce"]) is not str or not _NONCE.fullmatch(values["nonce"]) or
            type(values["image_digest"]) is not str or
            not re.fullmatch(r"sha256:[0-9a-f]{64}\Z", values["image_digest"]) or
            type(values["artifact_sha256"]) is not str or
            not _HASH.fullmatch(values["artifact_sha256"]) or
            type(values["codex_version"]) is not str or
            not _VERSION.fullmatch(values["codex_version"])):
        _reject()
    if (type(values["issued_at"]) is not int or type(values["expires_at"]) is not int or
            values["expires_at"] <= values["issued_at"] or
            values["expires_at"] - values["issued_at"] > 300):
        _reject()


def status_signing_bytes(status: dict[str, Any]) -> bytes:
    if type(status) is not dict or set(status) != _SIGNED_FIELDS:
        _reject()
    return json.dumps(status, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def issue_isolation_status(key: Ed25519PrivateKey, **values: Any) -> dict[str, Any]:
    """Sign a bounded ``ISOLATION_ONLY`` status in the trusted controller."""
    if not isinstance(key, Ed25519PrivateKey):
        _reject("isolation status signer rejected")
    _validate_inputs(values)
    status = {
        **values,
        "status": "ISOLATION_ONLY",
        "source_excluded": True,
        "host_mounts": [],
        "network_default_deny": True,
        "tool_network_disabled": True,
        "descendants_contained": True,
        "auth_state_ready": False,
    }
    if set(status) != _SIGNED_FIELDS:
        _reject()
    status["status_signature"] = base64.b64encode(key.sign(status_signing_bytes(status))).decode("ascii")
    return status


def verify_isolation_status(
    status: dict[str, Any], *, trust_public_key: bytes,
    expected_public_key_sha256: str, now: int | float,
    expected_runtime_id: str, expected_session_id: str, expected_boot_id: str,
    expected_nonce: str, expected_operation: str, expected_image_digest: str,
    expected_artifact_sha256: str, expected_codex_version: str,
    expected_model: str, clock_skew_seconds: int = 5,
) -> dict[str, Any]:
    """Verify freshness and all bindings; return no execution authorization."""
    if (type(status) is not dict or set(status) != _SIGNED_FIELDS | {"status_signature"} or
            type(trust_public_key) is not bytes or len(trust_public_key) != 32 or
            not _HASH.fullmatch(expected_public_key_sha256) or
            hashlib.sha256(trust_public_key).hexdigest() != expected_public_key_sha256 or
            type(now) not in (int, float) or not math.isfinite(now) or
            type(clock_skew_seconds) is not int or not 0 <= clock_skew_seconds <= 60):
        raise BoundaryUnavailableError("managed isolation attestation is invalid")
    signature_text = status.get("status_signature")
    unsigned = dict(status)
    unsigned.pop("status_signature", None)
    try:
        signature = base64.b64decode(signature_text, validate=True)
        if len(signature) != 64:
            raise ValueError
        Ed25519PublicKey.from_public_bytes(trust_public_key).verify(
            signature, status_signing_bytes(unsigned),
        )
    except (binascii.Error, InvalidSignature, TypeError, ValueError, UnicodeError):
        raise BoundaryUnavailableError("managed isolation attestation is invalid") from None
    try:
        _validate_inputs(unsigned)
        if (unsigned["status"] != "ISOLATION_ONLY" or
                unsigned["auth_state_ready"] is not False or
                unsigned["source_excluded"] is not True or
                unsigned["host_mounts"] != [] or
                unsigned["network_default_deny"] is not True or
                unsigned["tool_network_disabled"] is not True or
                unsigned["descendants_contained"] is not True or
                unsigned["runtime_id"] != expected_runtime_id or
                unsigned["session_id"] != expected_session_id or
                unsigned["boot_id"] != expected_boot_id or
                unsigned["nonce"] != expected_nonce or
                unsigned["operation"] != expected_operation or
                unsigned["image_digest"] != expected_image_digest or
                unsigned["artifact_sha256"] != expected_artifact_sha256 or
                unsigned["codex_version"] != expected_codex_version or
                unsigned["model"] != expected_model or
                now < unsigned["issued_at"] - clock_skew_seconds or
                now > unsigned["expires_at"]):
            raise ValueError
    except (BoundaryConfigurationError, TypeError, ValueError):
        raise BoundaryUnavailableError("managed isolation attestation binding rejected") from None
    return {**unsigned, "verified": True, "execution_authorized": False}
