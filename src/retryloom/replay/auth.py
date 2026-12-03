"""Non-secret Codex boundary descriptor; not authentication or confinement.

The Runner uses this contract to reject execution until an externally managed
runtime/proxy is implemented and verified. It never reads credentials or
provisions a runtime. Valid configuration is not evidence of a working boundary.

The 2026-12-01 owner decision (docs/DECISIONS.md) adds an explicit host
authentication path: with caller opt-in, only allowlisted auth variable NAMES
are selected. Their values may be transferred opaquely to the child, but are
not interpreted, logged, or persisted by Retryloom.
"""
from dataclasses import dataclass, fields
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

from .host_policy import AUTH_ENVIRONMENT_MARKER, HOST_AUTH_ENV_KEYS


class BoundaryConfigurationError(ValueError):
    """Invalid configuration, with messages that never echo input values."""


class BoundaryUnavailableError(RuntimeError):
    """A configured descriptor does not supply an execution boundary."""


def _identifier(value: str) -> bool:
    # Conservative configuration identifiers, not an arbitrary text/log field.
    return (type(value) is str and
            re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", value) is not None and
            re.search(r"(?i)sk-|gh[pousr]_|github_pat_|password|secret|token|credential|auth\.json",
                      value) is None)


def _proxy_endpoint(value: str) -> str:
    """Canonical HTTPS endpoint; no auth, query, headers, or path extensions.

This is syntax validation only: it does not resolve DNS, validate TLS, restrict
egress, check redirects, or establish ownership of the proxy.
"""
    if (type(value) is not str or len(value) > 512 or
            any(ord(char) <= 32 or ord(char) >= 127 for char in value) or
            any(char in value for char in ("@", "?", "#", "\\", "%"))):
        raise BoundaryConfigurationError("invalid proxy endpoint")
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        raise BoundaryConfigurationError("invalid proxy endpoint") from None
    if (parsed.scheme != "https" or not host or parsed.username is not None or
            parsed.password is not None or parsed.path not in ("/v1", "/v1/") or
            parsed.query or parsed.fragment or (port is not None and not 1 <= port <= 65535)):
        raise BoundaryConfigurationError("invalid proxy endpoint")
    if re.fullmatch(r"(?:\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]+)?", parsed.netloc) is None:
        raise BoundaryConfigurationError("invalid proxy endpoint")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if (len(host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels) or not _identifier(host)):
            raise BoundaryConfigurationError("invalid proxy endpoint")
        canonical_host = host
    else:
        if address.is_unspecified or address.is_multicast:
            raise BoundaryConfigurationError("invalid proxy endpoint")
        canonical_host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    suffix = f":{port}" if port is not None and port != 443 else ""
    return f"https://{canonical_host}{suffix}/v1"


@dataclass(frozen=True, slots=True, repr=False)
class CodexAuthBoundary:
    """Immutable, non-secret description of an externally managed boundary.

    No credential path, environment, headers, mounts, or launch commands are
    accepted. The runtime image and network policy are references only; Phase A
    does not inspect their existence or enforcement. Use safe_metadata(), not a
    configuration dump, for evidence/logs. Never treat it as an auth verdict.
    """

    mode: str
    proxy_endpoint: str
    runtime_image_digest: str
    codex_version: str
    provider_identity: str
    model: str
    network_policy_id: str

    def __post_init__(self) -> None:
        if type(self.mode) is not str or self.mode != "external_proxy":
            raise BoundaryConfigurationError("unsupported authentication boundary mode")
        if type(self.provider_identity) is not str or self.provider_identity != "openai":
            raise BoundaryConfigurationError("unsupported provider identity")
        if (type(self.runtime_image_digest) is not str or
                re.fullmatch(r"sha256:[0-9a-f]{64}", self.runtime_image_digest) is None):
            raise BoundaryConfigurationError("invalid runtime image digest")
        if (type(self.codex_version) is not str or
                re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", self.codex_version) is None):
            raise BoundaryConfigurationError("invalid Codex version")
        if not _identifier(self.model) or not _identifier(self.network_policy_id):
            raise BoundaryConfigurationError("invalid model or network policy identifier")
        object.__setattr__(self, "proxy_endpoint", _proxy_endpoint(self.proxy_endpoint))

    @classmethod
    def from_mapping(cls, values: dict) -> "CodexAuthBoundary":
        # Do not include user-supplied keys/values in errors, even on unknown fields.
        if type(values) is not dict or set(values) != {field.name for field in fields(cls)}:
            raise BoundaryConfigurationError("boundary configuration requires exactly the supported fields")
        return cls(**values)

    @property
    def fingerprint(self) -> str:
        canonical = json.dumps({field.name: getattr(self, field.name) for field in fields(self)},
                               sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def safe_metadata(self) -> dict:
        """Allowlisted evidence only; excludes endpoint and arbitrary identifiers."""
        return {"descriptor_version": 1, "mode": "external_proxy",
                "provider_identity": "openai", "fingerprint": self.fingerprint,
                "validation_scope": "descriptor_only", "execution_ready": False}

    def require_execution_ready(self) -> None:
        """Fail closed: external runtime/proxy enforcement is not implemented."""
        raise BoundaryUnavailableError("external runtime/proxy execution boundary is not implemented")

    def __repr__(self) -> str:
        return f"CodexAuthBoundary(fingerprint='{self.fingerprint}', execution_ready=False)"


