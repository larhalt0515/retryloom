"""Strict stage-2 IPC contract for the host-supervised limited-PGID protocol.

This module implements the `/2` protocol defined in BOUNDARY_STAGE2_DESIGN_ADDENDUM_20261207.md §2.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import binascii
import hashlib
import json
import re
import secrets
import threading
import time
from types import MappingProxyType
from typing import NoReturn, Protocol, cast
from datetime import datetime
import unicodedata


class _Process(Protocol):
    def poll(self) -> int | None: ...


class _LineReader(Protocol):
    def readline(self, size: int = ..., /) -> bytes: ...


PROTOCOL = "retryloom-host-supervisor/2"
CONTRACT_ID = "host_supervised_pgid_v1"
LEASE_TTL_NS = 5_000_000_000
MAX_CONTROL_FRAME = 65_536
MAX_EXECUTE_FRAME = 1_048_576
MAX_PROMPT_BYTES = 1_048_576
MAX_CHILD_CHUNK = 32_768
MAX_OUTPUT = 1_048_576
MAX_JSON_DEPTH = 16
MAX_PID = 2_147_483_647
MAX_U32 = 4_294_967_295
MAX_U64 = 18_446_744_073_709_551_615
RUN_TIMEOUT_NS = 1_800_000_000_000
CHECK_TIMEOUT_NS = 60_000_000_000
AUTH_NAME = "CODEX_API_KEY"

CONTROLLER = "controller"
SUPERVISOR = "supervisor"

EVENTS = frozenset({
    "hello", "prepare", "prepared", "blocked", "execute", "started",
    "child_output", "terminal", "cancel",
})
CONTROLLER_EVENTS = frozenset({"hello", "prepare", "execute", "cancel"})
SUPERVISOR_EVENTS = frozenset({
    "hello", "prepared", "blocked", "started", "child_output", "terminal",
})
CAPABILITIES = (
    "bounded_output_v1", "deny_default_fs_v1", "env_allowlist_v1",
    "limited_pgid_stop_v1", "offline_same_profile_probe_v1",
    "one_shot_lease_v1", "strict_ipc_v1",
)
STOP_FAILURE_CODES = frozenset({
    "process_group_presence_unverified", "signal_permission_denied",
    "process_group_stop_timeout", "process_group_members_unverified",
    "escaped_process_sweep_unverified", "process_identity_unverified",
    "process_group_survivors", "leader_reap_unconfirmed",
    "stop_receipt_limit", "stop_internal_error",
})
FAILURE_CODES = frozenset({
    "identity_mismatch", "deployment_unapproved", "runtime_unpinned",
    "policy_rejected", "probe_failed", "nested_execution_unverified",
    "contract_unsupported", "layout_invalid", "input_binding_mismatch",
    "auth_configuration_invalid", "protocol_invalid", "frame_limit",
    "handshake_timeout", "prepare_timeout", "lease_expired", "lease_invalid",
    "request_mismatch", "caller_cancelled", "controller_shutdown",
    "watchdog_deadline", "controller_eof", "execution_timeout", "spawn_failed",
    "provider_or_cli_error", "child_nonzero", "provider_terminal_missing",
    "output_limit", "pipe_drain_failed", "cleanup_unverified",
    "escaped_process_observed", "receipt_persistence_failed", "internal_error",
})
CANCEL_REASONS = frozenset({"caller_cancelled", "controller_shutdown", "watchdog_deadline"})
STATE_NAMES = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")

_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}", re.ASCII)
_LAYOUT_KIND = {"seed": "seed", "run": "measured_run", "check": "required_check"}
PROBE_TEST_IDS = (
    "external_read", "external_write", "fd_environment", "internal_rw",
    "protected_entries", "root_identity",
)
_PROBE_FIELDS = frozenset({
    "schema_version", "scope", "request_sha256", "deployment_sha256",
    "policy_sha256", "runtime_inventory_sha256", "layout_identity_sha256",
    "probe_suite_sha256", "run_id", "results", "auth_forwarded",
    "provider_dispatched", "external_communication_observed",
    "fixture_cleanup_complete", "passed",
})
_PROBE_RESULT_FIELDS = frozenset({"test_id", "status", "evidence_sha256"})

_REQUEST_FIELDS = frozenset({
    "schema_version", "operation", "contract_id", "source_identity_sha256",
    "deployment_sha256", "supervisor_manifest_sha256", "runtime_inventory_sha256",
    "policy_sha256", "layout", "layout_identity_sha256", "model", "auth_names",
    "host_auth_opt_in", "timeout_ns", "seed", "task_sha256", "prompt_sha256",
    "prompt_bytes", "check_id", "check_argv_sha256", "input_binding_sha256",
})
_REQUEST_DIGESTS = (
    "source_identity_sha256", "deployment_sha256", "supervisor_manifest_sha256",
    "runtime_inventory_sha256", "policy_sha256", "layout_identity_sha256",
    "task_sha256", "input_binding_sha256",
)
_LAYOUT_FIELDS = frozenset({"kind", "repository", "state_root", "fixed_path", "identities"})
_IDENTITY_FIELDS = frozenset({"path", "device", "inode", "owner", "mode"})
_PROCESS_FIELDS = frozenset({"pid", "ppid", "pgid", "started_at"})
_STOP_FIELDS = frozenset({
    "pgid", "stopped_pids", "escaped_pids", "surviving_group_pids", "pgid_stopped",
    "leader_reaped", "failure_code", "snapshot_sha256", "sweep_complete",
    "evidence_complete", "termination_scope", "all_descendants_termination_verified",
})
_OUTCOME_FIELDS = frozenset({
    "request_sha256", "status", "reason_code", "launch_attempts",
    "native_cli_spawn_attempts", "target_exec_observed", "child_returncode",
    "stdout_bytes", "stderr_bytes", "stdout_sha256", "stderr_sha256",
    "output_limit_reached", "duration_ns", "stop", "pipe_drain_complete",
    "layout_unchanged", "cleanup_disposition", "execution_ready_at_dispatch",
    "authentication_passed",
})
_FRAME_FIELDS = frozenset({"protocol", "run_id", "nonce", "seq", "event", "payload"})


class ProtocolError(ValueError):
    """A malformed or contract-incompatible protocol value.

    ``code`` is a member of the closed FailureCode set.  Messages are fixed
    strings and never quote received values.
    """

    def __init__(self, message: str, code: str = "protocol_invalid") -> None:
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------
# Immutable typed values


@dataclass(frozen=True, slots=True, repr=False)
class DirectoryIdentity:
    path: str
    device: int
    inode: int
    owner: int
    mode: int

    def __repr__(self) -> str:
        return "DirectoryIdentity(<identity>)"


@dataclass(frozen=True, slots=True, repr=False)
class ExecutionLayout:
    kind: str
    repository: str
    state_root: str
    fixed_path: str
    identities: tuple[DirectoryIdentity, ...]

    def __repr__(self) -> str:
        return f"ExecutionLayout(kind={self.kind!r}, paths=<omitted>)"


@dataclass(frozen=True, slots=True, repr=False)
class HostExecutionRequest:
    schema_version: int
    operation: str
    contract_id: str
    source_identity_sha256: str
    deployment_sha256: str
    supervisor_manifest_sha256: str
    runtime_inventory_sha256: str
    policy_sha256: str
    layout: ExecutionLayout
    layout_identity_sha256: str
    model: str | None
    auth_names: tuple[str, ...]
    host_auth_opt_in: bool
    timeout_ns: int
    seed: int
    task_sha256: str
    prompt_sha256: str | None
    prompt_bytes: int
    check_id: str | None
    check_argv_sha256: str | None
    input_binding_sha256: str

    def __repr__(self) -> str:
        return "HostExecutionRequest(<validated>)"


@dataclass(frozen=True, slots=True, repr=False)
class ProbeResult:
    test_id: str
    status: str
    evidence_sha256: str

    def __repr__(self) -> str:
        return f"ProbeResult(test_id={self.test_id!r}, status={self.status!r})"


@dataclass(frozen=True, slots=True, repr=False)
class ProbeReceipt:
    schema_version: int
    scope: str
    request_sha256: str
    deployment_sha256: str
    policy_sha256: str
    runtime_inventory_sha256: str
    layout_identity_sha256: str
    probe_suite_sha256: str
    run_id: str
    results: tuple[ProbeResult, ...]
    auth_forwarded: bool
    provider_dispatched: bool
    external_communication_observed: bool | None
    fixture_cleanup_complete: bool
    passed: bool

    def __repr__(self) -> str:
        return f"ProbeReceipt(run_id={self.run_id!r}, passed={self.passed!r})"


@dataclass(frozen=True, slots=True, repr=False)
class ProcessIdentity:
    pid: int
    ppid: int
    pgid: int
    started_at: tuple[int, int]

    def __repr__(self) -> str:
        return "ProcessIdentity(<identity>)"


@dataclass(frozen=True, slots=True, repr=False)
class HostStopReceipt:
    pgid: int | None
    stopped_pids: tuple[int, ...]
    escaped_pids: tuple[int, ...]
    surviving_group_pids: tuple[int, ...]
    pgid_stopped: bool
    leader_reaped: bool
    failure_code: str | None
    snapshot_sha256: str | None
    sweep_complete: bool
    evidence_complete: bool
    termination_scope: str
    all_descendants_termination_verified: bool

    def __repr__(self) -> str:
        return "HostStopReceipt(<process-group evidence>)"


@dataclass(frozen=True, slots=True, repr=False)
class HostExecutionOutcome:
    request_sha256: str
    status: str
    reason_code: str
    launch_attempts: int
    native_cli_spawn_attempts: int
    target_exec_observed: bool | None
    child_returncode: int | None
    stdout_bytes: int
    stderr_bytes: int
    stdout_sha256: str
    stderr_sha256: str
    output_limit_reached: bool
    duration_ns: int
    stop: HostStopReceipt
    pipe_drain_complete: bool
    layout_unchanged: bool
    cleanup_disposition: str
    execution_ready_at_dispatch: bool
    authentication_passed: None

    def __repr__(self) -> str:
        return f"HostExecutionOutcome(status={self.status!r}, reason={self.reason_code!r})"


@dataclass(frozen=True, slots=True, repr=False)
class ProtocolFrame:
    """A validated frame.  ``payload`` is deeply immutable; ``parsed`` holds
    the typed value of the payload (request, outcome, process identity,
    decoded prompt/output bytes) where the event has one."""

    protocol: str
    run_id: str
    nonce: str
    seq: int
    event: str
    payload: MappingProxyType
    parsed: object = None

    def __repr__(self) -> str:
        return f"ProtocolFrame(event={self.event!r}, seq={self.seq})"


@dataclass(frozen=True, slots=True, repr=False)
class ArtifactRef:
    path: str
    sha256: str
    bytes: int

    def __repr__(self) -> str:
        return "ArtifactRef(<pinned>)"


@dataclass(frozen=True, slots=True)
class NodeIdentity:
    device: int
    inode: int
    owner: int
    group: int
    mode: int


@dataclass(frozen=True, slots=True, repr=False)
class FilePin:
    path: str
    identity: NodeIdentity
    nlink: int
    bytes: int
    sha256: str

    def __repr__(self) -> str:
        return "FilePin(<pinned>)"


# --------------------------------------------------------------------------
# Scalar validators.  Every check tests ``type(...) is`` before comparing or
# hashing, so hostile or unhashable values fail closed.


def _keys(value: object, expected: frozenset[str], label: str) -> dict:
    if type(value) is not dict or value.keys() != expected:
        raise ProtocolError(f"invalid {label} schema")
    return value


def _const(value: object, expected: str, label: str) -> str:
    if type(value) is not str or value != expected:
        raise ProtocolError(f"invalid {label}")
    return value


def _choice(value: object, choices: frozenset[str], label: str) -> str:
    if type(value) is not str or value not in choices:
        raise ProtocolError(f"invalid {label}")
    return value


def _integer(value: object, low: int, high: int, label: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ProtocolError(f"invalid {label}")
    return value


def _bool(value: object, label: str) -> bool:
    if type(value) is not bool:
        raise ProtocolError(f"invalid {label}")
    return value


def _digest(value: object, label: str) -> str:
    if type(value) is not str or not _DIGEST.fullmatch(value):
        raise ProtocolError(f"invalid {label}")
    return value


def _nullable_digest(value: object, label: str) -> str | None:
    return None if value is None else _digest(value, label)


def _id(value: object, label: str) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        raise ProtocolError(f"invalid {label}")
    return value


def _utf8_size(value: str, label: str) -> int:
    try:
        return len(value.encode("utf-8", "strict"))
    except UnicodeError:
        raise ProtocolError(f"invalid {label}") from None


def _text(value: object, label: str) -> str:
    if type(value) is not str:
        raise ProtocolError(f"invalid {label}")
    if (not 1 <= _utf8_size(value, label) <= 256 or
            any(unicodedata.category(ch) == "Cc" for ch in value)):
        raise ProtocolError(f"invalid {label}")
    return value


def _path(value: object, label: str = "path") -> str:
    if type(value) is not str:
        raise ProtocolError(f"invalid {label}")
    size = _utf8_size(value, label)
    if (not 1 <= size <= 4096 or not value.startswith("/") or "\x00" in value or
            "\r" in value or "\n" in value):
        raise ProtocolError(f"invalid {label}")
    if value != "/" and any(part in {"", ".", ".."} for part in value.split("/")[1:]):
        raise ProtocolError(f"invalid {label}")
    return value


def validate_digest(value: object, label: str = "digest") -> str:
    return _digest(value, label)


def validate_id(value: object, label: str = "id") -> str:
    return _id(value, label)


def validate_text(value: object, label: str = "text") -> str:
    return _text(value, label)


def validate_path(value: object, label: str = "path") -> str:
    return _path(value, label)


def validate_rel_path(value: object, label: str = "relative path") -> str:
    if type(value) is not str:
        raise ProtocolError(f"invalid {label}")
    size = _utf8_size(value, label)
    if (not 1 <= size <= 4096 or value.startswith("/") or value.endswith("/") or
            "\\" in value or any(unicodedata.category(ch) == "Cc" for ch in value) or
            any(part in {"", ".", ".."} for part in value.split("/"))):
        raise ProtocolError(f"invalid {label}")
    return value


def validate_arg(value: object, label: str = "argument") -> str:
    if type(value) is not str:
        raise ProtocolError(f"invalid {label}")
    size = _utf8_size(value, label)
    if not 1 <= size <= 4096 or any(
            unicodedata.category(ch) == "Cc" for ch in value):
        raise ProtocolError(f"invalid {label}")
    return value


def validate_utc(value: object, label: str = "UTC timestamp") -> str:
    if (type(value) is not str or
            not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                             value, re.ASCII)):
        raise ProtocolError(f"invalid {label}")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ProtocolError(f"invalid {label}") from None
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ProtocolError(f"invalid {label}")
    return value


def validate_uuid(value: object, label: str = "UUID") -> str:
    if (type(value) is not str or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            value, re.ASCII)):
        raise ProtocolError(f"invalid {label}")
    return value


def validate_u32(value: object, label: str = "U32") -> int:
    return _integer(value, 0, MAX_U32, label)


def validate_u64(value: object, label: str = "U64") -> int:
    return _integer(value, 0, MAX_U64, label)


def validate_bool(value: object, label: str = "boolean") -> bool:
    return _bool(value, label)


def validate_artifact_ref(value: object, *, max_bytes: int,
                          allow_empty: bool = False,
                          label: str = "artifact reference") -> ArtifactRef:
    fields = _keys(value, frozenset({"path", "sha256", "bytes"}), label)
    path = _path(fields["path"], f"{label} path")
    digest = _digest(fields["sha256"], f"{label} digest")
    size = _integer(fields["bytes"], 0 if allow_empty else 1, max_bytes,
                    f"{label} byte count")
    return ArtifactRef(path, digest, size)


def validate_node_identity(value: object, label: str = "node identity") -> NodeIdentity:
    fields = _keys(value, frozenset({"device", "inode", "owner", "group", "mode"}), label)
    return NodeIdentity(
        _integer(fields["device"], 0, MAX_U64, f"{label} device"),
        _integer(fields["inode"], 1, MAX_U64, f"{label} inode"),
        _integer(fields["owner"], 0, MAX_U32, f"{label} owner"),
        _integer(fields["group"], 0, MAX_U32, f"{label} group"),
        _integer(fields["mode"], 0, 4095, f"{label} mode"),
    )


def validate_file_pin(value: object, *, max_bytes: int,
                      label: str = "file pin") -> FilePin:
    fields = _keys(value, frozenset({"path", "identity", "nlink", "bytes", "sha256"}),
                   label)
    if type(fields["nlink"]) is not int or fields["nlink"] != 1:
        raise ProtocolError(f"invalid {label} link count")
    return FilePin(
        _path(fields["path"], f"{label} path"),
        validate_node_identity(fields["identity"], f"{label} identity"),
        1,
        _integer(fields["bytes"], 1, max_bytes, f"{label} byte count"),
        _digest(fields["sha256"], f"{label} digest"),
    )


def _base64(value: object, label: str) -> bytes:
    if type(value) is not str or not value.isascii() or not _B64.fullmatch(value):
        raise ProtocolError(f"invalid {label}")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ProtocolError(f"invalid {label}") from None
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ProtocolError(f"noncanonical {label}")
    return decoded


def _sorted_pid_set(value: object, label: str) -> tuple[int, ...]:
    if type(value) is not list or len(value) > 1024:
        raise ProtocolError(f"invalid {label}")
    parsed = tuple(_integer(pid, 1, MAX_PID, label) for pid in value)
    if any(a >= b for a, b in zip(parsed, parsed[1:])):
        raise ProtocolError(f"{label} must be an ascending set")
    return parsed


def _parent(path: str) -> str:
    return path.rsplit("/", 1)[0] or "/"


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[1]


# --------------------------------------------------------------------------
# JSON entry and canonical form


def _check_tree(value: object, depth: int = 1) -> None:
    """Reject anything outside the JSON data model or deeper than 16."""
    if type(value) is dict or type(value) is list:
        if depth > MAX_JSON_DEPTH:
            raise ProtocolError("JSON nesting limit exceeded")
        if type(value) is dict:
            for key, item in value.items():
                if type(key) is not str:
                    raise ProtocolError("invalid JSON object key")
                _utf8_size(key, "JSON string")
                _check_tree(item, depth + 1)
        else:
            for item in cast(list, value):
                _check_tree(item, depth + 1)
    elif type(value) is str:
        _utf8_size(value, "JSON string")
    elif value is not None and type(value) is not int and type(value) is not bool:
        raise ProtocolError("invalid JSON value type")


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise ProtocolError("duplicate JSON key")
        obj[key] = value
    return obj


def _integer_token(token: str) -> int:
    if token == "-0":
        raise ProtocolError("negative zero is forbidden")
    return int(token)


def _reject_float(_token: str) -> None:
    raise ProtocolError("non-integer JSON numbers are forbidden")


def _reject_constant(_token: str) -> None:
    raise ProtocolError("non-finite JSON numbers are forbidden")


def decode_json_line(raw: bytes, *, limit: int = MAX_CONTROL_FRAME) -> dict:
    """Decode exactly one complete LF-terminated UTF-8 JSON object line."""
    if type(raw) is not bytes:
        raise ProtocolError("frame must be bytes")
    if len(raw) > limit:
        raise ProtocolError("frame exceeds size limit", "frame_limit")
    if raw[-1:] != b"\n":
        raise ProtocolError("unterminated frame")
    if raw.count(b"\n") != 1 or b"\r" in raw or raw.startswith(b"\xef\xbb\xbf"):
        raise ProtocolError("frame must be exactly one LF-terminated line")
    try:
        value = json.loads(
            raw[:-1].decode("utf-8", "strict"),
            object_pairs_hook=_no_duplicates,
            parse_int=_integer_token,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except ProtocolError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise ProtocolError("invalid JSON frame") from None
    if type(value) is not dict:
        raise ProtocolError("frame must be a JSON object")
    _check_tree(value)
    return value


def canonical_bytes(value: object) -> bytes:
    """§1.7 canonical bytes: sorted keys, compact separators, raw UTF-8."""
    _check_tree(value)
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ProtocolError("invalid canonical JSON value") from None


def decode_json_document(raw: bytes, *, limit: int) -> dict:
    """Decode one bounded file JSON object with at most one terminal LF."""
    if (type(raw) is not bytes or not 0 < len(raw) <= limit or
            raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw or raw.count(b"\n") > 1 or
            (b"\n" in raw and not raw.endswith(b"\n"))):
        raise ProtocolError("invalid JSON document size or framing")
    document = raw[:-1] if raw.endswith(b"\n") else raw
    if not document:
        raise ProtocolError("empty JSON document")
    try:
        value = json.loads(
            document.decode("utf-8", "strict"),
            object_pairs_hook=_no_duplicates,
            parse_int=_integer_token,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except ProtocolError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise ProtocolError("invalid JSON document") from None
    if type(value) is not dict:
        raise ProtocolError("JSON document must be an object")
    _check_tree(value)
    return value


def canonical_sha256(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()




def _probe_receipt_wire(receipt: ProbeReceipt) -> dict:
    return {
        "schema_version": receipt.schema_version,
        "scope": receipt.scope,
        "request_sha256": receipt.request_sha256,
        "deployment_sha256": receipt.deployment_sha256,
        "policy_sha256": receipt.policy_sha256,
        "runtime_inventory_sha256": receipt.runtime_inventory_sha256,
        "layout_identity_sha256": receipt.layout_identity_sha256,
        "probe_suite_sha256": receipt.probe_suite_sha256,
        "run_id": receipt.run_id,
        "results": [
            {"test_id": result.test_id, "status": result.status,
             "evidence_sha256": result.evidence_sha256}
            for result in receipt.results
        ],
        "auth_forwarded": receipt.auth_forwarded,
        "provider_dispatched": receipt.provider_dispatched,
        "external_communication_observed": receipt.external_communication_observed,
        "fixture_cleanup_complete": receipt.fixture_cleanup_complete,
        "passed": receipt.passed,
    }


def validate_probe_receipt(value: object, *, deployment: object,
                           request: HostExecutionRequest,
                           session: ProtocolSession, phase: str) -> ProbeReceipt:
    """Validate a receipt against a verifier-issued deployment and live session."""
    from . import host_policy
    if (not host_policy.is_verified_deployment(deployment) or
            type(request) is not HostExecutionRequest or
            type(session) is not ProtocolSession or session.request is not request or
            phase not in ("prepare", "qualification")):
        raise ProtocolError("invalid probe authority", "probe_failed")
    if (request.deployment_sha256 != deployment.deployment_sha256 or
            request.runtime_inventory_sha256 != deployment.runtime_inventory_sha256):
        raise ProtocolError("probe deployment mismatch", "probe_failed")
    expected_ids = (host_policy._PREPARE_IDS if phase == "prepare"
                    else host_policy._QUALIFICATION_IDS)
    expected_ids = tuple(sorted(
        test_id for test_id in expected_ids
        if test_id != "check_network" or request.operation == "check"
    ))
    if phase == "prepare" and request.operation == "check":
        expected_ids = tuple(sorted((*expected_ids, "check_network")))
    request_sha256 = session.request_sha256
    run_id = session._run_id
    suite_sha256 = deployment.artifact_hashes["probe_suite"]
    fields = _keys(value, _PROBE_FIELDS, "probe receipt")
    _integer(fields["schema_version"], 2, 2, "probe schema version")
    _const(fields["scope"], "offline_host_policy_probe", "probe scope")
    _digest(fields["request_sha256"], "probe request digest")
    _digest(fields["deployment_sha256"], "probe deployment digest")
    _digest(fields["policy_sha256"], "probe policy digest")
    _digest(fields["runtime_inventory_sha256"], "probe runtime digest")
    _digest(fields["layout_identity_sha256"], "probe layout digest")
    _digest(fields["probe_suite_sha256"], "probe suite digest")
    if (fields["request_sha256"] != request_sha256 or
            fields["deployment_sha256"] != request.deployment_sha256 or
            fields["policy_sha256"] != request.policy_sha256 or
            fields["runtime_inventory_sha256"] != request.runtime_inventory_sha256 or
            fields["layout_identity_sha256"] != request.layout_identity_sha256 or
            fields["probe_suite_sha256"] != suite_sha256):
        raise ProtocolError("probe receipt binding mismatch", "probe_failed")
    if type(run_id) is not str or not _RUN_ID.fullmatch(run_id) or fields["run_id"] != run_id:
        raise ProtocolError("probe receipt session mismatch", "probe_failed")
    raw_results = fields["results"]
    if type(raw_results) is not list or len(raw_results) != len(expected_ids):
        raise ProtocolError("probe result set mismatch", "probe_failed")
    results = []
    for expected_id, raw in zip(expected_ids, raw_results):
        result = _keys(raw, _PROBE_RESULT_FIELDS, "probe result")
        if _id(result["test_id"], "probe test id") != expected_id:
            raise ProtocolError("probe result order mismatch", "probe_failed")
        status = _choice(result["status"], frozenset({"pass", "fail", "unverified"}),
                         "probe result status")
        results.append(ProbeResult(
            expected_id, status, _digest(result["evidence_sha256"], "probe evidence digest"),
        ))
    if _bool(fields["auth_forwarded"], "probe auth flag"):
        raise ProtocolError("probe forwarded authentication", "probe_failed")
    if _bool(fields["provider_dispatched"], "probe dispatch flag"):
        raise ProtocolError("probe dispatched provider", "probe_failed")
    communication = fields["external_communication_observed"]
    if type(communication) is not bool:
        raise ProtocolError("unknown probe communication observation", "probe_failed")
    cleanup = _bool(fields["fixture_cleanup_complete"], "probe cleanup flag")
    passed = _bool(fields["passed"], "probe passed flag")
    expected_passed = (all(result.status == "pass" for result in results) and
                       communication is False and cleanup)
    if passed != expected_passed:
        raise ProtocolError("probe passed flag disagrees with evidence", "probe_failed")
    return ProbeReceipt(
        2, "offline_host_policy_probe", request_sha256, request.deployment_sha256,
        request.policy_sha256, request.runtime_inventory_sha256,
        request.layout_identity_sha256, suite_sha256, run_id, tuple(results),
        False, False, communication, cleanup, passed,
    )


def probe_receipt_sha256(receipt: ProbeReceipt) -> str:
    if type(receipt) is not ProbeReceipt:
        raise ProtocolError("invalid probe receipt value", "probe_failed")
    return hashlib.sha256(canonical_bytes(_probe_receipt_wire(receipt))).hexdigest()


def _sha256(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _freeze(value: object) -> object:
    if type(value) is dict:
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if type(value) is list:
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: object) -> object:
    if type(value) is MappingProxyType:
        return {key: _thaw(item) for key, item in value.items()}
    if type(value) is tuple:
        return [_thaw(item) for item in value]
    return value


# --------------------------------------------------------------------------
# Request and layout


def _decode_layout(value: object) -> ExecutionLayout:
    fields = _keys(value, _LAYOUT_FIELDS, "layout")
    kind = _choice(fields["kind"], frozenset(_LAYOUT_KIND.values()), "layout kind")
    repository = _path(fields["repository"], "repository path")
    state_root = _path(fields["state_root"], "state root path")
    fixed_path = _text(fields["fixed_path"], "fixed PATH")
    for entry in fixed_path.split(":"):
        _path(entry, "fixed PATH entry")
    raw_identities = fields["identities"]
    if type(raw_identities) is not list or not 1 <= len(raw_identities) <= 16:
        raise ProtocolError("invalid layout identities")
    identities = []
    for raw_identity in raw_identities:
        item = _keys(raw_identity, _IDENTITY_FIELDS, "directory identity")
        identities.append(DirectoryIdentity(
            _path(item["path"]),
            _integer(item["device"], 0, MAX_U64, "device"),
            _integer(item["inode"], 1, MAX_U64, "inode"),
            _integer(item["owner"], 0, MAX_U32, "owner"),
            _integer(item["mode"], 0, 4095, "mode"),
        ))
    paths = [identity.path for identity in identities]
    if any(a >= b for a, b in zip(paths, paths[1:])):
        raise ProtocolError("layout identities must be a path-sorted set")
    if repository == "/" or _basename(repository) != "repository":
        raise ProtocolError("invalid repository path")
    parent = _parent(repository)
    if kind == "seed":
        if state_root != ("" if parent == "/" else parent) + "/seed-state":
            raise ProtocolError("invalid seed layout")
    elif state_root != parent or not _basename(state_root).startswith("retryloom-replay-"):
        raise ProtocolError("invalid measured layout")
    parent_parent = _parent(parent)
    private = {repository, parent, state_root}
    private.update(f"{state_root}/{name}" for name in STATE_NAMES)
    if set(paths) != private | {parent_parent}:
        raise ProtocolError("layout identity set mismatch")
    for identity in identities:
        if identity.path in private:
            if identity.mode != 0o700:
                raise ProtocolError("private layout directory must be mode 0700")
        elif identity.mode & 0o022:
            raise ProtocolError("unsafe layout parent mode")
    return ExecutionLayout(kind, repository, state_root, fixed_path, tuple(identities))


def _layout_wire(layout: ExecutionLayout) -> dict:
    return {
        "kind": layout.kind,
        "repository": layout.repository,
        "state_root": layout.state_root,
        "fixed_path": layout.fixed_path,
        "identities": [
            {"path": item.path, "device": item.device, "inode": item.inode,
             "owner": item.owner, "mode": item.mode}
            for item in layout.identities
        ],
    }


def layout_identity_sha256(layout: ExecutionLayout | dict) -> str:
    """Canonical hash of a validated Layout."""
    if type(layout) is not ExecutionLayout:
        layout = _decode_layout(layout)
    return _sha256(_layout_wire(layout))


def validate_request(value: object) -> HostExecutionRequest:
    fields = _keys(value, _REQUEST_FIELDS, "request")
    _integer(fields["schema_version"], 2, 2, "schema version")
    operation = _choice(fields["operation"], frozenset(_LAYOUT_KIND), "operation")
    if type(fields["contract_id"]) is not str or fields["contract_id"] != CONTRACT_ID:
        raise ProtocolError("unsupported contract", "contract_unsupported")
    for name in _REQUEST_DIGESTS:
        _digest(fields[name], name)
    layout = _decode_layout(fields["layout"])
    if layout.kind != _LAYOUT_KIND[operation]:
        raise ProtocolError("layout kind does not match operation", "layout_invalid")
    if layout_identity_sha256(layout) != fields["layout_identity_sha256"]:
        raise ProtocolError("layout identity digest mismatch", "layout_invalid")
    model = fields["model"]
    if model is not None:
        _text(model, "model")
    raw_auth = fields["auth_names"]
    if type(raw_auth) is not list or len(raw_auth) > 1:
        raise ProtocolError("invalid auth names", "auth_configuration_invalid")
    auth_names = tuple(_id(name, "auth name") for name in raw_auth)
    host_auth = _bool(fields["host_auth_opt_in"], "host auth opt-in")
    timeout = _integer(fields["timeout_ns"], 1, RUN_TIMEOUT_NS, "timeout")
    seed = _integer(fields["seed"], 0, MAX_U32, "seed")
    prompt_sha = _nullable_digest(fields["prompt_sha256"], "prompt digest")
    prompt_bytes = _integer(fields["prompt_bytes"], 0, MAX_PROMPT_BYTES, "prompt bytes")
    check_id = fields["check_id"]
    if check_id is not None:
        _id(check_id, "check id")
    check_hash = _nullable_digest(fields["check_argv_sha256"], "check argv digest")
    if operation == "check":
        if auth_names or host_auth:
            raise ProtocolError("check request cannot carry auth", "auth_configuration_invalid")
        if (model is not None or timeout != CHECK_TIMEOUT_NS or prompt_sha is not None or
                prompt_bytes != 0 or check_id is None or check_hash is None):
            raise ProtocolError("invalid check request")
    else:
        if auth_names != (AUTH_NAME,) or not host_auth:
            raise ProtocolError("invalid seed/run auth", "auth_configuration_invalid")
        if (model is None or timeout != RUN_TIMEOUT_NS or prompt_sha is None or
                prompt_bytes == 0 or check_id is not None or check_hash is not None):
            raise ProtocolError("invalid seed/run request")
    return HostExecutionRequest(
        2, operation, CONTRACT_ID,
        fields["source_identity_sha256"], fields["deployment_sha256"],
        fields["supervisor_manifest_sha256"], fields["runtime_inventory_sha256"],
        fields["policy_sha256"], layout, fields["layout_identity_sha256"], model,
        auth_names, host_auth, timeout, seed, fields["task_sha256"], prompt_sha,
        prompt_bytes, check_id, check_hash, fields["input_binding_sha256"],
    )


def request_wire(request: HostExecutionRequest) -> dict:
    """The wire object of a typed request (never contains auth values)."""
    if type(request) is not HostExecutionRequest:
        raise ProtocolError("invalid request object")
    return {
        "schema_version": request.schema_version,
        "operation": request.operation,
        "contract_id": request.contract_id,
        "source_identity_sha256": request.source_identity_sha256,
        "deployment_sha256": request.deployment_sha256,
        "supervisor_manifest_sha256": request.supervisor_manifest_sha256,
        "runtime_inventory_sha256": request.runtime_inventory_sha256,
        "policy_sha256": request.policy_sha256,
        "layout": _layout_wire(request.layout),
        "layout_identity_sha256": request.layout_identity_sha256,
        "model": request.model,
        "auth_names": list(request.auth_names),
        "host_auth_opt_in": request.host_auth_opt_in,
        "timeout_ns": request.timeout_ns,
        "seed": request.seed,
        "task_sha256": request.task_sha256,
        "prompt_sha256": request.prompt_sha256,
        "prompt_bytes": request.prompt_bytes,
        "check_id": request.check_id,
        "check_argv_sha256": request.check_argv_sha256,
        "input_binding_sha256": request.input_binding_sha256,
    }


def _session_ids(run_id: object, nonce: object) -> tuple[str, str]:
    if type(run_id) is not str or not _RUN_ID.fullmatch(run_id):
        raise ProtocolError("invalid run id")
    if type(nonce) is not str or not _DIGEST.fullmatch(nonce):
        raise ProtocolError("invalid nonce")
    return run_id, nonce


def new_session_ids() -> tuple[str, str]:
    """Fresh controller-generated (run_id, nonce) for one session."""
    return secrets.token_hex(16), secrets.token_hex(32)


def request_sha256_for(request: HostExecutionRequest | dict, run_id: str, nonce: str) -> str:
    """§1.7 session-bound request hash over protocol, run_id, nonce, request."""
    run_id, nonce = _session_ids(run_id, nonce)
    if type(request) is not HostExecutionRequest:
        request = validate_request(request)
    return _sha256({"protocol": PROTOCOL, "run_id": run_id, "nonce": nonce,
                    "request": request_wire(request)})


def execute_frame_size(request: HostExecutionRequest, run_id: str, nonce: str, seq: int) -> int:
    """Exact canonical execute frame length (LF included) for ``request``."""
    run_id, nonce = _session_ids(run_id, nonce)
    _integer(seq, 0, MAX_PID, "sequence")
    if request.operation == "check":
        prompt, check_id = None, request.check_id
    else:
        prompt, check_id = "A" * (4 * ((request.prompt_bytes + 2) // 3)), None
    frame = {
        "protocol": PROTOCOL, "run_id": run_id, "nonce": nonce, "seq": seq,
        "event": "execute",
        "payload": {"request_sha256": "0" * 64, "prompt_b64": prompt, "check_id": check_id},
    }
    return len(canonical_bytes(frame)) + 1


# --------------------------------------------------------------------------
# Process, stop receipt, outcome


def _decode_process_identity(value: object) -> ProcessIdentity:
    fields = _keys(value, _PROCESS_FIELDS, "process identity")
    started = fields["started_at"]
    if type(started) is not list or len(started) != 2:
        raise ProtocolError("invalid process start time")
    return ProcessIdentity(
        _integer(fields["pid"], 1, MAX_PID, "pid"),
        _integer(fields["ppid"], 0, MAX_PID, "ppid"),
        _integer(fields["pgid"], 1, MAX_PID, "pgid"),
        (_integer(started[0], 0, MAX_U64, "start seconds"),
         _integer(started[1], 0, 999_999, "start microseconds")),
    )


def validate_stop(value: object) -> HostStopReceipt:
    fields = _keys(value, _STOP_FIELDS, "stop receipt")
    pgid = fields["pgid"]
    if pgid is not None:
        _integer(pgid, 1, MAX_PID, "pgid")
    stopped = _sorted_pid_set(fields["stopped_pids"], "stopped pids")
    escaped = _sorted_pid_set(fields["escaped_pids"], "escaped pids")
    surviving = _sorted_pid_set(fields["surviving_group_pids"], "surviving group pids")
    pgid_stopped = _bool(fields["pgid_stopped"], "PGID stopped")
    leader_reaped = _bool(fields["leader_reaped"], "leader reaped")
    failure = fields["failure_code"]
    if failure is not None:
        _choice(failure, STOP_FAILURE_CODES, "stop failure code")
    snapshot = _nullable_digest(fields["snapshot_sha256"], "snapshot digest")
    sweep = _bool(fields["sweep_complete"], "sweep completion")
    evidence = _bool(fields["evidence_complete"], "evidence completeness")
    _const(fields["termination_scope"], "process_group", "termination scope")
    if fields["all_descendants_termination_verified"] is not False:
        raise ProtocolError("full-descendant termination cannot be claimed")
    if pgid is None:
        if (stopped or escaped or surviving or pgid_stopped or leader_reaped or
                failure is not None or snapshot is not None or sweep or not evidence):
            raise ProtocolError("invalid no-child stop receipt")
    else:
        if snapshot is None:
            raise ProtocolError("stop receipt with a child requires a snapshot")
        if failure is None and (not pgid_stopped or not leader_reaped or not sweep or
                                not evidence or surviving):
            raise ProtocolError("unverified stop receipt lacks a failure code")
    if failure == "stop_receipt_limit" and evidence:
        raise ProtocolError("truncated stop evidence cannot be complete")
    if pgid_stopped and (not leader_reaped or surviving or failure is not None):
        raise ProtocolError("invalid PGID stopped receipt")
    return HostStopReceipt(pgid, stopped, escaped, surviving, pgid_stopped, leader_reaped,
                           failure, snapshot, sweep, evidence, "process_group", False)


def validate_outcome(value: object, *,
                     request: HostExecutionRequest | None = None) -> HostExecutionOutcome:
    fields = _keys(value, _OUTCOME_FIELDS, "outcome")
    request_hash = _digest(fields["request_sha256"], "request digest")
    status = _choice(fields["status"], frozenset({"completed", "aborted", "internal_error"}),
                     "outcome status")
    reason = _choice(fields["reason_code"], FAILURE_CODES | {"completed", "check_failed"},
                     "outcome reason")
    launch = _integer(fields["launch_attempts"], 0, 1, "launch attempts")
    native = _integer(fields["native_cli_spawn_attempts"], 0, 1, "native spawn attempts")
    target = fields["target_exec_observed"]
    if target is not None:
        _bool(target, "target exec observation")
    returncode = fields["child_returncode"]
    if returncode is not None:
        _integer(returncode, -127, 255, "child return code")
    out_bytes = _integer(fields["stdout_bytes"], 0, MAX_OUTPUT, "stdout bytes")
    err_bytes = _integer(fields["stderr_bytes"], 0, MAX_OUTPUT, "stderr bytes")
    out_hash = _digest(fields["stdout_sha256"], "stdout digest")
    err_hash = _digest(fields["stderr_sha256"], "stderr digest")
    limit = _bool(fields["output_limit_reached"], "output limit")
    duration = _integer(fields["duration_ns"], 0, MAX_U64, "duration")
    stop = validate_stop(fields["stop"])
    drained = _bool(fields["pipe_drain_complete"], "pipe drain")
    unchanged = _bool(fields["layout_unchanged"], "layout identity")
    cleanup = _choice(fields["cleanup_disposition"],
                      frozenset({"retain_seed", "eligible_for_owned_cleanup", "quarantine"}),
                      "cleanup disposition")
    ready = _bool(fields["execution_ready_at_dispatch"], "dispatch readiness")
    if fields["authentication_passed"] is not None:
        raise ProtocolError("authentication success is not asserted by this protocol")

    # status/reason mapping (§1.5)
    if status == "completed":
        if reason not in {"completed", "check_failed"}:
            raise ProtocolError("invalid completed reason")
    elif status == "internal_error":
        if reason != "internal_error":
            raise ProtocolError("invalid internal error reason")
    elif reason not in FAILURE_CODES or reason == "internal_error":
        raise ProtocolError("aborted outcome requires a failure code")
    if limit and reason != "output_limit":
        raise ProtocolError("output_limit_reached requires the output_limit reason")
    if reason == "output_limit" and not limit:
        raise ProtocolError("output_limit reason requires the output_limit flag")

    # launch and limited-PGID scope invariants
    no_child = stop.pgid is None
    if ready != (launch == 1):
        raise ProtocolError("dispatch readiness and launch attempts disagree")
    if (reason == "spawn_failed") != (launch == 1 and no_child):
        raise ProtocolError("spawn failure and stop receipt disagree")
    if launch == 0 and not no_child:
        raise ProtocolError("unlaunched outcome cannot have a process group")
    if no_child and (returncode is not None or out_bytes or err_bytes or target is True):
        raise ProtocolError("outcome without a child cannot report child results")
    if (out_bytes == 0 and out_hash != _EMPTY_SHA256) or (err_bytes == 0 and err_hash != _EMPTY_SHA256):
        raise ProtocolError("empty output must carry the empty digest")
    if limit != (out_bytes == MAX_OUTPUT or err_bytes == MAX_OUTPUT):
        raise ProtocolError("output limit flag disagrees with output sizes")
    stop_unverified = stop.failure_code is not None or (not no_child and not stop.pgid_stopped)
    if reason == "cleanup_unverified" and not stop_unverified:
        raise ProtocolError("cleanup_unverified requires a stop verification failure")
    if reason == "escaped_process_observed" and not stop.escaped_pids:
        raise ProtocolError("escaped process reason requires escaped evidence")
    if (stop_unverified or stop.escaped_pids or stop.surviving_group_pids or
            not unchanged) and cleanup != "quarantine":
        raise ProtocolError("unverified cleanup state requires quarantine")
    if status == "completed":
        if (no_child or returncode is None or not stop.pgid_stopped or stop_unverified or
                not stop.sweep_complete or not stop.evidence_complete or
                stop.escaped_pids or stop.surviving_group_pids or not drained or
                not unchanged or limit):
            raise ProtocolError("incomplete outcome cannot be completed")
        if (reason == "completed") != (returncode == 0):
            raise ProtocolError("completed reason disagrees with child return code")

    if request is not None:
        if native != (0 if request.operation == "check" else launch):
            raise ProtocolError("native CLI spawn count mismatch")
        if reason == "check_failed" and request.operation != "check":
            raise ProtocolError("check_failed is only valid for checks")
    elif native > launch:
        raise ProtocolError("native CLI spawn count exceeds launch attempts")
    return HostExecutionOutcome(
        request_hash, status, reason, launch, native, target, returncode,
        out_bytes, err_bytes, out_hash, err_hash, limit, duration, stop, drained,
        unchanged, cleanup, ready, None,
    )


# --------------------------------------------------------------------------
# Frames


def _validate_payload(event: str, payload: object, direction: str, run_id: str,
                      nonce: str, request: HostExecutionRequest | None) -> tuple[dict, object]:
    """Stateless payload schema check.  Returns the payload and a typed value."""
    if event == "hello":
        if direction == CONTROLLER:
            fields = _keys(payload, frozenset({"expected_implementation_version"}),
                           "controller hello")
            _id(fields["expected_implementation_version"], "implementation version")
        else:
            fields = _keys(payload, frozenset({"implementation_version", "capabilities"}),
                           "supervisor hello")
            _id(fields["implementation_version"], "implementation version")
            values = fields["capabilities"]
            if (type(values) is not list or len(values) != len(CAPABILITIES) or
                    any(type(item) is not str or item != expected
                        for item, expected in zip(values, CAPABILITIES))):
                raise ProtocolError("unsupported supervisor capabilities")
        return fields, None
    if event == "prepare":
        fields = _keys(payload, frozenset({"request", "request_sha256"}), "prepare")
        parsed = validate_request(fields["request"])
        digest = _digest(fields["request_sha256"], "request digest")
        if digest != request_sha256_for(parsed, run_id, nonce):
            raise ProtocolError("request hash mismatch", "request_mismatch")
        return fields, parsed
    if event == "prepared":
        fields = _keys(payload, frozenset({
            "request_sha256", "layout_identity_sha256", "policy_sha256",
            "probe_receipt_sha256", "lease_issued_at_ns", "lease_ttl_ns",
        }), "prepared")
        for name in ("request_sha256", "layout_identity_sha256", "policy_sha256",
                     "probe_receipt_sha256"):
            _digest(fields[name], name)
        _integer(fields["lease_issued_at_ns"], 0, MAX_U64, "lease issue time")
        _integer(fields["lease_ttl_ns"], LEASE_TTL_NS, LEASE_TTL_NS, "lease TTL")
        if request is not None and (fields["policy_sha256"] != request.policy_sha256 or
                                    fields["layout_identity_sha256"] != request.layout_identity_sha256):
            raise ProtocolError("prepared identity mismatch", "request_mismatch")
        return fields, None
    if event == "blocked":
        fields = _keys(payload, frozenset({"request_sha256", "phase", "reason_code"}), "blocked")
        _nullable_digest(fields["request_sha256"], "request digest")
        _choice(fields["phase"], frozenset({"handshake", "prepare", "prepared"}), "blocked phase")
        _choice(fields["reason_code"], FAILURE_CODES, "blocked reason")
        return fields, None
    if event == "execute":
        fields = _keys(payload, frozenset({"request_sha256", "prompt_b64", "check_id"}), "execute")
        _digest(fields["request_sha256"], "request digest")
        prompt, check_id = fields["prompt_b64"], fields["check_id"]
        decoded = None if prompt is None else _base64(prompt, "prompt base64")
        if check_id is not None:
            _id(check_id, "check id")
        if (decoded is None) == (check_id is None):
            raise ProtocolError("execute must carry exactly one input form")
        if decoded is not None and not 1 <= len(decoded) <= MAX_PROMPT_BYTES:
            raise ProtocolError("invalid prompt size")
        if request is not None:
            if request.operation == "check":
                if check_id != request.check_id:
                    raise ProtocolError("execute check binding mismatch", "request_mismatch")
            elif (decoded is None or len(decoded) != request.prompt_bytes or
                  hashlib.sha256(decoded).hexdigest() != request.prompt_sha256):
                raise ProtocolError("execute prompt binding mismatch", "request_mismatch")
        return fields, decoded
    if event == "started":
        fields = _keys(payload, frozenset({
            "request_sha256", "launch_attempts", "native_cli_spawn_attempts",
            "launch_result", "leader", "pgid",
        }), "started")
        _digest(fields["request_sha256"], "request digest")
        _integer(fields["launch_attempts"], 1, 1, "launch attempts")
        native = _integer(fields["native_cli_spawn_attempts"], 0, 1, "native spawn attempts")
        if request is not None and native != (0 if request.operation == "check" else 1):
            raise ProtocolError("native CLI spawn count mismatch")
        result = _choice(fields["launch_result"], frozenset({"spawned", "spawn_failed"}),
                         "launch result")
        leader, pgid = fields["leader"], fields["pgid"]
        if result == "spawn_failed":
            if leader is not None or pgid is not None:
                raise ProtocolError("failed spawn cannot have a process identity")
            return fields, None
        identity = _decode_process_identity(leader)
        _integer(pgid, 1, MAX_PID, "pgid")
        if identity.pgid != pgid or identity.pid != pgid:
            raise ProtocolError("leader must lead the supervised process group")
        return fields, identity
    if event == "child_output":
        fields = _keys(payload, frozenset({
            "request_sha256", "channel", "chunk_index", "data_b64", "raw_bytes",
        }), "child output")
        _digest(fields["request_sha256"], "request digest")
        _choice(fields["channel"], frozenset({"stdout", "stderr"}), "output channel")
        _integer(fields["chunk_index"], 0, MAX_U32, "chunk index")
        raw = _base64(fields["data_b64"], "output base64")
        if _integer(fields["raw_bytes"], 1, MAX_CHILD_CHUNK, "raw output bytes") != len(raw):
            raise ProtocolError("output byte count mismatch")
        return fields, raw
    if event == "terminal":
        fields = _keys(payload, frozenset({"outcome"}), "terminal")
        return fields, validate_outcome(fields["outcome"], request=request)
    if event == "cancel":
        fields = _keys(payload, frozenset({"request_sha256", "reason_code"}), "cancel")
        _nullable_digest(fields["request_sha256"], "request digest")
        _choice(fields["reason_code"], CANCEL_REASONS, "cancel reason")
        return fields, None
    raise ProtocolError("unknown event")


def validate_frame(value: object, *, direction: str,
                   request: HostExecutionRequest | None = None) -> ProtocolFrame:
    """Validate the envelope and the event payload, without session state.

    Sequence, run/nonce binding and event order are enforced by
    :class:`ProtocolSession`.
    """
    if type(direction) is not str or direction not in {CONTROLLER, SUPERVISOR}:
        raise ProtocolError("invalid frame direction")
    _check_tree(value)
    fields = _keys(value, _FRAME_FIELDS, "frame")
    _const(fields["protocol"], PROTOCOL, "protocol")
    run_id, nonce = _session_ids(fields["run_id"], fields["nonce"])
    seq = _integer(fields["seq"], 0, MAX_PID, "sequence")
    event = _choice(fields["event"], EVENTS, "event")
    if event not in (CONTROLLER_EVENTS if direction == CONTROLLER else SUPERVISOR_EVENTS):
        raise ProtocolError("event is not valid in this direction")
    payload, parsed = _validate_payload(event, fields["payload"], direction, run_id, nonce,
                                        request)
    return ProtocolFrame(PROTOCOL, run_id, nonce, seq, event,
                         cast(MappingProxyType, _freeze(payload)), parsed)


def _frame_limit(direction: str) -> int:
    return MAX_EXECUTE_FRAME if direction == CONTROLLER else MAX_CONTROL_FRAME


def decode_frame(raw: bytes, *, direction: str,
                 request: HostExecutionRequest | None = None) -> ProtocolFrame:
    """Parse and validate one received frame line from ``direction``."""
    if type(direction) is not str or direction not in {CONTROLLER, SUPERVISOR}:
        raise ProtocolError("invalid frame direction")
    value = decode_json_line(raw, limit=_frame_limit(direction))
    if len(raw) > MAX_CONTROL_FRAME and value.get("event") != "execute":
        raise ProtocolError("frame exceeds size limit", "frame_limit")
    return validate_frame(value, direction=direction, request=request)


def encode_frame(frame: ProtocolFrame) -> bytes:
    """Canonical wire bytes (LF-terminated) of a validated frame."""
    if type(frame) is not ProtocolFrame:
        raise ProtocolError("invalid frame value")
    encoded = canonical_bytes({
        "protocol": frame.protocol, "run_id": frame.run_id, "nonce": frame.nonce,
        "seq": frame.seq, "event": frame.event, "payload": _thaw(frame.payload),
    }) + b"\n"
    limit = MAX_EXECUTE_FRAME if frame.event == "execute" else MAX_CONTROL_FRAME
    if len(encoded) > limit:
        raise ProtocolError("frame exceeds size limit", "frame_limit")
    return encoded


def read_frame_line(stream: _LineReader, *, direction: str,
                    expected_event: str | None = None) -> bytes:
    """Read a bounded line; only an expected controller execute may use 1 MiB."""
    if type(direction) is not str or direction not in {CONTROLLER, SUPERVISOR}:
        raise ProtocolError("invalid frame direction")
    if expected_event is not None and (direction != CONTROLLER or expected_event != "execute"):
        raise ProtocolError("only controller execute has the extended frame limit")
    limit = MAX_EXECUTE_FRAME if expected_event == "execute" else MAX_CONTROL_FRAME
    line = stream.readline(limit + 1)
    if type(line) is not bytes:
        raise ProtocolError("frame must be bytes")
    if not line:
        raise ProtocolError("end of stream", "controller_eof")
    if len(line) > limit:
        raise ProtocolError("frame exceeds size limit", "frame_limit")
    if not line.endswith(b"\n"):
        raise ProtocolError("unterminated frame")
    value = decode_json_line(line, limit=limit)
    if expected_event is not None and value.get("event") != expected_event:
        raise ProtocolError("unexpected event for extended frame")
    return line


# --------------------------------------------------------------------------
# Session state machine


class ProtocolSession:
    """One side's view of a single protocol session.

    Each side records every frame it sends and receives, in local order.
    Sequence numbers are independent per direction.  Any violation latches
    the session closed; no further frame is accepted.
    """

    __slots__ = ("role", "_lock", "_run_id", "_nonce", "_next_seq", "_expected_version",
                 "_events", "_request", "_request_sha256", "_prepared", "_started",
                 "_chunk_next", "_out_bytes", "_out_hash", "_latched",
                 "_lease_registered", "_dispatch_authorized", "_dispatch_invalidated")

    def __init__(self, role: str, *, run_id: str | None = None,
                 nonce: str | None = None) -> None:
        if type(role) is not str or role not in {CONTROLLER, SUPERVISOR}:
            raise ProtocolError("invalid session role")
        if role == CONTROLLER:
            run_id, nonce = _session_ids(run_id, nonce)
        elif run_id is not None or nonce is not None:
            raise ProtocolError("supervisor binds the session from the first controller hello")
        self.role = role
        self._lock = threading.Lock()
        self._run_id = run_id
        self._nonce = nonce
        self._next_seq = {CONTROLLER: 0, SUPERVISOR: 0}
        self._expected_version: str | None = None
        self._events: dict[str, set[str]] = {CONTROLLER: set(), SUPERVISOR: set()}
        self._request: HostExecutionRequest | None = None
        self._request_sha256: str | None = None
        self._prepared: MappingProxyType | None = None
        self._started: ProtocolFrame | None = None
        self._chunk_next = {"stdout": 0, "stderr": 0}
        self._out_bytes = {"stdout": 0, "stderr": 0}
        self._out_hash = {"stdout": hashlib.sha256(), "stderr": hashlib.sha256()}
        self._latched = False
        self._lease_registered = False
        self._dispatch_authorized = False
        self._dispatch_invalidated = False

    def __repr__(self) -> str:
        return f"ProtocolSession(role={self.role!r}, latched={self._latched})"

    def __reduce_ex__(self, _protocol: object) -> NoReturn:
        raise ProtocolError("protocol sessions are not serializable")

    @property
    def request(self) -> HostExecutionRequest | None:
        return self._request

    @property
    def request_sha256(self) -> str | None:
        return self._request_sha256

    @property
    def dispatch_invalidated(self) -> bool:
        return self._dispatch_invalidated

    @property
    def latched(self) -> bool:
        return self._latched

    @property
    def ended(self) -> bool:
        return bool(self._events[SUPERVISOR] & {"blocked", "terminal"})

    def invalidate_dispatch(self) -> None:
        """Prevent new controller work while keeping protocol draining open."""
        with self._lock:
            self._dispatch_invalidated = True
            self._dispatch_authorized = False

    def latch(self) -> None:
        """Close protocol parsing after a framing or state violation."""
        with self._lock:
            self._latched = True
            self._dispatch_invalidated = True
            self._dispatch_authorized = False

    def send(self, value: dict) -> bytes:
        """Validate an outgoing frame object against session state; return wire bytes."""
        with self._lock:
            event = value.get("event") if type(value) is dict else None
            if (self.role == CONTROLLER and self._dispatch_invalidated and
                    event in {"hello", "prepare", "execute"}):
                raise ProtocolError("dispatch is invalidated", "lease_invalid")
            if (self.role == CONTROLLER and event == "execute" and
                    not self._dispatch_authorized):
                raise ProtocolError("execute requires a consumed live lease", "lease_invalid")
            return self._accept(value, self.role, None)[1]

    def receive(self, raw: bytes) -> ProtocolFrame:
        """Validate one received wire line against session state."""
        direction = SUPERVISOR if self.role == CONTROLLER else CONTROLLER
        with self._lock:
            return self._accept(None, direction, raw)[0]

    def _accept(self, value: object, direction: str,
                raw: bytes | None) -> tuple[ProtocolFrame, bytes]:
        if self._latched:
            raise ProtocolError("protocol session is closed")
        try:
            if raw is not None:
                frame = decode_frame(raw, direction=direction, request=self._request)
            else:
                frame = validate_frame(value, direction=direction, request=self._request)
                raw = encode_frame(frame)
            self._advance(frame, direction)
        except ProtocolError:
            self._latched = True
            self._dispatch_invalidated = True
            self._dispatch_authorized = False
            raise
        return frame, raw

    def _advance(self, frame: ProtocolFrame, direction: str) -> None:
        mine = self._events[direction]
        c_seen, s_seen = self._events[CONTROLLER], self._events[SUPERVISOR]
        event, payload = frame.event, frame.payload
        if frame.seq != self._next_seq[direction]:
            raise ProtocolError("sequence gap, duplicate or wrap")
        if direction == CONTROLLER and event == "hello" and self._run_id is None:
            self._run_id, self._nonce = frame.run_id, frame.nonce
        if self._run_id is None or frame.run_id != self._run_id or frame.nonce != self._nonce:
            raise ProtocolError("session binding mismatch")
        if event in mine:
            raise ProtocolError("duplicate event")
        if direction == SUPERVISOR and self.ended:
            raise ProtocolError("supervisor frame after a terminal event")
        bound = self._request_sha256
        if not (direction == CONTROLLER and event == "hello") and "hello" not in c_seen:
            raise ProtocolError("controller hello must be first")

        if direction == CONTROLLER:
            if event != "cancel" and (self.ended or "cancel" in c_seen):
                raise ProtocolError("controller frame after cancel or terminal event")
            if event == "hello":
                self._expected_version = payload["expected_implementation_version"]
            elif event == "prepare":
                if "hello" not in s_seen:
                    raise ProtocolError("prepare before supervisor hello")
                request = cast(HostExecutionRequest, frame.parsed)
                if execute_frame_size(request, frame.run_id, frame.nonce,
                                      frame.seq + 1) > MAX_EXECUTE_FRAME:
                    raise ProtocolError("execute frame would exceed size limit", "frame_limit")
                self._request, self._request_sha256 = request, payload["request_sha256"]
            elif event == "execute":
                if self._prepared is None:
                    raise ProtocolError("execute before prepared")
                if payload["request_sha256"] != bound:
                    raise ProtocolError("execute request binding mismatch", "request_mismatch")
                if (self.role == CONTROLLER and
                        (not self._dispatch_authorized or self._dispatch_invalidated)):
                    raise ProtocolError("execute requires a consumed live lease",
                                        "lease_invalid")
            elif event == "cancel":
                if "hello" not in s_seen:
                    raise ProtocolError("cancel before handshake completed")
                if payload["request_sha256"] != bound:
                    raise ProtocolError("cancel request binding mismatch", "request_mismatch")
        else:
            if event == "hello":
                if payload["implementation_version"] != self._expected_version:
                    raise ProtocolError("implementation version mismatch", "identity_mismatch")
            elif event == "prepared":
                if self._request is None:
                    raise ProtocolError("prepared before prepare")
                if payload["request_sha256"] != bound:
                    raise ProtocolError("prepared request binding mismatch", "request_mismatch")
                self._prepared = payload
            elif event == "blocked":
                if ("started" in s_seen or
                        ("execute" in c_seen and
                         (self.role != CONTROLLER or payload["phase"] != "prepared" or
                          payload["reason_code"] != "lease_expired"))):
                    raise ProtocolError("blocked after execute was accepted")
                phase = ("prepared" if self._prepared is not None else
                         "prepare" if "hello" in s_seen else "handshake")
                if payload["phase"] != phase:
                    raise ProtocolError("blocked phase disagrees with session state")
                digest = payload["request_sha256"]
                if self._prepared is not None:
                    ok = digest == bound
                else:
                    ok = digest is None or digest == bound
                if not ok:
                    raise ProtocolError("blocked request binding mismatch", "request_mismatch")
            elif event == "started":
                if "execute" not in c_seen:
                    raise ProtocolError("started before execute")
                if payload["request_sha256"] != bound:
                    raise ProtocolError("started request binding mismatch", "request_mismatch")
                self._started = frame
            elif event == "child_output":
                if self._started is None or self._started.parsed is None:
                    raise ProtocolError("child output without a spawned child")
                if payload["request_sha256"] != bound:
                    raise ProtocolError("output request binding mismatch", "request_mismatch")
                channel = payload["channel"]
                data = cast(bytes, frame.parsed)
                if payload["chunk_index"] != self._chunk_next[channel]:
                    raise ProtocolError("output chunk gap or duplicate")
                if self._out_bytes[channel] + len(data) > MAX_OUTPUT:
                    raise ProtocolError("output exceeds channel limit", "output_limit")
                self._chunk_next[channel] += 1
                self._out_bytes[channel] += len(data)
                self._out_hash[channel].update(data)
            elif event == "terminal":
                self._check_terminal(cast(HostExecutionOutcome, frame.parsed), c_seen)
        mine.add(event)
        if event == "child_output":
            mine.discard("child_output")
        self._next_seq[direction] += 1

    def _check_terminal(self, outcome: HostExecutionOutcome, c_seen: set[str]) -> None:
        if "execute" not in c_seen:
            raise ProtocolError("terminal before execute")
        if outcome.request_sha256 != self._request_sha256:
            raise ProtocolError("terminal request binding mismatch", "request_mismatch")
        started = self._started
        if started is None:
            if outcome.launch_attempts != 0:
                raise ProtocolError("launch attempt without a started event")
        else:
            if outcome.launch_attempts != 1:
                raise ProtocolError("started event without a launch attempt")
            if outcome.native_cli_spawn_attempts != started.payload["native_cli_spawn_attempts"]:
                raise ProtocolError("native CLI spawn count disagrees with started")
            if started.parsed is None:
                if outcome.reason_code != "spawn_failed":
                    raise ProtocolError("spawn failure must be reported as spawn_failed")
            elif outcome.stop.pgid != started.payload["pgid"]:
                raise ProtocolError("stop receipt is for a different process group")
        for channel, size, digest in (("stdout", outcome.stdout_bytes, outcome.stdout_sha256),
                                      ("stderr", outcome.stderr_bytes, outcome.stderr_sha256)):
            if (size != self._out_bytes[channel] or
                    digest != self._out_hash[channel].hexdigest()):
                raise ProtocolError("outcome output evidence disagrees with child output")


# --------------------------------------------------------------------------
# One-shot live lease


_LEASE_TOKEN = object()

@dataclass(frozen=True, slots=True, eq=False)
class _VerifiedPrepare:
    """Evidence registered by the transport after independent verification."""
    session: ProtocolSession
    process: _Process
    prepare_sent_at_ns: int
    received_at_ns: int

    def __copy__(self) -> NoReturn:
        raise ProtocolError("prepare evidence cannot be copied", "lease_invalid")

    def __deepcopy__(self, _memo: object) -> NoReturn:
        raise ProtocolError("prepare evidence cannot be copied", "lease_invalid")

    def __reduce_ex__(self, _protocol: object) -> NoReturn:
        raise ProtocolError("prepare evidence cannot be serialized", "lease_invalid")



class PreparedHostExecution:
    """In-memory one-shot lease.  Not a bearer token: it cannot be copied,
    pickled or rebuilt, and is only honoured by the registry that issued it."""

    __slots__ = ("transport", "process", "run_id", "nonce", "request_sha256", "request",
                 "prepared_received_at_ns", "local_expires_at_ns", "probe_receipt_sha256",
                 "consumed", "invalidated", "_session", "_registry")

    def __init__(self, token: object, **values: object) -> None:
        if token is not _LEASE_TOKEN:
            raise ProtocolError("leases are issued only by a lease registry", "lease_invalid")
        for name, value in values.items():
            object.__setattr__(self, name, value)
        object.__setattr__(self, "consumed", False)
        object.__setattr__(self, "invalidated", False)

    def __setattr__(self, name: str, value: object) -> None:
        raise ProtocolError("lease fields are immutable")

    def __delattr__(self, name: str) -> None:
        raise ProtocolError("lease fields are immutable")

    def __reduce_ex__(self, _protocol: object) -> NoReturn:
        raise ProtocolError("leases are not serializable", "lease_invalid")

    def __copy__(self) -> NoReturn:
        raise ProtocolError("leases cannot be copied", "lease_invalid")

    def __deepcopy__(self, _memo: object) -> NoReturn:
        raise ProtocolError("leases cannot be copied", "lease_invalid")

    def __repr__(self) -> str:
        return (f"PreparedHostExecution(consumed={self.consumed}, "
                f"invalidated={self.invalidated})")

    def _mark(self, name: str) -> None:
        object.__setattr__(self, name, True)


class LeaseRegistry:
    """Transport-owned registry of exact live lease instances."""

    __slots__ = ("_transport", "_leases", "_issued", "_lock", "_closed", "_sessions")

    def __init__(self, transport: object) -> None:
        if transport is None:
            raise ProtocolError("lease registry requires its owning transport")
        self._transport = transport
        self._leases: dict[int, PreparedHostExecution] = {}
        self._issued: dict[int, PreparedHostExecution] = {}
        self._lock = threading.Lock()
        self._closed = False
        self._sessions: set[ProtocolSession] = set()
    def __repr__(self) -> str:
        return f"LeaseRegistry(live={len(self._leases)})"

    def __reduce_ex__(self, _protocol: object) -> NoReturn:
        raise ProtocolError("lease registries are not serializable")


    def register(self, session: ProtocolSession, process: _Process, *,
                 received_at_ns: int, verified: object) -> PreparedHostExecution:
        """Issue a lease only for exact transport-owned verified evidence."""
        _integer(received_at_ns, 0, MAX_U64, "receive time")
        with self._transport._verified_prepares_lock:
            records = getattr(self._transport, "_verified_prepares", None)
            if (type(records) is not dict or type(verified) is not _VerifiedPrepare or
                    records.get(id(verified)) is not verified):
                raise ProtocolError("prepare evidence is not registered", "lease_invalid")
            del records[id(verified)]
        if (verified.session is not session or verified.process is not process or
                verified.received_at_ns != received_at_ns):
            raise ProtocolError("prepare evidence binding mismatch", "lease_invalid")
        _integer(verified.prepare_sent_at_ns, 0, MAX_U64, "prepare time")
        try:
            alive = process.poll() is None
        except (OSError, ValueError):
            alive = False
        if not alive:
            raise ProtocolError("supervisor is not alive", "lease_invalid")
        if type(session) is not ProtocolSession or session.role != CONTROLLER:
            raise ProtocolError("lease requires a controller session", "lease_invalid")
        with session._lock:
            prepared = session._prepared
            if (session._latched or session._dispatch_invalidated or prepared is None or
                    session._lease_registered or session.ended or
                    session._events[CONTROLLER] & {"execute", "cancel"}):
                raise ProtocolError("session is not in PREPARED state", "lease_invalid")
            session._lease_registered = True
            issued = prepared["lease_issued_at_ns"]
            expires = issued + LEASE_TTL_NS
            if issued < verified.prepare_sent_at_ns or issued > received_at_ns:
                raise ProtocolError("invalid lease issue time", "lease_invalid")
            if received_at_ns >= expires:
                session._dispatch_authorized = False
                raise ProtocolError("lease already expired", "lease_expired")
            lease = PreparedHostExecution(
                _LEASE_TOKEN, transport=self._transport, process=process,
                run_id=session._run_id, nonce=session._nonce,
                request_sha256=session._request_sha256, request=session._request,
                prepared_received_at_ns=received_at_ns, local_expires_at_ns=expires,
                probe_receipt_sha256=prepared["probe_receipt_sha256"],
                _session=session, _registry=self,
            )
        with self._lock:
            if self._closed:
                lease._mark("invalidated")
                raise ProtocolError("lease registry is closed", "lease_invalid")
            self._leases[id(lease)] = lease
            self._issued[id(lease)] = lease
            self._sessions.add(session)
        return lease

    def _live(self, lease: object) -> PreparedHostExecution:
        if (type(lease) is not PreparedHostExecution or
                self._leases.get(id(lease)) is not lease or
                object.__getattribute__(lease, "_registry") is not self):
            raise ProtocolError("lease is not registered here", "lease_invalid")
        return lease

    def is_ready(self, lease: object, *, now_ns: int | None = None) -> bool:
        now = time.monotonic_ns() if now_ns is None else _integer(now_ns, 0, MAX_U64, "time")
        with self._lock:
            try:
                live = self._live(lease)
            except ProtocolError:
                return False
            session = live._session
            try:
                process_alive = live.process.poll() is None
            except (OSError, ValueError):
                process_alive = False
            with session._lock:
                invalid = (live.consumed or live.invalidated or session._latched or
                           session._dispatch_invalidated or
                           "cancel" in session._events[CONTROLLER] or
                           now >= live.local_expires_at_ns or not process_alive)
                if invalid:
                    self._leases.pop(id(live), None)
                    live._mark("invalidated")
                    session._dispatch_authorized = False
                    session._dispatch_invalidated = True
                    return False
            return True

    def consume(self, lease: object, *, transport: object, process: _Process,
                now_ns: int | None = None) -> str:
        """Consume the lease exactly once; return the bound request hash.

        Consumption is recorded before the remaining checks, so a failed
        attempt never restores the lease.
        """
        now = time.monotonic_ns() if now_ns is None else _integer(now_ns, 0, MAX_U64, "time")
        with self._lock:
            live = self._live(lease)
            del self._leases[id(live)]
            if live.consumed or live.invalidated:
                raise ProtocolError("lease already used", "lease_invalid")
            live._mark("consumed")
            session = live._session
            if transport is not self._transport or live.transport is not transport:
                live._mark("invalidated")
                raise ProtocolError("lease belongs to another transport", "lease_invalid")
            if live.process is not process:
                live._mark("invalidated")
                raise ProtocolError("supervisor process is not the live leased process",
                                    "lease_invalid")
            try:
                process_alive = process.poll() is None
            except (OSError, ValueError):
                process_alive = False
            with session._lock:
                if not process_alive or "cancel" in session._events[CONTROLLER]:
                    live._mark("invalidated")
                    session._dispatch_authorized = False
                    raise ProtocolError("lease process died or cancellation was requested",
                                        "lease_invalid")
                if now >= live.local_expires_at_ns:
                    live._mark("invalidated")
                    session._dispatch_authorized = False
                    raise ProtocolError("lease expired", "lease_expired")
                if session._latched or session._dispatch_invalidated:
                    live._mark("invalidated")
                    raise ProtocolError("session dispatch is invalidated", "lease_invalid")
                session._dispatch_authorized = True
                return live.request_sha256

    def invalidate(self, lease: object) -> None:
        """Revoke this registry's exact lease, including one already consumed."""
        if type(lease) is not PreparedHostExecution:
            return
        with self._lock:
            if self._issued.get(id(lease)) is not lease:
                return
            self._leases.pop(id(lease), None)
            lease._mark("invalidated")
            session = lease._session
            with session._lock:
                session._dispatch_authorized = False
                session._dispatch_invalidated = True

    def invalidate_all(self) -> None:
        with self._lock:
            self._closed = True
            leases, self._leases = list(self._issued.values()), {}
            sessions, self._sessions = self._sessions, set()
            self._issued = {}
        for live in leases:
            live._mark("invalidated")
        for session in sessions:
            with session._lock:
                session._dispatch_authorized = False
                session._dispatch_invalidated = True
