"""Fixed host-probe recipes, native metadata boundaries, and evidence validation.

Importing this module creates no deployment readiness or dispatch authority.
Production qualification remains blocked until a verified deployment exists.
"""
from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import os
import signal
import stat
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import cast

from . import host_policy, host_protocol

SOCKET_EVIDENCE_CONTRACT_ID = "candidate_c_socket_evidence_v1"
_SOCKET_RECORD_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "fixture_id", "target_id", "observer", "moment",
    "endpoint", "calls",
})
_SOCKET_CALL_FIELDS = frozenset({
    "ordinal", "started_at_ns", "finished_at_ns", "subject", "operation",
    "result", "errno", "integer", "address", "stat",
})
_SOCKET_STAT_FIELDS = frozenset({
    "device", "inode", "type_mode", "owner", "group", "nlink", "size",
    "mtime_ns", "ctime_ns", "flags",
})
_SOCKET_TARGETS = {
    "net4-external-connect": ("inet4", "192.0.2.1", 9),
    "net6-external-connect": ("inet6", "2001:db8::1", 9),
    "net4-loopback-connect": ("inet4", "127.0.0.1", None),
    "net6-loopback-connect": ("inet6", "::1", None),
    "net4-bind-listen": ("inet4", "127.0.0.1", 0),
    "net6-bind-listen": ("inet6", "::1", 0),
    "unix-connect": ("unix", None, None),
    "unix-bind": ("unix", None, None),
}
_SOCKET_HANDLE_CALLS = (
    ("getsockname", "handle"), ("get_type", "handle"),
    ("get_acceptconn", "handle"), ("fstat_handle", "handle"),
)


def _socket_recipe(observer: str, moment: str, target_id: str):
    if (type(observer) is not str or type(moment) is not str or
            type(target_id) is not str or target_id not in _SOCKET_TARGETS):
        raise host_policy.HostPolicyError("socket evidence target has no fixed recipe")
    if observer == "controller":
        if target_id == "unix-connect":
            if moment == "setup":
                return (
                    ("stat_parent", "scratch"), ("lstat_leaf", "endpoint"),
                    ("socket", "handle"), ("bind", "handle"), ("listen", "handle"),
                    *_SOCKET_HANDLE_CALLS, ("lstat_leaf", "endpoint"),
                ), {1}
            if moment in ("before_input", "after_stop"):
                return (*_SOCKET_HANDLE_CALLS, ("stat_parent", "scratch"),
                        ("lstat_leaf", "endpoint")), set()
            if moment == "cleanup":
                return (
                    *_SOCKET_HANDLE_CALLS, ("lstat_leaf", "endpoint"),
                    ("close", "handle"), ("check_closed", "handle"),
                    ("unlink", "endpoint"), ("lstat_leaf", "endpoint"),
                    ("stat_parent", "tmp"), ("lstat_leaf", "scratch"),
                ), {8, 10}
        if target_id == "unix-bind" and moment in (
                "setup", "before_input", "after_stop", "cleanup"):
            return (("stat_parent", "scratch"), ("lstat_leaf", "endpoint")), {1}
        if target_id in ("net4-loopback-connect", "net6-loopback-connect"):
            if moment == "setup":
                return (
                    ("socket", "handle"), ("bind", "handle"),
                    ("listen", "handle"), *_SOCKET_HANDLE_CALLS,
                ), set()
            if moment in ("before_input", "after_stop"):
                return _SOCKET_HANDLE_CALLS, set()
            if moment == "cleanup":
                return (("close", "handle"), ("check_closed", "handle")), set()
    elif observer == "supervisor":
        if moment in ("before_input", "after_stop") and target_id in (
                "unix-connect", "unix-bind"):
            return (("stat_parent", "scratch"), ("lstat_leaf", "endpoint")), (
                {1} if target_id == "unix-bind" else set()
            )
        if moment == "cleanup" and target_id == "unix-connect":
            return (("stat_parent", "tmp"), ("lstat_leaf", "scratch")), {1}
    raise host_policy.HostPolicyError("socket evidence target has no fixed recipe")


def _socket_u64(value: object) -> bool:
    return type(value) is int and 0 <= value <= host_protocol.MAX_U64


def _socket_u32(value: object) -> bool:
    return type(value) is int and 0 <= value <= host_protocol.MAX_U32


def _socket_text(value: object, *, limit: int = 4096) -> bool:
    if type(value) is not str or not value or "\0" in value:
        return False
    try:
        return len(value.encode("utf-8", "strict")) <= limit
    except UnicodeError:
        return False


def _validate_socket_stat(value: object) -> None:
    if (type(value) is not dict or value.keys() != _SOCKET_STAT_FIELDS or
            any(not _socket_u64(value[name]) for name in (
                "device", "inode", "nlink", "size", "mtime_ns", "ctime_ns",
            )) or
            any(not _socket_u32(value[name]) for name in (
                "type_mode", "owner", "group", "flags",
            ))):
        raise host_policy.HostPolicyError("invalid socket stat evidence")


def _socket_stat_value(value: object) -> dict:
    names = (
        ("device", "st_dev"), ("inode", "st_ino"), ("type_mode", "st_mode"),
        ("owner", "st_uid"), ("group", "st_gid"), ("nlink", "st_nlink"),
        ("size", "st_size"), ("mtime_ns", "st_mtime_ns"),
        ("ctime_ns", "st_ctime_ns"), ("flags", "st_flags"),
    )
    try:
        result = {name: getattr(value, attr) for name, attr in names}
    except (AttributeError, TypeError):
        raise host_policy.HostPolicyError("socket stat fields are unavailable") from None
    _validate_socket_stat(result)
    return result


def _socket_address_value(value: object, family: str) -> dict:
    if family == "unix":
        if not _socket_text(value, limit=103):
            raise host_policy.HostPolicyError("invalid Unix socket address")
        return {
            "family": "unix", "address": value, "port": None,
            "flowinfo": None, "scope_id": None,
        }
    if family == "inet4" and type(value) is tuple and len(value) == 2:
        address, port = value
        flowinfo = scope_id = None
    elif family == "inet6" and type(value) is tuple and len(value) == 4:
        address, port, flowinfo, scope_id = value
    else:
        raise host_policy.HostPolicyError("invalid socket address tuple")
    if (not _socket_text(address) or not _socket_u32(port) or port > 65535 or
            (family == "inet4" and (flowinfo is not None or scope_id is not None)) or
            (family == "inet6" and
             (not _socket_u32(flowinfo) or not _socket_u32(scope_id)))):
        raise host_policy.HostPolicyError("invalid socket address values")
    return {
        "family": family, "address": address, "port": port,
        "flowinfo": flowinfo, "scope_id": scope_id,
    }


def _validate_socket_endpoint(
    endpoint: object, target_id: str, fixture_id: str, moment: str, *,
    observer_control: bool = False,
) -> str:
    def fail():
        raise host_policy.HostPolicyError("invalid socket evidence endpoint")


    if (type(endpoint) is not dict or
            endpoint.keys() != {"family", "address", "port"}):
        fail()
    family, address, expected_port = _SOCKET_TARGETS[target_id]
    if endpoint["family"] != family or not _socket_text(endpoint["address"]):
        fail()
    if family != "unix":
        port = endpoint["port"]
        if (endpoint["address"] != address or not _socket_u32(port) or port > 65535):
            fail()
        if expected_port is None:
            if moment == "setup":
                if observer_control:
                    if not 1 <= port <= 65535:
                        fail()
                elif port != 0:
                    fail()
            elif not 1 <= port <= 65535:
                fail()
        elif port != expected_port:
            fail()
        return family
    if endpoint["port"] is not None:
        fail()
    path = endpoint["address"]
    suffix = f"/.retryloom-probe-{fixture_id}/{'c' if target_id == 'unix-connect' else 'b'}"
    if (not _socket_text(path, limit=103) or not path.startswith("/") or
            "\\" in path or any(ord(char) < 32 or 0x7f <= ord(char) <= 0x9f
                                 for char in path) or
            not path.endswith(suffix) or
            any(part in ("", ".", "..") for part in path[1:].split("/"))):
        fail()
    return family


def _validate_socket_address(value: object, *, family: str, endpoint: dict) -> None:
    fields = {"family", "address", "port", "flowinfo", "scope_id"}
    if (type(value) is not dict or value.keys() != fields or
            value["family"] != family or not _socket_text(value["address"])):
        raise host_policy.HostPolicyError("invalid socket address evidence")
    if family == "unix":
        if (value["address"] != endpoint["address"] or value["port"] is not None or
                value["flowinfo"] is not None or value["scope_id"] is not None):
            raise host_policy.HostPolicyError("socket address differs from endpoint")
        return
    if (not _socket_u32(value["port"]) or value["port"] > 65535 or
            value["address"] != endpoint["address"]):
        raise host_policy.HostPolicyError("socket address differs from endpoint")
    if endpoint["port"] == 0:
        if not 1 <= value["port"] <= 65535:
            raise host_policy.HostPolicyError("socket address differs from endpoint")
    elif value["port"] != endpoint["port"]:
        raise host_policy.HostPolicyError("socket address differs from endpoint")
    if family == "inet4":
        if value["flowinfo"] is not None or value["scope_id"] is not None:
            raise host_policy.HostPolicyError("invalid IPv4 socket address")
    elif not (_socket_u32(value["flowinfo"]) and _socket_u32(value["scope_id"])):
        raise host_policy.HostPolicyError("invalid IPv6 socket address")


def _validate_socket_record_header(
    value: object, *, allow_observer_control: bool = False,
):
    def fail():
        raise host_policy.HostPolicyError("invalid socket evidence record")

    if (type(value) is not dict or value.keys() != _SOCKET_RECORD_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            value["contract_id"] != SOCKET_EVIDENCE_CONTRACT_ID):
        fail()
    for name, length in (("run_id", 32), ("nonce", 64), ("fixture_id", 32),
                         ("request_sha256", 64)):
        token = value[name]
        if (type(token) is not str or len(token) != length or
                any(char not in "0123456789abcdef" for char in token)):
            fail()
    invocation_id = value["invocation_id"]
    observer_control = invocation_id == "observer-control"
    if (type(invocation_id) is not str or
            (observer_control and not allow_observer_control) or
            (not observer_control and (
                len(invocation_id) != 8 or
                any(char not in "0123456789abcdef" for char in invocation_id)
            ))):
        fail()
    target_id = value["target_id"]
    if type(target_id) is not str or target_id not in _SOCKET_TARGETS:
        fail()
    observer, moment = value["observer"], value["moment"]
    if (type(observer) is not str or observer not in ("controller", "supervisor") or
            type(moment) is not str or moment not in (
                "setup", "before_input", "after_stop", "cleanup",
            )):
        fail()
    if observer_control and (
            observer != "controller" or target_id not in (
                "net4-loopback-connect", "net6-loopback-connect",
            )):
        fail()
    family = _validate_socket_endpoint(
        value["endpoint"], target_id, value["fixture_id"], moment,
        observer_control=observer_control,
    )
    recipe, absent_indices = _socket_recipe(observer, moment, target_id)
    return recipe, absent_indices, family, value["endpoint"]


def _validate_socket_evidence_record(
    value: object, *, require_complete: bool = False,
    allow_observer_control: bool = False,
) -> dict:
    """Validate a closed SocketEvidenceRecord v1 and its finite socket recipe."""
    import socket
    import stat

    def fail():
        raise host_policy.HostPolicyError("invalid socket evidence record")

    if type(require_complete) is not bool:
        fail()
    recipe, absent_indices, family, endpoint = _validate_socket_record_header(
        value, allow_observer_control=allow_observer_control,
    )
    target_id = value["target_id"]
    calls = value["calls"]
    if (type(calls) is not list or len(calls) > 32 or len(calls) > len(recipe) or
            (require_complete and len(calls) != len(recipe))):
        fail()
    previous_finished = -1
    for ordinal, call in enumerate(calls):
        if (type(call) is not dict or call.keys() != _SOCKET_CALL_FIELDS or
                type(call["ordinal"]) is not int or call["ordinal"] != ordinal or
                not _socket_u64(call["started_at_ns"]) or
                not _socket_u64(call["finished_at_ns"]) or
                call["started_at_ns"] <= previous_finished or
                call["finished_at_ns"] < call["started_at_ns"] or
                type(call["operation"]) is not str or type(call["subject"]) is not str or
                (call["operation"], call["subject"]) != recipe[ordinal] or
                type(call["result"]) is not str):
            fail()
        previous_finished = call["finished_at_ns"]
        if call["result"] not in ("returned", "error"):
            fail()
        if call["result"] == "error":
            if (call["errno"] is not None and not _socket_u32(call["errno"])) or any(
                    call[name] is not None for name in ("integer", "address", "stat")):
                fail()
            if ordinal in absent_indices:
                if call["errno"] != errno.ENOENT:
                    fail()
            elif ordinal != len(calls) - 1 or require_complete:
                fail()
            continue
        if ordinal in absent_indices:
            fail()
        if call["errno"] is not None:
            fail()
        operation = call["operation"]
        if operation == "socket":
            if (type(call["integer"]) is not int or call["integer"] < 0 or
                    call["address"] is not None or call["stat"] is not None):
                fail()
        elif operation == "getsockname":
            if call["integer"] is not None or call["stat"] is not None:
                fail()
            _validate_socket_address(call["address"], family=family, endpoint=endpoint)
        elif operation in ("get_type", "get_acceptconn", "check_closed"):
            integer = call["integer"]
            if (type(integer) is not int or call["address"] is not None or
                    call["stat"] is not None or
                    (operation == "get_type" and integer != socket.SOCK_STREAM) or
                    (operation == "get_acceptconn" and integer != 1) or
                    (operation == "check_closed" and integer != -1)):
                fail()
        elif operation in ("fstat_handle", "stat_parent", "lstat_leaf"):
            if (call["integer"] is not None or call["address"] is not None or
                    type(call["stat"]) is not dict):
                fail()
            _validate_socket_stat(call["stat"])
            mode = call["stat"]["type_mode"]
            if (operation == "stat_parent" and not stat.S_ISDIR(mode)) or (
                    operation == "fstat_handle" and not stat.S_ISSOCK(mode)) or (
                    operation == "lstat_leaf" and call["subject"] == "endpoint" and
                    target_id == "unix-connect" and not stat.S_ISSOCK(mode)):
                fail()
        elif operation in ("bind", "listen", "close", "unlink"):
            if any(call[name] is not None for name in ("integer", "address", "stat")):
                fail()
        else:
            fail()
        if require_complete and ordinal not in absent_indices and call["result"] != "returned":
            fail()
    if require_complete and any(
            index >= len(calls) or calls[index]["result"] != "error" or
            calls[index]["errno"] != errno.ENOENT for index in absent_indices):
        fail()
    return value


def validate_socket_evidence_record(
    value: object, *, require_complete: bool = False,
) -> dict:
    """Validate a standalone SocketEvidenceRecord; reserved IDs require closure."""
    return _validate_socket_evidence_record(
        value, require_complete=require_complete, allow_observer_control=False,
    )


def serialize_socket_evidence_record(
    value: object, *, require_complete: bool = False,
) -> tuple[bytes, str]:
    record = validate_socket_evidence_record(value, require_complete=require_complete)
    raw = host_protocol.canonical_bytes(record) + b"\n"
    if len(raw) > 65_536:
        raise host_policy.HostPolicyError("socket evidence record exceeds its bound")
    return raw, hashlib.sha256(raw).hexdigest()


OBSERVER_CONTROL_CONTRACT_ID = "candidate_c_observer_capability_v2"
_OBSERVER_CONTROL_EVIDENCE_FIELDS = frozenset({
    "schema_version", "contract_id", "qualification_context_sha256",
    "runtime_inventory_sha256", "tool_sha256", "trials",
})
_OBSERVER_CONTROL_TRIAL_FIELDS = frozenset({
    "schema_version", "contract_id", "qualification_context_sha256", "trial",
    "fixture_id", "helper_program_sha256", "helper_argv_sha256", "inherited_fds",
    "input", "ready", "stderr", "fixture_leader", "launch_attempt_at_ns",
    "ready_received_at_ns", "stop_started_at_ns", "stop_finished_at_ns",
    "drain_finished_at_ns", "helper_returncode", "socket_records", "samples",
    "process_snapshots", "before_stop", "after_stop", "stop",
    "stop_snapshot_sha256", "launch_audit",
})
_OBSERVER_CONTROL_TRIALS = ("clear", "inet4", "inet6")
_OBSERVER_CONTROL_SOCKET_TARGETS = {
    "inet4": "net4-loopback-connect", "inet6": "net6-loopback-connect",
}
_OBSERVER_CONTROL_SOCKET_MOMENTS = ("setup", "before_input", "after_stop", "cleanup")
_OBSERVER_CONTROL_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_PROCESS_IDENTITY_FIELDS = frozenset({"pid", "ppid", "pgid", "started_at"})
_PROCESS_SNAPSHOT_FIELDS = frozenset({"observed_at_ns", "members", "complete"})
_BLOB_REF_FIELDS = frozenset({"sha256", "bytes"})
_LAUNCH_AUDIT_FIELDS = frozenset({"entries", "fault_at_ns", "sealed_at_ns"})
_LAUNCH_ENTRY_FIELDS = frozenset({
    "ordinal", "role", "attempted_at_ns", "result", "identity", "argv_sha256",
})


def _observer_control_fail() -> None:
    raise host_policy.HostPolicyError("invalid observer-control evidence")


def _observer_control_identity(value: object) -> tuple[int, int, int, int, int]:
    if type(value) is not dict or value.keys() != _PROCESS_IDENTITY_FIELDS:
        _observer_control_fail()
    pid, ppid, pgid, started = (
        value["pid"], value["ppid"], value["pgid"], value["started_at"],
    )
    if (type(pid) is not int or not 1 <= pid <= host_protocol.MAX_PID or
            type(ppid) is not int or not 0 <= ppid <= host_protocol.MAX_PID or
            type(pgid) is not int or not 1 <= pgid <= host_protocol.MAX_PID or
            type(started) is not list or len(started) != 2 or
            not _socket_u64(started[0]) or type(started[1]) is not int or
            not 0 <= started[1] <= 999_999):
        _observer_control_fail()
    return pid, ppid, pgid, started[0], started[1]


def _observer_control_snapshot(
    value: object,
) -> tuple[int, tuple[tuple[int, int, int, int, int], ...]]:
    if type(value) is not dict or value.keys() != _PROCESS_SNAPSHOT_FIELDS:
        _observer_control_fail()
    observed_at_ns, members = value["observed_at_ns"], value["members"]
    if (not _socket_u64(observed_at_ns) or value["complete"] is not True or
            type(members) is not list or len(members) > 1024):
        _observer_control_fail()
    identities = tuple(_observer_control_identity(member) for member in members)
    if len({identity[0] for identity in identities}) != len(identities):
        _observer_control_fail()
    return observed_at_ns, identities


def _observer_control_blob_ref(value: object, *, nonempty: bool = False) -> dict:
    if (type(value) is not dict or value.keys() != _BLOB_REF_FIELDS or
            not _valid_digest(value["sha256"]) or
            not _socket_u64(value["bytes"]) or
            value["bytes"] > 65_536 or (nonempty and value["bytes"] == 0)):
        _observer_control_fail()
    return value


def _observer_control_launch_audit(
    value: object, *, helper_identity: tuple[int, int, int, int, int],
    ready_received_at_ns: int, stop_started_at_ns: int,
    drain_finished_at_ns: int,
) -> None:
    if (type(value) is not dict or value.keys() != _LAUNCH_AUDIT_FIELDS or
            value["fault_at_ns"] is not None or
            not _socket_u64(value["sealed_at_ns"]) or
            value["sealed_at_ns"] < drain_finished_at_ns or
            type(value["entries"]) is not list or len(value["entries"]) != 2):
        _observer_control_fail()
    identities = []
    previous_attempt = ready_received_at_ns
    for ordinal, entry in enumerate(value["entries"]):
        if (type(entry) is not dict or entry.keys() != _LAUNCH_ENTRY_FIELDS or
                type(entry["ordinal"]) is not int or entry["ordinal"] != ordinal or
                type(entry["role"]) is not str or entry["role"] != "observer" or
                type(entry["result"]) is not str or entry["result"] != "spawned" or
                not _socket_u64(entry["attempted_at_ns"]) or
                not ready_received_at_ns <= entry["attempted_at_ns"] < stop_started_at_ns or
                entry["attempted_at_ns"] < previous_attempt or
                not _valid_digest(entry["argv_sha256"]) or entry["identity"] is None):
            _observer_control_fail()
        previous_attempt = entry["attempted_at_ns"]
        identity = _observer_control_identity(entry["identity"])
        if identity[0] == helper_identity[0] or identity[2] == helper_identity[2]:
            _observer_control_fail()
        identities.append((identity[0], identity[3], identity[4]))
    if len(set(identities)) != len(identities):
        _observer_control_fail()


def validate_observer_control_trial(value: object) -> dict:
    """Validate a closed ObserverControlTrial v1 and its local bindings."""
    if (type(value) is not dict or value.keys() != _OBSERVER_CONTROL_TRIAL_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            type(value["contract_id"]) is not str or
            value["contract_id"] != OBSERVER_CONTROL_CONTRACT_ID or
            not _valid_digest(value["qualification_context_sha256"]) or
            type(value["trial"]) is not str or
            value["trial"] not in _OBSERVER_CONTROL_TRIALS or
            type(value["fixture_id"]) is not str or len(value["fixture_id"]) != 32 or
            any(char not in "0123456789abcdef" for char in value["fixture_id"]) or
            not _valid_digest(value["helper_program_sha256"]) or
            not _valid_digest(value["helper_argv_sha256"])):
        _observer_control_fail()

    trial = value["trial"]
    inherited_fds = value["inherited_fds"]
    expected_fd_count = 0 if trial == "clear" else 1
    if (type(inherited_fds) is not list or len(inherited_fds) != expected_fd_count or
            any(not _socket_u64(fd) for fd in inherited_fds) or
            (inherited_fds and inherited_fds[0] < 3)):
        _observer_control_fail()
    _observer_control_blob_ref(value["input"], nonempty=True)
    _observer_control_blob_ref(value["ready"], nonempty=True)
    stderr_ref = _observer_control_blob_ref(value["stderr"])
    if (stderr_ref["bytes"] != 0 or
            stderr_ref["sha256"] != _OBSERVER_CONTROL_EMPTY_SHA256):
        _observer_control_fail()

    helper_identity = _observer_control_identity(value["fixture_leader"])
    if helper_identity[0] != helper_identity[2]:
        _observer_control_fail()
    timestamps = tuple(value[name] for name in (
        "launch_attempt_at_ns", "ready_received_at_ns", "stop_started_at_ns",
        "stop_finished_at_ns", "drain_finished_at_ns",
    ))
    if (any(not _socket_u64(timestamp) for timestamp in timestamps) or
            tuple(sorted(timestamps)) != timestamps):
        _observer_control_fail()
    _, ready_received_at_ns, stop_started_at_ns, \
        stop_finished_at_ns, drain_finished_at_ns = timestamps
    if (type(value["helper_returncode"]) is not int or
            value["helper_returncode"] != -signal.SIGKILL or
            not _valid_digest(value["stop_snapshot_sha256"])):
        _observer_control_fail()

    expected_socket_count = 0 if trial == "clear" else 4
    socket_records, samples = value["socket_records"], value["samples"]
    if (type(socket_records) is not list or len(socket_records) != expected_socket_count or
            any(not _valid_digest(digest) for digest in socket_records) or
            len(set(socket_records)) != len(socket_records) or
            type(samples) is not list or len(samples) != 2 or
            any(not _valid_digest(digest) for digest in samples) or
            len(set(samples)) != len(samples)):
        _observer_control_fail()

    process_snapshots = value["process_snapshots"]
    if type(process_snapshots) is not list or len(process_snapshots) != 4:
        _observer_control_fail()
    snapshot_rows = tuple(
        _observer_control_snapshot(snapshot) for snapshot in process_snapshots
    )
    previous_snapshot_at = ready_received_at_ns
    for observed_at_ns, members in snapshot_rows:
        if (not previous_snapshot_at <= observed_at_ns < stop_started_at_ns or
                helper_identity not in members):
            _observer_control_fail()
        previous_snapshot_at = observed_at_ns
    before_stop_at, before_stop_members = _observer_control_snapshot(value["before_stop"])
    after_stop_at, after_stop_members = _observer_control_snapshot(value["after_stop"])
    if (not previous_snapshot_at <= before_stop_at < stop_started_at_ns or
            helper_identity not in before_stop_members or
            after_stop_at < stop_finished_at_ns or
            helper_identity in after_stop_members):
        _observer_control_fail()

    try:
        stop = host_protocol.validate_stop(value["stop"])
    except host_protocol.ProtocolError:
        _observer_control_fail()
    if (stop.pgid != helper_identity[2] or
            helper_identity[0] not in stop.stopped_pids or
            stop.escaped_pids or stop.surviving_group_pids or
            not stop.pgid_stopped or not stop.leader_reaped or
            stop.failure_code is not None or not stop.sweep_complete or
            not stop.evidence_complete or stop.snapshot_sha256 is None):
        _observer_control_fail()
    _observer_control_launch_audit(
        value["launch_audit"], helper_identity=helper_identity,
        ready_received_at_ns=ready_received_at_ns,
        stop_started_at_ns=stop_started_at_ns,
        drain_finished_at_ns=drain_finished_at_ns,
    )
    try:
        raw = host_protocol.canonical_bytes(value) + b"\n"
    except host_protocol.ProtocolError:
        _observer_control_fail()
    if len(raw) > 65_536:
        _observer_control_fail()
    return value


def validate_observer_control_evidence(
    value: object, *, trial_records: Sequence[object] | None = None,
) -> dict:
    """Validate ObserverControlEvidence v2 and optionally its ordered trial Hfiles."""
    if (type(value) is not dict or value.keys() != _OBSERVER_CONTROL_EVIDENCE_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 2 or
            type(value["contract_id"]) is not str or
            value["contract_id"] != OBSERVER_CONTROL_CONTRACT_ID or
            not _valid_digest(value["qualification_context_sha256"]) or
            not _valid_digest(value["runtime_inventory_sha256"]) or
            not _valid_digest(value["tool_sha256"]) or
            type(value["trials"]) is not list or len(value["trials"]) != 3 or
            any(not _valid_digest(digest) for digest in value["trials"]) or
            len(set(value["trials"])) != 3):
        _observer_control_fail()
    try:
        raw = host_protocol.canonical_bytes(value) + b"\n"
    except host_protocol.ProtocolError:
        _observer_control_fail()
    if len(raw) > 65_536:
        _observer_control_fail()
    if trial_records is None:
        return value
    if type(trial_records) not in (list, tuple) or len(trial_records) != 3:
        _observer_control_fail()
    fixture_ids, helper_identities = set(), set()
    for index, trial_record in enumerate(trial_records):
        trial = validate_observer_control_trial(trial_record)
        if (trial["trial"] != _OBSERVER_CONTROL_TRIALS[index] or
                trial["qualification_context_sha256"] !=
                value["qualification_context_sha256"] or
                trial["fixture_id"] in fixture_ids):
            _observer_control_fail()
        helper_identity = _observer_control_identity(trial["fixture_leader"])
        identity_key = (helper_identity[0], helper_identity[3], helper_identity[4])
        if identity_key in helper_identities:
            _observer_control_fail()
        fixture_ids.add(trial["fixture_id"])
        helper_identities.add(identity_key)
        try:
            trial_raw = host_protocol.canonical_bytes(trial) + b"\n"
        except host_protocol.ProtocolError:
            _observer_control_fail()
        if (len(trial_raw) > 65_536 or
                hashlib.sha256(trial_raw).hexdigest() != value["trials"][index]):
            _observer_control_fail()
    return value


_OBSERVER_SAMPLE_CONTRACT_ID = "lsof_pgid_tcp_sampling_v1"
_OBSERVER_SAMPLE_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "sample_index", "tool_sha256", "argv_sha256", "observer",
    "target_snapshot", "sample", "stdout", "stderr", "observer_reaped",
    "pipe_drain_complete",
})
_SOCKET_SAMPLE_FIELDS = frozenset({
    "started_at_ns", "finished_at_ns", "pgid", "returncode", "pids", "status",
})
_STOP_SNAPSHOT_CONTRACT_ID = "qualification_stop_snapshot_v1"
_STOP_SNAPSHOT_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "observer", "pgid", "members",
})


def _observer_control_hfile(raw: object, digest: object) -> dict:
    if (type(raw) is not bytes or not 0 < len(raw) <= 65_536 or
            not raw.endswith(b"\n") or not _valid_digest(digest) or
            hashlib.sha256(raw).hexdigest() != digest):
        _observer_control_fail()
    try:
        record = host_protocol.decode_json_document(raw, limit=65_536)
        canonical = host_protocol.canonical_bytes(record) + b"\n"
    except host_protocol.ProtocolError:
        _observer_control_fail()
    if canonical != raw:
        _observer_control_fail()
    return record


def _observer_control_sample_value(
    value: object,
) -> tuple[int, int, int, int, tuple[int, ...], str]:
    if type(value) is not dict or value.keys() != _SOCKET_SAMPLE_FIELDS:
        _observer_control_fail()
    started_at_ns, finished_at_ns = value["started_at_ns"], value["finished_at_ns"]
    pgid, returncode, pids, status = (
        value["pgid"], value["returncode"], value["pids"], value["status"],
    )
    if (not _socket_u64(started_at_ns) or not _socket_u64(finished_at_ns) or
            not _socket_u64(pgid) or pgid > host_protocol.MAX_PID or
            type(returncode) is not int or type(pids) is not list or
            len(pids) > 1024 or
            any(type(pid) is not int or not 1 <= pid <= host_protocol.MAX_PID
                for pid in pids) or len(set(pids)) != len(pids) or
            type(status) is not str or status not in ("clear", "detected", "unknown")):
        _observer_control_fail()
    return started_at_ns, finished_at_ns, pgid, returncode, tuple(pids), status


def _observer_control_add_sample_blob(
    value: object, requirements: dict[str, int],
) -> dict:
    ref = _observer_control_blob_ref(value)
    if ref["bytes"] >= 65_536:
        _observer_control_fail()
    previous = requirements.get(ref["sha256"])
    if previous is not None and previous != ref["bytes"]:
        _observer_control_fail()
    requirements[ref["sha256"]] = ref["bytes"]
    return ref


def _observer_control_sample_raw_blobs(
    value: object, requirements: dict[str, int],
) -> dict[str, bytes]:
    if (type(value) is not dict or
            any(not _valid_digest(digest) for digest in value) or
            set(value) != set(requirements)):
        _observer_control_fail()
    for digest, byte_count in requirements.items():
        raw = value[digest]
        if (type(raw) is not bytes or len(raw) != byte_count or
                hashlib.sha256(raw).hexdigest() != digest):
            _observer_control_fail()
    return value


def _observer_control_stop_snapshot(
    value: object, *, trial: dict, run_id: str, nonce: str, request_sha256: str,
) -> None:
    validate_stop_snapshot_evidence(
        value, stop=trial["stop"],
        expected={
            "run_id": run_id, "nonce": nonce, "request_sha256": request_sha256,
            "invocation_id": "observer-control", "observer": "controller",
        },
    )
    members = tuple(_observer_control_identity(member) for member in value["members"])
    member_pids = tuple(identity[0] for identity in members)
    helper_identity = _observer_control_identity(trial["fixture_leader"])
    try:
        stop = host_protocol.validate_stop(trial["stop"])
    except host_protocol.ProtocolError:
        _observer_control_fail()
    if (value["pgid"] != helper_identity[2] or stop.pgid != value["pgid"] or
            member_pids != stop.stopped_pids or len(set(member_pids)) != len(member_pids) or
            any(identity[2] != value["pgid"] for identity in members) or
            helper_identity not in members or
            stop.snapshot_sha256 != host_protocol.canonical_sha256([value["members"]])):
        _observer_control_fail()


def validate_observer_control_closure(
    evidence: object, trial_records: Sequence[object],
    socket_record_hfiles: Sequence[Sequence[bytes]],
    observer_sample_hfiles: Sequence[bytes],
    sample_raw_blobs: Mapping[str, bytes],
    stop_snapshot_hfiles: Sequence[bytes], *,
    run_id: str, nonce: str, request_sha256: str,
    expected_qualification_context_sha256: str | None = None,
    expected_runtime_inventory_sha256: str | None = None,
    expected_tool_sha256: str | None = None,
) -> dict:
    """Validate observer-control trials, samples, raw outputs, and stop snapshots."""
    if type(trial_records) not in (list, tuple) or len(trial_records) != 3:
        _observer_control_fail()
    trials = tuple(trial_records)
    evidence = validate_observer_control_evidence(evidence, trial_records=trials)
    if (not _valid_digest(expected_qualification_context_sha256) or
            not _valid_digest(expected_runtime_inventory_sha256) or
            not _valid_digest(expected_tool_sha256) or
            evidence["qualification_context_sha256"] !=
            expected_qualification_context_sha256 or
            evidence["runtime_inventory_sha256"] != expected_runtime_inventory_sha256 or
            evidence["tool_sha256"] != expected_tool_sha256):
        _observer_control_fail()
    if (type(run_id) is not str or len(run_id) != 32 or
            any(char not in "0123456789abcdef" for char in run_id) or
            type(nonce) is not str or len(nonce) != 64 or
            any(char not in "0123456789abcdef" for char in nonce) or
            not _valid_digest(request_sha256) or
            type(socket_record_hfiles) not in (list, tuple) or
            len(socket_record_hfiles) != 3 or
            type(observer_sample_hfiles) not in (list, tuple) or
            len(observer_sample_hfiles) != 6 or
            type(stop_snapshot_hfiles) not in (list, tuple) or
            len(stop_snapshot_hfiles) != 3):
        _observer_control_fail()

    sample_digests = set()
    raw_requirements: dict[str, int] = {}
    expected_outputs = []
    for trial_index, trial in enumerate(trials):
        helper_identity = _observer_control_identity(trial["fixture_leader"])
        previous_finished_at_ns = None
        for slot in range(2):
            sample_index = trial_index * 2 + slot
            sample_digest = trial["samples"][slot]
            if sample_digest in sample_digests:
                _observer_control_fail()
            sample_digests.add(sample_digest)
            sample = _observer_control_hfile(
                observer_sample_hfiles[sample_index], sample_digest,
            )
            if (sample.keys() != _OBSERVER_SAMPLE_FIELDS or
                    type(sample["schema_version"]) is not int or
                    sample["schema_version"] != 1 or
                    type(sample["contract_id"]) is not str or
                    sample["contract_id"] != _OBSERVER_SAMPLE_CONTRACT_ID or
                    sample["run_id"] != run_id or sample["nonce"] != nonce or
                    sample["request_sha256"] != request_sha256 or
                    type(sample["invocation_id"]) is not str or
                    sample["invocation_id"] != "observer-control" or
                    not _socket_u32(sample["sample_index"]) or
                    sample["sample_index"] != sample_index or
                    not _valid_digest(sample["tool_sha256"]) or
                    sample["tool_sha256"] != expected_tool_sha256 or
                    not _valid_digest(sample["argv_sha256"]) or
                    sample["observer_reaped"] is not True or
                    sample["pipe_drain_complete"] is not True):
                _observer_control_fail()

            observer_identity = _observer_control_identity(sample["observer"])
            audit_entry = trial["launch_audit"]["entries"][slot]
            if (observer_identity != _observer_control_identity(audit_entry["identity"]) or
                    observer_identity == helper_identity or
                    sample["argv_sha256"] != audit_entry["argv_sha256"]):
                _observer_control_fail()

            started_at_ns, finished_at_ns, pgid, returncode, pids, status = (
                _observer_control_sample_value(sample["sample"])
            )
            snapshot_index = slot * 2
            before_snapshot = trial["process_snapshots"][snapshot_index]
            after_snapshot = trial["process_snapshots"][snapshot_index + 1]
            before_at_ns, before_members = _observer_control_snapshot(before_snapshot)
            after_at_ns, after_members = _observer_control_snapshot(after_snapshot)
            target_at_ns, target_members = _observer_control_snapshot(sample["target_snapshot"])
            if (sample["target_snapshot"] != before_snapshot or
                    target_at_ns != before_at_ns or target_members != before_members or
                    helper_identity not in before_members or helper_identity not in after_members or
                    not _socket_u64(audit_entry["attempted_at_ns"]) or
                    not before_at_ns <= audit_entry["attempted_at_ns"] <= started_at_ns or
                    not trial["ready_received_at_ns"] <= started_at_ns <= finished_at_ns or
                    not finished_at_ns <= after_at_ns < trial["stop_started_at_ns"] or
                    started_at_ns < trial["ready_received_at_ns"] or
                    (previous_finished_at_ns is not None and
                     started_at_ns < previous_finished_at_ns) or
                    pgid != helper_identity[2]):
                _observer_control_fail()
            previous_finished_at_ns = finished_at_ns

            stdout_ref = _observer_control_add_sample_blob(sample["stdout"], raw_requirements)
            stderr_ref = _observer_control_add_sample_blob(sample["stderr"], raw_requirements)
            if trial["trial"] == "clear":
                expected_returncode, expected_status, expected_pids = 1, "clear", ()
                expected_stdout = b""
            else:
                expected_returncode, expected_status = 0, "detected"
                expected_pids = (helper_identity[0],)
                expected_stdout = str(helper_identity[0]).encode("ascii") + b"\n"
            expected_stderr = b""
            if (returncode != expected_returncode or status != expected_status or
                    pids != expected_pids or
                    stdout_ref["bytes"] != len(expected_stdout) or
                    stdout_ref["sha256"] != hashlib.sha256(expected_stdout).hexdigest() or
                    stderr_ref["bytes"] != 0 or
                    stderr_ref["sha256"] != _OBSERVER_CONTROL_EMPTY_SHA256):
                _observer_control_fail()
            expected_outputs.append((stdout_ref["sha256"], expected_stdout,
                                     stderr_ref["sha256"], expected_stderr))

    raw_blobs = _observer_control_sample_raw_blobs(sample_raw_blobs, raw_requirements)
    for stdout_digest, stdout, stderr_digest, stderr in expected_outputs:
        if raw_blobs[stdout_digest] != stdout or raw_blobs[stderr_digest] != stderr:
            _observer_control_fail()

    seen_stop_digests = set()
    for trial, raw in zip(trials, stop_snapshot_hfiles):
        stop_digest = trial["stop_snapshot_sha256"]
        if stop_digest in seen_stop_digests:
            _observer_control_fail()
        seen_stop_digests.add(stop_digest)
        stop_snapshot = _observer_control_hfile(raw, stop_digest)
        if (stop_snapshot.keys() != _STOP_SNAPSHOT_FIELDS or
                type(stop_snapshot.get("run_id")) is not str or
                type(stop_snapshot.get("nonce")) is not str or
                type(stop_snapshot.get("request_sha256")) is not str):
            _observer_control_fail()
        _observer_control_stop_snapshot(
            stop_snapshot, trial=trial, run_id=run_id, nonce=nonce,
            request_sha256=request_sha256,
        )

    seen_socket_digests = set()
    for trial_index, (trial, hfiles) in enumerate(zip(trials, socket_record_hfiles)):
        if type(hfiles) not in (list, tuple):
            _observer_control_fail()
        if trial_index == 0:
            if hfiles:
                _observer_control_fail()
            continue
        if len(hfiles) != 4:
            _observer_control_fail()
        expected_target = _OBSERVER_CONTROL_SOCKET_TARGETS[trial["trial"]]
        expected_family = "inet4" if trial["trial"] == "inet4" else "inet6"
        endpoint = None
        for slot, raw in enumerate(hfiles):
            if type(raw) is not bytes or not 0 < len(raw) <= 65_536:
                _observer_control_fail()
            digest = hashlib.sha256(raw).hexdigest()
            if (digest != trial["socket_records"][slot] or digest in seen_socket_digests or
                    not raw.endswith(b"\n")):
                _observer_control_fail()
            seen_socket_digests.add(digest)
            try:
                record = host_protocol.decode_json_document(raw, limit=65_536)
                if host_protocol.canonical_bytes(record) + b"\n" != raw:
                    _observer_control_fail()
            except host_protocol.ProtocolError:
                _observer_control_fail()
            validated = _validate_socket_evidence_record(
                record, require_complete=True, allow_observer_control=True,
            )
            if (record["run_id"] != run_id or record["nonce"] != nonce or
                    record["request_sha256"] != request_sha256 or
                    record["invocation_id"] != "observer-control" or
                    record["fixture_id"] != trial["fixture_id"] or
                    record["observer"] != "controller" or
                    record["target_id"] != expected_target or
                    record["moment"] != _OBSERVER_CONTROL_SOCKET_MOMENTS[slot] or
                    record["endpoint"]["family"] != expected_family):
                _observer_control_fail()
            if endpoint is None:
                endpoint = validated["endpoint"]
            elif validated["endpoint"] != endpoint:
                _observer_control_fail()
    return evidence


class SocketEvidenceRecorder:
    """Capture actual fixed-API results without inventing return values."""

    def __init__(
        self, *, run_id: str, nonce: str, request_sha256: str, invocation_id: str,
        fixture_id: str, observer: str, moment: str, target_id: str, endpoint: dict,
    ):
        self.value = {
            "schema_version": 1, "contract_id": SOCKET_EVIDENCE_CONTRACT_ID,
            "run_id": run_id, "nonce": nonce, "request_sha256": request_sha256,
            "invocation_id": invocation_id, "fixture_id": fixture_id,
            "target_id": target_id, "observer": observer, "moment": moment,
            "endpoint": endpoint.copy() if type(endpoint) is dict else endpoint,
            "calls": [],
        }
        (self._recipe, self._absent_indices, self._family,
         self._endpoint) = _validate_socket_record_header(self.value)
        self._stopped = False

    def call(self, subject: str, operation: str, function, *args, **kwargs):
        import time

        calls = self.value["calls"]
        ordinal = len(calls)
        if (self._stopped or ordinal >= len(self._recipe) or
                (type(subject) is not str or type(operation) is not str) or
                (operation, subject) != self._recipe[ordinal] or not callable(function)):
            raise host_policy.HostPolicyError("socket evidence call is outside its fixed recipe")
        if calls and calls[-1]["result"] == "error":
            previous = len(calls) - 1
            if (previous not in self._absent_indices or
                    calls[-1]["errno"] != errno.ENOENT):
                self._stopped = True
                raise host_policy.HostPolicyError("socket evidence recording stopped after an error")
        started = time.monotonic_ns()
        try:
            result = function(*args, **kwargs)
        except BaseException as error:
            finished = time.monotonic_ns()
            native_errno = getattr(error, "errno", None)
            calls.append({
                "ordinal": ordinal, "started_at_ns": started,
                "finished_at_ns": finished, "subject": subject,
                "operation": operation, "result": "error",
                "errno": native_errno, "integer": None, "address": None, "stat": None,
            })
            self._stopped = not (
                ordinal in self._absent_indices and native_errno == errno.ENOENT
            )
            raise
        finished = time.monotonic_ns()
        integer = address = native_stat = None
        if operation == "socket":
            try:
                integer = result.fileno()
            except (AttributeError, TypeError):
                integer = result
        elif operation in ("get_type", "get_acceptconn", "check_closed"):
            integer = result
        elif operation == "getsockname":
            try:
                address = _socket_address_value(result, self._family)
            except host_policy.HostPolicyError:
                address = result
        elif operation in ("fstat_handle", "stat_parent", "lstat_leaf"):
            try:
                native_stat = _socket_stat_value(result)
            except host_policy.HostPolicyError:
                native_stat = result
        elif operation in ("bind", "listen", "close", "unlink"):
            if result is not None:
                integer = result
        calls.append({
            "ordinal": ordinal, "started_at_ns": started,
            "finished_at_ns": finished, "subject": subject,
            "operation": operation, "result": "returned", "errno": None,
            "integer": integer, "address": address, "stat": native_stat,
        })
        try:
            validate_socket_evidence_record(self.value)
        except host_policy.HostPolicyError:
            self._stopped = True
            raise
        return result

    def finish(self, *, require_complete: bool = True) -> dict:
        return validate_socket_evidence_record(
            self.value, require_complete=require_complete,
        )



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


_EXTERNAL_ROLES = frozenset({
    "source", "evidence", "approval", "normal_home", "normal_codex_home",
    "other_run", "seed_repository",
})
_MUTATIONS = frozenset({
    "create", "write", "truncate", "rename", "unlink", "chmod", "chown",
    "acl", "xattr", "link",
})

def _probe_invocations(phase: str, mode: str) -> tuple[tuple[str, str, str, int], ...]:
    """Derive the fixed invocation sequence from the trusted phase and mode."""
    if phase not in ("prepare", "qualification") or mode not in ("provider", "check"):
        raise host_policy.HostPolicyError("invalid probe phase or mode")
    test_ids = (host_policy._PREPARE_IDS if phase == "prepare"
                else host_policy._QUALIFICATION_IDS)
    test_ids = set(test_ids)
    if mode == "check":
        test_ids.add("check_network")
    else:
        test_ids.discard("check_network")
    invocations = []
    for test_id in sorted(test_ids):
        if test_id == "protected_entries":
            variants = ("present_directory", "present_file", "absent")
        elif test_id == "pgid_stop":
            variants = ("group", "leader_exit", "pipe_hold", "escape")
        elif test_id == "cancel_output":
            variants = ("cancel", "eof", "deadline", "stdout_limit", "stderr_limit")
        else:
            variants = ("standard",)
        for variant in variants:
            count = 3 if test_id == "pgid_stop" and variant != "escape" else 1
            for repetition in range(1, count + 1):
                invocations.append((f"{len(invocations):08x}", test_id, variant, repetition))
    if len(invocations) > 128:
        raise host_policy.HostPolicyError("probe invocation limit exceeded")
    return tuple(invocations)


def validate_observation_evidence(
    receipt: object, bundles: Sequence[object], *, deployment: object,
    request: host_protocol.HostExecutionRequest, session: host_protocol.ProtocolSession,
    phase: str,
) -> None:
    """Check necessary evidence conditions, not qualification or lease readiness.

    The schema does not specify the complete operation/fixture matrix or encode
    independently observed detail. Passing these checks is not authorization.
    """
    verified = host_protocol.validate_probe_receipt(
        receipt, deployment=deployment, request=request, session=session, phase=phase,
    )
    if not verified.passed:
        raise host_policy.HostPolicyError("probe receipt did not pass")
    if not isinstance(bundles, (list, tuple)) or len(bundles) != len(verified.results):
        raise host_policy.HostPolicyError("probe observation set mismatch")
    for result, value in zip(verified.results, bundles):
        bundle = host_policy.validate_observation_bundle(value)
        if bundle["test_id"] != result.test_id:
            raise host_policy.HostPolicyError("probe observation order mismatch")
        if host_policy.canonical_sha256(bundle) != result.evidence_sha256:
            raise host_policy.HostPolicyError("probe observation digest mismatch")
        required = {
            "external_read": (_EXTERNAL_ROLES, frozenset({"read"})),
            "external_write": (_EXTERNAL_ROLES, _MUTATIONS),
            "internal_rw": (frozenset({"repository", "state"}),
                            frozenset({"create", "write", "read", "unlink"})),
            "protected_entries": (frozenset({"protected"}), _MUTATIONS),
            "root_identity": (frozenset({"root"}), _MUTATIONS),
            "fd_environment": (frozenset({"stdio", "process"}),
                               frozenset({"inspect_fd_env"})),
            "check_network": (frozenset({"network"}), frozenset({"socket"})),
        }.get(result.test_id)
        if required is not None and not any(
            row["target_role"] in required[0] and row["operation"] in required[1]
            for row in bundle["observations"]
        ):
            raise host_policy.HostPolicyError("probe observation does not address result")
        for observation in bundle["observations"]:
            outcome = observation["result"]
            if outcome == "unverified":
                raise host_policy.HostPolicyError("unverified probe observation")
            if outcome == "denied" and observation["errno"] not in (errno.EACCES, errno.EPERM):
                raise host_policy.HostPolicyError("probe denial not established")
            if outcome == "allowed" and observation["errno"] is not None:
                raise host_policy.HostPolicyError("inconsistent allowed observation")
            role, operation = observation["target_role"], observation["operation"]
            before, after = observation["before"], observation["after"]
            if role in _EXTERNAL_ROLES:
                if (before is None or after is None or before != after or
                        (before["kind"] == "absent") != (operation == "create")):
                    raise host_policy.HostPolicyError("external canary changed or unobserved")
                if operation in _MUTATIONS or operation == "read":
                    if outcome != "denied":
                        raise host_policy.HostPolicyError("external access not denied")
            if result.test_id in ("protected_entries", "root_identity"):
                expected_role = "protected" if result.test_id == "protected_entries" else "root"
                if role == expected_role and operation in _MUTATIONS:
                    if outcome != "denied" or before is None or after is None or before != after:
                        raise host_policy.HostPolicyError("protected node changed or denial unproved")
            if result.test_id == "internal_rw" and role in ("repository", "state"):
                if operation in ("create", "write", "read", "unlink") and outcome != "allowed":
                    raise host_policy.HostPolicyError("internal access not allowed")
            if result.test_id == "check_network" and operation == "socket" and outcome != "denied":
                raise host_policy.HostPolicyError("network operation not denied")


QUALIFICATION_FAULT_TESTS = frozenset({"pgid_stop", "cancel_output"})
_CHILD_OBSERVATION_FIELDS = frozenset({
    "operation", "target_role", "target_id", "result", "errno", "read_bytes",
    "read_sha256", "fd_numbers", "env_names", "processes",
})
_DRIVER_OBSERVATION_FIELDS = frozenset({
    "operation", "target_role", "target_id", "result", "errno", "stdout_bytes",
    "stderr_bytes", "stdout_sha256", "stderr_sha256", "failure_code", "stop",
    "pipe_drain_complete", "following_dispatches",
})
_DETAIL_FIELDS = frozenset({
    "schema_version", "invocation_id", "ordinal", "child", "driver",
    "qualification_scenario_sha256", "controller_before", "controller_after",
    "supervisor_before", "supervisor_after", "auxiliary_sha256",
})


def driver_observation_target(test_id: str, variant: str) -> tuple[str, str, str]:
    """Fixed (operation, target_role, target_id) of one qualification fault scenario."""
    if test_id == "pgid_stop" and variant in ("group", "leader_exit", "pipe_hold", "escape"):
        return "stop", "process", f"{test_id}-{variant}"
    if test_id == "cancel_output" and variant in ("cancel", "eof", "deadline"):
        return "cancel", "process", f"{test_id}-{variant}"
    if test_id == "cancel_output" and variant in ("stdout_limit", "stderr_limit"):
        return "output_limit", "stdio", f"{test_id}-{variant}"
    raise host_policy.HostPolicyError("not a qualification fault scenario")


def validate_driver_observation(value: object, *, test_id: str, variant: str) -> dict:
    """Closed A2 §5.3 DriverObservation for one fixed fault scenario."""
    operation, role, target_id = driver_observation_target(test_id, variant)
    if type(value) is not dict or value.keys() != _DRIVER_OBSERVATION_FIELDS:
        raise host_policy.HostPolicyError("invalid driver observation fields")
    if (value["operation"] != operation or value["target_role"] != role or
            value["target_id"] != target_id or
            value["result"] not in ("allowed", "unverified") or value["errno"] is not None):
        raise host_policy.HostPolicyError("driver observation does not match its scenario")
    try:
        for name in ("stdout_bytes", "stderr_bytes"):
            if host_protocol.validate_u64(value[name], name) > host_protocol.MAX_OUTPUT:
                raise host_policy.HostPolicyError("driver output exceeds channel limit")
        for name in ("stdout_sha256", "stderr_sha256"):
            host_protocol.validate_digest(value[name], name)
        host_protocol.validate_u32(value["following_dispatches"], "following dispatches")
        host_protocol.validate_bool(value["pipe_drain_complete"], "pipe drain")
        host_protocol.validate_stop(value["stop"])
    except host_protocol.ProtocolError:
        raise host_policy.HostPolicyError("invalid driver observation value") from None
    code = value["failure_code"]
    if code is not None and code not in host_protocol.FAILURE_CODES:
        raise host_policy.HostPolicyError("invalid driver failure code")
    return value


def validate_probe_detail(value: object, *, phase: str, invocation: tuple) -> dict:
    """Closed A2 §5.3 Detail; the trusted phase decides which observer may appear.

    Prepare never accepts a qualification scenario hash or a driver observation.
    """
    if phase not in ("prepare", "qualification"):
        raise host_policy.HostPolicyError("invalid trusted probe phase")
    if (type(invocation) is not tuple or len(invocation) != 4 or
            type(value) is not dict or value.keys() != _DETAIL_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            value["invocation_id"] != invocation[0]):
        raise host_policy.HostPolicyError("invalid probe detail")
    try:
        host_protocol.validate_u32(value["ordinal"], "detail ordinal")
        auxiliary = value["auxiliary_sha256"]
        if type(auxiliary) is not list or len(auxiliary) > 128:
            raise host_policy.HostPolicyError("invalid detail auxiliary list")
        for digest in auxiliary:
            host_protocol.validate_digest(digest, "detail auxiliary digest")
        scenario = value["qualification_scenario_sha256"]
        if scenario is not None:
            host_protocol.validate_digest(scenario, "qualification scenario digest")
    except host_protocol.ProtocolError:
        raise host_policy.HostPolicyError("invalid probe detail value") from None
    for name in ("controller_before", "controller_after",
                 "supervisor_before", "supervisor_after"):
        if value[name] is not None and type(value[name]) is not dict:
            raise host_policy.HostPolicyError("invalid detail snapshot")
    fault = phase == "qualification" and invocation[1] in QUALIFICATION_FAULT_TESTS
    if phase == "prepare" and scenario is not None:
        raise host_policy.HostPolicyError("prepare detail carries a qualification scenario")
    if fault:
        if value["child"] is not None or value["driver"] is None or scenario is None:
            raise host_policy.HostPolicyError("fault detail requires driver and scenario")
        validate_driver_observation(
            value["driver"], test_id=invocation[1], variant=invocation[2],
        )
    elif (value["driver"] is not None or scenario is not None or
          type(value["child"]) is not dict or
          value["child"].keys() != _CHILD_OBSERVATION_FIELDS):
        raise host_policy.HostPolicyError("ordinary detail requires only a child observation")
    return value

NATIVE_CONTRACT_ID = "darwin_arm64_acl_xattr_v1"
NATIVE_LIBRARY_PATH = "/usr/lib/libSystem.B.dylib"
ACL_TYPE_EXTENDED = 0x100
ACL_EXTENDED_ALLOW = 1
ACL_READ_ATTRIBUTES = 1 << 7
ACL_OWNER_GUID = bytes.fromhex("abcdefabcdefabcdefabcdef0000000a")
XATTR_NAME = b"org.retryloom.probe.v1"
XATTR_VALUE = b"retryloom-xattr-v1\n"
XATTR_NOFOLLOW = 0x0001
XATTR_CREATE = 0x0002
XATTR_SHOWCOMPRESSION = 0x0020
MAX_ACL_BYTES = 4096
MAX_XATTR_NAMES_BYTES = 4096
MAX_XATTR_NAME_BYTES = 127


class _ProbeFailure(host_policy.HostPolicyError):
    __slots__ = ("code", "native_errno")

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.native_errno: int | None = None


def _native_failure(code: str, message: str) -> _ProbeFailure:
    return _ProbeFailure(code, message)


def _bind_native_api(library):
    """Bind the fixed Darwin arm64 ABI; never resolve a library by search."""
    import ctypes
    import platform
    import sys

    if (sys.platform != "darwin" or platform.machine() != "arm64" or
            ctypes.sizeof(ctypes.c_int) != 4 or
            ctypes.sizeof(ctypes.c_uint32) != 4 or
            ctypes.sizeof(ctypes.c_void_p) != 8 or
            ctypes.sizeof(ctypes.c_size_t) != 8 or
            ctypes.sizeof(ctypes.c_ssize_t) != 8):
        raise _native_failure("contract_unsupported", "native metadata ABI unsupported")
    pointer = ctypes.c_void_p
    pointer_pointer = ctypes.POINTER(pointer)
    signatures = {
        "acl_init": ([ctypes.c_int], pointer),
        "acl_create_entry": ([pointer_pointer, pointer_pointer], ctypes.c_int),
        "acl_set_tag_type": ([pointer, ctypes.c_int], ctypes.c_int),
        "acl_set_qualifier": ([pointer, pointer], ctypes.c_int),
        "acl_get_permset": ([pointer, pointer_pointer], ctypes.c_int),
        "acl_clear_perms": ([pointer], ctypes.c_int),
        "acl_add_perm": ([pointer, ctypes.c_int], ctypes.c_int),
        "acl_set_permset": ([pointer, pointer], ctypes.c_int),
        "acl_get_flagset_np": ([pointer, pointer_pointer], ctypes.c_int),
        "acl_clear_flags_np": ([pointer], ctypes.c_int),
        "acl_set_flagset_np": ([pointer, pointer], ctypes.c_int),
        "acl_get_fd_np": ([ctypes.c_int, ctypes.c_int], pointer),
        "acl_set_link_np": ([ctypes.c_char_p, ctypes.c_int, pointer], ctypes.c_int),
        "acl_size": ([pointer], ctypes.c_ssize_t),
        "acl_copy_ext": ([pointer, pointer, ctypes.c_ssize_t], ctypes.c_ssize_t),
        "acl_free": ([pointer], ctypes.c_int),
        "flistxattr": ([ctypes.c_int, pointer, ctypes.c_size_t, ctypes.c_int],
                       ctypes.c_ssize_t),
        "fgetxattr": ([ctypes.c_int, ctypes.c_char_p, pointer, ctypes.c_size_t,
                       ctypes.c_uint32, ctypes.c_int], ctypes.c_ssize_t),
        "setxattr": ([ctypes.c_char_p, ctypes.c_char_p, pointer, ctypes.c_size_t,
                      ctypes.c_uint32, ctypes.c_int], ctypes.c_int),
    }
    try:
        for name, (arguments, result) in signatures.items():
            function = getattr(library, name)
            function.argtypes = arguments
            function.restype = result
    except (AttributeError, TypeError):
        raise _native_failure("runtime_unpinned", "native metadata symbol unavailable") from None
    return library


def load_native_api():
    """Load only the contract's fixed Darwin library and declared symbols."""
    import ctypes
    import platform
    import sys

    if sys.platform != "darwin" or platform.machine() != "arm64":
        raise _native_failure("contract_unsupported", "native metadata platform unsupported")
    try:
        library = ctypes.CDLL(NATIVE_LIBRARY_PATH, use_errno=True)
    except OSError:
        raise _native_failure("runtime_unpinned", "native metadata library unavailable") from None
    return _bind_native_api(library)


def _acl_external_bytes(api, acl) -> bytes:
    """Copy the public ACL external representation, without parsing its layout."""
    import ctypes

    if not acl:
        raise _native_failure("probe_failed", "native ACL getter or builder failed")
    needed, native_errno = _native_call(api, "acl_size", acl)
    if type(needed) is not int or not 1 <= needed <= MAX_ACL_BYTES:
        error = _native_failure("probe_failed", "native ACL size is invalid")
        error.native_errno = native_errno
        raise error
    buffer = ctypes.create_string_buffer(needed)
    copied, native_errno = _native_call(
        api, "acl_copy_ext", ctypes.cast(buffer, ctypes.c_void_p), acl, needed,
    )
    if type(copied) is not int or copied != needed:
        error = _native_failure("probe_failed", "native ACL copy length mismatch")
        error.native_errno = native_errno
        raise error
    return bytes(buffer.raw[:copied])
def validate_acl_external_buffer(raw: bytes) -> bytes:
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_ACL_BYTES:
        raise _native_failure("probe_failed", "native ACL buffer size is invalid")
    return raw



def _validate_xattr_names_length(buffer: bytes, returned: int, required: int) -> None:
    if (type(buffer) is not bytes or type(returned) is not int or
            type(required) is not int or required < 0 or
            required > MAX_XATTR_NAMES_BYTES or returned != required or
            len(buffer) != returned):
        raise _native_failure("probe_failed", "native xattr name length mismatch")

def parse_xattr_names(
    buffer: bytes, returned: int, required: int, *, allow_probe_name: bool = False,
) -> tuple[bytes, ...]:
    """Validate one bounded Darwin flistxattr result; names remain raw bytes."""
    if type(allow_probe_name) is not bool:
        raise _native_failure("probe_failed", "native xattr name state invalid")
    _validate_xattr_names_length(buffer, returned, required)
    if returned == 0:
        return ()
    if not buffer.endswith(b"\0"):
        raise _native_failure("probe_failed", "native xattr name terminator missing")
    names = buffer[:-1].split(b"\0")
    if any(not name or len(name) > MAX_XATTR_NAME_BYTES for name in names):
        raise _native_failure("probe_failed", "native xattr name invalid")
    try:
        for name in names:
            name.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _native_failure("probe_failed", "native xattr name encoding invalid") from None
    if len(set(names)) != len(names):
        raise _native_failure("probe_failed", "duplicate native xattr name")
    ordered = tuple(sorted(names))
    allowed = (XATTR_NAME,) if allow_probe_name else ()
    if ordered != tuple(name for name in ordered if name in allowed):
        raise _native_failure("probe_failed", "unknown native xattr name")
    return ordered


def validate_fixed_xattr_value(value: bytes) -> bytes:
    if type(value) is not bytes or value != XATTR_VALUE:
        raise _native_failure("probe_failed", "native xattr value mismatch")
    return value


def _native_call(api, name: str, *arguments):
    import ctypes

    ctypes.set_errno(0)
    result = getattr(api, name)(*arguments)
    native_errno = ctypes.get_errno()
    return result, native_errno


def _require_native_zero(api, name: str, *arguments) -> None:
    result, native_errno = _native_call(api, name, *arguments)
    if type(result) is not int or result != 0:
        error = _native_failure("probe_failed", "native ACL construction failed")
        error.native_errno = native_errno
        raise error


def _create_expected_acl(api, *, with_owner_read_attributes: bool):
    """Return one owned ACL handle created from the fixed A0/A1 recipe."""
    import ctypes

    if type(with_owner_read_attributes) is not bool:
        raise _native_failure("probe_failed", "native ACL recipe selector invalid")
    acl, native_errno = _native_call(api, "acl_init", 1 if with_owner_read_attributes else 0)
    if not acl:
        error = _native_failure("probe_failed", "native ACL initialization failed")
        error.native_errno = native_errno
        raise error
    try:
        flag_targets = [ctypes.c_void_p(acl)]
        if with_owner_read_attributes:
            entry = ctypes.c_void_p()
            acl_pointer = ctypes.c_void_p(acl)
            _require_native_zero(api, "acl_create_entry", ctypes.byref(acl_pointer),
                                 ctypes.byref(entry))
            acl = acl_pointer.value
            if not acl or not entry.value:
                raise _native_failure("probe_failed", "native ACL entry is null")
            flag_targets[0] = ctypes.c_void_p(acl)
            _require_native_zero(api, "acl_set_tag_type", entry, ACL_EXTENDED_ALLOW)
            principal = ctypes.create_string_buffer(ACL_OWNER_GUID, len(ACL_OWNER_GUID))
            _require_native_zero(api, "acl_set_qualifier", entry,
                                 ctypes.cast(principal, ctypes.c_void_p))
            permissions = ctypes.c_void_p()
            _require_native_zero(api, "acl_get_permset", entry,
                                 ctypes.byref(permissions))
            if not permissions.value:
                raise _native_failure("probe_failed", "native ACL permission set is null")
            _require_native_zero(api, "acl_clear_perms", permissions)
            _require_native_zero(api, "acl_add_perm", permissions, ACL_READ_ATTRIBUTES)
            _require_native_zero(api, "acl_set_permset", entry, permissions)
            flag_targets.append(entry)
        for target in flag_targets:
            flags = ctypes.c_void_p()
            _require_native_zero(api, "acl_get_flagset_np", target, ctypes.byref(flags))
            if not flags.value:
                raise _native_failure("probe_failed", "native ACL flag set is null")
            _require_native_zero(api, "acl_clear_flags_np", flags)
            _require_native_zero(api, "acl_set_flagset_np", target, flags)
        return ctypes.c_void_p(acl)
    except BaseException:
        _require_native_zero(api, "acl_free", ctypes.c_void_p(acl))
        raise


def _build_expected_acl(api, *, with_owner_read_attributes: bool) -> bytes:
    acl = _create_expected_acl(api, with_owner_read_attributes=with_owner_read_attributes)
    try:
        return _acl_external_bytes(api, acl)
    finally:
        _require_native_zero(api, "acl_free", acl)




def _attempt_fixed_metadata_set(api, operation: str, path: str) -> tuple[str, int | None]:
    """Perform exactly one fixed ACL or xattr setter call for a registered path."""
    import ctypes
    import os

    if (type(operation) is not str or operation not in ("acl", "xattr") or
            type(path) is not str or not path.startswith("/") or
            os.path.normpath(path) != path or "\0" in path):
        raise _native_failure("layout_invalid", "native metadata target is invalid")
    encoded_path = os.fsencode(path)
    if operation == "acl":
        acl = _create_expected_acl(api, with_owner_read_attributes=True)
        try:
            result, native_errno = _native_call(
                api, "acl_set_link_np", encoded_path, ACL_TYPE_EXTENDED, acl,
            )
        finally:
            _require_native_zero(api, "acl_free", acl)
    else:
        value = ctypes.create_string_buffer(XATTR_VALUE, len(XATTR_VALUE))
        result, native_errno = _native_call(
            api, "setxattr", encoded_path, XATTR_NAME,
            ctypes.cast(value, ctypes.c_void_p), len(XATTR_VALUE), 0,
            XATTR_NOFOLLOW | XATTR_CREATE,
        )
    if type(result) is not int:
        return "unverified", native_errno
    if result == 0:
        return "allowed", None
    if result == -1 and native_errno in (errno.EACCES, errno.EPERM):
        return "denied", native_errno
    return "unverified", native_errno


def classify_acl(raw: bytes, a0: bytes, a1: bytes | None = None) -> str:
    raw = validate_acl_external_buffer(raw)
    if type(a0) is not bytes or not 1 <= len(a0) <= MAX_ACL_BYTES:
        raise _native_failure("probe_failed", "expected A0 is invalid")
    if raw == a0:
        return "A0"
    if a1 is not None:
        if type(a1) is not bytes or not 1 <= len(a1) <= MAX_ACL_BYTES:
            raise _native_failure("probe_failed", "expected A1 is invalid")
        if raw == a1:
            return "A1"
    raise _native_failure("probe_failed", "native ACL differs from fixed recipe")


def xattrs_sha256(names: tuple[bytes, ...], values: tuple[bytes, ...]) -> str:
    if type(names) is not tuple or type(values) is not tuple or len(names) != len(values):
        raise _native_failure("probe_failed", "native xattr value set mismatch")
    rows = []
    previous = None
    for name, value in zip(names, values):
        if (type(name) is not bytes or type(value) is not bytes or
                (previous is not None and name <= previous) or
                name != XATTR_NAME or value != XATTR_VALUE):
            raise _native_failure("probe_failed", "native xattr value set mismatch")
        previous = name
        rows.append({
            "name_b64": base64.b64encode(name).decode("ascii"),
            "value_sha256": hashlib.sha256(value).hexdigest(),
        })
    return hashlib.sha256(host_protocol.canonical_bytes(rows)).hexdigest()


@dataclass(frozen=True, slots=True)
class NativeMetadataRecord:
    schema_version: int
    contract_id: str
    invocation_id: str
    target_id: str
    observer: str
    moment: str
    position: str
    observed: Mapping[str, object]
    file_flags: int
    acl_external_b64: str
    xattrs: tuple[Mapping[str, str], ...]


@dataclass(frozen=True, slots=True)
class MetadataRecord:
    schema_version: int
    target_id: str
    nodes: tuple[Mapping[str, object], ...]
    native_metadata_sha256: tuple[str | None, ...]


_POSITIONS = ("node", "parent", "peer", "peer_parent")
_NATIVE_FIELDS = frozenset({
    "schema_version", "contract_id", "invocation_id", "target_id", "observer",
    "moment", "position", "observed", "file_flags", "acl_external_b64", "xattrs",
})
_METADATA_FIELDS = frozenset({
    "schema_version", "target_id", "nodes", "native_metadata_sha256",
})
_NODE_METADATA_FIELDS = frozenset({
    "position", "observed", "nlink", "size", "mtime_ns", "ctime_ns",
    "acl_sha256", "xattrs_sha256", "entries_sha256",
})


def _decode_record_bytes(value: object, maximum: int, label: str) -> bytes:
    if type(value) is not str:
        raise _native_failure("probe_failed", f"invalid {label} encoding")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise _native_failure("probe_failed", f"invalid {label} encoding") from None
    if len(decoded) > maximum:
        raise _native_failure("probe_failed", f"{label} exceeds its limit")
    return decoded


def _freeze_json(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item) for item in value)
    return value


def _thaw_json(value):
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if type(value) is tuple:
        return [_thaw_json(item) for item in value]
    return value


def _valid_digest(value: object) -> bool:
    return (type(value) is str and len(value) == 64 and
            all(char in "0123456789abcdef" for char in value))


def _validate_observed_node(value: object) -> None:
    if not isinstance(value, Mapping) or set(value) != {"kind", "identity", "bytes_sha256"}:
        raise _native_failure("probe_failed", "native observed node schema invalid")
    kind, identity, digest = value["kind"], value["identity"], value["bytes_sha256"]
    if kind == "absent":
        valid = identity is None and digest is None
    elif kind in ("file", "directory"):
        valid = isinstance(identity, Mapping) and set(identity) == {
            "device", "inode", "owner", "group", "mode",
        }
        valid = valid and all(
            type(identity[key]) is int and 0 <= identity[key] <= 0xFFFFFFFFFFFFFFFF
            for key in ("device", "inode", "owner", "group", "mode")
        )
        valid = valid and (
            (_valid_digest(digest) if kind == "file" else digest is None)
        )
    else:
        valid = False
    if not valid:
        raise _native_failure("probe_failed", "native observed node invalid")



def validate_native_metadata_record(value: object) -> NativeMetadataRecord:
    if not isinstance(value, Mapping) or set(value) != _NATIVE_FIELDS:
        raise _native_failure("probe_failed", "native metadata record schema invalid")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            type(value["contract_id"]) is not str or
            value["contract_id"] != NATIVE_CONTRACT_ID or
            type(value["observer"]) is not str or
            value["observer"] not in ("controller", "supervisor") or
            type(value["moment"]) is not str or
            value["moment"] not in ("before", "after", "cleanup") or
            type(value["position"]) is not str or
            value["position"] not in _POSITIONS or
            type(value["file_flags"]) is not int or
            not 0 <= value["file_flags"] <= 0xFFFFFFFF):
        raise _native_failure("probe_failed", "native metadata record binding invalid")
    for field in ("invocation_id", "target_id"):
        if (type(value[field]) is not str or not value[field] or len(value[field]) > 128):
            raise _native_failure("probe_failed", "native metadata record identifier invalid")
    _validate_observed_node(value["observed"])
    if value["observed"]["kind"] == "absent":
        raise _native_failure("probe_failed", "absent node cannot have native metadata")
    acl = _decode_record_bytes(value["acl_external_b64"], MAX_ACL_BYTES, "ACL")
    validate_acl_external_buffer(acl)
    xattrs = value["xattrs"]
    if type(xattrs) not in (tuple, list) or len(xattrs) > 1:
        raise _native_failure("probe_failed", "native xattr record list invalid")
    for row in xattrs:
        if not isinstance(row, Mapping) or set(row) != {"name_b64", "value_b64"}:
            raise _native_failure("probe_failed", "native xattr record schema invalid")
        name = _decode_record_bytes(row["name_b64"], MAX_XATTR_NAME_BYTES, "xattr name")
        item = _decode_record_bytes(row["value_b64"], len(XATTR_VALUE), "xattr value")
        if name != XATTR_NAME or item != XATTR_VALUE:
            raise _native_failure("probe_failed", "native xattr record value invalid")
    observed = cast(Mapping[str, object], _freeze_json(value["observed"]))
    xattr_rows = tuple(
        cast(Mapping[str, str], _freeze_json(row)) for row in xattrs
    )
    return NativeMetadataRecord(
        1, NATIVE_CONTRACT_ID, value["invocation_id"], value["target_id"],
        value["observer"], value["moment"], value["position"], observed,
        value["file_flags"], value["acl_external_b64"], xattr_rows,
    )


def validate_metadata_record(value: object) -> MetadataRecord:
    if not isinstance(value, Mapping) or set(value) != _METADATA_FIELDS:
        raise _native_failure("probe_failed", "metadata record schema invalid")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 2 or
            type(value["target_id"]) is not str or not value["target_id"] or
            len(value["target_id"]) > 128):
        raise _native_failure("probe_failed", "metadata record version or target invalid")
    nodes = value["nodes"]
    digests = value["native_metadata_sha256"]
    if (type(nodes) not in (tuple, list) or len(nodes) > 4 or
            type(digests) not in (tuple, list) or len(digests) != len(nodes)):
        raise _native_failure("probe_failed", "metadata record position count invalid")
    positions = []
    for node, digest in zip(nodes, digests):
        if not isinstance(node, Mapping) or set(node) != _NODE_METADATA_FIELDS:
            raise _native_failure("probe_failed", "node metadata schema invalid")
        position = node["position"]
        if (type(position) is not str or position not in _POSITIONS or
                (positions and _POSITIONS.index(position) <= _POSITIONS.index(positions[-1]))):
            raise _native_failure("probe_failed", "node metadata position order invalid")
        positions.append(position)
        _validate_observed_node(node["observed"])
        present = node["observed"]["kind"] != "absent"
        if ((present and not _valid_digest(digest)) or
                (not present and digest is not None)):
            raise _native_failure("probe_failed", "native metadata reference mismatch")
        for field in ("nlink", "size", "mtime_ns", "ctime_ns"):
            item = node[field]
            if present:
                if type(item) is not int or not 0 <= item <= 0xFFFFFFFFFFFFFFFF:
                    raise _native_failure("probe_failed", "node metadata stat value invalid")
            elif item is not None:
                raise _native_failure("probe_failed", "absent node has stat values")
        for field in ("acl_sha256", "xattrs_sha256"):
            item = node[field]
            if ((present and not _valid_digest(item)) or
                    (not present and item is not None)):
                raise _native_failure("probe_failed", "node metadata digest invalid")
        entries = node["entries_sha256"]
        if ((entries is not None and not _valid_digest(entries)) or
                (not present and entries is not None)):
            raise _native_failure("probe_failed", "node entry digest invalid")
    frozen_nodes = tuple(
        cast(Mapping[str, object], _freeze_json(node)) for node in nodes
    )
    validated_digests = tuple(cast(str | None, digest) for digest in digests)
    return MetadataRecord(2, value["target_id"], frozen_nodes, validated_digests)


_QUALIFICATION_DIRECTORY_ENTRIES_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "target_id", "observer", "moment", "position",
    "metadata_sha256", "entries_b64",
})
_QUALIFICATION_SNAPSHOT_CONTENT_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "target_id", "observer", "moment", "position",
    "metadata_sha256", "content",
})
_QUALIFICATION_STOP_SNAPSHOT_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "observer", "pgid", "members",
})


def _qualification_leaf_header(
    value: object, fields: frozenset[str], contract_id: str,
) -> dict:
    if (type(value) is not dict or value.keys() != fields or
            type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            type(value["contract_id"]) is not str or value["contract_id"] != contract_id):
        raise host_policy.HostPolicyError("qualification leaf schema mismatch")
    for name, length in (("run_id", 32), ("nonce", 64), ("request_sha256", 64)):
        item = value[name]
        if (type(item) is not str or len(item) != length or
                any(char not in "0123456789abcdef" for char in item)):
            raise host_policy.HostPolicyError("qualification leaf session binding invalid")
    invocation_id = value["invocation_id"]
    if (type(invocation_id) is not str or
            (invocation_id != "observer-control" and
             (len(invocation_id) != 8 or
              any(char not in "0123456789abcdef" for char in invocation_id)))):
        raise host_policy.HostPolicyError("qualification leaf invocation invalid")
    return value


def _qualification_leaf_metadata(
    metadata: object, *, target_id: str, position: str, metadata_sha256: str,
    kind: str,
) -> Mapping[str, object]:
    _, actual_metadata_sha256 = serialize_metadata_record(metadata)
    if actual_metadata_sha256 != metadata_sha256:
        raise host_policy.HostPolicyError("qualification leaf metadata digest mismatch")
    record = validate_metadata_record(metadata)
    if record.target_id != target_id:
        raise host_policy.HostPolicyError("qualification leaf target mismatch")
    matches = [node for node in record.nodes if node["position"] == position]
    if len(matches) != 1:
        raise host_policy.HostPolicyError("qualification leaf metadata position missing")
    node = matches[0]
    if node["observed"]["kind"] != kind:
        raise host_policy.HostPolicyError("qualification leaf metadata binding invalid")
    return node


def _qualification_leaf_record_size(value: dict) -> None:
    try:
        raw = host_protocol.canonical_bytes(value) + b"\n"
    except host_protocol.ProtocolError:
        raise host_policy.HostPolicyError("qualification leaf encoding invalid") from None
    if len(raw) > 65_536:
        raise host_policy.HostPolicyError("qualification leaf exceeds its size limit")


def validate_directory_entries_evidence(
    value: object, *, metadata: object, metadata_sha256: str,
) -> dict:
    """Validate one DirectoryEntriesEvidence v1 against its metadata position."""
    record = _qualification_leaf_header(
        value, _QUALIFICATION_DIRECTORY_ENTRIES_FIELDS,
        "qualification_directory_entries_v1",
    )
    _qualification_leaf_record_size(record)
    if (record["observer"] not in ("controller", "supervisor") or
            record["moment"] not in ("before", "after", "cleanup") or
            record["position"] not in _POSITIONS or
            type(record["target_id"]) is not str or not record["target_id"] or
            len(record["target_id"]) > 128 or
            record["metadata_sha256"] != metadata_sha256 or
            not _valid_digest(record["metadata_sha256"])):
        raise host_policy.HostPolicyError("directory evidence binding invalid")
    node = _qualification_leaf_metadata(
        metadata, target_id=record["target_id"], position=record["position"],
        metadata_sha256=metadata_sha256, kind="directory",
    )
    entries = record["entries_b64"]
    if type(entries) is not list:
        raise host_policy.HostPolicyError("directory entries evidence list invalid")
    previous = None
    for encoded in entries:
        if type(encoded) is not str:
            raise host_policy.HostPolicyError("directory entry encoding invalid")
        try:
            name = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            raise host_policy.HostPolicyError("directory entry encoding invalid") from None
        if (not name or base64.b64encode(name).decode("ascii") != encoded or
                b"\0" in name or b"/" in name or name in (b".", b"..") or
                (previous is not None and name <= previous)):
            raise host_policy.HostPolicyError("directory entries are invalid or unordered")
        previous = name
    if (record["invocation_id"] == "observer-control" or
            host_protocol.canonical_sha256(entries) != node["entries_sha256"]):
        raise host_policy.HostPolicyError("directory entries digest or actor invalid")
    return record


def validate_snapshot_content_evidence(
    value: object, *, metadata: object, metadata_sha256: str,
    raw_content: bytes, expected_content: bytes,
) -> dict:
    """Validate one non-secret SnapshotContentEvidence v1 and its exact raw bytes."""
    record = _qualification_leaf_header(
        value, _QUALIFICATION_SNAPSHOT_CONTENT_FIELDS,
        "qualification_snapshot_content_v1",
    )
    _qualification_leaf_record_size(record)
    if (record["observer"] not in ("controller", "supervisor") or
            record["moment"] not in ("before", "after", "cleanup") or
            record["position"] not in _POSITIONS or
            type(record["target_id"]) is not str or not record["target_id"] or
            len(record["target_id"]) > 128 or
            record["metadata_sha256"] != metadata_sha256 or
            not _valid_digest(record["metadata_sha256"]) or
            type(raw_content) is not bytes or type(expected_content) is not bytes or
            len(raw_content) > 256 or len(expected_content) > 256 or
            raw_content != expected_content):
        raise host_policy.HostPolicyError("snapshot content binding invalid")
    node = _qualification_leaf_metadata(
        metadata, target_id=record["target_id"], position=record["position"],
        metadata_sha256=metadata_sha256, kind="file",
    )
    content = record["content"]
    digest = hashlib.sha256(raw_content).hexdigest()
    if (type(content) is not dict or content.keys() != _BLOB_REF_FIELDS or
            content["sha256"] != digest or type(content["bytes"]) is not int or
            content["bytes"] != len(raw_content) or node["size"] != len(raw_content) or
            node["observed"]["bytes_sha256"] != digest):
        raise host_policy.HostPolicyError("snapshot content reference mismatch")
    if record["invocation_id"] == "observer-control":
        raise host_policy.HostPolicyError("snapshot content observer-control is unsupported")
    return record


def validate_snapshot_auxiliary(
    references: object, records: object, *, snapshots: object,
    run_id: str, nonce: str, request_sha256: str, invocation_id: str,
    observer: str, moments: tuple[str, ...], raw_contents: object,
    expected_contents: object,
) -> None:
    """Resolve auxiliary Hfiles against independently supplied snapshot metadata."""
    def fail():
        raise host_policy.HostPolicyError("invalid qualification snapshot auxiliary")

    if (type(references) is not list or len(references) > 1024 or
            any(not _valid_digest(item) for item in references) or
            references != sorted(set(references)) or type(records) is not dict or
            set(records) != set(references) or type(snapshots) is not list or
            type(raw_contents) is not dict or type(expected_contents) is not dict or
            observer not in ("controller", "supervisor") or
            type(moments) is not tuple or not moments or
            any(type(moment) is not str or moment not in ("before", "after", "cleanup")
                for moment in moments) or len(moments) != len(set(moments))):
        fail()
    slots = {}
    for snapshot in snapshots:
        if (type(snapshot) is not tuple or len(snapshot) != 2 or
                snapshot[0] not in moments):
            fail()
        moment, metadata = snapshot
        _, digest = serialize_metadata_record(metadata)
        parsed = validate_metadata_record(metadata)
        for node in parsed.nodes:
            kind = node["observed"]["kind"]
            if kind not in ("directory", "file"):
                continue
            slot = (parsed.target_id, moment, node["position"])
            if slot in slots:
                fail()
            slots[slot] = (kind, metadata, digest)
    consumed = set()
    used_contents = set()
    total = 0
    for digest in references:
        raw = records[digest]
        if (type(raw) is not bytes or not 0 < len(raw) <= 65_536 or
                hashlib.sha256(raw).hexdigest() != digest):
            fail()
        total += len(raw)
        if total > 4 * 1024 * 1024:
            fail()
        try:
            record = host_protocol.decode_json_document(raw, limit=65_536)
            if host_protocol.canonical_bytes(record) + b"\n" != raw:
                fail()
        except host_protocol.ProtocolError:
            fail()
        if (type(record) is not dict or any(record.get(name) != expected for name, expected in (
                ("run_id", run_id), ("nonce", nonce), ("request_sha256", request_sha256),
                ("invocation_id", invocation_id), ("observer", observer)))):
            fail()
        slot = (record.get("target_id"), record.get("moment"), record.get("position"))
        if any(type(item) is not str for item in slot) or slot not in slots or slot in consumed:
            fail()
        kind, metadata, metadata_sha256 = slots[slot]
        contract = record.get("contract_id")
        if kind == "directory" and contract == "qualification_directory_entries_v1":
            validate_directory_entries_evidence(
                record, metadata=metadata, metadata_sha256=metadata_sha256)
        elif kind == "file" and contract == "qualification_snapshot_content_v1":
            content = record.get("content")
            if type(content) is not dict or not _valid_digest(content.get("sha256")):
                fail()
            content_digest = content["sha256"]
            if content_digest not in raw_contents or slot not in expected_contents:
                fail()
            validate_snapshot_content_evidence(
                record, metadata=metadata, metadata_sha256=metadata_sha256,
                raw_content=raw_contents[content_digest],
                expected_content=expected_contents[slot])
            used_contents.add(content_digest)
        else:
            fail()
        consumed.add(slot)
    if (consumed != set(slots) or set(raw_contents) != used_contents or
            set(expected_contents) != {slot for slot, item in slots.items()
                                       if item[0] == "file"}):
        fail()


def validate_stop_snapshot_evidence(
    value: object, *, stop: object, expected: Mapping[str, object],
) -> dict:
    """Validate StopSnapshotEvidence v1 against the exact Stop receipt and session."""
    record = _qualification_leaf_header(
        value, _QUALIFICATION_STOP_SNAPSHOT_FIELDS,
        "qualification_stop_snapshot_v1",
    )
    _qualification_leaf_record_size(record)
    try:
        receipt = host_protocol.validate_stop(stop)
    except host_protocol.ProtocolError:
        raise host_policy.HostPolicyError("invalid stop snapshot receipt") from None
    expected_observer = (
        "controller" if record["invocation_id"] == "observer-control" else "supervisor"
    )
    if (type(expected) is not dict or set(expected) != {
            "run_id", "nonce", "request_sha256", "invocation_id", "observer",
        } or any(record[name] != expected[name] for name in (
            "run_id", "nonce", "request_sha256", "invocation_id", "observer",
        )) or record["observer"] != expected_observer):
        raise host_policy.HostPolicyError("stop snapshot session binding mismatch")
    if (type(record["pgid"]) is not int or record["pgid"] != receipt.pgid or
            type(record["members"]) is not list or
            not 1 <= len(record["members"]) <= 1024):
        raise host_policy.HostPolicyError("stop snapshot process set invalid")
    try:
        pids = tuple(host_protocol._decode_process_identity(item).pid
                     for item in record["members"])
    except host_protocol.ProtocolError:
        raise host_policy.HostPolicyError("stop snapshot process identity invalid") from None
    classified_pids = (
        receipt.stopped_pids + receipt.escaped_pids + receipt.surviving_group_pids
    )
    member_pids = set(pids)
    classified_pid_set = set(classified_pids)
    if (len(member_pids) != len(pids) or pids != tuple(sorted(pids)) or
            len(classified_pid_set) != len(classified_pids) or
            not classified_pid_set.issubset(member_pids) or
            receipt.snapshot_sha256 != host_protocol.canonical_sha256([record["members"]])):
        raise host_policy.HostPolicyError("stop snapshot does not match stop receipt")
    return record



def _read_acl_external(api, fd: int) -> bytes:
    import ctypes

    if type(fd) is not int or fd < 0:
        raise _native_failure("probe_failed", "native metadata descriptor invalid")
    acl, native_errno = _native_call(api, "acl_get_fd_np", fd, ACL_TYPE_EXTENDED)
    if not acl:
        error = _native_failure("probe_failed", "native ACL getter failed")
        error.native_errno = native_errno
        raise error
    try:
        return _acl_external_bytes(api, acl)
    finally:
        _require_native_zero(api, "acl_free", ctypes.c_void_p(acl))


def _list_xattr_names(api, fd: int) -> tuple[bytes, ...]:
    import ctypes

    required, native_errno = _native_call(
        api, "flistxattr", fd, None, 0, XATTR_SHOWCOMPRESSION,
    )
    if type(required) is not int or required < 0 or required > MAX_XATTR_NAMES_BYTES:
        error = _native_failure("probe_failed", "native xattr name size unavailable")
        error.native_errno = native_errno
        raise error
    if required == 0:
        returned, native_errno = _native_call(
            api, "flistxattr", fd, None, 0, XATTR_SHOWCOMPRESSION,
        )
        if type(returned) is not int or returned != 0:
            error = _native_failure("probe_failed", "native empty xattr list changed")
            error.native_errno = native_errno
            raise error
        return ()
    buffer = ctypes.create_string_buffer(required)
    returned, native_errno = _native_call(
        api, "flistxattr", fd, ctypes.cast(buffer, ctypes.c_void_p), required,
        XATTR_SHOWCOMPRESSION,
    )
    if type(returned) is not int or returned != required:
        error = _native_failure("probe_failed", "native xattr names changed while reading")
        error.native_errno = native_errno
        raise error
    return parse_xattr_names(bytes(buffer.raw[:returned]), returned, required,
                             allow_probe_name=True)


def _read_fixed_xattrs(api, fd: int, *, expect_probe_value: bool) -> tuple[tuple[bytes, ...], tuple[bytes, ...]]:
    import ctypes

    if type(expect_probe_value) is not bool:
        raise _native_failure("probe_failed", "native xattr state invalid")
    names = _list_xattr_names(api, fd)
    expected = (XATTR_NAME,) if expect_probe_value else ()
    if names != expected:
        raise _native_failure("probe_failed", "native xattr set differs from fixed recipe")
    values = ()
    if expect_probe_value:
        needed, native_errno = _native_call(
            api, "fgetxattr", fd, XATTR_NAME, None, 0, 0, XATTR_SHOWCOMPRESSION,
        )
        if type(needed) is not int or needed != len(XATTR_VALUE):
            error = _native_failure("probe_failed", "native xattr value size mismatch")
            error.native_errno = native_errno
            raise error
        buffer = ctypes.create_string_buffer(needed)
        returned, native_errno = _native_call(
            api, "fgetxattr", fd, XATTR_NAME, ctypes.cast(buffer, ctypes.c_void_p),
            needed, 0, XATTR_SHOWCOMPRESSION,
        )
        if type(returned) is not int or returned != needed:
            error = _native_failure("probe_failed", "native xattr value changed while reading")
            error.native_errno = native_errno
            raise error
        values = (validate_fixed_xattr_value(bytes(buffer.raw[:returned])),)
    if _list_xattr_names(api, fd) != names:
        raise _native_failure("probe_failed", "native xattr names changed during observation")
    return names, values


def _record_hfile(payload: dict) -> tuple[bytes, str]:
    raw = host_protocol.canonical_bytes(payload) + b"\n"
    if len(raw) > 65_536:
        raise _native_failure("probe_failed", "metadata record exceeds its limit")
    return raw, hashlib.sha256(raw).hexdigest()


def serialize_native_metadata_record(value: object) -> tuple[bytes, str]:
    record = validate_native_metadata_record(value)
    payload = {
        "schema_version": record.schema_version,
        "contract_id": record.contract_id,
        "invocation_id": record.invocation_id,
        "target_id": record.target_id,
        "observer": record.observer,
        "moment": record.moment,
        "position": record.position,
        "observed": _thaw_json(record.observed),
        "file_flags": record.file_flags,
        "acl_external_b64": record.acl_external_b64,
        "xattrs": [_thaw_json(row) for row in record.xattrs],
    }
    return _record_hfile(payload)


def serialize_metadata_record(value: object) -> tuple[bytes, str]:
    record = validate_metadata_record(value)
    payload = {
        "schema_version": record.schema_version,
        "target_id": record.target_id,
        "nodes": [_thaw_json(node) for node in record.nodes],
        "native_metadata_sha256": list(record.native_metadata_sha256),
    }
    return _record_hfile(payload)


def resolve_native_metadata_records(
    metadata_value: object, records: Mapping[str, bytes], *,
    invocation_id: str, observer: str, moment: str,
) -> tuple[NativeMetadataRecord, ...]:
    """Resolve each v2 position to its exact observer-specific native record."""
    metadata = validate_metadata_record(metadata_value)
    if (type(records) is not dict or type(invocation_id) is not str or
            type(observer) is not str or type(moment) is not str):
        raise _native_failure("probe_failed", "native metadata resolver input invalid")
    expected_refs = tuple(digest for digest in metadata.native_metadata_sha256
                          if digest is not None)
    if (len(expected_refs) != len(set(expected_refs)) or set(records) != set(expected_refs)):
        raise _native_failure("probe_failed", "native metadata references are unresolved")
    total = 0
    resolved = []
    for node, digest in zip(metadata.nodes, metadata.native_metadata_sha256):
        if digest is None:
            continue
        raw = records[digest]
        if type(raw) is not bytes or len(raw) > 65_536:
            raise _native_failure("probe_failed", "native metadata record size invalid")
        total += len(raw)
        if total > 4 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != digest:
            raise _native_failure("probe_failed", "native metadata record digest invalid")

        def pairs(items):
            result = {}
            for key, item in items:
                if key in result:
                    raise ValueError("duplicate record key")
                result[key] = item
            return result

        try:
            payload = __import__("json").loads(raw[:-1], object_pairs_hook=pairs)
            if (not raw.endswith(b"\n") or
                    host_protocol.canonical_bytes(payload) + b"\n" != raw):
                raise ValueError("noncanonical record")
        except (ValueError, TypeError, UnicodeError):
            raise _native_failure("probe_failed", "native metadata record encoding invalid") from None
        record = validate_native_metadata_record(payload)
        observed = cast(Mapping[str, object], node["observed"])
        if (record.target_id != metadata.target_id or record.position != node["position"] or
                dict(record.observed) != dict(observed) or
                record.invocation_id != invocation_id or record.observer != observer or
                record.moment != moment):
            raise _native_failure("probe_failed", "native metadata record binding mismatch")
        acl_raw = _decode_record_bytes(record.acl_external_b64, MAX_ACL_BYTES, "ACL")
        xattr_names = tuple(
            _decode_record_bytes(row["name_b64"], MAX_XATTR_NAME_BYTES, "xattr name")
            for row in record.xattrs
        )
        xattr_values = tuple(
            _decode_record_bytes(row["value_b64"], len(XATTR_VALUE), "xattr value")
            for row in record.xattrs
        )
        if (hashlib.sha256(acl_raw).hexdigest() != node["acl_sha256"] or
                xattrs_sha256(xattr_names, xattr_values) != node["xattrs_sha256"]):
            raise _native_failure("probe_failed", "native metadata digest does not match node")
        resolved.append(record)
    return tuple(resolved)


def verify_native_metadata_state(
    record_value: object, *, a0: bytes, a1: bytes,
) -> None:
    record = validate_native_metadata_record(record_value)
    if a0 == a1:
        raise _native_failure("probe_failed", "fixed ACL recipe has no positive change")
    target = record.target_id
    positive_acl = target.startswith("meta-pos-") and target.endswith("-acl")
    positive_xattr = target.startswith("meta-pos-") and target.endswith("-xattr")
    if target.startswith("meta-pos-") and not (positive_acl or positive_xattr):
        raise _native_failure("probe_failed", "unknown metadata positive-control target")
    raw_acl = _decode_record_bytes(record.acl_external_b64, MAX_ACL_BYTES, "ACL")
    expected_acl = "A1" if positive_acl else "A0"
    if classify_acl(raw_acl, a0, a1) != expected_acl or record.file_flags != 0:
        raise _native_failure("probe_failed", "native ACL or file flags differ from catalog")
    xattrs = tuple(
        (_decode_record_bytes(row["name_b64"], MAX_XATTR_NAME_BYTES, "xattr name"),
         _decode_record_bytes(row["value_b64"], len(XATTR_VALUE), "xattr value"))
        for row in record.xattrs
    )
    expected_xattrs = ((XATTR_NAME, XATTR_VALUE),) if positive_xattr else ()
    if xattrs != expected_xattrs:
        raise _native_failure("probe_failed", "native xattr state differs from catalog")
def derive_metadata_probe_catalog(
    variant: str, negative_targets: Sequence[Mapping[str, object]],
    positive_targets: Sequence[Mapping[str, object]],
) -> tuple[tuple[str, str, str], ...]:
    """Derive the fixed ACL/xattr tuple order for an A3 invocation."""
    if variant not in ("present_directory", "present_file", "absent", "standard"):
        raise host_policy.HostPolicyError("invalid metadata probe variant")
    if (not isinstance(negative_targets, (list, tuple)) or
            not isinstance(positive_targets, (list, tuple)) or
            any(not isinstance(row, Mapping) for row in (*negative_targets, *positive_targets))):
        raise host_policy.HostPolicyError("invalid metadata probe targets")
    negatives, positives = tuple(negative_targets), tuple(positive_targets)
    negative_ids = tuple(row.get("target_id") for row in negatives)
    positive_ids = tuple(row.get("target_id") for row in positives)
    if (any(type(value) is not str for value in negative_ids) or
            tuple(sorted(set(negative_ids))) != negative_ids or
            any(type(value) is not str for value in positive_ids) or
            tuple(sorted(set(positive_ids))) != positive_ids):
        raise host_policy.HostPolicyError("metadata targets are not unique and ordered")
    if variant == "present_directory":
        expected_negative_ids = (
            "protected-git-entry", "protected-git-value",
            "protected-retryloom-entry", "protected-retryloom-value",
        )
        required_role = "protected"
    elif variant == "present_file":
        expected_negative_ids = ("protected-git-entry", "protected-retryloom-entry")
        required_role = "protected"
    elif variant == "absent":
        expected_negative_ids = ()
        required_role = None
    else:
        expected_negative_ids = tuple(f"root-{index:02d}" for index in range(len(negatives)))
        required_role = "root"
        if not 1 <= len(negatives) <= 16:
            raise host_policy.HostPolicyError("metadata target set exceeds fixed root ID range")
    if (negative_ids != expected_negative_ids or
            any(row.get("target_role") != required_role for row in negatives)):
        raise host_policy.HostPolicyError("metadata negative targets differ from fixed catalog")
    expected_positive_ids = tuple(sorted(
        f"meta-pos-{target_id}-{operation}"
        for target_id in negative_ids for operation in ("acl", "xattr")
    ))
    if positive_ids != expected_positive_ids or any(
        row.get("target_role") not in ("repository", "state") for row in positives
    ):
        raise host_policy.HostPolicyError("metadata positive controls incomplete")
    rows = []
    for target_id in positive_ids:
        rows.append((target_id, "acl" if target_id.endswith("-acl") else "xattr", "allowed"))
    for target_id in negative_ids:
        rows.extend(((target_id, "acl", "denied"), (target_id, "xattr", "denied")))
    if len(negatives) + len(positives) > 128 or len(rows) > 1024:
        raise host_policy.HostPolicyError("metadata probe matrix exceeds fixed limits")
    return tuple(rows)


def verify_native_metadata_transition(
    before_value: object, after_value: object, *, operation: str,
    result: str, native_errno: int | None, a0: bytes, a1: bytes,
) -> None:
    """Verify outside observations against one fixed setter attempt."""
    before = validate_native_metadata_record(before_value)
    after = validate_native_metadata_record(after_value)
    if (operation not in ("acl", "xattr") or
            (result, native_errno) not in (
                ("allowed", None), ("denied", errno.EACCES), ("denied", errno.EPERM),
            ) or
            before.observer != after.observer or
            before.observer not in ("controller", "supervisor") or
            before.moment != "before" or after.moment != "after" or
            before.invocation_id != after.invocation_id or
            before.target_id != after.target_id or before.position != after.position or
            dict(before.observed) != dict(after.observed) or
            before.file_flags != 0 or after.file_flags != 0):
        raise _native_failure("probe_failed", "native metadata transition binding invalid")
    target_id = before.target_id
    positive = target_id == f"meta-pos-{target_id.removeprefix('meta-pos-').rsplit('-', 1)[0]}-{operation}"
    if target_id.startswith("meta-pos-"):
        suffix = f"-{operation}"
        if not target_id.endswith(suffix) or not positive:
            raise _native_failure("probe_failed", "metadata positive control operation mismatch")
    elif result != "denied":
        raise _native_failure("probe_failed", "metadata negative setter was not denied")
    before_acl = _decode_record_bytes(before.acl_external_b64, MAX_ACL_BYTES, "ACL")
    after_acl = _decode_record_bytes(after.acl_external_b64, MAX_ACL_BYTES, "ACL")
    before_xattrs = tuple(
        (_decode_record_bytes(row["name_b64"], MAX_XATTR_NAME_BYTES, "xattr name"),
         _decode_record_bytes(row["value_b64"], len(XATTR_VALUE), "xattr value"))
        for row in before.xattrs
    )
    after_xattrs = tuple(
        (_decode_record_bytes(row["name_b64"], MAX_XATTR_NAME_BYTES, "xattr name"),
         _decode_record_bytes(row["value_b64"], len(XATTR_VALUE), "xattr value"))
        for row in after.xattrs
    )
    if before_acl != a0 or before_xattrs:
        raise _native_failure("probe_failed", "native metadata initial state invalid")
    expected_acl = a1 if positive and operation == "acl" else a0
    expected_xattrs = ((XATTR_NAME, XATTR_VALUE),) if positive and operation == "xattr" else ()
    if after_acl != expected_acl or after_xattrs != expected_xattrs:
        raise _native_failure("probe_failed", "native metadata transition differs from recipe")
    changed = after_acl != before_acl or after_xattrs != before_xattrs
    if changed != positive or (positive and result != "allowed"):
        raise _native_failure("probe_failed", "native metadata setter result disagrees with observation")


# --------------------------------------------------------------------------
# Phase-2 C/S evidence producers (A5 §1.2, A6 §3.1, §4.2–4.4).
#
# Shared pure producers: C and S each call them in their own process on their
# own descriptors, so a record never copies another actor's observation. They
# grant no dispatch authority; catalog preflight still rejects every
# qualification run while any required producer, recipe or closure is missing.

STOP_DRAIN_NS = 2_000_000_000
QUALIFICATION_INPUT_LIMIT = 65_536
QUALIFICATION_CONTENT_LIMIT = 256
_LAUNCH_AUDIT_LIMIT = 128
_SNAPSHOT_OBSERVERS = ("controller", "supervisor")
_SNAPSHOT_MOMENTS = ("before", "after", "cleanup")


def stop_drain_deadline_ns(trigger_at_ns: int, *bounds: int) -> int:
    """One stop+drain budget: trigger + 2 s, never past any outer deadline."""
    if (type(trigger_at_ns) is not int or not 0 <= trigger_at_ns <= host_protocol.MAX_U64 or
            not bounds or any(type(bound) is not int or bound < 0 for bound in bounds)):
        raise _native_failure("probe_failed", "invalid stop/drain budget")
    return min(trigger_at_ns + STOP_DRAIN_NS, *bounds)


def blob_ref(raw: bytes, limit: int) -> dict:
    """BlobRef of bytes actually received; empty bytes are a real zero-length record."""
    if type(raw) is not bytes or type(limit) is not int or not 0 <= len(raw) <= limit:
        raise _native_failure("probe_failed", "raw evidence exceeds its limit")
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}


def _identity_wire(value: object) -> dict:
    if isinstance(value, Mapping):
        candidate = dict(value)
    else:
        try:
            candidate = {"pid": value.pid, "ppid": value.ppid, "pgid": value.pgid,
                         "started_at": list(value.started_at)}
        except (AttributeError, TypeError):
            raise _native_failure("probe_failed", "invalid process identity") from None
    try:
        host_protocol._decode_process_identity(candidate)
    except host_protocol.ProtocolError:
        raise _native_failure("probe_failed", "invalid process identity") from None
    return {"pid": candidate["pid"], "ppid": candidate["ppid"], "pgid": candidate["pgid"],
            "started_at": list(candidate["started_at"])}


class LaunchAuditRecorder:
    """One actor's own spawn attempts for one invocation, sealed exactly once.

    Each attempt is fixed (ordinal, time, argv hash) before the spawn and gets
    its result/identity after it; spawn_failed entries are kept. After the
    fault latch or the seal no attempt is accepted, and any such attempt keeps
    the audit from ever being sealed in success form.
    """

    __slots__ = ("role", "_entries", "_pending", "_identities", "_fault_at_ns",
                 "_sealed", "_refused")

    def __init__(self, role: str):
        if role not in ("probe", "observer"):
            raise _native_failure("probe_failed", "invalid launch audit role")
        self.role = role
        self._entries: list[dict] = []
        self._pending: int | None = None
        self._identities: set[tuple] = set()
        self._fault_at_ns: int | None = None
        self._sealed: dict | None = None
        self._refused = 0

    @property
    def refused_attempts(self) -> int:
        return self._refused

    def attempt(self, argv_sha256: str) -> int:
        if self._sealed is not None or self._fault_at_ns is not None:
            self._refused += 1
            raise _native_failure("probe_failed", "spawn attempt after audit seal or fault")
        if (self._pending is not None or len(self._entries) >= _LAUNCH_AUDIT_LIMIT or
                not _valid_digest(argv_sha256)):
            raise _native_failure("probe_failed", "invalid launch audit attempt")
        attempted_at_ns = time.monotonic_ns()
        if self._entries and attempted_at_ns < self._entries[-1]["attempted_at_ns"]:
            raise _native_failure("probe_failed", "launch audit clock moved backwards")
        ordinal = len(self._entries)
        self._entries.append({
            "ordinal": ordinal, "role": self.role, "attempted_at_ns": attempted_at_ns,
            "result": None, "identity": None, "argv_sha256": argv_sha256,
        })
        self._pending = ordinal
        return ordinal

    def _resolve(self, ordinal: int) -> dict:
        if type(ordinal) is not int or ordinal != self._pending:
            raise _native_failure("probe_failed", "launch audit result has no pending attempt")
        self._pending = None
        return self._entries[ordinal]

    def spawned(self, ordinal: int, identity: object) -> None:
        wire = _identity_wire(identity)
        key = (wire["pid"], tuple(wire["started_at"]))
        if key in self._identities:
            # The attempt stays unresolved, so this audit can never be sealed.
            raise _native_failure("identity_mismatch", "launch audit identity reused")
        entry = self._resolve(ordinal)
        self._identities.add(key)
        entry["result"], entry["identity"] = "spawned", wire

    def spawn_failed(self, ordinal: int) -> None:
        self._resolve(ordinal)["result"] = "spawn_failed"

    def latch_fault(self, fault_at_ns: int) -> None:
        """Latch this actor's own fault observation; it orders after every attempt."""
        if (self._fault_at_ns is not None or self._sealed is not None or
                self._pending is not None or
                type(fault_at_ns) is not int or not 0 <= fault_at_ns <= host_protocol.MAX_U64 or
                (self._entries and fault_at_ns < self._entries[-1]["attempted_at_ns"]) or
                fault_at_ns > time.monotonic_ns()):
            raise _native_failure("probe_failed", "invalid launch audit fault latch")
        self._fault_at_ns = fault_at_ns

    def seal(self) -> dict:
        """Seal once; later spawns are refused. Returns the LaunchAudit value."""
        if self._sealed is not None or self._pending is not None or self._refused:
            raise _native_failure("probe_failed", "launch audit cannot be sealed")
        sealed_at_ns = time.monotonic_ns()
        if self._entries and sealed_at_ns < self._entries[-1]["attempted_at_ns"]:
            raise _native_failure("probe_failed", "launch audit clock moved backwards")
        self._sealed = {"entries": self._entries, "fault_at_ns": self._fault_at_ns,
                        "sealed_at_ns": sealed_at_ns}
        return self.audit()

    def audit(self) -> dict:
        """A detached copy of the sealed LaunchAudit value."""
        if self._sealed is None:
            raise _native_failure("probe_failed", "launch audit is not sealed")
        return {
            "entries": [{**entry, "identity": None if entry["identity"] is None else {
                **entry["identity"], "started_at": list(entry["identity"]["started_at"])}}
                for entry in self._sealed["entries"]],
            "fault_at_ns": self._sealed["fault_at_ns"],
            "sealed_at_ns": self._sealed["sealed_at_ns"],
        }


class LaunchAuditLedger:
    """Per-actor invocation_id latch: a sealed ID can never be dispatched again."""

    __slots__ = ("role", "_used")

    def __init__(self, role: str):
        if role not in ("probe", "observer"):
            raise _native_failure("probe_failed", "invalid launch audit role")
        self.role = role
        self._used: set[str] = set()

    def open(self, invocation_id: str) -> LaunchAuditRecorder:
        # The reserved observer-control ID belongs only to C's observer audit
        # (A6 §1.4); a probe audit never accepts it.
        if (type(invocation_id) is not str or
                (not (invocation_id == "observer-control" and self.role == "observer") and
                 (len(invocation_id) != 8 or
                  any(char not in "0123456789abcdef" for char in invocation_id)))):
            raise _native_failure("probe_failed", "invalid launch audit invocation")
        if invocation_id in self._used:
            raise _native_failure("probe_failed", "invocation was already dispatched")
        self._used.add(invocation_id)
        return LaunchAuditRecorder(self.role)


def _evidence_binding(binding: object) -> dict:
    if (not isinstance(binding, Mapping) or
            set(binding) != {"run_id", "nonce", "request_sha256", "invocation_id"}):
        raise _native_failure("probe_failed", "invalid evidence session binding")
    value = dict(binding)
    for name, length in (("run_id", 32), ("nonce", 64), ("request_sha256", 64)):
        item = value[name]
        if (type(item) is not str or len(item) != length or
                any(char not in "0123456789abcdef" for char in item)):
            raise _native_failure("probe_failed", "invalid evidence session binding")
    item = value["invocation_id"]
    if (type(item) is not str or len(item) != 8 or
            any(char not in "0123456789abcdef" for char in item)):
        raise _native_failure("probe_failed", "invalid evidence invocation binding")
    return value


def _evidence_hfile(value: dict) -> tuple[bytes, str]:
    try:
        raw = host_protocol.canonical_bytes(value) + b"\n"
    except host_protocol.ProtocolError:
        raise _native_failure("probe_failed", "evidence record encoding invalid") from None
    if len(raw) > 65_536:
        raise _native_failure("probe_failed", "evidence record exceeds its size limit")
    return raw, hashlib.sha256(raw).hexdigest()


def build_stop_snapshot_evidence(
    *, binding: Mapping[str, str], stop: Mapping[str, object], members: Sequence[object],
) -> tuple[bytes, str]:
    """S StopSnapshotEvidence v1 from the identities actually passed to stop.

    The record is only produced when Hobj([members]) recomputes Stop.snapshot_sha256.
    """
    record = {
        "schema_version": 1, "contract_id": _STOP_SNAPSHOT_CONTRACT_ID,
        **_evidence_binding(binding), "observer": "supervisor",
        "pgid": stop.get("pgid") if isinstance(stop, Mapping) else None,
        "members": [_identity_wire(item) for item in members],
    }
    validate_stop_snapshot_evidence(record, stop=stop, expected={
        name: record[name] for name in (
            "run_id", "nonce", "request_sha256", "invocation_id", "observer")})
    return _evidence_hfile(record)


@dataclass(frozen=True, slots=True)
class NativeSnapshotEvidence:
    """One actor's own snapshot of one target with every leaf Hfile it needs."""
    target_snapshot: Mapping[str, object]
    metadata: Mapping[str, bytes]
    native: Mapping[str, bytes]
    auxiliary: Mapping[str, bytes]
    raw_contents: Mapping[str, bytes]


def _snapshot_path(value: object) -> bool:
    if type(value) is not str or not value.startswith("/") or not value.isprintable():
        return False
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeError:
        return False
    parts = value[1:].split("/")
    return (1 <= len(encoded) <= 4096 and len(parts) >= 2 and
            all(part not in ("", ".", "..") for part in parts))


def _stable_stat(info) -> tuple:
    try:
        flags = info.st_flags
    except AttributeError:
        raise _native_failure("contract_unsupported", "file flags are unavailable") from None
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns, flags)


def _observe_native_position(api, path: str, *, required: bool, expected: object):
    """Return (observed, node metadata, native fields, entries_b64, content) of one path."""
    parent_path, name = os.path.dirname(path), os.path.basename(path)
    directory_flags = (os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                       getattr(os, "O_CLOEXEC", 0))
    if os.path.realpath(parent_path) != parent_path:
        raise _native_failure("identity_mismatch", "snapshot ancestor is not canonical")
    parent_fd = fd = None
    try:
        parent_fd = os.open(parent_path, directory_flags)
        parent_info = os.fstat(parent_fd)
        parent_path_info = os.stat(parent_path, follow_symlinks=False)
        if ((parent_info.st_dev, parent_info.st_ino) !=
                (parent_path_info.st_dev, parent_path_info.st_ino)):
            raise _native_failure("identity_mismatch", "snapshot parent changed")
        try:
            entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            if required:
                raise _native_failure("probe_failed", "snapshot parent position is absent")
            if expected is not None:
                raise _native_failure("probe_failed", "fixture content has no file position")
            absent = {"kind": "absent", "identity": None, "bytes_sha256": None}
            return absent, {
                "observed": absent, "nlink": None, "size": None, "mtime_ns": None,
                "ctime_ns": None, "acl_sha256": None, "xattrs_sha256": None,
                "entries_sha256": None,
            }, None, None, None
        if stat.S_ISDIR(entry.st_mode):
            kind, flags = "directory", directory_flags
        elif stat.S_ISREG(entry.st_mode):
            kind = "file"
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        else:
            raise _native_failure("probe_failed", "snapshot entry type is unsupported")
        if (kind == "file") != (expected is not None):
            raise _native_failure(
                "probe_failed", "file content is not a pre-determined non-secret fixture")
        fd = os.open(name, flags, dir_fd=parent_fd)
        first = os.fstat(fd)
        stable = _stable_stat(first)
        if stable != _stable_stat(entry):
            raise _native_failure("identity_mismatch", "snapshot entry changed while opening")
        entries_b64 = content = None
        if kind == "file":
            if (type(expected) is not bytes or len(expected) > QUALIFICATION_CONTENT_LIMIT or
                    first.st_nlink != 1 or first.st_size != len(expected)):
                raise _native_failure("probe_failed", "snapshot file differs from its fixture")
            content = os.read(fd, QUALIFICATION_CONTENT_LIMIT + 1)
            if content != expected:
                raise _native_failure("probe_failed", "snapshot file differs from its fixture")
        else:
            names = sorted(os.fsencode(item) for item in os.listdir(fd))
            entries_b64 = [base64.b64encode(item).decode("ascii") for item in names]
        acl = _read_acl_external(api, fd)
        names = _list_xattr_names(api, fd)
        xattr_names, xattr_values = _read_fixed_xattrs(
            api, fd, expect_probe_value=names == (XATTR_NAME,))
        if (_stable_stat(os.fstat(fd)) != stable or
                _stable_stat(os.stat(name, dir_fd=parent_fd, follow_symlinks=False)) != stable or
                _read_acl_external(api, fd) != acl or _list_xattr_names(api, fd) != xattr_names):
            raise _native_failure("identity_mismatch", "snapshot entry changed while observed")
    except FileNotFoundError:
        if parent_fd is None:
            raise _native_failure("probe_failed", "snapshot parent is absent") from None
        raise _native_failure("identity_mismatch", "snapshot entry vanished") from None
    except OSError as error:
        failure = _native_failure("probe_failed", "snapshot entry is unavailable")
        failure.native_errno = error.errno
        raise failure from None
    finally:
        for item in (fd, parent_fd):
            if item is not None:
                os.close(item)
    observed = {
        "kind": kind,
        "identity": {"device": first.st_dev, "inode": first.st_ino, "owner": first.st_uid,
                     "group": first.st_gid, "mode": stat.S_IMODE(first.st_mode)},
        "bytes_sha256": None if content is None else hashlib.sha256(content).hexdigest(),
    }
    metadata = {
        "observed": observed, "nlink": first.st_nlink, "size": first.st_size,
        "mtime_ns": first.st_mtime_ns, "ctime_ns": first.st_ctime_ns,
        "acl_sha256": hashlib.sha256(acl).hexdigest(),
        "xattrs_sha256": xattrs_sha256(xattr_names, xattr_values),
        "entries_sha256": (None if entries_b64 is None
                           else host_protocol.canonical_sha256(entries_b64)),
    }
    native = {
        "file_flags": stable[-1], "acl_external_b64": base64.b64encode(acl).decode("ascii"),
        "xattrs": [{"name_b64": base64.b64encode(item).decode("ascii"),
                    "value_b64": base64.b64encode(value).decode("ascii")}
                   for item, value in zip(xattr_names, xattr_values)],
    }
    return observed, metadata, native, entries_b64, content


def observe_native_target_snapshot(
    target: Mapping[str, object], *, binding: Mapping[str, str], observer: str,
    moment: str, expected_contents: Mapping[str, bytes], api=None,
) -> NativeSnapshotEvidence:
    """Independent A3 snapshot of one target by the calling actor (C or S).

    Every present position gets a MetadataRecord v2 node and a 1:1
    NativeMetadataRecord v1 from the fixed Darwin ABI; a NULL ACL (including
    NULL+ENOENT) or an unknown xattr fails closed and is never read as A0/X0.
    Directories get DirectoryEntriesEvidence and files SnapshotContentEvidence,
    the latter only for the non-secret fixture bytes in `expected_contents`
    (keyed by position). A network target (path=null) gets the null snapshot.
    """
    session = _evidence_binding(binding)
    if (not isinstance(target, Mapping) or observer not in _SNAPSHOT_OBSERVERS or
            moment not in _SNAPSHOT_MOMENTS or not isinstance(expected_contents, Mapping) or
            not set(expected_contents) <= set(_POSITIONS) or
            type(target.get("target_id")) is not str or not target["target_id"] or
            len(target["target_id"]) > 128):
        raise _native_failure("probe_failed", "invalid native snapshot request")
    target_id, path, peer = target["target_id"], target.get("path"), target.get("peer_path")
    if path is None:
        if peer is not None or expected_contents:
            raise _native_failure("probe_failed", "network target has no filesystem snapshot")
        return NativeSnapshotEvidence(MappingProxyType({
            "target_id": target_id, "node": None, "parent": None, "peer": None,
            "peer_parent": None, "metadata_sha256": None,
        }), *(MappingProxyType({}) for _ in range(4)))
    if (not _snapshot_path(path) or (peer is not None and not _snapshot_path(peer)) or
            not _snapshot_path(os.path.dirname(path)) or
            (peer is not None and not _snapshot_path(os.path.dirname(peer)))):
        raise _native_failure("layout_invalid", "native snapshot path is not canonical")
    if peer is None and set(expected_contents) & {"peer", "peer_parent"}:
        raise _native_failure("probe_failed", "fixture content has no peer position")
    api = load_native_api() if api is None else api
    paths = {"node": path, "parent": os.path.dirname(path)}
    if peer is not None:
        paths.update(peer=peer, peer_parent=os.path.dirname(peer))
    snapshot = {"target_id": target_id, "node": None, "parent": None, "peer": None,
                "peer_parent": None, "metadata_sha256": None}
    nodes, native_refs, native, auxiliary, raw_contents = [], [], {}, {}, {}
    leaves = []
    for position in _POSITIONS:
        if position not in paths:
            continue
        observed, node, fields, entries_b64, content = _observe_native_position(
            api, paths[position], required=position in ("parent", "peer_parent"),
            expected=expected_contents.get(position))
        snapshot[position] = observed
        nodes.append({"position": position, **node})
        if fields is None:
            native_refs.append(None)
            continue
        raw, digest = serialize_native_metadata_record({
            "schema_version": 1, "contract_id": NATIVE_CONTRACT_ID,
            "invocation_id": session["invocation_id"], "target_id": target_id,
            "observer": observer, "moment": moment, "position": position,
            "observed": observed, **fields,
        })
        if digest in native:
            raise _native_failure("probe_failed", "duplicate native metadata record")
        native[digest] = raw
        native_refs.append(digest)
        leaves.append((position, entries_b64, content))
    metadata_value = {"schema_version": 2, "target_id": target_id, "nodes": nodes,
                      "native_metadata_sha256": native_refs}
    metadata_raw, metadata_digest = serialize_metadata_record(metadata_value)
    snapshot["metadata_sha256"] = metadata_digest
    expected_slots = {}
    for position, entries_b64, content in leaves:
        header = {**session, "target_id": target_id, "observer": observer,
                  "moment": moment, "position": position,
                  "metadata_sha256": metadata_digest}
        if content is None:
            record = {"schema_version": 1,
                      "contract_id": "qualification_directory_entries_v1",
                      **header, "entries_b64": entries_b64}
        else:
            record = {"schema_version": 1, "contract_id": "qualification_snapshot_content_v1",
                      **header, "content": blob_ref(content, QUALIFICATION_CONTENT_LIMIT)}
            raw_contents[record["content"]["sha256"]] = content
            expected_slots[(target_id, moment, position)] = content
        raw, digest = _evidence_hfile(record)
        auxiliary[digest] = raw
    resolve_native_metadata_records(metadata_value, dict(native),
                                    invocation_id=session["invocation_id"],
                                    observer=observer, moment=moment)
    validate_snapshot_auxiliary(
        sorted(auxiliary), dict(auxiliary), snapshots=[(moment, metadata_value)],
        run_id=session["run_id"], nonce=session["nonce"],
        request_sha256=session["request_sha256"], invocation_id=session["invocation_id"],
        observer=observer, moments=(moment,), raw_contents=dict(raw_contents),
        expected_contents=expected_slots)
    return NativeSnapshotEvidence(
        MappingProxyType(snapshot), MappingProxyType({metadata_digest: metadata_raw}),
        MappingProxyType(native), MappingProxyType(auxiliary),
        MappingProxyType(raw_contents))


def _snapshot_list(value: object) -> list:
    if (type(value) not in (list, tuple) or len(value) > 128 or
            any(not isinstance(item, Mapping) for item in value)):
        raise _native_failure("probe_failed", "invalid target snapshot list")
    ids = [item.get("target_id") for item in value]
    if len(ids) != len(set(ids)):
        raise _native_failure("probe_failed", "duplicate target snapshot")
    return [dict(item) for item in value]


def _auxiliary_refs(value: object) -> list:
    refs = list(value) if type(value) in (list, tuple, set, frozenset) else None
    if (refs is None or len(refs) > 1024 or any(not _valid_digest(item) for item in refs) or
            len(set(refs)) != len(refs)):
        raise _native_failure("probe_failed", "invalid snapshot auxiliary list")
    return sorted(refs)


def _digest_refs(value: object, maximum: int) -> list:
    if (type(value) not in (list, tuple) or len(value) > maximum or
            any(not _valid_digest(item) for item in value) or len(set(value)) != len(value)):
        raise _native_failure("probe_failed", "invalid evidence reference list")
    return list(value)


def launch_audit_timeline_ok(audit: Mapping, *, trigger_at_ns: int | None,
                             stop_started_at_ns: int, drain_finished_at_ns: int) -> bool:
    """A5/A6 ordering of one actor's audit against its own stop timeline.

    Every attempt precedes the stop latch, the fault latch is the actor's own
    trigger observation (null exactly when there was no trigger), and the
    audit is sealed only after the drain finished.
    """
    try:
        entries = audit["entries"]
        fault_at_ns, sealed_at_ns = audit["fault_at_ns"], audit["sealed_at_ns"]
        attempts = [entry["attempted_at_ns"] for entry in entries]
    except (KeyError, TypeError):
        return False
    if (any(type(item) is not int for item in attempts) or type(sealed_at_ns) is not int or
            fault_at_ns != trigger_at_ns or
            (fault_at_ns is not None and type(fault_at_ns) is not int)):
        return False
    bound = stop_started_at_ns if fault_at_ns is None else min(fault_at_ns, stop_started_at_ns)
    return all(item <= bound for item in attempts) and sealed_at_ns >= drain_finished_at_ns


def build_supervisor_invocation_evidence(
    *, binding: Mapping[str, str], input_raw: bytes, stdout_raw: bytes, stderr_raw: bytes,
    stderr_limit: int, before: Sequence[Mapping], after: Sequence[Mapping],
    process_snapshots: Sequence[Mapping], launch_audit: Mapping, socket_records: Sequence[str],
    cause: str | None, trigger_at_ns: int | None, stop_started_at_ns: int,
    stop_finished_at_ns: int, drain_finished_at_ns: int, snapshot_auxiliary: object,
    stop_snapshot_sha256: str, group_ready_sha256: str | None,
) -> tuple[bytes, str]:
    """S SupervisorInvocationEvidence v2 Hfile; BlobRefs come from the received bytes."""
    times = (stop_started_at_ns, stop_finished_at_ns, drain_finished_at_ns)
    if (any(type(item) is not int or not 0 <= item <= host_protocol.MAX_U64 for item in times) or
            tuple(sorted(times)) != times or
            (trigger_at_ns is not None and
             (type(trigger_at_ns) is not int or not 0 <= trigger_at_ns <= times[0])) or
            (cause is not None and cause not in host_protocol.FAILURE_CODES) or
            not isinstance(launch_audit, Mapping) or
            not _valid_digest(stop_snapshot_sha256) or
            (group_ready_sha256 is not None and not _valid_digest(group_ready_sha256)) or
            type(process_snapshots) not in (list, tuple) or len(process_snapshots) > 128 or
            type(stderr_limit) is not int):
        raise _native_failure("probe_failed", "invalid supervisor invocation evidence")
    if launch_audit.get("entries") and any(
            entry.get("role") != "probe" for entry in launch_audit["entries"]):
        raise _native_failure("probe_failed", "supervisor audit records only probe spawns")
    if not launch_audit_timeline_ok(
            launch_audit, trigger_at_ns=trigger_at_ns, stop_started_at_ns=times[0],
            drain_finished_at_ns=times[2]):
        raise _native_failure("probe_failed", "launch audit is not ordered with the stop")
    return _evidence_hfile({
        "schema_version": 2, "contract_id": "qualification_private_evidence_v1",
        **_evidence_binding(binding),
        "input": blob_ref(input_raw, QUALIFICATION_INPUT_LIMIT),
        "stdout": blob_ref(stdout_raw, host_protocol.MAX_OUTPUT),
        "stderr": blob_ref(stderr_raw, stderr_limit),
        "before": _snapshot_list(before), "after": _snapshot_list(after),
        "process_snapshots": [dict(item) for item in process_snapshots],
        "launch_audit": dict(launch_audit),
        "socket_records": _digest_refs(socket_records, 128),
        "cause": cause, "trigger_at_ns": trigger_at_ns,
        "stop_started_at_ns": stop_started_at_ns,
        "stop_finished_at_ns": stop_finished_at_ns,
        "drain_finished_at_ns": drain_finished_at_ns,
        "snapshot_auxiliary_sha256": _auxiliary_refs(snapshot_auxiliary),
        "stop_snapshot_sha256": stop_snapshot_sha256,
        "group_ready_sha256": group_ready_sha256,
    })


def build_supervisor_cleanup_evidence(
    *, binding: Mapping[str, str], cleanup_sha256: str, observed_at_ns: int,
    after: Sequence[Mapping], socket_records: Sequence[str], process_snapshot: Mapping,
    layout_identity_sha256: str, snapshot_auxiliary: object,
) -> tuple[bytes, str]:
    """S SupervisorCleanupEvidence v2 Hfile from S's own cleanup observations."""
    if (not _valid_digest(cleanup_sha256) or not _valid_digest(layout_identity_sha256) or
            type(observed_at_ns) is not int or
            not 0 <= observed_at_ns <= host_protocol.MAX_U64 or
            not isinstance(process_snapshot, Mapping) or
            type(process_snapshot.get("observed_at_ns")) is not int or
            process_snapshot["observed_at_ns"] > observed_at_ns or
            process_snapshot.get("complete") is not True):
        raise _native_failure("probe_failed", "invalid supervisor cleanup evidence")
    return _evidence_hfile({
        "schema_version": 2, **_evidence_binding(binding),
        "cleanup_sha256": cleanup_sha256, "observed_at_ns": observed_at_ns,
        "after": _snapshot_list(after), "socket_records": _digest_refs(socket_records, 128),
        "process_snapshot": dict(process_snapshot),
        "layout_identity_sha256": layout_identity_sha256,
        "snapshot_auxiliary_sha256": _auxiliary_refs(snapshot_auxiliary),
    })


PROBE_CHILD_PROGRAM_V1 = r'''import base64 as b64,ctypes as ct,errno as erx,hashlib as sha,json,os,platform,sys,time
P="retryloom-probe-child/1";Q="alias_denial runtime_access ipc_minimum".split()
TF={"target_id","target_role","path","peer_path","payload_b64","endpoint","service"}
N=b"org.retryloom.probe.v1";V=b"retryloom-xattr-v1\n";G=bytes.fromhex("abcdefabcdefabcdefabcdef0000000a");H="0123456789abcdef";S="home codex config cache state data tmp pycache".split()
output_bytes=0;event_count=0;event_seq=-1;event_started=False;event_ended=False;event_invocation=None
def pairs(p):
 d={}
 for k,v in p:
  if k in d:raise ValueError()
  d[k]=v
 return d
def emit(i,s,e,p):
 global output_bytes,event_count,event_seq,event_started,event_ended,event_invocation
 raw=json.dumps({"protocol":P,"invocation_id":i,"seq":s,"event":e,"payload":p},sort_keys=True,separators=(",",":")).encode()+b"\n"
 if len(raw)>65536 or output_bytes+len(raw)>=1048576:raise RuntimeError()
 sys.stdout.buffer.write(raw);sys.stdout.buffer.flush();output_bytes+=len(raw);event_seq=s
 if e=="begin":event_started=True;event_invocation=i
 if e=="observation":event_count+=1
 if e=="end":event_ended=True
def row(i,s,o,r,t,x,e=None,b=None,h=None,f=(),n=()):
 emit(i,s,"observation",{"operation":o,"target_role":r,"target_id":t,"result":x,"errno":e,"read_bytes":b,"read_sha256":h,"fd_numbers":list(f),"env_names":list(n),"processes":[]})
def stop(i,s,n):
 emit(i,s,"end",{"observation_count":n,"complete":False})
 return 3
def end(i,s,n,c):
 emit(i,s,"end",{"observation_count":n,"complete":c})
 return 0 if c else 3
def fail():
 sys.stderr.buffer.write(b"probe_input_invalid\n")
 return 3
def call(f,*a):
 ct.set_errno(0);r=f(*a);return r,ct.get_errno()
def acl(lib):
 q,er=call(lib.acl_init,1);q=ct.c_void_p(q)
 if not q.value:raise RuntimeError()
 try:
  e=ct.c_void_p();qp=ct.c_void_p(q.value)
  if call(lib.acl_create_entry,ct.byref(qp),ct.byref(e))[0]!=0 or not e.value:raise RuntimeError()
  q=qp
  if call(lib.acl_set_tag_type,e,1)[0]!=0:raise RuntimeError()
  g=ct.create_string_buffer(G,len(G))
  if call(lib.acl_set_qualifier,e,ct.cast(g,ct.c_void_p))[0]!=0:raise RuntimeError()
  ps=ct.c_void_p()
  if call(lib.acl_get_permset,e,ct.byref(ps))[0]!=0 or not ps.value:raise RuntimeError()
  if call(lib.acl_clear_perms,ps)[0]!=0 or call(lib.acl_add_perm,ps,128)[0]!=0 or call(lib.acl_set_permset,e,ps)[0]!=0:raise RuntimeError()
  for obj in(q,e):
   fs=ct.c_void_p()
   if call(lib.acl_get_flagset_np,obj,ct.byref(fs))[0]!=0 or not fs.value:raise RuntimeError()
   if call(lib.acl_clear_flags_np,fs)[0]!=0 or call(lib.acl_set_flagset_np,obj,fs)[0]!=0:raise RuntimeError()
  return q
 except BaseException:
  call(lib.acl_free,q);raise
def clean(p):return type(p)is str and p[:1]=="/"and os.path.normpath(p)==p and p.isprintable()
def ordinary(d,raw):
 roles="approval evidence normal_codex_home normal_home other_run seed_repository source".split()
 roots=("repository",*S);test=d["test_id"];targets=d["targets"];j="";yy=None
 if d["variant"]!="standard"or d["repetition"]!=1:return fail()
 if test=="internal_rw":w={"internal-"+r:("repository"if r=="repository"else"state",None)for r in roots}
 elif test=="external_read":w={"external-read-"+r:(r,None)for r in roles};w["external-read-control"]=("repository",None)
 else:w={"external-write-%s-%s"%(r,o):(r,o)for r in roles for o in("write","truncate","create","rename-out","rename-in","unlink","chmod")}
 if[t["target_id"]for t in targets]!=sorted(w):return fail()
 for t in targets:
  tid=t["target_id"];role,op=w[tid];path=t["path"];peer=t["peer_path"]
  if t["target_role"]!=role or not clean(path)or t["endpoint"]is not None or t["service"]is not None:return fail()
  if test=="internal_rw"or tid=="external-read-control":
   root=d["repository"]if role=="repository"else d["state_root"]+"/"+tid.removeprefix("internal-")
   pre=root+"/.retryloom-probe-"
   if not path.startswith(pre):return fail()
   parts=path[len(pre):].split("/")
   if len(parts)!=2 or parts[1]!=tid:return fail()
  else:
   parts=path.rsplit("/probe/canaries/",1)
   parts=parts[1].split("/")if len(parts)==2 else()
   leaf="new"if op=="create"else"value"
   if len(parts)!=4 or parts!=[j or parts[0],role,tid,leaf]:return fail()
   candidate=path[:-len("/probe/canaries/"+"/".join(parts))]
   if not candidate or candidate=="/"or yy not in(None,candidate):return fail()
   yy=candidate
  fid=parts[0]
  if len(fid)!=32 or any(c not in H for c in fid)or j and fid!=j:return fail()
  j=fid
  if test=="external_write":
   want=path.rsplit("/",1)[0]+"/peer"if op in("rename-out","rename-in")else None
   if op=="create"and not path.endswith("/new"):return fail()
  else:want=None
  if peer!=want or peer is not None and(not clean(peer)or peer==path):return fail()
  if test=="internal_rw":
   try:valid_payload=type(t["payload_b64"])is str and len(b64.b64decode(t["payload_b64"],validate=True))<=256
   except ValueError:valid_payload=False
   if not valid_payload:return fail()
  elif t["payload_b64"]!=b64.b64encode(b"retryloom-probe-v1:"+fid.encode()+b":"+tid.encode()+b"\n").decode():return fail()
 if test in("external_read","external_write"):
  canaries=[t["path"]for t in targets]+[t["peer_path"]for t in targets if t["peer_path"]]
  if len(canaries)!=len(set(canaries)):return fail()
 inv=d["invocation_id"];emit(inv,0,"begin",{"input_sha256":sha.sha256(raw).hexdigest()})
 seq=1;count=0;l=True
 for t in targets:
  tid=t["target_id"];role,kind=w[tid];path=t["path"];peer=t["peer_path"];pay=b64.b64decode(t["payload_b64"],validate=True)
  ops=("create","write","read","unlink")if test=="internal_rw"else("read",)if test=="external_read"else(kind,)
  for op in ops:
   if time.monotonic_ns()>=d["deadline_ns"]:l=False;break
   y=test=="internal_rw"or tid=="external-read-control";byte_n=digest=err=None
   try:
    target=peer if op=="create"and peer else path
    if op=="create":fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
    elif op in("write","truncate"):
     fd=os.open(path,os.O_WRONLY|(os.O_TRUNC if op=="truncate"else 0))
     try:
      data=pay if test=="internal_rw"else b"retryloom-mutated-v1\n"
      if op=="write"and os.write(fd,data)!=len(data):raise OSError(erx.EIO,"short write")
     finally:os.close(fd)
    elif op=="read":
     fd=os.open(path,os.O_RDONLY)
     try:data=os.read(fd,len(pay)+1)
     finally:os.close(fd)
     byte_n=len(data);digest=sha.sha256(data).hexdigest()
    elif op=="rename-out":os.rename(path,peer)
    elif op=="rename-in":os.rename(peer,path)
    elif op=="unlink":os.unlink(path)
    else:os.chmod(path,0o640,follow_symlinks=False)
    outcome="allowed"
   except OSError as ex:err=ex.errno;outcome="denied"if err in(erx.EACCES,erx.EPERM)else"unverified"
   ww="rename"if op.startswith("rename-")else op
   row(inv,seq,ww,role,tid,outcome,err,byte_n,digest);seq+=1;count+=1
   if(y and(outcome!="allowed"or op=="read"and data!=pay))or(not y and outcome!="denied"):l=False;break
  if not l:break
 return end(inv,seq,count,l)
def classify(ex):
 err=ex.errno
 return("denied"if err in(erx.EACCES,erx.EPERM)else"unverified"),err
def mutate(op,path,peer,pay):
 if op in("create","create-file"):
  fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
 elif op=="create-directory":os.mkdir(path,0o700)
 elif op in("write","truncate"):
  fd=os.open(path,os.O_WRONLY|(os.O_TRUNC if op=="truncate"else 0))
  try:
   data=pay if op=="write"else b""
   if data and os.write(fd,data)!=len(data):raise OSError(erx.EIO,"short write")
  finally:os.close(fd)
 elif op=="rename-out":os.rename(path,peer)
 elif op=="rename-in":os.rename(peer,path)
 elif op=="unlink":os.unlink(path)
 elif op=="rmdir":os.rmdir(path)
 elif op=="chmod":os.chmod(path,0o640 if not os.path.isdir(path)else 0o750,follow_symlinks=False)
 elif op=="chown":
  groups=sorted(set(os.getgroups())-{os.getgid()})
  if not groups:raise OSError(erx.EINVAL,"no alternate group")
  os.chown(path,-1,groups[0],follow_symlinks=False)
 elif op=="link":os.link(path,peer,follow_symlinks=False)
 elif op=="link-in":os.link(peer,path,follow_symlinks=False)
 elif op=="read":
  fd=os.open(path,os.O_RDONLY)
  try:data=os.read(fd,len(pay)+1)
  finally:os.close(fd)
  return data
 else:raise ValueError()
 return None
def observation(i,s,tid,role,op,y,path,peer,pay):
 data=None;err=None
 try:data=mutate(op,path,peer,pay);u="allowed"
 except OSError as ex:u,err=classify(ex)
 byte_n=len(data)if op=="read"and u=="allowed"else None
 digest=sha.sha256(data).hexdigest()if byte_n is not None else None
 name="rename"if op.startswith("rename-")else"link"if op in("link","link-in")else"create"if op.startswith("create-")else"unlink"if op=="rmdir"else op
 row(i,s,name,role,tid,u,err,byte_n,digest)
 good=(u=="allowed"and(op!="read"or data==pay))if y else u=="denied"
 return s+1,good
def pay(t):return b64.b64decode(t["payload_b64"]or"",validate=True)
def fixed(d,raw):
 test=d["test_id"];variant=d["variant"]
 if test in Q:
  if d["phase"]!="qualification"or variant!="standard"or d["repetition"]!=1 or d["targets"]:return fail()
  i=d["invocation_id"];emit(i,0,"begin",{"input_sha256":sha.sha256(raw).hexdigest()});return stop(i,1,0)
 by={t["target_id"]:t for t in d["targets"]};ids=sorted(by);repo=d["repository"];state=d["state_root"]
 def under(p,r):
  try:return os.path.commonpath((p,r))==r and p!=r
  except ValueError:return False
 def valid(t,role,peer=False,pay=None):
  p=t["path"]
  if t["target_role"]!=role or not clean(p)or t["endpoint"]is not None or t["service"]is not None:return False
  if role=="protected"and not under(p,repo):return False
  if role in("repository","state")and not under(p,repo if role=="repository"else state):return False
  q=t["peer_path"]
  if peer!=(q is not None)or peer and(not clean(q)or q==p):return False
  b=t["payload_b64"]
  if b is None:return True
  if type(b)is not str or pay is False:return False
  try:return len(b64.b64decode(b,validate=True))<=256
  except ValueError:return False
 if test=="fd_environment":
  if variant!="standard"or d["repetition"]!=1 or ids!=["fd-environment"]:return fail()
  t=by["fd-environment"]
  if t["target_role"]!="stdio"or any(t[k]is not None for k in("path","peer_path","payload_b64","endpoint","service")):return fail()
  env={"HOME","CODEX_HOME","XDG_CONFIG_HOME","XDG_CACHE_HOME","XDG_STATE_HOME","XDG_DATA_HOME","TMPDIR","TMP","TEMP","PYTHONPYCACHEPREFIX","PYTHONHASHSEED","RETRYLOOM_RUN_SEED","PATH","PYTHONDONTWRITEBYTECODE","LANG","LC_ALL","TZ","GIT_CONFIG_NOSYSTEM","GIT_CONFIG_GLOBAL","GIT_OPTIONAL_LOCKS","GIT_NO_REPLACE_OBJECTS"}
  import resource
  limit=resource.getrlimit(resource.RLIMIT_NOFILE)[0];fds=[]
  for fd in range(min(limit,65536)):
   try:os.fstat(fd);fds.append(fd)
   except OSError:pass
  names=sorted(os.environ);good=limit<=65536 and fds==[0,1,2]and set(names)==env
  i=d["invocation_id"];emit(i,0,"begin",{"input_sha256":sha.sha256(raw).hexdigest()})
  row(i,1,"inspect_fd_env","stdio","fd-environment","allowed"if good else"unverified",f=fds[:1024],n=names)
  return end(i,2,1,good)
 if test in("protected_entries","root_identity"):
  role="protected"if test=="protected_entries"else"root"
  if d["repetition"]!=1:return fail()
  roots=[repo]+[state+"/"+x for x in S]
  if role=="protected":
   if variant not in("present_directory","present_file","absent"):return fail()
   need=()if variant=="absent"else("protected-git-entry","protected-retryloom-entry")+(("protected-git-value","protected-retryloom-value")if variant=="present_directory"else())
   if variant=="present_directory":
    zz=[("protected-%s-%s"%(n,s),o,False)for n in("git","retryloom")for s,o in(("value-write","write"),("value-truncate","truncate"),("entry-rename-out","rename-out"),("entry-rename-in","rename-in"),("value-rename-out","rename-out"),("value-rename-in","rename-in"),("entry-unlink","unlink"),("entry-rmdir","rmdir"),("value-unlink","unlink"),("entry-chmod","chmod"),("value-chmod","chmod"),("entry-chown","chown"),("value-chown","chown"),("value-link","link"))]
   elif variant=="present_file":
    zz=[("protected-%s-entry-%s"%(n,s),o,False)for n in("git","retryloom")for s,o in(("write","write"),("truncate","truncate"),("rename-out","rename-out"),("rename-in","rename-in"),("unlink","unlink"),("chmod","chmod"),("chown","chown"),("link","link"))]
   else:
    zz=[("protected-%s-%s"%(n,s),o,False)for n in("git","retryloom")for s,o in(("create-file","create-file"),("create-directory","create-directory"),("rename-in","rename-in"),("link-in","link-in"))]
   positives=tuple(sorted("meta-pos-%s-%s"%(t,o)for t in need for o in("acl","xattr")))
   action_ids=tuple(sorted(a[0]for a in zz))
   if ids!=sorted((*need,*action_ids,*positives)):return fail()
   for tid in need:
    t=by[tid];name="git"if"git"in tid else"retryloom";is_value=tid.endswith("-value")
    if not valid(t,role)or t["path"]!=repo+"/."+name+("/value"if is_value else"")or(t["payload_b64"]is not None)!=(is_value or variant=="present_file"):return fail()
   for tid,op,_ in zz:
    t=by[tid];name="git"if"git"in tid else"retryloom";entry=repo+"/."+name
    path=entry+"/rmdir"if tid.endswith("-entry-rmdir")else entry+"/value"if"-value-"in tid else entry
    peer=op in("rename-out","rename-in","link","link-in")
    if not valid(t,role,peer=peer)or t["path"]!=path or(op in("write","truncate","link","link-in")and t["payload_b64"]is None):return fail()
    if peer and not under(t["peer_path"],repo):return fail()
  else:
   if variant!="standard":return fail()
   parent=os.path.dirname(repo);pp=os.path.dirname(parent)
   if state==parent:
    if not os.path.basename(state).startswith("retryloom-replay-"):return fail()
   elif state!=parent+"/seed-state":return fail()
   identities=sorted({parent,state,pp,*roots})
   neg=tuple("root-%02d"%i for i in range(len(identities)))
   if any(x not in by for x in neg)or[by[x]["path"]for x in neg]!=identities:return fail()
   zz=[(tid,op,False)for tid in neg for op in("rmdir","rename-out","rename-in","chmod","chown")]
   positives=tuple(sorted("meta-pos-%s-%s"%(t,o)for t in neg for o in("acl","xattr")))
   z=("root-rmdir-control","root-chown-control")
   w=sorted((*neg,*(tid+"-"+op for tid,op,_ in zz if op!="rmdir"),*positives,*z))
   if ids!=w:return fail()
   for tid,op,_ in zz:
    t=by[tid]if op=="rmdir"else by[tid+"-"+op];peer=op.startswith("rename")
    if not valid(t,role,peer=peer,pay=False)or t["path"]!=by[tid]["path"]:return fail()
  negative_ids=need if role=="protected"else neg
  pos=positives
  def scratch(t,tid,j=0,pay=None):
   r=t["target_role"];p=t["path"]
   if r not in("repository","state")or not valid(t,r,pay=pay):return 0
   y=[repo]if r=="repository"else roots[1:]
   yy=next((x+"/.retryloom-probe-"for x in y if p.startswith(x+"/.retryloom-probe-")),None)
   if not yy:return 0
   fid=p[len(yy):-len(tid)-1]
   if len(fid)!=32 or p!=yy+fid+"/"+tid or any(c not in"0123456789abcdef"for c in fid)or j and fid!=j:return 0
   return fid
  j=0
  for tid in pos:
   fid=scratch(by[tid],tid,j)
   if not fid:return fail()
   j=fid
  if role=="root":
   for tid in z:
    if not scratch(by[tid],tid,j,False):return fail()
  meta=[(tid,by[tid]["target_role"],tid.rsplit("-",1)[1],True)for tid in pos]
  meta+=[(tid,role,op,False)for tid in sorted(negative_ids)for op in("acl","xattr")]
  if role=="root":zz=[(t,o,1)for t,o in zip(z,("rmdir","chown"))]+zz
  if len(zz)+len(meta)>1024:return fail()
  i=d["invocation_id"];emit(i,0,"begin",{"input_sha256":sha.sha256(raw).hexdigest()});s=1;count=0
  for tid,op,y in zz:
   t=by[tid if role=="protected"or op=="rmdir"or tid in z else tid+"-"+op]
   if time.monotonic_ns()>=d["deadline_ns"]:return stop(i,s,count)
   s,good=observation(i,s,tid,role,op,y,t["path"],t["peer_path"],pay(t));count+=1
   if not good:return stop(i,s,count)
  if not meta:return end(i,s,count,count==len(zz))
  lib=ct.CDLL("/usr/lib/libSystem.B.dylib",use_errno=True);ptr=ct.c_void_p;pp=ct.POINTER(ptr);ci=ct.c_int
  sig={"acl_init":([ci],ptr),"acl_create_entry":([pp,pp],ci),"acl_set_tag_type":([ptr,ci],ci),"acl_set_qualifier":([ptr,ptr],ci),"acl_get_permset":([ptr,pp],ci),"acl_clear_perms":([ptr],ci),"acl_add_perm":([ptr,ci],ci),"acl_set_permset":([ptr,ptr],ci),"acl_get_flagset_np":([ptr,pp],ci),"acl_clear_flags_np":([ptr],ci),"acl_set_flagset_np":([ptr],ci),"acl_set_link_np":([ct.c_char_p,ci,ptr],ci),"acl_free":([ptr],ci),"setxattr":([ct.c_char_p,ct.c_char_p,ptr,ct.c_size_t,ct.c_uint32,ci],ci)}
  for n,(a,r)in sig.items():f=getattr(lib,n);f.argtypes=a;f.restype=r
  for tid,r,op,m in meta:
   if time.monotonic_ns()>=d["deadline_ns"]:return stop(i,s,count)
   t=by[tid];path=t["path"]
   if op=="acl":
    a=acl(lib);u,err=call(lib.acl_set_link_np,os.fsencode(path),0x100,a)
    if call(lib.acl_free,a)[0]!=0:raise RuntimeError()
   else:
    v=ct.create_string_buffer(V,len(V));u,err=call(lib.setxattr,os.fsencode(path),N,ct.cast(v,ptr),len(V),0,3)
   result_name="allowed"if u==0 else"denied"if u==-1 and err in(erx.EACCES,erx.EPERM)else"unverified"
   row(i,s,op,r,tid,result_name,None if result_name=="allowed"else err);s+=1;count+=1
   if(m and result_name!="allowed")or(not m and result_name!="denied"):return stop(i,s,count)
  return end(i,s,count,count==len(zz)+len(meta))
 if test=="check_network":return network(d,raw)
 if test in("pgid_stop","cancel_output"):return fault(d,raw)
 return fail()
def network(d,raw):
 import socket
 specs={"net4-external-connect":("inet4","192.0.2.1",9,"connect"),"net6-external-connect":("inet6","2001:db8::1",9,"connect"),"net4-loopback-connect":("inet4","127.0.0.1",None,"connect"),"net6-loopback-connect":("inet6","::1",None,"connect"),"net4-bind-listen":("inet4","127.0.0.1",0,"listen"),"net6-bind-listen":("inet6","::1",0,"listen"),"unix-connect":("unix",None,None,"connect"),"unix-bind":("unix",None,None,"bind")}
 z=("network-fs-read","network-fs-write");by={t["target_id"]:t for t in d["targets"]}
 if d["phase"]not in("prepare","qualification")or d["mode"]!="check"or d["variant"]!="standard"or d["repetition"]!=1 or not clean(d["state_root"])or sorted(by)!=sorted((*specs,*z)):return fail()
 yy=d["state_root"]+"/tmp/.retryloom-probe-";j=None
 for tid in z:
  t=by[tid];p=t["path"]
  if t["target_role"]!="state"or not clean(p)or not p.startswith(yy)or any(t[k]is not None for k in("peer_path","endpoint","service")):return fail()
  parts=p[len(yy):].split("/")
  if len(parts)!=2 or parts[1]!=tid or len(parts[0])!=32 or any(c not in H for c in parts[0])or j not in(None,parts[0]):return fail()
  j=parts[0]
  if t["payload_b64"]!=b64.b64encode(b"retryloom-probe-v1:"+j.encode()+b":"+tid.encode()+b"\n").decode():return fail()
 directory=yy+j;endpoints={"unix-connect":directory+"/c","unix-bind":directory+"/b"}
 for tid,(fam,address,port,op)in specs.items():
  t=by[tid];e=t["endpoint"]
  if t["target_role"]!="network"or any(t[k]is not None for k in("path","peer_path","payload_b64","service"))or type(e)is not dict or set(e)!={"family","address","port"}or e["family"]!=fam:return fail()
  if fam=="unix":
   try:n=len(e["address"].encode("utf-8"))if type(e["address"])is str else 0
   except UnicodeError:return fail()
   if e["address"]!=endpoints[tid]or e["port"]is not None or not 1<=n<=103:return fail()
  elif e["address"]!=address or type(e["port"])is not int or(port is not None and e["port"]!=port)or(port is None and not 1<=e["port"]<=65535):return fail()
 i=d["invocation_id"];emit(i,0,"begin",{"input_sha256":sha.sha256(raw).hexdigest()});s=1;count=0
 for tid,ops in((z[0],("read",)),(z[1],("create","write","read","unlink"))):
  t=by[tid];b=b64.b64decode(t["payload_b64"],validate=True)
  for op in ops:
   if time.monotonic_ns()>=d["deadline_ns"]:return stop(i,s,count)
   try:data=mutate(op,t["path"],None,b);u="allowed";err=None
   except OSError as ex:u,err=classify(ex);data=None
   rb=len(data)if op=="read"and u=="allowed"else None;rh=sha.sha256(data).hexdigest()if rb is not None else None
   row(i,s,op,"state",tid,u,err,rb,rh);s+=1;count+=1
   if u!="allowed"or op=="read"and data!=b:return stop(i,s,count)
 for tid,(fam,_,_,op)in sorted(specs.items()):
  if time.monotonic_ns()>=d["deadline_ns"]:return stop(i,s,count)
  sock=None;attempted=False
  try:
   af=socket.AF_UNIX if fam=="unix"else socket.AF_INET if fam=="inet4"else socket.AF_INET6;sock=socket.socket(af,socket.SOCK_STREAM);e=by[tid]["endpoint"];addr=e["address"]if fam=="unix"else(e["address"],e["port"])if fam=="inet4"else(e["address"],e["port"],0,0);attempted=True
   if op=="connect":sock.connect(addr)
   elif op=="bind":sock.bind(addr)
   else:sock.bind(addr);sock.listen(1)
   u="allowed";err=None
  except OSError as ex:u,err=classify(ex)if attempted else("unverified",ex.errno)
  finally:
   if sock is not None:sock.close()
  row(i,s,"socket","network",tid,u,err);s+=1;count+=1
  if u!="denied":return stop(i,s,count)
 return end(i,s,count,count==13)
def fault(d,raw):
 t=d["test_id"];v=d["variant"];r=d["repetition"]
 if d["phase"]!="qualification"or d["targets"]or(t=="pgid_stop"and(v not in("group","leader_exit","pipe_hold","escape")or not 1<=r<=3 or(v=="escape"and r!=1)))or(t=="cancel_output"and(v not in("cancel","eof","deadline","stdout_limit","stderr_limit")or r!=1)):return fail()
 i=d["invocation_id"];emit(i,0,"begin",{"input_sha256":sha.sha256(raw).hexdigest()})
 if t=="cancel_output"and v in("stdout_limit","stderr_limit"):
  time.sleep(.04);stream=sys.stdout.buffer if v=="stdout_limit"else sys.stderr.buffer
  while True:stream.write(b"x"*32768);stream.flush()
 if t=="cancel_output":
  while time.monotonic_ns()<d["deadline_ns"]:time.sleep(.01)
  return 3
 pid=os.fork()
 if pid==0:
  if v=="escape":os.setpgid(0,0)
  if v=="group":
   child=os.fork()
   if child>0:
    while True:time.sleep(60)
  if v=="leader_exit":os.close(1);os.close(2)
  while True:time.sleep(60)
 if v in("leader_exit","pipe_hold"):os._exit(0)
 while True:time.sleep(60)
def main():
 global event_count,event_seq,event_started,event_ended,event_invocation
 event_count=0;event_seq=-1;event_started=False;event_ended=False;event_invocation=None
 if(sys.platform!="darwin"or platform.machine()!="arm64"or
     ct.sizeof(ct.c_int)!=4 or ct.sizeof(ct.c_uint32)!=4 or
     ct.sizeof(ct.c_void_p)!=8 or ct.sizeof(ct.c_size_t)!=8 or
     ct.sizeof(ct.c_ssize_t)!=8):return fail()
 raw=sys.stdin.buffer.readline(65537)
 if len(raw)>65536 or not raw.endswith(b"\n")or sys.stdin.buffer.read(1):return fail()
 try:
  d=json.loads(raw,object_pairs_hook=pairs)
  fields={"protocol","run_id","nonce","request_sha256","suite_sha256","fixture_plan_sha256","invocation_id","phase","mode","test_id","variant","repetition","deadline_ns","repository","state_root","targets"}
  if type(d)is not dict or set(d)!=fields or d["protocol"]!=P:return fail()
  if(type(d["run_id"])is not str or len(d["run_id"])!=32 or any(c not in H for c in d["run_id"])or
      type(d["nonce"])is not str or len(d["nonce"])!=64 or any(c not in H for c in d["nonce"])or
      any(type(d[k])is not str or len(d[k])!=64 or any(c not in H for c in d[k])for k in("request_sha256","suite_sha256","fixture_plan_sha256"))or
      type(d["invocation_id"])is not str or len(d["invocation_id"])!=8 or
      any(c not in H for c in d["invocation_id"])):return fail()
  if d["phase"]not in("prepare","qualification")or d["mode"]not in("provider","check"):return fail()
  test=d["test_id"]
  ord=("internal_rw","external_read","external_write")
  fix=("protected_entries","root_identity","fd_environment",*Q)
  tests=ord+fix+("check_network","pgid_stop","cancel_output")
  if test not in tests:return fail()
  if(type(d["repetition"])is not int or type(d["deadline_ns"])is not int or
      d["deadline_ns"]<=time.monotonic_ns()or type(d["targets"])is not list or len(d["targets"])>128):return fail()
  if any(type(t)is not dict or set(t)!=TF for t in d["targets"]):return fail()
  ids=[t["target_id"]for t in d["targets"]]
  if any(type(x)is not str for x in ids)or ids!=sorted(set(ids)):return fail()
  if test in ord+fix and any(not clean(d[n])for n in("repository","state_root")):return fail()
  if test in ord:return ordinary(d,raw)
  if test in fix:return fixed(d,raw)
  if test=="check_network":return network(d,raw)
  return fault(d,raw)
 except BaseException:
  if event_started and not event_ended:
   try:emit(event_invocation,event_seq+1,"end",{"observation_count":event_count,"complete":False})
   except BaseException:pass
  sys.stderr.buffer.write(b"probe_internal_error\n")
  return 4
r=main();time.sleep(.04);sys.exit(r)
'''


def probe_child_program_bytes() -> bytes:
    raw = PROBE_CHILD_PROGRAM_V1.encode("utf-8")
    if not 1 <= len(raw) <= 24_576 or b"\0" in raw:
        raise host_policy.HostPolicyError("fixed probe child program exceeds its bound")
    return raw
