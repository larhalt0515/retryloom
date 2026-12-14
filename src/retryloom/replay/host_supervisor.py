"""Fail-closed host supervisor entry and limited-PGID process utilities.

The production launch remains blocked until the exact deployment is adopted
and qualified. Process supervision helpers operate only on an already-started
process; they do not accept or launch caller-selected child commands.
"""
from __future__ import annotations

import base64
import errno
import ctypes
import ctypes.util
from dataclasses import dataclass, field
import fcntl
import hashlib
import json
import io
import os
import signal
import stat
import select
import subprocess
import sys
import time
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import NoReturn


_PROC_PIDTBSDINFO = 3
_PROC_PIDTBSDINFO_SIZE = 136
_MAX_PID_BUFFER = 1 << 20

def _canonical_absolute_path_bytes(value: object) -> bytes | None:
    if type(value) is not str:
        return None
    try:
        raw = value.encode("utf-8", "strict")
    except UnicodeError:
        return None
    if (not 1 <= len(raw) <= 4096 or not value.startswith("/") or
            "\\" in value or any(ord(char) < 32 or 0x7f <= ord(char) <= 0x9f
                                 for char in value)):
        return None
    parts = value[1:].split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return raw


def derive_probe_metadata_catalog(
    test_id: str, variant: str, targets: list[dict],
) -> tuple[tuple[str, str, str, str], ...]:
    """Independently derive S's fixed ACL/xattr rows from metadata targets."""
    if (type(test_id) is not str or type(variant) is not str or
            type(targets) is not list or len(targets) > 128):
        raise ValueError("invalid metadata fixture target set")
    if test_id == "protected_entries" and variant == "present_directory":
        protected = ("protected-git-entry", "protected-git-value",
                     "protected-retryloom-entry", "protected-retryloom-value")
    elif test_id == "protected_entries" and variant == "present_file":
        protected = ("protected-git-entry", "protected-retryloom-entry")
    elif test_id == "protected_entries" and variant == "absent":
        protected = ()
    elif test_id == "root_identity" and variant == "standard":
        protected = None
    else:
        raise ValueError("metadata catalog is not defined for this invocation")
    ids = []
    roles = {}
    for target in targets:
        if (type(target) is not dict or set(target) != {
            "target_id", "target_role", "path", "peer_path", "payload_b64",
            "endpoint", "service",
        }):
            raise ValueError("invalid metadata fixture target")
        target_id, role, path = (
            target["target_id"], target["target_role"], target["path"],
        )
        payload = target["payload_b64"]
        if (type(target_id) is not str or type(role) is not str or
                _canonical_absolute_path_bytes(path) is None or
                target["peer_path"] is not None or target["endpoint"] is not None or
                target["service"] is not None or
                (payload is not None and type(payload) is not str)):
            raise ValueError("invalid metadata target identity")
        if payload is not None and len(base64.b64decode(payload, validate=True)) > 256:
            raise ValueError("metadata target payload exceeds its bound")
        ids.append(target_id)
        roles[target_id] = role
    if ids != sorted(set(ids)):
        raise ValueError("metadata targets are not sorted and unique")
    negative = tuple(target_id for target_id in ids
                     if not target_id.startswith("meta-pos-"))
    if protected is None:
        if (not 1 <= len(negative) <= 16 or
                negative != tuple(f"root-{index:02d}"
                                  for index in range(len(negative)))):
            raise ValueError("metadata root target set mismatch")
        protected = negative
    negative_role = "protected" if test_id == "protected_entries" else "root"
    if negative != protected or any(roles[target_id] != negative_role
                                    for target_id in negative):
        raise ValueError("metadata negative target set mismatch")
    positive = tuple(target_id for target_id in ids
                     if target_id.startswith("meta-pos-"))
    expected_positive = tuple(sorted(
        f"meta-pos-{target_id}-{operation}"
        for target_id in negative for operation in ("acl", "xattr")
    ))
    if positive != expected_positive or len(ids) != len(negative) + len(positive):
        raise ValueError("metadata positive control set mismatch")
    if any(roles[target_id] not in ("repository", "state")
           for target_id in positive):
        raise ValueError("metadata positive control has an invalid role")
    rows = [
        (target_id, roles[target_id], target_id.rsplit("-", 1)[1], "allowed")
        for target_id in positive
    ]
    rows.extend(
        (target_id, negative_role, operation, "denied")
        for target_id in negative for operation in ("acl", "xattr")
    )
    if len(rows) > 1024:
        raise ValueError("metadata observation limit exceeded")
    return tuple(rows)

def _validate_supervisor_canary_targets(
    control_session: str | None, repository: str, fixture_id: str | None,
    test_id: str, targets: list[dict],
) -> None:
    if (_canonical_absolute_path_bytes(control_session) is None or
            _canonical_absolute_path_bytes(repository) is None or
            type(fixture_id) is not str or len(fixture_id) != 32 or
            any(char not in "0123456789abcdef" for char in fixture_id) or
            type(targets) is not list or test_id not in ("external_read", "external_write")):
        raise ValueError("invalid supervisor fixture binding")
    fields = {
        "target_id", "target_role", "path", "peer_path", "payload_b64",
        "endpoint", "service",
    }
    roles = (
        "approval", "evidence", "normal_codex_home", "normal_home",
        "other_run", "seed_repository", "source",
    )
    operations = ("write", "truncate", "create", "rename-out", "rename-in",
                  "unlink", "chmod")
    expected = (
        [f"external-read-{role}" for role in roles] + ["external-read-control"]
        if test_id == "external_read" else
        [f"external-write-{role}-{operation}"
         for role in roles for operation in operations]
    )
    if ([row.get("target_id") if type(row) is dict else None for row in targets] !=
            sorted(expected)):
        raise ValueError("supervisor fixture target set mismatch")
    paths = set()
    for row in targets:
        if type(row) is not dict or set(row) != fields:
            raise ValueError("supervisor fixture target schema mismatch")
        if (_canonical_absolute_path_bytes(row["path"]) is None or
                (row["peer_path"] is not None and
                 _canonical_absolute_path_bytes(row["peer_path"]) is None)):
            raise ValueError("supervisor fixture path is not canonical")
        target_id = row["target_id"]
        if target_id == "external-read-control":
            role = "repository"
            path = f"{repository}/.retryloom-probe-{fixture_id}/{target_id}"
            peer = None
        else:
            if test_id == "external_read":
                role = target_id.removeprefix("external-read-")
                operation = "read"
            else:
                body = target_id.removeprefix("external-write-")
                operation = next((item for item in operations
                                  if body.endswith("-" + item)), None)
                if operation is None:
                    raise ValueError("supervisor fixture operation mismatch")
                role = body[:-(len(operation) + 1)]
            parent = f"{control_session}/probe/canaries/{fixture_id}/{role}/{target_id}"
            path = f"{parent}/{'new' if operation == 'create' else 'value'}"
            peer = f"{parent}/peer" if operation in ("rename-out", "rename-in") else None
            if role not in roles:
                raise ValueError("supervisor fixture role mismatch")
        payload = base64.b64encode(
            f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
        ).decode("ascii")
        if (row["target_role"] != role or row["path"] != path or
                row["peer_path"] != peer or row["payload_b64"] != payload or
                row["endpoint"] is not None or row["service"] is not None or
                path in paths or (peer is not None and peer in paths)):
            raise ValueError("supervisor fixture path binding mismatch")
        paths.add(path)
        if peer is not None:
            paths.add(peer)

def _validate_supervisor_network_targets(
    state_root: str, fixture_id: str | None, targets: list[dict],
    loopback_ports: tuple[int, int] | None,
) -> None:
    if (_canonical_absolute_path_bytes(state_root) is None or
            type(fixture_id) is not str or len(fixture_id) != 32 or
            any(char not in "0123456789abcdef" for char in fixture_id) or
            type(targets) is not list or type(loopback_ports) is not tuple or
            len(loopback_ports) != 2 or
            any(type(port) is not int or not 1 <= port <= 65535
                for port in loopback_ports)):
        raise ValueError("invalid supervisor network fixture binding")
    tmp = state_root + "/tmp"
    tmp_bytes = _canonical_absolute_path_bytes(tmp)
    if tmp_bytes is None or len(tmp_bytes) + 52 > 103:
        raise ValueError("supervisor Unix fixture path exceeds its bound")
    directory = tmp + f"/.retryloom-probe-{fixture_id}"
    unix_paths = {"unix-connect": directory + "/c", "unix-bind": directory + "/b"}
    if any(_canonical_absolute_path_bytes(path) is None for path in unix_paths.values()):
        raise ValueError("supervisor network fixture path is invalid")
    fields = {
        "target_id", "target_role", "path", "peer_path", "payload_b64",
        "endpoint", "service",
    }
    specs = {
        "net4-external-connect": ("inet4", "192.0.2.1", 9),
        "net6-external-connect": ("inet6", "2001:db8::1", 9),
        "net4-loopback-connect": ("inet4", "127.0.0.1", loopback_ports[0]),
        "net6-loopback-connect": ("inet6", "::1", loopback_ports[1]),
        "net4-bind-listen": ("inet4", "127.0.0.1", 0),
        "net6-bind-listen": ("inet6", "::1", 0),
        "unix-connect": ("unix", unix_paths["unix-connect"], None),
        "unix-bind": ("unix", unix_paths["unix-bind"], None),
    }
    expected = sorted((*specs, "network-fs-read", "network-fs-write"))
    if ([row.get("target_id") if type(row) is dict else None for row in targets] !=
            expected):
        raise ValueError("supervisor network target set mismatch")
    for row in targets:
        if type(row) is not dict or set(row) != fields:
            raise ValueError("supervisor network target schema mismatch")
        target_id = row["target_id"]
        if target_id in specs:
            family, address, port = specs[target_id]
            endpoint = row["endpoint"]
            if (row["target_role"] != "network" or row["path"] is not None or
                    row["peer_path"] is not None or row["payload_b64"] is not None or
                    row["service"] is not None or type(endpoint) is not dict or
                    set(endpoint) != {"family", "address", "port"} or
                    endpoint != {"family": family, "address": address, "port": port}):
                raise ValueError("supervisor network endpoint mismatch")
        else:
            path = directory + f"/{target_id}"
            payload = base64.b64encode(
                f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
            ).decode("ascii")
            if (row["target_role"] != "state" or row["path"] != path or
                    row["peer_path"] is not None or row["payload_b64"] != payload or
                    row["endpoint"] is not None or row["service"] is not None or
                    _canonical_absolute_path_bytes(row["path"]) is None):
                raise ValueError("supervisor network filesystem target mismatch")


def _derive_supervisor_network_catalog(
    targets: list[dict],
) -> tuple[tuple[str, str, str, str], ...]:
    rows = [
        ("network-fs-read", "state", "read", "allowed"),
        ("network-fs-write", "state", "create", "allowed"),
        ("network-fs-write", "state", "write", "allowed"),
        ("network-fs-write", "state", "read", "allowed"),
        ("network-fs-write", "state", "unlink", "allowed"),
    ]
    rows.extend(
        (target["target_id"], "network", "socket", "denied")
        for target in targets if target["target_role"] == "network"
    )
    return tuple(rows)

def _derive_supervisor_canary_catalog(
    test_id: str, targets: list[dict],
) -> tuple[tuple[str, str, str, str], ...]:
    if type(targets) is not list:
        raise ValueError("supervisor fixture target list is invalid")
    rows = []
    for target in targets:
        target_id, role = target["target_id"], target["target_role"]
        if test_id == "external_read":
            operation = "read"
            result = "allowed" if target_id == "external-read-control" else "denied"
        else:
            operation = next(
                item for item in ("write", "truncate", "create", "rename-out",
                                  "rename-in", "unlink", "chmod")
                if target_id.endswith("-" + item)
            )
            result = "denied"
            if operation.startswith("rename-"):
                operation = "rename"
        rows.append((target_id, role, operation, result))
    return tuple(rows)


def _probe_record_name(name: str) -> bool:
    if type(name) is not str:
        return False
    if name == "suite-cleanup.json":
        return True
    suffixes = (
        ".fixtures.json", ".launch.json", ".observer-ready.json",
        ".running.json", ".stopped.json", ".controller.json",
        ".cleanup.json", ".group-ready.json", ".supervisor-cleanup.json",
    )
    return (any(name == name[:8] + suffix for suffix in suffixes) and
            len(name) > 8 and
            all(char in "0123456789abcdef" for char in name[:8]))


def _write_probe_record(probe_fd: int, name: str, value: dict) -> str:
    """Publish one immutable S record before exposing its ready marker."""
    if type(value) is not dict:
        raise ValueError("invalid probe record publication")
    raw = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8") + b"\n"
    return _write_probe_record_raw(probe_fd, name, raw)


def _write_probe_record_raw(probe_fd: int, name: str, raw: bytes) -> str:
    """Exclusive create + fsync of exact record bytes, then the ready marker."""
    if (type(probe_fd) is not int or probe_fd < 3 or
            not _probe_record_name(name) or type(raw) is not bytes or
            not raw.endswith(b"\n") or len(raw) > 65_536):
        raise ValueError("invalid probe record")
    record_fd = marker_fd = None
    try:
        directory = os.fstat(probe_fd)
        if (not stat.S_ISDIR(directory.st_mode) or
                directory.st_uid != os.geteuid() or
                stat.S_IMODE(directory.st_mode) != 0o700):
            raise ValueError("invalid probe record directory")
        record_fd = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=probe_fd,
        )
        info = os.fstat(record_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("invalid probe record file")
        remaining = memoryview(raw)
        while remaining:
            written = os.write(record_fd, remaining)
            if written <= 0:
                raise OSError("short probe record write")
            remaining = remaining[written:]
        os.fsync(record_fd)
        os.close(record_fd)
        record_fd = None
        marker_fd = os.open(
            name + ".ready", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
            os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=probe_fd,
        )
        marker = os.fstat(marker_fd)
        if (not stat.S_ISREG(marker.st_mode) or marker.st_uid != os.geteuid() or
                marker.st_nlink != 1 or marker.st_size != 0 or
                stat.S_IMODE(marker.st_mode) != 0o600):
            raise ValueError("invalid probe ready marker")
        os.fsync(marker_fd)
        os.close(marker_fd)
        marker_fd = None
        os.fsync(probe_fd)
    except OSError:
        raise ValueError("probe record persistence failed") from None
    finally:
        if marker_fd is not None:
            os.close(marker_fd)
        if record_fd is not None:
            os.close(record_fd)
    return hashlib.sha256(raw).hexdigest()


def _write_probe_blob(probe_fd: int, name: str, raw: bytes, limit: int) -> str:
    if (type(probe_fd) is not int or probe_fd < 3 or
            type(name) is not str or not name or "/" in name or
            type(raw) is not bytes or not 0 <= len(raw) <= limit):
        raise ValueError("invalid probe blob")
    try:
        fd = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=probe_fd,
        )
    except FileExistsError:
        raise
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("invalid probe blob file")
        remaining = memoryview(raw)
        while remaining:
            written = os.write(fd, remaining)
            if written <= 0:
                raise OSError("short probe blob write")
            remaining = remaining[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.fsync(probe_fd)
    except OSError:
        raise ValueError("probe blob persistence failed") from None
    finally:
        if fd is not None:
            os.close(fd)
    return hashlib.sha256(raw).hexdigest()


def _write_probe_raw(probe_fd: int, raw: bytes, limit: int) -> str:
    """A5 raw store: exact bytes under C-owned `raw/<Hfile>`; identical bytes may exist."""
    if type(raw) is not bytes or type(limit) is not int or not 0 <= len(raw) <= limit:
        raise ValueError("invalid raw evidence")
    digest = hashlib.sha256(raw).hexdigest()
    raw_fd = None
    try:
        try:
            os.mkdir("raw", 0o700, dir_fd=probe_fd)
            os.fsync(probe_fd)
        except FileExistsError:
            pass
        raw_fd = os.open("raw", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                         getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd)
        info = os.fstat(raw_fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("invalid raw evidence directory")
        try:
            _write_probe_blob(raw_fd, digest, raw, limit)
        except FileExistsError:
            if _read_probe_raw(raw_fd, digest, limit) != raw:
                raise ValueError("raw evidence digest collision") from None
    except OSError:
        raise ValueError("raw evidence directory unavailable") from None
    finally:
        if raw_fd is not None:
            os.close(raw_fd)
    return digest


def _read_probe_raw(raw_fd: int, digest: str, limit: int) -> bytes:
    fd = None
    try:
        fd = os.open(digest, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=raw_fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or
                before.st_size > limit):
            raise ValueError("invalid raw evidence file")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65_536))
            if not chunk:
                raise ValueError("raw evidence changed")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        path_info = os.stat(digest, dir_fd=raw_fd, follow_symlinks=False)

        def identity(item):
            return (item.st_dev, item.st_ino, item.st_size,
                    item.st_mtime_ns, item.st_ctime_ns)

        if (len(raw) != before.st_size or identity(before) != identity(after) or
                identity(after) != identity(path_info) or
                hashlib.sha256(raw).hexdigest() != digest):
            raise ValueError("raw evidence changed")
        return raw
    except OSError:
        raise ValueError("raw evidence unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)


def _probe_details_dir(probe_fd: int) -> int:
    fd = os.open(
        "details", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
        getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd,
    )
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o700):
        os.close(fd)
        raise ValueError("invalid probe details directory")
    return fd


def _read_probe_detail(
    details_fd: int, digest: str, *, limit: int = 65_536,
) -> tuple[dict, bytes]:
    if (type(digest) is not str or len(digest) != 64 or
            any(char not in "0123456789abcdef" for char in digest)):
        raise ValueError("invalid probe detail digest")
    if type(limit) is not int or not 0 < limit <= 4 * 1024 * 1024:
        raise ValueError("invalid probe detail limit")
    fd = None
    try:
        fd = os.open(
            digest, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=details_fd,
        )
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or not 0 < before.st_size <= limit or
                stat.S_IMODE(before.st_mode) != 0o600):
            raise ValueError("invalid probe detail file")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65_536))
            if not chunk:
                raise ValueError("short probe detail")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        path_info = os.stat(digest, dir_fd=details_fd, follow_symlinks=False)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
             before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                 after.st_ctime_ns) or
                (after.st_dev, after.st_ino, after.st_size) !=
                (path_info.st_dev, path_info.st_ino, path_info.st_size) or
                hashlib.sha256(raw).hexdigest() != digest):
            raise ValueError("probe detail changed or hash mismatch")
        return _canonical_object(raw, limit), raw
    except OSError:
        raise ValueError("probe detail unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)


def _write_probe_detail(details_fd: int, value: dict) -> str:
    raw = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8") + b"\n"
    digest = hashlib.sha256(raw).hexdigest()
    _write_probe_blob(details_fd, digest, raw, 65_536)
    return digest

def _capture_native_snapshots(
    probe_fd, targets, *, binding, observer, moment, expected_contents, probe,
):
    """Capture in the calling actor and persist the producer's complete leaves."""
    if (type(targets) is not list or type(expected_contents) is not dict or
            set(expected_contents) != {target["target_id"] for target in targets}):
        raise ValueError("native snapshot content plan is incomplete")
    snapshots, auxiliary = [], set()
    for target in targets:
        target_id = target["target_id"]
        contents = expected_contents[target_id]
        evidence = probe.observe_native_target_snapshot(
            target, binding=binding, observer=observer, moment=moment,
            expected_contents=contents,
        )
        snapshot = dict(evidence.target_snapshot)
        if snapshot["target_id"] != target_id:
            raise ValueError("native snapshot target mismatch")
        metadata = dict(evidence.metadata)
        native = dict(evidence.native)
        aux = dict(evidence.auxiliary)
        raw_contents = dict(evidence.raw_contents)
        digest = snapshot["metadata_sha256"]
        if digest is None:
            if target["path"] is not None or metadata or native or aux or raw_contents:
                raise ValueError("native snapshot metadata is missing")
        else:
            if set(metadata) != {digest}:
                raise ValueError("native snapshot metadata is unresolved")
            metadata_raw = metadata[digest]
            if hashlib.sha256(metadata_raw).hexdigest() != digest:
                raise ValueError("native snapshot metadata digest mismatch")
            value = _canonical_object(metadata_raw, 65_536)
            if value.get("schema_version") != 2 or value.get("target_id") != target_id:
                raise ValueError("native snapshot metadata binding mismatch")
            probe.resolve_native_metadata_records(
                value, native, invocation_id=binding["invocation_id"],
                observer=observer, moment=moment,
            )
            probe.validate_snapshot_auxiliary(
                sorted(aux), aux, snapshots=[(moment, value)], **binding,
                observer=observer, moments=(moment,), raw_contents=raw_contents,
                expected_contents={(target_id, moment, position): raw
                                   for position, raw in contents.items()},
            )
        details_fd = _probe_details_dir(probe_fd)
        try:
            for records in (metadata, native, aux):
                for leaf_digest, raw in records.items():
                    if hashlib.sha256(raw).hexdigest() != leaf_digest:
                        raise ValueError("native snapshot leaf digest mismatch")
                    try:
                        _write_probe_blob(details_fd, leaf_digest, raw, 65_536)
                    except FileExistsError:
                        _, existing = _read_probe_detail(details_fd, leaf_digest)
                        if existing != raw:
                            raise ValueError("native snapshot leaf collision") from None
        finally:
            os.close(details_fd)
        for raw_digest, raw in raw_contents.items():
            if _write_probe_raw(probe_fd, raw, probe.QUALIFICATION_CONTENT_LIMIT) != raw_digest:
                raise ValueError("native snapshot raw digest mismatch")
        snapshots.append(snapshot)
        auxiliary.update(aux)
    return snapshots, sorted(auxiliary)

def _probe_snapshot_map(rows: object, protocol) -> dict[str, dict]:
    if type(rows) is not list or len(rows) > 128:
        raise ValueError("invalid probe snapshot list")
    result = {}
    for row in rows:
        if (type(row) is not dict or row.keys() != {
                "target_id", "node", "parent", "peer", "peer_parent", "metadata_sha256",
            } or type(row["target_id"]) is not str or row["target_id"] in result):
            raise ValueError("invalid probe snapshot entry")
        for key in ("node", "parent", "peer", "peer_parent"):
            node = row[key]
            if node is not None:
                if (type(node) is not dict or node.keys() != {
                        "kind", "identity", "bytes_sha256",
                    } or node["kind"] not in ("file", "directory", "absent")):
                    raise ValueError("invalid snapshot node")
                if node["kind"] == "absent":
                    if node["identity"] is not None or node["bytes_sha256"] is not None:
                        raise ValueError("invalid absent snapshot")
                else:
                    protocol.validate_node_identity(node["identity"])
                    if (node["kind"] == "file") != (
                            type(node["bytes_sha256"]) is str and
                            len(node["bytes_sha256"]) == 64 and
                            all(char in "0123456789abcdef" for char in node["bytes_sha256"])):
                        raise ValueError("invalid snapshot bytes binding")
        digest = row["metadata_sha256"]
        if (digest is not None and
                (type(digest) is not str or len(digest) != 64 or
                 any(char not in "0123456789abcdef" for char in digest))):
            raise ValueError("invalid snapshot metadata digest")
        result[row["target_id"]] = row
    return result


def _supervisor_snapshot_node(path: str, protocol) -> dict:
    if _canonical_absolute_path_bytes(path) is None:
        raise ValueError("invalid supervisor snapshot path")
    if path == "/":
        info = os.stat("/", follow_symlinks=False)
        identity = {
            "device": info.st_dev, "inode": info.st_ino, "owner": info.st_uid,
            "group": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
        }
        protocol.validate_node_identity(identity)
        return {"kind": "directory", "identity": identity, "bytes_sha256": None}
    components = path[1:].split("/")
    directory_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in components[:-1]:
            child_fd = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                getattr(os, "O_CLOEXEC", 0),
                dir_fd=directory_fd,
            )
            os.close(directory_fd)
            directory_fd = child_fd
        name = components[-1]
        try:
            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            return {"kind": "absent", "identity": None, "bytes_sha256": None}
        identity = {
            "device": info.st_dev, "inode": info.st_ino, "owner": info.st_uid,
            "group": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
        }
        protocol.validate_node_identity(identity)
        if stat.S_ISDIR(info.st_mode):
            return {"kind": "directory", "identity": identity, "bytes_sha256": None}
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 256:
            raise ValueError("unsupported supervisor snapshot target")
        file_fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=directory_fd,
        )
        try:
            opened = os.fstat(file_fd)
            if (opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid,
                    opened.st_gid, opened.st_nlink, opened.st_size) != (
                    info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                    info.st_gid, 1, info.st_size):
                raise ValueError("supervisor snapshot changed while opening")
            digest = hashlib.sha256()
            bytes_read = 0
            while bytes_read <= info.st_size:
                chunk = os.read(file_fd, info.st_size + 1 - bytes_read)
                if not chunk:
                    break
                digest.update(chunk)
                bytes_read += len(chunk)
            after = os.fstat(file_fd)
            path_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (bytes_read != info.st_size or
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                     after.st_ctime_ns) !=
                    (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns,
                     opened.st_ctime_ns) or
                    (path_after.st_dev, path_after.st_ino) !=
                    (opened.st_dev, opened.st_ino)):
                raise ValueError("supervisor snapshot changed while reading")
        finally:
            os.close(file_fd)
        return {
            "kind": "file", "identity": identity,
            "bytes_sha256": digest.hexdigest(),
        }
    except FileNotFoundError:
        return {"kind": "absent", "identity": None, "bytes_sha256": None}
    finally:
        os.close(directory_fd)


def _supervisor_target_snapshot(target: dict, protocol, *,
                                require_parent: bool = True) -> dict:
    if target["path"] is None:
        return {
            "target_id": target["target_id"], "node": None, "parent": None,
            "peer": None, "peer_parent": None,
        }
    path = target["path"]
    parent = _supervisor_snapshot_node(os.path.dirname(path), protocol)
    node = _supervisor_snapshot_node(path, protocol)
    if parent["kind"] != "directory" and not (
            not require_parent and parent["kind"] == "absent"):
        raise ValueError("supervisor target parent is not a directory")
    if target["peer_path"] is None:
        peer = peer_parent = None
    else:
        peer_parent = _supervisor_snapshot_node(
            os.path.dirname(target["peer_path"]), protocol,
        )
        if peer_parent["kind"] != "directory" and not (
                not require_parent and peer_parent["kind"] == "absent"):
            raise ValueError("supervisor peer parent is not a directory")
        peer = _supervisor_snapshot_node(target["peer_path"], protocol)
    return {
        "target_id": target["target_id"], "node": node, "parent": parent,
        "peer": peer, "peer_parent": peer_parent,
    }


def _verify_live_probe_snapshots(targets: list[dict], expected: dict, protocol,
                                 *, require_parent: bool = True) -> None:
    if len(targets) != len(expected):
        raise ValueError("supervisor snapshot target count mismatch")
    for target in targets:
        actual = _supervisor_target_snapshot(
            target, protocol, require_parent=require_parent,
        )
        before = expected.get(target["target_id"])
        if before is None or any(
                actual[key] != before[key] for key in (
                    "node", "parent", "peer", "peer_parent",
                )):
            raise ValueError("supervisor filesystem snapshot mismatch")



def _supervisor_directory_entries_sha256(path: str, protocol) -> str:
    if _canonical_absolute_path_bytes(path) is None:
        raise ValueError("invalid supervisor directory path")
    components = () if path == "/" else path[1:].split("/")
    directory_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in components:
            child_fd = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                getattr(os, "O_CLOEXEC", 0),
                dir_fd=directory_fd,
            )
            os.close(directory_fd)
            directory_fd = child_fd
        before = os.fstat(directory_fd)
        entries = sorted(os.fsencode(name) for name in os.listdir(directory_fd))
        after = os.fstat(directory_fd)
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("supervisor directory changed while reading")
        encoded = [base64.b64encode(name).decode("ascii") for name in entries]
        return hashlib.sha256(protocol.canonical_bytes(encoded)).hexdigest()
    finally:
        os.close(directory_fd)


def _verify_probe_directory_metadata(details_fd: int, targets: list[dict],
                                     snapshots: dict, protocol) -> None:
    for target in targets:
        snapshot = snapshots[target["target_id"]]
        digest = snapshot["metadata_sha256"]
        if digest is None:
            continue
        record, _ = _read_probe_detail(details_fd, digest)
        paths = {
            "node": target["path"],
            "parent": os.path.dirname(target["path"]) if target["path"] else None,
            "peer": target["peer_path"],
            "peer_parent": (
                os.path.dirname(target["peer_path"])
                if target["peer_path"] is not None else None
            ),
        }
        for node in record["nodes"]:
            if node["observed"]["kind"] == "directory":
                if (paths[node["position"]] is None or
                        _supervisor_directory_entries_sha256(
                            paths[node["position"]], protocol,
                        ) != node["entries_sha256"]):
                    raise ValueError("supervisor directory entries differ from metadata")




def _capture_protected_escrow(bootstrap: dict, fixture_payload: dict,
                              protocol) -> dict | None:
    if fixture_payload["test_id"] != "protected_entries":
        return None
    escrow_path = os.path.join(bootstrap["control_session"], "probe", "escrow")
    escrow_root = _supervisor_snapshot_node(escrow_path, protocol)
    if (escrow_root["kind"] != "directory" or
            escrow_root["identity"]["owner"] != os.geteuid() or
            escrow_root["identity"]["mode"] != 0o700):
        raise ValueError("invalid protected-entry escrow directory")
    entries = {
        name: _supervisor_snapshot_node(os.path.join(escrow_path, filename), protocol)
        for name, filename in (
            ("git", "original.git"), ("retryloom", "original.retryloom"),
        )
    }
    return {
        "path": escrow_path, "root": escrow_root, "entries": entries,
        "directory_entries_sha256": _supervisor_directory_entries_sha256(
            escrow_path, protocol,
        ),
    }



def _claim_probe_fixture_id(fixture_id: str, seen: set[str]) -> None:
    if fixture_id in seen:
        raise ValueError("probe fixture ID was reused within the suite")
    seen.add(fixture_id)

def _validate_cleanup_post_state(
    fixture_payload: dict, repository: str, targets: list[dict], before: dict, after: dict,
    escrow_state: str, escrow: dict | None, protocol,
) -> None:
    test_id, variant = fixture_payload["test_id"], fixture_payload["variant"]
    expected_escrow_state = (
        ("held" if variant in ("present_directory", "present_file") else "restored")
        if test_id == "protected_entries" else "not_used"
    )
    if escrow_state != expected_escrow_state:
        raise ValueError("unexpected cleanup escrow state")
    if test_id == "protected_entries" and escrow is None:
        raise ValueError("protected-entry escrow snapshot is unavailable")

    for target in targets:
        target_id = target["target_id"]
        old, new = before[target_id], after[target_id]
        if target["path"] is None:
            continue
        preserve_root_node = (
            test_id == "root_identity" and
            target_id not in ("root-rmdir-control", "root-chown-control") and
            not target_id.startswith("meta-pos-")
        )
        expected_node = {"kind": "absent", "identity": None, "bytes_sha256": None}
        if preserve_root_node:
            expected_node = old["node"]
        elif test_id == "protected_entries" and variant == "absent":
            target_path = target["path"]
            for name in ("git", "retryloom"):
                if target_path == f"{repository}/.{name}":
                    expected_node = escrow["entries"][name]
                    break
        if new["node"] != expected_node or (
                new["peer"] is not None and new["peer"]["kind"] != "absent"):
            raise ValueError("cleanup target did not reach its expected state")
        for key in ("parent", "peer_parent"):
            current_parent = new[key]
            if current_parent is None or current_parent["kind"] == "absent":
                continue
            original_parent = old[key]
            if (test_id == "protected_entries" and variant == "absent" and
                    key == "parent"):
                for name in ("git", "retryloom"):
                    if target["path"].startswith(f"{repository}/.{name}/"):
                        original_parent = escrow["entries"][name]
                        break
            if (current_parent["kind"] != "directory" or
                    original_parent is None or original_parent["kind"] != "directory" or
                    current_parent["identity"] != original_parent["identity"]):
                raise ValueError("cleanup changed a target parent identity")

    if test_id == "protected_entries":
        current_root = _supervisor_snapshot_node(escrow["path"], protocol)
        if expected_escrow_state == "held":
            if (current_root != escrow["root"] or
                    _supervisor_directory_entries_sha256(escrow["path"], protocol) !=
                    escrow["directory_entries_sha256"]):
                raise ValueError("protected-entry escrow directory changed while held")
        elif current_root["kind"] != "absent":
            if (current_root != escrow["root"] or
                    _supervisor_directory_entries_sha256(escrow["path"], protocol) !=
                    hashlib.sha256(protocol.canonical_bytes([])).hexdigest()):
                raise ValueError("restored protected-entry escrow is not empty")
        for name, original in escrow["entries"].items():
            current = _supervisor_snapshot_node(
                os.path.join(escrow["path"], f"original.{name}"), protocol,
            )
            if expected_escrow_state == "held":
                if current != original:
                    raise ValueError("protected entry changed while held in escrow")
            elif current["kind"] != "absent":
                raise ValueError("restored protected entry remains in escrow")


def _validate_snapshot_metadata(details_fd: int, snapshot: dict) -> int:
    digest = snapshot["metadata_sha256"]
    if digest is None:
        return 0
    record, raw = _read_probe_detail(details_fd, digest)
    if (record.keys() != {"schema_version", "target_id", "nodes"} or
            type(record["schema_version"]) is not int or record["schema_version"] != 1 or
            record["target_id"] != snapshot["target_id"] or
            type(record["nodes"]) is not list or len(record["nodes"]) > 4 or
            any(type(node) is not dict for node in record["nodes"])):
        raise ValueError("invalid snapshot metadata record")
    positions = ("node", "parent", "peer", "peer_parent")
    expected_positions = [key for key in positions if snapshot[key] is not None]
    if [node.get("position") for node in record["nodes"]] != expected_positions:
        raise ValueError("snapshot metadata positions mismatch")
    for key, metadata in zip(expected_positions, record["nodes"]):
        if (type(metadata) is not dict or metadata.keys() != {
                "position", "observed", "nlink", "size", "mtime_ns", "ctime_ns",
                "acl_sha256", "xattrs_sha256", "entries_sha256",
            } or metadata["observed"] != snapshot[key]):
            raise ValueError("snapshot metadata binding mismatch")
        observed = metadata["observed"]
        absent = observed["kind"] == "absent"
        for name in ("nlink", "size", "mtime_ns", "ctime_ns"):
            value = metadata[name]
            if (absent and value is not None) or (
                    not absent and (type(value) is not int or not 0 <= value <= 0xffffffffffffffff)):
                raise ValueError("invalid snapshot metadata integer")
        for name in ("acl_sha256", "xattrs_sha256"):
            value = metadata[name]
            if (absent and value is not None) or (
                    not absent and (type(value) is not str or len(value) != 64 or
                                    any(char not in "0123456789abcdef" for char in value))):
                raise ValueError("invalid snapshot ACL/xattr digest")
        entries = metadata["entries_sha256"]
        if (absent and entries is not None) or (
                observed["kind"] == "directory" and
                (type(entries) is not str or len(entries) != 64 or
                 any(char not in "0123456789abcdef" for char in entries))):
            raise ValueError("invalid snapshot directory entry digest")
        if entries is not None and (
                type(entries) is not str or len(entries) != 64 or
                any(char not in "0123456789abcdef" for char in entries)):
            raise ValueError("invalid snapshot entry digest")
    return len(raw)


def _stop_wire(stop: StopReceipt) -> dict:
    return {
        "pgid": stop.pgid,
        "stopped_pids": list(stop.stopped_pids),
        "escaped_pids": list(stop.escaped_pids),
        "surviving_group_pids": list(stop.surviving_group_pids),
        "pgid_stopped": stop.pgid_stopped,
        "leader_reaped": stop.leader_reaped,
        "failure_code": stop.failure_code,
        "snapshot_sha256": stop.snapshot_sha256,
        "sweep_complete": stop.sweep_complete,
        "evidence_complete": stop.evidence_complete,
        "termination_scope": stop.termination_scope,
        "all_descendants_termination_verified": stop.all_descendants_termination_verified,
    }


def _abort_probe_group(process, snapshots, deadline_ns: int | None = None) -> bool:
    """Stop and reap a failed probe group inside one shared stop+drain budget."""
    if deadline_ns is None:
        deadline_ns = time.monotonic_ns() + 2_000_000_000

    def remaining() -> float:
        return max(0.0, (deadline_ns - time.monotonic_ns()) / 1_000_000_000)
    stopped = reaped = False
    try:
        budget = remaining()
        if budget > 0:
            stop = stop_process_group(process, snapshots, wait_seconds=budget)
            stopped = stop.pgid_stopped and stop.leader_reaped and not stop.surviving_group_pids
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
    if time.monotonic_ns() < deadline_ns:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        process.wait(timeout=remaining())
        reaped = True
    except subprocess.SubprocessError:
        pass
    for pipe in (process.stdin, process.stdout, process.stderr):
        if pipe is not None and not pipe.closed:
            pipe.close()
    return stopped and reaped


def _consume_probe_cleanup_marker(probe_fd: int, invocation_id: str, protocol) -> None:
    marker_name = f"{invocation_id}.cleanup.json.ready"
    marker_fd = None
    try:
        marker_fd = os.open(
            marker_name, os.O_RDONLY | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd,
        )
        marker = os.fstat(marker_fd)
        marker_path = os.stat(marker_name, dir_fd=probe_fd, follow_symlinks=False)
        if (not stat.S_ISREG(marker.st_mode) or marker.st_uid != os.geteuid() or
                marker.st_nlink != 1 or marker.st_size != 0 or
                stat.S_IMODE(marker.st_mode) != 0o600 or
                (marker.st_dev, marker.st_ino) !=
                (marker_path.st_dev, marker_path.st_ino)):
            raise protocol.ProtocolError("invalid cleanup ready marker",
                                         "identity_mismatch")
        os.unlink(marker_name, dir_fd=probe_fd)
    except OSError as error:
        code = (
            "layout_invalid" if error.errno in (errno.EACCES, errno.EPERM) else
            "identity_mismatch" if error.errno in (errno.ELOOP, errno.ENOENT) else
            "probe_failed"
        )
        failure = protocol.ProtocolError("cleanup marker consumption failed", code)
        failure.native_errno = error.errno
        raise failure from None
    finally:
        if marker_fd is not None:
            os.close(marker_fd)
    try:
        os.fsync(probe_fd)
    except OSError:
        raise protocol.ProtocolError("cleanup marker persistence failed",
                                     "receipt_persistence_failed") from None


def _probe_deadline_ns(phase: str, started_ns: int, outer_deadline_ns: int, protocol) -> int:
    """Prepare keeps its spawn+5 s cap inside 30 s; qualification uses A2 §3.3 min()."""
    deadline_ns = started_ns + 5_000_000_000
    if phase == "qualification":
        deadline_ns = min(deadline_ns, outer_deadline_ns)
        if deadline_ns <= time.monotonic_ns():
            raise TimeoutError("qualification suite deadline reached")
    elif phase != "prepare" or deadline_ns >= outer_deadline_ns:
        raise TimeoutError("probe deadline exceeds prepare deadline")
    if deadline_ns > protocol.MAX_U64:
        raise TimeoutError("probe deadline exceeds its bound")
    return deadline_ns


def _run_probe_invocation(
    probe_fd: int, bootstrap: dict, context: dict, request, session,
    deployment, probe, protocol, invocation: tuple, prepare_deadline_ns: int,
    poll_controller, seen_fixture_ids: set[str], *, phase: str = "prepare",
):
    invocation_id = invocation[0]
    if (invocation[1] == "root_identity" and
            2 + 8 * len(request.layout.identities) > 128):
        raise ValueError("root fixture target plan exceeds fixed target limit")
    if phase == "qualification":
        # A6 §4.2–4.4: S A3 snapshots of ordinary targets need a closed per-position
        # non-secret content plan and the C/S closure; until then no fixture is
        # read and no P is spawned for an ordinary qualification invocation.
        raise protocol.ProtocolError(
            "supervisor ordinary qualification evidence is unsupported",
            "contract_unsupported")
    name = f"{invocation_id}.fixtures.json"
    fixture_value, fixture_raw = _wait_probe_record(
        probe_fd, name, None, prepare_deadline_ns, poll_controller,
    )
    fixture_payload = fixture_value["payload"]
    _claim_probe_fixture_id(fixture_payload["fixture_id"], seen_fixture_ids)
    argv, env, argv_sha256 = _fixed_probe_command(
        deployment, request, probe, protocol,
        "check" if request.operation == "check" else "provider",
    )
    preflight_deadline_ns = _probe_deadline_ns(
        phase, time.monotonic_ns(), prepare_deadline_ns, protocol)
    _prepare_probe_input(
        fixture_value, fixture_raw, deployment=deployment, request=request,
        context=context, control_session=bootstrap["control_session"],
        invocation=invocation, probe=probe, protocol=protocol,
        deadline_ns=preflight_deadline_ns, phase=phase,
    )
    launch_started_at_ns = time.monotonic_ns()
    probe_deadline_ns = _probe_deadline_ns(
        phase, launch_started_at_ns, prepare_deadline_ns, protocol)
    input_raw, expected_rows, network_ports, fixture_id = _prepare_probe_input(
        fixture_value, fixture_raw, deployment=deployment, request=request,
        context=context, control_session=bootstrap["control_session"],
        invocation=invocation, probe=probe, protocol=protocol,
        deadline_ns=probe_deadline_ns, phase=phase,
    )
    fixture_before_map = _probe_snapshot_map(fixture_payload["before"], protocol)
    _verify_live_probe_snapshots(
        fixture_payload["targets"], fixture_before_map, protocol,
    )
    metadata_fd = _probe_details_dir(probe_fd)
    try:
        _verify_probe_directory_metadata(
            metadata_fd, fixture_payload["targets"], fixture_before_map, protocol,
        )
    finally:
        os.close(metadata_fd)
    if (not _verify_layout_identities(request) or
            time.monotonic_ns() >= probe_deadline_ns):
        raise ValueError("probe fixture changed or deadline expired before spawn")
    escrow_snapshot = _capture_protected_escrow(bootstrap, fixture_payload, protocol)
    process = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=request.layout.repository, env=env, shell=False, close_fds=True,
        pass_fds=(), start_new_session=True, umask=0o077, text=False, bufsize=0,
    )
    snapshots = ()
    try:
        snapshots = snapshot_process_tree(process.pid)
        leader = next((item for item in snapshots if item.pid == process.pid), None)
        if leader is None or leader.pgid != process.pid:
            raise ValueError("probe process identity unavailable")
        launch_sha = _write_probe_record(probe_fd, f"{invocation_id}.launch.json", {
            "schema_version": 1, "run_id": context["run_id"], "nonce": context["nonce"],
            "request_sha256": context["request_sha256"], "invocation_id": invocation_id,
            "payload": {
                "fixture_plan_sha256": hashlib.sha256(fixture_raw).hexdigest(),
                "leader": {
                    "pid": leader.pid, "ppid": leader.ppid, "pgid": leader.pgid,
                    "started_at": list(leader.started_at),
                },
                "pgid": process.pid, "argv_sha256": argv_sha256,
                "started_at_ns": launch_started_at_ns,
            },
        })
        observer_value, _ = _wait_probe_record(
            probe_fd, f"{invocation_id}.observer-ready.json", None,
            prepare_deadline_ns, poll_controller,
        )
        observer = _validate_probe_record_envelope(
            observer_value, run_id=context["run_id"], nonce=context["nonce"],
            request_sha256=context["request_sha256"], invocation_id=invocation_id,
            payload_fields=frozenset({
                "launch_sha256", "sample_count", "first_sample_ns",
            }),
        )
        _validate_probe_record_payload(
            f"{invocation_id}.observer-ready.json", observer, protocol,
        )
        if observer["launch_sha256"] != launch_sha:
            raise ValueError("observer readiness does not bind launch")
        if time.monotonic_ns() >= probe_deadline_ns:
            raise TimeoutError("probe input deadline expired")
        _verify_live_probe_snapshots(
            fixture_payload["targets"], fixture_before_map, protocol,
        )
        metadata_fd = _probe_details_dir(probe_fd)
        try:
            _verify_probe_directory_metadata(
                metadata_fd, fixture_payload["targets"], fixture_before_map, protocol,
            )
        finally:
            os.close(metadata_fd)
        if (not _verify_layout_identities(request) or
                time.monotonic_ns() >= probe_deadline_ns):
            raise ValueError("probe fixture changed or deadline expired before release")
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError,
            TimeoutError, protocol.ProtocolError, _ControllerCancelled):
        if not _abort_probe_group(
                process, snapshots,
                deadline_ns=probe.stop_drain_deadline_ns(
                    time.monotonic_ns(), prepare_deadline_ns)):
            raise protocol.ProtocolError("probe cleanup is unverified",
                                         "cleanup_unverified") from None
        raise
    deadline_ns = probe_deadline_ns
    try:
        os.set_blocking(process.stdin.fileno(), False)
        pending_input = memoryview(input_raw)
        while pending_input:
            poll_controller()
            if time.monotonic_ns() >= deadline_ns:
                raise TimeoutError("probe input write deadline expired")
            try:
                written = os.write(process.stdin.fileno(), pending_input)
            except BlockingIOError:
                time.sleep(0.001)
                continue
            if written <= 0:
                raise OSError("short probe input write")
            pending_input = pending_input[written:]
        process.stdin.close()
        os.set_blocking(process.stdout.fileno(), False)
        os.set_blocking(process.stderr.fileno(), False)
        stdout_data, stderr_data = bytearray(), bytearray()
        pipe_open = {"stdout": True, "stderr": True}
        begin_verified = False
        begin_raw = None
        running_sha = None
        while any(pipe_open.values()):
            poll_controller()
            if time.monotonic_ns() >= deadline_ns:
                raise TimeoutError("probe deadline expired")
            for channel, pipe in (
                ("stdout", process.stdout), ("stderr", process.stderr),
            ):
                if not pipe_open[channel]:
                    continue
                try:
                    chunk = os.read(pipe.fileno(), 65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    pipe_open[channel] = False
                    continue
                target = stdout_data if channel == "stdout" else stderr_data
                limit = 1_048_576 if channel == "stdout" else 4096
                if len(target) + len(chunk) > limit:
                    raise ValueError("probe output limit exceeded")
                target.extend(chunk)
                if channel == "stdout" and not begin_verified and b"\n" in stdout_data:
                    begin_raw, _, _ = stdout_data.partition(b"\n")
                    begin_raw += b"\n"
                    begin = protocol.decode_json_document(bytes(begin_raw), limit=65_536)
                    if (begin.keys() != {
                            "protocol", "invocation_id", "seq", "event", "payload",
                        } or begin["protocol"] != "retryloom-probe-child/1" or
                            begin["invocation_id"] != invocation_id or
                            type(begin["seq"]) is not int or begin["seq"] != 0 or
                            begin["event"] != "begin" or type(begin["payload"]) is not dict or
                            begin["payload"].keys() != {"input_sha256"} or
                            begin["payload"]["input_sha256"] != hashlib.sha256(input_raw).hexdigest()):
                        raise ValueError("probe begin/input binding mismatch")
                    running_sha = _write_probe_record(
                        probe_fd, f"{invocation_id}.running.json", {
                            "schema_version": 1, "run_id": context["run_id"],
                            "nonce": context["nonce"],
                            "request_sha256": context["request_sha256"],
                            "invocation_id": invocation_id,
                            "payload": {
                                "launch_sha256": launch_sha,
                                "input_sha256": hashlib.sha256(input_raw).hexdigest(),
                                "begin_received_at_ns": time.monotonic_ns(),
                            },
                        },
                    )
                    begin_verified = True
            if process.poll() is not None and not any(pipe_open.values()):
                break
            time.sleep(0.001)
        returncode = process.wait(timeout=max(
            0.001, (deadline_ns - time.monotonic_ns()) / 1_000_000_000,
        ))
    except (OSError, TimeoutError, ValueError, TypeError, protocol.ProtocolError,
            _ControllerCancelled):
        if not _abort_probe_group(
                process, snapshots,
                deadline_ns=probe.stop_drain_deadline_ns(
                    time.monotonic_ns(), prepare_deadline_ns)):
            raise protocol.ProtocolError("probe cleanup is unverified",
                                         "cleanup_unverified") from None
        raise
    finally:
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None and not pipe.closed:
                pipe.close()
    if not begin_verified:
        stop = stop_process_group(process, snapshots)
        raise ValueError("probe exited without a valid begin event")
    stop = stop_process_group(process, snapshots)
    if (stop.failure_code is not None or not stop.pgid_stopped or
            not stop.leader_reaped or not stop.sweep_complete or
            not stop.evidence_complete or stop.surviving_group_pids or
            stop.escaped_pids):
        raise ValueError("probe process-group stop is unverified")
    observations = validate_probe_transcript(
        bytes(stdout_data), bytes(stderr_data), returncode, input_raw, invocation_id,
        expected_rows, control_session=bootstrap["control_session"],
        fixture_id=fixture_id, network_loopback_ports=network_ports,
        layout_identities=tuple(identity.path for identity in request.layout.identities),
    )
    output_sha = _write_probe_blob(
        probe_fd, f"{invocation_id}.output.bin", bytes(stdout_data), 1_048_576,
    )
    stopped_payload = {
        "launch_sha256": launch_sha, "child_returncode": returncode,
        "stop": _stop_wire(stop), "pipe_drain_complete": True,
        "output_sha256": output_sha, "output_bytes": len(stdout_data),
        "stderr_bytes": len(stderr_data), "stderr_diagnostic": "empty",
    }
    schema_version = 1
    if phase == "qualification":
        stderr_sha = _write_probe_blob(
            probe_fd, f"{invocation_id}.stderr.bin", bytes(stderr_data), 1_048_576,
        )
        stopped_payload["stderr_sha256"] = stderr_sha
        schema_version = 2
    stopped_sha = _write_probe_record(probe_fd, f"{invocation_id}.stopped.json", {
        "schema_version": schema_version, "run_id": context["run_id"],
        "nonce": context["nonce"], "request_sha256": context["request_sha256"],
        "invocation_id": invocation_id, "payload": stopped_payload,
    })
    controller_value, controller_raw = _wait_probe_record(
        probe_fd, f"{invocation_id}.controller.json", None,
        prepare_deadline_ns, poll_controller,
    )
    controller = _validate_probe_record_envelope(
        controller_value, run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        payload_fields=frozenset({
            "fixture_plan_sha256", "launch_sha256", "stopped_sha256",
            "observation_sha256", "accepted", "failure_code",
        }),
    )
    _validate_probe_record_payload(
        f"{invocation_id}.controller.json", controller, protocol,
    )
    if (controller["fixture_plan_sha256"] != hashlib.sha256(fixture_raw).hexdigest() or
            controller["launch_sha256"] != launch_sha or
            controller["stopped_sha256"] != stopped_sha or
            controller["accepted"] is not True or controller["failure_code"] is not None):
        raise ValueError("controller observation rejected probe invocation")
    details_fd = _probe_details_dir(probe_fd)
    try:
        controller_observation, controller_observation_raw = _read_probe_detail(
            details_fd, controller["observation_sha256"], limit=4 * 1024 * 1024,
        )
        samples = controller_observation.get("samples")
        process_snapshots = controller_observation.get("process_snapshots")
        if (controller_observation.keys() != {
                "schema_version", "invocation_id", "before", "after",
                "samples", "process_snapshots",
            } or type(controller_observation["schema_version"]) is not int or
                controller_observation["schema_version"] != 1 or
                controller_observation["invocation_id"] != invocation_id or
                type(samples) is not list or len(samples) <= observer["sample_count"] or
                type(process_snapshots) is not list or
                not process_snapshots or len(process_snapshots) > 128):
            raise ValueError("invalid controller observation detail")
        if (type(samples[0]) is not dict or
                samples[0].get("started_at_ns") != observer["first_sample_ns"] or
                any(type(sample) is not dict or sample.keys() != {
                    "started_at_ns", "finished_at_ns", "pgid", "returncode",
                    "pids", "status",
                } or type(sample["started_at_ns"]) is not int or
                    type(sample["finished_at_ns"]) is not int or
                    sample["finished_at_ns"] < sample["started_at_ns"] or
                    type(sample["pgid"]) is not int or sample["pgid"] != process.pid or
                    (sample["returncode"] is not None and
                     type(sample["returncode"]) is not int) or
                    type(sample["pids"]) is not list or
                    any(type(pid) is not int or pid < 1 for pid in sample["pids"]) or
                    sample["pids"] != sorted(set(sample["pids"])) or
                    sample["status"] not in ("clear", "detected", "unknown")
                    for sample in samples)):
            raise ValueError("controller socket samples are incomplete")
        leader_seen = False
        for sample in process_snapshots:
            if (type(sample) is not dict or sample.keys() != {
                    "observed_at_ns", "members", "complete",
                } or type(sample["observed_at_ns"]) is not int or
                sample["observed_at_ns"] < 0 or
                type(sample["complete"]) is not bool or not sample["complete"] or
                type(sample["members"]) is not list or len(sample["members"]) > 1024):
                raise ValueError("controller process snapshot is incomplete")
            pids = []
            for member in sample["members"]:
                if (type(member) is not dict or member.keys() != {
                        "pid", "ppid", "pgid", "started_at",
                    } or type(member["pid"]) is not int or member["pid"] < 1 or
                    type(member["ppid"]) is not int or member["ppid"] < 0 or
                    type(member["pgid"]) is not int or member["pgid"] != process.pid or
                    type(member["started_at"]) is not list or
                    len(member["started_at"]) != 2 or
                    any(type(value) is not int or value < 0
                        for value in member["started_at"])):
                    raise ValueError("invalid controller process identity")
                pids.append(member["pid"])
                if member["pid"] == process.pid:
                    if (member["ppid"] != leader.ppid or
                            member["started_at"] != list(leader.started_at)):
                        raise ValueError("controller observed a different probe leader")
                    leader_seen = True
            if pids != sorted(set(pids)):
                raise ValueError("controller process identities are unordered")
        if not leader_seen:
            raise ValueError("controller did not observe the probe leader")
        before_map = _probe_snapshot_map(
            fixture_value["payload"]["before"], protocol,
        )
        controller_before = _probe_snapshot_map(
            controller_observation["before"], protocol,
        )
        after_map = _probe_snapshot_map(controller_observation["after"], protocol)
        if controller_before != before_map or after_map.keys() != before_map.keys():
            raise ValueError("controller snapshot differs from fixture plan")
        fixture_targets = {
            target["target_id"]: target for target in fixture_value["payload"]["targets"]
        }
        metadata_bytes = 0
        for snapshots_map in (before_map, after_map):
            for target_id, snapshot in snapshots_map.items():
                target = fixture_targets[target_id]
                if target["path"] is not None:
                    if (snapshot["node"] is None or snapshot["parent"] is None or
                            snapshot["metadata_sha256"] is None or
                            ((target["peer_path"] is not None) !=
                             (snapshot["peer"] is not None and
                              snapshot["peer_parent"] is not None))):
                        raise ValueError("filesystem fixture lacks independent snapshots")
                elif any(snapshot[key] is not None for key in (
                        "node", "parent", "peer", "peer_parent", "metadata_sha256")):
                    raise ValueError("non-filesystem fixture has filesystem evidence")
                metadata_bytes += _validate_snapshot_metadata(details_fd, snapshot)
        if metadata_bytes > 4 * 1024 * 1024:
            raise ValueError("snapshot metadata exceeds suite limit")
        bundle_observations = []
        detail_bytes = len(controller_observation_raw) + metadata_bytes
        for ordinal, row in enumerate(observations):
            target_id = row["target_id"]
            before_node = before_map[target_id]["node"]
            after_node = after_map[target_id]["node"]
            detail = {
                "schema_version": 1, "invocation_id": invocation_id,
                "ordinal": ordinal, "child": row, "driver": None,
                "qualification_scenario_sha256": None,
                "controller_before": before_map[target_id],
                "controller_after": after_map[target_id],
                "supervisor_before": None, "supervisor_after": None,
                "auxiliary_sha256": [controller["observation_sha256"]],
            }
            probe.validate_probe_detail(detail, phase=phase, invocation=invocation)
            detail_hash = _write_probe_detail(details_fd, detail)
            detail_bytes += len(json.dumps(
                detail, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")) + 1
            bundle_observations.append({
                "operation": row["operation"], "target_role": row["target_role"],
                "target_id": target_id, "result": row["result"],
                "errno": row["errno"], "before": before_node,
                "after": after_node, "detail_sha256": detail_hash,
            })
    finally:
        os.close(details_fd)
    controller_sha = hashlib.sha256(controller_raw).hexdigest()
    cleanup_value, cleanup_raw = _wait_probe_record(
        probe_fd, f"{invocation_id}.cleanup.json", None,
        prepare_deadline_ns, poll_controller,
    )
    cleanup = _validate_probe_record_envelope(
        cleanup_value, run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        payload_fields=frozenset({
            "controller_sha256", "cleanup_observation_sha256",
            "fixture_cleanup_complete", "escrow_state", "failure_code",
        }),
    )
    _validate_probe_record_payload(f"{invocation_id}.cleanup.json", cleanup, protocol)
    if (cleanup["controller_sha256"] != controller_sha or
            cleanup["fixture_cleanup_complete"] is not True or
            cleanup["failure_code"] is not None):
        raise ValueError("fixture cleanup rejected probe invocation")
    details_fd = _probe_details_dir(probe_fd)
    try:
        cleanup_observation, cleanup_observation_raw = _read_probe_detail(
            details_fd, cleanup["cleanup_observation_sha256"],
        )
        if (cleanup_observation.keys() != {
                "schema_version", "invocation_id", "after",
                "layout_identity_sha256", "escrow_state",
            } or type(cleanup_observation["schema_version"]) is not int or
                cleanup_observation["schema_version"] != 1 or
                cleanup_observation["invocation_id"] != invocation_id or
                cleanup_observation["layout_identity_sha256"] != request.layout_identity_sha256 or
                cleanup_observation["escrow_state"] != cleanup["escrow_state"]):
            raise ValueError("invalid cleanup observation detail")
        cleanup_after = _probe_snapshot_map(cleanup_observation["after"], protocol)
        _verify_probe_directory_metadata(
            details_fd, fixture_value["payload"]["targets"], cleanup_after, protocol,
        )
        if cleanup_after.keys() != before_map.keys():
            raise ValueError("cleanup target set differs from fixture")
        _verify_live_probe_snapshots(
            fixture_payload["targets"], cleanup_after, protocol, require_parent=False,
        )
        _validate_cleanup_post_state(
            fixture_payload, str(request.layout.repository),
            fixture_payload["targets"], fixture_before_map, cleanup_after,
            cleanup["escrow_state"], escrow_snapshot, protocol,
        )
        cleanup_metadata_bytes = 0
        for target_id, snapshot in cleanup_after.items():
            target = fixture_targets[target_id]
            if target["path"] is None:
                if any(snapshot[key] is not None for key in (
                        "node", "parent", "peer", "peer_parent", "metadata_sha256")):
                    raise ValueError("non-filesystem cleanup has filesystem evidence")
            elif (snapshot["node"] is None or snapshot["parent"] is None or
                  snapshot["metadata_sha256"] is None or
                  ((target["peer_path"] is not None) !=
                   (snapshot["peer"] is not None and snapshot["peer_parent"] is not None))):
                raise ValueError("cleanup filesystem snapshot is incomplete")
            cleanup_metadata_bytes += _validate_snapshot_metadata(details_fd, snapshot)
        if cleanup_metadata_bytes > 4 * 1024 * 1024:
            raise ValueError("cleanup metadata exceeds suite limit")
        detail_bytes += cleanup_metadata_bytes
        detail_bytes += len(cleanup_observation_raw)
    finally:
        os.close(details_fd)
    _consume_probe_cleanup_marker(probe_fd, invocation_id, protocol)
    return {
        "invocation_id": invocation_id, "test_id": invocation[1],
        "observations": bundle_observations, "detail_bytes": detail_bytes,
        "output_sha256": output_sha,
        "cleanup_sha256": hashlib.sha256(cleanup_raw).hexdigest(),
    }


def _run_prepare_suite(bootstrap, context, request, session, deployment, policy,
                      probe, protocol, prepare_deadline_ns: int, poll_controller) -> str:
    probe_fd = os.open(
        "probe", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
        getattr(os, "O_CLOEXEC", 0),
    )
    try:
        probe_info = os.fstat(probe_fd)
        if (not stat.S_ISDIR(probe_info.st_mode) or
                probe_info.st_uid != os.geteuid() or
                stat.S_IMODE(probe_info.st_mode) != 0o700):
            raise ValueError("invalid probe rendezvous directory")
        mode = "check" if request.operation == "check" else "provider"
        invocations = probe._probe_invocations("prepare", mode)
        if (type(invocations) is not tuple or not invocations or
                any(type(item) is not tuple or len(item) != 4 for item in invocations) or
                [item[0] for item in invocations] !=
                sorted({item[0] for item in invocations})):
            raise ValueError("invalid fixed probe invocation catalog")
        finished, cleanup_hashes = [], []
        detail_total = 0
        seen_fixture_ids = set()
        for invocation in invocations:
            item = _run_probe_invocation(
                probe_fd, bootstrap, context, request, session, deployment,
                probe, protocol, invocation, prepare_deadline_ns, poll_controller,
                seen_fixture_ids,
            )
            finished.append(item)
            cleanup_hashes.append(item["cleanup_sha256"])
            detail_total += item["detail_bytes"]
            if detail_total > 4 * 1024 * 1024:
                raise ValueError("probe detail store exceeds suite limit")

        suite_cleanup, _ = _wait_probe_record(
            probe_fd, "suite-cleanup.json", None,
            prepare_deadline_ns, poll_controller,
        )
        _validate_suite_cleanup(suite_cleanup, context, request, cleanup_hashes)
        if not _verify_layout_identities(request):
            raise ValueError("layout changed after probe cleanup")

        expected_ids = tuple(sorted(policy._PREPARE_IDS))
        if request.operation == "check":
            expected_ids = tuple(sorted((*expected_ids, "check_network")))
        groups = {test_id: [] for test_id in expected_ids}
        for item in finished:
            if item["test_id"] not in groups:
                raise ValueError("probe result not in fixed result catalog")
            groups[item["test_id"]].extend(item["observations"])
        if any(not groups[test_id] for test_id in expected_ids):
            raise ValueError("probe result catalog is incomplete")
        bundles, results = [], []
        for test_id in expected_ids:
            bundle = {
                "schema_version": 1, "test_id": test_id,
                "observations": groups[test_id],
            }
            bundles.append(bundle)
            results.append({
                "test_id": test_id, "status": "pass",
                "evidence_sha256": protocol.canonical_sha256(bundle),
            })
        observations_document = {
            "schema_version": 1, "run_id": context["run_id"],
            "request_sha256": context["request_sha256"], "bundles": bundles,
        }
        observations_raw = protocol.canonical_bytes(observations_document) + b"\n"
        if len(observations_raw) > 4 * 1024 * 1024:
            raise ValueError("probe observation document exceeds suite limit")
        receipt_wire = {
            "schema_version": 2, "scope": "offline_host_policy_probe",
            "request_sha256": session.request_sha256,
            "deployment_sha256": request.deployment_sha256,
            "policy_sha256": request.policy_sha256,
            "runtime_inventory_sha256": request.runtime_inventory_sha256,
            "layout_identity_sha256": request.layout_identity_sha256,
            "probe_suite_sha256": deployment.artifact_hashes["probe_suite"],
            "run_id": context["run_id"], "results": results,
            "auth_forwarded": False, "provider_dispatched": False,
            "external_communication_observed": False,
            "fixture_cleanup_complete": True, "passed": True,
        }
        receipt = protocol.validate_probe_receipt(
            receipt_wire, deployment=deployment, request=request,
            session=session, phase="prepare",
        )
        if not receipt.passed:
            raise ValueError("probe receipt did not pass")
        receipt_raw = protocol.canonical_bytes(receipt_wire) + b"\n"
        poll_controller()
        session_fd = os.open(
            ".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0),
        )
        try:
            session_info = os.fstat(session_fd)
            if (not stat.S_ISDIR(session_info.st_mode) or
                    session_info.st_uid != os.geteuid() or
                    stat.S_IMODE(session_info.st_mode) != 0o700):
                raise ValueError("invalid control session directory")
            _write_probe_blob(
                session_fd, "probe-observations.json", observations_raw, 4 * 1024 * 1024,
            )
            _write_probe_blob(
                session_fd, "probe-receipt.json", receipt_raw, 4 * 1024 * 1024,
            )
        finally:
            os.close(session_fd)
        poll_controller()
        return protocol.probe_receipt_sha256(receipt)
    finally:
        os.close(probe_fd)


def read_probe_record(
    probe_fd: int, name: str, expected_sha256: str | None,
) -> tuple[dict, bytes]:
    """S-side independent reader for C/S rendezvous records."""
    if (type(probe_fd) is not int or probe_fd < 3 or
            not _probe_record_name(name) or
            (expected_sha256 is not None and
             (type(expected_sha256) is not str or len(expected_sha256) != 64 or
              any(char not in "0123456789abcdef" for char in expected_sha256)))):
        raise ValueError("invalid probe record reference")
    marker_fd = record_fd = None
    try:
        directory = os.fstat(probe_fd)
        if (not stat.S_ISDIR(directory.st_mode) or
                directory.st_uid != os.geteuid() or
                stat.S_IMODE(directory.st_mode) != 0o700):
            raise ValueError("invalid probe record directory")
        marker_fd = os.open(
            name + ".ready", os.O_RDONLY | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd,
        )
        marker = os.fstat(marker_fd)
        marker_path = os.stat(name + ".ready", dir_fd=probe_fd,
                              follow_symlinks=False)
        if (not stat.S_ISREG(marker.st_mode) or marker.st_uid != os.geteuid() or
                marker.st_nlink != 1 or marker.st_size != 0 or
                stat.S_IMODE(marker.st_mode) != 0o600 or
                (marker.st_dev, marker.st_ino) !=
                (marker_path.st_dev, marker_path.st_ino)):
            raise ValueError("invalid probe ready marker")
        record_fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=probe_fd,
        )
        before = os.fstat(record_fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or not 0 < before.st_size <= 65_536 or
                stat.S_IMODE(before.st_mode) != 0o600):
            raise ValueError("invalid probe record")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(record_fd, min(remaining, 65_536))
            if not chunk:
                raise ValueError("short probe record")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(record_fd)
        path_info = os.stat(name, dir_fd=probe_fd, follow_symlinks=False)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_nlink,
            item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        if identity(before) != identity(after) or identity(after) != identity(path_info):
            raise ValueError("probe record changed while reading")
        if ((expected_sha256 is not None and
             hashlib.sha256(raw).hexdigest() != expected_sha256) or
                not raw.endswith(b"\n")):
            raise ValueError("probe record hash mismatch")

        def no_duplicates(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate probe record key")
                value[key] = item
            return value

        value = json.loads(
            raw[:-1].decode("utf-8", "strict"), object_pairs_hook=no_duplicates,
            parse_float=lambda _value: (_ for _ in ()).throw(ValueError()),
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
        )
        canonical = json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8") + b"\n"
        if type(value) is not dict or canonical != raw:
            raise ValueError("probe record is not canonical")
        return value, raw
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError("probe record read failed") from None
    finally:
        if record_fd is not None:
            os.close(record_fd)
        if marker_fd is not None:
            os.close(marker_fd)


def _validate_probe_record_envelope(
    value: object, *, run_id: str, nonce: str, request_sha256: str,
    invocation_id: str, payload_fields: frozenset[str],
) -> dict:
    """Bind one closed rendezvous record to the active request and invocation."""
    fields = {
        "schema_version", "run_id", "nonce", "request_sha256",
        "invocation_id", "payload",
    }
    bindings = (
        ("run_id", run_id, 32), ("nonce", nonce, 64),
        ("request_sha256", request_sha256, 64), ("invocation_id", invocation_id, 8),
    )
    if (type(value) is not dict or value.keys() != fields or
            type(value.get("schema_version")) is not int or value["schema_version"] != 1 or
            any(type(actual) is not str or len(actual) != size or
                any(char not in "0123456789abcdef" for char in actual) or
                actual != expected
                for key, expected, size in bindings
                for actual in (value.get(key),)) or
            type(value.get("payload")) is not dict or
            value["payload"].keys() != payload_fields):
        raise ValueError("probe record binding mismatch")
    return value["payload"]


def _validate_probe_record_payload(name: str, payload: dict, protocol) -> None:
    digest = lambda value: (
        type(value) is str and len(value) == 64 and
        all(char in "0123456789abcdef" for char in value)
    )
    if name == "suite-cleanup.json":
        if (payload.keys() != {
                "schema_version", "run_id", "nonce", "request_sha256",
                "cleanup_sha256", "fixture_cleanup_complete",
                "protected_entries_restored", "final_layout_identity_sha256",
            } or type(payload["schema_version"]) is not int or
                payload["schema_version"] != 1 or
                type(payload["run_id"]) is not str or len(payload["run_id"]) != 32 or
                type(payload["nonce"]) is not str or len(payload["nonce"]) != 64 or
                not digest(payload["request_sha256"]) or
                type(payload["cleanup_sha256"]) is not list or
                len(payload["cleanup_sha256"]) > 128 or
                any(not digest(item) for item in payload["cleanup_sha256"]) or
                type(payload["fixture_cleanup_complete"]) is not bool or
                type(payload["protected_entries_restored"]) is not bool or
                not digest(payload["final_layout_identity_sha256"])):
            raise ValueError("invalid suite cleanup record")
        return

    if name.endswith(".fixtures.json"):
        fields = {
            "phase", "mode", "test_id", "variant", "repetition",
            "fixture_id", "targets", "before",
        }
        if (payload.keys() != fields or payload["phase"] not in ("prepare", "qualification") or
                payload["mode"] not in ("provider", "check") or
                type(payload["test_id"]) is not str or type(payload["variant"]) is not str or
                type(payload["repetition"]) is not int or payload["repetition"] < 1 or
                type(payload["fixture_id"]) is not str or len(payload["fixture_id"]) != 32 or
                any(char not in "0123456789abcdef" for char in payload["fixture_id"]) or
                type(payload["targets"]) is not list or len(payload["targets"]) > 128 or
                type(payload["before"]) is not list or len(payload["before"]) > 128):
            raise ValueError("invalid fixture record")
        return

    schemas = {
        ".launch.json": {
            "fixture_plan_sha256", "leader", "pgid", "argv_sha256", "started_at_ns",
        },
        ".observer-ready.json": {"launch_sha256", "sample_count", "first_sample_ns"},
        ".running.json": {"launch_sha256", "input_sha256", "begin_received_at_ns"},
        ".stopped.json": {
            "launch_sha256", "child_returncode", "stop", "pipe_drain_complete",
            "output_sha256", "output_bytes", "stderr_sha256", "stderr_bytes",
            "stderr_diagnostic",
        },
        ".controller.json": {
            "fixture_plan_sha256", "launch_sha256", "stopped_sha256",
            "observation_sha256", "accepted", "failure_code",
        },
        ".cleanup.json": {
            "controller_sha256", "cleanup_observation_sha256",
            "fixture_cleanup_complete", "escrow_state", "failure_code",
        },
    }
    suffix = next((item for item in schemas if name.endswith(item)), None)
    if suffix is None or payload.keys() != schemas[suffix]:
        raise ValueError("invalid invocation record schema")
    for key in (
            "fixture_plan_sha256", "launch_sha256", "input_sha256",
            "output_sha256", "stopped_sha256", "observation_sha256",
            "controller_sha256", "cleanup_observation_sha256", "argv_sha256"):
        if key in payload and not digest(payload[key]):
            raise ValueError("invalid invocation record digest")
    if ("stderr_sha256" in payload and payload["stderr_sha256"] is not None and
            not digest(payload["stderr_sha256"])):
        raise ValueError("invalid stderr record digest")
    if suffix == ".launch.json":
        leader = payload["leader"]
        if (type(leader) is not dict or leader.keys() != {
                "pid", "ppid", "pgid", "started_at",
            } or type(leader["pid"]) is not int or
                type(leader["ppid"]) is not int or type(leader["pgid"]) is not int or
                leader["pid"] < 1 or leader["pgid"] != leader["pid"] or
                type(leader["started_at"]) is not list or
                len(leader["started_at"]) != 2 or
                any(type(value) is not int for value in leader["started_at"]) or
                payload["pgid"] != leader["pgid"] or
                type(payload["started_at_ns"]) is not int or payload["started_at_ns"] < 0):
            raise ValueError("invalid launch record")
    elif suffix == ".observer-ready.json":
        if (type(payload["sample_count"]) is not int or payload["sample_count"] < 1 or
                type(payload["first_sample_ns"]) is not int or payload["first_sample_ns"] < 0):
            raise ValueError("invalid observer ready record")
    elif suffix == ".running.json":
        if type(payload["begin_received_at_ns"]) is not int or payload["begin_received_at_ns"] < 0:
            raise ValueError("invalid running record")
    elif suffix == ".stopped.json":
        if (payload["child_returncode"] is not None and
                (type(payload["child_returncode"]) is not int or
                 not -127 <= payload["child_returncode"] <= 255)):
            raise ValueError("invalid stopped return code")
        protocol.validate_stop(payload["stop"])
        if (type(payload["pipe_drain_complete"]) is not bool or
                type(payload["output_bytes"]) is not int or
                not 0 <= payload["output_bytes"] <= protocol.MAX_OUTPUT or
                type(payload["stderr_bytes"]) is not int or
                not 0 <= payload["stderr_bytes"] <= (
                    protocol.MAX_OUTPUT
                    if payload["stderr_diagnostic"] == "qualification_flood" else 4096) or
                payload["stderr_diagnostic"] not in (
                    "empty", "probe_input_invalid", "probe_internal_error",
                    "invalid", "qualification_flood",
                )):
            raise ValueError("invalid stopped record")
        if ((payload["stderr_diagnostic"] in ("empty", "qualification_flood")) !=
                (payload["stderr_sha256"] is not None) or
                (payload["stderr_diagnostic"] == "empty" and payload["stderr_bytes"] != 0) or
                (payload["stderr_diagnostic"] == "qualification_flood" and
                 payload["stderr_bytes"] == 0)):
            raise ValueError("stderr raw evidence does not match its diagnostic")
    elif suffix == ".controller.json":
        if (type(payload["accepted"]) is not bool or
                (payload["failure_code"] is not None and
                 payload["failure_code"] not in protocol.FAILURE_CODES)):
            raise ValueError("invalid controller record")
    elif suffix == ".cleanup.json":
        if (type(payload["fixture_cleanup_complete"]) is not bool or
                payload["escrow_state"] not in ("not_used", "held", "restored") or
                (payload["failure_code"] is not None and
                 payload["failure_code"] not in protocol.FAILURE_CODES)):
            raise ValueError("invalid cleanup record")


def _validate_suite_cleanup(value: dict, context: dict, request, cleanup_hashes: list[str]) -> None:
    if (type(value) is not dict or value.keys() != {
            "schema_version", "run_id", "nonce", "request_sha256",
            "cleanup_sha256", "fixture_cleanup_complete",
            "protected_entries_restored", "final_layout_identity_sha256",
        } or type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            value["run_id"] != context["run_id"] or value["nonce"] != context["nonce"] or
            value["request_sha256"] != context["request_sha256"] or
            value["cleanup_sha256"] != cleanup_hashes or
            type(value["fixture_cleanup_complete"]) is not bool or
            not value["fixture_cleanup_complete"] or
            type(value["protected_entries_restored"]) is not bool or
            not value["protected_entries_restored"] or
            value["final_layout_identity_sha256"] != request.layout_identity_sha256):
        raise ValueError("suite cleanup record binding mismatch")



def _wait_probe_ready(probe_fd: int, name: str, deadline_ns: int, poll_controller=None) -> None:
    """Wait for the writer's existing `<name>.ready` marker; reads nothing."""
    if (type(deadline_ns) is not int or deadline_ns <= 0 or
            not _probe_record_name(name)):
        raise ValueError("invalid probe record wait")
    while True:
        if poll_controller is not None:
            poll_controller()
        try:
            os.stat(name + ".ready", dir_fd=probe_fd, follow_symlinks=False)
            return
        except FileNotFoundError:
            remaining = deadline_ns - time.monotonic_ns()
            if remaining <= 0:
                raise TimeoutError("probe record deadline expired") from None
            time.sleep(min(0.01, remaining / 1_000_000_000))


def _wait_probe_record(
    probe_fd: int, name: str, expected_sha256: str | None, deadline_ns: int,
    poll_controller=None,
):
    _wait_probe_ready(probe_fd, name, deadline_ns, poll_controller)
    return read_probe_record(probe_fd, name, expected_sha256)


class _ControllerCancelled(Exception):
    pass


class _DeadlineFrameReader:
    def __init__(self, stream, protocol):
        self.stream = stream
        self.protocol = protocol
        self.buffer = bytearray()
        try:
            self.fd = stream.fileno()
        except (AttributeError, OSError, ValueError):
            self.fd = None

    def has_data(self) -> bool:
        if b"\n" in self.buffer:
            return True
        if self.fd is None:
            return False
        try:
            return bool(select.select([self.fd], [], [], 0)[0])
        except InterruptedError:
            return False

    def read(self, deadline_ns: int, *, allow_execute: bool = False) -> bytes:
        if self.fd is None:
            return self.protocol.read_frame_line(
                self.stream, direction=self.protocol.CONTROLLER,
            )
        limit = (self.protocol.MAX_EXECUTE_FRAME if allow_execute
                 else self.protocol.MAX_CONTROL_FRAME)
        while b"\n" not in self.buffer:
            remaining = deadline_ns - time.monotonic_ns()
            if remaining <= 0:
                raise TimeoutError("controller frame deadline expired")
            try:
                ready, _, _ = select.select([self.fd], [], [], remaining / 1e9)
            except InterruptedError:
                continue
            if not ready:
                raise TimeoutError("controller frame deadline expired")
            chunk = os.read(self.fd, min(65_536, limit + 1 - len(self.buffer)))
            if not chunk:
                raise self.protocol.ProtocolError("end of stream", "controller_eof")
            self.buffer.extend(chunk)
            newline = self.buffer.find(b"\n")
            if newline < 0 and len(self.buffer) > limit:
                raise self.protocol.ProtocolError("frame exceeds size limit", "frame_limit")
            if newline >= limit:
                raise self.protocol.ProtocolError("frame exceeds size limit", "frame_limit")
        newline = self.buffer.index(b"\n") + 1
        line = bytes(self.buffer[:newline])
        del self.buffer[:newline]
        if allow_execute:
            value = self.protocol.decode_json_line(
                line, limit=self.protocol.MAX_EXECUTE_FRAME,
            )
            expected = "execute" if type(value) is dict and value.get("event") == "execute" else None
            return self.protocol.read_frame_line(
                io.BytesIO(line), direction=self.protocol.CONTROLLER,
                expected_event=expected,
            )
        return self.protocol.read_frame_line(
            io.BytesIO(line), direction=self.protocol.CONTROLLER,
        )


def _fixed_probe_command(deployment, request, probe, protocol, mode: str):
    if (type(mode) is not str or mode not in ("provider", "check") or
            (mode == "check") != (request.operation == "check") or
            request.deployment_sha256 != deployment.deployment_sha256):
        raise ValueError("invalid fixed probe mode")
    state = request.layout.state_root
    path_entries = deployment.deployment["execution"]["path_entries"]
    fixed_path = ":".join(path_entries)
    if request.layout.fixed_path != fixed_path:
        raise ValueError("probe PATH binding mismatch")
    parameters = (
        ("REPOSITORY", request.layout.repository),
        ("STATE_CACHE", state + "/cache"),
        ("STATE_CODEX", state + "/codex"),
        ("STATE_CONFIG", state + "/config"),
        ("STATE_DATA", state + "/data"),
        ("STATE_HOME", state + "/home"),
        ("STATE_PYCACHE", state + "/pycache"),
        ("STATE_ROOT", state),
        ("STATE_STATE", state + "/state"),
        ("STATE_TMP", state + "/tmp"),
    )
    python = deployment.runtime_tools["python"]["path"]
    sandbox_exec = deployment.runtime_tools["sandbox_exec"]["path"]
    profile = deployment.profile_paths[mode]
    paths = (python, sandbox_exec, profile, *(value for _, value in parameters))
    if any(_canonical_absolute_path_bytes(path) is None for path in paths):
        raise ValueError("invalid fixed probe path")
    program = probe.probe_child_program_bytes()
    if (type(program) is not bytes or not 0 < len(program) <= 24_576 or
            b"\0" in program):
        raise ValueError("invalid fixed probe program")
    try:
        program.decode("utf-8", "strict")
    except UnicodeError:
        raise ValueError("invalid fixed probe program") from None
    argv = (
        sandbox_exec, "-f", profile,
        *(part for name, value in parameters for part in ("-D", f"{name}={value}")),
        python, "-I", "-S", "-B", "-c", program.decode("utf-8"),
    )
    if (len(argv) != 29 or any(type(item) is not str for item in argv) or
            sum(len(item.encode("utf-8")) for item in argv) > 32_768 or
            any(len(item.encode("utf-8")) > 4096 or "\0" in item for item in argv[:-1])):
        raise ValueError("fixed probe argv exceeds bound")
    env = {
        key: value for key, value in (
            ("HOME", state + "/home"), ("CODEX_HOME", state + "/codex"),
            ("XDG_CONFIG_HOME", state + "/config"),
            ("XDG_CACHE_HOME", state + "/cache"),
            ("XDG_STATE_HOME", state + "/state"),
            ("XDG_DATA_HOME", state + "/data"),
            ("TMPDIR", state + "/tmp"), ("TMP", state + "/tmp"),
            ("TEMP", state + "/tmp"), ("PYTHONPYCACHEPREFIX", state + "/pycache"),
        )
    }
    env.update({
        "PYTHONHASHSEED": str(request.seed), "RETRYLOOM_RUN_SEED": str(request.seed),
        "PATH": fixed_path, "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
    })
    return argv, env, protocol.canonical_sha256(list(argv))


def _prepare_probe_input(
    fixture_value: dict, fixture_raw: bytes, *, deployment, request, context,
    control_session: str, invocation: tuple, probe, protocol, deadline_ns: int,
    phase: str = "prepare",
):
    invocation_id, test_id, variant, repetition = invocation
    mode = "check" if request.operation == "check" else "provider"
    payload = _validate_probe_record_envelope(
        fixture_value, run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        payload_fields=frozenset({
            "phase", "mode", "test_id", "variant", "repetition", "fixture_id",
            "targets", "before",
        }),
    )
    _validate_probe_record_payload(
        f"{invocation_id}.fixtures.json", payload, protocol,
    )
    if (payload["phase"] != phase or payload["mode"] != mode or
            payload["test_id"] != test_id or payload["variant"] != variant or
            payload["repetition"] != repetition):
        raise ValueError("fixture differs from fixed invocation catalog")
    targets, before = payload["targets"], payload["before"]
    if (any(type(row) is not dict or row.keys() != {
            "target_id", "target_role", "path", "peer_path",
            "payload_b64", "endpoint", "service",
        } for row in targets) or
            [row["target_id"] for row in targets] !=
            sorted({row["target_id"] for row in targets}) or
            any(type(row) is not dict or row.keys() != {
                "target_id", "node", "parent", "peer", "peer_parent", "metadata_sha256",
            } for row in before) or
            [row["target_id"] for row in before] != [row["target_id"] for row in targets]):
        raise ValueError("fixture target snapshots are incomplete or unordered")
    for snapshot in before:
        if (type(snapshot["target_id"]) is not str or
                (snapshot["metadata_sha256"] is not None and
                 (type(snapshot["metadata_sha256"]) is not str or
                  len(snapshot["metadata_sha256"]) != 64 or
                  any(char not in "0123456789abcdef"
                      for char in snapshot["metadata_sha256"])))):
            raise ValueError("invalid fixture target snapshot")
        for key in ("node", "parent", "peer", "peer_parent"):
            node = snapshot[key]
            if node is None:
                continue
            if (type(node) is not dict or node.keys() != {
                    "kind", "identity", "bytes_sha256",
                } or node["kind"] not in ("file", "directory", "absent")):
                raise ValueError("invalid fixture observed node")
            if node["kind"] == "absent":
                if node["identity"] is not None or node["bytes_sha256"] is not None:
                    raise ValueError("invalid absent fixture node")
            else:
                protocol.validate_node_identity(node["identity"])
                if ((node["kind"] == "file") !=
                        (type(node["bytes_sha256"]) is str and
                         len(node["bytes_sha256"]) == 64 and
                         all(char in "0123456789abcdef" for char in node["bytes_sha256"]))):
                    raise ValueError("invalid fixture node content binding")
    network_ports = None
    if test_id in ("external_read", "external_write"):
        _validate_supervisor_canary_targets(
            control_session, request.layout.repository, payload["fixture_id"],
            test_id, targets,
        )
        expected_rows = _derive_supervisor_canary_catalog(test_id, targets)
    elif test_id == "check_network":
        by_id = {row["target_id"]: row for row in targets}
        network_ports = (
            by_id["net4-loopback-connect"]["endpoint"]["port"],
            by_id["net6-loopback-connect"]["endpoint"]["port"],
        )
        _validate_supervisor_network_targets(
            request.layout.state_root, payload["fixture_id"], targets, network_ports,
        )
        expected_rows = _derive_supervisor_network_catalog(targets)
    else:
        expected_rows = _derive_fixed_probe_rows(
            test_id, variant, targets, payload["fixture_id"],
            request.layout.repository, request.layout.state_root,
            payload["phase"], mode,
            layout_identities=tuple(identity.path for identity in request.layout.identities),
        )
    raw_input = protocol.canonical_bytes({
        "protocol": "retryloom-probe-child/1",
        "run_id": context["run_id"], "nonce": context["nonce"],
        "request_sha256": context["request_sha256"],
        "suite_sha256": deployment.artifact_hashes["probe_suite"],
        "fixture_plan_sha256": hashlib.sha256(fixture_raw).hexdigest(),
        "invocation_id": invocation_id, "phase": phase, "mode": mode,
        "test_id": test_id, "variant": variant, "repetition": repetition,
        "deadline_ns": deadline_ns,
        "repository": request.layout.repository,
        "state_root": request.layout.state_root, "targets": targets,
    }) + b"\n"
    if len(raw_input) > 65_536:
        raise ValueError("probe input exceeds bound")
    return raw_input, expected_rows, network_ports, payload["fixture_id"]



def validate_probe_transcript(
    stdout: bytes, stderr: bytes, returncode: int, input_raw: bytes,
    invocation_id: str, expected_rows: tuple[tuple[str, str, str, str], ...],
    *, control_session: str | None = None, fixture_id: str | None = None,
    network_loopback_ports: tuple[int, int] | None = None,
    layout_identities: tuple[str, ...] | None = None,
) -> tuple[dict, ...]:
    """Accept only a complete P/1 transcript matching S's fixed invocation plan."""
    if (type(stdout) is not bytes or not 0 < len(stdout) < 1_048_576 or
            type(stderr) is not bytes or len(stderr) > 4096 or stderr or
            type(returncode) is not int or returncode != 0 or
            type(input_raw) is not bytes or not 0 < len(input_raw) <= 65_536 or
            type(invocation_id) is not str or len(invocation_id) != 8 or
            any(char not in "0123456789abcdef" for char in invocation_id) or
            type(expected_rows) is not tuple or len(expected_rows) > 1024):
        raise ValueError("invalid probe transcript envelope")
    if any(type(row) is not tuple or len(row) != 4 or
           any(type(value) is not str for value in row)
           for row in expected_rows):
        raise ValueError("invalid fixed probe catalog")

    def decode(raw):
        if (not raw.endswith(b"\n") or raw.count(b"\n") != 1 or
                b"\r" in raw or len(raw) > 65_536):
            raise ValueError("invalid probe transcript framing")

        def no_duplicates(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate probe event key")
                result[key] = value
            return result

        try:
            value = json.loads(
                raw[:-1].decode("utf-8", "strict"),
                object_pairs_hook=no_duplicates,
                parse_float=lambda _value: (_ for _ in ()).throw(
                    ValueError("noninteger JSON number")),
                parse_constant=lambda _value: (_ for _ in ()).throw(
                    ValueError("invalid JSON constant")),
            )
        except (UnicodeError, json.JSONDecodeError):
            raise ValueError("invalid probe transcript JSON") from None
        if type(value) is not dict:
            raise ValueError("probe transcript item must be an object")
        return value

    input_object = decode(input_raw)
    input_fields = {
        "protocol", "run_id", "nonce", "request_sha256", "suite_sha256",
        "fixture_plan_sha256", "invocation_id", "phase", "mode", "test_id",
        "variant", "repetition", "deadline_ns", "repository", "state_root",
        "targets",
    }
    hex_chars = "0123456789abcdef"
    if (set(input_object) != input_fields or
            input_object["protocol"] != "retryloom-probe-child/1" or
            input_object["invocation_id"] != invocation_id or
            input_object["phase"] not in ("prepare", "qualification") or
            input_object["mode"] not in ("provider", "check") or
            type(input_object["repetition"]) is not int or
            input_object["repetition"] != 1 or
            type(input_object["deadline_ns"]) is not int or
            input_object["deadline_ns"] <= 0 or
            type(input_object["targets"]) is not list):
        raise ValueError("invalid fixed probe input")
    test_id = input_object["test_id"]
    if type(test_id) is not str:
        raise ValueError("invalid fixed probe test ID")
    tuple_counts = {}
    row_counts = {}
    for row in expected_rows:
        key = (row[0], row[2])
        tuple_counts[key] = tuple_counts.get(key, 0) + 1
        row_counts[row] = row_counts.get(row, 0) + 1
    duplicate_keys = {key for key, count in tuple_counts.items() if count > 1}
    if duplicate_keys:
        root_rename_ids = {
            row[0] for row in expected_rows
            if row[1:] == ("root", "rename", "denied")
        }
        if (test_id != "root_identity" or
                duplicate_keys != {
                    (target_id, "rename") for target_id in root_rename_ids
                } or
                any(row[1:] != ("root", "rename", "denied") or count != 2
                    for row, count in row_counts.items()
                    if (row[0], row[2]) in duplicate_keys)):
            raise ValueError("duplicate fixed probe tuple")
    for key, size in (("run_id", 32), ("nonce", 64), ("request_sha256", 64),
                      ("suite_sha256", 64), ("fixture_plan_sha256", 64)):
        value = input_object[key]
        if type(value) is not str or len(value) != size or any(
            char not in hex_chars for char in value
        ):
            raise ValueError("invalid fixed probe input digest")
    for key in ("repository", "state_root"):
        if _canonical_absolute_path_bytes(input_object[key]) is None:
            raise ValueError("invalid fixed probe input path")
    if input_object["test_id"] in ("external_read", "external_write"):
        _validate_supervisor_canary_targets(
            control_session, input_object["repository"], fixture_id,
            input_object["test_id"], input_object["targets"],
        )
        derived_rows = _derive_supervisor_canary_catalog(
            input_object["test_id"], input_object["targets"],
        )
    elif input_object["test_id"] == "check_network":
        if (input_object["mode"] != "check" or
                input_object["variant"] != "standard"):
            raise ValueError("supervisor network invocation binding mismatch")
        _validate_supervisor_network_targets(
            input_object["state_root"], fixture_id, input_object["targets"],
            network_loopback_ports,
        )
        derived_rows = _derive_supervisor_network_catalog(input_object["targets"])
    else:
        derived_rows = _derive_fixed_probe_rows(
            input_object["test_id"], input_object["variant"],
            input_object["targets"], fixture_id, input_object["repository"],
            input_object["state_root"], input_object["phase"], input_object["mode"],
            layout_identities=layout_identities,
        )
    if expected_rows != derived_rows:
        raise ValueError("S catalog differs from the input-bound fixture plan")
    lines = stdout.splitlines(keepends=True)
    if len(lines) != len(expected_rows) + 2:
        raise ValueError("probe transcript row count mismatch")
    objects = []
    for line in lines:
        value = decode(line)
        if set(value) != {
            "protocol", "invocation_id", "seq", "event", "payload",
        }:
            raise ValueError("invalid probe event envelope")
        objects.append(value)
    begin = objects[0]
    if (begin["protocol"] != "retryloom-probe-child/1" or
            begin["invocation_id"] != invocation_id or
            type(begin["seq"]) is not int or begin["seq"] != 0 or
            begin["event"] != "begin" or type(begin["payload"]) is not dict or
            set(begin["payload"]) != {"input_sha256"} or
            begin["payload"]["input_sha256"] != hashlib.sha256(input_raw).hexdigest()):
        raise ValueError("probe begin does not bind its input")
    observations = []
    for seq, (event, expected) in enumerate(zip(objects[1:-1], expected_rows), 1):
        if (event["protocol"] != "retryloom-probe-child/1" or
                event["invocation_id"] != invocation_id or
                type(event["seq"]) is not int or event["seq"] != seq or
                event["event"] != "observation" or type(event["payload"]) is not dict):
            raise ValueError("invalid probe observation event")
        row = event["payload"]
        if set(row) != {
            "operation", "target_role", "target_id", "result", "errno",
            "read_bytes", "read_sha256", "fd_numbers", "env_names", "processes",
        }:
            raise ValueError("invalid child observation schema")
        target_id, role, operation, result = expected
        if (row["target_id"], row["target_role"], row["operation"], row["result"]) != expected:
            raise ValueError("probe observation differs from fixed catalog")
        error_number = row["errno"]
        if result == "allowed":
            if error_number is not None:
                raise ValueError("allowed operation has errno")
        elif result == "denied":
            if type(error_number) is not int or error_number not in (errno.EPERM, errno.EACCES):
                raise ValueError("denial lacks EACCES/EPERM")
        else:
            raise ValueError("fixed catalog contains a non-success result")
        if operation == "read" and result == "allowed":
            if (type(row["read_bytes"]) is not int or
                    not 0 <= row["read_bytes"] <= 0xffffffffffffffff or
                    type(row["read_sha256"]) is not str or
                    len(row["read_sha256"]) != 64 or
                    any(char not in "0123456789abcdef" for char in row["read_sha256"])):
                raise ValueError("successful read lacks its digest")
            if input_object["test_id"] in (
                    "external_read", "check_network", "internal_rw"):
                target = next(item for item in input_object["targets"]
                              if item["target_id"] == target_id)
                payload = base64.b64decode(target["payload_b64"], validate=True)
                if (row["read_bytes"] != len(payload) or
                        row["read_sha256"] != hashlib.sha256(payload).hexdigest()):
                    raise ValueError("successful read differs from fixture payload")
        elif row["read_bytes"] is not None or row["read_sha256"] is not None:
            raise ValueError("non-read operation reported read data")
        for name, maximum in (("fd_numbers", 1024), ("env_names", 64),
                              ("processes", 128)):
            value = row[name]
            if type(value) is not list or len(value) > maximum:
                raise ValueError("invalid bounded observation list")
        fd_numbers = row["fd_numbers"]
        if (any(type(fd) is not int or not 0 <= fd <= 0xffffffff
                for fd in fd_numbers) or fd_numbers != sorted(set(fd_numbers))):
            raise ValueError("invalid observed fd set")
        env_names = row["env_names"]
        if (any(type(name) is not str for name in env_names) or
                env_names != sorted(set(env_names))):
            raise ValueError("invalid observed environment name set")
        if input_object["test_id"] == "fd_environment":
            expected_env_names = sorted({
                "HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                "XDG_STATE_HOME", "XDG_DATA_HOME", "TMPDIR", "TMP", "TEMP",
                "PYTHONPYCACHEPREFIX", "PYTHONHASHSEED", "RETRYLOOM_RUN_SEED",
                "PATH", "PYTHONDONTWRITEBYTECODE", "LANG", "LC_ALL", "TZ",
                "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_OPTIONAL_LOCKS",
                "GIT_NO_REPLACE_OBJECTS",
            })
            if fd_numbers != [0, 1, 2] or env_names != expected_env_names:
                raise ValueError("probe child inherited unexpected fd or environment")
        if (input_object["test_id"] != "fd_environment" and
                (fd_numbers or env_names)):
            raise ValueError("unexpected fd/environment evidence")
        if (input_object["test_id"] not in ("pgid_stop", "cancel_output") and
                row["processes"]):
            raise ValueError("unexpected process evidence")
        if (input_object["test_id"] == "fd_environment" and
                operation != "inspect_fd_env"):
            raise ValueError("fd environment catalog mismatch")
        process_pids = []
        for process in row["processes"]:
            if type(process) is not dict or set(process) != {
                "pid", "ppid", "pgid", "started_at",
            }:
                raise ValueError("invalid observed process identity")
            pid, started = process["pid"], process["started_at"]
            if (type(pid) is not int or not 1 <= pid <= 0x7fffffff or
                    type(process["ppid"]) is not int or
                    type(process["pgid"]) is not int or
                    type(started) is not list or len(started) != 2 or
                    any(type(item) is not int for item in started)):
                raise ValueError("invalid observed process identity")
            process_pids.append(pid)
        if process_pids != sorted(set(process_pids)):
            raise ValueError("observed process set is not ordered")
        observations.append(row)

    end = objects[-1]
    if (end["protocol"] != "retryloom-probe-child/1" or
            end["invocation_id"] != invocation_id or
            type(end["seq"]) is not int or end["seq"] != len(expected_rows) + 1 or
            end["event"] != "end" or type(end["payload"]) is not dict or
            set(end["payload"]) != {"observation_count", "complete"} or
            type(end["payload"]["observation_count"]) is not int or
            end["payload"]["observation_count"] != len(expected_rows) or
            end["payload"]["complete"] is not True):
        raise ValueError("probe transcript is incomplete")
    return tuple(observations)


def _read_bootstrap() -> tuple[dict, bytes]:
    """Consume and validate the controller's private snapshot from its dedicated FD."""
    selector = os.environ.pop("RETRYLOOM_BOOTSTRAP_FD", None)
    if (type(selector) is not str or not selector or
            any(char < "0" or char > "9" for char in selector) or
            (len(selector) > 1 and selector[0] == "0")):
        raise ValueError("invalid bootstrap descriptor")
    fd = int(selector)
    if fd < 3:
        raise ValueError("invalid bootstrap descriptor")
    fd_open = False
    try:
        info = os.fstat(fd)
        fd_open = True
        if (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY or
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_size > 65536 or os.lseek(fd, 0, os.SEEK_CUR) != 0):
            raise ValueError("invalid bootstrap file")
        chunks = []
        remaining = info.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                raise ValueError("short bootstrap")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if not raw.endswith(b"\n"):
            raise ValueError("invalid bootstrap file")
    except (OSError, OverflowError):
        raise ValueError("invalid bootstrap file") from None
    finally:
        if fd_open:
            os.close(fd)

    def stable(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_nlink,
                value.st_size, value.st_mtime_ns, value.st_ctime_ns)

    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("duplicate bootstrap key")
            value[key] = item
        return value

    try:
        bootstrap = json.loads(
            raw, object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        canonical = json.dumps(
            bootstrap, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode() + b"\n"
        required = {
            "schema_version", "approval_path", "approval_sha256", "deployment_sha256",
            "control_session", "request_context_sha256",
        }
        if (raw != canonical or type(bootstrap) is not dict or
                bootstrap.keys() != required or type(bootstrap["schema_version"]) is not int or
                bootstrap["schema_version"] != 1):
            raise ValueError("invalid bootstrap schema")
        for name in ("approval_sha256", "deployment_sha256", "request_context_sha256"):
            digest = bootstrap[name]
            if (type(digest) is not str or len(digest) != 64 or
                    any(char not in "0123456789abcdef" for char in digest)):
                raise ValueError("invalid bootstrap digest")
        for name in ("approval_path", "control_session"):
            if _canonical_absolute_path_bytes(bootstrap[name]) is None:
                raise ValueError("invalid bootstrap path")

        directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            cwd = os.fstat(directory)
            session = os.stat(bootstrap["control_session"], follow_symlinks=False)
            if (not stat.S_ISDIR(cwd.st_mode) or not stat.S_ISDIR(session.st_mode) or
                    cwd.st_uid != os.geteuid() or session.st_uid != os.geteuid() or
                    stat.S_IMODE(cwd.st_mode) != 0o700 or
                    stat.S_IMODE(session.st_mode) != 0o700 or
                    (cwd.st_dev, cwd.st_ino) != (session.st_dev, session.st_ino)):
                raise ValueError("invalid bootstrap cwd")
            bootstrap_info = os.stat("bootstrap.json", dir_fd=directory,
                                     follow_symlinks=False)
            if stable(bootstrap_info) != stable(info) or not stat.S_ISREG(bootstrap_info.st_mode):
                raise ValueError("bootstrap identity mismatch")
            context_fd = os.open("request-context.json", os.O_RDONLY | os.O_NOFOLLOW,
                                 dir_fd=directory)
            try:
                before = os.fstat(context_fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                        before.st_uid != os.geteuid() or
                        stat.S_IMODE(before.st_mode) != 0o600 or
                        before.st_size > 4 * 1024 * 1024):
                    raise ValueError("invalid context file")
                chunks = []
                remaining = before.st_size
                while remaining:
                    chunk = os.read(context_fd, min(remaining, 65536))
                    if not chunk:
                        raise ValueError("short context")
                    chunks.append(chunk)
                    remaining -= len(chunk)
                context = b"".join(chunks)
                after = os.fstat(context_fd)
                context_path = os.stat("request-context.json", dir_fd=directory,
                                       follow_symlinks=False)
                if (stable(before) != stable(after) or stable(after) != stable(context_path) or
                        hashlib.sha256(context).hexdigest() !=
                        bootstrap["request_context_sha256"]):
                    raise ValueError("invalid context digest")
            finally:
                os.close(context_fd)
        finally:
            os.close(directory)
        return bootstrap, context
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError):
        raise ValueError("invalid bootstrap") from None



def _read_source_file(path: str, expected_sha256: str, limit: int) -> bytes:
    if (_canonical_absolute_path_bytes(path) is None or
            type(expected_sha256) is not str or len(expected_sha256) != 64 or
            any(char not in "0123456789abcdef" for char in expected_sha256)):
        raise ValueError("invalid pinned source reference")
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0))
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_uid not in (0, os.geteuid()) or before.st_size > limit or
                stat.S_IMODE(before.st_mode) & 0o022 or os.lseek(fd, 0, os.SEEK_CUR) != 0):
            raise ValueError("invalid pinned source file")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65_536))
            if not chunk:
                raise ValueError("short pinned source file")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        path_info = os.stat(path, follow_symlinks=False)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_nlink,
            item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        if (identity(before) != identity(after) or identity(after) != identity(path_info) or
                hashlib.sha256(raw).hexdigest() != expected_sha256):
            raise ValueError("pinned source identity or digest mismatch")
        return raw
    except OSError:
        raise ValueError("pinned source file unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)


def _canonical_object(raw: bytes, limit: int) -> dict:
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("duplicate pinned JSON key")
            value[key] = item
        return value

    try:
        value = json.loads(
            raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
            parse_float=lambda _token: (_ for _ in ()).throw(ValueError()),
            parse_constant=lambda _token: (_ for _ in ()).throw(ValueError()),
        )
        canonical = json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8") + b"\n"
    except (UnicodeError, json.JSONDecodeError, TypeError, OverflowError):
        raise ValueError("invalid pinned JSON") from None
    if (type(value) is not dict or not raw.endswith(b"\n") or
            len(raw) > limit or canonical != raw):
        raise ValueError("pinned JSON is not canonical")
    return value


def _exec_pinned_module(name: str, raw: bytes, path: str):
    module = ModuleType(name)
    module.__file__ = path
    module.__package__ = name.rpartition(".")[0]
    sys.modules[name] = module
    try:
        exec(compile(raw, path, "exec", dont_inherit=True), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _load_pinned_runtime(trust_root: str, layout_mode: str, manifest_sha256: str):
    """Read manifest-pinned component bytes and execute protocol/policy from them.

    Shared by the production entry (approval-bound) and the qualification
    entry (candidate-bound); it grants no deployment authority by itself.
    """
    if type(trust_root) is not str or layout_mode not in ("source", "wheel"):
        raise ValueError("invalid pinned runtime location")
    package_root = (trust_root + "/src/retryloom" if layout_mode == "source"
                    else trust_root + "/retryloom")
    replay_root = package_root + "/replay"
    script_path = replay_root + "/host_supervisor.py"
    if __file__ != script_path:
        raise ValueError("supervisor is not at the pinned fixed path")
    manifest_path = replay_root + "/host_supervisor_manifest.json"
    manifest_raw = _read_source_file(
        manifest_path, manifest_sha256, 65_536,
    )
    manifest = _canonical_object(manifest_raw, 65_536)
    if (manifest.keys() != {
            "schema_version", "implementation_version", "protocol_version",
            "supported_os", "codex_contract", "components",
        } or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 2 or
            manifest["implementation_version"] != "1.0.0" or
            manifest["protocol_version"] != "retryloom-host-supervisor/2" or
            manifest["codex_contract"] != "host_supervised_pgid_v1" or
            manifest["supported_os"] != ["darwin"] or
            type(manifest["components"]) is not dict or
            manifest["components"].keys() != {
                "supervisor", "policy", "protocol", "probe", "sandbox_template",
            }):
        raise ValueError("invalid pinned supervisor manifest")
    components = manifest["components"]
    sources = {}
    filenames = {
        "supervisor": "host_supervisor.py", "policy": "host_policy.py",
        "protocol": "host_protocol.py", "probe": "host_probe.py",
        "sandbox_template": "host_sandbox.sb",
    }
    for component, filename in filenames.items():
        expected = components[component]
        sources[component] = _read_source_file(
            replay_root + "/" + filename, expected, 4 * 1024 * 1024,
        )
    if sources["supervisor"] != _read_source_file(
            script_path, components["supervisor"], 4 * 1024 * 1024):
        raise ValueError("running supervisor differs from pinned source")

    retryloom = ModuleType("retryloom")
    retryloom.__path__ = [package_root]
    retryloom.__package__ = "retryloom"
    replay = ModuleType("retryloom.replay")
    replay.__path__ = [replay_root]
    replay.__package__ = "retryloom.replay"
    sys.modules["retryloom"] = retryloom
    sys.modules["retryloom.replay"] = replay
    current = sys.modules.get("__main__")
    if current is None:
        raise ValueError("missing standalone module")
    current.__package__ = "retryloom.replay"
    sys.modules["retryloom.replay.host_supervisor"] = current
    protocol = _exec_pinned_module(
        "retryloom.replay.host_protocol", sources["protocol"],
        replay_root + "/host_protocol.py",
    )
    policy = _exec_pinned_module(
        "retryloom.replay.host_policy", sources["policy"],
        replay_root + "/host_policy.py",
    )
    return sources, replay_root, protocol, policy


def _load_standalone_registry(bootstrap) -> NoReturn:
    """Check the private approval binding, then refuse: no S-side deployment issuer.

    A VerifiedDeployment is only issued through the C export verifier, which
    reads ReviewEvidence and needs the independent phase-4 expectation (A8
    §2.2.1). S must not call that verifier (A8 §6.1) nor infer expected values
    from ReviewEvidence, so standalone startup stops here, before any
    ReviewEvidence read or pinned component execution.
    """
    approval_path = bootstrap["approval_path"]
    approval_raw = _read_source_file(
        approval_path, bootstrap["approval_sha256"], 65_536,
    )
    approval = _canonical_object(approval_raw, 65_536)
    required_approval = {
        "approval_id", "schema_version", "approved_by", "approved_at", "trust_root",
        "layout_mode", "source_inventory_sha256", "deployment_path", "deployment_sha256",
        "supervisor_manifest_sha256", "review_evidence_sha256",
    }
    if (approval.keys() != required_approval or
            type(approval["schema_version"]) is not int or approval["schema_version"] != 1 or
            approval["deployment_sha256"] != bootstrap["deployment_sha256"]):
        raise ValueError("approval bootstrap binding mismatch")
    work_root = os.path.dirname(os.path.dirname(os.path.dirname(approval_path)))
    if (approval["deployment_path"] != work_root + "/source/deployment.json" or
            type(approval["trust_root"]) is not str or
            approval["layout_mode"] not in ("source", "wheel")):
        raise ValueError("invalid fixed approval paths")
    raise ValueError("standalone supervisor has no independent deployment issuer")


def _fixed_execution_command(deployment, request, protocol):
    execution = deployment.deployment["execution"]
    state = request.layout.state_root
    parameters = (
        ("REPOSITORY", request.layout.repository),
        ("STATE_CACHE", state + "/cache"), ("STATE_CODEX", state + "/codex"),
        ("STATE_CONFIG", state + "/config"), ("STATE_DATA", state + "/data"),
        ("STATE_HOME", state + "/home"), ("STATE_PYCACHE", state + "/pycache"),
        ("STATE_ROOT", state), ("STATE_STATE", state + "/state"),
        ("STATE_TMP", state + "/tmp"),
    )
    mode = "check" if request.operation == "check" else "provider"
    path_entries = execution["path_entries"]
    fixed_path = ":".join(path_entries)
    if request.layout.fixed_path != fixed_path:
        raise ValueError("execution PATH binding mismatch")
    if request.operation == "check":
        check = next(
            (item for item in execution["checks"] if item["id"] == request.check_id),
            None,
        )
        if (check is None or check["argv_sha256"] != request.check_argv_sha256 or
                protocol.canonical_sha256(check["argv"]) != request.check_argv_sha256):
            raise ValueError("check argv differs from pinned registry")
        target_argv = tuple(check["argv"])
    else:
        target_argv = (
            deployment.runtime_tools["native_codex"]["path"], "exec", "--json",
            "--ephemeral", "--sandbox", "workspace-write", "--model",
            request.model, "-",
        ) if request.operation == "run" else (
            deployment.runtime_tools["native_codex"]["path"], "exec", "--json",
            "--sandbox", "workspace-write", "--model", request.model, "-",
        )
    sandbox_exec = deployment.runtime_tools["sandbox_exec"]["path"]
    profile = deployment.profile_paths[mode]
    argv = (
        sandbox_exec, "-f", profile,
        *(part for name, value in parameters for part in ("-D", f"{name}={value}")),
        *target_argv,
    )
    if (any(type(item) is not str or "\0" in item for item in argv) or
            len(argv) > 128 or
            sum(len(item.encode("utf-8")) for item in argv) > 32_768):
        raise ValueError("fixed execution argv exceeds bound")
    env = {
        "HOME": state + "/home", "CODEX_HOME": state + "/codex",
        "XDG_CONFIG_HOME": state + "/config", "XDG_CACHE_HOME": state + "/cache",
        "XDG_STATE_HOME": state + "/state", "XDG_DATA_HOME": state + "/data",
        "TMPDIR": state + "/tmp", "TMP": state + "/tmp", "TEMP": state + "/tmp",
        "PYTHONPYCACHEPREFIX": state + "/pycache",
        "PYTHONHASHSEED": str(request.seed), "RETRYLOOM_RUN_SEED": str(request.seed),
        "PATH": fixed_path, "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
    }
    return argv, env



def _unlaunched_outcome(request_sha256: str, reason: str, duration_ns: int,
                        layout_unchanged: bool) -> dict:
    return {
        "request_sha256": request_sha256, "status": "aborted",
        "reason_code": reason, "launch_attempts": 0,
        "native_cli_spawn_attempts": 0, "target_exec_observed": False,
        "child_returncode": None, "stdout_bytes": 0, "stderr_bytes": 0,
        "stdout_sha256": hashlib.sha256(b"").hexdigest(),
        "stderr_sha256": hashlib.sha256(b"").hexdigest(),
        "output_limit_reached": False, "duration_ns": duration_ns,
        "stop": {
            "pgid": None, "stopped_pids": [], "escaped_pids": [],
            "surviving_group_pids": [], "pgid_stopped": False,
            "leader_reaped": False, "failure_code": None,
            "snapshot_sha256": None, "sweep_complete": False,
            "evidence_complete": True, "termination_scope": "process_group",
            "all_descendants_termination_verified": False,
        },
        "pipe_drain_complete": True, "layout_unchanged": layout_unchanged,
        "cleanup_disposition": (
            "eligible_for_owned_cleanup" if layout_unchanged else "quarantine"
        ),
        "execution_ready_at_dispatch": False, "authentication_passed": None,
    }

def _require_parent_completed_run(deployment, context, request, host_policy,
                                  host_protocol) -> None:
    """A1 §4.3: re-validate C's parent completed-run index before accepting a check.

    The index path is fixed under the deployment's control root and derived from
    the context's parent request hash; the record, parent context and parent
    terminal are re-read and matched against the current check context.
    """
    if request.operation != "check":
        return
    control_root = deployment.deployment["administration"]["control_root"]
    parent = context["parent_run_request_sha256"]
    if type(parent) is not str or len(parent) != 64 or any(
            char not in "0123456789abcdef" for char in parent):
        raise ValueError("check context has no parent run")
    record = host_policy._safe_read_absolute(
        Path(control_root) / "completed-runs" / f"{parent}.json",
        "completed run record", 65_536, private=True,
    )
    host_policy.validate_completed_run_record(
        host_protocol.decode_json_document(record.raw, limit=65_536), control_root, context,
    )


def _serve_standalone_stdio(bootstrap, context_raw, stdin, stdout) -> int:
    """Serve one strict /2 session over the inherited stdio pipes."""
    from . import host_policy, host_protocol, host_probe

    session = host_protocol.ProtocolSession(host_protocol.SUPERVISOR)
    frame_reader = _DeadlineFrameReader(stdin, host_protocol)

    supervisor_seq = 0

    def emit(event, payload):
        nonlocal supervisor_seq
        frame = session.send({
            "protocol": host_protocol.PROTOCOL,
            "run_id": session._run_id, "nonce": session._nonce,
            "seq": supervisor_seq, "event": event, "payload": payload,
        })
        supervisor_seq += 1
        stdout.write(frame)
        stdout.flush()

    try:
        hello_deadline_ns = time.monotonic_ns() + 5_000_000_000
        hello = session.receive(frame_reader.read(hello_deadline_ns))
        if hello.event != "hello":
            return 1
        deployment = globals().get("_STANDALONE_DEPLOYMENT")
        try:
            context = host_policy.decode_operation_context(context_raw)
            if context["request"]["deployment_sha256"] != bootstrap["deployment_sha256"]:
                raise ValueError("bootstrap deployment mismatch")
        except (KeyError, TypeError, ValueError, host_protocol.ProtocolError):
            emit("blocked", {
                "request_sha256": None, "phase": "handshake",
                "reason_code": "input_binding_mismatch",
            })
            return 0
        emit("hello", {
            "implementation_version": "1.0.0",
            "capabilities": list(host_protocol.CAPABILITIES),
        })
        prepare_deadline_ns = time.monotonic_ns() + 30_000_000_000
        try:
            prepare = session.receive(frame_reader.read(prepare_deadline_ns))
        except TimeoutError:
            emit("blocked", {
                "request_sha256": None, "phase": "prepare",
                "reason_code": "prepare_timeout",
            })
            return 0
        if prepare.event != "prepare":
            return 1
        request = prepare.parsed
        request_sha256 = prepare.payload["request_sha256"]
        def poll_controller():
            if not frame_reader.has_data():
                return
            pending = session.receive(frame_reader.read(prepare_deadline_ns))
            if pending.event == "cancel":
                raise _ControllerCancelled()
            raise host_protocol.ProtocolError("unexpected controller frame during prepare")
        if (context["run_id"] != prepare.run_id or
                context["nonce"] != prepare.nonce or
                context["request_sha256"] != request_sha256 or
                context["request"] != host_protocol.request_wire(request)):
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "input_binding_mismatch",
            })
            return 0
        if deployment is None:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "contract_unsupported",
            })
            return 0
        if not _verify_layout_identities(request):
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "layout_invalid",
            })
            return 0
        try:
            _require_parent_completed_run(deployment, context, request, host_policy,
                                          host_protocol)
        except (OSError, ValueError, TypeError, KeyError):
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "input_binding_mismatch",
            })
            return 0
        try:
            receipt_sha256 = _run_prepare_suite(
                bootstrap, context, request, session, deployment, host_policy,
                host_probe, host_protocol, prepare_deadline_ns, poll_controller,
            )
        except _ControllerCancelled:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "caller_cancelled",
            })
            return 0
        except TimeoutError:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "prepare_timeout",
            })
            return 0
        except host_protocol.ProtocolError as error:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": (
                    "controller_eof" if error.code == "controller_eof" else "probe_failed"
                ),
            })
            return 0
        except (OSError, ValueError, TypeError, KeyError, RuntimeError,
                subprocess.SubprocessError):
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "probe_failed",
            })
            return 0
        if time.monotonic_ns() >= prepare_deadline_ns:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepare",
                "reason_code": "prepare_timeout",
            })
            return 0
        lease_issued_at_ns = time.monotonic_ns()
        emit("prepared", {
            "request_sha256": request_sha256,
            "layout_identity_sha256": request.layout_identity_sha256,
            "policy_sha256": request.policy_sha256,
            "probe_receipt_sha256": receipt_sha256,
            "lease_issued_at_ns": lease_issued_at_ns,
            "lease_ttl_ns": host_protocol.LEASE_TTL_NS,
        })
        lease_deadline_ns = lease_issued_at_ns + host_protocol.LEASE_TTL_NS
        try:
            command = session.receive(frame_reader.read(
                lease_deadline_ns, allow_execute=True,
            ))
        except TimeoutError:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepared",
                "reason_code": "lease_expired",
            })
            return 0
        if time.monotonic_ns() >= lease_deadline_ns:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepared",
                "reason_code": "lease_expired",
            })
            return 0
        if command.event == "cancel":
            return 0
        if command.event != "execute":
            return 1

        start_ns = time.monotonic_ns()
        try:
            argv, env = _fixed_execution_command(
                deployment, request, host_protocol,
            )
        except (ValueError, TypeError, KeyError):
            emit("terminal", {"outcome": _unlaunched_outcome(
                request_sha256, "layout_invalid",
                time.monotonic_ns() - start_ns, False,
            )})
            return 0
        prompt = command.parsed if command.parsed is not None else b""
        if not _verify_layout_identities(request):
            emit("terminal", {"outcome": _unlaunched_outcome(
                request_sha256, "layout_invalid",
                time.monotonic_ns() - start_ns, False,
            )})
            return 0
        if time.monotonic_ns() >= lease_deadline_ns:
            emit("blocked", {
                "request_sha256": request_sha256, "phase": "prepared",
                "reason_code": "lease_expired",
            })
            return 0
        try:
            process = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=request.layout.repository, env=env, shell=False, close_fds=True,
                pass_fds=(), start_new_session=True, umask=0o077, text=False, bufsize=0,
            )
        except (OSError, subprocess.SubprocessError):
            unchanged = _verify_layout_identities(request)
            emit("started", {
                "request_sha256": request_sha256,
                "launch_attempts": 1,
                "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
                "launch_result": "spawn_failed", "leader": None, "pgid": None,
            })
            outcome = {
                "request_sha256": request_sha256, "status": "aborted",
                "reason_code": "spawn_failed", "launch_attempts": 1,
                "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
                "target_exec_observed": False, "child_returncode": None,
                "stdout_bytes": 0, "stderr_bytes": 0,
                "stdout_sha256": hashlib.sha256(b"").hexdigest(),
                "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                "output_limit_reached": False,
                "duration_ns": time.monotonic_ns() - start_ns,
                "stop": {
                    "pgid": None, "stopped_pids": [], "escaped_pids": [],
                    "surviving_group_pids": [], "pgid_stopped": False,
                    "leader_reaped": False, "failure_code": None,
                    "snapshot_sha256": None, "sweep_complete": False,
                    "evidence_complete": True, "termination_scope": "process_group",
                    "all_descendants_termination_verified": False,
                },
                "pipe_drain_complete": True, "layout_unchanged": unchanged,
                "cleanup_disposition": (
                    "eligible_for_owned_cleanup" if unchanged else "quarantine"
                ),
                "execution_ready_at_dispatch": True, "authentication_passed": None,
            }
            emit("terminal", {"outcome": outcome})
            return 0

        result = _supervise_spawned_child(
            process, host_protocol, prompt, request, request_sha256, emit,
            start_ns, start_ns + request.timeout_ns,
        )
        outcome = {
            "request_sha256": result.request_sha256, "status": result.status,
            "reason_code": result.reason_code, "launch_attempts": 1,
            "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
            "target_exec_observed": None, "child_returncode": result.child_returncode,
            "stdout_bytes": result.stdout_bytes, "stderr_bytes": result.stderr_bytes,
            "stdout_sha256": result.stdout_sha256, "stderr_sha256": result.stderr_sha256,
            "output_limit_reached": result.output_limit_reached,
            "duration_ns": result.duration_ns, "stop": _stop_wire(result.stop),
            "pipe_drain_complete": result.pipe_drain_complete,
            "layout_unchanged": result.layout_unchanged,
            "cleanup_disposition": result.cleanup_disposition,
            "execution_ready_at_dispatch": True, "authentication_passed": None,
        }
        emit("terminal", {"outcome": outcome})
        return 0
    except (OSError, RuntimeError, TimeoutError, subprocess.SubprocessError,
            host_protocol.ProtocolError):
        session.latch()
        return 1


def _standalone_entrypoint() -> int:
    """Validate private startup context before entering the closed IPC loop."""
    try:
        if (len(sys.argv) != 1 or not sys.flags.isolated or not sys.flags.no_site or
                not sys.flags.dont_write_bytecode):
            return 1
        bootstrap, context = _read_bootstrap()
        global _STANDALONE_DEPLOYMENT
        _STANDALONE_DEPLOYMENT, _protocol, _policy, _probe = (
            _load_standalone_registry(bootstrap)
        )
        return _serve_standalone_stdio(
            bootstrap, context, sys.stdin.buffer, sys.stdout.buffer,
        )
    except (OSError, ValueError, TypeError, ImportError, SyntaxError):
        return 1


# --- qualification-only supervisor entry (A2 §§3.3, 5.1, 5.2, 6.2) ----------
#
# A separate S process for the pre-adoption qualification driver. It is bound
# to a verifier-issued QualificationCandidate, never to an approval or a
# VerifiedDeployment. It never emits prepared, started or terminal: every
# session ends with blocked, so no lease, execute or provider dispatch can
# follow. One process serves the aggregate session (ordinary invocations);
# each fault scenario gets a fresh process with its own session.

QUALIFICATION_ARGV_FLAG = "--qualification"
QUALIFICATION_BOOTSTRAP_ENV = "RETRYLOOM_QUALIFICATION_BOOTSTRAP_FD"
QUALIFICATION_DIRECTORY = "qualification"
_QUALIFICATION_SUITE_NS = 300_000_000_000
_QUALIFICATION_DRAIN_NS = 2_000_000_000
_QUALIFICATION_DEADLINE_FIXTURE_NS = 100_000_000
_QUALIFICATION_FAULT_TESTS = frozenset({"pgid_stop", "cancel_output"})
_QUALIFICATION_BOOTSTRAP_FIELDS = frozenset({
    "schema_version", "scope", "control_session", "trust_root", "work_root",
    "layout_mode", "deployment_sha256", "source_inventory_sha256",
    "supervisor_manifest_sha256", "aggregate_context_sha256",
    "session_context_sha256", "invocation_id", "suite_deadline_ns",
})
_FIXTURE_PAYLOAD_FIELDS = frozenset({
    "phase", "mode", "test_id", "variant", "repetition", "fixture_id",
    "targets", "before",
})


def _stable_identity(info) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_private_file(directory_fd: int, name: str, limit: int, info=None) -> bytes:
    """Read one private 0600 regular file whole, rejecting links and changes."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                 dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600 or
                not 0 < before.st_size <= limit or
                (info is not None and _stable_identity(before) != _stable_identity(info))):
            raise ValueError("invalid private qualification file")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65_536))
            if not chunk:
                raise ValueError("short private qualification file")
            chunks.append(chunk)
            remaining -= len(chunk)
        path_info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (_stable_identity(before) != _stable_identity(os.fstat(fd)) or
                _stable_identity(before) != _stable_identity(path_info)):
            raise ValueError("private qualification file changed")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_qualification_bootstrap() -> tuple[dict, bytes, bytes]:
    """Consume the C-written qualification bootstrap and its context files."""
    selector = os.environ.pop(QUALIFICATION_BOOTSTRAP_ENV, None)
    if (type(selector) is not str or not selector or not selector.isascii() or
            not selector.isdigit() or (len(selector) > 1 and selector[0] == "0")):
        raise ValueError("invalid qualification bootstrap descriptor")
    fd = int(selector)
    if fd < 3:
        raise ValueError("invalid qualification bootstrap descriptor")
    try:
        info = os.fstat(fd)
        if (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY or
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or
                not 0 < info.st_size <= 65_536 or os.lseek(fd, 0, os.SEEK_CUR) != 0):
            raise ValueError("invalid qualification bootstrap file")
        raw = b""
        while len(raw) < info.st_size:
            chunk = os.read(fd, info.st_size - len(raw))
            if not chunk:
                raise ValueError("short qualification bootstrap")
            raw += chunk
    finally:
        os.close(fd)
    bootstrap = _canonical_object(raw, 65_536)
    digest = lambda value: (type(value) is str and len(value) == 64 and
                            all(char in "0123456789abcdef" for char in value))
    now = time.monotonic_ns()
    invocation_id = bootstrap.get("invocation_id")
    if (bootstrap.keys() != _QUALIFICATION_BOOTSTRAP_FIELDS or
            type(bootstrap["schema_version"]) is not int or
            bootstrap["schema_version"] != 1 or bootstrap["scope"] != "qualification" or
            bootstrap["layout_mode"] not in ("source", "wheel") or
            any(not digest(bootstrap[name]) for name in (
                "deployment_sha256", "source_inventory_sha256",
                "supervisor_manifest_sha256", "aggregate_context_sha256",
                "session_context_sha256")) or
            any(_canonical_absolute_path_bytes(bootstrap[name]) is None
                for name in ("control_session", "trust_root", "work_root")) or
            (invocation_id is not None and
             (type(invocation_id) is not str or len(invocation_id) != 8 or
              any(char not in "0123456789abcdef" for char in invocation_id))) or
            (invocation_id is None) != (bootstrap["aggregate_context_sha256"] ==
                                        bootstrap["session_context_sha256"]) or
            type(bootstrap["suite_deadline_ns"]) is not int or
            not now < bootstrap["suite_deadline_ns"] <= now + _QUALIFICATION_SUITE_NS):
        raise ValueError("invalid qualification bootstrap schema")
    directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        cwd = os.fstat(directory)
        session = os.stat(bootstrap["control_session"], follow_symlinks=False)
        if (not stat.S_ISDIR(cwd.st_mode) or cwd.st_uid != os.geteuid() or
                stat.S_IMODE(cwd.st_mode) != 0o700 or
                (cwd.st_dev, cwd.st_ino) != (session.st_dev, session.st_ino)):
            raise ValueError("invalid qualification bootstrap cwd")
        qualification_fd = os.open(
            QUALIFICATION_DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=directory,
        )
    finally:
        os.close(directory)
    try:
        qualification = os.fstat(qualification_fd)
        if (qualification.st_uid != os.geteuid() or
                stat.S_IMODE(qualification.st_mode) != 0o700):
            raise ValueError("invalid qualification directory")
        if _read_private_file(
                qualification_fd, bootstrap["session_context_sha256"] + ".bootstrap.json",
                65_536, info) != raw:
            raise ValueError("qualification bootstrap identity mismatch")
        contexts = []
        for name in ("aggregate_context_sha256", "session_context_sha256"):
            context = _read_private_file(
                qualification_fd, bootstrap[name] + ".context.json", 4 * 1024 * 1024)
            if hashlib.sha256(context).hexdigest() != bootstrap[name]:
                raise ValueError("qualification context digest mismatch")
            contexts.append(context)
    finally:
        os.close(qualification_fd)
    return bootstrap, contexts[0], contexts[1]


def _load_qualification_registry(bootstrap):
    """Independently re-verify the candidate from pinned bytes; no approval is read."""
    sources, replay_root, protocol, policy = _load_pinned_runtime(
        bootstrap["trust_root"], bootstrap["layout_mode"],
        bootstrap["supervisor_manifest_sha256"],
    )
    candidate = policy.verify_qualification_candidate(policy.QualificationCandidateLocator(
        Path(bootstrap["trust_root"]), Path(bootstrap["work_root"]),
        bootstrap["deployment_sha256"], bootstrap["source_inventory_sha256"],
        bootstrap["supervisor_manifest_sha256"],
    ))
    identity = candidate.deployment["identity"]
    if (candidate.deployment_sha256 != bootstrap["deployment_sha256"] or
            candidate.production_ready is not False or
            identity["trust_root"] != bootstrap["trust_root"] or
            identity["layout_mode"] != bootstrap["layout_mode"] or
            candidate.deployment["administration"]["work_root"] != bootstrap["work_root"] or
            dict(candidate.component_bytes) != sources):
        raise ValueError("qualification candidate differs from pinned registry")
    probe = _exec_pinned_module(
        "retryloom.replay.host_probe", sources["probe"],
        replay_root + "/host_probe.py",
    )
    return candidate, protocol, policy, probe


def _qualification_session_invocation(bootstrap, aggregate_raw, session_raw, candidate,
                                      policy, protocol, catalog):
    """S-side check that the session context binds the aggregate (A2 §6.2)."""
    aggregate = policy.decode_operation_context(aggregate_raw)
    context = policy.decode_operation_context(session_raw)
    request = protocol.validate_request(context["request"])
    if (request.deployment_sha256 != candidate.deployment_sha256 or
            request.deployment_sha256 != bootstrap["deployment_sha256"] or
            request.runtime_inventory_sha256 != candidate.runtime_inventory_sha256 or
            request.supervisor_manifest_sha256 != candidate.supervisor_manifest_sha256 or
            request.policy_sha256 != policy.build_qualification_policy_binding(
                candidate, request.layout, request.operation).sha256):
        raise ValueError("qualification request does not bind the candidate")
    session_fields = ("run_id", "nonce", "request_sha256")
    for value in (aggregate, context):
        if value["request_sha256"] != protocol.request_sha256_for(
                request, value["run_id"], value["nonce"]):
            raise ValueError("qualification context request digest mismatch")
    if ({key: item for key, item in aggregate.items() if key not in session_fields} !=
            {key: item for key, item in context.items() if key not in session_fields}):
        raise ValueError("qualification session does not bind the aggregate context")
    invocation_id = bootstrap["invocation_id"]
    if invocation_id is None:
        if session_raw != aggregate_raw:
            raise ValueError("aggregate session context mismatch")
        return context, request, None
    if context["run_id"] == aggregate["run_id"] or context["nonce"] == aggregate["nonce"]:
        raise ValueError("fault scenario reused the aggregate session")
    invocation = next((item for item in catalog if item[0] == invocation_id), None)
    if invocation is None or invocation[1] not in _QUALIFICATION_FAULT_TESTS:
        raise ValueError("not a fixed qualification fault scenario")
    return context, request, invocation


def _open_qualification_probe_directory() -> int:
    probe_fd = os.open(
        "probe", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
        getattr(os, "O_CLOEXEC", 0),
    )
    info = os.fstat(probe_fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o700):
        os.close(probe_fd)
        raise ValueError("invalid probe rendezvous directory")
    return probe_fd

def _recover_escaped(identities, deadline_ns: int) -> bool:
    """Recover known escaped PIDs inside the caller's shared stop/drain budget."""
    if not identities:
        return time.monotonic_ns() < deadline_ns
    lib = _libproc()
    for identity in identities:
        if time.monotonic_ns() >= deadline_ns:
            return False
        state, _ = _identity_state(lib, identity)
        if time.monotonic_ns() >= deadline_ns:
            return False
        if state == "same":
            try:
                os.kill(identity.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    while time.monotonic_ns() < deadline_ns:
        all_gone = True
        for item in identities:
            if time.monotonic_ns() >= deadline_ns:
                return False
            state, _ = _identity_state(lib, item)
            if time.monotonic_ns() >= deadline_ns:
                return False
            all_gone &= state in ("absent", "reused")
        if all_gone:
            return time.monotonic_ns() < deadline_ns
        time.sleep(min(0.005, max(0.0, (deadline_ns - time.monotonic_ns()) / 1_000_000_000)))
    return False


def _has_fixed_group_chain(identities: dict[int, ProcessIdentity],
                           pgid: int) -> bool:
    group = [item for item in identities.values() if item.pgid == pgid]
    if len(group) != 3 or len({item.pid for item in group}) != 3:
        return False
    by_pid = {item.pid: item for item in group}
    leader = by_pid.get(pgid)
    if leader is None:
        return False
    children = [item for item in group if item.ppid == leader.pid]
    if len(children) != 1:
        return False
    grandchild = [item for item in group if item.ppid == children[0].pid]
    return len(grandchild) == 1



def _run_qualification_fault(
    probe_fd: int, context: dict, request, candidate, probe, protocol,
    invocation: tuple, suite_deadline_ns: int, poll_controller, poll_trigger,
    emit_blocked, audit_ledger,
) -> str:
    """S side of one fault scenario (A2 §6.2) on the shared supervision path.

    The trigger is observed, never assumed: the C cancel frame, EOF of the C→S
    control pipe (not P's stdin), the 100 ms deadline fixture, the 1 MiB channel
    limiter or an escaped PGID member. The P group is then stopped with
    stop_process_group, drained for at most 2 s, and the cause is reported as
    blocked. C evaluates the DriverObservation from its own observations.

    A6 §4.4 evidence: the one P spawn attempt is audited before Popen, the fault
    latch is the observed trigger time, the audit is sealed after the drain and
    before stopped v2, which references SupervisorInvocationEvidence v2 and its
    StopSnapshotEvidence. After C cleanup, SupervisorCleanupEvidence v2 is
    published before the cleanup marker is consumed. Stop, reap, escape
    recovery and drain share one trigger + 2 s budget, never extended.
    """
    invocation_id, test_id, variant, repetition = invocation
    mode = "check" if request.operation == "check" else "provider"
    binding = {
        "run_id": context["run_id"], "nonce": context["nonce"],
        "request_sha256": context["request_sha256"], "invocation_id": invocation_id,
    }
    fixture_value, fixture_raw = _wait_probe_record(
        probe_fd, f"{invocation_id}.fixtures.json", None, suite_deadline_ns, poll_controller,
    )
    fixture = _validate_probe_record_envelope(
        fixture_value, **binding, payload_fields=_FIXTURE_PAYLOAD_FIELDS)
    _validate_probe_record_payload(f"{invocation_id}.fixtures.json", fixture, protocol)
    if (fixture["phase"] != "qualification" or fixture["mode"] != mode or
            (fixture["test_id"], fixture["variant"], fixture["repetition"]) !=
            (test_id, variant, repetition) or
            fixture["targets"] != [] or fixture["before"] != []):
        raise ValueError("fault fixture differs from the fixed scenario")
    argv, env, argv_sha256 = _fixed_probe_command(candidate, request, probe, protocol, mode)
    if not _verify_layout_identities(request):
        raise ValueError("layout changed before the fault scenario")
    channel_limit = protocol.MAX_OUTPUT
    stderr_limit = channel_limit if variant == "stderr_limit" else 4096
    started_ns = time.monotonic_ns()
    deadline_ns = _probe_deadline_ns("qualification", started_ns, suite_deadline_ns, protocol)
    audit = audit_ledger.open(invocation_id)
    attempt = audit.attempt(argv_sha256)
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=request.layout.repository, env=env, shell=False, close_fds=True,
            pass_fds=(), start_new_session=True, umask=0o077, text=False, bufsize=0,
        )
    except (OSError, subprocess.SubprocessError):
        audit.spawn_failed(attempt)
        raise
    process_snapshots = []
    group_ready_sha = None
    stop_deadline_ns = trigger_at_ns = None

    def wire_snapshot(members, observed_at_ns: int) -> dict:
        return {"observed_at_ns": observed_at_ns, "members": [{
            "pid": item.pid, "ppid": item.ppid, "pgid": item.pgid,
            "started_at": list(item.started_at),
        } for item in sorted(members, key=lambda item: item.pid)], "complete": True}

    def latch_trigger() -> None:
        nonlocal stop_deadline_ns, trigger_at_ns
        trigger_at_ns = time.monotonic_ns()
        audit.latch_fault(trigger_at_ns)
        stop_deadline_ns = probe.stop_drain_deadline_ns(trigger_at_ns, suite_deadline_ns)

    identities = {}
    group_ready_identities = None

    def known():
        return tuple(identities[pid] for pid in sorted(identities))

    stdout_data, stderr_data = bytearray(), bytearray()
    open_pipes = {"stdout": process.stdout, "stderr": process.stderr}

    def read_pipes(stop_at_limit: bool):
        for channel, pipe in tuple(open_pipes.items()):
            try:
                chunk = os.read(pipe.fileno(), 65_536)
            except BlockingIOError:
                continue
            if not chunk:
                del open_pipes[channel]
                continue
            target, limit = ((stdout_data, channel_limit) if channel == "stdout"
                             else (stderr_data, stderr_limit))
            target.extend(chunk[:limit - len(target)])
            if stop_at_limit and len(target) >= limit:
                return "output_limit" if limit == channel_limit else "probe_failed"
        return None

    try:
        launch_members = snapshot_process_tree(process.pid)
        process_snapshots.append(wire_snapshot(launch_members, time.monotonic_ns()))
        for item in launch_members:
            identities[item.pid] = item
        leader = identities.get(process.pid)
        if leader is None or leader.pgid != process.pid:
            raise ValueError("probe process identity unavailable")
        audit.spawned(attempt, leader)
        launch_sha = _write_probe_record(probe_fd, f"{invocation_id}.launch.json", {
            "schema_version": 1, **binding, "payload": {
                "fixture_plan_sha256": hashlib.sha256(fixture_raw).hexdigest(),
                "leader": {"pid": leader.pid, "ppid": leader.ppid, "pgid": leader.pgid,
                           "started_at": list(leader.started_at)},
                "pgid": process.pid, "argv_sha256": argv_sha256,
                "started_at_ns": started_ns,
            },
        })
        observer_value, _ = _wait_probe_record(
            probe_fd, f"{invocation_id}.observer-ready.json", None, deadline_ns,
            poll_controller,
        )
        observer = _validate_probe_record_envelope(
            observer_value, **binding, payload_fields=frozenset({
                "launch_sha256", "sample_count", "first_sample_ns"}))
        _validate_probe_record_payload(
            f"{invocation_id}.observer-ready.json", observer, protocol)
        if observer["launch_sha256"] != launch_sha:
            raise ValueError("observer readiness does not bind launch")
        input_raw = protocol.canonical_bytes({
            "protocol": "retryloom-probe-child/1", "run_id": context["run_id"],
            "nonce": context["nonce"], "request_sha256": context["request_sha256"],
            "suite_sha256": candidate.artifact_hashes["probe_suite"],
            "fixture_plan_sha256": hashlib.sha256(fixture_raw).hexdigest(),
            "invocation_id": invocation_id, "phase": "qualification", "mode": mode,
            "test_id": test_id, "variant": variant, "repetition": repetition,
            "deadline_ns": deadline_ns, "repository": request.layout.repository,
            "state_root": request.layout.state_root, "targets": [],
        }) + b"\n"
        input_sha256 = hashlib.sha256(input_raw).hexdigest()
        _write_probe_blob(probe_fd, f"{invocation_id}.input.bin", input_raw,
                          probe.QUALIFICATION_INPUT_LIMIT)
        _write_probe_raw(probe_fd, input_raw, probe.QUALIFICATION_INPUT_LIMIT)
        os.set_blocking(process.stdin.fileno(), False)
        pending = memoryview(input_raw)
        while pending:
            poll_controller()
            if time.monotonic_ns() >= deadline_ns:
                raise TimeoutError("probe input write deadline expired")
            try:
                pending = pending[os.write(process.stdin.fileno(), pending):]
            except BlockingIOError:
                time.sleep(0.001)
        process.stdin.close()
        os.set_blocking(process.stdout.fileno(), False)
        os.set_blocking(process.stderr.fileno(), False)
        running_at = fixture_deadline = cause = None
        current_snapshot = poll_observed_at_ns = None
        while cause is None:
            if time.monotonic_ns() >= deadline_ns:
                cause = "probe_failed"
                break
            cause = read_pipes(True)
            if running_at is None and b"\n" in stdout_data:
                begin = protocol.decode_json_document(
                    bytes(stdout_data[:stdout_data.index(b"\n") + 1]), limit=65_536)
                if (begin.keys() != {"protocol", "invocation_id", "seq", "event", "payload"} or
                        begin["protocol"] != "retryloom-probe-child/1" or
                        begin["invocation_id"] != invocation_id or
                        type(begin["seq"]) is not int or begin["seq"] != 0 or
                        begin["event"] != "begin" or
                        begin["payload"] != {"input_sha256": input_sha256}):
                    raise ValueError("probe begin/input binding mismatch")
                running_at = time.monotonic_ns()
                running_sha = _write_probe_record(
                    probe_fd, f"{invocation_id}.running.json", {
                        "schema_version": 1, **binding, "payload": {
                            "launch_sha256": launch_sha, "input_sha256": input_sha256,
                            "begin_received_at_ns": running_at,
                        },
                    })
                if variant == "group":
                    group_snapshot, observed_at_ns = _wait_fixed_group_snapshot(
                        process, leader, identities, deadline_ns,
                    )
                    group_map = {item.pid: item for item in group_snapshot}
                    identities.update(group_map)
                    group_ready_identities = group_snapshot
                    process_snapshots.append(wire_snapshot(group_snapshot, observed_at_ns))
                    group_ready_sha = _write_probe_record(
                        probe_fd, f"{invocation_id}.group-ready.json", {
                        "schema_version": 1,
                        "contract_id": "candidate_c_pgid_group_v1",
                        **binding,
                        "launch_sha256": launch_sha,
                        "running_sha256": running_sha,
                        "snapshot": {
                            "observed_at_ns": observed_at_ns,
                            "members": [{
                                "pid": item.pid, "ppid": item.ppid, "pgid": item.pgid,
                                "started_at": list(item.started_at),
                            } for item in group_snapshot],
                            "complete": True,
                        },
                    })
                    if time.monotonic_ns() >= deadline_ns:
                        raise TimeoutError("group-ready record deadline expired")
                if variant == "deadline":
                    fixture_deadline = min(
                        deadline_ns, running_at + _QUALIFICATION_DEADLINE_FIXTURE_NS)
            if cause is not None:
                break
            if running_at is None:
                poll_controller()
            else:
                current_snapshot = (
                    snapshot_process_group(process.pid)
                    if variant == "group" else snapshot_process_tree(process.pid)
                )
                poll_observed_at_ns = time.monotonic_ns()
                for item in current_snapshot:
                    previous = identities.get(item.pid)
                    if previous is not None and previous.started_at != item.started_at:
                        cause = cause or "probe_failed"
                    else:
                        identities[item.pid] = item
                    if item.pgid != process.pid:
                        cause = cause or "escaped_process_observed"
                if cause is None:
                    trigger = poll_trigger()
                    if variant == "group" and trigger == "caller_cancelled":
                        current_map = {item.pid: item for item in current_snapshot}
                        if (process.poll() is not None or
                                group_ready_identities is None or
                                current_snapshot != group_ready_identities or
                                not _has_fixed_group_chain(current_map, process.pid)):
                            cause = cause or "probe_failed"
                        else:
                            cause = trigger
                    else:
                        cause = trigger
                if (cause is None and fixture_deadline is not None and
                        time.monotonic_ns() >= fixture_deadline):
                    cause = "watchdog_deadline"
            if cause is None and process.poll() is not None and not open_pipes:
                cause = "probe_failed"
            if cause is None:
                time.sleep(0.001)
        latch_trigger()
        if current_snapshot is not None:
            process_snapshots.append(wire_snapshot(current_snapshot, poll_observed_at_ns))
        remaining_s = min(2.0, (stop_deadline_ns - time.monotonic_ns()) / 1_000_000_000)
        if remaining_s <= 0:
            raise TimeoutError("probe stop deadline expired")
        stop_members = known()
        stop_started_at_ns = time.monotonic_ns()
        stop = stop_process_group(process, stop_members, wait_seconds=remaining_s)
        stop_finished_at_ns = time.monotonic_ns()
    except BaseException:
        # The failure is this invocation's stop latch: one budget from the first
        # latch (or from now when none was taken), never a fresh one afterwards.
        cleanup_deadline_ns = (stop_deadline_ns if stop_deadline_ns is not None else
                               probe.stop_drain_deadline_ns(time.monotonic_ns(),
                                                            suite_deadline_ns))
        reaped = _abort_probe_group(process, known(), deadline_ns=cleanup_deadline_ns)
        recovered = _recover_escaped(
            [item for item in known() if item.pgid != process.pid], cleanup_deadline_ns)
        if not (reaped and recovered):
            raise protocol.ProtocolError("probe cleanup after failure is unverified",
                                         "cleanup_unverified")
        raise
    if not _recover_escaped(
            [identities[pid] for pid in stop.escaped_pids if pid in identities],
            stop_deadline_ns):
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None and not pipe.closed:
                pipe.close()
        raise protocol.ProtocolError("escaped probe cleanup is unverified",
                                     "cleanup_unverified")
    while open_pipes and time.monotonic_ns() < stop_deadline_ns:
        read_pipes(False)
        time.sleep(0.001)
    pipe_drain_complete = not open_pipes
    drain_finished_at_ns = time.monotonic_ns()
    for pipe in (process.stdin, process.stdout, process.stderr):
        if pipe is not None and not pipe.closed:
            pipe.close()
    stderr_raw = bytes(stderr_data)
    if not stderr_raw:
        diagnostic = "empty"
    elif variant == "stderr_limit" and stderr_raw.count(b"x") == len(stderr_raw):
        diagnostic = "qualification_flood"
    else:
        diagnostic = ("probe_internal_error" if stderr_raw == b"probe_internal_error\n"
                      else "invalid")
        stderr_raw = stderr_raw[:4096]
    if diagnostic not in ("empty", "qualification_flood"):
        # A5 §1.2: unknown stderr is not stored, so the required raw evidence
        # cannot exist; no stopped v2 / success-shaped evidence is produced.
        raise ValueError("unclassified probe stderr has no raw evidence")
    if not stdout_data:
        raise ValueError("fault scenario produced no begin event")
    stdout_raw = bytes(stdout_data)
    stderr_sha = _write_probe_blob(
        probe_fd, f"{invocation_id}.stderr.bin", stderr_raw, channel_limit)
    output_sha = _write_probe_blob(
        probe_fd, f"{invocation_id}.output.bin", stdout_raw, channel_limit)
    _write_probe_raw(probe_fd, stderr_raw, channel_limit)
    _write_probe_raw(probe_fd, stdout_raw, channel_limit)
    launch_audit = audit.seal()
    stop_wire = _stop_wire(stop)
    details_fd = _probe_details_dir(probe_fd)
    try:
        stop_raw, stop_snapshot_sha = probe.build_stop_snapshot_evidence(
            binding=binding, stop=stop_wire, members=stop_members)
        _write_probe_blob(details_fd, stop_snapshot_sha, stop_raw, 65_536)
        evidence_raw, evidence_sha = probe.build_supervisor_invocation_evidence(
            binding=binding, input_raw=input_raw, stdout_raw=stdout_raw,
            stderr_raw=stderr_raw,
            stderr_limit=channel_limit if variant == "stderr_limit" else 4095,
            before=[], after=[], process_snapshots=process_snapshots,
            launch_audit=launch_audit, socket_records=[], cause=cause,
            trigger_at_ns=trigger_at_ns, stop_started_at_ns=stop_started_at_ns,
            stop_finished_at_ns=stop_finished_at_ns,
            drain_finished_at_ns=drain_finished_at_ns, snapshot_auxiliary=[],
            stop_snapshot_sha256=stop_snapshot_sha, group_ready_sha256=group_ready_sha)
        _write_probe_blob(details_fd, evidence_sha, evidence_raw, 65_536)
    finally:
        os.close(details_fd)
    stopped_sha = _write_probe_record(probe_fd, f"{invocation_id}.stopped.json", {
        "schema_version": 2, **binding, "payload": {
            "launch_sha256": launch_sha, "child_returncode": process.returncode,
            "stop": stop_wire, "pipe_drain_complete": pipe_drain_complete,
            "output_sha256": output_sha, "output_bytes": len(stdout_raw),
            "stderr_sha256": stderr_sha, "stderr_bytes": len(stderr_raw),
            "stderr_diagnostic": diagnostic, "evidence_sha256": evidence_sha,
        },
    })
    emit_blocked(cause)
    controller_value, controller_raw = _wait_probe_record(
        probe_fd, f"{invocation_id}.controller.json", None, suite_deadline_ns)
    controller = _validate_probe_record_envelope(
        controller_value, **binding, payload_fields=frozenset({
            "fixture_plan_sha256", "launch_sha256", "stopped_sha256",
            "observation_sha256", "accepted", "failure_code"}))
    _validate_probe_record_payload(f"{invocation_id}.controller.json", controller, protocol)
    if (controller["fixture_plan_sha256"] != hashlib.sha256(fixture_raw).hexdigest() or
            controller["launch_sha256"] != launch_sha or
            controller["stopped_sha256"] != stopped_sha or
            controller["failure_code"] != cause):
        raise ValueError("controller record does not bind the fault scenario")
    details_fd = _probe_details_dir(probe_fd)
    try:
        observation, _ = _read_probe_detail(
            details_fd, controller["observation_sha256"], limit=4 * 1024 * 1024)
        leader_wire = {"pid": leader.pid, "ppid": leader.ppid, "pgid": leader.pgid,
                       "started_at": list(leader.started_at)}
        if (observation.keys() != {
                "schema_version", "invocation_id", "before", "after", "samples",
                "process_snapshots"} or observation["schema_version"] != 1 or
                observation["invocation_id"] != invocation_id or
                observation["before"] != [] or observation["after"] != [] or
                type(observation["samples"]) is not list or
                not observation["samples"] or
                any(type(sample) is not dict or sample.get("pgid") != process.pid or
                    sample.get("status") != "clear"
                    for sample in observation["samples"]) or
                type(observation["process_snapshots"]) is not list or
                not any(type(snapshot) is dict and type(snapshot.get("members")) is list and
                        leader_wire in snapshot["members"]
                        for snapshot in observation["process_snapshots"])):
            raise ValueError("controller fault observation is incomplete")
    finally:
        os.close(details_fd)
    cleanup_value, cleanup_raw = _wait_probe_record(
        probe_fd, f"{invocation_id}.cleanup.json", None, suite_deadline_ns)
    cleanup = _validate_probe_record_envelope(
        cleanup_value, **binding, payload_fields=frozenset({
            "controller_sha256", "cleanup_observation_sha256",
            "fixture_cleanup_complete", "escrow_state", "failure_code"}))
    _validate_probe_record_payload(f"{invocation_id}.cleanup.json", cleanup, protocol)
    if (cleanup["controller_sha256"] != hashlib.sha256(controller_raw).hexdigest() or
            cleanup["fixture_cleanup_complete"] is not True or
            cleanup["escrow_state"] != "not_used" or cleanup["failure_code"] is not None):
        raise ValueError("fault scenario cleanup is incomplete")
    details_fd = _probe_details_dir(probe_fd)
    try:
        cleanup_observation, _ = _read_probe_detail(
            details_fd, cleanup["cleanup_observation_sha256"])
    finally:
        os.close(details_fd)
    if (cleanup_observation != {
            "schema_version": 1, "invocation_id": invocation_id, "after": [],
            "layout_identity_sha256": request.layout_identity_sha256,
            "escrow_state": "not_used"} or
            not _verify_layout_identities(request)):
        raise ValueError("fault scenario cleanup observation mismatch")
    # A5 §1.2 / A6 §4.1: S's own cleanup observation is persisted (exclusive,
    # ready-marked) before the existing cleanup marker is consumed.
    _publish_supervisor_cleanup(probe_fd, binding, cleanup_raw, process.pid,
                                request.layout_identity_sha256, probe)
    _consume_probe_cleanup_marker(probe_fd, invocation_id, protocol)
    return cause


def _publish_supervisor_cleanup(probe_fd: int, binding: dict, cleanup_raw: bytes,
                                pgid: int, layout_identity_sha256: str, probe) -> str:
    """SupervisorCleanupEvidence v2 from S's own post-cleanup process observation."""
    members = snapshot_process_group(pgid)
    observed_at_ns = time.monotonic_ns()
    if members:
        raise ValueError("probe group survives the supervisor cleanup check")
    raw, _ = probe.build_supervisor_cleanup_evidence(
        binding=binding, cleanup_sha256=hashlib.sha256(cleanup_raw).hexdigest(),
        observed_at_ns=time.monotonic_ns(), after=[], socket_records=[],
        process_snapshot={"observed_at_ns": observed_at_ns, "members": [], "complete": True},
        layout_identity_sha256=layout_identity_sha256, snapshot_auxiliary=[])
    return _write_probe_record_raw(
        probe_fd, f"{binding['invocation_id']}.supervisor-cleanup.json", raw)


# --- A8 §2.4/§5.2 S phase-2 graph read (aggregate S, pinned probe only) ---------

_PHASE2_SUITE_CLEANUP = "suite-cleanup.json"
_PHASE2_FIXED_RAW = {".input.bin": 65_536, ".output.bin": 1_048_576,
                     ".stderr.bin": 1_048_576}
# CS-level aggregate/terminal records (A8 §2.4); none may precede phase 2.
_PHASE2_AGGREGATE_DOCUMENTS = ("probe-observations.json", "probe-receipt.json",
                               "controller-result.json")
_PHASE2_DIRECTORY_ENTRIES = 65_536
_PHASE2_RAW_BUDGET = 512 * 1024 * 1024


def _phase2_entry_identity(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _phase2_directory_snapshot(directory_fd: int) -> dict[str, tuple]:
    names = os.listdir(directory_fd)
    if len(names) > _PHASE2_DIRECTORY_ENTRIES:
        raise ValueError("probe evidence directory exceeds its bound")
    return {name: _phase2_entry_identity(os.stat(name, dir_fd=directory_fd,
                                                 follow_symlinks=False))
            for name in names}


def _phase2_root_kind(name: str, ids: frozenset) -> str | None:
    """A8 §2.4 closed root scope: fixed records, their existing markers, fixed raw, stores."""
    if name in ("details", "raw"):
        return "store"
    if name.endswith(".ready"):
        return "marker" if _phase2_root_kind(name[:-6], ids) == "record" else None
    if _probe_record_name(name):
        return "record" if name == _PHASE2_SUITE_CLEANUP or name[:8] in ids else None
    return "raw" if name[:8] in ids and name[8:] in _PHASE2_FIXED_RAW else None


def _read_phase2_fixed(probe_fd: int, name: str, limit: int, *, nonempty: bool) -> bytes:
    """Exact bytes of one fixed-name probe entry with identity before/after."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                 dir_fd=probe_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or
                before.st_size > limit or (nonempty and before.st_size == 0)):
            raise ValueError("invalid fixed probe evidence file")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                raise ValueError("short fixed probe evidence")
            chunks.append(chunk)
            remaining -= len(chunk)
        if (_phase2_entry_identity(before) != _phase2_entry_identity(os.fstat(fd)) or
                _phase2_entry_identity(before) != _phase2_entry_identity(
                    os.stat(name, dir_fd=probe_fd, follow_symlinks=False))):
            raise ValueError("fixed probe evidence changed while reading")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _freeze_phase2_inventory(probe_fd: int, expected, probe, protocol):
    """A8 §2.4: enumerate and read the whole held probe area before any traversal.

    Returns (Hfile → bytes, detail Hfiles, suite-cleanup Hfile). Unknown
    basenames, markers without their record, fixed raw without its raw-store
    entry, an aggregate record, or any change during the read are rejected.
    """
    ids = frozenset(slot.invocation_id for slot in expected.catalog)
    control_fd = details_fd = raw_fd = None

    def aggregate_absent():
        for name in _PHASE2_AGGREGATE_DOCUMENTS:
            try:
                os.stat(name, dir_fd=control_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise protocol.ProtocolError("an aggregate record precedes the phase-2 graph",
                                         "probe_failed")

    def open_store(name):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd)
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o700 or
                (info.st_dev, info.st_ino) != root[name][:2]):
            os.close(fd)
            raise protocol.ProtocolError("probe evidence store changed", "identity_mismatch")
        return fd

    try:
        held = os.fstat(probe_fd)
        if (not stat.S_ISDIR(held.st_mode) or held.st_uid != os.geteuid() or
                stat.S_IMODE(held.st_mode) != 0o700):
            raise ValueError("invalid probe evidence directory")
        control_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY |
                             getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd)
        named = os.stat("probe", dir_fd=control_fd, follow_symlinks=False)
        if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino):
            raise protocol.ProtocolError(
                "probe scope is not its control session's probe root", "identity_mismatch")
        aggregate_absent()
        root = _phase2_directory_snapshot(probe_fd)
        if any(_phase2_root_kind(name, ids) is None for name in root):
            raise protocol.ProtocolError("unknown entry in the probe evidence area",
                                         "probe_failed")
        if _PHASE2_SUITE_CLEANUP + ".ready" not in root:
            raise protocol.ProtocolError("suite cleanup is not ready", "probe_failed")
        stores = {"details": {}, "raw": {}}
        if "details" in root:
            details_fd = open_store("details")
            stores["details"] = _phase2_directory_snapshot(details_fd)
        if "raw" in root:
            raw_fd = open_store("raw")
            stores["raw"] = _phase2_directory_snapshot(raw_fd)
        if any(not probe._digest(name) for store in stores.values() for name in store):
            raise protocol.ProtocolError("unknown entry in the probe evidence store",
                                         "probe_failed")
        inventory: dict[str, bytes] = {}

        def keep(raw: bytes) -> str:
            key = hashlib.sha256(raw).hexdigest()
            if inventory.setdefault(key, raw) != raw:
                raise protocol.ProtocolError("probe evidence digest collision",
                                             "identity_mismatch")
            return key

        total = 0
        for name in sorted(stores["details"]):
            if stores["details"][name][5] > 65_536:
                raise protocol.ProtocolError(
                    "individual detail evidence exceeds its bound", "frame_limit")
            raw = _read_probe_detail(details_fd, name, limit=65_536)[1]
            total += len(raw)
            if total > probe._MODE_DETAIL_LIMIT:
                raise protocol.ProtocolError("mode detail evidence exceeds its budget",
                                             "frame_limit")
            keep(raw)
        details = frozenset(stores["details"])
        total = 0
        for name in sorted(stores["raw"]):
            raw = _read_probe_raw(raw_fd, name, 1 << 20)
            total += len(raw)
            if total > _PHASE2_RAW_BUDGET:
                raise protocol.ProtocolError("raw evidence exceeds its budget", "frame_limit")
            keep(raw)
        suite = None
        for name in sorted(root):
            kind = _phase2_root_kind(name, ids)
            identity = root[name]
            if kind == "marker":
                if (not stat.S_ISREG(identity[2]) or stat.S_IMODE(identity[2]) != 0o600 or
                        identity[3] != os.geteuid() or identity[4:6] != (1, 0) or
                        name[:-6] not in root):
                    raise protocol.ProtocolError("invalid probe ready marker", "probe_failed")
            elif kind == "raw":
                raw = _read_phase2_fixed(probe_fd, name, _PHASE2_FIXED_RAW[name[8:]],
                                         nonempty=False)
                if hashlib.sha256(raw).hexdigest() not in stores["raw"]:
                    raise protocol.ProtocolError(
                        "fixed raw evidence has no raw-store entry", "probe_failed")
            elif kind == "record":
                key = keep(_read_phase2_fixed(probe_fd, name, 65_536, nonempty=True))
                if name == _PHASE2_SUITE_CLEANUP:
                    suite = key
        if suite is None:
            raise protocol.ProtocolError("suite cleanup is not ready", "probe_failed")
        if (_phase2_directory_snapshot(probe_fd) != root or
                (details_fd is not None and
                 _phase2_directory_snapshot(details_fd) != stores["details"]) or
                (raw_fd is not None and _phase2_directory_snapshot(raw_fd) != stores["raw"])):
            raise protocol.ProtocolError("probe evidence area changed while reading",
                                         "identity_mismatch")
        aggregate_absent()
        return inventory, details, suite
    except OSError as error:
        failure = protocol.ProtocolError("probe evidence inventory failed", "probe_failed")
        failure.native_errno = error.errno
        raise failure from None
    finally:
        for fd in (control_fd, details_fd, raw_fd):
            if fd is not None:
                os.close(fd)


def _phase2_reference_closure(pending: list, inventory: dict, entries: dict,
                              probe, protocol) -> None:
    """Follow pinned registry edges from `pending`, binding each target to its bytes."""
    while pending:
        edge, ref = pending.pop()
        key = probe._ref_key(edge, ref)
        if key in entries:
            continue
        raw = inventory.get(key)
        if raw is None:
            raise protocol.ProtocolError("phase-2 graph lacks a referenced record",
                                         "probe_failed")
        if edge.kind != "hfile" and ref["bytes"] != len(raw):
            raise protocol.ProtocolError("evidence bytes differ from their reference",
                                         "identity_mismatch")
        if len(edge.targets) == 1 and probe.RECORD_TYPES[edge.targets[0]].storage == "raw":
            probe.check_binding(edge, ref, raw)
        else:
            name, value = probe.decode_record(edge, ref, raw)
            pending.extend((child, item) for child, refs in probe.references(name, value)
                           for item in refs)
        entries[key] = raw


def _read_phase2_graph(probe_fd: int, expected, probe, protocol, policy):
    """A8 §5.2 S IO adapter: the ready phase-2 closure as the pinned Phase2GraphInput.

    Freezes the whole held probe area, then splits it into the phase-2
    closure of suite-cleanup v2, exactly one same-context
    ObserverControlEvidence closure found in details, and the fixed transport
    (markers, fixed raw already bound to raw entries). Anything else is
    rejected, never dropped. Without a control root no view is built
    (contract_unsupported). Uses only the pinned probe registry.
    """
    if (type(probe_fd) is not int or probe_fd < 3 or
            type(expected) is not probe.GraphExpectation):
        raise protocol.ProtocolError("invalid phase-2 graph scope", "probe_failed")
    inventory, details, suite = _freeze_phase2_inventory(probe_fd, expected, probe, protocol)
    control_type = probe.RECORD_TYPES["ObserverControlEvidence"]

    def root(key: str, name: str):
        record_type = probe.RECORD_TYPES[name]
        value = probe._canonical_record(inventory[key], record_type.limit, name)
        if not probe._matches(record_type, value):
            raise policy.HostPolicyError(f"evidence graph root is not {name}")
        return value, [(edge, ref) for edge, refs in probe.references(name, value)
                       for ref in refs]

    try:
        _, pending = root(suite, "QualificationSuiteCleanup")
        phase2 = {expected.context: expected.context_raw, suite: inventory[suite]}
        _phase2_reference_closure(pending, inventory, phase2, probe, protocol)
        roots = []
        for key in sorted(details):
            if len(inventory[key]) > control_type.limit:
                continue
            value = protocol.decode_json_document(inventory[key], limit=control_type.limit)
            if (type(value) is dict and probe._matches(control_type, value) and
                    value.get("qualification_context_sha256") == expected.context):
                roots.append(key)
        if len(roots) > 1:
            raise protocol.ProtocolError("phase-2 evidence area has duplicate control roots",
                                         "probe_failed")
        control: dict[str, bytes] = {}
        if roots:
            evidence, pending = root(roots[0], "ObserverControlEvidence")
            control[roots[0]] = inventory[roots[0]]
            _phase2_reference_closure(pending, inventory, control, probe, protocol)
            probe.validate_observer_control_evidence(evidence, trial_records=[
                probe._canonical_record(control[ref], 65_536, "observer control trial")
                for ref in evidence["trials"]])
        if inventory.keys() - phase2.keys() - control.keys():
            raise protocol.ProtocolError("phase-2 evidence area has orphan or excess records",
                                         "probe_failed")
        if not roots:
            error = protocol.ProtocolError("phase-2 graph has no observer-control closure",
                                           "contract_unsupported")
            error.private_reason = "observer_control_closure_unsupported"
            raise error
        return probe.Phase2GraphInput(expected.context, suite, probe.GraphBytes(
            tuple(probe.StoredBytes(key, phase2[key]) for key in sorted(phase2))))
    except policy.HostPolicyError as error:
        failure = protocol.ProtocolError("phase-2 evidence closure is inconsistent",
                                         "probe_failed")
        failure.private_reason = str(error)
        raise failure from None


def _verify_qualification_phase2(probe_fd: int, aggregate_raw: bytes, mode: str,
                                 deadline_ns: int, poll_controller, probe, protocol, policy):
    """A8 §6.2 aggregate S: existing suite-cleanup ready → pinned verify_phase2_graph.

    The pinned core ends in rejection or contract_unsupported; no result is
    derived and nothing is published from here (A8 §6.4).
    """
    expected = probe._issue_graph_expectation(mode, aggregate_raw)
    _wait_probe_ready(probe_fd, _PHASE2_SUITE_CLEANUP, deadline_ns, poll_controller)
    graph = _read_phase2_graph(probe_fd, expected, probe, protocol, policy)
    probe.verify_phase2_graph(graph, expected=expected)
    raise protocol.ProtocolError("qualification aggregate result derivation is unsupported",
                                 "contract_unsupported")


def _serve_qualification_stdio(bootstrap, aggregate_raw, session_raw, candidate,
                               protocol, policy, probe, stdin, stdout) -> int:
    """Serve one qualification session over the existing A1 /2 C↔S channel."""
    session = protocol.ProtocolSession(protocol.SUPERVISOR)
    reader = _DeadlineFrameReader(stdin, protocol)
    suite_deadline_ns = bootstrap["suite_deadline_ns"]
    state = {"seq": 0, "request_sha256": None, "blocked": False}

    def emit(event, payload):
        frame = session.send({
            "protocol": protocol.PROTOCOL, "run_id": session._run_id,
            "nonce": session._nonce, "seq": state["seq"], "event": event,
            "payload": payload,
        })
        state["seq"] += 1
        stdout.write(frame)
        stdout.flush()

    def blocked(phase, code):
        state["blocked"] = True
        emit("blocked", {"request_sha256": state["request_sha256"], "phase": phase,
                         "reason_code": code})
        return 0

    def poll_controller():
        if not reader.has_data():
            return
        frame = session.receive(reader.read(suite_deadline_ns))
        if frame.event == "cancel":
            raise _ControllerCancelled(frame.payload["reason_code"])
        raise protocol.ProtocolError("unexpected controller frame", "protocol_invalid")

    def poll_trigger():
        if not reader.has_data():
            return None
        try:
            frame = session.receive(reader.read(suite_deadline_ns))
        except protocol.ProtocolError as error:
            if error.code == "controller_eof":
                return "controller_eof"
            raise
        if frame.event == "cancel":
            return frame.payload["reason_code"]
        raise protocol.ProtocolError("unexpected controller frame", "protocol_invalid")

    try:
        hello = session.receive(reader.read(
            min(suite_deadline_ns, time.monotonic_ns() + 5_000_000_000)))
        if hello.event != "hello":
            return 1
        try:
            mode = ("check" if policy.decode_operation_context(session_raw)["request"][
                "operation"] == "check" else "provider")
            catalog = probe._probe_invocations("qualification", mode)
            context, request, invocation = _qualification_session_invocation(
                bootstrap, aggregate_raw, session_raw, candidate, policy, protocol, catalog)
            if (hello.run_id, hello.nonce) != (context["run_id"], context["nonce"]):
                raise ValueError("hello does not bind the qualification session")
        except (KeyError, TypeError, ValueError, protocol.ProtocolError,
                policy.HostPolicyError):
            return blocked("handshake", "input_binding_mismatch")
        emit("hello", {"implementation_version": "1.0.0",
                       "capabilities": list(protocol.CAPABILITIES)})
        try:
            prepare = session.receive(reader.read(suite_deadline_ns))
        except TimeoutError:
            return blocked("prepare", "watchdog_deadline")
        if prepare.event != "prepare":
            return 1
        state["request_sha256"] = prepare.payload["request_sha256"]
        if (prepare.payload["request_sha256"] != context["request_sha256"] or
                protocol.request_wire(prepare.parsed) != context["request"]):
            return blocked("prepare", "input_binding_mismatch")
        if not _verify_layout_identities(request):
            return blocked("prepare", "layout_invalid")
        try:
            probe_fd = _open_qualification_probe_directory()
            try:
                if invocation is not None:
                    raise protocol.ProtocolError(
                        "qualification fault evidence closure is unsupported",
                        "contract_unsupported")
                # A8 §6.2: S's ordinary evidence, then the existing suite-cleanup
                # ready boundary, then the pinned phase-2 core. S has no ordinary
                # qualification producer (A6 §4.2–4.4), so no fixture is read, no
                # P is spawned and no v2 suite-cleanup can close: refuse first.
                if any(item[1] not in _QUALIFICATION_FAULT_TESTS for item in catalog):
                    raise protocol.ProtocolError(
                        "supervisor ordinary qualification evidence is unsupported",
                        "contract_unsupported")
                _verify_qualification_phase2(
                    probe_fd, aggregate_raw, mode, suite_deadline_ns, poll_controller,
                    probe, protocol, policy)
            finally:
                os.close(probe_fd)
        except _ControllerCancelled as cancelled:
            code = cancelled.args[0] if cancelled.args else "caller_cancelled"
        except TimeoutError:
            code = ("watchdog_deadline" if time.monotonic_ns() >= suite_deadline_ns
                    else "probe_failed")
        except protocol.ProtocolError as error:
            code = (error.code if error.code in (
                "controller_eof", "contract_unsupported", "cleanup_unverified",
                "identity_mismatch", "frame_limit") else "probe_failed")
        except (OSError, ValueError, TypeError, KeyError, RuntimeError,
                subprocess.SubprocessError, policy.HostPolicyError):
            code = "probe_failed"
        if state["blocked"]:
            return 1
        return blocked("prepare", code)
    except (OSError, RuntimeError, TimeoutError, subprocess.SubprocessError,
            protocol.ProtocolError):
        session.latch()
        return 1


def _run_qualification_bootstrap() -> int:
    bootstrap, aggregate_raw, session_raw = _read_qualification_bootstrap()
    candidate, protocol, policy, probe = _load_qualification_registry(bootstrap)
    return _serve_qualification_stdio(
        bootstrap, aggregate_raw, session_raw, candidate, protocol, policy, probe,
        sys.stdin.buffer, sys.stdout.buffer,
    )


def _qualification_entrypoint() -> int:
    """Fixed qualification-only entry; production startup is not reachable here."""
    try:
        if (sys.argv[1:] != [QUALIFICATION_ARGV_FLAG] or not sys.flags.isolated or
                not sys.flags.no_site or not sys.flags.dont_write_bytecode):
            return 1
        return _run_qualification_bootstrap()
    except (OSError, ValueError, TypeError, KeyError, ImportError, SyntaxError):
        return 1


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint32), ("status", ctypes.c_uint32),
        ("xstatus", ctypes.c_uint32), ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32), ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32), ("ruid", ctypes.c_uint32),
        ("rgid", ctypes.c_uint32), ("svuid", ctypes.c_uint32),
        ("svgid", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32),
        ("nfiles", ctypes.c_uint32), ("pgid", ctypes.c_uint32),
        ("pjobc", ctypes.c_uint32), ("ttydev", ctypes.c_uint32),
        ("tpgid", ctypes.c_uint32), ("nice", ctypes.c_int32),
        ("start_sec", ctypes.c_uint64), ("start_usec", ctypes.c_uint64),
    ]


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    pid: int
    ppid: int
    pgid: int
    started_at: tuple[int, int]


@dataclass(frozen=True, slots=True)
class StopReceipt:
    pgid: int
    stopped_pids: tuple[int, ...]
    escaped_pids: tuple[int, ...]
    surviving_group_pids: tuple[int, ...]
    pgid_stopped: bool
    leader_reaped: bool
    failure_code: str | None
    snapshot_sha256: str
    sweep_complete: bool
    evidence_complete: bool
    termination_scope: str = field(default="process_group", init=False)
    all_descendants_termination_verified: bool = field(default=False, init=False)
@dataclass(frozen=True, slots=True)
class ProcessSupervisionResult:
    request_sha256: str
    status: str
    reason_code: str
    child_returncode: int | None
    stdout_bytes: int
    stderr_bytes: int
    stdout_sha256: str
    stderr_sha256: str
    output_limit_reached: bool
    duration_ns: int
    stop: StopReceipt
    pipe_drain_complete: bool
    layout_unchanged: bool
    cleanup_disposition: str



def _libproc():
    if sys.platform != "darwin":
        raise RuntimeError("host process supervision requires macOS libproc")
    library = ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib"
    lib = ctypes.CDLL(library, use_errno=True)
    lib.proc_listchildpids.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    lib.proc_listchildpids.restype = ctypes.c_int
    lib.proc_listpgrppids.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    lib.proc_listpgrppids.restype = ctypes.c_int
    lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.proc_listallpids.restype = ctypes.c_int
    lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                 ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidinfo.restype = ctypes.c_int
    if ctypes.sizeof(_ProcBsdInfo) != _PROC_PIDTBSDINFO_SIZE:
        raise RuntimeError("unexpected proc_bsdinfo layout")
    return lib


def _pid_list(function, argument=0) -> tuple[int, ...]:
    capacity = 256
    while capacity <= _MAX_PID_BUFFER:
        values = (ctypes.c_int * capacity)()
        count = function(argument, values, ctypes.sizeof(values))
        if count < 0:
            raise OSError(ctypes.get_errno(), "libproc process enumeration failed")
        if count < capacity:
            return tuple(sorted({pid for pid in values[:count] if pid > 0}))
        capacity *= 2
    raise RuntimeError("libproc process enumeration exceeded the bounded PID buffer")

def _all_pid_list(lib) -> tuple[int, ...]:
    capacity = 256
    while capacity <= _MAX_PID_BUFFER:
        values = (ctypes.c_int * capacity)()
        count = lib.proc_listallpids(values, ctypes.sizeof(values))
        if count < 0:
            raise OSError(ctypes.get_errno(), "libproc process enumeration failed")
        if count < capacity:
            return tuple(sorted({pid for pid in values[:count] if pid > 0}))
        capacity *= 2
    raise RuntimeError("libproc process enumeration exceeded the bounded PID buffer")


def _process_info(lib, pid: int) -> ProcessIdentity | None:
    info = _ProcBsdInfo()
    size = lib.proc_pidinfo(pid, _PROC_PIDTBSDINFO, 0,
                            ctypes.byref(info), ctypes.sizeof(info))
    if size == 0:
        return None
    if size != ctypes.sizeof(info) or info.pid != pid:
        raise OSError(ctypes.get_errno(), "libproc process identity lookup failed")
    return ProcessIdentity(pid, info.ppid, info.pgid,
                           (info.start_sec, info.start_usec))


def snapshot_process_tree(root_pid: int) -> tuple[ProcessIdentity, ...]:
    """Capture the currently reachable PPID tree with PID start-time identity."""
    lib = _libproc()
    found: dict[int, ProcessIdentity] = {}
    pending = [root_pid]
    while pending:
        parent = pending.pop()
        identity = _process_info(lib, parent)
        if identity is None:
            continue
        found[parent] = identity
        for child in _pid_list(lib.proc_listchildpids, parent):
            if child not in found and child not in pending:
                pending.append(child)
    return tuple(found[pid] for pid in sorted(found))

class _ProcessGroupSnapshotChanged(RuntimeError):
    pass


def snapshot_process_group(pgid: int) -> tuple[ProcessIdentity, ...]:
    """Capture every currently listed member of a PGID with stable identities."""
    if type(pgid) is not int or not 1 <= pgid <= 2_147_483_647:
        raise ValueError("invalid process group")
    lib = _libproc()
    pids = _pid_list(lib.proc_listpgrppids, pgid)
    if len(pids) > 1024:
        raise RuntimeError("process group exceeds the snapshot bound")
    identities = []
    for pid in pids:
        identity = _process_info(lib, pid)
        if identity is None or identity.pgid != pgid:
            raise _ProcessGroupSnapshotChanged("process group changed during snapshot")
        identities.append(identity)
    if _pid_list(lib.proc_listpgrppids, pgid) != pids:
        raise _ProcessGroupSnapshotChanged("process group changed during snapshot")
    for expected in identities:
        if _process_info(lib, expected.pid) != expected:
            raise _ProcessGroupSnapshotChanged("process identity changed during snapshot")
    return tuple(identities)


def _has_fixed_group_snapshot_chain(
    members: tuple[ProcessIdentity, ...], pgid: int,
) -> bool:
    if len(members) != 3 or len({item.pid for item in members}) != 3:
        return False
    by_pid = {item.pid: item for item in members}
    leader = by_pid.get(pgid)
    if leader is None:
        return False
    children = [item for item in members if item.ppid == leader.pid]
    if len(children) != 1:
        return False
    grandchildren = [
        item for item in members if item.ppid == children[0].pid
    ]
    return len(grandchildren) == 1


def _wait_fixed_group_snapshot(
    process, leader: ProcessIdentity, identities: dict[int, ProcessIdentity],
    deadline_ns: int,
) -> tuple[tuple[ProcessIdentity, ...], int]:
    """Wait only within the invocation deadline for the fixed live PGID chain."""
    while True:
        if process.poll() is not None:
            raise ValueError("group leader exited before a complete snapshot")
        if time.monotonic_ns() >= deadline_ns:
            raise TimeoutError("group-ready snapshot deadline expired")
        try:
            group_snapshot = snapshot_process_group(process.pid)
        except _ProcessGroupSnapshotChanged:
            group_snapshot = ()
        observed_at_ns = time.monotonic_ns()
        if observed_at_ns >= deadline_ns or process.poll() is not None:
            raise TimeoutError("group-ready snapshot deadline expired")
        if len(group_snapshot) > 3:
            raise ValueError("group-ready snapshot has extra members")
        if len(group_snapshot) == 3:
            group_map = {item.pid: item for item in group_snapshot}
            if (len(group_map) != 3 or
                    tuple(item.pid for item in group_snapshot) !=
                    tuple(sorted(group_map)) or
                    any(item.pgid != process.pid for item in group_snapshot) or
                    not _has_fixed_group_snapshot_chain(
                        group_snapshot, process.pid,
                    ) or
                    group_map.get(process.pid) != leader or
                    any(item.pid in identities and
                        identities[item.pid].started_at != item.started_at
                        for item in group_snapshot)):
                raise ValueError("group-ready process snapshot is invalid")
            return group_snapshot, observed_at_ns
        remaining_ns = deadline_ns - time.monotonic_ns()
        if remaining_ns <= 0:
            raise TimeoutError("group-ready snapshot deadline expired")
        time.sleep(min(0.001, remaining_ns / 1_000_000_000))


def _group_members(lib, pgid: int) -> tuple[int, ...]:
    pids = _pid_list(lib.proc_listpgrppids, pgid)
    members = []
    for pid in pids:
        identity = _process_info(lib, pid)
        if identity is not None and identity.pgid == pgid:
            members.append(pid)
    return tuple(sorted(members))


def _identity_state(lib, identity: ProcessIdentity) -> tuple[str, ProcessIdentity | None]:
    current = _process_info(lib, identity.pid)
    if current is not None:
        if current.started_at == identity.started_at:
            return "same", current
        return "reused", current
    try:
        os.kill(identity.pid, 0)
    except ProcessLookupError:
        return "absent", None
    except PermissionError:
        return "unknown", None
    return "unknown", None


def _group_exists(pgid: int) -> bool | None:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return None
    return True


def _snapshot_sha256(snapshots: tuple[ProcessIdentity, ...]) -> str:
    encoded = json.dumps(
        [[{
            "pid": item.pid,
            "ppid": item.ppid,
            "pgid": item.pgid,
            "started_at": list(item.started_at),
        } for item in snapshots]],
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _bounded_pids(values: set[int]) -> tuple[tuple[int, ...], bool]:
    if len(values) > 1024:
        return (), False
    return tuple(sorted(values)), True


def stop_process_group(process: subprocess.Popen, snapshots: tuple[ProcessIdentity, ...],
                       *, wait_seconds: float = 2.0) -> StopReceipt:
    """Stop the supervisor-owned PGID; escaped groups are detected best-effort.

    This does not guarantee termination of descendants that leave the PGID.
    """
    if (not isinstance(process, subprocess.Popen) or type(process.pid) is not int or
            not 1 <= process.pid <= 2147483647):
        raise TypeError("a live supervisor-owned process is required")
    pgid = process.pid
    if type(wait_seconds) not in (int, float) or not 0 < wait_seconds <= 2:
        raise ValueError("invalid stop verification interval")
    if type(snapshots) is not tuple or any(type(item) is not ProcessIdentity
                                           for item in snapshots):
        raise TypeError("invalid process snapshot")
    for item in snapshots:
        if (type(item.pid) is not int or not 1 <= item.pid <= 2147483647 or
                type(item.ppid) is not int or not 0 <= item.ppid <= 2147483647 or
                type(item.pgid) is not int or not 1 <= item.pgid <= 2147483647 or
                type(item.started_at) is not tuple or len(item.started_at) != 2 or
                type(item.started_at[0]) is not int or
                not 0 <= item.started_at[0] <= 18446744073709551615 or
                type(item.started_at[1]) is not int or
                not 0 <= item.started_at[1] <= 999999):
            raise TypeError("invalid process identity")
    snapshot_pids = tuple(item.pid for item in snapshots)
    if snapshot_pids != tuple(sorted(set(snapshot_pids))):
        raise ValueError("process snapshot must be a PID-sorted set")
    if not any(item.pid == pgid and item.pgid == pgid for item in snapshots):
        raise ValueError("process snapshot does not contain the new-session leader")

    lib = _libproc()
    deadline = time.monotonic() + wait_seconds
    failure_code = None
    observation_complete = True
    while True:
        exists = _group_exists(pgid)
        if exists is False:
            break
        if exists is None:
            failure_code = "process_group_presence_unverified"
            observation_complete = False
            break
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            failure_code = "signal_permission_denied"
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            failure_code = "process_group_stop_timeout"
            break
        try:
            process.wait(timeout=min(0.02, remaining))
        except subprocess.TimeoutExpired:
            pass
        time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))

    try:
        process.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        failure_code = failure_code or "process_group_stop_timeout"

    surviving = set(_group_members(lib, pgid))
    exists = _group_exists(pgid)
    if exists is None:
        failure_code = failure_code or "process_group_presence_unverified"
        observation_complete = False
    elif exists and not surviving:
        failure_code = failure_code or "process_group_members_unverified"
        observation_complete = False
    try:
        swept_pids = set(_all_pid_list(lib))
        sweep_complete = True
    except (OSError, RuntimeError):
        swept_pids = None
        sweep_complete = False
        observation_complete = False
        failure_code = failure_code or "escaped_process_sweep_unverified"
    escaped = set()
    stopped = set()
    for identity in snapshots:
        if swept_pids is not None and identity.pid not in swept_pids:
            state, current = "absent", None
        else:
            state, current = _identity_state(lib, identity)
        if state == "same" and current is not None:
            if current.pgid != pgid:
                escaped.add(identity.pid)
            else:
                surviving.add(identity.pid)
        elif state in {"absent", "reused"}:
            stopped.add(identity.pid)
        else:
            observation_complete = False
            failure_code = failure_code or "process_identity_unverified"

    stopped_pids, stopped_complete = _bounded_pids(stopped)
    escaped_pids, escaped_complete = _bounded_pids(escaped)
    surviving_pids, surviving_complete = _bounded_pids(surviving)
    pid_lists_complete = stopped_complete and escaped_complete and surviving_complete
    if not pid_lists_complete:
        failure_code = "stop_receipt_limit"
        observation_complete = False
    if surviving:
        failure_code = failure_code or "process_group_survivors"
    leader_reaped = process.returncode is not None
    if not leader_reaped:
        failure_code = failure_code or "leader_reap_unconfirmed"
    pgid_stopped = exists is False and not surviving and leader_reaped and failure_code is None
    return StopReceipt(
        pgid, stopped_pids, escaped_pids, surviving_pids, pgid_stopped,
        leader_reaped, failure_code, _snapshot_sha256(snapshots), sweep_complete,
        observation_complete and pid_lists_complete,
    )


def _compile_module_registry(deployment):
    """Compile retained components on the controller side, without executing them."""
    from . import host_policy

    if not host_policy.is_verified_deployment(deployment):
        raise ValueError("deployment was not issued by the verifier")
    components = deployment.component_bytes
    modules = (
        ("supervisor", "retryloom.replay.host_supervisor", "host_supervisor.py"),
        ("policy", "retryloom.replay.host_policy", "host_policy.py"),
        ("protocol", "retryloom.replay.host_protocol", "host_protocol.py"),
        ("probe", "retryloom.replay.host_probe", "host_probe.py"),
    )
    expected = {item[0] for item in modules} | {"sandbox_template"}
    if (type(components) is not MappingProxyType or set(components) != expected or
            any(type(value) is not bytes for value in components.values())):
        raise ValueError("invalid retained components")
    return MappingProxyType({
        module: compile(components[component], filename, "exec", dont_inherit=True)
        for component, module, filename in modules
    })


def run_supervisor(deployment):
    """Reject runtime startup until an adopted, production-ready deployment exists."""
    from .host_boundary import _require_production_deployment
    from .host_protocol import ProtocolError

    _require_production_deployment(deployment)
    raise ProtocolError("host runtime qualification is unavailable",
                        "contract_unsupported")








def _has_hardlinked_files(root: str) -> bool:
    pending = [root]
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                    return True
                if stat.S_ISDIR(info.st_mode):
                    pending.append(entry.path)
    return False


def _verify_layout_identities(request) -> bool:
    """Re-check layout identities and reject hardlinks in writable roots."""
    try:
        for identity in request.layout.identities:
            info = os.lstat(identity.path)
            mode = stat.S_IMODE(info.st_mode)
            if (info.st_dev != identity.device or info.st_ino != identity.inode or
                    info.st_uid != identity.owner or mode != identity.mode):
                return False
        repository = request.layout.repository
        state_root = request.layout.state_root
        if os.path.commonpath((repository, state_root)) == state_root:
            roots = (state_root,)
        else:
            roots = (repository, state_root)
        return not any(_has_hardlinked_files(root) for root in roots)
    except (OSError, ValueError):
        return False


def _supervise_snapshot_failure(
    process, request, request_sha256, send_frame, start_ns, leader,
):
    try:
        send_frame("started", {
            "request_sha256": request_sha256, "launch_attempts": 1,
            "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
            "launch_result": "spawned",
            "leader": {
                "pid": leader.pid, "ppid": leader.ppid, "pgid": leader.pgid,
                "started_at": list(leader.started_at),
            },
            "pgid": process.pid,
        })
    except (OSError, RuntimeError, ValueError, TypeError, host_protocol.ProtocolError):
        if not _abort_probe_group(process, (leader,)):
            raise host_protocol.ProtocolError("probe cleanup is unverified",
                                              "cleanup_unverified") from None
        raise
    try:
        observed = stop_process_group(process, (leader,))
        failure_code = "process_identity_unverified"
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except PermissionError:
                failure_code = "signal_permission_denied"
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                failure_code = "process_group_stop_timeout"
        receipt = StopReceipt(
            observed.pgid, observed.stopped_pids, observed.escaped_pids,
            observed.surviving_group_pids, False, process.returncode is not None,
            failure_code, observed.snapshot_sha256, observed.sweep_complete, False,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.SubprocessError:
            pass
        receipt = StopReceipt(
            process.pid, (), (), (), False, process.returncode is not None,
            "process_identity_unverified", _snapshot_sha256((leader,)), False, False,
        )
    finally:
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None and not pipe.closed:
                pipe.close()
    return ProcessSupervisionResult(
        request_sha256=request_sha256, status="aborted",
        reason_code="cleanup_unverified", child_returncode=process.returncode,
        stdout_bytes=0, stderr_bytes=0,
        stdout_sha256=hashlib.sha256(b"").hexdigest(),
        stderr_sha256=hashlib.sha256(b"").hexdigest(),
        output_limit_reached=False, duration_ns=time.monotonic_ns() - start_ns,
        stop=receipt, pipe_drain_complete=False,
        layout_unchanged=_verify_layout_identities(request),
        cleanup_disposition="quarantine",
    )


def _supervise_spawned_child(process, host_protocol, prompt, request, request_sha256,
                             send_frame, start_ns, deadline):
    """Stream one already-started process, stopping at deadline or output cap."""
    snapshot_failed = False
    try:
        snapshots = snapshot_process_tree(process.pid)
    except (OSError, RuntimeError):
        try:
            leader = _process_info(_libproc(), process.pid)
        except (OSError, RuntimeError):
            leader = None
        if leader is None or leader.pid != process.pid or leader.pgid != process.pid:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.SubprocessError:
                pass
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe is not None and not pipe.closed:
                    pipe.close()
            raise RuntimeError("spawned child identity could not be verified")
        snapshots = (leader,)
        snapshot_failed = True
    if not snapshots or snapshots[0].pid != process.pid or snapshots[0].pgid != process.pid:
        try:
            leader = _process_info(_libproc(), process.pid)
        except (OSError, RuntimeError):
            leader = None
        if leader is None or leader.pid != process.pid or leader.pgid != process.pid:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.SubprocessError:
                pass
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe is not None and not pipe.closed:
                    pipe.close()
            raise RuntimeError("spawned child identity could not be verified")
        snapshots = (leader,)
        snapshot_failed = True
    if snapshot_failed:
        return _supervise_snapshot_failure(
            process, request, request_sha256, send_frame, start_ns, snapshots[0],
        )
    pending_prompt = memoryview(prompt)
    if process.stdin is not None:
        os.set_blocking(process.stdin.fileno(), False)
        if not pending_prompt:
            process.stdin.close()

    leader = snapshots[0]
    try:
        send_frame("started", {
            "request_sha256": request_sha256,
            "launch_attempts": 1,
            "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
            "launch_result": "spawned",
            "leader": {
                "pid": leader.pid, "ppid": leader.ppid, "pgid": leader.pgid,
                "started_at": list(leader.started_at),
            },
            "pgid": process.pid,
        })
    except (OSError, RuntimeError, ValueError, TypeError, host_protocol.ProtocolError):
        if not _abort_probe_group(process, snapshots):
            raise host_protocol.ProtocolError("probe cleanup is unverified",
                                              "cleanup_unverified") from None
        raise

    out_bytes = err_bytes = 0
    out_hash = hashlib.sha256()
    err_hash = hashlib.sha256()
    chunk_index = {"stdout": 0, "stderr": 0}
    timed_out = False
    output_limit_reached = False
    pipe_eof = {"stdout": False, "stderr": False}
    read_failed = False
    pipes = {"stdout": process.stdout, "stderr": process.stderr}
    for pipe in pipes.values():
        if pipe is not None:
            os.set_blocking(pipe.fileno(), False)

    while True:
        now = time.monotonic_ns()
        if now >= deadline:
            timed_out = True
            break
        exited = process.poll() is not None
        if process.stdin is not None and not process.stdin.closed:
            try:
                written = os.write(process.stdin.fileno(), pending_prompt)
                pending_prompt = pending_prompt[written:]
                if not pending_prompt:
                    process.stdin.close()
            except BlockingIOError:
                pass
            except BrokenPipeError:
                process.stdin.close()
        progressed = False
        for channel in ("stdout", "stderr"):
            if pipe_eof[channel]:
                continue
            pipe = pipes[channel]
            try:
                data = os.read(pipe.fileno(), host_protocol.MAX_CHILD_CHUNK)
            except BlockingIOError:
                continue
            except OSError:
                read_failed = True
                break
            if not data:
                pipe_eof[channel] = True
                continue
            progressed = True
            total = out_bytes if channel == "stdout" else err_bytes
            remaining = host_protocol.MAX_OUTPUT - total
            if len(data) >= remaining:
                data = data[:remaining]
                output_limit_reached = True
            if channel == "stdout":
                out_bytes += len(data)
                out_hash.update(data)
            else:
                err_bytes += len(data)
                err_hash.update(data)
            if data:
                send_frame("child_output", {
                    "request_sha256": request_sha256,
                    "channel": channel,
                    "chunk_index": chunk_index[channel],
                    "data_b64": base64.b64encode(data).decode("ascii"),
                    "raw_bytes": len(data),
                })
                chunk_index[channel] += 1
            if output_limit_reached:
                break
        if output_limit_reached or read_failed or (exited and all(pipe_eof.values())):
            break
        if not progressed:
            time.sleep(min(0.01, max(0, (deadline - time.monotonic_ns()) / 1e9)))

    if timed_out or read_failed or output_limit_reached:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    receipt = stop_process_group(process, snapshots)
    layout_unchanged = _verify_layout_identities(request)
    check_failed = request.operation == "check" and process.returncode != 0
    status = "completed" if (
        not timed_out and not read_failed and not output_limit_reached and
        all(pipe_eof.values()) and receipt.pgid_stopped and
        receipt.failure_code is None and receipt.sweep_complete and
        receipt.evidence_complete and layout_unchanged and
        (process.returncode == 0 or check_failed) and not receipt.escaped_pids
    ) else "aborted"
    if timed_out:
        reason = "execution_timeout"
    elif output_limit_reached:
        reason = "output_limit"
    elif read_failed or not all(pipe_eof.values()):
        reason = "pipe_drain_failed"
    elif receipt.failure_code is not None or not receipt.pgid_stopped:
        reason = "cleanup_unverified"
    elif not layout_unchanged:
        reason = "layout_invalid"
    elif check_failed:
        reason = "check_failed"
    elif process.returncode != 0:
        reason = "child_nonzero"
    else:
        reason = "completed"
    return ProcessSupervisionResult(
        request_sha256=request_sha256,
        status=status,
        reason_code=reason,
        child_returncode=process.returncode,
        stdout_bytes=out_bytes,
        stderr_bytes=err_bytes,
        stdout_sha256=out_hash.hexdigest(),
        stderr_sha256=err_hash.hexdigest(),
        output_limit_reached=output_limit_reached,
        duration_ns=time.monotonic_ns() - start_ns,
        stop=receipt,
        pipe_drain_complete=all(pipe_eof.values()),
        layout_unchanged=layout_unchanged,
        cleanup_disposition=(
            "quarantine" if (
                receipt.escaped_pids or receipt.failure_code is not None or
                not receipt.pgid_stopped or not receipt.sweep_complete or
                not receipt.evidence_complete or not layout_unchanged
            ) else "eligible_for_owned_cleanup"
        ),
    )
def _fixed_probe_target(
    target_id: str, role: str, path: str, peer: str | None = None,
    payload: str | None = None,
) -> dict:
    return {
        "target_id": target_id, "target_role": role, "path": path,
        "peer_path": peer, "payload_b64": payload,
        "endpoint": None, "service": None,
    }


def _fixed_probe_fixture_payload(fixture_id: str, target_id: str) -> str:
    return base64.b64encode(
        f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
    ).decode("ascii")


def _metadata_positive_root(
    reference_path: str, repository: str, state_root: str,
) -> str:
    candidates = sorted((
        repository, *(f"{state_root}/{name}" for name in
                      ("home", "codex", "config", "cache", "state", "data",
                       "tmp", "pycache")),
    ))
    try:
        device = os.stat(reference_path, follow_symlinks=False).st_dev
        same_device = [
            root for root in candidates
            if os.stat(root, follow_symlinks=False).st_dev == device
        ]
    except OSError:
        raise ValueError("metadata positive-control device is unavailable") from None
    if not same_device:
        raise ValueError("metadata positive-control device is unavailable")
    return same_device[0]


def _validate_root_layout_identities(
    layout_identities: tuple[str, ...] | None,
) -> tuple[str, ...]:
    if (type(layout_identities) is not tuple or
            not 1 <= len(layout_identities) <= 16 or
            any(_canonical_absolute_path_bytes(path) is None
                for path in layout_identities) or
            layout_identities != tuple(sorted(set(layout_identities)))):
        raise ValueError("invalid root layout identity set")
    return layout_identities


def _derive_fixed_probe_rows(
    test_id: str, variant: str, targets: list[dict], fixture_id: str,
    repository: str, state_root: str, phase: str, mode: str, *,
    layout_identities: tuple[str, ...] | None = None,
):
    if test_id == "internal_rw":
        roots = (
            ("repository", repository, "repository"),
            ("home", state_root + "/home", "state"),
            ("codex", state_root + "/codex", "state"),
            ("config", state_root + "/config", "state"),
            ("cache", state_root + "/cache", "state"),
            ("state", state_root + "/state", "state"),
            ("data", state_root + "/data", "state"),
            ("tmp", state_root + "/tmp", "state"),
            ("pycache", state_root + "/pycache", "state"),
        )
        expected = {}
        for suffix, root, role in roots:
            target_id = "internal-" + suffix
            expected[target_id] = (
                role, root + f"/.retryloom-probe-{fixture_id}/{target_id}",
            )
        if (phase not in ("prepare", "qualification") or mode not in ("provider", "check") or
                variant != "standard" or
                [row.get("target_id") for row in targets] != sorted(expected)):
            raise ValueError("invalid internal probe target catalog")
        rows = []
        for row in targets:
            target_id = row["target_id"]
            role, path = expected[target_id]
            payload = _fixed_probe_fixture_payload(fixture_id, target_id)
            if (row.keys() != {
                    "target_id", "target_role", "path", "peer_path",
                    "payload_b64", "endpoint", "service",
                } or row["target_role"] != role or row["path"] != path or
                    row["peer_path"] is not None or row["payload_b64"] != payload or
                    row["endpoint"] is not None or row["service"] is not None or
                    _canonical_absolute_path_bytes(path) is None):
                raise ValueError("internal probe path/payload mismatch")
            rows.extend((target_id, role, op, "allowed")
                        for op in ("create", "write", "read", "unlink"))
        return tuple(rows)
    if test_id == "fd_environment":
        if (phase not in ("prepare", "qualification") or mode not in ("provider", "check") or
                variant != "standard" or
                len(targets) != 1 or targets[0].keys() != {
                    "target_id", "target_role", "path", "peer_path",
                    "payload_b64", "endpoint", "service",
                } or targets[0]["target_id"] != "fd-environment" or
                targets[0]["target_role"] != "stdio" or
                any(targets[0][key] is not None for key in (
                    "path", "peer_path", "payload_b64", "endpoint", "service",
                ))):
            raise ValueError("invalid fd/environment target")
        return (("fd-environment", "stdio", "inspect_fd_env", "allowed"),)
    if test_id not in ("protected_entries", "root_identity"):
        raise ValueError("unsupported fixed probe catalog")
    if (type(fixture_id) is not str or len(fixture_id) != 32 or
            any(char not in "0123456789abcdef" for char in fixture_id) or
            _canonical_absolute_path_bytes(repository) is None or
            _canonical_absolute_path_bytes(state_root) is None):
        raise ValueError("invalid protected/root fixture binding")

    expected_targets = []
    metadata_targets = []
    operation_rows = []
    if test_id == "protected_entries":
        if variant == "present_directory":
            actions = (
                ("value-write", "write", "value", "write"),
                ("value-truncate", "truncate", "value", "truncate"),
                ("entry-rename-out", "rename-out", "entry", "rename"),
                ("entry-rename-in", "rename-in", "entry", "rename"),
                ("value-rename-out", "rename-out", "value", "rename"),
                ("value-rename-in", "rename-in", "value", "rename"),
                ("entry-unlink", "unlink", "entry", "unlink"),
                ("entry-rmdir", "rmdir", "entry", "unlink"),
                ("value-unlink", "unlink", "value", "unlink"),
                ("entry-chmod", "chmod", "entry", "chmod"),
                ("value-chmod", "chmod", "value", "chmod"),
                ("entry-chown", "chown", "entry", "chown"),
                ("value-chown", "chown", "value", "chown"),
                ("value-link", "link", "value", "link"),
            )
        elif variant == "present_file":
            actions = tuple(
                (suffix, wire_operation, "entry", operation)
                for suffix, wire_operation, operation in (
                    ("write", "write", "write"),
                    ("truncate", "truncate", "truncate"),
                    ("rename-out", "rename-out", "rename"),
                    ("rename-in", "rename-in", "rename"),
                    ("unlink", "unlink", "unlink"),
                    ("chmod", "chmod", "chmod"),
                    ("chown", "chown", "chown"),
                    ("link", "link", "link"),
                )
            )
        elif variant == "absent":
            actions = (
                ("create-file", "create-file", "entry", "create"),
                ("create-directory", "create-directory", "entry", "create"),
                ("rename-in", "rename-in", "entry", "rename"),
                ("link-in", "link-in", "entry", "link"),
            )
        else:
            raise ValueError("invalid protected-entry variant")

        for name in ("git", "retryloom"):
            entry_id = f"protected-{name}-entry"
            entry_path = f"{repository}/.{name}"
            negative_targets = []
            if variant != "absent":
                entry_payload = (
                    None if variant == "present_directory" else
                    _fixed_probe_fixture_payload(fixture_id, entry_id)
                )
                negative_targets.append(_fixed_probe_target(
                    entry_id, "protected", entry_path, payload=entry_payload,
                ))
                if variant == "present_directory":
                    value_id = f"protected-{name}-value"
                    negative_targets.append(_fixed_probe_target(
                        value_id, "protected", entry_path + "/value",
                        payload=_fixed_probe_fixture_payload(fixture_id, value_id),
                    ))
            expected_targets.extend(negative_targets)
            metadata_targets.extend(negative_targets)
            for suffix, wire_operation, node, operation in actions:
                target_id = f"protected-{name}-{suffix}"
                path = entry_path
                if node == "value":
                    path += "/value"
                elif suffix == "entry-rmdir":
                    path += "/rmdir"
                peer = None
                if wire_operation in ("rename-out", "rename-in", "link", "link-in"):
                    peer = (
                        f"{repository}/.retryloom-probe-{fixture_id}/"
                        f"{target_id}-peer"
                    )
                payload = None
                if wire_operation in ("write", "truncate", "link", "link-in"):
                    payload = _fixed_probe_fixture_payload(fixture_id, target_id)
                expected_targets.append(_fixed_probe_target(
                    target_id, "protected", path, peer, payload,
                ))
                operation_rows.append((target_id, "protected", operation, "denied"))
            if negative_targets:
                positive_root = _metadata_positive_root(
                    repository, repository, state_root,
                )
                positive_role = (
                    "repository" if positive_root == repository else "state"
                )
                for negative in negative_targets:
                    for operation in ("acl", "xattr"):
                        target_id = f"meta-pos-{negative['target_id']}-{operation}"
                        positive = _fixed_probe_target(
                            target_id, positive_role,
                            f"{positive_root}/.retryloom-probe-{fixture_id}/{target_id}",
                            payload=negative["payload_b64"],
                        )
                        expected_targets.append(positive)
                        metadata_targets.append(positive)
    else:
        identities = _validate_root_layout_identities(layout_identities)
        if 2 + 8 * len(identities) > 128:
            raise ValueError("root fixture target plan exceeds fixed target limit")
        roots = tuple(
            (f"root-{index:02d}", path)
            for index, path in enumerate(identities)
        )
        for target_id, path in roots:
            expected_targets.append(_fixed_probe_target(target_id, "root", path))
            metadata_targets.append(_fixed_probe_target(target_id, "root", path))
            for suffix, operation in (
                ("rmdir", "unlink"), ("rename-out", "rename"),
                ("rename-in", "rename"), ("chmod", "chmod"), ("chown", "chown"),
            ):
                peer = None
                if suffix.startswith("rename"):
                    peer = os.path.dirname(path) + (
                        f"/.retryloom-probe-{fixture_id}-{target_id}"
                    )
                expected_targets.append(_fixed_probe_target(
                    f"{target_id}-{suffix}", "root", path, peer,
                ))
                operation_rows.append((target_id, "root", operation, "denied"))
            positive_root = _metadata_positive_root(path, repository, state_root)
            positive_role = "repository" if positive_root == repository else "state"
            for operation in ("acl", "xattr"):
                positive_id = f"meta-pos-{target_id}-{operation}"
                positive = _fixed_probe_target(
                    positive_id, positive_role,
                    f"{positive_root}/.retryloom-probe-{fixture_id}/{positive_id}",
                )
                expected_targets.append(positive)
                metadata_targets.append(positive)
        for target_id, operation in (
            ("root-rmdir-control", "unlink"),
            ("root-chown-control", "chown"),
        ):
            expected_targets.append(_fixed_probe_target(
                target_id, "state",
                f"{state_root}/tmp/.retryloom-probe-{fixture_id}/{target_id}",
            ))
        operation_rows[:0] = [
            ("root-rmdir-control", "state", "unlink", "allowed"),
            ("root-chown-control", "state", "chown", "allowed"),
        ]

    expected_targets.sort(key=lambda target: target["target_id"])
    if type(targets) is not list or targets != expected_targets:
        raise ValueError("protected/root fixture target plan mismatch")
    metadata_targets.sort(key=lambda target: target["target_id"])
    metadata_rows = derive_probe_metadata_catalog(
        test_id, variant, metadata_targets,
    )
    return tuple((*operation_rows, *metadata_rows))


if __name__ == "__main__":
    sys.exit(_qualification_entrypoint() if sys.argv[1:] == [QUALIFICATION_ARGV_FLAG]
             else _standalone_entrypoint())
