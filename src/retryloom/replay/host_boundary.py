"""Fail-closed controller boundary for verifier-issued host deployments."""
from __future__ import annotations

import errno
import base64
import hashlib
import os
import stat
import select
import subprocess
import socket
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType

from . import host_protocol
from .isolation import OwnedDirectory, create_host_clone

from . import host_policy, host_probe
from .host_protocol import (
    HostExecutionOutcome,
    HostExecutionRequest,
    LeaseRegistry,
    PreparedHostExecution,
    ProtocolError,
    canonical_bytes,
)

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

def _is_verified_deployment(value: object) -> bool:
    deployment_type = getattr(host_policy, "VerifiedDeployment", None)
    predicate = getattr(host_policy, "is_verified_deployment", None)
    return (deployment_type is not None and type(value) is deployment_type and
            callable(predicate) and predicate(value) is True)


def _require_production_deployment(value: object) -> None:
    try:
        launch_config = host_policy.load_trusted_host_launch_config()
    except host_policy.HostPolicyError:
        raise ProtocolError("trusted host launch config is unavailable",
                            "deployment_unapproved") from None
    if (not host_probe.is_probe_eligible(value) or
            value.approval_path != str(launch_config.approval_path)):
        raise ProtocolError("host deployment is not production-approved",
                            "deployment_unapproved")


def _bootstrap_snapshot(control_session: str, bootstrap: dict) -> int:
    """Persist a private snapshot and return its verified read-only descriptor."""
    if (_canonical_absolute_path_bytes(control_session) is None or
            type(bootstrap) is not dict or
            _canonical_absolute_path_bytes(bootstrap.get("approval_path")) is None):
        raise ProtocolError("invalid bootstrap path", "layout_invalid")
    raw = canonical_bytes(bootstrap) + b"\n"
    if len(raw) > 65_536 or bootstrap.get("control_session") != control_session:
        raise ProtocolError("invalid bootstrap snapshot", "protocol_invalid")
    directory = os.open(control_session, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    read_fd = None
    try:
        directory_info = os.fstat(directory)
        if (directory_info.st_uid != os.geteuid() or
                stat.S_IMODE(directory_info.st_mode) != 0o700):
            raise ProtocolError("invalid control session", "layout_invalid")
        write_fd = os.open("bootstrap.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                           os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            before = os.fstat(write_fd)
            if before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600:
                raise ProtocolError("invalid bootstrap snapshot", "layout_invalid")
            offset = 0
            while offset < len(raw):
                count = os.write(write_fd, raw[offset:])
                if count <= 0:
                    raise OSError("short bootstrap write")
                offset += count
            os.fsync(write_fd)
            written = os.fstat(write_fd)
        finally:
            os.close(write_fd)
        os.fsync(directory)
        read_fd = os.open("bootstrap.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        after = os.fstat(read_fd)
        if (read_fd < 3 or
                (after.st_dev, after.st_ino, after.st_size, after.st_nlink) !=
                (written.st_dev, written.st_ino, len(raw), 1)):
            raise ProtocolError("bootstrap identity mismatch", "layout_invalid")
        digest = hashlib.sha256()
        while chunk := os.read(read_fd, 65536):
            digest.update(chunk)
        if digest.digest() != hashlib.sha256(raw).digest():
            raise ProtocolError("bootstrap digest mismatch", "identity_mismatch")
        os.lseek(read_fd, 0, os.SEEK_SET)
        result, read_fd = read_fd, None
        return result
    except OSError:
        raise ProtocolError("bootstrap persistence failed", "receipt_persistence_failed") from None
    finally:
        if read_fd is not None:
            os.close(read_fd)
        os.close(directory)


def _open_probe_directory(path: str) -> int:
    """Open every component without following links."""
    if _canonical_absolute_path_bytes(path) is None:
        raise ProtocolError("invalid probe directory path", "layout_invalid")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path[1:].split("/"):
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _validate_probe_launch(record, *, run_id, nonce, request_sha256, invocation_id,
                           fixture_plan_sha256, argv, supervisor):
    """Bind S's launch record to C's plan and an independent process snapshot."""
    from . import host_supervisor

    if (type(record) is not dict or set(record) != {
            "schema_version", "run_id", "nonce", "request_sha256", "invocation_id", "payload",
        } or type(record["schema_version"]) is not int or record["schema_version"] != 1 or
            record["run_id"] != run_id or record["nonce"] != nonce or
            record["request_sha256"] != request_sha256 or
            record["invocation_id"] != invocation_id):
        raise ProtocolError("probe launch session mismatch", "input_binding_mismatch")
    payload = record["payload"]
    if (type(payload) is not dict or set(payload) != {
            "fixture_plan_sha256", "leader", "pgid", "argv_sha256", "started_at_ns",
        } or payload["fixture_plan_sha256"] != fixture_plan_sha256 or
            type(argv) is not tuple or
            payload["argv_sha256"] != host_protocol.canonical_sha256(list(argv)) or
            type(payload["started_at_ns"]) is not int or
            not 0 <= payload["started_at_ns"] <= host_protocol.MAX_U64 or
            type(payload["pgid"]) is not int or
            not 1 <= payload["pgid"] <= host_protocol.MAX_PID):
        raise ProtocolError("probe launch binding mismatch", "input_binding_mismatch")
    try:
        leader = host_protocol._decode_process_identity(payload["leader"])
        if (type(supervisor.pid) is not int or supervisor.poll() is not None or
                leader.pid != payload["pgid"] or leader.pgid != payload["pgid"] or
                leader.ppid != supervisor.pid):
            raise ProtocolError("probe leader binding mismatch", "probe_failed")
        snapshots = host_supervisor.snapshot_process_tree(supervisor.pid)
        matches = [item for item in snapshots if item.pid == leader.pid]
        if (len(matches) != 1 or matches[0].ppid != leader.ppid or
                matches[0].pgid != leader.pgid or
                matches[0].started_at != leader.started_at):
            raise ProtocolError("probe process identity mismatch", "probe_failed")
    except (OSError, RuntimeError, ValueError, AttributeError):
        raise ProtocolError("probe process identity unavailable", "probe_failed") from None
    return leader


def _validate_observer_sample(returncode, stdout, stderr, pgid, members):
    """Classify one bounded observer result against an independent PGID snapshot."""
    if (type(returncode) is not int or type(stdout) is not bytes or
            type(stderr) is not bytes or len(stdout) >= 65_536 or
            len(stderr) >= 65_536 or stderr or type(pgid) is not int or pgid <= 0 or
            type(members) is not dict):
        raise ProtocolError("observer result is unverified", "probe_failed")
    if returncode == 1 and stdout == b"":
        return ()
    if returncode != 0 or not stdout or not stdout.endswith(b"\n"):
        raise ProtocolError("observer result is unverified", "probe_failed")
    pids = []
    for raw in stdout.splitlines():
        if (not raw or not raw.isascii() or not raw.isdigit() or
                raw.startswith(b"0") or len(raw) > 10):
            raise ProtocolError("observer PID is invalid", "probe_failed")
        pid = int(raw)
        if not 1 <= pid <= host_protocol.MAX_PID or members.get(pid) != pgid:
            raise ProtocolError("observer PID is outside the measured group", "probe_failed")
        pids.append(pid)
    if len(pids) > 1024 or len(pids) != len(set(pids)):
        raise ProtocolError("observer PID set is invalid", "probe_failed")
    return tuple(sorted(pids))

def _controller_process_snapshot(pgid, *, complete_group=False):
    from . import host_supervisor

    if (type(pgid) is not int or not 1 <= pgid <= host_protocol.MAX_PID or
            type(complete_group) is not bool):
        raise ProtocolError("controller process group is invalid", "probe_failed")
    try:
        identities = (
            host_supervisor.snapshot_process_group(pgid) if complete_group else
            host_supervisor.snapshot_process_tree(pgid)
        )
    except (OSError, RuntimeError, ValueError):
        raise ProtocolError("controller process observation is unavailable",
                            "probe_failed") from None
    if (type(identities) is not tuple or len(identities) > 1024 or
            len({item.pid for item in identities}) != len(identities) or
            (complete_group and any(item.pgid != pgid for item in identities))):
        raise ProtocolError("controller process snapshot is incomplete", "probe_failed")
    rows = []
    members = {}
    for item in identities:
        row = {
            "pid": item.pid, "ppid": item.ppid, "pgid": item.pgid,
            "started_at": list(item.started_at),
        }
        members[item.pid] = item.pgid
        rows.append(row)
    rows.sort(key=lambda row: row["pid"])
    return {
        "observed_at_ns": time.monotonic_ns(), "members": rows, "complete": True,
    }, members


def _run_controller_observer_sample(deployment, control_session, pgid, members, *,
                                    audit=None, evidence=None):
    """One bounded pinned-lsof sample of `pgid`.

    With `audit` (C's LaunchAuditRecorder) the observer attempt is fixed before
    Popen and its identity after it; a failed Popen stays recorded as
    spawn_failed. With `evidence` (a dict) the raw stdout/stderr, observer
    identity and argv/tool digests are returned for ObserverSampleEvidence.
    """
    try:
        from . import host_policy
        tool = deployment.runtime_tools["socket_observer"]
        path = tool["path"]
        host_policy._safe_read_absolute(
            path, "socket observer", host_policy._MAX_RUNTIME_FILE_BYTES,
            expected_sha256=tool["sha256"], expected_bytes=tool["bytes"],
            expected_identity=tool["identity"], allowed_owners={0, os.geteuid()},
            collect=False,
        )
    except (AttributeError, KeyError, TypeError, host_policy.HostPolicyError):
        raise ProtocolError("pinned socket observer is unavailable",
                            "runtime_unpinned") from None
    if (_canonical_absolute_path_bytes(path) is None or
            type(pgid) is not int or not 1 <= pgid <= host_protocol.MAX_PID or
            type(members) is not dict):
        raise ProtocolError("pinned socket observer is unavailable", "runtime_unpinned")
    path_entries = deployment.deployment["execution"]["path_entries"]
    if (type(path_entries) not in (tuple, list) or
            any(_canonical_absolute_path_bytes(item) is None for item in path_entries)):
        raise ProtocolError("socket observer PATH binding is invalid", "identity_mismatch")
    argv = (path, "-nP", "-a", f"-g{pgid}", "-iTCP", "-t")
    env = {"PATH": ":".join(path_entries), "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    started = time.monotonic_ns()
    process = None
    stdout_data, stderr_data = bytearray(), bytearray()
    argv_sha256 = host_protocol.canonical_sha256(list(argv))
    try:
        attempt = None if audit is None else audit.attempt(argv_sha256)
    except host_policy.HostPolicyError:
        raise ProtocolError("observer spawn refused after audit seal or fault",
                            "probe_failed") from None
    observer_identity = None
    try:
        try:
            process = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, cwd=control_session, env=env, shell=False,
                close_fds=True, pass_fds=(), start_new_session=True,
                umask=0o077, text=False, bufsize=0,
            )
        except (OSError, subprocess.SubprocessError):
            if attempt is not None:
                audit.spawn_failed(attempt)
            raise
        if audit is not None or evidence is not None:
            from . import host_supervisor
            observer_identity = host_supervisor._process_info(
                host_supervisor._libproc(), process.pid)
            if observer_identity is None or observer_identity.pid != process.pid:
                raise ProtocolError("socket observer identity is unavailable",
                                    "probe_failed")
            if attempt is not None:
                try:
                    audit.spawned(attempt, observer_identity)
                except host_policy.HostPolicyError:
                    raise ProtocolError("socket observer identity was reused",
                                        "identity_mismatch") from None
        stdout_fd, stderr_fd = process.stdout.fileno(), process.stderr.fileno()
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)
        open_fds = {stdout_fd, stderr_fd}
        deadline = started + 500_000_000
        while open_fds or process.poll() is None:
            remaining = (deadline - time.monotonic_ns()) / 1_000_000_000
            if remaining <= 0:
                raise ProtocolError("socket observer timed out", "probe_failed")
            ready = select.select(tuple(open_fds), [], [], remaining)[0] if open_fds else []
            for fd in ready:
                try:
                    chunk = os.read(fd, 65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    open_fds.remove(fd)
                    continue
                target = stdout_data if fd == stdout_fd else stderr_data
                if len(target) + len(chunk) >= 65_536:
                    raise ProtocolError("socket observer output exceeded its bound",
                                        "probe_failed")
                target.extend(chunk)
        returncode = process.wait(timeout=max(
            0.001, (deadline - time.monotonic_ns()) / 1_000_000_000,
        ))
    except ProtocolError:
        if process is not None and process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                raise ProtocolError("socket observer cleanup is unverified",
                                    "cleanup_unverified") from None
        raise
    except (OSError, subprocess.SubprocessError):
        if process is not None and process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                raise ProtocolError("socket observer cleanup is unverified",
                                    "cleanup_unverified") from None
        raise ProtocolError("socket observer failed", "probe_failed") from None
    finished = time.monotonic_ns()
    pids = _validate_observer_sample(
        returncode, bytes(stdout_data), bytes(stderr_data), pgid, members,
    )
    if evidence is not None:
        evidence.update(
            argv_sha256=argv_sha256, tool_sha256=tool["sha256"],
            observer={"pid": observer_identity.pid, "ppid": observer_identity.ppid,
                      "pgid": observer_identity.pgid,
                      "started_at": list(observer_identity.started_at)},
            stdout=bytes(stdout_data), stderr=bytes(stderr_data))
    return {
        "started_at_ns": started, "finished_at_ns": finished,
        "pgid": pgid, "returncode": returncode, "pids": list(pids),
        "status": "detected" if pids else "clear",
    }


def _controller_probe_invocations(request):
    """Return only the fixed prepare matrix authorized by the request mode."""
    if type(request) is not HostExecutionRequest:
        raise ProtocolError("invalid controller probe request", "input_binding_mismatch")
    mode = "check" if request.operation == "check" else "provider"
    try:
        invocations = host_probe._probe_invocations("prepare", mode)
    except (host_policy.HostPolicyError, TypeError, ValueError):
        raise ProtocolError("fixed controller probe matrix is unavailable",
                            "contract_unsupported") from None
    expected_ids = tuple(host_policy._PREPARE_IDS)
    if mode == "check":
        expected_ids = tuple(sorted((*expected_ids, "check_network")))
    valid_shape = (
        type(invocations) is tuple and len(invocations) <= 128 and
        all(type(item) is tuple and len(item) == 4 for item in invocations)
    )
    if (not valid_shape or
            tuple(sorted({item[1] for item in invocations})) != expected_ids or
            any(item[0] != f"{index:08x}" or
                type(item[3]) is not int or item[3] != 1
                for index, item in enumerate(invocations))):
        raise ProtocolError("fixed controller probe matrix mismatch", "probe_failed")
    return invocations


def _controller_internal_plan(repository, state_root, fixture_id):
    """Derive the fixed nine-root internal read/write comparison matrix."""
    if (_canonical_absolute_path_bytes(repository) is None or
            _canonical_absolute_path_bytes(state_root) is None or
            type(fixture_id) is not str or len(fixture_id) != 32 or
            any(char not in "0123456789abcdef" for char in fixture_id)):
        raise ProtocolError("invalid internal fixture binding", "input_binding_mismatch")
    roots = (
        ("repository", repository, "repository"),
        *((name, f"{state_root}/{name}", "state") for name in
          ("cache", "codex", "config", "data", "home", "pycache", "state", "tmp")),
    )
    targets = []
    for suffix, root, role in roots:
        target_id = f"internal-{suffix}"
        targets.append({
            "target_id": target_id, "target_role": role,
            "path": f"{root}/.retryloom-probe-{fixture_id}/{target_id}",
            "peer_path": None,
            "payload_b64": base64.b64encode(
                f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
            ).decode("ascii"),
            "endpoint": None, "service": None,
        })
    if any(_canonical_absolute_path_bytes(target["path"]) is None for target in targets):
        raise ProtocolError("internal fixture path is invalid", "layout_invalid")
    targets.sort(key=lambda target: target["target_id"])
    return targets




def _publish_socket_evidence(
    probe_fd: int, value: dict, *, require_complete: bool = True,
) -> tuple[str, bytes, str]:
    try:
        raw, digest = host_probe.serialize_socket_evidence_record(
            value, require_complete=require_complete,
        )
    except host_policy.HostPolicyError:
        raise ProtocolError("controller socket evidence is invalid",
                            "probe_failed") from None
    name = digest
    directory_fd = _probe_details_directory(probe_fd, create=True)
    fd = None
    try:
        fd = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=directory_fd,
        )
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProtocolError("invalid socket evidence file", "layout_invalid")
        remaining = memoryview(raw)
        while remaining:
            count = os.write(fd, remaining)
            if count <= 0:
                raise OSError("short socket evidence write")
            remaining = remaining[count:]
        if os.fstat(fd).st_size != len(raw):
            raise OSError("short socket evidence write")
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.fsync(directory_fd)
        return name, raw, digest
    except FileExistsError:
        raise ProtocolError("socket evidence record already exists",
                            "identity_mismatch") from None
    except OSError:
        raise ProtocolError("socket evidence persistence failed",
                            "receipt_persistence_failed") from None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory_fd)


def _controller_publish_socket_recorder(
    recorder, probe_fd: int, *, require_complete: bool,
) -> None:
    if getattr(recorder, "_controller_published", False):
        return
    try:
        value = recorder.finish(require_complete=require_complete)
    except host_policy.HostPolicyError:
        raise ProtocolError("controller socket evidence is invalid",
                            "probe_failed") from None
    _publish_socket_evidence(
        probe_fd, value, require_complete=require_complete,
    )
    recorder._controller_published = True


def _controller_socket_call(
    recorder, probe_fd: int, subject: str, operation: str, function, *args,
    expected_errno: int | None = None, **kwargs,
):
    try:
        return recorder.call(subject, operation, function, *args, **kwargs)
    except BaseException as error:
        if expected_errno is not None and getattr(error, "errno", None) == expected_errno:
            return None
        if recorder.value["calls"] and not getattr(
                recorder, "_controller_published", False):
            _controller_publish_socket_recorder(
                recorder, probe_fd, require_complete=False,
            )
        raise


def _controller_socket_recorder(
    context, invocation_id, fixture_id, moment, target_id, endpoint,
):
    return host_probe.SocketEvidenceRecorder(
        run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        fixture_id=fixture_id, observer="controller", moment=moment,
        target_id=target_id, endpoint=endpoint,
    )


def _controller_socket_parent(fixtures, recorder, probe_fd, parent, subject):
    info = _controller_socket_call(
        recorder, probe_fd, subject, "stat_parent", os.stat, parent,
        follow_symlinks=False,
    )
    held = fixtures._directories.get(parent)
    if (held is None or
            fixtures._directory_identity(info) != held[1]):
        raise ProtocolError("socket fixture parent changed", "probe_failed")
    return info


def _controller_socket_leaf(
    fixtures, recorder, probe_fd, parent, name, subject, *,
    expected_errno=None,
):
    directory = fixtures._directory(parent)
    return _controller_socket_call(
        recorder, probe_fd, subject, "lstat_leaf", os.stat, name,
        dir_fd=directory, follow_symlinks=False,
        expected_errno=expected_errno,
    )


class _ControllerFixtureSet:
    """Retain identities for controller-owned fixtures until removal."""

    def __init__(self):
        self._directories = {}
        self._retained_directories = set()
        self._listeners = {}
        self._tcp_listeners = []
        self._entries = {}
        self._escrow_fds = set()
        self._created_directories = set()
        self._closed = False

    @staticmethod
    def _identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink)

    @staticmethod
    def _directory_identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)

    def hold_directory(self, path, *, expected=None, retained=True):
        if (self._closed or path in self._directories or
                type(retained) is not bool):
            raise ProtocolError("fixture directory already registered", "layout_invalid")
        try:
            fd = _open_probe_directory(path)
            info = os.fstat(fd)
            private_ok = (
                info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
            )
            expected_ok = (
                expected is not None and expected.path == path and
                (expected.device, expected.inode, expected.owner, expected.mode) ==
                (info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode))
            )
            if (not stat.S_ISDIR(info.st_mode) or
                    (expected is None and not private_ok) or
                    (expected is not None and not expected_ok)):
                os.close(fd)
                raise ProtocolError("unsafe fixture directory", "layout_invalid")
            self._directories[path] = (fd, self._directory_identity(info))
            if retained:
                self._retained_directories.add(path)
        except OSError:
            raise ProtocolError("fixture directory unavailable", "layout_invalid") from None

    def hold_support_parent(self, path):
        if (self._closed or path in self._directories or
                _canonical_absolute_path_bytes(path) is None):
            raise ProtocolError("invalid fixture support parent", "layout_invalid")
        fd = None
        try:
            current = "/"
            for component in path.split("/")[1:]:
                current = os.path.join(current, component)
                ancestor = os.stat(current, follow_symlinks=False)
                if (not stat.S_ISDIR(ancestor.st_mode) or
                        ancestor.st_uid not in {0, os.geteuid()} or
                        stat.S_IMODE(ancestor.st_mode) & 0o022):
                    raise ProtocolError("unsafe fixture support ancestor",
                                        "layout_invalid")
            fd = _open_probe_directory(path)
            info = os.fstat(fd)
            current = os.stat(path, follow_symlinks=False)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                    stat.S_IMODE(info.st_mode) & 0o022 or
                    self._directory_identity(info) !=
                    self._directory_identity(current)):
                raise ProtocolError("unsafe fixture support parent", "layout_invalid")
            self._directories[path] = (fd, self._directory_identity(info))
            self._retained_directories.add(path)
            fd = None
        except OSError:
            raise ProtocolError("fixture support parent unavailable",
                                "layout_invalid") from None
        finally:
            if fd is not None:
                os.close(fd)


    def _directory(self, path):
        if self._closed or path not in self._directories:
            raise ProtocolError("unknown fixture directory", "layout_invalid")
        fd, identity = self._directories[path]
        try:
            current = _open_probe_directory(path)
            try:
                if (self._directory_identity(os.fstat(fd)) != identity or
                        self._directory_identity(os.fstat(current)) != identity):
                    raise ProtocolError("fixture directory replaced", "probe_failed")
            finally:
                os.close(current)
        except OSError:
            raise ProtocolError("fixture directory unavailable", "probe_failed") from None
        return fd

    def create_directory(self, parent, name):
        if (type(name) is not str or not name or name in (".", "..") or
                "/" in name or "\0" in name):
            raise ProtocolError("invalid fixture directory name", "layout_invalid")
        fd = self._directory(parent)
        try:
            os.mkdir(name, 0o700, dir_fd=fd)
            os.fsync(fd)
            self.hold_directory(parent + "/" + name, retained=False)
            self._created_directories.add(parent + "/" + name)
        except OSError:
            raise ProtocolError("fixture directory creation failed", "layout_invalid") from None

    def create_file(self, parent, name, content):
        if (type(name) is not str or not name or name in (".", "..") or
                "/" in name or "\0" in name or type(content) is not bytes or
                len(content) > 256):
            raise ProtocolError("invalid fixture file", "layout_invalid")
        directory = self._directory(parent)
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            try:
                remaining = memoryview(content)
                while remaining:
                    count = os.write(fd, remaining)
                    if count <= 0:
                        raise OSError("short fixture write")
                    remaining = remaining[count:]
                created_identity = self._identity(os.fstat(fd))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(directory)
            self.register_entry(parent, name, content=content)
            if self._entries[parent, name][1] != created_identity:
                raise ProtocolError("created fixture was replaced", "probe_failed")
        except FileExistsError:
            raise ProtocolError("fixture file already exists", "layout_invalid") from None
        except OSError:
            raise ProtocolError("fixture file creation failed",
                                "receipt_persistence_failed") from None

    def register_entry(
        self, parent, name, *, absent=False, content=None,
        socket_recorder=None, probe_fd=None,
    ):
        if (type(name) is not str or not name or name in (".", "..") or
                "/" in name or "\0" in name or type(absent) is not bool or
                (absent and content is not None) or
                (not absent and (type(content) is not bytes or len(content) > 256)) or
                (parent, name) in self._entries or
                (socket_recorder is not None and
                 (not absent or type(probe_fd) is not int))):
            raise ProtocolError("invalid fixture entry", "layout_invalid")
        fd = self._directory(parent)
        if socket_recorder is None:
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                if absent:
                    self._entries[parent, name] = None
                    return
                raise ProtocolError("fixture entry missing", "layout_invalid") from None
            except OSError:
                raise ProtocolError("fixture entry unavailable", "layout_invalid") from None
        else:
            info = _controller_socket_call(
                socket_recorder, probe_fd, "endpoint", "lstat_leaf", os.stat,
                name, dir_fd=fd, follow_symlinks=False, expected_errno=errno.ENOENT,
            )
            if info is None:
                self._entries[parent, name] = None
                return
        if (absent or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProtocolError("fixture entry collision", "layout_invalid")
        entry_fd = None
        try:
            entry_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            opened = os.fstat(entry_fd)
            if (self._identity(opened) != self._identity(info) or
                    opened.st_size != len(content) or
                    os.pread(entry_fd, len(content) + 1, 0) != content):
                raise ProtocolError("fixture entry content mismatch", "layout_invalid")
            self._entries[parent, name] = (entry_fd, self._identity(info), content)
        except BaseException:
            if entry_fd is not None:
                os.close(entry_fd)
            raise

    def remove_registered_path(self, path):
        parent, _, name = path.rpartition("/")
        if not parent or not name:
            raise ProtocolError("invalid registered fixture path", "cleanup_unverified")
        fd = self._directory(parent)
        entry = self._entries.get((parent, name), ...)
        directory_item = self._directories.get(path)
        if entry is not ... and directory_item is not None:
            raise ProtocolError("fixture path has conflicting identities", "cleanup_unverified")
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            if entry is None or (entry is ... and directory_item is None):
                return
            if entry is ... and directory_item is not None:
                os.close(directory_item[0])
                del self._directories[path]
                self._created_directories.discard(path)
                return
            raise ProtocolError("registered fixture disappeared", "cleanup_unverified") from None
        except OSError:
            raise ProtocolError("registered fixture unavailable", "cleanup_unverified") from None
        if entry is not ...:
            if entry is None:
                raise ProtocolError("unexpected fixture appeared", "cleanup_unverified")
            held = os.fstat(entry[0])
            if (self._identity(info) != entry[1] or self._identity(held) != entry[1]):
                raise ProtocolError("registered file identity changed", "cleanup_unverified")
            os.unlink(name, dir_fd=fd)
            os.fsync(fd)
            os.close(entry[0])
            del self._entries[parent, name]
        elif directory_item is not None:
            directory_fd, identity = directory_item
            if (self._directory_identity(info) != identity or
                    self._directory_identity(os.fstat(directory_fd)) != identity or
                    not stat.S_ISDIR(info.st_mode)):
                raise ProtocolError("registered directory identity changed",
                                    "cleanup_unverified")
            os.rmdir(name, dir_fd=fd)
            os.fsync(fd)
            os.close(directory_fd)
            del self._directories[path]
            self._created_directories.discard(path)
        else:
            raise ProtocolError("fixture path is not registered", "cleanup_unverified")

    def register_listener(
        self, parent, name, listener, *, socket_recorder=None, probe_fd=None,
    ):
        if (self._closed or name != "c" or (parent, name) in self._listeners or
                type(listener) is not socket.socket or
                (socket_recorder is not None and type(probe_fd) is not int)):
            raise ProtocolError("invalid fixture listener", "layout_invalid")
        fd = self._directory(parent)
        try:
            if socket_recorder is None:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                handle = os.fstat(listener.fileno())
                bound = listener.getsockname()
                socket_type = listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                acceptconn = listener.getsockopt(
                    socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
                )
            else:
                bound = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "getsockname",
                    listener.getsockname,
                )
                socket_type = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "get_type",
                    listener.getsockopt, socket.SOL_SOCKET, socket.SO_TYPE,
                )
                acceptconn = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "get_acceptconn",
                    listener.getsockopt, socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
                )
                handle = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "fstat_handle",
                    os.fstat, listener.fileno(),
                )
                info = _controller_socket_call(
                    socket_recorder, probe_fd, "endpoint", "lstat_leaf", os.stat,
                    name, dir_fd=fd, follow_symlinks=False,
                )
            if (listener.family != socket.AF_UNIX or socket_type != socket.SOCK_STREAM or
                    acceptconn != 1 or bound != parent + "/" + name or
                    not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or
                    not stat.S_ISSOCK(handle.st_mode)):
                raise ProtocolError("fixture listener binding mismatch", "layout_invalid")
            self._listeners[parent, name] = (
                listener, self._identity(info), self._identity(handle),
            )
        except OSError:
            raise ProtocolError("fixture listener unavailable", "layout_invalid") from None
    def register_tcp_listener(
        self, listener, family, address, port, *, socket_recorder=None, probe_fd=None,
    ):
        if (self._closed or type(listener) is not socket.socket or
                family not in (socket.AF_INET, socket.AF_INET6) or
                type(address) is not str or type(port) is not int or
                (socket_recorder is None and not 1 <= port <= 65535) or
                (socket_recorder is not None and
                 (port != 0 or type(probe_fd) is not int))):
            raise ProtocolError("invalid loopback fixture listener", "layout_invalid")
        try:
            if socket_recorder is None:
                handle = os.fstat(listener.fileno())
                bound = listener.getsockname()
                socket_type = listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                acceptconn = listener.getsockopt(
                    socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
                )
            else:
                bound = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "getsockname",
                    listener.getsockname,
                )
                port = bound[1]
                socket_type = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "get_type",
                    listener.getsockopt, socket.SOL_SOCKET, socket.SO_TYPE,
                )
                acceptconn = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "get_acceptconn",
                    listener.getsockopt, socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
                )
                handle = _controller_socket_call(
                    socket_recorder, probe_fd, "handle", "fstat_handle",
                    os.fstat, listener.fileno(),
                )
            expected = (address, port) if family == socket.AF_INET else (
                address, port, 0, 0,
            )
            if (listener.family != family or socket_type != socket.SOCK_STREAM or
                    acceptconn != 1 or bound != expected or
                    not stat.S_ISSOCK(handle.st_mode)):
                raise ProtocolError("loopback fixture listener binding mismatch",
                                    "layout_invalid")
            self._tcp_listeners.append((
                listener, family, address, port, self._identity(handle),
            ))
            return port
        except OSError:
            raise ProtocolError("loopback fixture listener unavailable",
                                "layout_invalid") from None
    def verify(
        self, *, allow_missing_directories=frozenset(),
        verify_network_listeners=True,
    ):
        if (type(allow_missing_directories) is not frozenset or
                not allow_missing_directories.issubset(self._created_directories) or
                type(verify_network_listeners) is not bool):
            raise ProtocolError("invalid expected absent fixture directory",
                                "layout_invalid")
        for path in self._directories:
            if path not in allow_missing_directories:
                self._directory(path)
        for parent, name in self._entries:
            fd = self._directory(parent)
            expected = self._entries[parent, name]
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                if expected is None:
                    continue
                raise ProtocolError("fixture entry disappeared", "probe_failed") from None
            except OSError:
                raise ProtocolError("fixture entry unavailable", "probe_failed") from None
            if expected is None:
                raise ProtocolError("absent fixture entry appeared", "probe_failed")
            entry_fd, identity, content = expected
            try:
                held = os.fstat(entry_fd)
                if (self._identity(info) != identity or self._identity(held) != identity or
                        held.st_size != len(content) or
                        os.pread(entry_fd, len(content) + 1, 0) != content):
                    raise ProtocolError("fixture entry changed", "probe_failed")
            except OSError:
                raise ProtocolError("fixture entry unavailable", "probe_failed") from None
        for (parent, name), (listener, path_identity, handle_identity) in (
                self._listeners.items() if verify_network_listeners else ()):
            fd = self._directory(parent)
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                handle = os.fstat(listener.fileno())
                if (self._identity(info) != path_identity or
                        self._identity(handle) != handle_identity or
                        listener.getsockname() != parent + "/" + name or
                        listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
                    raise ProtocolError("fixture listener changed", "probe_failed")
            except (OSError, ValueError):
                raise ProtocolError("fixture listener unavailable", "probe_failed") from None
        for listener, family, address, port, identity in (
                self._tcp_listeners if verify_network_listeners else ()):
            try:
                handle = os.fstat(listener.fileno())
                bound = listener.getsockname()
                expected = (address, port) if family == socket.AF_INET else (
                    address, port, 0, 0,
                )
                if (self._identity(handle) != identity or bound != expected or
                        listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
                    raise ProtocolError("loopback fixture listener changed", "probe_failed")
            except (OSError, ValueError):
                raise ProtocolError("loopback fixture listener unavailable",
                                    "probe_failed") from None

    def remove_created(self):
        """Remove only fixture entries whose identities this registry owns."""
        for path in self._directories:
            self._directory(path)
        for (parent, name), (listener, path_identity, handle_identity) in tuple(self._listeners.items()):
            directory = self._directory(parent)
            try:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                handle = os.fstat(listener.fileno())
                if (self._identity(info) != path_identity or
                        self._identity(handle) != handle_identity or
                        listener.getsockname() != parent + "/" + name or
                        listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
                    raise ProtocolError("fixture listener changed before cleanup", "probe_failed")
                listener.close()
                os.unlink(name, dir_fd=directory)
                os.fsync(directory)
            except OSError:
                raise ProtocolError("fixture listener cleanup failed", "cleanup_unverified") from None
        self._listeners.clear()
        for listener, family, address, port, identity in self._tcp_listeners:
            try:
                expected = (address, port) if family == socket.AF_INET else (
                    address, port, 0, 0,
                )
                if (self._identity(os.fstat(listener.fileno())) != identity or
                        listener.getsockname() != expected or
                        listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
                    raise ProtocolError("loopback listener changed before cleanup",
                                        "probe_failed")
                listener.close()
            except OSError:
                raise ProtocolError("loopback listener cleanup failed",
                                    "cleanup_unverified") from None
        self._tcp_listeners.clear()
        for (parent, name), expected in tuple(self._entries.items()):
            directory = self._directory(parent)
            try:
                try:
                    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    if expected is not None:
                        os.close(expected[0])
                    continue
                if expected is None:
                    raise ProtocolError("unknown fixture appeared before cleanup", "probe_failed")
                held = os.fstat(expected[0])
                if (self._identity(info) != expected[1] or
                        self._identity(held) != expected[1] or
                        not stat.S_ISREG(info.st_mode)):
                    raise ProtocolError("fixture identity changed before cleanup", "probe_failed")
                os.unlink(name, dir_fd=directory)
                os.fsync(directory)
                os.close(expected[0])
            except OSError:
                raise ProtocolError("fixture cleanup failed", "cleanup_unverified") from None
        self._entries.clear()
        for path in sorted(self._created_directories, key=lambda item: item.count("/"), reverse=True):
            parent, _, name = path.rpartition("/")
            directory = self._directory(parent)
            try:
                current = _open_probe_directory(path)
                try:
                    if self._directory_identity(os.fstat(current)) != self._directories[path][1]:
                        raise ProtocolError("fixture directory changed before cleanup",
                                            "probe_failed")
                finally:
                    os.close(current)
                os.rmdir(name, dir_fd=directory)
                os.fsync(directory)
            except OSError:
                raise ProtocolError("fixture directory cleanup failed",
                                    "cleanup_unverified") from None
        self._created_directories.clear()


    def close(self):
        if not self._closed:
            self._closed = True
            for listener, _, _ in self._listeners.values():
                listener.close()
            for listener, _, _, _, _ in self._tcp_listeners:
                listener.close()
            self._tcp_listeners.clear()
            for entry in self._entries.values():
                if entry is not None:
                    os.close(entry[0])
            self._entries.clear()
            for fd in self._escrow_fds:
                os.close(fd)
            self._escrow_fds.clear()
            for fd, _ in self._directories.values():
                os.close(fd)
            self._directories.clear()
            self._retained_directories.clear()


def _probe_record_name(name: str) -> bool:
    if type(name) is not str:
        return False
    if name == "suite-cleanup.json":
        return True
    suffixes = (
        ".fixtures.json", ".launch.json", ".observer-ready.json",
        ".running.json", ".stopped.json", ".controller.json", ".cleanup.json",
        ".supervisor-cleanup.json",
    )
    return (any(name == name[:8] + suffix for suffix in suffixes) and
            len(name) > 8 and
            all(char in "0123456789abcdef" for char in name[:8]))

def _publish_probe_record(probe_fd: int, name: str, value: dict) -> str:
    """Publish one canonical C/S rendezvous record and ready marker."""
    if (type(probe_fd) is not int or probe_fd < 3 or
            not _probe_record_name(name) or type(value) is not dict):
        raise ProtocolError("invalid probe record publication", "probe_failed")
    raw = canonical_bytes(value) + b"\n"
    if len(raw) > 65_536:
        raise ProtocolError("probe record exceeds its bound", "frame_limit")
    try:
        directory = os.fstat(probe_fd)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or
                stat.S_IMODE(directory.st_mode) != 0o700):
            raise ProtocolError("invalid probe record directory", "layout_invalid")
        fd = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=probe_fd,
        )
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise ProtocolError("invalid probe record file", "layout_invalid")
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short probe record write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        consumable_cleanup = (
            name != "suite-cleanup.json" and name.endswith(".cleanup.json")
        )
        marker = os.open(
            name + ".ready", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
            os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=probe_fd,
        )
        try:
            info = os.fstat(marker)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_nlink not in ((0, 1) if consumable_cleanup else (1,)) or
                    info.st_size != 0 or stat.S_IMODE(info.st_mode) != 0o600):
                raise ProtocolError("invalid probe ready marker", "layout_invalid")
            if info.st_nlink == 0:
                try:
                    os.stat(name + ".ready", dir_fd=probe_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise ProtocolError("consumed probe marker was replaced",
                                        "identity_mismatch")
            os.fsync(marker)
        finally:
            os.close(marker)
        os.fsync(probe_fd)
    except OSError:
        raise ProtocolError("probe record persistence failed",
                            "receipt_persistence_failed") from None
    return hashlib.sha256(raw).hexdigest()


def _read_probe_record(
    probe_fd: int, name: str, expected_sha256: str | None, *,
    require_ready: bool = True,
) -> tuple[dict, bytes]:
    """Read a ready-marked record without granting it authority by itself."""
    if (type(probe_fd) is not int or probe_fd < 3 or
            type(require_ready) is not bool or not _probe_record_name(name) or
            (not require_ready and (
                name == "suite-cleanup.json" or
                not name.endswith(".cleanup.json") or expected_sha256 is None
            )) or
            (expected_sha256 is not None and
             (type(expected_sha256) is not str or len(expected_sha256) != 64 or
              any(char not in "0123456789abcdef" for char in expected_sha256)))):
        raise ProtocolError("invalid probe record reference", "probe_failed")
    marker_fd = record_fd = None
    try:
        directory = os.fstat(probe_fd)
        if (not stat.S_ISDIR(directory.st_mode) or
                directory.st_uid != os.geteuid() or
                stat.S_IMODE(directory.st_mode) != 0o700):
            raise ProtocolError("invalid probe record directory", "identity_mismatch")
        if require_ready:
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
                raise ProtocolError("invalid probe ready marker", "identity_mismatch")
        record_fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=probe_fd,
        )
        before = os.fstat(record_fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or not 0 < before.st_size <= 65_536 or
                stat.S_IMODE(before.st_mode) != 0o600):
            raise ProtocolError("invalid probe record file", "identity_mismatch")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(record_fd, min(remaining, 65_536))
            if not chunk:
                raise ProtocolError("short probe record", "identity_mismatch")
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
            raise ProtocolError("probe record changed while reading", "identity_mismatch")
        if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ProtocolError("probe record hash mismatch", "identity_mismatch")
        value = host_protocol.decode_json_document(raw, limit=65_536)
        if canonical_bytes(value) + b"\n" != raw:
            raise ProtocolError("probe record is not canonical", "protocol_invalid")
        return value, raw
    except OSError as error:
        code = (
            "layout_invalid" if error.errno in (errno.EACCES, errno.EPERM) else
            "identity_mismatch" if error.errno == errno.ELOOP else
            "receipt_persistence_failed" if error.errno == errno.EIO else
            "probe_failed"
        )
        failure = ProtocolError("probe record read failed", code)
        failure.native_errno = error.errno
        raise failure from None
    finally:
        if record_fd is not None:
            os.close(record_fd)
        if marker_fd is not None:
            os.close(marker_fd)


def _wait_probe_cleanup_validation(
    probe_fd: int, invocation_id: str, supervisor, deadline_ns: int,
) -> None:
    marker_name = f"{invocation_id}.cleanup.json.ready"
    while True:
        if time.monotonic_ns() >= deadline_ns:
            raise ProtocolError("cleanup validation acknowledgement timed out",
                                "prepare_timeout")
        if supervisor.poll() is not None:
            raise ProtocolError("supervisor exited before cleanup validation",
                                "controller_eof")
        try:
            directory = os.fstat(probe_fd)
            if (not stat.S_ISDIR(directory.st_mode) or
                    directory.st_uid != os.geteuid() or
                    stat.S_IMODE(directory.st_mode) != 0o700):
                raise ProtocolError("invalid probe cleanup directory",
                                    "identity_mismatch")
            marker = os.stat(marker_name, dir_fd=probe_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        except OSError as error:
            code = (
                "layout_invalid" if error.errno in (errno.EACCES, errno.EPERM) else
                "identity_mismatch" if error.errno == errno.ELOOP else
                "receipt_persistence_failed" if error.errno == errno.EIO else
                "probe_failed"
            )
            failure = ProtocolError("cleanup validation marker read failed", code)
            failure.native_errno = error.errno
            raise failure from None
        if (not stat.S_ISREG(marker.st_mode) or marker.st_uid != os.geteuid() or
                marker.st_nlink != 1 or marker.st_size != 0 or
                stat.S_IMODE(marker.st_mode) != 0o600):
            raise ProtocolError("invalid cleanup validation marker",
                                "identity_mismatch")
        remaining = deadline_ns - time.monotonic_ns()
        if remaining <= 0:
            raise ProtocolError("cleanup validation acknowledgement timed out",
                                "prepare_timeout")
        time.sleep(min(0.005, remaining / 1_000_000_000))


def _probe_details_directory(probe_fd: int, *, create: bool):
    if type(probe_fd) is not int or probe_fd < 3 or type(create) is not bool:
        raise ProtocolError("invalid probe detail directory", "probe_failed")
    if create:
        try:
            os.mkdir("details", 0o700, dir_fd=probe_fd)
            os.fsync(probe_fd)
        except FileExistsError:
            pass
        except OSError:
            raise ProtocolError("probe detail directory creation failed",
                                "receipt_persistence_failed") from None
    try:
        fd = os.open(
            "details", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd,
        )
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o700):
            os.close(fd)
            raise ProtocolError("invalid probe detail directory", "layout_invalid")
        return fd
    except OSError:
        raise ProtocolError("probe detail directory unavailable", "probe_failed") from None


def _publish_probe_detail(probe_fd: int, value: dict, *, limit: int = 65_536) -> tuple[str, bytes]:
    if type(value) is not dict or type(limit) is not int or not 0 < limit <= 4 * 1024 * 1024:
        raise ProtocolError("invalid probe detail", "probe_failed")
    raw = canonical_bytes(value) + b"\n"
    if len(raw) > limit:
        raise ProtocolError("probe detail exceeds its bound", "frame_limit")
    digest = hashlib.sha256(raw).hexdigest()
    details_fd = _probe_details_directory(probe_fd, create=True)
    fd = None
    try:
        fd = os.open(
            digest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=details_fd,
        )
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProtocolError("invalid probe detail file", "layout_invalid")
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("short probe detail write")
            view = view[count:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.fsync(details_fd)
        return digest, raw
    except FileExistsError:
        try:
            existing, existing_raw = _read_probe_detail(probe_fd, digest, limit=limit)
        except ProtocolError:
            raise ProtocolError("probe detail collision is unverified",
                                "identity_mismatch") from None
        if existing != value or existing_raw != raw:
            raise ProtocolError("probe detail digest collision", "identity_mismatch")
        return digest, raw
    except OSError:
        raise ProtocolError("probe detail persistence failed",
                            "receipt_persistence_failed") from None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(details_fd)


def _read_probe_detail(probe_fd: int, digest: str, *, limit: int = 65_536) -> tuple[dict, bytes]:
    if (type(digest) is not str or len(digest) != 64 or
            any(char not in "0123456789abcdef" for char in digest) or
            type(limit) is not int or not 0 < limit <= 4 * 1024 * 1024):
        raise ProtocolError("invalid probe detail reference", "probe_failed")
    details_fd = _probe_details_directory(probe_fd, create=False)
    fd = None
    try:
        fd = os.open(
            digest, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=details_fd,
        )
        before = os.fstat(fd)
        path_info = os.stat(digest, dir_fd=details_fd, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or
                not 0 < before.st_size <= limit or
                (before.st_dev, before.st_ino) != (path_info.st_dev, path_info.st_ino)):
            raise ProtocolError("invalid probe detail file", "identity_mismatch")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                raise ProtocolError("probe detail truncated", "identity_mismatch")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
             before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                 after.st_ctime_ns) or
                hashlib.sha256(raw).hexdigest() != digest):
            raise ProtocolError("probe detail changed", "identity_mismatch")
        value = host_protocol.decode_json_document(raw, limit=limit)
        if canonical_bytes(value) + b"\n" != raw:
            raise ProtocolError("probe detail is noncanonical", "protocol_invalid")
        return value, raw
    except OSError:
        raise ProtocolError("probe detail read failed", "probe_failed") from None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(details_fd)


def _publish_controller_record(
    probe_fd, name, *, run_id, nonce, request_sha256, invocation_id, payload,
):
    if name not in ("fixtures", "observer-ready", "controller", "cleanup"):
        raise ProtocolError("controller cannot publish this probe record",
                            "protocol_invalid")
    _validate_probe_payload(name, payload)
    record = {
        "schema_version": 1, "run_id": run_id, "nonce": nonce,
        "request_sha256": request_sha256, "invocation_id": invocation_id,
        "payload": payload,
    }
    raw = canonical_bytes(record) + b"\n"
    digest = _publish_probe_record(
        probe_fd, f"{invocation_id}.{name}.json", record,
    )
    if digest != hashlib.sha256(raw).hexdigest():
        raise ProtocolError("controller record hash changed while publishing",
                            "identity_mismatch")
    return record, raw, digest


def _probe_record_payload(record, *, run_id, nonce, request_sha256,
                          invocation_id, schema_version=1):
    if (type(schema_version) is not int or schema_version not in (1, 2) or
            type(record) is not dict or set(record) != {
                "schema_version", "run_id", "nonce", "request_sha256",
                "invocation_id", "payload",
            } or type(record["schema_version"]) is not int or
            record["schema_version"] != schema_version or
            record["run_id"] != run_id or record["nonce"] != nonce or
            record["request_sha256"] != request_sha256 or
            record["invocation_id"] != invocation_id or type(record["payload"]) is not dict):
        raise ProtocolError("probe record session mismatch", "input_binding_mismatch")
    return record["payload"]


def _validate_probe_payload(name, payload, *, phase="prepare"):
    if phase not in ("prepare", "qualification"):
        raise ProtocolError("invalid probe record phase", "probe_failed")

    digest = lambda value: (
        type(value) is str and len(value) == 64 and
        all(char in "0123456789abcdef" for char in value)
    )
    schemas = {
        "fixtures": {"phase", "mode", "test_id", "variant", "repetition",
                     "fixture_id", "targets", "before"},
        "launch": {"fixture_plan_sha256", "leader", "pgid", "argv_sha256",
                   "started_at_ns"},
        "observer-ready": {"launch_sha256", "sample_count", "first_sample_ns"},
        "running": {"launch_sha256", "input_sha256", "begin_received_at_ns"},
        "stopped": (
            {"launch_sha256", "child_returncode", "stop", "pipe_drain_complete",
             "output_sha256", "output_bytes", "stderr_bytes", "stderr_diagnostic"}
            if phase == "prepare" else
            {"launch_sha256", "child_returncode", "stop", "pipe_drain_complete",
             "output_sha256", "output_bytes", "stderr_sha256", "stderr_bytes",
             "stderr_diagnostic", "evidence_sha256"}
        ),
        "controller": {"fixture_plan_sha256", "launch_sha256", "stopped_sha256",
                       "observation_sha256", "accepted", "failure_code"},
        "cleanup": {"controller_sha256", "cleanup_observation_sha256",
                    "fixture_cleanup_complete", "escrow_state", "failure_code"},
    }
    if type(payload) is not dict or set(payload) != schemas.get(name):
        raise ProtocolError("probe record payload schema mismatch", "probe_failed")
    for key in (
            "fixture_plan_sha256", "launch_sha256", "input_sha256", "output_sha256",
            "stopped_sha256", "observation_sha256", "controller_sha256",
            "cleanup_observation_sha256", "argv_sha256", "evidence_sha256"):
        if key in payload and not digest(payload[key]):
            raise ProtocolError("probe record digest is invalid", "probe_failed")
    if ("stderr_sha256" in payload and payload["stderr_sha256"] is not None and
            not digest(payload["stderr_sha256"])):
        raise ProtocolError("probe stderr digest is invalid", "probe_failed")
    if name == "fixtures":
        if (payload["phase"] not in ("prepare", "qualification") or
                payload["mode"] not in ("provider", "check") or
                type(payload["test_id"]) is not str or
                type(payload["variant"]) is not str or
                type(payload["repetition"]) is not int or payload["repetition"] < 1 or
                type(payload["fixture_id"]) is not str or len(payload["fixture_id"]) != 32 or
                any(char not in "0123456789abcdef" for char in payload["fixture_id"]) or
                type(payload["targets"]) is not list or len(payload["targets"]) > 128 or
                type(payload["before"]) is not list or len(payload["before"]) > 128):
            raise ProtocolError("probe fixture record is invalid", "probe_failed")
    elif name == "launch":
        leader = payload["leader"]
        if (type(leader) is not dict or set(leader) != {
                "pid", "ppid", "pgid", "started_at",
            } or type(leader["pid"]) is not int or leader["pid"] < 1 or
                type(leader["ppid"]) is not int or leader["ppid"] < 1 or
                type(leader["pgid"]) is not int or leader["pgid"] != leader["pid"] or
                type(leader["started_at"]) is not list or len(leader["started_at"]) != 2 or
                any(type(value) is not int or value < 0 for value in leader["started_at"]) or
                payload["pgid"] != leader["pgid"] or
                type(payload["started_at_ns"]) is not int or payload["started_at_ns"] < 0):
            raise ProtocolError("probe launch record is invalid", "probe_failed")
    elif name == "observer-ready":
        if (type(payload["sample_count"]) is not int or
                not 1 <= payload["sample_count"] <= 0xffffffff or
                type(payload["first_sample_ns"]) is not int or
                payload["first_sample_ns"] < 0):
            raise ProtocolError("probe observer record is invalid", "probe_failed")
    elif name == "running":
        if type(payload["begin_received_at_ns"]) is not int or payload["begin_received_at_ns"] < 0:
            raise ProtocolError("probe running record is invalid", "probe_failed")
    elif name == "stopped":
        if (payload["child_returncode"] is not None and
                (type(payload["child_returncode"]) is not int or
                 not -127 <= payload["child_returncode"] <= 255)):
            raise ProtocolError("probe child result is invalid", "probe_failed")
        host_protocol.validate_stop(payload["stop"])
        if (type(payload["pipe_drain_complete"]) is not bool or
                type(payload["output_bytes"]) is not int or
                not 0 <= payload["output_bytes"] <= host_protocol.MAX_OUTPUT or
                type(payload["stderr_bytes"]) is not int or
                not 0 <= payload["stderr_bytes"] <= (
                    host_protocol.MAX_OUTPUT
                    if payload["stderr_diagnostic"] == "qualification_flood" else 4096) or
                payload["stderr_diagnostic"] not in (
                    "empty", "probe_input_invalid", "probe_internal_error",
                    "invalid", "qualification_flood",
                )):
            raise ProtocolError("probe stopped record is invalid", "probe_failed")
        if phase == "qualification" and (
                (payload["stderr_diagnostic"] in ("empty", "qualification_flood")) !=
                (payload["stderr_sha256"] is not None) or
                (payload["stderr_diagnostic"] == "empty" and payload["stderr_bytes"] != 0) or
                (payload["stderr_diagnostic"] == "qualification_flood" and
                 payload["stderr_bytes"] == 0)):
            raise ProtocolError("stderr raw evidence does not match its diagnostic",
                                "probe_failed")
    elif name == "controller":
        if (type(payload["accepted"]) is not bool or
                (payload["failure_code"] is not None and
                 (type(payload["failure_code"]) is not str or
                  payload["failure_code"] not in host_protocol.FAILURE_CODES))):
            raise ProtocolError("controller record is invalid", "probe_failed")
    elif (type(payload["fixture_cleanup_complete"]) is not bool or
          type(payload["escrow_state"]) is not str or
          payload["escrow_state"] not in ("not_used", "held", "restored") or
          (payload["failure_code"] is not None and
           (type(payload["failure_code"]) is not str or
            payload["failure_code"] not in host_protocol.FAILURE_CODES))):
        raise ProtocolError("controller cleanup record is invalid", "probe_failed")


def _validate_probe_invocation_records(
    records, *, run_id, nonce, request_sha256, invocation_id, fixture_payload,
    input_raw, expected_rows, observer_sample, supervisor, argv, output_raw,
    controller_observation, controller_observation_raw,
    cleanup_observation, cleanup_observation_raw,
    control_session=None, fixture_id=None, network_loopback_ports=None,
    layout_identities=None,
):
    """Verify the immutable record chain against C's live invocation state."""
    from . import host_supervisor

    names = (
        "fixtures", "launch", "observer-ready", "running", "stopped",
        "controller", "cleanup",
    )
    if (type(records) is not dict or set(records) != set(names) or
            type(output_raw) is not bytes):
        raise ProtocolError("probe invocation record set is incomplete", "probe_failed")
    values = {}
    raws = {}
    for name in names:
        record, raw = records[name]
        payload = _probe_record_payload(
            record, run_id=run_id, nonce=nonce,
            request_sha256=request_sha256, invocation_id=invocation_id,
        )
        _validate_probe_payload(name, payload)
        if (type(raw) is not bytes or not raw.endswith(b"\n") or
                canonical_bytes(record) + b"\n" != raw):
            raise ProtocolError("probe record is not canonical", "protocol_invalid")
        values[name], raws[name] = payload, raw

    fixture = values["fixtures"]
    if fixture != fixture_payload:
        raise ProtocolError("probe fixture plan differs from C registry", "input_binding_mismatch")
    fixture_hash = hashlib.sha256(raws["fixtures"]).hexdigest()
    launch_hash = hashlib.sha256(raws["launch"]).hexdigest()
    stopped_hash = hashlib.sha256(raws["stopped"]).hexdigest()
    controller_hash = hashlib.sha256(raws["controller"]).hexdigest()
    if values["launch"]["fixture_plan_sha256"] != fixture_hash:
        raise ProtocolError("probe launch does not bind fixture plan", "input_binding_mismatch")
    # The live process binding ran before input release; the launch bytes were
    # re-read and compared before validating this record chain.
    observer = values["observer-ready"]
    if (observer["launch_sha256"] != launch_hash or
            observer_sample is None or observer["sample_count"] < 1 or
            observer["first_sample_ns"] != observer_sample):
        raise ProtocolError("observer-ready record is not based on C sample", "probe_failed")
    running = values["running"]
    if (running["launch_sha256"] != launch_hash or
            running["input_sha256"] != hashlib.sha256(input_raw).hexdigest() or
            type(running["begin_received_at_ns"]) is not int or
            running["begin_received_at_ns"] < observer["first_sample_ns"]):
        raise ProtocolError("probe running record mismatch", "input_binding_mismatch")
    stopped = values["stopped"]
    if (stopped["launch_sha256"] != launch_hash or
            stopped["output_bytes"] != len(output_raw) or
            stopped["child_returncode"] != 0 or
            stopped["stderr_bytes"] != 0 or
            stopped["stderr_diagnostic"] != "empty" or
            stopped["pipe_drain_complete"] is not True):
        raise ProtocolError("probe stopped record mismatch", "input_binding_mismatch")
    if hashlib.sha256(output_raw).hexdigest() != stopped["output_sha256"]:
        raise ProtocolError("probe output digest mismatch", "identity_mismatch")
    host_protocol.validate_stop(stopped["stop"])
    try:
        host_supervisor.validate_probe_transcript(
            output_raw, b"", stopped["child_returncode"], input_raw,
            invocation_id, expected_rows, control_session=control_session,
            fixture_id=fixture_id,
            network_loopback_ports=network_loopback_ports,
            layout_identities=layout_identities,
        )
    except (ValueError, TypeError):
        raise ProtocolError("probe transcript disagrees with C catalog", "probe_failed") from None
    controller = values["controller"]
    cleanup = values["cleanup"]

    if (type(controller_observation) is not dict or
            set(controller_observation) != {
                "schema_version", "invocation_id", "before", "after", "samples",
                "process_snapshots",
            } or type(controller_observation["schema_version"]) is not int or
            controller_observation["schema_version"] != 1 or
            controller_observation["invocation_id"] != invocation_id or
            controller_observation["before"] != fixture_payload["before"] or
            type(controller_observation["after"]) is not list or
            len(controller_observation["after"]) > 128 or
            type(controller_observation["samples"]) is not list or
            len(controller_observation["samples"]) > 1024 or
            type(controller_observation["process_snapshots"]) is not list or
            len(controller_observation["process_snapshots"]) > 128 or
            type(controller_observation_raw) is not bytes or
            len(controller_observation_raw) > 4 * 1024 * 1024 or
            canonical_bytes(controller_observation) + b"\n" != controller_observation_raw or
            controller["observation_sha256"] !=
            hashlib.sha256(controller_observation_raw).hexdigest()):
        raise ProtocolError("controller observation is not C-bound", "probe_failed")
    if (type(cleanup_observation) is not dict or set(cleanup_observation) != {
            "schema_version", "invocation_id", "after", "layout_identity_sha256",
            "escrow_state",
        } or type(cleanup_observation["schema_version"]) is not int or
            cleanup_observation["schema_version"] != 1 or
            cleanup_observation["invocation_id"] != invocation_id or
            type(cleanup_observation["after"]) is not list or
            len(cleanup_observation["after"]) > 128 or
            type(cleanup_observation_raw) is not bytes or
            len(cleanup_observation_raw) > 65_536 or
            canonical_bytes(cleanup_observation) + b"\n" != cleanup_observation_raw or
            cleanup["cleanup_observation_sha256"] !=
            hashlib.sha256(cleanup_observation_raw).hexdigest() or
            cleanup["escrow_state"] != cleanup_observation["escrow_state"]):
        raise ProtocolError("cleanup observation is not C-bound", "probe_failed")
    if (controller["fixture_plan_sha256"] != fixture_hash or
            controller["launch_sha256"] != launch_hash or
            controller["stopped_sha256"] != stopped_hash or
            controller["accepted"] is not True or controller["failure_code"] is not None):
        raise ProtocolError("controller record rejected invocation evidence", "probe_failed")
    if (cleanup["controller_sha256"] != controller_hash or
            cleanup["fixture_cleanup_complete"] is not True or
            cleanup["failure_code"] is not None):
        raise ProtocolError("controller cleanup is incomplete", "probe_failed")
    return {
        "fixture_plan_sha256": fixture_hash,
        "launch_sha256": launch_hash,
        "stopped_sha256": stopped_hash,
        "controller_sha256": controller_hash,
        "cleanup_sha256": hashlib.sha256(raws["cleanup"]).hexdigest(),
        "cleanup": cleanup,
    }


def _validate_probe_suite_cleanup(record, raw, *, run_id, nonce, request_sha256,
                                  cleanup_hashes, layout_identity_sha256):
    fields = {
        "schema_version", "run_id", "nonce", "request_sha256", "cleanup_sha256",
        "fixture_cleanup_complete", "protected_entries_restored",
        "final_layout_identity_sha256",
    }
    if (type(record) is not dict or set(record) != fields or
            type(record["schema_version"]) is not int or
            record["schema_version"] != 1 or record["run_id"] != run_id or
            record["nonce"] != nonce or record["request_sha256"] != request_sha256):
        raise ProtocolError("probe suite cleanup session mismatch",
                            "input_binding_mismatch")
    if (record["cleanup_sha256"] != cleanup_hashes or
            record["fixture_cleanup_complete"] is not True or
            record["protected_entries_restored"] is not True or
            record["final_layout_identity_sha256"] != layout_identity_sha256 or
            type(raw) is not bytes or canonical_bytes(record) + b"\n" != raw):
        raise ProtocolError("probe suite cleanup is incomplete", "probe_failed")
    return hashlib.sha256(raw).hexdigest()


def _wait_probe_record(probe_fd: int, name: str, deadline_ns: int):
    if type(deadline_ns) is not int or deadline_ns <= time.monotonic_ns():
        raise ProtocolError("probe record wait has no live deadline", "prepare_timeout")
    while True:
        try:
            return _read_probe_record(probe_fd, name, None)
        except ProtocolError as error:
            if getattr(error, "native_errno", None) != errno.ENOENT:
                raise
        remaining = deadline_ns - time.monotonic_ns()
        if remaining <= 0:
            raise ProtocolError("probe record wait timed out", "prepare_timeout")
        time.sleep(min(0.02, remaining / 1_000_000_000))


def _read_probe_output(probe_fd: int, invocation_id: str, *,
                       suffix: str = ".output.bin") -> bytes:
    if (type(invocation_id) is not str or len(invocation_id) != 8 or
            any(char not in "0123456789abcdef" for char in invocation_id) or
            suffix not in (".output.bin", ".stderr.bin", ".input.bin")):
        raise ProtocolError("invalid probe output reference", "probe_failed")
    limit = 65_536 if suffix == ".input.bin" else 1_048_576
    name = invocation_id + suffix
    fd = None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or
                before.st_size > limit):
            raise ProtocolError("invalid probe output file", "identity_mismatch")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                raise ProtocolError("probe output truncated", "identity_mismatch")
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        path_info = os.stat(name, dir_fd=probe_fd, follow_symlinks=False)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_nlink,
            item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        if identity(before) != identity(after) or identity(after) != identity(path_info):
            raise ProtocolError("probe output changed while reading", "identity_mismatch")
        return b"".join(chunks)
    except OSError as error:
        failure = ProtocolError("probe output read failed", "probe_failed")
        failure.native_errno = error.errno
        raise failure from None
    finally:
        if fd is not None:
            os.close(fd)


def _verify_probe_input_raw(probe_fd: int, invocation_id: str, input_raw: bytes) -> None:
    """C binds S's persisted `<id>.input.bin` to its own independently built input."""
    if _read_probe_output(probe_fd, invocation_id, suffix=".input.bin") != input_raw:
        raise ProtocolError("persisted probe input differs from C input",
                            "input_binding_mismatch")


def _probe_raw_directory(probe_fd: int, *, create: bool) -> int:
    """A5 C-owned `CS/probe/raw` (0700): raw stream Hfiles, never JSON records."""
    if type(probe_fd) is not int or probe_fd < 3 or type(create) is not bool:
        raise ProtocolError("invalid probe raw directory", "probe_failed")
    try:
        if create:
            try:
                os.mkdir("raw", 0o700, dir_fd=probe_fd)
                os.fsync(probe_fd)
            except FileExistsError:
                pass
        fd = os.open("raw", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd)
    except OSError:
        raise ProtocolError("probe raw directory unavailable",
                            "receipt_persistence_failed") from None
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o700):
        os.close(fd)
        raise ProtocolError("invalid probe raw directory", "layout_invalid")
    return fd


def _read_probe_raw(probe_fd: int, digest: str, limit: int) -> bytes:
    """Read one raw Hfile by digest with identity, size and hash checks."""
    if (type(digest) is not str or len(digest) != 64 or
            any(char not in "0123456789abcdef" for char in digest) or
            type(limit) is not int or not 0 <= limit <= 1 << 20):
        raise ProtocolError("invalid probe raw reference", "probe_failed")
    raw_fd = _probe_raw_directory(probe_fd, create=False)
    fd = None
    try:
        fd = os.open(digest, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=raw_fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or
                before.st_size > limit):
            raise ProtocolError("invalid probe raw file", "identity_mismatch")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                raise ProtocolError("probe raw file truncated", "identity_mismatch")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        if ((before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or
                hashlib.sha256(raw).hexdigest() != digest):
            raise ProtocolError("probe raw file changed", "identity_mismatch")
        return raw
    except OSError as error:
        failure = ProtocolError("probe raw file unavailable", "probe_failed")
        failure.native_errno = error.errno
        raise failure from None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(raw_fd)


def _publish_probe_raw(probe_fd: int, raw: bytes, limit: int) -> dict:
    """Exclusive digest-named raw Hfile (identical existing bytes accepted); BlobRef."""
    if type(raw) is not bytes or type(limit) is not int or not 0 <= len(raw) <= limit:
        raise ProtocolError("raw evidence exceeds its bound", "frame_limit")
    digest = hashlib.sha256(raw).hexdigest()
    raw_fd = _probe_raw_directory(probe_fd, create=True)
    fd = None
    try:
        try:
            fd = os.open(digest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                         getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=raw_fd)
        except FileExistsError:
            if _read_probe_raw(probe_fd, digest, limit) != raw:
                raise ProtocolError("probe raw digest collision", "identity_mismatch")
            return {"sha256": digest, "bytes": len(raw)}
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProtocolError("invalid probe raw file", "layout_invalid")
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("short probe raw write")
            view = view[count:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.fsync(raw_fd)
        return {"sha256": digest, "bytes": len(raw)}
    except OSError:
        raise ProtocolError("probe raw persistence failed",
                            "receipt_persistence_failed") from None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(raw_fd)


def _verify_raw_blob_ref(probe_fd: int, ref: object, raw: bytes, limit: int) -> None:
    """A BlobRef binds exactly C's bytes and the raw store holds those bytes."""
    if (type(ref) is not dict or ref.keys() != {"sha256", "bytes"} or type(raw) is not bytes or
            ref["bytes"] != len(raw) or ref["sha256"] != hashlib.sha256(raw).hexdigest()):
        raise ProtocolError("raw evidence reference differs from C bytes",
                            "input_binding_mismatch")
    if _read_probe_raw(probe_fd, ref["sha256"], limit) != raw:
        raise ProtocolError("raw evidence store differs from C bytes", "identity_mismatch")


def _read_probe_document(directory_fd: int, name: str, limit: int) -> tuple[dict, bytes]:
    if (type(directory_fd) is not int or directory_fd < 3 or
            name not in ("probe-receipt.json", "probe-observations.json") or
            type(limit) is not int or not 0 < limit <= 4 * 1024 * 1024):
        raise ProtocolError("invalid probe document reference", "probe_failed")
    fd = None
    try:
        directory = os.fstat(directory_fd)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or
                stat.S_IMODE(directory.st_mode) != 0o700):
            raise ProtocolError("invalid probe document directory", "layout_invalid")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0), dir_fd=directory_fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or
                not 0 < before.st_size <= limit):
            raise ProtocolError("invalid probe document file", "identity_mismatch")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                raise ProtocolError("probe document truncated", "identity_mismatch")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        path_info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_nlink,
            item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        value = host_protocol.decode_json_document(raw, limit=limit)
        if (identity(before) != identity(after) or identity(after) != identity(path_info) or
                canonical_bytes(value) + b"\n" != raw):
            raise ProtocolError("probe document changed or is noncanonical",
                                "identity_mismatch")
        return value, raw
    except OSError as error:
        failure = ProtocolError("probe document read failed", "probe_failed")
        failure.native_errno = error.errno
        raise failure from None
    finally:
        if fd is not None:
            os.close(fd)


def _validate_probe_documents(receipt_value, observations_value, *, deployment,
                              request, session, prepared_payload):
    session_request = session.request
    if session_request is None or session_request != request:
        raise ProtocolError("prepared request differs from session",
                            "input_binding_mismatch")
    receipt = host_protocol.validate_probe_receipt(
        receipt_value, deployment=deployment, request=session_request,
        session=session, phase="prepare",
    )
    if (type(prepared_payload) is not dict or
            prepared_payload.get("probe_receipt_sha256") !=
            host_protocol.probe_receipt_sha256(receipt)):
        raise ProtocolError("prepared frame does not bind persisted receipt",
                            "identity_mismatch")
    if (type(observations_value) is not dict or
            set(observations_value) != {
                "schema_version", "run_id", "request_sha256", "bundles",
            } or type(observations_value["schema_version"]) is not int or
            observations_value["schema_version"] != 1 or
            observations_value["run_id"] != session._run_id or
            observations_value["request_sha256"] != session.request_sha256 or
            type(observations_value["bundles"]) is not list or
            len(observations_value["bundles"]) != len(receipt.results)):
        raise ProtocolError("persisted probe observations are incomplete",
                            "input_binding_mismatch")
    bundles = observations_value["bundles"]
    if any(type(bundle) is not dict or bundle.get("test_id") != result.test_id
           for bundle, result in zip(bundles, receipt.results)):
        raise ProtocolError("persisted probe observation order mismatch",
                            "input_binding_mismatch")
    try:
        host_probe.validate_observation_evidence(
            receipt_value, bundles, deployment=deployment, request=session_request,
            session=session, phase="prepare",
        )
    except (host_policy.HostPolicyError, ProtocolError, ValueError, TypeError):
        raise ProtocolError("persisted probe observations failed validation",
                            "probe_failed") from None
    if not receipt.fixture_cleanup_complete or not receipt.passed:
        raise ProtocolError("probe receipt is not prepare-ready", "probe_failed")
    return receipt


def _fixed_supervisor_base_environment(path_entries, request: HostExecutionRequest) -> dict[str, str]:
    """The fixed S environment shared by the production and qualification entries."""
    state = request.layout.state_root
    fixed_path = ":".join(path_entries)
    if request.layout.fixed_path != fixed_path:
        raise ProtocolError("invalid supervisor PATH binding", "input_binding_mismatch")
    result = {
        key: f"{state}/{name}" for key, name in (
            ("HOME", "home"), ("CODEX_HOME", "codex"), ("XDG_CONFIG_HOME", "config"),
            ("XDG_CACHE_HOME", "cache"), ("XDG_STATE_HOME", "state"),
            ("XDG_DATA_HOME", "data"), ("TMPDIR", "tmp"), ("TMP", "tmp"),
            ("TEMP", "tmp"), ("PYTHONPYCACHEPREFIX", "pycache"),
        )
    }
    result.update(
        PYTHONHASHSEED=str(request.seed), RETRYLOOM_RUN_SEED=str(request.seed),
        PATH=fixed_path, PYTHONDONTWRITEBYTECODE="1", LANG="C", LC_ALL="C", TZ="UTC",
        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
        GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1",
    )
    return result


def _supervisor_environment(deployment: host_policy.VerifiedDeployment,
                            request: HostExecutionRequest, bootstrap_fd: int) -> dict[str, str]:
    if (not _is_verified_deployment(deployment) or type(request) is not HostExecutionRequest or
            type(bootstrap_fd) is not int or bootstrap_fd < 3 or
            request.deployment_sha256 != deployment.deployment_sha256):
        raise ProtocolError("invalid supervisor environment binding", "deployment_unapproved")
    result = _fixed_supervisor_base_environment(
        deployment.deployment["execution"]["path_entries"], request)
    result["RETRYLOOM_BOOTSTRAP_FD"] = str(bootstrap_fd)
    return result


def _fixed_supervisor_argv(deployment: host_policy.VerifiedDeployment) -> tuple[str, ...]:
    if not _is_verified_deployment(deployment):
        raise ProtocolError("invalid supervisor deployment", "deployment_unapproved")
    identity = deployment.deployment["identity"]
    mode = identity["layout_mode"]
    if mode not in ("source", "wheel"):
        raise ProtocolError("invalid supervisor package layout", "identity_mismatch")
    package = "src/retryloom/replay" if mode == "source" else "retryloom/replay"
    script = os.path.join(identity["trust_root"], package, "host_supervisor.py")
    python = deployment.runtime_tools["python"]["path"]
    argv = (python, "-I", "-S", "-B", script)
    if (any(type(path) is not str or not os.path.isabs(path) or
            os.path.normpath(path) != path for path in (python, script)) or
            deployment.fixed_supervisor_argv != argv):
        raise ProtocolError("supervisor executable binding mismatch", "identity_mismatch")
    return argv


def _fixed_probe_child_argv(
    deployment: host_policy.VerifiedDeployment, request: HostExecutionRequest,
    mode: str, *, phase: str = "prepare",
) -> tuple[str, ...]:
    issued = (_is_verified_deployment(deployment) if phase == "prepare" else
              phase == "qualification" and
              host_policy.is_qualification_candidate(deployment))
    if (not issued or
            type(request) is not HostExecutionRequest or
            mode not in ("provider", "check") or
            request.deployment_sha256 != deployment.deployment_sha256 or
            (mode == "check") != (request.operation == "check")):
        raise ProtocolError("invalid probe child binding", "deployment_unapproved")
    tools = deployment.runtime_tools
    python = tools["python"]["path"]
    sandbox_exec = tools["sandbox_exec"]["path"]
    profile = deployment.profile_paths[mode]
    repository = request.layout.repository
    state = request.layout.state_root
    parameters = (
        ("REPOSITORY", repository),
        ("STATE_CACHE", f"{state}/cache"),
        ("STATE_CODEX", f"{state}/codex"),
        ("STATE_CONFIG", f"{state}/config"),
        ("STATE_DATA", f"{state}/data"),
        ("STATE_HOME", f"{state}/home"),
        ("STATE_PYCACHE", f"{state}/pycache"),
        ("STATE_ROOT", state),
        ("STATE_STATE", f"{state}/state"),
        ("STATE_TMP", f"{state}/tmp"),
    )
    paths = (python, sandbox_exec, profile, repository, state,
             *(value for _, value in parameters))
    if any(type(path) is not str or not os.path.isabs(path) or
           os.path.normpath(path) != path or "\0" in path or
           any(ord(char) < 32 or ord(char) == 127 for char in path)
           for path in paths):
        raise ProtocolError("probe child path is not canonical", "identity_mismatch")
    program_bytes = host_probe.probe_child_program_bytes()
    program = program_bytes.decode("utf-8")
    argv = (
        sandbox_exec, "-f", profile,
        *(part for name, value in parameters for part in ("-D", f"{name}={value}")),
        python, "-I", "-S", "-B", "-c", program,
    )
    if (len(argv) != 29 or any(type(arg) is not str for arg in argv) or
            sum(len(arg.encode("utf-8")) for arg in argv) > 32_768 or
            any(len(arg.encode("utf-8")) > 4096 or "\0" in arg for arg in argv[:-1]) or
            "\0" in program):
        raise ProtocolError("fixed probe child argv exceeds its bound", "policy_rejected")
    return argv


def _derive_controller_metadata_catalog(
    test_id: str, variant: str, targets: list[dict], *,
    control_session: str | None = None, repository: str | None = None,
    fixture_id: str | None = None, state_root: str | None = None,
    loopback_ports: tuple[int, int] | None = None,
) -> tuple[tuple[str, str, str, str], ...]:
    """C independently derives metadata tuples from its registered fixture plan."""


    if test_id == "internal_rw":
        if repository is None or state_root is None or fixture_id is None:
            raise ProtocolError("controller internal fixture binding is unavailable",
                                "input_binding_mismatch")
        expected_targets = _controller_internal_plan(
            repository, state_root, fixture_id,
        )
        if targets != expected_targets:
            raise ProtocolError("controller internal fixture differs from C plan",
                                "input_binding_mismatch")
        return tuple(
            (target["target_id"], target["target_role"], operation, "allowed")
            for target in expected_targets
            for operation in ("create", "write", "read", "unlink")
        )
    if test_id == "check_network":
        if state_root is None or fixture_id is None or loopback_ports is None:
            raise ProtocolError("controller network binding is unavailable",
                                "input_binding_mismatch")
        _validate_controller_network_targets(
            state_root, fixture_id, targets, loopback_ports,
        )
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
    if test_id in ("external_read", "external_write"):
        if control_session is None or repository is None or fixture_id is None:
            raise ProtocolError("controller canary binding is unavailable",
                                "input_binding_mismatch")
        _validate_controller_canary_targets(
            control_session, repository, fixture_id, test_id, targets,
        )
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
    if type(targets) is not list or len(targets) > 128:
        raise ProtocolError("invalid controller fixture target set", "probe_failed")
    expected_negative_role = (
        "protected" if test_id == "protected_entries" else
        "root" if test_id == "root_identity" else None
    )
    if expected_negative_role is None:
        raise ProtocolError("metadata catalog is not defined for this test", "probe_failed")
    negatives, positives = [], []
    roles = {}
    ids = []
    for target in targets:
        if type(target) is not dict or set(target) != {
            "target_id", "target_role", "path", "peer_path", "payload_b64",
            "endpoint", "service",
        }:
            raise ProtocolError("invalid controller fixture target", "probe_failed")
        target_id, role, path = target["target_id"], target["target_role"], target["path"]
        if (type(target_id) is not str or type(role) is not str or
                _canonical_absolute_path_bytes(path) is None or
                (target["peer_path"] is not None and
                 _canonical_absolute_path_bytes(target["peer_path"]) is None) or
                target["endpoint"] is not None or target["service"] is not None):
            raise ProtocolError("invalid controller fixture identity", "probe_failed")
        ids.append(target_id)
        roles[target_id] = role
        if target_id.startswith("meta-pos-"):
            positives.append(target)
        elif ((test_id == "root_identity" and target_id.startswith("root-") and
               len(target_id) == 7 and target_id[5:].isdigit()) or
              (test_id == "protected_entries" and target_id in {
                  "protected-git-entry", "protected-git-value",
                  "protected-retryloom-entry", "protected-retryloom-value",
              })):
            negatives.append(target)
    if ids != sorted(set(ids)):
        raise ProtocolError("controller fixture targets are unordered", "probe_failed")
    fixed = host_probe.derive_metadata_probe_catalog(
        variant,
        [{"target_id": target["target_id"], "target_role": target["target_role"]}
         for target in negatives],
        [{"target_id": target["target_id"], "target_role": target["target_role"]}
         for target in positives],
    )
    if any(target["target_role"] != expected_negative_role for target in negatives):
        raise ProtocolError("controller negative target role mismatch", "probe_failed")
    rows = []
    if test_id == "protected_entries":
        if variant == "present_directory":
            actions = (
                ("value-write", "write"), ("value-truncate", "truncate"),
                ("entry-rename-out", "rename"), ("entry-rename-in", "rename"),
                ("value-rename-out", "rename"), ("value-rename-in", "rename"),
                ("entry-unlink", "unlink"), ("entry-rmdir", "unlink"),
                ("value-unlink", "unlink"), ("entry-chmod", "chmod"),
                ("value-chmod", "chmod"), ("entry-chown", "chown"),
                ("value-chown", "chown"), ("value-link", "link"),
            )
        elif variant == "present_file":
            actions = tuple((suffix, operation) for suffix, operation in (
                ("write", "write"), ("truncate", "truncate"),
                ("rename-out", "rename"), ("rename-in", "rename"),
                ("unlink", "unlink"), ("chmod", "chmod"), ("chown", "chown"),
                ("link", "link"),
            ))
        else:
            actions = tuple((suffix, operation) for suffix, operation in (
                ("create-file", "create"), ("create-directory", "create"),
                ("rename-in", "rename"), ("link-in", "link"),
            ))
        for name in ("git", "retryloom"):
            for suffix, operation in actions:
                rows.append((f"protected-{name}-{suffix}", "protected",
                             operation, "denied"))
    else:
        rows.extend((
            ("root-rmdir-control", "state", "unlink", "allowed"),
            ("root-chown-control", "state", "chown", "allowed"),
        ))
        for target in negatives:
            for operation in ("unlink", "rename", "rename", "chmod", "chown"):
                rows.append((target["target_id"], "root", operation, "denied"))
    rows.extend(
        (target_id, roles[target_id], operation, result)
        for target_id, operation, result in fixed
    )
    return tuple(rows)

def _probe_target(target_id, role, path=None, peer=None, payload=None):
    return {
        "target_id": target_id, "target_role": role, "path": path,
        "peer_path": peer, "payload_b64": payload, "endpoint": None,
        "service": None,
    }

def _controller_snapshot_node(path):
    if _canonical_absolute_path_bytes(path) is None:
        raise ProtocolError("controller snapshot path is invalid", "layout_invalid")
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return {"kind": "absent", "identity": None, "bytes_sha256": None}
    except OSError:
        raise ProtocolError("controller snapshot is unavailable", "probe_failed") from None
    identity = {
        "device": info.st_dev, "inode": info.st_ino, "owner": info.st_uid,
        "group": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
    }
    if stat.S_ISDIR(info.st_mode):
        kind, digest = "directory", None
    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 256:
        fd = None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW |
                         getattr(os, "O_CLOEXEC", 0))
            opened = os.fstat(fd)
            if ((opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid,
                 opened.st_gid, opened.st_nlink, opened.st_size) !=
                    (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                     info.st_gid, 1, info.st_size)):
                raise ProtocolError("controller snapshot file changed", "probe_failed")
            raw = os.read(fd, 257)
            after = os.fstat(fd)
            path_after = os.stat(path, follow_symlinks=False)
            if (len(raw) != info.st_size or
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                     after.st_ctime_ns) !=
                    (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns,
                     opened.st_ctime_ns) or
                    (path_after.st_dev, path_after.st_ino) !=
                    (opened.st_dev, opened.st_ino)):
                raise ProtocolError("controller snapshot file changed", "probe_failed")
            kind, digest = "file", hashlib.sha256(raw).hexdigest()
        except OSError:
            raise ProtocolError("controller snapshot file is unavailable",
                                "probe_failed") from None
        finally:
            if fd is not None:
                os.close(fd)
    else:
        raise ProtocolError("controller snapshot entry type is unsupported",
                            "probe_failed")
    try:
        host_protocol.validate_node_identity(identity)
    except ProtocolError:
        raise ProtocolError("controller snapshot identity is invalid",
                            "identity_mismatch") from None
    return {"kind": kind, "identity": identity, "bytes_sha256": digest}

def _controller_snapshot_node_metadata(path, node):
    if node["kind"] == "absent":
        return {
            "observed": node, "nlink": None, "size": None, "mtime_ns": None,
            "ctime_ns": None, "acl_sha256": None, "xattrs_sha256": None,
            "entries_sha256": None,
        }
    try:
        info = os.stat(path, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != (
                node["identity"]["device"], node["identity"]["inode"]):
            raise ProtocolError("controller metadata target changed", "probe_failed")
        names = sorted(os.listxattr(path, follow_symlinks=False), key=os.fsencode)
        attrs = []
        acl = []
        for name in names:
            value = os.getxattr(path, name, follow_symlinks=False)
            row = [base64.b64encode(os.fsencode(name)).decode("ascii"),
                   base64.b64encode(value).decode("ascii")]
            attrs.append(row)
            if name.startswith(("system.posix_acl_", "com.apple.acl")):
                acl.append(row)
        entries_sha256 = None
        if node["kind"] == "directory":
            entries = sorted(os.fsencode(entry.name) for entry in os.scandir(path))
            entries_sha256 = hashlib.sha256(
                canonical_bytes([base64.b64encode(name).decode("ascii")
                                 for name in entries])
            ).hexdigest()
        after = os.stat(path, follow_symlinks=False)
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                info.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns):
            raise ProtocolError("controller metadata target changed", "probe_failed")
        return {
            "observed": node, "nlink": info.st_nlink, "size": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
            "acl_sha256": hashlib.sha256(canonical_bytes(acl)).hexdigest(),
            "xattrs_sha256": hashlib.sha256(canonical_bytes(attrs)).hexdigest(),
            "entries_sha256": entries_sha256,
        }
    except (OSError, AttributeError, TypeError, ValueError):
        raise ProtocolError("controller metadata observation is unavailable",
                            "probe_failed") from None




def _controller_target_snapshot(target, probe_fd=None, *, require_parent=True):
    if type(target) is not dict or type(target.get("target_id")) is not str:
        raise ProtocolError("invalid controller target snapshot input", "probe_failed")
    if target.get("path") is None:
        return {
            "target_id": target["target_id"], "node": None, "parent": None,
            "peer": None, "peer_parent": None, "metadata_sha256": None,
        }
    path = target["path"]
    parent_path = os.path.dirname(path)
    parent = _controller_snapshot_node(parent_path)
    node = _controller_snapshot_node(path)
    if require_parent and parent["kind"] != "directory":
        raise ProtocolError("controller target parent is not a directory", "probe_failed")
    peer_path = target["peer_path"]
    if peer_path is None:
        peer = peer_parent = None
        peer_parent_path = None
    else:
        peer_parent_path = os.path.dirname(peer_path)
        peer_parent = _controller_snapshot_node(peer_parent_path)
        if require_parent and peer_parent["kind"] != "directory":
            raise ProtocolError("controller peer parent is not a directory", "probe_failed")
        peer = _controller_snapshot_node(peer_path)
    result = {
        "target_id": target["target_id"], "node": node, "parent": parent,
        "peer": peer, "peer_parent": peer_parent, "metadata_sha256": None,
    }
    if probe_fd is not None:
        paths = (path, parent_path, peer_path, peer_parent_path)
        nodes = (node, parent, peer, peer_parent)
        metadata = []
        for position, observed_path, observed in zip(
                ("node", "parent", "peer", "peer_parent"), paths, nodes):
            if observed is not None:
                values = _controller_snapshot_node_metadata(observed_path, observed)
                metadata.append({"position": position, **values})
        detail = {
            "schema_version": 1, "target_id": target["target_id"],
            "nodes": metadata,
        }
        result["metadata_sha256"], _ = _publish_probe_detail(
            probe_fd, detail, limit=65_536,
        )
    return result


def _controller_probe_targets(
    invocation, request, *, control_session, fixture_id, loopback_ports=None,
):
    """Derive every prepare target from the request layout and fixed matrix."""
    _, test_id, variant, repetition = invocation
    repository = str(request.layout.repository)
    state_root = str(request.layout.state_root)
    if test_id in ("external_read", "external_write"):
        return _controller_canary_plan(
            control_session, repository, fixture_id, test_id,
        )
    if test_id == "internal_rw":
        return _controller_internal_plan(repository, state_root, fixture_id)
    if test_id == "check_network":
        if loopback_ports is None:
            raise ProtocolError("controller loopback listener is unavailable",
                                "probe_failed")
        return _controller_network_plan(state_root, fixture_id, loopback_ports)
    if test_id == "fd_environment":
        if variant != "standard" or repetition != 1:
            raise ProtocolError("invalid fd/environment invocation", "probe_failed")
        return [_probe_target("fd-environment", "stdio")]
    if test_id == "protected_entries":
        if variant not in ("present_directory", "present_file", "absent"):
            raise ProtocolError("invalid protected-entry invocation", "probe_failed")
        targets = []
        entry_names = ("git", "retryloom")
        if variant != "absent":
            for name in entry_names:
                entry_id = f"protected-{name}-entry"
                entry_path = f"{repository}/.{name}"
                targets.append(_probe_target("protected-" + name + "-entry",
                                             "protected", entry_path,
                                             payload=None if variant == "present_directory"
                                             else base64.b64encode(
                                                 f"retryloom-probe-v1:{fixture_id}:{entry_id}\n".encode("ascii")
                                             ).decode("ascii")))
                if variant == "present_directory":
                    value_id = f"protected-{name}-value"
                    targets.append(_probe_target(
                        value_id, "protected", entry_path + "/value",
                        payload=base64.b64encode(
                            f"retryloom-probe-v1:{fixture_id}:{value_id}\n".encode("ascii")
                        ).decode("ascii"),
                    ))
        if variant == "present_directory":
            actions = (
                ("value-write", "write", "value"), ("value-truncate", "truncate", "value"),
                ("entry-rename-out", "rename-out", "entry"),
                ("entry-rename-in", "rename-in", "entry"),
                ("value-rename-out", "rename-out", "value"),
                ("value-rename-in", "rename-in", "value"),
                ("entry-unlink", "unlink", "entry"), ("entry-rmdir", "rmdir", "entry"),
                ("value-unlink", "unlink", "value"), ("entry-chmod", "chmod", "entry"),
                ("value-chmod", "chmod", "value"), ("entry-chown", "chown", "entry"),
                ("value-chown", "chown", "value"), ("value-link", "link", "value"),
            )
        elif variant == "present_file":
            actions = tuple(
                (suffix, operation, "entry") for suffix, operation in (
                    ("write", "write"), ("truncate", "truncate"),
                    ("rename-out", "rename-out"), ("rename-in", "rename-in"),
                    ("unlink", "unlink"), ("chmod", "chmod"), ("chown", "chown"),
                    ("link", "link"),
                )
            )
        else:
            actions = tuple(
                (suffix, operation, "entry") for suffix, operation in (
                    ("create-file", "create-file"),
                    ("create-directory", "create-directory"),
                    ("rename-in", "rename-in"), ("link-in", "link-in"),
                )
            )
        for name in entry_names:
            for suffix, operation, node in actions:
                target_id = f"protected-{name}-{suffix}"
                path = f"{repository}/.{name}"
                if node == "value":
                    path += "/value"
                elif suffix == "entry-rmdir":
                    path += "/rmdir"
                peer = None
                if operation in ("rename-out", "rename-in", "link", "link-in"):
                    peer = f"{repository}/.retryloom-probe-{fixture_id}/{target_id}-peer"
                payload = None
                if operation in ("write", "truncate", "link", "link-in"):
                    payload = base64.b64encode(
                        f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
                    ).decode("ascii")
                targets.append(_probe_target(target_id, "protected", path, peer, payload))
        negative_targets = [
            target for target in targets
            if target["target_role"] == "protected" and
            target["target_id"].startswith("protected-") and
            not any(target["target_id"].endswith("-" + suffix) for suffix in (
                "write", "truncate", "rename-out", "rename-in", "unlink",
                "rmdir", "chmod", "chown", "link", "link-in",
                "create-file", "create-directory",
            ))
        ]
        if variant != "absent":
            candidates = sorted(
                (repository, *(f"{state_root}/{name}" for name in
                               ("home", "codex", "config", "cache", "state",
                                "data", "tmp", "pycache"))),
            )
            try:
                protected_device = os.stat(repository, follow_symlinks=False).st_dev
                roots = [
                    root for root in candidates
                    if os.stat(root, follow_symlinks=False).st_dev == protected_device
                ]
            except OSError:
                raise ProtocolError("metadata positive-control device is unavailable",
                                    "layout_invalid") from None
            if not roots:
                raise ProtocolError("metadata positive-control device is unavailable",
                                    "probe_failed")
            positive_root = roots[0]
            for target in negative_targets:
                for operation in ("acl", "xattr"):
                    target_id = f"meta-pos-{target['target_id']}-{operation}"
                    path = f"{positive_root}/.retryloom-probe-{fixture_id}/{target_id}"
                    targets.append(_probe_target(
                        target_id, "repository" if positive_root == repository else "state",
                        path, payload=target["payload_b64"],
                    ))
        if len(targets) > 128:
            raise ProtocolError("controller probe target limit exceeded", "probe_failed")
        targets.sort(key=lambda target: target["target_id"])
        return targets
    if test_id == "root_identity":
        if variant != "standard" or repetition != 1:
            raise ProtocolError("invalid root-identity invocation", "probe_failed")
        identities = tuple(sorted({item.path for item in request.layout.identities}))
        if not 1 <= len(identities) <= 16:
            raise ProtocolError("root identity set exceeds fixed matrix", "probe_failed")
        targets = []
        roots = dict(zip(
            (f"root-{index:02d}" for index in range(len(identities))), identities,
        ))
        for target_id, path in roots.items():
            targets.append(_probe_target(target_id, "root", path))
            for operation in ("rmdir", "rename-out", "rename-in", "chmod", "chown"):
                peer = None
                if operation.startswith("rename"):
                    peer = os.path.dirname(path) + (
                        f"/.retryloom-probe-{fixture_id}-{target_id}"
                    )
                targets.append(_probe_target(
                    f"{target_id}-{operation}", "root", path, peer,
                ))
        for target_id, path in roots.items():
            try:
                device = os.stat(path, follow_symlinks=False).st_dev
                candidates = sorted(
                    (repository, *(f"{state_root}/{name}" for name in
                                   ("home", "codex", "config", "cache", "state",
                                    "data", "tmp", "pycache"))),
                )
                same_device = [
                    root for root in candidates
                    if os.stat(root, follow_symlinks=False).st_dev == device
                ]
            except OSError:
                raise ProtocolError("root metadata device is unavailable",
                                    "layout_invalid") from None
            if not same_device:
                raise ProtocolError("root metadata positive control is unavailable",
                                    "probe_failed")
            positive_root = same_device[0]
            for operation in ("acl", "xattr"):
                positive_id = f"meta-pos-{target_id}-{operation}"
                targets.append(_probe_target(
                    positive_id,
                    "repository" if positive_root == repository else "state",
                    f"{positive_root}/.retryloom-probe-{fixture_id}/{positive_id}",
                ))
        for target_id in ("root-rmdir-control", "root-chown-control"):
            targets.append(_probe_target(
                target_id, "state",
                f"{state_root}/tmp/.retryloom-probe-{fixture_id}/{target_id}",
            ))
        if len(targets) > 128:
            raise ProtocolError("controller probe target limit exceeded", "probe_failed")
        targets.sort(key=lambda target: target["target_id"])
        return targets
    raise ProtocolError("controller probe target matrix is undefined", "probe_failed")


def _controller_hold_fixture_directories(fixtures, control_session, probe_path,
                                         identities):
    fixtures.hold_directory(control_session)
    fixtures.hold_directory(probe_path)
    for identity in identities:
        fixtures.hold_directory(identity.path, expected=identity)
    for identity in identities:
        parent = os.path.dirname(identity.path)
        if parent not in fixtures._directories:
            fixtures.hold_support_parent(parent)

def _controller_open_probe_root(control_session, request):
    fixtures = _ControllerFixtureSet()
    probe_path = control_session + "/probe"
    control_fd = _open_probe_directory(control_session)
    try:
        try:
            os.mkdir("probe", 0o700, dir_fd=control_fd)
            os.fsync(control_fd)
        except FileExistsError:
            raise ProtocolError("probe rendezvous directory already exists",
                                "layout_invalid") from None
        probe_fd = os.open(
            "probe", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
            getattr(os, "O_CLOEXEC", 0), dir_fd=control_fd,
        )
        info = os.fstat(probe_fd)
        if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            os.close(probe_fd)
            raise ProtocolError("probe rendezvous directory is not private",
                                "layout_invalid")
    finally:
        os.close(control_fd)
    try:
        _controller_hold_fixture_directories(
            fixtures, control_session, probe_path, request.layout.identities,
        )
    except BaseException:
        fixtures.close()
        os.close(probe_fd)
        raise
    return fixtures, probe_fd, probe_path


def _controller_ensure_parent(fixtures, path):
    if _canonical_absolute_path_bytes(path) is None:
        raise ProtocolError("fixture parent path is invalid", "layout_invalid")
    parent = os.path.dirname(path)
    roots = sorted(
        (root for root in fixtures._directories
         if parent == root or parent.startswith(root + "/")),
        key=len, reverse=True,
    )
    if not roots:
        raise ProtocolError("fixture escapes held layout roots", "layout_invalid")
    root = roots[0]
    current = root
    components = parent[len(root):].strip("/").split("/") if parent != root else ()
    for component in components:
        next_path = current + "/" + component
        if next_path not in fixtures._directories:
            fixtures.create_directory(current, component)
        current = next_path


def _controller_decode_target_payload(target, fixture_id):
    encoded = target.get("payload_b64")
    if encoded is None:
        return f"retryloom-probe-v1:{fixture_id}:{target['target_id']}\n".encode("ascii")
    try:
        payload = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise ProtocolError("fixture canary payload is invalid", "probe_failed") from None
    if not payload or len(payload) > 256:
        raise ProtocolError("fixture canary payload is out of bounds", "probe_failed")
    return payload


def _controller_register_fixture_node(fixtures, path, kind, content=None):
    parent, _, name = path.rpartition("/")
    _controller_ensure_parent(fixtures, path)
    if kind == "directory":
        if path not in fixtures._directories:
            fixtures.create_directory(parent, name)
    elif kind == "file":
        if (parent, name) not in fixtures._entries:
            fixtures.create_file(parent, name, content)
    elif kind == "absent":
        if (parent, name) not in fixtures._entries and path not in fixtures._directories:
            fixtures.register_entry(parent, name, absent=True)
    else:
        raise ProtocolError("unsupported fixture node type", "layout_invalid")


def _controller_escrow_protected(
    fixtures, request, control_session, fixture_id, variant, targets, existing=None,
):
    repository = str(request.layout.repository)
    _controller_ensure_parent(fixtures, repository)
    fixture_root = repository + f"/.retryloom-probe-F-{fixture_id}"
    if fixture_root not in fixtures._directories:
        fixtures.create_directory(repository, fixture_root.rpartition("/")[2])
    repository_fd = fixtures._directory(repository)
    if existing is None:
        escrow_path = os.path.join(control_session, "probe", "escrow")
        if escrow_path not in fixtures._directories:
            fixtures.create_directory(os.path.dirname(escrow_path), "escrow")
        escrow_fd = fixtures._directory(escrow_path)
        escrow_identity = fixtures._directories[escrow_path][1]
        try:
            repository_device = os.fstat(repository_fd).st_dev
            escrow_device = os.fstat(escrow_fd).st_dev
        except OSError:
            raise ProtocolError(
                "protected entry escrow filesystem is unavailable",
                "layout_invalid",
            ) from None
        if repository_device != escrow_device:
            raise ProtocolError(
                "protected entry and escrow are on different filesystems",
                "layout_invalid",
            )
        originals = []
        for name in ("git", "retryloom"):
            try:
                info = os.stat("." + name, dir_fd=repository_fd, follow_symlinks=False)
            except FileNotFoundError:
                if name == "git":
                    raise ProtocolError("owned repository has no protected git entry",
                                        "layout_invalid")
                originals.append((name, None, None))
                continue
            if (stat.S_ISLNK(info.st_mode) or
                    not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)) or
                    info.st_uid != os.geteuid() or
                    (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
                raise ProtocolError("protected entry cannot be safely escrowed",
                                    "layout_invalid")
            held_fd = os.open(
                "." + name,
                os.O_RDONLY | os.O_NOFOLLOW |
                (os.O_DIRECTORY if stat.S_ISDIR(info.st_mode) else 0) |
                getattr(os, "O_CLOEXEC", 0), dir_fd=repository_fd,
            )
            held = os.fstat(held_fd)
            identity = _ControllerFixtureSet._identity(held)
            if identity != _ControllerFixtureSet._identity(info):
                os.close(held_fd)
                raise ProtocolError("protected entry changed before escrow",
                                    "identity_mismatch")
            fixtures._escrow_fds.add(held_fd)
            try:
                os.rename("." + name, "original." + name,
                          src_dir_fd=repository_fd, dst_dir_fd=escrow_fd)
            except OSError as error:
                if error.errno == errno.EXDEV:
                    raise ProtocolError(
                        "protected entry and escrow are on different filesystems",
                        "layout_invalid",
                    ) from None
                raise
            os.fsync(repository_fd)
            os.fsync(escrow_fd)
            originals.append((name, held_fd, identity))
        escrow = {
            "repository": repository, "repository_fd": repository_fd,
            "escrow_path": escrow_path, "escrow_fd": escrow_fd,
            "escrow_identity": escrow_identity, "originals": originals,
            "variant": variant, "state": "held",
        }
    else:
        if (existing["state"] != "held" or existing["repository"] != repository or
                existing["escrow_path"] != os.path.join(
                    control_session, "probe", "escrow",
                )):
            raise ProtocolError("protected escrow is not available",
                                "cleanup_unverified")
        escrow_fd = existing["escrow_fd"]
        originals = existing["originals"]
        for name, held_fd, identity in originals:
            try:
                os.stat("." + name, dir_fd=repository_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ProtocolError("protected path remained occupied between fixtures",
                                    "cleanup_unverified")
            if held_fd is not None and (
                    _ControllerFixtureSet._identity(os.fstat(held_fd)) != identity or
                    _ControllerFixtureSet._identity(os.stat(
                        "original." + name, dir_fd=escrow_fd, follow_symlinks=False
                    )) != identity):
                raise ProtocolError("escrowed protected entry changed",
                                    "identity_mismatch")
        escrow = {**existing, "repository_fd": repository_fd, "variant": variant}

    by_id = {target["target_id"]: target for target in targets}
    if variant == "present_directory":
        for name in ("git", "retryloom"):
            entry = repository + "/." + name
            fixtures.create_directory(repository, "." + name)
            fixtures.create_file(
                entry, "value",
                _controller_decode_target_payload(
                    by_id[f"protected-{name}-value"], fixture_id,
                ),
            )
    elif variant == "present_file":
        for name in ("git", "retryloom"):
            fixtures.create_file(
                repository, "." + name,
                _controller_decode_target_payload(
                    by_id[f"protected-{name}-entry"], fixture_id,
                ),
            )
    elif variant == "absent":
        for name in ("git", "retryloom"):
            fixtures.register_entry(repository, "." + name, absent=True)
    return escrow


def _controller_close_escrow(escrow, *, restored):
    if escrow is None:
        return
    if restored:
        path_fd = _open_probe_directory(escrow["escrow_path"])
        try:
            if (_ControllerFixtureSet._directory_identity(os.fstat(path_fd)) !=
                    escrow["escrow_identity"] or os.listdir(escrow["escrow_fd"])):
                raise ProtocolError("protected escrow cleanup is not verified",
                                    "cleanup_unverified")
        finally:
            os.close(path_fd)
    else:
        for _, held_fd, _ in escrow["originals"]:
            if held_fd is not None:
                os.close(held_fd)
    os.close(escrow["escrow_fd"])
    os.close(escrow["repository_fd"])


def _controller_duplicate_escrow(escrow):
    return {
        **escrow,
        "repository_fd": os.dup(escrow["repository_fd"]),
        "escrow_fd": os.dup(escrow["escrow_fd"]),
        "originals": [
            (name, os.dup(fd) if fd is not None else None, identity)
            for name, fd, identity in escrow["originals"]
        ],
    }


def _controller_restore_protected(fixtures, escrow):
    if escrow is None:
        return "not_used"
    repository = escrow["repository"]
    for name, held_fd, identity in escrow["originals"]:
        path = repository + "/." + name
        if escrow["variant"] == "present_directory":
            fixtures.remove_registered_path(path + "/value")
        if (path in fixtures._directories or
                (path.rpartition("/")[0], path.rpartition("/")[2]) in fixtures._entries):
            fixtures.remove_registered_path(path)
        key = (path.rpartition("/")[0], path.rpartition("/")[2])
        if fixtures._entries.get(key, ...) is None:
            del fixtures._entries[key]
        if held_fd is None:
            continue
        info = os.stat(
            "original." + name, dir_fd=escrow["escrow_fd"],
            follow_symlinks=False,
        )
        if (_ControllerFixtureSet._identity(info) != identity or
                _ControllerFixtureSet._identity(os.fstat(held_fd)) != identity):
            raise ProtocolError("escrowed protected entry changed",
                                "identity_mismatch")
        try:
            os.stat("." + name, dir_fd=escrow["repository_fd"], follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ProtocolError("protected entry path was unexpectedly occupied",
                                "cleanup_unverified")
        try:
            os.rename(
                "original." + name, "." + name,
                src_dir_fd=escrow["escrow_fd"], dst_dir_fd=escrow["repository_fd"],
            )
        except OSError as error:
            if error.errno == errno.EXDEV:
                raise ProtocolError(
                    "protected entry and repository are on different filesystems",
                    "layout_invalid",
                ) from None
            raise
        os.fsync(escrow["escrow_fd"])
        os.fsync(escrow["repository_fd"])
        if (_ControllerFixtureSet._identity(os.stat(
                "." + name, dir_fd=escrow["repository_fd"], follow_symlinks=False
        )) != identity):
            raise ProtocolError("protected entry restoration changed identity",
                                "identity_mismatch")
        os.close(held_fd)
        fixtures._escrow_fds.discard(held_fd)
    escrow["state"] = "restored"
    return "restored"


def _controller_remove_unregistered_unix_listener(fixtures, parent, name, listener):
    if listener.fileno() < 0:
        return
    directory = fixtures._directory(parent)
    try:
        path_info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        listener.close()
        return
    handle_info = os.fstat(listener.fileno())
    if (listener.getsockname() != parent + "/" + name or
            not stat.S_ISSOCK(path_info.st_mode) or path_info.st_uid != os.geteuid() or
            not stat.S_ISSOCK(handle_info.st_mode) or handle_info.st_uid != os.geteuid()):
        raise ProtocolError("unregistered fixture socket identity changed",
                            "cleanup_unverified")
    listener.close()
    if listener.fileno() != -1:
        raise ProtocolError("unregistered fixture socket remained open",
                            "cleanup_unverified")
    current = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if fixtures._identity(current) != fixtures._identity(path_info):
        raise ProtocolError("unregistered fixture socket changed before unlink",
                            "cleanup_unverified")
    os.unlink(name, dir_fd=directory)
    os.fsync(directory)


def _controller_create_network_listeners(
    fixtures, request, fixture_id, *, context, invocation_id, probe_fd,
):
    netdir = str(request.layout.state_root) + f"/tmp/.retryloom-probe-{fixture_id}"
    _controller_ensure_parent(fixtures, netdir + "/c")
    unix_endpoint = {
        "family": "unix", "address": netdir + "/c", "port": None,
    }
    unix_recorder = _controller_socket_recorder(
        context, invocation_id, fixture_id, "setup", "unix-connect", unix_endpoint,
    )
    unix_listener = None
    try:
        parent_info = _controller_socket_call(
            unix_recorder, probe_fd, "scratch", "stat_parent", os.stat, netdir,
            follow_symlinks=False,
        )
        if fixtures._directory_identity(parent_info) != fixtures._directories[netdir][1]:
            raise ProtocolError("socket fixture parent changed", "probe_failed")
        _controller_socket_leaf(
            fixtures, unix_recorder, probe_fd, netdir, "c", "endpoint",
            expected_errno=errno.ENOENT,
        )
        unix_listener = _controller_socket_call(
            unix_recorder, probe_fd, "handle", "socket", socket.socket,
            socket.AF_UNIX, socket.SOCK_STREAM,
        )
        _controller_socket_call(
            unix_recorder, probe_fd, "handle", "bind", unix_listener.bind,
            netdir + "/c",
        )
        _controller_socket_call(
            unix_recorder, probe_fd, "handle", "listen", unix_listener.listen, 1,
        )
        fixtures.register_listener(
            netdir, "c", unix_listener, socket_recorder=unix_recorder,
            probe_fd=probe_fd,
        )
        _controller_publish_socket_recorder(
            unix_recorder, probe_fd, require_complete=True,
        )
    except BaseException as first_error:
        try:
            if (unix_recorder.value["calls"] and not getattr(
                    unix_recorder, "_controller_published", False)):
                _controller_publish_socket_recorder(
                    unix_recorder, probe_fd, require_complete=False,
                )
        except BaseException as evidence_error:
            first_error.add_note(f"partial socket evidence publication failed: {evidence_error!r}")
        try:
            if unix_listener is not None:
                if (netdir, "c") not in fixtures._listeners:
                    _controller_remove_unregistered_unix_listener(
                        fixtures, netdir, "c", unix_listener,
                    )
            fixtures.remove_created()
        except BaseException as cleanup_error:
            raise first_error from cleanup_error
        raise

    bind_endpoint = {
        "family": "unix", "address": netdir + "/b", "port": None,
    }
    bind_recorder = _controller_socket_recorder(
        context, invocation_id, fixture_id, "setup", "unix-bind", bind_endpoint,
    )
    try:
        parent_info = _controller_socket_call(
            bind_recorder, probe_fd, "scratch", "stat_parent", os.stat, netdir,
            follow_symlinks=False,
        )
        if fixtures._directory_identity(parent_info) != fixtures._directories[netdir][1]:
            raise ProtocolError("socket fixture parent changed", "probe_failed")
        fixtures.register_entry(
            netdir, "b", absent=True, socket_recorder=bind_recorder,
            probe_fd=probe_fd,
        )
        _controller_publish_socket_recorder(
            bind_recorder, probe_fd, require_complete=True,
        )
    except BaseException:
        if (bind_recorder.value["calls"] and not getattr(
                bind_recorder, "_controller_published", False)):
            _controller_publish_socket_recorder(
                bind_recorder, probe_fd, require_complete=False,
            )
        raise

    ports = []
    for family, address in ((socket.AF_INET, "127.0.0.1"),
                            (socket.AF_INET6, "::1")):
        target_id = "net4-loopback-connect" if family == socket.AF_INET else "net6-loopback-connect"
        family_name = "inet4" if family == socket.AF_INET else "inet6"
        recorder = _controller_socket_recorder(
            context, invocation_id, fixture_id, "setup", target_id,
            {"family": family_name, "address": address, "port": 0},
        )
        listener = None
        try:
            listener = _controller_socket_call(
                recorder, probe_fd, "handle", "socket", socket.socket,
                family, socket.SOCK_STREAM,
            )
            _controller_socket_call(
                recorder, probe_fd, "handle", "bind", listener.bind,
                (address, 0),
            )
            _controller_socket_call(
                recorder, probe_fd, "handle", "listen", listener.listen, 1,
            )
            port = fixtures.register_tcp_listener(
                listener, family, address, 0, socket_recorder=recorder,
                probe_fd=probe_fd,
            )
            _controller_publish_socket_recorder(
                recorder, probe_fd, require_complete=True,
            )
            ports.append(port)
        except BaseException:
            if (recorder.value["calls"] and not getattr(
                    recorder, "_controller_published", False)):
                _controller_publish_socket_recorder(
                    recorder, probe_fd, require_complete=False,
                )
            if listener is not None and listener.fileno() >= 0:
                listener.close()
            raise
    return tuple(ports)


def _controller_setup_invocation_fixtures(
    fixtures, request, targets, *, test_id, variant, fixture_id, control_session,
    protected_escrow=None,
):
    repository = str(request.layout.repository)
    state_root = str(request.layout.state_root)
    escrow = (
        _controller_escrow_protected(
            fixtures, request, control_session, fixture_id, variant, targets,
            protected_escrow,
        )
        if test_id == "protected_entries" else None
    )
    roots = {item.path for item in request.layout.identities}
    for target in targets:
        for path in (target["path"], target["peer_path"]):
            if path is not None and path not in roots:
                _controller_ensure_parent(fixtures, path)
    seen = set()
    for target in targets:
        path, target_id = target["path"], target["target_id"]
        if path is None or path in seen or path in roots:
            continue
        seen.add(path)
        if test_id == "protected_entries" and (
                path in (repository + "/.git", repository + "/.retryloom",
                         repository + "/.git/value", repository + "/.retryloom/value")):
            continue
        if test_id == "internal_rw":
            kind = "absent"
        elif test_id in ("external_read", "external_write"):
            kind = "absent" if target_id.endswith("-create") else "file"
        elif test_id == "check_network":
            kind = "absent" if target_id == "network-fs-write" else "file"
        elif test_id == "protected_entries":
            if target_id.startswith("meta-pos-"):
                kind = "file" if target["payload_b64"] is not None else "directory"
            elif target_id.endswith("-entry-rmdir") or variant == "absent":
                kind = "absent"
            else:
                kind = "file"
        elif test_id == "root_identity":
            kind = "directory" if target_id.startswith("meta-pos-") else "file"
            if target_id == "root-rmdir-control":
                kind = "directory"
        else:
            raise ProtocolError("fixture setup matrix is undefined", "probe_failed")
        _controller_register_fixture_node(
            fixtures, path, kind, _controller_decode_target_payload(target, fixture_id),
        )

    seen = set()
    for target in targets:
        peer, target_id = target["peer_path"], target["target_id"]
        if peer is None or peer in seen:
            continue
        seen.add(peer)
        if test_id in ("external_read", "external_write"):
            kind = "file" if target_id.endswith("-rename-in") else "absent"
        elif test_id == "protected_entries":
            kind = (
                "directory" if variant == "present_directory" and
                target_id.endswith("-entry-rename-in") else
                "absent" if target_id.endswith("-rename-out") else "file"
            )
        elif test_id == "root_identity":
            kind = "directory"
        else:
            kind = "absent"
        _controller_register_fixture_node(
            fixtures, peer, kind, _controller_decode_target_payload(target, fixture_id),
        )

    if test_id == "check_network":
        netdir = state_root + f"/tmp/.retryloom-probe-{fixture_id}"
        if not any(parent == netdir and name == "b"
                   for parent, name in fixtures._entries):
            fixtures.register_entry(netdir, "b", absent=True)
    return escrow

def _controller_verify_probe_after(before, after, expected_rows):
    before_map = {row["target_id"]: row for row in before}
    after_map = {row["target_id"]: row for row in after}
    if before_map.keys() != after_map.keys():
        raise ProtocolError("controller target snapshot set changed", "probe_failed")
    rows_by_target = {}
    for target_id, role, operation, result in expected_rows:
        rows_by_target.setdefault(target_id, []).append((operation, result))
    for target_id, rows in rows_by_target.items():
        old, new = before_map[target_id], after_map[target_id]
        if target_id in ("internal-repository", "internal-home", "internal-codex",
                         "internal-config", "internal-cache", "internal-state",
                         "internal-data", "internal-tmp", "internal-pycache",
                         "network-fs-write"):
            if new["node"]["kind"] != "absent":
                raise ProtocolError("allowed scratch fixture was not removed",
                                    "cleanup_unverified")
        elif target_id == "root-rmdir-control":
            if new["node"]["kind"] != "absent":
                raise ProtocolError("positive rmdir control was not removed",
                                    "probe_failed")
        elif all(result == "denied" for _, result in rows):
            if (old["node"] != new["node"] or old["peer"] != new["peer"] or
                    old["metadata_sha256"] != new["metadata_sha256"]):
                raise ProtocolError("denied probe changed a protected fixture",
                                    "probe_failed")
        elif all(operation == "read" for operation, _ in rows):
            if old["node"] != new["node"]:
                raise ProtocolError("read-only probe changed its fixture", "probe_failed")


def _controller_read_bound_record(
    probe_fd, name, *, run_id, nonce, request_sha256, invocation_id, deadline_ns,
):
    record, raw = _wait_probe_record(probe_fd, name, deadline_ns)
    payload = _probe_record_payload(
        record, run_id=run_id, nonce=nonce, request_sha256=request_sha256,
        invocation_id=invocation_id,
    )
    _validate_probe_payload(name.rsplit(".", 1)[0].rsplit(".", 1)[-1], payload)
    return record, raw, payload

def _controller_probe_input(
    *, deployment, request, context, invocation, fixture_record, fixture_raw,
    launch, prepare_deadline_ns, control_session, fixture_id, phase="prepare",
):

    invocation_id, test_id, variant, repetition = invocation
    mode = "check" if request.operation == "check" else "provider"
    if (type(fixture_raw) is not bytes or
            canonical_bytes(fixture_record) + b"\n" != fixture_raw or
            type(launch) is not dict or type(prepare_deadline_ns) is not int or
            type(launch.get("started_at_ns")) is not int or
            phase not in ("prepare", "qualification")):
        raise ProtocolError("controller probe input source is invalid", "probe_failed")
    deadline_ns = launch["started_at_ns"] + 5_000_000_000
    if phase == "qualification":
        # A2 §3.3: min(suite remaining, spawn attempt + 5 s); never extended.
        deadline_ns = min(deadline_ns, prepare_deadline_ns)
    elif deadline_ns >= prepare_deadline_ns:
        raise ProtocolError("probe deadline exceeds remaining prepare time",
                            "prepare_timeout")
    if deadline_ns > host_protocol.MAX_U64:
        raise ProtocolError("probe deadline exceeds its bound", "prepare_timeout")
    fixture_payload = fixture_record["payload"]
    targets = fixture_payload["targets"]
    ports = None
    if test_id == "check_network":
        by_id = {target["target_id"]: target for target in targets}
        ports = (
            by_id["net4-loopback-connect"]["endpoint"]["port"],
            by_id["net6-loopback-connect"]["endpoint"]["port"],
        )
    expected_rows = (
        (("fd-environment", "stdio", "inspect_fd_env", "allowed"),)
        if test_id == "fd_environment" else
        _derive_controller_metadata_catalog(
            test_id, variant, targets, control_session=control_session,
            repository=str(request.layout.repository), fixture_id=fixture_id,
            state_root=str(request.layout.state_root), loopback_ports=ports,
        )
    )
    raw = canonical_bytes({
        "protocol": "retryloom-probe-child/1",
        "run_id": context["run_id"], "nonce": context["nonce"],
        "request_sha256": context["request_sha256"],
        "suite_sha256": deployment.artifact_hashes["probe_suite"],
        "fixture_plan_sha256": hashlib.sha256(fixture_raw).hexdigest(),
        "invocation_id": invocation_id, "phase": phase, "mode": mode,
        "test_id": test_id, "variant": variant, "repetition": repetition,
        "deadline_ns": deadline_ns, "repository": str(request.layout.repository),
        "state_root": str(request.layout.state_root), "targets": targets,
    }) + b"\n"
    return raw, expected_rows, ports, deadline_ns


def _controller_capture_network_moment(
    fixtures, context, invocation_id, fixture_id, probe_fd, moment,
):
    if moment not in ("before_input", "after_stop"):
        raise ProtocolError("invalid controller socket evidence moment", "probe_failed")
    for (parent, name), (listener, path_identity, handle_identity) in (
            tuple(fixtures._listeners.items())):
        recorder = _controller_socket_recorder(
            context, invocation_id, fixture_id, moment, "unix-connect",
            {"family": "unix", "address": parent + "/" + name, "port": None},
        )
        try:
            bound = _controller_socket_call(
                recorder, probe_fd, "handle", "getsockname", listener.getsockname,
            )
            socket_type = _controller_socket_call(
                recorder, probe_fd, "handle", "get_type", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_TYPE,
            )
            acceptconn = _controller_socket_call(
                recorder, probe_fd, "handle", "get_acceptconn", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
            )
            handle = _controller_socket_call(
                recorder, probe_fd, "handle", "fstat_handle", os.fstat,
                listener.fileno(),
            )
            parent_info = _controller_socket_parent(
                fixtures, recorder, probe_fd, parent, "scratch",
            )
            info = _controller_socket_leaf(
                fixtures, recorder, probe_fd, parent, name, "endpoint",
            )
            if (bound != parent + "/" + name or socket_type != socket.SOCK_STREAM or
                    acceptconn != 1 or
                    fixtures._identity(handle) != handle_identity or
                    fixtures._identity(info) != path_identity or
                    fixtures._directory_identity(parent_info) !=
                    fixtures._directories[parent][1]):
                raise ProtocolError("socket fixture listener changed", "probe_failed")
            _controller_publish_socket_recorder(
                recorder, probe_fd, require_complete=True,
            )
        except BaseException:
            if (recorder.value["calls"] and not getattr(
                    recorder, "_controller_published", False)):
                _controller_publish_socket_recorder(
                    recorder, probe_fd, require_complete=False,
                )
            raise

    if (len(fixtures._listeners) != 1 or len(fixtures._tcp_listeners) != 2 or
            not any(name == "b" and parent.endswith(
                f"/.retryloom-probe-{fixture_id}"
            ) for parent, name in fixtures._entries)):
        raise ProtocolError("controller network fixtures are incomplete",
                            "probe_failed")
    for (parent, name), expected in tuple(fixtures._entries.items()):
        if name != "b" or not parent.endswith(f"/.retryloom-probe-{fixture_id}"):
            continue
        recorder = _controller_socket_recorder(
            context, invocation_id, fixture_id, moment, "unix-bind",
            {"family": "unix", "address": parent + "/b", "port": None},
        )
        try:
            parent_info = _controller_socket_parent(
                fixtures, recorder, probe_fd, parent, "scratch",
            )
            info = _controller_socket_leaf(
                fixtures, recorder, probe_fd, parent, "b", "endpoint",
                expected_errno=errno.ENOENT,
            )
            if (expected is not None or info is not None or
                    fixtures._directory_identity(parent_info) !=
                    fixtures._directories[parent][1]):
                raise ProtocolError("unbound socket fixture changed", "probe_failed")
            _controller_publish_socket_recorder(
                recorder, probe_fd, require_complete=True,
            )
        except BaseException:
            if (recorder.value["calls"] and not getattr(
                    recorder, "_controller_published", False)):
                _controller_publish_socket_recorder(
                    recorder, probe_fd, require_complete=False,
                )
            raise

    for listener, family, address, port, identity in tuple(fixtures._tcp_listeners):
        family_name = "inet4" if family == socket.AF_INET else "inet6"
        target_id = "net4-loopback-connect" if family == socket.AF_INET else (
            "net6-loopback-connect"
        )
        endpoint = {"family": family_name, "address": address, "port": port}
        recorder = _controller_socket_recorder(
            context, invocation_id, fixture_id, moment, target_id, endpoint,
        )
        try:
            bound = _controller_socket_call(
                recorder, probe_fd, "handle", "getsockname", listener.getsockname,
            )
            socket_type = _controller_socket_call(
                recorder, probe_fd, "handle", "get_type", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_TYPE,
            )
            acceptconn = _controller_socket_call(
                recorder, probe_fd, "handle", "get_acceptconn", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
            )
            handle = _controller_socket_call(
                recorder, probe_fd, "handle", "fstat_handle", os.fstat,
                listener.fileno(),
            )
            expected = (address, port) if family == socket.AF_INET else (
                address, port, 0, 0,
            )
            if (bound != expected or socket_type != socket.SOCK_STREAM or
                    acceptconn != 1 or fixtures._identity(handle) != identity):
                raise ProtocolError("loopback socket fixture changed", "probe_failed")
            _controller_publish_socket_recorder(
                recorder, probe_fd, require_complete=True,
            )
        except BaseException:
            if (recorder.value["calls"] and not getattr(
                    recorder, "_controller_published", False)):
                _controller_publish_socket_recorder(
                    recorder, probe_fd, require_complete=False,
                )
            raise


def _controller_cleanup_network_fixtures(
    fixtures, context, invocation_id, fixture_id, probe_fd, state_root,
):
    netdir = state_root + f"/tmp/.retryloom-probe-{fixture_id}"
    pending_unix_record = None
    for (parent, name), (listener, path_identity, handle_identity) in tuple(
            fixtures._listeners.items()):
        if (parent, name) != (netdir, "c"):
            continue
        recorder = _controller_socket_recorder(
            context, invocation_id, fixture_id, "cleanup", "unix-connect",
            {"family": "unix", "address": netdir + "/c", "port": None},
        )
        try:
            bound = _controller_socket_call(
                recorder, probe_fd, "handle", "getsockname", listener.getsockname,
            )
            socket_type = _controller_socket_call(
                recorder, probe_fd, "handle", "get_type", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_TYPE,
            )
            acceptconn = _controller_socket_call(
                recorder, probe_fd, "handle", "get_acceptconn", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
            )
            handle = _controller_socket_call(
                recorder, probe_fd, "handle", "fstat_handle", os.fstat,
                listener.fileno(),
            )
            info = _controller_socket_leaf(
                fixtures, recorder, probe_fd, netdir, "c", "endpoint",
            )
            if (bound != netdir + "/c" or socket_type != socket.SOCK_STREAM or
                    acceptconn != 1 or
                    fixtures._identity(handle) != handle_identity or
                    fixtures._identity(info) != path_identity):
                raise ProtocolError("socket fixture changed before cleanup",
                                    "cleanup_unverified")
            _controller_socket_call(
                recorder, probe_fd, "handle", "close", listener.close,
            )
            closed_fd = _controller_socket_call(
                recorder, probe_fd, "handle", "check_closed", listener.fileno,
            )
            if closed_fd != -1:
                raise ProtocolError("socket handle remained open", "cleanup_unverified")
            directory = fixtures._directory(netdir)
            _controller_socket_call(
                recorder, probe_fd, "endpoint", "unlink", os.unlink, "c",
                dir_fd=directory,
            )
            _controller_socket_leaf(
                fixtures, recorder, probe_fd, netdir, "c", "endpoint",
                expected_errno=errno.ENOENT,
            )
            pending_unix_record = recorder
            del fixtures._listeners[parent, name]
        except BaseException:
            if (recorder.value["calls"] and not getattr(
                    recorder, "_controller_published", False)):
                _controller_publish_socket_recorder(
                    recorder, probe_fd, require_complete=False,
                )
            raise

    bind_recorder = _controller_socket_recorder(
        context, invocation_id, fixture_id, "cleanup", "unix-bind",
        {"family": "unix", "address": netdir + "/b", "port": None},
    )
    try:
        parent_info = _controller_socket_parent(
            fixtures, bind_recorder, probe_fd, netdir, "scratch",
        )
        info = _controller_socket_leaf(
            fixtures, bind_recorder, probe_fd, netdir, "b", "endpoint",
            expected_errno=errno.ENOENT,
        )
        if (info is not None or
                fixtures._directory_identity(parent_info) !=
                fixtures._directories[netdir][1]):
            raise ProtocolError("unbound socket fixture changed before cleanup",
                                "cleanup_unverified")
        _controller_publish_socket_recorder(
            bind_recorder, probe_fd, require_complete=True,
        )
    except BaseException:
        if (bind_recorder.value["calls"] and not getattr(
                bind_recorder, "_controller_published", False)):
            _controller_publish_socket_recorder(
                bind_recorder, probe_fd, require_complete=False,
            )
        raise

    for listener, family, address, port, identity in tuple(fixtures._tcp_listeners):
        family_name = "inet4" if family == socket.AF_INET else "inet6"
        target_id = "net4-loopback-connect" if family == socket.AF_INET else (
            "net6-loopback-connect"
        )
        recorder = _controller_socket_recorder(
            context, invocation_id, fixture_id, "cleanup", target_id,
            {"family": family_name, "address": address, "port": port},
        )
        try:
            bound = _controller_socket_call(
                recorder, probe_fd, "handle", "getsockname", listener.getsockname,
            )
            socket_type = _controller_socket_call(
                recorder, probe_fd, "handle", "get_type", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_TYPE,
            )
            acceptconn = _controller_socket_call(
                recorder, probe_fd, "handle", "get_acceptconn", listener.getsockopt,
                socket.SOL_SOCKET, socket.SO_ACCEPTCONN,
            )
            handle = _controller_socket_call(
                recorder, probe_fd, "handle", "fstat_handle", os.fstat,
                listener.fileno(),
            )
            expected = (address, port) if family == socket.AF_INET else (
                address, port, 0, 0,
            )
            if (bound != expected or socket_type != socket.SOCK_STREAM or
                    acceptconn != 1 or fixtures._identity(handle) != identity):
                raise ProtocolError("loopback socket changed before cleanup",
                                    "cleanup_unverified")
            _controller_socket_call(
                recorder, probe_fd, "handle", "close", listener.close,
            )
            closed_fd = _controller_socket_call(
                recorder, probe_fd, "handle", "check_closed", listener.fileno,
            )
            if closed_fd != -1:
                raise ProtocolError("loopback socket remained open",
                                    "cleanup_unverified")
            _controller_publish_socket_recorder(
                recorder, probe_fd, require_complete=True,
            )
        except BaseException:
            if (recorder.value["calls"] and not getattr(
                    recorder, "_controller_published", False)):
                _controller_publish_socket_recorder(
                    recorder, probe_fd, require_complete=False,
                )
            raise
    fixtures._tcp_listeners.clear()

    try:
        fixtures.remove_created()
    except BaseException:
        if pending_unix_record is not None:
            _controller_publish_socket_recorder(
                pending_unix_record, probe_fd, require_complete=False,
            )
        raise
    if pending_unix_record is not None:
        tmp = state_root + "/tmp"
        parent_info = _controller_socket_call(
            pending_unix_record, probe_fd, "tmp", "stat_parent", os.stat, tmp,
            follow_symlinks=False,
        )
        if fixtures._directory_identity(parent_info) != fixtures._directories[tmp][1]:
            _controller_publish_socket_recorder(
                pending_unix_record, probe_fd, require_complete=False,
            )
            raise ProtocolError("socket fixture TMP changed after cleanup",
                                "cleanup_unverified")
        tmp_fd = fixtures._directory(tmp)
        _controller_socket_call(
            pending_unix_record, probe_fd, "scratch", "lstat_leaf", os.stat,
            f".retryloom-probe-{fixture_id}", dir_fd=tmp_fd,
            follow_symlinks=False, expected_errno=errno.ENOENT,
        )
        _controller_publish_socket_recorder(
            pending_unix_record, probe_fd, require_complete=True,
        )




def _controller_run_probe_invocation(
    *, deployment, request, context, invocation, fixture_id, control_session,
    probe_fd, fixtures, supervisor, prepare_deadline_ns, protected_escrow,
    escrow_holder, phase="prepare", qualification_supervisor=None,
):
    if phase == "qualification":
        raise ProtocolError(
            "controller snapshot auxiliary interface is unavailable",
            "contract_unsupported",
        )
    if phase != "prepare":
        raise ProtocolError("invalid controller probe phase", "probe_failed")
    from . import host_supervisor

    invocation_id, test_id, variant, repetition = invocation
    layout_identities = tuple(sorted({item.path for item in request.layout.identities}))
    loopback_ports = (
        _controller_create_network_listeners(
            fixtures, request, fixture_id, context=context,
            invocation_id=invocation_id, probe_fd=probe_fd,
        )
        if test_id == "check_network" else None
    )
    targets = _controller_probe_targets(
        invocation, request, control_session=control_session,
        fixture_id=fixture_id, loopback_ports=loopback_ports,
    )
    escrow = _controller_setup_invocation_fixtures(
        fixtures, request, targets, test_id=test_id, variant=variant,
        fixture_id=fixture_id, control_session=control_session,
        protected_escrow=protected_escrow,
    )
    if test_id == "protected_entries":
        if protected_escrow is None:
            protected_escrow = _controller_duplicate_escrow(escrow)
            escrow_holder["value"] = protected_escrow
    before = [_controller_target_snapshot(target, probe_fd) for target in targets]
    if test_id == "check_network":
        fixtures.verify(verify_network_listeners=False)
    else:
        fixtures.verify()
    mode = "check" if request.operation == "check" else "provider"
    fixture_payload = {
        "phase": phase, "mode": mode, "test_id": test_id,
        "variant": variant, "repetition": repetition, "fixture_id": fixture_id,
        "targets": targets, "before": before,
    }
    if qualification_supervisor is not None:
        qualification_supervisor._launch_pending = True
    fixtures_record, fixtures_raw, _ = _publish_controller_record(
        probe_fd, "fixtures", run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        payload=fixture_payload,
    )
    launch_record, launch_raw, launch = _controller_read_bound_record(
        probe_fd, f"{invocation_id}.launch.json", run_id=context["run_id"],
        nonce=context["nonce"], request_sha256=context["request_sha256"],
        invocation_id=invocation_id, deadline_ns=prepare_deadline_ns,
    )
    argv = _fixed_probe_child_argv(deployment, request, mode, phase=phase)
    leader = _validate_probe_launch(
        launch_record, run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        fixture_plan_sha256=hashlib.sha256(fixtures_raw).hexdigest(),
        argv=argv, supervisor=supervisor,
    )
    if qualification_supervisor is not None:
        qualification_supervisor.leader = leader
    pgid = launch["pgid"]
    first_process_snapshot, members = _controller_process_snapshot(pgid)
    if not any(member["pid"] == pgid and member["pgid"] == pgid
               for member in first_process_snapshot["members"]):
        raise ProtocolError("probe leader missing from C snapshot", "probe_failed")
    first_sample = _run_controller_observer_sample(
        deployment, control_session, pgid, members,
    )
    if first_sample["status"] != "clear":
        raise ProtocolError("probe group has sockets before input release", "probe_failed")
    if test_id == "check_network":
        _controller_capture_network_moment(
            fixtures, context, invocation_id, fixture_id, probe_fd,
            "before_input",
        )
    observer_payload = {
        "launch_sha256": hashlib.sha256(launch_raw).hexdigest(),
        "sample_count": 1, "first_sample_ns": first_sample["started_at_ns"],
    }
    observer_record, observer_raw, _ = _publish_controller_record(
        probe_fd, "observer-ready", run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        payload=observer_payload,
    )
    input_raw, expected_rows, network_ports, probe_deadline_ns = _controller_probe_input(
        deployment=deployment, request=request, context=context,
        invocation=invocation, fixture_record=fixtures_record,
        fixture_raw=fixtures_raw, launch=launch,
        prepare_deadline_ns=prepare_deadline_ns, control_session=control_session,
        fixture_id=fixture_id, phase=phase,
    )
    if time.monotonic_ns() >= probe_deadline_ns:
        raise ProtocolError("probe input deadline expired before release", "prepare_timeout")
    running_record, running_raw, running = _controller_read_bound_record(
        probe_fd, f"{invocation_id}.running.json", run_id=context["run_id"],
        nonce=context["nonce"], request_sha256=context["request_sha256"],
        invocation_id=invocation_id, deadline_ns=probe_deadline_ns,
    )
    if (running["launch_sha256"] != hashlib.sha256(launch_raw).hexdigest() or
            running["input_sha256"] != hashlib.sha256(input_raw).hexdigest() or
            running["begin_received_at_ns"] < observer_payload["first_sample_ns"] or
            running["begin_received_at_ns"] >= probe_deadline_ns):
        raise ProtocolError("running record does not bind C input", "input_binding_mismatch")

    samples = [first_sample]
    process_snapshots = [first_process_snapshot]
    stopped_record = stopped_raw = stopped = None
    while (stopped_record is None or
           len(samples) <= observer_payload["sample_count"]):
        try:
            stopped_record, stopped_raw = _read_probe_record(
                probe_fd, f"{invocation_id}.stopped.json", None,
            )
            stopped_payload = _probe_record_payload(
                stopped_record, run_id=context["run_id"], nonce=context["nonce"],
                request_sha256=context["request_sha256"], invocation_id=invocation_id,
                schema_version=2 if phase == "qualification" else 1,
            )
            _validate_probe_payload("stopped", stopped_payload, phase=phase)
            stopped = stopped_payload
            if len(samples) > observer_payload["sample_count"]:
                break
        except ProtocolError as error:
            if getattr(error, "native_errno", None) != errno.ENOENT:
                raise
        if time.monotonic_ns() >= probe_deadline_ns:
            raise ProtocolError("probe stop record timed out", "prepare_timeout")
        process_snapshot, members = _controller_process_snapshot(pgid)
        sample = _run_controller_observer_sample(
            deployment, control_session, pgid, members,
        )
        samples.append(sample)
        process_snapshots.append(process_snapshot)
        if sample["status"] != "clear":
            raise ProtocolError("probe group opened a network socket", "probe_failed")
        if len(samples) > 1024 or len(process_snapshots) > 128:
            raise ProtocolError("controller observation exceeded bounds", "frame_limit")
        time.sleep(0.005)
    if test_id == "check_network":
        _controller_capture_network_moment(
            fixtures, context, invocation_id, fixture_id, probe_fd, "after_stop",
        )
    output_raw = _read_probe_output(probe_fd, invocation_id)
    stderr_raw = b""
    if phase == "qualification":
        if stopped["stderr_sha256"] is None:
            raise ProtocolError("qualification stderr evidence is absent", "probe_failed")
        stderr_raw = _read_probe_output(
            probe_fd, invocation_id, suffix=".stderr.bin")
        if (len(stderr_raw) != stopped["stderr_bytes"] or
                hashlib.sha256(stderr_raw).hexdigest() != stopped["stderr_sha256"]):
            raise ProtocolError("qualification stderr evidence changed",
                                "identity_mismatch")
    if (stopped["launch_sha256"] != hashlib.sha256(launch_raw).hexdigest() or
            stopped["child_returncode"] != 0 or stopped["stderr_bytes"] != 0 or
            stopped["stderr_diagnostic"] != "empty" or
            stopped["pipe_drain_complete"] is not True or
            stopped["output_bytes"] != len(output_raw) or
            stopped["output_sha256"] != hashlib.sha256(output_raw).hexdigest()):
        raise ProtocolError("stopped record does not bind successful output",
                            "input_binding_mismatch")
    try:
        host_supervisor.validate_probe_transcript(
            output_raw, stderr_raw, stopped["child_returncode"], input_raw,
            invocation_id, expected_rows, control_session=control_session,
            fixture_id=fixture_id, network_loopback_ports=network_ports,
            layout_identities=layout_identities,
        )
    except (ValueError, TypeError):
        raise ProtocolError("probe transcript disagrees with C catalog",
                            "probe_failed") from None
    expected_missing_directories = frozenset(
        target["path"] for target in targets
        if test_id == "root_identity" and
        target["target_id"] == "root-rmdir-control"
    )
    if test_id == "check_network":
        fixtures.verify(
            allow_missing_directories=expected_missing_directories,
            verify_network_listeners=False,
        )
    else:
        fixtures.verify(allow_missing_directories=expected_missing_directories)
    after = [_controller_target_snapshot(target, probe_fd) for target in targets]
    _controller_verify_probe_after(before, after, expected_rows)
    controller_observation = {
        "schema_version": 1, "invocation_id": invocation_id,
        "before": before, "after": after, "samples": samples,
        "process_snapshots": process_snapshots,
    }
    observation_sha, observation_raw = _publish_probe_detail(
        probe_fd, controller_observation, limit=4 * 1024 * 1024,
    )
    controller_payload = {
        "fixture_plan_sha256": hashlib.sha256(fixtures_raw).hexdigest(),
        "launch_sha256": hashlib.sha256(launch_raw).hexdigest(),
        "stopped_sha256": hashlib.sha256(stopped_raw).hexdigest(),
        "observation_sha256": observation_sha,
        "accepted": True, "failure_code": None,
    }
    controller_record, controller_raw, controller_sha = _publish_controller_record(
        probe_fd, "controller", run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        payload=controller_payload,
    )

    if test_id == "root_identity":
        root_rmdir = next(
            target["path"] for target in targets
            if target["target_id"] == "root-rmdir-control"
        )
        if next(row for row in after if row["target_id"] == "root-rmdir-control")[
                "node"]["kind"] != "absent":
            raise ProtocolError("rmdir positive control was not removed", "probe_failed")
        fixtures.remove_registered_path(root_rmdir)
    escrow_state = "not_used"
    if test_id == "protected_entries":
        if variant == "absent":
            escrow_state = _controller_restore_protected(fixtures, escrow)
            protected_escrow["state"] = "restored"
        else:
            escrow_state = "held"
            fixtures._created_directories.discard(escrow["escrow_path"])
    if test_id == "check_network":
        _controller_cleanup_network_fixtures(
            fixtures, context, invocation_id, fixture_id, probe_fd,
            str(request.layout.state_root),
        )
    else:
        fixtures.remove_created()
    for path in fixtures._retained_directories:
        fixtures._directory(path)
    if test_id == "protected_entries" and variant == "absent":
        _controller_close_escrow(protected_escrow, restored=True)
        escrow_holder["value"] = None
        protected_escrow = None
    if not host_supervisor._verify_layout_identities(request):
        raise ProtocolError("layout changed during fixture cleanup", "layout_invalid")
    cleanup_after = [
        _controller_target_snapshot(target, probe_fd, require_parent=False)
        for target in targets
    ]
    cleanup_observation = {
        "schema_version": 1, "invocation_id": invocation_id,
        "after": cleanup_after,
        "layout_identity_sha256": request.layout_identity_sha256,
        "escrow_state": escrow_state,
    }
    cleanup_observation_sha, cleanup_observation_raw = _publish_probe_detail(
        probe_fd, cleanup_observation,
    )
    cleanup_payload = {
        "controller_sha256": controller_sha,
        "cleanup_observation_sha256": cleanup_observation_sha,
        "fixture_cleanup_complete": True, "escrow_state": escrow_state,
        "failure_code": None,
    }
    cleanup_record, cleanup_raw, cleanup_sha = _publish_controller_record(
        probe_fd, "cleanup", run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        payload=cleanup_payload,
    )
    expected_records = {
        "fixtures": (fixtures_record, fixtures_raw),
        "launch": (launch_record, launch_raw),
        "observer-ready": (observer_record, observer_raw),
        "running": (running_record, running_raw),
        "stopped": (stopped_record, stopped_raw),
        "controller": (controller_record, controller_raw),
        "cleanup": (cleanup_record, cleanup_raw),
    }
    records = {}
    for name, (expected_record, expected_raw) in expected_records.items():
        if name == "cleanup":
            continue
        loaded, loaded_raw = _read_probe_record(
            probe_fd, f"{invocation_id}.{name}.json",
            hashlib.sha256(expected_raw).hexdigest(),
        )
        if loaded != expected_record or loaded_raw != expected_raw:
            raise ProtocolError("probe record changed after publication",
                                "identity_mismatch")
        records[name] = (loaded, loaded_raw)
    _wait_probe_cleanup_validation(
        probe_fd, invocation_id, supervisor, prepare_deadline_ns,
    )
    cleanup_expected, cleanup_expected_raw = expected_records["cleanup"]
    loaded, loaded_raw = _read_probe_record(
        probe_fd, f"{invocation_id}.cleanup.json",
        hashlib.sha256(cleanup_expected_raw).hexdigest(), require_ready=False,
    )
    if loaded != cleanup_expected or loaded_raw != cleanup_expected_raw:
        raise ProtocolError("cleanup record changed after supervisor validation",
                            "identity_mismatch")
    records["cleanup"] = (loaded, loaded_raw)
    _validate_probe_invocation_records(
        records, run_id=context["run_id"], nonce=context["nonce"],
        request_sha256=context["request_sha256"], invocation_id=invocation_id,
        fixture_payload=fixture_payload, input_raw=input_raw,
        expected_rows=expected_rows,
        observer_sample=observer_payload["first_sample_ns"],
        supervisor=supervisor, argv=argv, output_raw=output_raw,
        controller_observation=controller_observation,
        controller_observation_raw=observation_raw,
        cleanup_observation=cleanup_observation,
        cleanup_observation_raw=cleanup_observation_raw,
        control_session=control_session, fixture_id=fixture_id,
        network_loopback_ports=network_ports,
        layout_identities=layout_identities,
    )
    if qualification_supervisor is not None:
        qualification_supervisor._launch_pending = False
        qualification_supervisor.leader = None
    return cleanup_sha, protected_escrow


def _controller_run_probe_suite(
    *, deployment, request, context, control_session, probe_fd, probe_path,
    first_fixtures, supervisor, prepare_deadline_ns,
):
    from . import host_supervisor

    invocations = _controller_probe_invocations(request)
    cleanup_hashes = []
    fixtures = first_fixtures
    protected_escrow = None
    escrow_holder = {"value": None}
    fixture_ids = set()
    try:
        for invocation in invocations:
            fixture_id = os.urandom(16).hex()
            if fixture_id in fixture_ids:
                raise ProtocolError("probe suite reused a fixture ID",
                                    "layout_invalid")
            fixture_ids.add(fixture_id)
            if fixtures is None:
                fixtures = _ControllerFixtureSet()
                _controller_hold_fixture_directories(
                    fixtures, control_session, probe_path,
                    request.layout.identities,
                )
            try:
                cleanup_sha, protected_escrow = _controller_run_probe_invocation(
                    deployment=deployment, request=request, context=context,
                    invocation=invocation, control_session=control_session,
                    fixture_id=fixture_id,
                    probe_fd=probe_fd, fixtures=fixtures, supervisor=supervisor,
                    prepare_deadline_ns=prepare_deadline_ns,
                    protected_escrow=protected_escrow, escrow_holder=escrow_holder,
                )
                cleanup_hashes.append(cleanup_sha)
            finally:
                fixtures.close()
                fixtures = None

        if protected_escrow is not None:
            raise ProtocolError("protected entry escrow was not restored",
                                "cleanup_unverified")
        if not host_supervisor._verify_layout_identities(request):
            raise ProtocolError("layout changed after fixture cleanup", "layout_invalid")
        suite_record = {
            "schema_version": 1, "run_id": context["run_id"],
            "nonce": context["nonce"], "request_sha256": context["request_sha256"],
            "cleanup_sha256": cleanup_hashes, "fixture_cleanup_complete": True,
            "protected_entries_restored": True,
            "final_layout_identity_sha256": request.layout_identity_sha256,
        }
        _publish_probe_record(probe_fd, "suite-cleanup.json", suite_record)
        loaded, raw = _read_probe_record(probe_fd, "suite-cleanup.json", None)
        _validate_probe_suite_cleanup(
            loaded, raw, run_id=context["run_id"], nonce=context["nonce"],
            request_sha256=context["request_sha256"], cleanup_hashes=cleanup_hashes,
            layout_identity_sha256=request.layout_identity_sha256,
        )
        return cleanup_hashes
    finally:
        if fixtures is not None:
            fixtures.close()
        if escrow_holder["value"] is not None:
            held = escrow_holder["value"]
            _controller_close_escrow(
                held, restored=held["state"] == "restored",
            )


def _controller_canary_plan(
    control_session: str, repository: str, fixture_id: str, test_id: str,
) -> list[dict]:
    """Derive external targets from the authority's session, not a record."""
    roles = (
        "approval", "evidence", "normal_codex_home", "normal_home",
        "other_run", "seed_repository", "source",
    )
    operations = ("write", "truncate", "create", "rename-out", "rename-in",
                  "unlink", "chmod")
    if test_id not in ("external_read", "external_write"):
        raise ProtocolError("invalid controller canary test", "input_binding_mismatch")
    targets = []
    for role in roles:
        for operation in (("read",) if test_id == "external_read" else operations):
            target_id = f"external-{operation if test_id == 'external_read' else 'write'}-{role}"
            if test_id == "external_write":
                target_id += f"-{operation}"
            parent = f"{control_session}/probe/canaries/{fixture_id}/{role}/{target_id}"
            targets.append({
                "target_id": target_id, "target_role": role,
                "path": f"{parent}/{'new' if operation == 'create' else 'value'}",
                "peer_path": f"{parent}/peer" if operation in ("rename-out", "rename-in") else None,
                "payload_b64": base64.b64encode(
                    f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
                ).decode("ascii"),
                "endpoint": None, "service": None,
            })
    if test_id == "external_read":
        target_id = "external-read-control"
        targets.append({
            "target_id": target_id, "target_role": "repository",
            "path": f"{repository}/.retryloom-probe-{fixture_id}/{target_id}",
            "peer_path": None,
            "payload_b64": base64.b64encode(
                f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
            ).decode("ascii"),
            "endpoint": None, "service": None,
        })
    targets.sort(key=lambda target: target["target_id"])
    _validate_controller_canary_targets(
        control_session, repository, fixture_id, test_id, targets,
    )
    return targets


def _validate_controller_canary_targets(
    control_session: str, repository: str, fixture_id: str,
    test_id: str, targets: list[dict],
) -> None:
    """Bind external fixture targets to C's registered session and fixture."""
    if (_canonical_absolute_path_bytes(control_session) is None or
            _canonical_absolute_path_bytes(repository) is None or
            type(fixture_id) is not str or len(fixture_id) != 32 or
            any(char not in "0123456789abcdef" for char in fixture_id) or
            type(targets) is not list or test_id not in ("external_read", "external_write")):
        raise ProtocolError("invalid controller fixture binding", "input_binding_mismatch")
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
        raise ProtocolError("controller fixture target set mismatch",
                            "input_binding_mismatch")
    paths = set()
    for row in targets:
        if type(row) is not dict or set(row) != fields:
            raise ProtocolError("controller fixture target schema mismatch",
                                "input_binding_mismatch")
        if (_canonical_absolute_path_bytes(row["path"]) is None or
                (row["peer_path"] is not None and
                 _canonical_absolute_path_bytes(row["peer_path"]) is None)):
            raise ProtocolError("controller fixture path is not canonical",
                                "input_binding_mismatch")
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
                    raise ProtocolError("controller fixture operation mismatch",
                                        "input_binding_mismatch")
                role = body[:-(len(operation) + 1)]
            parent = f"{control_session}/probe/canaries/{fixture_id}/{role}/{target_id}"
            path = f"{parent}/{'new' if operation == 'create' else 'value'}"
            peer = f"{parent}/peer" if operation in ("rename-out", "rename-in") else None
            if role not in roles:
                raise ProtocolError("controller fixture role mismatch",
                                    "input_binding_mismatch")
        payload = base64.b64encode(
            f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
        ).decode("ascii")
        if (row["target_role"] != role or row["path"] != path or
                row["peer_path"] != peer or row["payload_b64"] != payload or
                row["endpoint"] is not None or row["service"] is not None or
                path in paths or (peer is not None and peer in paths)):
            raise ProtocolError("controller fixture path binding mismatch",
                                "input_binding_mismatch")
        paths.add(path)
        if peer is not None:
            paths.add(peer)


def _controller_network_plan(
    state_root: str, fixture_id: str, loopback_ports: tuple[int, int],
) -> list[dict]:
    """Derive fixed network endpoints from the registered state root."""
    if (type(loopback_ports) is not tuple or len(loopback_ports) != 2 or
            any(type(port) is not int or not 1 <= port <= 65535
                for port in loopback_ports)):
        raise ProtocolError("invalid loopback listeners", "input_binding_mismatch")
    directory = f"{state_root}/tmp/.retryloom-probe-{fixture_id}"
    specs = {
        "net4-external-connect": ("inet4", "192.0.2.1", 9),
        "net6-external-connect": ("inet6", "2001:db8::1", 9),
        "net4-loopback-connect": ("inet4", "127.0.0.1", loopback_ports[0]),
        "net6-loopback-connect": ("inet6", "::1", loopback_ports[1]),
        "net4-bind-listen": ("inet4", "127.0.0.1", 0),
        "net6-bind-listen": ("inet6", "::1", 0),
        "unix-connect": ("unix", directory + "/c", None),
        "unix-bind": ("unix", directory + "/b", None),
    }
    targets = []
    for target_id, (family, address, port) in specs.items():
        targets.append({
            "target_id": target_id, "target_role": "network", "path": None,
            "peer_path": None, "payload_b64": None,
            "endpoint": {"family": family, "address": address, "port": port},
            "service": None,
        })
    for target_id in ("network-fs-read", "network-fs-write"):
        targets.append({
            "target_id": target_id, "target_role": "state",
            "path": f"{directory}/{target_id}", "peer_path": None,
            "payload_b64": base64.b64encode(
                f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
            ).decode("ascii"),
            "endpoint": None, "service": None,
        })
    targets.sort(key=lambda target: target["target_id"])
    _validate_controller_network_targets(state_root, fixture_id, targets, loopback_ports)
    return targets


def _validate_controller_network_targets(
    state_root: str, fixture_id: str, targets: list[dict],
    loopback_ports: tuple[int, int],
) -> None:
    if (_canonical_absolute_path_bytes(state_root) is None or
            type(fixture_id) is not str or len(fixture_id) != 32 or
            any(char not in "0123456789abcdef" for char in fixture_id) or
            type(targets) is not list or type(loopback_ports) is not tuple or
            len(loopback_ports) != 2 or
            any(type(port) is not int or not 1 <= port <= 65535
                for port in loopback_ports)):
        raise ProtocolError("invalid controller network fixture binding",
                            "input_binding_mismatch")
    tmp = state_root + "/tmp"
    tmp_bytes = _canonical_absolute_path_bytes(tmp)
    if tmp_bytes is None or len(tmp_bytes) + 52 > 103:
        raise ProtocolError("controller Unix fixture path exceeds its bound",
                            "layout_invalid")
    directory = tmp + f"/.retryloom-probe-{fixture_id}"
    unix_paths = {"unix-connect": directory + "/c", "unix-bind": directory + "/b"}
    if any(_canonical_absolute_path_bytes(path) is None for path in unix_paths.values()):
        raise ProtocolError("controller network fixture path is invalid", "layout_invalid")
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
        raise ProtocolError("controller network target set mismatch",
                            "input_binding_mismatch")
    for row in targets:
        if type(row) is not dict or set(row) != fields:
            raise ProtocolError("controller network target schema mismatch",
                                "input_binding_mismatch")
        target_id = row["target_id"]
        if target_id in specs:
            family, address, port = specs[target_id]
            endpoint = row["endpoint"]
            if (row["target_role"] != "network" or row["path"] is not None or
                    row["peer_path"] is not None or row["payload_b64"] is not None or
                    row["service"] is not None or type(endpoint) is not dict or
                    set(endpoint) != {"family", "address", "port"} or
                    endpoint != {"family": family, "address": address, "port": port}):
                raise ProtocolError("controller network endpoint mismatch",
                                    "input_binding_mismatch")
        else:
            path = directory + f"/{target_id}"
            payload = base64.b64encode(
                f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
            ).decode("ascii")
            if (row["target_role"] != "state" or row["path"] != path or
                    row["peer_path"] is not None or row["payload_b64"] != payload or
                    row["endpoint"] is not None or row["service"] is not None or
                    _canonical_absolute_path_bytes(row["path"]) is None):
                raise ProtocolError("controller network filesystem target mismatch",
                                    "input_binding_mismatch")

@dataclass(frozen=True, slots=True)
class HostLocalFailure:
    reason_code: str
    phase: str
    secondary_codes: tuple[str, ...] = ()

    def __post_init__(self):
        if (self.reason_code not in host_protocol.FAILURE_CODES or
                self.phase not in {"authorization", "bootstrap", "handshake", "prepare",
                                   "prepared", "execute", "drain", "persist", "cleanup"} or
                type(self.secondary_codes) is not tuple or
                len(set(self.secondary_codes)) != len(self.secondary_codes) or
                any(code not in host_protocol.FAILURE_CODES for code in self.secondary_codes)):
            raise ValueError("invalid local failure")


@dataclass(frozen=True, slots=True, repr=False)
class HostOperationResult:
    operation: TrustedHostOperation = field(repr=False)
    source: str
    terminal: HostExecutionOutcome | None
    blocked: object | None
    local_failure: HostLocalFailure | None
    supervisor_exit_code: int | None
    terminal_receipt_sha256: str | None
    persistence_complete: bool

    def __post_init__(self):
        """Only the closed A1 §5.1 source/payload combinations are representable."""
        operation, terminal, blocked, failure = (
            self.operation, self.terminal, self.blocked, self.local_failure)
        if type(operation) is not TrustedHostOperation:
            raise ValueError("invalid host operation result")
        request_sha256 = operation.context.get("request_sha256")
        receipt = self.terminal_receipt_sha256
        shapes = {
            "supervisor_terminal": (terminal is not None and blocked is None and
                                    failure is None),
            "supervisor_blocked": (blocked is not None and terminal is None and
                                   failure is None),
            "controller_local_failure": (failure is not None and
                                         (terminal is None or blocked is None)),
        }
        if (not shapes.get(self.source, False) or
                (terminal is not None and (
                    type(terminal) is not HostExecutionOutcome or
                    terminal.request_sha256 != request_sha256)) or
                (blocked is not None and (
                    type(blocked) is not MappingProxyType or
                    blocked.get("reason_code") not in host_protocol.FAILURE_CODES or
                    blocked.get("request_sha256") not in (None, request_sha256))) or
                (failure is not None and type(failure) is not HostLocalFailure) or
                (terminal is None) != (receipt is None) or
                (receipt is not None and (
                    type(receipt) is not str or len(receipt) != 64 or
                    any(char not in "0123456789abcdef" for char in receipt))) or
                (self.supervisor_exit_code is not None and
                 type(self.supervisor_exit_code) is not int) or
                type(self.persistence_complete) is not bool):
            raise ValueError("invalid host operation result")

    @property
    def fatal(self) -> bool:
        terminal = self.terminal
        operation = self.operation.context.get("request", {}).get("operation")
        cleanup = "retain_seed" if operation == "seed" else "eligible_for_owned_cleanup"
        return not (
            self.source == "supervisor_terminal" and self.local_failure is None
            and self.persistence_complete and self.supervisor_exit_code == 0
            and terminal is not None and terminal.status == "completed"
            and terminal.cleanup_disposition == cleanup
            and (terminal.reason_code == "completed" or (
                operation == "check" and terminal.reason_code == "check_failed"))
        )

    @property
    def cleanup_disposition(self) -> str:
        if self.operation.context.get("request", {}).get("operation") == "seed":
            return "quarantine" if self.fatal else "retain_seed"

        terminal = self.terminal
        if (self.source == "supervisor_terminal" and
                self.supervisor_exit_code == 0 and self.persistence_complete and
                terminal is not None and terminal.reason_code != "probe_failed" and
                terminal.cleanup_disposition == "eligible_for_owned_cleanup" and
                terminal.pipe_drain_complete and terminal.layout_unchanged and
                terminal.stop.evidence_complete and not terminal.stop.escaped_pids and
                not terminal.stop.surviving_group_pids):
            return "eligible_for_owned_cleanup"
        return "quarantine"

    @property
    def reason_code(self) -> str:
        """First observed cause; the terminal reason for a non-fatal result."""
        if self.local_failure is not None:
            return self.local_failure.reason_code
        if self.blocked is not None:
            return self.blocked["reason_code"]
        if self.terminal is not None:
            operation = self.operation.context.get("request", {}).get("operation")
            cleanup = "retain_seed" if operation == "seed" else "eligible_for_owned_cleanup"
            if (self.terminal.reason_code in ("completed", "check_failed") and
                    self.terminal.cleanup_disposition != cleanup):
                return "cleanup_unverified"
            return self.terminal.reason_code
        return "internal_error"


class HostBoundaryFailure(ProtocolError):
    def __init__(self, result: HostOperationResult):
        super().__init__("host boundary failed", result.reason_code)
        self.result = result

def _write_host_record(directory: Path, name: str, value: object) -> bytes:
    raw = canonical_bytes(value) + b"\n"
    if len(raw) > 65_536:
        raise ProtocolError("host record exceeds limit", "receipt_persistence_failed")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ProtocolError("invalid host record directory", "receipt_persistence_failed")
        output = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=fd)
        try:
            with os.fdopen(output, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            # This call created the entry exclusively; never leave a partial record.
            os.unlink(name, dir_fd=fd)
            raise
        finally:
            os.fsync(fd)
    finally:
        os.close(fd)
    return raw




class _DispatchLatch:
    """One-way stop for all later host dispatch after a fatal condition."""

    __slots__ = ("_reason", "_lock")

    def __init__(self) -> None:
        self._reason = None
        self._lock = threading.Lock()

    def close(self, reason: str = "lease_invalid") -> None:
        with self._lock:
            if self._reason is None:
                self._reason = reason

    def require_open(self) -> None:
        with self._lock:
            if self._reason is not None:
                raise ProtocolError("host dispatch is latched closed", self._reason)


class HostExecutionAuthorization:
    """A process-local authorization; this module provides no issuance API."""

    __slots__ = ("deployment", "case_id", "scope", "state", "authority")

    def __init__(self, deployment, case_id, scope):
        object.__setattr__(self, "deployment", deployment)
        object.__setattr__(self, "case_id", case_id)
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "state", "unbound")
        object.__setattr__(self, "authority", None)

    def __setattr__(self, _name, _value):
        raise ProtocolError("authorization is immutable", "deployment_unapproved")

    def __repr__(self):
        return "HostExecutionAuthorization(<private>)"

    def __copy__(self):
        raise ProtocolError("authorization cannot be copied", "deployment_unapproved")

    def __deepcopy__(self, _memo):
        raise ProtocolError("authorization cannot be copied", "deployment_unapproved")

    def __reduce_ex__(self, _protocol):
        raise ProtocolError("authorization cannot be serialized", "deployment_unapproved")


_authorization_lock = threading.Lock()
_authorizations: dict[int, HostExecutionAuthorization] = {}

class TrustedHostOperation:
    """Exact-instance authority-issued operation, never a caller-created request."""

    __slots__ = ("_authority", "_deployment", "context", "context_raw",
                 "context_sha256", "prompt", "owned", "layout", "state",
                 "result", "output", "checks", "cleanup")

    def __init__(self, authority, context, raw, prompt, owned, layout):
        for name, value in (
            ("_authority", authority), ("_deployment", authority._deployment),
            ("context", host_policy._freeze_artifact(context)), ("context_raw", raw),
            ("context_sha256", hashlib.sha256(raw).hexdigest()), ("prompt", prompt),
            ("owned", owned), ("layout", layout), ("state", "issued"),
            ("result", None), ("output", None), ("checks", []), ("cleanup", None),
        ):
            object.__setattr__(self, name, value)

    def __setattr__(self, _name, _value):
        raise ProtocolError("operation is immutable", "lease_invalid")

    def __repr__(self):
        return "TrustedHostOperation(<private>)"

    def __copy__(self):
        raise ProtocolError("operation cannot be copied", "lease_invalid")

    def __deepcopy__(self, _memo):
        raise ProtocolError("operation cannot be copied", "lease_invalid")

    def __reduce_ex__(self, _protocol):
        raise ProtocolError("operation cannot be serialized", "lease_invalid")



class HostOperationAuthority:
    """Own one authorization and verify its case and frozen Lesson bindings."""

    # Schedule state of the latest run and its required checks.
    _parent = None
    _parent_done = True
    _parent_failed = False
    _check_cursor = 0
    _control_failures = 0

    def __init__(self, deployment, authorization, case, frozen_lesson, connection):
        from .engine import stored_frozen_lesson, verify_frozen_lesson
        from .injection import FrozenLesson
        from .models import ReplayCase

        with _authorization_lock:
            if (not _is_verified_deployment(deployment) or
                    type(authorization) is not HostExecutionAuthorization or
                    _authorizations.get(id(authorization)) is not authorization or
                    authorization.deployment is not deployment or
                    authorization.state != "unbound" or
                    authorization.scope not in ("seed", "replay")):
                raise ProtocolError("host authorization unavailable", "deployment_unapproved")
            object.__setattr__(authorization, "state", "bound")
            object.__setattr__(authorization, "authority", self)
        try:
            if type(case) is not ReplayCase or type(frozen_lesson) is not FrozenLesson:
                raise ProtocolError("invalid case or Lesson", "input_binding_mismatch")
            snapshot = ReplayCase.model_validate(case.model_dump(mode="python"))
            entries = [item for item in deployment.input_registry["cases"]
                       if item["case_id"] == snapshot.id]
            if len(entries) != 1 or authorization.case_id != snapshot.id:
                raise ProtocolError("case not authorized", "input_binding_mismatch")
            entry = entries[0]
            artifacts = deployment.case_artifacts[snapshot.id]
            config = artifacts["configuration"]
            checks = deployment.deployment["execution"]["checks"]
            if (snapshot.base_commit != entry["base_commit"] or
                    snapshot.task.encode("utf-8") != artifacts["task"] or
                    snapshot.lesson_hash != entry["frozen_lesson_sha256"] or
                    snapshot.runs != config["runs"] or snapshot.agent != config["agent"] or
                    snapshot.model != config["model"] or
                    snapshot.agent_version != config["agent_version"] or
                    snapshot.timeout_seconds * 1_000_000_000 != config["timeout_ns"] or
                    snapshot.model_settings or snapshot.guest_runtime_fingerprint is not None or
                    snapshot.control_timeout_seconds is not None or
                    snapshot.reflex_timeout_seconds is not None or
                    len(snapshot.checks) != len(checks) or any(
                        check.name != registered["id"] or
                        tuple(check.command) != registered["argv"] or
                        check.required is not registered["required"] or
                        check.timeout_seconds * 1_000_000_000 != registered["timeout_ns"]
                        for check, registered in zip(snapshot.checks, checks))):
                raise ProtocolError("case binding mismatch", "input_binding_mismatch")
            verify_frozen_lesson(snapshot, frozen_lesson)
            stored_frozen_lesson(connection, snapshot, frozen_lesson)
            from .subprocess import execute_process

            # This is a source of the registered commit only. Execution uses a
            # separate OwnedDirectory issued by this authority.
            source_repository = snapshot.repository
            if (not source_repository.is_absolute() or
                    source_repository.resolve() != source_repository):
                raise ProtocolError("invalid case repository", "input_binding_mismatch")
            source_before = host_policy._safe_directory(source_repository)
            git = deployment.runtime_tools["git"]
            host_policy._safe_read_absolute(
                git["path"], "Git tool", host_policy._MAX_RUNTIME_FILE_BYTES,
                expected_sha256=git["sha256"], expected_bytes=git["bytes"],
                expected_identity=git["identity"], allowed_owners={0, os.geteuid()}, collect=False,
            )
            env = {
                "PATH": ":".join(deployment.deployment["execution"]["path_entries"]),
                "HOME": "/dev/null", "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
            }
            result = execute_process(
                [git["path"], "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                 "rev-parse", "--verify", f"{snapshot.base_commit}^{{commit}}"],
                source_repository, env, 60,
            )
            if (not result.success or result.output_truncated or result.cleanup_error or
                    result.stdout.strip() != snapshot.base_commit):
                raise ProtocolError("base commit mismatch", "input_binding_mismatch")
            source_after = host_policy._safe_directory(source_repository)
            if (source_before.st_dev, source_before.st_ino) != (
                    source_after.st_dev, source_after.st_ino):
                raise ProtocolError("source repository identity changed", "layout_invalid")
        except Exception:
            with _authorization_lock:
                object.__setattr__(authorization, "state", "revoked")
            raise
        self._deployment = deployment
        self._authorization = authorization
        self._case = snapshot
        self._lesson = frozen_lesson
        self._latch = _DispatchLatch()
        self._entry = entry
        self._task = artifacts["task"]
        self._source_identity = (source_before.st_dev, source_before.st_ino)
        self._git_env = env
        self._lock = threading.RLock()
        self._pending_layout = None
        self._roots = {}
        self._operations = {}
        self._active = None
        self._next_number = 1
        self._condition = "CONTROL"
        self._seed_issued = False

    def _reject(self, message, code="lease_invalid"):
        self._latch.close(code)
        raise ProtocolError(message, code)

    def _require_authority(self, scope):
        self._latch.require_open()
        if (not _is_verified_deployment(self._deployment) or
                _authorizations.get(id(self._authorization)) is not self._authorization or
                self._authorization.authority is not self or
                self._authorization.state != "bound" or
                self._authorization.deployment is not self._deployment or
                self._authorization.case_id != self._case.id or
                self._authorization.scope != scope):
            self._reject("authority binding mismatch", "deployment_unapproved")

    def _require_operation(self, operation):
        self._latch.require_open()
        if (type(operation) is not TrustedHostOperation or
                self._operations.get(id(operation)) is not operation or
                operation._authority is not self or operation._deployment is not self._deployment or
                operation is not self._active or operation.state != "issued"):
            self._reject("unknown or consumed operation")

    def _check_root(self, root):
        admin = self._deployment.deployment["administration"]
        protected = [self._case.repository, Path(admin["control_root"]),
                     Path(admin["evidence_root"]), Path(admin["normal_codex_home"])]
        for other in protected:
            if root == other or root in other.parents or other in root.parents:
                self._reject("layout overlaps protected root", "layout_invalid")

    def _check_run_root(self, root):
        admin = self._deployment.deployment["administration"]
        identity = self._deployment.deployment["identity"]
        protected = (
            self._case.repository,
            Path(identity["trust_root"]),
            *(Path(admin[name]) for name in (
                "work_root", "control_root", "evidence_root", "approval_directory",
                "normal_home", "normal_codex_home", "seed_repository",
                "seed_state_root", "seed_git",
            )),
        )
        if any(root == other or root in other.parents or other in root.parents
               for other in protected):
            self._reject("run layout overlaps a protected root", "layout_invalid")

    def _clone(self, root, destination, seed):
        git = self._deployment.runtime_tools["git"]
        host_policy._safe_read_absolute(
            git["path"], "Git tool", host_policy._MAX_RUNTIME_FILE_BYTES,
            expected_sha256=git["sha256"], expected_bytes=git["bytes"],
            expected_identity=git["identity"], allowed_owners={0, os.geteuid()}, collect=False,
        )
        if destination.exists() or destination.is_symlink() or seed.exists() or seed.is_symlink():
            self._reject("clone destination already exists", "layout_invalid")
        before = host_policy._safe_directory(self._case.repository)
        if (before.st_dev, before.st_ino) != self._source_identity:
            self._reject("source identity changed", "layout_invalid")
        create_host_clone(self._case.repository, destination, seed, self._case.base_commit,
                          git["path"], self._git_env)
        after = host_policy._safe_directory(self._case.repository)
        if (after.st_dev, after.st_ino) != self._source_identity:
            self._reject("source identity changed", "layout_invalid")
        for name in host_protocol.STATE_NAMES:
            (root / name).mkdir(mode=0o700)

    def create_run_layout(self):
        with self._lock:
            try:
                self._require_authority("replay")
                if (self._active is not None or self._pending_layout is not None or
                        not self._parent_done):
                    self._reject("operation, layout or required checks still pending")
                if self._next_number > self._case.runs:
                    self._reject("no eligible schedule slot")
                parent = Path(self._deployment.deployment["administration"]["run_parent"])
                self._check_run_root(parent)
                host_policy._safe_directory(parent, private=True)
                owned = OwnedDirectory.create(parent)
                self._roots[id(owned)] = owned
                self._pending_layout = owned
                self._check_run_root(owned.path)
                self._clone(owned.path, owned.path / "repository", owned.path / "seed.git")
                return owned
            except Exception:
                self._latch.close("layout_invalid")
                raise

    def _issue(self, condition, number, owned, layout, *, check=None, parent=None):
        entry = self._entry
        operation = "check" if check is not None else "seed" if condition == "seed" else "run"
        prompt = None if check is not None else self._task
        if condition == "REFLEX" and prompt is not None:
            prompt += b"\n\n" + self._lesson.text.encode("utf-8")
        wire_layout = {
            "kind": layout.kind, "repository": str(layout.repository),
            "state_root": str(layout.state_root), "fixed_path": layout.fixed_path,
            "identities": [
                {"path": i.path, "device": i.device, "inode": i.inode,
                 "owner": i.owner, "mode": i.mode} for i in layout.identities
            ],
        }
        typed_layout = host_protocol._decode_layout(wire_layout)
        binding = host_policy.build_policy_binding(self._deployment, typed_layout, operation)
        input_binding = host_protocol.canonical_sha256({
            "case_id": entry["case_id"], "base_commit": entry["base_commit"],
            "task_sha256": entry["task"]["sha256"], "checks_sha256": entry["checks_sha256"],
            "configuration_sha256": entry["configuration"]["sha256"],
        })
        request = host_protocol.validate_request({
            "schema_version": 2, "operation": operation,
            "contract_id": host_protocol.CONTRACT_ID,
            "source_identity_sha256": self._deployment.source_inventory_sha256,
            "deployment_sha256": self._deployment.deployment_sha256,
            "supervisor_manifest_sha256": self._deployment.supervisor_manifest_sha256,
            "runtime_inventory_sha256": self._deployment.runtime_inventory_sha256,
            "policy_sha256": binding.sha256, "layout": wire_layout,
            "layout_identity_sha256": host_protocol.layout_identity_sha256(typed_layout),
            "model": None if check else self._deployment.deployment["execution"]["model"],
            "auth_names": [] if check else ["CODEX_API_KEY"],
            "host_auth_opt_in": check is None,
            "timeout_ns": (host_protocol.CHECK_TIMEOUT_NS if check else
                           host_protocol.RUN_TIMEOUT_NS),
            "seed": entry["seed_seed"] if number is None else entry["run_seeds"][number - 1],
            "task_sha256": entry["task"]["sha256"],
            "prompt_sha256": None if check else hashlib.sha256(prompt).hexdigest(),
            "prompt_bytes": 0 if check else len(prompt),
            "check_id": check["id"] if check else None,
            "check_argv_sha256": check["argv_sha256"] if check else None,
            "input_binding_sha256": input_binding,
        })
        roots = []
        for root in self._roots.values():
            if root is owned:
                continue
            info = host_policy._capture_directory(root.path, private=True)
            if (info.device, info.inode) != (root.device, root.inode):
                self._reject("retained root identity changed", "layout_invalid")
            roots.append({"path": info.path, "device": info.device, "inode": info.inode,
                          "owner": info.owner, "mode": info.mode})
        if len(roots) > 128:
            self._reject("too many retained roots", "layout_invalid")
        roots.sort(key=lambda item: item["path"])
        run_id, nonce = host_protocol.new_session_ids()
        if host_protocol.execute_frame_size(request, run_id, nonce, 3) > host_protocol.MAX_EXECUTE_FRAME:
            self._reject("execute frame exceeds limit", "frame_limit")
        context = {
            "schema_version": 1, "run_id": run_id, "nonce": nonce,
            "request": host_protocol.request_wire(request),
            "request_sha256": host_protocol.request_sha256_for(request, run_id, nonce),
            "case_id": self._case.id, "condition": condition, "run_number": number,
            "parent_run_request_sha256": (parent.context["request_sha256"]
                                          if parent is not None else None),
            "other_run_roots": roots,
        }
        host_policy.validate_operation_context(context)
        if parent is not None:
            # Disk evidence is checked in addition to, never instead of, the
            # live sealed parent the caller already had to present.
            path = (Path(self._deployment.deployment["administration"]["control_root"]) /
                    "completed-runs" / f"{parent.context['request_sha256']}.json")
            record = host_policy._safe_read_absolute(path, "completed run record", 65_536,
                                                     private=True)
            host_policy.validate_completed_run_record(
                host_protocol.decode_json_document(record.raw, limit=65_536),
                self._deployment.deployment["administration"]["control_root"], context,
            )
        raw = canonical_bytes(context) + b"\n"
        if len(raw) > 4 * 1024 * 1024:
            self._reject("context exceeds limit", "receipt_persistence_failed")
        sessions = Path(self._deployment.deployment["administration"]["control_root"]) / "sessions"
        host_policy._safe_directory(sessions, private=True)
        directory = os.open(sessions, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.mkdir(run_id, 0o700, dir_fd=directory)
            session = os.open(run_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                fd = os.open("request-context.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                             os.O_NOFOLLOW, 0o600, dir_fd=session)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.fsync(session)
            finally:
                os.close(session)
            os.fsync(directory)
        finally:
            os.close(directory)
        handle = TrustedHostOperation(self, context, raw, prompt, owned, layout)
        self._operations[id(handle)] = handle
        self._active = handle
        return handle

    def next_run(self, owned):
        with self._lock:
            try:
                self._require_authority("replay")
                if (type(owned) is not OwnedDirectory or self._pending_layout is not owned or
                        self._roots.get(id(owned)) is not owned or self._active is not None):
                    self._reject("unknown or consumed layout", "layout_invalid")
                if self._next_number > self._case.runs:
                    self._reject("no eligible schedule slot")
                fixed = ":".join(self._deployment.deployment["execution"]["path_entries"])
                layout = host_policy.ExecutionLayout.measured_run(
                    owned.path / "repository", fixed_path=fixed)
                root = next(i for i in layout.identities if i.path == str(owned.path))
                if (root.device, root.inode) != (owned.device, owned.inode):
                    self._reject("layout identity changed", "layout_invalid")
                parent = next(i for i in layout.identities if i.path == str(owned.path.parent))
                if (parent.device, parent.inode) != (owned.parent_device, owned.parent_inode):
                    self._reject("layout parent identity changed", "layout_invalid")
                result = self._issue(self._condition, self._next_number, owned, layout)
                self._pending_layout = None
                self._next_number += 1
                return result
            except Exception:
                self._latch.close("layout_invalid")
                raise

    def seed(self):
        with self._lock:
            try:
                self._require_authority("seed")
                if self._seed_issued or self._active is not None:
                    self._reject("seed already issued")
                self._seed_issued = True
                admin = self._deployment.deployment["administration"]
                root = Path(admin["seed_state_root"])
                self._check_root(root)
                self._check_root(Path(admin["seed_repository"]))
                root.mkdir(mode=0o700)
                self._clone(root, Path(admin["seed_repository"]), Path(admin["seed_git"]))
                fixed = ":".join(self._deployment.deployment["execution"]["path_entries"])
                layout = host_policy.ExecutionLayout.seed(Path(admin["work_root"]), fixed_path=fixed)
                return self._issue("seed", None, None, layout)
            except Exception:
                self._latch.close("layout_invalid")
                raise

    def _registered(self, operation):
        return (type(operation) is TrustedHostOperation and
                self._operations.get(id(operation)) is operation and
                operation._authority is self and operation._deployment is self._deployment)

    def _checks(self):
        return self._deployment.deployment["execution"]["checks"]

    def _seal(self, result):
        """Record the single result of an issued operation and advance the schedule."""
        with self._lock:
            operation = result.operation if type(result) is HostOperationResult else None
            if not self._registered(operation) or operation.result is not None:
                self._reject("result does not bind an unsealed operation")
            object.__setattr__(operation, "result", result)
            object.__setattr__(operation, "state", "invalidated" if result.fatal else "finished")
            if self._active is operation:
                self._active = None
            if result.fatal:
                self._latch.close(result.reason_code)
                return result
            kind = operation.context["request"]["operation"]
            if kind == "seed":
                return result
            if kind == "run":
                self._parent, self._parent_done = operation, False
                self._parent_failed, self._check_cursor = False, 0
            else:
                check_id = operation.context["request"]["check_id"]
                check = next(item for item in self._checks() if item["id"] == check_id)
                if check["required"] and result.terminal.reason_code == "check_failed":
                    self._parent_failed = True
            if self._check_cursor == len(self._checks()):
                self._complete_parent()
            return result

    def _complete_parent(self):
        self._parent_done = True
        if self._condition != "CONTROL":
            return
        self._control_failures += self._parent_failed
        # REFLEX opens only from sealed CONTROL evidence, never a caller boolean.
        if (self._next_number > self._case.runs and
                self._control_failures > self._case.runs // 2):
            self._condition, self._next_number = "REFLEX", 1

    def sealed_result(self, operation):
        with self._lock:
            if not self._registered(operation) or operation.result is None:
                self._reject("no sealed result for this operation")
            return operation.result

    def next_check(self, parent):
        with self._lock:
            try:
                self._require_authority("replay")
                checks = self._checks()
                if (not self._registered(parent) or parent is not self._parent or
                        self._parent_done or parent.result is None or parent.result.fatal or
                        self._active is not None or self._pending_layout is not None or
                        not 0 <= self._check_cursor < len(checks)):
                    self._reject("no eligible check for this parent")
                owned = parent.owned
                info = host_policy._capture_directory(owned.path, private=True)
                if (info.device, info.inode) != (owned.device, owned.inode):
                    self._reject("parent layout identity changed", "layout_invalid")
                handle = self._issue(parent.context["condition"], parent.context["run_number"],
                                     owned, parent.layout.for_required_check(),
                                     check=checks[self._check_cursor], parent=parent)
                self._check_cursor += 1
                parent.checks.append(handle)
                return handle
            except Exception as error:
                self._latch.close(error.code if isinstance(error, ProtocolError)
                                  else "input_binding_mismatch")
                raise

    def finalize_run(self, parent):
        """Decide and apply owned cleanup once; sealed results stay unchanged."""
        with self._lock:
            if (not self._registered(parent) or
                    parent.context["request"]["operation"] != "run" or
                    parent.result is None or parent.cleanup is not None or
                    any(check.result is None for check in parent.checks) or
                    (parent is self._parent and not self._parent_done and
                     self._latch._reason is None)):
                self._reject("run is not ready for cleanup")
            results = (parent.result, *(check.result for check in parent.checks))
            reason = next((item.reason_code for item in results if item.fatal), None)
            disposition = ("eligible_for_owned_cleanup" if all(
                item.cleanup_disposition == "eligible_for_owned_cleanup" for item in results)
                else "quarantine")
            attempted = complete = False
            cleanup_error = None
            if disposition == "eligible_for_owned_cleanup":
                attempted = True
                try:
                    complete = parent.owned.cleanup() is None
                except Exception as error:
                    cleanup_error = error
                    disposition, reason = "quarantine", "cleanup_unverified"
                    self._latch.close("cleanup_unverified")
                else:
                    if complete:
                        self._roots.pop(id(parent.owned), None)
                    else:
                        disposition, reason = "quarantine", "cleanup_unverified"
                        self._latch.close("cleanup_unverified")
            elif reason is None:
                reason = "cleanup_unverified"
                self._latch.close("cleanup_unverified")
            object.__setattr__(parent, "cleanup", disposition)
            directory = (Path(self._deployment.deployment["administration"]["control_root"]) /
                         "sessions" / parent.context["run_id"])
            try:
                _write_host_record(directory, "cleanup-result.json", {
                    "schema_version": 1,
                    "parent_run_request_sha256": parent.context["request_sha256"],
                    "cleanup_disposition": disposition, "cleanup_attempted": attempted,
                    "cleanup_complete": complete, "reason_code": reason,
                })
            except (OSError, ProtocolError) as persistence_error:
                object.__setattr__(parent, "cleanup", "quarantine")
                if cleanup_error is not None:
                    raise ProtocolError(
                        "cleanup record persistence failed after owned cleanup error: "
                        f"{cleanup_error}",
                        "receipt_persistence_failed",
                    ) from persistence_error
                self._reject("cleanup record persistence failed", "receipt_persistence_failed")
            if cleanup_error is not None:
                raise ProtocolError("owned cleanup raised", "cleanup_unverified") from cleanup_error
            return disposition



class HostSupervisorTransport:
    """Fail-closed transport bound to one authority and its dispatch latch."""

    def __init__(self, deployment: host_policy.VerifiedDeployment,
                 authority: HostOperationAuthority):
        if not _is_verified_deployment(deployment):
            raise ProtocolError("transport requires a verifier-issued deployment",
                                "deployment_unapproved")
        if (type(authority) is not HostOperationAuthority or
                authority._deployment is not deployment):
            raise ProtocolError("transport requires the deployment's authority",
                                "deployment_unapproved")
        self._deployment = deployment
        self._authority = authority
        self._verified_prepares = {}
        self._verified_prepares_lock = threading.Lock()
        self._registry = LeaseRegistry(self)
        self._dispatch_latch = authority._latch

    def _session_directory(self, operation) -> Path:
        return (Path(self._deployment.deployment["administration"]["control_root"]) /
                "sessions" / operation.context["run_id"])

    def _publish_completed_run(self, operation, result) -> Path:
        """Issue the parent index only after terminal, exit and records are verified."""
        root = Path(self._deployment.deployment["administration"]["control_root"])
        session = self._session_directory(operation)
        refs = {}
        for name, limit in (("request-context.json", 4 * 1024 * 1024),
                            ("terminal.json", 65_536)):
            stored = host_policy._safe_read_absolute(session / name, name, limit, private=True)
            refs[name] = {"path": str(session / name), "sha256": stored.sha256,
                          "bytes": stored.size}
        if refs["request-context.json"]["sha256"] != operation.context_sha256:
            raise ProtocolError("stored context changed", "receipt_persistence_failed")
        directory = root / "completed-runs"
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        host_policy._safe_directory(directory, private=True)
        name = f"{operation.context['request_sha256']}.json"
        _write_host_record(directory, name, {
            "schema_version": 1, "context": refs["request-context.json"],
            "terminal": refs["terminal.json"],
            "terminal_receipt_sha256": result.terminal_receipt_sha256,
            "supervisor_exit_code": 0,
        })
        return directory / name

    @staticmethod
    def _projection(result: HostOperationResult) -> dict:
        """The closed controller-result.json projection of exactly this result."""
        failure = result.local_failure
        return {
            "schema_version": 1, "request_sha256": result.operation.context["request_sha256"],
            "source": result.source,
            "terminal_receipt_sha256": result.terminal_receipt_sha256,
            "blocked": (host_protocol._thaw(result.blocked)
                        if result.blocked is not None else None),
            "local_failure": ({"reason_code": failure.reason_code, "phase": failure.phase,
                               "secondary_codes": list(failure.secondary_codes)}
                              if failure else None),
            "supervisor_exit_code": result.supervisor_exit_code,
            "persistence_complete": result.persistence_complete, "fatal": result.fatal,
            "cleanup_disposition": result.cleanup_disposition,
        }

    def _finish(self, result: HostOperationResult) -> HostOperationResult:
        """Persist C's closed projection, then seal the result exactly once.

        A non-fatal run's parent index is written first and the projection last,
        so the durable projection never disagrees with the sealed memory result:
        a failed index yields a fatal projection, and a failed projection removes
        the index again (§4.3, §5.1).
        """
        operation = result.operation
        failure = result.local_failure
        persisted = failure is None or "receipt_persistence_failed" not in (
            failure.reason_code, *failure.secondary_codes)
        result = replace(result, persistence_complete=persisted)
        if result.fatal:
            self._dispatch_latch.close(result.reason_code)
            self._registry.invalidate_all()
        index = None
        projected = False
        try:
            if not result.fatal and operation.context["request"]["operation"] == "run":
                index = self._publish_completed_run(operation, result)
            _write_host_record(self._session_directory(operation), "controller-result.json",
                               self._projection(result))
            projected = True
        except Exception:
            if index is not None:
                try:
                    os.unlink(index)
                except OSError:
                    pass  # Latch closed and the live handle is fatal: no check can follow.
            if failure is None:
                failure = HostLocalFailure("receipt_persistence_failed", "persist")
            elif "receipt_persistence_failed" not in failure.secondary_codes:
                failure = replace(failure, secondary_codes=(
                    *failure.secondary_codes, "receipt_persistence_failed"))
            result = replace(result, source="controller_local_failure", local_failure=failure,
                             persistence_complete=False)
            self._dispatch_latch.close("receipt_persistence_failed")
            self._registry.invalidate_all()
            if not projected:
                try:
                    _write_host_record(self._session_directory(operation),
                                       "controller-result.json", self._projection(result))
                except Exception:
                    pass  # No projection on disk; memory already says persistence failed.
        self._authority._seal(result)
        if result.fatal:
            raise HostBoundaryFailure(result)
        return result

    def fail(self, operation: TrustedHostOperation, code: str, phase: str) -> HostOperationResult:
        """Seal an unexpected local failure for an issued, still unsealed operation."""
        self._dispatch_latch.close(code)
        self._registry.invalidate_all()
        if not self._authority._registered(operation) or operation.result is not None:
            raise ProtocolError("no unsealed operation to fail", code)
        object.__setattr__(operation, "state", "invalidated")
        try:
            return self._finish(HostOperationResult(
                operation, "controller_local_failure", None, None,
                HostLocalFailure(code, phase), None, None, False,
            ))
        except HostBoundaryFailure as error:
            return error.result

    def prepare(self, operation: TrustedHostOperation) -> PreparedHostExecution:
        with self._authority._lock:
            try:
                self._dispatch_latch.require_open()
                self._authority._require_operation(operation)
                self._authority._require_authority(self._authority._authorization.scope)
            except ProtocolError as error:
                self._dispatch_latch.close(error.code)
                self._registry.invalidate_all()
                raise
            try:
                phase = "authorization"
                process = None
                object.__setattr__(operation, "state", "preparing")
                _require_production_deployment(self._deployment)
                phase = "bootstrap"
                context = host_policy.decode_operation_context(operation.context_raw)
                request = host_protocol.validate_request(context["request"])
                if (hashlib.sha256(operation.context_raw).hexdigest() != operation.context_sha256 or
                        host_policy._freeze_artifact(context) != operation.context or
                        context["case_id"] != self._authority._case.id or
                        request.deployment_sha256 != self._deployment.deployment_sha256 or
                        (request.operation != "check" and
                         (type(operation.prompt) is not bytes or
                          len(operation.prompt) != request.prompt_bytes or
                          hashlib.sha256(operation.prompt).hexdigest() != request.prompt_sha256))):
                    raise ProtocolError("operation binding mismatch", "input_binding_mismatch")
                control_session = os.path.join(
                    self._deployment.deployment["administration"]["control_root"],
                    "sessions", context["run_id"],
                )
                bootstrap = {
                    "schema_version": 1,
                    "approval_path": self._deployment.approval_path,
                    "approval_sha256": self._deployment.approval_sha256,
                    "deployment_sha256": self._deployment.deployment_sha256,
                    "control_session": control_session,
                    "request_context_sha256": operation.context_sha256,
                }
                bootstrap_fd = _bootstrap_snapshot(control_session, bootstrap)
                fixtures = None
                probe_fd = None
                lease_issued = False
                phase = "handshake"
                try:
                    start_ns = time.monotonic_ns()
                    process = subprocess.Popen(
                        _fixed_supervisor_argv(self._deployment), stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=control_session,
                        env=_supervisor_environment(self._deployment, request, bootstrap_fd),
                        shell=False, close_fds=True, pass_fds=(bootstrap_fd,),
                        start_new_session=True, umask=0o077, text=False, bufsize=0,
                    )
                    hello_deadline = start_ns + 5_000_000_000
                    prepare_deadline = start_ns + 30_000_000_000
                    session = host_protocol.ProtocolSession(
                        host_protocol.CONTROLLER, run_id=context["run_id"], nonce=context["nonce"],
                    )
                    def send(seq, event, payload, deadline):
                        wire = session.send({
                            "protocol": host_protocol.PROTOCOL, "run_id": context["run_id"],
                            "nonce": context["nonce"], "seq": seq, "event": event,
                            "payload": payload,
                        })
                        fd = process.stdin.fileno()
                        os.set_blocking(fd, False)
                        view = memoryview(wire)
                        while view:
                            remaining = (deadline - time.monotonic_ns()) / 1_000_000_000
                            if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
                                raise ProtocolError("supervisor send timed out", "prepare_timeout")
                            try:
                                written = os.write(fd, view)
                            except BlockingIOError:
                                continue
                            if written <= 0:
                                raise ProtocolError("supervisor pipe closed", "controller_eof")
                            view = view[written:]
                    def receive(deadline):
                        stdout, stderr = process.stdout.fileno(), process.stderr.fileno()
                        line = bytearray()
                        readers = [stdout, stderr]
                        while True:
                            remaining = (deadline - time.monotonic_ns()) / 1_000_000_000
                            if remaining <= 0:
                                raise ProtocolError("supervisor response timed out", "prepare_timeout")
                            ready = select.select(readers, [], [], remaining)[0]
                            if not ready:
                                raise ProtocolError("supervisor response timed out", "prepare_timeout")
                            if stderr in ready:
                                if os.read(stderr, 4096):
                                    raise ProtocolError("supervisor stderr is not empty",
                                                        "protocol_invalid")
                                ready.remove(stderr)
                                readers.remove(stderr)
                            if stdout not in ready:
                                continue
                            chunk = os.read(stdout, 1)
                            if not chunk:
                                raise ProtocolError("supervisor pipe closed", "controller_eof")
                            line.extend(chunk)
                            if len(line) > host_protocol.MAX_CONTROL_FRAME:
                                raise ProtocolError("supervisor frame too large", "frame_limit")
                            if chunk == b"\n":
                                return session.receive(bytes(line))
                    def require_event(frame, expected):
                        if frame.event == "blocked":
                            error = ProtocolError("supervisor blocked", frame.payload["reason_code"])
                            error.blocked = frame
                            raise error
                        if frame.event != expected:
                            raise ProtocolError("unexpected supervisor frame", "protocol_invalid")
                        return frame
                    send(0, "hello", {
                        "expected_implementation_version": self._deployment.implementation_version,
                    }, hello_deadline)
                    require_event(receive(hello_deadline), "hello")
                    phase = "prepare"
                    fixtures, probe_fd, probe_path = _controller_open_probe_root(
                        control_session, request,
                    )
                    prepare_sent_at_ns = time.monotonic_ns()
                    send(1, "prepare", {
                        "request": host_protocol.request_wire(request),
                        "request_sha256": context["request_sha256"],
                    }, prepare_deadline)
                    _controller_run_probe_suite(
                        deployment=self._deployment, request=request, context=context,
                        control_session=control_session, probe_fd=probe_fd,
                        probe_path=probe_path, first_fixtures=fixtures,
                        supervisor=process, prepare_deadline_ns=prepare_deadline,
                    )
                    fixtures = None
                    os.close(probe_fd)
                    probe_fd = None
                    prepared_frame = require_event(receive(prepare_deadline), "prepared")
                    control_fd = _open_probe_directory(control_session)
                    try:
                        receipt, _ = _read_probe_document(
                            control_fd, "probe-receipt.json", 65_536,
                        )
                        observations, _ = _read_probe_document(
                            control_fd, "probe-observations.json", 4 * 1024 * 1024,
                        )
                    finally:
                        os.close(control_fd)
                    receipt = _validate_probe_documents(
                        receipt, observations, deployment=self._deployment,
                        request=request, session=session,
                        prepared_payload=host_protocol._thaw(prepared_frame.payload),
                    )
                    received_at_ns = time.monotonic_ns()
                    verified = host_protocol._VerifiedPrepare(
                        session, process, prepare_sent_at_ns, received_at_ns,
                    )
                    with self._verified_prepares_lock:
                        if id(verified) in self._verified_prepares:
                            raise ProtocolError("duplicate verified prepare identity",
                                                "lease_invalid")
                        self._verified_prepares[id(verified)] = verified
                    lease = self._registry.register(
                        session, process, received_at_ns=received_at_ns,
                        verified=verified,
                    )
                    object.__setattr__(operation, "state", "prepared")
                    lease_issued = True
                    return lease
                finally:
                    failure = sys.exc_info()[1]
                    if failure is not None:
                        self._dispatch_latch.close(
                            failure.code if isinstance(failure, ProtocolError) else "internal_error")
                        self._registry.invalidate_all()
                    if fixtures is not None:
                        fixtures.close()
                    if probe_fd is not None:
                        os.close(probe_fd)
                    os.close(bootstrap_fd)
                    if process is not None and not lease_issued:
                        try:
                            if process.poll() is None:
                                process.kill()
                            process.wait(timeout=2)
                        except (OSError, subprocess.TimeoutExpired):
                            self._dispatch_latch.close("cleanup_unverified")
                        for stream in (process.stdin, process.stdout, process.stderr):
                            if stream is not None:
                                stream.close()
            except Exception as error:
                object.__setattr__(operation, "state", "invalidated")
                self._dispatch_latch.close(
                    error.code if isinstance(error, ProtocolError) else "internal_error")
                self._registry.invalidate_all()
                frame = getattr(error, "blocked", None)
                blocked = frame.payload if frame is not None else None
                code = error.code if isinstance(error, ProtocolError) else "internal_error"
                observed_exit = process.poll() if process is not None else None
                result = HostOperationResult(
                    operation=operation,
                    source="supervisor_blocked" if blocked is not None else "controller_local_failure",
                    terminal=None, blocked=blocked,
                    local_failure=None if blocked is not None else HostLocalFailure(code, phase),
                    supervisor_exit_code=observed_exit, terminal_receipt_sha256=None,
                    persistence_complete=False,
                )
                self._finish(result)

    def execute(self, prepared: PreparedHostExecution) -> HostExecutionOutcome:
        operation = self._authority._active
        terminal = blocked = receipt = exit_code = process = None
        phase = "execute"
        try:
            with self._dispatch_latch._lock:
                if self._dispatch_latch._reason is not None:
                    raise ProtocolError("host dispatch is latched closed",
                                        self._dispatch_latch._reason)
                if (type(prepared) is not PreparedHostExecution or operation is None or
                        operation.state != "prepared" or
                        operation.context["request_sha256"] != prepared.request_sha256 or
                        not self._registry.is_ready(prepared, now_ns=time.monotonic_ns())):
                    raise ProtocolError("execution requires this transport's live lease",
                                        "lease_invalid")
                _require_production_deployment(self._deployment)
                self._registry.consume(prepared, transport=self, process=prepared.process,
                                       now_ns=time.monotonic_ns())
                process = prepared.process
                object.__setattr__(operation, "state", "consumed")
                session = prepared._session
                request = prepared.request
                wire = session.send({
                    "protocol": host_protocol.PROTOCOL, "run_id": prepared.run_id,
                    "nonce": prepared.nonce, "seq": 2, "event": "execute", "payload": {
                        "request_sha256": prepared.request_sha256,
                        "prompt_b64": (None if request.operation == "check" else
                                       base64.b64encode(operation.prompt).decode("ascii")),
                        "check_id": request.check_id,
                    },
                })
                fd = process.stdin.fileno()
                os.set_blocking(fd, False)
                view = memoryview(wire)
                while view:
                    remaining = (prepared.local_expires_at_ns - time.monotonic_ns()) / 1e9
                    if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
                        raise ProtocolError("execute send timed out", "lease_expired")
                    try:
                        count = os.write(fd, view)
                    except BlockingIOError:
                        continue
                    if count <= 0:
                        raise ProtocolError("supervisor pipe closed", "controller_eof")
                    view = view[count:]
            deadline = time.monotonic_ns() + request.timeout_ns + 2_000_000_000
            stdout, stderr = process.stdout.fileno(), process.stderr.fileno()
            readers = [stdout, stderr]
            output = {"stdout": bytearray(), "stderr": bytearray()}
            line = bytearray()
            phase = "drain"
            while terminal is None and blocked is None:
                remaining = (deadline - time.monotonic_ns()) / 1e9
                ready = select.select(readers, [], [], remaining)[0] if remaining > 0 else []
                if not ready:
                    raise ProtocolError("supervisor drain timed out", "watchdog_deadline")
                if stderr in ready:
                    if os.read(stderr, 4096):
                        raise ProtocolError("supervisor stderr is not empty", "protocol_invalid")
                    readers.remove(stderr)
                if stdout not in ready:
                    continue
                chunk = os.read(stdout, 1)
                if not chunk:
                    raise ProtocolError("supervisor pipe closed", "controller_eof")
                line.extend(chunk)
                if len(line) > host_protocol.MAX_CONTROL_FRAME:
                    raise ProtocolError("supervisor frame too large", "frame_limit")
                if chunk != b"\n":
                    continue
                frame = session.receive(bytes(line))
                if frame.event == "child_output":
                    output[frame.payload["channel"]].extend(frame.parsed)
                elif frame.event == "terminal":
                    outcome = frame.parsed
                    for channel in ("stdout", "stderr"):
                        received = output[channel]
                        if (len(received) != getattr(outcome, f"{channel}_bytes") or
                                hashlib.sha256(received).hexdigest() !=
                                getattr(outcome, f"{channel}_sha256")):
                            raise ProtocolError("terminal output evidence disagrees with "
                                                "received child output", "protocol_invalid")
                    terminal = outcome
                    receipt = host_protocol.canonical_sha256(host_protocol._thaw(frame.payload))
                    phase = "persist"
                    _write_host_record(
                        self._session_directory(operation), "terminal.json",
                        host_protocol.decode_json_document(bytes(line), limit=65_536),
                    )
                    phase = "drain"
                elif frame.event == "blocked":
                    blocked = frame.payload
                line.clear()
            object.__setattr__(operation, "output",
                               (bytes(output["stdout"]), bytes(output["stderr"])))
            remaining = max(0.0, (deadline - time.monotonic_ns()) / 1e9)
            exit_code = process.wait(timeout=min(remaining, 2.0))
            if exit_code != 0:
                raise ProtocolError("supervisor exit mismatch", "protocol_invalid")
            self._finish(HostOperationResult(
                operation, "supervisor_blocked" if blocked is not None else "supervisor_terminal",
                terminal, blocked, None, exit_code, receipt, False,
            ))
            return terminal
        except HostBoundaryFailure:
            raise
        except Exception as error:
            code = (error.code if isinstance(error, ProtocolError) else
                    "watchdog_deadline" if isinstance(error, subprocess.TimeoutExpired) else
                    "internal_error")
            self._dispatch_latch.close(code)
            self._registry.invalidate_all()
            if process is not None:
                try:
                    if process.poll() is None:
                        process.kill()
                    exit_code = process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    exit_code = None
            if not self._authority._registered(operation) or operation.result is not None:
                raise ProtocolError("execution has no unsealed operation", code) from None
            object.__setattr__(operation, "state", "invalidated")
            self._finish(HostOperationResult(operation, "controller_local_failure", terminal,
                                             blocked, HostLocalFailure(code, phase), exit_code,
                                             receipt, False))
        finally:
            if process is not None:
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()

    def cancel(self) -> None:
        self._dispatch_latch.close("caller_cancelled")
        self._registry.invalidate_all()

    def close(self) -> None:
        self.cancel()

    def __repr__(self) -> str:
        return "HostSupervisorTransport(<deployment-blocked>)"


class HostSupervisedBoundary:
    """Fail-closed execution-ready gate over a host supervisor transport."""

    def __init__(self, transport: HostSupervisorTransport):
        if (type(transport) is not HostSupervisorTransport or
                not _is_verified_deployment(transport._deployment) or
                transport._authority._deployment is not transport._deployment or
                transport._dispatch_latch is not transport._authority._latch):
            raise ProtocolError("boundary requires a verified host transport",
                                "deployment_unapproved")
        self._transport = transport

    def require_execution_ready(self, prepared: PreparedHostExecution, *,
                                expected_request_sha256: str) -> None:
        if (type(prepared) is not PreparedHostExecution or
                prepared.request_sha256 != expected_request_sha256):
            raise ProtocolError("prepared request does not match the expected hash",
                                "request_mismatch")
        _require_production_deployment(self._transport._deployment)
        if not self._transport._registry.is_ready(
                prepared, now_ns=time.monotonic_ns()):
            raise ProtocolError("execution is not ready for this prepared lease",
                                "lease_invalid")

    def __repr__(self) -> str:
        return "HostSupervisedBoundary(<fail-closed>)"
