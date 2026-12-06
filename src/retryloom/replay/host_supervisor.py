"""Fail-closed host supervisor entry and limited-PGID process utilities.

The production launch remains blocked until the exact deployment is adopted
and qualified. Process supervision helpers operate only on an already-started
process; they do not accept or launch caller-selected child commands.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
from dataclasses import dataclass, field
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time


_PROC_PIDTBSDINFO = 3
_PROC_PIDTBSDINFO_SIZE = 136
_MAX_PID_BUFFER = 1 << 20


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



def _supervise_spawned_child(process, host_protocol, prompt, request, request_sha256,
                             send_frame, start_ns, deadline):
    """Stream one already-started process, stopping at deadline or output cap."""
    snapshots = snapshot_process_tree(process.pid)
    pending_prompt = memoryview(prompt)
    if process.stdin is not None:
        os.set_blocking(process.stdin.fileno(), False)
        if not pending_prompt:
            process.stdin.close()

    leader = snapshots[0] if snapshots else None
    send_frame("started", {
        "request_sha256": request_sha256,
        "launch_attempts": 1,
        "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
        "launch_result": "spawned",
        "leader": {
            "pid": leader.pid if leader else process.pid,
            "ppid": leader.ppid if leader else 0,
            "pgid": process.pid,
            "started_at": list(leader.started_at) if leader else [0, 0],
        },
        "pgid": process.pid,
    })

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
    status = "completed" if (
        not timed_out and not read_failed and not output_limit_reached and
        all(pipe_eof.values()) and receipt.pgid_stopped and
        receipt.failure_code is None and receipt.sweep_complete and
        receipt.evidence_complete and layout_unchanged and
        process.returncode == 0 and not receipt.escaped_pids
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
