"""Darwin process-group supervision and best-effort escaped-process evidence.

This module is stdlib-only so the separately launched supervisor can use it
without importing the Retryloom package. It does not implement the host
sandbox, trust-root, or IPC contract.
"""
from __future__ import annotations

import ctypes
import ctypes.util
from dataclasses import dataclass, field
import hashlib
import json
import os
import signal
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
