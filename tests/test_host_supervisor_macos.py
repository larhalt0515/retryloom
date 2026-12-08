"""Offline Darwin tests for the limited-PGID contract only."""
import json
import os
import signal
import subprocess
import sys
import time

import pytest

from retryloom.replay.host_supervisor import (
    StopReceipt, snapshot_process_group, snapshot_process_tree, stop_process_group,
)


pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")


def _tree_source(*, detached=False):
    import_child = (
        "import json, os, subprocess, sys, time; "
        "grandchild = "
        + repr("import json, os, time; " + ("os.setsid(); " if detached else "")
               + "print(json.dumps({'pid': os.getpid()}), flush=True); time.sleep(3600)")
        + "; p = subprocess.Popen([sys.executable, '-B', '-c', grandchild], "
          "stdout=subprocess.PIPE, text=True); "
          "g = json.loads(p.stdout.readline())['pid']; "
          "print(json.dumps({'pid': os.getpid(), 'grandchild': g}), flush=True); "
          "time.sleep(3600)"
    )
    return (
        "import json, os, subprocess, sys, time; "
        f"child = {import_child!r}; "
        "p = subprocess.Popen([sys.executable, '-B', '-c', child], "
        "stdout=subprocess.PIPE, text=True); "
        "child_data = json.loads(p.stdout.readline()); "
        "print(json.dumps({'leader': os.getpid(), 'child': child_data['pid'], "
        "'grandchild': child_data['grandchild']}), flush=True); "
        "time.sleep(3600)"
    )


def _start_tree(*, detached=False):
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", _tree_source(detached=detached)],
        stdout=subprocess.PIPE, text=True, start_new_session=True,
    )
    try:
        assert process.stdout is not None
        pids = json.loads(process.stdout.readline())
        assert pids["leader"] == process.pid
        return process, pids
    except BaseException:
        try:
            known = tuple(item.pid for item in snapshot_process_tree(process.pid))
        except (OSError, RuntimeError):
            known = (process.pid,)
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        for pid in known:
            _kill_test_pid(pid)
        if process.poll() is None:
            process.wait(timeout=3)
        assert _wait_absent(set(known) | {process.pid})
        raise


def _pid_absent(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def _wait_absent(pids, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(_pid_absent(pid) for pid in pids):
            return True
        time.sleep(0.05)
    return all(_pid_absent(pid) for pid in pids)


def _kill_test_pid(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("all_descendants_termination_verified", True),
        ("termination_scope", "full_tree"),
    ],
)
def test_stop_receipt_rejects_overridden_invariants(field, value):
    with pytest.raises(TypeError):
        StopReceipt(
            1, (), (), (), False, False, None, "0" * 64, False, True,
            **{field: value},
        )



def test_process_group_kill_stops_parent_child_grandchild():
    for attempt in range(3):
        process, pids = _start_tree()
        known = tuple(pids.values())
        try:
            snapshots = snapshot_process_tree(process.pid)
            assert {item.pid for item in snapshots} >= set(known), f"attempt {attempt + 1}"
            assert {item.pgid for item in snapshots if item.pid in known} == {process.pid}
            receipt = stop_process_group(process, snapshots)
            assert receipt.leader_reaped
            process.wait(timeout=3)
            assert receipt.pgid_stopped
            assert receipt.surviving_group_pids == ()
            assert receipt.snapshot_sha256 and len(receipt.snapshot_sha256) == 64
            assert receipt.sweep_complete and receipt.evidence_complete
            assert receipt.termination_scope == "process_group"
            assert not receipt.all_descendants_termination_verified
            assert _wait_absent(known)
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            for pid in known:
                _kill_test_pid(pid)
            if process.poll() is None:
                process.wait(timeout=3)
            assert _wait_absent(known)


def test_detached_setsid_process_is_reported_not_claimed_stopped():
    process, pids = _start_tree(detached=True)
    known = tuple(pids.values())
    detached_pid = pids["grandchild"]
    try:
        snapshots = snapshot_process_tree(process.pid)
        assert {item.pid for item in snapshots} >= set(known)
        detached = next(item for item in snapshots if item.pid == detached_pid)
        assert detached.pgid != process.pid
        receipt = stop_process_group(process, snapshots)
        assert receipt.leader_reaped
        process.wait(timeout=3)
        assert receipt.pgid_stopped
        assert detached_pid in receipt.escaped_pids
        assert not _pid_absent(detached_pid)
        assert receipt.snapshot_sha256 and len(receipt.snapshot_sha256) == 64
        assert receipt.sweep_complete and receipt.evidence_complete
        assert receipt.termination_scope == "process_group"
        assert not receipt.all_descendants_termination_verified
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _kill_test_pid(detached_pid)
        for pid in known:
            _kill_test_pid(pid)
        if process.poll() is None:
            process.wait(timeout=3)
        assert _wait_absent(known)


def test_snapshot_process_group_includes_non_descendant_members():
    pgid = os.getpgrp()
    snapshots = snapshot_process_group(pgid)

    assert snapshots == tuple(sorted(snapshots, key=lambda item: item.pid))
    assert os.getpid() in {item.pid for item in snapshots}
    assert all(item.pgid == pgid for item in snapshots)
