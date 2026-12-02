"""Offline lifecycle contract tests; no VM, network, auth, or provider."""
import hashlib
import os
import signal
import subprocess
from pathlib import Path

import pytest

import retryloom.replay.managed_runtime as module
from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.managed_runtime import (
    FIXED_VSOCK_PORT, RuntimeLaunchPlan, RuntimeLifecycle, RuntimePhase,
)


class FakeProcess:
    pid = 99999999

    def __init__(self, exit_code=None):
        self.exit_code = exit_code
        self.terminated = False
        self.killed = False
        self.waited = False

    def poll(self):
        return self.exit_code

    def wait(self, timeout=None):
        self.waited = True
        if self.exit_code is None:
            self.exit_code = -9
        return self.exit_code

    def terminate(self):
        self.terminated = True
        self.exit_code = -15

    def kill(self):
        self.killed = True
        self.exit_code = -9


class ReadyStatus:
    def __init__(self, value=None, error=None):
        self.value = value if value is not None else {'status': 'signed-ready'}
        self.error = error

    def require_ready(self):
        if self.error is not None:
            raise self.error
        return self.value


def _plan(tmp_path, *, artifact=None, **changes):
    cwd = tmp_path / 'cwd'
    cwd.mkdir(exist_ok=True)
    artifact_path = tmp_path / 'guest.raw'
    artifact_path.write_bytes(b'disposable-runtime-input')
    digest = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    defaults = {
        'env': (('PATH', '/usr/bin:/bin'),),
        'immutable_artifacts': ((artifact_path, digest),) if artifact is None else artifact,
    }
    defaults.update(changes)
    plan = RuntimeLaunchPlan(
        argv=('/private/tmp/managed-runtime-launcher', '--offline'),
        cwd=cwd,
        **defaults,
    )
    return plan


def test_launch_plan_enforces_reviewed_device_and_secret_boundaries(tmp_path):
    for changes in (
        {'network_devices': 1},
        {'directory_sharing_devices': 1},
        {'socket_devices': 0},
        {'vsock_port': 45730},
        {'host_mounts': ('/host',)},
        {'env': (('OPENAI_API_KEY', 'synthetic'),)},
    ):
        with pytest.raises(BoundaryConfigurationError):
            _plan(tmp_path, **changes).validate()


def test_launch_plan_rejects_changed_immutable_artifact(tmp_path):
    plan = _plan(tmp_path)
    artifact = Path(plan.immutable_artifacts[0][0])
    artifact.write_bytes(b'changed')
    with pytest.raises(BoundaryConfigurationError):
        plan.validate()


def test_macos_fails_closed_before_spawn(tmp_path, monkeypatch):
    plan = _plan(tmp_path)
    spawned = []
    monkeypatch.setattr(module.sys, 'platform', 'darwin')
    lifecycle = RuntimeLifecycle(plan, spawn=lambda *args, **kwargs: spawned.append(True))
    with pytest.raises(BoundaryUnavailableError):
        lifecycle.start()
    assert lifecycle.phase is RuntimePhase.FAILED
    assert spawned == []


def test_linux_lifecycle_requires_signed_ready_status_and_cleans_up(tmp_path, monkeypatch):
    plan = _plan(tmp_path)
    process = FakeProcess()
    monkeypatch.setattr(module.sys, 'platform', 'linux')
    lifecycle = RuntimeLifecycle(
        plan,
        spawn=lambda argv, **kwargs: process,
    )
    lifecycle.start()
    assert lifecycle.phase is RuntimePhase.STARTED
    assert lifecycle.observe_status(ReadyStatus()) == {'status': 'signed-ready'}
    assert lifecycle.phase is RuntimePhase.READY
    assert lifecycle.cleanup() is None
    assert lifecycle.phase is RuntimePhase.STOPPED
    assert process.terminated is True and (process.waited or process.poll() is not None)
    assert lifecycle.cleanup() is None
    assert lifecycle.safe_status()['cleanup_complete'] is True


def test_readiness_failure_is_bounded_and_leaves_no_live_process(tmp_path, monkeypatch):
    plan = _plan(tmp_path)
    process = FakeProcess()
    monkeypatch.setattr(module.sys, 'platform', 'linux')
    lifecycle = RuntimeLifecycle(plan, spawn=lambda argv, **kwargs: process)
    lifecycle.start()
    with pytest.raises(BoundaryUnavailableError):
        lifecycle.observe_status(ReadyStatus(error=RuntimeError('synthetic private error')))
    assert lifecycle.phase is RuntimePhase.FAILED
    assert process.terminated is True and (process.waited or process.poll() is not None)
    status = lifecycle.safe_status()
    assert status['process_alive'] is False
    assert status['cleanup_complete'] is True
    assert 'synthetic' not in repr(status)


def test_group_signal_permission_failure_is_not_cleanup_success(tmp_path, monkeypatch):
    plan = _plan(tmp_path)
    process = FakeProcess()
    monkeypatch.setattr(module.sys, 'platform', 'linux')
    monkeypatch.setattr(module.os, 'getpgid', lambda pid: pid)

    def deny_group_signal(*args):
        raise PermissionError(1, 'operation not permitted')

    monkeypatch.setattr(module.os, 'killpg', deny_group_signal)
    lifecycle = RuntimeLifecycle(plan, spawn=lambda argv, **kwargs: process)
    lifecycle.start()

    assert lifecycle.cleanup() == 'runtime_process_signal_failed'
    assert lifecycle.phase is RuntimePhase.FAILED
    assert process.terminated is True
    assert lifecycle.safe_status()['cleanup_complete'] is False


def test_plan_constants_remain_fixed():
    assert FIXED_VSOCK_PORT == 45729


@pytest.mark.parametrize('group_kind', ['parent', 'unrelated'])
def test_cleanup_never_signals_non_owned_process_group(tmp_path, monkeypatch, group_kind):
    process = FakeProcess()
    monkeypatch.setattr(module.sys, 'platform', 'linux')
    lifecycle = RuntimeLifecycle(_plan(tmp_path), spawn=lambda *a, **kw: process)
    lifecycle.start()
    group = os.getpgrp() if group_kind == 'parent' else process.pid - 1
    monkeypatch.setattr(module.os, 'getpgid', lambda pid: group)
    signals = []
    monkeypatch.setattr(module.os, 'killpg', lambda *args: signals.append(args))
    lifecycle._signal_group(process, signal.SIGTERM)
    assert signals == []
    assert process.terminated is False
    assert process.killed is False
    assert lifecycle.safe_status()['cleanup_error'] == 'runtime_process_group_rejected'


def test_failed_cleanup_keeps_unreaped_process_visible(tmp_path, monkeypatch):
    class UnreapedProcess(FakeProcess):
        def terminate(self): self.terminated = True
        def kill(self): self.killed = True
        def wait(self, timeout=None):
            self.waited = True
            raise subprocess.TimeoutExpired('offline-fixture', timeout)
    process = UnreapedProcess()
    monkeypatch.setattr(module.sys, 'platform', 'linux')
    monkeypatch.setattr(module.os, 'getpgid', lambda pid: pid)
    monkeypatch.setattr(module.os, 'killpg', lambda *args: None)
    lifecycle = RuntimeLifecycle(_plan(tmp_path), spawn=lambda *a, **kw: process)
    lifecycle.start()
    assert lifecycle.stop(grace_seconds=.001) == 'runtime_process_did_not_exit'
    assert lifecycle.safe_status()['cleanup_complete'] is False
    assert lifecycle.safe_status()['process_alive'] is True
    assert lifecycle._process is process
