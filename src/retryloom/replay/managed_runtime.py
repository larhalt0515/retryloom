"""Fail-closed lifecycle contract for an externally managed Linux guest.

This module validates a launch plan and supervises a caller-supplied runtime
process. It does not create a VM, configure networking, authenticate, or
claim OS-level isolation. A real launcher must be supplied by the managed Linux
runtime and its signed status must be verified before a session becomes READY.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import errno
import hashlib
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from typing import Callable, Protocol

from .auth import BoundaryConfigurationError, BoundaryUnavailableError


MAX_RUNTIME_SECONDS = 1800.0
FIXED_VSOCK_PORT = 45729
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_SECRET_NAME = re.compile(r"(?i)(api[_-]?key|token|secret|cookie|credential|password|auth)")


class RuntimePhase(str, Enum):
    NEW = "NEW"
    STARTED = "STARTED"
    READY = "READY"
    FAILED = "FAILED"
    STOPPED = "STOPPED"


class RuntimeProcess(Protocol):
    pid: int

    def poll(self) -> int | None: ...

    def wait(self, timeout: float | None = None) -> int | None: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...


@dataclass(frozen=True, slots=True)
class RuntimeLaunchPlan:
    """Non-secret launch inputs for a managed Linux runtime.

    The exact device counts are part of the reviewed Retryloom architecture.
    They are checked here before a launcher receives control; the launcher must
    still prove the resulting guest state through its signed status response.
    """

    argv: tuple[str, ...]
    cwd: Path
    timeout_seconds: float = MAX_RUNTIME_SECONDS
    network_devices: int = 0
    directory_sharing_devices: int = 0
    socket_devices: int = 1
    vsock_port: int = FIXED_VSOCK_PORT
    host_mounts: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    immutable_artifacts: tuple[tuple[Path, str], ...] = ()

    def validate(self) -> None:
        if (type(self.argv) is not tuple or not self.argv or
                any(type(item) is not str or not item or "\0" in item for item in self.argv) or
                not Path(self.argv[0]).is_absolute()):
            raise BoundaryConfigurationError("invalid managed runtime launcher")
        if (not isinstance(self.cwd, Path) or not self.cwd.is_absolute() or
                self.cwd.resolve() != self.cwd or not self.cwd.is_dir()):
            raise BoundaryConfigurationError("invalid managed runtime working directory")
        if (type(self.timeout_seconds) not in (int, float) or
                not 0 < self.timeout_seconds <= MAX_RUNTIME_SECONDS):
            raise BoundaryConfigurationError("invalid managed runtime timeout")
        if (self.network_devices, self.directory_sharing_devices, self.socket_devices,
                self.vsock_port) != (0, 0, 1, FIXED_VSOCK_PORT):
            raise BoundaryConfigurationError("managed runtime device policy rejected")
        if type(self.host_mounts) is not tuple or self.host_mounts:
            raise BoundaryConfigurationError("managed runtime host mounts are forbidden")
        if type(self.env) is not tuple or len({key for key, _ in self.env}) != len(self.env):
            raise BoundaryConfigurationError("managed runtime environment rejected")
        for key, value in self.env:
            if (type(key) is not str or type(value) is not str or not key or
                    "\0" in key or "\0" in value or _SECRET_NAME.search(key)):
                raise BoundaryConfigurationError("managed runtime environment rejected")
        if type(self.immutable_artifacts) is not tuple:
            raise BoundaryConfigurationError("managed runtime artifacts rejected")
        for path, expected in self.immutable_artifacts:
            if (not isinstance(path, Path) or not path.is_absolute() or
                    path.resolve() != path or not _HASH.fullmatch(expected)):
                raise BoundaryConfigurationError("managed runtime artifact manifest rejected")
            try:
                info = path.lstat()
            except OSError:
                raise BoundaryConfigurationError("managed runtime artifact unavailable") from None
            if not path.is_file() or path.is_symlink() or info.st_nlink != 1:
                raise BoundaryConfigurationError("managed runtime artifact rejected")
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != expected:
                raise BoundaryConfigurationError("managed runtime artifact hash mismatch")

    def environment(self) -> dict[str, str]:
        self.validate()
        return dict(self.env)


class RuntimeStatus(Protocol):
    def preflight(self) -> dict: ...

    def require_ready(self) -> dict: ...


class RuntimeLifecycle:
    """Bounded process lifecycle; readiness is granted only by signed preflight."""

    def __init__(
        self,
        plan: RuntimeLaunchPlan,
        *,
        spawn: Callable[..., RuntimeProcess] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.plan = plan
        self.phase = RuntimePhase.NEW
        self._process: RuntimeProcess | None = None
        self._spawn = spawn or self._default_spawn
        self._monotonic = monotonic
        self._cleanup_complete = False
        self._cleanup_error: str | None = None

    @staticmethod
    def _default_spawn(argv, *, cwd, env) -> RuntimeProcess:
        return subprocess.Popen(
            list(argv),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )

    def start(self) -> "RuntimeLifecycle":
        if self.phase is not RuntimePhase.NEW:
            raise BoundaryConfigurationError("managed runtime lifecycle already started")
        self.plan.validate()
        if sys.platform != "linux":
            self.phase = RuntimePhase.FAILED
            raise BoundaryUnavailableError("managed Linux runtime requires a Linux host")
        try:
            self._process = self._spawn(self.plan.argv, cwd=self.plan.cwd, env=self.plan.environment())
        except (OSError, ValueError, TypeError):
            self.phase = RuntimePhase.FAILED
            raise BoundaryUnavailableError("managed runtime launch failed") from None
        self.phase = RuntimePhase.STARTED
        return self

    def observe_status(self, transport: RuntimeStatus) -> dict:
        if self.phase is not RuntimePhase.STARTED or self._process is None:
            raise BoundaryUnavailableError("managed runtime is not running")
        if self._process.poll() is not None:
            self.phase = RuntimePhase.FAILED
            raise BoundaryUnavailableError("managed runtime exited before readiness")
        try:
            require_ready = getattr(transport, 'require_ready', None)
            metadata = (require_ready() if callable(require_ready)
                        else transport.preflight())
        except Exception:
            self.stop()
            self.phase = RuntimePhase.FAILED
            raise BoundaryUnavailableError("managed runtime readiness was not verified") from None
        if type(metadata) is not dict:
            self.stop()
            self.phase = RuntimePhase.FAILED
            raise BoundaryUnavailableError("managed runtime readiness response rejected")
        self.phase = RuntimePhase.READY
        return metadata

    def _signal_group(self, process: RuntimeProcess, sig: int) -> None:
        group_failure = None
        if (process is not self._process or type(process.pid) is not int or
                process.pid <= 1 or process.pid == os.getpid()):
            self._cleanup_error = "runtime_process_group_rejected"
            return
        try:
            group = os.getpgid(process.pid)
            # The spawned launcher has start_new_session=True. A moved process
            # or an unexpected group must never redirect signals to our parent
            # or another user's process group.
            if group != process.pid or group == os.getpgrp():
                self._cleanup_error = "runtime_process_group_rejected"
                return
            os.killpg(group, sig)
            return
        except ProcessLookupError:
            # The group may have exited between poll() and killpg(). The
            # direct fallback below handles that race without claiming that
            # an EPERM or other group-signal failure was harmless.
            pass
        except OSError as error:
            if error.errno != errno.ESRCH:
                group_failure = "runtime_process_signal_failed"
        except AttributeError:
            group_failure = "runtime_process_signal_failed"
        try:
            (process.terminate if sig == signal.SIGTERM else process.kill)()
        except (OSError, AttributeError, ProcessLookupError):
            group_failure = "runtime_process_signal_failed"
        if group_failure is not None:
            self._cleanup_error = group_failure

    def stop(self, grace_seconds: float = 2.0) -> str | None:
        if type(grace_seconds) not in (int, float) or not 0 < grace_seconds <= 30:
            raise BoundaryConfigurationError("invalid managed runtime stop timeout")
        process = self._process
        if process is None:
            if self.phase is RuntimePhase.NEW:
                self.phase = RuntimePhase.STOPPED
            self._cleanup_complete = True
            return self._cleanup_error
        reaped = False
        if process.poll() is None:
            self._signal_group(process, signal.SIGTERM)
            deadline = self._monotonic() + grace_seconds
            while process.poll() is None and self._monotonic() < deadline:
                time.sleep(0.01)
            if process.poll() is None:
                self._signal_group(process, signal.SIGKILL)
            try:
                process.wait(timeout=1.0)
                reaped = True
            except (OSError, TimeoutError, subprocess.TimeoutExpired):
                self._cleanup_error = "runtime_process_did_not_exit"
        else:
            try:
                process.wait(timeout=1.0)
                reaped = True
            except (OSError, TimeoutError, subprocess.TimeoutExpired):
                self._cleanup_error = "runtime_process_wait_failed"
        # Keep failed wait/kill targets observable; discarding the handle would
        # report process_alive=False even while a launcher remained running.
        if reaped:
            self._process = None
        self.phase = RuntimePhase.STOPPED if self._cleanup_error is None else RuntimePhase.FAILED
        self._cleanup_complete = self._cleanup_error is None
        return self._cleanup_error

    def cleanup(self) -> str | None:
        """Idempotent cleanup; returns only fixed failure classes."""
        if self._cleanup_complete:
            return self._cleanup_error
        return self.stop()

    def safe_status(self) -> dict[str, object]:
        process = self._process
        alive = bool(process is not None and process.poll() is None)
        return {
            "phase": self.phase.value,
            "process_alive": alive,
            "cleanup_complete": self._cleanup_complete,
            "cleanup_error": self._cleanup_error,
        }

    def __enter__(self) -> "RuntimeLifecycle":
        return self.start()

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.cleanup()
