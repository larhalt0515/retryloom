"""Fail-closed managed Linux runtime primitives.

This module prepares a disposable launch plan and, on Linux only, executes a
guest command through a pinned bubblewrap policy. It never starts a VM on its
own, authenticates, opens a network connection, or reads host credentials.
The caller must supply a separately reviewed VM launcher and signed runtime
status before any agent execution is permitted.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from .auth import BoundaryConfigurationError, BoundaryUnavailableError
from .managed_runtime import FIXED_VSOCK_PORT, RuntimeLaunchPlan
from .subprocess import ProcessResult, execute_process


MAX_VM_TIMEOUT_SECONDS = 1800.0
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_ALLOWED_GUEST_PROGRAM = ("/usr/bin/", "/bin/")
_PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _reject(message: str = "managed Linux runtime rejected") -> None:
    raise BoundaryConfigurationError(message)


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _regular_file(path: Path, expected: str, label: str) -> None:
    if (not isinstance(path, Path) or not path.is_absolute() or
            path.resolve() != path or not _HASH.fullmatch(expected)):
        _reject(f"{label} manifest rejected")
    try:
        info = path.lstat()
    except OSError:
        _reject(f"{label} unavailable")
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            path.is_symlink() or _digest(path) != expected):
        _reject(f"{label} integrity rejected")


def _executable_file(path: Path, label: str) -> None:
    if (not isinstance(path, Path) or not path.is_absolute() or
            path.resolve() != path or path.is_symlink()):
        _reject(f"{label} rejected")
    try:
        info = path.lstat()
    except OSError:
        _reject(f"{label} unavailable")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not os.access(path, os.X_OK):
        _reject(f"{label} rejected")


def _private_directory(path: Path, label: str) -> None:
    if (not isinstance(path, Path) or not path.is_absolute() or
            path.resolve() != path or not path.is_dir() or path.is_symlink() or
            path.stat().st_mode & 0o077 or path.is_relative_to(_PROJECT_ROOT)):
        _reject(f"{label} rejected")


@dataclass(frozen=True, slots=True)
class LinuxVMConfig:
    """Immutable-input configuration for an external ARM64 Linux launcher."""

    launcher: Path
    cwd: Path
    disposable_root: Path
    guest_raw: Path
    guest_raw_sha256: str
    kernel_image: Path
    kernel_image_sha256: str
    seed_iso: Path
    seed_iso_sha256: str
    architecture: str = "aarch64"
    timeout_seconds: float = MAX_VM_TIMEOUT_SECONDS
    network_devices: int = 0
    directory_sharing_devices: int = 0
    socket_devices: int = 1
    vsock_port: int = FIXED_VSOCK_PORT

    def validate(self) -> None:
        _executable_file(self.launcher, "launcher")
        if self.launcher.is_relative_to(_PROJECT_ROOT):
            _reject("launcher must be outside the source checkout")
        if (not self.cwd.is_absolute() or self.cwd.resolve() != self.cwd or
                not self.cwd.is_dir() or self.cwd.is_relative_to(_PROJECT_ROOT)):
            _reject("launcher working directory rejected")
        _private_directory(self.disposable_root, "disposable root")
        if (type(self.timeout_seconds) not in (int, float) or
                not 0 < self.timeout_seconds <= MAX_VM_TIMEOUT_SECONDS):
            _reject("launcher timeout rejected")
        if (self.network_devices, self.directory_sharing_devices,
                self.socket_devices, self.vsock_port) != (0, 0, 1, FIXED_VSOCK_PORT):
            _reject("launcher device policy rejected")
        if self.architecture != "aarch64":
            _reject("ARM64 Linux guest is required")
        for path, expected, label in (
            (self.guest_raw, self.guest_raw_sha256, "guest image"),
            (self.kernel_image, self.kernel_image_sha256, "kernel image"),
            (self.seed_iso, self.seed_iso_sha256, "seed image"),
        ):
            _regular_file(path, expected, label)

    def launch_argv(self, prepared_root: Path) -> tuple[str, ...]:
        self.validate()
        if (not prepared_root.is_absolute() or prepared_root.resolve() != prepared_root or
                not prepared_root.is_relative_to(self.disposable_root)):
            _reject("prepared runtime root rejected")
        return (
            str(self.launcher),
            "--architecture", self.architecture,
            "--guest-raw", str(prepared_root / "guest.raw"),
            "--kernel", str(prepared_root / "kernel.Image"),
            "--seed", str(prepared_root / "seed.iso"),
            "--network-devices", "0",
            "--directory-sharing-devices", "0",
            "--socket-devices", "1",
            "--vsock-port", str(FIXED_VSOCK_PORT),
            "--timeout-seconds", str(self.timeout_seconds),
        )

    def prepare(self) -> RuntimeLaunchPlan:
        """Create disposable CoW inputs and return a validated launch plan."""
        self.validate()
        prepared = self.disposable_root / "inputs"
        if prepared.exists() or prepared.is_symlink():
            _reject("disposable input directory already exists")
        prepared.mkdir(mode=0o700)
        created: list[tuple[Path, tuple[int, int]]] = []
        files = (
            (self.guest_raw, self.guest_raw_sha256, prepared / "guest.raw"),
            (self.kernel_image, self.kernel_image_sha256, prepared / "kernel.Image"),
            (self.seed_iso, self.seed_iso_sha256, prepared / "seed.iso"),
        )
        try:
            for source, expected, destination in files:
                _clone_file(source, destination)
                info = destination.lstat()
                created.append((destination, (info.st_dev, info.st_ino)))
                _regular_file(destination, expected, destination.name)
            plan = RuntimeLaunchPlan(
                argv=self.launch_argv(prepared),
                cwd=self.cwd,
                timeout_seconds=self.timeout_seconds,
                network_devices=0,
                directory_sharing_devices=0,
                socket_devices=1,
                vsock_port=FIXED_VSOCK_PORT,
                env=(("PATH", "/usr/bin:/bin"),),
                immutable_artifacts=tuple(
                    (destination, expected) for _, expected, destination in files
                ),
            )
            plan.validate()
            return plan
        except Exception as original:
            cleanup_failed = False
            for path, identity in reversed(created):
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    continue
                except OSError:
                    cleanup_failed = True
                    continue
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        (info.st_dev, info.st_ino) != identity):
                    continue
                try:
                    path.unlink()
                except OSError:
                    cleanup_failed = True
            try:
                prepared.rmdir()
            except OSError:
                cleanup_failed = True
            if cleanup_failed:
                raise BoundaryUnavailableError("disposable CoW cleanup failed") from original
            raise


def _clone_file(source: Path, destination: Path) -> None:
    """Clone a file without a content-copy fallback.

    macOS uses the native ``fclonefileat`` API. Linux uses FICLONE.
    A normal copy is rejected because the launch plan must not silently turn a
    canonical input into an untracked mutable runtime image.
    """
    if (not isinstance(source, Path) or not source.is_absolute() or
            source.resolve() != source or source.is_symlink()):
        _reject("clone source rejected")
    try:
        source_info = source.lstat()
    except OSError:
        _reject("clone source unavailable")
    if not stat.S_ISREG(source_info.st_mode) or source_info.st_nlink != 1:
        _reject("clone source rejected")
    if (not isinstance(destination, Path) or not destination.is_absolute() or
            destination.resolve() != destination):
        _reject("clone destination rejected")
    if (not destination.parent.is_dir() or destination.parent.is_symlink() or
            destination.parent.resolve() != destination.parent):
        _reject("clone destination parent rejected")
    try:
        destination.lstat()
    except FileNotFoundError:
        pass
    except OSError:
        _reject("clone destination unavailable")
    else:
        _reject("clone destination already exists")
    try:
        if sys.platform == "darwin":
            _macos_clone(source, destination)
            return
        if sys.platform == "linux":
            import fcntl
            ficlone = 0x40049409
            source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            try:
                destination_fd = os.open(
                    destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_CLOEXEC", 0), 0o600,
                )
                try:
                    fcntl.ioctl(destination_fd, ficlone, source_fd)
                except OSError:
                    created_info = os.fstat(destination_fd)
                    try:
                        current_info = destination.lstat()
                    except OSError:
                        current_info = None
                    if (current_info is not None and stat.S_ISREG(current_info.st_mode) and
                            current_info.st_nlink == 1 and
                            (current_info.st_dev, current_info.st_ino) ==
                            (created_info.st_dev, created_info.st_ino)):
                        try:
                            destination.unlink()
                        except OSError:
                            pass
                    raise
                finally:
                    os.close(destination_fd)
            finally:
                os.close(source_fd)
            return
    except (OSError, subprocess.SubprocessError):
        raise BoundaryUnavailableError("disposable CoW clone unavailable") from None
    raise BoundaryUnavailableError("disposable CoW clone unsupported on this host")


def _macos_clone(source: Path, destination: Path) -> None:
    """Create an APFS clone using the fail-closed macOS file API.

    ``cp -c`` is intentionally not used: it may fall back to a normal copy.
    ``fclonefileat`` operates from already opened source and destination-parent
    descriptors, so a path substitution cannot redirect either endpoint.
    """
    source_fd = parent_fd = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        source_fd = os.open(source, flags)
        parent_fd = os.open(
            destination.parent,
            flags | getattr(os, "O_DIRECTORY", 0),
        )
        library = ctypes.CDLL(None, use_errno=True)
        try:
            fclonefileat = library.fclonefileat
        except AttributeError:
            raise OSError(errno.ENOTSUP, "fclonefileat is unavailable") from None
        fclonefileat.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        fclonefileat.restype = ctypes.c_int
        if fclonefileat(source_fd, parent_fd, os.fsencode(destination.name), 0) != 0:
            error_number = ctypes.get_errno() or errno.EIO
            raise OSError(error_number, os.strerror(error_number))
    finally:
        if parent_fd is not None:
            os.close(parent_fd)
        if source_fd is not None:
            os.close(source_fd)


@dataclass(frozen=True, slots=True)
class LinuxGuestExecutor:
    """Linux-only bubblewrap executor with no auth/evidence mounts."""

    runtime_root: Path
    workdir: Path
    source_checkout: Path
    auth_root: Path
    evidence_root: Path
    bwrap: Path = Path("/usr/bin/bwrap")
    timeout_seconds: float = 60.0

    def validate(self) -> None:
        for path, label in (
            (self.runtime_root, "runtime root"),
            (self.workdir, "guest workdir"),
            (self.source_checkout, "source checkout"),
            (self.auth_root, "auth root"),
            (self.evidence_root, "evidence root"),
        ):
            if not path.is_absolute() or path.resolve() != path or not path.is_dir() or path.is_symlink():
                _reject(f"{label} rejected")
        roots = (self.runtime_root, self.workdir, self.source_checkout,
                 self.auth_root, self.evidence_root)
        for index, left in enumerate(roots):
            for right in roots[index + 1:]:
                if left.is_relative_to(right) or right.is_relative_to(left):
                    _reject("guest runtime paths overlap")
        if (not self.bwrap.is_absolute() or self.bwrap.resolve() != self.bwrap or
                not self.bwrap.is_file() or self.bwrap.is_symlink() or
                not os.access(self.bwrap, os.X_OK)):
            raise BoundaryUnavailableError("bubblewrap is unavailable")
        if (type(self.timeout_seconds) not in (int, float) or
                not 0 < self.timeout_seconds <= MAX_VM_TIMEOUT_SECONDS):
            _reject("guest executor timeout rejected")

    def build_argv(self, command: tuple[str, ...]) -> tuple[str, ...]:
        self.validate()
        if (type(command) is not tuple or not command or
                any(type(value) is not str or not value or "\0" in value for value in command) or
                not command[0].startswith(_ALLOWED_GUEST_PROGRAM)):
            _reject("guest command rejected")
        return (
            str(self.bwrap), "--unshare-all", "--unshare-user", "--unshare-pid",
            "--unshare-ipc", "--unshare-net", "--disable-userns",
            "--die-with-parent", "--new-session", "--clearenv",
            "--ro-bind", str(self.runtime_root), "/",
            "--bind", str(self.workdir), "/work/repository",
            "--tmpfs", "/tmp", "--tmpfs", "/home/agent",
            "--proc", "/proc", "--dev", "/dev",
            "--remount-ro", "/proc", "--remount-ro", "/dev",
            "--cap-drop", "ALL", "--chdir", "/work/repository",
            "--setenv", "HOME", "/home/agent",
            "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "TMPDIR", "/tmp",
            "--setenv", "CODEX_SANDBOX_NETWORK_DISABLED", "1",
            "--", *command,
        )

    def run(self, command: tuple[str, ...]) -> ProcessResult:
        if sys.platform != "linux":
            raise BoundaryUnavailableError("Linux guest executor requires Linux")
        argv = self.build_argv(command)
        result = execute_process(
            list(argv), self.workdir,
            {"PATH": "/usr/bin:/bin", "HOME": "/home/agent", "TMPDIR": "/tmp"},
            self.timeout_seconds, output_limit=64 * 1024,
        )
        if result.cleanup_error is not None:
            raise BoundaryUnavailableError("guest descendant cleanup failed")
        return result
