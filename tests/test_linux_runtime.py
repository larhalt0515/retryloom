"""Offline contract tests for the managed Linux runtime slice."""
from __future__ import annotations

import errno
import hashlib
from dataclasses import replace
from pathlib import Path
import sys

import pytest

import retryloom.replay.linux_runtime as module
from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.subprocess import ProcessResult


def _artifact(path: Path, data: bytes) -> tuple[Path, str]:
    path.write_bytes(data)
    return path, hashlib.sha256(data).hexdigest()


def _config(tmp_path: Path):
    launcher = tmp_path / "launcher"
    launcher.write_bytes(b"launcher")
    launcher.chmod(0o700)
    guest, guest_hash = _artifact(tmp_path / "guest.raw", b"guest")
    kernel, kernel_hash = _artifact(tmp_path / "kernel.Image", b"kernel")
    seed, seed_hash = _artifact(tmp_path / "seed.iso", b"seed")
    runtime_root = tmp_path / "runtime-root"
    runtime_root.mkdir()
    runtime_root.chmod(0o700)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    return module.LinuxVMConfig(
        launcher=launcher,
        cwd=cwd,
        disposable_root=runtime_root,
        guest_raw=guest,
        guest_raw_sha256=guest_hash,
        kernel_image=kernel,
        kernel_image_sha256=kernel_hash,
        seed_iso=seed,
        seed_iso_sha256=seed_hash,
    )


def test_vm_config_fixes_devices_and_never_accepts_host_mounts(tmp_path):
    config = _config(tmp_path)
    config.validate()
    assert config.network_devices == 0
    assert config.directory_sharing_devices == 0
    assert config.socket_devices == 1
    assert config.vsock_port == 45729
    assert config.architecture == "aarch64"
    assert "--network-devices" in config.launch_argv(config.disposable_root / "prepared")
    with pytest.raises(BoundaryConfigurationError):
        replace(config, network_devices=1).validate()
    with pytest.raises(BoundaryConfigurationError):
        replace(config, architecture="x86_64").validate()


def test_vm_config_materializes_only_disposable_cow_inputs(tmp_path, monkeypatch):
    config = _config(tmp_path)

    def clone(source, destination):
        destination.write_bytes(source.read_bytes())

    monkeypatch.setattr(module, "_clone_file", clone)
    plan = config.prepare()
    prepared = config.disposable_root / "inputs"
    assert plan.argv[0] == str(config.launcher)
    assert (prepared / "guest.raw").read_bytes() == b"guest"
    assert (prepared / "kernel.Image").read_bytes() == b"kernel"
    assert (prepared / "seed.iso").read_bytes() == b"seed"
    assert all(str(prepared / name) in plan.argv for name in ("guest.raw", "kernel.Image", "seed.iso"))
    assert all(path.is_relative_to(prepared) for path, _ in plan.immutable_artifacts)


def test_vm_config_rejects_symlinked_canonical_input(tmp_path):
    config = _config(tmp_path)
    link = tmp_path / "linked-guest.raw"
    link.symlink_to(config.guest_raw)
    with pytest.raises(BoundaryConfigurationError):
        replace(config, guest_raw=link).validate()


def test_vm_config_fails_closed_when_canonical_hash_changes(tmp_path):
    config = _config(tmp_path)
    config.guest_raw.write_bytes(b"changed")
    with pytest.raises(BoundaryConfigurationError):
        config.validate()


def test_clone_rejects_existing_destination(tmp_path):
    source, _ = _artifact(tmp_path / "source", b"source")
    destination = tmp_path / "destination"
    destination.write_bytes(b"existing")
    with pytest.raises(BoundaryConfigurationError):
        module._clone_file(source, destination)
    assert destination.read_bytes() == b"existing"


@pytest.mark.parametrize("error_number", [errno.ENOTSUP, errno.EXDEV])
def test_macos_clone_fails_closed_without_copy_fallback(tmp_path, monkeypatch, error_number):
    source, _ = _artifact(tmp_path / "source", b"source")
    destination = tmp_path / "destination"
    monkeypatch.setattr(module.sys, "platform", "darwin")

    def fail_clone(*args):
        raise OSError(error_number, "clone unavailable")

    monkeypatch.setattr(module, "_macos_clone", fail_clone)
    with pytest.raises(BoundaryUnavailableError):
        module._clone_file(source, destination)
    assert not destination.exists()


def test_clone_rejects_symlink_source(tmp_path):
    source, _ = _artifact(tmp_path / "source", b"source")
    link = tmp_path / "source-link"
    link.symlink_to(source)
    with pytest.raises(BoundaryConfigurationError):
        module._clone_file(link, tmp_path / "destination")


def test_prepare_cleans_partial_clone_failure(tmp_path, monkeypatch):
    config = _config(tmp_path)
    calls = 0

    def clone(source, destination):
        nonlocal calls
        calls += 1
        if calls == 1:
            destination.write_bytes(source.read_bytes())
            return
        raise OSError(errno.EXDEV, "cross-device clone")

    monkeypatch.setattr(module, "_clone_file", clone)
    with pytest.raises(OSError):
        config.prepare()
    assert not (config.disposable_root / "inputs").exists()


def test_prepare_rejects_cloned_hash_mismatch_and_cleans(tmp_path, monkeypatch):
    config = _config(tmp_path)

    def wrong_clone(source, destination):
        destination.write_bytes(b"wrong")

    monkeypatch.setattr(module, "_clone_file", wrong_clone)
    with pytest.raises(BoundaryConfigurationError):
        config.prepare()
    assert not (config.disposable_root / "inputs").exists()


def test_prepare_cleanup_does_not_remove_replaced_destination(tmp_path, monkeypatch):
    config = _config(tmp_path)

    def replaced_clone(source, destination):
        destination.write_bytes(b"wrong")
        destination.unlink()
        destination.symlink_to(config.guest_raw)

    monkeypatch.setattr(module, "_clone_file", replaced_clone)
    with pytest.raises(BoundaryUnavailableError):
        config.prepare()
    prepared = config.disposable_root / "inputs"
    assert prepared.is_dir()
    assert (prepared / "guest.raw").is_symlink()
    assert (prepared / "guest.raw").read_bytes() == b"guest"
    (prepared / "guest.raw").unlink()
    prepared.rmdir()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS clonefile API")
def test_macos_native_clone_succeeds_on_disposable_file(tmp_path):
    source, _ = _artifact(tmp_path / "source", b"source")
    destination = tmp_path / "destination"
    module._clone_file(source, destination)
    assert destination.read_bytes() == b"source"
    assert destination.stat().st_nlink == 1


def _executor(tmp_path: Path, **changes):
    runtime = tmp_path / "runtime"
    runtime.mkdir(exist_ok=True)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    source = tmp_path / "source"
    source.mkdir(exist_ok=True)
    auth = tmp_path / "auth"
    auth.mkdir(exist_ok=True)
    evidence = tmp_path / "evidence"
    evidence.mkdir(exist_ok=True)
    bwrap = tmp_path / "bwrap"
    bwrap.write_bytes(b"bwrap")
    bwrap.chmod(0o700)
    values = dict(runtime_root=runtime, workdir=work, source_checkout=source,
                  auth_root=auth, evidence_root=evidence, bwrap=bwrap)
    values.update(changes)
    return module.LinuxGuestExecutor(**values)


def test_executor_builds_fixed_namespace_and_no_auth_mounts(tmp_path):
    executor = _executor(tmp_path)
    argv = executor.build_argv(("/usr/bin/python3", "-c", "print(1)"))
    assert "--unshare-net" in argv
    assert "--unshare-pid" in argv
    assert "--unshare-user" in argv
    assert "--die-with-parent" in argv
    assert "--new-session" in argv
    assert "--bind" in argv
    assert "/control/auth" not in argv
    assert "/control/evidence" not in argv
    assert "--setenv" in argv
    assert "CODEX_HOME" not in argv


def test_executor_rejects_source_as_guest_workdir(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    with pytest.raises(BoundaryConfigurationError):
        _executor(tmp_path, workdir=source).validate()


def test_executor_rejects_protected_path_overlap(tmp_path):
    executor = _executor(tmp_path)
    with pytest.raises(BoundaryConfigurationError):
        module.LinuxGuestExecutor(
            runtime_root=executor.runtime_root,
            workdir=executor.workdir,
            source_checkout=executor.source_checkout,
            auth_root=executor.workdir,
            evidence_root=executor.evidence_root,
            bwrap=executor.bwrap,
        ).validate()


def test_executor_is_linux_only_and_missing_bwrap_fails_closed(tmp_path, monkeypatch):
    executor = _executor(tmp_path)
    monkeypatch.setattr(module.sys, "platform", "darwin")
    with pytest.raises(BoundaryUnavailableError):
        executor.run(("/usr/bin/true",))
    monkeypatch.setattr(module.sys, "platform", "linux")
    missing = _executor(tmp_path, bwrap=tmp_path / "missing-bwrap")
    with pytest.raises(BoundaryUnavailableError):
        missing.run(("/usr/bin/true",))


def test_executor_propagates_cleanup_failure(tmp_path, monkeypatch):
    executor = _executor(tmp_path)
    monkeypatch.setattr(module.sys, "platform", "linux")
    monkeypatch.setattr(
        module, "execute_process",
        lambda *args, **kwargs: ProcessResult(0, "", "", 0.01, cleanup_error="EPERM"),
    )
    with pytest.raises(BoundaryUnavailableError):
        executor.run(("/usr/bin/true",))


def test_executor_keeps_child_output_in_memory_only(tmp_path, monkeypatch):
    executor = _executor(tmp_path)
    monkeypatch.setattr(module.sys, "platform", "linux")
    monkeypatch.setattr(
        module, "execute_process",
        lambda *args, **kwargs: ProcessResult(0, "fixed stdout", "fixed stderr", 0.01),
    )
    result = executor.run(("/usr/bin/true",))
    assert result.stdout == "fixed stdout"
    assert result.stderr == "fixed stderr"
    assert list(executor.evidence_root.iterdir()) == []
