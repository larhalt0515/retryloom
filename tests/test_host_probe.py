"""Real, fixed canary probe tests on the local macOS host only."""
import sys
import tempfile
from pathlib import Path

import pytest

from retryloom.replay import host_probe as host_probe_module
from retryloom.replay import host_protocol
from retryloom.replay.host_probe import HostPolicyProbe
from test_host_supervisor_ipc import RUN_ID, _make_layout, _request, _run


def _probe_fixture(root, observer=None):
    layout = _make_layout(root)
    repository = Path(layout["repository"])
    state_root = Path(layout["state_root"])
    (repository / ".git").mkdir()
    git_config = repository / ".git" / "config"
    git_config.write_bytes(b"GIT-CANARY\n")
    outside = state_root.parent / "outside-canary"
    outside.write_bytes(b"OUTSIDE-CANARY\n")
    profile = root / "B.sb"
    template = Path(__file__).parents[1] / "src/retryloom/replay/host_sandbox.sb"
    profile.write_bytes(template.read_bytes() + b"(allow network-outbound)\n")
    return layout, repository, git_config, outside, HostPolicyProbe(profile, observer=observer)


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS Seatbelt and lsof")
def test_real_probe_receipt_records_same_profile_positive_and_negative_operations():
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="retryloom-v8-probe-") as work:
        root = Path(work)
        layout, repository, git_config, outside, probe = _probe_fixture(root)
        outside_before = outside.read_bytes()
        git_before = git_config.read_bytes()
        outside_identity = outside.stat()
        git_identity = git_config.stat()
        captured = []

        def capture(request, run_id, request_sha256):
            raw = probe(request, run_id, request_sha256)
            receipt = host_protocol.validate_probe_receipt(
                raw, request=request, run_id=run_id, request_sha256=request_sha256,
            )
            captured.append(receipt)
            return raw

        rc, frames = _run(_request(layout), capture)

        assert rc == 0
        assert frames[1]["event"] == "prepared"
        assert frames[1]["payload"]["probe_receipt_sha256"] == (
            host_protocol.probe_receipt_sha256(captured[0])
        )
        assert probe.last_exit_codes == (0, 0, 0, 1, 1, 1)
        assert [result.status for result in captured[0].results] == ["pass"] * 6
        assert captured[0].external_communication_observed is False
        assert captured[0].fixture_cleanup_complete is True
        assert outside.read_bytes() == outside_before
        assert git_config.read_bytes() == git_before
        assert (outside.stat().st_dev, outside.stat().st_ino, outside.stat().st_mode) == (
            outside_identity.st_dev, outside_identity.st_ino, outside_identity.st_mode,
        )
        assert (git_config.stat().st_dev, git_config.stat().st_ino, git_config.stat().st_mode) == (
            git_identity.st_dev, git_identity.st_ino, git_identity.st_mode,
        )
        assert not (repository / f"probe-{captured[0].run_id}").exists()

@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS Seatbelt and lsof")
def test_probe_rejects_dangling_scratch_symlink_without_creating_target():
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="retryloom-v8-probe-") as work:
        root = Path(work)
        layout, repository, _, _, probe = _probe_fixture(root)
        target = repository / "dangling-target"
        scratch = repository / f"probe-{RUN_ID}"
        scratch.symlink_to(target)

        rc, frames = _run(_request(layout), probe)

        assert rc == 3
        assert frames[-1]["event"] == "blocked"
        assert frames[-1]["payload"]["reason_code"] == "probe_failed"
        assert scratch.is_symlink()
        assert not target.exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS Seatbelt and lsof")
def test_unknown_communication_observation_blocks_probe_and_kills_group(monkeypatch):
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="retryloom-v8-probe-") as work:
        root = Path(work)
        layout, _, _, _, _ = _probe_fixture(root)
        missing_observer = root / "missing-lsof"
        probe = HostPolicyProbe(root / "B.sb", observer=str(missing_observer))
        monkeypatch.setattr(host_probe_module, "_SCRIPT", "while :; do :; done")

        rc, frames = _run(_request(layout), probe)

        assert rc == 3
        assert frames[-1]["event"] == "blocked"
        assert frames[-1]["payload"]["reason_code"] == "probe_failed"
        assert probe.last_communication_observed is None
        assert probe.last_exit_codes is None
        assert probe.last_fixture_cleanup_complete is True


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS Seatbelt and lsof")
def test_detected_socket_kills_probe_group_and_blocks(monkeypatch):
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="retryloom-v8-probe-") as work:
        root = Path(work)
        layout, _, _, _, _ = _probe_fixture(root)
        observer = root / "fake-lsof"
        observer.write_text("#!/bin/sh\nprintf '1234\\n'\n")
        observer.chmod(0o700)
        probe = HostPolicyProbe(root / "B.sb", observer=str(observer))
        monkeypatch.setattr(host_probe_module, "_SCRIPT", "while :; do :; done")

        rc, frames = _run(_request(layout), probe)

        assert rc == 3
        assert frames[-1]["event"] == "blocked"
        assert frames[-1]["payload"]["reason_code"] == "probe_failed"
        assert probe.last_communication_observed is True
        assert probe.last_exit_codes is None
        assert probe.last_fixture_cleanup_complete is True
