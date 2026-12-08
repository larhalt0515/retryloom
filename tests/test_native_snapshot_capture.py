"""Synthetic capture tests; these do not establish native qualification."""
import os
from dataclasses import replace

import pytest

from retryloom.replay import host_policy, host_probe, host_supervisor
from test_host_evidence_producers import BINDING, FakeNativeAPI


@pytest.fixture
def capture(tmp_path, monkeypatch):
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "file").write_bytes(b"fixture")
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    (store / "details").mkdir(mode=0o700)
    fd = os.open(store, os.O_RDONLY | os.O_DIRECTORY)
    target = {"target_id": "file", "path": str(fixture / "file"), "peer_path": None}
    producer = host_probe.observe_native_target_snapshot

    def observe(target, **kwargs):
        return producer(target, api=FakeNativeAPI(), **kwargs)

    monkeypatch.setattr(host_probe, "observe_native_target_snapshot", observe)
    try:
        yield fd, target, store, observe
    finally:
        os.close(fd)


def _capture(fd, target, *, binding=BINDING, observer="supervisor", moment="before"):
    return host_supervisor._capture_native_snapshots(
        fd, [target], binding=binding, observer=observer, moment=moment,
        expected_contents={"file": {"node": b"fixture"}}, probe=host_probe)


@pytest.mark.parametrize(("observer", "moment"), [
    ("controller", "before"), ("supervisor", "after")])
def test_capture_persists_actor_bound_native_and_raw(capture, observer, moment):
    fd, target, store, _ = capture
    snapshots, auxiliary = _capture(fd, target, observer=observer, moment=moment)
    assert (store / "details" / snapshots[0]["metadata_sha256"]).is_file()
    assert all((store / "details" / digest).is_file() for digest in auxiliary)
    assert [p.read_bytes() for p in (store / "raw").iterdir()] == [b"fixture"]


@pytest.mark.parametrize("mismatch", ["actor", "moment", "session", "native"])
def test_capture_rejects_copied_or_incomplete_evidence(capture, monkeypatch, mismatch):
    fd, target, _, observe = capture

    def copied(target, **kwargs):
        if mismatch == "actor":
            kwargs["observer"] = "controller"
        elif mismatch == "moment":
            kwargs["moment"] = "after"
        elif mismatch == "session":
            kwargs["binding"] = {**kwargs["binding"], "nonce": "4" * 64}
        evidence = observe(target, **kwargs)
        return replace(evidence, native={}) if mismatch == "native" else evidence

    monkeypatch.setattr(host_probe, "observe_native_target_snapshot", copied)
    with pytest.raises(host_policy.HostPolicyError):
        _capture(fd, target)


def test_capture_rejects_unclosed_content_plan(capture):
    fd, target, _, _ = capture
    with pytest.raises(ValueError, match="content plan"):
        host_supervisor._capture_native_snapshots(
            fd, [target], binding=BINDING, observer="supervisor", moment="before",
            expected_contents={}, probe=host_probe)
