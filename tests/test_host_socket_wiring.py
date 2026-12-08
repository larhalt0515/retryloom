import errno
import socket
import stat
from types import SimpleNamespace

import pytest

from retryloom.replay import host_boundary, host_policy, host_probe


_CONTEXT = {"run_id": "a" * 32, "nonce": "b" * 64, "request_sha256": "c" * 64}
_FIXTURE = "f" * 32


def test_tcp_cleanup_uses_closed_recipe_before_discarding_handle(monkeypatch):
    directory = SimpleNamespace(
        st_dev=1, st_ino=2, st_mode=stat.S_IFDIR | 0o700, st_uid=1,
        st_gid=1, st_nlink=1, st_size=0, st_mtime_ns=3, st_ctime_ns=4,
        st_flags=0,
    )

    class Listener:
        closed = False

        def getsockname(self):
            assert not self.closed
            return ("127.0.0.1", 12345)

        def getsockopt(self, level, option):
            assert not self.closed
            return socket.SOCK_STREAM if option == socket.SO_TYPE else 1

        def fileno(self):
            return -1 if self.closed else 42

        def close(self):
            assert not self.closed
            self.closed = True

    listener = Listener()
    parent = f"/state/tmp/.retryloom-probe-{_FIXTURE}"
    fixtures = SimpleNamespace(
        _listeners={}, _tcp_listeners=[(listener, socket.AF_INET, "127.0.0.1", 12345, "identity")],
        _directories={parent: (None, "directory")},
        _identity=lambda info: "identity", _directory_identity=lambda info: "directory",
        remove_created=lambda: None,
    )
    monkeypatch.setattr(host_boundary.os, "fstat", lambda fd: object())
    monkeypatch.setattr(
        host_boundary, "_controller_socket_parent",
        lambda fixtures, recorder, probe_fd, parent, subject: recorder.call(
            subject, "stat_parent", lambda: directory),
    )

    def absent(fixtures, recorder, probe_fd, parent, name, subject, *, expected_errno):
        def fail():
            raise FileNotFoundError(errno.ENOENT, "absent")
        with pytest.raises(FileNotFoundError):
            recorder.call(subject, "lstat_leaf", fail)
        return None

    monkeypatch.setattr(host_boundary, "_controller_socket_leaf", absent)
    records = []
    monkeypatch.setattr(
        host_boundary, "_publish_socket_evidence",
        lambda probe_fd, value, *, require_complete: records.append(
            host_probe.validate_socket_evidence_record(value, require_complete=require_complete)),
    )
    host_boundary._controller_cleanup_network_fixtures(
        fixtures, _CONTEXT, "00000000", _FIXTURE, 5, "/state",
    )
    tcp = next(record for record in records if record["target_id"] == "net4-loopback-connect")
    assert [call["operation"] for call in tcp["calls"]] == ["close", "check_closed"]
    assert tcp["calls"][-1]["integer"] == -1
    assert listener.closed and fixtures._tcp_listeners == []


def test_acceptconn_error_is_published_as_partial(monkeypatch):
    recorder = host_boundary._controller_socket_recorder(
        _CONTEXT, "00000000", _FIXTURE, "after_stop", "unix-connect",
        {"family": "unix", "address": f"/tmp/.retryloom-probe-{_FIXTURE}/c", "port": None},
    )
    recorder.call("handle", "getsockname", lambda: recorder.value["endpoint"]["address"])
    recorder.call("handle", "get_type", lambda: int(socket.SOCK_STREAM))
    records = []
    monkeypatch.setattr(
        host_boundary, "_publish_socket_evidence",
        lambda probe_fd, value, *, require_complete: records.append(
            host_probe.serialize_socket_evidence_record(value, require_complete=require_complete)),
    )
    failure = OSError(42, "Protocol not available")

    def fail():
        raise failure

    with pytest.raises(OSError) as caught:
        host_boundary._controller_socket_call(recorder, 5, "handle", "get_acceptconn", fail)
    assert caught.value is failure
    assert len(records) == 1
    assert b'"errno":42' in records[0][0]
    call = recorder.value["calls"][-1]
    assert (call["result"], call["errno"], call["integer"], call["address"], call["stat"]) == (
        "error", 42, None, None, None,
    )
    with pytest.raises(host_policy.HostPolicyError):
        recorder.finish(require_complete=True)
    assert recorder.value["observer"] == "controller"
    assert recorder.value["moment"] == "after_stop"
