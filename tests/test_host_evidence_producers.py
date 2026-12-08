"""A6 §9.1 phase 2: C/S evidence producers, spawn audit and raw-input binding.

Synthetic fixtures exercise producers and their counterexamples only. They are
not native qualification, an eligible private layout or a positive control.
"""
import ctypes
import errno
import hashlib
import os
import platform
import sys
import time

import pytest

import test_host_evidence as evidence_fixtures
from retryloom.replay import (host_boundary, host_evidence, host_policy, host_probe,
                              host_protocol, host_qualification, host_supervisor)
from retryloom.replay.host_protocol import ProtocolError

HostPolicyError = host_policy.HostPolicyError
BINDING = {"run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
           "invocation_id": "0000000a"}
A0 = b"\x01synthetic-acl-external"


class FakeNativeAPI:
    """Fixed-ABI stand-in: hands out ACL/xattr bytes through ctypes buffers."""

    def __init__(self, *, acl=A0, names=(), changed_acl=None):
        self.acl, self.names, self.changed_acl = acl, names, changed_acl
        self.handles = {}

    def acl_get_fd_np(self, _fd, kind):
        assert kind == host_probe.ACL_TYPE_EXTENDED
        handle = 0x1000 + len(self.handles)
        self.handles[handle] = (self.changed_acl if self.changed_acl is not None and
                                len(self.handles) % 2 else self.acl)
        return handle

    def acl_size(self, handle):
        return len(self.handles[handle])

    def acl_copy_ext(self, buffer, handle, size):
        ctypes.memmove(buffer, self.handles[handle], size)
        return size

    def acl_free(self, _handle):
        return 0

    def flistxattr(self, _fd, buffer, size, options):
        assert options == host_probe.XATTR_SHOWCOMPRESSION
        raw = b"".join(name + b"\0" for name in self.names)
        if buffer is not None:
            ctypes.memmove(buffer, raw, len(raw))
        return len(raw)

    def fgetxattr(self, _fd, name, buffer, size, _position, _options):
        assert name == host_probe.XATTR_NAME
        if buffer is not None:
            ctypes.memmove(buffer, host_probe.XATTR_VALUE, size)
        return len(host_probe.XATTR_VALUE)


def _layout(tmp_path):
    root = tmp_path.resolve() / "fixture"
    root.mkdir()
    (root / "file").write_bytes(b"non-secret fixture\n")
    return root


def _observe(target, api, **changes):
    arguments = {"binding": BINDING, "observer": "supervisor", "moment": "before",
                 "expected_contents": {}, "api": api}
    arguments.update(changes)
    return host_probe.observe_native_target_snapshot(target, **arguments)


# -- stop/drain budget and raw blobs ----------------------------------------

def test_stop_drain_budget_is_shared_and_never_extends_an_outer_deadline():
    assert host_probe.stop_drain_deadline_ns(10, 10**12) == 10 + host_probe.STOP_DRAIN_NS
    assert host_probe.stop_drain_deadline_ns(10, 50, 10**12) == 50
    for bad in ((True, 5), (-1, 5), (1,), (1, "5")):
        with pytest.raises(HostPolicyError):
            host_probe.stop_drain_deadline_ns(*bad)


def test_blob_ref_records_real_empty_bytes_and_rejects_over_limit():
    assert host_probe.blob_ref(b"", 0) == {
        "sha256": hashlib.sha256(b"").hexdigest(), "bytes": 0}
    with pytest.raises(HostPolicyError):
        host_probe.blob_ref(b"xx", 1)
    with pytest.raises(HostPolicyError):
        host_probe.blob_ref("x", 4)


# -- spawn audit -------------------------------------------------------------

def _identity(pid):
    return {"pid": pid, "ppid": 1, "pgid": pid, "started_at": [7, pid]}


def test_launch_audit_records_every_attempt_and_validates_after_seal():
    recorder = host_probe.LaunchAuditRecorder("observer")
    first = recorder.attempt("a" * 64)
    recorder.spawned(first, _identity(41))
    second = recorder.attempt("a" * 64)
    recorder.spawn_failed(second)
    audit = recorder.seal()
    assert [entry["result"] for entry in audit["entries"]] == ["spawned", "spawn_failed"]
    assert host_evidence.validate_launch_audit(audit, role="observer") == audit
    audit["entries"][0]["identity"]["pid"] = 99
    assert recorder.audit()["entries"][0]["identity"]["pid"] == 41
    with pytest.raises(HostPolicyError):
        recorder.attempt("a" * 64)
    assert recorder.refused_attempts == 1


def test_launch_audit_refuses_spawn_after_fault_and_never_seals_after_refusal():
    recorder = host_probe.LaunchAuditRecorder("probe")
    recorder.spawned(recorder.attempt("b" * 64), _identity(42))
    recorder.latch_fault(time.monotonic_ns())
    with pytest.raises(HostPolicyError):
        recorder.attempt("b" * 64)
    with pytest.raises(HostPolicyError, match="cannot be sealed"):
        recorder.seal()


@pytest.mark.parametrize("case", ["pending", "reused"])
def test_launch_audit_unresolved_or_reused_identity_blocks_the_seal(case):
    recorder = host_probe.LaunchAuditRecorder("observer")
    recorder.spawned(recorder.attempt("c" * 64), _identity(43))
    ordinal = recorder.attempt("c" * 64)
    if case == "reused":
        with pytest.raises(HostPolicyError, match="reused"):
            recorder.spawned(ordinal, _identity(43))
    with pytest.raises(HostPolicyError):
        recorder.seal()


def test_launch_audit_ledger_never_reopens_a_dispatched_invocation():
    ledger = host_probe.LaunchAuditLedger("probe")
    ledger.open("00000001")
    ledger.open("00000002")
    with pytest.raises(HostPolicyError, match="already dispatched"):
        ledger.open("00000001")
    with pytest.raises(HostPolicyError):
        ledger.open("not-hex!")
    with pytest.raises(HostPolicyError):
        host_probe.LaunchAuditLedger("supervisor")


# -- stop snapshot -----------------------------------------------------------

def _stop(members, **changes):
    value = {
        "pgid": 50, "stopped_pids": [member["pid"] for member in members],
        "escaped_pids": [], "surviving_group_pids": [], "pgid_stopped": True,
        "leader_reaped": True, "failure_code": None,
        "snapshot_sha256": host_protocol.canonical_sha256([members]),
        "sweep_complete": True, "evidence_complete": True,
        "termination_scope": "process_group",
        "all_descendants_termination_verified": False,
    }
    value.update(changes)
    return value


def test_stop_snapshot_evidence_is_built_only_from_the_stop_members():
    members = [{"pid": 50, "ppid": 1, "pgid": 50, "started_at": [3, 0]},
               {"pid": 51, "ppid": 50, "pgid": 50, "started_at": [3, 1]}]
    identities = [host_supervisor.ProcessIdentity(50, 1, 50, (3, 0)),
                  host_supervisor.ProcessIdentity(51, 50, 50, (3, 1))]
    raw, digest = host_probe.build_stop_snapshot_evidence(
        binding=BINDING, stop=_stop(members), members=identities)
    record = host_protocol.decode_json_document(raw, limit=65_536)
    assert digest == hashlib.sha256(raw).hexdigest() and record["members"] == members
    assert record["observer"] == "supervisor"
    with pytest.raises(HostPolicyError):
        host_probe.build_stop_snapshot_evidence(
            binding=BINDING, stop=_stop(members), members=identities[:1])
    with pytest.raises(HostPolicyError):
        host_probe.build_stop_snapshot_evidence(
            binding=BINDING, stop=_stop(members), members=identities[::-1])


# -- native snapshot producer -------------------------------------------------

def test_native_snapshot_produces_metadata_native_and_leaf_chain(tmp_path):
    root = _layout(tmp_path)
    target = {"target_id": "fixture-file", "path": str(root / "file"), "peer_path": None}
    evidence = _observe(target, FakeNativeAPI(),
                        expected_contents={"node": b"non-secret fixture\n"})
    snapshot = dict(evidence.target_snapshot)
    host_evidence.validate_target_snapshot(snapshot)
    assert snapshot["node"]["kind"] == "file" and snapshot["parent"]["kind"] == "directory"
    assert len(evidence.native) == 2 and len(evidence.auxiliary) == 2
    assert list(evidence.raw_contents.values()) == [b"non-secret fixture\n"]
    raw, _ = host_probe.build_supervisor_invocation_evidence(
        binding=BINDING, input_raw=b"{}\n", stdout_raw=b"", stderr_raw=b"",
        stderr_limit=4095, before=[snapshot], after=[], process_snapshots=[],
        launch_audit=evidence_fixtures._audit("probe"), socket_records=[], cause=None,
        trigger_at_ns=None, stop_started_at_ns=10, stop_finished_at_ns=11,
        drain_finished_at_ns=12, snapshot_auxiliary=set(evidence.auxiliary),
        stop_snapshot_sha256="4" * 64, group_ready_sha256=None)
    record = host_protocol.decode_json_document(raw, limit=65_536)
    invocation = ("0000000a", "external_read", "standard", 1)
    host_evidence.validate_supervisor_invocation_evidence(
        record, {**BINDING, "invocation": invocation})
    host_evidence.validate_qualification_snapshot_chain(
        [("SupervisorInvocationEvidence", record)], ("SupervisorInvocationEvidence", record),
        dict(evidence.metadata), dict(evidence.native), dict(evidence.auxiliary),
        run_id=BINDING["run_id"], nonce=BINDING["nonce"],
        request_sha256=BINDING["request_sha256"], invocation_id="0000000a",
        observer="supervisor", raw_contents=dict(evidence.raw_contents),
        expected_contents={("fixture-file", "before", "node"): b"non-secret fixture\n"})


def _snapshot_chain_fixture(tmp_path):
    root = _layout(tmp_path)
    (root / "other").write_bytes(b"non-secret fixture\n")
    evidence = _observe(
        {"target_id": "fixture-file", "path": str(root / "file"),
         "peer_path": str(root / "other")}, FakeNativeAPI(),
        expected_contents={"node": b"non-secret fixture\n",
                           "peer": b"non-secret fixture\n"})
    record = {"before": [dict(evidence.target_snapshot)], "after": [],
              "snapshot_auxiliary_sha256": sorted(evidence.auxiliary)}
    return {
        "snapshot_sources": [("SupervisorInvocationEvidence", record)],
        "auxiliary_source": ("SupervisorInvocationEvidence", record),
        "metadata_hfiles": dict(evidence.metadata),
        "native_hfiles": dict(evidence.native),
        "auxiliary_hfiles": dict(evidence.auxiliary),
        **BINDING, "observer": "supervisor",
        "raw_contents": dict(evidence.raw_contents),
        "expected_contents": {
            ("fixture-file", "before", position): b"non-secret fixture\n"
            for position in ("node", "peer")
        },
    }


def _replace_auxiliary(chain, contract, change):
    records = chain["auxiliary_hfiles"]
    for digest, raw in records.items():
        leaf = host_protocol.decode_json_document(raw, limit=65_536)
        if leaf["contract_id"] == contract:
            break
    else:
        raise StopIteration
    change(leaf)
    raw = host_protocol.canonical_bytes(leaf) + b"\n"
    del records[digest]
    records[hashlib.sha256(raw).hexdigest()] = raw
    chain["auxiliary_source"][1]["snapshot_auxiliary_sha256"] = sorted(records)


def test_snapshot_chain_accepts_shared_raw_blob_for_distinct_slots(tmp_path):
    chain = _snapshot_chain_fixture(tmp_path)
    assert len(chain["raw_contents"]) == 1
    host_evidence.validate_qualification_snapshot_chain(**chain)


@pytest.mark.parametrize("case", [
    "missing", "unused", "actor", "moment", "session", "target", "position",
    "metadata", "bool", "null", "extra", "raw", "expected", "oversized",
    "directory_order", "directory_duplicate", "duplicate_slot", "wrong_source",
    "different_source", "invalid_session",
])
def test_snapshot_chain_rejects_invalid_auxiliary_closure(tmp_path, case):
    chain = _snapshot_chain_fixture(tmp_path)
    content = "qualification_snapshot_content_v1"
    directory = "qualification_directory_entries_v1"
    if case == "missing":
        chain["auxiliary_hfiles"].pop(next(iter(chain["auxiliary_hfiles"])))
    elif case == "unused":
        chain["auxiliary_source"][1]["snapshot_auxiliary_sha256"].pop()
    elif case in ("actor", "moment", "session", "target", "position", "metadata",
                  "bool", "null", "extra"):
        field, value = {
            "actor": ("observer", "controller"), "moment": ("moment", "after"),
            "session": ("nonce", "f" * 64), "target": ("target_id", "other"),
            "position": ("position", "parent"), "metadata": ("metadata_sha256", "f" * 64),
            "bool": ("schema_version", True), "null": ("content", None),
            "extra": ("extra", 1),
        }[case]
        _replace_auxiliary(chain, content, lambda leaf: leaf.update({field: value}))
    elif case == "raw":
        chain["raw_contents"][next(iter(chain["raw_contents"]))] = b"wrong"
    elif case == "expected":
        chain["expected_contents"][("fixture-file", "before", "node")] = b"wrong"
    elif case == "oversized":
        chain["expected_contents"][("fixture-file", "before", "node")] = b"x" * 257
    elif case == "directory_order":
        _replace_auxiliary(chain, directory,
                           lambda leaf: leaf["entries_b64"].reverse())
    elif case == "directory_duplicate":
        _replace_auxiliary(chain, directory,
                           lambda leaf: leaf["entries_b64"].append(leaf["entries_b64"][0]))
    elif case == "duplicate_slot":
        _replace_auxiliary(chain, content, lambda leaf: leaf.update(
            {"position": "peer" if leaf["position"] == "node" else "node"}))
    elif case == "wrong_source":
        chain["snapshot_sources"] = [("SupervisorCleanupEvidence",
                                       chain["snapshot_sources"][0][1])]
    elif case == "different_source":
        chain["snapshot_sources"] = [("SupervisorInvocationEvidence",
                                       {**chain["snapshot_sources"][0][1], "after": [],
                                        "snapshot_auxiliary_sha256": []})]
    else:
        chain["nonce"] = None
    with pytest.raises(HostPolicyError):
        host_evidence.validate_qualification_snapshot_chain(**chain)


def test_native_snapshot_records_absent_node_without_native_or_leaf(tmp_path):
    root = _layout(tmp_path)
    target = {"target_id": "fixture-gone", "path": str(root / "gone"), "peer_path": None}
    evidence = _observe(target, FakeNativeAPI(), moment="cleanup")
    assert evidence.target_snapshot["node"] == {
        "kind": "absent", "identity": None, "bytes_sha256": None}
    (metadata,) = [host_protocol.decode_json_document(raw, limit=65_536)
                   for raw in evidence.metadata.values()]
    assert metadata["native_metadata_sha256"][0] is None
    assert len(evidence.native) == 1 and len(evidence.auxiliary) == 1


def test_network_target_gets_the_null_snapshot_only():
    evidence = _observe({"target_id": "net4", "path": None, "peer_path": None}, None)
    assert evidence.target_snapshot["metadata_sha256"] is None
    assert not evidence.metadata and not evidence.native and not evidence.auxiliary
    with pytest.raises(HostPolicyError):
        _observe({"target_id": "net4", "path": None, "peer_path": None}, None,
                 expected_contents={"node": b""})


@pytest.mark.parametrize(("case", "code", "message"), [
    ("unknown_xattr", "probe_failed", "unknown native xattr name"),
    ("acl_changed", "identity_mismatch", "changed while observed"),
    ("content_mismatch", "probe_failed", "differs from its fixture"),
    ("content_unplanned", "probe_failed", "not a pre-determined non-secret fixture"),
    ("hardlink", "probe_failed", "differs from its fixture"),
    ("symlink", "probe_failed", "entry type is unsupported"),
    ("parent_absent", "probe_failed", "snapshot parent is absent"),
    ("observer_control", "probe_failed", "invalid evidence invocation binding"),
])
def test_native_snapshot_fails_closed(tmp_path, case, code, message):
    root = _layout(tmp_path)
    path, api = root / "file", FakeNativeAPI()
    expected = {"node": b"non-secret fixture\n"}
    binding = BINDING
    if case == "unknown_xattr":
        api = FakeNativeAPI(names=(b"com.apple.provenance",))
    elif case == "acl_changed":
        api = FakeNativeAPI(changed_acl=b"\x01other-acl")
    elif case == "content_mismatch":
        expected = {"node": b"different fixture\n"}
    elif case == "content_unplanned":
        expected = {}
    elif case == "hardlink":
        os.link(path, root / "alias")
    elif case == "symlink":
        os.symlink(path, root / "link")
        path = root / "link"
    elif case == "parent_absent":
        path, expected = root / "missing" / "file", {}
    else:
        binding = {**BINDING, "invocation_id": "observer-control"}
    with pytest.raises(HostPolicyError, match=message) as error:
        _observe({"target_id": "fixture-file", "path": str(path), "peer_path": None},
                 api, expected_contents=expected, binding=binding)
    assert getattr(error.value, "code", None) == code


@pytest.mark.skipif(sys.platform != "darwin" or platform.machine() != "arm64",
                    reason="fixed Darwin arm64 ABI only")
def test_native_snapshot_never_reads_null_acl_as_a0(tmp_path):
    root = _layout(tmp_path)
    with pytest.raises(HostPolicyError) as error:
        host_probe.observe_native_target_snapshot(
            {"target_id": "fixture-file", "path": str(root / "file"), "peer_path": None},
            binding=BINDING, observer="controller", moment="before",
            expected_contents={"node": b"non-secret fixture\n"})
    assert getattr(error.value, "code", None) == "probe_failed"


# -- S / C v2 record builders --------------------------------------------------

def _s_invocation(**changes):
    arguments = {
        "binding": BINDING, "input_raw": b'{"x":1}\n', "stdout_raw": b"out",
        "stderr_raw": b"", "stderr_limit": 4095, "before": [], "after": [],
        "process_snapshots": [], "launch_audit": {
            **evidence_fixtures._audit("probe"), "fault_at_ns": 5,
        },
        "socket_records": [], "cause": "caller_cancelled", "trigger_at_ns": 5,
        "stop_started_at_ns": 6, "stop_finished_at_ns": 7, "drain_finished_at_ns": 8,
        "snapshot_auxiliary": [], "stop_snapshot_sha256": "4" * 64,
        "group_ready_sha256": "5" * 64,
    }
    arguments.update(changes)
    return host_probe.build_supervisor_invocation_evidence(**arguments)


def test_supervisor_invocation_v2_binds_actual_raw_bytes():
    raw, digest = _s_invocation()
    record = host_protocol.decode_json_document(raw, limit=65_536)
    assert digest == hashlib.sha256(raw).hexdigest()
    assert record["input"] == host_probe.blob_ref(b'{"x":1}\n', 65_536)
    assert record["stderr"] == {"sha256": hashlib.sha256(b"").hexdigest(), "bytes": 0}
    host_evidence.validate_supervisor_invocation_evidence(
        record, {**BINDING, "invocation": ("0000000a", "pgid_stop", "group", 1)})


@pytest.mark.parametrize("changes", [
    {"trigger_at_ns": 9},
    {"stop_finished_at_ns": 9},
    {"cause": "not_a_code"},
    {"snapshot_auxiliary": ["6" * 64, "6" * 64]},
    {"launch_audit": evidence_fixtures._audit("observer")},
    {"stderr_raw": b"x" * 4096},
    {"input_raw": b"x" * 65_537},
])
def test_supervisor_invocation_v2_rejects_inconsistent_evidence(changes):
    with pytest.raises(HostPolicyError):
        _s_invocation(**changes)


def test_supervisor_cleanup_v2_is_validated_by_the_c_reader():
    snapshot = {"observed_at_ns": 10, "members": [], "complete": True}
    raw, _ = host_probe.build_supervisor_cleanup_evidence(
        binding=BINDING, cleanup_sha256="7" * 64, observed_at_ns=11, after=[],
        socket_records=["8" * 64], process_snapshot=snapshot,
        layout_identity_sha256="9" * 64, snapshot_auxiliary=["b" * 64, "a" * 64])
    record = host_protocol.decode_json_document(raw, limit=65_536)
    assert record["snapshot_auxiliary_sha256"] == ["a" * 64, "b" * 64]
    host_evidence.validate_supervisor_cleanup_evidence(record, BINDING)
    with pytest.raises(HostPolicyError):
        host_probe.build_supervisor_cleanup_evidence(
            binding=BINDING, cleanup_sha256="7" * 64, observed_at_ns=9, after=[],
            socket_records=[], process_snapshot=snapshot,
            layout_identity_sha256="9" * 64, snapshot_auxiliary=[])


def test_qualification_invocation_v2_builder_sorts_auxiliary_and_revalidates():
    fields = evidence_fixtures._invocation()
    del fields["schema_version"]
    fields["snapshot_auxiliary_sha256"] = [evidence_fixtures._d(13), evidence_fixtures._d(12)]
    raw, digest = host_evidence.build_qualification_invocation_record(fields)
    record = host_protocol.decode_json_document(raw, limit=65_536)
    assert digest == hashlib.sha256(raw).hexdigest() and record["schema_version"] == 2
    assert record["snapshot_auxiliary_sha256"] == sorted(fields["snapshot_auxiliary_sha256"])
    with pytest.raises(HostPolicyError):
        host_evidence.build_qualification_invocation_record(
            {**fields, "snapshot_auxiliary_sha256": [evidence_fixtures._d(12)] * 2})
    with pytest.raises(HostPolicyError):
        host_evidence.build_qualification_invocation_record({**fields, "schema_version": 2})
    with pytest.raises(HostPolicyError):
        host_evidence.build_qualification_invocation_record(
            {**fields, "stopped_sha256": fields["running_sha256"]})


# -- S raw persistence and C raw-input binding ----------------------------------

def _probe_dir(tmp_path):
    directory = tmp_path / "probe"
    directory.mkdir(mode=0o700)
    return os.open(directory, os.O_RDONLY | os.O_DIRECTORY)

def test_controller_reads_and_stores_supervisor_fault_cleanup(tmp_path):
    probe_fd = _probe_dir(tmp_path)
    cleanup_sha, layout_sha = "a" * 64, "b" * 64
    raw, expected = host_probe.build_supervisor_cleanup_evidence(
        binding=BINDING, cleanup_sha256=cleanup_sha, observed_at_ns=10,
        after=[], socket_records=[],
        process_snapshot={"observed_at_ns": 9, "members": [], "complete": True},
        layout_identity_sha256=layout_sha, snapshot_auxiliary=[])
    try:
        with pytest.raises(ProtocolError):
            host_qualification._read_fault_supervisor_cleanup(
                probe_fd, BINDING, cleanup_sha, layout_sha)
        host_supervisor._write_probe_record_raw(
            probe_fd, "0000000a.supervisor-cleanup.json", raw)
        with pytest.raises(ProtocolError):
            host_qualification._read_fault_supervisor_cleanup(
                probe_fd, BINDING, "c" * 64, layout_sha)
        digest = host_qualification._read_fault_supervisor_cleanup(
            probe_fd, BINDING, cleanup_sha, layout_sha)
        assert digest == expected
        assert (tmp_path / "probe" / "details" / digest).read_bytes() == raw
    finally:
        os.close(probe_fd)



def test_supervisor_persists_empty_raw_bytes_as_a_real_record(tmp_path):
    probe_fd = _probe_dir(tmp_path)
    try:
        digest = host_supervisor._write_probe_blob(
            probe_fd, "0000000a.stderr.bin", b"", 4096)
        assert digest == hashlib.sha256(b"").hexdigest()
        assert (tmp_path / "probe" / "0000000a.stderr.bin").read_bytes() == b""
        with pytest.raises(FileExistsError):
            host_supervisor._write_probe_blob(probe_fd, "0000000a.stderr.bin", b"", 4096)
    finally:
        os.close(probe_fd)


def test_controller_binds_persisted_input_to_its_own_input(tmp_path):
    probe_fd = _probe_dir(tmp_path)
    try:
        with pytest.raises(ProtocolError) as missing:
            host_boundary._verify_probe_input_raw(probe_fd, "0000000a", b"in\n")
        assert missing.value.code == "probe_failed"
        assert getattr(missing.value, "native_errno", None) == errno.ENOENT
        host_supervisor._write_probe_blob(probe_fd, "0000000a.input.bin", b"in\n", 65_536)
        host_boundary._verify_probe_input_raw(probe_fd, "0000000a", b"in\n")
        with pytest.raises(ProtocolError) as error:
            host_boundary._verify_probe_input_raw(probe_fd, "0000000a", b"other\n")
        assert error.value.code == "input_binding_mismatch"
    finally:
        os.close(probe_fd)


def test_escape_recovery_stays_inside_the_shared_stop_drain_budget(monkeypatch):
    killed = []
    monkeypatch.setattr(host_supervisor, "_libproc", lambda: None)
    monkeypatch.setattr(host_supervisor, "_identity_state", lambda _lib, _item: ("same", None))
    monkeypatch.setattr(host_supervisor.os, "kill", lambda pid, sig: killed.append(pid))
    started = time.monotonic()
    host_supervisor._recover_escaped(
        [host_supervisor.ProcessIdentity(77, 1, 78, (1, 0))], time.monotonic_ns())
    assert killed == [] and time.monotonic() - started < 1.0


def test_supervisor_raw_store_creates_private_directory_and_reuses_exact_bytes(tmp_path):
    probe_fd = _probe_dir(tmp_path)
    try:
        digest = host_supervisor._write_probe_raw(probe_fd, b"actual", 16)
        assert host_supervisor._write_probe_raw(probe_fd, b"actual", 16) == digest
        assert (tmp_path / "probe" / "raw" / digest).read_bytes() == b"actual"
        assert (tmp_path / "probe" / "raw").stat().st_mode & 0o777 == 0o700
    finally:
        os.close(probe_fd)


def test_escape_recovery_checks_deadline_after_each_identity_lookup(monkeypatch):
    times = iter((1, 3))
    killed = []
    monkeypatch.setattr(host_supervisor.time, "monotonic_ns", lambda: next(times))
    monkeypatch.setattr(host_supervisor, "_libproc", lambda: None)
    monkeypatch.setattr(host_supervisor, "_identity_state", lambda *_: ("same", None))
    monkeypatch.setattr(host_supervisor.os, "kill", lambda pid, sig: killed.append(pid))
    assert not host_supervisor._recover_escaped(
        [host_supervisor.ProcessIdentity(77, 1, 78, (1, 0))], 2)
    assert killed == []


def test_abort_after_deadline_does_not_signal_or_wait_past_budget(monkeypatch):
    class Process:
        pid = 123
        stdin = stdout = stderr = None

        def wait(self, *, timeout):
            assert timeout == 0
            raise host_supervisor.subprocess.TimeoutExpired("probe", timeout)

    signals = []
    monkeypatch.setattr(host_supervisor.os, "killpg", lambda *args: signals.append(args))
    monkeypatch.setattr(host_supervisor, "stop_process_group",
                        lambda *args, **kwargs: pytest.fail("stop after deadline"))
    assert not host_supervisor._abort_probe_group(Process(), (), deadline_ns=0)
    assert signals == []


def test_supervisor_raw_store_does_not_hide_fsync_failure(tmp_path, monkeypatch):
    probe_dir = tmp_path / "probe"
    (probe_dir / "raw").mkdir(parents=True, mode=0o700)
    probe_fd = os.open(probe_dir, os.O_RDONLY | os.O_DIRECTORY)

    def fail_fsync(_fd):
        raise OSError("fsync failed")

    monkeypatch.setattr(host_supervisor.os, "fsync", fail_fsync)
    try:
        with pytest.raises(ValueError, match="probe blob persistence failed"):
            host_supervisor._write_probe_raw(probe_fd, b"actual", 16)
    finally:
        os.close(probe_fd)


def test_escape_recovery_does_not_report_success_after_poll_lookup_deadline(
        monkeypatch):
    now = [1]
    lookups = [0]

    def lookup(_lib, _identity):
        lookups[0] += 1
        if lookups[0] == 2:
            now[0] = 3
        return "absent", None

    monkeypatch.setattr(host_supervisor.time, "monotonic_ns", lambda: now[0])
    monkeypatch.setattr(host_supervisor, "_libproc", lambda: None)
    monkeypatch.setattr(host_supervisor, "_identity_state", lookup)
    assert not host_supervisor._recover_escaped(
        [host_supervisor.ProcessIdentity(77, 1, 78, (1, 0))], 2)
