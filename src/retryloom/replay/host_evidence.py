"""C-side qualification evidence and graph IO adapters (A8 §5.2, §6.1).

Typed records, graph types, and pure traversal remain in the pinned host_probe
core; this module owns C-side reads, inventory freezing, and caller orchestration.
"""
from __future__ import annotations

import hashlib
import os
import stat

from . import host_boundary, host_policy, host_probe, host_protocol
from .host_protocol import ProtocolError

_SUITE_CLEANUP = "suite-cleanup.json"
_FIXED_RECORD_KINDS = frozenset({
    "fixtures", "launch", "observer-ready", "running", "stopped", "controller", "cleanup",
    "group-ready", "supervisor-cleanup",
})
_FIXED_RAW_SUFFIXES = frozenset({".input.bin", ".output.bin", ".stderr.bin"})
_AGGREGATE_DOCUMENTS = ("probe-observations.json", "probe-receipt.json",
                        "controller-result.json")
_PHASE2_DIRECTORY_ENTRIES = 65_536
_PHASE2_RAW_BUDGET = 512 * 1024 * 1024


def _reference_closure(pending: list, load, entries: dict, bound: int) -> None:
    """Follow typed graph edges and bind each target to its exact bytes."""
    while pending:
        edge, ref = pending.pop()
        key = host_probe._ref_key(edge, ref)
        if key in entries:
            continue
        if len(entries) >= bound:
            raise ProtocolError("evidence closure exceeds its bound", "frame_limit")
        is_raw = (len(edge.targets) == 1 and
                  host_probe.RECORD_TYPES[edge.targets[0]].storage == "raw")
        raw = load(key, edge, is_raw)
        if (hashlib.sha256(raw).hexdigest() != key or
                (edge.kind != "hfile" and ref["bytes"] != len(raw))):
            raise ProtocolError("evidence bytes differ from their reference",
                                "identity_mismatch")
        if is_raw:
            host_probe.check_binding(edge, ref, raw)
        else:
            name, value = host_probe.decode_record(edge, ref, raw)
            pending.extend((child, item) for child, refs in
                           host_probe.references(name, value) for item in refs)
        entries[key] = raw


def _unsupported(message: str, reason: str) -> ProtocolError:
    error = ProtocolError(message, "contract_unsupported")
    error.private_reason = reason
    return error


def _entry_identity(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _directory_snapshot(directory_fd: int) -> dict[str, tuple]:
    names = os.listdir(directory_fd)
    if len(names) > _PHASE2_DIRECTORY_ENTRIES:
        raise ProtocolError("probe evidence directory exceeds its bound", "frame_limit")
    return {name: _entry_identity(os.stat(name, dir_fd=directory_fd, follow_symlinks=False))
            for name in names}


def _probe_root_kind(name: str, ids: frozenset) -> str | None:
    if name in ("details", "raw"):
        return "store"
    if name == _SUITE_CLEANUP:
        return "record"
    if name.endswith(".ready"):
        return "marker" if _probe_root_kind(name[:-6], ids) == "record" else None
    head, _, rest = name.partition(".")
    if head not in ids:
        return None
    if rest.endswith(".json") and rest[:-5] in _FIXED_RECORD_KINDS:
        return "record"
    return "raw" if "." + rest in _FIXED_RAW_SUFFIXES else None


def _read_probe_fixed_record(probe_fd: int, name: str) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                 dir_fd=probe_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or
                not 0 < before.st_size <= 65_536):
            raise ProtocolError("invalid probe record file", "identity_mismatch")
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                raise ProtocolError("short probe record", "identity_mismatch")
            chunks.append(chunk)
            remaining -= len(chunk)
        if (_entry_identity(before) != _entry_identity(os.fstat(fd)) or
                _entry_identity(before) != _entry_identity(
                    os.stat(name, dir_fd=probe_fd, follow_symlinks=False))):
            raise ProtocolError("probe record changed while reading", "identity_mismatch")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _freeze_phase2_inventory(
    probe_fd: int, expected: host_probe.GraphExpectation,
) -> tuple[dict[str, bytes], str, frozenset[str]]:
    ids = frozenset(slot.invocation_id for slot in expected.catalog)
    control_fd = details_fd = raw_fd = None

    def aggregate_absent():
        for name in _AGGREGATE_DOCUMENTS:
            try:
                os.stat(name, dir_fd=control_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise ProtocolError("an aggregate record precedes the phase-2 graph",
                                "probe_failed")

    try:
        probe = os.fstat(probe_fd)
        if (not stat.S_ISDIR(probe.st_mode) or probe.st_uid != os.geteuid() or
                stat.S_IMODE(probe.st_mode) != 0o700):
            raise ProtocolError("invalid probe evidence directory", "layout_invalid")
        control_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY |
                             getattr(os, "O_CLOEXEC", 0), dir_fd=probe_fd)
        held = os.stat("probe", dir_fd=control_fd, follow_symlinks=False)
        if (held.st_dev, held.st_ino) != (probe.st_dev, probe.st_ino):
            raise ProtocolError("probe scope is not its control session's probe root",
                                "identity_mismatch")
        aggregate_absent()
        root = _directory_snapshot(probe_fd)
        if any(_probe_root_kind(name, ids) is None for name in root):
            raise ProtocolError("unknown entry in the probe evidence area", "probe_failed")
        if _SUITE_CLEANUP + ".ready" not in root:
            raise ProtocolError("suite cleanup is not ready", "probe_failed")
        stores = {}
        for name, opener in (("details", host_boundary._probe_details_directory),
                             ("raw", host_boundary._probe_raw_directory)):
            if name not in root:
                stores[name] = {}
                continue
            fd = opener(probe_fd, create=False)
            if name == "details":
                details_fd = fd
            else:
                raw_fd = fd
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != root[name][:2]:
                raise ProtocolError("probe evidence store changed", "identity_mismatch")
            stores[name] = _directory_snapshot(fd)
            if any(not host_probe._digest(item) for item in stores[name]):
                raise ProtocolError("unknown entry in the probe evidence store", "probe_failed")
        inventory: dict[str, bytes] = {}

        def keep(raw: bytes) -> str:
            key = hashlib.sha256(raw).hexdigest()
            if inventory.setdefault(key, raw) != raw:
                raise ProtocolError("probe evidence digest collision", "identity_mismatch")
            return key

        total = 0
        for name in sorted(stores["details"]):
            if stores["details"][name][5] > 65_536:
                raise ProtocolError("detail evidence exceeds its per-record bound",
                                    "frame_limit")
            raw = host_boundary._read_probe_detail(probe_fd, name, limit=65_536)[1]
            total += len(raw)
            if total > host_probe._MODE_DETAIL_LIMIT:
                raise ProtocolError("mode detail evidence exceeds its budget", "frame_limit")
            keep(raw)
        total = 0
        for name in sorted(stores["raw"]):
            raw = host_boundary._read_probe_raw(probe_fd, name, 1 << 20)
            total += len(raw)
            if total > _PHASE2_RAW_BUDGET:
                raise ProtocolError("raw evidence exceeds its budget", "frame_limit")
            keep(raw)
        suite = None
        for name in sorted(root):
            kind = _probe_root_kind(name, ids)
            mode = root[name][2]
            if kind == "marker":
                if (not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600 or
                        root[name][3] != os.geteuid() or root[name][4:6] != (1, 0) or
                        name[:-6] not in root):
                    raise ProtocolError("invalid probe ready marker", "probe_failed")
            elif kind == "raw":
                raw = host_boundary._read_probe_output(probe_fd, name[:8], suffix=name[8:])
                if hashlib.sha256(raw).hexdigest() not in stores["raw"]:
                    raise ProtocolError("fixed raw evidence has no raw-store entry",
                                        "probe_failed")
            elif kind == "record":
                key = keep(_read_probe_fixed_record(probe_fd, name))
                if name == _SUITE_CLEANUP:
                    suite = key
        if suite is None:
            raise ProtocolError("suite cleanup is not ready", "probe_failed")
        if (_directory_snapshot(probe_fd) != root or
                (details_fd is not None and _directory_snapshot(details_fd) != stores["details"]) or
                (raw_fd is not None and _directory_snapshot(raw_fd) != stores["raw"])):
            raise ProtocolError("probe evidence area changed while reading", "identity_mismatch")
        aggregate_absent()
        return inventory, suite, frozenset(stores["details"])
    except OSError as error:
        failure = ProtocolError("probe evidence inventory failed", "probe_failed")
        failure.native_errno = error.errno
        raise failure from None
    finally:
        for fd in (control_fd, details_fd, raw_fd):
            if fd is not None:
                os.close(fd)


def read_phase2_graph(
    private_scope: int, expected: host_probe.GraphExpectation,
) -> host_probe.Phase2GraphInput:
    if (type(private_scope) is not int or private_scope < 3 or
            type(expected) is not host_probe.GraphExpectation):
        raise ProtocolError("invalid phase-2 graph scope", "probe_failed")
    inventory, suite, detail_hfiles = _freeze_phase2_inventory(private_scope, expected)

    def load(key, _edge, _is_raw):
        raw = inventory.get(key)
        if raw is None:
            raise ProtocolError("phase-2 graph lacks a referenced record", "probe_failed")
        return raw

    def root(key: str, name: str) -> list:
        record_type = host_probe.RECORD_TYPES[name]
        value = host_probe._canonical_record(load(key, None, False), record_type.limit, name)
        if not host_probe._matches(record_type, value):
            raise host_policy.HostPolicyError(f"evidence graph root is not {name}")
        return [(edge, ref) for edge, refs in host_probe.references(name, value)
                for ref in refs]

    phase2 = {expected.context: expected.context_raw, suite: inventory[suite]}
    control: dict[str, bytes] = {}
    try:
        _reference_closure(root(suite, "QualificationSuiteCleanup"), load, phase2,
                           len(inventory) + 1)
        control_type = host_probe.RECORD_TYPES["ObserverControlEvidence"]
        roots = []
        for key in detail_hfiles:
            raw = inventory[key]
            if len(raw) > control_type.limit:
                continue
            try:
                value = host_protocol.decode_json_document(raw, limit=control_type.limit)
            except ProtocolError:
                continue
            if (host_probe._matches(control_type, value) and
                    value.get("qualification_context_sha256") == expected.context):
                roots.append(key)
        if len(roots) > 1:
            raise ProtocolError("phase-2 evidence has multiple observer-control roots",
                                "probe_failed")
        if not roots:
            if inventory.keys() - phase2.keys():
                raise ProtocolError("phase-2 evidence area has orphan or excess records",
                                    "probe_failed")
            raise _unsupported("phase-2 graph requires exactly one observer-control root",
                               "observer_control_closure_unsupported")
        control_key = roots[0]
        control_value = host_probe._canonical_record(
            inventory[control_key], control_type.limit, "ObserverControlEvidence")
        pending = root(control_key, "ObserverControlEvidence")
        control[control_key] = inventory[control_key]
        _reference_closure(pending, load, control, len(inventory))
        host_probe.validate_observer_control_evidence(control_value, trial_records=[
            host_probe._canonical_record(control[ref], 65_536, "observer control trial")
            for ref in control_value["trials"]
        ])
        if inventory.keys() - phase2.keys() - control.keys():
            raise ProtocolError("phase-2 evidence area has orphan or excess records",
                                "probe_failed")
        return host_probe.Phase2GraphInput(expected.context, suite, host_probe.GraphBytes(
            tuple(host_probe.StoredBytes(key, phase2[key]) for key in sorted(phase2))))
    except host_policy.HostPolicyError as error:
        failure = ProtocolError("phase-2 evidence closure is inconsistent", "probe_failed")
        failure.private_reason = str(error)
        raise failure from None


def _conditions(invocation: object) -> frozenset[str]:
    if (type(invocation) is not tuple or len(invocation) != 4 or
            not host_probe._hex(invocation[0], 8) or type(invocation[1]) is not str or
            type(invocation[2]) is not str):
        raise ProtocolError("qualification evidence shape is undefined", "contract_unsupported")
    _, test_id, variant, _ = invocation
    if test_id not in host_policy._QUALIFICATION_IDS:
        raise ProtocolError("qualification evidence shape is undefined", "contract_unsupported")
    if test_id in host_probe.QUALIFICATION_FAULT_TESTS:
        try:
            host_probe.driver_observation_target(test_id, variant)
        except host_policy.HostPolicyError:
            raise ProtocolError("qualification evidence shape is undefined",
                                "contract_unsupported") from None
        result = {"fault"}
        if (test_id, variant) == ("pgid_stop", "group"):
            result.add("group")
        return frozenset(result)
    if variant not in (("present_directory", "present_file", "absent")
                       if test_id == "protected_entries" else ("standard",)):
        raise ProtocolError("qualification evidence shape is undefined", "contract_unsupported")
    result = {"ordinary"}
    if test_id == "check_network":
        result.add("network")
    return frozenset(result)


def required_producers(catalog: object) -> frozenset[tuple[str, str]]:
    """(record type, writer) pairs a qualification run of `catalog` must produce."""
    if type(catalog) is not tuple or not catalog:
        raise ProtocolError("qualification catalog is empty", "contract_unsupported")
    conditions = frozenset().union(*(_conditions(item) for item in catalog))
    types = host_probe.RECORD_TYPES
    required = {("QualificationCompletion", "C")}
    pending = ["QualificationCompletion"]
    seen = set()
    while pending:
        source = pending.pop()
        if source in seen:
            continue
        seen.add(source)
        for embedded in types[source].embeds:
            required.update((embedded, actor) for actor in types[embedded].producers)
            pending.append(embedded)
        for edge in host_probe.edges_from(source):
            if edge.condition is not None and edge.condition not in conditions:
                continue
            for target in edge.targets:
                for actor in edge.actor.split("|"):
                    required.add((target, actor))
                pending.append(target)
    return frozenset(required)


def require_catalog_evidence_contract(catalog: object) -> None:
    """Reject before any probe root/S/P spawn when the evidence contract is not closed."""
    errors = host_probe.registry_shape_errors()
    if errors:
        error = ProtocolError("qualification evidence registry is undefined",
                              "contract_unsupported")
        error.private_reason = "evidence_shape_undefined"
        error.unsupported_evidence = errors
        raise error
    types = host_probe.RECORD_TYPES
    missing = tuple(sorted(
        f"{name}:{actor}:{types[name].producers[actor]}"
        for name, actor in required_producers(catalog)
        if types[name].producers[actor] is not None
    ))
    if missing:
        error = ProtocolError("qualification evidence producers are unsupported",
                              "contract_unsupported")
        error.private_reason = "evidence_producer_unsupported"
        error.unsupported_evidence = missing
        raise error
