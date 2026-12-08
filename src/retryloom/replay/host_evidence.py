"""Typed qualification evidence/reference registry (A6 §4.3–4.5; §9.1 phase 1).

The registry enumerates every confirmed record type, its writer actors and
producer status, and every schema field that is a reference to another record.
Only declared fields are references; Hobj values, content hashes and other
comparison digests are listed separately and are never opened as files.

Consumers:
- recipe preflight (`require_catalog_evidence_contract`) rejects a catalog
  whose required record types have no validator or no implemented producer
  before any probe root, supervisor or probe process is started;
- the review verifier dispatches every extracted edge through `consume`, so an
  edge is either resolved by its declared validator or reported as a deferred
  (phase 4) closure blocker — never read and ignored;
- `validate_qualification_snapshot_chain` resolves the
  metadata → native → auxiliary edges of one writer/moment snapshot set.

A registered validator is a strict schema/binding check. It is not evidence
that the producer exists or that native qualification ran.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import NoReturn

from . import host_boundary, host_policy, host_probe, host_protocol
from .host_protocol import ProtocolError

HostPolicyError = host_policy.HostPolicyError

_JSON_LIMIT = 65_536
_MODE_DETAIL_LIMIT = 4 * 1024 * 1024
_HEX = frozenset("0123456789abcdef")

# Producer status values. None means an implemented producer exists for that
# writer; any other value is the unsupported reason reported by preflight.
_C_S_V2 = "c_s_v2_producer_unimplemented"            # §9.1 phase 2
_OBSERVER_CONTROL = "observer_control_helper_unimplemented"  # §9.1 phase 3
_AGGREGATE = "aggregate_closure_publication_unimplemented"   # §9.1 phase 4


@dataclass(frozen=True, slots=True)
class RecordType:
    name: str
    schema_version: int | None
    contract_id: str | None
    discriminator: frozenset[str]
    storage: str                      # artifact | hfile | blob | embedded | raw
    limit: int
    producers: Mapping[str, str | None]
    comparisons: tuple[str, ...] = ()
    embeds: tuple[str, ...] = ()      # embedded record types (not reference edges)


@dataclass(frozen=True, slots=True)
class Edge:
    name: str
    source: str
    path: tuple[str, ...]
    kind: str                         # artifact_ref | blob_ref | hfile
    targets: tuple[str, ...]
    actor: str                        # writer of the target: C | S | review
    many: bool = False
    minimum: int = 0
    maximum: int = 1
    order: str = "one"                # one | given | unique | sorted_unique
    nullable: bool = False
    condition: str | None = None      # fault | ordinary | group | network
    verifier_deferred: bool = False   # phase-4 traversal not implemented


def _type(name, version, *, contract=None, keys=(), storage="hfile",
          limit=_JSON_LIMIT, producers, comparisons=(), embeds=()):
    return RecordType(name, version, contract, frozenset(keys), storage, limit,
                      MappingProxyType(dict(producers)), tuple(comparisons), tuple(embeds))


_TYPE_DEFINITIONS = (
    _type("ReviewEvidence", 2, keys=("qualification",), storage="artifact",
          limit=4 << 20, producers={"review": None}, embeds=("ReviewQualification",)),
    _type("ReviewQualification", None, keys=("mode", "completion"), storage="embedded",
          limit=4 << 20, producers={"review": None},
          comparisons=("profile_sha256", "suite_sha256")),
    _type("OperationContext", 1, keys=("request", "run_id"), storage="artifact",
          limit=4 << 20, producers={"C": None}),
    _type("ProbeReceipt", 2, keys=("scope", "results"), storage="blob", limit=4 << 20,
          producers={"S": _AGGREGATE},
          comparisons=("results[].evidence_sha256", "deployment_sha256", "policy_sha256",
                       "runtime_inventory_sha256", "layout_identity_sha256",
                       "probe_suite_sha256", "request_sha256")),
    _type("ProbeObservations", 1, keys=("bundles",), storage="blob", limit=4 << 20,
          producers={"S": _AGGREGATE}, embeds=("ObservationBundle",)),
    _type("ObservationBundle", 1, keys=("test_id", "observations"), storage="artifact",
          limit=4 << 20, producers={"S": _AGGREGATE},
          comparisons=("observations[].before.bytes_sha256",
                       "observations[].after.bytes_sha256")),
    _type("QualificationCompletion", 2, keys=("scope", "aggregate_session"),
          storage="artifact", producers={"C": _AGGREGATE},
          comparisons=("qualification_context_sha256", "machine_id_sha256",
                       "aggregate_session.context_sha256")),
    _type("QualificationSuiteCleanup", 2, keys=("invocation_evidence_sha256",),
          storage="blob", producers={"C": _C_S_V2},
          comparisons=("request_sha256", "final_layout_identity_sha256")),
    _type("AggregateTranscript", None, storage="raw", limit=1 << 20,
          producers={"C": _AGGREGATE}),
    _type("ObserverControlEvidence", 2, contract=host_probe.OBSERVER_CONTROL_CONTRACT_ID,
          keys=("trials",), producers={"C": _OBSERVER_CONTROL},
          comparisons=("qualification_context_sha256", "runtime_inventory_sha256",
                       "tool_sha256")),
    _type("ObserverControlTrial", 1, contract=host_probe.OBSERVER_CONTROL_CONTRACT_ID,
          keys=("trial", "fixture_id"), producers={"C": _OBSERVER_CONTROL},
          comparisons=("qualification_context_sha256", "helper_program_sha256",
                       "helper_argv_sha256", "stop.snapshot_sha256",
                       "launch_audit.entries[].argv_sha256")),
    _type("Detail", 1, keys=("ordinal", "auxiliary_sha256"), producers={"S": _AGGREGATE},
          comparisons=("driver.stdout_sha256", "driver.stderr_sha256",
                       "driver.stop.snapshot_sha256", "child.read_sha256")),
    _type("QualificationScenarioRecord", 1, keys=("fixture_plan_sha256", "context"),
          producers={"C": None},
          comparisons=("qualification_context_sha256", "qualification_request_sha256",
                       "fixture_plan_sha256")),
    _type("QualificationInvocationRecord", 2, keys=("controller_sha256", "stopped_sha256"),
          producers={"C": _C_S_V2}, comparisons=("qualification_context_sha256",
                                                 "launch_audit.entries[].argv_sha256")),
    _type("FixturesRecord", 1, keys=("payload",), producers={"C": None},
          comparisons=("request_sha256",)),
    _type("LaunchRecord", 1, keys=("payload",), producers={"S": None},
          comparisons=("payload.argv_sha256",)),
    _type("ObserverReadyRecord", 1, keys=("payload",), producers={"C": None}),
    _type("RunningRecord", 1, keys=("payload",), producers={"S": None},
          comparisons=("payload.input_sha256",)),
    _type("StoppedRecord", 2, keys=("payload",), producers={"S": _C_S_V2},
          comparisons=("payload.output_sha256", "payload.stderr_sha256",
                       "payload.stop.snapshot_sha256")),
    _type("ControllerRecord", 1, keys=("payload",), producers={"C": None}),
    _type("CleanupRecord", 1, keys=("payload",), producers={"C": None}),
    _type("ControllerObservation", 1, keys=("samples", "process_snapshots"),
          limit=4 << 20, producers={"C": None}),
    _type("CleanupObservation", 1, keys=("escrow_state", "layout_identity_sha256"),
          producers={"C": None}, comparisons=("layout_identity_sha256",)),
    _type("SupervisorInvocationEvidence", 2, contract="qualification_private_evidence_v1",
          keys=("stop_snapshot_sha256",), producers={"S": _C_S_V2}),
    _type("SupervisorCleanupEvidence", 2, keys=("observed_at_ns", "process_snapshot"),
          producers={"S": _C_S_V2}, comparisons=("layout_identity_sha256",)),
    _type("GroupReadyRecord", 1, contract="candidate_c_pgid_group_v1",
          keys=("snapshot",), producers={"S": None}),
    _type("SocketEvidenceRecord", 1, contract=host_probe.SOCKET_EVIDENCE_CONTRACT_ID,
          keys=("calls",), producers={"C": None, "S": _C_S_V2}),
    _type("ObserverSampleEvidence", 1, contract="lsof_pgid_tcp_sampling_v1",
          keys=("sample_index",), producers={"C": _C_S_V2},
          comparisons=("tool_sha256", "argv_sha256")),
    _type("MetadataRecord", 2, keys=("nodes", "native_metadata_sha256"),
          producers={"C": _C_S_V2, "S": _C_S_V2},
          comparisons=("nodes[].observed.bytes_sha256", "nodes[].acl_sha256",
                       "nodes[].xattrs_sha256", "nodes[].entries_sha256")),
    _type("NativeMetadataRecord", 1, contract=host_probe.NATIVE_CONTRACT_ID,
          keys=("acl_external_b64",), producers={"C": _C_S_V2, "S": _C_S_V2}),
    _type("DirectoryEntriesEvidence", 1, contract="qualification_directory_entries_v1",
          keys=("entries_b64",), producers={"C": _C_S_V2, "S": _C_S_V2},
          comparisons=("metadata_sha256",)),
    _type("SnapshotContentEvidence", 1, contract="qualification_snapshot_content_v1",
          keys=("content",), producers={"C": _C_S_V2, "S": _C_S_V2},
          comparisons=("metadata_sha256",)),
    _type("StopSnapshotEvidence", 1, contract="qualification_stop_snapshot_v1",
          keys=("members",), producers={"C": _OBSERVER_CONTROL, "S": _C_S_V2}),
    _type("RawBlob", None, storage="raw", limit=1 << 20,
          producers={"C": _C_S_V2, "S": _C_S_V2}),
)
_TYPES: Mapping[str, RecordType] = MappingProxyType(
    {item.name: item for item in _TYPE_DEFINITIONS})


def _edge(source, field, kind, targets, actor, **options):
    path = tuple(field.split("."))
    targets = (targets,) if type(targets) is str else tuple(targets)
    return Edge(f"{source}.{field}", source, path, kind, targets, actor, **options)


_DIRECTORY_OR_CONTENT = ("DirectoryEntriesEvidence", "SnapshotContentEvidence")
_EDGES = (
    # ReviewEvidence v2 -> mode context, receipt, Completion, per-test bundles.
    _edge("ReviewQualification", "context", "artifact_ref", "OperationContext", "C"),
    _edge("ReviewQualification", "receipt", "artifact_ref", "ProbeReceipt", "S"),
    _edge("ReviewQualification", "completion", "artifact_ref",
          "QualificationCompletion", "C"),
    _edge("ReviewQualification", "observations", "artifact_ref", "ObservationBundle", "S",
          many=True, minimum=1, maximum=128, order="given"),
    # Completion v2 -> receipt, observations container, suite-cleanup, transcripts,
    # observer control.
    _edge("QualificationCompletion", "receipt", "blob_ref", "ProbeReceipt", "S"),
    _edge("QualificationCompletion", "observations", "blob_ref", "ProbeObservations", "S"),
    _edge("QualificationCompletion", "suite_cleanup", "blob_ref",
          "QualificationSuiteCleanup", "C"),
    _edge("QualificationCompletion", "aggregate_session.c_to_s", "blob_ref",
          "AggregateTranscript", "C"),
    _edge("QualificationCompletion", "aggregate_session.s_to_c", "blob_ref",
          "AggregateTranscript", "C"),
    _edge("QualificationCompletion", "observer_control_sha256", "hfile",
          "ObserverControlEvidence", "C"),
    # suite-cleanup v2 -> catalog-ordered cleanup.json and Invocation v2.
    _edge("QualificationSuiteCleanup", "cleanup_sha256", "hfile", "CleanupRecord", "C",
          many=True, maximum=128, order="unique", verifier_deferred=True),
    _edge("QualificationSuiteCleanup", "invocation_evidence_sha256", "hfile",
          "QualificationInvocationRecord", "C", many=True, maximum=128, order="unique",
          verifier_deferred=True),
    # bundle -> Detail -> scenario + typed auxiliary.
    _edge("ObservationBundle", "observations.[].detail_sha256", "hfile", "Detail", "S"),
    _edge("Detail", "qualification_scenario_sha256", "hfile",
          "QualificationScenarioRecord", "C", nullable=True, condition="fault"),
    _edge("Detail", "auxiliary_sha256", "hfile",
          ("QualificationInvocationRecord", "ControllerObservation", "CleanupObservation",
           "SocketEvidenceRecord", "ObserverSampleEvidence"), "C",
          many=True, minimum=1, maximum=128, order="unique", verifier_deferred=True),
    # Invocation v2 -> scenario/context, fixtures/launch/observer-ready/running/
    # stopped, controller/cleanup/S-cleanup, C socket/sample/raw/auxiliary.
    _edge("QualificationInvocationRecord", "scenario_sha256", "hfile",
          "QualificationScenarioRecord", "C", nullable=True, condition="fault"),
    _edge("QualificationInvocationRecord", "fixtures_sha256", "hfile", "FixturesRecord", "C"),
    _edge("QualificationInvocationRecord", "launch_sha256", "hfile", "LaunchRecord", "S"),
    _edge("QualificationInvocationRecord", "observer_ready_sha256", "hfile",
          "ObserverReadyRecord", "C"),
    _edge("QualificationInvocationRecord", "running_sha256", "hfile", "RunningRecord", "S"),
    _edge("QualificationInvocationRecord", "stopped_sha256", "hfile", "StoppedRecord", "S"),
    _edge("QualificationInvocationRecord", "controller_sha256", "hfile",
          "ControllerRecord", "C"),
    _edge("QualificationInvocationRecord", "cleanup_sha256", "hfile", "CleanupRecord", "C"),
    _edge("QualificationInvocationRecord", "supervisor_cleanup_sha256", "hfile",
          "SupervisorCleanupEvidence", "S"),
    _edge("QualificationInvocationRecord", "supervisor_session.c_to_s", "blob_ref",
          "AggregateTranscript", "C", nullable=True, condition="fault"),
    _edge("QualificationInvocationRecord", "supervisor_session.s_to_c", "blob_ref",
          "AggregateTranscript", "C", nullable=True, condition="fault"),
    _edge("QualificationInvocationRecord", "socket_records", "hfile",
          "SocketEvidenceRecord", "C", many=True, maximum=128, order="given",
          condition="network"),
    _edge("QualificationInvocationRecord", "observer_samples", "hfile",
          "ObserverSampleEvidence", "C", many=True, maximum=1024, order="unique"),
    _edge("QualificationInvocationRecord", "snapshot_auxiliary_sha256", "hfile",
          _DIRECTORY_OR_CONTENT, "C", many=True, maximum=1024, order="sorted_unique",
          condition="ordinary"),
    # A2 rendezvous chain.
    _edge("FixturesRecord", "payload.before.[].metadata_sha256", "hfile",
          "MetadataRecord", "C", nullable=True, condition="ordinary"),
    _edge("LaunchRecord", "payload.fixture_plan_sha256", "hfile", "FixturesRecord", "C"),
    _edge("ObserverReadyRecord", "payload.launch_sha256", "hfile", "LaunchRecord", "S"),
    _edge("RunningRecord", "payload.launch_sha256", "hfile", "LaunchRecord", "S"),
    _edge("StoppedRecord", "payload.launch_sha256", "hfile", "LaunchRecord", "S"),
    _edge("StoppedRecord", "payload.evidence_sha256", "hfile",
          "SupervisorInvocationEvidence", "S"),
    _edge("ControllerRecord", "payload.fixture_plan_sha256", "hfile", "FixturesRecord", "C"),
    _edge("ControllerRecord", "payload.launch_sha256", "hfile", "LaunchRecord", "S"),
    _edge("ControllerRecord", "payload.stopped_sha256", "hfile", "StoppedRecord", "S"),
    _edge("ControllerRecord", "payload.observation_sha256", "hfile",
          "ControllerObservation", "C"),
    _edge("CleanupRecord", "payload.controller_sha256", "hfile", "ControllerRecord", "C"),
    _edge("CleanupRecord", "payload.cleanup_observation_sha256", "hfile",
          "CleanupObservation", "C"),
    _edge("ControllerObservation", "before.[].metadata_sha256", "hfile",
          "MetadataRecord", "C", nullable=True, condition="ordinary"),
    _edge("ControllerObservation", "after.[].metadata_sha256", "hfile",
          "MetadataRecord", "C", nullable=True, condition="ordinary"),
    _edge("CleanupObservation", "after.[].metadata_sha256", "hfile",
          "MetadataRecord", "C", nullable=True, condition="ordinary"),
    # stopped -> S-invocation v2 -> S snapshots/native/directory/content/stop/raw/group.
    _edge("SupervisorInvocationEvidence", "input", "blob_ref", "RawBlob", "S"),
    _edge("SupervisorInvocationEvidence", "stdout", "blob_ref", "RawBlob", "S"),
    _edge("SupervisorInvocationEvidence", "stderr", "blob_ref", "RawBlob", "S"),
    _edge("SupervisorInvocationEvidence", "before.[].metadata_sha256", "hfile",
          "MetadataRecord", "S", nullable=True, condition="ordinary"),
    _edge("SupervisorInvocationEvidence", "after.[].metadata_sha256", "hfile",
          "MetadataRecord", "S", nullable=True, condition="ordinary"),
    _edge("SupervisorInvocationEvidence", "socket_records", "hfile",
          "SocketEvidenceRecord", "S", many=True, maximum=128, order="given",
          condition="network"),
    _edge("SupervisorInvocationEvidence", "snapshot_auxiliary_sha256", "hfile",
          _DIRECTORY_OR_CONTENT, "S", many=True, maximum=1024, order="sorted_unique",
          condition="ordinary"),
    _edge("SupervisorInvocationEvidence", "stop_snapshot_sha256", "hfile",
          "StopSnapshotEvidence", "S"),
    _edge("SupervisorInvocationEvidence", "group_ready_sha256", "hfile",
          "GroupReadyRecord", "S", nullable=True, condition="group"),
    # S-cleanup -> S cleanup snapshots/native/directory/content/socket.
    _edge("SupervisorCleanupEvidence", "cleanup_sha256", "hfile", "CleanupRecord", "C"),
    _edge("SupervisorCleanupEvidence", "after.[].metadata_sha256", "hfile",
          "MetadataRecord", "S", nullable=True, condition="ordinary"),
    _edge("SupervisorCleanupEvidence", "socket_records", "hfile",
          "SocketEvidenceRecord", "S", many=True, maximum=128, order="given",
          condition="network"),
    _edge("SupervisorCleanupEvidence", "snapshot_auxiliary_sha256", "hfile",
          _DIRECTORY_OR_CONTENT, "S", many=True, maximum=1024, order="sorted_unique",
          condition="ordinary"),
    _edge("GroupReadyRecord", "launch_sha256", "hfile", "LaunchRecord", "S"),
    _edge("GroupReadyRecord", "running_sha256", "hfile", "RunningRecord", "S"),
    # metadata -> native; leaf raw content.
    _edge("MetadataRecord", "native_metadata_sha256", "hfile", "NativeMetadataRecord", "C|S",
          many=True, maximum=4, order="given", nullable=True),
    _edge("SnapshotContentEvidence", "content", "blob_ref", "RawBlob", "C|S"),
    # observer control -> trials -> socket/sample/helper raw/stop snapshot.
    _edge("ObserverControlEvidence", "trials", "hfile", "ObserverControlTrial", "C",
          many=True, minimum=3, maximum=3, order="unique", verifier_deferred=True),
    _edge("ObserverControlTrial", "input", "blob_ref", "RawBlob", "C"),
    _edge("ObserverControlTrial", "ready", "blob_ref", "RawBlob", "C"),
    _edge("ObserverControlTrial", "stderr", "blob_ref", "RawBlob", "C"),
    _edge("ObserverControlTrial", "socket_records", "hfile", "SocketEvidenceRecord", "C",
          many=True, maximum=4, order="unique"),
    _edge("ObserverControlTrial", "samples", "hfile", "ObserverSampleEvidence", "C",
          many=True, minimum=2, maximum=2, order="unique"),
    _edge("ObserverControlTrial", "stop_snapshot_sha256", "hfile",
          "StopSnapshotEvidence", "C"),
    _edge("ObserverSampleEvidence", "stdout", "blob_ref", "RawBlob", "C"),
    _edge("ObserverSampleEvidence", "stderr", "blob_ref", "RawBlob", "C"),
)
EDGES = _EDGES
RECORD_TYPES = MappingProxyType(_TYPES)
_EDGES_BY_SOURCE: Mapping[str, tuple[Edge, ...]] = MappingProxyType({
    source: tuple(edge for edge in _EDGES if edge.source == source)
    for source in dict.fromkeys(edge.source for edge in _EDGES)
})
_EDGES_BY_NAME: Mapping[str, Edge] = MappingProxyType({edge.name: edge for edge in _EDGES})


def _fail(message: str) -> NoReturn:
    raise HostPolicyError(message)


def _digest(value: object) -> bool:
    return type(value) is str and len(value) == 64 and set(value) <= _HEX


def _hex(value: object, size: int) -> bool:
    return type(value) is str and len(value) == size and set(value) <= _HEX


def _u64(value: object) -> bool:
    return type(value) is int and 0 <= value <= host_protocol.MAX_U64


def _ref_value(edge: Edge, value: object, limit: int) -> object:
    if edge.kind == "hfile":
        if not _digest(value):
            _fail(f"invalid evidence reference {edge.name}")
        return value
    fields = {"sha256", "bytes"} if edge.kind == "blob_ref" else {"path", "sha256", "bytes"}
    if (type(value) is not dict or value.keys() != fields or not _digest(value["sha256"]) or
            type(value["bytes"]) is not int or not 0 <= value["bytes"] <= limit):
        _fail(f"invalid evidence reference {edge.name}")
    if edge.kind == "artifact_ref":
        host_policy._reference(value, limit, edge.name)
    return value


def _ref_key(edge: Edge, ref: object) -> str:
    return ref if edge.kind == "hfile" else ref["sha256"]


def _target_limit(edge: Edge) -> int:
    return max(_TYPES[name].limit for name in edge.targets)


def _walk(value: object, path: tuple[str, ...], edge: Edge) -> list:
    """Return the leaf values of one declared path, preserving order."""
    if not path:
        return [value]
    head, rest = path[0], path[1:]
    if head == "[]":
        if type(value) is not list:
            _fail(f"invalid evidence list for {edge.name}")
        return [leaf for item in value for leaf in _walk(item, rest, edge)]
    if value is None and edge.nullable:
        return []
    if type(value) is not dict or head not in value:
        _fail(f"missing evidence reference field {edge.name}")
    return _walk(value[head], rest, edge)


def _edge_refs(edge: Edge, value: object) -> tuple:
    """Strictly extract one declared reference field, preserving slot order."""
    limit = _target_limit(edge)
    refs = []
    leaves = _walk(value, edge.path, edge)
    if edge.many:
        for leaf in leaves:
            if type(leaf) is not list or not edge.minimum <= len(leaf) <= edge.maximum:
                _fail(f"invalid evidence reference list {edge.name}")
            present = [_ref_value(edge, item, limit) for item in leaf
                       if item is not None or not edge.nullable]
            keys = [_ref_key(edge, item) for item in present]
            if len(set(keys)) != len(keys):
                _fail(f"duplicate evidence reference slot {edge.name}")
            if edge.order == "sorted_unique" and keys != sorted(keys):
                _fail(f"unordered evidence reference list {edge.name}")
            refs.extend(present)
        return tuple(refs)

    present = []
    for leaf in leaves:
        if leaf is None:
            if not edge.nullable:
                _fail(f"missing evidence reference {edge.name}")
        else:
            present.append(_ref_value(edge, leaf, limit))
    if "[]" in edge.path:
        keys = [_ref_key(edge, item) for item in present]
        if len(set(keys)) != len(keys):
            _fail(f"duplicate evidence reference slot {edge.name}")
    return tuple(present)


def references(source: str, value: object) -> tuple[tuple[Edge, tuple], ...]:
    """Extract every declared reference of `source`, strictly, in edge order."""
    if source not in _TYPES or type(value) is not dict:
        _fail("unregistered evidence source")
    return tuple((edge, _edge_refs(edge, value)) for edge in _EDGES_BY_SOURCE.get(source, ()))


def consume(source: str, value: object,
            handlers: Mapping[str, Callable[[tuple], None]]) -> bool:
    """Dispatch every edge of one record; return True when a deferred edge holds refs.

    An edge without a handler is accepted only when the registry marks its
    traversal as deferred (phase 4); otherwise it is an unconsumed edge.
    """
    declared = {edge.name for edge in _EDGES_BY_SOURCE.get(source, ())}
    if not set(handlers) <= declared:
        _fail("handler for an undeclared evidence edge")
    deferred = False
    for edge, refs in references(source, value):
        handler = handlers.get(edge.name)
        if handler is not None:
            if edge.verifier_deferred:
                _fail("deferred evidence edge has a handler")
            handler(refs)
        elif edge.verifier_deferred:
            deferred = deferred or bool(refs)
        else:
            _fail(f"unconsumed evidence edge {edge.name}")
    return deferred


def check_binding(edge: Edge, ref: object, raw: bytes) -> None:
    """Bind one reference to the exact retained bytes (Hfile / BlobRef / ArtifactRef)."""
    if type(raw) is not bytes or len(raw) > _target_limit(edge):
        _fail(f"evidence bytes exceed the limit of {edge.name}")
    if hashlib.sha256(raw).hexdigest() != _ref_key(edge, ref):
        _fail(f"evidence digest mismatch for {edge.name}")
    if edge.kind != "hfile" and ref["bytes"] != len(raw):
        _fail(f"evidence byte count mismatch for {edge.name}")


def decode_record(edge: Edge, ref: object, raw: bytes) -> tuple[str, dict]:
    """Bind, canonical-decode and type-dispatch one JSON target of `edge`."""
    check_binding(edge, ref, raw)
    if any(_TYPES[name].storage == "raw" for name in edge.targets):
        _fail("raw evidence target is not a JSON record")
    try:
        value = host_protocol.decode_json_document(raw, limit=_target_limit(edge))
        canonical = host_protocol.canonical_bytes(value) + b"\n"
    except ProtocolError:
        _fail(f"invalid evidence record encoding for {edge.name}")
    if canonical != raw or type(value) is not dict:
        _fail(f"evidence record is not canonical for {edge.name}")
    matches = [name for name in edge.targets if _matches(_TYPES[name], value)]
    if len(matches) != 1:
        _fail(f"evidence record type is unknown or ambiguous for {edge.name}")
    return matches[0], value


def _matches(record_type: RecordType, value: dict) -> bool:
    version = value.get("schema_version")
    return (type(version) is int and version == record_type.schema_version and
            (record_type.contract_id is None and "contract_id" not in value or
             value.get("contract_id") == record_type.contract_id) and
            record_type.discriminator <= value.keys())


def resolve(edge: Edge, ref: object, raw: bytes, context: Mapping[str, object]):
    """Resolve one reference through the validator registered for its target type."""
    if len(edge.targets) == 1 and _TYPES[edge.targets[0]].storage == "raw":
        check_binding(edge, ref, raw)
        return edge.targets[0], raw
    name, value = decode_record(edge, ref, raw)
    validator = VALIDATORS.get(name)
    if validator is None:
        _fail(f"no validator is registered for {name}")
    try:
        validator(value, context)
    except ProtocolError as error:
        raise HostPolicyError(f"invalid {name}: {error}") from None
    except KeyError:
        raise HostPolicyError(f"missing validation context for {name}") from None
    return name, value


# --------------------------------------------------------------------------
# Strict validators for confirmed schemas without an existing parser.

_TARGET_SNAPSHOT_FIELDS = frozenset({
    "target_id", "node", "parent", "peer", "peer_parent", "metadata_sha256",
})


def validate_target_snapshot(value: object) -> dict:
    """A2 TargetSnapshot: filesystem (node+parent+metadata) or non-filesystem (all null)."""
    if type(value) is not dict or value.keys() != _TARGET_SNAPSHOT_FIELDS:
        _fail("invalid target snapshot")
    host_policy._id(value["target_id"], "target snapshot id")
    nodes = [value[name] for name in ("node", "parent", "peer", "peer_parent")]
    for name, node in zip(("node", "parent", "peer", "peer_parent"), nodes):
        if node is not None:
            host_policy._validate_observed_node(node, f"target snapshot {name}")
    metadata = value["metadata_sha256"]
    if metadata is not None and not _digest(metadata):
        _fail("invalid target snapshot metadata reference")
    filesystem = nodes[0] is not None
    if (filesystem != (nodes[1] is not None) or filesystem != (metadata is not None) or
            (nodes[2] is None) != (nodes[3] is None) or
            (not filesystem and nodes[2] is not None)):
        _fail("target snapshot position set is inconsistent")
    return value


def _target_snapshots(value: object, label: str) -> list:
    if type(value) is not list or len(value) > 128:
        _fail(f"invalid {label} target snapshots")
    for item in value:
        validate_target_snapshot(item)
    ids = [item["target_id"] for item in value]
    if len(ids) != len(set(ids)):
        _fail(f"duplicate {label} target snapshot")
    return value


def _process_snapshot(value: object) -> tuple[int, tuple]:
    if type(value) is not dict or value.keys() != {"observed_at_ns", "members", "complete"}:
        _fail("invalid process snapshot")
    if (not _u64(value["observed_at_ns"]) or value["complete"] is not True or
            type(value["members"]) is not list or len(value["members"]) > 1024):
        _fail("incomplete process snapshot")
    try:
        members = tuple(host_protocol._decode_process_identity(item)
                        for item in value["members"])
    except ProtocolError:
        _fail("invalid process snapshot member")
    if len({item.pid for item in members}) != len(members):
        _fail("duplicate process snapshot member")
    return value["observed_at_ns"], members


def _socket_sample(value: object) -> dict:
    if type(value) is not dict or value.keys() != {
            "started_at_ns", "finished_at_ns", "pgid", "returncode", "pids", "status"}:
        _fail("invalid socket sample")
    pids = value["pids"]
    if (not _u64(value["started_at_ns"]) or not _u64(value["finished_at_ns"]) or
            value["finished_at_ns"] < value["started_at_ns"] or
            type(value["pgid"]) is not int or
            not 1 <= value["pgid"] <= host_protocol.MAX_PID or
            (value["returncode"] is not None and type(value["returncode"]) is not int) or
            type(pids) is not list or len(pids) > 1024 or
            any(type(pid) is not int or not 1 <= pid <= host_protocol.MAX_PID
                for pid in pids) or len(set(pids)) != len(pids) or
            value["status"] not in ("clear", "detected", "unknown") or
            (value["status"] == "clear" and (value["returncode"] != 1 or pids)) or
            (value["status"] == "detected" and (value["returncode"] != 0 or not pids))):
        _fail("invalid socket sample value")
    return value


def _blob(value: object, limit: int, label: str) -> dict:
    if (type(value) is not dict or value.keys() != {"sha256", "bytes"} or
            not _digest(value["sha256"]) or type(value["bytes"]) is not int or
            not 0 <= value["bytes"] <= limit):
        _fail(f"invalid {label} blob reference")
    return value


def validate_launch_audit(value: object, *, role: str) -> dict:
    """A5 LaunchAudit: each actor's own spawn attempts in ordinal order."""
    if (type(value) is not dict or value.keys() != {"entries", "fault_at_ns", "sealed_at_ns"} or
            type(value["entries"]) is not list or len(value["entries"]) > 128 or
            not _u64(value["sealed_at_ns"]) or
            (value["fault_at_ns"] is not None and not _u64(value["fault_at_ns"]))):
        _fail("invalid launch audit")
    previous = 0
    identities = set()
    for ordinal, entry in enumerate(value["entries"]):
        if (type(entry) is not dict or entry.keys() != {
                "ordinal", "role", "attempted_at_ns", "result", "identity", "argv_sha256"} or
                type(entry["ordinal"]) is not int or entry["ordinal"] != ordinal or
                entry["role"] != role or not _u64(entry["attempted_at_ns"]) or
                entry["attempted_at_ns"] < previous or
                entry["attempted_at_ns"] > value["sealed_at_ns"] or
                entry["result"] not in ("spawned", "spawn_failed") or
                (entry["result"] == "spawned") != (entry["identity"] is not None) or
                not _digest(entry["argv_sha256"])):
            _fail("invalid launch audit entry")
        previous = entry["attempted_at_ns"]
        if value["fault_at_ns"] is not None and previous > value["fault_at_ns"]:
            _fail("launch audit attempt follows the fault latch")
        if entry["identity"] is not None:
            try:
                identity = host_protocol._decode_process_identity(entry["identity"])
            except ProtocolError:
                _fail("invalid launch audit identity")
            key = (identity.pid, identity.started_at)
            if key in identities:
                _fail("duplicate launch audit identity")
            identities.add(key)
    if value["fault_at_ns"] is not None and value["fault_at_ns"] > value["sealed_at_ns"]:
        _fail("launch audit fault latch follows its seal")
    return value


def _session(value: dict, context: Mapping[str, object]) -> None:
    if (not _hex(value["run_id"], 32) or not _hex(value["nonce"], 64) or
            not _digest(value["request_sha256"])):
        _fail("invalid evidence session")
    for name in ("run_id", "nonce", "request_sha256"):
        if name in context and value[name] != context[name]:
            _fail("evidence session binding mismatch")


def _invocation_id(value: object, context: Mapping[str, object]) -> None:
    if not _hex(value, 8):
        _fail("invalid evidence invocation id")
    invocation = context.get("invocation")
    if invocation is not None and value != invocation[0]:
        _fail("evidence invocation binding mismatch")


def _auxiliary_list(value: object) -> None:
    if (type(value) is not list or len(value) > 1024 or
            any(not _digest(item) for item in value) or value != sorted(set(value))):
        _fail("invalid snapshot auxiliary list")


def _digest_list(value: object, maximum: int, label: str, *, minimum: int = 0) -> None:
    if (type(value) is not list or not minimum <= len(value) <= maximum or
            any(not _digest(item) for item in value) or len(set(value)) != len(value)):
        _fail(f"invalid {label} list")


def _record_size(value: dict, limit: int = _JSON_LIMIT) -> None:
    try:
        raw = host_protocol.canonical_bytes(value) + b"\n"
    except ProtocolError:
        _fail("evidence record encoding invalid")
    if len(raw) > limit:
        _fail("evidence record exceeds its size limit")


_INVOCATION_RECORD_FIELDS = frozenset({
    "schema_version", "qualification_context_sha256", "invocation_id", "test_id",
    "variant", "repetition", "scenario_sha256", "fixtures_sha256", "launch_sha256",
    "observer_ready_sha256", "running_sha256", "stopped_sha256", "controller_sha256",
    "cleanup_sha256", "supervisor_cleanup_sha256", "launch_audit", "supervisor_session",
    "driver", "socket_records", "observer_samples", "snapshot_auxiliary_sha256",
})


def validate_qualification_invocation_record(
    value: object, context: Mapping[str, object] = MappingProxyType({}),
) -> dict:
    """A5 QualificationInvocationRecord + A6 v2 snapshot_auxiliary_sha256 (C writer)."""
    if (type(value) is not dict or value.keys() != _INVOCATION_RECORD_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 2 or
            not _digest(value["qualification_context_sha256"])):
        _fail("invalid qualification invocation record")
    _record_size(value)
    _invocation_id(value["invocation_id"], context)
    host_policy._id(value["test_id"], "invocation test id")
    host_policy._id(value["variant"], "invocation variant")
    host_policy._u32(value["repetition"], "invocation repetition")
    tuple_value = (value["invocation_id"], value["test_id"], value["variant"],
                   value["repetition"])
    invocation = context.get("invocation", tuple_value)
    if tuple_value != invocation:
        _fail("invocation record does not match its catalog slot")
    if ("qualification_context_sha256" in context and
            value["qualification_context_sha256"] != context["qualification_context_sha256"]):
        _fail("invocation record context binding mismatch")
    singles = ("fixtures_sha256", "launch_sha256", "observer_ready_sha256",
               "running_sha256", "stopped_sha256", "controller_sha256", "cleanup_sha256",
               "supervisor_cleanup_sha256")
    if any(not _digest(value[name]) for name in singles):
        _fail("invalid invocation record reference")
    linked = [value[name] for name in singles]
    if value["scenario_sha256"] is not None:
        if not _digest(value["scenario_sha256"]):
            _fail("invalid invocation scenario reference")
        linked.append(value["scenario_sha256"])
    if len(set(linked)) != len(linked):
        _fail("invocation record reuses one record for two slots")
    validate_launch_audit(value["launch_audit"], role="observer")
    fault = value["test_id"] in host_probe.QUALIFICATION_FAULT_TESTS
    present = (value["scenario_sha256"] is not None,
               value["supervisor_session"] is not None, value["driver"] is not None)
    if present != (fault, fault, fault):
        _fail("invocation fault evidence set is inconsistent")
    if fault:
        host_policy._validate_aggregate_session(value["supervisor_session"])
        host_probe.validate_driver_observation(
            value["driver"], test_id=value["test_id"], variant=value["variant"])
    _digest_list(value["socket_records"], 128, "invocation socket records")
    _digest_list(value["observer_samples"], 1024, "invocation observer samples")
    _auxiliary_list(value["snapshot_auxiliary_sha256"])
    return value


def build_qualification_invocation_record(
    fields: Mapping[str, object], context: Mapping[str, object] = MappingProxyType({}),
) -> tuple[bytes, str]:
    """C QualificationInvocationRecord v2 Hfile, written once after cleanup.

    C socket records stay in catalog order as given; snapshot auxiliary Hfiles
    are stored ascending and unique. The record is strictly re-validated.
    """
    if not isinstance(fields, Mapping) or "schema_version" in fields:
        _fail("invalid qualification invocation record fields")
    value = {"schema_version": 2, **fields}
    auxiliary = value.get("snapshot_auxiliary_sha256")
    if type(auxiliary) in (list, tuple):
        if len(set(auxiliary)) != len(auxiliary):
            _fail("invalid snapshot auxiliary list")
        value["snapshot_auxiliary_sha256"] = sorted(auxiliary)
    validate_qualification_invocation_record(value, context)
    raw = host_protocol.canonical_bytes(value) + b"\n"
    return raw, hashlib.sha256(raw).hexdigest()


_SUPERVISOR_INVOCATION_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "input", "stdout", "stderr", "before", "after",
    "process_snapshots", "launch_audit", "socket_records", "cause", "trigger_at_ns",
    "stop_started_at_ns", "stop_finished_at_ns", "drain_finished_at_ns",
    "snapshot_auxiliary_sha256", "stop_snapshot_sha256", "group_ready_sha256",
})


def validate_supervisor_invocation_evidence(
    value: object, context: Mapping[str, object] = MappingProxyType({}),
) -> dict:
    """A5 SupervisorInvocationEvidence + A6 v2 fields (S writer)."""
    if (type(value) is not dict or value.keys() != _SUPERVISOR_INVOCATION_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 2 or
            value["contract_id"] != "qualification_private_evidence_v1"):
        _fail("invalid supervisor invocation evidence")
    _record_size(value)
    _session(value, context)
    _invocation_id(value["invocation_id"], context)
    invocation = context.get("invocation")
    stderr_limit = (host_protocol.MAX_OUTPUT if invocation is None or
                    invocation[1:3] == ("cancel_output", "stderr_limit") else 4095)
    _blob(value["input"], 65_536, "supervisor input")
    _blob(value["stdout"], host_protocol.MAX_OUTPUT, "supervisor stdout")
    _blob(value["stderr"], stderr_limit, "supervisor stderr")
    _target_snapshots(value["before"], "supervisor before")
    _target_snapshots(value["after"], "supervisor after")
    if type(value["process_snapshots"]) is not list or len(value["process_snapshots"]) > 128:
        _fail("invalid supervisor process snapshots")
    previous = 0
    for snapshot in value["process_snapshots"]:
        observed_at, _ = _process_snapshot(snapshot)
        if observed_at < previous:
            _fail("supervisor process snapshots are out of order")
        previous = observed_at
    validate_launch_audit(value["launch_audit"], role="probe")
    _digest_list(value["socket_records"], 128, "supervisor socket records")
    if value["cause"] is not None and value["cause"] not in host_protocol.FAILURE_CODES:
        _fail("invalid supervisor cause")
    times = (value["stop_started_at_ns"], value["stop_finished_at_ns"],
             value["drain_finished_at_ns"])
    trigger = value["trigger_at_ns"]
    if (any(not _u64(item) for item in times) or tuple(sorted(times)) != times or
            (trigger is not None and (not _u64(trigger) or trigger > times[0]))):
        _fail("supervisor stop timeline is invalid")
    if not host_probe.launch_audit_timeline_ok(
            value["launch_audit"], trigger_at_ns=trigger, stop_started_at_ns=times[0],
            drain_finished_at_ns=times[2]):
        _fail("supervisor launch audit is not ordered with its stop timeline")
    _auxiliary_list(value["snapshot_auxiliary_sha256"])
    group = value["group_ready_sha256"]
    if not _digest(value["stop_snapshot_sha256"]) or (group is not None and not _digest(group)):
        _fail("invalid supervisor stop/group reference")
    if invocation is not None and (group is not None) != (
            invocation[1:3] == ("pgid_stop", "group")):
        _fail("group-ready reference does not match the invocation recipe")
    return value


_SUPERVISOR_CLEANUP_FIELDS = frozenset({
    "schema_version", "run_id", "nonce", "request_sha256", "invocation_id",
    "cleanup_sha256", "observed_at_ns", "after", "socket_records", "process_snapshot",
    "layout_identity_sha256", "snapshot_auxiliary_sha256",
})


def validate_supervisor_cleanup_evidence(
    value: object, context: Mapping[str, object] = MappingProxyType({}),
) -> dict:
    """A5 SupervisorCleanupEvidence + A6 v2 snapshot_auxiliary_sha256 (S writer)."""
    if (type(value) is not dict or value.keys() != _SUPERVISOR_CLEANUP_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 2 or
            not _digest(value["cleanup_sha256"]) or not _u64(value["observed_at_ns"]) or
            not _digest(value["layout_identity_sha256"])):
        _fail("invalid supervisor cleanup evidence")
    _record_size(value)
    _session(value, context)
    _invocation_id(value["invocation_id"], context)
    _target_snapshots(value["after"], "supervisor cleanup")
    _digest_list(value["socket_records"], 128, "supervisor cleanup socket records")
    observed_at, _ = _process_snapshot(value["process_snapshot"])
    if observed_at > value["observed_at_ns"]:
        _fail("supervisor cleanup process snapshot is after the cleanup observation")
    _auxiliary_list(value["snapshot_auxiliary_sha256"])
    return value


def validate_controller_observation(
    value: object, context: Mapping[str, object] = MappingProxyType({}),
) -> dict:
    """A2 ControllerObservation (C writer, ≤4 MiB)."""
    if (type(value) is not dict or value.keys() != {
            "schema_version", "invocation_id", "before", "after", "samples",
            "process_snapshots"} or
            type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            type(value["samples"]) is not list or len(value["samples"]) > 1024 or
            type(value["process_snapshots"]) is not list or
            len(value["process_snapshots"]) > 128):
        _fail("invalid controller observation")
    _record_size(value, 4 << 20)
    _invocation_id(value["invocation_id"], context)
    _target_snapshots(value["before"], "controller before")
    _target_snapshots(value["after"], "controller after")
    previous = 0
    for sample in value["samples"]:
        _socket_sample(sample)
        if sample["started_at_ns"] < previous:
            _fail("controller samples overlap or are out of order")
        previous = sample["finished_at_ns"]
    previous = 0
    for snapshot in value["process_snapshots"]:
        observed_at, _ = _process_snapshot(snapshot)
        if observed_at < previous:
            _fail("controller process snapshots are out of order")
        previous = observed_at
    return value


def validate_cleanup_observation(
    value: object, context: Mapping[str, object] = MappingProxyType({}),
) -> dict:
    """A2 CleanupObservation (C writer)."""
    if (type(value) is not dict or value.keys() != {
            "schema_version", "invocation_id", "after", "layout_identity_sha256",
            "escrow_state"} or
            type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            not _digest(value["layout_identity_sha256"]) or
            value["escrow_state"] not in ("not_used", "held", "restored")):
        _fail("invalid cleanup observation")
    _record_size(value)
    _invocation_id(value["invocation_id"], context)
    _target_snapshots(value["after"], "cleanup")
    return value


_OBSERVER_SAMPLE_FIELDS = frozenset({
    "schema_version", "contract_id", "run_id", "nonce", "request_sha256",
    "invocation_id", "sample_index", "tool_sha256", "argv_sha256", "observer",
    "target_snapshot", "sample", "stdout", "stderr", "observer_reaped",
    "pipe_drain_complete",
})


def validate_observer_sample_evidence(
    value: object, context: Mapping[str, object] = MappingProxyType({}),
) -> dict:
    """A5 ObserverSampleEvidence v1 (C writer); complete evidence only."""
    if (type(value) is not dict or value.keys() != _OBSERVER_SAMPLE_FIELDS or
            type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            value["contract_id"] != "lsof_pgid_tcp_sampling_v1" or
            type(value["sample_index"]) is not int or
            not 0 <= value["sample_index"] <= 0xFFFFFFFF or
            not _digest(value["tool_sha256"]) or not _digest(value["argv_sha256"]) or
            value["observer_reaped"] is not True or value["pipe_drain_complete"] is not True):
        _fail("invalid observer sample evidence")
    _record_size(value)
    _session(value, context)
    if value["invocation_id"] != "observer-control":
        _invocation_id(value["invocation_id"], context)
    try:
        observer = host_protocol._decode_process_identity(value["observer"])
    except ProtocolError:
        _fail("invalid observer identity")
    target_at, members = _process_snapshot(value["target_snapshot"])
    sample = _socket_sample(value["sample"])
    stdout = _blob(value["stdout"], 65_535, "observer stdout")
    stderr = _blob(value["stderr"], 65_535, "observer stderr")
    if (observer.pid in {member.pid for member in members} or
            sample["started_at_ns"] < target_at or
            any(member.pgid != sample["pgid"] for member in members) or
            (sample["status"] != "unknown" and stderr["bytes"] != 0) or
            (sample["status"] == "clear" and stdout["bytes"] != 0) or
            (sample["status"] == "detected" and stdout["bytes"] == 0)):
        _fail("observer sample evidence is inconsistent")
    return value


# --------------------------------------------------------------------------
# Validator registry: type -> strict validator(value, context).

def _lazy_qualification():
    from . import host_qualification
    return host_qualification


def _scenario(value, context):
    raw = host_protocol.canonical_bytes(value) + b"\n"
    record = _lazy_qualification().validate_qualification_scenario_record(raw)
    invocation = context.get("invocation")
    if (invocation is not None and
            (record["invocation_id"], record["test_id"], record["variant"],
             record["repetition"]) != tuple(invocation)):
        _fail("scenario does not match its catalog slot")
    for name, key in (("qualification_context_sha256", "qualification_context_sha256"),
                      ("qualification_request_sha256", "request_sha256")):
        if key in context and record[name] != context[key]:
            _fail("scenario does not bind the aggregate context")


def _envelope(name: str, version: int):
    def validate(value, context):
        payload = host_boundary._probe_record_payload(
            value, run_id=context["run_id"], nonce=context["nonce"],
            request_sha256=context["request_sha256"],
            invocation_id=context["invocation"][0], schema_version=version)
        if name == "stopped" and ("evidence_sha256" not in payload or
                                  not _digest(payload["evidence_sha256"])):
            _fail("stopped v2 lacks its supervisor evidence reference")
        host_boundary._validate_probe_payload(name, payload, phase="qualification")
        if name == "fixtures":
            _target_snapshots(payload["before"], "fixtures")
        _record_size(value)
    return validate


def _group_ready(value, context):
    _lazy_qualification()._validate_group_ready(value, **context["group_ready"])


def _stop_snapshot(value, context):
    host_probe.validate_stop_snapshot_evidence(
        value, stop=context["stop"], expected=dict(context["stop_expected"]))


def _directory(value, context):
    host_probe.validate_directory_entries_evidence(
        value, metadata=context["metadata"], metadata_sha256=context["metadata_sha256"])


def _content(value, context):
    host_probe.validate_snapshot_content_evidence(
        value, metadata=context["metadata"], metadata_sha256=context["metadata_sha256"],
        raw_content=context["raw_content"], expected_content=context["expected_content"])


def _socket(value, context):
    # The reserved observer-control ID is accepted only inside the v2 control
    # closure context (A6 §1.4); ordinary records keep the 8-hex invocation ID.
    host_probe._validate_socket_evidence_record(
        value, require_complete=True,
        allow_observer_control=context.get("observer_control") is True)
    _session(value, context)
    if value["invocation_id"] != "observer-control":
        _invocation_id(value["invocation_id"], context)
    if "observer" in context and value["observer"] != context["observer"]:
        _fail("socket evidence actor mismatch")


def _observer_control(value, context):
    closure = context.get("closure")
    if closure is None:
        host_probe.validate_observer_control_evidence(value)
    else:
        host_probe.validate_observer_control_closure(value, **closure)


def _detail(value, context):
    host_probe.validate_probe_detail(value, phase="qualification",
                                     invocation=tuple(context["invocation"]))


VALIDATORS: Mapping[str, Callable[[dict, Mapping[str, object]], object]] = MappingProxyType({
    "ReviewEvidence": lambda value, _ctx: host_policy.validate_review_evidence(value),
    "OperationContext": lambda value, _ctx: host_policy.validate_operation_context(value),
    "ProbeReceipt": lambda value, ctx: host_policy.validate_probe_receipt_v2(
        value, expected_result_ids=ctx["expected_ids"]),
    "ProbeObservations": lambda value, ctx: host_policy._validate_probe_observations_container(
        value, expected_result_ids=ctx["expected_ids"]),
    "ObservationBundle": lambda value, _ctx: host_policy.validate_observation_bundle(value),
    "QualificationCompletion": lambda value, _ctx:
        host_policy._validate_qualification_completion(value),
    "QualificationSuiteCleanup": lambda value, _ctx:
        host_policy._validate_qualification_suite_cleanup(value),
    "ObserverControlEvidence": _observer_control,
    "ObserverControlTrial": lambda value, _ctx: host_probe.validate_observer_control_trial(value),
    "Detail": _detail,
    "QualificationScenarioRecord": _scenario,
    "QualificationInvocationRecord": validate_qualification_invocation_record,
    "FixturesRecord": _envelope("fixtures", 1),
    "LaunchRecord": _envelope("launch", 1),
    "ObserverReadyRecord": _envelope("observer-ready", 1),
    "RunningRecord": _envelope("running", 1),
    "StoppedRecord": _envelope("stopped", 2),
    "ControllerRecord": _envelope("controller", 1),
    "CleanupRecord": _envelope("cleanup", 1),
    "ControllerObservation": validate_controller_observation,
    "CleanupObservation": validate_cleanup_observation,
    "SupervisorInvocationEvidence": validate_supervisor_invocation_evidence,
    "SupervisorCleanupEvidence": validate_supervisor_cleanup_evidence,
    "GroupReadyRecord": _group_ready,
    "SocketEvidenceRecord": _socket,
    "ObserverSampleEvidence": validate_observer_sample_evidence,
    "MetadataRecord": lambda value, _ctx: host_probe.validate_metadata_record(value),
    "NativeMetadataRecord": lambda value, _ctx:
        host_probe.validate_native_metadata_record(value),
    "DirectoryEntriesEvidence": _directory,
    "SnapshotContentEvidence": _content,
    "StopSnapshotEvidence": _stop_snapshot,
})


# --------------------------------------------------------------------------
# Recipe preflight.

def registry_shape_errors() -> tuple[str, ...]:
    """Reject inconsistent schema and edge declarations before qualification."""
    errors = []
    seen_types = set()
    seen_types = set()
    for record_type in _TYPE_DEFINITIONS:
        if type(record_type.name) is not str or not record_type.name:
            errors.append("invalid_record_type_name")
            continue
        if record_type.name in seen_types:
            errors.append(f"duplicate_record_type:{record_type.name}")
        seen_types.add(record_type.name)
        valid_embeds = (type(record_type.embeds) is tuple and
                        all(type(name) is str and name
                            for name in record_type.embeds))
        if (type(record_type.storage) is not str or
                record_type.storage not in ("artifact", "blob", "embedded", "hfile", "raw") or
                (record_type.schema_version is not None and
                 (type(record_type.schema_version) is not int or
                  record_type.schema_version < 1)) or
                type(record_type.limit) is not int or record_type.limit < 0 or
                not isinstance(record_type.producers, Mapping) or
                not record_type.producers or
                not set(record_type.producers) <= {"C", "S", "review"} or
                any(value is not None and
                    (type(value) is not str or not value)
                    for value in record_type.producers.values()) or
                type(record_type.discriminator) is not frozenset or
                any(type(key) is not str or not key
                    for key in record_type.discriminator) or
                not valid_embeds or
                type(record_type.comparisons) is not tuple or
                any(type(name) is not str or not name for name in record_type.comparisons) or
                (record_type.contract_id is not None and
                 (type(record_type.contract_id) is not str or
                  not record_type.contract_id))):
            errors.append(f"invalid_record_type:{record_type.name}")
        if valid_embeds:
            if len(set(record_type.embeds)) != len(record_type.embeds):
                errors.append(f"duplicate_embedded_type:{record_type.name}")
            errors.extend(f"undefined_embedded:{record_type.name}:{name}"
                          for name in record_type.embeds if name not in _TYPES)
        if (record_type.storage not in ("raw", "embedded") and
                record_type.name not in VALIDATORS):
            errors.append(f"validator_missing:{record_type.name}")

    seen_edges = set()
    for edge in _EDGES:
        if type(edge.name) is not str or not edge.name:
            errors.append("invalid_edge_name")
            continue
        if edge.name in seen_edges:
            errors.append(f"duplicate_edge:{edge.name}")
        seen_edges.add(edge.name)
        if (type(edge.source) is not str or edge.source not in _TYPES or
                type(edge.path) is not tuple or not edge.path or
                any(type(part) is not str or not part for part in edge.path) or
                edge.name != f"{edge.source}.{'.'.join(edge.path)}" or
                type(edge.kind) is not str or
                edge.kind not in ("artifact_ref", "blob_ref", "hfile") or
                type(edge.targets) is not tuple or not edge.targets or
                any(type(target) is not str or not target for target in edge.targets) or
                len(set(edge.targets)) != len(edge.targets) or
                type(edge.actor) is not str or not edge.actor or
                type(edge.order) is not str or
                edge.order not in ("one", "given", "unique", "sorted_unique") or
                type(edge.many) is not bool or type(edge.nullable) is not bool or
                type(edge.verifier_deferred) is not bool or
                (edge.condition is not None and
                 edge.condition not in ("fault", "ordinary", "group", "network"))):
            errors.append(f"invalid_edge:{edge.name}")
            continue
        actors = edge.actor.split("|")
        actor_set = set(actors)
        if (len(actors) != len(actor_set) or
                any(actor not in ("C", "S", "review") for actor in actors)):
            errors.append(f"invalid_edge_actor:{edge.name}")
        if (type(edge.minimum) is not int or type(edge.maximum) is not int or
                edge.minimum < 0 or edge.maximum < edge.minimum or
                (edge.many and
                 (edge.maximum < 1 or edge.order == "one")) or
                (not edge.many and
                 (edge.minimum != 0 or edge.maximum != 1 or edge.order != "one"))):
            errors.append(f"invalid_edge_cardinality:{edge.name}")
        for target in edge.targets:
            if target not in _TYPES:
                errors.append(f"undefined_target:{edge.name}:{target}")
            elif not actor_set <= set(_TYPES[target].producers):
                errors.append(f"undefined_actor:{edge.name}:{target}")
    return tuple(errors)


def _conditions(invocation: object) -> frozenset[str]:
    if (type(invocation) is not tuple or len(invocation) != 4 or
            not _hex(invocation[0], 8) or type(invocation[1]) is not str or
            type(invocation[2]) is not str):
        raise ProtocolError("qualification evidence shape is undefined", "contract_unsupported")
    _, test_id, variant, _ = invocation
    if test_id not in host_policy._QUALIFICATION_IDS:
        raise ProtocolError("qualification evidence shape is undefined", "contract_unsupported")
    if test_id in host_probe.QUALIFICATION_FAULT_TESTS:
        try:
            host_probe.driver_observation_target(test_id, variant)
        except HostPolicyError:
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
    required = {("QualificationCompletion", "C")}
    pending = ["QualificationCompletion"]
    seen = set()
    while pending:
        source = pending.pop()
        if source in seen:
            continue
        seen.add(source)
        for embedded in _TYPES[source].embeds:
            required.update((embedded, actor) for actor in _TYPES[embedded].producers)
            pending.append(embedded)
        for edge in _EDGES_BY_SOURCE.get(source, ()):
            if edge.condition is not None and edge.condition not in conditions:
                continue
            for target in edge.targets:
                for actor in edge.actor.split("|"):
                    required.add((target, actor))
                pending.append(target)
    return frozenset(required)


def require_catalog_evidence_contract(catalog: object) -> None:
    """Reject before any probe root/S/P spawn when the evidence contract is not closed."""
    errors = registry_shape_errors()
    if errors:
        error = ProtocolError("qualification evidence registry is undefined",
                              "contract_unsupported")
        error.private_reason = "evidence_shape_undefined"
        error.unsupported_evidence = errors
        raise error
    missing = tuple(sorted(
        f"{name}:{actor}:{_TYPES[name].producers[actor]}"
        for name, actor in required_producers(catalog)
        if _TYPES[name].producers[actor] is not None
    ))
    if missing:
        error = ProtocolError("qualification evidence producers are unsupported",
                              "contract_unsupported")
        error.private_reason = "evidence_producer_unsupported"
        error.unsupported_evidence = missing
        raise error


# --------------------------------------------------------------------------
# Snapshot chain: TargetSnapshot -> metadata -> native, writer auxiliary list.

def _snapshot_moment(edge: Edge) -> str:
    if edge.path[-1] != "metadata_sha256":
        _fail("not a snapshot metadata edge")
    if edge.source in ("CleanupObservation", "SupervisorCleanupEvidence"):
        return "cleanup"
    return "before" if "before" in edge.path else "after"


def validate_qualification_snapshot_chain(
    snapshot_sources: object, auxiliary_source: object, metadata_hfiles: object,
    native_hfiles: object, auxiliary_hfiles: object, *, run_id: str, nonce: str,
    request_sha256: str, invocation_id: str, observer: str, raw_contents: object,
    expected_contents: object,
) -> None:
    """Resolve one writer's snapshot metadata, native and auxiliary edges.

    `snapshot_sources` are parsed (type name, record) pairs whose declared
    TargetSnapshot metadata edges belong to this writer; `auxiliary_source` is
    the parsed record holding that writer's snapshot_auxiliary_sha256.
    """
    actor = ({"controller": "C", "supervisor": "S"}.get(observer)
             if type(observer) is str else None)
    if (actor is None or type(snapshot_sources) is not list or not snapshot_sources or
            type(auxiliary_source) is not tuple or len(auxiliary_source) != 2 or
            type(auxiliary_source[0]) is not str or
            type(metadata_hfiles) is not dict or type(native_hfiles) is not dict or
            type(auxiliary_hfiles) is not dict):
        _fail("invalid qualification snapshot chain")
    _session({"run_id": run_id, "nonce": nonce, "request_sha256": request_sha256}, {})
    _invocation_id(invocation_id, {})
    allowed_sources = {
        "QualificationInvocationRecord": {"FixturesRecord", "ControllerObservation",
                                           "CleanupObservation"},
        "SupervisorInvocationEvidence": {"SupervisorInvocationEvidence"},
        "SupervisorCleanupEvidence": {"SupervisorCleanupEvidence"},
    }
    source_types = allowed_sources.get(auxiliary_source[0])
    if source_types is None:
        _fail("invalid snapshot auxiliary source")
    auxiliary_name = f"{auxiliary_source[0]}.snapshot_auxiliary_sha256"
    auxiliary_edge = _EDGES_BY_NAME.get(auxiliary_name)
    if auxiliary_edge is None or auxiliary_edge.actor != actor:
        _fail("snapshot auxiliary source is not this writer's record")
    auxiliary = _edge_refs(auxiliary_edge, auxiliary_source[1])
    native_edge = _EDGES_BY_NAME["MetadataRecord.native_metadata_sha256"]
    slots = []
    moments = []
    for item in snapshot_sources:
        if type(item) is not tuple or len(item) != 2:
            _fail("invalid qualification snapshot source")
        source, value = item
        if type(source) is not str or source not in source_types:
            _fail("snapshot source does not belong to auxiliary writer")
        if source == auxiliary_source[0] and value != auxiliary_source[1]:
            _fail("snapshot source and auxiliary source differ")
        edges = [edge for edge in _EDGES_BY_SOURCE.get(source, ())
                 if edge.path[-1] == "metadata_sha256"]
        if not edges:
            _fail("snapshot source has no metadata edges")
        for edge in edges:
            if edge.actor != actor:
                _fail("snapshot metadata edge belongs to another writer")
            _edge_refs(edge, value)
            moment = _snapshot_moment(edge)
            if moment not in moments:
                moments.append(moment)
            for snapshot in _walk(value, edge.path[:-2], edge)[0]:
                slots.append((edge, moment, validate_target_snapshot(snapshot)))
    metadata_slots = []
    seen = set()
    used_metadata = set()
    used_native = set()
    total = 0
    for edge, moment, snapshot in slots:
        if (moment, snapshot["target_id"]) in seen:
            _fail("duplicate qualification snapshot slot")
        seen.add((moment, snapshot["target_id"]))
        digest = snapshot["metadata_sha256"]
        if digest is None:
            continue
        if digest not in metadata_hfiles:
            _fail("qualification snapshot metadata is missing")
        raw = metadata_hfiles[digest]
        name, metadata = decode_record(edge, digest, raw)
        if name != "MetadataRecord":
            _fail("qualification snapshot metadata has the wrong type")
        total += len(raw)
        parsed = host_probe.validate_metadata_record(metadata)
        observed = {node["position"]: host_probe._thaw_json(node["observed"])
                    for node in parsed.nodes}
        if parsed.target_id != snapshot["target_id"] or any(
                snapshot[position] != observed.get(position)
                for position in ("node", "parent", "peer", "peer_parent")):
            _fail("qualification snapshot metadata does not match its TargetSnapshot")
        native_refs = _edge_refs(native_edge, metadata)
        if not set(native_refs) <= native_hfiles.keys():
            _fail("qualification native metadata is missing")
        for ref in native_refs:
            check_binding(native_edge, ref, native_hfiles[ref])
            total += len(native_hfiles[ref])
        host_probe.resolve_native_metadata_records(
            metadata, {ref: native_hfiles[ref] for ref in native_refs},
            invocation_id=invocation_id, observer=observer, moment=moment)
        used_metadata.add(digest)
        used_native.update(native_refs)
        metadata_slots.append((moment, metadata))
    if (used_metadata != set(metadata_hfiles) or used_native != set(native_hfiles) or
            total + sum(map(len, auxiliary_hfiles.values())) > _MODE_DETAIL_LIMIT):
        _fail("qualification snapshot chain has orphan or excess records")
    for digest in auxiliary:
        if digest not in auxiliary_hfiles:
            _fail("qualification snapshot auxiliary is missing")
        decode_record(auxiliary_edge, digest, auxiliary_hfiles[digest])
    host_probe.validate_snapshot_auxiliary(
        list(auxiliary), auxiliary_hfiles, snapshots=metadata_slots, run_id=run_id,
        nonce=nonce, request_sha256=request_sha256, invocation_id=invocation_id,
        observer=observer, moments=tuple(moments), raw_contents=raw_contents,
        expected_contents=expected_contents)
