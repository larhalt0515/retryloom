"""Typed evidence/reference registry: edges, strict validators and preflight."""
import copy
from dataclasses import replace
import hashlib

import pytest

from retryloom.replay import host_evidence, host_policy, host_probe, host_qualification as hq
from retryloom.replay.host_protocol import ProtocolError, canonical_bytes

HostPolicyError = host_policy.HostPolicyError


def _d(index):
    return f"{index:064x}"


def _identity(pid):
    return {"pid": pid, "ppid": 1, "pgid": pid, "started_at": [1, 0]}


def _audit(role, entries=1):
    return {
        "entries": [{
            "ordinal": index, "role": role, "attempted_at_ns": 5 + index,
            "result": "spawned", "identity": _identity(70 + index),
            "argv_sha256": _d(40 + index),
        } for index in range(entries)],
        "fault_at_ns": None, "sealed_at_ns": 99,
    }


def _invocation(**changes):
    value = {
        "schema_version": 2, "qualification_context_sha256": _d(1),
        "invocation_id": "00000000", "test_id": "external_read", "variant": "standard",
        "repetition": 1, "scenario_sha256": None, "fixtures_sha256": _d(2),
        "launch_sha256": _d(3), "observer_ready_sha256": _d(4), "running_sha256": _d(5),
        "stopped_sha256": _d(6), "controller_sha256": _d(7), "cleanup_sha256": _d(8),
        "supervisor_cleanup_sha256": _d(9), "launch_audit": _audit("observer"),
        "supervisor_session": None, "driver": None, "socket_records": [],
        "observer_samples": [_d(11)], "snapshot_auxiliary_sha256": [_d(12), _d(13)],
    }
    value.update(changes)
    return value


def _supervisor_invocation(**changes):
    empty = {"sha256": hashlib.sha256(b"").hexdigest(), "bytes": 0}
    value = {
        "schema_version": 2, "contract_id": "qualification_private_evidence_v1",
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
        "invocation_id": "00000000", "input": {"sha256": _d(20), "bytes": 4},
        "stdout": empty, "stderr": empty, "before": [], "after": [],
        "process_snapshots": [], "socket_records": [],
        # The probe audit is sealed only after the drain (A6 §4.4).
        "launch_audit": {**_audit("probe"), "sealed_at_ns": 102},
        "cause": None, "trigger_at_ns": None, "stop_started_at_ns": 100,
        "stop_finished_at_ns": 101, "drain_finished_at_ns": 102,
        "snapshot_auxiliary_sha256": [], "stop_snapshot_sha256": _d(21),
        "group_ready_sha256": None,
    }
    value.update(changes)
    return value


def test_registry_is_closed_and_every_json_type_has_a_validator():
    assert host_probe.registry_shape_errors() == ()
    names = [edge.name for edge in host_probe.EDGES]
    assert len(names) == len(set(names))
    for edge in host_probe.EDGES:
        for target in edge.targets:
            record_type = host_probe.RECORD_TYPES[target]
            assert record_type.storage == "raw" or target in host_probe.VALIDATORS
            assert set(edge.actor.split("|")) <= set(record_type.producers)


def test_references_enforce_slot_cardinality_order_and_type():
    refs = dict((edge.name, refs) for edge, refs in
                host_probe.references("QualificationInvocationRecord", _invocation()))
    assert refs["QualificationInvocationRecord.scenario_sha256"] == ()
    assert refs["QualificationInvocationRecord.snapshot_auxiliary_sha256"] == (_d(12), _d(13))
    for change in (
        {"snapshot_auxiliary_sha256": [_d(13), _d(12)]},
        {"snapshot_auxiliary_sha256": [_d(12), _d(12)]},
        {"observer_samples": [_d(11), _d(11)]},
        {"fixtures_sha256": None},
        {"fixtures_sha256": True},
        {"socket_records": [_d(1)] * 129},
        {"socket_records": [_d(2), _d(1), _d(2)]},
    ):
        with pytest.raises(HostPolicyError):
            host_probe.references("QualificationInvocationRecord", _invocation(**change))
    bundle = {"observations": [
        {"detail_sha256": _d(20)}, {"detail_sha256": _d(21)}]}
    bundle_refs = dict((edge.name, values) for edge, values in
                       host_probe.references("ObservationBundle", bundle))
    detail_edge = "ObservationBundle.observations.[].detail_sha256"
    assert bundle_refs[detail_edge] == (_d(20), _d(21))
    with pytest.raises(HostPolicyError):
        host_probe.references("ObservationBundle", {"observations": [
            {"detail_sha256": _d(20)}, {"detail_sha256": _d(21)},
            {"detail_sha256": _d(20)}]})
    missing = _invocation()
    del missing["launch_sha256"]
    with pytest.raises(HostPolicyError):
        host_probe.references("QualificationInvocationRecord", missing)
    completion_ref = {"sha256": _d(1), "bytes": -1}
    with pytest.raises(HostPolicyError):
        host_probe.references("QualificationCompletion", {
            "receipt": completion_ref, "observations": completion_ref,
            "suite_cleanup": completion_ref,
            "aggregate_session": {"c_to_s": completion_ref, "s_to_c": completion_ref},
            "observer_control_sha256": _d(2),
        })


def test_consume_requires_handlers_for_deferred_edges_and_dispatches_all():
    cleanup = {"cleanup_sha256": [_d(1)], "invocation_evidence_sha256": [_d(2)]}
    seen = []
    cleanup_handlers = {
        "QualificationSuiteCleanup.cleanup_sha256":
            lambda refs: seen.append(("cleanup", refs)),
        "QualificationSuiteCleanup.invocation_evidence_sha256":
            lambda refs: seen.append(("invocations", refs)),
    }
    host_probe.consume("QualificationSuiteCleanup", cleanup, cleanup_handlers)
    assert seen == [("cleanup", (_d(1),)), ("invocations", (_d(2),))]

    seen.clear()
    host_probe.consume(
        "QualificationSuiteCleanup",
        {"cleanup_sha256": [], "invocation_evidence_sha256": []},
        cleanup_handlers)
    assert seen == [("cleanup", ()), ("invocations", ())]

    detail = {
        "qualification_scenario_sha256": None,
        "auxiliary_sha256": [_d(3), _d(4), _d(5)],
    }
    with pytest.raises(HostPolicyError, match="unconsumed evidence edge"):
        host_probe.consume("Detail", detail, {})
    with pytest.raises(HostPolicyError, match="undeclared evidence edge"):
        host_probe.consume("Detail", detail, {"Detail.unknown": lambda refs: None})

    seen.clear()
    host_probe.consume("Detail", detail, {
        "Detail.qualification_scenario_sha256":
            lambda refs: seen.append(("scenario", refs)),
        "Detail.auxiliary_sha256": lambda refs: seen.append(("auxiliary", refs)),
    })
    assert seen == [("scenario", ()), ("auxiliary", (_d(3), _d(4), _d(5)))]


def test_typed_dispatch_binds_bytes_and_rejects_unknown_or_old_schema():
    edge = next(item for item in host_probe.EDGES if item.name == "Detail.auxiliary_sha256")
    raw = canonical_bytes(_invocation()) + b"\n"
    digest = hashlib.sha256(raw).hexdigest()
    name, value = host_probe.resolve(edge, digest, raw, {
        "invocation": ("00000000", "external_read", "standard", 1)})
    assert name == "QualificationInvocationRecord" and value == _invocation()
    with pytest.raises(HostPolicyError, match="digest mismatch"):
        host_probe.resolve(edge, _d(1), raw, {})
    old = canonical_bytes(_invocation(schema_version=1)) + b"\n"
    with pytest.raises(HostPolicyError, match="unknown or ambiguous"):
        host_probe.resolve(edge, hashlib.sha256(old).hexdigest(), old, {})
    noncanonical = raw[:-1] + b" \n"
    with pytest.raises(HostPolicyError):
        host_probe.resolve(edge, hashlib.sha256(noncanonical).hexdigest(), noncanonical, {})
    with pytest.raises(HostPolicyError, match="invocation binding mismatch"):
        host_probe.resolve(edge, digest, raw, {
            "invocation": ("00000001", "external_read", "standard", 1)})


def test_invocation_record_v2_strict_negatives():
    host_probe.validate_qualification_invocation_record(_invocation())
    for change in (
        {"schema_version": True},
        {"launch_sha256": _d(2)},
        {"scenario_sha256": _d(30)},
        {"launch_audit": _audit("probe")},
        {"snapshot_auxiliary_sha256": [_d(13), _d(12)]},
        {"test_id": "pgid_stop", "variant": "group"},
    ):
        with pytest.raises(HostPolicyError):
            host_probe.validate_qualification_invocation_record(_invocation(**change))
    extra = _invocation()
    extra["unexpected"] = None
    with pytest.raises(HostPolicyError):
        host_probe.validate_qualification_invocation_record(extra)


def test_supervisor_invocation_v2_binds_actor_session_recipe_and_timeline():
    group = ("00000000", "pgid_stop", "group", 1)
    host_probe.validate_supervisor_invocation_evidence(_supervisor_invocation())
    host_probe.validate_supervisor_invocation_evidence(
        _supervisor_invocation(group_ready_sha256=_d(22)), {"invocation": group})
    for value, context in (
        (_supervisor_invocation(), {"invocation": group}),
        (_supervisor_invocation(schema_version=1), {}),
        (_supervisor_invocation(launch_audit=_audit("observer")), {}),
        (_supervisor_invocation(stop_finished_at_ns=99), {}),
        (_supervisor_invocation(trigger_at_ns=101), {}),
        (_supervisor_invocation(), {"nonce": "4" * 64}),
        (_supervisor_invocation(stderr={"sha256": _d(1), "bytes": 4096}),
         {"invocation": ("00000000", "external_read", "standard", 1)}),
    ):
        with pytest.raises(HostPolicyError):
            host_probe.validate_supervisor_invocation_evidence(value, context)


def test_target_snapshot_and_launch_audit_reject_inconsistent_shapes():
    node = {"kind": "file", "bytes_sha256": _d(1),
            "identity": {"device": 1, "inode": 2, "owner": 3, "group": 4, "mode": 0o600}}
    parent = {"kind": "directory", "bytes_sha256": None,
              "identity": {"device": 1, "inode": 3, "owner": 3, "group": 4, "mode": 0o700}}
    snapshot = {"target_id": "fixture", "node": node, "parent": parent, "peer": None,
                "peer_parent": None, "metadata_sha256": _d(2)}
    host_probe.validate_target_snapshot(snapshot)
    host_probe.validate_target_snapshot(dict(
        snapshot, node=None, parent=None, metadata_sha256=None))
    for change in ({"parent": None}, {"metadata_sha256": None}, {"peer": node},
                   {"node": None, "parent": None}):
        with pytest.raises(HostPolicyError):
            host_probe.validate_target_snapshot(dict(snapshot, **change))
    audit = _audit("observer", entries=2)
    audit["entries"][1]["identity"] = copy.deepcopy(audit["entries"][0]["identity"])
    with pytest.raises(HostPolicyError):
        host_probe.validate_launch_audit(audit, role="observer")
    audit = _audit("observer")
    audit["entries"][0]["result"] = "spawn_failed"
    with pytest.raises(HostPolicyError):
        host_probe.validate_launch_audit(audit, role="observer")


def test_preflight_rejects_unsupported_producers_and_undefined_shapes():
    catalog = hq.qualification_catalog("check")
    with pytest.raises(ProtocolError) as error:
        host_evidence.require_catalog_evidence_contract(catalog)
    assert error.value.code == "contract_unsupported"
    assert error.value.private_reason == "evidence_producer_unsupported"
    missing = error.value.unsupported_evidence
    assert "QualificationInvocationRecord:C:c_s_v2_producer_unimplemented" in missing
    assert "SocketEvidenceRecord:S:c_s_v2_producer_unimplemented" in missing
    assert "ObserverControlEvidence:C:observer_control_helper_unimplemented" in missing
    assert not any(item.startswith(("FixturesRecord:", "GroupReadyRecord:"))
                   for item in missing)
    with pytest.raises(ProtocolError) as provider:
        host_evidence.require_catalog_evidence_contract(hq.qualification_catalog("provider"))
    assert not any(item.startswith("SocketEvidenceRecord:S")
                   for item in provider.value.unsupported_evidence)
    for bad in ((), (("00000000", "unknown_test", "standard", 1),),
                (("00000000", "pgid_stop", "unknown", 1),),
                (("00000000", "protected_entries", "standard", 1),)):
        with pytest.raises(ProtocolError) as shape:
            host_evidence.require_catalog_evidence_contract(bad)
        assert shape.value.code == "contract_unsupported"


def test_qualification_preflight_consults_registry_after_recipe_precedence(monkeypatch):
    registry = type("Registry", (), {"catalog": hq.qualification_catalog("provider")})()
    with pytest.raises(ProtocolError) as recipe:
        hq._require_supported_catalog(registry)
    assert recipe.value.private_reason == "recipe_unversioned"
    monkeypatch.setattr(hq, "_unsupported_catalog_reason", lambda _catalog: None)
    with pytest.raises(ProtocolError) as evidence:
        hq._require_supported_catalog(registry)
    assert evidence.value.code == "contract_unsupported"
    assert evidence.value.private_reason == "evidence_producer_unsupported"


def test_registry_shape_rejects_duplicate_types_and_invalid_edges(monkeypatch):
    definitions = host_probe._TYPE_DEFINITIONS
    edges = host_probe.EDGES
    assert host_probe.registry_shape_errors() == ()

    monkeypatch.setattr(host_probe, "_TYPE_DEFINITIONS", definitions + (definitions[0],))
    assert "duplicate_record_type:ReviewEvidence" in host_probe.registry_shape_errors()

    for changes in (
        {"storage": "unknown"},
        {"schema_version": 0},
        {"producers": {"unknown": None}},
        {"contract_id": ""},
        {"embeds": ([],)},
    ):
        monkeypatch.setattr(host_probe, "_TYPE_DEFINITIONS",
            (replace(definitions[0], **changes), *definitions[1:]))
        assert "invalid_record_type:ReviewEvidence" in host_probe.registry_shape_errors()

    monkeypatch.setattr(host_probe, "_TYPE_DEFINITIONS", definitions)
    invalid_cardinality = replace(
        edges[0], many=True, minimum=2, maximum=1, order="given")
    for edge, error_prefix in (
        (replace(edges[0], kind="unknown"), "invalid_edge:"),
        (replace(edges[0], order="unknown"), "invalid_edge:"),
        (invalid_cardinality, "invalid_edge_cardinality:"),
        (replace(edges[0], actor="unknown"), "invalid_edge_actor:"),
    ):
        monkeypatch.setattr(host_probe, "_EDGES", (edge, *edges[1:]))
        assert any(error.startswith(error_prefix)
                   for error in host_probe.registry_shape_errors())
