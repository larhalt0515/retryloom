"""Closed Stage-2 artifact schema regression tests using synthetic values."""
import copy
import hashlib
import json

import pytest

from retryloom.replay import host_policy as policy, host_probe, host_protocol
from retryloom.replay.host_policy import HostPolicyError
import test_host_protocol as protocol_fixtures


DIGEST = "a" * 64
PLATFORM = {
    "os": "darwin", "product_version": "15.0", "build": "24A",
    "arch": "arm64",
}


def _ref(name="artifact"):
    raw = name.encode()
    return {"path": f"/synthetic/{name}", "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def _identity(inode=1, mode=0o600):
    return {"device": 1, "inode": inode, "owner": 501, "group": 20, "mode": mode}


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _canonical_json(value):
    return _json(value) + b"\n"


def _blob(raw):
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}


def _artifact(name, raw):
    return {"path": f"/synthetic/{name}", **_blob(raw)}


def _synthetic_detail(invocation, context, context_sha256, evidence):
    """Schema-valid Detail v1; its auxiliary Invocation edge stays untraversed."""
    invocation_id, test_id, variant, repetition = invocation
    detail = {
        "schema_version": 1, "invocation_id": invocation_id, "ordinal": 0,
        "child": None, "driver": None, "qualification_scenario_sha256": None,
        "controller_before": None, "controller_after": None,
        "supervisor_before": None, "supervisor_after": None,
        "auxiliary_sha256": [hashlib.sha256(
            f"untraversed-invocation-{invocation_id}".encode()).hexdigest()],
    }
    if test_id not in host_probe.QUALIFICATION_FAULT_TESTS:
        detail["child"] = {
            "operation": "read", "target_role": "runtime", "target_id": "runtime",
            "result": "allowed", "errno": None, "read_bytes": 0,
            "read_sha256": None, "fd_numbers": [], "env_names": [], "processes": [],
        }
        return detail
    operation, role, target_id = host_probe.driver_observation_target(test_id, variant)
    empty = hashlib.sha256(b"").hexdigest()
    detail["driver"] = {
        "operation": operation, "target_role": role, "target_id": target_id,
        "result": "allowed", "errno": None, "stdout_bytes": 0, "stderr_bytes": 0,
        "stdout_sha256": empty, "stderr_sha256": empty, "failure_code": None,
        "stop": protocol_fixtures._stopped(), "pipe_drain_complete": True,
        "following_dispatches": 0,
    }
    scenario_raw = _canonical_json({
        "schema_version": 1, "qualification_context_sha256": context_sha256,
        "qualification_request_sha256": context["request_sha256"],
        "invocation_id": invocation_id, "test_id": test_id, "variant": variant,
        "repetition": repetition, "context": context,
        "fixture_plan_sha256": DIGEST,
    })
    scenario_sha256 = hashlib.sha256(scenario_raw).hexdigest()
    evidence[scenario_sha256] = scenario_raw
    detail["qualification_scenario_sha256"] = scenario_sha256
    return detail


def _qualification_fixture(mode, untyped=None):
    if mode == "provider":
        request_value = protocol_fixtures._request(
            operation="run", host_auth_opt_in=True,
            auth_names=[host_protocol.AUTH_NAME])
    else:
        layout = protocol_fixtures._layout("required_check")
        request_value = protocol_fixtures._request(
            operation="check", layout=layout,
            layout_identity_sha256=host_protocol.layout_identity_sha256(layout),
            model=None, auth_names=[], host_auth_opt_in=False,
            timeout_ns=60_000_000_000, prompt_sha256=None, prompt_bytes=0,
            check_id="unit-tests", check_argv_sha256=DIGEST)
    request = host_protocol.validate_request(request_value)
    run_id = "e" * 32 if mode == "provider" else "d" * 32
    nonce = "f" * 64 if mode == "provider" else "c" * 64
    request_sha256 = host_protocol.request_sha256_for(request, run_id, nonce)
    context = {
        "schema_version": 1, "run_id": run_id, "nonce": nonce,
        "request": host_protocol.request_wire(request),
        "request_sha256": request_sha256, "case_id": "case-a",
        "condition": "CONTROL", "run_number": request.seed + 1,
        "parent_run_request_sha256": DIGEST if mode == "check" else None,
        "other_run_roots": [],
    }
    policy.validate_operation_context(context)
    context_raw = _canonical_json(context)
    context_sha256 = hashlib.sha256(context_raw).hexdigest()
    expected_ids = tuple(
        test_id for test_id in policy._QUALIFICATION_IDS
        if mode == "check" or test_id != "check_network"
    )
    evidence = {}
    bundles = []
    observation_raws = []
    catalog = host_probe._probe_invocations("qualification", mode)
    for test_id in expected_ids:
        detail = _synthetic_detail(
            next(item for item in catalog if item[1] == test_id),
            context, context_sha256, evidence)
        if untyped == "ordinal":
            detail["ordinal"] = 1
        detail_raw = (f"synthetic detail for {mode}/{test_id}".encode()
                      if untyped == "detail" else _canonical_json(detail))
        detail_sha256 = hashlib.sha256(detail_raw).hexdigest()
        evidence[detail_sha256] = detail_raw
        bundle = {
            "schema_version": 1, "test_id": test_id,
            "observations": [{
                "operation": "read", "target_role": "runtime", "target_id": "runtime",
                "result": "allowed", "errno": None,
                "before": {"kind": "file", "identity": _identity(),
                           "bytes_sha256": DIGEST},
                "after": {"kind": "file", "identity": _identity(),
                          "bytes_sha256": DIGEST},
                "detail_sha256": detail_sha256,
            }],
        }
        bundles.append(bundle)
        observation_raws.append(_canonical_json(bundle))
    observations_container = {
        "schema_version": 1, "run_id": run_id,
        "request_sha256": request_sha256, "bundles": bundles,
    }
    observations_raw = _canonical_json(observations_container)
    evidence[hashlib.sha256(observations_raw).hexdigest()] = observations_raw
    receipt = {
        "schema_version": 2, "scope": "offline_host_policy_probe",
        "request_sha256": request_sha256, "deployment_sha256": DIGEST,
        "policy_sha256": request.policy_sha256,
        "runtime_inventory_sha256": DIGEST,
        "layout_identity_sha256": request.layout_identity_sha256,
        "probe_suite_sha256": DIGEST, "run_id": run_id,
        "results": [{
            "test_id": test_id, "status": "pass",
            "evidence_sha256": policy.canonical_sha256(bundle),
        } for test_id, bundle in zip(expected_ids, bundles)],
        "auth_forwarded": False, "provider_dispatched": False,
        "external_communication_observed": False,
        "fixture_cleanup_complete": True, "passed": True,
    }
    receipt_raw = _canonical_json(receipt)
    invocation_count = 26 if mode == "provider" else 27
    suite_cleanup = {
        "schema_version": 2, "run_id": run_id, "nonce": nonce,
        "request_sha256": request_sha256,
        "cleanup_sha256": [
            hashlib.sha256(f"{mode}-cleanup-{i}".encode()).hexdigest()
            for i in range(invocation_count)],
        "invocation_evidence_sha256": [
            hashlib.sha256(f"{mode}-invocation-{i}".encode()).hexdigest()
            for i in range(invocation_count)],
        "fixture_cleanup_complete": True, "protected_entries_restored": True,
        "final_layout_identity_sha256": request.layout_identity_sha256,
    }
    suite_cleanup_raw = _canonical_json(suite_cleanup)
    evidence[hashlib.sha256(suite_cleanup_raw).hexdigest()] = suite_cleanup_raw
    transcript_raws = {
        "c_to_s": f"synthetic C-to-S {mode}".encode(),
        "s_to_c": f"synthetic S-to-C {mode}".encode(),
    }
    for raw in transcript_raws.values():
        evidence[hashlib.sha256(raw).hexdigest()] = raw
    observer_control_raw = f"synthetic observer control {mode}".encode() if (
        untyped == "observer_control") else _canonical_json({
        "schema_version": 2, "contract_id": host_probe.OBSERVER_CONTROL_CONTRACT_ID,
        "qualification_context_sha256": context_sha256,
        "runtime_inventory_sha256": DIGEST, "tool_sha256": DIGEST,
        "trials": [hashlib.sha256(f"{mode}-trial-{i}".encode()).hexdigest()
                   for i in range(3)],
    })
    observer_control_sha256 = hashlib.sha256(observer_control_raw).hexdigest()
    evidence[observer_control_sha256] = observer_control_raw
    completion = {
        "schema_version": 2, "scope": "qualification",
        "qualification_context_sha256": context_sha256,
        "receipt": _blob(receipt_raw), "observations": _blob(observations_raw),
        "suite_cleanup": _blob(suite_cleanup_raw),
        "aggregate_session": {
            "context_sha256": context_sha256,
            "supervisor": {"pid": 42, "ppid": 1, "pgid": 42, "started_at": [1, 0]},
            "c_to_s": _blob(transcript_raws["c_to_s"]),
            "s_to_c": _blob(transcript_raws["s_to_c"]),
            "started_at_ns": 1, "exited_at_ns": 2, "returncode": 0,
            "stderr_bytes": 0, "stderr_diagnostic": "empty",
            "pipe_drain_complete": True,
        },
        "observer_control_sha256": observer_control_sha256,
        "machine_id_sha256": DIGEST, "boot_id": "synthetic-boot",
        "completed_invocation_ids": [f"{i:08x}" for i in range(invocation_count)],
        "failure_code": None, "secondary_codes": [],
        "persistence_complete": True, "passed": True,
    }
    completion_raw = _canonical_json(completion)
    review_row = {
        "mode": mode, "profile_sha256": DIGEST, "suite_sha256": DIGEST,
        "context": _artifact(f"{mode}-context", context_raw),
        "receipt": _artifact(f"{mode}-receipt", receipt_raw),
        "observations": [
            _artifact(f"{mode}-observation-{test_id}", raw)
            for test_id, raw in zip(expected_ids, observation_raws)],
        "completion": _artifact(f"{mode}-completion", completion_raw),
    }
    return {
        "review_row": review_row, "context_raw": context_raw,
        "receipt": receipt, "receipt_raw": receipt_raw, "bundles": bundles,
        "observation_raws": observation_raws,
        "observations_container": observations_container,
        "observations_raw": observations_raw, "suite_cleanup": suite_cleanup,
        "suite_cleanup_raw": suite_cleanup_raw, "completion": completion,
        "completion_raw": completion_raw, "evidence": evidence,
    }


def _schemas(untyped=None):
    tools = sorted(policy._TOOLS)
    files = []
    tool_rows = []
    file_ids = []
    for index, tool in enumerate(tools, 1):
        file_id = f"file-{index}"
        file_ids.append(file_id)
        files.append({
            "id": file_id,
            "pin": {"path": f"/runtime/{tool}", "identity": _identity(index + 10, 0o755),
                    "nlink": 1, "bytes": 1, "sha256": DIGEST},
            "roles": ["check", "provider"], "access": ["exec", "read_data"],
            "required_by": [tool],
        })
        tool_rows.append({
            "id": tool, "file_id": file_id, "version": "1.0.0",
            "roles": ["check", "provider"], "version_evidence": _ref(f"version-{tool}"),
        })
    runtime = {
        "schema_version": 1, "platform": PLATFORM,
        "files": files,
        "directories": [{"path": "/runtime", "identity": _identity(2, 0o755),
                         "roles": ["check", "provider"], "purpose": "traverse"}],
        "trees": [], "tools": tool_rows, "os_cache": None, "firmlinks": [],
        "closure_evidence": _ref("closure"),
    }
    closure = {
        "schema_version": 1, "platform": PLATFORM,
        "subjects": [{"file_id": file_id, "dependency_ids": [],
                      "reason": "tool_root", "evidence_sha256": DIGEST}
                     for file_id in file_ids],
        "offline_results": [{"test_id": test_id, "status": "pass",
                              "evidence_sha256": DIGEST}
                             for test_id in policy._CLOSURE_TESTS],
    }
    source_files = [{"relative_path": "pyproject.toml", "bytes": 1,
                     "sha256": DIGEST, "executable": False}]
    source_files.extend({"relative_path": f"src/retryloom/replay/{name}",
                         "bytes": 1, "sha256": DIGEST, "executable": False}
                        for name in sorted(policy._COMPONENT_PATHS.values()))
    source_files.sort(key=lambda row: row["relative_path"])
    source = {
        "schema_version": 1, "layout_mode": "source", "git_object_format": "sha1",
        "git_commit": "b" * 40, "package_root": "src/retryloom",
        "files": source_files, "build_artifact": None, "build_provenance": None,
    }
    wheel_source = {
        **source, "layout_mode": "wheel", "package_root": "retryloom",
        "files": [{**row, "relative_path": row["relative_path"].replace(
            "src/retryloom", "retryloom", 1)} if row["relative_path"].startswith(
                "src/retryloom/") else row for row in source_files],
        "build_artifact": _ref("wheel.whl"), "build_provenance": _ref("provenance"),
    }
    wheel_source["files"].sort(key=lambda row: row["relative_path"])
    build_provenance = {
        "schema_version": 1, "source_commit": wheel_source["git_commit"],
        "git_object_format": wheel_source["git_object_format"],
        "wheel_sha256": DIGEST, "builder_runtime_sha256": DIGEST,
        "build_log_sha256": DIGEST,
    }

    task = _ref("task")
    check = {"id": "smoke", "argv": ["true"],
             "argv_sha256": policy.canonical_sha256(["true"]),
             "tool_id": tools[0], "timeout_ns": policy._LIMITS["check_timeout_ns"],
             "required": True}
    checks_sha = policy.canonical_sha256([{
        "check_id": check["id"], "check_argv_sha256": check["argv_sha256"],
    }])
    config = {
        "schema_version": 1, "case_id": "case-a", "agent": "codex",
        "model": "model-a", "agent_version": "0.166.0", "runs": 2,
        "timeout_ns": policy._LIMITS["run_timeout_ns"], "seed_seed": 0,
        "run_seeds": [0, 1], "task_sha256": task["sha256"],
        "checks_sha256": checks_sha, "frozen_lesson_sha256": "c" * 64,
        "condition_order": ["CONTROL", "REFLEX"],
    }
    inputs = {"schema_version": 1, "cases": [{
        "case_id": "case-a", "base_commit": "d" * 40, "git_object_format": "sha1",
        "task": task, "checks_sha256": checks_sha,
        "configuration": _ref("case-config"),
        "instruction_mode": "control_empty_reflex_one",
        "frozen_lesson_sha256": "c" * 64, "seed_seed": 0, "run_seeds": [0, 1],
    }]}
    config_discovery = {
        "schema_version": 1, "native_codex_sha256": DIGEST,
        "discovery_contract": "codex_0_166_0_config_v1", "evidence_sha256": DIGEST,
    }
    config_manifest = {
        "schema_version": 1, "codex_home_config": None, "repository_inputs": [],
        "ancestor_inputs": [], "discovery_evidence": _ref("discovery"),
    }
    template = _ref("template")
    allowance_review = {
        "schema_version": 1, "template_sha256": DIGEST,
        "provider_fragment_sha256": DIGEST, "check_fragment_sha256": DIGEST,
        "mapping_evidence_sha256": DIGEST, "removal_results_sha256": DIGEST,
    }
    allowance = {
        "schema_version": 1, "runtime_inventory_sha256": DIGEST,
        "grants": [], "system_ipc": [], "sysctls": [],
        "devices": [{"path": "/dev/null", "operations": ["read_data", "write_data"]}],
        "network": {"provider": "outbound_ip_unrestricted", "check": "deny",
                    "probe_provider": "same_as_provider_observed",
                    "probe_check": "same_as_check_deny", "incoming": False,
                    "arbitrary_unix_socket": False},
        "review": _ref("allowance-review"),
    }
    probe_suite = {
        "schema_version": 2, "implementation_sha256": DIGEST,
        "qualification_ids": list(policy._QUALIFICATION_IDS),
        "prepare_ids": list(policy._PREPARE_IDS),
        "observer": {"tool_id": "socket_observer",
                     "method": "lsof_pgid_tcp_sampling_v1",
                     "sample_interval_ns": 20_000_000,
                     "command_timeout_ns": 500_000_000,
                     "scope": "sampled_pgid_tcp_only",
                     "unknown_action": "kill_and_fail",
                     "detected_action": "kill_and_fail"},
        "fixture_contract": "candidate_c_owned_canaries_v2",
    }
    policy_descriptor = {
        "schema_version": 1, "generator_component": "policy", "template": template,
        "allowance": _ref("allowance"), "config": _ref("config"),
        "probe_suite": _ref("probe-suite"),
        "profiles": {
            "provider": {"sbpl": _ref("provider-profile"),
                         "mode_fragment": _ref("provider-fragment"),
                         "network_policy": "outbound_ip_unrestricted"},
            "check": {"sbpl": _ref("check-profile"),
                      "mode_fragment": _ref("check-fragment"),
                      "network_policy": "deny"},
        },
        "parameter_names": list(policy._PARAMETER_NAMES),
    }
    checks = [check]
    deployment = {
        "schema_version": 2,
        "identity": {"implementation_version": "2.0.0",
                     "protocol_version": "retryloom-host-supervisor/2",
                     "contract_id": "host_supervised_pgid_v1", "layout_mode": "source",
                     "trust_root": "/synthetic/trust", "source_inventory": _ref("source-inventory"),
                     "source_inventory_sha256": DIGEST,
                     "supervisor_manifest": _ref("manifest"),
                     "supervisor_manifest_sha256": DIGEST},
        "platform": {**PLATFORM, "runtime_inventory": _ref("runtime-inventory"),
                     "monotonic_clock": "same_host_monotonic_ns"},
        "policy": {"descriptor": _ref("policy")},
        "execution": {"path_entries": ["/usr/bin"], "model": "model-a",
                      "provider": "openai", "auth_names": ["CODEX_API_KEY"],
                      "checks": checks, "inputs": _ref("inputs"),
                      "limits": dict(policy._LIMITS),
                      "codex_argv_contract": "exec_workspace_write_v1"},
        "administration": {name: f"/synthetic/work/{name}" for name in (
            "work_root", "control_root", "evidence_root", "approval_directory",
            "normal_home", "normal_codex_home", "run_parent", "seed_repository",
            "seed_state_root", "seed_git")},
    }
    qualification_fixtures = {
        mode: _qualification_fixture(mode, untyped) for mode in ("provider", "check")
    }
    provider_fixture = qualification_fixtures["provider"]
    monotonic = {"schema_version": 1, "platform": PLATFORM,
                 "runtime_inventory_sha256": DIGEST, "machine_id_sha256": DIGEST,
                 "boot_id": "synthetic-boot", "samples": [
                     {"controller_sent_ns": n, "supervisor_observed_ns": n + 1,
                      "controller_received_ns": n + 2} for n in (1, 4, 7)]}
    review = {"schema_version": 2, "deployment_sha256": DIGEST,
              "source_inventory_sha256": DIGEST,
              "supervisor_manifest_sha256": DIGEST,
              "runtime_inventory_sha256": DIGEST, "closure_evidence_sha256": DIGEST,
              "config_review_sha256": DIGEST, "monotonic_evidence_sha256": DIGEST,
              "qualification": [
                  qualification_fixtures[mode]["review_row"]
                  for mode in ("provider", "check")],
              }
    manifest = {"schema_version": 2, "implementation_version": "2.0.0",
                "protocol_version": "retryloom-host-supervisor/2",
                "supported_os": ["darwin"], "codex_contract": "host_supervised_pgid_v1",
                "components": {name: DIGEST for name in policy._COMPONENTS}}
    approval = {"approval_id": "fixture-approval", "schema_version": 1,
                "approved_by": "synthetic owner", "approved_at": "2026-12-07T00:00:00Z",
                "trust_root": "/synthetic/trust", "layout_mode": "source",
                "source_inventory_sha256": DIGEST,
                "deployment_path": "/synthetic/work/source/deployment.json",
                "deployment_sha256": DIGEST, "supervisor_manifest_sha256": DIGEST,
                "review_evidence_sha256": DIGEST}
    version_evidence = {"schema_version": 1, "tool_id": tools[0],
                        "file_sha256": DIGEST, "observed_version": "1.0.0",
                        "method": "offline_version_output", "evidence_sha256": DIGEST}
    return {
        "source": source, "wheel_source": wheel_source,
        "build_provenance": build_provenance, "closure": closure,
        "runtime": runtime, "deployment": deployment, "configuration": config,
        "inputs": inputs, "policy": policy_descriptor, "allowance": allowance,
        "config_manifest": config_manifest, "probe_suite": probe_suite,
        "observation": provider_fixture["bundles"][0],
        "receipt": provider_fixture["receipt"],
        "completion": provider_fixture["completion"],
        "observations_container": provider_fixture["observations_container"],
        "suite_cleanup": provider_fixture["suite_cleanup"],
        "monotonic": monotonic, "review": review, "manifest": manifest,
        "approval": approval, "version": version_evidence,
        "allowance_review": allowance_review,
        "config_discovery": config_discovery,
        "qualification_fixtures": qualification_fixtures,
    }


def _schema_cases(docs):
    file_ids = {row["id"] for row in docs["runtime"]["files"]}
    wheel_source = docs["wheel_source"]
    return [
        ("source inventory", docs["source"], policy.validate_source_inventory),
        ("closure evidence", docs["closure"],
         lambda value: policy.validate_closure_evidence(value, file_ids)),
        ("runtime inventory", docs["runtime"], policy.validate_runtime_inventory),
        ("deployment descriptor", docs["deployment"], policy.validate_deployment_descriptor),
        ("case configuration", docs["configuration"], policy.validate_case_configuration),
        ("input registry", docs["inputs"], policy.validate_input_registry),
        ("policy descriptor", docs["policy"], policy.validate_policy_descriptor),
        ("allowance manifest", docs["allowance"], policy.validate_allowance_manifest),
        ("config manifest", docs["config_manifest"], policy.validate_config_manifest),
        ("probe suite", docs["probe_suite"], policy.validate_probe_suite),
        ("observation bundle", docs["observation"], policy.validate_observation_bundle),
        ("probe receipt", docs["receipt"],
         lambda value: policy.validate_probe_receipt_v2(
             value, expected_result_ids=tuple(
                 item for item in policy._QUALIFICATION_IDS if item != "check_network"))),
        ("version evidence", docs["version"], policy.validate_version_evidence),
        ("build provenance", docs["build_provenance"],
         lambda value: policy.validate_build_provenance(value, wheel_source)),
        ("monotonic evidence", docs["monotonic"], policy.validate_monotonic_evidence),
        ("qualification completion", docs["completion"],
         policy._validate_qualification_completion),
        ("probe observations container", docs["observations_container"],
         lambda value: policy._validate_probe_observations_container(
             value, expected_result_ids=tuple(
                 item for item in policy._QUALIFICATION_IDS
                 if item != "check_network"))),
        ("qualification suite cleanup", docs["suite_cleanup"],
         policy._validate_qualification_suite_cleanup),
        ("review evidence", docs["review"], policy.validate_review_evidence),
        ("allowance review", docs["allowance_review"], policy._validate_allowance_review),
        ("config discovery evidence", docs["config_discovery"],
         policy._validate_config_discovery),
        ("supervisor manifest", docs["manifest"],
         lambda value: policy.HostSupervisorManifest.parse(_json(value))),
        ("approval record", docs["approval"],
         lambda value: policy.HostApprovalRecord.parse(_json(value))),
    ]


def test_each_stage2_closed_schema_accepts_synthetic_fixture(tmp_path):
    for name, value, validate in _schema_cases(_schemas()):
        try:
            validate(copy.deepcopy(value))
        except Exception as exc:
            pytest.fail(f"{name} synthetic fixture rejected: {exc}")


@pytest.mark.parametrize("schema_index", range(len(_schema_cases(_schemas()))))
def test_each_stage2_closed_schema_rejects_unknown_and_missing_fields(
        tmp_path, schema_index):
    name, value, validate = _schema_cases(_schemas())[schema_index]
    with pytest.raises((HostPolicyError, TypeError, ValueError)):
        validate({**copy.deepcopy(value), "unexpected": True})
    missing = copy.deepcopy(value)
    missing.pop(next(iter(missing)))
    with pytest.raises((HostPolicyError, TypeError, ValueError)):
        validate(missing)


def test_nested_schema_fields_are_closed_and_semantically_typed():
    docs = _schemas()
    runtime = copy.deepcopy(docs["runtime"])
    runtime["tools"][0]["unexpected"] = True
    with pytest.raises(HostPolicyError):
        policy.validate_runtime_inventory(runtime)
    deployment = copy.deepcopy(docs["deployment"])
    deployment["identity"]["unexpected"] = True
    with pytest.raises(HostPolicyError):
        policy.validate_deployment_descriptor(deployment)
    observation = copy.deepcopy(docs["observation"])
    observation["observations"][0]["errno"] = True
    with pytest.raises(HostPolicyError):
        policy.validate_observation_bundle(observation)


def test_review_evidence_v1_and_missing_completion_are_rejected():
    review = copy.deepcopy(_schemas()["review"])
    review["schema_version"] = 1
    with pytest.raises(HostPolicyError, match="unsupported review evidence version"):
        policy.validate_review_evidence(review)
    review["schema_version"] = 2
    review["qualification"][0].pop("completion")
    with pytest.raises(HostPolicyError, match="invalid qualification schema"):
        policy.validate_review_evidence(review)


def test_completion_and_suite_cleanup_reject_old_or_inconsistent_records():
    docs = _schemas()
    completion = copy.deepcopy(docs["completion"])
    completion["schema_version"] = 1
    with pytest.raises(HostPolicyError, match="unsupported qualification completion version"):
        policy._validate_qualification_completion(completion)
    completion = copy.deepcopy(docs["completion"])
    completion["aggregate_session"]["returncode"] = 1
    with pytest.raises(HostPolicyError, match="pass lacks success evidence"):
        policy._validate_qualification_completion(completion)
    cleanup = copy.deepcopy(docs["suite_cleanup"])
    cleanup["schema_version"] = 1
    with pytest.raises(HostPolicyError, match="unsupported qualification suite cleanup version"):
        policy._validate_qualification_suite_cleanup(cleanup)


def _install_synthetic_qualification_reads(monkeypatch, docs):
    artifacts = {}
    evidence = {}
    for fixture in docs["qualification_fixtures"].values():
        row = fixture["review_row"]
        artifacts[row["context"]["path"]] = fixture["context_raw"]
        artifacts[row["receipt"]["path"]] = fixture["receipt_raw"]
        artifacts[row["completion"]["path"]] = fixture["completion_raw"]
        for ref, raw in zip(row["observations"], fixture["observation_raws"]):
            artifacts[ref["path"]] = raw
        evidence.update(fixture["evidence"])

    def raw_for(reference, limit):
        raw = artifacts[reference["path"]]
        if (len(raw) > limit or len(raw) != reference["bytes"] or
                hashlib.sha256(raw).hexdigest() != reference["sha256"]):
            raise HostPolicyError("synthetic artifact reference mismatch")
        return raw

    monkeypatch.setattr(
        policy, "_read_ref",
        lambda reference, _label, limit, **_kwargs: (
            raw_for(reference, limit), reference["sha256"]))
    monkeypatch.setattr(
        policy, "_read_json_ref",
        lambda reference, _label, limit: (
            raw_for(reference, limit), policy._decode_json(raw_for(reference, limit), limit)))
    monkeypatch.setattr(
        policy, "_read_evidence",
        lambda _work_root, digest: evidence[digest])


def test_synthetic_completion_closure_keeps_adoption_blocked(monkeypatch, tmp_path):
    docs = _schemas()
    _install_synthetic_qualification_reads(monkeypatch, docs)
    blockers = []
    policy._verify_qualification(
        docs["review"], DIGEST, DIGEST, DIGEST, docs["monotonic"], tmp_path, blockers)
    assert blockers == [
        "qualification_context_not_independently_bound",
        "qualification_evidence_closure_unsupported",
        "qualification_context_not_independently_bound",
        "qualification_evidence_closure_unsupported",
    ]


@pytest.mark.parametrize("untyped, message", [
    ("observer_control", "invalid evidence record encoding"),
    ("detail", "invalid evidence record encoding"),
    ("ordinal", "detail does not match its test"),
])
def test_synthetic_completion_rejects_untyped_evidence_bytes(
        monkeypatch, tmp_path, untyped, message):
    docs = _schemas(untyped)
    _install_synthetic_qualification_reads(monkeypatch, docs)
    blockers = []
    with pytest.raises(HostPolicyError, match=message):
        policy._verify_qualification(
            docs["review"], DIGEST, DIGEST, DIGEST, docs["monotonic"], tmp_path, blockers)
    assert "qualification_evidence_closure_unsupported" not in blockers


def test_synthetic_completion_must_bind_review_receipt(monkeypatch, tmp_path):
    docs = _schemas()
    fixture = docs["qualification_fixtures"]["provider"]
    completion = copy.deepcopy(fixture["completion"])
    completion["receipt"]["sha256"] = "0" * 64
    fixture["completion"] = completion
    fixture["completion_raw"] = _canonical_json(completion)
    fixture["review_row"]["completion"] = _artifact(
        "provider-completion", fixture["completion_raw"])
    _install_synthetic_qualification_reads(monkeypatch, docs)
    with pytest.raises(HostPolicyError, match="completion receipt binding mismatch"):
        policy._verify_qualification(
            docs["review"], DIGEST, DIGEST, DIGEST, docs["monotonic"], tmp_path, [])
