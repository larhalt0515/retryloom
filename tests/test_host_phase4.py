"""Phase 4 fatal-stop, quarantine, and reporting acceptance over synthetic boundaries."""
import base64
import json
from types import MappingProxyType

import pytest

from retryloom.replay import host_boundary, host_protocol
from retryloom.replay.engine import ReplayEngine
from retryloom.replay.models import ReplayCheck
from retryloom.replay.evaluator import evaluate
from retryloom.replay.isolation import OwnedDirectory
from retryloom.output.stats import collect_stats
from retryloom.storage.repository import save_evaluation
from test_host_phase3_runner import _database, _frame, _outcome, _script, host as host_fixture

P = host_protocol


def _terminal_script(context, request, reason, *, layout_unchanged=True,
                     cleanup_disposition=None, stop=None):
    digest = context["request_sha256"]
    output = b"done\n"
    outcome = _outcome(digest, request.operation, reason, output, layout_unchanged)
    if cleanup_disposition is not None:
        outcome["cleanup_disposition"] = cleanup_disposition
    if stop is not None:
        outcome["stop"] = stop
    return b"".join((
        _frame(context, 2, "started", {
            "request_sha256": digest, "launch_attempts": 1,
            "native_cli_spawn_attempts": 0 if request.operation == "check" else 1,
            "launch_result": "spawned", "pgid": 4242,
            "leader": {"pid": 4242, "ppid": 1, "pgid": 4242, "started_at": [1, 0]},
        }),
        _frame(context, 3, "child_output", {
            "request_sha256": digest, "channel": "stdout", "chunk_index": 0,
            "data_b64": base64.b64encode(output).decode(), "raw_bytes": len(output),
        }),
        _frame(context, 4, "terminal", {"outcome": outcome}),
    ))

def _expected(run):
    checks = [(check.name, check.success) for check in run.checks]
    return run.condition, run.run_number, run.statuses, checks


@pytest.mark.parametrize("failure, supervisor_count, expected_runs", [
    ("control_first", 1, [
        ("CONTROL", 1, ["INVALID_COMPARISON", "CLEANUP_WARNING"], []),
    ]),
    ("control_last", 4, [
        ("CONTROL", 1, ["COMPLETED"], [("unit", True), ("lint", True)]),
        ("CONTROL", 2, ["INVALID_COMPARISON"], []),
    ]),
    ("reflex_first", 7, [
        ("CONTROL", 1, ["REQUIRED_CHECK_FAILED"], [("unit", False), ("lint", True)]),
        ("CONTROL", 2, ["REQUIRED_CHECK_FAILED"], [("unit", False), ("lint", True)]),
        ("REFLEX", 1, ["INVALID_COMPARISON"], []),
    ]),
    ("check_middle", 3, [
        ("CONTROL", 1, ["INVALID_COMPARISON", "CLEANUP_WARNING"], [("unit", True), ("lint", False)]),
    ]),
])
def test_engine_stops_host_dispatch_after_fatal_boundary_result(
        host_fixture, tmp_path, monkeypatch, failure, supervisor_count, expected_runs):
    def script(context, request):
        condition = context["condition"]
        number = context["run_number"]
        check_id = context["request"]["check_id"]
        if failure == "control_first" and request.operation == "run" and (
                condition, number) == ("CONTROL", 1):
            return _terminal_script(context, request, "provider_or_cli_error",
                                    cleanup_disposition="quarantine")
        if failure == "control_last" and request.operation == "run" and (
                condition, number) == ("CONTROL", 2):
            return _script(context, request, "provider_or_cli_error")
        if failure == "reflex_first":
            if request.operation == "check" and condition == "CONTROL" and check_id == "unit":
                return _script(context, request, "check_failed")
            if request.operation == "run" and (condition, number) == ("REFLEX", 1):
                return _script(context, request, "provider_or_cli_error")
        if failure == "check_middle" and request.operation == "check" and (
                condition, number, check_id) == ("CONTROL", 1, "lint"):
            return _terminal_script(context, request, "probe_failed",
                                    cleanup_disposition="quarantine")
        return _script(context, request)

    h = host_fixture(script=script, name=f"phase4-{failure}")

    if failure == "check_middle":
        case_checks = [*h.authority._case.checks,
                       ReplayCheck(name="later", command=["/usr/bin/true"])]
        execution = h.authority._deployment.deployment["execution"]
        execution["checks"] = (*execution["checks"], {
            "id": "later", "argv": ("/usr/bin/true",), "required": True,
            "timeout_ns": P.CHECK_TIMEOUT_NS,
            "argv_sha256": P.canonical_sha256(["/usr/bin/true"]),
        })
        object.__setattr__(h.authority, "_case",
                           h.authority._case.model_copy(update={"checks": case_checks}))
    database = _database(tmp_path, h.authority)
    report = ReplayEngine(h.runner, database, {}).execute(
        h.authority._case, h.authority._lesson)

    assert report.status == "INVALID_COMPARISON"
    assert len(h.supervisors) == supervisor_count
    assert [_expected(run) for run in report.runs] == expected_runs
    with pytest.raises(P.ProtocolError):
        h.authority._latch.require_open()

    save_evaluation(database, report, evaluate(report))
    stats = collect_stats(database)
    assert (stats["valid_comparisons"], stats["invalid_comparisons"]) == (0, 1)
    for arm in ("CONTROL", "REFLEX"):
        metrics = stats["arms"][arm]
        assert metrics["run_count"] == metrics["success_count"] == 0
        for name in ("token_total", "tool_calls", "elapsed_seconds"):
            assert metrics[f"median_{name}"] is None
            assert metrics[f"{name}_available_count"] == 0
    database.close()


@pytest.mark.parametrize("failure", [
    "prohibited_success", "root_metadata_contamination", "unknown_b",
    "incomplete_stop_evidence", "persistence_failure", "completed_cleanup_quarantine",
])
def test_quarantined_host_run_is_retained_without_owned_cleanup(
        host_fixture, tmp_path, monkeypatch, failure):
    cleanup_calls = []
    monkeypatch.setattr(OwnedDirectory, "cleanup",
                        lambda owned: cleanup_calls.append(owned))

    def script(context, request):
        if request.operation != "run":
            return _script(context, request)
        if failure == "prohibited_success":
            return _terminal_script(context, request, "probe_failed",
                                    cleanup_disposition="eligible_for_owned_cleanup")
        if failure == "root_metadata_contamination":
            return _terminal_script(context, request, "provider_or_cli_error",
                                    layout_unchanged=False)
        if failure == "incomplete_stop_evidence":
            stop = {
                "pgid": 4242, "stopped_pids": [], "escaped_pids": [],
                "surviving_group_pids": [], "pgid_stopped": False,
                "leader_reaped": False,
                "failure_code": "process_group_presence_unverified",
                "snapshot_sha256": "8" * 64, "sweep_complete": False,
                "evidence_complete": False, "termination_scope": "process_group",
                "all_descendants_termination_verified": False,
            }
            return _terminal_script(context, request, "cleanup_unverified",
                                    cleanup_disposition="quarantine", stop=stop)
        if failure == "completed_cleanup_quarantine":
            return _terminal_script(context, request, "completed",
                                    cleanup_disposition="quarantine")
        return _script(context, request)

    h = host_fixture(script=script, name=f"quarantine-{failure}")
    operation = h.authority.next_run(h.authority.create_run_layout())
    if failure == "unknown_b":
        def block_prepare(issued):
            blocked = MappingProxyType({
                "request_sha256": issued.context["request_sha256"],
                "phase": "prepare", "reason_code": "probe_failed",
            })
            h.transport._finish(host_boundary.HostOperationResult(
                issued, "supervisor_blocked", None, blocked, None,
                None, None, False,
            ))
        h.transport.prepare = block_prepare
    if failure == "persistence_failure":
        (h.control / "sessions" / context_run_id(operation) /
         "controller-result.json").write_bytes(b"occupied")
    h.runner.run_host(operation)
    sealed = h.runner.host_result(operation)
    if failure == "unknown_b":
        assert h.supervisors == []
        assert sealed.source == "supervisor_blocked"
        assert sealed.terminal is None and sealed.reason_code == "probe_failed"

    assert sealed.fatal
    assert h.authority.finalize_run(operation) == "quarantine"
    assert cleanup_calls == []
    assert operation.owned.path.is_dir()
    cleanup = json.loads((h.control / "sessions" / context_run_id(operation) /
                          "cleanup-result.json").read_text())
    assert (cleanup["cleanup_disposition"], cleanup["cleanup_attempted"],
            cleanup["cleanup_complete"]) == ("quarantine", False, False)
    with pytest.raises(P.ProtocolError):
        h.authority._latch.require_open()


def context_run_id(operation):
    return operation.context["run_id"]


def test_check_failed_is_task_failure_through_engine_evaluation_and_stats(
        host_fixture, tmp_path):
    def script(context, request):
        if (request.operation == "check" and context["condition"] == "CONTROL" and
                context["request"]["check_id"] == "unit"):
            return _script(context, request, "check_failed")
        return _script(context, request)

    h = host_fixture(script=script, name="phase4-check-failed")
    database = _database(tmp_path, h.authority)
    report = ReplayEngine(h.runner, database, {}).execute(
        h.authority._case, h.authority._lesson)

    assert report.status == "COMPLETED"
    assert len(h.supervisors) == 12
    assert [(run.condition, run.run_number, run.statuses) for run in report.runs] == [
        ("CONTROL", 1, ["REQUIRED_CHECK_FAILED"]),
        ("CONTROL", 2, ["REQUIRED_CHECK_FAILED"]),
        ("REFLEX", 1, ["COMPLETED"]),
        ("REFLEX", 2, ["COMPLETED"]),
    ]
    for run in report.runs[:2]:
        assert (run.result.success, run.checks[0].success, run.checks[0].exit_code,
                run.checks[0].error) == (False, False, 1, None)
    assert all(run.result.success for run in report.runs[2:])
    assert h.authority._latch._reason is None

    evaluation = evaluate(report)
    assert evaluation.status == "replay_confirmed"
    save_evaluation(database, report, evaluation)
    stats = collect_stats(database)
    assert (stats["valid_comparisons"], stats["invalid_comparisons"]) == (1, 0)
    assert (stats["arms"]["CONTROL"]["run_count"],
            stats["arms"]["CONTROL"]["success_count"],
            stats["arms"]["REFLEX"]["run_count"],
            stats["arms"]["REFLEX"]["success_count"]) == (2, 0, 2, 2)
    database.close()


@pytest.mark.parametrize("failure", [
    "cleanup_returns_error", "cleanup_raises", "receipt_persistence",
    "cleanup_and_receipt_failure",
])
def test_cleanup_failure_stops_engine_and_preserves_sealed_result(
        host_fixture, tmp_path, monkeypatch, failure):
    h = host_fixture(name=f"phase4-cleanup-failure-{failure}")
    database = _database(tmp_path, h.authority)
    cleanup_calls = []
    original_cleanup = OwnedDirectory.cleanup

    def fail_cleanup(owned):
        cleanup_calls.append(owned)
        if failure == "cleanup_returns_error":
            return "synthetic cleanup failure"
        if failure in {"cleanup_raises", "cleanup_and_receipt_failure"}:
            raise OSError("synthetic cleanup exception")
        return original_cleanup(owned)

    monkeypatch.setattr(OwnedDirectory, "cleanup", fail_cleanup)
    if failure in {"receipt_persistence", "cleanup_and_receipt_failure"}:
        original_write = host_boundary._write_host_record

        def fail_cleanup_receipt(directory, name, value):
            if name == "cleanup-result.json":
                raise OSError("synthetic receipt failure")
            return original_write(directory, name, value)

        monkeypatch.setattr(host_boundary, "_write_host_record", fail_cleanup_receipt)

    report = ReplayEngine(h.runner, database, {}).execute(
        h.authority._case, h.authority._lesson)

    assert report.status == "INVALID_COMPARISON"
    assert len(report.runs) == 1 and report.runs[0].status == "INVALID_COMPARISON"
    assert "CLEANUP_WARNING" in report.runs[0].statuses
    assert len(h.supervisors) == 3
    operation = next(
        item for item in h.authority._operations.values()
        if item.context["request"]["operation"] == "run"
    )
    sealed = h.runner.host_result(operation)
    assert operation.result is sealed and sealed.fatal is False
    expected_error = {
        "cleanup_returns_error": "host cleanup quarantined",
        "cleanup_raises": "host cleanup failed: ProtocolError: owned cleanup raised",
        "receipt_persistence":
            "host cleanup failed: ProtocolError: cleanup record persistence failed",
        "cleanup_and_receipt_failure":
            "host cleanup failed: ProtocolError: cleanup record persistence failed "
            "after owned cleanup error: synthetic cleanup exception",
    }[failure]
    assert report.runs[0].result.cleanup_error == expected_error
    assert report.runs[0].result.agent_error == expected_error
    assert cleanup_calls == [operation.owned]
    assert operation.owned.path.is_dir() is (failure != "receipt_persistence")
    assert operation.cleanup == "quarantine"
    session = h.control / "sessions" / context_run_id(operation)
    projection = json.loads((session / "controller-result.json").read_text())
    assert projection["fatal"] is False and projection["source"] == "supervisor_terminal"
    receipt = session / "cleanup-result.json"
    if failure in {"receipt_persistence", "cleanup_and_receipt_failure"}:
        assert not receipt.exists()
    else:
        record = json.loads(receipt.read_text())
        assert (record["cleanup_disposition"], record["cleanup_attempted"],
                record["cleanup_complete"], record["reason_code"]) == (
                    "quarantine", True, False, "cleanup_unverified")
    with pytest.raises(P.ProtocolError):
        h.authority._latch.require_open()

    save_evaluation(database, report, evaluate(report))
    stats = collect_stats(database)
    assert (stats["valid_comparisons"], stats["invalid_comparisons"]) == (0, 1)
    for metrics in stats["arms"].values():
        assert metrics["run_count"] == metrics["success_count"] == 0
        assert metrics["median_elapsed_seconds"] is None
        assert metrics["elapsed_seconds_available_count"] == 0
    database.close()

def test_cleanup_failure_in_final_reflex_run_invalidates_report_and_stats(
        host_fixture, tmp_path, monkeypatch):
    def fail_control_check(context, request):
        if (request.operation == "check" and context["condition"] == "CONTROL"
                and request.check_id == "unit"):
            return _script(context, request, "check_failed")
        return _script(context, request)

    h = host_fixture(script=fail_control_check, name="phase4-final-reflex-cleanup-failure")
    database = _database(tmp_path, h.authority)
    cleanup_calls = []
    original_cleanup = OwnedDirectory.cleanup

    def fail_final_reflex_cleanup(owned):
        cleanup_calls.append(owned)
        operation = next(item for item in h.authority._operations.values()
                         if item.owned is owned)
        if (operation.context["condition"] == "REFLEX" and
                operation.context["run_number"] == h.authority._case.runs):
            return "synthetic final cleanup failure"
        return original_cleanup(owned)

    monkeypatch.setattr(OwnedDirectory, "cleanup", fail_final_reflex_cleanup)
    report = ReplayEngine(h.runner, database, {}).execute(
        h.authority._case, h.authority._lesson)

    assert report.status == "INVALID_COMPARISON"
    assert [(run.condition, run.run_number) for run in report.runs] == [
        ("CONTROL", 1), ("CONTROL", 2), ("REFLEX", 1), ("REFLEX", 2),
    ]
    assert report.runs[-1].statuses == ["INVALID_COMPARISON", "CLEANUP_WARNING"]
    assert report.runs[-1].result.cleanup_error == "host cleanup quarantined"
    assert len(h.supervisors) == 12
    assert len(cleanup_calls) == 4

    save_evaluation(database, report, evaluate(report))
    stats = collect_stats(database)
    assert (stats["valid_comparisons"], stats["invalid_comparisons"]) == (0, 1)
    for metrics in stats["arms"].values():
        assert metrics["run_count"] == metrics["success_count"] == 0
        assert metrics["median_elapsed_seconds"] is None
        assert metrics["elapsed_seconds_available_count"] == 0
    database.close()


def test_failed_final_report_promotion_keeps_database_status_invalid(
        host_fixture, tmp_path):
    import sqlite3

    def fail_control_unit(context, request):
        if (request.operation == "check" and context["condition"] == "CONTROL"
                and request.check_id == "unit"):
            return _script(context, request, "check_failed")
        return _script(context, request)

    h = host_fixture(
        script=fail_control_unit, name="phase4-report-promotion-failure")
    database = _database(tmp_path, h.authority)
    database.execute(
        "CREATE TRIGGER reject_completed_report BEFORE UPDATE OF status ON replay_reports "
        "WHEN NEW.status='COMPLETED' BEGIN SELECT RAISE(ABORT, 'synthetic promotion failure'); END"
    )
    database.commit()

    with pytest.raises(sqlite3.IntegrityError, match="synthetic promotion failure"):
        ReplayEngine(h.runner, database, {}).execute(
            h.authority._case, h.authority._lesson)

    stored = database.execute("SELECT status FROM replay_reports").fetchone()
    assert stored["status"] == "INVALID_COMPARISON"
    assert len(h.supervisors) == 12
    database.close()
