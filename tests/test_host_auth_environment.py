"""Host authentication environment path (2026-12-01 owner decision).

Only synthetic dummy values are used. No real credential value, file content,
or host auth state is ever read, written, or logged.
"""
import json
import sys

import pytest

from retryloom.replay.auth import (AUTH_ENVIRONMENT_MARKER, HOST_AUTH_ENV_KEYS,
                                   BoundaryConfigurationError)
from retryloom.replay.host_policy import (
    ExecutionLayout, HostPolicyError, approved_execution_environment,
)
from retryloom.replay.isolation import baseline_environment, run_environment
from retryloom.replay.runner import CodexRunner
from retryloom.replay.subprocess import execute_process


DUMMY = "SYNTHETIC_DUMMY_CREDENTIAL_NOT_A_REAL_SECRET"


@pytest.fixture
def isolated(tmp_path):
    root = tmp_path / "retryloom-replay-offline"
    root.mkdir(mode=0o700)
    target = root / "repository"
    target.mkdir(mode=0o700)
    (target / ".git").mkdir(mode=0o700)
    return target, root


def marker(names):
    return json.dumps(names)


def _approve(target, env):
    return approved_execution_environment(
        target, env, layout=ExecutionLayout.measured_run(target))


def test_allowlisted_names_are_fixed():
    assert HOST_AUTH_ENV_KEYS == ("OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN")


def test_dummy_auth_crosses_only_with_opt_in(isolated):
    target, root = isolated
    baseline = dict(baseline_environment({
        "PATH": "fixture", "OPENAI_API_KEY": DUMMY,
        AUTH_ENVIRONMENT_MARKER: marker(["OPENAI_API_KEY"]),
    }))
    env = run_environment(root, baseline, 0)
    approved = CodexRunner(host_auth_environment=True)._execution_environment(target, dict(env))
    assert approved["OPENAI_API_KEY"] == DUMMY
    # The selection marker itself never reaches the child.
    assert AUTH_ENVIRONMENT_MARKER not in approved


def test_without_opt_in_dummy_auth_never_crosses(isolated):
    target, root = isolated
    baseline = dict(baseline_environment({
        "PATH": "fixture", "OPENAI_API_KEY": DUMMY,
        AUTH_ENVIRONMENT_MARKER: marker(["OPENAI_API_KEY"]),
    }))
    env = run_environment(root, baseline, 0)
    approved = CodexRunner()._execution_environment(target, dict(env))
    assert DUMMY not in approved.values()
    assert AUTH_ENVIRONMENT_MARKER not in approved


def test_unlisted_dummy_auth_never_crosses_even_with_opt_in(isolated):
    target, root = isolated
    baseline = dict(baseline_environment({
        "PATH": "fixture", "OPENAI_API_KEY": DUMMY, "CODEX_API_KEY": DUMMY,
        AUTH_ENVIRONMENT_MARKER: marker(["OPENAI_API_KEY"]),
    }))
    env = run_environment(root, baseline, 0)
    approved = CodexRunner(host_auth_environment=True)._execution_environment(target, dict(env))
    assert approved["OPENAI_API_KEY"] == DUMMY
    assert "CODEX_API_KEY" not in approved


@pytest.mark.parametrize("names", [
    ["UNKNOWN_KEY"], ["OPENAI_API_KEY", "UNKNOWN_KEY"], ["OPENAI_API_KEY", "OPENAI_API_KEY"],
])
def test_marker_names_outside_allowlist_are_rejected(isolated, names):
    # run_environment strips markers that name unallowlisted variables; the
    # validator rejects the same payload if it reaches it by any other path.
    target, root = isolated
    env = run_environment(root, {"PATH": "fixture", AUTH_ENVIRONMENT_MARKER: marker(names)}, 0)
    assert AUTH_ENVIRONMENT_MARKER not in env
    # Rebuild the expected isolated env without re-creating its directories.
    full = {**env, AUTH_ENVIRONMENT_MARKER: marker(names)}
    with pytest.raises(HostPolicyError, match="authentication"):
        _approve(target, full)


def test_opt_in_without_marker_fails_closed(isolated):
    target, root = isolated
    env = run_environment(root, {"PATH": "fixture"}, 0)
    with pytest.raises(BoundaryConfigurationError, match="not provided"):
        CodexRunner(host_auth_environment=True)._execution_environment(target, dict(env))


def test_host_auth_runner_without_boundary_rejected():
    # The host-auth path still requires a valid boundary descriptor; it relaxes
    # only which variables may cross, never the boundary requirement itself.
    runner = CodexRunner(host_auth_environment=True)
    with pytest.raises(BoundaryConfigurationError, match="valid external boundary"):
        runner.validate_configuration()


def test_marker_with_missing_value_fails_closed(isolated):
    # run_environment drops the marker when a listed value is absent; the
    # validator still rejects the case if the marker survives another path.
    target, root = isolated
    env = run_environment(root, {"PATH": "fixture", AUTH_ENVIRONMENT_MARKER: marker(["OPENAI_API_KEY"])}, 0)
    assert AUTH_ENVIRONMENT_MARKER not in env
    with pytest.raises(HostPolicyError, match="missing"):
        _approve(target, {
            **env, AUTH_ENVIRONMENT_MARKER: marker(["OPENAI_API_KEY"]),
        })


def test_dummy_value_never_appears_in_metadata_or_repr(isolated):
    target, root = isolated
    runner = CodexRunner(host_auth_environment=True)
    dumped = json.dumps({
        "metadata": runner.boundary_metadata(),
        "execution_configuration": runner.execution_configuration,
        "repr": repr(runner),
    })
    assert DUMMY not in dumped


def test_dummy_value_reaches_child_process_only_through_opt_in(isolated):
    target, root = isolated
    baseline = dict(baseline_environment({
        "PATH": "fixture", "OPENAI_API_KEY": DUMMY,
        AUTH_ENVIRONMENT_MARKER: marker(["OPENAI_API_KEY"]),
    }))
    env = run_environment(root, baseline, 0)
    env["PATH"] = "fixture"
    child = "import os,json; print(json.dumps({k: os.environ.get(k) for k in os.environ}))"

    approved = CodexRunner()._execution_environment(target, dict(env))
    assert "PATH" not in approved
    result = execute_process([sys.executable, "-B", "-c", child], target, approved, 10)
    assert result.success
    assert "OPENAI_API_KEY" not in json.loads(result.stdout)

    layout = ExecutionLayout.measured_run(target, fixed_path="/usr/bin")
    approved = CodexRunner(host_auth_environment=True, execution_layout=layout)._execution_environment(
        target, dict(env))
    assert approved["PATH"] == "/usr/bin"
    result = execute_process([sys.executable, "-B", "-c", child], target, approved, 10)
    assert result.success
    observed = json.loads(result.stdout)
    # Local Python only; this proves environment inheritance, not OS confinement.
    assert observed["OPENAI_API_KEY"] == DUMMY
    assert AUTH_ENVIRONMENT_MARKER not in observed


def test_selection_names_only_marker_contents(monkeypatch):
    # The CLI marker records allowlisted NAMES only; values are never serialized.
    from retryloom.cli_workflows import host_auth_environment_marker
    for key in HOST_AUTH_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", DUMMY)
    recorded = host_auth_environment_marker()
    assert recorded is not None and json.loads(recorded) == ["OPENAI_API_KEY"]
    assert DUMMY not in recorded


def test_guest_boundary_rejects_host_auth():
    runner = CodexRunner(host_auth_environment=True)
    with pytest.raises(BoundaryConfigurationError, match="valid external boundary"):
        runner.validate_configuration()
