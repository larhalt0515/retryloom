"""Phase B offline wiring; no authenticated execution or confinement claim."""
import base64
import hashlib
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from retryloom.replay.auth import (
    CodexAuthBoundary, BoundaryConfigurationError, BoundaryUnavailableError,
)
from retryloom.replay.host_policy import (
    AUTH_ENVIRONMENT_MARKER, ExecutionLayout, HostPolicyError,
    approved_execution_environment,
)
from retryloom.replay.runner import CodexRunner
from retryloom.replay.isolation import run_environment
from retryloom.replay.subprocess import execute_process
from retryloom.storage.repository import load_replay_report
from test_codex_boundary import config
from test_phase6 import replay_fixture, engine


@pytest.fixture
def no_provider(monkeypatch):
    import retryloom.replay.runner as module
    monkeypatch.setattr(
        module, "execute_process",
        lambda *a, **k: pytest.fail("provider spawn forbidden"),
        raising=False,
    )


@pytest.fixture
def context(tmp_path):
    root = tmp_path / "retryloom-replay-offline"
    root.mkdir(mode=0o700)
    target = root / "repository"
    target.mkdir(mode=0o700)
    (target / ".git").mkdir(mode=0o700)
    env = run_environment(root, {}, 0)
    return target, env


def _approve(target, env):
    return approved_execution_environment(
        target, env, layout=ExecutionLayout.measured_run(target))


def test_cli_guest_manifest_runs_readonly_auth_preflight_and_gated_execute(tmp_path,no_provider):
    from test_guest_transport import FakeController, RUNTIME_IDENTITY, verified_transport
    from test_release_cli import lesson, plan, replay, repo, snapshot
    from retryloom.replay.runtime import LinuxGuestBoundary, descriptor_signing_bytes, load_signed_guest_transport

    root=repo(tmp_path)
    identity,digest=lesson(root)
    case=plan(root,tmp_path,identity,digest,model='offline-model',agent_version='0.162.1')
    evidence=tmp_path/'evidence'; evidence.mkdir()
    boundary=LinuxGuestBoundary(
        'sha256:'+'1'*64,'2'*64,'0.162.1','offline-model',root,
        Path(__file__).resolve().parents[1],evidence,
        ('auth.openai.com','chatgpt.com'),auth_state_ready=True,
        runtime_public_key=FakeController.public_key(),
    )
    service=FakeController(boundary)
    case_data=json.loads(case.read_text())
    config=tmp_path/'guest-runtime.json'
    trust_key=Ed25519PrivateKey.from_private_bytes(bytes(range(33, 65)))
    descriptor={
        'image_digest':boundary.image_digest,
        'artifact_sha256':boundary.artifact_sha256,
        'codex_version':boundary.codex_version,
        'model':boundary.model,
        'source_checkout':str(boundary.source_checkout),
        'evidence_directory':str(boundary.evidence_directory),
        'egress_hosts':list(boundary.egress_hosts),
        'auth_state_ready':True,
        'endpoint':str(service.endpoint),
        'runtime_public_key':boundary.runtime_public_key.hex(),
        'runtime_identity': RUNTIME_IDENTITY.as_dict(),
    }
    descriptor['descriptor_signature']=base64.b64encode(
        trust_key.sign(descriptor_signing_bytes(descriptor))
    ).decode()
    config.write_text(json.dumps(descriptor))
    config.chmod(0o600)
    trust_path=tmp_path/'guest-runtime.trust'
    trust_path.write_text(trust_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()+'\n')
    trust_path.chmod(0o600)
    trust_key_sha256=hashlib.sha256(trust_path.read_bytes()).hexdigest()
    transport=load_signed_guest_transport(config, trust_key_path=trust_path,
        trust_key_sha256=trust_key_sha256, host_target=root)
    case_data['guest_runtime_fingerprint']=transport.descriptor_fingerprint()
    case.write_text(json.dumps(case_data))
    before=snapshot(root)
    try:
        result=replay(root,case,'--guest-runtime',str(config),
                      '--guest-runtime-trust-key',str(trust_path),
                      '--guest-runtime-trust-key-sha256',trust_key_sha256)
        assert result.exit_code==0,result.output
        assert 'Preflight passed' in result.output
        assert snapshot(root)==before
        assert [request['operation'] for request in service.requests]==['status']
        from retryloom.git.repository import repository_state
        dbpath=root/'.retryloom/retryloom.db'
        excluded=tuple(Path(str(dbpath)+suffix) for suffix in ('','-wal','-shm','-journal'))
        before_state=repository_state(root,excluded_paths=excluded)
        executed=replay(root,case,'--guest-runtime',str(config),
                        '--guest-runtime-trust-key',str(trust_path),
                        '--guest-runtime-trust-key-sha256',trust_key_sha256,'--execute')
        assert executed.exit_code!=0
        assert 'AGENT_ERROR' in executed.output
        assert repository_state(root,excluded_paths=excluded)==before_state
        assert any(request['operation']=='run' for request in service.requests), executed.output
        assert any(request['operation']=='check' for request in service.requests), executed.output
    finally:
        service.close()


@pytest.mark.parametrize("boundary", [None, {}, "SYNTHETIC_SECRET_CANARY"])
def test_missing_or_invalid_boundary_never_spawns(boundary, no_provider, tmp_path):
    runner = CodexRunner(boundary=boundary)
    with pytest.raises(BoundaryConfigurationError) as error:
        runner.run("offline", tmp_path, [], 1, {"HOME": "host", "CODEX_HOME": "host"})
    assert "CANARY" not in str(error.value)


def test_valid_descriptor_accepted_but_unavailable_runtime_rejected(no_provider, context):
    boundary = CodexAuthBoundary.from_mapping(config())
    runner = CodexRunner(model=boundary.model, agent_version=boundary.codex_version, boundary=boundary)
    assert runner.boundary_metadata() == boundary.safe_metadata()
    with pytest.raises(BoundaryUnavailableError):
        runner.run("offline", context[0], [], 1, context[1])


def test_mutated_descriptor_revalidated(no_provider):
    boundary = CodexAuthBoundary.from_mapping(config())
    object.__setattr__(boundary, "proxy_endpoint", "https://user:CANARY@proxy.invalid/v1")
    runner = CodexRunner(model=boundary.model, agent_version=boundary.codex_version, boundary=boundary)
    with pytest.raises(BoundaryConfigurationError) as error:
        runner.validate_configuration()
    assert "CANARY" not in str(error.value)


def test_runner_identity_must_match_descriptor(no_provider):
    with pytest.raises(BoundaryConfigurationError, match="identity differs"):
        CodexRunner(boundary=CodexAuthBoundary.from_mapping(config())).validate_configuration()


@pytest.mark.parametrize("host_auth_environment", [False, True])
def test_host_runner_blocks_before_auth_access_or_provider_spawn(
    no_provider, host_auth_environment,
):
    from collections.abc import Mapping

    class AuthEnvironment(Mapping):
        values = {
            "CODEX_API_KEY": "SYNTHETIC_AUTH_CANARY",
            AUTH_ENVIRONMENT_MARKER: json.dumps(["CODEX_API_KEY"]),
        }

        def __getitem__(self, key):
            if key == "CODEX_API_KEY":
                pytest.fail("host runner read an authentication value")
            return self.values[key]

        def __iter__(self):
            return iter(self.values)

        def __len__(self):
            return len(self.values)

    class UnvalidatedRunner(CodexRunner):
        def validate_configuration(self):
            pass

    boundary = CodexAuthBoundary.from_mapping(config())
    runner = UnvalidatedRunner(
        model=boundary.model,
        agent_version=boundary.codex_version,
        boundary=boundary,
        host_auth_environment=host_auth_environment,
    )
    with pytest.raises(BoundaryUnavailableError, match="verified transport"):
        runner.run("offline", Path.cwd(), [], 1, AuthEnvironment())


def test_host_boundary_requires_isolated_checks_without_host_fallback(
    replay_fixture, no_provider, monkeypatch,
):
    import retryloom.replay.engine as engine_module

    monkeypatch.setattr(
        engine_module, "run_check",
        lambda *a, **k: pytest.fail("host check fallback forbidden"),
    )
    class UnvalidatedRunner(CodexRunner):
        def validate_configuration(self):
            pass

    boundary = CodexAuthBoundary.from_mapping(config())
    runner = UnvalidatedRunner(
        model=boundary.model,
        agent_version=boundary.codex_version,
        boundary=boundary,
    )
    assert runner.requires_isolated_checks

    report = engine(replay_fixture, runner).execute(
        replay_fixture[1], replay_fixture[2]
    )
    assert report.runs
    assert all(not check.success for run in report.runs for check in run.checks)


def test_disposable_context_and_runner_environment_allowlist(context):
    target, env = context
    env.update(OPENAI_API_KEY="SYNTHETIC_SECRET_CANARY", PATH="host-path", PYTHONPATH="host-path",
               HTTPS_PROXY="host-proxy", OTHER="unapproved")
    approved = CodexRunner()._execution_environment(target, env)
    assert set(approved) == {
        "HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
        "XDG_STATE_HOME", "XDG_DATA_HOME", "TMPDIR", "PYTHONPYCACHEPREFIX",
        "PYTHONHASHSEED", "RETRYLOOM_RUN_SEED", "TMP", "TEMP",
        "PYTHONDONTWRITEBYTECODE", "LANG", "LC_ALL", "TZ",
        "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_OPTIONAL_LOCKS",
        "GIT_NO_REPLACE_OBJECTS",
    }
    assert "CANARY" not in json.dumps(approved)
    assert env["PATH"] == "host-path"


@pytest.mark.parametrize("key", ["HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
    "XDG_STATE_HOME", "XDG_DATA_HOME", "TMPDIR", "PYTHONPYCACHEPREFIX"])
def test_no_host_state_fallback(context, key):
    target, env = context
    env[key] = "SYNTHETIC_PRIVATE_PATH"
    with pytest.raises(HostPolicyError) as error:
        _approve(target, env)
    assert "PRIVATE_PATH" not in str(error.value)
    del env[key]
    with pytest.raises(HostPolicyError):
        _approve(target, env)


def test_source_checkout_and_unrelated_target_rejected(context, tmp_path):
    source = Path(__file__).resolve().parents[1]
    for target in (source, tmp_path, Path("repository")):
        with pytest.raises(HostPolicyError):
            _approve(target, context[1])


@pytest.mark.parametrize("kind", ["target", "state", "git"])
def test_symlink_substitution_rejected(context, tmp_path, kind):
    target, env = context
    external = tmp_path / "outside"
    external.mkdir()
    path = {"target": target, "state": Path(env["CODEX_HOME"]), "git": target / ".git"}[kind]
    if kind == "target":
        (target / ".git").rmdir()
    path.rmdir()
    path.symlink_to(external, target_is_directory=True)
    with pytest.raises(HostPolicyError):
        _approve(target, env)


def test_offline_descendant_inherits_filtered_environment(context):
    target, env = context
    env["OPENAI_API_KEY"] = "SYNTHETIC_SECRET_CANARY"
    approved = _approve(target, env)
    # Local Python only. This proves environment inheritance, not OS confinement.
    child = "import os,json; print(json.dumps(dict(os.environ)))"
    parent = "import subprocess,sys; subprocess.run([sys.executable,'-B','-c'," + repr(child) + "],check=True)"
    result = execute_process([sys.executable, "-B", "-c", parent], target, approved, 5)
    assert result.success
    observed = json.loads(result.stdout)
    assert observed["CODEX_HOME"] == approved["CODEX_HOME"]
    assert "OPENAI_API_KEY" not in observed and "CANARY" not in result.stdout


@pytest.mark.parametrize("configured", [False, True])
def test_replay_boundary_failure_persisted_without_agent_runs(replay_fixture, no_provider, configured):
    _, case, lesson, database, _ = replay_fixture
    boundary = CodexAuthBoundary.from_mapping(config()) if configured else None
    runner = CodexRunner(boundary=boundary, model=boundary.model if boundary else None,
                        agent_version=boundary.codex_version if boundary else None)
    report = engine(replay_fixture, runner).execute(case, lesson)
    assert report.status == "INVALID_COMPARISON" and not report.runs
    stored = load_replay_report(database, report.id)
    assert stored.status == report.status and not stored.runs
    assert stored.metadata["execution_boundary"]["execution_ready"] is False
    assert "proxy.example" not in json.dumps(stored.model_dump(), default=str)
    assert database.execute("SELECT status FROM lessons").fetchone()[0] == "candidate"


def test_public_cli_execute_fails_closed_and_persists_rejection(tmp_path, no_provider):
    from test_release_cli import repo, lesson, plan, replay
    root = repo(tmp_path)
    identity, digest = lesson(root)
    result = replay(root, plan(root, tmp_path, identity, digest), "--execute")
    assert result.exit_code != 0 and "Traceback" not in result.output
    assert "INVALID_COMPARISON" in result.output
    import sqlite3
    with sqlite3.connect(root / ".retryloom" / "retryloom.db") as db:
        assert db.execute("SELECT status FROM replay_reports").fetchone()[0] == "INVALID_COMPARISON"
        assert db.execute("SELECT COUNT(*) FROM replay_runs").fetchone()[0] == 0

def test_public_cli_host_auth_rejected_before_auth_lookup_or_provider_spawn(
    tmp_path, no_provider, monkeypatch,
):
    from retryloom import cli_workflows
    from test_release_cli import lesson, plan, replay, repo

    monkeypatch.setattr(
        cli_workflows, "host_auth_environment_marker",
        lambda: pytest.fail("host-auth lookup forbidden"),
    )
    monkeypatch.setenv("CODEX_API_KEY", "SYNTHETIC_AUTH_CANARY")
    root = repo(tmp_path)
    identity, digest = lesson(root)
    result = replay(
        root, plan(root, tmp_path, identity, digest), "--host-auth", "--execute"
    )
    assert result.exit_code != 0
    assert "host-auth execution is currently unavailable" in result.output
    assert "SYNTHETIC_AUTH_CANARY" not in result.output

