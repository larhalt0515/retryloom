"""Synthetic authority issuance tests; no production authorization is issued."""
import copy
import hashlib
import pickle
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from retryloom.replay.injection import FrozenLesson
from retryloom.replay import host_boundary, host_policy, host_protocol


@pytest.fixture
def authority_factory(tmp_path, monkeypatch):
    monkeypatch.setattr(host_boundary, "_is_verified_deployment", lambda _: True)
    monkeypatch.setattr(host_policy, "_safe_directory", lambda path, **_: Path(path).stat())
    monkeypatch.setattr(host_policy, "_validate_fixed_path", lambda *args: None)
    monkeypatch.setattr(host_policy, "build_policy_binding",
                        lambda *args: SimpleNamespace(sha256="5" * 64))

    def factory(scope):
        base = tmp_path / scope
        base.mkdir(mode=0o700)
        work = base / "work"
        work.mkdir(mode=0o700)
        run_parent = base / "runs"
        run_parent.mkdir(mode=0o700)
        control = base / "control"
        control.mkdir(mode=0o700)
        (control / "sessions").mkdir(mode=0o700)
        source = base / "source"
        source.mkdir(mode=0o700)
        task = b"task\n"
        digest = hashlib.sha256(task).hexdigest()
        admin = {
            "work_root": str(work), "run_parent": str(run_parent),
            "control_root": str(control), "evidence_root": str(base / "evidence"),
            "approval_directory": str(base / "approvals"),
            "normal_home": str(base / "home"),
            "normal_codex_home": str(base / "home" / "codex"),
            "seed_repository": str(work / "repository"),
            "seed_state_root": str(work / "seed-state"), "seed_git": str(work / "seed.git"),
        }
        deployment = SimpleNamespace(
            deployment={
                "identity": {"trust_root": str(base / "trust")},
                "administration": admin,
                "execution": {"path_entries": ["/usr/bin"], "model": "model"},
            },
            source_inventory_sha256="1" * 64, deployment_sha256="2" * 64,
            supervisor_manifest_sha256="3" * 64, runtime_inventory_sha256="4" * 64,
        )
        authority = object.__new__(host_boundary.HostOperationAuthority)
        authorization = host_boundary.HostExecutionAuthorization(deployment, "case", scope)
        object.__setattr__(authorization, "state", "bound")
        object.__setattr__(authorization, "authority", authority)
        monkeypatch.setitem(host_boundary._authorizations, id(authorization), authorization)
        authority._deployment = deployment
        authority._authorization = authorization
        authority._case = SimpleNamespace(id="case", runs=2, repository=source, base_commit="a" * 40)
        authority._lesson = FrozenLesson.freeze("lesson")
        authority._entry = {"case_id": "case", "base_commit": "a" * 40,
                            "task": {"sha256": digest}, "checks_sha256": "6" * 64,
                            "configuration": {"sha256": "7" * 64},
                            "seed_seed": 17, "run_seeds": (0, 1)}
        authority._task = task
        authority._latch = host_boundary._DispatchLatch()
        authority._lock = threading.RLock()
        authority._pending_layout = None
        authority._roots = {}
        authority._operations = {}
        authority._active = None
        authority._next_number = 1
        authority._condition = "CONTROL"
        authority._seed_issued = False

        def clone(root, destination, seed):
            destination.mkdir(mode=0o700)
            for name in host_protocol.STATE_NAMES:
                (root / name).mkdir(mode=0o700)
        authority._clone = clone
        return authority
    return factory


def test_run_context_is_bound_to_reserved_slot_and_raw_file(authority_factory):
    authority = authority_factory("replay")
    owned = authority.create_run_layout()
    operation = authority.next_run(owned)
    context = host_policy.decode_operation_context(operation.context_raw)
    assert (context["condition"], context["run_number"], context["request"]["seed"]) == ("CONTROL", 1, 0)
    assert operation.prompt == b"task\n"
    path = Path(authority._deployment.deployment["administration"]["control_root"]) / "sessions" / context["run_id"] / "request-context.json"
    assert path.read_bytes() == operation.context_raw
    assert hashlib.sha256(path.read_bytes()).hexdigest() == operation.context_sha256
    for duplicate in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(host_protocol.ProtocolError):
            duplicate(operation)
    with pytest.raises(host_protocol.ProtocolError):
        authority.next_run(owned)
    with pytest.raises(host_protocol.ProtocolError):
        authority._latch.require_open()


def test_only_one_unconsumed_layout(authority_factory):
    authority = authority_factory("replay")
    authority.create_run_layout()
    with pytest.raises(host_protocol.ProtocolError):
        authority.create_run_layout()
    with pytest.raises(host_protocol.ProtocolError):
        authority._latch.require_open()


def test_seed_once_and_replay_scope_rejected(authority_factory):
    authority = authority_factory("seed")
    operation = authority.seed()
    context = host_policy.decode_operation_context(operation.context_raw)
    assert (context["condition"], context["run_number"], context["request"]["seed"]) == ("seed", None, 17)
    assert operation.prompt == b"task\n"

    context_path = (
        Path(authority._deployment.deployment["administration"]["control_root"]) /
        "sessions" / context["run_id"] / "request-context.json"
    )
    assert context_path.read_bytes() == operation.context_raw
    with pytest.raises(host_protocol.ProtocolError):
        authority.seed()
    replay = authority_factory("replay")
    with pytest.raises(host_protocol.ProtocolError):
        replay.seed()


def test_wrong_layout_or_operation_closes_latch(authority_factory):
    authority = authority_factory("replay")
    owned = authority.create_run_layout()
    with pytest.raises(host_protocol.ProtocolError):
        authority.next_run(copy.copy(owned))
    with pytest.raises(host_protocol.ProtocolError):
        authority.next_run(owned)


def test_run_slot_uses_authority_schedule_without_caller_selection(authority_factory):
    authority = authority_factory("replay")
    owned = authority.create_run_layout()
    with pytest.raises(TypeError):
        authority.next_run(owned, condition="REFLEX")

    operation = authority.next_run(owned)
    context = host_policy.decode_operation_context(operation.context_raw)
    assert (context["condition"], context["run_number"], context["request"]["seed"]) == (
        "CONTROL", 1, 0,
    )
    assert operation.prompt == b"task\n"


def test_host_clone_uses_pinned_git_and_only_registered_commit(tmp_path, monkeypatch):
    from retryloom.replay import isolation

    source = tmp_path / "source"
    source.mkdir()
    root = tmp_path / "run"
    root.mkdir()
    seed = root / "seed.git"
    destination = root / "repository"
    commit = "a" * 40
    commands = []

    def fake_execute(argv, cwd, env, timeout):
        commands.append(tuple(argv))
        assert argv[0] == "/fixed/git"
        assert timeout == 60
        args = argv[5:]
        if args[0] == "init":
            Path(args[-1]).mkdir()
        elif args[0] == "clone":
            Path(args[-1]).mkdir()
            (destination / ".git" / "objects" / "info").mkdir(parents=True)
        output = commit if args[0] in {"rev-parse", "rev-list"} else ""
        return SimpleNamespace(
            success=True, output_truncated=False, cleanup_error=None, stdout=output,
        )

    monkeypatch.setattr(isolation, "execute_process", fake_execute)
    assert isolation.create_host_clone(
        source, destination, seed, commit, "/fixed/git", {"PATH": "/fixed/bin"},
    ) == destination

    assert len(commands) == 7
    assert "--depth=1" in commands[1]
    assert commands[1][5:] == (
        "fetch", "--depth=1", "--no-tags", "--no-write-fetch-head", "--",
        str(source), f"{commit}:refs/heads/retryloom-base",
    )
    assert commands[4][5:] == ("rev-parse", "HEAD")
    assert commands[6][5:] == ("rev-list", "--all")
    assert "--no-local" in commands[3]
    assert "--no-hardlinks" in commands[3]
    assert (destination / ".git" / "objects" / "info" / "alternates").exists() is False


def test_transport_shares_only_its_own_authority_and_latch(authority_factory):
    authority = authority_factory("replay")
    transport = host_boundary.HostSupervisorTransport(
        authority._deployment, authority,
    )
    assert transport._authority is authority
    assert transport._dispatch_latch is authority._latch

    other = authority_factory("seed")
    with pytest.raises(host_protocol.ProtocolError):
        host_boundary.HostSupervisorTransport(authority._deployment, other)

    with pytest.raises(host_protocol.ProtocolError):
        transport.prepare(object())


def test_transport_rejects_execute_without_its_live_lease(authority_factory):
    authority = authority_factory("replay")
    transport = host_boundary.HostSupervisorTransport(
        authority._deployment, authority,
    )
    with pytest.raises(host_protocol.ProtocolError) as error:
        transport.execute(object())
    assert error.value.code == "lease_invalid"


def test_transport_rejects_forged_exact_type_without_lease_fields(authority_factory):
    authority = authority_factory("replay")
    transport = host_boundary.HostSupervisorTransport(
        authority._deployment, authority,
    )
    forged = object.__new__(host_protocol.PreparedHostExecution)
    with pytest.raises(host_protocol.ProtocolError) as error:
        transport.execute(forged)
    assert error.value.code == "lease_invalid"


@pytest.mark.parametrize("protected_name", [
    "source_repository", "trust_root", "work_root", "control_root", "evidence_root",
    "approval_directory", "normal_home", "normal_codex_home", "seed_repository",
    "seed_state_root", "seed_git",
])
def test_run_parent_cannot_overlap_protected_roots(authority_factory, protected_name):
    authority = authority_factory("replay")
    admin = authority._deployment.deployment["administration"]
    if protected_name == "source_repository":
        protected = authority._case.repository
    elif protected_name == "trust_root":
        protected = Path(authority._deployment.deployment["identity"]["trust_root"])
    else:
        protected = Path(admin[protected_name])
    unsafe_parent = protected / "runs"
    unsafe_parent.mkdir(parents=True, mode=0o700)
    admin["run_parent"] = str(unsafe_parent)

    with pytest.raises(host_protocol.ProtocolError) as error:
        authority.create_run_layout()
    assert error.value.code == "layout_invalid"
    assert list(unsafe_parent.iterdir()) == []


