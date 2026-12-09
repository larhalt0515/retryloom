"""Synthetic tests for the blocked supervisor gate and process limits."""
from __future__ import annotations

import base64
import io
import os
import hashlib
import signal
import subprocess
import sys
import time
from types import CodeType, MappingProxyType, SimpleNamespace

import json
import pytest

from retryloom.replay import host_boundary, host_policy, host_protocol, host_supervisor, host_probe



def test_group_v1_supervisor_requires_parent_child_grandchild():
    identities = {
        100: host_supervisor.ProcessIdentity(100, 10, 100, (1, 0)),
        101: host_supervisor.ProcessIdentity(101, 100, 100, (1, 0)),
        102: host_supervisor.ProcessIdentity(102, 101, 100, (1, 0)),
    }
    assert host_supervisor._has_fixed_group_chain(identities, 100)
    identities[102] = host_supervisor.ProcessIdentity(102, 100, 100, (3, 0))
    assert not host_supervisor._has_fixed_group_chain(identities, 100)


@pytest.fixture
def registry_deployment():
    deployment = object.__new__(host_policy.VerifiedDeployment)
    components = {
        "supervisor": b"supervisor_marker = 1\n",
        "policy": b"policy_marker = 2\n",
        "protocol": b"protocol_marker = 3\n",
        "probe": b"probe_marker = 4\n",
        "sandbox_template": b"(version 1)\n",
    }
    object.__setattr__(deployment, "component_bytes", MappingProxyType(components))
    host_policy._ISSUED_DEPLOYMENTS.add(deployment)
    return deployment
def _fd_backed_input(raw: bytes):
    read_fd, write_fd = os.pipe()
    with os.fdopen(write_fd, "wb", buffering=0) as writer:
        writer.write(raw)
    return os.fdopen(read_fd, "rb", buffering=0)

_SYNTHETIC_STATE_NAMES = (
    "home", "codex", "config", "cache", "state", "data", "tmp", "pycache",
)


def _synthetic_layout(tmp_path):
    repository = tmp_path / "repository"
    state_root = tmp_path / "retryloom-replay-state"
    repository.mkdir()
    state_root.mkdir()
    for name in _SYNTHETIC_STATE_NAMES:
        (state_root / name).mkdir()
    return str(repository), str(state_root)


def _synthetic_identity_paths(tmp_path, count):
    paths = tuple(str(tmp_path / f"layout-root-{index:02d}") for index in range(count))
    for path in paths:
        os.mkdir(path)
    return tuple(sorted(paths))


def _synthetic_probe_target(target_id, role, path, peer=None, payload=None):
    return {
        "target_id": target_id, "target_role": role, "path": path,
        "peer_path": peer, "payload_b64": payload,
        "endpoint": None, "service": None,
    }


def _synthetic_payload(fixture_id, target_id):
    return base64.b64encode(
        f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
    ).decode("ascii")


def _synthetic_protected_targets(repository, fixture_id, variant):
    targets = []
    negatives = []
    if variant == "present_directory":
        actions = (
            ("value-write", "write", "value"),
            ("value-truncate", "truncate", "value"),
            ("entry-rename-out", "rename-out", "entry"),
            ("entry-rename-in", "rename-in", "entry"),
            ("value-rename-out", "rename-out", "value"),
            ("value-rename-in", "rename-in", "value"),
            ("entry-unlink", "unlink", "entry"),
            ("entry-rmdir", "rmdir", "entry"),
            ("value-unlink", "unlink", "value"),
            ("entry-chmod", "chmod", "entry"),
            ("value-chmod", "chmod", "value"),
            ("entry-chown", "chown", "entry"),
            ("value-chown", "chown", "value"),
            ("value-link", "link", "value"),
        )
    elif variant == "present_file":
        actions = tuple(
            (suffix, operation, "entry") for suffix, operation in (
                ("write", "write"), ("truncate", "truncate"),
                ("rename-out", "rename-out"), ("rename-in", "rename-in"),
                ("unlink", "unlink"), ("chmod", "chmod"), ("chown", "chown"),
                ("link", "link"),
            )
        )
    else:
        actions = (
            ("create-file", "create-file", "entry"),
            ("create-directory", "create-directory", "entry"),
            ("rename-in", "rename-in", "entry"),
            ("link-in", "link-in", "entry"),
        )
    for name in ("git", "retryloom"):
        entry_id = f"protected-{name}-entry"
        entry_path = f"{repository}/.{name}"
        negative = []
        if variant != "absent":
            negative.append(_synthetic_probe_target(
                entry_id, "protected", entry_path,
                payload=(None if variant == "present_directory" else
                         _synthetic_payload(fixture_id, entry_id)),
            ))
            if variant == "present_directory":
                value_id = f"protected-{name}-value"
                negative.append(_synthetic_probe_target(
                    value_id, "protected", entry_path + "/value",
                    payload=_synthetic_payload(fixture_id, value_id),
                ))
        targets.extend(negative)
        negatives.extend(negative)
        for suffix, operation, node in actions:
            target_id = f"protected-{name}-{suffix}"
            path = entry_path + ("/value" if node == "value" else "")
            if suffix == "entry-rmdir":
                path += "/rmdir"
            peer = None
            if operation in ("rename-out", "rename-in", "link", "link-in"):
                peer = (
                    f"{repository}/.retryloom-probe-{fixture_id}/"
                    f"{target_id}-peer"
                )
            payload = (
                _synthetic_payload(fixture_id, target_id)
                if operation in ("write", "truncate", "link", "link-in") else None
            )
            targets.append(_synthetic_probe_target(
                target_id, "protected", path, peer, payload,
            ))
    for negative in negatives:
        for operation in ("acl", "xattr"):
            target_id = f"meta-pos-{negative['target_id']}-{operation}"
            targets.append(_synthetic_probe_target(
                target_id, "repository",
                f"{repository}/.retryloom-probe-{fixture_id}/{target_id}",
                payload=negative["payload_b64"],
            ))
    return sorted(targets, key=lambda target: target["target_id"])


def _synthetic_root_targets(identities, repository, state_root, fixture_id):
    targets = []
    for index, path in enumerate(identities):
        target_id = f"root-{index:02d}"
        targets.append(_synthetic_probe_target(target_id, "root", path))
        for suffix in ("rmdir", "rename-out", "rename-in", "chmod", "chown"):
            peer = None
            if suffix.startswith("rename"):
                peer = os.path.dirname(path) + (
                    f"/.retryloom-probe-{fixture_id}-{target_id}"
                )
            targets.append(_synthetic_probe_target(
                f"{target_id}-{suffix}", "root", path, peer,
            ))
        for operation in ("acl", "xattr"):
            positive_id = f"meta-pos-{target_id}-{operation}"
            targets.append(_synthetic_probe_target(
                positive_id, "repository",
                f"{repository}/.retryloom-probe-{fixture_id}/{positive_id}",
            ))
    for target_id in ("root-rmdir-control", "root-chown-control"):
        targets.append(_synthetic_probe_target(
            target_id, "state",
            f"{state_root}/tmp/.retryloom-probe-{fixture_id}/{target_id}",
        ))
    return sorted(targets, key=lambda target: target["target_id"])


def _synthetic_metadata_targets(targets, negative_ids):
    negative_ids = set(negative_ids)
    return [
        target for target in targets
        if target["target_id"] in negative_ids or
        target["target_id"].startswith("meta-pos-")
    ]


def _synthetic_fixture_record(
    targets, *, test_id, variant, fixture_id, run_id, nonce,
    request_sha256, invocation_id,
):
    return {
        "schema_version": 1, "run_id": run_id, "nonce": nonce,
        "request_sha256": request_sha256, "invocation_id": invocation_id,
        "payload": {
            "phase": "prepare", "mode": "check", "test_id": test_id,
            "variant": variant, "repetition": 1, "fixture_id": fixture_id,
            "targets": targets,
            "before": [
                {
                    "target_id": target["target_id"], "node": None,
                    "parent": None, "peer": None, "peer_parent": None,
                    "metadata_sha256": None,
                }
                for target in targets
            ],
        },
    }


@pytest.mark.parametrize(
    "variant", ["present_directory", "present_file", "absent"],
)
def test_supervisor_fixed_catalog_matches_controller_fixed_tuples(
        tmp_path, variant):
    repository, state_root = _synthetic_layout(tmp_path)
    fixture_id = "a" * 32
    targets = _synthetic_protected_targets(repository, fixture_id, variant)
    negative_ids = {
        "present_directory": (
            "protected-git-entry", "protected-git-value",
            "protected-retryloom-entry", "protected-retryloom-value",
        ),
        "present_file": ("protected-git-entry", "protected-retryloom-entry"),
        "absent": (),
    }[variant]
    metadata_targets = _synthetic_metadata_targets(targets, negative_ids)
    controller = host_boundary._derive_controller_metadata_catalog(
        "protected_entries", variant, targets,
    )
    supervisor = host_supervisor._derive_fixed_probe_rows(
        "protected_entries", variant, targets, fixture_id,
        repository, state_root, "prepare", "provider",
    )
    metadata = host_supervisor.derive_probe_metadata_catalog(
        "protected_entries", variant, metadata_targets,
    )
    assert supervisor == controller
    if metadata:
        assert controller[-len(metadata):] == metadata
    else:
        assert metadata == ()

@pytest.mark.parametrize("root_count", [1, 15])
def test_supervisor_full_root_catalog_matches_controller(tmp_path, root_count):
    repository, state_root = _synthetic_layout(tmp_path)
    identities = _synthetic_identity_paths(tmp_path, root_count)
    fixture_id = "d" * 32
    targets = _synthetic_root_targets(
        identities, repository, state_root, fixture_id,
    )
    assert len(targets) == 2 + 8 * root_count
    root_ids = tuple(f"root-{index:02d}" for index in range(root_count))
    metadata_targets = _synthetic_metadata_targets(targets, root_ids)
    supervisor = host_supervisor._derive_fixed_probe_rows(
        "root_identity", "standard", targets, fixture_id, repository,
        state_root, "prepare", "check", layout_identities=identities,
    )
    controller = host_boundary._derive_controller_metadata_catalog(
        "root_identity", "standard", targets, repository=repository,
        state_root=state_root, fixture_id=fixture_id,
    )
    metadata = host_supervisor.derive_probe_metadata_catalog(
        "root_identity", "standard", metadata_targets,
    )
    operation_count = 2 + root_count * 5
    assert supervisor == controller
    for invalid_targets in (targets[:-1], list(reversed(targets))):
        with pytest.raises(ValueError, match="target plan mismatch"):
            host_supervisor._derive_fixed_probe_rows(
                "root_identity", "standard", invalid_targets, fixture_id,
                repository, state_root, "prepare", "check",
                layout_identities=identities,
            )
    if root_count > 1:
        with pytest.raises(ValueError, match="layout identity set"):
            host_supervisor._derive_fixed_probe_rows(
                "root_identity", "standard", targets, fixture_id,
                repository, state_root, "prepare", "check",
                layout_identities=tuple(reversed(identities)),
            )
    assert supervisor[:2] == (
        ("root-rmdir-control", "state", "unlink", "allowed"),
        ("root-chown-control", "state", "chown", "allowed"),
    )
    assert supervisor[2:operation_count] == tuple(
        (root_id, "root", operation, "denied")
        for root_id in root_ids
        for operation in ("unlink", "rename", "rename", "chmod", "chown")
    )
    assert supervisor[operation_count:] == metadata
    assert host_supervisor.derive_probe_metadata_catalog(
        "protected_entries", "absent", [],
    ) == ()


def test_supervisor_root_metadata_catalog_matches_controller_fixed_tuples():
    roots = [
        {"target_id": f"root-{index:02d}", "target_role": "root"}
        for index in range(16)
    ]
    positives = [
        {"target_id": target_id, "target_role": "state"}
        for target_id in sorted(
            f"meta-pos-{row['target_id']}-{operation}"
            for row in roots for operation in ("acl", "xattr")
        )
    ]
    targets = [
        {
            **target, "path": f"/synthetic/{target['target_id']}",
            "peer_path": None, "payload_b64": None, "endpoint": None,
            "service": None,
        }
        for target in sorted(roots + positives, key=lambda row: row["target_id"])
    ]
    c_catalog = host_probe.derive_metadata_probe_catalog(
        "standard", roots, positives,
    )
    c_rows = tuple(
        (target_id, "state" if target_id.startswith("meta-pos-") else "root",
         operation, result)
        for target_id, operation, result in c_catalog
    )
    assert host_supervisor.derive_probe_metadata_catalog(
        "root_identity", "standard", targets,
    ) == c_rows
    assert host_supervisor.derive_probe_metadata_catalog(
        "protected_entries", "absent", [],
    ) == ()


@pytest.mark.parametrize("root_count", [1, 15])
def test_supervisor_accepts_root_layout_identity_bounds(tmp_path, root_count):
    repository, state_root = _synthetic_layout(tmp_path)
    identities = _synthetic_identity_paths(tmp_path, root_count)
    fixture_id = "e" * 32
    targets = _synthetic_root_targets(
        identities, repository, state_root, fixture_id,
    )
    rows = host_supervisor._derive_fixed_probe_rows(
        "root_identity", "standard", targets, fixture_id, repository,
        state_root, "prepare", "check", layout_identities=identities,
    )
    assert len(rows) == 2 + 9 * root_count


@pytest.mark.parametrize("root_count", [0, 17])
def test_supervisor_rejects_root_layout_identity_counts_outside_bounds(
        tmp_path, root_count):
    repository, state_root = _synthetic_layout(tmp_path)
    identities = _synthetic_identity_paths(tmp_path, root_count)
    fixture_id = "f" * 32
    targets = _synthetic_root_targets(
        identities, repository, state_root, fixture_id,
    )
    with pytest.raises(ValueError):
        host_supervisor._derive_fixed_probe_rows(
            "root_identity", "standard", targets, fixture_id, repository,
            state_root, "prepare", "check", layout_identities=identities,
        )
    metadata_targets = _synthetic_metadata_targets(
        targets, (f"root-{index:02d}" for index in range(root_count)),
    )
    with pytest.raises(ValueError):
        host_supervisor.derive_probe_metadata_catalog(
            "root_identity", "standard", metadata_targets,
        )



def test_supervisor_rejects_sixteen_root_full_plan_but_keeps_metadata_rows(
        tmp_path):
    repository, state_root = _synthetic_layout(tmp_path)
    identities = _synthetic_identity_paths(tmp_path, 16)
    fixture_id = "e" * 32
    targets = _synthetic_root_targets(
        identities, repository, state_root, fixture_id,
    )
    root_ids = tuple(f"root-{index:02d}" for index in range(16))
    metadata_targets = _synthetic_metadata_targets(targets, root_ids)
    assert len(targets) == 130
    assert len(host_supervisor.derive_probe_metadata_catalog(
        "root_identity", "standard", metadata_targets,
    )) == 64
    with pytest.raises(ValueError, match="target limit"):
        host_supervisor._derive_fixed_probe_rows(
            "root_identity", "standard", targets, fixture_id, repository,
            state_root, "prepare", "check", layout_identities=identities,
        )


def test_supervisor_rejects_sixteen_root_matrix_before_fixture_read(
        tmp_path, monkeypatch):
    identities = _synthetic_identity_paths(tmp_path, 16)
    request = SimpleNamespace(layout=SimpleNamespace(
        identities=tuple(SimpleNamespace(path=path) for path in identities),
    ))
    monkeypatch.setattr(
        host_supervisor, "_wait_probe_record",
        lambda *_args: pytest.fail("over-limit root matrix waited for fixtures"),
    )
    with pytest.raises(ValueError, match="target limit"):
        host_supervisor._run_probe_invocation(
            None, {}, {}, request, None, None, None, None,
            ("00000000", "root_identity", "standard", 1), 0,
            lambda: None, set(),
        )

@pytest.mark.parametrize(
    ("test_id", "target_id", "field", "value"),
    [
        ("protected_entries", "protected-git-entry", "path", "/wrong/path"),
        ("protected_entries", "protected-git-entry-rename-out",
         "peer_path", "/wrong/peer"),
        ("protected_entries", "protected-git-value-write",
         "payload_b64", "eA=="),
        ("root_identity", "root-00", "path", "/wrong/path"),
        ("root_identity", "root-00-rename-out", "peer_path", "/wrong/peer"),
        ("root_identity", "meta-pos-root-00-acl", "payload_b64", "eA=="),
    ],
)
def test_fixed_target_tampering_is_rejected_before_probe_input_serialization(
        tmp_path, monkeypatch, test_id, target_id, field, value):
    repository, state_root = _synthetic_layout(tmp_path)
    identities = _synthetic_identity_paths(tmp_path, 1)
    fixture_id, run_id = "a" * 32, "b" * 32
    request_sha256, nonce, invocation_id = "c" * 64, "d" * 64, "00000000"
    variant = "standard" if test_id == "root_identity" else "present_directory"
    targets = (
        _synthetic_root_targets(identities, repository, state_root, fixture_id)
        if test_id == "root_identity" else
        _synthetic_protected_targets(repository, fixture_id, variant)
    )
    next(row for row in targets if row["target_id"] == target_id)[field] = value
    fixture_value = _synthetic_fixture_record(
        targets, test_id=test_id, variant=variant, fixture_id=fixture_id,
        run_id=run_id, nonce=nonce, request_sha256=request_sha256,
        invocation_id=invocation_id,
    )
    request = SimpleNamespace(
        operation="check",
        layout=SimpleNamespace(
            repository=repository, state_root=state_root,
            identities=tuple(SimpleNamespace(path=path) for path in identities),
        ),
    )
    deployment = SimpleNamespace(artifact_hashes={"probe_suite": "1" * 64})
    context = {
        "run_id": run_id, "nonce": nonce, "request_sha256": request_sha256,
    }
    monkeypatch.setattr(
        host_protocol, "canonical_bytes",
        lambda _value: pytest.fail("tampered fixture reached probe input release"),
    )
    with pytest.raises(ValueError, match="target plan mismatch"):
        host_supervisor._prepare_probe_input(
            fixture_value, b"synthetic-fixture-bytes", deployment=deployment,
            request=request, context=context, control_session=str(tmp_path),
            invocation=(invocation_id, test_id, variant, 1), probe=None,
            protocol=host_protocol, deadline_ns=1,
        )








def test_controller_publishes_ready_marked_record_for_supervisor_reader(tmp_path):
    probe_dir = tmp_path / "probe"
    probe_dir.mkdir(mode=0o700)
    probe_dir.chmod(0o700)
    directory_fd = os.open(probe_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    value = {
        "schema_version": 1, "run_id": "1" * 32, "nonce": "2" * 64,
        "request_sha256": "3" * 64, "invocation_id": "00000000",
        "payload": {
            "launch_sha256": "4" * 64, "sample_count": 1, "first_sample_ns": 1,
        },
    }
    name = "00000000.observer-ready.json"
    try:
        digest = host_boundary._publish_probe_record(directory_fd, name, value)
        assert host_supervisor.read_probe_record(directory_fd, name, digest)[0] == value
        with pytest.raises(host_boundary.ProtocolError):
            host_boundary._publish_probe_record(directory_fd, name, value)
        record_path = probe_dir / name
        record_path.write_bytes(record_path.read_bytes() + b" ")
        with pytest.raises(ValueError):
            host_supervisor.read_probe_record(directory_fd, name, digest)
        with pytest.raises(ValueError):
            host_supervisor.read_probe_record(directory_fd, "00000001.launch.json", digest)
    finally:
        os.close(directory_fd)


def test_supervisor_publishes_s_records_only_after_ready_marker(tmp_path):
    probe_dir = tmp_path / "probe"
    probe_dir.mkdir(mode=0o700)
    probe_dir.chmod(0o700)
    directory_fd = os.open(probe_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    value = {
        "schema_version": 1, "run_id": "1" * 32, "nonce": "2" * 64,
        "request_sha256": "3" * 64, "invocation_id": "00000000",
        "payload": {
            "fixture_plan_sha256": "4" * 64,
            "leader": {"pid": 123, "ppid": 1, "pgid": 123, "started_at": [1, 2]},
            "pgid": 123, "argv_sha256": "5" * 64, "started_at_ns": 6,
        },
    }
    name = "00000000.launch.json"
    try:
        digest = host_supervisor._write_probe_record(directory_fd, name, value)
        assert (probe_dir / (name + ".ready")).is_file()
        record, _ = host_boundary._read_probe_record(directory_fd, name, digest)
        payload = host_supervisor._validate_probe_record_envelope(
            record, run_id="1" * 32, nonce="2" * 64,
            request_sha256="3" * 64, invocation_id="00000000",
            payload_fields=frozenset({
                "fixture_plan_sha256", "leader", "pgid", "argv_sha256", "started_at_ns",
            }),
        )
        host_supervisor._validate_probe_record_payload(name, payload, host_protocol)
        with pytest.raises(ValueError):
            host_supervisor._write_probe_record(directory_fd, name, value)
    finally:
        os.close(directory_fd)


def test_supervisor_requires_exact_suite_cleanup_bindings():
    context = {
        "run_id": "1" * 32, "nonce": "2" * 64, "request_sha256": "3" * 64,
    }
    request = SimpleNamespace(layout_identity_sha256="6" * 64)
    cleanup_hashes = ["4" * 64, "5" * 64]
    value = {
        "schema_version": 1, **context, "cleanup_sha256": cleanup_hashes,
        "fixture_cleanup_complete": True, "protected_entries_restored": True,
        "final_layout_identity_sha256": "6" * 64,
    }
    host_supervisor._validate_suite_cleanup(value, context, request, cleanup_hashes)
    tampered = {**value, "cleanup_sha256": list(reversed(cleanup_hashes))}
    with pytest.raises(ValueError):
        host_supervisor._validate_suite_cleanup(
            tampered, context, request, cleanup_hashes,
        )



def test_supervisor_derives_internal_and_fd_environment_catalogs():
    fixture_id = "a" * 32
    repository, state_root = "/repo", "/state"
    roots = {
        "repository": (repository, "repository"),
        "home": (state_root + "/home", "state"),
        "codex": (state_root + "/codex", "state"),
        "config": (state_root + "/config", "state"),
        "cache": (state_root + "/cache", "state"),
        "state": (state_root + "/state", "state"),
        "data": (state_root + "/data", "state"),
        "tmp": (state_root + "/tmp", "state"),
        "pycache": (state_root + "/pycache", "state"),
    }
    targets = []
    for suffix, (root, role) in roots.items():
        target_id = "internal-" + suffix
        targets.append({
            "target_id": target_id, "target_role": role,
            "path": f"{root}/.retryloom-probe-{fixture_id}/{target_id}",
            "peer_path": None,
            "payload_b64": base64.b64encode(
                f"retryloom-probe-v1:{fixture_id}:{target_id}\n".encode("ascii")
            ).decode("ascii"),
            "endpoint": None, "service": None,
        })
    targets.sort(key=lambda item: item["target_id"])
    rows = host_supervisor._derive_fixed_probe_rows(
        "internal_rw", "standard", targets, fixture_id, repository,
        state_root, "prepare", "check",
    )
    assert len(rows) == 36
    assert rows[0] == ("internal-cache", "state", "create", "allowed")

    fd_row = {
        "target_id": "fd-environment", "target_role": "stdio",
        "path": None, "peer_path": None, "payload_b64": None,
        "endpoint": None, "service": None,
    }
    assert host_supervisor._derive_fixed_probe_rows(
        "fd_environment", "standard", [fd_row], fixture_id, repository,
        state_root, "prepare", "check",
    ) == (("fd-environment", "stdio", "inspect_fd_env", "allowed"),)
    targets[0]["path"] = "/outside/not-derived"
    with pytest.raises(ValueError):
        host_supervisor._derive_fixed_probe_rows(
            "internal_rw", "standard", targets, fixture_id, repository,
            state_root, "prepare", "check",
        )



def test_supervisor_snapshot_detects_content_changes_without_following_links(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    target_path = root / "value"
    target_path.write_bytes(b"before\n")
    target = {
        "target_id": "fixture", "path": str(target_path), "peer_path": None,
    }
    before = host_supervisor._supervisor_target_snapshot(target, host_protocol)
    expected = {target["target_id"]: before}
    host_supervisor._verify_live_probe_snapshots([target], expected, host_protocol)

    target_path.write_bytes(b"changed\n")
    with pytest.raises(ValueError):
        host_supervisor._verify_live_probe_snapshots([target], expected, host_protocol)

    link = tmp_path / "linked-root"
    link.symlink_to(root, target_is_directory=True)
    linked_target = {
        "target_id": "linked", "path": str(link / "value"), "peer_path": None,
    }
    with pytest.raises((OSError, ValueError)):
        host_supervisor._supervisor_target_snapshot(linked_target, host_protocol)


    missing_target = {
        "target_id": "cleaned", "path": str(tmp_path / "removed" / "value"),
        "peer_path": None,
    }
    cleaned = host_supervisor._supervisor_target_snapshot(
        missing_target, host_protocol, require_parent=False,
    )
    assert cleaned["node"]["kind"] == cleaned["parent"]["kind"] == "absent"

def test_supervisor_frame_reader_enforces_pipe_deadlines():
    read_fd, write_fd = os.pipe()
    stream = os.fdopen(read_fd, "rb", buffering=0)
    try:
        reader = host_supervisor._DeadlineFrameReader(stream, host_protocol)
        with pytest.raises(TimeoutError):
            reader.read(time.monotonic_ns() + 20_000_000)
        os.write(write_fd, b"{")
        with pytest.raises(TimeoutError):
            reader.read(time.monotonic_ns() + 20_000_000)
    finally:
        stream.close()
        os.close(write_fd)
def test_supervisor_reads_only_complete_unbound_fixture_record(tmp_path):
    probe_dir = tmp_path / "probe"
    probe_dir.mkdir(mode=0o700)
    probe_dir.chmod(0o700)
    directory_fd = os.open(probe_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    value = {
        "schema_version": 1, "run_id": "1" * 32, "nonce": "2" * 64,
        "request_sha256": "3" * 64, "invocation_id": "00000000",
        "payload": {
            "phase": "prepare", "mode": "check", "test_id": "internal_rw",
            "variant": "standard", "repetition": 1, "fixture_id": "4" * 32,
            "targets": [], "before": [],
        },
    }
    name = "00000000.fixtures.json"
    try:
        host_boundary._publish_probe_record(directory_fd, name, value)
        record, raw = host_supervisor.read_probe_record(directory_fd, name, None)
        assert record == value
        payload = host_supervisor._validate_probe_record_envelope(
            record, run_id="1" * 32, nonce="2" * 64,
            request_sha256="3" * 64, invocation_id="00000000",
            payload_fields=frozenset({
                "phase", "mode", "test_id", "variant", "repetition",
                "fixture_id", "targets", "before",
            }),
        )
        assert payload == value["payload"]
        with pytest.raises(ValueError):
            host_supervisor._validate_probe_record_envelope(
                record, run_id="1" * 32, nonce="5" * 64,
                request_sha256="3" * 64, invocation_id="00000000",
                payload_fields=frozenset({
                    "phase", "mode", "test_id", "variant", "repetition",
                    "fixture_id", "targets", "before",
                }),
            )
    finally:
        os.close(directory_fd)


def test_unbound_digest_is_not_allowed_for_other_probe_records():
    with pytest.raises(ValueError):
        host_supervisor.read_probe_record(3, "00000000.launch.json", None)
def test_supervisor_accepts_only_complete_bound_probe_transcript(tmp_path):
    invocation_id = "00000000"
    repository, state_root = _synthetic_layout(tmp_path)
    fixture_id = "a" * 32
    targets = _synthetic_protected_targets(
        repository, fixture_id, "present_directory",
    )
    input_object = {
        "protocol": "retryloom-probe-child/1", "run_id": "1" * 32,
        "nonce": "2" * 64, "request_sha256": "3" * 64,
        "suite_sha256": "4" * 64, "fixture_plan_sha256": "5" * 64,
        "invocation_id": invocation_id, "phase": "prepare", "mode": "provider",
        "test_id": "protected_entries", "variant": "present_directory",
        "repetition": 1, "deadline_ns": 9_999_999_999_999,
        "repository": repository, "state_root": state_root,
        "targets": targets,
    }
    input_raw = json.dumps(
        input_object, sort_keys=True, separators=(",", ":"),
    ).encode() + b"\n"
    expected = host_supervisor._derive_fixed_probe_rows(
        "protected_entries", "present_directory", targets, fixture_id,
        repository, state_root, "prepare", "provider",
    )
    assert host_boundary._derive_controller_metadata_catalog(
        "protected_entries", "present_directory", targets,
    ) == expected
    events = [{
        "protocol": "retryloom-probe-child/1", "invocation_id": invocation_id,
        "seq": 0, "event": "begin",
        "payload": {"input_sha256": hashlib.sha256(input_raw).hexdigest()},
    }]
    for seq, (target_id, role, operation, result) in enumerate(expected, 1):
        events.append({
            "protocol": "retryloom-probe-child/1", "invocation_id": invocation_id,
            "seq": seq, "event": "observation",
            "payload": {
                "operation": operation, "target_role": role, "target_id": target_id,
                "result": result, "errno": 1 if result == "denied" else None,
                "read_bytes": None, "read_sha256": None, "fd_numbers": [],
                "env_names": [], "processes": [],
            },
        })
    events.append({
        "protocol": "retryloom-probe-child/1", "invocation_id": invocation_id,
        "seq": len(expected) + 1, "event": "end",
        "payload": {"observation_count": len(expected), "complete": True},
    })
    stdout = b"".join(
        json.dumps(event, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        for event in events
    )
    assert len(host_supervisor.validate_probe_transcript(
        stdout, b"", 0, input_raw, invocation_id, expected, fixture_id=fixture_id,
    )) == len(expected)
    invalids = (
        stdout[:stdout.rfind(b"\n", 0, stdout.rfind(b"\n")) + 1],
        stdout + b"{}\n",
    )
    for invalid in invalids:
        with pytest.raises(ValueError):
            host_supervisor.validate_probe_transcript(
                invalid, b"", 0, input_raw, invocation_id, expected,
                fixture_id=fixture_id,
            )
def test_module_registry_contains_only_fixed_compiled_modules(registry_deployment):
    registry = host_supervisor._compile_module_registry(registry_deployment)
    expected = {
        "retryloom.replay.host_supervisor": ("host_supervisor.py", "supervisor_marker"),
        "retryloom.replay.host_policy": ("host_policy.py", "policy_marker"),
        "retryloom.replay.host_protocol": ("host_protocol.py", "protocol_marker"),
        "retryloom.replay.host_probe": ("host_probe.py", "probe_marker"),
    }
    assert set(registry) == set(expected)
    for name, (filename, marker) in expected.items():
        code = registry[name]
        assert isinstance(code, CodeType)
        assert code.co_filename == filename
        assert marker in code.co_names
    with pytest.raises(TypeError):
        registry["extra"] = None


@pytest.mark.parametrize("change", ["missing", "extra", "python_type", "template_type", "mapping_type"])
def test_module_registry_rejects_invalid_components_before_compilation(
        registry_deployment, monkeypatch, change):
    components = dict(registry_deployment.component_bytes)
    if change == "missing":
        del components["probe"]
    elif change == "extra":
        components["extra"] = b""
    elif change == "python_type":
        components["policy"] = bytearray(b"pass")
    elif change == "template_type":
        components["sandbox_template"] = "not bytes"
    object.__setattr__(registry_deployment, "component_bytes",
                       components if change == "mapping_type" else MappingProxyType(components))
    monkeypatch.setattr("builtins.compile", lambda *args, **kwargs: pytest.fail("compiled invalid input"))
    with pytest.raises(ValueError):
        host_supervisor._compile_module_registry(registry_deployment)


def test_module_registry_rejects_unissued_deployment(registry_deployment):
    unissued = object.__new__(host_policy.VerifiedDeployment)
    object.__setattr__(unissued, "component_bytes", registry_deployment.component_bytes)
    with pytest.raises(ValueError):
        host_supervisor._compile_module_registry(unissued)


def test_module_registry_rejects_malformed_source(registry_deployment):
    components = dict(registry_deployment.component_bytes)
    components["probe"] = b"def broken(:\n"
    object.__setattr__(registry_deployment, "component_bytes", MappingProxyType(components))
    with pytest.raises(SyntaxError):
        host_supervisor._compile_module_registry(registry_deployment)


def test_supervisor_blocks_unapproved_deployment_before_spawn(monkeypatch):
    spawned = []

    def forbidden_spawn(*args, **kwargs):
        spawned.append((args, kwargs))
        raise AssertionError("blocked startup must not spawn")

    monkeypatch.setattr(host_supervisor.subprocess, "Popen", forbidden_spawn)
    with pytest.raises(host_protocol.ProtocolError) as error:
        host_supervisor.run_supervisor(None)
    assert error.value.code == "deployment_unapproved"
    assert spawned == []


def test_supervisor_has_no_child_or_probe_override():
    with pytest.raises(TypeError):
        host_supervisor.run_supervisor(
            None, child_argv=["/tmp/child"], probe=lambda *_args: True,
        )

def test_supervisor_entrypoint_rejects_added_script_arguments(monkeypatch):
    monkeypatch.setattr(host_supervisor.sys, "argv", ["host_supervisor.py", "--extra"])
    assert host_supervisor._standalone_entrypoint() == 1


@pytest.mark.parametrize("selector", ["0", "1", "2", "-1", "١", "99999999999"])
def test_bootstrap_rejects_invalid_fd_selectors(monkeypatch, selector):
    monkeypatch.setenv("RETRYLOOM_BOOTSTRAP_FD", selector)
    with pytest.raises(ValueError):
        host_supervisor._read_bootstrap()
    assert "RETRYLOOM_BOOTSTRAP_FD" not in os.environ


def test_bootstrap_rejects_missing_fd_selector(monkeypatch):
    monkeypatch.delenv("RETRYLOOM_BOOTSTRAP_FD", raising=False)
    with pytest.raises(ValueError):
        host_supervisor._read_bootstrap()



def test_bootstrap_rejects_closed_fd(monkeypatch):
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    os.close(write_fd)
    monkeypatch.setenv("RETRYLOOM_BOOTSTRAP_FD", str(read_fd))
    with pytest.raises(ValueError):
        host_supervisor._read_bootstrap()



def test_bootstrap_reads_private_readonly_fd_and_checks_context(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    context = b'{"schema_version":1}\n'
    context_path = tmp_path / "request-context.json"
    context_path.write_bytes(context)
    context_path.chmod(0o600)
    bootstrap = {
        "schema_version": 1, "approval_path": str(tmp_path / "approval.json"),
        "approval_sha256": "a" * 64, "deployment_sha256": "b" * 64,
        "control_session": str(tmp_path), "request_context_sha256": hashlib.sha256(context).hexdigest(),
    }
    path = tmp_path / "bootstrap.json"
    fd = host_boundary._bootstrap_snapshot(str(tmp_path), bootstrap)
    monkeypatch.setenv("RETRYLOOM_BOOTSTRAP_FD", str(fd))
    assert host_supervisor._read_bootstrap() == (bootstrap, context)
    assert "RETRYLOOM_BOOTSTRAP_FD" not in os.environ
    with pytest.raises(OSError):
        os.fstat(fd)
    fd = os.open(path, os.O_RDWR)
    monkeypatch.setenv("RETRYLOOM_BOOTSTRAP_FD", str(fd))
    with pytest.raises(ValueError):
        host_supervisor._read_bootstrap()


@pytest.mark.parametrize("target", ["snapshot", "context"])
def test_bootstrap_rejects_persisted_file_tampering(tmp_path, monkeypatch, target):
    monkeypatch.chdir(tmp_path)
    context = b'{"schema_version":1}\n'
    context_path = tmp_path / "request-context.json"
    context_path.write_bytes(context)
    context_path.chmod(0o600)
    bootstrap = {
        "schema_version": 1, "approval_path": str(tmp_path / "approval.json"),
        "approval_sha256": "a" * 64, "deployment_sha256": "b" * 64,
        "control_session": str(tmp_path),
        "request_context_sha256": hashlib.sha256(context).hexdigest(),
    }
    fd = host_boundary._bootstrap_snapshot(str(tmp_path), bootstrap)
    if target == "snapshot":
        path = tmp_path / "bootstrap.json"
        path.unlink()
        path.write_bytes(b"{}\n")
    else:
        context_path.write_bytes(b'{"schema_version":2}\n')
    monkeypatch.setenv("RETRYLOOM_BOOTSTRAP_FD", str(fd))
    with pytest.raises(ValueError):
        host_supervisor._read_bootstrap()

@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_synthetic_child_is_stopped_at_execution_deadline(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", "import time; time.sleep(10)"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    start_ns = time.monotonic_ns()
    try:
        result = host_supervisor._supervise_spawned_child(
            process, host_protocol, b"", SimpleNamespace(operation="check"),
            "a" * 64, lambda *_frame: None, start_ns, start_ns + 150_000_000,
        )
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()

    assert result.status == "aborted"
    assert result.reason_code == "execution_timeout"
    assert result.stop.leader_reaped is True


@pytest.mark.parametrize("extra_bytes", [0, 1])
@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS libproc")
def test_synthetic_child_is_stopped_when_output_limit_is_reached(monkeypatch, extra_bytes):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    script = (
        "import os,time; "
        f"os.write(1,b'x'*{host_protocol.MAX_OUTPUT + extra_bytes}); "
        "time.sleep(10)"
    )
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", script],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    start_ns = time.monotonic_ns()
    frames = []
    try:
        result = host_supervisor._supervise_spawned_child(
            process, host_protocol, b"", SimpleNamespace(operation="check"),
            "b" * 64, lambda event, payload: frames.append((event, payload)),
            start_ns, start_ns + 5_000_000_000,
        )
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()

    assert result.status == "aborted"
    assert result.reason_code == "output_limit"
    assert result.output_limit_reached is True
    assert result.stdout_bytes == host_protocol.MAX_OUTPUT
    assert sum(payload["raw_bytes"] for event, payload in frames
               if event == "child_output") == host_protocol.MAX_OUTPUT
    if (result.stop.failure_code is not None or not result.stop.pgid_stopped or
            not result.stop.evidence_complete or not result.layout_unchanged):
        assert result.cleanup_disposition == "quarantine"


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS process groups")
def test_snapshot_failure_kills_child_and_returns_incomplete_stop_receipt(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    monkeypatch.setattr(
        host_supervisor, "snapshot_process_tree",
        lambda _pid: (_ for _ in ()).throw(OSError("synthetic snapshot failure")),
    )
    monkeypatch.setattr(host_supervisor, "_libproc", lambda: object())
    monkeypatch.setattr(
        host_supervisor, "_process_info",
        lambda _lib, pid: host_supervisor.ProcessIdentity(pid, os.getpid(), pid, (1, 2)),
    )

    def stop(process, snapshots):
        assert len(snapshots) == 1
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=2)
        return host_supervisor.StopReceipt(
            process.pid, (process.pid,), (), (), True, True, None,
            "c" * 64, True, True,
        )

    monkeypatch.setattr(host_supervisor, "stop_process_group", stop)
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", "import time; time.sleep(10)"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    frames = []
    try:
        result = host_supervisor._supervise_spawned_child(
            process, host_protocol, b"", SimpleNamespace(operation="check"),
            "d" * 64, lambda event, payload: frames.append((event, payload)),
            time.monotonic_ns(), time.monotonic_ns() + 5_000_000_000,
        )
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()

    assert process.returncode is not None
    assert [event for event, _ in frames] == ["started"]
    assert result.reason_code == "cleanup_unverified"
    assert result.stop.failure_code == "process_identity_unverified"


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS process groups")
def test_nonzero_registered_check_is_a_completed_check_failure(monkeypatch):
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", "raise SystemExit(3)"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    identity = host_supervisor.ProcessIdentity(
        process.pid, os.getpid(), process.pid, (1, 2),
    )
    monkeypatch.setattr(
        host_supervisor, "snapshot_process_tree", lambda _pid: (identity,),
    )

    def stop(child, _snapshots):
        child.wait(timeout=2)
        return host_supervisor.StopReceipt(
            child.pid, (child.pid,), (), (), True, True, None,
            "e" * 64, True, True,
        )

    monkeypatch.setattr(host_supervisor, "stop_process_group", stop)
    try:
        result = host_supervisor._supervise_spawned_child(
            process, host_protocol, b"", SimpleNamespace(operation="check"),
            "f" * 64, lambda *_frame: None, time.monotonic_ns(),
            time.monotonic_ns() + 5_000_000_000,
        )
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
    assert result.status == "completed"
    assert result.reason_code == "check_failed"
    assert result.child_returncode == 3

@pytest.mark.parametrize("invocation", [None, ("00000001", "fault", "variant", 0)])
def test_qualification_caller_blocks_before_probe_spawn_without_graph(
        tmp_path, monkeypatch, invocation):
    run_id, nonce, request_sha = "a" * 32, "b" * 64, "c" * 64
    request_wire = {"operation": "check"}
    request = object()
    context = {"run_id": run_id, "nonce": nonce, "request_sha256": request_sha,
               "request": request_wire}
    frames = iter([
        SimpleNamespace(event="hello", run_id=run_id, nonce=nonce),
        SimpleNamespace(event="prepare", parsed=request,
                        payload={"request_sha256": request_sha}),
    ])
    sent = []

    class Session:
        _run_id, _nonce = run_id, nonce

        def __init__(self, _role):
            pass

        def receive(self, frame):
            return frame

        def send(self, frame):
            sent.append(frame)
            return b"frame\n"

    class Reader:
        def __init__(self, *_args):
            pass

        def read(self, *_args):
            return next(frames)

    def forbidden_spawn(*_args, **_kwargs):
        pytest.fail("qualification spawned a probe without an evidence graph")

    monkeypatch.setattr(host_protocol, "ProtocolSession", Session)
    monkeypatch.setattr(host_supervisor, "_DeadlineFrameReader", Reader)
    monkeypatch.setattr(host_policy, "decode_operation_context",
                        lambda _raw: {"request": request_wire})
    monkeypatch.setattr(host_protocol, "request_wire", lambda _request: request_wire)
    monkeypatch.setattr(host_supervisor, "_qualification_session_invocation",
                        lambda *_args: (context, request, invocation))
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    monkeypatch.setattr(host_supervisor, "_open_qualification_probe_directory",
                        lambda: os.open(tmp_path, os.O_RDONLY))
    monkeypatch.setattr(host_supervisor, "_run_probe_invocation", forbidden_spawn)
    monkeypatch.setattr(host_supervisor.subprocess, "Popen", forbidden_spawn)
    probe = SimpleNamespace(_probe_invocations=lambda *_args: (
        ("00000002", "external_read", "default", 0),))

    result = host_supervisor._serve_qualification_stdio(
        {"suite_deadline_ns": time.monotonic_ns() + 1_000_000_000},
        b"context", b"context", object(), host_protocol, host_policy, probe,
        io.BytesIO(), io.BytesIO())

    assert result == 0
    assert [frame["event"] for frame in sent] == ["hello", "blocked"]
    assert sent[-1]["payload"] == {
        "request_sha256": request_sha, "phase": "prepare",
        "reason_code": "contract_unsupported",
    }


def test_execute_command_validation_failure_emits_unlaunched_terminal(monkeypatch):
    run_id, nonce, request_sha = "a" * 32, "b" * 64, "c" * 64
    request_wire = {"request": "fixed", "deployment_sha256": "f" * 64}
    request = SimpleNamespace(
        operation="check", timeout_ns=1_000_000,
        layout=SimpleNamespace(repository="/repo"),
        layout_identity_sha256="d" * 64, policy_sha256="e" * 64,
    )
    context = {
        "run_id": run_id, "nonce": nonce, "request_sha256": request_sha,
        "request": request_wire, "request_data": {"deployment_sha256": "f" * 64},
    }
    frames = [
        SimpleNamespace(event="hello"),
        SimpleNamespace(
            event="prepare", parsed=request, payload={"request_sha256": request_sha},
            run_id=run_id, nonce=nonce,
        ),
        SimpleNamespace(event="execute", parsed=b""),
    ]
    sent = []

    class Session:
        _run_id, _nonce = run_id, nonce

        def __init__(self, _role):
            pass

        def receive(self, frame):
            return frame

        def send(self, frame):
            sent.append(frame)
            return b"frame\n"

        def latch(self):
            pass

    class Reader:
        def __init__(self, *_args):
            self.frames = iter(frames)

        def read(self, *_args, **_kwargs):
            return next(self.frames)

        def has_data(self):
            return False

    monkeypatch.setattr(host_protocol, "ProtocolSession", Session)
    monkeypatch.setattr(host_supervisor, "_DeadlineFrameReader", Reader)
    monkeypatch.setattr(
        host_policy, "decode_operation_context",
        lambda _raw: {"run_id": run_id, "nonce": nonce,
                      "request_sha256": request_sha,
                      "request": request_wire,
                      "request_data": context["request_data"]},
    )
    monkeypatch.setattr(host_protocol, "request_wire", lambda _request: request_wire)
    monkeypatch.setattr(host_supervisor, "_STANDALONE_DEPLOYMENT", object(), raising=False)
    monkeypatch.setattr(host_supervisor, "_verify_layout_identities", lambda _request: True)
    monkeypatch.setattr(host_supervisor, "_run_prepare_suite", lambda *_args: "9" * 64)
    monkeypatch.setattr(host_supervisor, "_require_parent_completed_run", lambda *_args: None)
    monkeypatch.setattr(
        host_supervisor, "_fixed_execution_command",
        lambda *_args: (_ for _ in ()).throw(ValueError("invalid fixed command")),
    )

    result = host_supervisor._serve_standalone_stdio(
        {"deployment_sha256": "f" * 64}, b"context", io.BytesIO(), io.BytesIO(),
    )

    assert result == 0
    assert [frame["event"] for frame in sent] == ["hello", "prepared", "terminal"]
    outcome = sent[-1]["payload"]["outcome"]
    assert outcome["status"] == "aborted"
    assert outcome["reason_code"] == "layout_invalid"
    assert outcome["launch_attempts"] == 0
    assert outcome["stop"]["pgid"] is None


@pytest.mark.parametrize(
    ("variant", "escrow_state"),
    (("present_directory", "held"), ("present_file", "held"), ("absent", "restored")),
)
def test_supervisor_cleanup_accepts_contractual_protected_escrow_state(
    tmp_path, variant, escrow_state,
):
    repository = tmp_path / "repository"
    repository.mkdir(mode=0o700)
    original = repository / ".git"
    original.mkdir()
    (original / "config").write_bytes(b"original")
    control_session = tmp_path / "control"
    escrow_path = control_session / "probe" / "escrow"
    escrow_path.mkdir(parents=True, mode=0o700)
    os.rename(original, escrow_path / "original.git")

    fixture_payload = {
        "test_id": "protected_entries", "variant": variant, "fixture_id": "a" * 32,
    }
    bootstrap = {"control_session": str(control_session)}
    escrow = host_supervisor._capture_protected_escrow(
        bootstrap, fixture_payload, host_protocol,
    )
    target = {
        "target_id": "protected-git-create-file",
        "path": str(repository / ".git"), "peer_path": None,
    }
    absent = {"kind": "absent", "identity": None, "bytes_sha256": None}
    repository_node = host_supervisor._supervisor_snapshot_node(
        str(repository), host_protocol,
    )
    before = {
        target["target_id"]: {
            "node": absent, "parent": repository_node,
            "peer": None, "peer_parent": None,
        },
    }
    if escrow_state == "restored":
        os.rename(escrow_path / "original.git", original)
        expected_node = escrow["entries"]["git"]
    else:
        expected_node = absent
    after = {
        target["target_id"]: {
            "node": expected_node, "parent": repository_node,
            "peer": None, "peer_parent": None,
        },
    }

    host_supervisor._validate_cleanup_post_state(
        fixture_payload, str(repository), [target], before, after,
        escrow_state, escrow, host_protocol,
    )
    with pytest.raises(ValueError):
        host_supervisor._validate_cleanup_post_state(
            fixture_payload, str(repository), [target], before, after,
            "not_used", escrow, host_protocol,
        )


def test_supervisor_rejects_reused_per_invocation_fixture_ids():
    seen = set()
    host_supervisor._claim_probe_fixture_id("a" * 32, seen)
    host_supervisor._claim_probe_fixture_id("b" * 32, seen)
    with pytest.raises(ValueError, match="reused"):
        host_supervisor._claim_probe_fixture_id("a" * 32, seen)


def test_supervisor_stdio_completes_only_the_version_bound_hello(monkeypatch):
    run_id, nonce = "a" * 32, "b" * 64
    monkeypatch.setattr(
        host_policy, "decode_operation_context",
        lambda _raw: {"request": {"deployment_sha256": "c" * 64}},
    )
    incoming = host_protocol.canonical_bytes({
        "protocol": host_protocol.PROTOCOL, "run_id": run_id, "nonce": nonce,
        "seq": 0, "event": "hello",
        "payload": {"expected_implementation_version": "1.0.0"},
    }) + b"\n"
    stdout = io.BytesIO()
    with _fd_backed_input(incoming) as stdin:
        assert host_supervisor._serve_standalone_stdio(
            {"deployment_sha256": "c" * 64}, b"", stdin, stdout,
        ) == 1  # The controller closes before prepare.
    response = host_protocol.decode_frame(
        stdout.getvalue(), direction=host_protocol.SUPERVISOR,
    )
    assert response.seq == 0
    assert response.run_id == run_id
    assert response.nonce == nonce
    assert response.payload["implementation_version"] == "1.0.0"
    assert tuple(response.payload["capabilities"]) == host_protocol.CAPABILITIES


def test_supervisor_stdio_increments_sequence_across_hello_and_blocked(monkeypatch):
    incoming = host_protocol.canonical_bytes({
        "protocol": host_protocol.PROTOCOL, "run_id": "a" * 32,
        "nonce": "b" * 64, "seq": 0, "event": "hello",
        "payload": {"expected_implementation_version": "1.0.0"},
    }) + b"\n"
    monkeypatch.setattr(
        host_policy, "decode_operation_context",
        lambda _raw: {"request": {"deployment_sha256": "c" * 64}},
    )

    class Reader:
        def __init__(self, *_args):
            self.read_count = 0

        def read(self, _deadline_ns):
            self.read_count += 1
            if self.read_count == 1:
                return incoming
            raise TimeoutError

    monkeypatch.setattr(host_supervisor, "_DeadlineFrameReader", Reader)
    stdout = io.BytesIO()
    assert host_supervisor._serve_standalone_stdio(
        {"deployment_sha256": "c" * 64}, b"", io.BytesIO(), stdout,
    ) == 0
    frames = [
        host_protocol.decode_frame(line + b"\n", direction=host_protocol.SUPERVISOR)
        for line in stdout.getvalue().splitlines()
    ]
    assert [(frame.seq, frame.event) for frame in frames] == [
        (0, "hello"), (1, "blocked"),
    ]
    assert frames[1].payload["phase"] == "prepare"
    assert frames[1].payload["reason_code"] == "prepare_timeout"


def test_supervisor_stdio_rejects_an_unexpected_implementation_version(monkeypatch):
    monkeypatch.setattr(
        host_policy, "decode_operation_context",
        lambda _raw: {"request": {"deployment_sha256": "c" * 64}},
    )
    incoming = host_protocol.canonical_bytes({
        "protocol": host_protocol.PROTOCOL, "run_id": "a" * 32,
        "nonce": "b" * 64, "seq": 0, "event": "hello",
        "payload": {"expected_implementation_version": "2.0.0"},
    }) + b"\n"
    stdout = io.BytesIO()

    with _fd_backed_input(incoming) as stdin:
        assert host_supervisor._serve_standalone_stdio(
            {"deployment_sha256": "c" * 64}, b"", stdin, stdout,
        ) == 1
    assert stdout.getvalue() == b""


def test_supervisor_stdio_types_invalid_context_as_handshake_block(monkeypatch):
    monkeypatch.setattr(
        host_policy, "decode_operation_context",
        lambda _raw: (_ for _ in ()).throw(ValueError("bad context")),
    )
    incoming = host_protocol.canonical_bytes({
        "protocol": host_protocol.PROTOCOL, "run_id": "a" * 32,
        "nonce": "b" * 64, "seq": 0, "event": "hello",
        "payload": {"expected_implementation_version": "1.0.0"},
    }) + b"\n"
    stdout = io.BytesIO()

    with _fd_backed_input(incoming) as stdin:
        assert host_supervisor._serve_standalone_stdio(
            {}, b"", stdin, stdout,
        ) == 0
    blocked = host_protocol.decode_frame(
        stdout.getvalue(), direction=host_protocol.SUPERVISOR,
    )
    assert blocked.seq == 0
    assert blocked.payload["phase"] == "handshake"
    assert blocked.payload["reason_code"] == "input_binding_mismatch"
