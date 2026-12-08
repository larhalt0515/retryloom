"""Stdlib-only host boundary pins and manifest parsing.

The expected manifest digest must come from an independent deployment record;
this module never upgrades a self-reported digest into a trust decision.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import unicodedata
import weakref
from types import MappingProxyType

from . import host_protocol as _protocol


_MANIFEST_FIELDS = {
    "schema_version", "implementation_version", "protocol_version",
    "supported_os", "codex_contract", "components",
}
_COMPONENTS = {"supervisor", "policy", "protocol", "probe", "sandbox_template"}
_COMPONENT_PATHS = {
    "supervisor": "host_supervisor.py",
    "policy": "host_policy.py",
    "protocol": "host_protocol.py",
    "probe": "host_probe.py",
    "sandbox_template": "host_sandbox.sb",
}
_PROTOCOL_VERSION = "retryloom-host-supervisor/2"
_CONTRACT_ID = "host_supervised_pgid_v1"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_MANIFEST_BYTES = 65536
_MAX_DEPLOYMENT_BYTES = 1 << 20
_MAX_INVENTORY_BYTES = 16 << 20
_MAX_POLICY_BYTES = 1 << 20
_MAX_REVIEW_BYTES = 4 << 20
_MAX_COMPLETION_BYTES = 65_536
_MAX_SBPL_BYTES = 1 << 20
_MAX_RUNTIME_FILE_BYTES = 16 << 30
_MAX_RUNTIME_TOTAL_BYTES = 256 << 30
_MAX_LAUNCH_CONFIG_BYTES = 65_536
_LAUNCH_CONFIG_FIELDS = frozenset({
    "schema_version", "controller_path", "trust_root", "work_root",
    "approval_path",
})


class HostPolicyError(ValueError):
    """A static host-boundary policy or identity check failed."""


HOST_AUTH_ENV_KEYS = ("OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN")
AUTH_ENVIRONMENT_MARKER = "RETRYLOOM_AUTH_ENVIRONMENT_JSON"
_STATE_PATHS = {
    "HOME": "home", "CODEX_HOME": "codex", "XDG_CONFIG_HOME": "config",
    "XDG_CACHE_HOME": "cache", "XDG_STATE_HOME": "state", "XDG_DATA_HOME": "data",
    "TMPDIR": "tmp", "PYTHONPYCACHEPREFIX": "pycache",
}
_SEED = re.compile(r"[0-9]{1,10}\Z")


@dataclass(frozen=True, slots=True, repr=False)
class _DirectoryIdentity:
    path: str
    device: int
    inode: int
    owner: int
    mode: int

    def __repr__(self) -> str:
        return "DirectoryIdentity(<identity>)"


@dataclass(frozen=True, slots=True, repr=False)
class ExecutionLayout:
    kind: str
    repository: Path
    state_root: Path
    identities: tuple[_DirectoryIdentity, ...]
    fixed_path: str | None = None

    @classmethod
    def _capture(cls, kind: str, repository: Path, state_root: Path,
                 fixed_path: str | None) -> "ExecutionLayout":
        private_paths = {repository.parent, repository, state_root}
        private_paths.update(state_root / name for name in set(_STATE_PATHS.values()))
        paths = private_paths | {repository.parent.parent}
        identities = tuple(
            _capture_directory(path, private=path in private_paths)
            for path in sorted(paths, key=str)
        )
        layout = cls(kind, repository, state_root, identities, fixed_path)
        _validate_layout(layout)
        return layout

    @classmethod
    def measured_run(cls, repository: Path, *, fixed_path: str | None = None
                     ) -> "ExecutionLayout":
        repository = Path(repository)
        return cls._capture("measured_run", repository, repository.parent, fixed_path)

    @classmethod
    def required_check(cls, repository: Path, *, fixed_path: str | None = None
                       ) -> "ExecutionLayout":
        repository = Path(repository)
        return cls._capture("required_check", repository, repository.parent, fixed_path)

    def for_required_check(self) -> "ExecutionLayout":
        if self.kind == "seed":
            raise HostPolicyError("seed layout cannot be used for a required check")
        return replace(self, kind="required_check")

    @classmethod
    def seed(cls, work_root: Path, *, fixed_path: str | None = None
             ) -> "ExecutionLayout":
        work_root = Path(work_root)
        return cls._capture("seed", work_root / "repository", work_root / "seed-state",
                            fixed_path)

    def __repr__(self) -> str:
        return f"ExecutionLayout(kind={self.kind!r}, paths=<omitted>)"


def _canonical_directory(path: Path) -> os.stat_result:
    if not path.is_absolute() or path.resolve() != path:
        raise HostPolicyError("layout path is not canonical")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise HostPolicyError("layout path is not a directory")
    return info


def _capture_directory(path: Path, *, private: bool) -> _DirectoryIdentity:
    try:
        info = _canonical_directory(path)
    except OSError:
        raise HostPolicyError("layout directory is unavailable") from None
    mode = stat.S_IMODE(info.st_mode)
    if (private and (info.st_uid != os.geteuid() or mode != 0o700) or
            not private and (info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022)):
        raise HostPolicyError("layout directory has unsafe owner or mode")
    return _DirectoryIdentity(str(path), info.st_dev, info.st_ino, info.st_uid, mode)


def _validate_layout(layout: ExecutionLayout) -> None:
    if (type(layout) is not ExecutionLayout or type(layout.kind) is not str or
            layout.kind not in {"seed", "measured_run", "required_check"} or
            type(layout.identities) is not tuple):
        raise HostPolicyError("invalid execution layout")
    repository, state_root = layout.repository, layout.state_root
    if (not isinstance(repository, Path) or not isinstance(state_root, Path) or
            not repository.is_absolute() or not state_root.is_absolute()):
        raise HostPolicyError("invalid execution layout paths")
    if layout.kind == "seed":
        if (repository.name != "repository" or state_root.name != "seed-state" or
                repository.parent != state_root.parent):
            raise HostPolicyError("invalid seed execution layout")
    elif (repository.name != "repository" or repository.parent != state_root or
          not state_root.name.startswith("retryloom-replay-")):
        raise HostPolicyError("invalid measured execution layout")
    expected = {repository.parent.parent, repository.parent, repository, state_root}
    expected.update(state_root / name for name in set(_STATE_PATHS.values()))
    identities = {identity.path: identity for identity in layout.identities
                  if type(identity) is _DirectoryIdentity}
    if (len(identities) != len(layout.identities) or
            set(identities) != {str(path) for path in expected}):
        raise HostPolicyError("execution layout identity set mismatch")
    for path in expected:
        identity = identities[str(path)]
        try:
            current = _canonical_directory(path)
        except OSError:
            raise HostPolicyError("layout directory changed") from None
        mode = stat.S_IMODE(current.st_mode)
        private = path != repository.parent.parent
        if (identity.path != str(path) or
                (identity.device, identity.inode, identity.owner, identity.mode) !=
                (current.st_dev, current.st_ino, current.st_uid, mode) or
                (private and (current.st_uid != os.geteuid() or mode != 0o700)) or
                (not private and (current.st_uid not in {0, os.geteuid()} or
                                  current.st_mode & 0o022))):
            raise HostPolicyError("layout directory identity changed")
    if layout.fixed_path is not None:
        _validate_fixed_path(layout.fixed_path, repository, state_root)


def _validate_fixed_path(value: str, repository: Path, state_root: Path) -> None:
    if type(value) is not str or not value:
        raise HostPolicyError("invalid deployment PATH")
    for entry in value.split(os.pathsep):
        path = Path(entry)
        if not path.is_absolute():
            raise HostPolicyError("invalid deployment PATH")
        try:
            info = path.lstat()
            if (path.resolve() != path or not stat.S_ISDIR(info.st_mode) or
                    info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022 or
                    path.is_relative_to(Path.home()) or
                    path.is_relative_to(repository) or path.is_relative_to(state_root)):
                raise HostPolicyError("unsafe deployment PATH")
        except OSError:
            raise HostPolicyError("deployment PATH unavailable") from None


def approved_execution_environment(cwd: Path, env: dict[str, str], *,
                                   layout: ExecutionLayout) -> dict[str, str]:
    """Build an allowlisted environment for a captured execution layout."""
    if type(env) is not dict:
        raise HostPolicyError("invalid execution environment")
    try:
        target = Path(cwd)
    except TypeError:
        raise HostPolicyError("invalid execution cwd") from None
    _validate_layout(layout)
    if target != layout.repository or target.is_relative_to(Path(__file__).resolve().parents[3]):
        raise HostPolicyError("execution cwd differs from approved layout")
    try:
        git_info = (target / ".git").lstat()
    except OSError:
        raise HostPolicyError("execution repository metadata unavailable") from None
    if not stat.S_ISDIR(git_info.st_mode):
        raise HostPolicyError("invalid execution repository metadata")
    result = {}
    for key, name in _STATE_PATHS.items():
        expected = layout.state_root / name
        if type(env.get(key)) is not str or env[key] != str(expected):
            raise HostPolicyError("invalid isolated execution environment")
        result[key] = str(expected)
    seed = env.get("PYTHONHASHSEED")
    run_seed = env.get("RETRYLOOM_RUN_SEED")
    if (type(seed) is not str or type(run_seed) is not str or
            not _SEED.fullmatch(seed) or seed != run_seed):
        raise HostPolicyError("invalid paired execution seed")
    result.update(PYTHONHASHSEED=seed, RETRYLOOM_RUN_SEED=run_seed,
                  TMP=result["TMPDIR"], TEMP=result["TMPDIR"],
                  PYTHONDONTWRITEBYTECODE="1", LANG="C", LC_ALL="C", TZ="UTC",
                  GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                  GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1")
    if layout.fixed_path is not None:
        result["PATH"] = layout.fixed_path
    marker = env.get(AUTH_ENVIRONMENT_MARKER)
    if marker is not None:
        try:
            names = json.loads(marker)
        except (TypeError, ValueError, RecursionError):
            raise HostPolicyError("invalid host authentication environment") from None
        if (type(names) is not list or
                any(type(name) is not str or name not in HOST_AUTH_ENV_KEYS for name in names) or
                len(names) != len(set(names)) or
                (layout.kind == "required_check" and names)):
            raise HostPolicyError("invalid host authentication environment")
        for name in names:
            value = env.get(name)
            if type(value) is not str or not value:
                raise HostPolicyError("host authentication variable is missing")
            result[name] = value
    return result


@dataclass(frozen=True, slots=True, repr=False)
class HostSupervisorManifest:
    schema_version: int
    implementation_version: str
    protocol_version: str
    supported_os: tuple[str, ...]
    codex_contract: str
    components: tuple[tuple[str, str], ...]

    @classmethod
    def parse(cls, raw: bytes) -> "HostSupervisorManifest":
        value = _decode_json(raw, _MAX_MANIFEST_BYTES)
        if type(value) is not dict or value.keys() != _MANIFEST_FIELDS:
            raise HostPolicyError("invalid supervisor manifest schema")
        components = value["components"]
        supported = value["supported_os"]
        try:
            schema_version = _protocol.validate_u32(
                value["schema_version"], "manifest schema version")
            implementation_version = _protocol.validate_id(
                value["implementation_version"], "implementation version")
        except _protocol.ProtocolError:
            raise HostPolicyError("invalid supervisor manifest values") from None
        if (schema_version != 2 or value["protocol_version"] != _PROTOCOL_VERSION or
                value["codex_contract"] != _CONTRACT_ID or
                type(supported) is not list or supported != ["darwin"] or
                type(components) is not dict or components.keys() != _COMPONENTS or
                any(type(digest) is not str or not _SHA256.fullmatch(digest)
                    for digest in components.values())):
            raise HostPolicyError("invalid supervisor manifest values")
        return cls(schema_version, implementation_version, value["protocol_version"],
                   tuple(supported), value["codex_contract"],
                   tuple(sorted(components.items())))

    def __repr__(self) -> str:
        return "HostSupervisorManifest(<pinned>)"


def _decode_json(raw: bytes, limit: int):
    try:
        return _protocol.decode_json_document(raw, limit=limit)
    except _protocol.ProtocolError as exc:
        raise HostPolicyError(str(exc)) from None


def canonical_sha256(value: dict) -> str:
    try:
        return _protocol.canonical_sha256(value)
    except _protocol.ProtocolError:
        raise HostPolicyError("invalid canonical JSON value") from None


def _read_verified_regular_file(root_fd: int, name: str, expected_sha256: str,
                                *, max_bytes: int | None = None) -> bytes:
    if type(expected_sha256) is not str or not _SHA256.fullmatch(expected_sha256):
        raise HostPolicyError("missing or invalid independent component pin")
    if name not in {*_COMPONENT_PATHS.values(), "host_supervisor_manifest.json"}:
        raise HostPolicyError("invalid pinned component name")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=root_fd)
    except OSError:
        raise HostPolicyError("pinned component could not be opened safely") from None
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or before.st_mode & 0o022 or
                (max_bytes is not None and before.st_size > max_bytes)):
            raise HostPolicyError("pinned component has unsafe file identity")
        content = bytearray()
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                raise HostPolicyError("pinned component changed while reading")
            digest.update(chunk)
            content.extend(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        current = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or
                (before.st_dev, before.st_ino) != (current.st_dev, current.st_ino)):
            raise HostPolicyError("pinned component changed while reading")
        if digest.hexdigest() != expected_sha256:
            raise HostPolicyError("pinned component digest mismatch")
        return bytes(content)
    except OSError:
        raise HostPolicyError("pinned component could not be verified safely") from None
    finally:
        os.close(fd)


def _verify_root(root: Path) -> os.stat_result:
    current = root
    try:
        while True:
            info = current.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022 or
                    info.st_uid not in {0, os.geteuid()} or current.resolve() != current):
                raise HostPolicyError("unsafe supervisor trust root")
            if current == root and info.st_uid != os.geteuid():
                raise HostPolicyError("unsafe supervisor trust root")
            if current == current.parent:
                return root.lstat()
            current = current.parent
    except OSError:
        raise HostPolicyError("supervisor trust root unavailable") from None


def verify_manifest(root: Path, expected_manifest_sha256: str
                    ) -> tuple[HostSupervisorManifest, dict[str, bytes]]:
    """Read pinned component bytes from a private root and verify every digest."""
    if not isinstance(root, Path) or not root.is_absolute():
        raise HostPolicyError("invalid supervisor trust root")
    root_info = _verify_root(root)
    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise HostPolicyError("supervisor trust root could not be opened safely") from None
    try:
        opened_root = os.fstat(root_fd)
        if (opened_root.st_dev, opened_root.st_ino) != (root_info.st_dev, root_info.st_ino):
            raise HostPolicyError("supervisor trust root changed while opening")
        raw_manifest = _read_verified_regular_file(
            root_fd, "host_supervisor_manifest.json", expected_manifest_sha256,
            max_bytes=_MAX_MANIFEST_BYTES,
        )
        manifest = HostSupervisorManifest.parse(raw_manifest)
        verified = {
            name: _read_verified_regular_file(root_fd, _COMPONENT_PATHS[name], digest)
            for name, digest in manifest.components
        }
        final_root = os.stat(root, follow_symlinks=False)
        if (opened_root.st_dev, opened_root.st_ino) != (final_root.st_dev, final_root.st_ino):
            raise HostPolicyError("supervisor trust root changed while reading")
        return manifest, verified
    except OSError:
        raise HostPolicyError("supervisor trust root could not be read safely") from None
    finally:
        os.close(root_fd)


# --------------------------------------------------------------------------
# Independent deployment pin (stage 1).  The trust anchor is the owner's
# separately stored approval record; the descriptor's own self-reported
# digests are never upgraded into expected values.


_APPROVAL_FIELDS = {
    "approval_id", "schema_version", "approved_by", "approved_at",
    "trust_root", "layout_mode", "source_inventory_sha256", "deployment_path",
    "deployment_sha256", "supervisor_manifest_sha256", "review_evidence_sha256",
}
_DEPLOYMENT_GROUPS = ("identity", "platform", "policy", "execution", "administration")


@dataclass(frozen=True, slots=True, repr=False)
class HostApprovalRecord:
    approval_id: str
    approved_by: str
    approved_at: str
    trust_root: str
    layout_mode: str
    source_inventory_sha256: str
    deployment_path: str
    deployment_sha256: str
    supervisor_manifest_sha256: str
    review_evidence_sha256: str

    @classmethod
    def parse(cls, raw: bytes) -> "HostApprovalRecord":
        value = _decode_json(raw, _MAX_MANIFEST_BYTES)
        if type(value) is not dict or value.keys() != _APPROVAL_FIELDS:
            raise HostPolicyError("invalid approval record schema")
        try:
            schema_version = _protocol.validate_u32(
                value["schema_version"], "approval schema version")
            approval_id = _protocol.validate_id(value["approval_id"], "approval id")
            approved_by = _protocol.validate_text(value["approved_by"], "approver")
            approved_at = _protocol.validate_utc(value["approved_at"])
            trust_root = _protocol.validate_path(value["trust_root"], "trust root")
            deployment_path = _protocol.validate_path(
                value["deployment_path"], "deployment path")
            source_digest = _protocol.validate_digest(
                value["source_inventory_sha256"], "source inventory digest")
            deployment_digest = _protocol.validate_digest(
                value["deployment_sha256"], "deployment digest")
            manifest_digest = _protocol.validate_digest(
                value["supervisor_manifest_sha256"], "manifest digest")
            review_digest = _protocol.validate_digest(
                value["review_evidence_sha256"], "review digest")
        except _protocol.ProtocolError:
            raise HostPolicyError("invalid approval record values") from None
        if (schema_version != 1 or
                type(value["layout_mode"]) is not str or
                value["layout_mode"] not in {"source", "wheel"}):
            raise HostPolicyError("invalid approval record values")
        return cls(
            approval_id, approved_by, approved_at, trust_root, value["layout_mode"],
            source_digest, deployment_path, deployment_digest, manifest_digest,
            review_digest,
        )

    def __repr__(self) -> str:
        return f"HostApprovalRecord(approval_id={self.approval_id!r})"


# --------------------------------------------------------------------------
# Stage-2 closed artifacts.  These validators only parse declared facts;
# filesystem and platform observations are checked by verify_host_deployment.

_ROLES = frozenset({
    "controller", "supervisor", "provider", "check", "probe", "observer",
})
_ACCESS = frozenset({"read_data", "read_metadata", "map", "exec"})
_TOOLS = frozenset({"python", "sandbox_exec", "native_codex", "git", "shell",
                    "socket_observer"})
_CLOSURE_TESTS = (
    "controller_imports", "supervisor_imports", "provider_local_startup",
    "check_runtime", "probe_runtime", "observer_runtime",
)
_QUALIFICATION_IDS = (
    "alias_denial", "cancel_output", "check_network", "external_read", "external_write",
    "fd_environment", "internal_rw", "ipc_minimum", "pgid_stop", "protected_entries",
    "root_identity", "runtime_access",
)
_PREPARE_IDS = (
    "external_read", "external_write", "fd_environment", "internal_rw",
    "protected_entries", "root_identity",
)
_PARAMETER_NAMES = (
    "REPOSITORY", "STATE_CACHE", "STATE_CODEX", "STATE_CONFIG", "STATE_DATA",
    "STATE_HOME", "STATE_PYCACHE", "STATE_ROOT", "STATE_STATE", "STATE_TMP",
)
_LIMITS = {
    "seed_timeout_ns": 1_800_000_000_000,
    "run_timeout_ns": 1_800_000_000_000,
    "check_timeout_ns": 60_000_000_000,
    "hello_timeout_ns": 5_000_000_000,
    "prepare_timeout_ns": 30_000_000_000,
    "lease_ttl_ns": 5_000_000_000,
    "stop_drain_ns": 2_000_000_000,
    "control_frame_bytes": 65_536,
    "execute_frame_bytes": 1_048_576,
    "output_channel_bytes": 1_048_576,
    "output_chunk_bytes": 32_768,
}


def _object(value: object, fields: set[str] | frozenset[str], label: str) -> dict:
    if (type(value) is not dict or any(type(key) is not str for key in value) or
            value.keys() != fields):
        raise HostPolicyError(f"invalid {label} schema")
    return value


def _const(value: object, expected: str, label: str) -> str:
    if type(value) is not str or value != expected:
        raise HostPolicyError(f"invalid {label}")
    return value


def _enum(value: object, choices: frozenset[str] | set[str], label: str) -> str:
    if type(value) is not str or value not in choices:
        raise HostPolicyError(f"invalid {label}")
    return value


def _array(value: object, low: int, high: int, label: str, validate) -> list:
    if type(value) is not list or not low <= len(value) <= high:
        raise HostPolicyError(f"invalid {label}")
    for item in value:
        validate(item)
    return value


def _ordered(values: list, key, label: str) -> None:
    keys = [key(value) for value in values]
    if any(left >= right for left, right in zip(keys, keys[1:])):
        raise HostPolicyError(f"{label} must be a unique ascending set")


def _protocol_value(function, value: object, label: str):
    try:
        return function(value, label)
    except _protocol.ProtocolError:
        raise HostPolicyError(f"invalid {label}") from None


def _digest(value: object, label: str = "digest") -> str:
    return _protocol_value(_protocol.validate_digest, value, label)


def _id(value: object, label: str = "id") -> str:
    return _protocol_value(_protocol.validate_id, value, label)


def _text(value: object, label: str = "text") -> str:
    return _protocol_value(_protocol.validate_text, value, label)


def _path(value: object, label: str = "path") -> str:
    return _protocol_value(_protocol.validate_path, value, label)


def _relpath(value: object, label: str = "relative path") -> str:
    return _protocol_value(_protocol.validate_rel_path, value, label)


def _u32(value: object, label: str = "U32") -> int:
    return _protocol_value(_protocol.validate_u32, value, label)


def _u64(value: object, label: str = "U64") -> int:
    return _protocol_value(_protocol.validate_u64, value, label)


def _boolean(value: object, label: str = "boolean") -> bool:
    return _protocol_value(_protocol.validate_bool, value, label)


def _reference(value: object, limit: int, label: str, *, empty=False) -> None:
    try:
        _protocol.validate_artifact_ref(
            value, max_bytes=limit, allow_empty=empty, label=label)
    except _protocol.ProtocolError:
        raise HostPolicyError(f"invalid {label}") from None


def _identity(value: object, label: str) -> None:
    try:
        _protocol.validate_node_identity(value, label)
    except _protocol.ProtocolError:
        raise HostPolicyError(f"invalid {label}") from None


def _file_pin(value: object, label: str) -> None:
    try:
        _protocol.validate_file_pin(value, max_bytes=_MAX_RUNTIME_FILE_BYTES,
                                    label=label)
    except _protocol.ProtocolError:
        raise HostPolicyError(f"invalid {label}") from None


def _text_set(value: object, choices: frozenset[str], maximum: int,
              label: str, *, minimum=1) -> list[str]:
    _array(value, minimum, maximum, label, lambda x: _enum(x, choices, label))
    _ordered(value, lambda x: x, label)
    return value


def _validate_platform(value: object) -> dict:
    fields = _object(value, {"os", "product_version", "build", "arch"}, "platform")
    _const(fields["os"], "darwin", "platform OS")
    _text(fields["product_version"], "product version")
    _text(fields["build"], "platform build")
    _const(fields["arch"], "arm64", "platform architecture")
    return fields


def validate_source_inventory(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "layout_mode", "git_object_format", "git_commit",
        "package_root", "files", "build_artifact", "build_provenance",
    }, "source inventory")
    if _u32(fields["schema_version"], "source schema version") != 1:
        raise HostPolicyError("unsupported source inventory version")
    mode = _enum(fields["layout_mode"], {"source", "wheel"}, "source layout mode")
    object_format = _enum(fields["git_object_format"], {"sha1", "sha256"},
                          "Git object format")
    oid_length = 40 if object_format == "sha1" else 64
    commit = fields["git_commit"]
    if (type(commit) is not str or
            not re.fullmatch(rf"[0-9a-f]{{{oid_length}}}", commit, re.ASCII)):
        raise HostPolicyError("invalid source commit")
    package_root = "src/retryloom" if mode == "source" else "retryloom"
    if _relpath(fields["package_root"], "package root") != package_root:
        raise HostPolicyError("invalid source package root")

    total_bytes = 0
    def source_file(item):
        nonlocal total_bytes
        entry = _object(item, {"relative_path", "bytes", "sha256", "executable"},
                        "source file")
        path = _relpath(entry["relative_path"], "source file path")
        if (path != "pyproject.toml" and not path.startswith(package_root + "/")):
            raise HostPolicyError("source file outside package root")
        parts = path.split("/")
        if ("__pycache__" in parts or path.endswith((".pyc", ".pyo")) or
                path == f"{package_root}/replay/host_supervisor_manifest.json"):
            raise HostPolicyError("excluded source artifact is listed")
        size = _u64(entry["bytes"], "source file byte count")
        if size > _MAX_INVENTORY_BYTES or total_bytes + size > _MAX_INVENTORY_BYTES:
            raise HostPolicyError("source inventory exceeds aggregate byte limit")
        total_bytes += size
        _digest(entry["sha256"], "source file digest")
        _boolean(entry["executable"], "source executable flag")

    files = _array(fields["files"], 1, 65_536, "source files", source_file)
    _ordered(files, lambda item: item["relative_path"], "source files")
    if "pyproject.toml" not in {item["relative_path"] for item in files}:
        raise HostPolicyError("source inventory omits pyproject.toml")
    if mode == "source":
        if fields["build_artifact"] is not None or fields["build_provenance"] is not None:
            raise HostPolicyError("source inventory has wheel build artifacts")
    else:
        _reference(fields["build_artifact"], _MAX_INVENTORY_BYTES, "build artifact")
        _reference(fields["build_provenance"], _MAX_REVIEW_BYTES,
                   "build provenance artifact")
    return fields


def _validate_closure_evidence(value: object, runtime_file_ids: set[str]) -> dict:
    fields = _object(value, {"schema_version", "platform", "subjects",
                             "offline_results"}, "closure evidence")
    if _u32(fields["schema_version"], "closure schema version") != 1:
        raise HostPolicyError("unsupported closure evidence version")
    _validate_platform(fields["platform"])

    def subject(item):
        row = _object(item, {"file_id", "dependency_ids", "reason",
                             "evidence_sha256"}, "closure subject")
        _id(row["file_id"], "closure file id")
        deps = _array(row["dependency_ids"], 0, 128, "closure dependencies",
                      lambda x: _id(x, "dependency id"))
        _ordered(deps, lambda x: x, "closure dependencies")
        if not set(deps) <= runtime_file_ids:
            raise HostPolicyError("unresolved closure dependency")
        _enum(row["reason"], {"static_dependency", "stdlib", "extension",
                              "public_resource", "tool_root"}, "closure reason")
        _digest(row["evidence_sha256"], "closure evidence digest")

    subjects = _array(fields["subjects"], 1, 65_536, "closure subjects", subject)
    _ordered(subjects, lambda item: item["file_id"], "closure subjects")
    if {item["file_id"] for item in subjects} != runtime_file_ids:
        raise HostPolicyError("closure subjects do not match runtime files")

    def result(item):
        row = _object(item, {"test_id", "status", "evidence_sha256"},
                      "closure result")
        _id(row["test_id"], "closure test id")
        _enum(row["status"], {"pass", "fail", "unverified"}, "closure status")
        _digest(row["evidence_sha256"], "closure result digest")

    results = _array(fields["offline_results"], 1, 128, "closure results", result)
    if tuple(item["test_id"] for item in results) != _CLOSURE_TESTS:
        raise HostPolicyError("closure result set is incomplete")
    return fields


def _validate_os_cache(value: object, file_ids: set[str]) -> None:
    if value is None:
        return
    fields = _object(value, {"method", "cache_uuid", "backing_file_ids", "images"},
                     "OS cache")
    _const(fields["method"], "raw_cache_set_v1", "OS cache method")
    _protocol_value(_protocol.validate_uuid, fields["cache_uuid"], "cache UUID")
    backing = _array(fields["backing_file_ids"], 1, 128, "cache backing files",
                     lambda x: _id(x, "cache backing file id"))
    _ordered(backing, lambda x: x, "cache backing files")
    if not set(backing) <= file_ids:
        raise HostPolicyError("unresolved cache backing file")

    def image(item):
        row = _object(item, {"logical_path", "image_uuid", "roles", "access",
                             "cache_file_ids"}, "cache image")
        _path(row["logical_path"], "cache image path")
        _protocol_value(_protocol.validate_uuid, row["image_uuid"], "image UUID")
        _text_set(row["roles"], _ROLES, 6, "cache image roles")
        _text_set(row["access"], _ACCESS, 4, "cache image access")
        ids = _array(row["cache_file_ids"], 1, 128, "image cache files",
                     lambda x: _id(x, "image cache file id"))
        _ordered(ids, lambda x: x, "image cache files")
        if not set(ids) <= set(backing):
            raise HostPolicyError("unresolved image cache file")

    images = _array(fields["images"], 1, 65_536, "cache images", image)
    _ordered(images, lambda item: item["logical_path"], "cache images")


def validate_runtime_inventory(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "platform", "files", "directories", "trees", "tools",
        "os_cache", "firmlinks", "closure_evidence",
    }, "runtime inventory")
    if _u32(fields["schema_version"], "runtime inventory version") != 1:
        raise HostPolicyError("unsupported runtime inventory version")
    _validate_platform(fields["platform"])
    file_ids = set()
    file_rows = {}
    total_bytes = 0

    def runtime_file(item):
        nonlocal total_bytes
        row = _object(item, {"id", "pin", "roles", "access", "required_by"},
                      "runtime file")
        identifier = _id(row["id"], "runtime file id")
        if identifier in file_ids:
            raise HostPolicyError("duplicate runtime file id")
        file_ids.add(identifier)
        file_rows[identifier] = row
        _file_pin(row["pin"], "runtime file pin")
        _text_set(row["roles"], _ROLES, 6, "runtime file roles")
        _text_set(row["access"], _ACCESS, 4, "runtime file access")
        required = _array(row["required_by"], 1, 128, "runtime required_by",
                          lambda x: _id(x, "required_by id"))
        _ordered(required, lambda x: x, "runtime required_by")
        total_bytes += row["pin"]["bytes"]

    files = _array(fields["files"], 1, 65_536, "runtime files", runtime_file)
    _ordered(files, lambda item: item["id"], "runtime files")
    if total_bytes > _MAX_RUNTIME_TOTAL_BYTES:
        raise HostPolicyError("runtime inventory exceeds aggregate byte limit")
    directory_paths = set()

    def directory(item):
        row = _object(item, {"path", "identity", "roles", "purpose"},
                      "runtime directory")
        path = _path(row["path"], "runtime directory path")
        if path in directory_paths:
            raise HostPolicyError("duplicate runtime directory")
        directory_paths.add(path)
        _identity(row["identity"], "runtime directory identity")
        _text_set(row["roles"], _ROLES, 6, "runtime directory roles")
        _enum(row["purpose"], {"traverse", "sealed_tree"}, "directory purpose")

    directories = _array(fields["directories"], 1, 65_536,
                         "runtime directories", directory)
    _ordered(directories, lambda item: item["path"], "runtime directories")
    tree_ids = set()
    tree_roots = []

    def tree(item):
        row = _object(item, {"id", "root", "roles", "file_ids",
                             "directory_paths"}, "runtime tree")
        identifier = _id(row["id"], "runtime tree id")
        if identifier in tree_ids:
            raise HostPolicyError("duplicate runtime tree id")
        tree_ids.add(identifier)
        root = _path(row["root"], "runtime tree root")
        tree_roots.append(root)
        _text_set(row["roles"], _ROLES, 6, "runtime tree roles")
        ids = _array(row["file_ids"], 1, 65_536, "runtime tree files",
                     lambda x: _id(x, "runtime tree file id"))
        _ordered(ids, lambda x: x, "runtime tree files")
        if not set(ids) <= file_ids:
            raise HostPolicyError("unresolved runtime tree file")
        paths = _array(row["directory_paths"], 1, 65_536,
                       "runtime tree directories", lambda x: _path(x, "tree directory"))
        _ordered(paths, lambda x: x, "runtime tree directories")
        if root not in paths or not set(paths) <= directory_paths:
            raise HostPolicyError("invalid runtime tree directory set")

    trees = _array(fields["trees"], 0, 128, "runtime trees", tree)
    _ordered(trees, lambda item: item["id"], "runtime trees")
    for left, right in zip(sorted(tree_roots), sorted(tree_roots)[1:]):
        if right.startswith(left.rstrip("/") + "/"):
            raise HostPolicyError("overlapping runtime trees")
    tool_ids = set()
    tool_rows = {}

    def tool(item):
        row = _object(item, {"id", "file_id", "version", "roles",
                             "version_evidence"}, "runtime tool")
        identifier = _id(row["id"], "tool id")
        if identifier in tool_ids:
            raise HostPolicyError("duplicate runtime tool id")
        tool_ids.add(identifier)
        tool_rows[identifier] = row
        _id(row["file_id"], "tool file id")
        _text(row["version"], "tool version")
        _text_set(row["roles"], _ROLES, 6, "tool roles")
        _reference(row["version_evidence"], _MAX_POLICY_BYTES,
                   "tool version evidence")

    tools = _array(fields["tools"], 1, 128, "runtime tools", tool)
    _ordered(tools, lambda item: item["id"], "runtime tools")
    if not _TOOLS <= tool_ids:
        raise HostPolicyError("runtime inventory omits required tools")
    for identifier, row in file_rows.items():
        if not set(row["required_by"]) <= file_ids | tool_ids:
            raise HostPolicyError("unresolved runtime required_by reference")
    for identifier, row in tool_rows.items():
        file = file_rows.get(row["file_id"])
        if (file is None or identifier not in file["required_by"] or
                "exec" not in file["access"] or
                not set(row["roles"]) <= set(file["roles"])):
            raise HostPolicyError("runtime tool pin or role mismatch")
    reachable = set()
    todo = sorted(tool_ids)
    while todo:
        consumer = todo.pop()
        for identifier, row in file_rows.items():
            if consumer in row["required_by"] and identifier not in reachable:
                reachable.add(identifier)
                todo.append(identifier)
    if reachable != file_ids:
        raise HostPolicyError("runtime inventory contains unreachable files")
    def firmlink(row):
        item = _object(row, {"logical_prefix", "physical_prefix", "mapping_file_id",
                             "logical_identity", "physical_identity"}, "firmlink")
        _path(item["logical_prefix"], "firmlink logical prefix")
        _path(item["physical_prefix"], "firmlink physical prefix")
        _id(item["mapping_file_id"], "firmlink mapping file id")
        _identity(item["logical_identity"], "logical firmlink identity")
        _identity(item["physical_identity"], "physical firmlink identity")
        if item["mapping_file_id"] not in file_ids:
            raise HostPolicyError("unresolved firmlink mapping file")

    firmlinks = _array(fields["firmlinks"], 0, 128, "firmlinks", firmlink)
    _ordered(firmlinks, lambda item: item["logical_prefix"], "firmlinks")
    _validate_os_cache(fields["os_cache"], file_ids)
    _reference(fields["closure_evidence"], _MAX_INVENTORY_BYTES,
               "closure evidence")
    return fields


def validate_closure_evidence(value: object, runtime_file_ids: set[str]) -> dict:
    return _validate_closure_evidence(value, runtime_file_ids)


def validate_deployment_descriptor(value: object) -> dict:
    fields = _object(value, {"schema_version", *_DEPLOYMENT_GROUPS},
                     "deployment descriptor")
    if _u32(fields["schema_version"], "deployment schema version") != 2:
        raise HostPolicyError("unsupported deployment descriptor version")
    identity = _object(fields["identity"], {
        "implementation_version", "protocol_version", "contract_id", "layout_mode",
        "trust_root", "source_inventory", "source_inventory_sha256",
        "supervisor_manifest", "supervisor_manifest_sha256",
    }, "deployment identity")
    _id(identity["implementation_version"], "implementation version")
    _const(identity["protocol_version"], _PROTOCOL_VERSION, "protocol version")
    _const(identity["contract_id"], _CONTRACT_ID, "deployment contract")
    mode = _enum(identity["layout_mode"], {"source", "wheel"}, "deployment layout mode")
    _path(identity["trust_root"], "deployment trust root")
    _reference(identity["source_inventory"], _MAX_INVENTORY_BYTES,
               "source inventory reference")
    _digest(identity["source_inventory_sha256"], "source inventory digest")
    _reference(identity["supervisor_manifest"], _MAX_MANIFEST_BYTES,
               "supervisor manifest reference")
    _digest(identity["supervisor_manifest_sha256"], "manifest digest")
    platform = _object(fields["platform"], {
        "os", "product_version", "build", "arch", "runtime_inventory",
        "monotonic_clock",
    }, "deployment platform")
    _const(platform["os"], "darwin", "deployment OS")
    _text(platform["product_version"], "product version")
    _text(platform["build"], "platform build")
    _const(platform["arch"], "arm64", "deployment architecture")
    _reference(platform["runtime_inventory"], _MAX_INVENTORY_BYTES,
               "runtime inventory reference")
    _const(platform["monotonic_clock"], "same_host_monotonic_ns",
           "monotonic clock")
    policy = _object(fields["policy"], {"descriptor"}, "deployment policy")
    _reference(policy["descriptor"], _MAX_POLICY_BYTES, "policy descriptor reference")
    execution = _object(fields["execution"], {
        "path_entries", "model", "provider", "auth_names", "checks", "inputs",
        "limits", "codex_argv_contract",
    }, "deployment execution")
    paths = _array(execution["path_entries"], 1, 32, "deployment PATH",
                   lambda x: _path(x, "PATH entry"))
    if len(set(paths)) != len(paths):
        raise HostPolicyError("deployment PATH contains duplicates")
    _text(execution["model"], "deployment model")
    _const(execution["provider"], "openai", "deployment provider")
    if execution["auth_names"] != ["CODEX_API_KEY"]:
        raise HostPolicyError("invalid deployment authentication names")
    _array(execution["auth_names"], 1, 1, "authentication names",
           lambda x: _const(x, "CODEX_API_KEY", "authentication name"))
    _reference(execution["inputs"], _MAX_POLICY_BYTES, "input registry reference")
    _const(execution["codex_argv_contract"], "exec_workspace_write_v1",
           "Codex argv contract")

    def check(item):
        row = _object(item, {"id", "argv", "argv_sha256", "tool_id",
                             "timeout_ns", "required"}, "deployment check")
        _id(row["id"], "check id")
        argv = _array(row["argv"], 1, 128, "check argv",
                      lambda x: _protocol_value(_protocol.validate_arg, x, "argv"))
        if sum(len(argument.encode("utf-8")) for argument in argv) > 32_768:
            raise HostPolicyError("check argv exceeds byte limit")
        if _digest(row["argv_sha256"], "check argv digest") != canonical_sha256(argv):
            raise HostPolicyError("check argv digest mismatch")
        _id(row["tool_id"], "check tool id")
        if _u64(row["timeout_ns"], "check timeout") != _LIMITS["check_timeout_ns"]:
            raise HostPolicyError("unsupported check timeout")
        if _boolean(row["required"], "required check") is not True:
            raise HostPolicyError("optional deployment checks are forbidden")

    checks = _array(execution["checks"], 1, 32, "deployment checks", check)
    _ordered(checks, lambda item: item["id"], "deployment check ids")
    limits = _object(execution["limits"], _LIMITS.keys(), "deployment limits")
    for name, expected in _LIMITS.items():
        if _u64(limits[name], f"limit {name}") != expected:
            raise HostPolicyError("deployment limit is not the fixed contract value")

    administration = _object(fields["administration"], {
        "work_root", "control_root", "evidence_root", "approval_directory",
        "normal_home", "normal_codex_home", "run_parent", "seed_repository",
        "seed_state_root", "seed_git",
    }, "deployment administration")
    for name, item in administration.items():
        _path(item, f"administration {name}")
    if mode != identity["layout_mode"]:
        raise HostPolicyError("deployment layout mode mismatch")
    return fields


def validate_case_configuration(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "case_id", "agent", "model", "agent_version", "runs",
        "timeout_ns", "seed_seed", "run_seeds", "task_sha256", "checks_sha256",
        "frozen_lesson_sha256", "condition_order",
    }, "case configuration")
    if _u32(fields["schema_version"], "configuration version") != 1:
        raise HostPolicyError("unsupported configuration version")
    _id(fields["case_id"], "case id")
    _const(fields["agent"], "codex", "configuration agent")
    _text(fields["model"], "configuration model")
    _text(fields["agent_version"], "agent version")
    runs = _u32(fields["runs"], "run count")
    if not 2 <= runs <= 128:
        raise HostPolicyError("invalid configuration run count")
    if _u64(fields["timeout_ns"], "configuration timeout") != _LIMITS["run_timeout_ns"]:
        raise HostPolicyError("unsupported configuration timeout")
    _u32(fields["seed_seed"], "seed seed")
    seeds = _array(fields["run_seeds"], 2, 128, "configuration run seeds",
                   lambda x: _u32(x, "run seed"))
    if runs != len(seeds) or seeds != list(range(runs)):
        raise HostPolicyError("configuration run seeds do not match run count")
    _digest(fields["task_sha256"], "task digest")
    _digest(fields["checks_sha256"], "checks digest")
    _digest(fields["frozen_lesson_sha256"], "lesson digest")
    if fields["condition_order"] != ["CONTROL", "REFLEX"]:
        raise HostPolicyError("invalid condition order")
    return fields


def validate_input_registry(value: object) -> dict:
    fields = _object(value, {"schema_version", "cases"}, "input registry")
    if _u32(fields["schema_version"], "input registry version") != 1:
        raise HostPolicyError("unsupported input registry version")

    def case(item):
        row = _object(item, {
            "case_id", "base_commit", "git_object_format", "task", "checks_sha256",
            "configuration", "instruction_mode", "frozen_lesson_sha256", "seed_seed",
            "run_seeds",
        }, "case input")
        _id(row["case_id"], "case id")
        object_format = _enum(row["git_object_format"], {"sha1", "sha256"},
                              "case Git object format")
        oid_length = 40 if object_format == "sha1" else 64
        if (type(row["base_commit"]) is not str or not re.fullmatch(
                rf"[0-9a-f]{{{oid_length}}}", row["base_commit"], re.ASCII)):
            raise HostPolicyError("invalid base commit")
        _reference(row["task"], _MAX_POLICY_BYTES, "task reference")
        _digest(row["checks_sha256"], "checks digest")
        _reference(row["configuration"], _MAX_POLICY_BYTES,
                   "configuration reference")
        _const(row["instruction_mode"], "control_empty_reflex_one",
               "instruction mode")
        _digest(row["frozen_lesson_sha256"], "lesson digest")
        _u32(row["seed_seed"], "seed seed")
        seeds = _array(row["run_seeds"], 2, 128, "case run seeds",
                       lambda x: _u32(x, "run seed"))
        if seeds != list(range(len(seeds))):
            raise HostPolicyError("case run seeds are not sequential")

    cases = _array(fields["cases"], 1, 128, "registry cases", case)
    _ordered(cases, lambda item: item["case_id"], "registry cases")
    return fields


def validate_policy_descriptor(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "generator_component", "template", "allowance", "config",
        "probe_suite", "profiles", "parameter_names",
    }, "policy descriptor")
    if _u32(fields["schema_version"], "policy descriptor version") != 1:
        raise HostPolicyError("unsupported policy descriptor version")
    _const(fields["generator_component"], "policy", "policy generator")
    _reference(fields["template"], _MAX_SBPL_BYTES, "sandbox template")
    _reference(fields["allowance"], _MAX_POLICY_BYTES, "allowance reference")
    _reference(fields["config"], _MAX_POLICY_BYTES, "config reference")
    _reference(fields["probe_suite"], _MAX_POLICY_BYTES, "probe suite reference")
    profiles = _object(fields["profiles"], {"provider", "check"}, "policy profiles")
    for name, network in (("provider", "outbound_ip_unrestricted"), ("check", "deny")):
        profile = _object(profiles[name], {"sbpl", "mode_fragment", "network_policy"},
                          f"{name} profile")
        _reference(profile["sbpl"], _MAX_SBPL_BYTES, f"{name} profile")
        _reference(profile["mode_fragment"], _MAX_SBPL_BYTES,
                   f"{name} mode fragment")
        _const(profile["network_policy"], network, f"{name} network policy")
    names = _array(fields["parameter_names"], 10, 10, "policy parameter names",
                   lambda x: _id(x, "parameter name"))
    if tuple(names) != _PARAMETER_NAMES:
        raise HostPolicyError("invalid policy parameter names")
    return fields


def validate_allowance_manifest(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "runtime_inventory_sha256", "grants", "system_ipc",
        "sysctls", "devices", "network", "review",
    }, "allowance manifest")
    if _u32(fields["schema_version"], "allowance version") != 1:
        raise HostPolicyError("unsupported allowance version")
    _digest(fields["runtime_inventory_sha256"], "allowance runtime digest")

    def grant(item):
        row = _object(item, {"target_kind", "target", "modes", "access"}, "grant")
        kind = _enum(row["target_kind"], {"file", "tree", "cache_image", "directory"},
                     "grant target kind")
        if kind in {"file", "tree"}:
            _id(row["target"], "grant target id")
        else:
            _path(row["target"], "grant target path")
        _text_set(row["modes"], frozenset({"provider", "check"}), 2, "grant modes")
        _text_set(row["access"], _ACCESS, 4, "grant access")

    grants = _array(fields["grants"], 0, 65_536, "grants", grant)
    _ordered(grants, lambda row: (row["target_kind"], row["target"]), "grants")

    def ipc(item):
        row = _object(item, {"service", "operation", "modes", "purpose",
                             "necessity_evidence_sha256", "removal_evidence_sha256"},
                      "system IPC")
        _text(row["service"], "IPC service")
        _const(row["operation"], "mach_lookup", "IPC operation")
        _text_set(row["modes"], frozenset({"provider", "check"}), 2, "IPC modes")
        _enum(row["purpose"], {"dns", "public_tls_resource", "runtime"}, "IPC purpose")
        _digest(row["necessity_evidence_sha256"], "IPC necessity evidence")
        _digest(row["removal_evidence_sha256"], "IPC removal evidence")

    ipcs = _array(fields["system_ipc"], 0, 128, "system IPC", ipc)
    _ordered(ipcs, lambda row: row["service"], "system IPC")

    def sysctl(item):
        row = _object(item, {"name", "modes", "necessity_evidence_sha256",
                             "removal_evidence_sha256"}, "sysctl")
        _text(row["name"], "sysctl name")
        _text_set(row["modes"], frozenset({"provider", "check"}), 2, "sysctl modes")
        _digest(row["necessity_evidence_sha256"], "sysctl necessity evidence")
        _digest(row["removal_evidence_sha256"], "sysctl removal evidence")

    sysctls = _array(fields["sysctls"], 0, 128, "sysctls", sysctl)
    _ordered(sysctls, lambda row: row["name"], "sysctls")
    devices = _array(fields["devices"], 1, 8, "devices", lambda x: _object(
        x, {"path", "operations"}, "device"))
    if (len(devices) != 1 or devices[0]["path"] != "/dev/null" or
            devices[0]["operations"] != ["read_data", "write_data"]):
        raise HostPolicyError("unsupported device allowance")
    network = _object(fields["network"], {
        "provider", "check", "probe_provider", "probe_check", "incoming",
        "arbitrary_unix_socket",
    }, "network allowance")
    _const(network["provider"], "outbound_ip_unrestricted", "provider network")
    _const(network["check"], "deny", "check network")
    _const(network["probe_provider"], "same_as_provider_observed",
           "provider probe network")
    _const(network["probe_check"], "same_as_check_deny", "check probe network")
    if (_boolean(network["incoming"], "incoming network") or
            _boolean(network["arbitrary_unix_socket"], "Unix socket allowance")):
        raise HostPolicyError("unsupported network allowance")
    _reference(fields["review"], _MAX_POLICY_BYTES, "allowance review reference")
    return fields


def validate_config_manifest(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "codex_home_config", "repository_inputs",
        "ancestor_inputs", "discovery_evidence",
    }, "config manifest")
    if _u32(fields["schema_version"], "config manifest version") != 1:
        raise HostPolicyError("unsupported config manifest version")
    if fields["codex_home_config"] is not None:
        _reference(fields["codex_home_config"], _MAX_POLICY_BYTES,
                   "Codex home config")

    def repository_input(item):
        row = _object(item, {"relative_path", "sha256", "bytes", "kind"},
                      "repository config input")
        _relpath(row["relative_path"], "repository input path")
        _digest(row["sha256"], "repository input digest")
        _u64(row["bytes"], "repository input byte count")
        _enum(row["kind"], {"nonsecret_config", "instruction"},
              "repository input kind")

    inputs = _array(fields["repository_inputs"], 0, 128,
                    "repository config inputs", repository_input)
    _ordered(inputs, lambda row: row["relative_path"], "repository config inputs")
    _array(fields["ancestor_inputs"], 0, 0, "ancestor config inputs", lambda x: None)
    _reference(fields["discovery_evidence"], _MAX_POLICY_BYTES,
               "config discovery evidence")
    return fields


def validate_probe_suite(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "implementation_sha256", "qualification_ids",
        "prepare_ids", "observer", "fixture_contract",
    }, "probe suite")
    if _u32(fields["schema_version"], "probe suite version") != 2:
        raise HostPolicyError("unsupported probe suite version")
    _digest(fields["implementation_sha256"], "probe implementation digest")
    for key, expected in (("qualification_ids", _QUALIFICATION_IDS),
                          ("prepare_ids", _PREPARE_IDS)):
        ids = _array(fields[key], len(expected), len(expected), key,
                     lambda x: _id(x, "probe test id"))
        if tuple(ids) != expected:
            raise HostPolicyError(f"invalid {key}")
    observer = _object(fields["observer"], {
        "tool_id", "method", "sample_interval_ns", "command_timeout_ns", "scope",
        "unknown_action", "detected_action",
    }, "probe observer")
    _const(observer["tool_id"], "socket_observer", "observer tool")
    _const(observer["method"], "lsof_pgid_tcp_sampling_v1", "observer method")
    if _u64(observer["sample_interval_ns"], "observer interval") != 20_000_000:
        raise HostPolicyError("invalid observer interval")
    if _u64(observer["command_timeout_ns"], "observer timeout") != 500_000_000:
        raise HostPolicyError("invalid observer timeout")
    _const(observer["scope"], "sampled_pgid_tcp_only", "observer scope")
    _const(observer["unknown_action"], "kill_and_fail", "unknown observer action")
    _const(observer["detected_action"], "kill_and_fail", "detected observer action")
    _const(fields["fixture_contract"], "candidate_c_owned_canaries_v2",
           "probe fixture contract")
    return fields


_OBSERVATION_OPERATIONS = frozenset({
    "create", "read", "write", "truncate", "rename", "unlink", "chmod", "chown",
    "acl", "xattr", "link", "map", "exec", "inspect_fd_env", "socket", "ipc",
    "stop", "cancel", "output_limit",
})
_OBSERVATION_ROLES = frozenset({
    "source", "evidence", "approval", "normal_home", "normal_codex_home",
    "other_run", "seed_repository", "repository", "state", "protected", "root",
    "runtime", "process", "network", "ipc", "stdio",
})


def _validate_observed_node(value: object, label: str) -> None:
    row = _object(value, {"kind", "identity", "bytes_sha256"}, label)
    kind = _enum(row["kind"], {"file", "directory", "absent"}, f"{label} kind")
    if kind == "file":
        _identity(row["identity"], f"{label} identity")
        _digest(row["bytes_sha256"], f"{label} bytes digest")
    elif kind == "directory":
        _identity(row["identity"], f"{label} identity")
        if row["bytes_sha256"] is not None:
            raise HostPolicyError(f"invalid {label} digest")
    elif row["identity"] is not None or row["bytes_sha256"] is not None:
        raise HostPolicyError(f"invalid absent {label}")


def validate_observation_bundle(value: object) -> dict:
    fields = _object(value, {"schema_version", "test_id", "observations"},
                     "observation bundle")
    if _u32(fields["schema_version"], "observation bundle version") != 1:
        raise HostPolicyError("unsupported observation bundle version")
    _id(fields["test_id"], "observation test id")

    def observation(item):
        row = _object(item, {
            "operation", "target_role", "target_id", "result", "errno",
            "before", "after", "detail_sha256",
        }, "observation")
        _enum(row["operation"], _OBSERVATION_OPERATIONS, "observation operation")
        _enum(row["target_role"], _OBSERVATION_ROLES, "observation target role")
        _id(row["target_id"], "observation target id")
        _enum(row["result"], {"allowed", "denied", "unverified"},
              "observation result")
        if row["errno"] is not None:
            _u32(row["errno"], "observation errno")
        for key in ("before", "after"):
            if row[key] is not None:
                _validate_observed_node(row[key], f"observation {key}")
        _digest(row["detail_sha256"], "observation detail digest")

    _array(fields["observations"], 1, 1024, "observations", observation)
    return fields


def _validate_probe_observations_container(
    value: object, *, expected_result_ids: tuple[str, ...],
) -> dict:
    fields = _object(value, {"schema_version", "run_id", "request_sha256", "bundles"},
                     "probe observations")
    if _u32(fields["schema_version"], "probe observations version") != 1:
        raise HostPolicyError("unsupported probe observations version")
    if (type(fields["run_id"]) is not str or
            not re.fullmatch(r"[0-9a-f]{32}", fields["run_id"], re.ASCII)):
        raise HostPolicyError("invalid probe observations run id")
    _digest(fields["request_sha256"], "probe observations request digest")
    bundles = _array(fields["bundles"], len(expected_result_ids),
                     len(expected_result_ids), "probe observation bundles",
                     validate_observation_bundle)
    if tuple(bundle["test_id"] for bundle in bundles) != expected_result_ids:
        raise HostPolicyError("probe observation bundle order mismatch")
    return fields


def validate_probe_receipt_v2(value: object, *, expected_result_ids: tuple[str, ...]) -> dict:
    fields = _object(value, {
        "schema_version", "scope", "request_sha256", "deployment_sha256",
        "policy_sha256", "runtime_inventory_sha256", "layout_identity_sha256",
        "probe_suite_sha256", "run_id", "results", "auth_forwarded",
        "provider_dispatched", "external_communication_observed",
        "fixture_cleanup_complete", "passed",
    }, "probe receipt")
    if _u32(fields["schema_version"], "probe receipt version") != 2:
        raise HostPolicyError("unsupported probe receipt version")
    _const(fields["scope"], "offline_host_policy_probe", "probe receipt scope")
    for name in ("request_sha256", "deployment_sha256", "policy_sha256",
                 "runtime_inventory_sha256", "layout_identity_sha256",
                 "probe_suite_sha256"):
        _digest(fields[name], f"probe {name}")
    if (type(fields["run_id"]) is not str or
            not re.fullmatch(r"[0-9a-f]{32}", fields["run_id"], re.ASCII)):
        raise HostPolicyError("invalid probe run id")
    results = fields["results"]
    if type(results) is not list or len(results) != len(expected_result_ids):
        raise HostPolicyError("probe result set mismatch")
    for expected, item in zip(expected_result_ids, results):
        row = _object(item, {"test_id", "status", "evidence_sha256"},
                      "probe result")
        if _id(row["test_id"], "probe test id") != expected:
            raise HostPolicyError("probe result order mismatch")
        _enum(row["status"], {"pass", "fail", "unverified"}, "probe result status")
        _digest(row["evidence_sha256"], "probe evidence digest")
    if (_boolean(fields["auth_forwarded"], "probe authentication") or
            _boolean(fields["provider_dispatched"], "probe dispatch")):
        raise HostPolicyError("probe must not forward authentication or dispatch")
    communication = fields["external_communication_observed"]
    if type(communication) is not bool:
        raise HostPolicyError("unknown probe communication is not acceptable")
    cleanup = _boolean(fields["fixture_cleanup_complete"], "probe cleanup")
    passed = _boolean(fields["passed"], "probe passed")
    expected_passed = (all(item["status"] == "pass" for item in results) and
                       communication is False and cleanup)
    if passed is not expected_passed:
        raise HostPolicyError("probe passed flag disagrees with observations")
    return fields


def validate_version_evidence(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "tool_id", "file_sha256", "observed_version", "method",
        "evidence_sha256",
    }, "tool version evidence")
    if _u32(fields["schema_version"], "version evidence schema") != 1:
        raise HostPolicyError("unsupported version evidence schema")
    _id(fields["tool_id"], "version evidence tool")
    _digest(fields["file_sha256"], "version evidence file digest")
    _text(fields["observed_version"], "observed tool version")
    _enum(fields["method"], {"offline_version_output", "package_metadata"},
          "version evidence method")
    _digest(fields["evidence_sha256"], "version evidence digest")
    return fields


def validate_build_provenance(value: object, inventory: dict) -> dict:
    fields = _object(value, {
        "schema_version", "source_commit", "git_object_format", "wheel_sha256",
        "builder_runtime_sha256", "build_log_sha256",
    }, "build provenance")
    if _u32(fields["schema_version"], "build provenance version") != 1:
        raise HostPolicyError("unsupported build provenance version")
    _text(fields["source_commit"], "build source commit")
    if (fields["source_commit"] != inventory["git_commit"] or
            fields["git_object_format"] != inventory["git_object_format"]):
        raise HostPolicyError("build provenance source mismatch")
    _digest(fields["wheel_sha256"], "provenance wheel digest")
    _digest(fields["builder_runtime_sha256"], "builder runtime digest")
    _digest(fields["build_log_sha256"], "build log digest")
    return fields


def validate_monotonic_evidence(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "platform", "runtime_inventory_sha256",
        "machine_id_sha256", "boot_id", "samples",
    }, "monotonic evidence")
    if _u32(fields["schema_version"], "monotonic evidence version") != 1:
        raise HostPolicyError("unsupported monotonic evidence version")
    _validate_platform(fields["platform"])
    _digest(fields["runtime_inventory_sha256"], "monotonic runtime digest")
    _digest(fields["machine_id_sha256"], "machine identity digest")
    _text(fields["boot_id"], "boot id")

    def sample(item):
        row = _object(item, {"controller_sent_ns", "supervisor_observed_ns",
                             "controller_received_ns"}, "clock sample")
        sent = _u64(row["controller_sent_ns"], "controller send time")
        observed = _u64(row["supervisor_observed_ns"], "supervisor time")
        received = _u64(row["controller_received_ns"], "controller receive time")
        if not sent <= observed <= received:
            raise HostPolicyError("clock sample ordering mismatch")

    samples = _array(fields["samples"], 3, 16, "clock samples", sample)
    for key in ("controller_sent_ns", "supervisor_observed_ns",
                "controller_received_ns"):
        _ordered(samples, lambda row: row[key], f"clock samples {key}")
    return fields


def _validate_blob_ref(value: object, limit: int, label: str) -> dict:
    fields = _object(value, {"sha256", "bytes"}, label)
    _digest(fields["sha256"], f"{label} digest")
    if _u64(fields["bytes"], f"{label} byte count") > limit:
        raise HostPolicyError(f"{label} exceeds size limit")
    return fields


def _validate_aggregate_session(value: object) -> dict:
    fields = _object(value, {
        "context_sha256", "supervisor", "c_to_s", "s_to_c", "started_at_ns",
        "exited_at_ns", "returncode", "stderr_bytes", "stderr_diagnostic",
        "pipe_drain_complete",
    }, "aggregate session")
    _digest(fields["context_sha256"], "aggregate session context digest")
    try:
        _protocol._decode_process_identity(fields["supervisor"])
    except _protocol.ProtocolError:
        raise HostPolicyError("invalid aggregate supervisor identity") from None
    for name in ("c_to_s", "s_to_c"):
        _validate_blob_ref(fields[name], 1 << 20, f"aggregate session {name}")
    started = _u64(fields["started_at_ns"], "aggregate session start time")
    exited = _u64(fields["exited_at_ns"], "aggregate session exit time")
    if exited < started:
        raise HostPolicyError("aggregate session time ordering mismatch")
    if type(fields["returncode"]) is not int:
        raise HostPolicyError("invalid aggregate session return code")
    _u64(fields["stderr_bytes"], "aggregate session stderr bytes")
    _enum(fields["stderr_diagnostic"], {"empty", "invalid"},
          "aggregate session stderr diagnostic")
    _boolean(fields["pipe_drain_complete"], "aggregate session pipe drain")
    return fields


def _validate_qualification_completion(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "scope", "qualification_context_sha256", "receipt",
        "observations", "suite_cleanup", "aggregate_session",
        "observer_control_sha256", "machine_id_sha256", "boot_id",
        "completed_invocation_ids", "failure_code", "secondary_codes",
        "persistence_complete", "passed",
    }, "qualification completion")
    if _u32(fields["schema_version"], "qualification completion version") != 2:
        raise HostPolicyError("unsupported qualification completion version")
    _const(fields["scope"], "qualification", "qualification completion scope")
    _digest(fields["qualification_context_sha256"], "qualification context digest")
    _validate_blob_ref(fields["receipt"], _MAX_REVIEW_BYTES, "completion receipt")
    _validate_blob_ref(fields["observations"], _MAX_REVIEW_BYTES,
                       "completion observations")
    _validate_blob_ref(fields["suite_cleanup"], _MAX_COMPLETION_BYTES,
                       "completion suite cleanup")
    session = _validate_aggregate_session(fields["aggregate_session"])
    _digest(fields["observer_control_sha256"], "observer control digest")
    _digest(fields["machine_id_sha256"], "completion machine identity digest")
    _text(fields["boot_id"], "completion boot id")
    invocation_ids = _array(fields["completed_invocation_ids"], 0, 128,
                            "completed invocation ids", lambda x: _id(x, "invocation id"))
    if invocation_ids != [f"{index:08x}" for index in range(len(invocation_ids))]:
        raise HostPolicyError("completed invocation ids are not a catalog prefix")
    failure = fields["failure_code"]
    if failure is not None:
        _enum(failure, _protocol.FAILURE_CODES, "completion failure code")
    secondary = _array(fields["secondary_codes"], 0, 64, "completion secondary codes",
                       lambda x: _enum(x, _protocol.FAILURE_CODES,
                                       "completion secondary code"))
    persistence_complete = _boolean(fields["persistence_complete"],
                                    "completion persistence")
    passed = _boolean(fields["passed"], "completion passed")
    session_passed = (
        session["returncode"] == 0 and session["stderr_bytes"] == 0 and
        session["stderr_diagnostic"] == "empty" and
        session["pipe_drain_complete"] is True
    )
    if passed and (failure is not None or secondary or not persistence_complete or
                   not session_passed):
        raise HostPolicyError("qualification completion pass lacks success evidence")
    return fields


def _validate_qualification_suite_cleanup(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "run_id", "nonce", "request_sha256", "cleanup_sha256",
        "invocation_evidence_sha256", "fixture_cleanup_complete",
        "protected_entries_restored", "final_layout_identity_sha256",
    }, "qualification suite cleanup")
    if _u32(fields["schema_version"], "suite cleanup version") != 2:
        raise HostPolicyError("unsupported qualification suite cleanup version")
    if (type(fields["run_id"]) is not str or
            not re.fullmatch(r"[0-9a-f]{32}", fields["run_id"], re.ASCII) or
            type(fields["nonce"]) is not str or
            not re.fullmatch(r"[0-9a-f]{64}", fields["nonce"], re.ASCII)):
        raise HostPolicyError("invalid qualification suite cleanup session")
    _digest(fields["request_sha256"], "suite cleanup request digest")
    for name in ("cleanup_sha256", "invocation_evidence_sha256"):
        _array(fields[name], 0, 128, f"suite cleanup {name}",
               lambda x: _digest(x, f"suite cleanup {name} digest"))
    if len(fields["cleanup_sha256"]) != len(fields["invocation_evidence_sha256"]):
        raise HostPolicyError("suite cleanup evidence sets differ")
    _boolean(fields["fixture_cleanup_complete"], "suite fixture cleanup")
    _boolean(fields["protected_entries_restored"], "protected entries restoration")
    _digest(fields["final_layout_identity_sha256"], "final layout identity digest")
    return fields


def _require_canonical_record(raw: bytes, value: dict, label: str) -> None:
    try:
        canonical = _protocol.canonical_bytes(value) + b"\n"
    except _protocol.ProtocolError:
        raise HostPolicyError(f"invalid {label} canonical JSON") from None
    if raw != canonical:
        raise HostPolicyError(f"{label} is not canonical JSON")


def validate_review_evidence(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "deployment_sha256", "source_inventory_sha256",
        "supervisor_manifest_sha256", "runtime_inventory_sha256", "qualification",
        "closure_evidence_sha256", "config_review_sha256",
        "monotonic_evidence_sha256",
    }, "review evidence")
    if _u32(fields["schema_version"], "review evidence version") != 2:
        raise HostPolicyError("unsupported review evidence version")
    for name in ("deployment_sha256", "source_inventory_sha256",
                 "supervisor_manifest_sha256", "runtime_inventory_sha256",
                 "closure_evidence_sha256", "config_review_sha256",
                 "monotonic_evidence_sha256"):
        _digest(fields[name], f"review {name}")

    def qualification(item):
        row = _object(item, {"mode", "profile_sha256", "suite_sha256", "context",
                             "receipt", "observations", "completion"}, "qualification")
        _enum(row["mode"], {"provider", "check"}, "qualification mode")
        _digest(row["profile_sha256"], "qualification profile digest")
        _digest(row["suite_sha256"], "qualification suite digest")
        _reference(row["context"], _MAX_REVIEW_BYTES, "qualification context")
        _reference(row["receipt"], _MAX_REVIEW_BYTES, "qualification receipt")
        _reference(row["completion"], _MAX_COMPLETION_BYTES,
                   "qualification completion")
        refs = _array(row["observations"], 1, 128, "qualification observations",
                      lambda x: _reference(x, _MAX_REVIEW_BYTES, "observation reference"))
        paths = [row["context"]["path"], row["receipt"]["path"],
                 row["completion"]["path"], *(ref["path"] for ref in refs)]
        if len(paths) != len(set(paths)):
            raise HostPolicyError("duplicate qualification artifact reference")

    qualifications = _array(fields["qualification"], 2, 2,
                            "qualifications", qualification)
    if [item["mode"] for item in qualifications] != ["provider", "check"]:
        raise HostPolicyError("qualification modes are out of order")
    return fields


@dataclass(frozen=True, slots=True, repr=False)
class _SafeFile:
    raw: bytes | None
    size: int
    sha256: str
    identity: tuple[int, int, int, int, int]

    def __repr__(self) -> str:
        return "SafeFile(<verified>)"


def _stat_token(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_uid,
            info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _open_parent_directory(path: str, expected: tuple[tuple[int, ...], ...] | None = None
                           ) -> tuple[int, str, tuple[tuple[int, ...], ...]]:
    parts = path[1:].split("/")
    if not parts or not parts[-1]:
        raise HostPolicyError("invalid artifact path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        current = os.open("/", flags)
    except OSError:
        raise HostPolicyError("artifact root unavailable") from None
    tokens = [_stat_token(os.fstat(current))]
    try:
        for part in parts[:-1]:
            try:
                before = os.stat(part, dir_fd=current, follow_symlinks=False)
                if (not stat.S_ISDIR(before.st_mode) or
                        before.st_uid not in {0, os.geteuid()} or
                        stat.S_IMODE(before.st_mode) & 0o022):
                    raise HostPolicyError("unsafe artifact ancestor")
                child = os.open(part, flags, dir_fd=current)
                after = os.fstat(child)
                if _stat_token(before) != _stat_token(after):
                    os.close(child)
                    raise HostPolicyError("artifact ancestor changed while opening")
                token = _stat_token(after)
                if expected is not None and (
                        len(tokens) >= len(expected) or token != expected[len(tokens)]):
                    os.close(child)
                    raise HostPolicyError("artifact ancestor changed while reading")
            except HostPolicyError:
                raise
            except OSError:
                raise HostPolicyError("artifact ancestor unavailable") from None
            os.close(current)
            current = child
            tokens.append(token)
        if expected is not None and tuple(tokens) != expected:
            raise HostPolicyError("artifact ancestor changed while reading")
        return current, parts[-1], tuple(tokens)
    except BaseException:
        os.close(current)
        raise


def _safe_read_absolute(path: str | Path, label: str, max_bytes: int, *,
                        expected_sha256: str | None = None,
                        expected_bytes: int | None = None,
                        expected_identity: dict | None = None,
                        allowed_owners: set[int] | None = None,
                        allowed_modes: set[int] | None = None,
                        private: bool = False,
                        collect: bool = True) -> _SafeFile:
    try:
        value = _protocol.validate_path(str(path), f"{label} path")
    except _protocol.ProtocolError:
        raise HostPolicyError(f"invalid {label} path") from None
    if expected_sha256 is not None:
        _digest(expected_sha256, f"{label} expected digest")
    if expected_bytes is not None and (
            type(expected_bytes) is not int or not 0 <= expected_bytes <= max_bytes):
        raise HostPolicyError(f"invalid {label} expected size")
    parent_fd, name, parent_tokens = _open_parent_directory(value)
    fd = None
    try:
        try:
            before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(name, flags, dir_fd=parent_fd)
            opened = os.fstat(fd)
        except OSError:
            raise HostPolicyError(f"{label} unavailable") from None
        owners = allowed_owners if allowed_owners is not None else {os.geteuid()}
        mode = stat.S_IMODE(before.st_mode)
        if (not stat.S_ISREG(before.st_mode) or _stat_token(before) != _stat_token(opened) or
                before.st_uid not in owners or before.st_nlink != 1 or
                mode & 0o022 or before.st_mode & (stat.S_ISUID | stat.S_ISGID) or
                before.st_size > max_bytes or
                (expected_bytes is not None and before.st_size != expected_bytes) or
                (private and mode != 0o600) or
                (allowed_modes is not None and mode not in allowed_modes)):
            raise HostPolicyError(f"unsafe {label} identity")
        if expected_identity is not None:
            actual = {
                "device": before.st_dev, "inode": before.st_ino,
                "owner": before.st_uid, "group": before.st_gid, "mode": mode,
            }
            if any(actual[key] != expected_identity[key] for key in actual):
                raise HostPolicyError(f"{label} identity mismatch")
        digest = hashlib.sha256()
        content = bytearray() if collect else None
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65_536))
            if not chunk:
                raise HostPolicyError(f"{label} changed while reading")
            digest.update(chunk)
            if content is not None:
                content.extend(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            raise HostPolicyError(f"{label} changed while reading")
        after = os.fstat(fd)
        try:
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except OSError:
            raise HostPolicyError(f"{label} changed while reading") from None
        if _stat_token(before) != _stat_token(after) or _stat_token(after) != _stat_token(current):
            raise HostPolicyError(f"{label} changed while reading")
        check_parent, check_name, check_tokens = _open_parent_directory(
            value, expected=parent_tokens)
        try:
            current_again = os.stat(check_name, dir_fd=check_parent,
                                    follow_symlinks=False)
            if (check_name != name or _stat_token(current_again) != _stat_token(after)):
                raise HostPolicyError(f"{label} path changed while reading")
        except OSError:
            raise HostPolicyError(f"{label} path changed while reading") from None
        finally:
            os.close(check_parent)
        final_digest = digest.hexdigest()
        if expected_sha256 is not None and final_digest != expected_sha256:
            raise HostPolicyError(f"{label} digest mismatch")
        return _SafeFile(
            bytes(content) if content is not None else None,
            before.st_size, final_digest,
            (before.st_dev, before.st_ino, before.st_uid, before.st_gid, mode),
        )
    except OSError:
        raise HostPolicyError(f"{label} could not be read safely") from None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)


def _safe_directory(path: str | Path, *, private: bool = False,
                    expected_identity: dict | None = None) -> os.stat_result:
    try:
        value = _protocol.validate_path(str(path), "directory path")
    except _protocol.ProtocolError:
        raise HostPolicyError("invalid directory path") from None
    parts = [] if value == "/" else value[1:].split("/")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        current = os.open("/", flags)
    except OSError:
        raise HostPolicyError("directory root unavailable") from None
    try:
        for part in parts:
            try:
                before = os.stat(part, dir_fd=current, follow_symlinks=False)
                if (not stat.S_ISDIR(before.st_mode) or
                        before.st_uid not in {0, os.geteuid()} or
                        stat.S_IMODE(before.st_mode) & 0o022):
                    raise HostPolicyError("unsafe directory ancestor")
                child = os.open(part, flags, dir_fd=current)
                after = os.fstat(child)
                if _stat_token(before) != _stat_token(after):
                    os.close(child)
                    raise HostPolicyError("directory changed while opening")
            except HostPolicyError:
                raise
            except OSError:
                raise HostPolicyError("directory unavailable") from None
            os.close(current)
            current = child
        info = os.fstat(current)
        mode = stat.S_IMODE(info.st_mode)
        if private and (info.st_uid != os.geteuid() or mode != 0o700):
            raise HostPolicyError("unsafe private directory")
        if expected_identity is not None:
            actual = {
                "device": info.st_dev, "inode": info.st_ino, "owner": info.st_uid,
                "group": info.st_gid, "mode": mode,
            }
            if any(actual[key] != expected_identity[key] for key in actual):
                raise HostPolicyError("directory identity mismatch")
        return info
    finally:
        os.close(current)


@dataclass(frozen=True, slots=True, repr=False)
class HostLaunchConfig:
    schema_version: int
    controller_path: Path
    trust_root: Path
    work_root: Path
    approval_path: Path

    @classmethod
    def parse(cls, raw: bytes) -> "HostLaunchConfig":
        fields = _object(
            _decode_json(raw, _MAX_LAUNCH_CONFIG_BYTES),
            _LAUNCH_CONFIG_FIELDS, "host launch config",
        )
        if type(fields["schema_version"]) is not int or fields["schema_version"] != 1:
            raise HostPolicyError("unsupported host launch config")
        paths = {
            name: _launch_config_path(fields[name], name)
            for name in ("controller_path", "trust_root", "work_root", "approval_path")
        }
        approval_path = paths["approval_path"]
        if (approval_path.parent != paths["work_root"] / "control" / "approvals" or
                approval_path.suffix != ".json"):
            raise HostPolicyError("invalid host launch approval path")
        _id(approval_path.stem, "approval id")
        return cls(1, paths["controller_path"], paths["trust_root"],
                   paths["work_root"], approval_path)

    def __repr__(self) -> str:
        return "HostLaunchConfig(<registered>)"


@dataclass(frozen=True, slots=True, repr=False)
class TrustedLaunchRegistration:
    schema_version: int
    config_path: Path
    config_sha256: str
    config_identity: _protocol.NodeIdentity
    controller_path: Path
    controller_sha256: str
    controller_identity: _protocol.NodeIdentity

    def __repr__(self) -> str:
        return "TrustedLaunchRegistration(<owner-fixed>)"


# Owner-specific values are intentionally absent until they are adopted.
_TRUSTED_HOST_LAUNCH_REGISTRATION: TrustedLaunchRegistration | None = None


def _launch_config_path(value: object, label: str) -> Path:
    path_text = _path(value, label)
    path = Path(path_text)
    if (path_text != str(path) or
            unicodedata.normalize("NFC", path_text) != path_text or
            "$" in path_text or any(part == "~" for part in path.parts) or
            path == Path("/")):
        raise HostPolicyError(f"noncanonical {label}")
    return path


def _registered_launch_path(value: object, label: str) -> Path:
    if type(value) is not Path:
        raise HostPolicyError(f"invalid registered {label}")
    return _launch_config_path(str(value), label)


def _registered_node_identity(value: object, label: str) -> dict:
    if type(value) is not _protocol.NodeIdentity:
        raise HostPolicyError(f"invalid registered {label}")
    identity = {
        "device": value.device, "inode": value.inode, "owner": value.owner,
        "group": value.group, "mode": value.mode,
    }
    _identity(identity, label)
    return identity


def _require_physical_launch_path(path: Path, label: str) -> None:
    try:
        if path.resolve(strict=True) != path:
            raise HostPolicyError(f"noncanonical {label}")
    except (OSError, RuntimeError):
        raise HostPolicyError(f"{label} unavailable") from None


def _validate_trusted_launch_registration(value: object) -> dict:
    if (type(value) is not TrustedLaunchRegistration or
            type(value.schema_version) is not int or value.schema_version != 1):
        raise HostPolicyError("deployment_unapproved")
    config_path = _registered_launch_path(value.config_path, "config path")
    controller_path = _registered_launch_path(value.controller_path, "controller path")
    config_sha256 = _digest(value.config_sha256, "config digest")
    controller_sha256 = _digest(value.controller_sha256, "controller digest")
    config_identity = _registered_node_identity(value.config_identity, "config identity")
    controller_identity = _registered_node_identity(
        value.controller_identity, "controller identity")
    if (config_identity["owner"] != os.geteuid() or
            config_identity["mode"] != 0o600 or
            controller_identity["owner"] not in {0, os.geteuid()}):
        raise HostPolicyError("deployment_unapproved")
    return {
        "config_path": config_path, "config_sha256": config_sha256,
        "config_identity": config_identity, "controller_path": controller_path,
        "controller_sha256": controller_sha256,
        "controller_identity": controller_identity,
    }


def load_trusted_host_launch_config() -> HostLaunchConfig:
    """Load the owner-registered config; callers cannot choose its locator or pin."""
    registration = _TRUSTED_HOST_LAUNCH_REGISTRATION
    if registration is None:
        raise HostPolicyError("deployment_unapproved")
    try:
        pin = _validate_trusted_launch_registration(registration)
    except (AttributeError, TypeError, ValueError):
        raise HostPolicyError("deployment_unapproved") from None

    try:
        _require_physical_launch_path(pin["controller_path"], "registered controller")
        _safe_read_absolute(
            pin["controller_path"], "registered controller", _MAX_RUNTIME_FILE_BYTES,
            expected_sha256=pin["controller_sha256"],
            expected_identity=pin["controller_identity"],
            allowed_owners={0, os.geteuid()}, collect=False,
        )
    except HostPolicyError as exc:
        code = ("identity_mismatch" if
                any(reason in str(exc) for reason in ("digest mismatch", "identity")) else
                "deployment_unapproved")
        raise HostPolicyError(code) from None

    try:
        _require_physical_launch_path(pin["config_path"], "host launch config")
        _safe_directory(pin["config_path"].parent, private=True)
        config_file = _safe_read_absolute(
            pin["config_path"], "host launch config", _MAX_LAUNCH_CONFIG_BYTES,
            expected_sha256=pin["config_sha256"],
            expected_identity=pin["config_identity"], private=True,
        )
    except HostPolicyError as exc:
        code = ("identity_mismatch" if
                any(reason in str(exc) for reason in ("digest mismatch", "identity")) else
                "deployment_unapproved")
        raise HostPolicyError(code) from None
    if config_file.raw is None:
        raise HostPolicyError("deployment_unapproved")
    try:
        config = HostLaunchConfig.parse(config_file.raw)
    except HostPolicyError:
        raise HostPolicyError("deployment_unapproved") from None
    if config.controller_path != pin["controller_path"]:
        raise HostPolicyError("deployment_unapproved")

    try:
        for path, label in (
                (config.trust_root, "trust root"),
                (config.work_root, "work root"),
                (config.approval_path.parent, "approval directory")):
            _require_physical_launch_path(path, label)
            _safe_directory(
                path, private=label == "approval directory",
            )
    except HostPolicyError:
        raise HostPolicyError("deployment_unapproved") from None
    return config



@dataclass(frozen=True, slots=True, repr=False)
class HostDeploymentLocator:
    approval_path: Path
    trust_root: Path
    work_root: Path
    synthetic: bool

    def __repr__(self) -> str:
        return "HostDeploymentLocator(<fixed paths>)"


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True, repr=False)
class VerifiedDeployment:
    approval_id: str
    deployment_sha256: str
    source_inventory_sha256: str
    supervisor_manifest_sha256: str
    runtime_inventory_sha256: str
    implementation_version: str
    protocol_version: str
    deployment: MappingProxyType
    component_bytes: MappingProxyType
    runtime_tools: MappingProxyType
    profile_bytes: MappingProxyType
    profile_paths: MappingProxyType
    artifact_hashes: MappingProxyType
    input_registry: MappingProxyType
    case_artifacts: MappingProxyType
    policy_config: MappingProxyType
    input_registry_bytes: bytes
    policy_config_bytes: bytes
    fixed_supervisor_argv: tuple[str, ...]
    synthetic: bool
    production_ready: bool
    blockers: tuple[str, ...]
    approval_path: str
    approval_sha256: str

    def __repr__(self) -> str:
        return "VerifiedDeployment(<synthetic, non-executable>)"


_ISSUED_DEPLOYMENTS = weakref.WeakSet()


def is_verified_deployment(value: object) -> bool:
    return type(value) is VerifiedDeployment and value in _ISSUED_DEPLOYMENTS


@dataclass(frozen=True, slots=True, repr=False)
class EffectivePolicyBinding:
    value: MappingProxyType
    sha256: str
    profile_bytes: bytes
    parameters: tuple[tuple[str, str], ...]
    network_policy: str

    def __repr__(self) -> str:
        return "EffectivePolicyBinding(<bound>)"


def build_policy_binding(deployment: VerifiedDeployment, request_layout: object,
                         operation: str) -> EffectivePolicyBinding:
    if not is_verified_deployment(deployment):
        raise HostPolicyError("deployment was not issued by the verifier")
    if deployment.production_ready is not False:
        raise HostPolicyError("production deployment unavailable in phase 1")
    return _build_effective_policy_binding(deployment, request_layout, operation)


def build_qualification_policy_binding(candidate, request_layout: object,
                                       operation: str) -> EffectivePolicyBinding:
    if not is_qualification_candidate(candidate) or candidate.production_ready is not False:
        raise HostPolicyError("candidate was not issued for qualification")
    return _build_effective_policy_binding(candidate, request_layout, operation)


def _build_effective_policy_binding(deployment, request_layout: object,
                                    operation: str) -> EffectivePolicyBinding:
    if type(request_layout) is not _protocol.ExecutionLayout:
        raise HostPolicyError("invalid request layout")
    if type(operation) is not str or operation not in {"seed", "run", "check"}:
        raise HostPolicyError("invalid deployment operation")
    expected_kind = {
        "seed": "seed", "run": "measured_run", "check": "required_check",
    }[operation]
    if request_layout.kind != expected_kind:
        raise HostPolicyError("request layout kind does not match operation")
    repository = _path(request_layout.repository, "request repository")
    state_root = _path(request_layout.state_root, "request state root")
    values = {
        "REPOSITORY": repository,
        "STATE_CACHE": f"{state_root}/cache",
        "STATE_CODEX": f"{state_root}/codex",
        "STATE_CONFIG": f"{state_root}/config",
        "STATE_DATA": f"{state_root}/data",
        "STATE_HOME": f"{state_root}/home",
        "STATE_PYCACHE": f"{state_root}/pycache",
        "STATE_ROOT": state_root,
        "STATE_STATE": f"{state_root}/state",
        "STATE_TMP": f"{state_root}/tmp",
    }
    parameters = tuple((name, values[name]) for name in _PARAMETER_NAMES)
    mode = "check" if operation == "check" else "provider"
    profile = deployment.profile_bytes[mode]
    binding = {
        "schema_version": 2,
        "template_sha256": hashlib.sha256(profile).hexdigest(),
        "generator_sha256": hashlib.sha256(deployment.component_bytes["policy"]).hexdigest(),
        "runtime_inventory_sha256": deployment.runtime_inventory_sha256,
        "allowance_manifest_sha256": deployment.artifact_hashes["allowance"],
        "config_sha256": deployment.artifact_hashes["config"],
        "network_policy": "deny" if mode == "check" else "outbound_ip_unrestricted",
        "parameters": [{"name": name, "value": value} for name, value in parameters],
    }
    frozen = _freeze_artifact(binding)
    return EffectivePolicyBinding(
        frozen, canonical_sha256(binding), profile, parameters, binding["network_policy"],
    )


def _freeze_artifact(value: object):
    if type(value) is dict:
        return MappingProxyType({key: _freeze_artifact(item)
                                 for key, item in value.items()})
    if type(value) is list:
        return tuple(_freeze_artifact(item) for item in value)
    return value


def validate_operation_context(value: object) -> dict:
    """Validate the closed context shape and its session-bound request."""
    fields = _object(value, {
        "schema_version", "run_id", "nonce", "request", "request_sha256",
        "case_id", "condition", "run_number", "parent_run_request_sha256",
        "other_run_roots",
    }, "operation context")
    if _u32(fields["schema_version"], "context version") != 1:
        raise HostPolicyError("unsupported operation context version")
    _id(fields["case_id"], "case id")
    condition = _enum(fields["condition"], {"seed", "CONTROL", "REFLEX"}, "condition")
    try:
        request = _protocol.validate_request(fields["request"])
        digest = _protocol.request_sha256_for(request, fields["run_id"], fields["nonce"])
    except _protocol.ProtocolError:
        raise HostPolicyError("invalid operation context request") from None
    if _digest(fields["request_sha256"], "request digest") != digest:
        raise HostPolicyError("operation context request mismatch")
    number = fields["run_number"]
    parent = fields["parent_run_request_sha256"]
    if request.operation == "seed":
        if condition != "seed" or number is not None or parent is not None:
            raise HostPolicyError("invalid seed context")
    else:
        if condition == "seed" or _u32(number, "run number") < 1:
            raise HostPolicyError("invalid run context")
        if request.seed != number - 1:
            raise HostPolicyError("context seed mismatch")
        if request.operation == "check":
            _digest(parent, "parent request digest")
        elif parent is not None:
            raise HostPolicyError("run context cannot have a parent")
    roots = fields["other_run_roots"]
    if type(roots) is not list or len(roots) > 128:
        raise HostPolicyError("invalid other run roots")
    paths = []
    for root in roots:
        row = _object(root, {"path", "device", "inode", "owner", "mode"},
                      "other run root")
        paths.append(_path(row["path"], "other run root path"))
        _u64(row["device"], "device")
        if _u64(row["inode"], "inode") == 0:
            raise HostPolicyError("invalid inode")
        _u32(row["owner"], "owner")
        if _u32(row["mode"], "mode") > 4095:
            raise HostPolicyError("invalid mode")
    if any(left >= right for left, right in zip(paths, paths[1:])):
        raise HostPolicyError("other run roots must be sorted and unique")
    return fields
def decode_operation_context(raw: bytes) -> dict:
    """Decode context bytes without conflating their file hash with Hobj."""
    if type(raw) is not bytes or len(raw) > 4 * 1024 * 1024:
        raise HostPolicyError("invalid operation context document")
    try:
        value = _protocol.decode_json_document(raw, limit=4 * 1024 * 1024)
        return validate_operation_context(value)
    except _protocol.ProtocolError:
        raise HostPolicyError("invalid operation context document") from None

def _read_ref(value: object, label: str, limit: int, *, private=True
              ) -> tuple[bytes, str]:
    _reference(value, limit, label)
    result = _safe_read_absolute(
        value["path"], label, limit, expected_sha256=value["sha256"],
        expected_bytes=value["bytes"], private=private,
    )
    if result.raw is None:
        raise HostPolicyError(f"{label} bytes were not retained")
    return result.raw, result.sha256


def _read_json_ref(value: object, label: str, limit: int) -> tuple[bytes, dict]:
    raw, _digest_value = _read_ref(value, label, limit)
    return raw, _decode_json(raw, limit)


def _check_artifact_path(reference: dict, path: Path, label: str) -> None:
    if reference["path"] != str(path):
        raise HostPolicyError(f"{label} path does not match its fixed location")


def validate_completed_run_record(value: object, control_root: str,
                                  check_context: object) -> dict:
    """Validate persisted parent evidence without granting live authority."""
    record = _object(value, {"schema_version", "context", "terminal",
                             "terminal_receipt_sha256", "supervisor_exit_code"},
                     "completed run record")
    if (_u32(record["schema_version"], "record version") != 1 or
            type(record["supervisor_exit_code"]) is not int or
            record["supervisor_exit_code"] != 0):
        raise HostPolicyError("invalid completed run record")
    root = _path(control_root, "control root")
    current = validate_operation_context(check_context)
    if current["request"]["operation"] != "check":
        raise HostPolicyError("completed run requires a check context")
    _reference(record["context"], _MAX_REVIEW_BYTES, "parent context")
    parent_run_id = Path(record["context"]["path"]).parent.name
    if not re.fullmatch(r"[0-9a-f]{32}", parent_run_id, re.ASCII):
        raise HostPolicyError("invalid parent session")
    session = Path(root) / "sessions" / parent_run_id
    _check_artifact_path(record["context"], session / "request-context.json", "parent context")
    _reference(record["terminal"], 65_536, "parent terminal")
    _check_artifact_path(record["terminal"], session / "terminal.json", "parent terminal")
    _, parent_value = _read_json_ref(record["context"], "parent context", _MAX_REVIEW_BYTES)
    parent = validate_operation_context(parent_value)
    if parent["run_id"] != parent_run_id:
        raise HostPolicyError("parent session mismatch")
    _, terminal_value = _read_json_ref(record["terminal"], "parent terminal", 65_536)
    if (parent["request"]["operation"] != "run" or
            parent["request_sha256"] != current["parent_run_request_sha256"] or
            any(parent[name] != current[name] for name in ("case_id", "condition", "run_number"))):
        raise HostPolicyError("parent context mismatch")
    parent_request = parent["request"]
    check_request = current["request"]
    for name in ("seed", "deployment_sha256", "source_identity_sha256",
                 "supervisor_manifest_sha256", "runtime_inventory_sha256", "input_binding_sha256",
                 "task_sha256"):
        if parent_request[name] != check_request[name]:
            raise HostPolicyError("parent request mismatch")
    parent_layout = dict(parent_request["layout"])
    check_layout = dict(check_request["layout"])
    parent_layout.pop("kind")
    check_layout.pop("kind")
    if parent_layout != check_layout:
        raise HostPolicyError("parent layout mismatch")
    try:
        request = _protocol.validate_request(parent_request)
        frame = _protocol.validate_frame(terminal_value, direction=_protocol.SUPERVISOR,
                                         request=request)
    except _protocol.ProtocolError:
        raise HostPolicyError("invalid parent terminal") from None
    if (frame.event != "terminal" or frame.run_id != parent["run_id"] or
            frame.nonce != parent["nonce"] or
            frame.parsed.request_sha256 != parent["request_sha256"] or
            frame.parsed.status != "completed" or frame.parsed.reason_code != "completed" or
            _protocol.canonical_sha256(terminal_value["payload"]) !=
            _digest(record["terminal_receipt_sha256"], "terminal receipt digest")):
        raise HostPolicyError("parent terminal mismatch")
    return record


def _safe_source_tree(trust_root: Path, inventory: dict) -> None:
    package_root = inventory["package_root"]
    expected = {row["relative_path"] for row in inventory["files"]}
    folded = {}
    for path in expected:
        key = unicodedata.normalize("NFD", path).casefold()
        if key in folded and folded[key] != path:
            raise HostPolicyError("source path case or Unicode collision")
        folded[key] = path
    package_path = trust_root / package_root
    _safe_directory(package_path)
    manifest_path = f"{package_root}/replay/host_supervisor_manifest.json"
    actual: set[str] = set()
    directories: set[str] = set()

    def visit(path: Path, relative: str) -> None:
        directories.add(relative)
        try:
            entries = list(os.scandir(path))
        except OSError:
            raise HostPolicyError("source directory could not be enumerated safely") from None
        if not entries and relative != package_root:
            raise HostPolicyError("empty source directory is forbidden")
        for entry in entries:
            child_rel = f"{relative}/{entry.name}"
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                raise HostPolicyError("source entry changed during enumeration") from None
            if stat.S_ISDIR(info.st_mode):
                if entry.name == "__pycache__":
                    raise HostPolicyError("source bytecode cache is present")
                visit(Path(entry.path), child_rel)
            elif stat.S_ISREG(info.st_mode):
                if child_rel == manifest_path:
                    continue
                if child_rel not in expected:
                    raise HostPolicyError("unlisted source file is present")
                actual.add(child_rel)
            else:
                raise HostPolicyError("source tree contains a link or special file")

    visit(package_path, package_root)
    actual.add("pyproject.toml") if (trust_root / "pyproject.toml").is_file() else None
    if actual != expected:
        raise HostPolicyError("source inventory does not match source tree")
    expected_dirs = {package_root}
    for path in expected:
        if path == "pyproject.toml":
            continue
        parent = path.rsplit("/", 1)[0]
        while parent:
            expected_dirs.add(parent)
            if parent == package_root:
                break
            parent = parent.rsplit("/", 1)[0] if "/" in parent else ""
    if directories != expected_dirs:
        raise HostPolicyError("source directory set does not match inventory")
    for row in inventory["files"]:
        mode = ({0o500, 0o555, 0o700, 0o755} if row["executable"] else
                {0o400, 0o444, 0o600, 0o644})
        path = trust_root / row["relative_path"]
        _safe_read_absolute(
            path, "source file", _MAX_INVENTORY_BYTES,
            expected_sha256=row["sha256"], expected_bytes=row["bytes"],
            allowed_modes=mode,
        )


def _verify_runtime_files(inventory: dict, work_root: Path) -> dict[str, dict]:
    by_id = {}
    paths = set()
    identities = set()
    for row in inventory["files"]:
        pin = row["pin"]
        path = pin["path"]
        alias = unicodedata.normalize("NFD", path).casefold()
        if alias in paths:
            raise HostPolicyError("runtime path alias or case collision")
        paths.add(alias)
        result = _safe_read_absolute(
            path, "runtime file", _MAX_RUNTIME_FILE_BYTES,
            expected_sha256=pin["sha256"], expected_bytes=pin["bytes"],
            expected_identity=pin["identity"], allowed_owners={0, os.geteuid()},
            collect=False,
        )
        identity = result.identity[:2]
        if identity in identities:
            raise HostPolicyError("runtime files alias one filesystem object")
        identities.add(identity)
        by_id[row["id"]] = {
            "path": path, "version": None, "file_id": row["id"],
            "sha256": pin["sha256"], "roles": tuple(row["roles"]),
            "access": tuple(row["access"]),
            "identity": pin["identity"], "bytes": pin["bytes"],
        }
    for row in inventory["directories"]:
        path = row["path"]
        alias = unicodedata.normalize("NFD", path).casefold()
        if alias in paths:
            raise HostPolicyError("runtime path alias or case collision")
        paths.add(alias)
        _safe_directory(path, expected_identity=row["identity"])
    tool_data = {}
    for tool in inventory["tools"]:
        _evidence_raw, evidence = _read_json_ref(
            tool["version_evidence"], "tool version evidence", _MAX_POLICY_BYTES)
        parsed = validate_version_evidence(evidence)
        file = by_id[tool["file_id"]]
        if (parsed["tool_id"] != tool["id"] or
                parsed["file_sha256"] != file["sha256"] or
                parsed["observed_version"] != tool["version"]):
            raise HostPolicyError("runtime tool version evidence mismatch")
        _read_evidence(work_root, parsed["evidence_sha256"])
        tool_data[tool["id"]] = _freeze_artifact({
            "path": file["path"], "version": tool["version"],
            "file_id": tool["file_id"], "sha256": file["sha256"],
            "identity": file["identity"], "bytes": file["bytes"],
            "roles": list(tool["roles"]),
        })
    return tool_data


def _verify_runtime_trees(inventory: dict) -> None:
    file_by_id = {row["id"]: row for row in inventory["files"]}
    dirs = {row["path"] for row in inventory["directories"]}
    for tree in inventory["trees"]:
        root = tree["root"]
        expected_files = {file_by_id[item]["pin"]["path"] for item in tree["file_ids"]}
        expected_dirs = set(tree["directory_paths"])
        if any(not path.startswith(root.rstrip("/") + "/") for path in expected_files):
            raise HostPolicyError("runtime tree file escapes pinned root")
        actual_files: set[str] = set()
        actual_dirs: set[str] = set()

        def visit(path: Path) -> None:
            absolute = str(path)
            actual_dirs.add(absolute)
            try:
                entries = list(os.scandir(path))
            except OSError:
                raise HostPolicyError("runtime tree could not be enumerated") from None
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    raise HostPolicyError("runtime tree changed during enumeration") from None
                child = str(path / entry.name)
                if stat.S_ISDIR(info.st_mode):
                    visit(Path(child))
                elif stat.S_ISREG(info.st_mode):
                    actual_files.add(child)
                else:
                    raise HostPolicyError("runtime tree contains a link or special file")

        _safe_directory(root)
        visit(Path(root))
        if actual_files != expected_files or actual_dirs != expected_dirs or not (
                expected_dirs <= dirs):
            raise HostPolicyError("runtime tree differs from its sealed inventory")


def _read_evidence(work_root: Path, digest: str) -> bytes:
    _digest(digest, "evidence digest")
    path = work_root / "source" / "evidence" / "sha256" / digest
    result = _safe_read_absolute(
        path, "evidence", 16 << 20, expected_sha256=digest, private=True)
    if result.raw is None:
        raise HostPolicyError("evidence bytes were not retained")
    return result.raw


def _read_blob_evidence(work_root: Path, value: object, label: str,
                        limit: int) -> bytes:
    reference = _validate_blob_ref(value, limit, label)
    raw = _read_evidence(work_root, reference["sha256"])
    if len(raw) != reference["bytes"]:
        raise HostPolicyError(f"{label} byte count mismatch")
    return raw


def _check_blob_bytes(reference: dict, raw: bytes, label: str) -> None:
    if (reference["sha256"] != hashlib.sha256(raw).hexdigest() or
            reference["bytes"] != len(raw)):
        raise HostPolicyError(f"{label} binding mismatch")


def _validate_allowance_review(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "template_sha256", "provider_fragment_sha256",
        "check_fragment_sha256", "mapping_evidence_sha256", "removal_results_sha256",
    }, "allowance review")
    if _u32(fields["schema_version"], "allowance review version") != 1:
        raise HostPolicyError("unsupported allowance review version")
    for name in ("template_sha256", "provider_fragment_sha256",
                 "check_fragment_sha256", "mapping_evidence_sha256",
                 "removal_results_sha256"):
        _digest(fields[name], f"allowance review {name}")
    return fields


def _validate_config_discovery(value: object) -> dict:
    fields = _object(value, {
        "schema_version", "native_codex_sha256", "discovery_contract",
        "evidence_sha256",
    }, "config discovery evidence")
    if _u32(fields["schema_version"], "discovery evidence version") != 1:
        raise HostPolicyError("unsupported discovery evidence version")
    _digest(fields["native_codex_sha256"], "discovery Codex digest")
    _const(fields["discovery_contract"], "codex_0_166_0_config_v1",
           "config discovery contract")
    _digest(fields["evidence_sha256"], "config discovery evidence digest")
    return fields


def _validate_case_artifacts(registry: dict, deployment: dict,
                             work_root: Path) -> dict:
    execution = deployment["execution"]
    checks = [{
        "check_id": item["id"], "check_argv_sha256": item["argv_sha256"],
    } for item in execution["checks"]]
    checks_digest = canonical_sha256(checks)
    artifacts = {}
    for case in registry["cases"]:
        if case["checks_sha256"] != checks_digest:
            raise HostPolicyError("input registry check binding mismatch")
        task_raw, task_hash = _read_ref(
            case["task"], "case task", _MAX_POLICY_BYTES)
        if not task_raw:
            raise HostPolicyError("empty task input")
        try:
            task_raw.decode("utf-8", "strict")
        except UnicodeError:
            raise HostPolicyError("task input is not UTF-8") from None
        if task_hash != case["task"]["sha256"]:
            raise HostPolicyError("task input digest mismatch")
        config_raw, config = _read_json_ref(
            case["configuration"], "case configuration", _MAX_POLICY_BYTES)
        validate_case_configuration(config)
        seeds = case["run_seeds"]
        if (config["case_id"] != case["case_id"] or
                config["model"] != execution["model"] or
                config["checks_sha256"] != checks_digest or
                config["task_sha256"] != task_hash or
                config["frozen_lesson_sha256"] != case["frozen_lesson_sha256"] or
                config["seed_seed"] != case["seed_seed"] or
                config["run_seeds"] != seeds):
            raise HostPolicyError("configuration input binding mismatch")
        artifacts[case["case_id"]] = {
            "task": task_raw, "configuration": config, "configuration_raw": config_raw,
        }
    return artifacts


def _verify_qualification(review: dict, suite_sha256: str,
                          deployment_sha256: str, runtime_sha256: str,
                          monotonic: dict, work_root: Path,
                          blockers: list[str]) -> None:
    """Resolve every typed edge of the review qualification rows.

    Each edge declared by the evidence registry is either resolved through its
    registered validator or, when its traversal is deferred to the A6 §9.1
    phase-4 verifier, recorded as `qualification_evidence_closure_unsupported`.
    """
    from . import host_evidence, host_probe

    for qualification in review["qualification"]:
        mode = qualification["mode"]
        expected_ids = tuple(
            item for item in _QUALIFICATION_IDS
            if mode == "check" or item != "check_network"
        )
        catalog = {item[0]: item for item in
                   host_probe._probe_invocations("qualification", mode)}
        state: dict = {"deferred": False}

        def visit(source, value, handlers):
            if host_evidence.consume(source, value, handlers):
                state["deferred"] = True

        def json_artifact(edge_name, ref, label, limit, context=None):
            edge = host_evidence._EDGES_BY_NAME[edge_name]
            raw, _ = _read_ref(ref, label, limit)
            _, value = host_evidence.resolve(edge, ref, raw, context or {})
            return raw, value

        def evidence_blob(edge_name, ref, label, limit):
            raw = _read_blob_evidence(work_root, ref, label, limit)
            host_evidence.check_binding(host_evidence._EDGES_BY_NAME[edge_name], ref, raw)
            return raw

        def evidence_hfile(edge_name, digest, context):
            edge = host_evidence._EDGES_BY_NAME[edge_name]
            return host_evidence.resolve(edge, digest, _read_evidence(work_root, digest),
                                         context)[1]

        def context_edge(refs):
            try:
                raw, context = json_artifact(
                    "ReviewQualification.context", refs[0],
                    f"{mode} operation context", _MAX_REVIEW_BYTES)
            except HostPolicyError:
                raise HostPolicyError("invalid qualification context") from None
            state["context"] = context
            state["context_sha256"] = hashlib.sha256(raw).hexdigest()
            blockers.append("qualification_context_not_independently_bound")

        def receipt_edge(refs):
            context = state["context"]
            raw, receipt = json_artifact(
                "ReviewQualification.receipt", refs[0], f"{mode} probe receipt",
                _MAX_REVIEW_BYTES, {"expected_ids": expected_ids})
            request = context["request"]
            if (receipt["deployment_sha256"] != deployment_sha256 or
                    receipt["runtime_inventory_sha256"] != runtime_sha256 or
                    receipt["probe_suite_sha256"] != suite_sha256 or
                    qualification["suite_sha256"] != suite_sha256 or
                    receipt["run_id"] != context["run_id"] or
                    receipt["request_sha256"] != context["request_sha256"] or
                    receipt["policy_sha256"] != request["policy_sha256"] or
                    (mode == "check") != (request["operation"] == "check") or
                    receipt["layout_identity_sha256"] != request["layout_identity_sha256"]):
                raise HostPolicyError("qualification receipt binding mismatch")
            state["receipt_raw"], state["receipt"] = raw, receipt

        def completion_edge(refs):
            context_sha256 = state["context_sha256"]
            _, completion = json_artifact(
                "ReviewQualification.completion", refs[0],
                f"{mode} qualification completion", _MAX_COMPLETION_BYTES)
            if (completion["qualification_context_sha256"] != context_sha256 or
                    completion["aggregate_session"]["context_sha256"] != context_sha256 or
                    completion["machine_id_sha256"] != monotonic["machine_id_sha256"] or
                    completion["boot_id"] != monotonic["boot_id"]):
                raise HostPolicyError("qualification completion context binding mismatch")
            state["completion"] = completion
            visit(
                "QualificationCompletion", completion, completion_handlers)

        def completion_receipt(refs):
            _check_blob_bytes(refs[0], state["receipt_raw"], "completion receipt")

        def completion_observations(refs):
            raw = evidence_blob("QualificationCompletion.observations", refs[0],
                                f"{mode} qualification observations", _MAX_REVIEW_BYTES)
            container = host_evidence.resolve(
                host_evidence._EDGES_BY_NAME["QualificationCompletion.observations"],
                refs[0], raw, {"expected_ids": expected_ids})[1]
            receipt = state["receipt"]
            if (container["run_id"] != receipt["run_id"] or
                    container["request_sha256"] != receipt["request_sha256"]):
                raise HostPolicyError("qualification observations binding mismatch")
            state["bundles"] = container["bundles"]

        def completion_suite_cleanup(refs):
            context = state["context"]
            raw = evidence_blob("QualificationCompletion.suite_cleanup", refs[0],
                                f"{mode} suite cleanup", _MAX_COMPLETION_BYTES)
            suite_cleanup = host_evidence.resolve(
                host_evidence._EDGES_BY_NAME["QualificationCompletion.suite_cleanup"],
                refs[0], raw, {})[1]
            if (suite_cleanup["run_id"] != context["run_id"] or
                    suite_cleanup["nonce"] != context["nonce"] or
                    suite_cleanup["request_sha256"] != context["request_sha256"] or
                    suite_cleanup["final_layout_identity_sha256"] !=
                    context["request"]["layout_identity_sha256"] or
                    len(suite_cleanup["invocation_evidence_sha256"]) !=
                    len(state["completion"]["completed_invocation_ids"])):
                raise HostPolicyError("qualification suite cleanup binding mismatch")
            state["suite_cleanup"] = suite_cleanup
            visit(
                "QualificationSuiteCleanup", suite_cleanup, {})

        def transcript(name):
            def handler(refs):
                evidence_blob(f"QualificationCompletion.aggregate_session.{name}", refs[0],
                              f"{mode} aggregate transcript {name}", 1 << 20)
            return handler

        def observer_control(refs):
            evidence = evidence_hfile(
                "QualificationCompletion.observer_control_sha256", refs[0], {})
            if (evidence["qualification_context_sha256"] != state["context_sha256"] or
                    evidence["runtime_inventory_sha256"] != runtime_sha256):
                raise HostPolicyError("observer control evidence binding mismatch")
            visit(
                "ObserverControlEvidence", evidence, {})

        completion_handlers = {
            "QualificationCompletion.receipt": completion_receipt,
            "QualificationCompletion.observations": completion_observations,
            "QualificationCompletion.suite_cleanup": completion_suite_cleanup,
            "QualificationCompletion.aggregate_session.c_to_s": transcript("c_to_s"),
            "QualificationCompletion.aggregate_session.s_to_c": transcript("s_to_c"),
            "QualificationCompletion.observer_control_sha256": observer_control,
        }

        def detail_edge(test_id):
            def handler(refs):
                context = state["context"]
                for ordinal, digest in enumerate(refs):
                    raw = _read_evidence(work_root, digest)
                    edge = host_evidence._EDGES_BY_NAME[
                        "ObservationBundle.observations.[].detail_sha256"]
                    _, value = host_evidence.decode_record(edge, digest, raw)
                    invocation = catalog.get(value.get("invocation_id"))
                    if (invocation is None or invocation[1] != test_id or
                            value.get("ordinal") != ordinal):
                        raise HostPolicyError("qualification detail does not match its test")
                    detail = host_evidence.resolve(
                        edge, digest, raw, {"invocation": invocation})[1]

                    def scenario(scenario_refs, invocation=invocation):
                        for scenario_digest in scenario_refs:
                            evidence_hfile(
                                "Detail.qualification_scenario_sha256", scenario_digest,
                                {"invocation": invocation,
                                 "qualification_context_sha256": state["context_sha256"],
                                 "request_sha256": context["request_sha256"]})

                    visit(
                        "Detail", detail,
                        {"Detail.qualification_scenario_sha256": scenario})
            return handler

        def observations_edge(refs):
            if len(refs) != len(expected_ids):
                raise HostPolicyError("qualification observation set is incomplete")
            review_bundles = []
            for ref in refs:
                _, bundle = json_artifact("ReviewQualification.observations", ref,
                                          "qualification observation", _MAX_REVIEW_BYTES)
                review_bundles.append(bundle)
            bundles = state["bundles"]
            if (tuple(bundle["test_id"] for bundle in review_bundles) != expected_ids or
                    review_bundles != bundles):
                raise HostPolicyError("qualification observation index mismatch")
            for result, bundle in zip(state["receipt"]["results"], bundles):
                if (result["test_id"] != bundle["test_id"] or
                        result["evidence_sha256"] != canonical_sha256(bundle)):
                    raise HostPolicyError("qualification observation digest mismatch")
                visit(
                    "ObservationBundle", bundle,
                    {"ObservationBundle.observations.[].detail_sha256":
                     detail_edge(bundle["test_id"])})

        visit("ReviewQualification", qualification, {
            "ReviewQualification.context": context_edge,
            "ReviewQualification.receipt": receipt_edge,
            "ReviewQualification.completion": completion_edge,
            "ReviewQualification.observations": observations_edge,
        })
        receipt, completion = state["receipt"], state["completion"]
        suite_cleanup = state["suite_cleanup"]
        if completion["passed"]:
            expected_invocation_ids = tuple(
                f"{index:08x}" for index in range(26 if mode == "provider" else 27))
            if (not receipt["passed"] or
                    any(result["status"] != "pass" for result in receipt["results"]) or
                    completion["completed_invocation_ids"] !=
                    list(expected_invocation_ids) or
                    len(suite_cleanup["cleanup_sha256"]) != len(expected_invocation_ids) or
                    suite_cleanup["fixture_cleanup_complete"] is not True or
                    suite_cleanup["protected_entries_restored"] is not True):
                raise HostPolicyError("qualification completion pass lacks matrix evidence")
        if state["deferred"]:
            blockers.append("qualification_evidence_closure_unsupported")
        if any(result["status"] != "pass" for result in receipt["results"]):
            blockers.append(f"{mode}_qualification_not_passed")
        if receipt["passed"] is not True or completion["passed"] is not True:
            blockers.append(f"{mode}_qualification_unverified")


def _load_fixed_json(value: object, path: Path, label: str,
                     limit: int) -> tuple[bytes, dict]:
    _reference(value, limit, label)
    _check_artifact_path(value, path, label)
    return _read_json_ref(value, label, limit)


def _check_allowance_targets(allowance: dict, runtime: dict) -> None:
    files = {row["id"]: row for row in runtime["files"]}
    trees = {row["id"]: row for row in runtime["trees"]}
    directories = {row["path"] for row in runtime["directories"]}
    images = ({row["logical_path"] for row in runtime["os_cache"]["images"]}
              if runtime["os_cache"] is not None else set())
    for grant in allowance["grants"]:
        kind, target = grant["target_kind"], grant["target"]
        if kind == "file":
            rows = [files.get(target)]
        elif kind == "tree":
            tree = trees.get(target)
            rows = [files.get(item) for item in tree["file_ids"]] if tree else []
        elif kind == "directory":
            if target not in directories:
                raise HostPolicyError("allowance directory is not pinned")
            rows = []
        else:
            if target not in images:
                raise HostPolicyError("allowance cache image is not pinned")
            rows = []
        if kind in {"file", "tree"}:
            if not rows or any(row is None for row in rows):
                raise HostPolicyError("allowance target is not pinned")
            if any(not set(grant["access"]) <= set(row["access"]) for row in rows):
                raise HostPolicyError("allowance exceeds runtime file access")


def _verify_config_inputs(config: dict, deployment: dict, runtime_tools: dict,
                          work_root: Path) -> str:
    if config["codex_home_config"] is not None:
        _read_ref(config["codex_home_config"], "Codex home config", _MAX_POLICY_BYTES)
    seed_repository = Path(deployment["administration"]["seed_repository"])
    for row in config["repository_inputs"]:
        path = seed_repository / row["relative_path"]
        _safe_read_absolute(
            path, "repository config input", _MAX_POLICY_BYTES,
            expected_sha256=row["sha256"], expected_bytes=row["bytes"],
            allowed_modes={0o400, 0o444, 0o600, 0o644},
        )
    _raw, discovery = _read_json_ref(
        config["discovery_evidence"], "config discovery evidence", _MAX_POLICY_BYTES)
    parsed = _validate_config_discovery(discovery)
    native = runtime_tools["native_codex"]
    if parsed["native_codex_sha256"] != native["sha256"]:
        raise HostPolicyError("config discovery Codex pin mismatch")
    _read_evidence(work_root, parsed["evidence_sha256"])
    return hashlib.sha256(_raw).hexdigest()


def _verify_allowance_review(allowance: dict, template: bytes,
                             fragments: dict[str, bytes], work_root: Path) -> None:
    _raw, review = _read_json_ref(
        allowance["review"], "allowance review", _MAX_POLICY_BYTES)
    parsed = _validate_allowance_review(review)
    if (parsed["template_sha256"] != hashlib.sha256(template).hexdigest() or
            parsed["provider_fragment_sha256"] != hashlib.sha256(
                fragments["provider"]).hexdigest() or
            parsed["check_fragment_sha256"] != hashlib.sha256(
                fragments["check"]).hexdigest()):
        raise HostPolicyError("allowance review profile binding mismatch")
    for name in ("mapping_evidence_sha256", "removal_results_sha256"):
        _read_evidence(work_root, parsed[name])
    for row in allowance["system_ipc"]:
        _read_evidence(work_root, row["necessity_evidence_sha256"])
        _read_evidence(work_root, row["removal_evidence_sha256"])
    for row in allowance["sysctls"]:
        _read_evidence(work_root, row["necessity_evidence_sha256"])
        _read_evidence(work_root, row["removal_evidence_sha256"])


def _verify_artifact_set(
    trust_root: Path, work_root: Path, *, deployment_sha256: str,
    layout_mode: str | None, source_inventory_sha256: str,
    supervisor_manifest_sha256: str,
) -> dict:
    """Verify one pinned artifact set against independently supplied digests.

    Shared by approval-backed verification and pre-adoption qualification
    candidates; it grants no authority by itself.
    """
    if any(type(path) is not Path or not path.is_absolute()
           for path in (trust_root, work_root)):
        raise HostPolicyError("deployment locator paths must be absolute Path values")
    _safe_directory(trust_root, private=True)
    _safe_directory(work_root, private=True)
    _safe_directory(work_root / "source", private=True)
    _safe_directory(work_root / "control", private=True)
    _safe_directory(work_root / "source" / "evidence", private=True)
    _safe_directory(work_root / "source" / "evidence" / "sha256", private=True)
    _safe_directory(work_root / "source" / "profiles", private=True)
    deployment_path = work_root / "source" / "deployment.json"
    deployment_file = _safe_read_absolute(
        deployment_path, "deployment descriptor", _MAX_DEPLOYMENT_BYTES,
        expected_sha256=deployment_sha256, private=True)
    if deployment_file.raw is None:
        raise HostPolicyError("deployment bytes were not retained")
    deployment = validate_deployment_descriptor(
        _decode_json(deployment_file.raw, _MAX_DEPLOYMENT_BYTES))
    deployment_sha = deployment_file.sha256
    identity = deployment["identity"]
    administration = deployment["administration"]
    if (identity["trust_root"] != str(trust_root) or
            administration["work_root"] != str(work_root) or
            administration["approval_directory"] !=
            str(work_root / "control" / "approvals") or
            (layout_mode is not None and identity["layout_mode"] != layout_mode) or
            identity["source_inventory_sha256"] != source_inventory_sha256 or
            identity["supervisor_manifest_sha256"] != supervisor_manifest_sha256):
        raise HostPolicyError("approval and deployment identities disagree")

    source_inventory_path = trust_root / "source-inventory.json"
    source_raw, source_value = _load_fixed_json(
        identity["source_inventory"], source_inventory_path, "source inventory",
        _MAX_INVENTORY_BYTES)
    source_sha = hashlib.sha256(source_raw).hexdigest()
    if (source_sha != identity["source_inventory_sha256"] or
            source_sha != source_inventory_sha256):
        raise HostPolicyError("source inventory digest mismatch")
    source = validate_source_inventory(source_value)
    if source["layout_mode"] != identity["layout_mode"]:
        raise HostPolicyError("source inventory layout mismatch")
    if source["layout_mode"] == "wheel":
        wheel_raw, wheel_sha = _read_ref(
            source["build_artifact"], "wheel build artifact", _MAX_INVENTORY_BYTES)
        _provenance_raw, provenance = _read_json_ref(
            source["build_provenance"], "wheel build provenance", _MAX_REVIEW_BYTES)
        provenance = validate_build_provenance(provenance, source)
        if provenance["wheel_sha256"] != wheel_sha or not wheel_raw:
            raise HostPolicyError("wheel build artifact provenance mismatch")
        _read_evidence(work_root, provenance["builder_runtime_sha256"])
        _read_evidence(work_root, provenance["build_log_sha256"])
    _safe_source_tree(trust_root, source)
    source_files = {row["relative_path"]: row for row in source["files"]}
    package_replay = trust_root / source["package_root"] / "replay"
    manifest_path = package_replay / "host_supervisor_manifest.json"
    manifest_file = _safe_read_absolute(
        manifest_path, "supervisor manifest", _MAX_MANIFEST_BYTES,
        expected_sha256=supervisor_manifest_sha256,
        allowed_modes={0o400, 0o444, 0o600, 0o644})
    if manifest_file.raw is None:
        raise HostPolicyError("manifest bytes were not retained")
    manifest = HostSupervisorManifest.parse(manifest_file.raw)
    if (manifest.implementation_version != identity["implementation_version"] or
            manifest.protocol_version != identity["protocol_version"] or
            identity["supervisor_manifest_sha256"] != supervisor_manifest_sha256):
        raise HostPolicyError("manifest and deployment identity disagree")
    source_component_paths = {
        name: f'{source["package_root"]}/replay/{relative}'
        for name, relative in _COMPONENT_PATHS.items()
    }
    manifest_hashes = dict(manifest.components)
    component_bytes = {}
    for name in sorted(_COMPONENTS):
        relative = source_component_paths[name]
        row = source_files.get(relative)
        if row is None or manifest_hashes[name] != row["sha256"]:
            raise HostPolicyError("manifest and source inventory disagree")
        allowed_modes = ({0o500, 0o555, 0o700, 0o755} if row["executable"] else
                         {0o400, 0o444, 0o600, 0o644})
        component = _safe_read_absolute(
            trust_root / relative, f"{name} component", _MAX_INVENTORY_BYTES,
            expected_sha256=manifest_hashes[name], expected_bytes=row["bytes"],
            allowed_modes=allowed_modes)
        if component.raw is None:
            raise HostPolicyError("component bytes were not retained")
        component_bytes[name] = component.raw

    runtime_path = work_root / "source" / "runtime-inventory.json"
    runtime_raw, runtime_value = _load_fixed_json(
        deployment["platform"]["runtime_inventory"], runtime_path,
        "runtime inventory", _MAX_INVENTORY_BYTES)
    runtime_sha = hashlib.sha256(runtime_raw).hexdigest()
    runtime = validate_runtime_inventory(runtime_value)
    platform = deployment["platform"]
    if any(runtime["platform"][key] != platform[key]
           for key in ("os", "product_version", "build", "arch")):
        raise HostPolicyError("runtime platform does not match deployment")
    runtime_tools = _verify_runtime_files(runtime, work_root)
    _verify_runtime_trees(runtime)

    closure_raw, closure_value = _read_json_ref(
        runtime["closure_evidence"], "runtime closure evidence", _MAX_INVENTORY_BYTES)
    file_ids = {row["id"] for row in runtime["files"]}
    closure = validate_closure_evidence(closure_value, file_ids)
    if any(item["status"] != "pass" for item in closure["offline_results"]):
        raise HostPolicyError("runtime closure evidence is not fully passing")
    for subject in closure["subjects"]:
        _read_evidence(work_root, subject["evidence_sha256"])
    for result in closure["offline_results"]:
        _read_evidence(work_root, result["evidence_sha256"])
    if (closure["platform"] != runtime["platform"] or
            runtime["os_cache"] is None and any(
                item["reason"] == "public_resource" for item in closure["subjects"])):
        raise HostPolicyError("runtime closure evidence binding mismatch")

    policy_path = work_root / "source" / "policy.json"
    policy_raw, policy_value = _load_fixed_json(
        deployment["policy"]["descriptor"], policy_path, "policy descriptor",
        _MAX_POLICY_BYTES)
    policy_descriptor = validate_policy_descriptor(policy_value)
    template_path = package_replay / "host_sandbox.sb"
    template_ref = policy_descriptor["template"]
    _check_artifact_path(template_ref, template_path, "sandbox template")
    template_raw = component_bytes["sandbox_template"]
    template_sha = hashlib.sha256(template_raw).hexdigest()
    if (template_ref["bytes"] != len(template_raw) or
            template_ref["sha256"] != template_sha or
            template_sha != manifest_hashes["sandbox_template"]):
        raise HostPolicyError("sandbox template differs from manifest")
    allowance_raw, allowance = _load_fixed_json(
        policy_descriptor["allowance"], work_root / "source" / "allowance.json",
        "allowance manifest", _MAX_POLICY_BYTES)
    config_raw, config = _load_fixed_json(
        policy_descriptor["config"], work_root / "source" / "config.json",
        "config manifest", _MAX_POLICY_BYTES)
    suite_raw, suite = _load_fixed_json(
        policy_descriptor["probe_suite"], work_root / "source" / "probe-suite.json",
        "probe suite", _MAX_POLICY_BYTES)
    allowance = validate_allowance_manifest(allowance)
    config = validate_config_manifest(config)
    suite = validate_probe_suite(suite)
    suite_sha = hashlib.sha256(suite_raw).hexdigest()
    if (allowance["runtime_inventory_sha256"] != runtime_sha or
            suite["implementation_sha256"] != manifest_hashes["probe"]):
        raise HostPolicyError("policy artifacts are not bound to pinned components")
    if tuple(policy_descriptor["parameter_names"]) != _PARAMETER_NAMES:
        raise HostPolicyError("unsupported policy parameters")
    if policy_descriptor["generator_component"] != "policy":
        raise HostPolicyError("unsupported policy generator")
    _check_allowance_targets(allowance, runtime)

    profile_bytes = {}
    profile_paths = {}
    fragments = {}
    for name in ("provider", "check"):
        profile = policy_descriptor["profiles"][name]
        profile_path = work_root / "source" / "profiles" / f"{name}.sb"
        fragment_path = work_root / "source" / "profiles" / f"{name}-mode.sb"
        _check_artifact_path(profile["sbpl"], profile_path, f"{name} profile")
        _check_artifact_path(profile["mode_fragment"], fragment_path,
                             f"{name} mode fragment")
        profile_raw, profile_sha = _read_ref(
            profile["sbpl"], f"{name} profile", _MAX_SBPL_BYTES)
        fragment_raw, _ = _read_ref(
            profile["mode_fragment"], f"{name} mode fragment", _MAX_SBPL_BYTES)
        if profile_raw != template_raw + fragment_raw:
            raise HostPolicyError("frozen profile differs from template and fragment")
        if not profile_raw.endswith(b"\n") or not fragment_raw.endswith(b"\n"):
            raise HostPolicyError("frozen profile is not LF terminated")
        profile_bytes[name] = profile_raw
        profile_paths[name] = str(profile_path)
        fragments[name] = fragment_raw
        if profile["network_policy"] != allowance["network"][name]:
            raise HostPolicyError("profile and allowance network modes disagree")
    _verify_allowance_review(allowance, template_raw, fragments, work_root)
    config_review_sha = _verify_config_inputs(config, deployment, runtime_tools, work_root)
    inputs_path = work_root / "source" / "inputs.json"
    inputs_raw, inputs_value = _load_fixed_json(
        deployment["execution"]["inputs"], inputs_path, "input registry",
        _MAX_POLICY_BYTES)
    inputs = validate_input_registry(inputs_value)
    case_artifacts = _validate_case_artifacts(inputs, deployment, work_root)
    return {
        "deployment": deployment, "deployment_sha": deployment_sha,
        "source": source, "source_sha": source_sha, "manifest": manifest,
        "manifest_file": manifest_file, "package_replay": package_replay,
        "component_bytes": component_bytes, "runtime": runtime,
        "runtime_sha": runtime_sha, "runtime_tools": runtime_tools,
        "closure_raw": closure_raw, "policy_raw": policy_raw,
        "allowance_raw": allowance_raw, "config_raw": config_raw, "config": config,
        "suite_sha": suite_sha, "profile_bytes": profile_bytes,
        "profile_paths": profile_paths, "config_review_sha": config_review_sha,
        "inputs_raw": inputs_raw, "inputs": inputs, "case_artifacts": case_artifacts,
    }


def _candidate_hashes(artifacts: dict) -> dict:
    return {
        "allowance": hashlib.sha256(artifacts["allowance_raw"]).hexdigest(),
        "config": hashlib.sha256(artifacts["config_raw"]).hexdigest(),
        "inputs": hashlib.sha256(artifacts["inputs_raw"]).hexdigest(),
        "policy": hashlib.sha256(artifacts["policy_raw"]).hexdigest(),
        "runtime_inventory": artifacts["runtime_sha"],
        "probe_suite": artifacts["suite_sha"],
    }


@dataclass(frozen=True, slots=True, repr=False)
class QualificationCandidateLocator:
    """Operator-supplied digests of a non-adopted artifact set (no approval)."""

    trust_root: Path
    work_root: Path
    deployment_sha256: str
    source_inventory_sha256: str
    supervisor_manifest_sha256: str

    def __repr__(self) -> str:
        return "QualificationCandidateLocator(<fixed paths>)"


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True, repr=False)
class QualificationCandidate:
    """Verified, never-adopted artifact set usable only by the qualification driver."""

    deployment_sha256: str
    source_inventory_sha256: str
    supervisor_manifest_sha256: str
    runtime_inventory_sha256: str
    deployment: MappingProxyType
    component_bytes: MappingProxyType
    runtime_tools: MappingProxyType
    profile_bytes: MappingProxyType
    profile_paths: MappingProxyType
    artifact_hashes: MappingProxyType
    production_ready: bool

    def __repr__(self) -> str:
        return "QualificationCandidate(<non-adopted>)"


_ISSUED_CANDIDATES = weakref.WeakSet()


def is_qualification_candidate(value: object) -> bool:
    return type(value) is QualificationCandidate and value in _ISSUED_CANDIDATES


def verify_qualification_candidate(
    locator: QualificationCandidateLocator,
) -> QualificationCandidate:
    """Verify a candidate without approval or review evidence.

    The result is never a VerifiedDeployment, is never production-ready and is
    accepted only by the qualification driver.
    """
    if type(locator) is not QualificationCandidateLocator:
        raise HostPolicyError("invalid qualification candidate locator")
    for name in ("deployment_sha256", "source_inventory_sha256",
                 "supervisor_manifest_sha256"):
        _digest(getattr(locator, name), name)
    artifacts = _verify_artifact_set(
        locator.trust_root, locator.work_root,
        deployment_sha256=locator.deployment_sha256, layout_mode=None,
        source_inventory_sha256=locator.source_inventory_sha256,
        supervisor_manifest_sha256=locator.supervisor_manifest_sha256,
    )
    result = QualificationCandidate(
        artifacts["deployment_sha"], artifacts["source_sha"],
        artifacts["manifest_file"].sha256, artifacts["runtime_sha"],
        _freeze_artifact(artifacts["deployment"]),
        MappingProxyType(dict(artifacts["component_bytes"])),
        _freeze_artifact(artifacts["runtime_tools"]),
        MappingProxyType(dict(artifacts["profile_bytes"])),
        MappingProxyType(dict(artifacts["profile_paths"])),
        MappingProxyType(_candidate_hashes(artifacts)), False,
    )
    _ISSUED_CANDIDATES.add(result)
    return result


def verify_host_deployment(locator: HostDeploymentLocator) -> VerifiedDeployment:
    """Verify pinned artifacts for synthetic fixtures; never adopt production."""
    if type(locator) is not HostDeploymentLocator or locator.synthetic is not True:
        raise HostPolicyError("production deployment adoption is unavailable")
    if any(type(path) is not Path or not path.is_absolute() for path in (
            locator.approval_path, locator.trust_root, locator.work_root)):
        raise HostPolicyError("deployment locator paths must be absolute Path values")
    approval_path = locator.approval_path
    trust_root = locator.trust_root
    work_root = locator.work_root
    _safe_directory(approval_path.parent, private=True)
    if approval_path.parent != work_root / "control" / "approvals":
        raise HostPolicyError("approval path is not at the fixed location")
    approval_file = _safe_read_absolute(
        approval_path, "approval record", _MAX_MANIFEST_BYTES, private=True)
    if approval_file.raw is None:
        raise HostPolicyError("approval bytes were not retained")
    approval = HostApprovalRecord.parse(approval_file.raw)
    if approval.deployment_path != str(work_root / "source" / "deployment.json"):
        raise HostPolicyError("approval deployment path mismatch")
    if approval.trust_root != str(trust_root):
        raise HostPolicyError("approval trust root mismatch")
    artifacts = _verify_artifact_set(
        trust_root, work_root, deployment_sha256=approval.deployment_sha256,
        layout_mode=approval.layout_mode,
        source_inventory_sha256=approval.source_inventory_sha256,
        supervisor_manifest_sha256=approval.supervisor_manifest_sha256,
    )
    deployment, deployment_sha = artifacts["deployment"], artifacts["deployment_sha"]
    source, source_sha = artifacts["source"], artifacts["source_sha"]
    manifest, manifest_file = artifacts["manifest"], artifacts["manifest_file"]
    package_replay = artifacts["package_replay"]
    component_bytes = artifacts["component_bytes"]
    runtime, runtime_sha = artifacts["runtime"], artifacts["runtime_sha"]
    runtime_tools, closure_raw = artifacts["runtime_tools"], artifacts["closure_raw"]
    config, suite_sha = artifacts["config"], artifacts["suite_sha"]
    profile_bytes, profile_paths = artifacts["profile_bytes"], artifacts["profile_paths"]
    config_review_sha = artifacts["config_review_sha"]
    inputs_raw, inputs = artifacts["inputs_raw"], artifacts["inputs"]
    case_artifacts = artifacts["case_artifacts"]
    config_raw = artifacts["config_raw"]

    review_path = approval_path.parent / f"{approval.approval_id}.review.json"
    review_file = _safe_read_absolute(
        review_path, "review evidence", _MAX_REVIEW_BYTES,
        expected_sha256=approval.review_evidence_sha256, private=True)
    if review_file.raw is None:
        raise HostPolicyError("review evidence bytes were not retained")
    review = validate_review_evidence(
        _decode_json(review_file.raw, _MAX_REVIEW_BYTES))
    if (review["deployment_sha256"] != deployment_sha or
            review["source_inventory_sha256"] != source_sha or
            review["supervisor_manifest_sha256"] != manifest_file.sha256 or
            review["runtime_inventory_sha256"] != runtime_sha or
            review["closure_evidence_sha256"] != hashlib.sha256(closure_raw).hexdigest() or
            review["config_review_sha256"] != config_review_sha):
        raise HostPolicyError("review evidence digest binding mismatch")
    for item in review["qualification"]:
        name = item["mode"]
        if item["profile_sha256"] != hashlib.sha256(profile_bytes[name]).hexdigest():
            raise HostPolicyError("qualification profile digest mismatch")
    monotonic_raw = _read_evidence(work_root, review["monotonic_evidence_sha256"])
    monotonic = validate_monotonic_evidence(
        _decode_json(monotonic_raw, _MAX_REVIEW_BYTES))
    if (monotonic["runtime_inventory_sha256"] != runtime_sha or
            monotonic["platform"] != runtime["platform"]):
        raise HostPolicyError("monotonic evidence binding mismatch")

    blockers = [
        "synthetic_fixture_only",
        "no_adopted_production_deployment",
        "runtime_acl_not_independently_inspected",
        "shared_cache_loader_identity_not_independently_verified",
        "firmlink_mapping_not_independently_verified",
        "native_runtime_and_supervisor_contract_not_executed",
        "qualification_semantics_not_independently_verified",
    ]
    if source["layout_mode"] == "source":
        blockers.append("source_git_commit_not_independently_verified")
    else:
        blockers.append("wheel_provenance_not_independently_verified")
    if runtime["os_cache"] is None:
        blockers.append("os_shared_cache_absence_not_verified")
    if runtime["firmlinks"]:
        blockers.append("firmlink_resolution_not_verified")
    _verify_qualification(
        review, suite_sha, deployment_sha, runtime_sha, monotonic, work_root, blockers)
    result = VerifiedDeployment(
        approval.approval_id, deployment_sha, source_sha, manifest_file.sha256,
        runtime_sha, manifest.implementation_version, manifest.protocol_version,
        _freeze_artifact(deployment),
        MappingProxyType(dict(component_bytes)),
        _freeze_artifact(runtime_tools),
        MappingProxyType(dict(profile_bytes)),
        MappingProxyType(dict(profile_paths)),
        MappingProxyType({
            **_candidate_hashes(artifacts), "review": review_file.sha256,
        }),
        _freeze_artifact(inputs),
        _freeze_artifact(case_artifacts),
        _freeze_artifact(config),
        inputs_raw,
        config_raw,
        (runtime_tools["python"]["path"], "-I", "-S", "-B",
         str(package_replay / "host_supervisor.py")), True, False, tuple(blockers),
        str(approval_path), approval_file.sha256,
    )
    _ISSUED_DEPLOYMENTS.add(result)
    return result
