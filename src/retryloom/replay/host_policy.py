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


_MANIFEST_FIELDS = {
    "implementation_version", "protocol_version", "supported_os",
    "codex_contract", "components",
}
_COMPONENTS = {"supervisor", "policy", "sandbox_template"}
_COMPONENT_PATHS = {
    "supervisor": "host_supervisor.py",
    "policy": "host_policy.py",
    "sandbox_template": "host_sandbox.sb",
}
_PROTOCOL_VERSION = "retryloom-host-supervisor/1"
_CONTRACT_ID = "host_supervised_pgid_v1"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_MANIFEST_BYTES = 65536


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
    implementation_version: str
    protocol_version: str
    supported_os: tuple[str, ...]
    codex_contract: str
    components: tuple[tuple[str, str], ...]

    @classmethod
    def parse(cls, raw: bytes) -> "HostSupervisorManifest":
        value = _decode_json(raw, _MAX_MANIFEST_BYTES)
        if type(value) is not dict or set(value) != _MANIFEST_FIELDS:
            raise HostPolicyError("invalid supervisor manifest schema")
        components = value["components"]
        supported = value["supported_os"]
        if (type(value["implementation_version"]) is not str or
                not value["implementation_version"] or
                value["protocol_version"] != _PROTOCOL_VERSION or
                value["codex_contract"] != _CONTRACT_ID or
                type(supported) is not list or not supported or
                any(type(item) is not str or not item for item in supported) or
                len(supported) != len(set(supported)) or
                type(components) is not dict or set(components) != _COMPONENTS or
                any(type(digest) is not str or not _SHA256.fullmatch(digest)
                    for digest in components.values())):
            raise HostPolicyError("invalid supervisor manifest values")
        return cls(value["implementation_version"], value["protocol_version"],
                   tuple(supported), value["codex_contract"],
                   tuple(sorted(components.items())))

    def __repr__(self) -> str:
        return "HostSupervisorManifest(<pinned>)"


def _pairs_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HostPolicyError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise HostPolicyError("invalid JSON number")


def _decode_json(raw: bytes, limit: int):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise HostPolicyError("invalid JSON frame size")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_without_duplicates,
                          parse_constant=_reject_json_constant)
    except HostPolicyError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise HostPolicyError("invalid JSON encoding") from None


def canonical_sha256(value: dict) -> str:
    try:
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise HostPolicyError("invalid canonical JSON value") from None
    return hashlib.sha256(encoded).hexdigest()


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
_APPROVAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_DEPLOYMENT_GROUPS = ("identity", "platform", "policy", "execution", "administration")
_MAX_DEPLOYMENT_BYTES = 1 << 20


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
        if type(value) is not dict or set(value) != _APPROVAL_FIELDS:
            raise HostPolicyError("invalid approval record schema")
        schema_version = value["schema_version"]
        approval_id = value["approval_id"]
        if (type(schema_version) is not int or schema_version != 1 or
                type(approval_id) is not str or not _APPROVAL_ID.fullmatch(approval_id) or
                type(value["approved_by"]) is not str or not value["approved_by"] or
                type(value["approved_at"]) is not str or not value["approved_at"] or
                type(value["layout_mode"]) is not str or
                value["layout_mode"] not in {"source", "wheel"}):
            raise HostPolicyError("invalid approval record values")
        for field in ("trust_root", "deployment_path"):
            if type(value[field]) is not str or not value[field].startswith("/"):
                raise HostPolicyError("invalid approval record path")
        for field in ("source_inventory_sha256", "deployment_sha256",
                      "supervisor_manifest_sha256", "review_evidence_sha256"):
            if type(value[field]) is not str or not _SHA256.fullmatch(value[field]):
                raise HostPolicyError("invalid approval record digest")
        return cls(
            approval_id, value["approved_by"], value["approved_at"],
            value["trust_root"], value["layout_mode"], value["source_inventory_sha256"],
            value["deployment_path"], value["deployment_sha256"],
            value["supervisor_manifest_sha256"], value["review_evidence_sha256"],
        )

    def __repr__(self) -> str:
        return f"HostApprovalRecord(approval_id={self.approval_id!r})"


def _verify_approval_file(path: Path) -> bytes:
    """Read the owner's approval record as a single-link, non-group-writable file.

    Uses O_NOFOLLOW and re-fstats after reading to close the lstat→read
    TOCTOU window; the file must not be swapped or mutated mid-read.
    """
    if not isinstance(path, Path) or not path.is_absolute() or path.resolve() != path:
        raise HostPolicyError("invalid approval record path")
    return _read_verified_absolute_file(path, "approval record", 0o077, _MAX_MANIFEST_BYTES)


def _read_verified_absolute_file(path: Path, label: str, forbidden_bits: int,
                                 max_bytes: int) -> bytes:
    """Open ``path`` with O_NOFOLLOW, verify identity before/after, read bounded."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        raise HostPolicyError(f"{label} unavailable") from None
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_uid != os.geteuid() or before.st_mode & forbidden_bits):
            raise HostPolicyError(f"unsafe {label} identity")
        content = bytearray()
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                raise HostPolicyError(f"{label} changed while reading")
            content.extend(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
            raise HostPolicyError(f"{label} changed while reading")
        if len(content) > max_bytes:
            raise HostPolicyError(f"{label} exceeds size limit")
        return bytes(content)
    except OSError:
        raise HostPolicyError(f"{label} could not be read safely") from None
    finally:
        os.close(fd)


def read_approval_record(path: Path) -> HostApprovalRecord:
    """Read and parse the owner's independently stored approval record."""
    return HostApprovalRecord.parse(_verify_approval_file(path))


def verify_deployment(approval: HostApprovalRecord) -> dict:
    """Verify the deployment descriptor against the owner's approval record.

    The descriptor's raw bytes must match ``approval.deployment_sha256`` and
    its self-reported manifest digest must equal the approval's manifest
    digest.  The descriptor is parsed as a closed versioned object and its own
    digests are never used as expected values for the outer artifacts.
    """
    if type(approval) is not HostApprovalRecord:
        raise HostPolicyError("invalid approval record")
    deployment_path = Path(approval.deployment_path)
    if (not deployment_path.is_absolute() or
            deployment_path.resolve() != deployment_path):
        raise HostPolicyError("invalid deployment descriptor path")
    raw = _read_verified_absolute_file(
        deployment_path, "deployment descriptor", 0o077, _MAX_DEPLOYMENT_BYTES,
    )
    if hashlib.sha256(raw).hexdigest() != approval.deployment_sha256:
        raise HostPolicyError("deployment descriptor digest mismatch")
    value = _decode_json(raw, _MAX_DEPLOYMENT_BYTES)
    if (type(value) is not dict or type(value.get("schema_version")) is not int or
            value["schema_version"] != 1 or
            set(value) != {"schema_version", *_DEPLOYMENT_GROUPS}):
        raise HostPolicyError("invalid deployment descriptor schema")
    for group in _DEPLOYMENT_GROUPS:
        if type(value[group]) is not dict or not value[group]:
            raise HostPolicyError("invalid deployment descriptor group")
    identity = value["identity"]
    for field in ("implementation_version", "protocol_version", "contract_id"):
        if type(identity.get(field)) is not str or not identity[field]:
            raise HostPolicyError("invalid deployment identity")
    if identity["protocol_version"] != _PROTOCOL_VERSION:
        raise HostPolicyError("deployment protocol version mismatch")
    if identity["contract_id"] != _CONTRACT_ID:
        raise HostPolicyError("deployment contract mismatch")
    if identity.get("layout_mode") not in {"source", "wheel"}:
        raise HostPolicyError("invalid deployment layout mode")
    if identity["layout_mode"] != approval.layout_mode:
        raise HostPolicyError("deployment layout mode disagrees with approval")
    if (type(identity.get("supervisor_manifest_sha256")) is not str or
            not _SHA256.fullmatch(identity["supervisor_manifest_sha256"])):
        raise HostPolicyError("invalid deployment manifest digest")
    if identity["supervisor_manifest_sha256"] != approval.supervisor_manifest_sha256:
        raise HostPolicyError("deployment manifest digest disagrees with approval")
    if (type(identity.get("source_inventory_sha256")) is not str or
            identity["source_inventory_sha256"] != approval.source_inventory_sha256):
        raise HostPolicyError("deployment source inventory disagrees with approval")
    return value
