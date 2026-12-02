"""Offline Linux guest policy planning. No VM, login, network or live launcher.

A descriptor and an argv plan are not enforcement evidence. Production readiness
remains unavailable until a separately approved runtime adapter is verified.
"""
from dataclasses import dataclass
import base64
import binascii
import hashlib
import math
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .auth import BoundaryConfigurationError, BoundaryUnavailableError, _identifier
from .runtime_attestation import RuntimeIdentity


def _reject():
    raise BoundaryConfigurationError("invalid Linux guest execution policy")


@dataclass(frozen=True, slots=True, repr=False)
class LinuxGuestBoundary:
    image_digest: str
    artifact_sha256: str
    codex_version: str
    model: str
    # Only the disposable repository may cross the host/guest boundary.
    host_target: Path
    source_checkout: Path
    evidence_directory: Path
    egress_hosts: tuple[str, ...]
    auth_method: str = "guest_chatgpt_login"
    host_mounts: tuple[str, ...] = ()
    guest_target: str = "/work/repository"
    guest_auth: str = "/control/auth"
    guest_evidence: str = "/control/evidence"
    auth_state_ready: bool = False
    # Non-secret controller identity key; live preflight requires Ed25519.
    runtime_public_key: bytes = b""

    def validate(self) -> None:
        if (type(self.image_digest) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", self.image_digest)
                or type(self.artifact_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.artifact_sha256)
                or type(self.codex_version) is not str or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", self.codex_version)
                or not _identifier(self.model)
                or (type(self.runtime_public_key) is not bytes or
                    self.runtime_public_key not in (b"",) and len(self.runtime_public_key) != 32)):
            _reject()
        if (self.auth_method != "guest_chatgpt_login" or self.host_mounts != () or
                (self.guest_target, self.guest_auth, self.guest_evidence) !=
                ("/work/repository", "/control/auth", "/control/evidence") or type(self.auth_state_ready) is not bool):
            _reject()
        paths = (self.host_target, self.source_checkout, self.evidence_directory)
        if any(not isinstance(p, Path) or not p.is_absolute() or not p.is_dir() or p.resolve()!=p for p in paths):
            _reject()
        if any(a.is_relative_to(b) or b.is_relative_to(a) for i,a in enumerate(paths) for b in paths[i+1:]):
            _reject()
        if not (self.host_target / '.git').is_dir() or (self.host_target / '.git').is_symlink():
            _reject()
        # No aliases/symlinks or nested mounts are accepted as fixture contents.
        actual_source = Path(__file__).resolve().parents[3]
        if self.host_target.is_relative_to(actual_source) or self.evidence_directory.is_relative_to(actual_source):
            _reject()
        for entry in self.host_target.rglob('*'):
            info = entry.lstat()
            if (entry.is_symlink() or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                    or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
                    or entry.name in {'auth.json', '.codex', '.claude', '.env'}
                    or entry.name.startswith('.env.')):
                _reject()
        if (type(self.egress_hosts) is not tuple or not self.egress_hosts or
                len(set(self.egress_hosts)) != len(self.egress_hosts) or
                any(type(h) is not str or not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*\.[a-z]{2,}",h)
                    or not (h == 'openai.com' or h.endswith('.openai.com') or h == 'chatgpt.com' or h.endswith('.chatgpt.com'))
                    for h in self.egress_hosts)):
            _reject()

    def policy(self) -> dict:
        self.validate()
        return {"version":1, "mode":"linux_guest", "host_mounts":[],
                "input":"disposable_repository_export_only", "auth_method":self.auth_method,
                "agent_readable":["/usr","/bin","/lib","/lib64","/sbin","/etc",self.guest_target,"/tmp","/home/agent"],
                "readonly_rootfs_source":"/opt/agent-runtime; reviewed minimal image only",
                "agent_writable":[self.guest_target,"/tmp","/home/agent"],
                "agent_forbidden":[self.guest_auth,self.guest_evidence,"host_filesystem"],
                "network":{"default":"deny","controller_https_hosts":list(self.egress_hosts),
                           "agent_tools":"deny","redirects":"revalidate","dns":"controlled"},
                "containment":{"pid_namespace":True,"mount_namespace":True,"network_namespace":True,
                               "destroy_on_timeout":True},
                "auth_refresh":"guest_controller_only; separate human approval required"}

    def permits_agent_path(self, path: str, *, write: bool = False) -> bool:
        """Lexical policy check only; guest mount enforcement remains unvalidated."""
        self.validate()
        if type(path) is not str or not path.startswith('/') or '\0' in path:
            return False
        value = PurePosixPath(path)
        if '..' in value.parts or str(value) != path:
            return False
        writable = (self.guest_target, '/tmp', '/home/agent')
        readable = writable + ('/usr', '/bin', '/lib', '/lib64', '/sbin', '/etc')
        roots = writable if write else readable
        return any(value.is_relative_to(PurePosixPath(root)) for root in roots)

    def safe_metadata(self) -> dict:
        policy=self.policy()
        digest=hashlib.sha256(json.dumps(policy,sort_keys=True).encode()).hexdigest()
        key_digest = hashlib.sha256(self.runtime_public_key).hexdigest() if self.runtime_public_key else None
        return {"mode":"linux_guest","execution_ready":False,"validation_scope":"offline_policy_only",
                "policy_sha256":digest,"artifact_sha256":self.artifact_sha256,
                "runtime_image_digest":self.image_digest,
                "runtime_public_key_sha256":key_digest}

    def require_execution_ready(self) -> None:
        self.validate()
        raise BoundaryUnavailableError("Linux guest runtime and authentication enforcement are not validated")

    def __repr__(self) -> str:
        return "LinuxGuestBoundary(execution_ready=False)"

    def tool_sandbox_argv(self, command: tuple[str, ...]) -> tuple[str, ...]:
        """Guest-side tool plan only. Never executes or starts an external runtime.

        The controller holds guest authentication; model-generated tools must use
        this separate namespace without auth/evidence mounts or network access.
        Runtime provisioning must supply a minimal /opt/agent-runtime rootfs.
        """
        self.validate()
        if not command or any(type(v) is not str or '\0' in v for v in command):
            _reject()
        if not command[0].startswith('/usr/bin/') or '..' in PurePosixPath(command[0]).parts:
            _reject()
        return ('/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session',
                '--clearenv','--ro-bind','/opt/agent-runtime','/',
                '--bind',self.guest_target,self.guest_target,'--tmpfs','/tmp',
                '--tmpfs','/home/agent','--proc','/proc','--dev','/dev',
                '--remount-ro','/proc','--remount-ro','/dev',
                '--cap-drop','ALL','--unshare-user','--disable-userns',
                '--chdir',self.guest_target,'--setenv','HOME','/home/agent',
                '--setenv','PATH','/usr/bin:/bin','--',*command)


def _manifest_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            _reject()
        result[key] = value
    return result


_DESCRIPTOR_FIELDS = frozenset({
    'image_digest', 'artifact_sha256', 'codex_version', 'model',
    'source_checkout', 'evidence_directory', 'egress_hosts',
    'auth_state_ready', 'endpoint', 'runtime_public_key',
})
_SIGNED_DESCRIPTOR_FIELDS = _DESCRIPTOR_FIELDS | {'descriptor_signature'}
_BOUND_DESCRIPTOR_FIELDS = _DESCRIPTOR_FIELDS | {'runtime_identity'}


def _read_owner_only_file(path: Path, message: str, *, max_bytes: int = 65536) -> bytes:
    return _read_owner_only_snapshot(path, message, max_bytes=max_bytes)[0]


def _read_owner_only_snapshot(path: Path, message: str, *,
                            max_bytes: int = 65536) -> tuple[bytes, tuple[int, int]]:
    """Read bounded public metadata through non-following directory/file handles.

    The root-owned sticky temporary directory is allowed as an ancestor, but
    the immediate parent must be owned by this user and not writable by others.
    No secret key formats or credential discovery are implemented here.
    """
    directory = fd = -1
    try:
        if (not isinstance(path, Path) or not path.is_absolute() or
                '..' in path.parts or not hasattr(os, 'O_NOFOLLOW')):
            raise BoundaryConfigurationError(message)
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        directory = os.open('/', flags | os.O_DIRECTORY)
        for component in path.parts[1:-1]:
            child = os.open(component, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
            ancestor = os.fstat(directory)
            if (ancestor.st_uid not in (0, os.getuid()) or
                    (ancestor.st_mode & 0o022 and not
                     (ancestor.st_uid == 0 and ancestor.st_mode & stat.S_ISVTX))):
                raise BoundaryConfigurationError(message)
        parent = os.fstat(directory)
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid()
                or parent.st_mode & 0o022):
            raise BoundaryConfigurationError(message)
        fd = os.open(path.name, flags | os.O_NONBLOCK, dir_fd=directory)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.getuid() or info.st_mode & 0o077 or
                info.st_size > max_bytes):
            raise BoundaryConfigurationError(message)
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            raw = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns,
                              s.st_ctime_ns, s.st_nlink, s.st_uid, s.st_mode)
        named = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        if len(raw) > max_bytes or identity(info) != identity(after) or identity(after) != identity(named):
            raise BoundaryConfigurationError(message)
        return raw, (info.st_dev, info.st_ino)
    except OSError:
        raise BoundaryConfigurationError(message) from None
    finally:
        if fd >= 0:
            os.close(fd)
        if directory >= 0:
            os.close(directory)


def _read_json_descriptor(config_path: Path, *, signed: bool, raw: bytes | None = None) -> dict:
    try:
        payload = json.loads(
            (raw if raw is not None else
             _read_owner_only_file(config_path, 'managed guest descriptor rejected')).decode('utf-8'),
            object_pairs_hook=_manifest_pairs,
            parse_constant=lambda value: _reject(),
        )
        expected = _SIGNED_DESCRIPTOR_FIELDS if signed else _DESCRIPTOR_FIELDS
        if type(payload) is not dict or set(payload) not in (expected, expected | {'runtime_identity'}):
            _reject()
    except (OSError, TypeError, ValueError, UnicodeError, RecursionError) as error:
        raise BoundaryConfigurationError(
            f'managed guest configuration rejected ({type(error).__name__})'
        ) from None
    return payload


def descriptor_signing_bytes(payload: dict) -> bytes:
    """Return the canonical bytes covered by a managed descriptor signature."""
    if type(payload) is not dict or set(payload) not in (_DESCRIPTOR_FIELDS, _BOUND_DESCRIPTOR_FIELDS):
        _reject()
    return json.dumps(
        payload, sort_keys=True, separators=(',', ':'), allow_nan=False,
    ).encode('utf-8')


@dataclass(frozen=True, repr=False)
class DescriptorAuthority:
    """Keep caller-pinned public inputs live; deletion/replacement revokes reuse.

    No registry, enrollment, rotation, or signing key access occurs here.
    The trusted caller must independently approve the pin; a descriptor cannot
    choose its own trust key. Revocation is checked at each request boundary.
    """

    descriptor_path: Path
    descriptor_sha256: str
    trust_key_path: Path
    trust_key_sha256: str
    descriptor_identity: tuple[int, int]
    trust_key_identity: tuple[int, int]

    def validate(self) -> None:
        try:
            for path, expected, expected_identity, limit in (
                (self.descriptor_path, self.descriptor_sha256, self.descriptor_identity, 65536),
                (self.trust_key_path, self.trust_key_sha256, self.trust_key_identity, 65),
            ):
                raw, identity = _read_owner_only_snapshot(path, 'managed guest authority rejected', max_bytes=limit)
                if hashlib.sha256(raw).hexdigest() != expected or identity != expected_identity:
                    _reject()
        except (BoundaryConfigurationError, OSError, ValueError):
            raise BoundaryUnavailableError('managed guest authority changed or unavailable') from None


def _transport_from_descriptor(payload: dict, *, host_target: Path, descriptor_verified: bool,
                               authority: DescriptorAuthority | None = None):
    if (type(payload['runtime_public_key']) is not str or
            not re.fullmatch(r'[0-9a-f]{64}', payload['runtime_public_key'])):
        _reject()
    paths = {
        name: Path(payload[name])
        for name in ('source_checkout', 'evidence_directory', 'endpoint')
    }
    if any(not path.is_absolute() or path.resolve() != path
           for path in paths.values()):
        _reject()
    if (type(payload['egress_hosts']) is not list or
            any(type(host) is not str for host in payload['egress_hosts']) or
            type(payload['auth_state_ready']) is not bool):
        _reject()
    boundary = LinuxGuestBoundary(
        image_digest=payload['image_digest'],
        artifact_sha256=payload['artifact_sha256'],
        codex_version=payload['codex_version'],
        model=payload['model'],
        host_target=host_target,
        source_checkout=paths['source_checkout'],
        evidence_directory=paths['evidence_directory'],
        egress_hosts=tuple(payload['egress_hosts']),
        auth_state_ready=payload['auth_state_ready'],
        runtime_public_key=bytes.fromhex(payload['runtime_public_key']),
    )
    boundary.validate()
    identity = (RuntimeIdentity.from_mapping(payload['runtime_identity'])
                if 'runtime_identity' in payload else None)
    from .guest_transport import ManagedGuestTransport
    if descriptor_verified:
        return ManagedGuestTransport._from_verified_descriptor(
            boundary, paths['endpoint'], runtime_identity=identity, authority=authority,
        )
    return ManagedGuestTransport(boundary, paths['endpoint'])


def load_guest_transport(config_path: Path, *, host_target: Path):
    """Load non-secret metadata without treating it as a trusted descriptor."""
    payload = _read_json_descriptor(config_path, signed=False)
    try:
        return _transport_from_descriptor(
            payload, host_target=host_target, descriptor_verified=False,
        )
    except (OSError, TypeError, ValueError, UnicodeError, RecursionError) as error:
        raise BoundaryConfigurationError(
            f'managed guest configuration rejected ({type(error).__name__})'
        ) from None


def load_signed_guest_transport(
    config_path: Path, *, trust_key_path: Path, trust_key_sha256: str,
    host_target: Path,
):
    """Load a descriptor only after verifying its detached trust signature."""
    raw, config_identity = _read_owner_only_snapshot(config_path, 'managed guest descriptor rejected')
    payload = _read_json_descriptor(config_path, signed=True, raw=raw)
    signature_text = payload.pop('descriptor_signature')
    if (type(signature_text) is not str or not signature_text or
            '\n' in signature_text or '\r' in signature_text):
        _reject()
    try:
        if not re.fullmatch(r'[0-9a-f]{64}', trust_key_sha256):
            _reject()
        trust_key_bytes, key_identity = _read_owner_only_snapshot(
            trust_key_path, 'managed guest trust key rejected', max_bytes=65,
        )
        if hashlib.sha256(trust_key_bytes).hexdigest() != trust_key_sha256:
            _reject()
        trust_key_text = trust_key_bytes.decode('ascii')
        if trust_key_text.endswith('\n'):
            trust_key_text = trust_key_text[:-1]
        if not re.fullmatch(r'[0-9a-f]{64}', trust_key_text):
            _reject()
        trust_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust_key_text))
        signature = base64.b64decode(signature_text, validate=True)
        if len(signature) != 64:
            _reject()
        trust_key.verify(signature, descriptor_signing_bytes(payload))
    except (OSError, UnicodeError, ValueError, TypeError, binascii.Error, InvalidSignature):
        raise BoundaryConfigurationError('managed guest descriptor signature rejected') from None
    # Separate descriptor authority from the online response signer. Compare
    # decoded key bytes: textual encoding and public-file pins are not keys.
    try:
        runtime_public_key = bytes.fromhex(payload['runtime_public_key'])
    except (TypeError, ValueError):
        raise BoundaryConfigurationError('managed guest runtime public key rejected') from None
    if runtime_public_key == bytes.fromhex(trust_key_text):
        raise BoundaryConfigurationError('descriptor root and runtime signing keys must be distinct')
    try:
        authority = DescriptorAuthority(config_path, hashlib.sha256(raw).hexdigest(),
                                        trust_key_path, trust_key_sha256, config_identity, key_identity)
        authority.validate()
        return _transport_from_descriptor(
            payload, host_target=host_target, descriptor_verified=True,
            authority=authority,
        )
    except (OSError, TypeError, ValueError, UnicodeError, RecursionError) as error:
        raise BoundaryConfigurationError(
            f'managed guest configuration rejected ({type(error).__name__})'
        ) from None


def run_offline_probe(parent: Path, evidence_directory: Path, *, scenario: str = "success",
                      timeout_seconds: float = 1.0) -> dict:
    """Execute only a built-in local fake, never a caller-selected CLI/runtime.

    Tests POSIX supervision and retained redacted diagnostics, not Linux namespace
    enforcement. No authentication or network code exists in this probe.
    """
    import sys
    from dataclasses import asdict
    from .isolation import OwnedDirectory
    from .subprocess import execute_process
    from .redaction import redact_value
    if scenario not in {"success", "timeout", "leader_exit", "secret"}:
        _reject()
    if (type(timeout_seconds) not in (int, float) or
            not math.isfinite(timeout_seconds) or timeout_seconds <= 0):
        _reject()
    for path in (parent, evidence_directory):
        if not path.is_absolute() or not path.is_dir() or path.resolve()!=path:
            _reject()
    source=Path(__file__).resolve().parents[3]
    if (parent.is_relative_to(source) or evidence_directory.is_relative_to(source)
            or evidence_directory.is_relative_to(parent) or parent.is_relative_to(evidence_directory)):
        _reject()
    owned=OwnedDirectory.create(parent)
    evidence_name=owned.path.name+'.json'
    child="import time; from pathlib import Path; time.sleep(2); Path('unexpected-survivor').write_text('bad')"
    if scenario in {"timeout", "leader_exit"}:
        script=("import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-B','-c',"+repr(child)+"]); "
                "print('offline diagnostic',flush=True); "+("time.sleep(10)" if scenario=="timeout" else "pass"))
    else:
        script="print("+repr('OPENAI_API_KEY=SYNTHETIC_OFFLINE_CANARY' if scenario=='secret' else 'offline probe ok')+")"
    env={"HOME":str(owned.path),"TMPDIR":str(owned.path),"PYTHONDONTWRITEBYTECODE":"1"}
    try:
        result=execute_process([sys.executable,'-I','-B','-c',script],owned.path,env,timeout_seconds)
        payload=redact_value(asdict(result))
        payload.update(evidence_kind='offline_fake_process',authenticated_e2e=False,
                       os_namespace_enforcement_validated=False)
    finally:
        cleanup=owned.cleanup()
    if cleanup:
        # No false success if owned-directory cleanup refused.
        payload['cleanup_error']=cleanup
    serialized=json.dumps(redact_value(payload),sort_keys=True)
    # Exclusive creation prevents an evidence symlink/replacement overwrite.
    with (evidence_directory/evidence_name).open('x',encoding='utf-8') as stream:
        stream.write(serialized)
    return json.loads(serialized)
