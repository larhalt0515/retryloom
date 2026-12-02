"""Private IPC to an explicitly managed guest, never host Codex/auth fallback.

Runtime replies are attestations, not proof of authenticated E2E. Independent
runtime/security review and human live approval remain required. This module
does not provision/start a runtime, log in, resolve DNS or open an IP socket.
"""
from dataclasses import dataclass, field, fields
import base64
import binascii
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import stat
import tempfile
import time
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .auth import BoundaryConfigurationError, BoundaryUnavailableError
from .guest_job import encode_job, decode_files, workspace_files, MAX_MESSAGE, MAX_TIMEOUT_SECONDS
from .guest_egress import ControllerEgressPolicy
from .redaction import redact_text, redact_value
from .runtime import DescriptorAuthority, LinuxGuestBoundary
from .runtime_attestation import RuntimeIdentity, verify_response_binding
from .subprocess import ProcessResult
from .isolation import git_command


def _reject():
    raise BoundaryConfigurationError('managed guest transport rejected response')


def _receive(stream, count, deadline):
    output=bytearray()
    while len(output)<count:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError
        stream.settimeout(remaining)
        part=stream.recv(count-len(output))
        if not part:_reject()
        output.extend(part)
    return bytes(output)


def _process(value: dict) -> ProcessResult:
    if type(value) is not dict or set(value)!={f.name for f in fields(ProcessResult)}:
        _reject()
    if (value['exit_code'] is not None and type(value['exit_code']) is not int or
            type(value['elapsed_seconds']) not in {int,float} or
            not math.isfinite(value['elapsed_seconds']) or value['elapsed_seconds']<0 or
            any(type(value[k]) is not bool for k in ('timed_out','output_truncated')) or
            any(type(value[k]) is not str for k in ('stdout','stderr')) or
            any(value[k] is not None and type(value[k]) is not str for k in ('error','cleanup_error'))):
        _reject()
    return ProcessResult(**redact_value(value))


@dataclass(frozen=True, repr=False)
class ManagedGuestTransport:
    boundary: LinuxGuestBoundary
    endpoint: Path
    _descriptor_verified: bool = field(default=False, init=False, repr=False, compare=False)
    _trusted_endpoint_identity: tuple | None = field(default=None, init=False, repr=False, compare=False)
    _runtime_identity: RuntimeIdentity | None = field(default=None, init=False, repr=False, compare=False)
    _authority: DescriptorAuthority | None = field(default=None, init=False, repr=False, compare=False)
    _trusted_until: float = field(default=0, init=False, repr=False, compare=False)
    _seen_nonces: frozenset[str] = field(default_factory=frozenset, init=False, repr=False, compare=False)

    @property
    def descriptor_verified(self) -> bool:
        return self._descriptor_verified is True

    @classmethod
    def _from_verified_descriptor(cls, boundary: LinuxGuestBoundary, endpoint: Path, *,
                                  runtime_identity: RuntimeIdentity | None = None,
                                  authority: DescriptorAuthority | None = None):
        transport = cls(boundary, endpoint)
        object.__setattr__(transport, '_descriptor_verified', True)
        object.__setattr__(transport, '_runtime_identity', runtime_identity)
        object.__setattr__(transport, '_authority', authority)
        return transport

    def _invalidate_readiness(self) -> None:
        object.__setattr__(self, '_trusted_endpoint_identity', None)
        object.__setattr__(self, '_trusted_until', 0)

    def _verify_authority(self) -> None:
        if not self.descriptor_verified:
            raise BoundaryUnavailableError('signed managed guest descriptor is required')
        if self._authority is not None:
            self._authority.validate()
        if self._runtime_identity is None:
            raise BoundaryUnavailableError('managed guest runtime identity is not ready')

    def _endpoint_identity(self):
        self.boundary.validate()
        if not self.endpoint.is_absolute() or self.endpoint.parent.resolve()!=self.endpoint.parent:
            _reject()
        for denied in (self.boundary.source_checkout,self.boundary.host_target,self.boundary.evidence_directory):
            if self.endpoint.is_relative_to(denied):_reject()
        parent=self.endpoint.parent.lstat();info=self.endpoint.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.getuid() or
                parent.st_mode & 0o077 or not stat.S_ISSOCK(info.st_mode) or
                info.st_uid!=os.getuid() or info.st_mode & 0o077):
            _reject()
        return parent.st_dev,parent.st_ino,info.st_dev,info.st_ino
    def _verify_response_signature(self, payload: dict, nonce: str, operation: str) -> None:
        if (len(self.boundary.runtime_public_key) != 32 or
                type(payload.get('attestation')) is not str):
            raise BoundaryUnavailableError('managed guest attestation is not ready')
        unsigned = dict(payload)
        attestation = unsigned.pop('attestation')
        try:
            signed = json.dumps(
                {'version':1,'nonce':nonce,'operation':operation,'payload':unsigned},
                sort_keys=True,separators=(',',':'),allow_nan=False,
            ).encode()
            signature = base64.b64decode(attestation, validate=True)
            Ed25519PublicKey.from_public_bytes(self.boundary.runtime_public_key).verify(
                signature, signed,
            )
        except (binascii.Error, InvalidSignature, TypeError, ValueError, UnicodeError, RecursionError):
            raise BoundaryUnavailableError('managed guest attestation is invalid') from None
        remaining = verify_response_binding(unsigned, self._runtime_identity, now=time.time())
        if operation == 'status':
            object.__setattr__(self, '_trusted_until', time.monotonic() + remaining)
        for name in ('runtime_identity', 'issued_at', 'expires_at'):
            unsigned.pop(name)
        payload.clear()
        payload.update(unsigned)


    def _request(self, operation: str, payload: dict, timeout: float = 5) -> tuple[dict, str, tuple]:
        try:
            self._verify_authority()
            if operation not in {'status','run','check'} or not 0<timeout<=MAX_TIMEOUT_SECONDS+5:_reject()
            if operation != 'status' and (self._trusted_endpoint_identity is None or
                                         time.monotonic() >= self._trusted_until):
                raise BoundaryUnavailableError('managed guest preflight is required')
            deadline=time.monotonic()+timeout
            before=self._endpoint_identity()
            if (self._trusted_endpoint_identity is not None and
                    before != self._trusted_endpoint_identity):
                _reject()
            nonce=uuid4().hex
            if nonce in self._seen_nonces or len(self._seen_nonces) >= 4096:
                raise BoundaryUnavailableError('managed guest request nonce reuse or budget exhausted')
            object.__setattr__(self, '_seen_nonces', self._seen_nonces | {nonce})
            message=json.dumps({'version':1,'nonce':nonce,'operation':operation,'payload':payload},
                               sort_keys=True,allow_nan=False).encode()
            if len(message)>MAX_MESSAGE:_reject()
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as stream:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TimeoutError
                stream.settimeout(remaining);stream.connect(str(self.endpoint))
                if self._endpoint_identity()!=before:_reject()
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TimeoutError
                stream.settimeout(remaining)
                self._verify_authority()
                if operation != 'status' and time.monotonic() >= self._trusted_until:
                    raise BoundaryUnavailableError('managed guest preflight is required')
                stream.sendall(len(message).to_bytes(4,'big')+message)
                size=int.from_bytes(_receive(stream,4,deadline),'big')
                if not 0<size<=MAX_MESSAGE:_reject()
                raw=_receive(stream,size,deadline)
            def pairs(items):
                result={}
                for key,value in items:
                    if key in result:_reject()
                    result[key]=value
                return result
            response=json.loads(raw,object_pairs_hook=pairs)
            if (type(response) is not dict or set(response)!={'version','nonce','payload'} or
                    type(response['version']) is not int or response['version']!=1 or
                    response['nonce']!=nonce or type(response['payload']) is not dict):_reject()
            self._verify_response_signature(response['payload'], nonce, operation)
            self._verify_authority()
            return response['payload'], nonce, before
        except (OSError, TimeoutError, json.JSONDecodeError, UnicodeError, RecursionError):
            self._invalidate_readiness()
            # No OS exception paths or untrusted response values reach evidence.
            raise BoundaryUnavailableError('managed guest communication unavailable') from None
        except Exception:
            self._invalidate_readiness()
            raise

    def request(self, operation: str, payload: dict, timeout: float = 5) -> dict:
        if operation in {'run', 'check'}:
            self.require_ready()
        response, _, _ = self._request(operation, payload, timeout)
        return response

    def preflight(self) -> dict:
        """Read-only guest-native auth and execution preflight.

        The controller returns non-secret readiness facts signed by the
        descriptor-pinned runtime key. Authentication contents never cross this
        protocol.
        """
        try:
            return self._preflight()
        except Exception:
            self._invalidate_readiness()
            raise

    def _preflight(self) -> dict:
        self._verify_authority()
        ControllerEgressPolicy(self.boundary.egress_hosts, 1).validate()
        status, _, endpoint_identity = self._request('status', {})
        expected = {
            'state': 'AUTHENTICATED_READY',
            'auth_state': 'AUTHENTICATED',
            'auth_boundary': '/control/auth',
            'execution_approved': True,
            'source_excluded': True,
            'host_mounts': [],
            'checks_isolated': True,
            'tools_network_disabled': True,
            'descendants_contained': True,
            'image_digest': self.boundary.image_digest,
            'artifact_sha256': self.boundary.artifact_sha256,
            'codex_version': self.boundary.codex_version,
            'model': self.boundary.model,
            'egress_hosts': list(self.boundary.egress_hosts),
        }
        flags = (
            'execution_approved', 'source_excluded', 'checks_isolated',
            'tools_network_disabled', 'descendants_contained',
        )
        if (not self.boundary.auth_state_ready or
                any(type(status.get(name)) is not bool for name in flags) or
                status != expected):
            raise BoundaryUnavailableError('managed guest authentication/execution is not ready')
        object.__setattr__(self, '_trusted_endpoint_identity', endpoint_identity)
        return {**self.safe_metadata(), 'preflight_status': 'passed'}

    def require_ready(self) -> dict:
        if self.descriptor_verified is not True:
            raise BoundaryUnavailableError('signed managed guest descriptor is required')
        return self.preflight()


    def execute(self, operation: str, *, cwd: Path, task: str, instructions: list[str],
                commit: str, seed: int, timeout: int, command: list[str] | None = None) -> ProcessResult:
        self.require_ready()
        nonce=uuid4().hex
        with tempfile.TemporaryDirectory(prefix='retryloom-guest-bundle-',dir=cwd.parent) as temporary:
            bundle=Path(temporary)/'base.bundle'
            shallow=Path(temporary)/'source'
            shallow.mkdir()
            git_env={'PATH':'/usr/bin:/bin','HOME':temporary,'PYTHONDONTWRITEBYTECODE':'1'}
            if git_command(cwd,git_env,'rev-parse','HEAD')!=commit:_reject()
            git_command(shallow,git_env,'init','--template=','-q')
            git_command(shallow,git_env,'fetch','-q','--depth=1',str(cwd),commit)
            git_command(shallow,git_env,'checkout','-q','--detach','FETCH_HEAD')
            if git_command(shallow,git_env,'rev-parse','HEAD')!=commit:_reject()
            git_command(shallow,git_env,'bundle','create',str(bundle),'HEAD')
            if git_command(shallow,git_env,'bundle','list-heads',str(bundle))!=f'{commit} HEAD':_reject()
            if bundle.stat().st_size>1024*1024:_reject()
            job=encode_job(cwd,task,instructions,source_checkout=self.boundary.source_checkout,
                           base_commit=commit,git_bundle=bundle.read_bytes(),model=self.boundary.model,
                           timeout=timeout,seed=seed,nonce=nonce)
        payload={'job':json.loads(job)}
        if redact_value(payload)!=payload:_reject()
        if operation=='check':
            if (type(command) is not list or not command or len(command)>32 or
                    any(type(v) is not str or not v or '\0' in v or len(v)>4096 for v in command)):_reject()
            payload['command']=command
        elif operation!='run' or command is not None:_reject()
        response=self.request(operation,payload,timeout+5)
        if (set(response)!={'job_sha256','process','files'} or
                response['job_sha256']!=hashlib.sha256(job).hexdigest()):_reject()
        process=_process(response['process'])
        files=decode_files(response['files'])
        self._apply_files(cwd,files)
        return process

    @staticmethod
    def _apply_files(cwd: Path, files: dict[str,bytes]) -> None:
        # Only the owned disposable clone is passed by CodexRunner. Validate the
        # entire current/returned tree before modifying any task file; .git stays.
        original=workspace_files(cwd)
        for data in files.values():
            try:text=data.decode('utf-8')
            except UnicodeError:_reject()
            if redact_text(text)!=text:_reject()
        for name in files:
            path=cwd/name
            for parent in path.parents:
                if parent==cwd:break
                if parent.exists() and (parent.is_symlink() or not parent.is_dir()):_reject()
            if path.exists() and (path.is_symlink() or not path.is_file()):_reject()
        for name,data in files.items():
            path=cwd/name;path.parent.mkdir(parents=True,exist_ok=True)
            fd,temporary=tempfile.mkstemp(prefix='.retryloom-transfer-',dir=path.parent)
            try:
                if path.exists():os.fchmod(fd,stat.S_IMODE(path.stat().st_mode)&0o777)
                with os.fdopen(fd,'wb') as stream:stream.write(data)
                os.replace(temporary,path)
            finally:
                if os.path.exists(temporary):os.unlink(temporary)
        for name in original.keys()-files.keys():(cwd/name).unlink()

    def descriptor_fingerprint(self) -> str:
        descriptor = {
            'image_digest': self.boundary.image_digest,
            'artifact_sha256': self.boundary.artifact_sha256,
            'codex_version': self.boundary.codex_version,
            'model': self.boundary.model,
            'host_target': str(self.boundary.host_target),
            'source_checkout': str(self.boundary.source_checkout),
            'evidence_directory': str(self.boundary.evidence_directory),
            'egress_hosts': list(self.boundary.egress_hosts),
            'auth_method': self.boundary.auth_method,
            'host_mounts': list(self.boundary.host_mounts),
            'guest_target': self.boundary.guest_target,
            'guest_auth': self.boundary.guest_auth,
            'guest_evidence': self.boundary.guest_evidence,
            'runtime_public_key': self.boundary.runtime_public_key.hex(),
            'endpoint': str(self.endpoint),
            'runtime_identity': self._runtime_identity.as_dict() if self._runtime_identity else None,
            'auth_state_ready': self.boundary.auth_state_ready,
            'trust_key_file_sha256': self._authority.trust_key_sha256 if self._authority else None,
            'descriptor_file_sha256': self._authority.descriptor_sha256 if self._authority else None,
        }
        return hashlib.sha256(
            json.dumps(descriptor, sort_keys=True, separators=(',', ':')).encode(),
        ).hexdigest()

    def safe_metadata(self) -> dict:
        return {**self.boundary.safe_metadata(),
                'descriptor_signature_verified': self.descriptor_verified is True,
                'runtime_identity_pinned': self._runtime_identity is not None,
                'validation_scope':'managed_guest_attestation; authenticated E2E requires separate evidence',
                'checks_execution':'same_managed_guest_no_host_fallback'}
