"""Offline trust regressions; generated fixture keys are never registered."""
from dataclasses import replace
from pathlib import Path

import pytest

from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.guest_transport import ManagedGuestTransport
from retryloom.replay.runtime import _read_owner_only_file
from test_isolation_readiness_boundary import boundary, ready_shaped_status


def test_unsigned_public_preflight_cannot_establish_authority(boundary, monkeypatch):
    boundary = replace(boundary, auth_state_ready=True)
    calls = []
    def response(self, operation, payload):
        calls.append(operation)
        return ready_shaped_status(boundary), 'fixture-nonce', (1, 2, 3, 4)
    monkeypatch.setattr(ManagedGuestTransport, '_request', response)
    transport = ManagedGuestTransport(boundary, Path('/fixture.sock'))
    with pytest.raises(BoundaryUnavailableError):
        transport.preflight()
    assert not calls
    assert transport._trusted_endpoint_identity is None


def test_owner_only_authority_rejects_symlink_ancestor(tmp_path):
    real = tmp_path / 'real'
    real.mkdir(mode=0o700)
    parent = real / 'authority'
    parent.mkdir(mode=0o700)
    source = parent / 'public-key'
    source.write_text('fixture-public-metadata')
    source.chmod(0o600)
    alias = tmp_path / 'alias'
    alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(BoundaryConfigurationError):
        _read_owner_only_file(alias / 'authority' / 'public-key', 'rejected')

# All cryptography below uses ephemeral fixture keys in memory, never real keys.
import base64
import hashlib
import json
import os
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from retryloom.replay.runtime import descriptor_signing_bytes, load_signed_guest_transport
from retryloom.replay.runtime_attestation import RuntimeIdentity

IDENTITY = RuntimeIdentity('mock-runtime', 'mock-session', 'mock-boot')


@pytest.fixture
def signed_transport(boundary, tmp_path):
    root_key = Ed25519PrivateKey.generate()
    runtime_key = Ed25519PrivateKey.generate()
    public = runtime_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    boundary = replace(boundary, auth_state_ready=True, runtime_public_key=public)
    authority_dir = tmp_path / 'authority'
    authority_dir.mkdir(mode=0o700)
    config = authority_dir / 'descriptor.json'
    trust = authority_dir / 'public-key.hex'
    trust.write_text(root_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex() + '\n')
    trust.chmod(0o600)
    descriptor = dict(image_digest=boundary.image_digest, artifact_sha256=boundary.artifact_sha256,
        codex_version=boundary.codex_version, model=boundary.model,
        source_checkout=str(boundary.source_checkout), evidence_directory=str(boundary.evidence_directory),
        egress_hosts=list(boundary.egress_hosts), auth_state_ready=True,
        endpoint=str(tmp_path / 'controller.sock'), runtime_public_key=public.hex(),
        runtime_identity=IDENTITY.as_dict())

    def write_descriptor(payload):
        signed = dict(payload, descriptor_signature=base64.b64encode(
            root_key.sign(descriptor_signing_bytes(payload))).decode())
        config.write_text(json.dumps(signed))
        config.chmod(0o600)

    write_descriptor(descriptor)
    pin = hashlib.sha256(trust.read_bytes()).hexdigest()
    def load():
        return load_signed_guest_transport(config, trust_key_path=trust,
            trust_key_sha256=pin, host_target=boundary.host_target)
    return SimpleNamespace(transport=load(), load=load, config=config, trust=trust, pin=pin,
                           descriptor=descriptor, write_descriptor=write_descriptor,
                           runtime_key=runtime_key, root_key=root_key)


@pytest.fixture
def wire(signed_transport, monkeypatch):
    """Exercise real framing/signature/authority checks with an in-memory stream."""
    import retryloom.replay.guest_transport as module
    item = signed_transport
    context = SimpleNamespace(requests=[], mutate=lambda request, value: value,
                              sign_key=item.runtime_key, prior_frame=None, replay=False)
    class Stream:
        def __init__(self, family, kind):
            assert family == module.socket.AF_UNIX
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def settimeout(self, value): assert value > 0
        def connect(self, endpoint): assert endpoint == str(item.transport.endpoint)
        def sendall(self, raw):
            request = json.loads(raw[4:]); context.requests.append(request)
            now = int(time.time())
            value = ready_shaped_status(item.transport.boundary) if request['operation'] == 'status' else {}
            value.update(runtime_identity=IDENTITY.as_dict(), issued_at=now, expires_at=now + 30)
            value = context.mutate(request, value)
            signed = json.dumps(dict(version=1, nonce=request['nonce'],
                operation=request['operation'], payload=value), sort_keys=True, separators=(',', ':')).encode()
            value = dict(value, attestation=base64.b64encode(context.sign_key.sign(signed)).decode())
            response = json.dumps(dict(version=1, nonce=request['nonce'], payload=value)).encode()
            frame = len(response).to_bytes(4, 'big') + response
            self.buffer = context.prior_frame if context.replay else frame
            context.prior_frame = frame
        def recv(self, count):
            part, self.buffer = self.buffer[:min(count, 7)], self.buffer[min(count, 7):]
            return part
    monkeypatch.setattr(module.socket, 'socket', Stream)
    monkeypatch.setattr(ManagedGuestTransport, '_endpoint_identity', lambda self: (1, 2, 3, 4))
    return item, context


def test_signed_bound_mock_readiness_requires_every_gate(wire):
    item, context = wire
    result = item.transport.require_ready()
    assert result['preflight_status'] == 'passed'
    assert result['execution_ready'] is False  # a fixture is never live evidence
    assert result['runtime_identity_pinned'] is True
    assert [r['operation'] for r in context.requests] == ['status']


@pytest.mark.parametrize('field', ['runtime_id', 'session_id', 'boot_id'])
def test_valid_controller_signature_wrong_identity_is_rejected(wire, field):
    item, context = wire
    context.mutate = lambda request, value: dict(value, runtime_identity={**IDENTITY.as_dict(), field:'other'})
    with pytest.raises(BoundaryUnavailableError, match='identity/freshness'):
        item.transport.require_ready()
    assert item.transport._trusted_endpoint_identity is None


@pytest.mark.parametrize('mutation', ['expired', 'future', 'too_long', 'boolean_time', 'missing_time'])
def test_signed_freshness_errors_reject_before_ready(wire, mutation):
    item, context = wire
    def mutate(request, value):
        now = int(time.time())
        if mutation == 'expired': value.update(issued_at=now-30, expires_at=now)
        if mutation == 'future': value.update(issued_at=now+20, expires_at=now+50)
        if mutation == 'too_long': value.update(issued_at=now, expires_at=now+301)
        if mutation == 'boolean_time': value['issued_at'] = True
        if mutation == 'missing_time': value.pop('expires_at')
        return value
    context.mutate = mutate
    with pytest.raises(BoundaryUnavailableError, match='identity/freshness'):
        item.transport.require_ready()
    assert item.transport._trusted_endpoint_identity is None


@pytest.mark.parametrize('state', ['ISOLATION_ONLY', 'OFFLINE_READY', 'FAILED', 'STOPPED'])
def test_signed_non_auth_state_cannot_authorize_run(wire, state):
    item, context = wire
    context.mutate = lambda request, value: dict(value, state=state)
    with pytest.raises(BoundaryUnavailableError):
        item.transport.request('run', {})
    assert [r['operation'] for r in context.requests] == ['status']


def test_failed_refresh_clears_previous_readiness(wire):
    item, context = wire
    item.transport.require_ready()
    context.mutate = lambda request, value: dict(value, execution_approved=False)
    with pytest.raises(BoundaryUnavailableError): item.transport.preflight()
    assert item.transport._trusted_endpoint_identity is None
    assert item.transport._trusted_until == 0
    with pytest.raises(BoundaryUnavailableError): item.transport.request('check', {})
    assert all(r['operation'] == 'status' for r in context.requests)


@pytest.mark.parametrize('mutation', ['remove_key', 'replace_key', 'key_permissions', 'descriptor', 'symlink'])
def test_authority_revocation_or_change_blocks_loaded_transport(wire, mutation):
    item, context = wire
    item.transport.require_ready()
    before = len(context.requests)
    if mutation == 'remove_key': item.trust.unlink()
    if mutation == 'replace_key': item.trust.write_text('00' * 32 + '\n')
    if mutation == 'key_permissions': item.trust.chmod(0o644)
    if mutation == 'descriptor':
        item.write_descriptor({**item.descriptor, 'runtime_identity':{**IDENTITY.as_dict(), 'boot_id':'new'}})
    if mutation == 'symlink':
        target = item.trust.with_suffix('.replacement')
        target.write_bytes(item.trust.read_bytes()); target.chmod(0o600)
        item.trust.unlink(); item.trust.symlink_to(target)
    with pytest.raises(BoundaryUnavailableError, match='authority'):
        item.transport.request('run', {})
    assert len(context.requests) == before
    assert item.transport._trusted_endpoint_identity is None


def test_signed_legacy_descriptor_is_inspectable_but_not_ready(signed_transport, monkeypatch):
    item = signed_transport
    item.write_descriptor({k:v for k,v in item.descriptor.items() if k != 'runtime_identity'})
    transport = item.load()
    assert transport.descriptor_verified
    monkeypatch.setattr(ManagedGuestTransport, '_request', lambda *args: pytest.fail('legacy reached IPC'))
    with pytest.raises(BoundaryUnavailableError, match='identity'):
        transport.require_ready()


def test_duplicate_nonce_fails_closed_without_retry(wire, monkeypatch):
    import retryloom.replay.guest_transport as module
    item, context = wire
    monkeypatch.setattr(module, 'uuid4', lambda: SimpleNamespace(hex='a' * 32))
    item.transport.require_ready()
    with pytest.raises(BoundaryUnavailableError, match='nonce reuse'):
        item.transport.require_ready()
    assert len(context.requests) == 1
    assert item.transport._trusted_endpoint_identity is None


def test_replayed_signed_frame_fails_request_nonce(wire):
    item, context = wire
    item.transport.require_ready(); context.replay = True
    with pytest.raises(BoundaryConfigurationError): item.transport.require_ready()
    assert item.transport._trusted_endpoint_identity is None


def test_root_signing_key_cannot_impersonate_controller(wire):
    item, context = wire
    context.sign_key = item.root_key
    with pytest.raises(BoundaryUnavailableError, match='attestation is invalid'):
        item.transport.require_ready()


@pytest.mark.parametrize('newline', [False, True])
@pytest.mark.parametrize('same_key', [False, True])
def test_descriptor_requires_distinct_signer_roles(signed_transport, newline, same_key):
    item = signed_transport
    root_public = item.root_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    item.trust.write_bytes(root_public.hex().encode() + (b'\n' if newline else b''))
    if same_key:
        item.write_descriptor({**item.descriptor, 'runtime_public_key': root_public.hex()})
    def load():
        return load_signed_guest_transport(item.config, trust_key_path=item.trust,
            trust_key_sha256=hashlib.sha256(item.trust.read_bytes()).hexdigest(),
            host_target=item.transport.boundary.host_target)
    if same_key:
        with pytest.raises(BoundaryConfigurationError, match='distinct'):
            load()
    else:
        assert load().descriptor_verified is True


@pytest.mark.parametrize('kind', ['pem_private', 'raw_private', 'raw_public', 'double_newline', 'wrong_pin'])
def test_public_trust_input_rejects_wrong_format_or_pin(signed_transport, kind):
    item = signed_transport
    # Private material is a fixed synthetic fixture, never production data.
    if kind == 'pem_private': item.trust.write_text('-----BEGIN PRIVATE KEY-----\nFIXTURE\n')
    if kind == 'raw_private': item.trust.write_bytes(bytes(range(32)))
    if kind == 'raw_public': item.trust.write_bytes(item.root_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    if kind == 'double_newline': item.trust.write_bytes(item.trust.read_bytes() + b'\n')
    pin = hashlib.sha256(item.trust.read_bytes()).hexdigest() if kind != 'wrong_pin' else '0' * 64
    with pytest.raises(BoundaryConfigurationError):
        load_signed_guest_transport(item.config, trust_key_path=item.trust,
            trust_key_sha256=pin, host_target=item.transport.boundary.host_target)


@pytest.mark.parametrize('kind', ['hardlink', 'fifo', 'oversize'])
def test_authority_special_files_and_unbounded_reads_rejected(tmp_path, kind):
    path = tmp_path / 'metadata'
    if kind == 'fifo': os.mkfifo(path, 0o600)
    else:
        path.write_bytes(b'x' * (65537 if kind == 'oversize' else 4)); path.chmod(0o600)
        if kind == 'hardlink': os.link(path, tmp_path / 'alias')
    with pytest.raises(BoundaryConfigurationError): _read_owner_only_file(path, 'rejected')


@pytest.mark.parametrize('operation,nonce', [('check','a' * 32), ('status','b' * 32)])
def test_signature_cannot_be_rebound_to_other_operation_or_nonce(signed_transport, operation, nonce):
    item = signed_transport
    now = int(time.time())
    payload = dict(runtime_identity=IDENTITY.as_dict(), issued_at=now, expires_at=now+30)
    signed = json.dumps(dict(version=1, nonce='a'*32, operation='status', payload=payload),
                        sort_keys=True, separators=(',', ':')).encode()
    payload['attestation'] = base64.b64encode(item.runtime_key.sign(signed)).decode()
    with pytest.raises(BoundaryUnavailableError, match='attestation is invalid'):
        item.transport._verify_response_signature(payload, nonce, operation)


def test_valid_signature_with_tampered_payload_is_rejected(signed_transport):
    item = signed_transport
    now = int(time.time())
    payload = dict(runtime_identity=IDENTITY.as_dict(), issued_at=now, expires_at=now+30)
    signed = json.dumps(dict(version=1, nonce='a'*32, operation='status', payload=payload),
                        sort_keys=True, separators=(',', ':')).encode()
    payload['attestation'] = base64.b64encode(item.runtime_key.sign(signed)).decode()
    payload['expires_at'] += 1
    with pytest.raises(BoundaryUnavailableError, match='attestation is invalid'):
        item.transport._verify_response_signature(payload, 'a'*32, 'status')


def test_changed_authority_during_response_rejects_result(wire):
    item, context = wire
    def revoke(request, value):
        item.trust.unlink()
        return value
    context.mutate = revoke
    with pytest.raises(BoundaryUnavailableError, match='authority'):
        item.transport.require_ready()
    assert item.transport._trusted_endpoint_identity is None


def test_full_file_pin_is_not_raw_public_key_digest(signed_transport):
    item = signed_transport
    raw = item.root_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    with pytest.raises(BoundaryConfigurationError):
        load_signed_guest_transport(item.config, trust_key_path=item.trust,
            trust_key_sha256=hashlib.sha256(raw).hexdigest(),
            host_target=item.transport.boundary.host_target)


def test_wrong_root_signature_rejected_even_with_valid_controller(signed_transport):
    item = signed_transport
    wrong = Ed25519PrivateKey.generate()
    signed = dict(item.descriptor, descriptor_signature=base64.b64encode(
        wrong.sign(descriptor_signing_bytes(item.descriptor))).decode())
    item.config.write_text(json.dumps(signed))
    with pytest.raises(BoundaryConfigurationError): item.load()


@pytest.mark.parametrize('field', ['runtime_id', 'session_id', 'boot_id'])
def test_descriptor_fingerprint_binds_runtime_identity(signed_transport, field):
    item = signed_transport
    original = item.transport.descriptor_fingerprint()
    item.write_descriptor({**item.descriptor, 'runtime_identity':{**IDENTITY.as_dict(), field:'new-value'}})
    assert item.load().descriptor_fingerprint() != original


def test_expired_cached_readiness_blocks_direct_data_request(wire, monkeypatch):
    import retryloom.replay.guest_transport as module
    item, context = wire
    item.transport.require_ready()
    monkeypatch.setattr(module.time, 'monotonic', lambda: item.transport._trusted_until + 1)
    with pytest.raises(BoundaryUnavailableError, match='preflight'):
        item.transport._request('run', {})
    assert [r['operation'] for r in context.requests] == ['status']


@pytest.mark.parametrize('entry', ['status', 'run', 'check'])
def test_unsigned_public_request_never_reaches_endpoint(boundary, monkeypatch, entry):
    transport = ManagedGuestTransport(boundary, Path('/fixture.sock'))
    monkeypatch.setattr(ManagedGuestTransport, '_endpoint_identity',
                        lambda *args: pytest.fail('unsigned request reached endpoint'))
    with pytest.raises(BoundaryUnavailableError, match='signed managed guest descriptor'):
        transport.request(entry, {})


@pytest.mark.parametrize('which', ['config', 'trust'])
def test_same_bytes_different_inode_invalidates_loaded_authority(wire, which):
    item, context = wire
    item.transport.require_ready()
    path = getattr(item, which)
    replacement = path.with_name('new-public-file')
    replacement.write_bytes(path.read_bytes()); replacement.chmod(0o600)
    replacement.replace(path)
    with pytest.raises(BoundaryUnavailableError, match='authority'):
        item.transport.request('run', {})
    assert [r['operation'] for r in context.requests] == ['status']


def test_changed_approval_changes_case_fingerprint(signed_transport):
    item = signed_transport
    original = item.transport.descriptor_fingerprint()
    item.write_descriptor({**item.descriptor, 'auth_state_ready':False})
    assert item.load().descriptor_fingerprint() != original


def test_root_rotation_requires_explicit_new_public_file_pin(wire):
    item, context = wire
    item.transport.require_ready()
    new_root = Ed25519PrivateKey.generate()  # unregistered, memory-only fixture
    item.trust.write_text(new_root.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw).hex() + '\n')
    signed = dict(item.descriptor, descriptor_signature=base64.b64encode(
        new_root.sign(descriptor_signing_bytes(item.descriptor))).decode())
    item.config.write_text(json.dumps(signed))
    with pytest.raises(BoundaryUnavailableError, match='authority'):
        item.transport.require_ready()
    with pytest.raises(BoundaryConfigurationError):
        item.load()  # the formerly trusted pin cannot silently rotate
    assert len(context.requests) == 1
    replacement = load_signed_guest_transport(item.config, trust_key_path=item.trust,
        trust_key_sha256=hashlib.sha256(item.trust.read_bytes()).hexdigest(),
        host_target=item.transport.boundary.host_target)
    assert replacement.descriptor_verified
    assert replacement.descriptor_fingerprint() != item.transport.descriptor_fingerprint()
    assert replacement.safe_metadata()['execution_ready'] is False


def test_runtime_rotation_rejects_old_response_signer(wire):
    item, context = wire
    item.transport.require_ready()
    new_runtime = Ed25519PrivateKey.generate()  # unregistered, memory-only fixture
    item.write_descriptor({**item.descriptor, 'runtime_public_key':
        new_runtime.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()})
    with pytest.raises(BoundaryUnavailableError, match='authority'):
        item.transport.require_ready()
    replacement = item.load()
    with pytest.raises(BoundaryUnavailableError, match='attestation is invalid'):
        replacement.require_ready()  # old runtime signer is still in the fixture
    context.sign_key = new_runtime
    assert replacement.require_ready()['preflight_status'] == 'passed'
    assert replacement.safe_metadata()['execution_ready'] is False
