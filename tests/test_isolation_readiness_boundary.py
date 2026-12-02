"""Offline closure regressions; synthetic keys/status never authorize a live run."""
import hashlib
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from retryloom.replay.auth import BoundaryUnavailableError
from retryloom.replay.guest_transport import ManagedGuestTransport
from retryloom.replay.runtime import LinuxGuestBoundary
from retryloom.replay.runtime_attestation import RuntimeIdentity, issue_isolation_status, verify_isolation_status


@pytest.fixture
def signed_isolation():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    values = dict(runtime_id='fixture-runtime', session_id='fixture-session',
                  boot_id='fixture-boot', nonce='a' * 64, operation='status',
                  issued_at=1000, expires_at=1030, image_digest='sha256:' + '1' * 64,
                  artifact_sha256='2' * 64, codex_version='0.162.1', model='offline-model')
    status = issue_isolation_status(key, **values)
    expected = {f'expected_{name}': value for name, value in values.items()
                if name not in {'issued_at', 'expires_at'}}
    return status, dict(trust_public_key=public,
                        expected_public_key_sha256=hashlib.sha256(public).hexdigest(),
                        now=1010, **expected)


@pytest.mark.parametrize('name,value', [
    ('runtime_id', 'other-runtime'), ('session_id', 'other-session'),
    ('boot_id', 'other-boot'), ('nonce', 'b' * 64), ('operation', 'run'),
    ('image_digest', 'sha256:' + '3' * 64), ('artifact_sha256', '4' * 64),
    ('codex_version', '0.162.2'), ('model', 'other-model'),
])
def test_valid_signature_from_other_context_is_not_readiness(signed_isolation, name, value):
    status, expected = signed_isolation
    # The signature stays valid: this exercises binding, not signature tampering.
    assert verify_isolation_status(status, **expected)['execution_authorized'] is False
    with pytest.raises(BoundaryUnavailableError, match='binding rejected'):
        verify_isolation_status(status, **{**expected, f'expected_{name}': value})


@pytest.mark.parametrize('now', [994, 1031])
def test_valid_signature_outside_freshness_window_is_rejected(signed_isolation, now):
    status, expected = signed_isolation
    with pytest.raises(BoundaryUnavailableError, match='binding rejected'):
        verify_isolation_status(status, **{**expected, 'now': now})


@pytest.fixture
def boundary(tmp_path):
    target, source, evidence = (tmp_path / name for name in ('target', 'source', 'evidence'))
    for path in (target, source, evidence):
        path.mkdir()
    (target / '.git').mkdir()
    return LinuxGuestBoundary('sha256:' + '1' * 64, '2' * 64, '0.162.1',
        'offline-model', target, source, evidence, ('auth.openai.com',),
        auth_state_ready=False, runtime_public_key=bytes(range(32)))


def ready_shaped_status(boundary):
    return dict(state='AUTHENTICATED_READY', auth_state='AUTHENTICATED',
        auth_boundary='/control/auth', execution_approved=True, source_excluded=True,
        host_mounts=[], checks_isolated=True, tools_network_disabled=True,
        descendants_contained=True, image_digest=boundary.image_digest,
        artifact_sha256=boundary.artifact_sha256, codex_version=boundary.codex_version,
        model=boundary.model, egress_hosts=list(boundary.egress_hosts))


@pytest.mark.parametrize('payload_kind', ['probe_result', 'isolation_status', 'ready_shape'])
def test_probe_or_isolation_evidence_never_establishes_auth_ready(boundary, monkeypatch,
                                                               signed_isolation, payload_kind):
    status, _ = signed_isolation
    payloads = {
        'probe_result': dict(evidence_class='ISOLATION_PROBE_ONLY',
            authenticated_ready=False, execution_authorized=False, outer_shell_exit_code=0,
            power_exec_observed=True, vm_guest_stopped=True, exit_protocol_valid=True),
        'isolation_status': status,
        'ready_shape': ready_shaped_status(boundary),
    }
    requested = []

    def fake_request(self, operation, payload):
        requested.append(operation)
        return payloads[payload_kind], 'synthetic-nonce', (1, 2, 3, 4)

    monkeypatch.setattr(ManagedGuestTransport, '_request', fake_request)
    transport = ManagedGuestTransport._from_verified_descriptor(
        boundary, Path('/fixture.sock'),
        runtime_identity=RuntimeIdentity('fixture-runtime', 'fixture-session', 'fixture-boot'),
    )
    with pytest.raises(BoundaryUnavailableError, match='not ready'):
        transport.require_ready()
    assert requested == ['status']
    assert transport._trusted_endpoint_identity is None


def test_isolation_state_rejected_even_if_descriptor_claims_auth(boundary, monkeypatch):
    boundary = replace(boundary, auth_state_ready=True)
    payload = {**ready_shaped_status(boundary), 'state': 'ISOLATION_ONLY'}
    monkeypatch.setattr(ManagedGuestTransport, '_request',
                        lambda *args: (payload, 'synthetic-nonce', (1, 2, 3, 4)))
    transport = ManagedGuestTransport._from_verified_descriptor(
        boundary, Path('/fixture.sock'),
        runtime_identity=RuntimeIdentity('fixture-runtime', 'fixture-session', 'fixture-boot'),
    )
    with pytest.raises(BoundaryUnavailableError, match='not ready'):
        transport.require_ready()
    assert transport._trusted_endpoint_identity is None


def test_unsigned_metadata_cannot_even_query_readiness(boundary, monkeypatch):
    monkeypatch.setattr(ManagedGuestTransport, '_request',
                        lambda *args: pytest.fail('unsigned descriptor reached IPC'))
    transport = ManagedGuestTransport(replace(boundary, auth_state_ready=True), Path('/fixture.sock'))
    with pytest.raises(BoundaryUnavailableError, match='signed managed guest descriptor'):
        transport.require_ready()
