"""Synthetic AF_UNIX controller replies; never authenticated E2E evidence."""
import base64
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.fixture import prepare_test_b
from retryloom.replay.guest_job import decode_job, decode_files
from retryloom.replay.guest_transport import ManagedGuestTransport
from retryloom.replay.isolation import run_environment
from retryloom.replay.runner import CodexRunner
from retryloom.replay.runtime import LinuxGuestBoundary
from retryloom.replay.runtime_attestation import RuntimeIdentity
from retryloom.replay.subprocess import ProcessResult
from test_phase6 import replay_fixture
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
RUNTIME_IDENTITY = RuntimeIdentity('fixture-runtime', 'fixture-session', 'fixture-boot')


def verified_transport(boundary, endpoint):
    return ManagedGuestTransport._from_verified_descriptor(
        boundary, endpoint, runtime_identity=RUNTIME_IDENTITY,
    )



@pytest.fixture
def fixture(tmp_path):
    item=prepare_test_b(tmp_path)
    boundary=LinuxGuestBoundary('sha256:'+'1'*64,'2'*64,'0.162.1','offline-model',
        item.repository,Path(__file__).resolve().parents[1],item.evidence_directory,
        ('auth.openai.com','chatgpt.com'),auth_state_ready=True,
        runtime_public_key=PUBLIC_KEY) # Synthetic attestation only.
    env=run_environment(item.repository.parent,{},0)
    yield item,boundary,env
    assert item.cleanup() is None


def status(boundary):
    return dict(state='AUTHENTICATED_READY',auth_state='AUTHENTICATED',
        auth_boundary='/control/auth',execution_approved=True,source_excluded=True,
        host_mounts=[],checks_isolated=True,tools_network_disabled=True,descendants_contained=True,
        image_digest=boundary.image_digest,artifact_sha256=boundary.artifact_sha256,
        codex_version=boundary.codex_version,model=boundary.model,egress_hosts=list(boundary.egress_hosts))

class FakeController:
    @classmethod
    def public_key(cls):
        return PUBLIC_KEY

    def __init__(self,boundary,callback=None):
        self.boundary=boundary;self.callback=callback;self.signing_key=PRIVATE_KEY
        self.sign_responses=lambda operation: True
        self.mutate_response=None
        self.requests=[];self.errors=[]
        self.directory=tempfile.TemporaryDirectory(prefix='rl-ipc-')
        self.parent=Path(self.directory.name).resolve();self.parent.chmod(0o700)
        self.endpoint=self.parent/'s'
        self.listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.listener.bind(str(self.endpoint));self.endpoint.chmod(0o600)
        self.listener.listen();self.listener.settimeout(.1);self.stop=threading.Event()
        self.thread=threading.Thread(target=self.serve);self.thread.start()

    @staticmethod
    def read(stream,count):
        result=b''
        while len(result)<count:
            part=stream.recv(count-len(result))
            if not part:raise ValueError('incomplete fake request')
            result+=part
        return result

    def serve(self):
        while not self.stop.is_set():
            try:connection,_=self.listener.accept()
            except socket.timeout:continue
            except OSError:break
            try:
                with connection:
                    connection.settimeout(2)
                    size=int.from_bytes(self.read(connection,4),'big')
                    assert 0<size<=2*1024*1024
                    request=json.loads(self.read(connection,size));self.requests.append(request)
                    if request['operation']=='status': payload=status(self.boundary)
                    else:
                        job=request['payload']['job']
                        raw=json.dumps(job,sort_keys=True,separators=(',',':')).encode()
                        decode_job(raw)
                        payload={'job_sha256':hashlib.sha256(raw).hexdigest(),
                            'process':asdict(ProcessResult(1,'synthetic offline failure','',.01)),
                            'files':job['files']}
                    now = int(time.time())
                    payload.update(runtime_identity=RUNTIME_IDENTITY.as_dict(),
                                   issued_at=now, expires_at=now + 30)
                    if self.callback:payload=self.callback(request,payload)
                    if self.sign_responses(request['operation']):
                        signed=json.dumps(
                            {'version':1,'nonce':request['nonce'],'operation':request['operation'],'payload':payload},
                            sort_keys=True,separators=(',',':'),
                        ).encode()
                        payload={**payload,'attestation':base64.b64encode(self.signing_key.sign(signed)).decode()}
                    response={'version':1,'nonce':request['nonce'],'payload':payload}
                    if self.mutate_response:response=self.mutate_response(response)
                    encoded=json.dumps(response).encode()
                    connection.sendall(len(encoded).to_bytes(4,'big')+encoded)
            except Exception as error:self.errors.append(type(error).__name__)

    def close(self):
        self.stop.set();self.listener.close();self.thread.join(3)
        assert not self.thread.is_alive() and not self.errors
        self.directory.cleanup()


def test_absent_runtime_and_auth_false_never_host_fallback(fixture,monkeypatch):
    item,boundary,env=fixture
    monkeypatch.setattr("subprocess.Popen",lambda *a,**k:pytest.fail('host Codex forbidden'))
    transport=verified_transport(boundary,Path('/nonexistent/runtime.sock'))
    runner=CodexRunner(model=boundary.model,agent_version=boundary.codex_version,
                       boundary=boundary,guest_transport=transport)
    with pytest.raises(BoundaryUnavailableError):runner.run('offline',item.repository,[],1,env)


@pytest.mark.parametrize('field,value',[('state','OFFLINE_READY'),('execution_approved',False),
    ('checks_isolated',False),('source_excluded',False),('host_mounts',['/host']),
    ('tools_network_disabled',False),('descendants_contained',False),('model','other-model'),
    ('execution_approved',1)])
def test_incomplete_attestation_rejected(fixture,field,value):
    item,boundary,_=fixture
    service=FakeController(boundary,lambda request,payload:{**payload,field:value})
    try:
        transport=verified_transport(boundary,service.endpoint)
        with pytest.raises((BoundaryConfigurationError,BoundaryUnavailableError)):transport.require_ready()
        assert [r['operation'] for r in service.requests]==['status']
    finally:service.close()

def test_guest_native_auth_preflight_is_read_only(fixture):
    item,boundary,_=fixture
    service=FakeController(boundary)
    try:
        transport=verified_transport(boundary,service.endpoint)
        metadata=transport.preflight()
        assert metadata['preflight_status']=='passed'
        assert metadata['execution_ready'] is False
        assert [request['operation'] for request in service.requests]==['status']
    finally:
        service.close()

def test_untrusted_controller_signature_rejected(fixture):
    item,boundary,_=fixture
    service=FakeController(boundary)
    service.signing_key=Ed25519PrivateKey.generate()
    try:
        with pytest.raises(BoundaryUnavailableError):
            verified_transport(boundary,service.endpoint).preflight()
        assert [request['operation'] for request in service.requests]==['status']
    finally:
        service.close()

def test_unsigned_run_response_rejected(fixture):
    item,boundary,env=fixture
    service=FakeController(boundary)
    service.sign_responses=lambda operation: operation=='status'
    try:
        runner=CodexRunner(model=boundary.model,agent_version=boundary.codex_version,
            boundary=boundary,guest_transport=verified_transport(boundary,service.endpoint))
        with pytest.raises(BoundaryUnavailableError):
            runner.run('offline fixture task',item.repository,[],30,env)
        assert any(request['operation']=='run' for request in service.requests)
    finally:
        service.close()

def test_response_nonce_binding_rejected(fixture):
    _,boundary,_=fixture
    service=FakeController(boundary)
    service.mutate_response=lambda response:{**response,'nonce':'tampered'}
    try:
        with pytest.raises((BoundaryConfigurationError,BoundaryUnavailableError)):
            verified_transport(boundary,service.endpoint).preflight()
    finally:
        service.close()

def test_nonfinite_signed_payload_rejected(fixture):
    _,boundary,_=fixture
    service=FakeController(boundary,
        lambda request,payload:{**payload,'nonfinite':float('nan')})
    try:
        with pytest.raises(BoundaryUnavailableError):
            verified_transport(boundary,service.endpoint).preflight()
    finally:
        service.close()


@pytest.mark.parametrize('field,value',[('auth_state','EXPIRED'),('auth_boundary','/host/auth')])
def test_auth_preflight_rejects_non_guest_native_state(fixture,field,value):
    item,boundary,_=fixture
    service=FakeController(boundary,lambda request,payload:{**payload,field:value})
    try:
        with pytest.raises(BoundaryUnavailableError):
            verified_transport(boundary,service.endpoint).preflight()
        assert [request['operation'] for request in service.requests]==['status']
    finally:
        service.close()


def test_synthetic_runner_and_checks_use_ipc_only_and_keep_unknown_metrics(fixture,monkeypatch):
    item,boundary,env=fixture;service=FakeController(boundary)
    import subprocess
    real_popen = subprocess.Popen
    def forbid_provider(command,*args,**kwargs):
        if command and command[0]=="git":
            return real_popen(command,*args,**kwargs)
        pytest.fail('host Codex forbidden')
    monkeypatch.setattr(subprocess,"Popen",forbid_provider)
    try:
        runner=CodexRunner(model=boundary.model,agent_version=boundary.codex_version,
            boundary=boundary,guest_transport=verified_transport(boundary,service.endpoint))
        result=runner.run('offline fixture task',item.repository,[],30,env)
        assert result.exit_code==1 and not result.success and result.token_total is None
        check=runner.run_check(item.case.checks[0],item.repository,env)
        assert check.exit_code==1 and not check.success and check.command==item.case.checks[0].command
        jobs=[r for r in service.requests if r['operation']!='status']
        assert [r['operation'] for r in jobs]==['run','check']
        for request in jobs:
            data=json.dumps(request)
            assert str(boundary.source_checkout) not in data and str(item.repository) not in data
            assert 'CODEX_HOME' not in data and 'HOME' not in data
            assert request['payload']['job']['base_commit']==item.case.base_commit
            assert '.git/config' not in request['payload']['job']['files']
        assert 'authenticated_e2e' not in runner.boundary_metadata()
    finally:service.close()


def test_secret_result_sanitized_and_secret_file_not_imported(fixture):
    item,boundary,_=fixture
    import base64
    def reply(request,payload):
        if request['operation']!='status':
            payload['process']['stderr']='Bearer SYNTHETIC_CANARY'
            payload['files']['unsafe.txt']=base64.b64encode(b'password=SYNTHETIC_CANARY').decode()
        return payload
    service=FakeController(boundary,reply)
    try:
        transport=verified_transport(boundary,service.endpoint)
        with pytest.raises(BoundaryConfigurationError):
            transport.execute('run',cwd=item.repository,task='offline',instructions=[],
                commit=item.case.base_commit,seed=0,timeout=30)
        assert not (item.repository/'unsafe.txt').exists()
        assert transport.safe_metadata()['execution_ready'] is False
    finally:service.close()


def test_world_accessible_endpoint_rejected_before_request(fixture):
    _,boundary,_=fixture;service=FakeController(boundary)
    try:
        service.endpoint.chmod(0o666)
        with pytest.raises((BoundaryConfigurationError,BoundaryUnavailableError)):
            verified_transport(boundary,service.endpoint).require_ready()
        assert not service.requests
    finally:service.close()


@pytest.mark.parametrize('kind',['missing','raises','wrong_identity'])
def test_replay_guest_checks_never_fall_back_to_host(replay_fixture,monkeypatch,kind):
    from test_phase6 import FixtureRunner,engine
    from retryloom.replay.models import CheckResult
    import retryloom.replay.engine as module
    monkeypatch.setattr(module,'run_check',lambda *a,**k:pytest.fail('host check forbidden'))
    runner=FixtureRunner([False]*3,[False]*3);runner.requires_isolated_checks=True
    if kind=='raises':
        def rejected(*args):raise RuntimeError('SYNTHETIC_PRIVATE_CANARY')
        runner.run_check=rejected
    elif kind=='wrong_identity':
        runner.run_check=lambda *args:CheckResult(name='wrong',command=[],required=True,success=True)
    report=engine(replay_fixture,runner).execute(replay_fixture[1],replay_fixture[2])
    assert report.runs and all(not r.result.success for r in report.runs)
    assert all(not c.success and c.exit_code is None for r in report.runs for c in r.checks)
    assert 'CANARY' not in report.model_dump_json()


def test_partial_frame_cannot_reset_total_receive_deadline():
    import time
    from retryloom.replay.guest_transport import _receive
    client,peer=socket.socketpair()
    try:
        peer.sendall(b'one')
        start=time.monotonic()
        with pytest.raises(TimeoutError):_receive(client,4,start+.05)
        assert time.monotonic()-start<1
    finally:client.close();peer.close()
