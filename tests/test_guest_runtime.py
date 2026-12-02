"""Offline policy and fake-process evidence only; no VM/auth/provider execution."""
from dataclasses import replace
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import sys
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.runtime import (
    LinuxGuestBoundary, descriptor_signing_bytes, load_guest_transport,
    load_signed_guest_transport,
)
from retryloom.replay.runner import CodexRunner
from retryloom.replay.redaction import redact_text, redact_value
from retryloom.replay.subprocess import execute_process
from retryloom.replay.fixture import prepare_test_b, INITIAL_FILES
from retryloom.storage.repository import load_lesson


@pytest.fixture
def boundary(tmp_path):
    target=tmp_path/'repository'; target.mkdir(); (target/'.git').mkdir()
    source=tmp_path/'source'; source.mkdir()
    evidence=tmp_path/'evidence'; evidence.mkdir()
    return LinuxGuestBoundary('sha256:'+'1'*64,'2'*64,'0.162.0','offline-model',
                              target,source,evidence,('api.openai.com',))


def test_guest_runtime_manifest_is_owner_only_and_non_secret(boundary,tmp_path):
    endpoint_parent=tmp_path/'controller'; endpoint_parent.mkdir(mode=0o700)
    config=tmp_path/'guest-runtime.json'
    config.write_text(json.dumps({
        'image_digest':'sha256:'+'3'*64,
        'artifact_sha256':'4'*64,
        'codex_version':'0.162.0',
        'model':'offline-model',
        'source_checkout':str(boundary.source_checkout),
        'evidence_directory':str(boundary.evidence_directory),
        'egress_hosts':['api.openai.com'],
        'auth_state_ready':True,
        'endpoint':str(endpoint_parent/'guest.sock'),
        'runtime_public_key':'00'*32,
    }))
    config.chmod(0o600)
    transport=load_guest_transport(config,host_target=boundary.host_target)
    assert transport.boundary.auth_state_ready is True
    assert transport.endpoint == endpoint_parent/'guest.sock'
    config.chmod(0o644)
    with pytest.raises(BoundaryConfigurationError):
        load_guest_transport(config,host_target=boundary.host_target)


def test_unsigned_descriptor_cannot_authorize_execution(boundary,tmp_path):
    endpoint_parent=tmp_path/'controller'; endpoint_parent.mkdir(mode=0o700)
    config=tmp_path/'guest-runtime.json'
    config.write_text(json.dumps({
        'image_digest':'sha256:'+'3'*64,
        'artifact_sha256':'4'*64,
        'codex_version':'0.162.0',
        'model':'offline-model',
        'source_checkout':str(boundary.source_checkout),
        'evidence_directory':str(boundary.evidence_directory),
        'egress_hosts':['api.openai.com'],
        'auth_state_ready':True,
        'endpoint':str(endpoint_parent/'guest.sock'),
        'runtime_public_key':'00'*32,
    }))
    config.chmod(0o600)
    transport=load_guest_transport(config,host_target=boundary.host_target)
    assert transport.descriptor_verified is False
    with pytest.raises(BoundaryUnavailableError):
        transport.require_ready()
    forged=json.loads(config.read_text())
    forged['descriptor_verified']=True
    config.write_text(json.dumps(forged)); config.chmod(0o600)
    with pytest.raises(BoundaryConfigurationError):
        load_guest_transport(config,host_target=boundary.host_target)


def test_signed_descriptor_requires_trusted_key_and_canonical_signature(boundary,tmp_path):
    endpoint_parent=tmp_path/'controller'; endpoint_parent.mkdir(mode=0o700)
    config=tmp_path/'guest-runtime.json'
    trust_path=tmp_path/'guest-runtime.trust'
    signer=Ed25519PrivateKey.from_private_bytes(bytes(range(33,65)))
    descriptor={
        'image_digest':'sha256:'+'3'*64,
        'artifact_sha256':'4'*64,
        'codex_version':'0.162.0',
        'model':'offline-model',
        'source_checkout':str(boundary.source_checkout),
        'evidence_directory':str(boundary.evidence_directory),
        'egress_hosts':['api.openai.com'],
        'auth_state_ready':True,
        'endpoint':str(endpoint_parent/'guest.sock'),
        'runtime_public_key':'00'*32,
    }
    signed=dict(descriptor)
    signed['descriptor_signature']=base64.b64encode(
        signer.sign(descriptor_signing_bytes(descriptor))
    ).decode()
    config.write_text(json.dumps(signed)); config.chmod(0o600)
    trust_path.write_text(
        signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()+'\n'
    ); trust_path.chmod(0o600)
    trust_key_sha256=hashlib.sha256(trust_path.read_bytes()).hexdigest()
    transport=load_signed_guest_transport(
        config, trust_key_path=trust_path, trust_key_sha256=trust_key_sha256,
        host_target=boundary.host_target,
    )
    assert transport.descriptor_verified is True
    assert transport.safe_metadata()['descriptor_signature_verified'] is True
    config_link=tmp_path/'guest-runtime-link.json'
    config_link.symlink_to(config)
    with pytest.raises(BoundaryConfigurationError):
        load_signed_guest_transport(
            config_link, trust_key_path=trust_path,
            trust_key_sha256=trust_key_sha256, host_target=boundary.host_target,
        )
    trust_link=tmp_path/'guest-runtime-trust-link'
    trust_link.symlink_to(trust_path)
    with pytest.raises(BoundaryConfigurationError):
        load_signed_guest_transport(
            config, trust_key_path=trust_link,
            trust_key_sha256=trust_key_sha256, host_target=boundary.host_target,
        )
    signed['model']='tampered-model'; config.write_text(json.dumps(signed)); config.chmod(0o600)
    with pytest.raises(BoundaryConfigurationError):
        load_signed_guest_transport(
            config, trust_key_path=trust_path, trust_key_sha256=trust_key_sha256,
            host_target=boundary.host_target,
        )
    trust_path.chmod(0o644)
    with pytest.raises(BoundaryConfigurationError):
        load_signed_guest_transport(
            tmp_path/'missing.json', trust_key_path=trust_path,
            trust_key_sha256=trust_key_sha256, host_target=boundary.host_target,
        )

def test_guest_policy_is_explicit_and_has_no_host_mounts(boundary):
    policy=boundary.policy()
    assert policy['host_mounts']==[]
    assert policy['agent_writable']==['/work/repository','/tmp','/home/agent']
    assert '/usr' in policy['agent_readable'] and '/work/repository' in policy['agent_readable']
    assert '/control/auth' in policy['agent_forbidden']
    assert '/control/evidence' in policy['agent_forbidden']
    assert policy['network']['default']=='deny'
    assert policy['network']['agent_tools']=='deny'
    assert policy['network']['controller_https_hosts']==['api.openai.com']
    assert str(boundary.source_checkout) not in json.dumps(boundary.safe_metadata())
    assert boundary.safe_metadata()['execution_ready'] is False


@pytest.mark.parametrize('changes',[
    {'host_mounts':('/host',)}, {'auth_method':'host_cache'}, {'guest_auth':'/work/auth'},
    {'guest_evidence':'/work/evidence'}, {'guest_target':'/host'}, {'egress_hosts':()},
    {'egress_hosts':('*.openai.com',)}, {'egress_hosts':('evil.example',)},
    {'egress_hosts':('api.openai.com','api.openai.com')}, {'image_digest':'bad'},
    {'artifact_sha256':'bad'}, {'codex_version':'bad'}, {'model':'secret value'},
    {'auth_state_ready':'yes'},
])
def test_invalid_policies_rejected_without_echo(boundary,changes):
    with pytest.raises(BoundaryConfigurationError) as error:
        replace(boundary,**changes).policy()
    assert 'secret value' not in str(error.value)


@pytest.mark.parametrize('role',['source_checkout','evidence_directory'])
def test_overlapping_paths_refused(boundary,role):
    with pytest.raises(BoundaryConfigurationError):
        replace(boundary,**{role:boundary.host_target}).validate()


def test_symlink_fixture_refused(boundary,tmp_path):
    (boundary.host_target/'outside').symlink_to(tmp_path/'source')
    with pytest.raises(BoundaryConfigurationError): boundary.validate()


@pytest.mark.parametrize('ready',[False,True])
def test_ready_boolean_cannot_authorize_provider(boundary,ready,monkeypatch):
    import retryloom.replay.runner as module
    monkeypatch.setattr(module,'execute_process',lambda *a,**k:pytest.fail('spawn forbidden'))
    runner=CodexRunner(model=boundary.model,agent_version=boundary.codex_version,
                       boundary=replace(boundary,auth_state_ready=ready))
    with pytest.raises(BoundaryUnavailableError): runner.run('offline',boundary.host_target,[],1,{})


def test_guest_tool_namespace_plan_excludes_auth_and_network(boundary):
    command=boundary.tool_sandbox_argv(('/usr/bin/python','-B','-c','print(1)'))
    for flag in ('--unshare-all','--die-with-parent','--new-session','--clearenv'):
        assert flag in command
    assert '--share-net' not in command
    assert '/control/auth' not in command and '/control/evidence' not in command
    assert str(boundary.source_checkout) not in command
    assert '/opt/agent-runtime' in command and '--ro-bind' in command
    assert command[command.index('--chdir')+1]=='/work/repository'


def test_guest_tool_plan_preserves_verified_namespace_hardening(boundary):
    command = boundary.tool_sandbox_argv(('/usr/bin/python', '-B', '-c', 'print(1)'))
    policy = command[:command.index('--')]
    assert policy.count('--remount-ro') == 2
    for path in ('/proc', '/dev'):
        assert any(policy[i:i+2] == ('--remount-ro', path) for i in range(len(policy)-1))
    assert policy[policy.index('--cap-drop')+1] == 'ALL'
    assert '--unshare-user' in policy and '--disable-userns' in policy


@pytest.mark.parametrize('command',[(),('codex',),('/usr/bin/../bin/agent',),('/control/auth/tool',)])
def test_invalid_tool_plan_refused(boundary,command):
    with pytest.raises(BoundaryConfigurationError): boundary.tool_sandbox_argv(command)


@pytest.mark.parametrize('text',[
    'sk-SYNTHETIC0123456789', 'ghp_SYNTHETIC0123456789',
    'Bearer SYNTHETIC0123456789', 'OPENAI_API_KEY=SYNTHETIC0123456789',
    '{"access_token":"SYNTHETIC0123456789","success":true}',
    '{"nested":{"refresh_token":"SYNTHETIC0123456789"}}',
    '{"accessToken":"SYNTHETIC0123456789","credentials":"SYNTHETIC0123456789"}',
    'eyJsynthetic.payload.signature',
    '-----BEGIN PRIVATE KEY-----\nSYNTHETIC0123456789\n-----END PRIVATE KEY-----',
    'https://user:SYNTHETIC0123456789@example.invalid',
    '{"password":"SYNTHETIC0123456789"}\n{"success":true}\n',
    '{"device_code":"SYNTHETIC0123456789","interval":5}',
    '{"userCode":"SYNTHETIC0123456789","expires_in":900}',
    'USER_CODE=SYNTHETIC0123456789',
    '{"authorization_code":"SYNTHETIC0123456789',
])
def test_secret_outputs_redacted(text):
    safe=redact_text(text)
    assert 'SYNTHETIC0123456789' not in safe and 'eyJsynthetic' not in safe
    assert '[REDACTED]' in safe


@pytest.mark.parametrize('text',['ordinary output\n','exit code 1','{"token_input":0,"token_output":null}',
                                 '{"success":true}\n{"status":"ok"}\n',
                                 '{"exit_code":0,"status_code":200,"code":"ordinary"}'])
def test_ordinary_evidence_exactly_preserved(text): assert redact_text(text)==text


def test_redaction_rejects_wrong_type_and_preserves_metrics():
    with pytest.raises(ValueError): redact_text(None)
    assert redact_value({'token_total':None,'tool_calls':0})=={'token_total':None,'tool_calls':0}


def test_test_b_clean_exact_commit_and_managed_candidate(tmp_path):
    fixture=prepare_test_b(tmp_path)
    second=prepare_test_b(tmp_path)
    try:
        assert fixture.case.base_commit==second.case.base_commit
        assert fixture.case.id!=second.case.id
        for name,text in INITIAL_FILES.items(): assert (fixture.repository/name).read_text()==text
        result=execute_process(['/usr/bin/git','status','--porcelain'],fixture.repository,
                               {'PATH':os.defpath,'HOME':str(tmp_path),'GIT_CONFIG_GLOBAL':os.devnull},5)
        assert result.success and result.stdout==''
        with sqlite3.connect(fixture.evidence_directory/'retryloom.db') as db:
            lesson=load_lesson(db,fixture.case.lesson_id)
            assert lesson.status=='candidate' and lesson.lesson_hash==fixture.case.lesson_hash
            assert db.execute('SELECT COUNT(*) FROM replay_runs').fetchone()[0]==0
        initial=execute_process([sys.executable,'-B','-m','unittest','-q','test_increment'],fixture.repository,
                                {'PATH':os.defpath},5)
        assert not initial.success
        (fixture.repository/'increment.py').write_text('def add_one(value):\n    return value + 1\n')
        corrected=execute_process([sys.executable,'-B','-m','unittest','-q','test_increment'],fixture.repository,
                                  {'PATH':os.defpath},5)
        assert corrected.success
        assert not list(fixture.repository.rglob('__pycache__'))
        manifest=json.loads((fixture.evidence_directory/'manifest.json').read_text())
        assert manifest['evidence_kind']=='synthetic_fixture' and not manifest['live_execution_authorized']
        assert manifest['check_sha256']==fixture.check_hash
    finally:
        assert fixture.cleanup() is None
        assert second.cleanup() is None


@pytest.mark.parametrize('timeout',[True,False])
def test_fake_descendant_terminated_on_timeout_or_leader_exit(tmp_path,timeout):
    marker=tmp_path/'survived'
    child=f'import time; from pathlib import Path; time.sleep(2); Path({str(marker)!r}).write_text("bad")'
    parent='import subprocess,sys,time; subprocess.Popen([sys.executable,"-B","-c",'+repr(child)+']); print("diagnostic",flush=True); '+('time.sleep(10)' if timeout else 'pass')
    result=execute_process([sys.executable,'-B','-c',parent],tmp_path,{'PATH':os.defpath},0.3)
    assert 'diagnostic' in result.stdout
    # Background pipe inheritance keeps the supervisor active even after leader exits.
    assert result.timed_out
    time.sleep(2.1)
    assert not marker.exists()
    assert result.cleanup_error is None


def test_cleanup_refuses_replaced_fixture_directory(tmp_path):
    fixture=prepare_test_b(tmp_path)
    owned=fixture.owned.path
    moved=owned.with_name(owned.name+'-moved'); owned.rename(moved); owned.mkdir()
    assert fixture.cleanup() is not None
    assert moved.exists() and owned.exists()
    # Restore only our own synthetic directory for normal guarded cleanup.
    owned.rmdir(); moved.rename(owned)
    assert fixture.cleanup() is None


@pytest.mark.parametrize('scenario',['success','secret','timeout','leader_exit'])
def test_offline_supervisor_keeps_redacted_evidence_and_cleans_owned_state(tmp_path,scenario):
    from retryloom.replay.runtime import run_offline_probe
    parent=tmp_path/'probe'; parent.mkdir()
    evidence=tmp_path/'evidence'; evidence.mkdir()
    result=run_offline_probe(parent,evidence,scenario=scenario,timeout_seconds=0.3)
    assert result['evidence_kind']=='offline_fake_process' and result['authenticated_e2e'] is False
    assert result['os_namespace_enforcement_validated'] is False
    assert 'SYNTHETIC_OFFLINE_CANARY' not in json.dumps(result)
    assert result['cleanup_error'] is None and not list(parent.iterdir())
    assert len(list(evidence.iterdir()))==1
    assert result['timed_out']==(scenario in {'timeout','leader_exit'})


@pytest.mark.parametrize('timeout_seconds',[float('nan'),float('inf')])
def test_offline_probe_rejects_unbounded_timeout(tmp_path,timeout_seconds):
    from retryloom.replay.runtime import run_offline_probe
    parent=tmp_path/'probe'; parent.mkdir()
    evidence=tmp_path/'evidence'; evidence.mkdir()
    with pytest.raises(BoundaryConfigurationError):
        run_offline_probe(parent,evidence,timeout_seconds=timeout_seconds)

def test_boundary_outputs_and_exceptions_redacted_before_replay_persistence(replay_fixture):
    from test_phase6 import FixtureRunner,engine
    from retryloom.storage.repository import load_replay_report
    class OfflineBoundaryRunner(FixtureRunner):
        def boundary_metadata(self): return {'execution_ready':False,'validation_scope':'offline_fake_process'}
        def run(self,*args,**kwargs):
            result=super().run(*args,**kwargs)
            result.stdout='{"access_token":"SYNTHETIC_PERSIST_CANARY","token_total":null}'
            result.stderr='Authorization: Bearer SYNTHETIC_PERSIST_CANARY'
            return result
    runner=OfflineBoundaryRunner([False,False,False])
    report=engine(replay_fixture,runner).execute(replay_fixture[1],replay_fixture[2])
    assert report.status=='COMPLETED'
    assert 'SYNTHETIC_PERSIST_CANARY' not in report.model_dump_json()
    stored=load_replay_report(replay_fixture[3],report.id)
    assert 'SYNTHETIC_PERSIST_CANARY' not in stored.model_dump_json()
    assert all(r.result.token_total is None for r in stored.runs)
    assert stored.metadata['execution_boundary']['execution_ready'] is False


def test_boundary_runner_exception_cannot_persist_secret(replay_fixture):
    from test_phase6 import FixtureRunner,engine
    from retryloom.storage.repository import load_replay_report
    class OfflineBoundaryRunner(FixtureRunner):
        def boundary_metadata(self): return {'execution_ready':False,'validation_scope':'offline_fake_process'}
        def run(self,*args,**kwargs): raise RuntimeError('sk-SYNTHETIC_EXCEPTION_CANARY')
    report=engine(replay_fixture,OfflineBoundaryRunner([])).execute(replay_fixture[1],replay_fixture[2])
    assert 'SYNTHETIC_EXCEPTION_CANARY' not in report.model_dump_json()
    assert 'SYNTHETIC_EXCEPTION_CANARY' not in load_replay_report(replay_fixture[3],report.id).model_dump_json()
    assert all(not run.result.success for run in report.runs)


# Shared fixture only constructs local Git state and an offline database.
from test_phase6 import replay_fixture


@pytest.mark.parametrize('name',['auth.json','.env','.env.local','.codex','.claude'])
def test_credential_paths_cannot_be_exported(boundary,name):
    (boundary.host_target/name).write_text('synthetic dummy; no credential read')
    with pytest.raises(BoundaryConfigurationError): boundary.validate()


def test_hardlinked_fixture_cannot_be_exported(boundary,tmp_path):
    external=tmp_path/'external'; external.write_text('synthetic')
    os.link(external,boundary.host_target/'linked')
    with pytest.raises(BoundaryConfigurationError): boundary.validate()


def test_partial_json_secret_is_withheld():
    assert 'SYNTHETIC_PARTIAL' not in redact_text('{"access_token":"SYNTHETIC_PARTIAL')


def test_secret_bearing_case_never_persisted(replay_fixture):
    from test_phase6 import engine
    runner=CodexRunner()
    case=replay_fixture[1].model_copy(update={'task':'OPENAI_API_KEY=SYNTHETIC_INPUT_CANARY'})
    report=engine(replay_fixture,runner).execute(case,replay_fixture[2])
    assert report.status=='INVALID_COMPARISON'
    assert 'SYNTHETIC_INPUT_CANARY' not in report.model_dump_json()
    assert replay_fixture[3].execute('SELECT COUNT(*) FROM replay_cases').fetchone()[0]==0


@pytest.mark.parametrize('path,read,write',[
    ('/work/repository/increment.py',True,True),('/usr/bin/python',True,False),
    ('/tmp/output',True,True),('/home/agent/cache',True,True),
    ('/control/auth/auth.json',False,False),('/control/evidence/log',False,False),
    ('/home/unrelated/file',False,False),('/host/source',False,False),
    ('/work/repository/../../control/auth',False,False),('relative',False,False),
    ('/work/repository-other/file',False,False),
])
def test_agent_read_write_policy(boundary,path,read,write):
    assert boundary.permits_agent_path(path)==read
    assert boundary.permits_agent_path(path,write=True)==write
