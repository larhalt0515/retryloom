"""Offline controller primitives. Git runs only in disposable test directories."""
import base64
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

import pytest

from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.fixture import prepare_test_b
from retryloom.replay.guest_job import encode_job, decode_files
from retryloom.replay.guest_worker import stage_job, codex_command, controller_environment, execute_codex, result_message, _cleanup_owned
from retryloom.replay.isolation import git_command
from retryloom.replay.subprocess import ProcessResult


@pytest.fixture
def job(tmp_path):
    original=prepare_test_b(tmp_path)
    private=tmp_path/'controller';private.mkdir(mode=0o700)
    bundle=private/'base.bundle'
    env={'PATH':'/usr/bin:/bin','HOME':str(private),'PYTHONDONTWRITEBYTECODE':'1'}
    git_command(original.repository,env,'bundle','create',str(bundle),'HEAD')
    raw=encode_job(original.repository,'synthetic task',[],source_checkout=Path(__file__).resolve().parents[1],
        base_commit=original.case.base_commit,git_bundle=bundle.read_bytes(),model='offline-model',
        timeout=30,seed=0,nonce='1'*32)
    bundle.unlink()
    work=tmp_path/'work';work.mkdir()
    yield original,raw,work/'repository',private,env
    assert original.cleanup() is None


def test_stage_real_bundle_exact_commit_and_cleanup(job):
    original,raw,target,private,env=job
    staged=stage_job(raw,target,private)
    try:
        assert git_command(target,env,'rev-parse','HEAD')==original.case.base_commit
        assert git_command(target,env,'status','--porcelain')==''
        assert git_command(target,env,'remote')==''
        assert (target/'increment.py').read_bytes()==(original.repository/'increment.py').read_bytes()
        assert not (staged.private.path/'base.bundle').exists()
        message=result_message(staged,ProcessResult(1,'Bearer SYNTHETIC_CANARY','',.1),hashlib.sha256(raw).hexdigest())
        assert 'CANARY' not in json.dumps(message) and message['process']['exit_code']==1
    finally:assert staged.cleanup() is None
    assert not target.exists() and list(private.iterdir())==[]

def test_staging_cleanup_attempts_all_owned_directories():
    calls=[]
    class First:
        def cleanup(self):
            calls.append('first')
            raise RuntimeError('synthetic cleanup failure')
    class Second:
        def cleanup(self):
            calls.append('second')
            return 'cleanup refused'
    assert _cleanup_owned(First(),Second()) is True
    assert calls==['first','second']


def test_corrupted_pack_fails_and_cleans_only_owned_state(job):
    _,raw,target,private,_=job
    message=json.loads(raw)
    pack=base64.b64decode(message['git_bundle'])
    message['git_bundle']=base64.b64encode(pack[:-3]).decode()
    with pytest.raises(BoundaryConfigurationError):stage_job(json.dumps(message).encode(),target,private)
    assert not target.exists() and list(private.iterdir())==[]


def test_existing_target_refused_without_modification(job):
    _,raw,target,private,_=job;target.mkdir();(target/'keep').write_text('keep')
    with pytest.raises(BoundaryConfigurationError):stage_job(raw,target,private)
    assert (target/'keep').read_text()=='keep' and list(private.iterdir())==[]


def test_secret_task_output_withheld_not_fabricated_success(job):
    _,raw,target,private,_=job;staged=stage_job(raw,target,private)
    try:
        (target/'unsafe.txt').write_text('password=SYNTHETIC_CANARY')
        message=result_message(staged,ProcessResult(0,'ordinary','',.1),hashlib.sha256(raw).hexdigest())
        assert 'unsafe.txt' not in message['files'] and 'CANARY' not in json.dumps(message)
        assert message['process']['exit_code']==0 and message['process']['error']
    finally:assert staged.cleanup() is None


def test_missing_live_approval_does_not_inspect_auth_or_spawn(job,monkeypatch):
    _,raw,target,private,_=job;staged=stage_job(raw,target,private)
    import retryloom.replay.guest_worker as module
    monkeypatch.setattr(module,'execute_process',lambda *a,**k:pytest.fail('no provider'))
    try:
        with pytest.raises(BoundaryUnavailableError):execute_codex(staged,{})
    finally:assert staged.cleanup() is None


def test_exec_uses_supported_config_not_legacy_sandbox():
    command=codex_command('offline-model')
    assert command[:2]==['/usr/bin/codex','exec'] and command[-1]=='-'
    assert '--ephemeral' in command and '--json' in command
    assert '--sandbox' not in command and '-P' not in command and '--dangerously-bypass-approvals-and-sandbox' not in command


def test_controller_environment_no_host_auth_or_proxy_inheritance(monkeypatch):
    monkeypatch.setenv('OPENAI_API_KEY','SYNTHETIC_CANARY');monkeypatch.setenv('HOME','host')
    env=controller_environment(code_home=Path('/control/check-config'),tool_bin=Path('/control/tool-bin'),tmp=Path('/control/runtime-tmp'),seed=2)
    assert env['PYTHONHASHSEED']==env['RETRYLOOM_RUN_SEED']=='2'
    assert env['HOME']=='/control/runtime-home' and 'CANARY' not in str(env) and 'HTTP_PROXY' not in env
    assert all(value.startswith('/control/runtime-') for name,value in env.items() if name.startswith('XDG_'))
    with pytest.raises(BoundaryConfigurationError):
        controller_environment(code_home=Path('/host/.codex'),tool_bin=Path('/control/tool-bin'),tmp=Path('/control/runtime-tmp'),seed=2)
