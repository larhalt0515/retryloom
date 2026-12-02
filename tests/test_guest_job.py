"""Offline message tests. No runtime, authentication or provider call."""
import base64
import json

import pytest

from retryloom.replay.auth import BoundaryConfigurationError
from retryloom.replay.guest_job import (MAX_TIMEOUT_SECONDS, encode_job, decode_job, decode_files,
                                       safe_job_metadata, workspace_files, task_path)


def encoded(tmp_path, timeout=30):
    root = tmp_path/'repository'; root.mkdir()
    source = tmp_path/'source'; source.mkdir()
    (root/'increment.py').write_text('def add_one(n): return n\n')
    (root/'.git').mkdir(); (root/'.git/config').write_text('private remote ignored')
    return encode_job(root, 'Fix add_one.', [], source_checkout=source,
                      base_commit='1'*40, git_bundle=b'# v2 git bundle\n'+b'1'*40+b' HEAD\n\nPACKfake', model='offline-model', timeout=timeout,
                      seed=0, nonce='2'*32)


def test_regular_workspace_only_and_no_git_or_host_state(tmp_path):
    data = encoded(tmp_path); job = decode_job(data)
    assert set(job['files']) == {'increment.py'}
    assert set(decode_files(job['files'])) == {'increment.py'}
    assert b'private remote' not in data and b'HOME' not in data
    assert str(tmp_path) not in data.decode()
    metadata = safe_job_metadata(data)
    assert 'task' not in metadata and 'files' not in metadata


@pytest.mark.parametrize('name', ['../escape', '/etc/shadow', '.git/config', '.codex/auth.json',
    'auth.json', '.env', '.env.local', '.retryloom/state.db', '.ssh/id_rsa', '.',
    'a//b', 'a/../b', 'a\\b', 'secret\0file', 'file\nname'])
def test_forbidden_paths_not_accepted(name):
    with pytest.raises(BoundaryConfigurationError): task_path(name)


def test_source_export_rejected(tmp_path):
    root = tmp_path/'source'; root.mkdir()
    with pytest.raises(BoundaryConfigurationError):
        encode_job(root, 'task', [], source_checkout=root, base_commit='1'*40,
                   git_bundle=b'', model='offline-model', timeout=1, seed=0, nonce='2'*32)


def test_guest_timeout_matches_replay_default(tmp_path):
    data=encoded(tmp_path,MAX_TIMEOUT_SECONDS)
    assert decode_job(data)['timeout_seconds']==1800
    too_high=tmp_path/'too-high'; too_high.mkdir()
    with pytest.raises(BoundaryConfigurationError):
        encoded(too_high,MAX_TIMEOUT_SECONDS+1)


@pytest.mark.parametrize('kind', ['symlink', 'hardlink', 'fifo', 'credential'])
def test_unsafe_files_rejected_without_reading(tmp_path, kind):
    import os
    root=tmp_path/'repository';root.mkdir();file=root/'file'
    if kind=='symlink': file.symlink_to(tmp_path/'missing')
    elif kind=='hardlink':
        other=tmp_path/'outside';other.write_text('synthetic');os.link(other,file)
    elif kind=='fifo': os.mkfifo(file)
    else: (root/'auth.json').write_text('SYNTHETIC_CANARY')
    with pytest.raises(BoundaryConfigurationError) as error: workspace_files(root)
    assert 'CANARY' not in str(error.value)


@pytest.mark.parametrize('field,value', [('version', True), ('timeout_seconds', True),
    ('seed', -1), ('nonce', 'untrusted'), ('base_commit', 'main'), ('model', 'model\nsecret'),
    ('task', ''), ('instructions', ['x'*16385]), ('files', {'a': 'not base64'})])
def test_malformed_job_rejected(tmp_path, field, value):
    job=json.loads(encoded(tmp_path));job[field]=value
    with pytest.raises(BoundaryConfigurationError): decode_job(json.dumps(job).encode())


def test_extra_and_duplicate_keys_rejected(tmp_path):
    job=json.loads(encoded(tmp_path));job['HOME']='SYNTHETIC_CANARY'
    with pytest.raises(BoundaryConfigurationError):decode_job(json.dumps(job).encode())
    with pytest.raises(BoundaryConfigurationError):decode_job(b'{"version":1,"version":1}')


def test_conflicting_file_tree_rejected():
    with pytest.raises(BoundaryConfigurationError):
        decode_files({'a':base64.b64encode(b'x').decode(),'a/b':base64.b64encode(b'x').decode()})


def test_size_limit_rejected(tmp_path):
    root=tmp_path/'repository';root.mkdir();(root/'big').write_bytes(b'x'*(1024*1024+1))
    with pytest.raises(BoundaryConfigurationError):workspace_files(root)


def test_message_decode_never_starts_process(monkeypatch,tmp_path):
    import subprocess
    monkeypatch.setattr(subprocess,'Popen',lambda *a,**k:pytest.fail('no execution'))
    assert decode_job(encoded(tmp_path))['model']=='offline-model'


def test_known_secret_task_file_refused_before_serialization(tmp_path):
    root=tmp_path/'repository';root.mkdir();(root/'ordinary.txt').write_text('password=SYNTHETIC_CANARY')
    with pytest.raises(BoundaryConfigurationError) as error:workspace_files(root)
    assert 'CANARY' not in str(error.value)


def test_binary_task_file_rejected_by_utf8_only_fixture_contract(tmp_path):
    root=tmp_path/'repository';root.mkdir();(root/'binary').write_bytes(b'\xff\xfe')
    with pytest.raises(BoundaryConfigurationError):workspace_files(root)
