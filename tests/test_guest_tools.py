"""Offline helper checks, never authenticated Codex E2E evidence."""
import copy
import json
import os
from pathlib import Path
import tomllib
import struct

import pytest

from retryloom.replay.auth import BoundaryConfigurationError
from retryloom.replay.guest_tools import (harden_argv, tool_configuration, tool_environment,
                                         READABLE, WRITABLE, DENIED, _verified)


def invocation():
    config = tomllib.loads(tool_configuration())
    rules = config['permissions']['retryloom_tools']['filesystem']
    entries = [{'path': {'type': 'special', 'value': {'kind': p[1:]}} if p.startswith(':')
                else {'type': 'path', 'path': p}, 'access': access} for p, access in rules.items()]
    profile = {'type': 'managed', 'file_system': {'type': 'restricted', 'entries': entries},
               'network': 'restricted'}
    args = ['--as-pid-1', '--new-session', '--die-with-parent', '--tmpfs', '/', '--dev', '/dev']
    for path in READABLE:
        args += ['--ro-bind', path, path]
    for path in WRITABLE:
        args += ['--bind', path, path]
    args += ['--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-net',
             '--proc', '/proc', '--cap-drop', 'ALL', '--argv0', 'codex-linux-sandbox', '--',
             '/usr/bin/codex', '--sandbox-policy-cwd', '/work/repository', '--command-cwd',
             '/work/repository', '--permission-profile', json.dumps(profile),
             '--apply-seccomp-then-exec', '--', '/usr/bin/python3', '-B', '-c', 'print(1)']
    return args


def test_profile_denies_scaffolds_and_controller_without_network():
    config = tomllib.loads(tool_configuration())
    profile = config['permissions']['retryloom_tools']
    assert profile['network'] == {'enabled': False}
    rules = profile['filesystem']
    assert rules[':root'] == 'deny'
    assert all(rules[p] == 'deny' for p in DENIED)
    assert {p for p, access in rules.items() if access == 'write'} == set(WRITABLE)
    assert 'sandbox_mode' not in config


def test_codex_plan_is_strengthened_without_changing_command():
    original = tuple(invocation())
    result = harden_argv(original)
    split = original.index('--')
    for i in range(split-2):
        if original[i] == '--ro-bind' and original[i+1].startswith(('/usr', '/bin', '/lib', '/sbin', '/etc')):
            assert result[i+1] == '/opt/agent-runtime' + original[i+1]
            assert result[i+2] == original[i+2]
    assert result[split+7:] == original[split:]
    assert result[split:split+7] == ('--remount-ro', '/', '--remount-ro', '/proc',
                                    '--remount-ro', '/dev', '--disable-userns')


def test_capability_drop_is_required():
    args = invocation(); i = args.index('--cap-drop'); del args[i:i+2]
    with pytest.raises(BoundaryConfigurationError):
        harden_argv(tuple(args))


@pytest.mark.parametrize('args', [('--version',), ('--help',)])
def test_metadata_discovery_is_supported(args):
    assert harden_argv(args) == args


@pytest.mark.parametrize('missing', ['--unshare-user', '--unshare-pid', '--unshare-net',
                                    '--die-with-parent', '--new-session'])
def test_missing_containment_flag_rejected(missing):
    args = invocation(); args.remove(missing)
    with pytest.raises(BoundaryConfigurationError):
        harden_argv(tuple(args))


@pytest.mark.parametrize('flag', ['--share-net', '--setenv', '--ro-bind-try', '--bind-try'])
def test_unknown_options_fail_closed(flag):
    args = invocation(); args.insert(0, flag)
    with pytest.raises(BoundaryConfigurationError):
        harden_argv(tuple(args))


@pytest.mark.parametrize('path', ['/control/auth', '/outside', '/work', '/tmp/../control', '/Users'])
def test_forbidden_write_mount_rejected(path):
    args = invocation(); args[0:0] = ['--bind', path, path]
    with pytest.raises(BoundaryConfigurationError):
        harden_argv(tuple(args))


def test_mount_alias_and_helper_override_rejected():
    for extra in [['--ro-bind', '/usr', '/control/auth'], ['--cap-drop', 'CHOWN']]:
        args = invocation(); args[0:0] = extra
        with pytest.raises(BoundaryConfigurationError):
            harden_argv(tuple(args))
    args = invocation(); args.insert(args.index('--apply-seccomp-then-exec'), '--allow-network')
    with pytest.raises(BoundaryConfigurationError):
        harden_argv(tuple(args))


@pytest.mark.parametrize('mutation', ['network', 'write', 'deny', 'duplicate'])
def test_modified_profile_rejected(mutation):
    args = invocation(); i = args.index('--permission-profile')+1; profile = json.loads(args[i])
    if mutation == 'network':
        profile['network'] = 'enabled'
    elif mutation == 'write':
        profile['file_system']['entries'].append({'path': {'type': 'path', 'path': '/outside'}, 'access': 'write'})
    elif mutation == 'deny':
        profile['file_system']['entries'] = [e for e in profile['file_system']['entries']
                                           if e['path'].get('path') != '/control']
    else:
        profile['file_system']['entries'].append(copy.deepcopy(profile['file_system']['entries'][0]))
    args[i] = json.dumps(profile)
    with pytest.raises(BoundaryConfigurationError):
        harden_argv(tuple(args))


def test_environment_has_no_auth_proxy_or_loader_fallback(monkeypatch):
    monkeypatch.delenv('PYTHONHASHSEED', raising=False)
    monkeypatch.delenv('RETRYLOOM_RUN_SEED', raising=False)
    monkeypatch.setenv('OPENAI_API_KEY', 'SYNTHETIC_SECRET_CANARY')
    monkeypatch.setenv('CODEX_HOME', '/host/credentials')
    env = tool_environment()
    assert set(env) == {'HOME', 'PATH', 'TMPDIR', 'CODEX_SANDBOX_NETWORK_DISABLED', 'LC_CTYPE', 'PYTHONDONTWRITEBYTECODE'}
    assert env['HOME'] == '/home/agent'
    assert 'CANARY' not in json.dumps(env) and 'CODEX_HOME' not in env


def test_paired_seed_retained_without_other_environment(monkeypatch):
    monkeypatch.setenv('PYTHONHASHSEED','2');monkeypatch.setenv('RETRYLOOM_RUN_SEED','2')
    monkeypatch.setenv('OPENAI_API_KEY','SYNTHETIC_CANARY')
    env=tool_environment()
    assert env['PYTHONHASHSEED']==env['RETRYLOOM_RUN_SEED']=='2'
    assert 'CANARY' not in str(env)


@pytest.mark.parametrize('seed,paired',[('random','random'),('1','2'),('-1','-1'),
                                     ('1001','1001'),('١','١'),('0',None)])
def test_invalid_or_unpaired_seed_fails_closed(monkeypatch,seed,paired):
    monkeypatch.setenv('PYTHONHASHSEED',seed)
    if paired is None:monkeypatch.delenv('RETRYLOOM_RUN_SEED',raising=False)
    else:monkeypatch.setenv('RETRYLOOM_RUN_SEED',paired)
    with pytest.raises(BoundaryConfigurationError):tool_environment()


def test_binary_integrity_refuses_missing_symlink_or_wrong_hash(tmp_path):
    path = tmp_path/'binary'; path.write_bytes(b'synthetic')
    for candidate in [path, tmp_path/'missing']:
        with pytest.raises(BoundaryConfigurationError):
            _verified(candidate, '0'*64)
    link = tmp_path/'link'; link.symlink_to(path)
    with pytest.raises(BoundaryConfigurationError):
        _verified(link, '0'*64)


def test_rejection_never_echoes_untrusted_arguments(capsys, monkeypatch):
    from retryloom.replay import guest_tools
    monkeypatch.setattr(guest_tools.sys, 'argv', ['bwrap', 'SYNTHETIC_SECRET_CANARY'])
    monkeypatch.setattr(guest_tools.sys, 'platform', 'linux')
    monkeypatch.setattr(guest_tools, '_verified', lambda *a: None)
    monkeypatch.setattr(guest_tools.os, 'execve', lambda *a: pytest.fail('spawn forbidden'))
    assert guest_tools.main() == 126
    out = capsys.readouterr()
    assert 'CANARY' not in out.err and not out.out


@pytest.mark.parametrize('syscall', [198, 199])
@pytest.mark.parametrize('family', [2, 10, 17, 40])
def test_socket_filter_denies_tool_network_and_host_transport(syscall, family):
    assert filter_result(0xc00000b7, syscall, family) == 0x00050001


def filter_result(arch, syscall, family):
    from retryloom.replay.guest_tools import socket_filter
    instructions = list(struct.iter_unpack('<HBBI', socket_filter()))
    data = {4: arch, 0: syscall, 16: family}
    pc = accumulator = 0
    for _ in range(30):
        opcode, yes, no, value = instructions[pc]
        if opcode == 0x20:
            accumulator = data[value]; pc += 1
        elif opcode == 0x15:
            pc += 1 + (yes if accumulator == value else no)
        elif opcode == 0x06:
            return value
        else:
            pytest.fail('unexpected seccomp opcode')
    pytest.fail('seccomp filter did not terminate')


def test_socket_filter_allows_local_runtime_and_rejects_other_architecture():
    assert filter_result(0xc00000b7, 198, 1) == 0x7fff0000
    assert filter_result(0xc00000b7, 63, 40) == 0x7fff0000
    assert filter_result(0xc000003e, 198, 1) == 0x80000000


def test_inherited_controller_descriptors_are_closed(monkeypatch):
    from retryloom.replay import guest_tools
    closed = []
    monkeypatch.setattr(guest_tools.os, 'listdir', lambda path: ['0', '1', '2', '3', '4', '5'])
    monkeypatch.setattr(guest_tools.os, 'close', closed.append)
    guest_tools.close_inherited_descriptors((4,))
    assert closed == [3, 5]
