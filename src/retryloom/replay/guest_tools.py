"""Guest-only strengthening of the pinned Codex Linux bubblewrap path.

Install a small entry-point script on the guest controller's PATH as bwrap.
This is not a VM launcher, an authentication mechanism, or live authorization.
No command arguments, environment values, or credentials are logged.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import struct
import platform

from .auth import BoundaryConfigurationError

BWRAP = Path('/usr/bin/bwrap')
BWRAP_SHA256 = 'cd6b143283b464baf078ab09ca19dadc5bcc2423b833c4f9dd7e83f9ba1b640b'
CODEX = Path('/usr/bin/codex')
CODEX_SHA256 = '071cbe8d821cf1b02b6d8ba6c8b7991b228fcb8519dcb68a37d31222bb8cabe5'
TARGET = '/work/repository'
WRITABLE = ('/tmp', '/home/agent', TARGET)
READABLE = ('/usr', '/bin', '/lib', '/lib64', '/sbin', '/etc', *WRITABLE)
DENIED = ('/control', '/controller-only', '/inputs', '/root', '/work')
RUNTIME_ROOT = Path('/opt/agent-runtime')
RUNTIME_PATHS = ('/usr', '/bin', '/lib', '/lib64', '/sbin', '/etc')


def _reject() -> None:
    raise BoundaryConfigurationError('unsupported guest tool invocation')


def tool_configuration() -> str:
    """Supported Codex permission profile; root scaffold writes need hardening too."""
    entries = {':root': 'deny', ':minimal': 'read', **{p: 'read' for p in READABLE},
               **{p: 'deny' for p in DENIED}, **{p: 'write' for p in WRITABLE}}
    return ('check_for_update_on_startup = false\napproval_policy = "never"\n'
            'default_permissions = "retryloom_tools"\n'
            '[permissions.retryloom_tools.filesystem]\n' +
            ''.join(f'{json.dumps(k)} = {json.dumps(v)}\n' for k, v in entries.items()) +
            '[permissions.retryloom_tools.network]\nenabled = false\n')


def _under(path: str, roots: tuple[str, ...]) -> bool:
    if not path.startswith('/') or '\0' in path:
        return False
    value = PurePosixPath(path)
    return (str(value) == path and '..' not in value.parts and
            any(value.is_relative_to(PurePosixPath(root)) for root in roots))


def harden_argv(argv: tuple[str, ...]) -> tuple[str, ...]:
    """Reject unrecognized mount/namespace policy instead of forwarding blindly."""
    if (type(argv) is not tuple or not argv or
            any(type(a) is not str or '\0' in a for a in argv)):
        _reject()
    if argv in (('--version',), ('--help',)):
        return argv
    try:
        end = argv.index('--')
    except ValueError:
        _reject()
    policy = argv[:end]
    required = {'--as-pid-1', '--new-session', '--die-with-parent', '--unshare-user',
                '--unshare-pid', '--unshare-ipc', '--unshare-net'}
    if not required.issubset(policy):
        _reject()
    no_value = required
    one_value = {'--tmpfs', '--dev', '--proc', '--dir', '--remount-ro', '--perms',
                 '--cap-drop', '--argv0'}
    index = 0
    seen = set()
    while index < len(policy):
        flag = policy[index]
        count = 0 if flag in no_value else 1 if flag in one_value else 2 if flag in {'--bind', '--ro-bind'} else -1
        if count < 0 or index + count >= len(policy):
            _reject()
        values = policy[index+1:index+count+1]
        if flag in {'--bind', '--ro-bind'}:
            roots = WRITABLE if flag == '--bind' else READABLE
            if values[0] != values[1] or not _under(values[0], roots):
                _reject()
            seen.add((flag, values[0]))
        elif flag in {'--dev', '--proc'}:
            if values[0] != {'--dev': '/dev', '--proc': '/proc'}[flag]:
                _reject()
        elif flag in {'--tmpfs', '--dir', '--remount-ro'}:
            if values[0] != '/' and not _under(values[0], READABLE + DENIED):
                _reject()
        elif flag == '--perms' and values[0] not in {'000', '111', '555', '755'}:
            _reject()
        elif flag == '--cap-drop' and values[0] != 'ALL':
            _reject()
        elif flag == '--argv0' and values[0] != 'codex-linux-sandbox':
            _reject()
        index += count + 1
    if not all(('--bind', path) in seen for path in WRITABLE):
        _reject()
    if not any(policy[i:i+2] == ('--cap-drop', 'ALL') for i in range(len(policy)-1)):
        _reject()
    command = argv[end+1:]
    if (len(command) < 10 or command[:6] != (str(CODEX), '--sandbox-policy-cwd', TARGET,
            '--command-cwd', TARGET, '--permission-profile') or
            command[7:9] != ('--apply-seccomp-then-exec', '--')):
        _reject()
    try:
        for key in ('--sandbox-policy-cwd', '--command-cwd'):
            if command.count(key) != 1 or command[command.index(key)+1] != TARGET:
                _reject()
        if command.count('--permission-profile') != 1:
            _reject()
        profile = json.loads(command[command.index('--permission-profile')+1])
        expected = {p: 'read' for p in READABLE}
        expected.update({p: 'deny' for p in DENIED})
        expected.update({p: 'write' for p in WRITABLE})
        expected.update({':minimal': 'read', ':root': 'deny'})
        actual = {}
        for entry in profile['file_system']['entries']:
            path = entry['path']
            name = path['path'] if path['type'] == 'path' else ':' + path['value']['kind']
            if name in actual:
                _reject()
            actual[name] = entry['access']
        if (profile['type'] != 'managed' or profile['network'] != 'restricted' or
                profile['file_system']['type'] != 'restricted' or actual != expected or
                '--apply-seccomp-then-exec' not in command):
            _reject()
    except (KeyError, IndexError, TypeError, ValueError):
        _reject()
    mapped = list(policy)
    index = 0
    while index < len(mapped):
        flag = mapped[index]
        count = 0 if flag in no_value else 1 if flag in one_value else 2
        if flag == '--ro-bind' and _under(mapped[index+1], RUNTIME_PATHS):
            mapped[index+1] = str(RUNTIME_ROOT / mapped[index+1].lstrip('/'))
        index += count + 1
    return (*mapped, '--remount-ro', '/', '--remount-ro', '/proc', '--remount-ro', '/dev',
            '--disable-userns', *argv[end:])


def tool_environment() -> dict[str, str]:
    """No inherited host/controller auth, proxy, loader, or config environment."""
    result = {'HOME': '/home/agent', 'PATH': '/usr/bin:/bin', 'TMPDIR': '/tmp',
              'CODEX_SANDBOX_NETWORK_DISABLED': '1', 'LC_CTYPE': 'C.UTF-8',
              'PYTHONDONTWRITEBYTECODE': '1'}
    keys=('PYTHONHASHSEED','RETRYLOOM_RUN_SEED')
    values=tuple(os.environ.get(key) for key in keys)
    if values!=(None,None):
        if (any(type(v) is not str or not v.isascii() or not v.isdecimal() or not 0<=int(v)<=1000 for v in values)
                or values[0]!=values[1]):_reject()
        result.update(zip(keys,values))
    return result


def socket_filter() -> bytes:
    """ARM64 seccomp: tools cannot open IP, packet, or guest/host vsock channels.

    The controller may later have a narrowly scoped transport. A new network
    namespace alone must not be treated as proof that AF_VSOCK is inaccessible.
    """
    instructions = [(0x20, 0, 0, 4), (0x15, 1, 0, 0xc00000b7),
                    (0x06, 0, 0, 0x80000000), (0x20, 0, 0, 0),
                    (0x15, 1, 0, 198), (0x15, 0, 6, 199), (0x20, 0, 0, 16),
                    (0x15, 3, 0, 2), (0x15, 2, 0, 10), (0x15, 1, 0, 40),
                    (0x15, 0, 1, 17), (0x06, 0, 0, 0x00050001),
                    (0x06, 0, 0, 0x7fff0000)]
    return b''.join(struct.pack('<HBBI', *instruction) for instruction in instructions)


def _verified(path: Path, digest: str) -> None:
    if path.is_symlink() or not path.is_file():
        _reject()
    with path.open('rb') as stream:
        observed = hashlib.file_digest(stream, 'sha256').hexdigest()
    if observed != digest:
        _reject()


def close_inherited_descriptors(keep: tuple[int, ...] = ()) -> None:
    """No controller socket, auth/log file, or management FD reaches tools."""
    for name in os.listdir('/proc/self/fd'):
        if name.isdigit():
            fd = int(name)
            if fd > 2 and fd not in keep:
                try:
                    os.close(fd)
                except OSError as error:
                    if error.errno != 9:  # The listing FD is already closed.
                        raise


def main() -> int:
    try:
        if sys.platform != 'linux' or platform.machine() != 'aarch64':
            _reject()
        _verified(BWRAP, BWRAP_SHA256)
        args = harden_argv(tuple(sys.argv[1:]))
        keep = ()
        if args not in (('--version',), ('--help',)):
            _verified(CODEX, CODEX_SHA256)
            _verified(RUNTIME_ROOT/'usr/bin/codex', CODEX_SHA256)
            _verified(RUNTIME_ROOT/'usr/bin/bwrap', BWRAP_SHA256)
            import fcntl
            fd = os.memfd_create('retryloom-tool-filter', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            program = socket_filter()
            if os.write(fd, program) != len(program):
                _reject()
            os.lseek(fd, 0, os.SEEK_SET)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            os.set_inheritable(fd, True)
            keep = (fd,)
            index = args.index('--')
            args = (*args[:index], '--seccomp', str(fd), *args[index:])
        close_inherited_descriptors(keep)
        os.execve(str(BWRAP), [str(BWRAP), *args], tool_environment())
    except (OSError, ValueError):
        print('guest tool boundary rejected execution', file=sys.stderr)
        return 126
    return 126


if __name__ == '__main__':
    raise SystemExit(main())
