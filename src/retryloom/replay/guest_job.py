"""Bounded disposable-workspace messages, not a launcher or live authorization.

Only regular task files and a reviewed base-only Git bundle cross this interface.
Authentication, controller state, Git configuration/hooks/remotes never do.
The guest verifies the bundle and exact commit before starting work.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat

from .auth import BoundaryConfigurationError
from .redaction import redact_value, redact_text

MAX_FILES = 128
MAX_BYTES = 1024 * 1024
MAX_MESSAGE = 2 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 1800


def _reject():
    raise BoundaryConfigurationError('guest workspace message rejected')


def task_path(name: str) -> PurePosixPath:
    if (type(name) is not str or not name or name == '.' or len(name) > 240 or '\\' in name
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        _reject()
    path = PurePosixPath(name)
    if (path.is_absolute() or str(path) != name or '..' in path.parts or
            any(p in {'.git', '.codex', '.claude', '.retryloom', 'auth.json', '.env',
                      '.ssh', '.aws', '.DS_Store'} or p.startswith('.env.')
                for p in path.parts)):
        _reject()
    return path


def workspace_files(root: Path) -> dict[str, str]:
    if not root.is_absolute() or root.resolve() != root or not root.is_dir():
        _reject()
    result = {}
    total = 0
    for entry in sorted(root.rglob('*')):
        name = entry.relative_to(root).as_posix()
        # Do not transmit Git configuration, remote URLs, hooks or object store.
        if '.git' in entry.relative_to(root).parts:
            continue
        task_path(name)
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            _reject()
        total += info.st_size
        if total > MAX_BYTES or len(result) >= MAX_FILES:
            _reject()
        data = entry.read_bytes()
        if len(data) != info.st_size:
            _reject()
        try:text=data.decode('utf-8')
        except UnicodeError:_reject()
        if redact_text(text)!=text:_reject()
        result[name] = base64.b64encode(data).decode('ascii')
    return result


def decode_files(files: dict) -> dict[str, bytes]:
    if type(files) is not dict or len(files) > MAX_FILES:
        _reject()
    decoded = {}
    total = 0
    for name, value in files.items():
        path = task_path(name)
        if type(value) is not str:
            _reject()
        try:
            data = base64.b64decode(value, validate=True)
        except (ValueError, TypeError):
            _reject()
        total += len(data)
        if total > MAX_BYTES or any(str(parent) in files for parent in path.parents):
            _reject()
        decoded[name] = data
    return decoded


def encode_job(root: Path, task: str, instructions: list[str], *, source_checkout: Path,
               base_commit: str, git_bundle: bytes, model: str, timeout: int, seed: int, nonce: str) -> bytes:
    if (not source_checkout.is_absolute() or not source_checkout.is_dir() or
            source_checkout.resolve() != source_checkout or
            root.is_relative_to(source_checkout) or source_checkout.is_relative_to(root)):
        _reject()
    if (type(task) is not str or not task.strip() or len(task) > 16384 or
            type(instructions) is not list or len(instructions) > 8 or
            any(type(i) is not str or len(i) > 16384 for i in instructions) or
            type(base_commit) is not str or not re.fullmatch('[0-9a-f]{40}', base_commit) or
            type(model) is not str or not re.fullmatch('[a-zA-Z0-9._-]{1,80}', model) or
            type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS or
            type(seed) is not int or not 0 <= seed <= 1000 or
            type(nonce) is not str or not re.fullmatch('[0-9a-f]{32}', nonce)):
        _reject()
    files = workspace_files(root)
    bundle=validate_bundle(git_bundle,base_commit)
    if len(bundle)+sum(len(v) for v in decode_files(files).values())>MAX_BYTES:_reject()
    message = dict(version=1, task=task, instructions=instructions, base_commit=base_commit,
                   git_bundle=base64.b64encode(bundle).decode('ascii'),model=model,
                   timeout_seconds=timeout, seed=seed, nonce=nonce, files=files)
    encoded = json.dumps(message, sort_keys=True, separators=(',', ':')).encode()
    if len(encoded) > MAX_MESSAGE:
        _reject()
    return encoded


def decode_job(data: bytes) -> dict:
    if type(data) is not bytes or len(data) > MAX_MESSAGE:
        _reject()
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                _reject()
            result[key] = value
        return result
    try:
        message = json.loads(data, object_pairs_hook=pairs)
    except (ValueError, UnicodeError, RecursionError):
        _reject()
    expected = {'version', 'task', 'instructions', 'base_commit', 'git_bundle', 'model',
                'timeout_seconds', 'seed', 'nonce', 'files'}
    if type(message) is not dict or set(message) != expected or type(message['version']) is not int or message['version'] != 1:
        _reject()
    # Reuse scalar validation without any credential, filesystem or launch access.
    for key, pattern in [('base_commit', '[0-9a-f]{40}'), ('nonce', '[0-9a-f]{32}'),
                         ('model', '[a-zA-Z0-9._-]{1,80}')]:
        if type(message[key]) is not str or not re.fullmatch(pattern, message[key]):
            _reject()
    if (type(message['timeout_seconds']) is not int or not 1 <= message['timeout_seconds'] <= MAX_TIMEOUT_SECONDS or
            type(message['seed']) is not int or not 0 <= message['seed'] <= 1000 or
            type(message['task']) is not str or not message['task'].strip() or len(message['task']) > 16384 or
            type(message['instructions']) is not list or len(message['instructions']) > 8 or
            any(type(i) is not str or len(i) > 16384 for i in message['instructions'])):
        _reject()
    files=decode_files(message['files'])
    try:bundle=base64.b64decode(message['git_bundle'],validate=True)
    except (ValueError,TypeError):_reject()
    validate_bundle(bundle,message['base_commit'])
    if len(bundle)+sum(map(len,files.values()))>MAX_BYTES:_reject()
    return message


def validate_bundle(data: bytes, commit: str) -> bytes:
    # Framing/provenance only. The guest must also run Git's pack verification
    # and check the cloned HEAD before execution; this is not pack validation.
    if type(data) is not bytes or not 0<len(data)<=MAX_BYTES:_reject()
    header,separator,pack=data.partition(b'\n\n')
    if (not separator or header!=b'# v2 git bundle\n'+commit.encode()+b' HEAD' or
            not pack.startswith(b'PACK')):_reject()
    return data


def safe_job_metadata(data: bytes) -> dict:
    message = decode_job(data)
    # Deliberately omit prompt, file data, paths and environment values.
    return redact_value({'job_sha256': hashlib.sha256(data).hexdigest(),
                         'file_count': len(message['files']),
                         'base_commit': message['base_commit'],
                         'model': message['model'], 'seed': message['seed']})
