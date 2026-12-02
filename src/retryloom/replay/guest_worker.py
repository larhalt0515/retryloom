"""Guest controller primitives; no VM/login/provider startup at import time.

Workspace staging uses only a bounded reviewed job and a base-only Git bundle.
The managed runtime must independently enforce mounts, egress, approval and
process lifetime. These functions do not claim to supply those OS guarantees.
"""
from dataclasses import dataclass, asdict, replace
import base64
from pathlib import Path
import stat

from .auth import BoundaryConfigurationError, BoundaryUnavailableError
from .guest_job import decode_job, decode_files, workspace_files
from .guest_tools import CODEX, CODEX_SHA256, _verified, TARGET, tool_configuration
from .isolation import OwnedDirectory, git_command
from .subprocess import execute_process
from .redaction import redact_text, redact_value


def _reject():
    raise BoundaryConfigurationError('guest staging or execution rejected')

class _OutputPrivacyError(Exception):
    pass


@dataclass(frozen=True)
class StagedGuestWorkspace:
    repository: OwnedDirectory
    private: OwnedDirectory
    job: dict

    def cleanup(self) -> str | None:
        errors=[]
        for owned in (self.repository,self.private):
            try:
                error=owned.cleanup()
            except Exception:
                error='cleanup failed'
            if error:
                errors.append(error)
        return '; '.join(errors) or None

def _cleanup_owned(*owned) -> bool:
    incomplete = False
    for item in owned:
        if item is None:
            continue
        try:
            failed = item.cleanup() is not None
            incomplete = incomplete or failed
        except Exception:
            incomplete = True
    return incomplete


def stage_job(data: bytes, target: Path, controller_parent: Path) -> StagedGuestWorkspace:
    job=decode_job(data)
    if (not target.is_absolute() or target.name!='repository' or target.exists() or target.is_symlink()
            or not target.parent.is_dir() or target.parent.resolve()!=target.parent
            or not controller_parent.is_absolute() or not controller_parent.is_dir()
            or controller_parent.resolve()!=controller_parent
            or target.is_relative_to(controller_parent) or controller_parent.is_relative_to(target)
            or controller_parent.stat().st_mode & 0o077):_reject()
    source=Path(__file__).resolve().parents[3]
    if target.is_relative_to(source) or controller_parent.is_relative_to(source):_reject()
    private=OwnedDirectory.create(controller_parent)
    repository=None
    try:
        target.mkdir(mode=0o700)
        parent=target.parent.stat();info=target.lstat()
        repository=OwnedDirectory(target,parent.st_dev,parent.st_ino,info.st_dev,info.st_ino)
        home=private.path/'home';home.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(home),'PYTHONDONTWRITEBYTECODE':'1'}
        bundle=private.path/'base.bundle'
        with bundle.open('xb') as stream:stream.write(base64.b64decode(job['git_bundle'],validate=True))
        # Full pack verification and checkout happen via installed Git. No
        # host config, hooks, URLs or task-selected executable is consulted.
        git_command(target,env,'init','-q')
        git_command(target,env,'bundle','verify',str(bundle))
        git_command(target,env,'fetch','-q',str(bundle),'HEAD')
        git_command(target,env,'checkout','-q','--detach',job['base_commit'])
        if git_command(target,env,'rev-parse','HEAD')!=job['base_commit']:_reject()
        # No pointer to the controller's temporary bundle is agent-visible.
        (target/'.git/FETCH_HEAD').unlink(missing_ok=True)
        original=workspace_files(target)
        files=decode_files(job['files'])
        for name in original.keys()-files.keys():(target/name).unlink()
        for name,contents in files.items():
            path=target/name
            for ancestor in path.parents:
                if ancestor==target:break
                if ancestor.exists() and not ancestor.is_dir():_reject()
            if path.exists() and not path.is_file():_reject()
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('wb') as stream:stream.write(contents)
        bundle.unlink()
        return StagedGuestWorkspace(repository,private,job)
    except Exception as error:
        cleanup_incomplete = _cleanup_owned(repository, private)
        suffix = f' ({type(error).__name__}; cleanup incomplete)' if cleanup_incomplete else f' ({type(error).__name__})'
        raise BoundaryConfigurationError(f'guest workspace staging failed{suffix}') from None


def codex_command(model: str) -> list[str]:
    if type(model) is not str or not model or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-' for c in model):_reject()
    # The pinned exec help has -p for config-file profiles, not sandbox's -P.
    # Use default_permissions in reviewed config/CLI; do not combine it with
    # legacy --sandbox (which would override the hardened permission profile).
    return [str(CODEX),'exec','--json','--ephemeral','--color','never',
            '-c','default_permissions="retryloom_tools"','--model',model,'-C',TARGET,'-']


def controller_environment(*, code_home: Path, tool_bin: Path, tmp: Path, seed: int) -> dict[str,str]:
    if (str(code_home) not in {'/control/auth','/control/check-config'} or
            str(tool_bin)!='/control/tool-bin' or str(tmp)!='/control/runtime-tmp' or
            type(seed) is not int or not 0<=seed<=1000):_reject()
    return {'PATH':str(tool_bin)+':/usr/bin:/bin','HOME':'/control/runtime-home',
            'CODEX_HOME':str(code_home),'TMPDIR':str(tmp),
            'XDG_CONFIG_HOME':'/control/runtime-config','XDG_CACHE_HOME':'/control/runtime-cache',
            'XDG_DATA_HOME':'/control/runtime-data','XDG_STATE_HOME':'/control/runtime-state',
            'PYTHONDONTWRITEBYTECODE':'1','PYTHONHASHSEED':str(seed),
            'RETRYLOOM_RUN_SEED':str(seed)}


def execute_codex(staged: StagedGuestWorkspace, env: dict[str,str], *, execution_approved: bool = False):
    """No caller gets an implicit auth/host fallback or a guessed ready runtime.

    Only the explicitly managed guest controller may call with an approved live
    capability after the separate human gates. Availability is a normal safe
    failure; this function never logs in or reads credential contents.
    """
    if execution_approved is not True:
        raise BoundaryUnavailableError('guest provider execution is not approved')
    if staged.repository.path!=Path(TARGET):_reject()
    expected=controller_environment(code_home=Path('/control/auth'),tool_bin=Path('/control/tool-bin'),
        tmp=Path('/control/runtime-tmp'),seed=staged.job['seed'])
    # Transport/proxy is external and must be explicitly supplied/verified;
    # absence cannot fall back to a direct connection or host authentication.
    proxy={'HTTP_PROXY':'http://127.0.0.1:45730','HTTPS_PROXY':'http://127.0.0.1:45730',
           'http_proxy':'http://127.0.0.1:45730','https_proxy':'http://127.0.0.1:45730','NO_PROXY':''}
    if env!={**expected,**proxy}:_reject()
    auth=Path('/control/auth/auth.json')
    try:info=auth.lstat()
    except OSError:raise BoundaryUnavailableError('guest-native authentication unavailable') from None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_mode & 0o077):_reject()
    _verified(CODEX,CODEX_SHA256)
    prompt=staged.job['task']+('\n\n'+'\n\n'.join(staged.job['instructions']) if staged.job['instructions'] else '')
    return execute_process(codex_command(staged.job['model']),Path(TARGET),env,
                           staged.job['timeout_seconds'],input_text=prompt)


def execute_guest_check(staged: StagedGuestWorkspace, command: list[str]):
    if staged.repository.path!=Path(TARGET):_reject()
    if (type(command) is not list or not command or len(command)>32 or
            any(type(v) is not str or not v or '\0' in v or len(v)>4096 for v in command)):_reject()
    command=list(command)
    if command[0] in {'python','python3','python3.12'}:command[0]='/usr/bin/python3.12'
    if not command[0].startswith(('/usr/bin/','/work/repository/')) or '..' in Path(command[0]).parts:_reject()
    _verified(CODEX,CODEX_SHA256)
    config=Path('/control/check-config')
    config.mkdir(mode=0o700,exist_ok=True)
    if config.is_symlink() or (config/'auth.json').exists():_reject()
    (config/'config.toml').write_text(tool_configuration())
    env=controller_environment(code_home=config,tool_bin=Path('/control/tool-bin'),
        tmp=Path('/control/runtime-tmp'),seed=staged.job['seed'])
    return execute_process([str(CODEX),'sandbox','-P','retryloom_tools','-C',TARGET,'--',*command],
                           Path(TARGET),env,staged.job['timeout_seconds'])


def result_message(staged: StagedGuestWorkspace, process, job_sha256: str) -> dict:
    # No raw stdout/stderr is serialized before redaction. Task files with known
    # secret patterns are withheld rather than silently changing their contents.
    try:
        files=workspace_files(staged.repository.path)
        for data in decode_files(files).values():
            text=data.decode('utf-8')
            if redact_text(text)!=text:raise _OutputPrivacyError
    except _OutputPrivacyError:
        files={}
        process=replace(process,error='guest task output withheld by privacy policy')
    except UnicodeError:
        files={}
        process=replace(process,error='guest task output rejected: workspace encoding invalid')
    except BoundaryConfigurationError:
        files={}
        process=replace(process,error='guest task output rejected: workspace validation failed')
    return {'job_sha256':job_sha256,'process':redact_value(asdict(process)),'files':files}
