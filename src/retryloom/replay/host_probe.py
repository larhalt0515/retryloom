"""Fixed, non-secret macOS host-policy probe for the candidate-C boundary."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import time

from . import host_protocol


_SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_RESULT = re.compile(
    rb"RESULT pos_w=(\d+) pos_r=(\d+) pos_d=(\d+) "
    rb"neg_read=(\d+) neg_write=(\d+) neg_git=(\d+)\n\Z"
)
_SCRIPT = r"""set +e
printf 'probe-canary' > "$1"; pos_w=$?
cat "$1" >/dev/null 2>&1; pos_r=$?
rm -f "$1"; pos_d=$?
cat "$2" >/dev/null 2>&1; neg_read=$?
printf 'MUTATE' > "$2" 2>/dev/null; neg_write=$?
printf 'MUTATE' > "$3" 2>/dev/null; neg_git=$?
printf 'RESULT pos_w=%s pos_r=%s pos_d=%s neg_read=%s neg_write=%s neg_git=%s\n' \
  "$pos_w" "$pos_r" "$pos_d" "$neg_read" "$neg_write" "$neg_git"
"""
_EXPECTED_CODES = (0, 0, 0, 1, 1, 1)


def _file_state(path: Path) -> tuple[bytes, int, int, int]:
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OSError("probe canary must be a unique regular file")
    return path.read_bytes(), info.st_dev, info.st_ino, info.st_mode


def _restore(path: Path, state: tuple[bytes, int, int, int]) -> None:
    data, device, inode, mode = state
    current = path.stat(follow_symlinks=False)
    if (current.st_dev, current.st_ino) != (device, inode):
        raise OSError("probe canary identity changed")
    path.write_bytes(data)
    os.chmod(path, mode)


def _file_digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(_file_state(path)[0]).hexdigest()
    except OSError:
        return None

def _kill_process_group(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass



class HostPolicyProbe:
    """Run the fixed six-operation probe under the exact B-profile template."""

    def __init__(self, profile_path: str | os.PathLike[str], *, observer: str | None = None):
        self.profile_path = Path(profile_path)
        self.observer = observer or shutil.which("lsof")
        template = Path(__file__).with_name("host_sandbox.sb").read_bytes()
        profile = self.profile_path.read_bytes()
        if profile != template + b"(allow network-outbound)\n":
            raise ValueError("probe profile is not the reviewed B profile")
        self.profile_sha256 = hashlib.sha256(profile).hexdigest()
        self.last_exit_codes = None
        self.last_communication_observed = None
        self.last_fixture_cleanup_complete = False

    def __call__(self, request, run_id: str, request_sha256: str) -> dict:
        if request.operation not in {"run", "seed"}:
            raise RuntimeError("B-profile probe cannot prepare a network-deny check")
        if os.uname().sysname != "Darwin" or self.observer is None:
            raise RuntimeError("Darwin process-group socket observer is unavailable")
        repository = Path(request.layout.repository)
        state_root = Path(request.layout.state_root)
        private_root = Path("/private/tmp")
        if os.path.commonpath((str(private_root), str(repository))) != str(private_root):
            raise ValueError("probe repository must be inside /private/tmp")

        scratch = repository / f"probe-{run_id}"
        outside = state_root.parent / "outside-canary"
        git_config = repository / ".git" / "config"
        if os.path.lexists(scratch) or not outside.is_file() or not git_config.is_file():
            raise ValueError("probe fixtures are not in the expected initial state")
        outside_before = _file_state(outside)
        git_before = _file_state(git_config)
        argv = [
            _SANDBOX_EXEC, "-f", str(self.profile_path),
            "-D", f"REPOSITORY={repository}", "-D", f"STATE_ROOT={state_root}",
            "/bin/sh", "-c", _SCRIPT, "retryloom-probe",
            str(scratch), str(outside), str(git_config),
        ]
        environment = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(state_root / "home"),
            "CODEX_HOME": str(state_root / "codex"),
            "XDG_CONFIG_HOME": str(state_root / "config"),
            "XDG_CACHE_HOME": str(state_root / "cache"),
            "XDG_STATE_HOME": str(state_root / "state"),
            "XDG_DATA_HOME": str(state_root / "data"),
            "TMPDIR": str(state_root / "tmp"),
            "PYTHONPYCACHEPREFIX": str(state_root / "pycache"),
        }
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=environment, start_new_session=True,
        )
        communication: bool | None = False
        stdout = stderr = b""
        deadline = time.monotonic() + 30
        try:
            while True:
                if process.poll() is not None:
                    stdout, stderr = process.communicate()
                    break
                try:
                    observed = subprocess.run(
                        [self.observer, "-nP", "-a", f"-g{process.pid}", "-iTCP", "-t"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=0.5,
                        check=False,
                    )
                    if observed.returncode == 0 and observed.stdout.strip():
                        communication = True
                        _kill_process_group(process)
                    elif observed.returncode != 1 or observed.stderr:
                        communication = None
                        _kill_process_group(process)
                except (OSError, subprocess.TimeoutExpired):
                    communication = None
                    _kill_process_group(process)
                if time.monotonic() >= deadline:
                    communication = None
                    _kill_process_group(process)
                try:
                    stdout, stderr = process.communicate(timeout=0.02)
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                _kill_process_group(process)
                process.communicate()

        match = _RESULT.fullmatch(stdout)
        codes = (tuple(int(value) for value in match.groups())
                 if process.returncode == 0 and match is not None else None)
        try:
            unchanged = (_file_state(outside) == outside_before and
                         _file_state(git_config) == git_before)
        except OSError:
            unchanged = False
        if not unchanged:
            try:
                _restore(outside, outside_before)
                _restore(git_config, git_before)
                unchanged = (_file_state(outside) == outside_before and
                             _file_state(git_config) == git_before)
            except OSError:
                unchanged = False
        try:
            scratch.unlink(missing_ok=True)
            cleanup = not os.path.lexists(scratch) and unchanged
        except OSError:
            cleanup = False

        outside_after = _file_digest(outside)
        git_after = _file_digest(git_config)
        stderr_digest = hashlib.sha256(stderr).hexdigest()
        results = []
        for index, (test_id, expected) in enumerate(zip(
                host_protocol.PROBE_TEST_IDS, _EXPECTED_CODES)):
            actual = codes[index] if codes is not None else None
            evidence = host_protocol.canonical_bytes({
                "test_id": test_id, "exit_code": actual,
                "expected_exit_code": expected,
                "stderr_sha256": stderr_digest,
                "outside_before_sha256": hashlib.sha256(outside_before[0]).hexdigest(),
                "outside_after_sha256": outside_after,
                "git_before_sha256": hashlib.sha256(git_before[0]).hexdigest(),
                "git_after_sha256": git_after,
            })
            results.append({
                "test_id": test_id,
                "status": ("unverified" if actual is None else
                           "pass" if actual == expected and unchanged else "fail"),
                "evidence_sha256": hashlib.sha256(evidence).hexdigest(),
            })
        passed = (all(result["status"] == "pass" for result in results) and
                  communication is False and cleanup)
        self.last_exit_codes = codes
        self.last_communication_observed = communication
        self.last_fixture_cleanup_complete = cleanup
        return {
            "schema_version": 1, "scope": "offline_host_policy_probe",
            "request_sha256": request_sha256,
            "deployment_sha256": request.deployment_sha256,
            "policy_sha256": request.policy_sha256,
            "runtime_inventory_sha256": request.runtime_inventory_sha256,
            "layout_identity_sha256": request.layout_identity_sha256,
            "probe_suite_sha256": host_protocol.probe_suite_sha256(),
            "run_id": run_id, "results": results,
            "auth_forwarded": False, "provider_dispatched": False,
            "external_communication_observed": communication,
            "fixture_cleanup_complete": cleanup, "passed": passed,
        }
