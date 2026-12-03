"""Minimal Codex CLI runner with explicit environment and bounded execution."""
import hashlib
from pathlib import Path
from typing import Protocol

from .auth import AUTH_ENVIRONMENT_MARKER, BoundaryConfigurationError, CodexAuthBoundary
from .host_policy import ExecutionLayout, HostPolicyError, approved_execution_environment
from .guest_transport import ManagedGuestTransport
from .isolation import git_command
from .models import CheckResult, ReplayCheck, RunResult
from .redaction import redact_text
from .runtime import LinuxGuestBoundary
from .subprocess import execute_process


class AgentRunner(Protocol):
    def run(self, task: str, cwd: Path, instructions: list[str], timeout_seconds: int,
            env: dict[str, str]) -> RunResult: ...


class CodexRunner:
    """Minimal Codex CLI runner with explicit environment and bounded execution."""
    agent = "codex"

    def __init__(
        self,
        executable: str = "codex",
        model: str | None = None,
        agent_version: str | None = None,
        boundary: CodexAuthBoundary | LinuxGuestBoundary | None = None,
        guest_transport: ManagedGuestTransport | None = None,
        host_auth_environment: bool = False,
        execution_layout: ExecutionLayout | None = None,
    ):
        self.boundary = boundary
        self.guest_transport = guest_transport
        self.execution_layout = execution_layout
        self.host_auth_environment = bool(host_auth_environment)
        guest_version_missing = False
        if type(boundary) is LinuxGuestBoundary:
            if model is None:
                model = boundary.model
            if agent_version is None:
                agent_version = boundary.codex_version
                guest_version_missing = True
        self.executable = executable
        self.model = model
        self.agent_version = agent_version
        if guest_version_missing:
            self.agent_version_source = "guest_boundary"
        elif agent_version is not None:
            self.agent_version_source = "caller_attested"
        else:
            self.agent_version_source = None
        self.model_settings: dict = {}

    @property
    def requires_guest_checks(self) -> bool:
        return type(self.boundary) is LinuxGuestBoundary

    @property
    def execution_configuration(self) -> dict:
        if type(self.guest_transport) is not ManagedGuestTransport:
            return {"guest_transport": "unavailable"}
        return {
            **self.guest_transport.safe_metadata(),
            "endpoint_binding_sha256": hashlib.sha256(
                str(self.guest_transport.endpoint).encode()
            ).hexdigest(),
        }
    def _execution_environment(self, cwd: Path, env: dict[str, str]) -> dict[str, str]:
        if type(self.boundary) is LinuxGuestBoundary:
            # Only local Git's executable path and paired seed are needed on host.
            return {key: env[key] for key in ("PATH", "RETRYLOOM_RUN_SEED")
                    if type(env.get(key)) is str}
        layout = self.execution_layout or ExecutionLayout.measured_run(cwd)
        if layout.kind != "measured_run":
            raise BoundaryConfigurationError("runner requires a measured-run layout")
        if self.host_auth_environment:
            if AUTH_ENVIRONMENT_MARKER not in env:
                raise BoundaryConfigurationError("host authentication environment was not provided")
            return self._approved_environment(cwd, env, layout)
        spawn_env = dict(env)
        spawn_env.pop(AUTH_ENVIRONMENT_MARKER, None)
        return self._approved_environment(cwd, spawn_env, layout)

    def _approved_environment(self, cwd: Path, env: dict[str, str],
                              layout: ExecutionLayout) -> dict[str, str]:
        try:
            return approved_execution_environment(cwd, env, layout=layout)
        except HostPolicyError as error:
            raise BoundaryConfigurationError(str(error)) from None


    def boundary_metadata(self) -> dict:
        if type(self.boundary) not in (CodexAuthBoundary, LinuxGuestBoundary):
            return {"execution_ready": False, "validation_scope": "boundary_missing_or_invalid"}
        return self.boundary.safe_metadata()

    def validate_configuration(self) -> None:
        if self.model_settings:
            raise ValueError("CodexRunner does not support nonempty model_settings")
        if (self.host_auth_environment and
                type(self.boundary) is LinuxGuestBoundary):
            raise BoundaryConfigurationError("host authentication is unavailable in the managed guest")
        if type(self.boundary) not in (CodexAuthBoundary, LinuxGuestBoundary):
            raise BoundaryConfigurationError("Codex execution requires a valid external boundary descriptor")
        if type(self.boundary) is LinuxGuestBoundary:
            self.boundary.validate()
            if self.model != self.boundary.model or self.agent_version != self.boundary.codex_version:
                raise BoundaryConfigurationError("runner identity differs from guest boundary")
            if (type(self.guest_transport) is not ManagedGuestTransport or
                    self.guest_transport.boundary != self.boundary):
                self.boundary.require_execution_ready()
            self.guest_transport.require_ready()
            return
        # Revalidate even if callers circumvented dataclass immutability.
        checked = CodexAuthBoundary.from_mapping({
            name: getattr(self.boundary, name)
            for name in self.boundary.__dataclass_fields__
        })
        if self.model != checked.model or self.agent_version != checked.codex_version:
            raise BoundaryConfigurationError("runner identity differs from external boundary descriptor")
        if type(self.boundary) is CodexAuthBoundary:
            checked.require_execution_ready()

    def run(
        self,
        task: str,
        cwd: Path,
        instructions: list[str],
        timeout_seconds: int,
        env: dict[str, str],
    ) -> RunResult:
        self.validate_configuration()
        env = self._execution_environment(cwd, env)
        if type(self.boundary) is LinuxGuestBoundary:
            result = self.guest_transport.execute(
                "run",
                cwd=cwd,
                task=task,
                instructions=instructions,
                commit=git_command(cwd, env, "rev-parse", "HEAD"),
                seed=int(env["RETRYLOOM_RUN_SEED"]),
                timeout=timeout_seconds,
            )
        else:
            command = [
                self.executable,
                "exec",
                "--json",
                "--ephemeral",
                "--sandbox",
                "workspace-write",
            ]
            if self.model:
                command.extend(["--model", self.model])
            command.append("-")
            prompt = task + ("\n\n" + "\n\n".join(instructions) if instructions else "")
            result = execute_process(command, cwd, env, timeout_seconds, input_text=prompt)
        # Exec JSON events are retained locally; no usage semantics are guessed.
        return RunResult(
            success=result.success and not result.output_truncated and not result.cleanup_error,
            exit_code=result.exit_code,
            elapsed_seconds=result.elapsed_seconds,
            stdout=redact_text(result.stdout),
            stderr=redact_text(result.stderr),
            timed_out=result.timed_out,
            cleanup_error=redact_text(result.cleanup_error) if result.cleanup_error else None,
            model=self.model,
            agent=self.agent,
            agent_version=self.agent_version,
            agent_error=redact_text(result.error) if result.error else None,
            output_truncated=result.output_truncated,
            efficiency_usable=result.success and not result.output_truncated and not result.cleanup_error,
        )

    def run_check(
        self,
        check: ReplayCheck,
        cwd: Path,
        env: dict[str, str],
    ) -> CheckResult:
        self.validate_configuration()
        if type(self.boundary) is not LinuxGuestBoundary:
            raise BoundaryConfigurationError("guest checks require a managed Linux guest")
        approved = self._execution_environment(cwd, env)
        result = self.guest_transport.execute(
            "check",
            cwd=cwd,
            task="Run the required automated check.",
            instructions=[],
            commit=git_command(cwd, approved, "rev-parse", "HEAD"),
            seed=int(approved["RETRYLOOM_RUN_SEED"]),
            timeout=check.timeout_seconds,
            command=check.command,
        )
        return CheckResult(
            name=check.name,
            command=check.command,
            required=check.required,
            success=result.success and not result.output_truncated and not result.cleanup_error,
            stdout=redact_text(result.stdout),
            stderr=redact_text(result.stderr),
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            elapsed_seconds=result.elapsed_seconds,
            error=result.error,
            cleanup_error=result.cleanup_error,
            output_truncated=result.output_truncated,
        )
