"""Minimal Codex CLI runner with explicit environment and bounded execution."""
import hashlib
from pathlib import Path
from typing import Protocol

from .auth import (
    AUTH_ENVIRONMENT_MARKER, BoundaryConfigurationError, BoundaryUnavailableError,
    CodexAuthBoundary,
)
from .host_policy import ExecutionLayout, HostPolicyError, approved_execution_environment
from .guest_transport import ManagedGuestTransport
from .isolation import git_command
from .models import CheckResult, ReplayCheck, RunResult
from .redaction import redact_text
from .runtime import LinuxGuestBoundary


class AgentRunner(Protocol):
    def run(self, task: str, cwd: Path, instructions: list[str], timeout_seconds: int,
            env: dict[str, str]) -> RunResult: ...


class CodexRunner:
    """Minimal Codex CLI runner with explicit environment and bounded execution."""
    agent = "codex"
    host_authority = None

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

    @classmethod
    def for_host(cls, boundary, authority) -> "CodexRunner":
        """Host-only construction bound to one authority; no guest or executable input."""
        from .host_boundary import HostOperationAuthority, HostSupervisedBoundary
        if (type(boundary) is not HostSupervisedBoundary or
                type(authority) is not HostOperationAuthority or
                boundary._transport._authority is not authority or
                boundary._transport._dispatch_latch is not authority._latch):
            raise BoundaryConfigurationError(
                "host runner requires a supervised boundary bound to its authority")
        runner = cls(executable=None,
                     model=authority._deployment.deployment["execution"]["model"],
                     agent_version=authority._case.agent_version)
        runner.boundary = boundary
        runner.host_authority = authority
        runner.agent_version_source = (
            "host_deployment" if runner.agent_version is not None else None)
        return runner

    def _require_host(self):
        from .host_boundary import HostOperationAuthority, HostSupervisedBoundary
        authority = self.host_authority
        if (type(authority) is not HostOperationAuthority or
                type(self.boundary) is not HostSupervisedBoundary or
                self.guest_transport is not None or self.host_auth_environment or
                self.boundary._transport._authority is not authority or
                self.boundary._transport._dispatch_latch is not authority._latch):
            raise BoundaryConfigurationError("host runner binding is invalid")
        return authority

    def _host_dispatch(self, operation, kind: str):
        from .host_boundary import HostBoundaryFailure
        from .host_protocol import ProtocolError
        authority = self._require_host()
        if (not authority._registered(operation) or operation.result is not None or
                operation.context["request"]["operation"] != kind):
            authority._latch.close("lease_invalid")
            raise ProtocolError(f"not an unsealed host {kind} operation", "lease_invalid")
        transport = self.boundary._transport
        try:
            lease = transport.prepare(operation)
            self.boundary.require_execution_ready(
                lease, expected_request_sha256=operation.context["request_sha256"])
            transport.execute(lease)
        except HostBoundaryFailure as error:
            if error.result.operation is not operation:
                raise
        except Exception as error:
            if operation.result is None:
                transport.fail(operation, error.code if isinstance(error, ProtocolError)
                               else "internal_error", "execute")
        return self.host_result(operation)

    def host_result(self, operation):
        """The sealed result of this runner's exact operation; never a previous one."""
        return self._require_host().sealed_result(operation)

    def host_abort(self, operation) -> None:
        """Seal an issued operation the Engine refused to dispatch; closes the latch."""
        authority = self._require_host()
        if not authority._registered(operation):
            authority._reject("unknown host operation")
        if operation.result is None:
            self.boundary._transport.fail(operation, "input_binding_mismatch", "authorization")

    def run_seed(self, operation):
        return self._host_dispatch(operation, "seed")

    @staticmethod
    def _host_streams(operation) -> tuple[str, str]:
        stdout, stderr = operation.output or (b"", b"")
        return (redact_text(stdout.decode("utf-8", "replace")),
                redact_text(stderr.decode("utf-8", "replace")))

    def run_host(self, operation) -> RunResult:
        sealed = self._host_dispatch(operation, "run")
        terminal = sealed.terminal
        stdout, stderr = self._host_streams(operation)
        usable = not sealed.fatal
        return RunResult(
            success=usable,
            exit_code=terminal.child_returncode if terminal else None,
            elapsed_seconds=terminal.duration_ns / 1e9 if terminal else 0.0,
            stdout=stdout, stderr=stderr,
            timed_out=sealed.reason_code == "execution_timeout",
            model=self.model, agent=self.agent, agent_version=self.agent_version,
            agent_error=None if usable else f"host run failed: {sealed.reason_code}",
            output_truncated=bool(terminal and terminal.output_limit_reached),
            efficiency_usable=usable,
        )

    def run_host_check(self, operation) -> CheckResult:
        sealed = self._host_dispatch(operation, "check")
        check_id = operation.context["request"]["check_id"]
        registered = next(item for item in self.host_authority._checks()
                          if item["id"] == check_id)
        terminal = sealed.terminal
        stdout, stderr = self._host_streams(operation)
        return CheckResult(
            name=check_id, command=list(registered["argv"]), required=registered["required"],
            success=(not sealed.fatal and terminal is not None and
                     terminal.reason_code == "completed"),
            stdout=stdout, stderr=stderr,
            exit_code=terminal.child_returncode if terminal else None,
            timed_out=sealed.reason_code == "execution_timeout",
            elapsed_seconds=terminal.duration_ns / 1e9 if terminal else 0.0,
            error=f"host check failed: {sealed.reason_code}" if sealed.fatal else None,
            output_truncated=bool(terminal and terminal.output_limit_reached),
        )

    @property
    def requires_isolated_checks(self) -> bool:
        return self.host_auth_environment or self.boundary is not None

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
        if self.host_authority is not None:
            return {"execution_ready": False, "validation_scope": "host_supervised_internal"}
        if type(self.boundary) not in (CodexAuthBoundary, LinuxGuestBoundary):
            return {"execution_ready": False, "validation_scope": "boundary_missing_or_invalid"}
        return self.boundary.safe_metadata()

    def validate_configuration(self) -> None:
        if self.model_settings:
            raise ValueError("CodexRunner does not support nonempty model_settings")
        if self.host_authority is not None:
            self._require_host()
            return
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
        if type(self.boundary) is not LinuxGuestBoundary:
            raise BoundaryUnavailableError(
                "host-supervised execution requires a verified transport"
            )
        env = self._execution_environment(cwd, env)
        result = self.guest_transport.execute(
            "run",
            cwd=cwd,
            task=task,
            instructions=instructions,
            commit=git_command(cwd, env, "rev-parse", "HEAD"),
            seed=int(env["RETRYLOOM_RUN_SEED"]),
            timeout=timeout_seconds,
        )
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
        if type(self.boundary) is not LinuxGuestBoundary:
            raise BoundaryUnavailableError(
                "isolated checks are unavailable for this execution boundary"
            )
        self.validate_configuration()
        layout = self.execution_layout or ExecutionLayout.measured_run(cwd)
        spawn_env = dict(env)
        spawn_env.pop(AUTH_ENVIRONMENT_MARKER, None)
        approved = self._approved_environment(
            cwd, spawn_env, layout.for_required_check())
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
