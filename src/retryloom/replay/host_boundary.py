"""Controller-side host boundary: pinned supervisor transport and lease.

This wires ``host_supervisor.run_supervisor`` and ``host_protocol`` into the
controller's view: a transport spawns the fixed supervisor, drives the
handshake/prepare/execute exchange, and holds the one-shot live lease for the
exact supervisor process.  The boundary is fail-closed: no probe means no
lease, and a lease is only honoured by the registry that issued it.

Stage 1 is synthetic: ``child_argv`` is the deployment-fixed launch vector and
must be a non-secret, auth-free child (never the native Codex CLI) unless a
completed deployment has been adopted.  Credentials, provider dispatch and
``replay --execute`` are out of scope here.
"""
from __future__ import annotations

import base64
import subprocess
import threading
import time

from . import host_protocol
from .host_protocol import (
    CONTROLLER,
    HostExecutionOutcome,
    HostExecutionRequest,
    LeaseRegistry,
    PreparedHostExecution,
    ProtocolError,
    ProtocolSession,
    new_session_ids,
    request_sha256_for,
)


class HostSupervisorTransport:
    """Controller-side transport for one fixed supervisor deployment.

    The transport owns a :class:`LeaseRegistry`; a
    :class:`PreparedHostExecution` is honoured only while it is registered
    here and its supervisor process is alive.
    """

    def __init__(self, *, supervisor_argv, child_argv, implementation_version,
                 timeout_ns=host_protocol.RUN_TIMEOUT_NS, probe=None):
        if (type(timeout_ns) is not int or
                not 1 <= timeout_ns <= host_protocol.RUN_TIMEOUT_NS):
            raise ProtocolError("invalid timeout", "protocol_invalid")
        if type(supervisor_argv) not in (list, tuple) or not supervisor_argv:
            raise ProtocolError("invalid supervisor launch vector", "protocol_invalid")
        if type(child_argv) not in (list, tuple) or not child_argv:
            raise ProtocolError("invalid child launch vector", "protocol_invalid")
        self._supervisor_argv = list(supervisor_argv)
        self._child_argv = list(child_argv)
        self._implementation_version = implementation_version
        self._timeout_ns = timeout_ns
        self._probe = probe
        self._registry = LeaseRegistry(self)
        self._lock = threading.Lock()
        self._process = None
        self._stdin = None
        self._stdout = None
        self._session = None

    @property
    def registry(self) -> LeaseRegistry:
        return self._registry

    def _spawn(self):
        process = subprocess.Popen(
            self._supervisor_argv,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        return process, process.stdin, process.stdout

    def _write(self, raw: bytes) -> None:
        self._stdin.write(raw)
        self._stdin.flush()

    def _receive(self) -> host_protocol.ProtocolFrame:
        line = host_protocol.read_frame_line(self._stdout, direction=host_protocol.SUPERVISOR)
        if not line:
            raise ProtocolError("supervisor closed its control stream", "controller_eof")
        return self._session.receive(line)

    def prepare(self, request: HostExecutionRequest) -> PreparedHostExecution:
        """Spawn the supervisor, handshake, prepare, and issue the one-shot lease."""
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                raise ProtocolError("transport already has a live supervisor", "lease_invalid")
            run_id, nonce = new_session_ids()
            session = ProtocolSession(CONTROLLER, run_id=run_id, nonce=nonce)
            process, stdin, stdout = self._spawn()
            self._process, self._stdin, self._stdout = process, stdin, stdout
            self._session = session
            request_sha = request_sha256_for(request, run_id, nonce)
            try:
                hello_raw = session.send({
                    "protocol": host_protocol.PROTOCOL, "run_id": run_id, "nonce": nonce,
                    "seq": 0, "event": "hello",
                    "payload": {"expected_implementation_version": self._implementation_version},
                })
                self._write(hello_raw)
                hello_frame = self._receive()
                if hello_frame.event != "hello":
                    raise ProtocolError("supervisor did not answer hello", "handshake_timeout")
                prepare_raw = session.send({
                    "protocol": host_protocol.PROTOCOL, "run_id": run_id, "nonce": nonce,
                    "seq": 1, "event": "prepare",
                    "payload": {"request": host_protocol.request_wire(request),
                                "request_sha256": request_sha},
                })
                self._write(prepare_raw)
                prepared_frame = self._receive()
                if prepared_frame.event == "blocked":
                    raise ProtocolError("supervisor blocked prepare", "probe_failed")
                if prepared_frame.event != "prepared":
                    raise ProtocolError("supervisor did not prepare", "probe_failed")
                lease = self._registry.register(
                    session, process, received_at_ns=time.monotonic_ns(),
                )
            except Exception:
                self._registry.invalidate_all()
                if process.poll() is None:
                    process.kill()
                process.wait()
                raise
            return lease

    def execute(self, prepared: PreparedHostExecution, prompt: bytes) -> HostExecutionOutcome:
        """Consume the lease and drive execute → started/child_output → terminal."""
        request_sha = self._registry.consume(
            prepared, transport=self, process=self._process, now_ns=time.monotonic_ns(),
        )
        session = self._session
        if prepared.request.operation == "check":
            payload = {"request_sha256": request_sha, "prompt_b64": None,
                       "check_id": prepared.request.check_id}
        else:
            payload = {"request_sha256": request_sha,
                       "prompt_b64": base64.b64encode(prompt).decode("ascii"),
                       "check_id": None}
        execute_raw = session.send({
            "protocol": host_protocol.PROTOCOL, "run_id": prepared.run_id,
            "nonce": prepared.nonce, "seq": 2, "event": "execute", "payload": payload,
        })
        self._write(execute_raw)
        while True:
            frame = self._receive()
            if frame.event == "terminal":
                self._process.wait()
                return frame.parsed
            if frame.event == "blocked":
                self._process.wait()
                raise ProtocolError("supervisor blocked execute", "lease_invalid")

    def cancel(self):
        """Send cancel; the supervisor stops without a stop receipt (stage 1)."""
        with self._lock:
            self._registry.invalidate_all()
            if self._process is not None and self._process.poll() is None:
                self._process.kill()
                self._process.wait()
            return None

    def close(self) -> None:
        self.cancel()

    def __repr__(self) -> str:
        return "HostSupervisorTransport(<pinned>)"


class HostSupervisedBoundary:
    """Fail-closed execution-ready gate over a host supervisor transport."""

    def __init__(self, transport: HostSupervisorTransport):
        if type(transport) is not HostSupervisorTransport:
            raise ProtocolError("boundary requires a host supervisor transport",
                                "protocol_invalid")
        self._transport = transport

    def require_execution_ready(self, prepared: PreparedHostExecution, *,
                                expected_request_sha256: str) -> None:
        if (type(prepared) is not PreparedHostExecution or
                prepared.request_sha256 != expected_request_sha256):
            raise ProtocolError("prepared request does not match the expected hash",
                                "request_mismatch")
        if not self._transport.registry.is_ready(prepared, now_ns=time.monotonic_ns()):
            raise ProtocolError("execution is not ready for this prepared lease",
                                "lease_invalid")

    def __repr__(self) -> str:
        return "HostSupervisedBoundary(<fail-closed>)"
