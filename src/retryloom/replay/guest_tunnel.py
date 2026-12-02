"""Controller HTTPS tunnel; no listener, VM, login or automatic network startup.

The default policy has no permitted destinations. The externally managed
controller owns the connection budget and supplies a connector only after
separate network approval. Payloads and authentication headers are never logged.
"""
from dataclasses import dataclass
import selectors
import socket
import threading
import time

from .auth import BoundaryConfigurationError, BoundaryUnavailableError
from .guest_egress import ControllerEgressPolicy, validate_tls_route, validate_destination


class ConnectionBudget:
    def __init__(self, policy: ControllerEgressPolicy):
        policy.validate()
        self.policy = policy
        self.used = 0
        self._lock = threading.Lock()

    def reserve(self) -> None:
        with self._lock:
            if self.used >= self.policy.connection_limit:
                raise BoundaryUnavailableError('controller connection budget unavailable')
            self.used += 1


@dataclass(frozen=True)
class TunnelResult:
    status: str
    host: str | None = None
    transferred_bytes: int = 0


def _exact(stream, count: int, deadline: float) -> bytes:
    result = bytearray()
    while len(result) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        stream.settimeout(min(remaining, 5))
        data = stream.recv(count - len(result))
        if not data:
            raise BoundaryConfigurationError('controller transport incomplete')
        result.extend(data)
    return bytes(result)


def public_tcp_connector(host: str, policy: ControllerEgressPolicy):
    """Explicit outbound operation. Never called implicitly or in offline tests.

    Resolve only an allowed exact hostname, validate the entire resolution set,
    then connect directly to one validated address: no second hostname lookup,
    inherited proxy, arbitrary port, fallback to a private address or TLS MITM.
    The caller must obtain separate human approval before using this function.
    """
    policy.validate()
    if host not in policy.https_hosts:
        raise BoundaryUnavailableError('controller egress is not authorized')
    # Absolute DNS name: do not append ambient corporate/LAN search suffixes.
    addresses = socket.getaddrinfo(host + '.', 443, type=socket.SOCK_STREAM)
    if not addresses or len(addresses) > 32:
        raise BoundaryConfigurationError('controller resolution rejected')
    for family, kind, protocol, _, address in addresses:
        if family not in {socket.AF_INET, socket.AF_INET6} or kind != socket.SOCK_STREAM or address[1] != 443:
            raise BoundaryConfigurationError('controller resolution rejected')
        validate_destination(address[0])
    # A failed address causes safe failure; do not silently broaden the route.
    family, kind, protocol, _, address = addresses[0]
    outbound = socket.socket(family, kind, protocol)
    try:
        outbound.settimeout(10)
        outbound.connect(address)
        return outbound
    except BaseException:
        outbound.close()
        raise


def serve_connection(client, budget: ConnectionBudget, connector, *,
                     timeout_seconds: float = 120, byte_limit: int = 16 * 1024 * 1024) -> TunnelResult:
    """Bounded CONNECT + matching TLS SNI before any outbound operation.

    The externally managed service must destroy its sockets/process on shutdown.
    This function closes both ends on every result, including timeout and limits.
    Unsupported fragmented ClientHello or ECH fails closed. TLS remains end-to-end.
    """
    remote = None
    host = None
    total = 0
    try:
        if type(timeout_seconds) not in {int, float} or not 0 < timeout_seconds <= 120 or type(byte_limit) is not int or not 0 < byte_limit <= 16 * 1024 * 1024:
            raise BoundaryConfigurationError('controller tunnel limits rejected')
        deadline = time.monotonic() + timeout_seconds
        client.settimeout(min(timeout_seconds, 5))
        header = bytearray()
        while not header.endswith(b'\r\n\r\n'):
            if len(header) >= 4096:
                raise BoundaryConfigurationError('controller header rejected')
            header.extend(_exact(client, 1, deadline))
        host = budget.policy.connect_host(bytes(header))
        budget.reserve()
        # No outbound connection exists yet. Obtain and validate the TLS route.
        client.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        prefix = _exact(client, 5, deadline)
        length = int.from_bytes(prefix[3:5], 'big')
        if length > 16379:
            raise BoundaryConfigurationError('controller TLS record rejected')
        hello = prefix + _exact(client, length, deadline)
        validate_tls_route(budget.policy, bytes(header), hello)
        if len(hello) > byte_limit:
            return TunnelResult('BYTE_LIMIT', host, 0)
        if time.monotonic() >= deadline:
            raise TimeoutError
        remote = connector(host)
        remote.settimeout(max(0.01, min(5, deadline - time.monotonic())))
        remote.sendall(hello)
        total = len(hello)
        if total > byte_limit:
            return TunnelResult('BYTE_LIMIT', host, total)
        with selectors.DefaultSelector() as selector:
            for stream, peer in ((client, remote), (remote, client)):
                stream.setblocking(False)
                selector.register(stream, selectors.EVENT_READ, peer)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return TunnelResult('TIMEOUT', host, total)
                for key, _ in selector.select(min(remaining, .1)):
                    try:
                        data = key.fileobj.recv(min(65536, byte_limit - total + 1))
                    except BlockingIOError:
                        continue
                    if not data:
                        selector.unregister(key.fileobj)
                        try:
                            key.data.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    total += len(data)
                    if total > byte_limit:
                        return TunnelResult('BYTE_LIMIT', host, total)
                    # Bounded blocking send with remaining deadline, never an
                    # unbounded queued payload or busy loop on a stalled peer.
                    key.data.settimeout(max(.01, min(5, deadline - time.monotonic())))
                    key.data.sendall(data)
                    key.data.setblocking(False)
        return TunnelResult('COMPLETED', host, total)
    except (BoundaryConfigurationError, BoundaryUnavailableError):
        return TunnelResult('REJECTED', host, total)
    except TimeoutError:
        return TunnelResult('TIMEOUT', host, total)
    except Exception:
        # Never serialize an exception containing untrusted request/header data.
        return TunnelResult('TRANSPORT_FAILED', host, total)
    finally:
        for stream in (remote, client):
            if stream is not None:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                stream.close()
