"""Non-secret controller egress framing, with no network startup or credentials.

The managed transport must enforce these checks before opening an outbound
connection. This module never resolves a hostname, opens a socket, logs payloads,
or authorizes authentication/provider access.
"""
from dataclasses import dataclass
import ipaddress
import re

from .auth import BoundaryConfigurationError, BoundaryUnavailableError


def _reject():
    raise BoundaryConfigurationError('controller transport rejected request')


@dataclass(frozen=True, slots=True)
class ControllerEgressPolicy:
    https_hosts: tuple[str, ...] = ()
    connection_limit: int = 0

    def validate(self) -> None:
        if (type(self.https_hosts) is not tuple or len(set(self.https_hosts)) != len(self.https_hosts)
                or any(type(h) is not str or h not in {'auth.openai.com', 'chatgpt.com'}
                       for h in self.https_hosts)
                or type(self.connection_limit) is not int or not 0 <= self.connection_limit <= 32
                or bool(self.https_hosts) != bool(self.connection_limit)):
            _reject()

    def connect_host(self, header: bytes) -> str:
        """Only bounded HTTPS CONNECT; no HTTP requests, userinfo, IP or proxy auth."""
        self.validate()
        if not self.https_hosts:
            raise BoundaryUnavailableError('controller egress is not authorized')
        if type(header) is not bytes or not 1 <= len(header) <= 4096:
            _reject()
        try:
            text = header.decode('ascii')
        except UnicodeError:
            _reject()
        if not text.endswith('\r\n\r\n') or text.count('\r\n\r\n') != 1:
            _reject()
        lines = text[:-4].split('\r\n')
        match = re.fullmatch(r'CONNECT ([a-z0-9.-]+):443 HTTP/1\.[01]', lines[0])
        if not match or match[1] not in self.https_hosts:
            _reject()
        host = match[1]
        seen = set()
        for line in lines[1:]:
            if ': ' not in line:
                _reject()
            key, value = line.split(': ', 1)
            key = key.lower()
            if key not in {'host', 'proxy-connection', 'user-agent'} or key in seen:
                _reject()
            seen.add(key)
            if key == 'host' and value != host + ':443':
                _reject()
            if any(ord(c) < 32 or ord(c) > 126 for c in value):
                _reject()
        return host


def validate_destination(address: str) -> str:
    """Reject every non-global resolved address, including LAN and mapped IPs."""
    try:
        value = ipaddress.ip_address(address)
    except (TypeError, ValueError):
        _reject()
    mapped = getattr(value, 'ipv4_mapped', None)
    if (not value.is_global or value.is_multicast or value.is_reserved or '%' in str(value)
            or (mapped is not None and (not mapped.is_global or mapped.is_reserved))):
        _reject()
    return str(value)


def client_hello_host(record: bytes) -> str:
    """Parse a bounded single ClientHello record; reject ECH and ambiguous SNI.

    Unsupported fragmentation must fail closed rather than permitting opaque
    traffic to an allowlisted shared-IP service. No TLS/auth payload is logged.
    """
    if type(record) is not bytes or len(record) > 16384 or len(record) < 9:
        _reject()
    if record[0] != 22 or record[1:3] not in {b'\x03\x01', b'\x03\x03'}:
        _reject()
    if int.from_bytes(record[3:5], 'big') != len(record)-5 or record[5] != 1:
        _reject()
    if int.from_bytes(record[6:9], 'big') != len(record)-9:
        _reject()
    body = record[9:]
    index = 34

    def take(size):
        nonlocal index
        if size < 0 or index+size > len(body):
            _reject()
        value = body[index:index+size]; index += size
        return value

    def number(size):
        return int.from_bytes(take(size), 'big')

    take(number(1))  # Session id is opaque and never retained.
    cipher_size = number(2)
    if not cipher_size or cipher_size % 2:
        _reject()
    take(cipher_size)
    take(number(1))
    extension_size = number(2)
    if index+extension_size != len(body):
        _reject()
    host = None
    seen = set()
    while index < len(body):
        kind = number(2); value = take(number(2))
        if kind in seen or kind == 0xfe0d:
            _reject()
        seen.add(kind)
        if kind == 0:
            if len(value) < 5 or int.from_bytes(value[:2], 'big') != len(value)-2 or value[2] != 0:
                _reject()
            size = int.from_bytes(value[3:5], 'big')
            if size != len(value)-5:
                _reject()
            try:
                host = value[5:].decode('ascii')
            except UnicodeError:
                _reject()
            if not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*', host):
                _reject()
    if host is None:
        _reject()
    return host


def validate_tls_route(policy: ControllerEgressPolicy, header: bytes, hello: bytes) -> str:
    host = policy.connect_host(header)
    if client_hello_host(hello) != host:
        _reject()
    return host
