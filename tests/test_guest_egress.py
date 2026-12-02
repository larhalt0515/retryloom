"""Synthetic framing only; no DNS, sockets, provider or authentication."""
import pytest

from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from retryloom.replay.guest_egress import (ControllerEgressPolicy, validate_destination,
                                          client_hello_host, validate_tls_route)


def hello(host='auth.openai.com', extra=b''):
    name = host.encode(); value = b'\0' + len(name).to_bytes(2, 'big') + name
    value = len(value).to_bytes(2, 'big') + value
    extension = b'\0\0' + len(value).to_bytes(2, 'big') + value + extra
    body = b'\x03\x03'+b'\0'*32+b'\0'+b'\0\x02\x13\x01'+b'\x01\0'+len(extension).to_bytes(2, 'big')+extension
    handshake = b'\x01'+len(body).to_bytes(3, 'big')+body
    return b'\x16\x03\x01'+len(handshake).to_bytes(2, 'big')+handshake


def connect(host='auth.openai.com'):
    return f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode()


def test_default_policy_never_authorizes_a_connection():
    with pytest.raises(BoundaryUnavailableError):
        ControllerEgressPolicy().connect_host(connect())


def test_matching_allowed_host_and_sni():
    policy = ControllerEgressPolicy(('auth.openai.com',), 1)
    assert validate_tls_route(policy, connect(), hello()) == 'auth.openai.com'


@pytest.mark.parametrize('host', ['github.com', 'registry.npmjs.org', '127.0.0.1',
                                 '169.254.169.254', 'auth.openai.com.evil', 'AUTH.OPENAI.COM'])
def test_unapproved_or_ambiguous_connect_hosts_rejected(host):
    with pytest.raises(BoundaryConfigurationError):
        ControllerEgressPolicy(('auth.openai.com',), 1).connect_host(connect(host))


@pytest.mark.parametrize('header', [b'GET / HTTP/1.1\r\n\r\n',
    b'CONNECT auth.openai.com:80 HTTP/1.1\r\n\r\n',
    b'CONNECT auth.openai.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer SYNTHETIC_CANARY\r\n\r\n',
    b'CONNECT auth.openai.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n',
    b'CONNECT auth.openai.com:443 HTTP/1.1\r\n\r\nextra', b'x'*4097])
def test_bad_proxy_requests_fail_without_echo(header):
    with pytest.raises(BoundaryConfigurationError) as error:
        ControllerEgressPolicy(('auth.openai.com',), 1).connect_host(header)
    assert 'CANARY' not in str(error.value)


@pytest.mark.parametrize('address', ['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254',
    '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1', '224.0.0.1', '192.0.2.1', 'bad'])
def test_nonpublic_resolved_addresses_rejected(address):
    with pytest.raises(BoundaryConfigurationError):
        validate_destination(address)


def test_sni_mismatch_rejected_before_upstream_connection():
    with pytest.raises(BoundaryConfigurationError):
        validate_tls_route(ControllerEgressPolicy(('auth.openai.com',), 1), connect(), hello('chatgpt.com'))


@pytest.mark.parametrize('record', [b'', b'not-tls', hello()[:-1], hello()+b'\0',
                                  hello(extra=b'\xfe\x0d\0\0'), hello('127.0.0.1')])
def test_unsupported_hello_is_rejected(record):
    # Numeric SNI is not itself a route: only the policy can allow a destination.
    if record == hello('127.0.0.1'):
        with pytest.raises(BoundaryConfigurationError):
            validate_tls_route(ControllerEgressPolicy(('auth.openai.com',), 1), connect(), record)
    else:
        with pytest.raises(BoundaryConfigurationError):
            client_hello_host(record)


@pytest.mark.parametrize('hosts,limit', [(('evil.example',),1), (('auth.openai.com',),0),
    ((),1), (('auth.openai.com','auth.openai.com'),2), (('auth.openai.com',),True),
    (('auth.openai.com',),33)])
def test_bad_policy_rejected(hosts,limit):
    with pytest.raises(BoundaryConfigurationError):
        ControllerEgressPolicy(hosts,limit).validate()
