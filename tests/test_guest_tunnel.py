"""AF_UNIX socket pairs only. No listener, DNS, external connection or auth."""
import socket
import threading
from dataclasses import asdict

import pytest

from retryloom.replay.guest_egress import ControllerEgressPolicy
from retryloom.replay.guest_tunnel import (ConnectionBudget, serve_connection,
                                          public_tcp_connector)
from retryloom.replay.auth import BoundaryConfigurationError, BoundaryUnavailableError
from test_guest_egress import hello, connect


def pair():
    a,b=socket.socketpair();a.settimeout(2);b.settimeout(2);return a,b


def start(client, policy, connector, **limits):
    results=[]
    thread=threading.Thread(target=lambda:results.append(serve_connection(client,policy,connector,**limits)))
    thread.start();return thread,results


def establish(peer, host='auth.openai.com', tls=None):
    peer.sendall(connect(host));assert peer.recv(4096).endswith(b'\r\n\r\n')
    peer.sendall(hello(host) if tls is None else tls)


def test_matching_route_relay_and_cleanup_no_dns(monkeypatch):
    monkeypatch.setattr(socket,'getaddrinfo',lambda *a,**k:pytest.fail('DNS forbidden'))
    client,peer=pair();remote,server=pair();seen=[]
    def connector(host):seen.append(host);return remote
    budget=ConnectionBudget(ControllerEgressPolicy(('auth.openai.com',),1))
    thread,results=start(client,budget,connector)
    try:
        establish(peer);assert server.recv(4096)==hello()
        server.sendall(b'SYNTHETIC_TLS_REPLY');assert peer.recv(4096)==b'SYNTHETIC_TLS_REPLY'
        peer.shutdown(socket.SHUT_WR);assert server.recv(4096)==b''
        server.shutdown(socket.SHUT_WR);thread.join(2)
        assert not thread.is_alive() and results[0].status=='COMPLETED'
        assert seen==['auth.openai.com'] and budget.used==1
        assert client.fileno()==remote.fileno()==-1
        assert 'SYNTHETIC' not in str(asdict(results[0]))
    finally:peer.close();server.close();thread.join(2)


@pytest.mark.parametrize('case',['default','wrong_sni','wrong_host','credential_header','budget'])
def test_rejection_never_calls_connector(case):
    client,peer=pair();calls=[]
    def connector(host):calls.append(host);pytest.fail('outbound prohibited')
    budget=ConnectionBudget(ControllerEgressPolicy() if case=='default' else ControllerEgressPolicy(('auth.openai.com',),1))
    if case=='budget':budget.reserve()
    thread,results=start(client,budget,connector)
    try:
        if case=='wrong_sni':establish(peer,tls=hello('github.com'))
        elif case=='credential_header':peer.sendall(b'CONNECT auth.openai.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer SYNTHETIC_CANARY\r\n\r\n')
        else:peer.sendall(connect('github.com' if case=='wrong_host' else 'auth.openai.com'))
        thread.join(2);assert not thread.is_alive()
        assert results[0].status=='REJECTED' and not calls
        assert 'CANARY' not in str(results)
    finally:peer.close();thread.join(2)


def test_incomplete_header_respects_total_deadline():
    client,peer=pair();thread,results=start(client,ConnectionBudget(ControllerEgressPolicy()),lambda host:pytest.fail('outbound'),timeout_seconds=.05)
    peer.sendall(b'C');thread.join(1)
    assert not thread.is_alive() and results[0].status=='TIMEOUT'
    peer.close()


def test_relay_timeout_closes_both_sockets():
    client,peer=pair();remote,server=pair()
    thread,results=start(client,ConnectionBudget(ControllerEgressPolicy(('auth.openai.com',),1)),lambda host:remote,timeout_seconds=.1)
    establish(peer);assert server.recv(4096)==hello();thread.join(1)
    assert not thread.is_alive() and results[0].status=='TIMEOUT'
    assert remote.fileno()==client.fileno()==-1
    peer.close();server.close()


def test_oversize_hello_budget_blocks_before_connector():
    client,peer=pair();thread,results=start(client,ConnectionBudget(ControllerEgressPolicy(('auth.openai.com',),1)),lambda host:pytest.fail('outbound'),byte_limit=1)
    establish(peer);thread.join(1)
    assert results[0].status=='BYTE_LIMIT';peer.close()


def test_unapproved_public_connector_never_resolves(monkeypatch):
    monkeypatch.setattr(socket,'getaddrinfo',lambda *a,**k:pytest.fail('DNS forbidden'))
    with pytest.raises(BoundaryUnavailableError):public_tcp_connector('auth.openai.com',ControllerEgressPolicy())


@pytest.mark.parametrize('address',['127.0.0.1','10.0.0.1','240.0.0.1'])
def test_unsafe_resolution_never_opens_socket(monkeypatch,address):
    monkeypatch.setattr(socket,'getaddrinfo',lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,'',(address,443))])
    monkeypatch.setattr(socket,'socket',lambda *a,**k:pytest.fail('outbound prohibited'))
    with pytest.raises(BoundaryConfigurationError):
        public_tcp_connector('auth.openai.com',ControllerEgressPolicy(('auth.openai.com',),1))


def test_connection_budget_atomic_and_not_replenished():
    budget=ConnectionBudget(ControllerEgressPolicy(('auth.openai.com',),1));success=[]
    def reserve():
        try:budget.reserve();success.append(True)
        except BoundaryUnavailableError:pass
    threads=[threading.Thread(target=reserve) for _ in range(10)]
    for t in threads:t.start()
    for t in threads:t.join()
    assert success==[True] and budget.used==1


def test_resolution_uses_only_absolute_allowlisted_dns_name(monkeypatch):
    seen=[]
    def resolve(name,port,**kwargs):seen.append((name,port));return []
    monkeypatch.setattr(socket,'getaddrinfo',resolve)
    with pytest.raises(BoundaryConfigurationError):
        public_tcp_connector('auth.openai.com',ControllerEgressPolicy(('auth.openai.com',),1))
    assert seen==[('auth.openai.com.',443)]
