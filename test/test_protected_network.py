import os
import select
import signal
import socket
import subprocess
import sys

import pytest

from woltspace import protected_network as network


def connect(authority):
    return f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()


@pytest.mark.parametrize("payload,expected", [
    (connect("chatgpt.com:443"), "chatgpt.com"),
    (connect("auth.openai.com:443"), "auth.openai.com"),
    (connect("chatgpt.com:443").replace(b"CONNECT", b"GET"), None),
    (connect("platform.claude.com:443"), None),
    (connect("[::1]:443"), None),
    (connect("chatgpt.com:443").replace(b"HTTP/1.1", b"HTTP/1.0"), None),
    (connect("chatgpt.com:443").replace(b"Host:", b"Host :"), None),
    (connect("chatgpt.com:443").replace(b"Host:", b" Host:"), None),
    (connect("chatgpt.com:443").replace(b"Host:", b"Ho(st:"), None),
    (connect("chatgpt.com:443").replace(b"Host:", b"Host:\x00"), None),
    (connect("chatgpt.com:443").replace(b"Host:", b"Host:\x7f"), None),
    (connect("chatgpt.com:443").replace(b"Host:", b"Host:\n"), None),
    (connect("chatgpt.com:443").replace(b"Host:", b"Host:\r"), None),
    (connect("chatgpt.com:443").replace(b"\r\n\r\n", b"\r\nhOsT: chatgpt.com:443\r\n\r\n"), None),
    (b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n", None),
    (b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: auth.openai.com:443\r\n\r\n", None),
    (connect("chatgpt.com:443").replace(b"\r\n\r\n", b"\r\nTransfer-Encoding: chunked\r\n\r\n"), None),
    (connect("chatgpt.com:443").replace(b"\r\n\r\n", b"\r\nContent-Length : 0\r\n\r\n"), None),
])
def test_codex_proxy_authority(payload, expected):
    incoming, worker = socket.socketpair()
    with incoming, worker:
        worker.sendall(payload + b"opaque")
        assert network.authority(incoming, network.PROVIDER_HOSTS["codex"]) == expected
        assert incoming.recv(6) == b"opaque"



@pytest.mark.parametrize("payload", [
    connect("chatgpt.com:443").replace(b"\r\n", b"\n"),
    b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\nX-Long: "
    + b"a" * network.HEADER_LIMIT + b"\r\n\r\n",
])
def test_proxy_rejects_lf_only_and_oversized_header(payload):
    incoming, worker = socket.socketpair()
    with incoming, worker:
        worker.sendall(payload)
        worker.shutdown(socket.SHUT_WR)
        assert network.authority(incoming, network.PROVIDER_HOSTS["codex"]) is None


def test_claude_proxy_admits_documented_refresh_host():
    incoming, worker = socket.socketpair()
    with incoming, worker:
        worker.sendall(connect("platform.claude.com:443"))
        assert network.authority(incoming, network.PROVIDER_HOSTS["claude"]) == "platform.claude.com"


def test_provider_dial_refuses_nonpublic_dns_result(monkeypatch):
    def resolve(host, port, *, type):
        assert (host, port, type) == ("chatgpt.com", 443, socket.SOCK_STREAM)
        return [(socket.AF_INET, type, 0, "", ("127.0.0.1", port))]

    monkeypatch.setattr(network.socket, "getaddrinfo", resolve)
    with pytest.raises(OSError, match="provider unavailable"):
        network.dial_public("chatgpt.com")


def test_proxy_stop_closes_accepted_tunnel_and_reaps_child(monkeypatch):
    # The privileged combined fixture verifies that this listener is created
    # inside the new namespace. This control exercises the owned process.
    monkeypatch.setattr(network, "isolated_network", lambda: True)
    children = []
    fork = os.fork

    def record_child():
        pid = fork()
        if pid:
            children.append(pid)
        return pid

    monkeypatch.setattr(network.os, "fork", record_child)
    supervisor, bootstrap = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with supervisor, bootstrap, socket.socket() as upstream:
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        upstream.settimeout(2)
        address = upstream.getsockname()
        port = network.offer_listener(bootstrap)

        def dial(host):
            assert host == "chatgpt.com"
            return socket.create_connection(address, timeout=2)

        with network.launch_proxy(supervisor, "codex", dial=dial):
            worker = socket.create_connection(("127.0.0.1", port), timeout=2)
            with worker:
                worker.sendall(connect("chatgpt.com:443"))
                with worker.makefile("rb") as reply:
                    assert reply.readline() == b"HTTP/1.1 200 Connection Established\r\n"
                    assert reply.readline() == b"\r\n"
                peer, _ = upstream.accept()
        with peer:
            peer.settimeout(2)
            assert peer.recv(1) == b""
        assert len(children) == 1
        with pytest.raises(ChildProcessError):
            os.waitpid(children[0], os.WNOHANG)
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=2)


def test_proxy_dies_when_supervisor_is_killed():
    code = """
import socket, sys
from woltspace import protected_network as network

network.isolated_network = lambda: True
fork = network.os.fork
proxy = None
def track():
    global proxy
    proxy = fork()
    return proxy
network.os.fork = track
supervisor, bootstrap = socket.socketpair(type=socket.SOCK_SEQPACKET)
with supervisor, bootstrap:
    port = network.offer_listener(bootstrap)
    def dial(host):
        assert host == "chatgpt.com"
        return socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2)
    with network.launch_proxy(supervisor, "codex", dial=dial):
        print(port, proxy, flush=True)
        input()
"""
    with socket.socket() as upstream:
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        upstream.settimeout(3)
        with subprocess.Popen([sys.executable, "-c", code, str(upstream.getsockname()[1])],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as supervisor:
            try:
                assert select.select((supervisor.stdout,), (), (), 5)[0]
                port, proxy = map(int, supervisor.stdout.readline().split())
                exit_fd = os.pidfd_open(proxy)
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as worker:
                        worker.sendall(connect("chatgpt.com:443"))
                        with worker.makefile("rb") as reply:
                            assert reply.readline().startswith(b"HTTP/1.1 200 ")
                            assert reply.readline() == b"\r\n"
                        peer, _ = upstream.accept()
                        with peer:
                            peer.settimeout(3)
                            supervisor.kill()
                            assert supervisor.wait(timeout=3) < 0
                            assert select.select((exit_fd,), (), (), 3)[0]
                            assert peer.recv(1) == b""
                        assert worker.recv(1) == b""
                    with pytest.raises(ConnectionRefusedError):
                        socket.create_connection(("127.0.0.1", port), timeout=2)
                finally:
                    try:
                        signal.pidfd_send_signal(exit_fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.close(exit_fd)
            finally:
                if supervisor.poll() is None:
                    supervisor.kill()
                    supervisor.wait(timeout=3)
