import os
import socket

import pytest

from woltspace import protected_network as network


@pytest.mark.parametrize("payload,expected", [
    (b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n", "chatgpt.com"),
    (b"CONNECT auth.openai.com:443 HTTP/1.1\r\n\r\n", "auth.openai.com"),
    (b"GET chatgpt.com:443 HTTP/1.1\r\n\r\n", None),
    (b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n", None),
    (b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n", None),
    (b"CONNECT chatgpt.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", None),
])
def test_codex_proxy_authority(payload, expected):
    incoming, worker = socket.socketpair()
    with incoming, worker:
        worker.sendall(payload + b"opaque")
        assert network.authority(incoming, network.PROVIDER_HOSTS["codex"]) == expected
        assert incoming.recv(6) == b"opaque"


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
                worker.sendall(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n")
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
