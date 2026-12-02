"""Unprivileged check of the hosted prototype's wire protocol."""
from pathlib import Path
import runpy
import socket
from threading import Thread

import pytest


SCRIPT = Path(__file__).parent / "box-migration-fixture/claude-oauth-probe.py"


@pytest.mark.parametrize("authority,allowed", [
    ("api.anthropic.com:443", True),
    ("api.anthropic.com:8443", False),
    ("api.anthropic.com.invalid:443", False),
    ("127.0.0.1:443", False),
])
def test_oauth_prototype_connect_is_exact(authority, allowed):
    probe = runpy.run_path(str(SCRIPT))
    client, proxy = socket.socketpair()
    with socket.socket() as fake, client, proxy:
        fake.bind(("127.0.0.1", 0))
        fake.listen(1)
        fake.settimeout(2)
        client.settimeout(2)
        thread = Thread(target=probe["relay_connection"], args=(proxy, fake.getsockname()))
        thread.start()
        try:
            client.sendall(f"CONNECT {authority} HTTP/1.1\r\n\r\n".encode())
            with client.makefile("rb") as reply:
                status = reply.readline().split()[1]
                assert status == (b"200" if allowed else b"403")
                for line in reply:
                    if line == b"\r\n":
                        break
                else:
                    pytest.fail("incomplete proxy response")
                if allowed:
                    peer, _ = fake.accept()
                    with peer:
                        peer.settimeout(2)
                        client.sendall(b"opaque synthetic request")
                        assert peer.recv(64) == b"opaque synthetic request"
                        peer.sendall(b"opaque synthetic answer")
                        assert reply.read(23) == b"opaque synthetic answer"
                else:
                    assert reply.read() == b""
        finally:
            client.shutdown(socket.SHUT_RDWR)
            thread.join(timeout=3)
        assert not thread.is_alive()
