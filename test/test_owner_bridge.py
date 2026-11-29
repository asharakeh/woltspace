"""The local owner bridge over real loopback HTTP, translating to a real broker's owner route.

The broker side is paired Unix traffic: each connection on a disposable socket is answered by the
broker with simulated peer credentials for the enrolled bridge, as the later listener wiring will."""
import hashlib
import http.client
import json
import os
import socket
import sqlite3
import struct
import tempfile
import threading
from pathlib import Path

import pytest

from woltspace import dummy_broker as broker
from woltspace import owner_bridge

OWNER, BRIDGE, NODE = 12301, 12302, 12303
PAGE_HASH = "16afe513e6f404417ef082a0c6ab43c857198a49b6e213f5e8ecfa14034f5eb1"  # the reviewed page, unchanged


class Peer:
    def __init__(self, conn, uid):
        self.conn, self.uid = conn, uid

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def getsockopt(self, *args):
        assert args == (socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        return struct.pack("3i", os.getpid(), self.uid, os.getgid())


@pytest.fixture
def lodge(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "ADMIN_UID", os.getuid())
    for name in ("policy", "folders"):
        (tmp_path / name).mkdir(mode=0o700)
    b = broker.Broker(tmp_path / "policy", node_uid=NODE, folders=tmp_path / "folders", folder_peers=(OWNER, BRIDGE))
    for wolt in ("alpha", "beta"):
        assert b.apply({"op": "enroll", "wolt": wolt})["result"] == "ok"
    assert b.apply({"op": "provision", "wolt": "alpha"})["result"] == "ok"
    alpha = sqlite3.connect(tmp_path / "policy/registry.db").execute(
        "SELECT id FROM principals WHERE name = 'alpha'").fetchone()[0]
    (tmp_path / "folders" / alpha / "notes").mkdir()
    with tempfile.TemporaryDirectory(prefix="ob-") as run:
        owner_socket, seen = Path(run) / "owner.sock", []
        unix = socket.socket(socket.AF_UNIX)
        unix.bind(str(owner_socket))
        unix.listen()

        def answer():
            while True:
                try:
                    conn, _ = unix.accept()
                except OSError:
                    return
                with conn:
                    seen.append(conn.recv(4096, socket.MSG_PEEK))
                    b.answer(Peer(conn, BRIDGE), "owner")

        threading.Thread(target=answer, daemon=True).start()
        listener = socket.create_server(("127.0.0.1", 0))
        bridge = owner_bridge.Bridge(listener, owner_socket)
        threading.Thread(target=bridge.serve_forever, daemon=True).start()
        yield type("Lodge", (), {"broker": b, "port": listener.getsockname()[1], "seen": seen,
                                 "policy": tmp_path / "policy", "socket": owner_socket})
        bridge.shutdown()
        bridge.server_close()
        unix.close()


def code(lodge):
    server, client = socket.socketpair()
    with server, client:
        client.sendall(b'{"op": "pair-issue"}\n')
        lodge.broker.answer(Peer(server, OWNER), "owner-pair")
        return json.loads(client.makefile("rb").readline())["code"]


def call(lodge, method, path, body=None, headers=None, host=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", lodge.port, timeout=10)
    origin = f"http://127.0.0.1:{lodge.port}"
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    sent = {"Host": host or f"127.0.0.1:{lodge.port}", **({"Origin": origin, "Content-Type": "application/json"}
                                                          if method == "POST" else {}), **(headers or {})}
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for name, value in {k: v for k, v in sent.items() if v is not None}.items():
        conn.putheader(name, value)
    if data is not None:
        conn.putheader("Content-Length", str(len(data)))
    conn.endheaders(data)
    response = conn.getresponse()
    payload = response.read()
    conn.close()
    assert response.getheader("Set-Cookie") is None and not any(k.lower().startswith("access-control")
                                                                  for k, _ in response.getheaders())
    assert response.getheader("Cache-Control") == "no-store" and response.getheader("X-Content-Type-Options") == "nosniff"
    return response.status, response, payload


def post(lodge, path, body, token=None, **kw):
    status, _, payload = call(lodge, "POST", path, body, {"Authorization": f"Bearer {token}"} if token else None, **kw)
    return status, json.loads(payload)


def test_serves_exactly_the_three_page_assets_with_a_strict_policy(lodge):
    page = Path(owner_bridge.__file__).with_name("owner_page")
    for path, name in (("/", "index.html"), ("/sharing.css", "sharing.css"), ("/sharing.js", "sharing.js")):
        status, response, payload = call(lodge, "GET", path)
        assert status == 200 and payload == (page / name).read_bytes()
        assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
    assert hashlib.sha256((page / "index.html").read_bytes()).hexdigest() == PAGE_HASH
    for method, path in (("GET", "/index.html"), ("GET", "/?x"), ("GET", "/../owner_bridge.py"), ("GET", "/pair")):
        assert call(lodge, method, path)[0] == 404
    for method in ("PUT", "DELETE", "OPTIONS", "HEAD"):
        assert call(lodge, method, "/")[0] == 405
    assert lodge.seen == []


@pytest.mark.parametrize("method, headers, host", [
    ("GET", {}, "localhost:{port}"), ("GET", {}, "evil.example"), ("POST", {}, "127.0.0.1:1"),
    ("POST", {"Origin": None}, None), ("POST", {"Origin": "http://evil.example"}, None),
    ("POST", {"Origin": "http://localhost:{port}"}, None), ("POST", {"Origin": "null"}, None),
    ("POST", {"Sec-Fetch-Site": "cross-site"}, None), ("POST", {"Sec-Fetch-Site": "same-site"}, None)])
def test_foreign_host_origin_or_site_is_refused_before_the_broker(lodge, method, headers, host):
    headers = {k: v.format(port=lodge.port) if v else v for k, v in headers.items()}
    path, body = ("/", None) if method == "GET" else ("/pair", {"code": code(lodge)})
    status, _, payload = call(lodge, method, path, body, headers, host and host.format(port=lodge.port))
    assert (status, json.loads(payload)) == (403, {"result": "denied"}) and lodge.seen == []


def test_owner_pairs_manages_a_share_and_signs_out_through_the_bridge(lodge):
    first = code(lodge)
    status, paired = post(lodge, "/pair", {"code": first})
    assert status == 200 and set(paired) == {"result", "token"}
    token, grant = paired["token"], {"wolt": "alpha", "path": "notes", "to": "beta"}
    assert post(lodge, "/pair", {"code": first}) == (403, {"result": "denied"})  # one use only
    assert post(lodge, "/folder-status", {"wolt": "alpha"}, token) == (
        200, {"result": "ok", "provisioned": True, "grants": []})
    assert post(lodge, "/share", grant, token) == (200, {"result": "ok"})  # no stable id reaches the page
    assert post(lodge, "/folder-status", {"wolt": "alpha"}, token)[1]["grants"] == [{"path": "notes", "to": "beta"}]
    assert post(lodge, "/share", {**grant, "path": "absent"}, token) == (404, {"result": "missing"})
    assert post(lodge, "/folder-status", {"wolt": "gamma"}, token) == (404, {"result": "unknown-wolt"})
    assert post(lodge, "/unshare", grant, token) == (200, {"result": "ok"})
    callers = {row[0] for row in sqlite3.connect(lodge.policy / "registry.db").execute(
        "SELECT caller FROM audit WHERE op IN ('share', 'unshare', 'folder-status')")}
    assert callers == {"owner-ui"}
    assert post(lodge, "/pair-end", {}, token) == (200, {"result": "ok"})
    assert post(lodge, "/folder-status", {"wolt": "alpha"}, token) == (403, {"result": "denied"})


@pytest.mark.parametrize("path, body, headers, raw, status", [
    ("/folder-status", {"wolt": "alpha"}, {}, None, 401),                                   # no bearer
    ("/folder-status", {"wolt": "alpha"}, {"Authorization": "Bearer " + "A" * 64}, None, 401),
    ("/folder-status", {"wolt": "alpha"}, {"Authorization": "Basic " + "a" * 64}, None, 401),
    ("/pair", None, {}, b"x" * 1025, 413), ("/pair", None, {}, b"", 400), ("/pair", None, {}, b"{", 400),
    ("/pair", {"code": "c", "extra": 1}, {}, None, 400), ("/pair", {"code": 7}, {}, None, 400),
    ("/pair", {"code": "c"}, {"Content-Type": "text/plain"}, None, 400), ("/pair", ["code"], {}, None, 400),
    ("/provision", {"wolt": "alpha"}, {}, None, 404), ("/pair-issue", {}, {}, None, 404)])
def test_malformed_or_unauthenticated_calls_never_reach_the_broker(lodge, path, body, headers, raw, status):
    got, _, payload = call(lodge, "POST", path, body, headers, raw=raw)
    assert got == status and json.loads(payload)["result"] in {"denied", "invalid"} and lodge.seen == []


def test_missing_length_and_broker_faults_answer_with_fixed_results(lodge, capfd, monkeypatch):
    conn = socket.create_connection(("127.0.0.1", lodge.port))
    with conn:  # chunked, so no Content-Length: refused unread
        conn.sendall(f"POST /pair HTTP/1.1\r\nHost: 127.0.0.1:{lodge.port}\r\nOrigin: http://127.0.0.1:{lodge.port}\r\n"
                     "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
        assert conn.recv(64).startswith(b"HTTP/1.1 413")
    conn = socket.create_connection(("127.0.0.1", lodge.port))
    with conn:  # a malformed request line gets the same fixed JSON, never the library's HTML page
        conn.sendall(b"NOT A REQUEST LINE AT ALL\r\n\r\n")
        reply = conn.makefile("rb").read()
        assert reply.startswith(b"HTTP/1.1 400") and reply.endswith(b'{"result": "invalid"}')
    monkeypatch.setattr(broker, "MAX_REPLY", 32)  # a reply longer than the bound is no reply
    assert post(lodge, "/pair", {"code": code(lodge)}) == (503, {"result": "unavailable"})
    lodge.socket.unlink()  # broker gone
    assert post(lodge, "/pair", {"code": code(lodge)}) == (503, {"result": "unavailable"})
    monkeypatch.setattr(owner_bridge, "PAGE", Path("/nonexistent-owner-page"))
    with pytest.raises(http.client.RemoteDisconnected):  # an internal fault: the connection ends, nothing is written
        call(lodge, "GET", "/")
    written = capfd.readouterr()
    assert written == ("", ""), written.err[-600:]  # no request logs, no raw errors


def test_connections_are_bounded(lodge):
    held = [socket.create_connection(("127.0.0.1", lodge.port)) for _ in range(owner_bridge.CONNECTIONS)]
    try:
        extra = socket.create_connection(("127.0.0.1", lodge.port))
        extra.settimeout(5)
        assert extra.recv(1) == b""  # closed at once while every slot is taken
        extra.close()
    finally:
        for conn in held:
            conn.close()
    assert call(lodge, "GET", "/sharing.css")[0] == 200
