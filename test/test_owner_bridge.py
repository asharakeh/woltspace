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
import time
from pathlib import Path
from typing import cast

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
    b = broker.Broker(tmp_path / "policy", node_uid=NODE, folders=tmp_path / "folders", folder_peers=(OWNER, BRIDGE),
                      folder_gated=False)  # as after the supervisor's ready line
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
                    b.answer(cast(socket.socket, Peer(conn, BRIDGE)), "owner")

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


def raw(lodge, head, body=b""):
    with socket.create_connection(("127.0.0.1", lodge.port), timeout=10) as conn:
        conn.sendall(head.format(port=lodge.port).replace("\n", "\r\n").encode("latin-1") + b"\r\n" + body)
        return conn.makefile("rb").read()


START = "POST /pair HTTP/1.1\nHost: 127.0.0.1:{port}\nOrigin: http://127.0.0.1:{port}\nContent-Type: application/json\n"


@pytest.mark.parametrize("extra, status", [
    ("Host: 127.0.0.1:{port}\nContent-Length: 2\n", 403), ("Origin: http://127.0.0.1:{port}\nContent-Length: 2\n", 403),
    ("Content-Length: 2\nContent-Length: 2\n", 403), ("Content-Type: application/json\nContent-Length: 2\n", 403),
    ("Authorization: Bearer x\nAuthorization: Bearer y\nContent-Length: 2\n", 403),
    ("Sec-Fetch-Site: same-origin\nSec-Fetch-Site: same-origin\nContent-Length: 2\n", 403),
    ("Transfer-Encoding: chunked\nContent-Length: 2\n", 413), ("Transfer-Encoding: identity\nContent-Length: 2\n", 413),
    ("Content-Length: \u00b2\n", 413), ("Content-Length: +2\n", 413), ("Content-Length: 2 \n", 413),
    ("Content-Length: 00002\n", 413), ("Content-Length: 99999999999999999999\n", 413)])
def test_ambiguous_framing_or_authority_is_refused_before_the_broker(lodge, extra, status):
    reply = raw(lodge, START + extra, b"{}")
    assert reply.startswith(f"HTTP/1.1 {status}".encode()) and reply.endswith(b"}") and lodge.seen == []


@pytest.mark.parametrize("body, length", [(b'{"code": "c"}', 40), (b"[" * 1024, 1024)])
def test_short_or_deeply_nested_bodies_get_the_fixed_refusal(lodge, body, length):
    with socket.create_connection(("127.0.0.1", lodge.port), timeout=10) as conn:
        conn.sendall(START.format(port=lodge.port).replace("\n", "\r\n").encode()
                     + f"Content-Length: {length}\r\n\r\n".encode() + body)
        conn.shutdown(socket.SHUT_WR)  # a short body ends here, before its announced length
        reply = conn.makefile("rb").read()
    assert reply.startswith(b"HTTP/1.1 400") and reply.endswith(b'{"result": "invalid"}') and lodge.seen == []


def test_every_connection_has_one_request_and_an_absolute_deadline(lodge, monkeypatch):
    assert b"Connection: close" in raw(lodge, "GET /sharing.css HTTP/1.1\nHost: 127.0.0.1:{port}\n")
    with socket.create_connection(("127.0.0.1", lodge.port), timeout=10) as conn:  # two pipelined: one answer
        conn.sendall(f"GET /sharing.css HTTP/1.1\r\nHost: 127.0.0.1:{lodge.port}\r\n\r\n".encode() * 2)
        assert conn.makefile("rb").read().count(b"HTTP/1.1 200") == 1
    monkeypatch.setattr(owner_bridge, "DEADLINE", 0.5)
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", lodge.port), timeout=10) as conn:
        for _ in range(30):  # a byte at a time, each well inside the per-read timeout
            try:
                conn.sendall(b"G")
            except OSError:
                break
            time.sleep(0.1)
        conn.settimeout(10)
        try:
            assert conn.recv(64) == b""  # closed by the bridge, with nothing written
        except ConnectionResetError:
            pass  # or reset: either way the slot is free
    assert time.monotonic() - started < 2.5  # cut at the deadline, not after 30 slow bytes


GOOD_STATUS = {"result": "ok", "provisioned": True, "grants": [{"path": "notes", "to": "beta"}]}


@pytest.mark.parametrize("route, body, reply", [
    ("/pair", {"code": "c"}, {"result": 5}), ("/pair", {"code": "c"}, {"result": ["denied"]}),
    ("/pair", {"code": "c"}, {"result": "ok", "token": 5}), ("/pair", {"code": "c"}, {"result": "ok", "token": "<b>"}),
    ("/folder-status", {"wolt": "alpha"}, {**GOOD_STATUS, "provisioned": "yes"}),
    ("/folder-status", {"wolt": "alpha"}, {**GOOD_STATUS, "grants": {"path": "notes"}}),
    ("/folder-status", {"wolt": "alpha"}, {**GOOD_STATUS, "grants": [{"path": "notes", "to": "beta", "id": "p-1"}]}),
    ("/folder-status", {"wolt": "alpha"}, {**GOOD_STATUS, "grants": [{"path": {"x": 1}, "to": "beta"}]}),
    ("/folder-status", {"wolt": "alpha"}, {**GOOD_STATUS, "grants": [{"path": "../x", "to": "beta"}]}),
    ("/folder-status", {"wolt": "alpha"}, {**GOOD_STATUS, "grants": [{"path": "notes", "to": "<img>"}]}),
    ("/folder-status", {"wolt": "alpha"}, {**GOOD_STATUS, "grants": [{"path": "notes", "to": "beta"}] * 17})])
def test_malformed_broker_replies_get_the_fixed_unavailable(lodge, monkeypatch, route, body, reply):
    monkeypatch.setattr(broker, "call", lambda request, path: reply)
    assert post(lodge, route, body, "a" * 64) == (503, {"result": "unavailable"})


def test_a_good_reply_is_rebuilt_field_by_field(lodge, monkeypatch):
    monkeypatch.setattr(broker, "call", lambda request, path: {**GOOD_STATUS, "id": "p-" + "a" * 32, "extra": [1]})
    assert post(lodge, "/folder-status", {"wolt": "alpha"}, "a" * 64) == (200, GOOD_STATUS)
