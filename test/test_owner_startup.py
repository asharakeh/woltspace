"""Owner page startup: root-reserved listeners inherited by a real broker and a real bridge process.

Distinct uids and a real privileged-port host need the later host proof. Here every process is this test's
uid, so the broker's kernel peer check must refuse it on both owner routes even though it holds the paths."""
import http.client
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, cast

import pytest

from woltspace import dummy_broker, owner_bridge, owner_startup

ME = os.getuid()
OWNER, BRIDGE = 12301, 12302
OK: dict[str, Any] = {"check": lambda path: None, "denied": lambda port, uid: True}  # root-only facts, tested on their own below


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture(autouse=True)
def privileged_below(tmp_path, monkeypatch):
    """Model a host whose unprivileged threshold is above every test port; the real box reads 0."""
    threshold = tmp_path / "threshold-all"
    threshold.write_text("65536\n")
    monkeypatch.setattr(owner_startup, "THRESHOLD", threshold)
    return threshold


@pytest.fixture
def run():
    with tempfile.TemporaryDirectory(prefix="os-") as short:  # AF_UNIX path limit
        yield Path(short) / "owner"


@pytest.mark.parametrize("text, threshold", [
    ("12301 12301 80\n", "1024"), ("12301 12302 1024\n", "1024"), ("12301 12302 8123\n", "1024"),
    ("12301 12302 80\n", "0"), ("12301 12302 0\n", "1024"), ("0 12302 80\n", "1024"), ("12301  12302 80\n", "1024"),
    ("12301 12302 80", "1024"), ("12301 12302 80\n\n", "1024"), ("١ 2 80\n", "1024")])
def test_owner_page_is_off_unless_configured_on_a_privileged_port(tmp_path, text, threshold):
    path, start = tmp_path / "owner-folders", tmp_path / "threshold"
    start.write_text("1024\n")
    check = {"check": OK["check"], "threshold": start}
    assert owner_startup.read_config(path, **check) is None  # absent: no listener, no bridge, no broker option
    path.write_text("12301 12302 80\n")
    assert owner_startup.read_config(path, **check) == (12301, 12302, 80)
    with pytest.raises(ValueError):
        owner_startup.read_config(path, threshold=start)  # the real check: this file is not root-owned
    path.write_text(text, encoding="utf-8")
    start.write_text(threshold + "\n")  # "0", as in many containers: every port is claimable
    with pytest.raises(ValueError):
        owner_startup.read_config(path, **check)


def test_the_bind_proof_counts_only_a_refused_bind_as_that_identity():
    if ME == 0:
        pytest.skip("needs an ordinary test identity")
    assert owner_startup.ordinary_bind_denied(free_port(), ME + 1) is False  # cannot become it: no proof
    assert owner_startup.ordinary_bind_denied(free_port(), ME) is False  # this uid can bind a high port
    assert owner_startup.ordinary_bind_denied(free_port(), 0) is False


def test_reserve_binds_every_listener_exactly_under_any_umask(run, monkeypatch):
    port, owners = free_port(), []
    real_chown = owner_startup.os.chown
    monkeypatch.setattr(owner_startup.os, "chown", lambda path, uid, gid: owners.append((Path(path).name, uid, gid))
                        or real_chown(path, ME, gid))
    old = os.umask(0o077)
    try:
        held = owner_startup.reserve(OWNER, BRIDGE, port, run, **OK)
    finally:
        os.umask(old)
    try:
        assert owners == [("pair.sock", OWNER, -1), ("owner.sock", BRIDGE, -1)]  # each to exactly its own peer
        assert oct(run.stat().st_mode & 0o777) == "0o755"
        assert sorted(p.name for p in run.iterdir()) == ["origin", "owner.sock", "pair.sock"]
        assert oct((run / "origin").stat().st_mode & 0o777) == "0o644" and (run / "origin").read_text() == f"{OWNER} {port}\n"
        for name in ("pair.sock", "owner.sock"):
            assert oct((run / name).stat().st_mode & 0o777) == "0o600"
        assert held.http.getsockname() == ("127.0.0.1", port)
        pair, owner, control = held.broker_fds()
        assert held.broker_option() == f"owner={pair},{owner},{control},{OWNER},{BRIDGE}"
    finally:
        owner_startup.release(held)
    assert not run.exists() and held.http.fileno() == held.control.fileno() == -1


def test_a_claimable_or_taken_port_or_leftover_directory_aborts_with_nothing_left(run):
    with pytest.raises(ValueError):
        owner_startup.reserve(OWNER, BRIDGE, free_port(), run, check=OK["check"], denied=lambda port, uid: False)
    assert not run.exists()
    with socket.create_server(("127.0.0.1", 0)) as taken, pytest.raises(OSError):
        owner_startup.reserve(OWNER, BRIDGE, taken.getsockname()[1], run, **OK)
    assert not run.exists()
    run.mkdir()
    (run / "pair.sock").write_text("left by someone else")
    with pytest.raises(FileExistsError):
        owner_startup.reserve(OWNER, BRIDGE, free_port(), run, **OK)
    assert (run / "pair.sock").read_text() == "left by someone else"  # never adopted or removed


def test_owner_origin_rebinds_after_the_bridge_closed_a_client_connection(run):
    port = free_port()
    first = owner_startup.reserve(ME, ME, port, run, **OK)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
            connection, _ = first.http.accept()
            with connection:
                connection.settimeout(2)
                connection.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b""
                client.shutdown(socket.SHUT_WR)
                assert connection.recv(1) == b""
    finally:
        owner_startup.release(first)
    second = owner_startup.reserve(ME, ME, port, run, **OK)
    try:
        assert second.http.getsockname() == ("127.0.0.1", port)
    finally:
        owner_startup.release(second)


class Peer:
    def __init__(self, conn, uid):
        self.conn, self.uid = conn, uid

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def getsockopt(self, *args):
        return struct.pack("3i", os.getpid(), self.uid, os.getgid())


def ask(b, route, uid, request):
    server, client = socket.socketpair()
    with server, client:
        client.sendall(json.dumps(request).encode() + b"\n")
        b.answer(cast(socket.socket, Peer(server, uid)), route)
        return json.loads(client.makefile("rb").readline())


def test_pairing_opens_only_on_the_supervisors_word_and_ends_with_its_channel(tmp_path):
    for name in ("policy", "folders"):
        (tmp_path / name).mkdir(mode=0o700)
    b = dummy_broker.Broker(tmp_path / "policy", node_uid=12303, folders=tmp_path / "folders",
                            folder_peers=(OWNER, BRIDGE))  # closed by default
    pairing = b.folder_pairing
    assert pairing is not None
    issue = {"op": "pair-issue"}
    assert ask(b, "owner-pair", OWNER, issue) == {"result": "denied"}  # no ready bridge yet
    supervisor, broker_end = socket.socketpair()
    watcher = threading.Thread(target=pairing.watch, args=(broker_end,), daemon=True)
    watcher.start()
    supervisor.sendall(b"ready\n")
    deadline = time.monotonic() + 5
    while not pairing.ready:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    code = ask(b, "owner-pair", OWNER, issue)["code"]
    token = ask(b, "owner", BRIDGE, {"op": "pair-redeem", "code": ask(b, "owner-pair", OWNER, issue)["code"]})["token"]
    status = {"op": "folder-status", "wolt": "alpha", "token": token}
    assert ask(b, "owner", BRIDGE, status)["result"] == "unknown-wolt"  # authenticated: the broker answered
    supervisor.close()  # the bridge exited, or the supervisor stopped
    watcher.join(5)
    assert not watcher.is_alive() and not pairing.ready
    assert ask(b, "owner", BRIDGE, status) == {"result": "denied"}  # the session from this generation is gone
    assert ask(b, "owner", BRIDGE, {"op": "pair-redeem", "code": code}) == {"result": "denied"}
    assert ask(b, "owner-pair", OWNER, issue) == {"result": "denied"}  # and nothing new is issued


def child_line(child):
    assert select.select([child.stdout], [], [], 5)[0]
    return child.stdout.readline()


def test_broker_and_bridge_inherit_the_listeners_and_keep_kernel_peer_checks(tmp_path, run):
    held = owner_startup.reserve(ME, ME, free_port(), run, **OK)
    store, policy, folders = tmp_path / "dummy", tmp_path / "policy", tmp_path / "folders"
    store.write_text("synthetic-only")
    policy.mkdir(mode=0o700)
    folders.mkdir(mode=0o700)
    pair, owner, control = held.broker_fds()
    option = f"owner={pair},{owner},{control},{OWNER},{BRIDGE}"  # enrolled uids that this test process is not
    broker = subprocess.Popen([sys.executable, "-I", "-S", dummy_broker.__file__, str(store), str(policy),
                               str(run.parent / "admin.sock"), f"folders={folders}", option],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"},
                              pass_fds=held.broker_fds(), close_fds=True)
    bridge = None
    try:
        assert json.loads(child_line(broker)) == {"result": "accepted"}
        bridge = owner_startup.start_bridge(held, drop=False)
        assert bridge is not None
        owner_startup.announce(held)
        assert dummy_broker.call({"op": "pair-issue"}, run / "pair.sock") == {"result": "denied"}  # peer is not 12301
        assert dummy_broker.call({"op": "pair-redeem", "code": "a" * 32}, run / "owner.sock") == {"result": "denied"}
        assert owner_startup.request_code(run) is None
        assert sorted(p.name for p in run.iterdir()) == ["origin", "owner.sock", "pair.sock"]  # the broker bound nothing
        conn = http.client.HTTPConnection("127.0.0.1", held.port, timeout=10)
        conn.request("GET", "/")
        page = conn.getresponse()
        assert page.status == 200 and page.read() == (Path(owner_bridge.__file__).with_name("owner_page") / "index.html").read_bytes()
        conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", held.port, timeout=10)
        conn.request("POST", "/pair", json.dumps({"code": "a" * 32}),
                     {"Origin": f"http://127.0.0.1:{held.port}", "Content-Type": "application/json"})
        refused = conn.getresponse()
        assert (refused.status, json.loads(refused.read())) == (403, {"result": "denied"})  # bridge peer is not 12302
        conn.close()
    finally:
        for child in (bridge, broker):
            if child is not None:
                child.terminate()
                child.wait(timeout=5)
                for stream in (child.stdout, child.stderr):
                    if stream:
                        stream.close()
        for name in ("admin.sock", dummy_broker.CREATE, dummy_broker.LAUNCH):
            (run.parent / name).unlink(missing_ok=True)
        owner_startup.release(held)
    assert broker.returncode is not None and bridge.returncode is not None


@pytest.mark.parametrize("option", ["owner=3,4,5,12301", "owner=x,4,5,12301,12302", "owner=999,998,997,12301,12302",
                                    "regular", "idle", "control"])
def test_broker_refuses_anything_but_two_inherited_unix_listeners_and_a_channel(tmp_path, option):
    store, policy, folders = tmp_path / "dummy", tmp_path / "policy", tmp_path / "folders"
    store.write_text("synthetic-only")
    policy.mkdir(mode=0o700)
    folders.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="ob-") as short, \
            open(tmp_path / "file", "w") as plain, socket.socket(socket.AF_UNIX) as idle, \
            socket.socket(socket.AF_UNIX) as other:  # a file, and Unix sockets that are not listening
        listening = [socket.socket(socket.AF_UNIX) for _ in range(2)]
        for index, server in enumerate(listening):
            server.bind(str(Path(short) / f"l{index}"))
            server.listen()
        fds = [plain.fileno(), idle.fileno(), other.fileno(), *(s.fileno() for s in listening)]
        first, second, channel = {"regular": fds[:3], "idle": [fds[2], fds[1], fds[3]],
                                  "control": [fds[3], fds[4], fds[0]]}.get(option, [0, 0, 0])
        if option in {"regular", "idle", "control"}:
            option = f"owner={first},{second},{channel},12301,12302"
        done = subprocess.run([sys.executable, "-I", "-S", dummy_broker.__file__, str(store), str(policy),
                               str(Path(short) / "admin.sock"), f"folders={folders}", option],
                              capture_output=True, env={"PATH": "/usr/bin:/bin"}, pass_fds=fds, timeout=10, check=False)
        for server in listening:
            server.close()
    assert (done.returncode, done.stdout, done.stderr) == (1, b"", b"")


@pytest.mark.parametrize("script", ["exit 0", "printf acc; exec sleep 30", "printf 'accepted\\nmore'; exec sleep 30"])
def test_the_bridge_must_report_ready_within_the_bound_or_is_reaped(run, monkeypatch, tmp_path, script):
    held = owner_startup.reserve(ME, ME, free_port(), run, **OK)
    fake = tmp_path / "fake-python"
    fake.write_text(f"#!/bin/sh\n{script}\n")
    fake.chmod(0o755)
    started = []
    real = owner_startup.subprocess.Popen
    monkeypatch.setattr(owner_startup.subprocess, "Popen", lambda *a, **kw: started.append(real(*a, **kw)) or started[-1])
    monkeypatch.setattr(owner_startup, "READY_SECONDS", 0.5)
    monkeypatch.setattr(owner_startup.sys, "executable", str(fake))
    try:
        begun = time.monotonic()
        assert owner_startup.start_bridge(held, drop=False) is None  # never a buffered read past the deadline
        assert time.monotonic() - begun < 3
        assert started[0].returncode is not None and started[0].stdout.closed  # this exact child, reaped
    finally:
        owner_startup.release(held)


def test_bridge_main_refuses_a_foreign_listener():
    with socket.socket(socket.AF_UNIX) as wrong:  # main takes over (and closes) the descriptor it is given
        assert owner_bridge.main([str(os.dup(wrong.fileno())), "/run/x.sock"]) == 1
    assert owner_bridge.main(["1"]) == 1 and owner_bridge.main(["x", "/run/x.sock"]) == 1
    idle = socket.socket()
    idle.bind(("127.0.0.1", 0))  # loopback, but never listening: not the supervisor's listener
    result = []
    worker = threading.Thread(target=lambda: result.append(owner_bridge.main([str(idle.detach()), "/run/x.sock"])),
                              daemon=True)
    worker.start()
    worker.join(5)
    assert result == [1]


def test_the_bridge_runs_as_its_own_identity_with_only_the_loopback_listener(run, monkeypatch):
    held = owner_startup.reserve(ME, ME, free_port(), run, **OK)
    seen = {}
    read, write = os.pipe()
    os.write(write, b"accepted\n")
    os.close(write)

    class Started:
        stdout = os.fdopen(read, "rb")

        def poll(self):
            return None

    def spawn(argv, **kw):
        seen.update(kw, argv=argv)
        return Started()

    try:
        monkeypatch.setattr(owner_startup.subprocess, "Popen", spawn)
        assert isinstance(owner_startup.start_bridge(held._replace(bridge_uid=BRIDGE, bridge_gid=BRIDGE + 7)), Started)
        assert seen["pass_fds"] == (held.http.fileno(),) and str(held.http.fileno()) in seen["argv"]
    finally:
        Started.stdout.close()
        owner_startup.release(held)
    assert (seen["user"], seen["group"], seen["extra_groups"]) == (BRIDGE, BRIDGE + 7, [])  # the account's own gid
    assert seen["close_fds"] and seen["env"] == {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"} and seen["cwd"] == "/"
    assert seen["argv"][1:3] == ["-I", "-c"] and seen["argv"][-1] == str(run / "owner.sock")


@pytest.mark.parametrize("reply, code", [({"result": "ok", "code": "a" * 32}, "a" * 32), ({"result": "denied"}, None),
                                         ({"result": "ok", "code": "<b>"}, None), (None, None)])
def test_the_code_request_is_typed_and_writes_nothing(run, capfd, reply, code):
    run.mkdir()
    server = worker = None
    if reply is not None:
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(run / "pair.sock"))
        server.listen()

        def answer(server=server):
            conn, _ = server.accept()
            with conn:
                assert json.loads(conn.makefile("rb").readline()) == {"op": "pair-issue"}
                conn.sendall(json.dumps(reply).encode() + b"\n")
        worker = threading.Thread(target=answer)
        worker.start()
    assert owner_startup.request_code(run) == code
    if worker is not None and server is not None:
        worker.join(5)
        server.close()
    assert capfd.readouterr() == ("", "")  # no terminal handoff: only the trusted launcher may show a code


def test_a_port_at_or_above_this_namespaces_threshold_is_refused_before_anything_exists(run, privileged_below):
    privileged_below.write_text("1024\n")
    with pytest.raises(ValueError):
        owner_startup.reserve(OWNER, BRIDGE, 1024, run, **OK)
    assert not run.exists()


@pytest.mark.parametrize("case", ["good", "not-root", "mode", "link", "shape", "port", "missing"])
def test_the_published_origin_is_read_only_from_a_root_owned_exact_file(tmp_path, monkeypatch, privileged_below, case):
    run = tmp_path / "owner"
    run.mkdir()
    origin = run / "origin"
    origin.write_text({"shape": "12301 80 extra\n", "port": "12301 70000\n"}.get(case, "12301 80\n"))
    origin.chmod(0o600 if case == "mode" else 0o644)
    if case == "link":
        origin.rename(run / "real")
        origin.symlink_to(run / "real")
    if case == "missing":
        origin.unlink()
    monkeypatch.setattr(owner_startup, "ROOT_UID", -1 if case == "not-root" else ME)  # this test's files stand in for root's
    def read():
        return owner_startup.read_origin(run, check=lambda path: None, threshold=privileged_below)

    if case == "good":
        assert read() == (12301, 80)
    else:
        with pytest.raises((OSError, ValueError)):
            read()
    with pytest.raises(ValueError):
        owner_startup.read_origin(run, threshold=privileged_below)  # the real check: this directory is not root's
