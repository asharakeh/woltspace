"""Owner page startup: root-reserved listeners inherited by a real broker and a real bridge process.

Distinct uids need the later host proof. Here every process is this test's uid, so the broker's kernel peer
check must refuse it on both owner routes even though it holds the reserved sockets' paths."""
import http.client
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from woltspace import dummy_broker, owner_bridge, owner_startup

ME = os.getuid()
OK = {"check": lambda path: None}  # protected() needs root-owned ancestors; the real check is tested below


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def run():
    with tempfile.TemporaryDirectory(prefix="os-") as short:  # AF_UNIX path limit
        yield Path(short) / "owner"


@pytest.mark.parametrize("text", ["12301 12301 8123\n", "12301 12302 80\n", "12301 12302 1000\n", "12301 12302 70000\n", "0 12302 8123\n",
                                  "12301  12302 8123\n", "12301 12302 8123", "12301 12302 8123\n\n", "١ 2 8123\n"])
def test_owner_page_is_off_unless_configured_and_refuses_bad_config(tmp_path, text):
    path = tmp_path / "owner-folders"
    assert owner_startup.read_config(path, **OK) is None  # absent: no listener, no bridge, no broker option
    path.write_text("12301 12302 8123\n")
    assert owner_startup.read_config(path, **OK) == (12301, 12302, 8123)
    with pytest.raises(ValueError):
        owner_startup.read_config(path)  # the real check: this file is not root-owned
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        owner_startup.read_config(path, **OK)


def test_reserve_binds_every_listener_privately_and_release_removes_only_them(run, monkeypatch):
    port, owners = free_port(), []
    real_chown = owner_startup.os.chown
    monkeypatch.setattr(owner_startup.os, "chown", lambda path, uid, gid: owners.append((Path(path).name, uid, gid))
                        or real_chown(path, ME, gid))
    held = owner_startup.reserve(12301, 12302, port, run, **OK)
    assert owners == [("pair.sock", 12301, -1), ("owner.sock", 12302, -1)]  # each to exactly its own peer
    try:
        assert oct(run.stat().st_mode & 0o777) == "0o755" and sorted(p.name for p in run.iterdir()) == ["owner.sock", "pair.sock"]
        for name in ("pair.sock", "owner.sock"):
            info = (run / name).stat()
            assert oct(info.st_mode & 0o777) == "0o600" and info.st_uid == ME
        assert held.http.getsockname() == ("127.0.0.1", port)
        assert held.broker_option() == f"owner={held.pair.fileno()},{held.owner.fileno()},12301,12302"
    finally:
        owner_startup.release(held)
    assert not run.exists() and held.http.fileno() == -1


def test_a_taken_port_or_leftover_directory_aborts_with_nothing_left(run):
    with socket.create_server(("127.0.0.1", 0)) as taken:
        with pytest.raises(OSError):
            owner_startup.reserve(ME, ME, taken.getsockname()[1], run, **OK)
    assert not run.exists()
    run.mkdir()
    (run / "pair.sock").write_text("left by someone else")
    with pytest.raises(FileExistsError):
        owner_startup.reserve(ME, ME, free_port(), run, **OK)
    assert (run / "pair.sock").read_text() == "left by someone else"  # never adopted or removed


def child_line(child):
    assert select.select([child.stdout], [], [], 5)[0]
    return child.stdout.readline()


def test_broker_and_bridge_inherit_the_listeners_and_keep_kernel_peer_checks(tmp_path, run):
    held = owner_startup.reserve(ME, ME, free_port(), run, **OK)
    store, policy, folders = tmp_path / "dummy", tmp_path / "policy", tmp_path / "folders"
    store.write_text("synthetic-only")
    policy.mkdir(mode=0o700)
    folders.mkdir(mode=0o700)
    pair, owner = held.pair.fileno(), held.owner.fileno()
    option = f"owner={pair},{owner},12301,12302"  # enrolled uids that this test process is not
    broker = subprocess.Popen([sys.executable, "-I", "-S", dummy_broker.__file__, str(store), str(policy),
                               str(run.parent / "admin.sock"), f"folders={folders}", option],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"},
                              pass_fds=(pair, owner), close_fds=True)
    bridge = None
    try:
        assert json.loads(child_line(broker)) == {"result": "accepted"}
        issue = {"op": "pair-issue"}
        assert dummy_broker.call(issue, run / "pair.sock") == {"result": "denied"}  # peer uid is not the owner
        assert dummy_broker.call({"op": "pair-redeem", "code": "a" * 32}, run / "owner.sock") == {"result": "denied"}
        assert sorted(p.name for p in run.iterdir()) == ["owner.sock", "pair.sock"]  # the broker bound nothing here
        bridge = owner_startup.start_bridge(held, drop=False)
        assert bridge is not None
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
                child.stdout.close()
                if child.stderr:
                    child.stderr.close()
        (run.parent / "admin.sock").unlink(missing_ok=True)
        for name in (dummy_broker.CREATE, dummy_broker.LAUNCH):
            (run.parent / name).unlink(missing_ok=True)
        owner_startup.release(held)
    assert broker.returncode is not None and bridge.returncode is not None


@pytest.mark.parametrize("option", ["owner=3,4,12301", "owner=x,4,12301,12302", "owner=999,998,12301,12302", "regular", "idle"])
def test_broker_refuses_anything_but_two_inherited_unix_listeners(tmp_path, option):
    store, policy, folders = tmp_path / "dummy", tmp_path / "policy", tmp_path / "folders"
    store.write_text("synthetic-only")
    policy.mkdir(mode=0o700)
    folders.mkdir(mode=0o700)
    with (open(tmp_path / "file", "w") as plain, socket.socket(socket.AF_UNIX) as idle,
          socket.socket(socket.AF_UNIX) as other):  # a file, and Unix sockets that are not listening
        fds = (plain.fileno(), idle.fileno(), other.fileno())
        if option in {"regular", "idle"}:
            first = fds[0] if option == "regular" else fds[2]
            option = f"owner={first},{fds[1]},12301,12302"
        with tempfile.TemporaryDirectory(prefix="ob-") as short:
            done = subprocess.run([sys.executable, "-I", "-S", dummy_broker.__file__, str(store), str(policy),
                                   str(Path(short) / "admin.sock"), f"folders={folders}", option],
                                  capture_output=True, env={"PATH": "/usr/bin:/bin"}, pass_fds=fds, timeout=10)
    assert (done.returncode, done.stdout, done.stderr) == (1, b"", b"")


def test_bridge_must_report_ready_and_refuses_a_foreign_listener(run, monkeypatch):
    held = owner_startup.reserve(ME, ME, free_port(), run, **OK)
    try:
        monkeypatch.setattr(owner_startup, "READY_SECONDS", 0.5)
        monkeypatch.setattr(owner_startup.sys, "executable", "/bin/true")  # exits without the readiness line
        assert owner_startup.start_bridge(held, drop=False) is None
    finally:
        owner_startup.release(held)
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


@pytest.mark.parametrize("reply, code", [({"result": "ok", "code": "a" * 32}, 0), ({"result": "denied"}, 1),
                                         ({"result": "ok", "code": "<b>"}, 1), (None, 1)])
def test_pair_command_shows_only_a_valid_code(run, capsys, reply, code):
    run.mkdir()
    if reply is not None:
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(run / "pair.sock"))
        server.listen()

        def answer():
            conn, _ = server.accept()
            with conn:
                assert json.loads(conn.makefile("rb").readline()) == {"op": "pair-issue"}
                conn.sendall(json.dumps(reply).encode() + b"\n")
        worker = threading.Thread(target=answer)
        worker.start()
    assert owner_startup.pair(run, 8123) == code
    if reply is not None:
        worker.join(5)
        server.close()
    out, err = capsys.readouterr()
    if code:
        assert (out, err) == ("", "Folder sharing pairing is unavailable.\n")
    else:
        assert out == f"Open http://127.0.0.1:8123/ and enter this one-time code within five minutes:\n{'a' * 32}\n"


def test_the_bridge_runs_as_its_own_identity_with_only_the_loopback_listener(run, monkeypatch):
    held = owner_startup.reserve(ME, ME, free_port(), run, **OK)
    seen = {}

    class Started:
        stdout = type("Out", (), {"readline": lambda self, n: b"accepted\n"})()

        def poll(self):
            return None

    def spawn(argv, **kw):
        seen.update(kw, argv=argv)
        return Started()

    try:
        monkeypatch.setattr(owner_startup.subprocess, "Popen", spawn)
        monkeypatch.setattr(owner_startup.select, "select", lambda r, w, x, t: (r, [], []))
        assert isinstance(owner_startup.start_bridge(held._replace(bridge_uid=12302)), Started)
        assert seen["pass_fds"] == (held.http.fileno(),) and str(held.http.fileno()) in seen["argv"]
    finally:
        owner_startup.release(held)
    assert (seen["user"], seen["group"], seen["extra_groups"]) == (12302, 12302, [])
    assert seen["close_fds"] and seen["env"] == {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"} and seen["cwd"] == "/"
    assert seen["argv"][1:3] == ["-I", "-c"] and seen["argv"][-1] == str(run / "owner.sock")
