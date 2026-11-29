"""Owner-managed private folders through the broker service (revised B1, owner 5445).

The broker owns a 0700 store; a launch reaches it only with typed, bounded requests on its own bound
channel. Synthetic ids, names and bytes only; the real uid split (broker 990, workers 991) is hosted.
"""
import base64
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
from typing import Any

import pytest

from test_dummy_broker import ask, attach_channel, enrolled, rows, until
from woltspace import broker_startup, dummy_broker as broker, protected_stock

HELPER = Path(__file__).resolve().parents[1] / "container" / "wolt-folder"


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "ADMIN_UID", os.getuid())
    path = tmp_path / "policy"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def folders(tmp_path):
    path = tmp_path / "folders"
    path.mkdir(mode=0o700)
    return path


def admin(b, op, wolt, path=None, to=None):
    return ask(b, {"op": op, "wolt": wolt, **({"path": path, "to": to} if op != "provision" else {})})


class Launch:
    """One bound worker channel, as the supervisor holds it."""

    def __init__(self, b, principal, session):
        self.end, self.worker = socket.socketpair(type=socket.SOCK_SEQPACKET)
        self.worker.settimeout(5)
        assert attach_channel(b, principal, session, self.end) == "ok"
        self.end.close()
        self.hello = json.loads(self.worker.recv(256))
        self.hello.pop("result")

    def __call__(self, **args):
        self.worker.send(json.dumps({**self.hello, "folder": args}).encode())
        return json.loads(self.worker.recv(broker.FolderStore.FRAME + 1))

    def put(self, path, data):
        return self(op="write", path=path, data=base64.b64encode(data).decode())["result"]

    def cat(self, path, share=None):
        reply = self(op="read", path=path, **({"share": share} if share else {}))
        return base64.b64decode(reply["data"]) if reply["result"] == "ok" else reply["result"]

    def names(self, **args):
        return [entry[:2] for entry in self(op="list", **args)["entries"]]

    def close(self):
        self.worker.close()


@pytest.fixture
def lodge(store, folders):
    b = broker.Broker(store, node_uid=os.getuid(), folders=folders)
    ids = {name: enrolled(b, name) for name in ("alpha", "beta")}
    assert admin(b, "provision", "alpha") == {"result": "ok", "id": ids["alpha"]}
    launches = []

    def launch(name, session=None, principal=None):
        launches.append(Launch(b, principal or ids[name], session or f"{name}-{len(launches)}"))
        return launches[-1]

    yield b, ids, launch
    for one in launches:
        one.close()
    until(lambda: not b.authz.bindings)


def test_a_v3_registry_migrates_with_its_rows_and_no_folder_policy(store):
    with sqlite3.connect(store / "registry.db") as conn:
        conn.executescript(f"{broker.TABLES}{broker.CREATES}{broker.SESSION_COLUMN} PRAGMA user_version = 3;"
                           " INSERT INTO principals (id, name) VALUES ('p-" + "1" * 32 + "', 'wolt-a');")
    (store / "registry.db").chmod(0o600)
    broker.Broker(store)
    assert rows(store, "PRAGMA user_version") == [(4,)]
    assert rows(store, "SELECT id, name FROM principals") == [("p-" + "1" * 32, "wolt-a")]
    assert rows(store, "SELECT * FROM folders") == rows(store, "SELECT * FROM shares") == []
    fresh = store.parent / "fresh"
    fresh.mkdir(mode=0o700)
    broker.Broker(fresh)
    assert broker.contract(sqlite3.connect(fresh / "registry.db")) == broker.contract(
        sqlite3.connect(store / "registry.db"))


@pytest.mark.parametrize("absolute", [False, True])
def test_restored_noncanonical_ids_cannot_open_or_create_outside_store(store, folders, absolute):
    external = folders.parent / "separate"
    external.mkdir(mode=0o700)
    sentinel = external / ".tmp-deadbeefdeadbeef"
    sentinel.write_bytes(b"keep")
    missing = folders.parent / "missing"
    registered_id = str(external) if absolute else "../separate"
    unregistered_id = str(missing) if absolute else "../missing"

    with broker.open_registry(store) as db:
        db.executemany("INSERT INTO principals (id, name) VALUES (?, ?)",
                       [(registered_id, "alpha"), (unregistered_id, "beta")])
        db.execute("INSERT INTO folders VALUES (?)", (registered_id,))

    restored = broker.Broker(store, folders=folders)
    assert sentinel.read_bytes() == b"keep"
    assert admin(restored, "provision", "alpha") == {"result": "unavailable"}
    assert admin(restored, "provision", "beta") == {"result": "unavailable"}
    assert sentinel.read_bytes() == b"keep"
    assert not missing.exists()
    assert rows(store, "SELECT principal FROM folders") == [(registered_id,)]


def test_without_a_folder_volume_nothing_is_provisioned_or_served(store):
    b = broker.Broker(store, node_uid=os.getuid())
    alpha = enrolled(b, "alpha")
    assert admin(b, "provision", "alpha") == {"result": "unavailable"}
    a = Launch(b, alpha, "alpha-1")
    assert a(op="list") == {"result": "unavailable"}
    a.close()
    until(lambda: not b.authz.bindings)


def test_own_root_manages_notes_and_directories(lodge, folders):
    _, ids, launch = lodge
    a = launch("alpha")
    assert a(op="mkdir", path="notes")["result"] == "ok"
    assert a.put("notes/today.md", b"first\n") == "ok"
    assert a.put("notes/today.md", b"second version\n") == "ok"  # replaced whole
    assert a.cat("notes/today.md") == b"second version\n"
    assert a.names() == [["notes", "d"]]
    assert a(op="list", path="notes") == {"result": "ok", "entries": [["today.md", "f", 15]]}
    assert a(op="mkdir", path="archive")["result"] == "ok"
    assert a(op="move", path="notes/today.md", to="archive/today.md")["result"] == "ok"
    assert a(op="move", path="archive/today.md", to="notes")["result"] == "exists"
    assert a.put("notes", b"x") == "exists"  # a directory is never replaced by a file
    assert a.cat("archive") == "invalid" and a.cat("archive/gone.md") == "missing"
    assert a(op="remove", path="archive")["result"] == "not-empty"
    assert a(op="remove", path="archive/today.md")["result"] == "ok"
    assert a(op="remove", path="archive")["result"] == "ok"
    assert a.put("big", b"x" * broker.FolderStore.FILE) == "ok" and a.put("bigger", b"x" * 32769) == "too-large"
    root = folders / ids["alpha"]
    for path in [folders, *root.rglob("*")]:  # one owner, two modes: no other uid can traverse
        info = path.lstat()
        assert info.st_uid == os.geteuid() and not path.name.startswith(".")
        assert stat.S_IMODE(info.st_mode) == (0o700 if stat.S_ISDIR(info.st_mode) else 0o600)


@pytest.mark.parametrize("path", ["..", "a/../b", ".tmp-1", "/abs", "a//b", "a/", "/".join("d" * 9), "x" * 129, 7, ""])
def test_request_paths_are_relative_bounded_and_plain(lodge, path):
    _, _, launch = lodge
    a = launch("alpha")
    assert a(op="read", path=path) == {"result": "invalid"}
    assert a(op="mkdir", path=path) == {"result": "invalid"}


@pytest.mark.parametrize("request_", [{"op": "chmod", "path": "x"}, {"op": "read"}, {"op": "read", "path": "x", "extra": 1},
                                      {"op": "write", "path": "x"}, {"op": "write", "path": "x", "data": "!!"},
                                      {"op": "list", "share": "1"}, {"op": "list", "share": 0}, {"op": "list", "share": 9}])
def test_only_typed_requests_are_served(lodge, request_):
    _, _, launch = lodge
    assert launch("alpha")(**request_)["result"] == "invalid"


def test_oversized_frames_are_refused(lodge):
    _, _, launch = lodge
    a = launch("alpha")
    a.worker.send(json.dumps({**a.hello, "folder": {"op": "list", "pad": "x" * broker.FolderStore.FRAME}}).encode())
    assert json.loads(a.worker.recv(256)) == {"result": "invalid"}


def test_links_and_foreign_entries_in_the_store_are_never_followed(lodge, folders):
    _, ids, launch = lodge
    a = launch("alpha")
    root = folders / ids["alpha"]
    (folders / "outside").mkdir(mode=0o700)
    (folders / "outside/secret").write_text("synthetic\n")
    (root / "jump").symlink_to(folders / "outside")
    (root / "file-link").symlink_to(folders / "outside/secret")
    os.mkfifo(root / "pipe", 0o600)
    assert a.cat("jump/secret") == "invalid" and a.cat("file-link") == "invalid" and a.cat("pipe") == "invalid"
    assert a(op="list", path="jump") == {"result": "invalid"}
    assert a.names() == []  # neither links nor pipes are listed


def test_caps_bound_each_directory_and_tree(lodge, monkeypatch):
    _, _, launch = lodge
    monkeypatch.setattr(broker.FolderStore, "ENTRIES", 2)
    a = launch("alpha")
    assert [a.put(n, b"x") for n in ("a", "b", "c")] == ["ok", "ok", "full"]
    assert a(op="mkdir", path="d")["result"] == "full"
    assert a.put("a", b"replaced") == "ok"  # a replacement adds no entry
    monkeypatch.setattr(broker.FolderStore, "ENTRIES", 256)
    monkeypatch.setattr(broker.FolderStore, "TREE", 3)
    assert a(op="mkdir", path="d")["result"] == "ok" and a.put("d/e", b"x") == "full"


def test_a_share_is_read_only_live_numbered_per_launch_and_revoked_now(lodge):
    b, ids, launch = lodge
    a = launch("alpha")
    early = launch("beta")  # bound before the share: the next start or resume brings it into view
    assert a(op="mkdir", path="notes")["result"] == a(op="mkdir", path="private")["result"] == "ok"
    assert a.put("notes/plan.md", b"v1\n") == a.put("private/diary.md", b"secret\n") == "ok"
    assert admin(b, "share", "alpha", "missing", "beta")["result"] == "missing"
    assert admin(b, "share", "alpha", "notes", "beta") == {"result": "ok", "id": ids["alpha"]}
    assert early(op="shares") == {"result": "ok", "shares": []} and early.cat("plan.md", 1) == "invalid"
    r = launch("beta")
    assert r(op="shares") == {"result": "ok", "shares": [[1, "alpha", "notes"]]}
    assert r(op="list", share=1) == {"result": "ok", "entries": [["plan.md", "f", 3]]}
    assert r.cat("plan.md", 1) == b"v1\n"
    assert a.put("notes/plan.md", b"v2 after the source edit\n") == "ok"
    assert r.cat("plan.md", 1) == b"v2 after the source edit\n"  # live, in the same binding
    for mutation in ({"op": "write", "path": "x", "data": "eA=="}, {"op": "mkdir", "path": "x"},
                     {"op": "remove", "path": "plan.md"}, {"op": "move", "path": "plan.md", "to": "y"}):
        assert r(share=1, **mutation) == {"result": "denied"}
    assert r.cat("../private/diary.md", 1) == "invalid" and r(op="list") == {"result": "denied"}  # no own root
    assert a(op="remove", path="notes/plan.md")["result"] == "ok"  # contents stay the source's to manage
    assert a.put("notes/plan.md", b"v3\n") == "ok"
    assert a(op="move", path="notes", to="moved")["result"] == "shared"  # a bound share root stays put
    assert a(op="remove", path="notes")["result"] == "shared"
    assert ask(b, {"op": "rename", "wolt": "beta", "to": "gamma"})["result"] == "ok"  # the id keeps the share
    assert r.cat("plan.md", 1) == b"v3\n"
    assert admin(b, "unshare", "alpha", "notes", "gamma") == {"result": "ok"}
    assert r.cat("plan.md", 1) == "denied" and r(op="shares") == {"result": "ok", "shares": []}  # revoked now
    assert launch("beta", principal=ids["beta"])(op="shares")["shares"] == []  # and on the next launch
    assert a(op="move", path="notes", to="moved")["result"] == "ok"  # no longer bound by a share
    newcomer = enrolled(b, "beta")  # a new wolt under the old name inherits nothing
    assert newcomer != ids["beta"] and launch("beta", principal=newcomer)(op="shares")["shares"] == []


def test_a_recreated_share_is_a_new_grant_that_only_a_new_launch_binds(lodge):
    b, ids, launch = lodge
    a = launch("alpha")
    assert a(op="mkdir", path="notes")["result"] == "ok" and a.put("notes/n.md", b"same tuple\n") == "ok"
    assert admin(b, "share", "alpha", "notes", "beta")["result"] == "ok"
    old = launch("beta")
    assert old.cat("n.md", 1) == b"same tuple\n"
    assert admin(b, "unshare", "alpha", "notes", "beta") == {"result": "ok"}
    assert admin(b, "share", "alpha", "notes", "beta")["result"] == "ok"  # the same source, path and recipient
    assert old.cat("n.md", 1) == "denied" and old(op="shares") == {"result": "ok", "shares": []}
    assert launch("beta").cat("n.md", 1) == b"same tuple\n"  # a fresh start or resume binds the new grant
    assert admin(b, "share", "alpha", "notes", "beta")["result"] == "ok"  # a repeat keeps the grant it has
    assert launch("beta").cat("n.md", 1) == b"same tuple\n"


def test_the_relay_frames_requests_strictly(tmp_path):
    asked = []

    class Recorder:
        def folder(self, args, timeout):
            asked.append(("folder", args))
            return {"result": "ok"}

        def ask(self, action, timeout):
            asked.append(("notice", action))
            return "ok"

    request, reply = (os.pipe() for _ in range(2))
    for fd in (request[0], reply[0]):
        os.set_blocking(fd, False)
    stopped = threading.Event()
    relay = threading.Thread(target=protected_stock.relay_notices, args=(request[0], reply[1], Recorder(), stopped))
    relay.start()
    smuggled = b'aaaaaaaa {"op": "list"}'  # the tail of an oversized line is never a request of its own
    os.write(request[1], b"b" * protected_stock.LINE)  # a whole line just over the bound is skipped
    os.write(request[1], b"b" * 40 + b"\n")
    for data in (b"c" * (protected_stock.LINE + 1),  # overflows while pending: dropped through its newline
                 b"cccc " + smuggled + b"\n",
                 b"dddddddd \n", b"eeeeeeee{\"op\": \"list\"}\n", b"ffffffff  \n",  # not a bare tag, not a request
                 b"11111111\n", b'22222222 {"op": "shares"}\n'):
        os.write(request[1], data)
    deadline = threading.Event()
    for _ in range(100):
        if len(asked) >= 2:
            break
        deadline.wait(.05)
    stopped.set()
    relay.join(5)
    assert asked == [("notice", "telegram.notice"), ("folder", {"op": "shares"})]
    answers = os.read(reply[0], 4096).splitlines()
    assert answers == [b'ffffffff {"result": "invalid"}', b"11111111 ok", b'22222222 {"result": "ok"}']
    for fd in (*request, *reply):
        os.close(fd)


def test_an_attach_overtaken_by_retire_publishes_nothing(lodge, monkeypatch):
    b, ids, launch = lodge
    channels, original = b.worker_channels, b.worker_channels.decision

    def retire_first(principal, result, change=None, snapshot=None):
        if snapshot is not None:  # after the in-memory check, before the writer step that would publish
            assert b.apply({"op": "retire", "wolt": "alpha"})["result"] == "ok"
        return original(principal, result, change, snapshot)

    monkeypatch.setattr(channels, "decision", retire_first)
    end, worker = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with end, worker:
        assert attach_channel(b, ids["alpha"], "alpha-late", end) == "denied"
        assert "alpha-late" not in b.authz.bindings and not channels.channels
    assert rows(b.policy_dir, "SELECT result FROM audit WHERE op = 'attach'")[-1] == ("denied",)


def load_helper(monkeypatch, seconds):
    import importlib.machinery
    import types
    loader = importlib.machinery.SourceFileLoader("wolt_folder_helper", str(HELPER))
    module = types.ModuleType(loader.name)
    loader.exec_module(module)
    monkeypatch.setattr(module, "ANSWER_SECONDS", seconds)
    return module


def test_the_helper_never_waits_past_its_deadline(tmp_path, monkeypatch):
    import time
    action, home = tmp_path / "action", tmp_path / "home"
    action.mkdir()
    home.mkdir()
    for name in ("request", "reply"):
        os.mkfifo(action / name, 0o600)
    monkeypatch.setenv("HOME", str(home))
    helper = load_helper(monkeypatch, 1)
    assert helper.ask({"op": "list"}) == {"result": "unavailable"}  # no supervisor holds the pipe: no block
    held = [os.open(action / name, os.O_RDWR | os.O_NONBLOCK) for name in ("request", "reply")]
    try:
        while True:  # a supervisor that never reads: the pipe is full
            try:
                os.write(held[0], b"x" * 4096)
            except BlockingIOError:
                break
        started = time.monotonic()
        assert helper.ask({"op": "write", "path": "big", "data": "eA==" * 8192}) == {"result": "unknown"}
        assert time.monotonic() - started < 5
    finally:
        for fd in held:
            os.close(fd)


def test_reading_a_directory_closes_its_descriptor_every_time(lodge):
    b, ids, launch = lodge
    a = launch("alpha")
    assert a(op="mkdir", path="notes")["result"] == "ok" and a.put("notes/n.md", b"still served\n") == "ok"
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(300):
        assert a.cat("notes") == "invalid"
    assert len(os.listdir("/proc/self/fd")) <= before  # no growth: a leak would add one per refused read
    assert a.cat("notes/n.md") == b"still served\n"
    assert admin(b, "share", "alpha", "notes", "beta")["result"] == "ok"  # and owner commands still work


def test_a_restored_directory_lists_within_the_cap(lodge, folders, monkeypatch):
    _, ids, launch = lodge
    monkeypatch.setattr(broker.FolderStore, "ENTRIES", 3)
    root = folders / ids["alpha"]
    for n in range(5):  # more entries than a worker could have made, as a restore may bring
        (root / f"n{n}").write_bytes(b"x")
    (root / ("long" * 20)).write_bytes(b"x")  # not an addressable name: never listed
    reply = launch("alpha")(op="list")
    assert reply == {"result": "ok", "entries": [[f"n{n}", "f", 1] for n in range(3)], "truncated": True}


def test_the_helper_keeps_unknown_for_ambiguous_effects(monkeypatch, capsys):
    helper = load_helper(monkeypatch, 1)
    monkeypatch.setattr(helper.sys, "stdin", type("I", (), {"buffer": __import__("io").BytesIO(b"x")})())
    for word, code in (("busy", 4), ("storage-error", 5), ("denied", 3)):
        monkeypatch.setattr(helper, "ask", lambda args, word=word: {"result": word})
        assert helper.main(["put", "note"]) == code
    assert capsys.readouterr().err.split() == ["unavailable", "unknown", "denied"]


def test_retire_ends_shares_and_keeps_data(lodge, folders):
    b, ids, launch = lodge
    a = launch("alpha")
    assert a(op="mkdir", path="notes")["result"] == "ok" and a.put("notes/n.md", b"kept\n") == "ok"
    assert admin(b, "share", "alpha", "notes", "beta")["result"] == "ok"
    r = launch("beta")
    assert ask(b, {"op": "retire", "wolt": "alpha"})["result"] == "ok"
    assert r.cat("n.md", 1) == "denied" and rows(b.policy_dir, "SELECT * FROM shares") == []
    assert (folders / ids["alpha"] / "notes/n.md").read_bytes() == b"kept\n"
    assert rows(b.policy_dir, "SELECT * FROM folders") == [(ids["alpha"],)]


def test_ended_or_foreign_bindings_are_refused(lodge):
    _, ids, launch = lodge
    a = launch("alpha", "alpha-x")
    a.worker.send(json.dumps({**a.hello, "principal": ids["beta"], "folder": {"op": "list"}}).encode())
    assert json.loads(a.worker.recv(256)) == {"result": "denied"}
    replacement = launch("alpha", "alpha-x")  # resume: the old binding is retired
    assert a.worker.recv(256) == b""
    assert replacement(op="list")["result"] == "ok"


def test_a_failed_replace_keeps_the_old_bytes_and_no_temporary(lodge, folders, monkeypatch):
    b, ids, launch = lodge
    a = launch("alpha")
    assert a.put("note", b"old\n") == "ok"
    real = os.rename

    def failing(src, dst, **kw):
        if str(src).startswith(".tmp-"):
            raise OSError(5, "synthetic I/O error")
        return real(src, dst, **kw)

    monkeypatch.setattr(os, "rename", failing)
    assert a.put("note", b"new\n") == "unavailable"
    monkeypatch.setattr(os, "rename", real)
    assert a.cat("note") == b"old\n"
    assert [p.name for p in (folders / ids["alpha"]).iterdir()] == ["note"]
    (folders / ids["alpha"] / ".tmp-deadbeefdeadbeef").write_bytes(b"crash")
    foreign = folders / ids["beta"] / ".tmp-deadbeefdeadbeef"
    foreign.parent.mkdir(mode=0o700)
    foreign.write_bytes(b"unrelated")
    restarted = broker.Broker(b.policy_dir, folders=folders)
    assert admin(restarted, "provision", "beta") == {"result": "unavailable"}
    assert foreign.read_bytes() == b"unrelated"
    assert [p.name for p in (folders / ids["alpha"]).iterdir()] == ["note"]


def test_the_store_must_be_private_to_the_service(folders):
    folders.chmod(0o750)
    with pytest.raises(ValueError):
        broker.FolderStore(folders)


def test_ordinary_tools_use_the_helper_through_the_supervisor_relay(lodge, tmp_path):
    _, _, launch = lodge
    a = launch("alpha")
    action, home = tmp_path / "launch/action", tmp_path / "launch/home"
    action.mkdir(parents=True)
    home.mkdir()
    for name in ("request", "reply"):
        os.mkfifo(action / name, 0o600)
    pipes = [os.open(action / name, os.O_RDWR | os.O_NONBLOCK) for name in ("request", "reply")]
    stopped = threading.Event()
    relay = threading.Thread(target=protected_stock.relay_notices,
                             args=(*pipes, protected_stock.Channel(a.worker, a.hello), stopped), daemon=True)
    relay.start()
    helper = f"{sys.executable} -I {HELPER}"
    shell = lambda script: subprocess.run(["sh", "-c", script], env={"PATH": "/usr/bin:/bin", "HOME": str(home)},
                                          capture_output=True, text=True, timeout=30)
    try:
        done = shell(f"{helper} mkdir notes && printf 'line one\\nline two\\n' | {helper} put notes/a.md"
                     f" && {helper} cat notes/a.md | grep -c line && {helper} ls notes")
        assert done.returncode == 0, done.stderr
        assert done.stdout.splitlines() == ["2", "f 18 a.md"]
        missing = shell(f"{helper} cat notes/none.md")
        assert (missing.returncode, missing.stderr.strip()) == (7, "missing")
        big = shell(f"head -c 40000 /dev/zero | {helper} put big")
        assert (big.returncode, big.stderr.strip()) == (9, "too-large")
        assert shell(f"{helper} chmod 000 notes/a.md").returncode == 2  # there is no metadata operation
        moved = shell(f"{helper} mv notes/a.md notes/b.md && {helper} ls notes")
        assert moved.stdout == "f 18 b.md\n", moved.stderr
        large = shell(f"head -c 32768 /dev/zero | {helper} put full && {helper} cat full | wc -c")
        assert large.stdout.strip() == "32768", large.stderr  # a whole 32 KiB file crosses the relay
    finally:
        stopped.set()
        relay.join(5)
        for fd in pipes:
            os.close(fd)


def test_startup_hands_over_only_a_prepared_folder_volume(tmp_path, monkeypatch):
    monkeypatch.setattr(broker_startup, "protected", lambda _: None)
    monkeypatch.setattr(broker_startup, "FOLDERS", tmp_path / "absent")
    assert broker_startup.prepare_folders() == []  # unconfigured: no private storage
    (tmp_path / "absent").mkdir()
    with pytest.raises(ValueError):  # a plain directory is not the dedicated volume
        broker_startup.prepare_folders()


def folder_peer(b, route, request, uid=None):
    """Use a real frame and default peer credentials. Synthetic UIDs exercise the enrolled roles."""
    server, client = socket.socketpair()
    with server, client:
        class Peer:
            def __getattr__(self, name):
                return getattr(server, name)

            def getsockopt(self, *args):
                assert args == (socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                return broker.struct.pack("3i", os.getpid(), uid, os.getgid())

        client.sendall(json.dumps(request).encode() + b"\n")
        b.answer(server if uid is None else Peer(), route)
        return json.loads(client.makefile("rb").readline(broker.MAX_REPLY))


@pytest.mark.parametrize("peers", [(0, 12302), (12301, 12301), (12301, 990), (991, 12302), (12301, 12303)])
def test_folder_pairing_rejects_overlapping_identities(store, folders, peers):
    with pytest.raises(ValueError, match="invalid folder owner identities"):
        broker.Broker(store, node_uid=12303, folders=folders, folder_peers=peers)


def test_native_folder_pairing_excludes_the_enrolled_worker():
    with pytest.raises(ValueError, match="invalid folder owner identities"):
        broker.FolderPairing(1800, 1700, 1600, worker_uid=1800)


def test_folder_pairing_only_allows_enrolled_peers_and_current_memory_credentials(store, folders, monkeypatch):
    owner_uid, bridge_uid = 12301, 12302
    now = [1000]
    monkeypatch.setattr(broker, "time", type("Clock", (), {"monotonic": lambda: now[0]}))
    config: dict[str, Any] = {"node_uid": 12303, "folders": folders, "folder_peers": (owner_uid, bridge_uid),
                              "folder_gated": False}
    b = broker.Broker(store, **config)
    alpha, beta = enrolled(b, "alpha"), enrolled(b, "beta")
    assert admin(b, "provision", "alpha")["result"] == "ok"
    (folders / alpha / "notes").mkdir()
    denied = {"result": "denied"}
    issue = {"op": "pair-issue"}
    status = {"op": "folder-status", "wolt": "alpha"}
    assert folder_peer(b, "owner-pair", issue) == denied  # actual kernel peer is not enrolled
    assert folder_peer(b, "owner-pair", issue, bridge_uid) == denied
    assert folder_peer(b, "owner", issue, bridge_uid) == denied
    assert folder_peer(b, "create", issue, owner_uid) == denied

    def code():
        return folder_peer(b, "owner-pair", issue, owner_uid)["code"]

    def redeem(value, uid=bridge_uid):
        return folder_peer(b, "owner", {"op": "pair-redeem", "code": value}, uid)

    def bridge(request, token):
        return folder_peer(b, "owner", {**request, "token": token}, bridge_uid)

    first_code = code()
    assert redeem(first_code, owner_uid) == denied
    assert folder_peer(b, "owner", {"op": "pair-redeem", "code": first_code}) == denied
    now[0] += 5 * 60
    assert redeem(first_code) == denied
    second_code = code()
    token = redeem(second_code)["token"]
    assert redeem(second_code) == denied
    assert folder_peer(b, "owner", status, bridge_uid) == denied
    assert folder_peer(b, "owner", {**status, "token": token}) == denied
    assert folder_peer(b, "owner", {**status, "token": token}, owner_uid) == denied
    assert bridge({"op": "provision", "wolt": "beta"}, token) == denied
    assert bridge({**status, "path": "notes"}, token) == denied

    grant = {"op": "share", "wolt": "alpha", "path": "notes", "to": "beta"}
    assert bridge(grant, token) == {"result": "ok"}
    reply = {"result": "ok", "provisioned": True, "grants": [{"path": "notes", "to": "beta"}]}
    assert bridge(status, token) == reply
    assert bridge({**grant, "op": "unshare"}, token) == {"result": "ok"}
    assert admin(b, "share", "alpha", "notes", "beta") == {"result": "ok", "id": alpha}
    assert admin(b, "unshare", "alpha", "notes", "beta") == {"result": "ok"}
    assert bridge(status, token) == {**reply, "grants": []}
    assert bridge(grant, token)["result"] == "ok"
    assert bridge({"op": "pair-end"}, token) == {"result": "ok"}
    assert bridge(status, token) == denied
    third_code = code()
    fresh_token = redeem(third_code)["token"]
    now[0] += 30 * 60
    assert bridge(status, fresh_token) == denied
    live_code = code()
    live_token = redeem(live_code)["token"]
    pending_code = code()

    assert rows(store, "SELECT source, recipient FROM shares") == [(alpha, beta)]
    events = rows(store, "SELECT caller, op, principal, action, result FROM audit")
    assert [(caller, op, principal, action, result) for caller, op, principal, action, result in events
            if op.startswith("pair-")] == [
        ("owner-ui", op, None, "other", "ok") for op in
        ("pair-issue", "pair-issue", "pair-redeem", "pair-end", "pair-issue", "pair-redeem",
         "pair-issue", "pair-redeem", "pair-issue")
    ]
    for op in ("folder-status", "share", "unshare"):
        assert ("owner-ui", op, alpha, "other", "ok") in events
    persisted = str(events)
    assert all(secret not in persisted for secret in (first_code, second_code, token, third_code,
                                                      fresh_token, live_code, live_token, pending_code))
    plain: dict[str, Any] = {"node_uid": 12303, "folders": folders}
    for clean_config in (config, plain):
        restarted = broker.Broker(store, **clean_config)
        assert folder_peer(restarted, "owner", {**status, "token": live_token}, bridge_uid) == denied
        assert folder_peer(restarted, "owner", {"op": "pair-redeem", "code": pending_code}, bridge_uid) == denied
        assert rows(store, "SELECT source, recipient FROM shares") == [(alpha, beta)]


def test_folder_pairing_audit_failure_withholds_authority_and_does_not_undo_signout(store, folders, monkeypatch):
    owner_uid, bridge_uid = 12301, 12302
    b = broker.Broker(store, node_uid=12303, folders=folders, folder_peers=(owner_uid, bridge_uid), folder_gated=False)
    enrolled(b, "alpha")
    issue = {"op": "pair-issue"}

    def fail_commit():
        raise sqlite3.OperationalError("fixture audit failure")

    def owner_request():
        return folder_peer(b, "owner-pair", issue, owner_uid)

    with monkeypatch.context() as fault:
        fault.setattr(b.writer, "commit", fail_commit)
        assert owner_request() == {"result": "storage-error"}
        assert b.folder_pairing is not None and b.folder_pairing.code is None

    code = owner_request()["code"]
    redeem = {"op": "pair-redeem", "code": code}
    with monkeypatch.context() as fault:
        fault.setattr(b.writer, "commit", fail_commit)
        assert folder_peer(b, "owner", redeem, bridge_uid) == {"result": "storage-error"}
        assert b.folder_pairing is not None and b.folder_pairing.session is None

    token = folder_peer(b, "owner", redeem, bridge_uid)["token"]
    pending_code = owner_request()["code"]
    status = {"op": "folder-status", "wolt": "alpha", "token": token}
    assert folder_peer(b, "owner", status, bridge_uid)["result"] == "ok"
    with monkeypatch.context() as fault:
        fault.setattr(b.writer, "commit", fail_commit)
        assert folder_peer(b, "owner", {"op": "pair-end", "token": token}, bridge_uid) == {"result": "storage-error"}
    assert folder_peer(b, "owner", status, bridge_uid) == {"result": "denied"}
    assert folder_peer(b, "owner", {**redeem, "code": pending_code}, bridge_uid) == {"result": "denied"}
    assert rows(store, "SELECT op FROM audit WHERE op LIKE 'pair-%' ORDER BY seq") == [
        ("pair-issue",), ("pair-redeem",), ("pair-issue",),
    ]
