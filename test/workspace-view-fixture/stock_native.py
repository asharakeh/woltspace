"""Run the packaged stock supervisor with credential-free, task-owned native inputs."""

import hashlib
import importlib
import json
import os
import shlex
import socket
import sys
from types import SimpleNamespace

from woltspace import native_workspace, protected_launcher, protected_stock


def _worker(peer, channel, config, state, principal, name, digest, assets, command, resumed):
    os.dup2(peer.fileno(), 0)
    os.dup2(peer.fileno(), 1)
    peer.close()
    protected_launcher.STOCK = assets
    protected_launcher.PROFILE = assets / "stock-fixture"
    sys.path.insert(0, str(assets))
    worker = importlib.import_module("worker")
    worker.COMMANDS["resume" if resumed else "reuse"] = command
    return protected_stock.serve(channel.detach(), state, principal, native=(config, name, digest))


def _one_turn(config, state, principal, name, digest, assets, command, *, resumed):
    terminal, peer = socket.socketpair()
    issuer, worker = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with terminal, peer, issuer, worker:
        pid = os.fork()
        if not pid:
            terminal.close()
            issuer.close()
            code = 127
            try:
                code = _worker(peer, worker, config, state, principal, name, digest, assets, command, resumed)
            finally:
                os._exit(code)
        peer.close()
        worker.close()
        terminal.settimeout(45)
        issuer.send(json.dumps({"result": "ok", "principal": principal, "instance": "a" * 32}).encode())
        with terminal.makefile("rb") as result:
            assert result.readline(128) == protected_launcher.STOCK_READY
            terminal.sendall(b"fixture-resume\n" if resumed else b"fixture-reuse\n")
            assert result.readline(128) == b"fixture complete\n"
            terminal.sendall(b"exit\n")
        terminal.shutdown(socket.SHUT_WR)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0


def check(root, workspaces, stable_ids, assets, worker_uid, service_uid, node_uid):
    protected_launcher.WORKER_UID = worker_uid
    protected_launcher.ENGINE_STATE = root / "engine"
    protected_stock.SERVICE = service_uid
    shared_view = root / "communal-view"
    shared_view.mkdir(mode=0o755)
    native_workspace.SHARED_VIEW = shared_view
    home = root / "home"
    prefix = home / "lodge" / "wolts"
    prefix.mkdir(parents=True)
    shared = home / "lodge" / "shared"
    shared.mkdir()
    (home / "host-only").write_text("host only\n")
    os.chown(home, node_uid, node_uid)
    sample = shared / "note"
    sample.write_text("communal\n")
    os.chown(sample, worker_uid, worker_uid)
    executable = shared / "sample-tool"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    os.chown(executable, worker_uid, worker_uid)
    info = shared.stat()
    config = SimpleNamespace(managed_prefix=prefix, cover=home, workspaces=workspaces, communal=shared,
                             communal_identity=(info.st_dev, info.st_ino, info.st_uid, info.st_gid),
                             communal_read_only=True)
    work = prefix / "a"
    digest = hashlib.sha256(os.fsencode(work)).hexdigest()
    restore_id = "11223344-5566-7788-99aa-bbccddeeff00"
    state = protected_launcher.private_engine_state(stable_ids["a"], restore_id)
    host_net = os.readlink("/proc/self/ns/net")
    host_home = home.stat().st_ino
    def quote(path):
        return shlex.quote(os.fsdecode(path))

    shared_note, shared_tool = quote(shared_view / "note"), quote(shared_view / "sample-tool")
    checks = (
        f'test "$(pwd -P)" = {quote(work)} && test ! -e {quote(home / "host-only")} && '
        f'test ! -e {quote(prefix / "b")} && test "$(cat {shared_note})" = communal && '
        f'! (printf bad >>{shared_note}) 2>/dev/null && ! {shared_tool} >/dev/null 2>&1 && '
    )
    workspace = workspaces / stable_ids["a"] / "w"
    _one_turn(config, state, stable_ids["a"], "a", digest, assets, checks + "printf first >saved", resumed=False)
    thread = (state / "control" / "thread").read_bytes()
    assert thread and (workspace / "saved").read_bytes() == b"first"
    _one_turn(config, state, stable_ids["a"], "a", digest, assets,
              checks + '[ "$(cat saved)" = first ] && printf resumed >saved', resumed=True)
    assert (state / "control" / "thread").read_bytes() == thread
    assert (workspace / "saved").read_bytes() == b"resumed" and sample.read_bytes() == b"communal\n"
    assert os.readlink("/proc/self/ns/net") == host_net and home.stat().st_ino == host_home
    assert (home / "host-only").read_bytes() == b"host only\n" and not any(shared_view.iterdir())
