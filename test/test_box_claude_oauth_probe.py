"""Unprivileged check of the hosted prototype's wire protocol."""
import errno
from pathlib import Path
import re
import runpy
import socket
from threading import Thread

import pytest

from woltspace import protected_network


SCRIPT = Path(__file__).parent / "box-migration-fixture/claude-oauth-probe.py"
# Mirror gh-read's annotation parser, including its 32-character phase limit.
ANNOTATION = re.compile(r"broker-smoke phase=([a-z][a-z0-9-]{0,31}) line=([0-9]{1,6})")


def test_oauth_probe_all_closed_annotations_fit_gh_read():
    probe = runpy.run_path(str(SCRIPT))
    annotate = probe["failure_annotation"]
    error_names = {**probe["FAILURE_ERRNOS"], None: "NONE"}
    for phase in sorted(probe["FAILURE_PHASES"]):
        for code, name in error_names.items():
            error = OSError(code, "private") if code is not None else ValueError("private")
            prefix, message = annotate(phase, error).rsplit("::", 1)
            assert prefix == "::error"
            receipt = ANNOTATION.fullmatch(message)
            assert receipt is not None, (phase, name)
            assert receipt.groups() == (f"bco-{phase}-{name.lower()}", "1")


def test_oauth_probe_failure_annotation_redacts_exception_details():
    annotation = runpy.run_path(str(SCRIPT))["failure_annotation"]
    sample = annotation("fuse-open", PermissionError(errno.EACCES, "private", "/private"))
    marker, message = sample.split("::", 2)[1:]
    assert marker == "error"
    receipt = ANNOTATION.fullmatch(message)
    assert receipt is not None
    assert receipt.groups() == ("bco-fuse-open-eacces", "1")
    assert annotation("private\n::error::", OSError(4242, "private")) == (
        "::error::broker-smoke phase=bco-setup-none line=1"
    )
    assert annotation("fuse-mount", ValueError("private")) == (
        "::error::broker-smoke phase=bco-fuse-mount-none line=1"
    )


@pytest.mark.parametrize("authority,allowed", [
    ("api.anthropic.com:443", True),
    ("api.anthropic.com:8443", False),
    ("api.anthropic.com.invalid:443", False),
    ("127.0.0.1:443", False),
    ("auth.openai.com:443", False),
])
def test_oauth_prototype_connect_is_exact(authority, allowed):
    client, proxy = socket.socketpair()
    with socket.socket() as fake, client, proxy:
        fake.bind(("127.0.0.1", 0))
        fake.listen(1)
        fake.settimeout(2)
        client.settimeout(2)
        def dial(host):
            assert host == "api.anthropic.com"
            return socket.create_connection(fake.getsockname(), timeout=2)

        thread = Thread(target=protected_network.tunnel,
                        args=(proxy, protected_network.PROVIDER_HOSTS["claude"], dial))
        thread.start()
        try:
            client.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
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


@pytest.mark.parametrize("kind", ["net", "mnt"])
def test_oauth_prototype_checks_namespace_identity(kind):
    probe = runpy.run_path(str(SCRIPT))
    current = probe["namespace_inode"](kind)
    with pytest.raises(ValueError, match="private namespace"):
        probe["require_inner_namespace"](kind, current)
    probe["require_inner_namespace"](kind, current + 1)


def test_oauth_prototype_exec_witness_fails_without_notification():
    import subprocess
    import sys

    code = """
from contextlib import nullcontext
import ctypes
import runpy
import sys

from woltspace import claude_exec_guard, protected_claude, protected_stock

probe, lane = (runpy.run_path(path) for path in sys.argv[1:])
from types import SimpleNamespace

assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0
for enabled in (True, False):
    context = claude_exec_guard.guard() if enabled else nullcontext(None)
    with (context as guard,
          probe['exec_witness'](guard, sys.executable, {}) as (witness, check),
          protected_claude.terminal([sys.executable, '-I', '-c', 'input()'], {}, lambda: None,
                                     exec_guard=witness,
                                     reap_descendants=lambda: protected_stock.reap(SimpleNamespace(**lane)))):
        try:
            check()
        except ValueError as error:
            assert not enabled and str(error) == 'post-bootstrap exec notification missing'
        else:
            assert enabled
"""
    lane = SCRIPT.parent.parent / "ordinary-stock-fixture/lane.py"
    subprocess.run([sys.executable, "-c", code, str(SCRIPT), str(lane)], check=True, timeout=20)


def test_oauth_prototype_cover_passes_managed_path_validation(monkeypatch):
    probe = runpy.run_path(str(SCRIPT))
    workspace = probe["native_workspace"]
    root = probe["SCRATCH_PARENT"] / "claude-oauth-synthetic"
    cover = root / "view"
    store = root / "store"
    calls = []
    monkeypatch.setattr(workspace, "_enter", lambda *args, **options: calls.append((args, options)))

    workspace.enter_managed(store, probe["PRINCIPAL"], cover, "fixture", cover / "fixture",
                            service_uid=1801, worker_uid=1802, cover=cover)
    assert calls == [((store, probe["PRINCIPAL"], cover / "fixture", (1801, 1801), (1802, 1802)),
                      {"cover": cover, "shared": None})]


def test_production_view_proof_requests_real_write_and_requires_its_result():
    import json
    from types import SimpleNamespace

    probe = runpy.run_path(str(SCRIPT))
    turn = probe["Upstream"].turn
    assert "Write" in probe["PROOF_TOOLS"]
    server = SimpleNamespace(previous=None, sequence=0, completed=False,
                             calls=iter([("Write", Path("/fixture/created.txt"), False)]))
    events = turn(server, {"model": "fixture"})
    deltas = [event["delta"] for kind, event in events if kind == "content_block_delta"]
    assert json.loads(deltas[0]["partial_json"]) == {
        "file_path": "/fixture/created.txt", "content": probe["CREATED"],
    }
    with pytest.raises(ValueError):
        turn(server, {"model": "fixture", "messages": []})
    tool_id, _ = server.previous
    turn(server, {"model": "fixture", "messages": [{"content": [
        {"type": "tool_result", "tool_use_id": tool_id, "is_error": False},
    ]}]})
    assert server.completed
