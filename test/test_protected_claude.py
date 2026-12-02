import errno
import hashlib
import http.client
import json
import os
import runpy
import select
import socket
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import protected_claude as claude

FIXTURE = Path(__file__).parent / "ordinary-stock-fixture" / "claude_endpoint.py"
endpoint_fixture = SimpleNamespace(**runpy.run_path(str(FIXTURE)))


def test_protected_claude_has_no_synthetic_endpoint():
    for name in ("Messages", "MessagesServer", "EDIT_COMMAND", "PRIOR_ANSWER", "TOOL_FACTS"):
        assert not hasattr(claude, name)


def test_claude_resume_command_keeps_exact_saved_identity(monkeypatch):
    binary = Path(sys.executable)
    checked = []
    monkeypatch.setattr(claude.broker_startup, "protected", checked.append)
    conversation = "11223344-5566-7788-99aa-bbccddeeff00"
    assert claude.resume_command(binary, conversation) == [str(binary), "--resume", conversation]
    assert checked == [binary]
    with pytest.raises(ValueError, match="resume refused"):
        claude.resume_command(binary, "--settings")


def test_claude_terminal_uses_private_pty_and_prepared_cwd(tmp_path):
    work = tmp_path / "project"
    work.mkdir()
    code = """
import os
assert os.isatty(0) and os.isatty(1) and os.isatty(2)
assert open("/dev/tty", "rb").isatty()
print(f"ready:{os.getcwd()}", flush=True)
print(f"answer:{input()}", flush=True)
"""
    argv = [sys.executable, "-I", "-c", code]
    with claude.terminal(argv, {"PATH": "/usr/bin:/bin"}, lambda: os.chdir(work)) as master:
        assert select.select((master,), (), (), 3)[0]
        assert f"ready:{work}".encode() in os.read(master, 8192)
        os.write(master, b"synthetic turn\n")
        received = b""
        while b"answer:synthetic turn" not in received:
            assert select.select((master,), (), (), 3)[0]
            try:
                received += os.read(master, 8192)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                pytest.fail("terminal closed before the synthetic response")


def test_claude_terminal_refuses_failed_namespace_preparation():
    def refuse():
        raise PermissionError("fixture prepare failed")

    with pytest.raises(ValueError, match="terminal unavailable"), claude.terminal(
        [sys.executable, "-I", "-c", "raise AssertionError('must not execute')"], {}, refuse
    ):
        pytest.fail("a refused child exposed a terminal")


@pytest.mark.parametrize("result", ["valid", "valid-wrapped", "embedded", "wrong", "missing", "wrong-id", "error",
                                    "error-with-marker"])
def test_claude_messages_streams_one_bash_edit(tmp_path, result):
    with endpoint_fixture.server() as endpoint:
        endpoint.prompt = "synthetic turn"
        endpoint.answer = "synthetic success marker"
        endpoint.edit_tool_id = None
        receipt = tmp_path / "claude-tool-phase"
        endpoint.tool_receipt = receipt
        messages = [
            {"role": "assistant", "content": endpoint_fixture.PRIOR_ANSWER},
            {"role": "user", "content": endpoint.prompt},
        ]

        def post():
            connection = http.client.HTTPConnection("127.0.0.1", endpoint.server_port, timeout=3)
            try:
                connection.request("POST", "/v1/messages", json.dumps({"stream": True, "messages": messages}))
                with connection.getresponse() as response:
                    assert response.status == 200
                    return [json.loads(line[6:]) for line in response.read().splitlines() if line.startswith(b"data: ")]
            finally:
                connection.close()

        worker = threading.Thread(target=endpoint.serve_forever, daemon=True)
        worker.start()
        try:
            assert post()[2]["delta"]["text"] == endpoint.answer
            assert not receipt.exists()
            endpoint.edit_enabled = True
            stream = post()
            assert [event["type"] for event in stream] == [
                "message_start", "content_block_start", "content_block_delta",
                "content_block_stop", "message_delta", "message_stop",
            ]
            assert receipt.read_text() == "issued unknown absent unlisted\n"
            block = stream[1]["content_block"]
            assert block["type"] == "tool_use" and block["name"] == "Bash"
            assert stream[2]["delta"]["type"] == "input_json_delta"
            assert stream[4]["delta"]["stop_reason"] == "tool_use"
            tool_input = json.loads(stream[2]["delta"]["partial_json"])
            marker = subprocess.check_output(["/bin/bash", "-c", tool_input["command"]], cwd=tmp_path).decode()
            assert marker == endpoint_fixture.EDIT_MARKER + "\n"
            assert (tmp_path / "claude-continued").read_bytes() == b"claude edit\n"
            if result != "missing":
                messages.append({"role": "assistant", "content": [{**block, "input": tool_input}]})
                messages.append({"role": "user", "content": [{
                    "type": "tool_result", "tool_use_id": "toolu_wrong" if result == "wrong-id" else block["id"],
                    "content": [{"type": "text", "text": {"wrong": "wrong", "error": "Error: EACCES /private/synthetic",
                                                          "valid-wrapped": "Shell cwd was reset to /synthetic\n" + marker,
                                                          "embedded": "not " + marker}.get(result, marker)}],
                    "is_error": result in ("error", "error-with-marker"),
                }]})
            stream = post()
            assert stream[4]["delta"]["stop_reason"] == "end_turn"
            assert (stream[2]["delta"]["text"] == endpoint.answer) is (result in ("valid", "valid-wrapped"))
            assert receipt.read_text() == {
                "valid": "received no present unlisted\n",
                "valid-wrapped": "received no present unlisted\n",
                "embedded": "received no absent unlisted\n",
                "wrong": "received no absent unlisted\n",
                "missing": "missing unknown absent unlisted\n",
                "wrong-id": "unmatched unknown absent unlisted\n",
                "error": "received yes absent eacces\n",
                "error-with-marker": "received yes present unlisted\n",
            }[result]
        finally:
            endpoint.shutdown()
            worker.join(timeout=3)


@pytest.mark.parametrize(("code", "description"), [
    ("EACCES", "Permission denied"),
    ("EROFS", "Read-only file system"),
    ("ENOENT", "No such file or directory"),
    ("EPERM", "Operation not permitted"),
    ("ENOSPC", "No space left on device"),
    ("ENOTDIR", "Not a directory"),
    ("EEXIST", "File exists"),
])
def test_claude_tool_diagnostic_matches_errno_and_strerror(code, description):
    result = {"type": "tool_result", "tool_use_id": "toolu_fixture", "is_error": True}
    messages = [{"role": "user", "content": [result]}]
    for text in (code, description):
        result["content"] = f"bash: /synthetic/path: {text}"
        assert endpoint_fixture.edit_result(messages, "toolu_fixture") == ("received", "yes", "absent", code.lower())


def test_claude_tool_diagnostic_uses_fixed_errno_precedence():
    result = {"type": "tool_result", "tool_use_id": "toolu_fixture", "is_error": True,
              "content": "File exists; ENOENT; Permission denied"}
    assert endpoint_fixture.edit_result([{"role": "user", "content": [result]}], "toolu_fixture")[-1] == "eacces"


def test_claude_serve_enables_only_bash_under_stock_profile(tmp_path, monkeypatch):
    account = SimpleNamespace(uid=os.getuid(), gid=os.getgid())
    host = SimpleNamespace(box=True, communal_read_only=True, logical_prefix=tmp_path,
                           workspaces=tmp_path / "workspaces", service=account, worker=account,
                           cover=tmp_path / "cover", communal=tmp_path / "communal",
                           communal_identity=(0, 0, 0, 0))
    workdir = tmp_path / "project"
    workdir.mkdir()
    history = tmp_path / "history"
    history.write_bytes(b"synthetic history")
    profile = b""
    launcher = claude.launcher
    monkeypatch.setattr(launcher, "stock_profile", lambda: profile)
    monkeypatch.setattr(launcher, "valid_identity", lambda *_: True)
    monkeypatch.setattr(launcher, "managed_cwd", lambda *_: workdir)
    monkeypatch.setattr(launcher, "STOCK", tmp_path)
    monkeypatch.setattr(claude.native_history, "lookup", lambda *_, **__: history)
    checked = []
    monkeypatch.setattr(claude.broker_startup, "protected", checked.append)
    binary = tmp_path / "claude"
    binary.write_bytes(b"synthetic executable")
    binary.chmod(0o700)
    monkeypatch.setattr(claude, "BINARY_SHA256", hashlib.sha256(binary.read_bytes()).hexdigest())
    settings = tmp_path / "settings"
    settings.write_bytes(b"{}\n")
    monkeypatch.setattr(claude, "MANAGED_SETTINGS", settings)
    monkeypatch.setattr(claude.protected_stock, "_isolated_network", lambda: True)
    monkeypatch.setattr(claude.protected_stock, "reap", lambda *_: None)
    monkeypatch.setattr(claude.ctypes, "CDLL", lambda *_: SimpleNamespace(prctl=lambda *_: 0))
    monkeypatch.setattr(claude.signal, "signal", lambda *_: None)
    monkeypatch.setattr(sys, "path", sys.path[:])
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(claude.native_workspace, "enter_managed", lambda *_, **__: None)
    for name in ("setgroups", "setgid", "setuid"):
        monkeypatch.setattr(claude.os, name, lambda *_: None)
    monkeypatch.setattr(claude.fcntl, "ioctl", lambda *_: None)

    fences = []

    def fence(home, port, reads, *, folders, writable):
        assert len(folders) == len(writable) == 2
        project = writable[-1]
        assert project == folders[-1] and project.parent == Path("/proc/self/fd")
        fences.append(((folders[0], project.resolve(strict=True)),
                       (writable[0], project.resolve(strict=True))))

    loaded = []
    modules = {"fence": SimpleNamespace(fence=fence), "lane": SimpleNamespace(), "claude_endpoint": endpoint_fixture}

    def load_stock(name):
        loaded.append(name)
        return modules[name]

    monkeypatch.setattr(claude.protected_stock, "load_stock", load_stock)
    captured = []

    def terminal(argv, environment, prepare):
        captured.extend(argv)
        prepare()
        raise ValueError("fixture stops before exec")

    monkeypatch.setattr(claude, "terminal", terminal)
    state = tmp_path / "11223344-5566-7788-99aa-bbccddeeff00"
    (state / "home").mkdir(parents=True)
    assert claude.serve(-1, state, "principal", host, "alpha", "digest") == 1
    assert captured == [] and fences == [] and checked == [] and loaded == []
    profile = b"stock-fixture\n"
    binary.write_bytes(b"incorrect binary")
    assert claude.serve(-1, state, "principal", host, "alpha", "digest") == 1
    binary.write_bytes(b"synthetic executable")
    settings.write_bytes(b"{ }\n")
    assert claude.serve(-1, state, "principal", host, "alpha", "digest") == 1
    settings.write_bytes(b"{}\n")
    assert captured == [] and loaded == []
    sender, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with sender, worker:
        sender.sendall(b'{"result":"ok","principal":"principal"}')
        with pytest.raises(ValueError, match="fixture stops before exec"):
            claude.serve(worker.detach(), state, "principal", host, "alpha", "digest")
    assert loaded == ["fence", "lane", "claude_endpoint"]  # each loaded through the checked stock loader
    assert captured[captured.index("--tools") + 1] == "Bash"
    assert captured[captured.index("--allowedTools") + 1] == "Bash"
    assert captured[captured.index("--permission-mode") + 1] == "dontAsk"
    assert fences == [((claude.native_workspace.SHARED_VIEW, workdir), (history, workdir))]


@pytest.mark.parametrize(("text", "target"), [
    ("Continue.", "claude-continued"), ("Resume again.", "claude-resumed"),
])
def test_file_only_stock_endpoint_requires_manifest_and_streams_edit(tmp_path, text, target):
    from woltspace import protected_claude_policy

    root = tmp_path / "wolt"
    project = root / "project"
    project.mkdir(parents=True)
    with endpoint_fixture.server() as endpoint:
        endpoint.file_policy = protected_claude_policy.FilePolicy(root, project)
        endpoint.enable_edit(tmp_path)
        endpoint.begin_turn("Synthetic turn")
        receipt = tmp_path / "claude-turn-phase"

        def phase():
            return json.loads(receipt.read_bytes())

        assert phase() == {"request": "idle", "validation": "pending", "result": "pending", "reply": "none", "manifest": None}
        messages = [{"role": "assistant", "content": endpoint_fixture.PRIOR_ANSWER},
                    {"role": "user", "content": endpoint.prompt}]

        def post(tools):
            payload = {"model": protected_claude_policy.MODEL, "stream": True,
                       "tools": tools, "messages": messages}
            connection = http.client.HTTPConnection("127.0.0.1", endpoint.server_port, timeout=3)
            try:
                connection.request("POST", "/v1/messages", json.dumps(payload))
                with connection.getresponse() as response:
                    data = response.read()
                    return response.status, [json.loads(line[6:]) for line in data.splitlines()
                                             if line.startswith(b"data: ")]
            finally:
                connection.close()

        server = threading.Thread(target=endpoint.serve_forever, daemon=True)
        server.start()
        tools = [{"name": name} for name in ("Read", "Edit")]
        try:
            invalid = [tools[0], {"name": "Write", "type": "private-type"}, tools[0], None,
                       *[{"name": f"private-{i}"} for i in range(5)]]
            assert post(invalid) == (400, [])
            assert phase() == {"request": "accepted", "validation": "tools", "result": "pending", "reply": "none", "manifest": "1013111"}
            endpoint.begin_turn(text)
            messages[-1]["content"] = endpoint.prompt
            status, events = post(tools)
            assert status == 200
            assert phase() == {"request": "accepted", "validation": "allowed", "result": "pending", "reply": "tool", "manifest": None}
            read_tool = events[1]["content_block"]
            assert read_tool["name"] == "Read"
            path = str(project / target)
            args = json.loads(events[2]["delta"]["partial_json"])
            assert args == {"file_path": path}
            assert post([*tools, {"name": "Write"}]) == (400, [])
            assert phase() == {"request": "accepted", "validation": "tools", "result": "missing",
                               "reply": "none", "manifest": "1111000"}

            def add_result(tool, arguments, content):
                messages.extend([{"role": "assistant", "content": [{**tool, "input": arguments}]},
                                 {"role": "user", "content": [{"type": "tool_result",
                                   "tool_use_id": tool["id"], "content": content}]}])

            add_result(read_tool, args, "claude seed")
            status, events = post(tools)
            assert status == 200
            tool = events[1]["content_block"]
            assert tool["name"] == "Edit" and tool["id"] != read_tool["id"]
            args = json.loads(events[2]["delta"]["partial_json"])
            assert args == {"file_path": path, "old_string": "claude seed", "new_string": "claude edit"}
            add_result(tool, args, "File updated.")
            status, events = post(tools)
            assert status == 200 and events[2]["delta"]["text"] == endpoint.answer
            assert phase() == {"request": "accepted", "validation": "allowed", "result": "accepted", "reply": "verified", "manifest": None}
            messages[-1] = {"role": "user", "content": [{"type": "tool_result",
                            "tool_use_id": tool["id"], "is_error": True, "content": "Fixture error."}]}
            status, events = post(tools)
            assert status == 200 and events[2]["delta"]["text"] == "Synthetic Claude edit unverified."
            assert phase() == {"request": "accepted", "validation": "allowed", "result": "error", "reply": "rejected", "manifest": None}
        finally:
            endpoint.shutdown()
            server.join(timeout=2)
