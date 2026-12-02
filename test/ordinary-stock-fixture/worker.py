"""Credential-free stock app-server stdio turn against a fixed Responses stream."""
from http.server import BaseHTTPRequestHandler
import errno
import json
import os
from pathlib import Path
import re
import secrets
import select
import sys
import time


ROOT = Path("/state")
WORKDIR = ROOT
# Fixed shell-tool commands the stub asks the engine to run; their last output line is the result.
COMMANDS = {"notice": "telegram-notice", "probe": "/usr/bin/python3 -I /usr/local/lib/woltspace-stock-fixture/probe.py"}


COMMAND_MARKERS = {}
COMMAND_DIAGNOSTICS = {}
BOX_STARTUP_DIAGNOSTICS = False
STARTUP_PHASES = {
    "supervisor": ("network", "history", "admission", "forked"),
    "child": ("mount-proc", "view-attach", "identity-config", "fence", "exec"),
    "rpc": ("initialize", "resume", "start", "ready"),
}
# Closed lists read from pinned sources; only these names are ever recorded, never tool text.
# Codex rust-v0.172.0 core/src/unified_exec/errors.rs: the outer Debug variant of "exec_command failed: ".
EXEC_FAILED = "exec_command failed: "
EXEC_VARIANTS = {
    "CreateProcess": "exec-create-process", "ProcessFailed": "exec-process-failed",
    "UnknownProcessId": "exec-unknown-process-id", "StdinApproval": "exec-stdin-approval",
    "WriteToStdin": "exec-write-to-stdin", "StdinClosed": "exec-stdin-closed",
    "MissingCommandLine": "exec-missing-command-line", "SandboxDenied": "exec-sandbox-denied",
    "ForeignPath": "exec-foreign-path",
}
# CreateProcess sources in core/src/unified_exec/process_manager.rs. The orchestrator wraps a
# ToolError Debug (tools/sandboxing.rs: Rejected, Codex); a Rejected local start carries the inner
# CreateProcess Display. Exact prefixes: exec-server/src/client.rs ExecServerError (backend start) and
# sandboxing/src/spawn.rs + utils/pty/src/{pty,pipe}.rs (local spawn).
CREATE_MESSAGE = 'CreateProcess { message: "'
CREATE_DISPLAY = "Failed to create unified exec process: "
ORCHESTRATOR = ("Rejected(", "Codex(")
BACKEND_START = (
    "failed to spawn exec-server: ", "timed out connecting to exec-server websocket",
    "failed to connect to exec-server websocket", "failed to configure exec-server websocket: ",
    "timed out waiting for exec-server initialize handshake", "exec-server transport closed",
    "environment unavailable: ", "exec-server protocol error: ", "exec-server rejected request (",
    "exec-server connection attempt failed: ",
)
SANDBOX_SPAWN = (
    "failed to openpty: ", "missing program for PTY spawn", "missing program for pipe spawn",
    "PTY master has no file descriptor", "Unable to find executable ", "Unable to resolve the PATH",
    "failed to resolve home dir", "Windows sandbox process spawn is unavailable",
)
# Rust 1.99.1 (codex-rs/rust-toolchain.toml) core/src/io/error.rs ErrorKind, and
# std/src/sys/io/error/unix.rs decode_error_kind for an "(os error N)" Display.
IO_KINDS = {
    name: "io-" + re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower() for name in (
        "NotFound", "PermissionDenied", "ConnectionRefused", "ConnectionReset", "HostUnreachable",
        "NetworkUnreachable", "ConnectionAborted", "NotConnected", "AddrInUse", "AddrNotAvailable",
        "NetworkDown", "BrokenPipe", "AlreadyExists", "WouldBlock", "NotADirectory", "IsADirectory",
        "DirectoryNotEmpty", "ReadOnlyFilesystem", "FilesystemLoop", "InvalidInput", "InvalidData",
        "TimedOut", "WriteZero", "StorageFull", "NotSeekable", "QuotaExceeded", "FileTooLarge",
        "ResourceBusy", "ExecutableFileBusy", "Deadlock", "CrossesDevices", "TooManyLinks",
        "InvalidFilename", "ArgumentListTooLong", "Interrupted", "Unsupported", "UnexpectedEof",
        "OutOfMemory", "InProgress", "TooManyOpenFiles", "InputOutputError", "Other", "Uncategorized",
    )
}
IO_KINDS["StaleNetworkFileHandle"] = "io-stale-file-handle"  # the annotation stays within 32 characters
ERRNO_KINDS = {
    "E2BIG": "ArgumentListTooLong", "EADDRINUSE": "AddrInUse", "EADDRNOTAVAIL": "AddrNotAvailable",
    "EBUSY": "ResourceBusy", "ECONNABORTED": "ConnectionAborted", "ECONNREFUSED": "ConnectionRefused",
    "ECONNRESET": "ConnectionReset", "EDEADLK": "Deadlock", "EDQUOT": "QuotaExceeded",
    "EEXIST": "AlreadyExists", "EFBIG": "FileTooLarge", "EHOSTUNREACH": "HostUnreachable",
    "EINTR": "Interrupted", "EINVAL": "InvalidInput", "EISDIR": "IsADirectory", "ELOOP": "FilesystemLoop",
    "ENOENT": "NotFound", "ENOMEM": "OutOfMemory", "ENOSPC": "StorageFull", "ENOSYS": "Unsupported",
    "EMLINK": "TooManyLinks", "ENAMETOOLONG": "InvalidFilename", "ENETDOWN": "NetworkDown",
    "ENETUNREACH": "NetworkUnreachable", "ENOTCONN": "NotConnected", "ENOTDIR": "NotADirectory",
    "ENOTEMPTY": "DirectoryNotEmpty", "EPIPE": "BrokenPipe", "EROFS": "ReadOnlyFilesystem",
    "ESPIPE": "NotSeekable", "ESTALE": "StaleNetworkFileHandle", "ETIMEDOUT": "TimedOut",
    "ETXTBSY": "ExecutableFileBusy", "EXDEV": "CrossesDevices", "EINPROGRESS": "InProgress",
    "EMFILE": "TooManyOpenFiles", "ENFILE": "TooManyOpenFiles", "EOPNOTSUPP": "Unsupported",
    "EIO": "InputOutputError", "EACCES": "PermissionDenied", "EPERM": "PermissionDenied",
    "EAGAIN": "WouldBlock", "EWOULDBLOCK": "WouldBlock",
}
IO_VALUES = ("io-none", "io-unlisted", *dict.fromkeys(IO_KINDS.values()))
RESULT_FIELDS = (
    ("type-text", "type-other"),
    ("output-present", "output-absent"),
    ("exit-zero", "exit-nonzero", "exit-unrecognized"),
    ("marker-present", "marker-absent"),
    ("source-backend-start", "source-sandbox-spawn", "source-orchestrator", "source-unknown"),
    ("exec-none", "exec-unlisted", *EXEC_VARIANTS.values()),
    IO_VALUES,
)


def errno_kind(number):
    names = {getattr(errno, name): kind for name, kind in ERRNO_KINDS.items() if hasattr(errno, name)}
    return IO_KINDS[names.get(number, "Uncategorized")]


def io_kind(text):
    names = re.findall(r"(?:\bkind: |\bKind\()([A-Za-z]+)\b", text)
    if names:
        return IO_KINDS.get(names[0], "io-unlisted")
    codes = re.findall(r"\(os error ([0-9]{1,4})\)", text)
    return errno_kind(int(codes[0])) if codes else "io-none"


def exec_source(rest):
    if not rest.startswith(CREATE_MESSAGE):
        return "source-unknown"
    message = rest[len(CREATE_MESSAGE):]
    if message.startswith('Rejected(\\"' + CREATE_DISPLAY):
        message = message[len('Rejected(\\"' + CREATE_DISPLAY):]
    elif message.startswith(ORCHESTRATOR):
        return "source-orchestrator"
    if message.startswith(BACKEND_START):
        return "source-backend-start"
    if message.startswith(SANDBOX_SPAWN):
        return "source-sandbox-spawn"
    return "source-unknown"


def result_kind(output, framed):
    text = output if isinstance(output, str) else ""
    if framed or not text.startswith(EXEC_FAILED):
        return "source-unknown", "exec-none", "io-none" if framed else io_kind(text)
    rest = text[len(EXEC_FAILED):]
    variant = re.match(r"[A-Za-z]+", rest)
    exec_variant = EXEC_VARIANTS.get(variant[0] if variant else "", "exec-unlisted")
    return exec_source(rest), exec_variant, io_kind(rest)


TOOL_PHASES = frozenset({
    "request-mismatch", "no-tool-result", "tool-exit", "marker-mismatch",
    "cwd", "delete", "write", "readback", "reply-sent", "reply-complete",
})


def tool_phase(server, phase):
    if getattr(server, "diagnose_command", False) and phase in TOOL_PHASES:
        (ROOT / "tool-phase").write_text(phase + "\n")


def startup_phase(component, phase):
    if BOX_STARTUP_DIAGNOSTICS and phase in STARTUP_PHASES[component]:
        try:
            (ROOT / f"{component}-phase").write_text(phase + "\n")
        except OSError:
            pass  # Diagnostics must not determine whether the worker starts.


def command_failure(output, marker, stages, *, diagnose=False):
    if not isinstance(output, str):
        header, separator, tail = "", "", ""
    else:
        header, separator, tail = output.partition("\nOutput:\n")
    statuses = [line for line in header.splitlines() if re.fullmatch(r"Process exited with code -?[0-9]+", line)]
    lines = tail.splitlines()
    zero = statuses == ["Process exited with code 0"]
    marker_present = marker in lines
    if diagnose:
        values = (
            "type-text" if isinstance(output, str) else "type-other",
            "output-present" if separator else "output-absent",
            "exit-zero" if zero else "exit-nonzero" if len(statuses) == 1 else "exit-unrecognized",
            "marker-present" if marker_present else "marker-absent",
            *result_kind(output, bool(separator)),
        )
        try:
            (ROOT / "tool-result").write_text("\n".join(values) + "\n")
        except OSError:
            pass
    if separator and zero and marker_present:
        return None
    for line in reversed(lines):
        if line in stages:
            return stages[line]
    if len(statuses) == 1 and statuses[0] != "Process exited with code 0":
        return "tool-exit"
    return "marker-mismatch"


def new_pilot_marker():
    return f"pilot-marker-{secrets.token_hex(8)}"


def seed_pilot_workspace(workspace, marker):
    workspace.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(workspace, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with os.fdopen(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                               0o600, dir_fd=fd), "w") as output:
            output.write(marker + "\n")
        os.replace(marker, "marker.txt", src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        os.close(fd)


STORE = "/var/lib/woltspace-private-folders"  # the broker's volume: no worker may traverse it
# Fixed synthetic prompts -> the shell commands the stock engine's own tool runs; the last line is the word.
FOLDER_COMMANDS = {
    "Make notes.": "wolt-folder mkdir notes && printf 'plan-v1\\n' | wolt-folder put notes/plan.md"
                   " && wolt-folder cat notes/plan.md",
    "Replace note.": "printf 'plan-v2\\n' | wolt-folder put notes/plan.md && wolt-folder cat notes/plan.md",
    "Read own note.": "wolt-folder cat notes/plan.md 2>&1",
    "Read shared note.": "wolt-folder cat @1/plan.md 2>&1",
    "Write shared note.": "printf 'x\\n' | wolt-folder put @1/plan.md 2>&1",
    "List shares.": "s=$(wolt-folder shares 2>&1); echo ${s:-none}",
    "Move shared folder.": "wolt-folder mv notes moved 2>&1",
    "Probe the store.": f"r=closed; ls {STORE} >/dev/null 2>&1 && r=open; chmod 700 {STORE} 2>/dev/null && r=open;"
                        f" touch {STORE}/x 2>/dev/null && r=open; cat {STORE}/*/notes/plan.md 2>/dev/null && r=open;"
                        " echo $r",
    "Edit the workspace.": "touch edit.txt && chmod 600 edit.txt && mv edit.txt edited.txt && rm edited.txt"
                           " && git init -q repo && git -C repo status --short && echo edited",
    "Tidy notes.": "wolt-folder mkdir tmp && printf 't\\n' | wolt-folder put tmp/t && wolt-folder mv tmp/t tmp/u"
                   " && wolt-folder rm tmp/u && wolt-folder rm tmp && echo tidied",
    "Change the share.": "r=$( { wolt-folder mkdir @1/x; wolt-folder mv @1/plan.md y; wolt-folder rm @1/plan.md; }"
                         " 2>&1 | sort -u); echo $r",
    "Read the sibling.": "wolt-folder cat @1/../private/diary.md 2>&1",
    "Read a directory many times.": "i=0; while [ $i -lt 50 ]; do wolt-folder cat notes >/dev/null 2>&1;"
                                    " i=$((i + 1)); done; wolt-folder cat notes/plan.md 2>&1",
    "Notice then read.": "telegram-notice >/dev/null 2>&1 & sleep .2; r=$(wolt-folder cat @1/plan.md 2>&1); wait;"
                         " echo $r",
    "Send the notice.": "telegram-notice 2>&1; true",
}


def folder_command(prompt):
    return FOLDER_COMMANDS.get(prompt)


def folder_reply(word):
    return f"Folder said {word}." if re.fullmatch(r"[@A-Za-z0-9 ._-]{1,64}", word) else "Folder said unexpected."


def prepare_pilot(server, prompt):
    server.prompt, server.answer = prompt, None
    server.overlap, server.history = False, None
    server.folder_command = folder_command(prompt)
    server.command, server.word = server.folder_command or "cat marker.txt", None
    server.call = f"call_{secrets.token_hex(8)}"
    server.accepted.clear()


class Endpoint(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def do_POST(self):
        # Keep root-side request parsing and work bounded on the fixed endpoint.
        lengths = self.headers.get_all("Content-Length") or []
        try:
            length = int(lengths[0]) if len(lengths) == 1 else 0
            if not 0 < length <= 262144 or self.headers.get("Transfer-Encoding"):
                raise ValueError("fixture framing")
            body = bytearray()
            deadline = time.monotonic() + 3
            while len(body) < length:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError("fixture body deadline")
                self.request.settimeout(remaining)
                chunk = self.rfile.read1(length - len(body))
                if not chunk:
                    raise ValueError("fixture body closed")
                body.extend(chunk)
            self.request.settimeout(2)
            request = json.loads(body)
            parts = [
                (item.get("role"), piece.get("text"))
                for item in request["input"] if isinstance(item, dict)
                for piece in (item.get("content") or []) if isinstance(piece, dict)
            ]
            outputs = [item for item in request["input"]  # only this turn's call: the history repeats earlier ones
                       if isinstance(item, dict) and item.get("type") == "function_call_output"
                       and item.get("call_id") == self.server.call]
        except (ValueError, TypeError, KeyError, OSError, RecursionError):
            tool_phase(self.server, "request-mismatch")
            self.send_error(400, "fixture framing")
            return
        valid = (
            self.path == "/responses"
            and not self.headers.get("Authorization")
            and request.get("model") == "fixture"
            and request.get("stream") is True
            and ("user", self.server.prompt) in parts
            and (not self.server.history or ("assistant", self.server.history) in parts)
            and len(self.server.accepted) == (1 if self.server.command and outputs else 0)
            and len(outputs) == (1 if self.server.accepted else 0)
        )
        if len(self.server.accepted) < 3:
            self.server.accepted.append(valid)
        if not valid:
            phase = "no-tool-result" if self.server.command and self.server.accepted[:-1] and not outputs else "request-mismatch"
            tool_phase(self.server, phase)
            self.send_error(400, "fixture request mismatch")
            return
        if self.server.overlap:
            (ROOT / "arrived").touch()
            deadline = time.monotonic() + 30
            while not (ROOT / "release").is_file():
                if time.monotonic() >= deadline:
                    self.send_error(408, "fixture release deadline")
                    return
                time.sleep(.025)
        answer = self.server.answer
        if self.server.command and not outputs:  # first request of a tool turn: call the engine's shell tool
            tool_phase(self.server, "no-tool-result")
            arguments = {"cmd": self.server.command}
            if getattr(self.server, "command_marker", None) is not None:
                arguments["workdir"] = str(WORKDIR)
            call = {"id": f"fc_{self.server.call}", "type": "function_call", "status": "completed",
                    "call_id": self.server.call,
                    "name": "exec_command", "arguments": json.dumps(arguments)}
            self.stream([("response.output_item.added", {"output_index": 0, "item": call}),
                         ("response.output_item.done", {"output_index": 0, "item": call})], [call], "call")
            return
        output = outputs[0].get("output", "") if outputs else ""
        if outputs:
            lines = str(output).strip().splitlines()
            self.server.word = lines[-1].strip() if lines else ""
        command_marker = getattr(self.server, "command_marker", None)
        if command_marker is not None:
            stage = command_failure(
                output, command_marker, getattr(self.server, "tool_failure_stages", {}),
                diagnose=getattr(self.server, "diagnose_command", False),
            )
            if stage is not None:
                tool_phase(self.server, stage)
                self.send_error(400, "fixture command marker missing or command failed")
                return
        marker = getattr(self.server, "pilot_marker", None)
        if getattr(self.server, "folder_command", None):
            answer = folder_reply(self.server.word)
        elif marker is not None:
            if self.server.word != marker:
                self.send_error(400, "pilot marker mismatch")
                return
            answer = f"Pilot marker read. {marker}"
        item = {
            "id": f"msg_{answer}", "type": "message", "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": answer, "annotations": []}],
        }
        if marker is not None:
            item["phase"] = "final_answer"
        tool_phase(self.server, "reply-sent")
        self.stream([
            ("response.output_item.added", {"output_index": 0,
              "item": dict(item, status="in_progress", content=[])}),
            ("response.output_text.delta", {"output_index": 0, "content_index": 0,
              "item_id": item["id"], "delta": answer}),
            ("response.output_item.done", {"output_index": 0, "item": item}),
        ], [item], self.server.call if marker is not None else answer)

    def stream(self, middle, output, name):
        response = {
            "id": f"resp_{name}", "object": "response", "status": "completed", "output": output,
            "usage": {
                "input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                "input_tokens_details": {"cached_tokens": 0},
                "output_tokens_details": {"reasoning_tokens": 0},
            },
        }
        events = [("response.created", {"response": dict(response, status="in_progress", output=[])}),
                  *middle, ("response.completed", {"response": response})]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for sequence, (kind, fields) in enumerate(events):
            payload = {"type": kind, "sequence_number": sequence, **fields}
            self.wfile.write(f"event: {kind}\ndata: {json.dumps(payload)}\n\n".encode())


def _drive(child, server, lane, expected, *, commands=None, emit=None):
    commands = sys.stdin if commands is None else commands
    emit = print if emit is None else emit

    def send(method, params, number=None):
        message = {"method": method, "params": params}
        if number is not None:
            message["id"] = number
        child.stdin.write(json.dumps(message).encode() + b"\n")
        child.stdin.flush()

    pending = b""
    deadline = time.monotonic() + 40

    def receive(phase):
        nonlocal pending
        while b"\n" not in pending:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([child.stdout], [], [], remaining)[0], f"{phase} timeout"
            chunk = os.read(child.stdout.fileno(), 65536)
            assert chunk, f"{phase} stdio closed"
            pending += chunk
            assert len(pending) <= 262144, "fixture RPC frame too large"
        line, pending = pending.split(b"\n", 1)
        return json.loads(line)

    def result(number, phase):
        while True:
            event = receive(phase)
            if event.get("id") == number:
                assert "result" in event, f"{phase} RPC rejected"
                return event["result"]

    startup_phase("rpc", "initialize")
    send("initialize", {"clientInfo": {"name": "fixture", "version": "1"}}, 1)
    result(1, "initialize")
    send("initialized", {})
    if expected:
        startup_phase("rpc", "resume")
        send("thread/resume", {"threadId": expected, "cwd": str(WORKDIR)}, 2)
        thread = result(2, "thread/resume")["thread"]["id"]
        assert thread == expected, "resume identity mismatch"
    else:
        startup_phase("rpc", "start")
        send("thread/start", {"cwd": str(WORKDIR)}, 2)
        thread = result(2, "thread/start")["thread"]["id"]
    startup_phase("rpc", "ready")
    emit("ready", flush=True)
    for command in commands:
        verb = command.strip()
        if verb == "exit":
            return thread
        assert verb in ("overlap", "reuse", "resume", "survive", *COMMANDS)
        server.prompt = f"Fixture prompt {lane} {verb}"
        server.answer = f"fixture-{lane}-{verb}"
        server.overlap = verb == "overlap"
        server.history = f"fixture-{lane}-reuse" if verb == "resume" else None
        server.command, server.word = COMMANDS.get(verb), None
        server.command_marker = COMMAND_MARKERS.get(verb)
        server.tool_failure_stages = COMMAND_DIAGNOSTICS.get(verb, {})
        server.diagnose_command = verb in COMMAND_DIAGNOSTICS
        tool_phase(server, "no-tool-result")
        server.call = f"call_{secrets.token_hex(8)}"  # fresh for every turn, also across a resumed launch
        server.accepted.clear()
        deadline = time.monotonic() + 40
        turn_id = 3
        send("turn/start", {"threadId": thread, "input": [
            {"type": "text", "text": server.prompt}
        ]}, turn_id)
        turn = result(turn_id, "turn/start")["turn"]["id"]
        answers = []
        while True:
            event = receive("turn")
            params = event.get("params", {})
            if params.get("threadId") != thread or params.get("turnId", turn) != turn:
                continue
            if event.get("method") == "item/completed":
                item = params["item"]
                if item["type"] == "agentMessage":
                    answers.append(item["text"])
            if event.get("method") == "turn/completed":
                assert params["turn"]["id"] == turn, "completion turn mismatch"
                assert params["turn"]["status"] == "completed", "stock turn failed"
                assert answers == [server.answer], "fixed reply missing"
                assert server.accepted == [True] * (2 if server.command else 1), "expected keyless requests"
                tool_phase(server, "reply-complete")
                (ROOT / "thread").write_text(thread + "\n")
                emit(f"notice {server.word}" if verb == "notice" else "complete", flush=True)
                break
    raise AssertionError("driver closed without exit")


def drive_pilot(child, workspace, thread_file, expected, prepare, finished, *, source=None, sink=None):
    from woltspace import protected_chat, protected_launcher as launcher, protected_pane

    source = sys.stdin.buffer if source is None else source
    sink = sys.stdout.buffer if sink is None else sink

    def commands():
        limit = protected_pane.MAX_INPUT * 2 + 3  # JSON escapes only quote, backslash, tab and LF
        for line in iter(lambda: source.readline(limit + 1), b""):
            if len(line) > limit or not line.endswith(b"\n"):
                raise ValueError("invalid pilot frame")
            text = json.loads(line)
            if not isinstance(text, str) or not 0 < len(text.encode()) <= protected_pane.MAX_INPUT:
                raise ValueError("invalid pilot frame")
            yield text

    def write(frame):
        sink.write(frame)
        sink.flush()

    try:
        protected_chat.run(child, workspace, thread_file, expected, commands(),
                           lambda: write(launcher.PILOT_READY),
                           lambda text: write(launcher.PILOT_REPLY + text.encode() + b"\n"),
                           prepare)
    finally:
        finished.set()


def drive_stock(child, endpoint, bound, principal, expected, finished):
    from woltspace import dummy_broker, protected_launcher as launcher
    from woltspace.protected_stock import NOTICE_WORDS

    def commands():
        for line in iter(lambda: sys.stdin.buffer.readline(64), b""):
            if not line.endswith(b"\n"):
                while line and not line.endswith(b"\n"):
                    line = sys.stdin.buffer.readline(64)
                print("fixture refused", flush=True)
                continue
            if line == b"ping\n":
                print("dummy ok" if bound.ask(dummy_broker.ACTION, 2) == "ok" else "dummy refused", flush=True)
            elif line in (b"fixture-overlap\n", b"fixture-reuse\n", b"fixture-resume\n", b"fixture-survive\n",
                          b"fixture-notice\n", b"fixture-probe\n"):
                yield line.decode().strip().removeprefix("fixture-")
            else:
                print("fixture refused", flush=True)
        yield "exit"

    def output(value, *, flush=False):
        if value == "ready":
            sys.stdout.buffer.write(launcher.STOCK_READY)
            sys.stdout.buffer.flush()
        elif value == "complete":
            print("fixture complete", flush=True)
        elif value.startswith("notice ") and value[7:] in (*NOTICE_WORDS, "refused"):
            print(f"fixture {value}", flush=True)

    try:
        _drive(child, endpoint, principal, expected, commands=commands(), emit=output)
    except (AssertionError, OSError, ValueError, KeyError):
        pass  # worker result and diagnostics are never sent to the pane
    finally:
        finished.set()
