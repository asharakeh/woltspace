"""Credential-free stock app-server stdio turn against a fixed Responses stream."""
from http.server import BaseHTTPRequestHandler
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
            call = {"id": f"fc_{self.server.call}", "type": "function_call", "status": "completed",
                    "call_id": self.server.call,
                    "name": "exec_command", "arguments": json.dumps({"cmd": self.server.command})}
            self.stream([("response.output_item.added", {"output_index": 0, "item": call}),
                         ("response.output_item.done", {"output_index": 0, "item": call})], [call], "call")
            return
        if outputs:
            lines = str(outputs[0].get("output", "")).strip().splitlines()
            self.server.word = lines[-1].strip() if lines else ""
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


def _drive(child, server, lane, expected):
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

    send("initialize", {"clientInfo": {"name": "fixture", "version": "1"}}, 1)
    result(1, "initialize")
    send("initialized", {})
    if expected:
        send("thread/resume", {"threadId": expected, "cwd": str(WORKDIR)}, 2)
        thread = result(2, "thread/resume")["thread"]["id"]
        assert thread == expected, "resume identity mismatch"
    else:
        send("thread/start", {"cwd": str(WORKDIR)}, 2)
        thread = result(2, "thread/start")["thread"]["id"]
    print("ready", flush=True)
    for command in sys.stdin:
        verb = command.strip()
        if verb == "exit":
            return thread
        assert verb in ("overlap", "reuse", "resume", "survive", *COMMANDS)
        server.prompt = f"Fixture prompt {lane} {verb}"
        server.answer = f"fixture-{lane}-{verb}"
        server.overlap = verb == "overlap"
        server.history = f"fixture-{lane}-reuse" if verb == "resume" else None
        server.command, server.word = COMMANDS.get(verb), None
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
                (ROOT / "thread").write_text(thread + "\n")
                print(f"notice {server.word}" if verb == "notice" else "complete", flush=True)
                break
    raise AssertionError("driver closed without exit")
