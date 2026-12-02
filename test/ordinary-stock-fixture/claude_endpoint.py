"""Loopback Claude Messages fixture for the protected Box rehearsal."""

import json
import os
import re
import secrets
import tempfile
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import cast

MODEL = "claude-sonnet-4-6"
ANSWER = "synthetic_claude_reply"
PRIOR_ANSWER = "synthetic_claude_predecessor_answer"
EDIT_MARKER = "claude-edit-ok"
EDIT_COMMAND = (
    "printf 'claude edit\\n' > claude-continued && "
    "test \"$(cat claude-continued)\" = 'claude edit' && "
    f"printf '{EDIT_MARKER}\\n'"
)


def has_message(messages, role, text):
    for row in messages:
        if not isinstance(row, dict) or row.get("role") != role:
            continue
        content = row.get("content")
        if isinstance(content, str) and text in content:
            return True
        if isinstance(content, list) and any(
            isinstance(block, dict) and block.get("type") == "text"
            and isinstance(block.get("text"), str) and text in block["text"] for block in content
        ):
            return True
    return False


ERRNO_TEXT = (
    ("EACCES", "Permission denied"),
    ("EROFS", "Read-only file system"),
    ("ENOENT", "No such file or directory"),
    ("EPERM", "Operation not permitted"),
    ("ENOSPC", "No space left on device"),
    ("ENOTDIR", "Not a directory"),
    ("EEXIST", "File exists"),
)
TOOL_ERRNOS = tuple(
    (code.lower(), re.compile(r"\b(?:" + code + "|" + re.escape(description) + r")\b"))
    for code, description in ERRNO_TEXT
)
TOOL_FACTS = (
    ("result", ("pending", "issued", "missing", "unmatched", "received")),
    ("error", ("unknown", "yes", "no")),
    ("marker", ("present", "absent")),
    ("errno", (*[code for code, _ in TOOL_ERRNOS], "unlisted")),
)
PENDING_FACTS = ("pending", "unknown", "absent", "unlisted")


def edit_result(messages, tool_id, *, file_only=False):
    last = messages[-1]
    results = []
    if isinstance(last, dict) and last.get("role") == "user" and isinstance(last.get("content"), list):
        results = [block for block in last["content"] if isinstance(block, dict)
                   and block.get("type") == "tool_result"]
    matches = [block for block in results if block.get("tool_use_id") == tool_id]
    if len(matches) != 1:
        return ("unmatched" if results else "missing", *PENDING_FACTS[1:])
    result = matches[0]
    error = result.get("is_error", False)
    content = result.get("content")
    texts = [content] if isinstance(content, str) else []
    if isinstance(content, list):
        texts = [block["text"] for block in content if isinstance(block, dict)
                 and block.get("type") == "text" and isinstance(block.get("text"), str)]
    # Claude Code may add its own lines around the command output (e.g. a cwd note), so the
    # marker must be one exact output line, as in the Codex check; disk bytes are checked separately.
    marker = (any(text.strip() for text in texts) if file_only
              else any(EDIT_MARKER in (line.strip() for line in text.splitlines()) for text in texts))
    errno = "unlisted"
    if error is True:
        errno = next((code for code, pattern in TOOL_ERRNOS if any(pattern.search(text) for text in texts)), errno)
    return ("received", "yes" if error is True else "no" if error is False else "unknown",
            "present" if marker else "absent", errno)


TURN_PHASES = {
    "request": ("idle", "shape", "canary", "predecessor", "prompt", "accepted"),
    "validation": ("pending", "envelope", "tools", "policy", "adapter", "allowed"),
    "result": ("pending", "missing", "unmatched", "error", "empty", "accepted"),
    "reply": ("none", "tool", "verified", "rejected", "transport"),
}
MANIFEST_LABEL = re.compile(r"[01]{3}[0-3][01]{3}")
EDIT_SEED = "claude seed"
EDIT_TEXT = "claude edit"
INITIAL_TURN_PHASE = {name: allowed[0] for name, allowed in TURN_PHASES.items()} | {"manifest": None}


def manifest_label(tools):
    # Read/Edit/Write presence, extra entries (3 means 3+), bad shape/type, duplicate name.
    from woltspace.protected_claude_policy import TOOLS

    observed = ("Read", "Edit", "Write")
    seen = set()
    extras = 0
    shape = bad_type = duplicate = False
    for tool in tools:
        if not isinstance(tool, dict):
            shape = True
            continue
        bad_type |= tool.get("type", "custom") != "custom"
        name = tool.get("name")
        if type(name) is not str:
            shape = True
            continue
        duplicate |= name in seen
        seen.add(name)
        extras += name not in TOOLS
    presence = "".join(str(int(name in seen)) for name in observed)
    return f"{presence}{min(extras, 3)}{int(shape)}{int(bad_type)}{int(duplicate)}"


class MessagesServer(HTTPServer):
    prompt: str | None = None
    answer = ANSWER
    edit_enabled = False
    read_tool_id: str | None = None
    edit_tool_id: str | None = None
    tool_receipt: Path | None = None
    file_policy = None

    def enable_edit(self, control):
        self.edit_enabled = True
        self.tool_receipt = control / "claude-tool-phase"
        with suppress(OSError):
            self.tool_receipt.unlink(missing_ok=True)
            self.tool_receipt.with_name("claude-turn-phase").unlink(missing_ok=True)

    def begin_turn(self, text):
        self.record_tool(PENDING_FACTS)
        self.turn_phase = INITIAL_TURN_PHASE.copy()
        self.record_turn()
        self.read_tool_id = self.edit_tool_id = None
        self.answer = f"{ANSWER}_{secrets.token_hex(8)}"
        self.prompt = "Fixture: " + text
        return self.prompt.encode(), self.answer.encode(), ANSWER.encode()

    def record_turn(self, **updates):
        if self.file_policy is None or self.tool_receipt is None:
            return
        if not hasattr(self, "turn_phase"):
            return  # Ignore startup requests before a fixture prompt is submitted.
        self.turn_phase.update(updates)
        receipt = self.tool_receipt.with_name("claude-turn-phase")
        self._record(receipt, json.dumps(self.turn_phase) + "\n")

    def record_tool(self, facts):
        if self.tool_receipt is not None:
            self._record(self.tool_receipt, " ".join(facts) + "\n")

    @staticmethod
    def _record(target, value):
        with (suppress(OSError),
              tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False) as receipt):
            path = Path(receipt.name)
            try:
                receipt.write(value)
                receipt.flush()
                os.replace(path, target)
            finally:
                path.unlink(missing_ok=True)


class Messages(BaseHTTPRequestHandler):
    """Local synthetic Messages endpoint. No upstream or inherited credentials."""

    def log_message(self, *args, **kwargs):
        pass

    def do_POST(self):
        endpoint = cast(MessagesServer, self.server)
        endpoint.record_turn(**INITIAL_TURN_PHASE)
        self.connection.settimeout(2)
        request_phase = "shape"
        try:
            size = int(self.headers["Content-Length"])
            if self.path.partition("?")[0] != "/v1/messages" or not 0 < size <= 1 << 20:
                raise ValueError
            raw = self.rfile.read(size)
            if endpoint.file_policy is not None and b"Fixture instructions must stay hidden." in raw:
                request_phase = "canary"
                raise ValueError("untrusted fixture instructions reached the adapter")
            request = json.loads(raw)
            messages = request.get("messages")
            if request.get("stream") is not True or not isinstance(messages, list):
                raise ValueError
            if endpoint.prompt is None:
                raise ValueError
            if not has_message(messages, "assistant", PRIOR_ANSWER):
                request_phase = "predecessor"
                raise ValueError
            if not has_message(messages, "user", endpoint.prompt):
                request_phase = "prompt"
                raise ValueError
        except (OSError, TypeError, ValueError, AttributeError):
            endpoint.record_turn(request=request_phase)
            self.send_error(400)
            return
        endpoint.record_turn(request="accepted")
        message = {
            "id": f"msg_{secrets.token_hex(12)}", "type": "message", "role": "assistant",
            "model": MODEL, "content": [], "stop_reason": None, "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 0},
        }
        answer = endpoint.answer
        stop_reason = "end_turn"
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": answer}
        issued = None
        if endpoint.edit_enabled:
            file_only = endpoint.file_policy is not None
            previous = endpoint.edit_tool_id or endpoint.read_tool_id
            accepted = previous is None
            if previous is not None:
                facts = edit_result(messages, previous, file_only=file_only)
                endpoint.record_tool(facts)
                result = facts[0]
                if result == "received":
                    result = "error" if facts[1] != "no" else "accepted" if facts[2] == "present" else "empty"
                endpoint.record_turn(result=result)
                accepted = facts[:3] == ("received", "no", "present")
            if not accepted:
                delta["text"] = "Synthetic Claude edit unverified."
            elif endpoint.edit_tool_id is None:
                issued = f"toolu_{secrets.token_hex(12)}"
                if file_only:
                    target = "claude-resumed" if endpoint.prompt.endswith("Resume again.") else "claude-continued"
                    arguments = {"file_path": str(endpoint.file_policy.project / target)}
                    name = "Read" if endpoint.read_tool_id is None else "Edit"
                    if name == "Edit":
                        arguments.update(old_string=EDIT_SEED, new_string=EDIT_TEXT)
                else:
                    name = "Bash"
                    arguments = {"command": EDIT_COMMAND, "description": "Write the synthetic Claude edit"}
                block = {"type": "tool_use", "id": issued, "name": name, "input": {}}
                delta = {"type": "input_json_delta", "partial_json": json.dumps(arguments)}
                stop_reason = "tool_use"
        events = (
            ("message_start", {"message": message}),
            ("content_block_start", {"index": 0, "content_block": block}),
            ("content_block_delta", {"index": 0, "delta": delta}),
            ("content_block_stop", {"index": 0}),
            ("message_delta", {"delta": {"stop_reason": stop_reason, "stop_sequence": None},
                               "usage": {"output_tokens": 2}}),
            ("message_stop", {}),
        )
        response = b"".join(f"event: {kind}\ndata: {json.dumps({'type': kind, **fields})}\n\n".encode()
                            for kind, fields in events)
        if endpoint.file_policy is not None:
            from woltspace.protected_claude_policy import PolicyDenied

            try:
                response = endpoint.file_policy.exchange(raw, lambda _: (200, response))
            except PolicyDenied:
                endpoint.record_turn(validation="policy")
                self.send_error(400)
                return
            except ValueError as error:
                label = {
                    "Claude request refused": "envelope",
                    "Claude tool manifest refused": "tools",
                }.get(str(error), "adapter")
                manifest = manifest_label(request["tools"]) if label == "tools" else None
                endpoint.record_turn(validation=label, manifest=manifest)
                self.send_error(400)
                return
            endpoint.record_turn(validation="allowed")
        if issued is not None:
            if block["name"] == "Read":
                endpoint.read_tool_id = issued
            else:
                endpoint.edit_tool_id = issued
            endpoint.record_tool(("issued", *PENDING_FACTS[1:]))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        try:
            self.wfile.write(response)
        except OSError:
            endpoint.record_turn(reply="transport")
            raise
        endpoint.record_turn(reply="tool" if stop_reason == "tool_use" else
                             "verified" if delta["text"] == answer else "rejected")


CLI_FLAGS = ["--bare", "--model", MODEL, "--tools", "Bash", "--allowedTools", "Bash",
             "--permission-mode", "dontAsk", "--strict-mcp-config",
             "--mcp-config", '{"mcpServers":{}}', "--setting-sources", ""]


def environment(port):
    return {
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": "xterm-256color",
        "ANTHROPIC_API_KEY": "local-fixture", "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
    }


def worker_settings(workdir):
    return {
        "hasCompletedOnboarding": True, "theme": "dark",
        "customApiKeyResponses": {"approved": ["local-fixture"]},
        "projects": {str(workdir): {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True}},
    }


def server():
    return MessagesServer(("127.0.0.1", 0), Messages)
