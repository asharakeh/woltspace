"""Drive one serialized Codex app-server conversation over its private stdio."""

import json
import os
import re
import select
import time

from .protected_pane import display_text

UNAVAILABLE = "Pilot turn unavailable."
FRAME_LIMIT = 262144
TURN_TIMEOUT = 40
TURN_EVENTS = ("item/completed", "turn/completed")


class AppServer:
    def __init__(self, child):
        self.reader, self.writer = child.stdout.fileno(), child.stdin.fileno()
        os.set_blocking(self.writer, False)
        self.pending = b""
        self.request_id = 0

    def begin(self):
        self.deadline = time.monotonic() + TURN_TIMEOUT

    def remaining(self):
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    def send(self, method, params, number=None):
        message = {"method": method, "params": params}
        if number is not None:
            message["id"] = number
        frame = memoryview(json.dumps(message).encode() + b"\n")
        while frame:
            if not select.select([], [self.writer], [], self.remaining())[1]:
                raise TimeoutError
            try:
                frame = frame[os.write(self.writer, frame):]
            except BlockingIOError:
                continue

    def receive(self):
        self.remaining()
        while (end := self.pending.find(b"\n")) < 0:
            if len(self.pending) > FRAME_LIMIT:
                raise ValueError("oversized RPC frame")
            if not select.select([self.reader], [], [], self.remaining())[0]:
                raise TimeoutError
            chunk = os.read(self.reader, 65536)
            if not chunk:
                raise EOFError
            self.pending += chunk
        if end > FRAME_LIMIT:
            raise ValueError("oversized RPC frame")
        line, self.pending = self.pending[:end], self.pending[end + 1:]
        event = json.loads(line)
        if not isinstance(event, dict):
            raise ValueError("invalid RPC frame")
        return event

    def call(self, method, params, early=None):
        self.request_id += 1
        self.send(method, params, self.request_id)
        while True:
            event = self.receive()
            if event.get("id") == self.request_id and "method" not in event:
                return event["result"]
            if early is not None and event.get("method") in TURN_EVENTS:
                if len(early) == 16:
                    raise ValueError("too many events before turn acknowledgement")
                early.append(event)


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise ValueError("invalid app-server identity")
    return value


def turn_reply(rpc, thread, text):
    early = []
    turn = identity(rpc.call("turn/start", {"threadId": thread, "input": [
        {"type": "text", "text": text},
    ]}, early)["turn"]["id"])
    backlog = iter(early)
    final = unclassified = None
    while True:
        event = next(backlog, None) or rpc.receive()
        method = event.get("method")
        if method not in TURN_EVENTS:
            continue
        params = event["params"]
        if params.get("threadId") != thread:
            continue
        if method == "item/completed" and params.get("turnId") == turn:
            item = params["item"]
            if item["type"] == "agentMessage":
                phase = item.get("phase")
                if phase == "final_answer":
                    final = display_text(item["text"])
                elif phase is None:
                    unclassified = display_text(item["text"])
        if method == "turn/completed" and params["turn"]["id"] == turn:
            reply = unclassified if final is None else final
            if params["turn"]["status"] != "completed" or not reply or not reply.strip():
                raise ValueError("turn did not produce a reply")
            return reply


def run(child, workspace, thread_file, expected, commands, ready, reply, prepare):
    """Bind to the saved thread, then publish only completed, correlated replies."""
    try:
        rpc = AppServer(child)
        rpc.begin()
        rpc.call("initialize", {"clientInfo": {"name": "protected-chat", "version": "1"}})
        rpc.send("initialized", {})
        params = {"cwd": str(workspace)}
        method = "thread/start"
        if expected is not None:
            params["threadId"] = identity(expected)
            method = "thread/resume"
        thread = identity(rpc.call(method, params)["thread"]["id"])
        if expected is not None and thread != expected:
            raise ValueError("resume identity mismatch")
        temporary = thread_file.with_suffix(".next")
        temporary.write_text(thread + "\n")
        temporary.replace(thread_file)
        ready()
        for text in commands:
            rpc.begin()
            prepare(text)
            reply(turn_reply(rpc, thread, text))
        return thread
    except (EOFError, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        reply(UNAVAILABLE)
        return None
