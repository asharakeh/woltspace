import os
from types import SimpleNamespace

import pytest

from woltspace import protected_chat
from woltspace.protected_pane import MAX_OUTPUT


def item(text, *, thread="thread-a", turn="turn-a", phase="final_answer"):
    return {"method": "item/completed", "params": {
        "threadId": thread, "turnId": turn,
        "item": {"type": "agentMessage", "text": text, "phase": phase},
    }}


def completed(*, thread="thread-a", turn="turn-a", status="completed"):
    return {"method": "turn/completed", "params": {
        "threadId": thread, "turn": {"id": turn, "status": status},
    }}


class FakeAppServer:
    def __init__(self, thread, events):
        self.thread, self.events = thread, iter(events)
        self.calls = []

    def begin(self):
        pass

    def call(self, method, params, early=None):
        self.calls.append((method, params))
        if method == "initialize":
            return {}
        if method == "turn/start":
            return {"turn": {"id": "turn-a"}}
        return {"thread": {"id": self.thread}}

    def send(self, method, params):
        self.calls.append((method, params))

    def receive(self):
        return next(self.events)


@pytest.mark.parametrize(("message", "expected"), [
    ("A variable answer.\nFollow-up.", "A variable answer. Follow-up."),
    ("Ω" * MAX_OUTPUT, "Ω" * (MAX_OUTPUT // 2)),
])
def test_saved_thread_and_exact_turn_select_the_completed_reply(tmp_path, monkeypatch, message, expected):
    fake = FakeAppServer("thread-a", [
        item("unfinished", phase="commentary"),
        item(message),
        item("wrong thread", thread="thread-b"),
        item("wrong turn", turn="turn-b"),
        item("unclassified", phase=None),
        completed(thread="thread-b"),
        completed(turn="turn-b"),
        completed(),
    ])
    monkeypatch.setattr(protected_chat, "AppServer", lambda _: fake)
    seen = []
    saved = tmp_path / "thread"

    def ready():
        assert saved.read_text() == "thread-a\n"
        seen.append("ready")

    assert protected_chat.run(None, tmp_path, saved, "thread-a", ["first\nsecond"],
                              ready, seen.append, lambda _: None) == "thread-a"
    assert seen == ["ready", expected]
    assert fake.calls[-2:] == [
        ("thread/resume", {"cwd": str(tmp_path), "threadId": "thread-a"}),
        ("turn/start", {"threadId": "thread-a", "input": [{"type": "text", "text": "first\nsecond"}]}),
    ]


@pytest.mark.parametrize(("thread", "events", "ready"), [
    ("thread-b", [], []),
    ("thread-a", [item("private details"), completed(status="failed")], ["ready"]),
    ("thread-a", [item("stale reply", turn="turn-b"), completed()], ["ready"]),
])
def test_failed_or_unbound_turn_emits_only_fixed_error(tmp_path, monkeypatch, thread, events, ready):
    monkeypatch.setattr(protected_chat, "AppServer", lambda _: FakeAppServer(thread, events))
    seen = []
    assert protected_chat.run(None, tmp_path, tmp_path / "thread", "thread-a", ["next"],
                              lambda: seen.append("ready"), seen.append, lambda _: None) is None
    assert seen == ready + [protected_chat.UNAVAILABLE]


def test_unresponsive_peer_has_a_deadline_and_fixed_error(tmp_path, monkeypatch):
    monkeypatch.setattr(protected_chat, "TURN_TIMEOUT", 0.05)
    request_read, request_write = os.pipe()
    response_read, response_write = os.pipe()
    seen = []
    try:
        with os.fdopen(request_write, "wb") as incoming, os.fdopen(response_read, "rb") as outgoing:
            child = SimpleNamespace(stdin=incoming, stdout=outgoing)
            assert protected_chat.run(child, tmp_path, tmp_path / "thread", None, [],
                                      lambda: seen.append("ready"), seen.append, lambda _: None) is None
    finally:
        os.close(request_read)
        os.close(response_write)
    assert seen == [protected_chat.UNAVAILABLE]
