"""The owner's desktop pairing launcher: every refusal comes before a code exists, and a code only ever
reaches the in-process dialog. A real display and an enrolled host are the later host proof."""
import os
import sys
import time
from types import SimpleNamespace

import pytest

from woltspace import owner_launcher, owner_startup

ME = os.getuid()
CODE = "c0de" * 8
DESKTOP = {"DISPLAY": ":0", "HOME": "/home/owner"}


@pytest.fixture
def enrolled(tmp_path, monkeypatch):
    """A protected-looking enrollment for this login on privileged port 80."""
    config, threshold = tmp_path / "owner-folders", tmp_path / "threshold"
    config.write_text(f"{ME} {ME + 1} 80\n")
    threshold.write_text("1024\n")
    real = owner_startup.read_config
    monkeypatch.setattr(owner_startup, "read_config",
                        lambda path=config: real(path, check=lambda p: None, threshold=threshold))
    return config


def run(env=DESKTOP, *, code=CODE, toolkit=SimpleNamespace(), **kw):
    calls = []

    def request():
        calls.append("request")
        return code

    def show(*args):
        calls.append(("show", *args))

    def browse(url, environment):
        calls.append(("browse", url, environment))
        return True

    result = owner_launcher.launch(dict(env), request=kw.pop("request", request), show=kw.pop("show", show),
                                   browse=kw.pop("browse", browse), toolkit=toolkit, **kw)
    return result, calls


def test_the_code_reaches_only_the_dialog_and_the_browser_gets_only_the_url(enrolled, capfd):
    begun = time.monotonic()
    result, calls = run()
    assert result == 0 and calls[0] == "request"
    _, shown_code, url, deadline, opened, toolkit = next(c for c in calls if c[0] == "show")
    assert (shown_code, url, opened) == (CODE, "http://127.0.0.1:80/", True)
    assert begun + 299 <= deadline <= time.monotonic() + 300  # bound to the fresh code's five minutes
    browse = next(c for c in calls if c[0] == "browse")
    assert browse[1] == "http://127.0.0.1:80/" and CODE not in repr(browse) and browse[2] == DESKTOP
    assert capfd.readouterr() == ("", "")  # nothing on any standard stream


@pytest.mark.parametrize("case", ["absent", "unprotected", "other-login", "no-display", "no-toolkit"])
def test_every_refusal_comes_before_any_code_is_requested(enrolled, monkeypatch, tmp_path, capfd, case):
    kw = {}
    env = DESKTOP
    if case == "absent":
        monkeypatch.setattr(owner_startup, "read_config", lambda path=None: None)
    elif case == "unprotected":
        monkeypatch.undo()  # the real check: a test file is not root-owned
        kw["config"] = enrolled
    elif case == "other-login":
        enrolled.write_text(f"{ME + 2} {ME + 1} 80\n")
    elif case == "no-display":
        env = {"HOME": "/home/owner"}
    else:
        monkeypatch.setitem(sys.modules, "tkinter", None)  # this interpreter has no dialog toolkit
        kw["toolkit"] = None
    result, calls = run(env, **kw)
    out, err = capfd.readouterr()
    assert result == 1 and calls == [] and out == "" and err.count("\n") == 1 and CODE not in err


@pytest.mark.parametrize("fault", ["unavailable", "dialog"])
def test_an_unready_service_or_broken_dialog_shows_nothing(enrolled, capfd, fault):
    def broken(*args):
        raise RuntimeError(f"cannot show {args[0]}")  # even a fault carrying the code stays private

    kw = {"code": None} if fault == "unavailable" else {"show": broken}
    result, calls = run(**kw)
    out, err = capfd.readouterr()
    assert result == 1 and out == "" and CODE not in err and err.count("\n") == 1
    assert not any(c[0] == "browse" for c in calls if isinstance(c, tuple)) or fault == "dialog"


def test_the_opener_gets_exactly_the_url(monkeypatch):
    started = []
    monkeypatch.setattr(owner_launcher.shutil, "which", lambda name, path: f"/usr/bin/{name}")
    monkeypatch.setattr(owner_launcher.subprocess, "Popen", lambda argv, **kw: started.append((argv, kw)))
    assert owner_launcher.open_browser("http://127.0.0.1:80/", DESKTOP) is True
    (argv, kw), = started
    assert argv == ["/usr/bin/xdg-open", "http://127.0.0.1:80/"] and kw["env"] == DESKTOP
    assert kw["stdout"] is kw["stderr"] is owner_launcher.subprocess.DEVNULL and kw["start_new_session"]
    monkeypatch.setattr(owner_launcher.shutil, "which", lambda name, path: None)
    assert owner_launcher.open_browser("http://127.0.0.1:80/", DESKTOP) is False  # the dialog then names the URL


class FakeTk:
    """Records what the dialog builds; widgets report every call made on them."""

    def __init__(self):
        self.calls, self.widgets, self.timers, self.destroyed = [], [], [], False

    def Tk(self):
        return self

    def __getattr__(self, name):
        if name in ("Label", "Button"):
            def widget(parent, **options):
                record = SimpleNamespace(kind=name, options=dict(options),
                                         pack=lambda **kw: None,
                                         configure=lambda **kw: record.options.update(kw))
                self.widgets.append(record)
                return record
            return widget
        if name in ("title", "protocol", "mainloop"):
            return lambda *args: self.calls.append((name, *args))
        raise AttributeError(name)  # no clipboard, selection or entry widget is ever used

    def after(self, ms, callback):
        self.timers.append((ms, callback))

    def destroy(self):
        self.destroyed = True


def test_the_dialog_shows_the_code_as_plain_text_and_closes_at_expiry_or_cancel(monkeypatch):
    tk, now = FakeTk(), [100.0]
    monkeypatch.setattr(owner_launcher.time, "monotonic", lambda: now[0])
    owner_launcher.dialog(CODE, "http://127.0.0.1:80/", 100.0 + 300, True, tk)
    labels = [w for w in tk.widgets if w.kind == "Label"]
    assert [w.options.get("text") for w in labels].count(CODE) == 1  # shown once, in a label
    assert next(w for w in tk.widgets if w.kind == "Button").options["command"] == tk.destroy  # cancel closes
    assert ("protocol", "WM_DELETE_WINDOW", tk.destroy) in tk.calls and ("mainloop",) in tk.calls
    assert labels[-1].options["text"] == "Expires in 5:00" and not tk.destroyed
    now[0] += 300  # the code expires: the next tick removes the window
    tk.timers[-1][1]()
    assert tk.destroyed


def test_without_an_opener_the_dialog_names_the_fixed_url(monkeypatch):
    tk = FakeTk()
    monkeypatch.setattr(owner_launcher.time, "monotonic", lambda: 0.0)
    owner_launcher.dialog(CODE, "http://127.0.0.1:80/", 300.0, False, tk)
    assert "Open http://127.0.0.1:80/ in your browser." in tk.widgets[0].options["text"]
