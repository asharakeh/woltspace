from woltspace.protected_pane import MAX_INPUT, PaneInput, display_text


def test_bracketed_multiline_waits_for_enter():
    parser = PaneInput()
    assert list(parser.feed(b"\x1b[20")) == []
    assert list(parser.feed(b"0~first\rsecond\x1b[201~")) == []
    assert list(parser.feed(b"\r")) == ["first\nsecond"]


def test_overflow_and_terminal_control_are_refused_then_parser_recovers():
    parser = PaneInput()
    assert list(parser.feed(b"x" * (MAX_INPUT + 1) + b"\r")) == [None]
    assert list(parser.feed(b"\x1b[200~text\x03\x1b[201~\r")) == [None]
    assert list(parser.feed(b"ok\r")) == ["ok"]
    assert display_text("one\x1b\n\x9btwo\u202e") == "one two"


def test_only_installed_profile_selects_pilot(tmp_path, monkeypatch):
    import pytest
    from woltspace import broker_startup, protected_launcher

    marker = tmp_path / "profile"
    monkeypatch.setattr(protected_launcher, "PROFILE", marker)
    monkeypatch.setattr(broker_startup, "protected", lambda path: None)
    assert not protected_launcher.stock_enabled()
    marker.write_bytes(b"stock-fixture\n")
    assert protected_launcher.stock_profile() == b"stock-fixture\n"
    marker.write_bytes(b"stock-pilot\n")
    assert protected_launcher.stock_profile() == b"stock-pilot\n"
    marker.write_bytes(b"other\n")
    with pytest.raises(ValueError):
        protected_launcher.stock_enabled()


def test_pilot_bridge_frames_paste_and_filters_reply():
    import json
    import os
    import pty
    import socket
    import subprocess
    import sys
    import tempfile
    import termios

    from test_protected_launcher import terminal_line
    from woltspace import protected_launcher as launcher
    from woltspace.protected_pane import PASTE_OFF, PASTE_ON

    with tempfile.TemporaryDirectory(prefix=".pilot-pty-", dir=".") as directory:
        path = f"{directory}/bridge.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(path)
            server.listen(1)
            server.settimeout(5)
            master, slave = pty.openpty()
            try:
                original = termios.tcgetattr(slave)
                bridge = subprocess.Popen(
                    [sys.executable, "-c",
                     "from pathlib import Path; import sys; from woltspace import protected_launcher as p; "
                     "p.PATH = Path(sys.argv[1]); sys.exit(p.bridge('alpha', 'a'*12))", path],
                    stdin=slave, stdout=slave, stderr=subprocess.PIPE,
                )
                try:
                    with server.accept()[0] as client:
                        client.settimeout(5)
                        assert json.loads(client.recv(512))["session"] == "alpha"
                        client.sendall(launcher.PILOT_READY)
                        assert terminal_line(master) == PASTE_ON + b"protected pilot ready\r\n"
                        os.write(master, b"\x1b[200~first\rsecond\x1b[201~\r")
                        with client.makefile("rb") as frames:
                            assert json.loads(frames.readline()) == "first\nsecond"
                        client.sendall(launcher.PILOT_REPLY + b"plain\x1b\x07 text\n")
                        assert terminal_line(master) == b"plain text\r\n"
                    assert bridge.wait(timeout=5) == 0
                    assert os.read(master, 128) == PASTE_OFF
                    assert termios.tcgetattr(slave) == original
                finally:
                    if bridge.poll() is None:
                        bridge.kill()
                    bridge.communicate(timeout=5)
            finally:
                os.close(master)
                os.close(slave)
