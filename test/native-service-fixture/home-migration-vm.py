"""Synthetic default-home state and a real saved Codex turn for the hosted native fixture."""

import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import threading
from http.server import HTTPServer
from pathlib import Path

from woltspace import native_migration, protected_chat
from woltspace.layout import installation_root

STOCK = Path("/usr/local/lib/woltspace-stock-fixture")
LODGE = "2" * 32
NAME = "alpha-migration-fixture"
INBOX = ("pal", "home-migration-1", "alpha", "synthetic home inbox")


def _modules():
    sys.path.insert(0, str(installation_root() / "container/lib"))
    import inbox
    import sessions
    return inbox, sessions


def _turn(home, cwd, thread, history, answer, *, progress=lambda _: None, editing_seed=False):
    progress("home-turn-setup")
    spec = importlib.util.spec_from_file_location("fixture_worker", STOCK / "worker.py")
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    home.mkdir(mode=0o700, exist_ok=True)
    with HTTPServer(("127.0.0.1", 0), worker.Endpoint) as endpoint:
        serving = threading.Thread(target=endpoint.serve_forever, daemon=True)
        serving.start()
        try:
            endpoint.prompt = "Synthetic ordinary migration turn"
            endpoint.answer, endpoint.history = answer, history
            endpoint.command, endpoint.overlap, endpoint.call = None, False, "fixture"
            endpoint.accepted = []
            # The endpoint never offers a seed tool. Bind the synthetic thread to
            # the policy used inside the protected stock worker's external fence.
            sandbox = "danger-full-access" if editing_seed else "read-only"
            (home / "config.toml").write_text(f"""
model = "fixture"
model_provider = "fixture"
check_for_update_on_startup = false
approval_policy = "never"
sandbox_mode = "{sandbox}"
[model_providers.fixture]
name = "Local fixture"
base_url = "http://127.0.0.1:{endpoint.server_port}"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
[analytics]
enabled = false
""")
            env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
            for name in ("HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                         "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"):
                env[name] = str(home)
            replies = []
            with subprocess.Popen([str(STOCK / "codex"), "app-server", "--listen", "stdio://"],
                                  cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL) as child:
                try:
                    progress("home-turn-bind")
                    observed = protected_chat.run(
                        child, cwd, home / "fixture-binding", thread, [endpoint.prompt],
                        lambda: progress("home-turn-request"), replies.append, lambda _: None)
                finally:
                    child.stdin.close()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
            if observed is not None or endpoint.accepted:
                progress("home-turn-endpoint")
                assert endpoint.accepted == [True]
            assert observed
            progress("home-turn-reply")
            assert replies == [answer]
            progress("home-turn-thread")
            assert thread is None or thread == observed
            return observed
        finally:
            endpoint.shutdown()
            serving.join(timeout=2)


def fixture(action, progress=lambda _: None):
    home = Path.home()
    if os.geteuid() == 0 or home != Path("/home/runner"):
        raise ValueError("disposable runner required")
    inbox, sessions = _modules()
    wolts = home / ".woltspace/wolts"
    wolt = wolts / "alpha"
    cwd = wolt / "project"
    principal = native_migration._derived(LODGE, "alpha")
    if action == "seed":
        assert not wolts.parent.exists() and not (home / ".codex").exists()
        (wolt / "wolt").mkdir(parents=True)
        cwd.mkdir()
        (wolt / "wolt/wolt.json").write_text(json.dumps({"name": "alpha", "type": "beaver"}))
        (cwd / "remove-me").write_bytes(b"before conversion deletion")
        (cwd / "opaque.bin").write_bytes(b"\x00\xff\xdd\x01")
        (wolts / "alpha-project").symlink_to("alpha/project")
        (wolts / "shared").mkdir()
        (wolts / "shared/unopted.bin").write_bytes(b"\xff\x00\xa4")
        thread = _turn(home / ".codex", cwd, None, None, f"fixture-{principal}-reuse", editing_seed=True)
        registry = sessions.SessionRegistry(wolts)
        registry.create(NAME, wolt="alpha", harness="codex", dir=str(cwd), prompt="synthetic")
        registry.update(NAME, wolt="alpha", status="stopped", harness_session_id=thread)
        inbox.Store(wolts, inbox.LIMITS).admit(*INBOX)
    else:
        progress("home-content-session")
        registry = sessions.SessionRegistry(wolts)
        record = registry.get(NAME, wolt="alpha", check_alive=False)
        assert record["dir"] == str(cwd)
        thread = record["harness_session_id"]
        assert thread
        progress("home-content-alias")
        assert (wolts / "alpha-project").readlink() == Path("alpha/project")
        progress("home-content-custody")
        assert not (wolt / ".woltspace-migration-history").exists()
        progress("home-content-edit")
        assert (cwd / "continued").read_bytes() == b"protected edit\n"
        progress("home-content-deletion")
        assert not (cwd / "remove-me").exists()
        progress("home-content-workspace")
        assert (cwd / "opaque.bin").read_bytes() == b"\x00\xff\xdd\x01"
        progress("home-content-unselected")
        assert (wolts / "shared/unopted.bin").read_bytes() == b"\xff\x00\xa4"
        progress("home-content-inbox")
        with registry._reader() as db:
            row = db.execute("SELECT key, body FROM inbox_messages").fetchone()
            assert tuple(row) == (INBOX[1], INBOX[3].encode())
        _turn(home / ".codex", cwd, thread, f"fixture-{principal}-resume", "synthetic ordinary resumed",
              progress=progress)


def run(action):
    phase = "home-fixture-setup"

    def progress(stage):
        nonlocal phase
        phase = stage

    try:
        fixture(action, progress)
        return 0
    except (AssertionError, OSError, ValueError, TypeError, KeyError, sqlite3.Error, subprocess.SubprocessError):
        print(f"::error::broker-smoke phase={phase} line=1", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(run(sys.argv[1]))
