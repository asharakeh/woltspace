"""Claude command and private terminal primitives for an admitted box worker."""

import ctypes
import fcntl
import hashlib
import json
import os
import pty
import select
import signal
import socket
import stat
import struct
import sys
import tempfile
import termios
import threading
import time
import unicodedata
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path

from . import broker_startup, dummy_broker, native_history, native_service, native_workspace, protected_pane, protected_stock
from .protected_project_roots import enter_project
from .protected_project_view import VIEW_FD, attach_project_view
from . import protected_launcher as launcher
from . import claude_exec_guard, protected_claude_policy


def resume_command(executable, conversation):
    """Use the ordinary Claude resume contract against a root-pinned executable."""
    broker_startup.protected(executable)
    if (not executable.is_file() or not os.access(executable, os.X_OK)
            or not dummy_broker.CHECKS["conversation"].fullmatch(conversation)):
        raise ValueError("protected Claude resume refused")
    return [str(executable), "--resume", conversation]


@contextmanager
def terminal(argv, environment, prepare, *, timeout=5, exec_guard=None, reap_descendants=None):
    """Start one worker on a private PTY after the caller enters and drops privileges.

    The external launcher owns policy, broker admission and terminal transport.
    Only this child's terminal is created here. The status pipe closes on exec.
    """
    status, report = os.pipe2(os.O_CLOEXEC)
    try:
        pid, master = pty.fork()
    except BaseException:
        os.close(status)
        os.close(report)
        raise
    if pid == 0:
        try:
            os.close(status)
            prepare()
            if exec_guard is not None:
                exec_guard.prepare()
            os.closerange(3, report)
            os.closerange(report + 1, os.sysconf("SC_OPEN_MAX"))
            os.execve(argv[0], argv, environment)
        except BaseException:
            try:
                os.write(report, b"failed")
            finally:
                os._exit(127)

    os.close(report)
    with ExitStack() as supervisor:
        try:
            if exec_guard is not None:
                supervisor.enter_context(exec_guard.supervise(pid, timeout))
            if not select.select((status,), (), (), timeout)[0] or os.read(status, 16):
                raise ValueError("protected Claude terminal unavailable")
            yield master
        finally:
            os.close(status)
            os.close(master)
            if os.waitpid(pid, os.WNOHANG)[0] == 0:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    # A pre-setsid failure may have exited without creating the group.
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                os.waitpid(pid, 0)
            if reap_descendants is not None:
                reap_descendants()


BINARY_SHA256 = "a2df1f41bb00250992926420d0063f89b127cb81abdd284dbefb80c50ff1d026"
MANAGED_SETTINGS = Path("/etc/claude-code/managed-settings.json")


def bind_history(home, rollout):
    """Expose the single history member already verified against root custody."""
    target = home / ".claude" / "projects" / rollout.parent.name
    for directory in reversed((target, *target.parents[:2])):
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("unsafe Claude configuration directory")
    link = target / rollout.name
    if not os.path.lexists(link):
        link.symlink_to(rollout)
    if not link.is_symlink() or link.readlink() != rollout:
        raise ValueError("saved Claude rollout binding differs")


def observe(master, marker, timeout, stopped):
    """Recognize a bounded fixture marker without relaying PTY escape sequences."""
    tail = b""
    deadline = time.monotonic() + timeout
    while not stopped.is_set() and time.monotonic() < deadline:
        if select.select((master,), (), (), .05)[0]:
            data = os.read(master, 8192)
            if not data:
                break
            tail += data
            if b"\x1b[6n" in tail:
                os.write(master, b"\x1b[1;1R")
                tail = tail.replace(b"\x1b[6n", b"")
            if marker in tail:
                return
            tail = tail[-max(len(marker) - 1, 3):]
    raise ValueError("protected Claude terminal unavailable")


def drive(master, endpoint, stopped, incoming, outgoing):
    observe(master, "❯".encode(), 5, stopped)
    outgoing.write(launcher.CLAUDE_READY)
    outgoing.flush()
    limit = protected_pane.MAX_INPUT * 2 + 3
    pending = b""
    while not stopped.is_set():
        ready, _, _ = select.select((master, incoming), (), (), .05)
        if master in ready and not os.read(master, 8192):
            return
        if incoming not in ready:
            continue
        chunk = os.read(incoming, 4096)
        if not chunk:
            return
        pending += chunk
        while b"\n" in pending:
            raw, pending = pending.split(b"\n", 1)
            if len(raw) >= limit:
                raise ValueError("invalid Claude input")
            submit(master, endpoint, stopped, outgoing, raw)
        if len(pending) >= limit:
            raise ValueError("invalid Claude input")


def submit(master, endpoint, stopped, outgoing, raw):
    text = json.loads(raw)
    if (not isinstance(text, str) or not text.strip() or len(text.encode()) > protected_pane.MAX_INPUT
            or any(char not in "\n\t" and unicodedata.category(char).startswith("C") for char in text)):
        raise ValueError("invalid Claude input")
    prompt, marker, response = endpoint.begin_turn(text)
    data = protected_pane.PASTE_START + prompt + protected_pane.PASTE_END + b"\r"
    while data:
        data = data[os.write(master, data):]
    observe(master, marker, 20, stopped)
    outgoing.write(launcher.PILOT_REPLY + response + b"\n")
    outgoing.flush()


def _file_only_wolt(wolt):
    marker = launcher.STOCK / "claude-file-only"
    if not os.path.lexists(marker):
        return False
    broker_startup.protected(marker)
    return marker.read_bytes() == (wolt + "\n").encode()


def _file_fixture(wolt, control):
    return _file_controls(control) if _file_only_wolt(wolt) else nullcontext(None)


def _binary():
    binary = launcher.STOCK / "claude"
    broker_startup.protected(binary)
    with binary.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != BINARY_SHA256:
            raise ValueError("protected Claude binary differs")
    return binary


@contextmanager
def _file_controls(control):
    with tempfile.TemporaryDirectory(dir=control, prefix="claude-view-") as directory, claude_exec_guard.guard() as gate:
        view = Path(directory)
        for label in ("wolt", "project"):
            (view / label).mkdir()
            for name, is_dir in protected_claude_policy.CONTROL_NAMES.items():
                path = view / label / name
                if is_dir:
                    path.mkdir(mode=0o755)
                else:
                    path.write_text("{}\n" if name == ".mcp.json" else "")
        try:
            yield view, gate
        finally:
            (control / "claude-exec-count").write_text(f"{gate.refused}\n")


def serve(fd, state, principal, host, wolt, digest, suffix=None):
    if (not host.box or host.communal_read_only is not True
            or launcher.stock_profile() != b"stock-fixture\n" or not launcher.valid_identity(principal, state.name)):
        return 1
    logical = host.logical_prefix or host.managed_prefix
    workdir = launcher.managed_cwd(logical, wolt, digest, suffix)
    history = native_history.lookup(native_service.ADMISSION, host, principal, state.name, wolt, workdir, engine="claude")
    if history is None:
        return 1
    try:
        binary = _binary()
    except ValueError:
        return 1
    argv = resume_command(binary, state.name)
    broker_startup.protected(MANAGED_SETTINGS)
    with MANAGED_SETTINGS.open("rb") as settings:
        if settings.read(4) != b"{}\n":
            return 1
    fence, lane, claude_endpoint = (protected_stock.load_stock(name) for name in ("fence", "lane", "claude_endpoint"))


    if not protected_stock._isolated_network() or ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
        return 1
    stopped = threading.Event()

    def stop(*_):
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    home = state / "home"
    root = logical / wolt
    with (socket.socket(fileno=fd) as channel, claude_endpoint.server() as endpoint,
          _file_fixture(wolt, state / "control") as file_fixture):
        if file_fixture is None:
            argv += claude_endpoint.CLI_FLAGS
        else:
            observed = host.workspaces / principal / "w" / workdir.relative_to(root)
            endpoint.file_policy = protected_claude_policy.FilePolicy(
                root, workdir, observed_project=observed, filtered=VIEW_FD in os.environ,
            )
            argv = [str(binary), *protected_claude_policy.launch_flags(state.name, resume=True)]
        channel.settimeout(2)
        raw, _, flags, _ = channel.recvmsg(512)
        hello = json.loads(raw, object_pairs_hook=dummy_broker._unique)
        if (flags & socket.MSG_TRUNC or not isinstance(hello, dict)
                or hello.get("result") != "ok" or hello.get("principal") != principal):
            return 1
        env = (claude_endpoint.environment(endpoint.server_port) if file_fixture is None
               else protected_claude_policy.launch_environment(home, endpoint.server_port))
        for name in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
                     "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"):
            env[name] = str(home)

        def prepare():
            native_workspace.enter_managed(
                host.workspaces, principal, logical, wolt, logical / wolt,
                service_uid=host.service.uid, service_gid=host.service.gid,
                worker_uid=host.worker.uid, worker_gid=host.worker.gid, cover=host.cover,
                shared=native_workspace.CommunalRoot(host.communal, host.communal_identity, True),
            )
            filtered = attach_project_view(workdir)
            if file_fixture is not None:
                protected_claude_policy.mount_controls(
                    native_workspace.LinuxMount(), file_fixture[0], root, workdir,
                    worker=(host.worker.uid, host.worker.gid), filtered=filtered,
                )
            os.setgroups([])
            os.setgid(host.worker.gid)
            os.setuid(host.worker.uid)
            bind_history(home, history)
            settings = claude_endpoint.worker_settings(workdir)
            # Replace an old settings file inside the worker home without following it.
            with tempfile.NamedTemporaryFile(mode="w", dir=home, delete=False) as config:
                try:
                    json.dump(settings, config)
                    config.flush()
                    os.replace(config.name, home / ".claude.json")
                finally:
                    Path(config.name).unlink(missing_ok=True)
            fcntl.ioctl(1, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 100, 0, 0))
            with enter_project(workdir) as project:
                if file_fixture is None:
                    fence.fence(home, endpoint.server_port, (binary, MANAGED_SETTINGS),
                                folders=(native_workspace.SHARED_VIEW, project), writable=(history, project))
                else:
                    protected_claude_policy.apply_workspace_fence(
                        fence.fence, endpoint.server_port, binary, MANAGED_SETTINGS, root, workdir, home, history,
                        project_grant=project)

        endpoint.enable_edit(state / "control")
        try:
            options = {} if file_fixture is None else {
                "exec_guard": file_fixture[1], "reap_descendants": lambda: protected_stock.reap(lane),
            }
            with terminal(argv, env, prepare, **options) as master:
                threading.Thread(target=endpoint.serve_forever, daemon=True).start()
                try:
                    drive(master, endpoint, stopped, 0, sys.stdout.buffer)
                except ValueError:
                    if not stopped.is_set():
                        raise
                finally:
                    endpoint.shutdown()
        finally:
            if file_fixture is None:
                protected_stock.reap(lane)
    return 0


if __name__ == "__main__":
    from .native_service_config import load

    try:
        if len(sys.argv) in (7, 8) and sys.argv[4] == "managed":
            sys.exit(serve(int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], load(), *sys.argv[5:]))
    except (OSError, ValueError, RecursionError):
        sys.exit(1)
    sys.exit(2)
