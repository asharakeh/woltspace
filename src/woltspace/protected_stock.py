"""Root supervisor for the installed, credential-free stock fixture."""
from contextlib import nullcontext
import ctypes
import fcntl
from http.server import HTTPServer
import json
import mmap
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import sys
import threading
import time
import types
from types import SimpleNamespace

from . import dummy_broker, native_workspace, protected_launcher as launcher
from .broker_startup import protected

NOTICE_WORDS = ("ok", "denied", "unavailable", "unknown")  # anything else the helper sees is "refused"
NEWNET = 0x40000000
GET_FLAGS, SET_FLAGS = 0x8913, 0x8914
IFF_UP, IFF_LOOPBACK = 1, 8
IFREQ = struct.Struct("16sh22x")  # Linux x86_64 interface name, flags and remaining union space


def _interfaces():
    devices = Path("/proc/net/dev").read_text().splitlines()[2:]
    return [line.partition(":")[0].strip() for line in devices]


def _isolated_network():
    """Create an anonymous namespace before any fixture thread or TCP listener starts."""
    inherited = os.readlink("/proc/self/ns/net")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(ctypes.c_int(NEWNET)) or os.readlink("/proc/self/ns/net") == inherited:
        return False
    if _interfaces() != ["lo"]:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        device = IFREQ.pack(b"lo", 0)
        _, flags = IFREQ.unpack(fcntl.ioctl(control, GET_FLAGS, device))
        if not flags & IFF_LOOPBACK:
            return False
        fcntl.ioctl(control, SET_FLAGS, IFREQ.pack(b"lo", flags | IFF_UP))
        _, current = IFREQ.unpack(fcntl.ioctl(control, GET_FLAGS, device))
    return (current & (IFF_UP | IFF_LOOPBACK)) == (IFF_UP | IFF_LOOPBACK) and _interfaces() == ["lo"]


class Channel:
    """The bound worker channel, one request at a time: a late reply is never read as the next one's."""

    def __init__(self, channel, hello):
        self.channel, self.hello, self.lock, self.broken = channel, hello, threading.Lock(), False

    def ask(self, action, timeout):
        with self.lock:
            if self.broken:
                return "unavailable"
            try:
                self.channel.settimeout(timeout)
                self.channel.send(json.dumps({**self.hello, "action": action}).encode())
                return json.loads(self.channel.recv(512)).get("result")
            except (OSError, ValueError, AttributeError):
                self.broken = True  # a timed-out reply may still arrive: nothing reads this channel again
                return "unknown"  # the request may have been taken

    def folder(self, args, timeout):
        """One typed private-folder request on the same bound channel; the broker checks everything."""
        with self.lock:
            if self.broken:
                return {"result": "unavailable"}
            try:
                self.channel.settimeout(timeout)
                self.channel.send(json.dumps({**self.hello, "folder": args}).encode())
                reply = json.loads(self.channel.recv(dummy_broker.FolderStore.FRAME + 1))
                return reply if isinstance(reply, dict) else {"result": "unknown"}
            except (OSError, ValueError, RecursionError):
                self.broken = True
                return {"result": "unknown"}

    def interrupt(self):
        """At teardown: end any wait on the channel now and admit nothing more (no lock: a wait holds it)."""
        self.broken = True
        try:
            socket.socket.shutdown(self.channel, socket.SHUT_RDWR)
        except OSError:
            pass


def notice_endpoint(state, *, worker_group=None):
    """This launch's private request and reply pipes; only its own worker's fence grants them."""
    action = state / "action"
    group = launcher.WORKER_UID if worker_group is None else worker_group
    for name in ("request", "reply"):
        (action / name).unlink(missing_ok=True)  # left by an unclean stop; the state dir is root's
    if action.is_dir():
        action.rmdir()
    action.mkdir(0o750)
    os.chown(action, 0, group)
    for name, mode in (("request", 0o620), ("reply", 0o640)):
        os.mkfifo(action / name, mode)
        os.chown(action / name, 0, group)
        os.chmod(action / name, mode)
    return action, tuple(os.open(action / name, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
                         for name in ("request", "reply"))


LINE = dummy_broker.FolderStore.FRAME + 16  # a tag, a space and one bounded folder request


def relay_notices(request, reply, channel, stopped):
    """A bare tag asks for the notice and is answered with one fixed word; a tag and a JSON object is
    one private-folder request, answered with the broker's reply. The supervisor only relays."""
    pending, discarding = b"", False
    while not stopped.is_set():
        if not select.select([request], [], [], .1)[0]:
            continue
        try:
            chunk = os.read(request, 65536)
        except BlockingIOError:
            continue
        if discarding:  # the rest of an oversized line, up to and including its newline, is dropped
            dropped, newline, chunk = chunk.partition(b"\n")
            if not newline:
                continue
            discarding = False
        *lines, pending = (pending + chunk).split(b"\n")
        if len(pending) > LINE:
            pending, discarding = b"", True
        for line in lines:
            if stopped.is_set():
                return  # stopping: buffered requests are never admitted
            notice = re.fullmatch(rb"[0-9a-f]{8}", line) is not None  # only an exact bare tag asks for it
            tag, body = line[:8], line[9:]
            if not notice and not (re.fullmatch(rb"[0-9a-f]{8}", tag) and line[8:9] == b" " and body
                                   and len(line) <= LINE):
                continue
            if not notice:
                try:
                    args = json.loads(body)
                    answer = channel.folder(args, 10) if isinstance(args, dict) else {"result": "invalid"}
                except (ValueError, RecursionError):
                    answer = {"result": "invalid"}
                out = tag + b" " + json.dumps(answer).encode() + b"\n"
            else:
                result = channel.ask(dummy_broker.TELEGRAM, 25)  # the broker's own wait for the connector is 20 s
                out = tag + b" " + (result if result in NOTICE_WORDS else "refused").encode() + b"\n"
            deadline = time.monotonic() + 5  # a reader that stops reading loses its reply, nothing else
            while out and select.select([], [reply], [], max(0, deadline - time.monotonic()))[1]:
                try:
                    out = out[os.write(reply, out):]
                except BlockingIOError:
                    continue


def remove_endpoint(action, fds):
    for fd in fds:
        os.close(fd)
    for name in ("request", "reply"):
        (action / name).unlink(missing_ok=True)
    action.rmdir()


def retire(finished, bound, relay, action, pipes):
    """Teardown within the stop budget: interrupt the channel, then retire the endpoint, before the reap."""
    finished.set()
    bound.interrupt()  # an in-flight notice answers unknown now instead of after the broker's 20 s
    if relay.is_alive():
        relay.join(2)
    if relay.is_alive():  # never close a descriptor the relay may still read: unlink the names only
        pipes = ()
    remove_endpoint(action, pipes)


def load_stock(name):
    """Check one root-installed fixture module, then run exactly that source.

    The stock directory never joins sys.path, so nothing in it can shadow a later import, and
    no bytecode cache is consulted: the checked bytes are compiled and executed directly.
    """
    path = launcher.STOCK / f"{name}.py"
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as stream:
        opened = os.fstat(stream.fileno())
        protected(path)
        # Read the bytes from the descriptor whose inode is the one the check just validated.
        checked = path.lstat()
        if (not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino) != (checked.st_dev, checked.st_ino)):
            raise ValueError("stock fixture module changed during its check")
        source = stream.read()
    module = types.ModuleType(f"woltspace_stock_{name}")
    module.__file__ = str(path)
    exec(compile(source, str(path), "exec", dont_inherit=True), module.__dict__)  # noqa: S102 - checked fixture source
    return module


def serve(fd, state, principal, *, native=None):
    for name in ("codex", "codex-code-mode-host"):
        protected(launcher.STOCK / name)
    worker, lane, fence = (load_stock(name) for name in ("worker", "lane", "fence"))

    diagnose = native is not None and getattr(native[0], "box", False) and getattr(
        worker, "BOX_STARTUP_DIAGNOSTICS", False,
    )
    control, home = state / "control", state / "home"
    if diagnose:
        worker.ROOT = control
        worker.startup_phase("supervisor", "network")
    try:
        if not (_isolated_network() if native else _interfaces() == ["lo"]):
            return 1
    except OSError:
        return 1  # Fixed non-start if the native namespace or interface cannot be set up.
    assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0
    stopped = threading.Event()

    def stop(*_):
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    # A single worker-owned directory holds all private Codex state.
    for name in ("HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                 "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"):
        env[name] = str(state / "home")
    pilot = launcher.stock_profile() == launcher.PILOT_PROFILE
    workdir = home / "workspace" if pilot else home
    managed_view = None
    history = None
    worker_uid = worker_gid = launcher.WORKER_UID
    if native is not None:
        host, wolt, *cwd = native
        if pilot or host.communal_read_only is not True:
            return 1
        logical = host.logical_prefix or host.managed_prefix
        workdir = launcher.managed_cwd(logical, wolt, *cwd)
        if host.logical_prefix is not None or getattr(host, "box", False):
            from . import native_history, native_service

            if diagnose:
                worker.startup_phase("supervisor", "history")
            history = native_history.lookup(native_service.ADMISSION, host, principal, state.name, wolt, workdir)
        communal = native_workspace.CommunalRoot(host.communal, host.communal_identity, True)
        managed_view = host, logical, wolt, communal
        worker_uid, worker_gid = host.worker.uid, host.worker.gid
    worker.ROOT, worker.WORKDIR = control, workdir
    if diagnose:
        worker.startup_phase("supervisor", "admission")
    marker = worker.new_pilot_marker() if pilot else None
    with socket.socket(fileno=fd) as channel, HTTPServer(("127.0.0.1", 0), worker.Endpoint) as endpoint:
        channel.settimeout(2)
        raw, _, flags, _ = channel.recvmsg(512)
        if flags & socket.MSG_TRUNC:
            return 1
        hello = json.loads(raw)
        if hello.pop("result") != "ok" or hello.get("principal") != principal:
            return 1
        bound = Channel(channel, hello)
        action, pipes = notice_endpoint(state, worker_group=worker_gid)
        endpoint.accepted = []
        endpoint.pilot_marker = marker
        expected = (control / "thread").read_text().strip() if (control / "thread").is_file() else None
        if history is not None:
            if expected is not None and expected != state.name:
                return 1
            expected = state.name
        config = f"""
model = "fixture"
model_provider = "fixture"
check_for_update_on_startup = false
approval_policy = "never"
sandbox_mode = "danger-full-access"
[model_providers.fixture]
name = "Local fixture"
base_url = "http://127.0.0.1:{endpoint.server_port}"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
[analytics]
enabled = false
"""
        config_file = os.memfd_create("fixture-config", os.MFD_CLOEXEC)
        os.write(config_file, config.encode())
        os.lseek(config_file, 0, os.SEEK_SET)
        finished = threading.Event()
        relay = threading.Thread(target=relay_notices, args=(*pipes, bound, finished), daemon=True)
        # An anonymous shared byte carries pre-exec progress and gives Codex no new descriptor.
        progress_memory = mmap.mmap(-1, 1) if diagnose else nullcontext()
        with progress_memory as progress, os.fdopen(os.open("/dev/null", os.O_WRONLY), "wb") as null:
            observed = 0

            def record_child_phase():
                nonlocal observed
                stage = progress[0]
                if stage != observed:
                    observed = stage
                    worker.startup_phase("child", worker.STARTUP_PHASES["child"][stage - 1])

            engine_in, engine_out = os.pipe(), os.pipe()
            try:
                pid = os.fork()
                if pid == 0:
                    try:
                        os.dup2(engine_in[0], 0)
                        os.dup2(engine_out[1], 1)
                        os.dup2(null.fileno(), 2)
                        if managed_view is not None:
                            if diagnose:
                                progress[0] = 1
                            host, logical, wolt, communal = managed_view
                            native_workspace.enter_managed(
                                host.workspaces, principal, logical, wolt, logical / wolt,
                                service_uid=host.service.uid, service_gid=host.service.gid,
                                worker_uid=worker_uid, worker_gid=worker_gid, cover=host.cover, shared=communal,
                            )
                        if diagnose:
                            progress[0] = 2
                        os.setgroups([])
                        os.setgid(worker_gid)
                        os.setuid(worker_uid)
                        os.chdir(home)
                        if history is not None:
                            sessions = home / "sessions"
                            if sessions.is_symlink():
                                if sessions.readlink() != history:
                                    raise ValueError("saved rollout binding differs")
                            else:
                                sessions.symlink_to(history, target_is_directory=True)
                        if pilot:
                            worker.seed_pilot_workspace(worker.WORKDIR, marker)
                        with os.fdopen(config_file, "rb") as incoming, os.fdopen(
                            os.open("config.toml", os.O_WRONLY | os.O_CREAT | os.O_TRUNC |
                                    os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "wb"
                        ) as outgoing:
                            outgoing.write(incoming.read())
                        os.closerange(3, os.sysconf("SC_OPEN_MAX"))
                        if diagnose:
                            progress[0] = 3
                        # Codex's own sandbox cannot start under this fence, so it is the only tool sandbox.
                        reads = (launcher.STOCK, action / "reply")
                        writes = (action / "request",)
                        if managed_view is None:
                            fence.fence(home, endpoint.server_port, reads, writes)
                        else:
                            os.chdir(workdir)
                            if Path.cwd() != workdir:
                                raise ValueError("protected launch refused")
                            writable = (workdir,) if history is None else (workdir, history)
                            fence.fence(home, endpoint.server_port, reads, writes,
                                        folders=(native_workspace.SHARED_VIEW,), writable=writable)
                        binary = str(launcher.STOCK / "codex")
                        if diagnose:
                            progress[0] = 4
                        os.execve(binary, [binary, "app-server", "--listen", "stdio://"], env)
                    finally:
                        os._exit(127)
                if diagnose:
                    worker.startup_phase("supervisor", "forked")
                os.close(config_file)
                os.close(engine_in[0])
                os.close(engine_out[1])
                threading.Thread(target=endpoint.serve_forever, daemon=True).start()
                child = SimpleNamespace(stdin=os.fdopen(engine_in[1], "wb"),
                                        stdout=os.fdopen(engine_out[0], "rb"))
                if pilot:
                    driver = threading.Thread(target=worker.drive_pilot, args=(
                        child, worker.WORKDIR, control / "thread", expected,
                        lambda text: worker.prepare_pilot(endpoint, text), finished), daemon=True)
                else:
                    driver = threading.Thread(target=worker.drive_stock, args=(
                        child, endpoint, bound, principal, expected, finished), daemon=True)
                driver.start()
                relay.start()
                closed = select.poll()
                closed.register(0, select.POLLHUP | select.POLLRDHUP | select.POLLERR)
                while not (stopped.is_set() or finished.is_set() or closed.poll(50)):
                    if diagnose:
                        record_child_phase()
            finally:
                retire(finished, bound, relay, action, pipes)
                reap(lane)
                if diagnose:
                    record_child_phase()
    return 0


def reap(lane):
    deadline = time.monotonic() + 6
    while True:
        for pid, start in lane.tree(os.getpid()).items():
            lane.owned_signal(pid, start, signal.SIGKILL)
        try:
            os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("protected tree not reaped")
        time.sleep(.025)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 4:
            sys.exit(serve(int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]))
        if len(sys.argv) in (7, 8) and sys.argv[4] == "managed":
            from .native_service_config import load

            sys.exit(serve(int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], native=(load(), *sys.argv[5:])))
    except (OSError, ValueError):
        sys.exit(1)
    sys.exit(2)
