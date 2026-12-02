"""Protected offline launcher and node-owned terminal bridge for Docker."""
from array import array
from collections import OrderedDict
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import time
import tty

from . import dummy_broker, protected_chat, protected_pane, protected_pid_namespace
from .protected_project_roots import PROJECT_ID, ProjectMountRefused, ProjectRoots
from .protected_project_view import VIEW_FD, VIEW_PATH, ProjectViews

PATH = Path("/run/woltspace-launch.sock")
ENGINE_STATE = Path("/run/woltspace-engine")
STOCK = Path("/usr/local/lib/woltspace-stock-fixture")
PROFILE = Path("/etc/woltspace/stock-fixture")
WORKER_UID = 991
PROCESS = b"wolt-dummy"
WOLTS = Path("/workspace/wolts")  # the lodge's tree inside the container
OUTPUT = (b"dummy ok", b"dummy refused", b"dummy fenced", b"dummy open")  # all the bridge shows
READY = b"protected dummy ready\n"
PILOT_PROFILE = b"stock-pilot\n"
CLAUDE_READY = b"protected Claude ready\n"
PILOT_READY = b"protected pilot ready\n"
PILOT_REPLY = b"reply "
STOCK_READY = b"protected stock ready\n"
STOCK_OUTPUT = (b"fixture complete", b"fixture refused",
                *(b"fixture notice " + word for word in (b"ok", b"denied", b"unavailable", b"unknown", b"refused")))


def deny_new_channels():
    """Keep the inherited dummy socket usable while denying new connections."""
    libc = ctypes.CDLL(None, use_errno=True)
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    for option, value in ((38, 1), (4, 0)):  # no_new_privs, non-dumpable
        if libc.prctl(option, value, 0, 0, 0):
            raise OSError(ctypes.get_errno(), "prctl failed")
    context = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not context:
        raise RuntimeError("seccomp allocation failed")
    try:
        # Also deny io_uring, which can submit socket operations asynchronously.
        for name in (b"socket", b"socketpair", b"connect", b"io_uring_setup"):
            number = lib.seccomp_syscall_resolve_name(name)
            if number < 0 or lib.seccomp_rule_add(context, 0x00050000 | errno.EPERM, number, 0):
                raise RuntimeError("seccomp rule failed")
        if lib.seccomp_load(context):
            raise RuntimeError("seccomp load failed")
    finally:
        lib.seccomp_release(context)


def redeem(raw, *, managed=False):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(dummy_broker.SOCKET))
        client.sendall(raw)
        word = array("i").itemsize
        reply, ancillary, flags, _ = client.recvmsg(512, socket.CMSG_SPACE(word), socket.MSG_CMSG_CLOEXEC)
        fds = array("i")
        for level, kind, data in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                fds.frombytes(data)
        try:
            while reply and not reply.endswith(b"\n") and len(reply) < 512:
                chunk = client.recv(512 - len(reply))
                if not chunk:
                    break
                reply += chunk
            if flags & socket.MSG_CTRUNC or len(fds) != 1 or not reply.endswith(b"\n"):
                raise ValueError("protected launch refused")
            result = json.loads(reply, object_pairs_hook=dummy_broker._unique)
            if not managed and result == {"result": "ok"}:
                return fds.pop(), None
            fields = {"result", "principal", "conversation"}
            if managed:
                fields.update(("wolt", "cwd_digest"))
                if isinstance(result, dict) and "cwd_suffix" in result:
                    fields.add("cwd_suffix")
                if isinstance(result, dict) and result.get("engine") == "claude":
                    fields.add("engine")
            if not isinstance(result, dict) or result.keys() != fields:
                raise ValueError("protected launch refused")
            principal, conversation = result["principal"], result["conversation"]
            if result["result"] != "ok" or not valid_identity(principal, conversation):
                raise ValueError("protected launch refused")
            if managed:
                wolt, cwd_digest = result["wolt"], result["cwd_digest"]
                if (not isinstance(wolt, str) or not dummy_broker.NAME.fullmatch(wolt)
                        or not isinstance(cwd_digest, str) or not dummy_broker.CWD_DIGEST.fullmatch(cwd_digest)):
                    raise ValueError("protected launch refused")
                identity = (principal, conversation, wolt, cwd_digest)
                if "cwd_suffix" in result:
                    suffix = result["cwd_suffix"]
                    if not dummy_broker.valid_cwd_suffix(suffix):
                        raise ValueError("protected launch refused")
                    identity = (*identity, suffix)
                if "engine" in result:
                    return fds.pop(), (*identity, {"engine": "claude"})
                return fds.pop(), identity
            return fds.pop(), (principal, conversation)
        finally:
            for fd in fds:
                os.close(fd)


def valid_identity(principal, conversation):
    return (isinstance(principal, str) and dummy_broker.PRINCIPAL.fullmatch(principal) is not None
            and isinstance(conversation, str)
            and dummy_broker.CHECKS["conversation"].fullmatch(conversation) is not None)


def managed_cwd(prefix, wolt, digest, suffix=None):
    if (not dummy_broker.NAME.fullmatch(wolt)
            or (suffix is not None and not dummy_broker.valid_cwd_suffix(suffix))):
        raise ValueError("protected launch refused")
    expected = prefix / wolt
    if suffix is not None:
        expected /= suffix
    if hashlib.sha256(os.fsencode(expected)).hexdigest() != digest:
        raise ValueError("protected launch refused")
    return expected


def private_engine_state(principal, conversation, *, worker_owner=None):
    """Root-owned parents prevent the worker from substituting a state directory."""
    if not valid_identity(principal, conversation):
        raise ValueError("protected launch refused")
    parent = ENGINE_STATE / principal
    state = parent / conversation
    root = (0, 0)
    worker = worker_owner or (WORKER_UID, WORKER_UID)
    for directory, mode, owner in ((ENGINE_STATE, 0o711, root), (parent, 0o711, root),
                                   (state, 0o711, root), (state / "control", 0o700, root),
                                   (state / "home", 0o700, worker)):
        try:
            directory.mkdir(mode)
        except FileExistsError:
            pass
        else:
            os.chmod(directory, mode)
            os.chown(directory, *owner)
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != mode
                or (info.st_uid, info.st_gid) != owner):
            raise ValueError("unsafe protected state")
    return state


def stock_profile():
    """Only the root-installed opt-in selects the disposable stock profile."""
    from .broker_startup import protected

    try:
        PROFILE.lstat()
    except FileNotFoundError:
        return None
    protected(PROFILE)
    value = PROFILE.read_bytes() if PROFILE.is_file() else None
    if value not in (b"stock-fixture\n", PILOT_PROFILE):
        raise ValueError("invalid protected stock profile")
    return value


def stock_enabled():
    return stock_profile() is not None


def request(conn, node_uid):
    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != node_uid:
        raise ValueError("protected launch refused")
    conn.settimeout(2)
    with conn.makefile("rb") as stream:
        raw = stream.readline(dummy_broker.MAX_REQUEST + 1)
    if len(raw) > dummy_broker.MAX_REQUEST or not raw.endswith(b"\n"):
        raise ValueError("protected launch refused")
    selector = json.loads(raw, object_pairs_hook=dummy_broker._unique)
    if (not dummy_broker.Broker.launch_selector(selector)
            or selector["op"] not in {"launch-redeem", "launch-receipt"}):
        raise ValueError("protected launch refused")
    return selector


def _receipt(session, attempt, timeout):
    """Read a bounded, root-peer launcher observation."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(PATH))
            _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != 0:
                return {}
            selector = {"op": "launch-receipt", "session": session, "attempt": attempt}
            conn.sendall(json.dumps(selector).encode() + b"\n")
            with conn.makefile("rb") as stream:
                reply = json.loads(stream.readline(128), object_pairs_hook=dummy_broker._unique)
            if (isinstance(reply, dict) and reply.keys() == {"result", "epoch"}
                    and isinstance(reply["epoch"], str) and re.fullmatch(r"[0-9a-f]{32}", reply["epoch"])
                    and reply["result"] in ("pending", "reap-pending", "reaped", "no-owned-launch", "mount-model-refused",
                                          "unrecorded", "unavailable")):
                return reply
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def launcher_epoch(session, attempt):
    return _receipt(session, attempt, 1).get("epoch")


def reap_status(session, attempt, timeout, epoch=None):
    reply = _receipt(session, attempt, timeout)
    if epoch is not None and reply.get("epoch") == epoch:
        return reply["result"]
    return "unavailable"


class NoOwnedLaunch(ValueError):
    """The exact launch could not reach process creation."""


def spawn(conn, node_uid, selector=None, stock=False, *, native=None, roots=None, views=None):
    selector = request(conn, node_uid) if selector is None else selector
    if selector["op"] != "launch-redeem":
        raise ValueError("protected launch refused")
    managed_launch = native is not None
    tracked = managed_launch or stock
    if managed_launch and not stock:
        raise NoOwnedLaunch("protected launch refused")
    try:
        if not managed_launch:
            fd, identity = redeem(json.dumps(selector).encode() + b"\n")
        else:
            fd, identity = redeem(json.dumps({**selector, "managed": True}).encode() + b"\n", managed=True)
    except (OSError, ValueError, RecursionError) as error:
        if tracked:
            raise NoOwnedLaunch("protected launch refused") from error
        raise
    try:
        conn.setblocking(True)
        if stock:
            try:
                if identity is None:
                    raise ValueError("protected launch refused")
                principal, conversation, *managed = identity
                claude = bool(managed and managed[-1] == {"engine": "claude"})
                if claude:
                    managed.pop()
                    if native is None or not native.box or native.communal_read_only is not True:
                        raise ValueError("protected launch refused")
                if native is not None:
                    from .native_workspace import provision

                    logical = getattr(native, "logical_prefix", None) or native.managed_prefix
                    workdir = managed_cwd(logical, *managed)
                    provision(native.workspaces, principal, service_uid=native.service.uid, worker_uid=native.worker.uid,
                              service_gid=native.service.gid, worker_gid=native.worker.gid)
                    state = private_engine_state(principal, conversation, worker_owner=(native.worker.uid, native.worker.gid))
                else:
                    state = private_engine_state(principal, conversation)
            except (OSError, ValueError, RecursionError) as error:
                raise NoOwnedLaunch("protected launch refused") from error
            module = "protected_claude" if claude else "protected_stock"
            command = [sys.executable, "-I", "-m", f"woltspace.{module}", str(fd), str(state), principal]
            if native is not None:
                command.extend(["managed", *managed])
            environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
            if roots is not None:
                backing = native.workspaces / principal / "w" / workdir.relative_to(logical / managed[0])
                try:
                    reservation = roots.reserve(backing, filtered=views is not None)
                except ProjectMountRefused:
                    raise
                except (OSError, ValueError):
                    raise NoOwnedLaunch("protected launch refused") from None
                environment[PROJECT_ID] = "%d:%d" % reservation.identity
                mount_fd = None
                try:
                    if views is not None:
                        view = views.acquire(reservation)
                        mount_fd = view.descriptor
                        environment[VIEW_FD] = str(mount_fd)
                        environment[VIEW_PATH] = str(view.path)
                    child = protected_pid_namespace.launch(command, environment, conn.fileno(), fd, mount_fd=mount_fd)
                except (OSError, ValueError, subprocess.SubprocessError):
                    if mount_fd is not None:
                        views.release(reservation)
                    roots.release(reservation)
                    raise NoOwnedLaunch("protected launch refused") from None
                child.reservation = reservation
                if child.reap_pending:
                    roots.mark_unresolved(reservation)
                return child
            return subprocess.Popen(
                command,
                cwd="/", env=environment,
                start_new_session=True, stdin=conn, stdout=conn, stderr=subprocess.DEVNULL,
                pass_fds=(fd,),
            )
        return subprocess.Popen(
            [sys.executable, "-I", "-m", "woltspace.protected_launcher", "worker", str(fd)],
            cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            user=WORKER_UID, group=WORKER_UID, extra_groups=[], start_new_session=True,
            stdin=conn, stdout=conn, stderr=subprocess.DEVNULL, pass_fds=(fd,),
        )
    finally:
        os.close(fd)


def serve(*, native=None):
    node_uid = pwd.getpwnam("node").pw_uid if native is None else native.node.uid
    stopped = False

    def stop(*_):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    stock = stock_enabled()
    managed_launch = native is not None
    tracked = managed_launch or stock
    if managed_launch and not stock:
        raise ValueError("protected launch refused")
    children, receipts = {}, OrderedDict()
    roots = ProjectRoots(native.workspaces) if native is not None and native.box else None
    views = None
    if roots is not None:
        from .protected_claude_policy import CONTROL_DIRS, CONTROL_FILES

        views = ProjectViews(native.worker, CONTROL_DIRS | CONTROL_FILES)

    def release(child):
        if roots is not None:
            if views is not None:
                views.release(child.reservation)
            roots.release(child.reservation)
    epoch = secrets.token_hex(16)

    def remember(key, result):
        receipts[key] = result
        receipts.move_to_end(key)
        if len(receipts) > dummy_broker.BINDINGS:
            receipts.popitem(last=False)

    with dummy_broker.listen(PATH, 0o666) as listener:
        listener.settimeout(.1)
        print("accepted", flush=True)
        try:
            while not stopped:
                for key, child in list(children.items()):
                    try:
                        code = child.poll()
                    except OSError:
                        if roots is None:
                            raise
                        child.reap_pending = True
                        roots.mark_unresolved(child.reservation)
                        continue
                    if code is not None:
                        del children[key]
                        release(child)
                        if tracked:
                            remember(key, "reaped" if code == 0 or (roots is not None and child.reap_pending)
                                     else "unavailable")
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    try:
                        selector = request(conn, node_uid)
                        key = selector["session"], selector["attempt"]
                        if selector["op"] == "launch-receipt":
                            if tracked:
                                if key in children:
                                    result = "reap-pending" if roots is not None and children[key].reap_pending else "pending"
                                else:
                                    result = receipts.get(key, "unrecorded")
                                conn.sendall(json.dumps({"result": result, "epoch": epoch}).encode() + b"\n")
                        elif (len(children) < dummy_broker.BINDINGS and key not in children
                              and (not tracked or not any(name == key[0] for name, _ in children))):
                            if tracked:
                                if key in receipts:
                                    continue
                                remember(key, "unavailable")
                            try:
                                if native is None:
                                    children[key] = spawn(conn, node_uid, selector, stock)
                                else:
                                    children[key] = spawn(conn, node_uid, selector, stock, native=native,
                                                          roots=roots, views=views)
                            except ProjectMountRefused:
                                remember(key, "mount-model-refused")
                                continue
                            except NoOwnedLaunch:
                                remember(key, "no-owned-launch")
                                continue
                            if tracked:
                                for previous in [saved for saved in receipts
                                                 if saved[0] == key[0] and saved != key]:
                                    receipts[previous] = "unavailable"
                    except (OSError, ValueError, RecursionError):
                        pass  # close this connection; the node reports a fixed refusal
        finally:
            failed = False
            for child in children.values():
                try:
                    child.terminate() if tracked else child.kill()
                except OSError:
                    failed = True
            deadline = time.monotonic() + 10
            for child in children.values():
                try:
                    child.wait(timeout=max(0, deadline - time.monotonic()))
                    release(child)
                except (OSError, TimeoutError, subprocess.TimeoutExpired):
                    failed = True
            PATH.unlink(missing_ok=True)
            if failed:
                raise RuntimeError("protected launcher shutdown unconfirmed")


def fenced() -> bool:
    """The dummy's own boundary check, from inside its fence: no new channel of any kind (so no lodge
    route, tmux server, peer pane or broker socket) and no write into the lodge's tree."""
    for make in (lambda: socket.socket(socket.AF_UNIX), lambda: socket.socket(socket.AF_INET),
                 lambda: socket.socket(socket.AF_INET6), socket.socketpair):
        try:
            made = make()
        except PermissionError:
            continue
        for sock in made if isinstance(made, tuple) else (made,):
            sock.close()
        return False
    probe = WOLTS / f".fence-probe-{os.getpid()}"
    try:
        os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except PermissionError:
        return True
    probe.unlink()
    return False


def worker(fd):
    if os.geteuid() != WORKER_UID or os.getgroups() or os.isatty(0) or os.isatty(1):
        return 1
    deny_new_channels()
    with socket.socket(fileno=fd) as channel:
        hello = json.loads(channel.recv(512))
        if hello.pop("result") != "ok":
            return 1
        sys.stdout.buffer.write(READY)
        sys.stdout.buffer.flush()
        for line in iter(lambda: sys.stdin.buffer.readline(4096), b""):
            if line == b"exit\n":
                return 0
            if line == b"probe\n":
                print("dummy fenced" if fenced() else "dummy open", flush=True)
            if line == b"ping\n":
                channel.send(json.dumps({**hello, "action": dummy_broker.ACTION}).encode())
                result = json.loads(channel.recv(512)).get("result")
                print("dummy ok" if result == "ok" else "dummy refused", flush=True)
    return 0


def bridge(session, attempt):
    prctl = ctypes.CDLL(None).prctl
    if prctl(15, ctypes.c_char_p(b"wolt-dummy-wait"), 0, 0, 0):
        return 1
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(8)
        conn.connect(str(PATH))
        req = {"op": "launch-redeem", "session": session, "attempt": attempt}
        conn.sendall(json.dumps(req).encode() + b"\n")
        failure = PILOT_REPLY + protected_chat.UNAVAILABLE.encode() + b"\n"
        with conn.makefile("rb", buffering=0) as io:
            ready_message = io.readline(max(map(len, (READY, STOCK_READY, PILOT_READY, CLAUDE_READY, failure))) + 1)
            if ready_message == failure:
                print(protected_chat.UNAVAILABLE, flush=True)
                return 1
            if ready_message not in (READY, STOCK_READY, PILOT_READY, CLAUDE_READY):
                return 1
        allowed = OUTPUT + STOCK_OUTPUT if ready_message == STOCK_READY else OUTPUT
        pilot = ready_message in (PILOT_READY, CLAUDE_READY)
        parser = protected_pane.PaneInput() if pilot else None
        limit = len(PILOT_REPLY) + protected_pane.MAX_OUTPUT if pilot else max(map(len, allowed))
        conn.settimeout(None)
        # The worker gets no PTY or terminal pathname. Flush queued input on
        # both transitions so leftover worker keystrokes cannot reach a shell.
        fd = sys.stdin.fileno()
        original = termios.tcgetattr(fd)
        try:
            if pilot:
                sys.stdout.buffer.write(protected_pane.PASTE_ON)
                sys.stdout.buffer.flush()
                tty.setraw(fd, termios.TCSAFLUSH)
                settings = termios.tcgetattr(fd)
                settings[1] = original[1]  # retain normal terminal output processing
                termios.tcsetattr(fd, termios.TCSANOW, settings)
            else:
                tty.setcbreak(fd, termios.TCSAFLUSH)
            if prctl(15, ctypes.c_char_p(PROCESS), 0, 0, 0):
                return 1
            sys.stdout.buffer.write(ready_message)
            sys.stdout.buffer.flush()
            pending = b""
            while True:
                ready, _, _ = select.select([fd, conn], [], [])
                if conn in ready:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return 0
                    pending += chunk
                    while b"\n" in pending:
                        line, pending = pending.split(b"\n", 1)
                        if pilot and line.startswith(PILOT_REPLY) and len(line) <= limit:
                            text = protected_pane.display_text(line[len(PILOT_REPLY):].decode("utf-8", "replace"))
                            line = text.encode()
                        elif line not in allowed:
                            return 1
                        sys.stdout.buffer.write(line + b"\n")
                        sys.stdout.buffer.flush()
                    if len(pending) > limit:
                        return 1
                if fd in ready:
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        return 0
                    if parser is None:
                        conn.sendall(chunk.replace(b"\r", b"\n"))
                    else:
                        for text in parser.feed(chunk):
                            if text is None:
                                print("Pilot input refused.", flush=True)
                            else:
                                conn.sendall(json.dumps(text, ensure_ascii=False).encode() + b"\n")
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, original)
            if pilot:
                sys.stdout.buffer.write(protected_pane.PASTE_OFF)
                sys.stdout.buffer.flush()


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        serve()
    elif sys.argv[1:] == ["serve-native"]:
        from .native_service_config import load

        try:
            serve(native=load())
        except (OSError, ValueError):
            sys.exit("protected launcher unavailable")
    elif len(sys.argv) == 3 and sys.argv[1] == "worker":
        sys.exit(worker(int(sys.argv[2])))
    elif len(sys.argv) == 4 and sys.argv[1] == "bridge":
        try:
            sys.exit(bridge(*sys.argv[2:]))
        except (OSError, termios.error, KeyboardInterrupt):
            sys.exit("protected session unavailable")
    else:
        sys.exit(2)
