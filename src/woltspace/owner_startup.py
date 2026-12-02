"""Opt-in owner folder page: the root supervisor reserves every listener, the broker and the bridge inherit them.

Nothing here runs unless the host owner wrote CONFIG. The page's origin is a fixed privileged port on IPv4
loopback, so only trusted host components can ever serve it, stopped or not; the supervisor proves that an
ordinary identity cannot bind it before it binds it itself. Two Unix sockets in a fresh root-owned directory
carry the pairing request (enrolled owner login) and the owner routes (the bridge identity), each 0600 to
exactly that uid; the broker still checks every peer's kernel credentials. Pairing opens only after the
supervisor tells the broker, over an inherited private channel, that the bridge is ready on this listener,
and closes for good with that channel."""
import json
import os
import re
import select
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import NamedTuple

CONFIG = Path("/etc/woltspace/owner-folders")  # "<owner uid> <bridge uid> <privileged loopback port>\n"
RUN = Path("/run/woltspace-owner")
THRESHOLD = Path("/proc/sys/net/ipv4/ip_unprivileged_port_start")  # this network namespace's value
PAIR, OWNER, ORIGIN = "pair.sock", "owner.sock", "origin"  # origin: "<owner uid> <port>\n", root 0644
READY_SECONDS = 5.0
ROOT_UID = 0
SHAPE = re.compile(r"([1-9][0-9]{0,9}) ([1-9][0-9]{0,9}) ([1-9][0-9]{0,4})\n")


class Reservation(NamedTuple):
    owner_uid: int
    bridge_uid: int
    port: int
    run: Path
    pair: socket.socket
    owner: socket.socket
    http: socket.socket
    control: socket.socket  # the supervisor's end of the readiness channel
    control_child: socket.socket  # the broker's end
    bridge_gid: int  # the bridge account's own primary group (Docker's synthetic ids use the uid)

    def broker_fds(self) -> tuple:
        return self.pair.fileno(), self.owner.fileno(), self.control_child.fileno()

    def broker_option(self) -> str:
        return "owner=" + ",".join(map(str, (*self.broker_fds(), self.owner_uid, self.bridge_uid)))


def read_config(path: Path = CONFIG, check=None, threshold: Path = THRESHOLD):
    """None unless the host owner opted in; anything else that is not a protected privileged port refuses."""
    if not os.path.lexists(path):
        return None
    if check is None:
        from .broker_startup import protected as check
    check(path)
    match = SHAPE.fullmatch(path.read_text(encoding="ascii"))
    owner, bridge, port = map(int, match.groups()) if match else (0, 0, 0)
    if not match or owner == bridge or not 0 < port < int(threshold.read_text(encoding="ascii")):
        raise ValueError("unsafe owner folder configuration")
    return owner, bridge, port


def ordinary_bind_denied(port: int, uid: int) -> bool:
    """Prove, as an ordinary identity in this namespace, that the origin port cannot be claimed."""
    child = os.fork()
    if child == 0:
        code = 1
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            if os.getuid() == os.geteuid() == uid != 0:  # truly that identity, or no proof at all
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    try:
                        probe.bind(("127.0.0.1", port))
                    except PermissionError:
                        code = 0  # only the bind's own refusal counts
        except BaseException:  # noqa: BLE001  failing to become the identity proves nothing
            code = 1
        os._exit(code)
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0


def _unix(path: Path, uid: int) -> socket.socket:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(path))  # a fresh directory: nothing stale to replace
        os.chmod(path, 0o600)
        os.chown(path, uid, -1)
        server.listen(4)
    except BaseException:
        server.close()
        raise
    return server


def reserve(owner_uid: int, bridge_uid: int, port: int, run: Path = RUN, check=None,
            denied=ordinary_bind_denied, *, bridge_gid: "int | None" = None) -> Reservation:
    """Every listener exists before either child starts; any collision aborts with nothing left behind."""
    if check is None:
        from .broker_startup import protected as check
    check(run.parent)
    if not denied(port, bridge_uid):
        raise ValueError("the owner origin port is claimable by an ordinary identity")
    os.mkdir(run, 0o755)  # a leftover directory means an unclean stop: refuse rather than adopt it
    opened = []
    try:
        os.chmod(run, 0o755)  # exactly, whatever the supervisor's umask: both enrolled uids must traverse it
        info = run.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o755:
            raise ValueError("unsafe owner socket directory")
        if not 0 < port < int(THRESHOLD.read_text(encoding="ascii")):  # this namespace, whatever the source
            raise ValueError("the owner origin port is not privileged here")
        fd = os.open(run / ORIGIN, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        with os.fdopen(fd, "w", encoding="ascii") as origin:  # what the enrolled launcher may read, nothing more
            os.fchmod(origin.fileno(), 0o644)
            origin.write(f"{owner_uid} {port}\n")
        opened.append(_unix(run / PAIR, owner_uid))
        opened.append(_unix(run / OWNER, bridge_uid))
        http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        opened.append(http)
        # Completed owner requests can leave this address in TIME_WAIT after a clean stop.
        # SO_REUSEPORT stays disabled, so a live listener still excludes a new reservation.
        http.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        http.bind(("127.0.0.1", port))
        http.listen(16)
        opened.extend(socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM))
    except BaseException:
        for server in opened:
            server.close()
        _remove(run)
        raise
    return Reservation(owner_uid, bridge_uid, port, run, *opened, bridge_uid if bridge_gid is None else bridge_gid)


def _remove(run: Path) -> None:
    for name in (PAIR, OWNER, ORIGIN):  # only the names this start created
        (run / name).unlink(missing_ok=True)
    run.rmdir()


def release(reservation: Reservation) -> None:
    reservation.control.close()  # first: the broker ends pairing before anything else stops
    for server in (reservation.control_child, reservation.pair, reservation.owner, reservation.http):
        server.close()
    _remove(reservation.run)


def announce(reservation: Reservation) -> None:
    """The bridge reported ready on this generation's listener: let the broker open pairing."""
    reservation.control.sendall(b"ready\n")


def _ready_line(stream, deadline) -> bool:
    line = b""
    while not line.endswith(b"\n") and len(line) < 16:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([stream], [], [], left)[0]:
            return False
        chunk = os.read(stream.fileno(), 16 - len(line))  # raw reads: no buffer can outlive the deadline
        if not chunk:
            return False
        line += chunk
    return line == b"accepted\n"


def start_bridge(reservation: Reservation, *, drop: bool = True) -> "subprocess.Popen | None":
    """The bridge under its own uid and gid with no extra groups, holding only the loopback listener.

    It runs this same package tree, never whatever another path would import. It is ready within the bound,
    or this exact child is killed and reaped here before None is returned."""
    fd = reservation.http.fileno()
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from woltspace.owner_bridge import main; "
            "sys.exit(main(sys.argv[2:]))")
    bridge = subprocess.Popen(
        [sys.executable, "-I", "-c", code, str(Path(__file__).resolve().parents[1]), str(fd), str(reservation.run / OWNER)],
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, cwd="/", pass_fds=(fd,), close_fds=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        user=reservation.bridge_uid if drop else None, group=reservation.bridge_gid if drop else None,
        extra_groups=[] if drop else None)
    try:
        if _ready_line(bridge.stdout, time.monotonic() + READY_SECONDS) and bridge.poll() is None:
            return bridge
    except BaseException:
        _reap(bridge)
        raise
    _reap(bridge)
    return None


def _reap(child) -> None:
    if child.poll() is None:
        child.kill()
    child.wait()
    child.stdout.close()


def read_origin(run: Path = RUN, check=None, threshold: Path = THRESHOLD) -> "tuple[int, int]":
    """The running supervisor's published origin: the enrolled owner uid and privileged loopback port."""
    if check is None:
        from .broker_startup import protected as check
    check(run)
    fd = os.open(run / ORIGIN, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != ROOT_UID
                or stat.S_IMODE(info.st_mode) != 0o644):
            raise ValueError("unsafe owner origin")
        raw = stream.read(64)
    match = re.fullmatch(rb"([1-9][0-9]{0,9}) ([1-9][0-9]{0,4})\n", raw)
    if not match or not 0 < int(match[2]) < int(threshold.read_text(encoding="ascii")):
        raise ValueError("unsafe owner origin")
    return int(match[1]), int(match[2])


def request_code(run: Path = RUN) -> "str | None":
    """The enrolled owner's typed request for one pairing code. Only the trusted desktop launcher may show it,
    in its own private dialog; there is deliberately no terminal command."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(run / PAIR))
            client.sendall(json.dumps({"op": "pair-issue"}).encode() + b"\n")
            reply = json.loads(client.makefile("rb").readline(256))
    except (OSError, ValueError):
        return None
    code = reply.get("code") if isinstance(reply, dict) and reply.get("result") == "ok" else None
    return code if isinstance(code, str) and re.fullmatch(r"[0-9a-f]{32}", code) else None
