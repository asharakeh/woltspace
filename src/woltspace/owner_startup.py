"""Opt-in owner folder page: the root supervisor reserves every listener, the broker and the bridge inherit them.

Nothing here runs unless the host owner wrote CONFIG. The supervisor binds one loopback port and two Unix
sockets in a fresh root-owned directory: the pairing socket for the enrolled owner login and the owner
socket for the bridge's own identity, each 0600 to exactly that uid. The broker still checks every peer
by its kernel credentials; the file modes only keep other local users from reaching it at all."""
import json
import os
import re
import select
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import NamedTuple

CONFIG = Path("/etc/woltspace/owner-folders")  # "<owner uid> <bridge uid> <loopback port>\n"
RUN = Path("/run/woltspace-owner")
PAIR, OWNER = "pair.sock", "owner.sock"
READY_SECONDS = 5.0
SHAPE = re.compile(r"([1-9][0-9]{0,9}) ([1-9][0-9]{0,9}) ([1-9][0-9]{3,4})\n")


class Reservation(NamedTuple):
    owner_uid: int
    bridge_uid: int
    port: int
    run: Path
    pair: socket.socket
    owner: socket.socket
    http: socket.socket

    def broker_option(self) -> str:
        return f"owner={self.pair.fileno()},{self.owner.fileno()},{self.owner_uid},{self.bridge_uid}"


def read_config(path: Path = CONFIG, check=None):
    """None unless the host owner opted in; a malformed or unprotected file refuses startup."""
    if not os.path.lexists(path):
        return None
    if check is None:
        from .broker_startup import protected as check
    check(path)
    match = SHAPE.fullmatch(path.read_text(encoding="ascii"))
    owner, bridge, port = map(int, match.groups()) if match else (0, 0, 0)
    if not match or owner == bridge or not 1024 <= port <= 65535:
        raise ValueError("unsafe owner folder configuration")
    return owner, bridge, port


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


def reserve(owner_uid: int, bridge_uid: int, port: int, run: Path = RUN, check=None) -> Reservation:
    """Every listener exists before either child starts; any collision aborts with nothing left behind."""
    if check is None:
        from .broker_startup import protected as check
    check(run.parent)
    os.mkdir(run, 0o755)  # a leftover directory means an unclean stop: refuse rather than adopt it
    opened = []
    try:
        opened.append(_unix(run / PAIR, owner_uid))
        opened.append(_unix(run / OWNER, bridge_uid))
        http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # no SO_REUSEADDR: a taken port refuses
        opened.append(http)
        http.bind(("127.0.0.1", port))
        http.listen(16)
    except BaseException:
        for server in opened:
            server.close()
        _remove(run)
        raise
    return Reservation(owner_uid, bridge_uid, port, run, *opened)


def _remove(run: Path) -> None:
    for name in (PAIR, OWNER):  # only the two names this start created
        (run / name).unlink(missing_ok=True)
    run.rmdir()


def release(reservation: Reservation) -> None:
    for server in (reservation.pair, reservation.owner, reservation.http):
        server.close()
    _remove(reservation.run)


def start_bridge(reservation: Reservation, *, drop: bool = True) -> "subprocess.Popen | None":
    """The bridge under its own uid and gid with no extra groups, holding only the loopback listener.

    It runs this same package tree, never whatever another path would import. Ready or refused within the bound."""
    fd = reservation.http.fileno()
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from woltspace.owner_bridge import main; "
            "sys.exit(main(sys.argv[2:]))")
    identity = {"user": reservation.bridge_uid, "group": reservation.bridge_uid, "extra_groups": []} if drop else {}
    bridge = subprocess.Popen(
        [sys.executable, "-I", "-c", code, str(Path(__file__).resolve().parents[1]), str(fd), str(reservation.run / OWNER)],
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, cwd="/", pass_fds=(fd,), close_fds=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **identity)
    if (select.select([bridge.stdout], [], [], READY_SECONDS)[0] and bridge.stdout.readline(16) == b"accepted\n"
            and bridge.poll() is None):
        return bridge
    bridge.kill()
    bridge.wait()
    bridge.stdout.close()
    return None


def pair(run: Path = RUN, port: int | None = None) -> int:
    """The enrolled owner's desktop command: ask the broker for one code and show it here only."""
    request = {"op": "pair-issue"}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(run / PAIR))
            client.sendall(json.dumps(request).encode() + b"\n")
            reply = json.loads(client.makefile("rb").readline(256))
        code = reply.get("code") if isinstance(reply, dict) and reply.get("result") == "ok" else None
    except (OSError, ValueError):
        code = None
    if not isinstance(code, str) or not re.fullmatch(r"[0-9a-f]{32}", code):
        print("Folder sharing pairing is unavailable.", file=sys.stderr)
        return 1
    where = f"http://127.0.0.1:{port}/" if port else "the folder sharing page"
    print(f"Open {where} and enter this one-time code within five minutes:\n{code}")
    return 0


if __name__ == "__main__":  # `python -m woltspace.owner_startup pair`, run as the enrolled owner login
    if sys.argv[1:] != ["pair"]:
        print("usage: python -m woltspace.owner_startup pair", file=sys.stderr)
        sys.exit(2)
    try:
        settings = read_config()
    except (OSError, ValueError):
        settings = None
    sys.exit(pair(port=settings[2]) if settings else 1)
