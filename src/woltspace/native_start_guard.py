"""Host enrollment and supervisor admission for both native startup modes."""

import hashlib
import os
import socket
import stat
import struct
from pathlib import Path

from dotenv import dotenv_values

from . import broker_startup

ENROLLED = Path("/etc/woltspace/protected-lodges")
MARKER = b"supervised-native-v1\n"
FRAME = b"native-supervisor-v1\n"
FD_ENV = "WOLTSPACE_NATIVE_SUPERVISOR_FD"
READY_ENV = "WOLTSPACE_NATIVE_READY_FD"
READY_FRAME = b"listening\n"


def readiness_pipe():
    value = os.environ.pop(READY_ENV, "")
    if not value.isascii() or not value.isdecimal() or len(value) > 8 or int(value) < 3:
        raise ValueError("protected native readiness pipe unavailable")
    fd = int(value)
    if not stat.S_ISFIFO(os.fstat(fd).st_mode):
        raise ValueError("protected native readiness pipe unavailable")
    os.set_inheritable(fd, False)
    return os.fdopen(fd, "wb", buffering=0)


def _marker(root):
    digest = hashlib.sha256(os.fsencode(root.resolve())).hexdigest()
    return ENROLLED / digest


def required(root):
    """Check only the host marker and fail closed if its trusted path is invalid."""
    try:
        broker_startup.protected(ENROLLED)
    except FileNotFoundError:
        if os.path.lexists(ENROLLED):
            raise ValueError("native enrollment unavailable") from None
        return False
    marker = _marker(root)
    try:
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        if os.path.lexists(marker):
            raise ValueError("native enrollment unavailable") from None
        return False
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (info.st_uid, info.st_gid) != (0, 0)
                or stat.S_IMODE(info.st_mode) != 0o644 or stream.read(len(MARKER) + 1) != MARKER):
            raise ValueError("native enrollment unavailable")
    return True


def seal(root):
    from .native_systemd import _publish

    if os.geteuid() != 0:
        raise PermissionError("native enrollment requires root")
    broker_startup.protected(ENROLLED)
    _publish(_marker(root), MARKER)


def unseal(root):
    """Remove a verified start fence while the caller holds the stopped lease."""
    if os.geteuid() != 0:
        raise PermissionError("native enrollment requires root")
    if required(root):
        _marker(root).unlink()
    try:
        fd = os.open(ENROLLED, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def from_supervisor():
    """Consume one inherited packet from the actual privileged parent."""
    token = os.environ.pop(FD_ENV, "")
    if not token.isascii() or not token.isdecimal() or len(token) > 8 or int(token) < 3:
        return False
    fd = int(token)
    try:
        with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
            if conn.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET:
                return False
            pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if (pid, uid, gid) != (os.getppid(), 0, 0):
                return False
            conn.settimeout(1)
            if conn.recv(len(FRAME) + 1) != FRAME:
                return False
        os.close(fd)
        return True
    except OSError:
        return False


def admit(root, *, opt_in):
    supervised = required(root)
    if not (supervised or opt_in):
        return True
    return supervised and opt_in and from_supervisor()


def requested(root):
    value = os.environ.get("WOLTSPACE_FEATURE_ISOLATION")
    if value is None:
        value = dotenv_values(root / ".env").get("WOLTSPACE_FEATURE_ISOLATION")
    return value == "true"
