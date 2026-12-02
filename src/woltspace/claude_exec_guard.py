"""Allow the trusted PTY bootstrap's one exec, then refuse worker execs."""

import array
import ctypes
import errno
import fcntl
import os
import platform
import select
import socket
import struct
import threading
from contextlib import contextmanager

# x86-64 seccomp_data offsets: nr at 0, audit arch at 4, first argument at 16.
# Prevent the worker from adding another filter after bootstrap. Only native
# execve/execveat notify; foreign and x32 ABIs get EPERM.
FILTER = (
    (0x20, 0, 0, 4), (0x15, 0, 10, 0xC000003E),
    (0x20, 0, 0, 0), (0x35, 8, 0, 0x40000000),
    (0x15, 6, 0, 59), (0x15, 5, 0, 322),
    (0x15, 5, 0, 317), (0x15, 0, 2, 157),
    (0x20, 0, 0, 16), (0x15, 2, 0, 22),
    (0x06, 0, 0, 0x7FFF0000), (0x06, 0, 0, 0x7FC00000),
    (0x06, 0, 0, 0x00050000 | errno.EPERM),
)
RECV, SEND = 0xC0502100, 0xC0182101


class Instruction(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("yes", ctypes.c_ubyte),
                ("no", ctypes.c_ubyte), ("value", ctypes.c_uint)]


class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(Instruction))]


class Guard:
    def __init__(self, parent, child):
        self.parent, self.child = parent, child
        self.refused = 0

    def prepare(self):
        """Trusted child sends the listener before its only permitted exec."""
        self.parent.close()
        if platform.machine() != "x86_64":
            raise ValueError("unsupported Claude exec architecture")
        libc = ctypes.CDLL(None, use_errno=True)
        instructions = (Instruction * len(FILTER))(*(Instruction(*row) for row in FILTER))
        program = Program(len(FILTER), instructions)
        if libc.prctl(38, 1, 0, 0, 0):
            raise OSError(ctypes.get_errno(), "Claude exec guard no-new-privileges failed")
        fd = libc.syscall(317, 1, 8, ctypes.byref(program))  # SET_MODE_FILTER, NEW_LISTENER
        if fd < 0:
            raise OSError(ctypes.get_errno(), "Claude exec guard unavailable")
        try:
            self.child.sendmsg([b"ready"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
        finally:
            os.close(fd)
            self.child.close()

    @contextmanager
    def supervise(self, pid, timeout):
        """The first native execve can only come from the trusted bootstrap PID."""
        self.child.close()
        self.parent.settimeout(timeout)
        size = array.array("i").itemsize
        data, ancillary, flags, _ = self.parent.recvmsg(8, socket.CMSG_SPACE(size), socket.MSG_CMSG_CLOEXEC)
        descriptors = array.array("i")
        for level, kind, value in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                descriptors.frombytes(value)
        try:
            if data != b"ready" or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(descriptors) != 1:
                raise ValueError("Claude exec guard handshake refused")
            stopped = threading.Event()
            worker = threading.Thread(target=self._serve, args=(descriptors[0], pid, stopped), daemon=True)
            worker.start()
            try:
                yield
            finally:
                stopped.set()
                worker.join(timeout=1)
        finally:
            for fd in descriptors:
                os.close(fd)

    def _serve(self, listener, pid, stopped):
        first = True
        while not stopped.is_set():
            if not select.select((listener,), (), (), .1)[0]:
                continue
            request = bytearray(80)
            try:
                fcntl.ioctl(listener, RECV, request)
                identity, caller, _, number, arch = struct.unpack_from("=QIIiI", request)
                allow = first and caller == pid and number == 59 and arch == 0xC000003E
                if allow:
                    first = False
                else:
                    self.refused = min(self.refused + 1, 999)
                fcntl.ioctl(listener, SEND, struct.pack("=QqiI", identity, 0, 0 if allow else -errno.EPERM, int(allow)))
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.EINTR):
                    return


@contextmanager
def guard():
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent, child:
        yield Guard(parent, child)
