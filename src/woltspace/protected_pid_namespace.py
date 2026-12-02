"""Trusted PID-namespace process ownership for protected Box launches."""

import ctypes
import os
import select
import signal
import socket

CLONE_NEWPID = 0x20000000
PR_SET_PDEATHSIG = 1
PR_SET_CHILD_SUBREAPER = 36


def _checked(function, *args):
    if function(*args) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _mount_supervisor_proc(mount):
    from . import native_workspace

    # The trusted supervisor must see descendants after they change UID.
    # Worker preparation separately overmounts proc with its restricted view.
    flags = native_workspace.RDONLY | native_workspace.NOSUID | native_workspace.NODEV | native_workspace.NOEXEC
    mount(b"proc", b"/proc", flags, b"proc", b"hidepid=0")
    if os.readlink("/proc/self") != "1":
        raise ValueError("protected supervisor proc is outside its PID namespace")


def _init(channel, command, environment, terminal, broker, mount_fd):
    from . import native_workspace

    if channel.recv(1) != b"A":
        return
    libc = ctypes.CDLL(None, use_errno=True)
    _checked(libc.prctl, PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
    if os.getpid() != 1:
        raise RuntimeError("protected namespace init unavailable")
    mount = native_workspace.LinuxMount()
    mount.private_namespace()
    _mount_supervisor_proc(mount.mount)
    channel.sendall(b"R")
    if channel.recv(1) != b"G":
        return
    channel.close()

    os.setsid()
    os.chdir("/")
    os.dup2(terminal, 0)
    os.dup2(terminal, 1)
    with open(os.devnull, "wb", buffering=0) as null:
        os.dup2(null.fileno(), 2)
    keep = (broker,) if mount_fd is None else sorted((broker, mount_fd))
    start = 3
    for descriptor in keep:
        os.set_inheritable(descriptor, True)
        os.closerange(start, descriptor)
        start = descriptor + 1
    os.closerange(start, os.sysconf("SC_OPEN_MAX"))
    os.execve(command[0], command, environment)


def _handoff(channel, command, environment, terminal, broker, mount_fd):
    libc = ctypes.CDLL(None, use_errno=True)
    _checked(libc.unshare, CLONE_NEWPID)
    pid = os.fork()
    if pid == 0:
        try:
            _init(channel, command, environment, terminal, broker, mount_fd)
        finally:
            os._exit(127)
    pidfd = os.pidfd_open(pid)
    try:
        socket.send_fds(channel, [b"I"], [pidfd])
    finally:
        os.close(pidfd)


class NamespaceChild:
    """A pidfd denotes the namespace init. Its reap closes the entire PID namespace."""

    def __init__(self, pidfd):
        os.set_inheritable(pidfd, False)
        self._pidfd = pidfd
        self.returncode = None
        self.reap_pending = False

    def poll(self):
        if self.returncode is None:
            result = os.waitid(os.P_PIDFD, self._pidfd, os.WEXITED | os.WNOHANG)
            if result is not None:
                self.returncode = result.si_status if result.si_code == os.CLD_EXITED else -result.si_status
                os.close(self._pidfd)
        return self.returncode

    def terminate(self):
        if self.poll() is None:
            try:
                signal.pidfd_send_signal(self._pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def wait(self, timeout):
        if self.poll() is None:
            ready, _, _ = select.select((self._pidfd,), (), (), timeout)
            if not ready:
                raise TimeoutError("protected namespace reap unconfirmed")
        return self.poll()


def launch(command, environment, terminal, broker, *, mount_fd=None):
    """Adopt the namespace init before authorizing it to launch a worker."""
    libc = ctypes.CDLL(None, use_errno=True)
    _checked(libc.prctl, PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    parent, helper = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with parent, helper:
        parent.settimeout(5)
        intermediary = os.fork()
        if intermediary == 0:
            parent.close()
            try:
                _handoff(helper, command, environment, terminal, broker, mount_fd)
            except BaseException:
                os._exit(1)
            os._exit(0)
        helper.close()
        pidfds = []
        try:
            receipt, pidfds, flags, _ = socket.recv_fds(parent, 1, 1)
        finally:
            _, status = os.waitpid(intermediary, 0)
        if receipt != b"I" or len(pidfds) != 1 or flags & socket.MSG_CTRUNC or status != 0:
            for pidfd in pidfds:
                os.close(pidfd)
            raise ValueError("protected namespace handoff unavailable")
        return _authorize(parent, NamespaceChild(pidfds[0]))


def _authorize(channel, child):
    try:
        channel.sendall(b"A")
        if channel.recv(1) != b"R":
            raise ValueError("protected namespace init unavailable")
        channel.sendall(b"G")
    except (OSError, ValueError):
        try:
            child.terminate()
            child.wait(5)
        except OSError:
            child.reap_pending = True
            return child
        raise
    return child
