"""Launcher-owned mount sharing for protected Box project roots."""

from contextlib import ExitStack
import ctypes
import errno
import os
from pathlib import Path
import select
import subprocess
import tempfile

from .protected_project_roots import DIRECTORY_FLAGS, PROJECT_ID, ProjectBusy, _identity, _open_project, enter_project

DAEMON = Path("/usr/local/lib/woltspace-project-view/project-view")
VIEW_FD = "WOLTSPACE_PROJECT_VIEW_FD"
VIEW_PATH = "WOLTSPACE_PROJECT_VIEW_PATH"


class ProjectView:
    def __init__(self, reservation, worker, blocked):
        from .broker_startup import protected

        protected(DAEMON)
        self._directory = tempfile.TemporaryDirectory(prefix="woltspace-project-view-", dir="/run")
        self.path = Path(self._directory.name) / "view"
        self.path.mkdir(mode=0o700)
        self.child = None
        self.descriptor = None
        self.references = 0
        try:
            self.child = subprocess.Popen(
                [str(DAEMON), str(self.path), str(worker.uid), str(worker.gid),
                 str(reservation.descriptor), *sorted(blocked)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                pass_fds=(reservation.descriptor,),
            )
            with self.child.stdout as ready:
                if not select.select((ready,), (), (), 5)[0] or os.read(ready.fileno(), 1) != b"R":
                    raise ValueError("filtered project view unavailable")
            self.descriptor = os.open(self.path, DIRECTORY_FLAGS)
            if os.fstat(self.descriptor).st_dev == reservation.identity[0] or self.child.poll() is not None:
                raise ValueError("filtered project mount unavailable")
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.descriptor is not None:
            os.close(self.descriptor)
            self.descriptor = None
        if self.child is not None:
            self.child.kill()
            self.child.wait(timeout=5)
            self.child = None
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.umount2(os.fsencode(self.path), 2) != 0 and ctypes.get_errno() != errno.EINVAL:
            raise OSError(ctypes.get_errno(), "filtered project view unmount failed")
        self._directory.cleanup()


class ProjectViews:
    def __init__(self, worker, blocked):
        self._worker = worker
        self._blocked = blocked
        self._views = {}

    def acquire(self, reservation):
        view = self._views.get(reservation.identity)
        if view is None:
            view = ProjectView(reservation, self._worker, self._blocked)
            self._views[reservation.identity] = view
        elif view.child.poll() is not None:
            raise ProjectBusy("disconnected project view is still held; retry")
        view.references += 1
        return view

    def release(self, reservation):
        view = self._views[reservation.identity]
        view.references -= 1
        if view.references == 0:
            view.close()
            del self._views[reservation.identity]


def attach_project_view(path):
    """Cover the verified raw mountpoint before dropping worker privileges."""
    from . import native_workspace

    value = os.environ.pop(VIEW_FD, None)
    source = os.environ.pop(VIEW_PATH, None)
    if value is None and source is None:
        return False
    if value is None:
        raise ValueError("filtered project view descriptor missing")
    descriptor = int(value)
    try:
        if source is None:
            raise ValueError("filtered project view path missing")
        identity = _identity(descriptor)
        # MS_BIND requires a source in the caller's mount namespace. The
        # inherited fd still refers to the launcher's mount, so it only witnesses
        # the inode of the clone we open by its supervisor-owned path.
        with ExitStack() as handles, enter_project(path, trusted=True) as mountpoint:
            local = _open_project(Path(source), handles)
            if _identity(local) != identity:
                raise ValueError("filtered project view identity differs")
            native_workspace.LinuxMount().mount(
                os.fsencode(f"/proc/self/fd/{local}"), os.fsencode(mountpoint), native_workspace.BIND,
            )
        os.environ[PROJECT_ID] = "%d:%d" % identity
        return True
    finally:
        os.close(descriptor)
