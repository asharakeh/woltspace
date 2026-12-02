"""Writable project admission for the single trusted launcher event loop."""

import os
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

PROJECT_ID = "WOLTSPACE_PROJECT_ID"
DIRECTORY_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class ProjectBusy(ValueError):
    """An overlapping writer may still own the project. The launch can retry."""


@dataclass(frozen=True, eq=False)
class Reservation:
    descriptor: int
    identity: tuple[int, int]
    filtered: bool


def _open_project(path, cleanup):
    if not path.is_absolute() or path.anchor != "/" or path == Path("/") or ".." in path.parts:
        raise ValueError("invalid backing project")
    descriptor = os.open("/", DIRECTORY_FLAGS)
    cleanup.callback(os.close, descriptor)
    for name in path.parts[1:]:
        descriptor = os.open(name, DIRECTORY_FLAGS, dir_fd=descriptor)
        cleanup.callback(os.close, descriptor)
    return descriptor


def _identity(descriptor):
    info = os.fstat(descriptor)
    return info.st_dev, info.st_ino


def _live_ancestry(descriptor):
    """Follow parent directory descriptors from the currently pinned object."""
    current = os.dup(descriptor)
    try:
        identity = _identity(current)
        chain = {identity}
        while True:
            parent = os.open("..", DIRECTORY_FLAGS, dir_fd=current)
            os.close(current)
            current = parent
            parent_identity = _identity(current)
            if parent_identity == identity:
                return chain
            if parent_identity in chain:
                raise ProjectBusy("project ancestry is unstable; retry")
            chain.add(parent_identity)
            identity = parent_identity
    finally:
        os.close(current)


@contextmanager
def enter_project(path):
    """Enter the verified worker-visible inode and keep it pinned for Landlock."""
    with ExitStack() as cleanup:
        descriptor = _open_project(path, cleanup)
        expected = os.environ.get(PROJECT_ID)
        if expected is not None and expected != "%d:%d" % _identity(descriptor):
            raise ValueError("protected project reservation differs")
        os.fchdir(descriptor)
        if Path.cwd() != path:
            raise ValueError("protected project path differs")
        yield Path(f"/proc/self/fd/{descriptor}")


class ProjectRoots:
    """Own pinned grants until the launcher confirms whole-tree exit."""

    def __init__(self):
        self._lock = Lock()
        self._reservations = set()
        self._unresolved = set()

    def reserve(self, path, *, filtered):
        with self._lock, ExitStack() as cleanup:
            descriptor = _open_project(path, cleanup)
            identity = _identity(descriptor)
            ancestry = _live_ancestry(descriptor)
            for current in self._reservations:
                if current not in self._unresolved:
                    if not (filtered or current.filtered):
                        continue
                    if filtered and current.filtered and identity == current.identity:
                        continue
                if current.identity in ancestry or identity in _live_ancestry(current.descriptor):
                    raise ProjectBusy("overlapping project writer is still active; retry")
            reservation = Reservation(os.dup(descriptor), identity, filtered)
            self._reservations.add(reservation)
            return reservation

    def mark_unresolved(self, reservation):
        with self._lock:
            self._unresolved.add(reservation)

    def release(self, reservation):
        with self._lock:
            self._unresolved.discard(reservation)
            self._reservations.remove(reservation)
            os.close(reservation.descriptor)
