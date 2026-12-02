"""Writable project admission for the single trusted launcher event loop."""

import os
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

PROJECT_ID = "WOLTSPACE_PROJECT_ID"


class ProjectBusy(ValueError):
    """An overlapping writer may still own the project. The launch can retry."""


@dataclass(frozen=True, eq=False)
class Reservation:
    descriptor: int
    ancestry: tuple[tuple[int, int], ...]
    filtered: bool

    @property
    def identity(self):
        return self.ancestry[-1]


def _open_project(path, cleanup):
    if not path.is_absolute() or path.anchor != "/" or path == Path("/") or ".." in path.parts:
        raise ValueError("invalid backing project")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open("/", flags)
    cleanup.callback(os.close, descriptor)
    ancestry = []
    for name in path.parts[1:]:
        descriptor = os.open(name, flags, dir_fd=descriptor)
        cleanup.callback(os.close, descriptor)
        info = os.fstat(descriptor)
        ancestry.append((info.st_dev, info.st_ino))
    return descriptor, tuple(ancestry)


@contextmanager
def enter_project(path):
    """Enter the verified worker-visible inode and keep it pinned for Landlock."""
    with ExitStack() as cleanup:
        descriptor, ancestry = _open_project(path, cleanup)
        expected = os.environ.get(PROJECT_ID)
        if expected is not None and expected != "%d:%d" % ancestry[-1]:
            raise ValueError("protected project reservation differs")
        os.fchdir(descriptor)
        if Path.cwd() != path:
            raise ValueError("protected project path differs")
        yield Path(f"/proc/self/fd/{descriptor}")


class ProjectRoots:
    """Own pinned grants until the launcher confirms whole-tree exit."""

    def __init__(self):
        self._reservations = set()
        self._unresolved = set()

    def reserve(self, path, *, filtered):
        with ExitStack() as cleanup:
            descriptor, ancestry = _open_project(path, cleanup)
            identity = ancestry[-1]
            for current in self._reservations:
                if identity not in current.ancestry and current.identity not in ancestry:
                    continue
                if (current in self._unresolved or
                        (filtered or current.filtered) and not (
                            filtered and current.filtered and identity == current.identity)):
                    raise ProjectBusy("overlapping project writer is still active; retry")
            reservation = Reservation(os.dup(descriptor), ancestry, filtered)
        self._reservations.add(reservation)
        return reservation

    def mark_unresolved(self, reservation):
        self._unresolved.add(reservation)

    def release(self, reservation):
        self._unresolved.discard(reservation)
        self._reservations.remove(reservation)
        os.close(reservation.descriptor)
