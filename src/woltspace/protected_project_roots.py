"""Writable project admission for the single trusted launcher event loop."""

import os
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path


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


class ProjectRoots:
    """Own pinned grants until the launcher confirms whole-tree exit."""

    def __init__(self):
        self._reservations = set()

    def reserve(self, path, *, filtered):
        with ExitStack() as cleanup:
            descriptor, ancestry = _open_project(path, cleanup)
            identity = ancestry[-1]
            for current in self._reservations:
                if not (filtered or current.filtered):
                    continue
                if filtered and current.filtered and identity == current.identity:
                    continue
                if identity in current.ancestry or current.identity in ancestry:
                    raise ProjectBusy("overlapping project writer is still active; retry")
            reservation = Reservation(os.dup(descriptor), ancestry, filtered)
        self._reservations.add(reservation)
        return reservation

    def release(self, reservation):
        self._reservations.remove(reservation)
        os.close(reservation.descriptor)
