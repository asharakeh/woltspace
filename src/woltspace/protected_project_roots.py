"""Writable project admission for the single trusted launcher event loop."""

import ctypes
import os
import re
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

PROJECT_ID = "WOLTSPACE_PROJECT_ID"
DIRECTORY_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
STATX_MNT_ID = 0x1000
AT_EMPTY_PATH = 0x1000
MOUNTINFO = Path("/proc/self/mountinfo")


class _Statx(ctypes.Structure):
    _fields_ = [("mask", ctypes.c_uint32), ("_before_mount", ctypes.c_byte * 140),
                ("mount", ctypes.c_uint64), ("_after_mount", ctypes.c_byte * 104)]


class ProjectMountRefused(ValueError):
    """The trusted workspace mount model could not be verified."""


def _mount_id(descriptor):
    libc = ctypes.CDLL(None, use_errno=True)
    info = _Statx()
    if libc.statx(descriptor, b"", AT_EMPTY_PATH, STATX_MNT_ID, ctypes.byref(info)) != 0:
        raise ProjectMountRefused("workspace mount ID unavailable")
    if not info.mask & STATX_MNT_ID:
        raise ProjectMountRefused("workspace mount ID unavailable")
    return info.mount


def _mount_path(field):
    return Path(re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), field))


def _mount_anchor(workspace, cleanup):
    descriptor = _open_project(workspace, cleanup)
    mount = _mount_id(descriptor)
    device = _identity(descriptor)[0]
    device_field = f"{os.major(device)}:{os.minor(device)}"
    rows = [line.partition(" - ")[0].split() for line in MOUNTINFO.read_text().splitlines()]
    selected = next((row for row in rows if len(row) >= 6 and row[0] == str(mount)), None)
    if selected is None or selected[2] != device_field:
        raise ProjectMountRefused("workspace mount ID missing")
    backing_root = _mount_path(selected[3])
    for row in rows:
        if len(row) < 6 or row[0] == selected[0] or row[2] != device_field:
            continue
        other = _mount_path(row[3])
        if backing_root.is_relative_to(other) or other.is_relative_to(backing_root):
            raise ProjectMountRefused("workspace mount alias present")
    anchor = _open_project(_mount_path(selected[4]), cleanup)
    if _mount_id(anchor) != mount or _identity(anchor)[0] != device:
        raise ProjectMountRefused("workspace mount root differs")
    return mount, _identity(anchor), _identity(descriptor)


class ProjectBusy(ValueError):
    """An overlapping writer may still own the project. The launch can retry."""


@dataclass(frozen=True, eq=False)
class Reservation:
    descriptor: int
    identity: tuple[int, int]
    filtered: bool


def _open_project(path, cleanup):
    if not path.is_absolute() or path.anchor != "/" or ".." in path.parts:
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


def _live_ancestry(descriptor, mount, root):
    """Follow parent directory descriptors from the currently pinned object."""
    current = os.dup(descriptor)
    try:
        chain = set()
        while True:
            if _mount_id(current) != mount:
                raise ProjectMountRefused("project crosses the workspace mount")
            identity = _identity(current)
            if identity in chain:
                raise ProjectMountRefused("workspace mount root not reached")
            chain.add(identity)
            if identity == root:
                return chain
            parent = os.open("..", DIRECTORY_FLAGS, dir_fd=current)
            os.close(current)
            current = parent
    finally:
        os.close(current)


def require_no_mount_capability():
    cap_sys_admin = 1 << 21
    names = {"CapEff:", "CapPrm:", "CapAmb:"}
    values = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] in names:
            values[fields[0]] = int(fields[1], 16)
    if values.keys() != names or any(value & cap_sys_admin for value in values.values()):
        raise ProjectMountRefused("worker mount capability present or unknown")


@contextmanager
def enter_project(path, *, trusted=False):
    """Enter the verified worker-visible inode and keep it pinned for Landlock."""
    with ExitStack() as cleanup:
        descriptor = _open_project(path, cleanup)
        expected = os.environ.get(PROJECT_ID)
        if expected is not None:
            if not trusted:
                require_no_mount_capability()
            if expected != "%d:%d" % _identity(descriptor):
                raise ValueError("protected project reservation differs")
        os.fchdir(descriptor)
        if Path.cwd() != path:
            raise ValueError("protected project path differs")
        yield Path(f"/proc/self/fd/{descriptor}")


class ProjectRoots:
    """Own pinned grants until the launcher confirms whole-tree exit."""

    def __init__(self, workspace):
        self._workspace = workspace
        self._lock = Lock()
        self._reservations = set()
        self._unresolved = set()

    def reserve(self, path, *, filtered):
        with self._lock, ExitStack() as cleanup:
            if not path.is_relative_to(self._workspace):
                raise ProjectMountRefused("project outside workspace storage")
            mount, root, store = _mount_anchor(self._workspace, cleanup)
            descriptor = _open_project(path, cleanup)
            identity = _identity(descriptor)
            ancestry = _live_ancestry(descriptor, mount, root)
            if store not in ancestry:
                raise ProjectMountRefused("project outside workspace storage")
            for current in self._reservations:
                if current not in self._unresolved:
                    if not (filtered or current.filtered):
                        continue
                    if filtered and current.filtered and identity == current.identity:
                        if _mount_id(current.descriptor) != mount:
                            raise ProjectMountRefused("held project mount changed")
                        continue
                if current.identity in ancestry or identity in _live_ancestry(current.descriptor, mount, root):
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
