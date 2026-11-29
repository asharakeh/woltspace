"""Set up a native workspace view in the privileged child before it fences and execs."""

import ctypes
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

from .broker_startup import protected
from .dummy_broker import NAME, PRINCIPAL

NEWNS, REC, PRIVATE = 0x20000, 0x4000, 1 << 18
BIND, REMOUNT, RDONLY, NOSUID, NODEV, NOEXEC = 0x1000, 0x20, 1, 2, 4, 8
PARENT_FLAGS = NOSUID | NODEV | NOEXEC
RUNTIME_PATHS = tuple(Path(path) for path in (
    "/bin", "/dev", "/etc", "/lib", "/lib64", "/opt/woltspace", "/proc", "/run", "/sys", "/usr",
))


def _refusal():
    return ValueError("native workspace view unavailable")


class LinuxMount:
    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.unshare.argtypes = [ctypes.c_int]
        self.libc.mount.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p,
        ]

    @staticmethod
    def _checked(result):
        if result:
            raise _refusal()

    def private_namespace(self):
        inherited = os.readlink("/proc/self/ns/mnt")
        self._checked(self.libc.unshare(NEWNS))
        if os.readlink("/proc/self/ns/mnt") == inherited:
            raise _refusal()
        self.mount(None, b"/", REC | PRIVATE)

    def mount(self, source, target, flags, filesystem=None, options=None):
        data = None if options is None else ctypes.c_char_p(options)
        self._checked(self.libc.mount(source, target, filesystem, flags, data))


def _proc_restricted(mountinfo, device):
    device_field = f"{os.major(device)}:{os.minor(device)}"
    for line in mountinfo.splitlines():
        entry, _, filesystem = line.partition(" - ")
        fields, fs_fields = entry.split(), filesystem.split()
        if len(fields) < 6 or fields[2:5] != [device_field, "/", "/proc"] or len(fs_fields) < 3:
            continue
        flags, options = set(fields[5].split(",")), set(fs_fields[2].split(","))
        if (fs_fields[0] == "proc" and {"ro", "nosuid", "nodev", "noexec"} <= flags
                and {"hidepid=ptraceable", "hidepid=4"} & options):
            return True
    return False


def _mount_private_proc(mount):
    inherited = os.stat("/proc").st_dev
    mount(b"proc", b"/proc", RDONLY | NOSUID | NODEV | NOEXEC, b"proc", b"hidepid=ptraceable")
    device = os.stat("/proc").st_dev
    if device == inherited or not _proc_restricted(Path("/proc/self/mountinfo").read_text(), device):
        raise _refusal()


def _identity(info):
    return info.st_dev, info.st_ino, info.st_uid, info.st_gid


@contextmanager
def _directory(path, *, owner, parent=None, private=False):
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (owner, owner)
                or (private and stat.S_IMODE(info.st_mode) != 0o700)):
            raise _refusal()
        yield fd, info
    finally:
        os.close(fd)


@contextmanager
def _workspace(store, principal, service_uid, worker_uid):
    with (_directory(store, owner=service_uid, private=True) as (root, root_info),
          _directory(principal, owner=service_uid, parent=root, private=True) as (stable, stable_info),
          _directory("w", owner=worker_uid, parent=stable) as (workspace, info)):
        if not root_info.st_dev == stable_info.st_dev == info.st_dev:
            raise _refusal()
        yield workspace, info


def _empty_target(target):
    info = target.lstat()
    if ((info.st_uid, info.st_gid) != (0, 0) or not stat.S_ISDIR(info.st_mode)
            or os.path.ismount(target) or any(target.iterdir())):
        raise _refusal()


def _synthetic_parent(kernel, target, cover, anchor):
    if _identity(cover.lstat()) != _identity(anchor):
        raise _refusal()
    kernel.mount(b"tmpfs", os.fsencode(cover), PARENT_FLAGS, b"tmpfs", b"mode=0755,size=128k,nr_inodes=64")
    if cover.stat().st_dev == anchor.st_dev:
        raise _refusal()
    parent = cover
    for component in target.relative_to(cover).parts:
        parent /= component
        parent.mkdir(mode=0o755)
        parent.chmod(0o755)
    _empty_target(target)


def _seal_parent(kernel, cover, target):
    kernel.mount(None, os.fsencode(cover), REMOUNT | RDONLY | PARENT_FLAGS)
    if not os.statvfs(cover).f_flag & os.ST_RDONLY:
        raise _refusal()
    parent = cover
    for component in target.relative_to(cover).parts:
        if os.listdir(parent) != [component]:
            raise _refusal()
        parent /= component


def _enter(store, principal, target, service_uid, worker_uid, *, cover=None):
    if (sys.platform != "linux" or os.geteuid() != 0 or min(service_uid, worker_uid) <= 0 or service_uid == worker_uid
            or not PRINCIPAL.fullmatch(principal) or not store.is_absolute() or not target.is_absolute()
            or {".."} & (set(store.parts) | set(target.parts)) or target == Path("/")):
        raise _refusal()
    protected(store.parent)
    anchor = None
    if cover is not None:
        protected(cover.parent)
        anchor = cover.lstat()
        if target.parent.resolve(strict=True) != target.parent or not stat.S_ISDIR(anchor.st_mode):
            raise _refusal()
        os.chdir("/")  # The child must not retain a cwd under the covered host tree.
    else:
        protected(target)
        _empty_target(target)
    kernel = LinuxMount()
    with _workspace(store, principal, service_uid, worker_uid) as (_, original):
        kernel.private_namespace()
        if anchor is not None:
            _synthetic_parent(kernel, target, cover, anchor)
        with _workspace(store, principal, service_uid, worker_uid) as (reopened, current):
            if _identity(current) != _identity(original):
                raise _refusal()
            target_bytes = os.fsencode(target)
            kernel.mount(f"/proc/self/fd/{reopened}".encode(), target_bytes, BIND)
        bound_flags = os.statvfs(target).f_flag
        flags = REMOUNT | BIND | NOSUID | NODEV
        if bound_flags & os.ST_RDONLY:
            flags |= RDONLY
        if bound_flags & os.ST_NOEXEC:
            flags |= NOEXEC
        kernel.mount(None, target_bytes, flags)
        if anchor is not None:
            _seal_parent(kernel, cover, target)
        if _identity(target.lstat()) != _identity(original):
            raise _refusal()
    _mount_private_proc(kernel.mount)


def enter(store: Path, principal: str, target: Path, *, service_uid: int, worker_uid: int):
    """Bind a private workspace and procfs in this single privileged child.

    The installer supplies the store and root-owned empty mountpoint. The broker
    supplies the stable ID. The caller must abandon the child on any failure,
    drop all worker capabilities, and create a distinct Landlock domain per
    worker which grants only this new procfs before running worker code.
    """
    _enter(store, principal, target, service_uid, worker_uid)


def enter_managed(store: Path, principal: str, prefix: Path, wolt: str, saved_cwd: Path,
                  *, service_uid: int, worker_uid: int, cover: Path | None = None):
    """Present the broker-selected workspace at its verified original path."""
    if not NAME.fullmatch(wolt) or not prefix.is_absolute() or prefix == Path("/"):
        raise _refusal()
    target = prefix / wolt
    cover = prefix if cover is None else cover
    if (saved_cwd != target or cover == Path("/") or not prefix.is_relative_to(cover)
            or len(target.relative_to(cover).parts) > 32
            or any(path.is_relative_to(cover) or cover.is_relative_to(path) for path in (store, *RUNTIME_PATHS))):
        raise _refusal()
    _enter(store, principal, target, service_uid, worker_uid, cover=cover)
