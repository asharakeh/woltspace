"""Set up a native workspace view in the privileged child before it fences and execs."""

import ctypes
import os
import re
import stat
import sys
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path

from .broker_startup import protected
from .dummy_broker import NAME, PRINCIPAL

NEWNS, REC, PRIVATE = 0x20000, 0x4000, 1 << 18
BIND, REMOUNT, RDONLY, NOSUID, NODEV, NOEXEC = 0x1000, 0x20, 1, 2, 4, 8
PARENT_FLAGS = NOSUID | NODEV | NOEXEC
RUNTIME_PATHS = tuple(Path(path) for path in (
    "/bin", "/dev", "/etc", "/lib", "/lib64", "/opt/woltspace", "/proc", "/run", "/sys", "/usr",
))
SHARED_VIEW = Path("/run/woltspace-shared")
MOUNT_ESCAPE = re.compile(r"\\([0-7]{3})")


@dataclass(frozen=True)
class CommunalRoot:
    """Identity recorded by trusted host enrollment, independent of worker requests."""

    source: Path
    identity: tuple[int, int, int, int]
    read_only: bool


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
        if (not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != owner
                or (private and stat.S_IMODE(info.st_mode) != 0o700)):
            raise _refusal()
        yield fd, info
    finally:
        os.close(fd)


@contextmanager
def _workspace(store, principal, service, worker):
    with (_directory(store, owner=service, private=True) as (root, root_info),
          _directory(principal, owner=service, parent=root, private=True) as (stable, stable_info),
          _directory("w", owner=worker, parent=stable) as (workspace, info)):
        if not root_info.st_dev == stable_info.st_dev == info.st_dev:
            raise _refusal()
        yield workspace, info


def provision(store: Path, principal: str, *, service_uid: int, worker_uid: int,
              service_gid: int | None = None, worker_gid: int | None = None) -> None:
    """Create a redeemed worker's workspace or verify its existing protected root."""
    service = (service_uid, service_uid if service_gid is None else service_gid)
    worker = (worker_uid, worker_uid if worker_gid is None else worker_gid)
    if (sys.platform != "linux" or os.geteuid() != 0 or min(*service, *worker) <= 0
            or service[0] == worker[0] or service[1] == worker[1] or not PRINCIPAL.fullmatch(principal)
            or store.anchor != "/" or ".." in store.parts):
        raise _refusal()
    protected(store.parent)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root = os.open(store, flags)
    try:
        info = os.fstat(root)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (*service, 0o700):
            raise _refusal()
        try:
            os.mkdir(principal, 0o700, dir_fd=root)
        except FileExistsError:
            pass
        stable = os.open(principal, flags, dir_fd=root)
        try:
            directory = os.fstat(stable)
            if directory.st_dev != info.st_dev or stat.S_IMODE(directory.st_mode) != 0o700:
                raise _refusal()
            if (directory.st_uid, directory.st_gid) == (0, 0):
                _finish_workspace(stable, info.st_dev, service, worker, flags)
            elif (directory.st_uid, directory.st_gid) != service:
                raise _refusal()
            with _directory("w", owner=worker, parent=stable) as (_, workspace):
                if workspace.st_dev != info.st_dev:
                    raise _refusal()
            os.fsync(stable)
            os.fsync(root)
        finally:
            os.close(stable)
    finally:
        os.close(root)


def _finish_workspace(stable, device, service, worker, flags):
    if set(os.listdir(stable)) - {"w"}:
        raise _refusal()
    try:
        os.mkdir("w", 0o700, dir_fd=stable)
    except FileExistsError:
        pass
    fd = os.open("w", flags, dir_fd=stable)
    try:
        info = os.fstat(fd)
        if (info.st_dev != device or (info.st_uid, info.st_gid) not in {(0, 0), worker}
                or os.listdir(fd)):
            raise _refusal()
        os.fchmod(fd, 0o755)  # The service can traverse; the stable parent stays sealed.
        os.fchown(fd, *worker)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fchown(stable, *service)  # Publish only after the private worker directory is durable.


def _empty_target(target):
    info = target.lstat()
    if ((info.st_uid, info.st_gid) != (0, 0) or not stat.S_ISDIR(info.st_mode)
            or os.path.ismount(target) or any(target.iterdir())):
        raise _refusal()


@contextmanager
def _communal_source(shared):
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for component in shared.source.parts[1:]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        if _identity(os.fstat(fd)) != shared.identity:
            raise _refusal()
        yield fd
    finally:
        os.close(fd)


def _has_nested_mount(source):
    for row in Path("/proc/self/mountinfo").read_text().splitlines():
        mount = Path(MOUNT_ESCAPE.sub(lambda m: chr(int(m[1], 8)), row.split()[4]))
        if mount != source and mount.is_relative_to(source):
            return True
    return False


def _remount_workspace(kernel, target, *, read_only=False):
    bound_flags = os.statvfs(target).f_flag
    flags = REMOUNT | BIND | NOSUID | NODEV
    if read_only or bound_flags & os.ST_RDONLY:
        flags |= RDONLY
    if bound_flags & os.ST_NOEXEC:
        flags |= NOEXEC
    kernel.mount(None, os.fsencode(target), flags)


def _bind_communal(kernel, shared):
    protected(SHARED_VIEW)
    _empty_target(SHARED_VIEW)
    with _communal_source(shared) as reopened:
        if _has_nested_mount(shared.source):
            raise _refusal()
        kernel.mount(f"/proc/self/fd/{reopened}".encode(), os.fsencode(SHARED_VIEW), BIND)
    _remount_workspace(kernel, SHARED_VIEW, read_only=shared.read_only)
    if (_identity(SHARED_VIEW.lstat()) != shared.identity
            or (shared.read_only and not os.statvfs(SHARED_VIEW).f_flag & os.ST_RDONLY)):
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


def _enter(store, principal, target, service, worker, *, cover=None, shared=None):
    if (sys.platform != "linux" or os.geteuid() != 0 or min(*service, *worker) <= 0
            or service[0] == worker[0] or service[1] == worker[1]
            or not PRINCIPAL.fullmatch(principal) or store.anchor != "/" or target.anchor != "/"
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
    shared_pin = _communal_source(shared) if shared is not None else nullcontext()
    with _workspace(store, principal, service, worker) as (_, original), shared_pin:
        kernel.private_namespace()
        if shared is not None:
            _bind_communal(kernel, shared)
        if anchor is not None:
            _synthetic_parent(kernel, target, cover, anchor)
        with _workspace(store, principal, service, worker) as (reopened, current):
            if _identity(current) != _identity(original):
                raise _refusal()
            target_bytes = os.fsencode(target)
            kernel.mount(f"/proc/self/fd/{reopened}".encode(), target_bytes, BIND)
        _remount_workspace(kernel, target)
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
    _enter(store, principal, target, (service_uid, service_uid), (worker_uid, worker_uid))


def enter_managed(store: Path, principal: str, prefix: Path, wolt: str, saved_cwd: Path,
                  *, service_uid: int, worker_uid: int, service_gid: int | None = None, worker_gid: int | None = None,
                  cover: Path | None = None, shared: CommunalRoot | None = None):
    """Present the broker-selected workspace at its verified original path."""
    if not NAME.fullmatch(wolt) or prefix.anchor != "/" or prefix == Path("/"):
        raise _refusal()
    target = prefix / wolt
    cover = prefix if cover is None else cover
    if (saved_cwd != target or cover == Path("/") or not prefix.is_relative_to(cover)
            or len(target.relative_to(cover).parts) > 32
            or any(path.is_relative_to(cover) or cover.is_relative_to(path) for path in (store, *RUNTIME_PATHS))):
        raise _refusal()
    if shared is not None:
        source = shared.source
        sensitive = (store, prefix, Path("/var/lib/woltspace-secrets"), Path("/var/lib/woltspace-private-folders"),
                     *RUNTIME_PATHS)
        if (source.anchor != "/" or ".." in source.parts or type(shared.read_only) is not bool
                or any(path.is_relative_to(source) or source.is_relative_to(path) for path in sensitive)):
            raise _refusal()
    service = (service_uid, service_uid if service_gid is None else service_gid)
    worker = (worker_uid, worker_uid if worker_gid is None else worker_gid)
    _enter(store, principal, target, service, worker, cover=cover, shared=shared)
