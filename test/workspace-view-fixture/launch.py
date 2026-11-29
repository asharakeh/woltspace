"""Root launcher for one worker view: a private mount namespace with w bound on the working path, then
uid 991, the fence (w as its own directory, with execute) and exec. Any failure before exec ends the
child with 127: no worker process, never a fallback to another directory."""
import ctypes as C
import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ordinary-stock-fixture"))
import fence as F  # noqa: E402  the shipped fixture fence: same Landlock structures and seccomp table

WORKER = 61991  # synthetic for the proof (the product worker is 991); refused if the host uses it
NEWNS, REC, PRIVATE, BIND, REMOUNT, NOSUID, NODEV = 0x20000, 0x4000, 1 << 18, 0x1000, 0x20, 2, 4
READONLY, NOEXEC = 1, 8
F.LIB.mount.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_ulong, C.c_void_p]


def own_fence(own, reads=()):
    """fence.fence with `own` read/write/execute and no TCP at all (net rights handled, no port rule)."""
    assert F.abi() >= 6, "landlock abi below 6"
    rights = (1 << 16) - 1
    attrs = F.Ruleset(rights, 3, F.SCOPES)
    rules = F.checked(F.LIB.syscall(F.CREATE, C.byref(attrs), C.sizeof(attrs), 0))
    try:
        grants = [(Path(own), rights), (Path("/dev/null"), F.READ_FILE | F.WRITE), (Path("/proc"), F.READ),
                  (Path("/dev/urandom"), F.READ_FILE)]  # git takes its temporary names from it
        grants += [(Path(p), F.READ) for p in ("/usr", "/bin", "/lib", "/lib64", "/etc", *reads) if Path(p).exists()]
        for path, access in grants:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    access &= F.FILE_ONLY
                F.checked(F.LIB.syscall(F.ADD, rules, 1, C.byref(F.Beneath(access, fd)), 0))
            finally:
                os.close(fd)
        F.checked(F.LIB.prctl(38, 1, 0, 0, 0))  # PR_SET_NO_NEW_PRIVS
        F.checked(F.LIB.syscall(F.RESTRICT, rules, 0))
    finally:
        os.close(rules)
    table = (F.Filter * len(F.SECCOMP))(*[F.Filter(*row) for row in F.SECCOMP])
    F.checked(F.LIB.prctl(22, 2, C.byref(F.Program(len(F.SECCOMP), table)), 0, 0))


def _mount(source, target, flags, filesystem=None, options=None):
    data = None if options is None else C.c_char_p(options)
    F.checked(F.LIB.mount(source, target, filesystem, flags, data))


def proc_restricted(mountinfo, device):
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


def mount_private_proc():
    inherited_device = os.stat("/proc").st_dev
    _mount(b"proc", b"/proc", READONLY | NOSUID | NODEV | NOEXEC, b"proc", b"hidepid=ptraceable")
    device = os.stat("/proc").st_dev
    if device == inherited_device or not proc_restricted(Path("/proc/self/mountinfo").read_text(), device):
        raise OSError("private proc mount could not be verified")


def start(w, work, argv, env, reads=()) -> int:
    """Fork one worker on its own view of w; the parent gets the pid."""
    pid = os.fork()
    if pid:
        return pid
    step = "open"
    try:
        fd = os.open(w, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        want = os.fstat(fd)
        if want.st_uid != WORKER:
            raise OSError("w is not the worker's own directory")
        step, host = "unshare", os.readlink("/proc/self/ns/mnt")
        F.checked(F.LIB.unshare(NEWNS))
        if os.readlink("/proc/self/ns/mnt") == host:
            raise OSError("still in the parent's mount namespace")
        step = "bind"
        # A bind source must belong to the new mount namespace. Reopen it there
        # and compare it to the pinned original before using the new descriptor.
        source = os.open(w, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            current = os.fstat(source)
            if (current.st_dev, current.st_ino, current.st_uid) != (want.st_dev, want.st_ino, WORKER):
                raise OSError("workspace changed during namespace setup")
            step = "private"
            _mount(None, b"/", REC | PRIVATE)  # nothing below propagates back to the host
            step = "bind"
            _mount(f"/proc/self/fd/{source}".encode(), str(work).encode(), BIND)
        finally:
            os.close(source)
            os.close(fd)
        step = "remount"
        _mount(None, str(work).encode(), REMOUNT | BIND | NOSUID | NODEV)
        step = "identity"
        got = os.stat(work, follow_symlinks=False)
        if (got.st_dev, got.st_ino, got.st_uid) != (want.st_dev, want.st_ino, WORKER):
            raise OSError("the working path is not w")
        step = "proc"
        mount_private_proc()  # Give each worker's Landlock domain only its new proc instance.
        step = "uid"
        os.setgroups([])
        os.setgid(WORKER)
        os.setuid(WORKER)
        step = "fence"
        own_fence(work, reads)
        step = "exec"
        os.chdir(work)
        os.execve(argv[0], argv, env)
    except BaseException:  # noqa: BLE001  any refusal is a definite non-start; only the fixed step is said
        os.write(2, f"launch refused step={step}\n".encode())
    os._exit(127)


if __name__ == "__main__":  # launch.py W WORK ARGV...: wait for it and pass its status on
    _, status = os.waitpid(start(sys.argv[1], sys.argv[2], sys.argv[3:], {"PATH": "/usr/bin:/bin"}), 0)
    sys.exit(os.waitstatus_to_exitcode(status))
