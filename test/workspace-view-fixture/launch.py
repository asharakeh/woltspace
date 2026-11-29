"""Root launcher for one worker view: bind a private working path using the product mount module,
then enter the shared worker UID and a separate fence before exec. Any failure before exec ends the
child with 127: no worker process, never a fallback to another directory."""
import ctypes as C
import os
import stat
import sys
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent
sys.path.insert(0, str(FIXTURE.parent.parent / "src"))
sys.path.insert(0, str(FIXTURE.parent / "ordinary-stock-fixture"))
import fence as F  # noqa: E402  the shipped fixture fence: same Landlock structures and seccomp table

from woltspace.native_workspace import enter_managed  # noqa: E402

WORKER = 61991  # synthetic for the proof (the product worker is 991); refused if the host uses it
SERVICE = 61992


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


def start(w, work, argv, env, reads=(), *, saved_work=None) -> int:
    """Fork one worker on its own view of w; the parent gets the pid."""
    pid = os.fork()
    if pid:
        return pid
    step = "view"
    try:
        workspace = Path(w)
        working_path = Path(work)
        enter_managed(workspace.parent.parent, workspace.parent.name, working_path.parent, working_path.name,
                      working_path if saved_work is None else saved_work, service_uid=SERVICE, worker_uid=WORKER)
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
