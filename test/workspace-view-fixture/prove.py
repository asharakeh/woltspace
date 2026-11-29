"""Two same-uid workers, each in a private view of its own w; root on a plain Linux VM, in an empty ROOT.
`prove.py ROOT` runs items 1-5; `prove.py ROOT nocap`, under setpriv without CAP_SYS_ADMIN, item 6;
`prove.py ROOT fail` stops on purpose with A and a waiting B live in their views, to show the teardown. Mounts happen only in each
worker's new namespace; this process's own mounts are compared before and after."""
import ctypes
import hashlib
import importlib
import os
import pwd
import signal
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I leaves the script's folder off the path
import launch  # noqa: E402

ROOT, HERE, MODE = Path(sys.argv[1]), Path(__file__).resolve().parent, (sys.argv[2:] or ["positive"])[0]
STORE, VIEW, BIN, SEC = ROOT / "store", ROOT / "view", ROOT / "bin", ROOT / "sec"
WORKER, BROKER, NODE = launch.WORKER, launch.SERVICE, 61993  # synthetic uids
IDS = {"a": "p-" + "a" * 32, "b": "p-" + "b" * 32}
W = {who: STORE / pid / "w" for who, pid in IDS.items()}
sha = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731
phase = "setup"


def make(path, uid, mode):
    path.mkdir(mode=mode)
    os.chown(path, uid, uid)
    path.chmod(mode)


def wait(path):
    deadline = time.monotonic() + 30
    while not path.exists():
        assert time.monotonic() < deadline, f"no {path.name}"
        time.sleep(0.05)


def as_uid(uid, *argv):
    return subprocess.run(argv, preexec_fn=lambda: (os.setgroups([]), os.setgid(uid), os.setuid(uid)),
                          capture_output=True, text=True, timeout=10)


def read(path):  # the broker stand-in, for A
    return as_uid(BROKER, sys.executable, "-I", str(BIN / "reader.py"), str(STORE), IDS["a"], path, str(WORKER)).stdout.strip()


def peer_failures(lines):
    if len(lines) != 50:
        return ["peer-count"]
    paths = ("view", "raw", "proc-root", "proc-cwd", "proc-fd")
    operations = ("open", "list", "stat", "chmod", "utime")
    roles = ("child", "grandchild")
    # Use only the expected probe order. A worker's bytes never reach the log.
    return sorted({f"peer-{roles[index // 25]}-{paths[index // 5 % 5]}-{operations[index % 5]}"
                   for index, line in enumerate(lines) if not line.startswith("denied ")})


def proc_failures(lines):
    checks = ("self", "pid", "cmdline", "status", "mountinfo")
    roles = ("child", "grandchild")
    if len(lines) != len(roles) * len(checks):
        return ["proc-count"]
    return [f"proc-{role}-{check}" for (role, check), line in
            zip(((role, check) for role in roles for check in checks), lines, strict=True) if line != "ok"]


def start(who, *argv):
    return (launch.start(W[who], VIEW / who, list(argv), {"PATH": "/usr/bin:/bin", "HOME": str(VIEW / who),
                                                              "TMPDIR": str(VIEW / who), "LANG": "C"}, [BIN]))


def snapshot():  # every name under the store with owner, mode, mtime and identity; and our own mounts
    return sorted((str(p), s.st_uid, s.st_mode, s.st_mtime_ns, s.st_ino) for p in [STORE, *STORE.rglob("*")]
                  for s in [p.lstat()]), Path("/proc/self/mountinfo").read_text()


def host_view():
    return [(p.name, p.read_bytes(), p.stat().st_ino) for p in sorted(VIEW.iterdir())]


def setup():
    assert os.geteuid() == 0 and not any(ROOT.iterdir())
    ROOT.chmod(0o711)
    for path, uid, mode in [(STORE, BROKER, 0o700), (STORE / IDS["a"], BROKER, 0o700), (STORE / IDS["b"], BROKER, 0o700),
                            (W["a"], WORKER, 0o755), (W["b"], WORKER, 0o755), (SEC, BROKER, 0o700), (BIN, 0, 0o755),
                            (VIEW, NODE, 0o755)]:
        make(path, uid, mode)  # id dirs: approved provisioning; w: the root launcher; "other" bits let the broker read
    (VIEW / "host-only").write_text("ordinary node view\n")
    os.chown(VIEW / "host-only", NODE, NODE)
    for name in ("tools.sh", "probe.py", "reader.py"):
        shutil.copy(HERE / name, BIN / name)
    for path, text in [(SEC / "f", "reader secret\n"), (STORE / "grants", "".join(
            f"{IDS['a']} {p}\n" for p in ("note", "leak", "pipe", "private", "big", "swap/f", "hardlink", "foreign")))]:
        path.write_text(text)
        os.chown(path, BROKER, BROKER)


def positive():
    global phase
    phase = "tools"
    a = start("a", "/bin/bash", str(BIN / "tools.sh"), str(SEC / "f"))
    wait(W["a"] / "ready")
    assert (W["a"] / "repo/.git").is_dir() and (W["a"] / "link").is_symlink() and (W["a"] / "big").stat().st_size == 40000
    print("PASS 1 own tools in A's view: git, edit, rename, chmod +x and run, symlink, 40 KB file")

    phase = "peer"
    seen = [(s.st_mode, s.st_mtime_ns) for s in ((W["a"] / "note").stat(), (W["a"] / "out").stat())]
    if MODE == "fail":  # B waits in its own real view; both are checked live before the run stops on purpose
        b = start("b", "/bin/sh", "-c", ": >b-ready; exec /bin/sleep 60")
        wait(W["b"] / "b-ready")
        host = os.readlink("/proc/self/ns/mnt")
        for pid in (a, b):
            assert int(Path(f"/proc/{pid}/status").read_text().split("Uid:")[1].split()[0]) == WORKER
            assert os.readlink(f"/proc/{pid}/ns/mnt") != host
        phase = "forced"
        raise AssertionError
    start("b", "/usr/bin/python3", "-I", str(BIN / "probe.py"), str(VIEW / "a"), str(W["a"]), str(a), str(VIEW / "b/probe.log"))
    wait(W["b"] / "probe.log.done")
    lines = (W["b"] / "probe.log").read_text().splitlines()
    failures = peer_failures(lines)
    failures.extend(proc_failures((W["b"] / "probe.log.proc").read_text().splitlines()))
    assert (W["b"] / "probe.log.path").read_text().splitlines() == ["ok", "ok"]
    for category in failures:
        print(f"::error::broker-smoke phase={category} line=0")
    assert not failures
    assert seen == [(s.st_mode, s.st_mtime_ns) for s in ((W["a"] / "note").stat(), (W["a"] / "out").stat())]
    print("PASS 2 B and its setsid grandchild: open, list, stat, chmod, utime of A denied by every path; A unchanged")
    print("PASS both B processes see self in proc and cannot list or open A process metadata")

    phase = "reader"
    assert read("note") == sha(b"v1\n")
    (W["a"] / "go").touch()
    wait(W["a"] / "edited")
    assert read("note") == sha(b"v2\n")
    (STORE / "grants").write_text((STORE / "grants").read_text().replace(f"{IDS['a']} note\n", ""))
    assert read("note") == "refused no grant"
    print("PASS 3 reader: the sha256 A wrote, the new bytes after A's edit, refused once the grant is gone")

    phase = "plants"
    foreign = W["a"] / "foreign"  # a file in w that is not the worker's: what a hard link to broker data would be
    foreign.write_text("broker data\n")
    os.chown(foreign, BROKER, BROKER)
    assert all(read(p).startswith("refused") for p in ("leak", "pipe", "private", "big", "hardlink", "foreign"))
    (W["a"] / "swap-now").touch()
    swaps = {read("swap/f") for _ in range(60)}  # while A keeps swapping the directory for a link to the secret
    (W["a"] / "stop").touch()
    wait(W["a"] / "swapped")
    assert all(s == sha(b"in\n") or s.startswith("refused") for s in swaps), swaps
    assert "denied hardlink" in (W["a"] / "out").read_text()
    print("PASS 4 plants: symlink, FIFO, 0600, oversized, hard link, foreign owner and swapped directory refused; secret never read")

    phase = "node"
    assert as_uid(NODE, "/bin/ls", str(STORE)).returncode and as_uid(NODE, "/usr/bin/stat", str(W["a"])).returncode
    assert not as_uid(NODE, "/usr/bin/stat", str(ROOT)).returncode  # control: that uid runs at all
    print("PASS 5 a node stand-in cannot enter the store")

    phase = "resume"
    (W["a"] / "stop").touch()
    assert os.waitstatus_to_exitcode(os.waitpid(a, 0)[1]) == 0
    command = 'test "$(pwd -P)" = "$HOME" && test ! -e ../host-only && test "$(cat note)" = v2'
    restored = start("a", "/bin/sh", "-c", command)
    assert os.waitstatus_to_exitcode(os.waitpid(restored, 0)[1]) == 0
    denied = launch.start(W["a"], VIEW / "a", ["/usr/bin/true"], {}, saved_work=VIEW / "b")
    assert os.waitstatus_to_exitcode(os.waitpid(denied, 0)[1]) == 127
    print("PASS exact working path on restart, prior edit retained, mismatched saved path refused before exec")


def nocap():
    global phase
    phase = "nocap"
    caps = int(next(x for x in Path("/proc/self/status").read_text().splitlines() if x.startswith("CapEff:")).split()[1], 16)
    assert os.geteuid() == 0 and not caps & 1 << 21, "CAP_SYS_ADMIN is still effective"
    pid = launch.start(W["a"], VIEW / "a", ["/bin/sh", "-c", ": >started"], {"PATH": "/usr/bin:/bin"})
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 127
    print("PASS 6 root without CAP_SYS_ADMIN: exit 127, no worker")



def users(uid):  # processes of a uid, by their real uid
    found = []
    for proc in Path("/proc").iterdir():
        try:
            if proc.name.isdigit() and int((proc / "status").read_text().split("Uid:")[1].split()[0]) == uid:
                found.append(int(proc.name))
        except (OSError, IndexError):
            pass  # gone meanwhile
    return found


def teardown():
    """Kill and reap every child of this process by exact pid. As a subreaper it also gets the orphaned
    grandchildren; nothing is ever selected by uid."""
    for _ in range(100):
        kids = []
        for proc in Path("/proc").iterdir():
            try:
                if proc.name.isdigit() and (proc / "stat").read_text().rsplit(")", 1)[1].split()[1] == str(os.getpid()):
                    kids.append(int(proc.name))
            except OSError:
                pass
        if not kids:
            return
        for pid in kids:
            os.kill(pid, signal.SIGKILL)  # still unreaped children of ours: the pid cannot be reused
            os.waitpid(pid, 0)
    raise AssertionError


def main():
    global phase
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):  # a cancelled run still tears down
        signal.signal(number, lambda *_: sys.exit(1))
    assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    for uid in (WORKER, BROKER, NODE):  # refuse synthetic uids the host already uses
        try:
            pwd.getpwuid(uid)
            raise AssertionError
        except KeyError:
            assert not users(uid)
    if MODE != "nocap":
        setup()
    before, view_before, failure = snapshot(), host_view(), None
    try:
        if MODE == "stock":
            phase = "stock"
            stock_native = importlib.import_module("stock_native")
            stock_native.check(ROOT, STORE, IDS, Path(sys.argv[3]), WORKER, BROKER, NODE)
            print("PASS stock Codex turn and same-thread resume at the enrolled original working path")
        elif MODE == "nocap":
            nocap()
        else:
            positive()
    except BaseException as exc:  # noqa: BLE001  reported only after the teardown and its checks below
        failure, failed = exc, phase
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):  # nothing interrupts the teardown itself
        signal.signal(number, signal.SIG_IGN)
    phase = "teardown"
    teardown()
    phase = "cleanup"  # on success and on every failure, before the shell may remove ROOT
    assert not users(WORKER)
    after = snapshot()
    assert after[1] == before[1] and str(ROOT) not in after[1]  # no mount here, none under ROOT
    assert host_view() == view_before
    assert (after[0] == before[0]) if MODE == "nocap" else [x[4] for x in after[0] if x[0].endswith("/w")] == [
        x[4] for x in before[0] if x[0].endswith("/w")]  # the store untouched, or at least every w the same inode
    print("PASS host mounts unchanged, w identity kept, store untouched where nothing ran; no worker left")
    if failure is not None:
        phase = failed
        raise failure


try:
    main()
except BaseException as exc:  # noqa: BLE001  only the fixed annotation shape: a phase and a line of this file
    frames = [f.lineno for f in traceback.extract_tb(exc.__traceback__) if f.filename == __file__]
    print(f"::error::broker-smoke phase={phase} line={frames[-1] if frames else 0}")
    sys.exit(1)
