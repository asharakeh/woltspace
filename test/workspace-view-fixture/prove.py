"""Two same-uid workers, each in a private view of its own w; root on a plain Linux VM, in an empty ROOT.
`prove.py ROOT` runs acceptance items 1-5; `prove.py ROOT nocap`, under setpriv without CAP_SYS_ADMIN, item 6.
Mounts happen only in each worker's new namespace; this process's own mounts are compared before and after."""
import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I leaves the script's folder off the path
import launch  # noqa: E402

ROOT, HERE, NOCAP = Path(sys.argv[1]), Path(__file__).resolve().parent, sys.argv[2:] == ["nocap"]
STORE, VIEW, BIN, SEC = ROOT / "store", ROOT / "view", ROOT / "bin", ROOT / "sec"
WORKER, BROKER, NODE = launch.WORKER, 992, 993
IDS = {"a": "p-" + "a" * 32, "b": "p-" + "b" * 32}
W = {who: STORE / pid / "w" for who, pid in IDS.items()}
sha = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731
phase, pids = "setup", []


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


def start(who, *argv):
    pids.append(launch.start(W[who], VIEW / who, list(argv), {"PATH": "/usr/bin:/bin", "HOME": str(VIEW / who),
                                                              "TMPDIR": str(VIEW / who), "LANG": "C"}, [BIN]))
    return pids[-1]


def snapshot():  # every name under the store with owner, mode, mtime and identity; and our own mounts
    return sorted((str(p), s.st_uid, s.st_mode, s.st_mtime_ns, s.st_ino) for p in [STORE, *STORE.rglob("*")]
                  for s in [p.lstat()]), Path("/proc/self/mountinfo").read_text()


def setup():
    assert os.geteuid() == 0 and not any(ROOT.iterdir())
    ROOT.chmod(0o711)
    for path, uid, mode in [(STORE, BROKER, 0o700), (STORE / IDS["a"], BROKER, 0o700), (STORE / IDS["b"], BROKER, 0o700),
                            (W["a"], WORKER, 0o755), (W["b"], WORKER, 0o755), (SEC, BROKER, 0o700), (BIN, 0, 0o755),
                            (VIEW, 0, 0o755), (VIEW / "a", 0, 0o755), (VIEW / "b", 0, 0o755)]:
        make(path, uid, mode)  # id dirs: approved provisioning; w: the root launcher; "other" bits let the broker read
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
    start("b", "/usr/bin/python3", "-I", str(BIN / "probe.py"), str(VIEW / "a"), str(W["a"]), str(a), str(VIEW / "b/probe.log"))
    wait(W["b"] / "probe.log.done")
    lines = (W["b"] / "probe.log").read_text().splitlines()
    assert len(lines) == 50 and all(x.startswith("denied ") for x in lines), [x for x in lines if not x.startswith("denied ")]
    assert seen == [(s.st_mode, s.st_mtime_ns) for s in ((W["a"] / "note").stat(), (W["a"] / "out").stat())]
    print("PASS 2 B and its setsid grandchild: open, list, stat, chmod, utime of A denied by every path; A unchanged")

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


def nocap():
    global phase
    phase = "nocap"
    caps = int(next(x for x in Path("/proc/self/status").read_text().splitlines() if x.startswith("CapEff:")).split()[1], 16)
    assert os.geteuid() == 0 and not caps & 1 << 21, "CAP_SYS_ADMIN is still effective"
    pid = launch.start(W["a"], VIEW / "a", ["/bin/sh", "-c", ": >started"], {"PATH": "/usr/bin:/bin"})
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 127
    print("PASS 6 root without CAP_SYS_ADMIN: exit 127, no worker")


try:
    if not NOCAP:
        setup()
    before = snapshot()
    nocap() if NOCAP else positive()
    phase = "cleanup"
    for pid in pids:  # our own children, by exact pid; then no process of the worker uid may remain
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    deadline = time.monotonic() + 5
    while subprocess.run(["pgrep", "-u", str(WORKER)], capture_output=True).stdout:
        assert time.monotonic() < deadline, "a worker process outlived the run"
        time.sleep(0.1)
    after = snapshot()
    assert after[1] == before[1], "this namespace's mounts changed"
    assert (after[0] == before[0]) if NOCAP else [x[4] for x in after[0] if x[0].endswith("/w")] == [
        x[4] for x in before[0] if x[0].endswith("/w")], "the store changed"
    print("PASS host mounts unchanged, w identity kept, store untouched where nothing ran; no worker left")
except BaseException as exc:  # noqa: BLE001
    print(f"::error::workspace-view phase={phase} {type(exc).__name__}: {exc}"[:400])
    sys.exit(1)
