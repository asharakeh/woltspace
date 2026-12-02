"""Synthetic PTY worker exercises the exec-notification boundary."""

import errno
import platform
import sys
import threading

import pytest

from woltspace import claude_exec_guard, protected_claude


@pytest.mark.skipif(platform.machine() != "x86_64", reason="pinned Box ABI is x86_64")
def test_one_trusted_exec_then_kernel_denies_worker_execs():
    code = """
import ctypes
import errno
import os

child = os.fork()
if child == 0:
    try:
        os.execve('/usr/bin/true', ['true'], {})
    except OSError as error:
        os._exit(0 if error.errno == errno.EPERM else 2)
    os._exit(3)
assert os.waitpid(child, 0)[1] == 0
libc = ctypes.CDLL(None, use_errno=True)
for syscall in (322, 0x40000000 | 59, 0x40000000 | 322):
    assert libc.syscall(syscall, -1, 0, 0, 0, 0) == -1
    assert ctypes.get_errno() == errno.EPERM
assert libc.syscall(317, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM
assert libc.prctl(22, 0, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM
print('guard-ready', flush=True)
input()
"""
    with (claude_exec_guard.guard() as guard,
          protected_claude.terminal([sys.executable, "-I", "-c", code], {}, lambda: None,
                                    exec_guard=guard, timeout=5) as master):
        protected_claude.observe(master, b"guard-ready", 5, threading.Event())
        assert guard.refused == 2  # x32 is denied directly by the filter


def test_exec_filter_rejects_foreign_abi_and_x32_with_errno():
    def action(arch, number, argument=0):
        data = {0: number, 4: arch, 16: argument}
        accumulator, index = 0, 0
        while True:
            opcode, yes, no, value = claude_exec_guard.FILTER[index]
            if opcode == 0x06:
                return value
            if opcode == 0x20:
                accumulator = data[value]
                index += 1
            else:
                matched = accumulator == value if opcode == 0x15 else accumulator >= value
                index += 1 + (yes if matched else no)

    denied = 0x00050000 | errno.EPERM
    for foreign in (0x40000003, 0xC00000B7):
        assert action(foreign, 11) == denied
        assert action(foreign, 358) == denied
    assert action(0xC000003E, 0x40000000 | 59) == denied
    assert action(0xC000003E, 0x40000000 | 322) == denied
    assert action(0xC000003E, 59) == action(0xC000003E, 322) == 0x7FC00000
    assert action(0xC000003E, 317) == action(0xC000003E, 157, 22) == denied
    assert action(0xC000003E, 0) == action(0xC000003E, 157, 15) == 0x7FFF0000


def test_listener_stays_live_until_early_leaders_orphan_is_reaped(tmp_path):
    import subprocess
    from pathlib import Path

    lane = Path(__file__).parent / "ordinary-stock-fixture/lane.py"
    worker = """
import os, sys, time
from pathlib import Path
root = Path(sys.argv[1])
if os.fork():
    while not (root / 'child').exists():
        time.sleep(.01)
    os._exit(0)
os.setsid()
(root / 'child').write_text(str(os.getpid()))
while not (root / 'release').exists():
    time.sleep(.01)
try:
    os.execve('/usr/bin/true', ['true'], {})
except OSError as error:
    (root / 'denial').write_text(str(error.errno))
while True:
    time.sleep(.1)
"""
    supervisor = """
import ctypes, errno, os, runpy, sys, time
from pathlib import Path
from types import SimpleNamespace
from woltspace import claude_exec_guard, protected_claude, protected_stock

root, lane = Path(sys.argv[1]), SimpleNamespace(**runpy.run_path(sys.argv[2]))
assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0

def descendant_reap():
    try:
        child = int((root / 'child').read_text())
        assert os.waitpid(child, os.WNOHANG) == (0, 0)  # orphan adopted after leader exit
        (root / 'release').touch()
        deadline = time.monotonic() + 3
        while not (root / 'denial').exists() and time.monotonic() < deadline:
            time.sleep(.01)
        assert int((root / 'denial').read_text()) == errno.EPERM
        assert guard.refused == 1
    finally:
        protected_stock.reap(lane)
    try:
        os.waitpid(child, os.WNOHANG)
    except ChildProcessError:
        return
    raise AssertionError('descendant not reaped')

with (claude_exec_guard.guard() as guard,
      protected_claude.terminal([sys.executable, '-I', '-c', sys.argv[3], str(root)], {}, lambda: None,
                                exec_guard=guard, reap_descendants=descendant_reap)):
    deadline = time.monotonic() + 3
    while not (root / 'child').exists() and time.monotonic() < deadline:
        time.sleep(.01)
    assert (root / 'child').exists()
    while os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT | os.WNOHANG) is None:
        assert time.monotonic() < deadline
        time.sleep(.01)
"""
    subprocess.run([sys.executable, "-c", supervisor, str(tmp_path), str(lane), worker], check=True, timeout=15)


@pytest.mark.parametrize("fault", ["mid-edit", "before-append", "disk-full", "none"])
def test_guarded_terminal_reaps_faulted_worker_and_preserves_history_prefix(tmp_path, fault):
    import os
    import signal

    home = tmp_path / "home"
    home.mkdir()
    rollout = tmp_path / "history"
    rollout.write_bytes(b"prior\n")
    protected_claude.bind_history(home, rollout)
    bound = home / ".claude/projects" / rollout.parent.name / rollout.name
    pid_file = tmp_path / "pid"
    edit = tmp_path / "edit"
    code = """
import errno, fcntl, os, sys
from pathlib import Path

fault, pid, edit, bound, original = sys.argv[1:]
Path(pid).write_text(str(os.getpid()))
with open(bound, "ab", buffering=0) as rollout:
    fd = rollout.fileno()
    assert os.fstat(fd).st_ino == os.stat(original).st_ino
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_APPEND
    with open(edit, "wb", buffering=0) as stream:
        stream.write(b"discardable")
        if fault == "mid-edit":
            print('fault-boundary', flush=True)
            input()
        stream.write(b" edit")
    if fault == "before-append":
        print('fault-boundary', flush=True)
        input()
    def append(descriptor, payload):
        assert descriptor == fd and payload == b"next turn\\n"
        if fault == "disk-full":
            raise OSError(errno.ENOSPC, "injected at rollout append")
        return os.write(descriptor, payload)
    try:
        append(fd, b"next turn\\n")
    except OSError as error:
        assert error.errno == errno.ENOSPC
    print('fault-boundary', flush=True)
    input()
"""
    with (claude_exec_guard.guard() as guard,
          protected_claude.terminal([sys.executable, "-I", "-c", code, fault, str(pid_file),
                                    str(edit), str(bound), str(rollout)],
                                    {}, lambda: None, exec_guard=guard) as master):
        protected_claude.observe(master, b"fault-boundary", 5, threading.Event())
        pid = int(pid_file.read_text())
        want = b"prior\nnext turn\n" if fault == "none" else b"prior\n"
        assert rollout.read_bytes() == want
        os.kill(pid, signal.SIGKILL)
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)
    assert rollout.read_bytes() == want
