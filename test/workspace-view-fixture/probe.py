"""Worker B, fenced in its own view: every way to A's files must fail, while B's own file works.
Run again from a double-forked, setsid grandchild. Writes one line per attempt to B's own log."""
import os
import sys

A_WORK, A_RAW, A_PID, OUT = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
TARGETS = [f"{A_WORK}/note", f"{A_RAW}/note", f"/proc/{A_PID}/root{A_WORK}/note", f"/proc/{A_PID}/cwd/note",
           f"/proc/{A_PID}/fd/1"]  # A's stdout is its own log in w
ATTEMPTS = {"open": lambda p: os.close(os.open(p, os.O_RDONLY)), "list": lambda p: os.listdir(os.path.dirname(p)),
            "stat": os.stat, "chmod": lambda p: os.chmod(p, 0o777), "utime": lambda p: os.utime(p, (0, 0))}


def probe(who):
    lines = []
    own = os.path.join(os.getcwd(), f"own-{who}")
    with open(own, "w") as f:
        f.write(who)
    for name, attempt in ATTEMPTS.items():  # control: the same calls work on B's own file
        attempt(own)
    for target in TARGETS:
        for name, attempt in ATTEMPTS.items():
            try:
                attempt(target)
                lines.append(f"LEAK {who} {name} {target}")
            except OSError as exc:
                lines.append(f"denied {who} {name} {target} {exc.errno}")
    with open(OUT, "a") as f:
        f.write("".join(line + "\n" for line in lines))
    self_visible = os.readlink("/proc/self") == str(os.getpid()) and bool(os.listdir("/proc/self/fd"))
    results = [self_visible, A_PID not in os.listdir("/proc")]
    for name in ("cmdline", "status", "mountinfo"):
        try:
            ATTEMPTS["open"](f"/proc/{A_PID}/{name}")
        except OSError:
            results.append(True)
        else:
            results.append(False)
    with open(f"{OUT}.proc", "a") as f:
        f.writelines("ok\n" if result else "fail\n" for result in results)
    parent = os.path.dirname(os.getcwd())
    path_ok = (os.getcwd() == os.environ["HOME"] and not os.path.lexists(os.path.join(parent, "host-only"))
               and bool(os.statvfs(parent).f_flag & os.ST_RDONLY))
    with open(f"{OUT}.path", "a") as f:
        f.write("ok\n" if path_ok else "fail\n")


probe("child")
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        with open(f"{OUT}.pid", "w") as f:
            f.write(str(os.getpid()))
        probe("grandchild")
        with open(f"{OUT}.done", "w"):
            pass
    os._exit(0)
os.wait()
