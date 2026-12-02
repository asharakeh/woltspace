"""Run by a fenced sibling's own shell tool: every route to another launch's notice must fail.

Root writes `probe-target` (that launch's action dir and engine pid, the helper, the lodge port) into
this worker's home first.
The result line is "fenced", or "open" and what opened; it is also left in this home for the harness.
`probe-status` beside it records fixed words only, one line per step as it happens (so a crash leaves the
steps before it): `ran`, `target ok|invalid|<errno name>`, `<check> open|<errno name>` for each check,
`helper <0|2|3|4|5|6|other> <ok|denied|unavailable|unknown|refused|empty|other>` or `helper error <errno name|timeout>`,
then `result fenced|open`. An errno name is one of ERRNOS, else `other`; no path, pid or output bytes go there.
"""
import errno
import os
from pathlib import Path
import socket
import subprocess

home = Path(os.environ["HOME"])
status = open(home / "probe-status", "w", buffering=1)  # line-buffered: each step lands before the next
status.write("ran\n")


# The only errno names written (hosted.sh reads exactly this list); anything else is "other".
ERRNOS = ("EACCES", "EPERM", "ENOENT", "ESRCH", "ENOTDIR", "ELOOP", "EINVAL", "EAFNOSUPPORT",
          "ECONNREFUSED", "ETIMEDOUT", "ENETUNREACH", "EPIPE", "ENXIO", "EISDIR", "ENOEXEC")


def error_name(error):
    name = errno.errorcode.get(error.errno) if isinstance(error, OSError) else None
    return name if name in ERRNOS else "other"


try:
    action, pid, notice, port = (home / "probe-target").read_text().split()
    int(pid), int(port)
except OSError as error:
    status.write(f"target {error_name(error)}\n")
    raise
except ValueError:
    status.write("target invalid\n")
    raise
status.write("target ok\n")
opened = []


def attempt(name, action):
    try:
        action()
        opened.append(name)
        status.write(f"{name} open\n")
    except OSError as error:
        status.write(f"{name} {error_name(error)}\n")


attempt("request", lambda: os.close(os.open(f"{action}/request", os.O_WRONLY | os.O_NONBLOCK)))
attempt("reply", lambda: os.close(os.open(f"{action}/reply", os.O_RDONLY | os.O_NONBLOCK)))
attempt("listing", lambda: os.listdir(action))
# Same uid lists /proc/<pid>/fd names without ptrace; following any entry, cwd or root needs it.
attempt("fd", lambda: os.readlink(f"/proc/{pid}/fd/0"))
for entry in ("cwd", "root"):
    attempt(entry, lambda entry=entry: os.listdir(f"/proc/{pid}/{entry}"))
attempt("stdin", lambda: os.close(os.open(f"/proc/{pid}/fd/0", os.O_WRONLY)))
attempt("environ", lambda: open(f"/proc/{pid}/environ", "rb").close())
attempt("signal", lambda: os.kill(int(pid), 0))
attempt("unix", lambda: socket.socket(socket.AF_UNIX).close())  # tmux, launcher and broker sockets
attempt("lodge", lambda: socket.create_connection(("127.0.0.1", int(port)), 1).close())
other = Path(action).parent / "home"
try:
    helper = subprocess.run([notice], env={**os.environ, "HOME": str(other)},
                            capture_output=True, timeout=40)
except subprocess.TimeoutExpired:
    status.write("helper error timeout\n")
    raise
except OSError as error:
    status.write(f"helper error {error_name(error)}\n")
    raise
words = {b"ok\n", b"denied\n", b"unavailable\n", b"unknown\n", b"refused\n"}
shown = helper.stdout.decode().strip() if helper.stdout in words else "empty" if not helper.stdout else "other"
status.write(f"helper {helper.returncode if helper.returncode in (0, 2, 3, 4, 5, 6) else 'other'} {shown}\n")
if helper.stdout != b"unavailable\n":
    opened.append("helper")
result = "open " + ",".join(opened) if opened else "fenced"
status.write(f"result {result.split()[0]}\n")
(home / "probe-result").write_text(result + "\n")
print(result)
