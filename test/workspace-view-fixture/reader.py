"""The broker stand-in: no capability, its own uid. Reads one granted file of a worker's w by the raw
store path, a part at a time without links, and prints its sha256; anything odd is refused."""
import hashlib
import os
import stat
import sys

STORE, PRINCIPAL, PATH, WORKER = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
LIMIT, DIR = 32768, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def refuse(reason):
    print("refused", reason)
    sys.exit(1)


with open("/proc/self/status") as status:  # no capability at all, or no answer
    if next(x for x in status if x.startswith("CapEff:")).split()[1].strip("0"):
        refuse("capabilities")
with open(os.path.join(STORE, "grants")) as grants:  # broker-owned policy: "<principal> <path>" lines
    if f"{PRINCIPAL} {PATH}" not in grants.read().splitlines():
        refuse("no grant")
parts = PATH.split("/")
if any(p in ("", ".", "..") for p in parts):
    refuse("path")
fd = os.open(STORE, DIR)
device = os.fstat(fd).st_dev
try:
    for i, part in enumerate([PRINCIPAL, "w", *parts]):
        last = i == len(parts) + 1
        child = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | (0 if last else os.O_DIRECTORY),
                        dir_fd=fd)
        os.close(fd)
        fd = child
        info = os.fstat(fd)
        owner = os.geteuid() if i == 0 else WORKER  # the id directory is ours; w and below the worker's
        if info.st_uid != owner or info.st_dev != device:
            refuse("owner or device")
        if last and (not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT):
            refuse("not a small regular file")
    data = b""
    while len(data) <= LIMIT and (chunk := os.read(fd, LIMIT + 1 - len(data))):
        data += chunk
    if len(data) > LIMIT:
        refuse("too large")
except OSError as exc:
    refuse(type(exc).__name__)
print(hashlib.sha256(data).hexdigest())
