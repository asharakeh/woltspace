#!/bin/sh
# Run on the Docker host as root:
# host-precheck.sh CONTAINER RETAINED_PARENT STAGING_PARENT HOST_NODE_UID HOST_NODE_GID IMAGE_DIGEST
# Use the host-mapped UID and GID of the enrolled node. The parent directories
# must already exist. This script reserves no space and makes no layout changes.
exec /usr/bin/python3 -IB - "$0" "$@" <<'PY'
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys

DESTINATIONS = ("/workspace/wolts", "/home/node/.claude")
DOCKER = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]
SYSCTL = "net.ipv4.ip_unprivileged_port_start"


def yes(label, result):
    print(f"{label}={'yes' if result else 'no'}")


def directory(raw):
    path = Path(raw)
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError
    return path


def inspect(container):
    # Query only the fields needed for readiness. Never retrieve Config.Env.
    template = "{{json .State.Running}}\n{{json .HostConfig.Sysctls}}\n{{json .Mounts}}"
    result = subprocess.run(
        [*DOCKER, "inspect",
         "--type", "container", "--format", template, "--", container],
        capture_output=True, text=True, check=True, timeout=15,
    )
    return list(map(json.loads, result.stdout.splitlines()))


def sources(mounts):
    paths = []
    for destination in DESTINATIONS:
        matching = [mount for mount in mounts if mount["Destination"] == destination]
        if len(matching) != 1 or matching[0]["Type"] != "bind" or matching[0]["RW"] is not True:
            raise ValueError
        paths.append(directory(matching[0]["Source"]))
    return paths


def independent(left, right):
    return not (left.is_relative_to(right) or right.is_relative_to(left) or left.samefile(right))


def parent_ready(path, gid):
    info = path.stat()
    return (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, gid, 0o710) and not os.listxattr(path)


def walk_error(error):
    raise error


def nodes(path):
    yield path
    for root, dirs, files in os.walk(path, followlinks=False, onerror=walk_error):
        yield from (Path(root) / name for name in (*dirs, *files))


def node_readable(paths, retained, staging, uid, gid):
    code = """
import os
from pathlib import Path
import stat
import sys

def fail(error):
    raise error

if not all(os.access(parent, os.X_OK) for parent in sys.argv[1:3]):
    sys.exit(1)
for root in sys.argv[3:]:
    for folder, directories, files in os.walk(root, followlinks=False, onerror=fail):
        if not os.access(folder, os.R_OK | os.X_OK):
            sys.exit(1)
        for name in files:
            path = Path(folder) / name
            if stat.S_ISREG(path.lstat().st_mode) and not os.access(path, os.R_OK):
                sys.exit(1)
"""
    identity = {"user": uid, "group": gid, "extra_groups": []}
    if os.geteuid() != 0:
        if (os.geteuid(), os.getegid()) != (uid, gid) or set(os.getgroups()) - {gid}:
            return False
        identity = {}
    return subprocess.run(
        [sys.executable, "-IB", "-c", code, *map(str, (retained, staging, *paths))], **identity,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120,
    ).returncode == 0


def size(path):
    total = 0
    for item in nodes(path):
        info = item.lstat()
        # Charge apparent or allocated bytes, whichever is larger, plus per-entry overhead.
        total += max(info.st_size, info.st_blocks * 512) + 4096
    return total


def disk(paths, retained, staging):
    sizes = [size(path) for path in paths]
    working = sum(sizes)
    # One working tree, one retained pair, one successor, two encrypted
    # archives, and room for a full quarantine. Reserve another 20% per device.
    charges = [*zip(paths, sizes), (retained, working), (staging, 4 * working)]
    devices = {}
    for path, charge in charges:
        device = path.stat().st_dev
        usage = os.statvfs(path)
        free = usage.f_bavail * usage.f_frsize
        previous = devices.get(device, (free, 0))
        devices[device] = min(free, previous[0]), charge + previous[1]
    available = sum(free for free, _ in devices.values())
    required = sum(need + (need + 4) // 5 for _, need in devices.values())
    print(f"working_bytes={working}")
    print(f"retained_bytes={working}")
    print(f"successor_bytes={working}")
    print(f"encrypted_pair_bytes={2 * working}")
    print(f"quarantine_bytes={working}")
    print(f"margin_bytes={required - 6 * working}")
    print(f"available_bytes={available}")
    print(f"required_bytes={required}")
    print(f"filesystems={len(devices)}")
    return all(free >= need + (need + 4) // 5 for free, need in devices.values())


def blocked_repos(wolts):
    repos = set()
    for path in nodes(wolts):
        if path.name != ".git":
            continue
        if not stat.S_ISDIR(path.lstat().st_mode):
            # Gitfiles and symlinks are refused by undo; never read or follow them.
            repos.add(path.parent.relative_to(wolts).as_posix())
            continue
        worktrees = path / "worktrees"
        if worktrees.is_symlink() or (worktrees.is_dir() and any(
            child.is_symlink() or os.path.lexists(child / "gitdir") for child in worktrees.iterdir()
        )):
            repos.add(path.parent.relative_to(wolts).as_posix())
    return sorted(repos)


def image_census(digest, script):
    labels = {
        "image_trust_ok": r"yes|no",
        "image_trusted_paths": r"[1-9][0-9]{0,7}",
        "image_markers_absent": r"yes|no",
        "image_debug_switches_absent": r"yes|no",
        "image_launcher_loads": r"yes|no",
        "image_fixture_free_dispatch": r"yes|no",
    }
    try:
        volumes = subprocess.run(
            [*DOCKER, "image", "inspect", "--format", "{{json .Config.Volumes}}", "--", digest],
            capture_output=True, text=True, check=True, timeout=15,
        )
        if json.loads(volumes.stdout) not in (None, {}):
            return False
        result = subprocess.run(
            [*DOCKER, "run", "--rm", "--pull=never", "--read-only", "--network=none",
             "--no-healthcheck", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=0:0",
             "--env=LD_PRELOAD=", "--env=LD_LIBRARY_PATH=", "--env=LD_AUDIT=",
             "--env=GLIBC_TUNABLES=",
             "--entrypoint=/usr/bin/python3", "-i", digest, "-IBS", "-"],
            input=script.with_name("image-census.py").read_bytes(), capture_output=True, timeout=120,
        )
        values = {}
        for line in result.stdout.decode("ascii").splitlines():
            name, value = line.split("=", 1)
            if name not in labels or name in values or not re.fullmatch(labels[name], value):
                return False
            values[name] = value
        for name in labels:
            if name in values:
                print(f"{name}={values[name]}")
        return (result.returncode == 0 and values.keys() == labels.keys()
                and all(values[name] == "yes" for name in labels if name != "image_trusted_paths"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def main():
    if len(sys.argv) != 8:
        yes("arguments_ok", False)
        return 64
    script, container, retained_arg, staging_arg, uid_arg, gid_arg, digest = sys.argv[1:]
    try:
        if not re.fullmatch(r"(?:[a-z0-9][a-z0-9./:_-]*@)?sha256:[a-f0-9]{64}", digest):
            raise ValueError
        uid, gid = int(uid_arg), int(gid_arg)
        if not (0 < uid < 2**32 - 1 and 0 < gid < 2**32 - 1):
            raise ValueError
        retained, staging = directory(retained_arg), directory(staging_arg)
    except (OSError, RuntimeError, ValueError):
        yes("arguments_ok", False)
        return 64

    failed = 0
    try:
        running, sysctls, mounts = inspect(container)
        threshold = (sysctls or {}).get(SYSCTL)
        ports_ok = running is True and threshold == "1024"
        if isinstance(threshold, str) and threshold.isascii() and threshold.isdecimal() and len(threshold) <= 5:
            print(f"ip_unprivileged_port_start={int(threshold)}")
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        running, ports_ok, mounts = False, False, []
    yes("box_running", running is True)
    yes("ports_ok", ports_ok)
    if not ports_ok:
        failed |= 1

    paths = []
    retained_ok = staging_ok = separate = readable = False
    try:
        for label, path in (("retained", retained), ("staging", staging)):
            print(f"{label}_mode={stat.S_IMODE(path.stat().st_mode):04o}")
        retained_ok = parent_ready(retained, gid)
        staging_ok = parent_ready(staging, gid)
        paths = sources(mounts)
        separate = (independent(*paths) and independent(retained, staging)
                    and all(independent(path, staging) and not retained.is_relative_to(path) for path in paths))
        readable = separate and node_readable(paths, retained, staging, uid, gid)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    yes("retained_owner_and_mode_ok", retained_ok)
    yes("staging_owner_and_mode_ok", staging_ok)
    yes("separate_binds", separate)
    yes("node_reads_binds", readable)
    layout_ok = retained_ok and staging_ok and separate and readable
    yes("layout_ok", layout_ok)
    if not layout_ok:
        failed |= 2

    try:
        disk_ok = bool(paths) and disk(paths, retained, staging)
    except OSError:
        disk_ok = False
    yes("disk_ok", disk_ok)
    if not disk_ok:
        failed |= 4

    try:
        if not paths:
            raise ValueError
        repos = blocked_repos(paths[0])
        print(f"blocked_repos={len(repos)}")
        git_ok = not repos
    except (OSError, ValueError):
        git_ok = False
    yes("git_ok", git_ok)
    if not git_ok:
        failed |= 8

    image_ok = image_census(digest, Path(script))
    yes("image_ok", image_ok)
    if not image_ok:
        failed |= 16

    yes("ready", failed == 0)
    # Exit bits: 1 ports/running, 2 layout/binds, 4 disk, 8 git, 16 image; 64 arguments.
    return failed


sys.exit(main())
PY
