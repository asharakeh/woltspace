"""Read-only prerequisites for the fixture's fixed host paths."""

import os
import stat
import sys
from collections import Counter
from pathlib import Path


def violations(path, kind):
    try:
        if kind == "resolved":
            path = path.resolve(strict=True)
        info = path.lstat()
    except (OSError, RuntimeError):
        return ["unavailable"]
    mode = info.st_mode
    if kind == "directory":
        type_ok = stat.S_ISDIR(mode)
    elif kind == "file":
        type_ok = stat.S_ISREG(mode)
    elif kind == "entry":
        type_ok = stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)
    else:
        type_ok = stat.S_ISREG(mode) or (kind == "link" and stat.S_ISLNK(mode))
    flags = [flag for flag, violation in (
        ("type", not type_ok), ("owner-nonroot", info.st_uid != 0), ("group-nonroot", info.st_gid != 0),
    ) if violation]
    if not stat.S_ISLNK(mode):
        flags.extend(flag for flag, bit in (
            ("g-write", stat.S_IWGRP), ("o-write", stat.S_IWOTH),
            ("setuid", stat.S_ISUID), ("setgid", stat.S_ISGID),
        ) if mode & bit)
    return flags


def host_anchors():
    return (
        ("host-root", Path("/"), "directory"),
        ("host-etc", Path("/etc"), "directory"),
        ("host-opt", Path("/opt"), "directory"),
        ("host-usr", Path("/usr"), "directory"),
        ("host-usr-bin", Path("/usr/bin"), "directory"),
        ("host-python", Path("/usr/bin/python3"), "link"),
        ("host-python-real", Path("/usr/bin/python3"), "resolved"),
    )


def installed_role(parts):
    if parts == ("pyvenv.cfg",):
        return "venv-config"
    if parts[0] == "bin":
        return "venv-bin"
    if "site-packages" in parts:
        if "__pycache__" in parts:
            return "venv-pycache"
        if any(part.endswith(".dist-info") for part in parts):
            return "venv-dist"
        return "venv-site"
    if parts[0] in ("lib", "lib64"):
        return "venv-lib"
    return "venv-other"


def installed_tree():
    root = Path("/opt/woltspace")
    yield "venv-root", root, "directory"
    yield "config-root", Path("/etc/woltspace"), "directory"
    yield "config-bootstrap", Path("/etc/woltspace/native-bootstrap.py"), "file"

    def walk_error(error):
        raise error

    for directory, subdirectories, filenames in os.walk(root, onerror=walk_error, followlinks=False):
        for name in (*subdirectories, *filenames):
            path = Path(directory) / name
            yield installed_role(path.relative_to(root).parts), path, "entry"


if __name__ == "__main__":
    if sys.argv[1:] == ["installed-tree"]:
        checks = installed_tree()
    elif len(sys.argv) == 1:
        checks = host_anchors()
    else:
        raise SystemExit(1)
    counts = Counter()
    try:
        for phase, path, kind in checks:
            counts.update((phase, flag) for flag in violations(path, kind))
    except (OSError, RuntimeError):
        counts["venv-walk", "unavailable"] += 1
    for (phase, flag), count in sorted(counts.items()):
        print(f"::error::broker-smoke phase={phase}-{flag} line=1")
        print(f"{phase} {flag} count={count}")
    if counts:
        raise SystemExit(1)
    print("PASS compatible native service path permissions")
