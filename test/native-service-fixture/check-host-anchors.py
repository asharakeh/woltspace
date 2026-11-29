"""Read-only prerequisites for the fixture's fixed host paths."""

import stat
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


if __name__ == "__main__":
    checks = (
        ("host-root", Path("/"), "directory"),
        ("host-etc", Path("/etc"), "directory"),
        ("host-opt", Path("/opt"), "directory"),
        ("host-usr", Path("/usr"), "directory"),
        ("host-usr-bin", Path("/usr/bin"), "directory"),
        ("host-python", Path("/usr/bin/python3"), "link"),
        ("host-python-real", Path("/usr/bin/python3"), "resolved"),
    )
    failed = False
    for phase, path, kind in checks:
        for flag in violations(path, kind):
            print(f"::error::broker-smoke phase={phase}-{flag} line=1")
            failed = True
    if failed:
        raise SystemExit(1)
    print("PASS compatible native service host anchors")
