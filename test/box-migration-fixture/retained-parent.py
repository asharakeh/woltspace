"""Host step before stopped Box conversion: the retained parent gives node group search only."""

import os
import stat
import sys
from pathlib import Path

MODE = 0o710


def grant(path, gid, *, owner=0):
    """Set the retained parent to <owner>:<gid> 0710; refuse a path that could grant more."""
    if not path.is_absolute() or path != Path(os.path.normpath(path)):
        raise ValueError("retained parent must be an absolute normalized path")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner:
        raise ValueError("retained parent must be a real directory owned by root")
    if os.listxattr(path, follow_symlinks=False):
        raise ValueError("retained parent must carry no ACL or extended attribute")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("retained parent changed")
        # Close the parent to its owner, move it to the node group, and only then open group search:
        # neither the previous group nor the node group ever holds more than search.
        for step, want in (("mode", (owner, info.st_gid, 0o700)), ("group", (owner, gid, 0o700)),
                           ("search", (owner, gid, MODE))):
            try:
                if step == "group":
                    os.fchown(fd, owner, gid)
                else:
                    os.fchmod(fd, want[2])
            except OSError:
                raise ValueError(f"retained parent {step} step failed") from None
            now = os.fstat(fd)
            if (now.st_uid, now.st_gid, stat.S_IMODE(now.st_mode)) != want:
                raise ValueError(f"retained parent {step} step did not verify")
    finally:
        os.close(fd)


def main():
    if os.geteuid() != 0 or len(sys.argv) != 3 or not sys.argv[2].isdigit():
        raise SystemExit("usage (root): retained-parent.py <absolute parent> <node gid>")
    grant(Path(sys.argv[1]), int(sys.argv[2]))


if __name__ == "__main__":
    main()
