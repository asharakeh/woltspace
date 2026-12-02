"""Temporarily harden the exact disposable runner install parent."""

import base64
import json
import os
import stat
import sys
from pathlib import Path

ACLS = {"system.posix_acl_access", "system.posix_acl_default"}


def attributes(fd):
    return {name: os.getxattr(fd, name) for name in ACLS.intersection(os.listxattr(fd))}


def change(operation, directory, expected, state, *, owner=(0, 0)):
    fd = os.open(directory, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != expected or (info.st_uid, info.st_gid) != owner:
            raise ValueError("disposable install parent changed")
        if operation == "normalize":
            mode = stat.S_IMODE(info.st_mode)
            saved = attributes(fd)
            payload = {"mode": mode, "acls": {key: base64.b64encode(value).decode() for key, value in saved.items()}}
            state_fd = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(state_fd, "w") as stream:
                json.dump(payload, stream)
                stream.flush()
                os.fsync(stream.fileno())
            state_parent = os.open(state.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fsync(state_parent)
            finally:
                os.close(state_parent)
            mode &= ~0o022
            current = {}
        elif operation == "restore":
            source = os.open(state, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(source) as stream:
                record = os.fstat(stream.fileno())
                if (not stat.S_ISREG(record.st_mode) or record.st_nlink != 1
                        or (record.st_uid, record.st_gid) != owner or stat.S_IMODE(record.st_mode) != 0o600):
                    raise ValueError("invalid disposable ACL snapshot")
                payload = json.load(stream)
            mode = payload["mode"]
            current = {key: base64.b64decode(value, validate=True) for key, value in payload["acls"].items()}
            if not current.keys() <= ACLS:
                raise ValueError("invalid disposable ACL name")
        else:
            raise ValueError("invalid disposable ACL operation")
        for name in attributes(fd).keys() - current.keys():
            os.removexattr(fd, name)
        os.fchmod(fd, mode)
        for name, raw in current.items():
            os.setxattr(fd, name, raw)
        actual = directory.lstat()
        if ((actual.st_dev, actual.st_ino) != expected or (actual.st_uid, actual.st_gid) != owner
                or stat.S_IMODE(actual.st_mode) != mode or attributes(fd) != current):
            raise ValueError("disposable install parent readback failed")
        os.fsync(fd)
    finally:
        os.close(fd)


if __name__ == "__main__":
    operation, device, inode, snapshot = sys.argv[1:]
    change(operation, Path("/opt"), (int(device), int(inode)), Path(snapshot))
