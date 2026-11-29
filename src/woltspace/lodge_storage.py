"""Serialize container admission against an offline operation on its data mount."""

from contextlib import contextmanager
import fcntl
import os


@contextmanager
def data_lock(root, *, exclusive):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)
