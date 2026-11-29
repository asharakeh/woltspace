"""Serialize container admission against an offline operation on its data mount."""

from contextlib import ExitStack, contextmanager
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



@contextmanager
def startup_data_locks(volume, root, *, prepare):
    """Lock the containing volume and the writable root in that order."""
    existing = root if root.exists() else next(parent for parent in root.parents if parent.exists())
    with ExitStack() as stack:
        held = []
        if volume in root.parents and volume.is_dir() and volume != existing:
            held.append(stack.enter_context(data_lock(volume, exclusive=False)))
        held.append(stack.enter_context(data_lock(existing, exclusive=False)))
        if existing != root and prepare:
            root.mkdir(parents=True, exist_ok=True)
            held.append(stack.enter_context(data_lock(root, exclusive=False)))
        yield held
