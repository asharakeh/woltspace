"""Trusted filesystem custody for a protected worker's native login."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat

from .protected_project_roots import _mount_id, _open_project

ROOT_OWNER = (0, 0)
CREDENTIALS = {"claude": ".credentials.json", "codex": "auth.json"}
RESERVED_ENGINES = frozenset({"antigravity"})
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_PRINCIPAL = re.compile(r"p-[0-9a-f]{32}")
_STATE_TEMP = re.compile(r"\.generation-[0-9a-f]{24}")
_STATES = frozenset({"ready", "leased", "removing"})
_MAX_GENERATION = (1 << 63) - 1


class LoginStoreRefused(ValueError):
    """The public contract deliberately has one refusal for unsafe custody."""


def _refuse():
    return LoginStoreRefused("refused")


def _check(fd, kind, mode, owner, mount):
    info = os.fstat(fd)
    if (not kind(info.st_mode) or stat.S_IMODE(info.st_mode) != mode
            or (info.st_uid, info.st_gid) != owner or _mount_id(fd) != mount
            or (kind is stat.S_ISREG and info.st_nlink != 1)):
        raise _refuse()


def _directory(parent, name, owner, mount, cleanup, *, create=False):
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        else:
            with ExitStack() as made:
                descriptor = os.open(name, _DIRECTORY, dir_fd=parent)
                made.callback(os.close, descriptor)
                os.fchown(descriptor, *owner)
                os.fsync(parent)
    descriptor = os.open(name, _DIRECTORY, dir_fd=parent)
    cleanup.callback(os.close, descriptor)
    _check(descriptor, stat.S_ISDIR, 0o700, owner, mount)
    return descriptor


def _read_state(parent, mount):
    try:
        fd = os.open("generation", os.O_RDONLY | _FILE, dir_fd=parent)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        _check(fd, stat.S_ISREG, 0o600, ROOT_OWNER, mount)
        raw = stream.read(256)
        record = json.loads(raw)
    if (not isinstance(record, list) or len(record) != 2 or type(record[0]) is not int
            or not 0 <= record[0] <= _MAX_GENERATION or record[1] not in _STATES):
        raise _refuse()
    return tuple(record)


def _write_state(parent, generation, state):
    temp = ".generation-" + secrets.token_hex(12)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(json.dumps([generation, state]).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, "generation", src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try:
            os.unlink(temp, dir_fd=parent)
        except FileNotFoundError:
            pass



def _clear_abandoned_state_writes(parent, mount, names):
    abandoned = {name for name in names if _STATE_TEMP.fullmatch(name)}
    for name in abandoned:
        fd = os.open(name, os.O_PATH | _FILE, dir_fd=parent)
        try:
            _check(fd, stat.S_ISREG, 0o600, ROOT_OWNER, mount)
            os.unlink(name, dir_fd=parent)
        finally:
            os.close(fd)
    if abandoned:
        os.fsync(parent)
    return names - abandoned

def _credential_status(leaf, expected, owner, mount):
    files = os.listdir(leaf)
    if not files:
        return "absent"
    if files != [expected]:
        raise _refuse()
    fd = os.open(expected, os.O_PATH | _FILE, dir_fd=leaf)
    try:
        _check(fd, stat.S_ISREG, 0o600, owner, mount)
    finally:
        os.close(fd)
    return "present"


@dataclass
class LoginLease:
    generation: int
    descriptor: int
    _parent: int
    _mount: int
    _cleanup: ExitStack

    def finish(self, *, reaped, unmounted):
        """Release only with explicit proof from the trusted launch supervisor."""
        if self.descriptor < 0 or not (reaped is True and unmounted is True):
            raise _refuse()
        try:
            if _read_state(self._parent, self._mount) != (self.generation, "leased"):
                raise _refuse()
            _write_state(self._parent, self.generation, "ready")
        finally:
            self.descriptor = -1
            self._parent = -1
            self._cleanup.close()


class LoginStores:
    def __init__(self, root: Path, worker: tuple[int, int]):
        self.root = root
        self.worker = worker

    @contextmanager
    def _locked(self, principal, engine, *, create=False):
        if not isinstance(principal, str) or not _PRINCIPAL.fullmatch(principal) or engine not in CREDENTIALS:
            raise _refuse()
        with ExitStack() as cleanup:
            try:
                pin = _open_project(self.root, cleanup)
                mount = _mount_id(pin)
                root = _directory(pin, ".", ROOT_OWNER, mount, cleanup)
            except (OSError, ValueError):
                raise _refuse() from None
            principal_fd = _directory(root, principal, ROOT_OWNER, mount, cleanup, create=create)
            parent = _directory(principal_fd, engine, ROOT_OWNER, mount, cleanup, create=create)
            lock = os.open("lock", os.O_RDWR | os.O_CREAT | _FILE, 0o600, dir_fd=parent)
            cleanup.callback(os.close, lock)
            _check(lock, stat.S_ISREG, 0o600, ROOT_OWNER, mount)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state = _read_state(parent, mount)
            names = _clear_abandoned_state_writes(parent, mount, set(os.listdir(parent)))
            if names - {"lock", "generation", "credentials", "retired"}:
                raise _refuse()
            if state is None:
                if names != {"lock"}:
                    raise _refuse()
                state = (0, "ready")
                if create:
                    _write_state(parent, *state)
            elif "retired" in names and state[1] != "removing":
                raise _refuse()
            yield parent, mount, state, cleanup

    def status(self, principal, engine):
        try:
            with self._locked(principal, engine) as (parent, mount, state, cleanup):
                if state[1] != "ready":
                    return "refused"
                leaf = _directory(parent, "credentials", self.worker, mount, cleanup)
                return _credential_status(leaf, CREDENTIALS[engine], self.worker, mount)
        except FileNotFoundError:
            return "absent"
        except (OSError, ValueError, TypeError):
            return "refused"

    def acquire(self, principal, engine):
        try:
            with self._locked(principal, engine, create=True) as (parent, mount, state, cleanup):
                generation, phase = state
                if phase != "ready" or generation == _MAX_GENERATION:
                    raise _refuse()
                leaf = _directory(parent, "credentials", self.worker, mount, cleanup, create=True)
                _credential_status(leaf, CREDENTIALS[engine], self.worker, mount)
                generation += 1
                _write_state(parent, generation, "leased")
                return LoginLease(generation, leaf, parent, mount, cleanup.pop_all())
        except (OSError, ValueError, TypeError):
            raise _refuse() from None

    def remove(self, principal, engine, *, expected_generation):
        """Remove only the generation bound to this authorized owner request."""
        if type(expected_generation) is not int or not 0 <= expected_generation < _MAX_GENERATION:
            return "refused"
        try:
            with self._locked(principal, engine) as (parent, mount, state, cleanup):
                generation, phase = state
                if phase == "ready" and generation == expected_generation:
                    leaf = _directory(parent, "credentials", self.worker, mount, cleanup)
                    _credential_status(leaf, CREDENTIALS[engine], self.worker, mount)
                    generation += 1
                    _write_state(parent, generation, "removing")
                elif phase != "removing" or generation != expected_generation + 1:
                    return "refused"
                names = set(os.listdir(parent))
                if {"credentials", "retired"} <= names:
                    return "refused"
                if "credentials" in names:
                    os.rename("credentials", "retired", src_dir_fd=parent, dst_dir_fd=parent)
                    os.fsync(parent)
                if "retired" in names or "credentials" in names:
                    retired = _directory(parent, "retired", self.worker, mount, cleanup)
                    if _credential_status(retired, CREDENTIALS[engine], self.worker, mount) == "present":
                        os.unlink(CREDENTIALS[engine], dir_fd=retired)
                        os.fsync(retired)
                    os.rmdir("retired", dir_fd=parent)
                    os.fsync(parent)
                _write_state(parent, generation, "ready")
                return "absent"
        except FileNotFoundError:
            return "absent"
        except (OSError, ValueError, TypeError):
            return "refused"
