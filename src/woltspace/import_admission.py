"""Host-controlled admission for a stopped protected workspace migration.

A trusted supervisor supplies durable enrollment and verified storage identity.
The node tree, process environment and caller's isolation flag cannot supply
that authority. The supervisor must hold the startup context for its lifetime.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from enum import Enum
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from . import broker_startup, dummy_broker
from .lodge_storage import startup_data_locks
from .protected_backup import offline_lock

ROOT_UID = 0
MAX_RECORD = 8192
LODGE_ID = re.compile(r"[0-9a-f]{32}")
PAIR_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
SHA256 = re.compile(r"[0-9a-f]{64}")


class Admission(Enum):
    LEGACY = "legacy"
    COMMITTED = "committed"
    PREPARING = "preparing"
    UNAVAILABLE = "unavailable"
    FLAG_OFF = "migrated-isolation-off"

    @property
    def allowed(self):
        return self in {Admission.LEGACY, Admission.COMMITTED}


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


@dataclass(frozen=True)
class RecoveryIdentity:
    lodge: str
    generation: int
    pair: str
    normal_sha256: str
    protected_sha256: str
    migrated: tuple[str, ...]

    def __post_init__(self):
        if (not _matches(LODGE_ID, self.lodge) or type(self.generation) is not int
                or not 0 < self.generation < 2 ** 63 or not _matches(PAIR_ID, self.pair)
                or not _matches(SHA256, self.normal_sha256) or not _matches(SHA256, self.protected_sha256)
                or not isinstance(self.migrated, tuple) or not 0 < len(self.migrated) <= dummy_broker.CAPACITY
                or any(not _matches(dummy_broker.PRINCIPAL, pid) for pid in self.migrated)
                or tuple(sorted(set(self.migrated))) != self.migrated):
            raise ValueError("invalid protected migration identity")


def _separate_authority(parent, data_root):
    authority, data = parent.resolve(), data_root.resolve(strict=True)
    if authority == data or data in authority.parents or authority in data.parents:
        raise ValueError("migration authority must be outside the lodge data volume")


@contextmanager
def _host_directory(parent, *, exclusive):
    broker_startup.protected(parent)
    fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (ROOT_UID, ROOT_UID, 0o700):
            raise ValueError("unsafe migration authority directory")
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def _read_record(parent_fd, name, lodge):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent_fd)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (ROOT_UID, ROOT_UID, 0o600)):
            raise ValueError("unsafe migration record")
        raw = stream.read(MAX_RECORD + 1)
    if len(raw) > MAX_RECORD:
        raise ValueError("migration record exceeds its bound")
    record = json.loads(raw, object_pairs_hook=dummy_broker._unique)
    if (not isinstance(record, dict) or record.keys() != {"state", "identity"}
            or record["state"] not in ("preparing", "committed") or not isinstance(record["identity"], dict)):
        raise ValueError("invalid migration record")
    payload = record["identity"]
    if not isinstance(payload.get("migrated"), list):
        raise ValueError("invalid migration principal list")
    identity = RecoveryIdentity(**{**payload, "migrated": tuple(payload["migrated"])})
    if identity.lodge != lodge:
        raise ValueError("migration record names a different lodge")
    return record["state"], identity


def _publish(parent, parent_fd, name, state, identity):
    with tempfile.NamedTemporaryFile(dir=parent, prefix=".migration-", delete=False) as stream:
        temporary = Path(stream.name).name
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write((json.dumps({"state": state, "identity": asdict(identity)}, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass


def record_transition(parent, data_root, identity, state, verify_stopped, *, wolts_dir=None):
    """Record an exact intent or commit, after a trusted stopped verification."""
    if not isinstance(identity, RecoveryIdentity) or state not in ("preparing", "committed"):
        raise ValueError("invalid protected migration transition")
    _separate_authority(parent, data_root)
    name = identity.lodge + ".json"
    with offline_lock(data_root, wolts_dir=wolts_dir), _host_directory(parent, exclusive=True) as fd:
        if verify_stopped() is not True:  # affirmative proof under the same lease as the write
            raise ValueError("protected migration requires a stopped lodge")
        previous = _read_record(fd, name, identity.lodge)
        if previous == (state, identity):
            os.fsync(fd)  # also settles a retry after rename but before directory sync
            return
        if state == "preparing":
            if previous is not None:
                prior_state, prior = previous
                if (prior_state != "committed" or identity.generation != prior.generation + 1
                        or not set(prior.migrated) <= set(identity.migrated)):
                    raise ValueError("conflicting protected migration generation")
        elif previous != ("preparing", identity):
            raise ValueError("protected migration has no matching intent")
        _publish(parent, fd, name, state, identity)


def _decision(record, enrolled, observed, isolated):
    if record is None:
        return Admission.LEGACY if not enrolled and observed is None else Admission.UNAVAILABLE
    state, identity = record
    if not enrolled or (observed is not None and observed != identity):
        return Admission.UNAVAILABLE
    if state == "preparing":
        return Admission.PREPARING
    if observed is None:
        return Admission.UNAVAILABLE
    return Admission.COMMITTED if isolated else Admission.FLAG_OFF


@contextmanager
def startup_admission(parent, data_root, lodge, *, enrolled, isolated, observe_storage, wolts_dir=None):
    """Evaluate admission under the common startup lease, holding it across use.

    The trusted observation callback runs under the lease. It must return the
    verified identity of both available storage members and their recovery
    lineage, or None if either is absent. Archive files alone are not proof
    of the installed storage generation.
    """
    if not _matches(LODGE_ID, lodge) or type(enrolled) is not bool or type(isolated) is not bool:
        raise ValueError("invalid migration admission inputs")
    with ExitStack() as stack:
        admission = Admission.UNAVAILABLE
        try:
            _separate_authority(parent, data_root)
            if not data_root.is_dir() or (wolts_dir is not None and
                                         (data_root not in wolts_dir.parents and wolts_dir != data_root)):
                raise ValueError("invalid migration data root")
            stack.enter_context(startup_data_locks(data_root, wolts_dir or data_root, prepare=False))
            if enrolled and wolts_dir is not None and not wolts_dir.is_dir():
                raise ValueError("enrolled lodge storage is unavailable")
            try:
                fd = stack.enter_context(_host_directory(parent, exclusive=False))
            except FileNotFoundError:
                if os.path.lexists(parent):
                    raise
                broker_startup.protected(parent.parent)
                record = None
            else:
                record = _read_record(fd, lodge + ".json", lodge)
            observed = observe_storage()
            if observed is not None and type(observed) is not RecoveryIdentity:
                raise ValueError("unverified migration storage identity")
            admission = _decision(record, enrolled, observed, isolated)
        except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
            pass
        yield admission
