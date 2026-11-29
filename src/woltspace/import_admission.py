"""Host-controlled admission for a stopped protected workspace migration.

A trusted supervisor supplies durable enrollment and verified storage identity.
The node tree, process environment and caller's isolation flag cannot supply
that authority. The supervisor must hold the startup context for its lifetime.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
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
                or not 0 <= self.generation < 2 ** 63 or not _matches(PAIR_ID, self.pair)
                or not _matches(SHA256, self.normal_sha256) or not _matches(SHA256, self.protected_sha256)
                or not isinstance(self.migrated, tuple) or len(self.migrated) > dummy_broker.CAPACITY
                or any(not _matches(dummy_broker.PRINCIPAL, pid) for pid in self.migrated)
                or tuple(sorted(set(self.migrated))) != self.migrated):
            raise ValueError("invalid protected migration identity")


STATES = ("preparing", "committed", "aborted", "rolling-back", "rolled-back")


@dataclass(frozen=True)
class MigrationRecord:
    state: str
    identity: RecoveryIdentity  # high-water generation, even after recovery
    earlier: RecoveryIdentity | None = None

    def __post_init__(self):
        if self.state not in STATES or not self.identity.migrated or self.identity.generation == 0:
            raise ValueError("invalid migration record")
        if self.earlier is not None and (self.earlier.lodge != self.identity.lodge
                or self.earlier.generation >= self.identity.generation
                or not set(self.earlier.migrated) <= set(self.identity.migrated)):
            raise ValueError("invalid earlier migration identity")
        if self.state in ("aborted", "rolling-back", "rolled-back") and self.earlier is None:
            raise ValueError("missing earlier migration identity")
        if self.state in ("rolling-back", "rolled-back") and self.earlier.migrated != self.identity.migrated:
            raise ValueError("rollback would drop protected workspace IDs")

    @property
    def active(self):
        return self.earlier if self.state in ("aborted", "rolled-back") else self.identity


def _decode_identity(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("migrated"), list):
        raise ValueError("invalid migration principal list")
    return RecoveryIdentity(**{**payload, "migrated": tuple(payload["migrated"])})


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
    if not isinstance(record, dict) or record.keys() != {"state", "identity", "earlier"}:
        raise ValueError("invalid migration record")
    identity = _decode_identity(record["identity"])
    earlier = _decode_identity(record["earlier"]) if record["earlier"] is not None else None
    if identity.lodge != lodge:
        raise ValueError("migration record names a different lodge")
    return MigrationRecord(record["state"], identity, earlier)


def _publish(parent, parent_fd, name, record):
    with tempfile.NamedTemporaryFile(dir=parent, prefix=".migration-", delete=False) as stream:
        temporary = Path(stream.name).name
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write((json.dumps(asdict(record), sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass


@contextmanager
def _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir):
    _separate_authority(parent, data_root)
    name = identity.lodge + ".json"
    with offline_lock(data_root, wolts_dir=wolts_dir), _host_directory(parent, exclusive=True) as fd:
        if verify_stopped() is not True:
            raise ValueError("protected migration requires a stopped lodge")
        yield fd, name, _read_record(fd, name, identity.lodge)


def record_transition(parent, data_root, identity, state, verify_stopped, *, wolts_dir=None, earlier=None):
    """Record intent or commit in its own offline lease; do not nest it in another lease."""
    if not isinstance(identity, RecoveryIdentity) or not identity.migrated or state not in ("preparing", "committed"):
        raise ValueError("invalid protected migration transition")
    if earlier is not None and (state != "preparing" or not isinstance(earlier, RecoveryIdentity)):
        raise ValueError("invalid earlier migration identity")
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, name, previous):
        if previous is not None and previous.state == state and previous.identity == identity:
            if earlier is not None and earlier != previous.earlier:
                raise ValueError("conflicting earlier migration identity")
            os.fsync(fd)
            return
        if state == "preparing":
            if previous is None:
                if earlier is not None and earlier.migrated:
                    raise ValueError("initial intent cannot adopt an unrecorded protected layout")
                next_record = MigrationRecord(state, identity, earlier)
            else:
                if (previous.state not in ("committed", "aborted", "rolled-back")
                        or identity.generation != previous.identity.generation + 1
                        or not set(previous.active.migrated) <= set(identity.migrated)
                        or earlier is not None and earlier != previous.active):
                    raise ValueError("conflicting protected migration generation")
                next_record = MigrationRecord(state, identity, previous.active)
        else:
            if previous is None or previous.state != "preparing" or previous.identity != identity:
                raise ValueError("protected migration has no matching intent")
            next_record = replace(previous, state=state)
        _publish(parent, fd, name, next_record)


def recover_transition(parent, data_root, identity, operation, verify_stopped, observe_storage,
                       *, preserve_edits=None, wolts_dir=None):
    """Recover in a separate lease; a durable rollback intent closes admission between steps.

    For rollback, preserve_edits verifies custody of every post-import edit
    before any installed storage changes. It is affirmative again at finish.
    The caller performs storage changes separately, while admission is closed.
    """
    transitions = {"abort": ("preparing", "aborted"), "begin-rollback": ("committed", "rolling-back"),
                   "rollback": ("rolling-back", "rolled-back")}
    if not isinstance(identity, RecoveryIdentity) or operation not in transitions:
        raise ValueError("invalid protected recovery transition")
    source, target = transitions[operation]
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, name, record):
        if (record is None or record.identity != identity or record.state not in (source, target)
                or record.earlier is None):
            raise ValueError("protected recovery has no matching transaction")
        next_record = replace(record, state=target)
        if operation != "abort" and (preserve_edits is None or preserve_edits() is not True):
            raise ValueError("rollback requires verified preservation of post-import edits")
        expected = identity if operation == "begin-rollback" else record.earlier
        observed = observe_storage()
        if type(observed) is not RecoveryIdentity or observed != expected:
            raise ValueError("protected recovery storage does not match")
        if next_record == record:
            os.fsync(fd)
        else:
            _publish(parent, fd, name, next_record)


def _decision(record, enrolled, observed, isolated):
    if record is None:
        return Admission.LEGACY if not enrolled and observed is None else Admission.UNAVAILABLE
    if not enrolled:
        return Admission.UNAVAILABLE
    if record.state == "rolling-back":
        return Admission.PREPARING if observed in (None, record.identity, record.earlier) else Admission.UNAVAILABLE
    identity = record.active
    if observed is not None and observed != identity:
        return Admission.UNAVAILABLE
    if record.state == "preparing":
        return Admission.PREPARING
    if observed is None or not identity.migrated:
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
