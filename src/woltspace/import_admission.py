"""Host-controlled admission for a stopped protected workspace migration.

A trusted supervisor supplies durable enrollment and verified storage identity.
The node tree, process environment and caller's isolation flag cannot supply
that authority. The supervisor must hold the startup context for its lifetime.
"""
import fcntl
import json
import os
import re
import stat
import tempfile
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
from enum import Enum
from pathlib import Path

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
    ORDINARY_RECOVERY = "ordinary-recovered"
    COMMITTED = "committed"
    UNUSED = "committed-unused"
    PREPARING = "preparing"
    UNAVAILABLE = "unavailable"
    FLAG_OFF = "migrated-isolation-off"

    @property
    def allowed(self):
        return self in {Admission.LEGACY, Admission.ORDINARY_RECOVERY, Admission.COMMITTED}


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


FIRST_ABORT = "aborted-before-first-commit"
UNUSED_ROLLBACK = "rolling-back-unused"
UNUSED_ROLLED_BACK = "rolled-back-unused"
STATES = ("preparing", "committed", "aborted", FIRST_ABORT, "rolling-back", "rolled-back",
          UNUSED_ROLLBACK, UNUSED_ROLLED_BACK)
FIRST_USE_CLASSES = frozenset({"broker", "node", "worker", "mutation", "publication"})


@dataclass(frozen=True)
class MigrationRecord:
    state: str
    identity: RecoveryIdentity  # high-water generation, even after recovery
    earlier: RecoveryIdentity | None = None

    def __post_init__(self):
        if self.state not in STATES or not self.identity.migrated or self.identity.generation == 0:
            raise ValueError("invalid migration record")
        if (self.earlier is None or self.earlier.lodge != self.identity.lodge
                or self.earlier.generation >= self.identity.generation
                or not set(self.earlier.migrated) <= set(self.identity.migrated)
                or (self.earlier.generation == 0) != (not self.earlier.migrated)):
            raise ValueError("invalid earlier migration identity")
        if ((self.state == FIRST_ABORT and self.earlier.migrated)
                or (self.state == "aborted" and not self.earlier.migrated)):
            raise ValueError("invalid abort history")
        if self.state in ("rolling-back", "rolled-back") and self.earlier.migrated != self.identity.migrated:
            raise ValueError("rollback would drop protected workspace IDs")

    @property
    def active(self):
        return self.earlier if self.state in ("aborted", FIRST_ABORT, "rolled-back", UNUSED_ROLLED_BACK) else self.identity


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


def _read_payload(parent_fd, name):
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
    payload = json.loads(raw, object_pairs_hook=dummy_broker._unique)
    if not isinstance(payload, dict) or not payload:
        raise ValueError("invalid migration record")
    return payload


def _read_record(parent_fd, name, lodge):
    record = _read_payload(parent_fd, name)
    if record is None:
        return None
    if record.keys() != {"state", "identity", "earlier"}:
        raise ValueError("invalid migration record")
    identity = _decode_identity(record["identity"])
    earlier = _decode_identity(record["earlier"]) if record["earlier"] is not None else None
    if identity.lodge != lodge:
        raise ValueError("migration record names a different lodge")
    return MigrationRecord(record["state"], identity, earlier)


def _publish_payload(parent, parent_fd, name, payload):
    with tempfile.NamedTemporaryFile(dir=parent, prefix=".migration-", delete=False) as stream:
        temporary = Path(stream.name).name
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write((json.dumps(payload, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass


def _publish(parent, parent_fd, name, record):
    _publish_payload(parent, parent_fd, name, asdict(record))


def _use_name(identity, *, admission=False):
    kind = "admitted" if admission else "unused"
    return f"{identity.lodge}-{identity.generation}-{kind}.json"


def _read_use(fd, identity, earlier=None):
    unused = _read_payload(fd, _use_name(identity))
    admitted = _read_payload(fd, _use_name(identity, admission=True))
    if unused is None:
        if admitted is not None:
            raise ValueError("first-use admission lacks its commit evidence")
        return None
    if unused.keys() != {"identity", "earlier", "use"} or unused["use"] != "unused":
        raise ValueError("invalid first-use evidence")
    predecessor = _decode_identity(unused["earlier"])
    if (_decode_identity(unused["identity"]) != identity
            or predecessor.lodge != identity.lodge or predecessor.generation >= identity.generation
            or not set(predecessor.migrated) <= set(identity.migrated)
            or (earlier is not None and predecessor != earlier)):
        raise ValueError("first-use evidence differs from migration")
    if admitted is None:
        return "unused"
    status = admitted.get("use")
    if (not isinstance(status, str) or status not in FIRST_USE_CLASSES
            or admitted != {**unused, "use": status}):
        raise ValueError("first-use admission differs from commit evidence")
    return status


def _publish_use(parent, fd, record, status):
    _publish_payload(parent, fd, _use_name(record.identity, admission=status != "unused"), {
        "identity": asdict(record.identity), "earlier": asdict(record.earlier), "use": status,
    })


@contextmanager
def _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir):
    _separate_authority(parent, data_root)
    name = identity.lodge + ".json"
    with offline_lock(data_root, wolts_dir=wolts_dir), _host_directory(parent, exclusive=True) as fd:
        if verify_stopped() is not True:
            raise ValueError("protected migration requires a stopped lodge")
        yield fd, name, _read_record(fd, name, identity.lodge)


def record_ordinary_successor(parent, data_root, lodge, migrated, verify_stopped, capture_predecessor, *,
                              wolts_dir=None, before_intent=None):
    """Capture current ordinary storage and bind a fresh pair to the next attempt.

    The trusted callback captures and verifies both archive members under this
    lease. It must verify enrollment, ordinary roots and routing, and sealed
    custody against the completed prior record before returning a witness.
    """
    if not _matches(LODGE_ID, lodge):
        raise ValueError("invalid migration lodge")
    probe = RecoveryIdentity(lodge, 0, "ordinary", "0" * 64, "0" * 64, migrated)
    if not probe.migrated:
        raise ValueError("successor requires selected protected IDs")
    with _stopped_record(parent, data_root, probe, verify_stopped, wolts_dir) as (fd, name, previous):
        if previous is not None and previous.state == "preparing" and previous.identity.migrated == migrated:
            history = _read_record(fd, _outcome_name(previous.identity, previous.identity.generation - 1), lodge)
            if (history is not None and history.identity.generation + 1 == previous.identity.generation
                    and _ordinary_terminal(fd, history)):
                if before_intent is not None:
                    before_intent()
                os.fsync(fd)
                return previous.identity
        if previous is None or not _ordinary_terminal(fd, previous):
            raise ValueError("successor requires completed ordinary recovery")
        earlier = capture_predecessor(previous)
        if (type(earlier) is not RecoveryIdentity or earlier.lodge != lodge or earlier.generation != 0
                or earlier.migrated or earlier.pair == previous.earlier.pair):
            raise ValueError("successor requires a fresh verified ordinary predecessor")
        identity = replace(earlier, generation=previous.identity.generation + 1, migrated=migrated)
        history_name = _outcome_name(identity, previous.identity.generation)
        history = _read_record(fd, history_name, lodge)
        if history is None:
            _publish(parent, fd, history_name, previous)
        elif history != previous:
            raise ValueError("ordinary recovery history differs")
        if before_intent is not None:
            before_intent()
        _publish(parent, fd, name, MigrationRecord("preparing", identity, earlier))
        return identity


def _outcome_name(identity, generation):
    return f"{identity.lodge}-{generation}-outcome.json"


def _ordinary_terminal(fd, record):
    return ((record.state == FIRST_ABORT and _read_use(fd, record.identity, record.earlier) in (None, "unused"))
            or (record.state == UNUSED_ROLLED_BACK and not record.earlier.migrated
                and _read_use(fd, record.identity, record.earlier) == "unused"))


def record_transition(parent, data_root, identity, state, verify_stopped, *, wolts_dir=None, earlier=None,
                      observe_storage=None, before_intent=None):
    """Record intent or commit in its own offline lease; do not nest it in another lease."""
    if not isinstance(identity, RecoveryIdentity) or not identity.migrated or state not in ("preparing", "committed"):
        raise ValueError("invalid protected migration transition")
    if earlier is not None and (state != "preparing" or not isinstance(earlier, RecoveryIdentity)):
        raise ValueError("invalid earlier migration identity")
    if before_intent is not None and state != "preparing":
        raise ValueError("start fence requires a migration intent")
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, name, previous):
        if state == "committed":
            if previous is None or previous.state not in ("preparing", "committed") or previous.identity != identity:
                raise ValueError("protected migration has no matching intent")
            observed = observe_storage() if observe_storage is not None else None
            if type(observed) is not RecoveryIdentity or observed != identity:
                raise ValueError("protected commit storage does not match its intent")
            use = _read_use(fd, identity, previous.earlier)
            if previous.state == "preparing":
                if use is None:
                    _publish_use(parent, fd, previous, "unused")
                elif use != "unused":
                    raise ValueError("prepared migration already has first-use evidence")
            elif use is None:
                raise ValueError("committed migration lacks first-use evidence")
        if previous is not None and previous.state == state and previous.identity == identity:
            if earlier is not None and earlier != previous.earlier:
                raise ValueError("conflicting earlier migration identity")
            if before_intent is not None:
                before_intent()
            os.fsync(fd)
            return
        if state == "preparing":
            if previous is None:
                if earlier is None or earlier.generation != 0 or earlier.migrated:
                    raise ValueError("initial intent requires the exact earlier ordinary recovery identity")
                next_record = MigrationRecord(state, identity, earlier)
            else:
                if _ordinary_terminal(fd, previous):
                    raise ValueError("ordinary successor requires fresh predecessor capture")
                if (previous.state not in ("committed", "aborted", FIRST_ABORT, "rolled-back", UNUSED_ROLLED_BACK)
                        or identity.generation != previous.identity.generation + 1
                        or not set(previous.active.migrated) <= set(identity.migrated)
                        or earlier is not None and earlier != previous.active):
                    raise ValueError("conflicting protected migration generation")
                if (previous.active.migrated
                        and _read_use(fd, previous.active, previous.earlier if previous.state == "committed" else None)
                        not in FIRST_USE_CLASSES):
                    raise ValueError("new migration requires an admitted predecessor")
                next_record = MigrationRecord(state, identity, previous.active)
        else:
            next_record = replace(previous, state=state)
        if before_intent is not None:
            before_intent()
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
        if record is None or record.identity != identity or record.earlier is None:
            raise ValueError("protected recovery has no matching transaction")
        if operation == "abort" and not record.earlier.migrated:
            target = FIRST_ABORT
        if record.state not in (source, target):
            raise ValueError("protected recovery has no matching transaction")
        next_record = replace(record, state=target)
        if operation != "abort" and _read_use(fd, identity, record.earlier) not in FIRST_USE_CLASSES:
            raise ValueError("protected rollback requires a first-use admission")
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


def admit_first_use(parent, data_root, identity, admission_class, verify_stopped, observe_storage, *,
                    isolated, wolts_dir=None):
    """Consume the rollback window durably before starting a persistent consumer."""
    if (isolated is not True or not isinstance(identity, RecoveryIdentity) or not isinstance(admission_class, str)
            or admission_class not in FIRST_USE_CLASSES):
        raise ValueError("invalid first-use admission")
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, _, record):
        if record is None or record.state != "committed" or record.identity != identity:
            raise ValueError("first use requires matching committed storage")
        status = _read_use(fd, identity, record.earlier)
        if status is None:
            raise ValueError("committed migration lacks first-use evidence")
        observed = observe_storage()
        if type(observed) is not RecoveryIdentity or observed != identity:
            raise ValueError("first-use storage does not match")
        if status == "unused":
            _publish_use(parent, fd, record, admission_class)
        else:
            os.fsync(fd)


def begin_unused_rollback(parent, data_root, identity, verify_stopped, observe_storage, authorize_predecessor, *,
                          wolts_dir=None):
    """Close admission before a separate, owner-authorized predecessor restore."""
    if not isinstance(identity, RecoveryIdentity) or not identity.migrated:
        raise ValueError("invalid unused rollback identity")
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, name, record):
        if (record is None or record.identity != identity or record.state not in ("committed", UNUSED_ROLLBACK)
                or _read_use(fd, identity, record.earlier) != "unused"):
            raise ValueError("rollback requires matching unused commit evidence")
        if authorize_predecessor(record.earlier) is not True:
            raise ValueError("unused rollback requires verified predecessor and owner authorization")
        if record.state == UNUSED_ROLLBACK:
            os.fsync(fd)
            return
        observed = observe_storage()
        if type(observed) is not RecoveryIdentity or observed != identity:
            raise ValueError("unused rollback storage does not match")
        _publish(parent, fd, name, replace(record, state=UNUSED_ROLLBACK))


def finish_unused_rollback(parent, data_root, identity, verify_stopped, observe_predecessor, *, wolts_dir=None):
    """Publish the restored predecessor after a fresh observation on the stopped lease."""
    if not isinstance(identity, RecoveryIdentity) or not identity.migrated:
        raise ValueError("invalid unused rollback identity")
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, name, record):
        if (record is None or record.identity != identity or record.state not in (UNUSED_ROLLBACK, UNUSED_ROLLED_BACK)
                or _read_use(fd, identity, record.earlier) != "unused"):
            raise ValueError("rollback requires matching unused rollback intent")
        observed = observe_predecessor(record.earlier)
        if type(observed) is not RecoveryIdentity or observed != record.earlier:
            raise ValueError("unused rollback did not restore the verified predecessor")
        if record.state == UNUSED_ROLLED_BACK:
            os.fsync(fd)
        else:
            _publish(parent, fd, name, replace(record, state=UNUSED_ROLLED_BACK))


def _decision(record, enrolled, observed, isolated, authority_fd):
    if record is None:
        return Admission.LEGACY if not enrolled and observed is None else Admission.UNAVAILABLE
    if not enrolled:
        return Admission.UNAVAILABLE
    if record.state in ("rolling-back", UNUSED_ROLLBACK):
        return Admission.PREPARING if observed in (None, record.identity, record.earlier) else Admission.UNAVAILABLE
    identity = record.active
    if observed is not None and observed != identity:
        return Admission.UNAVAILABLE
    if record.state == "preparing":
        return Admission.PREPARING
    if observed is None:
        return Admission.UNAVAILABLE
    if record.state == UNUSED_ROLLED_BACK and _read_use(authority_fd, record.identity, record.earlier) != "unused":
        return Admission.UNAVAILABLE
    if record.state == FIRST_ABORT or (record.state == UNUSED_ROLLED_BACK and not identity.migrated):
        return Admission.ORDINARY_RECOVERY
    if not identity.migrated:
        return Admission.UNAVAILABLE
    use = _read_use(authority_fd, identity, record.earlier if record.state == "committed" else None)
    if use is None:
        return Admission.UNAVAILABLE
    if not isolated:
        return Admission.FLAG_OFF
    if use == "unused":
        return Admission.UNUSED
    os.fsync(authority_fd)
    return Admission.COMMITTED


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
                record, fd = None, None
            else:
                record = _read_record(fd, lodge + ".json", lodge)
            observed = observe_storage()
            if observed is not None and type(observed) is not RecoveryIdentity:
                raise ValueError("unverified migration storage identity")
            admission = _decision(record, enrolled, observed, isolated, fd)
        except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
            pass
        yield admission
