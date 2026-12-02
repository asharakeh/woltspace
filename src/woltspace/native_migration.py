"""Stopped Home and Box migration, durable admission, and custody publication."""

import contextlib
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, dataclass, replace
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import (
    backup,
    box_links,
    broker_startup,
    dummy_broker,
    native_history,
    native_service,
    native_service_config,
    native_start_guard,
    native_systemd,
    protected_backup,
)
from .lodge_storage import data_lock, startup_data_locks
from .protected_backup import offline_lock

if TYPE_CHECKING:
    from .native_service_config import NativeService


WORK = Path("/var/lib/woltspace-migration")
POLICY_CUSTODY = Path("/var/lib/woltspace-secrets-custody")
CUSTODY = ".migration-custody"
ORDINARY_STAGE = ".migration-ordinary"
GENERATION = 1
PAIR = "native-migration-1"
MAX_IDENTITY = 65536


def _stopped(config):
    if (native_service._enabled() or not native_service._stopped(config)
            or not native_service._node_is_stopped(config.node.uid)):
        return False
    if getattr(config, "logical_prefix", None) is None:
        return True
    return (native_service._node_is_stopped(config.service.uid)
            and native_service._node_is_stopped(config.worker.uid)
            and native_service._ordinary_files_stopped(config.operator.uid, (config.cover / ".codex/sessions",)))


@dataclass(frozen=True)
class OrdinarySource:
    """An offline operator tree, independent of the protected node's physical catalog."""

    root: Path
    owner: tuple[int, int]
    anchor: tuple[int, int, int, int]

    @classmethod
    def observe(cls, root, operator, *, box_predecessor=False):
        if not root.is_absolute() or root != root.resolve(strict=True):
            raise ValueError("ordinary migration source must be canonical")
        info = root.lstat()
        owner = operator.uid, operator.gid
        if (not stat.S_ISDIR(info.st_mode) or protected_backup._owner(info) != owner
                or (info.st_mode & 0o7022
                    and not (box_predecessor and stat.S_IMODE(info.st_mode) == 0o775))
                or not all(owner)):
            raise ValueError("unsafe ordinary migration source")
        return cls(root, owner, (info.st_dev, info.st_ino, *owner))

    def stopped(self):
        return (self.observe(self.root, native_service_config.Account(*self.owner)) == self
                and native_service._ordinary_is_stopped(self.owner[0], self.root))

    @contextlib.contextmanager
    def lease(self):
        with data_lock(self.root, exclusive=True) as directory:
            info = os.fstat(directory)
            if ((info.st_dev, info.st_ino, *protected_backup._owner(info)) != self.anchor
                    or not self.stopped()):
                raise ValueError("native migration requires the same stopped ordinary source")
            yield
            if not self.stopped():
                raise ValueError("native migration requires the same stopped ordinary source")


def _private_directory(path):
    if not os.path.lexists(path):
        broker_startup.protected(path.parent)
        path.mkdir(mode=0o700)
        protected_backup._sync_directory(path.parent)
    protected_backup._directory(path, {protected_backup.ROOT}, 0o700)


def _paths(config):
    return {"pairs": WORK / "pairs", "target": WORK / "stage", "custody": config.data_root / CUSTODY,
            "policy_custody": POLICY_CUSTODY}


def _manifest(root):
    try:  # node-owned entries are inspected without following any link
        return (stat.S_ISDIR(os.lstat(root / "wolt").st_mode)
                and stat.S_ISREG(os.lstat(root / "wolt/wolt.json").st_mode))
    except FileNotFoundError:
        return False


def _roots(active):
    """Every manifest root of the ordinary tree; an invalid name refuses the whole selection."""
    names = tuple(sorted(entry.name for entry in os.scandir(active)
                         if entry.is_dir(follow_symlinks=False) and _manifest(Path(entry.path))))
    protected_backup._preview_selection(names)
    return names


def _derived(lodge, name):
    return "p-" + hashlib.sha256(f"woltspace-migration\0{lodge}\0{name}".encode()).hexdigest()[:32]


def _preview(config, mounts, *, source=None):
    """Under the caller's stopped lease: the selection with prior stable IDs kept, and the preview digest."""
    service = protected_backup._role_owners(config)["service"]
    active = config.managed_prefix if source is None else source.root
    uid = config.node.uid if source is None else source.owner[0]
    names = _roots(active)
    report, _ = protected_backup._preview_inventory(dummy_broker.POLICY_DIR, broker_startup.FOLDERS,
                                                    active, names, uid, mounts,
                                                    service=service, box=getattr(config, "box", False))
    for root in report["roots"]:
        if root["collisions"] or root["unsupported"]:
            raise ValueError("ordinary lodge has entries the migration cannot carry")
    selected = {root["name"]: root["principal"] or _derived(config.lodge_id, root["name"]) for root in report["roots"]}
    return selected, report["sha256"]


def _registry(config):
    """The broker's own first-start registry, created by the enrolled service account."""
    policy = dummy_broker.POLICY_DIR
    if not os.path.lexists(policy / protected_backup.REGISTRY):
        service = protected_backup._role_owners(config)["service"]
        protected_backup._native_normal_child(
            "import sys\nfrom pathlib import Path\nfrom woltspace.dummy_broker import open_registry\n"
            "open_registry(Path(sys.argv[1])).close()\n", (policy,), service,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    protected_backup._sync_directory(policy)


def _box_undo_preflight(config):
    from .native_conversion import preflight_undo

    preflight_undo(config, config.managed_prefix, _roots(config.managed_prefix))


def _begin(config, paths, *, source=None, mounts=None):
    """Seal ordinary startup and prepare root custody before anything is captured."""
    with (protected_backup.offline_lock(config.data_root, wolts_dir=config.managed_prefix),
          _host_directory(native_service.ADMISSION, exclusive=True) as fd):
        if not _stopped(config) or (source is not None and not source.stopped()):
            raise ValueError("native migration requires a stopped lodge")
        record = _read_record(fd, f"{config.lodge_id}.json", config.lodge_id)
        if record is None and getattr(config, "box", False):
            _box_undo_preflight(config)
        for path in paths.values():
            _private_directory(path)
        if record is None:
            if getattr(config, "box", False):
                _registry(config)
                vault = WORK / "history-preflight"
                _private_directory(vault)
                if not native_service.native_start_guard.required(config.managed_prefix):
                    selected, _ = _preview(config, mounts)
                    native_history.capture(config, config.managed_prefix, selected, vault)
                    if not _stopped(config):
                        raise ValueError("box history capture requires a stopped lodge")
                else:
                    _read(vault / "complete.json")
                _fence(native_service.ADMISSION, config)
            elif source is None:
                _fence(native_service.ADMISSION, config)
                _registry(config)
            else:
                _registry(config)
                vault = WORK / "history-preflight"
                _private_directory(vault)
                with source.lease():
                    if not native_service.native_start_guard.required(source.root):
                        selected, _ = _preview(config, mounts, source=source)
                        original = _source_witness(source)
                        native_history.capture(config, source.root, selected, vault)
                        if _source_witness(source) != original:
                            raise ValueError("ordinary source changed during migration preflight")
                        _write(vault / "source.json", original)
                        native_service.native_start_guard.seal(source.root)
                    else:
                        _read(vault / "complete.json")
                    _fence(native_service.ADMISSION, config)
        elif source is not None and not native_service.native_start_guard.required(source.root):
            raise ValueError("ordinary migration source fence is missing")
        os.fsync(fd)
        return record


def _capture_members():
    names = (backup.archive_name(PAIR, encrypted=True), f"protected-{PAIR}.tar.gz.age")
    return (*names, *(f".{name}.part" for name in names))  # sealed_file's partial names survive a kill


def _discard_capture(pairs):
    """No intent names these members yet: an earlier interrupted capture is discarded, never reused.

    Only the four exact names, each a root-owned single-link regular file in the root-only pairs directory."""
    for name in _capture_members():
        path = pairs / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or protected_backup._owner(info) != protected_backup.ROOT):
            raise ValueError("unexpected native migration capture member")
        path.unlink()
    protected_backup._sync_directory(pairs)


def _capture(config, paths, mounts, age_identity, *, source=None):
    pairs = paths["pairs"]
    active = config.managed_prefix if source is None else source.root
    owner = (config.node.uid, config.node.gid) if source is None else source.owner
    external = (pairs,) if source is None else (pairs, active)
    source_lease = contextlib.nullcontext() if source is None else source.lease()
    with protected_backup.archive_leases(config, dummy_broker.POLICY_DIR, broker_startup.FOLDERS, *external), source_lease:
        if not _stopped(config):
            raise ValueError("native migration requires a stopped lodge")
        selected, _ = _preview(config, mounts, source=source)
        witness = _source_witness(source) if source is not None else None
        if source is not None and witness != _read(WORK / "history-preflight/source.json"):
            raise ValueError("ordinary source changed since migration preflight")
        _discard_capture(pairs)
        _, _, digest, normal_digest = capture_ordinary_pair_locked(
            config.data_root, dummy_broker.POLICY_DIR, broker_startup.FOLDERS, active, pairs, PAIR,
            lambda tag: protected_backup._native_node_backup(active, pairs, tag, owner, full=source is not None,
                                                              box=getattr(config, "box", False)),
            selected=selected, node_owner=owner, identity=age_identity, enrollment=config)
        if source is not None:
            if _source_witness(source) != witness:
                raise ValueError("ordinary migration source changed during capture")
            _write(paths["pairs"] / "original.json", witness)
    earlier = RecoveryIdentity(config.lodge_id, 0, PAIR, normal_digest, digest, ())
    return earlier, replace(earlier, generation=GENERATION, migrated=tuple(sorted(selected.values())))


@contextlib.contextmanager
def _isolation_import():
    previous = os.environ.get("WOLTSPACE_FEATURE_ISOLATION")
    os.environ["WOLTSPACE_FEATURE_ISOLATION"] = "true"  # stage_import's in-process import guard
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("WOLTSPACE_FEATURE_ISOLATION", None)
        else:
            os.environ["WOLTSPACE_FEATURE_ISOLATION"] = previous


def _stage(config, paths, identity, mounts, age_identity, *, source=None):
    target = paths["target"]
    stage = target / STAGE
    if (stage / "verified.json").exists():
        return stage
    if os.path.lexists(stage):  # an interrupted stage holds only a copy; the stage owner removes it
        shutil.rmtree(stage)
    active = config.managed_prefix if source is None else source.root
    data = config.data_root if source is None else source.root
    owner = (config.node.uid, config.node.gid) if source is None else source.owner

    def stopped():
        return _stopped(config) and (source is None or source.stopped())

    with protected_backup.offline_lock(data, wolts_dir=active):
        if not stopped():
            raise ValueError("native migration requires a stopped lodge")
        selected, digest = _preview(config, mounts, source=source)
    if tuple(sorted(selected.values())) != identity.migrated:
        raise ValueError("ordinary lodge selection changed since the migration intent")
    isolation = _isolation_import()
    trusted_lease = contextlib.nullcontext() if source is None else protected_backup.archive_leases(
        config, dummy_broker.POLICY_DIR, broker_startup.FOLDERS, active, target, paths["pairs"])
    with trusted_lease, isolation:
        return stage_import(
            data, dummy_broker.POLICY_DIR, broker_startup.FOLDERS, active, target,
            selected, digest, node_owner=owner, normal=paths["pairs"] / backup.archive_name(PAIR, encrypted=True),
            archive=paths["pairs"] / f"protected-{PAIR}.tar.gz.age", protected_sha256=identity.protected_sha256,
            identity=age_identity, verify_stopped=stopped, mounts=mounts, enrollment=config)


def _source_witness(source):
    rows = protected_backup._write_flat_members(_DigestOnly(), source.root, source.owner, source.owner)
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
    return {"path": str(source.root), "anchor": list(source.anchor), "sha256": digest}


def _home_ordinary_stage(config, paths, identity, stage, source, age_identity):
    """Restore full ordinary bytes into independent, private node staging."""
    target = config.data_root / ORDINARY_STAGE
    receipt = target / "complete.json"
    ordinary = target / "copy" / backup.ARCHIVE_ROOT
    if os.path.lexists(receipt):
        if _read(receipt).get("pair") != identity.normal_sha256:
            raise ValueError("ordinary migration stage differs from the captured pair")
        return ordinary
    _private_directory(target)
    copy = target / "copy"
    if os.path.lexists(copy):
        shutil.rmtree(copy)
    normal = paths["pairs"] / backup.archive_name(PAIR, encrypted=True)
    if protected_backup._digest(normal) != identity.normal_sha256:
        raise ValueError("ordinary migration archive changed")
    node = config.node.uid, config.node.gid
    protected_backup._native_node_restore(normal, to=copy, identity=age_identity, rebase_to=source.root, node=node)
    selected = _read(stage / "verified.json")["selection"]
    for name in selected:
        shutil.rmtree(ordinary / name)
    aliases = {}
    for entry in ordinary.iterdir():
        if entry.is_symlink():
            link = os.readlink(entry)
            parts = Path(os.path.normpath(link)).parts
            if parts and parts[0] in selected:
                aliases[entry.name] = link
                entry.unlink()
    (ordinary / backup.RESTORED_MARKER).unlink(missing_ok=True)
    protected_backup._sync_tree(ordinary)
    _write(receipt, {"pair": identity.normal_sha256, "aliases": aliases})
    return ordinary


def _publication(config, identity, stage):
    path = native_service.ADMISSION / f"{identity.lodge}-{identity.generation}-publication.json"
    if not os.path.lexists(path):
        selected = json.loads((stage / "verified.json").read_bytes())["selection"]
        aliases = {}
        for entry in os.scandir(config.managed_prefix):
            if entry.is_symlink():
                link = os.readlink(entry.path)
                if Path(os.path.normpath(link)).parts[:1] in [(name,) for name in selected]:
                    aliases[entry.name] = link
        with backup.sealed_file(path, None) as stream:
            stream.write(json.dumps({"reopen": [], "withdraw": aliases, "unchanged": {}}, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
        protected_backup._sync_directory(path.parent)
    return protected_backup._digest(path)


def _plan(config, paths, identity, stage, *, source=None, ordinary=None):
    return PrivatePromotion(
        config.data_root, config.managed_prefix, native_service.ADMISSION, stage, config.workspaces,
        paths["custody"], dummy_broker.POLICY_DIR, paths["policy_custody"],
        protected_backup._digest(stage / "verified.json"), _publication(config, identity, stage),
        (config.node.uid, config.node.gid), config,
        original=source.root if source is not None else None,
        original_owner=source.owner if source is not None else None, ordinary=ordinary)


def migrate(identity_path, recipient, *, before=None, after=lambda: None):
    """Run or resume the one stopped migration; returns the committed generation identity.

    before and after (the CLI's host preparation and setup tail) run inside the same invocation lock, so a
    second invocation's host preparation cannot recreate a destination between two steps of this one."""
    if os.geteuid() != protected_backup.ROOT[0]:
        raise PermissionError("native migration requires root")
    age_identity = native_service_config.read_private_file(identity_path, MAX_IDENTITY)
    os.environ[backup.AGE_RECIPIENT_ENV] = recipient
    # Box has already been enrolled by the host. A fresh rejection must leave WORK absent.
    if before is None and not os.path.lexists(WORK):
        config = native_service_config.load()
        if getattr(config, "box", False):
            with protected_backup.offline_lock(config.data_root, wolts_dir=config.managed_prefix):
                if not _stopped(config):
                    raise ValueError("native migration requires a stopped lodge")
                _box_undo_preflight(config)
    _private_directory(WORK)
    # One invocation at a time: a second run waits for nothing and refuses while the first holds the work root.
    with data_lock(WORK, exclusive=True):
        if before is not None:
            before()
        config = native_service_config.load()  # after host preparation has enrolled the accounts
        identity = _migrate(config, age_identity)
        after()
        return identity


def _clear_destination(config, plan, identity, stage):
    """Remove the empty tmpfiles store that host preparation or a reboot recreates at the install name.

    Only while the staged store still sits in the stage and the promotion has not moved anything
    (no journal, or a forward journal at cursor 0); after the first move that name is the staged store."""
    staged = stage / "copy" / protected_backup.WORKSPACES
    journal = _journal_path(plan, identity)
    with protected_backup.offline_lock(config.data_root, wolts_dir=config.managed_prefix):
        if not _stopped(config):
            raise ValueError("native migration requires a stopped lodge")
        if os.path.lexists(journal):
            record = _existing(journal, plan, identity)
            if record["direction"] != "forward" or record["cursor"]:
                return
        if not os.path.lexists(staged) or not os.path.lexists(config.workspaces):
            return
        service = protected_backup._role_owners(config)["service"]
        protected_backup._directory(config.workspaces, {service}, 0o700)
        if any(config.workspaces.iterdir()):
            raise FileExistsError("native migration requires an unused protected workspace store")
        config.workspaces.rmdir()  # promotion installs the staged store at this exact name
        protected_backup._sync_directory(config.workspaces.parent)


def _migrate(config, age_identity):
    paths = _paths(config)
    mounts = protected_backup._mount_roots()
    logical = getattr(config, "logical_prefix", None)
    source = None
    if logical is not None:
        broker_startup.protected(config.cover.parent)
        source = OrdinarySource.observe(logical, config.operator)

    def stopped():
        return _stopped(config) and (source is None or source.stopped())

    record = _begin(config, paths, source=source, mounts=mounts)
    if record is None:
        earlier, identity = (_capture(config, paths, mounts, age_identity) if source is None else
                             _capture(config, paths, mounts, age_identity, source=source))
        prepare_import(native_service.ADMISSION, config, identity, earlier, stopped)
    elif record.state in ("preparing", "committed") and record.identity.generation == GENERATION:
        identity = record.identity
    else:
        raise ValueError("native migration record is not this migration")
    if record is not None and record.state == "committed":
        if observe_installed(native_service.ADMISSION, config, identity) != identity:
            raise ValueError("committed native migration storage does not match")
        return identity
    if source is not None:
        with source.lease():
            original = _read(paths["pairs"] / "original.json")
            if _source_witness(source) != original:
                raise ValueError("ordinary migration source changed since capture")
        stage = _stage(config, paths, identity, mounts, age_identity, source=source)
        ordinary = _home_ordinary_stage(config, paths, identity, stage, source, age_identity)
        with source.lease():
            native_history.prepare(native_service.ADMISSION, config, stage, WORK / "history-preflight")
        plan = _plan(config, paths, identity, stage, source=source, ordinary=ordinary)
    else:
        stage = _stage(config, paths, identity, mounts, age_identity)
        if getattr(config, "box", False):
            with protected_backup.offline_lock(config.data_root, wolts_dir=config.managed_prefix):
                if not stopped():
                    raise ValueError("box history staging requires a stopped lodge")
                native_history.prepare(native_service.ADMISSION, config, stage, WORK / "history-preflight")
        plan = _plan(config, paths, identity, stage)
    with source.lease() if source is not None else contextlib.nullcontext():
        if source is not None and _source_witness(source) != original:
            raise ValueError("ordinary migration source changed since capture")
        _clear_destination(config, plan, identity, stage)
        promote_private(plan, identity, stopped)
        commit_installed(native_service.ADMISSION, config, identity, stopped,
                                               lambda: observe_private_commit(plan, identity))
    return identity


def abort_home(config, record):
    """Cancel a preparing home migration and reopen the untouched ordinary tree."""
    if config.logical_prefix is None:
        raise ValueError("ordinary migration preparation is unavailable")
    guard = native_service.native_start_guard
    if not guard.required(config.logical_prefix):
        if record is not None and record.state == FIRST_ABORT:
            return record.identity
        raise ValueError("ordinary migration preparation is unavailable")
    source = OrdinarySource.observe(config.logical_prefix, config.operator)
    authority = native_service.ADMISSION
    paths = _paths(config)

    def stopped():
        return _stopped(config) and source.stopped()

    with source.lease():
        if not stopped():
            raise ValueError("ordinary migration abort requires a stopped lodge")
        if record is not None and record.state == "preparing":
            identity = record.identity
            journal = authority / f"{identity.lodge}-{identity.generation}-promotion.json"
            if os.path.lexists(journal):
                stage = paths["target"] / STAGE
                ordinary = config.data_root / ORDINARY_STAGE / "copy" / backup.ARCHIVE_ROOT
                plan = _plan(config, paths, identity, stage, source=source, ordinary=ordinary)
                abort_private(plan, identity, stopped)
            def observe_predecessor():
                if not source.stopped() or any(config.managed_prefix.iterdir()):
                    return None
                if os.path.lexists(journal):
                    replay = _existing(journal, plan, identity)
                    if replay["direction"] != "abort" or replay["cursor"] != 0:
                        return None
                    if any(not _at(Path(path), anchor) for path, _, anchor in replay["moves"]):
                        return None
                return record.earlier

            recover_transition(
                authority, config.data_root, identity, "abort", stopped, observe_predecessor,
                wolts_dir=config.managed_prefix,
            )
        elif record is not None and record.state != FIRST_ABORT:
            raise ValueError("ordinary migration preparation is unavailable")
        guard.unseal(source.root)
    return record.identity if record is not None else None


# The host journal and the startup decision.
ROOT_UID = 0
MAX_RECORD = 8192
LODGE_ID = re.compile(r"[0-9a-f]{32}")
PAIR_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
SHA256 = re.compile(r"[0-9a-f]{64}")


class Admission(Enum):
    LEGACY = "legacy"
    ORDINARY_RECOVERY = "ordinary-recovered"
    COMMITTED = "committed"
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
CONVERTING = "converting-to-ordinary"
CONVERTED = "converted-to-ordinary"
STATES = ("preparing", "committed", FIRST_ABORT, CONVERTING, CONVERTED)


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
        if self.earlier.migrated:
            raise ValueError("migration requires an ordinary predecessor")

    @property
    def active(self):
        return self.earlier if self.state == FIRST_ABORT else self.identity


def _decode_identity(payload):
    if not isinstance(payload, dict):
        raise TypeError("invalid migration identity")
    if not isinstance(payload.get("migrated"), list):
        raise TypeError("invalid migration principal list")
    fields: dict[str, Any] = {**payload, "migrated": tuple(payload["migrated"])}
    return RecoveryIdentity(**fields)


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


@contextmanager
def _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir):
    _separate_authority(parent, data_root)
    name = identity.lodge + ".json"
    with offline_lock(data_root, wolts_dir=wolts_dir), _host_directory(parent, exclusive=True) as fd:
        if verify_stopped() is not True:
            raise ValueError("protected migration requires a stopped lodge")
        yield fd, name, _read_record(fd, name, identity.lodge)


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
        if state == "preparing":
            if previous is not None and previous != MigrationRecord(state, identity, earlier):
                raise ValueError("conflicting protected migration intent")
            next_record = MigrationRecord(state, identity, earlier)
            if before_intent is not None:
                before_intent()
        else:
            if previous is None or previous.identity != identity or previous.state not in ("preparing", "committed"):
                raise ValueError("protected migration has no matching intent")
            observed = observe_storage() if observe_storage is not None else None
            if type(observed) is not RecoveryIdentity or observed != identity:
                raise ValueError("protected commit storage does not match its intent")
            next_record = replace(previous, state=state)
        if next_record != previous:
            _publish(parent, fd, name, next_record)
        else:
            os.fsync(fd)


def recover_transition(parent, data_root, identity, operation, verify_stopped, observe_storage, *, wolts_dir=None):
    """Abort an unfinished move after verifying the retained ordinary source."""
    if not isinstance(identity, RecoveryIdentity) or operation != "abort":
        raise ValueError("invalid protected recovery transition")
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, name, record):
        if record is None or record.identity != identity or record.state not in ("preparing", FIRST_ABORT):
            raise ValueError("protected recovery has no matching transaction")
        observed = observe_storage()
        if type(observed) is not RecoveryIdentity or observed != record.earlier:
            raise ValueError("protected recovery storage does not match")
        if record.state == FIRST_ABORT:
            os.fsync(fd)
        else:
            _publish(parent, fd, name, replace(record, state=FIRST_ABORT))


@contextmanager
def ordinary_conversion(parent, data_root, identity, verify_stopped, observe_protected, *, wolts_dir,
                        authorize, finish):
    """Hold the protected writers out from intent through verified publication."""
    with _stopped_record(parent, data_root, identity, verify_stopped, wolts_dir) as (fd, name, record):
        if (record is None or record.identity != identity or record.earlier.migrated
                or record.state not in ("committed", CONVERTING, CONVERTED)):
            raise ValueError("ordinary conversion requires an admitted protected generation")
        if record.state == "committed":
            if observe_protected() != identity:
                raise ValueError("ordinary conversion requires verified protected storage")
            authorize()
            _publish(parent, fd, name, replace(record, state=CONVERTING))
        yield CONVERTING if record.state == "committed" else record.state
        if finish() is not True:
            raise ValueError("ordinary conversion requires verified installed storage")
        if record.state != CONVERTED:
            _publish(parent, fd, name, replace(record, state=CONVERTED))
        else:
            os.fsync(fd)


def _decision(record, enrolled, observed, isolated):
    if record is None:
        return Admission.LEGACY if not enrolled and observed is None else Admission.UNAVAILABLE
    if not enrolled or record.state == CONVERTED:
        return Admission.UNAVAILABLE
    if record.state == CONVERTING:
        return Admission.PREPARING if observed in (None, record.identity, record.earlier) else Admission.UNAVAILABLE
    if observed is not None and observed != record.active:
        return Admission.UNAVAILABLE
    if record.state == "preparing":
        return Admission.PREPARING
    if observed is None:
        return Admission.UNAVAILABLE
    if record.state == FIRST_ABORT:
        return Admission.ORDINARY_RECOVERY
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
                record, fd = None, None
            else:
                record = _read_record(fd, lodge + ".json", lodge)
            observed = observe_storage()
            if observed is not None and type(observed) is not RecoveryIdentity:
                raise ValueError("unverified migration storage identity")
            decision = _decision(record, enrolled, observed, isolated)
            if decision is Admission.COMMITTED and fd is not None:
                os.fsync(fd)
            admission = decision
        except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
            pass
        yield admission


# Stopped snapshot and verified private copy.
STAGE = ".protected-import"


def _check_selection(db_path, report, selected):
    if (any(not isinstance(pid, str) or not dummy_broker.PRINCIPAL.fullmatch(pid) for pid in selected.values())
            or len(selected) != len(set(selected.values()))):
        raise ValueError("invalid import stable-ID selection")
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        occupied = {pid for (pid,) in db.execute("SELECT id FROM principals")}
    for entry in report["roots"]:
        name, known = entry["name"], entry["principal"]
        if entry["collisions"] or entry["unsupported"]:
            raise ValueError("preview contains an unresolved import entry")
        if (known is not None and known != selected[name]) or (known is None and selected[name] in occupied):
            raise ValueError("import stable ID conflicts with the registry")


def _expected_recovery(rows, selected):
    names = {pid: name for name, pid in selected.items()}
    result = {}
    for entry in rows:
        if entry["role"] == "worker":
            _, pid, _, *rest = entry["path"].split("/")
            path = "/".join((backup.ARCHIVE_ROOT, names[pid], *rest))
            result[path] = (entry["type"], entry["mode"], entry.get("sha256", entry.get("target")))
    return result


def _verify_selected_recovery(archive, identity, rows, selected, *, native=False, box=False):
    expected = _expected_recovery(rows, selected)
    decrypt = protected_backup._native_decrypted if native else backup._decrypted
    with decrypt(archive, identity) as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
        for member in tar:
            parts = member.name.split("/")
            if len(parts) < 2 or parts[0] != backup.ARCHIVE_ROOT or parts[1] not in selected:
                continue
            if box and member.issym() and box_links.shared_skill("/".join(parts[2:]), member.linkname):
                continue  # ordinary recovery retains this generated reference
            value = None
            if member.isfile():
                stored = tar.extractfile(member)
                if stored is None:
                    raise ValueError("pre-import recovery member has no file payload")
                digest = hashlib.sha256()
                with stored:
                    while chunk := stored.read(64 * 1024):
                        digest.update(chunk)
                value = digest.hexdigest()
                kind = "file"
            elif member.issym():
                kind, value = "link", member.linkname
            else:
                kind = "directory" if member.isdir() else "unsupported"
            if expected.pop(member.name, None) != (kind, member.mode, value):
                raise ValueError("pre-import recovery differs from the selected workspace")
    if expected:
        raise ValueError("pre-import recovery omits selected workspace entries")


def _helper_snapshot(folders, registry, service):
    with tarfile.open(fileobj=io.BytesIO(), mode="w") as tar:
        return [(member.name, member.type, member.mode, member.uid, member.gid,
                 protected_backup._digest(path) if member.isfile() else None)
                for path, member in protected_backup._entries(tar, folders, registry, service=service)]


def _validate_pair(stage, normal, archive, digest, identity, rows, selected, registry, live_folders, *, enrollment=None):
    service = protected_backup._role_owners(enrollment)["service"] if enrollment is not None else None
    for member in (normal, archive):
        with protected_backup.private_archive(member) as stream:
            if stream.read(len(backup.AGE_HEADER)) != backup.AGE_HEADER:
                raise ValueError("pre-import recovery requires two encrypted archive members")
    with tempfile.TemporaryDirectory(dir=stage, prefix="pair-validation-") as scratch:
        data, policy, folders = (Path(scratch) / part for part in ("data", "policy", "folders"))
        for path in (data, policy, folders):
            path.mkdir(mode=0o700)
        with protected_backup.stage_restore(data, policy, folders, data / "unused", normal, archive, digest, identity,
                                     destination_enrollment=enrollment) as pair:
            if (pair.workspaces is not None or _helper_snapshot(pair.folders, pair.registry, service)
                    != _helper_snapshot(live_folders, registry, service)):
                raise ValueError("pre-import policy does not match the stopped lodge")
            _verify_selected_recovery(pair.normal_archive, identity, rows, selected, native=enrollment is not None,
                                      box=getattr(enrollment, "box", False))
            return pair.pair_id, pair.normal_sha256


class _DigestOnly:
    @staticmethod
    def addfile(member, source=None):
        if source is None:
            return
        remaining = member.size
        while remaining:
            size = min(remaining, 64 * 1024)
            if len(source.read(size)) != size:
                raise OSError("workspace payload ended before its recorded size")
            remaining -= size


def capture_ordinary_pair_locked(data, policy, folders, active, output, pair_id, normal_backup, *,
                                 selected, node_owner, identity, enrollment=None):
    """Capture and verify a new ordinary pair inside the caller's stopped lease."""
    protected_backup._preview_selection(tuple(selected))
    box = getattr(enrollment, "box", False)
    roles = protected_backup._role_owners(enrollment) if enrollment is not None else None
    archive, digest = protected_backup._backup_pair_locked(data, policy, folders, output, pair_id, normal_backup,
                                                   source_enrollment=enrollment)
    normal = output / backup.archive_name(pair_id, encrypted=True)
    rows = protected_backup._write_workspace_members(
        _DigestOnly(), active, selected.values(), selected=selected, source_owner=node_owner, roles=roles, box=box)
    with tempfile.TemporaryDirectory(dir=output, prefix=".ordinary-pair-check-") as check:
        observed_pair, normal_digest = _validate_pair(
            Path(check), normal, archive, digest, identity, rows, selected, policy / protected_backup.REGISTRY, folders,
            enrollment=enrollment)
    if observed_pair != pair_id:
        raise ValueError("ordinary capture returned a different recovery pair")
    for member in (normal, archive):
        with protected_backup._archive_input(member) as stream:
            os.fsync(stream.fileno())
    protected_backup._sync_directory(output)
    return normal, archive, digest, normal_digest


def stage_import(data, policy, folders, active, target, selected, preview_sha256, *,
                 node_owner, normal, archive, protected_sha256, identity, verify_stopped, mounts, enrollment=None):
    """Return an owned private stage path. A prospective promotion must reverify it under a new lease."""
    if os.environ.get("WOLTSPACE_FEATURE_ISOLATION") != "true":
        raise ValueError("protected import requires isolation")
    selected = dict(selected)
    box = getattr(enrollment, "box", False)
    roles = protected_backup._role_owners(enrollment) if enrollment is not None else None
    service = roles["service"] if roles is not None else None
    protected_backup._preview_selection(tuple(selected))
    if not isinstance(preview_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", preview_sha256):
        raise ValueError("invalid preview digest")
    resolved = target.resolve(strict=True)
    for path in (data, policy, folders, normal, archive):
        source = path.resolve(strict=True)
        if (resolved == source or resolved in source.parents or source in resolved.parents
                or os.path.samestat(resolved.stat(), source.stat())):
            raise ValueError("import stage must use separate private storage")
    with protected_backup.offline_lock(data, wolts_dir=active), data_lock(target, exclusive=True):
        if verify_stopped() is not True:
            raise ValueError("protected import requires a stopped lodge")
        protected_backup._directory(target, {protected_backup.ROOT}, 0o700)
        if any(target.iterdir()):
            raise FileExistsError("protected import requires unused private storage")
        inventory, registry = protected_backup._preview_inventory(policy, folders, active, selected, node_owner[0], mounts,
                                                           service=service, box=box)
        if inventory["sha256"] != preview_sha256:
            raise ValueError("protected import preview changed")
        _check_selection(registry, inventory, selected)
        stage = target / STAGE
        stage.mkdir(mode=0o700)
        try:
            with tempfile.TemporaryFile(dir=stage) as payload:
                with tarfile.open(fileobj=payload, mode="w") as tar:
                    rows = protected_backup._write_workspace_members(
                        tar, active, selected.values(), selected=selected, source_owner=node_owner, roles=roles, box=box)
                current, _ = protected_backup._preview_inventory(policy, folders, active, selected, node_owner[0], mounts,
                                                          service=service, box=box)
                if current["sha256"] != preview_sha256:
                    raise ValueError("protected import preview changed")
                pair, normal_digest = _validate_pair(stage, normal, archive, protected_sha256, identity,
                                                     rows, selected, registry, folders, enrollment=enrollment)
                payload.seek(0)
                with tarfile.open(fileobj=payload, mode="r:") as tar:
                    members = tar.getmembers()
                    plan = protected_backup.validate_workspace_members(
                        members, rows, selected.values(), tar.extractfile, source_roles=roles)
                    protected_backup._stage_workspace(tar, members, plan, stage / "copy", roles=roles)
            workspaces = stage / "copy" / protected_backup.WORKSPACES
            if rows != protected_backup._write_workspace_members(_DigestOnly(), workspaces, selected.values(), roles=roles):
                raise ValueError("staged workspace verification failed")
            if verify_stopped() is not True:
                raise ValueError("protected import requires a stopped lodge")
            protected_backup._sync_tree(workspaces)
            receipt = {"preview_sha256": preview_sha256, "pair": pair, "normal_sha256": normal_digest,
                       "protected_sha256": protected_sha256, "registry_sha256": protected_backup._digest(policy / protected_backup.REGISTRY),
                       "selection": selected, "workspaces": rows}
            with backup.sealed_file(stage / "verified.json", None) as out:
                out.write((json.dumps(receipt, sort_keys=True) + "\n").encode())
                out.flush()
                os.fsync(out.fileno())
            protected_backup._sync_directory(stage / "copy")
            protected_backup._sync_directory(stage)
            protected_backup._sync_directory(target)
            return stage
        except BaseException:
            shutil.rmtree(stage)
            raise


# Publication into the enrolled stores and pre-commit abort replay.
@dataclass(frozen=True)
class PrivatePromotion:
    data: Path
    active: Path
    authority: Path
    stage: Path
    installed: Path
    custody: Path
    policy: Path
    policy_custody: Path
    receipt_sha256: str
    publication_sha256: str
    node_owner: tuple[int, int]
    enrollment: "NativeService | None" = None
    original: Path | None = None
    original_owner: tuple[int, int] | None = None
    ordinary: Path | None = None

    @property
    def roles(self):
        return (protected_backup._role_owners(self.enrollment) if self.enrollment is not None
                else {"service": protected_backup.SERVICE, "worker": protected_backup.WORKER})


def _read(path):
    with protected_backup._archive_input(path) as stream:
        info = os.fstat(stream.fileno())
        if (protected_backup._owner(info) != protected_backup.ROOT or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("unsafe private promotion record")
        value = json.load(stream, object_pairs_hook=dummy_broker._unique)
    if not isinstance(value, dict) or not value:
        raise ValueError("invalid private promotion record")
    return value


def _write(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".promotion-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(value, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            protected_backup._sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def _move_anchor(path):
    info = path.lstat()
    return [info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)]


def _at(path, expected):
    try:
        return _move_anchor(path) == expected
    except FileNotFoundError:
        return False


def _move(source, destination, expected):
    # A crash can occur after rename or either sync but before the cursor write.
    # Replay accepts only the exact inode at exactly one expected name.
    if _at(source, expected) and not os.path.lexists(destination):
        source.rename(destination)
    elif os.path.lexists(source) or not _at(destination, expected):
        raise ValueError("private promotion move conflicts")
    protected_backup._sync_directory(source.parent)
    if destination.parent != source.parent:
        protected_backup._sync_directory(destination.parent)


def _generation_custody(plan, identity, *, create=False):
    name = f"{identity.lodge}-{identity.generation}"
    directories = (plan.custody / name, plan.policy_custody / name)
    for path in directories:
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        protected_backup._directory(path, {protected_backup.ROOT}, 0o700)
        if create:
            protected_backup._sync_directory(path.parent)
    return directories


@contextmanager
def _promotion_lease(plan, identity, verify_stopped, state):
    if (plan.active.parent != plan.data or plan.custody.parent != plan.data
            or plan.custody == plan.active or plan.policy_custody.parent != plan.policy.parent
            or plan.policy_custody == plan.policy
            or plan.stage.parent == plan.data or plan.data in plan.stage.parents
            or plan.data in plan.installed.parents or plan.data == plan.installed
            or plan.installed == plan.stage.parent or plan.installed in plan.stage.parents
            or plan.stage in plan.installed.parents
            or any(path != path.resolve() for path in (plan.data, plan.active, plan.stage, plan.installed,
                                                        plan.custody, plan.policy, plan.policy_custody))):
        raise ValueError("invalid private promotion custody layout")
    config = plan.enrollment
    if config is not None and (config.lodge_id != identity.lodge or config.data_root != plan.data
                               or config.managed_prefix != plan.active or config.workspaces != plan.installed
                               or (config.node.uid, config.node.gid) != plan.node_owner
                               or plan.policy != dummy_broker.POLICY_DIR):
        raise ValueError("private promotion differs from the native enrollment")
    if plan.original is not None and (
        config is None or config.logical_prefix != plan.original
        or plan.original_owner != (config.operator.uid, config.operator.gid)
        or plan.ordinary != plan.data / ".migration-ordinary" / "copy" / backup.ARCHIVE_ROOT
        or state != "preparing"
    ):
        raise ValueError("invalid retained ordinary migration source")
    with _stopped_record(plan.authority, plan.data, identity, verify_stopped, plan.active) as (_, _, record):
        if record is None or record.identity != identity or record.state != state:
            raise ValueError("private promotion requires the matching durable intent")
        if record.earlier is None or record.earlier.migrated:
            raise ValueError("this promotion requires an ordinary predecessor")
        with data_lock(plan.stage.parent, exclusive=True):
            for path in (plan.stage, plan.stage.parent, plan.custody, plan.policy_custody):
                protected_backup._directory(path, {protected_backup.ROOT}, 0o700)
            yield _journal_path(plan, identity), record


def _journal_path(plan, identity):
    return plan.authority / f"{identity.lodge}-{identity.generation}-promotion.json"


def _journal_header(plan, identity):
    header = {"identity": json.loads(json.dumps(asdict(identity))),
              "paths": [str(path) for path in (plan.data, plan.active, plan.stage, plan.installed, plan.custody,
                                                plan.policy, plan.policy_custody)],
              "receipt": plan.receipt_sha256, "publication": plan.publication_sha256,
              "catalog_owner": list(plan.node_owner)}
    if plan.enrollment is not None:
        header["role_owners"] = {role: list(owner) for role, owner in plan.roles.items()}
    if plan.original is not None:
        header["original"] = [str(plan.original), list(plan.original_owner), str(plan.ordinary)]
    return header


def _read_publication(plan, identity):
    path = plan.authority / f"{identity.lodge}-{identity.generation}-publication.json"
    if protected_backup._digest(path) != plan.publication_sha256:
        raise ValueError("publication plan changed")
    publication = _read(path)
    if publication.keys() != {"reopen", "withdraw", "unchanged"} or publication["reopen"] != []:
        raise ValueError("private promotion cannot reopen routes")
    for entries in (publication["withdraw"], publication["unchanged"]):
        if not isinstance(entries, dict) or any(
            not isinstance(name, str) or name in {".", ".."} or not protected_backup.valid_member_text(name)
            or "/" in name or not isinstance(value, str) for name, value in entries.items()
        ):
            raise ValueError("invalid private publication paths")
    for name, expected in publication["unchanged"].items():
        if protected_backup._digest(plan.active / name) != expected:
            raise ValueError("retained published bytes changed")
    return publication


def _stage_registry(plan, policy_custody, selected):
    prior = plan.policy / protected_backup.REGISTRY
    service_owner = plan.roles["service"]
    if any(os.path.lexists(prior.with_name(prior.name + suffix)) for suffix in ("-journal", "-wal", "-shm")):
        raise ValueError("protected registry has a recovery sidecar")
    with protected_backup._archive_input(prior) as source:
        info = os.fstat(source.fileno())
        if (protected_backup._owner(info) != service_owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("unsafe protected registry")
    if protected_backup._registry(prior) != 4:
        raise ValueError("private promotion requires the current registry schema")
    destination = policy_custody / "new-registry"
    with tempfile.NamedTemporaryFile(dir=policy_custody, prefix=".registry-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            with protected_backup._archive_input(prior) as source:
                shutil.copyfileobj(source, stream)
            stream.flush()
            with closing(sqlite3.connect(temporary)) as db:
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("BEGIN IMMEDIATE")
                for name, pid in sorted(selected.items()):
                    existing = db.execute("SELECT id FROM principals WHERE name = ? AND retired = 0", (name,)).fetchone()
                    if existing is None:
                        db.execute("INSERT INTO principals (id, name) VALUES (?, ?)", (pid, name))
                    elif existing != (pid,):
                        raise ValueError("workspace registry identity changed")
                if db.execute("SELECT count(*) FROM principals WHERE name IS NOT NULL").fetchone()[0] > dummy_broker.CAPACITY:
                    raise ValueError("workspace registry capacity changed")
                db.commit()
            protected_backup._registry(temporary)
            os.fchown(stream.fileno(), *service_owner)
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
            if os.path.lexists(destination):
                with protected_backup._archive_input(destination) as existing:
                    info = os.fstat(existing.fileno())
                    if (protected_backup._owner(info) != service_owner or info.st_nlink != 1
                            or stat.S_IMODE(info.st_mode) != 0o600):
                        raise ValueError("unsafe private registry stage")
                if protected_backup._digest(temporary) != protected_backup._digest(destination):
                    raise ValueError("private registry stage changed")
            else:
                temporary.rename(destination)
                protected_backup._sync_directory(destination.parent)
        finally:
            temporary.unlink(missing_ok=True)
    return destination


def _catalog_payload(workspaces, name, principal):
    metadata = workspaces / principal / "w/wolt"
    if not stat.S_ISDIR(metadata.lstat().st_mode):
        raise ValueError("workspace discovery requires a real metadata directory")
    with protected_backup._archive_input(metadata / "wolt.json") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("workspace manifest exceeds its bound")
    manifest = json.loads(raw, object_pairs_hook=dummy_broker._unique)
    creature = manifest.get("type") if isinstance(manifest, dict) else None
    if not isinstance(creature, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,19}", creature) or manifest.get("name") != name:
        raise ValueError("invalid workspace discovery manifest")
    catalog = {"name": name, "type": creature}
    if manifest.get("origin") == "starter":
        catalog["origin"] = "starter"
    return (json.dumps(catalog, sort_keys=True) + "\n").encode()


def _catalog_matches(root, owner, digest):
    for path, expected in ((root, {"wolt"}), (root / "wolt", {"wolt.json"})):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or protected_backup._owner(info) != owner
                or stat.S_IMODE(info.st_mode) != 0o755 or {entry.name for entry in path.iterdir()} != expected):
            return False
    with protected_backup._archive_input(root / "wolt/wolt.json") as stream:
        info = os.fstat(stream.fileno())
        return (protected_backup._owner(info) == owner and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o644
                and info.st_size <= 1024 and hashlib.sha256(stream.read()).hexdigest() == digest)


def _stage_catalog(plan, target, payload):
    digest = hashlib.sha256(payload).hexdigest()
    if not os.path.lexists(target):
        with tempfile.TemporaryDirectory(dir=target.parent, prefix=".catalog-stage-") as scratch:
            catalog = Path(scratch) / "entry"
            inner = catalog / "wolt"
            inner.mkdir(parents=True)
            manifest = inner / "wolt.json"
            with manifest.open("xb") as stream:
                stream.write(payload)
                stream.flush()
                os.fchown(stream.fileno(), *plan.node_owner)
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
            for directory in (inner, catalog):
                os.chown(directory, *plan.node_owner)
                directory.chmod(0o755)
                protected_backup._sync_directory(directory)
            catalog.rename(target)
            protected_backup._sync_directory(target.parent)
    if not _catalog_matches(target, plan.node_owner, digest):
        raise ValueError("catalog stage differs from import plan")
    return digest


def _prepare(plan, identity):
    receipt_path = plan.stage / "verified.json"
    if protected_backup._digest(receipt_path) != plan.receipt_sha256:
        raise ValueError("private stage receipt changed")
    receipt = _read(receipt_path)
    selected = receipt["selection"]
    protected_backup._preview_selection(tuple(selected))
    if (tuple(sorted(selected.values())) != identity.migrated
            or (receipt["pair"], receipt["normal_sha256"], receipt["protected_sha256"])
            != (identity.pair, identity.normal_sha256, identity.protected_sha256)):
        raise ValueError("private stage does not match the migration intent")
    workspaces = plan.stage / "copy/workspaces"
    expected = receipt["workspaces"]
    original = plan.active if plan.original is None else plan.original
    owner = plan.node_owner if plan.original is None else plan.original_owner
    if (protected_backup._write_workspace_members(_DigestOnly(), workspaces, selected.values(), roles=plan.roles) != expected
            or protected_backup._write_workspace_members(_DigestOnly(), original, selected.values(),
                                                  selected=selected, source_owner=owner,
                                                  roles=plan.roles, box=getattr(plan.enrollment, "box", False))
            != receipt.get("source_workspaces", expected)):
        raise ValueError("staged promotion contents changed")
    publication = _read_publication(plan, identity)
    if set(publication["withdraw"]) & (set(selected) | set(publication["unchanged"])):
        raise ValueError("publication paths overlap selected workspaces")
    for name, target in publication["withdraw"].items():
        if os.readlink(plan.active / name) != target:
            raise ValueError("published alias changed")
    registry = plan.policy / protected_backup.REGISTRY
    if protected_backup._digest(registry) != receipt["registry_sha256"]:
        raise ValueError("protected registry changed since staging")
    custody, policy_custody = _generation_custody(plan, identity, create=True)
    staged_registry = _stage_registry(plan, policy_custody, selected)
    catalog = {}
    catalog_moves = []
    for name, principal in sorted(selected.items()):
        target = custody / f".catalog-{principal}"
        catalog[name] = _stage_catalog(plan, target, _catalog_payload(workspaces, name, principal))
        catalog_moves.append((target, plan.active / name))
    pairs = [(workspaces, plan.installed)]
    replaced = {registry}
    if plan.original is None:
        pairs += [(plan.active / name, custody / name) for name in sorted(selected)]
        pairs += [(plan.active / name, custody / name) for name in sorted(publication["withdraw"])]
        replaced.update(plan.active / name for name in selected)
    else:
        if publication["withdraw"] or any(plan.active.iterdir()):
            raise ValueError("retained ordinary migration requires an unused node catalog")
        pairs += [(entry, plan.active / entry.name) for entry in sorted(plan.ordinary.iterdir())]
    pairs += catalog_moves
    pairs += [(registry, policy_custody / "old-registry"), (staged_registry, registry)]
    moves = []
    for source, destination in pairs:
        if destination not in replaced and os.path.lexists(destination):
            raise FileExistsError("private promotion target is occupied")
        with protected_backup._preview_directory(source.parent) as src, protected_backup._preview_directory(destination.parent) as dst:
            if protected_backup._mount_id(src) != protected_backup._mount_id(dst):
                raise ValueError("private promotion move crosses a mount")
        moves.append([str(source), str(destination), _move_anchor(source)])
    return {"header": _journal_header(plan, identity), "moves": moves, "cursor": 0, "direction": "forward",
            "catalog": catalog, "new_registry": protected_backup._digest(staged_registry), "old_registry": protected_backup._digest(registry)}


def _existing(path, plan, identity):
    record = _read(path)
    if (record.get("header") != _journal_header(plan, identity)
            or record.get("direction") not in ("forward", "abort")
            or not isinstance(record.get("catalog"), dict)
            or type(record.get("cursor")) is not int or not 0 <= record["cursor"] <= len(record["moves"])):
        raise ValueError("private promotion record differs")
    return record


def promote_private(plan, identity, verify_stopped):
    """Replay only while preparing. The caller publishes commit in a separate lease."""
    with _promotion_lease(plan, identity, verify_stopped, "preparing") as (journal, _):
        if os.path.lexists(journal):
            record = _existing(journal, plan, identity)
        else:
            record = _prepare(plan, identity)
            _write(journal, record)
        if record["direction"] != "forward":
            raise ValueError("private promotion is aborting")
        _read_publication(plan, identity)
        while record["cursor"] < len(record["moves"]):
            source, destination, expected = record["moves"][record["cursor"]]
            _move(Path(source), Path(destination), expected)
            record["cursor"] += 1
            _write(journal, record)


def abort_private(plan, identity, verify_stopped):
    """Undo completed private moves before commit; no post-commit rollback."""
    with _promotion_lease(plan, identity, verify_stopped, "preparing") as (journal, _):
        if not os.path.lexists(journal):
            return
        record = _existing(journal, plan, identity)
        if record["direction"] == "forward":
            cursor = record["cursor"]
            if cursor < len(record["moves"]):
                source, destination, expected = record["moves"][cursor]
                if not os.path.lexists(source) and _at(Path(destination), expected):
                    record["cursor"] += 1
            record["direction"] = "abort"
            _write(journal, record)
        if record["direction"] != "abort":
            raise ValueError("private promotion journal is not aborting")
        _reverse(journal, record)


def _reverse(journal, record):
    while record["cursor"]:
        source, destination, expected = record["moves"][record["cursor"] - 1]
        _move(Path(destination), Path(source), expected)
        record["cursor"] -= 1
        _write(journal, record)


def observe_private_commit(plan, identity):
    """The pre-commit observer, called by admission under its exclusive lease."""
    with data_lock(plan.stage.parent, exclusive=True):
        return _observe_private_commit(plan, identity)


def _observe_private_commit(plan, identity):
    journal = _journal_path(plan, identity)
    if not os.path.lexists(journal):
        return None
    record = _existing(journal, plan, identity)
    if record["direction"] != "forward" or record["cursor"] != len(record["moves"]):
        return None
    custody, policy_custody = _generation_custody(plan, identity)
    publication = _read_publication(plan, identity)
    if any(os.path.lexists(plan.active / name) for name in publication["withdraw"]):
        return None
    if (any(not _at(Path(destination), expected) for _, destination, expected in record["moves"])
            or protected_backup._digest(plan.policy / protected_backup.REGISTRY) != record["new_registry"]
            or protected_backup._digest(policy_custody / "old-registry") != record["old_registry"]):
        return None
    receipt = _read(plan.stage / "verified.json")
    selected = receipt["selection"]
    original = custody if plan.original is None else plan.original
    owner = plan.node_owner if plan.original is None else plan.original_owner
    if (record["catalog"].keys() != selected.keys()
            or any(not _catalog_matches(plan.active / name, plan.node_owner, digest)
                   for name, digest in record["catalog"].items())
            or any(os.readlink(custody / name) != target for name, target in publication["withdraw"].items())
            or protected_backup._write_workspace_members(_DigestOnly(), original, identity.migrated,
                                                  selected=selected, source_owner=owner, roles=plan.roles,
                                                  box=getattr(plan.enrollment, "box", False),
                                                  box_prefix=plan.active)
            != receipt.get("source_workspaces", receipt["workspaces"])):
        return None
    if (protected_backup._digest(plan.stage / "verified.json") != plan.receipt_sha256
            or protected_backup._write_workspace_members(_DigestOnly(), plan.installed, identity.migrated, roles=plan.roles)
            != receipt["workspaces"]):
        return None
    return identity


# Installed storage witnesses used by startup and archive restore.
MAX_WITNESS = 128 * 1024


def _storage_anchor(path, *, directory=True, owner=None, mode=None):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    account = info.st_uid, info.st_gid
    permissions = stat.S_IMODE(info.st_mode)
    if (not kind(info.st_mode) or (not directory and info.st_nlink != 1)
            or (owner is not None and owner != account) or (mode is not None and mode != permissions)):
        raise ValueError("native imported storage is unavailable")
    anchored = (info.st_dev, info.st_ino, *account)
    if mode is not None or (owner is None and account == (0, 0)):
        return (*anchored, permissions)
    return anchored


def _witness(config, identity, *, folders=None, restored_tmux=None):
    if not isinstance(identity, RecoveryIdentity) or identity.lodge != config.lodge_id or not identity.migrated:
        raise ValueError("native import generation is unavailable")
    service = config.service.uid, config.service.gid
    worker = config.worker.uid, config.worker.gid
    policy = dummy_broker.POLICY_DIR
    for path in (config.data_root.parent, config.workspaces.parent, policy.parent):
        broker_startup.protected(path)
    anchors = [
        # Docker recreates the image overlay. Pin the mounted generation below it.
        ("box", str(config.data_root)) if getattr(config, "box", False) else _storage_anchor(config.data_root),
        _storage_anchor(config.managed_prefix, owner=(config.node.uid, config.node.gid)),
        _storage_anchor(config.workspaces, owner=service, mode=0o700),
        _storage_anchor(policy, owner=service, mode=0o700),
        _storage_anchor(policy / "registry.db", directory=False, owner=service, mode=0o600),
    ]
    if folders is not None:
        broker_startup.protected(folders.parent)
        anchors.append(_storage_anchor(folders, owner=service, mode=0o700))
    if restored_tmux is not None:
        node = config.node.uid, config.node.gid
        anchors.append(_storage_anchor(restored_tmux, owner=node, mode=0o700))
    for principal in identity.migrated:
        stable = config.workspaces / principal
        anchors.extend((_storage_anchor(stable, owner=service, mode=0o700), _storage_anchor(stable / "w", owner=worker)))
    fingerprint = hashlib.sha256(json.dumps(anchors, separators=(",", ":")).encode()).hexdigest()
    return json.dumps({"identity": asdict(identity), "storage": fingerprint}, sort_keys=True).encode() + b"\n"


def _installed_path(authority, identity):
    return authority / f"{identity.lodge}.{identity.generation}.installed"


def _authorize(config, identity):
    if os.geteuid() != 0:
        raise PermissionError("native import enrollment requires root")
    if type(identity) is not RecoveryIdentity or identity.lodge != config.lodge_id or not identity.migrated:
        raise ValueError("native import generation is unavailable")


def _fence(authority, config):
    if any(os.path.lexists(authority / f"{config.lodge_id}.{state}")
           for state in ("fresh", "restore-pending", "restored")):
        raise ValueError("native enrollment conflicts with ordinary import")
    if not native_start_guard.required(config.managed_prefix):
        native_start_guard.seal(config.managed_prefix)


def prepare_import(authority, config, identity, earlier, verify_stopped):
    """Fence ordinary startup before publishing the initial migration intent."""
    _authorize(config, identity)
    record_transition(
        authority, config.data_root, identity, "preparing", verify_stopped,
        earlier=earlier, wolts_dir=config.managed_prefix, before_intent=lambda: _fence(authority, config),
    )


def commit_installed(authority, config, identity, verify_stopped, observe_commit):
    """Commit a fenced native import with its verified installed-storage witness."""
    _authorize(config, identity)

    def observe_installed():
        if not native_start_guard.required(config.managed_prefix):
            return None
        observed = observe_commit()
        if type(observed) is not RecoveryIdentity or observed != identity:
            return None
        receipt = _witness(config, identity)
        if len(receipt) > MAX_WITNESS:
            raise ValueError("native import witness is too large")
        native_systemd._publish(_installed_path(authority, identity), receipt, 0o600)
        return observed

    record_transition(
        authority, config.data_root, identity, "committed", verify_stopped,
        wolts_dir=config.managed_prefix, observe_storage=observe_installed,
    )


def observe_installed(authority, config, identity):
    """Verify stable installed members while allowing ordinary edits inside them."""
    expected = _witness(config, identity)
    receipt = native_service_config.read_private_file(_installed_path(authority, identity), MAX_WITNESS)
    return identity if receipt == expected else None
