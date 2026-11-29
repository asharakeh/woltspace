"""Stopped private promotion and pre-commit undo. No public route is opened here."""
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from . import dummy_broker, workspace_archive
from . import import_admission as guard
from . import protected_backup as protected
from .import_copy_stage import _DigestOnly
from .lodge_storage import data_lock

if TYPE_CHECKING:
    from .native_service_config import NativeService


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

    @property
    def roles(self):
        return (protected._role_owners(self.enrollment) if self.enrollment is not None
                else {"service": protected.SERVICE, "worker": protected.WORKER})


def _read(path):
    with protected._archive_input(path) as stream:
        info = os.fstat(stream.fileno())
        if (protected._owner(info) != protected.ROOT or info.st_nlink != 1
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
            protected._sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def _anchor(path):
    info = path.lstat()
    return [info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)]


def _at(path, expected):
    try:
        return _anchor(path) == expected
    except FileNotFoundError:
        return False


def _move(source, destination, expected):
    # A crash can occur after rename or either sync but before the cursor write.
    # Replay accepts only the exact inode at exactly one expected name.
    if _at(source, expected) and not os.path.lexists(destination):
        source.rename(destination)
    elif os.path.lexists(source) or not _at(destination, expected):
        raise ValueError("private promotion move conflicts")
    protected._sync_directory(source.parent)
    if destination.parent != source.parent:
        protected._sync_directory(destination.parent)


def _generation_custody(plan, identity, *, create=False):
    name = f"{identity.lodge}-{identity.generation}"
    directories = (plan.custody / name, plan.policy_custody / name)
    for path in directories:
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        protected._directory(path, {protected.ROOT}, 0o700)
        if create:
            protected._sync_directory(path.parent)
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
    with guard._stopped_record(plan.authority, plan.data, identity, verify_stopped, plan.active) as (fd, _, record):
        if record is None or record.identity != identity or record.state != state:
            raise ValueError("private promotion requires the matching durable intent")
        if record.earlier is None or record.earlier.migrated:
            raise ValueError("this promotion requires an ordinary predecessor")
        if state == guard.UNUSED_ROLLBACK and guard._read_use(fd, identity, record.earlier) != "unused":
            raise ValueError("private rollback requires unused commit evidence")
        with data_lock(plan.stage.parent, exclusive=True):
            for path in (plan.stage, plan.stage.parent, plan.custody, plan.policy_custody):
                protected._directory(path, {protected.ROOT}, 0o700)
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
    return header


def _publication(plan, identity):
    path = plan.authority / f"{identity.lodge}-{identity.generation}-publication.json"
    if protected._digest(path) != plan.publication_sha256:
        raise ValueError("publication plan changed")
    publication = _read(path)
    if publication.keys() != {"reopen", "withdraw", "unchanged"} or publication["reopen"] != []:
        raise ValueError("private promotion cannot reopen routes")
    for entries in (publication["withdraw"], publication["unchanged"]):
        if not isinstance(entries, dict) or any(
            not isinstance(name, str) or name in {".", ".."} or not workspace_archive._text(name)
            or "/" in name or not isinstance(value, str) for name, value in entries.items()
        ):
            raise ValueError("invalid private publication paths")
    for name, expected in publication["unchanged"].items():
        if protected._digest(plan.active / name) != expected:
            raise ValueError("retained published bytes changed")
    return publication


def _stage_registry(plan, policy_custody, selected):
    prior = plan.policy / protected.REGISTRY
    service_owner = plan.roles["service"]
    if any(os.path.lexists(prior.with_name(prior.name + suffix)) for suffix in ("-journal", "-wal", "-shm")):
        raise ValueError("protected registry has a recovery sidecar")
    with protected._archive_input(prior) as source:
        info = os.fstat(source.fileno())
        if (protected._owner(info) != service_owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("unsafe protected registry")
    if protected._registry(prior) != 4:
        raise ValueError("private promotion requires the current registry schema")
    destination = policy_custody / "new-registry"
    with tempfile.NamedTemporaryFile(dir=policy_custody, prefix=".registry-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            with protected._archive_input(prior) as source:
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
            protected._registry(temporary)
            os.fchown(stream.fileno(), *service_owner)
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
            if os.path.lexists(destination):
                with protected._archive_input(destination) as existing:
                    info = os.fstat(existing.fileno())
                    if (protected._owner(info) != service_owner or info.st_nlink != 1
                            or stat.S_IMODE(info.st_mode) != 0o600):
                        raise ValueError("unsafe private registry stage")
                if protected._digest(temporary) != protected._digest(destination):
                    raise ValueError("private registry stage changed")
            else:
                temporary.rename(destination)
                protected._sync_directory(destination.parent)
        finally:
            temporary.unlink(missing_ok=True)
    return destination


def _catalog_payload(workspaces, name, principal):
    metadata = workspaces / principal / "w/wolt"
    if not stat.S_ISDIR(metadata.lstat().st_mode):
        raise ValueError("workspace discovery requires a real metadata directory")
    with protected._archive_input(metadata / "wolt.json") as stream:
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
        if (not stat.S_ISDIR(info.st_mode) or protected._owner(info) != owner
                or stat.S_IMODE(info.st_mode) != 0o755 or {entry.name for entry in path.iterdir()} != expected):
            return False
    with protected._archive_input(root / "wolt/wolt.json") as stream:
        info = os.fstat(stream.fileno())
        return (protected._owner(info) == owner and info.st_nlink == 1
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
                protected._sync_directory(directory)
            catalog.rename(target)
            protected._sync_directory(target.parent)
    if not _catalog_matches(target, plan.node_owner, digest):
        raise ValueError("catalog stage differs from import plan")
    return digest


def _prepare(plan, identity):
    receipt_path = plan.stage / "verified.json"
    if protected._digest(receipt_path) != plan.receipt_sha256:
        raise ValueError("private stage receipt changed")
    receipt = _read(receipt_path)
    selected = receipt["selection"]
    protected._preview_selection(tuple(selected))
    if (tuple(sorted(selected.values())) != identity.migrated
            or (receipt["pair"], receipt["normal_sha256"], receipt["protected_sha256"])
            != (identity.pair, identity.normal_sha256, identity.protected_sha256)):
        raise ValueError("private stage does not match the migration intent")
    workspaces = plan.stage / "copy/workspaces"
    expected = receipt["workspaces"]
    if (protected._write_workspace_members(_DigestOnly(), workspaces, selected.values(), roles=plan.roles) != expected
            or protected._write_workspace_members(_DigestOnly(), plan.active, selected.values(),
                                                  selected=selected, source_owner=plan.node_owner,
                                                  roles=plan.roles) != expected):
        raise ValueError("staged promotion contents changed")
    publication = _publication(plan, identity)
    if set(publication["withdraw"]) & (set(selected) | set(publication["unchanged"])):
        raise ValueError("publication paths overlap selected workspaces")
    for name, target in publication["withdraw"].items():
        if os.readlink(plan.active / name) != target:
            raise ValueError("published alias changed")
    registry = plan.policy / protected.REGISTRY
    if protected._digest(registry) != receipt["registry_sha256"]:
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
    pairs += [(plan.active / name, custody / name) for name in sorted(selected)]
    pairs += [(plan.active / name, custody / name) for name in sorted(publication["withdraw"])]
    pairs += catalog_moves
    pairs += [(registry, policy_custody / "old-registry"), (staged_registry, registry)]
    moves = []
    replaced = {plan.active / name for name in selected} | {registry}
    for source, destination in pairs:
        if destination not in replaced and os.path.lexists(destination):
            raise FileExistsError("private promotion target is occupied")
        with protected._preview_directory(source.parent) as src, protected._preview_directory(destination.parent) as dst:
            if protected._mount_id(src) != protected._mount_id(dst):
                raise ValueError("private promotion move crosses a mount")
        moves.append([str(source), str(destination), _anchor(source)])
    return {"header": _journal_header(plan, identity), "moves": moves, "cursor": 0, "direction": "forward",
            "catalog": catalog, "new_registry": protected._digest(staged_registry), "old_registry": protected._digest(registry)}


def _existing(path, plan, identity):
    record = _read(path)
    if (record.get("header") != _journal_header(plan, identity)
            or record.get("direction") not in ("forward", "abort", "unused-rollback")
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
        _publication(plan, identity)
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


def rollback_unused_private(plan, identity, verify_stopped, authorize_predecessor):
    """Replay private reversal while a durable unused rollback intent closes startup."""
    with _promotion_lease(plan, identity, verify_stopped, guard.UNUSED_ROLLBACK) as (journal, migration):
        if authorize_predecessor(migration.earlier) is not True:
            raise ValueError("private rollback requires the authorized predecessor")
        record = _existing(journal, plan, identity)
        if record["direction"] == "forward":
            if _observe_private_commit(plan, identity) != identity:
                raise ValueError("unused rollback storage does not match installed generation")
            record["direction"] = "unused-rollback"
            _write(journal, record)
        elif record["direction"] != "unused-rollback":
            raise ValueError("private promotion journal is not rolling back")
        _reverse(journal, record)


def finish_private_rollback(plan, identity, verify_stopped, observe_predecessor):
    """Verify the reversed journal and independently observed predecessor before reopening."""
    def observe(earlier):
        with data_lock(plan.stage.parent, exclusive=True):
            record = _existing(_journal_path(plan, identity), plan, identity)
            if record["direction"] != "unused-rollback" or record["cursor"]:
                return None
            sources = {Path(source) for source, _, _ in record["moves"]}
            for source, destination, expected in record["moves"]:
                if not _at(Path(source), expected):
                    return None
                if Path(destination) not in sources and os.path.lexists(destination):
                    return None
            _, policy_custody = _generation_custody(plan, identity)
            publication = _publication(plan, identity)
            if any(os.readlink(plan.active / name) != target for name, target in publication["withdraw"].items()):
                return None
            if (protected._digest(plan.policy / protected.REGISTRY) != record["old_registry"]
                    or protected._digest(policy_custody / "new-registry") != record["new_registry"]):
                return None
            receipt_path = plan.stage / "verified.json"
            if protected._digest(receipt_path) != plan.receipt_sha256:
                return None
            receipt = _read(receipt_path)
            restored = protected._write_workspace_members(
                _DigestOnly(), plan.active, identity.migrated, selected=receipt["selection"],
                source_owner=plan.node_owner, roles=plan.roles)
            retained = protected._write_workspace_members(_DigestOnly(), plan.stage / "copy/workspaces",
                                                          identity.migrated, roles=plan.roles)
            if restored != receipt["workspaces"] or retained != receipt["workspaces"]:
                return None
            return observe_predecessor(earlier)

    guard.finish_unused_rollback(plan.authority, plan.data, identity, verify_stopped, observe, wolts_dir=plan.active)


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
    publication = _publication(plan, identity)
    if any(os.path.lexists(plan.active / name) for name in publication["withdraw"]):
        return None
    if (any(not _at(Path(destination), expected) for _, destination, expected in record["moves"])
            or protected._digest(plan.policy / protected.REGISTRY) != record["new_registry"]
            or protected._digest(policy_custody / "old-registry") != record["old_registry"]):
        return None
    receipt = _read(plan.stage / "verified.json")
    selected = receipt["selection"]
    if (record["catalog"].keys() != selected.keys()
            or any(not _catalog_matches(plan.active / name, plan.node_owner, digest)
                   for name, digest in record["catalog"].items())
            or any(os.readlink(custody / name) != target for name, target in publication["withdraw"].items())
            or protected._write_workspace_members(_DigestOnly(), custody, identity.migrated,
                                                  selected=selected, source_owner=plan.node_owner, roles=plan.roles)
            != receipt["workspaces"]):
        return None
    if (protected._digest(plan.stage / "verified.json") != plan.receipt_sha256
            or protected._write_workspace_members(_DigestOnly(), plan.installed, identity.migrated, roles=plan.roles)
            != receipt["workspaces"]):
        return None
    return identity
