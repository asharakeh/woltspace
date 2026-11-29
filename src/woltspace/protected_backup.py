"""Offline protected archive preparation. The volume owner controls final admission."""

from contextlib import closing, contextmanager
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import tarfile
import tempfile
from typing import NamedTuple

from . import backup, broker_startup, dummy_broker

ROOT = (0, 0)
SERVICE = (990, 990)
WORKER = (991, 991)
MANIFEST = "protected-manifest.json"
REGISTRY = "registry.db"
FOLDERS = "folders"


class StagedPair(NamedTuple):
    pair_id: str
    normal_archive: Path
    registry: Path
    folders: Path


def _owner(info):
    return info.st_uid, info.st_gid


def _directory(path, owners, mode=None):
    broker_startup.protected(path.parent)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or _owner(info) not in owners
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
        raise ValueError("unsafe backup directory")


@contextmanager
def policy_lock(policy):
    """Use the policy directory inode as the shared lifetime lock."""
    if os.geteuid() != ROOT[0]:
        raise PermissionError("protected backup requires root")
    _directory(policy, {ROOT, SERVICE}, 0o700)
    fd = os.open(policy, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextmanager
def _archive_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("backup input is not a regular file")
        yield stream


def _digest(path):
    with _archive_input(path) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _registry(path):
    with path.open("rb") as stream:
        header = stream.read(100)
    if header[:16] != b"SQLite format 3\x00" or header[18:20] != b"\x01\x01":
        raise ValueError("registry must be a stopped rollback-journal database")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        expected = dummy_broker.EXPECTED
        if (version != expected.execute("PRAGMA user_version").fetchone()[0]
                or dummy_broker.contract(db) != dummy_broker.contract(expected)
                or db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or db.execute("PRAGMA foreign_key_check").fetchone() is not None):
            raise ValueError("incompatible protected registry")
        return version


def _member(member):
    name = PurePosixPath(member.name)
    if member.name != name.as_posix() or name.is_absolute() or ".." in name.parts:
        raise ValueError("invalid protected member path")
    owner = member.uid, member.gid
    if member.mode & 0o6000 or member.type not in {tarfile.REGTYPE, tarfile.DIRTYPE} or member.sparse:
        raise ValueError("invalid protected member type or mode")
    if member.name == REGISTRY and member.isfile() and owner == SERVICE and member.mode == 0o600:
        return
    if member.name == FOLDERS and member.isdir() and owner == ROOT:
        return
    if len(name.parts) > 1 and name.parts[0] == FOLDERS and owner in {ROOT, WORKER}:
        return
    raise ValueError("invalid protected member ownership or layout")


def _entries(tar, folders, registry):
    pending = [(registry, REGISTRY), (folders, FOLDERS)]
    while pending:
        path, name = pending.pop()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
            raise ValueError("linked protected content")
        entry = tar.gettarinfo(str(path), name)
        entry.mode = stat.S_IMODE(entry.mode)
        _member(entry)
        yield path, entry
        if entry.isdir():
            pending.extend((child, f"{name}/{child.name}") for child in sorted(path.iterdir(), reverse=True))


def backup_pair(policy, folders, output, pair_id, normal_backup):
    """Snapshot under the shared lease after the owner proves the lodge stopped."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", pair_id):
        raise ValueError("invalid backup pair ID")
    with policy_lock(policy):
        _directory(policy, {SERVICE}, 0o700)
        _directory(output, {ROOT}, 0o700)
        _directory(folders, {ROOT})
        if {entry.name for entry in policy.iterdir()} - {REGISTRY, "action.key"}:
            raise ValueError("protected registry has a sidecar or unexpected member")
        registry = policy / REGISTRY
        info = registry.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or _owner(info) != SERVICE or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("unsafe protected registry")
        encryption = backup._encryption()
        if encryption is None:
            raise ValueError("protected backup needs an age recipient")
        version = _registry(registry)
        archive = output / f"protected-{pair_id}.tar.gz.age"
        if os.path.lexists(archive) or os.path.lexists(archive.with_name(f".{archive.name}.part")):
            raise FileExistsError("protected backup already exists")
        normal = Path(normal_backup(pair_id))
        manifest = dict(pair=pair_id, schema=version, normal_sha256=_digest(normal), files={})
        with backup.sealed_file(archive, encryption) as sink, tarfile.open(fileobj=sink, mode="w|gz") as tar:
            for path, member in _entries(tar, folders, registry):
                if member.isfile():
                    manifest["files"][member.name] = _digest(path)
                    with path.open("rb") as data:
                        tar.addfile(member, data)
                else:
                    tar.addfile(member)
            data = json.dumps(manifest).encode()
            meta = tarfile.TarInfo(MANIFEST)
            meta.mode, meta.size = 0o600, len(data)
            tar.addfile(meta, io.BytesIO(data))
        return archive, _digest(archive)


def _verify_normal(path, identity, pair, scratch):
    encrypted = path.name.endswith(".age")
    opened = backup._decrypted(path, identity) if encrypted else path.open("rb")
    with opened as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
        members = []
        manifest = None
        for member in tar:
            members.append(member)
            if member.name == backup.MANIFEST_NAME and member.isfile():
                manifest = json.load(tar.extractfile(member))
        backup.audit_members(members, scratch)
        backup._refuse_disarm_links(members)
        if (not isinstance(manifest, dict) or manifest.get("tag") != pair
                or manifest.get("archive_root", backup.ARCHIVE_ROOT) != backup.ARCHIVE_ROOT
                or manifest["entries"] != sum(m.name not in backup._META_NAMES for m in members)
                or not any(m.name.startswith(backup.ARCHIVE_ROOT + "/") for m in members)
                or any(m.name not in backup._META_NAMES and
                       not m.name.startswith(backup.ARCHIVE_ROOT + "/") for m in members)):
            raise ValueError("normal archive is incompatible with the pair")


def _restore_protected(archive, identity, target):
    with backup._decrypted(archive, identity) as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
        members = list(tar)
    backup.audit_members(members, target)
    for member in members:
        if member.name == MANIFEST:
            if member.type != tarfile.REGTYPE or member.sparse or member.mode != 0o600 or (member.uid, member.gid) != (0, 0):
                raise ValueError("invalid protected manifest member")
        else:
            _member(member)
    names = {member.name: member for member in members}
    if not {MANIFEST, REGISTRY, FOLDERS} <= names.keys() or any(
        not names.get(str(parent)) or not names[str(parent)].isdir()
        for member in members for parent in PurePosixPath(member.name).parents if parent != PurePosixPath(".")
    ):
        raise ValueError("incomplete protected archive layout")

    def audited(tar):
        for member, expected in zip(backup._same_members(tar, members), members, strict=True):
            if (member.uid, member.gid, member.mode) != (expected.uid, expected.gid, expected.mode):
                raise ValueError("protected member metadata changed")
            yield member

    with backup._decrypted(archive, identity) as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
        tar.extractall(target, members=audited(tar), numeric_owner=True, filter="fully_trusted")
    manifest = json.loads((target / MANIFEST).read_text(), object_pairs_hook=dummy_broker._unique)
    files = {name: _digest(target / name) for name, member in names.items() if member.isfile() and name != MANIFEST}
    if (not isinstance(manifest, dict) or set(manifest) != {"pair", "schema", "normal_sha256", "files"}
            or not isinstance(manifest["pair"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", manifest["pair"])
            or manifest["files"] != files or manifest["schema"] != _registry(target / REGISTRY)):
        raise ValueError("protected archive integrity check failed")
    return manifest


@contextmanager
def stage_restore(policy, folders, normal_target, staging, normal, protected, expected_sha256, identity):
    """Validate both archive members, holding the lease until the caller exits."""
    with policy_lock(policy):
        _directory(policy, {ROOT}, 0o700)
        _directory(folders, {ROOT})
        _directory(staging, {ROOT}, 0o700)
        if any(policy.iterdir()) or any(folders.iterdir()) or os.path.lexists(normal_target):
            raise FileExistsError("protected restore requires unused targets")
        if not identity or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
            raise ValueError("protected restore requires an identity and expected digest")
        with tempfile.TemporaryDirectory(dir=staging, prefix=".pair-") as scratch:
            root = Path(scratch)
            protected_copy = root / "protected.age"
            normal_copy = root / ("normal.tar.gz.age" if normal.name.endswith(".age") else "normal.tar.gz")
            with _archive_input(protected) as source, protected_copy.open("xb") as copy:
                shutil.copyfileobj(source, copy)
            if _digest(protected_copy) != expected_sha256:
                raise ValueError("protected archive digest mismatch")
            with _archive_input(normal) as source, normal_copy.open("xb") as copy:
                shutil.copyfileobj(source, copy)
            extracted = root / "protected"
            extracted.mkdir(mode=0o700)
            manifest = _restore_protected(protected_copy, identity, extracted)
            pair = manifest["pair"]
            if _digest(normal_copy) != manifest["normal_sha256"]:
                raise ValueError("normal archive digest mismatch")
            _verify_normal(normal_copy, identity, pair, root)
            yield StagedPair(pair, normal_copy, extracted / REGISTRY, extracted / FOLDERS)
