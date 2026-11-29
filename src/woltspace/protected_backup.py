"""Offline protected archive preparation. The volume owner controls final admission."""

import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from . import (
    backup,
    broker_startup,
    dummy_broker,
    protected_launcher,
    workspace_archive,
)
from .lodge_storage import data_lock

ROOT = (0, 0)
SERVICE = (broker_startup.SERVICE, broker_startup.SERVICE)
WORKER = (protected_launcher.WORKER_UID, protected_launcher.WORKER_UID)
MANIFEST = "protected-manifest.json"
REGISTRY = "registry.db"
FOLDERS = "folders"
STAGE = ".protected-restore"
WORKSPACE_STAGE = "workspace-stage"


@dataclass
class StagedPair:
    pair_id: str
    normal_archive: Path
    registry: Path
    folders: Path
    ordinary_stage: Path
    normal_sha256: str
    promoting: bool = False
    workspaces: Path | None = None


def _role_owners(enrollment):
    owners = {role: (account.uid, account.gid) for role, account in
              (("service", enrollment.service), ("worker", enrollment.worker))}
    return _source_roles({role: list(pair) for role, pair in owners.items()})


def _source_roles(roles):
    if not isinstance(roles, dict) or roles.keys() != {"service", "worker"}:
        raise ValueError("invalid protected archive roles")
    if any(not isinstance(pair, list) or len(pair) != 2
           or any(type(value) is not int or not 0 < value < 2**32 - 1 for value in pair)
           for pair in roles.values()):
        raise ValueError("invalid protected archive role owner")
    service, worker = roles["service"], roles["worker"]
    if service[0] == worker[0] or service[1] == worker[1]:
        raise ValueError("protected archive roles must be distinct")
    return {role: (pair[0], pair[1]) for role, pair in roles.items()}


def _owner(info):
    return info.st_uid, info.st_gid


def _directory(path, owners, mode=None):
    broker_startup.protected(path.parent)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or _owner(info) not in owners
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
        raise ValueError("unsafe backup directory")


@contextmanager
def offline_lock(data_root, *, wolts_dir=None):
    """The trusted caller must verify that every container using these volumes stopped."""
    if os.geteuid() != ROOT[0]:
        raise PermissionError("protected backup requires root")
    with ExitStack() as stack:
        stack.enter_context(data_lock(data_root, exclusive=True))
        if wolts_dir is not None and wolts_dir != data_root:
            if data_root not in wolts_dir.parents:
                raise ValueError("writable lodge root must be inside the data volume")
            stack.enter_context(data_lock(wolts_dir, exclusive=True))
        yield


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
        current = dummy_broker.EXPECTED
        current_version = current.execute("PRAGMA user_version").fetchone()[0]
        expected = current if version == current_version else (
            getattr(dummy_broker, "EXPECTED_V3", None) if version == 3 else None
        )
        if (expected is None or dummy_broker.contract(db) != dummy_broker.contract(expected)
                or db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or db.execute("PRAGMA foreign_key_check").fetchone() is not None):
            raise ValueError("incompatible protected registry")
        return version


def _member(member, service=None):
    service = SERVICE if service is None else service
    name = PurePosixPath(member.name)
    if member.name != name.as_posix() or name.is_absolute() or ".." in name.parts:
        raise ValueError("invalid protected member path")
    owner = member.uid, member.gid
    if member.mode & 0o6000 or member.type not in {tarfile.REGTYPE, tarfile.DIRTYPE} or member.sparse:
        raise ValueError("invalid protected member type or mode")
    if member.name == REGISTRY and member.isfile() and owner == service and member.mode == 0o600:
        return
    if name.parts[0] == FOLDERS and owner == service:
        if member.isdir() and member.mode == 0o700:
            return
        if len(name.parts) > 1 and member.isfile() and member.mode == 0o600:
            return
    raise ValueError("invalid protected member ownership or layout")


def _entries(tar, folders, registry, *, service=None):
    pending = [(registry, REGISTRY), (folders, FOLDERS)]
    while pending:
        path, name = pending.pop()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
            raise ValueError("protected tree has an unsupported link")
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise ValueError("protected tree has an unsupported entry")
        entry = tar.gettarinfo(str(path), name)
        entry.mode = stat.S_IMODE(entry.mode)
        entry.uid, entry.gid = _owner(info)
        _member(entry, service)
        yield path, entry
        if entry.isdir():
            pending.extend((child, f"{name}/{child.name}") for child in sorted(path.iterdir(), reverse=True))


class HashingReader:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, count: int = -1, /) -> bytes:
        data = self.stream.read(count)
        self.digest.update(data)
        return data


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise ValueError("workspace mount identity is unavailable")


def _workspace_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _write_workspace_members(tar, store, principals, *, selected=None, source_owner=None, roles=None):
    """Stream the selected, stopped store into a still-private protected archive."""
    contents, root = [], workspace_archive.ROOT
    roles = {"service": SERVICE, "worker": WORKER} if roles is None else roles
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_CLOEXEC

    def write(parent, name, path, mount):
        with ExitStack() as stack:
            pin = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            stack.callback(os.close, pin)
            info = os.fstat(pin)
            current_mount = _mount_id(pin)
            if mount is None:
                mount = current_mount
            elif current_mount != mount:
                raise ValueError("workspace crosses a mount")
            mode = stat.S_IMODE(info.st_mode)
            service = path.count("/") <= 1
            owner = roles["service" if service else "worker"]
            physical_owner = source_owner if selected is not None else owner
            if (_owner(info) != physical_owner or mode & 0o7000
                    or (service and (mode != 0o700 or not stat.S_ISDIR(info.st_mode)))
                    or (path.count("/") == 2 and not stat.S_ISDIR(info.st_mode))):
                raise ValueError("unsupported workspace owner or mode")
            member = tarfile.TarInfo(path)
            member.mode, member.uid, member.gid, member.mtime = mode, *owner, int(info.st_mtime)
            row = {"path": path, "mode": mode, "role": "service" if service else "worker"}
            if stat.S_ISLNK(info.st_mode):
                if os.listxattr(f"/proc/self/fd/{parent}/{name}", follow_symlinks=False):
                    raise ValueError("workspace has unsupported extended attributes")
                member.type, member.linkname = tarfile.SYMTYPE, os.readlink("", dir_fd=pin)
                row.update(type="link", target=member.linkname)
                tar.addfile(member)
            elif stat.S_ISDIR(info.st_mode):
                fd = os.open(".", flags | os.O_DIRECTORY, dir_fd=pin)
                stack.callback(os.close, fd)
                if os.listxattr(fd):
                    raise ValueError("workspace has unsupported extended attributes")
                member.type = tarfile.DIRTYPE
                row["type"] = "directory"
                tar.addfile(member)
                names = sorted(os.listdir(fd))
                if path == root:
                    names = sorted(principals)
                elif service and names != ["w"]:
                    raise ValueError("stable-ID workspace directory must contain only w")
                for child in names:
                    write(fd, child, f"{path}/{child}", mount)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                # Open bytes through the previously verified inode, never by an
                # ordinary writable name that could now point at another type.
                fd = os.open(f"/proc/self/fd/{pin}", flags & ~os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as stream:
                    if (os.listxattr(fd) or _workspace_identity(os.fstat(fd)) != _workspace_identity(info)):
                        raise ValueError("workspace inode changed or has unsupported extended attributes")
                    member.size = info.st_size
                    reader = HashingReader(stream)
                    tar.addfile(member, reader)
                    row.update(type="file", sha256=reader.digest.hexdigest())
            else:
                raise ValueError("workspace has an unsupported file type or link count")
            if _workspace_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _workspace_identity(info):
                raise ValueError("workspace changed during archive")
            contents.append(row)

    if selected is None:
        parent = os.open(store.parent, flags | os.O_DIRECTORY)
        try:
            write(parent, store.name, root, None)
        finally:
            os.close(parent)
    else:
        def ancestor(path):
            member = tarfile.TarInfo(path)
            member.type, member.mode = tarfile.DIRTYPE, 0o700
            member.uid, member.gid = roles["service"]
            tar.addfile(member)
            contents.append({"path": path, "type": "directory", "mode": 0o700, "role": "service"})

        ancestor(root)
        parent = os.open(store, flags | os.O_DIRECTORY)
        try:
            mount = _mount_id(parent)
            for name, principal in sorted(selected.items(), key=lambda item: item[1]):
                wrapper = f"{root}/{principal}"
                ancestor(wrapper)
                write(parent, name, wrapper + "/w", mount)
        finally:
            os.close(parent)
    workspace_archive.validate_workspace_manifest(contents, principals)
    return sorted(contents, key=lambda row: row["path"])


def _workspace_principals(registry, requested):
    ids = tuple(requested)
    if (not ids or len(ids) != len(set(ids)) or
            any(not isinstance(pid, str) or not dummy_broker.PRINCIPAL.fullmatch(pid) for pid in ids)):
        raise ValueError("invalid workspace archive selection")
    with closing(sqlite3.connect(registry.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        enrolled = {pid for (pid,) in db.execute("SELECT id FROM principals WHERE retired = 0 AND name IS NOT NULL")}
    if not set(ids) <= enrolled:
        raise ValueError("workspace archive selection is not enrolled")
    return ids


def _stopped_registry(policy, members, *, service=None):
    service = SERVICE if service is None else service
    if set(members) - {REGISTRY, "action.key"}:
        raise ValueError("protected registry has a sidecar or unexpected member")
    registry = policy / REGISTRY
    info = registry.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or _owner(info) != service or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("unsafe protected registry")
    return registry


def backup_pair(data_root, policy, folders, output, pair_id, normal_backup, *, wolts_dir=None):
    """Write the legacy protected archive through the supported backup interface."""
    return _backup_pair(data_root, policy, folders, output, pair_id, normal_backup, wolts_dir=wolts_dir)


def _backup_pair(data_root, policy, folders, output, pair_id, normal_backup, *, wolts_dir=None,
                 workspace_store=None, workspace_ids=(), source_enrollment=None):
    """Write a candidate pair using the trusted caller's verified source enrollment, if supplied."""
    with offline_lock(data_root, wolts_dir=wolts_dir):
        return _backup_pair_locked(data_root, policy, folders, output, pair_id, normal_backup,
                                   workspace_store=workspace_store, workspace_ids=workspace_ids, source_enrollment=source_enrollment)


def _backup_pair_locked(data_root, policy, folders, output, pair_id, normal_backup, *,
                        workspace_store=None, workspace_ids=(), source_enrollment=None):
    """Write a pair within the trusted caller's already held stopped lease."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", pair_id):
        raise ValueError("invalid backup pair ID")
    roles = _role_owners(source_enrollment) if source_enrollment is not None else None
    service = SERVICE if roles is None else roles["service"]
    _directory(policy, {service}, 0o700)
    _directory(output, {ROOT}, 0o700)
    _directory(folders, {service}, 0o700)
    registry = _stopped_registry(policy, (entry.name for entry in policy.iterdir()), service=service)
    encryption = backup._encryption()
    if encryption is None:
        raise ValueError("protected backup needs an age recipient")
    version = _registry(registry)
    if workspace_store is not None:
        workspace_store = workspace_store.absolute()
        candidate = workspace_store.resolve(strict=True)
        if candidate != workspace_store or any(
            root == candidate or root in candidate.parents or candidate in root.parents
            or os.path.samestat(root.stat(), candidate.stat())
            for root in (data_root.resolve(), policy.resolve(), folders.resolve(), output.resolve())
        ):
            raise ValueError("workspace archive requires a separate protected store")
        _directory(workspace_store, {service}, 0o700)
        workspace_ids = _workspace_principals(registry, workspace_ids)
    elif workspace_ids:
        raise ValueError("workspace archive selection needs a store")
    archive = output / f"protected-{pair_id}.tar.gz.age"
    if os.path.lexists(archive) or os.path.lexists(archive.with_name(f".{archive.name}.part")):
        raise FileExistsError("protected backup already exists")
    normal = Path(normal_backup(pair_id))
    manifest = {"pair": pair_id, "schema": version, "normal_sha256": _digest(normal), "files": {}}
    with backup.sealed_file(archive, encryption) as sink, tarfile.open(fileobj=sink, mode="w|gz") as tar:
        for path, member in _entries(tar, folders, registry, service=service):
            if member.isfile():
                with _archive_input(path) as data:
                    reader = HashingReader(data)
                    tar.addfile(member, reader)
                manifest["files"][member.name] = reader.digest.hexdigest()
            else:
                tar.addfile(member)
        if roles is not None:
            manifest["format"] = 3
            manifest["source_roles"] = {role: list(pair) for role, pair in roles.items()}
            manifest["workspaces"] = []
        if workspace_store is not None:
            manifest.setdefault("format", 2)
            manifest["workspaces"] = _write_workspace_members(tar, workspace_store, workspace_ids, roles=roles)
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


def _manifest_header(member):
    if (member.type != tarfile.REGTYPE or member.sparse or member.mode != 0o600
            or (member.uid, member.gid) != (0, 0)):
        raise ValueError("invalid protected manifest member")


def _protected_members(members, policy_stage, *, service=None):
    backup.audit_members(members, policy_stage)
    for member in members:
        if member.name == MANIFEST:
            _manifest_header(member)
        else:
            _member(member, service)
    names = {member.name: member for member in members}
    if not {MANIFEST, REGISTRY, FOLDERS} <= names.keys() or any(
        not names.get(str(parent)) or not names[str(parent)].isdir()
        for member in members for parent in PurePosixPath(member.name).parents if parent != PurePosixPath(".")
    ):
        raise ValueError("incomplete protected archive layout")
    return names


def _destination(name, policy_stage, folder_stage):
    return folder_stage if PurePosixPath(name).parts[0] == FOLDERS else policy_stage


def _extract_helper_tree(tar, members, policy_stage, folder_stage, *, service=None):
    directories = []
    for member in members:
        parent = _destination(member.name, policy_stage, folder_stage)
        staged = member.replace(uid=service[0], gid=service[1]) if service is not None and member.name != MANIFEST else member
        tar.extract(staged, path=parent, set_attrs=not staged.isdir(),
                    numeric_owner=True, filter="fully_trusted")
        if staged.isdir():
            directories.append((staged, str(parent / staged.name)))
    for member, path in reversed(directories):
        tar.chown(member, path, numeric_owner=True)
        tar.chmod(member, path)
        tar.utime(member, path)


def _validate_protected_manifest(manifest, names, policy_stage, folder_stage, *, fields):
    files = {name: _digest(_destination(name, policy_stage, folder_stage) / name)
             for name, member in names.items() if member.isfile() and name != MANIFEST}
    if (not isinstance(manifest, dict) or set(manifest) != fields
            or not isinstance(manifest["pair"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", manifest["pair"])
            or manifest["files"] != files or manifest["schema"] != _registry(policy_stage / REGISTRY)):
        raise ValueError("protected archive integrity check failed")


def _restore_legacy_protected(archive, identity, policy_stage, folder_stage, members):
    names = _protected_members(members, policy_stage)

    def audited(tar):
        for member, expected in zip(backup._same_members(tar, members), members, strict=True):
            if (member.uid, member.gid, member.mode) != (expected.uid, expected.gid, expected.mode):
                raise ValueError("protected member metadata changed")
            yield member

    with backup._decrypted(archive, identity) as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
        _extract_helper_tree(tar, audited(tar), policy_stage, folder_stage)
    manifest = json.loads((policy_stage / MANIFEST).read_text(), object_pairs_hook=dummy_broker._unique)
    _validate_protected_manifest(manifest, names, policy_stage, folder_stage,
                                 fields={"pair", "schema", "normal_sha256", "files"})
    return manifest


def _stage_workspace(tar, members, plan, stage, *, roles=None):
    stage.mkdir(mode=0o700)
    members_by_name = {member.name: member for member in members}
    roles = {"service": SERVICE, "worker": WORKER} if roles is None else roles
    directories = []
    for entry in plan:
        path = stage / entry.path
        if entry.kind == "directory":
            path.mkdir(mode=0o700)
            directories.append((path, entry))
        elif entry.kind == "file":
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out, tar.extractfile(members_by_name[entry.path]) as stream:
                shutil.copyfileobj(stream, out)
                os.fchown(out.fileno(), *roles[entry.role])
                os.fchmod(out.fileno(), entry.mode)
    for entry in plan:
        if entry.kind == "link":
            path = stage / entry.path
            path.symlink_to(entry.value)
            os.chown(path, *roles[entry.role], follow_symlinks=False)
    for path, entry in reversed(directories):
        os.chown(path, *roles[entry.role])
        path.chmod(entry.mode)


def _read_manifest(tar, member):
    _manifest_header(member)
    with tar.extractfile(member) as stream:
        return json.load(stream, object_pairs_hook=dummy_broker._unique)


def _restore_workspace_protected(archive, identity, policy_stage, folder_stage, dispatch_manifest, destination_roles, workspace_stage):
    # Decrypt into an unnamed root-private file. Every v2 header and payload
    # check and both staging passes use this one authenticated byte stream.
    with tempfile.TemporaryFile(dir=policy_stage) as plain:
        with backup._decrypted(archive, identity) as source:
            shutil.copyfileobj(source, plain)
        plain.seek(0)
        with tarfile.open(fileobj=plain, mode="r:gz") as tar:
            legacy, workspaces = [], []
            for member in tar:
                if member.name == workspace_archive.ROOT or member.name.startswith(workspace_archive.ROOT + "/"):
                    workspaces.append(member)
                else:
                    legacy.append(member)
            fields = {"pair", "schema", "normal_sha256", "files", "format", "workspaces"}
            if destination_roles is not None:
                fields.add("source_roles")
            source_roles = _source_roles(dispatch_manifest.get("source_roles")) if destination_roles is not None else None
            names = _protected_members(legacy, policy_stage, service=None if source_roles is None else source_roles["service"])
            manifest = _read_manifest(tar, names[MANIFEST])
            if (manifest != dispatch_manifest or set(manifest) != fields
                    or type(manifest["schema"]) is not int or not isinstance(manifest["workspaces"], list)):
                raise ValueError("invalid protected workspace manifest")
            _extract_helper_tree(tar, legacy, policy_stage, folder_stage,
                                 service=None if destination_roles is None else destination_roles["service"])
            _validate_protected_manifest(manifest, names, policy_stage, folder_stage, fields=fields)
            registry = policy_stage / REGISTRY
            with closing(sqlite3.connect(registry.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                principals = {pid for (pid,) in db.execute(
                    "SELECT id FROM principals WHERE retired = 0 AND name IS NOT NULL"
                )}
            plan = workspace_archive.validate_workspace_members(
                workspaces, manifest["workspaces"], principals, tar.extractfile, source_roles=source_roles)
            if plan or destination_roles is None:
                if not any(entry.role == "worker" for entry in plan):
                    raise ValueError("protected workspace archive has no workspace")
                _stage_workspace(tar, workspaces, plan, workspace_stage, roles=destination_roles)
            return manifest


def _restore_protected(archive, identity, policy_stage, folder_stage, *, destination_roles=None, workspace_stage=None):
    with backup._decrypted(archive, identity) as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
        members, manifest = [], None
        for member in tar:
            members.append(member)
            if member.name == MANIFEST:
                manifest = _read_manifest(tar, member)
    if isinstance(manifest, dict) and "format" in manifest:
        expected_format = 2 if destination_roles is None else 3
        if type(manifest["format"]) is not int or manifest["format"] != expected_format:
            raise ValueError("unsupported protected archive format for this enrollment")
        return _restore_workspace_protected(archive, identity, policy_stage, folder_stage, manifest, destination_roles,
                                            workspace_stage or policy_stage / WORKSPACE_STAGE)
    if destination_roles is not None:
        raise ValueError("native enrollment requires a role-mapped protected archive")
    return _restore_legacy_protected(archive, identity, policy_stage, folder_stage, members)


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_tree(root):
    for directory, _, files in os.walk(root, topdown=False):
        path = Path(directory)
        for name in files:
            file = path / name
            if stat.S_ISREG(file.lstat().st_mode):
                with _archive_input(file) as stream:
                    os.fsync(stream.fileno())
        _sync_directory(path)


@contextmanager
def stage_restore(data_root, policy, folders, normal_target, normal, protected, expected_sha256, identity, *,
                  destination_enrollment=None):
    """Stage a pair under the exclusive data lease."""
    with offline_lock(data_root), _stage_restore_locked(
        data_root, policy, folders, normal_target, normal, protected, expected_sha256, identity,
        destination_enrollment=destination_enrollment,
    ) as staged:
        yield staged


@contextmanager
def _stage_restore_locked(data_root, policy, folders, normal_target, normal, protected, expected_sha256, identity, *,
                          destination_enrollment=None, workspace_stage=None):
    """Stage a pair using the trusted caller's already held stopped leases."""
    roles = _role_owners(destination_enrollment) if destination_enrollment is not None else None
    _directory(policy, {ROOT} if roles is None else {ROOT, roles["service"]}, 0o700)
    _directory(folders, {ROOT, SERVICE if roles is None else roles["service"]}, 0o700)
    if (normal_target.parent != data_root or normal_target.name == STAGE
            or len({data_root.resolve(), policy.resolve(), folders.resolve()}) != 3):
        raise ValueError("invalid protected restore destinations")
    policy_stage, folder_stage, data_stage = (volume / STAGE for volume in (policy, folders, data_root))
    if any(policy.iterdir()) or any(folders.iterdir()) or any(map(os.path.lexists, (normal_target, data_stage))):
        raise FileExistsError("protected restore requires unused targets")
    if not identity or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("protected restore requires an identity and expected digest")

    created = []
    staged = None
    try:
        for directory in (policy_stage, folder_stage, data_stage):
            directory.mkdir(mode=0o700)
            created.append(directory)
            _sync_directory(directory.parent)
        protected_copy = folder_stage / "protected.age"
        normal_copy = data_stage / ("normal.tar.gz.age" if normal.name.endswith(".age") else "normal.tar.gz")
        with _archive_input(protected) as source, protected_copy.open("xb") as copy:
            shutil.copyfileobj(source, copy)
        if _digest(protected_copy) != expected_sha256:
            raise ValueError("protected archive digest mismatch")
        with _archive_input(normal) as source, normal_copy.open("xb") as copy:
            shutil.copyfileobj(source, copy)
        if workspace_stage is not None:
            workspace_stage.mkdir(mode=0o700)
            created.append(workspace_stage)
            workspace_tree = workspace_stage / WORKSPACE_STAGE
        else:
            workspace_tree = policy_stage / WORKSPACE_STAGE
        manifest = _restore_protected(protected_copy, identity, policy_stage, folder_stage,
                                      destination_roles=roles, workspace_stage=workspace_tree)
        normal_sha256 = _digest(normal_copy)
        if normal_sha256 != manifest["normal_sha256"]:
            raise ValueError("normal archive digest mismatch")
        pair = manifest["pair"]
        _verify_normal(normal_copy, identity, pair, data_stage)
        staged = StagedPair(pair, normal_copy, policy_stage / REGISTRY, folder_stage / FOLDERS,
                            data_stage / "ordinary", normal_sha256,
                            workspaces=(workspace_tree / workspace_archive.ROOT
                                        if manifest.get("workspaces") else None))
        yield staged
    finally:
        if staged is None or not staged.promoting:
            for directory in reversed(created):
                shutil.rmtree(directory)


def restore_pair(data_root, policy, folders, normal_target, normal, protected,
                 expected_sha256, identity, normal_restore):
    """Install a verified pair in unused volumes; remove the broker gate last."""
    with stage_restore(data_root, policy, folders, normal_target, normal, protected,
                       expected_sha256, identity) as staged:
        if staged.workspaces is not None:
            raise ValueError("protected workspace promotion is not enabled")
        normal_restore(staged.normal_archive, to=staged.ordinary_stage, identity=identity,
                       rebase_to=normal_target / backup.ARCHIVE_ROOT)
        if os.path.lexists(staged.folders / STAGE):
            raise ValueError("protected folder uses the reserved staging name")
        _sync_tree(staged.folders)
        _sync_tree(staged.ordinary_stage)
        with _archive_input(staged.registry) as registry:
            os.fsync(registry.fileno())
        # The restored data directory can itself be the writable boot mount.
        # Its inode keeps this lease when the containing directory is renamed.
        with data_lock(staged.ordinary_stage / backup.ARCHIVE_ROOT, exclusive=True):
            staged.promoting = True  # from here any failure retains the admission gate
            for entry in sorted(staged.folders.iterdir()):
                entry.rename(folders / entry.name)
            os.chown(folders, *SERVICE)
            _sync_directory(folders)
            staged.ordinary_stage.rename(normal_target)
            _sync_directory(data_root)
            staged.registry.rename(policy / REGISTRY)
            os.chown(policy, *SERVICE)
            _sync_directory(policy)
            shutil.rmtree(folders / STAGE)
            _sync_directory(folders)
            shutil.rmtree(data_root / STAGE)
            _sync_directory(data_root)
            shutil.rmtree(policy / STAGE)
            _sync_directory(policy)
        return staged.pair_id


def _mount_roots():
    def unescape(value):
        return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)

    with open("/proc/self/mountinfo", encoding="utf-8") as stream:
        return {Path(unescape(line.split()[4])) for line in stream}


def _normal_child(code, arguments, node, identity=None):
    command = [sys.executable, "-I", "-c", code, *map(str, arguments)]
    return subprocess.run(command, input=identity, check=True, user=node[0],
                          group=node[1], extra_groups=[], capture_output=True)


def _node_backup(data, output, tag, node):
    with tempfile.TemporaryDirectory(prefix="protected-normal-") as scratch:
        directory = Path(scratch)
        os.chown(directory, *node)
        result = _normal_child("""
import sys
from woltspace.backup import create_backup
print(create_backup(sys.argv[1], out_dir=sys.argv[2], tag=sys.argv[3]).archive.name)
""", (data, directory, tag), node)
        name = backup.archive_name(tag, encrypted=True)
        if result.stdout.decode().strip() != name:
            raise ValueError("unexpected normal backup output")
        archive = output / name
        if os.path.lexists(archive) or os.path.lexists(archive.with_name(f".{name}.part")):
            raise FileExistsError("normal backup already exists")
        with _archive_input(directory / name) as source, backup.sealed_file(archive, None) as sink:
            shutil.copyfileobj(source, sink)
        return archive


def _node_restore(archive, *, to, identity, rebase_to, node):
    # This directory contains only the ordinary member. Protected staging stays private.
    ordinary_stage = to.parent
    to.mkdir(mode=0o700)
    os.chown(to, *node)
    os.chown(archive, ROOT[0], node[1])
    archive.chmod(0o640)
    os.chown(ordinary_stage, ROOT[0], node[1])
    ordinary_stage.chmod(0o710)
    try:
        _normal_child("""
from pathlib import Path
import sys
from woltspace.backup import restore_backup
restore_backup(sys.argv[1], to=sys.argv[2], identity=sys.stdin.buffer.read(), rebase_to=Path(sys.argv[3]))
""", (archive, to, rebase_to), node, identity)
    finally:
        ordinary_stage.chmod(0o700)


@contextmanager
def _preview_directory(path, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NOATIME, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _entry_class(path, info, link, node_uid, mounted):
    mode = info.st_mode
    if mounted:
        return "mount"
    if any(0xD800 <= ord(char) <= 0xDFFF for char in path):
        return "invalid-text"
    if info.st_uid != node_uid:
        return "foreign-owner"
    if mode & 0o6000:
        return "set-id"
    if stat.S_ISLNK(mode):
        target = posixpath.normpath(posixpath.join(posixpath.dirname(path), link))
        return "escaping-link" if target.startswith(("/", "../")) or target == ".." else "relative-link"
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        return "special"
    if stat.S_ISREG(mode) and info.st_nlink != 1:
        return "hard-link"
    if any(part.startswith(".") for part in path.split("/")):
        return "hidden"
    if stat.S_ISREG(mode) and mode & 0o111:
        return "executable"
    return "directory" if stat.S_ISDIR(mode) else "file"


def _inventory(active, name, node_uid, mounts, emit):
    counts, unsupported = {}, []
    largest = attributes = acls = 0
    root = active / name
    device = active.stat().st_dev

    def record(parent, entry, path, info):
        nonlocal largest, attributes, acls
        mounted = info.st_dev != device or root.joinpath(path) in mounts
        link = os.readlink(entry, dir_fd=parent) if not mounted and stat.S_ISLNK(info.st_mode) else None
        kind = _entry_class(path, info, link, node_uid, mounted)
        names = sorted(os.listxattr(f"/proc/self/fd/{parent}/{entry}", follow_symlinks=False)) if not mounted else []
        attributes += len(names)
        acls += sum(name.startswith("system.posix_acl_") for name in names)
        emit([path, kind, info.st_mode, info.st_size, info.st_uid, info.st_gid, info.st_mtime_ns, link, names])
        size = info.st_size if stat.S_ISREG(info.st_mode) else 0
        largest = max(largest, size)
        bucket = counts.setdefault(kind, {"entries": 0, "bytes": 0})
        bucket["entries"] += 1
        bucket["bytes"] += size
        if kind not in {"file", "directory", "hidden", "executable", "relative-link"}:
            unsupported.append({"path": path, "class": kind})
        if not mounted and stat.S_ISDIR(info.st_mode):
            with _preview_directory(entry, dir_fd=parent) as directory:
                opened = os.fstat(directory)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise ValueError("workspace changed during inventory")
                for child in sorted(os.listdir(directory)):
                    record(directory, child, posixpath.join(path, child),
                           os.stat(child, dir_fd=directory, follow_symlinks=False))

    with _preview_directory(active) as parent:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("selected workspace is not a directory")
        record(parent, name, "", info)
    return {"classes": counts, "largest_file": largest, "xattrs": attributes, "acls": acls,
            "unsupported": unsupported}


def _import_identity(db, version, folders, name, mounts, service):
    row = db.execute("SELECT id FROM principals WHERE name = ? AND retired = 0", (name,)).fetchone()
    principal = row[0] if row else None
    if row and (not isinstance(principal, str) or not dummy_broker.PRINCIPAL.fullmatch(principal)):
        raise ValueError("invalid protected identity")
    statuses = [status for (status,) in db.execute(
        "SELECT status FROM creates WHERE name = ? AND status NOT IN ('rejected', 'retired') ORDER BY status",
        (name,),
    )]
    provisioned = version >= 4 and principal is not None and db.execute(
        "SELECT 1 FROM folders WHERE principal = ?", (principal,),
    ).fetchone() is not None
    collisions = ["held-name"] if any(status != "launched" for status in statuses) else []
    if principal is not None:
        target = folders / principal
        if os.path.lexists(target):
            info = target.lstat()
            if (target in mounts or info.st_dev != folders.stat().st_dev or not stat.S_ISDIR(info.st_mode)
                    or _owner(info) != service or stat.S_IMODE(info.st_mode) != 0o700):
                collisions.append("unsafe-target")
            else:
                with _preview_directory(target) as fd:
                    if os.listdir(fd):
                        collisions.append("occupied-target")
        elif provisioned:
            collisions.append("missing-target")
    return {"name": name, "principal": principal, "needs_id": principal is None,
            "create_statuses": statuses, "provisioned": provisioned, "collisions": collisions}


def _preview_selection(names):
    if (not names or len(names) > dummy_broker.CAPACITY or len(set(names)) != len(names)
            or any(name in {"apps", "projects"} or not dummy_broker.NAME.fullmatch(name) for name in names)):
        raise ValueError("invalid workspace selection")


def _preview_inventory(policy, folders, active, names, node_uid, mounts, *, service=None):
    """Inventory under the caller's already held stopped lease."""
    service = SERVICE if service is None else service
    _directory(policy, {service}, 0o700)
    _directory(folders, {service}, 0o700)
    with _preview_directory(policy) as fd:
        registry = _stopped_registry(policy, os.listdir(fd), service=service)
    if registry in mounts:
        raise ValueError("protected registry cannot be a separate mount")
    version = _registry(registry)
    digest = hashlib.sha256()

    def emit(value):
        digest.update((json.dumps(value, sort_keys=True) + "\n").encode())

    roots = []
    with closing(sqlite3.connect(registry.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        remaining = dummy_broker.CAPACITY - db.execute(
            "SELECT count(*) FROM principals WHERE name IS NOT NULL"
        ).fetchone()[0]
        identities = [_import_identity(db, version, folders, name, mounts, service) for name in sorted(names)]
        capacity = sum(identity["needs_id"] for identity in identities) > remaining
        for identity in identities:
            if capacity and identity["needs_id"]:
                identity["collisions"].append("capacity")
            emit(identity)
            roots.append({**identity, **_inventory(active, identity["name"], node_uid, mounts, emit)})
    space = os.statvfs(folders)
    return {"sha256": digest.hexdigest(), "roots": roots, "free_bytes": space.f_bavail * space.f_frsize}, registry


def import_preview(data, policy, folders, output, active, names, node_uid, mounts):
    if os.environ.get("WOLTSPACE_FEATURE_ISOLATION") != "true":
        raise ValueError("protected workspace preview requires isolation")
    _preview_selection(names)
    if any(root == output or root in output.parents for root in (data, policy, folders)):
        raise ValueError("preview output must be outside inspected mounts")
    with offline_lock(data, wolts_dir=active):
        _directory(output, {ROOT}, 0o700)
        report, _ = _preview_inventory(policy, folders, active, names, node_uid, mounts)
        target = output / "import-preview.json"
        with tempfile.NamedTemporaryFile(dir=output, prefix=".import-preview.", delete=False) as sink:
            temporary = Path(sink.name)
            try:
                sink.write((json.dumps(report, sort_keys=True) + "\n").encode())
                sink.close()
                os.link(temporary, target, follow_symlinks=False)  # atomic publication without replacement
            finally:
                temporary.unlink()
        return report["sha256"]


def main(argv=None):
    """A root-only entry for the trusted caller's disposable, stopped volumes."""
    import argparse
    import pwd

    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--folders", required=True, type=Path)
    commands = parser.add_subparsers(dest="operation", required=True)
    create = commands.add_parser("backup")
    create.add_argument("--output", required=True, type=Path)
    create.add_argument("--pair", required=True)
    create.add_argument("--wolts", type=Path, help="active lodge root inside the data mount")
    preview = commands.add_parser("import-preview")
    preview.add_argument("--output", required=True, type=Path)
    preview.add_argument("--wolts", type=Path, help="active lodge root inside the data mount")
    preview.add_argument("names", nargs="+", help="selected wolt folder names")
    load = commands.add_parser("restore")
    load.add_argument("--to", required=True, type=Path)
    load.add_argument("--normal", required=True, type=Path)
    load.add_argument("--protected", required=True, type=Path)
    load.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != ROOT[0]:
            raise PermissionError("protected backup requires root")
        os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
        mounts = tuple(path.resolve(strict=True) for path in (args.data, args.policy, args.folders))
        mount_roots = _mount_roots()
        if len(set(mounts)) != 3 or not set(mounts) <= mount_roots:
            raise ValueError("three separate destination mounts are required")
        data, policy, folders = mounts
        account = pwd.getpwnam("node")
        if args.operation == "backup":
            node = account.pw_uid, account.pw_gid
            active = args.wolts.resolve(strict=True) if args.wolts is not None else data
            output = args.output.resolve(strict=True)
            archive, digest = backup_pair(data, policy, folders, output, args.pair,
                                          lambda tag: _node_backup(active, output, tag, node), wolts_dir=active)
            print(json.dumps({"pair": args.pair, "protected": archive.name, "sha256": digest}))
        elif args.operation == "import-preview":
            active = args.wolts.resolve(strict=True) if args.wolts is not None else data
            digest = import_preview(data, policy, folders, args.output.resolve(strict=True), active,
                                    args.names, account.pw_uid, mount_roots)
            print(json.dumps({"sha256": digest}))
        else:
            identity = sys.stdin.buffer.read(65537)
            if len(identity) > 65536:
                raise ValueError("age identity exceeds the input bound")
            pair = restore_pair(data, policy, folders, args.to.absolute(), args.normal, args.protected,
                                args.sha256, identity,
                                lambda *a, **kw: _node_restore(*a, **kw, node=(account.pw_uid, account.pw_gid)))
            print(json.dumps({"pair": pair}))
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError, tarfile.TarError, EOFError, RecursionError) as error:
        print(f"Protected recovery refused ({type(error).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
