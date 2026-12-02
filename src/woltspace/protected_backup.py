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
from collections import deque
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path, PurePosixPath

from . import (
    backup,
    box_links,
    broker_startup,
    dummy_broker,
    protected_launcher,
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


NATIVE_AGE = Path("/usr/bin/age")
NATIVE_CHILD_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
NATIVE_AGE_ENV = {"PATH": "/dev/null", "LANG": "C.UTF-8"}


def _native_age():
    if os.geteuid() != ROOT[0]:
        raise PermissionError("native age custody requires root")
    broker_startup.protected(NATIVE_AGE)
    executable = NATIVE_AGE.stat()
    if not stat.S_ISREG(executable.st_mode) or not executable.st_mode & stat.S_IXUSR:
        raise ValueError("trusted native age executable unavailable")
    return str(NATIVE_AGE)


def _native_encryption():
    recipient = os.environ.get(backup.AGE_RECIPIENT_ENV, "").strip()
    if not recipient or len(recipient) > 256 or not recipient.isascii():
        raise ValueError("native protected backup requires a bounded age recipient")
    return _native_age(), recipient


def _native_decrypted(archive, identity):
    if not isinstance(identity, bytes) or not 0 < len(identity) <= 65536:
        raise ValueError("native protected restore requires a bounded age identity")
    return backup._decrypted(archive, identity, age_executable=_native_age(), age_env=NATIVE_AGE_ENV)


def _role_owners(enrollment):
    owners = {role: (account.uid, account.gid) for role, account in
              (("service", enrollment.service), ("worker", enrollment.worker))}
    return _source_roles({role: list(pair) for role, pair in owners.items()})


def _archive_roles(enrollment):
    if enrollment is not None:
        return _role_owners(enrollment)
    return _source_roles({"service": list(SERVICE), "worker": list(WORKER)})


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


@contextmanager
def private_archive(path):
    _directory(path.parent, {ROOT}, 0o700)
    with _archive_input(path) as stream:
        info = os.fstat(stream.fileno())
        if _owner(info) != ROOT or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("unsafe private recovery archive")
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


def _valid_tar_member(member, types, *, mode=None):
    return (member.type in types and member.sparse is None and member.size >= 0
            and (mode is None or member.mode == mode))


def _member(member, service=None):
    service = SERVICE if service is None else service
    name = PurePosixPath(member.name)
    if member.name != name.as_posix() or name.is_absolute() or ".." in name.parts:
        raise ValueError("invalid protected member path")
    owner = member.uid, member.gid
    if member.mode & 0o6000 or not _valid_tar_member(member, {tarfile.REGTYPE, tarfile.DIRTYPE}):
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


WORKSPACES = "workspaces"
TYPES = {"directory": {tarfile.DIRTYPE}, "file": {tarfile.REGTYPE, tarfile.AREGTYPE}, "link": {tarfile.SYMTYPE}}
PAX_FIELDS = {"path", "linkpath", "size", "mtime"}
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_LINKS = 40  # Linux resolves at most this many links in one path lookup.


@dataclass(frozen=True)
class WorkspaceMember:
    path: str
    kind: str
    mode: int
    role: str
    value: str | None = None  # SHA-256 for a file, literal target for a link


def valid_member_text(value):
    return (isinstance(value, str) and bool(value)
            and not any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF
                        or char == "\\" for char in value))


def _path(value):
    if not valid_member_text(value) or any(part in {"", ".", ".."} or len(part.encode()) > 255 for part in value.split("/")):
        raise ValueError("invalid workspace member path")
    return value.split("/")


def _manifest_entry(row, principals):
    if not isinstance(row, dict) or not row:
        raise ValueError("invalid workspace manifest entry")
    path, kind, mode, role = (row.get(key) for key in ("path", "type", "mode", "role"))
    parts = _path(path)
    if (parts[0] != WORKSPACES or (len(parts) > 1 and
            (not dummy_broker.PRINCIPAL.fullmatch(parts[1]) or parts[1] not in principals))
            or (len(parts) > 2 and parts[2] != "w")):
        raise ValueError("invalid workspace identity root")
    if not isinstance(kind, str) or kind not in TYPES or type(mode) is not int or not 0 <= mode <= 0o777:
        raise ValueError("invalid workspace member type or mode")
    if len(parts) <= 2:
        if (kind, mode, role) != ("directory", 0o700, "service"):
            raise ValueError("workspace ancestors must be sealed service directories")
    elif role != "worker" or (len(parts) == 3 and kind != "directory"):
        raise ValueError("workspace root and entries must belong to the worker")

    extra = {"file": "sha256", "link": "target"}.get(kind)
    fields = {"path", "type", "mode", "role"}
    if extra:
        fields.add(extra)
    if row.keys() != fields:
        raise ValueError("invalid workspace manifest fields")
    value = row[extra] if extra else None
    if kind == "file" and (not isinstance(value, str) or not SHA256.fullmatch(value)):
        raise ValueError("invalid workspace file digest")
    if kind == "link" and (mode != 0o777 or not isinstance(value, str) or not valid_member_text(value) or value.startswith("/")
                           or len(value.encode()) > 4095):
        raise ValueError("invalid workspace link target")
    return WorkspaceMember(path, kind, mode, role, value)


def _resolve_link(entries, entry):
    root, principal, workspace, *remainder = entry.path.split("/")
    base = f"{root}/{principal}/{workspace}"
    resolved = remainder[:-1]
    # A trailing slash requires the result to be a directory, just like a
    # final dot component. Repeated slashes otherwise carry no path segment.
    pending = deque(entry.value.split("/"))
    hops = 1
    while pending:
        current = entries["/".join((base, *resolved))]
        if current.kind != "directory":
            raise ValueError("workspace link traverses a non-directory")
        part = pending.popleft()
        if not part or part == ".":
            continue
        if part == "..":
            if not resolved:
                raise ValueError("workspace link escapes its stable-ID root")
            resolved.pop()
            continue
        child = entries.get("/".join((base, *resolved, part)))
        if child is None:
            raise ValueError("workspace link target is absent")
        if child.kind == "link":
            hops += 1
            if hops > MAX_LINKS:
                raise ValueError("workspace link cycle or excessive indirection")
            pending.extendleft(reversed(child.value.split("/")))
        else:
            resolved.append(part)


def _match_member(member, entry):
    if (not _valid_tar_member(member, TYPES[entry.kind], mode=entry.mode)
            or member.pax_headers.keys() - PAX_FIELDS):
        raise ValueError("workspace archive metadata differs or is unsupported")
    if entry.kind != "file" and member.size:
        raise ValueError("workspace non-file archive member contains data")
    if member.linkname != (entry.value if entry.kind == "link" else ""):
        raise ValueError("workspace archive link target differs")


def validate_workspace_manifest(manifest, principal_ids):
    """Validate immutable metadata and the whole internal link graph."""
    principals = frozenset(principal_ids)
    entries = {}
    for row in manifest:
        entry = _manifest_entry(row, principals)
        if entry.path in entries:
            raise ValueError("duplicate workspace manifest path")
        entries[entry.path] = entry

    for path, entry in entries.items():
        if path == WORKSPACES:
            continue
        parent = entries.get(path.rpartition("/")[0])
        if parent is None or parent.kind != "directory":
            raise ValueError("workspace entry has no explicit directory parent")
        if path.count("/") == 1 and f"{path}/w" not in entries:
            raise ValueError("stable-ID workspace directory is absent")
    for entry in entries.values():
        if entry.kind == "link":
            _resolve_link(entries, entry)

    return entries


def validate_workspace_members(members, manifest, principal_ids, open_file, *, source_roles=None):
    """Return a canonical immutable staging plan after validating headers, bytes and links.

    Manifest is a sequence of typed records so duplicates remain observable.
    Names are canonical POSIX archive paths. `open_file(TarInfo)` must return a
    binary archive-member stream at offset zero. Header uid/gid are never used
    as extraction authority. The caller must apply only validated logical roles.
    """
    entries = validate_workspace_manifest(manifest, principal_ids)
    seen = set()
    for member in members:
        entry = entries.get(member.name)
        if entry is None or member.name in seen:
            raise ValueError("unexpected or duplicate workspace archive path")
        _match_member(member, entry)
        if source_roles is not None and (member.uid, member.gid) != source_roles[entry.role]:
            raise ValueError("workspace archive owner differs from source role")
        if entry.kind == "file":
            digest, size = hashlib.sha256(), 0
            with open_file(member) as stream:
                while chunk := stream.read(1024 * 1024):
                    size += len(chunk)
                    if size > member.size:
                        raise ValueError("workspace archive file exceeds its size")
                    digest.update(chunk)
            if size != member.size or digest.hexdigest() != entry.value:
                raise ValueError("workspace archive file size or digest differs")
        seen.add(member.name)
    if seen != entries.keys():
        raise ValueError("workspace archive is missing a manifest member")
    return tuple(entries[path] for path in sorted(entries))


def _write_workspace_members(tar, store, principals, *, selected=None, source_owner=None, roles=None, box=False, box_prefix=None):
    """Stream the selected, stopped store into a still-private protected archive."""
    contents = _write_tree_members(tar, store, principals, selected=selected, source_owner=source_owner,
                                   roles=roles, box=box, box_prefix=box_prefix)
    validate_workspace_manifest(contents, principals)
    return contents


def _write_flat_members(tar, store, source_owner, destination_owner, *, exclude=(), include_root=True, box=False):
    """Stream all ordinary members, without the ordinary backup's size, name or type exclusions."""
    return _write_tree_members(tar, store, (), source_owner=source_owner,
                               flat_owner=destination_owner, exclude=exclude, include_root=include_root, box=box)


def _write_tree_members(tar, store, principals, *, selected=None, source_owner=None, roles=None,
                        flat_owner=None, exclude=(), include_root=True, box=False, box_prefix=None):
    contents = []
    root = WORKSPACES if flat_owner is None else backup.ARCHIVE_ROOT
    roles = {"service": SERVICE, "worker": WORKER} if roles is None else roles
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_CLOEXEC

    def write(parent, name, path, mount, scope=None, relative=""):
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
            service = flat_owner is None and path.count("/") <= 1
            owner = flat_owner if flat_owner is not None else roles["service" if service else "worker"]
            physical_owner = owner if source_owner is None else source_owner
            if (_owner(info) != physical_owner or mode & 0o7000
                    or (service and (mode != 0o700 or not stat.S_ISDIR(info.st_mode)))
                    or (flat_owner is None and path.count("/") == 2 and not stat.S_ISDIR(info.st_mode))):
                raise ValueError("unsupported workspace owner or mode")
            member = tarfile.TarInfo(path)
            member.mode, member.uid, member.gid, member.mtime = mode, *owner, int(info.st_mtime)
            row = {"path": path, "mode": mode, "role": "service" if service else "worker"}
            if stat.S_ISLNK(info.st_mode):
                if os.listxattr(f"/proc/self/fd/{parent}/{name}", follow_symlinks=False):
                    raise ValueError("workspace has unsupported extended attributes")
                member.type, member.linkname = tarfile.SYMTYPE, os.readlink("", dir_fd=pin)
                if box and scope is not None:
                    if not relative:
                        box_links.refuse("", scope)
                    source_root = store / scope
                    logical = source_root if box_prefix is None else box_prefix / scope
                    runtime_path = f".codex/{relative}" if scope == ".codex" else relative
                    member.linkname, _ = box_links.classify(
                        source_root, relative, member.linkname, scope, logical=logical,
                        runtime_path=runtime_path, private=flat_owner is None)
                    if member.linkname is None:
                        if _workspace_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _workspace_identity(info):
                            raise ValueError("workspace changed during archive")
                        return
                elif box and flat_owner is not None:
                    box_links.check_catalog_alias(name, member.linkname)
                row.update(type="link", target=member.linkname)
                tar.addfile(member)
            elif stat.S_ISDIR(info.st_mode):
                fd = os.open(".", flags | os.O_DIRECTORY, dir_fd=pin)
                stack.callback(os.close, fd)
                if os.listxattr(fd):
                    raise ValueError("workspace has unsupported extended attributes")
                member.type = tarfile.DIRTYPE
                row["type"] = "directory"
                if path != root or include_root:
                    tar.addfile(member)
                names = sorted(os.listdir(fd))
                if path == root:
                    names = (sorted(principals) if flat_owner is None
                             else [name for name in names if name not in exclude])
                elif service and names != ["w"]:
                    raise ValueError("stable-ID workspace directory must contain only w")
                for child in names:
                    if box and flat_owner is not None and path == root:
                        child_info = os.stat(child, dir_fd=fd, follow_symlinks=False)
                        child_scope = child if child == ".codex" or stat.S_ISDIR(child_info.st_mode) else None
                        write(fd, child, f"{path}/{child}", mount, child_scope)
                    else:
                        write(fd, child, f"{path}/{child}", mount, scope, posixpath.join(relative, child))
            elif stat.S_ISREG(info.st_mode) and (
                info.st_nlink == 1 or (box and scope and box_links.GIT_OBJECT.fullmatch(relative))
            ):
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
                if box and scope is not None and info.st_nlink != 1:
                    box_links.refuse(scope, relative)
                raise ValueError("workspace has an unsupported file type or link count")
            if _workspace_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _workspace_identity(info):
                raise ValueError("workspace changed during archive")
            if path != root or include_root:
                contents.append(row)

    if selected is None:
        parent = os.open(store.parent, (flags & ~os.O_NOATIME) | os.O_DIRECTORY)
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
                write(parent, name, wrapper + "/w", mount, name)
        finally:
            os.close(parent)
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


def backup_pair(data_root, policy, folders, output, pair_id, normal_backup, *, wolts_dir=None,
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
    roles = _archive_roles(source_enrollment)
    service = roles["service"]
    _directory(policy, {service}, 0o700)
    _directory(output, {ROOT}, 0o700)
    _directory(folders, {service}, 0o700)
    registry = _stopped_registry(policy, (entry.name for entry in policy.iterdir()), service=service)
    encryption = _native_encryption()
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
    manifest = {
        "format": 3, "pair": pair_id, "schema": version, "normal_sha256": _digest(normal), "files": {},
        "source_roles": {role: list(owner) for role, owner in roles.items()}, "workspaces": [],
    }
    with (backup.sealed_file(archive, encryption, age_env=NATIVE_AGE_ENV) as sink,
          tarfile.open(fileobj=sink, mode="w|gz") as tar):
        for path, member in _entries(tar, folders, registry, service=service):
            if member.isfile():
                with _archive_input(path) as data:
                    reader = HashingReader(data)
                    tar.addfile(member, reader)
                manifest["files"][member.name] = reader.digest.hexdigest()
            else:
                tar.addfile(member)
        if workspace_store is not None:
            manifest["workspaces"] = _write_workspace_members(tar, workspace_store, workspace_ids, roles=roles)
        data = json.dumps(manifest).encode()
        meta = tarfile.TarInfo(MANIFEST)
        meta.mode, meta.size = 0o600, len(data)
        tar.addfile(meta, io.BytesIO(data))
    return archive, _digest(archive)


def _verify_normal(path, identity, pair, scratch):
    if not path.name.endswith(".age"):
        raise ValueError("protected restore requires an encrypted ordinary archive")
    with _native_decrypted(path, identity) as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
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


def _protected_members(members, policy_stage, *, service=None):
    backup.audit_members(members, policy_stage)
    for member in members:
        if member.name != MANIFEST:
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


def _stage_members(tar, entries, *, restore_mtime=False):
    """Materialize validated entries with the destination's trusted owners."""
    directories, links = [], []
    for member, path, owner in sorted(entries, key=lambda entry: entry[1].parts):
        if member.isdir():
            path.mkdir(mode=0o700)
            directories.append((member, path, owner))
        elif member.issym():
            links.append((member, path, owner))
        else:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out, tar.extractfile(member) as stream:
                shutil.copyfileobj(stream, out)
                os.fchown(out.fileno(), *owner)
                os.fchmod(out.fileno(), member.mode)
            if restore_mtime:
                tar.utime(member, str(path))
    for member, path, owner in links:
        path.symlink_to(member.linkname)
        os.chown(path, *owner, follow_symlinks=False)
    for member, path, owner in reversed(directories):
        os.chown(path, *owner)
        path.chmod(member.mode)
        if restore_mtime:
            tar.utime(member, str(path))


def _verify_helper_contents(manifest, names, policy_stage, folder_stage):
    files = {name: _digest(_destination(name, policy_stage, folder_stage) / name)
             for name, member in names.items() if member.isfile() and name != MANIFEST}
    if manifest["files"] != files or manifest["schema"] != _registry(policy_stage / REGISTRY):
        raise ValueError("protected archive integrity check failed")


def _stage_workspace(tar, members, plan, stage, *, roles=None):
    stage.mkdir(mode=0o700)
    members_by_name = {member.name: member for member in members}
    roles = {"service": SERVICE, "worker": WORKER} if roles is None else roles
    _stage_members(tar, ((members_by_name[entry.path], stage / entry.path, roles[entry.role]) for entry in plan))


def _read_manifest(tar, member):
    if not _valid_tar_member(member, {tarfile.REGTYPE}, mode=0o600) or (member.uid, member.gid) != (0, 0):
        raise ValueError("invalid protected manifest member")
    with tar.extractfile(member) as stream:
        return json.load(stream, object_pairs_hook=dummy_broker._unique)


def _restore_protected(archive, identity, policy_stage, folder_stage, *, destination_roles, workspace_stage):
    """Validate and stage one format-3 archive from a private decrypted snapshot."""
    with tempfile.TemporaryFile(dir=policy_stage) as plain:
        with _native_decrypted(archive, identity) as source:
            shutil.copyfileobj(source, plain)
        plain.seek(0)
        with tarfile.open(fileobj=plain, mode="r:gz") as tar:
            helpers, workspaces, manifest = [], [], None
            for member in tar:
                if member.name == MANIFEST:
                    if manifest is not None:
                        raise ValueError("duplicate protected manifest")
                    manifest = _read_manifest(tar, member)
                if member.name == WORKSPACES or member.name.startswith(WORKSPACES + "/"):
                    workspaces.append(member)
                else:
                    helpers.append(member)
            if (not isinstance(manifest, dict) or type(manifest.get("format")) is not int
                    or manifest["format"] != 3):
                raise ValueError("unsupported protected archive format")
            fields = {"pair", "schema", "normal_sha256", "files", "format", "workspaces", "source_roles"}
            if (set(manifest) != fields or type(manifest["schema"]) is not int
                    or not isinstance(manifest["workspaces"], list)
                    or not isinstance(manifest["pair"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", manifest["pair"])):
                raise ValueError("invalid protected workspace manifest")
            source_roles = _source_roles(manifest["source_roles"])
            names = _protected_members(helpers, policy_stage, service=source_roles["service"])
            entries = (
                (member, _destination(member.name, policy_stage, folder_stage) / member.name,
                 ROOT if member.name == MANIFEST else destination_roles["service"])
                for member in helpers
            )
            _stage_members(tar, entries, restore_mtime=True)
            _verify_helper_contents(manifest, names, policy_stage, folder_stage)
            registry = policy_stage / REGISTRY
            with closing(sqlite3.connect(registry.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                principals = {pid for (pid,) in db.execute(
                    "SELECT id FROM principals WHERE retired = 0 AND name IS NOT NULL"
                )}
            plan = validate_workspace_members(
                workspaces, manifest["workspaces"], principals, tar.extractfile, source_roles=source_roles)
            if plan:
                if not any(entry.role == "worker" for entry in plan):
                    raise ValueError("protected workspace archive has no workspace")
                _stage_workspace(tar, workspaces, plan, workspace_stage, roles=destination_roles)
            return manifest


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


def _retire_stage(directory):
    shutil.rmtree(directory)
    _sync_directory(directory.parent)


@contextmanager
def _stage_restore_locked(data_root, policy, folders, normal_target, normal, protected, expected_sha256, identity, *,
                          destination_enrollment=None, workspace_stage=None):
    """Stage a pair using the trusted caller's already held stopped leases."""
    roles = _archive_roles(destination_enrollment)
    _directory(policy, {ROOT, roles["service"]}, 0o700)
    _directory(folders, {ROOT, roles["service"]}, 0o700)
    if not normal.name.endswith(".age"):
        raise ValueError("protected restore requires an encrypted ordinary archive")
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
        normal_copy = data_stage / "normal.tar.gz.age"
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
                            workspaces=(workspace_tree / WORKSPACES
                                        if manifest.get("workspaces") else None))
        yield staged
    finally:
        if staged is None or not staged.promoting:
            for directory in reversed(created):
                _retire_stage(directory)


def restore_pair(data_root, policy, folders, normal_target, normal, protected,
                 expected_sha256, identity, normal_restore):
    """Install a verified pair in unused volumes; remove the broker gate last."""
    with stage_restore(data_root, policy, folders, normal_target, normal, protected,
                       expected_sha256, identity) as staged:
        if staged.workspaces is not None:
            raise ValueError("protected workspace promotion is not enabled")
        normal_restore(staged.normal_archive, to=staged.ordinary_stage, identity=identity,
                       rebase_to=normal_target / backup.ARCHIVE_ROOT)
        _sync_tree(staged.folders)
        _sync_tree(staged.ordinary_stage)
        with _archive_input(staged.registry) as registry:
            os.fsync(registry.fileno())
        # The restored data directory can itself be the writable boot mount.
        # Its inode keeps this lease when the containing directory is renamed.
        with (data_lock(staged.ordinary_stage / backup.ARCHIVE_ROOT, exclusive=True),
              _preview_directory(staged.folders) as source, _preview_directory(folders) as target):
            members = _pin_members(source, target)
            staged.promoting = True  # from here any failure retains the admission gate
            _publish_members(source, target, members)
            os.chown(folders, *SERVICE)
            _sync_directory(folders)
            staged.ordinary_stage.rename(normal_target)
            _sync_directory(data_root)
            staged.registry.rename(policy / REGISTRY)
            os.chown(policy, *SERVICE)
            _sync_directory(policy)
            for volume in (folders, data_root, policy):
                _retire_stage(volume / STAGE)
        return staged.pair_id


def _disjoint(*paths):
    for path in paths:
        if path != path.resolve(strict=True):
            raise ValueError("native archive roots must be canonical")
    for left, right in combinations(paths, 2):
        if left == right or left in right.parents or right in left.parents or os.path.samestat(left.stat(), right.stat()):
            raise ValueError("native archive roots must be separate")


def _node(config):
    node = config.node.uid, config.node.gid
    roles = _role_owners(config)
    if (any(type(value) is not int or not 0 < value < 2**32 - 1 for value in node)
            or any(node[0] == uid or node[1] == gid for uid, gid in roles.values())):
        raise ValueError("invalid native archive node account")
    return node


@contextmanager
def archive_leases(config, policy, folders, *external):
    _disjoint(config.data_root, config.workspaces, policy, folders, *external)
    active = config.managed_prefix
    if config.data_root not in active.parents or active != active.resolve(strict=True):
        raise ValueError("invalid native archive catalog")
    for path in (config.data_root, active, config.workspaces, policy, folders):
        broker_startup.protected(path.parent)
    _directory(active, {_node(config)}, 0o700)
    with offline_lock(config.data_root, wolts_dir=active), ExitStack() as stack:
        for root in (policy, folders, config.workspaces):
            stack.enter_context(data_lock(root, exclusive=True))
        yield


def backup_stopped(config, policy, folders, output, pair_id, workspace_ids, verify_stopped):
    """Write a format-3 pair using the already verified native enrollment."""
    with archive_leases(config, policy, folders, output):
        if verify_stopped() is not True:
            raise ValueError("native backup requires stopped storage")
        return _backup_pair_locked(
            config.data_root, policy, folders, output, pair_id,
            lambda tag: _native_node_backup(config.managed_prefix, output, tag, _node(config)),
            workspace_store=config.workspaces, workspace_ids=workspace_ids, source_enrollment=config,
        )


def _entry_identity(directory, name):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    return info.st_dev, info.st_ino


def _pin_members(source, target):
    if _mount_id(source) != _mount_id(target):
        raise ValueError("native archive publication crosses a mount")
    names = sorted(os.listdir(source))
    if STAGE in names:
        raise ValueError("native archive uses a reserved staging name")
    return [(name, _entry_identity(source, name)) for name in names]


def _publish_members(source, target, members):
    for name, expected in members:
        if _entry_identity(source, name) != expected:
            raise ValueError("staged native archive member changed")
        try:
            os.stat(name, dir_fd=target, follow_symlinks=False)
        except FileNotFoundError:
            os.rename(name, name, src_dir_fd=source, dst_dir_fd=target)
        else:
            raise FileExistsError("native archive publication target is occupied")
    os.fsync(source)
    os.fsync(target)


def _freeze_node_stage(fd, node):
    if _owner(os.fstat(fd)) != node:
        raise ValueError("native archive staging owner changed")
    os.fchown(fd, *ROOT)
    os.fchmod(fd, 0o700)
    os.fsync(fd)


def restore_fresh(config, policy, folders, normal, archive, digest, identity, verify_stopped, *,
                  begin_install=None, finish_install=None):
    """Materialize a format-3 pair at a stopped fresh destination without admitting startup.

    The host caller must keep service startup closed until separate destination
    enrollment and admission are complete. A failed publication retains staging.
    """
    node = _node(config)
    service = _role_owners(config)["service"]
    active, workspaces = config.managed_prefix, config.workspaces
    completion = None
    with archive_leases(config, policy, folders, normal, archive):
        for member in (normal, archive):
            with private_archive(member):
                pass
        _directory(workspaces, {ROOT, service}, 0o700)

        if any(active.iterdir()) or any(workspaces.iterdir()) or verify_stopped() is not True:
            raise ValueError("native restore requires fresh stopped storage")

        with _stage_restore_locked(
            config.data_root, policy, folders, config.data_root / ".native-restore-check",
            normal, archive, digest, identity, destination_enrollment=config,
            workspace_stage=workspaces / STAGE,
        ) as staged, ExitStack() as pins:
            if staged.workspaces is None:
                raise ValueError("native workspace restore needs protected workspaces")
            _native_node_restore(
                staged.normal_archive, to=staged.ordinary_stage, identity=identity, rebase_to=active, node=node,
            )
            if verify_stopped() is not True:
                raise ValueError("native restore node is still running")
            directory = _preview_directory
            stage_parent = pins.enter_context(directory(staged.ordinary_stage.parent))
            node_stage = pins.enter_context(directory(staged.ordinary_stage.name, dir_fd=stage_parent))
            _freeze_node_stage(node_stage, node)
            ordinary = staged.ordinary_stage / backup.ARCHIVE_ROOT
            ordinary_fd = pins.enter_context(directory(ordinary.name, dir_fd=node_stage))
            _freeze_node_stage(ordinary_fd, node)
            tmux_name = backup.RESTORED_TMUX_NAME
            tmux_fd = pins.enter_context(directory(tmux_name, dir_fd=node_stage))
            _freeze_node_stage(tmux_fd, node)
            tmux_target = pins.enter_context(directory(active.parent))
            if tmux_name in os.listdir(tmux_target):
                raise FileExistsError("restored native tmux destination is occupied")
            if os.listdir(tmux_fd) or _mount_id(tmux_fd) != _mount_id(tmux_target):
                raise ValueError("invalid restored native tmux directory")
            tmux_member = [(tmux_name, _entry_identity(node_stage, tmux_name))]
            roots = (
                (staged.workspaces, pins.enter_context(directory(staged.workspaces)), pins.enter_context(directory(workspaces))),
                (ordinary, ordinary_fd, pins.enter_context(directory(active))),
                (staged.folders, pins.enter_context(directory(staged.folders)), pins.enter_context(directory(folders))),
            )
            moves = []
            for source, src, dst in roots:
                _sync_tree(source)
                moves.append((src, dst, _pin_members(src, dst)))
            with _archive_input(staged.registry) as stream:
                os.fsync(stream.fileno())
            pair = staged.pair_id
            if finish_install is not None:
                principals = tuple(sorted(entry.name for entry in staged.workspaces.iterdir()))
                completion = pair, staged.normal_sha256, principals
            if begin_install is not None and begin_install() is not True:
                raise ValueError("native restore requires matching enrollment before publication")
            staged.promoting = True
            _publish_members(node_stage, tmux_target, tmux_member)
            os.fchown(tmux_fd, *node)
            os.fsync(tmux_fd)
            for source_fd, target_fd, members in moves:
                _publish_members(source_fd, target_fd, members)
            for root in (workspaces, folders, policy):
                os.chown(root, *service)
                _sync_directory(root)
            staged.registry.rename(policy / REGISTRY)
            _sync_directory(policy)
            staged.promoting = False
        if finish_install is not None and completion is not None:
            for root in (config.data_root, policy, folders, workspaces):
                _sync_directory(root)
            finish_install(*completion)
        return pair


def _mount_roots():
    def unescape(value):
        return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)

    with open("/proc/self/mountinfo", encoding="utf-8") as stream:
        return {Path(unescape(line.split()[4])) for line in stream}


def _native_normal_child(code, arguments, node, *, stdin, stdout, pass_fds=()):
    broker_startup.protected(Path(sys.executable))
    inherited = {"pass_fds": pass_fds} if pass_fds else {}
    subprocess.run([sys.executable, "-I", "-c", code, *map(str, arguments)],
                   user=node[0], group=node[1], extra_groups=[], env=NATIVE_CHILD_ENV,
                   stdin=stdin, stdout=stdout, stderr=subprocess.DEVNULL, check=True, **inherited)


def _native_node_backup(data, output, tag, node, *, full=False, box=False):
    encryption = _native_encryption()
    archive = output / backup.archive_name(tag, encrypted=True)
    if os.path.lexists(archive) or os.path.lexists(archive.with_name(f".{archive.name}.part")):
        raise FileExistsError("normal backup already exists")
    with tempfile.TemporaryFile(dir=output) as plain:
        flags = os.O_WRONLY | os.O_CLOEXEC
        with os.fdopen(os.open(f"/proc/self/fd/{plain.fileno()}", flags), "wb") as sink:
            _native_normal_child("""
import sys
from woltspace.backup import write_ordinary_backup
from woltspace.protected_backup import _write_full_ordinary_backup

path, tag, full = sys.argv[1:]
if full in ("full", "box"):
    _write_full_ordinary_backup(path, tag, sys.stdout.buffer, box=full == "box")
else:
    write_ordinary_backup(path, tag, sys.stdout.buffer)
""", (data, tag, "box" if box else "full" if full else "slim"), node, stdin=subprocess.DEVNULL, stdout=sink)
        with backup.sealed_file(archive, encryption, age_env=NATIVE_AGE_ENV) as sealed:
            shutil.copyfileobj(plain, sealed)
    return archive


def _write_full_ordinary_backup(root, tag, stream, *, box=False):
    """A stopped migration recovery archive includes every ordinary file."""
    root = Path(root)
    owner = os.getuid(), os.getgid()
    manifest = backup.build_manifest(root, tag, backup.Scan(full=True))
    manifest["secrets"] = {"present": True}
    with tarfile.open(fileobj=stream, mode="w|gz") as tar:
        rows = _write_flat_members(tar, root, owner, owner, include_root=False, box=box)
        manifest["entries"] = len(rows)
        data = json.dumps(manifest).encode()
        member = tarfile.TarInfo(backup.MANIFEST_NAME)
        member.size, member.mode = len(data), 0o600
        tar.addfile(member, io.BytesIO(data))


def _native_node_restore(archive, *, to, identity, rebase_to, node):
    stage = to.parent
    with tempfile.TemporaryFile(dir=stage) as plain:
        with _native_decrypted(archive, identity) as decrypted:
            shutil.copyfileobj(decrypted, plain)
        plain.flush()
        to.mkdir(mode=0o700)
        os.chown(to, *node)
        os.chown(stage, ROOT[0], node[1])
        stage.chmod(0o710)
        try:
            flags = os.O_RDONLY | os.O_CLOEXEC
            with os.fdopen(os.open(f"/proc/self/fd/{plain.fileno()}", flags), "rb") as source:
                _native_normal_child("""
from pathlib import Path
import sys
from woltspace.backup import restore_ordinary_backup
restore_ordinary_backup(sys.stdin.buffer, to=Path(sys.argv[1]), rebase_to=Path(sys.argv[2]))
""", (to, rebase_to), node, stdin=source, stdout=subprocess.DEVNULL)
        finally:
            stage.chmod(0o700)
            os.chown(stage, *ROOT)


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


def _inventory(active, name, node_uid, mounts, emit, *, box=False):
    counts, unsupported = {}, []
    largest = attributes = acls = 0
    root = active / name
    device = active.stat().st_dev

    def record(parent, entry, path, info):
        nonlocal largest, attributes, acls
        mounted = info.st_dev != device or root.joinpath(path) in mounts
        link = os.readlink(entry, dir_fd=parent) if not mounted and stat.S_ISLNK(info.st_mode) else None
        kind = _entry_class(path, info, link, node_uid, mounted)
        if box and kind in {"escaping-link", "relative-link"}:
            box_links.classify(root, path, link, name,
                               runtime_path=f".codex/{path}" if name == ".codex" else path)
            kind = "relative-link"
        elif box and kind == "hard-link":
            if not box_links.GIT_OBJECT.fullmatch(path):
                box_links.refuse(name, path)
            kind = "file"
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
            if box and stat.S_ISLNK(info.st_mode):
                box_links.refuse("", name)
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


def _preview_inventory(policy, folders, active, names, node_uid, mounts, *, service=None, box=False):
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
            roots.append({**identity, **_inventory(active, identity["name"], node_uid, mounts, emit, box=box)})
    if box:
        with _preview_directory(active) as fd:
            for name in sorted(os.listdir(fd)):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    box_links.check_catalog_alias(name, os.readlink(name, dir_fd=fd))
        if os.path.lexists(active / ".codex"):
            shared = _inventory(active, ".codex", node_uid, mounts, emit, box=True)
            if shared["unsupported"]:
                box_links.refuse(".codex", shared["unsupported"][0]["path"])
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
