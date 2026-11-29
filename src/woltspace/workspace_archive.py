"""Validate format-2 workspace members before a restore stages any links.

The format dispatcher supplies workspace members only. The registry and helper
subtree keep their own validators. This module never opens an on-disk workspace.
"""
import hashlib
import re
import tarfile
from collections import deque
from dataclasses import dataclass

from .dummy_broker import PRINCIPAL

ROOT = "workspaces"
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


def _text(value):
    return (isinstance(value, str) and bool(value)
            and not any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF
                        or char == "\\" for char in value))


def _path(value):
    if not _text(value) or any(part in {"", ".", ".."} or len(part.encode()) > 255 for part in value.split("/")):
        raise ValueError("invalid workspace member path")
    return value.split("/")


def _manifest_entry(row, principals):
    if not isinstance(row, dict) or not row:
        raise ValueError("invalid workspace manifest entry")
    path, kind, mode, role = (row.get(key) for key in ("path", "type", "mode", "role"))
    parts = _path(path)
    if (parts[0] != ROOT or (len(parts) > 1 and
            (not PRINCIPAL.fullmatch(parts[1]) or parts[1] not in principals))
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
    if kind == "link" and (mode != 0o777 or not isinstance(value, str) or not _text(value) or value.startswith("/")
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
    if (member.type not in TYPES[entry.kind] or member.mode != entry.mode or member.sparse is not None
            or member.pax_headers.keys() - PAX_FIELDS or member.size < 0):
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
        if path == ROOT:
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
