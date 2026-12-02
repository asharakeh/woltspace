"""Export one inert control unit from a completed Home or Box undo, as the root operator."""

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path

from . import (
    broker_startup,
    dummy_broker,
    native_conversion,
    native_history,
    native_migration,
    native_service,
    native_service_config,
)
from . import (
    protected_backup as protected,
)
from .lodge_storage import data_lock


def _parts(value):
    parts = value.split("/")
    if any(part in ("", ".", "..") or "\\" in part
           or any(ord(char) < 32 or ord(char) == 127 for char in part) for part in parts):
        raise ValueError("noncanonical recovery path")
    return parts


@contextmanager
def _custody(path):
    with protected._archive_input(path) as stream:
        info = os.fstat(stream.fileno())
        if protected._owner(info) != protected.ROOT or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("unsafe recovery custody")
        yield stream


def _members(archive, principal, unit, facts):
    selected = {}
    prefix = f"{principal}/"
    for member in archive:
        if member.name != prefix + unit and not member.name.startswith(prefix + unit + "/"):
            continue
        relative = member.name[len(prefix):]
        parts = _parts(relative)
        kind = "directory" if member.isdir() else "file"
        mode = (stat.S_IFDIR if member.isdir() else stat.S_IFREG) | member.mode
        row = facts.get(relative)
        if (relative in selected or member.type not in (tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.AREGTYPE)
                or member.sparse is not None or member.linkname or not 0 <= member.size <= native_conversion.MAX_CONTROL_BYTES
                or member.isdir() and member.size != 0 or native_conversion._git_redirect(parts, mode)
                or not isinstance(row, list) or len(row) != (2 if kind == "directory" else 3)
                or row[:2] != [kind, member.mode]):
            raise ValueError("unsupported recovery member")
        selected[relative] = member
    root = selected.get(unit)
    if (root is None or root.isdir() != unit.endswith(".git") or selected.keys() != facts.keys()
            or not root.isdir() and len(selected) != 1):
        raise ValueError("incomplete recovery unit")
    for relative in selected.keys() - {unit}:
        parent = selected.get(relative.rsplit("/", 1)[0])
        if parent is None or not parent.isdir():
            raise ValueError("conflicting recovery members")
    return selected


def _extract(archive, principal, unit, facts, stage):
    members = _members(archive, principal, unit, facts)
    for relative, member in sorted(members.items()):
        suffix = relative[len(unit):]
        path = stage / (unit.rsplit("/", 1)[-1] + suffix)
        if member.isdir():
            path.mkdir(mode=0o700)
            continue
        source = archive.extractfile(member)
        if source is None:
            raise ValueError("unreadable recovery member")
        with source, os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            digest = native_conversion._digest_stream(source, member.size, sink=output)
            output.flush()
            os.fsync(output.fileno())
        if digest != facts[relative][2]:
            raise ValueError("recovery member digest differs")
        if (native_conversion._git_config_path(_parts(relative))
                and not native_conversion._git_config_entries_safe(native_conversion._git_config_grammar(path.read_bytes()))):
            raise ValueError("recovery Git configuration redirects")


def _publish(stage, destination):
    # Linux renameat2 with RENAME_NOREPLACE also refuses an empty existing directory.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    if rename(-100, os.fsencode(stage), -100, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def export(generation, principal, unit, destination):
    """Publish an inert owner-only copy under a trusted private directory."""
    if os.geteuid() != protected.ROOT[0]:
        raise PermissionError("Recovery is restricted to the root operator")
    parts = _parts(unit)
    if (not dummy_broker.PRINCIPAL.fullmatch(principal)
            or (unit != ".env" and (parts[-1] != ".git" or native_conversion._unit(parts) != tuple(parts)))
            or not destination.is_absolute() or destination.name in ("", ".", "..")):
        raise ValueError("invalid recovery selection")
    config = native_service_config.load()
    box = config.box
    if box == (config.logical_prefix is not None):
        raise ValueError("recovery requires a supported enrolled profile")
    root, authority = native_migration.WORK, native_service.ADMISSION
    work = root / ("box-conversion" if box else "conversion")
    parent = destination.parent
    roots = (root, authority, config.data_root, config.managed_prefix, config.workspaces)
    denied = (*roots, native_history.BOX_CLAUDE) if box else (*roots, config.logical_prefix, config.cover)
    broker_startup.protected(parent)
    if (parent != parent.resolve(strict=True)
            or any(parent.is_relative_to(path) for path in denied)):
        raise ValueError("unsafe recovery destination")
    for path in (root, work, parent):
        broker_startup.protected(path)
        protected._directory(path, {protected.ROOT}, 0o700)
    if os.path.lexists(destination):
        raise FileExistsError("recovery destination already exists")

    with data_lock(root, exclusive=False), native_migration._host_directory(authority, exclusive=False) as fd:
        record = native_migration._read_record(fd, config.lodge_id + ".json", config.lodge_id)
        if record is None or record.state != native_migration.CONVERTED or record.identity.generation != generation:
            raise ValueError("Recovery requires the completed generation")
        normal, bundle, digest = native_conversion._pair(config, work, record.identity)
        publication = native_migration._read(work / "publication.json")
        if box:
            if (publication.get("pair") != [str(normal), str(bundle), digest]
                    or publication.get("normal_sha256") != protected._digest(normal)):
                raise ValueError("recovery publication differs from generation")
            for kind in ("wolts", "claude"):
                successor = Path(publication["binds"][kind]["path"])
                if not successor.is_absolute() or parent.is_relative_to(successor):
                    raise ValueError("unsafe recovery destination")
            archive_digest, evidence_digest = publication.get("quarantine"), publication.get("evidence")
        else:
            ticket = native_migration._read(work / "incoming.json")["name"]
            if (not isinstance(ticket, str) or not ticket.startswith(".woltspace-conversion-") or "/" in ticket
                    or publication["tree"]["path"] != str(config.logical_prefix.with_name(ticket) / "wolts")):
                raise ValueError("recovery publication differs from generation")
            paths = publication["quarantine"]
            archive_digest, evidence_digest = paths.get("quarantine.tar"), paths.get("quarantine.json")
        with _custody(work / "quarantine.json") as evidence:
            raw = evidence.read()
        if hashlib.sha256(raw).hexdigest() != evidence_digest:
            raise ValueError("recovery evidence digest differs")
        rows = json.loads(raw, object_pairs_hook=dummy_broker._unique)
        row = rows.get(f"{principal}/{unit}") if isinstance(rows, dict) else None
        facts = row.get("protected") if isinstance(row, dict) else None
        if not isinstance(facts, dict) or not facts:
            raise ValueError("recovery unit is absent")
        with _custody(work / "quarantine.tar") as original, tempfile.TemporaryFile(dir=work) as snapshot:
            shutil.copyfileobj(original, snapshot, native_conversion.CHUNK)
            snapshot.seek(0)
            if hashlib.file_digest(snapshot, "sha256").hexdigest() != archive_digest:
                raise ValueError("recovery archive digest differs")
            snapshot.seek(0)
            with tarfile.open(fileobj=snapshot, mode="r:") as archive:
                stage = Path(tempfile.mkdtemp(dir=parent, prefix=".recovery-"))
                try:
                    _extract(archive, principal, unit, facts, stage)
                    for directory, _, _ in os.walk(stage, topdown=False):
                        protected._sync_directory(Path(directory))
                    _publish(stage, destination)
                    protected._sync_directory(parent)
                finally:
                    if stage.exists():
                        shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generation", type=int)
    parser.add_argument("principal")
    parser.add_argument("unit")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        export(args.generation, args.principal, args.unit, args.destination)
    except (OSError, ValueError, TypeError, LookupError, AttributeError, RecursionError, tarfile.TarError):
        print("Recovery export refused.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
