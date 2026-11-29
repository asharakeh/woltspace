"""Prepare a stopped workspace copy without promoting or changing its published source."""
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import tarfile
import tempfile
from contextlib import closing
from pathlib import Path

from . import backup, dummy_broker, workspace_archive
from . import protected_backup as protected
from .lodge_storage import data_lock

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


def _verify_selected_recovery(archive, identity, rows, selected):
    expected = _expected_recovery(rows, selected)
    with backup._decrypted(archive, identity) as stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
        for member in tar:
            parts = member.name.split("/")
            if len(parts) < 2 or parts[0] != backup.ARCHIVE_ROOT or parts[1] not in selected:
                continue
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
                 protected._digest(path) if member.isfile() else None)
                for path, member in protected._entries(tar, folders, registry, service=service)]


def _validate_pair(stage, normal, archive, digest, identity, rows, selected, registry, live_folders, *, enrollment=None):
    service = protected._role_owners(enrollment)["service"] if enrollment is not None else None
    for member in (normal, archive):
        protected._directory(member.parent, {protected.ROOT}, 0o700)
        with protected._archive_input(member) as stream:
            info = os.fstat(stream.fileno())
            if protected._owner(info) != protected.ROOT or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError("unsafe pre-import recovery archive")
            if stream.read(len(backup.AGE_HEADER)) != backup.AGE_HEADER:
                raise ValueError("pre-import recovery requires two encrypted archive members")
    with tempfile.TemporaryDirectory(dir=stage, prefix="pair-validation-") as scratch:
        data, policy, folders = (Path(scratch) / part for part in ("data", "policy", "folders"))
        for path in (data, policy, folders):
            path.mkdir(mode=0o700)
        with protected.stage_restore(data, policy, folders, data / "unused", normal, archive, digest, identity,
                                     destination_enrollment=enrollment) as pair:
            if (pair.workspaces is not None or _helper_snapshot(pair.folders, pair.registry, service)
                    != _helper_snapshot(live_folders, registry, service)):
                raise ValueError("pre-import policy does not match the stopped lodge")
            _verify_selected_recovery(pair.normal_archive, identity, rows, selected)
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
    protected._preview_selection(tuple(selected))
    roles = protected._role_owners(enrollment) if enrollment is not None else None
    archive, digest = protected._backup_pair_locked(data, policy, folders, output, pair_id, normal_backup,
                                                   source_enrollment=enrollment)
    normal = output / backup.archive_name(pair_id, encrypted=True)
    rows = protected._write_workspace_members(
        _DigestOnly(), active, selected.values(), selected=selected, source_owner=node_owner, roles=roles)
    with tempfile.TemporaryDirectory(dir=output, prefix=".ordinary-pair-check-") as check:
        observed_pair, normal_digest = _validate_pair(
            Path(check), normal, archive, digest, identity, rows, selected, policy / protected.REGISTRY, folders,
            enrollment=enrollment)
    if observed_pair != pair_id:
        raise ValueError("ordinary capture returned a different recovery pair")
    for member in (normal, archive):
        with protected._archive_input(member) as stream:
            os.fsync(stream.fileno())
    protected._sync_directory(output)
    return normal, archive, digest, normal_digest


def stage_import(data, policy, folders, active, target, selected, preview_sha256, *,
                 node_owner, normal, archive, protected_sha256, identity, verify_stopped, mounts, enrollment=None):
    """Return an owned private stage path. A prospective promotion must reverify it under a new lease."""
    if os.environ.get("WOLTSPACE_FEATURE_ISOLATION") != "true":
        raise ValueError("protected import requires isolation")
    selected = dict(selected)
    roles = protected._role_owners(enrollment) if enrollment is not None else None
    service = roles["service"] if roles is not None else None
    protected._preview_selection(tuple(selected))
    if not isinstance(preview_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", preview_sha256):
        raise ValueError("invalid preview digest")
    resolved = target.resolve(strict=True)
    for path in (data, policy, folders, normal, archive):
        source = path.resolve(strict=True)
        if (resolved == source or resolved in source.parents or source in resolved.parents
                or os.path.samestat(resolved.stat(), source.stat())):
            raise ValueError("import stage must use separate private storage")
    with protected.offline_lock(data, wolts_dir=active), data_lock(target, exclusive=True):
        if verify_stopped() is not True:
            raise ValueError("protected import requires a stopped lodge")
        protected._directory(target, {protected.ROOT}, 0o700)
        if any(target.iterdir()):
            raise FileExistsError("protected import requires unused private storage")
        inventory, registry = protected._preview_inventory(policy, folders, active, selected, node_owner[0], mounts,
                                                           service=service)
        if inventory["sha256"] != preview_sha256:
            raise ValueError("protected import preview changed")
        _check_selection(registry, inventory, selected)
        stage = target / STAGE
        stage.mkdir(mode=0o700)
        try:
            with tempfile.TemporaryFile(dir=stage) as payload:
                with tarfile.open(fileobj=payload, mode="w") as tar:
                    rows = protected._write_workspace_members(
                        tar, active, selected.values(), selected=selected, source_owner=node_owner, roles=roles)
                current, _ = protected._preview_inventory(policy, folders, active, selected, node_owner[0], mounts,
                                                          service=service)
                if current["sha256"] != preview_sha256:
                    raise ValueError("protected import preview changed")
                pair, normal_digest = _validate_pair(stage, normal, archive, protected_sha256, identity,
                                                     rows, selected, registry, folders, enrollment=enrollment)
                payload.seek(0)
                with tarfile.open(fileobj=payload, mode="r:") as tar:
                    members = tar.getmembers()
                    plan = workspace_archive.validate_workspace_members(
                        members, rows, selected.values(), tar.extractfile, source_roles=roles)
                    protected._stage_workspace(tar, members, plan, stage / "copy", roles=roles)
            workspaces = stage / "copy" / workspace_archive.ROOT
            if rows != protected._write_workspace_members(_DigestOnly(), workspaces, selected.values(), roles=roles):
                raise ValueError("staged workspace verification failed")
            protected._sync_tree(workspaces)
            receipt = {"preview_sha256": preview_sha256, "pair": pair, "normal_sha256": normal_digest,
                       "protected_sha256": protected_sha256, "registry_sha256": protected._digest(policy / protected.REGISTRY),
                       "selection": selected, "workspaces": rows}
            with backup.sealed_file(stage / "verified.json", None) as out:
                out.write((json.dumps(receipt, sort_keys=True) + "\n").encode())
                out.flush()
                os.fsync(out.fileno())
            protected._sync_directory(stage / "copy")
            protected._sync_directory(stage)
            protected._sync_directory(target)
            return stage
        except BaseException:
            shutil.rmtree(stage)
            raise
