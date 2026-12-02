"""Transfer the exact saved history of each migrated ordinary conversation."""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from . import backup, dummy_broker, native_migration, protected_backup as protected
from .protected_backup import WORKSPACES

HISTORY = ".woltspace-migration-history"
MAX_ROLLOUT = 256 * 1024 * 1024
MAX_CLAUDE = 32 * 1024 * 1024
BOX_CLAUDE = Path("/home/node/.claude")


def _bindings_path(authority, config):
    return authority / f"{config.lodge_id}-history.json"


def _saved(ordinary, config, selected, scratch):
    db = ordinary / backup.LODGE_DB
    if not os.path.lexists(db):
        return
    if os.path.lexists(db.with_name(db.name + "-journal")):
        raise ValueError("ordinary session registry requires recovery")
    box = getattr(config, "box", False)
    with tempfile.TemporaryDirectory(dir=scratch, prefix=".registry-") as hold:
        copy = Path(hold) / db.name
        for suffix in ("", "-wal"):
            path = db.with_name(db.name + suffix)
            if os.path.lexists(path):
                source_file = (_open_member(ordinary, path.relative_to(ordinary), (config.node.uid, config.node.gid))
                               if box else protected._archive_input(path))
                with source_file as source, copy.with_name(copy.name + suffix).open("xb") as sink:
                    shutil.copyfileobj(source, sink)
        with closing(sqlite3.connect(copy.as_uri() + "?mode=ro", uri=True)) as conn:
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sessions'").fetchone() is None:
                return
            logical = config.managed_prefix if box else config.logical_prefix
            engines = ("codex", "claude") if box else ("codex", "codex")
            for wolt, engine, thread, raw in conn.execute(
                "SELECT wolt, harness, harness_session_id, record FROM sessions "
                "WHERE harness IN (?, ?) AND harness_session_id IS NOT NULL ORDER BY harness_session_id", engines
            ):
                if wolt not in selected:
                    continue
                record = json.loads(raw)
                if not isinstance(record, dict):
                    raise ValueError("saved migration conversation is unavailable")
                target = record.get("target")
                raw_cwd = record.get("dir") or (target.get("canonical_workdir") if isinstance(target, dict) else None)
                if not isinstance(raw_cwd, str) or not isinstance(thread, str):
                    raise ValueError("saved migration conversation is unavailable")
                cwd = Path(raw_cwd)
                if (not dummy_broker.CHECKS["conversation"].fullmatch(thread)
                        or not cwd.is_relative_to(logical / wolt) or ".." in cwd.parts):
                    raise ValueError("saved migration conversation is unavailable")
                yield wolt, selected[wolt], engine, thread, cwd


def _relative_rollout(raw, thread):
    if not isinstance(raw, str) or len(raw) > 512:
        raise ValueError("invalid rollout member")
    path = Path(raw)
    if (raw != str(path) or path.is_absolute() or len(path.parts) != 4
            or any(re.fullmatch(pattern, part) is None
                   for pattern, part in zip((r"[0-9]{4}", r"[0-9]{2}", r"[0-9]{2}"), path.parts))
            or re.fullmatch(rf"rollout-[A-Za-z0-9_.:-]+-{re.escape(thread)}\.jsonl", path.name) is None):
        raise ValueError("invalid rollout member")
    return path


def _root(config, wolt, location, ordinary=None):
    if location == "home":
        return config.cover / ".codex/sessions"
    if location == "wolt":
        return (config.logical_prefix if ordinary is None else ordinary) / wolt / ".codex/sessions"
    raise ValueError("invalid rollout location")


def claude_member(cwd, thread):
    return Path(re.sub(r"[^a-zA-Z0-9]", "-", str(cwd))) / f"{thread}.jsonl"


def _relative_member(engine, raw, thread, cwd):
    if engine == "codex":
        return _relative_rollout(raw, thread)
    if engine == "claude" and raw == str(claude_member(cwd, thread)):
        return Path(raw)
    raise ValueError("invalid saved history member")


def _source_roots(config, ordinary, wolt, engine):
    if engine == "claude":
        return BOX_CLAUDE / "projects", ordinary / wolt / ".claude/projects"
    if getattr(config, "box", False):
        return ordinary / ".codex/sessions", ordinary / wolt / ".codex/sessions"
    return _root(config, wolt, "home"), _root(config, wolt, "wolt")


def select_history(home, wolt, engine, thread, cwd, output):
    """Run as the ordinary writer and copy one exact history member."""
    locations = (("home", home), ("wolt", wolt))
    if engine == "codex":
        candidates = [(location, root, path.relative_to(root)) for location, root in locations
                      for path in root.glob(f"*/*/*/rollout-*-{thread}.jsonl")]
    else:
        relative = claude_member(cwd, thread)
        candidates = [(location, root, relative) for location, root in locations
                      if os.path.lexists(root / relative)]
    if len(candidates) != 1:
        raise ValueError("saved history is unavailable or ambiguous")
    location, root, relative = candidates[0]
    relative = _relative_member(engine, str(relative), thread, cwd)
    with _open_member(root, relative, (os.getuid(), os.getgid())) as stream:
        info = os.fstat(stream.fileno())
        maximum = MAX_CLAUDE if engine == "claude" else MAX_ROLLOUT
        if not 0 < info.st_size <= maximum:
            raise ValueError("invalid saved history length")
        if engine == "codex":
            first = json.loads(stream.readline(1 << 20), object_pairs_hook=dummy_broker._unique)
            payload = first.get("payload") if isinstance(first, dict) else None
            matches = (isinstance(payload, dict) and first.get("type") == "session_meta"
                       and (payload.get("id"), payload.get("cwd")) == (thread, cwd))
        else:
            matches = False
            for line in iter(lambda: stream.readline((1 << 20) + 1), b""):
                if len(line) > 1 << 20:
                    raise ValueError("invalid Claude history line")
                row = json.loads(line, object_pairs_hook=dummy_broker._unique)
                if isinstance(row, dict) and row.get("sessionId") == thread and "cwd" in row:
                    if row["cwd"] != cwd:
                        raise ValueError("saved Claude cwd differs")
                    matches = True
        if not matches:
            raise ValueError("saved history identity differs")
        stream.seek(0)
        output.write(json.dumps([location, str(relative)]).encode() + b"\n")
        remaining = info.st_size
        while remaining:
            chunk = stream.read(min(64 * 1024, remaining))
            if not chunk:
                raise ValueError("saved history changed during capture")
            output.write(chunk)
            remaining -= len(chunk)
        if protected._workspace_identity(os.fstat(stream.fileno())) != protected._workspace_identity(info):
            raise ValueError("saved history changed during capture")


def _read_history(config, ordinary, wolt, engine, thread, cwd, payload):
    owner = config.node if getattr(config, "box", False) else config.operator
    fd = os.open(f"/proc/self/fd/{payload.fileno()}", os.O_WRONLY | os.O_CLOEXEC)
    with os.fdopen(fd, "wb") as sink:
        protected._native_normal_child("""
import sys
from pathlib import Path
from woltspace.native_history import select_history

home, wolt, engine, thread, cwd = sys.argv[1:]
select_history(Path(home), Path(wolt), engine, thread, cwd, sys.stdout.buffer)
""", (*_source_roots(config, ordinary, wolt, engine), engine, thread, cwd),
            (owner.uid, owner.gid), stdin=subprocess.DEVNULL, stdout=sink)
    fields = json.loads(payload.readline(4096))
    if not isinstance(fields, list) or len(fields) != 2 or fields[0] not in ("home", "wolt"):
        raise ValueError("invalid saved history location")
    return fields[0], _relative_member(engine, fields[1], thread, cwd)


def open_rollout(root, relative, owner):
    if len(relative.parts) != 4:
        raise ValueError("invalid rollout member")
    return _open_member(root, relative, owner)


@contextmanager
def _open_member(root, relative, owner):
    """Open the exact history member beneath a chain of real directories."""
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError("invalid saved history member")
    with ExitStack() as stack:
        if root != root.resolve(strict=True):
            raise ValueError("invalid rollout root")
        directory = stack.enter_context(protected._preview_directory(root))
        mount = protected._mount_id(directory)
        for part in relative.parts[:-1]:
            directory = stack.enter_context(protected._preview_directory(part, dir_fd=directory))
            if protected._mount_id(directory) != mount:
                raise ValueError("rollout crosses a mount")
        fd = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        stream = stack.enter_context(os.fdopen(fd, "rb"))
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or protected._owner(info) != owner
                or protected._mount_id(fd) != mount):
            raise ValueError("unsafe rollout member")
        yield stream


def capture(config, ordinary, selected, vault):
    """Pin eligible histories under the stopped ordinary lease, before fencing it."""
    if any(os.path.lexists(ordinary / name / HISTORY) for name in selected):
        raise ValueError("ordinary workspace uses reserved migration history name")
    saved = {}
    box = getattr(config, "box", False)
    for wolt, principal, engine, thread, cwd in _saved(ordinary, config, selected, vault):
        if thread in saved:
            raise ValueError("duplicate saved conversation")
        with tempfile.TemporaryFile(dir=vault) as payload:
            location, relative = _read_history(config, ordinary, wolt, engine, thread, cwd, payload)
            offset = payload.tell()
            digest = hashlib.file_digest(payload, "sha256").hexdigest()
            length = payload.tell() - offset
            if not 0 < length <= MAX_ROLLOUT:
                raise ValueError("invalid rollout length")
            payload.seek(offset)
            with tempfile.NamedTemporaryFile(dir=vault, delete=False) as sink:
                temp = Path(sink.name)
                try:
                    shutil.copyfileobj(payload, sink)
                    sink.flush()
                    os.fsync(sink.fileno())
                    temp.replace(vault / thread)
                finally:
                    temp.unlink(missing_ok=True)
        saved[thread] = {"wolt": wolt, "principal": principal, "path": str(relative), "location": location,
                         "cwd": str(cwd), "length": length, "sha256": digest}
        if box:
            saved[thread]["engine"] = engine
    binding = {"conversations": saved}
    if box:
        binding["selection"] = selected
    native_migration._write(vault / "complete.json", binding)


def _layout(engine):
    return "sessions" if engine == "codex" else "projects"


def prepare(authority, config, stage, vault):
    receipt_path = stage / "verified.json"
    receipt = native_migration._read(receipt_path)
    if "source_workspaces" in receipt:
        return
    root = stage / "copy" / WORKSPACES
    worker = config.worker.uid, config.worker.gid
    record = native_migration._read(vault / "complete.json")
    if getattr(config, "box", False):
        if record["selection"] != receipt["selection"]:
            raise ValueError("saved history selection differs")
        if any(Path(row["path"]).parts[3:4] == (HISTORY,) for row in receipt["workspaces"]):
            raise ValueError("ordinary workspace uses reserved migration history name")
        for principal in receipt["selection"].values():
            workspace = root / principal / "w"
            bridge = workspace / ".agents/skills"
            keep_bridge = (not bridge.parent.is_symlink() and bridge.is_symlink()
                           and os.readlink(bridge) == "../.claude/skills")
            # Keep ordinary engine state in ordinary custody. Only bound histories enter the protected tree.
            for name in (".codex", ".claude"):
                path = workspace / name
                if not path.is_symlink() and path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink(missing_ok=True)
            if keep_bridge:
                # Preserve the generated bridge with an empty, worker-owned target.
                skills = workspace / ".claude/skills"
                skills.parent.mkdir(mode=0o700)
                skills.mkdir(mode=0o700)
                os.chown(skills.parent, *worker)
                os.chown(skills, *worker)
    for thread, row in record["conversations"].items():
        engine = row.get("engine", "codex")
        relative = _relative_member(engine, row["path"], thread, row["cwd"])
        principal = row["principal"]
        if not dummy_broker.CHECKS["conversation"].fullmatch(thread) or receipt["selection"].get(row["wolt"]) != principal:
            raise ValueError("invalid rollout binding")
        workspace = root / principal / "w"
        dest = workspace / HISTORY / thread / _layout(engine) / relative
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with protected._archive_input(vault / thread) as payload:
            if os.fstat(payload.fileno()).st_size != row["length"] or prefix_digest(payload, row["length"]) != row["sha256"]:
                raise ValueError("preflight rollout changed")
            payload.seek(0)
            with tempfile.NamedTemporaryFile(dir=stage, delete=False) as tmp:
                temporary = Path(tmp.name)
                try:
                    shutil.copyfileobj(payload, tmp)
                    tmp.flush()
                    os.fchown(tmp.fileno(), *worker)
                    os.fsync(tmp.fileno())
                    temporary.replace(dest)
                finally:
                    temporary.unlink(missing_ok=True)
        for parent in dest.parents:
            if parent == workspace:
                break
            os.chown(parent, *worker)
    for principal in receipt["selection"].values():
        protected._sync_tree(root / principal)
    native_migration._write(_bindings_path(authority, config), record)
    rows = protected._write_workspace_members(
        native_migration._DigestOnly(), root, receipt["selection"].values(), roles=protected._role_owners(config))
    native_migration._write(receipt_path, {**receipt, "source_workspaces": receipt["workspaces"], "workspaces": rows})



def prefix_digest(stream, length):
    if type(length) is not int or not 0 < length <= MAX_ROLLOUT:
        raise ValueError("invalid rollout length")
    digest = hashlib.sha256()
    remaining = length
    while remaining:
        chunk = stream.read(min(64 * 1024, remaining))
        if not chunk:
            raise ValueError("saved rollout is shorter than its binding")
        digest.update(chunk)
        remaining -= len(chunk)
    return digest.hexdigest()



def lookup(authority, config, principal, conversation, wolt, workdir, *, engine="codex"):
    box = getattr(config, "box", False)
    if config.logical_prefix is None and not box:
        return None
    row = bindings(authority, config).get(conversation)
    if row is None:
        return None
    if (row["principal"], row["wolt"], row["cwd"], row.get("engine", "codex")) != (
        principal, wolt, str(workdir), engine
    ):
        raise ValueError("saved history binding differs")
    relative = _relative_member(engine, row["path"], conversation, workdir)
    custody = Path(HISTORY) / conversation / _layout(engine)
    root = config.workspaces / principal / "w" / custody
    with _open_member(root, relative, (config.worker.uid, config.worker.gid)) as stream:
        if prefix_digest(stream, row["length"]) != row["sha256"]:
            raise ValueError("saved rollout prefix differs")
    logical = config.managed_prefix if box else config.logical_prefix
    bound = logical / wolt / custody
    return bound / relative if engine == "claude" else bound


def bindings(authority, config):
    return native_migration._read(_bindings_path(authority, config))["conversations"]


def check_original(config, saved):
    """Read-only operator-side conflict check before the protected fence advances."""
    owner = config.operator.uid, config.operator.gid
    for row in saved.values():
        protected._native_normal_child("""
import os
import sys
from pathlib import Path
from woltspace import native_history

root, relative = map(Path, sys.argv[1:3])
length = int(sys.argv[3])
with native_history.open_rollout(root, relative, (os.getuid(), os.getgid())) as stream:
    if os.fstat(stream.fileno()).st_size != length or native_history.prefix_digest(stream, length) != sys.argv[4]:
        raise ValueError("rollout history diverged")
""", (_root(config, row["wolt"], row["location"]), row["path"], row["length"], row["sha256"]),
            owner, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def digests(config, saved, ordinary, stage=None):
    """Measure exact continued rollout bytes, either in custody or installed."""
    owner = config.operator.uid, config.operator.gid
    hashes = {}
    for thread, row in saved.items():
        if row["location"] == "wolt" or stage is None:
            root = _root(config, row["wolt"], row["location"], ordinary)
        else:
            root = stage / row["wolt"] / thread / "sessions"
        with open_rollout(root, Path(row["path"]), owner) as stream:
            if prefix_digest(stream, row["length"]) != row["sha256"]:
                raise ValueError("rollout history diverged")
            stream.seek(0)
            hashes[thread] = hashlib.file_digest(stream, "sha256").hexdigest()
    return hashes


def write_back(config, saved, stage, *, verify_only=False):
    """Check or return the bound continuation under the operator identity."""
    owner = config.operator.uid, config.operator.gid
    for thread, row in saved.items():
        if row["location"] != "home":
            continue
        incoming = stage / row["wolt"] / thread / "sessions"
        protected._native_normal_child("""
from pathlib import Path
import hashlib
import os
import shutil
import sys
import tempfile
from woltspace import native_history, protected_backup

incoming, root, relative = map(Path, sys.argv[1:4])
length = int(sys.argv[4])
expected, verify_only = sys.argv[5:]
owner = os.getuid(), os.getgid()
with (native_history.open_rollout(incoming, relative, owner) as current,
      native_history.open_rollout(root, relative, owner) as original):
    for stream in (current, original):
        if native_history.prefix_digest(stream, length) != expected:
            raise ValueError("rollout history diverged")
        stream.seek(0)
    result = hashlib.file_digest(current, "sha256").hexdigest()
    previous = hashlib.file_digest(original, "sha256").hexdigest()
    if result != previous:
        prior = os.fstat(original.fileno())
        if prior.st_size != length:
            raise ValueError("rollout history diverged")
        destination = root / relative
        if verify_only == "True":
            if not os.access(destination.parent, os.W_OK | os.X_OK):
                raise PermissionError("rollout destination is not writable")
            sys.exit(0)
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as output:
            temp = Path(output.name)
            try:
                current.seek(0)
                shutil.copyfileobj(current, output)
                output.flush()
                os.fsync(output.fileno())
                if (protected_backup._workspace_identity(destination.lstat())
                        != protected_backup._workspace_identity(prior)):
                    raise ValueError("rollout history diverged")
                temp.replace(destination)
                protected_backup._sync_directory(destination.parent)
            finally:
                temp.unlink(missing_ok=True)
""", (incoming, config.cover / ".codex/sessions", row["path"], row["length"], row["sha256"], verify_only),
            owner, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
