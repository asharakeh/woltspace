"""Stopped conversion of one admitted native generation back to ordinary Home or Box storage."""

import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict
from io import BytesIO
from pathlib import Path

from . import (
    backup, box_links, broker_startup, dummy_broker, native_history, native_migration as migration,
    native_service, native_service_config, native_start_guard,
    protected_backup as protected,
)
from .lodge_storage import data_lock
from .protected_claude_policy import control_unit
from .protected_backup import WORKSPACES

PAIR = "native-conversion-1"


class ConversionConflict(ValueError):
    pass


def _digest(path):
    return protected._digest(path)


def _pair(config, work, identity, *, fresh=False):
    journal = work / "pair.json"
    normal = work / backup.archive_name(PAIR, encrypted=True)
    archive = work / f"protected-{PAIR}.tar.gz.age"
    generation = json.loads(json.dumps(asdict(identity)))
    if fresh:
        if os.path.lexists(journal):
            migration._read(journal)
            journal.unlink()
            protected._sync_directory(work)
        for member in (normal, archive):
            for path in (member, member.with_name(f".{member.name}.part")):
                if os.path.lexists(path):
                    with protected._archive_input(path) as stream:
                        info = os.fstat(stream.fileno())
                        if protected._owner(info) != protected.ROOT or info.st_nlink != 1:
                            raise ValueError("unsafe conversion capture member")
                    path.unlink()
        node = config.node.uid, config.node.gid
        selected = tuple(sorted(entry.name for entry in config.workspaces.iterdir()))
        if not set(identity.migrated) <= set(selected):
            raise ValueError("conversion cannot verify a missing migrated workspace")
        _select(selected, dummy_broker.POLICY_DIR / protected.REGISTRY)
        _, digest = protected._backup_pair_locked(
            config.data_root, dummy_broker.POLICY_DIR, broker_startup.FOLDERS, work, PAIR,
            lambda tag: protected._native_node_backup(config.managed_prefix, work, tag, node, full=True,
                                                              box=getattr(config, "box", False)),
            workspace_store=config.workspaces, workspace_ids=selected, source_enrollment=config,
        )
        receipt = {"generation": generation, "protected": digest, "normal": _digest(normal)}
        migration._write(journal, receipt)
    receipt = migration._read(journal)
    if receipt != {"generation": generation, "protected": _digest(archive), "normal": _digest(normal)}:
        raise ValueError("conversion recovery pair changed")
    return normal, archive, receipt["protected"]


def _select(principals, registry):
    with closing(sqlite3.connect(registry.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        names = {principal: name for name, principal in db.execute(
            "SELECT name, id FROM principals WHERE retired = 0 AND name IS NOT NULL"
        ) if principal in principals}
    protected._preview_selection(tuple(names.values()))
    if set(names) != set(principals):
        raise ValueError("conversion workspace selection changed")
    return names


def _check_protected_custody(config, saved, aliases, *, box_workspaces=None):
    """Read the protected paths that conversion must relocate or replace."""
    if any(os.path.lexists(config.managed_prefix / alias) for alias in aliases):
        raise ConversionConflict("conversion alias conflicts with protected content")

    expected = {
        config.workspaces / principal / "w" / native_history.HISTORY: set()
        for principal in (() if box_workspaces is None else box_workspaces)
    }
    owner = config.worker.uid, config.worker.gid
    try:
        for thread, row in saved.items():
            workspace = config.workspaces / row["principal"] / "w"
            custody = workspace / native_history.HISTORY
            relative = Path(row["path"])
            sessions = custody / thread / native_history._layout(row.get("engine", "codex"))
            expected.setdefault(custody, set()).add(sessions / relative)
            with native_history._open_member(sessions, relative, owner) as stream:
                if native_history.prefix_digest(stream, row["length"]) != row["sha256"]:
                    raise ConversionConflict("protected rollout custody diverged")
            if box_workspaces is None and row["location"] == "wolt":
                with native_history.open_rollout(workspace / ".codex/sessions", relative, owner) as stream:
                    if (os.fstat(stream.fileno()).st_size != row["length"]
                            or native_history.prefix_digest(stream, row["length"]) != row["sha256"]):
                        raise ConversionConflict("protected per-wolt rollout diverged")

        def fail_scan(error):
            raise error

        for custody, files in expected.items():
            if not files and not os.path.lexists(custody):
                continue
            if box_workspaces is not None and (not files or custody.is_symlink()):
                raise ConversionConflict("protected rollout custody diverged")
            directories = {parent for file in files for parent in file.parents if parent.is_relative_to(custody)}
            for directory, names, leaves in os.walk(custody, onerror=fail_scan):
                root = Path(directory)
                if any(root / name not in directories or (root / name).is_symlink() for name in names):
                    raise ConversionConflict("protected rollout custody diverged")
                if any(root / name not in files for name in leaves):
                    raise ConversionConflict("protected rollout custody diverged")
    except (OSError, ValueError) as error:
        if isinstance(error, ConversionConflict):
            raise
        raise ConversionConflict("protected rollout custody diverged") from None


def _write_ordinary(out, normal, archive, key, names, logical, aliases, saved, *, box=False,
                    controls=None, quarantine=None):
    """Merge only the current protected workspace members over the ordinary catalog.

    With controls, protected control members are held for the quarantine (written there when
    given) and left out of the successor; the caller restores the verified predecessor entries."""
    owned_history = {(row["principal"], native_history.HISTORY, thread, native_history._layout(row.get("engine", "codex")),
                      *Path(row["path"]).parts): row for thread, row in saved.items()}
    history_prefixes = {full[:length] for full in owned_history for length in range(2, len(full))}
    old_local = {(row["principal"], ".codex", "sessions", *Path(row["path"]).parts): row
                 for row in saved.values() if row["location"] == "wolt" and not box}
    seen = set()
    with tarfile.open(fileobj=out, mode="w|gz") as merged:
        total = 0
        manifest = None
        with protected._native_decrypted(normal, key) as stream, tarfile.open(fileobj=stream, mode="r|gz") as plain:
            for member in plain:
                if member.name == backup.MANIFEST_NAME:
                    manifest = json.load(plain.extractfile(member))
                    continue
                top = Path(member.name).parts[1]
                if top in names.values() or (box and top == ".codex"):
                    continue
                if top in aliases:
                    raise ValueError("conversion alias conflicts with protected content")
                if controls is not None and controls.lodge_control(Path(member.name).parts):
                    controls.hold_lodge(member, plain.extractfile(member) if member.isfile() else None, quarantine)
                    continue
                merged.addfile(member, plain.extractfile(member) if member.isfile() else None)
                total += 1
            for member, data in (() if controls is None else controls.lodge_predecessor()):
                merged.addfile(member, data)  # the predecessor's shared skills, never the protected copy
                total += 1
        with protected._native_decrypted(archive, key) as stream, tarfile.open(fileobj=stream, mode="r|gz") as private:
            for member in private:
                parts = Path(member.name).parts
                if len(parts) < 3 or parts[0] != WORKSPACES:
                    continue
                if parts[1] not in names or parts[2] != "w":
                    raise ValueError("conversion archive has an unexpected workspace")
                wolt = names[parts[1]]
                original = old_local.get((parts[1], *parts[3:]))
                if original is not None:
                    data = private.extractfile(member) if member.isfile() else None
                    if (data is None or member.size != original["length"]
                            or native_history.prefix_digest(data, member.size) != original["sha256"]):
                        raise ValueError("protected per-wolt rollout diverged")
                    continue
                history_path = (parts[1], *parts[3:])
                if len(parts) > 3 and parts[3] == native_history.HISTORY and (box or any(
                    owner[0] == parts[1] for owner in owned_history
                )):
                    if member.isdir() and history_path in history_prefixes:
                        continue
                    row = owned_history.get(history_path)
                    if row is None or not member.isfile():
                        raise ConversionConflict("protected rollout custody diverged")
                    seen.add(history_path)
                    if box:
                        member.name = "/".join((native_history.HISTORY, wolt, *parts[4:]))
                    elif row["location"] == "wolt":
                        member.name = "/".join((backup.ARCHIVE_ROOT, wolt, ".codex", *parts[5:]))
                    else:
                        member.name = "/".join((native_history.HISTORY, wolt, *parts[4:]))
                else:
                    if controls is not None and controls.diverts(parts[1], tuple(parts[3:]), member):
                        controls.hold(parts[1], tuple(parts[3:]), member,
                                      private.extractfile(member) if member.isfile() else None, quarantine)
                        continue
                    member.name = "/".join((backup.ARCHIVE_ROOT, wolt, *parts[3:]))
                # A long source path is also carried in the PAX header and would override the new name.
                member.pax_headers.pop("path", None)
                merged.addfile(member, private.extractfile(member) if member.isfile() else None)
                total += 1
        if box and seen != owned_history.keys():
            raise ConversionConflict("conversion pair omitted a bound history")
        for alias, target in sorted(aliases.items()):
            member = tarfile.TarInfo(f"{backup.ARCHIVE_ROOT}/{alias}")
            member.type, member.linkname, member.mode = tarfile.SYMTYPE, target, 0o777
            merged.addfile(member)
            total += 1
        if manifest is None:
            raise ValueError("conversion pair has no ordinary manifest")
        raw = json.dumps({**manifest, "source": str(logical), "entries": total}).encode()
        member = tarfile.TarInfo(backup.MANIFEST_NAME)
        member.mode, member.size = 0o600, len(raw)
        merged.addfile(member, BytesIO(raw))


@contextmanager
def _verified_pair(config, work, identity, pair, key):
    normal, archive, digest = pair
    with tempfile.TemporaryDirectory(dir=work, prefix=".check-") as scratch:
        data, policy, folders = (Path(scratch) / part for part in ("data", "policy", "folders"))
        for path in (data, policy, folders):
            path.mkdir(mode=0o700)
        with protected._stage_restore_locked(data, policy, folders, data / "unused",
                                              normal, archive, digest, key,
                                              destination_enrollment=config) as staged:
            if staged.pair_id != PAIR or staged.workspaces is None:
                raise ValueError("conversion requires a verified fresh native pair")
            principals = tuple(sorted(entry.name for entry in staged.workspaces.iterdir()))
            if not set(identity.migrated) <= set(principals):
                raise ValueError("conversion pair omitted a migrated workspace")
            names = _select(principals, staged.registry)
            yield staged.normal_archive, names


def _operator(config, code, *args, stdin=subprocess.DEVNULL, pass_fds=()):
    operator = config.operator
    protected._native_normal_child(code, args, (operator.uid, operator.gid),
                                   stdin=stdin, stdout=subprocess.DEVNULL, pass_fds=pass_fds)


def _publish(config, source, retained, incoming, original, installed):
    """All renames under the operator home run with the operator credentials."""
    _operator(config, """
from pathlib import Path
import os
import sys

source, retained, incoming = map(Path, sys.argv[1:4])
old_dev, old_ino, new_dev, new_ino = map(int, sys.argv[4:])
def matches(path, dev, ino):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return (info.st_dev, info.st_ino) == (dev, ino)

if matches(source, old_dev, old_ino) and not os.path.lexists(retained):
    if not matches(incoming, new_dev, new_ino):
        raise ValueError("conversion incoming tree changed")
    source.rename(retained)
if not matches(retained, old_dev, old_ino):
    raise ValueError("conversion predecessor changed")
if not os.path.lexists(source) and matches(incoming, new_dev, new_ino):
    incoming.rename(source)
if not matches(source, new_dev, new_ino) or os.path.lexists(incoming):
    raise ValueError("conversion destination changed")
for path in (incoming.parent, source.parent):
    if not path.exists():
        continue
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
""", source, retained, incoming, *original["anchor"][:2], *installed["anchor"][:2])


@contextmanager
def _undo_authority(config):
    migration._private_directory(migration.WORK)
    with data_lock(migration.WORK, exclusive=True):
        authority = native_service.ADMISSION
        with migration._host_directory(authority, exclusive=False) as fd:
            record = migration._read_record(fd, config.lodge_id + ".json", config.lodge_id)
        yield authority, record


def convert(identity_path, recipient):
    """Resume the one interrupted post-use conversion without reopening protected admission."""
    if os.geteuid() != 0:
        raise PermissionError("native conversion requires root")
    key = native_service_config.read_private_file(identity_path, migration.MAX_IDENTITY)
    os.environ[backup.AGE_RECIPIENT_ENV] = recipient
    config = native_service_config.load()
    source = config.logical_prefix
    if source is None:
        raise ValueError("native conversion requires a retained ordinary home")
    broker_startup.protected(config.cover.parent)
    with _undo_authority(config) as (authority, record):
        if record is None or record.state in ("preparing", migration.FIRST_ABORT):
            return migration.abort_home(config, record)
        original = migration._read(migration.WORK / "pairs/original.json")
        work = migration.WORK / "conversion"
        migration._private_directory(work)
        if record.state == migration.CONVERTED and not native_start_guard.required(source):
            return record.identity
        if not native_start_guard.required(source):
            raise ValueError("ordinary migration fence is missing")
        identity = record.identity
        scratch = _convert(config, authority, identity, work, key, original=original)
        _clear_incoming(config, scratch)
        native_start_guard.unseal(source)
        return identity


def _clear_incoming(config, incoming):
    _operator(config, """
import os
from pathlib import Path
import shutil
import sys

path = Path(sys.argv[1])
if os.path.lexists(path):
    if not path.is_dir() or path.is_symlink() or path.stat().st_uid != os.getuid():
        raise ValueError("conversion staging changed before cleanup")
    history = path / sys.argv[2]
    tmux = path / sys.argv[3]
    if os.path.lexists(history):
        if history.is_symlink() or not history.is_dir():
            raise ValueError("conversion transcript staging changed")
        shutil.rmtree(history)
    if os.path.lexists(tmux):
        tmux.rmdir()
    if not any(path.iterdir()):
        path.rmdir()
""", incoming, native_history.HISTORY, backup.RESTORED_TMUX_NAME)



def _slot(wolts, claude, row):
    engine, location = row["engine"], row["location"]
    layout = native_history._layout(engine)
    if location == "wolt":
        return wolts / row["wolt"] / f".{engine}" / layout
    if location == "home":
        return claude / layout if engine == "claude" else wolts / ".codex" / layout
    raise ValueError("invalid Box history location")


def _measure(saved, wolts, claude, owner):
    hashes = {}
    for thread, row in saved.items():
        member = native_history._relative_member(row["engine"], row["path"], thread, row["cwd"])
        with native_history._open_member(_slot(wolts, claude, row), member, owner) as stream:
            if native_history.prefix_digest(stream, row["length"]) != row["sha256"]:
                raise ValueError("Box history prefix changed")
            stream.seek(0)
            hashes[thread] = hashlib.file_digest(stream, "sha256").hexdigest()
    return hashes


def _merge_engine(source, target, root, scope, logical, *, install=False):
    """Validate both trees and add retained entries without replacing protected edits."""
    if target is not None and os.path.lexists(target) and (target.is_symlink() or not target.is_dir()):
        raise ConversionConflict("protected Box engine root is not a directory")
    if not os.path.lexists(source):
        return
    if source != source.resolve(strict=True) or not source.is_dir():
        box_links.refuse(scope, source.relative_to(root))

    def merge(old, new):
        old_mode = old.lstat().st_mode
        new_mode = new.lstat().st_mode if new is not None and os.path.lexists(new) else None
        if new_mode is not None and stat.S_IFMT(old_mode) != stat.S_IFMT(new_mode):
            raise ConversionConflict("Box engine trees conflict")
        if stat.S_ISDIR(old_mode):
            if install and new_mode is None:
                new.mkdir()
            for child in sorted(old.iterdir()):
                merge(child, new / child.name if new is not None else None)
            if install and new_mode is None:
                shutil.copystat(old, new, follow_symlinks=False)
        elif stat.S_ISREG(old_mode):
            if new_mode is not None:
                with old.open("rb") as retained, new.open("rb") as current:
                    if (stat.S_IMODE(old_mode) != stat.S_IMODE(new_mode)
                            or hashlib.file_digest(retained, "sha256").digest()
                            != hashlib.file_digest(current, "sha256").digest()):
                        raise ConversionConflict("Box engine trees conflict")
            elif install:
                shutil.copy2(old, new, follow_symlinks=False)
        elif stat.S_ISLNK(old_mode):
            relative = old.relative_to(root).as_posix()
            runtime_path = f".codex/{relative}" if scope == ".codex" else relative
            portable, runtime = box_links.classify(
                root, relative, os.readlink(old), scope, logical=logical, runtime_path=runtime_path)
            link = str(runtime) if runtime is not None else portable
            if new_mode is not None and os.readlink(new) != link:
                raise ConversionConflict("Box engine trees conflict")
            if install and new_mode is None:
                new.symlink_to(link)
        else:
            raise ConversionConflict("unsupported retained Box engine file type")

    merge(source, target)


def _engine_sources(wolts, claude, logical):
    # Only the shared engine roots merge; each wolt's own controls go through the quarantine.
    yield claude, claude, "claude", claude, Path("claude")
    yield wolts / ".codex", wolts / ".codex", ".codex", logical / ".codex", Path("wolts/.codex")


class ControlEvidenceMissing(ValueError):
    """Typed refusal: the predecessor control manifest or its retained bytes do not verify."""

    REASONS = ("manifest", "unrecorded", "digest", "type", "parent", "absent", "configured", "size")

    def __init__(self, reason="manifest"):
        if reason not in self.REASONS:
            reason = "manifest"
        self.reason = reason
        super().__init__(f"conversion control evidence is missing or does not verify: {reason}")


def _unit(parts):
    return control_unit(parts, exempt=(native_history.HISTORY,))


MAX_CONTROL_BYTES = 64 << 20  # a single control entry larger than this is refused, never buffered
CHUNK = 1 << 20
MAX_SHARED_BYTES = 64 << 20  # aggregate bound for the buffered predecessor shared catalog
# Known-safe git configuration keys; any other key (hooks, fsmonitor, sshCommand, filter, diff
# and merge drivers, credential helpers, includes, aliases...) names an unbound program or path.
SAFE_GIT_KEYS = frozenset({
    ("core", "repositoryformatversion"), ("core", "filemode"), ("core", "bare"), ("core", "logallrefupdates"),
    ("core", "ignorecase"), ("core", "precomposeunicode"), ("core", "symlinks"), ("core", "autocrlf"),
    ("core", "eol"), ("core", "quotepath"), ("core", "safecrlf"), ("remote", "url"), ("remote", "fetch"),
    ("remote", "pushurl"), ("remote", "prune"), ("branch", "remote"), ("branch", "merge"), ("branch", "rebase"),
    ("user", "name"), ("user", "email"), ("init", "defaultbranch"), ("pull", "rebase"), ("pull", "ff"),
    ("push", "default"), ("fetch", "prune"), ("extensions", "objectformat"), ("index", "version"),
    ("color", "ui"),
})


GIT = "/usr/bin/git"  # the pinned system binary; never looked up on a worker-influenced PATH
GIT_CHILD = ("/usr/bin/unshare", "--net", "--", "/usr/bin/setpriv", "--reuid=65534", "--regid=65534",
             "--clear-groups", "--no-new-privs", "--")  # root drops to nobody in an empty network namespace
GIT_HEADER = re.compile(r'\[\s*([A-Za-z0-9.-]+)(\s+"((?:[^"\\]|\\.)*)")?\s*\]\s*(?:[#;].*)?')
GIT_ENTRY = re.compile(r"([A-Za-z][A-Za-z0-9-]*)(?:\s*=\s*(.*))?")
# The closed remote transports: https, ssh and scp-style user@host:path. file://, local paths,
# ext::, fd:: and every other scheme (an implicit git-remote-<scheme> helper) are refused.
GIT_REMOTE = re.compile(
    r"(?:https|ssh)://(?:[A-Za-z0-9][A-Za-z0-9._~-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/+-]*)?"
    r"|[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._~/+][A-Za-z0-9._~/+-]*")


def _git_config_grammar(text):
    """The strict line grammar: [(key, value)] in git's canonical spelling, or None for any other shape."""
    try:
        lines = text.decode("utf-8").split("\n")
    except UnicodeDecodeError:
        return None
    section, entries = None, []
    for raw in lines:
        if any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in raw):
            return None  # git reads a carriage return or other control byte differently
        line = raw.strip(" \t")
        if not line or line[0] in "#;":
            continue
        if line[0] == "[":
            header = GIT_HEADER.fullmatch(line)
            if header is None or "" in header[1].split("."):
                return None
            if header[2] is None:
                section = header[1].lower()
            elif "." in header[1]:
                return None
            else:
                section = header[1].lower() + "." + re.sub(r"\\(.)", r"\1", header[3])
            continue
        entry = GIT_ENTRY.fullmatch(line)
        if section is None or entry is None or (entry[2] is not None and any(c in entry[2] for c in '#;"\\')):
            return None
        entries.append((f"{section}.{entry[1].lower()}", entry[2]))
    return entries


def _git_config_parsed(text):
    """git's own reading of exactly these bytes, given on stdin: [(key, value)], or None if git refuses."""
    with tempfile.TemporaryDirectory(prefix="box-git-") as empty:
        os.chmod(empty, 0o755)  # empty and root-owned: the dropped child may only look in it
        env = {"PATH": "/usr/bin:/bin", "HOME": empty, "XDG_CONFIG_HOME": empty, "LC_ALL": "C",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_CEILING_DIRECTORIES": os.path.dirname(empty)}
        child = GIT_CHILD if os.geteuid() == 0 else ()
        command = [*child, GIT, "config", "--no-includes", "--file", "-", "--list", "--null"]
        try:
            result = subprocess.run(command, input=text, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    cwd=empty, env=env, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
    records = result.stdout.split(b"\0")
    if result.returncode or records.pop() != b"":
        return None
    try:
        return [(key.decode("utf-8"), value.decode("utf-8") if separator else None)
                for key, separator, value in (record.partition(b"\n") for record in records)]
    except UnicodeDecodeError:
        return None


def _git_config_safe(text):
    """True only when git and the strict grammar both accept, agree, and every key is known-safe."""
    entries = _git_config_grammar(text)
    return entries is not None and _git_config_parsed(text) == entries and _git_config_entries_safe(entries)


def _git_config_entries_safe(entries):
    if entries is None:
        return False
    for key, value in entries:
        section, _, rest = key.partition(".")
        subsection, _, name = rest.rpartition(".")
        if (section, name) not in SAFE_GIT_KEYS or bool(subsection) != (section in ("remote", "branch")):
            return False
        if value is not None and "::" in value:
            return False
        if section == "remote" and name in ("url", "pushurl") and (value is None or not GIT_REMOTE.fullmatch(value)):
            return False
    return True


def _git_config_path(parts):
    """A file git reads as configuration: the global, XDG, repository and per-worktree config."""
    return (parts == [".gitconfig"] or parts[-3:] == [".config", "git", "config"]
            or (parts[-1] in ("config", "config.worktree") and ".git" in parts[:-1]))


def _git_redirect(parts, mode):
    """True when git could reach configuration or objects outside the restored unit; refused, never followed."""
    inside = ".git" in parts[:-1]
    return ((parts[-1] == ".git" and not stat.S_ISDIR(mode))  # a gitdir: file or a link
            or (_git_config_path(parts) and not stat.S_ISREG(mode))
            or (inside and parts[-1] == "commondir")
            or (inside and parts[-3:-1] == ["objects", "info"] and parts[-1] in ("alternates", "http-alternates"))
            or (inside and len(parts) >= 3 and parts[-3] == "worktrees" and parts[-1] == "gitdir")
            # an ancestor of a config path must be a real directory: a linked .config, .config/git or
            # any link inside a git directory (worktrees, modules...) would hand git unchecked config
            or (parts in ([".config"], [".config", "git"]) and not stat.S_ISDIR(mode))
            or (inside and stat.S_ISLNK(mode)))


def preflight_undo(config, wolts, names):
    """Refuse an ordinary Box source that its stopped undo cannot restore."""
    _check_node_access(config, (wolts, native_history.BOX_CLAUDE))

    def fail(error):
        raise error

    for name in names:
        root = wolts / name
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise ValueError(f"Box undo preflight: {name} (parent)")
        for parent, dirs, files in os.walk(root, onerror=fail):
            for leaf in dirs + files:
                path = Path(parent) / leaf
                parts = list(path.relative_to(root).parts)
                if _unit(parts) is None:
                    continue
                info = path.lstat()
                reason = None
                if _git_redirect(parts, info.st_mode):
                    reason = "configured"
                elif stat.S_ISREG(info.st_mode):
                    with protected._archive_input(path) as stream:
                        size = os.fstat(stream.fileno()).st_size
                        if size > MAX_CONTROL_BYTES:
                            reason = "size"
                        elif _git_config_path(parts) and not _git_config_safe(stream.read(MAX_CONTROL_BYTES + 1)):
                            reason = "configured"
                if reason is not None:
                    relative = ascii(path.relative_to(wolts).as_posix())
                    raise ValueError(f"Box undo preflight: {relative} ({reason})")
    shared = wolts / ".space/shared-skills"
    total = 0
    if shared.is_dir() and not shared.is_symlink():
        for parent, _, files in os.walk(shared, onerror=fail):
            for leaf in files:
                path = Path(parent) / leaf
                info = path.lstat()
                if stat.S_ISREG(info.st_mode):
                    total += info.st_size
                    if info.st_size > MAX_CONTROL_BYTES or total > MAX_SHARED_BYTES:
                        relative = ascii(path.relative_to(wolts).as_posix())
                        raise ValueError(f"Box undo preflight: {relative} (size)")


def _digest_stream(stream, size, sink=None):
    """Hash (and optionally copy) a bounded control member without holding it in memory."""
    if size > MAX_CONTROL_BYTES:
        raise ControlEvidenceMissing("size")
    digest = hashlib.sha256()
    while chunk := stream.read(CHUNK):
        digest.update(chunk)
        if sink is not None:
            sink.write(chunk)
    return digest.hexdigest()


def _fact(kind, mode, value=None):
    return ["link", value] if kind == "link" else ["directory", mode] if kind == "directory" else ["file", mode, value]


def _hold(member, data, quarantine, name):
    """Stream one protected control member into the quarantine (when given) and return its fact."""
    kind = "link" if member.issym() else "directory" if member.isdir() else "file"
    if member.isfile() and member.size > MAX_CONTROL_BYTES:
        raise ControlEvidenceMissing("size")
    value = member.linkname if kind == "link" else None
    if quarantine is not None:
        reader = protected.HashingReader(data) if data is not None else None
        member.name = name
        member.pax_headers.pop("path", None)
        quarantine.addfile(member, reader)
        value = reader.digest.hexdigest() if reader is not None else value
    elif data is not None:
        value = _digest_stream(data, member.size)
    return _fact(kind, member.mode, value)


class Controls:
    """Predecessor control facts per principal, bound to this generation's custody receipt.

    For Box the predecessor bytes are the retained original binds, verified per row by SHA-256.
    The native Home path keeps the recovery pair.
    """

    def __init__(self, facts):
        self.facts = facts  # principal -> {wolt-relative path: fact}
        self.parents = {principal: {tuple(path.split("/")) for path, fact in rows.items()
                                    if fact[0] == "directory" and _unit(path.split("/")) is None}
                        for principal, rows in facts.items()}
        self.held = {}
        self.shared = []  # predecessor (member, bytes) of the lodge-root shared skill catalog
        self.shared_held = {}
        self.wolts = {}

    SHARED = (".space", "shared-skills")  # lodge-root controls every wolt auto-loads

    @classmethod
    def enrolled(cls, identity, key):
        controls = cls.load(identity)
        controls.load_shared(identity, key)
        return controls

    def load_shared(self, identity, key):
        """Predecessor shared skills from the migration's ordinary archive, bound by its digest."""
        archive = migration.WORK / "pairs" / backup.archive_name(identity.pair, encrypted=True)
        try:
            if protected._digest(archive) != identity.normal_sha256:
                raise ControlEvidenceMissing("manifest")
            with (protected._native_decrypted(archive, key) as stream,
                  tarfile.open(fileobj=stream, mode="r|gz") as plain):
                total = 0
                for member in plain:
                    if self.lodge_control(Path(member.name).parts):
                        total += member.size if member.isfile() else 0
                        if (member.isfile() and member.size > MAX_CONTROL_BYTES) or total > MAX_SHARED_BYTES:
                            raise ControlEvidenceMissing("size")
                        stream_of = plain.extractfile(member) if member.isfile() else None
                        self.shared.append((member, None if stream_of is None else stream_of.read()))
        except OSError:
            raise ControlEvidenceMissing("manifest") from None

    def lodge_control(self, parts):
        return len(parts) >= 3 and tuple(parts[1:3]) == self.SHARED

    def hold_lodge(self, member, data, quarantine):
        relative = "/".join(Path(member.name).parts[1:])
        self.shared_held[relative] = _hold(member, data, quarantine, f"lodge/{relative}")

    def shared_facts(self):
        facts = {}
        for member, data in self.shared:
            kind = "link" if member.issym() else "directory" if member.isdir() else "file"
            value = member.linkname if kind == "link" else hashlib.sha256(data).hexdigest() if data is not None else None
            facts["/".join(Path(member.name).parts[1:])] = _fact(kind, member.mode, value)
        return facts

    def evidence(self):
        """Durable per-path evidence: each unit's predecessor facts or a recorded absence, and the held ones."""
        units = {(principal, "/".join(unit)) for principal, rows in self.facts.items()
                 for path in rows if (unit := _unit(path.split("/"))) is not None}
        record = {}
        for principal, unit in sorted(units | self.held.keys()):
            before = {path: fact for path, fact in self.facts.get(principal, {}).items()
                      if path == unit or path.startswith(unit + "/")}
            record[f"{principal}/{unit}"] = {"predecessor": before or "absent",
                                             "protected": self.held.get((principal, unit)) or "absent"}
        record["lodge/.space/shared-skills"] = {"predecessor": self.shared_facts() or "absent",
                                                "protected": self.shared_held or "absent"}
        return record

    def lodge_predecessor(self):
        for member, data in self.shared:
            yield member, (BytesIO(data) if data is not None else None)

    @classmethod
    def load(cls, identity):
        receipt_path = migration.WORK / "stage" / migration.STAGE / "verified.json"
        try:
            receipt = migration._read(receipt_path)
            rows = receipt.get("source_workspaces", receipt["workspaces"])
            bound = ((receipt["pair"], receipt["normal_sha256"], receipt["protected_sha256"])
                     == (identity.pair, identity.normal_sha256, identity.protected_sha256)
                     and set(receipt["selection"].values()) == set(identity.migrated))
        except (OSError, KeyError, TypeError, ValueError):
            raise ControlEvidenceMissing from None
        if not bound or not isinstance(rows, list):
            raise ControlEvidenceMissing
        facts = {principal: {} for principal in identity.migrated}
        for row in rows:
            parts = row["path"].split("/")
            if len(parts) < 4 or parts[2] != "w" or parts[1] not in facts:
                continue
            relative = parts[3:]
            fact = _fact(row["type"], row["mode"], row.get("target") if row["type"] == "link" else row.get("sha256"))
            facts[parts[1]]["/".join(relative)] = fact
        keep = {}
        for principal, rows_by_path in facts.items():
            controls = [path for path in rows_by_path if _unit(path.split("/")) is not None]
            ancestors = {"/".join(path.split("/")[:index]) for path in controls for index in range(1, path.count("/") + 1)}
            keep[principal] = {path: fact for path, fact in rows_by_path.items() if path in ancestors or path in controls}
        controls = cls(keep)
        controls.wolts = {principal: name for name, principal in receipt["selection"].items()}
        return controls

    def diverts(self, principal, relative, member):
        return _unit(relative) is not None or (relative in self.parents.get(principal, ()) and not member.isdir())

    def hold(self, principal, relative, member, data, quarantine):
        unit = "/".join(_unit(relative) or relative)
        self.held.setdefault((principal, unit), {})["/".join(relative)] = _hold(
            member, data, quarantine, "/".join((principal, *relative)))

    def report(self):
        """Fixed kinds and counts only: diverged units by kind."""
        kinds = {}
        for path, row in self.evidence().items():
            if row["predecessor"] == row["protected"]:
                continue
            principal, unit = path.split("/", 1)
            name = unit.split("/")[-1]
            kind = ("shared" if principal == "lodge" else "git" if name == ".git"
                    else "engine" if name in {".claude", ".codex", ".agents"}
                    else "root-dot" if "/" not in unit and name.startswith(".") else "autoload")
            kinds[kind] = kinds.get(kind, 0) + 1
        return {"units": sum(kinds.values()), "kinds": dict(sorted(kinds.items()))}


def _install_controls(original, successor, facts, scope, logical, *, continued=()):
    """Verify (successor None) or restore one wolt's predecessor controls from the retained bind.

    Every file must match its custody row; a link without a row must be a generated runtime or
    shared-skill link. Parents are created as real directories; nothing is written through a link.
    """
    if not stat.S_ISDIR(original.lstat().st_mode):  # the retained wolt root itself, never a link
        raise ControlEvidenceMissing("parent")
    units = sorted({"/".join(_unit(path.split("/"))) for path in facts if _unit(path.split("/"))},
                   key=lambda unit: (unit.count("/"), unit))
    seen, installed = set(), {}

    def visit(relative):
        source, fact = original / relative, facts.get(relative)
        info = source.lstat()
        target = None if successor is None or relative in continued else successor / relative
        if _git_redirect(relative.split("/"), info.st_mode):
            raise ControlEvidenceMissing("configured")
        if stat.S_ISDIR(info.st_mode):
            if fact is None or fact[0] != "directory":
                raise ControlEvidenceMissing("unrecorded" if fact is None else "type")
            if target is not None:
                if any(path.startswith(relative + "/") for path in continued) and os.path.lexists(target):
                    if not stat.S_ISDIR(target.lstat().st_mode):
                        raise ControlEvidenceMissing("parent")
                else:
                    target.mkdir()
            for child in sorted(os.listdir(source)):
                visit(f"{relative}/{child}")
            if target is not None:
                os.chmod(target, fact[1], follow_symlinks=False)
            installed[relative] = fact
        elif stat.S_ISREG(info.st_mode):
            if fact is None or fact[0] != "file":
                raise ControlEvidenceMissing("unrecorded" if fact is None else "type")
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with ExitStack() as files:
                stream = files.enter_context(os.fdopen(fd, "rb"))
                size = os.fstat(stream.fileno()).st_size
                config = _git_config_path(relative.split("/"))
                held = b""
                if config:  # one private read: the bytes hashed, installed and given to git are the same
                    held = stream.read(MAX_CONTROL_BYTES + 1)
                    size, stream = len(held), BytesIO(held)
                sink = None
                if target is not None:
                    out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                    sink = files.enter_context(os.fdopen(out, "wb"))
                if _digest_stream(stream, size, sink) != fact[2]:
                    raise ControlEvidenceMissing("digest")
                if config and not _git_config_safe(held):  # configured discovery outside the unit is not inventoried
                    raise ControlEvidenceMissing("configured")
            if target is not None:
                os.chmod(target, fact[1], follow_symlinks=False)
            installed[relative] = fact
        elif stat.S_ISLNK(info.st_mode):
            raw = os.readlink(source)
            portable, runtime = box_links.classify(original, relative, raw, scope, logical=logical)
            link = str(runtime) if runtime is not None else portable
            generated = box_links.classify(original, relative, raw, scope, logical=logical, private=True)[0] is None
            if (fact is None and not generated) or (fact is not None and fact != ["link", link]):
                raise ControlEvidenceMissing("unrecorded" if fact is None else "type")
            if target is not None:
                target.symlink_to(link)
            installed[relative] = ["link", link]
        else:
            raise ControlEvidenceMissing("type")
        seen.add(relative)

    for unit in units:
        parts = unit.split("/")
        for index in range(1, len(parts)):
            parent = "/".join(parts[:index])
            if facts.get(parent, [None])[0] != "directory":
                raise ControlEvidenceMissing("parent")
            if successor is not None:
                directory = successor / parent
                if not os.path.lexists(directory):
                    directory.mkdir()
                    os.chmod(directory, facts[parent][1])
                elif directory.is_symlink() or not directory.is_dir():
                    raise ControlEvidenceMissing("parent")  # never written through: the archive diverted it
        for index in range(1, len(parts)):  # each retained component is real, never a live link
            ancestor = original.joinpath(*parts[:index])
            if not stat.S_ISDIR(ancestor.lstat().st_mode):
                raise ControlEvidenceMissing("parent")
        if unit not in seen and os.path.lexists(original / unit):
            visit(unit)
    if any(path not in seen for path in facts if _unit(path.split("/"))):
        raise ControlEvidenceMissing("absent")
    return installed


def _history_skip(saved, wolt):
    """The exact verified rollouts are the sole history exception inside a wolt's engine controls."""
    return {f".{engine}/{native_history._layout(engine)}/{row['path']}"
            for row in saved.values() if row["location"] == "wolt" and row["wolt"] == wolt
            for engine in (row.get("engine", "codex"),)}


def _scan_fact(path):
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        return ["link", os.readlink(path)]
    if stat.S_ISDIR(info.st_mode):
        return ["directory", mode]
    with path.open("rb") as stream:
        return ["file", mode, _digest_stream(stream, info.st_size)]


def _scan_shared(wolts):
    root = wolts / ".space/shared-skills"
    return {path.relative_to(wolts).as_posix(): _scan_fact(path)
            for path in (root, *sorted(root.rglob("*")))} if os.path.lexists(root) else {}


def _successor_controls(controls, wolts, saved):
    facts = {name: _scan_controls(wolts / name, _history_skip(saved, name)) for name in sorted(controls.wolts.values())}
    facts["lodge/.space/shared-skills"] = _scan_shared(wolts)
    return hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()


def _scan_controls(wolt, skip=()):
    """The successor's control facts below one wolt, for the staging check and the finish witness."""
    facts = {}

    def fail(error):
        raise error

    for parent, dirs, names in os.walk(wolt, onerror=fail):
        for name in dirs + names:
            path = Path(parent) / name
            relative = path.relative_to(wolt).as_posix()
            if _unit(relative.split("/")) is None or relative in skip:
                continue
            facts[relative] = _scan_fact(path)
    return facts


@contextmanager
def _quarantine(work):
    """A root-only quarantine written, synced and renamed in custody; a retry must reproduce it."""
    part, final = work / ".quarantine.tar.part", work / "quarantine.tar"
    if os.path.lexists(part):
        part.unlink()
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as raw:
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
            yield archive
        raw.flush()
        os.fsync(raw.fileno())
    if os.path.lexists(final) and protected._digest(final) != protected._digest(part):
        part.unlink()
        raise ValueError("conversion quarantine changed on retry")
    os.replace(part, final)
    protected._sync_directory(work)


def _restore(stream, target, logical, controls, saved, originals=()):
    if not originals:
        if os.path.lexists(target):
            info = target.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                raise ValueError("unexpected conversion staging path")
            shutil.rmtree(target)  # reserved by the private intent
        target.mkdir(mode=0o700)
    wolts = backup.restore_ordinary_backup(stream, to=target, rebase_to=logical).wolts_dir
    original = originals[0] if originals else logical
    if originals:
        for source, root, scope, prefix, relative in _engine_sources(*originals, logical):
            _merge_engine(source, target / relative, root, scope, prefix, install=True)
    for name, facts, continued in controls:
        _install_controls(original / name, wolts / name, facts, name, logical / name, continued=continued)

    history = target / native_history.HISTORY
    if originals:
        _restore_box_histories(saved, wolts, target / "claude", history)
        protected._sync_tree(target / "claude")
        if history.is_dir():
            shutil.rmtree(history)
    else:
        wolts.chmod(0o700)
        if history.is_dir():
            protected._sync_tree(history)
    (wolts / backup.RESTORED_MARKER).unlink()
    protected._sync_tree(wolts)
    protected._sync_directory(target)
    if not originals:
        protected._sync_directory(target.parent)


def _restore_box_histories(saved, wolts, claude, custody):
    owner = os.getuid(), os.getgid()
    expected = {}
    for thread, row in saved.items():
        member = native_history._relative_member(row["engine"], row["path"], thread, row["cwd"])
        incoming = custody / row["wolt"] / thread / native_history._layout(row["engine"])
        root = _slot(wolts, claude, row)
        with (native_history._open_member(root, member, owner) as original,
              native_history._open_member(incoming, member, owner) as continued):
            if (os.fstat(original.fileno()).st_size != row["length"]
                    or native_history.prefix_digest(original, row["length"]) != row["sha256"]
                    or native_history.prefix_digest(continued, row["length"]) != row["sha256"]):
                raise ValueError("Box history diverged")
            continued.seek(0)
            expected[thread] = hashlib.file_digest(continued, "sha256").hexdigest()
            continued.seek(0)
            with (root / member).open("wb") as output:
                shutil.copyfileobj(continued, output)
    if _measure(saved, wolts, claude, owner) != expected:
        raise ValueError("Box continued histories failed readback")


@contextmanager
def _ordinary_payload(config, work, normal, pair, key, names, aliases, saved, controls, quarantine=None):
    with tempfile.TemporaryFile(dir=work) as payload:
        box = getattr(config, "box", False)
        logical = config.managed_prefix if box else config.logical_prefix
        _write_ordinary(payload, normal, pair[1], key, names, logical, aliases, saved,
                        box=box, controls=controls, quarantine=quarantine)
        payload.flush()
        fd = os.open(f"/proc/self/fd/{payload.fileno()}", os.O_RDONLY | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            yield stream


def _check_ordinary_restore(config, work, output, normal, pair, key, names, aliases, saved, controls):
    node = config.node.uid, config.node.gid
    with (tempfile.TemporaryDirectory(dir=output, prefix=".box-preflight-") as scratch,
          _ordinary_payload(config, work, normal, pair, key, names, aliases, saved, controls) as stream):
        os.chown(scratch, *node)
        try:
            protected._native_normal_child("""
import sys
from pathlib import Path
from woltspace.backup import restore_ordinary_backup

restore_ordinary_backup(sys.stdin.buffer, to=Path(sys.argv[1]), rebase_to=Path(sys.argv[2]))
""", (scratch, config.managed_prefix), node, stdin=stream, stdout=subprocess.DEVNULL)
        except subprocess.CalledProcessError:
            raise ConversionConflict("merged Box archive cannot be restored") from None


def _stage(config, work, identity, pair, key, target, saved, controls, *, originals=(), aliases=None):
    if originals:
        node = config.node.uid, config.node.gid
        if os.path.lexists(target):
            protected._directory(target, {protected.ROOT, (protected.ROOT[0], node[1])})
            if (stat.S_IMODE(target.lstat().st_mode) not in (0o700, 0o710)
                    or any(mount.is_relative_to(target) for mount in protected._mount_roots())):
                raise ValueError("Box conversion staging changed")
            shutil.rmtree(target)  # reserved by the private intent, before publication
        target.mkdir(mode=0o700)
        os.chown(target, protected.ROOT[0], node[1])
        target.chmod(0o710)
        incoming = target / "incoming"
        incoming.mkdir(mode=0o700)
        os.chown(incoming, *node)
        logical = config.managed_prefix
    else:
        logical = config.logical_prefix
        incoming = target
        aliases = migration._read(config.data_root / migration.ORDINARY_STAGE / "complete.json")["aliases"]
    with (_verified_pair(config, work, identity, pair, key) as (normal, names),
          _quarantine(work) as quarantine,
          _ordinary_payload(config, work, normal, pair, key, names, aliases, saved, controls, quarantine) as stream,
          tempfile.TemporaryFile(dir=work) as evidence):
        metadata = [(name, controls.facts[principal], () if originals else sorted(_history_skip(saved, name)))
                    for principal, name in names.items() if originals or principal in controls.facts]
        evidence.write(json.dumps([metadata, saved if originals else {}]).encode())
        evidence.seek(0)
        code = """
from pathlib import Path
import json
import os
import sys
from woltspace.native_conversion import _restore

target, logical = map(Path, sys.argv[1:3])
with os.fdopen(int(sys.argv[3]), "rb") as evidence:
    controls, saved = json.load(evidence)
_restore(sys.stdin.buffer, target, logical, controls, saved, tuple(map(Path, sys.argv[4:])))
"""
        args = incoming, logical, evidence.fileno(), *originals
        options = {"stdin": stream, "pass_fds": (evidence.fileno(),)}
        if originals:
            protected._native_normal_child(code, args, node, stdout=subprocess.DEVNULL, **options)
        else:
            _operator(config, code, *args, **options)
    _verify_controls(originals[0] if originals else logical, incoming / backup.ARCHIVE_ROOT,
                     logical, names, saved, controls)
    _record_quarantine(work, controls)
    if originals:
        protected._sync_directory(target)
        protected._sync_directory(target.parent)


def _verify_controls(original, successor, logical, names, saved, controls):
    for principal, name in names.items():
        skip = _history_skip(saved, name)
        facts = controls.facts.get(principal)
        expected = {} if facts is None else {
            path: fact for path, fact in _install_controls(original / name, None, facts, name, logical / name).items()
            if _unit(path.split("/")) is not None and path not in skip
        }
        if _scan_controls(successor / name, skip) != expected:
            raise ConversionConflict("successor controls differ from the verified predecessor")
    if _scan_shared(successor) != controls.shared_facts():
        raise ConversionConflict("successor controls differ from the verified predecessor")


def _record_quarantine(work, controls):
    evidence, record = work / "quarantine.json", controls.evidence()
    if os.path.lexists(evidence) and migration._read(evidence) != record:
        raise ValueError("conversion quarantine changed on retry")
    migration._write(evidence, record)


def _binds(config, wolts, claude, *, predecessor=False):
    return {kind: {"path": str(path), "anchor": list(
        migration.OrdinarySource.observe(path, config.node, box_predecessor=predecessor).anchor[:2])}
        for kind, path in (("wolts", wolts), ("claude", claude))}


def _check_node_access(config, originals):
    """Refuse before any conversion write unless node can read the retained binds as _restore will.

    A read-only walk as node: every directory listable and searchable, every regular file
    openable for reading. Symlinks are not followed. Cost is per entry, not per byte.
    """
    for root in originals:
        # Validate the operands themselves: the walk must never start through a link.
        try:
            canonical = (root.is_absolute() and not root.is_symlink() and root == root.resolve(strict=True)
                         and stat.S_ISDIR(root.lstat().st_mode))
        except OSError:
            canonical = True  # unreachable here; the node walk below repeats this check and refuses
        if not canonical:
            raise ValueError("Box conversion requires canonical retained binds")
    try:
        protected._native_normal_child("""
import os
import sys

FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
pending = list(sys.argv[1:])
for root in pending:
    if os.path.islink(root) or os.path.realpath(root) != root:
        raise SystemExit(1)
while pending:
    directory = pending.pop()
    os.stat(os.path.join(directory, "."))  # search
    with os.scandir(directory) as entries:  # read
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                pending.append(entry.path)
            elif entry.is_file(follow_symlinks=False):
                os.close(os.open(entry.path, FLAGS))
""", originals, (config.node.uid, config.node.gid), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        raise ValueError("Box conversion requires node access to the retained binds") from None


def convert_box(identity_path, recipient, *, original_wolts, original_claude, output):
    """Return pinned successor binds to a host caller holding its stopped launch lease.

    The originals are the retained ordinary bind pair. The output is a trusted
    directory traversable by the node account. The host may admit the return
    value only while still holding its launch lease.
    """
    if os.geteuid() != protected.ROOT[0]:
        raise PermissionError("Box conversion requires root")
    key = native_service_config.read_private_file(identity_path, migration.MAX_IDENTITY)
    os.environ[backup.AGE_RECIPIENT_ENV] = recipient
    broker_startup.protected(output)
    if output != output.resolve(strict=True) or not stat.S_ISDIR(output.lstat().st_mode):
        raise ValueError("Box conversion output must be a trusted directory")
    config = native_service_config.load()
    if not config.box or config.logical_prefix is not None:
        raise ValueError("Box conversion requires the enrolled Box profile")
    originals = original_wolts, original_claude
    roots = (*originals, config.managed_prefix, native_history.BOX_CLAUDE, config.workspaces)
    if (any(output.is_relative_to(path) for path in roots)
            or any(a.is_relative_to(b) or b.is_relative_to(a)
                   for a in originals for b in roots if a != b)
            or len(set(roots)) != len(roots)):
        raise ValueError("Box conversion requires independent bind trees")
    _check_node_access(config, originals)  # before the work root exists or is synced
    with _undo_authority(config) as (authority, record):
        if record is None:
            raise ValueError("Box conversion requires a protected generation")
        work = migration.WORK / "box-conversion"
        migration._private_directory(work)
        return _convert(config, authority, record.identity, work, key, originals=originals, output=output)


def _convert(config, authority, identity, work, key, *, original=None, originals=None, output=None):
    box = originals is not None
    publication = work / "publication.json"
    saved = native_history.bindings(authority, config)
    protected_roots = dummy_broker.POLICY_DIR, broker_startup.FOLDERS, config.workspaces
    prepared = None
    if box:
        owner = config.node.uid, config.node.gid
        intent = work / "intent.json"
    else:
        source = config.logical_prefix
        retained = source.with_name(f".woltspace-retained-{config.lodge_id}")
        intent = work / "incoming.json"

    def stopped():
        if not migration._stopped(config):
            return False
        if box:
            return all(native_service._node_is_stopped(account.uid) for account in (config.worker, config.service))
        return all(native_service._ordinary_is_stopped(config.operator.uid, path)
                   for path in (source, retained) if path.is_dir())

    def locked(*paths):
        for path in paths:
            locks.enter_context(data_lock(path, exclusive=True))

    def source_witness(path):
        return migration._source_witness(migration.OrdinarySource.observe(path, config.operator))

    def matches(path, expected):
        return source_witness(path) == {**expected, "path": str(path)}

    def aliases():
        if box:
            return migration._read(authority / f"{identity.lodge}-{identity.generation}-publication.json")["withdraw"]
        return migration._read(config.data_root / migration.ORDINARY_STAGE / "complete.json")["aliases"]

    def quarantine():
        return {name: _digest(work / name) for name in ("quarantine.tar", "quarantine.json")}

    def target_path():
        plan = migration._read(intent)
        if box:
            target = output / os.path.basename(plan["target"])
            if (not re.fullmatch(r"\.box-[0-9a-f]{32}", target.name) or str(target) != plan["target"]
                    or _binds(config, *originals, predecessor=True) != plan["originals"]):
                raise ValueError("Box conversion sources or destination changed")
            return target
        name = plan["name"]
        if not isinstance(name, str) or not name.startswith(".woltspace-conversion-") or "/" in name:
            raise ValueError("ordinary conversion staging ticket is invalid")
        return source.with_name(name)

    def reserve(original_binds=None):
        if box:
            target = output / (".box-" + secrets.token_hex(16))
            plan = {"originals": original_binds, "target": str(target)}
        else:
            if os.path.lexists(intent):
                return
            target = source.with_name(f".woltspace-conversion-{secrets.token_hex(16)}")
            plan = {"name": target.name}
        if os.path.lexists(target):
            raise ValueError("conversion staging conflicts")
        migration._write(intent, plan)

    def result_paths(target):
        incoming = target / "incoming" if box else target
        return incoming / backup.ARCHIVE_ROOT, incoming / "claude"

    def witness(target, pair, controls, *, staged):
        tree, claude = result_paths(target)
        digests = quarantine()
        if box:
            return {"pair": list(map(str, pair)), "normal_sha256": protected._digest(pair[0]),
                    "binds": _binds(config, tree, claude), "histories": _measure(saved, tree, claude, owner),
                    "quarantine": digests["quarantine.tar"], "evidence": digests["quarantine.json"],
                    "controls": _successor_controls(controls, tree, saved)}
        root = tree if staged else source
        scratch = target / native_history.HISTORY if staged else None
        return {"tree": source_witness(root), "quarantine": digests,
                "rollouts": native_history.digests(config, saved, root, scratch)}

    def prepare(target, pair, controls, *, restage=False):
        if restage or not os.path.lexists(publication):
            if not box and os.path.lexists(retained):
                raise ValueError("ordinary conversion retained destination conflicts")
            options = {"originals": originals, "aliases": aliases()} if box else {}
            _stage(config, work, identity, pair, key, target, saved, controls, **options)
            measured = witness(target, pair, controls, staged=True)
            if box:
                measured["quarantine_report"] = controls.report()
            migration._write(publication, measured)
        return migration._read(publication)

    def authorize():
        nonlocal prepared
        if box:
            if _measure(saved, *originals, owner) != {thread: row["sha256"] for thread, row in saved.items()}:
                raise ValueError("Box predecessor histories changed")
            original_binds = _binds(config, *originals, predecessor=True)
            controls = Controls.enrolled(identity, key)
            pair = _pair(config, work, identity, fresh=True)
            selected_aliases = aliases()
            with _verified_pair(config, work, identity, pair, key) as (normal, names):
                _check_protected_custody(config, saved, selected_aliases, box_workspaces=names)
                for path, root, scope, logical, _ in _engine_sources(*originals, config.managed_prefix):
                    _merge_engine(path, None, root, scope, logical)
                for principal, name in names.items():
                    _install_controls(originals[0] / name, None, controls.facts[principal], name,
                                      config.managed_prefix / name)
                _check_ordinary_restore(config, work, output, normal, pair, key, names,
                                        selected_aliases, saved, controls)
            reserve(original_binds)
            prepared = pair, controls, None
            return
        locked(source)
        if os.path.lexists(retained) or not matches(source, original):
            raise ConversionConflict("ordinary conversion source changed")
        try:
            native_history.check_original(config, saved)
        except subprocess.CalledProcessError:
            raise ConversionConflict("ordinary rollout changed") from None
        locked(*protected_roots)
        _check_protected_custody(config, saved, aliases())
        pair = _pair(config, work, identity, fresh=True)
        reserve()
        target = target_path()
        for name in ("publication.json", "quarantine.tar", "quarantine.json"):
            (work / name).unlink(missing_ok=True)
        protected._sync_directory(work)
        controls = Controls.enrolled(identity, key)
        installed = prepare(target, pair, controls, restage=True)
        tree, _ = result_paths(target)
        locked(tree)
        if not matches(source, original) or witness(target, pair, controls, staged=True) != installed:
            raise ConversionConflict("ordinary conversion staging changed")
        native_history.write_back(config, saved, target / native_history.HISTORY, verify_only=True)
        prepared = pair, controls, installed

    def finish():
        if not stopped():
            return False
        if box:
            target_path()  # Revalidate the predecessor bind anchors.
            return witness(target, pair, controls, staged=True) == {
                name: value for name, value in installed.items() if name != "quarantine_report"
            }
        current = witness(target, pair, controls, staged=False)
        return matches(retained, original) and current == {**installed, "tree": {**installed["tree"], "path": str(source)}}

    with ExitStack() as locks:
        if box:
            locked(*originals, *protected_roots)
        with migration.ordinary_conversion(
            authority, config.data_root, identity, stopped,
            lambda: migration.observe_installed(authority, config, identity),
            wolts_dir=config.managed_prefix, authorize=authorize, finish=finish,
        ) as status:
            if not box and status == migration.CONVERTED:
                locked(source, retained)
                target, pair, controls, installed = target_path(), None, None, migration._read(publication)
                return target
            if prepared is not None:
                target = target_path()
                pair, controls, installed = prepared
            else:
                if not box:
                    locked(*protected_roots)
                    _check_protected_custody(config, saved, aliases())
                pair = _pair(config, work, identity)
                if not box:
                    reserve()
                target = target_path()
                controls = Controls.enrolled(identity, key) if box or not os.path.lexists(publication) else None
                installed = None
            if box:
                installed = (migration._read(publication) if status == migration.CONVERTED
                             else prepare(target, pair, controls))
                return installed["binds"]
            tree, _ = result_paths(target)
            if installed is None:
                installed = prepare(target, pair, controls)
                predecessor = retained if os.path.lexists(retained) else source
                staged = os.path.lexists(tree)
                locked(predecessor, tree if staged else source)
                current = witness(target, pair, controls, staged=staged)
                if not staged:
                    # Shared histories may not have been written back yet after the rename.
                    current["rollouts"] = native_history.digests(config, saved, source, target / native_history.HISTORY)
                    current["tree"]["path"] = installed["tree"]["path"]
                if not matches(predecessor, original) or current != installed:
                    raise ConversionConflict("ordinary conversion staging changed")
            _publish(config, source, retained, tree, original, installed["tree"])
            native_history.write_back(config, saved, target / native_history.HISTORY)
            return target
