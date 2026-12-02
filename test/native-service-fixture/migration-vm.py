"""Populate, interrupt and verify a stopped native migration of a synthetic ordinary lodge."""

import hashlib
import json
import os
import runpy
import signal
import sqlite3
import stat
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

from woltspace import (
    dummy_broker,
    native_migration,
    native_service,
    native_service_config,
    native_start_guard,
)

KNOWN = "p-" + "e" * 32  # a prior stable identity already in the registry
ROOTS = ("alpha", "beta", "gamma")
SHARED = (".space/notes/0001.json", "woltspace.json")  # plus lodge.db, written by the shipping inbox
INBOX = ("pal", "migration-fixture-1", "beta", "synthetic inbox row")


def _fixture(raw):
    fixture = Path(raw)
    if (os.geteuid() != 0 or fixture.parent != Path("/var/lib")
            or not fixture.name.startswith("native-service-fixture.") or fixture != fixture.resolve(strict=True)):
        raise ValueError("disposable native service fixture required")
    config = native_service_config.load()
    if config.data_root != fixture / "lodge":
        raise ValueError("disposable native lodge path changed")
    return config


def _digests(root):
    return {str(path.relative_to(root)): (hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file()
                                          and not path.is_symlink() else os.readlink(path) if path.is_symlink() else None)
            for path in sorted(root.rglob("*"))}


def populate(config, fixture):
    active = config.managed_prefix
    for name in ROOTS:
        wolt = active / name / "wolt"
        (wolt / "memory").mkdir(parents=True)
        (wolt / "site").mkdir()
        (wolt / "wolt.json").write_text(json.dumps({"name": name, "type": "beaver"}))
        (wolt / "memory/context.md").write_text(f"synthetic memory of {name}\n")
        (wolt / "site/index.html").write_text(f"<p>{name}</p>\n")
        (active / name / ".git").mkdir()
        (active / name / ".git/HEAD").write_text("ref: refs/heads/main\n")
    (active / "alpha-site").symlink_to("alpha/wolt/site")
    for relative in SHARED:
        path = active / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"synthetic shared state {relative}\n".encode())
    node = config.node.uid, config.node.gid
    for path in (active, *active.rglob("*")):
        os.chown(path, *node, follow_symlinks=False)
    active.chmod(0o700)
    inbox = ("import sys\nfrom pathlib import Path\nfrom woltspace.layout import installation_root\n"
             "sys.path.insert(0, str(installation_root() / 'container' / 'lib'))\nimport inbox\n"
             "inbox.Store(Path(sys.argv[1]), inbox.LIMITS).admit(*sys.argv[2:])\n")
    subprocess.run([sys.executable, "-I", "-c", inbox, str(active), *INBOX], check=True,
                   user=node[0], group=node[1], extra_groups=[], env={"PATH": "/usr/bin:/bin"})
    assert _inbox(active) == [INBOX[1:2] + (INBOX[3].encode(),)]
    service = config.service.uid, config.service.gid
    code = ("import sqlite3, sys\nfrom pathlib import Path\nfrom woltspace.dummy_broker import open_registry\n"
            "db = open_registry(Path(sys.argv[1]))\n"
            "db.execute('INSERT INTO principals (id, name) VALUES (?, ?)', (sys.argv[2], 'alpha'))\ndb.close()\n")
    subprocess.run([sys.executable, "-I", "-c", code, str(dummy_broker.POLICY_DIR), KNOWN], check=True,
                   user=service[0], group=service[1], extra_groups=[], env={"PATH": "/usr/bin:/bin"})
    snapshot = {"roots": {name: _digests(active / name) for name in ROOTS},
                "shared": {relative: hashlib.sha256((active / relative).read_bytes()).hexdigest()
                           for relative in (*SHARED, ".space/lodge.db")}}
    (fixture / "migration-before.json").write_text(json.dumps(snapshot, sort_keys=True))


def _inbox(active):
    uri = f"file:{active / '.space/lodge.db'}?mode=ro&immutable=1"  # stopped: no -shm is created as root
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return db.execute("SELECT key, body FROM inbox_messages").fetchall()


def _record(config):
    with native_migration._host_directory(native_service.ADMISSION, exclusive=False) as fd:
        return native_migration._read_record(fd, f"{config.lodge_id}.json", config.lodge_id)


def unmigrated(config, _fixture):
    """A refused run leaves no intent and no fence."""
    assert _record(config) is None and not native_start_guard.required(config.managed_prefix)


def _interrupted(config, fixture, patch):
    try:
        with patch():
            native_migration.migrate(fixture / "archive-key/fixture.age", (fixture / "recipient").read_text().strip())
    except OSError as error:
        assert str(error) == "fixture interruption"
    else:
        raise AssertionError("the fixture interruption did not happen")
    assert _record(config).state == "preparing" and native_start_guard.required(config.managed_prefix)
    assert not native_start_guard.admit(config.managed_prefix, opt_in=False)  # ordinary startup stays closed


class _patched:
    def __init__(self, module, name, replacement):
        self.module, self.name, self.replacement = module, name, replacement

    def __enter__(self):
        self.original = getattr(self.module, self.name)
        setattr(self.module, self.name, self.replacement(self.original))

    def __exit__(self, *_):
        setattr(self.module, self.name, self.original)


# A real SIGKILL inside each window the retry must heal. The child pauses deterministically inside the
# window; the parent kills its whole process group (age and the node-account helper included).
HOLD = {
    "capture": """
import contextlib, time
from woltspace import backup
real = backup.sealed_file
@contextlib.contextmanager
def held(path, *args, **kwargs):
    with real(path, *args, **kwargs) as sink:
        yield sink
        time.sleep(120)  # the member is still only its .part name
backup.sealed_file = held
""",
    "cursor-zero": """
import time
from woltspace import native_migration
real = native_migration._write
def held(path, value):
    real(path, value)
    if path.name.endswith("-promotion.json") and value.get("cursor") == 0:
        time.sleep(120)  # journal durable, nothing moved yet
native_migration._write = held
""",
    "undo": """
from woltspace import native_conversion
operator = native_conversion._operator
def held(config, code, *args, **kwargs):
    old = "    source.rename(retained)"
    if old in code:
        code = code.replace(old, old + "\\n    import time; time.sleep(120)")
    return operator(config, code, *args, **kwargs)
native_conversion._operator = held
""",

}


def _killed(config, fixture, window, ready):
    module, command = ("native_conversion", "convert") if window == "undo" else ("native_migration", "migrate")
    code = HOLD[window] + (
        f"import sys\nfrom pathlib import Path\nfrom woltspace import {module}\n"
        f"{module}.{command}(Path(sys.argv[1]) / 'archive-key/fixture.age',"
        " (Path(sys.argv[1]) / 'recipient').read_text().strip())\n")
    child = subprocess.Popen([sys.executable, "-I", "-c", code, str(fixture)], start_new_session=True,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    try:
        for _ in range(1200):
            if ready():
                break
            if child.poll() is not None:
                raise AssertionError(f"migration ended before the {window} window ({child.returncode})")
            time.sleep(0.05)
        else:
            raise AssertionError(f"the {window} window never opened")
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.wait()
    assert child.returncode == -signal.SIGKILL
    assert native_start_guard.required(config.managed_prefix)
    assert not native_start_guard.admit(config.managed_prefix, opt_in=False)


def _partials():
    return sorted(path.name for path in (native_migration.WORK / "pairs").glob(".*.part"))


def kill_capture(config, fixture):
    _killed(config, fixture, "capture", lambda: bool(_partials()))
    assert _record(config) is None and _partials()  # the leftover every later retry must clear


def _journal(config):
    return native_service.ADMISSION / f"{config.lodge_id}-{native_migration.GENERATION}-promotion.json"


def kill_cursor_zero(config, fixture):
    def opened():
        return os.path.lexists(_journal(config)) and json.loads(_journal(config).read_bytes())["cursor"] == 0

    _killed(config, fixture, "cursor-zero", opened)
    assert _record(config).state == "preparing" and json.loads(_journal(config).read_bytes())["cursor"] == 0
    stage = native_migration.WORK / "stage" / native_migration.STAGE / "copy/workspaces"
    assert stage.is_dir() and not os.path.lexists(config.workspaces)  # cleared, not yet installed


def kill_undo(config, fixture):
    source = config.logical_prefix
    assert source is not None
    retained = source.with_name(f".woltspace-retained-{config.lodge_id}")
    _killed(config, fixture, "undo", lambda: retained.is_dir() and not source.exists())
    assert _record(config).state == native_migration.CONVERTING
    assert native_start_guard.required(source) and retained.is_dir()



def evict_history(config, _fixture):
    from shutil import rmtree
    from woltspace import native_history, protected_launcher

    assert config.logical_prefix is not None and native_service._stopped(config)
    entries = native_migration._read(native_history._bindings_path(native_service.ADMISSION, config))["conversations"]
    assert len(entries) == 1
    (thread, row), = entries.items()
    principal = row["principal"]
    assert protected_launcher.valid_identity(principal, thread)
    state = protected_launcher.ENGINE_STATE / principal / thread
    assert state.is_dir() and not state.is_symlink()
    rmtree(state)
    assert not os.path.lexists(state)


def report_tool_phase(config, _fixture):
    from woltspace import native_history, protected_launcher, protected_backup

    phase = "unknown"
    fields = ()
    try:
        (thread, row), = native_history.bindings(native_service.ADMISSION, config).items()
        assert row["wolt"] == "alpha" and protected_launcher.valid_identity(row["principal"], thread)
        state = protected_launcher.ENGINE_STATE / row["principal"] / thread / "control"
        worker = runpy.run_path(str(protected_launcher.STOCK / "worker.py"))
        with protected_backup._archive_input(state / "tool-phase") as stream:
            value = stream.read(40).decode("ascii")
        if value.endswith("\n") and value[:-1] in worker["TOOL_PHASES"]:
            phase = value[:-1]
        fields = _fixed_record(state / "tool-result", worker["RESULT_FIELDS"])
    except (AssertionError, KeyError, OSError, ValueError):
        pass
    print(f"::error::broker-smoke phase=home-tool-{phase} line=1", file=sys.stderr)
    for field in fields or ("result-unknown",):
        print(f"::error::broker-smoke phase=home-{field} line=1", file=sys.stderr)


def _fixed_record(path, groups):
    """One allowlisted value per line, read within the longest possible record."""
    from woltspace import protected_backup

    try:
        with protected_backup._archive_input(path) as stream:
            values = stream.read(sum(max(map(len, group)) + 1 for group in groups) + 1).decode("ascii").split("\n")
    except (OSError, ValueError):
        return ()
    if values[-1] == "" and len(values) == len(groups) + 1 and all(
        value in allowed for value, allowed in zip(values[:-1], groups, strict=True)
    ):
        return tuple(values[:-1])
    return ()


def protected_project(config):
    from woltspace import native_history, protected_launcher

    assert config.logical_prefix is not None and native_service._stopped(config)
    (thread, row), = native_history.bindings(native_service.ADMISSION, config).items()
    assert row["wolt"] == "alpha" and row["cwd"] == str(config.logical_prefix / "alpha/project")
    assert protected_launcher.valid_identity(row["principal"], thread)
    return config.workspaces / row["principal"] / "w/project"


def report_protected_edit(config, _fixture):
    from woltspace import protected_backup

    edit = deletion = "unknown"
    try:
        project = protected_project(config)
        assert all(path.is_dir() and not path.is_symlink() for path in (project, project.parent, project.parent.parent))
        deletion = "present" if os.path.lexists(project / "remove-me") else "absent"
        expected = b"protected edit\n"
        try:
            with protected_backup._archive_input(project / "continued") as stream:
                edit = "exact" if stream.read(len(expected) + 1) == expected else "different"
        except FileNotFoundError:
            edit = "absent"
    except (AssertionError, KeyError, OSError, ValueError):
        pass
    print(f"::error::broker-smoke phase=home-edit-{edit} line=1", file=sys.stderr)
    print(f"::error::broker-smoke phase=home-deletion-{deletion} line=1", file=sys.stderr)


def verify_protected_edit(config, _fixture):
    project = protected_project(config)
    assert (project / "continued").read_bytes() == b"protected edit\n"
    assert not os.path.lexists(project / "remove-me")


def verify_undo_conflict(config, _fixture):
    source = config.logical_prefix
    assert source is not None
    assert _record(config).state == "committed"
    assert native_start_guard.required(config.managed_prefix) and native_start_guard.required(source)
    assert not (native_migration.WORK / "conversion/pair.json").exists()



def verify_undo(config, fixture):
    from woltspace import native_conversion, protected_backup

    source = config.logical_prefix
    retained = source.with_name(f".woltspace-retained-{config.lodge_id}")
    assert (retained / "alpha/project/remove-me").read_bytes() == b"before conversion deletion"
    assert not (retained / "alpha/project/continued").exists()
    assert _record(config).state == native_migration.CONVERTED
    assert native_start_guard.required(config.managed_prefix) and not native_start_guard.required(source)
    key = (fixture / "archive-key/fixture.age").read_bytes()
    pairs = native_migration.WORK / "conversion"
    archive = pairs / f"protected-{native_conversion.PAIR}.tar.gz.age"
    with protected_backup._native_decrypted(archive, key) as stream:
        assert stream.read(2) == b"\x1f\x8b"



def recreated_destination(config, _fixture):
    """After host preparation or a reboot: the empty tmpfiles store is back at the install name."""
    info = config.workspaces.lstat()
    assert stat.S_ISDIR(info.st_mode) and not any(config.workspaces.iterdir())
    assert json.loads(_journal(config).read_bytes())["cursor"] == 0


def interrupt_stage(config, fixture):
    def fail(_original):
        def run(*_args, **_kwargs):
            raise OSError("fixture interruption")
        return run
    _interrupted(config, fixture, lambda: _patched(native_migration, "stage_import", fail))
    assert not _partials()  # the killed capture's partial members were discarded before recapture


def interrupt_promotion(config, fixture):
    def fail_after_two(original):
        moved = []

        def run(*args):
            if len(moved) == 2:
                raise OSError("fixture interruption")
            moved.append(original(*args))
        return run
    _interrupted(config, fixture, lambda: _patched(native_migration, "_move", fail_after_two))


def verify(config, fixture):
    before = json.loads((fixture / "migration-before.json").read_text())
    record = _record(config)
    assert record.state == "committed" and record.identity.generation == native_migration.GENERATION
    assert native_migration.observe_installed(native_service.ADMISSION, config, record.identity) == record.identity
    with closing(sqlite3.connect(f"file:{dummy_broker.POLICY_DIR / 'registry.db'}?mode=ro", uri=True)) as db:
        principals = dict(db.execute("SELECT name, id FROM principals WHERE retired = 0"))
    assert principals["alpha"] == KNOWN and set(principals) == set(ROOTS)
    assert tuple(sorted(principals.values())) == record.identity.migrated
    active, custody = config.managed_prefix, config.data_root / native_migration.CUSTODY / f"{config.lodge_id}-1"
    for name in ROOTS:
        installed = config.workspaces / principals[name] / "w"
        assert _digests(installed) == before["roots"][name], name  # every selected byte, link and directory
        assert _digests(custody / name) == before["roots"][name], name  # the original, kept apart
        assert [p.relative_to(active / name) for p in sorted((active / name).rglob("*"))] == [
            Path("wolt"), Path("wolt/wolt.json")]  # the migrated catalog only
        info = installed.lstat()
        assert (info.st_uid, info.st_gid) == (config.worker.uid, config.worker.gid)
    for relative, digest in before["shared"].items():
        assert hashlib.sha256((active / relative).read_bytes()).hexdigest() == digest, relative
    assert _inbox(active) == [INBOX[1:2] + (INBOX[3].encode(),)]  # the conversation row, readable as SQLite
    assert not os.path.lexists(active / "alpha-site") and os.readlink(custody / "alpha-site") == "alpha/wolt/site"
    assert native_start_guard.required(active) and not native_start_guard.admit(active, opt_in=False)
    assert not native_service._enabled()
    print(json.dumps({"generation": record.identity.generation, "migrated": len(record.identity.migrated)}))


if __name__ == "__main__":
    operation, raw = sys.argv[1:]
    {"populate": populate, "unmigrated": unmigrated, "interrupt-stage": interrupt_stage,
     "kill-capture": kill_capture, "kill-undo": kill_undo, "kill-cursor-zero": kill_cursor_zero, "recreated-destination": recreated_destination,
     "interrupt-promotion": interrupt_promotion, "verify": verify, "evict-history": evict_history,
     "report-tool-phase": report_tool_phase, "report-protected-edit": report_protected_edit,
     "verify-protected-edit": verify_protected_edit, "verify-undo": verify_undo,
     "verify-undo-conflict": verify_undo_conflict}[operation](_fixture(raw), Path(raw))
