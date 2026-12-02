import fcntl
import json
import os
import re
import subprocess
import sys
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import broker_startup, native_service, protected_backup
from woltspace import native_migration as migration
from woltspace.lodge_storage import data_lock
from woltspace.native_migration import RecoveryIdentity

NATIVE_LODGE = "b" * 32
KNOWN = "p-" + "c" * 32


@pytest.fixture
def lodge(tmp_path, monkeypatch):
    authority, data, store, work = (tmp_path / name for name in ("authority", "data", "workspaces", "work"))
    prefix = data / "wolts"
    for path in (authority, data, prefix, store):
        path.mkdir(mode=0o700)
    for name in ("alpha", "beta"):
        (prefix / name / "wolt").mkdir(parents=True)
        (prefix / name / "wolt/wolt.json").write_text(json.dumps({"name": name, "type": "beaver"}))
    (prefix / ".space").mkdir()
    (prefix / ".space/inbox.db").write_bytes(b"synthetic conversation rows")
    key = tmp_path / "key.age"
    key.write_bytes(b"AGE-SECRET-KEY-SYNTHETIC")
    owner = SimpleNamespace(uid=os.getuid(), gid=os.getgid())
    config = SimpleNamespace(lodge_id=NATIVE_LODGE, data_root=data, managed_prefix=prefix, workspaces=store, node=owner)
    sealed = set()
    state = SimpleNamespace(config=config, authority=authority, key=key, sealed=sealed, live=False, calls=[])
    root = os.geteuid(), os.getegid()
    monkeypatch.setattr(migration, "WORK", work)
    monkeypatch.setattr(migration, "POLICY_CUSTODY", tmp_path / "policy-custody")
    monkeypatch.setattr(native_service, "ADMISSION", authority)
    monkeypatch.setattr(migration, "ROOT_UID", root[0])
    monkeypatch.setattr(migration.protected_backup, "ROOT", root)
    monkeypatch.setattr(migration.broker_startup, "protected", lambda path: path.resolve(strict=True))
    monkeypatch.setattr(migration.native_service_config, "load", lambda: config)
    monkeypatch.setattr(migration.native_service_config, "read_private_file", lambda path, _n: path.read_bytes())
    monkeypatch.setattr(migration.native_service, "_enabled", lambda: False)
    monkeypatch.setattr(migration.native_service, "_node_is_stopped", lambda _uid: not state.live)
    monkeypatch.setattr(migration.native_start_guard, "required", sealed.__contains__)
    monkeypatch.setattr(migration.native_start_guard, "seal", sealed.add)
    monkeypatch.setattr(migration, "_registry", lambda _config: state.calls.append("registry"))
    monkeypatch.setattr(migration.protected_backup, "_mount_roots", lambda: set())
    monkeypatch.setattr(migration.protected_backup, "_role_owners", lambda _c: {"service": root})
    def child(code, args, identity, *, stdin, stdout):
        assert identity == root
        subprocess.run([sys.executable, "-I", "-c", code, *map(str, args)], stdin=stdin, stdout=stdout, check=True)

    monkeypatch.setattr(migration.protected_backup, "_native_normal_child", child)
    return state


def _fake_chain(monkeypatch, state, *, fail_at=None):
    """The heavy steps run as recorded fakes; the admission records, fence and retry logic are real."""
    identity = RecoveryIdentity(NATIVE_LODGE, 1, migration.PAIR, "1" * 64, "2" * 64, (KNOWN,))
    earlier = RecoveryIdentity(NATIVE_LODGE, 0, migration.PAIR, "1" * 64, "2" * 64, ())

    def step(name, result=None):
        def run(*_args, **_kwargs):
            state.calls.append(name)
            if fail_at == name and state.calls.count(name) == 1:
                raise OSError(f"interrupted at {name}")
            return result
        return run

    monkeypatch.setattr(migration, "_capture", step("capture", (earlier, identity)))
    monkeypatch.setattr(migration, "_stage", step("stage", state.config.data_root))
    monkeypatch.setattr(migration, "_plan", step("plan", object()))
    monkeypatch.setattr(migration, "_journal_path", lambda *_: state.authority / "journal")
    monkeypatch.setattr(migration, "promote_private", step("promote"))

    def commit(authority, config, current, stopped, _observe):
        state.calls.append("commit")
        if fail_at == "commit" and state.calls.count("commit") == 1:
            raise OSError("interrupted at commit")
        migration.record_transition(authority, config.data_root, current, "committed", stopped,
                                           wolts_dir=config.managed_prefix, observe_storage=lambda: current)

    def prepare(authority, config, current, before, stopped):  # the real record and fence order, minus root
        state.calls.append("prepare")
        migration.record_transition(
            authority, config.data_root, current, "preparing", stopped, earlier=before,
            wolts_dir=config.managed_prefix,
            before_intent=lambda: migration._fence(authority, config))

    monkeypatch.setattr(migration, "prepare_import", prepare)
    monkeypatch.setattr(migration, "commit_installed", commit)
    monkeypatch.setattr(migration, "observe_installed", lambda *_: identity)
    return identity


def _record(state):
    with migration._host_directory(state.authority, exclusive=False) as fd:
        return migration._read_record(fd, f"{NATIVE_LODGE}.json", NATIVE_LODGE)


@pytest.mark.parametrize("live", ("control-plane", "node-process"))
def test_live_source_refuses_before_any_fence_or_capture(lodge, monkeypatch, live):
    _fake_chain(monkeypatch, lodge)
    lock = None
    if live == "control-plane":
        platform = lodge.config.managed_prefix / ".space/platform"
        platform.mkdir()
        lock = os.open(platform / "control-plane.lock", os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
    else:
        lodge.live = True
    with pytest.raises(ValueError, match="stopped lodge"):
        migration.migrate(lodge.key, "age1synthetic")
    assert not lodge.sealed and not lodge.calls and not list(lodge.authority.iterdir())
    if lock is not None:
        os.close(lock)


@pytest.mark.parametrize("fail_at", (None, "capture", "stage", "promote", "commit"))
def test_interrupted_migration_retries_to_one_committed_generation(lodge, monkeypatch, fail_at):
    identity = _fake_chain(monkeypatch, lodge, fail_at=fail_at)
    if fail_at:
        with pytest.raises(OSError, match="interrupted"):
            migration.migrate(lodge.key, "age1synthetic")
        assert lodge.config.managed_prefix in lodge.sealed  # ordinary startup stays fenced after any failure
        record = _record(lodge)
        assert record is None if fail_at == "capture" else record.state == "preparing"
    assert migration.migrate(lodge.key, "age1synthetic") == identity
    assert _record(lodge).state == "committed" and _record(lodge).identity == identity
    assert lodge.calls.count("capture") == (2 if fail_at == "capture" else 1)  # the intent pins one pair
    calls = len(lodge.calls)
    assert migration.migrate(lodge.key, "age1synthetic") == identity  # committed: observe only
    assert len(lodge.calls) == calls
    assert (lodge.config.managed_prefix / ".space/inbox.db").read_bytes() == b"synthetic conversation rows"


def test_second_invocation_refuses_while_the_first_holds_the_work_root(lodge, monkeypatch):
    _fake_chain(monkeypatch, lodge)
    migration._private_directory(migration.WORK)
    with data_lock(migration.WORK, exclusive=True), pytest.raises(BlockingIOError):
        migration.migrate(lodge.key, "age1synthetic")
    assert not lodge.calls and not list(lodge.authority.iterdir())


def test_selection_keeps_prior_stable_ids_and_refuses_unmigratable_roots(lodge, monkeypatch):
    def inventory(_policy, _folders, _active, names, *_args, **_kwargs):
        roots = [{"name": name, "principal": KNOWN if name == "alpha" else None, "collisions": [], "unsupported": []}
                 for name in names]
        return {"sha256": "3" * 64, "roots": roots}, None

    monkeypatch.setattr(migration.protected_backup, "_preview_inventory", inventory)
    selected, digest = migration._preview(lodge.config, set())
    assert selected["alpha"] == KNOWN and selected["beta"] == migration._derived(NATIVE_LODGE, "beta") != KNOWN
    assert migration._preview(lodge.config, set()) == (selected, digest)  # derived IDs are stable across retry
    (lodge.config.managed_prefix / "Bad_Name/wolt").mkdir(parents=True)
    (lodge.config.managed_prefix / "Bad_Name/wolt/wolt.json").write_text("{}")
    with pytest.raises(ValueError, match="workspace selection"):
        migration._preview(lodge.config, set())


def test_setup_accepts_only_a_fenced_migration_enrollment(lodge, monkeypatch):
    monkeypatch.setattr(native_service.os, "geteuid", lambda: 0)  # enroll_fresh's root check; leases are stubbed
    monkeypatch.setattr(native_service.protected_backup, "offline_lock", lambda *a, **k: nullcontext())
    monkeypatch.setattr(native_service.native_service_config, "read_private_file", lambda p, _n: p.read_bytes())
    monkeypatch.setattr(native_service.native_systemd, "_publish", lambda path, raw, _mode: path.write_bytes(raw))
    with pytest.raises(ValueError, match="requires stopped import"):
        native_service.enroll_fresh(lodge.config)  # a populated ordinary lodge is refused by setup
    (lodge.authority / f"{NATIVE_LODGE}.json").write_text("{}")
    with pytest.raises(ValueError, match="migration enrollment"):
        native_service.enroll_fresh(lodge.config)  # recorded but not fenced
    lodge.sealed.add(lodge.config.managed_prefix)
    native_service.enroll_fresh(lodge.config)
    assert not native_service._fresh_path(lodge.config).exists()


def test_killed_capture_partials_are_discarded_only_by_exact_owned_name(lodge):
    pairs = lodge.config.data_root.parent / "pairs"
    pairs.mkdir(mode=0o700)
    names = migration._capture_members()
    assert len(names) == 4 and sum(name.endswith(".part") for name in names) == 2
    for name in names:  # what a SIGKILL during sealed_file leaves behind
        (pairs / name).write_bytes(b"partial ciphertext")
    unrelated = pairs / "operator-note"
    unrelated.write_bytes(b"kept")
    migration._discard_capture(pairs)
    assert sorted(pairs.iterdir()) == [unrelated]
    (pairs / names[-1]).symlink_to(unrelated)  # a member that is not a plain owned file is refused, not removed
    with pytest.raises(ValueError, match="capture member"):
        migration._discard_capture(pairs)
    assert (pairs / names[-1]).is_symlink() and unrelated.read_bytes() == b"kept"


@pytest.mark.parametrize("case", ("no-journal", "cursor-zero", "cursor-one", "staged-moved", "occupied"))
def test_recreated_empty_destination_is_cleared_only_before_the_first_move(lodge, monkeypatch, case):
    store, stage = lodge.config.workspaces, lodge.config.data_root.parent / "stage"
    staged = stage / "copy/workspaces"
    staged.mkdir(parents=True)
    journal = lodge.authority / "journal"
    if case != "no-journal":
        journal.write_text("{}")
    cursor = 1 if case == "cursor-one" else 0
    monkeypatch.setattr(migration, "_journal_path", lambda *_: journal)
    monkeypatch.setattr(migration, "_existing",
                        lambda *_: {"direction": "forward", "cursor": cursor})
    if case == "staged-moved":
        staged.rmdir()
    if case == "occupied":
        (store / "stray").mkdir()
        with pytest.raises(FileExistsError, match="unused protected workspace store"):
            migration._clear_destination(lodge.config, None, None, stage)
        assert (store / "stray").is_dir()
        return
    migration._clear_destination(lodge.config, None, None, stage)
    assert store.exists() == (case in ("cursor-one", "staged-moved"))  # tmpfiles' dir goes only at cursor 0


def test_host_preparation_and_setup_tail_run_inside_the_invocation_lock(lodge, monkeypatch):
    identity = _fake_chain(monkeypatch, lodge)
    order = []

    def holds(step):
        def run():
            with pytest.raises(BlockingIOError), data_lock(migration.WORK, exclusive=True):
                pytest.fail(f"{step} ran outside the invocation lock")
            order.append(step)
        return run

    loaded = migration.native_service_config.load
    monkeypatch.setattr(migration.native_service_config, "load", lambda: order.append("load") or loaded())
    assert migration.migrate(lodge.key, "age1synthetic", before=holds("prepare"), after=holds("setup")) == identity
    assert order == ["prepare", "load", "setup"]  # the config is read only after host preparation


def test_operator_stop_allows_an_unrelated_login_and_detects_open_storage(tmp_path):
    ordinary = tmp_path / "home/.woltspace/wolts"
    ordinary.mkdir(parents=True)
    login = ordinary.parents[1]
    proc = tmp_path / "proc"
    process = proc / "123"
    (process / "fd").mkdir(parents=True)
    (process / "status").write_text("Uid:\t1000\t1000\t1000\t1000\n")
    (process / "cwd").symlink_to(login)
    (process / "root").symlink_to("/")
    assert native_service._ordinary_is_stopped(1000, ordinary, proc=proc)
    opened = process / "fd/4"
    opened.symlink_to(f"{ordinary}/.space/lodge.db (deleted)")
    assert not native_service._ordinary_is_stopped(1000, ordinary, proc=proc)
    assert native_service._ordinary_is_stopped(1001, ordinary, proc=proc)
    opened.unlink()
    (process / "cwd").unlink()
    (process / "cwd").symlink_to(ordinary)
    assert not native_service._ordinary_is_stopped(1000, ordinary, proc=proc)


def test_operator_source_lease_rejects_replacement_and_holds_the_original(tmp_path, monkeypatch):
    original = tmp_path / "wolts"
    original.mkdir(mode=0o700)
    owner = migration.native_service_config.Account(os.getuid(), os.getgid())
    monkeypatch.setattr(native_service, "_ordinary_is_stopped", lambda *_: True)
    source = migration.OrdinarySource.observe(original, owner)
    with pytest.raises(ValueError, match="same stopped ordinary source"), source.lease():
        with pytest.raises(BlockingIOError), data_lock(original, exclusive=True):
            pytest.fail("a competing offline operation took the source lease")
        original.rename(tmp_path / "retained")
        original.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="same stopped ordinary source"), source.lease():
        pytest.fail("the replacement acquired the original source lease")


def test_full_stopped_archive_keeps_binary_and_unopted_database(tmp_path):
    import io
    import sqlite3
    import tarfile
    from contextlib import closing

    source = tmp_path / "wolts"
    wolt = source / "alpha"
    wolt.mkdir(parents=True)
    binary = b"\0\xff\xda" * 33
    (wolt / "media.bin").write_bytes(binary)
    db = wolt / "unopted.sqlite"
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("CREATE TABLE items (id INTEGER)")
        conn.execute("INSERT INTO items VALUES (42)")
    (source / "alias").symlink_to("alpha")
    payload = io.BytesIO()
    migration.protected_backup._write_full_ordinary_backup(source, "synthetic", payload)
    payload.seek(0)
    with tarfile.open(fileobj=payload, mode="r:gz") as archive:
        assert archive.extractfile("wolts/alpha/media.bin").read() == binary
        assert archive.extractfile("wolts/alpha/unopted.sqlite").read() == db.read_bytes()
        assert archive.getmember("wolts/alias").linkname == "alpha"
        manifest = json.load(archive.extractfile(migration.backup.MANIFEST_NAME))
        assert manifest["entries"] == 4


def test_home_rollout_preflight_failure_leaves_the_ordinary_start_unfenced(lodge, monkeypatch):
    root = lodge.config.data_root.parent / "human"
    root.mkdir(mode=0o700)
    account = migration.native_service_config.Account(os.getuid(), os.getgid())
    source = migration.OrdinarySource.observe(root, account)
    migration._private_directory(migration.WORK)
    monkeypatch.setattr(native_service, "_ordinary_is_stopped", lambda *_: True)
    monkeypatch.setattr(migration, "_preview", lambda *_a, **_kw: ({"alpha": KNOWN}, None))

    def missing(*_):
        with pytest.raises(BlockingIOError), data_lock(root, exclusive=False):
            pytest.fail("rollout preflight ran outside the stopped source lease")
        raise ValueError("saved rollout unavailable")

    monkeypatch.setattr(migration.native_history, "capture", missing)
    with pytest.raises(ValueError, match="saved rollout unavailable"):
        migration._begin(lodge.config, migration._paths(lodge.config), source=source, mounts=set())
    assert not lodge.sealed
    assert _record(lodge) is None


def test_abort_before_intent_reopens_only_the_untouched_home(lodge, monkeypatch):
    root = lodge.config.data_root.parent / "human"
    root.mkdir(mode=0o700)
    (root / "note").write_bytes(b"keep original")
    lodge.config.logical_prefix = root
    lodge.config.operator = migration.native_service_config.Account(os.getuid(), os.getgid())
    lodge.sealed.update((root, lodge.config.managed_prefix))
    monkeypatch.setattr(migration, "_stopped", lambda *_: True)
    monkeypatch.setattr(native_service, "_ordinary_is_stopped", lambda *_: True)
    monkeypatch.setattr(native_service.native_start_guard, "unseal", lodge.sealed.remove)
    assert migration.abort_home(lodge.config, None) is None
    assert lodge.sealed == {lodge.config.managed_prefix}
    assert (root / "note").read_bytes() == b"keep original"


@pytest.mark.parametrize("layout", ("shared", "per-wolt", "wrong-cwd", "duplicate", "symlink"))
def test_box_history_preflight_and_protected_selection(lodge, monkeypatch, tmp_path, layout):
    import hashlib
    import shutil
    import sqlite3
    import subprocess
    import sys
    from contextlib import closing

    history = migration.native_history
    protected = migration.protected_backup
    config = lodge.config
    config.box = True
    config.logical_prefix = None
    config.worker = config.node
    monkeypatch.delenv(migration.backup.AGE_RECIPIENT_ENV, raising=False)
    root = os.getuid(), os.getgid()
    active = config.managed_prefix
    cwd = active / "alpha/project"
    cwd.mkdir()
    claude_bind = tmp_path / "claude-bind"
    claude_bind.mkdir()
    monkeypatch.setattr(history, "BOX_CLAUDE", claude_bind)
    monkeypatch.setattr(protected, "_role_owners", lambda _: {"service": root, "worker": root})

    def child(code, args, identity, *, stdin, stdout):
        assert identity == root
        subprocess.run([sys.executable, "-c", code, *map(str, args)], stdin=stdin, stdout=stdout, check=True)

    monkeypatch.setattr(protected, "_native_normal_child", child)
    codex_id, claude_id = ("11223344-5566-7788-99aa-bbccddeeff00", "11223344-5566-7788-99aa-bbccddeeff01")
    codex_path = f"2026/01/01/rollout-test-{codex_id}.jsonl"
    claude_path = history.claude_member(cwd, claude_id)
    codex = active / ("alpha/.codex" if layout == "per-wolt" else ".codex") / "sessions" / codex_path
    claude = (active / "alpha/.claude" if layout == "per-wolt" else claude_bind) / "projects" / claude_path
    codex.parent.mkdir(parents=True)
    claude.parent.mkdir(parents=True)
    codex.write_text(json.dumps({"type": "session_meta", "payload": {"id": codex_id, "cwd": str(cwd)}}) + "\n")
    claude.write_text(json.dumps({"sessionId": claude_id, "cwd": str(cwd.parent if layout == "wrong-cwd" else cwd)})
                      + "\n")
    if layout == "duplicate":
        other = active / "alpha/.claude/projects" / claude_path
        other.parent.mkdir(parents=True)
        other.write_bytes(claude.read_bytes())
    elif layout == "symlink":
        other = claude.with_suffix(".old")
        claude.rename(other)
        claude.symlink_to(other)
    with closing(sqlite3.connect(active / migration.backup.LODGE_DB)) as conn, conn:
        conn.execute("CREATE TABLE sessions (wolt, harness, harness_session_id TEXT UNIQUE, record)")
        conn.executemany("INSERT INTO sessions VALUES (?, ?, ?, ?)", [
            ("alpha", "codex", codex_id, json.dumps({"dir": str(cwd)})),
            ("alpha", "claude", claude_id, json.dumps({"target": {"canonical_workdir": str(cwd)}})),
            ("unselected", "claude", "unavailable", "{}"),
        ])

    _fake_chain(monkeypatch, lodge, fail_at="capture")
    selected = {"alpha": KNOWN}
    (active / "beta/wolt/wolt.json").unlink()

    def inventory(_policy, _folders, path, names, *_args, **_kwargs):
        assert path == active and names == ("alpha",)
        return {"sha256": "3" * 64,
                "roots": [{"name": "alpha", "principal": KNOWN, "collisions": [], "unsupported": []}]}, None

    monkeypatch.setattr(protected, "_preview_inventory", inventory)
    if layout in ("wrong-cwd", "duplicate", "symlink"):
        with pytest.raises(subprocess.CalledProcessError):
            migration.migrate(lodge.key, "age1synthetic")
        assert active not in lodge.sealed
        assert _record(lodge) is None
        return

    stage = tmp_path / "stage"
    config.workspaces = stage / "copy/workspaces"
    workspace = config.workspaces / KNOWN / "w"
    workspace.mkdir(parents=True, mode=0o700)
    workspace.parent.chmod(0o700)
    config.workspaces.chmod(0o700)
    for name, state_file in ((".codex", "auth.json"), (".claude", ".credentials.json")):
        local = active / "alpha" / name
        local.mkdir(exist_ok=True)
        (local / state_file).write_text("synthetic unrelated state")
        shutil.copytree(local, workspace / name)
    receipt = stage / "verified.json"
    source_rows = protected._write_workspace_members(
        migration._DigestOnly(), workspace.parent.parent, [KNOWN], roles=protected._role_owners(config))
    migration._write(receipt, {"selection": selected, "workspaces": source_rows})
    monkeypatch.setattr(migration, "_stage", lambda *_: stage)
    monkeypatch.setattr(migration, "_clear_destination", lambda *_: None)

    with pytest.raises(OSError, match="interrupted at capture"):
        migration.migrate(lodge.key, "age1synthetic")
    assert active in lodge.sealed and _record(lodge) is None
    vault = migration.WORK / "history-preflight"
    preflight = (vault / "complete.json").stat()
    initial = claude.read_bytes()
    assert migration.migrate(lodge.key, "age1synthetic") == _record(lodge).identity
    assert (vault / "complete.json").stat().st_ino == preflight.st_ino
    history.prepare(lodge.authority, config, stage, vault)
    rows = history.bindings(lodge.authority, config)
    location = "wolt" if layout == "per-wolt" else "home"
    assert {key: row["location"] for key, row in rows.items()} == {codex_id: location, claude_id: location}
    assert rows[claude_id]["sha256"] == hashlib.sha256(initial).hexdigest()
    assert migration._read(receipt)["source_workspaces"] == source_rows
    assert not (workspace / ".codex").exists() and not (workspace / ".claude").exists()
    assert (active / "alpha/.codex/auth.json").read_text() == "synthetic unrelated state"
    assert (active / "alpha/.claude/.credentials.json").read_text() == "synthetic unrelated state"
    assert history.lookup(lodge.authority, config, KNOWN, codex_id, "alpha", cwd) == (
        cwd.parent / history.HISTORY / codex_id / "sessions")
    assert history.lookup(lodge.authority, config, KNOWN, claude_id, "alpha", cwd, engine="claude") == (
        cwd.parent / history.HISTORY / claude_id / "projects" / claude_path)
    with pytest.raises(ValueError, match="binding differs"):
        history.lookup(lodge.authority, config, KNOWN, claude_id, "alpha", cwd)
    with pytest.raises(ValueError, match="binding differs"):
        history.lookup(lodge.authority, config, KNOWN, claude_id, "alpha", cwd.parent, engine="claude")
    staged = workspace / history.HISTORY / claude_id / "projects" / claude_path
    staged.write_bytes(initial + b'{"type":"synthetic continuation"}\n')
    assert history.lookup(lodge.authority, config, KNOWN, claude_id, "alpha", cwd, engine="claude")
    staged.write_bytes(initial.replace(b"sessionId", b"sessionID"))
    with pytest.raises(ValueError, match="prefix differs"):
        history.lookup(lodge.authority, config, KNOWN, claude_id, "alpha", cwd, engine="claude")


@pytest.mark.parametrize("shape", ("absolute", "relative", "chain", "hard", "runtime", "outside"))
def test_box_migration_refuses_unsupported_link_before_intent(lodge, monkeypatch, shape):

    # Use a real stopped registry. A refusal here must precede history capture and fencing.
    import sqlite3

    from woltspace import dummy_broker

    config = lodge.config
    config.box = True
    claude = lodge.authority.parent / "claude-bind"
    claude.mkdir()
    monkeypatch.setattr(migration.native_history, "BOX_CLAUDE", claude)
    active = config.managed_prefix
    policy, folders = (active.parent.parent / name for name in ("policy", "folders"))
    for path in (policy, folders):
        path.mkdir(mode=0o700)
    registry = policy / migration.protected_backup.REGISTRY
    with sqlite3.connect(registry) as db:
        db.executescript(dummy_broker.SCHEMA)
    registry.chmod(0o600)
    monkeypatch.setattr(dummy_broker, "POLICY_DIR", policy)
    monkeypatch.setattr(migration.broker_startup, "FOLDERS", folders)
    target = active / "beta/private"
    target.touch()
    link = active / "alpha/dev/link"
    link.parent.mkdir()
    if shape == "absolute":
        link.symlink_to(target)
    elif shape == "relative":
        link.symlink_to("../../beta/private")
    elif shape == "chain":
        (link.parent / "other").symlink_to(target)
        link.symlink_to("other")
    elif shape == "hard":
        os.link(target, link)
    elif shape == "outside":
        target = lodge.authority.parent / "outside-control"
        target.write_bytes(b"outside witness")
        link.symlink_to(target)
    else:
        link = active / "alpha/.codex/tmp/arg0/codex-arg0abc/apply_patch"
        link.parent.mkdir(parents=True)
        link.symlink_to(target)
    with pytest.raises(ValueError) as failure:
        migration.migrate(lodge.key, "age1synthetic")
    assert str(failure.value) == f"unsupported Box link at {link.relative_to(active)}"
    assert _record(lodge) is None and not lodge.sealed
    assert not (migration.WORK / "history-preflight/complete.json").exists()
    if shape == "outside":
        assert target.read_bytes() == b"outside witness" and link.is_symlink()


@pytest.mark.parametrize(("path", "content", "reason"), [
    ("alpha/.git", b"gitdir: elsewhere\n", "configured"),
    ("alpha/sub/.git/objects/info/alternates", b"elsewhere\n", "configured"),
    ("alpha/.git/config", b"[core]\nhooksPath = hooks\n", "configured"),
    ("alpha/.cache/oversize", b"x" * 24, "size"),
])
def test_box_undo_preflight_refuses_without_migration_writes(lodge, monkeypatch, path, content, reason):
    from woltspace import native_conversion

    lodge.config.box = True
    active = lodge.config.managed_prefix
    claude = lodge.authority.parent / "claude-bind"
    claude.mkdir()
    monkeypatch.setattr(migration.native_history, "BOX_CLAUDE", claude)
    if reason == "size":
        monkeypatch.setattr(native_conversion, "MAX_CONTROL_BYTES", 16)
    member = active / path
    member.parent.mkdir(parents=True, exist_ok=True)
    member.write_bytes(content)
    with pytest.raises(ValueError, match=rf"{re.escape(path)}.*{reason}"):
        migration.migrate(lodge.key, "age1synthetic")
    assert not migration.WORK.exists()
    assert not lodge.calls and not lodge.sealed and _record(lodge) is None
    assert member.read_bytes() == content


LODGE = "a" * 32
IDENTITY = migration.RecoveryIdentity(LODGE, 1, "recovery", "a" * 64, "b" * 64, ("p-" + "c" * 32,))
EARLIER = replace(IDENTITY, generation=0, pair="before-import", migrated=())
ADMIT = migration.Admission


@pytest.fixture
def admission_lodge(tmp_path, monkeypatch):
    authority, data = tmp_path / "authority", tmp_path / "data"
    authority.mkdir(mode=0o700)
    data.mkdir(mode=0o700)
    active = data / "nested"
    active.mkdir()
    monkeypatch.setattr(migration, "ROOT_UID", os.geteuid())
    monkeypatch.setattr(protected_backup, "ROOT", (os.geteuid(), os.getegid()))
    monkeypatch.setattr(broker_startup, "protected", lambda path: path.resolve(strict=True))
    return authority, data, active


def decide(admission_lodge, observed=None, *, enrolled=True, isolated=True):
    authority, data, active = admission_lodge
    with migration.startup_admission(authority, data, LODGE, enrolled=enrolled, isolated=isolated,
                                 observe_storage=lambda: observed, wolts_dir=active) as decision:
        return decision


def transition(admission_lodge, state, identity=IDENTITY, verify=lambda: True):
    authority, data, active = admission_lodge
    earlier = EARLIER if state == "preparing" else None
    migration.record_transition(authority, data, identity, state, verify, earlier=earlier, wolts_dir=active,
                            observe_storage=(lambda: identity) if state == "committed" else None)


def test_absent_legacy_and_required_enrollment_are_distinct(admission_lodge):
    authority, _, _ = admission_lodge
    for flag in (False, True):
        assert decide(admission_lodge, enrolled=False, isolated=flag) is ADMIT.LEGACY
        assert decide(admission_lodge, isolated=flag) is ADMIT.UNAVAILABLE
    authority.rmdir()
    assert decide(admission_lodge, enrolled=False) is ADMIT.LEGACY
    assert decide(admission_lodge) is ADMIT.UNAVAILABLE
    assert decide(admission_lodge, IDENTITY, enrolled=False) is ADMIT.UNAVAILABLE


def test_stopped_intent_restart_commit_and_both_startup_modes(admission_lodge):
    authority, _, _ = admission_lodge
    transition(admission_lodge, "preparing")
    path = authority / f"{LODGE}.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text())["state"] == "preparing"
    inode = path.stat().st_ino
    transition(admission_lodge, "preparing")
    assert path.stat().st_ino == inode
    for flag in (False, True):
        assert decide(admission_lodge, isolated=flag) is ADMIT.PREPARING
        assert decide(admission_lodge, IDENTITY, isolated=flag) is ADMIT.PREPARING
    with pytest.raises(ValueError, match="matching intent"):
        transition(admission_lodge, "committed", replace(IDENTITY, protected_sha256="d" * 64))
    transition(admission_lodge, "committed")
    transition(admission_lodge, "committed")
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED
    assert decide(admission_lodge, IDENTITY, isolated=False) is ADMIT.FLAG_OFF
    assert not ADMIT.FLAG_OFF.allowed and ADMIT.COMMITTED.allowed
    assert decide(admission_lodge, IDENTITY, enrolled=False) is ADMIT.UNAVAILABLE
    for mismatch in (None, replace(IDENTITY, generation=2), replace(IDENTITY, pair="other"),
                     replace(IDENTITY, normal_sha256="d" * 64), replace(IDENTITY, lodge="d" * 32)):
        assert decide(admission_lodge, mismatch) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="conflicting"):
        transition(admission_lodge, "preparing", replace(IDENTITY, generation=3))
    with pytest.raises(ValueError, match="conflicting"):
        transition(admission_lodge, "preparing", replace(IDENTITY, generation=2, migrated=("p-" + "d" * 32,)))


def test_verifier_precedes_any_write_and_admission_holds_both_leases(admission_lodge):
    authority, data, active = admission_lodge

    def refuses():
        for root in (data, active):
            with pytest.raises(BlockingIOError), data_lock(root, exclusive=False):
                pytest.fail("stopped verifier did not hold the lease")
        raise RuntimeError("not stopped")

    with pytest.raises(RuntimeError, match="not stopped"):
        transition(admission_lodge, "preparing", verify=refuses)
    for no_proof in (False, None):
        with pytest.raises(ValueError, match="requires a stopped lodge"):
            transition(admission_lodge, "preparing", verify=lambda no_proof=no_proof: no_proof)
    assert not list(authority.iterdir())
    with data_lock(data, exclusive=False), pytest.raises(BlockingIOError):
        transition(admission_lodge, "preparing", verify=lambda: pytest.fail("active writer got to verifier"))

    with migration.startup_admission(authority, data, LODGE, enrolled=False, isolated=False,
                                 observe_storage=lambda: None, wolts_dir=active) as decision:
        assert decision is ADMIT.LEGACY
        for root in (data, active):
            with pytest.raises(BlockingIOError), data_lock(root, exclusive=True):
                pytest.fail("admission released a lease before startup")
    transition(admission_lodge, "preparing")


def test_interrupted_publication_retries_without_partial_authority(admission_lodge, monkeypatch):
    authority, _, _ = admission_lodge
    record = authority / f"{LODGE}.json"
    rename = os.replace

    def before(*args, **kwargs):
        raise OSError("interrupted before rename")

    with monkeypatch.context() as interruption:
        interruption.setattr(os, "replace", before)
        with pytest.raises(OSError, match="interrupted"):
            transition(admission_lodge, "preparing")
    assert not list(authority.iterdir()) and decide(admission_lodge) is ADMIT.UNAVAILABLE
    transition(admission_lodge, "preparing")

    def after(*args, **kwargs):
        rename(*args, **kwargs)
        raise OSError("interrupted after rename")

    with monkeypatch.context() as interruption:
        interruption.setattr(os, "replace", after)
        with pytest.raises(OSError, match="interrupted"):
            transition(admission_lodge, "committed")
    assert set(authority.iterdir()) == {record}
    assert decide(admission_lodge) is ADMIT.UNAVAILABLE
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED
    transition(admission_lodge, "committed")
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED


def test_corrupt_or_symlinked_record_fails_closed_and_is_untouched(admission_lodge):
    authority, _, _ = admission_lodge
    path = authority / f"{LODGE}.json"
    path.write_bytes(b'{"state":"preparing","state":"committed","identity":{}}')
    path.chmod(0o600)
    assert decide(admission_lodge, IDENTITY) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError):
        transition(admission_lodge, "preparing")
    path.unlink()
    outside = authority.parent / "other"
    outside.write_bytes(b"unchanged")
    path.symlink_to(outside)
    assert decide(admission_lodge, IDENTITY) is ADMIT.UNAVAILABLE
    assert outside.read_bytes() == b"unchanged"


def test_lodge_tree_is_never_an_authority(admission_lodge):
    _, data, active = admission_lodge
    fake = data / "fake-authority"
    fake.mkdir(mode=0o700)
    refused = (fake, data, active)
    assert decide(refused, enrolled=False) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="outside"):
        transition(refused, "preparing")
    assert not list(fake.iterdir())


def test_missing_active_root_cannot_admit_committed_storage(admission_lodge):
    _, _, active = admission_lodge
    transition(admission_lodge, "preparing")
    transition(admission_lodge, "committed")
    active.rmdir()
    for flag in (True, False):
        assert decide(admission_lodge, IDENTITY, isolated=flag) is ADMIT.UNAVAILABLE


def recover(admission_lodge, identity, operation, observed, *, stopped=lambda: True):
    authority, data, active = admission_lodge
    migration.recover_transition(authority, data, identity, operation, stopped, lambda: observed,
                             wolts_dir=active)


def test_initial_abort_reopens_only_verified_ordinary_storage_and_preserves_history(admission_lodge):
    authority, data, active = admission_lodge
    with pytest.raises(ValueError, match="earlier migration identity"):
        migration.record_transition(authority, data, IDENTITY, "preparing", lambda: True, wolts_dir=active)
    earlier = EARLIER
    migration.record_transition(authority, data, IDENTITY, "preparing", lambda: True, earlier=earlier, wolts_dir=active)
    with pytest.raises(ValueError, match="storage does not match"):
        recover(admission_lodge, IDENTITY, "abort", None)
    with pytest.raises(ValueError, match="requires a stopped lodge"):
        recover(admission_lodge, IDENTITY, "abort", earlier, stopped=lambda: False)
    assert decide(admission_lodge) is ADMIT.PREPARING
    recover(admission_lodge, IDENTITY, "abort", earlier)
    recover(admission_lodge, IDENTITY, "abort", earlier)
    for flag in (True, False):
        assert decide(admission_lodge, earlier, isolated=flag) is ADMIT.ORDINARY_RECOVERY
        assert ADMIT.ORDINARY_RECOVERY.allowed
        assert decide(admission_lodge, isolated=flag) is ADMIT.UNAVAILABLE
        assert decide(admission_lodge, replace(earlier, protected_sha256="d" * 64), isolated=flag) is ADMIT.UNAVAILABLE
        assert decide(admission_lodge, earlier, enrolled=False, isolated=flag) is ADMIT.UNAVAILABLE
    assert json.loads((authority / f"{LODGE}.json").read_text())["state"] == migration.FIRST_ABORT
    with pytest.raises(ValueError, match="conflicting"):
        transition(admission_lodge, "preparing", IDENTITY)


def test_authority_directory_must_be_root_private(admission_lodge):
    authority, _, _ = admission_lodge
    transition(admission_lodge, "preparing")
    transition(admission_lodge, "committed")
    authority.chmod(0o750)
    assert decide(admission_lodge, IDENTITY) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="unsafe migration authority directory"):
        transition(admission_lodge, "committed")


def test_record_must_be_root_owned_mode_0600_and_single_link(admission_lodge, monkeypatch):
    import stat
    from types import SimpleNamespace

    authority, _, _ = admission_lodge
    transition(admission_lodge, "preparing")
    transition(admission_lodge, "committed")
    path = authority / f"{LODGE}.json"
    path.chmod(0o640)
    assert decide(admission_lodge, IDENTITY) is ADMIT.UNAVAILABLE
    path.chmod(0o600)
    alias = authority / "alias"
    alias.hardlink_to(path)
    assert decide(admission_lodge, IDENTITY) is ADMIT.UNAVAILABLE
    alias.unlink()
    inode, fstat = path.stat().st_ino, os.fstat
    for field in ("st_uid", "st_gid"):
        def foreign_owner(fd, field=field):
            info = fstat(fd)
            if info.st_ino != inode or not stat.S_ISREG(info.st_mode):
                return info
            fields = {name: getattr(info, name) for name in ("st_mode", "st_uid", "st_gid", "st_nlink")}
            fields[field] += 1
            return SimpleNamespace(**fields)

        with monkeypatch.context() as fake:
            fake.setattr(os, "fstat", foreign_owner)
            assert decide(admission_lodge, IDENTITY) is ADMIT.UNAVAILABLE
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED


def test_first_intent_requires_exact_unprotected_earlier_generation(admission_lodge):
    authority, data, active = admission_lodge
    for earlier in (None, replace(EARLIER, generation=1), replace(EARLIER, migrated=IDENTITY.migrated)):
        with pytest.raises(ValueError, match="earlier migration identity"):
            migration.record_transition(authority, data, IDENTITY, "preparing", lambda: True,
                                    earlier=earlier, wolts_dir=active)
    transition(admission_lodge, "preparing")
    with pytest.raises(ValueError, match="conflicting"):
        migration.record_transition(authority, data, IDENTITY, "preparing", lambda: True,
                                earlier=replace(EARLIER, normal_sha256="e" * 64), wolts_dir=active)
    with pytest.raises(ValueError, match="storage does not match"):
        recover(admission_lodge, IDENTITY, "abort", replace(EARLIER, protected_sha256="e" * 64))
    assert decide(admission_lodge) is ADMIT.PREPARING


def test_commit_requires_exact_installed_witness_inside_the_exclusive_lease(admission_lodge):
    authority, data, active = admission_lodge
    transition(admission_lodge, "preparing")
    for observation in (None, lambda: replace(IDENTITY, normal_sha256="e" * 64), lambda: True):
        with pytest.raises(ValueError, match="storage does not match its intent"):
            migration.record_transition(authority, data, IDENTITY, "committed", lambda: True,
                                    observe_storage=observation, wolts_dir=active)
        assert decide(admission_lodge, IDENTITY) is ADMIT.PREPARING

    def verified():
        for path in (data, active):
            with pytest.raises(BlockingIOError), data_lock(path, exclusive=False):
                pytest.fail("commit witness was checked outside its lease")
        return IDENTITY

    migration.record_transition(authority, data, IDENTITY, "committed", lambda: True,
                            observe_storage=verified, wolts_dir=active)
    migration.record_transition(authority, data, IDENTITY, "committed", lambda: True,
                            observe_storage=verified, wolts_dir=active)
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED


def test_conversion_preflight_refusal_leaves_protected_admission_open(admission_lodge):
    authority, data, active = admission_lodge
    transition(admission_lodge, "preparing")
    transition(admission_lodge, "committed")

    def conflict():
        with pytest.raises(BlockingIOError), data_lock(active, exclusive=False):
            pytest.fail("conversion preflight ran outside the stopped lease")
        raise ValueError("changed original")

    with pytest.raises(ValueError, match="changed original"), migration.ordinary_conversion(
        authority, data, IDENTITY, lambda: True, lambda: IDENTITY, wolts_dir=active,
        authorize=conflict, finish=lambda: False,
    ):
        pytest.fail("conversion advanced despite a source conflict")
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED


@pytest.mark.parametrize("conflict", ("extra", "missing", "per-wolt", "alias"))
def test_protected_custody_conflict_preserves_startup_admission(admission_lodge, tmp_path, conflict):
    import hashlib
    from pathlib import Path
    from types import SimpleNamespace

    from woltspace import native_conversion, native_history

    authority, data, active = admission_lodge
    transition(admission_lodge, "preparing")
    transition(admission_lodge, "committed")
    store = tmp_path / "store"
    principal, = IDENTITY.migrated
    thread = "11223344-5566-7788-99aa-bbccddeeff00"
    relative = Path(f"2026/01/01/rollout-test-{thread}.jsonl")
    workspace = store / principal / "w"
    sessions = workspace / native_history.HISTORY / thread / "sessions"
    continuation = sessions / relative
    original = workspace / ".codex/sessions" / relative
    for file in (original, continuation):
        file.parent.mkdir(parents=True)
        file.write_bytes(b"original")
    saved = {thread: {"principal": principal, "path": str(relative), "location": "wolt",
                      "length": 8, "sha256": hashlib.sha256(b"original").hexdigest()}}
    config = SimpleNamespace(managed_prefix=active, workspaces=store,
                             worker=SimpleNamespace(uid=os.getuid(), gid=os.getgid()))
    aliases = {"alias": "alpha/project"}
    native_conversion._check_protected_custody(config, saved, aliases)
    if conflict == "extra":
        (sessions / "untracked").touch()
    elif conflict == "missing":
        continuation.unlink()
    elif conflict == "per-wolt":
        original.write_bytes(b"modified")
    else:
        (active / "alias").symlink_to("missing")
    with pytest.raises(native_conversion.ConversionConflict), migration.ordinary_conversion(
        authority, data, IDENTITY, lambda: True, lambda: IDENTITY, wolts_dir=active,
        authorize=lambda: native_conversion._check_protected_custody(config, saved, aliases),
        finish=lambda: False,
    ):
        pytest.fail("conversion advanced despite a protected custody conflict")
    assert decide(admission_lodge, IDENTITY) is ADMIT.COMMITTED
    assert decide(admission_lodge, IDENTITY, isolated=False) is ADMIT.FLAG_OFF


@pytest.mark.parametrize("fault", ("capture", "receipt", "shared", "control"))
def test_home_conversion_preflight_leaves_protected_committed(admission_lodge, tmp_path, monkeypatch, fault):
    import hashlib
    import io
    import subprocess
    import sys
    import tarfile
    from contextlib import contextmanager
    from types import SimpleNamespace

    from woltspace import backup, native_migration
    from woltspace import native_conversion as convert

    authority, data, active = admission_lodge
    source = tmp_path / "home"
    work = tmp_path / "conversion"
    store = tmp_path / "store"
    policy = tmp_path / "policy"
    folders = tmp_path / "folders"
    for root in (source, work, store, policy, folders):
        root.mkdir(mode=0o700)
    account = SimpleNamespace(uid=os.getuid(), gid=os.getgid())
    config = SimpleNamespace(logical_prefix=source, lodge_id=LODGE, managed_prefix=active,
                             data_root=data, operator=account, workspaces=store)
    original = {"path": str(source)}
    monkeypatch.setattr(convert.migration, "_stopped", lambda _: True)
    monkeypatch.setattr(convert.migration.OrdinarySource, "observe", lambda path, _operator: path)
    monkeypatch.setattr(convert.migration, "_source_witness", lambda path: {"path": str(path)})
    monkeypatch.setattr(convert.native_service, "_ordinary_is_stopped", lambda *_: True)
    monkeypatch.setattr(convert.native_history, "bindings", lambda *_: {})
    monkeypatch.setattr(convert.native_history, "check_original", lambda *_: None)
    monkeypatch.setattr(convert, "_check_protected_custody", lambda *_: None)
    migration_work = tmp_path / "migration"
    old_normal = migration_work / "pairs" / backup.archive_name(IDENTITY.pair, encrypted=True)
    old_normal.parent.mkdir(parents=True)
    with tarfile.open(old_normal, "w:gz") as tar:
        manifest = b'{"source":"/fixture","entries":0}'
        member = tarfile.TarInfo(backup.MANIFEST_NAME)
        member.size = len(manifest)
        tar.addfile(member, io.BytesIO(manifest))
    private = work / "protected"
    with tarfile.open(private, "w:gz") as tar:
        member = tarfile.TarInfo(f"workspaces/{IDENTITY.migrated[0]}/w")
        member.type, member.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(member)
    identity = replace(IDENTITY, normal_sha256=hashlib.sha256(old_normal.read_bytes()).hexdigest())
    transition(admission_lodge, "preparing", identity)
    transition(admission_lodge, "committed", identity)
    monkeypatch.setattr(convert.migration, "observe_installed", lambda *_: identity)
    complete = data / convert.migration.ORDINARY_STAGE / "complete.json"
    complete.parent.mkdir()
    convert.migration._write(complete, {"aliases": {}})
    monkeypatch.setattr(convert.migration, "WORK", migration_work)
    monkeypatch.setattr(protected_backup, "_native_decrypted", lambda path, _: path.open("rb"))
    monkeypatch.setattr(convert.dummy_broker, "POLICY_DIR", policy)
    monkeypatch.setattr(convert.broker_startup, "FOLDERS", folders)

    def capture(*_, fresh):
        assert fresh
        for root in (data, active, source, store, policy, folders):
            with pytest.raises(BlockingIOError), data_lock(root, exclusive=False):
                pytest.fail("capture ran outside its stopped lease")
        if fault == "capture":
            raise ValueError("unsupported hard link")
        return old_normal, private, identity.normal_sha256

    @contextmanager
    def verified(*_):
        yield old_normal, {identity.migrated[0]: "alpha"} if fault == "control" else {}

    receipt = migration_work / "stage" / native_migration.STAGE / "verified.json"
    receipt.parent.mkdir(parents=True)
    evidence = {"pair": identity.pair, "normal_sha256": identity.normal_sha256,
                "protected_sha256": identity.protected_sha256, "selection": {"alpha": identity.migrated[0]},
                "workspaces": []}
    original_archive = old_normal.read_bytes()
    if fault == "shared":
        convert.migration._write(receipt, evidence)
        old_normal.write_bytes(b"changed archive")

    if fault == "control":
        config_file = source / "alpha/.git/config"
        config_file.parent.mkdir(parents=True)
        config_file.write_bytes(b"[core]\n\thooksPath = custom\n")
        evidence["workspaces"] = [
            {"path": f"workspaces/{identity.migrated[0]}/w/.git", "type": "directory", "mode": 0o755},
            {"path": f"workspaces/{identity.migrated[0]}/w/.git/config", "type": "file", "mode": 0o644,
             "sha256": hashlib.sha256(config_file.read_bytes()).hexdigest()},
        ]
        convert.migration._write(receipt, evidence)

        def operator(_config, code, *args, stdin=subprocess.DEVNULL, pass_fds=()):
            subprocess.run([sys.executable, "-c", code, *map(str, args)],
                           stdin=stdin, pass_fds=pass_fds, stderr=subprocess.PIPE, check=True)

        monkeypatch.setattr(convert, "_operator", operator)

    def stage(_config, _work, _identity, _pair, _key, incoming, _saved, controls):
        assert controls.wolts == {identity.migrated[0]: "alpha"}
        (incoming / backup.ARCHIVE_ROOT).mkdir(parents=True)
        for name in ("quarantine.tar", "quarantine.json"):
            (work / name).write_bytes(b"verified")

    def publish(_config, source, retained, incoming, *_):
        source.rename(retained)
        incoming.rename(source)

    monkeypatch.setattr(convert, "_pair", capture)
    monkeypatch.setattr(convert, "_verified_pair", verified)
    if fault != "control":
        monkeypatch.setattr(convert, "_stage", stage)
    monkeypatch.setattr(convert, "_publish", publish)
    monkeypatch.setattr(convert.native_history, "write_back", lambda *_, **__: None)

    record = authority / f"{LODGE}.json"
    before = record.read_bytes()
    error = {"capture": ValueError, "receipt": convert.ControlEvidenceMissing,
             "shared": convert.ControlEvidenceMissing, "control": subprocess.CalledProcessError}[fault]
    with pytest.raises(error) as refusal:
        convert._convert(config, authority, identity, work, b"identity", original=original)
    if fault == "control":
        assert isinstance(refusal.value, subprocess.CalledProcessError)
        assert b"control evidence is missing or does not verify: configured" in refusal.value.stderr
    assert record.read_bytes() == before
    assert decide(admission_lodge, identity) is ADMIT.COMMITTED
    if fault in ("receipt", "shared"):
        convert.migration._write(receipt, evidence)
        old_normal.write_bytes(original_archive)
        convert._convert(config, authority, identity, work, b"identity", original=original)
        assert json.loads(record.read_bytes())["state"] == migration.CONVERTED


def test_startup_witness_binds_installed_roots_and_allows_in_place_edits(tmp_path, monkeypatch):
    uid = os.getuid()
    actual_lstat = Path.lstat

    def same_service_group(path):
        info = actual_lstat(path)
        return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid, st_gid=uid,
                               st_dev=info.st_dev, st_ino=info.st_ino, st_nlink=info.st_nlink)
    principal = "p-" + "a" * 32
    identity = RecoveryIdentity("b" * 32, 1, "fixture", "c" * 64, "d" * 64, (principal,))
    authority, data, workspaces, policy = (tmp_path / name for name in ("authority", "data", "store", "policy"))
    prefix, stable = data / "wolts", workspaces / principal
    workspace, registry = stable / "w", policy / "registry.db"
    for directory in (authority, data, prefix, workspaces, stable, workspace, policy):
        directory.mkdir(mode=0o700)
    registry.write_text("initial registry")
    registry.chmod(0o600)
    monkeypatch.setattr(Path, "lstat", same_service_group)
    monkeypatch.setattr(migration.broker_startup, "protected", lambda _path: None)
    monkeypatch.setattr(migration.dummy_broker, "POLICY_DIR", policy)
    monkeypatch.setattr(migration.os, "geteuid", lambda: 0)
    monkeypatch.setattr(migration.native_service_config, "read_private_file", lambda path, _bound: path.read_bytes())
    monkeypatch.setattr(migration.native_systemd, "_publish", lambda path, raw, _mode: path.write_bytes(raw))
    fenced = set()
    monkeypatch.setattr(migration.native_start_guard, "required", fenced.__contains__)

    def record(_authority, root, selected, state, stopped, *, wolts_dir, observe_storage):
        assert root == data and selected == identity and state == "committed" and wolts_dir == prefix
        assert stopped()
        assert observe_storage() in (None, identity)

    monkeypatch.setattr(migration, "record_transition", record)
    account = SimpleNamespace(uid=uid, gid=uid)
    config = SimpleNamespace(lodge_id=identity.lodge, data_root=data, managed_prefix=prefix,
                             workspaces=workspaces, node=account, service=account, worker=account)
    migration.commit_installed(authority, config, identity, lambda: True, lambda: pytest.fail("unfenced commit"))
    assert not list(authority.iterdir())
    fenced.add(prefix)
    migration.commit_installed(authority, config, identity, lambda: True, lambda: None)
    assert not list(authority.iterdir())
    migration.commit_installed(authority, config, identity, lambda: True, lambda: identity)
    (workspace / "edit").write_text("retained local data")
    workspace.chmod(0o750)
    prefix.chmod(0o710)
    registry.write_text("ordinary in-place database changes")
    assert migration.observe_installed(authority, config, identity) == identity
    registry.rename(policy / "previous")
    registry.touch(mode=0o600)
    assert migration.observe_installed(authority, config, identity) is None


def test_home_start_fence_survives_failed_abort_until_verified_retry(tmp_path, monkeypatch):
    authority, data, ordinary, enrolled = (
        tmp_path / name for name in ("authority", "data", "ordinary", "enrolled")
    )
    prefix = data / "wolts"
    for path in (authority, data, prefix, ordinary, enrolled):
        path.mkdir(mode=0o700)
    note = ordinary / "note"
    note.write_bytes(b"retained operator data")
    current = RecoveryIdentity("b" * 32, 1, "fixture", "c" * 64, "d" * 64, ("p-" + "a" * 32,))
    earlier = replace(current, generation=0, pair="before-fixture", migrated=())
    operator = migration.native_service_config.Account(os.getuid(), os.getgid())
    config = SimpleNamespace(lodge_id=current.lodge, data_root=data, managed_prefix=prefix,
                             logical_prefix=ordinary, operator=operator)
    intent = authority / f"{current.lodge}.json"
    guard = migration.native_start_guard
    monkeypatch.setattr(migration, "ROOT_UID", os.getuid())
    monkeypatch.setattr(migration.os, "geteuid", lambda: 0)
    monkeypatch.setattr(migration.broker_startup, "protected", lambda path: path.resolve(strict=True))
    monkeypatch.setattr(native_service, "ADMISSION", authority)
    monkeypatch.setattr(native_service, "_ordinary_is_stopped", lambda *_: True)
    monkeypatch.setattr(migration, "_stopped", lambda _: True)
    monkeypatch.setattr(guard, "ENROLLED", enrolled)
    markers = (guard._marker(ordinary), guard._marker(prefix))

    # The disposable guard writes real markers as the test uid. Model root
    # ownership of those two inodes while checking the real start decision.
    actual_fstat = os.fstat

    def marker_stat(fd):
        info = actual_fstat(fd)
        if any(path.exists() and os.path.samestat(info, path.stat()) for path in markers):
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=info.st_nlink, st_uid=0, st_gid=0)
        return info

    monkeypatch.setattr(guard.os, "fstat", marker_stat)
    guard.seal(ordinary)
    seal = guard.seal

    def fence(path):
        assert path == prefix and not intent.exists()
        for directory in (data, prefix):
            with pytest.raises(BlockingIOError), data_lock(directory, exclusive=False):
                pytest.fail("start fence published outside the stopped lease")
        seal(path)

    monkeypatch.setattr(guard, "seal", fence)
    migration.prepare_import(authority, config, current, earlier, lambda: True)
    assert guard.required(prefix) and not guard.admit(ordinary, opt_in=False)
    with migration._host_directory(authority, exclusive=False) as fd:
        record = migration._read_record(fd, intent.name, current.lodge)
    assert record == migration.MigrationRecord("preparing", current, earlier)

    unexpected = prefix / "unexpected"
    unexpected.touch()
    before = intent.read_bytes()
    with pytest.raises(ValueError, match="recovery storage does not match"):
        migration.abort_home(config, record)
    assert intent.read_bytes() == before
    assert not guard.admit(ordinary, opt_in=False)
    assert unexpected.is_file() and note.read_bytes() == b"retained operator data"

    unexpected.unlink()
    assert migration.abort_home(config, record) == current
    with migration._host_directory(authority, exclusive=False) as fd:
        assert migration._read_record(fd, intent.name, current.lodge) == replace(record, state=migration.FIRST_ABORT)
    assert guard.admit(ordinary, opt_in=False)
    assert guard.required(prefix)
    assert note.read_bytes() == b"retained operator data"
