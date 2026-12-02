import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import backup, native_migration, native_history as history, protected_backup as protected


def test_staged_rollout_rebinds_and_operator_write_back_refuses_divergence(tmp_path, monkeypatch):
    owner = os.getuid(), os.getgid()
    pin = SimpleNamespace(uid=owner[0], gid=owner[1])
    home = tmp_path / "home"
    logical = home / ".woltspace/wolts"
    authority = tmp_path / "authority"
    stage = tmp_path / "stage"
    vault = tmp_path / "vault"
    vault.mkdir()
    ordinary = tmp_path / "node"
    principal = "p-" + "a" * 32
    thread = "11223344-5566-7788-99aa-bbccddeeff00"
    relative = Path(f"2026/01/01/rollout-test-{thread}.jsonl")
    legacy = home / ".codex/sessions" / relative
    legacy.parent.mkdir(parents=True)
    cwd = logical / "alpha/project"
    saved = {"type": "session_meta", "payload": {"cwd": str(cwd), "id": thread}}
    initial = json.dumps(saved).encode() + b"\n"
    legacy.write_bytes(initial)
    workspace = stage / "copy/workspaces" / principal / "w"
    workspace.mkdir(parents=True, mode=0o700)
    workspace.parent.chmod(0o700)
    workspace.parent.parent.chmod(0o700)
    authority.mkdir()
    db = ordinary / backup.LODGE_DB
    db.parent.mkdir(parents=True)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("CREATE TABLE sessions (wolt, harness, harness_session_id, record)")
        conn.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)", ("alpha", "codex", thread,
                                                                  json.dumps({"dir": str(cwd)})))

    def child(code, args, identity, *, stdin, stdout):
        assert identity == owner
        subprocess.run([sys.executable, "-c", code, *map(str, args)], stdin=stdin, stdout=stdout, check=True)

    monkeypatch.setattr(protected, "ROOT", owner)
    monkeypatch.setattr(protected, "_native_normal_child", child)
    monkeypatch.setattr(protected, "_role_owners", lambda _: {"service": owner, "worker": owner})
    receipt = stage / "verified.json"
    native_migration._write(receipt, {"selection": {"alpha": principal}, "workspaces": []})
    config = SimpleNamespace(cover=home, logical_prefix=logical, lodge_id="a" * 32, operator=pin, worker=pin,
                             workspaces=workspace.parent.parent)
    history.capture(config, ordinary, {"alpha": principal}, vault)
    history.prepare(authority, config, stage, vault)
    bindings = history.bindings(authority, config)
    history.check_original(config, bindings)
    assert native_migration._read(receipt)["source_workspaces"] == []
    logical_sessions = cwd.parent / history.HISTORY / thread / "sessions"
    assert history.lookup(authority, config, principal, thread, "alpha", cwd) == logical_sessions
    with pytest.raises(ValueError, match="binding differs"):
        history.lookup(authority, config, principal, thread, "alpha", cwd.parent)

    tree = tmp_path / "ordinary"
    tree.mkdir()
    custody = tree / "alpha"
    (workspace / history.HISTORY).rename(custody)
    continued = custody / thread / "sessions" / relative
    revision = initial + b'{"type":"synthetic continuation"}\n'
    continued.write_bytes(revision)
    legacy.write_bytes(initial + b"independent ordinary changes")
    with pytest.raises(subprocess.CalledProcessError):
        history.check_original(config, bindings)
    with pytest.raises(subprocess.CalledProcessError):
        history.write_back(config, bindings, tree)
    assert legacy.read_bytes() == initial + b"independent ordinary changes"
    legacy.write_bytes(initial)
    history.write_back(config, bindings, tree, verify_only=True)
    assert legacy.read_bytes() == initial
    history.write_back(config, bindings, tree)
    history.write_back(config, bindings, tree)
    assert legacy.read_bytes() == revision


@pytest.mark.parametrize("path", ("/tmp/rollout.jsonl", "../2026/01/01/rollout.jsonl",
                                  "2026/01/../rollout-missing.jsonl", "2026/01/01/rollout-other.jsonl"))
def test_root_rejects_untrusted_rollout_relative_path(path):
    with pytest.raises(ValueError, match="invalid rollout member"):
        history._relative_rollout(path, "11223344-5566-7788-99aa-bbccddeeff00")


def test_box_prepare_preserves_generated_bridge_without_importing_engine_state(tmp_path, monkeypatch):
    owner = os.getuid(), os.getgid()
    account = SimpleNamespace(uid=owner[0], gid=owner[1])
    monkeypatch.setattr(protected, "ROOT", owner)
    monkeypatch.setattr(protected, "_role_owners", lambda _: {"service": owner, "worker": owner})
    principal = "p-" + "b" * 32
    stage = tmp_path / "stage"
    store = stage / "copy/workspaces"
    workspace = store / principal / "w"
    skills = workspace / ".claude/skills"
    skills.mkdir(parents=True)
    (skills / "ordinary").write_bytes(b"ordinary skill")
    bridge = workspace / ".agents/skills"
    bridge.parent.mkdir()
    bridge.symlink_to("../.claude/skills")
    for path in (store, workspace.parent, workspace):
        path.chmod(0o700)

    authority, vault = tmp_path / "authority", tmp_path / "vault"
    authority.mkdir()
    vault.mkdir()
    selection = {"alpha": principal}
    config = SimpleNamespace(box=True, lodge_id="b" * 32, worker=account)
    rows = protected._write_workspace_members(native_migration._DigestOnly(), store, (principal,),
                                               roles=protected._role_owners(config))
    receipt = stage / "verified.json"
    native_migration._write(receipt, {"selection": selection, "workspaces": rows})
    native_migration._write(vault / "complete.json", {"selection": selection, "conversations": {}})

    history.prepare(authority, config, stage, vault)
    assert bridge.readlink() == Path("../.claude/skills")
    assert bridge.is_dir() and list(bridge.iterdir()) == []
    assert native_migration._read(receipt)["source_workspaces"] == rows
