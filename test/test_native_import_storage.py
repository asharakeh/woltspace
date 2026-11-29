import os
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import native_import_storage as storage
from woltspace import protected_backup
from woltspace.import_admission import RecoveryIdentity, recover_transition
from woltspace.lodge_storage import data_lock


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
    monkeypatch.setattr(storage.broker_startup, "protected", lambda _path: None)
    monkeypatch.setattr(storage.dummy_broker, "POLICY_DIR", policy)
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0)
    monkeypatch.setattr(storage.native_service_config, "read_private_file", lambda path, _bound: path.read_bytes())
    monkeypatch.setattr(storage.native_systemd, "_publish", lambda path, raw, _mode: path.write_bytes(raw))
    fenced = set()
    monkeypatch.setattr(storage.native_start_guard, "required", fenced.__contains__)

    def record(_authority, root, selected, state, stopped, *, wolts_dir, observe_storage):
        assert root == data and selected == identity and state == "committed" and wolts_dir == prefix
        assert stopped()
        assert observe_storage() in (None, identity)

    monkeypatch.setattr(storage, "record_transition", record)
    account = SimpleNamespace(uid=uid, gid=uid)
    config = SimpleNamespace(lodge_id=identity.lodge, data_root=data, managed_prefix=prefix,
                             workspaces=workspaces, node=account, service=account, worker=account)
    storage.commit_installed(authority, config, identity, lambda: True, lambda: pytest.fail("unfenced commit"))
    assert not list(authority.iterdir())
    fenced.add(prefix)
    storage.commit_installed(authority, config, identity, lambda: True, lambda: None)
    assert not list(authority.iterdir())
    storage.commit_installed(authority, config, identity, lambda: True, lambda: identity)
    (workspace / "edit").write_text("retained local data")
    workspace.chmod(0o750)
    prefix.chmod(0o710)
    registry.write_text("ordinary in-place database changes")
    assert storage.observe(authority, config, identity) == identity
    registry.rename(policy / "previous")
    registry.touch(mode=0o600)
    assert storage.observe(authority, config, identity) is None


def test_ordinary_start_fence_covers_intent_and_verified_recovery(tmp_path, monkeypatch):
    root_owner = os.geteuid(), os.getegid()
    authority, data = tmp_path / "authority", tmp_path / "data"
    prefix = data / "wolts"
    for path in (authority, data, prefix):
        path.mkdir(mode=0o700)
    current = RecoveryIdentity("b" * 32, 1, "fixture", "c" * 64, "d" * 64, ("p-" + "a" * 32,))
    earlier = replace(current, generation=0, pair="before-fixture", migrated=())
    config = SimpleNamespace(lodge_id=current.lodge, data_root=data, managed_prefix=prefix)
    intent = authority / f"{current.lodge}.json"
    fenced = set()
    monkeypatch.setattr(storage.import_admission, "ROOT_UID", root_owner[0])
    monkeypatch.setattr(protected_backup, "ROOT", (0, root_owner[1]))
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0)
    monkeypatch.setattr(storage.broker_startup, "protected", lambda path: path.resolve(strict=True))
    monkeypatch.setattr(storage.native_start_guard, "required", fenced.__contains__)
    monkeypatch.setattr(storage.native_start_guard, "unseal", fenced.discard)

    def fence(path):
        assert not intent.exists()
        for directory in (data, prefix):
            with pytest.raises(BlockingIOError), data_lock(directory, exclusive=False):
                pytest.fail("start fence published outside the stopped lease")
        fenced.add(path)

    monkeypatch.setattr(storage.native_start_guard, "seal", fence)
    storage.prepare(authority, config, current, earlier, lambda: True)
    assert prefix in fenced and intent.exists()
    with pytest.raises(ValueError, match="terminal recovery"):
        storage.reopen_ordinary(authority, config, current, lambda: True, lambda _: earlier)
    recover_transition(authority, data, current, "abort", lambda: True, lambda: earlier, wolts_dir=prefix)
    with pytest.raises(ValueError, match="does not match"):
        storage.reopen_ordinary(authority, config, current, lambda: True, lambda _: None)
    assert prefix in fenced
    storage.reopen_ordinary(authority, config, current, lambda: True, lambda expected: expected)
    assert not fenced
