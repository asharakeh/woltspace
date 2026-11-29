import os
from pathlib import Path
from types import SimpleNamespace

from woltspace import native_import_storage as storage
from woltspace.import_admission import RecoveryIdentity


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
    monkeypatch.setattr(storage.broker_startup, "SERVICE", uid)
    monkeypatch.setattr(storage.protected_launcher, "WORKER_UID", uid)
    monkeypatch.setattr(storage.dummy_broker, "POLICY_DIR", policy)
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0)
    monkeypatch.setattr(storage.native_service_config, "read_private_file", lambda path, _bound: path.read_bytes())
    monkeypatch.setattr(storage.native_systemd, "_publish", lambda path, raw, _mode: path.write_bytes(raw))
    sealed = []
    monkeypatch.setattr(storage.native_start_guard, "seal", sealed.append)

    def record(_authority, root, selected, state, stopped, *, wolts_dir, observe_storage):
        assert root == data and selected == identity and state == "committed" and wolts_dir == prefix
        assert stopped()
        assert observe_storage() in (None, identity)

    monkeypatch.setattr(storage, "record_transition", record)
    config = SimpleNamespace(lodge_id=identity.lodge, data_root=data, managed_prefix=prefix,
                             workspaces=workspaces, node=SimpleNamespace(uid=uid, gid=uid))
    storage.commit_installed(authority, config, identity, lambda: True, lambda: None)
    assert not list(authority.iterdir()) and sealed == []
    storage.commit_installed(authority, config, identity, lambda: True, lambda: identity)
    assert sealed == [prefix]
    (workspace / "edit").write_text("retained local data")
    workspace.chmod(0o750)
    prefix.chmod(0o710)
    registry.write_text("ordinary in-place database changes")
    assert storage.observe(authority, config, identity) == identity
    registry.rename(policy / "previous")
    registry.touch(mode=0o600)
    assert storage.observe(authority, config, identity) is None
