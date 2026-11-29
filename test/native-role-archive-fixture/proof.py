"""Synthetic two-container archive transfer and destination launch-input checkpoint."""

import os
import sqlite3
import stat
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from woltspace import backup, dummy_broker, native_archive
from woltspace.native_service_config import Account
from woltspace.protected_backup import STAGE, _digest

BASE = Path("/var/lib/native-role-archive-proof")
PAIR = Path("/transport")
KEY = Path("/identity/fixture.age")
PID = "p-" + "a" * 32
TAG = "native-disposable"
NOTE = b"synthetic restored workspace payload\n"


def owned(path, account, mode=None):
    info = path.lstat()
    assert (info.st_uid, info.st_gid) == (account.uid, account.gid)
    assert mode is None or stat.S_IMODE(info.st_mode) == mode


def prepare(service, worker, node):
    BASE.mkdir(mode=0o755)
    data = BASE / "data"
    prefix = data / "catalog"
    workspaces, policy, folders = (BASE / name for name in ("workspaces", "policy", "folders"))
    data.mkdir(mode=0o755)
    for path in (prefix, workspaces, policy, folders):
        path.mkdir(mode=0o700)
    os.chown(prefix, node.uid, node.gid)
    return SimpleNamespace(data_root=data, managed_prefix=prefix, workspaces=workspaces,
                           service=service, worker=worker, node=node), policy, folders


def source():
    config, policy, folders = prepare(Account(2010, 2110), Account(2011, 2111), Account(2012, 2112))
    for root in (config.workspaces, policy, folders):
        os.chown(root, config.service.uid, config.service.gid)
    manifest = config.managed_prefix / "alpha" / "wolt"
    manifest.mkdir(parents=True)
    (manifest / "wolt.json").write_text('{"name":"alpha","type":"beaver"}')
    for path in (manifest.parent, manifest, manifest / "wolt.json"):
        os.chown(path, config.node.uid, config.node.gid)
    db_path = policy / "registry.db"
    with closing(sqlite3.connect(db_path)) as db:
        db.executescript(dummy_broker.SCHEMA)
        db.execute("INSERT INTO principals (id, name) VALUES (?, ?)", (PID, "alpha"))
        db.commit()
    db_path.chmod(0o600)
    os.chown(db_path, config.service.uid, config.service.gid)
    (folders / "fixture").mkdir(mode=0o700)
    os.chown(folders / "fixture", config.service.uid, config.service.gid)
    stable = config.workspaces / PID
    stable.mkdir(mode=0o700)
    os.chown(stable, config.service.uid, config.service.gid)
    work = stable / "w"
    work.mkdir(mode=0o700)
    note = work / "note"
    note.write_bytes(NOTE)
    note.chmod(0o600)
    for path in (work, note):
        os.chown(path, config.worker.uid, config.worker.gid)
    PAIR.chmod(0o700)
    KEY.parent.chmod(0o700)
    subprocess.run(["age-keygen", "-o", KEY], check=True, capture_output=True)
    recipient = subprocess.check_output(["age-keygen", "-y", KEY], text=True).strip()
    os.environ[backup.AGE_RECIPIENT_ENV] = recipient
    _, digest = native_archive.backup_stopped(config, policy, folders, PAIR, TAG, (PID,), lambda: True)
    (PAIR / "protected.sha256").write_text(digest)


def destination():
    config, policy, folders = prepare(Account(3010, 3110), Account(3011, 3111), Account(3012, 3112))
    archive = PAIR / f"protected-{TAG}.tar.gz.age"
    digest = (PAIR / "protected.sha256").read_text()
    assert _digest(archive) == digest
    assert native_archive.restore_fresh(
        config, policy, folders, PAIR / backup.archive_name(TAG, encrypted=True), archive, digest,
        KEY.read_bytes(), lambda: True,
    ) == TAG
    work = config.workspaces / PID / "w"
    manifest = config.managed_prefix / "alpha/wolt/wolt.json"
    owned(manifest, config.node)
    owned(policy, config.service, 0o700)
    owned(policy / "registry.db", config.service, 0o600)
    owned(folders / "fixture", config.service, 0o700)
    owned(config.workspaces / PID, config.service, 0o700)
    owned(work, config.worker, 0o700)
    owned(work / "note", config.worker, 0o600)
    assert (work / "note").read_bytes() == NOTE
    with closing(sqlite3.connect((policy / "registry.db").as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        assert db.execute("SELECT id FROM principals WHERE name = 'alpha'").fetchone() == (PID,)
    assert all(not (path / STAGE).exists() for path in (config.data_root, policy, folders, config.workspaces))
    print("native role archive destination launch-input checkpoint PASS")


if __name__ == "__main__":
    os.umask(0o022)
    {"source": source, "destination": destination}[sys.argv[1]]()
