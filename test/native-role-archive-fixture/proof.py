"""Synthetic two-container archive transfer and destination launch-input checkpoint."""

import json
import os
import sqlite3
import stat
import subprocess
import sys
from contextlib import closing
from pathlib import Path

from woltspace import (
    backup,
    broker_startup,
    dummy_broker,
    native_accounts,
    native_service,
    native_service_config,
    native_start_guard,
)
from woltspace.protected_backup import STAGE, _digest, _mount_roots, backup_stopped

BASE = Path("/var/lib/native-role-archive-proof")
PAIR = Path("/transport")
KEY = Path("/identity/fixture.age")
PID = "p-" + "a" * 32
TAG = "native-disposable"
NOTE = b"synthetic restored workspace payload\n"
PRIVATE_NOTE = b"synthetic retained private file\n"


def owned(path, account, mode=None):
    info = path.lstat()
    assert (info.st_uid, info.st_gid) == (account.uid, account.gid)
    assert mode is None or stat.S_IMODE(info.st_mode) == mode


def allocate_account(name, uid, gid, shell):
    subprocess.run(["groupadd", "--gid", str(gid), name], check=True, capture_output=True)
    subprocess.run(["useradd", "--uid", str(uid), "--gid", name, "--no-create-home", "--no-log-init",
                    "--shell", shell, name], check=True, capture_output=True)


def prepare(base):
    operator = "archive-fixture-operator"
    native_accounts.ENROLLMENT.parent.mkdir(mode=0o755, exist_ok=True)
    allocate_account(operator, base + 10, base + 110, "/bin/sh")  # the human login exists before enrollment
    native_accounts.prepare(operator)
    expected = {}
    for offset, (role, name) in enumerate(native_accounts.ROLES.items()):
        uid, gid = base + offset, base + 100 + offset
        allocate_account(name, uid, gid, "/usr/sbin/nologin")
        expected[role] = native_accounts.Account(uid, gid)
    native_accounts.complete(operator)
    assert native_accounts.load() == expected
    assert native_accounts.load_operator(operator) == native_accounts.Account(base + 10, base + 110)
    owned(native_accounts.ENROLLMENT, native_accounts.Account(0, 0), mode=0o600)

    BASE.mkdir(mode=0o755)
    data = BASE / "data"
    prefix, communal = data / "catalog", data / "communal"
    workspaces = BASE / "workspaces"
    policy, folders = dummy_broker.POLICY_DIR, broker_startup.FOLDERS
    data.mkdir(mode=0o755)
    for path in (prefix, communal, workspaces, policy, folders):
        path.mkdir(mode=0o700)
    info = communal.lstat()
    settings = {
        "schema": 1, "lodge_id": "a" * 32, "operator": operator, "data_root": str(data),
        "managed_prefix": str(prefix), "cover": str(data), "workspaces": str(workspaces),
        "communal": str(communal), "communal_identity": [info.st_dev, info.st_ino, info.st_uid, info.st_gid],
        "communal_read_only": True, "owner_port": 808,
    }
    fd = os.open(native_service_config.CONFIG, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(settings, out)
        out.flush()
        os.fsync(out.fileno())
    config = native_service_config.load()
    assert all(getattr(config, role) == pair for role, pair in expected.items())
    assert config.operator == native_accounts.Account(base + 10, base + 110)
    os.chown(prefix, config.node.uid, config.node.gid)
    for path in (workspaces, policy, folders):
        os.chown(path, config.service.uid, config.service.gid)
    return config, policy, folders


def source():
    config, policy, folders = prepare(2010)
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
    private = folders / "fixture"
    private.mkdir(mode=0o700)
    private_note = private / "note"
    private_note.write_bytes(PRIVATE_NOTE)
    private_note.chmod(0o600)
    for path in (private, private_note):
        os.chown(path, config.service.uid, config.service.gid)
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
    if not KEY.exists():
        subprocess.run(["age-keygen", "-o", KEY], check=True, capture_output=True)
    info = KEY.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600
    recipient = subprocess.check_output(["age-keygen", "-y", KEY], text=True).strip()
    os.environ[backup.AGE_RECIPIENT_ENV] = recipient
    _, digest = backup_stopped(config, policy, folders, PAIR, TAG, (PID,), lambda: True)
    (PAIR / "protected.sha256").write_text(digest)


def destination():
    config, policy, folders = prepare(3010)
    native_service.ADMISSION.mkdir(mode=0o700)
    native_start_guard.ENROLLED.mkdir(mode=0o755)
    native_service.enroll_fresh(config)
    archive = PAIR / f"protected-{TAG}.tar.gz.age"
    digest = (PAIR / "protected.sha256").read_text()
    assert _digest(archive) == digest
    assert native_service.restore_archive(
        PAIR / backup.archive_name(TAG, encrypted=True), archive, digest, KEY.read_bytes(),
    ) == TAG
    assert native_start_guard.required(config.managed_prefix)
    assert not native_service._fresh_path(config).exists()
    assert native_service._fresh_or_restored(config)
    work = config.workspaces / PID / "w"
    manifest = config.managed_prefix / "alpha/wolt/wolt.json"
    owned(manifest, config.node)
    owned(policy, config.service, 0o700)
    owned(policy / "registry.db", config.service, 0o600)
    owned(folders / "fixture", config.service, 0o700)
    owned(folders / "fixture/note", config.service, 0o600)
    assert (folders / "fixture/note").read_bytes() == PRIVATE_NOTE
    owned(config.workspaces / PID, config.service, 0o700)
    owned(work, config.worker, 0o700)
    owned(work / "note", config.worker, 0o600)
    assert (work / "note").read_bytes() == NOTE
    with closing(sqlite3.connect((policy / "registry.db").as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        assert db.execute("SELECT id FROM principals WHERE name = 'alpha'").fetchone() == (PID,)
    assert all(not (path / STAGE).exists() for path in (config.data_root, policy, folders, config.workspaces))
    subprocess.run(
        [sys.executable, "-I", "-c", "from pathlib import Path; Path('note').write_bytes(b'worker retained edit\\n')"],
        cwd=work, user=config.worker.uid, group=config.worker.gid, extra_groups=[], check=True, capture_output=True,
    )
    assert (work / "note").read_bytes() == b"worker retained edit\n"
    assert native_service._fresh_or_restored(config)
    print("native archive installed witness and restored worker write PASS")


if __name__ == "__main__":
    if (os.geteuid() != 0 or not Path("/.dockerenv").is_file()
            or not {PAIR, KEY.parent} <= _mount_roots()):
        raise SystemExit("disposable archive container required")
    os.umask(0o022)
    {"source": source, "destination": destination}[sys.argv[1]]()
