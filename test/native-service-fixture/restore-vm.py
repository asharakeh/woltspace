"""Restore the isolated source pair and compare retained state on the systemd VM."""

import hashlib
import json
import os
import stat
import sys
from pathlib import Path

from woltspace import (
    backup,
    broker_startup,
    native_accounts,
    native_service,
    native_service_config,
    protected_backup,
)

PAIR = "native-disposable"
PRIVATE_BYTES = b"synthetic retained private file\n"
PRINCIPAL = "p-" + "a" * 32


def state(config):
    private = broker_startup.FOLDERS / "fixture/note"
    info = private.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
    assert (info.st_uid, info.st_gid) == (config.service.uid, config.service.gid)
    contents = private.read_bytes()
    assert contents == PRIVATE_BYTES
    assert (config.workspaces / PRINCIPAL / "w/note").read_bytes() == b"synthetic restored workspace payload\n"
    enrollment = native_accounts.ENROLLMENT
    enrolled = native_accounts.load()
    assert all(getattr(config, role) == account for role, account in enrolled.items())
    assert native_service._fresh_or_restored(config)
    return {
        "private": [hashlib.sha256(contents).hexdigest(), info.st_uid, info.st_gid, info.st_ino],
        "accounts": {role: [account.uid, account.gid] for role, account in enrolled.items()},
        "enrollment": hashlib.sha256(enrollment.read_bytes()).hexdigest(),
    }


def check(operation, fixture):
    if (os.geteuid() != 0 or fixture.parent != Path("/var/lib")
            or not fixture.name.startswith("native-service-fixture.") or fixture != fixture.resolve(strict=True)):
        raise ValueError("disposable native service fixture required")
    config = native_service_config.load()
    if config.data_root != fixture / "lodge":
        raise ValueError("disposable native lodge path changed")
    snapshot = fixture / "restored-state.json"
    if operation == "restore":
        protected_backup.NATIVE_AGE = fixture / "restore-tools/age"
        archives = fixture / "archive-pair"
        identity = (fixture / "archive-key/fixture.age").read_bytes()
        for offset, role in enumerate(native_accounts.ROLES):
            account = getattr(config, role)
            assert account.uid != 2010 + offset and account.gid != 2110 + offset
        normal = archives / backup.archive_name(PAIR, encrypted=True)
        archive = archives / f"protected-{PAIR}.tar.gz.age"
        digest = (archives / "protected.sha256").read_text()
        fresh = native_service._fresh_path(config)
        receipt = fresh.read_bytes()
        try:
            native_service.restore_archive(normal, archive, "0" * 64, identity)
        except ValueError as error:
            assert str(error) == "protected archive digest mismatch"
        else:
            raise AssertionError("invalid archive digest accepted")
        assert fresh.read_bytes() == receipt and not native_service._restore_path(config).exists()
        assert not any(os.path.lexists(root / protected_backup.STAGE) for root in (
            config.data_root, config.workspaces, broker_startup.FOLDERS, broker_startup.dummy_broker.POLICY_DIR,
        ))
        assert native_service.restore_archive(normal, archive, digest, identity) == PAIR
        fd = os.open(snapshot, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w") as out:
            json.dump(state(config), out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
    elif operation == "verify":
        assert json.loads(snapshot.read_text()) == state(config)
    else:
        raise ValueError("unknown disposable restore operation")


if __name__ == "__main__":
    check(sys.argv[1], Path(sys.argv[2]))
