"""Root entry point for a supervised native protected lodge."""

import fcntl
import json
import os
import stat
import sys
from contextlib import ExitStack
from pathlib import Path

from . import (
    broker_startup,
    import_admission,
    native_import_storage,
    native_service_config,
    native_start_guard,
    native_systemd,
    protected_backup,
)

MODE = Path("/etc/woltspace/isolation-mode")
ADMISSION = Path("/etc/woltspace/migration")
ENABLED = b"WOLTSPACE_FEATURE_ISOLATION=true\n"
# Enrolled service and worker identities have no consumers yet: the broker, launcher and fences still assume
# the fixed Docker ids. Until they take config.service and config.worker, native startup refuses.
ROLE_CONSUMERS = False
DISABLED = b"WOLTSPACE_FEATURE_ISOLATION=false\n"


def _enabled():
    try:
        value = native_service_config.read_private_file(MODE, len(DISABLED))
    except FileNotFoundError:
        if os.path.lexists(MODE):
            raise ValueError("protected service mode unavailable") from None
        return False
    if value not in (ENABLED, DISABLED):
        raise ValueError("protected service mode unavailable")
    return value == ENABLED


def mode_condition():
    if os.geteuid() != 0:
        return 255
    try:
        return 0 if _enabled() else 1
    except (OSError, ValueError):
        return 255


def _fresh_record(config):
    storage = []
    for directory in (config.data_root, config.managed_prefix, config.workspaces):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("fresh protected storage unavailable")
        storage.append((info.st_dev, info.st_ino))
    return json.dumps({"lodge": config.lodge_id, "directories": storage}, sort_keys=True).encode() + b"\n"


def _fresh_path(config):
    return ADMISSION / f"{config.lodge_id}.fresh"


def enroll_fresh(config):
    """Record a newly prepared lodge before the supervisor is enabled."""
    if os.geteuid() != 0:
        raise PermissionError("native service setup requires root")
    with (protected_backup.offline_lock(config.data_root, wolts_dir=config.managed_prefix),
          import_admission._host_directory(ADMISSION, exclusive=True)):
        marker = _fresh_path(config)
        receipt = _fresh_record(config)
        if os.path.lexists(marker):
            if native_service_config.read_private_file(marker, len(receipt)) != receipt:
                raise ValueError("fresh enrollment changed")
            return
        if (any(config.managed_prefix.iterdir()) or any(config.workspaces.iterdir())
                or os.path.lexists(ADMISSION / f"{config.lodge_id}.json")):
            raise ValueError("existing native lodge requires stopped import")
        native_systemd._publish(marker, receipt, 0o600)


def _seal_fresh(config):
    if native_start_guard.required(config.managed_prefix):
        return
    with protected_backup.offline_lock(config.data_root, wolts_dir=config.managed_prefix):
        receipt = _fresh_record(config)
        if (native_service_config.read_private_file(_fresh_path(config), len(receipt)) != receipt
                or any(config.managed_prefix.iterdir()) or any(config.workspaces.iterdir())
                or os.path.lexists(ADMISSION / f"{config.lodge_id}.json")):
            raise ValueError("existing native lodge requires stopped import")
        native_start_guard.seal(config.managed_prefix)


def _stopped(config):
    """Check the legacy control-plane lock without writing node-owned state."""
    if any(os.path.lexists(path) for path in (
        broker_startup.dummy_broker.SOCKET, broker_startup.protected_launcher.PATH,
    )):
        return False
    with ExitStack() as stack:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        directory = os.open(config.managed_prefix, flags)
        stack.callback(os.close, directory)
        try:
            for component in (".space", "platform"):
                directory = os.open(component, flags, dir_fd=directory)
                stack.callback(os.close, directory)
            lock = os.open("control-plane.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                           dir_fd=directory)
            stack.callback(os.close, lock)
        except FileNotFoundError:
            return True
        info = os.fstat(lock)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True


def _run_enrolled(config):
    if not native_start_guard.required(config.managed_prefix):
        return 1
    name = f"{config.lodge_id}.json"
    with import_admission._host_directory(ADMISSION, exclusive=False) as fd:
        record = import_admission._read_record(fd, name, config.lodge_id)
    if record is None or not record.active.migrated:
        return 1
    identity = record.active

    def observe():
        return native_import_storage.observe(ADMISSION, config, identity)

    def admission():
        return import_admission.startup_admission(
            ADMISSION, config.data_root, config.lodge_id, enrolled=True, isolated=True,
            observe_storage=observe, wolts_dir=config.managed_prefix,
        )

    with admission() as state:
        if state is import_admission.Admission.COMMITTED:
            return broker_startup.supervise([], native=config, admitted=True)
        if state is not import_admission.Admission.UNUSED:
            return 1
    import_admission.admit_first_use(
        ADMISSION, config.data_root, identity, "broker", lambda: _stopped(config), observe,
        isolated=True, wolts_dir=config.managed_prefix,
    )
    with admission() as state:
        if state is import_admission.Admission.COMMITTED:
            return broker_startup.supervise([], native=config, admitted=True)
    return 1


def run():
    if os.geteuid() != 0:
        return 1
    try:
        if not _enabled():
            return 1
        for path in (Path(sys.executable), Path(__file__), Path(broker_startup.__file__)):
            broker_startup.protected(path)
        config = native_service_config.load()
        if not ROLE_CONSUMERS:
            return 1
        if not config.data_root.is_dir() or not config.managed_prefix.is_dir():
            return 1
        if os.path.lexists(ADMISSION / f"{config.lodge_id}.json"):
            return _run_enrolled(config)
        _seal_fresh(config)
        # Fresh protected lodges are eligible here. Installed migration evidence
        # is required before admitting any recorded migration generation.
        with import_admission.startup_admission(
            ADMISSION, config.data_root, config.lodge_id, enrolled=False, isolated=True,
            observe_storage=lambda: None, wolts_dir=config.managed_prefix,
        ) as state:
            if state is not import_admission.Admission.LEGACY:
                return 1
            receipt = _fresh_record(config)
            if native_service_config.read_private_file(_fresh_path(config), len(receipt)) != receipt:
                return 1
            return broker_startup.supervise([], native=config, admitted=True)
    except (OSError, ValueError, RuntimeError):
        return 1


if __name__ == "__main__":
    sys.exit(mode_condition() if sys.argv[1:] == ["check-mode"] else run() if len(sys.argv) == 1 else 1)
