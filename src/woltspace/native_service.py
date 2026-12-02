"""Root entry point for a supervised native protected lodge."""

import fcntl
import json
import os
import stat
import sys
from contextlib import ExitStack
from pathlib import Path

from . import (
    backup,
    broker_startup,
    native_migration,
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


def _restore_path(config, *, verified=False):
    suffix = "restored" if verified else "restore-pending"
    return ADMISSION / f"{config.lodge_id}.{suffix}"


def _restore_receipt(config, generation):
    restored_tmux = config.managed_prefix.parent / backup.RESTORED_TMUX_NAME
    return native_migration._witness(config, generation, folders=broker_startup.FOLDERS,
                                          restored_tmux=restored_tmux)


def _process_uids(process):
    with (process / "status").open("rb") as status:
        line = next((line for line in status if line.startswith(b"Uid:\t")), b"")
    identities = line.split()[1:]
    if len(identities) != 4 or any(not value.isdigit() for value in identities):
        raise ValueError("invalid process identity")
    return set(map(int, identities))


def _uid_is_stopped(uid, proc, uses_storage):
    for process in proc.iterdir():
        if not process.name.isascii() or not process.name.isdecimal():
            continue
        try:
            if uid in _process_uids(process) and uses_storage(process):
                return False
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (OSError, ValueError):
            return False
    return True


def _node_is_stopped(uid, proc=Path("/proc")):
    return _uid_is_stopped(uid, proc, lambda _: True)


def _ordinary_files_stopped(uid, roots, proc=Path("/proc")):
    def uses_storage(process):
        for link in (process / "cwd", process / "root", *(process / "fd").iterdir()):
            try:
                raw = os.readlink(link)
            except (FileNotFoundError, ProcessLookupError):
                continue
            path = Path(raw.removesuffix(" (deleted)"))
            if path.is_absolute() and any(path.is_relative_to(root) for root in roots):
                return True
        return False

    return _uid_is_stopped(uid, proc, uses_storage)


def _ordinary_is_stopped(uid, root, proc=Path("/proc")):
    return _control_plane_stopped(root) and _ordinary_files_stopped(uid, (root,), proc)


def restore_archive(normal, archive, digest, identity):
    """Restore to an enrolled native host while consuming its fresh-start receipt."""
    if os.geteuid() != 0:
        raise PermissionError("native archive restore requires root")
    config = native_service_config.load()
    fresh, pending = _fresh_path(config), _restore_path(config)
    installed = _restore_path(config, verified=True)
    native_migration._separate_authority(ADMISSION, config.data_root)

    def stopped():
        return not _enabled() and _stopped(config) and _node_is_stopped(config.node.uid)

    def begin():
        with native_migration._host_directory(ADMISSION, exclusive=True) as fd:
            if (not stopped() or os.path.lexists(installed)
                    or os.path.lexists(ADMISSION / f"{config.lodge_id}.json")):
                return False
            receipt = _fresh_record(config)
            source = pending if os.path.lexists(pending) else fresh
            if (source == pending and os.path.lexists(fresh)) or (
                native_service_config.read_private_file(source, len(receipt)) != receipt
            ):
                return False
            if not native_start_guard.required(config.managed_prefix):
                native_start_guard.seal(config.managed_prefix)
            if source == fresh:
                fresh.rename(pending)
            os.fsync(fd)
            return True

    def finish(pair, normal_sha, principals):
        generation = native_migration.RecoveryIdentity(config.lodge_id, 0, pair, normal_sha, digest, principals)
        receipt = _restore_receipt(config, generation)
        if len(receipt) > native_migration.MAX_WITNESS:
            raise ValueError("native restore witness is too large")
        with native_migration._host_directory(ADMISSION, exclusive=True):
            native_systemd._publish(installed, receipt, 0o600)

    return protected_backup.restore_fresh(
        config, broker_startup.dummy_broker.POLICY_DIR, broker_startup.FOLDERS, normal, archive, digest, identity,
        stopped, begin_install=begin, finish_install=finish,
    )


def _fresh_or_restored(config):
    fresh, pending = _fresh_path(config), _restore_path(config)
    installed = _restore_path(config, verified=True)
    receipt = _fresh_record(config)
    if any(os.path.lexists(root / protected_backup.STAGE) for root in (
        config.data_root, config.workspaces, broker_startup.dummy_broker.POLICY_DIR, broker_startup.FOLDERS,
    )):
        return False
    if not (os.path.lexists(pending) or os.path.lexists(installed)):
        return native_service_config.read_private_file(fresh, len(receipt)) == receipt
    if os.path.lexists(fresh) or native_service_config.read_private_file(pending, len(receipt)) != receipt:
        return False
    raw = native_service_config.read_private_file(installed, native_migration.MAX_WITNESS)
    value = json.loads(raw, object_pairs_hook=broker_startup.dummy_broker._unique)
    if not isinstance(value, dict) or value.keys() != {"identity", "storage"}:
        return False
    try:
        generation = native_migration._decode_identity(value["identity"])
    except TypeError:
        return False
    if generation.generation != 0 or _restore_receipt(config, generation) != raw:
        return False
    native_systemd._sync(ADMISSION)
    return True


def enroll_fresh(config):
    """Record fresh storage or verify the existing restored enrollment during reinstall."""
    if os.geteuid() != 0:
        raise PermissionError("native service setup requires root")
    with (protected_backup.offline_lock(config.data_root, wolts_dir=config.managed_prefix),
          native_migration._host_directory(ADMISSION, exclusive=True)):
        marker = _fresh_path(config)
        receipt = _fresh_record(config)
        if os.path.lexists(_restore_path(config)) or os.path.lexists(_restore_path(config, verified=True)):
            if (not native_start_guard.required(config.managed_prefix)
                    or os.path.lexists(ADMISSION / f"{config.lodge_id}.json")
                    or not _fresh_or_restored(config)):
                raise ValueError("native restore enrollment is unavailable")
            return
        if os.path.lexists(ADMISSION / f"{config.lodge_id}.json"):
            # A stopped migration enrolled this lodge; run() admits it only through its recorded generation.
            if os.path.lexists(marker) or not native_start_guard.required(config.managed_prefix):
                raise ValueError("native migration enrollment is unavailable")
            return
        if os.path.lexists(marker):
            if native_service_config.read_private_file(marker, len(receipt)) != receipt:
                raise ValueError("fresh enrollment changed")
            return
        if any(config.managed_prefix.iterdir()) or any(config.workspaces.iterdir()):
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
    return _control_plane_stopped(config.managed_prefix)


def _control_plane_stopped(root):
    with ExitStack() as stack:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        directory = os.open(root, flags)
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


def _run_enrolled(config, *, container=False):
    if not native_start_guard.required(config.managed_prefix):
        return 1
    name = f"{config.lodge_id}.json"
    with native_migration._host_directory(ADMISSION, exclusive=False) as fd:
        record = native_migration._read_record(fd, name, config.lodge_id)
    if record is None or not record.active.migrated:
        return 1
    identity = record.active

    def observe():
        return native_migration.observe_installed(ADMISSION, config, identity)

    with native_migration.startup_admission(
        ADMISSION, config.data_root, config.lodge_id, enrolled=True, isolated=True,
        observe_storage=observe, wolts_dir=config.managed_prefix,
    ) as state:
        if state is not native_migration.Admission.COMMITTED:
            return 1
        options = {"notify_systemd": False} if container else {}
        return broker_startup.supervise([], native=config, admitted=True, **options)


def _validate_box_mounts(config):
    if (not config.box or config.data_root != Path("/workspace") or config.managed_prefix != Path("/workspace/wolts")
            or config.logical_prefix is not None):
        raise ValueError("protected box paths are unavailable")

    def mount(path):
        with protected_backup._preview_directory(path) as directory:
            return protected_backup._mount_id(directory)

    broker_startup.protected(config.data_root)
    for path in (config.managed_prefix, native_service_config.CONFIG.parent, config.workspaces,
                 broker_startup.FOLDERS, broker_startup.dummy_broker.POLICY_DIR, Path("/home/node/.claude")):
        if path != path.resolve(strict=True) or mount(path) == mount(path.parent):
            raise ValueError("protected box requires explicit storage mounts")


def run(*, container=False):
    if os.geteuid() != 0:
        return 1
    try:
        if not _enabled():
            return 1
        for path in (Path(sys.executable), Path(__file__), Path(broker_startup.__file__)):
            broker_startup.protected(path)
        config = native_service_config.load()
        if container:
            _validate_box_mounts(config)
        if not config.data_root.is_dir() or not config.managed_prefix.is_dir():
            return 1
        if os.path.lexists(ADMISSION / f"{config.lodge_id}.json"):
            if os.path.lexists(_restore_path(config)) or os.path.lexists(_restore_path(config, verified=True)):
                return 1
            return _run_enrolled(config, container=True) if container else _run_enrolled(config)
        if container:
            return 1  # A box image can start only a prepared generation.
        _seal_fresh(config)
        # Fresh protected lodges are eligible here. Installed migration evidence
        # is required before admitting any recorded migration generation.
        with native_migration.startup_admission(
            ADMISSION, config.data_root, config.lodge_id, enrolled=False, isolated=True,
            observe_storage=lambda: None, wolts_dir=config.managed_prefix,
        ) as state:
            if state is not native_migration.Admission.LEGACY:
                return 1
            if not _fresh_or_restored(config):
                return 1
            restored = os.path.lexists(_restore_path(config, verified=True))
            return broker_startup.supervise([], native=config, admitted=True, restored=restored)
    except (OSError, ValueError, RuntimeError):
        return 1


if __name__ == "__main__":
    sys.exit(mode_condition() if sys.argv[1:] == ["check-mode"] else run() if len(sys.argv) == 1 else 1)
