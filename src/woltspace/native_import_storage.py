"""Bind a stopped native import to the installed storage it may later open."""

import hashlib
import json
import os
import stat
from dataclasses import asdict

from . import (
    broker_startup,
    dummy_broker,
    import_admission,
    native_service_config,
    native_start_guard,
    native_systemd,
)
from .import_admission import RecoveryIdentity, record_transition

MAX_WITNESS = 128 * 1024


def _anchor(path, *, directory=True, owner=None, mode=None):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    account = info.st_uid, info.st_gid
    permissions = stat.S_IMODE(info.st_mode)
    if (not kind(info.st_mode) or (not directory and info.st_nlink != 1)
            or (owner is not None and owner != account) or (mode is not None and mode != permissions)):
        raise ValueError("native imported storage is unavailable")
    anchored = (info.st_dev, info.st_ino, *account)
    if mode is not None or (owner is None and account == (0, 0)):
        return (*anchored, permissions)
    return anchored


def _witness(config, identity, *, folders=None):
    if not isinstance(identity, RecoveryIdentity) or identity.lodge != config.lodge_id or not identity.migrated:
        raise ValueError("native import generation is unavailable")
    service = config.service.uid, config.service.gid
    worker = config.worker.uid, config.worker.gid
    policy = dummy_broker.POLICY_DIR
    for path in (config.data_root.parent, config.workspaces.parent, policy.parent):
        broker_startup.protected(path)
    anchors = [
        _anchor(config.data_root),
        _anchor(config.managed_prefix, owner=(config.node.uid, config.node.gid)),
        _anchor(config.workspaces, owner=service, mode=0o700),
        _anchor(policy, owner=service, mode=0o700),
        _anchor(policy / "registry.db", directory=False, owner=service, mode=0o600),
    ]
    if folders is not None:
        broker_startup.protected(folders.parent)
        anchors.append(_anchor(folders, owner=service, mode=0o700))
    for principal in identity.migrated:
        stable = config.workspaces / principal
        anchors.extend((_anchor(stable, owner=service, mode=0o700), _anchor(stable / "w", owner=worker)))
    fingerprint = hashlib.sha256(json.dumps(anchors, separators=(",", ":")).encode()).hexdigest()
    return json.dumps({"identity": asdict(identity), "storage": fingerprint}, sort_keys=True).encode() + b"\n"


def _path(authority, identity):
    return authority / f"{identity.lodge}.{identity.generation}.installed"


def _authorize(config, identity):
    if os.geteuid() != 0:
        raise PermissionError("native import enrollment requires root")
    if type(identity) is not RecoveryIdentity or identity.lodge != config.lodge_id or not identity.migrated:
        raise ValueError("native import generation is unavailable")


def _fence(authority, config):
    if any(os.path.lexists(authority / f"{config.lodge_id}.{state}")
           for state in ("fresh", "restore-pending", "restored")):
        raise ValueError("native enrollment conflicts with ordinary import")
    if not native_start_guard.required(config.managed_prefix):
        native_start_guard.seal(config.managed_prefix)


def prepare(authority, config, identity, earlier, verify_stopped):
    """Fence ordinary startup before publishing the initial migration intent."""
    _authorize(config, identity)
    record_transition(
        authority, config.data_root, identity, "preparing", verify_stopped,
        earlier=earlier, wolts_dir=config.managed_prefix, before_intent=lambda: _fence(authority, config),
    )


def prepare_successor(authority, config, migrated, verify_stopped, capture_predecessor):
    if os.geteuid() != 0:
        raise PermissionError("native import enrollment requires root")
    return import_admission.record_ordinary_successor(
        authority, config.data_root, config.lodge_id, migrated, verify_stopped, capture_predecessor,
        wolts_dir=config.managed_prefix, before_intent=lambda: _fence(authority, config),
    )


def reopen_ordinary(authority, config, identity, verify_stopped, observe_predecessor):
    """Reopen ordinary startup after proving the installed terminal predecessor again."""
    _authorize(config, identity)
    with import_admission._stopped_record(
        authority, config.data_root, identity, verify_stopped, config.managed_prefix,
    ) as (fd, _, record):
        if record is None or record.identity != identity or not import_admission._ordinary_terminal(fd, record):
            raise ValueError("ordinary startup requires verified terminal recovery")
        observed = observe_predecessor(record.earlier)
        if type(observed) is not RecoveryIdentity or observed != record.earlier:
            raise ValueError("ordinary storage does not match the recovered predecessor")
        os.fsync(fd)
        native_start_guard.unseal(config.managed_prefix)


def commit_installed(authority, config, identity, verify_stopped, observe_commit):
    """Commit a fenced native import with its verified installed-storage witness."""
    _authorize(config, identity)

    def observe_installed():
        if not native_start_guard.required(config.managed_prefix):
            return None
        observed = observe_commit()
        if type(observed) is not RecoveryIdentity or observed != identity:
            return None
        receipt = _witness(config, identity)
        if len(receipt) > MAX_WITNESS:
            raise ValueError("native import witness is too large")
        native_systemd._publish(_path(authority, identity), receipt, 0o600)
        return observed

    record_transition(
        authority, config.data_root, identity, "committed", verify_stopped,
        wolts_dir=config.managed_prefix, observe_storage=observe_installed,
    )


def observe(authority, config, identity):
    """Verify stable installed members while allowing ordinary edits inside them."""
    expected = _witness(config, identity)
    receipt = native_service_config.read_private_file(_path(authority, identity), MAX_WITNESS)
    return identity if receipt == expected else None
