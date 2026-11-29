"""Bind a stopped native import to the installed storage it may later open."""

import hashlib
import json
import os
import stat
from dataclasses import asdict

from . import (
    broker_startup,
    dummy_broker,
    native_service_config,
    native_start_guard,
    native_systemd,
    protected_launcher,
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


def _witness(config, identity):
    if not isinstance(identity, RecoveryIdentity) or identity.lodge != config.lodge_id or not identity.migrated:
        raise ValueError("native import generation is unavailable")
    service = (broker_startup.SERVICE,) * 2
    worker = (protected_launcher.WORKER_UID,) * 2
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
    for principal in identity.migrated:
        stable = config.workspaces / principal
        anchors.extend((_anchor(stable, owner=service, mode=0o700), _anchor(stable / "w", owner=worker)))
    fingerprint = hashlib.sha256(json.dumps(anchors, separators=(",", ":")).encode()).hexdigest()
    return json.dumps({"identity": asdict(identity), "storage": fingerprint}, sort_keys=True).encode() + b"\n"


def _path(authority, identity):
    return authority / f"{identity.lodge}.{identity.generation}.installed"


def commit_installed(authority, config, identity, verify_stopped, observe_commit):
    """Commit and seal a native import with its verified installed-storage witness."""
    if os.geteuid() != 0:
        raise PermissionError("native import enrollment requires root")

    def observe_installed():
        observed = observe_commit()
        if type(observed) is not RecoveryIdentity or observed != identity:
            return None
        receipt = _witness(config, identity)
        if len(receipt) > MAX_WITNESS:
            raise ValueError("native import witness is too large")
        native_systemd._publish(_path(authority, identity), receipt, 0o600)
        native_start_guard.seal(config.managed_prefix)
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
