"""Stopped native archive operations for a trusted enrollment caller."""

import os
import stat
from contextlib import ExitStack, contextmanager
from itertools import combinations

from . import backup, broker_startup, protected_backup
from .lodge_storage import data_lock


def _disjoint(*paths):
    for path in paths:
        if path != path.resolve(strict=True):
            raise ValueError("native archive roots must be canonical")
    for left, right in combinations(paths, 2):
        if left == right or left in right.parents or right in left.parents or os.path.samestat(left.stat(), right.stat()):
            raise ValueError("native archive roots must be separate")


def _node(config):
    node = config.node.uid, config.node.gid
    roles = protected_backup._role_owners(config)
    if (any(type(value) is not int or not 0 < value < 2**32 - 1 for value in node)
            or any(node[0] == uid or node[1] == gid for uid, gid in roles.values())):
        raise ValueError("invalid native archive node account")
    return node


@contextmanager
def _leases(config, policy, folders, *external):
    _disjoint(config.data_root, config.workspaces, policy, folders, *external)
    active = config.managed_prefix
    if config.data_root not in active.parents or active != active.resolve(strict=True):
        raise ValueError("invalid native archive catalog")
    for path in (config.data_root, active, config.workspaces, policy, folders):
        broker_startup.protected(path.parent)
    protected_backup._directory(active, {_node(config)}, 0o700)
    with protected_backup.offline_lock(config.data_root, wolts_dir=active), ExitStack() as stack:
        for root in (policy, folders, config.workspaces):
            stack.enter_context(data_lock(root, exclusive=True))
        yield


def backup_stopped(config, policy, folders, output, pair_id, workspace_ids, verify_stopped):
    """Write a format-3 pair using the already verified native enrollment."""
    with _leases(config, policy, folders, output):
        if verify_stopped() is not True:
            raise ValueError("native backup requires stopped storage")
        return protected_backup._backup_pair_locked(
            config.data_root, policy, folders, output, pair_id,
            lambda tag: protected_backup._node_backup(config.managed_prefix, output, tag, _node(config)),
            workspace_store=config.workspaces, workspace_ids=workspace_ids, source_enrollment=config,
        )


def restore_fresh(config, policy, folders, normal, archive, digest, identity, verify_stopped, *,
                  begin_install=None, finish_install=None):
    """Materialize a format-3 pair at a stopped fresh destination without admitting startup.

    The host caller must keep service startup closed until separate destination
    enrollment and admission are complete. A failed publication retains staging.
    """
    node = _node(config)
    service = protected_backup._role_owners(config)["service"]
    active, workspaces = config.managed_prefix, config.workspaces
    completion = None
    with _leases(config, policy, folders, normal, archive):
        for member in (normal, archive):
            protected_backup._directory(member.parent, {protected_backup.ROOT}, 0o700)
            with protected_backup._archive_input(member) as stream:
                info = os.fstat(stream.fileno())
                if (protected_backup._owner(info) != protected_backup.ROOT or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise ValueError("native restore requires privately held archives")
        protected_backup._directory(workspaces, {protected_backup.ROOT, service}, 0o700)

        if any(active.iterdir()) or any(workspaces.iterdir()) or verify_stopped() is not True:
            raise ValueError("native restore requires fresh stopped storage")

        with protected_backup._stage_restore_locked(
            config.data_root, policy, folders, config.data_root / ".native-restore-check",
            normal, archive, digest, identity, destination_enrollment=config,
            workspace_stage=workspaces / protected_backup.STAGE,
        ) as staged:
            if staged.workspaces is None:
                raise ValueError("native workspace restore needs protected workspaces")
            protected_backup._node_restore(
                staged.normal_archive, to=staged.ordinary_stage, identity=identity, rebase_to=active, node=node,
            )
            ordinary = staged.ordinary_stage / backup.ARCHIVE_ROOT
            roots = ((staged.workspaces, workspaces), (ordinary, active), (staged.folders, folders))
            for source, target in roots:
                with protected_backup._preview_directory(source) as src, protected_backup._preview_directory(target) as dst:
                    if protected_backup._mount_id(src) != protected_backup._mount_id(dst):
                        raise ValueError("native archive publication crosses a mount")
                if os.path.lexists(source / protected_backup.STAGE):
                    raise ValueError("native archive uses a reserved staging name")
                protected_backup._sync_tree(source)
            with protected_backup._archive_input(staged.registry) as stream:
                os.fsync(stream.fileno())
            pair = staged.pair_id
            if finish_install is not None:
                principals = tuple(sorted(entry.name for entry in staged.workspaces.iterdir()))
                completion = pair, staged.normal_sha256, principals
            if begin_install is not None and begin_install() is not True:
                raise ValueError("native restore requires matching enrollment before publication")
            staged.promoting = True
            for source, target in roots:
                for entry in sorted(source.iterdir()):
                    entry.rename(target / entry.name)
                protected_backup._sync_directory(source)
                protected_backup._sync_directory(target)
            for root in (workspaces, folders, policy):
                os.chown(root, *service)
                protected_backup._sync_directory(root)
            staged.registry.rename(policy / protected_backup.REGISTRY)
            protected_backup._sync_directory(policy)
            staged.promoting = False
        if finish_install is not None and completion is not None:
            for root in (config.data_root, policy, folders, workspaces):
                protected_backup._sync_directory(root)
            finish_install(*completion)
        return pair
