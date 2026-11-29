"""Read-only prerequisites for the proposed native protected service."""
from __future__ import annotations

import ctypes
import grp
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess

from . import broker_startup, dummy_broker, native_bootstrap, protected_launcher
from .doctor import DoctorCheck

IDENTITIES = {broker_startup.SERVICE: "woltspace-broker", protected_launcher.WORKER_UID: "woltspace-worker"}
ADMIN_GROUPS = {"root", "admin", "wheel", "sudo", "docker", "disk", "lxd"}
LOCAL_FILESYSTEMS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "tmpfs"}
TARGETS = {
    dummy_broker.POLICY_DIR: (broker_startup.SERVICE, 0o700),
    broker_startup.FOLDERS: (broker_startup.SERVICE, 0o700),
    broker_startup.STORE.parent: (broker_startup.SERVICE, 0o700),
    dummy_broker.SOCKET.parent: (broker_startup.SERVICE, 0o711),
    protected_launcher.ENGINE_STATE: (0, 0o711),
    Path("/opt/woltspace"): (0, None),
}
PYTHONS = (Path("/usr/bin/python3"), Path("/usr/local/bin/python3"))


def _check(name, passed, detail):
    return DoctorCheck(name, "pass" if passed else "fail", detail)


def _landlock_abi():
    # The x86_64 version query installs no rules and needs no privilege.
    libc = ctypes.CDLL(None)
    return libc.syscall(444, ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint(1))


def _systemd():
    return Path("/proc/1/comm").read_text().strip() == "systemd"


def _runtime():
    python_ok = seccomp_ok = False
    for executable in PYTHONS:
        try:
            broker_startup.protected(executable)
            if not stat.S_ISREG(executable.stat().st_mode):
                continue
            probe = subprocess.run(
                [str(executable), "-IBS", "-c", "import sys, tarfile; "
                 "print(int(sys.version_info >= (3, 11) and hasattr(tarfile, 'data_filter')), flush=True); "
                 "import ctypes; ctypes.CDLL('libseccomp.so.2'); print('seccomp')"],
                env={"PATH": "/usr/bin:/bin", "LANG": "C"}, capture_output=True, text=True, timeout=5,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        lines = probe.stdout.splitlines()
        python_ok |= lines[:1] == ["1"]
        seccomp_ok |= probe.returncode == 0 and lines[-1:] == ["seccomp"]
        if python_ok and seccomp_ok:
            break
    return python_ok, seccomp_ok


def _lookup(get, key):
    try:
        return get(key)
    except KeyError:
        return None


def _identity_available(number, name, users, groups):
    user, group = _lookup(pwd.getpwuid, number), _lookup(grp.getgrgid, number)
    named_user, named_group = _lookup(pwd.getpwnam, name), _lookup(grp.getgrnam, name)
    return ((user is None or (user.pw_name == name and user.pw_gid == number))
            and (group is None or group.gr_name == name)
            and (named_user is None or named_user.pw_uid == number)
            and (named_group is None or named_group.gr_gid == number)
            and all(p.pw_name == name and p.pw_uid == p.pw_gid == number for p in users
                    if p.pw_uid == number or p.pw_name == name)
            and all(g.gr_name == name and g.gr_gid == number for g in groups
                    if g.gr_gid == number or g.gr_name == name))


def _mount_types():
    mounts = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        before, after = line.split(" - ", 1)
        mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), before.split()[4])
        mounts[Path(mount)] = after.split()[0]
    return mounts


def _target_available(path, uid, mode, mounts):
    try:
        ancestor = path.parent
        for candidate in (ancestor, *ancestor.parents):
            try:
                candidate.lstat()
            except FileNotFoundError:
                continue
            ancestor = candidate
            break
        broker_startup.protected(ancestor)
        try:
            info = path.lstat()
        except FileNotFoundError:
            resolved = path.resolve()
        else:
            if (not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (uid, uid)
                    or (stat.S_IMODE(info.st_mode) != mode if mode is not None else info.st_mode & 0o022)):
                return False
            resolved = path.resolve(strict=True)
        filesystem = next((mounts[p] for p in (resolved, *resolved.parents) if p in mounts), "")
        return filesystem in LOCAL_FILESYSTEMS
    except (OSError, ValueError, RuntimeError):
        return False


def _node_checks(name):
    if not name:
        return [DoctorCheck("node-privileges", "warn", "No candidate node account selected")]
    node = _lookup(pwd.getpwnam, name)
    if node is None or {node.pw_uid, node.pw_gid} & {0, *IDENTITIES}:
        return [_check("node-identity", False, "Candidate node account is missing or uses a reserved identity")]
    try:
        groups = [_lookup(grp.getgrgid, gid) for gid in os.getgrouplist(name, node.pw_gid)]
        clear = all(group is not None and group.gr_name not in ADMIN_GROUPS and group.gr_gid != 0
                    for group in groups)
    except OSError:
        clear = False
    return [_check("node-admin-groups", clear, "Candidate node admin-group membership"),
            DoctorCheck("node-sudo-policy", "warn", "Passwordless sudo policy is unverified without privileged inspection")]


def _install_root_check():
    root = native_bootstrap.INSTALL_ROOT
    try:
        if os.path.lexists(root):
            native_bootstrap.verify_tree(root)
            trusted = True
        else:
            trusted = stat.S_ISDIR(native_bootstrap._trusted_path(root.parent).st_mode)
    except (OSError, ValueError, RuntimeError):
        trusted = False
    return _check("install-root-trust", trusted,
                  "The Python install tree and its parents require root ownership, no group or world write, and no POSIX ACLs")


def run_host_check(node_user=None):
    if platform.system() != "Linux":
        return [_check("platform", False, "Native isolation requires Linux")]
    supported = platform.machine() == "x86_64"
    abi = _landlock_abi() if supported else 0
    try:
        systemd = _systemd()
    except OSError:
        systemd = False
    try:
        mounts = _mount_types()
    except (OSError, ValueError, IndexError):
        mounts = {}
    python, seccomp = _runtime()
    users, groups = pwd.getpwall(), grp.getgrall()
    return [
        _check("architecture", supported, "Native isolation requires x86_64"),
        _check("landlock", abi >= 6, f"Landlock ABI {max(abi, 0)} detected, ABI 6 required"),
        _check("systemd", systemd, "systemd as PID 1"),
        _check("system-python", python, "Protected system Python 3.11+ with tar extraction filters"),
        _install_root_check(),
        _check("libseccomp", seccomp, "libseccomp.so.2 loads in a clean system Python"),
        *(_check(f"identity-{number}", _identity_available(number, name, users, groups), f"UID and GID {number} for {name}")
          for number, name in IDENTITIES.items()),
        *(_check(str(path), _target_available(path, uid, mode, mounts), "Safe target on a known local filesystem")
          for path, (uid, mode) in TARGETS.items()),
        *_node_checks(node_user),
    ]
