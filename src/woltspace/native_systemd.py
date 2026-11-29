"""Prepare the fixed host files used by the one-time native service setup."""

import os
import stat
import tempfile
from pathlib import Path

from . import broker_startup

UNIT_NAME = "woltspace-isolation.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
USERS_PATH = Path("/etc/sysusers.d/woltspace-isolation.conf")
DIRS_PATH = Path("/etc/tmpfiles.d/woltspace-isolation.conf")
PYTHON = Path("/opt/woltspace/bin/python")

UNIT = f"""[Unit]
Description=Protected Woltspace lodge
After=systemd-tmpfiles-setup.service
Requires=systemd-tmpfiles-setup.service

[Service]
Type=simple
ExecStart={PYTHON} -IB -m woltspace.native_service
Restart=on-failure
RestartSec=4
KillMode=mixed
TimeoutStopSec=20
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_ADMIN CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
""".encode()

USERS = b"""u woltspace-broker 990 \"Woltspace policy service\" /nonexistent
u woltspace-worker 991 \"Woltspace worker\" /nonexistent
u woltspace-node - \"Woltspace lodge service\" /var/lib/woltspace-node
u woltspace-owner-bridge - \"Woltspace owner interface\" /nonexistent
"""

DIRS = b"""d /var/lib/woltspace-node 0700 woltspace-node woltspace-node -
d /var/lib/woltspace-secrets 0700 woltspace-broker woltspace-broker -
d /var/lib/woltspace-private-folders 0700 woltspace-broker woltspace-broker -
d /var/lib/woltspace-workspaces 0700 woltspace-broker woltspace-broker -
d /run/woltspace-shared 0755 root root -
"""


def manifest():
    """Inputs to one supervised Linux install, with every persistent path explicit."""
    return {USERS_PATH: USERS, DIRS_PATH: DIRS, UNIT_PATH: UNIT}


def _matches(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        return (stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid) == (0, 0)
                and stat.S_IMODE(info.st_mode) == 0o644 and info.st_nlink == 1
                and stream.read(len(expected) + 1) == expected)


def _sync(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".woltspace-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                pass  # A matching installed entry may be reused by an exact retry.
        finally:
            temporary.unlink()
    if not _matches(path, content):
        raise ValueError("conflicting native service file")
    _sync(path.parent)


def install_files():
    """Publish root-controlled unit inputs after the installer has checked the host."""
    if os.geteuid() != 0:
        raise PermissionError("native service setup requires root")
    broker_startup.protected(PYTHON)
    files = manifest()
    for path, content in files.items():
        broker_startup.protected(path.parent)
        if os.path.lexists(path) and not _matches(path, content):
            raise ValueError("conflicting native service file")
    for path, content in files.items():
        _publish(path, content)
