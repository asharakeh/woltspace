"""Prepare the fixed host files used by the one-time native service setup."""

import os
import stat
import subprocess
import tempfile
from pathlib import Path

from . import broker_startup, native_bootstrap

UNIT_NAME = "woltspace-isolation.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
USERS_PATH = Path("/etc/sysusers.d/woltspace-isolation.conf")
DIRS_PATH = Path("/etc/tmpfiles.d/woltspace-isolation.conf")
BOOTSTRAP_PATH = Path("/etc/woltspace/native-bootstrap.py")
SYSTEMCTL = Path("/usr/bin/systemctl")
SYSUSERS = Path("/usr/bin/systemd-sysusers")
TMPFILES = Path("/usr/bin/systemd-tmpfiles")

UNIT = f"""[Unit]
Description=Protected Woltspace lodge
After=systemd-tmpfiles-setup.service
Requires=systemd-tmpfiles-setup.service
StartLimitIntervalSec=120
StartLimitBurst=3

[Service]
Type=notify
NotifyAccess=main
ExecCondition={native_bootstrap.SYSTEM_PYTHON} -IBS {BOOTSTRAP_PATH} check-mode
ExecStart={native_bootstrap.SYSTEM_PYTHON} -IBS {BOOTSTRAP_PATH} serve
Restart=on-failure
RestartSec=4
KillMode=mixed
TimeoutStartSec=45
TimeoutStopSec=20
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_ADMIN CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
""".encode()

USERS = b"""u woltspace-broker - \"Woltspace policy service\" /nonexistent
u woltspace-worker - \"Woltspace worker\" /nonexistent
u woltspace-node - \"Woltspace lodge service\" /var/lib/woltspace-node
u woltspace-owner-bridge - \"Woltspace owner interface\" /nonexistent
"""

DIRS = b"""d /var/lib/woltspace-node 0700 woltspace-node woltspace-node -
d /var/lib/woltspace-secrets 0700 woltspace-broker woltspace-broker -
d /var/lib/woltspace-private-folders 0700 woltspace-broker woltspace-broker -
d /var/lib/woltspace-workspaces 0700 woltspace-broker woltspace-broker -
d /run/woltspace-shared 0755 root root -
d /etc/woltspace/migration 0700 root root -
d /etc/woltspace/protected-lodges 0755 root root -
"""


def manifest():
    """Inputs to one supervised Linux install, with every persistent path explicit."""
    return {BOOTSTRAP_PATH: Path(native_bootstrap.__file__).read_bytes(),
            USERS_PATH: USERS, DIRS_PATH: DIRS, UNIT_PATH: UNIT}


def _matches(path, expected, mode=0o644):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        return (stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid) == (0, 0)
                and stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1
                and stream.read(len(expected) + 1) == expected)


def _sync(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(path, content, mode=0o644):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".woltspace-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                pass  # A matching installed entry may be reused by an exact retry.
        finally:
            temporary.unlink()
    if not _matches(path, content, mode):
        raise ValueError("conflicting native service file")
    _sync(path.parent)


def install_files():
    """Publish root-controlled unit inputs after the installer has checked the host."""
    if os.geteuid() != 0:
        raise PermissionError("native service setup requires root")
    native_bootstrap.verify_tree()
    files = manifest()
    for path, content in files.items():
        if not os.path.lexists(path.parent):
            broker_startup.protected(path.parent.parent)
            path.parent.mkdir(mode=0o755, exist_ok=True)
        broker_startup.protected(path.parent)
        if os.path.lexists(path) and not _matches(path, content):
            raise ValueError("conflicting native service file")
    for path, content in files.items():
        _publish(path, content)


def _command(executable, *arguments):
    broker_startup.protected(executable)
    subprocess.run([str(executable), *map(str, arguments)], check=True, cwd="/", timeout=45,
                   env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def prepare_host():
    """Check the host and enroll the service accounts and directories, before any lodge enrollment."""
    from . import isolation_host_check, native_accounts, native_service_config

    if os.geteuid() != 0:
        raise PermissionError("native service setup requires root")
    if any(check.status == "fail" for check in isolation_host_check.run_host_check()):
        raise ValueError("native service host is unavailable")
    operator = native_service_config.operator_name()  # the enrolled human login, pinned with the roles
    install_files()
    native_accounts.prepare(operator)  # durable intent while every name is absent, or an exact prior enrollment
    _command(SYSUSERS, USERS_PATH)  # allocates by name: an existing 990 or 991 elsewhere is no obstacle
    native_accounts.complete(operator)  # pins exact uid and gid per role and the operator before any use
    _command(TMPFILES, "--create", DIRS_PATH)


def install_native():
    """Install the one native service for a fresh, restored or migrated lodge."""
    from . import native_service, native_service_config

    prepare_host()
    native_service.enroll_fresh(native_service_config.load())
    _command(SYSTEMCTL, "daemon-reload")
    _command(SYSTEMCTL, "enable", UNIT_NAME)
    if native_service._enabled():
        _command(SYSTEMCTL, "start", UNIT_NAME)


def uninstall_native():
    """Stop and remove only the installed unit inputs. Keep enrollment and data."""
    if os.geteuid() != 0:
        raise PermissionError("native service setup requires root")
    files = manifest()
    for path, content in files.items():
        broker_startup.protected(path.parent)
        if os.path.lexists(path) and not _matches(path, content):
            raise ValueError("conflicting native service file")
    if UNIT_PATH.exists():
        _command(SYSTEMCTL, "disable", "--now", UNIT_NAME)
    for path in files:
        if path.exists():
            path.unlink()
            _sync(path.parent)
    _command(SYSTEMCTL, "daemon-reload")
