import os
from configparser import ConfigParser

import pytest

from woltspace import native_systemd as setup


def test_unit_and_fixed_accounts_match_managed_service_paths():
    unit = ConfigParser(interpolation=None)
    unit.read_string(setup.UNIT.decode())
    bootstrap = f"{setup.native_bootstrap.SYSTEM_PYTHON} -IBS {setup.BOOTSTRAP_PATH}"
    assert unit["Service"]["ExecStart"] == f"{bootstrap} serve"
    assert unit["Service"]["Type"] == "notify" and unit["Service"]["NotifyAccess"] == "main"
    assert unit["Service"]["ExecCondition"] == f"{bootstrap} check-mode"
    assert unit["Service"]["KillMode"] == "mixed"
    assert unit["Service"]["NoNewPrivileges"] == "yes"
    assert b"u woltspace-broker - " in setup.USERS and b"u woltspace-worker - " in setup.USERS  # allocated by name
    assert not any(line.split()[2] != b"-" for line in setup.USERS.splitlines())
    assert b"/var/lib/woltspace-workspaces 0700" in setup.DIRS
    assert set(setup.manifest()) == {setup.BOOTSTRAP_PATH, setup.UNIT_PATH, setup.USERS_PATH, setup.DIRS_PATH}


def test_host_files_publish_once_and_preserve_conflicts(tmp_path, monkeypatch):
    first, second = tmp_path / "unit", tmp_path / "users"
    inputs = {first: b"known unit\n", second: b"known users\n"}
    second.write_text("administrator content\n")
    with monkeypatch.context() as isolated:
        isolated.setattr(setup.os, "geteuid", lambda: 0)
        isolated.setattr(setup, "manifest", lambda: inputs)
        isolated.setattr(setup.broker_startup, "protected", lambda _: None)
        isolated.setattr(setup.native_bootstrap, "verify_tree", lambda: None)
        isolated.setattr(setup, "_matches", lambda path, content, mode=0o644: (
            path.read_bytes() == content and (path.stat().st_mode & 0o777) == mode))
        with pytest.raises(ValueError, match="conflicting native service file"):
            setup.install_files()
        assert not first.exists() and second.read_text() == "administrator content\n"
        second.unlink()
        setup.install_files()
        inodes = [path.stat().st_ino for path in inputs]
        setup.install_files()
    assert set(tmp_path.iterdir()) == set(inputs)
    assert [path.stat().st_ino for path in inputs] == inodes
    assert all(path.read_bytes() == data and path.stat().st_mode & 0o777 == 0o644 for path, data in inputs.items())


def test_install_requires_root_before_opening_any_host_file(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1)
    monkeypatch.setattr(setup.native_bootstrap, "verify_tree", lambda: pytest.fail("opened installation"))
    with pytest.raises(PermissionError):
        setup.install_files()


@pytest.mark.parametrize("enabled", [True, False])
def test_install_enrolls_before_enabling_and_starts_only_when_chosen(monkeypatch, enabled):
    from woltspace import (
        isolation_host_check,
        native_accounts,
        native_service,
        native_service_config,
    )

    events = []
    monkeypatch.setattr(setup.os, "geteuid", lambda: 0)
    monkeypatch.setattr(isolation_host_check, "run_host_check", list)
    monkeypatch.setattr(native_service_config, "read_private_file", lambda *_: b"enrolled")
    monkeypatch.setattr(native_service_config, "load", lambda: "enrolled")
    monkeypatch.setattr(setup, "install_files", lambda: events.append(("files",)))
    monkeypatch.setattr(setup, "_command", lambda *args: events.append(args))
    monkeypatch.setattr(native_service, "enroll_fresh", lambda config: events.append((config,)))
    monkeypatch.setattr(native_service_config, "operator_name", lambda: "owner")
    monkeypatch.setattr(native_accounts, "prepare", lambda operator: events.append(("accounts-pending", operator)))
    monkeypatch.setattr(native_accounts, "complete", lambda operator: events.append(("accounts-enrolled", operator)))
    monkeypatch.setattr(native_service, "_enabled", lambda: enabled)
    setup.install_native()
    assert events == [("files",), ("accounts-pending", "owner"), (setup.SYSUSERS, setup.USERS_PATH),
                      ("accounts-enrolled", "owner"),
                      (setup.TMPFILES, "--create", setup.DIRS_PATH),
                      ("enrolled",), (setup.SYSTEMCTL, "daemon-reload"), (setup.SYSTEMCTL, "enable", setup.UNIT_NAME),
                      *([(setup.SYSTEMCTL, "start", setup.UNIT_NAME)] if enabled else [])]


def test_the_start_timeout_covers_every_bounded_startup_step():
    from woltspace import broker_startup, owner_startup

    timeout = int(next(line for line in setup.UNIT.decode().splitlines() if line.startswith("TimeoutStartSec="))[16:])
    steps = 2 * broker_startup.READY_SECONDS + owner_startup.READY_SECONDS + broker_startup.NATIVE_READY_SECONDS
    assert timeout > steps + 10  # broker, launcher, bridge and node readiness, plus room for setup and the bind proof
