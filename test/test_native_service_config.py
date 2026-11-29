import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import native_service_config as config


@pytest.fixture
def record(monkeypatch):
    users = {config.NODE: (980, 980, "/usr/sbin/nologin"), config.BRIDGE: (981, 981, "/usr/sbin/nologin"),
             "operator": (1101, 1101, "/bin/bash")}

    def user(name):
        uid, gid, shell = users[name]
        return SimpleNamespace(pw_uid=uid, pw_gid=gid, pw_shell=shell)

    monkeypatch.setattr(config.pwd, "getpwnam", user)
    monkeypatch.setattr(os, "getgrouplist", lambda _name, gid: [gid])
    return {
        "schema": 1, "lodge_id": "a" * 32, "operator": "operator", "data_root": "/home/operator/lodge",
        "managed_prefix": "/home/operator/lodge/wolts", "cover": "/home/operator",
        "workspaces": "/var/lib/woltspace-workspaces", "communal": "/home/operator/lodge/shared",
        "communal_identity": [12, 42, 991, 991], "communal_read_only": True, "owner_port": 881,
    }


@pytest.mark.parametrize(("field", "value"), [
    ("schema", True), ("lodge_id", "alpha"), ("owner_port", 1080), ("cover", "/"), ("cover", "/home/other"),
    ("data_root", "home/operator/lodge"), ("data_root", "//home/operator/lodge"),
    ("managed_prefix", "/home/operator/lodge/../lodge/wolts"),
    ("workspaces", "/home/operator/private"), ("communal", "/srv/shared"),
    ("communal", "/home/operator/lodge/wolts/alpha"), ("communal_read_only", 1),
    ("communal_read_only", False),
    ("communal_identity", [12, True, 1, 1]), ("operator", config.NODE),
    ("operator", "missing"), ("unexpected", "value"),
])
def test_rejects_unbound_settings_and_ambiguous_types(record, field, value):
    record[field] = value
    with pytest.raises(ValueError, match="native isolation service configuration unavailable"):
        config._decode(json.dumps(record).encode())


def test_loads_a_root_owned_bounded_regular_config(record, tmp_path, monkeypatch):
    source = tmp_path / "service.json"
    source.write_text(json.dumps(record))
    parent_checks = []
    monkeypatch.setattr(config.broker_startup, "protected", parent_checks.append)
    reported = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0, st_nlink=1)
    with monkeypatch.context() as isolated:
        isolated.setattr(config.os, "fstat", lambda _fd: reported)
        parsed = config.load(source)
        assert parsed.node == config.Account(980, 980)
        assert parsed.bridge == config.Account(981, 981)
        assert parsed.operator == config.Account(1101, 1101)
        assert parsed.cover == Path("/home/operator")
        assert parsed.communal_identity == (12, 42, 991, 991)
        reported.st_mode = stat.S_IFREG | 0o644
        with pytest.raises(ValueError, match="native isolation service configuration unavailable"):
            config.load(source)
    assert parent_checks == [tmp_path, tmp_path]


def test_root_service_rejects_wrong_account_groups(record, monkeypatch):
    monkeypatch.setattr(os, "getgrouplist", lambda _name, gid: [gid, 42])
    with pytest.raises(ValueError, match="native isolation service configuration unavailable"):
        config._decode(json.dumps(record).encode())


@pytest.mark.parametrize("name", [config.NODE, config.BRIDGE])
def test_root_service_refuses_login_shells_for_supervised_accounts(record, monkeypatch, name):
    read_user = config.pwd.getpwnam

    def login_user(account):
        enrolled = read_user(account)
        if account == name:
            return SimpleNamespace(pw_uid=enrolled.pw_uid, pw_gid=enrolled.pw_gid, pw_shell="/bin/bash")
        return enrolled

    monkeypatch.setattr(config.pwd, "getpwnam", login_user)
    with pytest.raises(ValueError, match="native isolation service configuration unavailable"):
        config._decode(json.dumps(record).encode())


def test_root_config_refuses_links_and_bounds_reads(record, tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.write_text(json.dumps(record))
    linked = tmp_path / "linked"
    linked.symlink_to(source)
    monkeypatch.setattr(config.broker_startup, "protected", lambda _: None)
    with pytest.raises(ValueError, match="native isolation service configuration unavailable"):
        config.load(linked)
    source.write_bytes(b" " * (config.MAX_CONFIG + 1))
    with monkeypatch.context() as isolated:
        inspected = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0, st_nlink=1)
        isolated.setattr(config.os, "fstat", lambda _fd: inspected)
        with pytest.raises(ValueError, match="native isolation service configuration unavailable"):
            config.load(source)
