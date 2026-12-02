import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import native_accounts
from woltspace import native_service_config as config

NODE = native_accounts.ROLES["node"]
ROLES = {"service": config.Account(982, 982), "worker": config.Account(983, 984), "node": config.Account(980, 980),
         "bridge": config.Account(981, 981)}


@pytest.fixture
def record(monkeypatch):
    monkeypatch.setattr(config.native_accounts, "load", lambda: dict(ROLES))  # exact enrollment: tested apart
    pinned = {"operator": config.Account(1101, 1101)}

    def load_operator(name):
        if name not in pinned:
            raise ValueError("native service accounts unavailable")
        return pinned[name]
    monkeypatch.setattr(config.native_accounts, "load_operator", load_operator)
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
    ("communal_identity", [12, True, 1, 1]), ("operator", NODE), ("operator", "shares-worker-gid"),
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
        assert (parsed.service, parsed.worker) == (config.Account(982, 982), config.Account(983, 984))
        assert parsed.cover == Path("/home/operator")
        assert parsed.communal_identity == (12, 42, 991, 991)
        reported.st_mode = stat.S_IFREG | 0o644
        with pytest.raises(ValueError, match="native isolation service configuration unavailable"):
            config.load(source)
    assert parent_checks == [tmp_path, tmp_path]


def test_config_needs_a_live_exact_enrollment(record, monkeypatch):
    def drifted():
        raise ValueError("native service accounts unavailable")

    monkeypatch.setattr(config.native_accounts, "load", drifted)
    with pytest.raises(ValueError, match="native service accounts unavailable"):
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


def test_default_home_view_is_independent_of_physical_storage(record, monkeypatch):
    monkeypatch.setattr(config.pwd, "getpwnam",
                        lambda _: SimpleNamespace(pw_uid=1101, pw_gid=1101, pw_dir="/home/operator"))
    record.update(schema=2, data_root="/var/lib/lodge", managed_prefix="/var/lib/lodge/wolts",
                  communal="/var/lib/lodge/shared", logical_prefix="/home/operator/.woltspace/wolts")
    parsed = config._decode(json.dumps(record).encode())
    assert parsed.managed_prefix == Path("/var/lib/lodge/wolts")
    assert parsed.logical_prefix == Path("/home/operator/.woltspace/wolts")
    record["logical_prefix"] = "/home/operator/other/wolts"
    with pytest.raises(ValueError, match="configuration unavailable"):
        config._decode(json.dumps(record).encode())
