import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import cli, isolation_host_check as host


def user(name, uid, gid):
    return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid)


def group(name, gid):
    return SimpleNamespace(gr_name=name, gr_gid=gid)


@pytest.fixture
def host_probes(monkeypatch):
    users, groups = [user("node-test", 12301, 12301)], [group("node-test", 12301), group("wheel", 12302)]

    def index(entries, field):
        def lookup(key):
            return {getattr(entry, field): entry for entry in reversed(entries)}[key]
        return lookup

    for module, entries, operations in (
        (host.pwd, users, {"getpwuid": "pw_uid", "getpwnam": "pw_name"}),
        (host.grp, groups, {"getgrgid": "gr_gid", "getgrnam": "gr_name"}),
    ):
        for method, field in operations.items():
            monkeypatch.setattr(module, method, index(entries, field))
    monkeypatch.setattr(host.pwd, "getpwall", lambda: users)
    monkeypatch.setattr(host.grp, "getgrall", lambda: groups)
    monkeypatch.setattr(host.os, "getgrouplist", lambda name, gid: [gid])
    monkeypatch.setattr(host.platform, "system", lambda: "Linux")
    monkeypatch.setattr(host.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(host, "_landlock_abi", lambda: 6)
    monkeypatch.setattr(host, "_systemd", lambda: True)
    monkeypatch.setattr(host, "_runtime", lambda: (True, True))
    monkeypatch.setattr(host, "_mount_types", lambda: {Path("/"): "ext4"})
    monkeypatch.setattr(host, "_target_available", lambda *args: True)
    monkeypatch.setattr(host, "_install_root_check", lambda: host._check("install-root-trust", True, "fixture"))
    monkeypatch.setattr(host.native_accounts, "available", lambda role: role not in unavailable)  # tested apart
    return users, groups


unavailable = set()


def test_install_root_check_refuses_existing_acl_and_reports_host_prerequisite(tmp_path, monkeypatch):
    installed = tmp_path / "python"
    installed.mkdir()

    def reject(root):
        assert root == installed
        raise host.native_bootstrap._UnsafeInstallation("tree-acl")

    monkeypatch.setattr(host.native_bootstrap, "INSTALL_ROOT", installed)
    monkeypatch.setattr(host.native_bootstrap, "verify_tree", reject)
    check = host._install_root_check()
    assert check.name == "install-root-trust" and check.status == "fail"
    assert "no POSIX ACLs" in check.detail


def test_cli_checks_supported_host_even_with_feature_off(host_probes, monkeypatch, capsys):
    users, groups = host_probes
    users.append(user("systemd-oom", 990, 990))  # fixed ids taken by others no longer matter
    groups.append(group("systemd-oom", 990))
    monkeypatch.setenv("WOLTSPACE_FEATURE_ISOLATION", "false")
    assert cli.main(["isolation-host-check", "--node-user", "node-test", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    statuses = {row["name"]: row["status"] for row in report["checks"]}
    assert report["ok"] and statuses.pop("node-sudo-policy") == "warn"
    assert statuses and set(statuses.values()) == {"pass"}


def test_cli_refuses_incompatible_features_and_id_conflicts(host_probes, monkeypatch, capsys):
    monkeypatch.setattr(host.native_accounts, "available", lambda role: role not in {"service", "worker"})
    monkeypatch.setattr(host, "_landlock_abi", lambda: 5)
    monkeypatch.setattr(host, "_systemd", lambda: False)
    monkeypatch.setattr(host, "_runtime", lambda: (False, False))
    monkeypatch.setattr(host.os, "getgrouplist", lambda name, gid: [gid, 12302])
    assert cli.main(["isolation-host-check", "--node-user", "node-test", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["ok"]
    assert {row["name"] for row in report["checks"] if row["status"] == "fail"} == {
        "landlock", "systemd", "system-python", "libseccomp", "account-service", "account-worker", "node-admin-groups",
    }


@pytest.mark.parametrize(("system", "machine"), [("Darwin", "arm64"), ("Linux", "aarch64")])
def test_unsupported_platform_does_not_query_landlock(host_probes, monkeypatch, system, machine):
    monkeypatch.setattr(host.platform, "system", lambda: system)
    monkeypatch.setattr(host.platform, "machine", lambda: machine)
    monkeypatch.setattr(host, "_landlock_abi", lambda: pytest.fail("unsupported syscall architecture"))
    assert any(check.status == "fail" for check in host.run_host_check())


def test_targets_use_safe_existing_ancestor_and_longest_mount(tmp_path, monkeypatch):
    checked = []

    def verify(path):
        checked.append(path)
        path.resolve(strict=True)

    monkeypatch.setattr(host.broker_startup, "protected", verify)
    mounts = {Path("/"): "ext4", tmp_path: "nfs"}
    assert not host._target_available(tmp_path / "missing" / "target", (0, 0), None, mounts)
    assert checked == [tmp_path]
    mounts[tmp_path] = "tmpfs"
    assert host._target_available(tmp_path / "missing" / "target", (0, 0), None, mounts)
    assert host._target_available(tmp_path / "missing" / "target", None, None, mounts)  # absent: no owner yet
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    st = target.stat()
    assert host._target_available(target, (st.st_uid, st.st_gid), 0o700, mounts)  # the enrolled owner, own gid
    assert not host._target_available(target, (st.st_uid, st.st_gid + 1), 0o700, mounts)
    assert not host._target_available(target, None, 0o700, mounts)  # existing, but nothing is enrolled
    assert not host._target_available(target, (st.st_uid, st.st_gid), 0o711, mounts)
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path / "nonexistent")
    assert not host._target_available(alias, (0, 0), None, mounts)
    assert not host._target_available(alias / "target", (0, 0), None, mounts)


def test_only_trusted_python_is_executed_in_a_clean_environment(tmp_path, monkeypatch):
    unsafe = tmp_path / "unsafe"
    safe = tmp_path / "python"
    unsafe.touch()
    safe.touch()
    monkeypatch.setattr(host, "PYTHONS", (unsafe, safe))

    def verify(path):
        if path == unsafe:
            raise ValueError("untrusted interpreter")

    def execute(args, *, env, capture_output, text, timeout):
        assert args[:3] == [str(safe), "-IBS", "-c"]
        assert env == {"PATH": "/usr/bin:/bin", "LANG": "C"} and timeout == 5
        assert capture_output and text
        return SimpleNamespace(stdout="1\n", returncode=1)  # import of libseccomp failed

    monkeypatch.setattr(host.broker_startup, "protected", verify)
    monkeypatch.setattr(host.subprocess, "run", execute)
    assert host._runtime() == (True, False)
