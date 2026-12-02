import json
import os
from pathlib import Path
import subprocess
import runpy
from types import SimpleNamespace

import pytest


DIGEST = "sha256:" + "a" * 64
SCRIPT = Path(__file__).parent / "box-migration-fixture/host-precheck.sh"


def test_box_host_precheck_reports_blockers_without_disclosing_host_paths(tmp_path, monkeypatch):
    retained = tmp_path / "retained"
    staging = tmp_path / "staging"
    retained.mkdir(mode=0o710)
    staging.mkdir(mode=0o710)
    wolts, claude = retained / "wolts", retained / "claude"
    wolts.mkdir()
    claude.mkdir()
    (claude / "credential").write_text("synthetic-secret")
    (wolts / "plain/.git").mkdir(parents=True)
    worktree = wolts / "primary/.git/worktrees/linked"
    worktree.mkdir(parents=True)
    (worktree / "gitdir").write_text("/private/linked/path")
    (wolts / "checkout").mkdir()
    (wolts / "checkout/.git").write_text("gitdir: /private/checkout/path")

    fixture = tmp_path / "inspection"
    docker = tmp_path / "docker"
    docker.write_text(
        '#!/bin/sh\n'
        'if [ "$3" = image ]; then\n'
        '    exec /bin/cat "$DOCKER_VOLUMES"\n'
        'fi\n'
        'if [ "$3" = run ]; then\n'
        '    test "$4 $5 $6 $7 $8 $9 ${10}" = '
        '"--rm --pull=never --read-only --network=none --no-healthcheck --cap-drop=ALL --security-opt=no-new-privileges" || exit 2\n'
        '    shift 10\n'
        f'    test "$*" = "--user=0:0 --env=LD_PRELOAD= --env=LD_LIBRARY_PATH= --env=LD_AUDIT= --env=GLIBC_TUNABLES= --entrypoint=/usr/bin/python3 -i {DIGEST} -IBS -" || exit 2\n'
        '    /bin/cat >/dev/null\n'
        '    if [ "$DOCKER_BAD_OUTPUT" = yes ]; then\n'
        '        printf "image_trust_ok=yes\\nprivate=/private/path\\n"\n'
        '    else\n'
        '        printf "image_trust_ok=no\\nimage_fixture_free_dispatch=no\\n"\n'
        '    fi\n'
        '    exit 1\n'
        'fi\n'
        'test "$1 $2 $3 $4 $5 $6" = '
        '"--host unix:///var/run/docker.sock inspect --type container --format" || exit 2\n'
        'test "$8 $9" = "-- fixture-box" || exit 2\n'
        'exec /bin/cat "$DOCKER_FIXTURE"\n'
    )
    docker.chmod(0o700)
    volumes = tmp_path / "volumes.json"
    volumes.write_text("null")
    monkeypatch.setenv("DOCKER_VOLUMES", str(volumes))
    monkeypatch.setenv("DOCKER_FIXTURE", str(fixture))
    uid = os.getuid() or 65534
    gid = os.getgid() or 65534

    script = tmp_path / "host-precheck.sh"
    script.write_text(SCRIPT.read_text().replace('"/usr/bin/docker"', json.dumps(str(docker))))
    script.with_name("image-census.py").write_bytes(SCRIPT.with_name("image-census.py").read_bytes())

    def probe(threshold, claude_source):
        output = [
            True, {"net.ipv4.ip_unprivileged_port_start": threshold},
            [
                {"Type": "bind", "RW": True, "Destination": "/workspace/wolts", "Source": str(wolts)},
                {"Type": "bind", "RW": True, "Destination": "/home/node/.claude", "Source": str(claude_source)},
            ],
        ]
        fixture.write_text("".join(json.dumps(value) + "\n" for value in output))
        result = subprocess.run(
            ["/bin/sh", str(script), "fixture-box", str(retained), str(staging), str(uid), str(gid), DIGEST],
            capture_output=True, text=True, check=False,
        )
        assert result.stderr == ""
        for private in (str(tmp_path), "synthetic-secret", "/private/"):
            assert private not in result.stdout
        return result, result.stdout.splitlines()

    result, lines = probe("1024", claude)
    assert result.returncode == 2 | 8 | 16  # synthetic parents deliberately lack the required ownership or access
    assert "box_running=yes" in lines
    assert "ports_ok=yes" in lines
    assert "separate_binds=yes" in lines
    assert "retained_mode=0710" in lines and "staging_mode=0710" in lines
    assert "disk_ok=yes" in lines
    counts = {key: int(value) for line in lines if "_bytes=" in line for key, value in [line.split("=")]}
    assert counts["required_bytes"] == 6 * counts["working_bytes"] + counts["margin_bytes"]
    assert counts["margin_bytes"] * 5 >= 6 * counts["working_bytes"]
    assert "blocked_repos=2" in lines
    assert all("checkout" not in line and "primary" not in line for line in lines)
    assert "image_trust_ok=no" in lines
    assert "image_fixture_free_dispatch=no" in lines
    assert "image_ok=no" in lines and "ready=no" in lines

    (worktree / "gitdir").unlink()
    (wolts / "checkout/.git").unlink()
    result, lines = probe("0", wolts / "plain")
    assert result.returncode == 1 | 2 | 16
    assert "ports_ok=no" in lines and "separate_binds=no" in lines
    assert "blocked_repos=0" in lines and "git_ok=yes" in lines

    sparse = claude / "large"
    usage = os.statvfs(claude)
    with sparse.open("wb") as stream:
        stream.truncate(usage.f_bavail * usage.f_frsize + 4096)
    result, lines = probe("1024", claude)
    assert result.returncode == 2 | 4 | 16
    assert "disk_ok=no" in lines


    monkeypatch.setenv("DOCKER_BAD_OUTPUT", "yes")
    _, lines = probe("1024", claude)
    assert not any(line.startswith("image_trust_ok=") for line in lines)

    monkeypatch.delenv("DOCKER_BAD_OUTPUT")
    volumes.write_text('{"/fixture": {}}')
    result, lines = probe("1024", claude)
    assert result.returncode == 2 | 4 | 16
    assert "image_ok=no" in lines
    assert not any(line.startswith("image_trust_ok=") for line in lines)


def test_image_census_checks_synthetic_trust_chain_and_fixture_markers(tmp_path, monkeypatch):
    census = runpy.run_path(str(SCRIPT.with_name("image-census.py")))
    trusted = census["trusted"]
    fixture_status = census["fixture_status"]
    package = tmp_path / "package"
    package.mkdir(mode=0o755)
    launcher = package / "protected_launcher.py"
    launcher.write_text('enabled = getattr(config, "SPAWN_PROBE", False)\n')
    link = tmp_path / "launcher"
    link.symlink_to(launcher.relative_to(tmp_path))

    # Emulate root ownership in the non-root safe-test runner, while retaining
    # real file types, modes and symlink resolution.
    original_lstat = Path.lstat
    foreign = set()

    def root_owned(path):
        info = original_lstat(path)
        mode = info.st_mode if path.is_relative_to(tmp_path) else 0o40755
        return SimpleNamespace(st_uid=int(path in foreign), st_gid=0, st_mode=mode)

    monkeypatch.setattr(Path, "lstat", root_owned)
    acl_paths = set()
    monkeypatch.setattr(os, "listxattr", lambda path: ["system.posix_acl_default"] if path in acl_paths else [])
    assert trusted(link, set()) is None

    foreign.add(launcher)
    with pytest.raises(ValueError):
        trusted(link, set())
    foreign.clear()
    package.chmod(0o775)
    with pytest.raises(ValueError):
        trusted(link, set())
    package.chmod(0o755)
    acl_paths.add(package)
    with pytest.raises(ValueError):
        trusted(link, set())

    assert fixture_status(tmp_path, package) == (True, True)
    monkeypatch.setenv("SPAWN_PROBE", "0")
    assert fixture_status(tmp_path, package) == (True, False)
    monkeypatch.delenv("SPAWN_PROBE")
    launcher.write_text("BOX_STARTUP_DIAGNOSTICS = True\n")
    marker = tmp_path / "etc/woltspace/stock-fixture"
    marker.parent.mkdir(parents=True)
    marker.symlink_to("missing")
    assert fixture_status(tmp_path, package) == (False, False)


@pytest.mark.parametrize("unsafe", ["loader-alias", "shell-target"])
def test_image_census_rejects_unsafe_interpreter_paths(tmp_path, monkeypatch, unsafe):
    census = runpy.run_path(str(SCRIPT.with_name("image-census.py")))
    root = tmp_path / "image"
    venv = root / "opt/woltspace/tools/woltspace"
    package = venv / "lib/python3.13/site-packages/woltspace"
    for path in (
        root / "usr/bin/python3", root / "usr/bin/tini", root / "usr/bin/dash",
        root / "usr/local/bin/woltspace", root / "usr/local/bin/woltspace-python",
        root / "workspace/woltspace", root / "etc/profile.d/woltspace-path.sh",
        root / "etc/tmux.conf", root / "etc/woltspace/isolation.json",
        root / "etc/woltspace/isolation-mode", root / "etc/woltspace/accounts.json",
        root / "etc/claude-code/managed-settings.json",
        root / "usr/local/share/woltspace/protected-box", root / "opt/claude/claude",
        venv / "bin/python", venv / "pyvenv.cfg",
        *(package / f"{module}.py" for module in (
            "native_service", "broker_startup", "protected_launcher", "protected_stock", "protected_claude",
        )),
        root / "usr/lib/ld.so",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    (root / "bin").symlink_to("usr/bin")
    (root / "usr/bin/sh").symlink_to("dash")
    alias = root / "lib64"
    alias.symlink_to("usr/lib")

    original_lstat = Path.lstat
    foreign = set()

    def root_owned(path):
        info = original_lstat(path)
        mode = info.st_mode if path.is_relative_to(root) else 0o40755
        return SimpleNamespace(st_uid=int(path in foreign), st_gid=0, st_mode=mode)

    monkeypatch.setattr(Path, "lstat", root_owned)
    monkeypatch.setattr(os, "listxattr", lambda path: [])
    assert census["trusted_layout"](root, package) > 0

    if unsafe == "loader-alias":
        foreign.add(alias)
    else:
        (root / "usr/bin/dash").chmod(0o775)
    with pytest.raises(ValueError):
        census["trusted_layout"](root, package)
