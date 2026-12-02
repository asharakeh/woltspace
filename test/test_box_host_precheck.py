import json
import os
from pathlib import Path
import subprocess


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
        'test "$1 $2 $3 $4 $5 $6" = '
        '"--host unix:///var/run/docker.sock inspect --type container --format" || exit 2\n'
        'test "$8 $9" = "-- fixture-box" || exit 2\n'
        'exec /bin/cat "$DOCKER_FIXTURE"\n'
    )
    docker.chmod(0o700)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("DOCKER_FIXTURE", str(fixture))
    uid = os.getuid() or 65534
    gid = os.getgid() or 65534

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
            ["/bin/sh", str(SCRIPT), "fixture-box", str(retained), str(staging), str(uid), str(gid)],
            capture_output=True, text=True, check=False,
        )
        assert result.stderr == ""
        for private in (str(tmp_path), "synthetic-secret", "/private/"):
            assert private not in result.stdout
        return result, result.stdout.splitlines()

    result, lines = probe("1024", claude)
    assert result.returncode == 2 | 8  # synthetic parents deliberately lack the required ownership or access
    assert "box_running=yes" in lines
    assert "ports_ok=yes" in lines
    assert "separate_binds=yes" in lines
    assert "retained_mode=0710" in lines and "staging_mode=0710" in lines
    assert "disk_ok=yes" in lines
    counts = {key: int(value) for line in lines if "_bytes=" in line for key, value in [line.split("=")]}
    assert counts["required_bytes"] == 6 * counts["working_bytes"] + counts["margin_bytes"]
    assert counts["margin_bytes"] * 5 >= 6 * counts["working_bytes"]
    assert "blocked_repos=2" in lines
    assert [line for line in lines if line.startswith("repo=")] == ['repo="checkout"', 'repo="primary"']
    assert "ready=no" in lines

    (worktree / "gitdir").unlink()
    (wolts / "checkout/.git").unlink()
    result, lines = probe("0", wolts / "plain")
    assert result.returncode == 1 | 2
    assert "ports_ok=no" in lines and "separate_binds=no" in lines
    assert "blocked_repos=0" in lines and "git_ok=yes" in lines

    sparse = claude / "large"
    usage = os.statvfs(claude)
    with sparse.open("wb") as stream:
        stream.truncate(usage.f_bavail * usage.f_frsize + 4096)
    result, lines = probe("1024", claude)
    assert result.returncode == 2 | 4
    assert "disk_ok=no" in lines
