"""Actual-age stage proof for the disposable protected backup lane."""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from woltspace import backup, protected_backup as protected

DATA = Path("/workspace/wolts")
POLICY = Path("/var/lib/woltspace-secrets")
FOLDERS = Path("/var/lib/woltspace-private-folders")
STORE = Path("/var/lib/woltspace-workspaces")
PROOF = Path("/pair-proof")
IDENTITY = PROOF / "synthetic.agekey"
PRINCIPAL = "p-" + "a" * 32
TAG = "workspace-stage"
PAYLOAD = b"synthetic workspace executable\n"


def metadata(path):
    info = path.lstat()
    return info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)


def owned_directory(path, owner, mode):
    path.mkdir(exist_ok=True, mode=mode)
    os.chown(path, *owner)
    path.chmod(mode)


def write():
    assert not any(STORE.iterdir())
    owned_directory(STORE, protected.SERVICE, 0o700)
    owned_directory(STORE / PRINCIPAL, protected.SERVICE, 0o700)
    workspace = STORE / PRINCIPAL / "w"
    owned_directory(workspace, protected.WORKER, 0o750)
    owned_directory(workspace / ".git", protected.WORKER, 0o700)
    (workspace / "run").write_bytes(PAYLOAD)
    os.chown(workspace / "run", *protected.WORKER)
    (workspace / "run").chmod(0o510)
    for name, target in (("catalog", ".git"), ("execute", "catalog/../run")):
        (workspace / name).symlink_to(target)
        os.chown(workspace / name, *protected.WORKER, follow_symlinks=False)
    os.environ["WOLTSPACE_BACKUP_AGE_RECIPIENT"] = subprocess.check_output(
        ["age-keygen", "-y", str(IDENTITY)], text=True).strip()
    import pwd

    node = pwd.getpwnam("node")
    archive, digest = protected._backup_pair(
        DATA, POLICY, FOLDERS, PROOF, TAG, lambda tag: protected._node_backup(DATA, PROOF, tag, node),
        workspace_store=STORE, workspace_ids=(PRINCIPAL,))
    with archive.open("rb") as stream:
        assert stream.readline() == backup.AGE_HEADER
    print(digest)


def verify(digest):
    POLICY.chmod(0o700)
    FOLDERS.chmod(0o700)
    normal = PROOF / backup.archive_name(TAG, encrypted=True)
    archive = PROOF / f"protected-{TAG}.tar.gz.age"
    with normal.open("rb") as stream:
        assert stream.readline() == backup.AGE_HEADER
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    target = DATA / "ready"
    args = (DATA, POLICY, FOLDERS, target, normal, archive, digest, IDENTITY.read_bytes())
    with protected.stage_restore(*args) as staged:
        assert staged.pair_id == TAG and not staged.promoting
        roots = staged.workspaces
        work = roots / PRINCIPAL / "w"
        assert metadata(roots.parent) == (0, 0, 0o700)
        assert metadata(roots) == metadata(roots / PRINCIPAL) == (*protected.SERVICE, 0o700)
        assert metadata(work) == (*protected.WORKER, 0o750)
        assert metadata(work / "run") == (*protected.WORKER, 0o510)
        assert metadata(work / "execute") == (*protected.WORKER, 0o777)
        assert (work / ".git").is_dir() and (work / "run").read_bytes() == PAYLOAD
        assert os.readlink(work / "execute") == "catalog/../run"
        assert (work / "execute").read_bytes() == PAYLOAD
        assert not (staged.registry.parent / "action.key").exists()
        assert not target.exists()
        for caller in ("node", "991:991"):
            assert subprocess.run(["gosu", caller, "/usr/bin/test", "-d", "/"], check=False).returncode == 0
            assert subprocess.run(["gosu", caller, "/usr/bin/test", "-r", str(work / "run")],
                                  check=False).returncode == 1
    assert not any(POLICY.iterdir()) and not any(FOLDERS.iterdir()) and not any(DATA.iterdir())

    def unexpected(*args, **kwargs):
        raise AssertionError("ordinary restore must not run")

    try:
        protected.restore_pair(*args, unexpected)
    except ValueError as error:
        assert str(error) == "protected workspace promotion is not enabled"
    else:
        raise AssertionError("workspace promotion unexpectedly succeeded")
    assert not any(POLICY.iterdir()) and not any(FOLDERS.iterdir()) and not any(DATA.iterdir())


if __name__ == "__main__":
    if sys.argv[1:] == ["write"]:
        write()
    elif len(sys.argv) == 3 and sys.argv[1] == "verify":
        verify(sys.argv[2])
    else:
        raise SystemExit(2)
