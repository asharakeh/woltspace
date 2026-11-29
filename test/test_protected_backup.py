from contextlib import closing
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile

import pytest

from test_backup import FAKE_KEY, fake_age
from woltspace import backup, broker_startup, dummy_broker, protected_backup as protected


@pytest.fixture
def pair_paths(tmp_path, monkeypatch):
    # Numeric-owner transfer between actual service/worker UIDs belongs to the image proof.
    uid, gid = os.geteuid(), os.getegid()
    monkeypatch.setattr(protected, "ROOT", (uid, gid))
    monkeypatch.setattr(protected, "SERVICE", (uid, gid))
    monkeypatch.setattr(protected, "WORKER", (uid, gid))
    monkeypatch.setattr(broker_startup, "protected", lambda _: None)
    paths = {name: tmp_path / name for name in (
        "policy", "folders", "output", "new-policy", "new-folders", "stage", "wolts", "new-normal",
    )}
    for name, path in paths.items():
        if name != "new-normal":
            path.mkdir(0o700)
    fixture = paths["wolts"] / "alpha" / "wolt"
    fixture.mkdir(parents=True)
    (fixture / "wolt.json").write_text('{"name":"alpha","type":"beaver"}')
    db = paths["policy"] / "registry.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript(dummy_broker.SCHEMA)
        principal, retired = "p-" + "a" * 32, "p-" + "b" * 32
        conn.executemany("INSERT INTO principals VALUES (?, ?, ?)",
                         [(principal, "renamed", 0), (retired, None, 1)])
        conn.execute("INSERT INTO audit VALUES (1, 'owner', 'note', ?, 'telegram.notice', 'ok')", (principal,))
        conn.commit()
    db.chmod(0o600)
    (paths["policy"] / "action.key").write_text("fake-custody-not-for-archive")
    retired = paths["folders"] / "retired"
    retired.mkdir(0o1750)
    retired.chmod(0o1750)
    (retired / "note").write_bytes(b"synthetic\x00bytes\n")
    (retired / "note").chmod(0o640)
    (retired / "empty").mkdir(0o700)
    return paths


def ordinary(paths, tag):
    return backup.create_backup(paths["wolts"], out_dir=paths["output"], tag=tag).archive


def make_pair(paths):
    archive, digest = protected.backup_pair(paths["policy"], paths["folders"], paths["output"],
                                            "pair-one", lambda tag: ordinary(paths, tag))
    return ordinary_path(paths), archive, digest


def ordinary_path(paths):
    return paths["output"] / backup.archive_name("pair-one", encrypted=True)


def stage(paths, normal, archive, digest):
    return protected.stage_restore(paths["new-policy"], paths["new-folders"], paths["new-normal"],
                                   paths["stage"], normal, archive, digest, FAKE_KEY)


def empty_targets(paths):
    assert not any(paths["new-policy"].iterdir())
    assert not any(paths["new-folders"].iterdir())
    assert not paths["new-normal"].exists()
    assert not any(paths["stage"].iterdir())


def test_staged_pair_preserves_registry_and_private_files(pair_paths, fake_age):
    p = pair_paths
    normal, archive, digest = make_pair(p)
    assert archive.stat().st_mode & 0o777 == 0o600
    assert archive.read_bytes().startswith(backup.AGE_HEADER)
    with stage(p, normal, archive, digest) as result:
        assert result.pair_id == "pair-one"
        assert result.registry.read_bytes() == (p["policy"] / "registry.db").read_bytes()
        assert {entry.name for entry in result.registry.parent.iterdir()} == {
            "registry.db", "folders", protected.MANIFEST,
        }
        assert (result.folders / "retired/note").read_bytes() == b"synthetic\x00bytes\n"
        assert (result.folders / "retired").stat().st_mode & 0o7777 == 0o1750
        assert (result.folders / "retired/note").stat().st_mode & 0o777 == 0o640
        assert (result.folders / "retired/empty").is_dir()
        assert result.normal_archive.read_bytes() == normal.read_bytes()
        restored = backup.restore_backup(result.normal_archive, identity=FAKE_KEY,
                                         to=result.registry.parent.parent / "ordinary")
        assert restored.manifest["tag"] == "pair-one"
        assert (restored.wolts_dir / "alpha/wolt/wolt.json").is_file()
        fresh_policy = result.registry.parent.parent / "fresh-policy"
        fresh_policy.mkdir(0o700)
        shutil.copy2(result.registry, fresh_policy / "registry.db")
        checked = subprocess.run([sys.executable, "-c", """
from pathlib import Path
import sys
from woltspace.dummy_broker import Broker
path = Path(sys.argv[1])
broker = Broker(path, effect=True)
assert not broker.authz.bindings
assert broker.dispatch.operation is None and broker.dispatch.peer is None
assert (path / 'action.key').is_file()
""", str(fresh_policy)], capture_output=True, text=True, timeout=5)
        assert checked.returncode == 0, checked.stderr
        assert result.registry.read_bytes() == (fresh_policy / "registry.db").read_bytes()
        with pytest.raises(BlockingIOError):
            with protected.policy_lock(p["new-policy"]):
                pytest.fail("staging released its lease")
    empty_targets(p)


@pytest.mark.parametrize("cause", ["active", "journal", "wal", "no-age"])
def test_backup_refuses_before_ordinary_snapshot(pair_paths, fake_age, monkeypatch, cause):
    p = pair_paths
    with pytest.raises((OSError, ValueError)):
        if cause == "active":
            with protected.policy_lock(p["policy"]):
                protected.backup_pair(p["policy"], p["folders"], p["output"], "pair-one", pytest.fail)
        else:
            if cause in {"journal", "wal"}:
                filename = "registry.db-journal" if cause == "journal" else "registry.db-wal"
                (p["policy"] / filename).touch()
            else:
                monkeypatch.delenv(backup.AGE_RECIPIENT_ENV)
            protected.backup_pair(p["policy"], p["folders"], p["output"], "pair-one", pytest.fail)
    assert not any(p["output"].iterdir())


@pytest.mark.parametrize("bad", ["mixed", "digest", "truncated", "occupied"])
def test_refusal_leaves_originals_and_targets_intact(pair_paths, fake_age, bad):
    p = pair_paths
    normal, archive, digest = make_pair(p)
    if bad == "mixed":
        normal = ordinary(p, "pair-two")
    elif bad == "digest":
        digest = "0" * 64
    elif bad == "truncated":
        truncated = p["output"] / "broken.age"
        truncated.write_bytes(archive.read_bytes()[:20])
        archive = truncated
        digest = protected._digest(archive)
    else:
        p["new-folders"].joinpath("existing").write_text("untouched")
    original = {file: file.read_bytes() for file in (normal, archive)}
    with pytest.raises((OSError, ValueError, tarfile.TarError, EOFError)):
        with stage(p, normal, archive, digest):
            pytest.fail("unsafe pair admitted")
    assert all(file.read_bytes() == data for file, data in original.items())
    if bad == "occupied":
        assert (p["new-folders"] / "existing").read_text() == "untouched"
        assert not any(p["stage"].iterdir())
    else:
        empty_targets(p)


@pytest.mark.parametrize("defect", ["link", "hardlink", "device", "parent", "absolute", "owner", "setid"])
def test_protected_member_audit_refuses_unsafe_shapes(pair_paths, fake_age, defect):
    p = pair_paths
    normal = ordinary(p, "pair-one")
    archive = p["output"] / "malformed.age"
    with backup.sealed_file(archive, backup._encryption()) as sink, tarfile.open(fileobj=sink, mode="w|gz") as tar:
        member = tarfile.TarInfo({"parent": "folders/../escape", "absolute": "/escape"}.get(defect, "folders/bad"))
        member.uid, member.gid = protected.WORKER
        if defect in {"link", "hardlink", "device"}:
            member.type = {"link": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE, "device": tarfile.CHRTYPE}[defect]
            member.linkname = "outside"
        elif defect == "owner":
            member.uid += 77
        elif defect == "setid":
            member.mode |= 0o4000
        tar.addfile(member, io.BytesIO())
    with pytest.raises(ValueError):
        with stage(p, normal, archive, protected._digest(archive)):
            pytest.fail("unsafe archive admitted")
    empty_targets(p)


def test_future_registry_schema_is_refused_without_mutating_it(pair_paths, fake_age):
    p = pair_paths
    registry = p["policy"] / "registry.db"
    with closing(sqlite3.connect(registry)) as db:
        db.execute("PRAGMA user_version = 999")
    original = registry.read_bytes()
    with pytest.raises(ValueError, match="incompatible"):
        make_pair(p)
    assert registry.read_bytes() == original
    assert not any(p["output"].iterdir())


def test_structurally_invalid_normal_archive_is_refused_even_with_matching_digest(pair_paths, fake_age):
    p = pair_paths
    normal = p["output"] / "unsafe.tar.gz"
    with tarfile.open(normal, "w:gz") as tar:
        tar.addfile(tarfile.TarInfo("../outside"))
        data = json.dumps({"tag": "pair-one", "entries": 1}).encode()
        meta = tarfile.TarInfo(backup.MANIFEST_NAME)
        meta.size = len(data)
        tar.addfile(meta, io.BytesIO(data))
    archive, digest = protected.backup_pair(p["policy"], p["folders"], p["output"],
                                            "pair-one", lambda _: normal)
    with pytest.raises(ValueError, match="outside"):
        with stage(p, normal, archive, digest):
            pytest.fail("unsafe normal archive admitted")
    empty_targets(p)


def test_nonroot_cannot_take_protected_lease(pair_paths, monkeypatch):
    monkeypatch.setattr(protected, "ROOT", (os.geteuid() + 1, os.getegid()))
    with pytest.raises(PermissionError):
        with protected.policy_lock(pair_paths["policy"]):
            pytest.fail("untrusted caller took protected lease")
