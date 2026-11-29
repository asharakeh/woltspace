from contextlib import closing, contextmanager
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
    monkeypatch.setattr(broker_startup, "protected", lambda _: None)
    paths = {name: tmp_path / name for name in (
        "policy", "folders", "output", "new-policy", "new-folders", "data", "wolts",
    )}
    for path in paths.values():
        path.mkdir(0o700)
    paths["new-normal"] = paths["data"] / "restored"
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
    retired.mkdir(0o700)
    (retired / "note").write_bytes(b"synthetic\x00bytes\n")
    (retired / "note").chmod(0o600)
    (retired / "empty").mkdir(0o700)
    return paths


def ordinary(paths, tag):
    return backup.create_backup(paths["wolts"], out_dir=paths["output"], tag=tag).archive


def make_pair(paths):
    archive, digest = protected.backup_pair(paths["wolts"], paths["policy"], paths["folders"], paths["output"],
                                            "pair-one", lambda tag: ordinary(paths, tag))
    return ordinary_path(paths), archive, digest


def ordinary_path(paths):
    return paths["output"] / backup.archive_name("pair-one", encrypted=True)


def stage(paths, normal, archive, digest):
    return protected.stage_restore(paths["data"], paths["new-policy"], paths["new-folders"], paths["new-normal"], normal, archive, digest, FAKE_KEY)


def empty_targets(paths):
    assert not any(paths["new-policy"].iterdir())
    assert not any(paths["new-folders"].iterdir())
    assert not paths["new-normal"].exists()
    assert not any(paths["data"].iterdir())


def test_staged_pair_preserves_registry_and_private_files(pair_paths, fake_age):
    p = pair_paths
    normal, archive, digest = make_pair(p)
    assert archive.stat().st_mode & 0o777 == 0o600
    assert archive.read_bytes().startswith(backup.AGE_HEADER)
    with stage(p, normal, archive, digest) as result:
        assert result.pair_id == "pair-one"
        assert result.registry.read_bytes() == (p["policy"] / "registry.db").read_bytes()
        assert {entry.name for entry in result.registry.parent.iterdir()} == {
            "registry.db", protected.MANIFEST,
        }
        assert (result.folders / "retired/note").read_bytes() == b"synthetic\x00bytes\n"
        assert (result.folders / "retired").stat().st_mode & 0o7777 == 0o700
        assert (result.folders / "retired/note").stat().st_mode & 0o777 == 0o600
        assert (result.folders / "retired/empty").is_dir()
        assert result.normal_archive.read_bytes() == normal.read_bytes()
        restored = backup.restore_backup(result.normal_archive, identity=FAKE_KEY,
                                         to=result.ordinary_stage)
        assert restored.manifest["tag"] == "pair-one"
        assert (restored.wolts_dir / "alpha/wolt/wolt.json").is_file()
        fresh_policy = result.registry.parent / "fresh-policy"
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
            with protected.offline_lock(p["data"]):
                pytest.fail("staging released its lease")
    empty_targets(p)


@pytest.mark.parametrize("cause", ["active", "journal", "wal", "no-age"])
def test_backup_refuses_before_ordinary_snapshot(pair_paths, fake_age, monkeypatch, cause):
    p = pair_paths
    with pytest.raises((OSError, ValueError)):
        if cause == "active":
            with protected.offline_lock(p["wolts"]):
                protected.backup_pair(p["wolts"], p["policy"], p["folders"], p["output"], "pair-one", pytest.fail)
        else:
            if cause in {"journal", "wal"}:
                filename = "registry.db-journal" if cause == "journal" else "registry.db-wal"
                (p["policy"] / filename).touch()
            else:
                monkeypatch.delenv(backup.AGE_RECIPIENT_ENV)
            protected.backup_pair(p["wolts"], p["policy"], p["folders"], p["output"], "pair-one", pytest.fail)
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
        assert not any(p["data"].iterdir())
    else:
        empty_targets(p)


@pytest.mark.parametrize("defect", ["link", "hardlink", "device", "parent", "absolute", "owner", "setid"])
def test_protected_member_audit_refuses_unsafe_shapes(pair_paths, fake_age, defect):
    p = pair_paths
    normal = ordinary(p, "pair-one")
    archive = p["output"] / "malformed.age"
    with backup.sealed_file(archive, backup._encryption()) as sink, tarfile.open(fileobj=sink, mode="w|gz") as tar:
        member = tarfile.TarInfo({"parent": "folders/../escape", "absolute": "/escape"}.get(defect, "folders/bad"))
        member.uid, member.gid = protected.SERVICE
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
    archive, digest = protected.backup_pair(p["wolts"], p["policy"], p["folders"], p["output"],
                                            "pair-one", lambda _: normal)
    with pytest.raises(ValueError, match="outside"):
        with stage(p, normal, archive, digest):
            pytest.fail("unsafe normal archive admitted")
    empty_targets(p)


def test_nonroot_cannot_take_protected_lease(pair_paths, monkeypatch):
    monkeypatch.setattr(protected, "ROOT", (os.geteuid() + 1, os.getegid()))
    with pytest.raises(PermissionError):
        with protected.offline_lock(pair_paths["wolts"]):
            pytest.fail("untrusted caller took protected lease")



def publish(paths, normal, archive, digest, normal_restore=backup.restore_backup):
    return protected.restore_pair(paths["data"], paths["new-policy"], paths["new-folders"],
                                  paths["new-normal"], normal, archive, digest, FAKE_KEY, normal_restore)


def test_in_volume_promotion_and_rebased_normal_restore(pair_paths, fake_age):
    p = pair_paths
    sessions = p["wolts"] / "alpha/.state/sessions"
    sessions.mkdir(parents=True)
    (sessions / "alpha-session.json").write_text(json.dumps({
        "name": "alpha-session", "dir": str(p["wolts"] / "alpha"), "status": "running",
    }))
    normal, archive, digest = make_pair(p)
    assert publish(p, normal, archive, digest) == "pair-one"
    assert set(x.name for x in p["new-policy"].iterdir()) == {"registry.db"}
    assert (p["new-policy"] / "registry.db").read_bytes() == (p["policy"] / "registry.db").read_bytes()
    assert (p["new-folders"] / "retired/note").read_bytes() == b"synthetic\x00bytes\n"
    record = json.loads((p["new-normal"] / "wolts/alpha/.state/sessions/alpha-session.json").read_text())
    assert record["dir"] == str(p["new-normal"] / "wolts/alpha")
    assert record["status"] == "stopped"
    assert not any((p[key] / protected.STAGE).exists() for key in ("data", "new-folders", "new-policy"))


def test_interrupted_promotion_leaves_existing_admission_gate(pair_paths, fake_age, monkeypatch):
    p = pair_paths
    normal, archive, digest = make_pair(p)
    rename = type(p["data"]).rename

    def interrupt(path, target):
        if target == p["new-normal"]:
            raise OSError("synthetic interrupted promotion")
        return rename(path, target)

    monkeypatch.setattr(type(p["data"]), "rename", interrupt)
    with pytest.raises(OSError, match="interrupted"):
        publish(p, normal, archive, digest)
    assert (p["new-folders"] / "retired/note").is_file()
    assert (p["new-policy"] / protected.STAGE / "registry.db").is_file()
    with pytest.raises(ValueError, match="incompatible broker volume"):
        dummy_broker.open_registry(p["new-policy"])
    with pytest.raises(FileExistsError):
        publish(p, normal, archive, digest)


def test_failure_in_ordinary_staging_never_promotes(pair_paths, fake_age):
    p = pair_paths
    normal, archive, digest = make_pair(p)

    def broken(*_args, **_kw):
        raise OSError("ordinary stage failed")

    with pytest.raises(OSError, match="ordinary stage"):
        publish(p, normal, archive, digest, normal_restore=broken)
    empty_targets(p)


def test_only_exact_broker_owner_and_mode_are_supported(monkeypatch):
    monkeypatch.setattr(protected, "ROOT", (0, 0))
    monkeypatch.setattr(protected, "SERVICE", (990, 990))
    for name, kind, owner, mode in [
        ("registry.db", tarfile.REGTYPE, (990, 990), 0o600),
        ("folders", tarfile.DIRTYPE, (990, 990), 0o700),
        ("folders/private", tarfile.DIRTYPE, (990, 990), 0o700),
        ("folders/private/note", tarfile.REGTYPE, (990, 990), 0o600),
    ]:
        info = tarfile.TarInfo(name)
        info.type, info.mode = kind, mode
        info.uid, info.gid = owner
        protected._member(info)
        info.gid = 991
        with pytest.raises(ValueError):
            protected._member(info)
        info.gid, info.mode = 990, mode | 0o040
        with pytest.raises(ValueError):
            protected._member(info)

    pin = tarfile.TarInfo("folders/pin")
    pin.type, pin.mode, pin.uid, pin.gid = tarfile.DIRTYPE, 0o1770, 0, 991
    with pytest.raises(ValueError):
        protected._member(pin)


@pytest.mark.parametrize("link", ["symbolic", "hard"])
def test_unsupported_links_refuse_without_losing_private_bytes(pair_paths, fake_age, link):
    p = pair_paths
    note = p["folders"] / "retired/note"
    alias = note.with_name("alias")
    if link == "symbolic":
        alias.symlink_to(note)
    else:
        os.link(note, alias)
    with pytest.raises(ValueError, match="unsupported link"):
        make_pair(p)
    assert alias.read_bytes() == note.read_bytes() == b"synthetic\x00bytes\n"
    assert not (p["output"] / "protected-pair-one.tar.gz.age").exists()



def test_digest_tracks_the_bytes_streamed_into_the_tar(pair_paths, fake_age, monkeypatch):
    p = pair_paths
    note = p["folders"] / "retired/note"
    replacement = b"syntHetic\x00bytes\n"
    open_input = protected._archive_input

    @contextmanager
    def changed_before_read(path):
        if path == note:
            path.write_bytes(replacement)
        with open_input(path) as stream:
            yield stream

    monkeypatch.setattr(protected, "_archive_input", changed_before_read)
    normal, archive, digest = make_pair(p)
    with stage(p, normal, archive, digest) as result:
        assert (result.folders / "retired/note").read_bytes() == replacement


@pytest.mark.parametrize("version", [3, 4])
def test_current_schema_and_v3_restore_without_migrating_staged_bytes(pair_paths, fake_age, version):
    """Current v4 bytes (with a folder grant) and exact v3 bytes both restore as they were, unmigrated."""
    p = pair_paths
    registry = p["policy"] / "registry.db"
    with closing(sqlite3.connect(registry)) as db:
        if version == 4:
            db.execute("INSERT INTO folders SELECT id FROM principals WHERE retired = 0")
            db.execute("INSERT INTO shares SELECT id, 'notes', id, 'g-' || id FROM principals WHERE retired = 0")
        db.commit()
    if version == 3:
        registry.unlink()
        with closing(sqlite3.connect(registry)) as db:
            db.executescript(f"{dummy_broker.TABLES}{dummy_broker.CREATES}{dummy_broker.SESSION_COLUMN}"
                             " PRAGMA user_version = 3;")
            db.execute("INSERT INTO principals VALUES (?, ?, ?)", ("p-" + "a" * 32, "renamed", 0))
            db.commit()
        registry.chmod(0o600)
    original = registry.read_bytes()
    normal, archive, digest = make_pair(p)
    with stage(p, normal, archive, digest) as result:
        assert result.registry.read_bytes() == original
        assert protected._registry(result.registry) == version


def test_promoted_ordinary_inode_stays_locked_until_policy_admission(pair_paths, fake_age, monkeypatch):
    from woltspace.lodge_storage import data_lock

    p = pair_paths
    plain, archive, digest = make_pair(p)
    original_rename = type(p["data"]).rename
    final_root = p["new-normal"] / "wolts"
    observed = []

    def observe(path, target):
        result = original_rename(path, target)
        if target == p["new-normal"]:
            with pytest.raises(BlockingIOError):
                with data_lock(final_root, exclusive=False):
                    pytest.fail("ordinary root was admitted during promotion")
            observed.append(final_root)
        return result

    monkeypatch.setattr(type(p["data"]), "rename", observe)
    assert publish(p, plain, archive, digest) == "pair-one"
    assert observed == [final_root]
    with data_lock(final_root, exclusive=False):
        assert (p["new-policy"] / "registry.db").is_file()


def test_executable_declines_nonroot_before_reading_mounts(pair_paths, monkeypatch):
    p = pair_paths
    monkeypatch.setattr(protected, "ROOT", (os.geteuid() + 1, os.getegid()))
    monkeypatch.setattr(protected, "_mount_roots", lambda: pytest.fail("untrusted mount probe"))
    assert protected.main(["--data", str(p["wolts"]), "--policy", str(p["policy"]),
                           "--folders", str(p["folders"]), "backup",
                           "--output", str(p["output"]), "--pair", "one"]) == 1


def test_executable_checks_mounts_and_delivers_restore_identity_only_as_input(
    pair_paths, monkeypatch, capsys
):
    import pwd

    p = pair_paths
    monkeypatch.setenv("PATH", os.environ["PATH"])
    monkeypatch.setattr(pwd, "getpwnam", lambda _: None)
    monkeypatch.setattr(protected.sys, "stdin", type("Input", (), {"buffer": io.BytesIO(FAKE_KEY)})())
    received = []

    def install(*args):
        received.append(args)
        return "one"

    monkeypatch.setattr(protected, "restore_pair", install)
    args = ["--data", str(p["data"]), "--policy", str(p["new-policy"]),
            "--folders", str(p["new-folders"]), "restore", "--to", str(p["new-normal"]),
            "--normal", str(p["output"] / "normal.age"), "--protected", str(p["output"] / "protected.age"),
            "--sha256", "0" * 64]
    monkeypatch.setattr(protected, "_mount_roots", lambda: {p["data"], p["new-policy"]})
    assert protected.main(args) == 1 and not received
    monkeypatch.setattr(protected, "_mount_roots", lambda: {p["data"], p["new-policy"], p["new-folders"]})
    assert protected.main(args) == 0
    assert received[0][0:4] == (p["data"], p["new-policy"], p["new-folders"], p["new-normal"])
    assert received[0][-2] == FAKE_KEY
    assert json.loads(capsys.readouterr().out) == {"pair": "one"}


def test_offline_backup_locks_containing_volume_and_nested_lodge_root(pair_paths, fake_age):
    from woltspace.lodge_storage import data_lock

    p = pair_paths
    volume = p["data"]
    active = volume / "ready/wolts"
    active.mkdir(parents=True)
    (active / "nested-note.txt").write_text("only the selected lodge root")
    tag = "nested"
    for path in (volume, active):
        with data_lock(path, exclusive=False), pytest.raises(BlockingIOError):
            protected.backup_pair(volume, p["policy"], p["folders"], p["output"], tag,
                                  pytest.fail, wolts_dir=active)

    def snapshot(pair):
        for path in (volume, active):
            with pytest.raises(BlockingIOError):
                with data_lock(path, exclusive=False):
                    pytest.fail("backup released one of the exclusive leases")
        return backup.create_backup(active, out_dir=p["output"], tag=pair).archive

    protected.backup_pair(volume, p["policy"], p["folders"], p["output"], tag, snapshot, wolts_dir=active)
    with data_lock(active, exclusive=False), data_lock(volume, exclusive=False):
        pass


@pytest.fixture
def workspace_source(pair_paths, tmp_path, monkeypatch):
    p = pair_paths
    monkeypatch.setattr(protected, "WORKER", (os.geteuid(), os.getegid()))
    store = tmp_path / "workspace-store"
    principal = "p-" + "a" * 32
    work = store / principal / "w"
    store.mkdir(mode=0o700)
    work.parent.mkdir(mode=0o700)
    work.mkdir(mode=0o750)

    def write(*, selected=(principal,), initial_store=store, tag="workspace"):
        return protected._backup_pair(p["wolts"], p["policy"], p["folders"], p["output"], tag,
                                      lambda tag: ordinary(p, tag), workspace_store=initial_store,
                                      workspace_ids=selected)

    return store, work, write


def test_internal_writer_emits_format_two_and_existing_writer_stays_legacy(workspace_source, pair_paths, fake_age):
    from woltspace.workspace_archive import validate_workspace_members

    store, work, write = workspace_source
    (work / ".git").mkdir(mode=0o700)
    data = (work / ".git" / "index")
    data.write_bytes(b"fixture index")
    data.chmod(0o600)
    tool = work / "run"
    tool.write_bytes(b"fixture executable")
    tool.chmod(0o510)
    (work / "repository").symlink_to(".git")
    (work / "selected").symlink_to("repository/index")
    archive, digest = write()
    assert protected._digest(archive) == digest
    with backup._decrypted(archive, FAKE_KEY) as source, tarfile.open(fileobj=source, mode="r|gz") as tar:
        manifest = None
        payloads = {}
        members = []
        for member in tar:
            if member.name == protected.MANIFEST:
                manifest = json.load(tar.extractfile(member))
            elif member.name.startswith("workspaces"):
                members.append(member)
                if member.isfile():
                    payloads[member.name] = tar.extractfile(member).read()
    assert manifest["format"] == 2 and manifest["schema"] == 4
    assert all(not name.startswith("workspaces") for name in manifest["files"])
    plan = validate_workspace_members(members, manifest["workspaces"], (work.parent.name,),
                                      lambda member: io.BytesIO(payloads[member.name]))
    by_name = {entry.path.rsplit("/", 1)[-1]: entry for entry in plan}
    assert by_name["workspaces"].role == "service" and by_name["w"].mode == 0o750
    assert by_name["run"].mode == 0o510 and by_name["selected"].value == "repository/index"
    assert set(payloads.values()) == {b"fixture index", b"fixture executable"}
    assert not (pair_paths["folders"] / work.parent.name).exists()

    _, legacy, _ = make_pair(pair_paths)
    with backup._decrypted(legacy, FAKE_KEY) as source, tarfile.open(fileobj=source, mode="r|gz") as tar:
        for member in tar:
            assert not member.name.startswith("workspaces")
            if member.name == protected.MANIFEST:
                assert set(json.load(tar.extractfile(member))) == {"pair", "schema", "normal_sha256", "files"}


@pytest.mark.parametrize("damage", ["link-escape", "hardlink", "fifo", "xattr", "directory-xattr", "link-xattr",
                                         "mode", "mount", "owner", "source-change"])
def test_workspace_writer_refuses_unsupported_or_changed_members(workspace_source, pair_paths, fake_age, monkeypatch, damage):
    store, work, write = workspace_source
    payload = work / "plain"
    payload.write_bytes(b"fixture")
    if damage == "link-escape":
        (work / "outside").symlink_to("../plain")
    elif damage == "hardlink":
        (work / "linked").hardlink_to(payload)
    elif damage == "fifo":
        os.mkfifo(work / "pipe")
    elif damage == "xattr":
        os.setxattr(payload, "user.fixture", b"metadata")
    elif damage == "directory-xattr":
        import errno

        directory = work / "directory"
        directory.mkdir()
        try:
            os.setxattr(directory, "user.fixture", b"directory metadata")
        except OSError as error:
            if error.errno == errno.EOPNOTSUPP:
                pytest.skip("test filesystem does not support user directory xattrs")
            raise
    elif damage == "link-xattr":
        from pathlib import Path

        (work / "alias").symlink_to("plain")  # otherwise admissible
        listxattr = os.listxattr

        def link_xattr(path, *, follow_symlinks=True):
            if isinstance(path, str) and Path(path).name == "alias":
                assert not follow_symlinks and Path(path).is_symlink()
                return ["trusted.fixture"]
            return listxattr(path, follow_symlinks=follow_symlinks)

        monkeypatch.setattr(os, "listxattr", link_xattr)
    elif damage == "mode":
        payload.chmod(0o4700)
    elif damage == "mount":
        real = protected._mount_id

        def mount_id(fd):
            number = real(fd)
            return number + 1 if os.fstat(fd).st_ino == payload.stat().st_ino else number

        monkeypatch.setattr(protected, "_mount_id", mount_id)
    elif damage == "owner":
        monkeypatch.setattr(protected, "WORKER", (os.geteuid() + 1, os.getegid()))
    elif damage == "source-change":
        add = tarfile.TarFile.addfile

        def change_after_serialization(tar, member, fileobj=None):
            add(tar, member, fileobj)
            if member.name.endswith("/w/plain"):
                payload.write_bytes(b"changed")

        monkeypatch.setattr(tarfile.TarFile, "addfile", change_after_serialization)

    with pytest.raises(ValueError):
        write()
    assert not list(pair_paths["output"].glob("*protected*"))


def test_workspace_writer_needs_selected_enrolled_ids_separate_store_and_stopped_lease(
    workspace_source, pair_paths, fake_age
):
    from woltspace.lodge_storage import data_lock

    store, work, write = workspace_source
    p = pair_paths
    for selected in ((), ("p-" + "b" * 32,), (work.parent.name,) * 2, ("../w",)):
        with pytest.raises(ValueError, match="selection"):
            write(selected=selected)
    with pytest.raises(ValueError, match="separate"):
        write(initial_store=p["folders"])
    with data_lock(p["wolts"], exclusive=False), pytest.raises(BlockingIOError):
        write()
    assert not list(p["output"].iterdir())


def test_format_two_stages_privately_and_refuses_promotion(workspace_source, pair_paths, fake_age, monkeypatch):
    from pathlib import Path

    p = pair_paths
    _, work, write = workspace_source
    note = work / "note"
    note.write_bytes(b"verified note")
    note.chmod(0o501)
    (work / "directory").mkdir(mode=0o550)
    (work / "a-link").symlink_to("directory/../note")
    archive, digest = write()
    normal = p["output"] / backup.archive_name("workspace", encrypted=True)
    logical_worker = (12341, 12342)
    monkeypatch.setattr(protected, "WORKER", logical_worker)  # prove the reader uses local roles
    events = []
    stage_root = p["new-policy"] / protected.STAGE / protected.WORKSPACE_STAGE
    symlink = Path.symlink_to

    def fchown(fd, uid, gid):
        path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        events.append((path.name, (uid, gid)))

    def chown(path, uid, gid, **kwargs):
        if stage_root in Path(path).parents:
            events.append((Path(path).name, (uid, gid)))

    def last_link(path, target, **kwargs):
        if stage_root in path.parents:
            assert (path.parent / "note").is_file() and (path.parent / "directory").is_dir()
            assert not path.exists()
        return symlink(path, target, **kwargs)

    monkeypatch.setattr(os, "fchown", fchown)
    monkeypatch.setattr(os, "chown", chown)
    monkeypatch.setattr(Path, "symlink_to", last_link)
    with stage(p, normal, archive, digest) as result:
        assert result.pair_id == "workspace" and not result.promoting
        assert result.workspaces == stage_root / "workspaces"
        private = result.workspaces / work.parent.name / "w"
        assert stage_root.stat().st_mode & 0o777 == 0o700
        assert (private / "note").stat().st_mode & 0o777 == 0o501
        assert (private / "directory").stat().st_mode & 0o777 == 0o550
        assert (private / "a-link").readlink() == Path("directory/../note")
        assert (private / "a-link").read_bytes() == b"verified note"
        assert ("note", logical_worker) in events and ("a-link", logical_worker) in events
        assert ("workspaces", protected.SERVICE) in events
        assert not (result.registry.parent / "action.key").exists()
        assert not (p["new-folders"] / "workspaces").exists() and not p["new-normal"].exists()
    empty_targets(p)

    with pytest.raises(ValueError, match="promotion"):
        protected.restore_pair(p["data"], p["new-policy"], p["new-folders"], p["new-normal"],
                               normal, archive, digest, FAKE_KEY, pytest.fail)
    empty_targets(p)


@pytest.mark.usefixtures("fake_age")
@pytest.mark.parametrize(("damage", "reason"), [
    ("payload", "workspace archive file size or digest differs"),
    ("format", "unsupported protected archive format"),
    ("implicit-legacy", "invalid protected member ownership or layout"),
    ("retired", "invalid workspace identity root"),
])
def test_bad_format_two_pair_leaves_no_private_stage(
    workspace_source, pair_paths, monkeypatch, tmp_path, damage, reason
):
    import hashlib

    p = pair_paths
    _, work, write = workspace_source
    (work / "note").write_bytes(b"content")
    (work / "link").symlink_to("note")
    archive, _ = write()
    normal = p["output"] / backup.archive_name("workspace", encrypted=True)
    changed = p["output"] / "changed.age"
    retired_registry = None
    with backup._decrypted(archive, FAKE_KEY) as source, tarfile.open(fileobj=source, mode="r|gz") as old:
        with backup.sealed_file(changed, backup._encryption()) as sink, tarfile.open(fileobj=sink, mode="w|gz") as tar:
            for member in old:
                stream = old.extractfile(member) if member.isfile() else None
                payload = stream.read() if stream is not None else None
                if damage == "payload" and member.name.endswith("/w/note"):
                    payload = b"changed"
                if damage == "retired" and member.name == protected.REGISTRY:
                    assert payload is not None
                    database = tmp_path / "retired.db"
                    database.write_bytes(payload)
                    with closing(sqlite3.connect(database)) as db:
                        db.execute("UPDATE principals SET retired = 1, name = NULL WHERE id = ?", (work.parent.name,))
                        db.commit()
                    payload = database.read_bytes()
                    retired_registry = hashlib.sha256(payload).hexdigest()
                    member.size = len(payload)
                if member.name == protected.MANIFEST:
                    assert payload is not None
                    manifest = json.loads(payload)
                    if damage == "retired":
                        assert retired_registry is not None
                        manifest["files"][protected.REGISTRY] = retired_registry
                    elif damage == "format":
                        manifest["format"] = 2.0
                    elif damage == "implicit-legacy":
                        del manifest["format"]
                    payload = json.dumps(manifest).encode()
                    member.size = len(payload)
                tar.addfile(member, io.BytesIO(payload) if payload is not None else None)
    monkeypatch.setattr(protected, "_stage_workspace", lambda *args: pytest.fail("unverified workspace reached staging"))
    with pytest.raises(ValueError, match=reason):
        protected.restore_pair(p["data"], p["new-policy"], p["new-folders"], p["new-normal"],
                               normal, changed, protected._digest(changed), FAKE_KEY,
                               lambda *args, **kwargs: pytest.fail("unverified archive reached ordinary restore"))
    empty_targets(p)
