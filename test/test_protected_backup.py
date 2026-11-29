import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from contextlib import closing, contextmanager

import pytest
import test_backup
from test_backup import FAKE_KEY

from woltspace import backup, broker_startup, dummy_broker
from woltspace import protected_backup as protected

fake_age = test_backup.fake_age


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
        with pytest.raises(BlockingIOError), protected.offline_lock(p["data"]):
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


@pytest.mark.usefixtures("fake_age")
def test_internal_writer_emits_format_two_and_existing_writer_stays_legacy(workspace_source, pair_paths):
    from woltspace.workspace_archive import validate_workspace_members

    _, work, write = workspace_source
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
                stream = tar.extractfile(member)
                assert stream is not None
                manifest = json.load(stream)
            elif member.name.startswith("workspaces"):
                members.append(member)
                if member.isfile():
                    stream = tar.extractfile(member)
                    assert stream is not None
                    payloads[member.name] = stream.read()
    assert manifest is not None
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
                stream = tar.extractfile(member)
                assert stream is not None
                assert set(json.load(stream)) == {"pair", "schema", "normal_sha256", "files"}


@pytest.mark.parametrize("damage", ["link-escape", "hardlink", "fifo", "xattr", "directory-xattr", "link-xattr",
                                         "mode", "mount", "owner", "source-change"])
@pytest.mark.usefixtures("fake_age")
def test_workspace_writer_refuses_unsupported_or_changed_members(workspace_source, pair_paths, monkeypatch, damage):
    _, work, write = workspace_source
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


@pytest.mark.usefixtures("fake_age")
def test_workspace_writer_needs_selected_enrolled_ids_separate_store_and_stopped_lease(
    workspace_source, pair_paths
):
    from woltspace.lodge_storage import data_lock

    _, work, write = workspace_source
    p = pair_paths
    for selected in ((), ("p-" + "b" * 32,), (work.parent.name,) * 2, ("../w",)):
        with pytest.raises(ValueError, match="selection"):
            write(selected=selected)
    with pytest.raises(ValueError, match="separate"):
        write(initial_store=p["folders"])
    with data_lock(p["wolts"], exclusive=False), pytest.raises(BlockingIOError):
        write()
    assert not list(p["output"].iterdir())


@pytest.mark.usefixtures("fake_age")
def test_format_two_stages_privately_and_refuses_promotion(workspace_source, pair_paths, monkeypatch):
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
    with (
        backup._decrypted(archive, FAKE_KEY) as source,
        tarfile.open(fileobj=source, mode="r|gz") as old,
        backup.sealed_file(changed, backup._encryption()) as sink,
        tarfile.open(fileobj=sink, mode="w|gz") as tar,
    ):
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


@pytest.fixture
def preview_cli(pair_paths, monkeypatch):
    import pwd
    from types import SimpleNamespace

    p = pair_paths
    active = p["data"] / "lodge"
    active.mkdir()
    mounts = {p["data"], p["policy"], p["folders"]}
    monkeypatch.setattr(protected, "_mount_roots", lambda: mounts)
    monkeypatch.setattr(pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=os.geteuid()))
    monkeypatch.setenv("WOLTSPACE_FEATURE_ISOLATION", "true")
    monkeypatch.setenv("PATH", os.environ["PATH"])

    def run(*names, output=None):
        return protected.main(["--data", str(p["data"]), "--policy", str(p["policy"]),
                               "--folders", str(p["folders"]), "import-preview",
                               "--wolts", str(active), "--output", str(output or p["output"]), *names])

    return active, mounts, run


def test_import_preview_inventories_selected_roots_and_stable_ids(preview_cli, pair_paths, capsys, monkeypatch):
    active, mounts, run = preview_cli
    alpha = active / "alpha"
    alpha.mkdir()
    known = active / "renamed"
    known.mkdir()
    (active / "shared").mkdir()
    (active / "shared" / "excluded").touch()
    payload = alpha / "plain"
    payload.write_bytes(b"synthetic-content-never-in-report")
    os.setxattr(payload, "user.preview", b"hidden-value")
    (alpha / ".git").mkdir()
    (alpha / ".git" / "index").touch()
    (alpha / "script").touch(mode=0o755)
    (alpha / "executable").touch(mode=0o755)
    (alpha / "setid").touch()
    (alpha / "setid").chmod(0o4644)
    (alpha / "local").symlink_to("plain")
    (alpha / "away").symlink_to("../shared")
    (alpha / "absolute").symlink_to("/fixture")
    (alpha / "linked").hardlink_to(alpha / "script")
    os.mkfifo(alpha / "fifo")
    invalid = os.fsencode(alpha) + b"/bad-\xff"
    with open(invalid, "wb"):
        pass
    mounted = alpha / "bound"
    mounted.mkdir()
    (mounted / "unvisited").touch()
    mounts.add(mounted)  # a same-device bind mount still cannot be crossed

    p = pair_paths
    principal = "p-" + "a" * 32
    target = p["folders"] / principal
    target.mkdir(mode=0o700)
    (target / "occupied").touch()
    registry = p["policy"] / "registry.db"
    with closing(sqlite3.connect(registry)) as db:
        db.execute("INSERT INTO folders VALUES (?)", (principal,))
        db.execute("INSERT INTO creates (request, code, name, terms, status) VALUES (?, ?, 'alpha', '{}', 'pending')",
                   ("a" * 32, "c-01234567"))
        db.commit()
    before = registry.read_bytes()
    atimes = [path.stat().st_atime_ns for path in (alpha, payload, known)]
    assert run("renamed", "alpha") == 0
    receipt = json.loads(capsys.readouterr().out)
    output = p["output"] / "import-preview.json"
    report = json.loads(output.read_text())
    assert report["sha256"] == receipt["sha256"] and len(report["sha256"]) == 64
    assert output.stat().st_mode & 0o777 == 0o600 and report["free_bytes"] >= 0
    unknown, established = report["roots"]
    assert unknown["name"] == "alpha" and unknown["principal"] is None and unknown["needs_id"]
    assert unknown["create_statuses"] == ["pending"] and unknown["collisions"] == ["held-name"]
    assert established["principal"] == principal and established["provisioned"]
    assert established["collisions"] == ["occupied-target"]
    assert unknown["classes"]["file"] == {"entries": 1, "bytes": payload.stat().st_size}
    assert unknown["classes"]["hidden"]["entries"] == 2
    assert unknown["classes"]["executable"]["entries"] == 1
    assert unknown["classes"]["relative-link"]["entries"] == 1
    assert unknown["largest_file"] == payload.stat().st_size and unknown["xattrs"] == 1
    assert {entry["path"]: entry["class"] for entry in unknown["unsupported"]} == {
        "absolute": "escaping-link", "away": "escaping-link", "bad-\udcff": "invalid-text",
        "bound": "mount", "fifo": "special", "linked": "hard-link", "script": "hard-link", "setid": "set-id",
    }
    serialized = output.read_text()
    assert all(word not in serialized for word in ("synthetic-content", "hidden-value", "unvisited", "excluded"))
    assert [path.stat().st_atime_ns for path in (alpha, payload, known)] == atimes
    assert registry.read_bytes() == before and (target / "occupied").exists()

    assert run("alpha", "renamed", output=p["new-policy"]) == 0
    assert json.loads(capsys.readouterr().out) == receipt
    payload.write_bytes(b"changed")
    assert run("alpha", "renamed", output=p["new-folders"]) == 0
    assert json.loads(capsys.readouterr().out) != receipt


def test_import_preview_refuses_live_flag_off_and_unsafe_inputs(preview_cli, pair_paths, monkeypatch, capsys):
    from woltspace.lodge_storage import data_lock

    active, _, run = preview_cli
    p = pair_paths
    (active / "alpha").mkdir()
    (active / "alias").symlink_to("alpha")
    for locked in (p["data"], active):
        with data_lock(locked, exclusive=False):
            assert run("alpha") == 1
        assert "BlockingIOError" in capsys.readouterr().err
    monkeypatch.setenv("WOLTSPACE_FEATURE_ISOLATION", "false")
    assert run("alpha") == 1
    monkeypatch.setenv("WOLTSPACE_FEATURE_ISOLATION", "true")
    for selection in (("alpha", "alpha"), ("../alpha",), ("alias",), ("apps",)):
        assert run(*selection) == 1
    assert run("alpha", output=active) == 1
    monkeypatch.setattr(protected, "ROOT", (os.geteuid() + 1, os.getegid()))
    assert run("alpha") == 1
    monkeypatch.setattr(protected, "ROOT", (os.geteuid(), os.getegid()))
    (p["policy"] / "registry.db-journal").touch()
    assert run("alpha") == 1
    assert not list(p["output"].iterdir())
    assert (p["policy"] / "registry.db-journal").exists()


def test_import_preview_reports_capacity_without_reserving_ids(preview_cli, pair_paths, monkeypatch):
    active, _, run = preview_cli
    p = pair_paths
    (active / "alpha").mkdir()
    (active / "beta").mkdir()
    monkeypatch.setattr(dummy_broker, "CAPACITY", 2)  # one ID is already assigned to an unselected wolt
    assert run("beta", "alpha") == 0
    report = json.loads((p["output"] / "import-preview.json").read_text())
    assert [(entry["name"], entry["principal"], entry["collisions"]) for entry in report["roots"]] == [
        ("alpha", None, ["capacity"]), ("beta", None, ["capacity"]),
    ]
    with closing(sqlite3.connect(p["policy"] / "registry.db")) as db:
        assert db.execute("SELECT name FROM principals WHERE name IS NOT NULL").fetchall() == [("renamed",)]
        assert db.execute("SELECT count(*) FROM creates").fetchone() == (0,)


def test_import_preview_racing_publication_preserves_first_report(preview_cli, pair_paths, monkeypatch, capsys):
    active, _, run = preview_cli
    (active / "alpha").mkdir()
    output = pair_paths["output"]
    target = output / "import-preview.json"
    original, link = b'{"sha256":"first"}\n', os.link

    def publish_after_competitor(source, destination, **kwargs):
        assert destination == target and not target.exists()
        with target.open("xb") as report:
            report.write(original)
        return link(source, destination, **kwargs)

    monkeypatch.setattr(os, "link", publish_after_competitor)
    assert run("alpha") == 1
    captured = capsys.readouterr()
    assert not captured.out and "FileExistsError" in captured.err
    assert target.read_bytes() == original and list(output.iterdir()) == [target]


@pytest.fixture
def import_stage_fixture(preview_cli, pair_paths, monkeypatch):
    from woltspace import import_copy_stage

    p = pair_paths
    active, mounts, _ = preview_cli
    monkeypatch.setattr(protected, "WORKER", (os.geteuid(), os.getegid()))
    for name in ("alpha", "renamed"):
        workspace = active / name
        (workspace / "wolt").mkdir(parents=True)
        (workspace / "wolt" / "wolt.json").write_text(json.dumps({"name": name, "type": "beaver"}))
    source = active / "alpha"
    (source / ".git").mkdir()
    (source / ".git" / "index").write_bytes(b"synthetic index")
    (source / "tool").write_bytes(b"synthetic executable")
    (source / "tool").chmod(0o510)
    (source / "link").symlink_to(".git/../tool")
    selected = {"alpha": "p-" + "d" * 32, "renamed": "p-" + "a" * 32}

    def make_pair():
        protected_archive, digest = protected.backup_pair(
            p["data"], p["policy"], p["folders"], p["output"], "prior",
            lambda tag: backup.create_backup(active, out_dir=p["output"], tag=tag).archive, wolts_dir=active)
        return p["output"] / backup.archive_name("prior", encrypted=True), protected_archive, digest

    def plan(selection=selected, out=p["output"]):
        return protected.import_preview(p["data"], p["policy"], p["folders"], out, active,
                                        tuple(selection), os.geteuid(), mounts)

    def stage_copy(plan_digest, pair, *, verify=lambda: True, selection=selected, target=p["new-folders"]):
        normal, archive, digest = pair
        return import_copy_stage.stage_import(
            p["data"], p["policy"], p["folders"], active, target, selection, plan_digest,
            node_owner=(os.geteuid(), os.getegid()), normal=normal, archive=archive, protected_sha256=digest,
            identity=FAKE_KEY, verify_stopped=verify, mounts=mounts)

    return active, source, selected, make_pair, plan, stage_copy


@pytest.mark.usefixtures("fake_age")
def test_import_copy_stages_verified_bytes_without_touching_sources_or_routes(import_stage_fixture, pair_paths):
    from woltspace.lodge_storage import data_lock

    active, source, selected, make_pair, plan, stage_copy = import_stage_fixture
    p = pair_paths
    published = active / "published"
    published.mkdir()
    sentinel = published / "index.html"
    sentinel.write_bytes(b"old published output")
    pair = make_pair()
    digest = plan()
    before = (p["policy"] / "registry.db").read_bytes()

    def stopped():
        for path in (p["data"], active):
            with pytest.raises(BlockingIOError), data_lock(path, exclusive=False):
                pytest.fail("import verification ran outside its lease")
        return True

    stage_root = stage_copy(digest, pair, verify=stopped)
    assert stage_root.stat().st_mode & 0o777 == 0o700
    staged = stage_root / "copy/workspaces" / selected["alpha"] / "w"
    assert (staged / "tool").read_bytes() == (source / "tool").read_bytes()
    assert (staged / "tool").stat().st_mode & 0o777 == 0o510
    assert (staged / "link").readlink().as_posix() == ".git/../tool"
    assert (staged / ".git/index").read_bytes() == b"synthetic index"
    receipt = json.loads((stage_root / "verified.json").read_text())
    assert receipt["selection"] == selected and receipt["pair"] == "prior"
    assert receipt["preview_sha256"] == digest and receipt["protected_sha256"] == pair[2]
    assert (p["policy"] / "registry.db").read_bytes() == before
    assert source.is_dir() and sentinel.read_bytes() == b"old published output"
    assert not (p["folders"] / selected["alpha"]).exists()
    with pytest.raises(FileExistsError, match="unused"):
        stage_copy(digest, pair)


@pytest.mark.usefixtures("fake_age")
def test_import_copy_rejects_stale_recovery_and_leaves_target_unused(import_stage_fixture, pair_paths):
    _, source, _, make_pair, plan, stage_copy = import_stage_fixture
    pair = make_pair()
    tool = source / "tool"
    tool.chmod(0o710)
    tool.write_bytes(b"new data after the pair")
    tool.chmod(0o510)
    digest = plan()
    with pytest.raises(ValueError, match="stopped lodge"):
        stage_copy(digest, pair, verify=lambda: False)
    with pytest.raises(ValueError, match="preview changed"):
        stage_copy("0" * 64, pair)
    with pytest.raises(ValueError, match="recovery differs"):
        stage_copy(digest, pair)
    assert not list(pair_paths["new-folders"].iterdir())
    assert (source / "tool").read_bytes() == b"new data after the pair"


@pytest.mark.usefixtures("fake_age")
def test_import_copy_rejects_stale_protected_helper_pair(import_stage_fixture, pair_paths):
    _, _, _, make_pair, plan, stage_copy = import_stage_fixture
    pair = make_pair()
    (pair_paths["folders"] / "retired/note").write_bytes(b"new helper bytes")
    with pytest.raises(ValueError, match="policy does not match"):
        stage_copy(plan(), pair)
    assert not list(pair_paths["new-folders"].iterdir())


@pytest.mark.usefixtures("fake_age")
@pytest.mark.parametrize("abort", ("none", "partial", "complete", "unused"))
def test_disposable_private_promotion_requires_witness_and_durable_commit(
    import_stage_fixture, pair_paths, monkeypatch, abort
):
    from dataclasses import replace
    from pathlib import Path

    from woltspace import import_admission as guard
    from woltspace import import_promotion as promotion

    p = pair_paths
    active, source, selection, make_pair, preview, stage_copy = import_stage_fixture
    monkeypatch.setattr(guard, "ROOT_UID", os.geteuid())
    extra = active / "beta" / "wolt"
    extra.mkdir(parents=True)
    (extra / "wolt.json").write_text('{"name":"beta","type":"beaver"}')
    site = source / "wolt/site"
    site.mkdir()
    (site / "index.html").write_bytes(b"original private site source")
    (source / "wolt/wolt.json").write_text(json.dumps({
        "name": "alpha", "type": "beaver", "origin": "starter",
        "description": "private text", "site": "private location",
    }))
    alias = active / "alpha-site"
    alias.symlink_to("alpha/wolt/site")
    existing_output = active / "published.html"
    existing_output.write_bytes(b"prior publication stays closed")
    pair = make_pair()
    stage_root = stage_copy(preview(), pair)
    receipt_path = stage_root / "verified.json"
    verified_digest = protected._digest(receipt_path)
    receipt = json.loads(receipt_path.read_text())

    authority = p["data"].parent / "authority"
    authority.mkdir(mode=0o700)
    custody = p["data"] / "rollback-private"
    custody.mkdir(mode=0o700)
    install = p["new-folders"] / "installed"
    registry = p["policy"] / protected.REGISTRY
    publication = authority / f'{"a" * 32}-2-publication.json'
    policy_custody = p["policy"].parent / "policy-custody"
    policy_custody.mkdir(mode=0o700)

    def seal(path, record):
        with backup.sealed_file(path, None) as stream:
            stream.write(json.dumps(record, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
        protected._sync_directory(path.parent)

    publication_plan = {"reopen": [], "withdraw": {alias.name: os.readlink(alias)},
                        "unchanged": {existing_output.name: protected._digest(existing_output)}}
    seal(publication, publication_plan)
    publication_digest = protected._digest(publication)
    current = guard.RecoveryIdentity("a" * 32, 2, receipt["pair"], receipt["normal_sha256"],
                                     receipt["protected_sha256"], tuple(sorted(selection.values())))
    earlier = replace(current, generation=0, migrated=())

    def gate(expected, isolated=True):
        with guard.startup_admission(authority, p["data"], current.lodge, enrolled=True, isolated=isolated,
                                     observe_storage=lambda: expected, wolts_dir=active) as decision:
            return decision

    def record(state, verify=lambda: True, **values):
        guard.record_transition(authority, p["data"], current, state, verify, wolts_dir=active, **values)

    plan = promotion.PrivatePromotion(p["data"], active, authority, stage_root, install, custody,
                                      p["policy"], policy_custody, verified_digest, publication_digest,
                                      (os.geteuid(), os.getegid()))
    old_scope = f"{current.lodge}-1"
    for root in (custody, policy_custody):
        retained = root / old_scope
        retained.mkdir(mode=0o700)
        (retained / "new-registry").write_bytes(b"prior generation history")
    custody = custody / f"{current.lodge}-{current.generation}"
    policy_custody = policy_custody / f"{current.lodge}-{current.generation}"
    original_registry = protected._digest(registry)

    def observe():
        return promotion.observe_private_commit(plan, current)

    def promote_privately():
        promotion.promote_private(plan, current, lambda: True)

    record("preparing", earlier=earlier)
    staged_file = stage_root / "copy/workspaces" / selection["alpha"] / "w/tool"
    saved = staged_file.read_bytes()
    staged_file.chmod(0o710)
    staged_file.write_bytes(b"changed stage")
    staged_file.chmod(0o510)
    with pytest.raises(ValueError, match="staged promotion contents changed"):
        promote_privately()
    assert source.is_dir() and alias.is_symlink() and not install.exists()
    staged_file.chmod(0o710)
    staged_file.write_bytes(saved)
    staged_file.chmod(0o510)
    seal(publication, publication_plan | {"reopen": [alias.name]})
    with pytest.raises(ValueError, match="publication plan changed"):
        promote_privately()
    assert source.is_dir() and not install.exists()
    seal(publication, publication_plan)
    rename = Path.rename

    def interrupt_after_rename(path, target):
        result = rename(path, target)
        if path == source:
            raise OSError("interrupted before move sync")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(Path, "rename", interrupt_after_rename)
        with pytest.raises(OSError, match="interrupted before move sync"):
            promote_privately()
    assert gate(None) is guard.Admission.PREPARING
    with pytest.raises(ValueError, match="storage does not match"):
        record("committed", observe_storage=observe)
    if abort in ("partial", "complete"):
        if abort == "complete":
            promote_privately()
            assert observe() == current

        def interrupt_reverse_move(path, target):
            result = rename(path, target)
            if path == custody / source.name:
                raise OSError("interrupted reverse move")
            return result

        with monkeypatch.context() as patch:
            patch.setattr(Path, "rename", interrupt_reverse_move)
            with pytest.raises(OSError, match="interrupted reverse move"):
                promotion.abort_private(plan, current, lambda: True)
        promotion.abort_private(plan, current, lambda: True)
        assert source.is_dir() and os.readlink(alias) == "alpha/wolt/site"
        assert json.loads((source / "wolt/wolt.json").read_text())["description"] == "private text"
        assert not install.exists() and protected._digest(registry) == original_registry
        assert staged_file.read_bytes() == saved
        assert not (policy_custody / "old-registry").exists()
        assert gate(earlier) is guard.Admission.UNAVAILABLE
        guard.recover_transition(authority, p["data"], current, "abort", lambda: True,
                                 lambda: earlier, wolts_dir=active)
        assert gate(earlier) is guard.Admission.ORDINARY_RECOVERY
        return

    promote_privately()
    assert observe() == current
    for root in (custody.parent, policy_custody.parent):
        assert (root / old_scope / "new-registry").read_bytes() == b"prior generation history"
    assert protected._digest(policy_custody / "old-registry") == original_registry
    with closing(sqlite3.connect(registry)) as db:
        assert db.execute("SELECT id FROM principals WHERE name = 'alpha'").fetchone() == (selection["alpha"],)
    assert gate(observe()) is guard.Admission.PREPARING
    assert not alias.is_symlink()
    metadata = source / "wolt/wolt.json"
    assert set(source.iterdir()) == {source / "wolt"}
    assert list((source / "wolt").iterdir()) == [metadata]
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "container/lib"))
    from wolts import list_wolts

    alpha = [entry for entry in list_wolts(active) if entry["name"] == "alpha"]
    assert alpha == [{"name": "alpha", "type": "beaver", "origin": "starter", "dir": str(source)}]
    assert json.loads(metadata.read_text()) == {"name": "alpha", "type": "beaver", "origin": "starter"}
    assert json.loads((active / "renamed/wolt/wolt.json").read_text()) == {"name": "renamed", "type": "beaver"}
    assert json.loads((custody / "alpha/wolt/wolt.json").read_text())["description"] == "private text"
    catalog_bytes = metadata.read_bytes()
    metadata.write_text('{"name":"alpha","type":"otter"}')
    assert observe() is None
    with pytest.raises(ValueError, match="storage does not match"):
        record("committed", observe_storage=observe)
    metadata.write_bytes(catalog_bytes)
    assert (custody / "alpha/wolt/site/index.html").read_bytes() == b"original private site source"
    assert (custody / alias.name).is_symlink() and custody.stat().st_mode & 0o777 == 0o700
    assert existing_output.read_bytes() == b"prior publication stays closed"

    # Simulate the stopped handoff after private writes but before durable commit.
    assert gate(observe(), isolated=False) is guard.Admission.PREPARING
    record("committed", observe_storage=observe)
    assert gate(observe()) is guard.Admission.UNUSED
    assert gate(observe(), isolated=False) is guard.Admission.FLAG_OFF

    def verify_prior(expected):
        return (expected == earlier and protected._digest(pair[0]) == expected.normal_sha256
                and protected._digest(pair[1]) == expected.protected_sha256)

    def begin():
        guard.begin_unused_rollback(authority, p["data"], current, lambda: True, observe, verify_prior,
                                    wolts_dir=active)

    def rollback():
        promotion.rollback_unused_private(plan, current, lambda: True, verify_prior)

    if abort == "unused":
        with pytest.raises(ValueError, match="matching durable intent"):
            rollback()
        begin()

        def finish(witness):
            promotion.finish_private_rollback(plan, current, lambda: True, witness)

        with pytest.raises(ValueError, match="did not restore"):
            finish(lambda _: pytest.fail("unfinished reversal reached predecessor verification"))
        assert gate(None) is guard.Admission.PREPARING
        assert gate(None, isolated=False) is guard.Admission.PREPARING
        with pytest.raises(ValueError, match="matching committed"):
            guard.admit_first_use(authority, p["data"], current, "broker", lambda: True, observe,
                                  isolated=True, wolts_dir=active)

        def interrupt_withdrawal(path, target):
            result = rename(path, target)
            if path == source:
                raise OSError("catalog withdrawn before rollback cursor")
            return result

        with monkeypatch.context() as patch:
            patch.setattr(Path, "rename", interrupt_withdrawal)
            with pytest.raises(OSError, match="catalog withdrawn"):
                rollback()
        assert gate(None) is guard.Admission.PREPARING and not source.exists()
        rollback()
        rollback()
        assert not install.exists() and protected._digest(registry) == original_registry
        assert os.readlink(alias) == "alpha/wolt/site"
        assert json.loads(metadata.read_text())["description"] == "private text"
        assert staged_file.read_bytes() == saved
        assert gate(earlier) is guard.Admission.PREPARING
        with pytest.raises(ValueError, match="did not restore"):
            finish(lambda _: current)
        finish(lambda expected: expected if verify_prior(expected) else None)
        finish(lambda expected: expected if verify_prior(expected) else None)
        assert gate(earlier) is guard.Admission.ORDINARY_RECOVERY
        assert gate(earlier, isolated=False) is guard.Admission.ORDINARY_RECOVERY
        assert gate(current) is guard.Admission.UNAVAILABLE
        return

    guard.admit_first_use(authority, p["data"], current, "broker", lambda: True, observe,
                          isolated=True, wolts_dir=active)
    assert gate(observe()) is guard.Admission.COMMITTED
    with pytest.raises(ValueError, match="matching unused"):
        begin()
    with pytest.raises(ValueError, match="matching durable intent"):
        rollback()

    edited = install / selection["alpha"] / "w/tool"
    edited.chmod(0o710)
    edited.write_bytes(b"post-cutover edit")
    edited.chmod(0o510)
    post, digest = protected._backup_pair(
        p["data"], p["policy"], p["folders"], p["output"], "post-cutover",
        lambda tag: backup.create_backup(active, out_dir=p["output"], tag=tag).archive,
        wolts_dir=active, workspace_store=install, workspace_ids=tuple(selection.values()))
    normal = p["output"] / backup.archive_name("post-cutover", encrypted=True)
    scratch = p["new-policy"]
    restore_data, restore_policy, restore_folders = (scratch / part for part in ("data", "policy", "folders"))
    for directory in (restore_data, restore_policy, restore_folders):
        directory.mkdir(mode=0o700)
    with protected.stage_restore(restore_data, restore_policy, restore_folders, restore_data / "unused",
                                 normal, post, digest, FAKE_KEY) as recovery:
        assert (recovery.workspaces / selection["alpha"] / "w/tool").read_bytes() == b"post-cutover edit"
    assert post != pair[1] and digest != pair[2]
    # Even after capture, rollback cannot restore the earlier ordinary layout.
    with pytest.raises(ValueError, match="drop protected workspace IDs"):
        guard.recover_transition(authority, p["data"], current, "begin-rollback", lambda: True, lambda: current,
                                 preserve_edits=lambda: protected._digest(post) == digest, wolts_dir=active)
    assert edited.read_bytes() == b"post-cutover edit" and gate(current) is guard.Admission.COMMITTED


@pytest.mark.usefixtures("fake_age")
def test_successor_rollback_restores_edit_from_fresh_ordinary_pair(import_stage_fixture, pair_paths, monkeypatch):
    from dataclasses import replace

    from woltspace import import_admission as guard
    from woltspace import import_copy_stage
    from woltspace import import_promotion as promotion
    from woltspace.lodge_storage import data_lock

    p = pair_paths
    active, _, selection, _, preview, stage_copy = import_stage_fixture
    monkeypatch.setattr(guard, "ROOT_UID", os.geteuid())
    authority = p["output"] / "authority"
    custody = p["data"] / "custody"
    policy_custody = p["policy"].parent / "policy-custody"
    for path in (authority, custody, policy_custody):
        path.mkdir(mode=0o700)
    lodge = "a" * 32
    ordinary_roots = tuple(promotion._anchor(path) for path in (p["data"], active, p["policy"], p["folders"]))
    edited = active / "renamed" / "note"
    edited.write_text("before either attempt")

    def capture(tag, name):
        normal, archive, digest, normal_digest = import_copy_stage.capture_ordinary_pair_locked(
            p["data"], p["policy"], p["folders"], active, p["output"], tag,
            lambda label: backup.create_backup(active, out_dir=p["output"], tag=label).archive,
            selected={name: selection[name]}, node_owner=(os.geteuid(), os.getegid()), identity=FAKE_KEY)
        return (normal, archive, digest), guard.RecoveryIdentity(lodge, 0, tag, normal_digest, digest, ())

    def gate(predecessor, isolated, *, expected_roots=ordinary_roots):
        def observe():
            roots = tuple(promotion._anchor(path) for path in (p["data"], active, p["policy"], p["folders"]))
            return predecessor if roots == expected_roots else None

        with guard.startup_admission(authority, p["data"], lodge, enrolled=True, isolated=isolated,
                                     observe_storage=observe, wolts_dir=active) as admission:
            return admission

    def attempt(identity, earlier, pair, name, folder):
        target, preview_output = folder / "target", folder / "preview"
        folder.mkdir(mode=0o700)
        for path in (target, preview_output):
            path.mkdir(mode=0o700)
        selected = {name: selection[name]}
        stage = stage_copy(preview(selected, preview_output), pair, selection=selected, target=target)
        publication = authority / f"{lodge}-{identity.generation}-publication.json"
        with backup.sealed_file(publication, None) as stream:
            stream.write(b'{"reopen":[],"withdraw":{},"unchanged":{}}')
        plan = promotion.PrivatePromotion(p["data"], active, authority, stage, target / "installed", custody,
                                          p["policy"], policy_custody, protected._digest(stage / "verified.json"),
                                          protected._digest(publication), (os.geteuid(), os.getegid()))
        promotion.promote_private(plan, identity, lambda: True)
        observe = lambda: promotion.observe_private_commit(plan, identity)
        guard.record_transition(authority, p["data"], identity, "committed", lambda: True,
                                observe_storage=observe, wolts_dir=active)

        def verify_prior(expected):
            return (expected == earlier and protected._digest(pair[0]) == expected.normal_sha256
                    and protected._digest(pair[1]) == expected.protected_sha256)

        guard.begin_unused_rollback(authority, p["data"], identity, lambda: True, observe, verify_prior, wolts_dir=active)
        promotion.rollback_unused_private(plan, identity, lambda: True, verify_prior)
        promotion.finish_private_rollback(plan, identity, lambda: True,
                                           lambda expected: expected if verify_prior(expected) else None)
        assert not plan.installed.exists()
        return plan

    with protected.offline_lock(p["data"], wolts_dir=active):
        pair1, earlier1 = capture("before-first", "alpha")
    identity1 = replace(earlier1, generation=1, migrated=(selection["alpha"],))
    guard.record_transition(authority, p["data"], identity1, "preparing", lambda: True, earlier=earlier1,
                            wolts_dir=active)
    first = attempt(identity1, earlier1, pair1, "alpha", p["new-folders"] / "first")
    assert gate(earlier1, True) is guard.Admission.ORDINARY_RECOVERY
    edited.write_text("ordinary edit between attempts")
    assert gate(earlier1, False) is guard.Admission.ORDINARY_RECOVERY
    first_journal = promotion._journal_path(first, identity1)
    history = first_journal.read_bytes()
    new_registry = policy_custody / f"{lodge}-1/new-registry"
    prior_registry_bytes = new_registry.read_bytes()
    pairs = []

    def capture_successor(previous):
        assert previous.identity == identity1 and previous.state == guard.UNUSED_ROLLED_BACK
        for path in (p["data"], active):
            with pytest.raises(BlockingIOError), data_lock(path, exclusive=False):
                pytest.fail("ordinary capture ran outside the stopped lease")
        assert not first.installed.exists() and first_journal.read_bytes() == history
        pair, earlier = capture("before-second", "renamed")
        pairs.append((pair, earlier))
        return earlier

    migrated = (selection["renamed"],)
    identity2 = guard.record_ordinary_successor(authority, p["data"], lodge, migrated,
                                                lambda: True, capture_successor, wolts_dir=active)
    assert identity2.generation == 2 and identity2.pair == "before-second"
    assert identity2 == guard.record_ordinary_successor(
        authority, p["data"], lodge, migrated, lambda: True,
        lambda _: pytest.fail("successor retry replaced pinned pair"), wolts_dir=active)
    assert gate(earlier1, True) is guard.Admission.UNAVAILABLE
    pair2, earlier2 = pairs[0]
    second = attempt(identity2, earlier2, pair2, "renamed", p["new-folders"] / "second")
    assert first_journal.read_bytes() == history and new_registry.read_bytes() == prior_registry_bytes
    outcome = json.loads((authority / f"{lodge}-1-outcome.json").read_text())
    assert outcome["state"] == guard.UNUSED_ROLLED_BACK and outcome["identity"]["pair"] == "before-first"
    assert (second.stage / "copy/workspaces" / selection["renamed"] / "w/note").read_text() == "ordinary edit between attempts"
    for isolated in (False, True):
        assert gate(earlier2, isolated) is guard.Admission.ORDINARY_RECOVERY
        assert edited.read_text() == "ordinary edit between attempts"
        assert gate(earlier1, isolated) is guard.Admission.UNAVAILABLE
        assert gate(earlier2, isolated, expected_roots=()) is guard.Admission.UNAVAILABLE


@pytest.mark.usefixtures("fake_age")
@pytest.mark.parametrize("with_workspace", [True, False])
def test_native_archive_validates_source_roles_and_maps_destination(
    workspace_source, pair_paths, monkeypatch, with_workspace,
):
    from types import SimpleNamespace

    p = pair_paths
    store, work, _ = workspace_source
    note = work / "note"
    note.write_bytes(b"portable workspace")
    link = work / "note-link"
    link.symlink_to("note")
    source_service, source_worker = (2010, 2110), (2011, 2111)
    target_service, target_worker = (3010, 3110), (3011, 3111)

    def enrollment(service, worker):
        return SimpleNamespace(service=SimpleNamespace(uid=service[0], gid=service[1]),
                               worker=SimpleNamespace(uid=worker[0], gid=worker[1]))

    source = enrollment(source_service, source_worker)
    destination = enrollment(target_service, target_worker)
    worker_inodes = {(path.lstat().st_dev, path.lstat().st_ino) for path in (work, note, link)}
    service_inodes = {(path.lstat().st_dev, path.lstat().st_ino) for path in (
        store, work.parent, p["policy"], p["policy"] / protected.REGISTRY, p["folders"],
        *p["folders"].rglob("*"),
    )}
    owner = protected._owner

    def disk_owner(info):
        inode = info.st_dev, info.st_ino
        if inode in worker_inodes:
            return source_worker
        if inode in service_inodes:
            return source_service
        return owner(info)

    monkeypatch.setattr(protected, "_owner", disk_owner)
    tag = "native-roles"
    archive, digest = protected._backup_pair(
        p["wolts"], p["policy"], p["folders"], p["output"], tag, lambda label: ordinary(p, label),
        workspace_store=store if with_workspace else None,
        workspace_ids=(work.parent.name,) if with_workspace else (), source_enrollment=source,
    )
    normal = p["output"] / backup.archive_name(tag, encrypted=True)
    observed = {}

    def record_tar_owner(_tar, member, path, numeric_owner):
        assert numeric_owner
        observed[str(path)] = (member.uid, member.gid)

    def record_owner(path, uid, gid, *, follow_symlinks=True):
        if not follow_symlinks:
            assert path.is_symlink()
        observed[str(path)] = (uid, gid)

    def record_file_owner(fd, uid, gid):
        observed[os.readlink(f"/proc/self/fd/{fd}")] = (uid, gid)

    monkeypatch.setattr(tarfile.TarFile, "chown", record_tar_owner)
    monkeypatch.setattr(os, "chown", record_owner)
    monkeypatch.setattr(os, "fchown", record_file_owner)

    with pytest.raises(ValueError, match="unsupported protected archive format"), stage(p, normal, archive, digest):
        pytest.fail("native archive staged without destination enrollment")
    with protected.stage_restore(p["data"], p["new-policy"], p["new-folders"], p["new-normal"],
                                 normal, archive, digest, FAKE_KEY, destination_enrollment=destination) as received:
        assert observed[str(received.registry)] == target_service
        assert observed[str(received.folders)] == target_service
        if with_workspace:
            assert received.workspaces is not None
            assert observed[str(received.workspaces)] == target_service
            private = received.workspaces / work.parent.name / "w"
            assert (private / "note").read_bytes() == b"portable workspace"
            assert observed[str(private)] == observed[str(private / "note")] == target_worker
            assert observed[str(private / "note-link")] == target_worker
            assert os.readlink(private / "note-link") == "note"
        else:
            assert received.workspaces is None
    empty_targets(p)

    defects = ("helper", "workspace", "roles") if with_workspace else ("helper", "roles")
    for defect in defects:
        changed = p["output"] / f"invalid-native-{defect}.age"
        with (
            backup._decrypted(archive, FAKE_KEY) as plain,
            tarfile.open(fileobj=plain, mode="r|gz") as read,
            backup.sealed_file(changed, backup._encryption()) as sealed,
            tarfile.open(fileobj=sealed, mode="w|gz") as out,
        ):
            for member in read:
                payload = read.extractfile(member) if member.isfile() else None
                if defect == "helper" and member.name == protected.REGISTRY:
                    member.uid = source_worker[0]
                elif defect == "workspace" and member.name.endswith("/w/note"):
                    member.gid = source_service[1]
                elif defect == "roles" and member.name == protected.MANIFEST:
                    assert payload is not None
                    manifest = json.load(payload)
                    assert manifest["format"] == 3
                    assert manifest["source_roles"] == {"service": list(source_service), "worker": list(source_worker)}
                    manifest["source_roles"]["worker"] = list(source_service)
                    payload = io.BytesIO(json.dumps(manifest).encode())
                    member.size = payload.getbuffer().nbytes
                out.addfile(member, payload)
        with (
            pytest.raises(ValueError, match="owner|distinct"),
            protected.stage_restore(p["data"], p["new-policy"], p["new-folders"], p["new-normal"],
                                    normal, changed, protected._digest(changed), FAKE_KEY,
                                    destination_enrollment=destination),
        ):
            pytest.fail("mismatched source ownership reached staging")
        empty_targets(p)


@pytest.mark.usefixtures("fake_age")
def test_native_archive_caller_locks_stopped_roots_and_publishes_fresh_destination(pair_paths, workspace_source, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    from woltspace import native_archive
    from woltspace.lodge_storage import data_lock

    p = pair_paths
    workspaces, work, _ = workspace_source
    node, worker = (3010, 3110), (3011, 3111)
    service = os.geteuid(), os.getegid()
    ordinary_root = p["data"] / "catalog"
    p["wolts"].rename(ordinary_root)
    note = work / "note"
    note.write_bytes(b"the protected workspace")
    fresh_data = p["output"].parent / "fresh-data"
    fresh_active = fresh_data / "catalog"
    fresh_store = p["output"].parent / "fresh-store"
    for path in (fresh_data, fresh_active, fresh_store):
        path.mkdir(mode=0o700)

    def account(ids):
        return SimpleNamespace(uid=ids[0], gid=ids[1])

    source = SimpleNamespace(data_root=p["data"], managed_prefix=ordinary_root, workspaces=workspaces,
                             node=account(node), worker=account(worker), service=account(service))
    target_service = 4010, 4110
    target_node = 4012, 4112
    target = SimpleNamespace(data_root=fresh_data, managed_prefix=fresh_active, workspaces=fresh_store,
                             node=account(target_node), worker=account((4011, 4111)), service=account(target_service))
    owner = protected._owner
    simulated = {path.lstat().st_ino: ids for path, ids in
                 ((ordinary_root, node), (fresh_active, target_node), (work, worker), (note, worker),
                  (p["new-policy"], target_service), (p["new-folders"], target_service), (fresh_store, target_service))}
    monkeypatch.setattr(protected, "_owner", lambda info: simulated.get(info.st_ino, owner(info)))

    def snapshot(active, output, tag, account):
        assert (active, account) == (ordinary_root, node)
        return backup.create_backup(active, out_dir=output, tag=tag).archive

    def restore(archive, *, to, identity, rebase_to, node):
        assert (rebase_to, node) == (fresh_active, target_node)
        backup.restore_backup(archive, to=to, identity=identity, rebase_to=rebase_to)

    monkeypatch.setattr(protected, "_node_backup", snapshot)
    monkeypatch.setattr(protected, "_node_restore", restore)
    monkeypatch.setattr(os, "chown", lambda *args, **kwargs: None)
    monkeypatch.setattr(os, "fchown", lambda *args: None)

    acquisitions = []

    @contextmanager
    def record_lock(root, *, exclusive):
        acquisitions.append(root)
        with data_lock(root, exclusive=exclusive) as fd:
            yield fd

    from woltspace import lodge_storage

    monkeypatch.setattr(lodge_storage, "data_lock", record_lock)
    monkeypatch.setattr(protected, "data_lock", record_lock)
    monkeypatch.setattr(native_archive, "data_lock", record_lock)

    def assert_stopped(*roots):
        assert acquisitions[-len(roots):] == list(roots)
        for root in roots:
            with pytest.raises(BlockingIOError), data_lock(root, exclusive=False):
                pytest.fail("native archive operation skipped a stopped lease")
        return True

    archive, digest = native_archive.backup_stopped(
        source, p["policy"], p["folders"], p["output"], "native-caller", (work.parent.name,),
        lambda: assert_stopped(p["data"], ordinary_root, p["policy"], p["folders"], workspaces),
    )
    normal = p["output"] / backup.archive_name("native-caller", encrypted=True)
    with pytest.raises(ValueError, match="fresh stopped"):
        native_archive.restore_fresh(target, p["new-policy"], p["new-folders"], normal, archive, digest,
                                     FAKE_KEY, lambda: False)
    assert not list(fresh_active.iterdir()) and not list(fresh_store.iterdir())
    policy_inode = p["new-policy"].stat().st_ino
    simulated[policy_inode] = (9010, 9110)
    with pytest.raises(ValueError, match="unsafe backup directory"):
        native_archive.restore_fresh(target, p["new-policy"], p["new-folders"], normal, archive, digest,
                                     FAKE_KEY, lambda: True)
    simulated[policy_inode] = target_service
    target_roots = (fresh_data, fresh_active, p["new-policy"], p["new-folders"], fresh_store)
    completions = []

    def begin():
        assert_stopped(*target_roots)
        assert (fresh_store / protected.STAGE).is_dir()
        assert not (fresh_active / "alpha").exists()
        return True

    def finish(pair, normal_sha, principals):
        assert_stopped(*target_roots)
        assert not any((root / protected.STAGE).exists() for root in target_roots)
        assert (fresh_store / work.parent.name / "w/note").read_bytes() == b"the protected workspace"
        completions.append((pair, normal_sha, principals))

    with pytest.raises(ValueError, match="digest mismatch"):
        native_archive.restore_fresh(
            target, p["new-policy"], p["new-folders"], normal, archive, "0" * 64, FAKE_KEY,
            lambda: True, begin_install=lambda: pytest.fail("invalid archive consumed enrollment"),
        )
    assert native_archive.restore_fresh(
        target, p["new-policy"], p["new-folders"], normal, archive, digest, FAKE_KEY,
        lambda: assert_stopped(*target_roots), begin_install=begin, finish_install=finish,
    ) == "native-caller"
    assert completions == [("native-caller", protected._digest(normal), (work.parent.name,))]
    assert (fresh_active / "alpha/wolt/wolt.json").is_file()
    assert (fresh_store / work.parent.name / "w/note").read_bytes() == b"the protected workspace"
    assert protected._registry(p["new-policy"] / protected.REGISTRY) == 4
    assert not any((root / protected.STAGE).exists()
                   for root in (fresh_data, fresh_store, p["new-policy"], p["new-folders"]))
