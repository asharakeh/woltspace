import os
import runpy
from pathlib import Path

import pytest


def test_old_image_launch_requires_the_exact_admitted_generation(tmp_path):
    file = Path(__file__).parent / "box-migration-fixture/old-launch.py"
    command = runpy.run_path(str(file))["command"]
    wolts = tmp_path / "wolts"
    claude = tmp_path / "claude"
    wolts.mkdir()
    claude.mkdir()

    def anchor(path):
        info = path.stat()
        return [info.st_dev, info.st_ino]

    image = "sha256:" + "a" * 64
    record = {"state": "ordinary", "image": image, "name": "box-migration-fixture",
              "wolts": str(wolts), "wolts_anchor": anchor(wolts),
              "claude": str(claude), "claude_anchor": anchor(claude)}
    assert command(record)[-5:] == [
        "--mount", f"type=bind,src={wolts},dst=/workspace/wolts",
        "--mount", f"type=bind,src={claude},dst=/home/node/.claude", image,
    ]
    with pytest.raises(ValueError, match="fenced"):
        command({**record, "state": "protected"})
    wolts.rename(tmp_path / "retained")
    wolts.mkdir()
    with pytest.raises(ValueError, match="mount changed"):
        command(record)


def test_disposable_generation_copy_keeps_mounts_and_original_independent(tmp_path):
    stage = runpy.run_path(str(Path(__file__).parent / "box-migration-fixture/stage-volumes.py"))["stage"]
    custody, source = tmp_path / "custody", tmp_path / "source"
    custody.mkdir(mode=0o700)
    (source / "wolts").mkdir(parents=True)
    (source / "claude").mkdir()
    (source / "wolts/data").write_bytes(b"original")
    (source / "wolts/alias").symlink_to("data")
    (source / "claude/transcript").write_bytes(b"saved turn")

    result = stage(custody, source, "protected")
    wolts, claude = map(Path, (result["wolts"], result["claude"]))
    assert (wolts / "alias").readlink() == Path("data")
    assert (claude / "transcript").read_bytes() == b"saved turn"
    (wolts / "data").write_bytes(b"edit")
    assert (source / "wolts/data").read_bytes() == b"original"
    with pytest.raises(FileExistsError):
        stage(custody, source, "protected")


def test_old_launch_holds_a_shared_generation_lease(tmp_path):
    import fcntl

    fixture = runpy.run_path(str(Path(__file__).parent / "box-migration-fixture/old-launch.py"))
    record = tmp_path / "generation.json"
    fd = os.open(tmp_path, os.O_RDONLY)
    try:
        with fixture["launch_lease"](record), pytest.raises(BlockingIOError):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(fd)


def test_host_generation_switch_requires_stopped_independent_binds(tmp_path, monkeypatch):
    import json

    fixture = runpy.run_path(str(Path(__file__).parent / "box-migration-fixture/old-launch.py"))
    switch = fixture["switch"]
    record, pending = tmp_path / "current.json", tmp_path / "next.json"

    def generation(state, name):
        data = {"state": state, "name": "box-migration-fixture", "image": "sha256:" + "a" * 64}
        for role in ("wolts", "claude"):
            mount = tmp_path / name / role
            mount.mkdir(parents=True)
            info = mount.stat()
            data.update({role: str(mount), role + "_anchor": [info.st_dev, info.st_ino]})
        return data

    ordinary, protected, successor = (generation(*args) for args in (
        ("ordinary", "old"), ("protected", "new"), ("ordinary", "undo"),
    ))
    record.write_text(json.dumps(ordinary))
    pending.write_text(json.dumps(protected))
    monkeypatch.setitem(switch.__globals__, "_read", lambda path: json.loads(path.read_text()))
    with pytest.raises(ValueError, match="must be stopped"):
        switch(record, pending, tmp_path, lambda _: False)
    assert json.loads(record.read_text()) == ordinary
    switch(record, pending, tmp_path, lambda _: True)
    assert json.loads(record.read_text()) == protected
    with pytest.raises(ValueError, match="fenced"):
        fixture["command"](protected)
    pending.write_text(json.dumps(successor))
    switch(record, pending, tmp_path, lambda _: True)
    assert json.loads(record.read_text()) == successor
    assert Path(ordinary["wolts"]).is_dir()


def test_interrupted_archive_restore_leaves_no_published_generation(tmp_path, monkeypatch):
    fixture = runpy.run_path(str(Path(__file__).parent / "box-migration-fixture/stage-volumes.py"))
    stage = fixture["stage"]
    base, source = tmp_path / "custody", tmp_path / "source"
    base.mkdir(mode=0o700)
    (source / "wolts").mkdir(parents=True)
    (source / "claude").mkdir()
    (source / "wolts/continued").write_bytes(b"updated")
    (source / "claude/history.jsonl").write_bytes(b"continued turn")

    def interrupt(archive, destination):
        assert archive.is_file()
        (destination / "wolts").mkdir()
        raise InterruptedError("interrupted after the first bind")

    with monkeypatch.context() as patch:
        patch.setitem(stage.__globals__, "restore", interrupt)
        with pytest.raises(InterruptedError, match="first bind"):
            stage(base, source, "ordinary-successor")
    assert list(base.iterdir()) == []
    binds = stage(base, source, "ordinary-successor")
    assert (Path(binds["wolts"]) / "continued").read_bytes() == b"updated"
    assert (Path(binds["claude"]) / "history.jsonl").read_bytes() == b"continued turn"


def test_archive_refuses_extraction_through_a_symlink_before_writing(tmp_path):
    import tarfile

    fixture = runpy.run_path(str(Path(__file__).parent / "box-migration-fixture/stage-volumes.py"))
    archive, destination = tmp_path / "fixture.tar", tmp_path / "generation"
    destination.mkdir(mode=0o700)
    with tarfile.open(archive, "x:") as bundle:
        for name, kind in (("wolts", tarfile.DIRTYPE), ("claude", tarfile.DIRTYPE),
                           ("wolts/link", tarfile.SYMTYPE), ("wolts/link/file", tarfile.REGTYPE)):
            member = tarfile.TarInfo(name)
            member.type = kind
            if member.issym():
                member.linkname = str(tmp_path)
            bundle.addfile(member)
    with pytest.raises(ValueError, match="archive parent"):
        fixture["restore"](archive, destination)
    assert list(destination.iterdir()) == []
    assert not (tmp_path / "file").exists()
