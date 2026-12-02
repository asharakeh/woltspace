from contextlib import ExitStack
import os
from pathlib import Path

import pytest

from woltspace import protected_project_roots as projects
from woltspace.protected_project_roots import PROJECT_ID, ProjectBusy, ProjectMountRefused, ProjectRoots, enter_project


@pytest.mark.parametrize("raw_is_ancestor", [True, False])
def test_raw_overlap_blocks_filtered_and_retries_after_release(tmp_path, raw_is_ancestor):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    raw, filtered = (project, nested) if raw_is_ancestor else (nested, project)

    roots = ProjectRoots(tmp_path)
    first = roots.reserve(raw, filtered=False)
    second = roots.reserve(raw, filtered=False)
    try:
        with pytest.raises(ProjectBusy, match="retry"):
            roots.reserve(filtered, filtered=True)
        roots.release(second)
        with pytest.raises(ProjectBusy, match="retry"):
            roots.reserve(filtered, filtered=True)
    finally:
        roots.release(first)

    admitted = roots.reserve(filtered, filtered=True)
    try:
        with pytest.raises(ProjectBusy, match="retry"):
            roots.reserve(raw, filtered=False)
    finally:
        roots.release(admitted)


def test_same_root_filtered_sessions_keep_distinct_references(tmp_path):
    roots = ProjectRoots(tmp_path)
    first = roots.reserve(tmp_path, filtered=True)
    second = roots.reserve(tmp_path, filtered=True)
    try:
        assert first.identity == second.identity
        assert first.descriptor != second.descriptor
        roots.release(first)
        with pytest.raises(OSError):
            os.fstat(first.descriptor)
        with pytest.raises(ProjectBusy):
            roots.reserve(tmp_path, filtered=False)
    finally:
        roots.release(second)


def test_backing_resolution_refuses_symlink_parents(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "project").mkdir()
    (tmp_path / "alias").symlink_to(tmp_path / "real", target_is_directory=True)
    with pytest.raises(OSError):
        ProjectRoots(tmp_path).reserve(tmp_path / "alias" / "project", filtered=True)



def test_worker_refuses_replacement_and_uses_pinned_grant(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    roots = ProjectRoots(tmp_path)
    reservation = roots.reserve(project, filtered=False)
    monkeypatch.setenv(PROJECT_ID, "%d:%d" % reservation.identity)
    original_cwd = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
    moved = tmp_path / "moved"
    try:
        with enter_project(project) as grant:
            project.rename(moved)
            project.mkdir()
            info = grant.stat()
            assert (info.st_dev, info.st_ino) == reservation.identity
        with pytest.raises(ValueError, match="reservation differs"):
            with enter_project(project):
                pytest.fail("replacement project entered")
    finally:
        os.fchdir(original_cwd)
        os.close(original_cwd)
        roots.release(reservation)


def test_unresolved_raw_reservation_refuses_even_raw_retry(tmp_path):
    roots = ProjectRoots(tmp_path)
    reservation = roots.reserve(tmp_path, filtered=False)
    roots.mark_unresolved(reservation)
    try:
        with pytest.raises(ProjectBusy, match="retry"):
            roots.reserve(tmp_path, filtered=False)
    finally:
        roots.release(reservation)
    roots.release(roots.reserve(tmp_path, filtered=False))



def test_parent_admission_uses_current_ancestry_of_moved_reservation(tmp_path):
    old_parent, new_parent = (tmp_path / name for name in ("old", "new"))
    child = old_parent / "project"
    child.mkdir(parents=True)
    new_parent.mkdir()
    roots = ProjectRoots(tmp_path)
    reservation = roots.reserve(child, filtered=False)
    try:
        child.rename(new_parent / child.name)
        with pytest.raises(ProjectBusy, match="retry"):
            roots.reserve(new_parent, filtered=True)
        roots.release(roots.reserve(old_parent, filtered=True))
    finally:
        roots.release(reservation)
    roots.release(roots.reserve(new_parent, filtered=True))



def test_workspace_mount_alias_refuses_admission(tmp_path, monkeypatch):
    with ExitStack() as cleanup:
        mount, device, _ = projects._mount_anchor(tmp_path, cleanup)
    original = projects.MOUNTINFO.read_text()
    same_device = f"{os.major(device[0])}:{os.minor(device[0])}"
    fake = tmp_path / "mountinfo"
    fake.write_text(original + f"999999 {mount} {same_device} /nested /alias rw - ext4 synthetic rw\n")
    monkeypatch.setattr(projects, "MOUNTINFO", fake)
    with pytest.raises(ProjectMountRefused, match="alias"):
        ProjectRoots(tmp_path).reserve(tmp_path, filtered=True)


def test_foreign_mount_is_refused():
    with pytest.raises(ProjectMountRefused, match="crosses"):
        ProjectRoots(Path("/")).reserve(Path("/proc"), filtered=True)


def test_ancestry_stops_at_designated_inode(tmp_path):
    child = tmp_path / "child"
    child.mkdir()
    with ExitStack() as cleanup:
        anchor = projects._open_project(tmp_path, cleanup)
        candidate = projects._open_project(child, cleanup)
        root = projects._identity(anchor)
        assert projects._live_ancestry(candidate, projects._mount_id(anchor), root) == {
            projects._identity(candidate), root,
        }


def test_worker_mount_capability_check_rejects_permitted_capability(tmp_path, monkeypatch):
    original_read = Path.read_text
    def read(path, *args, **kwargs):
        if path == Path("/proc/self/status"):
            return "CapEff: 0\nCapPrm: 200000\nCapAmb: 0\n"
        return original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    with pytest.raises(ProjectMountRefused, match="capability"):
        projects.require_no_mount_capability()
