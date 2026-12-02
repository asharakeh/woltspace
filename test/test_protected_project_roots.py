import os

import pytest

from woltspace.protected_project_roots import PROJECT_ID, ProjectBusy, ProjectRoots, enter_project


@pytest.mark.parametrize("raw_is_ancestor", [True, False])
def test_raw_overlap_blocks_filtered_and_retries_after_release(tmp_path, raw_is_ancestor):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    raw, filtered = (project, nested) if raw_is_ancestor else (nested, project)

    roots = ProjectRoots()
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
    roots = ProjectRoots()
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
        ProjectRoots().reserve(tmp_path / "alias" / "project", filtered=True)



def test_worker_refuses_replacement_and_uses_pinned_grant(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    roots = ProjectRoots()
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
    roots = ProjectRoots()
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
    roots = ProjectRoots()
    reservation = roots.reserve(child, filtered=False)
    try:
        child.rename(new_parent / child.name)
        with pytest.raises(ProjectBusy, match="retry"):
            roots.reserve(new_parent, filtered=True)
        roots.release(roots.reserve(old_parent, filtered=True))
    finally:
        roots.release(reservation)
    roots.release(roots.reserve(new_parent, filtered=True))
