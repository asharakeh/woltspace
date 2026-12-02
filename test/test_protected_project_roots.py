import os

import pytest

from woltspace.protected_project_roots import ProjectBusy, ProjectRoots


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
