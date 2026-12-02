import os
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from woltspace import protected_project_view as views


def test_project_view_is_shared_until_final_release(monkeypatch):
    view = SimpleNamespace(child=Mock(), descriptor=42, references=0, close=Mock())
    view.child.poll.return_value = None
    start = Mock(return_value=view)
    monkeypatch.setattr(views, "ProjectView", start)
    first, second = [SimpleNamespace(identity=(1, 2)) for _ in range(2)]
    registry = views.ProjectViews("worker", {"control"})

    assert registry.acquire(first) is registry.acquire(second) is view
    start.assert_called_once_with(first, "worker", {"control"})
    registry.release(first)
    view.close.assert_not_called()
    registry.release(second)
    view.close.assert_called_once_with()


def test_dead_view_refuses_replacement_while_referenced(monkeypatch):
    view = SimpleNamespace(child=Mock(), descriptor=42, references=0, close=Mock())
    view.child.poll.return_value = 1
    monkeypatch.setattr(views, "ProjectView", Mock(return_value=view))
    first, second = [SimpleNamespace(identity=(1, 2)) for _ in range(2)]
    registry = views.ProjectViews("worker", set())

    assert registry.acquire(first) is view
    with pytest.raises(views.ProjectBusy, match="disconnected"):
        registry.acquire(second)
    assert view.references == 1
    registry.release(first)
    view.close.assert_called_once_with()


def test_daemon_backing_operations(tmp_path):
    from pathlib import Path
    import shutil
    import subprocess

    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("C compiler unavailable")
    repo = Path(__file__).resolve().parents[1]
    executable = tmp_path / "view-policy-test"
    subprocess.run(
        [compiler, "-Wall", "-Wextra", "-Werror", "-I", str(repo / "container"),
         str(repo / "test/box-migration-fixture/project-view-policy-test.c"), "-o", str(executable)],
        check=True, timeout=30,
    )
    backing = tmp_path / "backing"
    backing.mkdir()
    subprocess.run([str(executable), str(backing)], check=True, timeout=5)



@pytest.mark.parametrize("swapped", [False, True])
def test_attach_reopens_namespace_local_view_and_checks_identity(tmp_path, monkeypatch, swapped):
    from woltspace import native_workspace

    project = tmp_path / "backing"
    view = tmp_path / "view"
    project.mkdir()
    view.mkdir()
    inherited = os.open(view, views.DIRECTORY_FLAGS)
    project_info = project.stat()
    expected = os.fstat(inherited)
    monkeypatch.setenv(views.PROJECT_ID, f"{project_info.st_dev}:{project_info.st_ino}")
    monkeypatch.setenv(views.VIEW_FD, str(inherited))
    monkeypatch.setenv(views.VIEW_PATH, str(view))
    if swapped:
        view.rename(tmp_path / "old-view")
        view.mkdir()

    def bind(source, target, flags):
        assert source != os.fsencode(f"/proc/self/fd/{inherited}")
        assert os.stat(source).st_ino == expected.st_ino
        assert os.stat(target).st_ino == project_info.st_ino
        assert flags == native_workspace.BIND

    mount = Mock(side_effect=bind)
    monkeypatch.setattr(native_workspace, "LinuxMount", lambda: SimpleNamespace(mount=mount))
    old_cwd = os.open(".", os.O_DIRECTORY)
    try:
        if swapped:
            with pytest.raises(ValueError, match="view identity differs"):
                views.attach_project_view(project)
            mount.assert_not_called()
        else:
            assert views.attach_project_view(project)
            mount.assert_called_once()
            assert os.environ[views.PROJECT_ID] == f"{expected.st_dev}:{expected.st_ino}"
        with pytest.raises(OSError):
            os.fstat(inherited)
    finally:
        os.fchdir(old_cwd)
        os.close(old_cwd)
