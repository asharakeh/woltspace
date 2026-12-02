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

    assert registry.acquire(first) == registry.acquire(second) == 42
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

    assert registry.acquire(first) == 42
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
