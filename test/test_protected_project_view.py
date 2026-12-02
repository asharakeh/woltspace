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
