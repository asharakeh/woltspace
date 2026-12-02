import os
import signal
import time
from unittest.mock import Mock

from woltspace.protected_pid_namespace import NamespaceChild, _authorize, _mount_supervisor_proc
from woltspace.protected_project_roots import ProjectBusy, ProjectRoots

import pytest


def test_namespace_handle_waits_for_exact_child_and_reaps_it():
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(write_end)
        try:
            os.read(read_end, 1)
        finally:
            os._exit(7)
    os.close(read_end)
    child = NamespaceChild(os.pidfd_open(pid))
    try:
        assert child.poll() is None
        os.close(write_end)
        write_end = None
        assert child.wait(5) == 7
        assert child.poll() == 7
    finally:
        if write_end is not None:
            os.close(write_end)
        child.terminate()
        child.wait(5)


def test_namespace_handle_kills_and_reaps_the_pinned_process():
    pid = os.fork()
    if pid == 0:
        while True:
            signal.pause()
    child = NamespaceChild(os.pidfd_open(pid))
    try:
        child.terminate()
        assert child.wait(5) == -signal.SIGKILL
    finally:
        child.terminate()
        child.wait(5)



def test_failed_authorization_returns_the_unconfirmed_namespace_to_launcher():
    channel = Mock()
    channel.recv.return_value = b""
    child = Mock(reap_pending=False)
    child.wait.side_effect = TimeoutError("unconfirmed")
    assert _authorize(channel, child) is child
    assert child.reap_pending
    child.terminate.assert_called_once_with()
    child.wait.assert_called_once_with(5)
    channel.sendall.assert_called_once_with(b"A")



def test_resume_same_root_after_stopped_descendants_are_reaped(tmp_path, monkeypatch):
    from woltspace import native_workspace

    # A distinct UID is not ptraceable by the supervisor under this Docker profile.
    # Model the proc visibility contract before exercising stop and same-root replay.
    mount = Mock()
    monkeypatch.setattr(os, "readlink", lambda path: "1" if path == "/proc/self" else "")
    _mount_supervisor_proc(mount)
    mount.assert_called_once_with(
        b"proc", b"/proc",
        native_workspace.RDONLY | native_workspace.NOSUID | native_workspace.NODEV | native_workspace.NOEXEC,
        b"proc", b"hidepid=0",
    )
    roots = ProjectRoots(tmp_path)
    first = roots.reserve(tmp_path, filtered=True)
    pid = os.fork()
    if pid == 0:
        time.sleep(10)
        os._exit(0)
    child = NamespaceChild(os.pidfd_open(pid))
    try:
        with pytest.raises(ProjectBusy):
            roots.reserve(tmp_path, filtered=False)
        child.terminate()
        assert child.wait(5) == -signal.SIGKILL
    finally:
        child.terminate()
        child.wait(5)
        roots.release(first)
    roots.release(roots.reserve(tmp_path, filtered=False))
