import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import native_workspace as workspace

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux mount and descriptor operations")


@pytest.mark.parametrize(("flags", "hidepid", "device", "accept"), [
    ("ro,nosuid,nodev,noexec", "ptraceable", "0:42", True),
    ("ro,nosuid,nodev,noexec", "4", "0:42", True),
    ("ro,nosuid,nodev,noexec", "2", "0:42", False),
    ("rw,nosuid,nodev,noexec", "4", "0:42", False),
    ("ro,nosuid,nodev", "4", "0:42", False),
    ("ro,nosuid,nodev,noexec", "4", "0:41", False),
])
def test_proc_mount_requires_verified_device_and_options(flags, hidepid, device, accept):
    mountinfo = ("4 3 0:41 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
                 f"5 4 {device} / /proc {flags} - proc proc rw,hidepid={hidepid}\n")
    assert workspace._proc_restricted(mountinfo, os.makedev(0, 42)) is accept


def test_directory_uses_descriptor_relative_no_follow(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    flags = os.O_DIRECTORY | os.O_CLOEXEC
    parent = os.open(tmp_path, flags)
    try:
        with workspace._directory("real", owner=os.getuid(), parent=parent, private=True) as (_, info):
            assert info.st_ino == real.stat().st_ino
        with pytest.raises(OSError), workspace._directory("link", owner=os.getuid(), parent=parent):
            pytest.fail("symlink opened as workspace")
    finally:
        os.close(parent)


@pytest.mark.parametrize("condition", ["ready", "foreign", "swapped", "post-bind-changed", "proc-error"])
def test_workspace_admission_stops_at_the_first_refusal(tmp_path, monkeypatch, condition):
    from contextlib import contextmanager

    store, target = tmp_path / "workspaces", tmp_path / "target"
    target.mkdir()
    service, worker = 990, 991
    principal = f"p-{'a' * 32}"
    calls = []
    mount = workspace.BIND
    remount = workspace.REMOUNT | workspace.BIND | workspace.NOSUID | workspace.NODEV

    def identity(inode, uid):
        return SimpleNamespace(st_dev=1, st_ino=inode, st_uid=uid, st_gid=uid, st_mode=stat.S_IFDIR | 0o755)

    fd_info = [identity(8, worker), identity(12 if condition == "swapped" else 8, worker)]
    targets = iter([identity(5, 0), identity(11 if condition == "post-bind-changed" else 8, worker)])

    @contextmanager
    def open_workspace(root, stable_id, service_uid, worker_uid):
        assert (root, stable_id, service_uid, worker_uid) == (store, principal, service, worker)
        index = sum(c == ("open",) for c in calls)
        calls.append(("open",))
        yield 81 + index, fd_info[index]

    class Kernel:
        def private_namespace(self):
            calls.append(("namespace",))

        def mount(self, source, path, flags):
            assert path == os.fsencode(target)
            calls.append(("mount", source, flags))

    def private_proc(mounter):
        assert mounter.__name__ == "mount"
        calls.append(("proc",))
        if condition == "proc-error":
            raise ValueError("native workspace view unavailable")

    expected = [("open",), ("namespace",), ("open",), ("mount", b"/proc/self/fd/82", mount),
                ("mount", None, remount), ("proc",)]

    with monkeypatch.context() as isolated:
        isolated.setattr(workspace.os, "geteuid", lambda: 0)
        isolated.setattr(workspace, "protected", lambda _path: None)
        isolated.setattr(workspace, "_workspace", open_workspace)
        isolated.setattr(workspace, "LinuxMount", Kernel)
        isolated.setattr(workspace, "_mount_private_proc", private_proc)
        isolated.setattr(workspace.os.path, "ismount", lambda _path: False)
        isolated.setattr(Path, "lstat", lambda path: next(targets) if path == target else pytest.fail("unexpected path"))
        claimed = "outside" if condition == "foreign" else principal
        if condition == "ready":
            workspace.enter(store, claimed, target, service_uid=service, worker_uid=worker)
        else:
            with pytest.raises(ValueError, match="native workspace view unavailable"):
                workspace.enter(store, claimed, target, service_uid=service, worker_uid=worker)

    stops = {"foreign": 0, "swapped": 3, "post-bind-changed": 5, "proc-error": 6, "ready": 6}
    assert calls == expected[:stops[condition]]
