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
        with workspace._directory("real", owner=(os.getuid(), os.getuid()), parent=parent, private=True) as (_, info):
            assert info.st_ino == real.stat().st_ino
        with pytest.raises(OSError), workspace._directory("link", owner=(os.getuid(), os.getuid()), parent=parent):
            pytest.fail("symlink opened as workspace")
    finally:
        os.close(parent)


@pytest.mark.parametrize("interrupt", [False, True])
def test_native_first_launch_can_publish_once_and_reuse_existing_private_files(tmp_path, monkeypatch, interrupt):
    store = tmp_path / "workspaces"
    store.mkdir(mode=0o700)
    principal = "p-" + "a" * 32
    stable = store / principal
    folder = stable / "w"
    real_fstat = os.fstat
    owners = {store.stat().st_ino: (990, 990)}
    pending = interrupt

    def inspect(fd):
        info = real_fstat(fd)
        uid, gid = owners.get(info.st_ino, (0, 0))
        return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino, st_mode=info.st_mode, st_uid=uid, st_gid=gid)

    def take(fd, uid, gid):
        nonlocal pending
        if uid == 990 and pending:
            pending = False
            raise OSError("interrupted before stable root publication")
        owners[real_fstat(fd).st_ino] = (uid, gid)

    with monkeypatch.context() as isolated:
        isolated.setattr(workspace.os, "geteuid", lambda: 0)
        isolated.setattr(workspace, "protected", lambda _path: None)
        isolated.setattr(workspace.os, "fstat", inspect)
        isolated.setattr(workspace.os, "fchown", take)
        if interrupt:
            with pytest.raises(OSError, match="interrupted"):
                workspace.provision(store, principal, service_uid=990, worker_uid=991)
            assert owners[folder.stat().st_ino] == (991, 991)
            assert stable.stat().st_ino not in owners
        workspace.provision(store, principal, service_uid=990, worker_uid=991)
        assert owners[stable.stat().st_ino] == (990, 990)
        assert owners[folder.stat().st_ino] == (991, 991)
        assert stat.S_IMODE(stable.stat().st_mode) == 0o700 and stat.S_IMODE(folder.stat().st_mode) == 0o755
        marker = folder / "retained"
        marker.write_text("saved edit")
        workspace.provision(store, principal, service_uid=990, worker_uid=991)
        assert marker.read_text() == "saved edit"
        marker.unlink()
        folder.rmdir()
        with pytest.raises(FileNotFoundError):
            workspace.provision(store, principal, service_uid=990, worker_uid=991)
        assert not folder.exists()


@pytest.mark.parametrize("condition", [
    "unprivileged", "shared-service", "relative-store", "relative-target", "untrusted-target",
    "not-owned", "already-mounted", "occupied",
])
def test_unsafe_target_refuses_before_namespace_creation(monkeypatch, tmp_path, condition):
    store, target = tmp_path / "store", tmp_path / "target"
    target.mkdir()
    if condition == "occupied":
        (target / "retained").touch()
    uid = 991 if condition == "not-owned" else 0
    target_info = SimpleNamespace(st_uid=uid, st_gid=0, st_mode=stat.S_IFDIR | 0o755)

    def trusted(path):
        if condition == "untrusted-target" and path == target:
            raise ValueError("untrusted target")

    with monkeypatch.context() as isolated:
        isolated.setattr(workspace.os, "geteuid", lambda: 1 if condition == "unprivileged" else 0)
        isolated.setattr(workspace.os.path, "ismount", lambda _: condition == "already-mounted")
        isolated.setattr(Path, "lstat", lambda _: target_info)
        isolated.setattr(workspace, "protected", trusted)
        isolated.setattr(workspace, "LinuxMount", lambda: pytest.fail("mount setup was reached"))
        with pytest.raises(ValueError):
            workspace.enter(
                Path("store") if condition == "relative-store" else store, "p-" + "a" * 32,
                Path("target") if condition == "relative-target" else target,
                service_uid=991 if condition == "shared-service" else 990, worker_uid=991,
            )


@pytest.mark.parametrize("condition", ["safe", "workspace-owner", "workspace-device", "stable-mode"])
def test_workspace_fd_chain_checks_device_roles_and_sealed_ancestors(tmp_path, monkeypatch, condition):
    stable = tmp_path / ("p-" + "a" * 32)
    native = stable / "w"
    native.mkdir(parents=True)
    fingerprints = {path.stat().st_ino: index for index, path in enumerate((tmp_path, stable, native))}
    real_fstat = os.fstat

    def fake_fstat(fd):
        index = fingerprints[real_fstat(fd).st_ino]
        uid = 991 if index == 2 and condition != "workspace-owner" else 990
        device = 2 if index == 2 and condition == "workspace-device" else 1
        mode = 0o755 if index == 2 or (index == 1 and condition == "stable-mode") else 0o700
        return SimpleNamespace(st_uid=uid, st_gid=uid, st_dev=device, st_mode=stat.S_IFDIR | mode)

    with monkeypatch.context() as isolated:
        isolated.setattr(workspace.os, "fstat", fake_fstat)
        if condition == "safe":
            with workspace._workspace(tmp_path, stable.name, (990, 990), (991, 991)) as (fd, info):
                assert real_fstat(fd).st_ino == native.stat().st_ino and info.st_uid == 991
        else:
            with pytest.raises(ValueError), workspace._workspace(tmp_path, stable.name, (990, 990), (991, 991)):
                pytest.fail("unsafe workspace admitted")


@pytest.mark.parametrize("changed", [True, False])
def test_namespace_is_verified_and_propagation_is_private(monkeypatch, changed):
    events = []
    namespaces = iter(("first", "second" if changed else "first"))

    def unshare(flags):
        events.append(("unshare", flags))
        return 0

    def mount(*args):
        events.append(("mount", *args))
        return 0

    monkeypatch.setattr(workspace.ctypes, "CDLL", lambda *args, **kwargs: SimpleNamespace(unshare=unshare, mount=mount))
    monkeypatch.setattr(workspace.os, "readlink", lambda _: next(namespaces))
    kernel = workspace.LinuxMount()
    if changed:
        kernel.private_namespace()
        assert events == [("unshare", workspace.NEWNS),
                          ("mount", None, b"/", None, workspace.REC | workspace.PRIVATE, None)]
    else:
        with pytest.raises(ValueError):
            kernel.private_namespace()
        assert events == [("unshare", workspace.NEWNS)]


@pytest.mark.parametrize("fresh", [True, False])
def test_private_proc_requires_a_new_device(monkeypatch, fresh):
    previous = os.makedev(0, 41)
    current = os.makedev(0, 42) if fresh else previous
    devices = iter((previous, current))
    mounts = []
    mountinfo = f"4 3 0:{os.minor(current)} / /proc ro,nosuid,nodev,noexec - proc proc rw,hidepid=4\n"

    with monkeypatch.context() as isolated:
        isolated.setattr(workspace.os, "stat", lambda _: SimpleNamespace(st_dev=next(devices)))
        isolated.setattr(Path, "read_text", lambda _: mountinfo)
        if fresh:
            workspace._mount_private_proc(lambda *args: mounts.append(args))
        else:
            with pytest.raises(ValueError):
                workspace._mount_private_proc(lambda *args: mounts.append(args))
    flags = workspace.RDONLY | workspace.NOSUID | workspace.NODEV | workspace.NOEXEC
    assert mounts == [(b"proc", b"/proc", flags, b"proc", b"hidepid=ptraceable")]


@pytest.mark.parametrize("condition", ["ready", "restricted-source", "foreign", "swapped", "post-bind-changed", "proc-error"])
def test_workspace_admission_stops_at_the_first_refusal(tmp_path, monkeypatch, condition):
    from contextlib import contextmanager

    store, target = tmp_path / "workspaces", tmp_path / "target"
    target.mkdir()
    service, worker = 990, 991
    principal = f"p-{'a' * 32}"
    calls = []
    mount = workspace.BIND
    remount = workspace.REMOUNT | workspace.BIND | workspace.NOSUID | workspace.NODEV
    bound_flags = 0
    if condition == "restricted-source":
        remount |= workspace.RDONLY | workspace.NOEXEC
        bound_flags = os.ST_RDONLY | os.ST_NOEXEC

    def identity(inode, uid):
        return SimpleNamespace(st_dev=1, st_ino=inode, st_uid=uid, st_gid=uid, st_mode=stat.S_IFDIR | 0o755)

    fd_info = [identity(8, worker), identity(12 if condition == "swapped" else 8, worker)]
    targets = iter([identity(5, 0), identity(11 if condition == "post-bind-changed" else 8, worker)])

    @contextmanager
    def open_workspace(root, stable_id, service_owner, worker_owner):
        assert (root, stable_id, service_owner, worker_owner) == (store, principal, (service, service), (worker, worker))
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
        isolated.setattr(workspace.os, "statvfs", lambda _path: SimpleNamespace(f_flag=bound_flags))
        isolated.setattr(Path, "lstat", lambda path: next(targets) if path == target else pytest.fail("unexpected path"))
        claimed = "outside" if condition == "foreign" else principal
        if condition in {"ready", "restricted-source"}:
            workspace.enter(store, claimed, target, service_uid=service, worker_uid=worker)
        else:
            with pytest.raises(ValueError, match="native workspace view unavailable"):
                workspace.enter(store, claimed, target, service_uid=service, worker_uid=worker)

    stops = {"foreign": 0, "swapped": 3, "post-bind-changed": 5, "proc-error": 6, "ready": 6, "restricted-source": 6}
    assert calls == expected[:stops[condition]]


@pytest.mark.parametrize("case", ["safe", "home", "name", "cwd", "prefix", "outside", "runtime-overlap"])
def test_managed_target_is_fixed_to_the_broker_name_under_the_installed_prefix(monkeypatch, case):
    prefix = {"prefix": Path("/"), "home": Path("/home/operator/lodge/wolts"),
              "runtime-overlap": Path("/opt/woltspace/wolts")}.get(case, Path("/lodge/wolts"))
    anchor = {"home": Path("/home/operator"), "outside": Path("/other")}.get(case, prefix)
    wolt = "alpha" if case != "name" else "../alpha"
    expected = prefix / ("beta" if case == "cwd" else wolt)
    calls = []
    store = Path("/var/lib/workspaces")
    principal = "p-" + "a" * 32

    def enter(store, principal, target, service, worker, *, cover, shared):
        assert shared is None
        calls.append((store, principal, target, service, worker, cover))

    monkeypatch.setattr(workspace, "_enter", enter)
    if case in {"safe", "home"}:
        workspace.enter_managed(store, principal, prefix, wolt, expected, service_uid=990, worker_uid=991,
                                service_gid=890, worker_gid=891, cover=anchor)
        assert calls == [(store, principal, prefix / "alpha", (990, 890), (991, 891), anchor)]
    else:
        with pytest.raises(ValueError, match="native workspace view unavailable"):
            workspace.enter_managed(store, principal, prefix, wolt, expected, service_uid=990, worker_uid=991, cover=anchor)
        assert not calls


@pytest.mark.parametrize("case", ["safe", "changed-anchor", "unchanged-mount"])
def test_synthetic_parent_verifies_anchor_and_created_mount(monkeypatch, tmp_path, case):
    parent = tmp_path / "managed"
    parent.mkdir()
    target = parent / "alpha"
    anchor = SimpleNamespace(st_dev=1, st_ino=2, st_uid=230, st_gid=230)
    current = anchor if case != "changed-anchor" else SimpleNamespace(st_dev=1, st_ino=3, st_uid=230, st_gid=230)
    mounted = SimpleNamespace(st_dev=1 if case == "unchanged-mount" else 2)
    calls = []
    kernel = SimpleNamespace(mount=lambda *args: calls.append(args))
    actual_lstat = Path.lstat
    actual_stat = Path.stat
    with monkeypatch.context() as isolated:
        isolated.setattr(Path, "lstat", lambda path: current if path == parent else actual_lstat(path))
        isolated.setattr(Path, "stat", lambda path: mounted if path == parent else actual_stat(path))
        isolated.setattr(workspace, "_empty_target", lambda child: calls.append(("verify", child)))
        if case == "safe":
            workspace._synthetic_parent(kernel, target, parent, anchor)
        else:
            with pytest.raises(ValueError):
                workspace._synthetic_parent(kernel, target, parent, anchor)
    tmpfs = (b"tmpfs", os.fsencode(parent), workspace.PARENT_FLAGS, b"tmpfs", b"mode=0755,size=128k,nr_inodes=64")
    if case == "safe":
        assert calls == [tmpfs, ("verify", target)] and target.is_dir()
    else:
        assert calls == ([tmpfs] if case == "unchanged-mount" else []) and not target.exists()


@pytest.mark.parametrize("case", ["safe", "untrusted-anchor", "symlink-chain", "visible-sibling", "parent-writable"])
def test_managed_admission_requires_a_canonical_anchor_and_read_only_isolated_parent(monkeypatch, tmp_path, case):
    from contextlib import contextmanager

    installed = tmp_path / "installed"
    parent = installed / "wolts"
    parent.mkdir(parents=True)
    if case == "symlink-chain":
        alias = tmp_path / "alias"
        alias.symlink_to(installed, target_is_directory=True)
        parent = alias / "wolts"
    target, store = parent / "alpha", tmp_path / "store"
    events = []
    worker = SimpleNamespace(st_dev=51, st_ino=52, st_uid=991, st_gid=991)

    def protected(path):
        events.append(("protected", path))
        if case == "untrusted-anchor" and path == parent.parent:
            raise ValueError("unsafe anchor")

    @contextmanager
    def directory(*_):
        yield 81, worker

    class Kernel:
        def private_namespace(self):
            events.append(("namespace",))

        def mount(self, *args):
            events.append(("mount", *args))

    expected_prefix = [("protected", store.parent), ("protected", parent.parent)]
    expected_setup = [*expected_prefix, ("chdir", "/"), ("namespace",), ("synthetic", target),
                      ("mount", b"/proc/self/fd/81", os.fsencode(target), workspace.BIND),
                      ("mount", None, os.fsencode(target), workspace.REMOUNT | workspace.BIND | workspace.NOSUID | workspace.NODEV),
                      ("mount", None, os.fsencode(parent), workspace.REMOUNT | workspace.RDONLY | workspace.PARENT_FLAGS)]
    assert parent.is_dir()
    lstat = Path.lstat
    statvfs = os.statvfs

    def mock_statvfs(path):
        if path == target:
            return SimpleNamespace(f_flag=0)
        if path == parent:
            return SimpleNamespace(f_flag=0 if case == "parent-writable" else os.ST_RDONLY)
        return statvfs(path)

    with monkeypatch.context() as isolated:
        isolated.setattr(workspace.os, "geteuid", lambda: 0)
        isolated.setattr(workspace.os, "chdir", lambda path: events.append(("chdir", path)))
        isolated.setattr(workspace, "protected", protected)
        isolated.setattr(workspace, "_workspace", directory)
        isolated.setattr(workspace, "LinuxMount", Kernel)
        isolated.setattr(workspace, "_synthetic_parent", lambda _kernel, path, _cover, _anchor: events.append(("synthetic", path)))
        isolated.setattr(workspace.os, "listdir", lambda _: ["alpha", "beta"] if case == "visible-sibling" else ["alpha"])
        isolated.setattr(workspace.os, "statvfs", mock_statvfs)
        isolated.setattr(Path, "lstat", lambda path: worker if path == target else lstat(path))
        isolated.setattr(workspace, "_mount_private_proc", lambda _mount: events.append(("proc",)))
        if case == "safe":
            workspace.enter_managed(store, "p-" + "a" * 32, parent, "alpha", target, service_uid=990, worker_uid=991)
        else:
            with pytest.raises(ValueError):
                workspace.enter_managed(store, "p-" + "a" * 32, parent, "alpha", target, service_uid=990, worker_uid=991)

    if case == "safe":
        assert events == [*expected_setup, ("proc",)]
    elif case in {"untrusted-anchor", "symlink-chain"}:
        assert events == expected_prefix
    else:
        assert events == expected_setup


def test_nested_cover_lists_only_the_enrolled_chain(tmp_path, monkeypatch):
    cover = tmp_path / "home"
    target = cover / "lodge" / "wolts" / "alpha"
    target.mkdir(parents=True)
    mount = SimpleNamespace(mount=lambda *args: None)
    monkeypatch.setattr(workspace.os, "statvfs", lambda _: SimpleNamespace(f_flag=os.ST_RDONLY))
    workspace._seal_parent(mount, cover, target)
    (cover / "lodge" / "unrelated").mkdir()
    with pytest.raises(ValueError, match="native workspace view unavailable"):
        workspace._seal_parent(mount, cover, target)


@pytest.mark.parametrize("case", ["unchanged", "changed", "symlink"])
def test_communal_source_is_pinned_to_enrollment(tmp_path, case):
    root = tmp_path / "communal"
    root.mkdir()
    expected = workspace._identity(root.stat())
    if case == "changed":
        root.rename(tmp_path / "old")
        root.mkdir()
    elif case == "symlink":
        root.rename(tmp_path / "old")
        root.symlink_to(tmp_path / "old", target_is_directory=True)
    shared = workspace.CommunalRoot(root, expected, False)
    if case == "unchanged":
        with workspace._communal_source(shared) as fd:
            assert workspace._identity(os.fstat(fd)) == expected
    else:
        with pytest.raises((OSError, ValueError)), workspace._communal_source(shared):
            pytest.fail("an untrusted shared source was opened")


@pytest.mark.parametrize("source,allowed", [
    ("/home/operator/communal", True), ("/home/operator/wolts/alpha", False),
    ("/var/lib/private", False), ("/var/lib/woltspace-secrets", False),
    ("//var/lib/woltspace-secrets", False), ("/", False), ("/run/woltspace-shared", False),
])
def test_communal_source_is_separate_from_private_and_runtime_paths(monkeypatch, source, allowed):
    prefix, store = Path("/home/operator/wolts"), Path("/var/lib/private")
    shared = workspace.CommunalRoot(Path(source), (1, 2, 3, 4), False)
    dispatched = []
    monkeypatch.setattr(workspace, "_enter", lambda *_args, **kwargs: dispatched.append(kwargs["shared"]))
    if allowed:
        workspace.enter_managed(store, "p-" + "a" * 32, prefix, "alpha", prefix / "alpha",
                                service_uid=990, worker_uid=991, shared=shared)
        assert dispatched == [shared]
    else:
        with pytest.raises(ValueError, match="native workspace view unavailable"):
            workspace.enter_managed(store, "p-" + "a" * 32, prefix, "alpha", prefix / "alpha",
                                    service_uid=990, worker_uid=991, shared=shared)
        assert not dispatched


def test_nested_communal_mounts_are_refused_including_escaped_names(monkeypatch):
    rows = (
        "12 11 0:42 / /root/communal rw - tmpfs tmpfs rw\n"
        "13 11 0:43 / /root/communal-other rw - tmpfs tmpfs rw\n"
        "14 12 0:44 / /root/communal/included\\040directory rw - tmpfs tmpfs rw\n"
    )
    monkeypatch.setattr(Path, "read_text", lambda _: rows)
    assert workspace._has_nested_mount(Path("/root/communal"))
    assert not workspace._has_nested_mount(Path("/root/communal-other"))
