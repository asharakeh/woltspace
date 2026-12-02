import asyncio
import fcntl
import json
import os
import socket
from contextlib import contextmanager, nullcontext
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import native_service as service
from woltspace.layout import RuntimeLayout
from woltspace.supervisor import NativeStartRefused, Supervisor


@pytest.fixture
def enrolled(tmp_path, monkeypatch):
    authority, data, store = (tmp_path / name for name in ("authority", "data", "workspaces"))
    for root in (authority, data, store):
        root.mkdir()
    prefix = data / "wolts"
    prefix.mkdir()
    config = SimpleNamespace(lodge_id="a" * 32, data_root=data, managed_prefix=prefix, workspaces=store,
                             node=SimpleNamespace(uid=1200, gid=1201))
    monkeypatch.setattr(service.os, "geteuid", lambda: 0)
    monkeypatch.setattr(service, "ADMISSION", authority)
    monkeypatch.setattr(service.broker_startup, "protected", lambda _: None)
    monkeypatch.setattr(service.native_service_config, "load", lambda: config)
    monkeypatch.setattr(service.native_service_config, "read_private_file", lambda path, _limit: path.read_bytes())
    monkeypatch.setattr(service.protected_backup, "offline_lock", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(service.native_migration, "_host_directory", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(service.native_systemd, "_publish", lambda path, receipt, _mode: path.write_bytes(receipt))
    monkeypatch.setattr(service.native_start_guard, "required", lambda _path: False)
    monkeypatch.setattr(service.native_start_guard, "seal", lambda _path: None)
    return config


def test_fresh_setup_refuses_to_adopt_an_existing_workspace(enrolled):
    (enrolled.managed_prefix / "existing").mkdir()
    with pytest.raises(ValueError, match="requires stopped import"):
        service.enroll_fresh(enrolled)
    assert not service._fresh_path(enrolled).exists()


def test_fresh_receipt_is_idempotent_and_binds_the_installed_storage(enrolled):
    service.enroll_fresh(enrolled)
    original = service._fresh_path(enrolled).read_bytes()
    (enrolled.managed_prefix / "new").mkdir()
    service.enroll_fresh(enrolled)
    assert service._fresh_path(enrolled).read_bytes() == original
    enrolled.workspaces.rename(enrolled.workspaces.with_name("old"))
    enrolled.workspaces.mkdir()
    with pytest.raises(ValueError, match="enrollment changed"):
        service.enroll_fresh(enrolled)


def test_first_native_boot_refuses_old_files_added_after_setup(enrolled, monkeypatch):
    service.enroll_fresh(enrolled)
    (enrolled.managed_prefix / "existing").mkdir()
    monkeypatch.setattr(service.native_start_guard, "seal", lambda _path: pytest.fail("legacy data was enrolled"))
    with pytest.raises(ValueError, match="requires stopped import"):
        service._seal_fresh(enrolled)


@pytest.mark.parametrize("state", ["complete", "partial-publication", "invalid-archive"])
def test_restore_consumes_fresh_receipt_and_refuses_incomplete_storage(enrolled, monkeypatch, state):
    @contextmanager
    def authority_lease(path, *, exclusive):
        assert exclusive and path == service.ADMISSION
        fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
        try:
            yield fd
        finally:
            os.close(fd)

    seal = set()
    supervisor = []
    enabled = False
    monkeypatch.setattr(service.native_migration, "_host_directory", authority_lease)
    monkeypatch.setattr(service.native_start_guard, "required", seal.__contains__)
    monkeypatch.setattr(service.native_start_guard, "seal", seal.add)
    monkeypatch.setattr(service, "_enabled", lambda: enabled)
    monkeypatch.setattr(service, "_stopped", lambda config: config is enrolled)
    monkeypatch.setattr(service, "_node_is_stopped", lambda uid: uid == enrolled.node.uid)
    monkeypatch.setattr(service.native_migration, "startup_admission",
                        lambda *args, **kwargs: nullcontext(service.native_migration.Admission.LEGACY))
    monkeypatch.setattr(service.broker_startup, "supervise", lambda *args, **kwargs: supervisor.append(kwargs) or 0)

    def witness(config, generation):
        assert config is enrolled
        assert generation.protected_sha256 == "b" * 64
        return json.dumps({"identity": asdict(generation), "storage": "verified"}).encode()

    monkeypatch.setattr(service, "_restore_receipt", witness)
    service.enroll_fresh(enrolled)
    original = service._fresh_path(enrolled).read_bytes()

    def materialize(config, _policy, _folders, _normal, _archive, _digest, _identity, stopped, *,
                    begin_install, finish_install):
        assert config is enrolled and stopped()
        if state == "invalid-archive":
            assert service._fresh_path(config).read_bytes() == original
            raise OSError("invalid archive")
        assert begin_install()
        assert not service._fresh_path(config).exists()
        assert service._restore_path(config).read_bytes() == original
        assert config.managed_prefix in seal
        (config.workspaces / "restored-member").mkdir()
        if state == "partial-publication":
            raise OSError("publication interrupted")
        finish_install("pair", "a" * 64, ("p-" + "c" * 32,))
        return "pair"

    monkeypatch.setattr(service.protected_backup, "restore_fresh", materialize)
    if state != "complete":
        with pytest.raises(OSError, match="publication interrupted|invalid archive"):
            service.restore_archive(None, None, "b" * 64, b"synthetic age identity")
    else:
        assert service.restore_archive(None, None, "b" * 64, b"synthetic age identity") == "pair"
        installed = service._restore_path(enrolled, verified=True)
        receipt = installed.read_bytes(), installed.stat().st_ino
        service.enroll_fresh(enrolled)
        assert (installed.read_bytes(), installed.stat().st_ino) == receipt
        assert not service._fresh_path(enrolled).exists()
    if state == "partial-publication":
        with pytest.raises((OSError, ValueError)):
            service.enroll_fresh(enrolled)
    enabled = True
    allowed = state != "partial-publication"
    assert service.run() == (0 if allowed else 1)
    assert supervisor == ([{"native": enrolled, "admitted": True, "restored": state == "complete"}] if allowed else [])


def test_restore_stopped_check_catches_all_node_uid_slots(tmp_path):
    process = tmp_path / "1234"
    process.mkdir()
    status = process / "status"
    status.write_bytes(b"Pid:\t1234\nUid:\t1200\t1201\t1202\t1203\n")
    assert all(not service._node_is_stopped(uid, tmp_path) for uid in range(1200, 1204))
    assert service._node_is_stopped(1300, tmp_path)
    status.write_bytes(b"Uid:\t1200\t1201\n")
    assert not service._node_is_stopped(1300, tmp_path)


def test_restore_witness_runtime_path_comes_from_the_enrollment(enrolled, monkeypatch):
    observation = object()

    def witness(config, generation, *, folders, restored_tmux):
        assert config is enrolled and generation is observation
        assert folders == service.broker_startup.FOLDERS
        assert restored_tmux == enrolled.managed_prefix.parent / "tmux"
        return b"witness"

    monkeypatch.setattr(service.native_migration, "_witness", witness)
    assert service._restore_receipt(enrolled, observation) == b"witness"


@pytest.mark.parametrize("mode", ["disabled", "missing", "preparing", "fresh", "account-drift"])
def test_supervised_entry_opens_no_native_worker_before_proven_fresh_admission(enrolled, monkeypatch, mode):
    calls = []

    def refuse_enrollment():
        raise ValueError("enrolled account changed")

    if mode == "account-drift":
        monkeypatch.setattr(service.native_service_config, "load", refuse_enrollment)
    monkeypatch.setattr(service, "_enabled", lambda: mode != "disabled")
    if mode in ("fresh", "account-drift"):
        service.enroll_fresh(enrolled)
    admission = service.native_migration.Admission.PREPARING if mode == "preparing" else service.native_migration.Admission.LEGACY
    monkeypatch.setattr(service.native_migration, "startup_admission", lambda *args, **kwargs: nullcontext(admission))
    monkeypatch.setattr(service.broker_startup, "supervise", lambda *args, **kwargs: calls.append(kwargs) or 0)
    assert service.run() == (0 if mode == "fresh" else 1)
    assert calls == ([{"native": enrolled, "admitted": True, "restored": False}] if mode == "fresh" else [])


@pytest.mark.parametrize(("mode", "result"), [(None, 1), (service.DISABLED, 1), (service.ENABLED, 0), (b"unknown", 255)])
def test_systemd_mode_condition_distinguishes_disabled_from_invalid(enrolled, monkeypatch, mode, result):
    path = enrolled.data_root / "mode"
    monkeypatch.setattr(service, "MODE", path)
    if mode is not None:
        path.write_bytes(mode)
    assert service.mode_condition() == result


def test_unprivileged_mode_condition_fails_before_reading_host_policy(monkeypatch):
    monkeypatch.setattr(service.os, "geteuid", lambda: 900)
    monkeypatch.setattr(service, "_enabled", lambda: pytest.fail("opened host policy"))
    assert service.mode_condition() == 255


def test_protected_native_serve_refuses_reload_before_adopting_readiness_pipe(tmp_path, monkeypatch):
    gate = service.native_start_guard
    monkeypatch.setattr(gate, "requested", lambda _: True)
    monkeypatch.setattr(gate, "admit", lambda *_, **__: True)
    monkeypatch.setattr(gate, "readiness_pipe", lambda: pytest.fail("accepted readiness pipe with reload"))
    with pytest.raises(NativeStartRefused, match="requires the enrolled supervisor"):
        Supervisor(RuntimeLayout(tmp_path, tmp_path), reload=True).run()


@pytest.mark.parametrize("state", ["committed", "unavailable"])
def test_native_start_holds_admission_while_broker_runs(enrolled, monkeypatch, state):
    from contextlib import contextmanager

    guard = service.native_migration
    base = guard.RecoveryIdentity(enrolled.lodge_id, 0, "previous", "a" * 64, "b" * 64, ())
    identity = guard.RecoveryIdentity(enrolled.lodge_id, 1, "import", "c" * 64, "d" * 64, ("p-" + "aa" * 16,))
    events = []
    monkeypatch.setattr(service.native_start_guard, "required", lambda _: True)
    monkeypatch.setattr(guard, "_read_record", lambda *_: guard.MigrationRecord("committed", identity, base))
    monkeypatch.setattr(guard, "observe_installed", lambda *_: identity)

    @contextmanager
    def admission(*_, **options):
        assert options["observe_storage"]() == identity
        events.append("enter")
        yield guard.Admission(state)
        events.append("exit")

    monkeypatch.setattr(guard, "startup_admission", admission)
    monkeypatch.setattr(service.broker_startup, "supervise", lambda *_, **__: events.append("broker") or 0)
    assert service._run_enrolled(enrolled) == (0 if state == "committed" else 1)
    assert events == ["enter", *(["broker"] if state == "committed" else []), "exit"]



def test_stopped_check_reads_only_and_refuses_active_legacy_control_plane(enrolled, monkeypatch):
    monkeypatch.setattr(service.broker_startup.dummy_broker, "SOCKET", enrolled.data_root / "absent-broker")
    monkeypatch.setattr(service.broker_startup.protected_launcher, "PATH", enrolled.data_root / "absent-launcher")
    assert service._stopped(enrolled)
    platform = enrolled.managed_prefix / ".space" / "platform"
    assert not platform.exists()
    platform.mkdir(parents=True)
    lock = platform / "control-plane.lock"
    with lock.open("wb") as writer:
        fcntl.flock(writer, fcntl.LOCK_EX)
        assert not service._stopped(enrolled)
    assert service._stopped(enrolled)


@pytest.mark.parametrize("state", ["ready", "occupied", "exiting"])
def test_protected_ready_callback_follows_real_listener_bind(monkeypatch, state):
    import uvicorn

    servers = []
    notifications = []

    def run(candidate):
        servers.append(candidate)
        candidate.should_exit = state == "exiting"
        candidate.config.load()
        candidate.lifespan = candidate.config.lifespan_class(candidate.config)

        async def start_and_stop():
            await candidate.startup()
            if candidate.started:
                await candidate.shutdown()

        asyncio.run(start_and_stop())

    async def app(_scope, _receive, _send):
        return None

    def ready():
        address = servers[0].servers[0].sockets[0].getsockname()
        with socket.create_connection(address, timeout=1):
            notifications.append("listening")

    monkeypatch.setattr(uvicorn.Server, "run", run)
    with socket.socket() as incumbent:
        incumbent.bind(("127.0.0.1", 0))
        occupied = state == "occupied"
        options = {"host": "127.0.0.1", "port": incumbent.getsockname()[1] if occupied else 0, "lifespan": "off"}
        if occupied:
            incumbent.listen()
            with pytest.raises(SystemExit):
                Supervisor._serve_protected(uvicorn, app, options, ready)
        else:
            Supervisor._serve_protected(uvicorn, app, options, ready)
    assert notifications == (["listening"] if state == "ready" else [])


def test_box_node_advertises_fixed_logical_view_for_saved_subdirectories(monkeypatch):

    native = SimpleNamespace(box=True, logical_prefix=None, managed_prefix=Path("/workspace/wolts"),
                             node=SimpleNamespace(uid=1000, gid=1000), service=SimpleNamespace(uid=1700))
    monkeypatch.setattr(service.broker_startup.pwd, "getpwuid",
                        lambda _: SimpleNamespace(pw_gid=1000, pw_dir="/home/node"))
    monkeypatch.setattr(service.broker_startup.subprocess, "Popen", lambda _argv, **kwargs: kwargs["env"])
    environment = service.broker_startup._native_node(native, 99)
    assert environment["WOLTSPACE_NATIVE_LOGICAL_PREFIX"] == "/workspace/wolts"
    assert environment["WOLTSPACE_WOLTS_DIR"] == "/workspace/wolts"
    assert environment["WOLTSPACE_BROKER_TELEGRAM_UID"] == "1700"
