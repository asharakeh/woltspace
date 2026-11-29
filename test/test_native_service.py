import asyncio
import socket
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from woltspace import native_service as service
from woltspace.supervisor import Supervisor


@pytest.fixture
def enrolled(tmp_path, monkeypatch):
    authority, data, store = (tmp_path / name for name in ("authority", "data", "workspaces"))
    for root in (authority, data, store):
        root.mkdir()
    prefix = data / "wolts"
    prefix.mkdir()
    config = SimpleNamespace(lodge_id="a" * 32, data_root=data, managed_prefix=prefix, workspaces=store)
    monkeypatch.setattr(service.os, "geteuid", lambda: 0)
    monkeypatch.setattr(service, "ADMISSION", authority)
    monkeypatch.setattr(service.broker_startup, "protected", lambda _: None)
    monkeypatch.setattr(service.native_service_config, "load", lambda: config)
    monkeypatch.setattr(service.native_service_config, "read_private_file", lambda path, _limit: path.read_bytes())
    monkeypatch.setattr(service.protected_backup, "offline_lock", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(service.import_admission, "_host_directory", lambda *args, **kwargs: nullcontext())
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


@pytest.mark.parametrize("mode", ["disabled", "missing", "preparing", "fresh"])
def test_supervised_entry_opens_no_native_worker_before_proven_fresh_admission(enrolled, monkeypatch, mode):
    calls = []
    monkeypatch.setattr(service, "_enabled", lambda: mode != "disabled")
    if mode == "fresh":
        service.enroll_fresh(enrolled)
    admission = service.import_admission.Admission.PREPARING if mode == "preparing" else service.import_admission.Admission.LEGACY
    monkeypatch.setattr(service.import_admission, "startup_admission", lambda *args, **kwargs: nullcontext(admission))
    monkeypatch.setattr(service.broker_startup, "supervise", lambda *args, **kwargs: calls.append(kwargs) or 0)
    assert service.run() == (0 if mode == "fresh" else 1)
    assert calls == ([{"native": enrolled, "admitted": True}] if mode == "fresh" else [])


@pytest.mark.parametrize(("mode", "result"), [(None, 1), (service.DISABLED, 1), (service.ENABLED, 0), (b"unknown", 255)])
def test_systemd_mode_condition_distinguishes_disabled_from_invalid(enrolled, monkeypatch, mode, result):
    path = enrolled.data_root / "mode"
    monkeypatch.setattr(service, "MODE", path)
    if mode is not None:
        path.write_bytes(mode)
    assert service.mode_condition() == result


@pytest.mark.parametrize("occupied", [False, True])
def test_protected_ready_callback_follows_real_listener_bind(monkeypatch, occupied):
    import uvicorn

    servers = []
    notifications = []

    def run(candidate):
        servers.append(candidate)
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
        options = {"host": "127.0.0.1", "port": incumbent.getsockname()[1] if occupied else 0, "lifespan": "off"}
        if occupied:
            incumbent.listen()
            with pytest.raises(SystemExit):
                Supervisor._serve_protected(uvicorn, app, options, ready)
        else:
            Supervisor._serve_protected(uvicorn, app, options, ready)
    assert notifications == ([] if occupied else ["listening"])
