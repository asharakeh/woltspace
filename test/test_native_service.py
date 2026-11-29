from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from woltspace import native_service as service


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
    assert service.run() == (0 if mode in {"disabled", "fresh"} else 1)
    assert calls == ([{"native": enrolled, "admitted": True}] if mode == "fresh" else [])
