import os

import pytest

from woltspace import protected_login_store as store

FIRST = "p-" + "a" * 32
SECOND = "p-" + "b" * 32


@pytest.fixture
def custody(tmp_path, monkeypatch):
    owner = os.getuid(), os.getgid()
    monkeypatch.setattr(store, "ROOT_OWNER", owner)
    root = tmp_path / "login"
    root.mkdir(mode=0o700)
    return store.LoginStores(root, owner)


def put(lease, engine, payload):
    fd = os.open("temporary", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=lease.descriptor)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace("temporary", store.CREDENTIALS[engine], src_dir_fd=lease.descriptor, dst_dir_fd=lease.descriptor)


def finish(lease):
    lease.finish(reaped=True, unmounted=True)


@pytest.mark.parametrize("engine", sorted(store.CREDENTIALS))
def test_login_persists_after_reap_and_refresh_is_in_place(custody, engine):
    assert custody.status(FIRST, engine) == "absent"
    lease = custody.acquire(FIRST, engine)
    put(lease, engine, b"synthetic first")
    with pytest.raises(store.LoginStoreRefused):
        lease.finish(reaped=True, unmounted=False)
    assert custody.status(FIRST, engine) == "refused"
    finish(lease)
    with pytest.raises(store.LoginStoreRefused):
        finish(lease)
    assert custody.status(FIRST, engine) == "present"
    again = custody.acquire(FIRST, engine)
    put(again, engine, b"synthetic refresh")
    finish(again)
    restarted = store.LoginStores(custody.root, custody.worker)
    assert restarted.status(FIRST, engine) == "present"
    assert restarted.status(SECOND, engine) == "absent"
    other = "codex" if engine == "claude" else "claude"
    assert restarted.status(FIRST, other) == "absent"
    assert restarted.status(FIRST, "antigravity") == "refused"


def test_login_and_removal_races_keep_generation_fenced(custody, monkeypatch):
    lease = custody.acquire(FIRST, "codex")
    put(lease, "codex", b"synthetic")
    with pytest.raises(store.LoginStoreRefused):
        custody.acquire(FIRST, "codex")
    assert custody.remove(FIRST, "codex", expected_generation=lease.generation) == "refused"
    finish(lease)

    def fail_detach(*_args, **_kwargs):
        with pytest.raises(store.LoginStoreRefused):
            custody.acquire(FIRST, "codex")
        raise OSError("synthetic interruption")

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", fail_detach)
        assert custody.remove(FIRST, "codex", expected_generation=lease.generation) == "refused"
    assert custody.status(FIRST, "codex") == "refused"
    with pytest.raises(store.LoginStoreRefused):
        custody.acquire(FIRST, "codex")
    assert custody.remove(FIRST, "codex", expected_generation=lease.generation) == "absent"
    next_lease = custody.acquire(FIRST, "codex")
    assert next_lease.generation == lease.generation + 2
    put(next_lease, "codex", b"new synthetic credential")
    finish(next_lease)
    assert custody.remove(FIRST, "codex", expected_generation=lease.generation) == "refused"
    assert custody.status(FIRST, "codex") == "present"
    assert custody.remove(FIRST, "codex", expected_generation=next_lease.generation) == "absent"


def test_unconfirmed_lease_remains_blocked_after_launcher_state_loss(custody):
    lease = custody.acquire(FIRST, "claude")
    lease._cleanup.close()  # simulate loss of every launcher process descriptor
    restarted = store.LoginStores(custody.root, custody.worker)
    assert restarted.status(FIRST, "claude") == "refused"
    assert restarted.remove(FIRST, "claude", expected_generation=lease.generation) == "refused"
    with pytest.raises(store.LoginStoreRefused):
        restarted.acquire(FIRST, "claude")


@pytest.mark.parametrize("shape", ["symlink", "hardlink", "fifo", "mode", "control"])
def test_unsafe_credential_shape_refuses_without_repair(custody, tmp_path, shape):
    lease = custody.acquire(FIRST, "claude")
    outside = tmp_path / "outside"
    outside.write_bytes(b"synthetic witness")
    outside.chmod(0o600)
    name = store.CREDENTIALS["claude"]
    if shape == "symlink":
        os.symlink(outside, name, dir_fd=lease.descriptor)
    elif shape == "hardlink":
        os.link(outside, name, dst_dir_fd=lease.descriptor)
    elif shape == "fifo":
        os.mkfifo(name, 0o600, dir_fd=lease.descriptor)
    elif shape == "mode":
        put(lease, "claude", b"synthetic")
        os.chmod(name, 0o644, dir_fd=lease.descriptor)
    else:
        os.mkdir("hooks", 0o700, dir_fd=lease.descriptor)
    finish(lease)
    assert custody.status(FIRST, "claude") == "refused"
    assert custody.remove(FIRST, "claude", expected_generation=lease.generation) == "refused"
    with pytest.raises(store.LoginStoreRefused):
        custody.acquire(FIRST, "claude")
    assert outside.read_bytes() == b"synthetic witness"



def test_new_writer_invalidates_delayed_remove_before_it_started(custody):
    original = custody.acquire(FIRST, "claude")
    finish(original)
    refresh = custody.acquire(FIRST, "claude")
    put(refresh, "claude", b"synthetic refresh")
    finish(refresh)
    assert custody.remove(FIRST, "claude", expected_generation=original.generation) == "refused"
    assert custody.status(FIRST, "claude") == "present"


def test_restart_discards_temp_when_process_dies_before_state_rename(custody):
    lease = custody.acquire(FIRST, "codex")
    put(lease, "codex", b"synthetic original")
    finish(lease)
    child = os.fork()
    if child == 0:
        try:
            def crash(*_args, **_kwargs):
                os._exit(73)
            os.replace = crash
            custody.remove(FIRST, "codex", expected_generation=lease.generation)
        finally:
            os._exit(1)

    _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == 73
    parent = custody.root / FIRST / "codex"
    assert len(list(parent.glob(".generation-*"))) == 1
    restarted = store.LoginStores(custody.root, custody.worker)
    assert restarted.status(FIRST, "codex") == "present"
    assert not list(parent.glob(".generation-*"))
    assert restarted.remove(FIRST, "codex", expected_generation=lease.generation) == "absent"


def test_untrusted_generation_temp_is_not_removed(custody, tmp_path):
    lease = custody.acquire(FIRST, "codex")
    finish(lease)
    witness = tmp_path / "witness"
    witness.write_bytes(b"untouched")
    temp = custody.root / FIRST / "codex" / (".generation-" + "0" * 24)
    temp.symlink_to(witness)
    assert custody.status(FIRST, "codex") == "refused"
    assert temp.is_symlink() and witness.read_bytes() == b"untouched"
