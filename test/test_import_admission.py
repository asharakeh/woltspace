from dataclasses import replace
import json
import os

import pytest

from woltspace import broker_startup, import_admission as guard, protected_backup
from woltspace.lodge_storage import data_lock

LODGE = "a" * 32
IDENTITY = guard.RecoveryIdentity(LODGE, 1, "recovery", "a" * 64, "b" * 64, ("p-" + "c" * 32,))
ADMIT = guard.Admission


@pytest.fixture
def lodge(tmp_path, monkeypatch):
    authority, data = tmp_path / "authority", tmp_path / "data"
    authority.mkdir(mode=0o700)
    data.mkdir(mode=0o700)
    active = data / "nested"
    active.mkdir()
    monkeypatch.setattr(guard, "ROOT_UID", os.geteuid())
    monkeypatch.setattr(protected_backup, "ROOT", (os.geteuid(), os.getegid()))
    monkeypatch.setattr(broker_startup, "protected", lambda path: path.resolve(strict=True))
    return authority, data, active


def decide(lodge, observed=None, *, enrolled=True, isolated=True):
    authority, data, active = lodge
    with guard.startup_admission(authority, data, LODGE, enrolled=enrolled, isolated=isolated,
                                 observe_storage=lambda: observed, wolts_dir=active) as decision:
        return decision


def transition(lodge, state, identity=IDENTITY, verify=lambda: True):
    authority, data, active = lodge
    guard.record_transition(authority, data, identity, state, verify, wolts_dir=active)


def test_absent_legacy_and_required_enrollment_are_distinct(lodge):
    authority, _, _ = lodge
    for flag in (False, True):
        assert decide(lodge, enrolled=False, isolated=flag) is ADMIT.LEGACY
        assert decide(lodge, isolated=flag) is ADMIT.UNAVAILABLE
    authority.rmdir()
    assert decide(lodge, enrolled=False) is ADMIT.LEGACY
    assert decide(lodge) is ADMIT.UNAVAILABLE
    assert decide(lodge, IDENTITY, enrolled=False) is ADMIT.UNAVAILABLE


def test_stopped_intent_restart_commit_and_both_startup_modes(lodge):
    authority, _, _ = lodge
    transition(lodge, "preparing")
    path = authority / f"{LODGE}.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text())["state"] == "preparing"
    inode = path.stat().st_ino
    transition(lodge, "preparing")
    assert path.stat().st_ino == inode
    for flag in (False, True):
        assert decide(lodge, isolated=flag) is ADMIT.PREPARING
        assert decide(lodge, IDENTITY, isolated=flag) is ADMIT.PREPARING
    with pytest.raises(ValueError, match="matching intent"):
        transition(lodge, "committed", replace(IDENTITY, protected_sha256="d" * 64))
    transition(lodge, "committed")
    transition(lodge, "committed")
    assert decide(lodge, IDENTITY) is ADMIT.COMMITTED
    assert decide(lodge, IDENTITY, isolated=False) is ADMIT.FLAG_OFF
    assert not ADMIT.FLAG_OFF.allowed and ADMIT.COMMITTED.allowed
    assert decide(lodge, IDENTITY, enrolled=False) is ADMIT.UNAVAILABLE
    for mismatch in (None, replace(IDENTITY, generation=2), replace(IDENTITY, pair="other"),
                     replace(IDENTITY, normal_sha256="d" * 64), replace(IDENTITY, lodge="d" * 32)):
        assert decide(lodge, mismatch) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="conflicting"):
        transition(lodge, "preparing", replace(IDENTITY, generation=3))
    with pytest.raises(ValueError, match="conflicting"):
        transition(lodge, "preparing", replace(IDENTITY, generation=2, migrated=("p-" + "d" * 32,)))
    transition(lodge, "preparing", replace(IDENTITY, generation=2))
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    assert decide(lodge) is ADMIT.PREPARING


def test_verifier_precedes_any_write_and_admission_holds_both_leases(lodge):
    authority, data, active = lodge

    def refuses():
        for root in (data, active):
            with pytest.raises(BlockingIOError), data_lock(root, exclusive=False):
                pytest.fail("stopped verifier did not hold the lease")
        raise RuntimeError("not stopped")

    with pytest.raises(RuntimeError, match="not stopped"):
        transition(lodge, "preparing", verify=refuses)
    for no_proof in (False, None):
        with pytest.raises(ValueError, match="requires a stopped lodge"):
            transition(lodge, "preparing", verify=lambda: no_proof)
    assert not list(authority.iterdir())
    with data_lock(data, exclusive=False), pytest.raises(BlockingIOError):
        transition(lodge, "preparing", verify=lambda: pytest.fail("active writer got to verifier"))

    with guard.startup_admission(authority, data, LODGE, enrolled=False, isolated=False,
                                 observe_storage=lambda: None, wolts_dir=active) as decision:
        assert decision is ADMIT.LEGACY
        for root in (data, active):
            with pytest.raises(BlockingIOError), data_lock(root, exclusive=True):
                pytest.fail("admission released a lease before startup")
    transition(lodge, "preparing")


def test_interrupted_publication_retries_without_partial_authority(lodge, monkeypatch):
    authority, _, _ = lodge
    record = authority / f"{LODGE}.json"
    rename = os.replace

    def before(*args, **kwargs):
        raise OSError("interrupted before rename")

    with monkeypatch.context() as interruption:
        interruption.setattr(os, "replace", before)
        with pytest.raises(OSError, match="interrupted"):
            transition(lodge, "preparing")
    assert not list(authority.iterdir()) and decide(lodge) is ADMIT.UNAVAILABLE
    transition(lodge, "preparing")

    def after(*args, **kwargs):
        rename(*args, **kwargs)
        raise OSError("interrupted after rename")

    with monkeypatch.context() as interruption:
        interruption.setattr(os, "replace", after)
        with pytest.raises(OSError, match="interrupted"):
            transition(lodge, "committed")
    assert list(authority.iterdir()) == [record]
    assert decide(lodge, IDENTITY) is ADMIT.COMMITTED
    transition(lodge, "committed")


def test_corrupt_or_symlinked_record_fails_closed_and_is_untouched(lodge):
    authority, _, _ = lodge
    path = authority / f"{LODGE}.json"
    path.write_bytes(b'{"state":"preparing","state":"committed","identity":{}}')
    path.chmod(0o600)
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError):
        transition(lodge, "preparing")
    path.unlink()
    outside = authority.parent / "other"
    outside.write_bytes(b"unchanged")
    path.symlink_to(outside)
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    assert outside.read_bytes() == b"unchanged"


def test_lodge_tree_is_never_an_authority(lodge):
    _, data, active = lodge
    fake = data / "fake-authority"
    fake.mkdir(mode=0o700)
    refused = (fake, data, active)
    assert decide(refused, enrolled=False) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="outside"):
        transition(refused, "preparing")
    assert not list(fake.iterdir())


def test_missing_active_root_cannot_admit_committed_storage(lodge):
    _, _, active = lodge
    transition(lodge, "preparing")
    transition(lodge, "committed")
    active.rmdir()
    for flag in (True, False):
        assert decide(lodge, IDENTITY, isolated=flag) is ADMIT.UNAVAILABLE


def recover(lodge, identity, operation, observed, *, preserved=None, stopped=lambda: True):
    authority, data, active = lodge
    guard.recover_transition(authority, data, identity, operation, stopped, lambda: observed,
                             preserve_edits=preserved, wolts_dir=active)


def test_initial_abort_keeps_enrollment_closed_and_allows_new_generation(lodge):
    authority, data, active = lodge
    earlier = replace(IDENTITY, generation=0, pair="before-import", migrated=())
    guard.record_transition(authority, data, IDENTITY, "preparing", lambda: True, earlier=earlier, wolts_dir=active)
    with pytest.raises(ValueError, match="storage does not match"):
        recover(lodge, IDENTITY, "abort", None)
    with pytest.raises(ValueError, match="requires a stopped lodge"):
        recover(lodge, IDENTITY, "abort", earlier, stopped=lambda: False)
    assert decide(lodge) is ADMIT.PREPARING
    recover(lodge, IDENTITY, "abort", earlier)
    recover(lodge, IDENTITY, "abort", earlier)
    for flag in (True, False):
        assert decide(lodge, earlier, isolated=flag) is ADMIT.UNAVAILABLE
        assert decide(lodge, None, enrolled=False, isolated=flag) is ADMIT.UNAVAILABLE
    following = replace(IDENTITY, generation=2, pair="retry")
    transition(lodge, "preparing", following)
    transition(lodge, "committed", following)
    assert decide(lodge, following) is ADMIT.COMMITTED


def test_rollback_separately_closes_startup_requires_edits_and_keeps_high_water(lodge, monkeypatch):
    authority, data, active = lodge
    newer = replace(IDENTITY, generation=2, pair="newer")
    for identity in (IDENTITY, newer):
        transition(lodge, "preparing", identity)
        transition(lodge, "committed", identity)
    with pytest.raises(ValueError, match="preservation"):
        recover(lodge, newer, "begin-rollback", newer, preserved=lambda: False)
    assert decide(lodge, newer) is ADMIT.COMMITTED
    with pytest.raises(ValueError, match="storage does not match"):
        recover(lodge, newer, "begin-rollback", IDENTITY, preserved=lambda: True)

    def preserved():
        for root in (data, active):
            with pytest.raises(BlockingIOError), data_lock(root, exclusive=False):
                pytest.fail("rollback proof reentered the lease")
        return True

    recover(lodge, newer, "begin-rollback", newer, preserved=preserved)
    recover(lodge, newer, "begin-rollback", newer, preserved=preserved)
    for observed in (IDENTITY, newer, None):
        for flag in (True, False):
            assert decide(lodge, observed, isolated=flag) is ADMIT.PREPARING
    with pytest.raises(ValueError, match="storage does not match"):
        recover(lodge, newer, "rollback", newer, preserved=preserved)
    with pytest.raises(ValueError, match="preservation"):
        recover(lodge, newer, "rollback", IDENTITY, preserved=lambda: False)
    rename = os.replace

    def interrupt(*args, **kwargs):
        rename(*args, **kwargs)
        raise OSError("rollback interrupted after publish")

    with monkeypatch.context() as fault:
        fault.setattr(os, "replace", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            recover(lodge, newer, "rollback", IDENTITY, preserved=preserved)
    recover(lodge, newer, "rollback", IDENTITY, preserved=preserved)
    assert decide(lodge, IDENTITY) is ADMIT.COMMITTED
    assert decide(lodge, IDENTITY, isolated=False) is ADMIT.FLAG_OFF
    assert decide(lodge, newer) is ADMIT.UNAVAILABLE
    assert json.loads((authority / f"{LODGE}.json").read_text())["identity"]["generation"] == 2
    with pytest.raises(ValueError, match="conflicting"):
        transition(lodge, "preparing", newer)
    transition(lodge, "preparing", replace(newer, generation=3))


def test_abort_reopens_verified_earlier_protected_storage_but_rollback_cannot_drop_ids(lodge):
    transition(lodge, "preparing")
    transition(lodge, "committed")
    expanded = replace(IDENTITY, generation=2, migrated=IDENTITY.migrated + ("p-" + "d" * 32,))
    transition(lodge, "preparing", expanded)
    recover(lodge, expanded, "abort", IDENTITY)
    assert decide(lodge, IDENTITY) is ADMIT.COMMITTED
    assert decide(lodge, IDENTITY, isolated=False) is ADMIT.FLAG_OFF
    expanded = replace(expanded, generation=3)
    transition(lodge, "preparing", expanded)
    transition(lodge, "committed", expanded)
    with pytest.raises(ValueError, match="drop protected workspace IDs"):
        recover(lodge, expanded, "begin-rollback", expanded, preserved=lambda: True)
    assert decide(lodge, expanded) is ADMIT.COMMITTED
