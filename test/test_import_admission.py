import json
import os
from dataclasses import replace

import pytest

from woltspace import broker_startup, protected_backup
from woltspace import import_admission as guard
from woltspace.lodge_storage import data_lock

LODGE = "a" * 32
IDENTITY = guard.RecoveryIdentity(LODGE, 1, "recovery", "a" * 64, "b" * 64, ("p-" + "c" * 32,))
EARLIER = replace(IDENTITY, generation=0, pair="before-import", migrated=())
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
    earlier = EARLIER if state == "preparing" and identity.generation == 1 else None
    guard.record_transition(authority, data, identity, state, verify, earlier=earlier, wolts_dir=active,
                            observe_storage=(lambda: identity) if state == "committed" else None)


def activate(lodge, identity=IDENTITY, *, observed=None, stopped=lambda: True, isolated=True):
    authority, data, active = lodge
    guard.admit_first_use(authority, data, identity, "broker", stopped,
                          lambda: identity if observed is None else observed, isolated=isolated, wolts_dir=active)


def begin_unused(lodge, identity=IDENTITY, *, stopped=lambda: True, authorize=lambda _: True):
    authority, data, active = lodge
    guard.begin_unused_rollback(authority, data, identity, stopped, lambda: identity, authorize, wolts_dir=active)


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
    assert decide(lodge, IDENTITY) is ADMIT.UNUSED
    activate(lodge)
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
    assert set(authority.iterdir()) == {record, authority / guard._use_name(IDENTITY)}
    assert decide(lodge, IDENTITY) is ADMIT.PREPARING
    transition(lodge, "committed")
    assert decide(lodge, IDENTITY) is ADMIT.UNUSED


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


def test_initial_abort_reopens_only_verified_ordinary_storage_and_preserves_history(lodge):
    authority, data, active = lodge
    with pytest.raises(ValueError, match="exact earlier ordinary recovery identity"):
        guard.record_transition(authority, data, IDENTITY, "preparing", lambda: True, wolts_dir=active)
    earlier = EARLIER
    guard.record_transition(authority, data, IDENTITY, "preparing", lambda: True, earlier=earlier, wolts_dir=active)
    with pytest.raises(ValueError, match="storage does not match"):
        recover(lodge, IDENTITY, "abort", None)
    with pytest.raises(ValueError, match="requires a stopped lodge"):
        recover(lodge, IDENTITY, "abort", earlier, stopped=lambda: False)
    assert decide(lodge) is ADMIT.PREPARING
    recover(lodge, IDENTITY, "abort", earlier)
    recover(lodge, IDENTITY, "abort", earlier)
    for flag in (True, False):
        assert decide(lodge, earlier, isolated=flag) is ADMIT.ORDINARY_RECOVERY
        assert ADMIT.ORDINARY_RECOVERY.allowed
        assert decide(lodge, isolated=flag) is ADMIT.UNAVAILABLE
        assert decide(lodge, replace(earlier, protected_sha256="d" * 64), isolated=flag) is ADMIT.UNAVAILABLE
        assert decide(lodge, earlier, enrolled=False, isolated=flag) is ADMIT.UNAVAILABLE
    assert json.loads((authority / f"{LODGE}.json").read_text())["state"] == guard.FIRST_ABORT
    with pytest.raises(ValueError, match="fresh predecessor"):
        transition(lodge, "preparing", IDENTITY)
    with pytest.raises(ValueError, match="fresh verified ordinary predecessor"):
        guard.record_ordinary_successor(authority, data, LODGE, IDENTITY.migrated,
                                         lambda: True, lambda _: earlier, wolts_dir=active)
    following = guard.record_ordinary_successor(authority, data, LODGE, IDENTITY.migrated,
                                                lambda: True, lambda _: replace(earlier, pair="retry"),
                                                wolts_dir=active)
    assert following.generation == 2
    transition(lodge, "committed", following)
    assert decide(lodge, following) is ADMIT.UNUSED


def test_rollback_separately_closes_startup_requires_edits_and_keeps_high_water(lodge, monkeypatch):
    authority, data, active = lodge
    newer = replace(IDENTITY, generation=2, pair="newer")
    for identity in (IDENTITY, newer):
        transition(lodge, "preparing", identity)
        transition(lodge, "committed", identity)
        activate(lodge, identity)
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
    activate(lodge)
    expanded = replace(IDENTITY, generation=2, migrated=IDENTITY.migrated + ("p-" + "d" * 32,))
    transition(lodge, "preparing", expanded)
    recover(lodge, expanded, "abort", IDENTITY)
    assert decide(lodge, IDENTITY) is ADMIT.COMMITTED
    assert decide(lodge, IDENTITY, isolated=False) is ADMIT.FLAG_OFF
    expanded = replace(expanded, generation=3)
    transition(lodge, "preparing", expanded)
    transition(lodge, "committed", expanded)
    activate(lodge, expanded)
    with pytest.raises(ValueError, match="drop protected workspace IDs"):
        recover(lodge, expanded, "begin-rollback", expanded, preserved=lambda: True)
    assert decide(lodge, expanded) is ADMIT.COMMITTED


def test_authority_directory_must_be_root_private(lodge):
    authority, _, _ = lodge
    transition(lodge, "preparing")
    transition(lodge, "committed")
    authority.chmod(0o750)
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="unsafe migration authority directory"):
        transition(lodge, "committed")


def test_record_must_be_root_owned_mode_0600_and_single_link(lodge, monkeypatch):
    import stat
    from types import SimpleNamespace

    authority, _, _ = lodge
    transition(lodge, "preparing")
    transition(lodge, "committed")
    path = authority / f"{LODGE}.json"
    path.chmod(0o640)
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    path.chmod(0o600)
    alias = authority / "alias"
    alias.hardlink_to(path)
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    alias.unlink()
    inode, fstat = path.stat().st_ino, os.fstat
    for field in ("st_uid", "st_gid"):
        def foreign_owner(fd, field=field):
            info = fstat(fd)
            if info.st_ino != inode or not stat.S_ISREG(info.st_mode):
                return info
            fields = {name: getattr(info, name) for name in ("st_mode", "st_uid", "st_gid", "st_nlink")}
            fields[field] += 1
            return SimpleNamespace(**fields)

        with monkeypatch.context() as fake:
            fake.setattr(os, "fstat", foreign_owner)
            assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    assert decide(lodge, IDENTITY) is ADMIT.UNUSED


def test_first_intent_requires_exact_unprotected_earlier_generation(lodge):
    authority, data, active = lodge
    for earlier in (None, replace(EARLIER, generation=1), replace(EARLIER, migrated=IDENTITY.migrated)):
        with pytest.raises(ValueError, match="exact earlier ordinary recovery identity"):
            guard.record_transition(authority, data, IDENTITY, "preparing", lambda: True,
                                    earlier=earlier, wolts_dir=active)
    transition(lodge, "preparing")
    with pytest.raises(ValueError, match="conflicting earlier"):
        guard.record_transition(authority, data, IDENTITY, "preparing", lambda: True,
                                earlier=replace(EARLIER, normal_sha256="e" * 64), wolts_dir=active)
    with pytest.raises(ValueError, match="storage does not match"):
        recover(lodge, IDENTITY, "abort", replace(EARLIER, protected_sha256="e" * 64))
    assert decide(lodge) is ADMIT.PREPARING


def test_commit_requires_exact_installed_witness_inside_the_exclusive_lease(lodge):
    authority, data, active = lodge
    transition(lodge, "preparing")
    for observation in (None, lambda: replace(IDENTITY, normal_sha256="e" * 64), lambda: True):
        with pytest.raises(ValueError, match="storage does not match its intent"):
            guard.record_transition(authority, data, IDENTITY, "committed", lambda: True,
                                    observe_storage=observation, wolts_dir=active)
        assert decide(lodge, IDENTITY) is ADMIT.PREPARING

    def verified():
        for path in (data, active):
            with pytest.raises(BlockingIOError), data_lock(path, exclusive=False):
                pytest.fail("commit witness was checked outside its lease")
        return IDENTITY

    guard.record_transition(authority, data, IDENTITY, "committed", lambda: True,
                            observe_storage=verified, wolts_dir=active)
    guard.record_transition(authority, data, IDENTITY, "committed", lambda: True,
                            observe_storage=verified, wolts_dir=active)
    assert decide(lodge, IDENTITY) is ADMIT.UNUSED


@pytest.mark.parametrize("activation_wins", [True, False])
def test_first_admission_and_unused_rollback_share_exclusive_lock(lodge, activation_wins):
    transition(lodge, "preparing")
    transition(lodge, "committed")
    assert decide(lodge, IDENTITY) is ADMIT.UNUSED
    assert not ADMIT.UNUSED.allowed
    assert decide(lodge, IDENTITY, isolated=False) is ADMIT.FLAG_OFF

    winner, loser = (activate, begin_unused) if activation_wins else (begin_unused, activate)
    authority, _, _ = lodge

    def stopped():
        with pytest.raises(BlockingIOError):
            loser(lodge)
        with pytest.raises(BlockingIOError), guard._host_directory(authority, exclusive=True):
            pytest.fail("first-use decision released the authority lock")
        assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
        return True

    winner(lodge, stopped=stopped)
    with pytest.raises(ValueError, match="matching"):
        loser(lodge)
    expected = ADMIT.COMMITTED if activation_wins else ADMIT.PREPARING
    assert decide(lodge, IDENTITY) is expected


def test_durable_admission_survives_crash_before_broker(lodge, monkeypatch):
    authority, _, _ = lodge
    transition(lodge, "preparing")
    transition(lodge, "committed")
    witness = authority / guard._use_name(IDENTITY)
    original_witness = witness.read_bytes()
    broker_calls = []

    def start():
        activate(lodge)
        broker_calls.append("broker")

    def before(*args, **kwargs):
        raise OSError("before admission")

    with monkeypatch.context() as fault:
        fault.setattr(os, "replace", before)
        with pytest.raises(OSError, match="before admission"):
            start()
    assert not broker_calls and decide(lodge, IDENTITY) is ADMIT.UNUSED

    sync = os.fsync

    def after(fd):
        sync(fd)
        if (authority / guard._use_name(IDENTITY, admission=True)).exists():
            raise OSError("after durable admission")

    with monkeypatch.context() as fault:
        fault.setattr(os, "fsync", after)
        with pytest.raises(OSError, match="after durable admission"):
            start()
    assert not broker_calls and decide(lodge, IDENTITY) is ADMIT.COMMITTED
    # Restoring the original unused evidence cannot erase the admission marker.
    witness.write_bytes(original_witness)
    with pytest.raises(ValueError, match="matching unused"):
        begin_unused(lodge)
    start()
    assert broker_calls == ["broker"]


def test_missing_or_mismatched_first_use_evidence_closes_startup_and_recovery(lodge):
    authority, _, _ = lodge
    transition(lodge, "preparing")
    transition(lodge, "committed")
    with pytest.raises(ValueError, match="admitted predecessor"):
        transition(lodge, "preparing", replace(IDENTITY, generation=2, pair="next"))
    with pytest.raises(ValueError, match="invalid first-use"):
        activate(lodge, isolated=False)
    with pytest.raises(ValueError, match="storage does not match"):
        activate(lodge, observed=EARLIER)
    with pytest.raises(ValueError, match="owner authorization"):
        begin_unused(lodge, authorize=lambda _: False)
    witness = authority / guard._use_name(IDENTITY)
    saved = witness.read_bytes()
    witness.unlink()
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="lacks first-use evidence"):
        activate(lodge)
    with pytest.raises(ValueError, match="matching unused"):
        begin_unused(lodge)
    stale = json.loads(saved)
    stale["earlier"]["pair"] = "different"
    witness.write_text(json.dumps(stale))
    witness.chmod(0o600)
    assert decide(lodge, IDENTITY) is ADMIT.UNAVAILABLE
    with pytest.raises(ValueError, match="evidence differs"):
        begin_unused(lodge)
