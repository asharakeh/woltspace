"""The prototype grants are derived from the verified principal and trusted map."""

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import broker_startup, protected_launcher as launcher

ALPHA, BETA, MISSING = ("p-" + token * 32 for token in ("a", "b", "c"))


@pytest.fixture
def configured(tmp_path, monkeypatch):
    policy = tmp_path / "policy.json"
    base = tmp_path / "folders"
    base.mkdir(0o711)
    for principal in (ALPHA, BETA):
        (base / principal).mkdir(0o755)
    monkeypatch.setattr(launcher, "FOLDER_POLICY", policy)
    monkeypatch.setattr(launcher, "FOLDER_BASE", base)
    monkeypatch.setattr(broker_startup, "protected", lambda _: None)
    lstat = Path.lstat
    wrong_owner = set()

    def synthetic_ownership(path):
        info = lstat(path)
        if path == policy or path == base or path.parent == base:
            return SimpleNamespace(st_mode=info.st_mode, st_uid=int(path in wrong_owner))
        return info

    monkeypatch.setattr(Path, "lstat", synthetic_ownership)
    return policy, base, wrong_owner


def test_default_grant_and_revocation_are_fresh(configured):
    policy, base, _ = configured
    assert launcher.folder_grants(BETA) == ()
    policy.write_text("{}")
    assert launcher.folder_grants(BETA) == (str(base / BETA),)
    policy.write_text(json.dumps({BETA: [ALPHA]}))
    assert launcher.folder_grants(BETA) == (str(base / BETA), str(base / ALPHA))
    assert launcher.folder_grants(ALPHA) == (str(base / ALPHA),)
    policy.write_text(json.dumps({BETA: []}))
    assert launcher.folder_grants(BETA) == (str(base / BETA),)


@pytest.mark.parametrize("content", [
    "[", "[]", " " * (launcher.FOLDER_POLICY_LIMIT + 1),
    '{"display-name":[]}', '{"' + BETA + '":"' + ALPHA + '"}',
    json.dumps({BETA: ["../escape"]}), json.dumps({BETA: [MISSING]}),
    '{"' + BETA + '": [], "' + BETA + '": []}',
])
def test_policy_rejects_invalid_or_unresolved_records(configured, content):
    policy, _, _ = configured
    policy.write_text(content)
    with pytest.raises((OSError, ValueError)):
        launcher.folder_grants(BETA)


@pytest.mark.parametrize("fault", ["file-owner", "folder-owner", "folder-mode", "folder-link", "base-mode"])
def test_policy_rejects_untrusted_paths(configured, fault):
    policy, base, wrong_owner = configured
    policy.write_text(json.dumps({BETA: [ALPHA]}))
    target = base / ALPHA
    if fault == "file-owner":
        wrong_owner.add(policy)
    elif fault == "folder-owner":
        wrong_owner.add(target)
    elif fault == "folder-mode":
        target.chmod(0o775)
    elif fault == "base-mode":
        base.chmod(0o750)
    else:
        target.rmdir()
        target.symlink_to(base / BETA)
    with pytest.raises(ValueError):
        launcher.folder_grants(BETA)


def test_stock_spawn_uses_redeemed_principal_and_refuses_before_fork(configured, monkeypatch):
    policy, base, _ = configured
    selector = {"op": "launch-redeem", "session": "synthetic", "attempt": "f" * 12}
    conn = SimpleNamespace(setblocking=lambda _: None)
    spawned = []

    def redeem(_):
        fd = os.open(os.devnull, os.O_RDONLY)
        return fd, (BETA, "conversation-a")

    monkeypatch.setattr(launcher, "redeem", redeem)
    monkeypatch.setattr(launcher, "private_engine_state", lambda *_: base)
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda argv, **_: spawned.append(argv))
    policy.write_text(json.dumps({BETA: [ALPHA]}))
    launcher.spawn(conn, 1000, selector, stock=True)
    assert spawned[0][-3:] == [BETA, str(base / BETA), str(base / ALPHA)]
    policy.write_text("[")
    with pytest.raises(launcher.NoOwnedLaunch):
        launcher.spawn(conn, 1000, selector, stock=True)
    assert len(spawned) == 1
