"""Private folder proof: grants from a trusted launch record, checked by a fresh fence at each launch.

Two synthetic workers share one OS uid, so only the Landlock fence can tell their folders apart.
The record names workers by stable id; a share is re-read only when a process starts or resumes.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

FIXTURE = Path(__file__).resolve().parent / "ordinary-stock-fixture"
A, B = "wolt-7f3a", "wolt-91c2"  # stable synthetic ids; display names may change

RUNNER = r"""
import errno, json, os, sys
sys.path.insert(0, sys.argv[1])
import fence
spec = json.loads(sys.argv[2])
os.chdir(spec["state"])
abi = fence.fence(spec["state"], 9, folders=spec["folders"])
results = []
for op, path in spec["ops"]:
    try:
        if op == "read":
            with open(path) as handle:
                handle.read()
        elif op == "list":
            os.listdir(path)
        elif op == "write":
            with open(path, "x") as handle:
                handle.write("x")
        results.append("ok")
    except OSError as error:
        results.append(errno.errorcode.get(error.errno, "other"))
print(json.dumps({"abi": abi, "results": results}))
"""


def grants(record, wolt):
    """The trusted side: own private folder, plus each share to `wolt` that stays inside its owner's folder."""
    private = {key: Path(entry["private"]).resolve(strict=True) for key, entry in record["wolts"].items()}
    folders = [private[wolt]]
    for share in record["shares"]:
        if share["to"] != wolt:
            continue
        target = (private[share["owner"]] / share["path"]).resolve(strict=True)
        if share["owner"] == wolt or not target.is_dir() or not target.is_relative_to(private[share["owner"]]):
            raise ValueError("invalid share")
        folders.append(target)
    return [str(path) for path in folders]


def launch(record_path, wolt, session, root, ops):
    """A fresh fenced process for this session: the record is read now, never by the running worker."""
    record = json.loads(Path(record_path).read_text())
    state = root / "state" / session
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    spec = {"state": str(state), "folders": grants(record, wolt), "ops": [[op, str(path)] for op, path in ops]}
    done = subprocess.run([sys.executable, "-I", "-c", RUNNER, str(FIXTURE), json.dumps(spec)],
                          capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout)
    assert report["abi"] >= 6
    return report["results"]


@pytest.fixture
def lodge(tmp_path):
    if os.uname().machine != "x86_64":
        pytest.skip("fence seccomp table is x86_64 only")
    folders = {}
    for wolt in (A, B):
        private = tmp_path / "wolts" / wolt / "private"
        (private / "shared").mkdir(parents=True)
        (private / "secret").mkdir()
        for name in ("notes.txt", "shared/doc.txt", "secret/hidden.txt"):
            (private / name).write_text(f"synthetic {wolt} {name}\n")
        folders[wolt] = private
    (folders[B] / "escape").symlink_to(folders[A] / "secret")  # a link is not a grant
    record = tmp_path / "launch-record.json"

    def write(shares, names=("alpha", "beta")):
        record.write_text(json.dumps({
            "wolts": {key: {"name": name, "private": str(folders[key])} for key, name in zip((A, B), names)},
            "shares": shares,
        }))
        return record

    return tmp_path, folders, write


def test_shares_are_read_only_and_follow_the_record_at_each_start_and_resume(lodge):
    root, folder, record = lodge
    a, b = folder[A], folder[B]
    own_a = [("read", a / "notes.txt"), ("list", a / "secret"), ("read", a / "shared/doc.txt")]
    own_b = [("read", b / "notes.txt"), ("list", b / "shared")]
    into_a = [("read", a / "shared/doc.txt"), ("list", a / "shared"),
              ("read", a / "notes.txt"), ("read", a / "secret/hidden.txt"), ("read", b / "escape/hidden.txt")]
    state_b = root / "state" / "b-session"

    # Before any share: both read their own folders, B reaches nothing of A's, even through its own link.
    path = record([])
    assert launch(path, A, "a-session", root, own_a) == ["ok"] * 3
    assert launch(path, B, "b-session", root, own_b + [("write", state_b / "own.txt")]) == ["ok"] * 3
    assert launch(path, B, "b-other", root, into_a) == ["EACCES"] * 5

    # A shares one folder with B: a fresh start reads exactly it, read-only; A's other folders stay private.
    record([{"owner": A, "path": "shared", "to": B}])
    assert launch(path, B, "b-fresh", root, into_a + [("write", a / "shared/new.txt")] + own_b) == \
        ["ok", "ok", "EACCES", "EACCES", "EACCES", "EACCES", "ok", "ok"]
    assert not (a / "shared/new.txt").exists()
    # A resume of the earlier session picks the share up too, with its own state intact.
    assert launch(path, B, "b-session", root, [("read", state_b / "own.txt"), ("read", a / "shared/doc.txt")]) == \
        ["ok", "ok"]
    # A rename does not move grants: they follow the stable id.
    record([{"owner": A, "path": "shared", "to": B}], names=("beta", "alpha"))
    assert launch(path, B, "b-renamed", root, [("read", a / "shared/doc.txt"), ("read", a / "notes.txt")]) == \
        ["ok", "EACCES"]
    assert launch(path, A, "a-session", root, own_a + [("read", b / "notes.txt")]) == ["ok"] * 3 + ["EACCES"]

    # Revoked: the next resume and the next fresh start both lose it; own folders and state stay.
    record([])
    assert launch(path, B, "b-session", root, [("read", a / "shared/doc.txt"), ("read", state_b / "own.txt")]
                  + own_b) == ["EACCES", "ok", "ok", "ok"]
    assert launch(path, B, "b-after", root, into_a + own_b) == ["EACCES"] * 5 + ["ok", "ok"]
    assert launch(path, A, "a-session", root, own_a) == ["ok"] * 3


@pytest.mark.parametrize("share", [
    {"owner": A, "path": "..", "to": B},             # the owner's whole wolt directory
    {"owner": A, "path": "../../" + B, "to": B},     # out of the owner's folder
    {"owner": B, "path": "escape", "to": A},         # a link resolving into another wolt
    {"owner": A, "path": "notes.txt", "to": B},      # a file, not a folder
])
def test_the_trusted_side_refuses_a_share_outside_its_owners_folder(lodge, share):
    root, _, record = lodge
    with pytest.raises(ValueError):
        launch(record([share]), share["to"], "x-session", root, [])
