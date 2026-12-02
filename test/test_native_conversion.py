import hashlib
import json
import os
import runpy
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_backup import FAKE_KEY
from test_native_migration import IDENTITY, LODGE, decide, transition
from test_protected_backup import fake_age, native_fake_age, pair_paths

from woltspace import native_conversion as box
from woltspace import native_migration as admission
from woltspace import box_links, box_recovery, native_migration, native_history
from woltspace import protected_backup as protected


@pytest.mark.usefixtures("native_fake_age")
@pytest.mark.parametrize("local", [False, True])
def test_box_conversion_retries_both_verified_binds(tmp_path, monkeypatch, pair_paths, local):
    authority, data = tmp_path / "authority", pair_paths["data"]
    active = data / "catalog"
    for path in (authority, active):
        path.mkdir(mode=0o700)
    lodge = authority, data, active
    monkeypatch.setattr(admission, "ROOT_UID", os.geteuid())
    transition(lodge, "preparing")
    transition(lodge, "committed")

    original, claude, store, work, output = (
        tmp_path / name for name in ("original", "claude", "store", "conversion-work", "successor"))
    for path in (original, claude, store, work, output):
        path.mkdir(mode=0o700)

    original.chmod(0o775)
    account = SimpleNamespace(uid=os.getuid(), gid=os.getgid())
    worker = SimpleNamespace(uid=3011, gid=3111)
    principal, = IDENTITY.migrated
    workspace = store / principal / "w"
    workspace.mkdir(mode=0o750, parents=True)
    workspace.parent.chmod(0o700)
    (workspace / "current").write_text("protected edit")
    (active / "community").write_text("shared edit")
    (original / "alpha").mkdir()
    (original / "alpha/deleted").touch()
    (active / "alpha").mkdir()
    (active / "alpha/protected-stub").touch()
    (claude / "unbound").write_text("other Claude history")
    policy, folders = pair_paths["policy"], pair_paths["folders"]
    with sqlite3.connect(policy / protected.REGISTRY) as db:
        db.execute("UPDATE principals SET id = ?, name = 'alpha' WHERE retired = 0", (principal,))

    saved = {}
    continuations = {}
    for engine, thread in (("codex", "11223344-5566-7788-99aa-bbccddeeff00"),
                           ("claude", "11223344-5566-7788-99aa-bbccddeeff01")):
        cwd = active / "alpha"
        member = (Path(f"2026/01/01/rollout-test-{thread}.jsonl") if engine == "codex"
                  else native_history.claude_member(cwd, thread))
        row = {"engine": engine, "wolt": "alpha", "principal": principal, "cwd": str(cwd),
               "location": "wolt" if local else "home", "path": str(member),
               "length": 6, "sha256": hashlib.sha256(b"saved\n").hexdigest()}
        saved[thread] = row
        root = box._slot(original, claude, row)
        predecessor = root / member
        current = workspace / native_history.HISTORY / thread / native_history._layout(engine) / member
        for file in (predecessor, current):
            file.parent.mkdir(parents=True)
            file.write_bytes(b"saved\n")
        (root / "unbound").write_text("original sibling")
        current.write_bytes(b"saved\ncontinued " + engine.encode() + b"\n")
        continuations[thread] = current.read_bytes()

    distribution = tmp_path / "distribution"
    tool = distribution / "node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
    tool.parent.mkdir(parents=True)
    tool.touch(mode=0o755)
    relative = Path(".codex/tmp/arg0-linux/codex-arg0abc/applypatch")
    scope = original / "alpha" if local else original
    tool_link = scope / relative
    tool_link.parent.mkdir(parents=True)
    tool_link.symlink_to(tool)
    settings = scope / ".codex/settings.json"
    settings.write_text("keep ordinary settings")
    monkeypatch.setattr(box_links, "DISTRIBUTION", distribution)

    skill = original / "alpha/.claude/skills/lodge-example"
    skill.parent.mkdir(parents=True)
    skill.symlink_to("../../../.space/shared-skills/lodge-example")
    agents_skill = original / "alpha/.agents/skills/lodge-example"
    agents_skill.parent.mkdir(parents=True)
    agents_skill.symlink_to(skill.readlink())
    (workspace / ".agents/skills").mkdir(parents=True)
    shared = active / ".space/shared-skills/lodge-example"
    shared.mkdir(parents=True)
    (shared / "SKILL.md").write_text("synthetic skill")
    current_engine = workspace / ".claude"
    current_engine.mkdir()
    (current_engine / "protected.txt").write_text("new engine state")
    (skill.parent.parent / "ordinary.txt").write_text("retained engine state")

    ownership = {path.lstat().st_ino for path in (workspace, *workspace.rglob("*"))}
    owner = protected._owner
    monkeypatch.setattr(protected, "_owner",
                        lambda info: (worker.uid, worker.gid) if info.st_ino in ownership else owner(info))
    monkeypatch.setattr(os, "chown", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(os, "fchown", lambda *_args: None)
    monkeypatch.setattr(box.dummy_broker, "POLICY_DIR", policy)
    monkeypatch.setattr(box.broker_startup, "FOLDERS", folders)
    monkeypatch.setattr(native_migration, "WORK", work)
    monkeypatch.setattr(native_migration, "_stopped", lambda _: True)
    monkeypatch.setattr(box.native_service, "_node_is_stopped", lambda _: True)
    monkeypatch.setattr(box.native_service, "ADMISSION", authority)
    monkeypatch.setattr(box.native_service_config, "read_private_file", lambda *_: FAKE_KEY)
    monkeypatch.setattr(native_migration, "observe_installed", lambda *_: IDENTITY)
    config = SimpleNamespace(box=True, logical_prefix=None, data_root=data, managed_prefix=active,
                             lodge_id=LODGE, node=account, worker=worker, service=account, workspaces=store)
    monkeypatch.setattr(box.native_service_config, "load", lambda: config)
    native_migration._write(native_history._bindings_path(authority, config), {"conversations": saved})
    native_migration._write(authority / f"{LODGE}-1-publication.json", {"withdraw": {"alias": "alpha/current"}})


    def predecessor_shared(self, _identity, _key):
        import tarfile as tar

        for name, data in ((".space/shared-skills", None), (".space/shared-skills/lodge-example", None),
                           (".space/shared-skills/lodge-example/SKILL.md", b"synthetic skill")):
            member = tar.TarInfo(f"{protected.backup.ARCHIVE_ROOT}/{name}")
            if data is None:
                member.type, member.mode = tar.DIRTYPE, 0o755
            else:
                member.size, member.mode = len(data), 0o644
            self.shared.append((member, data))

    monkeypatch.setattr(box.Controls, "load_shared", predecessor_shared)

    def run():
        ownership.clear()
        ownership.update(path.lstat().st_ino for path in (workspace, *workspace.rglob("*")))
        return box.convert_box(tmp_path / "fake-key", os.environ["WOLTSPACE_BACKUP_AGE_RECIPIENT"],
                           original_wolts=original, original_claude=claude, output=output)

    def child(code, args, node, *, stdin, stdout, pass_fds=()):
        assert node == (os.getuid(), os.getgid())
        fixture = (
            "from pathlib import Path\nfrom woltspace import box_links\n"
            f"box_links.DISTRIBUTION = Path({str(distribution)!r})\n"
            "box_links.broker_startup.protected = lambda path: None\n"
        )
        parent = Path(args[0]).parent if "_restore(sys.stdin.buffer," in code else None
        if parent is not None:
            # The test child shares the supervisor's UID. Give it only the search
            # access that the real node has on this root-owned staging parent.
            assert parent.stat().st_mode & 0o777 == 0o710
            parent.chmod(0o110)
        try:
            subprocess.run([sys.executable, "-I", "-c", fixture + code, *map(str, args)],
                           env=protected.NATIVE_CHILD_ENV, stdin=stdin, stdout=stdout, pass_fds=pass_fds, check=True)
        finally:
            if parent is not None:
                parent.chmod(0o710)

    monkeypatch.setattr(protected, "_native_normal_child", child)

    work.rmdir()  # the preflight refuses before the conversion work root is created or synced
    deep_file, deep_directory = skill.parent.parent / "ordinary.txt", tool_link.parent
    for path, mode in ((claude, 0o000), (claude, 0o400),  # root: unreadable, unsearchable
                       (deep_file, 0o000), (deep_directory, 0o600)):  # deep entries
        restore = path.stat().st_mode & 0o7777
        path.chmod(mode)
        try:
            with pytest.raises(ValueError, match="node access to the retained binds"):
                run()
        finally:
            path.chmod(restore)
        assert not os.path.lexists(work) and not list(output.iterdir())
    work.mkdir(mode=0o700)
    assert decide(lodge, IDENTITY) is admission.Admission.COMMITTED

    # Predecessor controls of several kinds, recorded in the custody receipt below.
    predecessor = original / "alpha"
    for control_path, data in ((".bashrc", b"reviewed bashrc\n"), (".git/config", b"[core]\n\tbare = false\n"),
                               ("docs/.gitattributes", b"* text\n"), ("pkg/.envrc", b"reviewed envrc\n")):
        (predecessor / control_path).parent.mkdir(parents=True, exist_ok=True)
        (predecessor / control_path).write_bytes(data)

    # The custody receipt the migration left: predecessor rows of the retained bind, bound to the generation.
    stage = work / "stage" / native_migration.STAGE
    stage.mkdir(parents=True)
    source_rows = protected._write_workspace_members(
        native_migration._DigestOnly(), original, (principal,), selected={"alpha": principal},
        source_owner=(account.uid, account.gid), roles={"service": (account.uid, account.gid),
                                                        "worker": (account.uid, account.gid)}, box=True)
    native_migration._write(stage / "verified.json", {
        "pair": IDENTITY.pair, "normal_sha256": IDENTITY.normal_sha256, "protected_sha256": IDENTITY.protected_sha256,
        "selection": {"alpha": principal}, "source_workspaces": source_rows, "workspaces": []})

    bad = scope / ".codex/unsupported"
    bad.symlink_to(tmp_path / "outside")
    with pytest.raises(ValueError) as failure:
        run()
    assert str(failure.value) == f"unsupported Box link at {'alpha/' if local else ''}.codex/unsupported"
    assert not (work / "box-conversion/intent.json").exists()
    assert not list(output.iterdir())
    bad.unlink()

    def refuses(message):
        with pytest.raises(ValueError, match=message):
            run()
        assert decide(lodge, IDENTITY) is admission.Admission.COMMITTED
        assert not (work / "box-conversion/intent.json").exists()
        assert not list(output.iterdir())

    # Protected control changes no longer conflict: they go to the quarantine (checked at the end).
    clash = current_engine / "ordinary.txt"
    clash.write_text("different protected state")
    (workspace / ".codex").touch()  # a protected control that is not even a directory
    # A retained control without custody evidence keeps ordinary startup closed before intent.
    fifo = skill.parent.parent / "special"
    os.mkfifo(fifo)
    refuses("control evidence")
    fifo.unlink()
    extra = skill.parent.parent / "unrecorded.txt"
    extra.write_text("not in the custody rows")
    refuses("control evidence")
    extra.unlink()
    changed = original / "alpha/.bashrc"
    changed.write_bytes(b"retained bytes that no longer match the custody row\n")
    refuses("control evidence is missing or does not verify: digest")
    changed.write_bytes(b"reviewed bashrc\n")

    alias = active / "alias"
    alias.touch()
    refuses("alias conflicts")
    alias.unlink()
    extra = workspace / native_history.HISTORY / "extra"
    extra.touch()
    refuses("custody diverged")
    extra.unlink()
    current.write_bytes(b"wrong!\n")
    refuses("custody diverged")
    current.write_bytes(continuations[thread])

    # Protected plants of each control kind, a parent replaced by a link and a renamed folder.
    plants = {".local/bin/git": b"#!/bin/sh\necho planted\n", ".claude.json": b"{}\n",
              ".bashrc": b"planted bashrc\n", ".git/config": b"[core]\nhooksPath = /tmp\n",
              "docs/.gitattributes": b"* filter=planted\n", "lib/.venv/x/site.pth": b"import planted\n",
              "renamed/.git/config": b"[core]\nplanted = 1\n", "notes/CLAUDE.md/inner.md": b"planted subtree\n",
              "new-repo/.git": b"gitdir: unsupported-worktree\n",
              "lib/python3/site-packages/hook.pth": b"import planted\n", "web/.yarnrc.yml": b"planted: 1\n"}
    gen = runpy.run_path(str(Path(__file__).parent / "box-migration-fixture/generate_lodge.py"))
    object_path = gen["COMMIT_PATH"]
    object_data = gen["PLANTED"][object_path]
    env_data = gen["PLANTED"][".env"]
    plants.update({f"recover/{object_path}": object_data, ".env": env_data})
    for planted, data in plants.items():
        (workspace / planted).parent.mkdir(parents=True, exist_ok=True)
        (workspace / planted).write_bytes(data)
    linked_git = workspace / "linked/.git"
    linked_git.mkdir(parents=True)
    (linked_git / "target").touch()
    (linked_git / "HEAD").symlink_to("target")
    (workspace / "pkg").symlink_to("current")  # the predecessor's pkg held a control
    (shared / "SKILL.md").write_text("synthetic skill\nprotected boot notice\n")
    (shared.parent / "lodge-planted").mkdir()
    (shared.parent / "lodge-planted/SKILL.md").write_text("planted shared skill\n")

    # No custody manifest bound to this generation: refuse before intent with the typed reason.
    receipt = stage / "verified.json"
    receipt.rename(stage / "held.json")
    refuses("control evidence is missing or does not verify: manifest")
    (stage / "held.json").rename(receipt)

    # A protected root-dot control that once made the merged archive unrestorable is now held in the
    # quarantine instead (checked at the end) and never reaches the successor.
    state = workspace / ".state"
    state.mkdir()
    (state / "sessions").symlink_to("../current")
    # Ordinary project names can point at controls without importing their bytes.
    (workspace / "docs/control-alias").symlink_to("../.claude/protected.txt")
    (workspace / "CLAUDE.local.md").symlink_to(".claude/protected.txt")

    journal = active / protected.backup.LODGE_DB
    journal = journal.with_name(journal.name + "-journal")
    journal.parent.mkdir(exist_ok=True)
    journal.touch()
    refuses("merged Box archive cannot be restored")
    assert journal.is_file()
    journal.unlink()

    original.chmod(0o777)
    refuses("unsafe ordinary migration source")
    original.chmod(0o775)
    original_inode = original.stat().st_ino
    simulated_owner = protected._owner
    with monkeypatch.context() as patch:
        patch.setattr(protected, "_owner", lambda info: (
            (account.uid, account.gid + 1) if info.st_ino == original_inode else simulated_owner(info)))
        refuses("unsafe ordinary migration source")

    # A deep entry that becomes unreadable after the preflight stops _restore inside staging:
    # nothing is published, the retained binds are untouched, and a later run resumes.
    # (Flipped after authorization's last check, where the real root process has already read it.)
    check = box._check_ordinary_restore
    deep_bytes = deep_file.read_bytes()
    deep_mode = deep_file.stat().st_mode & 0o7777

    def flip_after_preflight(*args):
        check(*args)
        deep_file.chmod(0o000)

    with monkeypatch.context() as patch:
        patch.setattr(box, "_check_ordinary_restore", flip_after_preflight)
        try:
            with pytest.raises(subprocess.CalledProcessError):
                run()
        finally:
            deep_file.chmod(deep_mode)
    assert decide(lodge, IDENTITY) is admission.Admission.PREPARING
    assert (work / "box-conversion/intent.json").is_file()
    assert not (work / "box-conversion/publication.json").exists()
    assert deep_file.read_bytes() == deep_bytes and (original / "alpha/deleted").is_file()
    flipped_target = json.loads((work / "box-conversion/intent.json").read_bytes())["target"]

    def interrupt(_stream, target, *_args):
        (target / "wolts").mkdir()
        raise InterruptedError("after first bind")

    with monkeypatch.context() as patch:
        # The isolated child normally imports the installed wheel. This injection exercises
        # an interrupted stage at the same boundary without running any real engine.
        def lose_child(_code, args, _node, *, stdin, stdout, pass_fds=()):
            if "from woltspace.native_conversion import _restore" in _code:
                interrupt(stdin, Path(args[0]))
            else:
                child(_code, args, _node, stdin=stdin, stdout=stdout, pass_fds=pass_fds)

        patch.setattr(protected, "_native_normal_child", lose_child)
        with pytest.raises(InterruptedError, match="first bind"):
            run()
    assert decide(lodge, IDENTITY) is admission.Admission.PREPARING
    journal = work / "box-conversion"
    assert not (journal / "publication.json").exists()
    pair = (journal / "pair.json").read_bytes()
    publish = admission._publish

    with monkeypatch.context() as patch:
        patch.setattr(box.Controls, "lodge_predecessor", lambda self: iter(()))
        with pytest.raises(ValueError, match="successor controls differ"):
            run()
    assert not (journal / "publication.json").exists() and decide(lodge, IDENTITY) is admission.Admission.PREPARING

    def lose_publication(path, value):
        if path.name == "publication.json":
            raise InterruptedError("after quarantine rename, before publication")
        write(path, value)

    write = native_migration._write
    with monkeypatch.context() as patch:
        patch.setattr(native_migration, "_write", lose_publication)
        with pytest.raises(InterruptedError, match="before publication"):
            run()
    quarantine_digest = protected._digest(journal / "quarantine.tar")
    assert not (journal / "publication.json").exists()
    tampered = (journal / "quarantine.tar").read_bytes()
    (journal / "quarantine.tar").write_bytes(tampered + b"\0" * 512)
    with pytest.raises(ValueError, match="quarantine changed on retry"):
        run()
    assert not (journal / "publication.json").exists() and decide(lodge, IDENTITY) is admission.Admission.PREPARING
    (journal / "quarantine.tar").write_bytes(tampered)
    replace = box.os.replace

    def lose_quarantine(source, destination):
        if Path(destination).name == "quarantine.tar":
            raise OSError("synthetic disk failure")
        replace(source, destination)

    with monkeypatch.context() as patch:
        patch.setattr(box.os, "replace", lose_quarantine)
        with pytest.raises(OSError, match="synthetic disk failure"):
            run()
    assert not (journal / "publication.json").exists() and decide(lodge, IDENTITY) is admission.Admission.PREPARING

    def lose_completion(parent, fd, name, record):
        if record.state == admission.CONVERTED:
            raise InterruptedError("before final admission write")
        publish(parent, fd, name, record)

    with monkeypatch.context() as patch:
        patch.setattr(admission, "_publish", lose_completion)
        with pytest.raises(InterruptedError, match="final admission"):
            run()
    assert decide(lodge, IDENTITY) is admission.Admission.PREPARING
    prepared = (journal / "publication.json").read_bytes()
    exports = tmp_path / "exports"
    exports.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="completed generation"):
        box_recovery.export(IDENTITY.generation, principal, ".env", exports / "unfinished")
    assert not list(exports.iterdir())

    binds = run()
    assert all(Path(entry["path"]).is_relative_to(flipped_target) for entry in binds.values())  # same staging, resumed
    assert (journal / "publication.json").read_bytes() == prepared
    assert json.loads(prepared)["quarantine"] == quarantine_digest  # the retry reproduced the same durable quarantine
    assert (journal / "pair.json").read_bytes() == pair
    assert decide(lodge, IDENTITY) is admission.Admission.UNAVAILABLE
    assert run() == binds
    wolts, new_claude = (Path(binds[kind]["path"]) for kind in ("wolts", "claude"))
    launch = runpy.run_path(str(Path(__file__).parent / "box-migration-fixture/old-launch.py"))["command"]
    gate = {"state": "ordinary", "name": "box-migration-fixture", "image": "sha256:" + "a" * 64}
    for kind, entry in binds.items():
        gate[kind], gate[kind + "_anchor"] = entry["path"], entry["anchor"]
    assert launch(gate)[-5:-1] == [
        "--mount", f"type=bind,src={wolts},dst=/workspace/wolts",
        "--mount", f"type=bind,src={new_claude},dst=/home/node/.claude",
    ]
    assert (wolts / "alpha/current").read_text() == "protected edit"
    assert (wolts / "community").read_text() == "shared edit"
    assert (wolts / "alias").readlink() == Path("alpha/current")
    assert not (wolts / "alpha/deleted").exists()
    assert not (wolts / "alpha/protected-stub").exists()
    assert (original / "alpha/deleted").is_file()
    copied_scope = wolts / "alpha" if local else wolts
    assert (copied_scope / relative).readlink() == tool
    assert (copied_scope / ".codex/settings.json").read_bytes() == settings.read_bytes()
    assert tool_link.readlink() == tool
    for link in (skill, agents_skill):
        rebuilt = wolts / link.relative_to(original)
        assert rebuilt.readlink() == link.readlink()
        assert (rebuilt / "SKILL.md").read_text() == "synthetic skill"
    # The successor has exactly the predecessor controls; the protected ones are in the quarantine.
    assert not (wolts / "alpha/.claude/protected.txt").exists()
    assert (wolts / "alpha/.claude/ordinary.txt").read_text() == "retained engine state"
    assert not (wolts / "alpha/.codex").is_file()
    import tarfile

    with tarfile.open(journal / "quarantine.tar") as quarantine:
        held = {member.name: member for member in quarantine.getmembers()}

        def bytes_of(name):
            stream = quarantine.extractfile(held[name])
            assert stream is not None
            return stream.read()

        assert bytes_of(f"{principal}/.claude/protected.txt") == b"new engine state"
        assert bytes_of(f"{principal}/.claude/ordinary.txt") == b"different protected state"
        assert held[f"{principal}/.codex"].isfile()
        assert held[f"{principal}/.state/sessions"].issym()
        control_link = held[f"{principal}/CLAUDE.local.md"]
        assert control_link.issym() and control_link.linkname == ".claude/protected.txt"
        assert control_link.size == 0
        for planted, data in plants.items():
            assert bytes_of(f"{principal}/{planted}") == data
        assert held[f"{principal}/pkg"].issym()
        assert bytes_of("lodge/.space/shared-skills/lodge-example/SKILL.md") == b"synthetic skill\nprotected boot notice\n"
        assert bytes_of("lodge/.space/shared-skills/lodge-planted/SKILL.md") == b"planted shared skill\n"
    assert (wolts / ".space/shared-skills/lodge-example/SKILL.md").read_bytes() == b"synthetic skill"
    assert not os.path.lexists(wolts / ".space/shared-skills/lodge-planted")
    assert (wolts / "alpha/.bashrc").read_bytes() == b"reviewed bashrc\n"
    assert (wolts / "alpha/.git/config").read_bytes() == b"[core]\n\tbare = false\n"
    assert (wolts / "alpha/docs/.gitattributes").read_bytes() == b"* text\n"
    alias = wolts / "alpha/docs/control-alias"
    assert alias.is_symlink() and alias.readlink() == Path("../.claude/protected.txt")
    assert not alias.exists()  # the protected control bytes stayed in quarantine
    assert (wolts / "alpha/pkg").is_dir() and not (wolts / "alpha/pkg").is_symlink()
    assert (wolts / "alpha/pkg/.envrc").read_bytes() == b"reviewed envrc\n"
    for absent in (".local", ".claude.json", "lib/.venv/x/site.pth", "renamed/.git", "notes/CLAUDE.md",
                   "lib/python3/site-packages/hook.pth", "web/.yarnrc.yml"):
        assert not os.path.lexists(wolts / "alpha" / absent)
    assert not os.path.lexists(wolts / "alpha/.state")
    report = json.loads((journal / "publication.json").read_bytes())["quarantine_report"]
    assert report["units"] >= 2 and set(report["kinds"]) <= {"engine", "git", "root-dot", "autoload", "shared"}
    assert report["kinds"]["shared"] == 1
    assert json.loads((journal / "publication.json").read_bytes())["quarantine"] == protected._digest(
        journal / "quarantine.tar")
    assert (new_claude / "unbound").read_text() == "other Claude history"
    for thread, row in saved.items():
        before = box._slot(original, claude, row)
        after = box._slot(wolts, new_claude, row)
        assert (before / row["path"]).read_bytes() == b"saved\n"
        assert (after / row["path"]).read_bytes() == continuations[thread]
        assert (after / "unbound").read_text() == "original sibling"

    evidence = json.loads((journal / "quarantine.json").read_bytes())
    assert ((journal / "quarantine.json").stat().st_mode & 0o777) == 0o600
    assert evidence[f"{principal}/.local"] == {"predecessor": "absent", "protected": evidence[f"{principal}/.local"]["protected"]}
    assert evidence[f"{principal}/.local"]["protected"][".local/bin/git"][0] == "file"
    assert evidence[f"{principal}/.bashrc"]["predecessor"][".bashrc"][0] == "file"
    assert evidence["lodge/.space/shared-skills"]["predecessor"] != "absent"
    assert json.loads((journal / "publication.json").read_bytes())["evidence"] == protected._digest(journal / "quarantine.json")
    assert not (wolts / "alpha/.env").exists()

    def recover(unit, name, generation=IDENTITY.generation):
        box_recovery.export(generation, principal, unit, exports / name)

    recover("recover/.git", "git")
    recover(".env", "environment")
    assert (exports / "git" / object_path).read_bytes() == object_data
    assert (exports / "environment/.env").read_bytes() == env_data
    assert (exports / "git").stat().st_mode & 0o777 == 0o700
    assert (exports / "environment/.env").stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        recover(".env", "environment")
    with pytest.raises(ValueError, match="completed generation"):
        recover(".env", "wrong-generation", IDENTITY.generation + 1)
    with pytest.raises(ValueError, match="unsupported recovery member"):
        recover("new-repo/.git", "redirect")
    with pytest.raises(ValueError, match="unsupported recovery member"):
        recover("linked/.git", "link")
    with pytest.raises(ValueError, match="configuration redirects"):
        recover(".git", "configured-redirect")
    with monkeypatch.context() as patch:
        patch.setattr(os, "geteuid", lambda: protected.ROOT[0] + 1)
        with pytest.raises(PermissionError):
            recover(".env", "unauthorized")

    archive = journal / "quarantine.tar"
    evidence_path = journal / "quarantine.json"
    originals = {path: path.read_bytes() for path in (archive, evidence_path)}
    for path, contents in originals.items():
        path.write_bytes(contents + b" ")
        with pytest.raises(ValueError, match="digest differs"):
            recover(".env", "bad-digest")
        assert path.read_bytes() == contents + b" "
        path.write_bytes(contents)
    assert set(exports.iterdir()) == {exports / "git", exports / "environment"}
    assert all(path.read_bytes() == contents for path, contents in originals.items())
    skill_file = wolts / ".space/shared-skills/lodge-example/SKILL.md"
    skill_file.write_bytes(b"synthetic skill\nchanged after publication\n")
    with pytest.raises(ValueError, match="verified installed storage"):
        run()  # the shared catalog is in the finish witness too
    skill_file.write_bytes(b"synthetic skill")
    assert run() == binds

    bashrc = wolts / "alpha/.bashrc"
    bashrc.write_bytes(b"changed after publication\n")
    with pytest.raises(ValueError, match="verified installed storage"):
        run()  # finish re-verifies the restored control facts
    bashrc.write_bytes(b"reviewed bashrc\n")
    assert run() == binds

    current = box._slot(wolts, new_claude, row) / row["path"]
    current.write_bytes(b"saved\nwrong continuation")
    with pytest.raises(ValueError, match="verified installed storage"):
        run()
    assert json.loads((journal / "publication.json").read_bytes())["binds"] == binds


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses the mode bits under test")
def test_node_access_preflight_needs_search_through_each_parent(tmp_path, monkeypatch):
    parent = tmp_path / "retained"
    originals = parent / "wolts", parent / "claude"
    for path in originals:
        path.mkdir(parents=True, mode=0o700)

    def child(code, args, node, *, stdin, stdout):
        assert node == (os.getuid(), os.getgid())
        subprocess.run([sys.executable, "-I", "-c", code, *map(str, args)],
                       stdin=stdin, stdout=stdout, stderr=subprocess.DEVNULL, check=True)

    monkeypatch.setattr(protected, "_native_normal_child", child)
    config = SimpleNamespace(node=SimpleNamespace(uid=os.getuid(), gid=os.getgid()))
    alias = tmp_path / "alias-claude"
    alias.symlink_to(originals[1], target_is_directory=True)
    for operands in ((originals[0], alias), (originals[0], parent / "wolts/../claude")):
        with monkeypatch.context() as patch:
            patch.setattr(protected, "_native_normal_child", lambda *_, **__: pytest.fail("walked a link"))
            with pytest.raises(ValueError, match="canonical retained binds"):
                box._check_node_access(config, operands)
    try:
        parent.chmod(0o100)  # search-only parent, as the host step grants to the node group
        box._check_node_access(config, originals)
        parent.chmod(0o600)  # listable, not searchable
        with pytest.raises(ValueError, match="^Box conversion requires node access to the retained binds$"):
            box._check_node_access(config, originals)
        parent.chmod(0o700)
        originals[1].chmod(0o300)  # searchable root that node cannot read
        with pytest.raises(ValueError, match="node access"):
            box._check_node_access(config, originals)
        originals[1].chmod(0o400)  # readable root that node cannot search
        with pytest.raises(ValueError, match="node access"):
            box._check_node_access(config, originals)
    finally:
        parent.chmod(0o700)
        originals[1].chmod(0o700)


@pytest.mark.usefixtures("native_fake_age")
def test_predecessor_shared_skills_come_from_the_bound_migration_archive(tmp_path, monkeypatch):
    import base64
    import dataclasses
    import io
    import tarfile as tar

    work = tmp_path / "migration"
    (work / "pairs").mkdir(parents=True)
    monkeypatch.setattr(native_migration, "WORK", work)
    monkeypatch.setattr(protected, "ROOT", (os.geteuid(), os.getegid()))
    monkeypatch.setattr(protected.broker_startup, "protected", lambda _path: None)
    raw = io.BytesIO()
    with tar.open(fileobj=raw, mode="w:gz") as archive:
        for name, data in ((".space/shared-skills/lodge-x", None), (".space/shared-skills/lodge-x/SKILL.md", b"pred"),
                           ("alpha/notes.md", b"ordinary")):
            member = tar.TarInfo(f"{protected.backup.ARCHIVE_ROOT}/{name}")
            if data is None:
                member.type = tar.DIRTYPE
            else:
                member.size = len(data)
            archive.addfile(member, io.BytesIO(data) if data is not None else None)
    path = work / "pairs" / protected.backup.archive_name(IDENTITY.pair, encrypted=True)
    path.write_bytes(sys.modules["test_backup"].AGE_HEADER + base64.b64encode(raw.getvalue()))
    identity = dataclasses.replace(IDENTITY, normal_sha256=protected._digest(path))
    controls = box.Controls({})
    controls.load_shared(identity, FAKE_KEY)
    assert [(member.name.split("/", 1)[1], data) for member, data in controls.shared] == [
        (".space/shared-skills/lodge-x", None), (".space/shared-skills/lodge-x/SKILL.md", b"pred")]
    with pytest.raises(ValueError, match="control evidence is missing or does not verify: manifest"):
        box.Controls({}).load_shared(IDENTITY, FAKE_KEY)  # a digest this generation did not bind
    path.unlink()
    with pytest.raises(ValueError, match="manifest"):
        box.Controls({}).load_shared(identity, FAKE_KEY)


def _facts(root):
    """Custody-shaped facts for every entry below root, as the migration receipt records them."""
    import hashlib

    facts = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        if path.is_symlink():
            facts[relative] = ["link", os.readlink(path)]
        elif path.is_dir():
            facts[relative] = ["directory", info.st_mode & 0o7777]
        else:
            facts[relative] = ["file", info.st_mode & 0o7777, hashlib.sha256(path.read_bytes()).hexdigest()]
    return facts


@pytest.mark.parametrize(("config", "reason"), [
    (b"[core]\n\thooksPath = ../tools/hooks\n", "configured"),
    (b"[include]\n\tpath = ../shared.cfg\n", "configured"),
    (b"[core]\n\tfsmonitor = ../tools/monitor\n", "configured"),
    (b"[core]\n\tsshCommand = ../tools/ssh\n", "configured"),
    (b'[filter "lfs"]\n\tclean = ../tools/clean\n', "configured"),
    (b'[diff "x"]\n\ttextconv = ../tools/conv\n', "configured"),
    (b"[credential]\n\thelper = ../tools/cred\n", "configured"),
    (b'[remote "origin"]\n\turl = ext::sh -c planted\n', "configured"),
    (b"[core] hooksPath = /x #]\n", "configured"),  # git reads the key; a lax header test skipped it
    (b"[core]hooksPath=/x\n", "configured"),
    (b"[core] bare = false\n", "configured"),  # a key on the header line, even a known one
    (b"[core] ]\n", "configured"),
    (b'[remote "o" ] url = ext::sh\n', "configured"),
    (b"[core]\r\thooksPath = /x\n", "configured"),  # git reads a carriage return as blank space
    (b'[remote "o" ]\n\turl = https://example.test/a.git\n', "configured"),  # grammar takes it, git does not
    (b"[core]\n\tbare = false # trailing\n", "configured"),
    (b'[core]\n\tbare = "false"\n', "configured"),
    (b'[core "x"]\n\tbare = false\n', "configured"),
    (b"[remote]\n\turl = https://example.test/a.git\n", "configured"),
    (b'[remote "o"]\n\turl = fd::7\n', "configured"),
    (b'[remote "o"]\n\turl = file:///srv/upstream.git\n', "configured"),
    (b'[remote "o"]\n\turl = ../upstream.git\n', "configured"),
    (b'[remote "o"]\n\turl = planted://example.test/a\n', "configured"),
    (b'[remote "o"]\n\tpushurl = ext::sh -c planted\n', "configured"),
    (b'[remote "o"]\n\tpushurl = -oProxyCommand=x@host:a\n', "configured"),
    (b'[remote "o"]\n\turl = ssh://-oProxyCommand=x/a\n', "configured"),
    (b'[url "ext::sh -c planted"]\n\tinsteadOf = https://example.test/\n', "configured"),
    (b'[url "ext::sh -c planted"]\n\tpushInsteadOf = https://example.test/\n', "configured"),
    ((b'[core]\n\tbare = false\n\tfilemode = true\n[remote "origin"]\n\turl = https://example.test/up.git\n'
      b'\tpushurl = git@example.test:team/up.git\n[remote "mirror"]\n\turl = ssh://git@example.test:22/up.git\n'
      b'\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n'), None),
])
def test_configured_git_discovery_outside_the_unit_is_refused(tmp_path, config, reason):
    original = tmp_path / "wolt"
    (original / ".git").mkdir(parents=True)
    (original / ".git/config").write_bytes(config)
    facts = _facts(original)
    if reason is None:
        assert box._install_controls(original, None, facts, "alpha", tmp_path / "logical") == {
            path: fact for path, fact in facts.items()}
    else:
        with pytest.raises(box.ControlEvidenceMissing, match=reason):
            box._install_controls(original, None, facts, "alpha", tmp_path / "logical")


def _plant(original, relative, kind, tmp_path):
    path = original / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if kind == "link":
        (tmp_path / "outside").write_bytes(b"[core]\n\thooksPath = /x\n")
        path.symlink_to(tmp_path / "outside")
    elif kind == "dirlink":  # a linked directory holding the config git would read through it
        outside = tmp_path / "outside-dir"
        (outside / "git").mkdir(parents=True)
        (outside / "git/config").write_bytes(b"[core]\n\thooksPath = /x\n")
        (outside / "config").write_bytes(b"[core]\n\thooksPath = /x\n")
        path.symlink_to(outside)
    elif kind == "dir":
        path.mkdir()
    else:
        path.write_bytes(kind)


@pytest.mark.parametrize(("relative", "kind"), [
    (".git/config", "link"),
    (".git/config", "dir"),
    (".git/config.worktree", "link"),
    (".git/worktrees/w/config.worktree", "link"),
    (".gitconfig", "link"),
    (".config/git/config", "link"),
    (".config/git/config", "dir"),
    ("sub/.git/modules/m/config", "link"),
    (".git", b"gitdir: /elsewhere/repo.git\n"),
    ("sub/.git", b"gitdir: ../../elsewhere.git\n"),
    (".git", "link"),
    (".git/commondir", b"/elsewhere/repo.git\n"),
    (".git/worktrees/w/gitdir", b"/elsewhere/w/.git\n"),
    (".git/worktrees/w/commondir", b"../..\n"),
    (".git/objects/info/alternates", b"/elsewhere/objects\n"),
    (".git/objects/info/http-alternates", b"https://example.test/objects\n"),
    (".git/modules/m/objects/info/alternates", b"/elsewhere/objects\n"),
    (".config", "dirlink"),  # git reads .config/git/config through it, unchecked
    (".config/git", "dirlink"),
    (".config/git", b"not a directory\n"),
    (".git/worktrees", "dirlink"),
    (".git/worktrees/w", "dirlink"),
    (".git/modules/m", "dirlink"),
])
def test_git_redirects_and_unregular_config_are_refused(tmp_path, relative, kind):
    original = tmp_path / "wolt"
    original.mkdir()
    if relative != ".git":
        (original / ".git").mkdir()
        (original / ".git/HEAD").write_bytes(b"ref: refs/heads/main\n")
    _plant(original, relative, kind, tmp_path)
    facts = _facts(original)
    with pytest.raises(box.ControlEvidenceMissing, match="configured"):
        box._install_controls(original, None, facts, "alpha", tmp_path / "logical")


def test_a_plain_git_directory_with_worktree_config_still_restores(tmp_path):
    original = tmp_path / "wolt"
    (original / ".git/objects/info").mkdir(parents=True)
    (original / ".git/worktrees/w").mkdir(parents=True)
    (original / ".git/HEAD").write_bytes(b"ref: refs/heads/main\n")
    (original / ".git/config").write_bytes(b"[core]\n\tbare = false\n")
    (original / ".git/worktrees/w/config.worktree").write_bytes(b"[core]\n\tbare = false\n")
    (original / ".config/git").mkdir(parents=True)
    (original / ".config/git/config").write_bytes(b"[user]\n\tname = Example\n")
    facts = _facts(original)
    assert box._install_controls(original, None, facts, "alpha", tmp_path / "logical") == facts
    (original / ".config/git/config").write_bytes(b"[core]\n\thooksPath = /x\n")
    with pytest.raises(box.ControlEvidenceMissing, match="configured"):  # the XDG config is checked like the others
        box._install_controls(original, None, _facts(original), "alpha", tmp_path / "logical")


def test_git_config_needs_git_and_the_grammar_to_agree(tmp_path, monkeypatch):
    original = tmp_path / "wolt"
    (original / ".git").mkdir(parents=True)
    (original / ".git/config").write_bytes(b"[core]\n\tbare = false\n")
    facts = _facts(original)
    assert box._git_config_parsed(b"[core]\n\tbare = false\n") == [("core.bare", "false")]
    monkeypatch.setattr(box, "_git_config_parsed", lambda text: [("core.bare", "false"), ("core.hookspath", "/x")])
    with pytest.raises(box.ControlEvidenceMissing, match="configured"):  # git reads a key the grammar did not
        box._install_controls(original, None, facts, "alpha", tmp_path / "logical")
    monkeypatch.undo()
    monkeypatch.setattr(box, "GIT", str(tmp_path / "absent-git"))
    with pytest.raises(box.ControlEvidenceMissing, match="configured"):  # no git: refuse
        box._install_controls(original, None, facts, "alpha", tmp_path / "logical")


def test_git_reads_the_same_private_bytes_that_were_hashed(tmp_path, monkeypatch):
    original = tmp_path / "wolt"
    (original / ".git").mkdir(parents=True)
    config = original / ".git/config"
    config.write_bytes(b"[core]\n\tbare = false\n")
    facts = _facts(original)
    seen, digest, parsed = [], box._digest_stream, box._git_config_parsed

    def swap(*args):  # the worker rewrites the retained file between the hash and the git check
        result = digest(*args)
        config.write_bytes(b"[core]\n\thooksPath = /x\n")
        return result

    monkeypatch.setattr(box, "_digest_stream", swap)
    monkeypatch.setattr(box, "_git_config_parsed", lambda text: seen.append(text) or parsed(text))
    assert box._install_controls(original, None, facts, "alpha", tmp_path / "logical") == facts
    assert seen == [b"[core]\n\tbare = false\n"]


def test_the_git_child_is_unprivileged_offline_and_isolated(tmp_path, monkeypatch):
    calls = []

    def run(command, **options):
        calls.append((command, options))
        return subprocess.CompletedProcess(command, 0, b"core.bare\nfalse\0")

    monkeypatch.setattr(box.subprocess, "run", run)
    monkeypatch.setattr(box.os, "geteuid", lambda: 0)
    assert box._git_config_parsed(b"[core]\n\tbare = false\n") == [("core.bare", "false")]
    (command, options), = calls
    assert command == [*box.GIT_CHILD, "/usr/bin/git", "config", "--no-includes", "--file", "-", "--list", "--null"]
    assert command[:3] == ["/usr/bin/unshare", "--net", "--"] and "--reuid=65534" in command
    assert options["input"] == b"[core]\n\tbare = false\n"
    env, cwd = options["env"], options["cwd"]
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env["PATH"] == "/usr/bin:/bin" and env["HOME"] == env["XDG_CONFIG_HOME"] == cwd
    assert env["GIT_CEILING_DIRECTORIES"] == os.path.dirname(cwd) and not os.path.exists(cwd)


def test_retained_ancestry_must_be_real_directories_and_bytes_are_bounded(tmp_path, monkeypatch):
    original = tmp_path / "wolt"
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere/.envrc").write_text("export X=1\n")
    original.mkdir()
    (original / "pkg").symlink_to(tmp_path / "elsewhere")
    facts = {"pkg": ["directory", 0o755], **{f"pkg/{name}": fact for name, fact in _facts(tmp_path / "elsewhere").items()}}
    with pytest.raises(box.ControlEvidenceMissing, match="parent"):
        box._install_controls(original, None, facts, "alpha", tmp_path / "logical")
    (original / "pkg").unlink()
    (original / "pkg").mkdir()
    (original / "pkg/.envrc").write_text("export X=1\n")
    monkeypatch.setattr(box, "MAX_CONTROL_BYTES", 4)
    with pytest.raises(box.ControlEvidenceMissing, match="size"):
        box._install_controls(original, None, _facts(original), "alpha", tmp_path / "logical")


@pytest.mark.usefixtures("native_fake_age")
def test_retained_wolt_root_must_be_real_and_shared_buffer_is_bounded(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "wolt").symlink_to(real)
    with pytest.raises(box.ControlEvidenceMissing, match="parent"):
        box._install_controls(tmp_path / "wolt", None, {}, "alpha", tmp_path / "logical")
    import base64
    import dataclasses
    import io
    import tarfile as tar

    work = tmp_path / "migration"
    (work / "pairs").mkdir(parents=True)
    monkeypatch.setattr(native_migration, "WORK", work)
    monkeypatch.setattr(protected, "ROOT", (os.geteuid(), os.getegid()))
    monkeypatch.setattr(protected.broker_startup, "protected", lambda _path: None)
    raw = io.BytesIO()
    with tar.open(fileobj=raw, mode="w:gz") as archive:
        for index in range(3):
            member = tar.TarInfo(f"{protected.backup.ARCHIVE_ROOT}/.space/shared-skills/s{index}.md")
            member.size = 8
            archive.addfile(member, io.BytesIO(b"x" * 8))
    path = work / "pairs" / protected.backup.archive_name(IDENTITY.pair, encrypted=True)
    path.write_bytes(sys.modules["test_backup"].AGE_HEADER + base64.b64encode(raw.getvalue()))
    identity = dataclasses.replace(IDENTITY, normal_sha256=protected._digest(path))
    monkeypatch.setattr(box, "MAX_SHARED_BYTES", 20)
    with pytest.raises(box.ControlEvidenceMissing, match="size"):
        box.Controls({}).load_shared(identity, FAKE_KEY)


def test_merge_keeps_current_workspace_bytes_and_reinstates_the_ordinary_alias(tmp_path, monkeypatch):
    import io
    import json
    import tarfile
    from pathlib import Path

    from woltspace import backup, protected_backup

    normal, archive = tmp_path / "normal", tmp_path / "archive"
    principal = "p-" + "a" * 32

    def bundle(path, members):
        with tarfile.open(path, "w:gz") as stream:
            for name, contents in members.items():
                item = tarfile.TarInfo(name)
                item.size = len(contents)
                stream.addfile(item, io.BytesIO(contents))

    bundle(normal, {"wolts/.space/lodge.db": b"sqlite state fixture", "wolts/alpha/catalog": b"stub",
                    backup.MANIFEST_NAME: b'{"source":"/physical","entries":2}'})
    bundle(archive, {f"workspaces/{principal}/w/project/edited": b"new bytes"})
    monkeypatch.setattr(protected_backup, "_native_decrypted", lambda path, _: path.open("rb"))
    merged = io.BytesIO()
    logical = Path("/home/operator/.woltspace/wolts")
    box._write_ordinary(merged, normal, archive, b"identity", {principal: "alpha"}, logical,
                               {"alpha-project": "alpha/project"}, {})
    merged.seek(0)
    with tarfile.open(fileobj=merged, mode="r:gz") as result:
        assert result.extractfile("wolts/.space/lodge.db").read() == b"sqlite state fixture"
        assert result.extractfile("wolts/alpha/project/edited").read() == b"new bytes"
        assert "wolts/alpha/catalog" not in result.getnames()
        assert result.getmember("wolts/alpha-project").linkname == "alpha/project"
        assert json.load(result.extractfile(backup.MANIFEST_NAME)) == {"source": str(logical), "entries": 3}


def test_merge_places_per_wolt_continuation_at_legacy_location(tmp_path, monkeypatch):
    import hashlib
    import io
    import tarfile
    from pathlib import Path

    from woltspace import backup, native_history, protected_backup

    normal, archive = tmp_path / "normal", tmp_path / "archive"
    principal = "p-" + "a" * 32
    thread = "11223344-5566-7788-99aa-bbccddeeff00"
    relative = f"2026/01/01/rollout-test-{thread}.jsonl"
    current = b"original\ncontinued\n"

    def add(stream, path, data):
        item = tarfile.TarInfo(path)
        item.size = len(data)
        stream.addfile(item, io.BytesIO(data))

    with tarfile.open(normal, "w:gz") as stream:
        add(stream, backup.MANIFEST_NAME, b'{"source":"/physical","entries":0}')
    with tarfile.open(archive, "w:gz") as stream:
        base = f"workspaces/{principal}/w"
        add(stream, f"{base}/.codex/sessions/{relative}", b"original\n")
        add(stream, f"{base}/{native_history.HISTORY}/{thread}/sessions/{relative}", current)
    monkeypatch.setattr(protected_backup, "_native_decrypted", lambda path, _: path.open("rb"))
    merged = io.BytesIO()
    saved = {thread: {"wolt": "alpha", "principal": principal, "location": "wolt", "path": relative,
                      "length": len(b"original\n"), "sha256": hashlib.sha256(b"original\n").hexdigest()}}
    box._write_ordinary(merged, normal, archive, b"identity", {principal: "alpha"},
                               Path("/home/operator/.woltspace/wolts"), {}, saved)
    merged.seek(0)
    with tarfile.open(fileobj=merged, mode="r:gz") as result:
        assert result.getnames() == [f"wolts/alpha/.codex/sessions/{relative}", backup.MANIFEST_NAME]
        assert result.extractfile(result.getmembers()[0]).read() == current


def test_fresh_pair_replaces_pre_intent_capture_and_retry_reuses_it(tmp_path, monkeypatch):
    import hashlib

    from woltspace import backup, native_migration, protected_backup

    work = tmp_path / "pairs"
    work.mkdir()
    store = tmp_path / "store"
    store.mkdir()
    principal = "p-" + "a" * 32
    (store / principal).mkdir()
    identity = native_migration.RecoveryIdentity("b" * 32, 1, "before", "c" * 64, "d" * 64, (principal,))
    account = SimpleNamespace(uid=os.getuid(), gid=os.getgid())
    config = SimpleNamespace(node=account, workspaces=store, managed_prefix=tmp_path, data_root=tmp_path)
    monkeypatch.setattr(protected_backup, "ROOT", (account.uid, account.gid))
    monkeypatch.setattr(box, "_select", lambda *_: None)
    revisions = iter((b"stale", b"current"))

    def capture(*_args, **_kwargs):
        content = next(revisions)
        normal = work / backup.archive_name(box.PAIR, encrypted=True)
        archive = work / f"protected-{box.PAIR}.tar.gz.age"
        normal.write_bytes(content)
        archive.write_bytes(content)
        return archive, hashlib.sha256(content).hexdigest()

    monkeypatch.setattr(protected_backup, "_backup_pair_locked", capture)
    first = box._pair(config, work, identity, fresh=True)
    second = box._pair(config, work, identity, fresh=True)
    assert first[2] != second[2] and second[0].read_bytes() == b"current"
    assert box._pair(config, work, identity) == second
    (work / "pair.json").unlink()
    import pytest
    with pytest.raises(FileNotFoundError):
        box._pair(config, work, identity)


def test_home_replays_undo_with_continued_history_and_exports_quarantine(tmp_path, monkeypatch):
    import hashlib
    import io
    import json
    import tarfile
    from contextlib import contextmanager

    from woltspace import backup, native_migration, native_history, protected_backup

    principal = "p-" + "a" * 32
    thread = "11223344-5566-7788-99aa-bbccddeeff00"
    leaf = f"rollout-test-{thread}.jsonl"
    history = f".codex/sessions/{leaf}"
    logical = tmp_path / "wolts"
    incoming = tmp_path / ".woltspace-conversion-fixture"
    data = tmp_path / "data"
    complete = data / box.migration.ORDINARY_STAGE / "complete.json"
    migration_work = tmp_path / "migration"
    work = migration_work / "conversion"
    authority, exports, store = (tmp_path / name for name in ("authority", "exports", "store"))
    receipt = migration_work / "stage" / native_migration.STAGE / "verified.json"
    old_normal = migration_work / "pairs" / backup.archive_name("original", encrypted=True)

    for directory in (migration_work, work, complete.parent, receipt.parent, old_normal.parent, authority, exports, store,
                      logical / "alpha" / ".codex/sessions"):
        directory.mkdir(parents=True, mode=0o700)
    old = b"original\n"
    continued = old + b"continued\n"
    (logical / "alpha" / history).write_bytes(old)
    (logical / "alpha" / ".env").write_bytes(b"predecessor")
    os.chmod(logical / "alpha" / ".env", 0o600)

    def archive(path, entries):
        with tarfile.open(path, "w:gz") as tar:
            for name, value in entries.items():
                item = tarfile.TarInfo(name)
                if value is None:
                    item.type, item.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(item)
                else:
                    item.size, item.mode = len(value), 0o600
                    tar.addfile(item, io.BytesIO(value))

    base = f"workspaces/{principal}/w"
    manifest = {backup.MANIFEST_NAME: b'{"source":"/fixture","entries":0}'}
    old_shared = "wolts/.space/shared-skills/guide.md"
    archive(old_normal, {**manifest, "wolts/.space/shared-skills": None, old_shared: b"predecessor skill"})
    normal = work / backup.archive_name(box.PAIR, encrypted=True)
    private = work / f"protected-{box.PAIR}.tar.gz.age"
    archive(normal, {**manifest, old_shared: b"protected skill"})
    archive(private, {
        f"{base}/.env": b"protected control",
        f"{base}/project/edited": b"ordinary edit",
        f"{base}/{history}": old,
        f"{base}/{native_history.HISTORY}/{thread}/sessions/{leaf}": continued,
    })

    identity = native_migration.RecoveryIdentity(LODGE, 1, "original", box._digest(old_normal), "1" * 64, (principal,))
    rows = [
        {"path": f"{base}/{rel}", "type": "directory", "mode": 0o755}
        for rel in (".codex", ".codex/sessions")
    ] + [
        {"path": f"{base}/{rel}", "type": "file", "mode": mode, "sha256": hashlib.sha256(value).hexdigest()}
        for rel, mode, value in ((".env", 0o600, b"predecessor"), (history, 0o644, old))
    ]
    native_migration._write(receipt, {
        "pair": identity.pair, "normal_sha256": identity.normal_sha256,
        "protected_sha256": identity.protected_sha256, "selection": {"alpha": principal}, "workspaces": rows,
    })
    native_migration._write(complete, {"aliases": {}})
    monkeypatch.setattr(box.migration, "WORK", migration_work)
    monkeypatch.setattr(protected_backup, "ROOT", (os.getuid(), os.getgid()))
    monkeypatch.setattr(protected_backup, "_native_decrypted", lambda path, _: path.open("rb"))

    @contextmanager
    def verified(*_):
        yield normal, {principal: "alpha"}

    def operator(_config, code, *args, stdin=subprocess.DEVNULL, pass_fds=()):
        subprocess.run([sys.executable, "-c", code, *map(str, args)],
                       stdin=stdin, pass_fds=pass_fds, check=True)

    monkeypatch.setattr(box, "_verified_pair", verified)
    monkeypatch.setattr(box, "_operator", operator)
    config = SimpleNamespace(box=False, lodge_id=LODGE, logical_prefix=logical, data_root=data,
                             managed_prefix=data / "active", cover=tmp_path / "operator", workspaces=store)
    saved = {thread: {"wolt": "alpha", "principal": principal, "location": "wolt", "path": leaf,
                      "length": len(old), "sha256": hashlib.sha256(old).hexdigest()}}
    pair = normal, private, box._digest(private)
    def stage():
        controls = box.Controls.load(identity)
        controls.load_shared(identity, b"identity")
        box._stage(config, work, identity, pair, b"identity", incoming, saved, controls)

    stage()
    quarantine = (work / "quarantine.tar").read_bytes()
    stage()
    assert (work / "quarantine.tar").read_bytes() == quarantine
    with tarfile.open(fileobj=io.BytesIO(quarantine)) as tar:
        assert tar.extractfile(f"{principal}/.env").read() == b"protected control"
        assert tar.extractfile("lodge/.space/shared-skills/guide.md").read() == b"protected skill"
    assert json.loads((work / "quarantine.json").read_bytes())[f"{principal}/.env"]["protected"]

    staged = incoming / "wolts"
    retained = logical.with_name("retained")

    def anchor(path):
        info = path.stat()
        return {"anchor": [info.st_dev, info.st_ino]}

    previous, replacement = anchor(logical), anchor(staged)
    logical.rename(retained)
    for _ in range(2):
        box._publish(config, logical, retained, staged, previous, replacement)
        assert (logical / "alpha/.env").read_bytes() == b"predecessor"
        assert (logical / old_shared.removeprefix("wolts/")).read_bytes() == b"predecessor skill"
        assert (logical / "alpha/project/edited").read_bytes() == b"ordinary edit"
        assert (logical / "alpha" / history).read_bytes() == continued
        assert (retained / "alpha" / history).read_bytes() == old

    native_migration._write(work / "incoming.json", {"name": incoming.name})
    native_migration._write(work / "pair.json", {
        "generation": {"lodge": LODGE, "generation": 1, "pair": identity.pair,
                       "normal_sha256": identity.normal_sha256, "protected_sha256": identity.protected_sha256,
                       "migrated": [principal]},
        "normal": box._digest(normal), "protected": pair[2],
    })
    native_migration._write(work / "publication.json", {
        "tree": {"path": str(staged), **replacement},
        "quarantine": {name: box._digest(work / name) for name in ("quarantine.tar", "quarantine.json")},
    })
    monkeypatch.setattr(native_migration, "ROOT_UID", os.getuid())
    monkeypatch.setattr(box.native_service, "ADMISSION", authority)
    monkeypatch.setattr(box.native_service_config, "load", lambda: config)
    monkeypatch.setattr(box.broker_startup, "protected", lambda path: path.resolve(strict=True))
    earlier = native_migration.RecoveryIdentity(LODGE, 0, "original", identity.normal_sha256,
                                                identity.protected_sha256, ())
    destination = exports / "environment"
    with native_migration._host_directory(authority, exclusive=True) as fd:
        native_migration._publish(authority, fd, LODGE + ".json",
                                  native_migration.MigrationRecord(native_migration.CONVERTING, identity, earlier))
    with pytest.raises(ValueError, match="completed generation"):
        box_recovery.export(1, principal, ".env", destination)
    with native_migration._host_directory(authority, exclusive=True) as fd:
        native_migration._publish(authority, fd, LODGE + ".json",
                                  native_migration.MigrationRecord(native_migration.CONVERTED, identity, earlier))
    box_recovery.export(1, principal, ".env", destination)
    assert (destination / ".env").read_bytes() == b"protected control"
    assert (destination / ".env").stat().st_mode & 0o777 == 0o600
    assert (logical / "alpha/.env").read_bytes() == b"predecessor"
    assert (work / "quarantine.tar").read_bytes() == quarantine
