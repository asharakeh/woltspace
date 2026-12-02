"""Local checks for the hosted Box fixture transport and gate ordering."""

import json
import os
import re
import runpy
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

FIXTURE = Path(__file__).with_name("box-migration-fixture")
IMAGE = "sha256:" + "a" * 64
NAME = "box-migration-12345678"


def test_same_stage_directories_become_protected_binds(tmp_path, monkeypatch):
    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    calls = []

    def docker(argv, **options):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"")

    monkeypatch.setattr(subprocess, "run", docker)
    host["offline"](tmp_path, IMAGE, "migrate").check_returncode()
    host["protected"](tmp_path, IMAGE, NAME + "-protected")
    offline, protected = calls
    assert offline[-2:] == [IMAGE, "migrate"]
    assert f"type=bind,src={tmp_path}/rootfs,dst=/stage" in offline
    assert f"type=bind,src={tmp_path}/authority,dst=/stage/etc/woltspace/migration" in offline
    assert f"type=bind,src={tmp_path}/predecessor,dst=/stage/retained" in offline
    assert sum("type=bind" in arg for arg in offline) == 3
    assert protected[-1] == IMAGE
    assert "--entrypoint" not in protected
    assert protected[protected.index("--sysctl") + 1] == "net.ipv4.ip_unprivileged_port_start=1024"
    assert "--sysctl" not in offline
    for directory in ("/workspace/wolts", "/etc/woltspace", "/var/lib/woltspace-workspaces",
                      "/var/lib/woltspace-secrets", "/var/lib/woltspace-private-folders", "/home/node/.claude"):
        assert f"type=bind,src={tmp_path}/rootfs{directory},dst={directory}" in protected
    assert f"type=bind,src={tmp_path}/authority,dst=/etc/woltspace/migration" in protected
    assert f"type=bind,src={tmp_path}/rootfs/workspace/shared,dst=/workspace/shared,readonly" in protected
    for argv in calls:
        assert argv[argv.index("--network") + 1] == "none"
        assert "--pid" not in argv and "--privileged" not in argv


@pytest.mark.parametrize("exit_code", [75, 1])
def test_conversion_retries_and_switches_under_one_stopped_lease(tmp_path, monkeypatch, exit_code):
    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    events = []
    current = tmp_path / "custody/current.json"
    record = {"state": "protected", "name": NAME, "image": IMAGE}
    binds = {}
    for kind in ("wolts", "claude"):
        internal = Path("/successor", ".box-" + "a" * 32, "incoming", kind)
        mounted = tmp_path / "rootfs" / internal.relative_to("/")
        mounted.mkdir(parents=True)
        info = mounted.stat()
        binds[kind] = {"path": str(internal), "anchor": [info.st_dev, info.st_ino]}

    @contextmanager
    def lease(path, *, exclusive):
        assert path == current and exclusive
        events.append("lock")
        try:
            yield
        finally:
            events.append("unlock")

    def stopped(name):
        events.append(name)
        return True

    def offline(root, image, action):
        assert root == tmp_path and image == IMAGE
        events.append(action)
        if action == "interrupt":
            return subprocess.CompletedProcess([], exit_code, b"")
        return subprocess.CompletedProcess([], 0, json.dumps(binds).encode())

    def publish(path, proposed, root, verify_stopped):
        events.append("switch")
        assert path == current and root == tmp_path and verify_stopped is stopped
        command = host["GATE"]["command"](proposed)
        for kind, destination in (("wolts", "/workspace/wolts"), ("claude", "/home/node/.claude")):
            internal = Path(binds[kind]["path"])
            source = tmp_path / "rootfs" / internal.relative_to("/")
            assert f"type=bind,src={source},dst={destination}" in command

    gate = host["GATE"]
    gate.update(launch_lease=lease, _read=lambda _: record, _stopped=stopped, switch_locked=publish)
    scope = host["finish"].__globals__
    monkeypatch.setitem(scope, "offline", offline)
    monkeypatch.setitem(scope, "histories", lambda _, *, require_generated: {"fixture": require_generated})
    monkeypatch.setitem(scope, "quarantined", lambda _: None)
    prefix = ["lock", NAME + "-protected", NAME, "interrupt"]
    if exit_code == 75:
        assert host["finish"](tmp_path, IMAGE, NAME + "-protected") == {"fixture": True}
        assert events == [*prefix, "convert", "switch", "unlock"]
        # A split successor cannot be published even if both paths look valid.
        binds["claude"]["path"] = binds["claude"]["path"].replace("a" * 32, "b" * 32)
        with pytest.raises(ValueError, match="share publication"):
            host["successor"](tmp_path, record, binds)
    else:
        with pytest.raises(ValueError, match="did not stop"):
            host["finish"](tmp_path, IMAGE, NAME + "-protected")
        assert events == [*prefix, "unlock"]


def test_offline_wrapper_mounts_private_proc_then_chroots(tmp_path):
    def fake(command):
        script = tmp_path / command
        script.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*"\n')
        script.chmod(0o700)

    fake("mount")
    fake("chroot")
    args = ["/bin/sh", str(FIXTURE / "offline.sh")]
    env = {"PATH": str(tmp_path)}
    process = subprocess.run([*args, "migrate"], env=env, capture_output=True, text=True, check=True)
    assert process.stdout.splitlines() == [
        "mount --make-rprivate /",
        "mount -t proc -o nosuid,nodev,noexec proc /stage/proc",
        "mount --bind /dev /stage/dev",
        "chroot /stage /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 "
        "/usr/local/bin/woltspace-python -IB /usr/local/lib/woltspace-stock-fixture/driver.py migrate",
    ]
    invalid = subprocess.run([*args, "unknown"], env=env, capture_output=True)
    assert invalid.returncode == 1 and not invalid.stdout

    (tmp_path / "chroot").write_text("#!/bin/sh\nexit 75\n")
    interrupted = subprocess.run([*args, "interrupt"], env=env, capture_output=True)
    assert interrupted.returncode == 75 and not interrupted.stderr
    unintended = subprocess.run([*args, "convert"], env=env, capture_output=True)
    assert unintended.returncode == 75
    assert unintended.stderr == b"::error::broker-smoke phase=box-offline-chroot line=1\n"

    (tmp_path / "mount").write_text('#!/bin/sh\n[ "$1" != "-t" ] || exit 19\n')
    failed = subprocess.run([*args, "migrate"], env=env, capture_output=True)
    assert failed.returncode == 19
    assert failed.stderr == b"::error::broker-smoke phase=box-offline-mount-proc line=1\n"


def test_history_readback_requires_the_exact_prefix_and_both_continued_turns(tmp_path):
    import hashlib

    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    authority = tmp_path / "authority"
    authority.mkdir()
    rows = {}
    expected, threads = {}, {}
    for engine, layout, marker in (("codex", "sessions", b"fixture-p-fixture-resume"),
                                   ("claude", "projects", b"synthetic_claude_reply_suffix")):
        thread = f"thread-{engine}"
        member = f"project/{thread}.jsonl"
        prefix = b"synthetic original message\n"
        base = tmp_path / "rootfs/var/lib/woltspace-workspaces/p-fixture/w/.woltspace-migration-history"
        path = base / thread / layout / member
        path.parent.mkdir(parents=True)
        data = prefix + marker + b"\n"
        path.write_bytes(data)
        rows[thread] = {"engine": engine, "wolt": "alpha", "location": "home", "cwd": "/workspace/wolts/alpha/project",
                        "path": member, "principal": "p-fixture", "length": len(prefix),
                        "sha256": hashlib.sha256(prefix).hexdigest()}
        expected[engine] = {"thread": thread, "path": member, "sha256": hashlib.sha256(data).hexdigest()}
        threads[thread] = {**expected[engine], "engine": engine, "wolt": "alpha", "location": "home", "size": len(data)}
    (authority / f'{host["LODGE"]}-history.json').write_text(json.dumps({"conversations": rows}))
    assert host["histories"](tmp_path) == {**expected, "threads": threads}
    with pytest.raises(ValueError, match="did not extend"):
        host["histories"](tmp_path, require_generated=True)

    # A generated, unresumed history must come back unchanged; a generated lodge needs its two resumes.
    store = tmp_path / "rootfs/var/lib/woltspace-workspaces"
    generated = store / "p-gen/w/.woltspace-migration-history/thread-gen/sessions/project/x.jsonl"
    generated.parent.mkdir(parents=True)
    generated.write_bytes(prefix)
    rows["thread-gen"] = {**rows["thread-codex"], "wolt": "gen-03-otter", "principal": "p-gen", "location": "wolt",
                          "cwd": "/workspace/wolts/gen-03-otter/project", "path": "project/x.jsonl"}
    (authority / f'{host["LODGE"]}-history.json').write_text(json.dumps({"conversations": rows}))
    with pytest.raises(ValueError, match="did not extend"):
        host["histories"](tmp_path)  # gen-codex and gen-claude were not resumed
    generated.write_bytes(prefix + b"changed")
    with pytest.raises(ValueError, match="unresumed saved history changed"):
        host["histories"](tmp_path)
    del rows["thread-gen"]
    (authority / f'{host["LODGE"]}-history.json').write_text(json.dumps({"conversations": rows}))
    path.write_bytes(prefix)
    with pytest.raises(ValueError, match="did not extend"):
        host["histories"](tmp_path)
    path.write_bytes(b"X" + prefix[1:] + marker)
    with pytest.raises(ValueError, match="did not extend"):
        host["histories"](tmp_path)


def test_hosted_gate_reports_a_fixed_phase_and_line_for_build_failure(tmp_path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for name, body in (
        ("id", "echo runner"),
        ("git", "echo exact-head"),
        ("bash", "exit 17"),
    ):
        executable = fake_bin / name
        executable.write_text("#!/bin/sh\n" + body + "\n")
        executable.chmod(0o700)

    command = ["/bin/bash", str(FIXTURE / "hosted-gate.sh"), "exact-head", str(tmp_path), "combined"]
    result = subprocess.run(command, env={"PATH": f"{fake_bin}:/usr/bin:/bin", "GITHUB_ACTIONS": "true"},
                            capture_output=True, text=True)
    assert result.returncode == 17
    annotation = re.fullmatch(r"::error::broker-smoke phase=box-build-old line=([0-9]{1,6})\n", result.stderr)
    assert annotation
    line = int(annotation[1])
    assert (FIXTURE / "hosted-gate.sh").read_text().splitlines()[line - 1] == 'bash "$helper/build-old.sh" "$build"'
    assert list(tmp_path.iterdir()) == [fake_bin]


@pytest.mark.parametrize("placeholder", [False, True])
def test_claude_copy_replaces_only_the_exported_placeholder(tmp_path, placeholder):
    original = tmp_path / "predecessor"
    stage = tmp_path / "rootfs"
    (original / "claude").mkdir(parents=True)
    source = original / "claude/fixture.txt"
    source.write_bytes(b"predecessor")
    bind = stage / "home/node/.claude"
    bind.parent.mkdir(parents=True)
    if placeholder:
        bind.mkdir()
        (bind / "image-default").write_bytes(b"image")
    shell = (FIXTURE / "hosted-gate.sh").read_text()
    copy = shell.split("    phase=box-copy-claude\n", 1)[1].split("    protected_name=", 1)[0]
    prefix = 'set -eu\nrun() { "$@"; }\nfixture=$1 stage=$2 original=$3\n'
    subprocess.run(["/bin/bash", "-c", prefix + copy, "copy", tmp_path, stage, original], check=True)
    assert (bind / "fixture.txt").read_bytes() == source.read_bytes() == b"predecessor"
    assert (bind / "fixture.txt").stat().st_ino != source.stat().st_ino
    assert not (bind / "image-default").exists()
    saved = tmp_path / "claude-exported/image-default"
    if placeholder:
        assert saved.read_bytes() == b"image"
    else:
        assert not saved.parent.exists()


def test_migration_diagnostic_reports_innermost_boundary_and_restores_functions(monkeypatch, capsys):
    from woltspace import native_history, native_migration

    driver = runpy.run_path(str(FIXTURE / "driver.py"))

    def fail(*_args):
        raise ValueError("fixture failure")

    def begin(*_args):
        native_history.capture(None)

    monkeypatch.setattr(native_history, "capture", fail)
    monkeypatch.setattr(native_migration, "_begin", begin)
    monkeypatch.setattr(native_migration, "migrate", lambda *_: native_migration._begin(None))
    with pytest.raises(SystemExit) as failure:
        driver["migrate_traced"]("fixture-recipient")
    assert failure.value.code == 1
    assert capsys.readouterr().err == "::error::broker-smoke phase=box-migrate-history-capture line=1\n"
    assert native_migration._begin is begin
    assert native_history.capture is fail


@pytest.mark.parametrize("failing, expected", [
    ("custody", "box-convert-custody"),
    ("inside", "box-convert-measure"),
    ("enter", "box-convert-admission"),
    ("none", "box-convert-entry"),
])
def test_conversion_diagnostic_reports_innermost_boundary_and_restores_functions(
        monkeypatch, capsys, failing, expected):
    from contextlib import contextmanager

    from woltspace import native_conversion, native_migration

    driver = runpy.run_path(str(FIXTURE / "driver.py"))

    def custody(*_args, **_kwargs):
        if failing == "custody":
            raise ValueError("fixture detail")

    def measure(*_args, **_kwargs):
        raise ValueError("fixture detail")

    @contextmanager
    def admission(*_args, **_kwargs):
        if failing == "enter":
            raise ValueError("fixture detail")
        native_conversion._check_protected_custody(None, None, None)
        yield "status"

    def convert(*_args, **_kwargs):
        if failing == "none":
            raise ValueError("fixture detail")
        with native_migration.ordinary_conversion(None, None, None, None, None, wolts_dir=None,
                                                  authorize=None, finish=None):
            native_conversion._measure(None, None, None, None)

    monkeypatch.setattr(native_conversion, "_check_protected_custody", custody)
    monkeypatch.setattr(native_conversion, "_measure", measure)
    monkeypatch.setattr(native_migration, "ordinary_conversion", admission)
    monkeypatch.setattr(native_conversion, "convert_box", convert)
    with pytest.raises(SystemExit) as failure:
        driver["convert_traced"]("fixture-recipient")
    assert failure.value.code == 1
    assert capsys.readouterr().err == f"::error::broker-smoke phase={expected} line=1\n"
    assert native_conversion._check_protected_custody is custody
    assert native_migration.ordinary_conversion is admission


@pytest.mark.parametrize(("failure_at", "error", "stage"), [
    ("ordinary", OSError("private archive detail"), "box-pair-ordinary"),
    ("ordinary", subprocess.CalledProcessError(1, ["private argv"], stderr=b"private stderr"),
     "box-pair-ordinary-child"),
    ("workspaces", ValueError("workspace crosses a mount"), "box-pair-work-mount"),
    ("workspaces", ValueError("workspace mount identity is unavailable"), "box-pair-work-mount-id"),
    ("workspaces", ValueError("unsupported workspace owner or mode"), "box-pair-work-owner-mode"),
    ("workspaces", ValueError("workspace has unsupported extended attributes"), "box-pair-work-xattr"),
    ("workspaces", ValueError("workspace has an unsupported file type or link count"), "box-pair-work-file-link"),
    ("workspaces", ValueError("workspace inode changed or has unsupported extended attributes"),
     "box-pair-work-inode-xattr"),
    ("workspaces", ValueError("workspace changed during archive"), "box-pair-work-inode"),
    ("workspaces", ValueError("workspace crosses a mount: private path"), "box-pair-workspaces"),
    ("workspaces", OSError("workspace crosses a mount"), "box-pair-workspaces"),
    ("protected", ValueError("workspace crosses a mount"), "box-pair-protected"),
    ("write", ValueError("private fixture detail"), "box-pair-receipt"),
    ("read", ValueError("private fixture detail"), "box-pair-receipt"),
    ("digest", ValueError("private fixture detail"), "box-pair-receipt"),
])
def test_conversion_trace_reports_inner_pair_failures(failure_at, error, stage, monkeypatch, capsys):
    from woltspace import (
        native_conversion,
        native_migration,
        protected_backup,
    )

    driver = runpy.run_path(str(FIXTURE / "driver.py"))

    def fail_at(phase):
        if phase == failure_at:
            raise error

    def protected_capture(*_args):
        protected_backup._native_node_backup(None, None, None, None)
        protected_backup._write_workspace_members(None, None, None)
        fail_at("protected")

    def pair(*_args):
        protected_backup._backup_pair_locked(None, None, None, None, None, None)
        native_migration._write(None, None)
        native_migration._read(None)
        native_conversion._digest(None)

    monkeypatch.setattr(protected_backup, "_native_node_backup", lambda *_: fail_at("ordinary"))
    monkeypatch.setattr(protected_backup, "_write_workspace_members", lambda *_: fail_at("workspaces"))
    monkeypatch.setattr(protected_backup, "_backup_pair_locked", protected_capture)
    monkeypatch.setattr(native_migration, "_read", lambda *_: fail_at("read"))
    monkeypatch.setattr(native_migration, "_write", lambda *_: fail_at("write"))
    monkeypatch.setattr(native_conversion, "_digest", lambda *_: fail_at("digest"))
    monkeypatch.setattr(native_conversion, "_pair", pair)
    monkeypatch.setattr(native_conversion, "convert_box", lambda *_, **_kwargs: native_conversion._pair(None, None, None))
    with pytest.raises(SystemExit) as failure:
        driver["convert_traced"]("fixture-recipient")
    assert failure.value.code == 1
    assert capsys.readouterr().err == f"::error::broker-smoke phase={stage} line=1\n"


@pytest.mark.parametrize("receipt, expected", [
    (b"write\n", "write"),
    (b"unrecognized fixture text\n", "receipt-invalid"),
    (b"", "receipt-invalid"),
    (None, "control-unavailable"),
    (None, "receipt-missing"),
    (None, "binding-unavailable"),
])
def test_box_tool_report_uses_only_allowlisted_codex_state(tmp_path, monkeypatch, capsys, receipt, expected):
    from types import SimpleNamespace

    from woltspace import native_history, native_service_config, protected_launcher

    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    report = driver["report_codex_tool_phase"]
    principal = "p-" + "a" * 32
    codex, claude = "11223344-5566-7788-99aa-bbccddeeff00", "11223344-5566-7788-99aa-bbccddeeff01"
    monkeypatch.setattr(report.__globals__["os"], "geteuid", lambda: 0)
    monkeypatch.setitem(report.__globals__, "STOCK", FIXTURE.parent / "ordinary-stock-fixture")
    config = SimpleNamespace(box=True, managed_prefix=driver["WOLTS"])
    monkeypatch.setattr(native_service_config, "load", lambda: config)
    bindings = {claude: {"engine": "claude", "wolt": "alpha", "principal": principal}}
    if expected != "binding-unavailable":
        bindings[codex] = {"engine": "codex", "wolt": "alpha", "principal": principal}
    monkeypatch.setattr(native_history, "bindings", lambda *_: bindings)
    monkeypatch.setattr(protected_launcher, "ENGINE_STATE", tmp_path)
    for thread, value in ((claude, b"reply-complete\n"), (codex, receipt)):
        if value is not None:
            path = tmp_path / principal / thread / "control/tool-phase"
            path.parent.mkdir(parents=True)
            path.write_bytes(value)
    if expected == "receipt-missing":
        (tmp_path / principal / codex / "control").mkdir(parents=True)
    control = tmp_path / principal / codex / "control"
    startup = []
    if control.is_dir():
        (control / "supervisor-phase").write_text("forked\n")
        (control / "child-phase").write_text("synthetic detail\n")
        startup = ["supervisor-forked", "child-receipt-invalid", "rpc-receipt-missing"]
    report()
    assert capsys.readouterr().err.splitlines() == [
        f"::error::broker-smoke phase=box-{phase} line=1" for phase in [*startup, f"tool-{expected}"]
    ]


@pytest.mark.parametrize("name", ["codex", "claude"])
def test_box_engine_turn_reports_last_successful_boundary(monkeypatch, capsys, name):
    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    run = driver["engine_turn"]

    def fail(engine, progress):
        assert engine == name
        progress("open")
        progress("epoch")
        raise OSError("fixture failure")

    monkeypatch.setitem(run.__globals__, "turn", fail)
    assert run(name) == 1
    assert capsys.readouterr().err == "::error::broker-smoke phase=box-launch-epoch line=1\n"


def test_retained_predecessor_is_searchable_only_by_the_enrolled_node_group():
    shell = (FIXTURE / "hosted-gate.sh").read_text()
    assert 'run install -d -m 0700 "$custody"\n' in shell
    assert ('run install -d -m 0700 -o 0 -g 0 "$original"\n'
            'run python3 -IB "$helper/retained-parent.py" "$original" 1000\n') in shell
    assert '"$custody" "$original"' not in shell.split("phase=box-predecessor-data", 1)[1].split("record()", 1)[0]


def test_box_fixture_files_get_explicit_modes_despite_git_archive_umask():
    # hosted-gate builds from `git archive`, whose default tar.umask leaves entries 0664.
    copies = [line for line in (FIXTURE / "Dockerfile").read_text().splitlines() if line.startswith("COPY ")]
    stock = [line for line in copies if " /usr/local/lib/woltspace-stock-fixture/" in line]
    assert len(stock) == 3
    for line in stock:
        mode = re.match(r"COPY --chmod=(0[0-7]{3}) ", line)
        assert mode is not None and int(mode[1], 8) & 0o022 == 0


def test_box_claude_probe_phases_fit_the_pinned_annotation_reader():
    import inspect

    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    phases = re.findall(r'phase = "([^"]+)"', inspect.getsource(driver["report_claude_phase"]))
    assert "static-ok" in phases and len(phases) == 11
    reader = re.compile(r"[a-z][a-z0-9-]{0,31}")
    assert all(reader.fullmatch(f"box-claude-{phase}") for phase in phases)
    convert = {stage for *_, stage in driver["CONVERT_BOUNDARIES"] if stage is not None}
    assert len(convert) == 15 and "box-convert-node-access" in convert
    convert.update(driver["WORKSPACE_CAPTURE_PHASES"].values())
    convert.update(("box-convert-entry", "box-convert-not-interrupted", driver["ORDINARY_CHILD_PHASE"]))
    assert all(reader.fullmatch(stage) for stage in convert)
    stages = re.findall(r'progress\("([^"]+)"\)', inspect.getsource(driver["turn"]))
    assert len(stages) == 8
    assert all(reader.fullmatch(f"box-launch-{stage}") for stage in ("none", *stages))


def test_box_claude_probe_reports_first_failed_precondition(monkeypatch, capsys):
    from types import SimpleNamespace

    from woltspace import native_service_config, protected_launcher

    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    report = driver["report_claude_phase"]
    monkeypatch.setattr(driver["os"], "geteuid", lambda: 0)

    def unreadable():
        raise OSError("fixture detail")

    monkeypatch.setattr(native_service_config, "load", unreadable)
    report()
    monkeypatch.setattr(native_service_config, "load",
                        lambda: SimpleNamespace(box=True, communal_read_only=True))
    monkeypatch.setattr(protected_launcher, "stock_profile", lambda: b"other\n")
    report()
    monkeypatch.setattr(native_service_config, "load",
                        lambda: SimpleNamespace(box=True, communal_read_only=False))
    report()
    # Matching bytes are not enough: production resume_command() must also accept the binary.
    from woltspace import native_history, protected_claude

    monkeypatch.setattr(native_service_config, "load",
                        lambda: SimpleNamespace(box=True, communal_read_only=True))
    monkeypatch.setattr(protected_launcher, "stock_profile", lambda: b"stock-fixture\n")
    monkeypatch.setattr(native_history, "bindings",
                        lambda *_: {"thread": {"engine": "claude", "wolt": "alpha", "principal": "p"}})
    monkeypatch.setattr(protected_launcher, "valid_identity", lambda *_: True)
    monkeypatch.setattr(native_history, "lookup", lambda *_, **__: Path("history"))
    refused = []

    def refuse(executable, conversation):
        refused.append((executable, conversation))
        raise ValueError("protected Claude resume refused")

    monkeypatch.setattr(protected_claude, "resume_command", refuse)
    report()
    assert refused == [(protected_launcher.STOCK / "claude", "thread")]
    assert capsys.readouterr().err.splitlines() == [
        f"::error::broker-smoke phase=box-claude-{phase} line=1"
        for phase in ("config", "stock-profile", "host", "binary")
    ]


def test_protected_edit_commands_avoid_a_forced_rm():
    # Codex 0.172 flags rm with a force option as dangerous; under approval_policy "never"
    # its orchestrator rejects the call (reported as CreateProcess), so the edit never runs.
    home = (FIXTURE.parent / "native-service-fixture/hosted.sh").read_text()
    box = (FIXTURE / "Dockerfile").read_text()
    for text in (home, box):
        resume = text.split('COMMANDS["resume"] = (', 1)[1].split(")\n", 1)[0]
        assert "rm -- remove-me" in resume
        assert not re.search(r"\brm\b[^;&|]*\s(-[a-zA-Z]*f|--force)\b", resume)


def test_home_edit_command_passes_twice_in_the_same_project(tmp_path):
    # Home resumes the protected turn twice in one project; the second run must not fail
    # because the first already removed remove-me, and absence is still required.
    import ast

    shell = (FIXTURE.parent / "native-service-fixture/hosted.sh").read_text()
    source = shell.split('COMMANDS["resume"] = (', 1)[1].split(")\n", 1)[0]
    command = "".join(ast.literal_eval("(" + source + ",)"))
    command = command.replace("/home/runner/.woltspace/wolts/alpha/project", str(tmp_path.resolve()))
    (tmp_path / "remove-me").write_bytes(b"seed")
    for _ in range(2):
        result = subprocess.run(["/bin/bash", "-c", command], cwd=tmp_path, capture_output=True, text=True, check=False)
        assert result.returncode == 0 and result.stdout.splitlines()[-1] == "home-resume-edit-ok"
        assert not os.path.lexists(tmp_path / "remove-me")
        assert (tmp_path / "continued").read_bytes() == b"protected edit\n"
    (tmp_path / "remove-me").symlink_to("missing")
    result = subprocess.run(["/bin/bash", "-c", command], cwd=tmp_path, capture_output=True, text=True, check=False)
    assert result.returncode == 0 and not os.path.lexists(tmp_path / "remove-me")


def test_retained_parent_host_step_grants_search_only(tmp_path, monkeypatch):
    grant = runpy.run_path(str(FIXTURE / "retained-parent.py"))["grant"]
    owner, gid = os.getuid(), os.getgid()
    parent = tmp_path / "predecessor"
    parent.mkdir(mode=0o777)
    parent.chmod(0o777)
    grant(parent, gid, owner=owner)
    info = parent.lstat()
    assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (owner, gid, 0o710)
    hosted = (FIXTURE / "hosted-gate.sh").read_text()
    assert 'run python3 -IB "$helper/retained-parent.py" "$original" 1000' in hosted
    assert "-m 0710" not in hosted

    link = tmp_path / "link"
    link.symlink_to(parent)
    for refused, match in ((link, "real directory"), (tmp_path / "file", "real directory"),
                           (Path("relative"), "absolute"), (tmp_path / "x/../predecessor", "normalized")):
        if refused.name == "file":
            refused.write_text("not a directory")
        with pytest.raises((ValueError, OSError), match=match):
            grant(refused, gid, owner=owner)
    with pytest.raises(ValueError, match="owned by root"):
        grant(parent, gid, owner=owner + 1)
    order, fchown = [], os.fchown

    def recorded_fchown(fd, uid, group):
        order.append(stat.S_IMODE(os.fstat(fd).st_mode))
        fchown(fd, uid, group)

    monkeypatch.setattr(os, "fchown", recorded_fchown)
    parent.chmod(0o750)
    grant(parent, gid, owner=owner)
    assert order == [0o700]  # the group changes only while the parent is closed to everyone but root

    def failed_fchown(*_):
        raise PermissionError("synthetic chown failure")

    monkeypatch.setattr(os, "fchown", failed_fchown)
    parent.chmod(0o700)
    with pytest.raises(ValueError, match="group step failed"):
        grant(parent, gid, owner=owner)
    assert stat.S_IMODE(parent.lstat().st_mode) == 0o700  # no search was opened to the previous group

    monkeypatch.setattr(os, "fchown", recorded_fchown)
    monkeypatch.setattr(os, "fchmod", lambda *_: None)
    parent.chmod(0o750)
    order.clear()
    with pytest.raises(ValueError, match="mode step did not verify"):
        grant(parent, gid, owner=owner)  # a mode that stayed wider is refused before the group changes
    assert order == []


def generated_lodge():
    return runpy.run_path(str(FIXTURE / "generate_lodge.py"))


def test_generated_lodge_is_reproducible_and_box_shaped():
    gen = generated_lodge()
    lodge = gen["plan"]()
    assert lodge == gen["plan"]() and lodge != gen["plan"](seed=gen["SEED"] + 1)
    assert len(lodge["wolts_order"]) == gen["COUNT"] == 12 and len(gen["plan"](count=5)["wolts_order"]) == 5
    assert set(gen["CHOSEN"].values()) <= set(lodge["wolts_order"])
    kinds = {entry[0] for entry in lodge["wolts"].values()}
    modes = {entry[1] for entry in lodge["wolts"].values() if entry[0] == "file"}
    engines = {json.loads(entry[2])["harness"] for path, entry in lodge["wolts"].items() if path.endswith("/wolt.json")}
    assert kinds == {"file", "dir", "link"} and {0o600, 0o644, 0o755} <= modes and engines == {"codex", "claude", "none"}
    assert {row["status"] for row in lodge["sessions"]} == {"stopped", "orphaned"}
    assert any(row["thread"] for row in lodge["sessions"]) and lodge["claude"] and lodge["inbox"]
    assert any(" " in path or not path.isascii() for path in lodge["wolts"])
    assert any(path.endswith("/.agents/skills") for path in lodge["wolts"])


def test_generated_lodge_readback_catches_every_unintended_change(tmp_path):
    gen = generated_lodge()
    lodge = gen["plan"]()
    trees = []
    for name in ("a", "b"):
        roots = {"wolts": tmp_path / name / "wolts", "claude": tmp_path / name / "claude"}
        for root in roots.values():
            root.mkdir(parents=True)
        gen["materialize"](lodge, roots)
        trees.append(roots)
    first = gen["snapshot"](lodge, trees[0], edits={})
    assert first == gen["snapshot"](lodge, trees[1], edits={}) == gen["expected"](lodge, edits={})

    roots = trees[0]
    assert gen["snapshot"](lodge, roots) != gen["expected"](lodge)  # the intended edits are not there yet
    project = roots["wolts"] / "gen-codex/project"
    (project / "continued").write_bytes(b"protected edit\n")
    (project / "continued").chmod(0o644)
    (project / "remove-me").unlink()
    claude_edit = roots["wolts"] / "gen-claude/project/claude-continued"
    second = claude_edit.with_name("claude-resumed")
    assert claude_edit.read_bytes() == second.read_bytes() == b"claude seed\n"
    claude_edit.write_bytes(b"claude edit\n")
    assert gen["snapshot"](lodge, roots) != gen["expected"](lodge)  # both edits are required
    second.write_bytes(b"claude edit\n")
    assert gen["snapshot"](lodge, roots) == gen["expected"](lodge)

    leaf = next(path for path in lodge["wolts"] if path.endswith("leaf.bin"))
    history = next(path for path in lodge["claude"] if path.endswith(".jsonl"))
    changes = (
        lambda roots: (roots["wolts"] / leaf).write_bytes(b"x"),
        lambda roots: (roots["wolts"] / leaf).chmod(0o600),
        lambda roots: (roots["wolts"] / "gen-codex/stray").write_text("extra"),
        lambda roots: (roots["wolts"] / "gen-codex/AGENTS.md").unlink(),
        lambda roots: (roots["claude"] / history).write_bytes(b"{}\n"),
    )
    for index, change in enumerate(changes):
        fresh = {"wolts": tmp_path / f"c{index}/wolts", "claude": tmp_path / f"c{index}/claude"}
        for root in fresh.values():
            root.mkdir(parents=True)
        gen["materialize"](lodge, fresh)
        change(fresh)
        assert gen["snapshot"](lodge, fresh, edits={}) != gen["expected"](lodge, edits={})


def test_generated_mismatch_reports_only_manifest_indices_and_a_count():
    gen = generated_lodge()
    lodge = gen["plan"]()
    want = gen["expected"](lodge)
    assert gen["differences"](want, want) == []
    live = {key: dict(value) for key, value in want.items()}
    manifest = [(key, path) for key in ("wolts", "claude") for path in sorted(want[key])]
    live["wolts"].pop(manifest[3][1])
    live["wolts"]["gen-codex/ünïcödé stray"] = ["file", 0o644, "0" * 64]
    lines = gen["differences"](live, want)
    assert lines == ["::error::broker-smoke phase=box-gen-diff-3 line=1",
                     "::error::broker-smoke phase=box-gen-extra-1 line=1"]
    reader = re.compile(r"::error::broker-smoke phase=([a-z][a-z0-9-]{0,31}) line=1")
    assert len(manifest) <= 9999 and all(reader.fullmatch(line) for line in lines)
    for key, path in manifest:
        live[key].pop(path, None)
    assert len(gen["differences"](live, want)) == 6  # five indices and the extra count, bounded


@pytest.fixture
def generated_readback(tmp_path, monkeypatch):
    """A converted-looking tree for readback_generated, built from the plan alone."""
    import hashlib

    lib = str(Path(__file__).parents[1] / "container/lib")
    monkeypatch.syspath_prepend(lib)
    import inbox
    import sessions

    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    gen = generated_lodge()
    lodge = gen["plan"]()
    roots = {"wolts": tmp_path / "wolts", "claude": tmp_path / "claude"}
    for root in roots.values():
        root.mkdir()
    gen["materialize"](lodge, roots)
    for wolt, changes in gen["EDITS"].items():
        for path, data in changes.items():
            target = roots["wolts"] / wolt / path
            if data is None:
                target.unlink()
            else:
                target.write_bytes(data)
                target.chmod(0o644)
    registry, store = sessions.SessionRegistry(roots["wolts"]), inbox.Store(roots["wolts"], inbox.LIMITS)
    threads, resumed = {}, {"gen-codex-main": "11223344-5566-7788-99aa-bbccddeeff09",
                            "gen-claude-main": driver["GENERATED_CLAUDE_THREAD"]}
    gen["register"](lodge, registry, store, resumed)
    for row in lodge["sessions"]:  # conversion's ordinary restore disarms live statuses to stopped
        if row["status"] == "orphaned":
            registry.update(row["name"], wolt=row["wolt"], status="stopped")
    alpha = {"codex": "11223344-5566-7788-99aa-bbccddeeff08", "claude": driver["CLAUDE_THREAD"]}
    for engine, name in driver["NAMES"].items():
        registry.create(name, wolt="alpha", harness=engine, dir=str(driver["CWD"]), prompt="synthetic")
        registry.update(name, wolt="alpha", status="stopped", harness_session_id=alpha[engine])
    (roots["wolts"] / "alpha/wolt").mkdir(parents=True)
    (roots["wolts"] / "alpha/wolt/wolt.json").write_text('{"name":"alpha"}')
    store.admit(*driver["INBOX"])

    def bound(thread, wolt, engine, root, path, data):
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
        (root / path).chmod(0o600)
        threads[thread] = {"thread": thread, "path": path, "sha256": hashlib.sha256(data).hexdigest(),
                           "engine": engine, "wolt": wolt, "location": "home", "size": len(data)}

    codex_home, claude_home = roots["wolts"] / ".codex/sessions", roots["claude"] / "projects"
    bound(alpha["codex"], "alpha", "codex", codex_home, "2026/11/30/rollout-a-alpha.jsonl", b"alpha codex\n")
    bound(alpha["claude"], "alpha", "claude", claude_home, "-alpha/alpha.jsonl", b"alpha claude\n")
    bound(resumed["gen-codex-main"], "gen-codex", "codex", codex_home, "2026/11/30/rollout-g-gen.jsonl", b"gen codex\n")
    area = gen["claude_areas"]({"wolts_order": ["gen-claude"]})[0].removeprefix("projects/")
    bound(resumed["gen-claude-main"], "gen-claude", "claude", claude_home,
          f"{area}/{resumed['gen-claude-main']}.jsonl", b"gen claude\n")
    for row in lodge["sessions"]:
        if row["thread"]:
            key, path = next((key, path) for key in ("wolts", "claude") for path in lodge[key]
                             if path.endswith(f"{row['thread']}.jsonl"))
            layout = "/.codex/sessions/" if row["harness"] == "codex" else "/.claude/projects/"
            home = key == "claude" or path.startswith(".codex/")
            prefix = (".codex/sessions/" if row["harness"] == "codex" else "projects/") if home else row["wolt"] + layout
            threads[row["thread"]] = {
                "thread": row["thread"], "path": path.removeprefix(prefix),
                "sha256": hashlib.sha256(lodge[key][path][2]).hexdigest(), "engine": row["harness"],
                "wolt": row["wolt"], "location": "home" if home else "wolt", "size": len(lodge[key][path][2])}
    check = driver["readback_generated"]
    monkeypatch.setitem(check.__globals__, "WOLTS", roots["wolts"])
    monkeypatch.setitem(check.__globals__, "CLAUDE", roots["claude"])
    def run(*, boot=False):
        with registry._reader() as db:
            check(db, {"threads": threads}, boot=boot)

    # A synthetic bundled worktui skill, so the boot-time derive is the same on every machine.
    from woltspace import container_entrypoint

    home = tmp_path / "node-home"
    (home / "worktui/skills/worktui").mkdir(parents=True)
    (home / "worktui/skills/worktui/SKILL.md").write_text("---\nname: wt\ndescription: worktrees\n---\nUse wt.\n")
    monkeypatch.setattr(container_entrypoint, "HOME", home)
    booted = []

    def boot():
        """The old entrypoint on the live tree: derive worktui into the image's (here a scratch)
        install root, the CLAUDE.md platform section, then the control plane's skill sync."""
        import shutil

        from skills_sync import platform_skills_dir, sync_all_wolt_skills

        from woltspace.layout import installation_root
        from woltspace.platform_docs import sync_claude_md_platform_section

        install = tmp_path / f"image-install-{len(booted)}"
        booted.append(install)
        shutil.copytree(platform_skills_dir(installation_root()), platform_skills_dir(install), symlinks=True)
        container_entrypoint.derive_worktui_skill(install)
        sync_claude_md_platform_section(roots["wolts"], installation_root())
        sync_all_wolt_skills(install, roots["wolts"])

    return SimpleNamespace(check=run, roots=roots, lodge=lodge, registry=registry, store=store,
                           threads=threads, gen=gen, driver=check.__globals__, boot=boot)


def test_generated_readback_has_no_engine_mode_tolerance(generated_readback, capsys):
    """N12 is closed: undo restores predecessor modes, so any engine dir mode change fails."""
    generated_readback.check()
    assert capsys.readouterr().err == ""
    claude = generated_readback.roots["wolts"] / "gen-claude/.claude"
    for mode in (0o700, 0o750, 0o777):
        claude.chmod(mode)
        with pytest.raises(AssertionError):
            generated_readback.check()
    claude.chmod(0o755)
    generated_readback.check()


@pytest.mark.parametrize("change", ["claude-extra", "claude-empty-dir", "claude-dir-link", "area-root-mode",
                                    "area-root-extra", "area-unreadable", "chosen-mode", "chosen-size", "session-extra", "session-harness", "inbox-extra",
                                    "inbox-target", "thread-dropped", "thread-added"])
def test_generated_readback_refuses_each_unseeded_difference(generated_readback, change, monkeypatch):
    case, restore = generated_readback, []
    area = case.roots["claude"] / case.gen["claude_areas"](case.lodge)[2]
    if change == "claude-extra":
        area.mkdir(parents=True, exist_ok=True)
        (area / "stray.jsonl").write_text("{}\n")
    elif change == "claude-empty-dir":
        area.mkdir(parents=True, exist_ok=True)
        (area / "stray-dir").mkdir()
    elif change == "claude-dir-link":
        area.mkdir(parents=True, exist_ok=True)
        (area / "stray-link").symlink_to("..", target_is_directory=True)
    elif change in ("area-root-mode", "area-unreadable"):
        planned = next(path for path in case.lodge["claude"] if path.count("/") == 1
                       and case.lodge["claude"][path] == ("dir", 0o700) and "gen-claude" not in path)
        target = case.roots["claude"] / planned
        if change == "area-root-mode":
            target.chmod(0o750)
            restore.append(target)
        else:  # a scan error inside a planned area, with every mode unchanged
            failing, scandir = str(next(path for path in target.iterdir() if path.is_dir())), os.scandir

            def refuse(path="."):
                if os.fspath(path) == failing:
                    raise PermissionError(13, "synthetic scan error")
                return scandir(path)

            monkeypatch.setattr(os, "scandir", refuse)
    elif change == "area-root-extra":
        unplanned = next(area for area in case.gen["claude_areas"](case.lodge)
                         if area not in case.lodge["claude"])
        (case.roots["claude"] / unplanned).mkdir(mode=0o700)
    elif change in ("chosen-mode", "chosen-size"):
        row = next(row for row in case.threads.values() if row["wolt"] == "gen-claude")
        history = case.roots["claude"] / "projects" / row["path"]
        if change == "chosen-mode":
            history.chmod(0o644)
        else:
            row["size"] += 1
    elif change == "session-extra":
        case.registry.create("gen-ghost", wolt="gen-codex", harness="codex", dir="/x", prompt="x")
    elif change == "session-harness":
        row = next(row for row in case.lodge["sessions"] if not row["harness"])
        case.registry.update(row["name"], wolt=row["wolt"], harness="codex")
    elif change == "inbox-extra":
        case.store.admit("pal", "gen-ghost", "gen-codex", "unplanned")
    elif change == "inbox-target":
        key = case.lodge["inbox"][0][1]
        import sqlite3

        with sqlite3.connect(case.roots["wolts"] / ".space/lodge.db") as db:
            other = db.execute("SELECT mailbox FROM inbox_messages WHERE key != ? LIMIT 1", (key,)).fetchone()[0]
            db.execute("UPDATE inbox_messages SET mailbox = ? WHERE key = ?", (other, key))
    elif change == "thread-dropped":
        case.threads.pop(next(thread for thread in case.threads if case.threads[thread]["wolt"] != "alpha"))
    else:
        case.threads["11223344-5566-7788-99aa-bbccddeeff77"] = dict(next(iter(case.threads.values())))
    try:
        with pytest.raises((AssertionError, KeyError, PermissionError)):
            case.check()
    finally:
        for path in restore:  # let pytest clean an unreadable case
            path.chmod(0o700)


def test_generated_readback_after_boot_expects_exactly_the_boot_rewrites(generated_readback, monkeypatch):
    """The post-boot oracle models the old image's own boot rewrites on a private copy."""
    case = generated_readback
    assert (case.roots["wolts"] / ".space/shared-skills/lodge-fixture/SKILL.md").is_file()  # seeded inventory
    with pytest.raises(AssertionError):
        case.check(boot=True)  # the boot has not run on the live tree yet
    case.boot()
    case.check(boot=True)
    claude_md = case.roots["wolts"] / "gen-02-maple/CLAUDE.md"
    claude_md.write_bytes(claude_md.read_bytes() + b"protected-side leak\n")
    with pytest.raises(AssertionError):
        case.check(boot=True)


def test_pre_boot_readback_runs_from_stdin_source_on_a_read_only_view(generated_readback, monkeypatch):
    """The hosted pre-boot bootstrap: driver and generator executed from their source text, the
    lodge database opened immutable, and nothing written to either bind."""
    import types

    case = generated_readback
    generator = types.ModuleType("generate_lodge")
    exec(compile((FIXTURE / "generate_lodge.py").read_text(), "generate_lodge.py", "exec"), generator.__dict__)  # noqa: S102 - the hosted bootstrap
    monkeypatch.setitem(sys.modules, "generate_lodge", generator)
    driver = types.ModuleType("box_driver")
    exec(compile((FIXTURE / "driver.py").read_text(), "driver.py", "exec"), driver.__dict__)  # noqa: S102 - the hosted bootstrap
    monkeypatch.setattr(driver, "WOLTS", case.roots["wolts"])
    monkeypatch.setattr(driver, "CLAUDE", case.roots["claude"])
    with pytest.raises(AssertionError):  # the raw seed plan: the predecessor's one old-image boot is missing
        driver.readback_before_boot({"threads": case.threads})
    case.boot()  # box-old-start: the old image booted on the predecessor before migration
    before = sorted((path, path.lstat().st_mtime_ns) for root in case.roots.values() for path in root.rglob("*"))
    driver.readback_before_boot({"threads": case.threads})
    after = sorted((path, path.lstat().st_mtime_ns) for root in case.roots.values() for path in root.rglob("*"))
    assert before == after
    case.threads.popitem()
    with pytest.raises((AssertionError, KeyError)):
        driver.readback_before_boot({"threads": case.threads})


@pytest.mark.parametrize("relative", [".claude/settings.json", ".git/hooks/pre-commit"])
def test_pre_boot_readback_refuses_a_leaked_protected_plant(generated_readback, monkeypatch, relative):
    """A protected-side control change that escaped the quarantine fails the pre-boot oracle."""
    case = generated_readback
    case.boot()
    driver = case.driver
    wolt = case.roots["wolts"] / case.lodge["wolts_order"][case.gen["PLANTED_INDEX"]]
    target = wolt / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(case.gen["PLANTED"][relative])
    monkeypatch.setitem(driver, "generator", lambda: SimpleNamespace(**case.gen))
    monkeypatch.setitem(driver, "modules", lambda: None)
    with pytest.raises(AssertionError):
        driver["readback_before_boot"]({"threads": case.threads})


def test_the_plant_step_writes_the_worker_controls_in_the_protected_workspace(tmp_path, monkeypatch):
    from woltspace import native_migration, native_service_config

    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    gen = generated_lodge()
    wolt = gen["plan"]()["wolts_order"][gen["PLANTED_INDEX"]]
    root = tmp_path / "workspaces" / f"p-{wolt}" / "w"
    (root / ".claude").mkdir(parents=True)
    (root / ".claude/settings.json").write_text("{}\n")
    worker = SimpleNamespace(uid=os.getuid(), gid=os.getgid())
    monkeypatch.setattr(native_service_config, "load", lambda: SimpleNamespace(
        workspaces=tmp_path / "workspaces", worker=worker))
    monkeypatch.setattr(native_migration, "_derived", lambda lodge, name: f"p-{name}")
    monkeypatch.setitem(driver["plant_protected_controls"].__globals__, "generator", lambda: SimpleNamespace(**gen))
    driver["plant_protected_controls"]()
    for relative, data in gen["PLANTED"].items():
        assert (root / relative).read_bytes() == data
    assert (root / ".git/hooks/pre-commit").stat().st_mode & 0o777 == 0o755
    assert (root / ".claude/settings.json").stat().st_mode & 0o777 == 0o600
    assert (root / ".git").stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("boot", [False, True])
def test_generated_readback_refuses_an_unseeded_shared_skill(generated_readback, boot):
    """An extra shared skill on the successor must fail even after a boot links it everywhere."""
    case = generated_readback

    boot_now = case.boot

    if boot:
        boot_now()
    case.check(boot=boot)
    extra = case.roots["wolts"] / ".space/shared-skills/lodge-extra"
    extra.mkdir()
    (extra / "SKILL.md").write_text("---\nname: lodge-extra\n---\nNot seeded.\n")
    if boot:
        boot_now()  # the real boot would link and notice it too, so only the seed can refuse it
    with pytest.raises(AssertionError):
        case.check(boot=boot)


def test_old_image_bootstrap_needs_nothing_but_its_stdin_payload(tmp_path):
    """Both old-image readbacks run this exact bootstrap; the image ships no generator."""
    shell = (FIXTURE / "hosted-gate.sh").read_text()
    bootstrap = shell.split("bootstrap='", 1)[1].split("'\n", 1)[0]
    assert shell.count('-IB -c "$bootstrap" readback') == 2  # pre-boot run and post-boot exec
    driver = (
        "import generate_lodge, json, sys\n"
        "def readback_before_boot(expected):\n"
        "    print(json.dumps([generate_lodge.SEED, generate_lodge.COUNT, expected]))\n"
    )
    payload = json.dumps({"driver": driver, "generator": (FIXTURE / "generate_lodge.py").read_text(),
                          "expected": {"threads": {}}})
    result = subprocess.run([sys.executable, "-I", "-c", bootstrap, "readback_before_boot"], input=payload,
                            cwd=tmp_path, env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=True)
    assert json.loads(result.stdout) == [20261130, 12, {"threads": {}}]
    unavailable = subprocess.run([sys.executable, "-I", "-c", "import generate_lodge"], cwd=FIXTURE,
                                 env={"PATH": "/usr/bin:/bin"}, capture_output=True, check=False)
    assert unavailable.returncode != 0  # outside the payload the generator is not importable


def test_fixture_requires_the_protected_engine_edit_in_a_root_only_quarantine(tmp_path, monkeypatch):
    import io
    import tarfile

    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    authority = tmp_path / "authority"
    authority.mkdir()
    (authority / f'{host["LODGE"]}-history.json').write_text(json.dumps({"conversations": {
        "t": {"wolt": "alpha", "principal": "p-a"}}}))
    work = tmp_path / "rootfs/var/lib/woltspace-migration/box-conversion"
    work.mkdir(parents=True, mode=0o700)
    work.chmod(0o700)
    path = work / "quarantine.tar"

    def write(data):
        with tarfile.open(path, "w") as archive:
            member = tarfile.TarInfo("p-a/.claude/protected.txt")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        path.chmod(0o600)

    real_lstat = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda self: SimpleNamespace(
        st_uid=0, st_mode=real_lstat(self).st_mode) if self == path else real_lstat(self))
    monkeypatch.setitem(host["quarantined"].__globals__, "planted_controls", lambda work: None)
    write(b"protected engine setting\n")
    host["quarantined"](tmp_path)
    write(b"something else\n")
    with pytest.raises(ValueError, match="not in the quarantine"):
        host["quarantined"](tmp_path)
    path.chmod(0o644)
    with pytest.raises(ValueError, match="root-only"):
        host["quarantined"](tmp_path)


@pytest.mark.parametrize("change", [None, "wrong-principal", "report", "second-git", "nested-git", "no-git", "bytes", "predecessor", "member", "mode"])
def test_the_hosted_witness_counts_exactly_the_planted_controls(tmp_path, monkeypatch, capsys, change):
    """quarantine.json must count the planted units, hold the planted bytes and match the report."""
    import hashlib
    import io
    import tarfile

    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    planted, owner = host["planted_principal"]()
    if change == "wrong-principal":  # the same plants and archive entries under another principal
        owner = "p-" + "0" * 32
    work = tmp_path / "work"
    work.mkdir(mode=0o700)

    def fact(data):
        return ["file", 0o600, hashlib.sha256(data).hexdigest()]

    evidence: dict[str, dict] = {
        "p-a/.claude": {"predecessor": "absent", "protected": {".claude/protected.txt": fact(b"x\n")}},
        f"{owner}/.claude": {"predecessor": {".claude/settings.json": fact(b"{}\n")},
                        "protected": {".claude/settings.json": fact(planted[".claude/settings.json"])}},
        f"{owner}/.git": {"predecessor": "absent",
                         "protected": {path: fact(data) for path, data in planted.items() if path.startswith(".git/")}},
        f"{owner}/.env": {"predecessor": "absent", "protected": {".env": fact(planted[".env"])}},
        f"{owner}/CLAUDE.md": {"predecessor": {"CLAUDE.md": fact(b"a")}, "protected": {"CLAUDE.md": fact(b"a")}},
        "lodge/.space/shared-skills": {"predecessor": "absent", "protected": "absent"},
    }
    report = {"units": 4, "kinds": {"engine": 2, "git": 1, "root-dot": 1}}
    members = {f"{owner}/{relative}": data for relative, data in planted.items()}
    if change == "report":
        report["kinds"]["engine"] = 1
    elif change == "second-git":
        evidence["p-a/.git"] = {"predecessor": "absent", "protected": {".git/config": fact(b"[core]\n")}}
        report = {"units": 5, "kinds": {"engine": 2, "git": 2, "root-dot": 1}}
    elif change == "nested-git":  # the same wolt, a second repository: still not only the planted unit
        evidence[f"{owner}/sub/.git"] = {"predecessor": "absent", "protected": {"sub/.git/config": fact(b"[core]\n")}}
        report = {"units": 5, "kinds": {"engine": 2, "git": 2, "root-dot": 1}}
    elif change == "no-git":
        del evidence[f"{owner}/.git"]
        report = {"units": 3, "kinds": {"engine": 2, "root-dot": 1}}
    elif change == "bytes":
        evidence[f"{owner}/.claude"]["protected"][".claude/settings.json"] = fact(b"other\n")
    elif change == "predecessor":  # the predecessor already had these bytes: nothing was quarantined
        evidence[f"{owner}/.claude"]["predecessor"] = dict(evidence[f"{owner}/.claude"]["protected"], extra=fact(b"y"))
    elif change == "member":
        members[f"{owner}/.git/hooks/pre-commit"] = b"#!/bin/sh\n"
    (work / "quarantine.json").write_text(json.dumps(evidence))
    (work / "publication.json").write_text(json.dumps({"quarantine_report": report}))
    with tarfile.open(work / "quarantine.tar", "w") as archive:
        for name, data in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    for name in ("quarantine.json", "publication.json"):
        (work / name).chmod(0o644 if change == "mode" and name == "quarantine.json" else 0o600)
    real_lstat = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda self: SimpleNamespace(
        st_uid=0, st_mode=real_lstat(self).st_mode) if self.parent == work else real_lstat(self))
    if change is None:
        host["planted_controls"](work)
        lines = capsys.readouterr().err.splitlines()
        assert lines == [f"::notice::broker-smoke phase=box-quarantine-{kind} line=1"
                         for kind in ("git-1", "engine-2", "root-dot-1", "autoload-0", "shared-0")]
        reader = re.compile(r"::notice::broker-smoke phase=([a-z][a-z0-9-]{0,31}) line=1")
        assert all(reader.fullmatch(line) for line in lines)
    else:
        with pytest.raises(ValueError):
            host["planted_controls"](work)


def test_the_quarantine_counts_fit_the_annotation_reader_at_their_cap(tmp_path, monkeypatch, capsys):
    """Every kind at the capped count stays one closed broker-smoke phase of 32 characters or fewer."""
    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    reader = re.compile(r"::notice::broker-smoke phase=([a-z][a-z0-9-]{0,31}) line=1")
    for kind in host["KINDS"]:
        phase = f"box-quarantine-{kind}-999"
        assert reader.fullmatch(f"::notice::broker-smoke phase={phase} line=1") and len(phase) <= 32
    import hashlib
    import io
    import tarfile

    planted, owner = host["planted_principal"]()
    work = tmp_path / "work"
    work.mkdir(mode=0o700)

    def fact(data):
        return ["file", 0o600, hashlib.sha256(data).hexdigest()]

    evidence = {f"p-{index}/.claude": {"predecessor": "absent", "protected": {".claude/x": fact(b"x")}}
                for index in range(1000)}  # more engine units than the cap
    evidence[f"{owner}/.claude"] = {"predecessor": "absent",
                               "protected": {".claude/settings.json": fact(planted[".claude/settings.json"])}}
    evidence[f"{owner}/.git"] = {"predecessor": "absent",
                                "protected": {path: fact(data) for path, data in planted.items() if path.startswith(".git/")}}
    evidence[f"{owner}/.env"] = {"predecessor": "absent", "protected": {".env": fact(planted[".env"])}}
    (work / "quarantine.json").write_text(json.dumps(evidence))
    (work / "publication.json").write_text(json.dumps({"quarantine_report": {
        "units": 1003, "kinds": {"engine": 1001, "git": 1, "root-dot": 1}}}))
    with tarfile.open(work / "quarantine.tar", "w") as archive:
        for relative, data in planted.items():
            member = tarfile.TarInfo(f"{owner}/{relative}")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    for name in ("quarantine.json", "publication.json"):
        (work / name).chmod(0o600)
    real_lstat = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda self: SimpleNamespace(
        st_uid=0, st_mode=real_lstat(self).st_mode) if self.parent == work else real_lstat(self))
    host["planted_controls"](work)
    lines = capsys.readouterr().err.splitlines()
    assert "::notice::broker-smoke phase=box-quarantine-engine-999 line=1" in lines  # capped, never longer
    phases = [reader.fullmatch(line) for line in lines]
    assert all(match is not None and len(match[1]) <= 32 for match in phases)


def test_the_planted_principal_is_the_migration_derivation_of_the_seeded_wolt():
    from woltspace import native_migration

    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    gen = generated_lodge()
    wolt = gen["plan"]()["wolts_order"][gen["PLANTED_INDEX"]]
    assert host["planted_principal"]() == (gen["PLANTED"], native_migration._derived(host["LODGE"], wolt))
    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    assert driver["LODGE"] == host["LODGE"]  # the plant step derives the same principal


def test_boot_model_derives_the_worktui_skill_like_the_old_entrypoint(generated_readback, monkeypatch, capsys):
    """box-old-start's entrypoint derives worktui into the platform skills before the skill sync,
    so every generated wolt gains that skill's directory and SKILL.md (the hosted extra-24)."""
    from woltspace import container_entrypoint

    case = generated_readback
    case.boot()
    generated = case.lodge["wolts_order"]
    assert all(len(list((case.roots["wolts"] / wolt / ".claude/skills").glob("*worktui*/SKILL.md"))) == 1
               for wolt in generated)
    case.check(boot=True)
    assert capsys.readouterr().err == ""
    monkeypatch.setattr(container_entrypoint, "derive_worktui_skill", lambda root: None)  # the earlier model
    with pytest.raises(AssertionError):
        case.check(boot=True)
    assert capsys.readouterr().err.splitlines() == [
        f"::error::broker-smoke phase=box-gen-extra-{2 * len(generated)} line=1"]


@pytest.mark.parametrize("case", ["good", "first-only", "reversed", "same-reply", "prompt-only"])
def test_generated_claude_history_requires_ordered_distinct_appends(case):
    host = runpy.run_path(str(FIXTURE / "host-transition.py"))
    gen = generated_lodge()
    prompts = tuple("Fixture: " + text for text in gen["CLAUDE_TURNS"])

    def turn(prompt, suffix):
        return [
            {"type": "user", "message": {"content": prompt}},
            {"type": "assistant", "message": {"content": [{"type": "text", "text": "synthetic_claude_reply_" + suffix}]}},
        ]

    first, second = turn(prompts[0], "1" * 16), turn(prompts[1], "2" * 16)
    cases = {"good": first + second, "first-only": first, "reversed": second + first,
             "same-reply": first + turn(prompts[1], "1" * 16), "prompt-only": first + second[:1]}
    suffix = b"".join(json.dumps(row).encode() + b"\n" for row in cases[case])
    if case == "good":
        host["verify_claude_turns"](suffix, prompts)
    else:
        with pytest.raises(ValueError, match="Claude fixture"):
            host["verify_claude_turns"](suffix, prompts)



def test_file_only_turn_report_uses_closed_labels_and_selected_edit(tmp_path, monkeypatch, capsys):
    from woltspace import native_migration, native_service_config, protected_launcher

    driver = runpy.run_path(str(FIXTURE / "driver.py"))
    report = driver["report_file_only_turn"]
    endpoint = runpy.run_path(str(FIXTURE.parent / "ordinary-stock-fixture/claude_endpoint.py"))
    principal = native_migration._derived(driver["LODGE"], "gen-claude")
    project = tmp_path / "workspaces" / principal / "w/project"
    project.mkdir(parents=True)
    control = tmp_path / "engines" / principal / driver["GENERATED_CLAUDE_THREAD"] / "control"
    control.mkdir(parents=True)
    config = SimpleNamespace(box=True, workspaces=tmp_path / "workspaces",
                             worker=SimpleNamespace(uid=project.stat().st_uid))
    monkeypatch.setattr(native_service_config, "load", lambda: config)
    monkeypatch.setattr(protected_launcher, "ENGINE_STATE", tmp_path / "engines")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setitem(report.__globals__, "claude_fixture", lambda: SimpleNamespace(**endpoint))

    (project / "claude-continued").write_bytes(b"claude edit\n")
    receipt = control / "claude-turn-phase"
    receipt.write_text(json.dumps({"request": "accepted", "validation": "allowed", "result": "error", "reply": "rejected", "manifest": None}))

    def labels():
        return [line.removeprefix("::notice::broker-smoke phase=box-claude-").removesuffix(" line=1")
                for line in capsys.readouterr().err.splitlines()]

    report(again=False)
    assert labels() == ["request-accepted", "validation-allowed", "result-error", "reply-rejected", "edit-exact"]
    phase = {"request": "accepted", "validation": "tools", "result": "missing", "reply": "none",
             "manifest": "1013111"}
    receipt.write_text(json.dumps(phase))
    report(again=True)
    assert labels() == ["request-accepted", "tools-1013111", "result-missing", "reply-none", "edit-missing"]
    phase["manifest"] = "private text"
    receipt.write_text(json.dumps(phase))
    report(again=True)
    assert labels() == ["turn-no-receipt", "edit-missing"]
