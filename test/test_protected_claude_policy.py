"""File-only policy tests with synthetic paths and controlled Messages frames."""

import errno
import io
import json
import os
import runpy
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import protected_backup, protected_claude
from woltspace import protected_claude_policy as policy

THREAD = "11223344-5566-7788-99aa-bbccddeeff00"
TOOLS = ("Read", "Edit")


@pytest.mark.parametrize("resume", [False, True])
def test_pilot_flags_pin_exact_file_only_configuration(resume):
    assert policy.launch_flags(THREAD, resume=resume) == [
        "--bare", "--model", policy.MODEL, "--tools", "Read,Edit",
        "--allowedTools", "Read,Edit", "--permission-mode", "dontAsk",
        "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}', "--setting-sources", "",
        "--disable-slash-commands", "--resume" if resume else "--session-id", THREAD,
    ]
    with pytest.raises(ValueError, match="conversation binding"):
        policy.launch_flags("--add-dir", resume=resume)


def test_pilot_environment_ignores_ambient_provider_and_config(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ambient-synthetic")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://invalid.example")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/closed")
    monkeypatch.setenv("HTTPS_PROXY", "https://invalid.example")
    env = policy.launch_environment(tmp_path, 8000)
    assert env["ANTHROPIC_API_KEY"] == "local-fixture"
    assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:8000"
    assert env["HOME"] == str(tmp_path)
    assert "CLAUDE_CONFIG_DIR" not in env
    rollout = tmp_path / "retained" / "fixture-project" / f"{THREAD}.jsonl"
    rollout.parent.mkdir(parents=True)
    rollout.write_bytes(b"synthetic saved turn\n")
    home = Path(env["HOME"])
    protected_claude.bind_history(home, rollout)
    bound = home / ".claude" / "projects" / rollout.parent.name / rollout.name
    assert bound.readlink() == rollout and bound.read_bytes() == b"synthetic saved turn\n"
    assert env["DISABLE_AUTOUPDATER"] == env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] == "1"
    assert "HTTPS_PROXY" not in env


@pytest.mark.parametrize("names", [
    (*TOOLS, "Bash"), (*TOOLS, "Write"), TOOLS[:1], ("Read", "Read"), ("Read", "Glob"),
])
def test_manifest_requires_exact_file_tools(names):
    def payload(tools):
        return json.dumps({"model": policy.MODEL, "stream": True, "tools": [{"name": name} for name in tools]}).encode()

    assert len(policy.validate_request(payload(TOOLS))["tools"]) == 2
    with pytest.raises(ValueError, match="manifest refused"):
        policy.validate_request(payload(names))


def use_tool(name, path, *, identity="toolu_fixture"):
    tool = {"type": "tool_use", "name": name, "id": identity, "input": {}}
    return [
        {"type": "message_start", "message": {"content": []}},
        {"type": "content_block_start", "index": 0, "content_block": tool},
        {"type": "content_block_delta", "index": 0, "delta": {
            "type": "input_json_delta", "partial_json": json.dumps({"file_path": path}),
        }},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_stop"},
    ]


@pytest.fixture
def layout(tmp_path):
    wolt = tmp_path / "wolt"
    project = wolt / "project"
    project.mkdir(parents=True)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    history = wolt / ".history"
    history.touch()
    return wolt, project, scratch, history


def test_denial_is_terminal_per_call_and_distinct_from_provider_failure(layout):
    wolt, project, _, _ = layout
    adapter = policy.FilePolicy(wolt, project)
    forbidden = use_tool("Bash", "notes.txt")
    for events in (forbidden, use_tool("Write", "notes.txt")):
        with pytest.raises(policy.PolicyDenied, match="^policy_denied$") as failure:
            adapter.validate_response(events)
        assert failure.value.call_id == "toolu_fixture"
        assert adapter.denied == {"toolu_fixture"}
    adapter.validate_response(use_tool("Edit", "notes.txt", identity="toolu_allowed"))
    for events in (forbidden[:-1], [{"type": "error", "error": {"type": "overloaded_error"}}]):
        with pytest.raises(ValueError) as failure:
            adapter.validate_response(events)
        assert not isinstance(failure.value, policy.PolicyDenied)


def test_exchange_rejects_extra_tools_before_forwarding_and_denies_before_delivery(layout):
    wolt, project, _, _ = layout
    adapter = policy.FilePolicy(wolt, project)

    def request(names):
        return json.dumps({"model": policy.MODEL, "stream": True, "tools": [{"name": name} for name in names]}).encode()

    def fixture_response(events):
        return b"".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode() for event in events)

    calls = []

    def provider(body):
        calls.append(body)
        return 200, fixture_response(use_tool("Edit", ".mcp.json"))

    with pytest.raises(ValueError, match="manifest refused"):
        adapter.exchange(request((*TOOLS, "Bash")), provider)
    assert not calls
    with pytest.raises(policy.PolicyDenied):
        adapter.exchange(request(TOOLS), provider)
    assert calls == [request(TOOLS)]
    for code in (429, 500):
        with pytest.raises(ValueError, match="provider request failed") as error:
            adapter.exchange(request(TOOLS), lambda _, code=code: (code, b""))
        assert not isinstance(error.value, policy.PolicyDenied)
    allowed = fixture_response(use_tool("Edit", "notes.txt", identity="toolu_edit"))
    assert adapter.exchange(request(TOOLS), lambda _: (200, allowed)) == allowed
    with pytest.raises(ValueError, match="incomplete"):
        adapter.exchange(request(TOOLS), lambda _: (200, allowed[:-1]))


@pytest.mark.parametrize("event", [
    {"type": "message_start"},
    {"type": "message_start", "message": []},
    {"type": "content_block_delta", "index": 99, "delta": {}},
])
def test_malformed_messages_shape_is_an_ordinary_value_error(layout, event):
    adapter = policy.FilePolicy(*layout[:2])
    events = [event] if event["type"] == "message_start" else [
        {"type": "message_start", "message": {"content": []}}, event,
    ]
    with pytest.raises(ValueError, match="response shape"):
        adapter.validate_response(events)
    assert not adapter.denied


def test_grant_rejects_control_escapes_and_other_threads(layout):
    wolt, project, _, history = layout
    (project / "alias").symlink_to(wolt, target_is_directory=True)
    (project / "sub").mkdir()
    adapter = policy.FilePolicy(wolt, project)
    for path in (str(history), "../.history", "alias/.history", "sub/../notes", ".claude/hooks.json",
                 "sub/CLAUDE.md", "sub/AGENTS.md", "/closed/report", "sub/.mcp.json"):
        assert not adapter.allows("Edit", {"file_path": path}), path
    assert adapter.allows("Edit", {"file_path": str(project / "notes.txt")})
    assert not adapter.allows("Write", {"file_path": "sub/new.txt"})
    assert not adapter.allows("Push", {"file_path": "notes.txt"})


def test_fence_call_only_grants_project_scratch_and_exact_history(layout, tmp_path, monkeypatch):
    wolt, project, scratch, history = layout
    binary, settings = (tmp_path / name for name in ("binary", "settings"))
    loader = tmp_path / "loader"
    monkeypatch.setattr(policy, "executable_reads", lambda path: (path, loader))
    calls = []

    def record(*args, **kwargs):
        calls.append((args, kwargs))

    policy.apply_workspace_fence(record, 8000, binary, settings, wolt, project, scratch, history)
    assert calls == [((scratch, 8000, (binary, loader)), {
        "folders": (settings,), "writable": (history, project), "file_only": True,
    })]
    for bad_scratch in (wolt, project, wolt.parent):
        with pytest.raises(ValueError, match="workspace grants refused"):
            policy.workspace_grants(wolt, project, bad_scratch, history)


def test_mount_controls_mounts_existing_and_absent_names_read_only(layout, tmp_path, monkeypatch):
    wolt, project, _, _ = layout
    view = tmp_path / "reviewed"
    for label in ("wolt", "project"):
        (view / label).mkdir(parents=True)
        for name, directory in policy.CONTROL_NAMES.items():
            source = view / label / name
            source.mkdir() if directory else source.touch()
    (project / ".claude").mkdir()
    (project / ".claude/settings.local.json").write_text("synthetic unreviewed settings")
    (project / "CLAUDE.md").write_text("SYNTHETIC_CANARY")
    binds, readonly = {}, set()
    identify = policy.native_workspace._identity

    def mount(source, target, flags):
        target = Path(os.fsdecode(target))
        if flags == policy.native_workspace.BIND:
            binds[target] = Path(os.fsdecode(source))

    monkeypatch.setattr(policy.native_workspace, "protected", lambda _: None)
    monkeypatch.setattr(policy.native_workspace, "_has_nested_mount", lambda _: False)
    monkeypatch.setattr(policy.native_workspace, "_remount_workspace",
                        lambda _, path, *, read_only: readonly.add(path) if read_only else None)
    lstat = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda path: lstat(binds.get(path, path)))
    monkeypatch.setattr(os, "statvfs", lambda path: SimpleNamespace(f_flag=os.ST_RDONLY if path in readonly else 0))
    policy.mount_controls(SimpleNamespace(mount=mount), view, wolt, project, worker=(os.getuid(), os.getgid()))
    assert readonly == set(binds) == {base / name for base in (wolt, project) for name in policy.CONTROL_NAMES}
    for root, label in ((wolt, "wolt"), (project, "project")):
        assert all(identify((root / name).lstat()) == identify((view / label / name).lstat())
                   for name in policy.CONTROL_NAMES)


def test_control_placeholders_survive_strict_stopped_workspace_capture(tmp_path, monkeypatch):
    principal = "p-" + "a" * 32
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    wrapper = store / principal
    wrapper.mkdir(mode=0o700)
    wolt = wrapper / "w"
    project = wolt / "project"
    project.mkdir(parents=True)
    view = tmp_path / "reviewed"
    for label in ("wolt", "project"):
        (view / label).mkdir(parents=True)
        for name, directory in policy.CONTROL_NAMES.items():
            source = view / label / name
            source.mkdir() if directory else source.touch()
    for name in (".claude", ".agents"):
        (wolt / name).mkdir()
    for name in ("CLAUDE.md", "AGENTS.md"):
        (wolt / name).write_bytes(b"existing control")
    (project / "claude-continued").write_bytes(b"claude edit\n")

    # Model distinct service, root and worker owners without a privileged mount namespace.
    service, worker = (991, 991), (992, 992)
    inode = lambda info: (info.st_dev, info.st_ino)
    original = {inode(path.stat()): worker for path in [wolt, *wolt.rglob("*")]}
    original.update({inode(path.stat()): service for path in (store, wrapper)})
    assigned = {}

    def own(fd, uid, gid):
        key = inode(os.fstat(fd))
        assert key not in original
        assigned[key] = (uid, gid)

    def capture(owners):
        monkeypatch.setattr(protected_backup, "_owner", lambda info: owners.get(inode(info), (0, 0)))
        with tarfile.open(fileobj=io.BytesIO(), mode="w") as tar:
            return protected_backup._write_workspace_members(
                tar, store, (principal,), roles={"service": service, "worker": worker},
            )

    binds = {}
    lstat = Path.lstat
    monkeypatch.setattr(os, "fchown", own)
    monkeypatch.setattr(policy.native_workspace, "protected", lambda _: None)
    monkeypatch.setattr(policy.native_workspace, "_has_nested_mount", lambda _: False)
    monkeypatch.setattr(policy.native_workspace, "_remount_workspace", lambda *_, **_options: None)
    monkeypatch.setattr(Path, "lstat", lambda path: lstat(binds.get(path, path)))
    monkeypatch.setattr(os, "statvfs", lambda _: SimpleNamespace(f_flag=os.ST_RDONLY))
    kernel = SimpleNamespace(mount=lambda source, target, _: binds.update({
        Path(os.fsdecode(target)): Path(os.fsdecode(source)),
    }))
    policy.mount_controls(kernel, view, wolt, project, worker=worker)
    binds.clear()  # Names remain after the private overlay disappears.

    paths = {path.relative_to(wolt).as_posix() for path in wolt.rglob("*") if inode(lstat(path)) in assigned}
    assert paths == {".codex", ".mcp.json", *(f"project/{name}" for name in policy.CONTROL_NAMES)}
    assert set(assigned.values()) == {worker}
    with pytest.raises(ValueError, match="^unsupported workspace owner or mode$"):
        capture(original)  # The unowned placeholders reproduce the hosted archive failure.
    rows = capture(original | assigned)
    assert {row["path"] for row in rows} >= {f"workspaces/{principal}/w/{path}" for path in paths}


def test_mount_controls_refuses_link_target(layout, tmp_path, monkeypatch):
    wolt, project, _, _ = layout
    view = tmp_path / "reviewed"
    (view / "wolt/.claude").mkdir(parents=True)
    (wolt / ".claude").symlink_to(project)
    monkeypatch.setattr(policy.native_workspace, "protected", lambda _: None)
    with pytest.raises(ValueError, match="control target refused"):
        policy.mount_controls(None, view, wolt, project, worker=(os.getuid(), os.getgid()))
    assert (wolt / ".claude").readlink() == project


@pytest.mark.skipif(not hasattr(os, "fork"), reason="Linux fixture fence only")
def test_same_file_only_kernel_fence_denies_commands_and_closed_paths(layout, tmp_path):
    fixture = Path(__file__).parent / "ordinary-stock-fixture" / "fence.py"
    fence = runpy.run_path(str(fixture))
    try:
        if fence["abi"]() < 6:
            pytest.skip("Landlock ABI below 6")
    except OSError as error:
        if error.errno not in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EPERM):
            raise
        pytest.skip("Landlock unavailable")
    wolt, project, scratch, history = layout
    closed = tmp_path / "closed"
    closed.mkdir()
    secret = closed / "synthetic.txt"
    secret.touch()
    other = wolt / ".another-history"
    other.touch()
    binary = Path("/usr/bin/true")
    settings = tmp_path / "settings"
    settings.touch()

    def refused(call):
        try:
            call()
        except PermissionError:
            return
        raise AssertionError("expected kernel refusal")

    child = os.fork()
    if child == 0:
        try:
            policy.apply_workspace_fence(fence["fence"], 8000, binary, settings, wolt, project, scratch, history)
            for name in ("sudo", "ssh", "docker", "git"):
                # An existing synthetic stand-in makes the check independent of host packages.
                path = project / name
                path.write_bytes(binary.read_bytes())
                path.chmod(0o755)
                argv = [name, "push"] if name == "git" else [name]
                refused(lambda path=path, argv=argv: os.execve(path, argv, {}))
            refused(secret.read_bytes)
            refused(lambda: other.write_text("wrong rollout"))
            refused(lambda: (wolt / ".gitconfig").write_text("control"))
            (project / "edit.txt").write_bytes(b"allowed edit")
            history.write_bytes(b"continued")
            os.execve(binary, [str(binary)], {})
        except (ValueError, OSError, AssertionError):
            os._exit(1)
        os._exit(2)  # execve must replace this process
    assert os.waitpid(child, 0)[1] == 0
    assert (project / "edit.txt").read_bytes() == b"allowed edit"
    assert history.read_bytes() == b"continued"


@pytest.mark.skipif(os.geteuid() != 0, reason="requires a privileged disposable mount namespace")
def test_kernel_control_mounts_are_readonly_and_cannot_be_renamed(layout, tmp_path):
    wolt, project, _, _ = layout
    view = tmp_path / "reviewed"
    for label in ("wolt", "project"):
        (view / label).mkdir(parents=True)
        for name, directory in policy.CONTROL_NAMES.items():
            target = view / label / name
            target.mkdir() if directory else target.write_text("reviewed")
    (project / "CLAUDE.md").write_text("unreviewed")
    (project / ".claude").mkdir()
    (project / ".claude/settings.local.json").write_text("unreviewed")
    pid = os.fork()
    if pid == 0:
        try:
            kernel = policy.native_workspace.LinuxMount()
            kernel.private_namespace()
        except ValueError:
            os._exit(77)
        try:
            policy.mount_controls(kernel, view, wolt, project, worker=(os.getuid(), os.getgid()))
            assert (project / "CLAUDE.md").read_text() == "reviewed"
            assert not (project / ".claude/settings.local.json").exists()
            candidate = project / "replacement"
            candidate.write_text("synthetic")
            for control in (project / "CLAUDE.md", project / ".mcp.json"):
                for action in (lambda p: p.write_text("change"), lambda p: p.rename(project / "moved"),
                               lambda p: candidate.replace(p)):
                    try:
                        action(control)
                    except OSError as error:
                        assert error.errno in (errno.EROFS, errno.EBUSY)
                    else:
                        raise AssertionError("control path changed")
        except (ValueError, OSError, AssertionError):
            os._exit(1)
        os._exit(0)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if code == 77:
        pytest.skip("private mount namespace unavailable")
    assert code == 0
    assert (project / "CLAUDE.md").read_text() == "unreviewed"


@pytest.mark.parametrize(("path", "unit"), [
    (".local/bin/git", ".local"), (".claude.json", ".claude.json"), (".bashrc", ".bashrc"),
    (".ssh/config", ".ssh"), (".config/x/y", ".config"), (".npmrc", ".npmrc"), (".profile", ".profile"),
    (".git/config", ".git"), ("pkg/.git/hooks/pre-commit", "pkg/.git"), ("docs/.gitattributes", "docs/.gitattributes"),
    ("a/b/CLAUDE.md", "a/b/CLAUDE.md"), ("a/CLAUDE.local.md", "a/CLAUDE.local.md"), ("a/AGENTS.md", "a/AGENTS.md"),
    ("a/.claude/settings.json", "a/.claude"), ("a/.codex/config.toml", "a/.codex"), ("a/.agents/skills", "a/.agents"),
    ("a/.mcp.json", "a/.mcp.json"), ("a/.envrc", "a/.envrc"), ("a/.vscode/tasks.json", "a/.vscode/tasks.json"),
    ("a/.vscode/settings.json", "a/.vscode/settings.json"), ("a/.venv/lib/site/x.pth", "a/.venv/lib/site/x.pth"),
    ("a/sitecustomize.py", "a/sitecustomize.py"), ("a/usercustomize.py", "a/usercustomize.py"),
    ("CLAUDE.md", "CLAUDE.md"), ("AGENTS.md", "AGENTS.md"),
    ("project/notes.md", None), ("a/.vscode/launch.md", None), ("a/.venv/lib/x.py", None), ("wolt/memory/x.md", None),
    (".woltspace-migration-history/t/sessions/x", None),
    ("docs/.gitattributes/child/x", "docs/.gitattributes"), ("a/CLAUDE.md/inner.md", "a/CLAUDE.md"),
    ("lib/python3/site-packages/evil.pth", "lib/python3/site-packages/evil.pth"),
    ("usr/lib/dist-packages/x.pth", "usr/lib/dist-packages/x.pth"), ("lib/site-packages/mod.py", None),
    ("web/.npmrc", "web/.npmrc"), ("web/.yarnrc", "web/.yarnrc"), ("web/.yarnrc.yml", "web/.yarnrc.yml"),
])
def test_control_unit_matches_every_name_component(path, unit):
    parts = tuple(path.split("/"))
    found = policy.control_unit(parts, exempt=(".woltspace-migration-history",))
    assert (None if found is None else "/".join(found)) == unit
    assert policy.ROOT_ALLOWLIST == frozenset()  # No plain-data exceptions in the pilot.
    assert set(policy.CONTROL_NAMES) <= policy.CONTROL_DIRS | policy.CONTROL_FILES  # one shared table
