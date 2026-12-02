"""Synthetic Box state, protected turns, stopped migration and old-image readback."""

import importlib.util
import json
import os
import re
import runpy
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

WOLTS = Path("/workspace/wolts")
CLAUDE = Path("/home/node/.claude")
CWD = WOLTS / "alpha/project"
STOCK = Path("/usr/local/lib/woltspace-stock-fixture")
KEY = Path("/etc/woltspace/fixture.age")
LODGE = "2" * 32
CLAUDE_THREAD = "11223344-5566-7788-99aa-bbccddeeff01"
NAMES = {"codex": "alpha-codex", "claude": "alpha-claude"}
INBOX = ("pal", "box-migration-1", "alpha", "synthetic Box inbox")
CODEX_LINK = Path(".codex/tmp/arg0-linux/codex-arg0fixture/apply_patch")
CODEX_TARGET = Path("/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64"
                    "/vendor/x86_64-unknown-linux-musl/bin/codex")
SKILL = Path("alpha/.claude/skills/lodge-fixture")
SKILL_LINK = Path("../../../.space/shared-skills/lodge-fixture")
NATIVE = Path(".space/native", "a" * 20)
NATIVE_TARGET = Path("/tmp/codex-daemon-1000", "b" * 64)
CLAUDE_PROMPT = "Continue the synthetic Box history."
GENERATED_CLAUDE_THREAD = "11223344-5566-7788-99aa-bbccddeeff02"


def generator():
    # Handed over in memory (pre-boot readback), beside this driver, else the stock copy.
    if "generate_lodge" in sys.modules:
        return sys.modules["generate_lodge"]
    for path in (Path(__file__).with_name("generate_lodge.py"), STOCK / "generate_lodge.py"):
        if path.is_file():
            spec = importlib.util.spec_from_file_location("generate_lodge", path)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise FileNotFoundError("generate_lodge.py")


def modules():
    from woltspace.layout import installation_root

    sys.path.insert(0, str(installation_root() / "container/lib"))
    import inbox
    import sessions

    return inbox, sessions


def claude_fixture():
    spec = importlib.util.spec_from_file_location("claude_endpoint", STOCK / "claude_endpoint.py")
    assert spec is not None and spec.loader is not None
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    return fixture


def seed_claude(cwd=CWD, thread=CLAUDE_THREAD):
    from woltspace import native_history

    fixture = claude_fixture()

    # The predecessor has no prior model reply yet. The protected endpoint is
    # unchanged and requires the resulting predecessor reply on the next turn.
    has_message = fixture.has_message
    fixture.has_message = lambda messages, role, text: (
        text == fixture.PRIOR_ANSWER or has_message(messages, role, text))
    try:
        with (tempfile.TemporaryDirectory(prefix="box-claude-") as directory,
              fixture.server() as endpoint):
            endpoint.prompt, endpoint.answer = "Synthetic Claude predecessor", fixture.PRIOR_ANSWER
            serving = threading.Thread(target=endpoint.serve_forever, daemon=True)
            serving.start()
            try:
                env = {
                    "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": directory,
                    "CLAUDE_CONFIG_DIR": directory, "ANTHROPIC_API_KEY": "local-fixture",
                    "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{endpoint.server_port}",
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
                }
                result = subprocess.run(
                    [str(STOCK / "claude"), "--bare", "--model", fixture.MODEL, "--tools", "",
                     "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}', "--setting-sources", "",
                     "--session-id", thread, "--print", "--output-format", "json"],
                    input=endpoint.prompt, text=True, capture_output=True, cwd=cwd, env=env, timeout=35,
                    check=True,
                )
                assert json.loads(result.stdout)["result"] == fixture.PRIOR_ANSWER
                relative = Path("projects") / native_history.claude_member(cwd, thread)
                member = CLAUDE / relative
                member.parent.mkdir(mode=0o700, parents=True, exist_ok=True)  # gen-claude's area is planned
                shutil.copyfile(Path(directory) / relative, member)
                member.chmod(0o600)
                assert fixture.PRIOR_ANSWER.encode() in member.read_bytes()
            finally:
                endpoint.shutdown()
                serving.join(timeout=2)
    finally:
        fixture.has_message = has_message
    return thread


def seed():
    from woltspace.native_migration import _derived

    inbox, sessions = modules()
    spec = importlib.util.spec_from_file_location("fixture_codex", STOCK / "home-migration-vm.py")
    codex = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(codex)
    (CWD.parent / "wolt").mkdir(parents=True)
    CWD.mkdir()
    (CWD.parent / "wolt/wolt.json").write_text('{"name":"alpha","type":"beaver"}\n')
    (CWD / "remove-me").write_bytes(b"delete during protected turn\n")
    (CWD / "opaque.bin").write_bytes(b"\x00\xff\xa4")
    (CWD / "relative").symlink_to("opaque.bin")
    (WOLTS / "alpha-project").symlink_to("alpha/project")
    (WOLTS / "unselected").mkdir()
    (WOLTS / "unselected/data").write_bytes(b"ordinary bytes\n")
    (CLAUDE / "fixture.txt").write_text("unbound Claude data\n")

    home = WOLTS / ".codex"
    thread = codex._turn(home, CWD, None, None, f"fixture-{_derived(LODGE, 'alpha')}-reuse",
                         editing_seed=True)
    gen = generator()
    lodge = gen.plan()
    gen.materialize(lodge, {"wolts": WOLTS, "claude": CLAUDE})
    chosen = {}
    for engine, wolt in gen.CHOSEN.items():
        cwd = WOLTS / wolt / "project"
        if engine == "codex":
            chosen[f"{wolt}-main"] = codex._turn(home, cwd, None, None, f"fixture-{_derived(LODGE, wolt)}-reuse",
                                                 editing_seed=True)
        else:
            chosen[f"{wolt}-main"] = seed_claude(cwd, GENERATED_CLAUDE_THREAD)
    # Replace transient output from the direct fixture binary with the
    # generated link shape used by the image's installed Codex distribution.
    if (home / "tmp").is_dir():
        shutil.rmtree(home / "tmp")
    assert CODEX_TARGET.is_file() and os.access(CODEX_TARGET, os.X_OK)
    (WOLTS / CODEX_LINK).parent.mkdir(parents=True)
    (WOLTS / CODEX_LINK).symlink_to(CODEX_TARGET)
    # alpha's shared skill is part of the seeded shared inventory the generator wrote
    (WOLTS / SKILL).parent.mkdir(parents=True)
    (WOLTS / SKILL).symlink_to(SKILL_LINK)
    bridge = WOLTS / "alpha/.agents/skills"
    bridge.parent.mkdir()
    bridge.symlink_to("../.claude/skills")
    (WOLTS / SKILL.parent.parent / "ordinary.txt").write_text("ordinary engine setting\n")
    (WOLTS / NATIVE).mkdir(parents=True)
    (WOLTS / NATIVE / "app.sock").symlink_to(NATIVE_TARGET)
    registry = sessions.SessionRegistry(WOLTS)
    for engine, conversation in (("codex", thread), ("claude", seed_claude())):
        name = NAMES[engine]
        registry.create(name, wolt="alpha", harness=engine, dir=str(CWD), prompt="synthetic")
        registry.update(name, wolt="alpha", status="stopped", harness_session_id=conversation)
    registry.update(NAMES["codex"], wolt="alpha",
                    native={"kind": "codex-app-server", "addr": str(WOLTS / NATIVE), "attempt": "fixture-old"})
    store = inbox.Store(WOLTS, inbox.LIMITS)
    store.admit(*INBOX)
    gen.register(lodge, registry, store, chosen)


def initialize():
    from woltspace import broker_startup, dummy_broker, native_service_config, native_start_guard

    enrollment = native_start_guard.ENROLLED
    broker_startup.protected(enrollment)
    info = enrollment.lstat()
    assert stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755
    assert (info.st_uid, info.st_gid) == (0, 0)

    roles = native_service_config.native_accounts.load()
    assert (roles["node"].uid, roles["node"].gid) == (1000, 1000)
    service = roles["service"]
    workspaces = Path("/var/lib/woltspace-workspaces")
    for directory in (dummy_broker.POLICY_DIR, broker_startup.FOLDERS, workspaces):
        directory.mkdir(mode=0o700)
        os.chown(directory, service.uid, service.gid)
    communal = Path("/workspace/shared")
    info = communal.stat()
    config = {
        "schema": 1, "lodge_id": LODGE, "operator": "fixture-operator",
        "data_root": "/workspace", "managed_prefix": str(WOLTS), "cover": "/workspace",
        "workspaces": str(workspaces), "communal": str(communal),
        "communal_identity": [info.st_dev, info.st_ino, info.st_uid, info.st_gid],
        "communal_read_only": True, "owner_port": 987,
    }
    private(native_service_config.CONFIG, json.dumps(config).encode())
    subprocess.run(["/usr/bin/age-keygen", "-o", str(KEY)], stderr=subprocess.DEVNULL, check=True)
    KEY.chmod(0o600)


def private(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(data)


def turn(engine, progress=lambda _: None, wolt="alpha", *, again=False):
    from woltspace import protected_launcher as launcher

    _, sessions = modules()
    name, attempt = (NAMES[engine] if wolt == "alpha" else f"{wolt}-main"), os.urandom(6).hex()
    record = sessions.SessionRegistry(WOLTS).get(name, wolt=wolt, check_alive=False)
    assert record["dir"] == str(WOLTS / wolt / "project")
    progress("record")
    sessions._open_launch(name, wolt, attempt, resume=True, conversation=record["harness_session_id"],
                          workdir=record["dir"], harness=engine)
    progress("open")
    epoch = launcher.launcher_epoch(name, attempt)
    assert epoch
    progress("epoch")
    selector = {"op": "launch-redeem", "session": name, "attempt": attempt}
    is_claude = engine == "claude"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(60)
        connection.connect(str(launcher.PATH))
        connection.sendall(json.dumps(selector).encode() + b"\n")
        progress("redeem-sent")
        with connection.makefile("rb") as stream:
            assert stream.readline(96) == (launcher.CLAUDE_READY if is_claude else launcher.STOCK_READY)
            progress("ready")
            prompt = generator().CLAUDE_TURNS[int(again)] if wolt == "gen-claude" else CLAUDE_PROMPT
            request = json.dumps(prompt).encode() if is_claude else b"fixture-resume"
            connection.sendall(request + b"\n")
            progress("request-sent")
            response = launcher.PILOT_REPLY + claude_fixture().ANSWER.encode() if is_claude else b"fixture complete"
            assert stream.readline(96) == response + b"\n"
            progress("reply")
            connection.shutdown(socket.SHUT_WR)
            assert stream.read(1) == b""
            progress("closed")
    deadline = time.monotonic() + 8
    while (remaining := deadline - time.monotonic()) > 0:
        receipt = launcher._receipt(name, attempt, min(1, remaining))
        assert receipt and receipt["epoch"] == epoch
        if receipt["result"] == "reaped":
            return
        assert receipt["result"] == "pending"
        time.sleep(min(.05, remaining))
    raise AssertionError("protected fixture worker was not reaped")


def engine_turn(engine, wolt="alpha", *, again=False):
    phase = "none"

    def progress(stage):
        nonlocal phase
        phase = stage

    try:
        turn(engine, progress) if wolt == "alpha" else turn(engine, progress, wolt, again=again)
    except (AssertionError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        print(f"::error::broker-smoke phase=box-launch-{phase} line=1", file=sys.stderr)
        return 1
    return 0


def report_codex_tool_phase():
    from woltspace import native_history, native_service, native_service_config, protected_backup
    from woltspace import protected_launcher

    assert os.geteuid() == 0
    def read_phase(control, name, allowed):
        try:
            with protected_backup._archive_input(control / f"{name}-phase") as stream:
                value = stream.read(40).decode("ascii")
        except FileNotFoundError:
            return "receipt-missing"
        except (OSError, ValueError):
            return "receipt-invalid"
        if value.endswith("\n") and value[:-1] in allowed:
            return value[:-1]
        return "receipt-invalid"

    phase = "binding-unavailable"
    try:
        config = native_service_config.load()
        assert config.box and config.managed_prefix == WOLTS
        histories = native_history.bindings(native_service.ADMISSION, config)
        (thread, row), = ((thread, row) for thread, row in histories.items()
                          if row["engine"] == "codex" and row["wolt"] == "alpha")
        assert protected_launcher.valid_identity(row["principal"], thread)
        control = protected_launcher.ENGINE_STATE / row["principal"] / thread / "control"
        phase = "control-unavailable"
        assert control.is_dir() and not control.is_symlink()
        worker = runpy.run_path(str(STOCK / "worker.py"))
        phase = read_phase(control, "tool", worker["TOOL_PHASES"])
        for component, allowed in worker["STARTUP_PHASES"].items():
            start = read_phase(control, component, allowed)
            print(f"::error::broker-smoke phase=box-{component}-{start} line=1", file=sys.stderr)
    except (AssertionError, OSError, ValueError, KeyError):
        pass
    print(f"::error::broker-smoke phase=box-tool-{phase} line=1", file=sys.stderr)


def report_claude_phase():
    # Root probe after a failed protected Claude turn: replay the fixed worker
    # preconditions in order and report only the first failing one as an enum.
    import hashlib

    from woltspace import (
        broker_startup,
        native_history,
        native_service,
        native_service_config,
        protected_backup,
        protected_claude,
        protected_launcher,
        protected_stock,
    )

    assert os.geteuid() == 0
    state = None
    phase = "config"
    try:
        config = native_service_config.load()
        phase = "host"
        assert config.box and config.communal_read_only is True
        phase = "stock-profile"
        assert protected_launcher.stock_profile() == b"stock-fixture\n"
        phase = "binding"
        histories = native_history.bindings(native_service.ADMISSION, config)
        (thread, row), = ((thread, row) for thread, row in histories.items()
                          if row.get("engine") == "claude" and row["wolt"] == "alpha")
        assert protected_launcher.valid_identity(row["principal"], thread)
        phase = "history"
        assert native_history.lookup(native_service.ADMISSION, config, row["principal"], thread, "alpha",
                                     CWD, engine="claude") is not None
        phase = "binary"
        binary = protected_launcher.STOCK / "claude"
        protected_claude.resume_command(binary, thread)
        with binary.open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == protected_claude.BINARY_SHA256
        phase = "settings"
        broker_startup.protected(protected_claude.MANAGED_SETTINGS)
        with protected_claude.MANAGED_SETTINGS.open("rb") as settings:
            assert settings.read(4) == b"{}\n"
        phase = "fixture-modules"
        for name in ("fence.py", "lane.py", "claude_endpoint.py"):
            broker_startup.protected(protected_launcher.STOCK / name)
        phase = "engine-state"
        state = protected_launcher.ENGINE_STATE / row["principal"] / thread
        assert state.is_dir() and not state.is_symlink()
        phase = "network"
        assert protected_stock._isolated_network()
        # Broker hello, PTY, workspace entry and engine startup are not replayed here.
        phase = "static-ok"
    except (AssertionError, OSError, ValueError, KeyError, RuntimeError):
        pass
    print(f"::error::broker-smoke phase=box-claude-{phase} line=1", file=sys.stderr)
    if phase == "static-ok" and state is not None:
        try:
            facts = claude_fixture().TOOL_FACTS
            with protected_backup._archive_input(state / "control/claude-tool-phase") as stream:
                raw = stream.read(128)
            values = raw.decode("ascii").split()
            if (raw != (" ".join(values) + "\n").encode("ascii")
                    or len(values) != len(facts)
                    or any(value not in allowed for value, (_, allowed)
                           in zip(values, facts, strict=True))):
                raise ValueError("invalid Claude tool receipt")
        except FileNotFoundError:
            print("::error::broker-smoke phase=box-claude-tool-receipt-missing line=1", file=sys.stderr)
        except (OSError, ValueError):
            print("::error::broker-smoke phase=box-claude-tool-receipt-invalid line=1", file=sys.stderr)
        else:
            for value, (name, _) in zip(values, facts, strict=True):
                print(f"::error::broker-smoke phase=box-claude-tool-{name}-{value} line=1", file=sys.stderr)



def convert(recipient, interrupt):
    import hashlib
    from contextlib import nullcontext
    from unittest.mock import patch

    from woltspace import native_migration

    publish = native_migration._publish
    journal = native_migration.WORK / "box-conversion"
    publication = journal / "publication.json"

    def staged_digest():
        return hashlib.sha256(publication.read_bytes()).hexdigest().encode()

    def cut(parent, parent_fd, name, record):
        if record.state == native_migration.CONVERTED:
            private(journal / "interrupted", staged_digest())
            os._exit(75)
        publish(parent, parent_fd, name, record)

    with patch.object(native_migration, "_publish", cut) if interrupt else nullcontext():
        binds = convert_traced(recipient)
    if interrupt:
        print("::error::broker-smoke phase=box-convert-not-interrupted line=1", file=sys.stderr)
        raise SystemExit(1)
    assert (journal / "interrupted").read_bytes() == staged_digest()
    with offline_phase("box-offline-recovery"):
        verify_recovery()
    print(json.dumps(binds))


def verify_recovery():
    from woltspace import box_recovery, native_migration, protected_backup

    gen = generator()
    wolt = gen.plan()["wolts_order"][gen.PLANTED_INDEX]
    principal = native_migration._derived(LODGE, wolt)
    destination = Path("/var/lib/woltspace-fixture-recovery")
    destination.mkdir(mode=0o700)
    custody = native_migration.WORK / "box-conversion"
    originals = {path: protected_backup._digest(path)
                 for path in (custody / "quarantine.tar", custody / "quarantine.json")}
    for unit, name, relative in ((".git", "git", gen.COMMIT_PATH), (".env", "env", ".env")):
        target = destination / name
        box_recovery.export(1, principal, unit, target)
        assert (target / relative).read_bytes() == gen.PLANTED[relative]
        for path in (target, *target.rglob("*")):
            info = path.lstat()
            assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (
                0, 0, 0o700 if path.is_dir() else 0o600,
            )
    assert all(protected_backup._digest(path) == digest for path, digest in originals.items())


CONVERT_BOUNDARIES = (
    ("native_conversion", "_check_node_access", "box-convert-node-access"),
    ("native_conversion", "_measure", "box-convert-measure"),
    ("native_conversion", "_binds", "box-convert-binds"),
    ("native_conversion", "_merge_engine", "box-convert-merge-engine"),
    ("native_conversion", "_check_ordinary_restore", "box-convert-ordinary-check"),
    ("native_conversion", "_stage", "box-convert-stage"),
    ("native_conversion", "_pair", "box-convert-pair"),
    ("native_conversion", "_digest", "box-pair-receipt"),
    ("protected_backup", "_backup_pair_locked", "box-pair-protected"),
    ("protected_backup", "_native_node_backup", "box-pair-ordinary"),
    ("protected_backup", "_write_workspace_members", "box-pair-workspaces"),
    ("native_conversion", "_verified_pair", "box-convert-verified-pair"),
    ("native_conversion", "_check_protected_custody", "box-convert-custody"),
    ("native_migration", "ordinary_conversion", "box-convert-admission"),
    ("native_migration", "_read", None),
    ("native_migration", "_write", "box-convert-write"),
)


WORKSPACE_CAPTURE_PHASES = {
    "workspace crosses a mount": "box-pair-work-mount",
    "workspace mount identity is unavailable": "box-pair-work-mount-id",
    "unsupported workspace owner or mode": "box-pair-work-owner-mode",
    "workspace has unsupported extended attributes": "box-pair-work-xattr",
    "workspace has an unsupported file type or link count": "box-pair-work-file-link",
    "workspace inode changed or has unsupported extended attributes": "box-pair-work-inode-xattr",
    "workspace changed during archive": "box-pair-work-inode",
}
ORDINARY_CHILD_PHASE = "box-pair-ordinary-child"


def convert_traced(recipient):
    """Report the innermost Box conversion boundary that raised, as a fixed phase."""
    import importlib
    from unittest.mock import patch

    from woltspace import native_conversion

    phase = "box-convert-entry"

    def trace(function, stage):
        def run(*args, **kwargs):
            nonlocal phase
            previous = phase
            boundary = "box-pair-receipt" if previous == "box-convert-pair" and stage in (
                None, "box-convert-write",
            ) else stage
            if boundary is None:
                return function(*args, **kwargs)
            phase = boundary
            result = function(*args, **kwargs)
            if hasattr(result, "__enter__"):
                return entered(result, boundary, previous)
            phase = previous
            return result
        return run

    @contextmanager
    def entered(manager, stage, previous):
        nonlocal phase
        with manager as value:
            phase = previous
            yield value
            phase = stage
        phase = previous

    with ExitStack() as patches:
        for module, name, stage in CONVERT_BOUNDARIES:
            target = importlib.import_module("woltspace." + module)
            patches.enter_context(patch.object(target, name, trace(getattr(target, name), stage)))
        try:
            return native_conversion.convert_box(KEY, recipient, original_wolts=Path("/retained/wolts"),
                                          original_claude=Path("/retained/claude"), output=Path("/successor"))
        except (AssertionError, AttributeError, LookupError, OSError, RuntimeError, TypeError, ValueError,
                subprocess.SubprocessError) as error:
            if phase == "box-pair-workspaces" and type(error) is ValueError:
                if len(error.args) == 1 and type(error.args[0]) is str:
                    phase = WORKSPACE_CAPTURE_PHASES.get(error.args[0], phase)
            elif phase == "box-pair-ordinary" and isinstance(error, subprocess.CalledProcessError):
                phase = ORDINARY_CHILD_PHASE
            print(f"::error::broker-smoke phase={phase} line=1", file=sys.stderr)
            raise SystemExit(1) from None


def readback(expected):
    # This runs on the pinned old image from a stdin payload. Import only the old public
    # runtime surfaces and require the exact converted history paths and bytes.
    _, sessions = modules()
    registry = sessions.SessionRegistry(WOLTS)
    import hashlib

    for engine, name in NAMES.items():
        row = expected[engine]
        record = registry.get(name, wolt="alpha", check_alive=False)
        assert record["dir"] == str(CWD) and record["harness_session_id"] == row["thread"]
        assert record["status"] == "stopped" and record.get("native") is None
        root = WOLTS / ".codex/sessions" if engine == "codex" else CLAUDE / "projects"
        history = (root / row["path"]).read_bytes()
        assert hashlib.sha256(history).hexdigest() == row["sha256"]
    assert (WOLTS / CODEX_LINK).readlink() == CODEX_TARGET
    assert (WOLTS / SKILL).readlink() == SKILL_LINK
    assert b"Synthetic skill." in (WOLTS / SKILL / "SKILL.md").read_bytes()
    assert (WOLTS / "alpha/.agents/skills").readlink() == Path("../.claude/skills")
    assert (WOLTS / SKILL.parent.parent / "ordinary.txt").read_text() == "ordinary engine setting\n"
    assert not os.path.lexists(WOLTS / SKILL.parent.parent / "protected.txt")  # held in the undo quarantine
    assert not os.path.lexists(WOLTS / NATIVE / "app.sock")
    assert (WOLTS / "alpha-project").readlink() == Path("alpha/project")
    assert (CWD / "relative").readlink() == Path("opaque.bin")
    assert (CWD / "continued").read_bytes() == b"protected edit\n"
    assert (CWD / "claude-continued").read_bytes() == b"claude edit\n"
    assert not (CWD / "remove-me").exists()
    assert (CWD / "opaque.bin").read_bytes() == b"\x00\xff\xa4"
    assert (WOLTS / "unselected/data").read_bytes() == b"ordinary bytes\n"
    assert (CLAUDE / "fixture.txt").read_text() == "unbound Claude data\n"
    assert not (CWD.parent / ".woltspace-migration-history").exists()
    with registry._reader() as db:
        row = db.execute("SELECT key, body FROM inbox_messages WHERE key = ?", (INBOX[1],)).fetchone()
        assert tuple(row) == (INBOX[1], INBOX[3].encode())
        readback_generated(db, expected, boot=True)


def readback_before_boot(expected):
    """The generated oracle on the read-only converted binds, before the old image boots again.

    The predecessor already booted once on this image before migration (box-old-start), so the
    expectation is the seed plan plus that boot's rewrites, modelled from the seed and the image's
    own code on a private copy, never read from the observed tree. The protected-side plants are
    quarantined: the successor holds the predecessor's bytes, not the planted ones.
    """
    import sqlite3

    gen = generator()
    wolt = WOLTS / gen.plan()["wolts_order"][gen.PLANTED_INDEX]
    assert not os.path.lexists(wolt / ".git")
    for relative, data in gen.PLANTED.items():
        assert not os.path.lexists(wolt / relative) or (wolt / relative).read_bytes() != data
    modules()  # the old image's runtime library path, for its harness defaults
    with closing(sqlite3.connect(f"file:{WOLTS / '.space/lodge.db'}?mode=ro&immutable=1", uri=True)) as db:
        readback_generated(db, expected, boot=True)


def boot_model(gen, lodge):
    """The planned tree after exactly the old image's own boot rewrites, run on a private copy,
    in the entrypoint's order: the worktui skill derived into the platform skills (a boot-time
    step, so an unbooted image lacks it), the CLAUDE.md platform section, then the control
    plane's skill sync (lodge skill links with the shared notice, platform skills) and the
    retired-hook sweep."""
    from hooks_normalize import normalize_all_wolt_hooks
    from skills_sync import platform_skills_dir, sync_all_wolt_skills

    from woltspace.container_entrypoint import derive_worktui_skill
    from woltspace.layout import installation_root
    from woltspace.platform_docs import sync_claude_md_platform_section

    with tempfile.TemporaryDirectory(prefix="box-boot-model-") as directory:
        roots = {"wolts": Path(directory) / "wolts", "claude": Path(directory) / "claude"}
        for root in roots.values():
            root.mkdir()
        gen.materialize(lodge, roots)
        # Only the seed and this image's code: nothing live from the successor enters the model.
        # The image's install root is read-only here; the derive writes a private copy of it.
        install = Path(directory) / "install"
        shutil.copytree(platform_skills_dir(installation_root()), platform_skills_dir(install), symlinks=True)
        derive_worktui_skill(install)
        sync_claude_md_platform_section(roots["wolts"], installation_root())
        sync_all_wolt_skills(install, roots["wolts"])
        normalize_all_wolt_hooks(roots["wolts"])
        return gen.apply_edits(gen.snapshot(lodge, roots, edits={}))


def readback_generated(db, expected, *, boot=False):
    """Every generated file, link, mode, history, session and inbox row, except the intended edits.

    The oracle is the seed: the bound thread set, the session rows and the inbox rows must equal
    the plan plus alpha's and the chosen wolts' own conversations, with nothing extra.
    """
    import hashlib

    try:
        from harnesses import DEFAULT_HARNESS
    except ImportError:  # an older image without the catalog module defaults to Claude
        DEFAULT_HARNESS = "claude"

    gen = generator()
    lodge = gen.plan()
    roots = {"wolts": WOLTS, "claude": CLAUDE}
    chosen_claude = f"{gen.claude_areas({'wolts_order': [gen.CHOSEN['claude']]})[0]}/{GENERATED_CLAUDE_THREAD}.jsonl"
    live = gen.snapshot(lodge, roots, ignore={("claude", chosen_claude)})
    want = boot_model(gen, lodge) if boot else gen.expected(lodge)
    for line in gen.differences(live, want):  # closed: manifest indices and a count, never a name
        print(line, file=sys.stderr)
    assert live == want

    sessions = {name: {**json.loads(raw), "name": name} for name, raw in db.execute("SELECT name, record FROM sessions")}
    planned = {row["name"]: row for row in lodge["sessions"]}
    assert set(sessions) == set(planned) | set(NAMES.values())
    synthetic = {row["thread"]: row for row in lodge["sessions"] if row["thread"]}
    resumed = {}
    for name, row in planned.items():
        record = sessions[name]
        assert (record["wolt"], record["dir"]) == (row["wolt"], row["dir"])
        assert record["harness"] == (row["harness"] or DEFAULT_HARNESS)
        assert record["status"] == "stopped" and record.get("native") is None
        if row["thread"] is not None:
            assert record["harness_session_id"] == row["thread"]
        elif name.endswith("-main"):
            resumed[record["harness_session_id"]] = (row["wolt"], row["harness"])
        else:
            assert not record["harness_session_id"]
    for name in NAMES.values():
        record = sessions[name]
        resumed[record["harness_session_id"]] = ("alpha", record["harness"])
    assert resumed[CLAUDE_THREAD] == ("alpha", "claude") and resumed[GENERATED_CLAUDE_THREAD] == ("gen-claude", "claude")
    # The custody thread set is exactly the seeded one: nothing dropped, nothing added.
    assert set(expected["threads"]) == set(synthetic) | set(resumed)
    for thread, row in expected["threads"].items():
        identity = (row["wolt"], row["engine"])
        assert identity == (resumed[thread] if thread in resumed else (synthetic[thread]["wolt"], synthetic[thread]["harness"]))
        if row["location"] == "home":
            root = WOLTS / ".codex/sessions" if row["engine"] == "codex" else CLAUDE / "projects"
        else:
            root = WOLTS / row["wolt"] / (".codex/sessions" if row["engine"] == "codex" else ".claude/projects")
        info = (root / row["path"]).lstat()  # one regular private file of the custody length
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        if row["engine"] == "claude" or thread in synthetic:  # Claude and seeded histories are private
            assert stat.S_IMODE(info.st_mode) == 0o600
        assert info.st_size == row["size"]
        assert hashlib.sha256((root / row["path"]).read_bytes()).hexdigest() == row["sha256"]

    rows = db.execute("SELECT m.sender_name, m.key, b.wolt, m.body FROM inbox_messages m "
                      "JOIN inbox_mailboxes b ON b.id = m.mailbox").fetchall()
    want_inbox = {(sender, key, to, body.encode()) for sender, key, to, body in (*lodge["inbox"], INBOX)}
    assert len(rows) == len(want_inbox) and {tuple(row) for row in rows} == want_inbox


@contextmanager
def offline_phase(phase):
    try:
        yield
    except Exception:
        print(f"::error::broker-smoke phase={phase} line=1", file=sys.stderr)
        raise SystemExit(1) from None


def migrate_traced(recipient):
    from unittest.mock import patch

    from woltspace import native_migration, native_history

    phase = "box-offline-native-migrate"

    def trace(function, stage):
        def run(*args, **kwargs):
            nonlocal phase
            previous, phase = phase, stage
            result = function(*args, **kwargs)
            phase = previous
            return result
        return run

    boundaries = (
        (native_migration, "_begin", "box-migrate-begin"),
        (native_migration, "_box_undo_preflight", "box-migrate-undo-preflight"),
        (native_migration, "_registry", "box-migrate-registry"),
        (native_migration, "_preview", "box-migrate-preview"),
        (native_history, "capture", "box-migrate-history-capture"),
        (native_migration, "_fence", "box-migrate-fence"),
        (native_migration, "_capture", "box-migrate-encrypted-capture"),
        (native_migration, "prepare_import", "box-migrate-intent"),
        (native_migration, "_stage", "box-migrate-stage"),
        (native_history, "prepare", "box-migrate-history-remap"),
        (native_migration, "_plan", "box-migrate-plan"),
        (native_migration, "_clear_destination", "box-migrate-destination"),
        (native_migration, "promote_private", "box-migrate-promotion"),
        (native_migration, "commit_installed", "box-migrate-commit"),
        (native_migration, "observe_private_commit", "box-migrate-witness"),
    )
    with ExitStack() as patches:
        for module, name, stage in boundaries:
            patches.enter_context(patch.object(module, name, trace(getattr(module, name), stage)))
        try:
            native_migration.migrate(KEY, recipient)
        except Exception:
            print(f"::error::broker-smoke phase={phase} line=1", file=sys.stderr)
            raise SystemExit(1) from None


def check_claude_edit():
    from woltspace import native_migration, native_service_config

    assert os.geteuid() == 0
    config = native_service_config.load()
    assert config.box
    principal = native_migration._derived(LODGE, "alpha")
    path = config.workspaces / principal / "w/project/claude-continued"
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid == config.worker.uid
    assert path.read_bytes() == b"claude edit\n"

    principal = native_migration._derived(LODGE, "gen-claude")
    for relative, expected in generator().EDITS["gen-claude"].items():
        path = config.workspaces / principal / "w" / relative
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid == config.worker.uid
        assert path.read_bytes() == expected


def seed_protected_engine_file():
    from woltspace import native_migration, native_service_config

    config = native_service_config.load()
    principal = native_migration._derived(LODGE, "alpha")
    path = config.workspaces / principal / "w/.claude"
    assert path.is_dir() and not path.is_symlink()
    target = path / "protected.txt"
    private(target, b"protected engine setting\n")
    os.chown(target, config.worker.uid, config.worker.gid)


def report_file_only_turn(*, again):
    from woltspace import (
        native_migration,
        native_service_config,
        protected_backup,
        protected_launcher,
)

    assert os.geteuid() == 0
    principal = native_migration._derived(LODGE, "gen-claude")
    control = protected_launcher.ENGINE_STATE / principal / GENERATED_CLAUDE_THREAD / "control"
    fixture = claude_fixture()
    phases = fixture.TURN_PHASES

    def report(label):
        print(f"::notice::broker-smoke phase=box-claude-{label} line=1", file=sys.stderr)

    try:
        with protected_backup._archive_input(control / "claude-turn-phase") as receipt:
            phase = json.loads(receipt.read(512))
        if type(phase) is not dict or phase.keys() != phases.keys() | {"manifest"} or any(
            phase[name] not in allowed for name, allowed in phases.items()
        ):
            raise ValueError
        manifest = phase["manifest"]
        if phase["validation"] == "tools":
            if type(manifest) is not str or not fixture.MANIFEST_LABEL.fullmatch(manifest):
                raise ValueError
        elif manifest is not None:
            raise ValueError
    except (OSError, ValueError, RecursionError):
        report("turn-no-receipt")
    else:
        for name in phases:
            if name == "validation" and manifest is not None:
                report(f"tools-{manifest}")
            else:
                report(f"{name}-{phase[name]}")

    config = native_service_config.load()
    assert config.box
    project = config.workspaces / principal / "w/project"
    target = "claude-resumed" if again else "claude-continued"
    expected = b"claude edit\n"
    try:
        if project.is_symlink():
            raise ValueError
        with protected_backup._archive_input(project / target) as edit:
            exact = os.fstat(edit.fileno()).st_uid == config.worker.uid and edit.read(len(expected) + 1) == expected
        label = "exact" if exact else "other"
    except FileNotFoundError:
        label = "missing"
    except (OSError, ValueError):
        label = "other"
    report(f"edit-{label}")


def check_file_only_exec(*, probe=False):
    from woltspace import (
        claude_exec_guard,
        native_migration,
        protected_claude,
        protected_launcher,
)

    assert os.geteuid() == 0
    if probe:
        code = """import errno, os
try:
    os.execve('/usr/bin/true', ['true'], {})
except OSError as error:
    assert error.errno == errno.EPERM
    print('exec-refused', flush=True)
    input()
"""
        with (claude_exec_guard.guard() as guard,
              protected_claude.terminal([sys.executable, "-I", "-c", code], {}, lambda: None,
                                        exec_guard=guard) as master):
            protected_claude.observe(master, b"exec-refused", 5, threading.Event())
            assert guard.refused == 1
        return
    principal = native_migration._derived(LODGE, "gen-claude")
    path = protected_launcher.ENGINE_STATE / principal / GENERATED_CLAUDE_THREAD / "control/claude-exec-count"
    try:
        count = path.read_bytes()
    except FileNotFoundError:
        count = b""
    if re.fullmatch(rb"[0-9]{1,3}\n", count):
        print(f"::notice::broker-smoke phase=box-claude-exec-refused-{int(count)} line=1", file=sys.stderr)
    else:
        print("::notice::broker-smoke phase=box-claude-exec-no-count line=1", file=sys.stderr)


def plant_protected_controls():
    """Root, inside the protected workspace: the worker's controls in one generated wolt."""
    from woltspace import native_migration, native_service_config

    gen = generator()
    config = native_service_config.load()
    principal = native_migration._derived(LODGE, gen.plan()["wolts_order"][gen.PLANTED_INDEX])
    root = config.workspaces / principal / "w"
    assert root.is_dir() and not root.is_symlink()
    for relative, data in gen.PLANTED.items():
        target = root / relative
        for parent in reversed(target.relative_to(root).parents[:-1]):
            directory = root / parent
            if not os.path.lexists(directory):
                directory.mkdir(mode=0o700)
                os.chown(directory, config.worker.uid, config.worker.gid)
            assert directory.is_dir() and not directory.is_symlink()
        if os.path.lexists(target):
            assert target.is_file() and not target.is_symlink()
            target.unlink()
        private(target, data)
        target.chmod(0o755 if relative.endswith("pre-commit") else 0o600)
        os.chown(target, config.worker.uid, config.worker.gid)


def seed_file_only_mount_target():
    """Use a synthetic regular mountpoint for the chosen worker's AGENTS.md."""
    from woltspace import native_migration, native_service_config

    config = native_service_config.load()
    principal = native_migration._derived(LODGE, "gen-claude")
    root = config.workspaces / principal / "w"
    assert root.is_dir() and not root.is_symlink()
    target = root / "AGENTS.md"
    assert target.readlink() == Path("CLAUDE.md")
    target.unlink()
    private(target, b"Fixture instructions must stay hidden.\n")
    os.chown(target, config.worker.uid, config.worker.gid)


def offline(action):
    with offline_phase("box-offline-layout"):
        from woltspace import native_service

        assert os.geteuid() == 0 and Path("/proc/1").is_dir()
    if action == "migrate":
        with offline_phase("box-offline-prepare"):
            initialize()
    with offline_phase("box-offline-recipient"):
        recipient = subprocess.check_output(["/usr/bin/age-keygen", "-y", str(KEY)], text=True).strip()
    if action == "migrate":
        migrate_traced(recipient)
        with offline_phase("box-offline-engine-fixture"):
            seed_protected_engine_file()
        with offline_phase("box-offline-plant"):
            plant_protected_controls()
            seed_file_only_mount_target()
        with offline_phase("box-offline-enable"):
            private(native_service.MODE, native_service.ENABLED)
    else:
        assert action in ("interrupt", "convert")
        if action == "interrupt":
            with offline_phase("box-offline-disable"):
                assert native_service._enabled()
                native_service.MODE.write_bytes(native_service.DISABLED)
            with offline_phase("box-offline-interrupt"):
                convert(recipient, True)
        else:
            with offline_phase("box-offline-convert"):
                convert(recipient, False)


if __name__ == "__main__":
    action, = sys.argv[1:]
    if action == "report-codex-phase":
        report_codex_tool_phase()
    elif action == "check-claude-edit":
        check_claude_edit()
    elif action in ("file-only-exec-probe", "report-claude-exec"):
        check_file_only_exec(probe=action == "file-only-exec-probe")
    elif action in ("report-gen-claude-turn", "report-gen-claude-again-turn"):
        check_file_only_exec()
        report_file_only_turn(again=action == "report-gen-claude-again-turn")
    elif action == "gen-claude-again":
        assert os.geteuid() == 1000
        sys.exit(engine_turn("claude", "gen-claude", again=True))
    elif action == "report-claude-phase":
        report_claude_phase()
    elif action in ("seed", "codex", "claude", "gen-codex", "gen-claude"):
        assert os.geteuid() == 1000
        if action in ("codex", "claude"):
            sys.exit(engine_turn(action))
        elif action.startswith("gen-"):
            sys.exit(engine_turn(action[4:], action))
        else:
            seed()
    else:
        offline(action)
