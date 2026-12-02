"""File-only policy for the isolated Claude pilot, before transport or lifecycle wiring."""

import json
import os
import stat
import struct
from pathlib import Path

from . import dummy_broker, native_workspace

TOOLS = frozenset(("Read", "Edit"))
CONTROL_NAMES = {
    ".claude": True, ".codex": True, ".agents": True, ".mcp.json": False,
    "CLAUDE.md": False, "AGENTS.md": False,
}
# Undo quarantine: the same table plus the pinned auto-load set. Every
# dot-entry at the wolt root (its HOME) is a control unless allowlisted; the allowlist is empty.
CONTROL_DIRS = frozenset({name for name, directory in CONTROL_NAMES.items() if directory} | {".git"})
CONTROL_FILES = frozenset({name for name, directory in CONTROL_NAMES.items() if not directory}
                          | {"CLAUDE.local.md", ".envrc", ".gitattributes", "sitecustomize.py", "usercustomize.py",
                             ".npmrc", ".yarnrc", ".yarnrc.yml", ".gitconfig"})
PACKAGE_DIRS = frozenset({".venv", "site-packages", "dist-packages"})  # .pth files there run at start-up
ROOT_ALLOWLIST = frozenset()
MODEL = "claude-sonnet-4-6"
MAX_EVENTS = 4096
MAX_INPUT = 1 << 20
MAX_REPLY = 2 << 20
MAX_CALLS = 4096


def launch_flags(conversation, *, resume):
    """Only a canonical conversation binding can enter the stock CLI argv."""
    if not dummy_broker.CHECKS["conversation"].fullmatch(conversation):
        raise ValueError("invalid Claude conversation binding")
    tools = "Read,Edit"
    return [
        "--bare", "--model", MODEL, "--tools", tools, "--allowedTools", tools,
        "--permission-mode", "dontAsk", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
        "--setting-sources", "", "--disable-slash-commands", "--resume" if resume else "--session-id", conversation,
    ]


def launch_environment(scratch, port):
    """Build the pilot environment without inheriting provider or discovery settings."""
    if not scratch.is_absolute() or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Claude environment refused")
    environment = {
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": "xterm-256color",
        "ANTHROPIC_API_KEY": "local-fixture",
        "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
    }
    environment.update(dict.fromkeys((
        "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
        "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
    ), str(scratch)))
    return environment


def validate_request(body):
    """Apply before forwarding each Messages request, including the first."""
    if len(body) > MAX_INPUT:
        raise ValueError("Claude request exceeds limit")
    request = json.loads(body, object_pairs_hook=dummy_broker._unique)
    if (not isinstance(request, dict) or request.get("model") != MODEL or request.get("stream") is not True
            or not isinstance(request.get("tools"), list)):
        raise ValueError("Claude request refused")
    tools = request["tools"]
    if (len(tools) != len(TOOLS) or any(not isinstance(tool, dict) or type(tool.get("name")) is not str
                                       or tool.get("type", "custom") != "custom" for tool in tools)
            or {tool["name"] for tool in tools} != TOOLS):
        raise ValueError("Claude tool manifest refused")
    return request


class PolicyDenied(Exception):
    """The only result classified as a trusted tool-policy denial."""

    def __init__(self, call_id):
        super().__init__("policy_denied")
        self.call_id = call_id


class FilePolicy:
    """Per-launch supervisor policy for complete, buffered Messages turns."""

    def __init__(self, wolt, project, *, observed_project=None, filtered=False):
        observed = project if observed_project is None else observed_project
        if (not wolt.is_absolute() or not project.is_relative_to(wolt) or project == wolt
                or observed.resolve(strict=True) != observed or not observed.is_dir()
                or any(part.startswith(".") for part in project.relative_to(wolt).parts)):
            raise ValueError("Claude project grant refused")
        self.project, self.observed_project = project, observed
        self.denied = set()
        self.filtered = filtered

    def allows(self, name, arguments):
        if name not in TOOLS or not isinstance(arguments, dict):
            return False
        raw = arguments.get("file_path")
        if not isinstance(raw, str) or not raw or any(ord(char) < 32 for char in raw):
            return False
        path = self.project / raw
        if self.filtered:
            normalized = Path(os.path.normpath(path))
            return normalized != self.project and normalized.is_relative_to(self.project)
        if ".." in path.parts or not path.is_relative_to(self.project):
            return False
        parts = path.relative_to(self.project).parts
        if not parts or any(part in CONTROL_NAMES or part.startswith(".") for part in parts):
            return False
        # Reject links at every component, even links resolving back into the grant.
        current = self.observed_project
        try:
            for part in parts:
                current /= part
                if stat.S_ISLNK(current.lstat().st_mode):
                    return False
        except FileNotFoundError:
            pass  # Write may create a new ordinary file.
        except OSError:
            return False
        return True

    def exchange(self, body, forward):
        """Call the supervisor's fixed provider callback once; return only checked SSE."""
        validate_request(body)
        status, result = forward(body)
        if status != 200:
            raise ValueError("Claude provider request failed")
        if not isinstance(result, bytes) or len(result) > MAX_REPLY:
            raise ValueError("Claude provider response exceeds limit")
        result_for_parse = result.replace(b"\r\n", b"\n")
        if not result_for_parse.endswith(b"\n\n"):
            raise ValueError("incomplete Claude response")

        def events():
            for frame in result_for_parse[:-2].split(b"\n\n"):
                lines = frame.split(b"\n")
                if len(lines) != 2 or not lines[0].startswith(b"event: ") or not lines[1].startswith(b"data: "):
                    raise ValueError("invalid Claude SSE frame")
                event = json.loads(lines[1][6:], object_pairs_hook=dummy_broker._unique)
                if not isinstance(event, dict) or event.get("type") != lines[0][7:].decode("ascii"):
                    raise ValueError("Claude SSE event differs")
                yield event

        self.validate_response(events())
        return result

    def validate_response(self, events):
        """Validate the buffered tool blocks before any response bytes reach Claude."""
        try:
            self._validate_response(events)
        except (AttributeError, KeyError, TypeError) as error:
            raise ValueError("invalid Claude response shape") from error

    def _validate_response(self, events):
        calls, open_blocks, seen = {}, {}, set()
        saw_start = saw_stop = False
        for count, event in enumerate(events, 1):
            if count > MAX_EVENTS or saw_stop or not isinstance(event, dict):
                raise ValueError("invalid Claude response framing")
            kind = event.get("type")
            if kind == "error":
                raise ValueError("Claude provider stream failed")
            if kind == "message_start" and count == 1 and event["message"].get("content") == []:
                saw_start = True
            elif not saw_start:
                raise ValueError("invalid Claude response start")
            elif kind == "message_stop":
                saw_stop = True
            elif kind == "content_block_start":
                index, block = event["index"], event["content_block"]
                if type(index) is not int or index < 0 or index in seen or block.get("type") not in {"tool_use", "text"}:
                    raise ValueError("invalid Claude content block")
                seen.add(index)
                open_blocks[index] = (block, [])
            elif kind == "content_block_delta":
                block, fragments = open_blocks[event["index"]]
                delta = event["delta"]
                if block["type"] == "tool_use" and delta.get("type") == "input_json_delta":
                    fragments.append(delta["partial_json"])
                elif block["type"] != "text" or delta.get("type") != "text_delta":
                    raise ValueError("invalid Claude content delta")
            elif kind == "content_block_stop":
                block, fragments = open_blocks.pop(event["index"])
                if block["type"] == "tool_use":
                    calls[event["index"]] = (block, fragments)
            elif kind not in {"message_delta", "ping"}:
                raise ValueError("unknown Claude response event")
        if not saw_stop or open_blocks:
            raise ValueError("incomplete Claude response")
        for block, fragments in calls.values():
            call_id = block.get("id")
            if not isinstance(call_id, str) or not 0 < len(call_id) <= 128:
                raise ValueError("invalid Claude call identity")
            if call_id in self.denied:
                raise PolicyDenied(call_id)
            if fragments and block.get("input") != {}:
                raise ValueError("ambiguous Claude tool input")
            inputs = "".join(fragments)
            if len(inputs) > MAX_INPUT:
                raise ValueError("Claude tool input exceeds limit")
            arguments = json.loads(inputs, object_pairs_hook=dummy_broker._unique) if inputs else block.get("input")
            if not self.allows(block.get("name"), arguments):
                if len(self.denied) >= MAX_CALLS:
                    raise ValueError("Claude policy denial budget exhausted")
                self.denied.add(call_id)
                raise PolicyDenied(call_id)


def workspace_grants(wolt, project, scratch, history):
    """The scratch grant is separate from the exact project and rollout."""
    if (not project.is_relative_to(wolt) or project == wolt or scratch.is_relative_to(wolt)
            or wolt.is_relative_to(scratch)
            or not history.is_relative_to(wolt) or history.is_relative_to(project)
            or any(not path.is_absolute() or ".." in path.parts for path in (wolt, project, scratch, history))
            or any(part.startswith(".") for part in project.relative_to(wolt).parts)):
        raise ValueError("Claude workspace grants refused")
    for path, check in ((wolt, stat.S_ISDIR), (project, stat.S_ISDIR), (scratch, stat.S_ISDIR), (history, stat.S_ISREG)):
        if path.resolve(strict=True) != path or not check(path.lstat().st_mode):
            raise ValueError("Claude workspace object refused")
    return scratch, (history, project)


def executable_reads(binary):
    """Allow only the executable and its checked ELF64 interpreter, if present."""
    native_workspace.protected(binary)
    with binary.open("rb") as stream:
        header = stream.read(64)
        if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
            raise ValueError("invalid Claude ELF executable")
        offset, = struct.unpack_from("<Q", header, 32)
        stride, count = struct.unpack_from("<HH", header, 54)
        if stride != 56 or not 0 < count <= 128 or offset < len(header):
            raise ValueError("invalid Claude ELF program table")
        stream.seek(offset)
        table = stream.read(stride * count)
        if len(table) != stride * count:
            raise ValueError("truncated Claude ELF program table")
        interpreters = []
        for index in range(0, len(table), stride):
            kind, _, position, _, _, size = struct.unpack_from("<IIQQQQ", table, index)
            if kind == 3:  # PT_INTERP
                interpreters.append((position, size))
        if not interpreters:
            return (binary,)
        if len(interpreters) != 1 or not 2 <= interpreters[0][1] <= 4096:
            raise ValueError("invalid Claude ELF interpreter")
        position, size = interpreters[0]
        stream.seek(position)
        value = stream.read(size)
    if len(value) != size or value[-1:] != b"\x00" or b"\x00" in value[:-1]:
        raise ValueError("invalid Claude ELF interpreter")
    path = Path(os.fsdecode(value[:-1]))
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("invalid Claude ELF interpreter path")
    loader = path.resolve(strict=True)
    native_workspace.protected(path)
    if not stat.S_ISREG(loader.lstat().st_mode):
        raise ValueError("invalid Claude ELF interpreter object")
    return binary, loader


def apply_workspace_fence(fence, port, binary, settings, wolt, project, scratch, history, *, project_grant=None):
    """Apply the file-only fixture fence to the scoped workspace objects."""
    scratch, writable = workspace_grants(wolt, project, scratch, history)
    if project_grant is not None:
        writable = (history, project_grant)
    fence(scratch, port, executable_reads(binary), folders=(settings,), writable=writable, file_only=True)


def mount_controls(kernel, view, wolt, project, *, worker, filtered=False):
    """Mount reviewed entries over a disposable copy, including absent names.

    Run before identity drop, inside the private namespace with exclusive ownership
    of this workspace copy. The view supplies reviewed entries or empty placeholders.
    """
    if project == wolt or not project.is_relative_to(wolt) or any(
        part.startswith(".") for part in project.relative_to(wolt).parts
    ):
        raise ValueError("Claude control root refused")
    if (view.resolve(strict=True) != view or view.is_relative_to(wolt) or wolt.is_relative_to(view)):
        raise ValueError("Claude control view refused")
    native_workspace.protected(view)
    bases = (("wolt", wolt),) if filtered else (("wolt", wolt), ("project", project))
    for label, base in bases:
        if base != base.resolve(strict=True):
            raise ValueError("Claude control root refused")
        for name, directory in CONTROL_NAMES.items():
            source, target = view / label / name, base / name
            native_workspace.protected(source)
            want = stat.S_ISDIR if directory else stat.S_ISREG
            if not want(source.lstat().st_mode) or (directory and native_workspace._has_nested_mount(source)):
                raise ValueError("Claude control source refused")
            if not os.path.lexists(target):
                if directory:
                    target.mkdir(mode=0o755)
                    fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                else:
                    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644)
                try:
                    os.fchown(fd, *worker)
                finally:
                    os.close(fd)
            if not want(target.lstat().st_mode):
                raise ValueError("Claude control target refused")
            kernel.mount(os.fsencode(source), os.fsencode(target), native_workspace.BIND)
            native_workspace._remount_workspace(kernel, target, read_only=True)
            if (native_workspace._identity(target.lstat()) != native_workspace._identity(source.lstat())
                    or not os.statvfs(target).f_flag & os.ST_RDONLY):
                raise ValueError("Claude read-only control mount refused")


def control_unit(parts, *, exempt=()):
    """The control unit a wolt-relative path belongs to, or None.

    Units are matched by name on every component: a root dot-entry, a nested engine or
    agent directory, the whole .git, VS Code tasks and settings, a .pth under .venv, or a
    pinned auto-load file. exempt names the one verified history root.
    """
    parts = tuple(parts)
    if not parts:
        return None
    if parts[0].startswith(".") and parts[0] not in ROOT_ALLOWLIST and parts[0] not in exempt:
        return parts[:1]
    for index, part in enumerate(parts):
        if part in CONTROL_DIRS or part in CONTROL_FILES:
            # A file-style control replaced by a directory takes its whole subtree with it.
            return parts[:index + 1]
        if part == ".vscode" and index + 1 < len(parts) and parts[index + 1] in ("tasks.json", "settings.json"):
            return parts[:index + 2]
        if part in PACKAGE_DIRS and parts[-1].endswith(".pth"):
            return parts
    return None
