"""Link compatibility for a stopped Box copy."""
import os
import re
import stat
from collections import deque
from pathlib import Path

from . import broker_startup

DISTRIBUTION = Path("/usr/local/lib/node_modules/@openai/codex")
GIT_OBJECT = re.compile(
    r"dev/(?:[^/]+/)*\.git/objects/(?:"
    r"[0-9a-f]{2}/(?:[0-9a-f]{38}|[0-9a-f]{62})|"
    r"pack/pack-(?:[0-9a-f]{40}|[0-9a-f]{64})\.(?:pack|idx|rev|bitmap|mtimes))"
)
RUNTIME = re.compile(r"\.codex/tmp/(arg0|path0)(?:-linux)?/codex-\1[A-Za-z0-9]+/([^/]+)")
SKILL = re.compile(r"\.(?:claude|agents)/skills/(lodge-[a-z0-9]+(?:-[a-z0-9]+)*)")
NATIVE_LOCATOR = re.compile(r"native/[0-9a-f]{20}/app\.sock")
NATIVE_SOCKET = re.compile(r"/tmp/codex-daemon-(?:0|[1-9][0-9]*)/[0-9a-f]{64}")
VENDOR = {"x64": "x86_64", "arm64": "aarch64"}


def refuse(scope, path):
    relative = str(path)
    location = "/".join(part for part in (scope, relative) if part not in ("", "."))
    raise ValueError(f"unsupported Box link at {location}") from None


def check_catalog_alias(name, link):
    # Keep the existing relative publication aliases in the catalog.
    target = os.path.normpath(link)
    if name == ".codex" or os.path.isabs(target) or target == ".." or target.startswith("../"):
        refuse("", name)


def _runtime_target(path, link):
    match = RUNTIME.fullmatch(path)
    if match is None:
        return None
    slot, tool = match.groups()
    if slot == "arg0" and tool in {"apply_patch", "applypatch", "codex-linux-sandbox"}:
        suffix = "bin/codex"
    elif slot == "path0" and tool == "rg":
        suffix = "codex-path/rg"
    else:
        return None
    for package, arch in VENDOR.items():
        target = DISTRIBUTION / f"node_modules/@openai/codex-linux-{package}/vendor/{arch}-unknown-linux-musl/{suffix}"
        if link == str(target):
            broker_startup.protected(target)
            if target.resolve(strict=True).is_relative_to(DISTRIBUTION) and target.is_file() and os.access(target, os.X_OK):
                return target
    return None


def _resolve(root, logical, relative):
    """Follow links entirely within one source, including after its custody rename."""
    pending = deque(relative.split("/"))
    resolved = []
    hops = 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                raise ValueError
            resolved.pop()
            continue
        current = root.joinpath(*resolved, part)
        mode = current.lstat().st_mode
        if stat.S_ISLNK(mode):
            hops += 1
            if hops > 40:
                raise ValueError
            link = os.readlink(current)
            if os.path.isabs(link):
                link = Path(link).relative_to(logical).as_posix()
                resolved.clear()
            pending.extendleft(reversed(link.split("/")))
        else:
            if pending and not stat.S_ISDIR(mode):
                raise ValueError
            resolved.append(part)
    return resolved


def shared_skill(path, link):
    """Match the relative reference emitted by lodge_skills._sync_directory."""
    match = SKILL.fullmatch(path)
    return (match is not None and len(match[1]) <= 64
            and link == f"../../../.space/shared-skills/{match[1]}")


def classify(root, path, link, scope, *, logical=None, runtime_path=None, private=False):
    """Return the portable target, plus any generated executable needed on copy."""
    logical = root if logical is None else logical
    if scope == ".space" and NATIVE_LOCATOR.fullmatch(path) and NATIVE_SOCKET.fullmatch(link):
        return None, None
    if not scope.startswith(".") and shared_skill(path, link):
        return (None if private else link), None
    try:
        runtime_path = path if runtime_path is None else runtime_path
        if RUNTIME.fullmatch(runtime_path):
            runtime = _runtime_target(runtime_path, link)
            if runtime is None:
                raise ValueError
            return None, runtime
        parent = Path(path).parent
        if os.path.isabs(link):
            target = Path(link).relative_to(logical)
            normalized = Path(os.path.normpath(target))
            if _resolve(root, logical, target.as_posix()) != _resolve(root, logical, normalized.as_posix()):
                raise ValueError
            return os.path.relpath(normalized, parent), None
        _resolve(root, logical, f"{parent}/{link}")
        return link, None
    except (OSError, RuntimeError, ValueError):
        refuse(scope, path)
