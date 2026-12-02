"""Run inside a disposable, networkless container made from the selected digest."""
import ast
import os
from pathlib import Path
import re
import stat
import subprocess


TOOLS = Path("/opt/woltspace/tools/woltspace")
PYTHON = Path("/usr/local/bin/woltspace-python")
MARKERS = (
    "/etc/woltspace/stock-fixture",
    "/etc/woltspace/broker-dummy",
    "/usr/local/lib/woltspace-stock-fixture",
    "/opt/fixture",
    "/fixture",
)
SWITCHES = {"BOX_STARTUP_DIAGNOSTICS", "SPAWN_PROBE", "WOLTSPACE_NATIVE_FIXTURE_DIAGNOSTICS"}
ACLS = {"system.posix_acl_access", "system.posix_acl_default"}


def trusted(path, checked, links=0):
    if path in checked:
        return
    if links > 40:
        raise ValueError
    if path != path.parent:
        trusted(path.parent, checked, links)
    info = path.lstat()
    if (info.st_uid, info.st_gid) != (0, 0):
        raise ValueError
    if stat.S_ISLNK(info.st_mode):
        target = path.readlink()
        # Keep each lexical component visible to the ancestry check.
        trusted(path.parent / target, checked, links + 1)
    elif (not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
          or info.st_mode & 0o022 or ACLS.intersection(os.listxattr(path))):
        raise ValueError
    checked.add(path)


def walk_error(error):
    raise error


def trusted_layout(root, package):
    checked = set()
    for name in ("/bin/sh", "/usr/bin/python3", "/usr/bin/tini", "/usr/local/bin/woltspace", PYTHON,
                 TOOLS / "bin/python", TOOLS / "pyvenv.cfg", "/workspace/woltspace",
                 "/etc/profile.d/woltspace-path.sh", "/etc/tmux.conf",
                 "/etc/woltspace/isolation.json", "/etc/woltspace/isolation-mode",
                 "/etc/woltspace/accounts.json", "/etc/claude-code/managed-settings.json",
                 "/usr/local/share/woltspace/protected-box", "/opt/claude/claude"):
        trusted(root / Path(name).relative_to("/"), checked)
    for module in ("native_service", "broker_startup", "protected_launcher", "protected_stock", "protected_claude"):
        trusted(package / f"{module}.py", checked)
    venv = root / TOOLS.relative_to("/")
    libraries = set()
    for name in ("lib", "lib64", "usr/lib", "usr/local/lib"):
        path = root / name
        if os.path.lexists(path):
            trusted(path, checked)
            libraries.add(path.resolve(strict=True))
    for tree in {venv, (venv / "bin/python").resolve().parent.parent, *libraries}:
        trusted(tree, checked)
        for directory, dirs, files in os.walk(tree, onerror=walk_error):
            for name in (*dirs, *files):
                trusted(Path(directory) / name, checked)

    return len(checked)


def fixture_status(root, package):
    markers_clear = not any(os.path.lexists(root / name[1:]) for name in MARKERS)
    switches_clear = not SWITCHES.intersection(os.environ)
    assignment = re.compile(r"(?m)^\s*(?:export\s+)?(?:" + "|".join(sorted(SWITCHES)) + r")\s*=")
    for path in (root / "etc/profile", *(root / "etc/profile.d").glob("*.sh")):
        if path.is_file() and assignment.search(path.read_text()):
            switches_clear = False
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id in SWITCHES:
                # Reads of a switch name are allowed. Assignments are not.
                switches_clear = False
    return markers_clear, switches_clear


def main():
    root = Path("/")
    packages = list((root / TOOLS.relative_to("/")).glob("lib/python*/site-packages/woltspace"))
    if len(packages) != 1:
        raise ValueError
    package, = packages
    markers, switches = fixture_status(root, package)
    print(f"image_markers_absent={'yes' if markers else 'no'}")
    print(f"image_debug_switches_absent={'yes' if switches else 'no'}")
    try:
        count = trusted_layout(root, package)
    except (OSError, RuntimeError, ValueError):
        print("image_trust_ok=no")
        print("image_fixture_free_dispatch=no")
        return 1
    print(f"image_trusted_paths={count}")
    print("image_trust_ok=yes")
    # This revision's native launcher requires stock_enabled() in serve().
    # Check the installed entry point can load and report the missing route
    # explicitly. An import or startup refusal is not a dispatch smoke test.
    result = subprocess.run(
        [str(PYTHON), "-IB", "-m", "woltspace.protected_launcher"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}, timeout=15,
    )
    print(f"image_launcher_loads={'yes' if result.returncode == 2 else 'no'}")
    print("image_fixture_free_dispatch=no")
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, SyntaxError, subprocess.SubprocessError):
        raise SystemExit(1) from None
