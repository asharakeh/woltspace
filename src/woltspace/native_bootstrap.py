"""Check the native service environment before loading any installed package."""

import os
import stat
import sys
from pathlib import Path

INSTALL_ROOT = Path("/opt/woltspace")
SYSTEM_PYTHON = Path("/usr/bin/python3")
POSIX_ACLS = frozenset({"system.posix_acl_access", "system.posix_acl_default"})


class _UnsafeInstallation(ValueError):
    def __init__(self, category):
        super().__init__("native Python installation is unavailable")
        self.category = category


def _trusted(path):
    info = path.lstat()
    if (info.st_uid, info.st_gid) != (0, 0):
        raise _UnsafeInstallation("tree-owner")
    if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o6022:
        raise _UnsafeInstallation("tree-mode")
    if POSIX_ACLS.intersection(os.listxattr(path, follow_symlinks=False)):
        raise _UnsafeInstallation("tree-acl")
    return info


def _trusted_path(path):
    for anchor in reversed(path.parents):
        if not stat.S_ISDIR(_trusted(anchor).st_mode):
            raise _UnsafeInstallation("ancestor-type")
    return _trusted(path)


def _raise_error(error):
    raise error


def verify_tree(root=INSTALL_ROOT, system_python=SYSTEM_PYTHON):
    """Accept a root-built venv using the distribution Python and private packages."""
    if not stat.S_ISDIR(_trusted_path(root).st_mode):
        raise _UnsafeInstallation("root-type")
    interpreter = system_python.resolve(strict=True)
    _trusted_path(system_python)
    if not stat.S_ISREG(_trusted_path(interpreter).st_mode):
        raise _UnsafeInstallation("system-python")
    bin_dir = root / "bin"
    allowed_links = {bin_dir / "python", bin_dir / "python3", bin_dir / interpreter.name}
    for directory, subdirs, names in os.walk(root, onerror=_raise_error):
        for name in [*subdirs, *names]:
            path = Path(directory) / name
            mode = _trusted(path).st_mode
            if stat.S_ISLNK(mode):
                link = Path(os.readlink(path))
                if ".." in link.parts:
                    raise _UnsafeInstallation("link-parent")
                direct = path.parent / link
                if (not direct.is_relative_to(root)
                        and (path not in allowed_links or direct not in {system_python, interpreter})):
                    raise _UnsafeInstallation("link-escape")
                target = path.resolve(strict=True)
                interpreter_alias = path.parent == bin_dir and direct in allowed_links
                if (not target.is_relative_to(root)
                        and (target != interpreter or (path not in allowed_links and not interpreter_alias))):
                    raise _UnsafeInstallation("link-target")
            elif not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise _UnsafeInstallation("tree-type")
    python = bin_dir / "python"
    if not python.is_file() or not python.stat().st_mode & 0o100:
        raise _UnsafeInstallation("venv-python")

    settings = root / "pyvenv.cfg"
    if not stat.S_ISREG(settings.lstat().st_mode):
        raise _UnsafeInstallation("settings-type")
    with settings.open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise _UnsafeInstallation("settings-size")
    values = {}
    for line in raw.decode().splitlines():
        key, separator, value = line.partition("=")
        key = key.strip().lower()
        if not key or not separator or key in values:
            raise _UnsafeInstallation("settings-format")
        values[key] = value.strip()
    if values.get("home") != str(system_python.parent):
        raise _UnsafeInstallation("settings-home")
    if values.get("include-system-site-packages") != "false":
        raise _UnsafeInstallation("settings-site")
    return python


def main(args):
    if args not in (["check-mode"], ["serve"], ["setup"], ["uninstall"]) or os.geteuid() != 0:
        return 255
    try:
        if not stat.S_ISREG(_trusted_path(Path(__file__).absolute()).st_mode):
            raise _UnsafeInstallation("self-file")
        python = verify_tree()
        command = ["woltspace.native_service"]
        if args == ["check-mode"]:
            command.extend(args)
        elif args != ["serve"]:
            command = ["woltspace", "isolation-service", *args]
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        if args == ["serve"] and "NOTIFY_SOCKET" in os.environ:
            environment["NOTIFY_SOCKET"] = os.environ["NOTIFY_SOCKET"]
        os.execve(python, [str(python), "-IB", "-m", *command], environment)
    except (OSError, ValueError, RuntimeError) as error:
        message = "Native Python installation is unavailable"
        if args == ["check-mode"] and os.environ.get("WOLTSPACE_NATIVE_FIXTURE_DIAGNOSTICS") == "1":
            category = error.category if isinstance(error, _UnsafeInstallation) else "unclassified"
            message += f" ({category})"
        print(message, file=sys.stderr)
    return 255


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
