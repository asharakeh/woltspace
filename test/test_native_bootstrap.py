import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from woltspace import native_bootstrap as boot


@pytest.fixture
def installation(tmp_path, monkeypatch):
    prefix = tmp_path / "installed"
    binary = prefix / "bin"
    library = prefix / "lib"
    system = tmp_path / "system" / "bin"
    for directory in (binary, library, system):
        directory.mkdir(parents=True)
    python = system / "python3"
    python.write_bytes(b"fixture")
    python.chmod(0o755)
    (binary / "python3").symlink_to(python)
    (binary / "python").symlink_to("python3")
    (prefix / "lib64").symlink_to("lib")
    (library / "configured.pth").write_text("import fixture\n")
    (prefix / "pyvenv.cfg").write_text(f"home = {system}\ninclude-system-site-packages = false\n")
    real_lstat = Path.lstat

    def root_stat(path):
        info = real_lstat(path)
        return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_gid=0)

    monkeypatch.setattr(Path, "lstat", root_stat)
    monkeypatch.setattr(boot, "_trusted_path", lambda path: boot._trusted(path))
    return prefix, python


@pytest.mark.parametrize("defect", [
    None, "writable-file", "writable-directory", "home", "system-site", "duplicate-home",
    "outside-link", "indirect-python", "linked-settings",
])
def test_root_environment_is_checked_before_use(installation, defect):
    prefix, python = installation
    library = prefix / "lib"
    settings = prefix / "pyvenv.cfg"
    if defect == "writable-file":
        (library / "configured.pth").chmod(0o664)
    elif defect == "writable-directory":
        library.chmod(0o777)
    elif defect == "home":
        settings.write_text("home = /untrusted/bin\ninclude-system-site-packages = false\n")
    elif defect == "system-site":
        settings.write_text(f"home = {python.parent}\ninclude-system-site-packages = true\n")
    elif defect == "duplicate-home":
        settings.write_text(f"home = {python.parent}\ninclude-system-site-packages = false\nhome = /other\n")
    elif defect == "outside-link":
        (library / "other.pth").symlink_to(python)
    elif defect == "indirect-python":
        other = prefix.parent / "other"
        other.symlink_to(python)
        (prefix / "bin" / "python3").unlink()
        (prefix / "bin" / "python3").symlink_to(other)
    elif defect == "linked-settings":
        (prefix / "replacement.cfg").write_bytes(settings.read_bytes())
        settings.unlink()
        settings.symlink_to("replacement.cfg")
    if defect:
        with pytest.raises(ValueError, match="installation is unavailable"):
            boot.verify_tree(prefix, python)
    else:
        assert boot.verify_tree(prefix, python) == prefix / "bin" / "python"


def test_bootstrap_refuses_a_nonroot_owned_file(tmp_path, monkeypatch):
    path = tmp_path / "package.pth"
    monkeypatch.setattr(Path, "lstat", lambda _: SimpleNamespace(st_mode=0o100644, st_uid=1000, st_gid=1000))
    with pytest.raises(ValueError, match="installation is unavailable"):
        boot._trusted(path)


def test_bootstrap_refuses_an_ancestor_symlink(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    monkeypatch.setattr(boot, "_trusted", Path.lstat)
    with pytest.raises(ValueError, match="installation is unavailable"):
        boot._trusted_path(alias / "installation")


def test_invalid_installation_never_executes_installed_code(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot, "_trusted_path", lambda _: SimpleNamespace(st_mode=0o100644))
    monkeypatch.setattr(boot, "verify_tree", lambda: (_ for _ in ()).throw(ValueError("private detail")))
    monkeypatch.setattr(os, "execve", lambda *_: pytest.fail("unvalidated packages loaded"))
    assert boot.main(["serve"]) == 255
    assert capsys.readouterr().err == "Native Python installation is unavailable\n"
