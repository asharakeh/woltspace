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
    monkeypatch.setattr(os, "listxattr", lambda *_, **__: [], raising=False)
    monkeypatch.setattr(boot, "_trusted_path", lambda path: boot._trusted(path))
    return prefix, python


@pytest.mark.parametrize(("entry", "attribute"), [
    (".", "system.posix_acl_default"), ("lib/configured.pth", "system.posix_acl_access"),
])
def test_bootstrap_refuses_posix_acl_even_with_safe_mode_bits(installation, monkeypatch, entry, attribute):
    prefix, python = installation

    def attributes(path, *, follow_symlinks):
        assert not follow_symlinks
        return [attribute] if path == prefix / entry else []

    monkeypatch.setattr(os, "listxattr", attributes)
    with pytest.raises(boot._UnsafeInstallation) as error:
        boot.verify_tree(prefix, python)
    assert error.value.category == "tree-acl"


@pytest.mark.parametrize("defect", [
    None, "writable-file", "writable-directory", "set-id", "fifo", "home", "system-site", "duplicate-home",
    "outside-link", "indirect-python", "relative-escape", "linked-settings",
])
def test_root_environment_is_checked_before_use(installation, defect):
    prefix, python = installation
    library = prefix / "lib"
    settings = prefix / "pyvenv.cfg"
    if defect == "writable-file":
        (library / "configured.pth").chmod(0o664)
    elif defect == "writable-directory":
        library.chmod(0o777)
    elif defect == "set-id":
        (library / "configured.pth").chmod(0o4644)
    elif defect == "fifo":
        os.mkfifo(library / "pipe")
    elif defect == "home":
        settings.write_text("home = /untrusted/bin\ninclude-system-site-packages = false\n")
    elif defect == "system-site":
        settings.write_text(f"home = {python.parent}\ninclude-system-site-packages = true\n")
    elif defect == "duplicate-home":
        settings.write_text(f"home = {python.parent}\ninclude-system-site-packages = false\nhome = {python.parent}\n")
    elif defect == "outside-link":
        (library / "other.pth").symlink_to(python)
    elif defect == "indirect-python":
        other = prefix.parent / "other"
        other.symlink_to(python)
        (prefix / "bin" / "python3").unlink()
        (prefix / "bin" / "python3").symlink_to(other)
    elif defect == "relative-escape":
        (prefix.parent / "external").touch()
        (library / "other").symlink_to("../../external")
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


def test_venv_bin_alias_may_point_to_the_vetted_interpreter(installation):
    prefix, python = installation
    (prefix / "bin" / "𝜋thon").symlink_to("python3")
    assert boot.verify_tree(prefix, python) == prefix / "bin" / "python"


def test_venv_alias_outside_bin_may_not_resolve_to_a_system_interpreter(installation):
    prefix, python = installation
    (prefix / "lib" / "outside").symlink_to(prefix / "bin" / "python3")
    with pytest.raises(boot._UnsafeInstallation) as error:
        boot.verify_tree(prefix, python)
    assert error.value.category == "link-target"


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


@pytest.mark.parametrize(("action", "diagnostics", "suffix"), [
    ("check-mode", "1", " (tree-mode)"), ("check-mode", "", ""), ("serve", "1", ""),
])
def test_validation_diagnostics_are_fixed_and_fixture_only(monkeypatch, capsys, action, diagnostics, suffix):
    def bad_tree():
        raise boot._UnsafeInstallation("tree-mode")

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot, "_trusted_path", lambda _: SimpleNamespace(st_mode=0o100644))
    monkeypatch.setattr(boot, "verify_tree", bad_tree)
    monkeypatch.setenv("WOLTSPACE_NATIVE_FIXTURE_DIAGNOSTICS", diagnostics)
    assert boot.main([action]) == 255
    assert capsys.readouterr().err == f"Native Python installation is unavailable{suffix}\n"


def test_bootstrap_refuses_before_import_when_its_own_file_is_not_regular(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot, "_trusted_path", lambda _: SimpleNamespace(st_mode=0o120777))
    monkeypatch.setattr(boot, "verify_tree", lambda: pytest.fail("untrusted bootstrap examined installation"))
    assert boot.main(["serve"]) == 255


@pytest.mark.parametrize(("uid", "args"), [(1000, ["serve"]), (0, ["unknown"])])
def test_bootstrap_refuses_unapproved_invocations_without_accessing_files(monkeypatch, uid, args):
    monkeypatch.setattr(os, "geteuid", lambda: uid)
    monkeypatch.setattr(boot, "_trusted_path", lambda _: pytest.fail("unexpected file access"))
    assert boot.main(args) == 255


@pytest.mark.parametrize("action", ["setup", "uninstall", "check-mode", "serve"])
def test_bootstrap_exec_isolated_environment(monkeypatch, action):
    interpreter = Path("/fixture/bin/python")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot, "_trusted_path", lambda _: SimpleNamespace(st_mode=0o100644))
    monkeypatch.setattr(boot, "verify_tree", lambda: interpreter)
    monkeypatch.setenv("NOTIFY_SOCKET", "@fixture")
    monkeypatch.setenv("PYTHONPATH", "/unexpected")
    monkeypatch.setenv("PATH", "/unexpected")

    def verified_exec(path, argv, environment):
        assert path == interpreter
        tail = ["woltspace", "isolation-service", action]
        if action in {"check-mode", "serve"}:
            tail = ["woltspace.native_service", *([action] if action == "check-mode" else [])]
        assert argv == [str(interpreter), "-IB", "-m", *tail]
        assert environment == {
            "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", **({"NOTIFY_SOCKET": "@fixture"} if action == "serve" else {}),
        }
        raise SystemExit(0)

    monkeypatch.setattr(os, "execve", verified_exec)
    with pytest.raises(SystemExit) as result:
        boot.main([action])
    assert result.value.code == 0
