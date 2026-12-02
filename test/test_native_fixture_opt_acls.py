import errno
import os
import runpy
import stat
import struct
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux POSIX ACLs")


def test_disposable_install_parent_restores_both_acls_and_mode(tmp_path):
    source = Path(__file__).with_name("native-service-fixture") / "opt-acls.py"
    change = runpy.run_path(str(source))["change"]
    parent, snapshot = tmp_path / "opt", tmp_path / "state"
    parent.mkdir(mode=0o777)
    parent.chmod(0o777)
    fields = ((1, 7, -1), (2, 6, 123456), (4, 7, -1), (16, 7, -1), (32, 7, -1))
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *row) for row in fields)
    names = ("system.posix_acl_access", "system.posix_acl_default")
    try:
        for name in names:
            os.setxattr(parent, name, acl)
    except OSError as error:
        if error.errno == errno.EOPNOTSUPP:
            pytest.skip("test filesystem does not support POSIX ACLs")
        raise
    initial = parent.stat()
    expected = initial.st_dev, initial.st_ino
    owner = initial.st_uid, initial.st_gid
    saved = {name: os.getxattr(parent, name) for name in names}

    with pytest.raises(ValueError, match="changed"):
        change("normalize", parent, (expected[0], expected[1] + 1), snapshot, owner=owner)
    assert not snapshot.exists()
    change("normalize", parent, expected, snapshot, owner=owner)
    assert stat.S_IMODE(parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    assert not set(names).intersection(os.listxattr(parent))
    child = parent / "child"
    child.touch(mode=0o644)
    assert not set(names).intersection(os.listxattr(child))
    change("restore", parent, expected, snapshot, owner=owner)
    assert stat.S_IMODE(parent.stat().st_mode) == stat.S_IMODE(initial.st_mode)
    assert {name: os.getxattr(parent, name) for name in names} == saved
