import os
import socket
import struct
from types import SimpleNamespace

import pytest

from woltspace import native_start_guard as gate


@pytest.mark.parametrize(("enrolled", "enabled", "latch", "accepted"), [
    (False, False, False, True), (False, True, True, False), (True, False, True, False),
    (True, True, False, False), (True, True, True, True),
])
def test_native_start_modes_require_the_host_marker_and_authenticated_supervisor(
    tmp_path, monkeypatch, enrolled, enabled, latch, accepted,
):
    monkeypatch.setattr(gate, "required", lambda _root: enrolled)
    monkeypatch.setattr(gate, "from_supervisor", lambda: latch)
    assert gate.admit(tmp_path, opt_in=enabled) is accepted


def test_enrollment_is_resolved_by_canonical_path_and_fails_on_unsafe_contents(tmp_path, monkeypatch):
    authority, data = tmp_path / "authority", tmp_path / "data"
    authority.mkdir()
    data.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(data, target_is_directory=True)
    monkeypatch.setattr(gate, "ENROLLED", authority)
    monkeypatch.setattr(gate.broker_startup, "protected", lambda _path: None)
    assert not gate.required(data)
    marker = gate._marker(data)
    marker.write_bytes(gate.MARKER)
    observed = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100644, st_nlink=1)
    with monkeypatch.context() as isolated:
        isolated.setattr(gate.os, "fstat", lambda _fd: observed)
        assert gate.required(data) and gate.required(alias)
        marker.write_bytes(gate.MARKER + b"other")
        with pytest.raises(ValueError, match="native enrollment unavailable"):
            gate.required(data)


@pytest.mark.parametrize("reason", ["valid", "uid", "pid", "packet", "type"])
def test_supervisor_latch_checks_packet_and_kernel_parent(monkeypatch, reason):
    closed = []
    fd = 42
    monkeypatch.setenv(gate.FD_ENV, str(fd))

    class Peer:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def getsockopt(self, _level, kind, _size=0):
            if kind == socket.SO_TYPE:
                return socket.SOCK_STREAM if reason == "type" else socket.SOCK_SEQPACKET
            assert kind == socket.SO_PEERCRED
            return struct.pack("3i", 201 if reason == "pid" else 200, 990 if reason == "uid" else 0, 0)

        def settimeout(self, value):
            assert value == 1

        def recv(self, size):
            assert size == len(gate.FRAME) + 1
            return b"something" if reason == "packet" else gate.FRAME

    with monkeypatch.context() as isolated:
        isolated.setattr(gate.os, "getppid", lambda: 200)
        isolated.setattr(gate.socket, "fromfd", lambda *_: Peer())
        isolated.setattr(gate.os, "close", closed.append)
        assert gate.from_supervisor() is (reason == "valid")
    assert closed == ([fd] if reason == "valid" else [])
    assert gate.FD_ENV not in os.environ


def test_readiness_fd_is_consumed_and_never_inherited(monkeypatch):
    reader, writer = os.pipe()
    try:
        os.set_inheritable(writer, True)
        monkeypatch.setenv(gate.READY_ENV, str(writer))
        with gate.readiness_pipe() as stream:
            assert gate.READY_ENV not in os.environ
            assert not os.get_inheritable(writer)
            stream.write(gate.READY_FRAME)
        assert os.read(reader, 32) == gate.READY_FRAME
        assert os.read(reader, 1) == b""
    finally:
        os.close(reader)
        if gate.READY_ENV in os.environ:
            os.close(writer)


def test_readiness_requires_pipe_above_standard_streams(monkeypatch, tmp_path):
    monkeypatch.setenv(gate.READY_ENV, "2")
    with pytest.raises(ValueError, match="readiness pipe unavailable"):
        gate.readiness_pipe()
    with (tmp_path / "plain").open("wb") as stream:
        monkeypatch.setenv(gate.READY_ENV, str(stream.fileno()))
        with pytest.raises(ValueError, match="readiness pipe unavailable"):
            gate.readiness_pipe()
