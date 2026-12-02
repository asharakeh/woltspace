import os
import signal
from unittest.mock import Mock

from woltspace.protected_pid_namespace import NamespaceChild, _authorize


def test_namespace_handle_waits_for_exact_child_and_reaps_it():
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(write_end)
        try:
            os.read(read_end, 1)
        finally:
            os._exit(7)
    os.close(read_end)
    child = NamespaceChild(os.pidfd_open(pid))
    try:
        assert child.poll() is None
        os.close(write_end)
        write_end = None
        assert child.wait(5) == 7
        assert child.poll() == 7
    finally:
        if write_end is not None:
            os.close(write_end)
        child.terminate()
        child.wait(5)


def test_namespace_handle_kills_and_reaps_the_pinned_process():
    pid = os.fork()
    if pid == 0:
        while True:
            signal.pause()
    child = NamespaceChild(os.pidfd_open(pid))
    try:
        child.terminate()
        assert child.wait(5) == -signal.SIGKILL
    finally:
        child.terminate()
        child.wait(5)



def test_failed_authorization_returns_the_unconfirmed_namespace_to_launcher():
    channel = Mock()
    channel.recv.return_value = b""
    child = Mock(reap_pending=False)
    child.wait.side_effect = TimeoutError("unconfirmed")
    assert _authorize(channel, child) is child
    assert child.reap_pending
    child.terminate.assert_called_once_with()
    child.wait.assert_called_once_with(5)
    channel.sendall.assert_called_once_with(b"A")
