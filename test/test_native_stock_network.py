from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from woltspace import protected_stock as stock


@pytest.mark.parametrize("case", [
    "ready", "denied", "same-namespace", "extra-interface", "not-loopback", "still-down", "interface-added",
])
def test_native_stock_changes_only_a_verified_new_loopback_namespace(monkeypatch, case):
    log = []
    interfaces = iter((
        ["lo", "eth0"] if case == "extra-interface" else ["lo"],
        ["lo", "eth0"] if case == "interface-added" else ["lo"],
    ))
    namespaces = iter(("net:[1]", "net:[1]" if case == "same-namespace" else "net:[2]"))
    socket = object()
    original_flags = 0 if case == "not-loopback" else stock.IFF_LOOPBACK
    final_flags = stock.IFF_LOOPBACK if case == "still-down" else stock.IFF_LOOPBACK | stock.IFF_UP
    states = iter((original_flags, final_flags))

    def unshare(flags):
        log.append(("unshare", flags.value))
        return -1 if case == "denied" else 0

    def ioctl(actual, operation, request):
        assert actual is socket
        log.append((operation, stock.IFREQ.unpack(request)))
        if operation == stock.GET_FLAGS:
            return stock.IFREQ.pack(b"lo", next(states))
        assert operation == stock.SET_FLAGS
        return request

    with monkeypatch.context() as isolated:
        isolated.setattr(stock.os, "readlink", lambda _: next(namespaces))
        isolated.setattr(stock.ctypes, "CDLL", lambda *args, **kwargs: SimpleNamespace(unshare=unshare))
        isolated.setattr(stock, "_interfaces", lambda: next(interfaces))
        isolated.setattr(stock.socket, "socket", lambda *_: nullcontext(socket))
        isolated.setattr(stock.fcntl, "ioctl", ioctl)
        assert stock._isolated_network() is (case == "ready")

    expected = [("unshare", stock.NEWNET), (stock.GET_FLAGS, (b"lo".ljust(16, b"\0"), 0)),
                (stock.SET_FLAGS, (b"lo".ljust(16, b"\0"), stock.IFF_LOOPBACK | stock.IFF_UP)),
                (stock.GET_FLAGS, (b"lo".ljust(16, b"\0"), 0))]
    count = 1 if case in {"denied", "same-namespace", "extra-interface"} else 2 if case == "not-loopback" else 4
    assert log == expected[:count]
