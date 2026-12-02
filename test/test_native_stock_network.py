from contextlib import nullcontext
from pathlib import Path
import json
import os
import runpy
import sys
from types import SimpleNamespace

import pytest

from woltspace import protected_network as network, protected_stock as stock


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
    original_flags = 0 if case == "not-loopback" else network.IFF_LOOPBACK
    final_flags = network.IFF_LOOPBACK if case == "still-down" else network.IFF_LOOPBACK | network.IFF_UP
    states = iter((original_flags, final_flags))

    def unshare(flags):
        log.append(("unshare", flags.value))
        return -1 if case == "denied" else 0

    def ioctl(actual, operation, request):
        assert actual is socket
        log.append((operation, network.IFREQ.unpack(request)))
        if operation == network.GET_FLAGS:
            return network.IFREQ.pack(b"lo", next(states))
        assert operation == network.SET_FLAGS
        return request

    with monkeypatch.context() as isolated:
        isolated.setattr(network.os, "readlink", lambda _: next(namespaces))
        isolated.setattr(network.ctypes, "CDLL", lambda *args, **kwargs: SimpleNamespace(unshare=unshare))
        isolated.setattr(network, "interfaces", lambda: next(interfaces))
        isolated.setattr(network.socket, "socket", lambda *_: nullcontext(socket))
        isolated.setattr(network.fcntl, "ioctl", ioctl)
        assert network.isolated_network() is (case == "ready")

    expected = [("unshare", network.NEWNET), (network.GET_FLAGS, (b"lo".ljust(16, b"\0"), 0)),
                (network.SET_FLAGS, (b"lo".ljust(16, b"\0"), network.IFF_LOOPBACK | network.IFF_UP)),
                (network.GET_FLAGS, (b"lo".ljust(16, b"\0"), 0))]
    count = 1 if case in {"denied", "same-namespace", "extra-interface"} else 2 if case == "not-loopback" else 4
    assert log == expected[:count]


@pytest.mark.parametrize("enabled", [False, True])
def test_box_supervisor_reports_network_failure_only_in_diagnostic_fixture(tmp_path, monkeypatch, enabled):
    fixture = Path(__file__).parent / "ordinary-stock-fixture"
    worker = SimpleNamespace(**runpy.run_path(str(fixture / "worker.py")))
    phases = worker.startup_phase.__globals__
    monkeypatch.setitem(phases, "BOX_STARTUP_DIAGNOSTICS", enabled)
    monkeypatch.setattr(worker, "BOX_STARTUP_DIAGNOSTICS", enabled)
    control = tmp_path / "control"
    control.mkdir()
    monkeypatch.setitem(phases, "ROOT", control)
    modules = {"worker": worker, "lane": object(), "fence": object()}
    monkeypatch.setattr(stock, "load_stock", modules.__getitem__)
    monkeypatch.setattr(stock, "protected", lambda _: None)
    monkeypatch.setattr(stock, "_isolated_network", lambda: False)
    assert stock.serve(-1, tmp_path, "fixture", native=(SimpleNamespace(box=True), "alpha")) == 1
    receipt = control / "supervisor-phase"
    if enabled:
        assert receipt.read_text() == "network\n"
    else:
        assert not receipt.exists()


def test_stock_modules_load_by_exact_path_after_the_trust_check(tmp_path, monkeypatch):
    import builtins

    monkeypatch.setattr(stock.launcher, "STOCK", tmp_path)
    monkeypatch.setattr(sys, "dont_write_bytecode", sys.dont_write_bytecode)
    events = []
    monkeypatch.setattr(builtins, "_stock_events", events, raising=False)
    monkeypatch.setattr(stock, "protected", lambda path: events.append(("checked", path.name)))
    # A file in the stock directory named like a stdlib module must not shadow it.
    (tmp_path / "json.py").write_text("raise AssertionError('stock json shadowed the standard library')\n")
    (tmp_path / "fence.py").write_text(
        "import builtins, json\nbuiltins._stock_events.append(('loaded', __name__))\nDUMPS = json.dumps\n")
    path = list(sys.path)
    fence = stock.load_stock("fence")
    assert events == [("checked", "fence.py"), ("loaded", "woltspace_stock_fence")]
    assert fence.DUMPS is json.dumps and sys.path == path and str(tmp_path) not in sys.path
    assert "fence" not in sys.modules or sys.modules["fence"] is not fence
    assert not (tmp_path / "__pycache__").exists()

    # A stale bytecode file that matches the source's size and mtime must never run.
    import importlib.util
    import py_compile

    lane = tmp_path / "lane.py"
    planted = "import builtins\nbuiltins._stock_events.append(('stale', 'pyc ran!!!!!'))\n"
    checked = "import builtins\nbuiltins._stock_events.append(('loaded', 'lane source'))\n"
    assert len(planted) == len(checked)
    lane.write_text(planted)
    os.utime(lane, (1_700_000_000, 1_700_000_000))
    py_compile.compile(str(lane), cfile=importlib.util.cache_from_source(str(lane)), doraise=True)
    lane.write_text(checked)
    os.utime(lane, (1_700_000_000, 1_700_000_000))
    events.clear()
    stock.load_stock("lane")
    assert events == [("checked", "lane.py"), ("loaded", "lane source")]

    def refuse(path):
        events.append(("refused", path.name))
        raise ValueError("untrusted stock file")

    monkeypatch.setattr(stock, "protected", refuse)
    events.clear()
    with pytest.raises(ValueError, match="untrusted"):
        stock.load_stock("fence")
    assert events == [("refused", "fence.py")]  # nothing executed after a refused check

    def swap(path):
        replacement = path.with_name("swapped.py")
        replacement.write_text("import builtins\nbuiltins._stock_events.append(('loaded', 'swapped'))\n")
        os.replace(replacement, path)  # the checked path now names another inode

    monkeypatch.setattr(stock, "protected", swap)
    events.clear()
    with pytest.raises(ValueError, match="changed during its check"):
        stock.load_stock("fence")
    assert events == []
