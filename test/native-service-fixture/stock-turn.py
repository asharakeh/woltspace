"""Drive one restored-workspace stock turn through the live native launcher."""

import hashlib
import json
import os
import socket
import sys
import time
from pathlib import Path

from woltspace import dummy_broker, protected_launcher


def run(managed, migrated=False):
    phase = "stock-peer"

    def progress(stage):
        nonlocal phase
        phase = stage

    try:
        drive(managed, progress, migrated)
        return 0
    except (AssertionError, OSError, ValueError):
        print(f"::error::broker-smoke phase={phase} line=1")
        return 1


def drive(managed, progress, migrated=False):
    fixture = managed.parent.parent
    if (os.geteuid() == 0 or fixture.parent != Path("/var/lib")
            or not fixture.name.startswith("native-service-fixture.") or managed != fixture / "lodge/wolts"):
        raise ValueError("disposable node peer required")
    name, attempt = "restored-stock-fixture", "a" * 12
    selector = {"session": name, "attempt": attempt}
    request = {"op": "launch-open", **selector, "wolt": "alpha",
               "conversation": "11223344-5566-7788-99aa-bbccddeeff00",
               "cwd_digest": hashlib.sha256(os.fsencode(managed / "alpha")).hexdigest()}
    if migrated:
        from woltspace.layout import installation_root

        sys.path.insert(0, str(installation_root() / "container/lib"))
        os.environ.update(WOLTSPACE_FEATURE_ISOLATION="true", WOLTSPACE_PROTECTED_NATIVE="1",
                          WOLTSPACE_WOLTS_DIR=str(managed),
                          WOLTSPACE_NATIVE_LOGICAL_PREFIX="/home/runner/.woltspace/wolts")
        import sessions

        progress("stock-profile")
        assert protected_launcher.stock_profile() == b"stock-fixture\n"
        name = "alpha-migration-fixture"
        attempt = os.urandom(6).hex()
        record = sessions.SessionRegistry(managed).get(name, wolt="alpha", check_alive=False)
        logical = Path("/home/runner/.woltspace/wolts/alpha/project")
        assert record["dir"] == str(logical)
        selector = {"session": name, "attempt": attempt}
        progress("stock-bind")
        command = sessions._open_launch(name, "alpha", attempt, conversation=record["harness_session_id"],
                                        workdir=record["dir"])
        assert "bridge" in command
    else:
        progress("stock-bind")
        assert dummy_broker.call(request, dummy_broker.SOCKET.with_name(dummy_broker.LAUNCH)) == {"result": "ok"}
    progress("stock-epoch")
    epoch = protected_launcher.launcher_epoch(name, attempt)
    assert epoch
    progress("stock-redeem")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(45)
        connection.connect(str(protected_launcher.PATH))
        connection.sendall(json.dumps({"op": "launch-redeem", **selector}).encode() + b"\n")
        with connection.makefile("rb") as stream:
            progress("stock-ready")
            assert stream.readline(96) == protected_launcher.STOCK_READY
            progress("stock-turn")
            connection.sendall(b"fixture-resume\n" if migrated else b"fixture-reuse\n")
            assert stream.readline(96) == b"fixture complete\n"
            deadline = time.monotonic() + 8
            # End input the same way as the bridge and keep reading until the worker closes.
            connection.shutdown(socket.SHUT_WR)
            progress("stock-peer-exit")
            connection.settimeout(max(0, deadline - time.monotonic()))
            assert stream.read(1) == b""
    progress("stock-reap-pending")
    while (remaining := deadline - time.monotonic()) > 0:
        receipt = protected_launcher._receipt(name, attempt, min(1, remaining))
        if not receipt:
            progress("stock-reap-receipt-unavailable")
            break
        if receipt["epoch"] != epoch:
            progress("stock-reap-epoch-changed")
            break
        status = receipt["result"]
        if status == "reaped":
            return
        if status != "pending":
            progress({"unavailable": "stock-reap-child-unavailable", "unrecorded": "stock-reap-unrecorded",
                      "no-owned-launch": "stock-reap-no-owned-launch"}.get(status, "stock-reap-unknown"))
            break
        time.sleep(min(.05, max(0, deadline - time.monotonic())))
    raise ValueError("disposable stock worker did not exit cleanly")


if __name__ == "__main__":
    sys.exit(run(Path(sys.argv[1]), len(sys.argv) == 3 and sys.argv[2] == "migration"))
