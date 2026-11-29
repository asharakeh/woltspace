import json

import pytest

from protected_backup_stop import require_stopped


def mount(destination, path, name=""):
    return {"Type": "volume" if name else "bind", "Destination": destination, "Source": path, "Name": name}


@pytest.mark.parametrize(("state", "active", "accepted"), [
    ("exited", None, True),
    ("running", None, False),
    ("exited", mount("/other", "/unrelated"), True),
    ("exited", mount("/other", "/host/data/nested"), False),
    ("exited", mount("/other", "/host"), False),
    ("exited", mount("/other", "/alias", "policy"), False),
    ("exited", mount("/other", "/volumes/folders"), False),
])
def test_hosted_stop_gate_checks_all_mount_roles(state, active, accepted):
    mounts = [mount("/data", "/host/data"), mount("/policy", "/volumes/policy", "policy"),
              mount("/folders", "/volumes/folders", "folders")]
    transcript = []

    def run(*args):
        transcript.append(args)
        if args[0] == "ps":
            return "peer\n" if active else ""
        if args[-1] == "peer":
            return json.dumps([{"Id": "peer", "Mounts": [active]}])
        return json.dumps([{"State": {"Status": state, "Running": state == "running"}, "Mounts": mounts}])

    if accepted:
        require_stopped("lodge", ["/data", "/policy", "/folders"], run)
    else:
        with pytest.raises(ValueError):
            require_stopped("lodge", ["/data", "/policy", "/folders"], run)
    if state == "running":
        assert len(transcript) == 1
