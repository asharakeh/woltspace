"""Trusted host gate for a disposable protected backup or restore runner."""

import json
from pathlib import PurePosixPath
import subprocess
import sys


def docker(*args):
    return subprocess.run(("docker", *args), check=True, capture_output=True, text=True).stdout


def source(mount):
    path = PurePosixPath(mount["Source"])
    if (mount["Type"] not in {"volume", "bind"} or not path.is_absolute()
            or path == PurePosixPath("/") or ".." in path.parts):
        raise ValueError("unexpected protected volume source")
    return path


def require_stopped(lodge, destinations, run=docker):
    [record] = json.loads(run("inspect", "--type", "container", lodge))
    if record["State"]["Status"] != "exited" or record["State"]["Running"]:
        raise ValueError("the disposable lodge has not exited")
    selected = [mount for mount in record["Mounts"] if mount["Destination"] in destinations]
    if len(selected) != len(destinations) or {m["Destination"] for m in selected} != set(destinations):
        raise ValueError("missing or ambiguous protected mounts")
    protected_sources = [source(mount) for mount in selected]
    if len(set(protected_sources)) != len(destinations):
        raise ValueError("protected mounts must be distinct")
    names = {mount["Name"] for mount in selected if mount["Type"] == "volume"}
    running = run("ps", "--quiet", "--no-trunc").split()
    if running:
        records = json.loads(run("inspect", "--type", "container", *running))
        if {item["Id"] for item in records} != set(running):
            raise ValueError("incomplete running container inventory")
        for active in records:
            for mount in active["Mounts"]:
                if mount["Type"] not in {"volume", "bind"}:
                    continue
                path = source(mount)
                if mount.get("Name") in names or any(
                    path.is_relative_to(saved) or saved.is_relative_to(path)
                    for saved in protected_sources
                ):
                    raise ValueError("another running container uses protected volumes")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 5:
            raise ValueError("expected a disposable container and three mount destinations")
        require_stopped(sys.argv[1], sys.argv[2:])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit("Protected backup stop proof refused.")
