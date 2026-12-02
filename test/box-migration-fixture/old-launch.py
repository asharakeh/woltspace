"""Start a disposable ordinary generation via a root-held host launch record."""

import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

DOCKER = "/usr/bin/docker"


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate host launch field")
    return result


def _read(path):
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError("host launch record must be canonical")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("host launch record requires a trusted parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or (info.st_uid, info.st_gid) != (0, 0)
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("host launch record is unavailable")
        data = stream.read(8193)
    if len(data) > 8192:
        raise ValueError("host launch record is unavailable")
    return json.loads(data, object_pairs_hook=_unique)


def _mount(source, expected, target):
    source = Path(source)
    if not source.is_absolute() or source != source.resolve(strict=True) or "," in str(source):
        raise ValueError("ordinary generation mount is unavailable")
    info = source.lstat()
    if not stat.S_ISDIR(info.st_mode) or [info.st_dev, info.st_ino] != expected:
        raise ValueError("ordinary generation mount changed")
    return f"type=bind,src={source},dst={target}"


def command(record):
    if not isinstance(record, dict) or record.keys() != {
        "state", "image", "name", "wolts", "wolts_anchor", "claude", "claude_anchor",
    }:
        raise ValueError("invalid host launch record")
    if record["state"] != "ordinary":
        raise ValueError("ordinary generation is fenced")
    image, name = record["image"], record["name"]
    if (not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
            or not isinstance(name, str) or not re.fullmatch(r"box-migration-[a-z0-9]{6,32}", name)):
        raise ValueError("ordinary fixture identity is invalid")
    wolts = _mount(record["wolts"], record["wolts_anchor"], "/workspace/wolts")
    claude = _mount(record["claude"], record["claude_anchor"], "/home/node/.claude")
    return [DOCKER, "run", "--detach", "--network", "none", "--name", name,
            "--mount", wolts, "--mount", claude, image]


@contextmanager
def launch_lease(path, *, exclusive=False):
    """Serialize the old-image launch with host generation transitions."""
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


def _publish(path, record):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".generation-", delete=False) as stream:
        pending = Path(stream.name)
        try:
            stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
            pending.replace(path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            pending.unlink(missing_ok=True)


def switch(record, next_record, fixture, stopped):
    """Publish a staged generation under the same lease used to launch a container."""
    with launch_lease(record, exclusive=True):
        switch_locked(record, _read(next_record), fixture, stopped)


def switch_locked(record, proposed, fixture, stopped):
    current = _read(record)
    allowed = {("ordinary", "protected"), ("protected", "ordinary")}
    if (current["state"], proposed["state"]) not in allowed:
        raise ValueError("invalid generation transition")
    for entry in (current, proposed):
        command({**entry, "state": "ordinary"})
        if any(not Path(entry[kind]).is_relative_to(fixture) for kind in ("wolts", "claude")):
            raise ValueError("generation mounts must stay within fixture custody")
    if any(current[field] != proposed[field] for field in ("name", "image")):
        raise ValueError("fixture identity changed")
    if any(current[kind + "_anchor"] == proposed[kind + "_anchor"] for kind in ("wolts", "claude")):
        raise ValueError("generation must use independent bind directories")
    if stopped(current["name"]) is not True:
        raise ValueError("generation consumer must be stopped")
    _publish(record, proposed)


def _stopped(name):
    result = subprocess.run([DOCKER, "ps", "--filter", f"name=^/{name}$", "--format", "{{.Names}}"],
                            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                            stdout=subprocess.PIPE, check=True)
    return not result.stdout.strip()


def main(args):
    transition = len(args) == 3 and args[0] == "switch"
    if (len(args) != 1 and not transition) or os.geteuid() != 0:
        return 1
    try:
        record = Path(args[1] if transition else args[0])
        fixture = record.parent.parent
        if fixture.parent != Path("/var/lib") or not fixture.name.startswith("box-migration-fixture."):
            raise ValueError("disposable box fixture required")
        if transition:
            next_record = Path(args[2])
            if next_record.parent != record.parent:
                raise ValueError("generation records must share custody")
            switch(record, next_record, fixture, _stopped)
            return 0
        with launch_lease(record):
            admitted = _read(record)
            argv = command(admitted)
            if any(not Path(admitted[kind]).is_relative_to(fixture) for kind in ("wolts", "claude")):
                raise ValueError("ordinary fixture mounts must stay within fixture custody")
            return subprocess.run(argv, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}).returncode
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError):
        print("Ordinary fixture launch refused.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
