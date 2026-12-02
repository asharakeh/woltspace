"""Stage an independent pair of bind directories for the disposable box rehearsal."""

import json
import os
import stat
import tarfile
import sys
import tempfile
from pathlib import Path

MOUNTS = ("wolts", "claude")


def stage(base, source, name):
    if name not in ("protected", "ordinary-successor"):
        raise ValueError("invalid generation name")
    if (not base.is_absolute() or not source.is_absolute()
            or base != base.resolve(strict=True) or source != source.resolve(strict=True)):
        raise ValueError("generation directories must be canonical")
    if not stat.S_ISDIR(base.stat().st_mode) or base.stat().st_mode & 0o077:
        raise ValueError("generation custody must be private")
    destination = base / name
    if os.path.lexists(destination) or source == destination:
        raise FileExistsError("generation staging is occupied")
    if source == base or base in source.parents or source in base.parents:
        raise ValueError("generation custody and source must be separate")

    with tempfile.TemporaryDirectory(dir=base, prefix=".stage-") as scratch:
        scratch = Path(scratch)
        archive = scratch / "binds.tar"
        with tarfile.open(archive, "x:") as bundle:
            for kind in MOUNTS:
                path = source / kind
                if path != path.resolve(strict=True) or not path.is_dir():
                    raise ValueError("invalid bind source")
                bundle.add(path, arcname=kind)
        copy = scratch / "generation"
        copy.mkdir(mode=0o700)
        restore(archive, copy)
        if os.path.lexists(destination):
            raise FileExistsError("generation staging is occupied")
        copy.rename(destination)
    return {kind: str(destination / kind) for kind in MOUNTS}


def restore(archive, destination):
    """Extract a synthetic pair into a fresh private directory."""
    if any(destination.iterdir()):
        raise ValueError("archive staging must be empty")
    with tarfile.open(archive, "r:") as bundle:
        members = bundle.getmembers()
        roots = set()
        seen = set()
        for member in members:
            path = Path(member.name)
            if (not path.parts or path.parts[0] not in MOUNTS
                    or str(path) != member.name or ".." in path.parts or path in seen
                    or not (member.isdir() or member.isreg() or member.issym())
                    or member.mode & 0o7000):
                raise ValueError("invalid bind archive member")
            if len(path.parts) == 1 and member.isdir():
                roots.add(path.name)
            seen.add(path)
        if roots != set(MOUNTS):
            raise ValueError("bind archive is incomplete")
        # Directory entries must be explicit so a symlink can never act as a parent.
        directories = {Path(member.name) for member in members if member.isdir()}
        for member in members:
            if any(parent not in directories for parent in Path(member.name).parents if parent.parts):
                raise ValueError("invalid bind archive parent")
        bundle.extractall(destination, members=members, numeric_owner=True, filter="fully_trusted")


def main(args):
    if len(args) != 3 or os.geteuid() != 0:
        return 1
    try:
        base, source = map(Path, args[:2])
        fixture = base.parent
        if (fixture != source.parent or fixture.parent != Path("/var/lib")
                or not fixture.name.startswith("box-migration-fixture.") or fixture.is_symlink()):
            raise ValueError("disposable box fixture required")
        print(json.dumps(stage(base, source, args[2]), sort_keys=True))
        return 0
    except (OSError, ValueError, tarfile.TarError):
        print("Disposable generation staging refused.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
