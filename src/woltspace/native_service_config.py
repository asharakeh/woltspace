"""Read the host-enrolled configuration for one protected Linux lodge."""

import json
import os
import pwd
import re
import stat
from dataclasses import dataclass, replace
from pathlib import Path

from . import broker_startup, dummy_broker, native_accounts

CONFIG = Path("/etc/woltspace/isolation.json")
BOX_PROFILE = Path("/usr/local/share/woltspace/protected-box")
MAX_CONFIG = 8192
Account = native_accounts.Account


@dataclass(frozen=True)
class NativeService:
    lodge_id: str
    node: Account
    bridge: Account
    operator: Account
    service: Account  # the enrolled policy-service identity
    worker: Account  # the one enrolled worker identity every wolt shares
    data_root: Path
    managed_prefix: Path
    cover: Path
    workspaces: Path
    communal: Path
    communal_identity: tuple[int, int, int, int]
    communal_read_only: bool
    owner_port: int
    logical_prefix: Path | None = None
    box: bool = False


def _refusal():
    return ValueError("native isolation service configuration unavailable")


def _path(raw):
    if not isinstance(raw, str) or len(raw) > 2048 or not raw.isprintable():
        raise _refusal()
    path = Path(raw)
    if path.anchor != "/" or path == Path("/") or str(path) != raw or ".." in path.parts:
        raise _refusal()
    return path


def _decode(data):
    value = json.loads(data, object_pairs_hook=dummy_broker._unique)
    keys = {
        "schema", "lodge_id", "operator", "data_root", "managed_prefix", "cover", "workspaces",
        "communal", "communal_identity", "communal_read_only", "owner_port",
    }
    if not isinstance(value, dict) or type(value.get("schema")) is not int:
        raise _refusal()
    schema = value["schema"]
    if schema == 2:
        keys.add("logical_prefix")
    if schema not in (1, 2) or value.keys() != keys:
        raise _refusal()
    operator, port = value["operator"], value["owner_port"]
    lodge = value["lodge_id"]
    if (not isinstance(lodge, str) or not re.fullmatch(r"[0-9a-f]{32}", lodge)
            or not native_accounts.valid_operator(operator) or type(port) is not int or not 1 <= port < 1024):
        raise _refusal()
    data_root, prefix, cover, workspaces, communal = (
        _path(value[field]) for field in ("data_root", "managed_prefix", "cover", "workspaces", "communal")
    )
    logical = _path(value["logical_prefix"]) if schema == 2 else None
    view = logical if logical is not None else prefix
    if (not prefix.is_relative_to(data_root) or not communal.is_relative_to(data_root)
            or not view.is_relative_to(cover)
            or (logical is not None and (data_root.is_relative_to(cover) or cover.is_relative_to(data_root)))
            or any(workspaces.is_relative_to(base) or base.is_relative_to(workspaces)
                   for base in (data_root, cover, communal))
            or communal.is_relative_to(prefix) or prefix.is_relative_to(communal)):
        raise _refusal()
    identity = value["communal_identity"]
    read_only = value["communal_read_only"]
    if (not isinstance(identity, list) or len(identity) != 4
            or any(type(part) is not int or part < 0 for part in identity) or not identity[1]
            or read_only is not True):
        raise _refusal()
    roles = native_accounts.load()  # exact, live-checked enrollment; distinct by construction
    try:
        human = native_accounts.load_operator(operator)
        if logical is not None:
            entry = pwd.getpwnam(operator)
            if ((entry.pw_uid, entry.pw_gid) != (human.uid, human.gid)
                    or cover != Path(entry.pw_dir) or logical != cover / ".woltspace/wolts"):
                raise _refusal()
    except (KeyError, ValueError):
        raise _refusal() from None
    return NativeService(lodge, roles["node"], roles["bridge"], human, roles["service"], roles["worker"], data_root,
                         prefix, cover, workspaces, communal, (identity[0], identity[1], identity[2], identity[3]),
                         read_only, port, logical)


def read_private_file(path, maximum):
    broker_startup.protected(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or (info.st_uid, info.st_gid) != (0, 0)
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise _refusal()
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise _refusal()
    return data


def operator_name(path=CONFIG) -> str:
    """The configured operator login, for enrollment before any account exists to load the full config."""
    try:
        value = json.loads(read_private_file(path, MAX_CONFIG), object_pairs_hook=dummy_broker._unique)
    except (OSError, ValueError, RecursionError):
        raise _refusal() from None
    operator = value.get("operator") if isinstance(value, dict) else None
    if not native_accounts.valid_operator(operator):
        raise _refusal()
    return operator


def box_profile():
    """Select the isolated entry from an image-owned file."""
    if not os.path.lexists(BOX_PROFILE):
        return False
    if read_private_file(BOX_PROFILE, 64) != b"protected-box-v1\n":
        raise ValueError("invalid protected box profile")
    return True


def load(path=CONFIG) -> NativeService:
    """Read the enrolled root-held configuration."""
    try:
        config = _decode(read_private_file(path, MAX_CONFIG))
        return replace(config, box=True) if box_profile() else config
    except (OSError, ValueError, RecursionError):
        raise _refusal() from None
