"""Read the host-enrolled configuration for one protected Linux lodge."""

import json
import os
import pwd
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from . import broker_startup, dummy_broker, protected_launcher

CONFIG = Path("/etc/woltspace/isolation.json")
NODE, BRIDGE = "woltspace-node", "woltspace-owner-bridge"
NON_LOGIN = {"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false"}
MAX_CONFIG = 8192


@dataclass(frozen=True)
class Account:
    uid: int
    gid: int


@dataclass(frozen=True)
class NativeService:
    lodge_id: str
    node: Account
    bridge: Account
    operator: Account
    data_root: Path
    managed_prefix: Path
    cover: Path
    workspaces: Path
    communal: Path
    communal_identity: tuple[int, int, int, int]
    communal_read_only: bool
    owner_port: int


def _refusal():
    return ValueError("native isolation service configuration unavailable")


def _path(raw):
    if not isinstance(raw, str) or len(raw) > 2048 or not raw.isprintable():
        raise _refusal()
    path = Path(raw)
    if path.anchor != "/" or path == Path("/") or str(path) != raw or ".." in path.parts:
        raise _refusal()
    return path


def _account(name, *, supervised=False):
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        raise _refusal() from None
    uid, gid = user.pw_uid, user.pw_gid
    reserved = {0, broker_startup.SERVICE, protected_launcher.WORKER_UID}
    if ({uid, gid} & reserved or min(uid, gid) < 0
            or (supervised and (user.pw_shell not in NON_LOGIN or set(os.getgrouplist(name, gid)) != {gid}))):
        raise _refusal()
    return Account(uid, gid)


def _decode(data):
    value = json.loads(data, object_pairs_hook=dummy_broker._unique)
    if not isinstance(value, dict) or value.keys() != {
        "schema", "lodge_id", "operator", "data_root", "managed_prefix", "cover", "workspaces",
        "communal", "communal_identity", "communal_read_only", "owner_port",
    } or type(value["schema"]) is not int or value["schema"] != 1:
        raise _refusal()
    operator, port = value["operator"], value["owner_port"]
    lodge = value["lodge_id"]
    if (not isinstance(lodge, str) or not re.fullmatch(r"[0-9a-f]{32}", lodge)
            or not isinstance(operator, str) or not operator.isascii() or not operator.isprintable()
            or not operator or len(operator) > 64 or type(port) is not int or not 1 <= port < 1024):
        raise _refusal()
    data_root, prefix, cover, workspaces, communal = (
        _path(value[field]) for field in ("data_root", "managed_prefix", "cover", "workspaces", "communal")
    )
    if (not prefix.is_relative_to(data_root) or not communal.is_relative_to(data_root)
            or not prefix.is_relative_to(cover)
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
    node, bridge, human = _account(NODE, supervised=True), _account(BRIDGE, supervised=True), _account(operator)
    if len({node.uid, bridge.uid, human.uid}) != 3 or len({node.gid, bridge.gid, human.gid}) != 3:
        raise _refusal()
    return NativeService(lodge, node, bridge, human, data_root, prefix, cover, workspaces, communal,
                         (identity[0], identity[1], identity[2], identity[3]), read_only, port)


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


def load(path=CONFIG) -> NativeService:
    """Read the enrolled root-held configuration."""
    try:
        return _decode(read_private_file(path, MAX_CONFIG))
    except (OSError, ValueError, RecursionError):
        raise _refusal() from None
