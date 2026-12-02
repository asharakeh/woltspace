"""Pin the native service accounts that systemd-sysusers allocates by name.

Before allocation, a durable root-only "pending" record names what this install may create, and only while
every name is absent. After allocation each account must match exactly in the local passwd and group files
and through NSS, by name and by number; then the record becomes "enrolled" with each role's uid and gid.
Every later use re-checks the live accounts against that record. A pending record with any account already
present is ambiguous (someone else may own it), so it never authorizes adoption.

The enrolled human operator is pinned in the same record, apart from the service roles: its name, uid and gid
at enrollment. Owner pairing trusts that exact identity, so renumbering or renaming accounts can never move it
to another login; a record without the operator (an older enrollment) is refused, never upgraded."""
import grp
import json
import os
import pwd
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard

ENROLLMENT = Path("/etc/woltspace/accounts.json")
PASSWD, GROUP = Path("/etc/passwd"), Path("/etc/group")
ROLES = {"service": "woltspace-broker", "worker": "woltspace-worker", "node": "woltspace-node",
         "bridge": "woltspace-owner-bridge"}
NON_LOGIN = {"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false"}
MAX_RECORD, MAX_TABLE = 4096, 1 << 20


@dataclass(frozen=True)
class Account:
    uid: int
    gid: int


def _refusal():
    return ValueError("native service accounts unavailable")


def _table(path, fields):
    """name -> fields, and every numeric id -> the names using it, from one local file."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_TABLE + 1)
    if len(raw) > MAX_TABLE:
        raise _refusal()
    rows, ids = {}, {}
    for line in raw.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) != fields or parts[0] in rows or not parts[2].isdecimal():
            raise _refusal()  # malformed, a duplicate name or NIS-style entries: no exact answer
        rows[parts[0]] = parts
        ids.setdefault(int(parts[2]), []).append(parts[0])
    return rows, ids


def observe(name):
    """None when the name is absent everywhere; the exact Account when it is one consistent service account."""
    users, user_ids = _table(PASSWD, 7)
    groups, group_ids = _table(GROUP, 4)
    try:
        nss = pwd.getpwnam(name)
    except KeyError:
        nss = None
    try:
        group_entry = grp.getgrnam(name)
    except KeyError:
        group_entry = None
    if name not in users and nss is None and name not in groups and group_entry is None:
        return None  # absent as a user and as a group, locally and through NSS
    if name not in users or nss is None or group_entry is None:
        raise _refusal()  # present in only some sources: not this host's own local account
    _, _, uid, gid, _, home, shell = users[name]
    uid, gid = int(uid), int(gid)
    entry = groups.get(name)
    try:
        by_uid, by_gid = pwd.getpwuid(uid), grp.getgrgid(gid)
    except KeyError:
        raise _refusal() from None
    sharing = [row[0] for row in users.values() if int(row[3]) == gid]  # local primary-group users of this gid
    if ((nss.pw_uid, nss.pw_gid, nss.pw_dir, nss.pw_shell) != (uid, gid, home, shell)
            or by_uid.pw_name != name or user_ids[uid] != [name] or uid == 0 or gid == 0
            or entry is None or int(entry[2]) != gid or entry[3] or group_ids[gid] != [name] or sharing != [name]
            or group_entry.gr_gid != gid or group_entry.gr_mem or by_gid.gr_name != name
            or shell not in NON_LOGIN or set(os.getgrouplist(name, gid)) != {gid}):
        raise _refusal()
    return Account(uid, gid)


def valid_operator(name) -> TypeGuard[str]:
    return isinstance(name, str) and 0 < len(name) <= 64 and name.isascii() and name.isprintable() and ":" not in name


def _operator(name):
    """The human login as NSS knows it, by name and back by number; never root, never ambiguous."""
    if not valid_operator(name):
        raise _refusal()
    try:
        user = pwd.getpwnam(name)
        back = pwd.getpwuid(user.pw_uid)
    except KeyError:
        raise _refusal() from None
    if back.pw_name != name or 0 in (user.pw_uid, user.pw_gid) or min(user.pw_uid, user.pw_gid) < 0:
        raise _refusal()
    return Account(user.pw_uid, user.pw_gid)


def _id(value):
    return type(value) is int and value > 0


def _read():
    from .dummy_broker import _unique
    from .native_service_config import read_private_file

    try:
        data = read_private_file(ENROLLMENT, MAX_RECORD)
    except FileNotFoundError:
        if os.path.lexists(ENROLLMENT):
            raise _refusal() from None
        return None
    record = json.loads(data, object_pairs_hook=_unique)  # a duplicated key has no single meaning: refused
    state = record.get("state") if isinstance(record, dict) else None
    if (state == "pending" and record.keys() == {"state", "roles", "operator"} and record["roles"] == ROLES
            and valid_operator(record["operator"])):
        return record
    keys = {"state", "roles", "operator"}
    accounts = record.get("roles") if state == "enrolled" and record.keys() == keys else None
    operator = record.get("operator") if accounts is not None else None
    if (not isinstance(accounts, dict) or accounts.keys() != ROLES.keys()
            or any(not isinstance(a, dict) or a.keys() != {"name", "uid", "gid"} or a["name"] != ROLES[role]
                   or not _id(a["uid"]) or not _id(a["gid"]) for role, a in accounts.items())
            or not isinstance(operator, dict) or operator.keys() != {"name", "uid", "gid"}
            or not valid_operator(operator["name"]) or not _id(operator["uid"]) or not _id(operator["gid"])):
        raise _refusal()  # older, partial or unknown shapes stay closed
    return record


def _write(record):
    from .native_systemd import _sync

    data = (json.dumps(record, sort_keys=True) + "\n").encode()
    # A unique name per write: a crash before the rename leaves only an inert stray, never a blocked retry.
    fd, name = tempfile.mkstemp(prefix=".accounts-", dir=ENROLLMENT.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, ENROLLMENT)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    _sync(ENROLLMENT.parent)


def _enrolled(record):
    return {role: Account(record["roles"][role]["uid"], record["roles"][role]["gid"]) for role in ROLES}


def _live(operator=None):
    accounts = {role: observe(name) for role, name in ROLES.items()}
    present = [a for a in accounts.values() if a is not None]
    if operator is not None:
        present.append(operator)  # the human shares no uid or gid with any service role
    if len({a.uid for a in present}) != len(present) or len({a.gid for a in present}) != len(present):
        raise _refusal()  # two roles may never share an identity
    return accounts


def _pinned(record):
    pin = record["operator"]
    return pin["name"], Account(pin["uid"], pin["gid"])


def _matches_enrollment(record, operator):
    """The live roles and the live operator are exactly what the record pinned."""
    name, pinned = _pinned(record)
    human = _operator(name)
    return name == operator and human == pinned and _live(human) == _enrolled(record)


def prepare(operator):
    """Before systemd-sysusers: record the intent while every name is absent, or confirm an exact enrollment."""
    record, human = _read(), _operator(operator)
    if record is not None and record["state"] == "enrolled":
        if not _matches_enrollment(record, operator):
            raise _refusal()  # an enrolled account, or the operator, changed or vanished
        return
    live = _live(human)
    if any(account is not None for account in live.values()):
        raise _refusal()  # existing names, or an interrupted pending install: never adopted
    if record is not None and record["operator"] != operator:
        raise _refusal()  # a different operator than the recorded intent
    if record is None:
        _write({"state": "pending", "roles": ROLES, "operator": operator})


def complete(operator):
    """After systemd-sysusers: every role allocated exactly as recorded, then roles and operator are pinned."""
    record, human = _read(), _operator(operator)
    if record is None:
        raise _refusal()
    if record["state"] == "enrolled":
        if not _matches_enrollment(record, operator):
            raise _refusal()
        return
    live = _live(human)
    if record["operator"] != operator or any(account is None for account in live.values()):
        raise _refusal()
    _write({"state": "enrolled", "operator": {"name": operator, **vars(human)},
            "roles": {role: {"name": ROLES[role], **vars(account)} for role, account in live.items()}})


def available(role):
    """Host check: the role's name is absent (fresh install), or matches its exact enrollment."""
    try:
        account, record = observe(ROLES[role]), _read()
        if account is None:
            return record is None or record["state"] == "pending"
        return record is not None and record["state"] == "enrolled" and _enrolled(record)[role] == account
    except (OSError, ValueError, KeyError):
        return False


def load():
    """The enrolled role identities, valid only while the live roles and operator still match them exactly."""
    record = _read()
    if record is None or record["state"] != "enrolled" or not _matches_enrollment(record, _pinned(record)[0]):
        raise _refusal()  # id, name, group, role or operator drift refuses use
    return _enrolled(record)


def load_operator(name):
    """The pinned operator, only for the configured name and only while it still has its enrolled identity."""
    record = _read()
    if record is None or record["state"] != "enrolled" or not _matches_enrollment(record, name):
        raise _refusal()
    return _pinned(record)[1]
