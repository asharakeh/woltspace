"""Pin the native service accounts that systemd-sysusers allocates by name.

Before allocation, a durable root-only "pending" record names what this install may create, and only while
every name is absent. After allocation each account must match exactly in the local passwd and group files
and through NSS, by name and by number; then the record becomes "enrolled" with each role's uid and gid.
Every later use re-checks the live accounts against that record. A pending record with any account already
present is ambiguous (someone else may own it), so it never authorizes adoption."""
import grp
import json
import os
import pwd
import tempfile
from dataclasses import dataclass
from pathlib import Path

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


def _read():
    from .native_service_config import read_private_file

    try:
        data = read_private_file(ENROLLMENT, MAX_RECORD)
    except FileNotFoundError:
        if os.path.lexists(ENROLLMENT):
            raise _refusal() from None
        return None
    record = json.loads(data)
    state = record.get("state") if isinstance(record, dict) else None
    if state == "pending" and record == {"state": "pending", "roles": ROLES}:
        return record
    accounts = record.get("roles") if state == "enrolled" and record.keys() == {"state", "roles"} else None
    if (not isinstance(accounts, dict) or accounts.keys() != ROLES.keys()
            or any(not isinstance(a, dict) or a.keys() != {"name", "uid", "gid"} or a["name"] != ROLES[role]
                   or any(type(a[k]) is not int or a[k] <= 0 for k in ("uid", "gid")) for role, a in accounts.items())):
        raise _refusal()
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


def _live():
    accounts = {role: observe(name) for role, name in ROLES.items()}
    present = [a for a in accounts.values() if a is not None]
    if len({a.uid for a in present}) != len(present) or len({a.gid for a in present}) != len(present):
        raise _refusal()  # two roles may never share an identity
    return accounts


def prepare():
    """Before systemd-sysusers: record the intent while every name is absent, or confirm an exact enrollment."""
    record, live = _read(), _live()
    if record is not None and record["state"] == "enrolled":
        if live != _enrolled(record):
            raise _refusal()  # an enrolled account changed or vanished
        return
    if any(account is not None for account in live.values()):
        raise _refusal()  # existing names, or an interrupted pending install: never adopted
    if record is None:
        _write({"state": "pending", "roles": ROLES})


def complete():
    """After systemd-sysusers: every role allocated exactly as recorded, then the enrollment is published."""
    record, live = _read(), _live()
    if record is None or any(account is None for account in live.values()):
        raise _refusal()
    if record["state"] == "enrolled":
        if live != _enrolled(record):
            raise _refusal()
        return
    _write({"state": "enrolled", "roles": {role: {"name": ROLES[role], **vars(account)}
                                            for role, account in live.items()}})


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
    """The enrolled role identities, valid only while the live accounts still match them exactly."""
    record = _read()
    if record is None or record["state"] != "enrolled":
        raise _refusal()
    enrolled = _enrolled(record)
    if _live() != enrolled:
        raise _refusal()  # id, name, group or role drift refuses use
    return enrolled
