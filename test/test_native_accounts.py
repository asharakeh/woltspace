"""Native service account enrollment over real local passwd/group files, with NSS answering from them.

The root-only file checks of read_private_file are tested with the service configuration; here the record
is read by mode alone so this test's files can stand in for root's."""
import json
import os
import stat
from types import SimpleNamespace

import pytest

from woltspace import native_accounts as accounts
from woltspace import native_service_config

ROLES = accounts.ROLES
OP = "owner"  # the enrolled human login, a local account with a login shell
OTHERS = "systemd-oom:x:990:990::/:/usr/sbin/nologin\npolkitd:x:991:991::/:/usr/sbin/nologin\n"  # 990/991 taken


class Host:
    """Local account files plus an NSS that answers from them, unless a case makes them disagree."""

    def __init__(self, tmp_path, monkeypatch):
        self.passwd, self.group = tmp_path / "passwd", tmp_path / "group"
        self.passwd.write_text("root:x:0:0::/root:/bin/bash\n" + OTHERS + f"{OP}:x:1500:1500::/home/{OP}:/bin/bash\n")
        self.group.write_text(f"root:x:0:\nsystemd-oom:x:990:\npolkitd:x:991:\n{OP}:x:1500:\n")
        self.nss_only, self.extra_groups = {}, {}
        monkeypatch.setattr(accounts, "PASSWD", self.passwd)
        monkeypatch.setattr(accounts, "GROUP", self.group)
        monkeypatch.setattr(accounts, "ENROLLMENT", tmp_path / "accounts.json")
        monkeypatch.setattr(accounts.pwd, "getpwnam", lambda name: self.user(lambda p: p.pw_name == name))
        monkeypatch.setattr(accounts.pwd, "getpwuid", lambda uid: self.user(lambda p: p.pw_uid == uid))
        self.nss_groups = {}
        monkeypatch.setattr(accounts.grp, "getgrnam", lambda name: self.grp(lambda g: g.gr_name == name))
        monkeypatch.setattr(accounts.grp, "getgrgid", lambda gid: self.grp(lambda g: g.gr_gid == gid))
        monkeypatch.setattr(accounts.os, "getgrouplist", lambda name, gid: [gid, *self.extra_groups.get(name, [])])

        def private(path, maximum):  # mode, type and bound as the real reader; root ownership tested apart
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
                    raise ValueError("native isolation service configuration unavailable")
                return stream.read(maximum + 1)
        monkeypatch.setattr(native_service_config, "read_private_file", private)
        monkeypatch.setattr("woltspace.native_systemd._sync", lambda path: None)

    def user(self, match):
        for line in [*self.nss_only.values(), *self.passwd.read_text().splitlines()]:  # NSS overrides win
            name, _, uid, gid, _, home, shell = line.split(":")
            entry = SimpleNamespace(pw_name=name, pw_uid=int(uid), pw_gid=int(gid), pw_dir=home, pw_shell=shell)
            if match(entry):
                return entry
        raise KeyError

    def grp(self, match):
        for line in [*self.nss_groups.values(), *self.group.read_text().splitlines()]:  # NSS overrides win
            name, _, gid, members = line.split(":")
            entry = SimpleNamespace(gr_name=name, gr_gid=int(gid), gr_mem=[m for m in members.split(",") if m])
            if match(entry):
                return entry
        raise KeyError

    def sysusers(self, start=61200):
        """What systemd-sysusers does for our names: allocate free ids, each with its own group."""
        for offset, name in enumerate(ROLES.values()):
            number = start + offset
            self.passwd.write_text(self.passwd.read_text() + f"{name}:x:{number}:{number}::/nonexistent:/usr/sbin/nologin\n")
            self.group.write_text(self.group.read_text() + f"{name}:x:{number}:\n")

    def edit(self, name, field, value, table="passwd"):
        path = self.passwd if table == "passwd" else self.group
        lines = []
        for line in path.read_text().splitlines():
            parts = line.split(":")
            if parts[0] == name:
                parts[field] = value
            lines.append(":".join(parts))
        path.write_text("\n".join(lines) + "\n")


@pytest.fixture
def host(tmp_path, monkeypatch):
    return Host(tmp_path, monkeypatch)


def record():
    return json.loads(accounts.ENROLLMENT.read_text())


def test_a_fresh_install_pins_allocated_ids_even_where_990_and_991_are_taken(host):
    assert all(accounts.available(role) for role in ROLES)
    accounts.prepare(OP)
    assert record() == {"state": "pending", "roles": ROLES, "operator": OP}
    assert oct(accounts.ENROLLMENT.stat().st_mode & 0o777) == "0o600"
    host.sysusers()
    accounts.complete(OP)
    enrolled = accounts.load()
    assert enrolled["service"] == accounts.Account(61200, 61200) and enrolled["worker"] == accounts.Account(61201, 61201)
    assert record()["roles"]["service"] == {"name": "woltspace-broker", "uid": 61200, "gid": 61200}
    before = accounts.ENROLLMENT.read_bytes()
    accounts.prepare(OP)  # an exact retry changes nothing
    accounts.complete(OP)
    assert accounts.ENROLLMENT.read_bytes() == before and accounts.load() == enrolled
    assert all(accounts.available(role) for role in ROLES)
    assert sorted(p.name for p in accounts.ENROLLMENT.parent.iterdir() if p.name.startswith(".accounts")) == []


@pytest.mark.parametrize("pending", [False, True])
def test_an_existing_name_is_never_adopted(host, pending):
    if pending:
        accounts.prepare(OP)  # interrupted after sysusers: pending, but the names now exist
    host.sysusers()
    with pytest.raises(ValueError, match="native service accounts unavailable"):
        accounts.prepare(OP)
    assert (record() if pending else None) == ({"state": "pending", "roles": ROLES, "operator": OP} if pending else None)
    assert not accounts.available("service")
    assert not accounts.ENROLLMENT.exists() or record()["state"] == "pending"


@pytest.mark.parametrize("drift", ["uid", "gid", "shell", "home-nss", "second-name", "supplementary", "group-member",
                                   "primary-group-user",
                                   "group-gid", "nss-only", "file-only", "shared-role-id", "vanished"])
def test_any_drift_after_enrollment_refuses_use(host, drift):
    accounts.prepare(OP)
    host.sysusers()
    accounts.complete(OP)
    service = ROLES["service"]
    if drift == "uid":
        host.edit(service, 2, "61299")
    elif drift == "gid":
        host.edit(service, 3, "61201")
    elif drift == "shell":
        host.edit(service, 6, "/bin/bash")
    elif drift == "home-nss":
        host.nss_only[service] = f"{service}:x:61200:61200::/elsewhere:/usr/sbin/nologin"  # NSS disagrees with the file
    elif drift == "second-name":
        host.passwd.write_text(host.passwd.read_text() + "intruder:x:61200:61200::/:/usr/sbin/nologin\n")
    elif drift == "supplementary":
        host.extra_groups[service] = [27]
    elif drift == "primary-group-user":  # another local login whose primary group is the service group
        host.passwd.write_text(host.passwd.read_text() + "alice:x:1500:61200::/home/alice:/bin/bash\n")
    elif drift == "group-member":
        host.edit(service, 3, "alice", table="group")
    elif drift == "group-gid":
        host.edit(service, 2, "61277", table="group")
    elif drift == "nss-only":
        host.passwd.write_text("".join(line + "\n" for line in host.passwd.read_text().splitlines()
                                       if not line.startswith(service + ":")))
        host.nss_only[service] = f"{service}:x:61200:61200::/nonexistent:/usr/sbin/nologin"
    elif drift == "file-only":
        host.passwd.write_text(host.passwd.read_text() + "+::::::\n")  # a compat entry: no exact local answer
    elif drift == "shared-role-id":
        host.edit(ROLES["worker"], 2, "61200")
    else:
        host.passwd.write_text("".join(line + "\n" for line in host.passwd.read_text().splitlines()
                                       if not line.startswith(service + ":")))
        host.group.write_text("".join(line + "\n" for line in host.group.read_text().splitlines()
                                      if not line.startswith(service + ":")))
    for step in (accounts.load, lambda: accounts.prepare(OP), lambda: accounts.complete(OP)):  # use, retry and completion all refuse
        with pytest.raises(ValueError):
            step()
    assert not accounts.available("service") or drift == "shared-role-id"


@pytest.mark.parametrize("tamper", [{"state": "pending", "roles": {**ROLES, "service": "root"}},
                                    {"state": "enrolled", "roles": {r: {"name": n, "uid": 0, "gid": 0} for r, n in ROLES.items()}},
                                    {"state": "enrolled", "roles": {}}, {"state": "other"}, []])
def test_an_unexpected_record_refuses(host, tamper):
    accounts.ENROLLMENT.write_text(json.dumps(tamper))
    accounts.ENROLLMENT.chmod(0o600)
    for step in (lambda: accounts.prepare(OP), lambda: accounts.complete(OP), accounts.load):
        with pytest.raises((ValueError, AttributeError)):
            step()


def test_completion_needs_its_recorded_intent_and_every_role(host):
    host.sysusers()
    with pytest.raises(ValueError):
        accounts.complete(OP)  # no pending intent: never adopt what was already there
    assert not accounts.ENROLLMENT.exists()


@pytest.mark.parametrize("source", ["directory-service", "group-only", "directory-group"])
def test_a_name_known_to_only_one_source_is_not_absent_on_a_fresh_host(host, source):
    service = ROLES["service"]
    if source == "directory-service":
        host.nss_only[service] = f"{service}:x:5000:5000::/:/usr/sbin/nologin"  # e.g. an LDAP account
    elif source == "group-only":
        host.group.write_text(host.group.read_text() + f"{service}:x:5000:\n")
    else:
        host.nss_groups[service] = f"{service}:x:5000:"  # a directory-service group with the service name
    with pytest.raises(ValueError):
        accounts.prepare(OP)
    assert not accounts.ENROLLMENT.exists() and not accounts.available("service")


def test_an_interrupted_publication_never_blocks_the_retry(host, monkeypatch):
    accounts.prepare(OP)
    host.sysusers()
    real = accounts.os.replace

    def crash(*args):
        raise KeyboardInterrupt  # the installer dies between writing the new record and publishing it

    monkeypatch.setattr(accounts.os, "replace", crash)
    with pytest.raises(KeyboardInterrupt):
        accounts.complete(OP)
    for stray in (".accounts-stray", ".accounts.json.tmp"):  # what a SIGKILL leaves, under any temporary name
        (accounts.ENROLLMENT.parent / stray).write_text("left by a hard crash")
    assert record()["state"] == "pending"
    monkeypatch.setattr(accounts.os, "replace", real)
    accounts.complete(OP)  # the retry publishes; strays never block it
    assert record()["state"] == "enrolled" and accounts.load()["service"] == accounts.Account(61200, 61200)


def enroll(host):
    accounts.prepare(OP)
    host.sysusers()
    accounts.complete(OP)


def test_the_operator_is_pinned_apart_from_the_service_roles(host):
    enroll(host)
    assert record()["operator"] == {"name": OP, "uid": 1500, "gid": 1500} and OP not in record()["roles"]
    assert accounts.load_operator(OP) == accounts.Account(1500, 1500)
    with pytest.raises(ValueError):
        accounts.load_operator("someone-else")  # a different configured operator is not the enrolled one


@pytest.mark.parametrize("drift", ["renumbered", "regrouped", "renamed", "removed"])
def test_operator_drift_refuses_load_and_reinstall(host, drift):
    enroll(host)
    if drift == "renumbered":  # another login now holds the old number, the operator a new one
        host.edit(OP, 2, "1600")
        host.passwd.write_text(host.passwd.read_text() + "mallory:x:1500:1500::/home/mallory:/bin/bash\n")
    elif drift == "regrouped":
        host.edit(OP, 3, "1501")
    elif drift == "renamed":
        host.passwd.write_text(host.passwd.read_text().replace(f"{OP}:x:1500", "newname:x:1500"))
    else:
        host.passwd.write_text("".join(line + "\n" for line in host.passwd.read_text().splitlines()
                                       if not line.startswith(OP + ":")))
    for step in (accounts.load, lambda: accounts.load_operator(OP), lambda: accounts.prepare(OP),
                 lambda: accounts.complete(OP)):
        with pytest.raises(ValueError):
            step()


def test_the_operator_must_exist_and_stay_the_recorded_one(host):
    with pytest.raises(ValueError):
        accounts.prepare("absent-login")  # no intent is written for a login that does not exist
    assert not accounts.ENROLLMENT.exists()
    accounts.prepare(OP)
    host.passwd.write_text(host.passwd.read_text() + "other:x:1700:1700::/home/other:/bin/bash\n")
    with pytest.raises(ValueError):
        accounts.prepare("other")  # the pending intent names a different operator
    host.sysusers()
    with pytest.raises(ValueError):
        accounts.complete("other")
    assert record()["state"] == "pending"


def test_the_operator_may_share_no_identity_with_a_service_role(host):
    accounts.prepare(OP)
    host.sysusers()
    host.nss_only[OP] = f"{OP}:x:61200:61200::/home/{OP}:/bin/bash"  # a directory account on a role's number
    with pytest.raises(ValueError):
        accounts.complete(OP)
    assert record()["state"] == "pending"


@pytest.mark.parametrize("shape", ["pre-operator", "duplicate-key"])
def test_an_older_or_ambiguous_enrollment_stays_closed(host, shape):
    enroll(host)
    data = record()
    if shape == "pre-operator":  # an enrollment written before the operator was pinned
        del data["operator"]
        text = json.dumps(data)
    else:
        text = json.dumps(data)[:-1] + ', "state": "pending"}'  # one key, two meanings
    accounts.ENROLLMENT.write_text(text)
    accounts.ENROLLMENT.chmod(0o600)
    for step in (accounts.load, lambda: accounts.load_operator(OP), lambda: accounts.prepare(OP),
                 lambda: accounts.complete(OP)):
        with pytest.raises(ValueError):
            step()
