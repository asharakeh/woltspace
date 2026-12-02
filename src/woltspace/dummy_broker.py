"""Protected identity broker, stage 1: owner-only registry admin and one dummy action.

The broker runs as the service uid. Only uid 0 in the container (reached from the host through
`docker exec -u 0`, i.e. the host's Docker authority) may administer it; the kernel reports the
caller (SO_PEERCRED). A protected SQLite registry on the dedicated volume holds principals with
opaque stable IDs, typed resources, grants and a redacted audit. Lookups use an in-memory snapshot;
one writer thread commits every mutation together with its audit row. Stored grants start inactive
on every broker start until the owner grants them again, so restored or old media revives nothing.
Intake stays the serial admin socket: the writer and the lookup are separate, not yet concurrent.
"""
from array import array
from collections import deque
from concurrent.futures import Future
import base64
import errno
import hashlib
import json
import os
import pwd
import queue
import re
import secrets
import select
import socket
import sqlite3
import stat
import struct
import sys
import threading
import time
from pathlib import Path
from typing import ClassVar, NamedTuple

POLICY_DIR = Path("/var/lib/woltspace-secrets")
SOCKET = Path("/run/woltspace-broker/admin.sock")  # 0600 in a 0711 directory: only the service and root
LAUNCH = "launch.sock"
EFFECT, TELEGRAM = "effect.sock", "telegram.notice"
CREATE = "create.sock"  # 0666 beside it: the ordinary create route, nothing else
ACTION, ADMIN_UID, MAX_REQUEST, CAPACITY, PENDING, GROUP = "dummy.ping", 0, 512, 64, 16, 8
MAX_REPLY = 8192
WORKERS, WAITING, PER_WOLT, BINDINGS = 2, 6, 3, 128
DUMMY_DELAY = 0.5
ACTIONS = {ACTION: ("secret", "dummy", "ping"), TELEGRAM: ("effect", "telegram", "notice")}  # allowlisted action -> (resource type, resource, operation)
FIELDS = {"enroll": ("wolt",), "rename": ("wolt", "to"), "retire": ("wolt",), "register": ("action",),
          "arm": ("action",), "grant": ("wolt", "action"), "revoke": ("wolt", "action"), "run": ("wolt", "action"),
          "folder-status": ("wolt",), "provision": ("wolt",), "share": ("wolt", "path", "to"), "unshare": ("wolt", "path", "to")}
FOLDER_OPS, SHARES, INCOMING, OUTGOING = {"provision", "share", "unshare"}, 256, 16, 16  # rows: all, per wolt
PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")


def valid_path(path) -> bool:
    """A share directory relative to its root: no empty, hidden, '.' or '..' component, bounded."""
    return (isinstance(path, str) and len(path) <= 128 and 0 < path.count("/") + 1 <= 8
            and all(PART.fullmatch(part) for part in path.split("/")))
NAME = re.compile(r"[a-z][a-z0-9-]{0,39}")
SESSION = re.compile(r"[a-z][a-z0-9-]{0,127}")
ATTEMPT = re.compile(r"[0-9a-f]{12}")
ATTEMPT_TTL = 15
DENIAL_WINDOW, DENIALS = 60.0, 32  # audited refusals per caller class and operation per window
PRINCIPAL = re.compile(r"p-[0-9a-f]{32}")
CWD_DIGEST = re.compile(r"[0-9a-f]{64}")

def valid_cwd_suffix(value):
    return (isinstance(value, str) and value.isprintable() and len(json.dumps(value)) <= 128
            and all(part not in ("", ".", "..") for part in value.split("/")))


# Protected create: the ordinary node may only ask and report; the owner reviews and approves exact terms.
ORDINARY = {"create-request": ("request", "terms"), "create-status": ("request",), "create-report": ("request", "stage")}
OWNER = {"review": ("code",), "approve": ("code", "terms"), "reconcile": ("code",), "reject": ("code",)}
TERMS = ("name", "type", "harness", "model", "display", "policy", "role", "description")
CHECKS = {"request": re.compile(r"[0-9a-f]{32}"), "code": re.compile(r"c-[0-9a-f]{8}"),
          "stage": re.compile(r"scaffolding|scaffolded|ambiguous|launching|launched|launch-failed"),
          "terms": re.compile(r"[0-9a-f]{12}"), "session": SESSION,
          "conversation": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")}
# Each step is claimed once ("-ing"), so concurrent retries never scaffold or launch twice. A claim left
# by a crash is uncertain: only the owner's reconcile clears it, so a first launch is never silently repeated.
REPORTS = {"scaffolding": {"approved"}, "scaffolded": {"scaffolding"}, "ambiguous": {"approved", "scaffolding"},
           "launching": {"scaffolded", "launch-failed"}, "launched": {"launching"}, "launch-failed": {"launching"}}
RECONCILE = {"ambiguous": "approved", "scaffolding": "approved", "launching": "launch-failed"}
FILES = {"registry.db": 0o600, "registry.db-journal": 0o600, "action.key": 0o400}
TABLES = """
CREATE TABLE principals (id TEXT PRIMARY KEY, name TEXT UNIQUE, retired INTEGER NOT NULL DEFAULT 0);
CREATE TABLE resources (id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL UNIQUE);
CREATE TABLE grants (principal TEXT NOT NULL REFERENCES principals, resource TEXT NOT NULL REFERENCES resources,
                     operation TEXT NOT NULL, PRIMARY KEY (principal, resource, operation));
CREATE TABLE audit (seq INTEGER PRIMARY KEY, caller TEXT NOT NULL, op TEXT NOT NULL, principal TEXT,
                    action TEXT NOT NULL, result TEXT NOT NULL);
"""
CREATES = """CREATE TABLE creates (request TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
                      terms TEXT NOT NULL, status TEXT NOT NULL, principal TEXT REFERENCES principals);
"""
# v3: the exact first session a successful create launched, recorded with its "launched" transition. The column
# is added the same way on a fresh and on a migrated volume, so their schemas compare equal.
SESSION_COLUMN = "ALTER TABLE creates ADD COLUMN session TEXT; ALTER TABLE creates ADD COLUMN conversation TEXT;"
# v4: one private root per stable id and owner read shares of a directory below it, apart from action grants.
FOLDERS = """CREATE TABLE folders (principal TEXT PRIMARY KEY REFERENCES principals);
CREATE TABLE shares (source TEXT NOT NULL REFERENCES folders, path TEXT NOT NULL,
                     recipient TEXT NOT NULL REFERENCES principals, token TEXT NOT NULL UNIQUE,
                     PRIMARY KEY (source, path, recipient));
"""
SCHEMA = f"{TABLES}{CREATES}{SESSION_COLUMN}{FOLDERS}PRAGMA user_version = 4;\n"


def action(store: Path) -> dict:
    if not store.read_text():
        raise ValueError("dummy store unavailable")
    return {"result": "accepted"}


def _open(path: Path, flags: int = os.O_RDONLY) -> int:
    """Open without following a link or blocking on a FIFO; the descriptor must be our private file."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, FILES[path.name])
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != FILES[path.name]):
        os.close(fd)
        raise ValueError("unsafe broker file")
    return fd


def _key(policy_dir: Path) -> None:
    """The dummy custody: a key file apart from the registry, checked but never returned."""
    fd = _open(policy_dir / "action.key")
    try:
        if not re.fullmatch(rb"[0-9a-f]{64}", os.read(fd, 65)):
            raise ValueError("malformed broker key")
    finally:
        os.close(fd)


def _write_key(policy_dir: Path) -> None:
    """Custody initialization, once per volume at startup: atomic and durable, never a rotation.

    A stale temp file from an unclean stop is dropped first."""
    path = policy_dir / "action.key"
    tmp = path.with_name("action.key.tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as stream:
        stream.write(secrets.token_hex(32).encode())  # the synthetic secret is born here
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)
    dfd = os.open(policy_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def open_registry(policy_dir: Path) -> sqlite3.Connection:
    """Open or create the protected registry; any other or older layout fails closed, untouched."""
    info = policy_dir.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("unsafe broker policy directory")
    names = {p.name for p in policy_dir.iterdir()}
    if names - set(FILES) - {"action.key.tmp"} or ("registry.db" not in names and names - {"action.key.tmp"}):
        raise ValueError("incompatible broker volume")
    path = policy_dir / "registry.db"
    fd = _open(path, os.O_RDWR | os.O_CREAT)
    try:
        header = os.read(fd, 100)
    finally:
        os.close(fd)
    if header and (header[:16] != b"SQLite format 3\x00" or header[18:20] != b"\x01\x01"):
        raise ValueError("incompatible broker registry")  # not SQLite, or WAL: refused before any open
    if "registry.db-journal" in names:
        os.close(_open(policy_dir / "registry.db-journal"))  # a hot journal is recovered only if ours
    db = sqlite3.connect(f"file:{path}?mode=rw", uri=True, isolation_level=None, check_same_thread=False)
    try:
        db.execute("PRAGMA synchronous = FULL")  # connection settings only; nothing is written yet
        db.execute("PRAGMA foreign_keys = ON")
        empty = db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0] == 0
        if empty and names <= {"registry.db"} and db.execute("PRAGMA user_version").fetchone()[0] == 0:
            db.execute("PRAGMA journal_mode = DELETE")
            db.executescript(f"BEGIN IMMEDIATE; {SCHEMA} COMMIT;")  # first start, or one cut short
        for version, older, steps in ((1, EXPECTED_V1, CREATES + SESSION_COLUMN), (2, EXPECTED_V2, SESSION_COLUMN),
                                      (3, EXPECTED_V3, "")):  # rows kept; no folders or shares yet
            if db.execute("PRAGMA user_version").fetchone()[0] == version and contract(db) == contract(older):
                db.executescript(f"BEGIN IMMEDIATE; {steps} {FOLDERS} PRAGMA user_version = 4; COMMIT;")
        if db.execute("PRAGMA user_version").fetchone()[0] != 4 or contract(db) != contract(EXPECTED):
            raise ValueError("incompatible broker registry")
        if db.execute("SELECT count(*) FROM principals WHERE name IS NOT NULL").fetchone()[0] > CAPACITY:
            raise ValueError("malformed broker registry")
    except (sqlite3.Error, ValueError):
        db.close()
        raise ValueError("incompatible broker registry")
    return db


def contract(db: sqlite3.Connection) -> list:
    return db.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name").fetchall()


EXPECTED, EXPECTED_V1, EXPECTED_V2, EXPECTED_V3 = (sqlite3.connect(":memory:", check_same_thread=False)
                                                   for _ in range(4))
EXPECTED.executescript(SCHEMA)
EXPECTED_V1.executescript(TABLES)
EXPECTED_V2.executescript(f"{TABLES}{CREATES}")
EXPECTED_V3.executescript(f"{TABLES}{CREATES}{SESSION_COLUMN}")


class Authz:
    """In-memory snapshot for lookups. Narrowing applies before a change is durable, widening after."""

    def __init__(self, db: sqlite3.Connection, policy_dir: Path):
        self.lock, self.policy_dir, self.active = threading.Lock(), policy_dir, set()  # every start: none
        self.bindings = {}  # session -> current WorkerBinding; never persisted
        self.names = dict(db.execute("SELECT name, id FROM principals WHERE name IS NOT NULL"))
        self.stored = {(pid, f"{resource}.{operation}") for pid, resource, operation in db.execute(
            "SELECT principal, resources.name, operation FROM grants JOIN resources ON resources.id = resource")}

    def admit(self, wolt: str, name: str) -> str:
        with self.lock:  # one decision point, ordered with narrowing
            pid = self.names.get(wolt)
            if pid is None:
                return "unknown-wolt"
            if (pid, name) not in self.active:  # a retained row alone confers no access
                return "inactive" if (pid, name) in self.stored else "not-granted"
        try:  # the dummy action runs outside the lock: it checks the custody and returns no secret
            _key(self.policy_dir)
        except (OSError, ValueError):
            return "storage-error"
        return "ok"

    def narrow(self, op: str, wolt: str, name: str) -> None:
        """Early narrowing by the name as the snapshot knows it; the commit repeats it by id."""
        with self.lock:
            pid = self.names.get(wolt)
            if pid is not None:
                self.drop(op, pid, wolt, name)

    # drop and widen run with self.lock held: by narrow, or by the writer for a whole committed batch.
    def drop(self, op: str, pid: str, wolt: str | None = None, name: str | None = None) -> None:
        if op == "retire":
            self.names = {n: i for n, i in self.names.items() if i != pid}
            self.bindings = {s: b for s, b in self.bindings.items() if b.principal != pid}
        elif op == "rename" and self.names.get(wolt) == pid:
            del self.names[wolt]
        for grants in (self.active, self.stored):
            grants -= {g for g in grants if g[0] == pid and (op == "retire" or op == "revoke" and g[1] == name)}

    def widen(self, names: dict, grant: tuple | None = None) -> None:
        self.names.update(names)
        self.active |= {grant} if grant else set()


class Writer:
    """The one registry writer: bounded pending work, queued mutations grouped into one commit."""

    def __init__(self, db: sqlite3.Connection, authz: Authz):
        self.db, self.authz, self.queue = db, authz, queue.Queue(PENDING)
        threading.Thread(target=self._loop, daemon=True).start()

    def submit(self, work) -> dict:
        """`work(db)` returns (reply, change applied to the snapshot after commit) in its own savepoint."""
        slot = [threading.Event(), {"result": "storage-error"}]
        try:
            self.queue.put_nowait((work, slot))
        except queue.Full:
            return {"result": "busy"}
        slot[0].wait()
        return slot[1]

    def commit(self) -> None:
        self.db.execute("COMMIT")

    def _loop(self) -> None:
        while True:
            batch = [self.queue.get()]
            while len(batch) < GROUP and not self.queue.empty():
                batch.append(self.queue.get_nowait())
            results, changes = [], []
            try:
                self.db.execute("BEGIN IMMEDIATE")
                for work, _ in batch:
                    self.db.execute("SAVEPOINT one")
                    try:
                        result, change = work(self.db)
                    except Exception:  # this mutation and its audit row go together or not at all
                        self.db.execute("ROLLBACK TO one")
                        result, change = {"result": "storage-error"}, None
                    self.db.execute("RELEASE one")
                    results.append(result)
                    changes += [change] if change else []
                self.commit()
            except Exception:  # the writer outlives any failed batch
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                results, changes = [{"result": "storage-error"}] * len(batch), []  # early narrowing stays
            with self.authz.lock:  # the committed batch becomes visible to admission all at once
                for change in changes:  # in queue order; wider access is published only after the commit
                    change(self.authz)
            for (_, slot), result in zip(batch, results):  # replies only after publication
                slot[1] = result
                slot[0].set()


def audit(db, caller: str, op: str, principal, name: str, result: str, change=None) -> tuple:
    db.execute("INSERT INTO audit (caller, op, principal, action, result) VALUES (?, ?, ?, ?, ?)",
               (caller, op, principal, name, result))
    return {"result": result}, change


class FolderStore:
    """The service-owned private folders: 0700 directories and 0600 files only this uid can traverse.

    Every operation runs in the registry writer, so it sees the current grants and is the only actor
    on the store. Paths are walked a part at a time without following links; dot names are internal."""
    FILE, ENTRIES, TREE, FRAME = 32768, 256, 1024, 65536
    DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def __init__(self, path: Path):
        self.fd = os.open(path, self.DIR)
        info = os.fstat(self.fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            os.close(self.fd)
            raise ValueError("unsafe private folder store")

    def clean_temporary(self, pid: str) -> None:
        try:
            root = self._open(pid, ())
        except OSError:
            return  # readiness claims will refuse missing or unsafe roots
        try:
            info = os.fstat(root)
            if info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700:
                for _, _, files, fd in os.fwalk(dir_fd=root):
                    for name in files:
                        if name.startswith(".tmp-"):
                            os.unlink(name, dir_fd=fd)
        finally:
            os.close(root)

    @staticmethod
    def _check_principal(pid: str) -> None:
        if not isinstance(pid, str) or not PRINCIPAL.fullmatch(pid):
            raise OSError("invalid private folder principal")

    def _open(self, pid: str, parts) -> int:
        self._check_principal(pid)
        fd = os.open(pid, self.DIR, dir_fd=self.fd)
        try:
            for part in parts:
                child = os.open(part, self.DIR, dir_fd=fd)
                os.close(fd)
                fd = child
        except BaseException:
            os.close(fd)
            raise
        return fd

    def ensure(self, pid: str, has_row: bool) -> None:
        self._check_principal(pid)
        if not has_row:
            try:
                os.mkdir(pid, 0o700, dir_fd=self.fd)
            except FileExistsError:
                pass  # a rolled-back transaction may have left an empty directory
        fd = self._open(pid, ())
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise OSError("unsafe private folder")
            if not has_row:
                if os.listdir(fd):
                    raise OSError("unregistered private folder is occupied")
                os.fsync(fd)
                os.fsync(self.fd)
        finally:
            os.close(fd)

    def is_dir(self, pid: str, path: str) -> bool:
        try:
            os.close(self._open(pid, path.split("/")))
            return True
        except OSError:
            return False

    def _count(self, pid: str) -> int:
        root = self._open(pid, ())
        try:
            return sum(len(dirs) + len(files) for _, dirs, files, _ in os.fwalk(dir_fd=root))
        finally:
            os.close(root)

    def run(self, db, pid: str, args: dict, snapshot: dict) -> dict:
        """One typed request for a verified binding: own-root operations, or list/read of a current share."""
        op, share = args.get("op"), args.get("share")
        fields = {"shares": set(), "list": {"path"}, "read": {"path"}, "mkdir": {"path"}, "write": {"path", "data"},
                  "move": {"path", "to"}, "remove": {"path"}}.get(op) if isinstance(op, str) else None
        if (fields is None or not set(args) - {"op", "share"} <= fields
                or not fields - ({"path"} if op == "list" else set()) <= set(args)
                or not all(valid_path(args[k]) for k in ("path", "to") if k in args)):
            return {"result": "invalid"}  # only a listing may omit its path, meaning the root
        path = args.get("path", "")
        current = lambda source, base, token: db.execute(  # this exact grant, again on every request: a revoke
            "SELECT 1 FROM shares WHERE source = ? AND path = ? AND recipient = ? AND token = ?",  # and re-share
            (source, base, pid, token)).fetchone()  # is a new grant that only a new launch binds
        if op == "shares":
            names = dict(db.execute("SELECT id, name FROM principals"))
            return {"result": "ok", "shares": [[n, names.get(grant[0]), grant[1]] for n, grant
                                               in enumerate(snapshot["incoming"], 1) if current(*grant)]}
        if share is not None:
            if (op not in ("list", "read") or type(share) is not int or not 0 < share <= len(snapshot["incoming"])):
                return {"result": "denied" if isinstance(share, int) and op not in ("list", "read") else "invalid"}
            source, base, token = snapshot["incoming"][share - 1]
            if not current(source, base, token):
                return {"result": "denied"}
            parts = base.split("/") + (path.split("/") if path else [])
        else:
            if not snapshot["own"] or not db.execute("SELECT 1 FROM folders WHERE principal = ?", (pid,)).fetchone():
                return {"result": "denied"}
            source, parts = pid, path.split("/") if path else []
        try:
            return self._apply(db, op, source, parts, args)
        except FileNotFoundError:
            return {"result": "missing"}
        except FileExistsError:
            return {"result": "exists"}
        except OSError as error:
            return {"result": "not-empty" if error.errno == errno.ENOTEMPTY else
                    "invalid" if error.errno in (errno.ENOTDIR, errno.EISDIR, errno.ELOOP, errno.EINVAL)
                    else "unavailable"}

    def _apply(self, db, op, source, parts, args) -> dict:
        if op == "list":
            fd = self._open(source, parts)
            try:
                entries, names = [], sorted(n for n in os.listdir(fd) if PART.fullmatch(n))  # addressable only
                for name in names[:self.ENTRIES]:  # a restored directory may hold more: the reply stays bounded
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode):
                        entries.append([name, "d" if stat.S_ISDIR(info.st_mode) else "f", info.st_size])
                return {"result": "ok", "entries": entries, **({"truncated": True} if len(names) > self.ENTRIES else {})}
            finally:
                os.close(fd)
        parent = self._open(source, parts[:-1])
        name = parts[-1]
        try:
            if op == "read":
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
                if not stat.S_ISREG(os.fstat(fd).st_mode):  # checked before wrapping: closed on every refusal
                    os.close(fd)
                    return {"result": "invalid"}
                with os.fdopen(fd, "rb") as stream:
                    data = stream.read(self.FILE + 1)
                if len(data) > self.FILE:
                    return {"result": "too-large"}
                return {"result": "ok", "data": base64.b64encode(data).decode()}
            held = [path for (path,) in db.execute("SELECT path FROM shares WHERE source = ?", (source,))]
            moving = "/".join(parts)
            if op in ("move", "remove") and any(p == moving or p.startswith(moving + "/") for p in held):
                return {"result": "shared"}  # a share root and its ancestry stay bound until revoked
            try:
                existing = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                existing = None
            if op == "remove":
                if existing is None:
                    return {"result": "missing"}
                (os.rmdir if stat.S_ISDIR(existing.st_mode) else os.unlink)(name, dir_fd=parent)
                return {"result": "ok"}
            if op == "move":
                if existing is None:
                    return {"result": "missing"}
                to = args["to"].split("/")
                target = self._open(source, to[:-1])
                try:
                    try:
                        os.stat(to[-1], dir_fd=target, follow_symlinks=False)
                        return {"result": "exists"}
                    except FileNotFoundError:
                        pass
                    if len(os.listdir(target)) >= self.ENTRIES:
                        return {"result": "full"}
                    os.rename(name, to[-1], src_dir_fd=parent, dst_dir_fd=target)
                finally:
                    os.close(target)
                return {"result": "ok"}
            if existing is not None and (op == "mkdir" or not stat.S_ISREG(existing.st_mode)):
                return {"result": "exists"}  # mkdir never reuses a name; a file never replaces a directory
            if existing is None and (len(os.listdir(parent)) >= self.ENTRIES or self._count(source) >= self.TREE):
                return {"result": "full"}
            if op == "mkdir":
                os.mkdir(name, 0o700, dir_fd=parent)
                return {"result": "ok"}
            try:
                data = base64.b64decode(args["data"], validate=True) if isinstance(args["data"], str) else None
            except ValueError:
                data = None
            if data is None or len(data) > self.FILE:
                return {"result": "too-large" if data else "invalid"}
            temporary = ".tmp-" + secrets.token_hex(8)  # whole old or whole new bytes for any reader
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.rename(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
            except BaseException:
                os.unlink(temporary, dir_fd=parent)
                raise
            os.fsync(parent)
            return {"result": "ok"}
        finally:
            os.close(parent)


def ensure_folder(db, pid: str, store: FolderStore) -> None:
    has_row = db.execute("SELECT 1 FROM folders WHERE principal = ?", (pid,)).fetchone() is not None
    store.ensure(pid, has_row)
    if not has_row:
        db.execute("INSERT INTO folders VALUES (?)", (pid,))


def folder_mutation(db, op: str, pid: str, to: str, path: str, store: "FolderStore | None" = None, caller="host-admin") -> tuple:
    """Folder policy by stable id; names were resolved now, at administration time."""
    if store is None:
        return audit(db, caller, op, pid, "other", "unavailable")  # no private folder volume
    if op == "provision":
        try:
            ensure_folder(db, pid, store)
        except OSError:
            return audit(db, caller, op, pid, "other", "unavailable")
        reply, _ = audit(db, caller, op, pid, "other", "ok")
        return {**reply, "id": pid}, None
    row = db.execute("SELECT id FROM principals WHERE name = ?", (to,)).fetchone()
    if row is None or row[0] == pid:
        return audit(db, caller, op, pid, "other", "unknown-wolt" if row is None else "invalid")
    key = (pid, path, row[0])
    if op == "share":
        if not db.execute("SELECT 1 FROM folders WHERE principal = ?", (pid,)).fetchone():
            return audit(db, caller, op, pid, "other", "not-provisioned")
        counts = db.execute("SELECT count(*), sum(source = ?), sum(recipient = ?) FROM shares", key[::2]).fetchone()
        if (not db.execute("SELECT 1 FROM shares WHERE source = ? AND path = ? AND recipient = ?", key).fetchone()
                and (counts[0] >= SHARES or (counts[1] or 0) >= OUTGOING or (counts[2] or 0) >= INCOMING)):
            return audit(db, caller, op, pid, "other", "full")
        if not store.is_dir(pid, path):  # checked in the writer, so no move or remove can interleave
            return audit(db, caller, op, pid, "other", "missing")
        db.execute("INSERT OR IGNORE INTO shares VALUES (?, ?, ?, ?)", (*key, "g-" + secrets.token_hex(16)))
        reply, _ = audit(db, caller, op, pid, "other", "ok")
        return {**reply, "id": pid}, None
    db.execute("DELETE FROM shares WHERE source = ? AND path = ? AND recipient = ?", key)
    return audit(db, caller, op, pid, "other", "ok")


def folder_status(db, pid: str, caller="host-admin") -> tuple:
    provisioned = db.execute("SELECT 1 FROM folders WHERE principal = ?", (pid,)).fetchone() is not None
    grants = db.execute(
        "SELECT shares.path, principals.name FROM shares JOIN principals ON principals.id = shares.recipient "
        "WHERE shares.source = ? AND principals.name IS NOT NULL ORDER BY shares.path, principals.name LIMIT ?",
        (pid, OUTGOING + 1),
    ).fetchall()
    if len(grants) > OUTGOING or any(
        not valid_path(path) or not isinstance(name, str) or not NAME.fullmatch(name) for path, name in grants
    ):
        return audit(db, caller, "folder-status", pid, "other", "unavailable")
    reply, _ = audit(db, caller, "folder-status", pid, "other", "ok")
    return {**reply, "provisioned": provisioned, "grants": [
        {"path": path, "to": name} for path, name in grants
    ]}, None


def folder_snapshot(db, pid: str) -> tuple:
    """The current policy for exactly this verified launch, read in the writer, never from a cache."""
    own = db.execute("SELECT 1 FROM folders WHERE principal = ?", (pid,)).fetchone() is not None
    incoming = db.execute("SELECT source, path, token FROM shares WHERE recipient = ? ORDER BY source, path", (pid,))
    return {"own": own, "incoming": [list(row) for row in incoming]}, None


def mutate(db, op: str, wolt: str, name: str, to: str, path: str = "", store=None, *, caller="host-admin") -> tuple:
    """One policy mutation and its audit row, validated against the durable registry."""
    row = db.execute("SELECT id FROM principals WHERE name = ?", (wolt,)).fetchone()
    pid, change, label = row[0] if row else None, None, name if "action" in FIELDS[op] else "other"
    resource = ACTIONS[name][:2]
    rid = db.execute("SELECT id FROM resources WHERE type = ? AND name = ?", resource).fetchone()
    if op == "enroll" and pid is None:
        if db.execute("SELECT count(*) FROM principals WHERE name IS NOT NULL").fetchone()[0] >= CAPACITY:
            return audit(db, "host-admin", op, None, label, "full")
        pid = "p-" + secrets.token_hex(16)  # opaque, never derived from or reused for a name
        db.execute("INSERT INTO principals (id, name) VALUES (?, ?)", (pid, wolt))
        change = lambda authz: authz.widen({wolt: pid})
    elif op == "register":
        if rid is None:
            db.execute("INSERT INTO resources VALUES (?, ?, ?)", ("r-" + secrets.token_hex(16), *resource))
    elif op == "enroll":
        pass
    elif pid is None:
        return audit(db, caller, op, None, label, "unknown-wolt")
    elif op == "rename":
        if db.execute("SELECT 1 FROM principals WHERE name = ?", (to,)).fetchone():  # keep the old name
            return audit(db, "host-admin", op, pid, label, "exists", lambda authz: authz.widen({wolt: pid}))
        if db.execute("SELECT 1 FROM creates WHERE principal = ? AND status NOT IN ('launched', 'retired')",
                      (pid,)).fetchone():  # an unfinished create still scaffolds or launches under this name
            return audit(db, "host-admin", op, pid, label, "creating", lambda authz: authz.widen({wolt: pid}))
        db.execute("UPDATE principals SET name = ? WHERE id = ?", (to, pid))
        change = lambda authz: (authz.drop(op, pid, wolt), authz.widen({to: pid}))
    elif op == "folder-status":
        return folder_status(db, pid, caller)
    elif op in FOLDER_OPS:
        return folder_mutation(db, op, pid, to, path, store, caller)
    elif op == "retire":  # its folder row and data stay; every share to or from it ends
        db.execute("DELETE FROM shares WHERE source = ? OR recipient = ?", (pid, pid))
        db.execute("DELETE FROM grants WHERE principal = ?", (pid,))
        db.execute("UPDATE principals SET name = NULL, retired = 1 WHERE id = ?", (pid,))
        db.execute("UPDATE creates SET status = 'retired' WHERE principal = ?", (pid,))  # the name is free again
        change = lambda authz: authz.drop(op, pid)
    elif rid is None:
        return audit(db, "host-admin", op, pid, label, "not-registered")
    elif op == "grant":
        db.execute("INSERT OR IGNORE INTO grants VALUES (?, ?, ?)", (pid, rid[0], ACTIONS[name][2]))
        change = lambda authz: authz.widen({}, (pid, name))
    else:
        db.execute("DELETE FROM grants WHERE principal = ? AND resource = ? AND operation = ?",
                   (pid, rid[0], ACTIONS[name][2]))
        change = lambda authz: authz.drop(op, pid, wolt, name)  # by id, in order after any queued grant
    reply, _ = audit(db, "host-admin", op, pid, label, "ok")
    return ({**reply, "id": pid} if op == "enroll" else reply), change


def lifecycle(db, caller: str, request: dict, denials=None, folders: FolderStore | None = None) -> tuple:
    """Create reservation states: pending -> approved (one stable ID) -> scaffolded -> launched or launch-failed."""
    op, column = request["op"], "request" if "request" in request else "code"
    row = db.execute(f"SELECT request, code, terms, status, principal, session, conversation FROM creates WHERE {column} = ?",
                     (request[column],)).fetchone()

    def done(result, row=row, change=None, **extra):
        state = {"status": row[3], "code": row[1], **({"id": row[4]} if row[4] else {}),
                 **({"first_session": row[5], "first_conversation": row[6]} if row[5] else {})} if row else {}
        logged = denials.admit(caller, op, result) if denials else result  # refusals stay bounded
        if logged is None:
            return {"result": result}, None
        reply, change = audit(db, caller, op, row[4] if row else None, "other", logged, change)
        return ({**reply, **state, **extra} if result == "ok" else {"result": result}), change

    if op == "create-request":
        terms = json.dumps(request["terms"], sort_keys=True)
        if row:  # a replay returns its recorded state; other terms under the same ID are refused
            return done("ok") if row[2] == terms else done("conflict")
        name = request["terms"]["name"]
        if db.execute("SELECT 1 FROM principals WHERE name = ? UNION SELECT 1 FROM creates WHERE name = ?"
                      " AND status = 'pending'", (name, name)).fetchone():
            return done("name-held")
        row = (request["request"], "c-" + secrets.token_hex(4), terms, "pending", None, None, None)
        db.execute("INSERT INTO creates (request, code, name, terms, status, principal) VALUES (?, ?, ?, ?, ?, ?)",
                   (*row[:2], name, *row[2:5]))
        return done("ok", row)
    if row is None:
        return done("unknown-request")
    if op == "review":
        return done("ok", terms=json.loads(row[2]), fingerprint=hashlib.sha256(row[2].encode()).hexdigest()[:12])
    if op == "approve" and row[3] == "pending":
        name = json.loads(row[2])["name"]
        if request["terms"] != hashlib.sha256(row[2].encode()).hexdigest()[:12]:
            return done("terms-changed")  # the owner approves exactly what they reviewed
        if db.execute("SELECT 1 FROM principals WHERE name = ?", (name,)).fetchone():
            return done("name-held")
        if db.execute("SELECT count(*) FROM principals WHERE name IS NOT NULL").fetchone()[0] >= CAPACITY:
            return done("full")
        pid = "p-" + secrets.token_hex(16)  # persisted once, before any scaffold
        db.execute("INSERT INTO principals (id, name) VALUES (?, ?)", (pid, name))
        db.execute("UPDATE creates SET status = 'approved', principal = ? WHERE request = ?", (pid, row[0]))
        return done("ok", (*row[:3], "approved", pid, None, None), lambda authz: authz.widen({name: pid}))
    if op in {"create-status", "approve"}:  # an approve replay reports the recorded state
        return done("ok")
    target, allowed = {"reconcile": (RECONCILE.get(row[3]), set(RECONCILE)), "reject": ("rejected", {"pending"})}.get(
        op) or (request["stage"], REPORTS[request["stage"]])  # a rejected request frees its name
    if row[3] not in allowed:
        return done("refused")
    if target in {"scaffolding", "launching"}:
        if folders is None:
            if db.execute("SELECT 1 FROM folders LIMIT 1").fetchone():
                return done("unavailable")  # a previously provisioned lodge needs its volume
        else:
            try:
                ensure_folder(db, row[4], folders)
            except OSError:
                return done("unavailable")
    session, conversation = ((request.get("session"), request.get("conversation")) if target == "launched"
                             else row[5:7])
    if target == "launched" and not (session and conversation):
        return done("refused")  # a successful first launch is recorded with its exact session and conversation
    db.execute("UPDATE creates SET status = ?, session = ?, conversation = ? WHERE request = ?",
               (target, session, conversation, row[0]))
    return done("ok", (*row[:3], target, row[4], session, conversation))


def call(request: dict, path: Path | None = None) -> dict:
    """One framed request on the broker socket; the kernel tells the broker who is asking."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(path or SOCKET))
            client.sendall(json.dumps(request).encode() + b"\n")
            reply = json.loads(client.makefile("rb").readline(MAX_REPLY))
    except (OSError, ValueError):
        reply = None
    return reply if isinstance(reply, dict) else {"result": "unavailable"}


class WorkerBinding(NamedTuple):
    principal: str
    session: str
    instance: str


class Dispatcher:
    """Trusted launcher interface. The transport must supply the binding for its channel."""

    def __init__(self, authz: Authz, writer: Writer, effect=False):
        self.authz, self.writer = authz, writer
        self.ready = threading.Condition(authz.lock)
        self.waiting = {}  # one FIFO per principal, in ready-wolt rotation order
        self.running = set()
        self.started = False
        self.effect = effect
        self.peer = self.operation = None
        self.effect_pending = False
        self.arming = False

    def bind(self, principal: str, session: str) -> WorkerBinding | None:
        """Called only by the trusted launcher, with the enrolled stable ID."""
        with self.ready:
            binding = self.prepare_binding(principal, session)
            if binding is not None:
                self.authz.bindings[session] = binding
            return binding

    def prepare_binding(self, principal: str, session: str) -> WorkerBinding | None:
        """Validate under the authorization lock without publishing a replacement."""
        current = self.authz.bindings.get(session)
        if principal not in self.authz.names.values():
            return None
        if current is None and len(self.authz.bindings) >= BINDINGS:
            return None
        if current is not None and current.principal != principal:
            return None
        return WorkerBinding(principal, session, secrets.token_hex(16))

    def end(self, binding: WorkerBinding) -> None:
        with self.ready:
            if self.authz.bindings.get(binding.session) == binding:
                del self.authz.bindings[binding.session]

    def submit(self, binding: WorkerBinding, name: str, alive=None) -> Future:
        future = Future()
        future.set_running_or_notify_cancel()  # the adapter owns completion
        with self.ready:
            if self.authz.bindings.get(binding.session) != binding:
                future.set_result("denied")
            elif name not in ACTIONS:
                future.set_result("unknown-action")
            elif (len(self.waiting.get(binding.principal, ())) >= PER_WOLT
                  or sum(map(len, self.waiting.values())) >= WAITING):
                future.set_result("busy")
            else:
                self.waiting.setdefault(binding.principal, deque()).append((binding, name, future, alive, self.operation))
                if not self.started:
                    self.started = True
                    for _ in range(WORKERS):
                        threading.Thread(target=self._work, daemon=True).start()
                self.ready.notify()
        return future

    def _work(self) -> None:
        while True:
            with self.ready:
                self.ready.wait_for(lambda: self.waiting.keys() - self.running)
                principal = next(pid for pid in self.waiting if pid not in self.running)
                queue_for_wolt = self.waiting.pop(principal)
                binding, name, future, alive, requested = queue_for_wolt.popleft()
                if queue_for_wolt:
                    self.waiting[principal] = queue_for_wolt
                self.running.add(principal)
            try:
                result = self._dispatch(binding, alive) if name == ACTION else self._telegram(binding, alive, requested)
            finally:
                with self.ready:
                    self.running.remove(principal)
                    self.ready.notify()
            future.set_result(result)

    def _dispatch(self, binding: WorkerBinding, alive) -> str:
        # At most two pool threads submit audit work. The serial owner route
        # has writer capacity even if every dispatch queue is full.
        def intent(db):
            row = db.execute(
                "INSERT INTO audit (caller, op, principal, action, result) VALUES (?, ?, ?, ?, ?)",
                ("worker", "dispatch", binding.principal, ACTION, "pending"),
            )
            return {"result": "ok", "seq": row.lastrowid}, None

        reply = self.writer.submit(intent)
        if reply["result"] != "ok":
            return reply["result"]
        with self.ready:
            admitted = (self.authz.bindings.get(binding.session) == binding
                        and (binding.principal, ACTION) in self.authz.active
                        and (alive is None or alive()))
        result = self._dummy() if admitted else "denied"

        def outcome(db):
            db.execute("UPDATE audit SET result = ? WHERE seq = ?", (result, reply["seq"]))
            return {"result": "ok"}, None

        return result if self.writer.submit(outcome)["result"] == "ok" else "unknown"

    def arm(self):
        with self.ready:
            if not self.effect:
                return {"result": "disabled"}
            if self.operation is not None or self.effect_pending or self.arming:
                return {"result": "busy"}
            self.arming = True
        operation = "arm-" + secrets.token_hex(16)
        reply = self.writer.submit(lambda db: audit(db, "host-admin", operation, None, TELEGRAM, "armed"))
        with self.ready:
            self.arming = False
            if reply == {"result": "armed"}:
                self.operation = operation
                return {"result": "ok", "id": operation}
        return reply

    def offer(self, peer):
        with self.ready:
            if self.peer is not None:
                self.peer.close()
            self.peer = peer

    def _telegram(self, binding, alive, requested):
        def admitted():
            return (self.authz.bindings.get(binding.session) == binding
                    and (binding.principal, TELEGRAM) in self.authz.active
                    and (alive is None or alive()))

        with self.ready:
            if not admitted():
                return "denied"
            if not self.effect or requested is None or requested != self.operation or self.peer is None:
                return "unavailable"
            try:
                self.peer.recv(1, socket.MSG_DONTWAIT | socket.MSG_PEEK)
            except BlockingIOError:
                pass  # connected peer waiting for the request
            except OSError:
                self.peer.close()
                self.peer = None
                return "unavailable"
            else:
                self.peer.close()
                self.peer = None
                return "unavailable"
            peer, operation = self.peer, self.operation
            self.peer = self.operation = None
            self.effect_pending = True

        def update(db, result, previous):
            changed = db.execute(
                "UPDATE audit SET principal = ?, result = ? WHERE op = ? AND action = ? AND result = ?",
                (binding.principal, result, operation, TELEGRAM, previous),
            )
            return {"result": "ok" if changed.rowcount == 1 else "storage-error"}, None

        try:
            with peer:
                reply = self.writer.submit(lambda db: update(db, "pending", "armed"))
                if reply["result"] != "ok":
                    return reply["result"]
                result = "unknown"
                with self.ready:
                    sent = False
                    if admitted():
                        try:
                            sent = peer.send(b"send\n", socket.MSG_DONTWAIT) == 5
                        except OSError:
                            pass
                    else:
                        result = "denied"
                if sent:
                    result = self._effect_result(peer)
            if self.writer.submit(lambda db: update(db, result, "pending"))["result"] == "ok":
                return result
            return "unknown"
        finally:
            with self.ready:
                self.effect_pending = False

    @staticmethod
    def _effect_result(peer):
        deadline = time.monotonic() + 20
        response = bytearray()
        try:
            while len(response) < 3:
                peer.settimeout(max(0.001, deadline - time.monotonic()))
                chunk = peer.recv(3 - len(response))
                if not chunk:
                    break
                response.extend(chunk)
        except OSError:
            return "unknown"
        return "ok" if response == b"ok\n" and time.monotonic() <= deadline else "unknown"

    def _dummy(self) -> str:
        # One fixed adapter with a bounded delay. No caller-selected timeout,
        # destination or input. Admission and storage locks are released here.
        time.sleep(DUMMY_DELAY)
        try:
            _key(self.authz.policy_dir)
        except (OSError, ValueError):
            return "storage-error"
        return "ok"


class WorkerChannels:
    """A root-authorized launcher transfers one end of an unnamed socketpair."""

    def __init__(self, dispatch: Dispatcher, folders: "FolderStore | None" = None):
        self.dispatch, self.folders = dispatch, folders
        self.lock = threading.Lock()
        self.channels = {}
        self.inodes = set()
        # Reserve replacement capacity while previously admitted calls finish.
        self.readers = threading.BoundedSemaphore(BINDINGS + WORKERS)

    def decision(self, principal: str | None, result: str, change=None, snapshot=None) -> dict:
        def record(db):
            stored = db.execute("SELECT id FROM principals WHERE id = ?", (principal,)).fetchone()
            if snapshot is not None:  # publishing: the principal must still be live in this same writer step
                if not db.execute("SELECT 1 FROM principals WHERE id = ? AND name IS NOT NULL AND retired = 0",
                                  (principal,)).fetchone():
                    return audit(db, "host-admin", "attach", stored[0] if stored else None, "other", "denied")
                snapshot.update(folder_snapshot(db, principal)[0])  # the folder policy bound with this launch
            return audit(db, "host-admin", "attach", stored[0] if stored else None, "other", result, change)

        return self.dispatch.writer.submit(record)

    def attach(self, principal: str, session: str, descriptor: int) -> dict:
        if not self.readers.acquire(blocking=False):
            return self.decision(principal, "busy")
        channel = None
        handed_off = False
        duplicate = None
        try:
            duplicate = os.dup(descriptor)
            channel = socket.socket(fileno=duplicate)
            duplicate = None
            if (channel.family != socket.AF_UNIX or channel.type != socket.SOCK_SEQPACKET
                    or channel.getsockname() or channel.getpeername()):
                return self.decision(principal, "invalid")
            channel.setblocking(True)
            inode = os.fstat(channel.fileno()).st_ino
            with self.lock:
                if inode in self.inodes:
                    return self.decision(principal, "invalid")
                with self.dispatch.ready:
                    binding = self.dispatch.prepare_binding(principal, session)
                if binding is None:
                    return self.decision(principal, "denied")

                # Reserve the reader before writing the success audit. A reader
                # cannot send a hello until the durable decision is published.
                gate = threading.Event()
                snapshot = {}

                def serve_if_committed():
                    gate.wait()
                    if handed_off:
                        self._serve(channel, binding, inode, snapshot)

                reader = threading.Thread(target=serve_if_committed, daemon=True)
                try:
                    reader.start()
                except RuntimeError:
                    return self.decision(principal, "busy")
                try:
                    def publish(authz):
                        authz.bindings[session] = binding

                    reply = self.decision(principal, "ok", publish, snapshot)
                    if reply != {"result": "ok"}:
                        return reply
                    previous = self.channels.get(session)
                    self.channels[session] = channel
                    self.inodes.add(inode)
                    handed_off = True
                    if previous is not None:
                        try:
                            previous.shutdown(socket.SHUT_RDWR)
                        except OSError:  # the old worker may already have closed its end
                            pass
                    return reply
                finally:
                    gate.set()
        except OSError:
            return self.decision(principal, "invalid")
        finally:
            if not handed_off:
                if channel is not None:
                    channel.close()
                if duplicate is not None:
                    os.close(duplicate)
                self.readers.release()

    def _serve(self, channel: socket.socket, binding: WorkerBinding, inode: int, snapshot: dict) -> None:
        closed = select.poll()
        closed.register(channel, select.POLLHUP | select.POLLRDHUP | select.POLLERR)
        try:
            self._send(channel, {"result": "ok", "principal": binding.principal, "instance": binding.instance})
            while raw := channel.recv(FolderStore.FRAME + 1):
                reply = self._request(binding, raw, lambda: not closed.poll(0), snapshot)
                self._send(channel, reply if isinstance(reply, dict) else {"result": reply})
        except OSError:
            pass  # clean exit or explicit replacement
        finally:
            with self.lock:
                if self.channels.get(binding.session) is channel:
                    del self.channels[binding.session]
                self.dispatch.end(binding)
                self.inodes.remove(inode)
                channel.close()
            self.readers.release()

    @staticmethod
    def _send(channel: socket.socket, reply: dict) -> None:
        channel.send(json.dumps(reply).encode(), socket.MSG_DONTWAIT)

    def _request(self, binding: WorkerBinding, raw: bytes, alive, snapshot=None):
        if len(raw) > FolderStore.FRAME:
            return "invalid"
        try:
            request = json.loads(raw, object_pairs_hook=_unique)
        except (ValueError, RecursionError):
            return "invalid"
        if isinstance(request, dict) and request.keys() == {"principal", "instance", "folder"}:
            return self._folder(binding, request, snapshot)
        if len(raw) > MAX_REQUEST:
            return "invalid"
        if (not isinstance(request, dict) or request.keys() != {"principal", "instance", "action"}
                or not isinstance(request["action"], str)):
            return "invalid"
        if request["principal"] != binding.principal or request["instance"] != binding.instance:
            return "denied"
        return self.dispatch.submit(binding, request["action"], alive).result()

    def _folder(self, binding: WorkerBinding, request: dict, snapshot) -> dict:
        if request["principal"] != binding.principal or request["instance"] != binding.instance:
            return {"result": "denied"}
        if self.folders is None or not snapshot or not isinstance(request["folder"], dict):
            return {"result": "unavailable" if self.folders is None or not snapshot else "invalid"}

        def work(db):
            with self.dispatch.ready:  # an ended or replaced binding is refused, as for actions
                active = self.dispatch.authz.bindings.get(binding.session) == binding
            if not active:
                return {"result": "denied"}, None
            return self.folders.run(db, binding.principal, request["folder"], snapshot), None
        return self.dispatch.writer.submit(work)


def _receive_admin(conn: socket.socket, owner: bool, descriptors: list[int]):
    """Keep the existing framed JSON route; only an owner may pass a descriptor."""
    raw = b""
    word = array("i").itemsize
    while b"\n" not in raw and len(raw) <= MAX_REQUEST:
        if owner:
            chunk, ancillary, flags, _ = conn.recvmsg(
                MAX_REQUEST + 1, socket.CMSG_SPACE(2 * word), socket.MSG_CMSG_CLOEXEC,
            )
            for level, kind, data in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    delivered = array("i")
                    delivered.frombytes(data[:len(data) - len(data) % word])
                    descriptors.extend(delivered)
            if flags & socket.MSG_CTRUNC or (len(descriptors) > 1 and b"\n" not in chunk):
                return None
        else:
            chunk = conn.recv(MAX_REQUEST + 1)
        if not chunk:
            break
        raw += chunk
    if len(raw) <= MAX_REQUEST and raw.endswith(b"\n") and raw.count(b"\n") == 1:
        return json.loads(raw, object_pairs_hook=_unique)
    return None


class DenialBudget:
    """Bound what a non-owner caller can add to the audit by being refused. Each caller class and
    operation gets DENIALS audited refusals per window, then one "suppressed" row marks the window
    and further refusals in it are still refused but not recorded. Owner actions are never limited."""

    def __init__(self):
        self.lock, self.windows = threading.Lock(), {}  # keys come from fixed caller and op labels

    def admit(self, caller: str, op: str, result: str) -> str | None:
        if caller == "host-admin" or result == "ok":  # every refusal of a non-owner counts
            return result
        with self.lock:
            now = time.monotonic()
            start, used = self.windows.get((caller, op), (now, 0))
            if now - start >= DENIAL_WINDOW:
                start, used = now, 0
            self.windows[(caller, op)] = start, used + 1
        return result if used < DENIALS else "suppressed" if used == DENIALS else None


class LaunchAttempts:
    """Bounded ephemeral selectors. Access to these methods is checked by the transport."""

    def __init__(self, authz, channels, denials=None):
        self.authz, self.channels, self.denials = authz, channels, denials or DenialBudget()
        self.lock = threading.Lock()
        self.pending = {}
        self.seen = {}  # reject repeated registration during the selector lifetime

    def decision(self, caller, op, result, principal=None):
        logged = self.denials.admit(caller, op, result)
        if logged is None:
            return {"result": result}

        def record(db):
            stored = db.execute("SELECT id FROM principals WHERE id = ?", (principal,)).fetchone()
            reply, _ = audit(db, caller, op, stored[0] if stored else None, "other", logged)
            return {"result": result} if logged == "suppressed" else reply, None
        return self.channels.dispatch.writer.submit(record)

    def open(self, wolt, session, attempt, conversation=None, cwd_digest=None, cwd_suffix=None, *, engine=None):
        with self.lock:
            now = time.monotonic()
            self.pending = {key: value for key, value in self.pending.items() if value[2] > now}
            self.seen = {key: deadline for key, deadline in self.seen.items() if deadline > now}
            with self.authz.lock:
                principal = self.authz.names.get(wolt)
                bound = self.authz.bindings.get(session)
            current = self.pending.get(session)
            selector = session, attempt
            if (principal is None or (current and current[0] != principal)
                    or (bound and bound.principal != principal)):
                reply = self.decision("node", "launch-open", "denied", principal)
                if (conversation is not None and reply == {"result": "denied"}
                        and selector not in self.seen and (not current or current[1] != attempt)):
                    return {"result": "not-opened"}
                return reply
            if selector in self.seen:
                return self.decision("node", "launch-open", "denied", principal)
            if len(self.seen) >= BINDINGS:
                return self.decision("node", "launch-open", "busy", principal)
            reply = self.decision("node", "launch-open", "ok", principal)
            if reply != {"result": "ok"}:
                return reply
            deadline = now + ATTEMPT_TTL
            self.seen[selector] = deadline
            self.pending[session] = (principal, attempt, deadline, conversation, wolt,
                                     cwd_digest, cwd_suffix, engine)
            return reply

    def redeem(self, session, attempt, *, managed=False):
        with self.lock:
            current = self.pending.get(session)
            if not current or current[1] != attempt:
                return self.decision("host-admin", "launch-redeem", "denied"), None
            del self.pending[session]
            principal, _, expires, conversation, wolt, cwd_digest, cwd_suffix, engine = current
            if expires <= time.monotonic() or (engine is not None and not managed):
                return self.decision("host-admin", "launch-redeem", "denied", principal), None
            if managed:
                with self.authz.lock:
                    name_matches = self.authz.names.get(wolt) == principal
                if not name_matches or conversation is None or cwd_digest is None:
                    return self.decision("host-admin", "launch-redeem", "denied", principal), None
            try:
                issuer, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            except OSError:
                return self.decision("host-admin", "launch-redeem", "unavailable", principal), None
            try:
                with issuer:
                    result = self.channels.attach(principal, session, issuer.fileno())
                if result == {"result": "ok"}:
                    if conversation is not None:
                        result = {**result, "principal": principal, "conversation": conversation}
                    if managed:
                        result.update(wolt=wolt, cwd_digest=cwd_digest)
                        if cwd_suffix is not None:
                            result["cwd_suffix"] = cwd_suffix
                        if engine is not None:
                            result["engine"] = engine
                    return result, worker
            except BaseException:
                worker.close()
                raise
            worker.close()
            return result, None

    def cancel(self, session, attempt, proof=False):
        with self.lock:
            current = self.pending.get(session)
            principal = None
            if current and current[1] == attempt:
                principal = current[0]
                del self.pending[session]  # a failed audit does not reopen cancelled authority
            reply = self.decision("node", "launch-cancel", "ok", principal)
            if proof and reply == {"result": "ok"} and principal is not None:
                return {"result": "cancelled-before-redeem"}
            return reply


class FolderPairing:
    """One pending desktop code and one bridge session, held only by this broker."""

    PAIR_TIME, SESSION_TIME = 5 * 60, 30 * 60
    CODE = re.compile(r"[0-9a-f]{32}")
    TOKEN = re.compile(r"[0-9a-f]{64}")
    OPS: ClassVar[dict[str, tuple[str, ...]]] = {op: FIELDS[op] for op in ("folder-status", "share", "unshare")}

    def __init__(self, owner_uid: int, bridge_uid: int, node_uid: int, *, gated: bool = True, worker_uid=None):
        # Neither peer can be root, the node, the broker, or a stock worker.
        container_roles = {990, 991} if worker_uid is None else {worker_uid}
        excluded = {0, node_uid, os.geteuid(), *container_roles}
        if (owner_uid == bridge_uid or any(type(uid) is not int or uid <= 0 or uid in excluded
                                           for uid in (owner_uid, bridge_uid))):
            raise ValueError("invalid folder owner identities")
        self.owner_uid, self.bridge_uid = owner_uid, bridge_uid
        self.lock = threading.Lock()
        self.code = self.session = None
        self.ready = not gated  # gated: closed until the supervisor reports the bridge on its listener

    def set_ready(self, ready: bool) -> None:
        """The trusted supervisor's word for this generation; losing it ends every code and session."""
        with self.lock:
            self.ready = ready
            if not ready:
                self.code = self.session = None

    def watch(self, control: socket.socket) -> None:
        """One "ready" line opens pairing; anything else, or the supervisor's end closing, closes it for good."""
        with control, control.makefile("rb") as stream:
            if stream.readline(7) == b"ready\n":
                self.set_ready(True)
                stream.readline(1)  # blocks until the supervisor closes or writes anything more
        self.set_ready(False)

    @staticmethod
    def issue(length, now, lifetime):
        value = secrets.token_hex(length)
        return value, (hashlib.sha256(value.encode()).digest(), now + lifetime)

    @staticmethod
    def current(receipt, value, pattern, now):
        return (receipt is not None and now < receipt[1] and isinstance(value, str) and pattern.fullmatch(value)
                and secrets.compare_digest(receipt[0], hashlib.sha256(value.encode()).digest()))

    def handle(self, route, uid, request, apply, audit_event):
        denied = {"result": "denied"}
        expected = self.owner_uid if route == "owner-pair" else self.bridge_uid
        if uid != expected or not isinstance(request, dict) or not self.ready:
            return denied
        op = request.get("op")
        with self.lock:
            now = time.monotonic()
            if route == "owner-pair":
                if request != {"op": "pair-issue"}:
                    return denied
                decision = audit_event("owner-ui", op, "ok")
                if decision != {"result": "ok"}:
                    return decision
                code, self.code = self.issue(16, now, self.PAIR_TIME)
                return {"result": "ok", "code": code}
            if op == "pair-redeem" and request.keys() == {"op", "code"}:
                if not self.current(self.code, request["code"], self.CODE, now):
                    return denied
                decision = audit_event("owner-ui", op, "ok")
                if decision != {"result": "ok"}:
                    return decision
                self.code = None
                token, self.session = self.issue(32, now, self.SESSION_TIME)
                return {"result": "ok", "token": token}
            if not self.current(self.session, request.get("token"), self.TOKEN, now):
                return denied
            if op == "pair-end" and request.keys() == {"op", "token"}:
                self.code = self.session = None
                return audit_event("owner-ui", op, "ok")
            if not isinstance(op, str) or op not in self.OPS or request.keys() != {"op", "token", *self.OPS[op]}:
                return denied
            reply = apply({key: value for key, value in request.items() if key != "token"}, caller="owner-ui")
            reply.pop("id", None)
            return reply


class Broker:
    def __init__(self, policy_dir: Path, node_uid: int | None = None, effect=False, folders: Path | None = None,
                 *, folder_peers: tuple[int, int] | None = None, folder_gated: bool = True, worker_uid=None):
        self.folder_pairing = None
        if folder_peers is not None:
            if node_uid is None or folders is None:
                raise ValueError("folder owner pairing requires protected folder storage and a node identity")
            self.folder_pairing = FolderPairing(*folder_peers, node_uid, gated=folder_gated, worker_uid=worker_uid)
        self.node_uid = node_uid
        self.folders = FolderStore(folders) if folders else None  # opt-in: only a prepared volume
        self.policy_dir, db = policy_dir, open_registry(policy_dir)
        if not (policy_dir / "action.key").exists() and not (policy_dir / "action.key").is_symlink():
            _write_key(policy_dir)
        _key(policy_dir)  # existing custody must be ours and well formed before readiness
        try:
            if self.folders is not None:
                for (pid,) in db.execute("SELECT principal FROM folders"):
                    self.folders.clean_temporary(pid)
            db.execute("UPDATE audit SET result = 'unknown' WHERE (op = 'dispatch' OR action = 'telegram.notice') AND result = 'pending'")
        except sqlite3.Error as exc:
            db.close()
            raise ValueError("broker recovery failed") from exc
        self.authz = Authz(db, policy_dir)
        self.writer = Writer(db, self.authz)
        self.dispatch = Dispatcher(self.authz, self.writer, effect)
        self.worker_channels = WorkerChannels(self.dispatch, self.folders)
        self.denials = DenialBudget()
        self.launch_attempts = LaunchAttempts(self.authz, self.worker_channels, self.denials)

    def apply(self, request, *, caller="host-admin") -> dict:
        op = request.get("op") if isinstance(request, dict) else None
        if not isinstance(op, str) or op not in FIELDS or set(request) != {"op", *FIELDS[op]}:
            return {"result": "invalid"}
        wolt, to, name = request.get("wolt", "a"), request.get("to", "a"), request.get("action", ACTION)
        path = request.get("path", "a")
        if (not all(isinstance(v, str) and NAME.fullmatch(v) for v in (wolt, to)) or not isinstance(name, str)
                or not valid_path(path)):
            return {"result": "invalid"}
        if name not in ACTIONS:
            return self.record("host-admin", op, "unknown-action")
        if op == "arm":
            return self.dispatch.arm() if name == TELEGRAM else {"result": "unknown-action"}
        if op == "run" and name == TELEGRAM:
            return {"result": "denied"}
        if op == "run":
            return self.record("host-admin", op, self.authz.admit(wolt, name), wolt)
        if op in {"revoke", "retire", "rename"}:
            self.authz.narrow(op, wolt, name)  # before it is durable or acknowledged
        return self.writer.submit(lambda db: mutate(db, op, wolt, name, to, path, self.folders, caller=caller))

    def record(self, caller: str, op: str, result: str, wolt: str | None = None) -> dict:
        with self.authz.lock:
            pid = self.authz.names.get(wolt) if wolt else None
        name = ACTION if op in {"register", "grant", "revoke", "run"} and result != "unknown-action" else "other"
        logged = self.denials.admit(caller, op, result)  # every refusal is recorded up to the budget
        if logged is None:
            return {"result": result}
        reply = self.writer.submit(lambda db: audit(db, caller, op, pid, name, logged))  # none unaudited
        return {"result": result} if reply == {"result": "suppressed"} else reply

    def answer(self, conn: socket.socket, route: str = "admin") -> None:
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        owner = uid == ADMIN_UID
        caller, request, descriptors = ("host-admin" if owner else "worker"), None, []
        endpoint = None
        conn.settimeout(2)
        try:
            try:
                request = _receive_admin(conn, owner, descriptors)
            except (ValueError, RecursionError, TimeoutError):
                pass  # a silent or slow caller is malformed too
            op = request.get("op") if isinstance(request, dict) else None
            op = op if isinstance(op, str) else None
            if route in {"owner-pair", "owner"}:
                reply = (self.folder_pairing.handle(route, uid, request, self.apply, self.record)
                         if self.folder_pairing is not None and not descriptors else {"result": "denied"})
                if reply == {"result": "denied"}:
                    reply = self.record("worker", "folder-owner", "denied")
            elif route == "launch":
                reply = (self.launch_control(request) if uid == self.node_uid and not descriptors
                         else self.launch_attempts.decision("worker", "launch-control", "denied"))
            elif route == "admin" and op == "launch-redeem":
                managed = isinstance(request, dict) and request.get("managed") is True
                selector = self.launch_selector(request, *(("managed",) if managed else ()))
                if not owner:
                    reply = self.launch_attempts.decision("worker", "launch-redeem", "denied")
                elif not selector or descriptors:
                    reply = self.launch_attempts.decision(caller, "launch-redeem", "invalid")
                else:
                    reply, endpoint = self.launch_attempts.redeem(*selector, managed=managed)
            elif route == "create":  # any caller, ordinary create steps only; approval stays on the admin route
                reply = (self.create("worker", request) if op in ORDINARY and not descriptors
                         else self.record("worker", "other", "denied"))
            elif op in OWNER and owner and not descriptors:
                reply = self.create(caller, request)
            elif not owner:
                reply = self.record(caller, op if isinstance(op, str) and op in FIELDS else "other", "denied")
            elif op == "attach":
                reply = self.attach(request, descriptors)
            else:
                reply = self.apply(request) if not descriptors else {"result": "invalid"}
                if reply == {"result": "invalid"}:
                    reply = self.record(caller, op if isinstance(op, str) and op in FIELDS else "other", "invalid")
        finally:
            for descriptor in descriptors:
                os.close(descriptor)
        raw = json.dumps(reply).encode() + b"\n"
        if endpoint is None:
            conn.sendall(raw)
        else:
            with endpoint:
                count = conn.sendmsg([raw], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [endpoint.fileno()]))])
                if count != len(raw):
                    raise OSError("short launch response")

    @staticmethod
    def launch_selector(request, *extra):
        if not isinstance(request, dict) or request.keys() != {"op", "session", "attempt", *extra}:
            return None
        session, attempt = request["session"], request["attempt"]
        if (isinstance(session, str) and SESSION.fullmatch(session)
                and isinstance(attempt, str) and ATTEMPT.fullmatch(attempt)):
            return session, attempt
        return None

    def launch_control(self, request):
        op = request.get("op") if isinstance(request, dict) else None
        if op == "launch-open":
            fields = ("wolt",)
            conversation = request.get("conversation")
            if "conversation" in request:
                if not isinstance(conversation, str) or not CHECKS["conversation"].fullmatch(conversation):
                    return self.launch_attempts.decision("node", op, "invalid")
                fields += ("conversation",)
            cwd_digest = request.get("cwd_digest")
            if "cwd_digest" in request:
                if conversation is None or not isinstance(cwd_digest, str) or not CWD_DIGEST.fullmatch(cwd_digest):
                    return self.launch_attempts.decision("node", op, "invalid")
                fields += ("cwd_digest",)
            cwd_suffix = request.get("cwd_suffix")
            if "cwd_suffix" in request:
                if cwd_digest is None or not valid_cwd_suffix(cwd_suffix):
                    return self.launch_attempts.decision("node", op, "invalid")
                fields += ("cwd_suffix",)
            engine = request.get("engine")
            if "engine" in request:
                if cwd_digest is None or engine != "claude":
                    return self.launch_attempts.decision("node", op, "invalid")
                fields += ("engine",)
            selector = self.launch_selector(request, *fields)
            wolt = request.get("wolt")
            if selector and isinstance(wolt, str) and NAME.fullmatch(wolt):
                return self.launch_attempts.open(wolt, *selector, conversation=conversation,
                                                 cwd_digest=cwd_digest, cwd_suffix=cwd_suffix, engine=engine)
        elif op == "launch-cancel":
            proof = request.get("proof") is True
            selector = self.launch_selector(request, *(("proof",) if proof else ()))
            if selector:
                return self.launch_attempts.cancel(*selector, proof=proof)
        label = op if op in ("launch-open", "launch-cancel") else "launch-control"
        return self.launch_attempts.decision("node", label, "invalid")

    def create(self, caller: str, request: dict) -> dict:
        fields = (OWNER if caller == "host-admin" else ORDINARY)[request["op"]]

        def valid(field, value):
            if field == "terms" and caller == "worker":  # the exact normalized create parameters
                return (isinstance(value, dict) and value.keys() == set(TERMS) and all(
                    isinstance(v, str) and len(v) <= 120 and v.isprintable() for v in value.values())
                    and bool(NAME.fullmatch(value["name"]) and NAME.fullmatch(value["type"])))
            return isinstance(value, str) and bool(CHECKS[field].fullmatch(value))

        if request["op"] == "create-report" and "session" in request:  # the launched first session and its
            fields = (*fields, "session", "conversation")  # immutable conversation id (a name can be reused)
        if request.keys() != {"op", *fields} or not all(valid(f, request[f]) for f in fields):
            return self.record(caller, request["op"], "invalid")
        return self.writer.submit(lambda db: lifecycle(db, caller, request, self.denials, self.folders))

    def attach(self, request: dict, descriptors: list[int]) -> dict:
        principal = request.get("principal")
        if not isinstance(principal, str) or not PRINCIPAL.fullmatch(principal):
            principal = None
        session = request.get("session")
        if (request.keys() != {"op", "principal", "session"} or len(descriptors) != 1
                or principal is None or not isinstance(session, str) or not SESSION.fullmatch(session)):
            return self.worker_channels.decision(principal, "invalid")
        return self.worker_channels.attach(principal, session, descriptors[0])


def _unique(pairs: list) -> dict:
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("duplicate request key")
    return dict(pairs)


def listen(path: Path = SOCKET, mode: int = 0o600) -> socket.socket:
    if path.is_socket():
        path.unlink()  # left by an unclean stop; the directory is the service's own
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    os.chmod(path, mode)
    server.listen(4)
    return server


def inherited(fd: int) -> socket.socket:
    """A Unix listener the root supervisor bound for an owner route; anything else refuses startup."""
    server = socket.socket(fileno=fd)
    if ((server.family, server.type) != (socket.AF_UNIX, socket.SOCK_STREAM)
            or not server.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
        server.detach()
        raise ValueError("not an inherited owner listener")
    return server


def serve(broker: "Broker", server: socket.socket, route: str = "admin") -> None:
    while True:
        try:
            conn = server.accept()[0]
        except OSError:
            return  # a closed listener; the startup owner sees the broker end
        with conn:
            try:
                broker.answer(conn, route)
            except OSError:
                pass


def serve_effect(broker, server):
    while True:
        try:
            peer, _ = server.accept()
        except OSError:
            return
        try:
            _, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid == broker.node_uid:
                peer.settimeout(1)
                with peer.makefile("rb") as stream:
                    ready = stream.readline(6) == b"ready\n"
                if ready:
                    peer.settimeout(None)
                    broker.dispatch.offer(peer)
                    continue
        except OSError:
            pass
        peer.close()


def admin(argv: list[str], path: Path | None = None) -> int:
    verb = argv[0] if argv else ""
    op = "folder-status" if verb == "folders" else verb
    fields = {**FIELDS, **OWNER}.get(op, ())
    if not fields or len(argv) != 1 + len(fields):
        print("usage: woltspace secrets enroll|retire WOLT | rename WOLT NEW | register ACTION"
              " | arm ACTION | grant|revoke|run WOLT ACTION | review|reconcile|reject CODE | approve CODE FINGERPRINT"
              " | folders|provision WOLT | share|unshare WOLT PATH TO", file=sys.stderr)
        return 2
    request = {"op": op, **dict(zip(fields, argv[1:], strict=True))}
    reply = call(request, path)
    print(json.dumps(reply))
    return 0 if isinstance(reply, dict) and reply.get("result") == "ok" else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["admin"]:
        sys.exit(admin(sys.argv[2:]))
    store, policy_dir, path = map(Path, sys.argv[1:4])  # fixed by the root startup owner
    try:
        action(store)
        options = sys.argv[4:]
        folders = [Path(o[8:]) for o in options if o.startswith("folders=")]
        nodes = [o[5:] for o in options if o.startswith("node=")]
        workers = [o[7:] for o in options if o.startswith("worker=")]
        owners = [re.fullmatch(r"owner=([0-9]{1,4}),([0-9]{1,4}),([0-9]{1,4}),([0-9]{1,10}),([0-9]{1,10})", o)
                  for o in options if o.startswith("owner=")]  # pairing and owner listeners, control, enrolled uids
        if (set(options) - {"telegram", *(f"folders={f}" for f in folders), *(f"node={n}" for n in nodes),
                            *(f"worker={w}" for w in workers),
                            *(m.group(0) for m in owners if m)}
                or len(folders) > 1 or len(nodes) > 1 or len(owners) > 1 or not all(owners)
                or len(workers) > 1 or bool(workers) != bool(nodes)):
            raise ValueError("unknown broker option")
        if any(not re.fullmatch(r"[1-9][0-9]{0,9}", uid) or int(uid) >= (1 << 32) - 1 for uid in nodes + workers):
            raise ValueError("unsafe native role identity")
        node_uid = int(nodes[0]) if nodes else pwd.getpwnam("node").pw_uid
        worker_uid = int(workers[0]) if workers else None
        if worker_uid is not None and len({node_uid, worker_uid, os.geteuid()}) != 3:
            raise ValueError("native roles overlap")
        effect = "telegram" in options
        owner = owners[0] if owners else None
        peers = (int(owner[4]), int(owner[5])) if owner else None
        broker = Broker(policy_dir, node_uid, effect, folders[0] if folders else None,
                        folder_peers=peers, worker_uid=worker_uid)  # closed until the supervisor's ready line
        owned = [(inherited(int(owner[1])), "owner-pair"), (inherited(int(owner[2])), "owner")] if owner else []
        control = socket.socket(fileno=int(owner[3])) if owner else None
        if control is not None and (control.family, control.type) != (socket.AF_UNIX, socket.SOCK_STREAM):
            control.detach()
            raise ValueError("not the supervisor's control channel")
        server, ordinary = listen(path), listen(path.with_name(CREATE), 0o666)
        launch = listen(path.with_name(LAUNCH), 0o666)
        if effect:
            endpoint = listen(path.with_name(EFFECT), 0o660)
            threading.Thread(target=serve_effect, args=(broker, endpoint), daemon=True).start()
        print(json.dumps({"result": "accepted"}), flush=True)
    except (OSError, ValueError):
        sys.exit(1)  # never print the store or exception text
    if control is not None and broker.folder_pairing is not None:
        threading.Thread(target=broker.folder_pairing.watch, args=(control,), daemon=True).start()
    for owner_server, route in owned:
        threading.Thread(target=serve, args=(broker, owner_server, route), daemon=True).start()
    threading.Thread(target=serve, args=(broker, ordinary, "create"), daemon=True).start()
    threading.Thread(target=serve, args=(broker, launch, "launch"), daemon=True).start()
    serve(broker, server)
