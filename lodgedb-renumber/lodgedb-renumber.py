#!/usr/bin/env python3
"""One-time lodge.db meta repair: simulated-main 9b553742 -> candidate (upstream main + mirrors as 12).

9b553742 recorded migration:10 = team_posts and migration:11 = team mirrors. The candidate uses
10 = inbox_messages.session (breaking), 11 = team_posts (same DDL), 12 = mirrors (same DDL).
The repair relabels meta 11 -> 12, then 10 -> 11, so the candidate's first open adds the session column.

Every live step runs with the lodge STOPPED, as the lodge user, in this order:
  check    <wolts_dir> --old OLD_PY                         read-only precheck
  baseline <wolts_dir> --old OLD_PY --out FILE.json         precheck + per-table rows/content digest (read-only)
  repair   <wolts_dir> --old OLD_PY                         precheck again inside BEGIN IMMEDIATE, relabel, commit
  upgrade  <wolts_dir> --new NEW_LIB --baseline FILE.json   first open by the candidate's lodge_db, then verify
  smoke    <wolts_dir> --new NEW_LIB --out DIR              delivery test on a private copy of the upgraded file
  rehearse <wolts_dir> --old OLD_PY --new NEW_LIB --out DIR all of the above on a private copy, plus a digest self-test
Exit 0 only when every check passes. Never prints message bodies. Private copies are deleted at the end.
"""
import argparse, hashlib, importlib.util, json, os, shutil, sqlite3, stat, sys, tempfile
from pathlib import Path

OLD_IDS = {1, 2, 3, 4, 5, 6, 7, 9, 10, 11}
MID_IDS = {1, 2, 3, 4, 5, 6, 7, 9, 11, 12}
NEW_IDS = {1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12}
OLD_FLOOR = "6"
NEW_FLOOR = "10"
LAYOUT_NAMES = ("team_posts", "team_mirror_links", "team_mirror_active", "team_mirror_deliveries", "inbox_messages")


class Fail(Exception):
    pass


def q(name):
    """A SQLite identifier, never a string literal."""
    return '"' + name.replace('"', '""') + '"'


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod; spec.loader.exec_module(mod); return mod


def reference_layout(old_py):
    """sqlite_master sql exactly as the old build creates it."""
    old = load(old_py, "old_lodge_db")
    with tempfile.TemporaryDirectory() as d:
        conn = old.connect(d)
        ref = dict(conn.execute("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL"))
        conn.close()
    return ref


def ids(conn):
    return {int(k.split(":", 1)[1]) for (k,) in conn.execute("SELECT key FROM meta WHERE key LIKE 'migration:%'")}


def floor_of(conn):
    row = conn.execute("SELECT value FROM meta WHERE key='min_schema'").fetchone()
    return row and row[0]


def has_session(conn):
    cols = {r[1] for r in conn.execute("PRAGMA table_info(inbox_messages)")}
    idx = conn.execute("SELECT 1 FROM sqlite_master WHERE name='inbox_queued_session'").fetchone()
    return "session" in cols, bool(idx)


def precheck(conn, ref):
    got = ids(conn)
    if got != OLD_IDS:
        raise Fail(f"migration ids {sorted(got)} != expected {sorted(OLD_IDS)}")
    if floor_of(conn) != OLD_FLOOR:
        raise Fail(f"min_schema {floor_of(conn)} != {OLD_FLOOR}")
    if any(has_session(conn)):
        raise Fail("session column or inbox_queued_session index already present")
    live = dict(conn.execute("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL"))
    for name in LAYOUT_NAMES:
        if live.get(name) != ref.get(name):
            raise Fail(f"layout of {name} differs from the old build's")
    print("precheck OK: ids", sorted(got), "floor", OLD_FLOOR,
          "no session column/index; team_posts, both mirror tables + index, inbox_messages match the old build")


def relabel(conn, ref):
    conn.execute("BEGIN IMMEDIATE")
    try:
        precheck(conn, ref)
        for frm, to in ((11, 12), (10, 11)):
            n = conn.execute("UPDATE meta SET key=? WHERE key=?", (f"migration:{to}", f"migration:{frm}")).rowcount
            if n != 1:
                raise Fail(f"{frm}->{to} updated {n} rows")
        if ids(conn) != MID_IDS or floor_of(conn) != OLD_FLOOR:
            raise Fail(f"after relabel ids {sorted(ids(conn))}, floor {floor_of(conn)}")
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    print("repair OK: meta 11->12, 10->11 (one row each), ids", sorted(MID_IDS))


def digest(conn, skip_session=False):
    """Per-table row count and sha256 over every value, every table but meta."""
    out = {}
    tables = [t for (t,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'meta' ORDER BY name")]
    for t in tables:
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({q(t)})")]
        if skip_session and t == "inbox_messages":
            cols = [c for c in cols if c != "session"]
        h = hashlib.sha256(); n = 0
        for row in conn.execute(f"SELECT {', '.join(q(c) for c in cols)} FROM {q(t)} ORDER BY rowid"):
            h.update(repr(tuple(row)).encode()); n += 1
        out[t] = [n, h.hexdigest()]
    return out


def private_copy(src_db, dst_dir):
    dst_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    (dst_dir / ".space").mkdir(mode=0o700)
    path = dst_dir / ".space" / "lodge.db"
    src = sqlite3.connect(f"file:{src_db}?mode=ro", uri=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600); os.close(fd)
    dst = sqlite3.connect(path); src.backup(dst); src.close()
    ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
    dst.close()
    mode = stat.S_IMODE(path.stat().st_mode)
    if ok != "ok" or mode != 0o600 or path.stat().st_uid != os.getuid():
        raise Fail(f"copy integrity {ok}, mode {oct(mode)}, uid {path.stat().st_uid}")
    return path


def selftest_digest(src_db, work):
    """A value change that keeps the row count must change the digest."""
    path = private_copy(src_db, work)
    conn = sqlite3.connect(path, isolation_level=None)
    before = digest(conn)
    for t, (n, _) in before.items():
        if not n:
            continue
        cols = [r for r in conn.execute(f"PRAGMA table_info({q(t)})") if not r[5]]  # not part of the PK
        for c in cols:
            name = c[1]
            row = conn.execute(f"SELECT rowid, typeof({q(name)}) FROM {q(t)} WHERE {q(name)} IS NOT NULL LIMIT 1").fetchone()
            if row and row[1] in ("text", "integer"):
                expr = f"{q(name)} || 'x'" if row[1] == "text" else f"{q(name)} + 1"
                try:
                    conn.execute(f"UPDATE {q(t)} SET {q(name)} = {expr} WHERE rowid = ?", (row[0],))
                except sqlite3.DatabaseError:
                    continue  # a CHECK or UNIQUE refuses this one: try another column
                after = digest(conn)
                conn.close(); shutil.rmtree(work)
                if after[t][0] != n or after[t][1] == before[t][1]:
                    raise Fail(f"digest self-test: changing {t}.{name} kept the digest")
                print(f"digest self-test OK: one value changed in {t}.{name}, same {n} rows, digest changed")
                return
    raise Fail("digest self-test found no column to change")


def verify_upgraded(conn, baseline):
    got, floor = ids(conn), floor_of(conn)
    col, idx = has_session(conn)
    if got != NEW_IDS or floor != NEW_FLOOR or not col or not idx:
        raise Fail(f"after candidate open: ids {sorted(got)}, floor {floor}, session col {col}, index {idx}")
    if conn.execute("SELECT count(*) FROM inbox_messages WHERE session IS NOT NULL").fetchone()[0]:
        raise Fail("existing mail got a session")
    after = digest(conn, skip_session=True)
    if after != baseline:
        raise Fail("content changed: " + ", ".join(sorted(t for t in set(baseline) | set(after) if baseline.get(t) != after.get(t))))
    if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise Fail("integrity after upgrade")
    nonempty = sum(1 for n, _ in baseline.values() if n)
    print(f"upgrade OK: ids 1-7,9-12, floor 10, session column + index, existing mail session NULL;"
          f" {len(baseline)} tables equal in rows and content ({nonempty} nonempty,"
          f" inbox_messages {baseline.get('inbox_messages', [0])[0]} rows)")


def smoke_on(root, new_lib):
    """Exact-session and wolt-wide delivery with the candidate's inbox, on a scratch wolt in a private copy."""
    sys.path.insert(0, new_lib)
    import inbox, lodge_db
    w = "zz-rehearsal-wolt"
    (root / w / "wolt").mkdir(parents=True); (root / w / "wolt" / "wolt.json").write_text("{}")
    conn = lodge_db.connect(root)
    for s in ("zz-rehearsal-a", "zz-rehearsal-b"):
        conn.execute("INSERT INTO sessions(name, wolt, status, created_at, updated_at, record)"
                     " VALUES (?, ?, 'running', strftime('%s','now'), strftime('%s','now'), '{}')", (s, w))
    conn.close()
    store = inbox.Store(root, inbox.LIMITS)
    ta, tb = store.grant("zz-rehearsal-a", w), store.grant("zz-rehearsal-b", w)
    store.admit("rehearsal", "k-session", w, "for a only", route={"session": "zz-rehearsal-a"})
    store.admit("rehearsal", "k-wolt", w, "for anyone")
    d_b = store.fetch(tb)
    if d_b is None or "for anyone" not in d_b.body:
        raise Fail("session b did not get the wolt-wide mail first")
    store.ack(tb, d_b.seq, d_b.claim)
    if store.fetch(tb) is not None:
        raise Fail("session b can fetch session a's mail")
    d_a = store.fetch(ta)
    if d_a is None or "for a only" not in d_a.body:
        raise Fail("session a did not get its own mail")
    store.ack(ta, d_a.seq, d_a.claim)
    print("smoke OK: wolt-wide mail reached session b; session-a mail reached only a; b could not fetch it")


def db_of(wolts_dir):
    db = Path(wolts_dir) / ".space" / "lodge.db"
    if db.stat().st_uid != os.getuid():
        raise Fail("run as the lodge user (the owner of lodge.db)")
    return db


def run(a):
    if a.mode == "rehearse":
        out = Path(a.out)
        out.mkdir(mode=0o700, parents=True, exist_ok=False)
        src = db_of(a.wolts_dir)
        try:
            selftest_digest(src, out / "selftest")
            ref = reference_layout(a.old)
            path = private_copy(src, out / "wolts")
            print("copy OK: SQLite backup API, integrity ok, mode 0600, lodge user")
            conn = sqlite3.connect(path, isolation_level=None)
            precheck(conn, ref)
            base = digest(conn)
            relabel(conn, ref); conn.close()
            sys.path.insert(0, a.new)
            import lodge_db
            conn = lodge_db.connect(out / "wolts"); verify_upgraded(conn, base); conn.close()
            smoke_on(out / "wolts", a.new)
        finally:
            shutil.rmtree(out, ignore_errors=True)
        print("private copies removed")
        print("REHEARSAL PASSED")
        return
    db = db_of(a.wolts_dir)
    if a.mode in ("check", "baseline"):
        ref = reference_layout(a.old)
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        precheck(conn, ref)
        if a.mode == "baseline":
            fd = os.open(a.out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(digest(conn), f)
            print(f"baseline written: {a.out}")
        return
    if a.mode == "repair":
        ref = reference_layout(a.old)
        conn = sqlite3.connect(db, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=0")  # a live writer means the lodge is not stopped: fail, never wait
        relabel(conn, ref)
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise Fail("integrity after repair")
        print("REPAIR DONE: next is `upgrade` with the candidate; never start the old build on this file")
        return
    if a.mode == "upgrade":
        base = json.loads(Path(a.baseline).read_text())
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        if ids(conn) != MID_IDS:
            raise Fail(f"not a repaired file: ids {sorted(ids(conn))}")
        conn.close()
        sys.path.insert(0, a.new)
        import lodge_db
        conn = lodge_db.connect(a.wolts_dir, busy_ms=0)
        verify_upgraded(conn, base); conn.close()
        print("UPGRADE DONE: next is `smoke`; keep the lodge stopped")
        return
    if a.mode == "smoke":
        out = Path(a.out)
        out.mkdir(mode=0o700, parents=True, exist_ok=False)
        try:
            private_copy(db, out / "wolts")
            smoke_on(out / "wolts", a.new)
        finally:
            shutil.rmtree(out, ignore_errors=True)
        print("private copy removed; SMOKE PASSED: the lodge may start")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=("check", "baseline", "repair", "upgrade", "smoke", "rehearse"))
    p.add_argument("wolts_dir")
    p.add_argument("--old"); p.add_argument("--new"); p.add_argument("--out"); p.add_argument("--baseline")
    a = p.parse_args()
    need = {"check": ["old"], "baseline": ["old", "out"], "repair": ["old"], "upgrade": ["new", "baseline"],
            "smoke": ["new", "out"], "rehearse": ["old", "new", "out"]}[a.mode]
    missing = [n for n in need if not getattr(a, n)]
    if missing:
        p.error(f"{a.mode} needs --{' --'.join(missing)}")
    try:
        run(a)
    except Fail as e:
        print("FAIL:", e); sys.exit(1)


if __name__ == "__main__":
    main()
