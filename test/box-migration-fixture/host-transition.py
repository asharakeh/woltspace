"""Host-side handoff for the disposable Box fixture only."""

import hashlib
import json
import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

GATE = runpy.run_path(str(Path(__file__).with_name("old-launch.py")))
DOCKER = GATE["DOCKER"]
LODGE = "2" * 32
MIGRATION = "/etc/woltspace/migration"
STOCK = "/usr/local/lib/woltspace-stock-fixture"
DOCKER_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
# SYS_ADMIN is scoped to these synthetic containers. Each protected worker
# creates its own mount/network namespaces and applies its own engine fence.
ISOLATION = ["--network", "none", "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN",
             "--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined",
             "--security-opt", "no-new-privileges"]


def mount(source, target, *, read_only=False):
    if not source.is_absolute() or "," in str(source) or "," in str(target):
        raise ValueError("invalid fixture mount")
    return ["--mount", f"type=bind,src={source},dst={target}" + (",readonly" if read_only else "")]


def offline(fixture, image, action):
    command = [DOCKER, "run", "--rm", *ISOLATION, "--entrypoint", f"{STOCK}/offline",
               *mount(fixture / "rootfs", "/stage"),
               *mount(fixture / "authority", f"/stage{MIGRATION}"),
               *mount(fixture / "predecessor", "/stage/retained"), image, action]
    return subprocess.run(command, env=DOCKER_ENV, stdout=subprocess.PIPE)


def protected(fixture, image, name):
    root = fixture / "rootfs"
    # The native owner origin must stay privileged inside this private network.
    command = [DOCKER, "run", "--detach", *ISOLATION,
               "--device", "/dev/fuse:/dev/fuse:rw",
               "--sysctl", "net.ipv4.ip_unprivileged_port_start=1024", "--name", name]
    for source, destination in (
        (root / "workspace/wolts", "/workspace/wolts"),
        (root / "workspace/shared", "/workspace/shared"),
        (root / "etc/woltspace", "/etc/woltspace"),
        (fixture / "authority", MIGRATION),
        (root / "var/lib/woltspace-secrets", "/var/lib/woltspace-secrets"),
        (root / "var/lib/woltspace-private-folders", "/var/lib/woltspace-private-folders"),
        (root / "var/lib/woltspace-workspaces", "/var/lib/woltspace-workspaces"),
        (root / "home/node/.claude", "/home/node/.claude"),
    ):
        command.extend(mount(source, destination, read_only=destination == "/workspace/shared"))
    subprocess.run([*command, image], env=DOCKER_ENV, check=True)


RESUMED = {"alpha", "gen-codex", "gen-claude"}  # protected turns extend exactly these wolts' saved threads


def verify_claude_turns(suffix, prompts):
    """The same rollout must contain each exact input and a distinct reply in order."""
    turns, replies = [], set()
    awaiting_reply = False
    for raw in suffix.splitlines():
        row = json.loads(raw)
        role = row.get("type")
        if role not in ("user", "assistant"):
            continue
        content = row.get("message", {}).get("content")
        text = [content] if isinstance(content, str) else [
            block.get("text") for block in content if isinstance(block, dict) and block.get("type") == "text"
        ] if isinstance(content, list) else []
        for value in text:
            if not isinstance(value, str):
                continue
            if role == "user" and value in prompts:
                if awaiting_reply or len(turns) >= len(prompts) or value != prompts[len(turns)]:
                    raise ValueError("Claude fixture turns are out of order")
                turns.append(value)
                awaiting_reply = True
            elif role == "assistant" and re.fullmatch(r"synthetic_claude_reply_[a-f0-9]{16}", value):
                if not awaiting_reply or value in replies:
                    raise ValueError("Claude fixture reply was repeated or misplaced")
                replies.add(value)
                awaiting_reply = False
    if len(turns) != len(prompts) or awaiting_reply:
        raise ValueError("both Claude fixture appends are required")


def histories(fixture, *, require_generated=False):
    rows = json.loads((fixture / "authority" / f"{LODGE}-history.json").read_bytes())["conversations"]
    store = fixture / "rootfs/var/lib/woltspace-workspaces"
    result, threads, extended = {}, {}, set()
    for thread, row in rows.items():
        engine, wolt = row["engine"], row["wolt"]
        if (engine not in {"claude", "codex"} or row["location"] not in {"home", "wolt"}
                or row["cwd"] != f"/workspace/wolts/{wolt}/project"):
            raise ValueError("unexpected fixture history")
        member = Path(row["path"])
        if member.is_absolute() or ".." in member.parts:
            raise ValueError("unexpected history member")
        layout = "projects" if engine == "claude" else "sessions"
        path = store / row["principal"] / "w/.woltspace-migration-history" / thread / layout / member
        data = path.read_bytes()
        prefix, suffix = data[:row["length"]], data[row["length"]:]
        marker = (b"synthetic_claude_reply_" if engine == "claude"
                  else ("fixture-" + row["principal"] + "-resume").encode())
        if hashlib.sha256(prefix).hexdigest() != row["sha256"]:
            raise ValueError("protected turn did not extend the saved history")
        if (wolt, engine) == ("gen-claude", "claude"):
            gen = runpy.run_path(str(Path(__file__).with_name("generate_lodge.py")))
            verify_claude_turns(suffix, tuple("Fixture: " + prompt for prompt in gen["CLAUDE_TURNS"]))
        if marker in suffix:
            extended.add((wolt, engine))
        elif suffix:
            raise ValueError("an unresumed saved history changed")
        fact = {"thread": thread, "path": str(member), "sha256": hashlib.sha256(data).hexdigest()}
        threads[thread] = {**fact, "engine": engine, "wolt": wolt, "location": row["location"], "size": len(data)}
        if wolt == "alpha":
            if engine in result:
                raise ValueError("unexpected fixture history")
            result[engine] = fact
    if not {("alpha", "codex"), ("alpha", "claude")} <= extended or {wolt for wolt, _ in extended} - RESUMED:
        raise ValueError("protected turn did not extend the saved history")
    generated = require_generated or any(row["wolt"].startswith("gen-") for row in rows.values())
    if generated and not {
            ("gen-codex", "codex"), ("gen-claude", "claude")} <= extended:
        raise ValueError("protected turn did not extend the saved history")
    result["threads"] = threads
    if result.keys() != {"codex", "claude", "threads"}:
        raise ValueError("both protected histories required")
    return result


def successor(fixture, current, binds):
    if not isinstance(binds, dict) or binds.keys() != {"wolts", "claude"}:
        raise ValueError("invalid successor pair")
    proposed = {**current, "state": "ordinary"}
    for kind, tail in (("wolts", "wolts"), ("claude", "claude")):
        entry = binds[kind]
        internal = Path(entry["path"])
        if (not internal.is_absolute() or len(internal.parts) != 5 or internal.parts[1] != "successor"
                or not re.fullmatch(r"\.box-[0-9a-f]{32}", internal.parts[2])
                or internal.parts[3:] != ("incoming", tail)):
            raise ValueError("unexpected successor bind")
        source = fixture / "rootfs" / internal.relative_to("/")
        proposed[kind] = str(source)
        proposed[kind + "_anchor"] = entry["anchor"]
    if Path(proposed["wolts"]).parent != Path(proposed["claude"]).parent:
        raise ValueError("successor binds must share publication")
    return proposed


def quarantined(fixture):
    """The protected engine edit never reaches the successor: it is held in the root-only quarantine."""
    import tarfile

    rows = json.loads((fixture / "authority" / f"{LODGE}-history.json").read_bytes())["conversations"]
    principal, = {row["principal"] for row in rows.values() if row["wolt"] == "alpha"}
    path = fixture / "rootfs/var/lib/woltspace-migration/box-conversion/quarantine.tar"
    info = path.lstat()
    if (info.st_uid, info.st_mode & 0o777) != (0, 0o600) or (path.parent.lstat().st_mode & 0o777) != 0o700:
        raise ValueError("quarantine is not root-only")
    with tarfile.open(path) as quarantine:
        held = quarantine.extractfile(f"{principal}/.claude/protected.txt")
        if held is None or held.read() != b"protected engine setting\n":
            raise ValueError("protected engine edit is not in the quarantine")
    planted_controls(path.parent)


KINDS = ("git", "engine", "root-dot", "autoload", "shared")


def _kind(unit):
    name = unit.split("/")[-1]
    return ("shared" if unit == ".space/shared-skills" else "git" if name == ".git"
            else "engine" if name in {".claude", ".codex", ".agents"}
            else "root-dot" if "/" not in unit and name.startswith(".") else "autoload")


def planted_principal():
    """The planted wolt from the seed alone (wolts_order[PLANTED_INDEX]) and its migration principal,
    never inferred from what the quarantine holds."""
    gen = runpy.run_path(str(Path(__file__).with_name("generate_lodge.py")))
    wolt = gen["plan"]()["wolts_order"][gen["PLANTED_INDEX"]]
    principal = "p-" + hashlib.sha256(f"woltspace-migration\0{LODGE}\0{wolt}".encode()).hexdigest()[:32]
    return gen["PLANTED"], principal


def planted_controls(work):
    """The hosted witness: the per-path evidence counts the planted units, holds the
    planted bytes, and agrees with the published per-kind report."""
    import tarfile

    planted, owner = planted_principal()
    for name in ("quarantine.json", "publication.json"):
        info = (work / name).lstat()
        if info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("quarantine is not root-only")
    evidence = json.loads((work / "quarantine.json").read_bytes())
    report = json.loads((work / "publication.json").read_bytes())["quarantine_report"]
    diverged = {tuple(key.split("/", 1)): row for key, row in evidence.items() if row["predecessor"] != row["protected"]}
    kinds = {}
    for _, unit in diverged:
        kinds[_kind(unit)] = kinds.get(_kind(unit), 0) + 1
    if report != {"units": len(diverged), "kinds": dict(sorted(kinds.items()))}:
        raise ValueError("quarantine report does not count the evidence")
    owners = {principal for principal, unit in diverged if unit == ".git"}
    if kinds.get("git") != 1 or owners != {owner}:  # the seed's planted wolt holds the only git divergence
        raise ValueError("planted controls are not counted exactly")
    with tarfile.open(work / "quarantine.tar") as quarantine:
        for relative, data in planted.items():
            row = diverged.get((owner, relative.split("/")[0]))
            held = {} if row is None or row["protected"] == "absent" else row["protected"]
            before = {} if row is None or row["predecessor"] == "absent" else row["predecessor"]
            digest = hashlib.sha256(data).hexdigest()
            stream = quarantine.extractfile(f"{owner}/{relative}")
            if (held.get(relative, [None])[0] != "file" or held[relative][2] != digest
                    or before.get(relative, [None, None, None])[2] == digest
                    or stream is None or stream.read() != data):
                raise ValueError("planted controls are not in the quarantine")
    for kind in KINDS:  # closed: a fixed kind word and a capped count, never a path or name
        print(f"::notice::broker-smoke phase=box-quarantine-{kind}-{min(kinds.get(kind, 0), 999)} line=1",
              file=sys.stderr)


def finish(fixture, image, name):
    current = fixture / "custody/current.json"
    with GATE["launch_lease"](current, exclusive=True):
        record = GATE["_read"](current)
        stopped = GATE["_stopped"]
        if (record["state"] != "protected" or name != record["name"] + "-protected"
                or not stopped(name) or not stopped(record["name"])):
            raise ValueError("fixture generation is not stopped")
        expected = histories(fixture, require_generated=True)
        first = offline(fixture, image, "interrupt")
        if first.returncode != 75 or first.stdout:
            raise ValueError("conversion did not stop at final admission")
        final = offline(fixture, image, "convert")
        final.check_returncode()
        quarantined(fixture)
        proposed = successor(fixture, record, json.loads(final.stdout))
        GATE["switch_locked"](current, proposed, fixture, stopped)
        return expected


def main():
    action, root, image, name = sys.argv[1:]
    fixture = Path(root)
    if (os.geteuid() != 0 or fixture != fixture.resolve(strict=True)
            or fixture.parent != Path("/var/lib") or not fixture.name.startswith("box-migration-fixture.")
            or (fixture.stat().st_uid, fixture.stat().st_gid, fixture.stat().st_mode & 0o777) != (0, 0, 0o700)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
            or not re.fullmatch(r"box-migration-[a-z0-9]{8}-protected", name)):
        raise ValueError("disposable Box fixture required")
    if action == "migrate":
        current = fixture / "custody/current.json"
        with GATE["launch_lease"](current, exclusive=True):
            record = GATE["_read"](current)
            if record["state"] != "ordinary" or not GATE["_stopped"](record["name"]):
                raise ValueError("ordinary fixture generation is not stopped")
            offline(fixture, image, action).check_returncode()
            # Publish the closed host gate while the old launcher is excluded.
            staged = dict(record, state="protected")
            for kind, path in (("wolts", "workspace/wolts"), ("claude", "home/node/.claude")):
                source = fixture / "rootfs" / path
                info = source.stat()
                staged[kind], staged[kind + "_anchor"] = str(source), [info.st_dev, info.st_ino]
            GATE["switch_locked"](current, staged, fixture, GATE["_stopped"])
    elif action == "protected":
        current = fixture / "custody/current.json"
        with GATE["launch_lease"](current):
            record = GATE["_read"](current)
            if record["state"] != "protected" or name != record["name"] + "-protected":
                raise ValueError("protected gate is closed")
            protected(fixture, image, name)
    elif action == "finish":
        print(json.dumps(finish(fixture, image, name)))
    else:
        raise ValueError("unknown fixture action")


if __name__ == "__main__":
    main()
