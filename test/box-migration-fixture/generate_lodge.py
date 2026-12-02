"""Seeded Box-shaped lodge: random wolts, sessions, histories, links, odd names and modes.

plan() is pure data from the seed; materialize() writes it; snapshot() reads a tree back
in the same shape, so a readback compares the live tree with the plan byte for byte.
"""

import hashlib
import json
import os
import random
import re
import stat
import zlib
from pathlib import Path

SEED, COUNT = 20261130, 12
CHOSEN = {"codex": "gen-codex", "claude": "gen-claude"}  # resumed and edited by their own tools
WORDS = ("otter", "heron", "maple", "slate", "ember", "brook", "cedar", "quill", "fern", "lumen")
ODD_NAMES = ("notes with space.txt", "ünïcödé-ñame.md", ".hidden-dot", "dash--name-", "UPPER.TXT")
SKILL = "lodge-gen"
SHARED_SKILLS = {SKILL: "Generated.", "lodge-fixture": "Synthetic skill."}
SHARED = ".space/shared-skills"
# Intended edits on the chosen wolts' projects: (path, bytes or None for deleted).
# A root fixture step plants controls in one generated wolt's protected workspace after migration.
# Undo must hold them in quarantine and restore the predecessor controls.
PLANTED = {".claude/settings.json": b'{"hooks": {"SessionStart": [{"hooks": [{"type": "command", '
                                    b'"command": "/bin/false"}]}]}}\n',
           ".git/hooks/pre-commit": b"#!/bin/sh\nexit 1\n"}
# A loose commit object for byte-level recovery. The export never opens it with Git.
COMMIT = (b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
          b"author Fixture <fixture@example.invalid> 1 +0000\n"
          b"committer Fixture <fixture@example.invalid> 1 +0000\n\nSynthetic recovery\n")
COMMIT_OBJECT = f"commit {len(COMMIT)}\0".encode() + COMMIT
COMMIT_ID = hashlib.sha1(COMMIT_OBJECT, usedforsecurity=False).hexdigest()
COMMIT_PATH = f".git/objects/{COMMIT_ID[:2]}/{COMMIT_ID[2:]}"
PLANTED.update({COMMIT_PATH: zlib.compress(COMMIT_OBJECT), ".env": b"# inert synthetic recovery\n"})
CLAUDE_TURNS = ("Continue the synthetic Box history.", "Continue the synthetic Box history. Resume again.")
PLANTED_INDEX = 2  # wolts_order index: a generated wolt no engine turn touches
EDITS = {"gen-codex": {"project/continued": b"protected edit\n", "project/remove-me": None},
         "gen-claude": {"project/claude-continued": b"claude edit\n", "project/claude-resumed": b"claude edit\n"}}


def _thread(rng):
    raw = f"{rng.getrandbits(128):032x}"
    return f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"


def _text(rng, lines):
    return "".join(f"{rng.choice(WORDS)} {rng.randrange(10 ** 6)}\n" for _ in range(lines)).encode()


def plan(seed=SEED, count=COUNT, wolts="/workspace/wolts"):
    """Wolt name -> entries; entries map a path (root-relative) to ("file", mode, bytes),
    ("dir", mode) or ("link", target). Roots: "wolts" and "claude"."""
    rng = random.Random(seed)
    names = [CHOSEN["codex"], CHOSEN["claude"]]
    names += [f"gen-{index:02d}-{rng.choice(WORDS)}" for index in range(2, count)]
    lodge = {"wolts": {}, "claude": {}, "sessions": [], "inbox": [], "wolts_order": names}
    # The chosen Claude wolt's area root: its real history is seeded there with this mode.
    lodge["claude"][claude_areas({"wolts_order": [CHOSEN["claude"]]}, wolts)[0]] = ("dir", 0o700)
    files = lodge["wolts"]
    for skill, text in SHARED_SKILLS.items():  # the whole seeded shared inventory, alpha's included
        files[f".space/shared-skills/{skill}"] = ("dir", 0o755)
        files[f".space/shared-skills/{skill}/SKILL.md"] = ("file", 0o644, f"---\nname: {skill}\n---\n{text}\n".encode())
    for name in names:
        engine = next((key for key, chosen in CHOSEN.items() if chosen == name), None) or rng.choice(
            ("codex", "claude", "none"))
        base, cwd = name, f"{wolts}/{name}/project"
        entries = {
            base: ("dir", 0o755), f"{base}/wolt": ("dir", 0o755), f"{base}/wolt/memory": ("dir", 0o755),
            f"{base}/wolt/site": ("dir", 0o755), f"{base}/project": ("dir", 0o755),
            f"{base}/wolt/wolt.json": ("file", 0o644, json.dumps(
                {"name": name, "type": rng.choice(("beaver", "otter", "raccoon")), "harness": engine}).encode()),
            f"{base}/CLAUDE.md": ("file", 0o644, b"# " + name.encode() + b"\n" + _text(rng, 3)),
            f"{base}/AGENTS.md": ("link", "CLAUDE.md"),
            f"{base}/wolt/site/index.html": ("file", 0o644, b"<h1>" + name.encode() + b"</h1>\n"),
            f"{base}/latest": ("link", "wolt/memory/context.md"),
            f"{base}/mem": ("link", "wolt/memory"),
            f"{base}/empty-box": ("dir", rng.choice((0o755, 0o700))),
            f"{base}/tool.sh": ("file", 0o755, b"#!/bin/sh\necho generated\n"),
            f"{base}/private.key-like": ("file", 0o600, _text(rng, 1)),
        }
        for memory in ("identity", "context", "learnings"):
            entries[f"{base}/wolt/memory/{memory}.md"] = ("file", rng.choice((0o644, 0o600)), _text(rng, rng.randrange(1, 40)))
        for odd in rng.sample(ODD_NAMES, 3):
            entries[f"{base}/{odd}"] = ("file", 0o644, _text(rng, 2))
        deep = base
        for level in range(rng.randrange(3, 8)):
            deep += f"/d{level}"
            entries[deep] = ("dir", 0o755)
        entries[f"{deep}/leaf.bin"] = ("file", 0o644, rng.randbytes(rng.randrange(1, 4096)))
        if name in EDITS:
            entries[f"{base}/project/remove-me"] = ("file", 0o644, b"delete during protected turn\n") \
                if name == CHOSEN["codex"] else None
            entries = {path: value for path, value in entries.items() if value is not None}
        if name == CHOSEN["claude"]:
            for path in EDITS[name]:
                entries[f"{base}/{path}"] = ("file", 0o644, b"claude seed\n")
        if rng.random() < .6 or engine == "claude":
            # Real wolts mostly have 0755 engine dirs; the first chosen wolt always does.
            mode = 0o755 if name == CHOSEN["claude"] else rng.choice((0o755, 0o700))
            entries.update({f"{base}/.claude": ("dir", mode), f"{base}/.claude/skills": ("dir", mode),
                            f"{base}/.claude/skills/{SKILL}": ("link", f"../../../.space/shared-skills/{SKILL}"),
                            f"{base}/.agents": ("dir", 0o755), f"{base}/.agents/skills": ("link", "../.claude/skills")})
        files.update(entries)
        sessions = rng.randrange(1, 4)
        for index in range(sessions):
            thread = None
            if engine != "none" and name not in CHOSEN.values():
                thread = _thread(rng)
                _history(rng, lodge, name, engine, thread, cwd)
            status = rng.choice(("stopped", "orphaned")) if thread is None else "stopped"
            lodge["sessions"].append({"name": f"{name}-s{index}", "wolt": name, "harness": "" if engine == "none" else engine,
                                      "dir": cwd, "status": status, "thread": thread})
        if name in CHOSEN.values():
            lodge["sessions"].append({"name": f"{name}-main", "wolt": name, "harness": engine, "dir": cwd,
                                      "status": "stopped", "thread": None})  # the driver seeds this one for real
        lodge["inbox"].append(("pal", f"gen-{len(lodge['inbox'])}", name, f"generated inbox for {name}"))
    for path in list(files):  # every directory inside a generated wolt is planned, with its mode
        if path.split("/")[0] in names:
            for parent in _parents(files, path):
                files[parent] = ("dir", 0o755)
    return lodge


def register(lodge, registry, store, threads):
    """Registry rows and inbox rows; threads carries the chosen wolts' real conversations."""
    for row in lodge["sessions"]:
        registry.create(row["name"], wolt=row["wolt"], harness=row["harness"], dir=row["dir"], prompt="generated")
        thread = row["thread"] or threads.get(row["name"])
        registry.update(row["name"], wolt=row["wolt"], status=row["status"], harness_session_id=thread)
    for message in lodge["inbox"]:
        store.admit(*message)


def _history(rng, lodge, name, engine, thread, cwd):
    """A synthetic saved conversation the migration binds and carries without resuming it."""
    home = rng.random() < .5
    if engine == "codex":
        day = f"2026/11/{rng.randrange(1, 29):02d}"
        member = f"{day}/rollout-2026-11-01T00-00-00-{thread}.jsonl"
        lines = [{"type": "session_meta", "payload": {"id": thread, "cwd": cwd}}]
        lines += [{"type": "response_item", "payload": {"text": rng.choice(WORDS)}} for _ in range(rng.randrange(1, 30))]
        root, prefix = ("wolts", ".codex/sessions") if home else ("wolts", f"{name}/.codex/sessions")
    else:
        member = f"{re.sub(r'[^a-zA-Z0-9]', '-', cwd)}/{thread}.jsonl"
        lines = [{"sessionId": thread, "cwd": cwd, "type": "user", "message": rng.choice(WORDS) * rng.randrange(1, 200)}
                 for _ in range(rng.randrange(1, 30))]
        root, prefix = ("claude", "projects") if home else ("wolts", f"{name}/.claude/projects")
        if home:  # the generated area root under the shared Claude root is planned too
            lodge[root][f"{prefix}/{member.split('/')[0]}"] = ("dir", 0o700)
        side = f"{prefix}/{member[:-6]}"  # multi-file: the conversation's own sibling directory
        lodge[root][side] = ("dir", 0o700)
        lodge[root][f"{side}/tool-results"] = ("dir", 0o700)
        lodge[root][f"{side}/tool-results/r.txt"] = ("file", 0o600, _text(rng, 3))
    data = b"".join(json.dumps(line).encode() + b"\n" for line in lines)
    lodge[root][f"{prefix}/{member}"] = ("file", 0o600, data)


def _parents(entries, path):
    return [str(parent) for parent in reversed(Path(path).parents) if str(parent) != "." and str(parent) not in entries]


def materialize(lodge, roots):
    """Write both roots; directories first, then files and links, then exact modes."""
    for key, root in roots.items():
        entries = lodge[key]
        for path in sorted(entries, key=lambda item: item.count("/")):
            for parent in _parents(entries, path):
                (root / parent).mkdir(parents=True, exist_ok=True)
            entry, target = entries[path], root / path
            if entry[0] == "dir":
                target.mkdir(exist_ok=True)
            elif entry[0] == "file":
                target.write_bytes(entry[2])
            else:
                target.symlink_to(entry[1])
        for path, entry in sorted(entries.items(), key=lambda item: -item[0].count("/")):
            if entry[0] != "link":
                os.chmod(root / path, entry[1])


def _fact(entry):
    if entry[0] == "file":
        return ["file", entry[1], hashlib.sha256(entry[2]).hexdigest()]
    return ["dir", entry[1]] if entry[0] == "dir" else ["link", entry[1]]


def expected(lodge, edits=EDITS):
    """The facts a readback must find, with the chosen wolts' intended edits applied."""
    return apply_edits({key: {path: _fact(entry) for path, entry in lodge[key].items()} for key in ("wolts", "claude")},
                       edits)


def apply_edits(facts, edits=EDITS):
    facts = {key: dict(value) for key, value in facts.items()}
    for wolt, changes in edits.items():
        for path, data in changes.items():
            if data is None:
                facts["wolts"].pop(f"{wolt}/{path}", None)
            else:
                facts["wolts"][f"{wolt}/{path}"] = ["file", 0o644, hashlib.sha256(data).hexdigest()]
    return facts


def claude_areas(lodge, wolts="/workspace/wolts"):
    """The shared Claude root's per-project directories that belong to generated wolts."""
    return [f"projects/{re.sub(r'[^a-zA-Z0-9]', '-', f'{wolts}/{wolt}/project')}" for wolt in lodge["wolts_order"]]


def scan_error(error):
    raise error  # an unreadable generated wolt or area fails the readback, never shrinks it


def snapshot(lodge, roots, edits=EDITS, *, ignore=(), wolts="/workspace/wolts"):
    """Read the same paths (plus any entry below a generated wolt, and any file in a generated
    Claude area) from a live tree. ignore: paths whose bytes another oracle checks."""
    facts = {"wolts": {}, "claude": {}}
    paths = {key: set(lodge[key]) for key in facts}
    for wolt in lodge["wolts_order"]:
        for parent, dirs, names in os.walk(roots["wolts"] / wolt, onerror=scan_error):
            for child in dirs + names:
                paths["wolts"].add(str((Path(parent) / child).relative_to(roots["wolts"])))
    for parent, dirs, names in os.walk(roots["wolts"] / SHARED, onerror=scan_error):  # whole shared inventory
        paths["wolts"].update(str((Path(parent) / name).relative_to(roots["wolts"])) for name in dirs + names)
    for area in claude_areas(lodge, wolts):  # each generated area root and every entry below it
        paths["claude"].add(area)
        area_root = roots["claude"] / area
        if not (os.path.lexists(area_root) and stat.S_ISDIR(os.lstat(area_root).st_mode)):
            continue  # absent (no Claude history planned) or not a real directory: the root fact decides
        for parent, dirs, names in os.walk(roots["claude"] / area, onerror=scan_error):
            paths["claude"].update(str((Path(parent) / name).relative_to(roots["claude"])) for name in dirs + names)
    for key, path in ignore:
        paths[key].discard(path)
    for wolt, changes in edits.items():
        paths["wolts"].update(f"{wolt}/{path}" for path in changes)
    for key, root in roots.items():
        for path in sorted(paths[key]):
            target = root / path
            if not os.path.lexists(target):
                continue
            info = target.lstat()
            if stat.S_ISLNK(info.st_mode):
                facts[key][path] = ["link", os.readlink(target)]
            elif stat.S_ISDIR(info.st_mode):
                facts[key][path] = ["dir", stat.S_IMODE(info.st_mode)]
            else:
                facts[key][path] = ["file", stat.S_IMODE(info.st_mode), hashlib.sha256(target.read_bytes()).hexdigest()]
    return facts


def differences(live, want, *, limit=5):  # GitHub keeps only 10 annotations per step
    """Fixed annotations for a mismatch: the seeded manifest index of each missing or changed
    entry (at most limit), then the count of unexpected entries. Paths never leave the check."""
    manifest = [(key, path) for key in ("wolts", "claude") for path in sorted(want[key])]
    changed = [index for index, (key, path) in enumerate(manifest) if live[key].get(path) != want[key][path]]
    extra = sum(len(set(live[key]) - set(want[key])) for key in ("wolts", "claude"))
    lines = [f"::error::broker-smoke phase=box-gen-diff-{index} line=1" for index in changed[:limit]]
    if extra:
        lines.append(f"::error::broker-smoke phase=box-gen-extra-{min(extra, 999)} line=1")
    return lines
