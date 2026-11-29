import hashlib
import io
import tarfile

import pytest

from woltspace.workspace_archive import WorkspaceMember, validate_workspace_members

PID = "p-" + "a" * 32
OTHER = "p-" + "b" * 32
BASE = f"workspaces/{PID}/w"
CONTENTS = b"#!/bin/sh\nprintf fixture\n"


def directory(path, mode=0o700, role="worker"):
    return {"path": path, "type": "directory", "mode": mode, "role": role}


def file(path, contents=CONTENTS):
    return {"path": path, "type": "file", "mode": 0o510, "role": "worker",
                "sha256": hashlib.sha256(contents).hexdigest()}


def link(path, target):
    return {"path": path, "type": "link", "mode": 0o777, "role": "worker", "target": target}


def tree():
    return [directory("workspaces", role="service"), directory(f"workspaces/{PID}", role="service"),
            directory(BASE, mode=0o750)]


def validate(rows, *, archived=None, mutate_header=None, principals=(PID,), payload=CONTENTS):
    members = archived if archived is not None else rows
    binary = io.BytesIO()
    with tarfile.open(fileobj=binary, mode="w") as tar:
        for row in members:
            header = tarfile.TarInfo(row["path"])
            header.type = {"directory": tarfile.DIRTYPE, "link": tarfile.SYMTYPE, "file": tarfile.REGTYPE}[row["type"]]
            header.mode = row["mode"]
            header.uid, header.gid = 12345, 12346  # numeric owners are deliberately unrelated to the logical role
            header.linkname = row.get("target", "")
            data = io.BytesIO(payload) if row["type"] == "file" else None
            if data:
                header.size = len(payload)
            if mutate_header:
                mutate_header(header)
            tar.addfile(header, data)
    binary.seek(0)
    with tarfile.open(fileobj=binary, mode="r|") as tar:
        return validate_workspace_members(tar, rows, principals, tar.extractfile)


def test_workspace_plan_preserves_modes_git_paths_and_literal_directory_link_chains():
    rows = tree() + [
        directory(f"{BASE}/.git", mode=0o700),
        directory(f"{BASE}/.git/objects", mode=0o500),
        file(f"{BASE}/.git/objects/source"),
        link(f"{BASE}/catalog", ".git"),
        link(f"{BASE}/alias", "catalog//objects/"),
        link(f"{BASE}/run", "./alias/../objects/source"),
        link(f"{BASE}/.git/own", "../"),
        file(f"{BASE}/" + "x" * 140),  # normal PAX path metadata
    ]
    plan = validate(rows, archived=list(reversed(rows)))
    assert tuple(member.path for member in plan) == tuple(sorted(row["path"] for row in rows))
    assert next(member for member in plan if member.path.endswith("/run")) == WorkspaceMember(
        f"{BASE}/run", "link", 0o777, "worker", "./alias/../objects/source")
    assert next(member for member in plan if member.path.endswith("/source")).mode == 0o510
    assert [(item.role, item.mode) for item in plan if item.path.count("/") <= 1] == [
        ("service", 0o700), ("service", 0o700),
    ]


@pytest.mark.parametrize("path", [
    "folders/p-" + "a" * 32 + "/w/note", f"/{BASE}/note", f"{BASE}//note",
    f"{BASE}/./note", f"{BASE}/../note", f"{BASE}/a\\b", f"{BASE}/bad-\udcff",
    f"workspaces/{OTHER}/w/note", "workspaces/not-a-principal/w/note",
    f"workspaces/{PID}/outside/note",
])
def test_noncanonical_or_unregistered_members_refused(path):
    with pytest.raises(ValueError):
        validate_workspace_members([], tree() + [file(path)], (PID,), io.BytesIO)


@pytest.mark.parametrize("changes", [
    {"role": "service"}, {"mode": 0o4510}, {"mode": True}, {"sha256": "e" * 63}, {"uid": 991},
])
def test_manifest_rejects_unrepresented_authority_and_privileged_mode(changes):
    with pytest.raises(ValueError):
        validate_workspace_members([], tree() + [file(f"{BASE}/note") | changes], (PID,), io.BytesIO)


@pytest.mark.parametrize("rows", [
    [link(f"{BASE}/a", "b"), link(f"{BASE}/b", "a")],
    [link(f"{BASE}/a", "a/..")],
    [link(f"{BASE}/a", "absent")],
    [link(f"{BASE}/a", "/tmp/file")],
    [link(f"{BASE}/a", "../../" + OTHER + "/w/file")],
    [directory(f"{BASE}/deep"), link(f"{BASE}/d", "deep"), link(f"{BASE}/a", "d/../../outside")],
    [file(f"{BASE}/f"), link(f"{BASE}/a", "f/..")],
    [file(f"{BASE}/f"), link(f"{BASE}/a", "f/")],
    [link(f"{BASE}/a", "."), file(f"{BASE}/a/file")],
    [file(f"{BASE}/absent-parent/file")],
])
def test_link_graph_blocks_unincluded_escaping_or_ambiguous_paths(rows):
    with pytest.raises(ValueError):
        validate(tree() + rows)


def test_directory_link_cannot_hide_escape_to_an_included_other_workspace():
    other = f"workspaces/{OTHER}/w"
    rows = tree() + [
        directory(f"workspaces/{OTHER}", role="service"),
        directory(other),
        file(f"{other}/source"),
        directory(f"{BASE}/deep"),
        directory(f"{BASE}/deep/inner"),
        link(f"{BASE}/deep/inner/up", "../.."),
        link(f"{BASE}/alias", f"deep/inner/up/../../{OTHER}/w/source"),
    ]
    # Lexical normalization of alias would keep the path under BASE. Resolving
    # the intermediate directory link exposes the attempted boundary crossing.
    with pytest.raises(ValueError, match="escapes"):
        validate(rows, principals=(PID, OTHER))


@pytest.mark.parametrize("damage", ["duplicate-manifest", "duplicate-header", "missing", "extra", "digest"])
def test_archive_and_manifest_agree_exactly(damage):
    rows = tree() + [file(f"{BASE}/note")]
    alternate = rows.copy()
    payload = CONTENTS
    if damage == "duplicate-manifest":
        rows.append(rows[-1])
    if damage == "duplicate-header":
        alternate.append(alternate[-1])
    if damage == "missing":
        alternate.pop()
    if damage == "extra":
        alternate.append(file(f"{BASE}/extra"))
    if damage == "digest":
        payload = b"x" * len(CONTENTS)
    with pytest.raises(ValueError):
        validate(rows, archived=alternate, payload=payload)


@pytest.mark.parametrize("change", ["hardlink", "fifo", "mode", "xattr", "target"])
def test_header_cannot_change_manifest_metadata(change):
    rows = tree() + [file(f"{BASE}/note"), link(f"{BASE}/alias", "note")]

    def edit(header):
        if header.name.endswith("/note"):
            if change in {"hardlink", "fifo"}:
                header.type = tarfile.LNKTYPE if change == "hardlink" else tarfile.FIFOTYPE
            if change == "mode":
                header.mode |= 0o4000
            if change == "xattr":
                header.pax_headers["SCHILY.xattr.user.test"] = "unsupported"
        if header.name.endswith("/alias") and change == "target":
            header.linkname = "../unverified"

    with pytest.raises(ValueError):
        validate(rows, mutate_header=edit)


def test_file_reader_short_and_long_reads_both_fail():
    rows = tree() + [file(f"{BASE}/source")]
    headers = []
    for row in rows:
        header = tarfile.TarInfo(row["path"])
        header.mode = row["mode"]
        if row["type"] == "file":
            header.size = len(CONTENTS)
        else:
            header.type = tarfile.DIRTYPE
        headers.append(header)
    for payload in (CONTENTS[:-1], CONTENTS + b"x"):
        with pytest.raises(ValueError, match="size"):
            validate_workspace_members(headers, rows, (PID,), lambda _, payload=payload: io.BytesIO(payload))


def test_absolute_link_is_refused_even_if_the_relative_name_exists():
    rows = tree() + [file(f"{BASE}/note"), link(f"{BASE}/alias", "/note")]
    with pytest.raises(ValueError, match="invalid workspace link target"):
        validate(rows)


def test_complete_unknown_workspace_is_refused():
    rows = [{**row, "path": row["path"].replace(PID, OTHER)} for row in tree()]
    with pytest.raises(ValueError, match="invalid workspace identity root"):
        validate(rows)


@pytest.mark.parametrize(("entry_index", "changed"), [
    (0, {"mode": 0o755}), (1, {"mode": 0o755}), (1, {"role": "worker"}),
])
def test_service_ancestors_remain_sealed(entry_index, changed):
    rows = tree()
    rows[entry_index].update(changed)
    with pytest.raises(ValueError, match="sealed service directories"):
        validate(rows)


def test_stable_id_wrapper_requires_its_worker_root():
    with pytest.raises(ValueError, match="stable-ID workspace directory is absent"):
        validate(tree()[:-1])


def test_unrepresented_fields_fail_even_when_headers_and_contents_match():
    rows = tree() + [file(f"{BASE}/note") | {"uid": 991}]
    with pytest.raises(ValueError, match="invalid workspace manifest fields"):
        validate(rows)


@pytest.mark.parametrize(("damage", "message"), [
    ("sparse", "metadata differs or is unsupported"), ("directory-data", "non-file archive member contains data"),
])
def test_sparse_and_nonfile_payload_guards(damage, message):
    rows = tree() + [file(f"{BASE}/note")]
    headers = []
    for row in rows:
        member = tarfile.TarInfo(row["path"])
        member.mode = row["mode"]
        member.type = tarfile.DIRTYPE if row["type"] == "directory" else tarfile.REGTYPE
        if row["type"] == "file":
            member.size = len(CONTENTS)
            if damage == "sparse":
                member.sparse = b"fixture sparse metadata"
        elif row["path"] == BASE and damage == "directory-data":
            member.size = 1
        headers.append(member)
    with pytest.raises(ValueError, match=message):
        validate_workspace_members(headers, rows, (PID,), lambda _: io.BytesIO(CONTENTS))


@pytest.mark.parametrize("hops", [40, 41])
def test_linux_link_lookup_boundary(hops):
    rows = tree() + [file(f"{BASE}/end")]
    rows += [link(f"{BASE}/link{index}", f"link{index + 1}" if index + 1 < hops else "end")
             for index in range(hops)]
    if hops == 40:
        assert len(validate(rows)) == len(rows)
    else:
        with pytest.raises(ValueError, match="cycle or excessive indirection"):
            validate(rows)
