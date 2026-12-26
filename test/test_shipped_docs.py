"""Every file a shipped skill tells a wolt to read is there, and in the package.

A skill is read from a copy inside a wolt's own folder, so it names a doc by its
path under the install root, which every session has as `$WOLTSPACE_DIR`. That
only works for files the wheel carries.
"""

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SKILL_FILES = sorted([*ROOT.glob("container/skills/**/*.md"), *ROOT.glob("container/connectors/*/skill/**/*.md")])
TARGETS = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["hatch"]["build"]["targets"]
REPO_PATH = re.compile(r"(?<![\w./>-])(?:docs|container|skills)/[\w./-]+\.\w+")
RELATIVE_LINK = re.compile(r"\]\((?!\w+:|#|/)([^)\s#]+)")


def ships(path: str) -> bool:
    """In the wheel, and in the sdist the wheel is built from."""
    wheel = [source + "(/.*)?" for source in TARGETS["wheel"]["force-include"]]
    sdist = [entry[1:].replace("**/*", ".*") + "(/.*)?" for entry in TARGETS["sdist"]["include"]]
    return all(any(re.fullmatch(p, path) for p in patterns) for patterns in (wheel, sdist))


@pytest.mark.parametrize("skill", SKILL_FILES, ids=lambda p: p.relative_to(ROOT / "container").as_posix())
def test_every_path_a_skill_names_exists_and_ships(skill):
    text = skill.read_text().replace("$WOLTSPACE_DIR/", "")
    for path in REPO_PATH.findall(text):
        assert (ROOT / path).is_file(), f"{path} does not exist"
        assert ships(path), f"{path} is not in the package"
    for link in RELATIVE_LINK.findall(text):
        assert ".." not in link, f"{link} leaves the skill folder: it breaks in a wolt's copy"
        assert (skill.parent / link).exists(), f"{link} does not exist"


def test_all_docs_ship():
    docs = [p.relative_to(ROOT).as_posix() for p in ROOT.glob("docs/**/*.md")]
    assert any(p.startswith("docs/migrations/") for p in docs)
    assert [p for p in docs if not ships(p)] == []
