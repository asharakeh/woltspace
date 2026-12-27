"""The guide skill's map names everything a lodge offers, and points at files that ship.

This checks that a feature is listed, not that its text is right: a review does that.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "container" / "lib"))
sys.path.insert(0, str(ROOT / "src"))

import speech_settings  # noqa: E402
import transcription_settings  # noqa: E402
from flag_registry import FLAGS  # noqa: E402
from harnesses import HARNESSES  # noqa: E402
from test_shipped_docs import ships  # noqa: E402

from woltspace.cli import build_parser  # noqa: E402

MAP = (ROOT / "container/skills/guide/capabilities.md").read_text()
LINES = [line for line in MAP.splitlines() if line.startswith("- ")]
POINTER = re.compile(r"`((?:docs|container)/[^`]+)`(?:, \"([^\"]+)\")?")
ON_GITHUB = re.compile(r"github\.com/jerpint/woltspace/blob/main/([^)\s]+)")


def native_commands():
    parser = build_parser()
    (sub,) = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    return [f"woltspace {name}" for name in sub.choices]


OFFERED = {
    "skill": [f"container/skills/{p.parent.name}/SKILL.md" for p in ROOT.glob("container/skills/*/SKILL.md")
              if p.parent.name != "guide"],
    "engine": list(HARNESSES),
    "flag": [flag.key for flag in FLAGS],
    "connector": [json.loads(p.read_text())["name"] for p in ROOT.glob("container/connectors/*/connector.json")],
    "voice": [*speech_settings.API_DEFAULTS, *transcription_settings.API_DEFAULTS],
    "command": native_commands(),
}


@pytest.mark.parametrize("kind", OFFERED)
def test_the_map_names_everything(kind):
    assert OFFERED[kind]
    assert [name for name in OFFERED[kind] if f"`{name}`" not in MAP] == []


def test_the_command_page_names_native_commands_and_their_own_verbs():
    rows = [line for line in (ROOT / "docs/cli.md").read_text().splitlines() if line.startswith(("| `", "`"))]
    parser = build_parser()
    (nouns,) = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    for noun, command in nouns.choices.items():
        verbs = [v for a in command._actions if isinstance(a, argparse._SubParsersAction) for v in a.choices]
        mine = " ".join(r for r in rows if re.search(rf"`{noun}[ `]", r))
        assert mine, noun
        assert [v for v in verbs if not re.search(rf"[` ]{v}[ `]", mine)] == [], noun


@pytest.mark.parametrize("line", LINES)
def test_every_line_says_where_to_read(line):
    pointers, urls = POINTER.findall(line), ON_GITHUB.findall(line)
    assert pointers or urls or "`woltspace flags`" in line or "ask the command for help" in line
    for path, heading in pointers:
        assert (ROOT / path).is_file() and ships(path), path
        titles = re.findall(r"^#+ (.+)$", (ROOT / path).read_text(), re.M)
        assert not heading or heading in titles, f'{path} has no section "{heading}"'
    assert all((ROOT / path).is_file() for path in urls)


def test_the_map_leaves_options_to_the_files_it_names():
    assert " --" not in MAP


def test_an_outside_agent_is_offered_the_guide():
    skills = json.loads((ROOT / ".claude-plugin/plugin.json").read_text())["skills"]
    assert "./container/skills/guide" in skills
    assert all((ROOT / skill / "SKILL.md").is_file() for skill in skills)
