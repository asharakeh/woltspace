"""The website's copy of the docs: every page has its frontmatter, and every link lands somewhere."""

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import export_site_docs as site  # noqa: E402

LINK = re.compile(r"\]\(([^)\s]+)\)")


@pytest.fixture(scope="module")
def out(tmp_path_factory):
    folder = tmp_path_factory.mktemp("site")
    site.export(folder)
    return folder


def page(out, name):
    return (out / f"src/content/docs/docs/{name}.md").read_text()


def anchors(text):
    """As GitHub and Starlight make them."""
    heads = re.findall(r"^#{2,6} (.+)$", site.FENCE.sub("", text), re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in heads}


@pytest.mark.parametrize("name", site.PAGES)
def test_a_page_has_its_frontmatter_and_working_links(out, name):
    _, head, body = page(out, name).split("---\n", 2)
    front = {k: json.loads(v) for k, v in (line.split(": ", 1) for line in head.splitlines())}
    assert front["title"] and front["description"]
    assert front["editUrl"] == f"https://github.com/jerpint/woltspace/edit/main/{site.PAGES[name]}"
    assert not re.search(r"^# ", site.FENCE.sub("", body), re.M), "Starlight draws the title"
    for link in LINK.findall(site.FENCE.sub("", body)):
        url, _, anchor = link.partition("#")
        if url.startswith("/docs/"):
            target = url.removeprefix("/docs/").strip("/")
            assert target in site.PAGES
            assert not anchor or anchor in anchors(page(out, target)), link
        elif url.startswith(site.GITHUB + "/") and "/main/" in url:
            assert (ROOT / url.split("/main/", 1)[1]).exists(), link
        else:
            assert url.startswith("http") or link.startswith("#"), link


def test_the_files_for_agents_name_every_page(out):
    index, full = ((out / "public" / f).read_text() for f in ("llms.txt", "llms-full.txt"))
    for name in site.PAGES:
        assert f"{site.SITE}/docs/{name}/" in index and f"{site.SITE}/docs/{name}/" in full


def test_code_blocks_are_left_alone():
    text = "[a](cli.md)\n\n```md\n[a](cli.md)\n```\n"
    assert site.rewrite_links(text, "docs/x.md") == "[a](/docs/cli/)\n\n```md\n[a](cli.md)\n```\n"
