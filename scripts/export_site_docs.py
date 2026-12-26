#!/usr/bin/env python3
"""Write the user docs as pages for the website (Astro Starlight), with llms.txt and llms-full.txt.

    python3 scripts/export_site_docs.py SITE_FOLDER

The docs here are the source; the website's copies are generated, never edited. PAGES is the one list of what
is published: docs for people who use Woltspace, not for those who maintain it. Standard library only.
"""

import json
import posixpath
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GITHUB = "https://github.com/jerpint/woltspace"
SITE = "https://woltspace.com"

PAGES = {  # page name on the website: file in this repository
    "getting-started": "docs/how-to.md",
    "lodge-app": "docs/lodge-app.md",
    "web-pages": "docs/web-pages.md",
    "tui": "tui/README.md",
    "chat-commands": "docs/chat-commands.md",
    "whatsapp": "docs/whatsapp-agent-platform.md",
    "voice": "docs/voice.md",
    "bring-your-harness": "docs/switching-models.md",
    "custom-creatures": "docs/custom-creatures.md",
    "scheduling": "container/skills/wolf/HUMANS.md",
    "external-access": "docs/tailscale.md",
    "cli": "docs/cli.md",
    "environment": "docs/environment.md",
    "updates": "docs/updates.md",
    "backup": "docs/backup.md",
    "colony-seeds": "docs/colony-seeds.md",
    "shared-skills": "docs/shared-skills.md",
    "conversation-history": "docs/conversation-history.md",
}
NAMES = {source: name for name, source in PAGES.items()}
FENCE = re.compile(r"(^```.*?^```[^\n]*$)", re.M | re.S)
LINK = re.compile(r"(\]\()(?!\w+:|#|/)([^)\s#]+)(#[^)\s]+)?(\))")


def rewrite_links(text: str, source: str) -> str:
    """Links between published pages stay on the website; the rest go to the file on GitHub."""
    def link(m):
        path = posixpath.normpath(posixpath.join(posixpath.dirname(source), m[2]))
        if path in NAMES:
            url = f"/docs/{NAMES[path]}/"
        elif path.endswith((".png", ".jpg", ".svg", ".gif")):
            url = f"{GITHUB}/raw/main/{path}"
        else:
            url = f"{GITHUB}/blob/main/{path}"
        return f"{m[1]}{url}{m[3] or ''}{m[4]}"
    parts = FENCE.split(text)  # odd parts are code blocks: left as written
    return "".join(p if i % 2 else LINK.sub(link, p) for i, p in enumerate(parts))


def read_page(source: str) -> tuple[str, str, str]:
    """Title, one-line summary and body. Starlight draws the title itself, so it leaves the body."""
    first, _, body = (ROOT / source).read_text(encoding="utf-8").partition("\n")
    if not first.startswith("# "):
        raise SystemExit(f"{source}: the first line must be its title, '# ...'")
    paragraphs = (p for p in FENCE.sub("", body).split("\n\n") if re.match(r"\s*[A-Za-z`*]", p))
    plain = re.sub(r"\[([^]]+)\]\([^)]+\)|[`*]", r"\1", next(paragraphs, ""))
    summary = re.split(r"(?<=[.:])\s", " ".join(plain.split()))[0].rstrip(":")
    return re.sub(r"[`*]", "", first[2:]).strip(), summary, body.strip() + "\n"


def export(site: Path) -> None:
    pages, public = site / "src/content/docs/docs", site / "public"
    for folder in (pages, public):
        folder.mkdir(parents=True, exist_ok=True)
    index = ["# Woltspace", "", "> A home for your coding agents, on your own machine.", "",
             "For an agent: the `woltspace-guide` skill answers from these docs. Every lodge has it; elsewhere, add it "
             "with `npx skills add jerpint/woltspace`.", "", "## Docs", ""]
    full = []
    for name, source in PAGES.items():
        title, summary, body = read_page(source)
        body = rewrite_links(body, source)
        front = {"title": title, "description": summary, "editUrl": f"{GITHUB}/edit/main/{source}"}
        head = "\n".join(f"{key}: {json.dumps(value, ensure_ascii=False)}" for key, value in front.items())
        (pages / f"{name}.md").write_text(f"---\n{head}\n---\n\n{body}", encoding="utf-8")
        index.append(f"- [{title}]({SITE}/docs/{name}/): {summary}")
        full.append(f"# {title}\n\nSource: {SITE}/docs/{name}/\n\n{body}")
    (public / "llms.txt").write_text("\n".join(index) + "\n", encoding="utf-8")
    (public / "llms-full.txt").write_text("\n".join(full), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    export(Path(sys.argv[1]))
    print(f"{len(PAGES)} pages, llms.txt and llms-full.txt written to {sys.argv[1]}")
