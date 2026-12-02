from pathlib import Path


def test_image_pins_claude_release_and_manifest_checksums():
    dockerfile = (Path(__file__).resolve().parents[1] / "container/Dockerfile").read_text()
    stage = dockerfile.split("FROM node:22-slim AS claude", 1)[1].split("\nFROM ", 1)[0]
    assert "version=2.1.333;" in stage
    assert "https://downloads.claude.ai/claude-code-releases/$version/$platform/claude" in stage
    assert "--proto '=https' --proto-redir '=https'" in stage
    assert "amd64) platform=linux-x64; checksum=d8b4eb85b7df544a72d690779048ec5eff60c1475f00cdd4f73d0c473634967b" in stage
    assert "arm64) platform=linux-arm64; checksum=98fbb6645712107686cffc5813b1cf9048611ebf5b7dcc2fe843cebf95ff75b2" in stage
    assert ' "$checksum" /opt/claude/claude | sha256sum -c -;' in stage
    assert "COPY --from=claude /opt/claude/ /opt/claude/" in dockerfile
    assert "DISABLE_AUTOUPDATER=1" in dockerfile
