# Woltspace container — environment provisioning + isolation, nothing more.
#
# The image does NOT bake the source tree any more. It installs the same two
# published artifacts a native install uses:
#
#   PyPI  woltspace==<WOLTSPACE_PYPI_VERSION>   → the control plane,
#         whose wheel carries the whole runtime in its `_bundle` (server,
#         container/lib, container/bin, skills, templates)
#   npm   @woltspace/tui@<WOLTSPACE_TUI_VERSION>            → the optional
#         terminal cockpit. The browser PTY bridge lives in the Python wheel.
#         The tui declares the minimum woltspace it needs and checks it at
#         startup, so the wheel never pins a tui version
#
# So what is left here is what a container is actually for: the OS, the harness
# CLIs, tmux, the tunnel binary, a non-root user, and one mount point. The
# supervisor that runs inside is byte-for-byte the one a native user runs.
#
# Dev builds: --build-arg USE_LOCAL=true installs a wheel BUILT FROM THE COPIED
# TREE (and the local tui/), never runs from the raw checkout — one code path.

# --- Stage: claude ---
# Isolated stage so the download is cached independently of app source.
# Version and architecture hashes come from the official release manifest.
FROM node:22-slim AS claude
RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    version=2.1.333; \
    case "$(dpkg --print-architecture)" in \
      amd64) platform=linux-x64; checksum=d8b4eb85b7df544a72d690779048ec5eff60c1475f00cdd4f73d0c473634967b ;; \
      arm64) platform=linux-arm64; checksum=98fbb6645712107686cffc5813b1cf9048611ebf5b7dcc2fe843cebf95ff75b2 ;; \
      *) echo 'Unsupported Claude Code architecture' >&2; exit 1 ;; \
    esac; \
    mkdir /opt/claude; \
    curl -fsSL --proto '=https' --proto-redir '=https' --max-time 300 \
      "https://downloads.claude.ai/claude-code-releases/$version/$platform/claude" -o /opt/claude/claude; \
    printf '%s  %s\n' "$checksum" /opt/claude/claude | sha256sum -c -; \
    chmod 0755 /opt/claude/claude

# --- Stage: codex ---
# Same pattern. Update Codex: docker build --no-cache-filter=codex ...
FROM node:22-slim AS codex
RUN npm install -g @openai/codex

# --- Stage: opencode ---
# Same pattern. Update opencode: docker build --no-cache-filter=opencode ...
# UNVERIFIED: npm package name `opencode-ai` (the bare `opencode` name is taken
# by an unrelated package — confirmed via opencode.ai/docs install guide). Unlike
# codex (pure JS), opencode-ai pulls a prebuilt native binary via a per-platform
# optional dependency at install time, so we install into an isolated --prefix
# and copy the whole tree (binary + relative bin symlink) rather than cherry-
# picking one package dir. Alternative if npm proves unreliable in-image:
# `curl -fsSL https://opencode.ai/install | bash` (self-contained binary).
FROM node:22-slim AS opencode
RUN npm install -g --prefix /opt/opencode opencode-ai

# --- Stage: project-view ---
# Debian Bookworm libfuse 3.14.0-4. Only the daemon, library and license ship.
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS pv-base

FROM pv-base AS pv-tools
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gcc-12 libc6-dev \
    && rm -rf /var/lib/apt/lists/*
FROM pv-tools AS pv-fuse
RUN set -eu; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) triplet=x86_64-linux-gnu; dev=8b4139fd506198f26bbbdad7ec304bc23ccb577decfff4e16a83a69b449c1c89; runtime=bf535cec5e965823fd03199b4029f9e9f3952111eb12824b5d2b96c8cca1a918 ;; \
      arm64) triplet=aarch64-linux-gnu; dev=12468132c14175236b5a26b4916403635697fbea1393f0fcc31bf32009d5c568; runtime=6928a77e354bf66ddae04f070c5e5bd6f3d177b9189fc91d0b15e35500dd1dba ;; \
      *) exit 1 ;; \
    esac; \
    for package in libfuse3-dev libfuse3-3; do \
      case "$package" in libfuse3-dev) digest="$dev" ;; *) digest="$runtime" ;; esac; \
      curl -fsSL --proto '=https' --proto-redir '=https' --max-time 60 \
        "https://deb.debian.org/debian/pool/main/f/fuse3/${package}_3.14.0-4_${arch}.deb" -o "/tmp/$package.deb"; \
      printf '%s  %s\n' "$digest" "/tmp/$package.deb" | sha256sum -c -; \
      dpkg-deb -x "/tmp/$package.deb" /tmp/fuse; \
    done; \
    mkdir /out; \
    install -m 0644 "/tmp/fuse/lib/$triplet/libfuse3.so.3.14.0" /out/libfuse3.so.3; \
    install -m 0644 /tmp/fuse/usr/share/doc/libfuse3-3/copyright /out/libfuse3.copyright

FROM pv-fuse AS project-view
COPY container/project-view.c container/project-view-policy.h /tmp/
RUN gcc-12 -Wall -Wextra -Werror -O2 -I /tmp/fuse/usr/include/fuse3 /tmp/project-view.c \
      /out/libfuse3.so.3 -Wl,-rpath,/usr/local/lib/woltspace-project-view -o /out/project-view

# --- Stage: main ---
FROM node:22-slim

COPY --from=project-view /out/ /usr/local/lib/woltspace-project-view/

# System deps
RUN apt-get update && apt-get install -y \
    curl \
    git \
    gosu \
    openssh-client \
    sudo \
    tini \
    tmux \
    python3 \
    make \
    g++ \
    procps \
    jq \
    less \
    unzip \
    vim-tiny \
    && curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg | dd of=/usr/share/keyrings/githubcli-archive-keyring.gpg \
    && chmod go+r /usr/share/keyrings/githubcli-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list \
    && apt-get update && apt-get install -y gh \
    && rm -rf /var/lib/apt/lists/*

# Allow node user to install packages at runtime. WOLTSPACE_NODE_SUDO=false
# leaves node no way back to root: no sudoers rule and no sudo binary (sudo
# refuses its own removal without SUDO_FORCE_REMOVE). Boot is unaffected: the
# root phase runs before gosu, not through sudo.
ARG WOLTSPACE_NODE_SUDO=true
LABEL woltspace.node_sudo="${WOLTSPACE_NODE_SUDO:-true}"
RUN case "$WOLTSPACE_NODE_SUDO" in \
      ""|true) echo "node ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/node \
               && chmod 0440 /etc/sudoers.d/node ;; \
      false) SUDO_FORCE_REMOVE=yes apt-get purge -y sudo && rm -rf /etc/sudoers.d ;; \
      *) echo "WOLTSPACE_NODE_SUDO must be true or false" >&2; exit 1 ;; \
    esac

# Admin-owned dummy opt-in configuration; never stored in the lodge or inherited environment.
RUN mkdir -p /etc/woltspace && printf 'dummy\n' > /etc/woltspace/broker-dummy
ENV WOLTSPACE_FEATURE_ISOLATION=false

# Install uv (fast Python package manager)
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh

# Install cloudflared
RUN curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$(dpkg --print-architecture) -o /usr/local/bin/cloudflared \
    && chmod +x /usr/local/bin/cloudflared

# Install bun (for worktui — the tui itself now comes from npm)
RUN curl -fsSL https://bun.sh/install | bash && mv /root/.bun/bin/bun /usr/local/bin/bun

# Create workspace + ssh dirs
RUN mkdir -p /workspace/wolts /home/node/.ssh \
    && chmod 700 /home/node/.ssh

# Keep the existing launch path while storing the verified binary under root ownership.
COPY --from=claude /opt/claude/ /opt/claude/
RUN mkdir -p /home/node/.local/bin && ln -s /opt/claude/claude /home/node/.local/bin/claude
ENV PATH="/home/node/.local/bin:${PATH}" \
    DISABLE_AUTOUPDATER=1

# Copy the Codex CLI (npm global package + bin symlink)
COPY --from=codex /usr/local/lib/node_modules/@openai/codex /usr/local/lib/node_modules/@openai/codex
RUN ln -s ../lib/node_modules/@openai/codex/bin/codex.js /usr/local/bin/codex
# Default CODEX_HOME is the shared seed in the mount — durable across
# rebuilds, and where `codex login` lands. wcodex overrides this per-wolt
# at session launch. (Dir is created at boot; mount shadows build-time mkdir.)
ENV CODEX_HOME=/workspace/wolts/.codex

# Copy the opencode install (native binary + relative bin symlink) as one tree.
COPY --from=opencode /opt/opencode /opt/opencode
ENV PATH="/opt/opencode/bin:${PATH}"
# No global XDG/data ENV: wopencode sets HOME + XDG_DATA_HOME/XDG_CONFIG_HOME
# per-wolt at launch. The shared auth seed lives at
# /workspace/wolts/.local/share/opencode/auth.json (in the mount, durable across
# rebuilds; created by `opencode auth login` or copied in). wopencode self-heals
# a per-wolt copy from it, mirroring the codex/claude seed pattern.

# Install worktui (worktree + Claude session manager)
RUN git clone https://github.com/jerpint/worktui.git /home/node/worktui \
    && cd /home/node/worktui && bun install
ENV WORKTUI_DIR="/workspace/wolts/.worktui"

# --- The woltspace runtime, from the registries ---
ARG WOLTSPACE_PYPI_VERSION=0.6.0
# Both pins match this checkout's release (scripts/verify-packages.py). The two
# artifacts are versioned independently. Pass a version to build another one.
ARG WOLTSPACE_TUI_VERSION=0.6.0
# --build-arg USE_LOCAL=true installs a wheel built from the build context
# instead of PyPI (and the context's tui/ instead of npm). Same install shape,
# same code path — only the source of the artifact differs.
ARG USE_LOCAL=false
# Changing CACHE_BUST invalidates the install layer (and everything after it)
# but keeps the heavy layers above (node, claude, apt, uv, cloudflared) cached.
ARG CACHE_BUST=
# A path inside the build context. When set, that file becomes Claude Code's
# managed settings, root-owned 0644: they outrank every user and project
# settings file, and node cannot edit them. Unset: no managed settings.
ARG WOLTSPACE_CLAUDE_MANAGED_SETTINGS=

# uv's tool store lives somewhere predictable and node-owned, and the console
# scripts land straight on PATH.
# UV_NO_CACHE: an installed-once image has nothing to reinstall, and the wheel
# cache would otherwise be a second copy of every dependency in the layer.
ENV UV_TOOL_DIR=/opt/woltspace/tools \
    UV_TOOL_BIN_DIR=/usr/local/bin \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1

# woltspace runs on a uv-managed CPython, not Debian's python3: 3.11.2 lacks
# tarfile's filter= (3.11.4+), so `woltspace restore` crashed in a container
# lodge. Debian's python3 stays for whatever calls it directly. The install dir
# is a stage ARG, so every RUN below sees it but the running container does
# not: a session's own uv keeps its default dirs. The managed Python is
# root-owned and only root writes it (uv's lock file comes 0666); the build
# proves that, and that node can run it.
ARG WOLTSPACE_PYTHON_VERSION=3.13
ARG UV_PYTHON_INSTALL_DIR=/opt/woltspace/python
RUN set -eux; \
    uv python install --no-bin "$WOLTSPACE_PYTHON_VERSION"; \
    chmod -R go-w "$UV_PYTHON_INSTALL_DIR"; \
    test -z "$(find "$UV_PYTHON_INSTALL_DIR" ! -type l \( ! -user root -o -perm /022 \))"; \
    gosu node "$(uv python find --managed-python --no-python-downloads "$WOLTSPACE_PYTHON_VERSION")" \
      -c 'import tarfile; tarfile.data_filter'

# Boot is a long-lived python process writing to docker's pipe, which is not a
# tty: block buffering would hold "scaffolded new wolt", "setup complete" and
# the tunnel URL until the container exits. Set for every python in the image,
# the entrypoint and its children alike.
ENV PYTHONUNBUFFERED=1

# Local source (only read when USE_LOCAL=true). Last COPY in the file so the
# layers above stay cached.
COPY . /tmp/local-src/

# Claude refuses to start on an unparseable managed settings file, so a bad one
# fails the build here rather than every session later.
RUN if [ -n "$WOLTSPACE_CLAUDE_MANAGED_SETTINGS" ]; then \
      f="/tmp/local-src/$WOLTSPACE_CLAUDE_MANAGED_SETTINGS"; \
      python3 -m json.tool "$f" > /dev/null \
      && install -D -o root -g root -m 0644 "$f" /etc/claude-code/managed-settings.json; \
    fi

# One RUN, on purpose. The wheel's bundle is the install root — `server/`,
# `container/lib`, `container/bin`, skills and templates all live inside it —
# and its path carries the interpreter's version, so it is resolved here through
# the CLI's own answer and pinned behind the stable /workspace/woltspace name
# that every skill, wolt CLAUDE.md and bin script in the colony already knows.
# Splitting that off into its own layer (or adding a `chown -R`) copies the
# whole venv a second time: a quarter of a gigabyte for a symlink.
#
# The local path packs the tui tarball first: `npm install -g <dir>` only links
# the directory, and this build deletes it.
RUN set -eux; \
    if [ "$USE_LOCAL" = "true" ]; then \
      echo "installing woltspace from the local tree"; \
      uv tool install --managed-python --no-python-downloads --python "$WOLTSPACE_PYTHON_VERSION" "/tmp/local-src"; \
      (cd /tmp/local-src/tui && npm pack --pack-destination /tmp); \
      npm install -g /tmp/woltspace-tui-*.tgz; \
      rm -f /tmp/woltspace-tui-*.tgz; \
    else \
      echo "installing woltspace==${WOLTSPACE_PYPI_VERSION} + @woltspace/tui@${WOLTSPACE_TUI_VERSION}"; \
      uv tool install --managed-python --no-python-downloads --python "$WOLTSPACE_PYTHON_VERSION" "woltspace==${WOLTSPACE_PYPI_VERSION}"; \
      npm install -g "@woltspace/tui@${WOLTSPACE_TUI_VERSION}"; \
    fi; \
    npm cache clean --force; \
    rm -rf /tmp/local-src /root/.npm; \
    BUNDLE="$(/usr/local/bin/woltspace paths --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["install_root"])')"; \
    test -d "$BUNDLE/container/lib"; \
    ln -s "$BUNDLE" /workspace/woltspace; \
    install -m 0755 "$BUNDLE/container/config/woltspace-python" /usr/local/bin/woltspace-python; \
    chmod +x "$BUNDLE"/container/bin/*; \
    if [ -f "$BUNDLE/container/telegram-notice" ]; then \
      install -o root -g root -m 0755 "$BUNDLE/container/telegram-notice" /usr/bin/telegram-notice; fi; \
    if [ -f "$BUNDLE/container/wolt-folder" ]; then \
      install -o root -g root -m 0755 "$BUNDLE/container/wolt-folder" /usr/bin/wolt-folder; fi; \
    /usr/local/bin/woltspace --version | awk '{print $2}' > "$BUNDLE/.version"; \
    gosu node /usr/local/bin/woltspace --version; \
    ln -sf /workspace/woltspace/container/config/tmux.conf /etc/tmux.conf

# container/bin ahead of the installed console scripts, exactly as before: inside
# the container `woltspace` is the thin HTTP client (session list/send/spawn) and
# the packaged CLI is reached by absolute path from the entrypoint. ENV covers
# processes that inherit it; a login shell (`bash -lc`, which is how codex runs
# model commands) rebuilds PATH from /etc/profile, hence profile.d as well.
ENV PATH="/workspace/woltspace/container/bin:${PATH}"
RUN echo 'export PATH="/workspace/woltspace/container/bin:$PATH"' > /etc/profile.d/woltspace-path.sh

WORKDIR /workspace

EXPOSE 7777

# Boot is a subcommand of the installed CLI — the wheel ships no bash. The
# command runs twice: once as root (uid/gid fixup) and once as node, which it
# re-execs itself as through gosu.
# tini is PID 1 and collects orphaned processes; it passes stop signals on.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/woltspace", "container-entrypoint"]
