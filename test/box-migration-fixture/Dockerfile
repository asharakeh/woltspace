# The host harness supplies a unique tag for the exact local candidate image.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

USER root
RUN install -d -o root -g root -m 0755 /usr/local/share/woltspace \
    && printf 'protected-box-v1\n' > /usr/local/share/woltspace/protected-box \
    && chmod 0600 /usr/local/share/woltspace/protected-box \
    && chown root:root /workspace \
    && chmod 0755 /workspace

# The isolated Claude fixture can only load these neutral managed settings.
RUN install -d -o root -g root -m 0755 /usr/local/lib/woltspace-stock-fixture /etc/claude-code \
    && curl -fsS --max-time 180 --proto '=https' \
        https://downloads.claude.ai/claude-code-releases/2.1.332/linux-x64/claude \
        -o /usr/local/lib/woltspace-stock-fixture/claude \
    && printf '%s  %s\n' a2df1f41bb00250992926420d0063f89b127cb81abdd284dbefb80c50ff1d026 /usr/local/lib/woltspace-stock-fixture/claude | sha256sum -c - \
    && chmod 0755 /usr/local/lib/woltspace-stock-fixture/claude \
    && rm -f /etc/claude-code/managed-settings.json \
    && printf '{}\n' > /etc/claude-code/managed-settings.json \
    && chmod 0644 /etc/claude-code/managed-settings.json

# Enroll only this image. The old image keeps its original node account.
RUN apt-get update && apt-get install -y --no-install-recommends age bindfs openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1800 fixture-operator \
    && useradd -u 1800 -g 1800 -M -s /bin/bash fixture-operator \
    && /usr/local/bin/woltspace-python -I -c 'from woltspace.native_accounts import prepare; prepare("fixture-operator")' \
    && usermod -l woltspace-node -G '' -s /usr/sbin/nologin node \
    && groupmod -n woltspace-node node \
    && for role in broker:1801 worker:1802 owner-bridge:1803; do \
        name=woltspace-${role%:*}; number=${role#*:}; \
        groupadd -g "$number" "$name" && \
        useradd -u "$number" -g "$number" -M -s /usr/sbin/nologin "$name" || exit 1; \
    done \
    && /usr/local/bin/woltspace-python -I -c 'from woltspace.native_accounts import complete; complete("fixture-operator")' \
    && install -d -m 0700 /etc/woltspace/migration \
    && install -d -o root -g root -m 0755 /etc/woltspace/protected-lodges \
    && install -d -m 0755 /run/woltspace-shared /workspace/shared /retained /successor \
    && printf 'stock-fixture\n' > /etc/woltspace/stock-fixture

COPY --chmod=0644 test/ordinary-stock-fixture/fetch-codex.sh /opt/fixture/
RUN bash /opt/fixture/fetch-codex.sh /tmp/box-codex.tgz /usr/local/lib/woltspace-stock-fixture \
    && unlink /tmp/box-codex.tgz
# git archive (tar.umask 0002) ships 0664 entries; the protected launch path refuses
# group-writable fixture modules, so pin every copied fixture file's mode.
COPY --chmod=0644 test/ordinary-stock-fixture/fence.py test/ordinary-stock-fixture/lane.py test/ordinary-stock-fixture/worker.py test/ordinary-stock-fixture/claude_endpoint.py /usr/local/lib/woltspace-stock-fixture/
COPY --chmod=0644 test/native-service-fixture/home-migration-vm.py test/box-migration-fixture/driver.py test/box-migration-fixture/generate_lodge.py /usr/local/lib/woltspace-stock-fixture/
RUN printf 'gen-claude\n' > /usr/local/lib/woltspace-stock-fixture/claude-file-only
RUN cat <<'PY' >> /usr/local/lib/woltspace-stock-fixture/worker.py

BOX_STARTUP_DIAGNOSTICS = True
COMMANDS["resume"] = (
    'case "$(pwd -P)" in /workspace/wolts/alpha/project|/workspace/wolts/gen-codex/project) ;; '
    '*) echo fail-cwd; exit 41;; esac; '
    "rm -- remove-me && test ! -e remove-me || { echo fail-delete; exit 42; }; "
    "printf 'protected edit\\n' > continued || { echo fail-write; exit 43; }; "
    "test \"$(cat continued)\" = 'protected edit' || { echo fail-readback; exit 44; }; "
    "printf 'box-edit-ok\\n'"
)
COMMAND_MARKERS["resume"] = "box-edit-ok"
COMMAND_DIAGNOSTICS["resume"] = {
    "fail-cwd": "cwd", "fail-delete": "delete", "fail-write": "write", "fail-readback": "readback",
}
PY
COPY --chmod=0555 test/box-migration-fixture/offline.sh /usr/local/lib/woltspace-stock-fixture/offline

# Use the shipping connector send handler with a file-backed Telegram stand-in.
COPY --chmod=0644 test/telegram-broker-fixture/telegram.py test/telegram-broker-fixture/worker.py /opt/fixture/
RUN set -eu; connector=/workspace/woltspace/container/connectors/telegram; \
    mv "$connector/telegram_connector.py" "$connector/telegram_real.py"; \
    install -m 0644 /opt/fixture/telegram.py "$connector/telegram_connector.py"; \
    install -d -m 0700 -o 1000 -g 1000 /fixture; \
    touch /fixture/ambiguous

COPY --chmod=0644 test/box-migration-fixture/claude-oauth-probe.py /opt/fixture/
