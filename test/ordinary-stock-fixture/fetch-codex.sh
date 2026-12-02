#!/usr/bin/env bash
set -euo pipefail
archive=$1
destination=$2
curl -fsS --max-time 120 --proto '=https' \
    https://registry.npmjs.org/@openai/codex/-/codex-0.172.0-linux-x64.tgz -o "$archive"
for name in codex codex-code-mode-host; do
    tar -xOzf "$archive" "package/vendor/x86_64-unknown-linux-musl/bin/$name" >"$destination/$name"
    chmod 0555 "$destination/$name"
done
(cd "$destination" && sha256sum -c <<'HASHES'
ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d  codex
1800682c85429ff546b23a1aa96b5c1405fe74ac6743690d89d6dc5cfaf3b4f1  codex-code-mode-host
HASHES
)
