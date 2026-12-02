#!/usr/bin/env bash
# Build the synthetic predecessor from the exact box source revision.
set -euo pipefail

old_source=0b4d8f091332e8006795c3e019a0e3d7868ea065
if [[ ${GITHUB_ACTIONS:-} != true || $(id -un) != runner || $# != 1 ]]; then
    printf '%s\n' 'Disposable hosted build required.' >&2
    exit 1
fi
custody=$1
[[ $custody = /* && -d $custody && ! -L $custody && ! -e $custody/old-image.id ]]
[[ $(git rev-parse --verify "$old_source^{commit}") == "$old_source" ]]
git archive --format=tar "$old_source" | docker build --platform linux/amd64 \
    --file container/Dockerfile --build-arg USE_LOCAL=true \
    --label "org.opencontainers.image.revision=$old_source" --iidfile "$custody/old-image.id" -
grep -Eq '^sha256:[0-9a-f]{64}$' "$custody/old-image.id"
