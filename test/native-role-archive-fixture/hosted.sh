#!/usr/bin/env bash
# Supply a disposable image containing this exact installed Python package and age.
set -Eeuo pipefail
umask 077
: "${NATIVE_ARCHIVE_IMAGE:?exact image containing this candidate and age required}"
root=$(mktemp -d)
prefix=native-role-archive-${root##*.}
pair=$prefix-pair
identity=$prefix-identity
cleanup() {
    local rc=$?
    trap - EXIT
    docker volume rm "$identity" "$pair" >/dev/null 2>&1 || rc=1
    rmdir "$root" || rc=1
    exit "$rc"
}
trap cleanup EXIT
docker volume create "$pair" >/dev/null
docker volume create "$identity" >/dev/null
fixture=$(realpath "$(dirname "$0")/proof.py")
run() {
    local mode=$1 access=$2
    docker run --rm --network none --user 0:0 --entrypoint python3 \
        -v "$fixture:/proof.py:ro" -v "$pair:/transport:$access" -v "$identity:/identity:$access" \
        "$NATIVE_ARCHIVE_IMAGE" -I /proof.py "$mode"
}
run source rw
run destination ro
