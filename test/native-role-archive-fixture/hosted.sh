#!/usr/bin/env bash
# Same hosted VM, two fresh containers and independent numeric enrollments.
set -Eeuo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && $(id -un) == runner ]] || exit 1
phase=setup
line=0
root=
pair_owned=0
identity_owned=0
image_owned=0
exec 3>&1 >/dev/null 2>&1
trap 'line=$LINENO' ERR
cleanup() {
    local rc=$? failed=0
    trap - EXIT
    if (( pair_owned )); then docker volume rm "$pair" || failed=1; fi
    if (( identity_owned )); then docker volume rm "$identity" || failed=1; fi
    if (( image_owned )); then docker image rm "$image" || failed=1; fi
    if [[ -n "$root" ]]; then rmdir "$root" || failed=1; fi
    if (( rc )); then printf '::error::broker-smoke phase=archive-%s line=%d\n' "$phase" "$line" >&3; fi
    if (( failed )); then printf '::error::broker-smoke phase=archive-cleanup line=%d\n' "$LINENO" >&3; rc=1; fi
    exit "$rc"
}
trap cleanup EXIT
root=$(mktemp -d)
prefix=native-role-archive-${root##*.}
prefix=${prefix,,}
pair=$prefix-pair
identity=$prefix-identity
image=$prefix:fixture
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
git -C "$repo" diff --quiet HEAD --
commit=$(git -C "$repo" rev-parse HEAD)
for volume in "$pair" "$identity"; do
    if docker volume inspect "$volume"; then false; fi
done
if docker image inspect "$image"; then false; fi

phase=image
image_owned=1
git -C "$repo" archive "$commit" | docker build --platform linux/amd64 \
    --file test/native-role-archive-fixture/Dockerfile --tag "$image" -
image_id=$(docker image inspect --format '{{.Id}}' "$image")
phase=volumes
docker volume create "$pair"
pair_owned=1
docker volume create "$identity"
identity_owned=1

run() {
    local mode=$1 access=$2
    docker run --rm --network none --user 0:0 --entrypoint python3 \
        -v "$pair:/transport:$access" -v "$identity:/identity:$access" \
        "$image_id" -I /proof.py "$mode"
}
phase=source
run source rw
printf 'native-role-archive phase=source PASS\n' >&3
phase=destination
run destination ro
printf 'native-role-archive phase=destination PASS\n' >&3
