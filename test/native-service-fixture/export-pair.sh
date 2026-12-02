#!/usr/bin/env bash
# Produce a synthetic archive for another hosted job without including an identity file.
set -Eeuo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && $(id -un) == runner && $# == 2 ]] || exit 1
output=$1
seed=$2
[[ $output = /* && ! -e $output && ! -L $output ]] || exit 1
[[ $(git rev-parse HEAD) == "${seed#*:}" ]] || exit 1

scratch=$(mktemp -d)
image=native-service-pair-${scratch##*.}:fixture
image=${image,,}
image_owned=0
phase=prepare
trap 'printf "::error::native-archive-source phase=%s line=%s\n" "$phase" "$LINENO"' ERR
cleanup() {
    local status=$?
    trap - EXIT
    if (( image_owned )) && docker image inspect "$image" >/dev/null 2>&1; then
        docker image rm "$image" >/dev/null || status=1
    fi
    sudo -n /usr/bin/rm -rf -- "$scratch" || status=1
    exit "$status"
}
trap cleanup EXIT
if docker image inspect "$image" >/dev/null 2>&1; then exit 1; fi
mkdir -m 0700 -- "$output"
sudo -n /usr/bin/install -d -m 0700 "$scratch/pair" "$scratch/identity"
/usr/bin/python3 -IBS test/native-service-fixture/transport.py identity "$seed" |
    sudo -n /usr/bin/install -m 0600 /dev/stdin "$scratch/identity/fixture.age"
phase=build-image
image_owned=1
git archive HEAD | docker build --platform linux/amd64 --file test/native-role-archive-fixture/Dockerfile \
    --tag "$image" - >/dev/null 2>&1
image_id=$(docker image inspect --format '{{.Id}}' "$image")
phase=backup
docker run --rm --network none --user 0:0 --entrypoint python3 \
    --mount "type=bind,source=$scratch/pair,target=/transport" \
    --mount "type=bind,source=$scratch/identity,target=/identity" \
    "$image_id" -I /proof.py source >/dev/null 2>&1
phase=export
for member in woltspace-backup-native-disposable.tar.gz.age protected-native-disposable.tar.gz.age protected.sha256; do
    sudo -n /usr/bin/install -o runner -m 0600 "$scratch/pair/$member" "$output/$member"
done
/usr/bin/python3 -IBS test/native-service-fixture/transport.py boot "$seed" >"$output/source-boot.sha256"
echo 'PASS hosted source generated the encrypted synthetic archive pair'
