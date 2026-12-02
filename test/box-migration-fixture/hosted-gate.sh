#!/usr/bin/env bash
# Exercise the old-image control, or the full stopped Box round trip.
set -Eeuo pipefail
phase=box-preflight
line=0
report_failure() {
    printf '::error::broker-smoke phase=%s line=%d\n' "$phase" "$1" >&2
}
trap 'line=$LINENO' ERR
if [[ ${GITHUB_ACTIONS:-} != true || $(id -un) != runner || $# -lt 2 || $# -gt 3 ]]; then
    report_failure "$LINENO"
    exit 1
fi
scenario=${3:-control}
if [[ $(git rev-parse HEAD) != "$1" || $2 != /* || ! -d $2 ]] ||
    [[ $scenario != control && $scenario != combined ]]; then
    report_failure "$LINENO"
    exit 1
fi
helper=test/box-migration-fixture
stock=/usr/local/lib/woltspace-stock-fixture
run() { sudo -n env -i PATH=/usr/bin:/bin LANG=C.UTF-8 "$@"; }

phase=box-build-scratch
if ! build=$(mktemp -d "$2/box-image.XXXXXXXX"); then
    report_failure "$LINENO"
    exit 1
fi
fixture= name= container= protected_name= oauth_name= export_name= base_tag= protected_tag= view_tag=
phase=box-build-old
cleanup() {
    local result=$? target cleanup_line=0
    trap - ERR
    if (( result )); then
        report_failure "$((line ? line : LINENO))"
    fi
    phase=box-cleanup
    line=0
    for target in "$container" "$protected_name" "$oauth_name" "$export_name"; do
        if [[ -n $target ]] && run docker container inspect "$target" >/dev/null 2>&1; then
            run docker rm -f "$target" >/dev/null || cleanup_line=$LINENO
        fi
    done
    if [[ -n $name ]] && run docker container inspect "$name" >/dev/null 2>&1; then
        run docker rm -f "$name" >/dev/null || cleanup_line=$LINENO
    fi
    for target in "$protected_tag" "$base_tag" "$view_tag"; do
        if [[ -n $target ]] && run docker image inspect "$target" >/dev/null 2>&1; then
            run docker image rm "$target" >/dev/null || cleanup_line=$LINENO
        fi
    done
    if [[ -n $fixture ]]; then
        run rm -rf -- "$fixture" || cleanup_line=$LINENO
    fi
    rm -rf -- "$build" || cleanup_line=$LINENO
    if (( cleanup_line )); then
        report_failure "$cleanup_line"
        result=1
    fi
    exit "$result"
}
trap cleanup EXIT
bash "$helper/build-old.sh" "$build"
image=$(<"$build/old-image.id")
fixture=$(run mktemp -d /var/lib/box-migration-fixture.XXXXXXXX)
name=box-migration-$(basename "$fixture" | tr '[:upper:]' '[:lower:]' | cut -d. -f2)
phase=box-predecessor-data
custody=$fixture/custody
original=$fixture/predecessor
run install -d -m 0700 "$custody"
# Conversion restores as the enrolled node user (uid/gid 1000) through /retained;
# the host step grants group search only, so node reaches the two binds without listing or writing.
run install -d -m 0700 -o 0 -g 0 "$original"
run python3 -IB "$helper/retained-parent.py" "$original" 1000
run install -d -m 0775 -o 1000 -g 1000 "$original/wolts"
run install -d -m 0700 -o 1000 -g 1000 "$original/claude"
printf 'synthetic wolts bind\n' | run install -o 1000 -g 1000 -m 0644 /dev/stdin "$original/wolts/fixture.txt"
printf 'synthetic Claude bind\n' | run install -o 1000 -g 1000 -m 0644 /dev/stdin "$original/claude/fixture.txt"

record() {
    run python3 -IB - "$1" "$2" "$3" "$name" "$image" <<'PY'
import json
import os
import sys
from pathlib import Path

target, state, storage, name, image = sys.argv[1:]
row = dict(state=state, name=name, image=image)
for kind in ("wolts", "claude"):
    path = Path(storage) / kind
    info = path.stat()
    row.update({kind: str(path), kind + "_anchor": [info.st_dev, info.st_ino]})
with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
    json.dump(row, stream)
PY
}

current=$custody/current.json
health() {
    local deadline=$((SECONDS + 45))
    until run docker exec --user 1000:1000 "$1" curl --noproxy '*' -fsS --max-time 2 \
        http://127.0.0.1:7777/health >/dev/null 2>&1; do
        [[ $SECONDS -lt $deadline && $(run docker inspect --format '{{.State.Running}}' "$1") == true ]]
        sleep 1
    done
}

# Old-image readbacks run the driver and generator from a stdin payload: the old image ships
# neither, and nothing beyond the successor binds is mounted. The entry point is an argument.
payload() {
    run python3 -IB -c 'import json, sys
print(json.dumps({"driver": open(sys.argv[1]).read(), "generator": open(sys.argv[2]).read(),
                  "expected": json.loads(sys.argv[3])}))' "$helper/driver.py" "$helper/generate_lodge.py" "$1"
}
bootstrap='import json, sys, types
payload = json.load(sys.stdin)
generator = types.ModuleType("generate_lodge")
exec(compile(payload["generator"], "generate_lodge.py", "exec"), generator.__dict__)
sys.modules["generate_lodge"] = generator
driver = types.ModuleType("box_driver")
exec(compile(payload["driver"], "driver.py", "exec"), driver.__dict__)
getattr(driver, sys.argv[1])(payload["expected"])'

launch() {
    container=$(run python3 -IB "$helper/old-launch.py" "$current")
    [[ $container =~ ^[0-9a-f]{64}$ ]]
    [[ $(run docker inspect --format '{{.Image}} {{.HostConfig.NetworkMode}}' "$container") == "$image none" ]]
    [[ $(run docker inspect --format '{{range .Mounts}}{{if eq .Destination "/workspace/wolts"}}{{.Type}}:{{.Source}}{{end}}{{end}}' "$container") == "bind:$1/wolts" ]]
    [[ $(run docker inspect --format '{{range .Mounts}}{{if eq .Destination "/home/node/.claude"}}{{.Type}}:{{.Source}}{{end}}{{end}}' "$container") == "bind:$1/claude" ]]
    health "$container"
    [[ $(run docker exec --user node "$container" cat /workspace/wolts/fixture.txt) == 'synthetic wolts bind' ]]
    if [[ $scenario == control ]]; then
        [[ $(run docker exec --user node "$container" cat /home/node/.claude/fixture.txt) == 'synthetic Claude bind' ]]
    else
        [[ $(run docker exec --user node "$container" cat /home/node/.claude/fixture.txt) == 'unbound Claude data' ]]
    fi
}
stop() {
    run docker stop --time 10 "$container" >/dev/null
    run docker rm "$container" >/dev/null
    container=
}

if [[ $scenario == combined ]]; then
    phase=box-image-tags
    for tag in "$name-base:fixture" "$name-protected:fixture" "$name-view:fixture"; do
        if run docker image inspect "$tag" >/dev/null 2>&1; then exit 1; fi
    done
    base_tag=$name-base:fixture
    protected_tag=$name-protected:fixture
    view_tag=$name-view:fixture
    for stage in pv-base pv-tools pv-fuse project-view; do
        case $stage in
            pv-base) phase=bpv-base ;;
            pv-tools) phase=bpv-tools ;;
            pv-fuse) phase=bpv-fuse ;;
            project-view) phase=bpv-cc ;;
        esac
        git archive --format=tar HEAD | run docker build --platform linux/amd64 --file container/Dockerfile \
            --target "$stage" --tag "$view_tag" -
    done
    phase=box-build-base
    git archive --format=tar HEAD | run docker build --platform linux/amd64 --file container/Dockerfile \
        --build-arg USE_LOCAL=true --build-arg WOLTSPACE_NODE_SUDO=false --tag "$base_tag" -
    phase=box-build-protected
    git archive --format=tar HEAD | run docker build --platform linux/amd64 --file "$helper/Dockerfile" \
        --build-arg "BASE_IMAGE=$base_tag" --tag "$protected_tag" --iidfile "$build/protected.id" -
    phase=box-image-identity
    protected_image=$(run cat "$build/protected.id")
    [[ $protected_image =~ ^sha256:[0-9a-f]{64}$ ]]
    phase=box-seed-engines
    run docker run --rm --network none --user 1000:1000 \
        --entrypoint /usr/local/bin/woltspace-python \
        --mount "type=bind,src=$original/wolts,dst=/workspace/wolts" \
        --mount "type=bind,src=$original/claude,dst=/home/node/.claude" \
        "$protected_image" -IB "$stock/driver.py" seed
fi

phase=box-old-start
record "$current" ordinary "$original"
launch "$original"
phase=box-old-stop
stop
if [[ $scenario == combined ]]; then
    phase=box-stage-root
    stage=$fixture/rootfs
    run install -d -m 0700 "$stage" "$fixture/authority"
    phase=box-export-create
    export_name=$name-export
    run docker create --network none --name "$export_name" "$protected_image" >/dev/null
    phase=box-export-unpack
    run docker export "$export_name" | run tar --numeric-owner --same-owner --same-permissions -xf - -C "$stage"
    # Chrooted service and node processes need search access through /.
    # The outer fixture directory keeps the exported root private on the host.
    run chmod 0755 "$stage"
    run docker rm "$export_name" >/dev/null
    export_name=
    # Both copies live on the rootfs mount. The original bind pair remains
    # available to stopped conversion separately at /retained.
    phase=box-copy-wolts
    run rmdir "$stage/workspace/wolts"
    run cp -a "$original/wolts" "$stage/workspace/wolts"
    # Native archive leases require a 0700 catalog. The retained bind stays 0775.
    run chmod 0700 "$stage/workspace/wolts"
    phase=box-copy-claude
    claude_bind=$stage/home/node/.claude
    run test ! -L "$stage/home"
    run test ! -L "$stage/home/node"
    run test ! -L "$claude_bind"
    if run test -e "$claude_bind"; then
        run test -d "$claude_bind"
        run test ! -e "$fixture/claude-exported"
        run test ! -L "$fixture/claude-exported"
        run mv -T -- "$claude_bind" "$fixture/claude-exported"
    fi
    run cp -aT -- "$original/claude" "$claude_bind"
    run cmp -- "$original/claude/fixture.txt" "$claude_bind/fixture.txt"

    protected_name=$name-protected
    host() { run python3 -IB "$helper/host-transition.py" "$1" "$fixture" "$protected_image" "$protected_name"; }
    phase=box-offline-migrate
    host migrate
    phase=box-old-refusal
    if run python3 -IB "$helper/old-launch.py" "$current"; then exit 1; fi
    [[ -z $(run docker ps -aq --filter "name=^/$name$") ]]

    phase=box-telegram-config
    telegram_env=$stage/workspace/wolts/.env
    run sh -ec 'set -C; umask 077; cat > "$1"; chown 1000:1000 "$1"' sh "$telegram_env" <<'EOF'
ENABLE_TELEGRAM_BOT=true
TELEGRAM_ALLOWED_USERS=42
TELEGRAM_BOT_TOKEN=fixture-only
EOF
    phase=box-protected-start
    host protected >/dev/null
    [[ $(run docker inspect --format '{{.Image}} {{.HostConfig.NetworkMode}}' "$protected_name") == "$protected_image none" ]]
    [[ $(run docker inspect --format '{{range .Mounts}}{{if eq .Destination "/home/node/.claude"}}{{.Type}}:{{.Source}}{{end}}{{end}}' "$protected_name") == "bind:$claude_bind" ]]
    phase=box-protected-health
    health "$protected_name"
    # Both protected stock turns edit the project.
    # alpha, then the generated lodge's two chosen wolts (fixed seed 20261130, 12 wolts).
    for engine in codex claude gen-codex gen-claude gen-claude-again; do
        case "$engine" in
            codex) phase=box-resume-codex ;;
            claude) phase=box-resume-claude ;;
            gen-codex) phase=box-resume-gen-codex ;;
            gen-claude) phase=box-resume-gen-claude ;;
            gen-claude-again) phase=box-resume-claude-again ;;
        esac
        if ! run docker exec --user 1000:1000 \
            --env WOLTSPACE_FEATURE_ISOLATION=true --env WOLTSPACE_PROTECTED_NATIVE=1 \
            --env WOLTSPACE_PROTECTED_BOX=1 --env WOLTSPACE_WOLTS_DIR=/workspace/wolts \
            --env WOLTSPACE_NATIVE_LOGICAL_PREFIX=/workspace/wolts \
            "$protected_name" /usr/local/bin/woltspace-python -IB "$stock/driver.py" "$engine"; then
            if [[ $engine == gen-claude* ]]; then
                run docker exec --user 0:0 "$protected_name" \
                    /usr/local/bin/woltspace-python -IB "$stock/driver.py" "report-$engine-turn"
            elif [[ $engine != gen-* ]]; then
                run docker exec --user 0:0 "$protected_name" \
                    /usr/local/bin/woltspace-python -IB "$stock/driver.py" "report-$engine-phase"
            fi
            false
        fi
        if [[ $engine == gen-claude* ]]; then
            run docker exec --user 0:0 "$protected_name" \
                /usr/local/bin/woltspace-python -IB "$stock/driver.py" report-claude-exec
        fi
    done
    phase=box-claude-exec-probe
    run docker exec --user 0:0 "$protected_name" \
        /usr/local/bin/woltspace-python -IB "$stock/driver.py" file-only-exec-probe
    phase=box-claude-edit
    run docker exec --user 0:0 "$protected_name" \
        /usr/local/bin/woltspace-python -IB "$stock/driver.py" check-claude-edit
    phase=box-enrolled-telegram
    for probe in native-uncertain native-revoked; do
        run docker exec --user 0:0 "$protected_name" \
            /usr/local/bin/woltspace-python -IB /opt/fixture/worker.py "$probe"
    done
    [[ $(run docker exec --user 0:0 "$protected_name" cat /fixture/accepts) == accepted ]]
    printf '%s\n' 'PASS enrolled Telegram fixed sender, refused grants and no repeated send'
    phase=box-protected-stop
    run docker stop --time 30 "$protected_name" >/dev/null
    [[ $(run docker inspect --format '{{.State.ExitCode}}' "$protected_name") == 0 ]]
    run docker rm "$protected_name" >/dev/null
    run unlink "$telegram_env"
    phase=box-convert-transition
    expected=$(host finish)
    phase=box-convert-readback
    successor=$(run python3 -IB -c 'import json, sys; print(json.load(open(sys.argv[1]))["wolts"])' "$current")
    phase=box-pregen-readback
    # The generated oracle reads exactly what undo wrote, before the old image boots: the old
    # image's woltspace-python, uid 1000, no network, only the two successor binds, read-only.
    payload "$expected" | run docker run --rm -i --network none --user 1000:1000 \
        --entrypoint /usr/local/bin/woltspace-python \
        --mount "type=bind,src=${successor},dst=/workspace/wolts,readonly" \
        --mount "type=bind,src=${successor%/wolts}/claude,dst=/home/node/.claude,readonly" \
        "$image" -IB -c "$bootstrap" readback_before_boot
    phase=box-successor-start
    # The public gate independently validates both pinned successor binds.
    launch "${successor%/wolts}"
    phase=box-successor-readback
    payload "$expected" | run docker exec -i --user 1000:1000 "$container" \
        /usr/local/bin/woltspace-python -IB -c "$bootstrap" readback
    phase=box-successor-stop
    stop
    phase=box-claude-oauth
    if run docker container inspect "$name-oauth" >/dev/null 2>&1; then exit 1; fi
    oauth_name=$name-oauth
    run docker run --rm --network none --name "$oauth_name" --device /dev/fuse:/dev/fuse:rw --cap-add SYS_ADMIN --cap-add NET_ADMIN \
        --security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt no-new-privileges \
        --entrypoint /usr/local/bin/woltspace-python "$protected_image" -IB /opt/fixture/claude-oauth-probe.py
    oauth_name=
    printf '%s\n' 'PASS protected Codex and Claude resume, worker edit, interrupted stopped conversion, and old-image successor readback'
    printf '%s\n' 'PASS generated lodge seed 20261130 with 12 wolts, checked before boot and against the exact boot delta after: two own-tool edits; bytes, links and modes kept with no tolerance; protected engine edit held in the quarantine'
    exit 0
fi

phase=box-gate-control
run python3 -IB "$helper/stage-volumes.py" "$custody" "$original" protected >/dev/null
record "$custody/protected.json" protected "$custody/protected"
run python3 -IB "$helper/old-launch.py" switch "$current" "$custody/protected.json"
if run python3 -IB "$helper/old-launch.py" "$current"; then
    exit 1
fi
[[ -z $(run docker ps -aq --filter "name=^/$name$") ]]
run python3 -IB "$helper/stage-volumes.py" "$custody" "$original" ordinary-successor >/dev/null
record "$custody/successor.json" ordinary "$custody/ordinary-successor"
run python3 -IB "$helper/old-launch.py" switch "$current" "$custody/successor.json"
launch "$custody/ordinary-successor"
stop
printf '%s\n' 'PASS old image closed during the protected gate; both successor binds readable after restart'
