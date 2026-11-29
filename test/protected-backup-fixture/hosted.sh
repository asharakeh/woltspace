#!/usr/bin/env bash
# Fork-only proof. Every image, container, volume and age identity here is synthetic.
set -Eeuo pipefail
umask 077
root=$(mktemp -d)
run_id=${root##*.}
prefix=protected-pair-${run_id,,}
base=$prefix:base
image=$prefix:age
phase=setup
line=1
owned=0
volume_names=(proof source-data source-policy source-folders cut-data cut-policy cut-folders
              fresh-data fresh-policy fresh-folders v2-data v2-policy v2-folders workspaces)
exec 3>&1 >/dev/null 2>&1
trap 'line=$LINENO' ERR
cleanup() {
    local status=$? failed=0
    trap - EXIT
    if (( status )); then printf '::error::broker-smoke phase=%s line=%s\n' "$phase" "$line" >&3; fi
    if (( owned )); then
        for container in source peer lease flag-on flag-off interrupted restored; do
            if docker container inspect "$prefix-$container"; then docker rm -f "$prefix-$container" || failed=1; fi
        done
        for volume in "${volume_names[@]}"; do
            if docker volume inspect "$prefix-$volume"; then docker volume rm "$prefix-$volume" || failed=1; fi
        done
        for artifact in "$image" "$base"; do
            if docker image inspect "$artifact"; then docker image rm "$artifact" || failed=1; fi
        done
    fi
    rm -rf -- "$root" || failed=1
    if (( failed )); then printf '::error::broker-smoke phase=cleanup line=%s\n' "$LINENO" >&3; status=1; fi
    exit "$status"
}
trap cleanup EXIT
for name in source peer lease flag-on flag-off interrupted restored; do
    if docker container inspect "$prefix-$name"; then exit 1; fi
done
for name in "${volume_names[@]}"; do
    if docker volume inspect "$prefix-$name"; then exit 1; fi
done
if docker image inspect "$image" || docker image inspect "$base"; then exit 1; fi
owned=1
phase=image
export HOME="$root/home" WOLTSPACE_WOLTS_DIR="$root/wolts" WOLTSPACE_LOCAL=true WOLTSPACE_NODE_SUDO=false
mkdir -p "$HOME" "$WOLTSPACE_WOLTS_DIR"
WOLTSPACE_IMAGE="$base" ./woltspace build --local
mkdir -p "$root/files"  # the credential-free stock engine, for a fresh protected launch in the restored lodge
curl -fsS --max-time 120 --proto '=https' \
    https://registry.npmjs.org/@openai/codex/-/codex-0.172.0-linux-x64.tgz -o "$root/release.tgz"
for file in codex codex-code-mode-host; do
    tar -xOzf "$root/release.tgz" "package/vendor/x86_64-unknown-linux-musl/bin/$file" >"$root/files/$file"
    chmod 0555 "$root/files/$file"
done
(cd "$root/files" && sha256sum -c <<'HASHES'
ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d  codex
1800682c85429ff546b23a1aa96b5c1405fe74ac6743690d89d6dc5cfaf3b4f1  codex-code-mode-host
HASHES
)
cp test/ordinary-stock-fixture/{fence,lane,worker,probe}.py "$root/files/"
chmod 0755 "$root/files"
chmod 0644 "$root/files/probe.py"
printf 'stock-pilot\n' >"$root/stock-fixture"
chmod 0644 "$root/stock-fixture"
cat >"$root/Dockerfile" <<DOCKER
FROM $base
COPY --chown=0:0 files/ /usr/local/lib/woltspace-stock-fixture/
COPY --chown=0:0 stock-fixture /etc/woltspace/stock-fixture
RUN grep -Fx 'VERSION_CODENAME=bookworm' /etc/os-release \\
    && apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/debian.sources -o Dir::Etc::sourceparts=- update \\
    && apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/debian.sources -o Dir::Etc::sourceparts=- install -y --no-install-recommends age=1.1.1-1+b3 \\
    && rm -rf /var/lib/apt/lists/* \\
    && install -d -m 0755 /etc/woltspace && printf 'dummy\\n' >/etc/woltspace/broker-dummy
DOCKER
docker build --tag "$image" "$root"
age_package=$(docker run --rm --network none --entrypoint /usr/bin/dpkg-query "$image" -W -f='${Version} ${Architecture}' age)
[[ $age_package == '1.1.1-1+b3 amd64' ]]
printf '%s\n' 'PASS age provenance Debian bookworm 1.1.1-1+b3 amd64' >&3
py=/opt/woltspace/tools/woltspace/bin/python
data=/workspace/wolts
policy=/var/lib/woltspace-secrets
folders=/var/lib/woltspace-private-folders
proof=/pair-proof

volumes() {
    mounts=(-v "$prefix-$1-data:$data" -v "$prefix-$1-policy:$policy" -v "$prefix-$1-folders:$folders")
}
offline() {
    local target=$1
    shift
    volumes "$target"
    docker run --rm --network none "${mounts[@]}" -v "$prefix-proof:$proof"         --entrypoint /bin/sh "$image" "$@"
}
boot() {
    local label=$1 target=$2 enabled=$3 root_path=${4:-$data}
    volumes "$target"
    docker run -d --name "$prefix-$label" --network none --security-opt no-new-privileges         "${mounts[@]}" -e WOLTSPACE_FEATURE_ISOLATION="$enabled" -e WOLTSPACE_WOLTS_DIR="$root_path"         -e WOLTSPACE_PUBLIC_TUNNEL=false -e DEV_MODE=true "$image"
}
healthy() {
    local end=$((SECONDS + 45))
    until docker exec --user node "$prefix-$1" curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:7777/health; do
        [[ $(docker inspect -f '{{.State.Status}}' "$prefix-$1") == running ]] || return 1
        (( SECONDS < end )) || return 1
        sleep .25
    done
}
restored_boot_failure() {
    local state log
    phase=restored-boot-inspect
    state=$(docker inspect -f '{{.State.Status}}' "$prefix-restored") || return 0
    case $state in
        running) phase=restored-boot-health-timeout ;;
        exited|dead) phase=restored-boot-exited ;;
        *) phase=restored-boot-state ;;
    esac
    # Consume a bounded log tail privately and report only fixed categories.
    log=$(timeout 5 docker logs --tail 80 "$prefix-restored" 2>&1) || return 0
    case $log in
        *PermissionError*"/workspace/wolts/.codex"*) phase=restored-boot-codex-dir ;;
        *'Lodge data is locked for offline recovery.'*) phase=restored-boot-lease ;;
        *'unsafe broker policy volume'*) phase=restored-boot-policy ;;
        *PermissionError*) phase=restored-boot-permission ;;
        *'serve failed:'*) phase=restored-boot-serve ;;
        *'Application startup failed'*) phase=restored-boot-app ;;
    esac
}

stopped() {
    python3 test/protected_backup_stop.py "$prefix-$1" "$data" "$policy" "$folders"
}
expect_host_refusal() {
    if stopped "$1"; then return 1; fi
}
expect_bad_boot() {
    [[ $(timeout 30 docker wait "$prefix-$1") == 1 ]]
}

phase=seed
for volume in "${volume_names[@]}"; do
    docker volume create "$prefix-$volume"
done
offline source -ec '
    chmod 0700 /pair-proof /var/lib/woltspace-secrets /var/lib/woltspace-private-folders
    chown 990:990 /var/lib/woltspace-secrets /var/lib/woltspace-private-folders
    install -d -o 990 -g 990 -m 0700 /var/lib/woltspace-private-folders/retained
    printf "synthetic private bytes\n" >/var/lib/woltspace-private-folders/retained/note
    chown 990:990 /var/lib/woltspace-private-folders/retained/note
    chmod 0600 /var/lib/woltspace-private-folders/retained/note
    source=/var/lib/woltspace-private-folders/p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  # the provisioned root, by stable id
    install -d -o 990 -g 990 -m 0700 "$source" "$source/notes" "$source/private"
    printf "restored plan\n" >"$source/notes/plan.md"
    printf "never shared\n" >"$source/private/diary.md"
    chown 990:990 "$source/notes/plan.md" "$source/private/diary.md"
    chmod 0600 "$source/notes/plan.md" "$source/private/diary.md"
    install -d /workspace/wolts/alpha/wolt /workspace/wolts/beta/wolt
    printf "%s\n" "{\"name\":\"alpha\",\"type\":\"beaver\",\"harness\":\"codex\"}" >/workspace/wolts/alpha/wolt/wolt.json
    printf "%s\n" "{\"name\":\"beta\",\"type\":\"beaver\",\"harness\":\"codex\"}" >/workspace/wolts/beta/wolt/wolt.json
    chown -R node:node /workspace/wolts
    age-keygen -o /pair-proof/synthetic.agekey
    "$1" -I -c "
from contextlib import closing
import os, sqlite3
from woltspace.dummy_broker import SCHEMA
path = \"/var/lib/woltspace-secrets/registry.db\"
with closing(sqlite3.connect(path)) as db:
    db.executescript(SCHEMA)
    principal, recipient = \"p-\" + \"a\" * 32, \"p-\" + \"b\" * 32
    db.execute(\"INSERT INTO principals VALUES (?, ?, ?)\", (principal, \"alpha\", 0))
    db.execute(\"INSERT INTO principals VALUES (?, ?, ?)\", (recipient, \"beta\", 0))
    db.execute(\"INSERT INTO folders VALUES (?)\", (principal,))
    db.execute(\"INSERT INTO shares VALUES (?, ?, ?, ?)\", (principal, \"notes\", recipient, \"g-\" + \"d\" * 32))
    db.execute(\"INSERT INTO resources VALUES (?, ?, ?)\", (\"r-\" + \"c\" * 32, \"secret\", \"dummy\"))
    db.execute(\"INSERT INTO grants VALUES (?, ?, ?)\", (principal, \"r-\" + \"c\" * 32, \"ping\"))
    db.execute(\"INSERT INTO audit (caller, op, principal, action, result) VALUES (?, ?, ?, ?, ?)\",
               (\"host-admin\", \"arm-proof\", principal, \"telegram.notice\", \"ok\"))
    db.commit()
os.chmod(path, 0o600)
os.chown(path, 990, 990)
"
' sh "$py"
phase=active
boot source source true
healthy source
expect_host_refusal source
docker exec -d --user node "$prefix-source" sh -ec '
    cd /workspace/wolts/alpha/wolt
    n=0
    while :; do
        n=$((n + 1))
        printf "%s\n" "$n" >stopped-write.next
        mv -f -- stopped-write.next stopped-write.txt
        sleep .1
    done
'
deadline=$((SECONDS + 15))
until docker exec --user node "$prefix-source" test -s /workspace/wolts/alpha/wolt/stopped-write.txt; do
    (( SECONDS < deadline ))
    sleep .1
done
docker stop -t 15 "$prefix-source"
stopped source
volumes source
docker run -d --name "$prefix-peer" --network none "${mounts[@]}" --entrypoint /bin/sleep "$image" 120
expect_host_refusal source
docker stop -t 1 "$prefix-peer"
stopped source

phase=lease
volumes source
docker run -d --name "$prefix-lease" --network none "${mounts[@]}" --entrypoint "$py" "$image" -I -c '
from pathlib import Path
import time
from woltspace.lodge_storage import data_lock
with data_lock(Path("/workspace/wolts"), exclusive=True):
    Path("/run/pair-lease-ready").touch()
    time.sleep(90)
'
deadline=$((SECONDS + 15))
until docker exec "$prefix-lease" test -f /run/pair-lease-ready; do
    (( SECONDS < deadline ))
    sleep .1
done
boot flag-on source true
expect_bad_boot flag-on
boot flag-off source false
expect_bad_boot flag-off
for label in flag-on flag-off; do
    docker logs "$prefix-$label" 2>&1 | grep -Fx 'Lodge data is locked for offline recovery.'
done
docker stop -t 1 "$prefix-lease"

phase=encrypt
stopped source
receipt=$(offline source -ec '
    export WOLTSPACE_BACKUP_AGE_RECIPIENT=$(age-keygen -y /pair-proof/synthetic.agekey)
    exec "$1" -I -m woltspace.protected_backup --data /workspace/wolts         --policy /var/lib/woltspace-secrets --folders /var/lib/woltspace-private-folders         backup --output /pair-proof --pair fixture
' sh "$py")
digest=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["sha256"])' <<<"$receipt")
[[ $digest =~ ^[a-f0-9]{64}$ ]]
offline source -ec '
    test "$(head -n1 /pair-proof/protected-fixture.tar.gz.age)" = age-encryption.org/v1
    test "$(head -n1 /pair-proof/woltspace-backup-fixture.tar.gz.age)" = age-encryption.org/v1
    cd /var/lib/woltspace-secrets
    sha256sum registry.db >/pair-proof/original-registry.sha
    cd /workspace/wolts
    sha256sum alpha/wolt/stopped-write.txt >/pair-proof/stopped-write.sha
'

restore_fixture() {
    offline "$1" -ec '
        chmod 0700 /var/lib/woltspace-secrets /var/lib/woltspace-private-folders
        if [ "$3" = interrupted ]; then
            exec "$1" -I -c "
from pathlib import Path
import os, sys
from woltspace.protected_backup import main
rename = Path.rename
def interrupt(path, target):
    if str(target) == \"/workspace/wolts/ready\":
        os._exit(70)
    return rename(path, target)
Path.rename = interrupt
raise SystemExit(main(sys.argv[1:]))
" --data /workspace/wolts --policy /var/lib/woltspace-secrets --folders /var/lib/woltspace-private-folders \
        restore --to /workspace/wolts/ready --normal /pair-proof/woltspace-backup-fixture.tar.gz.age \
        --protected /pair-proof/protected-fixture.tar.gz.age --sha256 "$2" </pair-proof/synthetic.agekey
        fi
        exec "$1" -I -m woltspace.protected_backup --data /workspace/wolts \
        --policy /var/lib/woltspace-secrets --folders /var/lib/woltspace-private-folders \
        restore --to /workspace/wolts/ready --normal /pair-proof/woltspace-backup-fixture.tar.gz.age \
        --protected /pair-proof/protected-fixture.tar.gz.age --sha256 "$2" </pair-proof/synthetic.agekey
    ' sh "$py" "$digest" "$2"
}
phase=interrupted
stopped source
code=0
restore_fixture cut interrupted || code=$?
[[ $code == 70 ]]
offline cut -ec '
    test -d /var/lib/woltspace-secrets/.protected-restore
    test -f /var/lib/woltspace-private-folders/retained/note
    if gosu node test -r /var/lib/woltspace-secrets/.protected-restore/registry.db; then exit 1; fi
'
boot interrupted cut true
expect_bad_boot interrupted
docker logs "$prefix-interrupted" 2>&1 | grep -F 'unsafe broker policy volume'

phase=restored
stopped source
restore_fixture fresh full
offline fresh -ec '
    cd /var/lib/woltspace-secrets
    sha256sum -c /pair-proof/original-registry.sha
    test ! -e action.key
    if gosu node test -r /pair-proof/protected-fixture.tar.gz.age; then exit 1; fi
    if gosu node test -r /var/lib/woltspace-private-folders/retained/note; then exit 1; fi
    test "$(cat /var/lib/woltspace-private-folders/retained/note)" = "synthetic private bytes"
    test "$(stat -c "%u:%g %a" /var/lib/woltspace-private-folders/retained/note)" = "990:990 600"
    cd /workspace/wolts/ready/wolts
    sha256sum -c /pair-proof/stopped-write.sha
'
phase=restored-node-path
offline fresh -ec '
    test "$(stat -c %u /workspace/wolts)" = 0
    test ! -e /workspace/wolts/.codex
    gosu node test -w /workspace/wolts/ready/wolts
'
phase=restored-boot
boot restored fresh true "$data/ready/wolts"
if ! healthy restored; then
    restored_boot_failure
    line=$LINENO
    exit 1
fi
phase=restored-readback
docker exec --user node "$prefix-restored" test -d "$data/ready/wolts/.codex"
docker exec --user 0 "$prefix-restored" test ! -e "$data/.codex"
docker exec --user node "$prefix-restored" test -r "$data/ready/wolts/alpha/wolt/wolt.json"
docker exec --user 0 "$prefix-restored" test -f "$policy/action.key"
phase=restored-launch  # the owner's contract end to end: a fresh ordinary protected launch reads the restored share
restored() { docker exec --user node "$prefix-restored" "$@"; }
rpost() { restored curl --noproxy '*' -fsS --max-time 25 -H 'content-type: application/json' -d "$2" "http://127.0.0.1:7777$1"; }
rfield() { python3 -c 'import json,sys; v=json.load(sys.stdin)
for k in sys.argv[1:]: v=v[k]
print(v)' "$@"; }
rshows() {  # the pane shows exactly this line this many times
    local count
    # a restored lodge runs its own tmux server beside its nested data root (TMUX_TMPDIR, container/lib/paths.py)
    count=$(restored sh -c 'tmux -S "$2/tmux-$(id -u)/default" capture-pane -p -t "$1"' sh "$1" "$data/ready/tmux" |
        grep -Fxc "$2" || :)
    [[ $count == "$3" ]]
}
rwait() { local end=$((SECONDS + 60)); until "$@"; do (( SECONDS < end )) || return 1; sleep .25; done; }
r=$(rpost /sessions/new/lodge '{"wolt":"beta","prompt":"Read shared note."}' | rfield name)
r_pane=$(restored curl --noproxy '*' -fsS --max-time 25 "http://127.0.0.1:7777/sessions/$r" | rfield runtime pane_id)
rwait rshows "$r_pane" 'Folder said restored plan.' 1  # the restored bytes through the restored grant
rpost "/sessions/$r/resume" '{"prompt":"Write shared note."}' >/dev/null
rwait rshows "$r_pane" 'Folder said denied.' 1
rpost "/sessions/$r/resume" '{"prompt":"Probe the store."}' >/dev/null
rwait rshows "$r_pane" 'Folder said closed.' 1
rpost "/sessions/$r/stop" '{}' | rfield status | grep -Fx stopped
docker exec --user 0 "$prefix-restored" sh -ec 'test "$(cat "$1")" = "restored plan"' sh \
    "$folders/p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/notes/plan.md"  # the denied write left it
docker stop -t 15 "$prefix-restored"
stopped restored
phase=restored-grant  # the restored share and bytes work for a fresh verified binding; no action re-arms
offline fresh -ec '
    test "$(stat -c "%u:%g %a" /var/lib/woltspace-private-folders/p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/notes/plan.md)" = "990:990 600"
    if gosu node test -r /var/lib/woltspace-private-folders/p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/notes/plan.md; then exit 1; fi
    if gosu 991:991 ls /var/lib/woltspace-private-folders; then exit 1; fi
    exec gosu 990:990 "$1" -I -c "
import base64, json, socket
from pathlib import Path
from woltspace import dummy_broker as broker
b = broker.Broker(Path(\"/var/lib/woltspace-secrets\"), folders=Path(\"/var/lib/woltspace-private-folders\"))
assert b.authz.admit(\"alpha\", broker.ACTION) == \"inactive\"  # the restored grant row stays dormant
end, worker = socket.socketpair(type=socket.SOCK_SEQPACKET)
worker.settimeout(5)
assert b.worker_channels.attach(\"p-\" + \"b\" * 32, \"beta-restored\", end.fileno()) == {\"result\": \"ok\"}
end.close()
hello = json.loads(worker.recv(256))
hello.pop(\"result\")
def ask(**args):
    worker.send(json.dumps({**hello, \"folder\": args}).encode())
    return json.loads(worker.recv(70000))
assert ask(op=\"shares\") == {\"result\": \"ok\", \"shares\": [[1, \"alpha\", \"notes\"]]}
assert base64.b64decode(ask(op=\"read\", share=1, path=\"plan.md\")[\"data\"]) == b\"restored plan\\n\"
assert ask(op=\"read\", share=1, path=\"../private/diary.md\") == {\"result\": \"invalid\"}
assert ask(op=\"write\", share=1, path=\"plan.md\", data=\"eA==\") == {\"result\": \"denied\"}
assert ask(op=\"list\") == {\"result\": \"denied\"}  # beta was never provisioned
"
' sh "$py"
printf 'PASS protected archive, real age, stopped lease, interrupted admission and restored share in a fresh launch\n' >&3


phase=workspace-stage-write
stopped source
volumes source
v2_digest=$(docker run --rm -i --network none "${mounts[@]}" -v "$prefix-proof:$proof" \
    -v "$prefix-workspaces:/var/lib/woltspace-workspaces" --entrypoint "$py" "$image" -IB - write \
    <test/protected-backup-fixture/workspace-stage.py)
[[ $v2_digest =~ ^[a-f0-9]{64}$ ]]
phase=workspace-stage-verify
volumes v2
docker run --rm -i --network none "${mounts[@]}" -v "$prefix-proof:$proof:ro" \
    --entrypoint "$py" "$image" -IB - verify "$v2_digest" <test/protected-backup-fixture/workspace-stage.py
printf 'PASS format-2 real-age private workspace stage and promotion refusal\n' >&3
