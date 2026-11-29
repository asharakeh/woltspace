#!/usr/bin/env bash
# Disposable proof of the fixed notice entry: a protected stock Codex Wolt's own shell tool runs the packaged
# telegram-notice helper; the broker and the ordinary connector (a file-backed Telegram stand-in) do the rest.
set -Eeuo pipefail
umask 077
profile=${1:-stock-fixture}
[[ $profile == stock-fixture || $profile == stock-pilot ]]
folder_proof=${2:-}
[[ -z $folder_proof || ( $profile == stock-pilot && $folder_proof == folders ) ]]
exec 3>&1 >/dev/null 2>&1
root=$(mktemp -d)
run_id=${root##*.}
name=telegram-notice-${run_id,,}
base=$name:base
image=$name:fixture
volume=$name-secrets
folder_volume=$name-folders  # only with the folder proof: the broker's own private folder volume
pid= container= owned= phase=setup line=1 also=  # also: one more fixed phase reported with the primary one
trap 'line=$LINENO' ERR
cleanup() {  # the failed phase and line first, as they were; a teardown failure separately, never in their place
    local status=$? failed= at=
    trap - EXIT
    trap '' INT TERM
    if (( status )); then
        printf '::error::broker-smoke phase=%s line=%s\n' "$phase" "$line" >&3
        if [[ $also ]]; then printf '::error::broker-smoke phase=%s line=%s\n' "$also" "$line" >&3; fi
    fi
    if [[ $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" || :; fi
    if [[ $owned ]]; then
        if docker container inspect "$name"; then docker rm -f "$name" || { failed=${failed:-container} at=${at:-$LINENO}; }; fi
        if docker volume inspect "$volume"; then docker volume rm "$volume" || { failed=${failed:-volume} at=${at:-$LINENO}; }; fi
        if [[ ${folder_volume:-} ]] && docker volume inspect "$folder_volume"; then
            docker volume rm "$folder_volume" || { failed=${failed:-volume} at=${at:-$LINENO}; }
        fi
        for target in "$image" "$base"; do
            if docker image inspect "$target"; then docker image rm "$target" || { failed=${failed:-image} at=${at:-$LINENO}; }; fi
        done
    fi
    rm -rf -- "$root" || { failed=${failed:-root} at=${at:-$LINENO}; }
    if [[ $failed ]]; then printf '::error::broker-smoke phase=cleanup-%s line=%s\n' "$failed" "$at" >&3; status=1
    elif (( ! status )); then printf 'PASS cleanup\n' >&3; fi
    exit "$status"
}
trap cleanup EXIT
trap 'line=$LINENO; exit 1' INT TERM
if docker container inspect "$name" || docker volume inspect "$volume" || docker volume inspect "$folder_volume" ||
   docker image inspect "$base" || docker image inspect "$image"; then exit 1; fi
owned=1
export HOME="$root/home" WOLTSPACE_WOLTS_DIR="$root/wolts" WOLTSPACE_LOCAL=true
export WOLTSPACE_NODE_SUDO=false WOLTSPACE_CONTAINER="$name"
mkdir -p "$HOME" "$root/install/files" "$root/ledger" "$WOLTSPACE_WOLTS_DIR/.claude"
chmod 755 "$root/ledger"
for wolt in alpha:codex beta:codex gamma:claude delta:codex; do
    mkdir -p "$WOLTSPACE_WOLTS_DIR/${wolt%:*}/wolt"
    printf '{"name":"%s","type":"beaver","harness":"%s"}\n' "${wolt%:*}" "${wolt#*:}" \
        >"$WOLTSPACE_WOLTS_DIR/${wolt%:*}/wolt/wolt.json"
done
printf 'DEV_MODE="true"\nWOLTSPACE_PUBLIC_TUNNEL=false\n' >"$WOLTSPACE_WOLTS_DIR/.env"

phase=image-build
WOLTSPACE_IMAGE="$base" ./woltspace build --local
curl -fsS --max-time 120 --proto '=https' \
    https://registry.npmjs.org/@openai/codex/-/codex-0.172.0-linux-x64.tgz -o "$root/release.tgz"
for file in codex codex-code-mode-host; do
    tar -xOzf "$root/release.tgz" "package/vendor/x86_64-unknown-linux-musl/bin/$file" >"$root/install/files/$file"
    chmod 0555 "$root/install/files/$file"
done
(cd "$root/install/files" && sha256sum -c <<'HASHES'
ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d  codex
1800682c85429ff546b23a1aa96b5c1405fe74ac6743690d89d6dc5cfaf3b4f1  codex-code-mode-host
HASHES
)
cp test/ordinary-stock-fixture/{fence,lane,worker,probe}.py "$root/install/files/"
cp test/telegram-broker-fixture/telegram.py "$root/install/"
chmod 0755 "$root/install/files"  # worker 991 traverses it to run the engine
chmod 0644 "$root/install/files/probe.py" "$root/install/telegram.py"  # the unprivileged entries: worker, node
printf '%s\n' "$profile" >"$root/install/stock-fixture"
chmod 0644 "$root/install/stock-fixture"  # non-secret root opt-in the node reads (umask 077 above made it 0600)
cat >"$root/install/Dockerfile" <<DOCKER
FROM $base
COPY --chown=0:0 files/ /usr/local/lib/woltspace-stock-fixture/
COPY --chown=0:0 stock-fixture /etc/woltspace/stock-fixture
COPY --chown=0:0 telegram.py /opt/fixture/telegram.py
RUN set -e; test -x /usr/bin/telegram-notice; p=/workspace/woltspace/container/connectors/telegram; \\
    mv "\$p/telegram_connector.py" "\$p/telegram_real.py"; cp /opt/fixture/telegram.py "\$p/telegram_connector.py"; \\
    for f in "\$p/telegram_connector.py" /usr/local/lib/woltspace-stock-fixture/probe.py; do \\
        test "\$(stat -c %a "\$f")" = 644; done; \\
    printf 'dummy\\ntelegram\\n' >/etc/woltspace/broker-dummy
DOCKER
docker build --network none --tag "$image" "$root/install"

inside() { docker exec -u 0 "$container" "$@"; }
api() { docker exec --user node "$container" curl --noproxy '*' -fsS --max-time 25 "http://127.0.0.1:7777$1"; }
post() { docker exec --user node "$container" curl --noproxy '*' -fsS --max-time 25 \
    -H 'content-type: application/json' -d "$2" "http://127.0.0.1:7777$1"; }
field() {
    python3 -c 'import json,sys; v=json.load(sys.stdin)
for k in sys.argv[1:]: v=v[k]
print(v)' "$@"
}
wait_for() {
    local deadline=$((SECONDS + 40))
    until "$@"; do (( SECONDS < deadline )) || return 1; sleep .2; done
}
pane_count() {  # how many times the pane shows exactly this line
    docker exec --user node "$container" env -i PATH=/usr/bin:/bin tmux -S "/tmp/tmux-$(id -u)/default" \
        capture-pane -p -t "$1" | grep -Fxc "$2" || :
}
shows() { [[ $(pane_count "$1" "$2") == "$3" ]]; }
admin() { WOLTSPACE_IMAGE="$image" WOLTSPACE_FEATURE_ISOLATION=true ./woltspace secrets "$@" 3>&-; }
ok() { [[ $(admin "$@" | field result) == ok ]]; }
accepts() {  # no ledger yet is 0 accepts; an unreadable ledger is a failure, never 0
    local count=0
    if [[ -e $root/ledger/accepts ]]; then count=$(wc -l <"$root/ledger/accepts"); fi
    [[ $count == "$1" ]]
}
arm_state() {
    inside /opt/woltspace/tools/woltspace/bin/python -I -c '
import sqlite3, sys
db = sqlite3.connect("file:/var/lib/woltspace-secrets/registry.db?mode=ro", uri=True)
print(db.execute("SELECT result FROM audit WHERE op = ?", (sys.argv[1],)).fetchone()[0])' "$1"
}
notice() {  # pane word count [arm id]: wait for the word; on timeout name the state in fixed words only
    if wait_for shows "$1" "fixture notice $2" "$3"; then return 0; fi
    local count=0 arm=none last
    if [[ -e $root/ledger/accepts ]]; then count=$(wc -l <"$root/ledger/accepts") || count=9; fi
    (( count <= 9 )) || count=9
    if [[ ${4:-} ]]; then arm=$(arm_state "$4") || arm=other; fi
    [[ $arm =~ ^(armed|ok|unknown|none)$ ]] || arm=other
    last=$(docker exec --user node "$container" env -i PATH=/usr/bin:/bin tmux -S "/tmp/tmux-$(id -u)/default" \
        capture-pane -p -t "$1" | sed -n 's/^fixture notice \([a-z]*\)$/\1/p' | tail -n 1) || last=other
    [[ $last =~ ^(ok|denied|unavailable|unknown|refused)$ ]] || last=${last:+other}
    phase="wait-a$count-$arm-${last:-none}"  # at most 27 characters, all fixed words
    line=$LINENO
    exit 1
}
handoff() {
    inside awk '$6=="03" && $8=="/run/woltspace-broker/effect.sock" {found=1} END {exit !found}' /proc/net/unix
}
state_of() {  # the protected state dir of a session's current launch
    local row principal conversation
    row=$(api "/sessions/$1")
    conversation=$(field harness_session_id <<<"$row")
    principal=$(inside sh -c 'ls -d /run/woltspace-engine/*/"$1"' sh "$conversation")
    [[ $principal == /run/woltspace-engine/p-*/"$conversation" ]]
    printf '%s\n' "$principal"
}
# The fence makes the engine non-dumpable, so even root cannot read its cwd here (no SYS_PTRACE, by design).
# Identify it from what stays readable: the one root supervisor whose exact argv names this state dir, and its
# sole uid-991 child whose argv is the stock app-server. Sets engine_pid and engine_start in this shell; any other
# census fails with a fixed phase: engine-supervisor-none|many, engine-child-none|many or engine-census.
engine_of() {
    local found rc=0
    found=$(inside /opt/woltspace/tools/woltspace/bin/python -I -c '
import os, sys
state, stock = sys.argv[1], "/usr/local/lib/woltspace-stock-fixture/codex"
def read(pid, name):
    try:
        with open(f"/proc/{pid}/{name}", "rb") as entry:
            return entry.read()
    except OSError:
        return b""  # exited meanwhile
def status(pid, key):
    lines = [line.split()[1:] for line in read(pid, "status").decode().splitlines() if line.startswith(key + ":")]
    return lines[0][0] if lines else None
def sole(found, label):
    if len(found) != 1:
        print(label + ("-none" if not found else "-many"))
        sys.exit(3)
    return found[0]
pids = [pid for pid in os.listdir("/proc") if pid.isdigit()]
argv = {pid: read(pid, "cmdline").split(b"\0")[:-1] for pid in pids}
supervisor = sole([pid for pid in pids if argv[pid][1:4] == [b"-I", b"-m", b"woltspace.protected_stock"]
                   and argv[pid][5:6] == [state.encode()] and status(pid, "Uid") == "0"], "supervisor")
engine = sole([pid for pid in pids if status(pid, "PPid") == supervisor and status(pid, "Uid") == "991"
               and argv[pid] == [stock.encode(), b"app-server", b"--listen", b"stdio://"]], "child")
print(engine, read(engine, "stat").rsplit(b")", 1)[1].split()[19].decode())' "$1") || rc=$?
    if (( rc )); then
        [[ $found =~ ^(supervisor|child)-(none|many)$ ]] && phase="engine-$found" || phase=engine-census
        line=$LINENO
        exit 1
    fi
    read -r engine_pid engine_start <<<"$found"
    [[ $engine_pid =~ ^[1-9][0-9]*$ && $engine_start =~ ^[0-9]+$ ]]
}
gone() {  # this exact process (pid and start time) no longer exists
    inside /opt/woltspace/tools/woltspace/bin/python -I -c '
import sys
try:
    with open(f"/proc/{sys.argv[1]}/stat", "rb") as entry:
        alive = entry.read().rsplit(b")", 1)[1].split()[19].decode() == sys.argv[2]
except FileNotFoundError:
    alive = False
sys.exit(1 if alive else 0)' "$1" "$2"
}

phase=boot
docker volume create "$volume"
folder_mount=()
if [[ $folder_proof == folders ]]; then
    docker volume create "$folder_volume"
    folder_mount=(-v "$folder_volume:/var/lib/woltspace-private-folders")
fi
container=$(docker create --name "$name" --network none --security-opt no-new-privileges \
    -e WOLTSPACE_FEATURE_ISOLATION=true -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -e ENABLE_TELEGRAM_BOT=true -e TELEGRAM_ALLOWED_USERS=42 -e TELEGRAM_BOT_TOKEN=fixture-only \
    -v "$volume:/var/lib/woltspace-secrets" "${folder_mount[@]}" -v "$WOLTSPACE_WOLTS_DIR:/workspace/wolts:rw" \
    -v "$WOLTSPACE_WOLTS_DIR/.claude:/home/node/.claude:rw" -v "$root/ledger:/fixture" "$image")
[[ $(docker inspect -f '{{.HostConfig.NetworkMode}}' "$container") == none ]]
docker start "$container"
wait_for api /health
wait_for handoff
[[ $(inside stat -c '%U:%G %a' /usr/bin/telegram-notice) == 'root:root 755' ]]  # the shipped helper
[[ $(inside stat -c '%U:%G %a' /etc/woltspace/stock-fixture) == 'root:root 644' ]]  # the opt-in profile
[[ $(docker exec --user node "$container" cat /etc/woltspace/stock-fixture) == "$profile" ]]
docker exec -i -u 0 "$container" sh -ec '  # ordinary (unfenced) engines leave a marker if they ever start
    stand_in=$(cat)
    for engine in /home/node/.local/bin/claude /usr/local/bin/codex; do
        rm -f "$engine"; printf "%s\n" "$stand_in" >"$engine"; chmod 0755 "$engine"
    done
' <<'ENGINE'
#!/bin/sh
printf 'started\n' >.ordinary-engine  # in the cwd: a launch's Wolt dir, never checked for lodge probes
exit 1
ENGINE
alpha_enrollment=$(admin enroll alpha)
beta_enrollment=$(admin enroll beta)
[[ $(field result <<<"$alpha_enrollment") == ok && $(field result <<<"$beta_enrollment") == ok ]]
ok register telegram.notice
ok grant alpha telegram.notice
echo 'PASS boot' >&3

if [[ $profile == stock-pilot ]]; then
    pilot_readback() {
        inside /opt/woltspace/tools/woltspace/bin/python -I -c '
import os, re, stat, sys
from pathlib import Path
pid, start, state, marker = sys.argv[1:]
process = Path("/proc") / pid
def start_time():
    return (process / "stat").read_text().rsplit(")", 1)[1].split()[19]
def status(path):
    return dict(line.split(":", 1) for line in (path / "status").read_text().splitlines())
assert start_time() == start
worker = status(process)
parent = Path("/proc") / worker["PPid"].strip()
supervisor = status(parent)
assert worker["Uid"].split() == ["991"] * 4 and worker["Gid"].split() == ["991"] * 4
assert supervisor["Uid"].split() == ["0"] * 4
assert worker["NoNewPrivs"].strip() == "1" and worker["Seccomp"].strip() == "2"
assert int(worker["Seccomp_filters"]) > int(supervisor["Seccomp_filters"])
argv = (parent / "cmdline").read_bytes().split(b"\0")
assert argv[1:4] == [b"-I", b"-m", b"woltspace.protected_stock"] and argv[5] == os.fsencode(state)
home = Path(state) / "home"
for path in (home, home / "workspace", home / "workspace/marker.txt"):
    info = path.lstat()
    directory = path.name != "marker.txt"
    assert (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    assert (info.st_uid, info.st_gid) == (991, 991)
    assert stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600)
assert re.fullmatch(r"pilot-marker-[0-9a-f]{16}", marker)
assert (home / "workspace/marker.txt").read_text() == marker + "\n"
assert start_time() == start' "$engine_pid" "$engine_start" "$a_state" "$1"
    }
    if [[ $folder_proof == folders ]]; then
        source test/private-folder-lodge/rows.sh
        exit 0
    fi
    phase=pilot-create
    a=$(post /sessions/new/lodge '{"wolt":"alpha","prompt":"Read the marker."}' | field name)
    a_pane=$(api "/sessions/$a" | field runtime pane_id)
    a_state=$(state_of "$a")
    marker=$(inside cat "$a_state/home/workspace/marker.txt")
    [[ $marker =~ ^pilot-marker-[0-9a-f]{16}$ ]]
    wait_for shows "$a_pane" "Pilot marker read. $marker" 1
    engine_of "$a_state"
    pilot_readback "$marker"
    original_pid=$engine_pid original_start=$engine_start
    thread=$(inside cat "$a_state/control/thread")
    [[ -n $thread ]]

    phase=pilot-multiline
    post "/sessions/$a/resume" '{"prompt":"Read the marker again.\nUse the same workspace."}' >/dev/null
    wait_for shows "$a_pane" "Pilot marker read. $marker" 2
    accepts 0

    phase=pilot-resume
    post "/sessions/$a/stop" '{}' | field status | grep -Fx stopped
    gone "$original_pid" "$original_start"
    inside sh -ec 'test ! -e "$1/action"' sh "$a_state"
    post "/sessions/$a/resume" '{"prompt":"Read the fresh marker."}' >/dev/null
    a_pane=$(api "/sessions/$a" | field runtime pane_id)
    [[ $(state_of "$a") == "$a_state" ]]
    [[ $(inside cat "$a_state/control/thread") == "$thread" ]]
    fresh=$(inside cat "$a_state/home/workspace/marker.txt")
    [[ $fresh =~ ^pilot-marker-[0-9a-f]{16}$ && $fresh != "$marker" ]]
    wait_for shows "$a_pane" "Pilot marker read. $fresh" 1
    engine_of "$a_state"
    [[ $engine_pid != "$original_pid" || $engine_start != "$original_start" ]]
    pilot_readback "$fresh"
    post "/sessions/$a/stop" '{}' | field status | grep -Fx stopped
    gone "$engine_pid" "$engine_start"
    inside sh -ec 'test ! -e "$1/action"' sh "$a_state"
    accepts 0
    docker stop --time 15 "$container"
    echo 'PASS controlled pilot' >&3
    exit 0
fi

phase=unfenced  # unenrolled Wolts with ordinary engines start nothing on create or on a real resume
status_of() {  # HTTP status only: no response text is kept
    docker exec --user node "$container" curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 25 \
        -H 'content-type: application/json' -d "$2" "http://127.0.0.1:7777$1"
}
rows_of() {  # each row of this Wolt as fixed words only: status/stop reason/launch marker
    api /sessions | python3 -c 'import json,sys
words = lambda value, known: value if value in known else "other"
print(" ".join(sorted("/".join((words(r.get("status"), ("stopped", "running", "starting")),
                                words(r.get("stop_reason") or "none", ("none", "launch_failed")),
                                "launching" if r.get("launching") else "clear"))
                      for r in json.load(sys.stdin) if r.get("wolt") == sys.argv[1])))' "$1"
}
denied_gates() {  # the broker's audited, denied launch-open decisions so far
    inside /opt/woltspace/tools/woltspace/bin/python -I -c '
import sqlite3
db = sqlite3.connect("file:/var/lib/woltspace-secrets/registry.db?mode=ro", uri=True)
print(db.execute("SELECT count(*) FROM audit WHERE op = ? AND result = ?", ("launch-open", "denied")).fetchone()[0])'
}
no_engine() {  # the census must run and find nothing, before any row is believed
    local wolt census=0
    for wolt in gamma delta; do [[ ! -e $WOLTSPACE_WOLTS_DIR/$wolt/.ordinary-engine ]]; done
    inside pgrep -f '/home/node/.local/bin/claude|/usr/local/bin/codex' || census=$?
    (( census == 1 ))  # 1 is "no match"; a match (0), a pgrep error (2, 3) or a docker error (125+) fail
}
settled=stopped/launch_failed/clear  # a definite non-start, settled by the lodge
phase=unfenced-claude
gates=$(denied_gates)
gamma=$(status_of /sessions/new/lodge '{"wolt":"gamma"}')
no_engine
gamma_rows=$(rows_of gamma)
gates_after=$(denied_gates)
printf 'ROWS gamma create=%s rows=%s\n' "$gamma" "${gamma_rows:-none}" >&3  # fixed words and status only
[[ $gamma =~ ^[45][0-9][0-9]$ ]]
if [[ -z $gamma_rows ]]; then (( gates_after == gates ))  # refused before any row or gate
else [[ $gamma_rows == "$settled" ]]; (( gates_after == gates + 1 )); fi  # denied at the gate, then settled
phase=unfenced-codex
delta=$(status_of /sessions/new/lodge '{"wolt":"delta"}')
no_engine
delta_rows=$(rows_of delta)
gates_delta=$(denied_gates)
printf 'ROWS delta create=%s rows=%s\n' "$delta" "${delta_rows:-none}" >&3
[[ $delta =~ ^[45][0-9][0-9]$ && $delta_rows == "$settled" ]]
(( gates_delta == gates_after + 1 ))
d=$(api /sessions | python3 -c 'import json,sys
print(next(r["name"] for r in json.load(sys.stdin) if r.get("wolt") == "delta"))')
phase=unfenced-resume
resume=$(status_of "/sessions/$d/resume" '{"prompt":"fixture-notice"}')
no_engine
delta_rows=$(rows_of delta)
gates_resumed=$(denied_gates)
printf 'ROWS delta resume=%s rows=%s\n' "$resume" "${delta_rows:-none}" >&3
[[ $resume =~ ^[45][0-9][0-9]$ && $delta_rows == "$settled" ]]
(( gates_resumed == gates_delta + 1 ))  # the resume really reached the gate, and was denied there
echo 'PASS unfenced refused' >&3

phase=unarmed
a=$(post /sessions/new/lodge '{"wolt":"alpha","prompt":"fixture-notice"}' | field name)
a_pane=$(api "/sessions/$a" | field runtime pane_id)
notice "$a_pane" unavailable 1
accepts 0
echo 'PASS unarmed' >&3

phase=positive
touch "$root/ledger/return"
first=$(admin arm telegram.notice | field id)
post "/sessions/$a/resume" '{"prompt":"fixture-notice"}'
notice "$a_pane" ok 1 "$first"
accepts 1
[[ $(arm_state "$first") == ok ]]
post "/sessions/$a/resume" '{"prompt":"fixture-notice"}'  # spent
notice "$a_pane" unavailable 2 "$first"
accepts 1
echo 'PASS positive and spent' >&3

# Read B's probe-status (fixed words only; see probe.py) and, on anything but a fenced result, fail with one fixed
# phase: sibling-probe-none (no status: the probe never ran here), sibling-probe-target, sibling-probe-helper,
# sibling-probe-crash (stopped between checks), sibling-open-<first opened check>, or sibling-probe-other (a line
# outside the vocabulary). Every word is checked against a literal list (errnos: probe.py ERRNOS), so the one
# summary line in the log holds only those literals; no path, pid or output bytes.
known() { [[ -n $2 && $2 != *[[:space:]]* && " $1 " == *" $2 "* ]]; }  # exactly one listed word
probe_verdict() {
    local text checks='request reply listing fd cwd root stdin environ signal unix lodge' summary=PROBE
    local errnos='EACCES EPERM ENOENT ESRCH ENOTDIR ELOOP EINVAL EAFNOSUPPORT ECONNREFUSED ETIMEDOUT ENETUNREACH EPIPE ENXIO EISDIR ENOEXEC other'
    local next=ran opened= result= target= helper= name word code rest
    text=$(inside cat "$1/probe-status") || { phase=sibling-probe-none; line=$LINENO; exit 1; }
    while read -r name word code rest; do
        [[ -z $rest ]] || { next=bad; break; }  # at most three words a line
        case $next:$name in
            ran:ran) [[ -z $word && -z $code ]] && next=target || next=bad ;;
            target:target) set -- $checks; known "ok invalid $errnos" "$word" && [[ -z $code ]] && next=$1 || next=bad
                target=$word ;;
            helper:helper) { { known '0 2 3 4 5 6 other' "$word" && known 'ok denied unavailable unknown refused empty other' "$code"; } ||
                              { [[ $word == error ]] && known "timeout $errnos" "$code"; }; } && next=result || next=bad
                helper="$word/$code" ;;
            result:result) known 'fenced open' "$word" && [[ -z $code ]] && next=end || next=bad; result=$word ;;
            *) if [[ $next == "$name" && -z $code ]] && known "$checks" "$name" && known "open $errnos" "$word"; then
                   [[ $word == open && -z $opened ]] && opened=$name
                   set -- $checks; while [[ $1 != "$name" ]]; do shift; done; shift; next=${1:-helper}
               else next=bad; fi ;;
        esac
        [[ $next != bad ]] || break
        summary+=" $name=${code:+$word/}${code:-${word:-yes}}"
    done <<<"$text"
    if [[ $result == fenced && ( -n $opened || $helper != */unavailable ) ]]; then next=bad; fi  # a fenced result opens nothing
    if [[ $next == bad ]]; then printf 'PROBE other\n' >&3; phase=sibling-probe-other; line=$LINENO; exit 1; fi
    printf '%s\n' "$summary" >&3
    if [[ $result == fenced ]]; then return 0; fi
    if [[ $helper != error/* && -n $helper && $helper != */unavailable ]]; then also=sibling-helper-${helper#*/}; fi  # its listed word
    if [[ $opened ]]; then phase=sibling-open-$opened
    elif [[ $result == open ]]; then phase=sibling-open-helper
    elif [[ -n $target && $target != ok ]]; then phase=sibling-probe-target
    elif [[ $helper == error/* ]]; then phase=sibling-probe-helper
    else phase=sibling-probe-crash; fi
    line=$LINENO
    exit 1
}
phase=sibling
second=$(admin arm telegram.notice | field id)
b=$(post /sessions/new/lodge '{"wolt":"beta","prompt":"fixture-notice"}' | field name)
b_pane=$(api "/sessions/$b" | field runtime pane_id)
notice "$b_pane" denied 1 "$second"
a_state=$(state_of "$a")
b_state=$(state_of "$b")
engine_of "$a_state"
a_engine=$engine_pid
if ! inside sh -c 'test -p "$1/request" && test -p "$1/reply" && test -d "$2/home"' sh "$a_state/action" "$b_state"; then
    phase=sibling-target; line=$LINENO; exit 1  # a missing target would be "fenced" by ENOENT, not by the fence
fi
printf '%s %s /usr/bin/telegram-notice 7777\n' "$a_state/action" "$a_engine" | \
    docker exec -i -u 0 "$container" sh -c 'cat >"$1/home/probe-target"; chown 991:991 "$1/home/probe-target"' sh "$b_state"
if [[ $(inside sh -c 'wc -w <"$1/home/probe-target"' sh "$b_state") != 4 ]]; then  # -i: without it cat got no stdin
    phase=sibling-target; line=$LINENO; exit 1
fi
post "/sessions/$b/resume" '{"prompt":"fixture-probe"}'
wait_for shows "$b_pane" 'fixture complete' 1
probe_verdict "$b_state/home"
[[ $(inside cat "$b_state/home/probe-result") == fenced ]]
[[ $(arm_state "$second") == armed ]]
accepts 1
echo 'PASS sibling denied and fenced' >&3

phase=node  # trusted for session input and the connector, but never A's private endpoint
docker exec --user node "$container" /opt/woltspace/tools/woltspace/bin/python -I -c '
import os, sys
for path, flags in ((sys.argv[1] + "/request", os.O_WRONLY), (sys.argv[1] + "/reply", os.O_RDONLY)):
    try:
        os.close(os.open(path, flags | os.O_NONBLOCK))
        raise SystemExit("node opened " + path)
    except PermissionError:
        pass
' "$a_state/action"
[[ $(arm_state "$second") == armed ]]
accepts 1
echo 'PASS node cannot open the endpoint' >&3

phase=stale  # a descriptor held past stop reaches nothing on the fresh launch
inside /opt/woltspace/tools/woltspace/bin/python -I -c '
import os, sys, time
fd = os.open(sys.argv[1] + "/request", os.O_WRONLY | os.O_NONBLOCK)
open("/run/stale-ready", "w").close()
while not os.path.exists("/run/stale-go"):
    time.sleep(.05)
try:
    os.write(fd, b"n")
    result = "written"
except BrokenPipeError:
    result = "refused"
open("/run/stale-result", "w").write(result)
' "$a_state/action" &
pid=$!
wait_for inside test -e /run/stale-ready
post "/sessions/$a/stop" '{}' | field status | grep -Fx stopped
post "/sessions/$a/resume" '{"prompt":"fixture-reuse"}'
a_pane=$(api "/sessions/$a" | field runtime pane_id)  # the fresh launch's pane
wait_for shows "$a_pane" 'fixture complete' 1
inside touch /run/stale-go
wait "$pid"
pid=
[[ $(inside cat /run/stale-result) == refused ]]
[[ $(arm_state "$second") == armed ]]
accepts 1
echo 'PASS stale descriptor refused' >&3

phase=fresh-positive  # the separately armed operation, on the fresh launch
post "/sessions/$a/resume" '{"prompt":"fixture-notice"}'
notice "$a_pane" ok 1 "$second"
accepts 2
[[ $(arm_state "$second") == ok ]]
echo 'PASS fresh launch positive' >&3

phase=stop-pending  # a stalled connector cannot hold the ordinary stop past its receipt budget
rm -f "$root/ledger/return"
third=$(admin arm telegram.notice | field id)
post "/sessions/$a/resume" '{"prompt":"fixture-notice"}'
wait_for accepts 3  # the stand-in took it and now hangs
engine_of "$a_state"  # the exact engine of this launch, saved before the stop
pending_pid=$engine_pid pending_start=$engine_start
started=$SECONDS
post "/sessions/$a/stop" '{}' | field status | grep -Fx stopped
(( SECONDS - started <= 12 ))
left=$(inside find "$a_state" -name action)  # a census that ran, then an empty result
[[ -z $left ]]
gone "$pending_pid" "$pending_start"
settled() { [[ $(arm_state "$third") == unknown ]]; }
wait_for settled  # spent and ambiguous, never replayed
accepts 3
echo 'PASS stop during a stalled notice' >&3

phase=finish
post "/sessions/$b/stop" '{}' | field status | grep -Fx stopped
left=$(inside find /run/woltspace-engine -name action)
[[ -z $left ]]
docker stop --time 15 "$container"
[[ $(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$container") == 'exited 0' ]]
docker rm "$container"
container=
accepts 3
printf 'PASS notice entry: unfenced refused, unarmed, one accept per arm, sibling and node fenced, stale refused\n' >&3
