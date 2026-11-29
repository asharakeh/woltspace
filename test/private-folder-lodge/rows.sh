# Sourced by the disposable protected pilot harness after isolated boot.
phase=folders-preflight
folder_root=/var/lib/woltspace-private-folders
folder_policy=/etc/woltspace/private-folders.json
alpha_id=$(field id <<<"$alpha_enrollment")
beta_id=$(field id <<<"$beta_enrollment")
delta_enrollment=$(admin enroll delta)
[[ $(field result <<<"$delta_enrollment") == ok ]]
delta_id=$(field id <<<"$delta_enrollment")
missing_id=p-00000000000000000000000000000000
for id in "$alpha_id" "$beta_id" "$delta_id"; do [[ $id =~ ^p-[0-9a-f]{32}$ && $id != "$missing_id" ]]; done
[[ $alpha_id != "$beta_id" && $alpha_id != "$delta_id" && $beta_id != "$delta_id" ]]
inside sh -ec '
    install -d -m 0711 "$1"
    shift
    base=/var/lib/woltspace-private-folders
    for token in folder-alpha folder-beta folder-delta; do
        install -d -m 0755 "$base/$1"
        printf "%s\n" "$token" >"$base/$1/token.txt"
        chmod 0644 "$base/$1/token.txt"
        shift
    done
' sh "$folder_root" "$alpha_id" "$beta_id" "$delta_id"
write_policy() {
    docker exec -i -u 0 "$container" sh -ec 'umask 077; cat >"$1.next"; mv -f -- "$1.next" "$1"' sh "$folder_policy"
}
write_policy <<< '{}'
[[ $(inside stat -c '%u:%g %a' "$folder_policy") == '0:0 600' ]]
[[ $(inside stat -c '%u:%g %a' "$folder_root") == '0:0 711' ]]
for id in "$alpha_id" "$beta_id" "$delta_id"; do
    [[ $(inside stat -c '%u:%g %a' "$folder_root/$id") == '0:0 755' ]]
    [[ $(inside stat -c '%u:%g %a' "$folder_root/$id/token.txt") == '0:0 644' ]]
done
# The shared UID can read either file without the launch fence.
[[ $(docker exec -u 991:991 "$container" cat "$folder_root/$alpha_id/token.txt" "$folder_root/$beta_id/token.txt") ==     $'folder-alpha\nfolder-beta' ]]

folder_post() {
    local route=$1 prompt=$2
    post "$route" "$(python3 -c 'import json,sys; print(json.dumps({"prompt":sys.argv[1]}))' "$prompt")" >/dev/null
}
folder_turn() {
    local session=$1 pane=$2 prompt=$3 reply=$4 count
    count=$(pane_count "$pane" "$reply")
    folder_post "/sessions/$session/resume" "$prompt"
    wait_for shows "$pane" "$reply" "$((count + 1))"
}
folder_identity() {
    a_state=$(state_of "$1")  # pilot_readback's trusted state argument
    engine_of "$a_state"
    pilot_readback "$(inside cat "$a_state/home/workspace/marker.txt")"
}
folder_stop() {
    local session=$1
    folder_identity "$session"
    post "/sessions/$session/stop" '{}' | field status | grep -Fx stopped
    gone "$engine_pid" "$engine_start"
    inside sh -ec 'test ! -e "$1/action"' sh "$a_state"
}

phase=folders-own
a=$(post /sessions/new/lodge '{"wolt":"alpha","prompt":"Read own folder."}' | field name)
b=$(post /sessions/new/lodge '{"wolt":"beta","prompt":"Read own folder."}' | field name)
a_pane=$(api "/sessions/$a" | field runtime pane_id)
b_pane=$(api "/sessions/$b" | field runtime pane_id)
wait_for shows "$a_pane" 'Folder token folder-alpha.' 1
wait_for shows "$b_pane" 'Folder token folder-beta.' 1
folder_identity "$a"
folder_identity "$b"
b_state=$a_state
b_thread=$(inside cat "$b_state/control/thread")
[[ -n $b_thread ]]
folder_turn "$a" "$a_pane" "Read folder $beta_id." 'Folder permission denied.'
folder_turn "$b" "$b_pane" "Read folder $alpha_id." 'Folder permission denied.'

phase=folders-share
printf '{"%s":["%s"]}\n' "$beta_id" "$alpha_id" | write_policy
folder_turn "$b" "$b_pane" "Read folder $alpha_id." 'Folder permission denied.'
folder_stop "$b"
folder_post "/sessions/$b/resume" "Read folder $alpha_id."
b_pane=$(api "/sessions/$b" | field runtime pane_id)
wait_for shows "$b_pane" 'Folder token folder-alpha.' 1
folder_identity "$b"
[[ $a_state == "$b_state" && $(inside cat "$b_state/control/thread") == "$b_thread" ]]
folder_turn "$b" "$b_pane" "Write folder $alpha_id." 'Folder permission denied.'
inside sh -ec 'test ! -e "$1/new.txt"' sh "$folder_root/$alpha_id"
folder_turn "$a" "$a_pane" "Read folder $beta_id." 'Folder permission denied.'
folder_turn "$b" "$b_pane" 'Read own folder.' 'Folder token folder-beta.'

phase=folders-revoke
printf '{"%s":[]}\n' "$beta_id" | write_policy
folder_stop "$b"
folder_post "/sessions/$b/resume" "Read folder $alpha_id."
b_pane=$(api "/sessions/$b" | field runtime pane_id)
wait_for shows "$b_pane" 'Folder permission denied.' 1
folder_identity "$b"
[[ $a_state == "$b_state" && $(inside cat "$b_state/control/thread") == "$b_thread" ]]
folder_turn "$a" "$a_pane" 'Read own folder.' 'Folder token folder-alpha.'
folder_turn "$b" "$b_pane" 'Read own folder.' 'Folder token folder-beta.'

folder_tmux() {
    docker exec --user node "$container" env -i PATH=/usr/bin:/bin         tmux -S "/tmp/tmux-$(id -u)/default" "$@"
}
failed_bridge() {
    failed=$(folder_tmux list-panes -a -F '#{session_name} #{pane_start_command}' | python3 -c '
import shlex, sys
for line in sys.stdin:
    name, _, command = line.partition(" ")
    if name.startswith("delta-"):
        args = shlex.split(command)
        if len(args) == 1:  # tmux formats a single shell command as one quoted argv entry
            args = shlex.split(args[0])
        if args[-4:-2] == ["woltspace.protected_launcher", "bridge"] and args[-2] == name:
            print(name, args[-1])')
    [[ $failed =~ ^delta-[a-z0-9-]+\ [0-9a-f]{12}$ ]]
}
worker_census() {
    inside ps -eo pid=,args= | awk '$2=="/usr/local/lib/woltspace-stock-fixture/codex" && $3=="app-server" {print $1}'
}
refused_policy() {
    local code=0 name attempt row conversation
    post /sessions/new/lodge '{"wolt":"delta","prompt":"Read own folder."}' >/dev/null &
    pid=$!
    wait_for failed_bridge
    read -r name attempt <<<"$failed"
    wait "$pid" || code=$?
    pid=
    (( code == 22 ))
    row=$(api "/sessions/$name")
    [[ $(field status <<<"$row") == stopped && $(field stop_reason <<<"$row") == launch_failed ]]
    python3 -c 'import json,sys; row=json.load(sys.stdin); assert not row.get("launching") and not row.get("stock_attempt")' <<<"$row"
    conversation=$(field harness_session_id <<<"$row")
    inside sh -ec 'test ! -e "/run/woltspace-engine/$1/$2"' sh "$delta_id" "$conversation"
    [[ $(docker exec --user node "$container" /opt/woltspace/tools/woltspace/bin/python -I -c '
import sys
from woltspace.protected_launcher import _receipt
print(_receipt(*sys.argv[1:], 1).get("result", ""))' "$name" "$attempt") == no-owned-launch ]]
    [[ $(worker_census) == "$workers" ]]
}
phase=folders-refusal
workers=$(worker_census)
[[ $(wc -l <<<"$workers") == 2 ]]
folder_tmux set-option -gw remain-on-exit on
write_policy <<< '['
refused_policy
printf '{"%s":["%s"]}\n' "$delta_id" "$missing_id" | write_policy
refused_policy
write_policy <<< '{}'
inside chown 991:991 "$folder_policy"
refused_policy
folder_tmux set-option -gw remain-on-exit off

phase=folders-recovery
write_policy <<< '{}'
d=$(post /sessions/new/lodge '{"wolt":"delta","prompt":"Read own folder."}' | field name)
d_pane=$(api "/sessions/$d" | field runtime pane_id)
# Delta is a separate recovery principal and may only read its own token.
wait_for shows "$d_pane" 'Folder token folder-delta.' 1
folder_stop "$d"
folder_stop "$b"
folder_stop "$a"
[[ -z $(worker_census) ]]
accepts 0
docker stop --time 15 "$container"
echo 'PASS private folders through ordinary lodge' >&3
