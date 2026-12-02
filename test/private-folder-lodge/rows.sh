# Sourced by the disposable protected pilot harness after isolated boot (stock-pilot folders).
# Private folders through the broker service: ordinary stock workers use wolt-folder on their own
# bound channel; the broker's volume stays closed to every worker and ordinary uid. Synthetic only.
phase=folders-preflight
store=/var/lib/woltspace-private-folders
alpha_id=$(field id <<<"$alpha_enrollment")
beta_id=$(field id <<<"$beta_enrollment")
[[ $alpha_id =~ ^p-[0-9a-f]{32}$ && $beta_id =~ ^p-[0-9a-f]{32}$ && $alpha_id != "$beta_id" ]]
[[ $(inside stat -c '%U:%G %a' /usr/bin/wolt-folder) == 'root:root 755' ]]  # the shipped helper
[[ $(inside stat -c '%u:%g %a' "$store") == '990:990 700' ]]  # handed to the broker at startup
[[ $(admin provision alpha) == "{\"result\": \"ok\", \"id\": \"$alpha_id\"}" ]]
[[ $(inside stat -c '%u:%g %a' "$store/$alpha_id") == '990:990 700' ]]
denied_outside() {  # real uid separation: the worker uid and the ordinary node uid, unfenced
    local who
    for who in 991:991 node; do
        if docker exec -u "$who" "$container" ls "$store"; then return 1; fi
        if docker exec -u "$who" "$container" stat "$store/$alpha_id"; then return 1; fi
        if docker exec -u "$who" "$container" chmod 700 "$store"; then return 1; fi
        if docker exec -u "$who" "$container" sh -c "cat $store/*/notes/plan.md"; then return 1; fi
    done
}

folder_post() {
    local route=$1 prompt=$2
    post "$route" "$(python3 -c 'import json,sys; print(json.dumps({"prompt":sys.argv[1]}))' "$prompt")" >/dev/null
}
folder_turn() {  # one more turn in the same running session, and its exact reply line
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
folder_resume() {  # stop, then resume the same thread with a first prompt; a fresh binding and snapshot
    local session=$1 prompt=$2 reply=$3 thread
    thread=$(inside cat "$(state_of "$session")/control/thread")
    folder_stop "$session"
    folder_post "/sessions/$session/resume" "$prompt"
    resumed_pane=$(api "/sessions/$session" | field runtime pane_id)
    wait_for shows "$resumed_pane" "$reply" 1
    [[ $(inside cat "$(state_of "$session")/control/thread") == "$thread" ]]
}
worker_census() {
    inside ps -eo pid=,args= | awk '$2=="/usr/local/lib/woltspace-stock-fixture/codex" && $3=="app-server" {print $1}'
}

phase=folders-create-cli
request_id=af42af42af42af42af42af42af42af42
create_ordinary() {
    docker exec --user node "$container" env -i \
        PATH=/workspace/woltspace/container/bin:/usr/local/bin:/usr/bin:/bin \
        HOME=/home/node WOLTSPACE_FEATURE_ISOLATION=true \
        WOLTSPACE_DIR=/workspace/woltspace WOLTSPACE_WOLTS_DIR=/workspace/wolts \
        /workspace/woltspace/container/bin/create-creature-wolt epsilon beaver --request "$request_id"
}
if pending=$(create_ordinary); then
    phase=folders-create-pending
elif [[ $(field result <<<"$pending" 2>/dev/null) == unavailable ]]; then
    phase=folders-create-broker
    false
else
    false
fi
[[ $(field status <<<"$pending") == pending ]]
code=$(field code <<<"$pending")
phase=folders-create-approval
fingerprint=$(admin review "$code" | field fingerprint)
approved=$(admin approve "$code" "$fingerprint")
auto_id=$(field id <<<"$approved")
[[ $(field status <<<"$approved") == approved && $auto_id =~ ^p-[0-9a-f]{32}$ ]]
inside test ! -e "$store/$auto_id"
phase=folders-create-replay
created=$(create_ordinary)
phase=folders-create-volume
[[ $(field status <<<"$created") == scaffolded && $(field id <<<"$created") == "$auto_id" ]]
[[ -z $(worker_census) ]]
inside test -d "$store/$auto_id"
inside test ! -L "$store/$auto_id"
[[ $(inside stat -c '%u:%g %a' "$store/$auto_id") == '990:990 700' ]]
phase=folders-create-launch
docker exec --user node "$container" curl --noproxy '*' -fsS --max-time 25 \
    -X PATCH -H 'content-type: application/json' -d '{"harness":"codex"}' \
    http://127.0.0.1:7777/wolts/epsilon/settings
auto_session=$(post /sessions/new/lodge '{"wolt":"epsilon","prompt":"Read the marker."}' | field name)
auto_pane=$(api "/sessions/$auto_session" | field runtime pane_id)
auto_state=$(state_of "$auto_session")
[[ $auto_state == /run/woltspace-engine/"$auto_id"/* ]]
auto_marker=$(inside cat "$auto_state/home/workspace/marker.txt")
[[ $auto_marker =~ ^pilot-marker-[0-9a-f]{16}$ ]]
wait_for shows "$auto_pane" "Pilot marker read. $auto_marker" 1
folder_stop "$auto_session"
[[ -z $(worker_census) ]]
echo 'PASS ordinary create automatically provisioned a service-owned folder before launch' >&3

phase=folders-own
a=$(post /sessions/new/lodge '{"wolt":"alpha","prompt":"Make notes."}' | field name)
b=$(post /sessions/new/lodge '{"wolt":"beta","prompt":"Read shared note."}' | field name)
a_pane=$(api "/sessions/$a" | field runtime pane_id)
b_pane=$(api "/sessions/$b" | field runtime pane_id)
wait_for shows "$a_pane" 'Folder said plan-v1.' 1
wait_for shows "$b_pane" 'Folder said invalid.' 1  # no share is bound to this launch
folder_identity "$a"
folder_identity "$b"
folder_turn "$a" "$a_pane" 'Probe the store.' 'Folder said closed.'  # fenced worker: no path into the store
folder_turn "$a" "$a_pane" 'Edit the workspace.' 'Folder said edited.'  # ordinary files keep touch, chmod, git
folder_turn "$a" "$a_pane" 'Tidy notes.' 'Folder said tidied.'  # own mkdir, put, mv, rm through the tool child
[[ $(inside stat -c '%u:%g %a' "$store/$alpha_id/notes/plan.md") == '990:990 600' ]]
denied_outside

phase=folders-share
ok share alpha notes beta
folder_turn "$b" "$b_pane" 'Read shared note.' 'Folder said invalid.'  # a new share waits for the next launch
folder_resume "$b" 'Read shared note.' 'Folder said plan-v1.'
b_pane=$resumed_pane
folder_turn "$b" "$b_pane" 'List shares.' 'Folder said @1 alpha notes.'
folder_turn "$a" "$a_pane" 'Replace note.' 'Folder said plan-v2.'
folder_turn "$b" "$b_pane" 'Read shared note.' 'Folder said plan-v2.'  # live: the same recipient session
folder_turn "$b" "$b_pane" 'Write shared note.' 'Folder said denied.'
folder_turn "$b" "$b_pane" 'Change the share.' 'Folder said denied.'  # mkdir, mv and rm with a share number
folder_turn "$b" "$b_pane" 'Read the sibling.' 'Folder said invalid.'
folder_turn "$a" "$a_pane" 'Read a directory many times.' 'Folder said plan-v2.'  # refused reads hold nothing
folder_turn "$b" "$b_pane" 'Notice then read.' 'Folder said plan-v2.'  # a definite word beside a notice in flight
folder_turn "$b" "$b_pane" 'Send the notice.' 'Folder said denied.'  # beta holds no notice grant: still answered
folder_turn "$b" "$b_pane" 'Read shared note.' 'Folder said plan-v2.'  # and the next folder request still works
folder_turn "$b" "$b_pane" 'Probe the store.' 'Folder said closed.'
folder_turn "$a" "$a_pane" 'Move shared folder.' 'Folder said shared.'  # a bound share root stays put
[[ $(inside cat "$store/$alpha_id/notes/plan.md") == plan-v2 ]]
denied_outside

phase=folders-revoke
ok unshare alpha notes beta
folder_turn "$b" "$b_pane" 'Read shared note.' 'Folder said denied.'  # revoked for the running session too
folder_turn "$b" "$b_pane" 'List shares.' 'Folder said none.'
folder_resume "$b" 'Read shared note.' 'Folder said invalid.'
b_pane=$resumed_pane
folder_turn "$a" "$a_pane" 'Read own note.' 'Folder said plan-v2.'

phase=folders-teardown
[[ $(wc -l <<<"$(worker_census)") == 2 ]]
folder_stop "$b"
folder_stop "$a"
[[ -z $(worker_census) ]]
accepts 0
denied_outside
docker stop --time 15 "$container"
echo 'PASS private folders through the broker service' >&3
