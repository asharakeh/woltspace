#!/usr/bin/env bash
# Exact native service setup and removal on a fresh disposable systemd VM.
set -Eeuo pipefail
umask 022

preflight_refused() {
    printf '::error::broker-smoke phase=preflight line=%s\n' "$1"
    exit 1
}

if [[ ${GITHUB_ACTIONS:-} != true || $(cat /proc/1/comm) != systemd || $(id -un) != runner ]]; then
    echo "This fixture requires a disposable hosted systemd runner."
    preflight_refused "$LINENO"
fi

unit=woltspace-isolation.service
config=/etc/woltspace
install_root=/opt/woltspace
python=$install_root/bin/python
bootstrap=$config/native-bootstrap.py
phase=preflight line=0 files=0 service_attempted=0 fixture= occupant= opt_state= opt_device= opt_inode=
restore_image= restore_image_owned=0
scenario=${1:-lifecycle}
archive_members=(woltspace-backup-native-disposable.tar.gz.age protected-native-disposable.tar.gz.age protected.sha256)
if [[ $scenario == lifecycle && $# == 3 ]]; then
    transfer=$2 seed=$3
    [[ $(git rev-parse HEAD) == "${seed#*:}" ]] || preflight_refused "$LINENO"
    [[ $transfer = /* && -d $transfer && ! -L $transfer ]] || preflight_refused "$LINENO"
    for member in "${archive_members[@]}" source-boot.sha256; do
        [[ -f $transfer/$member && ! -L $transfer/$member && -s $transfer/$member ]] || preflight_refused "$LINENO"
    done
    source_boot=$(<"$transfer/source-boot.sha256")
    destination_boot=$(/usr/bin/python3 -IBS test/native-service-fixture/transport.py boot "$seed")
    [[ $source_boot =~ ^[0-9a-f]{64}$ && $source_boot != "$destination_boot" ]] || preflight_refused "$LINENO"
    echo 'PASS source and destination ran on different hosted kernel boots'
elif [[ ( $scenario == migration || $scenario == home-migration ) && $# == 2 ]]; then
    seed=$2
    [[ $(git rev-parse HEAD) == "${seed#*:}" ]] || preflight_refused "$LINENO"
elif [[ $scenario != inventory || $# != 1 ]]; then
    preflight_refused "$LINENO"
fi
run() { sudo -n env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c 'umask 022; exec "$@"' sh "$@"; }
control() { run /usr/bin/systemctl "$@"; }
product() { run /usr/bin/python3 -IBS "$bootstrap" "$@"; }

change_opt_acls() {
    run /usr/bin/python3 -IBS test/native-service-fixture/opt-acls.py "$1" "$opt_device" "$opt_inode" "$opt_state"
}

owned_roots=("$config" "$install_root" /var/lib/woltspace-node /var/lib/woltspace-secrets
    /var/lib/woltspace-private-folders /var/lib/woltspace-workspaces /var/lib/woltspace-broker
    /run/woltspace-shared /run/woltspace-broker /run/woltspace-engine /run/woltspace-owner
    /usr/local/lib/woltspace-stock-fixture /var/lib/woltspace-migration /var/lib/woltspace-secrets-custody)
owned_files=(/run/woltspace-launch.sock "/etc/systemd/system/$unit"
    /etc/sysusers.d/woltspace-isolation.conf /etc/tmpfiles.d/woltspace-isolation.conf)
if [[ $scenario == migration || $scenario == home-migration ]]; then
    owned_files+=(/usr/bin/age /usr/bin/age-keygen)
fi
ordinary_live=0
homecmd() {
    env -i HOME=/home/runner PATH=/usr/local/lib/woltspace-stock-fixture:/usr/bin:/bin \
        LANG=C.UTF-8 "$python" -IB "$@"
}
if [[ $scenario == home-migration ]]; then
    [[ $(getent passwd runner | cut -d: -f6) == /home/runner ]] || preflight_refused "$LINENO"
    owned_roots+=(/home/runner/.woltspace /home/runner/.codex)
fi
owned_accounts=(woltspace-node woltspace-broker woltspace-worker woltspace-owner-bridge)
for path in "${owned_roots[@]}" "${owned_files[@]}"; do
    [[ ! -e $path && ! -L $path ]] || preflight_refused "$LINENO"
done
for name in "${owned_accounts[@]}"; do
    if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then preflight_refused "$LINENO"; fi
done

cleanup() {
    local status=$? index name removed=1
    trap - EXIT
    trap - ERR
    set +e
    if [[ -n $occupant ]]; then
        kill "$occupant" 2>/dev/null
        wait "$occupant" 2>/dev/null
    fi
    if (( restore_image_owned )) && docker image inspect "$restore_image" >/dev/null 2>&1; then
        if ! docker image rm "$restore_image" >/dev/null 2>&1; then
            printf '::error::broker-smoke phase=restore-image-cleanup line=%s\n' "$LINENO"
            status=1
        fi
    fi
    if (( files )); then
        if (( ordinary_live )); then
            if ! homecmd -m woltspace stop >/dev/null 2>&1; then status=1; fi
        fi
        if (( service_attempted )); then
            control stop "$unit" >/dev/null 2>&1
            if control is-active --quiet "$unit"; then
                printf '::error::broker-smoke phase=cleanup-active line=%s\n' "$LINENO"
                exit 1
            fi
            control disable "$unit" >/dev/null 2>&1
        fi
        run rm -f -- "${owned_files[@]}"
        run rm -rf -- "${owned_roots[@]}"
        if (( service_attempted )); then control daemon-reload; fi
        for index in "${!owned_accounts[@]}"; do
            name=${owned_accounts[index]}
            if (( service_attempted )); then
                if getent passwd "$name" >/dev/null; then run /usr/sbin/userdel "$name" >/dev/null 2>&1; fi
                if getent group "$name" >/dev/null; then run /usr/sbin/groupdel "$name" >/dev/null 2>&1; fi
            fi
            if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then
                printf '::error::broker-smoke phase=cleanup-account-%s line=%s\n' "$index" "$LINENO"
                status=1
                removed=0
            fi
        done
        for index in "${!owned_roots[@]}"; do
            if [[ -e ${owned_roots[index]} || -L ${owned_roots[index]} ]]; then
                printf '::error::broker-smoke phase=cleanup-owned-root-%s line=%s\n' "$index" "$LINENO"
                status=1
                removed=0
            fi
        done
        for index in "${!owned_files[@]}"; do
            if [[ -e ${owned_files[index]} || -L ${owned_files[index]} ]]; then
                printf '::error::broker-smoke phase=cleanup-owned-file-%s line=%s\n' "$index" "$LINENO"
                status=1
                removed=0
            fi
        done
    fi
    if [[ -n $opt_state && -e $opt_state ]]; then
        if (( ! removed )); then
            printf '::error::broker-smoke phase=opt-acl-restore-skipped line=%s\n' "$LINENO"
        elif ! change_opt_acls restore; then
            printf '::error::broker-smoke phase=opt-acl-restore-failed line=%s\n' "$LINENO"
            status=1
            removed=0
        fi
    fi
    if [[ -n $fixture && $removed == 1 ]]; then
        run rm -rf -- "$fixture"
        if [[ -e $fixture || -L $fixture ]]; then status=1; removed=0; fi
    fi
    if (( status )); then
        printf '::error::broker-smoke phase=%s line=%s\n' "$phase" "$line"
    else
        echo 'PASS native service fixture cleanup'
    fi
    exit "$status"
}
trap 'line=$LINENO' ERR
trap cleanup EXIT
trap 'line=$LINENO; exit 1' INT TERM

phase=build-directories
fixture=$(run mktemp -d /var/lib/native-service-fixture.XXXXXX)
run chmod 0755 "$fixture"
run install -d -m 0755 -o runner "$fixture/build"

phase=opt-acl
[[ -d /opt && ! -L /opt && $(stat -c '%u:%g' -- /opt) == 0:0 ]]
read -r opt_device opt_inode < <(stat -c '%d %i' -- /opt)
opt_state=$fixture/opt-acls.json
change_opt_acls normalize
[[ ! -e $install_root && ! -L $install_root ]]
/usr/bin/python3 -IBS test/native-service-fixture/check-host-anchors.py

phase=build-venv
/usr/bin/python3 -m venv "$fixture/build/venv"
phase=build-wheel
"$fixture/build/venv/bin/python" -m pip --disable-pip-version-check wheel --wheel-dir "$fixture/build/wheels" .
files=1
phase=install-venv
run install -d -m 0755 -o root -g root "$install_root"
phase=venv-root-acl
run /usr/bin/python3 -IBS - <<'PY'
import os
import stat

fd = os.open("/opt/woltspace", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
acl_names = {"system.posix_acl_default", "system.posix_acl_access"}
try:
    info = os.fstat(fd)
    assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o755)
    assert not os.listdir(fd)
    for name in acl_names.intersection(os.listxattr(fd)):
        os.removexattr(fd, name)
    assert not acl_names.intersection(os.listxattr(fd))
    assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o755
finally:
    os.close(fd)
PY
phase=install-venv
run /usr/bin/python3 -m venv "$install_root"
phase=install-wheel
run "$python" -IB -m pip --disable-pip-version-check install --no-index --find-links "$fixture/build/wheels" woltspace

phase=enrollment
run install -d -m 0755 "$config" "$fixture/lodge" "$fixture/lodge/wolts" "$fixture/lodge/shared"
run install -m 0644 src/woltspace/native_bootstrap.py "$bootstrap"
run /usr/bin/python3 -IB - "$fixture/lodge" "$scenario" <<'PY'
import json
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
shared = root / "shared"
info = shared.stat()
config = {
    "schema": 1, "lodge_id": "2" * 32, "operator": "runner", "data_root": str(root),
    "managed_prefix": str(root / "wolts"), "cover": str(root),
    "workspaces": "/var/lib/woltspace-workspaces", "communal": str(shared),
    "communal_identity": [info.st_dev, info.st_ino, info.st_uid, info.st_gid],
    "communal_read_only": True, "owner_port": 882,
}
if sys.argv[2] == "home-migration":
    home = Path("/home/runner")
    config.update(schema=2, cover=str(home), logical_prefix=str(home / ".woltspace/wolts"))
os.umask(0o077)
Path("/etc/woltspace/isolation.json").write_text(json.dumps(config), encoding="utf-8")
marker = Path("/etc/woltspace/stock-fixture")
marker.write_text("stock-fixture\n", encoding="utf-8")
marker.chmod(0o644)  # the enrolled node reads this static marker at launch-open
PY

phase=unsafe-package
unsafe=$install_root/lib/writable-fixture.pth
run install -m 0664 /dev/null "$unsafe"
if [[ $scenario == inventory ]]; then
    result=0
    product check-mode || result=$?
    [[ $result == 255 ]]
else
    service_attempted=1
    if product setup; then false; fi
fi
[[ ! -e /etc/systemd/system/$unit && ! -e /run/woltspace-launch.sock ]]
run rm -- "$unsafe"
echo 'PASS group-writable installed Python tree refuses before service setup'

phase=installed-tree-inventory
/usr/bin/python3 -IBS test/native-service-fixture/check-host-anchors.py
run /usr/bin/python3 -IBS test/native-service-fixture/check-host-anchors.py installed-tree
if [[ -L $install_root/bin/𝜋thon ]]; then
    printf '::notice::broker-smoke phase=venv-python-alias line=%s\n' "$LINENO"
fi
if [[ $scenario == inventory ]]; then exit 0; fi

phase=bootstrap-check
mode_status=0
mode_output=$(run env WOLTSPACE_NATIVE_FIXTURE_DIAGNOSTICS=1 /usr/bin/python3 -IBS "$bootstrap" check-mode 2>&1) ||
    mode_status=$?
if [[ $mode_status != 1 || -n $mode_output ]]; then
    case "$mode_output" in
        "Native Python installation is unavailable (tree-owner)") phase=bootstrap-owner ;;
        "Native Python installation is unavailable (tree-mode)") phase=bootstrap-mode ;;
        "Native Python installation is unavailable (tree-acl)") phase=bootstrap-acl ;;
        "Native Python installation is unavailable (ancestor-type)") phase=bootstrap-ancestor ;;
        "Native Python installation is unavailable (root-type)") phase=bootstrap-root ;;
        "Native Python installation is unavailable (system-python)") phase=bootstrap-system-python ;;
        "Native Python installation is unavailable (link-parent)") phase=bootstrap-link-parent ;;
        "Native Python installation is unavailable (link-escape)") phase=bootstrap-link-escape ;;
        "Native Python installation is unavailable (link-target)") phase=bootstrap-link-target ;;
        "Native Python installation is unavailable (tree-type)") phase=bootstrap-file-type ;;
        "Native Python installation is unavailable (venv-python)") phase=bootstrap-venv-python ;;
        "Native Python installation is unavailable (settings-type)") phase=bootstrap-settings-type ;;
        "Native Python installation is unavailable (settings-size)") phase=bootstrap-settings-size ;;
        "Native Python installation is unavailable (settings-format)") phase=bootstrap-settings-format ;;
        "Native Python installation is unavailable (settings-home)") phase=bootstrap-settings-home ;;
        "Native Python installation is unavailable (settings-site)") phase=bootstrap-settings-site ;;
        "Native Python installation is unavailable (self-file)") phase=bootstrap-self-file ;;
        "Native Python installation is unavailable (unclassified)") phase=bootstrap-unclassified ;;
        *) phase=bootstrap-unknown-status ;;
    esac
    false
fi

phase=host-check
if ! host_report=$(run "$python" -IB -m woltspace isolation-host-check --json); then
    printf '%s' "$host_report" | /usr/bin/python3 -IBS test/native-service-fixture/report-host-check.py
    false
fi

install_stock_assets() {
phase=stock-assets
stock=/usr/local/lib/woltspace-stock-fixture
mkdir "$fixture/build/stock"
bash test/ordinary-stock-fixture/fetch-codex.sh "$fixture/build/release.tgz" "$fixture/build/stock" >/dev/null
run install -d -m 0755 "$stock"
run install -m 0555 "$fixture/build/stock/codex" "$fixture/build/stock/codex-code-mode-host" "$stock"
run install -m 0644 test/ordinary-stock-fixture/fence.py test/ordinary-stock-fixture/lane.py "$stock"
stock_worker_source | run install -m 0644 /dev/stdin "$stock/worker.py"
run install -m 0644 test/native-service-fixture/stock-turn.py "$fixture/stock-turn.py"

}

stock_worker_source() {
    cat test/ordinary-stock-fixture/worker.py
    cat <<'PY'

COMMANDS["reuse"] = (
    "test \"$(cat note)\" = 'synthetic restored workspace payload' && "
    "printf 'restored stock turn\\n' > restored-stock"
)
COMMANDS["resume"] = (
    'test "$(pwd -P)" = /home/runner/.woltspace/wolts/alpha/project || { echo fail-cwd; exit 41; }; '
    "if test -e remove-me || test -L remove-me; then rm -- remove-me || { echo fail-delete; exit 42; }; fi; "
    "test ! -e remove-me && test ! -L remove-me || { echo fail-delete; exit 42; }; "
    "printf 'protected edit\\n' > continued || { echo fail-write; exit 43; }; "
    "test \"$(cat continued)\" = 'protected edit' || { echo fail-readback; exit 44; }; "
    "printf 'home-resume-edit-ok\\n'"
)
COMMAND_MARKERS["resume"] = "home-resume-edit-ok"
COMMAND_DIAGNOSTICS["resume"] = {
    "fail-cwd": "cwd", "fail-delete": "delete", "fail-write": "write", "fail-readback": "readback",
}
PY
}

install_migration_age() {
    phase=migration-age
    restore_image=native-service-migration-${fixture##*.}:fixture
    restore_image=${restore_image,,}
    if docker image inspect "$restore_image" >/dev/null 2>&1; then false; fi
    restore_image_owned=1
    git archive HEAD | docker build --platform linux/amd64 --file test/native-role-archive-fixture/Dockerfile \
        --tag "$restore_image" - >/dev/null 2>&1
    for tool in age age-keygen; do
        docker run --rm --network none --user 0:0 --entrypoint /bin/cat "$restore_image" "/usr/bin/$tool" |
            run install -m 0755 /dev/stdin "/usr/bin/$tool"
    done
    run install -d -m 0700 "$fixture/archive-key"
    /usr/bin/python3 -IBS test/native-service-fixture/transport.py identity "$seed" |
        run install -m 0600 /dev/stdin "$fixture/archive-key/fixture.age"
    recipient=$(run /usr/bin/age-keygen -y "$fixture/archive-key/fixture.age")
    [[ $recipient =~ ^age1[0-9a-z]{58}$ ]]
    printf '%s\n' "$recipient" | run install -m 0644 /dev/stdin "$fixture/recipient"

}

if [[ $scenario == migration ]]; then
    migrate_vm() { run "$python" -IB test/native-service-fixture/migration-vm.py "$1" "$fixture"; }
    migrate() {
        run "$python" -IB -m woltspace isolation-service migrate \
            --identity "$fixture/archive-key/fixture.age" --recipient "$recipient"
    }
    phase=migration-populated-setup
    run install -d -m 0755 "$fixture/lodge/wolts/alpha"
    if product setup; then false; fi
    if control is-enabled --quiet "$unit"; then false; fi
    [[ ! -e /run/woltspace-launch.sock ]]
    run rmdir "$fixture/lodge/wolts/alpha"
    echo 'PASS setup refuses a populated ordinary lodge before enabling the service'

    install_migration_age

    phase=migration-populate
    migrate_vm populate

    phase=migration-live-node
    run /usr/sbin/runuser --user woltspace-node -- /bin/sleep 120 &
    occupant=$!
    for _ in {1..50}; do
        if pgrep -u woltspace-node -x sleep >/dev/null; then break; fi
        sleep .1
    done
    pgrep -u woltspace-node -x sleep >/dev/null
    if migrate; then false; fi
    migrate_vm unmigrated
    run /usr/bin/pkill -u woltspace-node -x sleep
    wait "$occupant" || true; occupant=
    for _ in {1..50}; do if ! pgrep -u woltspace-node >/dev/null; then break; fi; sleep .1; done
    if pgrep -u woltspace-node >/dev/null; then false; fi
    echo 'PASS migrate refuses while a lodge session process is live'

    phase=migration-live-control-plane
    lock=$fixture/lodge/wolts/.space/platform/control-plane.lock
    run install -d -m 0700 -o woltspace-node -g woltspace-node "${lock%/*}"
    run /usr/sbin/runuser --user woltspace-node -- /usr/bin/touch "$lock"
    # Held by a non-node process, so only the control-plane lock check can refuse this run.
    run /usr/bin/python3 -IBS -c '
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_NOFOLLOW)
fcntl.flock(fd, fcntl.LOCK_EX)
held = os.open(sys.argv[2], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
os.write(held, str(os.getpid()).encode())
os.close(held)
time.sleep(120)
' "$lock" "$fixture/lock-held" &
    occupant=$!
    for _ in {1..50}; do if run test -s "$fixture/lock-held"; then break; fi; sleep .1; done
    holder=$(run cat "$fixture/lock-held")
    [[ $holder =~ ^[0-9]+$ ]]
    if migrate; then false; fi
    migrate_vm unmigrated
    run kill "$holder"  # the exact holder pid; $! is only the backgrounded shell function
    wait "$occupant" || true; occupant=
    run rm -f -- "$fixture/lock-held"
    echo 'PASS migrate refuses while the ordinary control plane holds its lock'

    phase=migration-kill-capture
    migrate_vm kill-capture
    echo 'PASS a capture killed with partial members left stays fenced with no intent'
    phase=migration-interrupt-stage
    migrate_vm interrupt-stage
    phase=migration-changed-inventory
    memory=$fixture/lodge/wolts/alpha/wolt/memory/context.md
    original=$(run cat "$memory")
    printf 'edited after the pair was pinned\n' | run /usr/sbin/runuser --user woltspace-node -- /usr/bin/tee "$memory" >/dev/null
    if migrate; then false; fi
    printf '%s\n' "$original" | run /usr/sbin/runuser --user woltspace-node -- /usr/bin/tee "$memory" >/dev/null
    echo 'PASS an interrupted migration stays fenced and refuses a changed inventory'

    phase=migration-kill-cursor-zero
    migrate_vm kill-cursor-zero
    # What host preparation and a reboot do: tmpfiles recreates the empty store at the install name.
    run /usr/bin/systemd-tmpfiles --create /etc/tmpfiles.d/woltspace-isolation.conf
    migrate_vm recreated-destination
    echo 'PASS a kill after the journal and before the first move leaves a retry the recreated store'
    phase=migration-interrupt-promotion
    migrate_vm interrupt-promotion
    phase=migration-retry
    migrate
    migrate
    phase=migration-verify
    migrate_vm verify
    echo 'PASS retry commits one generation with stable IDs, private bytes, catalogs and shared state retained'

    phase=migration-flag-off
    product setup
    mode_status=0
    product check-mode || mode_status=$?
    [[ $mode_status == 1 ]]
    if control is-active --quiet "$unit"; then false; fi
    start_status=0
    start_output=$(run /usr/sbin/runuser --user woltspace-node -- /usr/bin/env -i PATH=/usr/bin:/bin \
        HOME=/var/lib/woltspace-node WOLTSPACE_WOLTS_DIR="$fixture/lodge/wolts" \
        "$python" -IB -m woltspace start --json) || start_status=$?
    [[ $start_status == 1 ]]
    grep -Fq 'native isolation requires the enrolled supervisor' <<<"$start_output"
    if curl -fsS --max-time 2 http://127.0.0.1:7777/health >/dev/null 2>&1; then false; fi
    echo 'PASS setup accepts the migrated lodge and both startup modes stay closed with isolation off'

    phase=migration-protected-start
    printf 'WOLTSPACE_FEATURE_ISOLATION=true\n' | run install -m 0600 /dev/stdin "$config/isolation-mode"
    control start "$unit"
    control is-active --quiet "$unit"
    curl -fsS --max-time 3 http://127.0.0.1:7777/health | python3 -IB -c '
import json, sys
health = json.load(sys.stdin)
assert health["ok"] is True and health["wolts_dir"] == sys.argv[1]
' "$fixture/lodge/wolts"
    control stop "$unit"
    echo 'PASS the protected service admits the committed migration'
    exit 0
fi

if [[ $scenario == home-migration ]]; then
    service_attempted=1
    install_migration_age
    install_stock_assets
    phase=home-migration-enrollment
    run "$python" -IB -c 'from woltspace.native_systemd import prepare_host; prepare_host()'
    run chown woltspace-node:woltspace-node "$fixture/lodge/wolts"
    run chmod 0700 "$fixture/lodge/wolts"

    phase=home-migration-seed
    homecmd test/native-service-fixture/home-migration-vm.py seed
    migrate_home() {
        run "$python" -IB -m woltspace isolation-service "$1" \
            --identity "$fixture/archive-key/fixture.age" --recipient "$recipient"
    }
    phase=home-migration-ordinary-start
    ordinary_live=1
    homecmd -m woltspace start --json
    phase=home-migration-ordinary-health
    curl -fsS --max-time 3 http://127.0.0.1:7777/health >/dev/null
    phase=home-migration-live-source-refusal
    if migrate_home migrate; then false; fi
    phase=home-migration-ordinary-stop
    homecmd -m woltspace stop
    ordinary_live=0

    phase=home-migration-retry
    run "$python" -IB test/native-service-fixture/migration-vm.py kill-capture "$fixture"
    run "$python" -IB test/native-service-fixture/migration-vm.py kill-cursor-zero "$fixture"
    migrate_home migrate
    migrate_home migrate
    if homecmd -m woltspace start --json; then ordinary_live=1; false; fi

    phase=home-migration-protected-use
    printf 'WOLTSPACE_FEATURE_ISOLATION=true\n' | run install -m 0600 /dev/stdin "$config/isolation-mode"
    control start "$unit"
    curl -fsS --max-time 3 http://127.0.0.1:7777/health >/dev/null
    if ! run /usr/sbin/runuser --user woltspace-node -- "$python" -IB "$fixture/stock-turn.py" "$fixture/lodge/wolts" migration; then
        run "$python" -IB test/native-service-fixture/migration-vm.py report-tool-phase "$fixture"
        control stop "$unit"
        run "$python" -IB test/native-service-fixture/migration-vm.py report-protected-edit "$fixture"
        false
    fi
    control stop "$unit"
    phase=home-protected-edit-first
    run "$python" -IB test/native-service-fixture/migration-vm.py verify-protected-edit "$fixture"
    run "$python" -IB test/native-service-fixture/migration-vm.py evict-history "$fixture"
    control start "$unit"
    if ! run /usr/sbin/runuser --user woltspace-node -- "$python" -IB "$fixture/stock-turn.py" "$fixture/lodge/wolts" migration; then
        run "$python" -IB test/native-service-fixture/migration-vm.py report-tool-phase "$fixture"
        control stop "$unit"
        run "$python" -IB test/native-service-fixture/migration-vm.py report-protected-edit "$fixture"
        false
    fi
    control stop "$unit"
    phase=home-protected-edit-restart
    run "$python" -IB test/native-service-fixture/migration-vm.py verify-protected-edit "$fixture"

    phase=home-undo-switch-off
    run /usr/bin/python3 -IB -c '
import os, stat, sys

mode = b"WOLTSPACE_FEATURE_ISOLATION=false\n"
with os.fdopen(os.open(sys.argv[1], os.O_RDWR | os.O_NOFOLLOW), "r+b") as stream:
    info = os.fstat(stream.fileno())
    assert stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid, info.st_nlink) == (0, 0, 1)
    assert stat.S_IMODE(info.st_mode) == 0o600
    stream.write(mode)
    stream.truncate()
    stream.flush()
    os.fsync(stream.fileno())
    stream.seek(0)
    assert stream.read() == mode and stat.S_IMODE(os.fstat(stream.fileno()).st_mode) == 0o600
' "$config/isolation-mode"
    phase=home-undo-ordinary-conflict
    original=/home/runner/.woltspace/wolts/alpha/project/remove-me
    printf 'independent ordinary edit' >"$original"
    if migrate_home undo; then false; fi
    run "$python" -IB test/native-service-fixture/migration-vm.py verify-undo-conflict "$fixture"
    [[ $(cat "$original") == 'independent ordinary edit' ]]
    printf 'before conversion deletion' >"$original"
    phase=home-undo-rollout-conflict
    mapfile -t rollouts < <(find /home/runner/.codex/sessions -name 'rollout-*.jsonl' -type f)
    [[ ${#rollouts[@]} == 1 ]]
    rollout=${rollouts[0]}
    before_size=$(stat -c '%s' -- "$rollout")
    printf 'independent rollout edit' >>"$rollout"
    if migrate_home undo; then false; fi
    run "$python" -IB test/native-service-fixture/migration-vm.py verify-undo-conflict "$fixture"
    [[ $(tail -c 24 "$rollout") == 'independent rollout edit' ]]
    truncate -s "$before_size" -- "$rollout"
    phase=home-undo-interruption
    run "$python" -IB test/native-service-fixture/migration-vm.py kill-undo "$fixture"
    phase=home-undo-retry
    migrate_home undo
    migrate_home undo
    phase=home-undo-readback
    run "$python" -IB test/native-service-fixture/migration-vm.py verify-undo "$fixture"
    phase=home-migration-restored-start
    ordinary_live=1
    if ! restored_start=$(homecmd -m woltspace start --json); then
        phase=$(/usr/bin/python3 -IB -c '
import json, sys

try:
    result = json.load(sys.stdin)
except ValueError:
    result = {}
state = result.get("state") if isinstance(result, dict) else None
error = result.get("error") if isinstance(result, dict) else None
checks = result.get("checks", []) if isinstance(result, dict) else []
phase = {
    "conflict": "home-restored-port-conflict",
    "doctor-failed": "home-restored-doctor",
    "failed": "home-restored-child-exit",
    "starting": "home-restored-health-timeout",
}.get(state, "home-restored-start-unknown") if isinstance(state, str) else "home-restored-start-unknown"
if error == "native isolation requires the enrolled supervisor":
    phase = "home-restored-start-guard"
elif state == "doctor-failed" and isinstance(checks, list) and any(
    check.get("status") == "fail" and check.get("name") == "port"
    for check in checks if isinstance(check, dict)
):
    phase = "home-restored-doctor-port"
print(phase)
' <<<"$restored_start")
        false
    fi
    phase=home-restored-http-health
    curl -fsS --max-time 3 http://127.0.0.1:7777/health >/dev/null
    phase=home-restored-content
    homecmd test/native-service-fixture/home-migration-vm.py verify
    phase=home-restored-stop
    homecmd -m woltspace stop
    ordinary_live=0
    echo 'PASS default-home migration, protected resume across restart, and ordinary undo'
    exit 0
fi

legacy_accounts() {
    local table number
    for table in passwd group; do
        for number in 990 991; do
            getent "$table" "$number" || [[ $? == 2 ]] || return 1
        done
    done
}
legacy_before=$(legacy_accounts)

phase=install-service
product setup
phase=role-enrollment
run "$python" -IB - <<'PY'
import os
import pwd

from woltspace.native_service_config import load

config = load()
roles = (("woltspace-broker", config.service), ("woltspace-worker", config.worker),
         ("woltspace-node", config.node), ("woltspace-owner-bridge", config.bridge), ("runner", config.operator))
for name, account in roles:
    user = pwd.getpwnam(name)
    assert (user.pw_uid, user.pw_gid) == (account.uid, account.gid)
    assert account.uid > 0 and account.gid > 0
assert len({account.uid for _, account in roles}) == len(roles)
assert len({account.gid for _, account in roles}) == len(roles)
for path in ("/var/lib/woltspace-workspaces", "/var/lib/woltspace-secrets", "/var/lib/woltspace-private-folders"):
    info = os.stat(path, follow_symlinks=False)
    assert (info.st_uid, info.st_gid) == (config.service.uid, config.service.gid)
PY
legacy_after=$(legacy_accounts)
if [[ -n $legacy_before ]]; then
    while IFS= read -r entry; do
        grep -Fqx -- "$entry" <<<"$legacy_after"
    done <<<"$legacy_before"
fi
echo 'PASS installed service identities match the enrolled local accounts and storage ownership'
phase=disabled
control is-enabled --quiet "$unit"
control start "$unit"
if control is-active --quiet "$unit"; then false; fi
[[ ! -e /run/woltspace-launch.sock && ! -e /var/lib/woltspace-secrets/registry.db ]]
echo 'PASS one-time setup stays off without the isolation flag'

phase=restore-image
restore_image=native-service-restore-${fixture##*.}:fixture
restore_image=${restore_image,,}
if docker image inspect "$restore_image" >/dev/null 2>&1; then false; fi
restore_image_owned=1
git archive HEAD | docker build --platform linux/amd64 --file test/native-role-archive-fixture/Dockerfile \
    --tag "$restore_image" - >/dev/null 2>&1
restore_image_id=$(docker image inspect --format '{{.Id}}' "$restore_image")

phase=restore-transfer
run install -d -m 0700 "$fixture/archive-pair" "$fixture/archive-key"
run install -d -m 0755 "$fixture/restore-tools"
docker run --rm --network none --user 0:0 --entrypoint /bin/cat "$restore_image_id" /usr/bin/age |
    run install -m 0555 /dev/stdin "$fixture/restore-tools/age"
for member in "${archive_members[@]}"; do
    run install -m 0600 "$transfer/$member" "$fixture/archive-pair/$member"
done
/usr/bin/python3 -IBS test/native-service-fixture/transport.py identity "$seed" |
    run install -m 0600 /dev/stdin "$fixture/archive-key/fixture.age"
phase=restore-target
run chown woltspace-node:woltspace-node "$fixture/lodge/wolts"
run chmod 0700 "$fixture/lodge/wolts"
restore_check() {
    run "$python" -IB \
        test/native-service-fixture/restore-vm.py "$1" "$fixture"
}
restore_check restore
echo 'PASS encrypted restore on the enrolled systemd host with different account IDs'

phase=restore-node-runtime
run /usr/sbin/runuser --user woltspace-node -- /usr/bin/test -d "$fixture/lodge/tmux"
run /usr/sbin/runuser --user woltspace-node -- /usr/bin/test -w "$fixture/lodge/tmux"

install_stock_assets

phase=ready-mode
printf 'WOLTSPACE_FEATURE_ISOLATION=true\n' | run install -m 0600 /dev/stdin "$config/isolation-mode"
current_instance() {
    curl -fsS --max-time 3 http://127.0.0.1:7777/health | python3 -IB -c '
import json, sys
health = json.load(sys.stdin)
assert health["ok"] is True and health["wolts_dir"] == sys.argv[1]
assert health["pid"] > 1 and len(health["instance_id"]) == 32
print(health["instance_id"])
' "$fixture/lodge/wolts"
}
phase=ready-start
control start "$unit"
phase=ready-start-health
control is-active --quiet "$unit"
first=$(current_instance)
[[ -S /run/woltspace-launch.sock && -S /run/woltspace-broker/admin.sock ]]
phase=ready-restart
control restart "$unit"
phase=ready-restart-health
control is-active --quiet "$unit"
second=$(current_instance)
[[ $first != "$second" ]]
echo 'PASS service start and restart wait for their control plane'

phase=owner-pair
run install -m 0644 test/native-service-fixture/owner-pair.py "$fixture/owner-pair.py"
"$python" -IB "$fixture/owner-pair.py" owner
run /usr/sbin/runuser --user woltspace-worker -- "$python" -IB "$fixture/owner-pair.py" other

phase=uninstall
product uninstall
[[ ! -e /etc/systemd/system/$unit ]]
[[ -d /var/lib/woltspace-secrets && -d /var/lib/woltspace-workspaces ]]
run test -s /var/lib/woltspace-secrets/registry.db
restore_check verify
echo 'PASS uninstall preserves restored private bytes, ownership and all enrolled accounts'

phase=reinstall-bootstrap
run install -m 0644 src/woltspace/native_bootstrap.py "$bootstrap"
phase=reinstall-host-check
if ! host_report=$(run "$python" -IB -m woltspace isolation-host-check --json); then
    printf '%s' "$host_report" | /usr/bin/python3 -IBS test/native-service-fixture/report-host-check.py
    false
fi
phase=reinstall-witness
restore_check verify
phase=reinstall-setup
if ! product setup; then
    unit_result=$(control show "$unit" --property=Result --value 2>/dev/null || true)
    case "$unit_result" in
        start-limit-hit) phase=reinstall-start-limit ;;
        exit-code) phase=reinstall-start-exit ;;
        timeout) phase=reinstall-start-timeout ;;
    esac
    false
fi
phase=reinstall-active
control is-active --quiet "$unit"
phase=reinstall-health
third=$(current_instance)
[[ $third != "$second" ]]
restore_check verify
echo 'PASS reinstall reuses the same enrollment and restores readiness'

phase=restored-stock-turn
run /usr/sbin/runuser --user woltspace-node -- "$python" -IB "$fixture/stock-turn.py" "$fixture/lodge/wolts"
phase=restored-stock-file
run "$python" -IB - <<'PY'
from woltspace.native_service_config import load

cfg = load()
marker = cfg.workspaces / ("p-" + "a" * 32) / "w/restored-stock"
info = marker.lstat()
assert (info.st_uid, info.st_gid) == (cfg.worker.uid, cfg.worker.gid)
assert marker.read_bytes() == b"restored stock turn\n"
PY
echo 'PASS real stock turn on the restored workspace with the enrolled worker and a loopback-only fixture'

phase=busy
control stop "$unit"
[[ ! -e /run/woltspace-launch.sock && ! -e /run/woltspace-broker/admin.sock ]]
# The busy-port scenario is independent of the preceding successful starts.
control reset-failed "$unit"
python3 -IB - "$fixture/build/listening" <<'PY' &
import socket
import sys
import time
from pathlib import Path

with socket.socket() as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 7777))
    listener.listen()
    Path(sys.argv[1]).touch()
    time.sleep(90)
PY
occupant=$!
for _ in {1..50}; do
    if [[ -e $fixture/build/listening ]]; then break; fi
    kill -0 "$occupant"
    sleep .1
done
[[ -e $fixture/build/listening ]]
if control start "$unit"; then false; fi
[[ $(control show "$unit" --property=Result --value) != start-limit-hit ]]
control stop "$unit"
[[ ! -e /run/woltspace-launch.sock && ! -e /run/woltspace-broker/admin.sock ]]
echo 'PASS occupied API port refuses readiness and cleans up'
kill "$occupant"
wait "$occupant" || [[ $? == 143 ]]
occupant=

phase=uninstall-after-reinstall
product uninstall
[[ ! -e /etc/systemd/system/$unit ]]
restore_check verify
