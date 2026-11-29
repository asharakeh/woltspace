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
phase=preflight line=0 files=0 service_attempted=0 fixture= occupant= opt_original= opt_device= opt_inode=
scenario=${1:-lifecycle}
[[ $# -le 1 && ( $scenario == lifecycle || $scenario == inventory ) ]] || preflight_refused "$LINENO"
run() { sudo -n env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c 'umask 022; exec "$@"' sh "$@"; }
control() { run /usr/bin/systemctl "$@"; }
product() { run /usr/bin/python3 -IBS "$bootstrap" "$@"; }

set_opt_mode() {
    run /usr/bin/python3 -IBS - "$opt_device" "$opt_inode" "$1" <<'PY'
import os
import stat
import sys

device, inode = map(int, sys.argv[1:3])
mode = int(sys.argv[3], 8)
fd = os.open("/opt", os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
try:
    before = os.fstat(fd)
    assert (before.st_dev, before.st_ino, before.st_uid, before.st_gid) == (device, inode, 0, 0)
    os.fchmod(fd, mode)
    after = os.stat("/opt", follow_symlinks=False)
    assert (after.st_dev, after.st_ino, after.st_uid, after.st_gid) == (device, inode, 0, 0)
    assert stat.S_IMODE(after.st_mode) == mode
finally:
    os.close(fd)
PY
}

owned_roots=("$config" "$install_root" /var/lib/woltspace-node /var/lib/woltspace-secrets
    /var/lib/woltspace-private-folders /var/lib/woltspace-workspaces /var/lib/woltspace-broker
    /run/woltspace-shared /run/woltspace-broker /run/woltspace-engine /run/woltspace-owner)
owned_files=(/run/woltspace-launch.sock "/etc/systemd/system/$unit"
    /etc/sysusers.d/woltspace-isolation.conf /etc/tmpfiles.d/woltspace-isolation.conf)
for path in "${owned_roots[@]}" "${owned_files[@]}"; do
    [[ ! -e $path && ! -L $path ]] || preflight_refused "$LINENO"
done
for name in woltspace-node woltspace-broker woltspace-worker woltspace-owner-bridge; do
    if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then preflight_refused "$LINENO"; fi
done

cleanup() {
    local status=$? path name removed=1
    trap - EXIT
    trap - ERR
    set +e
    if [[ -n $occupant ]]; then
        kill "$occupant" 2>/dev/null
        wait "$occupant" 2>/dev/null
    fi
    if (( files )); then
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
        for name in woltspace-node woltspace-broker woltspace-worker woltspace-owner-bridge; do
            if (( service_attempted )); then
                if getent passwd "$name" >/dev/null; then run userdel "$name"; fi
                if getent group "$name" >/dev/null; then run groupdel "$name"; fi
            fi
            if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then status=1; removed=0; fi
        done
        for path in "${owned_roots[@]}" "${owned_files[@]}"; do
            if [[ -e $path || -L $path ]]; then status=1; removed=0; fi
        done
    fi
    if [[ -n $fixture ]]; then
        run rm -rf -- "$fixture"
        if [[ -e $fixture || -L $fixture ]]; then status=1; removed=0; fi
    fi
    if [[ -n $opt_original ]]; then
        if (( ! removed )) || ! set_opt_mode "$opt_original"; then
            printf '::error::broker-smoke phase=opt-restore line=%s\n' "$LINENO"
            status=1
        fi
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

phase=opt-parent
[[ -d /opt && ! -L /opt && $(stat -c '%u:%g' -- /opt) == 0:0 ]]
read -r opt_device opt_inode opt_mode < <(stat -c '%d %i %a' -- /opt)
[[ $opt_mode =~ ^[0-7]{3,4}$ ]]
if (( 8#$opt_mode & 0022 )); then
    opt_original=$opt_mode
    printf -v opt_safe '%03o' "$(( 8#$opt_mode & ~0022 ))"
    set_opt_mode "$opt_safe"
fi
[[ ! -e $install_root && ! -L $install_root ]]
/usr/bin/python3 -IBS test/native-service-fixture/check-host-anchors.py

phase=build-directories
fixture=$(run mktemp -d /var/lib/native-service-fixture.XXXXXX)
run chmod 0755 "$fixture"
run install -d -m 0755 -o runner "$fixture/build"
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
run /usr/bin/python3 -IB - "$fixture/lodge" <<'PY'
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
os.umask(0o077)
Path("/etc/woltspace/isolation.json").write_text(json.dumps(config), encoding="utf-8")
Path("/etc/woltspace/stock-fixture").write_text("stock-fixture\n", encoding="utf-8")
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

phase=ready
run chown woltspace-node:woltspace-node "$fixture/lodge/wolts"
run chmod 0700 "$fixture/lodge/wolts"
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
control start "$unit"
control is-active --quiet "$unit"
first=$(current_instance)
[[ -S /run/woltspace-launch.sock && -S /run/woltspace-broker/admin.sock ]]
control restart "$unit"
control is-active --quiet "$unit"
second=$(current_instance)
[[ $first != "$second" ]]
echo 'PASS service start and restart wait for their control plane'

phase=owner-pair
run install -m 0644 test/native-service-fixture/owner-pair.py "$fixture/owner-pair.py"
"$python" -IB "$fixture/owner-pair.py" owner
run /usr/sbin/runuser --user woltspace-worker -- "$python" -IB "$fixture/owner-pair.py" other

phase=busy
control stop "$unit"
[[ ! -e /run/woltspace-launch.sock && ! -e /run/woltspace-broker/admin.sock ]]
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
control stop "$unit"
[[ ! -e /run/woltspace-launch.sock && ! -e /run/woltspace-broker/admin.sock ]]
echo 'PASS occupied API port refuses readiness and cleans up'

phase=uninstall
product uninstall
[[ ! -e /etc/systemd/system/$unit ]]
[[ -d /var/lib/woltspace-secrets && -d /var/lib/woltspace-workspaces ]]
run test -s /var/lib/woltspace-secrets/registry.db
echo 'PASS setup removal keeps protected storage'
