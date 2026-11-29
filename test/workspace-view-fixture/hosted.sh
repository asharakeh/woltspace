#!/usr/bin/env bash
# Disposable proof on the hosted runner, a plain Linux VM: items 1-5 as root, then item 6 as root without
# CAP_SYS_ADMIN, all inside one task-owned temp root that is deleted with proof. Docker is not used.
set -Eeuo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(sudo -n mktemp -d /tmp/workspace-view.XXXXXX)
cleanup() {
    local status=$?
    sudo -n rm -rf -- "$root" || :
    if [[ -e $root ]]; then echo "::error::workspace-view phase=cleanup"; exit 1; fi
    echo "PASS cleanup: the temp root is gone"
    exit "$status"
}
trap cleanup EXIT
run() { sudo -n env -i PATH=/usr/bin:/bin "$@"; }
run python3 -I "$here/prove.py" "$root"
run setpriv --bounding-set=-sys_admin --inh-caps=-sys_admin python3 -I "$here/prove.py" "$root" nocap
