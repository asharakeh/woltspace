#!/usr/bin/env bash
# Disposable proof on the hosted runner, a plain Linux VM, no Docker: a forced failure first (its teardown
# must leave no worker), then items 1-5 as root and item 6 as root without CAP_SYS_ADMIN. Each run has its
# own task-owned temp root, deleted with proof. Failures: the fixed broker-smoke annotation only.
set -Eeuo pipefail
here=$(cd "$(dirname "$0")" && pwd)
phase=setup line=1 roots=()
trap 'line=$LINENO' ERR
cleanup() {
    local status=$? root
    trap - EXIT
    for root in "${roots[@]}"; do
        sudo -n rm -rf -- "$root" || :
        if [[ -e $root ]]; then echo "::error::broker-smoke phase=cleanup line=$LINENO"; exit 1; fi
    done
    if (( status )); then echo "::error::broker-smoke phase=$phase line=$line"; else echo "PASS cleanup: temp roots gone"; fi
    exit "$status"
}
trap cleanup EXIT
trap 'line=$LINENO; exit 1' INT TERM
fresh() { roots+=("$(sudo -n mktemp -d /tmp/workspace-view.XXXXXX)"); }
run() { sudo -n env -i PATH=/usr/bin:/bin "$@"; }

diagnose_forced() {
    local entry inner_phase=other inner_line=0 launch_phase=
    while IFS= read -r entry; do
        if [[ $entry =~ ^::error::broker-smoke\ phase=([a-z]+)\ line=([0-9]{1,6})$ ]]; then
            case ${BASH_REMATCH[1]} in
                setup|tools|peer|reader|plants|node|nocap|teardown|cleanup|forced)
                    inner_phase=${BASH_REMATCH[1]} inner_line=${BASH_REMATCH[2]} ;;
            esac
        elif [[ $entry =~ ^launch\ refused\ step=([a-z]+)$ ]]; then
            case ${BASH_REMATCH[1]} in
                open|unshare|private|bind|remount|identity|proc|uid|fence|exec) launch_phase=launch-${BASH_REMATCH[1]} ;;
            esac
        fi
    done
    printf '::error::broker-smoke phase=%s line=%s\n' "$inner_phase" "$inner_line"
    if [[ -n $launch_phase ]]; then
        printf '::error::broker-smoke phase=%s line=0\n' "$launch_phase"
    fi
}

phase=forced
fresh
forced_status=0
forced=$(run python3 -IB "$here/prove.py" "${roots[-1]}" fail 2>&1) || forced_status=$?
if [[ $forced_status != 1 || $(tail -n 1 <<<"$forced") != '::error::broker-smoke phase=forced line='* ||
      $(tail -n 2 <<<"$forced" | head -n 1) != 'PASS host mounts unchanged'* ]]; then
    diagnose_forced <<<"$forced"
    false
fi
[[ -z $(pgrep -u 61991 || :) ]]  # a check only: nothing is ever killed by uid
echo "PASS a forced failure with both workers alive left no worker"

phase=prove
fresh
run python3 -IB "$here/prove.py" "${roots[-1]}"
phase=nocap
run setpriv --bounding-set=-sys_admin --inh-caps=-sys_admin python3 -IB "$here/prove.py" "${roots[-1]}" nocap
