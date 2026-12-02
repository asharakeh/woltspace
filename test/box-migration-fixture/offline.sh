#!/bin/sh
# Docker gives this helper a fresh PID, mount and network namespace.
set -eu
case "${1-}" in migrate|interrupt|convert) ;; *) exit 1 ;; esac
[ "$#" = 1 ]
step() {
    phase=$1
    shift
    "$@" || {
        status=$?
        if [ "$phase" != box-offline-chroot ] || [ "$status" != 75 ] || [ "$action" != interrupt ]; then
            printf '::error::broker-smoke phase=%s line=1\n' "$phase" >&2
        fi
        exit "$status"
    }
}
action=$1
step box-offline-mount-private mount --make-rprivate /
step box-offline-mount-proc mount -t proc -o nosuid,nodev,noexec proc /stage/proc
step box-offline-mount-dev mount --bind /dev /stage/dev
step box-offline-chroot chroot /stage /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 \
    /usr/local/bin/woltspace-python -IB /usr/local/lib/woltspace-stock-fixture/driver.py "$action"
