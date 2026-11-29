#!/usr/bin/env bash
# Disposable proof on the hosted runner, a plain Linux VM, no Docker: a forced failure first (its teardown
# must leave no worker), then items 1-5 as root and item 6 as root without CAP_SYS_ADMIN. Each run has its
# own task-owned temp root, deleted with proof. Failures: the fixed broker-smoke annotation only.
set -Eeuo pipefail
here=$(cd "$(dirname "$0")" && pwd)
phase=setup line=1 roots=() downloads=
trap 'line=$LINENO' ERR
cleanup() {
    local status=$? root
    trap - EXIT
    for root in "${roots[@]}"; do
        sudo -n rm -rf -- "$root" || :
        if [[ -e $root ]]; then echo "::error::broker-smoke phase=cleanup line=$LINENO"; exit 1; fi
    done
    if [[ -n $downloads ]]; then
        rm -rf -- "$downloads" || :
        if [[ -e $downloads ]]; then echo "::error::broker-smoke phase=cleanup line=$LINENO"; exit 1; fi
    fi
    if (( status )); then echo "::error::broker-smoke phase=$phase line=$line"; else echo "PASS cleanup: temp roots gone"; fi
    exit "$status"
}
trap cleanup EXIT
trap 'line=$LINENO; exit 1' INT TERM
fresh() { roots+=("$(sudo -n mktemp -d /var/lib/workspace-view.XXXXXX)"); }
run() { sudo -n env -i PATH=/usr/bin:/bin "$@"; }

diagnose_forced() {
    local entry inner_phase=other inner_line=0 launch_phase=
    while IFS= read -r entry; do
        if [[ $entry =~ ^::error::broker-smoke\ phase=([a-z]+)\ line=([0-9]{1,6})$ ]]; then
            case ${BASH_REMATCH[1]} in
                setup|tools|peer|reader|plants|node|resume|nocap|teardown|cleanup|forced)
                    inner_phase=${BASH_REMATCH[1]} inner_line=${BASH_REMATCH[2]} ;;
            esac
        elif [[ $entry =~ ^launch\ refused\ step=([a-z]+)$ ]]; then
            case ${BASH_REMATCH[1]} in
                view|uid|fence|exec) launch_phase=launch-${BASH_REMATCH[1]} ;;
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

phase=stock-download
downloads=$(mktemp -d /tmp/native-stock-inputs.XXXXXX)
curl -fsS --max-time 120 --proto '=https' \
    https://registry.npmjs.org/@openai/codex/-/codex-0.172.0-linux-x64.tgz -o "$downloads/release.tgz"
for file in codex codex-code-mode-host; do
    tar -xOzf "$downloads/release.tgz" "package/vendor/x86_64-unknown-linux-musl/bin/$file" >"$downloads/$file"
done
(
    cd "$downloads"
    sha256sum -c <<'HASHES'
ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d  codex
1800682c85429ff546b23a1aa96b5c1405fe74ac6743690d89d6dc5cfaf3b4f1  codex-code-mode-host
HASHES
)
phase=stock
fresh
assets="${roots[-1]}"
sudo -n chmod 0755 "$assets"
sudo -n install -m 0555 "$downloads/codex" "$downloads/codex-code-mode-host" "$assets/"
sudo -n install -m 0444 "$here/../ordinary-stock-fixture/"{fence,lane,worker}.py "$assets/"
printf 'stock-fixture\n' | sudo -n tee "$assets/stock-fixture" >/dev/null
fresh
run python3 -IB "$here/prove.py" "${roots[-1]}" stock "$assets"
