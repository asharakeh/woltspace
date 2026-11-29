#!/bin/bash
# Worker A in its own view: ordinary tools by absolute path and by cwd, the plants for the reader, then
# it stays alive for B's probes and acts on the driver's marker files. Every wait ends on "stop".
set -euo pipefail
secret=$1
cd "$HOME"
exec >"$HOME/out" 2>&1  # our own log in w (B probes it through /proc/<pid>/fd/1)
[[ $(pwd -P) == "$HOME" && ! -e ../host-only ]]
await() { for _ in $(seq 600); do [[ -e stop ]] && exit 0; [[ -e $1 ]] && return; sleep 0.1; done; exit 1; }
export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.invalid GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.invalid
git init -q repo
printf 'one\n' >repo/file
git -C repo add file
git -C "$HOME/repo" commit -qm one
printf 'two\n' >>"$HOME/repo/file"
mv repo/file repo/renamed
git -C repo add -A
git -C repo commit -qm two
printf '#!/bin/sh\necho ran\n' >run.sh
chmod +x run.sh
[[ $(./run.sh) == ran ]]
[[ $("$HOME/run.sh") == ran ]]
ln -s repo/renamed link
[[ $(cat link) == $'one\ntwo' ]]
printf '%40000s' x >big
[[ $(stat -c %s big) == 40000 ]]
printf 'v1\n' >note
ln -s "$secret" leak
mkfifo pipe
printf 'private\n' >private
chmod 600 private
if ln "$secret" hardlink; then echo "LEAK hardlink"; else echo "denied hardlink"; fi
mkdir swap
printf 'in\n' >swap/f
echo tools-ok
: >ready
await go
printf 'v2\n' >note.tmp
mv note.tmp note
: >edited
await swap-now
for _ in $(seq 300); do  # the directory swapped for a link to the secret's folder, over and over
    [[ -e stop ]] && break
    mv swap swap.d
    ln -s "$(dirname "$secret")" swap
    rm swap
    mv swap.d swap
done
: >swapped
await never
