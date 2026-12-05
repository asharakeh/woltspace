# Staging the pinned inputs from this fork (one-time lodge.db renumber)

This handoff authorizes a REHEARSAL ONLY. The live run is approved separately.

Set the three variables. Run everything from a new, empty private staging directory (mode 0700):

```sh
umask 077
CLONE='/path/to/a/woltspace/clone'     # a clone that has fetched asharakeh/woltspace
OPS='<verified ops/lodgedb-renumber commit sha>'
CAND='9b8aece040ee10c515e3a0b0336fd4a53ef1a54f'
mkdir -p inputs/new-b0982ab4
git -C "$CLONE" show "$OPS:lodgedb-renumber/lodgedb-renumber.py" > inputs/lodgedb-renumber.py
git -C "$CLONE" show "$OPS:lodgedb-renumber/inputs.sha256"        > inputs.sha256
git -C "$CLONE" show '9b5537428aff933ca32aa11a3bda1f6bf1d2cdfe:container/lib/lodge_db.py' > inputs/old-9b553742-lodge_db.py
git -C "$CLONE" archive "$CAND" container/lib | tar -x -C inputs/new-b0982ab4
sha256sum inputs.sha256          # must be 07720423c130937d849e7708339c2710aa9f89c8b080623fb1f12479c33dd6b7
(cd inputs && sha256sum --quiet -c ../inputs.sha256 && find . -type f | wc -l)   # no output from -c, then 59
```

9b8aece0 is the simulated-main candidate (branch candidate/simsync-426e41b). Its tree is 3e6f02dc55fd14335e8718962ffebf65ed0d8caa, the tree the manifest was built from
(local commit b0982ab4, hence the folder name), so container/lib is byte-identical. Then, as the lodge user:

```sh
python3 -I -B inputs/lodgedb-renumber.py rehearse '<wolts dir>' --old inputs/old-9b553742-lodge_db.py \
  --new inputs/new-b0982ab4/container/lib --out '<new private path>'
```

It must end with REHEARSAL PASSED, and the --out path must be gone afterwards.
