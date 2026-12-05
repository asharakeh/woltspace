# One-time lodge.db renumber: runbook

Applies to a lodge that ran simulated-main 9b553742 (migrations 10 = team_posts, 11 = team mirrors) before it first starts
the candidate (10 = inbox_messages.session, 11 = team_posts, 12 = mirrors; same DDL). Inputs and staging: STAGE.md.
Every tool step runs as the lodge user, with `python3 -I -B`, using only the staged and verified inputs.
This handoff authorizes rehearsal (step 1) only; steps 2-8 wait for their own approval.

## Per lodge (run from the host by the operator who installs; announce each step in the lodges room)
1. Rehearse minutes before the window: `rehearse <wolts_dir> --old ... --new ... --out <new private dir>` must
   print REHEARSAL PASSED. It deletes its own copies. Keep the output.
2. Stop and quiesce: announce the swap, end the sessions, stop the lodge and its auto-restart (a container:
   the container and its restart policy; native: the lodge service and its supervisor). Check that no process has
   `.space/lodge.db` open (`fuser`/`lsof` empty) and no `-wal` content is left (a clean stop checkpoints).
   The lodge stays down until step 8.
3. Backup: `woltspace backup --tag pre-renumber` plus `lodge.db.pre-renumber` taken with the SQLite backup API
   (0600, lodge user, private dir). Verify integrity_check ok, file owner and mode. Restore rehearsal: a copy of
   `lodge.db.pre-renumber` opens on the pinned old lodge_db with ids 1-7,9,10,11.
4. `check`, then `baseline --out <private>/baseline.json`: the stopped baseline, with exact ids, floor and
   layouts plus per-table row counts and content digests.
5. `repair`: lodge still stopped. `busy_timeout=0`. The precheck repeats inside BEGIN IMMEDIATE, each step must
   change exactly one row, and the result must be ids 1-7,9,11,12 before commit.
6. `upgrade --new <pinned new lib> --baseline baseline.json`: the candidate's lodge_db opens the file, which is its
   first open, and adds the session column. Then it verifies ids 1-7,9-12, floor 10, the session column and
   index, that existing mail has session NULL, that every table equals the baseline (rows and content, without the
   new column), and integrity.
7. `smoke --new <pinned new lib> --out <private dir>`: on a backup-API copy of the upgraded file, it checks the
   two delivery lanes with the candidate's inbox. Wolt-wide mail reaches a session, mail for session a reaches
   only a, and session b cannot fetch it. The copy is removed. If anything fails, roll back (below).
8. Rollback cutoff: record the UTC time and `SELECT max(seq) FROM inbox_messages` just before the start. Then
   install the pinned candidate 9b8aece040ee10c515e3a0b0336fd4a53ef1a54f (tree 3e6f02dc55fd14335e8718962ffebf65ed0d8caa) and start the lodge normally. Health check, then one exact-session IWCL
   and one wolt-wide IWCL as a live confirmation, then post that the lodge is back.

## Rollback
- Steps 3-7 (lodge never started on the new file): stop every DB user, restore the verified
  `lodge.db.pre-renumber` (drop -wal/-shm), keep or reinstall the pinned 9b553742, start, and check ids
  1-7,9,10,11.
- After step 8's start (past the cutoff): no code-only rollback. 9b553742 would open the upgraded file, because
  it knows the number 10 under another meaning, and it fetches by mailbox alone, which hands session mail to other
  sessions. Fence the lodge, keep the upgraded DB, and write a recovery plan. The plan must account for every
  write after the recorded cutoff seq and time and must keep session scope. It gets a security review before anything runs.

## Cleanup
Remove the private baseline and smoke dirs after the evidence text is kept. Keep `lodge.db.pre-renumber` and the
backup archive (private, 0600) until both lodges have run a day on the candidate. Their deletion is a separate
item with its own note.
