# rsync-delete-guard

`rsync -a --delete` mirrors deletions too. If the source is empty because an NFS mount didn't come up, rsync will empty your backup. This Ruby wrapper does a dry run first, counts what would be deleted, and refuses to go on when the number looks wrong.

![diagram](img/rsync-guard-flow.png)

> Tutorial: Ruby for DevOps: Put a Safety Guard on rsync --delete (Dry-Run Plan, Deletion Threshold, Lock) — on [tha-shed.com](https://tha-shed.com/)

## Why

Mirror jobs built on **rsync --delete** run fine for months. Then the source mount fails one night, or a deploy wipes most of a directory, or someone types the wrong path. rsync then deletes the matching files at the destination, and the destination is often your backup.

rsync does have `--max-delete=N`, but it stops *after* N deletions and exits with code 25. You still lose N files and are left with a half-pruned mirror. The safer approach is to ask rsync what it plans to do, check the plan, and only then run it.

A backup that mirrors its source is only as safe as the source. `rsync -a --delete SRC/ DST/` is the standard way to keep a copy in sync, and it does exactly what it says. That includes deleting everything at DST that's missing from SRC, even when SRC is missing because of a mount failure.

`rsync_delete_guard.rb` wraps that one command in four checks: a lock, a source sanity check, a dry-run plan, and a deletion budget. If the plan would delete more than you allow, the script exits with code 1 and lists the first ten files it would have removed. Nothing at the destination changes. It uses only the Ruby standard library and the rsync you already have.

## Prerequisites

- **Ruby 2.7+** (tested on 3.3.6). Stdlib only: `open3`, `optparse`, `json`, `time`.
- **rsync 3.1+** on the PATH (tested on 3.2.8). Debian/Ubuntu: `apt install rsync`; RHEL/Fedora: `dnf install rsync`; macOS: `brew install rsync`. The Apple-bundled 2.6.9 works but has a different `--stats` layout.
- Write access to the lock file location (default `/tmp/rsync_delete_guard.lock`; use `--lock` to give each job its own file).

## Usage

```bash
ruby rsync_delete_guard.rb /srv/www/ /backup/www/                      # sync, default limits: 100 deletions / 10%
ruby rsync_delete_guard.rb /mnt/nas/photos/ /backup/photos/ --require-mount
ruby rsync_delete_guard.rb SRC/ DST/ --max-delete-count 20 --max-delete-percent 2 --exclude '*.tmp'
ruby rsync_delete_guard.rb SRC/ DST/ --plan-only --json                 # report only, never change DST
# cron, nightly at 02:15; exit 1 = guard tripped, a human should look
15 2 * * * ruby /opt/ops/rsync_delete_guard.rb /srv/www/ /backup/www/ --summary /var/log/www-sync.json || logger -t rsync-guard "exit $?"
```

## How it works

### 1. Parsing `--itemize-changes`

Each changed path gets one line with an 11-character code. `>f+++++++++` is a new file, `>f.st......` is a file whose size and time changed, `cd+++++++++` is a new directory, and `*deleting` is a removal. `parse_itemized` turns these into `Change` structs with an action (`:create`, `:update`, `:attr`, `:delete`) and a type. All other lines are ignored, including the stats block and "sending incremental file list".

### 2. Measuring the blast radius

`evaluate` is a pure function. It takes the plan and the number of files already at the destination, and returns counts, a delete percentage, the first ten deletions and an `ok` flag with reasons. There are two limits because each misses a different failure: a count limit catches a large deletion from a huge tree, and a percent limit catches losing most of a small tree. Percent is calculated over regular files only, so deleted directories don't inflate it.

### 3. Source sanity and the mountpoint check

`check_source` refuses a missing or empty source before rsync runs at all. With `--require-mount`, `mountpoint?` compares `File.stat(path).dev` with the parent directory's device ID. When an NFS or SMB share isn't mounted, the path is just an empty directory on the root filesystem, so the device IDs match and the run stops.

### 4. Locking without stale lock files

The lock is an ordinary file opened with `File::CREAT` and locked with `flock(File::LOCK_EX | File::LOCK_NB)`. Because it's an advisory kernel lock rather than a PID file, it disappears when the process exits, even after `kill -9`. A second run gets `false` immediately and exits 3. `flock(1)` in shell scripts uses the same lock, so the two cooperate.

### 5. Running the real sync and reporting

Both passes use `Open3.capture3` with an argument array, so a source path containing spaces or `;` never goes through a shell. The real run's `--stats` block is parsed into numbers (rsync prints thousands separators such as `1,234`, which are stripped), and the summary is printed as text or JSON. With `--summary` it's also written to a file for your monitoring to pick up.

## Example output

Real run in the Linux test sandbox (Ruby 3.3.6, rsync 3.2.8): first sync, a normal day, a bad deploy the guard stops, an empty source, and an overlapping cron run.

```text
$ ruby rsync_delete_guard.rb srv/www/ backup/www/ --lock ./guard.lock
[OK] rsync srv/www/ -> backup/www/  (synced)
  plan: 68 create, 0 update, 0 delete (0 files = 0.0% of 0 at destination)
  synced: 66 files transferred, 495 bytes sent, 0 deleted
exit=0

# two pages removed, one edited
$ ruby rsync_delete_guard.rb srv/www/ backup/www/ --lock ./guard.lock
[OK] rsync srv/www/ -> backup/www/  (synced)
  plan: 0 create, 1 update, 2 delete (2 files = 3.0% of 66 at destination)
  first deletions:
    - page60.html
    - page59.html
  synced: 1 files transferred, 12 bytes sent, 2 deleted
exit=0

# a bad deploy wipes most of the source tree
$ ruby rsync_delete_guard.rb srv/www/ backup/www/ --lock ./guard.lock --max-delete-percent 10
[ABORT] rsync srv/www/ -> backup/www/  (guard_tripped)
  plan: 0 create, 0 update, 39 delete (39 files = 60.9% of 64 at destination)
  first deletions:
    - page9.html
    - page8.html
    - page7.html
    - page6.html
    - page5.html
    - page40.html
    - page4.html
    - page39.html
    - page38.html
    - page37.html
  reason: 60.9% of destination files would be deleted (limit 10.0%)
exit=1
$ find backup/www -type f | wc -l     # backup untouched
64

$ ruby rsync_delete_guard.rb empty/ backup/www/ --lock ./guard.lock
[ERROR] rsync empty/ -> backup/www/  (source_error)
  reason: source empty/ is empty - refusing to mirror an empty tree with --delete
exit=2

$ flock guard.lock sleep 4 &   # simulate an overlapping cron run
$ ruby rsync_delete_guard.rb srv/www/ backup/www/ --lock ./guard.lock
[SKIP] rsync srv/www/ -> backup/www/  (locked)
  reason: another run holds ./guard.lock
exit=3
```

## Troubleshooting

- **Trailing slashes matter.** `src/` means "the contents of src"; `src` means "the directory src itself". Mixing them up nests a copy one level deeper, and the next run with the other form plans to delete everything. The guard catches this, but get it right in cron.
- **The guard trips on a legitimate big cleanup.** Run once with `--plan-only` to review the list, then rerun with a higher `--max-delete-percent` for that one run. Don't raise the default permanently.
- **Percent looks low on a first sync.** When the destination is empty, the denominator is 0, so percent is 0 and only the count limit applies. That's intended: nothing at an empty destination can be lost.
- **Exit 2 with "error in file IO (code 11)".** The destination's parent directory doesn't exist or isn't writable. The dry run can succeed while the real run fails, because the dry run doesn't create anything. The test run hit exactly this.
- **Remote destinations** (`user@host:/path/`) work for the rsync calls, but `count_dest_files` counts local files only, so percent is 0. Rely on `--max-delete-count` for remote targets, or extend the counter to run `ssh host find ... | wc -l`.

## Extending

- Send the JSON summary to your alerting (see `alert-notifier` in the same repo) when `result` is `guard_tripped`.
- Add `--backup --backup-dir=../deleted-$(date +%F)` to the real pass, so that even approved deletions are kept for a week.
- Keep a rolling history of plan sizes and alert when tonight's deletions are 10x the 30-day median. That adapts better than a fixed percent.
- Use a hardlink snapshot (`--link-dest`) before the real pass for point-in-time restores.

## References

- [rsync(1) man page: --itemize-changes, --max-delete, exit codes](https://download.samba.org/pub/rsync/rsync.1)
- [Ruby File#flock](https://docs.ruby-lang.org/en/3.3/File.html#method-i-flock)
- [Ruby Open3.capture3](https://docs.ruby-lang.org/en/3.3/Open3.html#method-c-capture3)

## License

MIT — see the repository [LICENSE](../LICENSE).
