# deleted-open-files

**Platform:** Linux · **Script:** [`deleted_open_files.rb`](deleted_open_files.rb) · **Ruby:** 2.7+ (tested on 3.3.6) · **Gems:** none

> Find disk space held hostage by deleted-but-still-open files via /proc/PID/fd, deduplicated by inode, with truncate hints.

Companion tutorial on tha-shed.com: *Ruby for DevOps: Find Disk Space Held by Deleted-but-Open Files*

![architecture](img/architecture.png)

## The problem

It's 2 a.m., the disk alert fires, and `df -h` shows `/var` at 98%. You run `du -sh /var/*` and the numbers add up to less than half of that. Nothing is wrong with either tool: they are measuring different things.

`du` walks directory entries. `df` asks the filesystem how many blocks are allocated. When you `rm` a file (or logrotate renames and removes it), the **directory entry** disappears immediately, but the **inode and its data blocks** stay allocated as long as any process still has a file descriptor open on it. A web server that never got its reopen signal can keep writing gigabytes into a log file that no longer has a name.

The usual answer is `lsof +L1`, but lsof isn't installed on every minimal image, its output is hard to aggregate, and it double-counts when several descriptors point at the same file. This tutorial builds a small Ruby tool that reads `/proc` directly, deduplicates by inode, totals the space per process, and can fail a cron job or monitoring check when the total crosses a threshold.

## Prerequisites

- Linux with `/proc` mounted (any modern distro, containers included)
- Ruby 2.7 or newer (tested on Ruby 3.3.6); stdlib only, no gems
- Root (or `sudo`) to see every process; as a normal user you only see your own processes' descriptors

## Usage

```sh
sudo ruby deleted_open_files.rb                 # table, all holders
sudo ruby deleted_open_files.rb --min-size 10M  # ignore small fry
sudo ruby deleted_open_files.rb --json          # machine-readable
sudo ruby deleted_open_files.rb --warn 1G       # exit 1 if total >= 1 GiB
```

## How it works

### 1. How /proc exposes open files

Every process has a directory `/proc/<pid>/fd/` containing one symlink per open descriptor. `readlink` on one gives the path the file had when it was opened, and the kernel appends ` (deleted)` once that path has been unlinked. That suffix is our signal.

The trick that makes this useful: `File.stat` on `/proc/<pid>/fd/<n>` follows the *magic link* straight to the live inode, even though the original path no longer exists. That gives us the real current size, the inode number and the device it lives on.

### 2. Scanning safely

`Scanner#scan` lists numeric directories under `/proc`, then each `fd` directory. Processes come and go constantly, so every read is wrapped to treat `Errno::ENOENT`, `EACCES` and `ESRCH` as 'skip this one', never as a crash. Unreadable processes are counted and reported so a non-root run tells you it's seeing only part of the picture.

`inspect_fd` ignores anything that is not a regular file. `memfd:` and `anon_inode:` descriptors also show `(deleted)` but are memory, not disk, so they would only add noise.

### 3. Deduplicating by (device, inode)

Forked workers and `dup`'d descriptors often share one deleted file. Summing every descriptor would report the same 48 MiB log two or three times. Each `Holder` gets a `key` of `[dev, inode]`, and `unique_bytes` does `holders.uniq(&:key).sum(&:size)`. Inode numbers are only unique per filesystem, which is why the device is part of the key.

In the test run below, one process has fd 5 and fd 6 on the same `nginx-access.log.1`: four descriptors, three unique inodes, 54 MiB of real space, not 102.

### 4. Reporting and exit codes

The text report sorts by size, prints a per-process total (the number you take to the service owner), and then prints copy-pasteable reclaim commands. `--json` emits the same data for a log shipper or dashboard, and `--warn 1G` makes the script exit `1` once the deduplicated total reaches the threshold, so it can be dropped straight into cron, a systemd timer, or a Nagios/Sensu check.

### 5. Reclaiming the space

`: > /proc/PID/fd/FD` truncates the deleted file to zero bytes through the still-open descriptor. The process keeps running and keeps its descriptor; the blocks are freed immediately. The test run verifies this: after truncating fd 5 of PID 636, the 48 MiB entry disappears from the next scan.

Truncation is a band-aid, though. If the process writes in append mode it simply carries on at offset zero; if it doesn't, you may end up with a sparse file. The real fix is to restart or reload the service, or correct the logrotate `postrotate` signal (or use `copytruncate`) so this doesn't happen again.

## Example output

`$ sudo ruby deleted_open_files.rb --min-size 4K --warn 32M`

```text
PID     FD   COMMAND          USER             SIZE  DELETED PATH
636     5    ruby             root         48.0 MiB  /tmp/dof/nginx-access.log.1
636     6    ruby             root         48.0 MiB  /tmp/dof/nginx-access.log.1
638     5    ruby             root          6.0 MiB  /tmp/dof/cache.db
636     7    ruby             root         19.5 KiB  /tmp/dof/upload-chunk.tmp

Per process (deduplicated):
  636     ruby               48.0 MiB
  638     ruby                6.0 MiB

descriptors on deleted files : 4
unique inodes                : 3
space held (deduplicated)    : 54.0 MiB
threshold 32.0 MiB           : WARN

Reclaim without a restart (truncates the deleted file in place):
  : > /proc/636/fd/5    # ruby /tmp/dof/nginx-access.log.1
  : > /proc/638/fd/5    # ruby /tmp/dof/cache.db
  : > /proc/636/fd/7    # ruby /tmp/dof/upload-chunk.tmp
Better long-term fix: restart/reload the service, or fix its logrotate postrotate signal.
```

## Troubleshooting

- **'processes not readable' is non-zero.** You're not root. Run with `sudo`, or accept that only your own processes are covered.
- **Total looks smaller than the df/du gap.** Space can also be held by snapshots, reserved blocks (`tune2fs -m`), or files hidden *under* a mount point. Unmount-and-look or a bind mount of `/` (`mount --bind / /mnt/root`) reveals the last case.
- **Containers.** Inside a container you only see that PID namespace. Run on the host (or with `--pid=host`) to see every holder on a shared volume. The `--proc-root` option exists for testing against a copied tree.
- **Truncation didn't free anything.** Another process may hold the same inode; the report lists every descriptor, so truncate once and re-run to confirm.
- **Tested where?** The sample output was captured in a Linux sandbox against real processes holding real deleted files (including a `dup`'d descriptor) on Ruby 3.3.6, and the truncate hint was executed and re-scanned to confirm the space was released.

## Extending

- Add a `--kill-signal HUP` option that sends a reload signal to holders whose `comm` matches an allow-list (nginx, rsyslogd).
- Push `total_bytes` to Prometheus via the textfile collector so you can alert on the trend, not just the threshold.
- Group by systemd unit by reading `/proc/<pid>/cgroup`, so the report names the service instead of the PID.
- Run it over SSH across a fleet with `net-ssh` and roll the JSON up into one table.

## References

- [proc(5): /proc/pid/fd](https://man7.org/linux/man-pages/man5/proc.5.html)
- [Ruby File.stat docs](https://docs.ruby-lang.org/en/3.3/File.html#method-c-stat)
- [logrotate(8): copytruncate](https://man7.org/linux/man-pages/man8/logrotate.8.html)

## License

MIT, see the repository [LICENSE](../LICENSE).
