# restart-needed-check

Find processes still running deleted (pre-patch) binaries or shared libraries, grouped by systemd unit.

![Flow: package upgrade leaves deleted mappings in /proc/pid/maps, which are filtered and grouped by systemd unit](img/restart-check-flow.png)

## The problem

When `apt upgrade` or `dnf update` replaces `libssl.so.3`, it unlinks the old file and writes a new one. Processes that already loaded the old library keep it mapped. The inode stays alive until they exit, so the vulnerability you just "patched" is still running in every long-lived daemon.

The kernel exposes this: those mappings show up in `/proc/<pid>/maps` with a `(deleted)` suffix. **restart_needed_check.rb** scans every process, keeps only real code (`.so` files and binaries), drops false positives like shared memory, maps each PID to its systemd unit via `/proc/<pid>/cgroup`, and prints a restart list. It's a small, dependency-free alternative to `needrestart` or `needs-restarting` that works the same way on any distro.

## Prerequisites

- Ruby 2.7+ (tested on Ruby 3.3.6); standard library only.
- Linux with `/proc` (any distro). Works with both cgroup v1 and v2 for unit detection.
- Run as **root** for full coverage. As a normal user you can only read your own processes' `maps`, and the report counts what it couldn't read.

## Usage

```bash
sudo ruby restart_needed_check.rb                    # human report
sudo ruby restart_needed_check.rb --json             # machine-readable
sudo ruby restart_needed_check.rb --units-only       # just unit names
sudo ruby restart_needed_check.rb --units-only | xargs -r systemctl restart
ruby restart_needed_check.rb --ignore '^/opt/jit/'   # extra ignore pattern
```

## How it works

### Reading /proc/<pid>/maps

Each line of `maps` has six columns: address range, permissions, offset, device, inode, and path. `line.split(' ', 6)` limits the split so a path containing spaces, like `libssl.so.3 (deleted)`, stays in one piece. If the path ends in `" (deleted)"`, the file was unlinked after the process mapped it.

### Keeping only code, dropping noise

Lots of things show `(deleted)` legitimately: `memfd:` regions, `/dev/shm` segments (PostgreSQL uses these), SysV shared memory, JIT buffers. `DEFAULT_IGNORE` drops them. `CODE_RE` then keeps only shared objects (`.so`, `.so.3`, `.so.6.4`) and paths under `bin/`, `sbin/` or `libexec/`. Add your own patterns with repeatable `--ignore REGEX` flags.

### Catching a replaced executable

Libraries are only half the story. If the daemon binary itself was upgraded, `/proc/<pid>/exe` is a symlink whose target ends in `(deleted)`. `File.readlink` reads it, and the script reports it as `exe` instead of `lib` so you can see what changed.

### Mapping PIDs to systemd units

Restarting PIDs is the wrong level of abstraction, because nginx has a master and several workers. `unit_for` reads `/proc/<pid>/cgroup` (`0::/system.slice/nginx.service` on cgroup v2, `1:name=systemd:/...` on v1) and takes the deepest `.service` or `.scope` segment. Findings are grouped by unit, so nginx's two workers become one `systemctl restart nginx.service`.

### Safe restart advice

Not every unit should be restarted blindly. PID 1 (`init.scope`) needs `systemctl daemon-reexec`. Login sessions (`session-N.scope`) and `user@UID.service` mean a user has to log out. `--units-only` therefore only prints `.service` units, so piping it into `xargs systemctl restart` never touches sessions or PID 1.

### Races and permissions

Processes can exit mid-scan. Every `/proc` read goes through `read()`, which returns `nil` on `ENOENT`, `ESRCH`, `EACCES` or `EPERM` instead of raising. Unreadable processes are counted and reported, so a non-root run doesn't look clean when it isn't.

## Example output

Tested with Ruby 3.3.6 in two ways. First, against the **real** `/proc`: I started one process from a copied binary and another with a copied `libz.so.1` in `LD_PRELOAD`, deleted both files, and the script found both (exe and lib). Second, against a simulated `/proc` tree (`--proc-root`) with realistic cgroup paths, which tested unit grouping and the ignore rules. That second run is the output shown.

```text
$ sudo ruby restart_needed_check.rb
5 process(es) running replaced code, across 4 unit(s):

app-worker.service  ->  systemctl restart app-worker.service
    pid 3005 (python3)
      lib   /opt/app/venv/lib/python3.12/site-packages/_cffi_backend.cpython-312-x86_64-linux-gnu.so
nginx.service  ->  systemctl restart nginx.service
    pid 812 (nginx)
      lib   /usr/lib/x86_64-linux-gnu/libcrypto.so.3
      lib   /usr/lib/x86_64-linux-gnu/libssl.so.3
    pid 813 (nginx)
      lib   /usr/lib/x86_64-linux-gnu/libcrypto.so.3
      lib   /usr/lib/x86_64-linux-gnu/libssl.so.3
session-3.scope  ->  user must log out/in
    pid 2210 (bash)
      lib   /usr/lib/x86_64-linux-gnu/libtinfo.so.6.4
ssh.service  ->  systemctl restart ssh.service
    pid 990 (sshd)
      exe   /usr/sbin/sshd
[exit 1]

$ sudo ruby restart_needed_check.rb --units-only
app-worker.service
nginx.service
ssh.service
[exit 1]
```

## Troubleshooting

- **Report says N processes unreadable:** run with `sudo`. Without root you can't read other users' `maps`.
- **Everything shows `(no unit)`:** you're in a container, or not on systemd. Restart those processes by PID instead.
- **False positives from a JIT or plugin loader** (Java, .NET, some Python wheels unpack `.so` files to `/tmp` and delete them): add `--ignore '^/tmp/'` or a more specific pattern.
- **Still flagged after a restart:** the restart didn't recycle every process. Look for forking daemons with `KillMode=process`, or orphaned children outside the unit's cgroup.
- **Overlay/containers:** host-side scans see container processes with paths *inside* the container. The finding is correct, but restart the container, not a host unit.

## Extending

- Run it from an apt `DPkg::Post-Invoke` or dnf post-transaction hook, and post the restart list to chat.
- Add `--auto-restart ALLOWLIST` to restart only units you've marked safe, such as stateless web tiers.
- Expose a `restart_needed_units` gauge to Prometheus so dashboards show hosts still running pre-patch code.
- Compare kernel versions too: `uname -r` against the newest installed kernel shows when a reboot is needed.

## References

- [proc(5): /proc/pid/maps](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html)
- [cgroups(7)](https://man7.org/linux/man-pages/man7/cgroups.7.html)
- [Ruby File.readlink](https://docs.ruby-lang.org/en/3.3/File.html#method-c-readlink)
- Tutorial: *Ruby for DevOps: Find Services Still Running Old Code After Patching* on [tha-shed.com](https://tha-shed.com/)
