# pid-exhaustion-monitor

Measure headroom against pid_max, threads-max, cgroup pids.max and RLIMIT_NPROC, and name the thread hogs.

![pid_exhaustion_monitor.rb workflow](img/pid-exhaustion-flow.png)

## The problem

On Linux every thread is a task with its own ID drawn from the same pool as process IDs. A Java service that leaks thread pools, a Node app spawning workers in a loop, or a fork bomb in a CI job can use up that pool while memory and CPU look fine. When it runs out, `fork()` and `clone()` fail with `EAGAIN`: SSH logins fail, cron jobs don't start, and your shell prints `Resource temporarily unavailable`.

The confusing part is that there are several limits, and hitting any one of them looks the same: `kernel.pid_max` (the size of the PID number space, often 32768 on older defaults), `kernel.threads-max` (a global cap derived from memory), the cgroup `pids` controller (`pids.max` per systemd service or container, which is how `TasksMax=` is implemented), and the per-user `RLIMIT_NPROC` (`ulimit -u`).

`pid_exhaustion_monitor.rb` reads all of them, works out the percentage used for each, escalates to CRIT if a cgroup has already refused forks, and lists the processes and users holding the most tasks so you know where to look.

## Prerequisites

- Linux with procfs and sysfs (cgroup v1 `pids` hierarchy or cgroup v2 unified hierarchy; both are detected)
- Ruby 2.7+ (tested on Ruby 3.3.6); standard library only: `etc`, `json`, `optparse`
- Run as root to see every process's `/proc/<pid>/status`; as a normal user, processes you can't read are skipped

## Usage

```bash
ruby pid_exhaustion_monitor.rb
ruby pid_exhaustion_monitor.rb --warn 70 --crit 90 --top 10
ruby pid_exhaustion_monitor.rb --json > /var/tmp/pid-headroom.json
# monitoring check: exit 0 OK, 1 WARN, 2 CRIT
ruby pid_exhaustion_monitor.rb >/dev/null || echo "PID headroom low on $(hostname)"
```

## How it works

### 1. Scanning `/proc` once

`scan_tasks` lists the numeric directories in `/proc`, reads each `status` file, and keeps `Name`, the real UID and `Threads`. Parsing `status` (instead of counting `/proc/<pid>/task` entries) gets the thread count from a single small read per process, which keeps the check fast on hosts with tens of thousands of tasks.

### 2. Reading the kernel limits

`/proc/sys/kernel/pid_max` and `/proc/sys/kernel/threads-max` are plain integers. Total tasks are compared against both. A missing `pid_max` is treated as a hard error (exit 3) because it means you aren't looking at a real procfs.

### 3. Walking the cgroup trees

`cgroup_limits` walks `/sys/fs/cgroup` (cgroup v2) and `/sys/fs/cgroup/pids` (cgroup v1) up to six levels deep, collecting every directory with a `pids.max`. Symlinks are not followed, groups with `max` are skipped, and directories are de-duplicated by `File.realpath` because the two roots overlap on v1 hosts. `pids.events` contains a `max N` counter: any non-zero value means that cgroup has already refused forks, so it is escalated to CRIT whatever the percentage says.

### 4. Approximating RLIMIT_NPROC

A process can only see its own resource limits, so the script reads `Process.getrlimit(:NPROC)` and applies it to the three non-root users with the most tasks. That is an approximation (limits can differ per user via `/etc/security/limits.conf`), which is why it's labelled per user in the report. Root is skipped because the kernel doesn't enforce RLIMIT_NPROC for it.

### 5. Grading and exit codes

Each check gets a level from `--warn`/`--crit` (default 75% and 90%), checks are sorted by percentage, and the worst level becomes the exit code: 0 OK, 1 WARN, 2 CRIT, 3 for read or usage errors. That makes it a drop-in Nagios/Icinga-style check or a systemd timer with `OnFailure=`.

## Example output

```text
$ ruby pid_exhaustion_monitor.rb --proc-root fixtures/proc --cgroup-root fixtures/cgroup   # busy app-server fixture
PID exhaustion check: 45 processes, 26953 tasks (threads) - status CRIT

LEVEL limit                                             used        max   used%   headroom
CRIT  cgroup /system.slice/orders-api.service           4096       4096  100.0%          0  (37 forks already refused)
WARN  kernel.pid_max                                   26953      32768   82.3%       5815
WARN  RLIMIT_NPROC (1001)                              24310      32005   76.0%       7695
OK    cgroup /system.slice/worker.service               2650       8192   32.3%       5542
OK    kernel.threads-max                               26953     254163   10.6%     227210
OK    RLIMIT_NPROC (1002)                               2600      32005    8.1%      29405
OK    RLIMIT_NPROC (1003)                                 40      32005    0.1%      31965

Most threads per process:
     1402  java                  24310 threads
     1977  node                   2600 threads
     3033  php-fpm                   1 threads
     3034  php-fpm                   1 threads
     3004  php-fpm                   1 threads

Most tasks per user:
  1001                  1 processes   24310 tasks
  1002                  1 processes    2600 tasks
  1003                 40 processes      40 tasks
  root                  2 processes       2 tasks
  26                    1 processes       1 tasks
$ echo $?
2

$ ruby pid_exhaustion_monitor.rb --top 3   # live: sandbox VM
PID exhaustion check: 73 processes, 145 tasks (threads) - status OK

LEVEL limit                                             used        max   used%   headroom
OK    cgroup /pids/sbx-telemetry                           1         16    6.3%         15
OK    kernel.pid_max                                     145      32768    0.4%      32623
OK    kernel.threads-max                                 145      64010    0.2%      63865
OK    cgroup /pids/process_api                            22      31335    0.1%      31313
OK    RLIMIT_NPROC (64321)                                 1      32005    0.0%      32004

Most threads per process:
        1  process_api              51 threads
      465  rclone-filestor           9 threads
      516  claude                    8 threads

Most tasks per user:
  root                 72 processes     144 tasks
  64321                 1 processes       1 tasks
$ echo $?
0
```

## Troubleshooting

- **Totals look low compared to `ps -eLf | wc -l`.** You're not root, so other users' processes were skipped. Run with `sudo`.
- **No cgroup rows at all.** Every group is unlimited (`pids.max` = `max`), or your cgroup mount lives somewhere else. Pass `--cgroup-root /path` (repeatable).
- **A service shows CRIT with denied forks but plenty of headroom now.** `pids.events` is cumulative since the cgroup was created. Restarting the unit resets it. Until then it is evidence that users saw failures in the past.
- **pid_max is 4194304 and still WARN.** That's threads-max or a cgroup. The table names the limit; raise `TasksMax=` in the unit's drop-in rather than kernel-wide limits when one service is the cause.
- **Tested how?** Live on a sandbox VM using a cgroup v1 `pids` hierarchy (shown in the output tab), and against a fixture app-server tree with a 24,310-thread Java process and a systemd service at its `pids.max` with 37 refused forks.

## Extending

- Store each run's JSON and alert on growth rate (tasks per hour) so a slow thread leak is caught days before the limit.
- Add per-process `/proc/<pid>/limits` parsing to get each user's real `Max processes` instead of the approximation.
- Emit a node_exporter textfile with one gauge per limit (`pid_headroom_ratio{limit="..."}`).
- Include the top process's stack sample (`/proc/<pid>/task/*/comm` grouped by name) to show which thread pool is leaking.

## References

- [Linux kernel docs: cgroup v2 (PID controller)](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [Linux kernel docs: /proc/sys/kernel](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
- [systemd.resource-control (TasksMax=)](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [Ruby Process.getrlimit docs](https://docs.ruby-lang.org/en/3.3/Process.html)
- Tutorial on tha-shed.com: see the "Ruby for DevOps" category at https://tha-shed.com/

## License

MIT, see the repository [LICENSE](../LICENSE).
