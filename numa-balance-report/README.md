# numa-balance-report

**Per-NUMA-node free memory, numa_miss/remote rates and per-process page placement from sysfs, with WARN/CRIT exit codes.**

`free -m` says the box has 40 GiB free, yet the database is swapping. On a two-socket server that free memory can all be on the *other* node. This Ruby script reads the kernel's per-node counters and tells you which node is starving.

Platform: **Linux** · Language: Ruby (standard library only)

Full tutorial: [Ruby for DevOps: Spot NUMA Memory Imbalance Before It Swaps (a sysfs Node Report)](https://tha-shed.com/?p=29365)

![Flow diagram: sysfs node files and procfs feed NumaReport, which computes per-node ratios, produces findings and an exit code](img/numa-report-flow.png)

## The problem

Multi-socket servers split RAM into NUMA nodes: each CPU socket has its own local memory, and reaching the other socket's memory costs extra latency. The kernel tries to allocate locally, but when the preferred node runs dry it either falls back to a remote node (a **numa_miss**) or starts reclaiming and swapping on the local one, even while the other node sits half empty.

None of that shows up in `free`, `top` or the usual disk/memory dashboards, which only see the box-wide total. The data is all there in `/sys/devices/system/node/`; this script turns it into a one-screen report with exit codes you can alert on.

## Prerequisites

- Ruby 2.7+ (tested on Ruby 3.3.6); standard library only (`optparse`, `json`)
- Linux with sysfs mounted (any kernel from the last decade exposes `/sys/devices/system/node`)
- Root (or the process owner) only if you use `--pid` on another user's process
- Most useful on multi-socket servers or VMs with a NUMA topology passed through; single-node hosts get an informational OK

## Usage

```bash
ruby numa_balance_report.rb --help
ruby numa_balance_report.rb                      # human-readable report
ruby numa_balance_report.rb --json               # machine-readable
ruby numa_balance_report.rb --pid 1234           # add per-process placement
ruby numa_balance_report.rb --miss-warn 5 --imbalance-warn 30
ruby numa_balance_report.rb --root ./fixture     # read a captured sysfs tree
```

Exit codes: `0` OK, `1` WARN, `2` CRIT, `3` error.

## How it works

- **Read, don't shell out.** Every number comes from plain sysfs files (`meminfo`, `numastat`, `cpulist`, `distance`), so the script needs no gems, no `numactl` package and no root for the node summary.
- **Ratios, not raw counters.** `numa_hit`/`numa_miss` are cumulative since boot, so the script reports *rates*: miss% = miss / (hit + miss) and remote% = other_node / (local_node + other_node).
- **Fleet-level imbalance.** A spread of 30+ points in free% between nodes is flagged even when no single node is critical. That is the early warning before one node starts reclaiming.
- **Optional per-process view.** `--pid` sums every `N<node>=<pages>` token in `/proc/<pid>/numa_maps` to show where that process's memory actually lives.
- **Testable.** `--root DIR` reads a captured sysfs tree, which is how the two-node example below was tested on a one-node sandbox.

### Step 1: Discover the nodes

`Dir.glob` on `/sys/devices/system/node/node[0-9]*` lists every node directory, sorted numerically so `node10` doesn't land between `node1` and `node2`. If none exist, the script exits 3 with a clear message instead of printing an empty table.

### Step 2: Parse `meminfo` and `numastat`

Per-node `meminfo` lines look like `Node 0 MemTotal: 65842120 kB`, so a single regex captures the key and the kB value. `numastat` is simpler: `numa_hit 912334871`, one key/value per line. Both go into a `Node` struct with helper methods for `used_pct`, `miss_pct` and `remote_pct`.

### Step 3: Apply the thresholds

`analyze` turns the numbers into findings: **CRIT** when a node has under 5% free or a miss rate of 20%+, **WARN** at a 5% miss rate or a 30-point free% spread between nodes, and an **INFO** note when `kernel.numa_balancing` is 0 (automatic page migration off). Every threshold is a CLI flag.

### Step 4: Per-process placement with `--pid`

Each line of `/proc/<pid>/numa_maps` lists pages per node as `N0=4410022 N1=402309`. `String#scan` collects every token and sums them, giving a per-node page count and percentage bar for the process. A database with 91% of its pages on the node that is 97% full is your culprit.

### Step 5: Exit codes for automation

`status` returns 0/1/2 for OK/WARN/CRIT, and errors exit 3, which drops straight into Nagios/Icinga, a systemd timer with `OnFailure=`, or a CI health gate. `--json` emits the same data for Prometheus textfile exporters or log shippers.

## Example output

`$ ruby numa_balance_report.rb --root ./fixture --pid 4242`

```text
NODE    TOTAL_MiB   FREE_MiB   USED%     NUMA_HIT    MISS%  REMOTE%  CPUS
node0       64298       2055   96.8%    912334871    8.83%    9.56%  0-15,32-47
node1       64512      40262   37.6%    402211876    0.30%    0.88%  16-31,48-63

distance matrix (10 = local):
  node0    10  21
  node1    21  10

kernel.numa_balancing = 0

process 4242: 4935465 pages resident
  node0     4511155 pages  91.4% ##################
  node1      424310 pages   8.6% ##

[WARN] node0: 8.8% numa_miss rate
[CRIT] node0: only 3.2% free (2055 MiB) - local reclaim/swap likely
[WARN] free-memory spread across nodes is 59.2 points (node0 is the tight one)
[INFO] kernel.numa_balancing=0 (automatic page migration disabled)
STATUS: CRIT
```

> Captured from a two-node fixture (a 128 GiB, 64-CPU layout) because the test sandbox has a single NUMA node. The live single-node run is also shown in the README.

## Live run on a single-node host

On a single-node machine (the CI sandbox), the report correctly returns OK with an informational note:

```text
NODE    TOTAL_MiB   FREE_MiB   USED%     NUMA_HIT    MISS%  REMOTE%  CPUS
node0        8023       7777    3.1%       244215    0.00%    0.00%  0-1

kernel.numa_balancing = 0

process 664: 927 pages resident
  node0         927 pages 100.0% ####################

[INFO] single NUMA node - no cross-node penalty possible on this host
STATUS: OK
```

## Troubleshooting

- **Only `node0` shows up on a big server.** NUMA may be disabled in the BIOS ("node interleaving" on) or the kernel booted with `numa=off`. Check `dmesg | grep -i numa`.
- **`cannot read /proc/<pid>/numa_maps`.** The process exited, or it belongs to another user; run with `sudo`.
- **Miss rate looks high on an idle box.** The counters are cumulative since boot, so a one-off batch job last week still counts. Compare two runs a few minutes apart (see Extending) to get a current rate.
- **VMs.** Many hypervisors present one virtual node even on multi-socket hosts. The report is still correct for what the guest kernel sees; check the host for the real topology.

## Extending

- Store the previous run's counters and report deltas per interval, so miss% reflects the last 5 minutes rather than since boot.
- Loop over every PID from `/proc/[0-9]*` and list the top 10 processes by remote-page share.
- Emit Prometheus textfile metrics (`numa_node_free_bytes{node="0"}`) for Grafana.
- Suggest a `numactl --cpunodebind=N --membind=N` command for the worst offender.

## References

- [Linux kernel docs: NUMA memory policy](https://docs.kernel.org/admin-guide/mm/numa_memory_policy.html)
- [Linux kernel docs: numastat counters](https://docs.kernel.org/admin-guide/numastat.html)
- [proc(5): /proc/pid/numa_maps](https://man7.org/linux/man-pages/man5/proc_pid_numa_maps.5.html)
- [Ruby OptionParser](https://docs.ruby-lang.org/en/master/OptionParser.html)

## License

MIT, see the repository [LICENSE](../LICENSE).
