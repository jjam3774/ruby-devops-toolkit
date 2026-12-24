# softnet-drop-monitor

**Catch Packets the Kernel Drops Before Your App Sees Them (a softnet_stat Monitor)**

`softnet_drop_monitor.rb` | Platform: Linux | Ruby 2.7+ | stdlib only

The NIC counters are clean, the firewall is innocent, and tcpdump shows nothing wrong, yet clients keep retransmitting. Some packets are dying inside the kernel's receive path, in a queue most dashboards never graph. Here is a short, dependency-free Ruby script that watches that queue.

![Diagram of the Linux receive path from NIC to softirq to per-CPU backlog to the TCP stack, with time_squeeze and dropped counters feeding /proc/net/softnet_stat](img/softnet-drop-flow.png)

## The problem

Every packet a Linux box receives is handled by the **NET_RX softirq**, a kernel routine that runs separately on each CPU. It works in bounded bursts: at most `net.core.netdev_budget` packets or `netdev_budget_usecs` microseconds per pass. Packets steered between CPUs (RPS), and packets from loopback, veth pairs, bridges and tunnels, wait in a **per-CPU backlog queue** that holds at most `net.core.netdev_max_backlog` entries, 1000 by default.

When that queue is full, the next packet is discarded and a counter named `dropped` goes up by one. When a softirq pass runs out of budget with packets still waiting, a counter named `time_squeeze` goes up. Both live in `/proc/net/softnet_stat`, one row per CPU, printed in hexadecimal with no column headers. That format is the main reason almost nobody looks at it.

These drops are invisible in the usual places. `ip -s link` counts what the driver dropped. Application logs show only the symptom: latency spikes, TCP retransmits, UDP gaps. The script in this tutorial samples the file twice, subtracts, and tells you in plain words which CPU is in trouble and which sysctl to look at.

## Prerequisites

- **Ruby 2.7 or newer** (tested on 3.3.6). Standard library only: `json` and `optparse`. No gems.
- **Linux** with `/proc` mounted. Any kernel from the last decade has the first three columns; the explicit CPU id column appears on newer 5.x kernels and the script falls back to row order without it.
- **No root needed.** `/proc/net/softnet_stat` and the three sysctls are world-readable. Changing the sysctls afterwards does need root.

## Usage

```bash
ruby softnet_drop_monitor.rb                      # sample for 5 seconds
ruby softnet_drop_monitor.rb --interval 30        # longer window
ruby softnet_drop_monitor.rb --state /var/tmp/softnet.json   # cron mode
ruby softnet_drop_monitor.rb --json               # for a pipeline

# cron: every minute, mail only when something is wrong
* * * * * ruby /opt/tools/softnet_drop_monitor.rb --state /var/tmp/softnet.json >/tmp/softnet.out || cat /tmp/softnet.out
```

Exit codes: `0` OK, `1` WARNING, `2` CRITICAL, `3` could not read the data source.

## How it works

### Step 1: name the columns once

The file has no header, so the script gives it one. `COLUMNS` is a frozen hash from a readable name to a column index: `processed` is column 0, `dropped` is 1, `time_squeeze` is 2, and the RPS and flow-limit counters sit at 9 and 10. Columns 3 to 7 are leftovers from old kernels and are always zero.

`parse` walks the lines, splits each on whitespace, and builds one hash per CPU using `transform_values`. `String#hex` turns `"00000174"` into 372. A missing column becomes `nil.to_s.hex`, which is 0, so short rows from old kernels do not raise.

### Step 2: work out which CPU a row belongs to

Rows normally appear in CPU order, but offline CPUs are skipped, so row 3 is not always CPU 3. Newer kernels print the real CPU id in column 12. The script uses it when present and falls back to the row index otherwise. Matching by id instead of position is what keeps the diff correct when a CPU is hot-unplugged between two samples.

### Step 3: subtract two samples

`delta` turns the earlier sample into a hash keyed by CPU with `to_h`, then walks the later sample and subtracts key by key. If a difference is negative the box rebooted or a 32-bit counter wrapped, and the later value itself is the most honest number available, so that is what gets reported.

### Step 4: sleep, or remember

`collect` has two modes. Interactive use reads the file, sleeps for `--interval` seconds and reads it again. With `--state FILE` it reads once, loads the previous counters from a small JSON file, and writes the new ones back. That suits cron: each run covers the whole gap since the last one, and nothing sits in `sleep`. The very first run has nothing to compare against, so it reports zeros and OK.

### Step 5: grade the result

`evaluate` returns a list of findings, each a hash with a level and a message. One dropped packet is CRITICAL by default because the healthy value is exactly zero. `time_squeeze` is a softer signal, since a busy server squeezes now and then, so it needs 10 or more per CPU in the window to raise a WARNING.

The imbalance check finds the busiest CPU with `max_by` and warns if it handled 90% or more of all packets. It is skipped on single-CPU machines and below `--min-packets`, because 9 of 10 packets landing on one core means nothing.

### Step 6: advice and exit code

`advice` maps findings to the knob that usually helps: `netdev_max_backlog` for drops, `netdev_budget` and `netdev_budget_usecs` for squeezes, RSS or RPS for imbalance. The current values of those sysctls are printed next to the table so you can see what you are starting from. `run` returns 0, 1 or 2 in the Nagios convention, and 3 if the file could not be read at all.

## Example output

The first and third commands ran against this sandbox's real `/proc` (an idle 2-CPU container, so all zeros). The middle one replays a fixture through `--proc` and `--state` to show what an overloaded 4-core host looks like; a container with no traffic cannot produce drops on demand.

```text
$ ruby softnet_drop_monitor.rb --interval 2
softnet report - 2 CPUs, sample window 2.0s
CPU      processed   dropped  squeezed       rps
cpu0             0         0         0         0
cpu1             0         0         0         0
sysctl: netdev_max_backlog=1000  netdev_budget=300  netdev_budget_usecs=8000
STATUS: OK
(exit 0)

$ ruby softnet_drop_monitor.rb --state /var/tmp/softnet.json   # fixture: busy 4-core box, 60s after previous run
softnet report - 4 CPUs, sample window 60s
CPU      processed   dropped  squeezed       rps
cpu0        914302      1841       188         0
cpu1         18440         0         0         0
cpu2         16021         0         1         0
cpu3         19877         0         0         0
sysctl: netdev_max_backlog=1000  netdev_budget=300  netdev_budget_usecs=8000
[CRITICAL] cpu0 dropped 1841 packets (backlog queue overflowed)
[WARNING] cpu0 time_squeeze 188 (softirq budget exhausted)
[WARNING] cpu0 handled 94% of 968640 packets (check RSS/RPS)
  -> raise net.core.netdev_max_backlog (e.g. sysctl -w net.core.netdev_max_backlog=5000)
  -> raise net.core.netdev_budget / netdev_budget_usecs so each softirq pass drains more
  -> spread receive work: enable RSS queues (ethtool -L) or RPS (rps_cpus)
STATUS: CRITICAL
(exit 2)

$ ruby softnet_drop_monitor.rb --interval 1 --json | head -20
{
  "status": "OK",
  "window_seconds": 1.0,
  "cpus": [
    {
      "cpu": 0,
      "processed": 0,
      "dropped": 0,
      "time_squeeze": 0,
      "received_rps": 0,
      "flow_limit": 0
    },
    {
      "cpu": 1,
      "processed": 0,
      "dropped": 0,
      "time_squeeze": 0,
      "received_rps": 0,
      "flow_limit": 0
    }
```

## Troubleshooting

- **Everything is zero.** On an idle machine that is correct. In a container you see the network namespace's view of a shared kernel; run the script on the host for the real picture.
- **Drops in `ip -s link` but not here.** Those are driver or ring-buffer drops, which happen before the softirq. Look at `ethtool -S eth0` and the ring size (`ethtool -g`). This script covers the stage after that.
- **Squeezes but no drops.** Usually harmless at low rates. If it is constant, raise `netdev_budget` (300 by default) or `netdev_budget_usecs`, whose default depends on the kernel's timer frequency.
- **The first `--state` run always says OK.** By design: there is no earlier sample. The second run is the first real one. Keep the state file somewhere that survives between runs but not reboots, such as `/var/tmp` or `/run`.
- **CPU numbers look wrong on an old kernel.** Without column 12 the script labels rows by position, so with offline CPUs the labels can be shifted. Check `/sys/devices/system/cpu/online`.

## Extending

- Emit Prometheus text format (`softnet_dropped_total{cpu="0"}`) so the node_exporter textfile collector can scrape it.
- Read `/proc/interrupts` alongside and name the NIC queue whose IRQ is pinned to the overloaded CPU.
- Add `--fix` that prints the exact `sysctl -w` lines and a matching `/etc/sysctl.d` snippet, without applying them.
- Track the worst window seen in the state file so a short overnight burst is still visible in the morning.

## References

- [Linux kernel docs: net sysctls (netdev_max_backlog, netdev_budget)](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/net.html)
- [Linux kernel docs: Scaling in the networking stack (RSS, RPS)](https://www.kernel.org/doc/html/latest/networking/scaling.html)
- [Ruby docs: OptionParser](https://docs.ruby-lang.org/en/master/OptionParser.html)

## License

MIT, see the repository root.
