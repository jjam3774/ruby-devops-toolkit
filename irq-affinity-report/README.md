# irq-affinity-report

Sample /proc/interrupts, compute per-CPU IRQ rates, and flag NIC/disk queues stacked on one core.

![irq_affinity_report.rb workflow](img/irq-affinity-flow.png)

## The problem

Every hardware interrupt is handled by one specific CPU. A modern NIC has many queues, and each queue has its own IRQ so the kernel can spread packet processing across cores. That only works if those IRQs are actually spread out. After a driver reload, a kernel upgrade, a VM resize, or on a minimal image where `irqbalance` never got installed, it is common to find every queue's interrupts delivered to CPU0.

The symptom is confusing: overall CPU looks idle, but one core is pegged in softirq time, packets get dropped under load, and latency spikes for no obvious reason. `top` averages the problem away. `/proc/interrupts` shows it, but only as raw cumulative counters with one column per CPU, which is hard to read on a 64-core host.

`irq_affinity_report.rb` takes two samples, turns the counters into per-second rates, joins each IRQ with the CPUs it is *allowed* to run on (`smp_affinity_list`) and the CPU the kernel *actually* uses (`effective_affinity_list`), and tells you which core is overloaded and which IRQs to move.

## Prerequisites

- Linux with procfs (any modern distro; kernel 4.15+ for `effective_affinity_list`, the script degrades gracefully without it)
- Ruby 2.7+ (tested on Ruby 3.3.6); standard library only: `optparse`, `json`
- No root needed to read; root (or `sudo tee`) only if you apply the suggested `smp_affinity_list` changes

## Usage

```bash
ruby irq_affinity_report.rb                     # 5 s sample of this host
ruby irq_affinity_report.rb --interval 10 --top 15
ruby irq_affinity_report.rb --json | jq '.findings'
# offline: save /proc/interrupts twice, analyse anywhere
cat /proc/interrupts > before.txt; sleep 5; cat /proc/interrupts > after.txt
ruby irq_affinity_report.rb --snapshot before.txt --snapshot after.txt --interval 5
```

## How it works

### 1. Parsing `/proc/interrupts`

`parse` reads the header to learn the CPU list, then for each row splits off the IRQ id, takes one numeric column per CPU, and keeps the remaining text as the chip and device name. Rows such as `ERR:  0` have fewer columns, so missing counts are filled with zero rather than raising.

### 2. Turning counters into rates

`rates` matches rows by IRQ id across the two snapshots and divides each per-CPU delta by the interval. Matching by id (not by line number) matters because IRQs can appear or disappear between samples when devices are added or removed.

### 3. Joining affinity from `/proc/irq`

For each hot IRQ the script reads `/proc/irq/<n>/smp_affinity_list` and `effective_affinity_list`. Both are read defensively: in containers or on older kernels they may be missing, and the report prints `?` instead of crashing. `expand_list` turns ranges like `0-3,8` into arrays so single-CPU pinning is easy to detect.

### 4. Deciding what is a problem

Three rules produce findings: the busiest CPU carries at least `--imbalance` times the per-CPU mean (default 2x); a single IRQ pinned to one CPU is at least `--hot-share` percent of all device interrupts (default 40%); or two or more single-CPU IRQs are stacked on the same core and together exceed that share. The last rule catches the common case where each NIC queue looks harmless on its own (24% each) but four of them together put 95% of the load on CPU0.

Below `--min-total` (default 100 interrupts per second across all devices) the script refuses to judge. On an idle box, 2 interrupts on one CPU and 1 on another is a 66/33 split that means nothing, and alert fatigue is a real cost.

### 5. Suggestions, not actions

The script never writes to `/proc`. It prints `systemctl enable --now irqbalance` when irqbalance isn't running, and `echo N | sudo tee /proc/irq/<n>/smp_affinity_list` lines that spread stacked IRQs onto the least-loaded CPUs. Review them first: on NUMA hosts you usually want NIC IRQs on cores local to the NIC's node.

## Example output

```text
$ ruby irq_affinity_report.rb --snapshot before.txt --snapshot after.txt --interval 5 --top 6   # 8-core host fixture
IRQ affinity report  (8 CPUs, 5.0s sample, irqbalance: NOT running)
Device interrupts: 731101.0/s total, imbalance 7.61x (busiest: CPU0)

CPU         irq/s   share  load
CPU0     695501.0   95.1%  #############################.
CPU1       9000.0    1.2%  ..............................
CPU2       8800.0    1.2%  ..............................
CPU3       9100.0    1.2%  ..............................
CPU4       8700.0    1.2%  ..............................
CPU5          0.0    0.0%  ..............................
CPU6          0.0    0.0%  ..............................
CPU7          0.0    0.0%  ..............................

Hottest device IRQs:
  IRQ   device                       irq/s  share  allowed    effective  mostly on
  120   eth0-TxRx-0               180000.0  24.6%  0-7        0          CPU0
  121   eth0-TxRx-1               175000.0  23.9%  0-7        0          CPU0
  122   eth0-TxRx-2               171000.0  23.4%  0-7        0          CPU0
  123   eth0-TxRx-3               169500.0  23.2%  0-7        0          CPU0
  132   nvme0q3                     9100.0   1.2%  0-7        3          CPU3
  130   nvme0q1                     9000.0   1.2%  0-7        1          CPU1

WARN: CPU0 handles 95.1% of device interrupts (7.61x the per-CPU mean, threshold 2.0x)
WARN: 4 single-CPU IRQs are stacked on CPU0 (95.1% of device interrupts): 120/eth0-TxRx-0, 121/eth0-TxRx-1, 122/eth0-TxRx-2, 123/eth0-TxRx-3

Suggested next steps (review before running):
  start irqbalance: systemctl enable --now irqbalance
  echo 5 | sudo tee /proc/irq/121/smp_affinity_list   # move eth0-TxRx-1
  echo 6 | sudo tee /proc/irq/122/smp_affinity_list   # move eth0-TxRx-2
  echo 7 | sudo tee /proc/irq/123/smp_affinity_list   # move eth0-TxRx-3
$ echo $?
1

$ ruby irq_affinity_report.rb --interval 3 --top 4   # live: the 2-vCPU sandbox VM this was tested on
IRQ affinity report  (2 CPUs, 3.0s sample, irqbalance: NOT running)
Device interrupts: 1.0/s total, imbalance 1.33x (busiest: CPU1)

CPU         irq/s   share  load
CPU0          0.3   33.3%  ##########....................
CPU1          0.7   66.7%  ####################..........

Hottest device IRQs:
  IRQ   device                       irq/s  share  allowed    effective  mostly on
  (none above the minimum rate)

OK: device interrupt rate is below --min-total; too quiet to judge balance.
$ echo $?
0
```

## Troubleshooting

- **Everything shows `?` for affinity.** You are in a container or an unprivileged namespace where `/proc/irq` is hidden. Run on the host, or pass `--proc-root` pointing at a host procfs mount.
- **"too quiet to judge" on a busy server.** Your traffic may be handled by a virtual NIC that uses polling, or the interval caught an idle moment. Use `--interval 30`, or lower `--min-total`.
- **`echo N > smp_affinity_list` fails with `Input/output error`.** Some IRQs (for example managed MSI-X queues on newer kernels, or per-CPU timer IRQs) can't be re-pinned by user space. That is expected; spread load with RSS/RPS settings or the driver's queue count instead.
- **Your manual pinning keeps reverting.** irqbalance is rewriting it. Either let irqbalance own it, or ban those IRQs from irqbalance (`IRQBALANCE_BANNED_CPULIST` or the `--banirq` option) before pinning by hand.
- **Tested how?** On a 2-vCPU Linux VM (live `/proc/interrupts`, shown in the output tab) and against a synthetic 8-core fixture with four NIC queues pinned to CPU0, plus minitest cases for parsing offline-CPU headers, short rows and negative deltas.

## Extending

- Export `per_cpu` and `imbalance_ratio` as Prometheus gauges (or append to a node_exporter textfile) and alert on sustained imbalance instead of a single sample.
- Read `/sys/class/net/<if>/device/numa_node` and `/sys/devices/system/node/node*/cpulist` so suggestions only target CPUs on the NIC's own NUMA node.
- Add `/proc/softirqs` sampling to show NET_RX/NET_TX per CPU next to the hardware IRQ rates.
- Run it over SSH across a fleet with `net-ssh` and the `--snapshot` mode, collecting snapshots remotely and analysing centrally.

## References

- [Linux kernel docs: SMP IRQ affinity](https://www.kernel.org/doc/html/latest/core-api/irq/irq-affinity.html)
- [Linux kernel docs: /proc filesystem](https://www.kernel.org/doc/html/latest/filesystems/proc.html)
- [irqbalance on GitHub](https://github.com/Irqbalance/irqbalance)
- [Ruby OptionParser docs](https://docs.ruby-lang.org/en/3.3/OptionParser.html)
- Tutorial on tha-shed.com: see the "Ruby for DevOps" category at https://tha-shed.com/

## License

MIT, see the repository [LICENSE](../LICENSE).
