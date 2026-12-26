# disk-io-latency-monitor

The server feels slow, CPU is idle, and load average is high. That pattern usually means something is waiting on a disk. This Ruby script samples the kernel's disk counters twice and shows, per device, how long reads and writes are taking.

![Workflow diagram: sample diskstats, wait, sample again, compute deltas, derive latency, classify](img/disk-io-latency-monitor-flow.png)

**Platform:** Linux &nbsp;|&nbsp; **Script:** [`disk_io_latency_monitor.rb`](disk_io_latency_monitor.rb) &nbsp;|&nbsp; **Dependencies:** Ruby standard library only

## The problem

A database query that took 5 ms yesterday takes 400 ms today. `top` shows the CPU mostly idle, but load average is 12. On Linux, load average counts processes waiting on I/O as well as those waiting on CPU, so this is what a struggling disk looks like.

The standard tool is `iostat -x` from the sysstat package. **It is often not installed**, its columns change between versions, and its output is awkward to feed into a cron job or a monitoring check.

The numbers `iostat` prints all come from `/proc/diskstats`. This script reads that file directly, works out the same latency figures, applies thresholds, and returns an exit code.

## Prerequisites

- Ruby 2.7 or newer (tested on Ruby 3.3). Standard library only: `json`, `optparse`.
- Linux kernel 2.6 or newer. Extra discard and flush columns on newer kernels are ignored.
- No root needed. `/proc/diskstats` and `/sys/block` are world-readable.

## Usage

```bash
# One 5-second sample of every disk
ruby disk_io_latency_monitor.rb

# Three 2-second samples, busy disks only
ruby disk_io_latency_monitor.rb --interval 2 --count 3 --hide-idle

# Tighter thresholds for an all-flash host
ruby disk_io_latency_monitor.rb --await-warn 5 --await-crit 25

# Compare two saved copies taken 10 seconds apart
ruby disk_io_latency_monitor.rb --before a.txt --after b.txt --interval 10
```

Exit codes: `0` healthy, `1` warnings, `2` critical, `3` the script could not run.

## How it works

### Step 1: Reading the counters

`parse_diskstats` splits each line on whitespace. The first three columns are major number, minor number and device name. The next eleven are the counters the script needs, and `FIELDS.zip(...)` pairs each with a readable name such as `:ms_reading`.

Newer kernels add columns for discards and flushes. Taking only the first eleven keeps the parser working on old and new kernels.

### Step 2: Choosing which devices to show

`/proc/diskstats` lists partitions, loop devices and RAM disks alongside real disks. `/sys/block` contains whole devices only, so a name with a directory there is a disk. When the script is reading saved files from another machine it falls back to a name pattern instead.

### Step 3: Turning two samples into rates

`rates` subtracts the first sample from the second for every counter. Requests per second is the delta divided by the elapsed time. Sectors are always 512 bytes in this file, whatever the disk's real sector size, so throughput in MB/s follows directly.

**Await** is milliseconds spent divided by requests completed. **Queue** is the weighted time counter divided by elapsed milliseconds, which gives the average number of requests in flight. **util%** is the share of the interval during which at least one request was in flight.

If any delta is negative the counters wrapped or the device was removed and re-added, and the device is skipped for that interval.

### Step 4: Deciding what is slow

`classify` compares read and write await against the warning and critical thresholds. The defaults, 20 ms and 100 ms, suit a mixed fleet. A healthy SSD answers in well under 1 ms and a healthy spinning disk in 5 to 15 ms.

The util% check is skipped when `/sys/block/<dev>/queue/rotational` is `0`. When the type is unknown, as with saved files, the check still applies.

### Step 5: Sampling in a loop

The live path is wrapped in an `Enumerator` that yields one pair of samples per interval, so the offline and live modes feed the same reporting code. `Process.clock_gettime(Process::CLOCK_MONOTONIC)` is used for timing because the wall clock can jump when NTP adjusts it.

## Example output

The first run below uses two saved samples built to show a healthy NVMe drive, a healthy spinning disk and a struggling one. The second run is live in the test sandbox on Ruby 3.3 while `dd` wrote 300 MB with direct I/O. The sandbox disks are virtual and report as rotational.

```text
$ ruby disk_io_latency_monitor.rb --before before.txt --after after.txt --interval 10 --sys-dir fixtures/sys
Interval: 10.0s
DEVICE     TYPE      r/s      w/s    rMB/s    wMB/s  r_await  w_await  queue  util%  STATUS
nvme0n1    ssd    4500.0   8000.0   175.78   625.00     0.15     0.20   2.28   98.0  OK
sda        hdd      60.0    120.0     2.34     4.69     7.00    14.00   2.10   25.0  OK
sdb        hdd       5.0     90.0     0.20     7.03    70.00   130.00  12.05   99.0  CRIT
  -> read await 70.0 ms >= 20 ms
  -> write await 130.0 ms >= 100 ms
  -> util 99% >= 90%
Overall: CRIT
exit=2

$ ruby disk_io_latency_monitor.rb --interval 2 --count 2 --hide-idle
Interval: 2.0s
DEVICE     TYPE      r/s      w/s    rMB/s    wMB/s  r_await  w_await  queue  util%  STATUS
vda        hdd       3.0    104.0     0.04   103.48     0.00     0.54   0.08    8.0  OK
vdc        hdd       0.5      0.0     0.01     0.00     0.00     0.00   0.00    0.0  OK
Interval: 2.0s
DEVICE     TYPE      r/s      w/s    rMB/s    wMB/s  r_await  w_await  queue  util%  STATUS
vdc        hdd       1.0      0.0     0.02     0.00     0.00     0.00   0.00    0.0  OK
Overall: OK
exit=0
```

## Troubleshooting

- **`(no matching devices)`**: every device was filtered out. In offline mode do not pass `--sys-dir` unless you also saved the other machine's `/sys/block` tree.
- **Everything reads 0.00**: nothing touched the disk during the interval. Lengthen `--interval`, or drop `--hide-idle` to confirm the device is listed.
- **util% is 100 on NVMe but await is tiny**: expected. The device is busy and keeping up. Trust await and queue depth on flash.
- **Numbers differ slightly from `iostat`**: iostat reports a combined await on some versions and uses its own interval timing. Read and write await here should be within rounding of `r_await` and `w_await`.
- **Device-mapper and md devices**: `dm-0` or `md0` appear as their own rows, and the I/O is counted again on the underlying disks. Look at the physical device rows to find the slow member.
- **Virtual disks report as `hdd`**: many hypervisors expose virtual disks as rotational. Use `--util-warn 101` to switch the util check off on those hosts.

## Extending

- Map each device to its mount points with `/proc/mounts` so the report says `/var/lib/postgresql` as well as `sdb`.
- Append each interval's JSON to a file and graph a day of latency.
- Add the discard and flush columns for SSD-heavy hosts.
- Read `/proc/pressure/io` alongside, to show how much time tasks spent stalled on I/O.

## References

- [Linux kernel: I/O statistics fields](https://www.kernel.org/doc/html/latest/admin-guide/iostats.html)
- [iostat(1) manual page](https://man7.org/linux/man-pages/man1/iostat.1.html)
- [Ruby docs: Process.clock_gettime](https://docs.ruby-lang.org/en/3.3/Process.html)
- Full tutorial on [tha-shed.com](https://tha-shed.com/)

## License

MIT. See the repository [LICENSE](../LICENSE).
