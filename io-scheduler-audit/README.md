# io-scheduler-audit

**Platform:** Linux · **Script:** [`io_scheduler_audit.rb`](io_scheduler_audit.rb) · **Ruby:** 2.7+ (tested on 3.3.6) · **Gems:** none

> Classify block devices (NVMe/SSD/HDD/virtual), check I/O scheduler + read_ahead_kb against a policy, emit persistent udev rules.

Companion tutorial on tha-shed.com: *Ruby for DevOps: Audit Linux I/O Schedulers and Read-Ahead with udev Fixes*

![architecture](img/architecture.png)

## The problem

Linux exposes two block-layer settings that quietly shape I/O performance: the **I/O scheduler** (`none`, `mq-deadline`, `kyber`, `bfq`) and the **read-ahead size** (`read_ahead_kb`). Both live under `/sys/block/<dev>/queue/`, both reset at boot unless something persists them, and both are frequently wrong.

NVMe drives usually do best with `none`, because the device has deep hardware queues and reordering in software just adds latency. Spinning disks benefit from `mq-deadline` or `bfq`. Read-ahead that's too large wastes page cache and I/O on random-read databases; too small cripples sequential scans and backups. Golden images, one-off benchmark tweaks and hypervisors that report every virtio disk as 'rotational' all cause drift.

This tutorial builds `io_scheduler_audit.rb`: it reads sysfs, classifies each device, compares it against a per-class policy (overridable with YAML), prints findings with a recommended value, and writes udev rules that make the fix persistent.

## Prerequisites

- Linux with sysfs (kernel 5.0+ for blk-mq schedulers; every current distro)
- Ruby 2.7 or newer (tested on Ruby 3.3.6); stdlib only (`optparse`, `json`, `yaml`)
- No root needed to audit. Installing the generated udev rules needs root.

## Usage

```sh
ruby io_scheduler_audit.rb                       # audit, human-readable
ruby io_scheduler_audit.rb --json                # machine-readable
ruby io_scheduler_audit.rb --udev 60-io.rules    # also write udev rules for findings
ruby io_scheduler_audit.rb --policy policy.yml   # override the default policy
```

## How it works

### 1. Reading sysfs

`SysfsReader#devices` lists `/sys/block`, skips stacked or RAM-backed devices (`loop`, `zram`, `dm-*`, `md*`, `nbd`, `sr`), and reads `queue/scheduler`, `rotational`, `read_ahead_kb`, `nr_requests` and `device/model`. Every read returns `nil` on failure instead of raising, because some devices simply don't expose every attribute.

The scheduler file lists every available scheduler with the active one in brackets: `none [mq-deadline] kyber`. `parse_scheduler` returns both the active name and the full list, and the list matters later: you can't recommend `bfq` on a kernel where the module isn't loaded.

### 2. Classifying devices (and not trusting rotational=1)

`classify` checks the name first: `nvme*` is NVMe, `vd*`/`xvd*` is virtual. Only real hardware falls back to the `rotational` flag. Virtio disks commonly report `rotational=1` whatever storage backs them (the sandbox used for testing shows exactly that on all six `vd*` disks), so trusting the flag would push 'HDD' settings onto what's probably SSD-backed cloud storage.

### 3. Policy and the auditor

`DEFAULT_POLICY` maps each class to an ordered list of acceptable schedulers (the first available one is the recommendation) and a `[min, max]` read-ahead range in KiB. `--policy file.yml` deep-merges overrides per class, so a team that prefers `bfq` on SATA SSDs changes three lines, not the code.

`Auditor#audit` emits a `WARN` when the scheduler isn't in the allowed list but a better one is available, a `CRIT` when none of the allowed schedulers exists on that kernel, and a `WARN` when read-ahead is outside the range, recommending the nearest bound rather than inventing an 'ideal' number.

### 4. Persisting the fix with udev

Writing to sysfs takes effect immediately but is gone at the next reboot. `--udev FILE` writes one rule per device with findings, for example `ACTION=="add|change", KERNEL=="vdb", ATTR{queue/read_ahead_kb}="2048"`. Copy it to `/etc/udev/rules.d/60-io.rules`, then run `udevadm control --reload` and `udevadm trigger --subsystem-match=block` to apply it right away.

Exit codes follow the toolkit convention: `0` clean, `1` findings, `2` usage or read error. That makes the script usable as a CI gate on golden images or as a monitoring check.

## Example output

`$ ruby io_scheduler_audit.rb --udev /tmp/60-io.rules`

```text
udev rules written to /tmp/60-io.rules
DEVICE    CLASS    SCHEDULER     AVAILABLE                    RA_KB NR_REQ
vda       virtual  mq-deadline   none mq-deadline kyber         128    256
vdb       virtual  mq-deadline   none mq-deadline kyber        8192    256
vdc       virtual  mq-deadline   none mq-deadline kyber          16    256
vdd       virtual  mq-deadline   none mq-deadline kyber        4096    256
vde       virtual  mq-deadline   none mq-deadline kyber         512    256
vdf       virtual  mq-deadline   none mq-deadline kyber         512    256

[WARN] vdb      read_ahead_kb  8192 -> 2048  (large read-ahead wastes page cache and I/O on random-read workloads)
[WARN] vdc      read_ahead_kb  16 -> 64  (tiny read-ahead hurts sequential throughput)
[WARN] vdd      read_ahead_kb  4096 -> 2048  (large read-ahead wastes page cache and I/O on random-read workloads)

6 device(s) audited, 3 finding(s).
# Generated by io_scheduler_audit.rb - review before installing to /etc/udev/rules.d/
# Apply now: sudo udevadm control --reload && sudo udevadm trigger --subsystem-match=block
ACTION=="add|change", KERNEL=="vdb", ATTR{queue/read_ahead_kb}="2048"
ACTION=="add|change", KERNEL=="vdc", ATTR{queue/read_ahead_kb}="64"
ACTION=="add|change", KERNEL=="vdd", ATTR{queue/read_ahead_kb}="2048"
```

### Fixture run: NVMe, SATA SSD, two HDDs

`$ ruby io_scheduler_audit.rb --sys-root /tmp/fx`

```text
DEVICE    CLASS    SCHEDULER     AVAILABLE                    RA_KB NR_REQ
nvme0n1   nvme     mq-deadline   mq-deadline kyber bfq none     128   1023
sda       ssd      bfq           mq-deadline kyber bfq none     128     64
sdb       hdd      none          none mq-deadline                64     64
sdc       hdd      none          none                           256     64

[WARN] sda      scheduler      bfq -> mq-deadline  (ssd disk running bfq; prefer mq-deadline)
[WARN] sdb      scheduler      none -> mq-deadline  (hdd disk running none; prefer mq-deadline)
[WARN] sdb      read_ahead_kb  64 -> 128  (tiny read-ahead hurts sequential throughput)
[CRIT] sdc      scheduler      none -> ?  (none of mq-deadline/bfq available (kernel module missing?))

4 device(s) audited, 4 finding(s).
```

## Troubleshooting

- **`CRIT ... none of mq-deadline/bfq available`.** The scheduler module isn't loaded. `modprobe bfq` (or `mq-deadline`) and add it to `/etc/modules-load.d/`.
- **Kernel names change between boots** (`sda` and `sdb` swap). For mixed hardware, change the generated rules to match on `ENV{ID_SERIAL}` or `ATTR{queue/rotational}` instead of `KERNEL`.
- **Something resets the setting after boot.** `tuned` profiles and some cloud agents also set schedulers. Check `tuned-adm active` and make the udev rule and the profile agree.
- **dm/LVM volumes don't appear.** That's on purpose: device-mapper devices pass I/O to their underlying disks, so tune the physical members.
- **Tested where?** Run against the real sysfs of a Linux sandbox (six virtio disks with mixed read-ahead values, shown below) and against a fixture tree via `--sys-root` covering NVMe, SATA SSD, an HDD on `none`, and an HDD whose kernel offers only `none` (the CRIT path), plus a YAML policy override and the error paths.

## Extending

- Add an `--apply` mode that writes the recommended values to sysfs immediately (with a dry-run default).
- Include `nr_requests`, `rq_affinity` and `wbt_lat_usec` in the policy for database hosts.
- Benchmark before and after with `fio` from the same script, and only recommend a change if it actually helps.
- Ship the JSON to your CMDB so every host's storage tuning is searchable.

## References

- [Linux kernel docs: block/queue-sysfs](https://docs.kernel.org/block/queue-sysfs.html)
- [Linux kernel docs: BFQ I/O scheduler](https://docs.kernel.org/block/bfq-iosched.html)
- [udev(7) man page](https://man7.org/linux/man-pages/man7/udev.7.html)

## License

MIT, see the repository [LICENSE](../LICENSE).
