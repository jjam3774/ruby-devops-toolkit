# cpu-governor-audit

A database host on the `powersave` governor with turbo off and a 2.4 GHz cap looks healthy on every dashboard; it's just slow. This stdlib-only Ruby check reads the kernel's cpufreq and thermal-throttle counters and reports exactly where your clock speed went.

![diagram](img/cpu-governor-checks.png)

> Tutorial: Ruby for DevOps: Audit CPU Frequency Governors, Caps and Thermal Throttling from /sys — on [tha-shed.com](https://tha-shed.com/)

## Why

CPU utilisation tells you how busy the cores are, not how fast they're running. A host can show 40% CPU and still have p99 latency twice as bad as its twin, because its cores are on the **powersave** governor, capped at 2.4 GHz by an old tuned profile, with turbo disabled in the BIOS, and thermally throttling because a fan failed.

The kernel exposes all of this in `/sys/devices/system/cpu`, and almost nobody looks there until after a long incident.

Performance problems that don't show up in CPU utilisation usually come down to clock speed. The Linux cpufreq subsystem decides how fast each core runs, based on a **governor** (`performance`, `powersave`, `schedutil`, ...), a maximum frequency the OS is allowed to request, and whether turbo/boost is enabled. Separately, the CPU throttles itself when it overheats and counts each time it does.

`cpu_governor_audit.rb` reads all of that, compares it with what you expect, and returns one Nagios-style exit code. It needs no gems and no root, since everything it reads is world-readable. It also handles the common case of a VM with no cpufreq at all by returning UNKNOWN with a clear message, so you don't get a false OK.

## Prerequisites

- **Ruby 2.7+** (tested on 3.3.6). Stdlib only: `json`, `optparse`, `time`; `minitest` (bundled) for the tests.
- **Linux** with a cpufreq driver loaded (`intel_pstate`, `amd-pstate`, `acpi-cpufreq`, `cppc_cpufreq`). Thermal throttle counters exist on Intel CPUs (`x86_pkg_temp`/`therm_throt`); on other hardware those columns show `-` and the throttle check is skipped.
- Most cloud VMs don't expose cpufreq. The script reports UNKNOWN there (exit 3). That's expected, not a bug.

## Usage

```bash
ruby cpu_governor_audit.rb                          # expect 'performance' on every CPU
ruby cpu_governor_audit.rb --expect schedutil       # laptops / power-managed fleets
ruby cpu_governor_audit.rb --expect none --json     # only caps, turbo and throttling
ruby cpu_governor_audit.rb --state /var/lib/ops/cga.json
ruby test_cpu_governor_audit.rb                     # Minitest suite (fake sysfs trees)
# cron every 5 minutes; throttle alerts need two runs to compare
*/5 * * * * ruby /opt/ops/cpu_governor_audit.rb || logger -t cpu-audit "exit $?"
```

## How it works

### 1. Collecting per-CPU data

`collect(root)` globs `sys/devices/system/cpu/cpu[0-9]*` under a root directory (`/` in production, a temp dir in tests) and sorts the results numerically, so `cpu10` comes after `cpu9`. For each CPU it reads the driver, governor, energy-performance preference, current, max and hardware-max frequencies (in kHz), plus the two throttle counters. Offline CPUs (`online` = 0) are listed but not judged. `cpu0` usually has no `online` file at all, so a missing file counts as online.

### 2. Governor checks

Two separate findings: *mixed* governors (some cores on one, some on another, which is usually a tuning script that only partly ran) and governors that differ from `--expect`. On intel_pstate in active mode, only `performance` and `powersave` exist, and `powersave` there is dynamic scaling, not "always slow". Use `--expect none` if that distinction matters for your fleet.

### 3. Frequency caps and turbo

When `scaling_max_freq` is below `cpuinfo_max_freq`, something has lowered the ceiling: a tuned/power profile, thermald, a manual `cpupower frequency-set -u`, or firmware. Turbo state comes from `intel_pstate/no_turbo` (1 = off) or, on other drivers, `cpufreq/boost` (0 = off). If neither file exists, turbo is reported as `unknown` rather than guessed.

### 4. Throttle deltas and the state file

Each run saves `{cpu => {core, pkg}}` to JSON. The next run subtracts. A positive delta is CRIT: the CPU slowed itself down because of heat since the last check. A negative delta means the counters reset on reboot and is skipped. A corrupt state file is treated as a first run rather than crashing the check.

### 5. One exit code

Findings are `[level, message]` pairs and the exit code is the highest level, so monitoring sees 0/1/2/3 while the output lists every problem. The table under the findings shows the raw values, so whoever gets paged can see what the script saw.

## Example output

The test sandbox is a VM without cpufreq, so the alert paths were exercised against a synthetic sysfs fixture tree (same file layout as a real intel_pstate host) via --sysfs-root. The last run is the real sandbox returning UNKNOWN, plus the Minitest suite.

```text
# synthetic sysfs fixture modelled on a throttling 8-core intel_pstate host (the sandbox VM exposes no cpufreq)
$ ruby cpu_governor_audit.rb --sysfs-root fx --state fx/state.json
CPU governor audit: WARN
  [WARN] mixed governors across CPUs (performance=2, powersave=6)
  [WARN] 6/8 CPUs not on 'performance' governor (cpu2:powersave cpu3:powersave cpu4:powersave cpu5:powersave cpu6:powersave cpu7:powersave)
  [WARN] 8 CPUs capped below hardware max (e.g. cpu0: 2.40 GHz of 3.90 GHz)
  [WARN] turbo/boost is disabled

  cpu    driver         governor     epp                        cur MHz   max MHz    hw MHz  core_t   pkg_t
  cpu0   intel_pstate   performance  performance                   1198      2400      3900       0     412
  cpu1   intel_pstate   performance  performance                   2400      2400      3900       3     412
  cpu2   intel_pstate   powersave    balance_power                 1198      2400      3900       6     412
  cpu3   intel_pstate   powersave    balance_power                 2400      2400      3900       9     412
  cpu4   intel_pstate   powersave    balance_power                 1198      2400      3900      12     412
  cpu5   intel_pstate   powersave    balance_power                 2400      2400      3900      15     412
  cpu6   intel_pstate   powersave    balance_power                 1198      2400      3900      18     412
  cpu7   intel_pstate   powersave    balance_power                 2400      2400      3900      21     412
  turbo/boost: disabled
exit=1

# next run, after the throttle counters moved
$ ruby cpu_governor_audit.rb --sysfs-root fx --state fx/state.json | head -6
CPU governor audit: CRIT
  [WARN] mixed governors across CPUs (performance=2, powersave=6)
  [WARN] 6/8 CPUs not on 'performance' governor (cpu2:powersave cpu3:powersave cpu4:powersave cpu5:powersave cpu6:powersave cpu7:powersave)
  [WARN] 8 CPUs capped below hardware max (e.g. cpu0: 2.40 GHz of 3.90 GHz)
  [WARN] turbo/boost is disabled
  [CRIT] thermal throttling since last run on 4 CPUs (core events +160, package events +36; worst cpu2: core +40)
exit=2

# the same script on the real sandbox VM (no cpufreq driver)
$ ruby cpu_governor_audit.rb --no-state | head -2
CPU governor audit: UNKNOWN
  [UNKNOWN] no cpufreq data (VM without frequency scaling, or cpufreq driver not loaded)
exit=3

$ ruby test_cpu_governor_audit.rb
7 runs, 22 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **UNKNOWN: no cpufreq data.** Normal on most VMs and containers, since the hypervisor owns frequency scaling. Run the check on bare metal or a dedicated host, or skip it on VMs.
- **The governor flips back after you fix it.** Something is managing it: `tuned` (`tuned-adm active`), `power-profiles-daemon`, `cpupower.service`, or a kernel boot parameter. Fix it at the source, not in sysfs.
- **Throttle counters missing.** They're Intel-specific. AMD hosts show `-`, and you'll need `k10temp`/hwmon readings instead (the hwmon temperature tutorial on tha-shed.com covers those).
- **The first run never shows throttling.** It only records a baseline. Two runs are needed for a delta, which is why it's meant to run from cron.
- **Honest limitation:** the WARN/CRIT paths were proven against fixture trees, not against a real overheating host. The cpufreq file names and formats match the kernel documentation linked below; the `thermal_throttle` counters come from the x86 `therm_throt` driver and only exist on Intel hardware.

## Extending

- Add `--fix` that writes `performance` to each `scaling_governor` (needs root), with a dry-run default.
- Read `/sys/class/hwmon/*/temp*_input` alongside the counters to report the temperature at the moment throttling was detected.
- Export the numbers as Prometheus gauges (see `prometheus-exporter` in the same repo) to graph clock speed next to latency.
- Compare twin hosts: run the audit across a fleet with `ssh-fleet-runner` and flag the odd host out.

## References

- [Linux kernel docs: CPU performance scaling (cpufreq)](https://docs.kernel.org/admin-guide/pm/cpufreq.html)
- [Linux kernel docs: intel_pstate](https://docs.kernel.org/admin-guide/pm/intel_pstate.html)
- [Ruby Dir.glob (used to enumerate cpuN directories)](https://docs.ruby-lang.org/en/3.3/Dir.html#method-c-glob)

## License

MIT — see the repository [LICENSE](../LICENSE).
